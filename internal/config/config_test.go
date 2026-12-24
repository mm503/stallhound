package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestExampleConfig(t *testing.T) {
	raw, err := os.ReadFile("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if c.Sampling.TCPInfoInterval.D() != 100*time.Millisecond {
		t.Errorf("interval = %s", c.Sampling.TCPInfoInterval.D())
	}
	d := c.Target("debian-fastly")
	if d == nil || d.Flows != 8 || d.Range != 20*MiB || d.Timeout.D() != 15*time.Second {
		t.Errorf("http_parallel defaults not applied: %+v", d)
	}
	for _, tg := range c.Targets {
		if v := tg.RateLimitViolation(); v != "" {
			t.Errorf("example target %s violates rate limits: %s", tg.Name, v)
		}
	}
	if c.Capture.PortLo != 47000 || c.Capture.PortHi != 47999 {
		t.Errorf("port range = %d-%d", c.Capture.PortLo, c.Capture.PortHi)
	}
}

func TestIPv6Switch(t *testing.T) {
	const targets = `
builtin_targets: false
targets:
  - {name: both, kind: http_parallel, url: "https://example.com/f"}
  - {name: v4, kind: icmp, addr: 1.1.1.1, families: [ipv4]}
  - {name: mlab, kind: ndt7}
`
	c, err := Parse([]byte(targets))
	if err != nil {
		t.Fatal(err)
	}
	if !c.IPv6Enabled() || strings.Join(c.Target("both").Families, ",") != "ipv4,ipv6" {
		t.Errorf("default: ipv6 %v, families %v", c.IPv6Enabled(), c.Target("both").Families)
	}
	c, err = Parse([]byte("ipv6: false" + targets))
	if err != nil {
		t.Fatal(err)
	}
	for _, tg := range c.Targets {
		if tg.Kind != KindNDT7 && strings.Join(tg.Families, ",") != "ipv4" {
			t.Errorf("ipv6 off: %s families = %v, want [ipv4]", tg.Name, tg.Families)
		}
	}
	if c.IPv6Enabled() {
		t.Error("ipv6: false reads as enabled")
	}
	_, err = Parse([]byte("ipv6: false\ntargets:\n  - {name: only6, kind: icmp, addr: 2606:4700::1111, families: [ipv6]}\n"))
	if err == nil || !strings.Contains(err.Error(), "only6") {
		t.Errorf("an ipv6-only target with ipv6 off: err = %v", err)
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]Size{"20MiB": 20 << 20, "30GiB": 30 << 30, "1500": 1500, "1.5 GiB": 3 << 29, "10MB": 10e6} {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	if _, err := ParseSize("lots"); err == nil {
		t.Error("ParseSize accepted garbage")
	}
}

func TestRateLimitRefusal(t *testing.T) {
	for name, y := range map[string]string{
		"fast-ping": `targets: [{name: fast-ping, kind: icmp, addr: 1.1.1.1, rate: 50}]`,
		"many-req":  `targets: [{name: many-req, kind: http_short, url: "https://example.com/f", requests: 401}]`,
		"fast-req":  `targets: [{name: fast-req, kind: http_short, url: "https://example.com/f", rate: 10.5}]`,
		"wide-req":  `targets: [{name: wide-req, kind: http_short, url: "https://example.com/f", flows: 17}]`,
		"wide":      `targets: [{name: wide, kind: http_parallel, url: "https://example.com/f", flows: 64}]`,
	} {
		if _, err := Parse([]byte(y)); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Errorf("%s: err = %v, want a rate-limit refusal", name, err)
		}
	}
	if _, err := Parse([]byte(`targets: [{name: fine, kind: http_parallel, url: "https://example.com/f"}]`)); err != nil {
		t.Errorf("fine refused: %v", err)
	}
}

func TestRejectsBadConfig(t *testing.T) {
	for name, y := range map[string]string{
		"no targets":    "builtin_targets: false",
		"unknown field": "targets: [{name: a, kind: icmp, addr: 1.1.1.1}]\nbogus: 1",
		"unknown kind":  "targets: [{name: a, kind: smtp}]",
		"duplicate":     "targets: [{name: a, kind: icmp, addr: 1.1.1.1}, {name: a, kind: icmp, addr: 1.0.0.1}]",
		"agent key":     "listen: \":9799\"",
	} {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.HasPrefix(err.Error(), "config:") {
			t.Errorf("%s: error %q lacks context", name, err)
		}
	}
}

// Counts, rates, durations and lengths that are zero-or-less after the
// defaults are applied are refused: they would otherwise reach the probes
// as a slice length, a ticker interval or a command argument.
func TestRejectsOutOfRangeValues(t *testing.T) {
	const dl = `{name: a, kind: http_parallel, url: "https://example.com/f"`
	for name, y := range map[string]string{
		"negative flows":           "targets: [" + dl + ", flows: -1}]",
		"negative timeout":         "targets: [" + dl + ", timeout: -5s}]",
		"negative ping rate":       "targets: [{name: a, kind: icmp, addr: 1.1.1.1, rate: -1}]",
		"negative long duration":   `targets: [{name: a, kind: http_long, url: "https://example.com/f", duration: -1m}]`,
		"negative rate cap":        `targets: [{name: a, kind: http_long, url: "https://example.com/f", rate_mbps: -3}]`,
		"negative upload timeout":  `targets: [{name: a, kind: upload, url: "https://example.com/f", timeout: -1}]`,
		"too few requests":         `targets: [{name: a, kind: http_short, url: "https://example.com/f", requests: 99}]`,
		"negative parallel":        `targets: [{name: a, kind: http_short, url: "https://example.com/f", flows: -1}]`,
		"negative request rate":    `targets: [{name: a, kind: http_short, url: "https://example.com/f", rate: -1}]`,
		"negative request timeout": `targets: [{name: a, kind: http_short, url: "https://example.com/f", timeout: -1s}]`,
		"short without a URL":      `targets: [{name: a, kind: http_short}]`,
		"negative connect timeout": "targets: [{name: a, kind: tcp_connect, addr: \"example.com:443\", timeout: -1s}]",
		"negative sample interval": "sampling: {tcp_info_interval: -100ms}",
		"negative snap length":     "capture: {snap_len: -1}",
		"snap length too short":    "capture: {snap_len: 40}",
		"snap length too long":     "capture: {snap_len: 70000}",
		"negative capture seconds": "plugins: {wan_capture: {ssh: admin@fw, interface: igb0, seconds: -5}}",
	} {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.HasPrefix(err.Error(), "config:") {
			t.Errorf("%s: error %q lacks context", name, err)
		}
	}
	// The limits themselves are allowed.
	for name, y := range map[string]string{
		"one flow":      "targets: [" + dl + ", flows: 1}]",
		"sixteen flows": "targets: [" + dl + ", flows: 16}]",
		"fewest":        `targets: [{name: a, kind: http_short, url: "https://example.com/f", requests: 100, flows: 1, rate: 5}]`,
		"most":          `targets: [{name: a, kind: http_short, url: "https://example.com/f", requests: 400, flows: 16, rate: 10}]`,
		"short snap":    "capture: {snap_len: 96}",
	} {
		if _, err := Parse([]byte(y)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestShortDefaults(t *testing.T) {
	c, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	s := c.Target("cloudflare-short")
	// An address and not a name: no lookup, and no server address that a router
	// was told to send out one line. It follows the line the router has active.
	if s == nil || s.URL != "https://1.1.1.1/cdn-cgi/trace" || s.Kind != KindHTTPShort || s.Requests != 400 || s.Flows != 10 || s.Rate != 10 || s.Timeout.D() != 5*time.Second || strings.Join(s.Families, ",") != "ipv4" {
		t.Errorf("built-in short target = %+v", s)
	}
}
