package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestExampleConfig(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if c.Budget.DailyBytes != 30*GiB || c.Sampling.TCPInfoInterval.D() != 100*time.Millisecond {
		t.Errorf("budget = %d, interval = %s", c.Budget.DailyBytes, c.Sampling.TCPInfoInterval.D())
	}
	d := c.Target("debian-fastly")
	if d == nil || d.Flows != 8 || d.Range != 20*MiB || d.Every.D() != 15*time.Minute || d.Timeout.D() != 15*time.Second {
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
	c, err := Parse([]byte(`
targets:
  - {name: fast-ping, kind: icmp, addr: 1.1.1.1, rate: 50}
  - {name: syn-burst, kind: tcp_connect, addr: "github.com:22", every: 1s}
  - {name: wide, kind: http_parallel, url: "https://example.com/f", flows: 64}
  - {name: fine, kind: http_parallel, url: "https://example.com/f"}
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fast-ping", "syn-burst", "wide"} {
		if c.Target(name).RateLimitViolation() == "" {
			t.Errorf("%s should be refused", name)
		}
	}
	if v := c.Target("fine").RateLimitViolation(); v != "" {
		t.Errorf("fine refused: %s", v)
	}
}

func TestRejectsBadConfig(t *testing.T) {
	for name, y := range map[string]string{
		"no targets":    "host_label: x",
		"unknown field": "targets: [{name: a, kind: icmp, addr: 1.1.1.1}]\nbogus: 1",
		"unknown kind":  "targets: [{name: a, kind: smtp}]",
		"duplicate":     "targets: [{name: a, kind: icmp, addr: 1.1.1.1}, {name: a, kind: icmp, addr: 1.0.0.1}]",
		"quiet hours":   "budget: {quiet_hours: evening}\ntargets: [{name: a, kind: icmp, addr: 1.1.1.1}]",
	} {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.HasPrefix(err.Error(), "config:") {
			t.Errorf("%s: error %q lacks context", name, err)
		}
	}
}
