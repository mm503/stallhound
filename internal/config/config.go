// Package config loads and validates the stallhound YAML configuration.
package config

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Size is a byte count that parses "20MiB", "30GiB", "1500" and similar.
type Size int64

const (
	KiB Size = 1 << 10
	MiB Size = 1 << 20
	GiB Size = 1 << 30
)

var sizeUnits = []struct {
	suffix string
	mult   float64
}{
	{"kib", 1 << 10}, {"mib", 1 << 20}, {"gib", 1 << 30}, {"tib", 1 << 40},
	{"kb", 1e3}, {"mb", 1e6}, {"gb", 1e9}, {"tb", 1e12},
	{"k", 1 << 10}, {"m", 1 << 20}, {"g", 1 << 30}, {"b", 1},
}

// ParseSize parses a human-readable byte count.
func ParseSize(s string) (Size, error) {
	t := strings.ToLower(strings.TrimSpace(s))
	mult := 1.0
	for _, u := range sizeUnits {
		if rest, ok := strings.CutSuffix(t, u.suffix); ok {
			mult = u.mult
			t = strings.TrimSpace(rest)
			break
		}
	}
	f, err := strconv.ParseFloat(t, 64)
	if err != nil || f < 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return Size(f * mult), nil
}

func (s *Size) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseSize(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*s = v
	return nil
}

// Duration parses Go duration strings plus a "d" (day) suffix.
type Duration time.Duration

// ParseDuration parses "15m", "100ms", "7d".
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") {
		f, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(f * 24 * float64(time.Hour)), nil
	}
	return time.ParseDuration(s)
}

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if f, err := strconv.ParseFloat(n.Value, 64); err == nil {
		*d = Duration(f * float64(time.Second)) // bare numbers are seconds
		return nil
	}
	v, err := ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*d = Duration(v)
	return nil
}

func (d Duration) D() time.Duration { return time.Duration(d) }

// Probe kinds.
const (
	KindHTTPParallel = "http_parallel"
	KindHTTPLong     = "http_long"
	KindUpload       = "upload"
	KindNDT7         = "ndt7"
	KindICMP         = "icmp"
	KindTCPConnect   = "tcp_connect"
	KindHTTPShort    = "http_short"
)

// ControlGroup is the group name of the non-CDN control targets.
const ControlGroup = "control"

type Config struct {
	// BuiltinTargets adds the built-in targets (the default). A config
	// target with the same name as a built-in one replaces it.
	BuiltinTargets *bool    `yaml:"builtin_targets"`
	Sampling       Sampling `yaml:"sampling"`
	Classify       Classify `yaml:"classify"`
	Targets        []Target `yaml:"targets"`
	Capture        Capture  `yaml:"capture"`
	Context        Context  `yaml:"context"`
	DNS            DNS      `yaml:"dns"`
	Plugins        Plugins  `yaml:"plugins"`
	// ASNLookup is "cymru" (DNS lookups of edge IPs at Team Cymru) or "off".
	ASNLookup string `yaml:"asn_lookup"`
	// IPv6 false drops IPv6 from every target and keeps M-Lab tests on
	// IPv4. Default true.
	IPv6 *bool `yaml:"ipv6"`
}

// IPv6Enabled reports whether IPv6 probes may run.
func (c *Config) IPv6Enabled() bool { return c.IPv6 == nil || *c.IPv6 }

type Sampling struct {
	TCPInfoInterval Duration `yaml:"tcp_info_interval"`
}

type Classify struct {
	CrawlFraction      float64 `yaml:"crawl_fraction"`
	SlowFraction       float64 `yaml:"slow_fraction"`
	StallSeconds       float64 `yaml:"stall_seconds"`
	OOORatio           float64 `yaml:"ooo_ratio"`
	UploadRetransRatio float64 `yaml:"upload_retrans_ratio"`
}

type Target struct {
	Name     string   `yaml:"name"`
	Group    string   `yaml:"group"`
	Kind     string   `yaml:"kind"`
	URL      string   `yaml:"url"`
	Auth     string   `yaml:"auth"`
	Addr     string   `yaml:"addr"`
	Flows    int      `yaml:"flows"`
	Range    Size     `yaml:"range"`
	Size     Size     `yaml:"size"`
	Families []string `yaml:"families"`
	Timeout  Duration `yaml:"timeout"`
	Duration Duration `yaml:"duration"`
	RateMbps float64  `yaml:"rate_mbps"`
	// Rate is, per second, the ICMP packets of this target across both sizes,
	// or the requests of an http_short one across both internet lines, on
	// average: it sends them Flows at a time.
	Rate float64 `yaml:"rate"`
	// Requests is how many requests http_short makes over each line.
	Requests int `yaml:"requests"`
	// TLS forces or disables the TLS handshake for tcp_connect; by default it
	// is done on port 443.
	TLS *bool `yaml:"tls"`
	// Arg is the URL as given on the command line, for a target made from
	// one; empty for a configured target, which its name stands for.
	Arg string `yaml:"-"`
}

type Capture struct {
	Interface string `yaml:"interface"`
	// PortRange is the local port range probe connections use, so the
	// kernel filter can pick them out. Keep other software off it.
	PortRange string `yaml:"port_range"`
	SnapLen   int    `yaml:"snap_len"`
	// Window and MaxBytes bound the in-memory ring. They are not
	// configurable: one run fits in them.
	Window   Duration `yaml:"-"`
	MaxBytes Size     `yaml:"-"`
	PortLo   int      `yaml:"-"`
	PortHi   int      `yaml:"-"`
}

type Context struct {
	// Interface overrides the default-route interface.
	Interface string `yaml:"interface"`
	// WANCapacityMbps is your real bottleneck. It lets stallhound tell a
	// batch that filled your link by itself from a path fault.
	WANCapacityMbps float64 `yaml:"wan_capacity_mbps"`
}

type DNS struct {
	PublicResolver string `yaml:"public_resolver"`
}

type Plugins struct {
	WANCapture *WANCapture `yaml:"wan_capture"`
	AltPath    *AltPath    `yaml:"alt_path"`
	Optics     *Optics     `yaml:"optics"`
	Gateway    *Gateway    `yaml:"gateway"`
}

type WANCapture struct {
	SSH       string `yaml:"ssh"`
	Interface string `yaml:"interface"`
	Seconds   int    `yaml:"seconds"`
}

type Optics struct {
	Kind string `yaml:"kind"`
	URL  string `yaml:"url"`
	// RxPattern and TxPattern are regular expressions with one capture group
	// holding the reading; they default to the BGW320 page layout.
	RxPattern string `yaml:"rx_pattern"`
	TxPattern string `yaml:"tx_pattern"`
	// LowThreshold is the receive-power low alarm on the gateway's own scale.
	LowThreshold float64 `yaml:"low_threshold"`
}

// Gateway reads the firewall's gateway status over SSH. Each output line
// should hold a gateway name and a status word (online, down, loss, ...).
type Gateway struct {
	SSH     string `yaml:"ssh"`
	Command string `yaml:"command"`
}

// Default returns a configuration with every default from the spec applied
// and no targets.
func Default() *Config {
	c := &Config{}
	c.applyDefaults()
	return c
}

func (c *Config) applyDefaults() {
	def(&c.ASNLookup, "cymru")
	if c.IPv6 == nil {
		c.IPv6 = new(true)
	}
	defN(&c.Sampling.TCPInfoInterval, Duration(100*time.Millisecond))
	defN(&c.Classify.CrawlFraction, 0.10)
	defN(&c.Classify.SlowFraction, 0.50)
	defN(&c.Classify.StallSeconds, 2)
	defN(&c.Classify.OOORatio, 0.02)
	defN(&c.Classify.UploadRetransRatio, 0.01)
	def(&c.Capture.PortRange, "47000-47999")
	defN(&c.Capture.Window, Duration(15*time.Minute))
	defN(&c.Capture.MaxBytes, 256*MiB)
	defN(&c.Capture.SnapLen, 128)
	def(&c.DNS.PublicResolver, "1.1.1.1:53")
	if w := c.Plugins.WANCapture; w != nil {
		defN(&w.Seconds, 30)
	}
	if o := c.Plugins.Optics; o != nil {
		def(&o.Kind, "bgw320_http")
		def(&o.URL, "http://192.168.1.254/cgi-bin/broadbandstatistics.ha")
		def(&o.RxPattern, `(?is)rx\s*power[^0-9\-]*(-?[0-9]+(?:\.[0-9]+)?)`)
		def(&o.TxPattern, `(?is)tx\s*power[^0-9\-]*(-?[0-9]+(?:\.[0-9]+)?)`)
		defN(&o.LowThreshold, 0.5)
	}
	if g := c.Plugins.Gateway; g != nil {
		def(&g.Command, "pfSsh.php playback gatewaystatus")
	}
	for i := range c.Targets {
		c.Targets[i].applyDefaults()
	}
}

func (t *Target) applyDefaults() {
	switch t.Kind {
	case KindHTTPParallel:
		defN(&t.Flows, 8)
		defN(&t.Range, 20*MiB)
		defN(&t.Timeout, Duration(15*time.Second))
	case KindHTTPLong:
		defN(&t.Duration, Duration(60*time.Second))
		defN(&t.RateMbps, 200)
	case KindUpload:
		defN(&t.Size, 20*MiB)
		defN(&t.Timeout, Duration(30*time.Second))
	case KindNDT7:
		def(&t.Group, "mlab")
	case KindICMP:
		defN(&t.Rate, 5)
	case KindHTTPShort:
		defN(&t.Requests, 400)
		defN(&t.Flows, 10)
		defN(&t.Rate, maxShortRate)
		defN(&t.Timeout, Duration(5*time.Second))
	case KindTCPConnect:
		defN(&t.Timeout, Duration(5*time.Second))
		def(&t.Group, "service")
	}
	if len(t.Families) == 0 {
		t.Families = []string{"ipv4", "ipv6"}
	}
	def(&t.Group, "ungrouped")
}

func def(p *string, v string) {
	if *p == "" {
		*p = v
	}
}

func defN[T comparable](p *T, v T) {
	var zero T
	if *p == zero {
		*p = v
	}
}

//go:embed builtin.yaml
var builtinYAML []byte

// Builtin returns the built-in targets, with no defaults applied.
func Builtin() []Target {
	var doc struct {
		Targets []Target `yaml:"targets"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(builtinYAML))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		panic("config: builtin.yaml: " + err.Error())
	}
	return doc.Targets
}

// Parse reads user YAML, which may be empty, merges it over the built-in
// targets, applies defaults and validates the result.
func Parse(b []byte) (*Config, error) {
	if err := agentOnly(b); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	c := &Config{}
	if len(bytes.TrimSpace(b)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("config: %w", err)
		}
	}
	if c.BuiltinTargets == nil || *c.BuiltinTargets {
		c.Targets = mergeTargets(Builtin(), c.Targets)
	}
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return c, nil
}

// mergeTargets returns the built-ins, any of them replaced by a user target
// of the same name, followed by the user's other targets.
func mergeTargets(builtin, user []Target) []Target {
	out := slices.Clone(builtin)
	at := map[string]int{}
	for i, t := range out {
		at[t.Name] = i
	}
	for _, t := range user {
		if i, ok := at[t.Name]; ok {
			out[i] = t
			continue
		}
		out = append(out, t)
	}
	return out
}

// agentKeys are settings of the old background agent. They are refused by
// name, so an old config file gets a clear message, not "field not found".
var agentKeys = map[string][]string{
	"":        {"host_label", "listen", "data_dir", "budget", "retention", "peers"},
	"capture": {"enabled", "window", "tail", "max_bytes", "zip"},
	"context": {"every"},
	"targets": {"every", "jitter"},
}

func agentOnly(b []byte) error {
	var doc map[string]any
	if err := yaml.Unmarshal(b, &doc); err != nil || doc == nil {
		return nil // the strict decoder reports syntax errors
	}
	bad := func(key string) error {
		return fmt.Errorf("%s is a setting of the old background agent; remove it", key)
	}
	for _, k := range agentKeys[""] {
		if _, ok := doc[k]; ok {
			return bad(k)
		}
	}
	for _, sec := range []string{"capture", "context"} {
		if m, ok := doc[sec].(map[string]any); ok {
			for _, k := range agentKeys[sec] {
				if _, ok := m[k]; ok {
					return bad(sec + "." + k)
				}
			}
		}
	}
	if ts, ok := doc["targets"].([]any); ok {
		for _, t := range ts {
			m, ok := t.(map[string]any)
			if !ok {
				continue
			}
			for _, k := range agentKeys["targets"] {
				if _, ok := m[k]; ok {
					return bad(fmt.Sprintf("targets[%v].%s", m["name"], k))
				}
			}
		}
	}
	return nil
}

func (c *Config) validate() error {
	if len(c.Targets) == 0 {
		return fmt.Errorf("no targets: builtin_targets is false and the config file lists none")
	}
	lo, hi, err := parsePortRange(c.Capture.PortRange)
	if err != nil {
		return err
	}
	c.Capture.PortLo, c.Capture.PortHi = lo, hi
	if a := c.Plugins.AltPath; a != nil {
		if err := a.check(); err != nil {
			return err
		}
	}
	if d := c.Sampling.TCPInfoInterval; d <= 0 {
		return fmt.Errorf("sampling.tcp_info_interval %s: must be above zero", d.D())
	}
	// The packet parser needs the link, IP and TCP headers; the ring stores
	// each packet's length in 16 bits.
	if n := c.Capture.SnapLen; n < minSnapLen || n > maxSnapLen {
		return fmt.Errorf("capture.snap_len %d: must be between %d and %d", n, minSnapLen, maxSnapLen)
	}
	if w := c.Plugins.WANCapture; w != nil && w.Seconds < 1 {
		return fmt.Errorf("plugins.wan_capture.seconds %d: must be at least 1", w.Seconds)
	}
	seen := map[string]bool{}
	for i := range c.Targets {
		t := &c.Targets[i]
		if t.Name == "" {
			return fmt.Errorf("target %d has no name", i+1)
		}
		if seen[t.Name] {
			return fmt.Errorf("duplicate target name %q", t.Name)
		}
		seen[t.Name] = true
		switch t.Kind {
		case KindHTTPParallel, KindHTTPLong, KindUpload, KindHTTPShort:
			if !strings.HasPrefix(t.URL, "http://") && !strings.HasPrefix(t.URL, "https://") {
				return fmt.Errorf("target %s: url must be http or https", t.Name)
			}
		case KindICMP, KindTCPConnect:
			if t.Addr == "" {
				return fmt.Errorf("target %s: addr is required", t.Name)
			}
			if t.Kind == KindTCPConnect {
				if _, _, err := net.SplitHostPort(t.Addr); err != nil {
					return fmt.Errorf("target %s: addr must be host:port", t.Name)
				}
			}
		case KindNDT7:
		default:
			return fmt.Errorf("target %s: unknown kind %q", t.Name, t.Kind)
		}
		for _, f := range t.Families {
			if f != "ipv4" && f != "ipv6" {
				return fmt.Errorf("target %s: unknown family %q", t.Name, f)
			}
		}
		if !c.IPv6Enabled() && t.Kind != KindNDT7 { // ndt7 picks its own family
			t.Families = slices.DeleteFunc(t.Families, func(f string) bool { return f == "ipv6" })
			if len(t.Families) == 0 {
				return fmt.Errorf("target %s: families lists only ipv6, but ipv6 is off", t.Name)
			}
		}
		if err := t.checkRanges(); err != nil {
			return fmt.Errorf("target %s: %w", t.Name, err)
		}
		if err := c.Plugins.AltPath.refuseReserved(t); err != nil {
			return fmt.Errorf("target %s: %w", t.Name, err)
		}
		if t.Auth != "" && t.Auth != "ghcr_anonymous" {
			return fmt.Errorf("target %s: unknown auth %q", t.Name, t.Auth)
		}
		if v := t.RateLimitViolation(); v != "" {
			return fmt.Errorf("target %s: %s", t.Name, v)
		}
	}
	return nil
}

// Bounds of capture.snap_len.
const (
	minSnapLen = 96
	maxSnapLen = 65535
)

// Bounds of http_short's requests.
const (
	minShortRequests = 100
	maxShortRequests = 400
	maxShortRate     = 10 // a second, on average
)

// maxFlows is how many connections may open at once.
const maxFlows = 16

// checkRanges refuses counts, rates and durations that are zero or less
// once the defaults are in: the probes use them as slice lengths, deadlines
// and intervals. The upper limits are in RateLimitViolation.
func (t *Target) checkRanges() error {
	positive := func(key string, d Duration) error {
		if d <= 0 {
			return fmt.Errorf("%s %s: must be above zero", key, d.D())
		}
		return nil
	}
	switch t.Kind {
	case KindHTTPParallel:
		if t.Flows < 1 {
			return fmt.Errorf("flows %d: must be between 1 and %d", t.Flows, maxFlows)
		}
		return positive("timeout", t.Timeout)
	case KindHTTPLong:
		if t.RateMbps <= 0 {
			return fmt.Errorf("rate_mbps %g: must be above zero", t.RateMbps)
		}
		return positive("duration", t.Duration)
	case KindUpload, KindTCPConnect:
		return positive("timeout", t.Timeout)
	case KindHTTPShort:
		// Fewer cannot tell a few percent of slow requests from none.
		if t.Requests < minShortRequests {
			return fmt.Errorf("requests %d: must be between %d and %d", t.Requests, minShortRequests, maxShortRequests)
		}
		if t.Flows < 1 {
			return fmt.Errorf("flows %d: must be between 1 and %d", t.Flows, maxFlows)
		}
		if t.Rate <= 0 {
			return fmt.Errorf("rate %g: must be above zero, and at most %d per second", t.Rate, maxShortRate)
		}
		return positive("timeout", t.Timeout)
	case KindICMP:
		if t.Rate <= 0 {
			return fmt.Errorf("rate %g: must be above zero, and at most 5 per second", t.Rate)
		}
	}
	return nil
}

// RateLimitViolation reports why a target would break the false-positive
// rules in the failure pattern catalog: rate-limited SYN and ICMP bursts
// read as loss that does not exist. Empty means it is safe.
func (t *Target) RateLimitViolation() string {
	switch t.Kind {
	case KindICMP:
		if t.Rate > 5 {
			return fmt.Sprintf("icmp rate %.1f/s exceeds 5/s; resolvers and CDNs rate-limit faster probes", t.Rate)
		}
	case KindHTTPShort:
		if t.Rate > maxShortRate {
			return fmt.Sprintf("%.1f requests/s exceeds %d/s; content networks rate-limit faster probes", t.Rate, maxShortRate)
		}
		if t.Flows > maxFlows {
			return fmt.Sprintf("%d requests at once exceeds %d; connection bursts trip SYN rate limits", t.Flows, maxFlows)
		}
		if t.Requests > maxShortRequests {
			return fmt.Sprintf("%d requests exceeds %d per line; servers limit how often one address may ask", t.Requests, maxShortRequests)
		}
	case KindHTTPParallel:
		if t.Flows > maxFlows {
			return fmt.Sprintf("%d flows per batch exceeds %d; connection bursts trip SYN rate limits", t.Flows, maxFlows)
		}
	}
	return ""
}

func parsePortRange(s string) (int, int, error) {
	a, b, ok := strings.Cut(s, "-")
	lo, e1 := strconv.Atoi(strings.TrimSpace(a))
	hi, e2 := strconv.Atoi(strings.TrimSpace(b))
	if !ok || e1 != nil || e2 != nil || lo < 1024 || hi > 65535 || hi-lo < 63 {
		return 0, 0, fmt.Errorf("capture.port_range %q: want LO-HI within 1024-65535 spanning at least 64 ports", s)
	}
	return lo, hi, nil
}

// Target returns the named target.
func (c *Config) Target(name string) *Target {
	for i := range c.Targets {
		if c.Targets[i].Name == name {
			return &c.Targets[i]
		}
	}
	return nil
}

// NewURLTarget makes an ad-hoc http_parallel target in group "adhoc", with
// the usual defaults, for a URL given on the command line.
func (c *Config) NewURLTarget(name, url string) (Target, error) {
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return Target{}, fmt.Errorf("%q is not an http or https URL", url)
	}
	t := Target{Name: name, Group: "adhoc", Kind: KindHTTPParallel, URL: url, Arg: url}
	t.applyDefaults()
	if err := c.Plugins.AltPath.refuseReserved(&t); err != nil {
		return Target{}, err
	}
	if !c.IPv6Enabled() {
		t.Families = []string{"ipv4"}
	}
	return t, nil
}
