// Package config loads and validates the stallhound YAML configuration.
package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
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
)

// ControlGroup is the group name of the non-CDN control targets.
const ControlGroup = "control"

type Config struct {
	HostLabel string `yaml:"host_label"`
	Listen    string `yaml:"listen"`
	DataDir   string `yaml:"data_dir"`

	Budget    Budget    `yaml:"budget"`
	Sampling  Sampling  `yaml:"sampling"`
	Classify  Classify  `yaml:"classify"`
	Targets   []Target  `yaml:"targets"`
	Capture   Capture   `yaml:"capture"`
	Context   Context   `yaml:"context"`
	DNS       DNS       `yaml:"dns"`
	Retention Retention `yaml:"retention"`
	Plugins   Plugins   `yaml:"plugins"`
	// Peers are other stallhound hosts (http://host:9799) whose results rule
	// host faults in or out (pattern 13).
	Peers []string `yaml:"peers"`
	// ASNLookup is "cymru" (DNS lookups of edge IPs at Team Cymru) or "off".
	ASNLookup string `yaml:"asn_lookup"`
	// IPv6 false drops IPv6 from every target and keeps M-Lab tests on
	// IPv4. Default true.
	IPv6 *bool `yaml:"ipv6"`
}

// IPv6Enabled reports whether IPv6 probes may run.
func (c *Config) IPv6Enabled() bool { return c.IPv6 == nil || *c.IPv6 }

type Budget struct {
	DailyBytes Size   `yaml:"daily_bytes"`
	QuietHours string `yaml:"quiet_hours"`
}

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
	Every    Duration `yaml:"every"`
	Jitter   Duration `yaml:"jitter"`
	Timeout  Duration `yaml:"timeout"`
	Duration Duration `yaml:"duration"`
	RateMbps float64  `yaml:"rate_mbps"`
	// Rate is ICMP packets per second for this target, across both sizes.
	Rate float64 `yaml:"rate"`
	// TLS forces or disables the TLS handshake for tcp_connect; by default it
	// is done on port 443.
	TLS *bool `yaml:"tls"`
}

type Capture struct {
	Enabled   *bool  `yaml:"enabled"`
	Interface string `yaml:"interface"`
	// PortRange is the local source-port range reserved for probe
	// connections; the capture filter matches on it.
	PortRange string   `yaml:"port_range"`
	Window    Duration `yaml:"window"`
	Tail      Duration `yaml:"tail"`
	MaxBytes  Size     `yaml:"max_bytes"`
	SnapLen   int      `yaml:"snap_len"`
	Zip       bool     `yaml:"zip"` // zip each finished bundle
	PortLo    int      `yaml:"-"`
	PortHi    int      `yaml:"-"`
}

type Context struct {
	Interface       string   `yaml:"interface"`
	WANCapacityMbps float64  `yaml:"wan_capacity_mbps"`
	Every           Duration `yaml:"every"`
}

type DNS struct {
	PublicResolver string `yaml:"public_resolver"`
}

type Retention struct {
	RecordsDays   int  `yaml:"records_days"`
	EvidenceDays  int  `yaml:"evidence_days"`
	EvidenceBytes Size `yaml:"evidence_bytes"`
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

type AltPath struct {
	SourceIP string `yaml:"source_ip"`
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
	if c.HostLabel == "" {
		c.HostLabel, _ = os.Hostname()
	}
	def(&c.Listen, ":9799")
	def(&c.DataDir, "/var/lib/stallhound")
	def(&c.ASNLookup, "cymru")
	if c.IPv6 == nil {
		c.IPv6 = new(true)
	}
	defN(&c.Budget.DailyBytes, 30*GiB)
	defN(&c.Sampling.TCPInfoInterval, Duration(100*time.Millisecond))
	defN(&c.Classify.CrawlFraction, 0.10)
	defN(&c.Classify.SlowFraction, 0.50)
	defN(&c.Classify.StallSeconds, 2)
	defN(&c.Classify.OOORatio, 0.02)
	defN(&c.Classify.UploadRetransRatio, 0.01)
	def(&c.Capture.PortRange, "47000-47999")
	defN(&c.Capture.Window, Duration(60*time.Second))
	defN(&c.Capture.Tail, Duration(30*time.Second))
	defN(&c.Capture.MaxBytes, 64*MiB)
	defN(&c.Capture.SnapLen, 128)
	defN(&c.Context.Every, Duration(60*time.Second))
	def(&c.DNS.PublicResolver, "1.1.1.1:53")
	defN(&c.Retention.RecordsDays, 90)
	defN(&c.Retention.EvidenceDays, 30)
	defN(&c.Retention.EvidenceBytes, 2*GiB)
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
		defN(&t.Every, Duration(15*time.Minute))
		defN(&t.Jitter, Duration(2*time.Minute))
		defN(&t.Timeout, Duration(15*time.Second))
	case KindHTTPLong:
		defN(&t.Every, Duration(30*time.Minute))
		defN(&t.Jitter, Duration(2*time.Minute))
		defN(&t.Duration, Duration(60*time.Second))
		defN(&t.RateMbps, 200)
	case KindUpload:
		defN(&t.Every, Duration(30*time.Minute))
		defN(&t.Jitter, Duration(2*time.Minute))
		defN(&t.Size, 20*MiB)
		defN(&t.Timeout, Duration(30*time.Second))
	case KindNDT7:
		defN(&t.Every, Duration(2*time.Hour))
		defN(&t.Jitter, Duration(5*time.Minute))
		def(&t.Group, "mlab")
	case KindICMP:
		defN(&t.Rate, 5)
	case KindTCPConnect:
		defN(&t.Every, Duration(10*time.Second))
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

// Load reads, defaults and validates a configuration file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse is Load for in-memory YAML.
func Parse(b []byte) (*Config, error) {
	c := &Config{}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return c, nil
}

func (c *Config) validate() error {
	if len(c.Targets) == 0 {
		return fmt.Errorf("no targets configured")
	}
	if _, _, err := ParseQuietHours(c.Budget.QuietHours); err != nil {
		return err
	}
	lo, hi, err := parsePortRange(c.Capture.PortRange)
	if err != nil {
		return err
	}
	c.Capture.PortLo, c.Capture.PortHi = lo, hi
	if a := c.Plugins.AltPath; a != nil && net.ParseIP(a.SourceIP) == nil {
		return fmt.Errorf("plugins.alt_path.source_ip %q is not an IP address", a.SourceIP)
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
		case KindHTTPParallel, KindHTTPLong, KindUpload:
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
		if t.Auth != "" && t.Auth != "ghcr_anonymous" {
			return fmt.Errorf("target %s: unknown auth %q", t.Name, t.Auth)
		}
	}
	return nil
}

// RateLimitViolation reports why a target's schedule would break the
// false-positive rules in the failure pattern catalog (rate-limited SYN and
// ICMP bursts read as loss that does not exist). Empty means it is safe.
func (t *Target) RateLimitViolation() string {
	switch t.Kind {
	case KindICMP:
		if t.Rate > 5 {
			return fmt.Sprintf("icmp rate %.1f/s exceeds 5/s; resolvers and CDNs rate-limit faster probes", t.Rate)
		}
	case KindTCPConnect:
		if t.Every.D() < 10*time.Second {
			return fmt.Sprintf("tcp_connect every %s is faster than 1 per 10 s", t.Every.D())
		}
	case KindHTTPParallel:
		if t.Flows > 16 {
			return fmt.Sprintf("%d flows per batch exceeds 16; connection bursts trip SYN rate limits", t.Flows)
		}
		if t.Every.D() < 5*time.Minute {
			return fmt.Sprintf("batch every %s is faster than 5 min", t.Every.D())
		}
	case KindHTTPLong, KindUpload:
		if t.Every.D() < 5*time.Minute {
			return fmt.Sprintf("every %s is faster than 5 min", t.Every.D())
		}
	case KindNDT7:
		if t.Every.D() < 30*time.Minute {
			return fmt.Sprintf("ndt7 every %s is faster than 30 min", t.Every.D())
		}
	}
	return ""
}

// ParseQuietHours parses "19:00-22:00" into minutes after midnight. An empty
// string yields (-1, -1).
func ParseQuietHours(s string) (from, to int, err error) {
	if strings.TrimSpace(s) == "" {
		return -1, -1, nil
	}
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		return 0, 0, fmt.Errorf("quiet_hours %q: want HH:MM-HH:MM", s)
	}
	pt := func(v string) (int, error) {
		t, err := time.Parse("15:04", strings.TrimSpace(v))
		if err != nil {
			return 0, fmt.Errorf("quiet_hours %q: want HH:MM-HH:MM", s)
		}
		return t.Hour()*60 + t.Minute(), nil
	}
	if from, err = pt(a); err != nil {
		return
	}
	to, err = pt(b)
	return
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

// Paths under the data directory.
func (c *Config) RecordsDir() string  { return filepath.Join(c.DataDir, "records") }
func (c *Config) EvidenceDir() string { return filepath.Join(c.DataDir, "evidence") }
func (c *Config) StateDir() string    { return filepath.Join(c.DataDir, "state") }

// Target returns the named target.
func (c *Config) Target(name string) *Target {
	for i := range c.Targets {
		if c.Targets[i].Name == name {
			return &c.Targets[i]
		}
	}
	return nil
}
