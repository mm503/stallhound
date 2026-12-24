package run

import (
	"strings"
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/config"
)

func builtins(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func names(ts []*config.Target) string {
	var n []string
	for _, t := range ts {
		n = append(n, t.Name)
	}
	return strings.Join(n, ",")
}

func TestPlanDefault(t *testing.T) {
	p, err := MakePlan(builtins(t), DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if got := names(p.Downloads); got != "debian-fastly,cloudflare-down,leaseweb-dal,clouvider-dal,hetzner-ash" {
		t.Errorf("downloads = %s", got)
	}
	if names(p.Uploads) != "cloudflare-up" || names(p.Connects) != "github-ssh,ghcr-tls" ||
		names(p.Pings) != "icmp-cloudflare,icmp-github" || len(p.Longs) != 0 || len(p.Shorts) != 0 || len(p.NDT7) != 0 {
		t.Errorf("plan = %+v", p)
	}
}

func TestPlanURLAddsOneControl(t *testing.T) {
	o := DefaultOptions()
	o.Args = []string{"https://example.com/big.bin"}
	p, err := MakePlan(builtins(t), o)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(p.Downloads); got != "example.com,leaseweb-dal" {
		t.Errorf("downloads = %s, want the URL and one control", got)
	}
	if p.Downloads[0].Group != "adhoc" || p.Downloads[0].Flows != 8 {
		t.Errorf("ad-hoc target = %+v", p.Downloads[0])
	}
	if len(p.Uploads) != 0 || len(p.Connects) != 0 || len(p.Pings) != 2 {
		t.Errorf("a named run probes only what was named, plus pings: %+v", p)
	}
	o.Controls = false
	p, _ = MakePlan(builtins(t), o)
	if names(p.Downloads) != "example.com" {
		t.Errorf("--no-controls: downloads = %s", names(p.Downloads))
	}
}

func TestPlanOverridesDoNotTouchConfig(t *testing.T) {
	cfg := builtins(t)
	o := DefaultOptions()
	o.Flows, o.Size, o.Families = 4, 5*config.MiB, []string{"ipv4"}
	p, err := MakePlan(cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	d := p.Downloads[0]
	if d.Flows != 4 || d.Range != 5*config.MiB || strings.Join(d.Families, ",") != "ipv4" {
		t.Errorf("overrides not applied: %+v", d)
	}
	if cfg.Target("debian-fastly").Flows != 8 {
		t.Error("MakePlan changed the config's target")
	}
}

func TestPlanUnknownName(t *testing.T) {
	o := DefaultOptions()
	o.Args = []string{"nope"}
	if _, err := MakePlan(builtins(t), o); err == nil || !strings.Contains(err.Error(), "stallhound targets") {
		t.Errorf("err = %v", err)
	}
}

func TestOptionsValidate(t *testing.T) {
	for name, mod := range map[string]func(*Options){
		"flows":           func(o *Options) { o.Flows = 17 },
		"negative flows":  func(o *Options) { o.Flows = -1 },
		"negative size":   func(o *Options) { o.Size = -1 },
		"negative repeat": func(o *Options) { o.Repeat = -2 },
		"repeat":          func(o *Options) { o.Repeat = 0 },
		"every":           func(o *Options) { o.Repeat, o.Every = 3, 5*time.Second },
	} {
		o := DefaultOptions()
		mod(&o)
		if o.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := DefaultOptions().Validate(); err != nil {
		t.Errorf("defaults refused: %v", err)
	}
}

// cloudflare's __down ignores Range: its size is the bytes= parameter, so
// --size must change that too.
func TestPlanSizeRewritesBytesParameter(t *testing.T) {
	o := DefaultOptions()
	o.Size = 5 * config.MiB
	p, err := MakePlan(builtins(t), o)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range p.Downloads {
		if d.Name != "cloudflare-down" {
			continue
		}
		if d.URL != "https://speed.cloudflare.com/__down?bytes=5242880" || d.Range != 5*config.MiB {
			t.Errorf("cloudflare-down: URL %s, range %d", d.URL, d.Range)
		}
		return
	}
	t.Fatal("cloudflare-down not in the plan")
}

// --long and --ndt7 are asked for by name, so they apply to a run of named
// targets as they do to a full one.
func TestPlanNamedTargetsKeepLongAndNDT7(t *testing.T) {
	o := DefaultOptions()
	o.Args = []string{"debian-fastly"}
	o.Long, o.Short, o.NDT7 = true, true, true
	p, err := MakePlan(builtins(t), o)
	if err != nil {
		t.Fatal(err)
	}
	if names(p.Longs) != "leaseweb-long" || names(p.Shorts) != "cloudflare-short" || names(p.NDT7) != "mlab" {
		t.Errorf("longs = %q, shorts = %q, ndt7 = %q; want leaseweb-long, cloudflare-short and mlab", names(p.Longs), names(p.Shorts), names(p.NDT7))
	}
	if names(p.Uploads) != "" || names(p.Connects) != "" {
		t.Errorf("a named run gained uploads %q or connects %q", names(p.Uploads), names(p.Connects))
	}
	o.Long, o.Short, o.NDT7 = false, false, false
	if p, _ = MakePlan(builtins(t), o); len(p.Longs)+len(p.Shorts)+len(p.NDT7) != 0 {
		t.Errorf("without the flags: longs %q, shorts %q, ndt7 %q", names(p.Longs), names(p.Shorts), names(p.NDT7))
	}
}

// The M-Lab test follows the family chosen for the run, not only the
// config's IPv6 switch.
func TestPlanNDT7FollowsTheFamilyChoice(t *testing.T) {
	for _, tc := range []struct{ fams, want string }{{"", "ipv4,ipv6"}, {"ipv4", "ipv4"}, {"ipv6", "ipv6"}} {
		o := DefaultOptions()
		o.NDT7 = true
		if tc.fams != "" {
			o.Families = []string{tc.fams}
		}
		p, err := MakePlan(builtins(t), o)
		if err != nil || len(p.NDT7) != 1 {
			t.Fatalf("families %q: %v, %d NDT targets", tc.fams, err, len(p.NDT7))
		}
		if got := strings.Join(p.NDT7[0].Families, ","); got != tc.want {
			t.Errorf("families %q: the M-Lab test runs over %q, want %q", tc.fams, got, tc.want)
		}
	}
	// With IPv6 off in the config, an IPv6-only run has no M-Lab test.
	cfg, err := config.Parse([]byte("ipv6: false"))
	if err != nil {
		t.Fatal(err)
	}
	o := DefaultOptions()
	o.NDT7 = true
	p, err := MakePlan(cfg, o)
	if err != nil || len(p.NDT7) != 1 || strings.Join(p.NDT7[0].Families, ",") != "ipv4" {
		t.Errorf("ipv6 off: %v, NDT targets %+v; want one over IPv4", err, p.NDT7)
	}
}
