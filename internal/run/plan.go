package run

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/mm503/stallhound/internal/config"
)

// Plan is what one run will probe, in run order. Targets are copies with
// the options applied; the config is not changed.
type Plan struct {
	Downloads, Uploads, Longs, Shorts, Connects, Pings, NDT7 []*config.Target
}

// MakePlan picks the targets. With no arguments: every configured target,
// with --long, --short and --ndt7 adding those kinds. With arguments: the named
// targets and URLs, one control download unless Controls is false, the
// ping targets, which give the latency baseline, and again what --long,
// --short and --ndt7 ask for.
func MakePlan(cfg *config.Config, o Options) (Plan, error) {
	var p Plan
	picked := map[string]bool{}
	pick := func(t *config.Target) {
		if picked[t.Name] {
			return
		}
		picked[t.Name] = true
		c := *t
		c.Families = slices.Clone(t.Families)
		applyOverrides(&c, o)
		if c.Kind == config.KindNDT7 && !cfg.IPv6Enabled() {
			// The config keeps both families on this kind; the switch
			// applies to it here, with the run's own family choice.
			c.Families = slices.DeleteFunc(c.Families, func(f string) bool { return f == "ipv6" })
		}
		if len(c.Families) == 0 {
			return
		}
		switch c.Kind {
		case config.KindHTTPParallel:
			p.Downloads = append(p.Downloads, &c)
		case config.KindUpload:
			p.Uploads = append(p.Uploads, &c)
		case config.KindHTTPLong:
			p.Longs = append(p.Longs, &c)
		case config.KindHTTPShort:
			p.Shorts = append(p.Shorts, &c)
		case config.KindTCPConnect:
			p.Connects = append(p.Connects, &c)
		case config.KindICMP:
			p.Pings = append(p.Pings, &c)
		case config.KindNDT7:
			p.NDT7 = append(p.NDT7, &c)
		}
	}
	if len(o.Args) == 0 {
		for i := range cfg.Targets {
			t := &cfg.Targets[i]
			switch {
			case t.Kind == config.KindHTTPLong && !o.Long,
				t.Kind == config.KindHTTPShort && !o.Short,
				t.Kind == config.KindNDT7 && !o.NDT7,
				t.Kind == config.KindUpload && !o.Upload:
				continue
			}
			pick(t)
		}
		return p, p.check()
	}
	for _, a := range o.Args {
		if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") {
			u, err := url.Parse(a)
			if err != nil {
				return p, fmt.Errorf("%q: %w", a, err)
			}
			name := u.Hostname()
			for n := 2; picked[name] || cfg.Target(name) != nil; n++ {
				name = fmt.Sprintf("%s-%d", u.Hostname(), n)
			}
			t, err := cfg.NewURLTarget(name, a)
			if err != nil {
				return p, err
			}
			pick(&t)
			continue
		}
		t := cfg.Target(a)
		if t == nil {
			return p, fmt.Errorf("unknown target %q: run `stallhound targets` to list them, or give a URL", a)
		}
		pick(t)
	}
	if o.Controls && !slices.ContainsFunc(p.Downloads, func(t *config.Target) bool { return t.Group == config.ControlGroup }) {
		for i := range cfg.Targets {
			if t := &cfg.Targets[i]; t.Group == config.ControlGroup && t.Kind == config.KindHTTPParallel {
				pick(t)
				break
			}
		}
	}
	for i := range cfg.Targets {
		t := &cfg.Targets[i]
		switch {
		case t.Kind == config.KindICMP,
			// Asked for by flag, so they run beside named targets too.
			t.Kind == config.KindHTTPLong && o.Long,
			t.Kind == config.KindHTTPShort && o.Short,
			t.Kind == config.KindNDT7 && o.NDT7:
			pick(t)
		}
	}
	return p, p.check()
}

func applyOverrides(t *config.Target, o Options) {
	if o.Flows > 0 && t.Kind == config.KindHTTPParallel {
		t.Flows = o.Flows
	}
	if o.Size > 0 {
		switch t.Kind {
		case config.KindHTTPParallel:
			t.Range = o.Size
			// A URL that bounds the object itself, such as cloudflare's
			// __down?bytes=N, ignores Range: change its size there too.
			if u, err := url.Parse(t.URL); err == nil && u.Query().Has("bytes") {
				q := u.Query()
				q.Set("bytes", strconv.FormatInt(int64(o.Size), 10))
				u.RawQuery = q.Encode()
				t.URL = u.String()
			}
		case config.KindUpload:
			t.Size = o.Size
		}
	}
	if len(o.Families) > 0 {
		t.Families = slices.DeleteFunc(t.Families, func(f string) bool { return !slices.Contains(o.Families, f) })
	}
}

func (p Plan) check() error {
	if len(p.Downloads)+len(p.Uploads)+len(p.Shorts) == 0 {
		return fmt.Errorf("nothing to probe: no download, upload or short-request target is left")
	}
	return nil
}
