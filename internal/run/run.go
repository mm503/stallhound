package run

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/evidence"
	"github.com/mm503/stallhound/internal/plugins"
	"github.com/mm503/stallhound/internal/probe"
)

const (
	idlePingWindow = 3 * time.Second
	traceRounds    = 10
)

// Runner carries out one check.
type Runner struct {
	Cfg        *config.Config
	Env        *probe.Env
	Cap        *evidence.Capturer // nil when capture is unavailable
	CapErr     string             // why Cap is nil
	Privs      probe.Privileges
	Link       probe.Link
	ConfigPath string
	Opts       Options
	Sink       Sink
}

// runState accumulates one run's results; its methods are safe for
// concurrent use.
type runState struct {
	r       *Runner
	mu      sync.Mutex
	rep     *Report
	batches []assess.Batch
	pings   []assess.Ping
	idleRTT map[string]*float64 // ping target -> idle 56-byte RTT
}

func (s *runState) emit(e Event) {
	if s.r.Sink != nil {
		s.r.Sink.Event(e)
	}
}

func (s *runState) skip(what, why string) {
	s.mu.Lock()
	s.rep.Skipped = append(s.rep.Skipped, Skipped{what, why})
	s.mu.Unlock()
	s.emit(Skipped{what, why})
}

func (s *runState) note(format string, a ...any) {
	text := fmt.Sprintf(format, a...)
	s.mu.Lock()
	s.rep.Notes = append(s.rep.Notes, text)
	s.mu.Unlock()
	s.emit(Note{text})
}

// Run carries out the plan. When ctx ends it stops starting work, drops the
// batch it cut short, and assesses what finished.
func (r *Runner) Run(ctx context.Context, p Plan) *Report {
	start := time.Now()
	st := &runState{r: r, idleRTT: map[string]*float64{},
		rep: &Report{Link: r.Link, ConfigPath: r.ConfigPath, Options: r.Opts, Pings: map[string]*PingSummary{}}}

	st.emit(Phase{"pre-flight"})
	if r.Cap == nil {
		st.skip("packet capture", r.CapErr)
	}
	if !r.Privs.ICMP {
		st.skip("ping checks", r.Privs.ICMPWhy)
	}
	if !r.Privs.Raw {
		st.skip("traceroute", "needs root: run with sudo")
	}
	if r.Link.Kind == probe.LinkWiFi {
		st.note("%s is Wi-Fi: results include your Wi-Fi link", r.Link.Iface)
	}
	p = r.validate(ctx, st, p)
	gw0 := r.gateway(ctx)
	opticsRx, opticsLow := r.optics(ctx)
	r.idlePings(ctx, st, p.Pings)

	st.emit(Phase{"downloads"})
	r.downloads(ctx, st, p)
	if len(p.Uploads)+len(p.Longs) > 0 && ctx.Err() == nil {
		st.emit(Phase{"upload"})
		for _, t := range p.Uploads {
			r.eachFamily(ctx, st, t, p.Pings, func(ctx context.Context, fam string) *probe.Batch { return r.Env.RunUpload(ctx, t, fam) })
		}
		for _, t := range p.Longs {
			r.eachFamily(ctx, st, t, p.Pings, func(ctx context.Context, fam string) *probe.Batch { return r.Env.RunLong(ctx, t, fam) })
		}
	}
	for _, t := range p.NDT7 {
		if ctx.Err() != nil {
			break
		}
		if _, obs := r.Env.RunNDT7(ctx, t); obs != nil && obs.NDT != nil {
			n := obs.NDT
			st.note("M-Lab NDT (%s): download %.0f Mbps, upload %.0f Mbps", n.Server, n.DownloadMbps, n.UploadMbps)
		}
	}
	if r.Opts.FollowUps && ctx.Err() == nil {
		r.followUps(ctx, st)
	}
	if r.Opts.Pcap != "" {
		r.savePcap(st)
	}
	failover := false
	if gw0 != nil {
		if gw1 := r.gateway(ctx); gw1 != nil && !maps.Equal(gw0, gw1) {
			failover = true
			st.note("the firewall's gateway status changed during the run")
		}
	}

	rep := st.rep
	rep.Result = assess.Assess(assess.Run{Batches: st.batches, Connects: rep.Connects, Pings: st.pings,
		Retests: rep.Retests, Captures: rep.Captures, OpticsRx: opticsRx, OpticsLow: opticsLow, Failover: failover},
		r.Cfg.Classify)
	rep.Next = nextSteps(rep, r.Cap != nil)
	rep.Bytes = r.Env.Budget.Used()
	rep.Elapsed = time.Since(start)
	rep.Interrupted = ctx.Err() != nil
	return rep
}

// validate drops targets and families that cannot be probed, saying why.
func (r *Runner) validate(ctx context.Context, st *runState, p Plan) Plan {
	check := func(ts []*config.Target) []*config.Target {
		fams := make([][]string, len(ts))
		var wg sync.WaitGroup
		for i, t := range ts {
			wg.Go(func() {
				for _, f := range t.Families {
					err := r.Env.Validate(ctx, t, f)
					var nf *probe.ErrNoFamily
					switch {
					case err == nil:
						fams[i] = append(fams[i], f)
					case errors.As(err, &nf):
						st.note("%s has no %s route or address; skipping %s for it", t.Name, famName(f), famName(f))
					default:
						st.skip(fmt.Sprintf("%s (%s)", t.Name, famName(f)), err.Error())
					}
				}
			})
		}
		wg.Wait()
		var kept []*config.Target
		for i, t := range ts {
			if len(fams[i]) > 0 {
				t.Families = fams[i]
				kept = append(kept, t)
			}
		}
		return kept
	}
	p.Downloads, p.Uploads, p.Longs = check(p.Downloads), check(p.Uploads), check(p.Longs)
	return p
}

func famName(f string) string {
	if f == "ipv6" {
		return "IPv6"
	}
	return "IPv4"
}

// downloads runs every download target and family, Repeat times, keeping
// repeats of one target Every apart. The connect checks run alongside the
// first batch, so they see the link under load.
func (r *Runner) downloads(ctx context.Context, st *runState, p Plan) {
	var connects sync.WaitGroup
	first := true
	last := map[string]time.Time{}
	for round := 1; round <= r.Opts.Repeat && ctx.Err() == nil; round++ {
		for _, t := range p.Downloads {
			for _, fam := range t.Families {
				if ctx.Err() != nil {
					break
				}
				key := t.Name + "/" + fam
				if prev, ok := last[key]; ok {
					sleepCtx(ctx, r.Opts.Every-time.Since(prev))
				}
				last[key] = time.Now()
				if first {
					first = false
					for _, c := range p.Connects {
						for _, cf := range c.Families {
							connects.Go(func() {
								rec := r.Env.RunConnect(ctx, c, cf)
								st.mu.Lock()
								st.rep.Connects = append(st.rep.Connects, rec)
								st.mu.Unlock()
							})
						}
					}
				}
				r.oneBatch(ctx, st, t, fam, p.Pings, func(ctx context.Context) *probe.Batch {
					return r.Env.RunParallel(ctx, t, fam, probe.BatchOpts{})
				})
			}
		}
	}
	connects.Wait()
}

func (r *Runner) eachFamily(ctx context.Context, st *runState, t *config.Target, pings []*config.Target, run func(context.Context, string) *probe.Batch) {
	for _, fam := range t.Families {
		if ctx.Err() != nil {
			return
		}
		r.oneBatch(ctx, st, t, fam, pings, func(ctx context.Context) *probe.Batch { return run(ctx, fam) })
	}
}

// oneBatch runs a batch with a ping alongside it, and records both.
func (r *Runner) oneBatch(ctx context.Context, st *runState, t *config.Target, fam string, pings []*config.Target, run func(context.Context) *probe.Batch) {
	if code, ok := r.Env.Budget.Refused(t.Name); ok {
		st.note("%s refused an earlier request with HTTP %d; skipped for the rest of this run", t.Name, code)
		return
	}
	pt := pingFor(t.Group, pings)
	var (
		res []probe.ICMPResult
		wg  sync.WaitGroup
	)
	pctx, stop := context.WithCancel(ctx)
	if pt != nil && r.Privs.ICMP {
		wg.Go(func() { res, _ = r.Env.ICMPWindow(pctx, pt, pt.Families[0], 5*time.Minute) })
	}
	b := run(ctx)
	stop()
	wg.Wait()
	if b == nil || ctx.Err() != nil {
		return // cut short by Ctrl-C: says nothing about the path
	}
	ps, inflation := st.addPings(pt, res, true)
	st.mu.Lock()
	st.rep.Batches = append(st.rep.Batches, b)
	if ps != nil {
		st.rep.Pings[b.ID] = ps
	}
	if b.Refused == 0 { // a refused batch says nothing about the path
		st.batches = append(st.batches, assess.Batch{Conns: b.Conns, InflationMs: inflation})
	}
	st.mu.Unlock()
	st.emit(BatchDone{Batch: b, Ping: ps})
	if b.Refused != 0 {
		st.note("%s refused a batch with HTTP %d; that batch is not counted", t.Name, b.Refused)
	}
}

// pingFor picks the ping target of the same group, else the first one.
func pingFor(group string, pings []*config.Target) *config.Target {
	for _, p := range pings {
		if p.Group == group {
			return p
		}
	}
	if len(pings) > 0 {
		return pings[0]
	}
	return nil
}

func (r *Runner) idlePings(ctx context.Context, st *runState, pings []*config.Target) {
	if !r.Privs.ICMP {
		return
	}
	var wg sync.WaitGroup
	for _, t := range pings {
		wg.Go(func() {
			res, err := r.Env.ICMPWindow(ctx, t, t.Families[0], idlePingWindow)
			if err != nil {
				st.skip("ping "+t.Name, err.Error())
				return
			}
			st.addPings(t, res, false)
		})
	}
	wg.Wait()
}

// addPings records ping results for the assessment. For a loaded series it
// returns the summary and the RTT rise over the idle baseline.
func (s *runState) addPings(t *config.Target, res []probe.ICMPResult, loaded bool) (*PingSummary, *float64) {
	if t == nil || len(res) == 0 {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ps := &PingSummary{Target: t.Name, IdleRTTMs: s.idleRTT[t.Name]}
	for _, x := range res {
		o := x.Obs
		if o.LossRatio == nil {
			continue
		}
		s.pings = append(s.pings, assess.Ping{Target: t.Name, Size: o.Size, Loaded: loaded, Loss: *o.LossRatio, RTTMs: o.RTTMs})
		switch o.Size {
		case probe.ICMPSmall:
			ps.Loss56, ps.RTTMs = o.LossRatio, o.RTTMs
			if !loaded {
				s.idleRTT[t.Name] = o.RTTMs
			}
		case probe.ICMPLarge:
			ps.Loss1472 = o.LossRatio
		}
	}
	var inflation *float64
	if ps.RTTMs != nil && ps.IdleRTTMs != nil {
		inflation = new(max(0, *ps.RTTMs-*ps.IdleRTTMs))
	}
	return ps, inflation
}

func (r *Runner) gateway(ctx context.Context) map[string]string {
	g := r.Cfg.Plugins.Gateway
	if g == nil {
		return nil
	}
	m, err := plugins.NewGateway(g).Read(ctx)
	if err != nil {
		return nil
	}
	return m
}

func (r *Runner) optics(ctx context.Context) (rx, low *float64) {
	oc := r.Cfg.Plugins.Optics
	if oc == nil {
		return nil, nil
	}
	o, err := plugins.NewOptics(oc)
	if err != nil {
		return nil, nil
	}
	if rx, _, err = o.Read(ctx); err != nil || rx == nil {
		return nil, nil
	}
	return rx, new(oc.LowThreshold)
}

func (r *Runner) savePcap(st *runState) {
	if r.Cap == nil {
		st.skip("--pcap", r.CapErr)
		return
	}
	f, err := os.Create(r.Opts.Pcap)
	if err != nil {
		st.skip("--pcap", err.Error())
		return
	}
	n, err := r.Cap.DumpAll(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		st.skip("--pcap", err.Error())
		return
	}
	st.rep.PcapPath = r.Opts.Pcap
	st.note("saved %d probe packets to %s", n, r.Opts.Pcap)
}

func sleepCtx(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// nextSteps suggests the commands that would settle the result.
func nextSteps(rep *Report, capturing bool) []string {
	if !rep.Result.Fault() {
		return nil
	}
	target := ""
	bad := map[string]bool{}
	for _, v := range rep.Result.Verdicts {
		for _, g := range v.Groups {
			bad[g] = true
		}
	}
	for _, b := range rep.Batches {
		if bad[b.Target.Group] && b.Target.Kind == config.KindHTTPParallel {
			target = " " + b.Target.Name
			break
		}
	}
	var out []string
	if !capturing {
		out = append(out, "sudo stallhound check --pcap fault.pcap"+target)
	}
	if rep.Options.Repeat == 1 {
		out = append(out, "stallhound check --repeat 10"+target)
	}
	return out
}
