package run

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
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
	// lastStart is when each target's latest batch started, for pacing
	// follow-ups.
	lastStart map[string]time.Time
	once      map[string]bool // keys of notes and skips already given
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

// skipOnce is skip, given at most once per key.
func (s *runState) skipOnce(key, what, why string) {
	if s.first(key) {
		s.skip(what, why)
	}
}

// first reports whether key is seen for the first time.
func (s *runState) first(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.once[key] {
		return false
	}
	s.once[key] = true
	return true
}

// refused reports whether target t refused an earlier request, and says so
// once per target.
func (s *runState) refused(t *config.Target) bool {
	code, ok := s.r.Env.Budget.Refused(t.Name)
	if ok && s.first("refused/"+t.Name) {
		s.note("%s refused a request with HTTP %d; skipped for the rest of this run", t.Name, code)
	}
	return ok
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
	st := &runState{r: r, idleRTT: map[string]*float64{}, lastStart: map[string]time.Time{}, once: map[string]bool{},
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
	gw0 := r.gateway(ctx, st)
	opticsRx, opticsLow := r.optics(ctx, st)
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
	r.lineSpeed(st)
	if r.Opts.FollowUps && ctx.Err() == nil {
		r.followUps(ctx, st)
	}
	if r.Opts.Pcap != "" {
		r.savePcap(st)
	}
	failover := false
	if gw0 != nil && ctx.Err() == nil {
		if gw1 := r.gateway(ctx, st); gw1 != nil && !maps.Equal(gw0, gw1) {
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
	rep.Assessed = len(st.batches)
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
					var (
						nf *probe.ErrNoFamily
						se *probe.StatusError
						un *probe.ErrUnsuitable
					)
					switch {
					case err == nil:
						fams[i] = append(fams[i], f)
					case errors.As(err, &nf):
						st.note("%s has no %s route or address; skipping %s for it", t.Name, famName(f), famName(f))
					case errors.As(err, &se), errors.As(err, &un):
						if se != nil && (se.Code == http.StatusTooManyRequests || se.Code == http.StatusForbidden) {
							r.Env.Budget.Refuse(t.Name, se.Code)
						}
						st.skip(fmt.Sprintf("%s (%s)", t.Name, famName(f)), err.Error())
					case ctx.Err() != nil:
						// Ctrl-C: nothing will be probed anyway.
					default:
						// A network error at start-up may be the very fault
						// the run is here to find: keep the family.
						fams[i] = append(fams[i], f)
						st.note("%s (%s) failed its pre-flight check: %v; probing it anyway", t.Name, famName(f), err)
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
	p.Connects = r.connectFamilies(ctx, st, p.Connects)
	return p
}

// connectFamilies drops the families of connect checks whose host has no
// address in them: such a check cannot connect, and its failure would read
// as a fault. Only a lookup is done, so the connect itself stays the first
// one to the host; any other lookup error is left to the check to report.
func (r *Runner) connectFamilies(ctx context.Context, st *runState, ts []*config.Target) []*config.Target {
	fams := make([][]string, len(ts))
	var wg sync.WaitGroup
	for i, t := range ts {
		host := t.Addr
		if h, _, err := net.SplitHostPort(t.Addr); err == nil {
			host = h
		}
		wg.Go(func() {
			for _, f := range t.Families {
				if r.hasAddress(ctx, host, f) {
					fams[i] = append(fams[i], f)
				} else if ctx.Err() == nil {
					st.note("%s has no %s address; skipping its %s connect check", t.Name, famName(f), famName(f))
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

// hasAddress reports whether host may have an address in family: false
// only when the lookup says it has none.
func (r *Runner) hasAddress(ctx context.Context, host, family string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().Is4() == (family == "ipv4")
	}
	ips, err := r.Env.DNS.Lookup(ctx, host, family)
	var na *probe.NoAddressError
	switch {
	case errors.As(err, &na):
		return false
	case err != nil:
		return ctx.Err() == nil
	}
	return len(ips) > 0
}

func famName(f string) string {
	if f == "ipv6" {
		return "IPv6"
	}
	return "IPv4"
}

// downloads runs every download target and family, Repeat times, keeping
// repeats of one target Every apart. The connect checks run alongside the
// first batch, so they see the link under load, or after the downloads when
// no batch ran.
func (r *Runner) downloads(ctx context.Context, st *runState, p Plan) {
	var connects sync.WaitGroup
	started := false
	startConnects := func() {
		started = true
		for _, c := range p.Connects {
			for _, cf := range c.Families {
				connects.Go(func() {
					rec := r.Env.RunConnect(ctx, c, cf)
					if ctx.Err() != nil {
						return // cut short by Ctrl-C
					}
					st.mu.Lock()
					st.rep.Connects = append(st.rep.Connects, rec)
					st.mu.Unlock()
				})
			}
		}
	}
	last := map[string]time.Time{}
	for round := 1; round <= r.Opts.Repeat && ctx.Err() == nil; round++ {
		for _, t := range p.Downloads {
			for _, fam := range t.Families {
				if ctx.Err() != nil || st.refused(t) {
					break
				}
				key := t.Name + "/" + fam
				if prev, ok := last[key]; ok {
					sleepCtx(ctx, r.Opts.Every-time.Since(prev))
					if ctx.Err() != nil {
						break
					}
				}
				last[key] = time.Now()
				if !started {
					startConnects()
				}
				r.oneBatch(ctx, st, t, fam, p.Pings, func(ctx context.Context) *probe.Batch {
					return r.Env.RunParallel(ctx, t, fam, probe.BatchOpts{})
				})
			}
		}
	}
	if !started && ctx.Err() == nil {
		startConnects()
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
	if st.refused(t) {
		return
	}
	pt := pingFor(t.Group, pings)
	var (
		res []probe.ICMPResult
		wg  sync.WaitGroup
	)
	pctx, stop := context.WithCancel(ctx)
	if pt != nil && r.Privs.ICMP {
		wg.Go(func() {
			var err error
			res, err = r.Env.ICMPWindow(pctx, pt, pt.Families[0], 5*time.Minute)
			if err != nil && pctx.Err() == nil { // not just the batch ending first
				st.skipOnce("ping/"+pt.Name, "ping "+pt.Name, err.Error())
			}
		})
	}
	st.mu.Lock()
	st.lastStart[t.Name] = time.Now()
	st.mu.Unlock()
	b := run(ctx)
	stop()
	wg.Wait()
	if b == nil || ctx.Err() != nil {
		return // cut short by Ctrl-C: says nothing about the path
	}
	// A refused batch says nothing about the path, nor do the pings sent
	// alongside it about the link under load.
	var (
		ps        *PingSummary
		inflation *float64
	)
	if b.Refused == 0 {
		ps, inflation = st.addPings(pt, res, true)
	}
	st.mu.Lock()
	st.rep.Batches = append(st.rep.Batches, b)
	if ps != nil {
		st.rep.Pings[b.ID] = ps
	}
	if b.Refused == 0 {
		st.batches = append(st.batches, assess.Batch{Conns: b.Conns, InflationMs: inflation})
	}
	st.mu.Unlock()
	st.emit(BatchDone{Batch: b, Ping: ps})
	if b.Refused != 0 && st.first("refused/"+t.Name) {
		st.note("%s refused a batch with HTTP %d; that batch is not counted, and %s is skipped for the rest of this run",
			t.Name, b.Refused, t.Name)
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
				st.skipOnce("ping/"+t.Name, "ping "+t.Name, err.Error())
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

func (r *Runner) gateway(ctx context.Context, st *runState) map[string]string {
	g := r.Cfg.Plugins.Gateway
	if g == nil {
		return nil
	}
	m, err := plugins.NewGateway(g).Read(ctx)
	if err != nil {
		st.skipOnce("plugin/gateway", "gateway plugin", err.Error())
		return nil
	}
	return m
}

func (r *Runner) optics(ctx context.Context, st *runState) (rx, low *float64) {
	oc := r.Cfg.Plugins.Optics
	if oc == nil {
		return nil, nil
	}
	o, err := plugins.NewOptics(oc)
	if err == nil {
		rx, _, err = o.Read(ctx)
	}
	switch {
	case err != nil:
		st.skipOnce("plugin/optics", "optics plugin", err.Error())
		return nil, nil
	case rx == nil:
		st.skipOnce("plugin/optics", "optics plugin", "the gateway gave no receive power reading")
		return nil, nil
	}
	return rx, new(oc.LowThreshold)
}

// captureFailed lists, once, a capture that a read error ended early: what
// it holds stops there.
func (r *Runner) captureFailed(st *runState) {
	if err := r.Cap.Err(); err != nil {
		st.skipOnce("capture/err", "packet capture", fmt.Sprintf("stopped early: %v; it holds only the packets before that", err))
	}
}

func (r *Runner) savePcap(st *runState) {
	if r.Cap == nil {
		st.skip("--pcap", r.CapErr)
		return
	}
	r.captureFailed(st)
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
