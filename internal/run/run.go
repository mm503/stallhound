package run

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/evidence"
	"github.com/mm503/stallhound/internal/plugins"
	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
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
	// Ask puts a yes-or-no question to the person running the check and
	// returns the answer; it returns false when ctx ends first. Nil when
	// there is nobody to ask: the run then goes on without asking.
	Ask func(ctx context.Context, question string) bool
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
	// backups is how each target is reached over the second line. It is set
	// in pre-flight and only read after.
	backups map[string]*probe.Backup
	once    map[string]bool // keys of notes and skips already given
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
	st := &runState{r: r, idleRTT: map[string]*float64{}, lastStart: map[string]time.Time{}, once: map[string]bool{}, backups: map[string]*probe.Backup{},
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
	// stopped ends the run at a question the person answered with no, or
	// at which they pressed Ctrl-C.
	stopped := func(why string) *Report {
		rep := st.rep
		if rep.Interrupted = ctx.Err() != nil; !rep.Interrupted {
			rep.Declined = why
		}
		rep.Bytes = r.Env.Budget.Used()
		rep.Elapsed = time.Since(start)
		return rep
	}
	if r.Link.Kind == probe.LinkWiFi {
		st.note("%s is Wi-Fi: results include your Wi-Fi link", r.Link.Iface)
		// Asked before anything is sent: Wi-Fi alone slows and stalls
		// connections, and the run cannot tell that from the line.
		if r.Ask != nil && !r.Ask(ctx, fmt.Sprintf("%s is Wi-Fi, so the results will include your Wi-Fi link. A wired connection gives a cleaner result. Continue over Wi-Fi?", r.Link.Iface)) {
			return stopped("you chose not to test over Wi-Fi")
		}
	}
	planned := p
	p = r.validate(ctx, st, p)
	// A server that refuses the first request is limiting this address,
	// usually after many tests in a short time. The run can go on without
	// it, but waiting may be the better choice, so ask.
	if r.Ask != nil && ctx.Err() == nil && len(p.Downloads) > 0 {
		var names []string
		code := 0
		for _, ts := range [][]*config.Target{planned.Downloads, planned.Uploads, planned.Longs, planned.Shorts} {
			for _, t := range ts {
				if c, ok := r.Env.Budget.Refused(t.Name); ok && !slices.Contains(names, t.Name) {
					names = append(names, t.Name)
					code = c
				}
			}
		}
		if len(names) > 0 {
			verb, them := "is", "it"
			if len(names) > 1 {
				verb, them = "are", "them"
			}
			if !r.Ask(ctx, fmt.Sprintf("%s %s refusing requests from your address for now (HTTP %d). That usually passes after a wait. Continue without %s?",
				strings.Join(names, " and "), verb, code, them)) {
				return stopped("you chose to wait for " + strings.Join(names, " and "))
			}
		}
	}
	gw0 := r.gateway(ctx, st)
	opticsRx, opticsLow := r.optics(ctx, st)
	r.idlePings(ctx, st, p.Pings)
	second := p.Shorts
	if r.Opts.FollowUps {
		second = slices.Concat(second, p.Downloads)
	}
	r.findBackups(ctx, st, second)

	// Before the downloads: a full queue would delay these too.
	r.shortRequests(ctx, st, p.Shorts)
	r.rounds(ctx, st, p)
	if len(p.Longs) > 0 && ctx.Err() == nil {
		st.emit(Phase{"long downloads"})
		for _, t := range p.Longs {
			r.eachFamily(ctx, st, t, p.Pings, func(ctx context.Context, fam string) *probe.Batch { return r.Env.RunLong(ctx, t, fam) })
		}
	}
	for _, t := range p.NDT7 {
		if ctx.Err() != nil {
			break
		}
		conns, obs := r.Env.RunNDT7(ctx, t)
		if ctx.Err() != nil {
			break // cut short by Ctrl-C
		}
		server := ""
		if obs != nil && obs.NDT != nil {
			server = obs.NDT.Server
		}
		st.note("%s", ndtNote(server, conns))
	}
	r.lineSpeed(st)
	r.uploads(st)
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
	// Targets that refused a batch or a re-test: they were limiting this
	// address, which the verdict about them has to say.
	var refused []assess.Refusal
	for _, b := range rep.Batches {
		if b.Refused != 0 && !b.Backup && !slices.ContainsFunc(refused, func(x assess.Refusal) bool { return x.Target == b.Target.Name }) {
			refused = append(refused, assess.Refusal{Target: b.Target.Name, Code: b.Refused})
		}
	}
	rep.Result = assess.Assess(assess.Run{Batches: st.batches, Connects: rep.Connects, Pings: st.pings,
		ServerPings: rep.ServerPings, Retests: rep.Retests, Refused: refused, Captures: rep.Captures, OpticsRx: opticsRx, OpticsLow: opticsLow, Failover: failover, Short: rep.Short},
		r.Cfg.Classify)
	rep.Next = nextSteps(rep, r.Cap != nil)
	rep.Bytes = r.Env.Budget.Used()
	rep.Elapsed = time.Since(start)
	rep.Interrupted = ctx.Err() != nil
	rep.Assessed = len(st.batches) + len(rep.Short)
	return rep
}

// validate drops targets and families that cannot be probed, saying why.
func (r *Runner) validate(ctx context.Context, st *runState, p Plan) Plan {
	missing := &familyCheck{lacking: map[string][]string{}, ok: map[string]bool{}}
	check := func(ts []*config.Target) []*config.Target {
		fams := make([][]string, len(ts))
		var wg sync.WaitGroup
		for i, t := range ts {
			wg.Go(func() {
				type skip struct{ fam, why string }
				var skips []skip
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
						missing.add(f, t.Name)
					case se429(err, &se):
						// It turned this address away, so no family of it is
						// tested: not the ones left, nor one that passed.
						r.Env.Budget.Refuse(t.Name, se.Code)
						st.skip(t.Name, fmt.Sprintf("it answered HTTP %d: it is refusing requests from your address for now, usually after many tests in a short time; wait before you test it again", se.Code))
						fams[i] = nil
						return
					case errors.As(err, &se), errors.As(err, &un):
						skips = append(skips, skip{f, err.Error()})
					case ctx.Err() != nil:
						// Ctrl-C: nothing will be probed anyway.
					default:
						// A network error at start-up may be the very fault
						// the run is here to find: keep the family.
						fams[i] = append(fams[i], f)
						st.note("%s (%s) failed its pre-flight check: %v; probing it anyway", t.Name, famName(f), err)
					}
					if err == nil {
						missing.reached(f)
					}
				}
				if len(skips) == 2 && skips[0].why == skips[1].why {
					st.skip(t.Name, skips[0].why) // one reason, told once
					return
				}
				for _, s := range skips {
					st.skip(fmt.Sprintf("%s (%s)", t.Name, famName(s.fam)), s.why)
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
	p.Downloads, p.Uploads, p.Longs, p.Shorts = check(p.Downloads), check(p.Uploads), check(p.Longs), check(p.Shorts)
	noAddr := &familyCheck{lacking: map[string][]string{}, ok: map[string]bool{}}
	p.Connects = r.connectFamilies(ctx, st, noAddr, p.Connects)
	if ctx.Err() != nil {
		return p
	}
	for _, f := range []string{"ipv4", "ipv6"} {
		names := missing.lacking[f]
		if len(names) > 0 && !missing.ok[f] {
			// Not one target could be reached over it: that is this
			// connection, not the targets. Say it once.
			other := "IPv4"
			if f == "ipv4" {
				other = "IPv6"
			}
			st.rep.NoFamily = f
			st.note("this connection has no %s, so only %s is tested", famName(f), other)
			continue
		}
		if len(names) > 0 {
			st.note("no %s route or address for %s; skipping %s there", famName(f), joinNames(names), famName(f))
		}
		if names := noAddr.lacking[f]; len(names) > 0 {
			has := "has"
			if len(names) > 1 {
				has = "have"
			}
			st.note("%s %s no %s address; skipping that connect check", joinNames(names), has, famName(f))
		}
	}
	return p
}

// findBackups works out how each target is reached over the second line, and
// says why when a reserved address cannot serve one.
func (r *Runner) findBackups(ctx context.Context, st *runState, ts []*config.Target) {
	var wg sync.WaitGroup
	for _, t := range ts {
		wg.Go(func() {
			b, err := r.Env.FindBackup(ctx, t)
			switch {
			case ctx.Err() != nil:
			case err != nil:
				st.skip("backup line test of "+t.Name, err.Error())
			case b != nil:
				st.mu.Lock()
				st.backups[t.Name] = b
				st.mu.Unlock()
			}
		})
	}
	wg.Wait()
}

// se429 reports whether err is a target's refusal (HTTP 429 or 403), and
// sets se to it.
func se429(err error, se **probe.StatusError) bool {
	return errors.As(err, se) && ((*se).Code == http.StatusTooManyRequests || (*se).Code == http.StatusForbidden)
}

// familyCheck collects, per IP family, the targets that cannot be reached
// over it and whether any could.
type familyCheck struct {
	mu      sync.Mutex
	lacking map[string][]string
	ok      map[string]bool
}

func (c *familyCheck) add(family, target string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lacking[family] = append(c.lacking[family], target)
}

func (c *familyCheck) reached(family string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ok[family] = true
}

// joinNames lists names in alphabetical order: checks end in any order.
func joinNames(names []string) string {
	names = slices.Clone(names)
	slices.Sort(names)
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return strings.Join(names, "")
}

// connectFamilies drops the families of connect checks whose host has no
// address in them: such a check cannot connect, and its failure would read
// as a fault. Only a lookup is done, so the connect itself stays the first
// one to the host; any other lookup error is left to the check to report.
func (r *Runner) connectFamilies(ctx context.Context, st *runState, noAddr *familyCheck, ts []*config.Target) []*config.Target {
	fams := make([][]string, len(ts))
	var wg sync.WaitGroup
	for i, t := range ts {
		host := t.Addr
		if h, _, err := net.SplitHostPort(t.Addr); err == nil {
			host = h
		}
		wg.Go(func() {
			for _, f := range t.Families {
				var rsv *probe.ReservedError
				if ok, err := r.hasAddress(ctx, host, f); ok {
					fams[i] = append(fams[i], f)
				} else if errors.As(err, &rsv) {
					st.skip(fmt.Sprintf("%s (%s)", t.Name, famName(f)), rsv.Error())
				} else if ctx.Err() == nil {
					noAddr.add(f, t.Name)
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
// only when the lookup says it has none, or none that is not reserved for
// the second line. The error is the lookup's.
func (r *Runner) hasAddress(ctx context.Context, host, family string) (bool, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().Is4() == (family == "ipv4"), nil
	}
	ips, err := r.Env.DNS.Lookup(ctx, host, family)
	var (
		na  *probe.NoAddressError
		rsv *probe.ReservedError
	)
	switch {
	case errors.As(err, &na), errors.As(err, &rsv):
		return false, err
	case err != nil:
		return ctx.Err() == nil, err
	}
	return len(ips) > 0, nil
}

func famName(f string) string {
	if f == "ipv6" {
		return "IPv6"
	}
	return "IPv4"
}

// shortRequests runs the short-request checks, once per run however many
// rounds there are.
func (r *Runner) shortRequests(ctx context.Context, st *runState, ts []*config.Target) {
	if len(ts) == 0 || ctx.Err() != nil {
		return
	}
	st.emit(Phase{"short requests"})
	for _, t := range ts {
		for _, fam := range t.Families {
			if ctx.Err() != nil || st.refused(t) {
				break
			}
			named := "" // the family, for the events of a target tested over both
			if len(t.Families) > 1 {
				named = fam
			}
			res, err := r.Env.RunShort(ctx, t, fam, st.backups[t.Name], func(backup bool, done, total int) {
				st.emit(ShortProgress{Target: t.Name, Family: named, Backup: backup, Done: done, Total: total})
			})
			done := ShortDone{Target: t.Name, Family: named}
			switch {
			case ctx.Err() != nil: // cut short by Ctrl-C: says nothing
			case err != nil:
				st.skip("short requests to "+t.Name, err.Error())
			case res.Refused != 0:
				r.Env.Budget.Refuse(t.Name, res.Refused)
				if st.first("refused/" + t.Name) {
					st.note("%s refused a short request with HTTP %d; the check stopped there and has no result", t.Name, res.Refused)
				}
			default:
				if res.BackupDropped != "" {
					st.skip("short requests to "+t.Name+" over the backup line", res.BackupDropped)
				}
				done.Lines = res.Lines
				st.rep.Short = append(st.rep.Short, res.Lines...)
			}
			st.emit(done)
		}
	}
}

// rounds runs every download and then every upload, over each family,
// Repeat times, keeping repeats of one target Every apart. The connect
// checks run alongside the first download, so they see the link under load,
// or after the first round when no download ran.
func (r *Runner) rounds(ctx context.Context, st *runState, p Plan) {
	var connects sync.WaitGroup
	started := false
	startConnects := func() {
		if started {
			return
		}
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
	each := func(ts []*config.Target, run func(context.Context, *config.Target, string) *probe.Batch) {
		for _, t := range ts {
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
				if t.Kind == config.KindHTTPParallel {
					startConnects()
				}
				r.oneBatch(ctx, st, t, fam, p.Pings, func(ctx context.Context) *probe.Batch { return run(ctx, t, fam) })
			}
		}
	}
	for round := 1; round <= r.Opts.Repeat && ctx.Err() == nil; round++ {
		of := ""
		if r.Opts.Repeat > 1 {
			of = fmt.Sprintf(", round %d of %d", round, r.Opts.Repeat)
		}
		if len(p.Downloads) > 0 {
			st.emit(Phase{"downloads" + of})
			each(p.Downloads, func(ctx context.Context, t *config.Target, fam string) *probe.Batch {
				return r.Env.RunParallel(ctx, t, fam, probe.BatchOpts{})
			})
		}
		if ctx.Err() == nil {
			startConnects()
		}
		connects.Wait() // so an upload has the line to itself
		if len(p.Uploads) > 0 && ctx.Err() == nil {
			st.emit(Phase{"uploads" + of})
			each(p.Uploads, r.Env.RunUpload)
		}
	}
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
			ps.Sent, ps.Recv = o.Sent, o.Recv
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
		st.skip("--pcap", fmt.Sprintf("%s is incomplete, with %d packets: %v", r.Opts.Pcap, n, err))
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

// nextSteps suggests the commands that would settle the result. They name
// one target: the first that was bad in the group of the verdict the run is
// surest of, so a weak second verdict does not send the user after it. A
// target that refused part of this run is named in rep.WaitFor: repeating it
// at once would only be refused again.
func nextSteps(rep *Report, capturing bool) []string {
	if !rep.Result.Fault() {
		return nil
	}
	rank := map[string]int{assess.Low: 0, assess.Medium: 1, assess.High: 2}
	surest := rep.Result.Verdicts[0]
	for _, v := range rep.Result.Verdicts[1:] {
		if rank[v.Confidence] > rank[surest.Confidence] {
			surest = v
		}
	}
	cmd := checkCommand(rep.Options)
	if surest.Pattern == 14 {
		return []string{cmd + " --short"} // more requests are what it takes
	}
	target, name := "", ""
	for _, b := range rep.Batches {
		if target != "" {
			break
		}
		if b.Target.Kind != config.KindHTTPParallel && b.Target.Kind != config.KindUpload || b.Refused != 0 || !slices.Contains(surest.Groups, b.Target.Group) {
			continue
		}
		for _, c := range b.Conns {
			if c.Retest == "" && (record.IsBad(c.Class) || c.Class == record.ClassReset) {
				target, name = " "+shellQuote(targetArg(b.Target)), b.Target.Name
				break
			}
		}
	}
	for _, b := range rep.Batches {
		if name != "" && b.Refused != 0 && !b.Backup && b.Target.Name == name {
			rep.WaitFor = name
		}
	}
	var out []string
	if !capturing {
		out = append(out, "sudo "+cmd+" --pcap fault.pcap"+target)
	}
	if rep.Options.Repeat == 1 {
		out = append(out, cmd+" --repeat 10"+target)
	}
	return out
}

// ShortCommand is the command that repeats the run's short requests and
// nothing else.
func (rep *Report) ShortCommand() string {
	cmd := checkCommand(rep.Options) + " --short --no-controls"
	var named []string
	for _, s := range rep.Short {
		if !slices.Contains(named, s.Target) {
			named = append(named, s.Target)
			cmd += " " + shellQuote(s.Target)
		}
	}
	return cmd
}

// checkCommand is how a suggested command starts: with the config file the
// run was given, when it was given one.
func checkCommand(o Options) string {
	if o.Config == "" {
		return "stallhound check"
	}
	return "stallhound check --config " + shellQuote(o.Config)
}

// targetArg is the command-line argument that selects t again: its name,
// or for a URL given on the command line that URL, which no name stands
// for. A password in the URL is not printed.
func targetArg(t *config.Target) string {
	if t.Arg == "" {
		return t.Name
	}
	if u, err := url.Parse(t.Arg); err == nil && u.User != nil {
		if _, has := u.User.Password(); has {
			return u.Redacted()
		}
	}
	return t.Arg
}

// shellQuote returns s as one shell word, quoted only when it has to be.
func shellQuote(s string) string {
	safe := s != ""
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_@%+=:,./-", r)) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ndtNote is the line that reports an M-Lab test. A direction that failed
// is named as failed, with the reason: it has no speed.
func ndtNote(server string, conns []*record.Conn) string {
	var parts []string
	for _, c := range conns {
		if c.Class == record.ClassFailed || !c.Complete {
			why := c.Err
			if why == "" {
				why = "no measurement"
			}
			parts = append(parts, fmt.Sprintf("%s failed (%s)", c.Direction, why))
			continue
		}
		parts = append(parts, fmt.Sprintf("%s %.0f Mbps", c.Direction, c.GoodputMbps))
	}
	name := "M-Lab NDT"
	if server != "" {
		name += " (" + server + ")"
	}
	return name + ": " + strings.Join(parts, ", ")
}
