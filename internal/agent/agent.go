// Package agent runs the probes on their schedules and wires their results
// into records, metrics, the diagnosis engine and evidence capture.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/diagnose"
	"github.com/mm503/stallhound/internal/evidence"
	"github.com/mm503/stallhound/internal/metrics"
	"github.com/mm503/stallhound/internal/plugins"
	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
)

// icmpWindow is how long each ICMP loss measurement runs.
const icmpWindow = 30 * time.Second

// Agent is one running stallhound instance.
type Agent struct {
	cfg     *config.Config
	log     *slog.Logger
	env     *probe.Env
	writer  *record.Writer
	metrics *metrics.Metrics
	engine  *diagnose.Engine
	cap     *evidence.Capturer
	ev      *evidence.Manager
	ctxRead *probe.ContextReader
	optics  *plugins.Optics
	gateway *plugins.Gateway

	mu       sync.Mutex
	families map[string][]string // target -> validated families
	wanLoad  *float64
	ctxHist  []record.Obs // last hour of context observations
	gateways map[string]string
}

// New builds an agent; Run starts it.
func New(cfg *config.Config, version string, log *slog.Logger) (*Agent, error) {
	for _, d := range []string{cfg.RecordsDir(), cfg.EvidenceDir(), cfg.StateDir()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	w, err := record.NewWriter(cfg.RecordsDir())
	if err != nil {
		return nil, err
	}
	a := &Agent{cfg: cfg, log: log, writer: w, metrics: metrics.New(),
		engine: diagnose.New(cfg.HostLabel, cfg.Classify), families: map[string][]string{}}
	a.env = probe.NewEnv(cfg, version, log)
	a.env.Budget = probe.NewBudget(cfg)
	a.env.WANLoad = func() *float64 {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.wanLoad
	}
	a.ctxRead = probe.NewContextReader(cfg)
	a.env.WANCapacityMbps = a.ctxRead.CapacityMbps()
	if !cfg.IPv6Enabled() {
		log.Info("IPv6 probing off (ipv6: false); every target runs over IPv4 only")
	}
	switch {
	case cfg.Context.WANCapacityMbps > 0:
		log.Info("WAN capacity for load ratios", "mbps", a.env.WANCapacityMbps, "source", "context.wan_capacity_mbps")
	case a.env.WANCapacityMbps > 0:
		log.Warn("WAN capacity taken from the interface's link speed; set context.wan_capacity_mbps to your real bottleneck, or a batch that fills the WAN is not recognised and its own congestion reads as loss",
			"mbps", a.env.WANCapacityMbps, "interface", a.ctxRead.Iface)
	default:
		log.Warn("WAN capacity unknown; set context.wan_capacity_mbps, or a batch that fills the WAN is not recognised and its own congestion reads as loss")
	}
	if o := cfg.Plugins.Optics; o != nil {
		if a.optics, err = plugins.NewOptics(o); err != nil {
			return nil, err
		}
	}
	if g := cfg.Plugins.Gateway; g != nil {
		a.gateway = plugins.NewGateway(g)
	}
	a.cap = evidence.NewCapturer(cfg.Capture)
	a.ev, err = evidence.NewManager(cfg, a.env, a.cap, log, evidence.Hooks{
		OnBatch: func(b *probe.Batch) { a.handleBatch(context.Background(), b, false) },
		OnObs:   a.emit,
		Context: a.contextSnapshot,
	})
	return a, err
}

// Env exposes the probe environment (used by `stallhound validate`).
func (a *Agent) Env() *probe.Env { return a.env }

// Validate checks every target and records which IP families it can use.
// It returns the number of targets that will run.
func (a *Agent) Validate(ctx context.Context) int {
	usable := 0
	for i := range a.cfg.Targets {
		t := &a.cfg.Targets[i]
		if why := t.RateLimitViolation(); why != "" {
			a.log.Error("refusing target: its schedule would trip rate limits and report loss that does not exist",
				"target", t.Name, "reason", why)
			continue
		}
		var ok []string
		families := t.Families
		if t.Kind == config.KindNDT7 {
			families = []string{"any"}
		}
		for _, f := range families {
			vctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			err := a.env.Validate(vctx, t, f)
			cancel()
			var nf *probe.ErrNoFamily
			var se *probe.StatusError
			var un *probe.ErrUnsuitable
			switch {
			case err == nil:
				ok = append(ok, f)
			case errors.As(err, &nf):
				a.log.Info("skipping family: no address or route", "target", t.Name, "family", f, "err", err)
			case errors.As(err, &se), errors.As(err, &un):
				a.log.Error("target failed validation", "target", t.Name, "family", f, "err", err)
			default:
				// A network error at start-up may be the very fault we are
				// here to observe: keep the target.
				a.log.Warn("target could not be validated; probing it anyway", "target", t.Name, "family", f, "err", err)
				ok = append(ok, f)
			}
		}
		if len(ok) > 0 {
			usable++
			a.mu.Lock()
			a.families[t.Name] = ok
			a.mu.Unlock()
			a.log.Info("target ready", "target", t.Name, "kind", t.Kind, "group", t.Group, "families", ok)
		}
	}
	return usable
}

// Run validates the targets, then probes until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	defer a.writer.Close()
	defer a.env.Budget.Save()

	if a.cfg.Capture.Enabled == nil || *a.cfg.Capture.Enabled {
		iface := a.cfg.Capture.Interface
		if iface == "" {
			iface = a.ctxRead.Iface
		}
		if err := a.cap.Start(ctx, iface); err != nil {
			a.log.Warn("packet capture is off; bundles will have no flow.pcap", "err", err)
		} else {
			a.env.Flows = a.cap
			a.log.Info("capturing probe traffic", "interface", iface,
				"ports", a.cfg.Capture.PortRange, "window", a.cfg.Capture.Window.D())
		}
	}
	if a.Validate(ctx) == 0 {
		return errors.New("no usable targets")
	}

	srv := &http.Server{Addr: a.cfg.Listen, Handler: a.handler(ctx)}
	ln, err := net.Listen("tcp", a.cfg.Listen)
	if err != nil {
		return err
	}
	go srv.Serve(ln)
	a.log.Info("serving metrics", "addr", a.cfg.Listen)

	var wg sync.WaitGroup
	for i := range a.cfg.Targets {
		t := &a.cfg.Targets[i]
		a.mu.Lock()
		fams := a.families[t.Name]
		a.mu.Unlock()
		if len(fams) == 0 {
			continue
		}
		switch t.Kind {
		case config.KindICMP:
			for _, f := range fams {
				wg.Go(func() { a.icmpLoop(ctx, t, f) })
			}
		case config.KindTCPConnect:
			wg.Go(func() { a.connectLoop(ctx, t, fams) })
		default:
			wg.Go(func() { a.heavyLoop(ctx, t, fams) })
		}
	}
	wg.Go(func() { a.contextLoop(ctx) })
	wg.Go(func() { a.peerLoop(ctx) })
	wg.Go(func() { a.housekeeping(ctx) })

	<-ctx.Done()
	shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	srv.Shutdown(shut)
	cancel()
	wg.Wait()
	a.ev.Wait()
	return nil
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-time.After(d):
		return true
	case <-ctx.Done():
		return false
	}
}

func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return rand.N(d)
}

// heavyLoop runs a transfer probe on its schedule, one heavy probe at a
// time across the whole agent.
func (a *Agent) heavyLoop(ctx context.Context, t *config.Target, families []string) {
	if !sleep(ctx, 5*time.Second+jitter(30*time.Second)) {
		return
	}
	for {
		for _, f := range families {
			if ok, why := a.env.Budget.HeavyAllowed(t.Name); !ok {
				a.log.Info("skipping probe", "target", t.Name, "reason", why)
				break
			}
			release := a.env.Budget.Heavy()
			if ctx.Err() != nil {
				release()
				return
			}
			a.runHeavy(ctx, t, f)
			release()
			sleep(ctx, time.Second+jitter(4*time.Second))
		}
		if !sleep(ctx, t.Every.D()+jitter(t.Jitter.D())) {
			return
		}
	}
}

func (a *Agent) runHeavy(ctx context.Context, t *config.Target, family string) {
	switch t.Kind {
	case config.KindHTTPParallel:
		a.handleBatch(ctx, a.env.RunParallel(ctx, t, family, probe.BatchOpts{}), true)
	case config.KindHTTPLong:
		a.handleBatch(ctx, a.env.RunLong(ctx, t, family), true)
	case config.KindUpload:
		a.handleBatch(ctx, a.env.RunUpload(ctx, t, family), true)
	case config.KindNDT7:
		conns, obs := a.env.RunNDT7(ctx, t)
		for _, c := range conns {
			a.writeConn(c)
			// Download and upload are separate one-connection batches.
			a.transitions(ctx, a.engine.AddBatch([]*record.Conn{c}), nil)
		}
		a.emit(*obs)
	}
}

func (a *Agent) writeConn(c *record.Conn) {
	if err := a.writer.Conn(c); err != nil {
		a.log.Error("writing record", "err", err)
	}
	a.metrics.Conn(c)
}

// worst picks the connection an evidence capture should focus on.
func worst(b *probe.Batch, classes ...string) *record.Conn {
	for _, cl := range classes {
		var pick *record.Conn
		for _, c := range b.Conns {
			if c.Class == cl && c.Remote != "" && (pick == nil || c.GoodputMbps < pick.GoodputMbps) {
				pick = c
			}
		}
		if pick != nil {
			return pick
		}
	}
	return nil
}

// handleBatch records a classified batch, feeds the engine and triggers
// evidence capture. trigger is false for re-test batches.
func (a *Agent) handleBatch(ctx context.Context, b *probe.Batch, trigger bool) {
	if b == nil {
		return
	}
	for _, o := range b.Obs {
		a.emit(o)
	}
	a.log.Info("batch", "target", b.Target.Name, "family", b.Family, "id", b.ID, "conns", len(b.Conns),
		"median_mbps", fmt.Sprintf("%.1f", b.Stats.MedianMbps), "bad_share", fmt.Sprintf("%.2f", b.Stats.BadShare),
		"classes", b.Stats.Shares)
	if b.Refused != 0 {
		// The target refused us (rate limit or block): the batch is
		// recorded, but it is not evidence about the path, so it neither
		// feeds the engine nor triggers a capture.
		a.log.Info("batch refused by target; not used for diagnosis", "target", b.Target.Name, "id", b.ID, "status", b.Refused)
		trigger = false
	}
	var trs []diagnose.Transition
	if trigger {
		trs = a.engine.AddBatch(b.Conns)
		opened := false
		for _, tr := range trs {
			opened = opened || tr.FollowUp != nil
		}
		// An opening episode triggers its own capture, with full re-tests.
		if c := worst(b, record.ClassStalled, record.ClassCrawl, record.ClassLossy, record.ClassReset); c != nil && !opened {
			var ep *record.Episode
			for _, e := range a.engine.Active() {
				if e.Group == b.Target.Group {
					ep = &e
				}
			}
			c.Evidence = a.ev.Trigger(ctx, evidence.Request{Trigger: evidence.TriggerConnection, Target: b.Target,
				Conn: c, Batch: b, Episode: ep})
		}
	}
	a.transitions(ctx, trs, b)
	for _, c := range b.Conns {
		a.writeConn(c)
	}
}

// transitions logs episode changes and starts follow-up captures.
func (a *Agent) transitions(ctx context.Context, trs []diagnose.Transition, b *probe.Batch) {
	if len(trs) == 0 {
		return
	}
	for _, tr := range trs {
		ep := tr.Episode
		a.log.Warn("episode "+ep.State, "id", ep.ID, "group", ep.Group, "pattern", ep.Pattern, "name", ep.Name,
			"segment", ep.Segment, "confidence", ep.Confidence, "bad_share", fmt.Sprintf("%.2f", ep.BadShare))
		o := record.Obs{TS: time.Now(), Host: a.cfg.HostLabel, Kind: record.ObsEpisode, Group: ep.Group, Episode: &ep}
		if err := a.writer.Obs(&o); err != nil {
			a.log.Error("writing record", "err", err)
		}
		if f := tr.FollowUp; f != nil && f.Conn != nil && f.Conn.Remote != "" {
			if t := a.cfg.Target(f.Target); t != nil {
				req := evidence.Request{Trigger: evidence.TriggerEpisode, Target: t, Conn: f.Conn, Episode: &ep,
					FullRetests: true, Force: true}
				if b != nil && b.Series[f.Conn] != nil {
					req.Batch = b
				}
				f.Conn.Evidence = a.ev.Trigger(ctx, req)
			}
		}
	}
	a.metrics.Episodes(a.engine.Active())
}

// emit records an observation and feeds it to the engine.
func (a *Agent) emit(o record.Obs) {
	o.Host = a.cfg.HostLabel
	if o.TS.IsZero() {
		o.TS = time.Now()
	}
	if err := a.writer.Obs(&o); err != nil {
		a.log.Error("writing record", "err", err)
	}
	if o.Kind == record.ObsEvent {
		a.log.Info("event", "event", o.Event, "detail", o.Detail)
	}
	a.transitions(context.Background(), a.engine.AddObs(&o), nil)
}

func (a *Agent) connectLoop(ctx context.Context, t *config.Target, families []string) {
	if !sleep(ctx, jitter(t.Every.D())) {
		return
	}
	for i := 0; ; i++ {
		c := a.env.RunConnect(ctx, t, families[i%len(families)]) // alternate families, one connect per interval
		if ctx.Err() != nil {
			return
		}
		a.writeConn(c)
		a.engine.AddBatch([]*record.Conn{c})
		if !sleep(ctx, t.Every.D()) {
			return
		}
	}
}

func (a *Agent) icmpLoop(ctx context.Context, t *config.Target, family string) {
	warned := false
	for ctx.Err() == nil {
		res, err := a.env.ICMPWindow(ctx, t, family, icmpWindow)
		if err != nil {
			if !warned && ctx.Err() == nil {
				a.log.Warn("icmp probe failed (needs CAP_NET_RAW); retrying each minute", "target", t.Name, "err", err)
				warned = true
			}
			if !sleep(ctx, time.Minute) {
				return
			}
			continue
		}
		for i := range res {
			a.metrics.ICMP(&res[i].Obs, res[i].RTTs)
			a.emit(res[i].Obs)
		}
	}
}

// contextLoop samples interface counters, optics and gateway status.
func (a *Agent) contextLoop(ctx context.Context) {
	for n := 0; ; n++ {
		o := a.ctxRead.Read()
		if a.optics != nil && n%5 == 0 {
			octx, cancel := context.WithTimeout(ctx, 15*time.Second)
			rx, tx, err := a.optics.Read(octx)
			cancel()
			if err != nil {
				a.log.Warn("optics plugin", "err", err)
			} else {
				o.OpticsRx, o.OpticsTx = rx, tx
				o.OpticsLow = &a.cfg.Plugins.Optics.LowThreshold
			}
		}
		if a.gateway != nil {
			gw, err := a.gateway.Read(ctx)
			if err != nil {
				if ctx.Err() == nil {
					a.log.Warn("gateway plugin", "err", err)
				}
			} else {
				o.Gateways = gw
				a.mu.Lock()
				prev := a.gateways
				a.gateways = gw
				a.mu.Unlock()
				for name, st := range gw {
					if old, ok := prev[name]; ok && old != st {
						a.emit(record.Obs{Kind: record.ObsEvent, Event: record.EventFailover,
							Detail: fmt.Sprintf("gateway %s went from %s to %s", name, old, st)})
					}
				}
			}
		}
		a.mu.Lock()
		a.wanLoad = o.WANLoad
		a.ctxHist = append(a.ctxHist, o)
		for len(a.ctxHist) > 0 && o.TS.Sub(a.ctxHist[0].TS) > time.Hour {
			a.ctxHist = a.ctxHist[1:]
		}
		a.mu.Unlock()
		a.metrics.Context(&o)
		a.emit(o)
		if !sleep(ctx, a.cfg.Context.Every.D()) {
			return
		}
	}
}

// contextSnapshot is context.json: counters, gateway status and the last
// hour of optics readings.
func (a *Agent) contextSnapshot() any {
	a.mu.Lock()
	defer a.mu.Unlock()
	type optic struct {
		TS time.Time `json:"ts"`
		Rx *float64  `json:"rx,omitempty"`
		Tx *float64  `json:"tx,omitempty"`
	}
	snap := struct {
		Latest   *record.Obs       `json:"latest,omitempty"`
		Gateways map[string]string `json:"gateways,omitempty"`
		Optics   []optic           `json:"optics_last_hour,omitempty"`
		Budget   int64             `json:"budget_bytes_used"`
	}{Gateways: a.gateways, Budget: a.env.Budget.Used()}
	if n := len(a.ctxHist); n > 0 {
		snap.Latest = &a.ctxHist[n-1]
	}
	for _, o := range a.ctxHist {
		if o.OpticsRx != nil || o.OpticsTx != nil {
			snap.Optics = append(snap.Optics, optic{o.TS, o.OpticsRx, o.OpticsTx})
		}
	}
	return snap
}

// peerLoop asks the other probe hosts for their last-hour result.
func (a *Agent) peerLoop(ctx context.Context) {
	if len(a.cfg.Peers) == 0 {
		return
	}
	client := &http.Client{Timeout: 10 * time.Second}
	for sleep(ctx, time.Minute+jitter(time.Minute)) {
		for _, p := range a.cfg.Peers {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, p+"/api/status", nil)
			if err != nil {
				continue
			}
			resp, err := client.Do(req)
			if err != nil {
				a.log.Debug("peer unreachable", "peer", p, "err", err)
				continue
			}
			var st diagnose.Status
			err = json.NewDecoder(resp.Body).Decode(&st)
			resp.Body.Close()
			if err == nil && st.Host != "" {
				a.engine.AddPeer(st.Host, st.Time, st.BadShare, st.Batches)
			}
		}
		if !sleep(ctx, 4*time.Minute) {
			return
		}
	}
}

func (a *Agent) housekeeping(ctx context.Context) {
	for {
		a.metrics.Budget(a.env.Budget.Used())
		a.writer.Prune(a.cfg.Retention.RecordsDays, time.Now())
		if !sleep(ctx, 30*time.Second) {
			return
		}
	}
}

func loopback(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(host)
	return err == nil && ip != nil && ip.IsLoopback()
}

func (a *Agent) handler(ctx context.Context) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(a.metrics.Reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(a.engine.Status())
	})
	// The two POST endpoints start probes or change the diagnosis, so they
	// only answer the local machine.
	mux.HandleFunc("POST /api/capture", func(w http.ResponseWriter, r *http.Request) {
		if !loopback(r) {
			http.Error(w, "local requests only", http.StatusForbidden)
			return
		}
		t := a.cfg.Target(r.URL.Query().Get("target"))
		if t == nil || t.Kind != config.KindHTTPParallel {
			http.Error(w, "unknown http_parallel target", http.StatusBadRequest)
			return
		}
		a.mu.Lock()
		fams := a.families[t.Name]
		a.mu.Unlock()
		if len(fams) == 0 {
			http.Error(w, "target is not running", http.StatusConflict)
			return
		}
		release := a.env.Budget.Heavy()
		b := a.env.RunParallel(ctx, t, fams[0], probe.BatchOpts{})
		release()
		c := worst(b, record.ClassStalled, record.ClassCrawl, record.ClassLossy, record.ClassReset, record.ClassSlow, record.ClassOK)
		if c == nil {
			a.handleBatch(ctx, b, false)
			http.Error(w, "no connection could be established: "+b.Conns[0].Err, http.StatusBadGateway)
			return
		}
		c.Evidence = a.ev.Trigger(ctx, evidence.Request{Trigger: evidence.TriggerManual, Target: t, Conn: c,
			Batch: b, FullRetests: true, Force: true})
		a.handleBatch(ctx, b, false)
		a.transitions(ctx, a.engine.AddBatch(b.Conns), nil)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"bundle": c.Evidence, "dir": a.cfg.EvidenceDir(),
			"connection": c.Local + " to " + c.Remote, "class": c.Class,
			"note": "the bundle is complete after the capture tail and re-tests finish"})
	})
	mux.HandleFunc("POST /api/mark", func(w http.ResponseWriter, r *http.Request) {
		if !loopback(r) {
			http.Error(w, "local requests only", http.StatusForbidden)
			return
		}
		ev := r.URL.Query().Get("event")
		switch ev {
		case record.EventShaperDisabled, record.EventShaperEnabled, record.EventFailover:
			a.emit(record.Obs{Kind: record.ObsEvent, Event: ev, Detail: "marked by the operator"})
			fmt.Fprintln(w, "recorded", ev)
		default:
			http.Error(w, "event must be shaper_disabled, shaper_enabled or failover", http.StatusBadRequest)
		}
	})
	return mux
}
