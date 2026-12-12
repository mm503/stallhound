package evidence

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
)

// triggerInterval is the minimum time between automatic captures of one target.
const triggerInterval = 10 * time.Minute

// Trigger kinds.
const (
	TriggerConnection = "connection"
	TriggerEpisode    = "episode"
	TriggerManual     = "manual"
)

// Request asks for one evidence bundle.
type Request struct {
	Trigger string
	Target  *config.Target
	Conn    *record.Conn    // the affected connection
	Batch   *probe.Batch    // its batch, for the TCP statistics series; may be nil
	Episode *record.Episode // verdict at capture time; may be nil
	// FullRetests runs every follow-up test; otherwise only an edge-pinned
	// batch runs, and only when a WAN capture needs traffic to compare.
	FullRetests bool
	Force       bool // ignore the per-target rate limit
}

// Hooks connect the manager to the rest of the agent.
type Hooks struct {
	OnBatch func(*probe.Batch) // a re-test batch finished
	OnObs   func(record.Obs)   // a capture or re-test result
	Context func() any         // snapshot for context.json
}

// Manifest is manifest.json.
type Manifest struct {
	Bundle   string          `json:"bundle"`
	Time     time.Time       `json:"time"`
	Trigger  string          `json:"trigger"`
	Version  string          `json:"tool_version"`
	Host     string          `json:"host"`
	Target   string          `json:"target"`
	Group    string          `json:"group"`
	URL      string          `json:"url,omitempty"`
	Family   string          `json:"family"`
	Local    string          `json:"local"`
	Remote   string          `json:"remote"`
	Class    string          `json:"class"`
	Verdict  *record.Episode `json:"verdict,omitempty"`
	Capture  *record.Capture `json:"capture,omitempty"`
	Controls []string        `json:"control_targets,omitempty"`
	Files    []string        `json:"files"`
	Notes    []string        `json:"notes,omitempty"`
}

// Manager builds evidence bundles.
type Manager struct {
	cfg   *config.Config
	env   *probe.Env
	cap   *Capturer
	log   *slog.Logger
	hooks Hooks

	mu   sync.Mutex
	last map[string]time.Time
	wg   sync.WaitGroup
}

// NewManager creates the evidence directory.
func NewManager(cfg *config.Config, env *probe.Env, cap *Capturer, log *slog.Logger, hooks Hooks) (*Manager, error) {
	if err := os.MkdirAll(cfg.EvidenceDir(), 0o755); err != nil {
		return nil, err
	}
	return &Manager{cfg: cfg, env: env, cap: cap, log: log, hooks: hooks, last: map[string]time.Time{}}, nil
}

// Wait blocks until running captures finish.
func (m *Manager) Wait() { m.wg.Wait() }

// Trigger starts a capture in the background and returns the bundle name,
// or "" when the target was captured less than ten minutes ago.
func (m *Manager) Trigger(ctx context.Context, req Request) string {
	now := time.Now()
	m.mu.Lock()
	if !req.Force && now.Sub(m.last[req.Target.Name]) < triggerInterval {
		m.mu.Unlock()
		return ""
	}
	m.last[req.Target.Name] = now
	m.mu.Unlock()
	name := now.Format("2006-01-02T150405") + "_" + req.Target.Name
	m.wg.Go(func() {
		if err := m.run(ctx, name, now, req); err != nil {
			m.log.Error("evidence capture failed", "bundle", name, "err", err)
		}
	})
	return name
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func (m *Manager) run(ctx context.Context, name string, now time.Time, req Request) error {
	dir := filepath.Join(m.cfg.EvidenceDir(), name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	c := req.Conn
	man := &Manifest{Bundle: name, Time: now, Trigger: req.Trigger, Version: m.env.Version, Host: m.cfg.HostLabel,
		Target: req.Target.Name, Group: req.Target.Group, URL: req.Target.URL, Family: c.Family, Local: c.Local,
		Remote: c.Remote, Class: c.Class, Verdict: req.Episode}
	note := func(format string, a ...any) { man.Notes = append(man.Notes, fmt.Sprintf(format, a...)) }
	m.log.Info("capturing evidence", "bundle", name, "trigger", req.Trigger, "remote", c.Remote, "class", c.Class)

	remote, _ := netip.ParseAddrPort(c.Remote)
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	local, _ := netip.ParseAddrPort(c.Local)
	edge := remote.Addr()

	// 2. TCP statistics of the affected connection and two healthy siblings.
	if req.Batch != nil {
		if err := writeSeries(filepath.Join(dir, "tcpinfo.jsonl"), req.Batch, c); err != nil {
			note("tcpinfo.jsonl: %v", err)
		}
	}

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		retests   []record.Retest
		tailStart = time.Now()
		wanErr    error
		haveLocal bool
	)
	wan := m.cfg.Plugins.WANCapture
	// 1. Local packet capture: the flow from the ring, plus the tail.
	if m.cap != nil && m.cap.Running() && edge.IsValid() {
		wg.Go(func() {
			f, err := os.Create(filepath.Join(dir, "flow.pcap"))
			if err != nil {
				return
			}
			defer f.Close()
			n, err := m.cap.Dump(f, Match{LocalPort: local.Port(), Remote: remote, Edge: edge}, m.cfg.Capture.Tail.D())
			mu.Lock()
			defer mu.Unlock()
			haveLocal = err == nil
			if n == 0 {
				note("flow.pcap holds no packets: the connection had left the %s capture window", m.cfg.Capture.Window.D())
			}
		})
	} else {
		note("no local packet capture: the capture ring is not running on this host")
	}
	// 5. WAN capture on the firewall.
	if wan != nil && edge.IsValid() {
		wg.Go(func() {
			err := WANCapture(ctx, wan, edge, filepath.Join(dir, "wan.pcap"))
			mu.Lock()
			wanErr = err
			mu.Unlock()
		})
	}
	// 4. Re-tests; these also give the captures traffic to compare.
	if edge.IsValid() && (req.FullRetests || wan != nil) {
		wg.Go(func() {
			if wan != nil {
				time.Sleep(2 * time.Second) // let tcpdump start on the firewall
			}
			r := m.retests(ctx, req, edge, int(local.Port()))
			mu.Lock()
			retests = r
			mu.Unlock()
		})
	}
	// 3. Path traces to the affected edge and to a control target.
	if edge.IsValid() {
		wg.Go(func() {
			var b strings.Builder
			b.WriteString(m.env.Trace(ctx, remote, 100).Text())
			if ctl, ap := m.controlEndpoint(ctx, c.Family); ctl != "" {
				mu.Lock()
				man.Controls = append(man.Controls, ctl)
				mu.Unlock()
				fmt.Fprintf(&b, "\nControl target %s:\n", ctl)
				b.WriteString(m.env.Trace(ctx, ap, 100).Text())
			}
			os.WriteFile(filepath.Join(dir, "trace.txt"), []byte(b.String()), 0o644)
		})
	}
	wg.Wait()

	// Compare losses in the WAN capture against the local capture.
	capRes := &record.Capture{Bundle: name, Target: req.Target.Name, Edge: edge.String(), Trigger: req.Trigger}
	var localGaps, wanGaps GapStats
	if haveLocal {
		if g, err := gapsOfFile(filepath.Join(dir, "flow.pcap"), edge, tailStart); err == nil {
			localGaps = g
			capRes.LocalGapRatio = new(g.Ratio())
		}
	}
	if wan != nil {
		switch {
		case wanErr != nil:
			note("%v", wanErr)
			capRes.LossAt = record.LossUnknown
		default:
			if g, err := gapsOfFile(filepath.Join(dir, "wan.pcap"), edge, time.Time{}); err == nil {
				wanGaps = g
				capRes.WANGapRatio, capRes.WANSegments = new(g.Ratio()), g.Segments
				capRes.LossAt = Compare(localGaps, g)
			}
		}
	}
	man.Capture = capRes

	// 6. Context snapshot.
	if m.hooks.Context != nil {
		writeJSON(filepath.Join(dir, "context.json"), m.hooks.Context())
	}
	if len(retests) > 0 {
		f, err := os.Create(filepath.Join(dir, "retests.jsonl"))
		if err == nil {
			enc := json.NewEncoder(f)
			for _, r := range retests {
				enc.Encode(r)
			}
			f.Close()
		}
	}
	os.WriteFile(filepath.Join(dir, "summary.md"), []byte(summary(man, c, retests, localGaps, wanGaps)), 0o644)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		man.Files = append(man.Files, e.Name())
	}
	man.Files = append(man.Files, "manifest.json")
	sort.Strings(man.Files)
	if err := writeJSON(filepath.Join(dir, "manifest.json"), man); err != nil {
		return err
	}
	if m.cfg.Capture.Zip {
		if err := zipDir(dir); err != nil {
			m.log.Warn("could not zip bundle", "bundle", name, "err", err)
		}
	}
	if m.hooks.OnObs != nil {
		for i := range retests {
			m.hooks.OnObs(record.Obs{TS: time.Now(), Kind: record.ObsRetest, Target: req.Target.Name,
				Group: req.Target.Group, Retest: &retests[i]})
		}
		m.hooks.OnObs(record.Obs{TS: time.Now(), Kind: record.ObsCapture, Target: req.Target.Name,
			Group: req.Target.Group, Capture: capRes})
	}
	m.Prune(time.Now())
	m.log.Info("evidence bundle written", "bundle", name, "loss_at", capRes.LossAt)
	return nil
}

// writeSeries writes the 100 ms TCP_INFO series of the affected connection
// and of two healthy siblings from the same batch.
func writeSeries(path string, b *probe.Batch, affected *record.Conn) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	write := func(c *record.Conn, role string) {
		head, _ := json.Marshal(map[string]string{"local": c.Local, "remote": c.Remote, "role": role, "class": c.Class})
		for _, s := range b.Series[c] {
			body, _ := s.MarshalJSON()
			f.Write(head[:len(head)-1])
			f.Write([]byte{','})
			f.Write(body[1:])
			f.Write([]byte{'\n'})
		}
	}
	write(affected, "affected")
	siblings := 0
	for _, c := range b.Conns {
		if c != affected && c.Class == record.ClassOK && siblings < 2 {
			write(c, "sibling")
			siblings++
		}
	}
	return nil
}

// controlEndpoint resolves the first control download target.
func (m *Manager) controlEndpoint(ctx context.Context, family string) (string, netip.AddrPort) {
	for i := range m.cfg.Targets {
		t := &m.cfg.Targets[i]
		if t.Group != config.ControlGroup || t.URL == "" {
			continue
		}
		u, err := url.Parse(t.URL)
		if err != nil {
			continue
		}
		port := uint16(80)
		if u.Scheme == "https" {
			port = 443
		}
		if ips, err := m.env.DNS.Lookup(ctx, u.Hostname(), family); err == nil && len(ips) > 0 {
			return t.Name, netip.AddrPortFrom(ips[0], port)
		}
	}
	return "", netip.AddrPort{}
}

// retests runs the follow-up tests of the diagnosis engine.
func (m *Manager) retests(ctx context.Context, req Request, edge netip.Addr, localPort int) []record.Retest {
	t := req.Target
	if t.Kind != config.KindHTTPParallel {
		return nil
	}
	if ok, why := m.env.Budget.HeavyAllowed(t.Name); !ok && !req.Force {
		m.log.Info("skipping re-tests", "target", t.Name, "reason", why)
		return nil
	}
	release := m.env.Budget.Heavy()
	defer release()
	family := req.Conn.Family
	var out []record.Retest
	run := func(kind, fam string, o probe.BatchOpts, noteText string) {
		if ctx.Err() != nil {
			return
		}
		o.Retest = kind
		b := m.env.RunParallel(ctx, t, fam, o)
		if b == nil {
			return
		}
		if m.hooks.OnBatch != nil {
			m.hooks.OnBatch(b)
		}
		r := record.Retest{Kind: kind, Target: t.Name, Group: t.Group, Edge: edge.String(), Family: fam,
			LocalPort: o.LocalPort, Total: len(b.Conns), Note: noteText}
		var sum float64
		n, refused := 0, 0
		for _, c := range b.Conns {
			if kind == record.RetestFixedPort && c.ErrKind == record.ErrConnect {
				// Reusing one port to one server can be refused while the
				// previous connection lingers in a NAT or TIME_WAIT table.
				// That says nothing about the path, so it is not counted.
				r.Total--
				refused++
				continue
			}
			if record.IsBad(c.Class) {
				r.Bad++
			}
			if c.OOORatio != nil {
				sum += *c.OOORatio
				n++
			}
		}
		if n > 0 {
			r.MeanOOO = new(sum / float64(n))
		}
		if refused > 0 {
			r.Note = fmt.Sprintf("%d of %d repeats could not connect from the reused port and are not counted", refused, len(b.Conns))
		}
		out = append(out, r)
	}
	// 1. Edge pinning: the affected edge, then the CDN's other edges.
	run(record.RetestEdgePin, family, probe.BatchOpts{PinIP: edge}, "")
	if !req.FullRetests {
		return out
	}
	run(record.RetestOtherEdges, family, probe.BatchOpts{ExcludeIP: edge}, "")
	// 2. Fixed source port: a per-connection path fault follows the port.
	if localPort != 0 {
		run(record.RetestFixedPort, family, probe.BatchOpts{PinIP: edge, LocalPort: localPort, Flows: 4}, "")
	}
	// 3. Family swap.
	other := "ipv6"
	if family == "ipv6" {
		other = "ipv4"
	}
	for _, f := range t.Families {
		if f == other {
			run(record.RetestFamilySwap, other, probe.BatchOpts{}, "")
		}
	}
	// 4. Alternate path through the backup WAN.
	if ap := m.cfg.Plugins.AltPath; ap != nil {
		if src, err := netip.ParseAddr(ap.SourceIP); err == nil && src.Is4() == (family == "ipv4") {
			run(record.RetestAltPath, family, probe.BatchOpts{SourceIP: ap.SourceIP}, "from "+ap.SourceIP)
		}
	}
	return out
}

func fv(p *float64, format string) string {
	if p == nil {
		return "not reported"
	}
	return fmt.Sprintf(format, *p)
}

// summary is summary.md: plain language, ready to paste into an ISP ticket.
func summary(man *Manifest, c *record.Conn, retests []record.Retest, local, wan GapStats) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Transfer fault captured %s\n\n", man.Time.Format("2006-01-02 15:04:05 MST"))
	fmt.Fprintf(&b, "A test download from %s (server %s) ", man.Target, c.Remote)
	switch c.Class {
	case record.ClassStalled:
		fmt.Fprintf(&b, "stopped receiving data for %.1f seconds.", c.LongestStallMs/1000)
	case record.ClassCrawl:
		fmt.Fprintf(&b, "ran at %.2f Mbps while identical downloads started at the same moment ran at %.0f Mbps.", c.GoodputMbps, c.BatchMedianMbps)
	case record.ClassLossy:
		fmt.Fprintf(&b, "received %s of its packets out of order.", fv(pctp(c.OOORatio), "%.1f%%"))
	case record.ClassReset:
		b.WriteString("was cut off mid-transfer.")
	case record.ClassFailed:
		fmt.Fprintf(&b, "failed: %s.", c.Err)
	default:
		fmt.Fprintf(&b, "was classified %q.", c.Class)
	}
	b.WriteString("\n\n## Key numbers\n\n")
	fmt.Fprintf(&b, "- Connection: %s to %s (%s), from host %s\n", c.Local, c.Remote, c.Family, man.Host)
	fmt.Fprintf(&b, "- Received %d bytes at %.2f Mbps; the other connections in the same test averaged %.0f Mbps\n", c.Bytes, c.GoodputMbps, c.BatchMedianMbps)
	fmt.Fprintf(&b, "- Longest pause with no data: %.1f s\n", c.LongestStallMs/1000)
	fmt.Fprintf(&b, "- Packets arriving out of order: %s\n", fv(pctp(c.OOORatio), "%.1f%%"))
	fmt.Fprintf(&b, "- Round-trip time: %s (lowest %s)\n", fv(c.RTTMs, "%.1f ms"), fv(c.MinRTTMs, "%.1f ms"))
	if man.Verdict != nil {
		fmt.Fprintf(&b, "\n## Diagnosis at capture time\n\n%s. Likely location: %s. Confidence: %s.\n\n", man.Verdict.Name, man.Verdict.Segment, man.Verdict.Confidence)
		for _, e := range man.Verdict.Evidence {
			fmt.Fprintf(&b, "- %s\n", e)
		}
	}
	if cp := man.Capture; cp != nil && cp.WANGapRatio != nil {
		b.WriteString("\n## Where the packets go missing\n\n")
		fmt.Fprintf(&b, "A capture on the router's internet-facing port recorded %d data packets from this server; %.1f%% of the data was missing when later packets arrived. ", wan.Segments, 100*wan.Ratio())
		fmt.Fprintf(&b, "At the test computer the figure was %.1f%%.\n\n", 100*local.Ratio())
		switch cp.LossAt {
		case record.LossUpstream:
			b.WriteString("The packets were already missing when they arrived from the ISP, before the customer's router handled them.\n")
		case record.LossLAN:
			b.WriteString("The packets arrived intact from the ISP and went missing inside the home network.\n")
		case record.LossNone:
			b.WriteString("No loss occurred during this capture; the fault was not active for these connections.\n")
		default:
			b.WriteString("The capture does not settle where the loss occurs.\n")
		}
	}
	if len(retests) > 0 {
		b.WriteString("\n## Repeat tests\n\n")
		for _, r := range retests {
			fmt.Fprintf(&b, "- %s (%s): %d of %d connections affected\n", strings.ReplaceAll(r.Kind, "_", " "), r.Family, r.Bad, r.Total)
		}
	}
	for _, n := range man.Notes {
		fmt.Fprintf(&b, "\nNote: %s\n", n)
	}
	return b.String()
}

func pctp(p *float64) *float64 {
	if p == nil {
		return nil
	}
	return new(*p * 100)
}

func zipDir(dir string) error {
	out, err := os.Create(dir + ".zip")
	if err != nil {
		return err
	}
	zw := zip.NewWriter(out)
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		w, err := zw.Create(filepath.Join(filepath.Base(dir), d.Name()))
		if err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(w, f)
		return err
	})
	if cerr := zw.Close(); err == nil {
		err = cerr
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(dir + ".zip")
		return err
	}
	return os.RemoveAll(dir)
}

// Prune deletes bundles older than the retention period, then the oldest
// ones until the evidence directory fits its size limit.
func (m *Manager) Prune(now time.Time) {
	root := m.cfg.EvidenceDir()
	entries, _ := os.ReadDir(root)
	type bundle struct {
		path string
		size int64
	}
	var bundles []bundle // names start with a timestamp, so they sort by age
	var total int64
	cut := now.AddDate(0, 0, -m.cfg.Retention.EvidenceDays).Format("2006-01-02T150405")
	for _, e := range entries {
		p := filepath.Join(root, e.Name())
		if len(e.Name()) < len(cut) {
			continue // not a bundle
		}
		if e.Name()[:len(cut)] < cut {
			os.RemoveAll(p)
			continue
		}
		var size int64
		filepath.WalkDir(p, func(_ string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				if info, ierr := d.Info(); ierr == nil {
					size += info.Size()
				}
			}
			return nil
		})
		bundles = append(bundles, bundle{p, size})
		total += size
	}
	for len(bundles) > 1 && total > int64(m.cfg.Retention.EvidenceBytes) {
		os.RemoveAll(bundles[0].path)
		total -= bundles[0].size
		bundles = bundles[1:]
	}
}
