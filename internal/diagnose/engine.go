// Package diagnose turns connection classes into verdicts: which failure
// pattern, which path segment, and how confident. It works by comparison:
// a fault confined to one CDN, edge IP, IP family or direction rules out
// everything that CDN shares with the clean controls.
package diagnose

import (
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/classify"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// Tunables of the engine.
const (
	badShareOpen   = 0.10 // a batch or group above this share is bad
	cleanShare     = 0.05 // a group at or below this share is clean
	highLoad       = 0.80 // WAN load above which a batch only counts toward pattern 4
	shortWindow    = time.Hour
	longWindow     = 24 * time.Hour
	historyDays    = 8
	streamIdle     = 2 * time.Hour // a stream silent this long no longer holds an episode open
	senderIdleOOO  = 0.005
	rttInflationMs = 50
)

// Confidence levels.
const (
	Low    = "low"
	Medium = "medium"
	High   = "high"
)

// Verdict names a pattern from the failure catalog and where the fault is.
type Verdict struct {
	Pattern    int
	Name       string
	Segment    string
	Confidence string
	Evidence   []string
}

// FollowUp asks for the targeted re-tests of an episode.
type FollowUp struct {
	Group     string
	Target    string
	Family    string
	Edge      string
	LocalPort int
	Conn      *record.Conn // the worst recent connection of the group
}

// Transition reports an episode opening, changing verdict or closing.
type Transition struct {
	Episode  record.Episode
	FollowUp *FollowUp // set when the episode opens
}

type batchSum struct {
	t                     time.Time
	target, group, family string
	direction, probe      string
	total, bad, reset     int
	highOOO, oooKnown     int
	oooBadSum             float64
	oooBadN               int
	senderIdle, zeroByte  int
	mtuStall, uploadLossy int
	connectFail, rttInfl  int
	edges                 map[string]*[2]int // edge -> {total, bad}
	wanLoad               *float64
	flush                 bool
	worst                 *record.Conn
}

func (b *batchSum) isBad() bool  { return float64(b.bad) > badShareOpen*float64(b.total) || b.flush }
func (b *batchSum) loaded() bool { return b.wanLoad != nil && *b.wanLoad > highLoad }

// A stream is one target over one family in one direction. Episodes are
// per group, but consecutive batches are counted per stream so that a clean
// target does not mask a bad one in the same group.
type streamKey struct{ group, target, direction, family string }

type stream struct {
	consecBad, consecClean int
	last                   time.Time
}

type icmpObs struct {
	t      time.Time
	target string
	size   int
	loss   float64
}

type connectObs struct {
	t        time.Time
	bad      bool
	nearLoad bool // within 20 s after a batch started
}

type eventObs struct {
	t    time.Time
	name string
}

type captureObs struct {
	t     time.Time
	group string
	c     record.Capture
}

type retestObs struct {
	t time.Time
	r record.Retest
}

type opticsObs struct {
	t       time.Time
	rx, low float64
}

type peerObs struct {
	t        time.Time
	badShare float64
	batches  int
}

type hourCell struct{ bad, total, rttInfl int }

type episode struct {
	rec record.Episode
}

// Engine keeps the rolling windows and the open episodes.
type Engine struct {
	host string
	th   config.Classify

	mu        sync.Mutex
	now       time.Time
	batches   []batchSum
	icmp      []icmpObs
	connects  []connectObs
	events    []eventObs
	captures  []captureObs
	retests   []retestObs
	optics    []opticsObs
	ifErrors  []icmpObs // reuse: loss holds the error count
	peers     map[string]peerObs
	hourly    map[string]map[string]*[24]hourCell // group -> date -> hour
	streams   map[streamKey]*stream
	episodes  map[string]*episode
	lastBatch time.Time
}

// New returns an engine for one probe host.
func New(host string, th config.Classify) *Engine {
	return &Engine{host: host, th: th, peers: map[string]peerObs{},
		hourly: map[string]map[string]*[24]hourCell{}, streams: map[streamKey]*stream{}, episodes: map[string]*episode{}}
}

func (e *Engine) advance(t time.Time) {
	if t.After(e.now) {
		e.now = t
	}
}

func prune[T any](s []T, keep func(T) bool) []T {
	i := 0
	for i < len(s) && !keep(s[i]) {
		i++
	}
	return s[i:]
}

func (e *Engine) pruneAll() {
	cut := e.now.Add(-longWindow)
	e.batches = prune(e.batches, func(b batchSum) bool { return b.t.After(cut) })
	e.icmp = prune(e.icmp, func(o icmpObs) bool { return o.t.After(cut) })
	e.ifErrors = prune(e.ifErrors, func(o icmpObs) bool { return o.t.After(cut) })
	e.connects = prune(e.connects, func(o connectObs) bool { return o.t.After(cut) })
	e.events = prune(e.events, func(o eventObs) bool { return o.t.After(cut) })
	e.captures = prune(e.captures, func(o captureObs) bool { return o.t.After(cut) })
	e.retests = prune(e.retests, func(o retestObs) bool { return o.t.After(cut) })
	e.optics = prune(e.optics, func(o opticsObs) bool { return o.t.After(cut) })
	oldest := e.now.AddDate(0, 0, -historyDays).Format("2006-01-02")
	for _, days := range e.hourly {
		for d := range days {
			if d < oldest {
				delete(days, d)
			}
		}
	}
}

func (e *Engine) eventNear(name string, t time.Time, within time.Duration) bool {
	for _, ev := range e.events {
		if ev.name == name && ev.t.Sub(t).Abs() <= within {
			return true
		}
	}
	return false
}

func classRank(c string) int {
	for i, k := range record.Classes {
		if k == c {
			return i
		}
	}
	return len(record.Classes)
}

func (e *Engine) summarize(conns []*record.Conn) batchSum {
	c0 := conns[0]
	s := batchSum{t: c0.TS, target: c0.Target, group: c0.Group, family: c0.Family, direction: c0.Direction,
		probe: c0.Probe, edges: map[string]*[2]int{}, wanLoad: c0.WANLoad}
	established, estReset := 0, 0
	var firstEnd, lastEnd time.Time
	for _, c := range conns {
		s.total++
		bad := record.IsBad(c.Class)
		if bad {
			s.bad++
		}
		if c.Class == record.ClassReset {
			s.reset++
		}
		if c.ConnectMs != nil {
			established++
			if c.ErrKind == record.ErrReset {
				estReset++
				end := c.TS.Add(time.Duration(c.DurationMs * float64(time.Millisecond)))
				if firstEnd.IsZero() || end.Before(firstEnd) {
					firstEnd = end
				}
				if end.After(lastEnd) {
					lastEnd = end
				}
			}
		}
		if c.OOORatio != nil {
			s.oooKnown++
			if classify.HighOOO(c, e.th) {
				s.highOOO++
			}
			if bad {
				s.oooBadSum += *c.OOORatio
				s.oooBadN++
			}
		}
		if (c.Class == record.ClassStalled || c.Class == record.ClassCrawl) && c.Direction == "download" &&
			c.OOORatio != nil && *c.OOORatio <= senderIdleOOO {
			s.senderIdle++
		}
		if c.ErrKind == record.ErrTTFB {
			s.zeroByte++
		}
		if c.ConnectMs != nil && c.Bytes < 4096 && (c.ErrKind == record.ErrTLS || c.ErrKind == record.ErrTTFB ||
			c.ErrKind == record.ErrTimeout || c.Class == record.ClassStalled) {
			s.mtuStall++
		}
		if c.Direction == "upload" && classify.UploadLossy(c, e.th) {
			s.uploadLossy++
		}
		if c.ErrKind == record.ErrConnect {
			s.connectFail++
		}
		if c.QueueP95Ms != nil && *c.QueueP95Ms > rttInflationMs {
			s.rttInfl++
		}
		if c.Remote != "" {
			ed := s.edges[c.Edge()]
			if ed == nil {
				ed = &[2]int{}
				s.edges[c.Edge()] = ed
			}
			ed[0]++
			if bad {
				ed[1]++
			}
		}
		if bad || c.Class == record.ClassReset {
			if s.worst == nil || classRank(c.Class) < classRank(s.worst.Class) ||
				c.Class == s.worst.Class && c.GoodputMbps < s.worst.GoodputMbps {
				s.worst = c
			}
		}
	}
	// State flush: every open connection reset within one second, or any
	// reset that coincides with a failover.
	if established >= 3 && estReset == established && lastEnd.Sub(firstEnd) <= time.Second {
		s.flush = true
	}
	if estReset > 0 && e.eventNear(record.EventFailover, lastEnd, 90*time.Second) {
		s.flush = true
	}
	return s
}

// AddBatch feeds one classified batch (all connections share a batch ID) and
// returns any episode transitions it caused.
func (e *Engine) AddBatch(conns []*record.Conn) []Transition {
	var live []*record.Conn
	for _, c := range conns {
		if c.Retest == "" {
			live = append(live, c)
		}
	}
	if len(live) == 0 {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.advance(live[0].TS)
	if live[0].Probe == config.KindTCPConnect {
		for _, c := range live {
			slow := c.ConnectMs != nil && *c.ConnectMs >= 1000
			e.connects = append(e.connects, connectObs{c.TS, c.ErrKind == record.ErrConnect || slow,
				c.TS.Sub(e.lastBatch) >= 0 && c.TS.Sub(e.lastBatch) <= 20*time.Second})
		}
		return nil
	}
	s := e.summarize(live)
	e.batches = append(e.batches, s)
	e.lastBatch = s.t
	e.pruneAll()

	days := e.hourly[s.group]
	if days == nil {
		days = map[string]*[24]hourCell{}
		e.hourly[s.group] = days
	}
	d := s.t.Format("2006-01-02")
	if days[d] == nil {
		days[d] = &[24]hourCell{}
	}
	cell := &days[d][s.t.Hour()]
	cell.bad += s.bad
	cell.total += s.total
	cell.rttInfl += s.rttInfl

	k := streamKey{s.group, s.target, s.direction, s.family}
	st := e.streams[k]
	if st == nil {
		st = &stream{}
		e.streams[k] = st
	}
	st.last = s.t
	if s.isBad() {
		st.consecBad++
		st.consecClean = 0
	} else {
		st.consecClean++
		st.consecBad = 0
	}

	var out []Transition
	ep := e.episodes[s.group]
	switch {
	case ep == nil && (st.consecBad >= 2 || s.flush):
		v := e.diagnose(s.group)
		ep = &episode{rec: record.Episode{
			ID:    fmt.Sprintf("ep-%s-%s", s.t.UTC().Format("20060102T150405"), s.group),
			State: "open", Group: s.group, Start: s.t,
		}}
		e.apply(ep, v)
		e.episodes[s.group] = ep
		tr := Transition{Episode: ep.rec}
		if w := e.worstConn(s.group); w != nil {
			f := &FollowUp{Group: s.group, Target: w.Target, Family: w.Family, Edge: w.Edge(), Conn: w}
			if ap, err := parsePort(w.Local); err == nil {
				f.LocalPort = ap
			}
			tr.FollowUp = f
		}
		out = append(out, tr)
	case ep != nil && e.groupClean(s.group):
		// Closing keeps the verdict, unless the shaper toggle explains it.
		if v := e.diagnose(s.group); v.Pattern == 5 {
			e.apply(ep, v)
		}
		ep.rec.State, ep.rec.End = "close", s.t
		out = append(out, Transition{Episode: ep.rec})
		delete(e.episodes, s.group)
	}
	return append(out, e.reevaluate(s.group)...)
}

func (e *Engine) groupClean(group string) bool {
	seen := false
	for k, st := range e.streams {
		if k.group != group || e.now.Sub(st.last) > streamIdle {
			continue
		}
		seen = true
		if st.consecClean < 2 {
			return false
		}
	}
	return seen
}

func (e *Engine) worstConn(group string) *record.Conn {
	cut := e.now.Add(-shortWindow)
	for i := len(e.batches) - 1; i >= 0; i-- {
		b := &e.batches[i]
		if b.t.Before(cut) {
			break
		}
		if b.group == group && b.worst != nil {
			return b.worst
		}
	}
	return nil
}

func (e *Engine) apply(ep *episode, v Verdict) bool {
	changed := ep.rec.Pattern != v.Pattern || ep.rec.Confidence != v.Confidence
	ep.rec.Pattern, ep.rec.Name, ep.rec.Segment = v.Pattern, v.Name, v.Segment
	ep.rec.Confidence, ep.rec.Evidence = v.Confidence, v.Evidence
	_, bad, total := e.groupShare(ep.rec.Group)
	if total > 0 {
		ep.rec.BadShare = float64(bad) / float64(total)
	}
	return changed
}

// reevaluate refreshes the verdict of open episodes; only is "" for all.
func (e *Engine) reevaluate(only string) []Transition {
	var out []Transition
	groups := make([]string, 0, len(e.episodes))
	for g := range e.episodes {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	for _, g := range groups {
		if only != "" && g != only {
			continue
		}
		ep := e.episodes[g]
		v := e.diagnose(g)
		if v.Pattern == 0 && ep.rec.Pattern != 0 {
			continue // do not downgrade a verdict to "unclassified"
		}
		if e.apply(ep, v) {
			ep.rec.State = "update"
			out = append(out, Transition{Episode: ep.rec})
		}
	}
	return out
}

// AddObs feeds an auxiliary observation and returns any verdict changes.
func (e *Engine) AddObs(o *record.Obs) []Transition {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.advance(o.TS)
	switch o.Kind {
	case record.ObsICMP:
		if o.LossRatio != nil {
			e.icmp = append(e.icmp, icmpObs{o.TS, o.Target, o.Size, *o.LossRatio})
		}
		return nil
	case record.ObsContext:
		if o.OpticsRx != nil && o.OpticsLow != nil {
			e.optics = append(e.optics, opticsObs{o.TS, *o.OpticsRx, *o.OpticsLow})
		}
		if o.IfErrors != nil && *o.IfErrors > 0 {
			e.ifErrors = append(e.ifErrors, icmpObs{t: o.TS, loss: float64(*o.IfErrors)})
		}
		return nil
	case record.ObsEvent:
		e.events = append(e.events, eventObs{o.TS, o.Event})
	case record.ObsCapture:
		if o.Capture == nil {
			return nil
		}
		e.captures = append(e.captures, captureObs{o.TS, o.Group, *o.Capture})
	case record.ObsRetest:
		if o.Retest == nil {
			return nil
		}
		e.retests = append(e.retests, retestObs{o.TS, *o.Retest})
	default:
		return nil
	}
	return e.reevaluate("")
}

// AddPeer records another probe host's recent result (pattern 13).
func (e *Engine) AddPeer(host string, t time.Time, badShare float64, batches int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.peers[host] = peerObs{t, badShare, batches}
}

// Active returns the open episodes, sorted by group.
func (e *Engine) Active() []record.Episode {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]record.Episode, 0, len(e.episodes))
	for _, ep := range e.episodes {
		out = append(out, ep.rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Group < out[j].Group })
	return out
}

// Status is this host's summary for peers and for `stallhound status`.
type Status struct {
	Host     string                `json:"host"`
	Time     time.Time             `json:"time"`
	Batches  int                   `json:"batches_1h"`
	BadShare float64               `json:"bad_share_1h"`
	Groups   map[string]GroupShare `json:"groups"`
	Episodes []record.Episode      `json:"episodes"`
}

// GroupShare is one group's last-hour result.
type GroupShare struct {
	Batches  int     `json:"batches"`
	Conns    int     `json:"connections"`
	BadShare float64 `json:"bad_share"`
}

// Status summarises the last hour.
func (e *Engine) Status() Status {
	active := e.Active()
	e.mu.Lock()
	defer e.mu.Unlock()
	st := Status{Host: e.host, Time: e.now, Groups: map[string]GroupShare{}, Episodes: active}
	bad, total := 0, 0
	for g, s := range e.groupStats(false) {
		st.Groups[g] = GroupShare{s.batches, s.total, s.share()}
		st.Batches += s.batches
		bad += s.bad
		total += s.total
	}
	if total > 0 {
		st.BadShare = float64(bad) / float64(total)
	}
	return st
}

func parsePort(hostport string) (int, error) {
	var port int
	i := len(hostport) - 1
	for i >= 0 && hostport[i] != ':' {
		i--
	}
	_, err := fmt.Sscanf(hostport[i+1:], "%d", &port)
	return port, err
}

// Replay feeds recorded connections and observations through a fresh engine
// in time order and returns every episode transition. Connections that share
// a batch ID form one batch.
func Replay(host string, th config.Classify, conns []record.Conn, obs []record.Obs) ([]Transition, *Engine) {
	e := New(host, th)
	obs = slices.Clone(obs)
	sort.SliceStable(obs, func(i, j int) bool { return obs[i].TS.Before(obs[j].TS) })
	var out []Transition
	oi := 0
	flushObs := func(until time.Time) {
		for oi < len(obs) && !obs[oi].TS.After(until) {
			if obs[oi].Kind != record.ObsEpisode {
				out = append(out, e.AddObs(&obs[oi])...)
			}
			oi++
		}
	}
	for i := 0; i < len(conns); {
		j := i
		var batch []*record.Conn
		for j < len(conns) && conns[j].Batch == conns[i].Batch && conns[j].Target == conns[i].Target {
			batch = append(batch, &conns[j])
			j++
		}
		flushObs(conns[i].TS)
		out = append(out, e.AddBatch(batch)...)
		i = j
	}
	if oi < len(obs) {
		flushObs(obs[len(obs)-1].TS)
	}
	return out, e
}
