package assess

import (
	"fmt"
	"sort"
	"time"

	"github.com/mm503/stallhound/internal/classify"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// Tunables of the assessment.
const (
	badShareOpen   = 0.10 // a batch or group above this share is bad
	cleanShare     = 0.05 // a group at or below this share is clean
	senderIdleOOO  = 0.005
	rttInflationMs = 50
	// A server ping needs this many echoes to say anything, and loses
	// packets when more than this share went unanswered: one lost echo in
	// a short series is not loss.
	serverPingMin  = 10
	serverPingLoss = 0.05
	// Out-of-order packets single out a batch's bad connections when they
	// average more than this many times the ratio of the healthy
	// connections beside them.
	oooSingledFactor = 2
	// Re-tests on the same path need this many connections, none of them
	// bad, to say that a fault did not show again.
	cleanRetestMin = 8
	// An upload is one connection: this many clean repeats say the same.
	cleanUploadMin = 2
)

type batchSum struct {
	id                    string // the batch's ID
	target, group, family string
	direction             string
	total, bad            int
	highOOO, oooKnown     int
	oooBadSum, oooOKSum   float64 // out-of-order ratios of the bad and of the healthy connections
	oooBadN, oooOKN       int
	senderIdle, zeroByte  int
	mtuStall, uploadLossy int
	slowUploads           []string // uploads that crawled beside another one, in words
	connectFail, rttInfl  int
	// setupFail counts batches that could not be prepared; estOK counts
	// connections that opened and were not bad.
	setupFail, estOK int
	// wrongAnswer counts measured connections the server answered with an
	// error status or with other bytes than were asked for.
	wrongAnswer int
	edges       map[string]*[2]int // edge -> {total, bad}
	inflation   *float64
	// resets is how many established connections were reset, and openAtReset
	// how many were still open when the first of them was. flushAll says
	// every one of those was reset within a second; flush also covers
	// resets in a run during which the gateway status changed.
	resets, openAtReset int
	flushAll, flush     bool
}

// oooSingled reports whether out-of-order packets set the batch's bad
// connections apart from the healthy ones beside them. The ratio is not a
// loss rate: on a fast line one lost packet puts a whole window out of
// order, so healthy connections show tens of percent, and a bad connection
// with the same ratio has shown nothing of its own. With no healthy
// connection to compare with, the ratio stands by itself.
func (b *batchSum) oooSingled() bool {
	if b.oooBadN == 0 {
		return false
	}
	if b.oooOKN == 0 {
		return true
	}
	return b.oooBadSum/float64(b.oooBadN) > oooSingledFactor*b.oooOKSum/float64(b.oooOKN)
}

func (b *batchSum) isBad() bool { return float64(b.bad) > badShareOpen*float64(b.total) || b.flush }

// loaded reports a batch during which ping latency rose more than
// rttInflationMs over the idle baseline: the bottleneck queue was full.
func (b *batchSum) loaded() bool { return b.inflation != nil && *b.inflation > rttInflationMs }

// unloaded reports a batch during which ping latency was measured and stayed
// within rttInflationMs of the baseline. A batch with no reading is neither
// loaded nor unloaded: nothing was measured beside it.
func (b *batchSum) unloaded() bool { return b.inflation != nil && *b.inflation <= rttInflationMs }

type connectObs struct{ bad bool }

type state struct {
	th        config.Classify
	batches   []batchSum
	connects  []connectObs
	pings     []Ping
	srvPings  []ServerPing
	retests   []record.Retest
	refused   []Refusal
	captures  []Capture
	opticsRx  *float64
	opticsLow *float64
	failover  bool
}

func newState(r Run, th config.Classify) *state {
	s := &state{th: th, pings: r.Pings, srvPings: r.ServerPings, retests: r.Retests, refused: r.Refused, captures: r.Captures,
		opticsRx: r.OpticsRx, opticsLow: r.OpticsLow, failover: r.Failover}
	for _, c := range r.Connects {
		slow := c.ConnectMs != nil && *c.ConnectMs >= 1000
		s.connects = append(s.connects, connectObs{bad: c.ErrKind == record.ErrConnect || slow})
	}
	for _, b := range r.Batches {
		var live []*record.Conn
		for _, c := range b.Conns {
			if c.Retest == "" && c.Probe != config.KindTCPConnect {
				live = append(live, c)
			}
		}
		if len(live) > 0 {
			s.batches = append(s.batches, s.summarize(Batch{Conns: live, InflationMs: b.InflationMs}))
		}
	}
	return s
}

// badGroups are the groups with at least one bad batch, sorted.
func (s *state) badGroups() []string {
	seen := map[string]bool{}
	var out []string
	for i := range s.batches {
		if b := &s.batches[i]; b.isBad() && !seen[b.group] {
			seen[b.group] = true
			out = append(out, b.group)
		}
	}
	sort.Strings(out)
	return out
}

// tied returns the test of whether a follow-up finding belongs to a group's
// fault: it is about a target of the group that had a bad batch, and, when
// it names the batch it followed up on, that batch was one of the bad ones.
// Another target of the group is another path or server: what a follow-up
// showed there neither confirms this fault nor counts against it. A finding
// that names no target is taken as the group's.
func (s *state) tied(group string) func(target, source string) bool {
	targets, ids := map[string]bool{}, map[string]bool{}
	for i := range s.batches {
		if b := &s.batches[i]; b.group == group && b.isBad() {
			targets[b.target], ids[b.id] = true, true
		}
	}
	return func(target, source string) bool {
		return (target == "" || targets[target]) && (source == "" || ids[source])
	}
}

func (s *state) summarize(b Batch) batchSum {
	conns := b.Conns
	c0 := conns[0]
	sum := batchSum{id: c0.Batch, target: c0.Target, group: c0.Group, family: c0.Family, direction: c0.Direction,
		edges: map[string]*[2]int{}, inflation: b.InflationMs}
	var firstEnd, lastEnd time.Time
	var ends []time.Time // when each established connection that was not reset ended
	for _, c := range conns {
		sum.total++
		bad := record.IsBad(c.Class)
		if bad {
			sum.bad++
		}
		if c.Stage == record.StageSetup {
			// Not a connection: the batch could not be prepared. It is a
			// failure, and nothing else can be read from it.
			sum.setupFail++
			continue
		}
		if c.ConnectMs != nil && !bad {
			sum.estOK++
		}
		if c.ConnectMs != nil {
			end := c.TS.Add(time.Duration(c.DurationMs * float64(time.Millisecond)))
			if c.ErrKind == record.ErrReset {
				sum.resets++
				if firstEnd.IsZero() || end.Before(firstEnd) {
					firstEnd = end
				}
				if end.After(lastEnd) {
					lastEnd = end
				}
			} else {
				ends = append(ends, end)
			}
		}
		if c.OOORatio != nil {
			sum.oooKnown++
			if classify.HighOOO(c, s.th) {
				sum.highOOO++
			}
			if bad {
				sum.oooBadSum += *c.OOORatio
				sum.oooBadN++
			} else {
				sum.oooOKSum += *c.OOORatio
				sum.oooOKN++
			}
		}
		if (c.Class == record.ClassStalled || c.Class == record.ClassCrawl) && c.Direction == "download" &&
			c.OOORatio != nil && *c.OOORatio <= senderIdleOOO {
			sum.senderIdle++
		}
		if c.ErrKind == record.ErrTTFB {
			sum.zeroByte++
		}
		if c.ErrKind == record.ErrHTTP {
			sum.wrongAnswer++
		}
		if c.ConnectMs != nil && c.Bytes < 4096 && (c.ErrKind == record.ErrTLS || c.ErrKind == record.ErrTTFB ||
			c.ErrKind == record.ErrTimeout || c.Class == record.ClassStalled) {
			sum.mtuStall++
		}
		if c.Direction == "upload" && classify.UploadLossy(c, s.th) {
			sum.uploadLossy++
		}
		if b := c.Baseline; b != nil && c.Class == record.ClassCrawl {
			sum.slowUploads = append(sum.slowUploads, fmt.Sprintf(
				"the upload to %s over %s ran at %.1f Mbps, while the fastest other upload of the run got %.0f Mbps (%s over %s)",
				c.Target, famName(c.Family), c.GoodputMbps, b.Mbps, b.Target, famName(b.Family)))
		}
		if c.ErrKind == record.ErrConnect {
			sum.connectFail++
		}
		if c.QueueP95Ms != nil && *c.QueueP95Ms > rttInflationMs {
			sum.rttInfl++
		}
		if c.Remote != "" {
			ed := sum.edges[c.Edge()]
			if ed == nil {
				ed = &[2]int{}
				sum.edges[c.Edge()] = ed
			}
			ed[0]++
			if bad {
				ed[1]++
			}
		}
	}
	// State flush: every connection still open at the first reset was reset
	// within one second. Connections that had finished by then were not
	// there to be reset; one that went on past it was, and was not.
	if sum.resets > 0 {
		sum.openAtReset = sum.resets
		for _, end := range ends {
			if end.After(firstEnd) {
				sum.openAtReset++
			}
		}
		sum.flushAll = sum.resets >= 3 && sum.resets == sum.openAtReset && lastEnd.Sub(firstEnd) <= time.Second
	}
	// A reset in a run during which the gateway status changed is read as
	// the same event, though the two are not timed against each other.
	sum.flush = sum.flushAll || sum.resets > 0 && s.failover
	return sum
}
