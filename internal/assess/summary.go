package assess

import (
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
)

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
	inflation             *float64
	flush                 bool
	worst                 *record.Conn
}

func (b *batchSum) isBad() bool { return float64(b.bad) > badShareOpen*float64(b.total) || b.flush }

// loaded reports a batch during which ping latency rose more than
// rttInflationMs over the idle baseline: the bottleneck queue was full.
func (b *batchSum) loaded() bool { return b.inflation != nil && *b.inflation > rttInflationMs }

type connectObs struct{ bad bool }

type state struct {
	th        config.Classify
	batches   []batchSum
	connects  []connectObs
	pings     []Ping
	retests   []record.Retest
	captures  []Capture
	opticsRx  *float64
	opticsLow *float64
	failover  bool
}

func newState(r Run, th config.Classify) *state {
	s := &state{th: th, pings: r.Pings, retests: r.Retests, captures: r.Captures,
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

func classRank(c string) int {
	for i, k := range record.Classes {
		if k == c {
			return i
		}
	}
	return len(record.Classes)
}

func (s *state) summarize(b Batch) batchSum {
	conns := b.Conns
	c0 := conns[0]
	sum := batchSum{t: c0.TS, target: c0.Target, group: c0.Group, family: c0.Family, direction: c0.Direction,
		probe: c0.Probe, edges: map[string]*[2]int{}, inflation: b.InflationMs}
	established, estReset := 0, 0
	var firstEnd, lastEnd time.Time
	for _, c := range conns {
		sum.total++
		bad := record.IsBad(c.Class)
		if bad {
			sum.bad++
		}
		if c.Class == record.ClassReset {
			sum.reset++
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
			sum.oooKnown++
			if classify.HighOOO(c, s.th) {
				sum.highOOO++
			}
			if bad {
				sum.oooBadSum += *c.OOORatio
				sum.oooBadN++
			}
		}
		if (c.Class == record.ClassStalled || c.Class == record.ClassCrawl) && c.Direction == "download" &&
			c.OOORatio != nil && *c.OOORatio <= senderIdleOOO {
			sum.senderIdle++
		}
		if c.ErrKind == record.ErrTTFB {
			sum.zeroByte++
		}
		if c.ConnectMs != nil && c.Bytes < 4096 && (c.ErrKind == record.ErrTLS || c.ErrKind == record.ErrTTFB ||
			c.ErrKind == record.ErrTimeout || c.Class == record.ClassStalled) {
			sum.mtuStall++
		}
		if c.Direction == "upload" && classify.UploadLossy(c, s.th) {
			sum.uploadLossy++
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
		if bad || c.Class == record.ClassReset {
			if sum.worst == nil || classRank(c.Class) < classRank(sum.worst.Class) ||
				c.Class == sum.worst.Class && c.GoodputMbps < sum.worst.GoodputMbps {
				sum.worst = c
			}
		}
	}
	// State flush: every open connection reset within one second, or any
	// reset that coincides with a failover.
	if established >= 3 && estReset == established && lastEnd.Sub(firstEnd) <= time.Second {
		sum.flush = true
	}
	if estReset > 0 && s.failover {
		sum.flush = true
	}
	return sum
}
