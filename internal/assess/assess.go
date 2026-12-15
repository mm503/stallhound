// Package assess turns one on-demand run into verdicts: which failure
// pattern, which path segment, and how confident. It works by comparison:
// a fault confined to one content network, edge, IP family or direction
// rules out everything that network shares with the clean controls. It is
// a pure function of the run: it does no I/O and never reads the clock.
package assess

import (
	"fmt"
	"sort"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// Confidence levels.
const (
	Low    = "low"
	Medium = "medium"
	High   = "high"
)

// Batch is one finished batch of the run.
type Batch struct {
	Conns []*record.Conn
	// InflationMs is how far the ping RTT rose above the idle baseline
	// while the batch ran; nil when no ping ran alongside it.
	InflationMs *float64
}

// Ping is one ping series at one size.
type Ping struct {
	Target string
	Size   int  // 56 or 1472 bytes of payload
	Loaded bool // sent while a batch ran
	Loss   float64
	RTTMs  *float64
}

// Capture is a capture comparison for a group's affected edge.
type Capture struct {
	Group string
	record.Capture
}

// Run is everything one check measured.
type Run struct {
	Batches   []Batch
	Connects  []*record.Conn // tcp_connect results
	Pings     []Ping
	Retests   []record.Retest
	Captures  []Capture
	OpticsRx  *float64 // ISP gateway receive power, when the optics plugin ran
	OpticsLow *float64 // its low-alarm threshold
	Failover  bool     // the firewall's gateway status changed during the run
}

// Verdict names a pattern from the failure catalog and where the fault is.
type Verdict struct {
	Pattern    int
	Name       string
	Segment    string
	Confidence string
	Groups     []string // the target groups it applies to; "all" for run-wide findings
	Evidence   []string
}

// Result is the assessment of one run.
type Result struct {
	Verdicts    []Verdict // empty when no fault was found
	Suggestions []string  // hints that are not verdicts
}

// Fault reports whether the run found a fault.
func (r Result) Fault() bool { return len(r.Verdicts) > 0 }

// Assess applies the rule table to every group with a bad batch, merges
// verdicts that name the whole connection, and adds suggestions.
func Assess(r Run, th config.Classify) Result {
	s := newState(r, th)
	var res Result
	merged := map[string]int{} // pattern|segment -> index, for whole-connection patterns
	for _, g := range s.badGroups() {
		v := s.diagnose(g)
		if !s.reproduced(g) {
			if v.Confidence == High {
				v.Confidence = Medium
			}
			v.Evidence = append(v.Evidence, "seen in one batch only; run again with --repeat to confirm")
		}
		key := fmt.Sprintf("%d|%s", v.Pattern, v.Segment)
		if i, ok := merged[key]; ok {
			res.Verdicts[i].Groups = append(res.Verdicts[i].Groups, g)
			continue
		}
		v.Groups = []string{g}
		if v.Pattern == 2 || v.Pattern == 4 || v.Pattern == 11 {
			merged[key] = len(res.Verdicts)
		}
		res.Verdicts = append(res.Verdicts, v)
	}
	if len(res.Verdicts) == 0 {
		if v, ok := s.bufferbloat(); ok {
			res.Verdicts = append(res.Verdicts, v)
		}
	}
	res.Suggestions = s.suggestions()
	sort.SliceStable(res.Verdicts, func(i, j int) bool { return res.Verdicts[i].Groups[0] < res.Verdicts[j].Groups[0] })
	return res
}

// reproduced reports whether a group's fault showed more than once: in two
// bad batches, in a follow-up re-test, or in a capture that placed the loss.
func (s *state) reproduced(group string) bool {
	n := 0
	for i := range s.batches {
		if s.batches[i].group == group && s.batches[i].isBad() {
			n++
		}
	}
	if n >= 2 {
		return true
	}
	for _, r := range s.retests {
		if r.Group == group && r.Bad > 0 {
			return true
		}
	}
	for _, c := range s.captures {
		if c.Group == group && (c.LossAt == record.LossUpstream || c.LossAt == record.LossLAN) {
			return true
		}
	}
	return false
}
