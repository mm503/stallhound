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

// ServerPing is a series of small pings sent, after the batches and with
// nothing else running, to the address a bad connection of a group went to.
// The run's other pings go to fixed hosts and say nothing about that server.
type ServerPing struct {
	Target, Group, Addr string
	Sent, Recv          int
	RTTMs               *float64
}

// Refusal is a target that answered a request of this run with HTTP 429 or
// 403: it was limiting requests from this address.
type Refusal struct {
	Target string
	Code   int
}

// Run is everything one check measured.
type Run struct {
	Batches     []Batch
	Connects    []*record.Conn // tcp_connect results
	Pings       []Ping
	ServerPings []ServerPing
	Retests     []record.Retest
	Refused     []Refusal
	Captures    []Capture
	OpticsRx    *float64       // ISP gateway receive power, when the optics plugin ran
	OpticsLow   *float64       // its low-alarm threshold
	Failover    bool           // the firewall's gateway status changed during the run
	Short       []record.Short // the short-request check, one per line tested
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
// verdicts that name the whole connection, and adds suggestions. A verdict
// none of whose groups reproduced is capped at medium.
func Assess(r Run, th config.Classify) Result {
	s := newState(r, th)
	var res Result
	var repro []bool           // per verdict: some group of it reproduced
	merged := map[string]int{} // pattern|segment -> index, for whole-connection patterns
	for _, g := range s.badGroups() {
		v := s.diagnose(g)
		key := fmt.Sprintf("%d|%s", v.Pattern, v.Segment)
		if i, ok := merged[key]; ok {
			res.Verdicts[i].Groups = append(res.Verdicts[i].Groups, g)
			repro[i] = repro[i] || s.reproduced(g)
			continue
		}
		v.Groups = []string{g}
		if v.Pattern == 2 || v.Pattern == 4 || v.Pattern == 11 {
			merged[key] = len(res.Verdicts)
		}
		res.Verdicts = append(res.Verdicts, v)
		repro = append(repro, s.reproduced(g))
	}
	for i := range res.Verdicts {
		if v := &res.Verdicts[i]; !repro[i] {
			if v.Confidence == High {
				v.Confidence = Medium
			}
			v.Evidence = append(v.Evidence, "not repeated on the same target; run again with --repeat to confirm")
		}
	}
	if len(res.Verdicts) == 0 {
		if v, ok := s.bufferbloat(); ok {
			res.Verdicts = append(res.Verdicts, v)
		}
	}
	delayed, hints := shortRequests(r.Short)
	res.Verdicts = append(res.Verdicts, delayed...)
	res.Suggestions = append(s.suggestions(), hints...)
	sort.SliceStable(res.Verdicts, func(i, j int) bool { return res.Verdicts[i].Groups[0] < res.Verdicts[j].Groups[0] })
	return res
}

// reproduced reports whether a group's fault showed more than once: in two
// bad batches of one stream (target, direction and family), in a follow-up
// re-test of a target that had a bad batch, or in a capture of one that
// placed the loss. One bad batch on each of two targets is not a repeat,
// and neither is a re-test of a target that had none. A backup-line re-test
// counts only when it was shown to use the other line (LineProven) and some
// connection was bad for more than lost packets (onlyLossy).
func (s *state) reproduced(group string) bool {
	type stream struct{ target, direction, family string }
	n := map[stream]int{}
	for i := range s.batches {
		if b := &s.batches[i]; b.group == group && b.isBad() {
			k := stream{b.target, b.direction, b.family}
			if n[k]++; n[k] >= 2 {
				return true
			}
		}
	}
	tied := s.tied(group)
	for _, r := range s.retests {
		if r.Group == group && r.Bad > 0 && tied(r.Target, r.Source) && !(r.Kind == record.RetestAltPath && r.Line != record.LineProven) && !onlyLossy(&r) {
			return true
		}
	}
	for _, c := range s.captures {
		if c.Group == group && tied(c.Target, "") && (c.LossAt == record.LossUpstream || c.LossAt == record.LossLAN) {
			return true
		}
	}
	return false
}
