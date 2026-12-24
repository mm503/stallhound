package assess

import (
	"fmt"
	"math"
	"slices"

	"github.com/mm503/stallhound/internal/record"
)

// A line is affected when at least shortSlowShare of its short requests were
// slow, in at least shortSlowMin batches: the requests of a batch run at the
// same time, so one hiccup can delay many of them. Two lines differ when
// chance alone would give such a difference in slow batches less often than
// shortChance.
const (
	shortSlowMin   = 3
	shortSlowShare = 0.01
	shortChance    = 0.05
)

func affectedLine(s *record.Short) bool {
	return s.SlowBatches >= shortSlowMin && share(s.Slow, s.Sent) >= shortSlowShare
}

// slowOf says how many requests of a line were slow, and in how many batches.
func slowOf(s *record.Short) string {
	return fmt.Sprintf("%d of %d, in %d of %d batches,", s.Slow, s.Sent, s.SlowBatches, s.Batches)
}

// chanceOfMore is the one-sided Fisher exact test: how likely line a would
// have at least its number of slow batches if both lines were alike and the
// slow ones fell on either by chance.
func chanceOfMore(aSlow, aSent, bSlow, bSent int) float64 {
	choose := func(n, k int) float64 { // the logarithm of n over k
		a, _ := math.Lgamma(float64(n + 1))
		b, _ := math.Lgamma(float64(k + 1))
		c, _ := math.Lgamma(float64(n - k + 1))
		return a - b - c
	}
	slow := aSlow + bSlow
	all := choose(aSent+bSent, slow)
	var p float64
	for k := aSlow; k <= min(slow, aSent); k++ {
		p += math.Exp(choose(aSent, k) + choose(bSent, slow-k) - all)
	}
	return p
}

// shortRequests judges the short-request checks: pattern 14 for each target
// whose main line had delayed ones, and a hint when only the backup line
// did. It looks at nothing else in the run, and one check never gives more
// than medium.
func shortRequests(shorts []record.Short) (vs []Verdict, hints []string) {
	for i := range shorts {
		m := &shorts[i]
		if m.Backup {
			continue
		}
		var b *record.Short // the backup line's result, when it can be compared
		unproven := false
		for j := range shorts {
			if o := &shorts[j]; o.Backup && o.Target == m.Target && o.Family == m.Family {
				if o.Line == record.LineProven {
					b = o
				} else {
					unproven = true
				}
			}
		}
		// The requests' target, with the IP family when it has results over both.
		to := m.Target
		if slices.ContainsFunc(shorts, func(o record.Short) bool { return o.Target == m.Target && o.Family != m.Family }) {
			to += " over " + famName(m.Family)
		}
		if !affectedLine(m) {
			if b != nil && affectedLine(b) {
				hints = append(hints, fmt.Sprintf("Your backup line delayed %d of %d short requests to %s; your main line delayed %d of %d.", b.Slow, b.Sent, to, m.Slow, m.Sent))
			}
			continue
		}
		ev := []string{shortEvidence(m, to)}
		seg, conf := SegUnknown, Low
		switch {
		case b == nil && unproven:
			ev = append(ev, "nothing shows that the requests meant for the backup line used it, so the line cannot be told from the server")
		case b == nil:
			ev = append(ev, "only one line was tested, so the line cannot be told from the server")
		case affectedLine(b):
			seg = SegBothLines
			ev = append(ev, "the backup line delayed "+slowOf(b)+" as well, at the same time")
		default:
			seg = SegMainLine
			p := chanceOfMore(m.SlowBatches, m.Batches, b.SlowBatches, b.Batches)
			line := "the backup line delayed " + slowOf(b) + " at the same time"
			if p < shortChance {
				conf = Medium
			} else {
				line += "; a difference that small can be chance"
			}
			ev = append(ev, line)
			if b.Server != "" {
				ev = append(ev, "the backup requests went to another server address, so a fault at the main line's servers would look the same")
			}
		}
		v := verdict(14, seg, conf, ev...)
		v.Groups = []string{m.Group}
		vs = append(vs, v)
	}
	return vs, hints
}

// shortEvidence is the first line of the evidence for a line affected by
// short requests; to names their target. With no full answer there is no
// median to name.
func shortEvidence(m *record.Short, to string) string {
	if m.MedianMs == nil || m.SlowestMs == nil {
		return fmt.Sprintf("none of the %d short requests to %s got a full answer", m.Sent, to)
	}
	return fmt.Sprintf("%d of %d short requests to %s, in %d of %d batches, took at least %d ms longer than the median of %.0f ms, or failed; the slowest answer took %.0f ms",
		m.Slow, m.Sent, to, m.SlowBatches, m.Batches, record.ShortSlowMs, *m.MedianMs, *m.SlowestMs)
}
