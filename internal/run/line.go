package run

import (
	"github.com/mm503/stallhound/internal/classify"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
)

// lineBatch reports whether b can say how fast the line is: a finished
// download batch that is not a re-test and has a measured total.
func lineBatch(b *probe.Batch) bool {
	return b.Refused == 0 && b.TotalMbps > 0 && len(b.Conns) > 0 &&
		b.Conns[0].Retest == "" && b.Conns[0].Direction == "download"
}

// applyLineEstimate stands in for an unconfigured line speed. Each target's
// fastest batch total is a lower bound on the line; every download batch is
// then judged against the fastest other target, and re-classified, so loss
// that a batch caused by filling the line itself is not counted against the
// path. It returns the estimate and how many connections stopped counting
// as bad.
func applyLineEstimate(batches []*probe.Batch, th config.Classify) (probe.LineEstimate, int) {
	est := probe.LineEstimate{}
	for _, b := range batches {
		if lineBatch(b) {
			est[b.Target.Name] = max(est[b.Target.Name], b.TotalMbps)
		}
	}
	excused := 0
	for _, b := range batches {
		line := est.For(b.Target.Name)
		if !lineBatch(b) || line == 0 {
			continue
		}
		self := b.TotalMbps / line
		before := 0
		for _, c := range b.Conns {
			c.SelfLoad = new(self)
			if record.IsBad(c.Class) {
				before++
			}
		}
		b.Stats = classify.Batch(b.Conns, th)
		for _, c := range b.Conns {
			if record.IsBad(c.Class) {
				before--
			}
		}
		excused += before
	}
	return est, excused
}

// lineSpeed settles the line speed the run judges self-congestion by: the
// configured one, else an estimate from the downloads so far, which the
// follow-ups then use too.
func (r *Runner) lineSpeed(st *runState) {
	if c := r.Env.WANCapacityMbps; c > 0 {
		st.rep.LineMbps, st.rep.LineConfigured = c, true
		return
	}
	st.mu.Lock()
	est, excused := applyLineEstimate(st.rep.Batches, r.Cfg.Classify)
	st.mu.Unlock()
	r.Env.DownLine = est
	if len(est) >= 2 { // one target alone is never judged against itself
		for _, v := range est {
			st.rep.LineMbps = max(st.rep.LineMbps, v)
		}
	}
	if excused > 0 {
		st.note("%d connections are not counted as lossy after all: their batch filled your line (about %.0f Mbps, the fastest download in this run) by itself, and the lost packets were its own",
			excused, st.rep.LineMbps)
	}
}
