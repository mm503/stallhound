package run

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/evidence"
	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
)

// maxFollowUpTargets bounds how long follow-ups take.
const maxFollowUpTargets = 2

type suspect struct {
	t    *config.Target
	conn *record.Conn
	bad  int
}

// followUps re-tests the worst connection of the targets with the most bad
// connections.
func (r *Runner) followUps(ctx context.Context, st *runState) {
	by := map[string]*suspect{}
	for _, b := range st.rep.Batches {
		if b.Target.Kind != config.KindHTTPParallel || b.Refused != 0 {
			continue
		}
		for _, c := range b.Conns {
			if c.Retest != "" || !record.IsBad(c.Class) || c.Remote == "" {
				continue
			}
			s := by[b.Target.Name]
			if s == nil {
				s = &suspect{t: b.Target, conn: c}
				by[b.Target.Name] = s
			}
			s.bad++
			if c.GoodputMbps < s.conn.GoodputMbps {
				s.conn = c
			}
		}
	}
	var list []*suspect
	for _, s := range by {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].bad != list[j].bad {
			return list[i].bad > list[j].bad
		}
		return list[i].t.Name < list[j].t.Name
	})
	if len(list) == 0 {
		return
	}
	st.emit(Phase{"follow-ups"})
	for _, s := range list[:min(len(list), maxFollowUpTargets)] {
		if ctx.Err() != nil {
			return
		}
		r.followUp(ctx, st, s.t, s.conn)
	}
}

func (r *Runner) followUp(ctx context.Context, st *runState, t *config.Target, c *record.Conn) {
	remote, err := netip.ParseAddrPort(c.Remote)
	if err != nil {
		return
	}
	edge := remote.Addr().Unmap()
	wan := r.Cfg.Plugins.WANCapture
	var (
		wg      sync.WaitGroup
		wanErr  error
		wanPath string
	)
	if wan != nil {
		if f, err := os.CreateTemp("", "stallhound-wan-*.pcap"); err == nil {
			wanPath = f.Name()
			f.Close()
			defer os.Remove(wanPath)
			wg.Go(func() { wanErr = evidence.WANCapture(ctx, wan, edge, wanPath) })
			sleepCtx(ctx, 2*time.Second) // let tcpdump start on the firewall
		}
	}
	since := time.Now()
	retests, batches := r.Env.FollowUps(ctx, probe.FollowUpSpec{Target: t, Conn: c, AltPath: r.Cfg.Plugins.AltPath})
	for _, b := range batches {
		st.mu.Lock()
		st.rep.Batches = append(st.rep.Batches, b)
		st.mu.Unlock()
		st.emit(BatchDone{Batch: b})
	}
	st.mu.Lock()
	st.rep.Retests = append(st.rep.Retests, retests...)
	st.mu.Unlock()
	if r.Privs.Raw && ctx.Err() == nil {
		tr := r.Env.Trace(ctx, netip.AddrPortFrom(edge, remote.Port()), traceRounds)
		trace := Trace{Target: t.Name, Edge: edge.String(), Text: tr.Text()}
		if l, ok := tr.FinalLoss(); ok {
			trace.FinalLoss = &l
		}
		st.mu.Lock()
		st.rep.Traces = append(st.rep.Traces, trace)
		st.mu.Unlock()
	}
	wg.Wait()

	capt := record.Capture{Target: t.Name, Edge: edge.String(), Trigger: "follow-up"}
	var local evidence.GapStats
	if r.Cap != nil {
		var buf bytes.Buffer
		if _, err := r.Cap.DumpAll(&buf); err == nil {
			if g, err := evidence.Gaps(bytes.NewReader(buf.Bytes()), edge, since); err == nil && g.Segments > 0 {
				local = g
				capt.LocalGapRatio = new(g.Ratio())
			}
		}
	}
	if wanPath != "" {
		if wanErr != nil {
			capt.LossAt = record.LossUnknown
			st.note("WAN capture: %v", wanErr)
		} else if f, err := os.Open(wanPath); err == nil {
			g, err := evidence.Gaps(f, edge, time.Time{})
			f.Close()
			if err == nil {
				capt.WANGapRatio, capt.WANSegments = new(g.Ratio()), g.Segments
				capt.LossAt = evidence.Compare(local, g)
			}
		}
	}
	if capt.LocalGapRatio != nil || capt.LossAt != "" {
		st.mu.Lock()
		st.rep.Captures = append(st.rep.Captures, assess.Capture{Group: t.Group, Capture: capt})
		st.mu.Unlock()
	}
}
