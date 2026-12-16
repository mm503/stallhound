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

// serverPingWindow is how long a follow-up pings the affected server. A
// variable so tests can shorten it.
var serverPingWindow = 8 * time.Second

// followUpGap is how long after a target's last batch started its first
// re-test may start: the minimum spacing of repeats. A variable so tests can
// shorten it.
var followUpGap = 15 * time.Second

type suspect struct {
	t    *config.Target
	conn *record.Conn
	bad  int
}

// followUps re-tests the worst connection of the targets with the most bad
// or reset connections.
func (r *Runner) followUps(ctx context.Context, st *runState) {
	by := map[string]*suspect{}
	for _, b := range st.rep.Batches {
		if b.Target.Kind != config.KindHTTPParallel || b.Refused != 0 {
			continue
		}
		for _, c := range b.Conns {
			if c.Retest != "" || !record.IsBad(c.Class) && c.Class != record.ClassReset || c.Remote == "" {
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
	// Keep the first re-test as far from the target's last batch as repeats
	// are from each other; the re-tests themselves run back to back.
	st.mu.Lock()
	last := st.lastStart[t.Name]
	st.mu.Unlock()
	if sleepCtx(ctx, followUpGap-time.Since(last)); ctx.Err() != nil {
		return
	}
	wan := r.Cfg.Plugins.WANCapture
	var (
		wg      sync.WaitGroup
		wanErr  error
		wanPath string
	)
	// On every return, wait for the WAN capture before removing its file.
	defer func() {
		wg.Wait()
		if wanPath != "" {
			os.Remove(wanPath)
		}
	}()
	if wan != nil {
		if f, err := os.CreateTemp("", "stallhound-wan-*.pcap"); err == nil {
			wanPath = f.Name()
			f.Close()
			wg.Go(func() { wanErr = evidence.WANCapture(ctx, wan, edge, wanPath) })
			sleepCtx(ctx, 2*time.Second) // let tcpdump start on the firewall
		}
	}
	since := time.Now()
	retests, batches := r.Env.FollowUps(ctx, probe.FollowUpSpec{Target: t, Conn: c, AltPath: r.Cfg.Plugins.AltPath})
	if ctx.Err() != nil {
		return // cut short by Ctrl-C: says nothing about the path
	}
	// FollowUps returns one re-test per batch, in step. A re-test the target
	// refused with 429 or 403 says nothing about the path: its batch is
	// shown, but the re-test does not count.
	for i, b := range batches {
		st.mu.Lock()
		st.rep.Batches = append(st.rep.Batches, b)
		if b.Refused == 0 && i < len(retests) {
			st.rep.Retests = append(st.rep.Retests, retests[i])
		}
		st.mu.Unlock()
		st.emit(BatchDone{Batch: b})
		if b.Refused != 0 && st.first("refused/"+t.Name) {
			st.note("%s refused a re-test with HTTP %d; that re-test is not counted, and %s is skipped for the rest of this run",
				t.Name, b.Refused, t.Name)
		}
	}
	// Ping the server itself, now that nothing else is running: the run's
	// other pings go to fixed hosts.
	if r.Privs.ICMP {
		res, err := r.Env.PingAddr(ctx, edge, serverPingWindow)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			st.skipOnce("ping/"+t.Name, "ping "+t.Name, err.Error())
		case res.Sent > 0:
			st.mu.Lock()
			st.rep.ServerPings = append(st.rep.ServerPings, assess.ServerPing{Target: t.Name, Group: t.Group,
				Addr: edge.String(), Sent: res.Sent, Recv: res.Recv, RTTMs: res.RTTMs})
			st.mu.Unlock()
			st.note("ping to %s's server %s: %d of %d lost", t.Name, edge, res.Sent-res.Recv, res.Sent)
		}
	}
	if r.Privs.Raw {
		tr := r.Env.Trace(ctx, netip.AddrPortFrom(edge, remote.Port()), traceRounds)
		if ctx.Err() != nil {
			return
		}
		trace := Trace{Target: t.Name, Edge: edge.String(), Text: tr.Text()}
		if l, ok := tr.FinalLoss(); ok {
			trace.FinalLoss = &l
		}
		st.mu.Lock()
		st.rep.Traces = append(st.rep.Traces, trace)
		st.mu.Unlock()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return // a capture cut short says nothing either
	}

	capt := record.Capture{Target: t.Name, Edge: edge.String(), Trigger: "follow-up"}
	var local evidence.GapStats
	if r.Cap != nil {
		r.captureFailed(st)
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
