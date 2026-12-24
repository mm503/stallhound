package probe

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// ShortResult is one short-request check.
type ShortResult struct {
	Lines []record.Short // the main line's result, then the backup line's
	// BackupDropped is why the backup line has no result, when it was to be
	// tested.
	BackupDropped string
	// Refused is the HTTP status (429 or 403) with which the server turned
	// the main line's requests away, or 0. That line then has no result.
	Refused int
}

// shortLine collects the answers over one line.
type shortLine struct {
	backup bool
	ips    []netip.Addr
	dial   DialOpts

	mu      sync.Mutex
	done    int
	failed  int
	ttfb    []float64    // of the requests that were answered in full
	batchOf []int        // the batch of each of those
	slowIn  map[int]bool // the batches in which one failed
	batches int
	refused int
	// What the answers said about the line: the public addresses they
	// reported, whether one was this computer's own (nothing translates it,
	// so it does not tell lines apart), and whether one reported none.
	seen   map[netip.Addr]bool
	own    bool
	silent bool
}

// add records one finished request of the numbered batch and returns how many
// there are now.
func (l *shortLine) add(r *FlowResult, batch int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.done++
	switch {
	case backOffStatus(r.Status):
		l.refused = r.Status
	case !r.Rec.Complete || r.Rec.TTFBMs == nil:
		l.failed++
		if l.slowIn == nil {
			l.slowIn = map[int]bool{}
		}
		l.slowIn[batch] = true
	default:
		l.ttfb = append(l.ttfb, *r.Rec.TTFBMs)
		l.batchOf = append(l.batchOf, batch)
		a, ok := traceAddr(r.Body)
		if !ok {
			l.silent = true
			break
		}
		if l.seen == nil {
			l.seen = map[netip.Addr]bool{}
		}
		l.seen[a] = true
		if local, err := netip.ParseAddrPort(r.Rec.Local); err == nil && local.Addr().Unmap() == a {
			l.own = true
		}
	}
	return l.done
}

func (l *shortLine) refusal() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.refused
}

// result counts the slow requests against the line's own median, so a line
// that is slower but steady has none.
func (l *shortLine) result(t *config.Target, host, family string) record.Short {
	s := record.Short{Target: t.Name, Host: host, Group: t.Group, Family: family, Backup: l.backup,
		Sent: l.done, Slow: l.failed, Failed: l.failed, Batches: l.batches}
	slowIn := map[int]bool{}
	maps.Copy(slowIn, l.slowIn)
	if n := len(l.ttfb); n > 0 {
		sorted := slices.Sorted(slices.Values(l.ttfb))
		median, slowest := (sorted[(n-1)/2]+sorted[n/2])/2, sorted[n-1]
		s.MedianMs, s.SlowestMs = &median, &slowest
		for i, v := range l.ttfb {
			if v-median >= record.ShortSlowMs {
				s.Slow++
				slowIn[l.batchOf[i]] = true
			}
		}
	}
	s.SlowBatches = len(slowIn)
	return s
}

// compareLines says from the answers whether the two lines were different
// ones: record.LineProven, LineSame or LineUnproven. The addresses stay in
// memory: they are never printed or logged.
func compareLines(main, backup *shortLine) string {
	if main.own || backup.own {
		return record.LineUnproven
	}
	for a := range backup.seen {
		if main.seen[a] {
			return record.LineSame
		}
	}
	if main.silent || backup.silent || len(main.seen) == 0 || len(backup.seen) == 0 {
		return record.LineUnproven
	}
	return record.LineProven
}

// RunShort makes t.Requests small requests, each on a connection of its own,
// and counts the slow ones. It sends them in batches of t.Flows in parallel,
// spaced so that they average t.Rate a second; a slow request does not hold
// up the next batch. With b, it makes as many over the second line, the
// batches taking turns, so both lines see the same conditions. progress, when not nil, is
// told after each request; it is called from several goroutines. The error
// says why the check could not run; a check cut short by ctx returns ctx's
// error and no result.
func (e *Env) RunShort(ctx context.Context, t *config.Target, family string, b *Backup, progress func(backup bool, done, total int)) (*ShortResult, error) {
	p, err := e.prepare(ctx, t, family)
	if err != nil {
		// A refused preparing request refuses the target, as a refused
		// request of the check does.
		var se *StatusError
		if errors.As(err, &se) && backOffStatus(se.Code) {
			return &ShortResult{Refused: se.Code}, nil
		}
		return nil, err
	}
	u, err := url.Parse(p.url)
	if err != nil {
		return nil, err
	}
	out := &ShortResult{}
	lines := []*shortLine{{ips: p.ips}}
	var before string // the line proof made ahead of the requests
	if b != nil && b.Family() == family {
		if before = e.lineProof(ctx, b); before == record.LineSame {
			out.BackupDropped = sameLine
		} else {
			l := &shortLine{backup: true, ips: p.ips, dial: DialOpts{SourceIP: b.SourceIP}}
			if b.Server.IsValid() {
				l.ips = []netip.Addr{b.Server}
			}
			lines = append(lines, l)
		}
	}
	// Each request takes a new local port. Reusing one that is still closing
	// would make connections fail that the path would have carried.
	total := t.Requests * len(lines)
	if have := e.Cfg.Capture.PortHi - e.Cfg.Capture.PortLo + 1; have < total {
		return nil, fmt.Errorf("it makes %d requests, each from its own port, and capture.port_range has %d", total, have)
	}
	batch, start := e.NewBatchID(), time.Now()
	tick := time.NewTicker(time.Duration(float64(time.Second) * float64(t.Flows) / t.Rate))
	defer tick.Stop()
	var wg sync.WaitGroup
	perLine := (t.Requests + t.Flows - 1) / t.Flows // the last one may be smaller
	for i := range perLine * len(lines) {
		// Batch 0 waits for a tick too, so the ticker spaces it from the
		// preparing requests.
		select {
		case <-tick.C:
		case <-ctx.Done():
		}
		if ctx.Err() != nil || lines[0].refusal() != 0 {
			break
		}
		l := lines[i%len(lines)]
		if l.refusal() != 0 {
			continue // the backup line's: the main line keeps its pace
		}
		l.batches++
		turn := i / len(lines)
		for n := turn * t.Flows; n < min((turn+1)*t.Flows, t.Requests); n++ {
			wg.Go(func() {
				r := e.RunFlow(ctx, FlowSpec{Probe: config.KindHTTPShort, Batch: batch, Target: t, Index: n*len(lines) + i%len(lines), Family: family, URL: p.url,
					Header: p.hdr, IP: l.ips[n%len(l.ips)], Dial: l.dial, Timeout: t.Timeout.D(), Small: true, TSOverlay: start})
				done := l.add(r, turn)
				if progress != nil && ctx.Err() == nil {
					progress(l.backup, done, t.Requests)
				}
			})
		}
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	main := lines[0]
	if code := main.refusal(); code != 0 {
		return &ShortResult{Refused: code}, nil
	}
	out.Lines = []record.Short{main.result(t, u.Hostname(), family)}
	if len(lines) == 1 {
		return out, nil
	}
	backup := lines[1]
	switch proof := compareLines(main, backup); {
	case backup.refusal() != 0:
		out.BackupDropped = fmt.Sprintf("the server refused a request with HTTP %d", backup.refusal())
	case proof == record.LineSame && before == record.LineProven:
		out.BackupDropped = "the router changed lines during the check: the server saw the same public address over both"
	case proof == record.LineSame:
		out.BackupDropped = sameLine
	default:
		r := backup.result(t, u.Hostname(), family)
		r.Line = proof
		if b.Server.IsValid() {
			r.Server = b.Server.String()
		}
		out.Lines = append(out.Lines, r)
	}
	return out, nil
}
