package probe

import (
	"context"
	"errors"
	"fmt"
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
	Lines []record.Short // the main line's result, when it has one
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
	ttfb    []float64 // of the requests that were answered in full
	refused int
}

// add records one finished request and returns how many there are now.
func (l *shortLine) add(r *FlowResult) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.done++
	switch {
	case backOffStatus(r.Status):
		l.refused = r.Status
	case !r.Rec.Complete || r.Rec.TTFBMs == nil:
		l.failed++
	default:
		l.ttfb = append(l.ttfb, *r.Rec.TTFBMs)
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
		Sent: l.done, Slow: l.failed, Failed: l.failed}
	if n := len(l.ttfb); n > 0 {
		slices.Sort(l.ttfb)
		median, slowest := (l.ttfb[(n-1)/2]+l.ttfb[n/2])/2, l.ttfb[n-1]
		s.MedianMs, s.SlowestMs = &median, &slowest
		for _, v := range l.ttfb {
			if v-median >= record.ShortSlowMs {
				s.Slow++
			}
		}
	}
	return s
}

// RunShort makes t.Requests small requests at t.Rate a second, each on a
// connection of its own, and counts the slow ones. A slow request does not
// hold up the next. progress, when not nil, is told after each request; it
// is called from several goroutines. The error says why the check could not
// run; a check cut short by ctx returns ctx's error and no result.
func (e *Env) RunShort(ctx context.Context, t *config.Target, family string, progress func(backup bool, done, total int)) (*ShortResult, error) {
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
	lines := []*shortLine{{ips: p.ips}}
	// Each request takes a new local port. Reusing one that is still closing
	// would make connections fail that the path would have carried.
	total := t.Requests * len(lines)
	if have := e.Cfg.Capture.PortHi - e.Cfg.Capture.PortLo + 1; have < total {
		return nil, fmt.Errorf("it makes %d requests, each from its own port, and capture.port_range has %d", total, have)
	}
	batch, start := e.NewBatchID(), time.Now()
	tick := time.NewTicker(time.Duration(float64(time.Second) / t.Rate))
	defer tick.Stop()
	var wg sync.WaitGroup
	for i := range total {
		// Request 0 waits for a tick too: the preparing request was just
		// sent, and without this the first second would carry one more.
		select {
		case <-tick.C:
		case <-ctx.Done():
		}
		if ctx.Err() != nil || lines[0].refusal() != 0 {
			break
		}
		l := lines[i%len(lines)]
		wg.Go(func() {
			r := e.RunFlow(ctx, FlowSpec{Probe: config.KindHTTPShort, Batch: batch, Target: t, Index: i, Family: family, URL: p.url,
				Header: p.hdr, IP: l.ips[i/len(lines)%len(l.ips)], Dial: l.dial, Timeout: t.Timeout.D(), Small: true, TSOverlay: start})
			done := l.add(r)
			if progress != nil && ctx.Err() == nil {
				progress(l.backup, done, t.Requests)
			}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if code := lines[0].refusal(); code != 0 {
		return &ShortResult{Refused: code}, nil
	}
	return &ShortResult{Lines: []record.Short{lines[0].result(t, u.Hostname(), family)}}, nil
}
