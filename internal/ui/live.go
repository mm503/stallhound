package ui

import (
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/run"
	"github.com/mm503/stallhound/internal/tcpinfo"
)

const (
	redrawEvery = 200 * time.Millisecond
	barWidth    = 20
	stallAfter  = 2 * time.Second
)

// flowSource is what a live row reads from a connection.
type flowSource interface {
	Progress() (rx, tx uint64)
	Last() (tcpinfo.Sample, bool)
}

type liveFlow struct {
	index     int
	remote    string
	want      int64
	dialStart time.Time
	src       flowSource
	lastRx    uint64
	lastGrow  time.Time
}

type liveBatch struct {
	header string
	flows  []*liveFlow
}

// Live redraws one block of rows per running batch, and prints finished
// batches and messages above it, where they stay.
type Live struct {
	w     io.Writer
	width int
	pal   palette

	mu      sync.Mutex
	batches map[string]*liveBatch
	order   []string
	drawn   int
	stop    chan struct{}
	done    chan struct{}
}

func NewLive(w io.Writer, width int, color bool) *Live {
	return &Live{w: w, width: width, pal: palette{color}, batches: map[string]*liveBatch{},
		stop: make(chan struct{}), done: make(chan struct{})}
}

// Watch is set as probe.Env.Watch.
func (l *Live) Watch(f probe.FlowStart) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.batches[f.Batch]
	if b == nil {
		h := fmt.Sprintf("%s  %s", f.Target, famName(f.Family))
		if f.Retest != "" {
			h += "  [follow-up: " + f.Retest + "]"
		}
		b = &liveBatch{header: h}
		l.batches[f.Batch] = b
		l.order = append(l.order, f.Batch)
	}
	b.flows = append(b.flows, &liveFlow{index: f.Index, remote: f.Conn.RemoteAddr().String(), want: f.Want,
		dialStart: f.Conn.DialStart, src: f.Conn, lastGrow: time.Now()})
}

// Event prints a finished batch or a message above the live block.
func (l *Live) Event(e run.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.erase()
	writeEvent(l.w, e, l.pal)
	if bd, ok := e.(run.BatchDone); ok {
		delete(l.batches, bd.Batch.ID)
		for i, id := range l.order {
			if id == bd.Batch.ID {
				l.order = append(l.order[:i], l.order[i+1:]...)
				break
			}
		}
	}
	l.redraw(time.Now())
}

// Start redraws every 200 ms until Stop.
func (l *Live) Start() {
	go func() {
		defer close(l.done)
		t := time.NewTicker(redrawEvery)
		defer t.Stop()
		for {
			select {
			case <-l.stop:
				return
			case now := <-t.C:
				l.mu.Lock()
				l.redraw(now)
				l.mu.Unlock()
			}
		}
	}()
}

// Stop ends redrawing and clears the live block.
func (l *Live) Stop() {
	close(l.stop)
	<-l.done
	l.mu.Lock()
	l.erase()
	l.mu.Unlock()
}

func (l *Live) erase() {
	if l.drawn > 0 {
		fmt.Fprintf(l.w, "\x1b[%dA\x1b[J", l.drawn)
		l.drawn = 0
	}
}

func (l *Live) redraw(now time.Time) {
	l.erase()
	n := 0
	for _, id := range l.order {
		b := l.batches[id]
		fmt.Fprintln(l.w, l.pal.bold(truncate(b.header, l.width)))
		n++
		for _, f := range b.flows {
			fmt.Fprintln(l.w, row(f, now, l.width, l.pal))
			n++
		}
	}
	l.drawn = n
}

// row is one connection: progress bar, rate, out-of-order share, RTT, and a
// stall timer once nothing has arrived for two seconds.
func row(f *liveFlow, now time.Time, width int, pal palette) string {
	rx, tx := f.src.Progress()
	got := max(rx, tx)
	if got > f.lastRx {
		f.lastRx, f.lastGrow = got, now
	}
	rate := 0.0
	if s := now.Sub(f.dialStart).Seconds(); s > 0 {
		rate = float64(got) * 8 / s / 1e6
	}
	frac := 0.0
	if f.want > 0 {
		frac = float64(got) / float64(f.want)
	}
	ooo, rtt := "  -  ", "  - "
	if s, ok := f.src.Last(); ok {
		if r, ok := tcpinfo.OOO(&s); ok {
			ooo = fmt.Sprintf("%4.1f%%", 100*r)
		}
		if v, ok := s.Get(tcpinfo.RTT); ok {
			rtt = fmt.Sprintf("%3.0f ms", float64(v)/1000)
		}
	}
	line := fmt.Sprintf("  #%-2d %-24s %s %10s  ooo %s  rtt %s", f.index+1, f.remote, bar(frac, barWidth), mbs(rate), ooo, rtt)
	stalled := ""
	if d := now.Sub(f.lastGrow); d >= stallAfter && (f.want == 0 || got < uint64(f.want)) {
		stalled = fmt.Sprintf("  stalled %.1fs", d.Seconds())
	}
	return truncate(line, width-len([]rune(stalled))) + pal.red(stalled)
}
