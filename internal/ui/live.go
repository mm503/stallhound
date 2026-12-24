package ui

import (
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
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
	finished  time.Time // when the flow reached its size; freezes the rate
}

// pendingFlow is a flow Watch has noticed but redraw has not drawn yet.
type pendingFlow struct {
	batch, header string
	flow          *liveFlow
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

	// pmu guards only pending and stopped, and is never held across I/O,
	// so Watch never waits for the terminal.
	pmu     sync.Mutex
	pending []pendingFlow
	stopped bool

	mu      sync.Mutex // guards the rest, and serialises terminal writes
	batches map[string]*liveBatch
	order   []string
	short   []run.ShortProgress // the running short-request check, one per line
	drawn   int
	asking  bool // a question waits for its answer: draw nothing under it
	started bool
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once
}

func NewLive(w io.Writer, width int, color bool) *Live {
	return &Live{w: w, width: width, pal: palette{color}, batches: map[string]*liveBatch{},
		stop: make(chan struct{}), done: make(chan struct{})}
}

// Watch is set as probe.Env.Watch. It only queues the flow; it never waits
// for the terminal.
func (l *Live) Watch(f probe.FlowStart) {
	h := fmt.Sprintf("%s  %s", f.Target, famName(f.Family))
	if f.Retest != "" {
		h += "  [re-test: " + retestKind(f.Retest) + "]"
	}
	fl := &liveFlow{index: f.Index, remote: f.Conn.RemoteAddr().String(), want: f.Want,
		dialStart: f.Conn.DialStart, src: f.Conn, lastGrow: time.Now()}
	l.pmu.Lock()
	defer l.pmu.Unlock()
	if l.stopped {
		return
	}
	l.pending = append(l.pending, pendingFlow{batch: f.Batch, header: h, flow: fl})
}

// drain moves queued flows into their batches. Call with l.mu held.
func (l *Live) drain() {
	l.pmu.Lock()
	p := l.pending
	l.pending = nil
	l.pmu.Unlock()
	for _, pf := range p {
		b := l.batches[pf.batch]
		if b == nil {
			b = &liveBatch{header: pf.header}
			l.batches[pf.batch] = b
			l.order = append(l.order, pf.batch)
		}
		b.flows = append(b.flows, pf.flow)
	}
}

func (l *Live) isStopped() bool {
	l.pmu.Lock()
	defer l.pmu.Unlock()
	return l.stopped
}

// Event prints a message or a finished batch's summary line above the live
// block. After Stop it prints the line without any live block.
func (l *Live) Event(e run.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.isStopped() {
		l.print(e)
		return
	}
	switch e := e.(type) {
	case run.ShortProgress:
		l.progress(e) // drawn at the next tick
		return
	}
	l.drain()
	l.erase()
	l.print(e)
	if _, ok := e.(run.ShortDone); ok {
		l.short = nil
	}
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

// progress keeps the furthest state of each line: requests end in any order.
func (l *Live) progress(p run.ShortProgress) {
	for i := range l.short {
		if s := &l.short[i]; s.Target == p.Target && s.Line.Backup == p.Line.Backup {
			if p.Line.Sent > s.Line.Sent {
				*s = p
			}
			return
		}
	}
	l.short = append(l.short, p)
}

// print writes one event. A finished batch collapses to its summary line,
// coloured by its worst connection. A finished short-request check keeps its
// marks, under each line's result.
func (l *Live) print(e run.Event) {
	if sd, ok := e.(run.ShortDone); ok {
		for _, s := range sd.Lines {
			writeEvent(l.w, run.ShortDone{Target: sd.Target, Family: sd.Family, Lines: []record.Short{s}}, l.pal)
			for _, p := range l.short {
				if p.Target == sd.Target && p.Line.Backup == s.Backup {
					fmt.Fprintf(l.w, "%17s%s\n", "", marks(p.Batches, l.pal))
				}
			}
		}
		return
	}
	bd, ok := e.(run.BatchDone)
	if !ok {
		writeEvent(l.w, e, l.pal)
		return
	}
	line := batchLine(bd.Batch, bd.Ping)
	if bd.Batch.Refused != 0 {
		line = l.pal.yellow(line)
	} else {
		line = l.pal.class(worstClass(bd.Batch), line)
	}
	fmt.Fprintln(l.w, line)
}

// worstClass is the most severe class among a batch's connections.
func worstClass(b *probe.Batch) string {
	seen := map[string]bool{}
	for _, c := range b.Conns {
		seen[c.Class] = true
	}
	for _, k := range record.Classes {
		if seen[k] {
			return k
		}
	}
	return record.ClassOK
}

// Start redraws every 200 ms until Stop.
func (l *Live) Start() {
	l.mu.Lock()
	if l.started || l.isStopped() {
		l.mu.Unlock()
		return
	}
	l.started = true
	l.mu.Unlock()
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
				if !l.isStopped() {
					l.drain()
					l.redraw(now)
				}
				l.mu.Unlock()
			}
		}
	}()
}

// Stop ends redrawing and clears the live block. It is safe to call more
// than once, and without Start. Later Events print plainly and Watch is
// ignored.
func (l *Live) Stop() {
	l.once.Do(func() {
		l.pmu.Lock()
		l.stopped = true
		l.pending = nil
		l.pmu.Unlock()
		close(l.stop)
		l.mu.Lock()
		started := l.started
		l.mu.Unlock()
		if started {
			<-l.done
		}
		l.mu.Lock()
		l.erase()
		l.mu.Unlock()
	})
}

func (l *Live) erase() {
	if l.drawn > 0 {
		// Ctrl-C echoes "^C" and leaves the cursor after it, so go back to
		// the first column before clearing.
		fmt.Fprintf(l.w, "\r\x1b[%dA\x1b[J", l.drawn)
		l.drawn = 0
	}
}

// Ask prints a question above the live block, leaves the cursor after it,
// and returns what answer returns. Until then nothing is redrawn, so the
// answer is typed on the question's own line.
func (l *Live) Ask(question string, answer func() bool) bool {
	l.mu.Lock()
	l.erase()
	fmt.Fprint(l.w, question)
	l.asking = true
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.asking = false
		l.mu.Unlock()
	}()
	return answer()
}

func (l *Live) redraw(now time.Time) {
	if l.asking {
		return
	}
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
	for i, p := range l.short {
		if i == 0 {
			fmt.Fprintln(l.w, progressHeader(p.Target, l.width, l.pal))
			n++
		}
		fmt.Fprintln(l.w, progressRow(p, l.width, l.pal))
		n++
	}
	l.drawn = n
}

// row is one connection: progress bar, rate, out-of-order share, RTT, and a
// stall timer once nothing has arrived for two seconds. The rate freezes
// when the flow reaches its size.
func row(f *liveFlow, now time.Time, width int, pal palette) string {
	rx, tx := f.src.Progress()
	got := max(rx, tx)
	if got > f.lastRx {
		f.lastRx, f.lastGrow = got, now
	}
	complete := f.want > 0 && got >= uint64(f.want)
	if complete && f.finished.IsZero() {
		f.finished = now
	}
	end := now
	if !f.finished.IsZero() {
		end = f.finished
	}
	mbps := 0.0
	if s := end.Sub(f.dialStart).Seconds(); s > 0 {
		mbps = float64(got) * 8 / s / 1e6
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
	line := fmt.Sprintf("  #%-2d %-24s %s %10s  ooo %s  rtt %s", f.index+1, f.remote, bar(frac, barWidth), rate(mbps), ooo, rtt)
	stalled := ""
	if d := now.Sub(f.lastGrow); d >= stallAfter && !complete {
		stalled = fmt.Sprintf("  stalled %.1fs", d.Seconds())
	}
	if width > 0 {
		stalled = truncate(stalled, width)
		if avail := width - len([]rune(stalled)); avail > 0 {
			line = truncate(line, avail)
		} else {
			line = ""
		}
	}
	return line + pal.red(stalled)
}
