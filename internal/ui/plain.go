package ui

import (
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/run"
)

// Plain writes one line per finished connection and batch. It never moves
// the cursor.
type Plain struct {
	mu sync.Mutex
	w  io.Writer
}

func NewPlain(w io.Writer) *Plain { return &Plain{w: w} }

func (p *Plain) Event(e run.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	writeEvent(p.w, e, palette{})
}

func writeEvent(w io.Writer, e run.Event, pal palette) {
	switch e := e.(type) {
	case run.Phase:
		fmt.Fprintf(w, "%s\n", pal.bold("== "+e.Name))
	case run.Skipped:
		fmt.Fprintf(w, "skipped  %s: %s\n", e.What, e.Why)
	case run.Note:
		fmt.Fprintf(w, "note     %s\n", e.Text)
	case run.ShortDone:
		for _, s := range e.Lines {
			fmt.Fprintf(w, "%-15s  %s\n", e.Target, strings.Join(shortCells(s, e.Family), "  "))
		}
	case run.BatchDone:
		if e.Batch.SetupErr == "" { // else there are no connections to list
			for i, c := range e.Batch.Conns {
				fmt.Fprintln(w, pal.class(c.Class, connLine(i, c)))
			}
		}
		fmt.Fprintln(w, batchLine(e.Batch, e.Ping))
	}
}

func connLine(i int, c *record.Conn) string {
	remote := c.Remote
	if remote == "" {
		remote = "-"
	}
	line := fmt.Sprintf("  #%-2d %-24s %10s", i+1, remote, rate(c.GoodputMbps))
	if d := connDetail(c); d != "" {
		line += "  " + d
	}
	return line
}

// batchLine is a finished batch on one line, in columns that line up from
// batch to batch.
func batchLine(b *probe.Batch, ps *run.PingSummary) string {
	line := fmt.Sprintf("%-15s  %s  ", b.Target.Name, famName(b.Family))
	kind := ""
	if isRetest(b) {
		kind = "  [re-test: " + retestKind(b.Conns[0].Retest) + "]"
	}
	switch {
	case b.Refused != 0:
		return line + fmt.Sprintf("refused (HTTP %d)", b.Refused) + kind
	case b.SetupErr != "":
		// No connection opened, so there is nothing to count or rate.
		return line + "could not start: " + b.SetupErr + kind
	}
	bad := 0
	for _, c := range b.Conns {
		if isBad(c) {
			bad++
		}
	}
	conns, each := fmt.Sprintf("%2d conns", len(b.Conns)), ""
	if len(b.Conns) == 1 {
		conns = " 1 conn"
	} else {
		each = rate(b.Stats.MedianMbps) + " each"
	}
	total := "-"
	if v, ok := batchRate(b); ok {
		total = rate(v)
	}
	status := "ok"
	if bad > 0 {
		status = fmt.Sprintf("%d bad", bad)
	}
	line += fmt.Sprintf("%-8s  %9s  %14s  %-5s", conns, total, each, status)
	if ps != nil && ps.RTTMs != nil {
		line += fmt.Sprintf("  ping %.0f ms", *ps.RTTMs)
		if ps.IdleRTTMs != nil {
			line += fmt.Sprintf(" (idle %.0f)", *ps.IdleRTTMs)
		}
	}
	if ps != nil && ps.Sent > ps.Recv {
		line += fmt.Sprintf("  %d of %d pings lost", ps.Sent-ps.Recv, ps.Sent)
	}
	return strings.TrimRight(line+kind, " ")
}
