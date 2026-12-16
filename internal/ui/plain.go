package ui

import (
	"fmt"
	"io"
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

func batchLine(b *probe.Batch, ps *run.PingSummary) string {
	bad := 0
	for _, c := range b.Conns {
		if record.IsBad(c.Class) || c.Class == record.ClassReset {
			bad++
		}
	}
	kind := ""
	if len(b.Conns) > 0 && b.Conns[0].Retest != "" {
		kind = "  [follow-up: " + b.Conns[0].Retest + "]"
	}
	badText := fmt.Sprintf("bad %d", bad)
	if b.Refused != 0 {
		badText = fmt.Sprintf("refused (HTTP %d)", b.Refused)
	}
	line := fmt.Sprintf("%s  %s  %d conns  total %s  per conn %s  %s%s", b.Target.Name, famName(b.Family),
		len(b.Conns), totalText(b), medianText(b), badText, kind)
	if b.SetupErr != "" && b.Refused == 0 {
		// No connection opened, so there is nothing to count or rate.
		line = fmt.Sprintf("%s  %s  could not start: %s%s", b.Target.Name, famName(b.Family), b.SetupErr, kind)
	}
	if ps != nil && ps.Loss56 != nil {
		line += fmt.Sprintf("  ping loss %s", pct(*ps.Loss56))
		if ps.RTTMs != nil && ps.IdleRTTMs != nil {
			line += fmt.Sprintf(" rtt %.0f ms (idle %.0f)", *ps.RTTMs, *ps.IdleRTTMs)
		}
	}
	return line
}
