package ui

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/run"
)

func lineName(backup bool) string {
	if backup {
		return "backup line"
	}
	return "main line"
}

// wholeMs formats milliseconds without decimals, as 1,480 ms.
func wholeMs(v float64) string {
	s := fmt.Sprintf("%.0f", v)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s + " ms"
}

// shortCells are the result of one line's short requests.
func shortCells(s record.Short) []string {
	slow := fmt.Sprintf("%d slow", s.Slow)
	var notes []string
	if s.Failed > 0 {
		notes = append(notes, fmt.Sprintf("%d of them unanswered", s.Failed))
	}
	if s.Backup && s.Line != record.LineProven {
		notes = append(notes, "not shown to use the backup line")
	}
	if len(notes) > 0 {
		slow += " (" + strings.Join(notes, "; ") + ")"
	}
	times := []string{"no answers", ""}
	if s.MedianMs != nil && s.SlowestMs != nil {
		times = []string{"median " + wholeMs(*s.MedianMs), "slowest " + wholeMs(*s.SlowestMs)}
	}
	return []string{lineName(s.Backup), fmt.Sprintf("%d sent", s.Sent), times[0], times[1], slow}
}

// shorts prints the short-request checks, a block per target.
func shorts(w io.Writer, rep *run.Report) {
	var targets []string
	for _, s := range rep.Short {
		if slices.Contains(targets, s.Target) {
			continue
		}
		targets = append(targets, s.Target)
		fmt.Fprintf(w, "\nShort requests   %s\n", s.Host)
		tw := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
		for _, l := range rep.Short {
			if l.Target == s.Target {
				fmt.Fprintf(tw, "  %s\n", strings.Join(shortCells(l), "\t"))
			}
		}
		tw.Flush()
	}
}

// slowTargets names the targets whose main line had slow short requests, for
// the verdict about them.
func slowTargets(rep *run.Report, groups []string) string {
	var out []string
	for _, s := range rep.Short {
		if !s.Backup && s.Slow > 0 && slices.Contains(groups, s.Group) {
			out = append(out, fmt.Sprintf("%s: %s (%d of %d slow)", s.Group, s.Target, s.Slow, s.Sent))
		}
	}
	return strings.Join(out, "; ")
}

// progressRow is the live view's line for a running short-request check.
func progressRow(p run.ShortProgress) string {
	return fmt.Sprintf("  %-15s  %-11s  %s  %d of %d", p.Target, lineName(p.Backup), bar(float64(p.Done)/float64(max(p.Total, 1)), barWidth), p.Done, p.Total)
}
