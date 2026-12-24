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

// lineName names an internet line, and the IP family when one is given: only
// a target tested over both needs it.
func lineName(backup bool, family string) string {
	name := "main line"
	if backup {
		name = "backup line"
	}
	if family != "" {
		name += " over " + famName(family)
	}
	return name
}

// shortFamily is the IP family to name beside a result: none unless its
// target has results over both.
func shortFamily(rep *run.Report, s record.Short) string {
	if slices.ContainsFunc(rep.Short, func(o record.Short) bool { return o.Target == s.Target && o.Family != s.Family }) {
		return s.Family
	}
	return ""
}

// wholeMs formats milliseconds without decimals, as 1,480 ms.
func wholeMs(v float64) string {
	s := fmt.Sprintf("%.0f", v)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s + " ms"
}

// shortCells are the result of one line's short requests. family is empty when
// it need not be named.
func shortCells(s record.Short, family string) []string {
	slow := fmt.Sprintf("%d slow", s.Slow)
	switch { // one batch's may all come from one moment's trouble
	case s.SlowBatches == 1:
		slow += " in 1 batch"
	case s.SlowBatches > 1:
		slow += fmt.Sprintf(" in %d batches", s.SlowBatches)
	}
	var notes []string
	if s.Failed > 0 {
		notes = append(notes, fmt.Sprintf("%d of them failed", s.Failed))
	}
	if s.Backup && s.Line != record.LineProven {
		notes = append(notes, "not shown to use the backup line")
	}
	if len(notes) > 0 {
		slow += " (" + strings.Join(notes, "; ") + ")"
	}
	times := []string{"no full answers", ""}
	if s.MedianMs != nil && s.SlowestMs != nil {
		times = []string{"median " + wholeMs(*s.MedianMs), "slowest " + wholeMs(*s.SlowestMs)}
	}
	return []string{lineName(s.Backup, family), fmt.Sprintf("%d sent", s.Sent), times[0], times[1], slow}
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
				fmt.Fprintf(tw, "  %s\n", strings.Join(shortCells(l, shortFamily(rep, l)), "\t"))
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
			name := s.Target
			if f := shortFamily(rep, s); f != "" {
				name += " over " + famName(f)
			}
			out = append(out, fmt.Sprintf("%s: %s (%d of %d slow)", s.Group, name, s.Slow, s.Sent))
		}
	}
	return strings.Join(out, "; ")
}

// progressRow is the live view's line for a running short-request check.
func progressRow(p run.ShortProgress) string {
	width := len(lineName(true, p.Family)) // the longer name, so the bars line up
	return fmt.Sprintf("  %-15s  %-*s  %s  %d of %d", p.Target, width, lineName(p.Backup, p.Family), bar(float64(p.Done)/float64(max(p.Total, 1)), barWidth), p.Done, p.Total)
}
