package ui

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/mm503/stallhound/internal/probe"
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

// maxMarks is how many marks a line's batches get at most: with more batches,
// some share one.
const maxMarks = 40

const failedMark = "✗"

// markFor is a batch's mark: taller the longer its slowest answer took. The
// gap between the third and the fourth height is where slow begins, so the
// marks read without colour too.
func markFor(overMs float64, pal palette) string {
	switch {
	case overMs < 25:
		return pal.green("▁")
	case overMs < 75:
		return pal.green("▂")
	case overMs < record.ShortSlowMs:
		return pal.green("▃")
	case overMs < 300:
		return pal.yellow("▅")
	case overMs < 600:
		return pal.yellow("▆")
	case overMs < 1000:
		return pal.yellow("▇")
	}
	return pal.yellow("█")
}

// marks draws a line's batches in order, a dot for those without an answer
// yet. The worst batch of those that share a mark shows.
func marks(bs []probe.ShortBatch, pal palette) string {
	per := max(1, (len(bs)+maxMarks-1)/maxMarks)
	var out strings.Builder
	for group := range slices.Chunk(bs, per) {
		var worst *float64
		failed := false
		for _, b := range group {
			failed = failed || b.Failed > 0
			if b.OverMs != nil && (worst == nil || *b.OverMs > *worst) {
				worst = b.OverMs
			}
		}
		switch {
		case failed:
			out.WriteString(pal.red(failedMark))
		case worst != nil:
			out.WriteString(markFor(*worst, pal))
		default:
			out.WriteString(pal.dim("·"))
		}
	}
	return out.String()
}

// progressHeader names a running check and explains its marks.
func progressHeader(target string, width int, pal palette) string {
	const key = "  one mark per batch: "
	if width > 0 && len([]rune(target+key+"▁ normal  ▅ slow  ✗ failed")) > width {
		return pal.bold(truncate(target, width))
	}
	return pal.bold(target) + key + markFor(0, pal) + " normal  " + markFor(record.ShortSlowMs, pal) + " slow  " + pal.red(failedMark) + " failed"
}

// progressRow is the live view's line for a running short-request check. On a
// narrow terminal the last fields are left out.
func progressRow(p run.ShortProgress, width int, pal palette) string {
	name := fmt.Sprintf("  %-*s  ", len(lineName(true, p.Family)), lineName(p.Line.Backup, p.Family)) // the longer name, so the marks line up
	total := fmt.Sprint(p.Total)
	fields := []string{fmt.Sprintf("  %*d/%s", len(total), p.Line.Sent, total), fmt.Sprintf("  %d slow", p.Line.Slow)}
	if p.Line.SlowestMs != nil && p.Line.MedianMs != nil {
		fields = append(fields, "  slowest "+wholeMs(*p.Line.SlowestMs), "  median "+wholeMs(*p.Line.MedianMs))
	}
	used := len([]rune(name + marks(p.Batches, palette{})))
	if width > 0 && used > width { // no room for the marks: colour would be cut too
		return truncate(name+marks(p.Batches, palette{}), width)
	}
	line := name + marks(p.Batches, pal)
	for i, f := range fields {
		if used += len(f); width > 0 && used > width {
			break
		}
		if i == 1 && p.Line.Slow > 0 {
			f = pal.yellow(f)
		}
		line += f
	}
	return line
}
