// Package ui renders a run: plain lines for pipes and logs, a live view for
// terminals, and the final screen.
package ui

import (
	"fmt"
	"strings"

	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
)

type palette struct{ on bool }

func (p palette) wrap(code, s string) string {
	if !p.on || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}
func (p palette) red(s string) string    { return p.wrap("31", s) }
func (p palette) yellow(s string) string { return p.wrap("33", s) }
func (p palette) bold(s string) string   { return p.wrap("1", s) }
func (p palette) dim(s string) string    { return p.wrap("2", s) }

// class colours a string by connection class.
func (p palette) class(class, s string) string {
	switch class {
	case record.ClassFailed, record.ClassReset, record.ClassStalled, record.ClassCrawl:
		return p.red(s)
	case record.ClassLossy, record.ClassSlow:
		return p.yellow(s)
	}
	return s
}

// rate formats megabits per second the way lines are sold: Mbps, or Gbps
// from 1000 Mbps.
func rate(mbps float64) string {
	switch {
	case mbps >= 1000:
		return fmt.Sprintf("%.2f Gbps", mbps/1000)
	case mbps >= 100:
		return fmt.Sprintf("%.0f Mbps", mbps)
	}
	return fmt.Sprintf("%.1f Mbps", mbps)
}

func famName(f string) string {
	if f == "ipv6" {
		return "IPv6"
	}
	return "IPv4"
}

func pct(v float64) string { return fmt.Sprintf("%.1f%%", 100*v) }

func bar(frac float64, width int) string {
	n := int(frac*float64(width) + 0.5)
	n = max(0, min(width, n))
	return strings.Repeat("█", n) + strings.Repeat("░", width-n)
}

func humanBytes(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.1f GB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.0f MB", float64(n)/1e6)
	}
	return fmt.Sprintf("%d kB", n/1000)
}

// truncate cuts s to width runes. Escape codes count toward the width, so
// call it before colouring.
func truncate(s string, width int) string {
	r := []rune(s)
	if width > 0 && len(r) > width {
		return string(r[:width])
	}
	return s
}

// connDetail is the class and the signals behind it.
func connDetail(c *record.Conn) string {
	var parts []string
	if c.Class != record.ClassOK && !(c.Class == record.ClassStalled && c.LongestStallMs >= 1000) {
		parts = append(parts, c.Class) // a stall is named with its length below
	}
	if c.OOORatio != nil && *c.OOORatio > 0 {
		parts = append(parts, "ooo "+pct(*c.OOORatio))
	}
	if c.LongestStallMs >= 1000 {
		parts = append(parts, fmt.Sprintf("stalled %.1fs", c.LongestStallMs/1000))
	}
	if c.Err != "" {
		parts = append(parts, c.Err)
	}
	return strings.Join(parts, ", ")
}

// medianText is the median rate of one connection of the batch, or "-"
// when the target refused the batch and the connections say nothing about
// the path.
func medianText(b *probe.Batch) string {
	if b.Refused != 0 {
		return "-"
	}
	return rate(b.Stats.MedianMbps)
}

// totalText is the batch's connections' combined rate at its peak, or "-"
// when it is unknown or the target refused the batch.
func totalText(b *probe.Batch) string {
	if b.Refused != 0 || b.TotalMbps <= 0 {
		return "-"
	}
	return rate(b.TotalMbps)
}
