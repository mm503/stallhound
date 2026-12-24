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
func (p palette) green(s string) string  { return p.wrap("32", s) }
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
	facts := connFacts(c)
	if c.Class != record.ClassOK && !(c.Class == record.ClassStalled && c.LongestStallMs >= 1000) {
		facts = append([]string{c.Class}, facts...) // a stall is named with its length
	}
	return strings.Join(facts, ", ")
}

// connFacts are the signals measured on a connection, in words.
func connFacts(c *record.Conn) []string {
	var parts []string
	if c.OOORatio != nil && *c.OOORatio > 0 {
		parts = append(parts, pct(*c.OOORatio)+" out of order")
	}
	if c.UploadLoss != nil && *c.UploadLoss > 0 {
		parts = append(parts, pct(*c.UploadLoss)+" sent again")
	}
	if c.LongestStallMs >= 1000 {
		parts = append(parts, fmt.Sprintf("stalled %.1fs", c.LongestStallMs/1000))
	}
	if c.Baseline != nil && (c.Class == record.ClassCrawl || c.Class == record.ClassSlow) {
		parts = append(parts, fmt.Sprintf("the fastest other upload got %s", rate(c.Baseline.Mbps)))
	}
	if c.Err != "" {
		parts = append(parts, c.Err)
	}
	return parts
}

// batchRate is the speed of a batch: its connections' combined rate at its
// peak or, for one connection, that connection's own. ok is false when it is
// unknown, when its connections ran one after another, or when the target
// refused the batch, which then says nothing about the path.
func batchRate(b *probe.Batch) (mbps float64, ok bool) {
	switch {
	case b.Refused != 0 || b.SetupErr != "" || b.TotalMbps <= 0:
		return 0, false
	case len(b.Conns) == 1:
		return b.Stats.MedianMbps, true
	}
	return b.TotalMbps, true
}
