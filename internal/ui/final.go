package ui

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/run"
)

// field prints one labelled line; more lines follow under the text.
func field(w io.Writer, label string, lines ...string) {
	for i, l := range lines {
		if i > 0 {
			label = ""
		}
		fmt.Fprintf(w, "%-10s%s\n", label, l)
	}
}

// Final prints the closing screen: what was tested, a row per target, the
// bad connections, the re-tests, and last the verdict, where the eye is when
// the run ends.
func Final(w io.Writer, rep *run.Report, color, verbose bool) {
	pal := palette{color}
	fmt.Fprintln(w)
	if rep.Link.Iface != "" {
		field(w, "Link", linkText(rep))
	}
	switch {
	case rep.LineConfigured:
		field(w, "Line", rate(rep.LineMbps)+", from your config")
	case rep.LineMbps > 0:
		field(w, "Line", fmt.Sprintf("about %s, the fastest download here (set context.wan_capacity_mbps to give the real speed)", rate(rep.LineMbps)))
	case len(rep.Batches) > 0:
		field(w, "Line", "unknown: set context.wan_capacity_mbps, or packets a batch loses by filling your line count against the path")
	}
	if rep.ConfigPath != "" {
		field(w, "Config", rep.ConfigPath)
	}
	var skipped []string
	for _, s := range rep.Skipped {
		skipped = append(skipped, s.What+": "+s.Why)
	}
	field(w, "Not run", skipped...)
	if rep.Declined != "" {
		// The person stopped the run at a question: there is nothing to
		// tabulate or judge.
		fmt.Fprintln(w, pal.yellow("Stopped   "+rep.Declined+"; nothing was tested"))
		return
	}
	if rep.Interrupted {
		fmt.Fprintln(w, pal.yellow("Stopped   interrupted; the verdict covers the batches that finished"))
	}

	speeds(w, rep, pal)
	shorts(w, rep)
	connections(w, rep, pal, verbose)
	retests(w, rep, pal, verbose)

	fmt.Fprintln(w)
	if !rep.Result.Fault() {
		finished := slices.ContainsFunc(rep.Batches, func(b *probe.Batch) bool { return !isRetest(b) && b.Refused == 0 })
		switch {
		case finished:
			fmt.Fprintln(w, pal.bold("Verdict   No fault found"))
			field(w, "", "Intermittent faults can hide from one run: stallhound check --repeat 10")
		case len(rep.Short) > 0: // --repeat would not repeat these
			fmt.Fprintln(w, pal.bold("Verdict   No fault found"))
			field(w, "", "This covers the short requests only; to look again: "+rep.ShortCommand())
		default:
			fmt.Fprintln(w, pal.bold("Verdict   No result: no batch finished"))
		}
	}
	for _, v := range rep.Result.Verdicts {
		fmt.Fprintln(w, pal.red(pal.bold(fmt.Sprintf("Verdict   %s (pattern %d)", v.Name, v.Pattern))))
		field(w, "Where", v.Segment)
		field(w, "How sure", v.Confidence)
		if v.Pattern == 14 {
			field(w, "Affected", slowTargets(rep, v.Groups))
		} else {
			field(w, "Affected", affected(rep, v.Groups))
		}
		var because []string
		for _, e := range v.Evidence {
			because = append(because, "- "+e)
		}
		field(w, "Because", because...)
		fmt.Fprintln(w)
	}
	for _, s := range rep.Result.Suggestions {
		field(w, "Hint", s)
	}
	next := rep.Next
	if rep.WaitFor != "" && len(next) > 0 {
		next = append([]string{"wait a while first: " + rep.WaitFor + " is refusing requests from your address"}, next...)
	}
	field(w, "Next", next...)
	if rep.PcapPath != "" {
		field(w, "Saved", rep.PcapPath)
	}
	field(w, "Moved", fmt.Sprintf("%s in %.0f s", humanBytes(rep.Bytes), rep.Elapsed.Seconds()))
}

// linkText names the interface and the IP families the run used. IPv6 is
// tested whenever it works, which not everybody knows their line has.
func linkText(rep *run.Report) string {
	line := rep.Link.Iface
	switch rep.Link.Kind {
	case "":
	case probe.LinkWiFi:
		line += " Wi-Fi"
	default:
		line += " " + rep.Link.Kind
	}
	fams := families(rep)
	switch {
	case len(fams) == 2:
		line += ", IPv4 and IPv6 (-4 tests IPv4 only)"
	case len(fams) == 1:
		line += ", " + famName(fams[0]) + " only"
		if rep.NoFamily != "" {
			line += " (no " + famName(rep.NoFamily) + " here)"
		}
	}
	if rep.Link.Kind == probe.LinkWiFi {
		line += "; results include your Wi-Fi link"
	}
	return line
}

// families are the IP families the run's own batches used, IPv4 first.
func families(rep *run.Report) []string {
	var out []string
	for _, f := range []string{"ipv4", "ipv6"} {
		if slices.ContainsFunc(rep.Batches, func(b *probe.Batch) bool { return !isRetest(b) && b.Family == f }) {
			out = append(out, f)
		}
	}
	return out
}

func isRetest(b *probe.Batch) bool { return len(b.Conns) > 0 && b.Conns[0].Retest != "" }

func isBad(c *record.Conn) bool { return record.IsBad(c.Class) || c.Class == record.ClassReset }

// speeds prints a row per target with its speed over each IP family side by
// side, and what was wrong with it.
func speeds(w io.Writer, rep *run.Report, pal palette) {
	fams := families(rep)
	if len(fams) == 0 {
		return
	}
	fmt.Fprintln(w)
	var table bytes.Buffer
	tw := tabwriter.NewWriter(&table, 0, 0, 2, ' ', 0)
	rounds := 0
	for _, sec := range []struct{ kind, title string }{
		{config.KindHTTPParallel, "DOWNLOAD"}, {config.KindUpload, "UPLOAD"}, {config.KindHTTPLong, "LONG DOWNLOAD"}} {
		var names []string
		by := map[string][]*probe.Batch{}
		for _, b := range rep.Batches {
			if b.Target.Kind != sec.kind || isRetest(b) {
				continue
			}
			if by[b.Target.Name] == nil {
				names = append(names, b.Target.Name)
			}
			by[b.Target.Name] = append(by[b.Target.Name], b)
		}
		if len(names) == 0 {
			continue
		}
		fmt.Fprint(tw, sec.title)
		for _, f := range fams {
			fmt.Fprint(tw, "\t", famName(f))
		}
		fmt.Fprintln(tw, "\t") // an empty last cell, so the sections share their columns
		for _, n := range names {
			fmt.Fprint(tw, n)
			for _, f := range fams {
				text, of := speedText(by[n], f)
				rounds = max(rounds, of)
				fmt.Fprint(tw, "\t", text)
			}
			fmt.Fprintf(tw, "\t%s\n", targetStatus(by[n], pal))
		}
	}
	tw.Flush()
	for line := range strings.Lines(table.String()) {
		fmt.Fprintln(w, strings.TrimRight(line, " \n"))
	}
	if rounds > 1 {
		fmt.Fprintf(w, "Speeds are the median of up to %d rounds.\n", rounds)
	}
}

// speedText is the median speed of a target's batches over one family, and
// how many batches that is the median of.
func speedText(bs []*probe.Batch, family string) (string, int) {
	var rates []float64
	text := "-"
	for _, b := range bs {
		switch v, ok := batchRate(b); {
		case b.Family != family:
		case ok:
			rates = append(rates, v)
		case b.Refused != 0:
			text = "refused"
		case b.SetupErr != "":
			text = "failed"
		}
	}
	if len(rates) == 0 {
		return text, 0
	}
	slices.Sort(rates)
	n := len(rates)
	return rate((rates[(n-1)/2] + rates[n/2]) / 2), n
}

// targetStatus says in a few words what was wrong with a target's batches,
// or "ok".
func targetStatus(bs []*probe.Batch, pal palette) string {
	bad, slow, total := 0, 0, 0
	classes, badFams, slowFams := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var other []string
	say := func(s string) {
		if !slices.Contains(other, s) {
			other = append(other, s)
		}
	}
	for _, b := range bs {
		switch {
		case b.Refused != 0:
			// Its connections say nothing about the path: do not count them.
			say(fmt.Sprintf("refused (HTTP %d)", b.Refused))
			continue
		case b.SetupErr != "":
			say("could not start: " + b.SetupErr)
			continue
		}
		for _, c := range b.Conns {
			total++
			switch {
			case isBad(c):
				bad++
				classes[c.Class], badFams[b.Family] = true, true
			case c.Class == record.ClassSlow && b.Target.Kind == config.KindUpload:
				slow++
				slowFams[b.Family] = true
			}
		}
	}
	over := func(fams map[string]bool) string {
		if len(fams) != 1 || len(bs) == 0 {
			return ""
		}
		for f := range fams {
			if slices.ContainsFunc(bs, func(b *probe.Batch) bool { return b.Family != f }) {
				return " over " + famName(f)
			}
		}
		return ""
	}
	var parts []string
	if bad > 0 {
		var cs []string
		for _, k := range record.Classes {
			if classes[k] {
				cs = append(cs, k)
			}
		}
		parts = append(parts, fmt.Sprintf("%d of %d bad (%s%s)", bad, total, strings.Join(cs, ", "), over(badFams)))
	}
	if len(slowFams) > 0 {
		text := "slower" + over(slowFams)
		if total > 2 || total == 2 && bs[0].Family == bs[1].Family {
			text = fmt.Sprintf("%d of %d %s", slow, total, text) // repeated: not every round was
		}
		parts = append(parts, text)
	}
	parts = append(parts, other...)
	switch text := strings.Join(parts, "; "); {
	case text == "":
		return "ok"
	case bad > 0:
		return pal.red(text)
	default:
		return pal.yellow(text)
	}
}

// maxBadListed is how many bad connections of one target and family are
// listed, the slowest first; -v lists every connection.
const maxBadListed = 3

// connections lists the bad connections and what was measured on each.
func connections(w io.Writer, rep *run.Report, pal palette, verbose bool) {
	type line struct {
		round, index int
		c            *record.Conn
	}
	type stream struct{ target, family string }
	var order []stream
	lines, rounds := map[stream][]line{}, map[stream]int{}
	for _, b := range rep.Batches {
		if isRetest(b) || b.Refused != 0 || b.SetupErr != "" {
			continue
		}
		k := stream{b.Target.Name, b.Family}
		rounds[k]++
		for i, c := range b.Conns {
			if !isBad(c) && !verbose {
				continue
			}
			if lines[k] == nil {
				order = append(order, k)
			}
			lines[k] = append(lines[k], line{rounds[k], i + 1, c})
		}
	}
	if len(order) == 0 {
		return
	}
	title := "Bad connections"
	if verbose {
		title = "Connections"
	}
	fmt.Fprintf(w, "\n%s\n", title)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, k := range order {
		ls := lines[k]
		more := 0
		if !verbose {
			slices.SortStableFunc(ls, func(a, b line) int { return cmp.Compare(a.c.GoodputMbps, b.c.GoodputMbps) })
			more = max(0, len(ls)-maxBadListed)
			ls = ls[:len(ls)-more]
		}
		for _, l := range ls {
			id := fmt.Sprintf("#%d", l.index)
			if rounds[k] > 1 {
				id = fmt.Sprintf("round %d #%d", l.round, l.index)
			}
			facts := append([]string{rate(l.c.GoodputMbps)}, connFacts(l.c)...)
			fmt.Fprintf(tw, "  %s\t%s %s\t%s\n", k.target, famName(k.family), id,
				pal.class(l.c.Class, l.c.Class+": "+strings.Join(facts, ", ")))
		}
		if more > 0 {
			fmt.Fprintf(tw, "  %s\t%s\tand %d more\n", k.target, famName(k.family), more)
		}
	}
	tw.Flush()
}

// retests prints what the follow-ups found, a block per target.
func retests(w io.Writer, rep *run.Report, pal palette, verbose bool) {
	var targets []string
	server := map[string]string{}
	add := func(target, addr string) {
		if !slices.Contains(targets, target) {
			targets = append(targets, target)
		}
		if server[target] == "" {
			server[target] = addr
		}
	}
	for _, r := range rep.Retests {
		add(r.Target, r.Edge)
	}
	for _, p := range rep.ServerPings {
		add(p.Target, p.Addr)
	}
	for _, t := range rep.Traces {
		add(t.Target, t.Edge)
	}
	for _, t := range targets {
		title := "Re-tests of " + t
		if server[t] != "" {
			title += " (" + server[t] + ")"
		}
		fmt.Fprintf(w, "\n%s\n", title)
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, r := range rep.Retests {
			if r.Target != t {
				continue
			}
			result := fmt.Sprintf("%d of %d bad", r.Bad, r.Total)
			if r.Total == 0 {
				result = "no result"
			}
			if r.Note != "" {
				result += " (" + r.Note + ")"
			}
			if r.Bad > 0 {
				result = pal.red(result)
			}
			fmt.Fprintf(tw, "  %s\t%s\n", retestName(r), result)
		}
		for _, p := range rep.ServerPings {
			if p.Target != t {
				continue
			}
			result := fmt.Sprintf("no reply to %d", p.Sent)
			if p.Recv > 0 {
				result = fmt.Sprintf("%d of %d lost", p.Sent-p.Recv, p.Sent)
				if p.RTTMs != nil {
					result += fmt.Sprintf(", %.0f ms", *p.RTTMs)
				}
			}
			fmt.Fprintf(tw, "  ping\t%s\n", result)
		}
		for _, tr := range rep.Traces {
			if tr.Target == t && tr.FinalLoss != nil {
				fmt.Fprintf(tw, "  traceroute\t%s lost at the last hop\n", pct(*tr.FinalLoss))
			}
		}
		tw.Flush()
		for _, tr := range rep.Traces {
			if tr.Target == t && verbose {
				fmt.Fprintln(w, tr.Text)
			}
		}
	}
}

// affected names the groups of a verdict and, for each, its targets that
// had bad or reset connections and how many, the most affected first: one
// hampered connection must not read like a target where every one was bad.
func affected(rep *run.Report, groups []string) string {
	type count struct {
		name       string
		bad, total int
	}
	var out []string
	for _, g := range groups {
		label := g
		if g == config.ControlGroup {
			label = "independent test servers"
		}
		var counts []*count
		for _, b := range rep.Batches {
			if b.Target.Group != g || b.Refused != 0 {
				continue
			}
			i := slices.IndexFunc(counts, func(c *count) bool { return c.name == b.Target.Name })
			if i < 0 {
				counts = append(counts, &count{name: b.Target.Name})
				i = len(counts) - 1
			}
			for _, c := range b.Conns {
				if c.Retest != "" {
					continue
				}
				counts[i].total++
				if record.IsBad(c.Class) || c.Class == record.ClassReset {
					counts[i].bad++
				}
			}
		}
		slices.SortStableFunc(counts, func(a, b *count) int { return b.bad*a.total - a.bad*b.total })
		var targets []string
		for _, c := range counts {
			if c.bad > 0 {
				targets = append(targets, fmt.Sprintf("%s (%d of %d bad)", c.name, c.bad, c.total))
			}
		}
		if len(targets) > 0 {
			label += ": " + strings.Join(targets, ", ")
		}
		out = append(out, label)
	}
	return strings.Join(out, "; ")
}

// retestKind says in a few words what a re-test connected to, or how.
func retestKind(kind string) string {
	switch kind {
	case record.RetestEdgePin:
		return "same server"
	case record.RetestOtherEdges:
		return "its other servers"
	case record.RetestFixedPort:
		return "same source port"
	case record.RetestFamilySwap:
		return "other IP family"
	case record.RetestAltPath:
		return "backup WAN"
	case record.RetestRepeat:
		return "same upload again"
	}
	return kind
}

func retestName(r record.Retest) string {
	switch r.Kind {
	case record.RetestFixedPort:
		return fmt.Sprintf("same source port (%d)", r.LocalPort)
	case record.RetestFamilySwap:
		return "over " + famName(r.Family)
	}
	return retestKind(r.Kind)
}
