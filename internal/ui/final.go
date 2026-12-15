package ui

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/run"
)

// Final prints the summary table, follow-ups and the verdict.
func Final(w io.Writer, rep *run.Report, color, verbose bool) {
	pal := palette{color}
	fmt.Fprintln(w)
	if rep.Link.Iface != "" {
		line := fmt.Sprintf("Link      %s", rep.Link.Iface)
		if rep.Link.Kind == probe.LinkWiFi {
			line += "  Wi-Fi  (results include your Wi-Fi link)"
		} else if rep.Link.Kind != "" {
			line += "  " + rep.Link.Kind
		}
		fmt.Fprintln(w, line)
	}
	switch {
	case rep.LineConfigured:
		fmt.Fprintf(w, "Line      %s, from your config\n", rate(rep.LineMbps))
	case rep.LineMbps > 0:
		fmt.Fprintf(w, "Line      about %s, the fastest download in this run; set context.wan_capacity_mbps to give your real line speed\n", rate(rep.LineMbps))
	case len(rep.Batches) > 0:
		fmt.Fprintln(w, "Line      unknown: set context.wan_capacity_mbps, or packets a batch loses by filling your line count against the path")
	}
	if rep.ConfigPath != "" {
		fmt.Fprintf(w, "Config    %s\n", rep.ConfigPath)
	}
	for _, s := range rep.Skipped {
		fmt.Fprintf(w, "Skipped   %s: %s\n", s.What, s.Why)
	}
	if rep.Interrupted {
		fmt.Fprintln(w, pal.yellow("Stopped   interrupted; the verdict covers the batches that finished"))
	}

	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TARGET\tFAM\tCONNS\tTOTAL\tPER CONN\tBAD\tWORST")
	finished := 0 // batches that say something about the path
	for _, b := range rep.Batches {
		if len(b.Conns) > 0 && b.Conns[0].Retest != "" {
			continue
		}
		if b.Refused == 0 {
			finished++
		}
		if b.Refused != 0 {
			// The target turned some of the batch away; its connections say
			// nothing about the path, so do not count them as bad.
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\t\n", b.Target.Name, famName(b.Family), len(b.Conns),
				"-", "-", fmt.Sprintf("refused (HTTP %d)", b.Refused))
			continue
		}
		bad, classes, worst := 0, map[string]bool{}, -1
		for i, c := range b.Conns {
			if record.IsBad(c.Class) || c.Class == record.ClassReset {
				bad++
				classes[c.Class] = true
				if worst < 0 || c.GoodputMbps < b.Conns[worst].GoodputMbps {
					worst = i
				}
			}
		}
		badText, worstText := "0", ""
		if bad > 0 {
			var cs []string
			for _, k := range record.Classes {
				if classes[k] {
					cs = append(cs, k)
				}
			}
			badText = fmt.Sprintf("%d (%s)", bad, strings.Join(cs, ", "))
			worstText = fmt.Sprintf("#%d %s", worst+1, connDetail(b.Conns[worst]))
		}
		if verbose || bad > 0 || b.Target.Kind != config.KindTCPConnect {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\t%s\n", b.Target.Name, famName(b.Family), len(b.Conns),
				totalText(b), medianText(b), badText, worstText)
		}
	}
	tw.Flush()

	if len(rep.Retests) > 0 || len(rep.Traces) > 0 {
		fmt.Fprintln(w, "\nFollow-ups")
		for _, r := range rep.Retests {
			fmt.Fprintf(w, "  %-24s %d of %d bad", retestName(r), r.Bad, r.Total)
			if r.Note != "" {
				fmt.Fprintf(w, "  (%s)", r.Note)
			}
			fmt.Fprintln(w)
		}
		for _, tr := range rep.Traces {
			if tr.FinalLoss != nil {
				fmt.Fprintf(w, "  traceroute to %-10s %s loss at the last hop\n", tr.Edge, pct(*tr.FinalLoss))
			}
			if verbose {
				fmt.Fprintln(w, tr.Text)
			}
		}
	}

	fmt.Fprintln(w)
	if !rep.Result.Fault() {
		if finished == 0 {
			fmt.Fprintln(w, pal.bold("Verdict   No result: no batch finished"))
		} else {
			fmt.Fprintln(w, pal.bold("Verdict   No fault found"))
			fmt.Fprintln(w, "          Intermittent faults can hide from one run: stallhound check --repeat 10")
		}
	}
	for _, v := range rep.Result.Verdicts {
		fmt.Fprintln(w, pal.red(pal.bold(fmt.Sprintf("Verdict   %s (pattern %d)", v.Name, v.Pattern))))
		fmt.Fprintf(w, "Where     %s\n", v.Segment)
		fmt.Fprintf(w, "How sure  %s\n", v.Confidence)
		fmt.Fprintf(w, "Affected  %s\n", strings.Join(v.Groups, ", "))
		for i, e := range v.Evidence {
			label := "Because   "
			if i > 0 {
				label = "          "
			}
			fmt.Fprintf(w, "%s%s\n", label, e)
		}
		fmt.Fprintln(w)
	}
	for _, s := range rep.Result.Suggestions {
		fmt.Fprintf(w, "Hint      %s\n", s)
	}
	for i, n := range rep.Next {
		label := "Next      "
		if i > 0 {
			label = "          "
		}
		fmt.Fprintf(w, "%s%s\n", label, n)
	}
	if rep.PcapPath != "" {
		fmt.Fprintf(w, "Saved     %s\n", rep.PcapPath)
	}
	fmt.Fprintf(w, "Moved     %s in %.0f s\n", humanBytes(rep.Bytes), rep.Elapsed.Seconds())
}

func retestName(r record.Retest) string {
	switch r.Kind {
	case record.RetestEdgePin:
		return "pinned to " + r.Edge
	case record.RetestOtherEdges:
		return "other edges"
	case record.RetestFixedPort:
		return fmt.Sprintf("fixed source port %d", r.LocalPort)
	case record.RetestFamilySwap:
		return "over " + famName(r.Family)
	case record.RetestAltPath:
		return "backup WAN"
	}
	return r.Kind
}
