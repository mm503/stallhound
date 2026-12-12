// Package report writes the ISP-ready Markdown report. It is worded for a
// support engineer: plain terms, the finding first, then the numbers.
package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/diagnose"
	"github.com/mm503/stallhound/internal/record"
)

// Options select what the report covers.
type Options struct {
	Since, Until time.Time
	// Host limits the report to one probe host; empty picks the host with
	// the most records.
	Host string
	// GatewayHost names a probe host plugged directly into the ISP gateway.
	GatewayHost string
}

type groupRow struct {
	name       string
	conns, bad int
}

func (g groupRow) share() float64 {
	if g.conns == 0 {
		return 0
	}
	return float64(g.bad) / float64(g.conns)
}

func pct(v float64) string { return fmt.Sprintf("%.1f%%", 100*v) }

func stamp(t time.Time) string { return t.Format("2006-01-02 15:04") }

func confRank(c string) int {
	return map[string]int{diagnose.High: 3, diagnose.Medium: 2, diagnose.Low: 1}[c]
}

// groupLabel describes a target group without CDN jargon.
func groupLabel(g string) string {
	if g == "" {
		return "unlabelled destinations"
	}
	if g == config.ControlGroup {
		return "independent test servers on other networks"
	}
	return "the " + strings.ToUpper(g[:1]) + g[1:] + " content network"
}

func transferConn(c *record.Conn) bool {
	return c.Retest == "" && c.Probe != config.KindTCPConnect
}

// Build renders the report from recorded connections and observations.
func Build(conns []record.Conn, obs []record.Obs, th config.Classify, o Options) string {
	// Pick the host.
	host := o.Host
	if host == "" {
		count := map[string]int{}
		for i := range conns {
			count[conns[i].Host]++
			if count[conns[i].Host] > count[host] {
				host = conns[i].Host
			}
		}
	}
	var mine []record.Conn
	var gatewayConns []record.Conn
	for i := range conns {
		switch conns[i].Host {
		case host:
			mine = append(mine, conns[i])
		case o.GatewayHost:
			gatewayConns = append(gatewayConns, conns[i])
		}
	}
	var myObs []record.Obs
	for i := range obs {
		if obs[i].Host == host || obs[i].Host == "" {
			myObs = append(myObs, obs[i])
		}
	}

	// Episodes, re-derived from the records so the report is reproducible.
	trs, _ := diagnose.Replay(host, th, mine, myObs)
	byID := map[string]record.Episode{}
	var order []string
	for _, tr := range trs {
		if _, seen := byID[tr.Episode.ID]; !seen {
			order = append(order, tr.Episode.ID)
		}
		byID[tr.Episode.ID] = tr.Episode
	}
	episodes := make([]record.Episode, 0, len(order))
	for _, id := range order {
		episodes = append(episodes, byID[id])
	}

	// Per-group totals.
	groups := map[string]*groupRow{}
	var first, last time.Time
	for i := range mine {
		c := &mine[i]
		if !transferConn(c) {
			continue
		}
		if first.IsZero() || c.TS.Before(first) {
			first = c.TS
		}
		if c.TS.After(last) {
			last = c.TS
		}
		g := groups[c.Group]
		if g == nil {
			g = &groupRow{name: c.Group}
			groups[c.Group] = g
		}
		g.conns++
		if record.IsBad(c.Class) {
			g.bad++
		}
	}
	rows := make([]*groupRow, 0, len(groups))
	for _, g := range groups {
		rows = append(rows, g)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].share() > rows[j].share() })

	var b strings.Builder
	b.WriteString("# Internet connection fault report\n\n")
	if !first.IsZero() {
		fmt.Fprintf(&b, "Period: %s to %s. Measured from computer \"%s\" on the customer's network.\n\n", stamp(first), stamp(last), host)
	}

	// The lead episode: highest confidence, then largest share.
	var lead *record.Episode
	for i := range episodes {
		e := &episodes[i]
		if lead == nil || confRank(e.Confidence) > confRank(lead.Confidence) ||
			confRank(e.Confidence) == confRank(lead.Confidence) && e.BadShare > lead.BadShare {
			lead = e
		}
	}

	// Supporting observations.
	icmp := map[int][2]float64{} // size -> {sum of loss, windows}
	var captures []record.Obs
	var altPath *record.Retest
	var opticsMin, opticsLast, opticsLow *float64
	opticsN := 0
	for i := range myObs {
		ob := &myObs[i]
		switch ob.Kind {
		case record.ObsICMP:
			if ob.LossRatio != nil {
				v := icmp[ob.Size]
				icmp[ob.Size] = [2]float64{v[0] + *ob.LossRatio, v[1] + 1}
			}
		case record.ObsCapture:
			if ob.Capture != nil && ob.Capture.WANGapRatio != nil {
				captures = append(captures, *ob)
			}
		case record.ObsRetest:
			if ob.Retest != nil && ob.Retest.Kind == record.RetestAltPath {
				altPath = ob.Retest
			}
		case record.ObsContext:
			if ob.OpticsRx != nil {
				opticsN++
				opticsLast, opticsLow = ob.OpticsRx, ob.OpticsLow
				if opticsMin == nil || *ob.OpticsRx < *opticsMin {
					opticsMin = ob.OpticsRx
				}
			}
		}
	}
	upstream := false
	for _, c := range captures {
		upstream = upstream || c.Capture.LossAt == record.LossUpstream
	}

	b.WriteString("## Finding\n\n")
	if lead == nil {
		b.WriteString("No fault episodes were recorded in this period.\n\n")
	} else {
		b.WriteString(finding(lead, groups, upstream) + "\n\n")
		b.WriteString("Strongest numbers:\n\n")
		if g := groups[lead.Group]; g != nil {
			fmt.Fprintf(&b, "- %d of %d test connections to %s were affected (%s) over the period.\n", g.bad, g.conns, groupLabel(lead.Group), pct(g.share()))
		}
		if w := worstConn(mine, lead.Group); w != nil {
			line := fmt.Sprintf("- Worst connection (%s, server %s): ", stamp(w.TS), w.Remote)
			if w.LongestStallMs >= 1000 {
				line += fmt.Sprintf("no data for %.1f seconds; ", w.LongestStallMs/1000)
			}
			line += fmt.Sprintf("%.2f Mbps while the connections opened alongside it averaged %.0f Mbps", w.GoodputMbps, w.BatchMedianMbps)
			if w.OOORatio != nil {
				line += fmt.Sprintf("; %s of its packets arrived out of order", pct(*w.OOORatio))
			}
			b.WriteString(line + ".\n")
		}
		if c := groups[config.ControlGroup]; c != nil && lead.Pattern != 2 {
			fmt.Fprintf(&b, "- Over the same period, %d of %d connections to %s were affected (%s).\n", c.bad, c.conns, groupLabel(config.ControlGroup), pct(c.share()))
		}
		if v, ok := icmp[56]; ok {
			line := fmt.Sprintf("- Ping loss over the period: %s for small packets", pct(v[0]/v[1]))
			if l, ok := icmp[1472]; ok {
				line += fmt.Sprintf(", %s for full-size packets", pct(l[0]/l[1]))
			}
			b.WriteString(line + ". Ping alone does not show this fault.\n")
		}
		b.WriteString("\n")
	}

	b.WriteString("## Episodes\n\n")
	if len(episodes) == 0 {
		b.WriteString("None.\n\n")
	} else {
		b.WriteString("| Start | End | Pattern | Likely location | Connections affected | Confidence |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, e := range episodes {
			end := "ongoing"
			if !e.End.IsZero() {
				end = stamp(e.End)
			}
			fmt.Fprintf(&b, "| %s | %s | %s (%s) | %s | %s | %s |\n", stamp(e.Start), end, e.Name, e.Group, e.Segment, pct(e.BadShare), e.Confidence)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Comparison across destinations\n\n")
	b.WriteString("Every test opens several connections at the same moment from the same computer, through the same router and the same line. Only the destination differs.\n\n")
	b.WriteString("| Destination | Test connections | Affected | Share |\n| --- | --- | --- | --- |\n")
	for _, g := range rows {
		fmt.Fprintf(&b, "| %s | %d | %d | %s |\n", groupLabel(g.name), g.conns, g.bad, pct(g.share()))
	}
	b.WriteString("\n")
	if c := groups[config.ControlGroup]; c != nil && lead != nil && lead.Pattern != 2 && c.share() <= 0.05 {
		b.WriteString("The customer's computer, cabling and router carried the connections to the independent test servers without trouble at the same times, so they are not the cause.\n\n")
	}
	if altPath != nil && altPath.Bad == 0 && altPath.Total > 0 {
		fmt.Fprintf(&b, "The same test repeated from the same computer through a second internet connection was clean (%d of %d connections unaffected). Only this ISP's connection shows the fault.\n\n", altPath.Total, altPath.Total)
	}
	if o.GatewayHost != "" && lead != nil {
		bad, total := 0, 0
		for i := range gatewayConns {
			if c := &gatewayConns[i]; transferConn(c) && c.Group == lead.Group {
				total++
				if record.IsBad(c.Class) {
					bad++
				}
			}
		}
		if total >= 16 && float64(bad) > 0.10*float64(total) {
			fmt.Fprintf(&b, "The results reproduce on a device connected directly to the ISP gateway, with no customer router in between: %d of %d connections affected (%s).\n\n", bad, total, pct(float64(bad)/float64(total)))
		}
	}

	b.WriteString("## Capture at the router's internet-facing port\n\n")
	if len(captures) == 0 {
		b.WriteString("No capture was taken in this period.\n\n")
	} else {
		b.WriteString("Packets were recorded as they arrived from the ISP, before the customer's router processed them.\n\n")
		b.WriteString("| Time | Server | Data packets | Data missing on arrival | Conclusion |\n| --- | --- | --- | --- | --- |\n")
		for _, c := range captures {
			concl := map[string]string{
				record.LossUpstream: "already missing when it arrived from the ISP",
				record.LossLAN:      "arrived intact; lost inside the home network",
				record.LossNone:     "no loss during this capture",
			}[c.Capture.LossAt]
			if concl == "" {
				concl = "inconclusive"
			}
			fmt.Fprintf(&b, "| %s | %s | %d | %s | %s |\n", stamp(c.TS), c.Capture.Edge, c.Capture.WANSegments, pct(*c.Capture.WANGapRatio), concl)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Optical signal at the ISP gateway\n\n")
	if opticsN == 0 {
		b.WriteString("No readings were collected.\n")
	} else {
		fmt.Fprintf(&b, "%d readings of receive power, on the gateway's own scale: lowest %.3f, latest %.3f", opticsN, *opticsMin, *opticsLast)
		if opticsLow != nil {
			fmt.Fprintf(&b, "; the gateway's low-alarm threshold is %.3f", *opticsLow)
			if *opticsMin < *opticsLow {
				b.WriteString(". The signal is below the gateway's own alarm threshold")
			}
		}
		b.WriteString(".\n")
	}
	return b.String()
}

func worstConn(conns []record.Conn, group string) *record.Conn {
	var w *record.Conn
	for i := range conns {
		c := &conns[i]
		if c.Group != group || !transferConn(c) || !record.IsBad(c.Class) || c.Remote == "" {
			continue
		}
		if w == nil || c.LongestStallMs > w.LongestStallMs ||
			c.LongestStallMs == w.LongestStallMs && c.GoodputMbps < w.GoodputMbps {
			w = c
		}
	}
	return w
}

// finding states the result in one sentence.
func finding(e *record.Episode, groups map[string]*groupRow, upstream bool) string {
	when := "From " + stamp(e.Start)
	if e.End.IsZero() {
		when += " and still continuing"
	} else {
		when += " to " + stamp(e.End)
	}
	share := pct(e.BadShare)
	switch e.Pattern {
	case 1:
		where := "which points to a fault inside the ISP's network or where it hands traffic to that network"
		if upstream {
			where = "and a capture at the router's internet-facing port shows the data already missing when it arrives from the ISP"
		}
		return fmt.Sprintf("%s, %s of test downloads from %s stalled or slowed to a crawl with heavy packet loss, while identical downloads started at the same moment, and downloads from %s, ran at full speed, %s.",
			when, share, groupLabel(e.Group), groupLabel(config.ControlGroup), where)
	case 2:
		return fmt.Sprintf("%s, test downloads from every destination, the independent test servers included, lost data (%s of connections affected), which points to the fiber line, its optical signal or the ISP gateway.", when, share)
	case 3:
		return fmt.Sprintf("%s, %s of test downloads from %s were slow and delayed at the same hours on several days while other destinations were unaffected, which points to a congested link between the ISP and that network.", when, share, groupLabel(e.Group))
	case 10:
		return fmt.Sprintf("%s, uploads lost and re-sent data (%s of upload tests affected) while downloads over the same line were clean, which points to the upstream direction of the ISP's line.", when, share)
	}
	name := strings.ToLower(e.Name[:1]) + e.Name[1:]
	return fmt.Sprintf("%s, %s of test connections to %s were affected by a %s; the likely location is: %s (confidence: %s).",
		when, share, groupLabel(e.Group), name, strings.ToLower(e.Segment[:1])+e.Segment[1:], e.Confidence)
}
