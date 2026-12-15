package assess

import (
	"fmt"
	"sort"
	"strings"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// Fault segments, worded as in the spec's rule table.
const (
	SegISPOrInterconnect = "ISP network or ISP-to-CDN interconnect"
	SegAccess            = "ISP gateway, fiber or access network"
	SegLocalBottleneck   = "Local bottleneck (firewall or the link to the ISP gateway)"
	SegFirewall          = "Firewall"
	SegCDN               = "CDN"
	SegServer            = "Server"
	SegPathMTU           = "Path, often a firewall dropping ICMP"
	SegIPv6              = "Local IPv6 setup or ISP IPv6"
	SegUpstream          = "ISP upstream or access line"
	SegGatewayOrFirewall = "ISP gateway or firewall"
	SegHostLAN           = "This computer or its LAN segment"
	SegUnknown           = "Unknown"
)

var patternNames = map[int]string{
	0: "Unclassified degradation", 1: "Per-connection path fault", 2: "Access line degradation",
	3: "Interconnect congestion", 4: "Self-inflicted bufferbloat", 5: "Local shaper artefact",
	6: "CDN edge or origin slowness", 7: "Server or application stall", 8: "Path MTU black hole",
	9: "IPv6-only fault", 10: "Upload-direction fault", 11: "State flush",
	12: "Connection-table or flood-protection limits", 13: "Single-host fault",
}

// PatternName returns the catalog name of a pattern number.
func PatternName(p int) string { return patternNames[p] }

func verdict(p int, segment, conf string, evidence ...string) Verdict {
	return Verdict{Pattern: p, Name: patternNames[p], Segment: segment, Confidence: conf, Evidence: evidence}
}

type groupStat struct {
	batches, badBatches       int
	total, bad                int
	highOOO, oooKnown         int
	v4Total, v4Bad, v4Batches int
	v6Total, v6Bad            int
	downTotal, downBad, downB int
	upTotal, upBad            int
}

func (g *groupStat) share() float64 {
	if g.total == 0 {
		return 0
	}
	return float64(g.bad) / float64(g.total)
}

func share(bad, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(bad) / float64(total)
}

func pct(v float64) string { return fmt.Sprintf("%.1f%%", 100*v) }

// window returns the batches of the run. Batches taken while the
// bottleneck queue was full only count when loaded is true.
func (s *state) window(loaded bool) []*batchSum {
	var out []*batchSum
	for i := range s.batches {
		b := &s.batches[i]
		if loaded || !b.loaded() {
			out = append(out, b)
		}
	}
	return out
}

func (s *state) groupStats(loaded bool) map[string]*groupStat {
	gs := map[string]*groupStat{}
	for _, b := range s.window(loaded) {
		g := gs[b.group]
		if g == nil {
			g = &groupStat{}
			gs[b.group] = g
		}
		g.batches++
		if b.isBad() {
			g.badBatches++
		}
		g.total += b.total
		g.bad += b.bad
		g.highOOO += b.highOOO
		g.oooKnown += b.oooKnown
		if b.family == "ipv6" {
			g.v6Total += b.total
			g.v6Bad += b.bad
		} else if b.family == "ipv4" {
			g.v4Total += b.total
			g.v4Bad += b.bad
			g.v4Batches++
		}
		if b.direction == "upload" {
			g.upTotal += b.total
			g.upBad += b.bad
		} else {
			g.downTotal += b.total
			g.downBad += b.bad
			g.downB++
		}
	}
	return gs
}

func (s *state) groupShare(group string) (batches, bad, total int) {
	if g := s.groupStats(true)[group]; g != nil {
		return g.batches, g.bad, g.total
	}
	return 0, 0, 0
}

// icmpLoss returns the mean ping loss at one payload size over the run.
// Loss on pings sent under load is the full queue, not the path, so the
// idle series decide when there are any.
func (s *state) icmpLoss(size int) (float64, bool) {
	idle := false
	for _, p := range s.pings {
		if p.Size == size && !p.Loaded {
			idle = true
			break
		}
	}
	var sum float64
	n := 0
	for _, p := range s.pings {
		if p.Size == size && (!idle || !p.Loaded) {
			sum += p.Loss
			n++
		}
	}
	if n == 0 {
		return 0, false
	}
	return sum / float64(n), true
}

func (s *state) latestCapture(group string) *record.Capture {
	for i := len(s.captures) - 1; i >= 0; i-- {
		c := &s.captures[i]
		if c.Group == group && c.LossAt != "" && c.LossAt != record.LossUnknown {
			return &c.Capture
		}
	}
	return nil
}

func (s *state) latestRetest(group, kind string) *record.Retest {
	for i := len(s.retests) - 1; i >= 0; i-- {
		r := &s.retests[i]
		if r.Group == group && r.Kind == kind {
			return r
		}
	}
	return nil
}

func raise(conf string, by int) string {
	levels := []string{Low, Medium, High}
	i := 0
	for j, l := range levels {
		if l == conf {
			i = j
		}
	}
	return levels[max(0, min(len(levels)-1, i+by))]
}

// diagnose applies the rule table to the run for one group with a bad
// batch. Rules are tried from the most specific to the most general; the
// first that matches gives the verdict.
func (s *state) diagnose(group string) Verdict {
	all := s.window(true)
	// Comparisons leave out batches taken while the queue was full, unless
	// every batch was: then there is nothing else to compare.
	gs := s.groupStats(false)
	if len(gs) == 0 {
		gs = s.groupStats(true)
	}

	// The suspect group's own batches.
	var mine, mineBad []*batchSum
	for _, b := range all {
		if b.group == group {
			mine = append(mine, b)
			if b.isBad() {
				mineBad = append(mineBad, b)
			}
		}
	}
	sum := func(bs []*batchSum, f func(*batchSum) int) int {
		n := 0
		for _, b := range bs {
			n += f(b)
		}
		return n
	}
	badConns := sum(mineBad, func(b *batchSum) int { return b.bad })
	allOf := func(bs []*batchSum, f func(*batchSum) bool) bool {
		for _, b := range bs {
			if !f(b) {
				return false
			}
		}
		return len(bs) > 0
	}

	// Other groups, split into bad and clean.
	var badGroups, cleanGroups, cleanControls []string
	controlsSeen := 0
	for name, g := range gs {
		if name == config.ControlGroup && g.batches > 0 {
			controlsSeen++
		}
		switch {
		case name == group || g.share() > badShareOpen && g.badBatches >= 1:
			badGroups = append(badGroups, name)
		case g.batches >= 1 && g.share() <= cleanShare:
			cleanGroups = append(cleanGroups, name)
			if name == config.ControlGroup {
				cleanControls = append(cleanControls, name)
			}
		}
	}
	sort.Strings(badGroups)
	sort.Strings(cleanGroups)
	everyGroupBad := len(gs) >= 2 && len(badGroups) == len(gs)
	_, myBad, myTotal := s.groupShare(group)
	mineShare := fmt.Sprintf("%s of %d connections to %s were stalled, crawling, lossy or failed", pct(share(myBad, myTotal)), myTotal, group)

	// Pattern 11: state flush.
	flushes := 0
	for _, b := range mineBad {
		if b.flush {
			flushes++
		}
	}
	if flushes > 0 && flushes == len(mineBad) {
		ev := "every open connection was reset within one second"
		if s.failover {
			return verdict(11, SegFirewall, High, ev, "a WAN failover or gateway change was recorded at the same time")
		}
		return verdict(11, SegFirewall, Medium, ev, "no failover or reload was seen in the context data to confirm it")
	}

	// Pattern 4: trouble only while the bottleneck queue is full.
	if allOf(mineBad, (*batchSum).loaded) {
		lowBad, lowTotal := 0, 0
		for _, b := range all {
			if !b.loaded() {
				lowBad += b.bad
				lowTotal += b.total
			}
		}
		if lowTotal > 0 && share(lowBad, lowTotal) <= cleanShare {
			return verdict(4, SegLocalBottleneck, High,
				fmt.Sprintf("all %d bad batches ran while ping latency was more than %d ms above the idle baseline", len(mineBad), rttInflationMs),
				fmt.Sprintf("%s bad connections in %d connections while ping latency stayed near the baseline", pct(share(lowBad, lowTotal)), lowTotal),
				fmt.Sprintf("%d connections saw queueing delay over %d ms", sum(mineBad, func(b *batchSum) int { return b.rttInfl }), rttInflationMs))
		}
	}

	// Pattern 9: failures only over IPv6.
	if allOf(mineBad, func(b *batchSum) bool { return b.family == "ipv6" }) {
		var v4Bad, v4Total, v4Batches int
		for _, g := range gs {
			v4Bad += g.v4Bad
			v4Total += g.v4Total
			v4Batches += g.v4Batches
		}
		if v4Batches >= 1 && share(v4Bad, v4Total) <= cleanShare {
			return verdict(9, SegIPv6, High, mineShare+", all over IPv6",
				fmt.Sprintf("IPv4 batches were clean: %s bad of %d connections", pct(share(v4Bad, v4Total)), v4Total))
		}
	}

	// Pattern 8: stall at the first full-size segment, large DF pings fail.
	small, okS := s.icmpLoss(56)
	large, okL := s.icmpLoss(1472)
	if mtu := sum(mineBad, func(b *batchSum) int { return b.mtuStall }); mtu > 0 && okS && okL && large >= 0.9 && small <= 0.1 {
		return verdict(8, SegPathMTU, High,
			fmt.Sprintf("%d connections stalled before receiving a full-size segment", mtu),
			fmt.Sprintf("1472-byte pings with Don't Fragment lost %s; 56-byte pings lost %s", pct(large), pct(small)))
	}

	// Pattern 10: uploads lossy, downloads clean.
	if allOf(mineBad, func(b *batchSum) bool { return b.direction == "upload" }) {
		var dBad, dTotal, dBatches int
		for _, g := range gs {
			dBad += g.downBad
			dTotal += g.downTotal
			dBatches += g.downB
		}
		if lossy := sum(mineBad, func(b *batchSum) int { return b.uploadLossy }); lossy > 0 && dBatches >= 1 && share(dBad, dTotal) <= cleanShare {
			return verdict(10, SegUpstream, Medium,
				fmt.Sprintf("%d uploads retransmitted more than %s of their bytes", lossy, pct(s.th.UploadRetransRatio)),
				fmt.Sprintf("downloads were clean: %s bad of %d connections", pct(share(dBad, dTotal)), dTotal))
		}
	}

	// Pattern 12: new connections fail while established flows stay healthy.
	if cf := sum(mineBad, func(b *batchSum) int { return b.connectFail }); badConns > 0 && cf*2 >= badConns {
		cBad, cTotal := 0, 0
		for _, c := range s.connects {
			cTotal++
			if c.bad {
				cBad++
			}
		}
		if badConns-cf <= int(cleanShare*float64(myTotal)) {
			ev := []string{fmt.Sprintf("%d of %d bad connections failed at connect; established flows were healthy", cf, badConns)}
			if cTotal >= 3 {
				ev = append(ev, fmt.Sprintf("%s of %d connect probes timed out or needed a SYN retransmit", pct(share(cBad, cTotal)), cTotal))
			}
			return verdict(12, SegGatewayOrFirewall, Medium, ev...)
		}
	}

	// Pattern 2: every target is affected, the controls included.
	if everyGroupBad && controlsSeen > 0 {
		ev := []string{fmt.Sprintf("every target group was affected, the controls included: %s", strings.Join(badGroups, ", "))}
		if okS && okL {
			note := ""
			if large > small {
				note = " (large packets lose more)"
			}
			ev = append(ev, fmt.Sprintf("ICMP loss: %s at 1472 bytes, %s at 56 bytes%s", pct(large), pct(small), note))
		}
		conf := Medium
		if s.opticsRx != nil && s.opticsLow != nil {
			rx, low := *s.opticsRx, *s.opticsLow
			if rx < low {
				conf = High
				ev = append(ev, fmt.Sprintf("gateway optical receive power %.3f is below its low-alarm threshold %.3f", rx, low))
			} else {
				ev = append(ev, fmt.Sprintf("gateway optical receive power %.3f is above its low-alarm threshold %.3f", rx, low))
			}
		}
		return verdict(2, SegAccess, conf, ev...)
	}

	someClean := len(cleanGroups) > 0
	meanOOO := 0.0
	if n := sum(mineBad, func(b *batchSum) int { return b.oooBadN }); n > 0 {
		var total float64
		for _, b := range mineBad {
			total += b.oooBadSum
		}
		meanOOO = total / float64(n)
	}

	// Pattern 6: the sender went idle; nothing was lost or reordered.
	if idle := sum(mineBad, func(b *batchSum) int { return b.senderIdle }); badConns > 0 && idle*2 >= badConns {
		edges := map[string]*[2]int{}
		for _, b := range mine {
			for ip, c := range b.edges {
				if edges[ip] == nil {
					edges[ip] = &[2]int{}
				}
				edges[ip][0] += c[0]
				edges[ip][1] += c[1]
			}
		}
		var badEdges, cleanEdges []string
		for ip, c := range edges {
			if c[1] > 0 {
				badEdges = append(badEdges, ip)
			} else if c[0] >= 4 {
				cleanEdges = append(cleanEdges, ip)
			}
		}
		sort.Strings(badEdges)
		ev := []string{mineShare, fmt.Sprintf("%d of %d bad connections had long gaps with no out-of-order packets: the sender went idle", idle, badConns)}
		conf := Low
		if len(cleanEdges) > 0 {
			conf = Medium
			ev = append(ev, fmt.Sprintf("confined to edge %s; %d other edges of the same CDN were clean", strings.Join(badEdges, ", "), len(cleanEdges)))
		} else {
			ev = append(ev, "only one edge IP was seen, so confinement to an edge is not confirmed")
		}
		return verdict(6, SegCDN, conf, ev...)
	}

	// Pattern 7: established, request sent, zero bytes back.
	if zb := sum(mineBad, func(b *batchSum) int { return b.zeroByte }); badConns > 0 && zb*2 >= badConns {
		return verdict(7, SegServer, Medium, mineShare,
			fmt.Sprintf("%d of %d bad connections were established and then received nothing, with no loss signals", zb, badConns))
	}

	// A capture that shows clean arrival at the firewall but loss at the
	// host puts the fault on the LAN side.
	capt := s.latestCapture(group)
	if capt != nil && capt.LossAt == record.LossLAN {
		return verdict(13, SegHostLAN, Medium, mineShare,
			"the firewall's WAN capture shows the packets arriving intact; they go missing between the firewall and this host")
	}

	// Pattern 1: a minority of connections to some CDNs, high out-of-order
	// ratio, clean controls, clean ICMP.
	if !everyGroupBad && meanOOO > s.th.OOORatio && (!okS || small <= 0.01) {
		ev := []string{mineShare, fmt.Sprintf("the bad connections averaged an out-of-order ratio of %s", pct(meanOOO))}
		conf := Medium
		switch {
		case len(cleanControls) > 0:
			ev = append(ev, "the control targets on other networks were clean in the same run")
		case someClean:
			ev = append(ev, "no control targets reported, but these groups were clean: "+strings.Join(cleanGroups, ", "))
			conf = Low
		default:
			ev = append(ev, "no clean comparison group in this run")
			conf = Low
		}
		if okS {
			ev = append(ev, fmt.Sprintf("ICMP was clean: %s loss at 56 bytes", pct(small)))
		} else {
			ev = append(ev, "no ping data in this run")
		}
		if r := s.latestRetest(group, record.RetestFixedPort); r != nil && r.Total >= 3 {
			if r.Bad == r.Total {
				conf = raise(conf, 1)
				ev = append(ev, fmt.Sprintf("fixed source port: all %d repeats from port %d were bad, so the fault follows the flow's hash", r.Total, r.LocalPort))
			} else {
				ev = append(ev, fmt.Sprintf("fixed source port: %d of %d repeats from port %d were bad", r.Bad, r.Total, r.LocalPort))
			}
		}
		if r := s.latestRetest(group, record.RetestAltPath); r != nil && r.Total >= 4 {
			if r.Bad == 0 {
				conf = raise(conf, 1)
				ev = append(ev, fmt.Sprintf("alternate path: all %d connections through the backup WAN were clean, which clears the host, the LAN and the target", r.Total))
			} else {
				conf = raise(conf, -1)
				ev = append(ev, fmt.Sprintf("alternate path: %d of %d connections through the backup WAN were also bad", r.Bad, r.Total))
			}
		}
		pin := s.latestRetest(group, record.RetestEdgePin)
		others := s.latestRetest(group, record.RetestOtherEdges)
		if pin != nil && others != nil {
			ev = append(ev, fmt.Sprintf("edge pinning: %d of %d bad on edge %s, %d of %d bad on the CDN's other edges", pin.Bad, pin.Total, pin.Edge, others.Bad, others.Total))
		}
		if r := s.latestRetest(group, record.RetestFamilySwap); r != nil {
			ev = append(ev, fmt.Sprintf("family swap: %d of %d bad over %s", r.Bad, r.Total, r.Family))
		}
		if capt != nil && capt.LossAt == record.LossUpstream {
			conf = High
			line := "the firewall's WAN capture shows the loss already present on arrival from the ISP"
			if capt.WANGapRatio != nil {
				line += fmt.Sprintf(" (%s of the inbound data was missing on first arrival, over %d segments)", pct(*capt.WANGapRatio), capt.WANSegments)
			}
			ev = append(ev, line)
		}
		return verdict(1, SegISPOrInterconnect, conf, ev...)
	}

	return verdict(0, SegUnknown, Low, mineShare, "the evidence so far does not match a catalogued pattern")
}

// bufferbloat reports latency under load when no group had bad batches.
func (s *state) bufferbloat() (Verdict, bool) {
	var infl []float64
	for i := range s.batches {
		if p := s.batches[i].inflation; p != nil {
			infl = append(infl, *p)
		}
	}
	if len(infl) == 0 {
		return Verdict{}, false
	}
	sort.Float64s(infl)
	med := infl[len(infl)/2]
	if med <= rttInflationMs {
		return Verdict{}, false
	}
	v := verdict(4, SegLocalBottleneck, Medium,
		fmt.Sprintf("ping latency rose by a median of %.0f ms while transfers ran (%d batches)", med, len(infl)),
		"the transfers themselves were healthy: the queue at your bottleneck fills under load")
	v.Groups = []string{"all"}
	return v, true
}

// suggestions are hints that are not verdicts.
func (s *state) suggestions() []string {
	var out []string
	groups, withOOO := map[string]bool{}, map[string]bool{}
	for i := range s.batches {
		b := &s.batches[i]
		groups[b.group] = true
		if b.highOOO > 0 {
			withOOO[b.group] = true
		}
	}
	if len(groups) >= 2 && len(withOOO) == len(groups) {
		out = append(out, "Out-of-order packets showed up on every target. If your firewall shapes traffic, disable the shaper and run stallhound again.")
	}
	return out
}
