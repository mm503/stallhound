package assess

import (
	"fmt"
	"slices"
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
	SegMainLine          = "Your main line, or its provider's path to that content network"
	SegBothLines         = "Something both lines share: this computer, the LAN, the router or the content network"
	SegUnknown           = "Unknown"
)

var patternNames = map[int]string{
	0: "Unclassified degradation", 1: "Per-connection path fault", 2: "Access line degradation",
	3: "Interconnect congestion", 4: "Self-inflicted bufferbloat", 5: "Local shaper artefact",
	6: "CDN edge or origin slowness", 7: "Server or application stall", 8: "Path MTU black hole",
	9: "IPv6-only fault", 10: "Upload-direction fault", 11: "State flush",
	12: "Connection-table or flood-protection limits", 13: "Single-host fault",
	14: "Delayed short requests",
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

func famName(f string) string {
	if f == "ipv6" {
		return "IPv6"
	}
	return "IPv4"
}

// groupLabel names a target group in evidence text.
func groupLabel(group string) string {
	if group == config.ControlGroup {
		return "the independent test servers"
	}
	return group
}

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

// latestCapture is the latest capture that placed the loss for one of the
// group's affected targets.
func (s *state) latestCapture(group string) *record.Capture {
	tied := s.tied(group)
	for i := len(s.captures) - 1; i >= 0; i-- {
		c := &s.captures[i]
		if c.Group == group && tied(c.Target, "") && c.LossAt != "" && c.LossAt != record.LossUnknown {
			return &c.Capture
		}
	}
	return nil
}

// latestRetest is the latest re-test of a kind of one of the group's
// affected targets; with target set, of that target only.
func (s *state) latestRetest(group, kind, target string) *record.Retest {
	tied := s.tied(group)
	for i := len(s.retests) - 1; i >= 0; i-- {
		r := &s.retests[i]
		if r.Group == group && r.Kind == kind && tied(r.Target, r.Source) && (target == "" || r.Target == target) {
			return r
		}
	}
	return nil
}

// onlyLossy reports a backup-line re-test whose bad connections were bad only
// for packets out of order. The backup line's speed is not known, so the test
// may have filled that line and lost the packets by itself.
func onlyLossy(r *record.Retest) bool {
	return r.Kind == record.RetestAltPath && r.Bad > 0 && r.Bad == r.Lossy
}

// altRetestMin is how many connections a backup-line re-test needs to say
// anything.
const altRetestMin = 4

// backupRetest is the backup-line re-test that speaks for a group: the latest
// one that counts, whichever of the group's targets it was for, else the
// latest one. One that shows nothing must not hide one that does.
func (s *state) backupRetest(group string) *record.Retest {
	tied := s.tied(group)
	for i := len(s.retests) - 1; i >= 0; i-- {
		r := &s.retests[i]
		if r.Group == group && r.Kind == record.RetestAltPath && tied(r.Target, r.Source) &&
			r.Line == record.LineProven && r.Total >= altRetestMin && !onlyLossy(r) {
			return r
		}
	}
	return s.latestRetest(group, record.RetestAltPath, "")
}

// altPath is what a backup-line re-test says about a group's fault: how far
// it moves the confidence, and the evidence line. A re-test that was not
// shown to have used the other line moves nothing: both tests may have gone
// the same way. Neither does one whose bad connections only lost packets.
func (s *state) altPath(group string, r *record.Retest) (by int, evidence string) {
	switch {
	case r.Line != record.LineProven:
		return 0, fmt.Sprintf("backup line: %d of %d connections were bad, but nothing shows that they used the other line, so this does not count either way", r.Bad, r.Total)
	case onlyLossy(r):
		return 0, fmt.Sprintf("backup line: %d of %d connections lost packets, which filling a slower line also causes, so this does not count either way", r.Bad, r.Total)
	case r.Bad > 0:
		return -1, fmt.Sprintf("backup line: %d of %d connections were also bad", r.Bad, r.Total)
	case r.Server == "":
		return 1, fmt.Sprintf("backup line: all %d connections were clean, which clears this computer, the LAN and the target", r.Total)
	}
	// It went to another server address. Unless the target's other servers
	// were bad over the main line too, the one bad server explains it as well.
	by = 0
	if o := s.latestRetest(group, record.RetestOtherEdges, r.Target); o != nil && o.Bad > 0 {
		by = 1
	}
	return by, fmt.Sprintf("backup line: all %d connections were clean, to another server address, which clears this computer and the LAN but not the original server", r.Total)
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
	// The count is over the targets that had bad connections, as the final
	// screen gives it: a clean target beside them would only dilute it.
	var hit []string
	for _, b := range mine {
		if b.bad > 0 && !slices.Contains(hit, b.target) {
			hit = append(hit, b.target)
		}
	}
	hitTotal := sum(mine, func(b *batchSum) int {
		if slices.Contains(hit, b.target) {
			return b.total
		}
		return 0
	})
	mineShare := fmt.Sprintf("%d of %d connections to %s (%s) were stalled, crawling, lossy or failed", myBad, hitTotal, groupLabel(group), strings.Join(hit, ", "))
	if n := sum(mine, func(b *batchSum) int { return b.setupFail }); n > 0 {
		mineShare += fmt.Sprintf("; %d of them failed while the test was being prepared, before any measured connection opened", n)
	}
	if n := sum(mine, func(b *batchSum) int { return b.wrongAnswer }); n > 0 {
		mineShare += fmt.Sprintf("; %d of them got an answer that was not the data asked for, which is the server's doing and not the path's", n)
	}

	// Pattern 11: state flush.
	flushes := 0
	for _, b := range mineBad {
		if b.flush {
			flushes++
		}
	}
	if flushes > 0 && flushes == len(mineBad) {
		nReset := sum(mineBad, func(b *batchSum) int { return b.resets })
		nOpen := sum(mineBad, func(b *batchSum) int { return b.openAtReset })
		in := ""
		if flushes > 1 {
			in = fmt.Sprintf(", over %d batches", flushes)
		}
		all := fmt.Sprintf("all %d connections still open were reset within one second%s", nReset, in)
		// The gateway status is read once before and once after the run.
		const changed = "the router's gateway status changed during this run; it is read before and after the run, so the change is not timed against the resets"
		switch {
		case !allOf(mineBad, func(b *batchSum) bool { return b.flushAll }):
			// Resets, but not of everything open: only the gateway change
			// ties them to the router.
			were := "were"
			if nReset == 1 {
				were = "was"
			}
			return verdict(11, SegFirewall, Medium, fmt.Sprintf("%d of the %d connections open at the time %s reset%s", nReset, nOpen, were, in), changed)
		case s.failover:
			return verdict(11, SegFirewall, High, all, changed)
		}
		return verdict(11, SegFirewall, Medium, all, "no failover or reload was seen in the context data to confirm it")
	}

	// Pattern 4: trouble only while the bottleneck queue is full. The
	// comparison is with batches whose latency was measured and low; one
	// with no reading shows nothing either way.
	if allOf(mineBad, (*batchSum).loaded) {
		lowBad, lowTotal := 0, 0
		for _, b := range all {
			if b.unloaded() {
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

	// Pattern 9: failures only over IPv6. A broken IPv6 setup shows on
	// every server and on most connections; one server that is bad while
	// others are fine over IPv6, or a few connections of many, is not that.
	onlyV6 := allOf(mineBad, func(b *batchSum) bool { return b.family == "ipv6" })
	var cleanV6 []string // other targets that were fine over IPv6
	v6Bad, v6Total := 0, 0
	if onlyV6 {
		mineShare += ", all over IPv6"
		badV6 := map[string]bool{}
		for _, b := range all {
			if b.family == "ipv6" && b.isBad() {
				badV6[b.target] = true
			}
		}
		for _, b := range all {
			switch {
			case b.family != "ipv6":
			case badV6[b.target]:
				v6Bad += b.bad
				v6Total += b.total
			case !slices.Contains(cleanV6, b.target):
				cleanV6 = append(cleanV6, b.target)
			}
		}
		if len(cleanV6) > 0 {
			mineShare += "; IPv6 to " + strings.Join(cleanV6, ", ") + " was clean"
		}
	}
	if onlyV6 && len(cleanV6) == 0 && 2*v6Bad >= v6Total {
		var v4Bad, v4Total, v4Batches int
		for _, g := range gs {
			v4Bad += g.v4Bad
			v4Total += g.v4Total
			v4Batches += g.v4Batches
		}
		if v4Batches >= 1 && share(v4Bad, v4Total) <= cleanShare {
			return verdict(9, SegIPv6, High, mineShare,
				fmt.Sprintf("IPv4 batches were clean: %s bad of %d connections", pct(share(v4Bad, v4Total)), v4Total))
		}
	}

	// Follow-up findings count for this group only when they are about one
	// of its targets that had a bad batch.
	tied := s.tied(group)

	// sameBad of sameTotal connections were bad in the re-tests to the same
	// server: a fault that shows there again is no accident of one batch.
	sameBad, sameTotal := 0, 0
	// after is what the rest of the run showed about a fault first seen in
	// one batch: re-tests on the same path that came back clean make it
	// less sure, and a target that later refused requests was limiting
	// this address.
	pathBad, pathTotal, upTotal := 0, 0, 0
	for _, r := range s.retests {
		if r.Group != group || !tied(r.Target, r.Source) {
			continue
		}
		switch r.Kind {
		case record.RetestEdgePin, record.RetestFixedPort:
			sameBad += r.Bad
			sameTotal += r.Total
			pathBad += r.Bad
			pathTotal += r.Total
		case record.RetestOtherEdges:
			pathBad += r.Bad
			pathTotal += r.Total
		case record.RetestRepeat:
			pathBad += r.Bad
			upTotal += r.Total
		}
	}
	after := func(conf string) (string, []string) {
		var ev []string
		if pathBad == 0 && (pathTotal >= cleanRetestMin || upTotal >= cleanUploadMin) {
			conf = raise(conf, -1)
			n, what := pathTotal, "connections"
			if n == 0 {
				n, what = upTotal, "uploads"
			}
			ev = append(ev, fmt.Sprintf("the re-tests did not show it again: 0 of %d %s bad", n, what))
		}
		for _, r := range s.refused {
			for _, b := range mineBad {
				if b.target == r.Target {
					ev = append(ev, fmt.Sprintf("%s answered HTTP %d later in this run: it was limiting requests from your address, so its trouble may be that limit and not the path", r.Target, r.Code))
					break
				}
			}
		}
		return conf, ev
	}

	// Pattern 8: stall at the first full-size segment, large DF pings fail.
	small, okS := s.icmpLoss(56)
	large, okL := s.icmpLoss(1472)
	// serverPings is what pings to the group's affected servers showed, for
	// the verdicts that ask whether the path or the server is at fault. It
	// is evidence only: a server may answer pings selectively, so it does
	// not move the confidence.
	serverPings := func() []string {
		var ev []string
		for _, p := range s.srvPings {
			if p.Group != group || !tied(p.Target, "") || p.Sent < serverPingMin {
				continue
			}
			who := fmt.Sprintf("%s's server %s", p.Target, p.Addr)
			lost := share(p.Sent-p.Recv, p.Sent)
			switch {
			case p.Recv == 0:
				ev = append(ev, who+" does not answer pings, so they say nothing about the path to it")
			case lost > serverPingLoss:
				line := fmt.Sprintf("pings to %s lost %s of %d", who, pct(lost), p.Sent)
				if okS {
					line += fmt.Sprintf(", while pings to other hosts lost %s", pct(small))
				}
				ev = append(ev, line)
			case lost > 0:
				ev = append(ev, fmt.Sprintf("pings to %s lost only %d of %d", who, p.Sent-p.Recv, p.Sent))
			default:
				ev = append(ev, fmt.Sprintf("pings to %s were clean: none of %d lost", who, p.Sent))
			}
		}
		return ev
	}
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
			who, their := "1 upload", "its"
			if lossy > 1 {
				who, their = fmt.Sprintf("%d uploads", lossy), "their"
			}
			conf, more := after(Medium)
			return verdict(10, SegUpstream, conf, append([]string{
				fmt.Sprintf("%s retransmitted more than %s of %s bytes", who, pct(s.th.UploadRetransRatio), their),
				fmt.Sprintf("downloads were clean: %s bad of %d connections", pct(share(dBad, dTotal)), dTotal)}, more...)...)
		}
	}

	// Pattern 12: new connections fail while established flows stay healthy.
	// It takes measured connections that failed to open, next to ones that
	// opened and were healthy: a batch that could not be prepared shows
	// neither. Only the streams that failed count: connections that opened
	// to another target, or over the other IP family, took another path.
	estOK := sum(mine, func(b *batchSum) int {
		if slices.ContainsFunc(mineBad, func(m *batchSum) bool {
			return m.target == b.target && m.family == b.family && m.direction == b.direction
		}) {
			return b.estOK
		}
		return 0
	})
	if cf := sum(mineBad, func(b *batchSum) int { return b.connectFail }); cf > 0 && cf*2 >= badConns && estOK > 0 {
		cBad, cTotal := 0, 0
		for _, c := range s.connects {
			cTotal++
			if c.bad {
				cBad++
			}
		}
		if badConns-cf <= int(cleanShare*float64(myTotal)) {
			ev := []string{fmt.Sprintf("%d of %d bad connections failed at connect; the %d that connected were healthy", cf, badConns, estOK)}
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
	// Out-of-order packets count as a sign of loss on the bad connections
	// only in batches where they set those connections apart from the
	// healthy ones beside them.
	var apart, shared struct {
		bad, ok   float64
		badN, okN int
	}
	for _, b := range mineBad {
		o := &shared
		if b.oooSingled() {
			o = &apart
		}
		o.bad, o.badN = o.bad+b.oooBadSum, o.badN+b.oooBadN
		o.ok, o.okN = o.ok+b.oooOKSum, o.okN+b.oooOKN
	}
	meanOOO := 0.0
	if apart.badN > 0 {
		meanOOO = apart.bad / float64(apart.badN)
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
			ev = append(ev, fmt.Sprintf("confined to server %s; %d other servers of the same content network were clean", strings.Join(badEdges, ", "), len(cleanEdges)))
		} else {
			ev = append(ev, "only one edge IP was seen, so confinement to an edge is not confirmed")
		}
		conf, more := after(conf)
		return verdict(6, SegCDN, conf, append(append(ev, serverPings()...), more...)...)
	}

	// Pattern 7: established, request sent, zero bytes back.
	if zb := sum(mineBad, func(b *batchSum) int { return b.zeroByte }); badConns > 0 && zb*2 >= badConns {
		conf, more := after(Medium)
		return verdict(7, SegServer, conf, append(append([]string{mineShare,
			fmt.Sprintf("%d of %d bad connections were established and then received nothing, with no loss signals", zb, badConns)},
			serverPings()...), more...)...)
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
	// Where the ratio does not set the bad connections apart, a re-test to the
	// same server that was bad again does, but less surely.
	singled := meanOOO > s.th.OOORatio && apart.badN >= shared.badN
	repeated := !singled && sameBad > 0 && shared.badN > 0 && shared.bad/float64(shared.badN) > s.th.OOORatio && len(cleanControls) > 0
	sharedLine := ""
	if shared.badN > 0 && shared.okN > 0 {
		sharedLine = fmt.Sprintf("the bad connections' out-of-order ratio of %s does not single them out: the healthy connections beside them averaged %s",
			pct(shared.bad/float64(shared.badN)), pct(shared.ok/float64(shared.okN)))
	}
	if !everyGroupBad && (singled || repeated) && (!okS || small <= 0.01) {
		line := fmt.Sprintf("the bad connections averaged an out-of-order ratio of %s", pct(meanOOO))
		if apart.okN > 0 {
			line += fmt.Sprintf(", against %s for the healthy connections beside them", pct(apart.ok/float64(apart.okN)))
		}
		ev := []string{mineShare}
		conf := Medium
		if singled {
			ev = append(ev, line)
		} else {
			conf = Low
			if sharedLine != "" {
				ev = append(ev, sharedLine)
			}
			ev = append(ev, fmt.Sprintf("a re-test to the same place showed it again: %d of %d connections bad", sameBad, sameTotal))
		}
		switch {
		case len(cleanControls) > 0:
			ev = append(ev, "the independent test servers on other networks were clean in the same run")
		case someClean && group == config.ControlGroup:
			// The controls are the finding; the other groups are what they
			// compare with. A test server can be slow by itself, so this
			// starts lower than a clean control does.
			ev = append(ev, "these other groups were clean in the same run: "+strings.Join(cleanGroups, ", "))
			conf = Low
		case someClean && controlsSeen > 0:
			ev = append(ev, "the independent test servers were not clean either, but these groups were: "+strings.Join(cleanGroups, ", "))
			conf = Low
		case someClean:
			ev = append(ev, "no independent test server reported, but these groups were clean: "+strings.Join(cleanGroups, ", "))
			conf = Low
		default:
			ev = append(ev, "no clean comparison group in this run")
			conf = Low
		}
		if okS {
			ev = append(ev, fmt.Sprintf("pings were clean: %s lost at 56 bytes", pct(small)))
		} else {
			ev = append(ev, "no ping data in this run")
		}
		ev = append(ev, serverPings()...)
		if r := s.latestRetest(group, record.RetestFixedPort, ""); r != nil && r.Total >= 3 {
			// The re-test repeats one connection of one target; what it
			// shows depends on that target's other connections.
			tBad, tTotal := myBad, myTotal
			if r.Target != "" {
				tBad, tTotal = 0, 0
				for _, b := range mine {
					if b.target == r.Target {
						tBad += b.bad
						tTotal += b.total
					}
				}
			}
			switch {
			case r.Bad == r.Total && tTotal > 0 && tBad == tTotal:
				// Nothing was healthy, so the repeats cannot show that the
				// fault picks flows. They do show it without parallel load.
				conf = raise(conf, 1)
				ev = append(ev, fmt.Sprintf("same source port: all %d repeats from port %d were bad, one connection at a time, so the batch's own congestion is not the cause", r.Total, r.LocalPort))
			case r.Bad == r.Total:
				conf = raise(conf, 1)
				ev = append(ev, fmt.Sprintf("same source port: all %d repeats from port %d were bad, so the fault follows the flow's hash", r.Total, r.LocalPort))
			case r.Bad == 0:
				// Too few to lower the confidence, but no support either.
				ev = append(ev, fmt.Sprintf("same source port: none of the %d repeats from port %d were bad, which counts against a fault fixed to that connection's route: it may come and go, or show only while transfers run in parallel", r.Total, r.LocalPort))
			default:
				ev = append(ev, fmt.Sprintf("same source port: %d of %d repeats from port %d were bad", r.Bad, r.Total, r.LocalPort))
			}
		}
		if r := s.backupRetest(group); r != nil && r.Total >= altRetestMin {
			by, line := s.altPath(group, r)
			conf = raise(conf, by)
			ev = append(ev, line)
		}
		// One target's affected edge against that same target's other edges.
		pin := s.latestRetest(group, record.RetestEdgePin, "")
		var others *record.Retest
		if pin != nil {
			others = s.latestRetest(group, record.RetestOtherEdges, pin.Target)
			if others != nil && others.Target != pin.Target {
				others = nil
			}
		}
		if pin != nil && others != nil {
			ev = append(ev, fmt.Sprintf("re-tests: %d of %d bad on server %s, %d of %d bad on the content network's other servers", pin.Bad, pin.Total, pin.Edge, others.Bad, others.Total))
		}
		if r := s.latestRetest(group, record.RetestFamilySwap, ""); r != nil {
			ev = append(ev, fmt.Sprintf("the same transfers over %s: %d of %d bad", famName(r.Family), r.Bad, r.Total))
		}
		if capt != nil && capt.LossAt == record.LossUpstream {
			conf = High
			line := "the firewall's WAN capture shows the loss already present on arrival from the ISP"
			if capt.WANGapRatio != nil {
				line += fmt.Sprintf(" (%s of the inbound data was missing on first arrival, over %d segments)", pct(*capt.WANGapRatio), capt.WANSegments)
			}
			ev = append(ev, line)
		}
		conf, more := after(conf)
		return verdict(1, SegISPOrInterconnect, conf, append(ev, more...)...)
	}

	ev := []string{mineShare}
	for _, b := range mineBad {
		ev = append(ev, b.slowUploads...)
	}
	if sharedLine != "" {
		ev = append(ev, sharedLine)
	}
	ev = append(ev, "the evidence so far does not match a catalogued pattern")
	_, more := after(Low)
	return verdict(0, SegUnknown, Low, append(append(ev, serverPings()...), more...)...)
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
