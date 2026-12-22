package assess_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/classify"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/sim"
)

var th = config.Default().Classify

type round struct {
	target, group, family, edge string
	inflation                   float64
	flows                       []sim.Flow
}

var (
	// lossy is a connection that reordering held back: it moved data all
	// along, but did not finish in time.
	lossy   = sim.Flow{Mbps: 300, OOO: 0.08, Incomplete: true}
	idle    = sim.Flow{Mbps: 2, StallMs: 6000, OOO: 0}
	control = round{"leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", 0, sim.Flows(8, 0, sim.OK)}
)

// rounds builds a run that repeats the rounds n times, a minute apart.
func rounds(n int, rs ...round) assess.Run {
	var r assess.Run
	seq := 0
	for i := range n {
		for j, x := range rs {
			seq++
			at := sim.Start.Add(time.Duration(i)*time.Minute + time.Duration(j)*10*time.Second)
			b := assess.Batch{Conns: sim.Batch(seq, at, x.target, x.group, x.family, x.edge, x.flows...)}
			if x.inflation > 0 {
				b.InflationMs = new(x.inflation)
			}
			r.Batches = append(r.Batches, b)
		}
	}
	return r
}

func motivating() assess.Run {
	conns, obs := sim.Motivating()
	var r assess.Run
	for _, b := range sim.Batches(conns) {
		r.Batches = append(r.Batches, assess.Batch{Conns: b})
	}
	for _, o := range obs {
		if o.Kind == record.ObsICMP && o.LossRatio != nil {
			r.Pings = append(r.Pings, assess.Ping{Target: o.Target, Size: o.Size, Loss: *o.LossRatio, RTTMs: o.RTTMs})
		}
	}
	return r
}

// expect finds the verdict with the wanted pattern and checks it.
func expect(t *testing.T, res assess.Result, pattern int, segment, conf string) assess.Verdict {
	t.Helper()
	for _, v := range res.Verdicts {
		if v.Pattern == pattern {
			if v.Segment != segment || v.Confidence != conf {
				t.Errorf("pattern %d: %q, %s; want %q, %s\nevidence: %v", pattern, v.Segment, v.Confidence, segment, conf, v.Evidence)
			}
			return v
		}
	}
	t.Fatalf("no pattern %d verdict; got %+v", pattern, res.Verdicts)
	return assess.Verdict{}
}

// Acceptance: the motivating incident gives pattern 1, medium.
func TestMotivatingAssess(t *testing.T) {
	res := assess.Assess(motivating(), th)
	if len(res.Verdicts) != 1 {
		t.Fatalf("%d verdicts, want 1: %+v", len(res.Verdicts), res.Verdicts)
	}
	v := expect(t, res, 1, assess.SegISPOrInterconnect, assess.Medium)
	if !slices.Equal(v.Groups, []string{"fastly"}) {
		t.Errorf("groups = %v, want [fastly]", v.Groups)
	}
}

// Acceptance: a WAN capture showing the loss on arrival raises it to high.
func TestWANCaptureRaisesConfidence(t *testing.T) {
	r := motivating()
	r.Captures = append(r.Captures, assess.Capture{Group: "fastly", Capture: *sim.WANCapture(sim.Start).Capture})
	expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, assess.High)
}

func TestCleanRun(t *testing.T) {
	res := assess.Assess(rounds(1, round{"debian-fastly", "fastly", "ipv4", "151.101.2.132", 0, sim.Flows(8, 0, sim.OK)}, control), th)
	if res.Fault() {
		t.Fatalf("clean run gave %+v", res.Verdicts)
	}
}

func TestAccessLine(t *testing.T) {
	r := rounds(3,
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 3, lossy)},
		round{"cloudflare-down", "cloudflare", "ipv4", "162.159.140.220", 0, sim.Flows(8, 2, lossy)},
		round{"leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", 0, sim.Flows(8, 3, lossy)})
	r.OpticsRx, r.OpticsLow = new(0.189), new(0.5)
	res := assess.Assess(r, th)
	v := expect(t, res, 2, assess.SegAccess, assess.High)
	if len(v.Groups) != 3 || len(res.Verdicts) != 1 {
		t.Errorf("pattern 2 must be one verdict for all groups; got %d verdicts, groups %v", len(res.Verdicts), v.Groups)
	}
}

// bloated is a run whose content-network batches were bad while ping latency
// was 180 ms over the baseline. controlInflation is what the ping beside each
// control batch measured; nil when none ran or none was answered.
func bloated(controlInflation *float64) assess.Run {
	r := rounds(3,
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 180, sim.Flows(8, 3, sim.Flow{Mbps: 300, OOO: 0.05, QueueMs: 180, Incomplete: true})},
		control)
	for i := range r.Batches {
		if r.Batches[i].Conns[0].Group == config.ControlGroup {
			r.Batches[i].InflationMs = controlInflation
		}
	}
	return r
}

func TestBufferbloat(t *testing.T) {
	// A measured rise of nothing at all is a reading like any other.
	for _, low := range []float64{0, 3} {
		v := expect(t, assess.Assess(bloated(new(low)), th), 4, assess.SegLocalBottleneck, assess.High)
		if want := "0.0% bad connections in 24 connections while ping latency stayed near the baseline"; !strings.Contains(strings.Join(v.Evidence, "\n"), want) {
			t.Errorf("want %q in %v", want, v.Evidence)
		}
	}
}

// Pattern 4 compares with batches that ran while latency was measured and
// low. A batch with no ping reading beside it was not measured: it cannot
// show that the trouble comes only with a full queue.
func TestBufferbloatNeedsMeasuredComparison(t *testing.T) {
	res := assess.Assess(bloated(nil), th)
	if !res.Fault() {
		t.Fatal("bad batches gave no verdict")
	}
	for _, v := range res.Verdicts {
		if v.Pattern == 4 {
			t.Errorf("pattern 4 with no latency reading beside the clean batches: %v", v.Evidence)
		}
	}
}

// Latency under load with otherwise healthy connections is still reported.
func TestRunLevelBufferbloat(t *testing.T) {
	res := assess.Assess(rounds(1,
		round{"debian-fastly", "fastly", "ipv4", "151.101.2.132", 120, sim.Flows(8, 0, sim.OK)},
		round{"leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", 140, sim.Flows(8, 0, sim.OK)}), th)
	expect(t, res, 4, assess.SegLocalBottleneck, assess.Medium)
}

func TestIPv6Only(t *testing.T) {
	expect(t, assess.Assess(rounds(3,
		round{"ghcr-blob", "fastly", "ipv6", "2606:50c0:8001::154", 0, sim.Flows(8, 8, sim.Flow{ErrKind: record.ErrConnect})},
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 0, sim.OK)},
		control), th), 9, assess.SegIPv6, assess.High)
}

func TestEdgeSlowness(t *testing.T) {
	expect(t, assess.Assess(rounds(3,
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 4, idle)},
		round{"debian-fastly", "fastly", "ipv4", "151.101.2.132", 0, sim.Flows(8, 0, sim.OK)},
		control), th), 6, assess.SegCDN, assess.Medium)
}

func TestServerStall(t *testing.T) {
	expect(t, assess.Assess(rounds(3,
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 3, sim.Flow{ErrKind: record.ErrTTFB})},
		control), th), 7, assess.SegServer, assess.Medium)
}

func TestUploadFault(t *testing.T) {
	expect(t, assess.Assess(rounds(3,
		round{"cloudflare-up", "cloudflare", "ipv4", "162.159.140.220", 0, []sim.Flow{{Mbps: 150, Upload: true, Loss: 0.04, Incomplete: true}}},
		round{"cloudflare-down", "cloudflare", "ipv4", "162.159.140.220", 0, sim.Flows(8, 0, sim.OK)},
		control), th), 10, assess.SegUpstream, assess.Medium)
}

func mtuRun(n int) assess.Run {
	r := rounds(n, round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 8, sim.Flow{ErrKind: record.ErrTLS})}, control)
	r.Pings = []assess.Ping{{Target: "icmp", Size: 56, Loss: 0}, {Target: "icmp", Size: 1472, Loss: 1}}
	return r
}

func TestMTUBlackHole(t *testing.T) {
	expect(t, assess.Assess(mtuRun(3), th), 8, assess.SegPathMTU, assess.High)
}

// One bad batch is capped at medium and says how to confirm it.
func TestSingleBatchCappedAtMedium(t *testing.T) {
	v := expect(t, assess.Assess(mtuRun(1), th), 8, assess.SegPathMTU, assess.Medium)
	if !strings.Contains(strings.Join(v.Evidence, "\n"), "--repeat") {
		t.Errorf("evidence does not point at --repeat: %v", v.Evidence)
	}
}

// A follow-up that reproduces the fault lifts the cap.
func TestReproducingFollowUpKeepsHigh(t *testing.T) {
	r := mtuRun(1)
	r.Retests = []record.Retest{{Kind: record.RetestEdgePin, Group: "fastly", Total: 8, Bad: 8}}
	expect(t, assess.Assess(r, th), 8, assess.SegPathMTU, assess.High)
}

func TestStateFlush(t *testing.T) {
	r := rounds(1, round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 8, sim.Flow{Mbps: 100, ErrKind: record.ErrReset})})
	r.Failover = true
	expect(t, assess.Assess(r, th), 11, assess.SegFirewall, assess.Medium) // one batch: capped
}

func TestShaperSuggestion(t *testing.T) {
	res := assess.Assess(rounds(2,
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 3, lossy)},
		round{"leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", 0, sim.Flows(8, 3, lossy)}), th)
	if !strings.Contains(strings.Join(res.Suggestions, "\n"), "shaper") {
		t.Errorf("suggestions = %v, want the shaper hint", res.Suggestions)
	}
}

// Eight flows that together fill an 85 Mbps WAN see a few percent out of
// order and do not finish in time: the batch's own congestion at the
// bottleneck, not a path fault.
func TestSelfCongestionIsNotLoss(t *testing.T) {
	full := sim.Flow{Mbps: 10, OOO: 0.03, Incomplete: true}
	build := func(capacityMbps float64, flows ...sim.Flow) assess.Run {
		var r assess.Run
		for i := range 3 {
			for j, tg := range [][3]string{{"leaseweb-dal", config.ControlGroup, "209.58.159.68"}, {"debian-fastly", "fastly", "151.101.2.132"}} {
				conns := sim.Batch(2*i+j, sim.Start.Add(time.Duration(i)*time.Minute), tg[0], tg[1], "ipv4", tg[2], flows...)
				if capacityMbps > 0 {
					var agg float64
					for _, c := range conns {
						agg += c.GoodputMbps
					}
					for _, c := range conns {
						c.SelfLoad = new(agg / capacityMbps)
					}
					classify.Batch(conns, th)
				}
				r.Batches = append(r.Batches, assess.Batch{Conns: conns})
			}
		}
		return r
	}
	if res := assess.Assess(build(85, sim.Flows(8, 8, full)...), th); res.Fault() {
		t.Errorf("a batch that fills the WAN gave %+v", res.Verdicts)
	}
	if res := assess.Assess(build(0, sim.Flows(8, 8, full)...), th); !res.Fault() {
		t.Error("with no known capacity, 3% out of order on every unfinished flow gave no verdict")
	}
	if res := assess.Assess(build(400, sim.Flows(8, 8, full)...), th); !res.Fault() {
		t.Error("3% out of order at 20% WAN load gave no verdict")
	}
	if res := assess.Assess(build(75, append(sim.Flows(7, 7, full), sim.Stuck)...), th); !res.Fault() {
		t.Error("a stalled flow in a saturating batch gave no verdict")
	}
}

// Out-of-order data on connections that finished in time is no fault, with
// or without a line speed to judge by. One lost packet puts a whole window
// out of order, so fast transfers show tens of percent: seen on a healthy
// line as 33% at 175 Mbps, on a server too far away to fill the line.
func TestOutOfOrderAtFullSpeedIsNoFault(t *testing.T) {
	fast := sim.Flow{Mbps: 175, OOO: 0.33}
	res := assess.Assess(rounds(1,
		round{"hetzner-ash", config.ControlGroup, "ipv4", "5.161.7.195", 0, sim.Flows(2, 2, fast)},
		round{"debian-fastly", "fastly", "ipv4", "151.101.2.132", 0, sim.Flows(8, 8, sim.Flow{Mbps: 272, OOO: 0.17})},
		round{"cloudflare-down", "cloudflare", "ipv4", "162.159.140.220", 0, sim.Flows(8, 0, sim.OK)}), th)
	if res.Fault() || len(res.Suggestions) > 0 {
		t.Errorf("fast finished transfers gave %+v, hints %v", res.Verdicts, res.Suggestions)
	}
	if res := assess.Assess(rounds(3, round{"hetzner-ash", config.ControlGroup, "ipv4", "5.161.7.195", 0, sim.Flows(2, 2, fast)}), th); res.Fault() {
		t.Errorf("one target alone, fast and finished, gave %+v", res.Verdicts)
	}
}

// When every batch ran with the queue full there is nothing unloaded to
// compare with, so pattern 4 must not claim the fault; a later rule does.
func TestAllLoadedIsNotBufferbloat(t *testing.T) {
	res := assess.Assess(rounds(3,
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 180, sim.Flows(8, 1, sim.Stuck)},
		round{"leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", 180, sim.Flows(8, 0, sim.OK)}), th)
	for _, v := range res.Verdicts {
		if v.Pattern == 4 {
			t.Fatalf("pattern 4 with no unloaded batches to compare: %v", v.Evidence)
		}
	}
	// Every batch is loaded, so all of them are compared: the clean control counts.
	expect(t, res, 1, assess.SegISPOrInterconnect, assess.Medium)
}

// One bad batch on each of two targets of the same group is not a repeat:
// streams are per target, direction and family.
func TestTwoTargetsOneBadEachIsNotARepeat(t *testing.T) {
	res := assess.Assess(rounds(1,
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 1, sim.Stuck)},
		round{"debian-fastly", "fastly", "ipv4", "151.101.2.132", 0, sim.Flows(8, 1, sim.Stuck)},
		control), th)
	v := expect(t, res, 1, assess.SegISPOrInterconnect, assess.Medium)
	ev := strings.Join(v.Evidence, "\n")
	if !strings.Contains(ev, "not repeated on the same target; run again with --repeat to confirm") {
		t.Errorf("evidence does not point at --repeat: %v", v.Evidence)
	}
	if strings.Contains(ev, "one batch only") {
		t.Errorf("evidence says one batch, but two targets had a bad batch each: %v", v.Evidence)
	}
}

// A merged run-wide verdict is not capped when one of its groups reproduced.
func TestMergedVerdictUncappedWhenOneGroupRepeats(t *testing.T) {
	r := rounds(3,
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 3, lossy)},
		round{"leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", 0, sim.Flows(8, 3, lossy)})
	r.Batches = append(r.Batches, assess.Batch{Conns: sim.Batch(100, sim.Start.Add(5*time.Minute),
		"cloudflare-down", "cloudflare", "ipv4", "162.159.140.220", sim.Flows(8, 2, lossy)...)})
	r.OpticsRx, r.OpticsLow = new(0.189), new(0.5)
	res := assess.Assess(r, th)
	v := expect(t, res, 2, assess.SegAccess, assess.High)
	if len(v.Groups) != 3 || len(res.Verdicts) != 1 {
		t.Errorf("want one pattern 2 verdict for 3 groups; got %d verdicts, groups %v", len(res.Verdicts), v.Groups)
	}
	if strings.Contains(strings.Join(v.Evidence, "\n"), "--repeat") {
		t.Errorf("reproduced merged verdict still asks for --repeat: %v", v.Evidence)
	}
}

// Loss on loaded pings is the queue, not the path: the idle series decides.
func TestLoadedPingLossIgnoredWhenIdleExists(t *testing.T) {
	r := motivating()
	for range 4 {
		r.Pings = append(r.Pings, assess.Ping{Target: "icmp", Size: 56, Loaded: true, Loss: 0.5})
	}
	expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, assess.Medium)
}

// affectedControls is a run in which every connection to both independent
// test servers crawls with heavy reordering while the content networks are
// clean: what a broken route to those servers looks like.
func affectedControls() assess.Run {
	crawling := sim.Flow{Mbps: 2, OOO: 0.15, Incomplete: true}
	return rounds(1,
		round{"debian-fastly", "fastly", "ipv4", "151.101.2.132", 0, sim.Flows(8, 0, sim.OK)},
		round{"cloudflare-down", "cloudflare", "ipv4", "162.159.140.220", 0, sim.Flows(8, 0, sim.OK)},
		round{"leaseweb-dal", config.ControlGroup, "ipv4", "209.58.159.68", 0, sim.Flows(8, 8, crawling)},
		round{"clouvider-dal", config.ControlGroup, "ipv4", "2.56.188.136", 0, sim.Flows(8, 8, crawling)})
}

// When the independent test servers are the affected group, the evidence
// compares them with the clean content networks. It must not say that no
// control targets reported: they did, and they are the finding.
func TestAffectedControlsAreNotCalledMissing(t *testing.T) {
	v := expect(t, assess.Assess(affectedControls(), th), 1, assess.SegISPOrInterconnect, assess.Low)
	ev := strings.Join(v.Evidence, "\n")
	if !strings.Contains(ev, "16 of 16 connections to the independent test servers (leaseweb-dal, clouvider-dal) were") {
		t.Errorf("evidence does not name the affected servers in plain words: %v", v.Evidence)
	}
	if strings.Contains(ev, "no independent test server reported") {
		t.Errorf("evidence says the controls did not report, but they are the affected group: %v", v.Evidence)
	}
	// The clean groups need not be content networks: a URL given on the
	// command line is in a group of its own.
	if !strings.Contains(ev, "these other groups were clean in the same run: cloudflare, fastly") {
		t.Errorf("evidence does not name the clean groups: %v", v.Evidence)
	}
}

// A content network that is bad next to bad controls did not lack controls
// either: they reported, and were not clean.
func TestBadControlsAreNotCalledMissing(t *testing.T) {
	r := affectedControls()
	r.Batches[0] = assess.Batch{Conns: sim.Batch(1, sim.Start, "debian-fastly", "fastly", "ipv4", "151.101.2.132", sim.Flows(8, 3, lossy)...)}
	var fastly assess.Verdict
	for _, v := range assess.Assess(r, th).Verdicts {
		if slices.Contains(v.Groups, "fastly") {
			fastly = v
		}
	}
	ev := strings.Join(fastly.Evidence, "\n")
	if fastly.Pattern != 1 || strings.Contains(ev, "no independent test server reported") {
		t.Errorf("pattern %d, evidence %v; want pattern 1 that does not say the controls did not report", fastly.Pattern, fastly.Evidence)
	}
	if !strings.Contains(ev, "the independent test servers were not clean either, but these groups were: cloudflare") {
		t.Errorf("evidence does not say the controls were bad too: %v", fastly.Evidence)
	}
}

// A fixed-port re-test shows that a fault follows one flow's hash only when
// other flows were healthy. When every connection was bad, bad repeats show
// that single connections fail too, not which flows the fault picks.
func TestFixedPortWithEveryConnectionBad(t *testing.T) {
	r := affectedControls()
	r.Retests = []record.Retest{{Kind: record.RetestFixedPort, Target: "clouvider-dal", Group: config.ControlGroup, LocalPort: 47032, Total: 4, Bad: 4}}
	v := expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, assess.Medium)
	ev := strings.Join(v.Evidence, "\n")
	if strings.Contains(ev, "follows the flow's hash") {
		t.Errorf("evidence claims a per-flow fault although every connection was bad: %v", v.Evidence)
	}
	want := "same source port: all 4 repeats from port 47032 were bad, one connection at a time, so the batch's own congestion is not the cause"
	if !strings.Contains(ev, want) {
		t.Errorf("evidence does not say what the repeats show: %v", v.Evidence)
	}

	// A clean server elsewhere in the group does not change what the
	// repeats to the bad one show.
	r.Batches = append(r.Batches, assess.Batch{Conns: sim.Batch(50, sim.Start, "hetzner-ash", config.ControlGroup, "ipv4", "5.161.7.195", sim.Flows(2, 0, sim.OK)...)})
	v = expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, assess.Medium)
	if !strings.Contains(strings.Join(v.Evidence, "\n"), want) {
		t.Errorf("a clean target in the group changed what the repeats show: %v", v.Evidence)
	}

	// With healthy siblings in the batch, the same result does follow the hash.
	m := motivating()
	m.Retests = []record.Retest{{Kind: record.RetestFixedPort, Group: "fastly", LocalPort: 50123, Total: 4, Bad: 4}}
	mv := expect(t, assess.Assess(m, th), 1, assess.SegISPOrInterconnect, assess.High)
	if !strings.Contains(strings.Join(mv.Evidence, "\n"), "so the fault follows the flow's hash") {
		t.Errorf("evidence lost the per-flow conclusion: %v", mv.Evidence)
	}
}

// Clean repeats from the bad connection's own port do not support a fault
// fixed to that connection's route, and the evidence says so. Four of them
// are too few to change the confidence. Mixed repeats only give the count.
func TestCleanFixedPortIsNotSupport(t *testing.T) {
	const against = "which counts against a fault fixed to that connection's route"
	for _, c := range []struct {
		bad  int
		want string
	}{
		{0, "same source port: none of the 4 repeats from port 47008 were bad, " + against + ": it may come and go, or show only while transfers run in parallel"},
		{1, "same source port: 1 of 4 repeats from port 47008 were bad"},
	} {
		r := motivating()
		r.Retests = []record.Retest{{Kind: record.RetestFixedPort, Group: "fastly", LocalPort: 47008, Total: 4, Bad: c.bad}}
		v := expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, assess.Medium)
		if !slices.Contains(v.Evidence, c.want) {
			t.Errorf("%d bad: want %q in %v", c.bad, c.want, v.Evidence)
		}
	}
}

// The run's pings go to fixed hosts, not to the affected server. A ping to
// the server itself says whether packets to it are lost with no load at
// all, and the evidence sets it next to the pings to other hosts.
func TestServerPingEvidence(t *testing.T) {
	base := func() assess.Run {
		r := affectedControls()
		r.Pings = []assess.Ping{{Target: "icmp-cloudflare", Size: 56, Loss: 0}}
		return r
	}
	for _, tc := range []struct {
		name string
		ping assess.ServerPing
		want string // "" for no line at all
	}{
		{"lossy", assess.ServerPing{Target: "leaseweb-dal", Group: config.ControlGroup, Addr: "209.58.159.68", Sent: 40, Recv: 31},
			"pings to leaseweb-dal's server 209.58.159.68 lost 22.5% of 40, while pings to other hosts lost 0.0%"},
		{"clean", assess.ServerPing{Target: "leaseweb-dal", Group: config.ControlGroup, Addr: "209.58.159.68", Sent: 40, Recv: 40},
			"pings to leaseweb-dal's server 209.58.159.68 were clean: none of 40 lost"},
		{"one lost echo is not loss", assess.ServerPing{Target: "leaseweb-dal", Group: config.ControlGroup, Addr: "209.58.159.68", Sent: 40, Recv: 39},
			"pings to leaseweb-dal's server 209.58.159.68 lost only 1 of 40"},
		{"no reply", assess.ServerPing{Target: "leaseweb-dal", Group: config.ControlGroup, Addr: "209.58.159.68", Sent: 40, Recv: 0},
			"leaseweb-dal's server 209.58.159.68 does not answer pings, so they say nothing about the path to it"},
		{"too few", assess.ServerPing{Target: "leaseweb-dal", Group: config.ControlGroup, Addr: "209.58.159.68", Sent: 3, Recv: 1}, ""},
		{"another group", assess.ServerPing{Target: "debian-fastly", Group: "fastly", Addr: "151.101.2.132", Sent: 40, Recv: 20}, ""},
	} {
		r := base()
		r.ServerPings = []assess.ServerPing{tc.ping}
		// A server ping is evidence; it does not move the confidence, since
		// a server may answer pings selectively.
		v := expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, assess.Low)
		ev := strings.Join(v.Evidence, "\n")
		if tc.want == "" {
			if strings.Contains(ev, "pings to "+tc.ping.Target) || strings.Contains(ev, "does not answer pings") {
				t.Errorf("%s: unexpected server ping evidence: %v", tc.name, v.Evidence)
			}
		} else if !strings.Contains(ev, tc.want) {
			t.Errorf("%s: want %q in %v", tc.name, tc.want, v.Evidence)
		}
	}
}

// mix returns n flows of which the first bad are b and the rest good.
func mix(n, bad int, b, good sim.Flow) []sim.Flow {
	out := make([]sim.Flow, n)
	for i := range out {
		out[i] = good
		if i < bad {
			out[i] = b
		}
	}
	return out
}

// reordering is a healthy connection on a fast line: one lost packet puts a
// whole window out of order, so the ratio is high and means nothing.
var reordering = sim.Flow{Mbps: 100, OOO: 0.40}

// oneStall is a run on a fast line where one of eight connections to one
// content network stalled, with an out-of-order ratio like its siblings'.
func oneStall() assess.Run {
	stalled := sim.Flow{Mbps: 3.6, StallMs: 8300, OOO: 0.365}
	r := rounds(1,
		round{"debian-fastly", "fastly", "ipv4", "151.101.2.132", 0, mix(8, 0, stalled, reordering)},
		round{"cloudflare-down", "cloudflare", "ipv4", "172.66.0.218", 0, mix(8, 1, stalled, reordering)},
		round{"leaseweb-dal", config.ControlGroup, "ipv4", "209.58.159.68", 0, mix(8, 0, stalled, reordering)})
	r.Pings = []assess.Ping{{Target: "icmp-cloudflare", Size: 56, Loss: 0}}
	return r
}

// An out-of-order ratio that the healthy connections of the same batch
// share does not show loss on the bad one. Without that, nothing places the
// fault on the ISP's network.
func TestSharedReorderingIsNotLossOnTheBadConnection(t *testing.T) {
	res := assess.Assess(oneStall(), th)
	v := expect(t, res, 0, assess.SegUnknown, assess.Low)
	if len(res.Verdicts) != 1 {
		t.Fatalf("verdicts = %+v, want only the unclassified one", res.Verdicts)
	}
	want := "the bad connections' out-of-order ratio of 36.5% does not single them out: the healthy connections beside them averaged 40.0%"
	if !strings.Contains(strings.Join(v.Evidence, "\n"), want) {
		t.Errorf("want %q in %v", want, v.Evidence)
	}
}

// Where the bad connection reorders far more than its siblings, the
// evidence says so with both figures.
func TestReorderingThatSinglesOutTheBadConnection(t *testing.T) {
	v := expect(t, assess.Assess(motivating(), th), 1, assess.SegISPOrInterconnect, assess.Medium)
	want := "the bad connections averaged an out-of-order ratio of 29.4%, against 0.1% for the healthy connections beside them"
	if !strings.Contains(strings.Join(v.Evidence, "\n"), want) {
		t.Errorf("want %q in %v", want, v.Evidence)
	}
}

// One target's bad connection that reorders like its siblings does not
// take the verdict away from a group whose other targets were all bad.
func TestSharedReorderingOnOneTargetKeepsTheGroupVerdict(t *testing.T) {
	r := affectedControls()
	short := sim.Flow{Mbps: 104, StallMs: 1300, OOO: 0.30}
	more := rounds(1, round{"hetzner-ash", config.ControlGroup, "ipv4", "5.161.7.195", 0, mix(4, 1, short, sim.Flow{Mbps: 180, OOO: 0.30})})
	r.Batches = append(r.Batches, more.Batches...)
	expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, assess.Low)
}

// Re-tests on the same path that come back clean make a fault seen once
// less sure, and the evidence says they did not show it again.
func TestCleanRetestsLowerConfidence(t *testing.T) {
	base := func() assess.Run {
		r := rounds(1,
			round{"debian-fastly", "fastly", "ipv4", "151.101.2.132", 0, sim.Flows(8, 1, sim.Stuck)},
			control)
		r.Pings = []assess.Ping{{Target: "icmp-github", Size: 56, Loss: 0}}
		return r
	}
	const line = "the re-tests did not show it again: 0 of 16 connections bad"
	r := base()
	r.Retests = []record.Retest{
		{Kind: record.RetestEdgePin, Target: "debian-fastly", Group: "fastly", Edge: "151.101.2.132", Total: 8},
		{Kind: record.RetestOtherEdges, Target: "debian-fastly", Group: "fastly", Total: 8},
	}
	v := expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, assess.Low)
	if !strings.Contains(strings.Join(v.Evidence, "\n"), line) {
		t.Errorf("want %q in %v", line, v.Evidence)
	}

	// Too few clean connections to say anything.
	r = base()
	r.Retests = []record.Retest{{Kind: record.RetestFixedPort, Target: "debian-fastly", Group: "fastly", LocalPort: 47008, Total: 4}}
	v = expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, assess.Medium)
	if strings.Contains(strings.Join(v.Evidence, "\n"), "did not show it again") {
		t.Errorf("four clean connections are too few to say so: %v", v.Evidence)
	}

	// A re-test over the other IP family or the backup line is another
	// path: clean there is no sign that the fault went away.
	r = base()
	r.Retests = []record.Retest{{Kind: record.RetestFamilySwap, Target: "debian-fastly", Group: "fastly", Family: "ipv6", Total: 8},
		{Kind: record.RetestEdgePin, Target: "debian-fastly", Group: "fastly", Edge: "151.101.2.132", Total: 4}}
	expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, assess.Medium)

	// A bad re-test is a repeat, whatever the others showed.
	r = base()
	r.Retests = []record.Retest{
		{Kind: record.RetestEdgePin, Target: "debian-fastly", Group: "fastly", Edge: "151.101.2.132", Total: 8, Bad: 2},
		{Kind: record.RetestOtherEdges, Target: "debian-fastly", Group: "fastly", Total: 8},
	}
	v = expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, assess.Medium)
	if strings.Contains(strings.Join(v.Evidence, "\n"), "did not show it again") {
		t.Errorf("a bad re-test did show it again: %v", v.Evidence)
	}
}

// A target that refuses later requests with 429 was limiting this address;
// the verdict about it says so.
func TestRefusingTargetIsNamedInTheEvidence(t *testing.T) {
	r := oneStall()
	r.Refused = []assess.Refusal{{Target: "cloudflare-down", Code: 429}, {Target: "debian-fastly", Code: 429}}
	v := expect(t, assess.Assess(r, th), 0, assess.SegUnknown, assess.Low)
	ev := strings.Join(v.Evidence, "\n")
	want := "cloudflare-down answered HTTP 429 later in this run: it was limiting requests from your address, so its trouble may be that limit and not the path"
	if !strings.Contains(ev, want) {
		t.Errorf("want %q in %v", want, v.Evidence)
	}
	if strings.Contains(ev, "debian-fastly answered") {
		t.Errorf("a refusal by a target with no bad batch does not belong here: %v", v.Evidence)
	}
}

// setupFailure is a batch that could not be prepared: the request that finds
// the server failed, so no measured connection opened.
func setupFailure(target, group, kind string) assess.Batch {
	c := &record.Conn{TS: sim.Start, Probe: config.KindHTTPParallel, Batch: "b-setup", Target: target, Group: group,
		Family: "ipv4", Direction: "download", Stage: record.StageSetup, ErrKind: kind, Err: "resolving example.net: HTTP 503"}
	classify.Batch([]*record.Conn{c}, th)
	return assess.Batch{Conns: []*record.Conn{c}}
}

// A batch that failed while it was being prepared opened no connection, so
// it shows nothing about new connections failing at the gateway.
func TestSetupFailureIsNotConnectionLimits(t *testing.T) {
	for _, kind := range []string{record.ErrHTTP, record.ErrDNS, record.ErrTLS, record.ErrConnect, record.ErrSetup} {
		r := rounds(1, control)
		r.Batches = append(r.Batches, setupFailure("ghcr-blob", "fastly", kind))
		res := assess.Assess(r, th)
		v := expect(t, res, 0, assess.SegUnknown, assess.Low)
		if len(res.Verdicts) != 1 {
			t.Errorf("%s: verdicts = %+v, want only the unclassified one", kind, res.Verdicts)
		}
		if ev := strings.Join(v.Evidence, "\n"); !strings.Contains(ev, "1 of them failed while the test was being prepared, before any measured connection opened") {
			t.Errorf("%s: evidence does not say the failure was in the preparation: %v", kind, v.Evidence)
		}
	}
}

// Pattern 12 needs connections that failed to open next to ones that opened
// and stayed healthy.
func TestConnectionLimits(t *testing.T) {
	refused := sim.Flow{ErrKind: record.ErrConnect}
	v := expect(t, assess.Assess(rounds(1, round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 3, refused)}, control), th),
		12, assess.SegGatewayOrFirewall, assess.Medium)
	if want := "3 of 3 bad connections failed at connect; the 5 that connected were healthy"; !strings.Contains(strings.Join(v.Evidence, "\n"), want) {
		t.Errorf("want %q in %v", want, v.Evidence)
	}
	// With no connection open at all, nothing shows that established flows
	// were healthy.
	for _, v := range assess.Assess(rounds(1, round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 8, refused)}, control), th).Verdicts {
		if v.Pattern == 12 {
			t.Errorf("pattern 12 with no established connection: %v", v.Evidence)
		}
	}
}

// twoTargets is a run in which two targets share a group: edge had one
// stalled connection, other had one reset, which starts follow-ups but is
// not a bad connection.
func twoTargets() assess.Run {
	return rounds(1,
		round{"edge", "a", "ipv4", "192.0.2.1", 0, sim.Flows(8, 1, sim.Stuck)},
		control,
		round{"other", "a", "ipv4", "192.0.2.9", 0, sim.Flows(8, 1, sim.Flow{Mbps: 700, ErrKind: record.ErrReset})})
}

// What a follow-up showed about one target says nothing about another in
// the same group: it neither confirms that target's fault nor raises the
// confidence in it.
func TestFollowUpOnAnotherTargetDoesNotCorroborate(t *testing.T) {
	const fixed = "same source port"
	for name, r := range map[string]func(*assess.Run){
		"fixed-port repeats": func(r *assess.Run) {
			r.Retests = []record.Retest{{Kind: record.RetestFixedPort, Target: "other", Group: "a", LocalPort: 47024, Total: 4, Bad: 4}}
		},
		"edge re-test": func(r *assess.Run) {
			r.Retests = []record.Retest{{Kind: record.RetestEdgePin, Target: "other", Group: "a", Total: 8, Bad: 3}}
		},
		"capture": func(r *assess.Run) {
			r.Captures = []assess.Capture{{Group: "a", Capture: record.Capture{Target: "other", LossAt: record.LossUpstream, WANGapRatio: new(0.3), WANSegments: 900}}}
		},
		"a re-test of the same target that started from a batch that was not bad": func(r *assess.Run) {
			r.Retests = []record.Retest{{Kind: record.RetestFixedPort, Target: "edge", Source: "b-9999", Group: "a", LocalPort: 47024, Total: 4, Bad: 4}}
		},
	} {
		run := twoTargets()
		r(&run)
		v := expect(t, assess.Assess(run, th), 1, assess.SegISPOrInterconnect, assess.Medium)
		ev := strings.Join(v.Evidence, "\n")
		if !strings.Contains(ev, "not repeated on the same target") || strings.Contains(ev, fixed) || strings.Contains(ev, "capture") {
			t.Errorf("%s: evidence uses what another target showed: %v", name, v.Evidence)
		}
	}
	// The same findings about the target that had the bad connection count.
	run := twoTargets()
	run.Retests = []record.Retest{{Kind: record.RetestFixedPort, Target: "edge", Source: run.Batches[0].Conns[0].Batch, Group: "a", LocalPort: 47024, Total: 4, Bad: 4}}
	v := expect(t, assess.Assess(run, th), 1, assess.SegISPOrInterconnect, assess.High)
	if !strings.Contains(strings.Join(v.Evidence, "\n"), "same source port: all 4 repeats from port 47024 were bad") {
		t.Errorf("the affected target's own re-test is missing: %v", v.Evidence)
	}
}

// Clean re-tests of a target that was not bad do not make another target's
// fault less sure.
func TestCleanRetestsOfAnotherTargetDoNotLowerConfidence(t *testing.T) {
	run := twoTargets()
	run.Retests = []record.Retest{
		{Kind: record.RetestEdgePin, Target: "other", Group: "a", Total: 8},
		{Kind: record.RetestOtherEdges, Target: "other", Group: "a", Total: 8},
	}
	v := expect(t, assess.Assess(run, th), 1, assess.SegISPOrInterconnect, assess.Medium)
	if strings.Contains(strings.Join(v.Evidence, "\n"), "did not show it again") {
		t.Errorf("another target's clean re-tests are held against this one: %v", v.Evidence)
	}
}

// The edge comparison sets one target's affected edge against that target's
// other edges. Results from two targets are not one comparison.
func TestEdgePinningIsNotPairedAcrossTargets(t *testing.T) {
	both := rounds(1,
		round{"edge", "a", "ipv4", "192.0.2.1", 0, sim.Flows(8, 1, sim.Stuck)},
		round{"second", "a", "ipv4", "192.0.2.5", 0, sim.Flows(8, 1, sim.Stuck)},
		control)
	both.Retests = []record.Retest{
		{Kind: record.RetestEdgePin, Target: "edge", Group: "a", Edge: "192.0.2.1", Total: 8, Bad: 2},
		{Kind: record.RetestOtherEdges, Target: "second", Group: "a", Total: 8},
	}
	v := expect(t, assess.Assess(both, th), 1, assess.SegISPOrInterconnect, assess.Medium)
	if strings.Contains(strings.Join(v.Evidence, "\n"), "re-tests: ") {
		t.Errorf("edge results of two targets were paired: %v", v.Evidence)
	}
	both.Retests[1].Target = "edge"
	v = expect(t, assess.Assess(both, th), 1, assess.SegISPOrInterconnect, assess.Medium)
	if want := "re-tests: 2 of 8 bad on server 192.0.2.1, 0 of 8 bad on the content network's other servers"; !strings.Contains(strings.Join(v.Evidence, "\n"), want) {
		t.Errorf("want %q in %v", want, v.Evidence)
	}
}

// resets is one batch of eight connections to one target, of which the
// first n were reset. durations gives each connection's length in ms; the
// rest keep the fixture's 300 ms.
func resets(n int, durations ...float64) assess.Run {
	r := rounds(1, round{"edge", "a", "ipv4", "192.0.2.1", 0, sim.Flows(8, n, sim.Flow{Mbps: 100, ErrKind: record.ErrReset})}, control)
	for i, d := range durations {
		r.Batches[0].Conns[i].DurationMs = d
	}
	return r
}

func has11(res assess.Result) bool {
	return slices.ContainsFunc(res.Verdicts, func(v assess.Verdict) bool { return v.Pattern == 11 })
}

// A state flush resets every connection that is open when it happens.
// Connections that had already finished were not there to be reset, and do
// not speak against it.
func TestStateFlushCountsTheConnectionsStillOpen(t *testing.T) {
	// Five finish at 300 ms; the three still open are reset together at 4 s.
	v := expect(t, assess.Assess(resets(3, 4000, 4000, 4300), th), 11, assess.SegFirewall, assess.Medium)
	if want := "all 3 connections still open were reset within one second"; !strings.Contains(strings.Join(v.Evidence, "\n"), want) {
		t.Errorf("want %q in %v", want, v.Evidence)
	}
	// A fourth connection was open then and went on to finish: not a flush.
	if res := assess.Assess(resets(3, 4000, 4000, 4300, 6000), th); has11(res) {
		t.Errorf("a connection that survived the resets still gave a state flush: %+v", res.Verdicts)
	}
	// Resets spread over seconds are not one event.
	if res := assess.Assess(resets(3, 1000, 2500, 4000), th); has11(res) {
		t.Errorf("resets spread over 3 s gave a state flush: %+v", res.Verdicts)
	}
	// Two open connections are too few to tell a flush from chance.
	if res := assess.Assess(resets(2, 4000, 4000), th); has11(res) {
		t.Errorf("two resets gave a state flush: %+v", res.Verdicts)
	}
}

// A reset in a run during which the router's gateway status changed points
// at the router. The evidence says what was seen: how many of the open
// connections were reset, and that the status is read before and after the
// run, not timed against the reset.
func TestResetBesideAGatewayChange(t *testing.T) {
	r := resets(1, 300, 4000, 4000, 4000, 4000, 4000, 4000, 4000)
	r.Failover = true
	v := expect(t, assess.Assess(r, th), 11, assess.SegFirewall, assess.Medium)
	ev := strings.Join(v.Evidence, "\n")
	for _, want := range []string{"1 of the 8 connections open at the time was reset", "read before and after the run"} {
		if !strings.Contains(ev, want) {
			t.Errorf("want %q in %v", want, v.Evidence)
		}
	}
	for _, not := range []string{"every open connection", "all 1 ", "at the same time"} {
		if strings.Contains(ev, not) {
			t.Errorf("evidence claims %q, which was not observed: %v", not, v.Evidence)
		}
	}
	// A full flush beside a gateway change says both.
	r = resets(8)
	r.Failover = true
	v = expect(t, assess.Assess(r, th), 11, assess.SegFirewall, assess.Medium) // one batch: capped
	ev = strings.Join(v.Evidence, "\n")
	if !strings.Contains(ev, "all 8 connections still open were reset within one second") || !strings.Contains(ev, "read before and after the run") {
		t.Errorf("full flush beside a gateway change: %v", v.Evidence)
	}
}

// A connection the server answered with an error status, or with something
// other than the bytes asked for, is a failure of the server or the file.
// The evidence says so, since it is counted with the other bad connections.
func TestWrongAnswerIsNamedInTheEvidence(t *testing.T) {
	res := assess.Assess(rounds(1, round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 2, sim.Flow{ErrKind: record.ErrHTTP})}, control), th)
	if len(res.Verdicts) != 1 {
		t.Fatalf("verdicts = %+v, want one", res.Verdicts)
	}
	want := "2 of 8 connections to fastly (ghcr-blob) were stalled, crawling, lossy or failed; 2 of them got an answer that was not the data asked for, which is the server's doing and not the path's"
	if ev := strings.Join(res.Verdicts[0].Evidence, "\n"); !strings.Contains(ev, want) {
		t.Errorf("want %q in %v", want, res.Verdicts[0].Evidence)
	}
}

// oneSlowOverIPv6 is a run where one of eight connections to one server
// over IPv6 did not finish, while other servers over IPv6 were clean.
func oneSlowOverIPv6(others bool) assess.Run {
	slow, ok := sim.Flow{Mbps: 11, OOO: 0.036, Incomplete: true}, sim.Flow{Mbps: 17.5, OOO: 0.02}
	rs := []round{
		{"clouvider-dal", config.ControlGroup, "ipv4", "2.56.188.136", 0, sim.Flows(8, 0, sim.OK)},
		{"clouvider-dal", config.ControlGroup, "ipv6", "2001:db8::2", 0, mix(8, 1, slow, ok)},
	}
	if others {
		rs = append(rs, round{"leaseweb-dal", config.ControlGroup, "ipv6", "2001:db8::1", 0, sim.Flows(8, 0, sim.OK)})
	}
	return rounds(3, rs...)
}

// IPv6 that works to other servers, or for most connections to this one, is
// not a broken IPv6 setup.
func TestIPv6FaultNeedsIPv6ToFail(t *testing.T) {
	for _, others := range []bool{true, false} {
		for _, v := range assess.Assess(oneSlowOverIPv6(others), th).Verdicts {
			if v.Pattern == 9 {
				t.Errorf("other IPv6 targets %v: blamed IPv6 for one connection in eight: %+v", others, v)
			}
		}
	}
	// Every connection to one server fails over IPv6, but another works.
	dead := sim.Flow{ErrKind: record.ErrConnect}
	r := rounds(1,
		round{"ghcr-blob", "fastly", "ipv6", "2606:50c0:8001::154", 0, sim.Flows(8, 8, dead)},
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 0, sim.OK)},
		round{"leaseweb-dal", config.ControlGroup, "ipv6", "2001:db8::1", 0, sim.Flows(8, 0, sim.OK)})
	for _, v := range assess.Assess(r, th).Verdicts {
		if v.Pattern == 9 {
			t.Errorf("blamed the local IPv6 while another server was fine over it: %+v", v)
		}
	}
}

// A fault that a re-test on the same path shows again is a path fault even
// when the healthy connections reordered as much, but not a sure one.
func TestRepeatedFaultWithSharedReordering(t *testing.T) {
	r := oneStall()
	r.Retests = []record.Retest{{Kind: record.RetestEdgePin, Target: "cloudflare-down", Group: "cloudflare", Edge: "172.66.0.218", Total: 8, Bad: 2}}
	r.Refused = []assess.Refusal{{Target: "cloudflare-down", Code: 429}}
	v := expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, assess.Low)
	ev := strings.Join(v.Evidence, "\n")
	for _, want := range []string{"does not single them out", "a re-test to the same place showed it again: 2 of 8 connections bad", "cloudflare-down answered HTTP 429"} {
		if !strings.Contains(ev, want) {
			t.Errorf("want %q in %v", want, v.Evidence)
		}
	}
	// Without clean test servers nothing says that the path is at fault.
	r.Batches = r.Batches[:2]
	expect(t, assess.Assess(r, th), 0, assess.SegUnknown, assess.Low)
}

// The count of bad connections is over the targets that had some, the same
// count the final screen gives them.
func TestBadShareCountsTheAffectedTargets(t *testing.T) {
	r := oneStall()
	r.Batches = append(r.Batches, rounds(1, round{"cloudflare-up", "cloudflare", "ipv4", "172.66.0.218", 0, []sim.Flow{{Mbps: 172, Upload: true}}}).Batches...)
	v := expect(t, assess.Assess(r, th), 0, assess.SegUnknown, assess.Low)
	if want := "1 of 8 connections to cloudflare (cloudflare-down) were stalled, crawling, lossy or failed"; v.Evidence[0] != want {
		t.Errorf("evidence = %q, want %q", v.Evidence[0], want)
	}
}

// An upload that crawled beside another one says what it is compared with;
// repeats that were fine make an upload fault less sure.
func TestUploadEvidence(t *testing.T) {
	r := rounds(1, control,
		round{"cloudflare-up", "cloudflare", "ipv4", "172.66.0.218", 0, []sim.Flow{{Mbps: 612, Upload: true}}},
		round{"cloudflare-up", "cloudflare", "ipv6", "2001:db8::4", 0, []sim.Flow{{Mbps: 3.2, Upload: true, Incomplete: true}}},
		round{"leaseweb-dal", config.ControlGroup, "ipv6", "2001:db8::1", 0, sim.Flows(8, 0, sim.OK)})
	up := r.Batches[2].Conns
	up[0].Baseline = &record.Baseline{Target: "cloudflare-up", Family: "ipv4", Mbps: 612}
	classify.Batch(up, th)
	v := expect(t, assess.Assess(r, th), 0, assess.SegUnknown, assess.Low)
	want := "the upload to cloudflare-up over IPv6 ran at 3.2 Mbps, while the fastest other upload of the run got 612 Mbps (cloudflare-up over IPv4)"
	if ev := strings.Join(v.Evidence, "\n"); !strings.Contains(ev, want) {
		t.Errorf("want %q in %v", want, v.Evidence)
	}

	lossy := rounds(1, control, round{"cloudflare-up", "cloudflare", "ipv4", "172.66.0.218", 0, []sim.Flow{{Mbps: 83, Upload: true, Loss: 0.04, Incomplete: true}}})
	v = expect(t, assess.Assess(lossy, th), 10, assess.SegUpstream, assess.Medium)
	if want := "1 upload retransmitted more than 1.0% of its bytes"; !strings.Contains(strings.Join(v.Evidence, "\n"), want) {
		t.Errorf("want %q in %v", want, v.Evidence)
	}
	lossy.Retests = []record.Retest{{Kind: record.RetestRepeat, Target: "cloudflare-up", Group: "cloudflare", Total: 2}}
	v = expect(t, assess.Assess(lossy, th), 10, assess.SegUpstream, assess.Low)
	if want := "the re-tests did not show it again: 0 of 2 uploads bad"; !strings.Contains(strings.Join(v.Evidence, "\n"), want) {
		t.Errorf("want %q in %v", want, v.Evidence)
	}
}
