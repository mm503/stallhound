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
	lossy   = sim.Flow{Mbps: 300, OOO: 0.08}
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

func TestBufferbloat(t *testing.T) {
	res := assess.Assess(rounds(3,
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 180, sim.Flows(8, 3, sim.Flow{Mbps: 300, OOO: 0.05, QueueMs: 180})},
		control), th)
	expect(t, res, 4, assess.SegLocalBottleneck, assess.High)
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
		round{"cloudflare-up", "cloudflare", "ipv4", "162.159.140.220", 0, []sim.Flow{{Mbps: 150, Upload: true, Loss: 0.04}}},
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

// Eight flows that together fill a 1.7 Gbps WAN see a few percent out of
// order: the batch's own congestion at the bottleneck, not a path fault.
func TestSelfCongestionIsNotLoss(t *testing.T) {
	full := sim.Flow{Mbps: 200, OOO: 0.03}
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
	if res := assess.Assess(build(1700, sim.Flows(8, 8, full)...), th); res.Fault() {
		t.Errorf("a batch that fills the WAN gave %+v", res.Verdicts)
	}
	if res := assess.Assess(build(0, sim.Flows(8, 8, full)...), th); !res.Fault() {
		t.Error("with no known capacity, 3% out of order on every flow gave no verdict")
	}
	if res := assess.Assess(build(8000, sim.Flows(8, 8, full)...), th); !res.Fault() {
		t.Error("3% out of order at 20% WAN load gave no verdict")
	}
	if res := assess.Assess(build(1400, append(sim.Flows(7, 7, full), sim.Stuck)...), th); !res.Fault() {
		t.Error("a stalled flow in a saturating batch gave no verdict")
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
