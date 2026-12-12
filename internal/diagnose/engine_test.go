package diagnose

import (
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/sim"
)

var th = config.Default().Classify

func last(trs []Transition) *record.Episode {
	if len(trs) == 0 {
		return nil
	}
	return &trs[len(trs)-1].Episode
}

// v0.3 acceptance: a replay of the motivating data yields pattern 1,
// segment "ISP network or interconnect", medium confidence.
func TestMotivatingReplay(t *testing.T) {
	conns, obs := sim.Motivating()
	trs, eng := Replay("pam", th, conns, obs)
	if len(trs) == 0 {
		t.Fatal("no episode opened")
	}
	ep := trs[0].Episode
	if ep.State != "open" || ep.Group != "fastly" {
		t.Fatalf("first transition = %s for %s, want open for fastly", ep.State, ep.Group)
	}
	if ep.Pattern != 1 || ep.Segment != SegISPOrInterconnect || ep.Confidence != Medium {
		t.Fatalf("verdict = pattern %d, %q, %s; want pattern 1, %q, medium\nevidence: %v",
			ep.Pattern, ep.Segment, ep.Confidence, SegISPOrInterconnect, ep.Evidence)
	}
	// It opens on the second consecutive bad batch of one stream.
	if want := sim.Start.Add(4 * 15 * time.Minute); !ep.Start.Equal(want) {
		t.Errorf("episode start = %s, want %s", ep.Start, want)
	}
	if trs[0].FollowUp == nil || trs[0].FollowUp.Edge != "185.199.109.154" || trs[0].FollowUp.LocalPort == 0 {
		t.Errorf("follow-up = %+v, want the stuck connection's edge and port", trs[0].FollowUp)
	}
	for _, tr := range trs {
		if tr.Episode.Group != "fastly" {
			t.Errorf("unexpected episode for group %s", tr.Episode.Group)
		}
	}
	if len(eng.Active()) != 1 {
		t.Errorf("active episodes = %d, want 1", len(eng.Active()))
	}
}

// v0.4 acceptance: the WAN capture showing loss on arrival raises
// confidence to high.
func TestWANCaptureRaisesConfidence(t *testing.T) {
	conns, obs := sim.Motivating()
	obs = append(obs, sim.WANCapture(sim.Start.Add(62*time.Minute)))
	trs, _ := Replay("pam", th, conns, obs)
	ep := last(trs)
	if ep == nil || ep.Pattern != 1 || ep.Confidence != High {
		t.Fatalf("final verdict = %+v, want pattern 1 at high confidence", ep)
	}
}

func TestEpisodeCloses(t *testing.T) {
	e := New("pam", th)
	at := sim.Start
	var trs []Transition
	feed := func(bad int) {
		at = at.Add(15 * time.Minute)
		trs = append(trs, e.AddBatch(sim.Batch(at.Minute()+at.Hour()*60, at, "ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, bad, sim.Stuck)...))...)
		trs = append(trs, e.AddBatch(sim.Batch(1000+at.Minute()+at.Hour()*60, at.Add(time.Minute), "leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", 0, sim.Flows(8, 0, sim.OK)...))...)
	}
	feed(0)
	feed(1)
	if len(trs) != 0 {
		t.Fatal("one bad batch must not open an episode")
	}
	feed(1)
	feed(0)
	feed(0)
	if len(trs) != 2 || trs[0].Episode.State != "open" || trs[1].Episode.State != "close" {
		t.Fatalf("transitions = %+v, want open then close", trs)
	}
	if trs[1].Episode.Pattern != 1 || trs[1].Episode.End.IsZero() {
		t.Errorf("closing episode lost its verdict: %+v", trs[1].Episode)
	}
}

type round struct {
	target, group, family, edge string
	load                        float64
	flows                       []sim.Flow
}

// run feeds the same rounds n times, 15 minutes apart, and returns the
// first verdict for the wanted group.
func run(t *testing.T, e *Engine, n int, group string, rounds ...round) *record.Episode {
	t.Helper()
	at, seq := sim.Start, 0
	var ep *record.Episode
	for range n {
		at = at.Add(15 * time.Minute)
		for i, r := range rounds {
			seq++
			for _, tr := range e.AddBatch(sim.Batch(seq, at.Add(time.Duration(i)*20*time.Second), r.target, r.group, r.family, r.edge, r.load, r.flows...)) {
				if tr.Episode.Group == group {
					ep = &tr.Episode
				}
			}
		}
	}
	if ep == nil {
		t.Fatalf("no episode for %s", group)
	}
	return ep
}

func expect(t *testing.T, ep *record.Episode, pattern int, segment, conf string) {
	t.Helper()
	if ep.Pattern != pattern || ep.Segment != segment || ep.Confidence != conf {
		t.Errorf("verdict = pattern %d (%s), %q, %s; want pattern %d, %q, %s\nevidence: %v",
			ep.Pattern, ep.Name, ep.Segment, ep.Confidence, pattern, segment, conf, ep.Evidence)
	}
}

var (
	lossy   = sim.Flow{Mbps: 300, OOO: 0.08}
	idle    = sim.Flow{Mbps: 2, StallMs: 6000, OOO: 0}
	control = round{"leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", 0, sim.Flows(8, 0, sim.OK)}
)

func TestAccessLine(t *testing.T) {
	e := New("pam", th)
	e.AddObs(&record.Obs{TS: sim.Start, Kind: record.ObsContext, OpticsRx: new(0.189), OpticsLow: new(0.5)})
	ep := run(t, e, 3, "fastly",
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 3, lossy)},
		round{"cloudflare-down", "cloudflare", "ipv4", "162.159.140.220", 0, sim.Flows(8, 2, lossy)},
		round{"leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", 0, sim.Flows(8, 3, lossy)})
	expect(t, ep, 2, SegAccess, High)
}

func TestBufferbloat(t *testing.T) {
	ep := run(t, New("pam", th), 3, "fastly",
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0.93, sim.Flows(8, 3, sim.Flow{Mbps: 300, OOO: 0.05, QueueMs: 180})},
		control)
	expect(t, ep, 4, SegLocalBottleneck, High)
}

func TestIPv6Only(t *testing.T) {
	ep := run(t, New("pam", th), 3, "fastly",
		round{"ghcr-blob", "fastly", "ipv6", "2606:50c0:8001::154", 0, sim.Flows(8, 8, sim.Flow{ErrKind: record.ErrConnect})},
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 0, sim.OK)},
		control)
	expect(t, ep, 9, SegIPv6, High)
}

func TestEdgeSlowness(t *testing.T) {
	ep := run(t, New("pam", th), 3, "fastly",
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 4, idle)},
		round{"debian-fastly", "fastly", "ipv4", "151.101.2.132", 0, sim.Flows(8, 0, sim.OK)},
		control)
	expect(t, ep, 6, SegCDN, Medium)
}

func TestServerStall(t *testing.T) {
	ep := run(t, New("pam", th), 3, "fastly",
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 3, sim.Flow{ErrKind: record.ErrTTFB})},
		control)
	expect(t, ep, 7, SegServer, Medium)
}

func TestUploadFault(t *testing.T) {
	ep := run(t, New("pam", th), 3, "cloudflare",
		round{"cloudflare-up", "cloudflare", "ipv4", "162.159.140.220", 0, []sim.Flow{{Mbps: 150, Upload: true, Loss: 0.04}}},
		round{"cloudflare-down", "cloudflare", "ipv4", "162.159.140.220", 0, sim.Flows(8, 0, sim.OK)},
		control)
	expect(t, ep, 10, SegUpstream, Medium)
}

func TestMTUBlackHole(t *testing.T) {
	e := New("pam", th)
	at := sim.Start.Add(10 * time.Minute)
	e.AddObs(&record.Obs{TS: at, Kind: record.ObsICMP, Target: "icmp", Size: 56, LossRatio: new(0.0)})
	e.AddObs(&record.Obs{TS: at, Kind: record.ObsICMP, Target: "icmp", Size: 1472, LossRatio: new(1.0)})
	ep := run(t, e, 3, "fastly",
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 8, sim.Flow{ErrKind: record.ErrTLS})},
		control)
	expect(t, ep, 8, SegPathMTU, High)
}

func TestStateFlush(t *testing.T) {
	e := New("pam", th)
	at := sim.Start.Add(15 * time.Minute)
	e.AddObs(&record.Obs{TS: at.Add(5 * time.Second), Kind: record.ObsEvent, Event: record.EventFailover})
	trs := e.AddBatch(sim.Batch(1, at, "ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 8, sim.Flow{Mbps: 100, ErrKind: record.ErrReset})...))
	if len(trs) == 0 {
		t.Fatal("a state flush must open an episode at once")
	}
	expect(t, &trs[0].Episode, 11, SegFirewall, High)
}

func TestHostFault(t *testing.T) {
	e := New("pam", th)
	e.AddPeer("n100", sim.Start.Add(40*time.Minute), 0.0, 12)
	ep := run(t, e, 3, "fastly",
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 3, lossy)},
		round{"leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", 0, sim.Flows(8, 3, lossy)})
	expect(t, ep, 13, SegHost, High)
}

func TestShaperArtefact(t *testing.T) {
	e := New("pam", th)
	rounds := func(bad int) []round {
		return []round{
			{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, bad, lossy)},
			{"leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", 0, sim.Flows(8, bad, lossy)},
		}
	}
	at, seq := sim.Start, 0
	var final *record.Episode
	feed := func(bad int) {
		at = at.Add(10 * time.Minute)
		for i, r := range rounds(bad) {
			seq++
			for _, tr := range e.AddBatch(sim.Batch(seq, at.Add(time.Duration(i)*20*time.Second), r.target, r.group, r.family, r.edge, r.load, r.flows...)) {
				if tr.Episode.Group == "fastly" {
					final = &tr.Episode
				}
			}
		}
	}
	feed(3)
	feed(3)
	e.AddObs(&record.Obs{TS: at.Add(5 * time.Minute), Kind: record.ObsEvent, Event: record.EventShaperDisabled})
	feed(0)
	feed(0)
	if final == nil || final.State != "close" {
		t.Fatalf("final transition = %+v, want a closed episode", final)
	}
	expect(t, final, 5, SegFirewall, High)
}
