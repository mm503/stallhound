// Package sim builds synthetic record sets for tests and for assessing the
// motivating incident.
package sim

import (
	"fmt"
	"time"

	"github.com/mm503/stallhound/internal/classify"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// Start is when the motivating data begins.
var Start = time.Date(2026, 12, 11, 20, 30, 0, 0, time.FixedZone("CST", -6*3600))

// Flow describes how one connection of a simulated batch behaved.
type Flow struct {
	Mbps    float64
	StallMs float64
	OOO     float64
	ErrKind string
	Upload  bool
	Loss    float64 // upload loss ratio
	QueueMs float64
	// Incomplete says the transfer ran out of time before it finished.
	Incomplete bool
}

// OK is a healthy flow.
var OK = Flow{Mbps: 742, OOO: 0.001}

// Stuck is the motivating stuck connection: 114 of 388 segments out of
// order, 12.9 s gaps, receive space stuck near 26 KB.
var Stuck = Flow{Mbps: 0.17, StallMs: 12900, OOO: 114.0 / 388}

// Batch builds and classifies one batch.
func Batch(seq int, at time.Time, target, group, family, edge string, flows ...Flow) []*record.Conn {
	th := config.Default().Classify
	var conns []*record.Conn
	for i, f := range flows {
		c := &record.Conn{TS: at, Probe: config.KindHTTPParallel, Batch: fmt.Sprintf("b-%04d", seq),
			Target: target, Group: group, Family: family, Direction: "download",
			Local: fmt.Sprintf("192.168.4.8:%d", 47000+seq%100*8+i), Remote: edge + ":443", ErrKind: f.ErrKind,
			GoodputMbps: f.Mbps, LongestStallMs: f.StallMs, DurationMs: 300, Complete: f.StallMs == 0 && !f.Incomplete,
			Bytes: 20 << 20}
		if family == "ipv6" {
			c.Local = fmt.Sprintf("[2600:1700::8]:%d", 47000+seq%100*8+i)
			c.Remote = "[" + edge + "]:443"
		}
		if f.ErrKind != record.ErrConnect {
			c.ConnectMs, c.TLSMs, c.TTFBMs = new(5.1), new(12.4), new(38.0)
			c.OOORatio = new(f.OOO)
			c.RTTMs, c.MinRTTMs, c.QueueP95Ms = new(4.0), new(2.66), new(f.QueueMs)
			c.RcvMSS = new(uint64(1344))
		}
		if f.Upload {
			c.Direction, c.Probe, c.UploadLoss, c.OOORatio = "upload", config.KindUpload, new(f.Loss), nil
		}
		if f.StallMs > 0 {
			c.Bytes, c.DurationMs, c.ErrKind = 514199, 15000, record.ErrTimeout
			c.RcvSpaceMax = new(uint64(26518))
		}
		if f.ErrKind == record.ErrTTFB || f.ErrKind == record.ErrTLS {
			c.Bytes, c.TTFBMs = 0, nil
		}
		conns = append(conns, c)
	}
	classify.Batch(conns, th)
	return conns
}

// Batches groups consecutive connections that share a batch ID and target.
func Batches(conns []record.Conn) [][]*record.Conn {
	var out [][]*record.Conn
	for i := 0; i < len(conns); {
		j := i
		var b []*record.Conn
		for j < len(conns) && conns[j].Batch == conns[i].Batch && conns[j].Target == conns[i].Target {
			b = append(b, &conns[j])
			j++
		}
		out = append(out, b)
		i = j
	}
	return out
}

func repeat(f Flow, n int) []Flow {
	out := make([]Flow, n)
	for i := range out {
		out[i] = f
	}
	return out
}

// Flows returns n flows of which the first bad are f.
func Flows(n, bad int, f Flow) []Flow {
	return append(repeat(f, bad), repeat(OK, n-bad)...)
}

// Motivating reproduces the December 2026 incident: from 21:15, one of eight
// parallel downloads from a Fastly edge stalls with a 29% out-of-order
// ratio; its siblings, Cloudflare and the controls are clean, and so is ICMP.
func Motivating() ([]record.Conn, []record.Obs) {
	var conns []record.Conn
	var obs []record.Obs
	seq := 0
	add := func(b []*record.Conn) {
		for _, c := range b {
			conns = append(conns, *c)
		}
	}
	for step := range 8 { // two hours, a round every 15 minutes
		at := Start.Add(time.Duration(step) * 15 * time.Minute)
		bad := 0
		if step >= 3 {
			bad = 1
		}
		seq++
		add(Batch(seq, at, "ghcr-blob", "fastly", "ipv4", "185.199.109.154", Flows(8, bad, Stuck)...))
		seq++
		add(Batch(seq, at.Add(20*time.Second), "ghcr-blob", "fastly", "ipv6", "2606:50c0:8001::154", Flows(8, bad*(step%2), Stuck)...))
		seq++
		add(Batch(seq, at.Add(40*time.Second), "cloudflare-down", "cloudflare", "ipv4", "162.159.140.220", Flows(8, 0, OK)...))
		seq++
		add(Batch(seq, at.Add(60*time.Second), "leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", Flows(8, 0, OK)...))
		seq++
		add(Batch(seq, at.Add(80*time.Second), "clouvider-dal", config.ControlGroup, "ipv4", "185.42.223.5", Flows(8, 0, OK)...))
		for _, tgt := range []string{"icmp-cloudflare", "icmp-github"} {
			for _, size := range []int{56, 1472} {
				obs = append(obs, record.Obs{TS: at.Add(90 * time.Second), Kind: record.ObsICMP, Target: tgt,
					Family: "ipv4", Size: size, Sent: 75, Recv: 75, LossRatio: new(0.0), RTTMs: new(4.1)})
			}
		}
	}
	return conns, obs
}

// WANCapture is the observation a WAN capture produces when the loss is
// already present on arrival at the firewall (573 of about 2,028 segments).
func WANCapture(at time.Time) record.Obs {
	return record.Obs{TS: at, Kind: record.ObsCapture, Target: "ghcr-blob", Group: "fastly",
		Capture: &record.Capture{Bundle: "2026-12-11T213108_ghcr-blob", Target: "ghcr-blob", Edge: "185.199.109.154",
			Trigger: "episode", LocalGapRatio: new(0.29), WANGapRatio: new(573.0 / 2028), WANSegments: 2028,
			LossAt: record.LossUpstream}}
}
