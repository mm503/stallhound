package evidence

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/mm503/stallhound/internal/record"
)

const (
	synAck = 0x12
	ack    = 0x10
	finAck = 0x11
	rst    = 0x04
)

// trace builds a pcap, one packet a millisecond from t0.
type trace struct {
	t   *testing.T
	buf bytes.Buffer
	w   *pcapgo.Writer
	at  time.Time
}

var t0 = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

func newTrace(t *testing.T) *trace {
	tr := &trace{t: t, at: t0}
	tr.w = pcapgo.NewWriter(&tr.buf)
	if err := tr.w.WriteFileHeader(128, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	return tr
}

func (tr *trace) send(src, dst string, flags byte, seq uint32, payload int) {
	f := frame(src, dst, 6, seq, payload)
	f[47] = flags // TCP flags of an IPv4 frame
	c := f[:min(len(f), 128)]
	if err := tr.w.WritePacket(gopacket.CaptureInfo{Timestamp: tr.at, CaptureLength: len(c), Length: len(f)}, c); err != nil {
		tr.t.Fatal(err)
	}
	tr.at = tr.at.Add(time.Millisecond)
}

// download sends a whole connection's inbound side: the handshake, n
// in-order segments of 1000 bytes from isn+1, and the close.
func (tr *trace) download(src, dst string, isn uint32, n int) {
	tr.send(src, dst, synAck, isn, 0)
	for i := range n {
		tr.send(src, dst, ack, isn+1+uint32(i*1000), 1000)
	}
	tr.send(src, dst, finAck, isn+1+uint32(n*1000), 0)
}

func (tr *trace) conns(since, until time.Time) []ConnGaps {
	cs, err := Conns(bytes.NewReader(tr.buf.Bytes()), netip.MustParseAddr(edgeIP), since, until)
	if err != nil {
		tr.t.Fatal(err)
	}
	return cs
}

const (
	edgeIP = "192.0.2.1"
	edge   = edgeIP + ":443"
	host   = "192.168.4.8:47042"
)

// The fixed-port re-test opens one connection after another from the same
// port to the same server. Each has its own sequence numbers: two complete
// transfers are two clean connections, not one stream with a hole as wide
// as the distance between their starting numbers.
func TestGapsKeepsConnectionsOnOnePortApart(t *testing.T) {
	tr := newTrace(t)
	tr.download(edge, host, 999, 30)
	tr.at = tr.at.Add(time.Second)
	tr.download(edge, host, 1000999, 30)
	g := Sum(tr.conns(time.Time{}, time.Time{}))
	if g.Streams != 2 || g.Segments != 60 || g.Bytes != 60000 || g.HoleBytes != 0 {
		t.Errorf("gaps = %+v; want 2 connections, 60 segments, 60000 bytes, no hole", g)
	}
	if got := Compare(g, g); got != record.LossNone {
		t.Errorf("Compare = %s for two gap-free transfers; want %s", got, record.LossNone)
	}
}

func TestConnsBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name            string
		build           func(tr *trace)
		conns, segments int
		bytes, holes    int64
	}{
		{"a handshake sent twice is one connection", func(tr *trace) {
			tr.send(edge, host, synAck, 999, 0)
			tr.send(edge, host, synAck, 999, 0)
			tr.send(edge, host, ack, 1000, 1000)
			tr.send(edge, host, ack, 2000, 1000)
		}, 1, 2, 2000, 0},
		{"a hole right after the handshake counts", func(tr *trace) {
			tr.send(edge, host, synAck, 999, 0)
			tr.send(edge, host, ack, 3000, 1000) // 1000-2999 missing
			tr.send(edge, host, ack, 1000, 1000)
			tr.send(edge, host, ack, 2000, 1000)
		}, 1, 3, 3000, 2000},
		{"data after a close with no handshake captured is a new connection", func(tr *trace) {
			tr.send(edge, host, ack, 1000, 1000)
			tr.send(edge, host, finAck, 2000, 0)
			tr.send(edge, host, ack, 500000, 1000)
			tr.send(edge, host, ack, 501000, 1000)
		}, 2, 3, 3000, 0},
		{"data after a reset with no handshake captured is a new connection", func(tr *trace) {
			tr.send(edge, host, ack, 1000, 1000)
			tr.send(edge, host, rst, 2000, 0)
			tr.send(edge, host, ack, 500000, 1000)
		}, 2, 2, 2000, 0},
		{"a close that overtakes late data does not split the connection", func(tr *trace) {
			tr.send(edge, host, ack, 1000, 1000)
			tr.send(edge, host, finAck, 4000, 0)
			tr.send(edge, host, ack, 3000, 1000) // arrives ahead of 2000-2999
			tr.send(edge, host, ack, 2000, 1000)
		}, 1, 3, 3000, 1000},
		{"a jump no receive window allows is a new connection", func(tr *trace) {
			tr.send(edge, host, ack, 1000, 1000)
			tr.send(edge, host, ack, 3_000_000_000, 1000)
			tr.send(edge, host, ack, 3_000_001_000, 1000)
		}, 2, 3, 3000, 0},
		{"another port is another connection", func(tr *trace) {
			tr.send(edge, host, ack, 1000, 1000)
			tr.send(edge, "192.168.4.8:47043", ack, 9000, 1000)
		}, 2, 2, 2000, 0},
	} {
		tr := newTrace(t)
		tc.build(tr)
		g := Sum(tr.conns(time.Time{}, time.Time{}))
		if g.Streams != tc.conns || g.Segments != tc.segments || g.Bytes != tc.bytes || g.HoleBytes != tc.holes {
			t.Errorf("%s: %+v; want %d connections, %d segments, %d bytes, %d missing", tc.name, g, tc.conns, tc.segments, tc.bytes, tc.holes)
		}
	}
}

// Packets outside the interval are left out, so a capture can be cut to the
// time another one ran.
func TestConnsInterval(t *testing.T) {
	tr := newTrace(t)
	tr.download(edge, host, 999, 10) // 12 packets, t0 to t0+11ms
	all := Sum(tr.conns(time.Time{}, time.Time{}))
	part := Sum(tr.conns(t0.Add(time.Millisecond), t0.Add(5*time.Millisecond)))
	if all.Segments != 10 || part.Segments != 5 {
		t.Errorf("%d segments in all, %d from 1 to 5 ms; want 10 and 5", all.Segments, part.Segments)
	}
}

// lossy sends a connection in which every fourth segment arrives late.
func (tr *trace) lossy(src, dst string, isn uint32, n int) {
	tr.send(src, dst, synAck, isn, 0)
	for i := 0; i < n; i += 4 {
		base := isn + 1 + uint32(i*1000)
		tr.send(src, dst, ack, base+1000, 1000)
		tr.send(src, dst, ack, base+2000, 1000)
		tr.send(src, dst, ack, base+3000, 1000)
		tr.send(src, dst, ack, base, 1000)
	}
}

// The router's capture holds every device's traffic with the server, and
// address translation hides which packets are the test's own. A connection
// is the same one on both sides when the server's endpoint and its starting
// sequence number agree; only those are compared.
func TestLocateComparesTheTestsOwnConnections(t *testing.T) {
	const natted = "203.0.113.7:61001" // the probe's connection as the router's WAN side sees it
	local := newTrace(t)
	local.download(edge, host, 999, 60)

	// Another device's lossy download from the same server must not place
	// loss upstream for a probe connection that arrived whole.
	wan := newTrace(t)
	wan.download(edge, natted, 999, 60)
	wan.lossy(edge, "203.0.113.7:50555", 700000, 80)
	l, w, at := Locate(local.conns(time.Time{}, time.Time{}), wan.conns(time.Time{}, time.Time{}))
	if at != record.LossNone || l.Streams != 1 || w.Streams != 1 || w.Segments != 60 || w.HoleBytes != 0 {
		t.Errorf("another device's loss: %s, local %+v, wan %+v; want none, from the one shared connection", at, l, w)
	}

	// The probe's own loss, already there at the router.
	local, wan = newTrace(t), newTrace(t)
	local.lossy(edge, host, 999, 80)
	wan.lossy(edge, natted, 999, 80)
	if _, _, at := Locate(local.conns(time.Time{}, time.Time{}), wan.conns(time.Time{}, time.Time{})); at != record.LossUpstream {
		t.Errorf("loss on arrival at the router: %s; want %s", at, record.LossUpstream)
	}

	// Lost between the router and this computer.
	wan = newTrace(t)
	wan.download(edge, natted, 999, 80)
	if _, _, at := Locate(local.conns(time.Time{}, time.Time{}), wan.conns(time.Time{}, time.Time{})); at != record.LossLAN {
		t.Errorf("loss after the router: %s; want %s", at, record.LossLAN)
	}

	// Nothing in the router's capture is the test's own: no local capture,
	// or none of its connections there. Other devices' loss says nothing.
	wan = newTrace(t)
	wan.lossy(edge, "203.0.113.7:50555", 700000, 80)
	for name, mine := range map[string][]ConnGaps{"no local capture": nil, "no shared connection": local.conns(time.Time{}, time.Time{})} {
		if l, w, at := Locate(mine, wan.conns(time.Time{}, time.Time{})); at != record.LossUnknown || l.Streams != 0 || w.Streams != 0 {
			t.Errorf("%s: %s, local %+v, wan %+v; want unknown and nothing compared", name, at, l, w)
		}
	}
}

// The router's capture runs for a fixed time; this computer's ring goes on
// through every later re-test. Only what both saw is compared: trouble that
// came after the router's capture ended is not loss behind the router.
func TestPlaceUsesTheTimeBothCapturesRan(t *testing.T) {
	local, wan := newTrace(t), newTrace(t)
	local.download(edge, host, 999, 60)
	wan.download(edge, "203.0.113.7:61001", 999, 60)
	wanEnd := local.at
	// After the router's capture ended: the same connection goes on with
	// holes, and a later re-test from the same port is lossy throughout.
	local.at = local.at.Add(time.Second)
	local.send(edge, host, ack, 999+1+90000, 1000)
	local.lossy(edge, host, 5_000_000, 80)

	p, err := Place(bytes.NewReader(local.buf.Bytes()), bytes.NewReader(wan.buf.Bytes()), netip.MustParseAddr(edgeIP), t0, wanEnd)
	if err != nil {
		t.Fatal(err)
	}
	if p.LossAt != record.LossNone || p.Local.Segments != 60 || p.WAN.Segments != 60 {
		t.Errorf("placement = %+v; want none, over the 60 segments both captures saw", p)
	}
	// With no capture on this computer nothing ties the router's packets to
	// the test.
	if p, err := Place(nil, bytes.NewReader(wan.buf.Bytes()), netip.MustParseAddr(edgeIP), t0, wanEnd); err != nil || p.LossAt != record.LossUnknown {
		t.Errorf("no local capture: %+v, %v; want unknown", p, err)
	}
}
