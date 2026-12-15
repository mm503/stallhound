package evidence

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/bpf"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// frame builds an Ethernet frame carrying TCP (proto 6) or another protocol.
func frame(src, dst string, proto byte, seq uint32, payload int) []byte {
	s, d := netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst)
	eth := make([]byte, 14)
	var ip []byte
	if s.Addr().Is4() {
		binary.BigEndian.PutUint16(eth[12:], 0x0800)
		ip = make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(40+payload))
		ip[9] = proto
		copy(ip[12:], s.Addr().AsSlice())
		copy(ip[16:], d.Addr().AsSlice())
	} else {
		binary.BigEndian.PutUint16(eth[12:], 0x86dd)
		ip = make([]byte, 40)
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:], uint16(20+payload))
		ip[6] = proto
		copy(ip[8:], s.Addr().AsSlice())
		copy(ip[24:], d.Addr().AsSlice())
	}
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:], s.Port())
	binary.BigEndian.PutUint16(tcp[2:], d.Port())
	binary.BigEndian.PutUint32(tcp[4:], seq)
	tcp[12] = 5 << 4
	tcp[13] = 0x10
	return append(append(append(eth, ip...), tcp...), make([]byte, payload)...)
}

func TestFilter(t *testing.T) {
	vm, err := bpf.NewVM(Filter(47000, 47999, 128))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		f    []byte
		want int
	}{
		{"v4 outbound probe", frame("192.168.4.8:47042", "185.199.109.154:443", 6, 1, 0), 128},
		{"v4 inbound probe", frame("185.199.109.154:443", "192.168.4.8:47999", 6, 1, 1344), 128},
		{"v4 household", frame("192.168.4.8:51000", "185.199.109.154:443", 6, 1, 100), 0},
		{"v4 port just outside", frame("192.168.4.8:48000", "1.1.1.1:443", 6, 1, 0), 0},
		{"v4 udp in range", frame("192.168.4.8:47042", "1.1.1.1:443", 17, 1, 0), 0},
		{"v6 probe", frame("[2600:1700::8]:47001", "[2606:50c0:8001::154]:443", 6, 1, 0), 128},
		{"v6 inbound probe", frame("[2606:50c0:8001::154]:443", "[2600:1700::8]:47001", 6, 1, 1200), 128},
		{"v6 household", frame("[2600:1700::8]:40000", "[2606:50c0:8001::154]:443", 6, 1, 0), 0},
	}
	for _, tc := range cases {
		got, err := vm.Run(tc.f)
		if err != nil || got != tc.want {
			t.Errorf("%s: filter returned %d, %v; want %d", tc.name, got, err, tc.want)
		}
	}
	if _, err := bpf.Assemble(Filter(47000, 47999, 128)); err != nil {
		t.Errorf("filter does not assemble: %v", err)
	}
}

func testCapturer() *Capturer {
	c := config.Default().Capture
	c.PortLo, c.PortHi = 47000, 47999
	return NewCapturer(c)
}

// The ring keeps registered probe flows only, and a dump returns the
// affected flow plus the tail of traffic to its edge.
func TestRingAndDump(t *testing.T) {
	c := testCapturer()
	edge := netip.MustParseAddrPort("185.199.109.154:443")
	c.Register(47042)
	c.Connected(47042, edge)
	c.Register(47043)
	c.Connected(47043, netip.MustParseAddrPort("162.159.140.220:443"))
	now := time.Now()
	in := func(src, dst string, seq uint32, n int) {
		f := frame(src, dst, 6, seq, n)
		c.ingest(now, len(f), f[:min(len(f), 128)])
	}
	// The affected flow: 3 segments in, then one that skips 2 segments.
	in("192.168.4.8:47042", "185.199.109.154:443", 1, 0)
	in("185.199.109.154:443", "192.168.4.8:47042", 1000, 1344)
	in("185.199.109.154:443", "192.168.4.8:47042", 2344, 1344)
	in("185.199.109.154:443", "192.168.4.8:47042", 3688+2688, 1344)
	in("185.199.109.154:443", "192.168.4.8:47042", 3688, 1344) // retransmission fills the hole
	// A sibling probe flow to another edge, and household traffic that
	// happens to share a registered port but not its remote.
	in("162.159.140.220:443", "192.168.4.8:47043", 1, 1000)
	in("93.184.216.34:443", "192.168.4.8:47042", 1, 1000)
	in("192.168.4.8:55555", "93.184.216.34:443", 1, 1000)

	var buf bytes.Buffer
	n, err := c.Dump(&buf, Match{LocalPort: 47042, Remote: edge, Edge: edge.Addr()}, 0)
	if err != nil || n != 5 {
		t.Fatalf("dump wrote %d packets, %v; want the 5 packets of the affected flow", n, err)
	}
	g, err := Gaps(bytes.NewReader(buf.Bytes()), edge.Addr(), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if g.Segments != 4 || g.HoleBytes != 2688 || g.Bytes != 6720 || g.Streams != 1 {
		t.Errorf("gaps = %+v; want 4 segments, a 2688-byte hole in 6720 bytes", g)
	}
}

func TestRingWindow(t *testing.T) {
	c := testCapturer()
	c.cfg.MaxBytes = 3 * chunkSize
	c.Register(47042)
	f := frame("185.199.109.154:443", "192.168.4.8:47042", 6, 1, 1344)
	t0 := time.Now()
	for i := range 40000 { // about 5.7 MiB of records
		c.ingest(t0.Add(time.Duration(i)*time.Millisecond), len(f), f[:128])
	}
	if c.bytes > 3*chunkSize || len(c.chunks) > 3 {
		t.Errorf("ring holds %d bytes in %d chunks, over its cap", c.bytes, len(c.chunks))
	}
	c.ingest(t0.Add(30*time.Minute), len(f), f[:128]) // well past the 15-minute window
	if len(c.chunks) != 1 {
		t.Errorf("packets older than the window were kept: %d chunks", len(c.chunks))
	}
}

func TestCompare(t *testing.T) {
	loss := GapStats{Segments: 2028, Bytes: 2_700_000, HoleBytes: 770_000}
	clean := GapStats{Segments: 2000, Bytes: 2_700_000}
	for _, tc := range []struct {
		local, wan GapStats
		want       string
	}{
		{loss, loss, record.LossUpstream},
		{loss, clean, record.LossLAN},
		{clean, clean, record.LossNone},
		{loss, GapStats{Segments: 3}, record.LossUnknown},
	} {
		if got := Compare(tc.local, tc.wan); got != tc.want {
			t.Errorf("Compare(%v, %v) = %s, want %s", tc.local.Ratio(), tc.wan.Ratio(), got, tc.want)
		}
	}
}

// DumpAll writes every probe packet held in the ring, from every flow.
func TestDumpAll(t *testing.T) {
	c := NewCapturer(config.Capture{PortLo: 47000, PortHi: 47999, SnapLen: 128, Window: config.Duration(time.Minute), MaxBytes: 1 << 20})
	c.Register(47001)
	c.Register(47002)
	now := time.Now()
	c.ingest(now, 100, frame("192.168.1.2:47001", "151.101.2.132:443", 6, 1, 0))
	c.ingest(now, 100, frame("192.168.1.2:47002", "104.16.1.2:443", 6, 1, 0))
	c.ingest(now, 100, frame("192.168.1.2:50000", "104.16.1.2:443", 6, 1, 0)) // not a probe port
	var buf bytes.Buffer
	n, err := c.DumpAll(&buf)
	if err != nil || n != 2 {
		t.Fatalf("DumpAll = %d packets, %v; want 2", n, err)
	}
}

// A read error that ends the capture is kept, so the run can say why a
// capture is short.
func TestCapturerKeepsReadError(t *testing.T) {
	c := testCapturer()
	c.mu.Lock()
	c.running = true
	c.mu.Unlock()
	if c.Err() != nil {
		t.Fatalf("Err = %v before any failure", c.Err())
	}
	c.stopped(errors.New("read /dev/bpf0: device not configured"))
	if err := c.Err(); err == nil || !strings.Contains(err.Error(), "device not configured") || c.Running() {
		t.Errorf("Err = %v, running %v; want the read error and the capture stopped", err, c.Running())
	}
	c.stopped(nil) // a capture that ends with its context is not an error
	if c.Err() == nil {
		t.Error("a later clean stop cleared the error")
	}
}
