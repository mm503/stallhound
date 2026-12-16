// Package evidence captures proof while an episode is happening: a rolling
// packet ring of probe traffic, TCP statistics, path traces, re-tests and an
// optional capture on the firewall's WAN port, bundled per incident.
package evidence

import (
	"encoding/binary"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"golang.org/x/net/bpf"

	"github.com/mm503/stallhound/internal/config"
)

// packet is a parsed TCP segment header.
type packet struct {
	src, dst netip.AddrPort
	seq      uint32
	payload  int
	flags    uint8
}

// parse decodes an Ethernet frame holding TCP over IPv4 or IPv6. origLen is
// the frame's length on the wire; the capture may be shorter.
func parse(frame []byte, origLen int) (p packet, ok bool) {
	if len(frame) < 14 {
		return p, false
	}
	off := 14
	et := binary.BigEndian.Uint16(frame[12:])
	if et == 0x8100 && len(frame) >= 18 {
		et = binary.BigEndian.Uint16(frame[16:])
		off = 18
	}
	var src, dst netip.Addr
	var ipPayload int
	switch et {
	case 0x0800:
		if len(frame) < off+20 || frame[off+9] != 6 {
			return p, false
		}
		ihl := int(frame[off]&0xf) * 4
		total := int(binary.BigEndian.Uint16(frame[off+2:]))
		if total == 0 || total > origLen-off { // segmentation offload leaves the length unset
			total = origLen - off
		}
		src, _ = netip.AddrFromSlice(frame[off+12 : off+16])
		dst, _ = netip.AddrFromSlice(frame[off+16 : off+20])
		ipPayload = total - ihl
		off += ihl
	case 0x86dd:
		if len(frame) < off+40 || frame[off+6] != 6 {
			return p, false
		}
		ipPayload = int(binary.BigEndian.Uint16(frame[off+4:]))
		if ipPayload == 0 || ipPayload > origLen-off-40 {
			ipPayload = origLen - off - 40
		}
		src, _ = netip.AddrFromSlice(frame[off+8 : off+24])
		dst, _ = netip.AddrFromSlice(frame[off+24 : off+40])
		off += 40
	default:
		return p, false
	}
	if len(frame) < off+14 {
		return p, false
	}
	p.src = netip.AddrPortFrom(src, binary.BigEndian.Uint16(frame[off:]))
	p.dst = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(frame[off+2:]))
	p.seq = binary.BigEndian.Uint32(frame[off+4:])
	p.flags = frame[off+13]
	p.payload = max(ipPayload-int(frame[off+12]>>4)*4, 0)
	return p, true
}

// Filter builds the kernel packet filter: TCP over IPv4 or IPv6 with either
// port inside the reserved probe range, truncated to snap bytes. The exact
// per-flow match is done in user space.
func Filter(lo, hi, snap int) []bpf.Instruction {
	type ins struct {
		label string
		op    bpf.Instruction
		t, f  string // jump targets; "" is the next instruction
	}
	jmp := func(cond bpf.JumpTest, val int, t, f string) ins {
		return ins{op: bpf.JumpIf{Cond: cond, Val: uint32(val)}, t: t, f: f}
	}
	prog := []ins{
		{op: bpf.LoadAbsolute{Off: 12, Size: 2}},
		jmp(bpf.JumpEqual, 0x0800, "", "v6"),
		{op: bpf.LoadAbsolute{Off: 23, Size: 1}},
		jmp(bpf.JumpEqual, 6, "", "drop"),
		{op: bpf.LoadAbsolute{Off: 20, Size: 2}},
		jmp(bpf.JumpBitsSet, 0x1fff, "drop", ""), // later fragments carry no ports
		{op: bpf.LoadMemShift{Off: 14}},
		{op: bpf.LoadIndirect{Off: 14, Size: 2}},
		jmp(bpf.JumpGreaterOrEqual, lo, "", "v4dst"),
		jmp(bpf.JumpLessOrEqual, hi, "accept", ""),
		{label: "v4dst", op: bpf.LoadIndirect{Off: 16, Size: 2}},
		jmp(bpf.JumpGreaterOrEqual, lo, "", "drop"),
		jmp(bpf.JumpLessOrEqual, hi, "accept", "drop"),
		{label: "v6", op: bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x86dd}, f: "drop"},
		{op: bpf.LoadAbsolute{Off: 20, Size: 1}},
		jmp(bpf.JumpEqual, 6, "", "drop"),
		{op: bpf.LoadAbsolute{Off: 54, Size: 2}},
		jmp(bpf.JumpGreaterOrEqual, lo, "", "v6dst"),
		jmp(bpf.JumpLessOrEqual, hi, "accept", ""),
		{label: "v6dst", op: bpf.LoadAbsolute{Off: 56, Size: 2}},
		jmp(bpf.JumpGreaterOrEqual, lo, "", "drop"),
		jmp(bpf.JumpLessOrEqual, hi, "accept", "drop"),
		{label: "drop", op: bpf.RetConstant{Val: 0}},
		{label: "accept", op: bpf.RetConstant{Val: uint32(snap)}},
	}
	at := map[string]int{}
	for i, in := range prog {
		if in.label != "" {
			at[in.label] = i
		}
	}
	out := make([]bpf.Instruction, len(prog))
	for i, in := range prog {
		if j, ok := in.op.(bpf.JumpIf); ok {
			if in.t != "" {
				j.SkipTrue = uint8(at[in.t] - i - 1)
			}
			if in.f != "" {
				j.SkipFalse = uint8(at[in.f] - i - 1)
			}
			out[i] = j
			continue
		}
		out[i] = in.op
	}
	return out
}

const (
	chunkSize = 1 << 20
	recHeader = 14 // 8 timestamp, 4 wire length, 2 captured length
)

// lingerAfterClose keeps a closed connection's port registered briefly so
// its closing FIN and RST packets are still captured. A variable so tests
// can shorten it.
var lingerAfterClose = 3 * time.Second

type chunk struct {
	buf           []byte
	first, newest time.Time
}

type flowReg struct {
	remote netip.AddrPort // the endpoint the port connects to
	gen    uint64
}

// Match selects packets for a dump.
type Match struct {
	LocalPort uint16         // the affected connection's local port
	Remote    netip.AddrPort // and its remote endpoint
	Edge      netip.Addr     // tail: every probe packet to or from this edge
	All       bool           // every probe packet held, for --pcap
}

func (m Match) flow(p packet) bool {
	if m.All {
		return true
	}
	return p.src == m.Remote && p.dst.Port() == m.LocalPort || p.dst == m.Remote && p.src.Port() == m.LocalPort
}

func (m Match) tail(p packet) bool {
	return m.Edge.IsValid() && (p.src.Addr() == m.Edge || p.dst.Addr() == m.Edge)
}

type tail struct {
	m     Match
	w     *pcapgo.Writer
	until time.Time
	n     int   // packets written
	err   error // the first write error; nothing is written after it
}

// write appends one packet to the dump, counting it only when it was
// written, and keeps the first error.
func (t *tail) write(ts time.Time, origLen int, data []byte) {
	if t.err != nil {
		return
	}
	if err := t.w.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(data), Length: origLen}, data); err != nil {
		t.err = err
		return
	}
	t.n++
}

// Capturer holds the last window of probe traffic in memory and writes the
// packets of an affected flow to a pcap on demand. It only ever keeps
// packets that belong to a registered probe connection.
type Capturer struct {
	cfg config.Capture

	regMu sync.RWMutex
	reg   map[uint16]*flowReg
	gen   uint64

	mu      sync.Mutex
	chunks  []*chunk
	bytes   int
	tails   []*tail
	running bool
	err     error // the read error that ended the capture
	Dropped uint64
}

// NewCapturer returns an idle capturer; Start (Linux and macOS) feeds it.
func NewCapturer(cfg config.Capture) *Capturer {
	return &Capturer{cfg: cfg, reg: map[uint16]*flowReg{}}
}

// Running reports whether packets are being captured.
func (c *Capturer) Running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running
}

// Err returns the read error that ended the capture early, or nil. When it
// is set, the ring holds only the packets from before it.
func (c *Capturer) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// stopped marks the capture as ended, keeping the first read error.
func (c *Capturer) stopped(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.running = false
	if c.err == nil {
		c.err = err
	}
}

// Register marks a local port as a probe connection about to be dialled to
// remote. The match is exact from the start: a port alone would also match
// any other traffic that happens to use it.
func (c *Capturer) Register(port int, remote netip.AddrPort) {
	c.regMu.Lock()
	c.gen++
	c.reg[uint16(port)] = &flowReg{remote: netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port()), gen: c.gen}
	c.regMu.Unlock()
}

// Forget drops the port at once: its connection never opened, so there are
// no closing packets to wait for.
func (c *Capturer) Forget(port int) {
	c.regMu.Lock()
	delete(c.reg, uint16(port))
	c.regMu.Unlock()
}

// Release forgets the port shortly after its connection closed.
func (c *Capturer) Release(port int) {
	c.regMu.RLock()
	r := c.reg[uint16(port)]
	c.regMu.RUnlock()
	if r == nil {
		return
	}
	gen := r.gen
	time.AfterFunc(lingerAfterClose, func() {
		c.regMu.Lock()
		if cur := c.reg[uint16(port)]; cur != nil && cur.gen == gen {
			delete(c.reg, uint16(port))
		}
		c.regMu.Unlock()
	})
}

// ours reports whether a packet belongs to a registered probe connection.
func (c *Capturer) ours(p packet) bool {
	c.regMu.RLock()
	defer c.regMu.RUnlock()
	if r := c.reg[p.src.Port()]; r != nil && r.remote == p.dst {
		return true
	}
	if r := c.reg[p.dst.Port()]; r != nil && r.remote == p.src {
		return true
	}
	return false
}

// ingest stores one captured frame if it is probe traffic.
func (c *Capturer) ingest(ts time.Time, origLen int, data []byte) {
	p, ok := parse(data, origLen)
	if !ok {
		return
	}
	p.src = netip.AddrPortFrom(p.src.Addr().Unmap(), p.src.Port())
	p.dst = netip.AddrPortFrom(p.dst.Addr().Unmap(), p.dst.Port())
	if !c.ours(p) {
		return
	}
	if len(data) > c.cfg.SnapLen {
		data = data[:c.cfg.SnapLen]
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var cur *chunk
	if n := len(c.chunks); n > 0 {
		cur = c.chunks[n-1]
	}
	if cur == nil || len(cur.buf)+recHeader+len(data) > cap(cur.buf) {
		cur = &chunk{buf: make([]byte, 0, chunkSize), first: ts}
		c.chunks = append(c.chunks, cur)
		c.bytes += chunkSize
	}
	var h [recHeader]byte
	binary.LittleEndian.PutUint64(h[0:], uint64(ts.UnixNano()))
	binary.LittleEndian.PutUint32(h[8:], uint32(origLen))
	binary.LittleEndian.PutUint16(h[12:], uint16(len(data)))
	cur.buf = append(append(cur.buf, h[:]...), data...)
	cur.newest = ts
	// Drop whole chunks that fell out of the time window or the size cap.
	cut := ts.Add(-c.cfg.Window.D())
	for len(c.chunks) > 1 && (c.chunks[0].newest.Before(cut) || c.bytes > int(c.cfg.MaxBytes)) {
		c.chunks = c.chunks[1:]
		c.bytes -= chunkSize
	}
	// Feed dumps that are still collecting their tail.
	live := c.tails[:0]
	for _, t := range c.tails {
		if ts.After(t.until) {
			continue
		}
		if t.m.flow(p) || t.m.tail(p) {
			t.write(ts, origLen, data)
		}
		live = append(live, t)
	}
	c.tails = live
}

// DumpAll writes every probe packet still held in the ring to w as a pcap.
func (c *Capturer) DumpAll(w io.Writer) (int, error) {
	return c.Dump(w, Match{All: true}, 0)
}

// Dump writes the affected flow's packets from the ring to w as a pcap, then
// keeps appending that flow's and its edge's probe packets for tailFor.
// It returns the number of packets written and the first write error, after
// which it writes nothing more.
func (c *Capturer) Dump(w io.Writer, m Match, tailFor time.Duration) (int, error) {
	pw := pcapgo.NewWriter(w)
	if err := pw.WriteFileHeader(uint32(c.cfg.SnapLen), layers.LinkTypeEthernet); err != nil {
		return 0, err
	}
	t := &tail{m: m, w: pw, until: time.Now().Add(tailFor)}
	c.mu.Lock()
	for _, ch := range c.chunks {
		for b := ch.buf; len(b) >= recHeader; {
			ts := time.Unix(0, int64(binary.LittleEndian.Uint64(b)))
			origLen := int(binary.LittleEndian.Uint32(b[8:]))
			n := int(binary.LittleEndian.Uint16(b[12:]))
			data := b[recHeader : recHeader+n]
			b = b[recHeader+n:]
			if p, ok := parse(data, origLen); ok {
				p.src = netip.AddrPortFrom(p.src.Addr().Unmap(), p.src.Port())
				p.dst = netip.AddrPortFrom(p.dst.Addr().Unmap(), p.dst.Port())
				if m.flow(p) {
					t.write(ts, origLen, data)
				}
			}
		}
	}
	if tailFor > 0 {
		c.tails = append(c.tails, t)
	}
	c.mu.Unlock()
	if tailFor > 0 {
		time.Sleep(tailFor + 200*time.Millisecond)
		c.mu.Lock()
		for i, x := range c.tails {
			if x == t {
				c.tails = append(c.tails[:i], c.tails[i+1:]...)
				break
			}
		}
		c.mu.Unlock()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return t.n, t.err
}
