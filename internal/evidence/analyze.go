package evidence

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"time"

	"github.com/gopacket/gopacket/pcapgo"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// GapStats describe what arrived from one remote address in a capture.
type GapStats struct {
	Segments  int   // data segments seen
	Bytes     int64 // sequence space covered
	HoleBytes int64 // bytes that were missing when a later segment arrived
	Streams   int   // connections that carried data
}

// Ratio is the share of inbound bytes that were missing on first arrival.
// It is measured in bytes so that receive offload, which merges segments at
// the host but not at the firewall, does not skew the comparison.
func (g GapStats) Ratio() float64 {
	if g.Bytes == 0 {
		return 0
	}
	return float64(g.HoleBytes) / float64(g.Bytes)
}

type streamKey struct{ src, dst netip.AddrPort }

// TCP flags.
const (
	flagFIN = 0x01
	flagSYN = 0x02
	flagRST = 0x04
)

// maxHole is the widest gap one connection's stream can show: more than any
// receive window in use lets a sender run ahead. A segment farther than this
// from the stream belongs to another connection on the same ports.
const maxHole = 64 << 20

// ConnGaps is what a capture shows of one TCP connection's inbound stream.
type ConnGaps struct {
	Remote, Local netip.AddrPort
	// ISN is the remote's initial sequence number, known when its SYN was
	// captured. Address translation changes the local endpoint but not this
	// number, so with the remote endpoint it names the same connection on
	// both sides of a router.
	ISN       uint32
	HasISN    bool
	Segments  int   // data segments seen
	Bytes     int64 // sequence space covered
	HoleBytes int64 // bytes that were missing when a later segment arrived
}

type connState struct {
	ConnGaps
	first, next uint32
	started     bool   // first and next are set
	closed      bool   // the remote sent FIN or RST
	end         uint32 // where its stream ended
}

// Conns reads a pcap and measures the holes in every TCP connection's
// stream sent by remote, counting only packets from since to until; a zero
// time leaves that side open. Connections that reuse one pair of endpoints,
// as the fixed-port re-test does on purpose, are kept apart: a handshake
// starts a new one, and so does data after the remote closed or a jump no
// receive window allows, for a capture that missed the handshake. Their
// sequence numbers are unrelated, so the distance between them is no hole.
func Conns(r io.Reader, remote netip.Addr, since, until time.Time) ([]ConnGaps, error) {
	pr, err := pcapgo.NewReader(r)
	if err != nil {
		return nil, err
	}
	var all []*connState
	open := map[streamKey]*connState{}
	begin := func(k streamKey) *connState {
		st := &connState{ConnGaps: ConnGaps{Remote: k.src, Local: k.dst}}
		all = append(all, st)
		open[k] = st
		return st
	}
	for {
		data, ci, err := pr.ReadPacketData()
		if err != nil {
			break // EOF, or a capture cut short mid-packet
		}
		if ci.Timestamp.Before(since) || !until.IsZero() && ci.Timestamp.After(until) {
			continue
		}
		p, ok := parse(data, ci.Length)
		if !ok || p.src.Addr().Unmap() != remote {
			continue
		}
		k := streamKey{netip.AddrPortFrom(p.src.Addr().Unmap(), p.src.Port()), netip.AddrPortFrom(p.dst.Addr().Unmap(), p.dst.Port())}
		st := open[k]
		if p.flags&flagSYN != 0 {
			if st != nil && st.HasISN && st.ISN == p.seq {
				continue // the same handshake, sent again
			}
			st = begin(k)
			st.ISN, st.HasISN = p.seq, true
			st.first, st.next, st.started = p.seq+1, p.seq+1, true
			continue
		}
		if p.flags&flagRST != 0 {
			if st != nil && !st.closed {
				st.closed, st.end = true, st.next
			}
			continue
		}
		if p.payload > 0 {
			end := p.seq + uint32(p.payload)
			if st != nil && st.started {
				d := int32(p.seq - st.next)
				if st.closed && int32(p.seq-st.end) >= 0 || d > maxHole || d < -maxHole {
					st = nil // past a closed stream's end, or too far to be the same one
				}
			}
			if st == nil {
				st = begin(k)
			}
			st.Segments++
			if !st.started {
				st.first, st.next, st.started = p.seq, end, true
			} else {
				if d := int32(p.seq - st.next); d > 0 {
					st.HoleBytes += int64(d) // this segment arrived ahead of a hole
				}
				if int32(end-st.next) > 0 {
					st.next = end
				}
			}
		}
		if p.flags&flagFIN != 0 && st != nil && !st.closed {
			st.closed, st.end = true, p.seq+uint32(p.payload)
		}
	}
	out := make([]ConnGaps, 0, len(all))
	for _, st := range all {
		if st.started {
			st.Bytes = int64(st.next - st.first)
		}
		out = append(out, st.ConnGaps)
	}
	return out, nil
}

// Sum adds up connections that carried data.
func Sum(cs []ConnGaps) GapStats {
	var g GapStats
	for _, c := range cs {
		if c.Segments == 0 {
			continue
		}
		g.Segments += c.Segments
		g.Bytes += c.Bytes
		g.HoleBytes += c.HoleBytes
		g.Streams++
	}
	return g
}

// Gaps reads a pcap and measures the holes in every TCP connection sent by
// remote, counting only packets at or after since.
func Gaps(r io.Reader, remote netip.Addr, since time.Time) (GapStats, error) {
	cs, err := Conns(r, remote, since, time.Time{})
	return Sum(cs), err
}

// Pair returns what each capture shows of the connections both hold: those
// whose remote endpoint and initial sequence number agree. A connection
// whose handshake either capture missed cannot be told apart from another
// device's and is left out, as is anything only one side saw.
func Pair(local, wan []ConnGaps) (l, w GapStats) {
	type id struct {
		remote netip.AddrPort
		isn    uint32
	}
	mine := map[id]ConnGaps{}
	for _, c := range local {
		if c.HasISN && c.Segments > 0 {
			mine[id{c.Remote, c.ISN}] = c
		}
	}
	var ls, ws []ConnGaps
	for _, c := range wan {
		k := id{c.Remote, c.ISN}
		if m, ok := mine[k]; ok && c.HasISN && c.Segments > 0 {
			ls, ws = append(ls, m), append(ws, c)
			delete(mine, k)
		}
	}
	return Sum(ls), Sum(ws)
}

// Locate decides where loss first appears, from this computer's capture and
// the router's WAN capture of the same time. A router sees every device's
// traffic with the server, so only the connections both captures hold are
// compared; when there are none, the router's capture cannot be tied to the
// test and the answer is unknown.
func Locate(local, wan []ConnGaps) (l, w GapStats, lossAt string) {
	l, w = Pair(local, wan)
	if l.Streams == 0 {
		return l, w, record.LossUnknown
	}
	return l, w, Compare(l, w)
}

// Compare decides where loss first appears from the local and WAN captures
// of the same interval.
func Compare(local, wan GapStats) string {
	const present, absent = 0.005, 0.001
	switch {
	case wan.Segments < 50:
		return record.LossUnknown
	case wan.Ratio() >= present:
		return record.LossUpstream
	case local.Ratio() >= present && wan.Ratio() < absent:
		return record.LossLAN
	case local.Ratio() < absent && wan.Ratio() < absent:
		return record.LossNone
	}
	return record.LossUnknown
}

// Placement is the outcome of comparing this computer's capture with the
// router's: what each showed of the connections both hold, and where the
// loss first appears.
type Placement struct {
	Local, WAN GapStats
	LossAt     string
}

// Place compares this computer's capture with the router's WAN capture for
// one remote address. The router's capture ran from since to until by this
// computer's clock, and the local one is cut to that time, so both cover
// the same connections over the same interval. local is nil when this
// computer captured nothing; the answer is then unknown.
func Place(local, wan io.Reader, remote netip.Addr, since, until time.Time) (Placement, error) {
	wc, err := Conns(wan, remote, time.Time{}, time.Time{})
	if err != nil {
		return Placement{LossAt: record.LossUnknown}, err
	}
	var lc []ConnGaps
	if local != nil {
		if lc, err = Conns(local, remote, since, until); err != nil {
			return Placement{LossAt: record.LossUnknown}, err
		}
	}
	var p Placement
	p.Local, p.WAN, p.LossAt = Locate(lc, wc)
	return p, nil
}

func gapsOfFile(path string, remote netip.Addr, since time.Time) (GapStats, error) {
	f, err := os.Open(path)
	if err != nil {
		return GapStats{}, err
	}
	defer f.Close()
	return Gaps(f, remote, since)
}

// WANCapture runs tcpdump on the firewall's WAN interface over SSH for the
// configured time, limited to one edge IP, and streams the pcap to path.
func WANCapture(ctx context.Context, w *config.WANCapture, edge netip.Addr, path string) error {
	out, err := os.Create(path)
	if err != nil {
		return err
	}
	defer out.Close()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(w.Seconds+15)*time.Second)
	defer cancel()
	remote := fmt.Sprintf("timeout %d tcpdump -U -i %s -s 128 -w - tcp and host %s", w.Seconds, w.Interface, edge)
	cmd := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "--", w.SSH, remote)
	cmd.Stdout = out
	err = cmd.Run()
	if st, _ := out.Stat(); st != nil && st.Size() > 24 {
		return nil // timeout(1) ending tcpdump is the normal exit
	}
	if err == nil {
		err = fmt.Errorf("no packets captured")
	}
	return fmt.Errorf("WAN capture on %s: %w", w.SSH, err)
}
