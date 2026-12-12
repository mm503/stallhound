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
	Streams   int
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

type streamState struct {
	first, next uint32
}

// Gaps reads a pcap and measures the holes in every TCP stream sent by
// remote, counting only packets at or after since.
func Gaps(r io.Reader, remote netip.Addr, since time.Time) (GapStats, error) {
	var g GapStats
	pr, err := pcapgo.NewReader(r)
	if err != nil {
		return g, err
	}
	streams := map[streamKey]*streamState{}
	for {
		data, ci, err := pr.ReadPacketData()
		if err != nil {
			break // EOF, or a capture cut short mid-packet
		}
		if ci.Timestamp.Before(since) {
			continue
		}
		p, ok := parse(data, ci.Length)
		if !ok || p.src.Addr().Unmap() != remote || p.payload == 0 {
			continue
		}
		g.Segments++
		k := streamKey{p.src, p.dst}
		st := streams[k]
		end := p.seq + uint32(p.payload)
		if st == nil {
			streams[k] = &streamState{first: p.seq, next: end}
			continue
		}
		if d := int32(p.seq - st.next); d > 0 {
			g.HoleBytes += int64(d) // this segment arrived ahead of a hole
		}
		if int32(end-st.next) > 0 {
			st.next = end
		}
	}
	for _, st := range streams {
		g.Bytes += int64(st.next - st.first)
	}
	g.Streams = len(streams)
	return g, nil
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
	remote := fmt.Sprintf("timeout %d tcpdump -U -i %s -s 128 -w - host %s", w.Seconds, w.Interface, edge)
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
