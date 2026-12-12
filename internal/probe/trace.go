//go:build unix

package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/sys/unix"
)

// Hop is one TTL of a path trace.
type Hop struct {
	TTL    int
	Addr   string
	Sent   int
	Recv   int
	sumRTT time.Duration
}

// TraceResult is a finished TCP traceroute.
type TraceResult struct {
	Dst     netip.AddrPort
	Rounds  int
	Reached bool
	Hops    []Hop
	Err     error
}

const (
	traceMaxTTL  = 30
	traceTimeout = 500 * time.Millisecond // a silent hop costs this much per probe
	tracePace    = 150 * time.Millisecond
)

type hopReply struct {
	from string
	at   time.Time
}

// Trace runs a TCP traceroute to dst: rounds SYN probes per hop, paced so
// the destination sees a handful of SYNs a second. It needs CAP_NET_RAW to
// read the ICMP time-exceeded replies.
func (e *Env) Trace(ctx context.Context, dst netip.AddrPort, rounds int) *TraceResult {
	res := &TraceResult{Dst: dst, Rounds: rounds}
	v6 := dst.Addr().Is6()
	netw, laddr := "ip4:icmp", "0.0.0.0"
	if v6 {
		netw, laddr = "ip6:ipv6-icmp", "::"
	}
	pc, err := icmp.ListenPacket(netw, laddr)
	if err != nil {
		res.Err = fmt.Errorf("listening for ICMP (needs CAP_NET_RAW): %w", err)
		return res
	}
	defer pc.Close()

	var mu sync.Mutex
	pending := map[uint16]chan hopReply{} // by probe source port
	go func() {
		buf := make([]byte, 1500)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			proto := 1
			if v6 {
				proto = 58
			}
			m, err := icmp.ParseMessage(proto, buf[:n])
			if err != nil {
				continue
			}
			var data []byte
			switch b := m.Body.(type) {
			case *icmp.TimeExceeded:
				data = b.Data
			case *icmp.DstUnreach:
				data = b.Data
			default:
				continue
			}
			// data is the offending IP header plus the first TCP bytes.
			hl := 40
			if !v6 {
				if len(data) < 20 {
					continue
				}
				hl = int(data[0]&0xf) * 4
			}
			if len(data) < hl+4 {
				continue
			}
			sport := binary.BigEndian.Uint16(data[hl:])
			if binary.BigEndian.Uint16(data[hl+2:]) != dst.Port() {
				continue
			}
			mu.Lock()
			ch := pending[sport]
			mu.Unlock()
			if ch != nil {
				select {
				case ch <- hopReply{peer.String(), time.Now()}:
				default:
				}
			}
		}
	}()

	// probe sends one SYN with the given TTL. It reports the responding
	// address, the round-trip time, and whether the destination answered.
	probe := func(ttl int) (addr string, rtt time.Duration, ok, final bool) {
		port := e.allocPort()
		ch := make(chan hopReply, 1)
		mu.Lock()
		pending[uint16(port)] = ch
		mu.Unlock()
		defer func() { mu.Lock(); delete(pending, uint16(port)); mu.Unlock() }()
		d := net.Dialer{
			Timeout:   traceTimeout,
			LocalAddr: &net.TCPAddr{Port: port},
			Control: func(_, _ string, c syscall.RawConn) error {
				return c.Control(func(fd uintptr) {
					unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
					if v6 {
						unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
					} else {
						unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
					}
				})
			},
		}
		start := time.Now()
		nw := "tcp4"
		if v6 {
			nw = "tcp6"
		}
		c, err := d.DialContext(ctx, nw, dst.String())
		if err == nil {
			rtt = time.Since(start)
			c.(*net.TCPConn).SetLinger(0)
			c.Close()
			return dst.Addr().String(), rtt, true, true
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			return dst.Addr().String(), time.Since(start), true, true
		}
		select {
		case r := <-ch:
			return r.from, r.at.Sub(start), true, false
		case <-time.After(50 * time.Millisecond):
			return "", 0, false, false
		}
	}

	// Round one walks outward to find the path length.
	hops := make([]Hop, 0, traceMaxTTL)
	for ttl := 1; ttl <= traceMaxTTL && ctx.Err() == nil; ttl++ {
		h := Hop{TTL: ttl, Sent: 1}
		addr, rtt, ok, final := probe(ttl)
		if ok {
			h.Addr, h.Recv, h.sumRTT = addr, 1, rtt
		}
		hops = append(hops, h)
		if final {
			res.Reached = true
			break
		}
	}
	// Remaining rounds probe every hop at once.
	for r := 1; r < rounds && ctx.Err() == nil; r++ {
		var wg sync.WaitGroup
		for i := range hops {
			wg.Go(func() {
				addr, rtt, ok, _ := probe(hops[i].TTL)
				mu.Lock()
				defer mu.Unlock()
				hops[i].Sent++
				if ok {
					hops[i].Recv++
					hops[i].sumRTT += rtt
					if hops[i].Addr == "" {
						hops[i].Addr = addr
					}
				}
			})
		}
		wg.Wait()
		select {
		case <-time.After(tracePace):
		case <-ctx.Done():
		}
	}
	res.Hops = hops
	return res
}

// FinalLoss is the loss ratio at the last hop: the only loss that counts,
// because routers rate-limit their own ICMP replies.
func (t *TraceResult) FinalLoss() (float64, bool) {
	if t.Err != nil || !t.Reached || len(t.Hops) == 0 {
		return 0, false
	}
	h := t.Hops[len(t.Hops)-1]
	return float64(h.Sent-h.Recv) / float64(h.Sent), true
}

// Text renders the trace as a table.
func (t *TraceResult) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "TCP traceroute to %s, %d probes per hop\n", t.Dst, t.Rounds)
	if t.Err != nil {
		fmt.Fprintf(&b, "  failed: %v\n", t.Err)
		return b.String()
	}
	fmt.Fprintf(&b, "%4s  %-40s %6s %5s %5s %9s\n", "hop", "address", "loss", "sent", "recv", "avg ms")
	for _, h := range t.Hops {
		addr, avg := h.Addr, "-"
		if addr == "" {
			addr = "*"
		}
		if h.Recv > 0 {
			avg = fmt.Sprintf("%.2f", float64(h.sumRTT.Microseconds())/1000/float64(h.Recv))
		}
		fmt.Fprintf(&b, "%4d  %-40s %5.1f%% %5d %5d %9s\n", h.TTL, addr,
			100*float64(h.Sent-h.Recv)/float64(h.Sent), h.Sent, h.Recv, avg)
	}
	if loss, ok := t.FinalLoss(); ok {
		fmt.Fprintf(&b, "Destination reached; loss at the final hop: %.1f%%.\n", 100*loss)
	} else {
		b.WriteString("Destination not reached.\n")
	}
	b.WriteString("Loss at an intermediate hop that does not persist to the final hop is the router rate-limiting its replies, not packet loss.\n")
	return b.String()
}
