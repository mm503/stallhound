//go:build darwin

package probe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// openDFConn opens an unprivileged datagram ICMP socket with Don't Fragment
// set.
func openDFConn() (net.PacketConn, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP)
	if err != nil {
		return nil, fmt.Errorf("opening an ICMP socket: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_DONTFRAG, 1); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("setting Don't Fragment: %w", err)
	}
	f := os.NewFile(uintptr(fd), "icmp")
	pc, err := net.FilePacketConn(f)
	f.Close()
	return pc, err
}

// pingDF sends IPv4 echoes with Don't Fragment set from an unprivileged
// datagram ICMP socket. pro-bing cannot set the bit on macOS. A send that
// fails because the packet would need fragmenting counts as a lost echo.
// The series ends once every echo is answered, or timeout after the last
// send. Only replies that carry this series' ID, token and size count.
// Not yet checked against a real path-MTU black hole.
func pingDF(ctx context.Context, ip netip.Addr, size, count int, interval, timeout time.Duration) (pingStats, error) {
	pc, err := openDFConn()
	if err != nil {
		return pingStats{}, err
	}
	defer pc.Close()
	stop := context.AfterFunc(ctx, func() { pc.Close() })
	defer stop()

	// A random ID and payload token tell this series' replies from those of
	// every other ICMP socket on the host.
	id := int(rand.Uint32() & 0xffff)
	payload := make([]byte, size)
	token := payload[:min(tokenLen, size)]
	for i := range token {
		token[i] = byte(rand.Uint32())
	}

	var tr echoTracker
	deadline := time.Now().Add(time.Duration(count)*interval + timeout)
	done := make(chan struct{})  // the reader stopped
	allIn := make(chan struct{}) // every echo has been answered
	var readErr error            // set before done closes
	go func() {
		defer close(done)
		buf := make([]byte, 65536)
		for {
			pc.SetReadDeadline(deadline)
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				readErr = err
				return
			}
			seq, ok := matchEcho(buf[:n], id, token, size)
			if !ok {
				continue
			}
			tr.mu.Lock()
			at, ok := tr.at[seq]
			tr.mu.Unlock()
			if ok {
				tr.recv(seq, time.Since(at))
				if tr.answered() == count {
					select {
					case <-allIn:
					default:
						close(allIn)
					}
				}
			}
		}
	}()

	dst := &net.UDPAddr{IP: ip.AsSlice()}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for seq := range count {
		if seq > 0 {
			select {
			case <-ctx.Done():
				return tr.stats(time.Now(), inFlightGrace), nil
			case <-tick.C:
			}
		}
		wb, err := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: seq, Data: payload}}).Marshal(nil)
		if err != nil {
			return pingStats{}, err
		}
		tr.sent(seq, time.Now())
		pc.WriteTo(wb, dst) // EMSGSIZE when DF forbids fragmenting: the echo is lost
	}
	select {
	case <-allIn:
		return tr.stats(time.Now(), 0), nil
	case <-done:
	case <-ctx.Done():
	}
	if ctx.Err() == nil && errors.Is(readErr, os.ErrDeadlineExceeded) {
		return tr.stats(time.Now(), 0), nil // the deadline passed: whatever is unanswered is lost
	}
	return tr.stats(time.Now(), inFlightGrace), nil // cut short or the socket failed: echoes in flight are not lost
}

// tokenLen is the length of the random token at the start of each echo's
// payload.
const tokenLen = 8

// matchEcho returns the sequence number of b when it is an echo reply to
// this series: macOS keeps the echo ID of a datagram ICMP socket as sent,
// and hands every reply to every such socket, including those of
// pro-bing's 56-byte series that runs alongside with sequence numbers also
// from 0. So the ID, the token and the payload size must all match. b may
// start with the IPv4 header.
func matchEcho(b []byte, id int, token []byte, size int) (int, bool) {
	if len(b) >= 20 && b[0]>>4 == 4 {
		ihl := int(b[0]&0x0f) << 2 // macOS hands datagram ICMP sockets the IP header
		if ihl < 20 || ihl > len(b) {
			return 0, false
		}
		b = b[ihl:]
	}
	m, err := icmp.ParseMessage(1, b)
	if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
		return 0, false
	}
	echo, ok := m.Body.(*icmp.Echo)
	if !ok || echo.ID != id || len(echo.Data) != size || !bytes.HasPrefix(echo.Data, token) {
		return 0, false
	}
	return echo.Seq, true
}
