//go:build darwin

package probe

import (
	"context"
	"errors"
	"fmt"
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
// send. Not yet checked against a real path-MTU black hole.
func pingDF(ctx context.Context, ip netip.Addr, size, count int, interval, timeout time.Duration) (pingStats, error) {
	pc, err := openDFConn()
	if err != nil {
		return pingStats{}, err
	}
	defer pc.Close()
	stop := context.AfterFunc(ctx, func() { pc.Close() })
	defer stop()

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
			b := buf[:n]
			if len(b) >= 20 && b[0]>>4 == 4 {
				ihl := int(b[0]&0x0f) << 2 // macOS hands datagram ICMP sockets the IP header
				if ihl < 20 || ihl > len(b) {
					continue
				}
				b = b[ihl:]
			}
			m, err := icmp.ParseMessage(1, b)
			if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
				continue
			}
			if echo, ok := m.Body.(*icmp.Echo); ok {
				tr.mu.Lock()
				at, ok := tr.at[echo.Seq]
				tr.mu.Unlock()
				if ok {
					tr.recv(echo.Seq, time.Since(at))
					if tr.answered() == count {
						select {
						case <-allIn:
						default:
							close(allIn)
						}
					}
				}
			}
		}
	}()

	dst := &net.UDPAddr{IP: ip.AsSlice()}
	id := os.Getpid() & 0xffff
	payload := make([]byte, size)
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
