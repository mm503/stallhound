//go:build darwin

package tcpinfo

import (
	"net"

	"golang.org/x/sys/unix"
)

// fill maps macOS's tcp_connection_info onto Sample fields. Srtt and Rttvar
// are in milliseconds there; Sample keeps microseconds. State is left out
// because BSD numbers TCP states differently from Linux, and Snd_cwnd
// because it is in bytes, not segments. Everything Linux has and macOS
// lacks (rcv_space, min_rtt, data_segs_in, rcv_ooopack, bytes_acked, ...)
// stays absent.
func fill(ci *unix.TCPConnectionInfo, s *Sample) {
	// Srtt and Rttvar are 0 until the first RTT measurement: absent, not zero.
	if ci.Srtt > 0 {
		s.Set(RTT, uint64(ci.Srtt)*1000)
		s.Set(RTTVar, uint64(ci.Rttvar)*1000)
	}
	s.Set(SndMSS, uint64(ci.Maxseg))
	s.Set(RcvWnd, uint64(ci.Rcv_wnd))
	s.Set(BytesReceived, ci.Rxbytes)
	s.Set(BytesSent, ci.Txbytes)
	s.Set(BytesRetrans, ci.Txretransmitbytes)
	s.Set(TxRetransPkts, ci.Txretransmitpackets)
	s.Set(RxOOOBytes, ci.Rxoutoforderbytes)
}

// NewReader returns a ReadFunc that reads TCP_CONNECTION_INFO from the
// connection. It needs no privileges.
func NewReader(c *net.TCPConn) ReadFunc {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	return func(s *Sample) {
		var (
			ci   *unix.TCPConnectionInfo
			gerr error
		)
		cerr := rc.Control(func(fd uintptr) {
			ci, gerr = unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
		})
		if cerr != nil || gerr != nil || ci == nil {
			return
		}
		fill(ci, s)
	}
}

// Supported reports whether this build reads kernel TCP statistics.
const Supported = true
