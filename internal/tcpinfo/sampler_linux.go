//go:build linux

package tcpinfo

import (
	"encoding/binary"
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

type fieldLoc struct {
	f    Field
	off  uintptr
	size uintptr
}

var layout = func() []fieldLoc {
	var i unix.TCPInfo
	loc := func(f Field, off, size uintptr) fieldLoc { return fieldLoc{f, off, size} }
	return []fieldLoc{
		loc(State, unsafe.Offsetof(i.State), 1),
		loc(CAState, unsafe.Offsetof(i.Ca_state), 1),
		loc(Retransmits, unsafe.Offsetof(i.Retransmits), 1),
		loc(Backoff, unsafe.Offsetof(i.Backoff), 1),
		loc(SndMSS, unsafe.Offsetof(i.Snd_mss), 4),
		loc(RcvMSS, unsafe.Offsetof(i.Rcv_mss), 4),
		loc(AdvMSS, unsafe.Offsetof(i.Advmss), 4),
		loc(PMTU, unsafe.Offsetof(i.Pmtu), 4),
		loc(Lost, unsafe.Offsetof(i.Lost), 4),
		loc(LastDataRecv, unsafe.Offsetof(i.Last_data_recv), 4),
		loc(RTT, unsafe.Offsetof(i.Rtt), 4),
		loc(RTTVar, unsafe.Offsetof(i.Rttvar), 4),
		loc(SndCwnd, unsafe.Offsetof(i.Snd_cwnd), 4),
		loc(RcvRTT, unsafe.Offsetof(i.Rcv_rtt), 4),
		loc(RcvSpace, unsafe.Offsetof(i.Rcv_space), 4),
		loc(TotalRetrans, unsafe.Offsetof(i.Total_retrans), 4),
		loc(BytesAcked, unsafe.Offsetof(i.Bytes_acked), 8),
		loc(BytesReceived, unsafe.Offsetof(i.Bytes_received), 8),
		loc(MinRTT, unsafe.Offsetof(i.Min_rtt), 4),
		loc(DataSegsIn, unsafe.Offsetof(i.Data_segs_in), 4),
		loc(BytesSent, unsafe.Offsetof(i.Bytes_sent), 8),
		loc(BytesRetrans, unsafe.Offsetof(i.Bytes_retrans), 8),
		loc(DsackDups, unsafe.Offsetof(i.Dsack_dups), 4),
		loc(ReordSeen, unsafe.Offsetof(i.Reord_seen), 4),
		loc(RcvOOOPack, unsafe.Offsetof(i.Rcv_ooopack), 4),
		loc(RcvWnd, unsafe.Offsetof(i.Rcv_wnd), 4),
	}
}()

// decode copies every field that lies inside the n bytes the kernel wrote.
// Fields past n are left absent: an older kernel has a shorter struct.
func decode(buf []byte, n int, s *Sample) {
	for _, l := range layout {
		end := int(l.off + l.size)
		if end > n || end > len(buf) {
			continue
		}
		b := buf[l.off:end]
		switch l.size {
		case 1:
			s.Set(l.f, uint64(b[0]))
		case 4:
			s.Set(l.f, uint64(binary.NativeEndian.Uint32(b)))
		case 8:
			s.Set(l.f, binary.NativeEndian.Uint64(b))
		}
	}
}

// NewReader returns a ReadFunc that reads TCP_INFO from the connection. It
// uses a raw getsockopt rather than unix.GetsockoptTCPInfo because the
// returned length is what tells us which fields the running kernel has.
func NewReader(c *net.TCPConn) ReadFunc {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	return func(s *Sample) {
		var info unix.TCPInfo
		n := uint32(unsafe.Sizeof(info))
		var errno unix.Errno
		cerr := rc.Control(func(fd uintptr) {
			_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.IPPROTO_TCP, unix.TCP_INFO,
				uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&n)), 0)
		})
		if cerr != nil || errno != 0 {
			return
		}
		buf := unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info))
		decode(buf, int(n), s)
	}
}

// Supported reports whether this build reads kernel TCP statistics.
const Supported = true
