//go:build darwin

package tcpinfo

import (
	"io"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFillMapsDarwinFields(t *testing.T) {
	ci := unix.TCPConnectionInfo{Srtt: 75, Rttvar: 37, Maxseg: 1448, Rcv_wnd: 65535,
		Rxbytes: 1000, Txbytes: 2000, Txretransmitbytes: 30, Txretransmitpackets: 2, Rxoutoforderbytes: 50}
	var s Sample
	fill(&ci, &s)
	for f, want := range map[Field]uint64{RTT: 75000, RTTVar: 37000, SndMSS: 1448, RcvWnd: 65535,
		BytesReceived: 1000, BytesSent: 2000, BytesRetrans: 30, TxRetransPkts: 2, RxOOOBytes: 50} {
		if v, ok := s.Get(f); !ok || v != want {
			t.Errorf("%s = %d, %v; want %d", fieldNames[f], v, ok, want)
		}
	}
	for _, f := range []Field{State, RcvSpace, MinRTT, DataSegsIn, RcvOOOPack, BytesAcked, SndCwnd} {
		if _, ok := s.Get(f); ok {
			t.Errorf("%s present on macOS; it must stay absent", fieldNames[f])
		}
	}
}

func TestReadLiveSocketDarwin(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.Write(make([]byte, 4<<20))
		c.Close()
	}()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.Copy(io.Discard, c)
	read := NewReader(c.(*net.TCPConn))
	if read == nil {
		t.Fatal("NewReader returned nil on darwin")
	}
	var s Sample
	read(&s)
	if v, ok := s.Get(BytesReceived); !ok || v != 4<<20 {
		t.Errorf("BytesReceived = %d, %v; want %d", v, ok, 4<<20)
	}
}

// Srtt and Rttvar are 0 before the first RTT measurement: they stay absent.
func TestFillZeroSrttStaysAbsent(t *testing.T) {
	ci := unix.TCPConnectionInfo{Srtt: 0, Rttvar: 0, Rxbytes: 10}
	var s Sample
	fill(&ci, &s)
	for _, f := range []Field{RTT, RTTVar} {
		if _, ok := s.Get(f); ok {
			t.Errorf("%s present with Srtt 0; it must stay absent", fieldNames[f])
		}
	}
	if v, ok := s.Get(BytesReceived); !ok || v != 10 {
		t.Errorf("BytesReceived = %d, %v; want 10, true", v, ok)
	}
}
