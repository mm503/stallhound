//go:build linux

package tcpinfo

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestReadLiveSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.Write(make([]byte, 300_000))
		time.Sleep(300 * time.Millisecond)
		c.Close()
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var rx, tx atomic.Uint64
	s := Start(time.Now(), 20*time.Millisecond, NewReader(c.(*net.TCPConn)), &rx, &tx)
	n, _ := io.Copy(io.Discard, c)
	rx.Store(uint64(n))
	s.Stop()
	c.Close()
	ser := s.Series()
	if len(ser) < 3 {
		t.Fatalf("only %d samples", len(ser))
	}
	final := ser[len(ser)-1]
	if got, ok := final.Get(BytesReceived); !ok || got < 300_000 || got > 300_001 { // the kernel counts the FIN
		t.Errorf("bytes_received = %d (present %v), want 300000 (or one more)", got, ok)
	}
	for _, f := range []Field{RTT, MinRTT, RcvMSS, DataSegsIn, RcvOOOPack, RcvSpace, RcvWnd, BytesSent} {
		if _, ok := final.Get(f); !ok {
			t.Errorf("field %s absent on this kernel", fieldNames[f])
		}
	}
	m := Derive(ser, false)
	if m.OOORatio == nil || *m.OOORatio != 0 {
		t.Errorf("loopback ooo ratio = %v, want 0", m.OOORatio)
	}
}

// An older kernel writes a shorter struct: later fields must be absent.
func TestDecodeShortStruct(t *testing.T) {
	var info unix.TCPInfo
	info.Rtt, info.Rcv_ooopack = 4000, 114
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	var s Sample
	decode(buf, int(unsafe.Offsetof(info.Bytes_acked)), &s) // a 3.x-era length
	if v, ok := s.Get(RTT); !ok || v != 4000 {
		t.Errorf("rtt = %d, present %v", v, ok)
	}
	if _, ok := s.Get(RcvOOOPack); ok {
		t.Error("rcv_ooopack must be absent when the kernel struct ends before it")
	}
	var full Sample
	decode(buf, len(buf), &full)
	if v, ok := full.Get(RcvOOOPack); !ok || v != 114 {
		t.Errorf("rcv_ooopack = %d, present %v", v, ok)
	}
}
