//go:build darwin

package probe

import (
	"context"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPingDFLoopback(t *testing.T) {
	st, err := pingDF(context.Background(), netip.MustParseAddr("127.0.0.1"), 1472, 3, 50*time.Millisecond, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if st.sent != 3 || st.recv != 3 {
		t.Errorf("%d sent, %d received; want 3, 3", st.sent, st.recv)
	}
}

// lo0's MTU is 16384. An echo larger than that is lost and counted as sent.
// This does not prove Don't Fragment is set (TestDFSocketOption does):
// macOS drops the oversize echo on loopback either way.
func TestPingDFOversizedEchoIsLost(t *testing.T) {
	st, err := pingDF(context.Background(), netip.MustParseAddr("127.0.0.1"), 17000, 2, 50*time.Millisecond, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if st.sent != 2 || st.recv != 0 {
		t.Errorf("%d sent, %d received; want 2 sent and none through", st.sent, st.recv)
	}
}

// The echo sender's socket must really have Don't Fragment set.
func TestDFSocketOption(t *testing.T) {
	pc, err := openDFConn()
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	sc, err := pc.(syscall.Conn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var v int
	var gerr error
	if err := sc.Control(func(fd uintptr) {
		v, gerr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_DONTFRAG)
	}); err != nil || gerr != nil {
		t.Fatalf("reading IP_DONTFRAG: %v, %v", err, gerr)
	}
	if v != 1 {
		t.Errorf("IP_DONTFRAG = %d; want 1", v)
	}
}

// A series whose echoes are all answered ends at once, not at the timeout.
func TestPingDFEndsWhenAnswered(t *testing.T) {
	start := time.Now()
	st, err := pingDF(context.Background(), netip.MustParseAddr("127.0.0.1"), 56, 3, 50*time.Millisecond, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if st.sent != 3 || st.recv != 3 {
		t.Errorf("%d sent, %d received; want 3, 3", st.sent, st.recv)
	}
	if el := time.Since(start); el > 600*time.Millisecond {
		t.Errorf("series took %v; want well under the 1s timeout", el)
	}
}
