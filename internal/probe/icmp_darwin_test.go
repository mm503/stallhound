//go:build darwin

package probe

import (
	"context"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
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

// macOS hands every echo reply to every datagram ICMP socket. A series must
// count only its own: here the first series goes to 127.0.0.2, which does
// not answer, while a second series with the same sizes and sequence
// numbers runs to 127.0.0.1. None of its replies may count for the first.
func TestPingDFIgnoresForeignReplies(t *testing.T) {
	var (
		wg      sync.WaitGroup
		foreign pingStats
		ferr    error
	)
	wg.Go(func() {
		foreign, ferr = pingDF(context.Background(), netip.MustParseAddr("127.0.0.1"), 1472, 5, 50*time.Millisecond, time.Second)
	})
	st, err := pingDF(context.Background(), netip.MustParseAddr("127.0.0.2"), 1472, 5, 50*time.Millisecond, 500*time.Millisecond)
	wg.Wait()
	if err != nil || ferr != nil {
		t.Fatal(err, ferr)
	}
	if foreign.recv == 0 {
		t.Fatal("the second series got no replies; the test does not test anything")
	}
	if st.sent != 5 || st.recv != 0 {
		t.Errorf("%d sent, %d received; want 5 sent and none answered", st.sent, st.recv)
	}
}

// matchEcho accepts only a reply to this series: its ID, its token and its
// size.
func TestMatchEcho(t *testing.T) {
	token := []byte("12345678")
	data := append(append([]byte{}, token...), make([]byte, 48)...)
	reply := func(id, seq int, data []byte) []byte {
		b, err := (&icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: id, Seq: seq, Data: data}}).Marshal(nil)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	other := append([]byte("abcdefgh"), make([]byte, 48)...)
	for name, c := range map[string]struct {
		b  []byte
		ok bool
	}{
		"own":         {reply(7, 3, data), true},
		"other ID":    {reply(8, 3, data), false},
		"other token": {reply(7, 3, other), false},
		"other size":  {reply(7, 3, data[:20]), false},
	} {
		seq, ok := matchEcho(c.b, 7, token, 56)
		if ok != c.ok || ok && seq != 3 {
			t.Errorf("%s: seq %d, ok %v; want ok %v", name, seq, ok, c.ok)
		}
	}
}
