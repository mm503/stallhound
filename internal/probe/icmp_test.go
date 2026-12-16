package probe

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// An echo still unanswered at the end of the series is in flight, not lost.
func TestEchoTrackerInFlight(t *testing.T) {
	var tr echoTracker
	t0 := time.Unix(1000, 0)
	for seq := range 5 {
		tr.sent(seq, t0.Add(time.Duration(seq)*time.Second))
	}
	for _, seq := range []int{0, 1, 2} {
		tr.recv(seq, 4*time.Millisecond)
	}
	tr.recv(2, 4*time.Millisecond) // a duplicate reply counts once
	// seq 3 was sent 1.5 s before the end: lost. seq 4 was sent 0.5 s before: in flight.
	st := tr.stats(t0.Add(4500*time.Millisecond), time.Second)
	if st.sent != 4 || st.recv != 3 || len(st.rtts) != 3 {
		t.Fatalf("stats = %d sent, %d received, %d rtts; want 4, 3, 3", st.sent, st.recv, len(st.rtts))
	}
}

func TestPingLoopback(t *testing.T) {
	st, err := ping(context.Background(), netip.MustParseAddr("127.0.0.1"), "ipv4", 56, 3, 50*time.Millisecond, time.Second, false)
	if err != nil {
		t.Skipf("ICMP not permitted for this user here: %v", err)
	}
	if st.sent != 3 || st.recv != 3 {
		t.Errorf("loopback ping: %d sent, %d received; want 3, 3", st.sent, st.recv)
	}
}

// Where this user can ping loopback, DetectPrivileges must say so. It once
// pinged with an 8-byte payload, below pro-bing's 24-byte minimum, so it
// reported ping as unavailable everywhere and every run skipped the pings.
func TestDetectPrivilegesSeesWorkingPing(t *testing.T) {
	if _, err := ping(context.Background(), netip.MustParseAddr("127.0.0.1"), "ipv4", ICMPSmall, 1, 10*time.Millisecond, time.Second, false); err != nil {
		t.Skipf("ICMP not permitted for this user here: %v", err)
	}
	if p := DetectPrivileges(); !p.ICMP {
		t.Fatalf("DetectPrivileges().ICMP = false (%s), but a loopback ping works", p.ICMPWhy)
	}
}

// PingAddr answers for both families on loopback: every echo sent comes
// back, at five a second.
func TestPingAddr(t *testing.T) {
	if p := DetectPrivileges(); !p.ICMP {
		t.Skipf("ICMP not permitted for this user here: %s", p.ICMPWhy)
	}
	e := &Env{}
	for _, addr := range []string{"127.0.0.1", "::1"} {
		res, err := e.PingAddr(context.Background(), netip.MustParseAddr(addr), time.Second)
		if err != nil {
			if addr == "::1" {
				t.Logf("IPv6 loopback ping unavailable here: %v", err)
				continue
			}
			t.Fatalf("%s: %v", addr, err)
		}
		if res.Sent != 5 || res.Recv != res.Sent || res.RTTMs == nil {
			t.Errorf("%s: %+v, want 5 echoes sent and all answered", addr, res)
		}
	}
}
