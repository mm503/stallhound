//go:build darwin

package probe

import (
	"context"
	"net/netip"
	"testing"
	"time"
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

// lo0's MTU is 16384. A larger echo with Don't Fragment set must not get
// through: that is what the MTU black-hole check relies on.
func TestPingDFRefusesToFragment(t *testing.T) {
	st, err := pingDF(context.Background(), netip.MustParseAddr("127.0.0.1"), 17000, 2, 50*time.Millisecond, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if st.sent != 2 || st.recv != 0 {
		t.Errorf("%d sent, %d received; want 2 sent and none through", st.sent, st.recv)
	}
}
