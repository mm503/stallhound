package probe

import (
	"context"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	probing "github.com/prometheus-community/pro-bing"
	"golang.org/x/net/icmp"
)

// inFlightGrace is how long an unanswered echo is treated as still in
// flight when a series stops.
const inFlightGrace = time.Second

type pingStats struct {
	sent, recv int
	rtts       []time.Duration
}

// echoTracker counts echoes. An echo still unanswered within the grace
// period of the end is in flight, not lost: the series was cut short, not
// the path.
type echoTracker struct {
	mu   sync.Mutex
	at   map[int]time.Time
	got  map[int]bool
	rtts []time.Duration
}

func (t *echoTracker) sent(seq int, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.at == nil {
		t.at, t.got = map[int]time.Time{}, map[int]bool{}
	}
	t.at[seq] = at
}

func (t *echoTracker) recv(seq int, rtt time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.at[seq]; !ok || t.got[seq] {
		return
	}
	t.got[seq] = true
	t.rtts = append(t.rtts, rtt)
}

// answered is the number of echoes that have had a reply.
func (t *echoTracker) answered() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.rtts)
}

func (t *echoTracker) stats(end time.Time, grace time.Duration) pingStats {
	t.mu.Lock()
	defer t.mu.Unlock()
	var s pingStats
	for seq, at := range t.at {
		switch {
		case t.got[seq]:
			s.sent++
			s.recv++
		case end.Sub(at) >= grace:
			s.sent++
		}
	}
	s.rtts = slices.Clone(t.rtts)
	return s
}

// icmpPrivileged says whether to use raw ICMP sockets. On Linux, root or
// anyone who can open a raw socket (CAP_NET_RAW) uses them; everyone else
// uses datagram ICMP sockets, which Linux allows within
// net.ipv4.ping_group_range and macOS allows for all users.
var icmpPrivileged = sync.OnceValue(func() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	return os.Geteuid() == 0 || canOpenRawICMP()
})

func canOpenRawICMP() bool {
	c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// ping sends count echoes with size bytes of payload to ip, interval apart.
// df sets Don't Fragment. pro-bing cannot set it on macOS, so there IPv4
// uses pingDF, and IPv6 goes without (IPv6 routers never fragment).
func ping(ctx context.Context, ip netip.Addr, family string, size, count int, interval, timeout time.Duration, df bool) (pingStats, error) {
	if df && family == "ipv4" && runtime.GOOS == "darwin" {
		return pingDF(ctx, ip, size, count, interval, timeout)
	}
	p := probing.New(ip.String())
	p.SetIPAddr(&net.IPAddr{IP: ip.AsSlice()})
	p.SetNetwork(ipNetwork(family))
	p.SetPrivileged(icmpPrivileged())
	p.Interval, p.Count, p.Timeout, p.Size = interval, count, timeout, size
	if df && runtime.GOOS != "darwin" {
		p.SetDoNotFragment(true)
	}
	var tr echoTracker
	p.OnSend = func(pk *probing.Packet) { tr.sent(pk.Seq, time.Now()) }
	p.OnRecv = func(pk *probing.Packet) { tr.recv(pk.Seq, pk.Rtt) }
	err := p.RunWithContext(ctx)
	st := tr.stats(time.Now(), inFlightGrace)
	if err != nil && st.sent == 0 {
		return st, err
	}
	return st, nil
}

// Privileges says which optional checks this process can run.
type Privileges struct {
	ICMP    bool   // can send echo requests
	ICMPWhy string // why not, when ICMP is false
	Raw     bool   // can open raw sockets, which TCP traceroute needs
}

// DetectPrivileges tries a loopback ping and a raw ICMP socket.
func DetectPrivileges() Privileges {
	var p Privileges
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// The payload must be at least pro-bing's 24-byte minimum (timestamp and
	// tracker); use the size the real small ping sends.
	if _, err := ping(ctx, netip.MustParseAddr("127.0.0.1"), "ipv4", ICMPSmall, 1, 10*time.Millisecond, time.Second, false); err != nil {
		p.ICMPWhy = err.Error()
		if runtime.GOOS == "linux" {
			p.ICMPWhy += " (run with sudo, or allow your group in net.ipv4.ping_group_range)"
		}
	} else {
		p.ICMP = true
	}
	p.Raw = canOpenRawICMP()
	return p
}
