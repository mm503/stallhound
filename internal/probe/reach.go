package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// RunConnect does one full TCP connect, plus a TLS handshake where the
// target calls for it. A lost SYN shows as a connect time of 1 s or more.
func (e *Env) RunConnect(ctx context.Context, t *config.Target, family string) *record.Conn {
	now := time.Now()
	rec := &record.Conn{TS: now, Probe: config.KindTCPConnect, Batch: e.NewBatchID(),
		Target: t.Name, Group: t.Group, Family: family, Direction: "connect", Class: record.ClassOK}
	fail := func(kind string, err error) *record.Conn {
		rec.ErrKind, rec.Err, rec.Class = kind, err.Error(), record.ClassFailed
		rec.DurationMs = *ms(time.Since(now))
		return rec
	}
	host, _, _ := net.SplitHostPort(t.Addr)
	ips, err := e.DNS.Lookup(ctx, host, family)
	if err == nil && len(ips) == 0 {
		err = fmt.Errorf("no %s address", family)
	}
	if err != nil {
		return fail(record.ErrConnect, fmt.Errorf("resolving %s: %w", host, err))
	}
	ctx, cancel := context.WithTimeout(ctx, t.Timeout.D())
	defer cancel()
	c, err := e.Dial(ctx, netip.AddrPortFrom(ips[0], portOf(t.Addr)), DialOpts{Family: family, Timeout: t.Timeout.D()})
	if err != nil {
		return fail(record.ErrConnect, err)
	}
	defer c.Close()
	rec.Local, rec.Remote = c.LocalAddr().String(), c.RemoteAddr().String()
	rec.ConnectMs = ms(c.ConnectDur)
	useTLS := portOf(t.Addr) == 443
	if t.TLS != nil {
		useTLS = *t.TLS
	}
	if useTLS {
		start := time.Now()
		tc := tls.Client(c, &tls.Config{ServerName: host})
		if err := tc.HandshakeContext(ctx); err != nil {
			return fail(record.ErrTLS, err)
		}
		rec.TLSMs = ms(time.Since(start))
	}
	rec.Complete = true
	rec.DurationMs = *ms(time.Since(now))
	e.Budget.Add(int64(c.rx.Load() + c.tx.Load()))
	return rec
}

// ICMP payload sizes: a small echo and one that fills a 1500-byte MTU.
const (
	ICMPSmall = 56
	ICMPLarge = 1472
)

// ICMPResult is one window of echoes at one size.
type ICMPResult struct {
	Obs  record.Obs
	RTTs []time.Duration
}

// PingResult is one series of small echoes to one address.
type PingResult struct {
	Sent, Recv int
	RTTMs      *float64 // mean of the answered echoes; nil when none was
}

// serverPingInterval is five echoes a second, the most one host is sent.
const serverPingInterval = 200 * time.Millisecond

// PingAddr sends 56-byte echoes to ip for window, five a second. It is for
// the address a bad connection went to, which the configured ping targets
// say nothing about. Echoes in flight when ctx ends are not counted as lost.
func (e *Env) PingAddr(ctx context.Context, ip netip.Addr, window time.Duration) (PingResult, error) {
	family := "ipv4"
	if ip.Is6() {
		family = "ipv6"
	}
	count := max(int(window/serverPingInterval), 1)
	st, err := ping(ctx, ip, family, ICMPSmall, count, serverPingInterval, window+2*time.Second, false)
	if err != nil {
		return PingResult{}, err
	}
	res := PingResult{Sent: st.sent, Recv: min(st.recv, st.sent)}
	if len(st.rtts) > 0 {
		var sum time.Duration
		for _, r := range st.rtts {
			sum += r
		}
		res.RTTMs = ms(sum / time.Duration(len(st.rtts)))
	}
	return res, nil
}

// ICMPWindow pings the target for one window at both sizes, with Don't
// Fragment set on the large one, sharing the target's packet rate between
// the two. It stops early, with what it has, when ctx ends; echoes in flight
// at that moment are not counted as lost.
func (e *Env) ICMPWindow(ctx context.Context, t *config.Target, family string, window time.Duration) ([]ICMPResult, error) {
	ips, err := e.DNS.Lookup(ctx, t.Addr, family)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolving %s (%s): %v", t.Addr, family, err)
	}
	interval := time.Duration(2 / t.Rate * float64(time.Second))
	count := max(int(window/interval), 1)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		out  []ICMPResult
		rerr error
	)
	for i, size := range []int{ICMPSmall, ICMPLarge} {
		wg.Go(func() {
			if i == 1 {
				time.Sleep(interval / 2) // interleave the two sizes
			}
			payload := size
			if size == ICMPLarge && family == "ipv6" {
				payload = 1452 // 1500 minus the 40-byte IPv6 and 8-byte ICMPv6 headers
			}
			st, err := ping(ctx, ips[0], family, payload, count, interval, window+2*time.Second, size == ICMPLarge)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				rerr = err
				return
			}
			o := record.Obs{TS: time.Now(), Kind: record.ObsICMP, Target: t.Name, Group: t.Group,
				Family: family, Size: size, Sent: st.sent, Recv: st.recv}
			if st.sent > 0 {
				o.LossRatio = new(float64(st.sent-min(st.recv, st.sent)) / float64(st.sent))
			}
			if len(st.rtts) > 0 {
				var sum time.Duration
				for _, r := range st.rtts {
					sum += r
				}
				o.RTTMs = ms(sum / time.Duration(len(st.rtts)))
			}
			out = append(out, ICMPResult{o, st.rtts})
		})
	}
	wg.Wait()
	if len(out) == 0 {
		return nil, rerr
	}
	return out, nil
}
