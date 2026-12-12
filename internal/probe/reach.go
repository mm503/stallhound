package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	probing "github.com/prometheus-community/pro-bing"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// RunConnect does one full TCP connect, plus a TLS handshake where the
// target calls for it. A lost SYN shows as a connect time of 1 s or more.
func (e *Env) RunConnect(ctx context.Context, t *config.Target, family string) *record.Conn {
	now := time.Now()
	rec := &record.Conn{TS: now, Host: e.Cfg.HostLabel, Probe: config.KindTCPConnect, Batch: e.NewBatchID(),
		Target: t.Name, Group: t.Group, Family: family, Direction: "connect", Class: record.ClassOK}
	fail := func(kind string, err error) *record.Conn {
		rec.ErrKind, rec.Err, rec.Class = kind, err.Error(), record.ClassFailed
		rec.DurationMs = *ms(time.Since(now))
		return rec
	}
	host, _, _ := net.SplitHostPort(t.Addr)
	ips, err := e.DNS.Lookup(ctx, host, family)
	if err != nil || len(ips) == 0 {
		return fail(record.ErrConnect, fmt.Errorf("resolving %s: %v", host, err))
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

// ICMPWindow pings the target for one window at both sizes, with Don't
// Fragment set on the large one, sharing the target's packet rate between
// the two.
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
			p := probing.New(ips[0].String())
			p.SetIPAddr(&net.IPAddr{IP: ips[0].AsSlice()})
			p.SetNetwork(ipNetwork(family))
			p.SetPrivileged(true)
			p.Interval, p.Count, p.Timeout = interval, count, window+2*time.Second
			p.Size = size
			if size == ICMPLarge {
				if family == "ipv6" {
					p.Size = 1452 // 1500 minus the 40-byte IPv6 and 8-byte ICMPv6 headers
				}
				p.SetDoNotFragment(true)
			}
			p.RecordRtts = true
			err := p.RunWithContext(ctx)
			st := p.Statistics()
			mu.Lock()
			defer mu.Unlock()
			if err != nil && st.PacketsSent == 0 {
				rerr = err
				return
			}
			o := record.Obs{TS: time.Now(), Host: e.Cfg.HostLabel, Kind: record.ObsICMP, Target: t.Name,
				Group: t.Group, Family: family, Size: size, Sent: st.PacketsSent, Recv: st.PacketsRecv}
			if st.PacketsSent > 0 {
				o.LossRatio = new(float64(st.PacketsSent-min(st.PacketsRecv, st.PacketsSent)) / float64(st.PacketsSent))
			}
			if st.PacketsRecv > 0 {
				o.RTTMs = ms(st.AvgRtt)
			}
			out = append(out, ICMPResult{o, st.Rtts})
		})
	}
	wg.Wait()
	if len(out) == 0 {
		return nil, rerr
	}
	return out, nil
}
