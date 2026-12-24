package probe

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// defaultTraceURL is Cloudflare's page that reports the public address a
// request came from.
const defaultTraceURL = "https://speed.cloudflare.com/cdn-cgi/trace"

// Backup is how one target is reached over the second line: from another
// address of this computer (SourceIP).
type Backup struct {
	SourceIP string
	TraceURL string // the page that shows which line a request used
}

// Family is the IP family the second line is reached over.
func (b *Backup) Family() string {
	if a, err := netip.ParseAddr(b.SourceIP); err == nil && a.Unmap().Is6() {
		return "ipv6"
	}
	return "ipv4"
}

// FindBackup says how t is reached over the second line; nil when the
// config names no way.
func (e *Env) FindBackup(_ context.Context, _ *config.Target) (*Backup, error) {
	ap := e.Cfg.Plugins.AltPath
	if ap == nil {
		return nil, nil
	}
	return &Backup{SourceIP: ap.SourceIP, TraceURL: e.TraceURL}, nil
}

// seenFrom is the public address a server saw a request come from. own says
// it is this computer's own address: nothing translated it, so it does not
// tell one line from another. The address is compared, never printed or
// logged: people share the final screen.
type seenFrom struct {
	addr netip.Addr
	own  bool
}

// traceAddr is the address in a /cdn-cgi/trace page.
func traceAddr(body []byte) (netip.Addr, bool) {
	for line := range strings.Lines(string(body)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ip="); ok {
			a, err := netip.ParseAddr(v)
			return a.Unmap(), err == nil
		}
	}
	return netip.Addr{}, false
}

// publicAddr asks page for the address it sees, connecting to server from
// sourceIP (or the default address when that is empty). It is a small
// request beside the measurements, so it is not instrumented.
func (e *Env) publicAddr(ctx context.Context, page string, server netip.Addr, sourceIP string) (seenFrom, bool) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	if sourceIP != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(sourceIP)}
	}
	var local netip.Addr
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			nc, err := d.DialContext(ctx, network, net.JoinHostPort(server.String(), port))
			if err == nil {
				local = nc.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
			}
			return nc, err
		},
		DisableKeepAlives: true,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
	if err != nil {
		return seenFrom{}, false
	}
	req.Header.Set("User-Agent", e.UserAgent())
	resp, err := c.Do(req)
	if err != nil {
		return seenFrom{}, false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	e.Budget.Add(int64(len(body)))
	if err != nil || resp.StatusCode != http.StatusOK {
		return seenFrom{}, false
	}
	a, ok := traceAddr(body)
	return seenFrom{addr: a, own: a == local}, ok
}

// lineProof asks for the public address over the main line and over the
// second one, and compares them: record.LineProven, LineSame or
// LineUnproven.
func (e *Env) lineProof(ctx context.Context, b *Backup) string {
	u, err := url.Parse(b.TraceURL)
	if err != nil {
		return record.LineUnproven
	}
	ips, err := e.DNS.Lookup(ctx, u.Hostname(), b.Family())
	if err != nil || len(ips) == 0 {
		return record.LineUnproven
	}
	first, ok1 := e.publicAddr(ctx, b.TraceURL, ips[0], "")
	if !ok1 || first.own {
		return record.LineUnproven
	}
	second, ok2 := e.publicAddr(ctx, b.TraceURL, ips[0], b.SourceIP)
	switch {
	case !ok2 || second.own:
		return record.LineUnproven
	case first.addr == second.addr:
		return record.LineSame
	}
	return record.LineProven
}

// bothProofs joins the comparisons made before and after a test.
func bothProofs(before, after string) string {
	switch {
	case before == record.LineSame || after == record.LineSame:
		return record.LineSame
	case before == record.LineProven && after == record.LineProven:
		return record.LineProven
	}
	return record.LineUnproven
}

const sameLine = "both tests would use the same line: the server saw the same public address over each"

// runBackup re-tests over the second line and shows which line it used:
// the public addresses are compared right before and right after, so a
// router that changes lines in between is noticed. It returns why the test
// does not count, when it does not.
func (e *Env) runBackup(ctx context.Context, b *Backup, test func(BatchOpts, string) *Batch) (dropped string) {
	before := e.lineProof(ctx, b)
	if ctx.Err() != nil {
		return ""
	}
	if before == record.LineSame {
		return sameLine
	}
	note := "from " + b.SourceIP
	batch := test(BatchOpts{SourceIP: b.SourceIP}, note)
	if batch == nil || ctx.Err() != nil {
		return ""
	}
	batch.Line = bothProofs(before, e.lineProof(ctx, b))
	if batch.Line == record.LineSame {
		if before == record.LineProven {
			return "the router changed lines during it: " + sameLine
		}
		return sameLine
	}
	return ""
}
