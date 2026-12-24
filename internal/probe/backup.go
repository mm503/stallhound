package probe

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// defaultTraceURL is Cloudflare's page that reports the public address a
// request came from.
const defaultTraceURL = "https://speed.cloudflare.com/cdn-cgi/trace"

// Backup is how one target is reached over the second line: from another
// address of this computer (SourceIP), or at a server address the router
// sends out that line (Server). One of the two is set.
type Backup struct {
	SourceIP string
	Server   netip.Addr
	TraceURL string // the page that shows which line a request used
}

// Family is the IP family the second line is reached over.
func (b *Backup) Family() string {
	a := b.Server
	if !a.IsValid() {
		a, _ = netip.ParseAddr(b.SourceIP)
	}
	if a.Unmap().Is6() {
		return "ipv6"
	}
	return "ipv4"
}

// where says how the second line was reached, for a re-test's note.
func (b *Backup) where() string {
	if b.Server.IsValid() {
		return "to " + b.Server.String()
	}
	return "from " + b.SourceIP
}

// opts are the batch options that send a batch over the second line.
func (b *Backup) opts() BatchOpts {
	return BatchOpts{SourceIP: b.SourceIP, PinIP: b.Server, Backup: true}
}

// FindBackup says how t is reached over the second line; nil when the
// config names no way for it. A reserved server address is asked for one
// byte of the target first: the error is why it cannot serve it. That is
// the address's fault and not the target's, so it never marks the target as
// refused. An IP family that fails is reported only when no other one works,
// and a target that does not resolve only when its host, or the one a redirect
// led to, was given an address.
func (e *Env) FindBackup(ctx context.Context, t *config.Target) (*Backup, error) {
	ap := e.Cfg.Plugins.AltPath
	if ap == nil {
		return nil, nil
	}
	if ap.SourceIP != "" {
		return &Backup{SourceIP: ap.SourceIP, TraceURL: e.TraceURL}, nil
	}
	var failed error // the first family's failure
	for _, family := range t.Families {
		address := func(link string) (*url.URL, netip.Addr, bool) {
			u, err := url.Parse(link)
			if err != nil {
				return nil, netip.Addr{}, false
			}
			a, ok := ap.Address(u.Hostname())
			return u, a, ok && a.Is4() == (family == "ipv4")
		}
		if !slices.ContainsFunc(ap.Reserved(), func(a netip.Addr) bool { return a.Is4() == (family == "ipv4") }) {
			continue
		}
		final, hdr, err := e.resolveURL(ctx, t, family)
		if err != nil {
			_, _, ok := address(t.URL)
			var ue *url.Error
			if !ok && errors.As(err, &ue) {
				_, _, ok = address(ue.URL) // a redirect's, which the address may be for
			}
			if ok {
				failed = cmp.Or(failed, withoutURL(err))
			}
			continue
		}
		u, server, ok := address(final)
		if !ok {
			continue
		}
		if err := e.checkServer(ctx, final, hdr, server); err != nil {
			failed = cmp.Or(failed, fmt.Errorf("%s cannot serve %s: %w", server, u.Hostname(), err))
			continue
		}
		return &Backup{Server: server, TraceURL: u.Scheme + "://" + u.Host + "/cdn-cgi/trace"}, nil
	}
	return nil, failed
}

// withoutURL is a request's error without the URL, which may carry a token.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// checkServer asks server for the first byte of link.
func (e *Env) checkServer(ctx context.Context, link string, hdr http.Header, server netip.Addr) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return err
	}
	req.Header = hdr.Clone()
	req.Header.Set("User-Agent", e.UserAgent())
	req.Header.Set("Range", "bytes=0-0")
	resp, err := pinnedClient(server, "", nil).Do(req)
	if err != nil {
		return withoutURL(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return fmt.Errorf("it answered HTTP %d", resp.StatusCode)
	}
	return nil
}

// pinnedClient makes small uninstrumented requests to one server address,
// whatever the URL's name resolves to, from sourceIP when that is set.
// local, when not nil, gets the address each connection came from.
func pinnedClient(server netip.Addr, sourceIP string, local *netip.Addr) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second}
	if sourceIP != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(sourceIP)}
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			c, err := d.DialContext(ctx, network, net.JoinHostPort(server.String(), port))
			if err == nil && local != nil {
				*local = c.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
			}
			return c, err
		},
		DisableKeepAlives: true,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
	if err != nil {
		return seenFrom{}, false
	}
	req.Header.Set("User-Agent", e.UserAgent())
	var local netip.Addr
	resp, err := pinnedClient(server, sourceIP, &local).Do(req)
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
	server := ips[0]
	if b.Server.IsValid() {
		server = b.Server
	}
	second, ok2 := e.publicAddr(ctx, b.TraceURL, server, b.SourceIP)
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
	batch := test(b.opts(), b.where())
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
