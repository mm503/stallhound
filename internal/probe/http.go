package probe

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/classify"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/tcpinfo"
)

// Batch is one finished, classified batch of connections.
type Batch struct {
	ID     string
	Target *config.Target
	Family string
	Start  time.Time
	Conns  []*record.Conn
	Series map[*record.Conn][]tcpinfo.Sample
	Stats  classify.Stats
	// Obs are DNS observations made while preparing the batch.
	Obs []record.Obs
	// Refused is the HTTP status (429 or 403) with which the target refused
	// some of the batch, or 0. Such a batch says nothing about the path.
	Refused int
	// SetupErr says why the batch could not be prepared, when it could not:
	// no measured connection opened, and Conns holds one record of that.
	SetupErr string
	// Line says, for a batch over the second line, whether it was shown to
	// have used it: record.LineProven, LineUnproven, or LineSame, in which
	// case it does not count.
	Line string
	// Backup marks a batch over the second line. A refusal of it is that
	// line's or that server address's, not the target's.
	Backup bool
	// TotalMbps is the combined rate of the batch's connections at their
	// peak (tcpinfo.PeakMbps); 0 when unknown or when they ran one after
	// another.
	TotalMbps float64
}

// LineEstimate is the fastest batch total each download target reached in
// a run, in Mbps. It stands in for the line speed when none is configured.
type LineEstimate map[string]float64

// For is the line speed to judge target's batches by: the fastest total any
// other target reached, so a batch is never measured against itself. It is
// 0 when no other target finished a batch.
func (l LineEstimate) For(target string) float64 {
	var best float64
	for name, v := range l {
		if name != target {
			best = max(best, v)
		}
	}
	return best
}

// BatchOpts adjust a batch for follow-up tests.
type BatchOpts struct {
	Flows     int
	PinIP     netip.Addr // connect only to this edge
	ExcludeIP netip.Addr // connect to every edge but this one
	SourceIP  string
	LocalPort int // fixed local port; flows then run one after another
	Retest    string
	Backup    bool // over the second line: a refusal does not mark the target
}

// connectTimeout is how long to try each of a name's n addresses: they share
// 10 seconds, as Go's own dialer shares a timeout, but none gets less than 2.
// One address that does not answer must leave time for the next.
func connectTimeout(n int) time.Duration {
	return max(2*time.Second, 10*time.Second/time.Duration(n))
}

// plainClient makes small uninstrumented requests (tokens, redirects,
// validation) over one IP family. It resolves names through e.DNS, so these
// requests stay off the addresses reserved for the second line.
func (e *Env) plainClient(family string) *http.Client {
	return &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := e.DNS.Lookup(ctx, host, family)
				if err == nil && len(ips) == 0 {
					err = fmt.Errorf("no such host %s (%s)", host, family)
				}
				if err != nil {
					return nil, err
				}
				d := &net.Dialer{Timeout: connectTimeout(len(ips))}
				var c net.Conn
				for _, ip := range ips {
					if c, err = d.DialContext(ctx, network(family), net.JoinHostPort(ip.String(), port)); err == nil {
						return c, nil
					}
				}
				return nil, err
			},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ghcrToken fetches an anonymous pull token for the repository in a
// https://ghcr.io/v2/<repo>/blobs/<digest> URL.
func (e *Env) ghcrToken(ctx context.Context, c *http.Client, u *url.URL) (string, error) {
	repo, _, ok := strings.Cut(strings.TrimPrefix(u.Path, "/v2/"), "/blobs/")
	if !ok {
		return "", fmt.Errorf("ghcr_anonymous needs a /v2/<repo>/blobs/<digest> URL")
	}
	tu := fmt.Sprintf("https://%s/token?service=%s&scope=repository:%s:pull", u.Host, u.Host, repo)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, tu, nil)
	req.Header.Set("User-Agent", e.UserAgent())
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", &StatusError{resp.StatusCode, "token request"}
	}
	var tok struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil || tok.Token == "" {
		return "", fmt.Errorf("no token in ghcr response")
	}
	return tok.Token, nil
}

// StatusError is an unexpected HTTP status from a target.
type StatusError struct {
	Code int
	What string
}

func (s *StatusError) Error() string { return fmt.Sprintf("%s: HTTP %d", s.What, s.Code) }

// resolveURL follows authentication and redirects to the URL that actually
// serves the object, so each flow is a single connection to the CDN edge.
func (e *Env) resolveURL(ctx context.Context, t *config.Target, family string) (string, http.Header, error) {
	u, err := url.Parse(t.URL)
	if err != nil {
		return "", nil, err
	}
	c := e.plainClient(family)
	hdr := http.Header{}
	if t.Auth == "ghcr_anonymous" {
		tok, err := e.ghcrToken(ctx, c, u)
		if err != nil {
			return "", nil, err
		}
		hdr.Set("Authorization", "Bearer "+tok)
	}
	if t.Kind == config.KindUpload {
		return u.String(), hdr, nil // never replay a POST to discover redirects
	}
	for range 5 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		req.Header = hdr.Clone()
		req.Header.Set("User-Agent", e.UserAgent())
		req.Header.Set("Range", "bytes=0-0")
		resp, err := c.Do(req)
		if err != nil {
			return "", nil, err
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode < 300 || resp.StatusCode >= 400 {
			if resp.StatusCode >= 400 {
				return "", nil, &StatusError{resp.StatusCode, "resolving " + u.Host}
			}
			return u.String(), hdr, nil
		}
		next, err := u.Parse(resp.Header.Get("Location"))
		if err != nil {
			return "", nil, err
		}
		if next.Host != u.Host {
			hdr = http.Header{} // credentials stay with the host that issued them
		}
		u = next
	}
	return "", nil, fmt.Errorf("too many redirects")
}

type prepared struct {
	url string
	hdr http.Header
	ips []netip.Addr
	obs []record.Obs
}

// setupError is a failure of the requests that prepare a batch, with the
// error kind it is recorded under.
type setupError struct {
	kind string
	err  error
}

func (s *setupError) Error() string { return s.err.Error() }
func (s *setupError) Unwrap() error { return s.err }

// setupKind is the error kind of a failed preparing request. Those requests
// are not instrumented, so the kind comes from the error alone.
func setupKind(err error) string {
	var (
		se   *StatusError
		dns  *net.DNSError
		na   *NoAddressError
		rsv  *ReservedError
		op   *net.OpError
		cert *tls.CertificateVerificationError
		rec  tls.RecordHeaderError
		al   tls.AlertError
	)
	switch {
	case errors.As(err, &se):
		return record.ErrHTTP
	case errors.As(err, &dns), errors.As(err, &na), errors.As(err, &rsv):
		return record.ErrDNS
	case errors.As(err, &cert), errors.As(err, &rec), errors.As(err, &al):
		return record.ErrTLS
	case errors.As(err, &op) && op.Op == "dial":
		return record.ErrConnect
	}
	return record.ErrSetup
}

func (e *Env) prepare(ctx context.Context, t *config.Target, family string) (*prepared, error) {
	final, hdr, err := e.resolveURL(ctx, t, family)
	if err != nil {
		return nil, &setupError{setupKind(err), err}
	}
	u, _ := url.Parse(final)
	ips, obs, err := e.DNS.Probe(ctx, t.Name, u.Hostname(), family)
	if err == nil && len(ips) == 0 {
		err = errors.New("the lookup returned no address")
	}
	if err != nil {
		return nil, &setupError{record.ErrDNS, fmt.Errorf("resolving %s (%s): %w", u.Hostname(), family, err)}
	}
	return &prepared{final, hdr, ips, obs}, nil
}

// failedBatch records a batch that could not even be prepared, so an outage
// of DNS or the token endpoint is still visible. Its one record is marked
// record.StageSetup and carries the kind of error the preparing requests
// met: no measured connection opened, so it is not a failed connect.
func (e *Env) failedBatch(t *config.Target, family, probeName, retest string, err error) *Batch {
	now := time.Now()
	kind := record.ErrSetup
	var su *setupError
	if errors.As(err, &su) {
		kind = su.kind
	}
	c := &record.Conn{TS: now, Probe: probeName, Batch: e.NewBatchID(), Target: t.Name,
		Group: t.Group, Family: family, Direction: "download", Stage: record.StageSetup, ErrKind: kind, Err: err.Error(),
		Retest: retest}
	if t.Kind == config.KindUpload {
		c.Direction = "upload"
	}
	b := &Batch{ID: c.Batch, Target: t, Family: family, Start: now, Conns: []*record.Conn{c},
		Series: map[*record.Conn][]tcpinfo.Sample{}, SetupErr: err.Error()}
	var se *StatusError
	if errors.As(err, &se) && backOffStatus(se.Code) {
		b.Refused = se.Code
		e.backOff(t, se.Code)
	}
	b.Stats = classify.Batch(b.Conns, e.Cfg.Classify)
	return b
}

// backOffStatus reports whether a target answering code is asking us to
// stop: rate limiting or a block.
func backOffStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusForbidden
}

func (e *Env) backOff(t *config.Target, code int) {
	e.Budget.Refuse(t.Name, code)
	e.Log.Warn("target refused the probe; skipping it for the rest of this run", "target", t.Name, "status", code)
}

// spanMbps is the combined rate of the flows over the time from the first
// transfer starting to the last one ending, and that time; the time is 0
// when no flow moved data. The rate is never below the fastest flow's own:
// while that flow ran, the line carried at least that much.
func spanMbps(results []*FlowResult) (float64, time.Duration) {
	var (
		first, last time.Time
		bytes       int64
		fastest     float64
	)
	for _, r := range results {
		fastest = max(fastest, r.Rec.GoodputMbps)
		if r.Rec.Bytes <= 0 || r.XferStart.IsZero() {
			continue
		}
		if first.IsZero() || r.XferStart.Before(first) {
			first = r.XferStart
		}
		if r.End.After(last) {
			last = r.End
		}
		bytes += r.Rec.Bytes
	}
	span := last.Sub(first)
	if first.IsZero() || span <= 0 {
		return 0, 0
	}
	return max(fastest, float64(bytes)*8/span.Seconds()/1e6), span
}

// finish records a batch's connections and classifies them. concurrent says
// the flows ran at the same time, so their rates add up on the line.
func (e *Env) finish(ctx context.Context, b *Batch, results []*FlowResult, concurrent bool) *Batch {
	var load float64 // what the batch put on the line at its peak
	if concurrent {
		avg, span := spanMbps(results)
		if span > time.Second {
			// Long enough for the sampled series to find the busiest second.
			// Sampling every 100 ms can still undershoot it, and the peak is
			// never below the average.
			var (
				flows []tcpinfo.Flow
				t0    time.Time
			)
			for _, r := range results {
				if !r.Start.IsZero() && (t0.IsZero() || r.Start.Before(t0)) {
					t0 = r.Start
				}
			}
			for _, r := range results {
				if !r.Start.IsZero() {
					flows = append(flows, tcpinfo.Flow{OffsetMs: float64(r.Start.Sub(t0).Microseconds()) / 1000, Series: r.Series})
				}
			}
			if v, ok := tcpinfo.PeakMbps(flows, results[0].Rec.Direction == "upload"); ok {
				avg = max(avg, v)
			}
		}
		// Shorter than a second: the exact transfer times beat the samples.
		b.TotalMbps, load = avg, avg
	} else {
		for _, r := range results {
			load = max(load, r.Rec.GoodputMbps)
		}
	}
	capacity := e.WANCapacityMbps
	if capacity == 0 && len(results) > 0 && results[0].Rec.Direction == "download" {
		capacity = e.DownLine.For(b.Target.Name)
	}
	var self *float64
	// Both describe the main line. The backup line's speed is not known, so
	// whether a batch filled it is not either.
	if capacity > 0 && !b.Backup {
		self = new(load / capacity)
	}
	for _, r := range results {
		r.Rec.SelfLoad = self
		if r.Rec.Direction == "upload" {
			r.Rec.Baseline = e.UpBaseline
		}
		if ip, err := netip.ParseAddrPort(r.Rec.Remote); err == nil {
			r.Rec.ASN = e.ASN.Lookup(ctx, ip.Addr().Unmap())
		}
		if b.Refused == 0 && backOffStatus(r.Status) {
			b.Refused = r.Status
		}
		b.Conns = append(b.Conns, r.Rec)
		b.Series[r.Rec] = r.Series
	}
	if b.Refused != 0 && !b.Backup {
		e.backOff(b.Target, b.Refused) // once per batch, not once per flow
	}
	b.Stats = classify.Batch(b.Conns, e.Cfg.Classify)
	return b
}

// RunParallel runs one http_parallel batch for one IP family: N connections,
// each a Range request for the first bytes of the object, spread across the
// resolved edge IPs.
func (e *Env) RunParallel(ctx context.Context, t *config.Target, family string, o BatchOpts) *Batch {
	p, err := e.prepare(ctx, t, family)
	if err != nil {
		return e.failedBatch(t, family, config.KindHTTPParallel, o.Retest, err)
	}
	ips := p.ips
	switch {
	case o.PinIP.IsValid():
		ips = []netip.Addr{o.PinIP}
	case o.ExcludeIP.IsValid():
		var rest []netip.Addr
		for _, ip := range ips {
			if ip != o.ExcludeIP {
				rest = append(rest, ip)
			}
		}
		if len(rest) == 0 {
			return nil // the CDN has no other edge to compare against
		}
		ips = rest
	}
	flows := t.Flows
	if o.Flows > 0 {
		flows = o.Flows
	}
	b := &Batch{ID: e.NewBatchID(), Target: t, Family: family, Start: time.Now(),
		Series: map[*record.Conn][]tcpinfo.Sample{}, Obs: p.obs, Backup: o.Backup}
	results := make([]*FlowResult, flows)
	run := func(i int) {
		results[i] = e.RunFlow(ctx, FlowSpec{
			Probe: config.KindHTTPParallel, Batch: b.ID, Target: t, Index: i, Family: family, URL: p.url, Header: p.hdr,
			IP: ips[i%len(ips)], Dial: DialOpts{SourceIP: o.SourceIP, LocalPort: o.LocalPort},
			Timeout: t.Timeout.D(), Range: int64(t.Range), Retest: o.Retest, TSOverlay: b.Start,
		})
	}
	if o.LocalPort != 0 {
		for i := range flows { // one port, so one connection at a time
			if i > 0 {
				time.Sleep(time.Second) // let the previous connection's state clear
			}
			run(i)
			if backOffStatus(results[i].Status) || ctx.Err() != nil {
				// Refused: the target is asking us to stop, and here there
				// is still a next request to hold back.
				results = results[:i+1]
				break
			}
		}
	} else {
		var wg sync.WaitGroup
		for i := range flows {
			wg.Go(func() { run(i) })
		}
		wg.Wait()
	}
	return e.finish(ctx, b, results, o.LocalPort == 0)
}

// RunLong holds one rate-capped connection open for the target's duration,
// to catch episodes that begin mid-transfer.
func (e *Env) RunLong(ctx context.Context, t *config.Target, family string) *Batch {
	p, err := e.prepare(ctx, t, family)
	if err != nil {
		return e.failedBatch(t, family, config.KindHTTPLong, "", err)
	}
	b := &Batch{ID: e.NewBatchID(), Target: t, Family: family, Start: time.Now(),
		Series: map[*record.Conn][]tcpinfo.Sample{}, Obs: p.obs}
	r := e.RunFlow(ctx, FlowSpec{Probe: config.KindHTTPLong, Batch: b.ID, Target: t, Family: family, URL: p.url,
		Header: p.hdr, IP: p.ips[0], Timeout: t.Duration.D(), HoldFor: true, RateMbps: t.RateMbps})
	return e.finish(ctx, b, []*FlowResult{r}, true)
}

// RunUpload POSTs the target's size to an upload sink and records
// sender-side statistics for the upstream direction.
func (e *Env) RunUpload(ctx context.Context, t *config.Target, family string) *Batch {
	return e.runUploads(ctx, t, family, BatchOpts{Flows: 1})
}

// runUploads runs o.Flows uploads one after another, to o.PinIP when set.
func (e *Env) runUploads(ctx context.Context, t *config.Target, family string, o BatchOpts) *Batch {
	p, err := e.prepare(ctx, t, family)
	if err != nil {
		return e.failedBatch(t, family, config.KindUpload, o.Retest, err)
	}
	ip := p.ips[0]
	if o.PinIP.IsValid() {
		ip = o.PinIP
	}
	b := &Batch{ID: e.NewBatchID(), Target: t, Family: family, Start: time.Now(),
		Series: map[*record.Conn][]tcpinfo.Sample{}, Obs: p.obs}
	var results []*FlowResult
	for i := range o.Flows {
		r := e.RunFlow(ctx, FlowSpec{Probe: config.KindUpload, Batch: b.ID, Target: t, Index: i, Family: family, URL: p.url,
			Header: p.hdr, IP: ip, Timeout: t.Timeout.D(), Upload: int64(t.Size), Retest: o.Retest, TSOverlay: b.Start})
		results = append(results, r)
		if backOffStatus(r.Status) || ctx.Err() != nil {
			break
		}
	}
	return e.finish(ctx, b, results, o.Flows == 1)
}

// ErrUnsuitable means the target answered but cannot serve as a probe object.
type ErrUnsuitable struct{ Msg string }

func (e *ErrUnsuitable) Error() string { return e.Msg }

// ErrNoFamily means the host has no route or the name no address for an IP
// family; that family is skipped rather than reported as a fault.
type ErrNoFamily struct{ Err error }

func (e *ErrNoFamily) Error() string { return e.Err.Error() }

func noFamily(err error) bool {
	var na *NoAddressError
	if errors.As(err, &na) {
		return true
	}
	s := err.Error()
	for _, m := range []string{"no such host", "network is unreachable", "no route to host",
		"no suitable address", "cannot assign requested address", "is not an ipv"} {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// Validate checks one target over one family at start-up: it must resolve,
// and download targets must serve a 1 MiB Range request.
func (e *Env) Validate(ctx context.Context, t *config.Target, family string) error {
	wrap := func(err error) error {
		var rsv *ReservedError
		if errors.As(err, &rsv) {
			return &ErrUnsuitable{rsv.Error()}
		}
		if noFamily(err) {
			return &ErrNoFamily{err}
		}
		return err
	}
	switch t.Kind {
	case config.KindNDT7:
		return nil
	case config.KindICMP, config.KindTCPConnect:
		host := t.Addr
		if h, _, err := net.SplitHostPort(t.Addr); err == nil {
			host = h
		}
		ips, err := e.DNS.Lookup(ctx, host, family)
		if err == nil && len(ips) == 0 {
			err = fmt.Errorf("no such host %s (%s)", host, family)
		}
		if err != nil {
			return wrap(err)
		}
		if t.Kind == config.KindTCPConnect {
			if err := dialCheck(ctx, ips[0], portOf(t.Addr), family); err != nil {
				return wrap(err)
			}
		}
		return nil
	}
	final, hdr, err := e.resolveURL(ctx, t, family)
	if err != nil {
		return wrap(err)
	}
	if t.Kind == config.KindUpload {
		// resolveURL sends nothing for an upload, so connect once to learn
		// whether this family has a route; otherwise a family the host
		// cannot use would fail every scheduled upload.
		u, _ := url.Parse(final)
		ips, err := e.DNS.Lookup(ctx, u.Hostname(), family)
		if err == nil && len(ips) == 0 {
			err = fmt.Errorf("no such host %s (%s)", u.Hostname(), family)
		}
		if err == nil {
			err = dialCheck(ctx, ips[0], urlPort(u), family)
		}
		if err != nil {
			return wrap(err)
		}
		return nil
	}
	if t.Kind == config.KindHTTPShort {
		return nil // resolving it was a request like the ones it will make
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, final, nil)
	req.Header = hdr
	req.Header.Set("User-Agent", e.UserAgent())
	req.Header.Set("Range", "bytes=0-1048575")
	resp, err := e.plainClient(family).Do(req)
	if err != nil {
		return wrap(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		// A refusal or a server error, not a statement about Range support.
		return &StatusError{resp.StatusCode, "pre-flight transfer from " + req.URL.Host}
	}
	// A server that ignores Range is still usable when the URL itself bounds
	// the object to about the configured size (speed.cloudflare.com/__down).
	bounded := resp.StatusCode == http.StatusOK && resp.ContentLength >= 1<<20 &&
		resp.ContentLength <= int64(t.Range)*3/2 && t.Kind == config.KindHTTPParallel
	if resp.StatusCode != http.StatusPartialContent && !bounded {
		return &ErrUnsuitable{fmt.Sprintf("no Range support: HTTP %d for a Range request", resp.StatusCode)}
	}
	// One MiB is read here, but each connection of a batch asks for the whole
	// configured range: the object has to be that long.
	if total, ok := rangeTotal(resp.Header.Get("Content-Range")); ok && t.Kind == config.KindHTTPParallel && total < int64(t.Range) {
		return &ErrUnsuitable{fmt.Sprintf("object too small: it has %s, and each connection asks for the first %s", megabytes(total), megabytes(int64(t.Range)))}
	}
	// Read only the first MiB: a bounded object sends all of itself.
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	e.Budget.Add(n)
	if err != nil {
		// A transfer that stalls or breaks here may be the very fault we are
		// here to observe, not a property of the object.
		return wrap(fmt.Errorf("reading the 1 MiB range after %d bytes: %w", n, err))
	}
	if n != 1<<20 {
		return &ErrUnsuitable{fmt.Sprintf("object too small: got %d bytes of a 1 MiB range", n)}
	}
	return nil
}

// megabytes writes a byte count the way the final screen does.
func megabytes(n int64) string { return fmt.Sprintf("%.1f MB", float64(n)/1e6) }

// rangeTotal is the object's full length from a Content-Range header
// ("bytes 0-1048575/52428800"); not ok when the header is absent or the
// server does not say ("bytes 0-1048575/*").
func rangeTotal(h string) (int64, bool) {
	_, total, ok := strings.Cut(h, "/")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(total), 10, 64)
	return n, err == nil && n >= 0
}

// dialCheck opens and closes one TCP connection over family.
func dialCheck(ctx context.Context, ip netip.Addr, port uint16, family string) error {
	c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network(family),
		netip.AddrPortFrom(ip, port).String())
	if err != nil {
		return err
	}
	return c.Close()
}

// urlPort is the TCP port of an http or https URL.
func urlPort(u *url.URL) uint16 {
	if p := u.Port(); p != "" {
		n, _ := net.LookupPort("tcp", p)
		return uint16(n)
	}
	if u.Scheme == "http" {
		return 80
	}
	return 443
}

func portOf(hostport string) uint16 {
	_, p, _ := net.SplitHostPort(hostport)
	n, _ := net.LookupPort("tcp", p)
	return uint16(n)
}
