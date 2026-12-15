package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/tcpinfo"
)

// FlowSpec describes one instrumented HTTP transfer on its own connection.
type FlowSpec struct {
	Probe     string
	Batch     string
	Target    *config.Target
	Index     int // position in the batch, from 0
	Family    string
	URL       string
	Header    http.Header
	IP        netip.Addr // edge IP to connect to
	Dial      DialOpts
	Timeout   time.Duration
	Range     int64   // download: request the first Range bytes (0 = whole object)
	Upload    int64   // upload: POST this many bytes
	HoldFor   bool    // reaching the timeout is success (http_long)
	RateMbps  float64 // download rate cap
	Retest    string
	TSOverlay time.Time // batch start, so siblings share a timestamp
}

// FlowResult is a finished flow: its record, unclassified, and its series.
type FlowResult struct {
	Rec    *record.Conn
	Series []tcpinfo.Sample
	Status int
	// Start is when the connection was dialled: the zero point of Series.
	// XferStart is when the transfer began (the first response byte for a
	// download) and End when the flow finished. All are zero when no
	// connection opened.
	Start, XferStart, End time.Time
}

type zeroReader struct{ n atomic.Int64 }

func (z *zeroReader) Read(p []byte) (int, error) {
	clear(p)
	z.n.Add(int64(len(p)))
	return len(p), nil
}

func ms(d time.Duration) *float64 { return new(float64(d.Microseconds()) / 1000) }

// RunFlow performs one transfer and returns its record. It never returns
// nil: failures are recorded on the connection record.
func (e *Env) RunFlow(ctx context.Context, s FlowSpec) *FlowResult {
	start := time.Now()
	dir := "download"
	if s.Upload > 0 {
		dir = "upload"
	}
	ts := s.TSOverlay
	if ts.IsZero() {
		ts = start
	}
	rec := &record.Conn{TS: ts, Probe: s.Probe, Batch: s.Batch, Target: s.Target.Name,
		Group: s.Target.Group, Family: s.Family, Direction: dir, Retest: s.Retest}
	res := &FlowResult{Rec: rec}

	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	var (
		mu                        sync.Mutex
		pc                        *Conn
		tlsStart, tlsDone, tFirst time.Time
		tlsErr                    error
	)
	dopts := s.Dial
	dopts.Family = s.Family
	dopts.Timeout = min(s.Timeout, 10*time.Second)
	if dopts.LocalPort != 0 {
		dopts.Timeout = 4 * time.Second // room for two SYN retransmissions
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ap, err := netip.ParseAddrPort(net.JoinHostPort(s.IP.String(), port))
			if err != nil {
				return nil, err
			}
			c, err := e.Dial(ctx, ap, dopts)
			if err != nil {
				return nil, err
			}
			mu.Lock()
			pc = c
			mu.Unlock()
			if e.Watch != nil {
				want := s.Range
				if s.Upload > 0 {
					want = s.Upload
				}
				e.Watch(FlowStart{Batch: s.Batch, Target: s.Target.Name, Group: s.Target.Group, Family: s.Family,
					Index: s.Index, Want: want, Retest: s.Retest, Conn: c})
			}
			return c, nil
		},
		DisableKeepAlives:   true,
		DisableCompression:  true,
		TLSHandshakeTimeout: dopts.Timeout,
		// HTTP/1.1 only: one request, one TCP connection, one flow.
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	defer tr.CloseIdleConnections()
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() { mu.Lock(); tlsStart = time.Now(); mu.Unlock() },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			mu.Lock()
			tlsDone, tlsErr = time.Now(), err
			mu.Unlock()
		},
		GotFirstResponseByte: func() { mu.Lock(); tFirst = time.Now(); mu.Unlock() },
	}

	method, body := http.MethodGet, io.Reader(nil)
	zr := &zeroReader{}
	if s.Upload > 0 {
		method, body = http.MethodPost, io.LimitReader(zr, s.Upload)
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), method, s.URL, body)
	if err != nil {
		rec.ErrKind, rec.Err, rec.Class = record.ErrHTTP, err.Error(), record.ClassFailed
		return res
	}
	for k, v := range s.Header {
		req.Header[k] = v
	}
	req.Header.Set("User-Agent", e.UserAgent())
	if s.Upload > 0 {
		req.ContentLength = s.Upload
		req.Header.Set("Content-Type", "application/octet-stream")
	} else if s.Range > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", s.Range-1))
	}
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	var bodyBytes int64
	resp, err := client.Do(req)
	if err == nil {
		res.Status = resp.StatusCode
		switch {
		case resp.StatusCode >= 300:
			rec.ErrKind, rec.Err = record.ErrHTTP, "HTTP "+resp.Status
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		case s.Upload > 0:
			io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			rec.Complete = true
		default:
			bodyBytes, err = readBody(ctx, resp.Body, s)
			want := resp.ContentLength
			switch {
			case err == nil:
				rec.Complete = true
			case s.HoldFor && ctx.Err() != nil:
				rec.Complete = true
			case ctx.Err() != nil:
				rec.ErrKind, rec.Err = record.ErrTimeout, fmt.Sprintf("incomplete after %s: %d of %d bytes", s.Timeout, bodyBytes, want)
			default:
				rec.ErrKind, rec.Err = record.ErrReset, err.Error()
			}
		}
		resp.Body.Close()
	} else {
		mu.Lock()
		established := pc != nil
		inTLS := !tlsStart.IsZero() && (tlsDone.IsZero() || tlsErr != nil)
		mu.Unlock()
		rec.Err = err.Error()
		var tlsAlert tls.AlertError
		var certErr *tls.CertificateVerificationError
		switch {
		case !established:
			rec.ErrKind = record.ErrConnect
		case inTLS || errors.As(err, &tlsAlert) || errors.As(err, &certErr):
			rec.ErrKind = record.ErrTLS
		case isReset(err) || errors.Is(err, io.ErrUnexpectedEOF):
			rec.ErrKind = record.ErrReset
		case s.Upload > 0 && ctx.Err() != nil && zr.n.Load() > 0:
			rec.ErrKind = record.ErrTimeout // still uploading at the deadline
		default:
			rec.ErrKind = record.ErrTTFB // established, request sent, nothing came back
		}
	}
	end := time.Now()
	tr.CloseIdleConnections()

	mu.Lock()
	conn := pc
	mu.Unlock()
	rec.DurationMs = *ms(end.Sub(start))
	if conn == nil {
		return res
	}
	conn.WaitClosed(500 * time.Millisecond)
	res.Series, res.Start = conn.Series(), conn.DialStart
	m := tcpinfo.Derive(res.Series, s.Upload > 0)

	rec.Local = conn.LocalAddr().String()
	rec.Remote = conn.RemoteAddr().String()
	rec.ConnectMs = ms(conn.ConnectDur)
	if !tlsDone.IsZero() && tlsErr == nil {
		rec.TLSMs = ms(tlsDone.Sub(tlsStart))
	}
	xferStart := conn.DialStart.Add(conn.ConnectDur)
	if !tlsDone.IsZero() {
		xferStart = tlsDone
	}
	if !tFirst.IsZero() {
		rec.TTFBMs = ms(tFirst.Sub(start))
		if s.Upload == 0 {
			xferStart = tFirst
		}
	}
	rec.Bytes = bodyBytes
	res.XferStart, res.End = xferStart, end
	if s.Upload > 0 {
		rec.Bytes = min(zr.n.Load(), s.Upload)
		if _, ok := lastField(res.Series, tcpinfo.BytesAcked); ok {
			rec.Bytes = min(int64(m.ProgressBytes), s.Upload)
		}
	}
	if d := end.Sub(xferStart).Seconds(); d > 0 {
		rec.GoodputMbps = float64(rec.Bytes) * 8 / max(d, 0.001) / 1e6
	}
	rec.MedianMbps, rec.Min1sMbps = m.MedianMbps, m.Min1sMbps
	rec.Stalls, rec.LongestStallMs = m.Stalls, m.LongestStallMs
	rec.OOORatio, rec.UploadLoss, rec.WindowStuck = m.OOORatio, m.UploadLoss, m.WindowStuck
	rec.RcvSpaceMax, rec.RTTMs, rec.MinRTTMs, rec.QueueP95Ms = m.RcvSpaceMax, m.RTTMs, m.MinRTTMs, m.QueueP95Ms
	rec.RcvMSS, rec.SndMSS, rec.PMTU, rec.TotalRetrans = m.RcvMSS, m.SndMSS, m.PMTU, m.TotalRetrans
	if s.Upload == 0 {
		rec.UploadLoss = nil // a download sends almost nothing; the ratio is noise
	}
	if s.RateMbps > 0 {
		// A capped reader stalls the sender on purpose; the receive window
		// is expected to sit still.
		rec.WindowStuck = false
	}
	e.Budget.Add(int64(conn.rx.Load() + conn.tx.Load()))
	return res
}

func lastField(series []tcpinfo.Sample, f tcpinfo.Field) (uint64, bool) {
	if len(series) == 0 {
		return 0, false
	}
	return series[len(series)-1].Get(f)
}

// readBody drains the response, pacing reads when a rate cap is set.
func readBody(ctx context.Context, r io.Reader, s FlowSpec) (int64, error) {
	buf := make([]byte, 256<<10)
	var total int64
	t0 := time.Now()
	for {
		n, err := r.Read(buf)
		total += int64(n)
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
		if s.RateMbps > 0 {
			ahead := time.Duration(float64(total)*8/(s.RateMbps*1e6)*float64(time.Second)) - time.Since(t0)
			if ahead > 0 {
				select {
				case <-time.After(ahead):
				case <-ctx.Done():
					return total, ctx.Err()
				}
			}
		}
	}
}
