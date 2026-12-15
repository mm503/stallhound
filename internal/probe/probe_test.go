package probe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

func testEnv(t *testing.T, targets string) *Env {
	t.Helper()
	cfg, err := config.Parse([]byte("asn_lookup: off\nbuiltin_targets: false\ntargets:\n" + targets))
	if err != nil {
		t.Fatal(err)
	}
	e := NewEnv(cfg, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	return e
}

// One of eight parallel downloads stalls mid-transfer; its siblings finish.
// This is the motivating incident in miniature (v0.1 acceptance).
func TestParallelBatchCatchesStuckConnection(t *testing.T) {
	blob := bytes.Repeat([]byte{0xa5}, 4<<20)
	var transfers atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "stallhound/test" {
			t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
		}
		if r.Header.Get("Range") != "bytes=0-0" && transfers.Add(1) == 3 {
			// The stuck one: some data, a 3 s hole, then the rest.
			w.Header().Set("Content-Range", "bytes 0-2097151/4194304")
			w.Header().Set("Content-Length", "2097152")
			w.WriteHeader(http.StatusPartialContent)
			w.Write(blob[:200_000])
			w.(http.Flusher).Flush()
			time.Sleep(3 * time.Second)
			w.Write(blob[200_000 : 2<<20])
			return
		}
		// Pace the healthy transfers so their goodput is set here and not by
		// scheduler noise: unpaced, a loopback transfer takes a few ms and a
		// sibling delayed on a busy CI runner reads as slow.
		http.ServeContent(pacedWriter{w}, r, "blob", time.Time{}, bytes.NewReader(blob))
	}))
	defer srv.Close()

	e := testEnv(t, "  - {name: local, group: fastly, kind: http_parallel, url: \""+srv.URL+"/blob\", range: 2MiB, timeout: 10s, families: [ipv4]}\n")
	tgt := e.Cfg.Target("local")
	if err := e.Validate(context.Background(), tgt, "ipv4"); err != nil {
		t.Fatalf("validate: %v", err)
	}
	b := e.RunParallel(context.Background(), tgt, "ipv4", BatchOpts{})
	if len(b.Conns) != 8 {
		t.Fatalf("%d connections, want 8", len(b.Conns))
	}
	stalled := 0
	ports := map[string]bool{}
	for _, c := range b.Conns {
		_, port, _ := net.SplitHostPort(c.Local)
		ports[port] = true
		if port < "47000" || port > "47999" {
			t.Errorf("local port %s outside the probe range", port)
		}
		switch c.Class {
		case record.ClassStalled:
			stalled++
			if c.LongestStallMs < 2500 || c.LongestStallMs > 4000 {
				t.Errorf("stall = %.0f ms, want about 3000", c.LongestStallMs)
			}
			if !c.Complete || c.Bytes != 2<<20 {
				t.Errorf("stuck connection: complete=%v bytes=%d", c.Complete, c.Bytes)
			}
			if len(b.Series[c]) < 25 {
				t.Errorf("only %d TCP_INFO samples for a 3 s connection", len(b.Series[c]))
			}
		case record.ClassOK:
			if c.Bytes != 2<<20 || c.ConnectMs == nil || c.TTFBMs == nil || c.BatchMedianMbps == 0 {
				t.Errorf("healthy sibling incomplete: %+v", c)
			}
		default:
			t.Errorf("unexpected class %s (%s %s)", c.Class, c.ErrKind, c.Err)
		}
	}
	if stalled != 1 {
		t.Errorf("%d stalled connections, want exactly 1", stalled)
	}
	if len(ports) != 8 {
		t.Errorf("connections shared local ports: %v", ports)
	}
	if e.Budget.Used() < 16<<20 {
		t.Errorf("budget counted %d bytes for 16 MiB of transfers", e.Budget.Used())
	}
}

// pacedWriter sleeps after each write. io.Copy writes in 32 KiB chunks, so
// a 2 MiB response takes about 64 x 4 ms.
type pacedWriter struct{ http.ResponseWriter }

func (p pacedWriter) Write(b []byte) (int, error) {
	n, err := p.ResponseWriter.Write(b)
	time.Sleep(4 * time.Millisecond)
	return n, err
}

func TestFailureKinds(t *testing.T) {
	// A server that accepts the request and never answers.
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") == "bytes=0-0" {
			w.WriteHeader(http.StatusPartialContent)
			return
		}
		<-r.Context().Done()
	}))
	defer hang.Close()
	// A server that asks us to go away.
	limited := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer limited.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()

	e := testEnv(t, strings.Join([]string{
		"  - {name: hang, kind: http_parallel, url: \"" + hang.URL + "\", flows: 2, timeout: 1s, families: [ipv4]}",
		"  - {name: limited, kind: http_parallel, url: \"" + limited.URL + "\", flows: 2, families: [ipv4]}",
		"  - {name: dead, kind: tcp_connect, addr: \"" + dead + "\", families: [ipv4]}",
		"  - {name: alive, kind: tcp_connect, addr: \"" + strings.TrimPrefix(hang.URL, "http://") + "\", families: [ipv4]}",
	}, "\n")+"\n")
	ctx := context.Background()

	b := e.RunParallel(ctx, e.Cfg.Target("hang"), "ipv4", BatchOpts{})
	for _, c := range b.Conns {
		if c.Class != record.ClassFailed || c.ErrKind != record.ErrTTFB || c.ConnectMs == nil {
			t.Errorf("hung server: class %s, kind %s; want failed with no first byte on an established connection", c.Class, c.ErrKind)
		}
	}
	if b.Refused != 0 {
		t.Errorf("hung server: batch marked refused (%d)", b.Refused)
	}
	b = e.RunParallel(ctx, e.Cfg.Target("limited"), "ipv4", BatchOpts{})
	if b.Conns[0].Class != record.ClassFailed {
		t.Errorf("429: class %s", b.Conns[0].Class)
	}
	if b.Refused != http.StatusTooManyRequests {
		t.Errorf("429: batch Refused = %d, want 429 so it is kept out of diagnosis", b.Refused)
	}
	if code, ok := e.Budget.Refused("limited"); !ok || code != http.StatusTooManyRequests {
		t.Errorf("a 429 must mark the target refused for the run: %d, %v", code, ok)
	}
	if c := e.RunConnect(ctx, e.Cfg.Target("dead"), "ipv4"); c.Class != record.ClassFailed || c.ErrKind != record.ErrConnect {
		t.Errorf("refused connect: class %s kind %s", c.Class, c.ErrKind)
	}
	if c := e.RunConnect(ctx, e.Cfg.Target("alive"), "ipv4"); c.Class != record.ClassOK || c.ConnectMs == nil {
		t.Errorf("connect to a live port: %+v", c)
	}
}

func TestValidateDownload(t *testing.T) {
	big := bytes.Repeat([]byte{0x5a}, 20<<20)
	// Ignores Range and sends the whole object, which its URL bounds to
	// 20 MiB, as speed.cloudflare.com/__down does.
	bounded := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "20971520")
		w.Write(big)
	}))
	defer bounded.Close()
	// Honours Range but holds the transfer after 300 KB.
	stalls := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Range", "bytes 0-1048575/52428800")
		w.Header().Set("Content-Length", "1048576")
		w.WriteHeader(http.StatusPartialContent)
		if r.Header.Get("Range") == "bytes=0-0" {
			return
		}
		w.Write(big[:300_000])
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer stalls.Close()
	// A genuinely small object.
	small := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "small", time.Time{}, bytes.NewReader(big[:577_152]))
	}))
	defer small.Close()

	e := testEnv(t, strings.Join([]string{
		"  - {name: bounded, kind: http_parallel, url: \"" + bounded.URL + "\", range: 20MiB, families: [ipv4]}",
		"  - {name: stalls, kind: http_parallel, url: \"" + stalls.URL + "\", families: [ipv4]}",
		"  - {name: small, kind: http_parallel, url: \"" + small.URL + "\", families: [ipv4]}",
	}, "\n")+"\n")
	if err := e.Validate(context.Background(), e.Cfg.Target("bounded"), "ipv4"); err != nil {
		t.Errorf("bounded object: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var un *ErrUnsuitable
	err := e.Validate(ctx, e.Cfg.Target("stalls"), "ipv4")
	if err == nil || errors.As(err, &un) {
		t.Errorf("stalled transfer: err = %v; want a network error, not an unsuitable object", err)
	}
	if err := e.Validate(context.Background(), e.Cfg.Target("small"), "ipv4"); !errors.As(err, &un) {
		t.Errorf("small object: err = %v; want unsuitable", err)
	}
}

func TestValidateUploadConnects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()
	e := testEnv(t, "  - {name: up, kind: upload, url: \""+srv.URL+"\", families: [ipv4]}\n"+
		"  - {name: down, kind: upload, url: \"http://"+dead+"/\", families: [ipv4]}\n")
	if err := e.Validate(context.Background(), e.Cfg.Target("up"), "ipv4"); err != nil {
		t.Errorf("live sink: %v", err)
	}
	if err := e.Validate(context.Background(), e.Cfg.Target("down"), "ipv4"); err == nil {
		t.Error("an upload sink that refuses connections passed validation: the family is never checked")
	}
}

func TestSelfLoad(t *testing.T) {
	blob := bytes.Repeat([]byte{0x3c}, 1<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "blob", time.Time{}, bytes.NewReader(blob))
	}))
	defer srv.Close()
	e := testEnv(t, "  - {name: local, kind: http_parallel, url: \""+srv.URL+"\", range: 1MiB, flows: 4, families: [ipv4]}\n")
	tgt := e.Cfg.Target("local")

	b := e.RunParallel(context.Background(), tgt, "ipv4", BatchOpts{})
	if c := b.Conns[0]; c.SelfLoad != nil {
		t.Errorf("capacity unknown, yet self-load = %v", *c.SelfLoad)
	}

	if b.TotalMbps <= 0 {
		t.Fatalf("batch total = %.1f Mbps, want the measured combined rate", b.TotalMbps)
	}

	e.WANCapacityMbps = 1000
	b = e.RunParallel(context.Background(), tgt, "ipv4", BatchOpts{})
	for _, c := range b.Conns {
		if c.SelfLoad == nil || *c.SelfLoad != b.TotalMbps/1000 {
			t.Fatalf("self-load = %v, want the batch total %.1f Mbps over 1000 Mbps", c.SelfLoad, b.TotalMbps)
		}
	}

	// No capacity configured: the fastest other target stands in for it.
	e.WANCapacityMbps = 0
	e.DownLine = LineEstimate{"local": 1, "other": 2000}
	b = e.RunParallel(context.Background(), tgt, "ipv4", BatchOpts{})
	if c := b.Conns[0]; c.SelfLoad == nil || *c.SelfLoad != b.TotalMbps/2000 {
		t.Errorf("self-load = %v, want the batch total %.1f Mbps over the other target's 2000 Mbps", c.SelfLoad, b.TotalMbps)
	}
	e.DownLine = LineEstimate{"local": 1}
	b = e.RunParallel(context.Background(), tgt, "ipv4", BatchOpts{})
	if c := b.Conns[0]; c.SelfLoad != nil {
		t.Errorf("only the target's own batches were seen, yet self-load = %v", *c.SelfLoad)
	}
}

func TestLineEstimateIgnoresTheTargetItself(t *testing.T) {
	l := LineEstimate{"a": 1900, "b": 1600, "c": 200}
	if got := l.For("a"); got != 1600 {
		t.Errorf("for a: %v, want 1600, the fastest other target", got)
	}
	if got := l.For("b"); got != 1900 {
		t.Errorf("for b: %v, want 1900", got)
	}
	if got := (LineEstimate{"a": 1900}).For("a"); got != 0 {
		t.Errorf("only a itself: %v, want 0 (unknown)", got)
	}
}

func TestNoAddressError(t *testing.T) {
	err := fmt.Errorf("resolving: %w", &NoAddressError{Host: "github.com", Family: "ipv6",
		Err: &net.DNSError{Err: "no such host", Name: "github.com", IsNotFound: true}})
	if want := "github.com has no IPv6 address (no AAAA record; it does resolve over IPv4)"; !strings.Contains(err.Error(), want) {
		t.Errorf("message = %q", err)
	}
	if !noFamily(err) {
		t.Error("a name with no address in the family must skip the family, not fail the target")
	}
}

func TestUpload(t *testing.T) {
	var got atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		got.Store(n)
	}))
	defer srv.Close()
	e := testEnv(t, "  - {name: up, kind: upload, url: \""+srv.URL+"\", size: 3MiB, families: [ipv4]}\n")
	b := e.RunUpload(context.Background(), e.Cfg.Target("up"), "ipv4")
	c := b.Conns[0]
	if got.Load() != 3<<20 || c.Direction != "upload" || c.Class != record.ClassOK || !c.Complete || c.Bytes != 3<<20 {
		t.Errorf("upload: server got %d; record %+v", got.Load(), c)
	}
}

func TestBudget(t *testing.T) {
	b := NewBudget()
	b.Add(3)
	b.Add(4)
	if b.Used() != 7 {
		t.Errorf("used = %d, want 7", b.Used())
	}
	if _, ok := b.Refused("a"); ok {
		t.Fatal("fresh budget has a refusal")
	}
	b.Refuse("a", 429)
	b.Refuse("a", 403)
	if code, ok := b.Refused("a"); !ok || code != 429 {
		t.Errorf("refused = %d, %v; want 429, true", code, ok)
	}
}

func TestSpanMbpsUsesExactTransferTimes(t *testing.T) {
	t0 := time.Unix(100, 0)
	flow := func(startMs, endMs int, bytes int64) *FlowResult {
		return &FlowResult{Rec: &record.Conn{Bytes: bytes},
			XferStart: t0.Add(time.Duration(startMs) * time.Millisecond), End: t0.Add(time.Duration(endMs) * time.Millisecond)}
	}
	// Four flows of 5 MB moving together for 100-120 ms: 20 MB in 120 ms.
	rs := []*FlowResult{flow(0, 100, 5e6), flow(5, 110, 5e6), flow(10, 120, 5e6), flow(2, 105, 5e6)}
	got, span := spanMbps(rs)
	if span != 120*time.Millisecond || math.Abs(got-20e6*8/0.12/1e6) > 1e-6 {
		t.Errorf("span %v, rate %.1f Mbps; want 120 ms and %.1f", span, got, 20e6*8/0.12/1e6)
	}
	// A flow that never started a transfer is left out.
	rs = append(rs, &FlowResult{Rec: &record.Conn{}})
	if _, span := spanMbps(rs); span != 120*time.Millisecond {
		t.Errorf("span %v with an empty flow, want 120 ms", span)
	}
	// Flows that barely overlapped: the line carried at least the fastest
	// one while it ran, more than the average over the whole span.
	stagger := []*FlowResult{flow(0, 80, 5e6), flow(150, 230, 5e6), flow(300, 380, 5e6)}
	for _, r := range stagger {
		r.Rec.GoodputMbps = 500
	}
	if got, _ := spanMbps(stagger); got != 500 {
		t.Errorf("staggered flows: %.1f Mbps, want the fastest flow's 500", got)
	}
	if _, span := spanMbps([]*FlowResult{{Rec: &record.Conn{}}}); span != 0 {
		t.Errorf("no transfer, span %v; want 0", span)
	}
}
