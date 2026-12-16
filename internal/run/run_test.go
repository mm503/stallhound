package run

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/probe"
)

// server answers "Range: bytes=0-N" with N+1 zero bytes. When stallFirst
// is set, the first request for exactly 2 MiB sends 64 KiB and then hangs:
// the motivating stuck connection in miniature. Validation asks for 1 MiB,
// so it never hangs.
func server(t *testing.T, stallFirst bool) *httptest.Server {
	t.Helper()
	var stalled atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		end := 1<<20 - 1
		if v, ok := strings.CutPrefix(r.Header.Get("Range"), "bytes=0-"); ok {
			end, _ = strconv.Atoi(v)
		}
		n := end + 1
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", end, n))
		w.Header().Set("Content-Length", strconv.Itoa(n))
		w.WriteHeader(http.StatusPartialContent)
		if stallFirst && n == 2<<20 && stalled.CompareAndSwap(false, true) {
			w.Write(make([]byte, 64<<10))
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-time.After(20 * time.Second):
			}
			return
		}
		w.Write(make([]byte, n))
	}))
	t.Cleanup(srv.Close)
	return srv
}

type events struct {
	mu  sync.Mutex
	got []Event
}

func (e *events) Event(ev Event) { e.mu.Lock(); e.got = append(e.got, ev); e.mu.Unlock() }

func runner(t *testing.T, cdn, ctl *httptest.Server) (*Runner, Plan) {
	t.Helper()
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
builtin_targets: false
asn_lookup: off
targets:
  - {name: cdn, group: cdn, kind: http_parallel, url: %q, range: 2MiB, timeout: 3s, families: [ipv4]}
  - {name: ctl, group: control, kind: http_parallel, url: %q, range: 2MiB, timeout: 3s, families: [ipv4]}
`, cdn.URL, ctl.URL)))
	if err != nil {
		t.Fatal(err)
	}
	o := DefaultOptions()
	p, err := MakePlan(cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	env := probe.NewEnv(cfg, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	return &Runner{Cfg: cfg, Env: env, CapErr: "not in tests", Opts: o, Sink: &events{}}, p
}

func TestRunClean(t *testing.T) {
	r, p := runner(t, server(t, false), server(t, false))
	// This test checks the run's plumbing, not stall detection
	// (TestRunStuckConnection does that with the real thresholds). A
	// loopback flow takes milliseconds, so a scheduler pause of 2 s on a
	// busy CI runner reads as a stalled or crawling connection; on GitHub's
	// Linux runner it once did. Failures, resets and loss still count.
	r.Cfg.Classify.StallSeconds = 3600
	r.Cfg.Classify.CrawlFraction = 1e-9
	r.Cfg.Classify.SlowFraction = 1e-9
	rep := r.Run(context.Background(), p)
	if rep.Result.Fault() {
		t.Fatalf("clean run gave %+v", rep.Result.Verdicts)
	}
	if len(rep.Batches) != 2 || len(rep.Retests) != 0 {
		t.Errorf("%d batches, %d re-tests; want 2 and 0", len(rep.Batches), len(rep.Retests))
	}
	skipped := fmt.Sprint(rep.Skipped)
	for _, want := range []string{"packet capture", "ping", "traceroute"} {
		if !strings.Contains(skipped, want) {
			t.Errorf("skipped = %s, want %s listed", skipped, want)
		}
	}
	if rep.Bytes < 4*(2<<20) {
		t.Errorf("moved %d bytes; expected at least the two batches", rep.Bytes)
	}
}

func TestRunStuckConnection(t *testing.T) {
	r, p := runner(t, server(t, true), server(t, false))
	rep := r.Run(context.Background(), p)
	if !rep.Result.Fault() {
		t.Fatal("a stalled connection gave no verdict")
	}
	if v := rep.Result.Verdicts[0]; v.Groups[0] != "cdn" {
		t.Errorf("verdict for %v, want cdn", v.Groups)
	}
	if len(rep.Retests) == 0 || rep.Retests[0].Kind != "edge_pin" {
		t.Errorf("re-tests = %+v, want follow-ups to run", rep.Retests)
	}
	done := 0
	for _, ev := range r.Sink.(*events).got {
		if _, ok := ev.(BatchDone); ok {
			done++
		}
	}
	if done != len(rep.Batches) {
		t.Errorf("%d BatchDone events for %d batches", done, len(rep.Batches))
	}
	// The first re-test waits until the target's last batch is at least
	// 15 s old, the same spacing as repeats.
	var first, retest time.Time
	for _, b := range rep.Batches {
		if b.Target.Name != "cdn" {
			continue
		}
		if b.Conns[0].Retest == "" {
			first = b.Start
		} else if retest.IsZero() {
			retest = b.Start
		}
	}
	if gap := retest.Sub(first); gap < 15*time.Second {
		t.Errorf("first re-test started %s after the batch; want at least 15s", gap)
	}
}

// A batch cut short by Ctrl-C says nothing about the path.
func TestInterruptedBatchIsDropped(t *testing.T) {
	r, p := runner(t, server(t, true), server(t, false))
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(1500*time.Millisecond, cancel)
	rep := r.Run(ctx, p)
	if !rep.Interrupted || rep.Result.Fault() {
		t.Errorf("interrupted = %v, fault = %v; want true, false", rep.Interrupted, rep.Result.Fault())
	}
	if len(rep.Batches) != 0 {
		t.Errorf("%d batches recorded; want the cut batch dropped", len(rep.Batches))
	}
}

// refusing answers 1 MiB validation requests, serves the first allow 2 MiB
// requests (the very first of them stalls when stallFirst is set), and
// refuses every later one with 429. It counts the refusals.
func refusing(t *testing.T, allow int32, stallFirst bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var seen, refused atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := 1 << 20
		if r.Header.Get("Range") == "bytes=0-2097151" {
			n = 2 << 20
			k := seen.Add(1)
			if k > allow {
				refused.Add(1)
				http.Error(w, "slow down", http.StatusTooManyRequests)
				return
			}
			if stallFirst && k == 1 {
				w.Header().Set("Content-Length", strconv.Itoa(n))
				w.WriteHeader(http.StatusPartialContent)
				w.Write(make([]byte, 64<<10))
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
				case <-time.After(20 * time.Second):
				}
				return
			}
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", n-1, n))
		w.Header().Set("Content-Length", strconv.Itoa(n))
		w.WriteHeader(http.StatusPartialContent)
		w.Write(make([]byte, n))
	}))
	t.Cleanup(srv.Close)
	return srv, &refused
}

func shortFollowUpGap(t *testing.T) {
	old := followUpGap
	followUpGap = 0
	t.Cleanup(func() { followUpGap = old })
}

// A batch the target refused with 429 or 403 says nothing about the path:
// it is reported but not assessed, the target is not probed again, and the
// run does not wait out --every for it.
func TestRefusedBatchIsNotAssessed(t *testing.T) {
	cdn, refused := refusing(t, 0, false)
	r, p := runner(t, cdn, server(t, false))
	p.Downloads = p.Downloads[:1] // cdn only, so nothing else waits out --every
	r.Opts.Repeat, r.Opts.Every = 3, time.Minute
	rep := r.Run(context.Background(), p)
	if rep.Result.Fault() {
		t.Errorf("a refused batch gave a verdict: %+v", rep.Result.Verdicts)
	}
	if n := refused.Load(); n != 8 {
		t.Errorf("%d refused requests; want one batch of 8, then the target skipped", n)
	}
	if rep.Elapsed > 30*time.Second {
		t.Errorf("run took %s; a refused target must not be waited for", rep.Elapsed)
	}
	if len(rep.Batches) != 1 || rep.Batches[0].Refused != 429 {
		t.Errorf("batches = %d; want the refused batch recorded", len(rep.Batches))
	}
	done := 0
	for _, ev := range r.Sink.(*events).got {
		if _, ok := ev.(BatchDone); ok {
			done++
		}
	}
	if done != 1 {
		t.Errorf("%d BatchDone events; want the refused batch shown", done)
	}
	n := 0
	for _, s := range rep.Notes {
		if strings.Contains(s, "cdn refused") {
			n++
			if !strings.Contains(s, "HTTP 429") {
				t.Errorf("note %q does not give the status", s)
			}
		}
	}
	if n != 1 {
		t.Errorf("notes = %q; want the refusal mentioned once", rep.Notes)
	}
}

// A re-test the target refused says nothing about the path, so it must not
// confirm the fault.
func TestRefusedRetestIsDropped(t *testing.T) {
	shortFollowUpGap(t)
	cdn, refused := refusing(t, 8, true)
	r, p := runner(t, cdn, server(t, false))
	rep := r.Run(context.Background(), p)
	if refused.Load() == 0 {
		t.Fatal("no re-test was refused; the test does not test anything")
	}
	if !rep.Result.Fault() {
		t.Fatal("the stalled connection gave no verdict")
	}
	for _, rt := range rep.Retests {
		if rt.Target == "cdn" {
			t.Errorf("refused re-test kept: %+v", rt)
		}
	}
	if ev := strings.Join(rep.Result.Verdicts[0].Evidence, "\n"); !strings.Contains(ev, "not repeated on the same target") {
		t.Errorf("evidence = %q; a refused re-test must not count as a reproduction", ev)
	} else if !strings.Contains(ev, "cdn answered HTTP 429 later in this run") {
		t.Errorf("evidence = %q; it does not say that the target was limiting requests", ev)
	}
}

// When no download batch runs, the connect checks still run, after the
// downloads.
func TestConnectsRunWithoutDownloads(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "broken", http.StatusInternalServerError)
	}))
	t.Cleanup(bad.Close)
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
builtin_targets: false
asn_lookup: off
targets:
  - {name: cdn, group: cdn, kind: http_parallel, url: %q, range: 2MiB, timeout: 3s, families: [ipv4]}
  - {name: conn, kind: tcp_connect, addr: %q, tls: false, families: [ipv4]}
`, bad.URL, bad.Listener.Addr().String())))
	if err != nil {
		t.Fatal(err)
	}
	o := DefaultOptions()
	p, err := MakePlan(cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	env := probe.NewEnv(cfg, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	r := &Runner{Cfg: cfg, Env: env, CapErr: "not in tests", Opts: o, Sink: &events{}}
	rep := r.Run(context.Background(), p)
	if len(rep.Batches) != 0 {
		t.Fatalf("%d batches; want the download dropped in validation", len(rep.Batches))
	}
	if len(rep.Connects) != 1 || !rep.Connects[0].Complete {
		t.Errorf("connects = %+v; want the connect check run", rep.Connects)
	}
}

// A transfer that breaks during the pre-flight check may be the very fault
// the run is here to find, so the target is kept and probed. A target that
// answers 404 cannot be probed at all and is skipped.
func TestValidationKeepsNetworkErrors(t *testing.T) {
	whole := server(t, false).Config.Handler
	breaks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") == "bytes=0-1048575" {
			w.Header().Set("Content-Range", "bytes 0-1048575/2097152")
			w.Header().Set("Content-Length", strconv.Itoa(1<<20))
			w.WriteHeader(http.StatusPartialContent)
			w.Write(make([]byte, 300_000)) // short of Content-Length: the server drops the connection
			return
		}
		whole.ServeHTTP(w, r)
	}))
	t.Cleanup(breaks.Close)
	missing := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(missing.Close)
	r, p := runner(t, breaks, missing)
	rep := r.Run(context.Background(), p)
	var probed []string
	for _, b := range rep.Batches {
		probed = append(probed, b.Target.Name)
	}
	if strings.Join(probed, ",") != "cdn" {
		t.Errorf("batches for %v; want cdn kept and ctl skipped", probed)
	}
	if notes := strings.Join(rep.Notes, "\n"); !strings.Contains(notes, "cdn (IPv4) failed its pre-flight check") ||
		!strings.Contains(notes, "probing it anyway") {
		t.Errorf("notes = %q; want the failed pre-flight check of cdn mentioned", rep.Notes)
	}
	if s := fmt.Sprint(rep.Skipped); !strings.Contains(s, "ctl (IPv4)") || !strings.Contains(s, "404") {
		t.Errorf("skipped = %s; want ctl listed with its 404", s)
	}
}

// A connect check in a family its host has no address in is skipped with a
// note, not run as a failed connect that would read as a fault.
func TestConnectWithoutAddressIsSkipped(t *testing.T) {
	srv := server(t, false)
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
builtin_targets: false
asn_lookup: off
targets:
  - {name: cdn, group: cdn, kind: http_parallel, url: %q, range: 2MiB, timeout: 3s, families: [ipv4]}
  - {name: conn, kind: tcp_connect, addr: %q, tls: false, families: [ipv4, ipv6]}
`, srv.URL, srv.Listener.Addr().String())))
	if err != nil {
		t.Fatal(err)
	}
	o := DefaultOptions()
	p, err := MakePlan(cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	env := probe.NewEnv(cfg, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	r := &Runner{Cfg: cfg, Env: env, CapErr: "not in tests", Opts: o, Sink: &events{}}
	rep := r.Run(context.Background(), p)
	if len(rep.Connects) != 1 || rep.Connects[0].Family != "ipv4" || !rep.Connects[0].Complete {
		for _, c := range rep.Connects {
			t.Logf("connect %s: complete %v, err %q", c.Family, c.Complete, c.Err)
		}
		t.Errorf("%d connects; want only the IPv4 one, complete", len(rep.Connects))
	}
	if !strings.Contains(strings.Join(rep.Notes, "\n"), "conn has no IPv6 address") {
		t.Errorf("notes = %q; want the missing IPv6 address mentioned", rep.Notes)
	}
}

// A connection reset mid-transfer is a trigger for follow-ups, as stalls
// and crawls are.
func TestResetTriggersFollowUps(t *testing.T) {
	shortFollowUpGap(t)
	whole := server(t, false).Config.Handler
	var reset atomic.Bool
	resets := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") == "bytes=0-2097151" && reset.CompareAndSwap(false, true) {
			w.Header().Set("Content-Length", strconv.Itoa(2<<20))
			w.WriteHeader(http.StatusPartialContent)
			w.Write(make([]byte, 64<<10))
			w.(http.Flusher).Flush()
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.(*net.TCPConn).SetLinger(0) // close with a RST
			conn.Close()
			return
		}
		whole.ServeHTTP(w, r)
	}))
	t.Cleanup(resets.Close)
	r, p := runner(t, resets, server(t, false))
	rep := r.Run(context.Background(), p)
	classes := map[string]int{}
	for _, b := range rep.Batches {
		for _, c := range b.Conns {
			if c.Retest == "" {
				classes[c.Class]++
			}
		}
	}
	if classes["reset"] != 1 {
		t.Fatalf("classes = %v; want one reset connection", classes)
	}
	if len(rep.Retests) == 0 {
		t.Error("no follow-up ran for the reset connection")
	}
}

// After the re-tests, the follow-up pings the server the bad connection
// went to: the run's other pings go to fixed hosts and say nothing about it.
func TestFollowUpPingsTheAffectedServer(t *testing.T) {
	privs := probe.DetectPrivileges()
	if !privs.ICMP {
		t.Skipf("ICMP not permitted for this user here: %s", privs.ICMPWhy)
	}
	shortFollowUpGap(t)
	old := serverPingWindow
	serverPingWindow = 3 * time.Second // 15 echoes: the evidence needs 10
	t.Cleanup(func() { serverPingWindow = old })
	r, p := runner(t, server(t, true), server(t, false))
	r.Privs.ICMP = true
	rep := r.Run(context.Background(), p)
	if len(rep.ServerPings) != 1 {
		t.Fatalf("server pings = %+v, want one for the stalled target", rep.ServerPings)
	}
	sp := rep.ServerPings[0]
	if sp.Target != "cdn" || sp.Group != "cdn" || sp.Addr != "127.0.0.1" || sp.Sent < 10 || sp.Recv != sp.Sent || sp.RTTMs == nil {
		t.Errorf("server ping = %+v, want every echo to 127.0.0.1 answered", sp)
	}
	if ev := strings.Join(rep.Result.Verdicts[0].Evidence, "\n"); !strings.Contains(ev, "pings to cdn's server 127.0.0.1 were clean: 0.0% lost") {
		t.Errorf("verdict does not use the server ping: %v", rep.Result.Verdicts[0].Evidence)
	}
}

// A target that refuses the pre-flight request is skipped with a reason
// that says what happened: nothing failed to resolve.
func TestPreflightRefusalIsExplained(t *testing.T) {
	no := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	t.Cleanup(no.Close)
	r, p := runner(t, no, server(t, false))
	rep := r.Run(context.Background(), p)
	var why string
	for _, s := range rep.Skipped {
		if strings.HasPrefix(s.What, "cdn") {
			why = s.Why
		}
	}
	if !strings.Contains(why, "answered HTTP 429") || !strings.Contains(why, "wait before you test it again") || strings.Contains(why, "resolving") {
		t.Errorf("skip reason = %q; want the refusal named and explained", why)
	}
}
