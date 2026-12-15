package run

import (
	"context"
	"fmt"
	"io"
	"log/slog"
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
}

// A batch the target refused with 429 or 403 says nothing about the path:
// it is reported but not assessed, and the target is not probed again.
func TestRefusedBatchIsNotAssessed(t *testing.T) {
	var hits atomic.Int32
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") == "bytes=0-2097151" {
			hits.Add(1)
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Range", "bytes 0-1048575/1048576")
		w.Header().Set("Content-Length", "1048576")
		w.WriteHeader(http.StatusPartialContent)
		w.Write(make([]byte, 1<<20))
	}))
	t.Cleanup(cdn.Close)
	r, p := runner(t, cdn, server(t, false))
	r.Opts.Repeat, r.Opts.Every = 2, 10*time.Millisecond // Validate is bypassed: keep the test short
	rep := r.Run(context.Background(), p)
	if rep.Result.Fault() {
		t.Errorf("a refused batch gave a verdict: %+v", rep.Result.Verdicts)
	}
	if n := hits.Load(); n != 8 {
		t.Errorf("%d refused requests; want one batch of 8, then the target skipped", n)
	}
	if notes := strings.Join(rep.Notes, "\n"); !strings.Contains(notes, "HTTP 429") {
		t.Errorf("notes = %q, want the refusal mentioned", notes)
	}
}
