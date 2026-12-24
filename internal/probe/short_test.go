package probe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// shortEnv has one http_short target at link. Its pace is far above what
// the config allows, so the tests are quick.
func shortEnv(t *testing.T, link string, requests int) (*Env, *config.Target) {
	t.Helper()
	e := testEnv(t, fmt.Sprintf("  - {name: s, group: g, kind: http_short, url: %q, families: [ipv4]}\n", link))
	c := *e.Cfg.Target("s")
	c.Requests, c.Flows, c.Rate, c.Timeout = requests, 1, 200, config.Duration(2*time.Second)
	return e, &c
}

// The requests of a batch are open at the same time, the batches start a
// batch's share of the rate apart, and the slow batches are counted too.
func TestShortSendsParallelBatches(t *testing.T) {
	var mu sync.Mutex
	var at []time.Time
	open, most := 0, 0
	srv := page(t, func(n int32, _ http.ResponseWriter) bool {
		if n == 1 { // the preparing request
			return false
		}
		mu.Lock()
		at = append(at, time.Now())
		open++
		most = max(most, open)
		mu.Unlock()
		wait := 60 * time.Millisecond
		if n == 3 || n == 4 || n == 13 { // two in the first batch, one in the third
			wait = 400 * time.Millisecond
		}
		time.Sleep(wait)
		mu.Lock()
		open--
		mu.Unlock()
		return false
	})
	e, tg := shortEnv(t, srv.URL, 18)
	tg.Flows, tg.Rate = 5, 10 // a batch every 500 ms, the last one of 3
	res, err := e.RunShort(context.Background(), tg, "ipv4", nil, nil)
	if err != nil || len(res.Lines) != 1 {
		t.Fatalf("result = %+v, %v", res, err)
	}
	if s := res.Lines[0]; s.Sent != 18 || s.Slow != 3 || s.Batches != 4 || s.SlowBatches != 2 {
		t.Errorf("result = %+v; want 18 sent, 3 slow, in 2 of 4 batches", s)
	}
	if len(at) != 18 {
		t.Fatalf("%d requests, want 18", len(at))
	}
	if most != 5 {
		t.Errorf("at most %d requests were open at once, want 5", most)
	}
	for i := 5; i < len(at); i += 5 {
		if gap := at[i].Sub(at[i-1]); gap < 250*time.Millisecond {
			t.Errorf("batch %d started %s after the one before it, want about 500 ms", i/5, gap)
		}
	}
}

// Progress has the counts so far, and per batch how far its slowest answer was
// over the median; a batch without an answer has no time, not 0.
func TestShortProgressTellsEachBatch(t *testing.T) {
	srv := page(t, func(n int32, w http.ResponseWriter) bool {
		switch {
		case n == 8: // in the second batch of 5, after the preparing request
			time.Sleep(400 * time.Millisecond)
		case n > 11: // the third batch
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
			return true
		}
		return false
	})
	e, tg := shortEnv(t, srv.URL, 15)
	tg.Flows, tg.Rate = 5, 50
	var mu sync.Mutex
	var first, last ShortProgress
	_, err := e.RunShort(context.Background(), tg, "ipv4", nil, func(p ShortProgress) {
		mu.Lock()
		defer mu.Unlock()
		if p.Line.Sent == 1 {
			first = p
		}
		if p.Line.Sent > last.Line.Sent {
			last = p
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if b := first.Batches; len(b) != 3 || b[0].Done != 1 || b[0].OverMs == nil || b[1].Done != 0 || b[1].OverMs != nil {
		t.Errorf("after one answer: %+v, want one answer in the first of 3 batches", b)
	}
	if last.Line.Sent != 15 || last.Total != 15 || last.Line.Slow != 6 || last.Line.Failed != 5 || last.Line.SlowBatches != 2 {
		t.Errorf("at the end: %+v; want 6 slow, 5 of them failed, in 2 batches", last.Line)
	}
	b := last.Batches
	if len(b) != 3 || b[0].OverMs == nil || *b[0].OverMs >= record.ShortSlowMs || b[1].OverMs == nil || *b[1].OverMs < 300 || b[2].Failed != 5 || b[2].OverMs != nil {
		t.Errorf("batches at the end: %+v; want a normal, a slow and a failed one", b)
	}
}

// Whole batches take turns between the lines.
func TestShortBatchesAlternateBetweenLines(t *testing.T) {
	const a, b = "203.0.113.7", "198.51.100.9"
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		i := int(n.Add(1)) - 1
		// The preparing request and the line proof's two, then batches of 4.
		if i == 2 || i > 2 && (i-3)/4%2 == 1 {
			io.WriteString(w, "ip="+b+"\n")
			return
		}
		io.WriteString(w, "ip="+a+"\n")
	}))
	t.Cleanup(srv.Close)
	e, tg := shortEnv(t, srv.URL, 12)
	tg.Flows, tg.Rate = 4, 40
	backup := &Backup{Server: netip.MustParseAddr("127.0.0.1"), TraceURL: srv.URL}
	res, err := e.RunShort(context.Background(), tg, "ipv4", backup, nil)
	if err != nil || len(res.Lines) != 2 || res.Lines[1].Line != record.LineProven {
		t.Fatalf("result = %+v, %v; want two lines, proven", res, err)
	}
	for _, l := range res.Lines {
		if l.Sent != 12 || l.Batches != 3 || l.SlowBatches != 0 {
			t.Errorf("line = %+v, want 12 requests in 3 batches", l)
		}
	}
}

// page serves a small page; nth handles the nth connection itself when it
// returns true. The first request is the one that prepares the check.
func page(t *testing.T, nth func(n int32, w http.ResponseWriter) bool) *httptest.Server {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if nth == nil || !nth(n.Add(1), w) {
			io.WriteString(w, "h=example\nip=192.0.2.7\n")
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestShortCountsSlowRequests(t *testing.T) {
	srv := page(t, func(n int32, w http.ResponseWriter) bool {
		switch n {
		case 10, 20, 30:
			time.Sleep(400 * time.Millisecond)
		case 15: // the connection ends without an answer
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
			return true
		}
		return false
	})
	e, tg := shortEnv(t, srv.URL, 40)
	watched := false
	e.Watch = func(FlowStart) { watched = true }
	var calls, last atomic.Int32
	res, err := e.RunShort(context.Background(), tg, "ipv4", nil, func(p ShortProgress) {
		calls.Add(1)
		if p.Line.Sent == p.Total && !p.Line.Backup {
			last.Add(1)
		}
	})
	if err != nil || len(res.Lines) != 1 {
		t.Fatalf("result = %+v, %v", res, err)
	}
	s := res.Lines[0]
	if s.Sent != 40 || s.Slow != 4 || s.Failed != 1 || s.Backup || s.Host != "127.0.0.1" {
		t.Errorf("result = %+v; want 40 sent, 4 slow of which 1 failed", s)
	}
	if s.MedianMs == nil || s.SlowestMs == nil || *s.MedianMs <= 0 || *s.MedianMs > 150 || *s.SlowestMs < 400 {
		t.Errorf("median %v ms, slowest %v ms", s.MedianMs, s.SlowestMs)
	}
	if calls.Load() != 40 || last.Load() != 1 {
		t.Errorf("progress told %d times, %d of them as the last", calls.Load(), last.Load())
	}
	if watched {
		t.Error("the live view got a row for a short request")
	}
}

// A line that is slow but steady has no slow requests.
func TestShortSteadyDelayIsNotSlow(t *testing.T) {
	srv := page(t, func(int32, http.ResponseWriter) bool { time.Sleep(250 * time.Millisecond); return false })
	e, tg := shortEnv(t, srv.URL, 20)
	res, err := e.RunShort(context.Background(), tg, "ipv4", nil, nil)
	if err != nil || res.Lines[0].Slow != 0 || res.Lines[0].MedianMs == nil || *res.Lines[0].MedianMs < 250 {
		t.Errorf("result = %+v, %v; want none slow", res, err)
	}
}

func TestShortStopsAtARefusal(t *testing.T) {
	var asked atomic.Int32
	srv := page(t, func(n int32, w http.ResponseWriter) bool {
		asked.Store(n)
		if n > 5 {
			w.WriteHeader(http.StatusTooManyRequests)
		}
		return n > 5
	})
	e, tg := shortEnv(t, srv.URL, 200)
	res, err := e.RunShort(context.Background(), tg, "ipv4", nil, nil)
	if err != nil || res.Refused != http.StatusTooManyRequests || len(res.Lines) != 0 {
		t.Fatalf("result = %+v, %v; want a refusal and no result", res, err)
	}
	if asked.Load() > 50 {
		t.Errorf("%d requests were made; want the check to stop soon after the refusal", asked.Load())
	}
}

func TestShortCutShortHasNoResult(t *testing.T) {
	e, tg := shortEnv(t, page(t, nil).URL, 200)
	ctx, cancel := context.WithCancel(context.Background())
	res, err := e.RunShort(ctx, tg, "ipv4", nil, func(p ShortProgress) {
		if p.Line.Sent == 5 {
			cancel()
		}
	})
	if res != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("result = %+v, %v; want none", res, err)
	}
}

func TestShortNeedsAPortPerRequest(t *testing.T) {
	e, tg := shortEnv(t, page(t, nil).URL, 200)
	e.Cfg.Capture.PortHi = e.Cfg.Capture.PortLo + 198 // 199 ports
	res, err := e.RunShort(context.Background(), tg, "ipv4", nil, nil)
	if res != nil || err == nil || !strings.Contains(err.Error(), "capture.port_range has 199") {
		t.Errorf("result = %+v, %v; want the port range named", res, err)
	}
}

// When no request got its answer there is no median: the times are nil, not 0.
func TestShortNoAnswerHasNoTimes(t *testing.T) {
	srv := page(t, func(n int32, w http.ResponseWriter) bool {
		if n == 1 { // the preparing request
			return false
		}
		c, _, _ := w.(http.Hijacker).Hijack()
		c.Close()
		return true
	})
	e, tg := shortEnv(t, srv.URL, 10)
	res, err := e.RunShort(context.Background(), tg, "ipv4", nil, nil)
	if err != nil || len(res.Lines) != 1 {
		t.Fatalf("result = %+v, %v", res, err)
	}
	if s := res.Lines[0]; s.Sent != 10 || s.Failed != 10 || s.MedianMs != nil || s.SlowestMs != nil {
		t.Errorf("result = %+v; want 10 failed and no times", s)
	}
}

func TestCompareLines(t *testing.T) {
	line := func(own, silent bool, addrs ...string) *shortLine {
		l := &shortLine{own: own, silent: silent, seen: map[netip.Addr]bool{}}
		for _, a := range addrs {
			l.seen[netip.MustParseAddr(a)] = true
		}
		return l
	}
	const a, a2, b = "203.0.113.7", "203.0.113.8", "198.51.100.9"
	for name, c := range map[string]struct {
		main, backup *shortLine
		want         string
	}{
		"two lines":                      {line(false, false, a), line(false, false, b), record.LineProven},
		"a provider with two addresses":  {line(false, false, a, a2), line(false, false, b), record.LineProven},
		"one line":                       {line(false, false, a), line(false, false, a), record.LineSame},
		"changed during the check":       {line(false, false, a), line(false, false, b, a), record.LineSame},
		"the page reports no address":    {line(false, true), line(false, true), record.LineUnproven},
		"no answers over the backup":     {line(false, false, a), line(false, false), record.LineUnproven},
		"nothing translates the address": {line(true, false, a), line(true, false, a), record.LineUnproven},
	} {
		if got := compareLines(c.main, c.backup); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// twoLines serves the check over both lines from one loopback server, which
// tells them apart by turns: the lines take turns, 40 ms apart. The first
// requests are the preparing one and the line proof's two; then nth handles
// each, told whether it is the backup line's.
func twoLines(t *testing.T, requests int, proof [2]string, nth func(i int, backup bool, w http.ResponseWriter)) (*Env, *config.Target, *Backup) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch i := int(n.Add(1)) - 1; i {
		case 0:
			io.WriteString(w, "ip="+proof[0]+"\n")
		case 1, 2:
			io.WriteString(w, "ip="+proof[i-1]+"\n")
		default:
			nth((i-3)/2, (i-3)%2 == 1, w)
		}
	}))
	t.Cleanup(srv.Close)
	e, tg := shortEnv(t, srv.URL, requests)
	tg.Rate = 25
	return e, tg, &Backup{Server: netip.MustParseAddr("127.0.0.1"), TraceURL: srv.URL}
}

func TestShortOverBothLines(t *testing.T) {
	const a, b = "203.0.113.7", "198.51.100.9"
	e, tg, backup := twoLines(t, 20, [2]string{a, b}, func(i int, second bool, w http.ResponseWriter) {
		if second {
			io.WriteString(w, "ip="+b+"\n")
			return
		}
		if i%5 == 0 {
			time.Sleep(300 * time.Millisecond)
		}
		io.WriteString(w, "ip="+a+"\n")
	})
	var log bytes.Buffer
	e.Log = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	res, err := e.RunShort(context.Background(), tg, "ipv4", backup, nil)
	if err != nil || len(res.Lines) != 2 || res.BackupDropped != "" {
		t.Fatalf("result = %+v, %v; want two lines", res, err)
	}
	m, s := res.Lines[0], res.Lines[1]
	if m.Backup || m.Sent != 20 || m.Slow != 4 || m.Server != "" {
		t.Errorf("main line = %+v, want 4 of 20 slow", m)
	}
	if !s.Backup || s.Sent != 20 || s.Slow != 0 || s.Line != record.LineProven || s.Server != "127.0.0.1" {
		t.Errorf("backup line = %+v, want none slow, proven, and the server address it used", s)
	}
	// People share the output: it must not hold their public addresses.
	if all := fmt.Sprintf("%+v %s", res, log.String()); strings.Contains(all, a) || strings.Contains(all, b) {
		t.Errorf("a public address is in the result or the log: %s", all)
	}
}

// A first proof that showed nothing saw no line before the check, so replies
// that then share an address are not a change of lines.
func TestShortBackupOnOneLineAfterAFailedProof(t *testing.T) {
	srv := page(t, func(n int32, w http.ResponseWriter) bool {
		if n == 2 { // the line proof's first request
			w.WriteHeader(http.StatusInternalServerError)
		}
		return n == 2
	})
	e, tg := shortEnv(t, srv.URL, 10)
	backup := &Backup{Server: netip.MustParseAddr("127.0.0.1"), TraceURL: srv.URL}
	res, err := e.RunShort(context.Background(), tg, "ipv4", backup, nil)
	if err != nil || len(res.Lines) != 1 || res.BackupDropped != sameLine {
		t.Fatalf("result = %+v, %v; want the main line only, and %q", res, err, sameLine)
	}
}

func TestShortBackupIsDropped(t *testing.T) {
	const a, b = "203.0.113.7", "198.51.100.9"
	for name, c := range map[string]struct {
		proof  [2]string
		backup func(i int, w http.ResponseWriter)
		why    string
	}{
		"same line from the start": {[2]string{a, a}, nil, "both tests would use the same line"},
		"router changes lines": {[2]string{a, b}, func(i int, w http.ResponseWriter) {
			io.WriteString(w, "ip="+map[bool]string{true: b, false: a}[i < 5]+"\n")
		}, "the router changed lines during the check"},
		"refused": {[2]string{a, b}, func(i int, w http.ResponseWriter) {
			w.WriteHeader(http.StatusForbidden)
		}, "the server refused a request with HTTP 403"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, tg, backup := twoLines(t, 10, c.proof, func(i int, second bool, w http.ResponseWriter) {
				// After a refusal only the main line asks, so turns no longer
				// tell the lines apart.
				if second && c.backup != nil && (i == 0 || name != "refused") {
					c.backup(i, w)
					return
				}
				io.WriteString(w, "ip="+a+"\n")
			})
			res, err := e.RunShort(context.Background(), tg, "ipv4", backup, nil)
			if err != nil || len(res.Lines) != 1 || res.Refused != 0 || !strings.Contains(res.BackupDropped, c.why) {
				t.Fatalf("result = %+v, %v; want the main line only, and %q", res, err, c.why)
			}
			if m := res.Lines[0]; m.Backup || m.Sent != 10 || m.Failed != 0 {
				t.Errorf("main line = %+v, want all 10 requests", m)
			}
			if _, refused := e.Budget.Refused("s"); refused {
				t.Error("the target is marked as refused")
			}
		})
	}
}
