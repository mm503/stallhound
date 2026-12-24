package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/config"
)

// shortEnv has one http_short target at link. Its pace is far above what
// the config allows, so the tests are quick.
func shortEnv(t *testing.T, link string, requests int) (*Env, *config.Target) {
	t.Helper()
	e := testEnv(t, fmt.Sprintf("  - {name: s, group: g, kind: http_short, url: %q, families: [ipv4]}\n", link))
	c := *e.Cfg.Target("s")
	c.Requests, c.Rate, c.Timeout = requests, 200, config.Duration(2*time.Second)
	return e, &c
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
	res, err := e.RunShort(context.Background(), tg, "ipv4", func(backup bool, done, total int) {
		calls.Add(1)
		if done == total && !backup {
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
	res, err := e.RunShort(context.Background(), tg, "ipv4", nil)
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
	res, err := e.RunShort(context.Background(), tg, "ipv4", nil)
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
	res, err := e.RunShort(ctx, tg, "ipv4", func(_ bool, done, _ int) {
		if done == 5 {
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
	res, err := e.RunShort(context.Background(), tg, "ipv4", nil)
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
	res, err := e.RunShort(context.Background(), tg, "ipv4", nil)
	if err != nil || len(res.Lines) != 1 {
		t.Fatalf("result = %+v, %v", res, err)
	}
	if s := res.Lines[0]; s.Sent != 10 || s.Failed != 10 || s.MedianMs != nil || s.SlowestMs != nil {
		t.Errorf("result = %+v; want 10 failed and no times", s)
	}
}
