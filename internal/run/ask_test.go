package run

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mm503/stallhound/internal/probe"
)

// counting wraps a test server's handler and counts the requests it gets:
// all of them, or only those with the Range header only.
func counting(t *testing.T, h http.Handler, only string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if only == "" || r.Header.Get("Range") == only {
			n.Add(1)
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

// asked records the questions a run put and gives each the same answer.
type asked struct {
	answer bool
	got    []string
}

func (a *asked) ask(_ context.Context, q string) bool {
	a.got = append(a.got, q)
	return a.answer
}

// Over Wi-Fi the results include the Wi-Fi link, so the run asks before it
// sends anything, and recommends a wired connection.
func TestWiFiQuestion(t *testing.T) {
	cdn, hits := counting(t, server(t, false).Config.Handler, "")
	r, p := runner(t, cdn, server(t, false))
	r.Link = probe.Link{Iface: "en0", Kind: probe.LinkWiFi}
	a := &asked{answer: false}
	r.Ask = a.ask
	rep := r.Run(context.Background(), p)
	if len(a.got) != 1 || !strings.Contains(a.got[0], "en0 is Wi-Fi") || !strings.Contains(a.got[0], "wired connection") {
		t.Fatalf("questions = %q; want one about Wi-Fi that recommends a wired connection", a.got)
	}
	if rep.Declined == "" || len(rep.Batches) != 0 || rep.Interrupted {
		t.Errorf("declined = %q, batches = %d, interrupted = %v; want the run stopped by choice", rep.Declined, len(rep.Batches), rep.Interrupted)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d requests sent before the answer; want none", n)
	}

	// Yes: the run goes on.
	r, p = runner(t, server(t, false), server(t, false))
	r.Link = probe.Link{Iface: "en0", Kind: probe.LinkWiFi}
	r.Cfg.Classify.StallSeconds = 3600
	a = &asked{answer: true}
	r.Ask = a.ask
	rep = r.Run(context.Background(), p)
	if len(a.got) != 1 || rep.Declined != "" || len(rep.Batches) == 0 {
		t.Errorf("questions = %d, declined = %q, batches = %d; want one question and a full run", len(a.got), rep.Declined, len(rep.Batches))
	}
}

// With nobody to ask, and on a wired link with no refusal, there is no
// question.
func TestNoQuestionWithoutCause(t *testing.T) {
	r, p := runner(t, server(t, false), server(t, false))
	r.Link = probe.Link{Iface: "en0", Kind: probe.LinkWiFi} // Ask is nil: not interactive
	r.Cfg.Classify.StallSeconds = 3600
	if rep := r.Run(context.Background(), p); rep.Declined != "" || len(rep.Batches) == 0 {
		t.Errorf("declined = %q, batches = %d; want a full run with nobody to ask", rep.Declined, len(rep.Batches))
	}
	r, p = runner(t, server(t, false), server(t, false))
	r.Link = probe.Link{Iface: "en9", Kind: probe.LinkEthernet}
	r.Cfg.Classify.StallSeconds = 3600
	a := &asked{answer: false}
	r.Ask = a.ask
	if rep := r.Run(context.Background(), p); len(a.got) != 0 || rep.Declined != "" {
		t.Errorf("questions = %q, declined = %q; want none on a wired link with nothing refused", a.got, rep.Declined)
	}
}

// A server that refuses the pre-flight request is limiting this address.
// The run asks whether to go on without it: waiting may be the better choice.
func TestRefusalQuestion(t *testing.T) {
	refuse := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
	})
	no := httptest.NewServer(refuse)
	t.Cleanup(no.Close)
	ctl, hits := counting(t, server(t, false).Config.Handler, "bytes=0-2097151")
	r, p := runner(t, no, ctl)
	a := &asked{answer: false}
	r.Ask = a.ask
	rep := r.Run(context.Background(), p)
	if len(a.got) != 1 || !strings.Contains(a.got[0], "cdn") || !strings.Contains(a.got[0], "HTTP 429") || !strings.Contains(a.got[0], "Continue without") {
		t.Fatalf("questions = %q; want one that names the refusing target and its status", a.got)
	}
	if rep.Declined == "" || len(rep.Batches) != 0 {
		t.Errorf("declined = %q, batches = %d; want the run stopped by choice", rep.Declined, len(rep.Batches))
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d downloads from the other server; want none after a no", n)
	}

	// Yes: the run goes on without the refusing target.
	r, p = runner(t, no, server(t, false))
	r.Cfg.Classify.StallSeconds = 3600
	a = &asked{answer: true}
	r.Ask = a.ask
	rep = r.Run(context.Background(), p)
	if len(a.got) != 1 || rep.Declined != "" || len(rep.Batches) != 1 || rep.Batches[0].Target.Name != "ctl" {
		t.Errorf("questions = %d, declined = %q, batches = %d; want the other target tested", len(a.got), rep.Declined, len(rep.Batches))
	}
}

// When every target refuses there is nothing to go on with, so nothing to ask.
func TestNoRefusalQuestionWhenNothingIsLeft(t *testing.T) {
	no := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	t.Cleanup(no.Close)
	r, p := runner(t, no, no)
	a := &asked{answer: true}
	r.Ask = a.ask
	if rep := r.Run(context.Background(), p); len(a.got) != 0 || rep.Declined != "" {
		t.Errorf("questions = %q, declined = %q; want none", a.got, rep.Declined)
	}
}

// Ctrl-C at a question is an interruption, not a choice.
func TestInterruptAtQuestion(t *testing.T) {
	r, p := runner(t, server(t, false), server(t, false))
	r.Link = probe.Link{Iface: "en0", Kind: probe.LinkWiFi}
	ctx, cancel := context.WithCancel(context.Background())
	r.Ask = func(context.Context, string) bool { cancel(); return false }
	rep := r.Run(ctx, p)
	if !rep.Interrupted || rep.Declined != "" || len(rep.Batches) != 0 {
		t.Errorf("interrupted = %v, declined = %q, batches = %d; want an interrupted run", rep.Interrupted, rep.Declined, len(rep.Batches))
	}
}
