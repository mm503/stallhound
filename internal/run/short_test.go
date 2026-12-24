package run

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/config"
)

// shortRunner checks one http_short target, far faster than a config may
// ask for. nth handles the nth request itself when it returns true; the
// first two are the validation's and the check's own preparing request.
func shortRunner(t *testing.T, requests int, nth func(n int32, w http.ResponseWriter) bool) (*Runner, Plan) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !nth(n.Add(1), w) {
			io.WriteString(w, "ip=192.0.2.7\n")
		}
	}))
	t.Cleanup(srv.Close)
	r, _ := runner(t, srv, srv)
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
builtin_targets: false
asn_lookup: off
targets:
  - {name: short, group: cdn, kind: http_short, url: %q, families: [ipv4]}
`, srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	r.Opts.Short, r.Opts.Repeat = true, 3
	p, err := MakePlan(cfg, r.Opts)
	if err != nil {
		t.Fatal(err)
	}
	p.Shorts[0].Requests, p.Shorts[0].Flows, p.Shorts[0].Rate = requests, 1, 200
	r.Cfg, r.Env.Cfg = cfg, cfg
	return r, p
}

// The check runs once whatever --repeat says, and needs no download target.
func TestShortRequestsReachTheVerdict(t *testing.T) {
	r, p := shortRunner(t, 60, func(n int32, _ http.ResponseWriter) bool {
		if n%10 == 0 {
			time.Sleep(400 * time.Millisecond)
		}
		return false
	})
	rep := r.Run(context.Background(), p)
	if len(rep.Short) != 1 || rep.Short[0].Sent != 60 || rep.Short[0].Slow != 6 || rep.Assessed != 1 {
		t.Fatalf("short = %+v, assessed %d; want one result with 6 of 60 slow", rep.Short, rep.Assessed)
	}
	if v := rep.Result.Verdicts; len(v) != 1 || v[0].Pattern != 14 || v[0].Confidence != assess.Low {
		t.Errorf("verdicts = %+v, want pattern 14, low", v)
	}
	if len(rep.Next) != 1 || rep.Next[0] != "stallhound check --short" {
		t.Errorf("next = %q", rep.Next)
	}
	var progress, done int
	for _, e := range r.Sink.(*events).got {
		switch e.(type) {
		case ShortProgress:
			progress++
		case ShortDone:
			done++
		}
	}
	if progress != 60 || done != 1 {
		t.Errorf("%d progress events and %d done, want 60 and 1", progress, done)
	}
}

func TestRefusedShortRequestsHaveNoResult(t *testing.T) {
	r, p := shortRunner(t, 100, func(n int32, w http.ResponseWriter) bool {
		if n > 10 {
			w.WriteHeader(http.StatusTooManyRequests)
		}
		return n > 10
	})
	rep := r.Run(context.Background(), p)
	if len(rep.Short) != 0 || rep.Assessed != 0 || rep.Result.Fault() {
		t.Errorf("short = %+v, verdicts = %+v; want nothing", rep.Short, rep.Result.Verdicts)
	}
	if _, is := r.Env.Budget.Refused("short"); !is {
		t.Error("the target is not marked as refused")
	}
	if notes := strings.Join(rep.Notes, "\n"); !strings.Contains(notes, "short refused a short request with HTTP 429") {
		t.Errorf("notes = %q", notes)
	}
}

func TestInterruptedShortRequestsAreDropped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r, p := shortRunner(t, 100, func(n int32, _ http.ResponseWriter) bool {
		if n == 20 {
			cancel()
		}
		return false
	})
	if rep := r.Run(ctx, p); len(rep.Short) != 0 || rep.Assessed != 0 {
		t.Errorf("short = %+v; want nothing from a check cut short", rep.Short)
	}
}

// The check's preparing request (the second one: validation's comes first) is
// refused: the target is refused like any other and has no result. Loopback
// has no IPv6 here, so validation drops a second family and the run does not
// reach the family loop's refusal check; no request beyond the preparing one
// is made.
func TestShortRefusedPreparingRequestRefusesTheTarget(t *testing.T) {
	var asked atomic.Int32
	r, p := shortRunner(t, 100, func(n int32, w http.ResponseWriter) bool {
		asked.Add(1)
		if n == 2 {
			w.WriteHeader(http.StatusTooManyRequests)
		}
		return n == 2
	})
	p.Shorts[0].Families = []string{"ipv4", "ipv6"}
	rep := r.Run(context.Background(), p)
	if len(rep.Short) != 0 || rep.Assessed != 0 {
		t.Errorf("short = %+v, assessed %d; want no result", rep.Short, rep.Assessed)
	}
	if _, is := r.Env.Budget.Refused("short"); !is {
		t.Error("the target is not marked as refused")
	}
	if notes := strings.Join(rep.Notes, "\n"); !strings.Contains(notes, "short refused a short request with HTTP 429") {
		t.Errorf("notes = %q", notes)
	}
	if n := asked.Load(); n != 2 {
		t.Errorf("%d requests were made; want validation's and the refused preparing one", n)
	}
}

// Without a second line that differs, the reason is on the final screen and
// the main line's result stands alone.
func TestShortBackupOnTheSameLineIsExplained(t *testing.T) {
	r, p := shortRunner(t, 20, func(int32, http.ResponseWriter) bool { return false }) // always the same address
	r.Env.Cfg.Plugins.AltPath = &config.AltPath{SourceIP: "127.0.0.1"}
	r.Env.TraceURL = p.Shorts[0].URL
	rep := r.Run(context.Background(), p)
	if len(rep.Short) != 1 || rep.Short[0].Backup {
		t.Errorf("short = %+v, want the main line only", rep.Short)
	}
	if got := fmt.Sprint(rep.Skipped); !strings.Contains(got, "{short requests to short over the backup line both tests would use the same line") {
		t.Errorf("skipped = %s", got)
	}
}

// With one IP family the events leave it out; with two they name it, so the
// printed rows can be told apart.
func TestShortEventsNameTheFamilyOfTwo(t *testing.T) {
	for _, fams := range [][]string{{"ipv4"}, {"ipv4", "ipv6"}} {
		r, p := shortRunner(t, 5, func(int32, http.ResponseWriter) bool { return false })
		tg := p.Shorts[0]
		tg.Families = fams // the server has no IPv6 address, so that check ends with no result
		r.shortRequests(context.Background(), &runState{r: r, rep: &Report{}, once: map[string]bool{}}, p.Shorts)
		var progress, done []string
		for _, e := range r.Sink.(*events).got {
			switch e := e.(type) {
			case ShortProgress:
				progress = append(progress, e.Family)
			case ShortDone:
				done = append(done, e.Family)
			}
		}
		want := fams
		if len(fams) == 1 {
			want = []string{""}
		}
		if !slices.Equal(done, want) || len(progress) != 5 || progress[0] != want[0] {
			t.Errorf("%v: families of the ends %q, of the progress %q; want %q", fams, done, progress, want)
		}
	}
}
