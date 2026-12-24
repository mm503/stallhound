package run

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
)

// trace answers like /cdn-cgi/trace; nth says which address the nth request
// (from 0) is told it came from.
func trace(t *testing.T, nth func(n int) string) *httptest.Server {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ip=%s\n", nth(int(n.Add(1))-1))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// altRetests are the backup-line re-tests a report counts.
func altRetests(rep *Report) (out []record.Retest) {
	for _, r := range rep.Retests {
		if r.Kind == record.RetestAltPath {
			out = append(out, r)
		}
	}
	return out
}

// A backup re-test that used the main line is left out, and the final
// screen's list says why; one that used the other line counts.
func TestBackupRetestThatUsedTheMainLineIsDropped(t *testing.T) {
	const a, b = "203.0.113.7", "198.51.100.9"
	for name, c := range map[string]struct {
		nth  func(int) string
		want int
		why  string // in the final screen's skip list, when set
	}{
		"same line": {func(int) string { return a }, 0, "both tests would use the same line"},
		"two lines": {func(n int) string { return []string{a, b}[n%2] }, 1, ""},
		"changed during the test": {func(n int) string {
			if n == 0 {
				return a
			}
			return b
		}, 0, "the router changed lines during it"},
	} {
		t.Run(name, func(t *testing.T) {
			shortFollowUpGap(t)
			r, p := runner(t, server(t, true), server(t, false))
			r.Env.Cfg.Plugins.AltPath = &config.AltPath{SourceIP: "127.0.0.1"}
			r.Env.TraceURL = trace(t, c.nth).URL
			rep := r.Run(context.Background(), p)
			if got := altRetests(rep); len(got) != c.want {
				t.Errorf("backup re-tests = %+v, want %d", got, c.want)
			}
			skipped := fmt.Sprint(rep.Skipped)
			if why := strings.Contains(skipped, "backup line re-test of cdn"); why != (c.want == 0) {
				t.Errorf("skipped = %s", skipped)
			}
			if c.why != "" && !strings.Contains(skipped, c.why) {
				t.Errorf("skipped = %s, want the reason %q", skipped, c.why)
			}
			if all := skipped + fmt.Sprint(rep.Notes, rep.Result, rep.Retests); strings.Contains(all, a) || strings.Contains(all, b) {
				t.Errorf("the report shows a public address: %s", all)
			}
		})
	}
}

// addressRunner checks one target at "localhost", with 127.0.0.1 named as
// its reserved address. Loopback has one IPv4 address on every system, so it
// stands for both servers: the resolver does not hide it, and the server
// tells requests apart by their order.
func addressRunner(t *testing.T, srv *httptest.Server) (*Runner, Plan) {
	t.Helper()
	r, _ := runner(t, srv, srv)
	u, _ := url.Parse(srv.URL)
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
builtin_targets: false
asn_lookup: off
targets:
  - {name: cdn, group: cdn, kind: http_parallel, url: "http://localhost:%s/f", range: 2MiB, timeout: 3s, families: [ipv4]}
plugins: {alt_path: {addresses: {localhost: 127.0.0.1}}}
`, u.Port())))
	if err != nil {
		t.Fatal(err)
	}
	p, err := MakePlan(cfg, r.Opts)
	if err != nil {
		t.Fatal(err)
	}
	r.Cfg, r.Env.Cfg, r.Env.DNS = cfg, cfg, probe.NewResolver("127.0.0.1:1", nil)
	return r, p
}

// A reserved address that cannot serve the name costs the backup test only.
func TestBadReservedAddressLeavesTheNormalTests(t *testing.T) {
	whole := server(t, false).Config.Handler
	var small atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// One-byte requests: the target's validation, then the backup
		// check's own to the normal server, then the one to the reserved.
		if r.Header.Get("Range") == "bytes=0-0" && small.Add(1) == 3 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		whole.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	r, p := addressRunner(t, srv)
	rep := r.Run(context.Background(), p)
	if want := "{backup line test of cdn 127.0.0.1 cannot serve localhost: it answered HTTP 403}"; !strings.Contains(fmt.Sprint(rep.Skipped), want) {
		t.Errorf("skipped = %v, want %s", rep.Skipped, want)
	}
	if len(rep.Batches) != 1 || rep.Batches[0].Refused != 0 {
		t.Errorf("%d batches; want the normal one, not refused", len(rep.Batches))
	}
}

// A refusal on the backup line discards that re-test and nothing else.
func TestRefusedBackupRetestDoesNotRefuseTheTarget(t *testing.T) {
	shortFollowUpGap(t)
	// 8 connections in the batch, 8 pinned to the edge, 4 from one port.
	srv, refused := refusing(t, 20, true)
	r, p := addressRunner(t, srv)
	rep := r.Run(context.Background(), p)
	if refused.Load() == 0 {
		t.Fatal("nothing was refused; the test does not test anything")
	}
	if got := altRetests(rep); len(got) != 0 {
		t.Errorf("a refused backup re-test counts: %+v", got)
	}
	if _, is := r.Env.Budget.Refused("cdn"); is {
		t.Error("the target is marked as refused")
	}
	if notes := strings.Join(rep.Notes, "\n"); !strings.Contains(notes, "the re-test of cdn over the backup line was refused with HTTP 429") {
		t.Errorf("notes = %s", notes)
	}
	if ev := fmt.Sprint(rep.Result.Verdicts); strings.Contains(ev, "answered HTTP 429") || rep.WaitFor != "" {
		t.Errorf("the refusal reached the verdict: %s, wait for %q", ev, rep.WaitFor)
	}
}
