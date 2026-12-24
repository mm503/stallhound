package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/mm503/stallhound/internal/record"
)

// tracePage answers like /cdn-cgi/trace, with the next address of seen each
// time. "-" answers 404 and "own" reports the address the request really
// came from.
func tracePage(t *testing.T, seen ...string) *httptest.Server {
	t.Helper()
	var (
		mu sync.Mutex
		n  int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if n >= len(seen) {
			t.Errorf("request %d for the trace page; want %d", n+1, len(seen))
			http.NotFound(w, r)
			return
		}
		a := seen[n]
		n++
		switch a {
		case "-":
			http.NotFound(w, r)
			return
		case "own":
			a = "127.0.0.1"
		}
		fmt.Fprintf(w, "fl=1\nh=example\nip=%s\nts=1\n", a)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestLineProof(t *testing.T) {
	const a, b = "203.0.113.7", "198.51.100.9"
	for _, c := range []struct {
		name string
		seen []string // over the main line, then over the second one
		want string
	}{
		{"two lines", []string{a, b}, record.LineProven},
		{"one line", []string{a, a}, record.LineSame},
		{"no such page", []string{"-"}, record.LineUnproven},
		{"no answer over the second line", []string{a, "-"}, record.LineUnproven},
		{"nothing translates the address", []string{"own"}, record.LineUnproven},
		{"not translated on the second line", []string{a, "own"}, record.LineUnproven},
	} {
		e := testEnv(t, "  - {name: x, kind: icmp, addr: 127.0.0.1}\n")
		got := e.lineProof(context.Background(), &Backup{SourceIP: "127.0.0.1", TraceURL: tracePage(t, c.seen...).URL})
		if got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestBackupRetestSaysWhichLineItUsed(t *testing.T) {
	const a, b = "203.0.113.7", "198.51.100.9"
	for _, c := range []struct {
		name    string
		seen    []string
		batches int    // of the alt_path re-test
		line    string // on that batch
		dropped string
	}{
		{"proven", []string{a, b, a, b}, 1, record.LineProven, ""},
		{"same from the start", []string{a, a}, 0, "", "both tests would use the same line"},
		{"changed during the test", []string{a, b, b, b}, 1, record.LineSame, "the router changed lines during it"},
		{"no page", []string{"-", "-"}, 1, record.LineUnproven, ""},
		{"proven only before", []string{a, b, "-"}, 1, record.LineUnproven, ""},
		{"no answer before, same after", []string{"-", a, a}, 1, record.LineSame, "both tests would use the same line"},
	} {
		srv := rangeServer(t)
		e := testEnv(t, fmt.Sprintf("  - {name: lo, group: g, kind: http_parallel, url: %q, range: 1MiB, families: [ipv4]}\n", srv.URL))
		bad := &record.Conn{Batch: "b-0007", Target: "lo", Group: "g", Family: "ipv4", Remote: srv.Listener.Addr().String()}
		res := e.FollowUps(context.Background(), FollowUpSpec{Target: e.Cfg.Target("lo"), Conn: bad,
			Backup: &Backup{SourceIP: "127.0.0.1", TraceURL: tracePage(t, c.seen...).URL}})
		n := 0
		for i, bt := range res.Batches {
			r := res.Retests[i]
			if r.Kind != record.RetestAltPath {
				if bt.Line != "" || r.Line != "" {
					t.Errorf("%s: %s re-test has line %q", c.name, r.Kind, r.Line)
				}
				continue
			}
			n++
			if bt.Line != c.line || r.Line != c.line {
				t.Errorf("%s: line %q on the batch, %q on the re-test; want %q", c.name, bt.Line, r.Line, c.line)
			}
			if strings.Contains(r.Note, a) || strings.Contains(r.Note, b) {
				t.Errorf("%s: the note %q shows a public address", c.name, r.Note)
			}
		}
		if n != c.batches {
			t.Errorf("%s: %d backup re-tests, want %d", c.name, n, c.batches)
		}
		if c.dropped == "" && res.BackupDropped != "" || !strings.Contains(res.BackupDropped, c.dropped) {
			t.Errorf("%s: dropped = %q, want %q", c.name, res.BackupDropped, c.dropped)
		}
		// Only a change seen between two checks may be reported as one.
		if claims := strings.Contains(res.BackupDropped, "router changed lines"); claims != strings.Contains(c.dropped, "router changed lines") {
			t.Errorf("%s: dropped = %q: claims a router change: %v", c.name, res.BackupDropped, claims)
		}
	}
}
