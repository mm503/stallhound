package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/mm503/stallhound/internal/config"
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

// addressEnv is an Env whose alt_path names 127.0.0.1 for "localhost", with
// a target there. Loopback has one IPv4 address on every system, so it
// stands for both the normal and the reserved server: the resolver does not
// hide it, and the server tells requests apart by their order.
func addressEnv(t *testing.T, srv *httptest.Server) *Env {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	e := testEnv(t, fmt.Sprintf(`  - {name: lo, group: g, kind: http_parallel, url: "http://localhost:%s/f", range: 1MiB, families: [ipv4]}
plugins: {alt_path: {addresses: {localhost: 127.0.0.1}}}
`, u.Port()))
	e.DNS = NewResolver("127.0.0.1:1", nil)
	return e
}

func TestFindBackupChecksTheReservedAddress(t *testing.T) {
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n++; n == 4 { // the second check's request to the reserved address
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusPartialContent)
	}))
	t.Cleanup(srv.Close)
	e := addressEnv(t, srv)
	b, err := e.FindBackup(context.Background(), e.Cfg.Target("lo"))
	if err != nil || b == nil || b.Server.String() != "127.0.0.1" || b.Family() != "ipv4" ||
		b.TraceURL != strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)+"/cdn-cgi/trace" {
		t.Fatalf("backup = %+v, %v", b, err)
	}
	b, err = e.FindBackup(context.Background(), e.Cfg.Target("lo"))
	if b != nil || err == nil || err.Error() != "127.0.0.1 cannot serve localhost: it answered HTTP 403" {
		t.Errorf("backup = %+v, err = %v; want the refusal named", b, err)
	}
	if _, refused := e.Budget.Refused("lo"); refused {
		t.Error("a refusal by the reserved address marked the target as refused")
	}
}

func TestFindBackupWithoutAWay(t *testing.T) {
	srv := rangeServer(t)
	e := testEnv(t, fmt.Sprintf("  - {name: lo, kind: http_parallel, url: %q, families: [ipv4]}\n", srv.URL))
	if b, err := e.FindBackup(context.Background(), e.Cfg.Target("lo")); b != nil || err != nil {
		t.Errorf("no plugin: %+v, %v", b, err)
	}
	e = testEnv(t, fmt.Sprintf("  - {name: lo, kind: http_parallel, url: %q, families: [ipv4]}\nplugins: {alt_path: {addresses: {other.example: 192.0.2.1}}}\n", srv.URL))
	if b, err := e.FindBackup(context.Background(), e.Cfg.Target("lo")); b != nil || err != nil {
		t.Errorf("another name's address: %+v, %v", b, err)
	}
}

// A target that does not resolve is reported only when it was given an
// address, and without the URL that failed: a redirect may carry a signature.
func TestFindBackupOfATargetThatDoesNotResolve(t *testing.T) {
	srv := httptest.NewServer(http.RedirectHandler("http://127.0.0.1:1/f?sig=secret", http.StatusFound))
	t.Cleanup(srv.Close)
	e := testEnv(t, fmt.Sprintf("  - {name: lo, kind: http_parallel, url: %q, families: [ipv4]}\nplugins: {alt_path: {addresses: {other.example: 192.0.2.1}}}\n", srv.URL))
	if b, err := e.FindBackup(context.Background(), e.Cfg.Target("lo")); b != nil || err != nil {
		t.Errorf("not configured: %+v, %v; want neither", b, err)
	}
	e = addressEnv(t, srv)
	b, err := e.FindBackup(context.Background(), e.Cfg.Target("lo"))
	if b != nil || err == nil || !strings.Contains(err.Error(), "127.0.0.1:1") || strings.Contains(err.Error(), "/f") || strings.Contains(err.Error(), "secret") {
		t.Errorf("configured: %+v, %v; want the reason without the URL", b, err)
	}
	// The address may be given for the redirect's host alone.
	srv = httptest.NewServer(http.RedirectHandler("http://localhost:1/f?sig=secret", http.StatusFound))
	t.Cleanup(srv.Close)
	e = testEnv(t, fmt.Sprintf("  - {name: lo, kind: http_parallel, url: %q, families: [ipv4]}\nplugins: {alt_path: {addresses: {localhost: 127.0.0.2}}}\n", srv.URL))
	b, err = e.FindBackup(context.Background(), e.Cfg.Target("lo"))
	if b != nil || err == nil || !strings.Contains(err.Error(), "127.0.0.1:1") || strings.Contains(err.Error(), "/f") || strings.Contains(err.Error(), "secret") {
		t.Errorf("configured for the redirect's host: %+v, %v; want the reason without the URL", b, err)
	}
}

// One IP family that fails does not hide a backup over the other: the server
// listens on 127.0.0.1 only.
func TestFindBackupTriesTheOtherFamily(t *testing.T) {
	e := addressEnv(t, rangeServer(t))
	e.Cfg.Plugins.AltPath = altPath(t, "{localhost: 127.0.0.1, other.example: '2001:db8::1'}")
	tg := *e.Cfg.Target("lo")
	tg.Families = []string{"ipv6", "ipv4"}
	b, err := e.FindBackup(context.Background(), &tg)
	if err != nil || b == nil || b.Family() != "ipv4" {
		t.Errorf("backup = %+v, %v; want the one over IPv4", b, err)
	}
}

// altPath parses an addresses setting.
func altPath(t *testing.T, addresses string) *config.AltPath {
	t.Helper()
	c, err := config.Parse([]byte("plugins: {alt_path: {addresses: " + addresses + "}}"))
	if err != nil {
		t.Fatal(err)
	}
	return c.Plugins.AltPath
}

// A re-test to a reserved address says which address it used.
func TestBackupRetestToAReservedAddress(t *testing.T) {
	srv := rangeServer(t)
	e := addressEnv(t, srv)
	bad := &record.Conn{Batch: "b-0007", Target: "lo", Group: "g", Family: "ipv4", Remote: srv.Listener.Addr().String()}
	b, err := e.FindBackup(context.Background(), e.Cfg.Target("lo"))
	if err != nil {
		t.Fatal(err)
	}
	res := e.FollowUps(context.Background(), FollowUpSpec{Target: e.Cfg.Target("lo"), Conn: bad, Backup: b})
	r := res.Retests[len(res.Retests)-1]
	if r.Kind != record.RetestAltPath || r.Server != "127.0.0.1" || r.Line != record.LineUnproven ||
		r.Note != "to 127.0.0.1; not shown to use the other line" {
		t.Errorf("re-test = %+v", r)
	}
	if !res.Batches[len(res.Batches)-1].Backup {
		t.Error("the batch is not marked as one over the second line")
	}
}
