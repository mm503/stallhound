package run

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mm503/stallhound/internal/config"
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
			r.Cfg.Plugins.AltPath = &config.AltPath{SourceIP: "127.0.0.1"}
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
