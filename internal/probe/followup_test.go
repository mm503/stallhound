package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mm503/stallhound/internal/record"
)

// rangeServer serves 1 MiB of zeros for any Range request.
func rangeServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Range", "bytes 0-1048575/1048576")
		w.Header().Set("Content-Length", "1048576")
		w.WriteHeader(http.StatusPartialContent)
		w.Write(make([]byte, 1<<20))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A bad connection to the only edge gets an edge-pinned batch and a
// fixed-source-port repeat. "Other edges" is skipped (there is none), and
// so is the family swap (the target is IPv4 only).
func TestFollowUpsOnOneEdge(t *testing.T) {
	srv := rangeServer(t)
	e := testEnv(t, fmt.Sprintf("  - {name: lo, group: g, kind: http_parallel, url: %q, range: 1MiB, families: [ipv4]}\n", srv.URL))
	tgt := e.Cfg.Target("lo")
	bad := &record.Conn{Batch: "b-0007", Target: "lo", Group: "g", Family: "ipv4", Remote: srv.Listener.Addr().String(), Local: "127.0.0.1:47555"}

	res := e.FollowUps(context.Background(), FollowUpSpec{Target: tgt, Conn: bad})
	rs, bs := res.Retests, res.Batches

	var kinds []string
	for _, r := range rs {
		kinds = append(kinds, r.Kind)
		if r.Group != "g" || r.Bad != 0 {
			t.Errorf("%s: group %q, %d bad; want group g, 0 bad", r.Kind, r.Group, r.Bad)
		}
		if r.Target != "lo" || r.Source != "b-0007" {
			t.Errorf("%s: target %q, source batch %q; want what it followed up on, lo and b-0007", r.Kind, r.Target, r.Source)
		}
	}
	if fmt.Sprint(kinds) != "[edge_pin fixed_port]" {
		t.Fatalf("re-tests = %v, want [edge_pin fixed_port]", kinds)
	}
	if len(bs) != 2 {
		t.Fatalf("%d batches, want 2", len(bs))
	}
	for _, c := range bs[0].Conns {
		if c.Retest != record.RetestEdgePin {
			t.Errorf("edge-pin connection has Retest %q", c.Retest)
		}
	}
}
