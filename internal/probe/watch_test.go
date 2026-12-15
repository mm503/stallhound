package probe

import (
	"context"
	"fmt"
	"sync"
	"testing"
)

func TestWatchSeesEveryFlow(t *testing.T) {
	srv := rangeServer(t)
	e := testEnv(t, fmt.Sprintf("  - {name: lo, group: g, kind: http_parallel, url: %q, range: 1MiB, families: [ipv4]}\n", srv.URL))
	var (
		mu     sync.Mutex
		starts []FlowStart
	)
	e.Watch = func(f FlowStart) { mu.Lock(); starts = append(starts, f); mu.Unlock() }
	b := e.RunParallel(context.Background(), e.Cfg.Target("lo"), "ipv4", BatchOpts{})
	if len(starts) != 8 {
		t.Fatalf("%d flow starts, want 8", len(starts))
	}
	seen := map[int]bool{}
	for _, f := range starts {
		seen[f.Index] = true
		if f.Batch != b.ID || f.Target != "lo" || f.Group != "g" || f.Family != "ipv4" || f.Want != 1<<20 || f.Conn == nil {
			t.Errorf("flow start %+v", f)
		}
		if rx, _ := f.Conn.Progress(); rx == 0 {
			t.Errorf("flow %d: no bytes read", f.Index)
		}
		if _, ok := f.Conn.Last(); !ok {
			t.Errorf("flow %d: no sample", f.Index)
		}
	}
	if len(seen) != 8 {
		t.Errorf("indexes = %v, want 0..7", seen)
	}
}
