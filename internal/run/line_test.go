package run

import (
	"testing"

	"github.com/mm503/stallhound/internal/classify"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
)

// reordered is a batch of n download connections that each saw 5% of their
// packets out of order and nothing else wrong, classified with capacity
// unknown, as a batch is when it finishes.
func reordered(t *testing.T, name string, n int, totalMbps float64) *probe.Batch {
	t.Helper()
	th := testClassify(t)
	b := &probe.Batch{Target: &config.Target{Name: name, Kind: config.KindHTTPParallel}, Family: "ipv4", TotalMbps: totalMbps}
	for range n {
		b.Conns = append(b.Conns, &record.Conn{Target: name, Direction: "download", Complete: true,
			GoodputMbps: totalMbps / float64(n), OOORatio: new(0.05)})
	}
	b.Stats = classify.Batch(b.Conns, th)
	if b.Conns[0].Class != record.ClassLossy {
		t.Fatalf("setup: class = %s, want lossy", b.Conns[0].Class)
	}
	return b
}

func testClassify(t *testing.T) config.Classify {
	t.Helper()
	cfg, err := config.Parse([]byte("targets: []"))
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Classify
}

func TestLineEstimateExcusesABatchThatFilledTheLine(t *testing.T) {
	th := testClassify(t)
	fast := reordered(t, "cdn-a", 8, 1900)  // filled the line
	near := reordered(t, "cdn-b", 8, 1600)  // 84% of the fastest other target
	slow := reordered(t, "control", 8, 220) // far below it: the loss is not its own
	est, excused := applyLineEstimate([]*probe.Batch{fast, near, slow}, th)

	if est["cdn-a"] != 1900 || est["control"] != 220 {
		t.Errorf("estimate = %v", est)
	}
	for _, b := range []*probe.Batch{fast, near} {
		if c := b.Conns[0]; c.Class != record.ClassOK || b.Stats.BadShare != 0 {
			t.Errorf("%s: class %s, bad share %.2f; want its own congestion excused", b.Target.Name, c.Class, b.Stats.BadShare)
		}
	}
	if c := slow.Conns[0]; c.Class != record.ClassLossy || c.SelfLoad == nil || *c.SelfLoad != 220.0/1900 {
		t.Errorf("control: class %s, self-load %v; want still lossy at 220/1900", c.Class, c.SelfLoad)
	}
	if excused != 16 {
		t.Errorf("excused = %d, want 16", excused)
	}
}

func TestLineEstimateNeedsAnotherTarget(t *testing.T) {
	// Repeats of one target cannot tell its own congestion from a fault.
	a, b := reordered(t, "cdn", 8, 1900), reordered(t, "cdn", 8, 1800)
	if _, excused := applyLineEstimate([]*probe.Batch{a, b}, testClassify(t)); excused != 0 || a.Conns[0].SelfLoad != nil {
		t.Errorf("excused %d, self-load %v; want nothing judged without another target", excused, a.Conns[0].SelfLoad)
	}
}

func TestLineEstimateSkipsRefusedRetestsAndUploads(t *testing.T) {
	refused := reordered(t, "big", 8, 5000)
	refused.Refused = 429
	retest := reordered(t, "big2", 8, 5000)
	for _, c := range retest.Conns {
		c.Retest = record.RetestEdgePin
	}
	up := reordered(t, "up", 1, 5000)
	up.Conns[0].Direction = "upload"
	b := reordered(t, "cdn", 8, 1900)
	est, _ := applyLineEstimate([]*probe.Batch{refused, retest, up, b}, testClassify(t))
	if len(est) != 1 || est["cdn"] != 1900 {
		t.Errorf("estimate = %v, want only the finished download batch", est)
	}
	if up.Conns[0].SelfLoad != nil || retest.Conns[0].SelfLoad != nil {
		t.Error("an upload or a re-test was judged against the download estimate")
	}
}
