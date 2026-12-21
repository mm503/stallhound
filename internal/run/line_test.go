package run

import (
	"testing"

	"github.com/mm503/stallhound/internal/classify"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
)

// reordered is a batch of n download connections that each saw 5% of their
// packets out of order and did not finish in time, classified with capacity
// unknown, as a batch is when it finishes.
func reordered(t *testing.T, name string, n int, totalMbps float64) *probe.Batch {
	t.Helper()
	th := testClassify(t)
	b := &probe.Batch{Target: &config.Target{Name: name, Kind: config.KindHTTPParallel}, Family: "ipv4", TotalMbps: totalMbps}
	for range n {
		b.Conns = append(b.Conns, &record.Conn{Target: name, Direction: "download",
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

func upload(t *testing.T, fam string, mbps float64) *probe.Batch {
	t.Helper()
	b := &probe.Batch{Target: &config.Target{Name: "up", Kind: config.KindUpload}, Family: fam, TotalMbps: mbps}
	b.Conns = []*record.Conn{{Target: "up", Family: fam, Direction: "upload", GoodputMbps: mbps, Complete: true}}
	b.Stats = classify.Batch(b.Conns, testClassify(t))
	return b
}

// An upload has no siblings, so it is judged against the run's fastest
// other upload: 3.2 Mbps over IPv6 beside 612 over IPv4 is not healthy.
func TestUploadsAreComparedWithEachOther(t *testing.T) {
	v4, v6 := upload(t, "ipv4", 612), upload(t, "ipv6", 3.2)
	retest, refused := upload(t, "ipv4", 9000), upload(t, "ipv4", 9000)
	retest.Conns[0].Retest = record.RetestRepeat
	refused.Refused = 429
	best, crawling := compareUploads([]*probe.Batch{v4, v6, retest, refused}, testClassify(t))
	if v4.Conns[0].Class != record.ClassOK || v6.Conns[0].Class != record.ClassCrawl {
		t.Errorf("classes %s, %s; want ok, crawl", v4.Conns[0].Class, v6.Conns[0].Class)
	}
	if b := v6.Conns[0].Baseline; b == nil || b.Mbps != 612 || b.Family != "ipv4" {
		t.Errorf("baseline = %+v; want the IPv4 upload", b)
	}
	if best == nil || best.Mbps != 612 || len(crawling) != 1 || crawling[0] != v6 {
		t.Errorf("best = %+v, crawling = %v", best, crawling)
	}
	one := upload(t, "ipv4", 3)
	if compareUploads([]*probe.Batch{one}, testClassify(t)); one.Conns[0].Class != record.ClassOK || one.Conns[0].Baseline != nil {
		t.Errorf("a single upload was judged against itself: %+v", one.Conns[0])
	}
}
