package classify

import (
	"testing"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

func TestClassRules(t *testing.T) {
	th := config.Default().Classify
	cases := []struct {
		name string
		c    record.Conn
		want string
	}{
		{"connect error", record.Conn{ErrKind: record.ErrConnect}, record.ClassFailed},
		{"no first byte", record.Conn{ErrKind: record.ErrTTFB}, record.ClassFailed},
		{"reset", record.Conn{ErrKind: record.ErrReset, GoodputMbps: 700}, record.ClassReset},
		// The motivating connection: stalled wins over crawl and lossy.
		{"motivating", record.Conn{ErrKind: record.ErrTimeout, GoodputMbps: 0.17, LongestStallMs: 12900, OOORatio: new(0.29)}, record.ClassStalled},
		{"crawl", record.Conn{GoodputMbps: 50, OOORatio: new(0.05)}, record.ClassCrawl},
		// Out-of-order data counts only on a connection it cost something:
		// one lost packet puts a whole window out of order, so a fast,
		// healthy transfer can show tens of percent and finish in a second.
		{"out of order but finished in time", record.Conn{GoodputMbps: 740, OOORatio: new(0.33), Complete: true}, record.ClassOK},
		{"lossy: out of order and unfinished", record.Conn{GoodputMbps: 400, OOORatio: new(0.03)}, record.ClassLossy},
		{"lossy: out of order with a short stall", record.Conn{GoodputMbps: 400, OOORatio: new(0.03), Complete: true, LongestStallMs: 600}, record.ClassLossy},
		// The same holds for uploads: seen on a healthy line over Wi-Fi as
		// more than 1% retransmitted by an upload that ran at 184 Mbps.
		{"upload retransmitted but finished in time", record.Conn{GoodputMbps: 740, UploadLoss: new(0.02), Complete: true}, record.ClassOK},
		{"lossy upload: retransmitted and unfinished", record.Conn{GoodputMbps: 400, UploadLoss: new(0.02)}, record.ClassLossy},
		{"slow", record.Conn{GoodputMbps: 300, OOORatio: new(0.001)}, record.ClassSlow},
		{"ok", record.Conn{GoodputMbps: 700, LongestStallMs: 400, OOORatio: new(0.001)}, record.ClassOK},
		{"lossy while filling the WAN", record.Conn{GoodputMbps: 740, OOORatio: new(0.03), SelfLoad: new(0.95)}, record.ClassOK},
		{"upload loss while filling the WAN", record.Conn{GoodputMbps: 400, UploadLoss: new(0.02), SelfLoad: new(0.95)}, record.ClassOK},
		{"lossy at half load", record.Conn{GoodputMbps: 740, OOORatio: new(0.03), SelfLoad: new(0.5)}, record.ClassLossy},
		{"stalled while filling the WAN", record.Conn{GoodputMbps: 0.2, LongestStallMs: 5000, OOORatio: new(0.03), SelfLoad: new(0.95)}, record.ClassStalled},
	}
	for _, tc := range cases {
		if got := Class(&tc.c, 742, th); got != tc.want {
			t.Errorf("%s: class = %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestBatch(t *testing.T) {
	conns := []*record.Conn{{GoodputMbps: 0.17, LongestStallMs: 12900}}
	for range 7 {
		conns = append(conns, &record.Conn{GoodputMbps: 742})
	}
	st := Batch(conns, config.Default().Classify)
	if st.MedianMbps != 742 || st.BadShare != 0.125 || st.Shares[record.ClassOK] != 0.875 {
		t.Errorf("stats = %+v", st)
	}
	if conns[0].Class != record.ClassStalled || conns[0].BatchMedianMbps != 742 || conns[1].Class != record.ClassOK {
		t.Errorf("classes = %s, %s", conns[0].Class, conns[1].Class)
	}
}

// A batch that failed while it was being prepared is failed whatever went
// wrong, and has no rate to add to the batch median.
func TestSetupFailureIsFailed(t *testing.T) {
	for _, kind := range []string{record.ErrDNS, record.ErrSetup, record.ErrReset, record.ErrTimeout} {
		c := &record.Conn{Stage: record.StageSetup, ErrKind: kind}
		st := Batch([]*record.Conn{c}, config.Default().Classify)
		if c.Class != record.ClassFailed || st.BadShare != 1 {
			t.Errorf("%s: class %s, bad share %v; want failed, 1", kind, c.Class, st.BadShare)
		}
	}
}

// A batch of one has no siblings to be slower than. With a baseline it is
// judged against that instead.
func TestBaselineStandsInForSiblings(t *testing.T) {
	th := config.Default().Classify
	for _, tc := range []struct {
		mbps float64
		base *record.Baseline
		want string
	}{
		{3.2, nil, record.ClassOK},
		{3.2, &record.Baseline{Mbps: 612}, record.ClassCrawl},
		{127, &record.Baseline{Mbps: 538}, record.ClassSlow},
		{547, &record.Baseline{Mbps: 674}, record.ClassOK},
	} {
		c := &record.Conn{Direction: "upload", GoodputMbps: tc.mbps, Complete: true, Baseline: tc.base}
		if Batch([]*record.Conn{c}, th); c.Class != tc.want {
			t.Errorf("%v against %+v: %s, want %s", tc.mbps, tc.base, c.Class, tc.want)
		}
	}
}
