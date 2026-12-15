package tcpinfo

import (
	"math"
	"testing"
)

// ramp is a series 100 ms apart: idle samples with no bytes, then step bytes
// more every sample for n samples, then nothing more.
func ramp(idle, n int, step uint64) []Sample {
	var b []uint64
	for range idle {
		b = append(b, 0)
	}
	for i := range n {
		b = append(b, uint64(i+1)*step)
	}
	return series(b...)
}

func near(got, want float64) bool { return math.Abs(got-want) <= want*0.01 }

func TestPeakMbpsAddsConcurrentFlows(t *testing.T) {
	// Two flows, each 1 MB per 100 ms (80 Mbps) for 3 s, side by side.
	f := []Flow{{Series: ramp(1, 30, 1e6)}, {OffsetMs: 3, Series: ramp(1, 30, 1e6)}}
	got, ok := PeakMbps(f, false)
	if !ok || !near(got, 160) {
		t.Errorf("peak = %.1f Mbps (ok %v), want 160", got, ok)
	}
}

func TestPeakMbpsDoesNotAddFlowsThatDidNotOverlap(t *testing.T) {
	// The second flow starts after the first has finished.
	f := []Flow{{Series: ramp(1, 20, 1e6)}, {OffsetMs: 2500, Series: ramp(1, 20, 1e6)}}
	got, ok := PeakMbps(f, false)
	if !ok || !near(got, 80) {
		t.Errorf("peak = %.1f Mbps (ok %v), want 80: the flows never ran together", got, ok)
	}
}

func TestPeakMbpsShortBatchSkipsTheHandshake(t *testing.T) {
	// 300 ms of handshake, then 2 MB per flow in 500 ms: shorter than the
	// window, so the rate is over the time data flowed.
	f := []Flow{{Series: ramp(4, 5, 4e5)}, {Series: ramp(4, 5, 4e5)}}
	got, ok := PeakMbps(f, false)
	if !ok || !near(got, 4e6*8/0.5/1e6) {
		t.Errorf("peak = %.1f Mbps (ok %v), want 64", got, ok)
	}
}

func TestPeakMbpsUnknownWithoutData(t *testing.T) {
	if _, ok := PeakMbps([]Flow{{Series: ramp(5, 0, 0)}}, false); ok {
		t.Error("a batch that moved nothing has no peak rate")
	}
	if _, ok := PeakMbps(nil, false); ok {
		t.Error("no flows, no peak rate")
	}
}
