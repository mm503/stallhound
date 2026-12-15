package tcpinfo

import "sort"

// peakWindowMs is the window over which PeakMbps measures a batch's combined
// rate: long enough to smooth over sampling, short enough that connections
// finishing at different times do not dilute it.
const peakWindowMs = 1000

// Flow is one connection's series placed on its batch's clock.
type Flow struct {
	OffsetMs float64 // when the series' clock starts, after the batch's first dial
	Series   []Sample
}

type point struct{ t, p float64 }

// at is a flow's progress at time t, interpolated between samples.
func at(c []point, t float64) float64 {
	i := sort.Search(len(c), func(i int) bool { return c[i].t >= t })
	switch {
	case i == 0:
		return c[0].p
	case i == len(c):
		return c[len(c)-1].p
	}
	a, b := c[i-1], c[i]
	if b.t == a.t {
		return b.p
	}
	return a.p + (b.p-a.p)*(t-a.t)/(b.t-a.t)
}

// PeakMbps is the highest combined rate of flows that ran together: the
// most bytes all of them moved in any 1 s, or, when data flowed for less than
// that, everything they moved over the time it flowed. ok is false when the
// flows moved nothing.
func PeakMbps(flows []Flow, upload bool) (float64, bool) {
	var (
		curves [][]point
		times  []float64
	)
	for _, f := range flows {
		var (
			c  []point
			hi uint64
		)
		for i := range f.Series {
			hi = max(hi, progress(&f.Series[i], upload))
			t := f.OffsetMs + f.Series[i].TMs
			c = append(c, point{t, float64(hi)})
			times = append(times, t)
		}
		if len(c) > 0 {
			curves = append(curves, c)
		}
	}
	if len(times) == 0 {
		return 0, false
	}
	sort.Float64s(times)
	total := func(t float64) float64 {
		var sum float64
		for _, c := range curves {
			sum += at(c, t)
		}
		return sum
	}
	first, last := total(times[0]), total(times[len(times)-1])
	if last <= first {
		return 0, false
	}
	// Data flowed from the last moment nothing had arrived yet to the first
	// moment everything had: handshakes and idle tails are left out.
	lo, hi := 0, len(times)-1
	for lo+1 < len(times) && total(times[lo+1]) <= first {
		lo++
	}
	for hi > 0 && total(times[hi-1]) >= last {
		hi--
	}
	start, end := times[lo], times[hi]
	if end-start <= peakWindowMs {
		return (last - first) * 8 / (end - start) / 1000, true
	}
	var best float64
	for _, t := range times[lo : hi+1] {
		if t+peakWindowMs > end {
			break
		}
		best = max(best, (total(t+peakWindowMs)-total(t))*8/peakWindowMs/1000)
	}
	return best, true
}
