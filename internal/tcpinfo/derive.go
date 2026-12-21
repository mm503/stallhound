package tcpinfo

import "sort"

// Metrics are the per-connection values derived from a sample series.
// Pointer fields are nil when the kernel did not report the inputs.
type Metrics struct {
	ProgressBytes  uint64   `json:"progress_bytes"`
	MedianMbps     *float64 `json:"median_mbps,omitempty"`
	Min1sMbps      *float64 `json:"min_1s_mbps,omitempty"`
	Stalls         int      `json:"stalls"`
	LongestStallMs float64  `json:"longest_stall_ms"`
	OOORatio       *float64 `json:"ooo_ratio,omitempty"`
	WindowStuck    bool     `json:"window_stuck,omitempty"`
	QueueP95Ms     *float64 `json:"queue_p95_ms,omitempty"`
	UploadLoss     *float64 `json:"upload_loss_ratio,omitempty"`
	RcvSpaceMax    *uint64  `json:"rcv_space_max,omitempty"`
	RTTMs          *float64 `json:"rtt_ms,omitempty"`
	MinRTTMs       *float64 `json:"min_rtt_ms,omitempty"`
	MinRTTApprox   bool     `json:"min_rtt_approx,omitempty"` // MinRTTMs is the smallest smoothed RTT seen, not the kernel's minimum
	RcvMSS         *uint64  `json:"rcv_mss,omitempty"`
	SndMSS         *uint64  `json:"snd_mss,omitempty"`
	PMTU           *uint64  `json:"pmtu,omitempty"`
	TotalRetrans   *uint64  `json:"total_retrans,omitempty"`
	MaxBackoff     *uint64  `json:"max_backoff,omitempty"`
}

const (
	// minStallMs is the shortest gap counted as a stall.
	minStallMs = 500
	// windowStuckMs is how long rcv_space must stay unchanged, while data
	// still arrives, to flag the receive window as stuck.
	windowStuckMs = 2000
)

func ptr[T any](v T) *T { return &v }

// queueP95 is the 95th percentile of rtt - min over the series, in ms.
func queueP95(series []Sample, minOf func(*Sample) (uint64, bool)) *float64 {
	var q []float64
	for i := range series {
		r, ok1 := series[i].Get(RTT)
		mn, ok2 := minOf(&series[i])
		if ok1 && ok2 && r >= mn {
			q = append(q, float64(r-mn)/1000)
		}
	}
	if len(q) == 0 {
		return nil
	}
	sort.Float64s(q)
	return ptr(q[min(len(q)-1, len(q)*95/100)])
}

// progress is the byte counter that should keep growing during a transfer.
// An upload's is what the server acknowledged. macOS does not report that:
// there it is what was sent for the first time, since what the probe wrote
// runs ahead of the network by the size of the socket buffer.
func progress(s *Sample, upload bool) uint64 {
	if upload {
		if v, ok := s.Get(BytesAcked); ok {
			return v
		}
		if v, ok := s.Get(BytesSent); ok {
			re, _ := s.Get(BytesRetrans)
			return v - min(v, re)
		}
		return s.AppTx
	}
	if v, ok := s.Get(BytesReceived); ok {
		return v
	}
	return s.AppRx
}

// KernelUpload reports whether the kernel counted the upload's progress; if
// not, only the probe's own writes are known.
func KernelUpload(s *Sample) bool {
	_, acked := s.Get(BytesAcked)
	_, sent := s.Get(BytesSent)
	return acked || sent
}

// closingBytes is more than a TLS closing alert takes: growth this small at
// the very end of a series is the connection closing, not data.
const closingBytes = 512

// Delivered is the index of the first sample by which all of the transfer's
// data had moved, or -1 for an empty series. The samples after it hold only
// the wait for the other side's answer and the close.
func Delivered(series []Sample, upload bool) int {
	if len(series) == 0 {
		return -1
	}
	end := progress(&series[len(series)-1], upload)
	for i := range series {
		if progress(&series[i], upload)+closingBytes >= end {
			return i
		}
	}
	return len(series) - 1
}

// Derive computes the metrics of one connection. The series runs from dial
// to just before close, so the transfer is incomplete for all of it.
func Derive(series []Sample, upload bool) Metrics {
	var m Metrics
	if len(series) == 0 {
		return m
	}
	last := &series[len(series)-1]
	m.ProgressBytes = progress(last, upload)

	// Stalls and interval goodput. A stall runs from the last sample that
	// showed growth to the last one that showed none: the time over which
	// the counter was seen standing still. The sample that shows growth
	// again does not extend it, since the growth may have come at any time
	// since the sample before. So two growing samples in a row are never a
	// stall, however far apart a coarse interval or a paused sampler put
	// them.
	var rates []float64
	lastGrow := series[0].TMs
	flatUntil := lastGrow
	prev := progress(&series[0], upload)
	endStall := func() {
		if gap := flatUntil - lastGrow; gap >= minStallMs {
			m.Stalls++
			if gap > m.LongestStallMs {
				m.LongestStallMs = gap
			}
		}
	}
	for i := 1; i < len(series); i++ {
		s := &series[i]
		p := progress(s, upload)
		if dt := s.TMs - series[i-1].TMs; dt > 0 {
			rates = append(rates, float64(p-min(p, prev))*8/dt/1000) // Mbps
		}
		if p > prev {
			endStall()
			lastGrow, flatUntil, prev = s.TMs, s.TMs, p
		} else {
			flatUntil = s.TMs
		}
	}
	endStall()
	if len(rates) > 0 {
		sorted := append([]float64(nil), rates...)
		sort.Float64s(sorted)
		m.MedianMbps = ptr(sorted[len(sorted)/2])
	}

	// Minimum goodput over any window of at least 1 s.
	if last.TMs-series[0].TMs >= 1000 {
		lowest := -1.0
		j := 0
		for i := range series {
			for j < len(series) && series[j].TMs-series[i].TMs < 1000 {
				j++
			}
			if j == len(series) {
				break
			}
			a, b := progress(&series[i], upload), progress(&series[j], upload)
			r := float64(b-min(a, b)) * 8 / (series[j].TMs - series[i].TMs) / 1000
			if lowest < 0 || r < lowest {
				lowest = r
			}
		}
		if lowest >= 0 {
			m.Min1sMbps = ptr(lowest)
		}
	}

	// Out-of-order ratio.
	if r, ok := OOO(last); ok {
		m.OOORatio = ptr(r)
	}
	// Upload loss ratio.
	if re, ok := last.Get(BytesRetrans); ok {
		if sent, ok := last.Get(BytesSent); ok && sent > 0 {
			m.UploadLoss = ptr(float64(re) / float64(sent))
		}
	}

	// Receive window: maximum, and whether it stuck while data arrived.
	if _, ok := last.Get(RcvSpace); ok {
		var maxSpace uint64
		runStart := 0
		for i := range series {
			v, _ := series[i].Get(RcvSpace)
			maxSpace = max(maxSpace, v)
			if rs, _ := series[runStart].Get(RcvSpace); v != rs {
				runStart = i
			}
			if series[i].TMs-series[runStart].TMs >= windowStuckMs &&
				progress(&series[i], false) > progress(&series[runStart], false) {
				m.WindowStuck = true
			}
		}
		m.RcvSpaceMax = ptr(maxSpace)
	}

	// RTT and queueing delay (rtt - min_rtt, 95th percentile).
	if rtt, ok := last.Get(RTT); ok {
		m.RTTMs = ptr(float64(rtt) / 1000)
	}
	validMin := func(v uint64) bool { return v != 0 && v != ^uint64(0)>>32 }
	if mr, ok := last.Get(MinRTT); ok && validMin(mr) {
		m.MinRTTMs = ptr(float64(mr) / 1000)
		m.QueueP95Ms = queueP95(series, func(s *Sample) (uint64, bool) {
			v, ok := s.Get(MinRTT)
			return v, ok && validMin(v)
		})
	} else if _, has := last.Get(MinRTT); !has {
		// Kernel reports no min_rtt at all (macOS): use the smallest
		// smoothed RTT seen.
		var mn uint64
		for i := range series {
			if v, ok := series[i].Get(RTT); ok && v > 0 && (mn == 0 || v < mn) {
				mn = v
			}
		}
		if mn > 0 {
			m.MinRTTMs, m.MinRTTApprox = ptr(float64(mn)/1000), true
			m.QueueP95Ms = queueP95(series, func(*Sample) (uint64, bool) { return mn, true })
		}
	}

	for f, dst := range map[Field]**uint64{RcvMSS: &m.RcvMSS, SndMSS: &m.SndMSS, PMTU: &m.PMTU, TotalRetrans: &m.TotalRetrans} {
		if v, ok := last.Get(f); ok {
			*dst = ptr(v)
		}
	}
	if _, ok := last.Get(Backoff); ok {
		var mb uint64
		for i := range series {
			v, _ := series[i].Get(Backoff)
			mb = max(mb, v)
		}
		m.MaxBackoff = ptr(mb)
	}
	return m
}
