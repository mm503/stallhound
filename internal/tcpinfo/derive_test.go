package tcpinfo

import (
	"encoding/json"
	"math"
	"sync/atomic"
	"testing"
	"time"
)

// series builds samples 100 ms apart from a list of cumulative byte counts.
func series(bytes ...uint64) []Sample {
	out := make([]Sample, len(bytes))
	for i, b := range bytes {
		out[i].TMs = float64(i) * 100
		out[i].Set(BytesReceived, b)
		out[i].Set(DataSegsIn, 388)
		out[i].Set(RcvOOOPack, 114)
		out[i].Set(RcvSpace, 26518)
		out[i].Set(RTT, 4000)
		out[i].Set(MinRTT, 2660)
	}
	return out
}

func TestDeriveStall(t *testing.T) {
	var b []uint64
	for i := range 10 { // 1 s of data
		b = append(b, uint64(i+1)*50000)
	}
	for range 129 { // 12.9 s of nothing
		b = append(b, 500000)
	}
	b = append(b, 514199)
	m := Derive(series(b...), false)
	if m.Stalls != 1 || math.Abs(m.LongestStallMs-12900) > 150 {
		t.Errorf("stalls = %d, longest = %.0f ms; want 1 stall of about 12900 ms", m.Stalls, m.LongestStallMs)
	}
	if m.OOORatio == nil || math.Abs(*m.OOORatio-114.0/388) > 1e-9 {
		t.Errorf("ooo ratio = %v, want 114/388", m.OOORatio)
	}
	if m.Min1sMbps == nil || *m.Min1sMbps != 0 {
		t.Errorf("minimum 1 s goodput = %v, want 0", m.Min1sMbps)
	}
	if m.QueueP95Ms == nil || math.Abs(*m.QueueP95Ms-1.34) > 1e-9 {
		t.Errorf("queueing delay = %v, want 1.34 ms", m.QueueP95Ms)
	}
	if m.RcvSpaceMax == nil || *m.RcvSpaceMax != 26518 || !m.WindowStuck {
		t.Errorf("receive space max = %v stuck = %v; want 26518, stuck", m.RcvSpaceMax, m.WindowStuck)
	}
	if m.ProgressBytes != 514199 {
		t.Errorf("progress = %d", m.ProgressBytes)
	}
}

func TestDeriveHealthy(t *testing.T) {
	var b []uint64
	for i := range 30 {
		b = append(b, uint64(i)*9_000_000)
	}
	m := Derive(series(b...), false)
	if m.Stalls != 0 || m.LongestStallMs != 0 {
		t.Errorf("healthy flow reported stalls: %+v", m)
	}
	if m.MedianMbps == nil || math.Abs(*m.MedianMbps-720) > 1 {
		t.Errorf("median = %v, want 720 Mbps", m.MedianMbps)
	}
}

// Fields the kernel lacks are absent, never zero.
func TestAbsentFields(t *testing.T) {
	var s Sample
	s.AppRx = 1000
	s.Set(RTT, 0)
	raw, _ := json.Marshal(s)
	var got map[string]any
	json.Unmarshal(raw, &got)
	if _, ok := got["rtt"]; !ok {
		t.Error("a present field with value 0 must be written")
	}
	if _, ok := got["rcv_ooopack"]; ok {
		t.Error("an absent field must not be written")
	}
	m := Derive([]Sample{s, s}, false)
	if m.OOORatio != nil || m.RcvSpaceMax != nil || m.UploadLoss != nil {
		t.Errorf("metrics from absent fields must be nil: %+v", m)
	}
	if m.ProgressBytes != 1000 {
		t.Errorf("progress should fall back to the probe's byte counter, got %d", m.ProgressBytes)
	}
}

// macOS reports out-of-order bytes, not segments.
func TestDeriveOOOByteFallback(t *testing.T) {
	var s0, s1 Sample
	s0.TMs, s1.TMs = 0, 100
	s0.Set(BytesReceived, 0)
	s1.Set(BytesReceived, 1_000_000)
	s1.Set(RxOOOBytes, 50_000)
	m := Derive([]Sample{s0, s1}, false)
	if m.OOORatio == nil || *m.OOORatio != 0.05 {
		t.Fatalf("OOORatio = %v, want 0.05", m.OOORatio)
	}
	if r, ok := OOO(&s1); !ok || r != 0.05 {
		t.Errorf("OOO(last) = %v, %v; want 0.05, true", r, ok)
	}
}

// With no kernel min_rtt (macOS), the minimum of the smoothed RTT series
// stands in, flagged as approximate.
func TestDeriveMinRTTApprox(t *testing.T) {
	var ss []Sample
	for i, rttMs := range []uint64{40, 12, 30, 90} {
		var s Sample
		s.TMs = float64(i * 100)
		s.Set(RTT, rttMs*1000)
		ss = append(ss, s)
	}
	m := Derive(ss, false)
	if m.MinRTTMs == nil || *m.MinRTTMs != 12 || !m.MinRTTApprox {
		t.Fatalf("MinRTTMs = %v, approx %v; want 12, true", m.MinRTTMs, m.MinRTTApprox)
	}
	if m.QueueP95Ms == nil || *m.QueueP95Ms != 78 {
		t.Errorf("QueueP95Ms = %v, want 78", m.QueueP95Ms)
	}
}

func TestSamplerLast(t *testing.T) {
	var rx, tx atomic.Uint64
	s := Start(time.Now(), time.Hour, nil, &rx, &tx)
	rx.Store(42)
	s.Stop()
	last, ok := s.Last()
	if !ok || last.AppRx != 42 {
		t.Fatalf("Last = %+v, %v; want AppRx 42", last, ok)
	}
}

// A kernel that reports min_rtt as unset (0) must not get the macOS
// fallback: the minimum stays absent.
func TestDeriveUnsetMinRTTStaysAbsent(t *testing.T) {
	var ss []Sample
	for i, rttMs := range []uint64{40, 12, 30} {
		var s Sample
		s.TMs = float64(i * 100)
		s.Set(RTT, rttMs*1000)
		s.Set(MinRTT, 0)
		ss = append(ss, s)
	}
	m := Derive(ss, false)
	if m.MinRTTMs != nil || m.QueueP95Ms != nil || m.MinRTTApprox {
		t.Errorf("MinRTTMs %v, QueueP95Ms %v, approx %v; want nil, nil, false",
			m.MinRTTMs, m.QueueP95Ms, m.MinRTTApprox)
	}
}

// timed builds a series from sample times in ms and cumulative byte counts.
func timed(at []float64, bytes []uint64) []Sample {
	out := make([]Sample, len(at))
	for i := range at {
		out[i].TMs = at[i]
		out[i].Set(BytesReceived, bytes[i])
	}
	return out
}

// A stall is a time over which the byte counter was seen standing still. Two
// samples that both show growth say nothing about the time between them,
// however far apart they are: a coarse interval or a paused sampler is not a
// stalled connection.
func TestStallNeedsAnObservedStandstill(t *testing.T) {
	for _, tc := range []struct {
		name    string
		at      []float64
		bytes   []uint64
		stalls  int
		longest float64
	}{
		{"steady growth sampled every 500 ms", []float64{0, 500, 1000, 1500}, []uint64{0, 1e5, 2e5, 3e5}, 0, 0},
		{"steady growth sampled every 2 s", []float64{0, 2000, 4000, 6000}, []uint64{0, 1e5, 2e5, 3e5}, 0, 0},
		{"sampler paused for 2.5 s between two growing samples",
			[]float64{0, 100, 200, 2700, 2800}, []uint64{0, 1e5, 2e5, 3e5, 4e5}, 0, 0},
		{"sampler paused right after one flat sample",
			[]float64{0, 100, 200, 300, 2800, 2900}, []uint64{0, 1e5, 2e5, 2e5, 3e5, 4e5}, 0, 0},
		{"standstill seen on both sides of a sampler pause",
			[]float64{0, 100, 200, 300, 2800, 2900}, []uint64{0, 1e5, 2e5, 2e5, 2e5, 3e5}, 1, 2600},
		{"flat tail", []float64{0, 100, 200, 300, 1300, 2300}, []uint64{0, 1e5, 2e5, 2e5, 2e5, 2e5}, 1, 2100},
		{"standstill at a coarse interval",
			[]float64{0, 500, 1000, 1500, 2000, 2500}, []uint64{0, 1e5, 1e5, 1e5, 1e5, 2e5}, 1, 1500},
		{"no first byte for 600 ms", []float64{0, 100, 600, 700}, []uint64{0, 0, 0, 1e5}, 1, 600},
	} {
		m := Derive(timed(tc.at, tc.bytes), false)
		if m.Stalls != tc.stalls || m.LongestStallMs != tc.longest {
			t.Errorf("%s: %d stalls, longest %.0f ms; want %d, %.0f ms", tc.name, m.Stalls, m.LongestStallMs, tc.stalls, tc.longest)
		}
	}
}

// Where the kernel does not count acknowledged bytes (macOS), an upload's
// progress is what went out for the first time. The probe's own counter
// runs ahead of it by the socket buffer, and retransmissions are not
// progress.
func TestUploadProgressWithoutBytesAcked(t *testing.T) {
	at := func(ms float64, app, sent, retrans uint64) Sample {
		s := Sample{TMs: ms, AppTx: app}
		s.Set(BytesSent, sent)
		s.Set(BytesRetrans, retrans)
		return s
	}
	series := []Sample{at(0, 0, 0, 0), at(100, 4e6, 1e6, 0), at(900, 4e6, 1.5e6, 0.5e6), at(1000, 4e6, 4.5e6, 0.5e6)}
	m := Derive(series, true)
	if m.LongestStallMs != 800 || m.ProgressBytes != 4e6 {
		t.Errorf("stall %.0f ms, progress %d; want 800 ms while only retransmissions went out, and 4 MB", m.LongestStallMs, m.ProgressBytes)
	}
}

// Delivered finds when an upload's data had gone out, whatever came later:
// a flat wait, then the few bytes that close a TLS connection.
func TestDelivered(t *testing.T) {
	at := func(ms float64, acked uint64) Sample {
		s := Sample{TMs: ms}
		s.Set(BytesAcked, acked)
		return s
	}
	series := []Sample{at(0, 0), at(100, 9e6), at(200, 20e6), at(1700, 20e6), at(1701, 20e6+31)}
	if i := Delivered(series, true); i != 2 {
		t.Errorf("Delivered = %d, want 2", i)
	}
	if i := Delivered(nil, true); i != -1 {
		t.Errorf("Delivered of nothing = %d, want -1", i)
	}
}
