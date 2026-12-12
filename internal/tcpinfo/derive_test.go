package tcpinfo

import (
	"encoding/json"
	"math"
	"testing"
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
