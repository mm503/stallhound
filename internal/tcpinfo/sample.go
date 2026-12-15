// Package tcpinfo samples kernel TCP_INFO per connection and derives
// per-connection metrics from the resulting time series.
package tcpinfo

import (
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Field indexes one kernel TCP_INFO field in a Sample.
type Field int

const (
	State Field = iota
	CAState
	Retransmits
	Backoff
	SndMSS
	RcvMSS
	AdvMSS
	PMTU
	Lost
	LastDataRecv // ms since the last data segment arrived
	RTT          // µs
	RTTVar       // µs
	SndCwnd
	RcvRTT // µs
	RcvSpace
	TotalRetrans
	BytesAcked
	BytesReceived
	MinRTT // µs
	DataSegsIn
	BytesSent
	BytesRetrans
	DsackDups
	ReordSeen
	RcvOOOPack
	RcvWnd
	RxOOOBytes    // macOS: bytes received out of order
	TxRetransPkts // macOS: packets retransmitted
	NumFields
)

var fieldNames = [NumFields]string{
	"state", "ca_state", "retransmits", "backoff", "snd_mss", "rcv_mss",
	"advmss", "pmtu", "lost", "last_data_recv", "rtt", "rttvar", "snd_cwnd",
	"rcv_rtt", "rcv_space", "total_retrans", "bytes_acked", "bytes_received",
	"min_rtt", "data_segs_in", "bytes_sent", "bytes_retrans", "dsack_dups",
	"reord_seen", "rcv_ooopack", "rcv_wnd", "rx_ooo_bytes", "tx_retrans_pkts",
}

// Sample is one reading of a connection. Fields the running kernel does not
// report are absent (see Get), never zero.
type Sample struct {
	TMs   float64 // ms since dial
	AppRx uint64  // bytes read from the socket by the probe
	AppTx uint64  // bytes written to the socket by the probe
	has   uint32
	v     [NumFields]uint64
}

// Set records a field as present.
func (s *Sample) Set(f Field, v uint64) {
	s.v[f] = v
	s.has |= 1 << uint(f)
}

// Get returns a field and whether the kernel reported it.
func (s *Sample) Get(f Field) (uint64, bool) {
	return s.v[f], s.has&(1<<uint(f)) != 0
}

// Last returns the most recent sample.
func (s *Sampler) Last() (Sample, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.series) == 0 {
		return Sample{}, false
	}
	return s.series[len(s.series)-1], true
}

// OOO is the out-of-order ratio so far: segments where the kernel counts
// them (Linux), else bytes (macOS). ok is false when neither is reported.
func OOO(s *Sample) (float64, bool) {
	if ooo, ok := s.Get(RcvOOOPack); ok {
		if segs, ok := s.Get(DataSegsIn); ok && segs > 0 {
			return float64(ooo) / float64(segs), true
		}
	}
	if ob, ok := s.Get(RxOOOBytes); ok {
		if rb, ok := s.Get(BytesReceived); ok && rb > 0 {
			return float64(ob) / float64(rb), true
		}
	}
	return 0, false
}

// MarshalJSON writes present fields only.
func (s Sample) MarshalJSON() ([]byte, error) {
	b := make([]byte, 0, 512)
	b = append(b, `{"t_ms":`...)
	b = strconv.AppendFloat(b, s.TMs, 'f', 1, 64)
	b = append(b, `,"app_rx":`...)
	b = strconv.AppendUint(b, s.AppRx, 10)
	b = append(b, `,"app_tx":`...)
	b = strconv.AppendUint(b, s.AppTx, 10)
	for f := Field(0); f < NumFields; f++ {
		if v, ok := s.Get(f); ok {
			b = append(b, ',', '"')
			b = append(b, fieldNames[f]...)
			b = append(b, '"', ':')
			b = strconv.AppendUint(b, v, 10)
		}
	}
	return append(b, '}'), nil
}

// ReadFunc fills the kernel fields of a sample.
type ReadFunc func(*Sample)

// maxSamples bounds memory for very long connections.
const maxSamples = 12000

// Sampler collects a time series for one connection from dial to close.
type Sampler struct {
	start    time.Time
	read     ReadFunc
	rx, tx   *atomic.Uint64
	mu       sync.Mutex
	series   []Sample
	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once
}

// Start begins sampling every interval. rx and tx are the probe's own byte
// counters for the connection.
func Start(start time.Time, interval time.Duration, read ReadFunc, rx, tx *atomic.Uint64) *Sampler {
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}
	s := &Sampler{start: start, read: read, rx: rx, tx: tx,
		stop: make(chan struct{}), done: make(chan struct{})}
	s.take()
	go func() {
		defer close(s.done)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				s.take()
			case <-s.stop:
				return
			}
		}
	}()
	return s
}

func (s *Sampler) take() {
	var smp Sample
	smp.TMs = float64(time.Since(s.start).Microseconds()) / 1000
	smp.AppRx, smp.AppTx = s.rx.Load(), s.tx.Load()
	if s.read != nil {
		s.read(&smp)
	}
	s.mu.Lock()
	if len(s.series) < maxSamples {
		s.series = append(s.series, smp)
	}
	s.mu.Unlock()
}

// Stop takes the final sample and ends sampling. Call it just before the
// socket is closed.
func (s *Sampler) Stop() {
	s.stopOnce.Do(func() {
		close(s.stop)
		<-s.done
		s.take()
	})
}

// Series returns the samples collected so far.
func (s *Sampler) Series() []Sample {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Sample(nil), s.series...)
}
