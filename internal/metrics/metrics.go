// Package metrics exposes stallhound's Prometheus metrics.
package metrics

import (
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// maxEdges bounds the edge_ip label per target.
const maxEdges = 16

// Metrics holds every collector.
type Metrics struct {
	Reg *prometheus.Registry

	connections   *prometheus.CounterVec
	goodput       *prometheus.HistogramVec
	ooo           *prometheus.HistogramVec
	stall         *prometheus.HistogramVec
	uploadRetrans *prometheus.HistogramVec
	connect       *prometheus.HistogramVec
	ttfb          *prometheus.HistogramVec
	edgeBad       *prometheus.CounterVec
	icmpLoss      *prometheus.GaugeVec
	icmpRTT       *prometheus.HistogramVec
	episode       *prometheus.GaugeVec
	wanLoad       *prometheus.GaugeVec
	opticsRx      *prometheus.GaugeVec
	budget        prometheus.Gauge

	mu    sync.Mutex
	edges map[string][]string // target -> edge IPs, most recent last
}

// New registers all metrics on a fresh registry.
func New() *Metrics {
	m := &Metrics{Reg: prometheus.NewRegistry(), edges: map[string][]string{}}
	tgfd := []string{"target", "group", "family", "direction"}
	tgf := []string{"target", "group", "family"}
	hist := func(name, help string, buckets []float64, labels []string) *prometheus.HistogramVec {
		return prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: name, Help: help, Buckets: buckets}, labels)
	}
	latency := []float64{.002, .005, .01, .02, .05, .1, .2, .5, 1, 2, 3, 5, 10}
	m.connections = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "stallhound_connections_total",
		Help: "Probe connections by class."}, append(slices.Clone(tgfd), "class"))
	m.goodput = hist("stallhound_goodput_mbps", "Mean goodput per connection, Mbps.",
		[]float64{.1, .5, 1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000}, tgfd)
	m.ooo = hist("stallhound_ooo_ratio", "Out-of-order segment ratio per download connection.",
		[]float64{.001, .005, .01, .02, .05, .1, .2, .3, .5}, tgf)
	m.stall = hist("stallhound_stall_seconds", "Longest stall per connection, seconds.",
		[]float64{.5, 1, 2, 5, 10, 15, 30, 60}, tgf)
	m.uploadRetrans = hist("stallhound_upload_retrans_ratio", "Retransmitted share of uploaded bytes.",
		[]float64{.0005, .001, .005, .01, .02, .05, .1, .2}, []string{"target"})
	m.connect = hist("stallhound_connect_seconds", "TCP connect time; 1 s or more means a SYN was retransmitted.",
		latency, []string{"target", "family"})
	m.ttfb = hist("stallhound_ttfb_seconds", "Time to first response byte.", latency, []string{"target", "family"})
	m.edgeBad = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "stallhound_edge_bad_connections_total",
		Help: "Stalled, crawling, lossy or failed connections by edge IP (16 most recent per target)."},
		[]string{"target", "edge_ip"})
	m.icmpLoss = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "stallhound_icmp_loss_ratio",
		Help: "ICMP echo loss over the last window."}, []string{"target", "size"})
	m.icmpRTT = hist("stallhound_icmp_rtt_seconds", "ICMP echo round-trip time.",
		[]float64{.001, .002, .005, .01, .02, .05, .1, .2, .5, 1}, []string{"target", "size"})
	m.episode = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "stallhound_episode_active",
		Help: "1 while an episode is open."}, []string{"pattern", "segment", "group"})
	m.wanLoad = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "stallhound_wan_load_ratio",
		Help: "Interface throughput as a share of capacity."}, []string{"interface"})
	m.opticsRx = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "stallhound_optics_rx",
		Help: "ISP gateway optical receive power, on the gateway's own scale."}, []string{"device"})
	m.budget = prometheus.NewGauge(prometheus.GaugeOpts{Name: "stallhound_budget_bytes_used",
		Help: "Probe traffic counted against today's budget."})
	m.Reg.MustRegister(m.connections, m.goodput, m.ooo, m.stall, m.uploadRetrans, m.connect, m.ttfb, m.edgeBad,
		m.icmpLoss, m.icmpRTT, m.episode, m.wanLoad, m.opticsRx, m.budget)
	return m
}

// Conn records one classified connection.
func (m *Metrics) Conn(c *record.Conn) {
	m.connections.WithLabelValues(c.Target, c.Group, c.Family, c.Direction, c.Class).Inc()
	if c.ConnectMs != nil {
		m.connect.WithLabelValues(c.Target, c.Family).Observe(*c.ConnectMs / 1000)
	}
	if c.Probe == config.KindTCPConnect {
		return
	}
	if c.TTFBMs != nil {
		m.ttfb.WithLabelValues(c.Target, c.Family).Observe(*c.TTFBMs / 1000)
	}
	if c.Class != record.ClassFailed {
		m.goodput.WithLabelValues(c.Target, c.Group, c.Family, c.Direction).Observe(c.GoodputMbps)
		m.stall.WithLabelValues(c.Target, c.Group, c.Family).Observe(c.LongestStallMs / 1000)
	}
	if c.OOORatio != nil && c.Direction == "download" {
		m.ooo.WithLabelValues(c.Target, c.Group, c.Family).Observe(*c.OOORatio)
	}
	if c.UploadLoss != nil {
		m.uploadRetrans.WithLabelValues(c.Target).Observe(*c.UploadLoss)
	}
	if record.IsBad(c.Class) && c.Remote != "" {
		m.edge(c.Target, c.Edge())
	}
}

func (m *Metrics) edge(target, ip string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.edges[target]
	if i := slices.Index(l, ip); i >= 0 {
		l = slices.Delete(l, i, i+1)
	}
	l = append(l, ip)
	for len(l) > maxEdges {
		m.edgeBad.DeleteLabelValues(target, l[0])
		l = l[1:]
	}
	m.edges[target] = l
	m.edgeBad.WithLabelValues(target, ip).Inc()
}

// ICMP records one window of echoes.
func (m *Metrics) ICMP(o *record.Obs, rtts []time.Duration) {
	size := strconv.Itoa(o.Size)
	if o.LossRatio != nil {
		m.icmpLoss.WithLabelValues(o.Target, size).Set(*o.LossRatio)
	}
	for _, r := range rtts {
		m.icmpRTT.WithLabelValues(o.Target, size).Observe(r.Seconds())
	}
}

// Context records a context observation.
func (m *Metrics) Context(o *record.Obs) {
	if o.WANLoad != nil {
		m.wanLoad.WithLabelValues(o.Iface).Set(*o.WANLoad)
	}
	if o.OpticsRx != nil {
		m.opticsRx.WithLabelValues("isp_gateway").Set(*o.OpticsRx)
	}
}

// Episodes replaces the set of active episodes.
func (m *Metrics) Episodes(active []record.Episode) {
	m.episode.Reset()
	for _, e := range active {
		m.episode.WithLabelValues(strconv.Itoa(e.Pattern), e.Segment, e.Group).Set(1)
	}
}

// Budget sets the bytes used today.
func (m *Metrics) Budget(used int64) { m.budget.Set(float64(used)) }
