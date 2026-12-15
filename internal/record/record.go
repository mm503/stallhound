// Package record defines the in-memory records of one run: one Conn per probe
// connection and one Obs per auxiliary observation.
package record

import (
	"net"
	"time"
)

// Connection classes, in rule order.
const (
	ClassFailed  = "failed"
	ClassReset   = "reset"
	ClassStalled = "stalled"
	ClassCrawl   = "crawl"
	ClassLossy   = "lossy"
	ClassSlow    = "slow"
	ClassOK      = "ok"
)

// Classes lists every class.
var Classes = []string{ClassFailed, ClassReset, ClassStalled, ClassCrawl, ClassLossy, ClassSlow, ClassOK}

// Error kinds recorded on a connection.
const (
	ErrConnect = "connect" // TCP connect failed or timed out
	ErrTLS     = "tls"     // TLS handshake failed
	ErrTTFB    = "ttfb"    // established, but no first byte within the timeout
	ErrHTTP    = "http"    // unexpected HTTP status
	ErrReset   = "reset"   // reset or aborted mid-transfer
	ErrTimeout = "timeout" // transfer still incomplete at the deadline
)

// IsBad reports whether a class counts toward opening an episode.
func IsBad(class string) bool {
	switch class {
	case ClassStalled, ClassCrawl, ClassLossy, ClassFailed:
		return true
	}
	return false
}

// Conn is one probe connection.
type Conn struct {
	TS        time.Time `json:"ts"`
	Host      string    `json:"host"`
	Probe     string    `json:"probe"`
	Batch     string    `json:"batch"`
	Target    string    `json:"target"`
	Group     string    `json:"group"`
	Family    string    `json:"family"`
	Direction string    `json:"direction"`
	Local     string    `json:"local,omitempty"`
	Remote    string    `json:"remote,omitempty"`
	ASN       int       `json:"asn,omitempty"`
	Class     string    `json:"class"`
	ErrKind   string    `json:"err_kind,omitempty"`
	Err       string    `json:"err,omitempty"`

	ConnectMs *float64 `json:"connect_ms,omitempty"`
	TLSMs     *float64 `json:"tls_ms,omitempty"`
	TTFBMs    *float64 `json:"ttfb_ms,omitempty"`

	Bytes           int64    `json:"bytes"`
	Complete        bool     `json:"complete"`
	DurationMs      float64  `json:"duration_ms"`
	GoodputMbps     float64  `json:"goodput_mbps"`
	MedianMbps      *float64 `json:"median_interval_mbps,omitempty"`
	Min1sMbps       *float64 `json:"min_1s_mbps,omitempty"`
	BatchMedianMbps float64  `json:"batch_median_mbps"`
	Stalls          int      `json:"stalls,omitempty"`
	LongestStallMs  float64  `json:"longest_stall_ms"`
	OOORatio        *float64 `json:"ooo_ratio,omitempty"`
	UploadLoss      *float64 `json:"upload_loss_ratio,omitempty"`
	WindowStuck     bool     `json:"window_stuck,omitempty"`
	RcvSpaceMax     *uint64  `json:"rcv_space_max,omitempty"`
	RTTMs           *float64 `json:"rtt_ms,omitempty"`
	MinRTTMs        *float64 `json:"min_rtt_ms,omitempty"`
	QueueP95Ms      *float64 `json:"queue_p95_ms,omitempty"`
	RcvMSS          *uint64  `json:"rcv_mss,omitempty"`
	SndMSS          *uint64  `json:"snd_mss,omitempty"`
	PMTU            *uint64  `json:"pmtu,omitempty"`
	TotalRetrans    *uint64  `json:"total_retrans,omitempty"`

	// WANLoad is the WAN load ratio just before the batch started.
	WANLoad *float64 `json:"wan_load,omitempty"`
	// SelfLoad is the batch's own aggregate goodput as a share of WAN
	// capacity; absent when the capacity is unknown.
	SelfLoad *float64 `json:"self_load,omitempty"`
	// Retest names the follow-up test that made this connection; such
	// connections do not count toward episodes.
	Retest   string `json:"retest,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// Edge returns the remote IP without the port.
func (c *Conn) Edge() string {
	h, _, err := net.SplitHostPort(c.Remote)
	if err != nil {
		return c.Remote
	}
	return h
}

// Observation kinds.
const (
	ObsICMP    = "icmp"
	ObsContext = "context"
	ObsDNS     = "dns"
	ObsEvent   = "event"
	ObsEpisode = "episode"
	ObsCapture = "capture"
	ObsRetest  = "retest"
	ObsNDT     = "ndt7"
)

// Event names.
const (
	EventFailover       = "failover"
	EventShaperDisabled = "shaper_disabled"
	EventShaperEnabled  = "shaper_enabled"
	EventSteering       = "cdn_steering"
)

// Obs is one auxiliary observation; Kind says which fields are meaningful.
type Obs struct {
	TS     time.Time `json:"ts"`
	Host   string    `json:"host"`
	Kind   string    `json:"kind"`
	Target string    `json:"target,omitempty"`
	Group  string    `json:"group,omitempty"`
	Family string    `json:"family,omitempty"`

	// icmp: one window of echoes at one size.
	Size      int      `json:"size,omitempty"`
	Sent      int      `json:"sent,omitempty"`
	Recv      int      `json:"recv,omitempty"`
	LossRatio *float64 `json:"loss_ratio,omitempty"`
	RTTMs     *float64 `json:"rtt_ms,omitempty"`

	// context
	Iface     string            `json:"iface,omitempty"`
	WANLoad   *float64          `json:"wan_load,omitempty"`
	RxMbps    *float64          `json:"rx_mbps,omitempty"`
	TxMbps    *float64          `json:"tx_mbps,omitempty"`
	IfErrors  *uint64           `json:"if_errors,omitempty"` // errors and drops since the previous reading
	OpticsRx  *float64          `json:"optics_rx,omitempty"`
	OpticsTx  *float64          `json:"optics_tx,omitempty"`
	OpticsLow *float64          `json:"optics_low_threshold,omitempty"`
	Gateways  map[string]string `json:"gateways,omitempty"`

	// event
	Event  string `json:"event,omitempty"`
	Detail string `json:"detail,omitempty"`

	// dns
	SystemIPs []string `json:"system_ips,omitempty"`
	PublicIPs []string `json:"public_ips,omitempty"`
	CNAME     string   `json:"cname,omitempty"`
	Disagree  bool     `json:"resolvers_disagree,omitempty"`

	Episode *Episode `json:"episode,omitempty"`
	Capture *Capture `json:"capture,omitempty"`
	Retest  *Retest  `json:"retest,omitempty"`
	NDT     *NDT     `json:"ndt,omitempty"`
}

// Episode is a logged episode transition (state open, update or close).
type Episode struct {
	ID         string    `json:"id"`
	State      string    `json:"state"`
	Group      string    `json:"group"`
	Start      time.Time `json:"start"`
	End        time.Time `json:"end,omitzero"`
	Pattern    int       `json:"pattern"`
	Name       string    `json:"name"`
	Segment    string    `json:"segment"`
	Confidence string    `json:"confidence"`
	BadShare   float64   `json:"bad_share"`
	Evidence   []string  `json:"evidence,omitempty"`
}

// Capture is the outcome of an evidence capture.
type Capture struct {
	Bundle  string `json:"bundle"`
	Target  string `json:"target"`
	Edge    string `json:"edge,omitempty"`
	Trigger string `json:"trigger"`
	// Gap ratios: share of inbound data segments that arrived after a hole.
	LocalGapRatio *float64 `json:"local_gap_ratio,omitempty"`
	WANGapRatio   *float64 `json:"wan_gap_ratio,omitempty"`
	WANSegments   int      `json:"wan_segments,omitempty"`
	// LossAt is where loss first appears: upstream_of_firewall,
	// between_firewall_and_host, none or unknown.
	LossAt string `json:"loss_at,omitempty"`
}

// Loss locations.
const (
	LossUpstream = "upstream_of_firewall"
	LossLAN      = "between_firewall_and_host"
	LossNone     = "none"
	LossUnknown  = "unknown"
)

// Retest is the result of one follow-up test.
type Retest struct {
	Kind      string   `json:"kind"`
	Target    string   `json:"target"`
	Group     string   `json:"group,omitempty"`
	Edge      string   `json:"edge,omitempty"`
	Family    string   `json:"family,omitempty"`
	LocalPort int      `json:"local_port,omitempty"`
	Total     int      `json:"total"`
	Bad       int      `json:"bad"`
	MeanOOO   *float64 `json:"mean_ooo,omitempty"`
	Note      string   `json:"note,omitempty"`
}

// Follow-up test kinds.
const (
	RetestEdgePin    = "edge_pin"
	RetestOtherEdges = "other_edges"
	RetestFixedPort  = "fixed_port"
	RetestFamilySwap = "family_swap"
	RetestAltPath    = "alt_path"
)

// NDT summarises one M-Lab test from the server's side.
type NDT struct {
	Server             string   `json:"server"`
	DownloadMbps       float64  `json:"download_mbps"`
	UploadMbps         float64  `json:"upload_mbps"`
	SenderRetransRatio *float64 `json:"sender_retrans_ratio,omitempty"` // server retransmissions during download
	ServerMinRTTMs     *float64 `json:"server_min_rtt_ms,omitempty"`
}
