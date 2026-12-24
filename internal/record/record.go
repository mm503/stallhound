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
	ErrDNS     = "dns"     // the server's name did not resolve
	ErrSetup   = "setup"   // preparing the batch failed in some other way
)

// StageSetup marks the record of a batch that failed while it was being
// prepared (token, redirects, DNS): no measured connection opened, and
// ErrKind says what went wrong in the preparing requests.
const StageSetup = "setup"

// IsBad reports whether a class makes a connection bad: one that counts
// toward a batch's bad share and a verdict. A reset is not bad by this
// test (a reset of every connection at once is its own pattern), but it
// does trigger follow-ups.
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
	// Stage is StageSetup when this is not a measured connection but the
	// record of a batch that could not be prepared; empty otherwise.
	Stage string `json:"stage,omitempty"`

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

	// SelfLoad is the batch's own aggregate goodput as a share of WAN
	// capacity; absent when the capacity is unknown.
	SelfLoad *float64 `json:"self_load,omitempty"`
	// Baseline is what a connection with no siblings is compared with: for
	// an upload, the fastest other upload of the run. Nil when there is none.
	Baseline *Baseline `json:"baseline,omitempty"`
	// Retest names the follow-up test that made this connection; such
	// connections do not count toward episodes.
	Retest   string `json:"retest,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// Baseline is one transfer that others are compared with.
type Baseline struct {
	Target string  `json:"target"`
	Family string  `json:"family"`
	Mbps   float64 `json:"mbps"`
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
	ObsCapture = "capture"
	ObsRetest  = "retest"
	ObsNDT     = "ndt7"
)

// Event names.
const (
	EventFailover = "failover"
	EventSteering = "cdn_steering"
)

// Obs is one auxiliary observation; Kind says which fields are meaningful.
type Obs struct {
	TS     time.Time `json:"ts"`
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

	Capture *Capture `json:"capture,omitempty"`
	Retest  *Retest  `json:"retest,omitempty"`
	NDT     *NDT     `json:"ndt,omitempty"`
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

// Retest is the result of one follow-up test. Target and Source tie it to
// what it re-tested: a result says something about that target's fault only.
// Either may be empty in a result that is not tied to one target or batch.
type Retest struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
	// Source is the batch of the connection the test followed up on.
	Source    string   `json:"source_batch,omitempty"`
	Group     string   `json:"group,omitempty"`
	Edge      string   `json:"edge,omitempty"`
	Family    string   `json:"family,omitempty"`
	LocalPort int      `json:"local_port,omitempty"`
	Total     int      `json:"total"`
	Bad       int      `json:"bad"`
	Lossy     int      `json:"lossy,omitempty"` // of the Bad ones, those bad only for packets out of order (ClassLossy)
	MeanOOO   *float64 `json:"mean_ooo,omitempty"`
	Note      string   `json:"note,omitempty"`
	// Line says, for an alt_path re-test, whether it was shown to have left
	// by the other line: LineProven or LineUnproven. Empty counts as unproven.
	Line string `json:"line,omitempty"`
	// Server is the server address the test connected to when that was a
	// reserved one instead of Edge's own set; empty otherwise.
	Server string `json:"server,omitempty"`
}

// What is known about the line a backup test used. A test shown to have
// used the main line is LineSame: it is dropped and never becomes a Retest.
const (
	LineProven   = "proven"
	LineUnproven = "unproven"
	LineSame     = "same"
)

// ShortSlowMs is how much longer than its line's median a short request has
// to take to count as slow. A lost packet that is sent again usually costs
// about 200 ms or more.
const ShortSlowMs = 150

// Short is the short-request check over one line.
type Short struct {
	Target string `json:"target"`
	Host   string `json:"host"` // the server name asked
	Group  string `json:"group"`
	Family string `json:"family"`
	// Backup says the requests were sent over the second line, and Line
	// whether that was shown: LineProven or LineUnproven.
	Backup bool   `json:"backup,omitempty"`
	Line   string `json:"line,omitempty"`
	// Server is the reserved server address the backup line's requests went
	// to; empty when they went to the main line's servers.
	Server string `json:"server,omitempty"`
	Sent   int    `json:"sent"`
	// Slow counts the requests at least ShortSlowMs over the median and the
	// Failed ones, which never got their whole answer.
	Slow   int `json:"slow"`
	Failed int `json:"failed,omitempty"`
	// Batches is how many groups of parallel requests were sent, and
	// SlowBatches in how many of them a request was slow. One moment's
	// trouble can delay a whole batch, so this counts the moments.
	Batches     int `json:"batches"`
	SlowBatches int `json:"slow_batches"`
	// MedianMs and SlowestMs are from dial start to first byte, over the
	// requests that were answered. Both are nil when none was: an absent
	// time is not zero.
	MedianMs  *float64 `json:"median_ms,omitempty"`
	SlowestMs *float64 `json:"slowest_ms,omitempty"`
}

// Follow-up test kinds.
const (
	RetestEdgePin    = "edge_pin"
	RetestOtherEdges = "other_edges"
	RetestFixedPort  = "fixed_port"
	RetestFamilySwap = "family_swap"
	RetestAltPath    = "alt_path"
	RetestRepeat     = "repeat" // the same upload again
)

// NDT summarises one M-Lab test from the server's side.
type NDT struct {
	Server             string   `json:"server"`
	DownloadMbps       float64  `json:"download_mbps"`
	UploadMbps         float64  `json:"upload_mbps"`
	SenderRetransRatio *float64 `json:"sender_retrans_ratio,omitempty"` // server retransmissions during download
	ServerMinRTTMs     *float64 `json:"server_min_rtt_ms,omitempty"`
}
