package run

import (
	"time"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
)

// Event is something the UI may show while a run goes on.
type Event interface{ event() }

// Phase marks the start of a stage of the run: pre-flight, downloads,
// upload, follow-ups.
type Phase struct{ Name string }

// BatchDone reports a finished batch, with the ping that ran alongside it
// when there was one.
type BatchDone struct {
	Batch *probe.Batch
	Ping  *PingSummary
}

// Skipped reports a check that did not run, and why.
type Skipped struct{ What, Why string }

// Note is a remark worth showing the user.
type Note struct{ Text string }

// ShortProgress says how far the short-request check over one line is.
type ShortProgress struct {
	Target      string
	Family      string // set when the target is tested over both IP families
	Backup      bool
	Done, Total int
}

// ShortDone ends a short-request check: its progress is over. Lines is empty
// when it has no result.
type ShortDone struct {
	Target string
	Family string // set when the target is tested over both IP families
	Lines  []record.Short
}

func (Phase) event()         {}
func (BatchDone) event()     {}
func (Skipped) event()       {}
func (Note) event()          {}
func (ShortProgress) event() {}
func (ShortDone) event()     {}

// Sink receives a run's events. It may be called from several goroutines.
type Sink interface{ Event(Event) }

// PingSummary is one ping series to a target: loss at both sizes and the
// RTT, with the idle RTT measured before the batches for comparison. A nil
// field was not measured.
type PingSummary struct {
	Target           string
	Loss56, Loss1472 *float64
	RTTMs, IdleRTTMs *float64
	Sent, Recv       int // small echoes sent and answered
}

// Trace is a TCP traceroute to an affected edge.
type Trace struct {
	Target, Edge, Text string
	FinalLoss          *float64 // loss at the last hop; nil when unknown
}

// Report is everything one run found, for the final screen.
type Report struct {
	Link       probe.Link
	ConfigPath string
	// LineMbps is the line speed self-congestion was judged by: the
	// configured one when LineConfigured, else the fastest download batch
	// of the run; 0 when neither is known.
	LineMbps       float64
	LineConfigured bool
	// NoFamily is the IP family ("ipv4" or "ipv6") this connection turned
	// out not to have: no target could be reached over it. Empty otherwise.
	NoFamily    string
	Options     Options
	Skipped     []Skipped
	Notes       []string
	Batches     []*probe.Batch
	Pings       map[string]*PingSummary // by batch ID
	Connects    []*record.Conn
	Retests     []record.Retest
	Short       []record.Short      // the short-request check, one per line tested
	ServerPings []assess.ServerPing // pings to the servers bad connections went to
	Captures    []assess.Capture
	Traces      []Trace
	Result      assess.Result
	Next        []string // commands that would settle the result
	WaitFor     string   // the target Next names, when it refused part of this run
	Bytes       int64    // bytes moved by probes
	Elapsed     time.Duration
	PcapPath    string // where --pcap saved the capture, when it did
	Interrupted bool   // the run was cut short
	// Declined is why the run stopped at a question, in words that follow
	// "Stopped": the person chose not to go on. Nothing was tested.
	Declined string
	// Assessed is the number of results the assessment used: batches that
	// finished, neither re-tests nor refused, and short-request checks.
	Assessed int
}
