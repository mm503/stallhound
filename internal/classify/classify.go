// Package classify assigns each connection a class relative to its batch.
package classify

import (
	"math"
	"sort"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// SaturatedLoad is the share of WAN capacity above which a batch's own
// aggregate goodput fills the link. Loss there is the batch's own congestion
// at the bottleneck, which TCP needs to find its rate, not a path fault.
const SaturatedLoad = 0.80

// Saturated reports whether c's batch filled the WAN link by itself. It is
// false when the capacity, and so the self-load, is unknown.
func Saturated(c *record.Conn) bool { return c.SelfLoad != nil && *c.SelfLoad > SaturatedLoad }

// hurtStallMs is the shortest standstill that shows a connection waited for
// a retransmission: the shortest gap tcpinfo.Derive counts as a stall.
const hurtStallMs = 500

// Hurt reports whether a connection shows that something held it back: it
// did not finish in time, or it stood still for half a second or more.
func Hurt(c *record.Conn) bool { return !c.Complete || c.LongestStallMs >= hurtStallMs }

// HighOOO reports an out-of-order ratio over the threshold on a connection
// it hurt, that the batch's own congestion does not explain. The ratio by
// itself is not a loss rate: one lost packet puts everything in flight
// behind it out of order, so a fast transfer that ends its slow start with
// a few losses, as most do, shows tens of percent and still finishes in a
// second.
func HighOOO(c *record.Conn, th config.Classify) bool {
	return c.OOORatio != nil && *c.OOORatio > th.OOORatio && Hurt(c) && !Saturated(c)
}

// UploadLossy reports an upload loss ratio over the threshold on an upload
// it hurt, that the batch's own congestion does not explain. A short upload
// that ends its slow start with a burst of losses, or crosses Wi-Fi,
// retransmits more than a percent and still finishes at full speed.
func UploadLossy(c *record.Conn, th config.Classify) bool {
	return c.UploadLoss != nil && *c.UploadLoss > th.UploadRetransRatio && Hurt(c) && !Saturated(c)
}

// unmeasured reports a record that never transferred data: the batch could
// not be prepared, or the connection failed before the first byte.
func unmeasured(c *record.Conn) bool {
	if c.Stage == record.StageSetup {
		return true
	}
	switch c.ErrKind {
	case record.ErrConnect, record.ErrTLS, record.ErrTTFB, record.ErrHTTP, record.ErrDNS, record.ErrSetup:
		return true
	}
	return false
}

// Class applies the connection-class rules; the first match wins.
func Class(c *record.Conn, batchMedian float64, th config.Classify) string {
	if unmeasured(c) {
		return record.ClassFailed
	}
	switch c.ErrKind {
	case record.ErrReset:
		return record.ClassReset
	}
	if c.LongestStallMs >= th.StallSeconds*1000 {
		return record.ClassStalled
	}
	if batchMedian > 0 && c.GoodputMbps < th.CrawlFraction*batchMedian {
		return record.ClassCrawl
	}
	if HighOOO(c, th) || UploadLossy(c, th) {
		return record.ClassLossy
	}
	if batchMedian > 0 && c.GoodputMbps < th.SlowFraction*batchMedian {
		return record.ClassSlow
	}
	return record.ClassOK
}

// Stats summarise one batch.
type Stats struct {
	MedianMbps float64            `json:"median_mbps"`
	MinMbps    float64            `json:"min_mbps"`
	CoV        float64            `json:"cov"` // coefficient of variation of goodput
	Shares     map[string]float64 `json:"shares"`
	BadShare   float64            `json:"bad_share"`
}

// Batch sets BatchMedianMbps and Class on every connection of a batch and
// returns the batch statistics. The median is taken over connections that
// got as far as transferring data. A connection with a Baseline is compared
// with that instead: alone in its batch, it is its own median.
func Batch(conns []*record.Conn, th config.Classify) Stats {
	st := Stats{Shares: map[string]float64{}}
	var rates []float64
	for _, c := range conns {
		if !unmeasured(c) {
			rates = append(rates, c.GoodputMbps)
		}
	}
	if len(rates) > 0 {
		sort.Float64s(rates)
		st.MinMbps = rates[0]
		if n := len(rates); n%2 == 1 {
			st.MedianMbps = rates[n/2]
		} else {
			st.MedianMbps = (rates[n/2-1] + rates[n/2]) / 2
		}
		var sum, sq float64
		for _, r := range rates {
			sum += r
		}
		mean := sum / float64(len(rates))
		for _, r := range rates {
			sq += (r - mean) * (r - mean)
		}
		if mean > 0 {
			st.CoV = math.Sqrt(sq/float64(len(rates))) / mean
		}
	}
	for _, c := range conns {
		c.BatchMedianMbps = st.MedianMbps
		beside := st.MedianMbps
		if c.Baseline != nil {
			beside = c.Baseline.Mbps
		}
		c.Class = Class(c, beside, th)
		st.Shares[c.Class] += 1 / float64(len(conns))
		if record.IsBad(c.Class) {
			st.BadShare += 1 / float64(len(conns))
		}
	}
	return st
}
