package probe

import "github.com/mm503/stallhound/internal/tcpinfo"

// FlowStart tells a watcher that a flow's connection is up. The watcher can
// poll Conn.Progress and Conn.Last until the connection closes.
type FlowStart struct {
	Batch  string
	Target string
	Group  string
	Family string
	Index  int   // position in its batch, from 0
	Want   int64 // bytes the flow will move; 0 when unbounded
	Retest string
	Conn   *Conn
}

// Progress returns the bytes read and written so far.
func (c *Conn) Progress() (rx, tx uint64) { return c.rx.Load(), c.tx.Load() }

// Last returns the latest kernel sample.
func (c *Conn) Last() (tcpinfo.Sample, bool) { return c.sampler.Last() }
