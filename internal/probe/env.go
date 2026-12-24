// Package probe implements the stallhound probes.
package probe

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/tcpinfo"
)

// FlowTracker learns which local ports belong to probe connections, and
// where each connects to, so the packet capture keeps probe traffic only.
type FlowTracker interface {
	// Register is called before a connection is dialled from localPort to
	// remote.
	Register(localPort int, remote netip.AddrPort)
	// Forget is called when that dial failed: nothing opened.
	Forget(localPort int)
	// Release is called when a connection that opened has closed.
	Release(localPort int)
}

// Env is what every probe needs.
type Env struct {
	Cfg     *config.Config
	Version string
	Log     *slog.Logger
	Flows   FlowTracker // may be nil
	Budget  *Budget
	DNS     *Resolver
	ASN     *ASNResolver
	// WANCapacityMbps is the configured line speed used for load ratios; 0
	// when it is not configured.
	WANCapacityMbps float64
	// DownLine stands in for the line speed of downloads when none is
	// configured. The runner sets it once the download batches are done.
	DownLine LineEstimate
	// UpBaseline is the run's fastest upload, which repeats of an upload are
	// compared with. The runner sets it once the uploads are done.
	UpBaseline *record.Baseline
	// TraceURL is a page that reports the public address a request came
	// from. It shows whether two tests used two lines.
	TraceURL string
	// Watch, when set, is told about every flow connection as it opens.
	// It is called from the flow's goroutine and must not block.
	Watch func(FlowStart)

	portMu   sync.Mutex
	nextPort int
	batchSeq atomic.Uint64
}

// NewEnv builds an Env with its helpers.
func NewEnv(cfg *config.Config, version string, log *slog.Logger) *Env {
	e := &Env{Cfg: cfg, Version: version, Log: log}
	e.TraceURL = defaultTraceURL
	e.Budget = NewBudget()
	e.nextPort = cfg.Capture.PortLo + int(time.Now().UnixNano()%int64(cfg.Capture.PortHi-cfg.Capture.PortLo+1))
	e.DNS = NewResolver(cfg.DNS.PublicResolver, cfg.Plugins.AltPath.Reserved())
	e.ASN = NewASNResolver(cfg.ASNLookup != "off")
	return e
}

// UserAgent identifies the probe to target operators.
func (e *Env) UserAgent() string { return "stallhound/" + e.Version }

// NewBatchID returns a short unique batch identifier.
func (e *Env) NewBatchID() string {
	return fmt.Sprintf("b-%04x%02x", time.Now().Unix()&0xffff, e.batchSeq.Add(1)&0xff)
}

func (e *Env) allocPort() int {
	e.portMu.Lock()
	defer e.portMu.Unlock()
	p := e.nextPort
	e.nextPort++
	if e.nextPort > e.Cfg.Capture.PortHi {
		e.nextPort = e.Cfg.Capture.PortLo
	}
	return p
}

// DialOpts select how a probe connection is made.
type DialOpts struct {
	Family    string // "ipv4" or "ipv6"
	SourceIP  string // optional local address (alternate-path tests)
	LocalPort int    // optional fixed local port (fixed-source-port tests)
	Timeout   time.Duration
}

// Conn is an instrumented probe connection: it counts bytes, samples
// TCP_INFO from dial to close, and tells the capture which port it uses.
type Conn struct {
	*net.TCPConn
	DialStart  time.Time
	ConnectDur time.Duration
	LocalPort  int

	env     *Env
	rx, tx  atomic.Uint64
	sampler *tcpinfo.Sampler
	closed  chan struct{}
	once    sync.Once
}

func (c *Conn) Read(b []byte) (int, error) {
	n, err := c.TCPConn.Read(b)
	c.rx.Add(uint64(n))
	return n, err
}

func (c *Conn) Write(b []byte) (int, error) {
	n, err := c.TCPConn.Write(b)
	c.tx.Add(uint64(n))
	return n, err
}

// Close takes the final TCP_INFO sample, then closes the socket.
func (c *Conn) Close() error {
	var err error
	c.once.Do(func() {
		c.sampler.Stop()
		err = c.TCPConn.Close()
		if c.env.Flows != nil {
			c.env.Flows.Release(c.LocalPort)
		}
		close(c.closed)
	})
	return err
}

// Series returns the TCP_INFO series collected so far.
func (c *Conn) Series() []tcpinfo.Sample { return c.sampler.Series() }

// WaitClosed waits for the connection to be closed, closing it itself after d.
func (c *Conn) WaitClosed(d time.Duration) {
	select {
	case <-c.closed:
	case <-time.After(d):
		c.Close()
	}
}

func network(family string) string {
	if family == "ipv6" {
		return "tcp6"
	}
	return "tcp4"
}

// Dial opens an instrumented connection to ip:port. The local port comes
// from the reserved probe range unless a fixed one is requested.
func (e *Env) Dial(ctx context.Context, addr netip.AddrPort, o DialOpts) (*Conn, error) {
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	var src net.IP
	if o.SourceIP != "" {
		src = net.ParseIP(o.SourceIP)
	}
	attempts := 8
	if o.LocalPort != 0 {
		attempts = 1
	}
	var lastErr error
	for range attempts {
		port := o.LocalPort
		if port == 0 {
			port = e.allocPort()
		}
		if e.Flows != nil {
			e.Flows.Register(port, addr)
		}
		d := net.Dialer{
			Timeout:   o.Timeout,
			KeepAlive: -1,
			LocalAddr: &net.TCPAddr{IP: src, Port: port},
			Control:   reuseAddr,
		}
		start := time.Now()
		nc, err := d.DialContext(ctx, network(o.Family), addr.String())
		if err != nil {
			if e.Flows != nil {
				e.Flows.Forget(port) // nothing opened: no grace period
			}
			lastErr = err
			if errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.EADDRNOTAVAIL) && src == nil {
				continue // port busy: try the next one
			}
			return nil, err
		}
		tc := nc.(*net.TCPConn)
		if o.LocalPort != 0 {
			// Close with a reset so the port is free for the next repeat
			// instead of sitting in TIME_WAIT.
			tc.SetLinger(0)
		}
		c := &Conn{TCPConn: tc, DialStart: start, ConnectDur: time.Since(start), LocalPort: port,
			env: e, closed: make(chan struct{})}
		c.sampler = tcpinfo.Start(start, e.Cfg.Sampling.TCPInfoInterval.D(), tcpinfo.NewReader(tc), &c.rx, &c.tx)
		return c, nil
	}
	return nil, lastErr
}

// isReset reports whether an error means the peer or a middlebox tore the
// connection down.
func isReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNABORTED)
}
