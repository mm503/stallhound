//go:build linux

package evidence

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/gopacket/gopacket/afpacket"
	"golang.org/x/net/bpf"
)

// Start opens an AF_PACKET ring on the interface and captures until ctx
// ends. It needs CAP_NET_RAW.
func (c *Capturer) Start(ctx context.Context, iface string) error {
	if iface == "" {
		return errors.New("no capture interface: set capture.interface")
	}
	tp, err := afpacket.NewTPacket(
		afpacket.OptInterface(iface),
		afpacket.OptFrameSize(4096),
		afpacket.OptBlockSize(1<<20),
		afpacket.OptNumBlocks(8),
		afpacket.OptPollTimeout(250*time.Millisecond),
		afpacket.SocketRaw,
		afpacket.TPacketVersion3,
	)
	if err != nil {
		return fmt.Errorf("opening AF_PACKET on %s (needs CAP_NET_RAW): %w", iface, err)
	}
	raw, err := bpf.Assemble(Filter(c.cfg.PortLo, c.cfg.PortHi, c.cfg.SnapLen))
	if err == nil {
		err = tp.SetBPF(raw)
	}
	if err != nil {
		tp.Close()
		return fmt.Errorf("attaching the probe-traffic filter: %w", err)
	}
	c.mu.Lock()
	c.running = true
	c.mu.Unlock()
	go func() {
		defer tp.Close()
		var rerr error
		defer func() { c.stopped(rerr) }()
		for ctx.Err() == nil {
			data, ci, err := tp.ZeroCopyReadPacketData()
			if err != nil {
				if errors.Is(err, afpacket.ErrTimeout) {
					continue
				}
				if ctx.Err() == nil {
					rerr = fmt.Errorf("reading AF_PACKET on %s: %w", iface, err)
				}
				return
			}
			c.ingest(ci.Timestamp, ci.Length, data)
		}
	}()
	return nil
}
