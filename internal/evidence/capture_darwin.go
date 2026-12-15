//go:build darwin

package evidence

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/bpf"
)

// Start opens a BPF device on the interface, attaches the probe-traffic
// filter and captures until ctx ends. It needs root, or read access to
// /dev/bpf* (which Wireshark's ChmodBPF grants). gopacket's bsdbpf is not
// used: it panics when no device can be opened and cannot set a filter.
// Not yet checked on Wi-Fi interfaces.
func (c *Capturer) Start(ctx context.Context, iface string) error {
	if iface == "" {
		return errors.New("no capture interface: set capture.interface")
	}
	fd, err := openBPF()
	if err != nil {
		return err
	}
	fail := func(what string, err error) error {
		syscall.Close(fd)
		return fmt.Errorf("%s on %s: %w", what, iface, err)
	}
	buflen, err := syscall.SetBpfBuflen(fd, 1<<20)
	if err != nil {
		return fail("setting the BPF buffer", err)
	}
	if err := syscall.SetBpfInterface(fd, iface); err != nil {
		return fail("binding BPF", err)
	}
	if err := syscall.SetBpfImmediate(fd, 1); err != nil {
		return fail("setting BPF immediate mode", err)
	}
	if err := syscall.SetBpfTimeout(fd, &syscall.Timeval{Usec: 250000}); err != nil {
		return fail("setting the BPF read timeout", err)
	}
	if dlt, err := syscall.BpfDatalink(fd); err != nil || dlt != syscall.DLT_EN10MB {
		return fail("checking the link type", fmt.Errorf("link type %d is not Ethernet (err %v)", dlt, err))
	}
	raw, err := bpf.Assemble(Filter(c.cfg.PortLo, c.cfg.PortHi, c.cfg.SnapLen))
	if err != nil {
		return fail("assembling the filter", err)
	}
	prog := make([]syscall.BpfInsn, len(raw))
	for i, r := range raw {
		prog[i] = syscall.BpfInsn{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	if err := syscall.SetBpf(fd, prog); err != nil {
		return fail("attaching the probe-traffic filter", err)
	}
	c.mu.Lock()
	c.running = true
	c.mu.Unlock()
	go func() {
		defer syscall.Close(fd)
		var rerr error
		defer func() { c.stopped(rerr) }()
		buf := make([]byte, buflen)
		hdrSize := int(unsafe.Sizeof(syscall.BpfHdr{}))
		for ctx.Err() == nil {
			n, err := syscall.Read(fd, buf)
			if err != nil {
				if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) {
					continue
				}
				if ctx.Err() == nil {
					rerr = fmt.Errorf("reading BPF on %s: %w", iface, err)
				}
				return
			}
			for off := 0; off+hdrSize <= n; {
				h := (*syscall.BpfHdr)(unsafe.Pointer(&buf[off]))
				start := off + int(h.Hdrlen)
				end := start + int(h.Caplen)
				if end > n {
					break
				}
				ts := time.Unix(int64(h.Tstamp.Sec), int64(h.Tstamp.Usec)*1000)
				// ingest copies the frame into its ring chunk, so buf can be reused.
				c.ingest(ts, int(h.Datalen), buf[start:end])
				off += bpfWordAlign(int(h.Hdrlen) + int(h.Caplen))
			}
		}
	}()
	return nil
}

// bpfWordAlign rounds up to BPF_ALIGNMENT, sizeof(int32) on macOS.
func bpfWordAlign(x int) int { return (x + 3) &^ 3 }

// openBPF opens the first free /dev/bpf device, read-write as tcpdump does,
// falling back to read-only.
func openBPF() (int, error) {
	var last error = syscall.ENOENT // reported if no /dev/bpf device exists at all
	for i := range 256 {
		name := fmt.Sprintf("/dev/bpf%d", i)
		fd, err := syscall.Open(name, syscall.O_RDWR, 0)
		if errors.Is(err, syscall.EACCES) {
			fd, err = syscall.Open(name, syscall.O_RDONLY, 0)
		}
		if err == nil {
			return fd, nil
		}
		if errors.Is(err, syscall.ENOENT) {
			break
		}
		last = err
	}
	return -1, fmt.Errorf("opening /dev/bpf* (run with sudo, or install Wireshark's ChmodBPF): %w", last)
}
