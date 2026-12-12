//go:build !linux

package tcpinfo

import "net"

// NewReader returns nil off Linux: every kernel field is reported absent and
// metrics fall back to the probe's own byte counters.
func NewReader(*net.TCPConn) ReadFunc { return nil }

// Supported reports whether this build reads kernel TCP statistics.
const Supported = false
