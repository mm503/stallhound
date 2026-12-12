//go:build unix

package probe

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// reuseAddr lets a probe rebind a local port that a previous probe
// connection left in TIME_WAIT.
func reuseAddr(_, _ string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	}); err != nil {
		return err
	}
	return serr
}
