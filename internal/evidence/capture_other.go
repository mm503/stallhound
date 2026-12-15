//go:build !linux && !darwin

package evidence

import (
	"context"
	"errors"
)

// Start is only available on Linux (AF_PACKET) and macOS (BPF).
func (c *Capturer) Start(context.Context, string) error {
	return errors.New("packet capture needs Linux or macOS")
}
