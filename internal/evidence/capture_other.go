//go:build !linux

package evidence

import (
	"context"
	"errors"
)

// Start is only available on Linux, where AF_PACKET exists.
func (c *Capturer) Start(context.Context, string) error {
	return errors.New("packet capture needs Linux (AF_PACKET)")
}
