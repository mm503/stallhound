//go:build !darwin

package probe

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// pingDF is only needed on macOS, where pro-bing cannot set Don't Fragment.
func pingDF(context.Context, netip.Addr, int, int, time.Duration, time.Duration) (pingStats, error) {
	return pingStats{}, errors.New("pingDF is macOS only")
}
