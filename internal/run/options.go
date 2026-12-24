// Package run carries out one on-demand check: pre-flight, batches, the
// upload, follow-ups and the assessment. It reports progress as events and
// returns a Report for the final screen.
package run

import (
	"fmt"
	"time"

	"github.com/mm503/stallhound/internal/config"
)

// Options are the choices of one check.
type Options struct {
	Args      []string      // target names or URLs from the command line
	Flows     int           // connections per batch; 0 keeps each target's own
	Families  []string      // limit to these IP families; nil keeps each target's own
	Size      config.Size   // bytes per connection; 0 keeps each target's own
	Repeat    int           // batches per target and family
	Every     time.Duration // gap between repeats of one target
	Upload    bool
	Long      bool
	NDT7      bool
	Short     bool // many small requests, to find a few percent that are delayed
	FollowUps bool
	Controls  bool   // add a control target when targets are named
	Pcap      string // save captured probe packets here
	// Config is the --config path as given, or empty. The commands the run
	// suggests repeat it.
	Config string
}

// DefaultOptions are the options of a bare `stallhound`.
func DefaultOptions() Options {
	return Options{Repeat: 1, Every: 30 * time.Second, Upload: true, FollowUps: true, Controls: true}
}

// Validate refuses options that are out of range or break the rate limits.
func (o Options) Validate() error {
	switch {
	case o.Flows < 0:
		return fmt.Errorf("-n %d: must be at least 1", o.Flows)
	case o.Size < 0:
		return fmt.Errorf("--size must not be negative")
	case o.Flows > 16:
		return fmt.Errorf("-n %d: at most 16 connections per batch; bursts trip SYN rate limits", o.Flows)
	case o.Repeat < 1:
		return fmt.Errorf("--repeat must be at least 1")
	case o.Repeat > 1 && o.Every < 15*time.Second:
		return fmt.Errorf("--every %s: repeats of one target must be at least 15s apart", o.Every)
	}
	return nil
}
