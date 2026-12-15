package sim

import (
	"testing"

	"github.com/mm503/stallhound/internal/record"
)

// TestMotivatingShape checks the motivating incident's simulated batches.
func TestMotivatingShape(t *testing.T) {
	conns, _ := Motivating()
	if len(conns) != 8*5*8 {
		t.Fatalf("%d connections, want 320", len(conns))
	}
	stalled := 0
	for _, c := range conns {
		if c.Class == record.ClassStalled {
			stalled++
		} else if c.Class != record.ClassOK {
			t.Errorf("unexpected class %s", c.Class)
		}
	}
	if stalled != 8 { // five IPv4 batches and three IPv6 ones
		t.Errorf("%d stalled connections, want 8", stalled)
	}
}
