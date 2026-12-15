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

// TestBatches checks that the motivating connections regroup into their
// batches of eight.
func TestBatches(t *testing.T) {
	conns, _ := Motivating()
	bs := Batches(conns)
	if len(bs) != 8*5 {
		t.Fatalf("%d batches, want 40", len(bs))
	}
	for _, b := range bs {
		if len(b) != 8 || b[0].Batch != b[7].Batch {
			t.Fatalf("batch %s has %d connections", b[0].Batch, len(b))
		}
	}
}
