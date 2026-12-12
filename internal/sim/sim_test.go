package sim

import (
	"os"
	"testing"

	"github.com/mm503/stallhound/internal/record"
)

// TestWriteTestdata regenerates testdata/motivating when run with
// STALLHOUND_UPDATE_TESTDATA=1; `stallhound replay testdata/motivating`
// then replays the incident.
func TestWriteTestdata(t *testing.T) {
	conns, obs := Motivating()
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
	if os.Getenv("STALLHOUND_UPDATE_TESTDATA") == "" {
		return
	}
	dir := "../../testdata/motivating"
	os.RemoveAll(dir)
	w, err := record.NewWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for i := range conns {
		w.Conn(&conns[i])
	}
	obs = append(obs, WANCapture(Start.Add(62*60e9)))
	for i := range obs {
		w.Obs(&obs[i])
	}
}
