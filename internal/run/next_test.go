package run

import (
	"slices"
	"testing"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
)

func nextBatch(name, group, retest string, classes ...string) *probe.Batch {
	b := &probe.Batch{Target: &config.Target{Name: name, Group: group, Kind: config.KindHTTPParallel}}
	for _, c := range classes {
		b.Conns = append(b.Conns, &record.Conn{Target: name, Group: group, Class: c, Retest: retest})
	}
	return b
}

// The suggested commands go after the verdict the run is surest of, and
// name a target of it that was bad: not whichever affected target happened
// to run first.
func TestNextStepsFollowTheSurestVerdict(t *testing.T) {
	rep := &Report{Options: DefaultOptions(), Batches: []*probe.Batch{
		nextBatch("debian-fastly", "fastly", "", record.ClassLossy, record.ClassOK),
		nextBatch("hetzner-ash", config.ControlGroup, "", record.ClassOK, record.ClassOK),
		nextBatch("leaseweb-dal", config.ControlGroup, "", record.ClassLossy, record.ClassStalled),
		nextBatch("clouvider-dal", config.ControlGroup, "", record.ClassLossy, record.ClassLossy),
	}}
	rep.Result.Verdicts = []assess.Verdict{
		{Pattern: 1, Confidence: assess.Low, Groups: []string{"fastly"}},
		{Pattern: 1, Confidence: assess.Medium, Groups: []string{config.ControlGroup}},
	}
	want := []string{"sudo stallhound check --pcap fault.pcap leaseweb-dal", "stallhound check --repeat 10 leaseweb-dal"}
	if got := nextSteps(rep, false); !slices.Equal(got, want) {
		t.Errorf("next steps = %q, want %q", got, want)
	}
}

// A re-test batch does not pick the target, and a run-wide verdict names
// none.
func TestNextStepsWithoutATarget(t *testing.T) {
	rep := &Report{Options: DefaultOptions(), Batches: []*probe.Batch{
		nextBatch("debian-fastly", "fastly", record.RetestEdgePin, record.ClassLossy),
	}}
	rep.Result.Verdicts = []assess.Verdict{{Pattern: 4, Confidence: assess.Medium, Groups: []string{"all"}}}
	want := []string{"stallhound check --repeat 10"}
	if got := nextSteps(rep, true); !slices.Equal(got, want) {
		t.Errorf("next steps = %q, want %q", got, want)
	}
}
