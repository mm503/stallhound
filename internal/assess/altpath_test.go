package assess_test

import (
	"strings"
	"testing"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/sim"
)

// A backup-line re-test moves the confidence only when it was shown to have
// used the other line, and a clean one to another server address only when
// the target's other servers were bad over the main line.
func TestAltPathNeedsProofOfTheLine(t *testing.T) {
	const server = "151.101.194.132"
	for name, c := range map[string]struct {
		alt      record.Retest
		othersOK bool // the other_edges re-test was clean
		want     string
		evidence string
	}{
		"unproven clean":                    {record.Retest{Line: record.LineUnproven}, false, assess.Medium, "does not count either way"},
		"unproven bad":                      {record.Retest{Line: record.LineUnproven, Bad: 3}, false, assess.Medium, "does not count either way"},
		"no word on the line":               {record.Retest{}, false, assess.Medium, "does not count either way"},
		"proven clean":                      {record.Retest{Line: record.LineProven}, false, assess.High, "clears this computer, the LAN and the target"},
		"proven bad":                        {record.Retest{Line: record.LineProven, Bad: 3}, false, assess.Low, "3 of 8 connections were also bad"},
		"proven, all of the bad lossy":      {record.Retest{Line: record.LineProven, Bad: 3, Lossy: 3}, false, assess.Medium, "backup line: 3 of 8 connections lost packets, which filling a slower line also causes, so this does not count either way"},
		"proven, one stalled among lossy":   {record.Retest{Line: record.LineProven, Bad: 3, Lossy: 2}, false, assess.Low, "3 of 8 connections were also bad"},
		"other server, others bad":          {record.Retest{Line: record.LineProven, Server: server}, false, assess.High, "not the original server"},
		"other server, others clean":        {record.Retest{Line: record.LineProven, Server: server}, true, assess.Medium, "not the original server"},
		"other server unproven, others bad": {record.Retest{Line: record.LineUnproven, Server: server}, false, assess.Medium, "does not count either way"},
	} {
		t.Run(name, func(t *testing.T) {
			r := motivating()
			c.alt.Kind, c.alt.Target, c.alt.Group, c.alt.Total = record.RetestAltPath, "ghcr-blob", "fastly", 8
			others := record.Retest{Kind: record.RetestOtherEdges, Target: "ghcr-blob", Group: "fastly", Total: 8, Bad: 1}
			if c.othersOK {
				others.Bad = 0
			}
			// A bad connection on the same server keeps "the re-tests did
			// not show it again" out of the picture.
			pin := record.Retest{Kind: record.RetestEdgePin, Target: "ghcr-blob", Group: "fastly", Edge: "185.199.109.154", Total: 8, Bad: 1}
			r.Retests = []record.Retest{pin, others, c.alt}
			v := expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, c.want)
			if ev := strings.Join(v.Evidence, "\n"); !strings.Contains(ev, c.evidence) {
				t.Errorf("want %q in\n%s", c.evidence, ev)
			}
		})
	}
}

// One bad batch is not a repeat, and a backup-line re-test that was not
// shown to use the other line, or whose bad connections only lost packets, is
// not one either.
func TestBackupLineThatIsNotARepeat(t *testing.T) {
	const notRepeated = "not repeated on the same target"
	for name, c := range map[string]struct {
		line   string
		lossy  int // of the 8 bad connections
		want   string
		repeat bool // the "not repeated" line should be present
	}{
		"unproven bad":                    {record.LineUnproven, 0, assess.Medium, true},
		"proven bad":                      {record.LineProven, 0, assess.Low, false},
		"proven, all lossy":               {record.LineProven, 8, assess.Medium, true},
		"proven, one stalled among lossy": {record.LineProven, 7, assess.Low, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := rounds(1,
				round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 1, sim.Stuck)},
				control)
			r.Retests = []record.Retest{{Kind: record.RetestAltPath, Target: "ghcr-blob", Group: "fastly", Total: 8, Bad: 8, Lossy: c.lossy, Line: c.line}}
			v := expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, c.want)
			ev := strings.Join(v.Evidence, "\n")
			if got := strings.Contains(ev, notRepeated); got != c.repeat {
				t.Errorf("%q in evidence = %v, want %v\n%s", notRepeated, got, c.repeat, ev)
			}
		})
	}
}

// Two targets of one group were followed up. The backup re-test that counts
// decides, whichever ran last: here it takes back the level that the
// fixed-port repeats gave.
func TestBackupRetestThatCountsOutweighsTheOthers(t *testing.T) {
	alt := func(target, line string, lossy int) record.Retest {
		return record.Retest{Kind: record.RetestAltPath, Target: target, Group: "fastly", Total: 8, Bad: 8, Lossy: lossy, Line: line}
	}
	stalled := alt("ghcr-blob", record.LineProven, 0)
	lossy := alt("debian-fastly", record.LineProven, 8)
	unproven := alt("debian-fastly", record.LineUnproven, 0)
	for name, alts := range map[string][]record.Retest{
		"lossy last":     {stalled, lossy},
		"lossy first":    {lossy, stalled},
		"unproven last":  {stalled, unproven},
		"unproven first": {unproven, stalled},
	} {
		t.Run(name, func(t *testing.T) {
			r := rounds(1,
				round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 1, sim.Stuck)},
				round{"debian-fastly", "fastly", "ipv4", "151.101.2.132", 0, sim.Flows(8, 1, sim.Stuck)},
				control)
			r.Retests = append([]record.Retest{{Kind: record.RetestFixedPort, Target: "ghcr-blob", Group: "fastly", Total: 4, Bad: 4}}, alts...)
			v := expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, assess.Medium)
			if ev := strings.Join(v.Evidence, "\n"); !strings.Contains(ev, "8 of 8 connections were also bad") {
				t.Errorf("the bad backup re-test is not in the evidence:\n%s", ev)
			}
		})
	}
}
