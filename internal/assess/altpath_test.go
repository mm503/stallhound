package assess_test

import (
	"strings"
	"testing"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/record"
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
