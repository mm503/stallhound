package assess_test

import (
	"strings"
	"testing"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/record"
)

func short(backup bool, line string, slow int) record.Short {
	return record.Short{Target: "cloudflare-short", Group: "cloudflare", Family: "ipv4", Backup: backup, Line: line,
		Sent: 200, Slow: slow, MedianMs: new(58.0), SlowestMs: new(1480.0)}
}

// Every row of the design's verdict table.
func TestShortRequests(t *testing.T) {
	main := func(slow int) record.Short { return short(false, "", slow) }
	proven := func(slow int) record.Short { return short(true, record.LineProven, slow) }
	for name, c := range map[string]struct {
		in         []record.Short
		seg, conf  string // empty for no verdict
		text, hint string
	}{
		"main affected, clear difference": {[]record.Short{main(6), proven(0)}, assess.SegMainLine, assess.Medium, "6 of 200 short requests", ""},
		"main affected, may be chance":    {[]record.Short{main(4), proven(0)}, assess.SegMainLine, assess.Low, "can be chance", ""},
		"both affected":                   {[]record.Short{main(9), proven(3)}, assess.SegBothLines, assess.Low, "3 of 200 as well", ""},
		"one line":                        {[]record.Short{main(6)}, assess.SegUnknown, assess.Low, "only one line was tested", ""},
		"backup unproven":                 {[]record.Short{main(6), short(true, record.LineUnproven, 0)}, assess.SegUnknown, assess.Low, "nothing shows", ""},
		"only the backup affected":        {[]record.Short{main(0), proven(5)}, "", "", "", "backup line delayed 5 of 200"},
		"unproven backup affected":        {[]record.Short{main(0), short(true, record.LineUnproven, 5)}, "", "", "", ""},
		"clean":                           {[]record.Short{main(2), proven(1)}, "", "", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			// Beside healthy downloads, so nothing else gives a verdict.
			r := rounds(1, control)
			r.Short = c.in
			res := assess.Assess(r, th)
			if c.seg == "" {
				if res.Fault() {
					t.Fatalf("verdicts = %+v, want none", res.Verdicts)
				}
			} else if v := expect(t, res, 14, c.seg, c.conf); !strings.Contains(strings.Join(v.Evidence, "\n"), c.text) || v.Groups[0] != "cloudflare" {
				t.Errorf("groups %v, evidence %q; want %q", v.Groups, v.Evidence, c.text)
			}
			if hints := strings.Join(res.Suggestions, "\n"); c.hint == "" && hints != "" || !strings.Contains(hints, c.hint) {
				t.Errorf("hints = %q, want %q", hints, c.hint)
			}
		})
	}
}

// 3 slow requests of 400 are under 1%: not a finding.
func TestShortRequestsNeedAShareToo(t *testing.T) {
	s := short(false, "", 3)
	s.Sent = 400
	if res := assess.Assess(assess.Run{Short: []record.Short{s}}, th); res.Fault() {
		t.Errorf("verdicts = %+v, want none", res.Verdicts)
	}
}

// Every request dropped: there is no median, so the evidence says none was
// answered and names no time.
func TestShortAllDroppedHasNoMedian(t *testing.T) {
	s := record.Short{Target: "cloudflare-short", Group: "cloudflare", Family: "ipv4", Sent: 200, Slow: 200, Failed: 200}
	res := assess.Assess(assess.Run{Short: []record.Short{s}}, th)
	v := expect(t, res, 14, assess.SegUnknown, assess.Low)
	if ev := strings.Join(v.Evidence, "\n"); !strings.Contains(ev, "none of the 200 short requests to cloudflare-short was answered") || strings.Contains(ev, "0 ms") {
		t.Errorf("evidence %q", ev)
	}
}
