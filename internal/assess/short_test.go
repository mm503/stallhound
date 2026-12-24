package assess_test

import (
	"strings"
	"testing"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/record"
)

// short has each slow request in a batch of its own.
func short(backup bool, line string, slow int) record.Short {
	return record.Short{Target: "cloudflare-short", Group: "cloudflare", Family: "ipv4", Backup: backup, Line: line,
		Sent: 200, Slow: slow, Batches: 20, SlowBatches: slow, MedianMs: new(58.0), SlowestMs: new(1480.0)}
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
		"both affected":                   {[]record.Short{main(9), proven(3)}, assess.SegBothLines, assess.Low, "3 of 200, in 3 of 20 batches, as well", ""},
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

// One hiccup delays many requests of a batch at once: that is one event, not
// a pattern.
func TestShortRequestsNeedSeveralBatches(t *testing.T) {
	for slowBatches, want := range map[int]bool{1: false, 2: false, 3: true} {
		s := short(false, "", 12)
		s.SlowBatches = slowBatches
		if res := assess.Assess(assess.Run{Short: []record.Short{s}}, th); res.Fault() != want {
			t.Errorf("12 slow in %d batches: fault %v, want %v", slowBatches, res.Fault(), want)
		}
	}
}

// The lines are compared by their slow batches: 20 slow requests against 0
// would be clear, but 3 slow batches of 20 against 0 can be chance.
func TestShortLinesAreComparedByBatch(t *testing.T) {
	s := short(false, "", 20)
	s.SlowBatches = 3
	v := expect(t, assess.Assess(assess.Run{Short: []record.Short{s, short(true, record.LineProven, 0)}}, th), 14, assess.SegMainLine, assess.Low)
	ev := strings.Join(v.Evidence, "\n")
	for _, want := range []string{"20 of 200 short requests to cloudflare-short, in 3 of 20 batches,", "0 of 200, in 0 of 20 batches,", "can be chance"} {
		if !strings.Contains(ev, want) {
			t.Errorf("evidence %q, want %q", ev, want)
		}
	}
}

// Every request dropped: there is no median, so the evidence says none got a
// full answer and names no time.
func TestShortAllDroppedHasNoMedian(t *testing.T) {
	s := record.Short{Target: "cloudflare-short", Group: "cloudflare", Family: "ipv4", Sent: 200, Slow: 200, Failed: 200, Batches: 20, SlowBatches: 20}
	res := assess.Assess(assess.Run{Short: []record.Short{s}}, th)
	v := expect(t, res, 14, assess.SegUnknown, assess.Low)
	if ev := strings.Join(v.Evidence, "\n"); !strings.Contains(ev, "none of the 200 short requests to cloudflare-short got a full answer") || strings.Contains(ev, "0 ms") {
		t.Errorf("evidence %q", ev)
	}
}

// The backup line's requests to a reserved address went to another server:
// the evidence says what that leaves open, and the confidence stays.
func TestShortBackupAtAnotherServer(t *testing.T) {
	const other = "went to another server address, so a fault at the main line's servers would look the same"
	for name, c := range map[string]struct {
		server     string
		slow       int // over the backup line
		seg, conf  string
		mentionsIt bool
	}{
		"source_ip":     {"", 0, assess.SegMainLine, assess.Medium, false},
		"addresses":     {"172.67.70.1", 0, assess.SegMainLine, assess.Medium, true},
		"both affected": {"172.67.70.1", 5, assess.SegBothLines, assess.Low, false},
	} {
		b := short(true, record.LineProven, c.slow)
		b.Server = c.server
		v := expect(t, assess.Assess(assess.Run{Short: []record.Short{short(false, "", 9), b}}, th), 14, c.seg, c.conf)
		if ev := strings.Join(v.Evidence, "\n"); strings.Contains(ev, other) != c.mentionsIt {
			t.Errorf("%s: evidence %q; mentions the other server: want %v", name, ev, c.mentionsIt)
		}
	}
}

// With results over both IP families, the evidence and the hint say which one
// they are about.
func TestShortRequestsNameTheFamily(t *testing.T) {
	over6 := func(s record.Short) record.Short { s.Family = "ipv6"; return s }
	res := assess.Assess(assess.Run{Short: []record.Short{
		short(false, "", 6), short(true, record.LineProven, 0),
		over6(short(false, "", 0)), over6(short(true, record.LineProven, 5)),
	}}, th)
	v := expect(t, res, 14, assess.SegMainLine, assess.Medium)
	if want := "6 of 200 short requests to cloudflare-short over IPv4, in 6 of 20 batches, took"; !strings.Contains(v.Evidence[0], want) {
		t.Errorf("evidence %q, want %q", v.Evidence, want)
	}
	if want := "5 of 200 short requests to cloudflare-short over IPv6;"; !strings.Contains(strings.Join(res.Suggestions, "\n"), want) {
		t.Errorf("hints %q, want %q", res.Suggestions, want)
	}
	failed := record.Short{Target: "cloudflare-short", Group: "cloudflare", Family: "ipv6", Sent: 200, Slow: 200, Failed: 200, Batches: 20, SlowBatches: 20}
	res = assess.Assess(assess.Run{Short: []record.Short{short(false, "", 0), failed}}, th)
	if want := "none of the 200 short requests to cloudflare-short over IPv6 got a full answer"; !res.Fault() || res.Verdicts[0].Evidence[0] != want {
		t.Errorf("verdicts %+v, want evidence %q", res.Verdicts, want)
	}
}
