package report

import (
	"strings"
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/sim"
)

// v0.5 acceptance: the report states the finding in one sentence, with the
// episode table and the control comparison.
func TestMotivatingReport(t *testing.T) {
	conns, obs := sim.Motivating()
	obs = append(obs, sim.WANCapture(sim.Start.Add(62*time.Minute)))
	md := Build(conns, obs, config.Default().Classify, Options{})
	for _, want := range []string{
		"## Finding\n\nFrom 2026-12-11 21:30 and still continuing,",
		"already missing when it arrives from the ISP.",
		"| 2026-12-11 21:30 | ongoing | Per-connection path fault (fastly) | ISP network or ISP-to-CDN interconnect |",
		"| high |",
		"| independent test servers on other networks | 128 | 0 | 0.0% |",
		"no data for 12.9 seconds",
		"29.4% of its packets arrived out of order",
		"| 185.199.109.154 | 2028 | 28.3% | already missing when it arrived from the ISP |",
		"are not the cause",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	finding := strings.SplitN(strings.SplitN(md, "## Finding\n\n", 2)[1], "\n", 2)[0]
	if strings.Count(finding, ". ") != 0 {
		t.Errorf("the finding is more than one sentence: %s", finding)
	}
	if t.Failed() {
		t.Log("\n" + md)
	}
}
