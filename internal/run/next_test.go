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

// A URL given on the command line is not a configured target: the command
// to run next has to give the URL again, quoted for the shell, with the
// config file the run used, and without the password a URL may carry.
func TestNextStepsRepeatAnAdHocURL(t *testing.T) {
	cfg, err := config.Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	o := DefaultOptions()
	o.Controls = false
	for _, tc := range []struct{ arg, config, want string }{
		{"http://127.0.0.1:8080/large.bin", "", "stallhound check --repeat 10 http://127.0.0.1:8080/large.bin"},
		{"https://example.com/f?a=1&b=2", "", "stallhound check --repeat 10 'https://example.com/f?a=1&b=2'"},
		{"https://example.com/it's", "/etc/my conf.yaml", `stallhound check --config '/etc/my conf.yaml' --repeat 10 'https://example.com/it'\''s'`},
		{"https://me:hunter2@example.com/f", "", "stallhound check --repeat 10 https://me:xxxxx@example.com/f"},
	} {
		o.Args, o.Config = []string{tc.arg}, tc.config
		p, err := MakePlan(cfg, o)
		if err != nil {
			t.Fatal(err)
		}
		b := nextBatch(p.Downloads[0].Name, "adhoc", "", record.ClassStalled)
		b.Target = p.Downloads[0]
		rep := &Report{Batches: []*probe.Batch{b}, Options: o}
		rep.Result.Verdicts = []assess.Verdict{{Groups: []string{"adhoc"}, Pattern: 1, Confidence: assess.Medium}}
		if got := nextSteps(rep, true); !slices.Equal(got, []string{tc.want}) {
			t.Errorf("%s: next steps = %q, want %q", tc.arg, got, tc.want)
		}
	}
	// A configured target is still named, and the capture hint carries the
	// config file too.
	o.Args, o.Config = nil, "my.yaml"
	rep := &Report{Options: o, Batches: []*probe.Batch{nextBatch("debian-fastly", "fastly", "", record.ClassStalled)}}
	rep.Result.Verdicts = []assess.Verdict{{Groups: []string{"fastly"}, Pattern: 1, Confidence: assess.Medium}}
	want := []string{"sudo stallhound check --config my.yaml --pcap fault.pcap debian-fastly", "stallhound check --config my.yaml --repeat 10 debian-fastly"}
	if got := nextSteps(rep, false); !slices.Equal(got, want) {
		t.Errorf("next steps = %q, want %q", got, want)
	}
}

// A direction of the M-Lab test that failed is reported as failed, with the
// reason: not as a speed of zero.
func TestNDTNoteNamesAFailedDirection(t *testing.T) {
	ok := func(dir string, mbps float64) *record.Conn {
		return &record.Conn{Direction: dir, Class: record.ClassOK, Complete: true, GoodputMbps: mbps}
	}
	failed := func(dir, why string) *record.Conn {
		return &record.Conn{Direction: dir, Class: record.ClassFailed, ErrKind: record.ErrConnect, Err: why}
	}
	for _, tc := range []struct {
		conns []*record.Conn
		want  string
	}{
		{[]*record.Conn{ok("download", 512.4), ok("upload", 41.6)}, "M-Lab NDT (ndt.example): download 512 Mbps, upload 42 Mbps"},
		{[]*record.Conn{failed("download", "dial tcp: i/o timeout"), ok("upload", 41.6)},
			"M-Lab NDT (ndt.example): download failed (dial tcp: i/o timeout), upload 42 Mbps"},
		{[]*record.Conn{failed("download", "no server"), failed("upload", "no server")},
			"M-Lab NDT: download failed (no server), upload failed (no server)"},
	} {
		server := "ndt.example"
		if tc.conns[0].Class == record.ClassFailed && tc.conns[1].Class == record.ClassFailed {
			server = "" // no server was ever reached
		}
		if got := ndtNote(server, tc.conns); got != tc.want {
			t.Errorf("note = %q, want %q", got, tc.want)
		}
	}
}

// An upload fault names the upload to repeat, and a target that is refusing
// requests is not to be repeated at once.
func TestNextStepsForAnUploadAndARefusal(t *testing.T) {
	up := nextBatch("cloudflare-up", "cloudflare", "", record.ClassLossy)
	up.Target.Kind = config.KindUpload
	rep := &Report{Options: DefaultOptions(), Batches: []*probe.Batch{up}}
	rep.Result.Verdicts = []assess.Verdict{{Pattern: 10, Confidence: assess.Medium, Groups: []string{"cloudflare"}}}
	if got, want := nextSteps(rep, true), []string{"stallhound check --repeat 10 cloudflare-up"}; !slices.Equal(got, want) {
		t.Errorf("next steps = %q, want %q", got, want)
	}
	if rep.WaitFor != "" {
		t.Errorf("WaitFor = %q with nothing refused", rep.WaitFor)
	}
	again := nextBatch("cloudflare-up", "cloudflare", record.RetestRepeat, record.ClassFailed)
	again.Refused = 429
	rep.Batches = append(rep.Batches, again)
	if nextSteps(rep, true); rep.WaitFor != "cloudflare-up" {
		t.Errorf("WaitFor = %q; want the target that refused", rep.WaitFor)
	}
}

// The command that repeats only the short requests names each target once and
// gives the config that defines it.
func TestShortCommand(t *testing.T) {
	rep := &Report{Options: DefaultOptions(), Short: []record.Short{
		{Target: "cloudflare-short"}, {Target: "cloudflare-short", Backup: true}, {Target: "my page"}}}
	if got, want := rep.ShortCommand(), "stallhound check --short --no-controls cloudflare-short 'my page'"; got != want {
		t.Errorf("command = %q, want %q", got, want)
	}
	rep.Options.Config, rep.Short = "my.yaml", rep.Short[:1]
	if got, want := rep.ShortCommand(), "stallhound check --config my.yaml --short --no-controls cloudflare-short"; got != want {
		t.Errorf("command = %q, want %q", got, want)
	}
}
