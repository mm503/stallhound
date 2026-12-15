package ui

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/classify"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/run"
	"github.com/mm503/stallhound/internal/sim"
	"github.com/mm503/stallhound/internal/tcpinfo"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func golden(t *testing.T, name string, got string) {
	t.Helper()
	path := filepath.Join("testdata", name+".golden")
	if *update {
		os.MkdirAll("testdata", 0o755)
		os.WriteFile(path, []byte(got), 0o644)
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if got != string(want) {
		t.Errorf("%s differs from %s:\n%s", name, path, got)
	}
}

func batch(seq int, target, group, edge string, flows ...sim.Flow) *probe.Batch {
	conns := sim.Batch(seq, sim.Start, target, group, "ipv4", edge, flows...)
	return &probe.Batch{ID: conns[0].Batch, Family: "ipv4", Conns: conns,
		Stats:  classify.Batch(conns, config.Default().Classify),
		Target: &config.Target{Name: target, Group: group, Kind: config.KindHTTPParallel}}
}

func report(fault bool) *run.Report {
	bad := 0
	if fault {
		bad = 1
	}
	bs := []*probe.Batch{
		batch(1, "debian-fastly", "fastly", "151.101.2.132", sim.Flows(8, bad, sim.Stuck)...),
		batch(2, "cloudflare-down", "cloudflare", "104.16.248.249", sim.Flows(8, 0, sim.OK)...),
		batch(3, "leaseweb-dal", config.ControlGroup, "108.59.15.1", sim.Flows(8, 0, sim.OK)...),
	}
	rep := &run.Report{
		Link:    probe.Link{Iface: "en0", Kind: probe.LinkWiFi},
		Options: run.DefaultOptions(),
		Skipped: []run.Skipped{{What: "traceroute", Why: "needs root: run with sudo"}},
		Batches: bs,
		Pings:   map[string]*run.PingSummary{},
		Bytes:   1_900_000_000,
		Elapsed: 41 * time.Second,
	}
	var ab []assess.Batch
	for _, b := range bs {
		ab = append(ab, assess.Batch{Conns: b.Conns})
	}
	rep.Result = assess.Assess(assess.Run{Batches: ab,
		Pings: []assess.Ping{{Target: "icmp-github", Size: 56, Loss: 0, RTTMs: new(4.1)}}}, config.Default().Classify)
	if fault {
		rep.Retests = []record.Retest{{Kind: record.RetestFixedPort, Group: "fastly", LocalPort: 50123, Total: 5, Bad: 3}}
		rep.Next = []string{"stallhound check --repeat 10 debian-fastly"}
	}
	return rep
}

func TestFinalFault(t *testing.T) {
	var buf bytes.Buffer
	Final(&buf, report(true), false, false)
	golden(t, "final_fault", buf.String())
}

func TestFinalClean(t *testing.T) {
	var buf bytes.Buffer
	Final(&buf, report(false), false, false)
	golden(t, "final_clean", buf.String())
}

func TestPlain(t *testing.T) {
	var buf bytes.Buffer
	p := NewPlain(&buf)
	rep := report(true)
	p.Event(run.Phase{Name: "downloads"})
	p.Event(run.BatchDone{Batch: rep.Batches[0]})
	p.Event(run.Skipped{What: "traceroute", Why: "needs root: run with sudo"})
	golden(t, "plain", buf.String())
}

type fakeSource struct {
	rx uint64
	s  tcpinfo.Sample
}

func (f fakeSource) Progress() (uint64, uint64)   { return f.rx, 0 }
func (f fakeSource) Last() (tcpinfo.Sample, bool) { return f.s, true }

func TestLiveRow(t *testing.T) {
	var s tcpinfo.Sample
	s.Set(tcpinfo.RTT, 4000)
	s.Set(tcpinfo.BytesReceived, 1000)
	s.Set(tcpinfo.RxOOOBytes, 290)
	now := time.Unix(100, 0)
	f := &liveFlow{index: 2, remote: "104.16.248.249:443", want: 20 << 20, dialStart: now.Add(-10 * time.Second),
		src: fakeSource{rx: 1 << 20, s: s}, lastRx: 1 << 20, lastGrow: now.Add(-3200 * time.Millisecond)}
	got := row(f, now, 100, palette{})
	for _, want := range []string{"#3", "104.16.248.249:443", "0.1 MB/s", "ooo 29.0%", "rtt   4 ms", "stalled 3.2s"} {
		if !strings.Contains(got, want) {
			t.Errorf("row %q lacks %q", got, want)
		}
	}
	if len([]rune(got)) > 100 {
		t.Errorf("row is %d runes wide, want at most 100", len([]rune(got)))
	}
}

func TestRefusedBatchIsNotBad(t *testing.T) {
	rep := report(true)
	rep.Batches[0].Refused = 429
	var buf bytes.Buffer
	Final(&buf, rep, false, false)
	out := buf.String()
	if !strings.Contains(out, "refused (HTTP 429)") {
		t.Errorf("final screen does not show the refusal:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "debian-fastly") && strings.Contains(line, "stalled") {
			t.Errorf("refused batch row counts bad connections: %q", line)
		}
	}
	buf.Reset()
	NewPlain(&buf).Event(run.BatchDone{Batch: rep.Batches[0]})
	if !strings.Contains(buf.String(), "refused (HTTP 429)") {
		t.Errorf("plain output does not show the refusal:\n%s", buf.String())
	}
}

func TestLiveEventsAndStop(t *testing.T) {
	var buf bytes.Buffer
	l := NewLive(&buf, 100, false)
	l.batches["b-0001"] = &liveBatch{header: "debian-fastly  IPv4", flows: []*liveFlow{
		{index: 0, remote: "151.101.2.132:443", want: 1 << 20, dialStart: time.Now(), src: fakeSource{}, lastGrow: time.Now()}}}
	l.order = []string{"b-0001"}
	l.Start()
	rep := report(true)
	l.Event(run.Note{Text: "hello"})
	l.Event(run.BatchDone{Batch: rep.Batches[0]})
	l.Stop()
	out := buf.String()
	if !strings.Contains(out, "note     hello") || !strings.Contains(out, "debian-fastly  IPv4  8 conns") {
		t.Errorf("live output lacks the message or finished batch:\n%q", out)
	}
	if l.drawn != 0 {
		t.Errorf("Stop left %d rows drawn", l.drawn)
	}
}
