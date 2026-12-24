package ui

import (
	"bytes"
	"cmp"
	"flag"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	var total float64
	for _, c := range conns {
		total += c.GoodputMbps
	}
	return &probe.Batch{ID: conns[0].Batch, Family: "ipv4", Conns: conns, TotalMbps: total,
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
		rep.LineMbps = bs[1].TotalMbps // estimated from the run
		rep.Retests = []record.Retest{{Kind: record.RetestFixedPort, Target: "debian-fastly", Group: "fastly", LocalPort: 50123, Total: 5, Bad: 3}}
		rep.Next = []string{"stallhound check --repeat 10 debian-fastly"}
	}
	return rep
}

func TestFinalFault(t *testing.T) {
	var buf bytes.Buffer
	Final(&buf, report(true), false, false)
	golden(t, "final_fault", buf.String())
}

// The independent test servers can be the affected group. The final screen
// then says so in plain words and names the targets, and the re-tests are
// listed under the target they were for, with the server's address.
func TestFinalAffectedTestServers(t *testing.T) {
	crawling := sim.Flow{Mbps: 2, OOO: 0.15, Incomplete: true}
	bs := []*probe.Batch{
		batch(1, "cloudflare-down", "cloudflare", "104.16.248.249", sim.Flows(8, 0, sim.OK)...),
		batch(2, "hetzner-ash", config.ControlGroup, "5.161.7.195", sim.Flows(2, 1, sim.Flow{Mbps: 104, OOO: 0.34, StallMs: 1300})...),
		batch(3, "leaseweb-dal", config.ControlGroup, "209.58.159.68", sim.Flows(8, 8, crawling)...),
		batch(4, "clouvider-dal", config.ControlGroup, "2.56.188.136", sim.Flows(8, 8, crawling)...),
	}
	rep := &run.Report{Options: run.DefaultOptions(), Batches: bs, Pings: map[string]*run.PingSummary{},
		ServerPings: []assess.ServerPing{
			{Target: "clouvider-dal", Group: config.ControlGroup, Addr: "2a0b:f302:2:2::2", Sent: 40, Recv: 35, RTTMs: new(54.9)},
			{Target: "leaseweb-dal", Group: config.ControlGroup, Addr: "2606:9880:2100:a00e::77", Sent: 40, Recv: 0},
		},
		Retests: []record.Retest{
			{Kind: record.RetestEdgePin, Target: "clouvider-dal", Group: config.ControlGroup, Edge: "2a0b:f302:2:2::2", Total: 8, Bad: 8},
			{Kind: record.RetestFixedPort, Target: "clouvider-dal", Group: config.ControlGroup, LocalPort: 47060, Total: 4, Bad: 4},
			{Kind: record.RetestEdgePin, Target: "leaseweb-dal", Group: config.ControlGroup, Edge: "2606:9880:2100:a00e::77", Total: 8, Bad: 8},
			{Kind: record.RetestFamilySwap, Target: "leaseweb-dal", Group: config.ControlGroup, Family: "ipv4", Total: 8, Bad: 7,
				Note: "1 of 8 repeats could not connect"},
		}}
	var ab []assess.Batch
	for _, b := range bs {
		ab = append(ab, assess.Batch{Conns: b.Conns})
	}
	rep.Result = assess.Assess(assess.Run{Batches: ab, Retests: rep.Retests, ServerPings: rep.ServerPings}, config.Default().Classify)
	var buf bytes.Buffer
	Final(&buf, rep, false, false)
	for _, want := range []string{
		// Most affected first, with how much of each: one hampered
		// connection must not read like a server where every one crawled.
		"Affected  independent test servers: leaseweb-dal (8 of 8 bad), clouvider-dal (8 of 8 bad), hetzner-ash (1 of 2 bad)\n",
		"\nRe-tests of clouvider-dal (2a0b:f302:2:2::2)\n" +
			"  same server               8 of 8 bad\n" +
			"  same source port (47060)  4 of 4 bad\n" +
			"  ping                      5 of 40 lost, 55 ms\n" +
			"\nRe-tests of leaseweb-dal (2606:9880:2100:a00e::77)\n" +
			"  same server  8 of 8 bad\n" +
			"  over IPv4    7 of 8 bad (1 of 8 repeats could not connect)\n" +
			"  ping         no reply to 40\n",
		// The list of bad connections is capped per target.
		"  leaseweb-dal   IPv4     and 5 more\n",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("want %q in\n%s", want, buf.String())
		}
	}
}

func TestFinalClean(t *testing.T) {
	var buf bytes.Buffer
	Final(&buf, report(false), false, false)
	golden(t, "final_clean", buf.String())
}

func TestFinalLine(t *testing.T) {
	for _, tc := range []struct {
		mbps       float64
		configured bool
		want       string
	}{
		{2000, true, "Line      2.00 Gbps, from your config\n"},
		{1890, false, "Line      about 1.89 Gbps, the fastest download here (set context.wan_capacity_mbps to give the real speed)\n"},
		{0, false, "Line      unknown: set context.wan_capacity_mbps, or packets a batch loses by filling your line count against the path\n"},
	} {
		rep := report(false)
		rep.LineMbps, rep.LineConfigured = tc.mbps, tc.configured
		var buf bytes.Buffer
		Final(&buf, rep, false, false)
		if !strings.Contains(buf.String(), tc.want) {
			t.Errorf("line %v/%v: want %q in\n%s", tc.mbps, tc.configured, tc.want, buf.String())
		}
	}
}

func TestRate(t *testing.T) {
	for in, want := range map[float64]string{1613: "1.61 Gbps", 201.6: "202 Mbps", 28: "28.0 Mbps", 0.8: "0.8 Mbps"} {
		if got := rate(in); got != want {
			t.Errorf("rate(%v) = %q, want %q", in, got, want)
		}
	}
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
	for _, want := range []string{"#3", "104.16.248.249:443", "0.8 Mbps", "ooo 29.0%", "rtt   4 ms", "stalled 3.2s"} {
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
	if !strings.Contains(out, "note     hello") || !strings.Contains(out, "debian-fastly    IPv4   8 conns") {
		t.Errorf("live output lacks the message or finished batch:\n%q", out)
	}
	if l.drawn != 0 {
		t.Errorf("Stop left %d rows drawn", l.drawn)
	}
}

// blockingWriter holds every Write until release is closed.
type blockingWriter struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingWriter) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return len(p), nil
}

func loopbackConn(t *testing.T) *probe.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		if c, err := ln.Accept(); err == nil {
			t.Cleanup(func() { c.Close() })
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &probe.Conn{TCPConn: c.(*net.TCPConn), DialStart: time.Now()}
}

func TestWatchDoesNotWaitForTerminal(t *testing.T) {
	bw := &blockingWriter{entered: make(chan struct{}), release: make(chan struct{})}
	l := NewLive(bw, 100, false)
	l.batches["b-0001"] = &liveBatch{header: "x", flows: []*liveFlow{
		{index: 0, remote: "1.2.3.4:443", want: 1, dialStart: time.Now(), src: fakeSource{}, lastGrow: time.Now()}}}
	l.order = []string{"b-0001"}
	conn := loopbackConn(t)

	redrawn := make(chan struct{})
	go func() {
		l.mu.Lock()
		l.redraw(time.Now())
		l.mu.Unlock()
		close(redrawn)
	}()
	<-bw.entered // the redraw is now stuck inside Write, holding l.mu

	watched := make(chan struct{})
	go func() {
		l.Watch(probe.FlowStart{Batch: "b-0002", Target: "t", Family: "ipv4", Index: 0, Want: 1, Conn: conn})
		close(watched)
	}()
	select {
	case <-watched:
	case <-time.After(100 * time.Millisecond):
		t.Error("Watch waited for the terminal write")
	}
	close(bw.release)
	<-redrawn
	l.Stop()
}

func TestLiveBatchDoneIsOneLine(t *testing.T) {
	var buf bytes.Buffer
	l := NewLive(&buf, 100, true)
	rep := report(true)
	l.Event(run.BatchDone{Batch: rep.Batches[0]})
	out := buf.String()
	if strings.Count(out, "\n") != 1 {
		t.Errorf("finished batch took more than one line:\n%q", out)
	}
	if strings.Contains(out, "#1") {
		t.Errorf("finished batch lists connections:\n%q", out)
	}
	if !strings.Contains(out, "\x1b[31m") || !strings.Contains(out, "  1 bad") {
		t.Errorf("summary line is not red or lacks the bad count:\n%q", out)
	}
	buf.Reset()
	l.Event(run.BatchDone{Batch: rep.Batches[1]})
	if strings.Contains(buf.String(), "\x1b[3") {
		t.Errorf("clean batch is coloured: %q", buf.String())
	}
}

func TestRowFreezesAfterCompletion(t *testing.T) {
	now := time.Unix(100, 0)
	f := &liveFlow{index: 0, remote: "1.2.3.4:443", want: 10 << 20, dialStart: now.Add(-10 * time.Second),
		src: fakeSource{rx: 10 << 20}, lastGrow: now.Add(-10 * time.Second)}
	first := row(f, now, 120, palette{})
	later := row(f, now.Add(30*time.Second), 120, palette{})
	if first != later {
		t.Errorf("row changed after completion:\n%q\n%q", first, later)
	}
	if strings.Contains(later, "stalled") {
		t.Errorf("finished flow shows a stall: %q", later)
	}
}

func TestRowNeverExceedsWidth(t *testing.T) {
	now := time.Unix(100, 0)
	for _, width := range []int{1, 5, 14, 15, 30, 100} {
		f := &liveFlow{index: 0, remote: "1.2.3.4:443", want: 20 << 20, dialStart: now.Add(-10 * time.Second),
			src: fakeSource{rx: 1}, lastRx: 1, lastGrow: now.Add(-5 * time.Second)}
		if got := row(f, now, width, palette{}); len([]rune(got)) > width {
			t.Errorf("width %d: row is %d runes: %q", width, len([]rune(got)), got)
		}
	}
}

func TestLiveStop(t *testing.T) {
	var buf bytes.Buffer
	l := NewLive(&buf, 100, false)
	l.Stop() // without Start must not block
	l.Stop() // idempotent
	l.Watch(probe.FlowStart{Batch: "b", Conn: loopbackConn(t)})
	l.Event(run.Note{Text: "late"})
	if len(l.pending) != 0 || len(l.batches) != 0 {
		t.Error("Watch after Stop queued a flow")
	}
	if buf.String() != "note     late\n" {
		t.Errorf("Event after Stop printed %q", buf.String())
	}

	l2 := NewLive(io.Discard, 100, false)
	l2.Start()
	l2.Stop()
	l2.Stop()
}

func TestRefusedBatchShowsNoMedian(t *testing.T) {
	rep := report(true)
	rep.Batches[0].Refused = 429
	var buf bytes.Buffer
	Final(&buf, rep, false, false)
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.HasPrefix(line, "debian-fastly") && strings.Contains(line, "bps") {
			t.Errorf("refused row shows a median: %q", line)
		}
	}
	buf.Reset()
	NewPlain(&buf).Event(run.BatchDone{Batch: rep.Batches[0]})
	if last := lastLine(buf.String()); last != "debian-fastly    IPv4  refused (HTTP 429)" {
		t.Errorf("plain batch line shows a median: %q", buf.String())
	}
}

func TestFinalNoBatchFinished(t *testing.T) {
	rep := &run.Report{Elapsed: time.Second}
	var buf bytes.Buffer
	Final(&buf, rep, false, false)
	out := buf.String()
	if !strings.Contains(out, "Verdict   No result: no batch finished") {
		t.Errorf("missing no-result verdict:\n%s", out)
	}
	if strings.Contains(out, "No fault found") || strings.Contains(out, "--repeat") {
		t.Errorf("claims no fault or hints at repeat:\n%s", out)
	}
}

// A run the person stopped at a question says so, and gives no verdict:
// nothing was tested.
func TestFinalDeclined(t *testing.T) {
	rep := &run.Report{Link: probe.Link{Iface: "en0", Kind: probe.LinkWiFi}, Declined: "you chose not to test over Wi-Fi",
		Pings: map[string]*run.PingSummary{}}
	var buf bytes.Buffer
	Final(&buf, rep, false, false)
	out := buf.String()
	if !strings.Contains(out, "Stopped   you chose not to test over Wi-Fi; nothing was tested\n") {
		t.Errorf("no Stopped line:\n%s", out)
	}
	if strings.Contains(out, "Verdict") || strings.Contains(out, "DOWNLOAD") {
		t.Errorf("a run that tested nothing shows a table or a verdict:\n%s", out)
	}
}

// A question prints above the live block, and nothing is redrawn under it
// while it waits for the answer.
func TestLiveAsk(t *testing.T) {
	var buf bytes.Buffer
	l := NewLive(&buf, 100, false)
	l.batches["b-0001"] = &liveBatch{header: "debian-fastly  IPv4", flows: []*liveFlow{
		{index: 0, remote: "151.101.2.132:443", want: 1 << 20, dialStart: time.Now(), src: fakeSource{}, lastGrow: time.Now()}}}
	l.order = []string{"b-0001"}
	l.Start()
	defer l.Stop()
	got := l.Ask("Continue? [Y/n] ", func() bool {
		time.Sleep(3 * redrawEvery)
		l.mu.Lock()
		defer l.mu.Unlock()
		if !strings.HasSuffix(buf.String(), "Continue? [Y/n] ") {
			t.Errorf("something was drawn after the question:\n%q", buf.String())
		}
		return true
	})
	if !got {
		t.Error("Ask did not return the answer")
	}
}

// A batch that could not be prepared measured no connection: it is shown as
// not started, with the reason, not as one bad connection of one.
func TestBatchThatCouldNotStart(t *testing.T) {
	rep := report(false)
	c := &record.Conn{Target: "debian-fastly", Group: "fastly", Family: "ipv4", Stage: record.StageSetup,
		ErrKind: record.ErrHTTP, Err: "resolving deb.debian.org: HTTP 503", Class: record.ClassFailed}
	b := &probe.Batch{ID: "b-1", Family: "ipv4", Conns: []*record.Conn{c}, SetupErr: c.Err,
		Target: &config.Target{Name: "debian-fastly", Group: "fastly", Kind: config.KindHTTPParallel}}
	rep.Batches[0] = b
	var buf bytes.Buffer
	Final(&buf, rep, false, false)
	row := ""
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.HasPrefix(line, "debian-fastly") {
			row = line
		}
	}
	if !strings.Contains(row, "could not start") || !strings.Contains(row, "HTTP 503") || strings.Contains(row, " bad") {
		t.Errorf("final row = %q; want it shown as not started, with the reason", row)
	}
	line := batchLine(b, nil)
	if !strings.Contains(line, "could not start: resolving deb.debian.org: HTTP 503") || strings.Contains(line, "conns") {
		t.Errorf("batch line = %q; want it shown as not started, with no connection count", line)
	}
	buf.Reset()
	writeEvent(&buf, run.BatchDone{Batch: b}, palette{})
	if strings.Contains(buf.String(), "#1") {
		t.Errorf("plain output lists a connection for a batch that opened none:\n%s", buf.String())
	}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return lines[len(lines)-1]
}

// overIPv6 moves a batch to IPv6; asUpload makes it one upload.
func overIPv6(b *probe.Batch) *probe.Batch {
	b.Family = "ipv6"
	for _, c := range b.Conns {
		c.Family = "ipv6"
	}
	return b
}

func asUpload(b *probe.Batch, base *record.Baseline) *probe.Batch {
	b.Target.Kind = config.KindUpload
	for _, c := range b.Conns {
		c.Direction, c.Baseline = "upload", base
	}
	b.Stats = classify.Batch(b.Conns, config.Default().Classify)
	return b
}

// IPv4 and IPv6 stand side by side, uploads have a section of their own, and
// with --repeat each speed is the middle one of the rounds.
func TestFinalSpeedTable(t *testing.T) {
	down := func(seq int, mbps float64) *probe.Batch {
		return batch(seq, "leaseweb-dal", config.ControlGroup, "108.59.15.1", sim.Flows(8, 8, sim.Flow{Mbps: mbps})...)
	}
	up := func(seq int, mbps float64) *probe.Batch {
		return batch(seq, "cloudflare-up", "cloudflare", "172.66.0.218", sim.Flow{Mbps: mbps, Upload: true})
	}
	rep := &run.Report{Link: probe.Link{Iface: "en9", Kind: "ethernet"}, Batches: []*probe.Batch{
		down(1, 10), down(2, 200), down(3, 300), overIPv6(down(4, 70)),
		asUpload(up(5, 612), nil),
		overIPv6(asUpload(up(6, 3.2), &record.Baseline{Target: "cloudflare-up", Family: "ipv4", Mbps: 612})),
	}}
	var buf bytes.Buffer
	Final(&buf, rep, false, false)
	for _, want := range []string{
		"Link      en9 ethernet, IPv4 and IPv6 (-4 tests IPv4 only)\n",
		"DOWNLOAD       IPv4       IPv6\n" +
			"leaseweb-dal   1.60 Gbps  560 Mbps  ok\n" +
			"UPLOAD         IPv4       IPv6\n" +
			"cloudflare-up  612 Mbps   3.2 Mbps  1 of 2 bad (crawl over IPv6)\n" +
			"Speeds are the median of up to 3 rounds.\n",
		"  cloudflare-up  IPv6 #1  crawl: 3.2 Mbps, ",
		"the fastest other upload got 612 Mbps\n",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("want %q in\n%s", want, buf.String())
		}
	}
}

// A slower upload is pointed out, and with repeats so is how many of the
// rounds it was, since the speed shown is the median.
func TestSlowerUploads(t *testing.T) {
	up := func(seq int, mbps float64, base *record.Baseline) *probe.Batch {
		return asUpload(batch(seq, "up", "cdn", "172.66.0.218", sim.Flow{Mbps: mbps, Upload: true}), base)
	}
	fast := &record.Baseline{Target: "up", Family: "ipv4", Mbps: 472}
	for _, tc := range []struct {
		bs     []*probe.Batch
		speed  string
		status string
	}{
		{[]*probe.Batch{up(1, 145, fast), up(2, 472, nil)}, "308 Mbps", "1 of 2 slower"},
		{[]*probe.Batch{up(1, 472, nil), overIPv6(up(2, 145, fast))}, "472 Mbps", "slower over IPv6"},
		{[]*probe.Batch{up(1, 145, fast)}, "145 Mbps", "slower"},
		{[]*probe.Batch{up(1, 472, nil)}, "472 Mbps", "ok"},
	} {
		speed, _ := speedText(tc.bs, "ipv4")
		if status := targetStatus(tc.bs, palette{}); speed != tc.speed || status != tc.status {
			t.Errorf("got %s, %s; want %s, %s", speed, status, tc.speed, tc.status)
		}
	}
}

// A line without IPv6 says so where the link is named, so nobody wonders
// whether it was tested.
func TestFinalNamesTheMissingFamily(t *testing.T) {
	rep := report(false)
	rep.NoFamily = "ipv6"
	var buf bytes.Buffer
	Final(&buf, rep, false, false)
	if want := "Link      en0 Wi-Fi, IPv4 only (no IPv6 here); results include your Wi-Fi link\n"; !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in\n%s", want, buf.String())
	}
}

// Next says to wait before a target that is refusing requests is repeated.
func TestFinalWaitsAfterARefusal(t *testing.T) {
	rep := report(true)
	rep.WaitFor = "debian-fastly"
	var buf bytes.Buffer
	Final(&buf, rep, false, false)
	want := "Next      wait a while first: debian-fastly is refusing requests from your address\n" +
		"          stallhound check --repeat 10 debian-fastly\n"
	if !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in\n%s", want, buf.String())
	}
}

// Lost pings are given as a count: one of seven is not "14.3%" of anything
// worth a decimal. A batch that lost none does not mention it.
func TestBatchLinePings(t *testing.T) {
	b := report(false).Batches[0]
	ps := &run.PingSummary{RTTMs: new(12.0), IdleRTTMs: new(4.0), Sent: 7, Recv: 6}
	if got := batchLine(b, ps); !strings.HasSuffix(got, "  ok     ping 12 ms (idle 4)  1 of 7 pings lost") {
		t.Errorf("batch line = %q", got)
	}
	ps.Recv = 7
	if got := batchLine(b, ps); strings.Contains(got, "lost") {
		t.Errorf("batch line mentions loss with none lost: %q", got)
	}
}

// Ctrl-C leaves "^C" and the cursor behind it on the line under the live
// block, so erasing starts from the first column.
func TestEraseStartsAtTheFirstColumn(t *testing.T) {
	var buf bytes.Buffer
	l := NewLive(&buf, 100, false)
	l.drawn = 2
	l.erase()
	if got := buf.String(); got != "\r\x1b[2A\x1b[J" {
		t.Errorf("erase wrote %q", got)
	}
}

// shortReport is a run whose short-request check gave lines.
func shortReport(lines ...record.Short) *run.Report {
	rep := report(false)
	for i := range lines {
		l := &lines[i]
		l.Target, l.Host, l.Group, l.Family = "cloudflare-short", "1.1.1.1", "cloudflare", cmp.Or(l.Family, "ipv4")
	}
	rep.Short = lines
	var ab []assess.Batch
	for _, b := range rep.Batches {
		ab = append(ab, assess.Batch{Conns: b.Conns})
	}
	rep.Result = assess.Assess(assess.Run{Batches: ab, Short: lines}, config.Default().Classify)
	if rep.Result.Fault() {
		rep.Next = []string{"stallhound check --short"}
	}
	return rep
}

func TestFinalShortOneLine(t *testing.T) {
	var buf bytes.Buffer
	Final(&buf, shortReport(record.Short{Sent: 400, Slow: 6, Batches: 40, SlowBatches: 5, Failed: 1, MedianMs: new(58.0), SlowestMs: new(1480.0)}), false, false)
	golden(t, "final_short_one_line", buf.String())
}

func TestPlainShort(t *testing.T) {
	var buf bytes.Buffer
	p := NewPlain(&buf)
	p.Event(shortProgress(false, 5)) // no line of its own
	p.Event(run.ShortDone{Target: "cloudflare-short", Lines: shortReport(record.Short{Sent: 400, Slow: 6, Batches: 40, SlowBatches: 5, MedianMs: new(58.0), SlowestMs: new(1480.0)}).Short})
	if want := "cloudflare-short  main line  400 sent  median 58 ms  slowest 1,480 ms  6 slow in 5 batches\n"; !strings.HasSuffix(buf.String(), want) || strings.Count(buf.String(), "\n") != 1 {
		t.Errorf("got %q, want one line ending in %q", buf.String(), want)
	}
}

// shortProgress is a running check of 40 batches of 10, of which the first
// len(over) have ended. over is how far each one's slowest answer was over
// the median; a negative one failed.
func shortProgress(backup bool, over ...float64) run.ShortProgress {
	p := run.ShortProgress{Target: "cloudflare-short", ShortProgress: probe.ShortProgress{Total: 400,
		Line: record.Short{Backup: backup}, Batches: make([]probe.ShortBatch, 40)}}
	for i, v := range over {
		p.Line.Sent += 10
		b := &p.Batches[i]
		b.Done = 10
		if v < 0 {
			b.Failed = 1
			p.Line.Failed++
		} else {
			b.OverMs = &v
		}
		if v < 0 || v >= record.ShortSlowMs {
			p.Line.Slow++
			p.Line.SlowBatches++
		}
	}
	p.Line.MedianMs, p.Line.SlowestMs = new(32.0), new(1513.0)
	return p
}

// The live view has a header and one row per line. When the check is done the
// marks stay on the screen under each line's result.
func TestLiveShortProgress(t *testing.T) {
	var buf bytes.Buffer
	l := NewLive(&buf, 100, false)
	l.Event(shortProgress(false, 5, 40, 200, -1, 1200))
	l.Event(shortProgress(false, 5, 40)) // ended out of order
	l.Event(shortProgress(true, 5, 5, 5))
	l.redraw(time.Now())
	out := buf.String()
	marks := "▁▂▅✗█" + strings.Repeat("·", 35)
	for _, want := range []string{
		"cloudflare-short  one mark per batch: ▁ normal  ▅ slow  ✗ failed\n",
		"  main line    " + marks + "   50/400  3 slow  slowest 1,513 ms\n",
		"  backup line  ▁▁▁" + strings.Repeat("·", 37) + "   30/400  0 slow  ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in\n%s", want, out)
		}
	}
	if l.drawn != 3 {
		t.Errorf("%d rows drawn, want a header and one per line", l.drawn)
	}
	buf.Reset()
	l.Event(run.ShortDone{Target: "cloudflare-short", Lines: []record.Short{{Sent: 400, Slow: 3, MedianMs: new(32.0), SlowestMs: new(1513.0)}}})
	if l.drawn != 0 {
		t.Errorf("%d rows left after the check ended", l.drawn)
	}
	if out := buf.String(); !strings.HasSuffix(out, "3 slow\n"+strings.Repeat(" ", 17)+marks+"\n") {
		t.Errorf("the marks do not stay under the result:\n%s", out)
	}
	// A check without a result leaves nothing.
	l.Event(shortProgress(false, 5))
	buf.Reset()
	l.Event(run.ShortDone{Target: "cloudflare-short"})
	if out := buf.String(); strings.Contains(out, "▁") {
		t.Errorf("a check without a result left %q", out)
	}
}

// Many small batches share marks, the worst one showing; a narrow terminal
// drops whole fields and keeps the marks and the slow count.
func TestShortMarksFit(t *testing.T) {
	b := make([]probe.ShortBatch, 100)
	for i := range b {
		b[i] = probe.ShortBatch{Done: 4, OverMs: new(1.0)}
	}
	b[4].OverMs = new(1200.0) // shares the second mark with 3 and 5
	b[99].Failed = 1          // the last mark
	if got, want := marks(b, palette{}), "▁█▁…▁✗"; !strings.HasPrefix(got, "▁█▁") || !strings.HasSuffix(got, "✗") || len([]rune(got)) > 40 {
		t.Errorf("marks = %q, want at most 40, like %q", got, want)
	}
	row := progressRow(shortProgress(false, 5, 200), 76, palette{})
	if n := len([]rune(row)); n > 76 || !strings.HasSuffix(row, "20/400  1 slow") {
		t.Errorf("%d wide: %q; want whole fields only", n, row)
	}
}

// Colour marks the slow and the failed batches, and does not count as width.
func TestShortMarksAreColoured(t *testing.T) {
	pal := palette{on: true}
	row := progressRow(shortProgress(false, 5, 200, -1), 100, pal)
	for _, want := range []string{pal.green("▁"), pal.yellow("▅"), pal.red("✗"), "slowest 1,513 ms"} {
		if !strings.Contains(row, want) {
			t.Errorf("want %q in %q", want, row)
		}
	}
}

// Requests none of which got a full answer: the line has no times to show.
func TestFinalShortNoAnswers(t *testing.T) {
	var buf bytes.Buffer
	Final(&buf, shortReport(record.Short{Sent: 5, Slow: 5, Failed: 5}), false, false)
	if out := buf.String(); !strings.Contains(out, "no full answers") || strings.Contains(out, "0 ms") {
		t.Errorf("final screen:\n%s", out)
	}
}

func TestFinalShortTwoLines(t *testing.T) {
	var buf bytes.Buffer
	Final(&buf, shortReport(record.Short{Sent: 400, Slow: 6, Batches: 40, SlowBatches: 5, MedianMs: new(58.0), SlowestMs: new(1480.0)},
		record.Short{Backup: true, Line: record.LineProven, Sent: 400, Batches: 40, MedianMs: new(71.0), SlowestMs: new(96.0)}), false, false)
	golden(t, "final_short_two_lines", buf.String())
}

func TestFinalShortUnprovenBackup(t *testing.T) {
	var buf bytes.Buffer
	Final(&buf, shortReport(record.Short{Sent: 400, Slow: 6, Batches: 40, SlowBatches: 5, MedianMs: new(58.0), SlowestMs: new(1480.0)},
		record.Short{Backup: true, Line: record.LineUnproven, Sent: 400, Slow: 400, Failed: 400, Batches: 40, SlowBatches: 40}), false, false)
	golden(t, "final_short_unproven", buf.String())
}

func TestFinalShortDroppedBackup(t *testing.T) {
	rep := shortReport(record.Short{Sent: 400, Slow: 1, Batches: 40, SlowBatches: 1, MedianMs: new(58.0), SlowestMs: new(260.0)})
	rep.Skipped = append(rep.Skipped, run.Skipped{What: "short requests to cloudflare-short over the backup line",
		Why: "the router changed lines during the check: the server saw the same public address over both"})
	var buf bytes.Buffer
	Final(&buf, rep, false, false)
	golden(t, "final_short_dropped", buf.String())
}

// Results over both IP families: every row says which one it is about.
func TestShortRowsNameTheFamily(t *testing.T) {
	rep := shortReport(
		record.Short{Sent: 400, Slow: 6, Batches: 40, SlowBatches: 5, MedianMs: new(58.0), SlowestMs: new(1480.0)},
		record.Short{Family: "ipv6", Sent: 400, Slow: 9, Batches: 40, SlowBatches: 8, MedianMs: new(61.0), SlowestMs: new(900.0)})
	var buf bytes.Buffer
	Final(&buf, rep, false, false)
	for _, want := range []string{
		"\n  main line over IPv4   400 sent   median 58 ms   slowest 1,480 ms   6 slow in 5 batches\n" +
			"  main line over IPv6   400 sent   median 61 ms   slowest 900 ms     9 slow in 8 batches\n",
		"cloudflare: cloudflare-short over IPv4 (6 of 400 slow); cloudflare: cloudflare-short over IPv6 (9 of 400 slow)\n",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("want %q in\n%s", want, buf.String())
		}
	}

	buf.Reset()
	NewPlain(&buf).Event(run.ShortDone{Target: "cloudflare-short", Family: "ipv6", Lines: rep.Short[1:]})
	if want := "cloudflare-short  main line over IPv6  400 sent  "; !strings.HasPrefix(buf.String(), want) {
		t.Errorf("plain line %q, want it to start with %q", buf.String(), want)
	}

	mp, bp := shortProgress(false, 5), shortProgress(true, 5)
	mp.Family, bp.Family = "ipv6", "ipv6"
	main, backup := progressRow(mp, 120, palette{}), progressRow(bp, 120, palette{})
	if !strings.Contains(main, "main line over IPv6 ") || !strings.Contains(backup, "backup line over IPv6 ") || len(main) != len(backup) {
		t.Errorf("live rows do not name the family, or do not line up:\n%s\n%s", main, backup)
	}
}

// Only the short requests finished and found nothing: the screen says what
// that covers, and does not suggest --repeat, which never repeats them.
func TestFinalShortOnlyClean(t *testing.T) {
	refused := batch(1, "debian-fastly", "fastly", "151.101.2.132", sim.Flows(8, 0, sim.OK)...)
	refused.Refused = 429
	for name, batches := range map[string][]*probe.Batch{"no batch": nil, "only a refused batch": {refused}} {
		rep := shortReport(record.Short{Sent: 400, Batches: 40, MedianMs: new(58.0), SlowestMs: new(91.0)})
		rep.Batches = batches
		var buf bytes.Buffer
		Final(&buf, rep, false, false)
		want := "Verdict   No fault found\n" +
			"          This covers the short requests only; to look again: stallhound check --short --no-controls cloudflare-short\n"
		if out := buf.String(); !strings.Contains(out, want) || strings.Contains(out, "--repeat") {
			t.Errorf("%s: want %q, and no --repeat, in\n%s", name, want, out)
		}
	}
}
