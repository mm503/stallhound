package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/assess"
	runpkg "github.com/mm503/stallhound/internal/run"
	"github.com/mm503/stallhound/internal/ui"
)

func serve(t *testing.T, stallFirst bool) string {
	t.Helper()
	var stalled atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		end := 1<<20 - 1
		if v, ok := strings.CutPrefix(r.Header.Get("Range"), "bytes=0-"); ok {
			end, _ = strconv.Atoi(v)
		}
		n := end + 1
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", end, 64<<20))
		w.Header().Set("Content-Length", strconv.Itoa(n))
		w.WriteHeader(http.StatusPartialContent)
		if stallFirst && n == 2<<20 && stalled.CompareAndSwap(false, true) {
			w.Write(make([]byte, 64<<10))
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-time.After(20 * time.Second):
			}
			return
		}
		w.Write(make([]byte, n))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func writeConfig(t *testing.T, cdn, ctl string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(p, []byte(fmt.Sprintf(`
builtin_targets: false
asn_lookup: off
targets:
  - {name: cdn, group: cdn, kind: http_parallel, url: %q, range: 2MiB, timeout: 3s, families: [ipv4]}
  - {name: ctl, group: control, kind: http_parallel, url: %q, range: 2MiB, timeout: 3s, families: [ipv4]}
`, cdn, ctl)), 0o644)
	return p
}

func TestCheckClean(t *testing.T) {
	cfg := writeConfig(t, serve(t, false), serve(t, false))
	// Timing thresholds off: a loopback flow takes milliseconds, so a
	// scheduler pause on a busy CI runner would read as a stall. This test
	// checks the clean path and exit code; TestCheckFault keeps the real
	// thresholds. Failures, resets and loss still count.
	f, err := os.OpenFile(cfg, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("classify: {stall_seconds: 3600, crawl_fraction: 0.000000001, slow_fraction: 0.000000001}\n")
	f.Close()
	var out, errb bytes.Buffer
	code := run([]string{"check", "--config", cfg, "--plain"}, &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s%s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "No fault found") {
		t.Errorf("output lacks the clean verdict:\n%s", out.String())
	}
}

func TestCheckFault(t *testing.T) {
	var out, errb bytes.Buffer
	// Flags after the target name must still be parsed.
	code := run([]string{"--config", writeConfig(t, serve(t, true), serve(t, false)), "cdn", "--plain", "--no-controls"}, &out, &errb)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s%s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "Verdict") || !strings.Contains(out.String(), "stalled") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestUsageErrors(t *testing.T) {
	// A loopback config, so an option that slips past validation probes
	// nothing public.
	missing := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(missing.Close)
	cfg := writeConfig(t, missing.URL, missing.URL)
	for _, args := range [][]string{
		{"check", "-n", "64"},
		{"check", "-n", "-1"},
		{"check", "--repeat", "-1"},
		{"check", "--repeat", "2", "--every", "1s"},
		{"bogus-command-or-target"},
	} {
		var out, errb bytes.Buffer
		if code := run(append(args, "--config", cfg, "--plain"), &out, &errb); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
		if strings.Contains(out.String(), "== ") {
			t.Errorf("%v: a check ran:\n%s", args, out.String())
		}
	}
}

func TestTargets(t *testing.T) {
	var out, errb bytes.Buffer
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if code := run([]string{"targets"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "debian-fastly") {
		t.Errorf("exit %d\n%s%s", code, out.String(), errb.String())
	}
}

// When every target is skipped, no batch finishes: that is not a clean
// result. The final screen still says why.
func TestCheckNothingProbed(t *testing.T) {
	missing := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(missing.Close)
	var out, errb bytes.Buffer
	code := run([]string{"check", "--config", writeConfig(t, missing.URL, missing.URL), "--plain"}, &out, &errb)
	if code != 2 {
		t.Fatalf("exit %d, want 2\n%s%s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "no batch finished") {
		t.Errorf("final screen not printed:\n%s", out.String())
	}
}

func TestExitCode(t *testing.T) {
	fault := assess.Result{Verdicts: []assess.Verdict{{Pattern: 1}}}
	for _, c := range []struct {
		name string
		rep  runpkg.Report
		want int
	}{
		{"clean", runpkg.Report{Assessed: 3}, 0},
		{"fault", runpkg.Report{Assessed: 3, Result: fault}, 1},
		{"fault, interrupted", runpkg.Report{Assessed: 1, Result: fault, Interrupted: true}, 1},
		{"interrupted", runpkg.Report{Assessed: 1, Interrupted: true}, 130},
		{"interrupted before any batch", runpkg.Report{Interrupted: true}, 130},
		{"nothing assessed", runpkg.Report{}, 2},
		{"stopped at a question", runpkg.Report{Declined: "you chose not to test over Wi-Fi"}, 130},
	} {
		if got := exitCode(&c.rep); got != c.want {
			t.Errorf("%s: exit %d, want %d", c.name, got, c.want)
		}
	}
}

// With the live view, log lines print above it as notes, not on stderr in
// the middle of a redraw.
func TestLiveLog(t *testing.T) {
	var out bytes.Buffer
	l := ui.NewLive(&out, 100, false)
	log := slog.New(slog.NewTextHandler(liveLog{l}, &slog.HandlerOptions{Level: slog.LevelWarn}))
	log.Warn("target refused the probe", "target", "cdn")
	l.Stop()
	if got := out.String(); !strings.Contains(got, "note     ") || !strings.Contains(got, `msg="target refused the probe" target=cdn`) ||
		strings.Count(got, "\n") != 1 {
		t.Errorf("live output = %q; want one note line", got)
	}
}

// The answer to a question: Enter or yes goes on, no stops, anything else
// asks again, and a closed input stops.
func TestAnswer(t *testing.T) {
	for _, c := range []struct {
		in    string
		want  bool
		asked int
	}{
		{"\n", true, 1}, {"y\n", true, 1}, {"Yes\n", true, 1}, {"n\n", false, 1}, {"NO\n", false, 1},
		{"what\n\n", true, 2}, {"maybe\nn\n", false, 2}, {"", false, 1},
	} {
		var out bytes.Buffer
		ask := asker(strings.NewReader(c.in), func(q string, read func() bool) bool {
			out.WriteString(q)
			return read()
		})
		if got := ask(context.Background(), "Continue?"); got != c.want {
			t.Errorf("%q: answer %v, want %v", c.in, got, c.want)
		}
		if n := strings.Count(out.String(), "Continue? [Y/n] "); n != c.asked {
			t.Errorf("%q: asked %d times, want %d\n%q", c.in, n, c.asked, out.String())
		}
	}
}

// Ctrl-C while a question waits ends it with no.
func TestAnswerInterrupted(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	ctx, cancel := context.WithCancel(context.Background())
	ask := asker(pr, func(q string, read func() bool) bool { cancel(); return read() })
	if ask(ctx, "Continue?") {
		t.Error("an interrupted question answered yes")
	}
}

// Output that is not a terminal has nobody to ask: the run goes on as before.
func TestCheckAsksNothingWithoutATerminal(t *testing.T) {
	var out, errb bytes.Buffer
	if interactive(&out) {
		t.Error("a buffer counts as a terminal")
	}
	code := run([]string{"check", "--help"}, &out, &errb)
	if code != 0 || !strings.Contains(errb.String()+out.String(), "--yes") {
		t.Errorf("usage does not list --yes (exit %d):\n%s%s", code, out.String(), errb.String())
	}
}
