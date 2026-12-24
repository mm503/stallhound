# Second internet line and `--short` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Test a second internet line through a server address the router sends out it, prove which line a test used, and find faults that delay a few percent of small requests.

**Architecture:** `config` learns `alt_path.addresses` and the `http_short` kind. `probe` keeps reserved addresses out of every normal lookup, finds and proves the second line (`backup.go`), and makes the short requests (`short.go`). `run` adds one phase before the downloads, and `assess` judges it in its own file as pattern 14.

**Tech Stack:** Go 1.27.5, standard library only for the new code; tests on loopback `httptest` servers; golden files for the screens.

**Spec:** `docs/superpowers/specs/2026-12-23-second-line-and-short-requests-design.md`

## Global Constraints

- **Start from `origin/main` (5948b5c, v0.2.5), not the local `main`.** Local `main` (1f7bf89) lacks 6 commits of `origin/main`, and the changes below do not all apply to it.
- Tests must not probe public hosts: only `httptest` servers on loopback.
- `http_short`: `requests` 200 per line by default, 100 to 400; `rate` 5 a second for both lines together, at most 5; `timeout` 5 s.
- A request is slow at 150 ms or more over its own line's median, or when it fails. A line is affected at 3 or more slow requests that are also 1% or more.
- "Significant" is a one-sided Fisher exact test below 0.05. One check never gives high confidence.
- Exactly one of `alt_path.addresses` and `alt_path.source_ip` is set.
- A public address is compared in memory only. It is never printed, logged or put in a record.
- `unproven` never changes a confidence. `same` never becomes a result.
- `assess` does not read the clock, and the rule order in `rules.go` stays as it is. `TestMotivatingAssess` and `TestWANCaptureRaisesConfidence` must keep passing.
- An absent reading is not zero.
- User-facing text avoids jargon: "router", "content network", "backup line".
- `CGO_ENABLED=0`; no new dependency.
- Commit subjects are conventional (`feat:`, `fix:`, `docs:`, `test:`).

## About the code in this plan

Every block was built and tested before it was written here, in a scratch copy of `origin/main`, one commit per task. Each task's new tests failed on the task before it and passed with its code. `diff` blocks are exact: save one to a file and `git apply` it, or make the change by hand. Take the line numbers in a task as they are after the task before it.

Points where the code goes further than the spec, or settles something it leaves open:

| Point | Decision | Why |
| --- | --- | --- |
| `Retest.Server` | New field beside `Line` | The rules treat a clean result at another server address differently, so they must know which kind it was |
| `Short.Host` | New field | The final screen names the server, not the target |
| Clean re-test at a reserved address | `other_edges` must be bad for the **same target** | Follow-up findings belong to their target (`AGENTS.md`) |
| Proof of the short requests | From the requests' own replies, after one comparison before the start | The first comparison saves 40 s when both lines are the same; the replies catch a change during the check |
| Refused backup requests | The main line keeps its pace and its result | A bad address choice must not cost the normal test |
| `Next` for pattern 14 | `stallhound check --short` | As the spec says; it repeats the downloads too |

## Before Task 1: the branch

- [ ] **Step 1: Branch from `origin/main`**

```bash
git fetch origin
```

```bash
git switch --no-track -c second-line-and-short-requests origin/main
```

The untracked spec, this plan and `stallhound.yaml` stay in place.

- [ ] **Step 2: Commit the spec and this plan.** Leave `stallhound.yaml` out: it is a personal config of the removed agent.

```bash
git add docs/superpowers/specs/2026-12-23-second-line-and-short-requests-design.md docs/superpowers/plans/2026-12-23-second-line-and-short-requests.md
```

```bash
git commit -m "docs: design and plan for the second line and short requests"
```

- [ ] **Step 3: Check the starting point**

```bash
make vet && make test
```

Expected: every package `ok`. `TestRunStuckConnection` may fail by about a millisecond; Task 1 fixes it.

## File map

| File | | Tasks | What changes |
| --- | --- | --- | --- |
| `AGENTS.md` | changed | 11 | Rules for agents: proof of the line, reserved addresses, the request limit |
| `cmd/stallhound/main.go` | changed | 9 | `--short`, its help text and its mark in `targets` |
| `config.example.yaml` | changed | 4 | The two ways to set `alt_path` |
| `docs/architecture.md` | changed | 11 | The new phase and its functions |
| `docs/configuration.md` | changed | 11 | Keys, limits, and how to set up a second line |
| `docs/diagnosis.md` | changed | 11 | Pattern 14 and the backup re-test rule |
| `docs/usage.md` | changed | 11 | When to use `--short` and how to read it |
| `internal/assess/altpath_test.go` | new | 2 | Which backup re-tests change the confidence |
| `internal/assess/assess.go` | changed | 8 | `Run.Short`; calls the short-request rule |
| `internal/assess/rules.go` | changed | 2, 8 | Backup re-tests by proof; names for pattern 14 and its segments |
| `internal/assess/short.go` | new | 8 | Pattern 14 and the Fisher test |
| `internal/assess/short_internal_test.go` | new | 8 | Fisher values |
| `internal/assess/short_test.go` | new | 8 | Every row of the verdict table |
| `internal/config/altpath.go` | new | 4 | `alt_path`: parsing, checks, the reserved set |
| `internal/config/altpath_test.go` | new | 4 | Accepted and refused `alt_path` settings |
| `internal/config/builtin.yaml` | changed | 7 | The `cloudflare-short` target |
| `internal/config/config.go` | changed | 4, 7 | The `http_short` kind and its limits; calls the `alt_path` checks |
| `internal/config/config_test.go` | changed | 7 | Limits and defaults of `http_short` |
| `internal/probe/backup.go` | new | 3, 6 | Finding the second line, proving it, re-testing over it |
| `internal/probe/backup_test.go` | new | 3, 6 | Line proof, address check, re-tests |
| `internal/probe/dns.go` | changed | 5 | Removes reserved addresses from every lookup |
| `internal/probe/env.go` | changed | 3, 5 | `TraceURL`; gives the resolver the reserved set |
| `internal/probe/flow.go` | changed | 9 | `Small` flows that return their page |
| `internal/probe/followup.go` | changed | 3, 6 | `FollowUps` uses a `Backup` and says why one was dropped |
| `internal/probe/followup_test.go` | changed | 3 | Follows the new `FollowUps` result |
| `internal/probe/http.go` | changed | 3, 5, 6, 9 | Preparing requests avoid reserved addresses; backup batches never refuse a target |
| `internal/probe/probe_test.go` | changed | 3 | Follows the new `FollowUps` result |
| `internal/probe/reserved_test.go` | new | 5 | Reserved addresses are gone everywhere |
| `internal/probe/short.go` | new | 9, 10 | The short-request check |
| `internal/probe/short_test.go` | new | 9, 10 | Counting, refusals, Ctrl-C, ports, both lines, privacy |
| `internal/record/record.go` | changed | 2, 8, 9 | `Retest.Line`, `Retest.Server`, `Short` |
| `internal/run/backup_test.go` | new | 3, 6 | Backup re-tests in a whole run |
| `internal/run/events.go` | changed | 9 | Progress and done events; `Report.Short` |
| `internal/run/followup.go` | changed | 3, 6 | Skips and notes for backup re-tests |
| `internal/run/options.go` | changed | 7 | `Options.Short` |
| `internal/run/plan.go` | changed | 7, 9 | `Plan.Shorts` |
| `internal/run/plan_test.go` | changed | 7 | `--short` adds its target |
| `internal/run/run.go` | changed | 5, 6, 9, 10 | Finds the second line, runs the short requests, suggests the next step |
| `internal/run/run_test.go` | changed | 1 | Tolerance in the spacing check |
| `internal/run/short_test.go` | new | 9, 10 | The check in a whole run |
| `internal/ui/final.go` | changed | 9 | The short-request block and its verdict |
| `internal/ui/live.go` | changed | 9 | One progress row per line |
| `internal/ui/plain.go` | changed | 9 | One line per result |
| `internal/ui/short.go` | new | 9 | Formats the results |
| `internal/ui/ui_test.go` | changed | 9, 10 | Screens for `--short` |
| `internal/ui/testdata/final_short_*.golden` | new | 9, 10 | The final screen with one line, two lines, an unproven and a dropped backup |

---

### Task 1: Stop the re-test spacing test from failing by a millisecond

`TestRunStuckConnection` fails now and then on unchanged `origin/main`: it wants 15 s between two batch start times, but the run spaces them from just before a batch is prepared. In five measured runs the margin was between -0.3 ms and +6 ms. Fix it first, so a failure in a later task means something. Only the test changes.

**Files:**
- Test: `internal/run/run_test.go`

**Interfaces:**
- Consumes: nothing
- Produces: nothing

- [ ] **Step 1: Change the test**

Change `internal/run/run_test.go`:

````diff
--- a/internal/run/run_test.go
+++ b/internal/run/run_test.go
@@ -141,7 +141,9 @@ func TestRunStuckConnection(t *testing.T) {
 			retest = b.Start
 		}
 	}
-	if gap := retest.Sub(first); gap < 15*time.Second {
+	// The run spaces them from just before a batch is prepared, and Start is
+	// just after, so the two can differ by a few milliseconds.
+	if gap := retest.Sub(first); gap < 15*time.Second-50*time.Millisecond {
 		t.Errorf("first re-test started %s after the batch; want at least 15s", gap)
 	}
 }
````

- [ ] **Step 2: Run the tests and see them pass**

```bash
go test ./internal/run -run 'TestRunStuckConnection$'
```

Expected: PASS (`ok` for each package).

- [ ] **Step 3: Check and commit**

```bash
gofmt -l . && make vet && make test
```

Expected: `gofmt` lists nothing, `vet` prints no finding, every package is `ok`.

```bash
git add internal/run/run_test.go
```

```bash
git commit -m "test: allow for preparation time in the re-test spacing check"
```

---

### Task 2: Count a backup re-test only when it used the other line

Fixes a wrong confidence raise in the current code, and is useful alone. After this task no re-test sets `Line` yet, so no backup re-test changes the confidence until Task 3.

**Files:**
- Modify: `internal/assess/rules.go` (lines 191, 690-696)
- Modify: `internal/record/record.go` (lines 220, 222)
- Test: `internal/assess/altpath_test.go` (new)

**Interfaces:**
- Consumes: nothing
- Produces: `record.Retest.Line string` (`record.LineProven`, `record.LineUnproven`), `record.Retest.Server string` (the reserved address, empty with `source_ip`), `record.LineSame` (never stored in a re-test)

- [ ] **Step 1: Write the failing tests**

Create `internal/assess/altpath_test.go`:

````go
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
````

- [ ] **Step 2: Run them and see them fail**

```bash
go test ./internal/assess -run 'AltPathNeedsProof'
```

Expected: FAIL, with `unknown field Line in struct literal of type record.Retest`.

- [ ] **Step 3: Write the code**

Change `internal/assess/rules.go`:

````diff
--- a/internal/assess/rules.go
+++ b/internal/assess/rules.go
@@ -189,6 +189,28 @@ func (s *state) latestRetest(group, kind, target string) *record.Retest {
 	return nil
 }
 
+// altPath is what a backup-line re-test says about a group's fault: how far
+// it moves the confidence, and the evidence line. A re-test that was not
+// shown to have used the other line moves nothing: both tests may have gone
+// the same way.
+func (s *state) altPath(group string, r *record.Retest) (by int, evidence string) {
+	switch {
+	case r.Line != record.LineProven:
+		return 0, fmt.Sprintf("backup line: %d of %d connections were bad, but nothing shows that they used the other line, so this does not count either way", r.Bad, r.Total)
+	case r.Bad > 0:
+		return -1, fmt.Sprintf("backup line: %d of %d connections were also bad", r.Bad, r.Total)
+	case r.Server == "":
+		return 1, fmt.Sprintf("backup line: all %d connections were clean, which clears this computer, the LAN and the target", r.Total)
+	}
+	// It went to another server address. Unless the target's other servers
+	// were bad over the main line too, the one bad server explains it as well.
+	by = 0
+	if o := s.latestRetest(group, record.RetestOtherEdges, r.Target); o != nil && o.Bad > 0 {
+		by = 1
+	}
+	return by, fmt.Sprintf("backup line: all %d connections were clean, to another server address, which clears this computer and the LAN but not the original server", r.Total)
+}
+
 func raise(conf string, by int) string {
 	levels := []string{Low, Medium, High}
 	i := 0
@@ -687,13 +709,9 @@ func (s *state) diagnose(group string) Verdict {
 			}
 		}
 		if r := s.latestRetest(group, record.RetestAltPath, ""); r != nil && r.Total >= 4 {
-			if r.Bad == 0 {
-				conf = raise(conf, 1)
-				ev = append(ev, fmt.Sprintf("alternate path: all %d connections through the backup WAN were clean, which clears the host, the LAN and the target", r.Total))
-			} else {
-				conf = raise(conf, -1)
-				ev = append(ev, fmt.Sprintf("alternate path: %d of %d connections through the backup WAN were also bad", r.Bad, r.Total))
-			}
+			by, line := s.altPath(group, r)
+			conf = raise(conf, by)
+			ev = append(ev, line)
 		}
 		// One target's affected edge against that same target's other edges.
 		pin := s.latestRetest(group, record.RetestEdgePin, "")
````

Change `internal/record/record.go`:

````diff
--- a/internal/record/record.go
+++ b/internal/record/record.go
@@ -218,8 +218,22 @@ type Retest struct {
 	Bad       int      `json:"bad"`
 	MeanOOO   *float64 `json:"mean_ooo,omitempty"`
 	Note      string   `json:"note,omitempty"`
+	// Line says, for an alt_path re-test, whether it was shown to have left
+	// by the other line: LineProven or LineUnproven. Empty counts as unproven.
+	Line string `json:"line,omitempty"`
+	// Server is the server address the test connected to when that was a
+	// reserved one instead of Edge's own set; empty otherwise.
+	Server string `json:"server,omitempty"`
 }
 
+// What is known about the line a backup test used. A test shown to have
+// used the main line is LineSame: it is dropped and never becomes a Retest.
+const (
+	LineProven   = "proven"
+	LineUnproven = "unproven"
+	LineSame     = "same"
+)
+
 // Follow-up test kinds.
 const (
 	RetestEdgePin    = "edge_pin"
````

- [ ] **Step 4: Run the tests and see them pass**

```bash
go test ./internal/assess -run 'AltPathNeedsProof'
```

Expected: PASS (`ok` for each package).

- [ ] **Step 5: Check and commit**

```bash
gofmt -l . && make vet && make test
```

Expected: `gofmt` lists nothing, `vet` prints no finding, every package is `ok`.

```bash
git add internal/assess/altpath_test.go internal/assess/rules.go internal/record/record.go
```

```bash
git commit -m "fix: count a backup-line re-test only when it was shown to use the other line"
```

---

### Task 3: Show which line a backup re-test used

Compares the public address seen over both lines, right before and right after the re-test.

**Files:**
- Create: `internal/probe/backup.go`
- Modify: `internal/probe/env.go` (lines 50, 62)
- Modify: `internal/probe/followup.go` (lines 15-17, 26-27, 29, 32, 36, 44-48, 50, 60, 62, 65, 71, 85-87, 90)
- Modify: `internal/probe/http.go` (lines 41)
- Modify: `internal/run/followup.go` (lines 142, 149-150, 153-154, 162)
- Test: `internal/probe/backup_test.go` (new)
- Test: `internal/probe/followup_test.go`
- Test: `internal/probe/probe_test.go`
- Test: `internal/run/backup_test.go` (new)

**Interfaces:**
- Consumes: `record.Line*`, `record.Retest.Line`
- Produces: `probe.Backup{SourceIP, TraceURL string}` with `Family() string`; `(*probe.Env).FindBackup(ctx, *config.Target) (*probe.Backup, error)`; `(*Env).lineProof(ctx, *Backup) string`; `traceAddr([]byte) (netip.Addr, bool)`; const `sameLine`; `probe.FollowUpSpec.Backup *probe.Backup`; `(*Env).FollowUps` returns `probe.FollowUpResult{Retests, Batches, BackupDropped}`; `probe.Batch.Line string`; `probe.Env.TraceURL string`

- [ ] **Step 1: Write the failing tests**

Create `internal/probe/backup_test.go`:

````go
package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/mm503/stallhound/internal/record"
)

// tracePage answers like /cdn-cgi/trace, with the next address of seen each
// time. "-" answers 404 and "own" reports the address the request really
// came from.
func tracePage(t *testing.T, seen ...string) *httptest.Server {
	t.Helper()
	var (
		mu sync.Mutex
		n  int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if n >= len(seen) {
			t.Errorf("request %d for the trace page; want %d", n+1, len(seen))
			http.NotFound(w, r)
			return
		}
		a := seen[n]
		n++
		switch a {
		case "-":
			http.NotFound(w, r)
			return
		case "own":
			a = "127.0.0.1"
		}
		fmt.Fprintf(w, "fl=1\nh=example\nip=%s\nts=1\n", a)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestLineProof(t *testing.T) {
	const a, b = "203.0.113.7", "198.51.100.9"
	for _, c := range []struct {
		name string
		seen []string // over the main line, then over the second one
		want string
	}{
		{"two lines", []string{a, b}, record.LineProven},
		{"one line", []string{a, a}, record.LineSame},
		{"no such page", []string{"-"}, record.LineUnproven},
		{"no answer over the second line", []string{a, "-"}, record.LineUnproven},
		{"nothing translates the address", []string{"own"}, record.LineUnproven},
		{"not translated on the second line", []string{a, "own"}, record.LineUnproven},
	} {
		e := testEnv(t, "  - {name: x, kind: icmp, addr: 127.0.0.1}\n")
		got := e.lineProof(context.Background(), &Backup{SourceIP: "127.0.0.1", TraceURL: tracePage(t, c.seen...).URL})
		if got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestBackupRetestSaysWhichLineItUsed(t *testing.T) {
	const a, b = "203.0.113.7", "198.51.100.9"
	for _, c := range []struct {
		name    string
		seen    []string
		batches int    // of the alt_path re-test
		line    string // on that batch
		dropped string
	}{
		{"proven", []string{a, b, a, b}, 1, record.LineProven, ""},
		{"same from the start", []string{a, a}, 0, "", "both tests would use the same line"},
		{"changed during the test", []string{a, b, b, b}, 1, record.LineSame, "the router changed lines during it"},
		{"no page", []string{"-", "-"}, 1, record.LineUnproven, ""},
		{"proven only before", []string{a, b, "-"}, 1, record.LineUnproven, ""},
	} {
		srv := rangeServer(t)
		e := testEnv(t, fmt.Sprintf("  - {name: lo, group: g, kind: http_parallel, url: %q, range: 1MiB, families: [ipv4]}\n", srv.URL))
		bad := &record.Conn{Batch: "b-0007", Target: "lo", Group: "g", Family: "ipv4", Remote: srv.Listener.Addr().String()}
		res := e.FollowUps(context.Background(), FollowUpSpec{Target: e.Cfg.Target("lo"), Conn: bad,
			Backup: &Backup{SourceIP: "127.0.0.1", TraceURL: tracePage(t, c.seen...).URL}})
		n := 0
		for i, bt := range res.Batches {
			r := res.Retests[i]
			if r.Kind != record.RetestAltPath {
				if bt.Line != "" || r.Line != "" {
					t.Errorf("%s: %s re-test has line %q", c.name, r.Kind, r.Line)
				}
				continue
			}
			n++
			if bt.Line != c.line || r.Line != c.line {
				t.Errorf("%s: line %q on the batch, %q on the re-test; want %q", c.name, bt.Line, r.Line, c.line)
			}
			if strings.Contains(r.Note, a) || strings.Contains(r.Note, b) {
				t.Errorf("%s: the note %q shows a public address", c.name, r.Note)
			}
		}
		if n != c.batches {
			t.Errorf("%s: %d backup re-tests, want %d", c.name, n, c.batches)
		}
		if c.dropped == "" && res.BackupDropped != "" || !strings.Contains(res.BackupDropped, c.dropped) {
			t.Errorf("%s: dropped = %q, want %q", c.name, res.BackupDropped, c.dropped)
		}
	}
}
````

Change `internal/probe/followup_test.go`:

````diff
--- a/internal/probe/followup_test.go
+++ b/internal/probe/followup_test.go
@@ -32,7 +32,8 @@ func TestFollowUpsOnOneEdge(t *testing.T) {
 	tgt := e.Cfg.Target("lo")
 	bad := &record.Conn{Batch: "b-0007", Target: "lo", Group: "g", Family: "ipv4", Remote: srv.Listener.Addr().String(), Local: "127.0.0.1:47555"}
 
-	rs, bs := e.FollowUps(context.Background(), FollowUpSpec{Target: tgt, Conn: bad})
+	res := e.FollowUps(context.Background(), FollowUpSpec{Target: tgt, Conn: bad})
+	rs, bs := res.Retests, res.Batches
 
 	var kinds []string
 	for _, r := range rs {
````

Change `internal/probe/probe_test.go`:

````diff
--- a/internal/probe/probe_test.go
+++ b/internal/probe/probe_test.go
@@ -598,7 +598,8 @@ func TestUploadFollowUp(t *testing.T) {
 	e := testEnv(t, "  - {name: up, group: g, kind: upload, url: \""+srv.URL+"\", size: 1MiB, families: [ipv4]}\n")
 	e.UpBaseline = &record.Baseline{Target: "up", Family: "ipv6", Mbps: 1e9} // nothing on loopback comes near it
 	bad := &record.Conn{Batch: "b-1", Target: "up", Group: "g", Family: "ipv4", Remote: srv.Listener.Addr().String(), Local: "127.0.0.1:47555"}
-	rs, bs := e.FollowUps(context.Background(), FollowUpSpec{Target: e.Cfg.Target("up"), Conn: bad})
+	res := e.FollowUps(context.Background(), FollowUpSpec{Target: e.Cfg.Target("up"), Conn: bad})
+	rs, bs := res.Retests, res.Batches
 	if len(rs) != 1 || len(bs) != 1 || rs[0].Kind != record.RetestRepeat || posts.Load() != 2 {
 		t.Fatalf("re-tests %+v, %d posts; want the upload repeated twice", rs, posts.Load())
 	}
````

Create `internal/run/backup_test.go`:

````go
package run

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// trace answers like /cdn-cgi/trace; nth says which address the nth request
// (from 0) is told it came from.
func trace(t *testing.T, nth func(n int) string) *httptest.Server {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ip=%s\n", nth(int(n.Add(1))-1))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// altRetests are the backup-line re-tests a report counts.
func altRetests(rep *Report) (out []record.Retest) {
	for _, r := range rep.Retests {
		if r.Kind == record.RetestAltPath {
			out = append(out, r)
		}
	}
	return out
}

// A backup re-test that used the main line is left out, and the final
// screen's list says why; one that used the other line counts.
func TestBackupRetestThatUsedTheMainLineIsDropped(t *testing.T) {
	const a, b = "203.0.113.7", "198.51.100.9"
	for name, c := range map[string]struct {
		nth  func(int) string
		want int
	}{
		"same line": {func(int) string { return a }, 0},
		"two lines": {func(n int) string { return []string{a, b}[n%2] }, 1},
	} {
		t.Run(name, func(t *testing.T) {
			shortFollowUpGap(t)
			r, p := runner(t, server(t, true), server(t, false))
			r.Cfg.Plugins.AltPath = &config.AltPath{SourceIP: "127.0.0.1"}
			r.Env.TraceURL = trace(t, c.nth).URL
			rep := r.Run(context.Background(), p)
			if got := altRetests(rep); len(got) != c.want {
				t.Errorf("backup re-tests = %+v, want %d", got, c.want)
			}
			skipped := fmt.Sprint(rep.Skipped)
			if why := strings.Contains(skipped, "backup line re-test of cdn"); why != (c.want == 0) {
				t.Errorf("skipped = %s", skipped)
			}
			if all := skipped + fmt.Sprint(rep.Notes, rep.Result, rep.Retests); strings.Contains(all, a) || strings.Contains(all, b) {
				t.Errorf("the report shows a public address: %s", all)
			}
		})
	}
}
````

- [ ] **Step 2: Run them and see them fail**

```bash
go test ./internal/probe ./internal/run -run 'LineProof|BackupRetest|FollowUp'
```

Expected: FAIL, with `undefined: Backup`.

- [ ] **Step 3: Write the code**

Create `internal/probe/backup.go`:

````go
package probe

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// defaultTraceURL is Cloudflare's page that reports the public address a
// request came from.
const defaultTraceURL = "https://speed.cloudflare.com/cdn-cgi/trace"

// Backup is how one target is reached over the second line: from another
// address of this computer (SourceIP).
type Backup struct {
	SourceIP string
	TraceURL string // the page that shows which line a request used
}

// Family is the IP family the second line is reached over.
func (b *Backup) Family() string {
	if a, err := netip.ParseAddr(b.SourceIP); err == nil && a.Unmap().Is6() {
		return "ipv6"
	}
	return "ipv4"
}

// FindBackup says how t is reached over the second line; nil when the
// config names no way.
func (e *Env) FindBackup(_ context.Context, _ *config.Target) (*Backup, error) {
	ap := e.Cfg.Plugins.AltPath
	if ap == nil {
		return nil, nil
	}
	return &Backup{SourceIP: ap.SourceIP, TraceURL: e.TraceURL}, nil
}

// seenFrom is the public address a server saw a request come from. own says
// it is this computer's own address: nothing translated it, so it does not
// tell one line from another. The address is compared, never printed or
// logged: people share the final screen.
type seenFrom struct {
	addr netip.Addr
	own  bool
}

// traceAddr is the address in a /cdn-cgi/trace page.
func traceAddr(body []byte) (netip.Addr, bool) {
	for line := range strings.Lines(string(body)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ip="); ok {
			a, err := netip.ParseAddr(v)
			return a.Unmap(), err == nil
		}
	}
	return netip.Addr{}, false
}

// publicAddr asks page for the address it sees, connecting to server from
// sourceIP (or the default address when that is empty). It is a small
// request beside the measurements, so it is not instrumented.
func (e *Env) publicAddr(ctx context.Context, page string, server netip.Addr, sourceIP string) (seenFrom, bool) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	if sourceIP != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(sourceIP)}
	}
	var local netip.Addr
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			nc, err := d.DialContext(ctx, network, net.JoinHostPort(server.String(), port))
			if err == nil {
				local = nc.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
			}
			return nc, err
		},
		DisableKeepAlives: true,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
	if err != nil {
		return seenFrom{}, false
	}
	req.Header.Set("User-Agent", e.UserAgent())
	resp, err := c.Do(req)
	if err != nil {
		return seenFrom{}, false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	e.Budget.Add(int64(len(body)))
	if err != nil || resp.StatusCode != http.StatusOK {
		return seenFrom{}, false
	}
	a, ok := traceAddr(body)
	return seenFrom{addr: a, own: a == local}, ok
}

// lineProof asks for the public address over the main line and over the
// second one, and compares them: record.LineProven, LineSame or
// LineUnproven.
func (e *Env) lineProof(ctx context.Context, b *Backup) string {
	u, err := url.Parse(b.TraceURL)
	if err != nil {
		return record.LineUnproven
	}
	ips, err := e.DNS.Lookup(ctx, u.Hostname(), b.Family())
	if err != nil || len(ips) == 0 {
		return record.LineUnproven
	}
	first, ok1 := e.publicAddr(ctx, b.TraceURL, ips[0], "")
	if !ok1 || first.own {
		return record.LineUnproven
	}
	second, ok2 := e.publicAddr(ctx, b.TraceURL, ips[0], b.SourceIP)
	switch {
	case !ok2 || second.own:
		return record.LineUnproven
	case first.addr == second.addr:
		return record.LineSame
	}
	return record.LineProven
}

// bothProofs joins the comparisons made before and after a test.
func bothProofs(before, after string) string {
	switch {
	case before == record.LineSame || after == record.LineSame:
		return record.LineSame
	case before == record.LineProven && after == record.LineProven:
		return record.LineProven
	}
	return record.LineUnproven
}

const sameLine = "both tests would use the same line: the server saw the same public address over each"

// runBackup re-tests over the second line and shows which line it used:
// the public addresses are compared right before and right after, so a
// router that changes lines in between is noticed. It returns why the test
// does not count, when it does not.
func (e *Env) runBackup(ctx context.Context, b *Backup, test func(BatchOpts, string) *Batch) (dropped string) {
	before := e.lineProof(ctx, b)
	if ctx.Err() != nil {
		return ""
	}
	if before == record.LineSame {
		return sameLine
	}
	note := "from " + b.SourceIP
	batch := test(BatchOpts{SourceIP: b.SourceIP}, note)
	if batch == nil || ctx.Err() != nil {
		return ""
	}
	batch.Line = bothProofs(before, e.lineProof(ctx, b))
	if batch.Line == record.LineSame {
		return fmt.Sprintf("the router changed lines during it: %s", sameLine)
	}
	return ""
}
````

Change `internal/probe/env.go`:

````diff
--- a/internal/probe/env.go
+++ b/internal/probe/env.go
@@ -48,6 +48,9 @@ type Env struct {
 	// UpBaseline is the run's fastest upload, which repeats of an upload are
 	// compared with. The runner sets it once the uploads are done.
 	UpBaseline *record.Baseline
+	// TraceURL is a page that reports the public address a request came
+	// from. It shows whether two tests used two lines.
+	TraceURL string
 	// Watch, when set, is told about every flow connection as it opens.
 	// It is called from the flow's goroutine and must not block.
 	Watch func(FlowStart)
@@ -60,6 +63,7 @@ type Env struct {
 // NewEnv builds an Env with its helpers.
 func NewEnv(cfg *config.Config, version string, log *slog.Logger) *Env {
 	e := &Env{Cfg: cfg, Version: version, Log: log}
+	e.TraceURL = defaultTraceURL
 	e.Budget = NewBudget()
 	e.nextPort = cfg.Capture.PortLo + int(time.Now().UnixNano()%int64(cfg.Capture.PortHi-cfg.Capture.PortLo+1))
 	e.DNS = NewResolver(cfg.DNS.PublicResolver)
````

Change `internal/probe/followup.go`:

````diff
--- a/internal/probe/followup.go
+++ b/internal/probe/followup.go
@@ -12,9 +12,18 @@ import (
 
 // FollowUpSpec says what to re-test after a bad connection.
 type FollowUpSpec struct {
-	Target  *config.Target
-	Conn    *record.Conn    // the worst connection of the bad batch
-	AltPath *config.AltPath // optional: a source address routed out the backup WAN
+	Target *config.Target
+	Conn   *record.Conn // the worst connection of the bad batch
+	Backup *Backup      // how to reach the target over the second line; nil when there is none
+}
+
+// FollowUpResult is what the re-tests gave.
+type FollowUpResult struct {
+	Retests []record.Retest // one per batch, in step with Batches
+	Batches []*Batch
+	// BackupDropped is why the test over the second line did not run, or
+	// does not count; empty when it does, or when there is no second line.
+	BackupDropped string
 }
 
 // FollowUps runs the follow-up re-tests for one bad connection, in order:
@@ -23,17 +32,16 @@ type FollowUpSpec struct {
 // edges: they say more for less traffic, and a target that starts refusing
 // requests partway takes the later tests away. They do not come first,
 // because right after the batch the system may still hold the port. An upload is
-// simply repeated, twice. It returns one result per test that ran and the
-// batches, for display. Re-test connections carry Conn.Retest, so they never
+// simply repeated, twice. Re-test connections carry Conn.Retest, so they never
 // count toward a verdict's bad shares.
-func (e *Env) FollowUps(ctx context.Context, s FollowUpSpec) ([]record.Retest, []*Batch) {
+func (e *Env) FollowUps(ctx context.Context, s FollowUpSpec) FollowUpResult {
 	t := s.Target
 	if t.Kind != config.KindHTTPParallel && t.Kind != config.KindUpload || s.Conn == nil {
-		return nil, nil
+		return FollowUpResult{}
 	}
 	remote, err := netip.ParseAddrPort(s.Conn.Remote)
 	if err != nil {
-		return nil, nil
+		return FollowUpResult{}
 	}
 	edge := remote.Addr().Unmap()
 	localPort := 0
@@ -41,13 +49,10 @@ func (e *Env) FollowUps(ctx context.Context, s FollowUpSpec) ([]record.Retest, [
 		localPort = int(local.Port())
 	}
 	family := s.Conn.Family
-	var (
-		out     []record.Retest
-		batches []*Batch
-	)
-	run := func(kind, fam string, o BatchOpts, note string) {
+	var out FollowUpResult
+	run := func(kind, fam string, o BatchOpts, note string) *Batch {
 		if ctx.Err() != nil || refusedTarget(e, t.Name) {
-			return
+			return nil
 		}
 		o.Retest = kind
 		var b *Batch
@@ -57,18 +62,19 @@ func (e *Env) FollowUps(ctx context.Context, s FollowUpSpec) ([]record.Retest, [
 			b = e.RunParallel(ctx, t, fam, o)
 		}
 		if b == nil {
-			return
+			return nil
 		}
-		batches = append(batches, b)
+		out.Batches = append(out.Batches, b)
 		r := summarizeRetest(kind, t, edge, fam, o.LocalPort, note, b)
 		r.Source = s.Conn.Batch // the batch this follows up on
-		out = append(out, r)
+		out.Retests = append(out.Retests, r)
+		return b
 	}
 	if t.Kind == config.KindUpload {
 		// An upload is one connection: what there is to learn is whether the
 		// same one is bad again.
 		run(record.RetestRepeat, family, BatchOpts{PinIP: edge, Flows: 2}, "")
-		return out, batches
+		return out
 	}
 	run(record.RetestEdgePin, family, BatchOpts{PinIP: edge}, "")
 	if localPort != 0 {
@@ -82,12 +88,18 @@ func (e *Env) FollowUps(ctx context.Context, s FollowUpSpec) ([]record.Retest, [
 	if slices.Contains(t.Families, other) {
 		run(record.RetestFamilySwap, other, BatchOpts{}, "")
 	}
-	if ap := s.AltPath; ap != nil {
-		if src, err := netip.ParseAddr(ap.SourceIP); err == nil && src.Is4() == (family == "ipv4") {
-			run(record.RetestAltPath, family, BatchOpts{SourceIP: ap.SourceIP}, "from "+ap.SourceIP)
+	if s.Backup != nil && s.Backup.Family() == family && ctx.Err() == nil && !refusedTarget(e, t.Name) {
+		out.BackupDropped = e.runBackup(ctx, s.Backup, func(o BatchOpts, note string) *Batch {
+			return run(record.RetestAltPath, family, o, note)
+		})
+		if i := len(out.Batches) - 1; i >= 0 && out.Batches[i].Line != "" {
+			r := &out.Retests[i]
+			if r.Line = out.Batches[i].Line; r.Line == record.LineUnproven {
+				r.Note += "; not shown to use the other line"
+			}
 		}
 	}
-	return out, batches
+	return out
 }
 
 func summarizeRetest(kind string, t *config.Target, edge netip.Addr, fam string, port int, note string, b *Batch) record.Retest {
````

Change `internal/probe/http.go`:

````diff
--- a/internal/probe/http.go
+++ b/internal/probe/http.go
@@ -39,6 +39,10 @@ type Batch struct {
 	// SetupErr says why the batch could not be prepared, when it could not:
 	// no measured connection opened, and Conns holds one record of that.
 	SetupErr string
+	// Line says, for a batch over the second line, whether it was shown to
+	// have used it: record.LineProven, LineUnproven, or LineSame, in which
+	// case it does not count.
+	Line string
 	// TotalMbps is the combined rate of the batch's connections at their
 	// peak (tcpinfo.PeakMbps); 0 when unknown or when they ran one after
 	// another.
````

Change `internal/run/followup.go`:

````diff
--- a/internal/run/followup.go
+++ b/internal/run/followup.go
@@ -139,19 +139,20 @@ func (r *Runner) followUp(ctx context.Context, st *runState, t *config.Target, c
 		}
 	}
 	since := time.Now()
-	retests, batches := r.Env.FollowUps(ctx, probe.FollowUpSpec{Target: t, Conn: c, AltPath: r.Cfg.Plugins.AltPath})
+	backup, _ := r.Env.FindBackup(ctx, t)
+	res := r.Env.FollowUps(ctx, probe.FollowUpSpec{Target: t, Conn: c, Backup: backup})
 	if ctx.Err() != nil {
 		return // cut short by Ctrl-C: says nothing about the path
 	}
 	// FollowUps returns one re-test per batch, in step. A re-test the target
 	// refused with 429 or 403, or one that could not be prepared, says
 	// nothing about the path: its batch is shown, but the re-test does not
-	// count.
-	for i, b := range batches {
+	// count. Nor does a backup re-test that used the main line after all.
+	for i, b := range res.Batches {
 		st.mu.Lock()
 		st.rep.Batches = append(st.rep.Batches, b)
-		if b.Refused == 0 && b.SetupErr == "" && i < len(retests) {
-			st.rep.Retests = append(st.rep.Retests, retests[i])
+		if b.Refused == 0 && b.SetupErr == "" && b.Line != record.LineSame {
+			st.rep.Retests = append(st.rep.Retests, res.Retests[i])
 		}
 		st.mu.Unlock()
 		st.emit(BatchDone{Batch: b})
@@ -160,6 +161,9 @@ func (r *Runner) followUp(ctx context.Context, st *runState, t *config.Target, c
 				t.Name, b.Refused, t.Name)
 		}
 	}
+	if res.BackupDropped != "" {
+		st.skip("backup line re-test of "+t.Name, res.BackupDropped)
+	}
 	if _, refused := r.Env.Budget.Refused(t.Name); refused {
 		// It turned a re-test away: it gets no ping or traceroute either,
 		// and a capture of refused requests shows nothing about the path.
````

- [ ] **Step 4: Run the tests and see them pass**

```bash
go test ./internal/probe ./internal/run -run 'LineProof|BackupRetest|FollowUp'
```

Expected: PASS (`ok` for each package).

- [ ] **Step 5: Check and commit**

```bash
gofmt -l . && make vet && make test
```

Expected: `gofmt` lists nothing, `vet` prints no finding, every package is `ok`.

```bash
git add internal/probe/backup.go internal/probe/backup_test.go internal/probe/env.go internal/probe/followup.go internal/probe/followup_test.go internal/probe/http.go internal/probe/probe_test.go internal/run/backup_test.go internal/run/followup.go
```

```bash
git commit -m "feat: show which line a backup re-test used"
```

---

### Task 4: Let `alt_path` name server addresses

Configuration only; nothing uses the addresses yet.

**Files:**
- Modify: `config.example.yaml` (lines 54-55)
- Create: `internal/config/altpath.go`
- Modify: `internal/config/config.go` (lines 204-207, 421-422, 476, 568)
- Test: `internal/config/altpath_test.go` (new)

**Interfaces:**
- Consumes: nothing
- Produces: `config.AltPath.Addresses map[string]string`; `(*config.AltPath).Address(host string) (netip.Addr, bool)`; `(*config.AltPath).Reserved() []netip.Addr`. Both work on a nil `*AltPath`.

- [ ] **Step 1: Write the failing tests**

Create `internal/config/altpath_test.go`:

````go
package config

import (
	"strings"
	"testing"
)

func TestAltPathAddresses(t *testing.T) {
	c, err := Parse([]byte(`
plugins:
  alt_path:
    addresses:
      Speed.Cloudflare.com: 172.67.70.1
      deb.debian.org: "::ffff:151.101.194.132"
`))
	if err != nil {
		t.Fatal(err)
	}
	a := c.Plugins.AltPath
	for host, want := range map[string]string{"speed.cloudflare.com": "172.67.70.1", "DEB.debian.org": "151.101.194.132"} {
		if ip, ok := a.Address(host); !ok || ip.String() != want {
			t.Errorf("%s: %s, %v; want %s", host, ip, ok, want)
		}
	}
	if _, ok := a.Address("example.com"); ok || len(a.Reserved()) != 2 {
		t.Errorf("reserved = %v, want the two addresses given", a.Reserved())
	}
	if _, err := c.NewURLTarget("x", "https://172.67.70.1/f"); err == nil || !strings.Contains(err.Error(), "alt_path.addresses") {
		t.Errorf("a URL on a reserved address: err = %v", err)
	}
	// With no plugin nothing is reserved.
	c, _ = Parse(nil)
	if _, ok := c.Plugins.AltPath.Address("deb.debian.org"); ok || len(c.Plugins.AltPath.Reserved()) != 0 {
		t.Error("addresses are reserved with no alt_path plugin")
	}
}

func TestAltPathRefusals(t *testing.T) {
	const plugin = "plugins: {alt_path: {addresses: {a.example: 192.0.2.1}}}\n"
	for name, c := range map[string]struct{ yaml, want string }{
		"neither":         {"plugins: {alt_path: {}}", "set addresses or source_ip"},
		"both":            {"plugins: {alt_path: {source_ip: 192.0.2.9, addresses: {a.example: 192.0.2.1}}}", "not both"},
		"not an address":  {"plugins: {alt_path: {addresses: {a.example: b.example}}}", `a.example: "b.example" is not an IP address`},
		"bad source":      {"plugins: {alt_path: {source_ip: nope}}", `source_ip "nope" is not an IP address`},
		"twice":           {"plugins: {alt_path: {addresses: {a.example: 192.0.2.1, b.example: 192.0.2.1}}}", "a.example and b.example have the same address"},
		"ping target":     {plugin + "targets: [{name: p, kind: icmp, addr: 192.0.2.1}]", "target p: 192.0.2.1 is reserved"},
		"connect target":  {plugin + `targets: [{name: c, kind: tcp_connect, addr: "192.0.2.1:443"}]`, "target c: 192.0.2.1 is reserved"},
		"download target": {plugin + `targets: [{name: d, kind: http_parallel, url: "https://192.0.2.1/f"}]`, "target d: 192.0.2.1 is reserved"},
	} {
		if _, err := Parse([]byte(c.yaml)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}
````

- [ ] **Step 2: Run them and see them fail**

```bash
go test ./internal/config -run 'AltPath|ExampleConfig'
```

Expected: FAIL, with `a.Address undefined`.

- [ ] **Step 3: Write the code**

Change `config.example.yaml`:

````diff
--- a/config.example.yaml
+++ b/config.example.yaml
@@ -51,8 +51,11 @@ targets:
 #     interface: igc0
 #   gateway:                    # firewall gateway status (failover events)
 #     ssh: admin@pfsense.lan
-#   alt_path:
-#     source_ip: 192.168.4.250  # a second address the firewall routes out the backup WAN
+#   alt_path:                   # a second internet line: set one of the two
+#     addresses:                # server addresses the router sends out the backup line
+#       speed.cloudflare.com: 172.67.70.1
+#       deb.debian.org: 151.101.194.132
+#     # source_ip: 192.168.4.250  # or a second address of this computer that it sends out that line
 #   optics:
 #     kind: bgw320_http
 #     low_threshold: 0.5
````

Create `internal/config/altpath.go`:

````go
package config

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// AltPath is how the second internet line is reached. Exactly one of the
// two is set.
type AltPath struct {
	// SourceIP is a second address of this computer that the router sends
	// out the second line.
	SourceIP string `yaml:"source_ip"`
	// Addresses maps a server name to one server address that the router
	// sends out the second line. No normal test uses these addresses.
	Addresses map[string]string `yaml:"addresses"`

	reserved map[string]netip.Addr // Addresses, parsed, by lower-case name
}

// Address is the reserved address for a server name.
func (a *AltPath) Address(host string) (netip.Addr, bool) {
	if a == nil {
		return netip.Addr{}, false
	}
	ip, ok := a.reserved[strings.ToLower(host)]
	return ip, ok
}

// Reserved lists every reserved address.
func (a *AltPath) Reserved() []netip.Addr {
	if a == nil {
		return nil
	}
	return slices.Collect(maps.Values(a.reserved))
}

// check validates the settings and parses the addresses.
func (a *AltPath) check() error {
	switch {
	case a.SourceIP == "" && len(a.Addresses) == 0:
		return errors.New("plugins.alt_path: set addresses or source_ip")
	case a.SourceIP != "" && len(a.Addresses) > 0:
		return errors.New("plugins.alt_path: set addresses or source_ip, not both")
	case a.SourceIP != "":
		if net.ParseIP(a.SourceIP) == nil {
			return fmt.Errorf("plugins.alt_path.source_ip %q is not an IP address", a.SourceIP)
		}
		return nil
	}
	a.reserved = map[string]netip.Addr{}
	by := map[netip.Addr]string{}
	for _, name := range slices.Sorted(maps.Keys(a.Addresses)) {
		ip, err := netip.ParseAddr(a.Addresses[name])
		if err != nil {
			return fmt.Errorf("plugins.alt_path.addresses: %s: %q is not an IP address", name, a.Addresses[name])
		}
		ip = ip.Unmap()
		if other, ok := by[ip]; ok {
			return fmt.Errorf("plugins.alt_path.addresses: %s and %s have the same address %s", other, name, ip)
		}
		by[ip] = name
		a.reserved[strings.ToLower(name)] = ip
	}
	return nil
}

// refuseReserved refuses a target whose own host is a reserved address: its
// normal test would use the second line.
func (a *AltPath) refuseReserved(t *Target) error {
	host := t.Addr
	if h, _, err := net.SplitHostPort(t.Addr); err == nil {
		host = h
	}
	if u, err := url.Parse(t.URL); err == nil && t.URL != "" {
		host = u.Hostname()
	}
	if ip, err := netip.ParseAddr(host); err == nil && slices.Contains(a.Reserved(), ip.Unmap()) {
		return fmt.Errorf("%s is reserved for the backup line by plugins.alt_path.addresses, so it cannot be tested as a target", ip.Unmap())
	}
	return nil
}
````

Change `internal/config/config.go`:

````diff
--- a/internal/config/config.go
+++ b/internal/config/config.go
@@ -201,10 +201,6 @@ type WANCapture struct {
 	Seconds   int    `yaml:"seconds"`
 }
 
-type AltPath struct {
-	SourceIP string `yaml:"source_ip"`
-}
-
 type Optics struct {
 	Kind string `yaml:"kind"`
 	URL  string `yaml:"url"`
@@ -418,8 +414,10 @@ func (c *Config) validate() error {
 		return err
 	}
 	c.Capture.PortLo, c.Capture.PortHi = lo, hi
-	if a := c.Plugins.AltPath; a != nil && net.ParseIP(a.SourceIP) == nil {
-		return fmt.Errorf("plugins.alt_path.source_ip %q is not an IP address", a.SourceIP)
+	if a := c.Plugins.AltPath; a != nil {
+		if err := a.check(); err != nil {
+			return err
+		}
 	}
 	if d := c.Sampling.TCPInfoInterval; d <= 0 {
 		return fmt.Errorf("sampling.tcp_info_interval %s: must be above zero", d.D())
@@ -474,6 +472,9 @@ func (c *Config) validate() error {
 		if err := t.checkRanges(); err != nil {
 			return fmt.Errorf("target %s: %w", t.Name, err)
 		}
+		if err := c.Plugins.AltPath.refuseReserved(t); err != nil {
+			return fmt.Errorf("target %s: %w", t.Name, err)
+		}
 		if t.Auth != "" && t.Auth != "ghcr_anonymous" {
 			return fmt.Errorf("target %s: unknown auth %q", t.Name, t.Auth)
 		}
@@ -566,6 +567,9 @@ func (c *Config) NewURLTarget(name, url string) (Target, error) {
 	}
 	t := Target{Name: name, Group: "adhoc", Kind: KindHTTPParallel, URL: url, Arg: url}
 	t.applyDefaults()
+	if err := c.Plugins.AltPath.refuseReserved(&t); err != nil {
+		return Target{}, err
+	}
 	if !c.IPv6Enabled() {
 		t.Families = []string{"ipv4"}
 	}
````

- [ ] **Step 4: Run the tests and see them pass**

```bash
go test ./internal/config -run 'AltPath|ExampleConfig'
```

Expected: PASS (`ok` for each package).

- [ ] **Step 5: Check and commit**

```bash
gofmt -l . && make vet && make test
```

Expected: `gofmt` lists nothing, `vet` prints no finding, every package is `ok`.

```bash
git add config.example.yaml internal/config/altpath.go internal/config/altpath_test.go internal/config/config.go
```

```bash
git commit -m "feat: let alt_path name server addresses for the backup line"
```

---

### Task 5: Keep reserved addresses out of normal tests

Without this, 2 of the 8 `deb.debian.org` connections would use the backup line and be judged as main-line ones.

**Files:**
- Modify: `internal/probe/dns.go` (lines 24-25, 28-29, 31, 56, 95, 121)
- Modify: `internal/probe/env.go` (lines 69)
- Modify: `internal/probe/http.go` (lines 80, 87, 201, 210, 503)
- Modify: `internal/run/run.go` (lines 300, 371, 381, 382, 401-402, 404, 407, 409-410, 412, 414)
- Test: `internal/probe/reserved_test.go` (new)

**Interfaces:**
- Consumes: `(*config.AltPath).Reserved()`
- Produces: `probe.NewResolver(publicAddr string, reserved []netip.Addr) *probe.Resolver`; `*probe.ReservedError{Host}` from `Resolver.Lookup`. `plainClient` now resolves through `Env.DNS`.

- [ ] **Step 1: Write the failing tests**

Create `internal/probe/reserved_test.go`:

````go
package probe

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/mm503/stallhound/internal/record"
)

// reservedEnv reserves 127.0.0.1, the only IPv4 address of "localhost", so a
// name whose every address is reserved can be tested without a network.
func reservedEnv(t *testing.T, target string) *Env {
	t.Helper()
	e := testEnv(t, target)
	e.DNS.reserved = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	return e
}

func TestReservedAddressesLeaveEveryLookup(t *testing.T) {
	r := NewResolver("127.0.0.1:1", []netip.Addr{netip.MustParseAddr("192.0.2.1")})
	got := r.unreserved([]netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")})
	if fmt.Sprint(got) != "[192.0.2.2]" {
		t.Errorf("left = %v, want only the address that is not reserved", got)
	}
	e := reservedEnv(t, "  - {name: x, kind: icmp, addr: 127.0.0.9}\n")
	for _, host := range []string{"localhost", "127.0.0.1"} {
		_, err := e.DNS.Lookup(context.Background(), host, "ipv4")
		var rsv *ReservedError
		if !errors.As(err, &rsv) || !strings.Contains(err.Error(), "plugins.alt_path.addresses") {
			t.Errorf("%s: err = %v, want one that names the setting", host, err)
		}
	}
}

// The small preparing requests must not use the second line either.
func TestPreparingRequestAvoidsReservedAddresses(t *testing.T) {
	srv := rangeServer(t)
	u, _ := url.Parse(srv.URL)
	link := "http://localhost:" + u.Port()
	target := fmt.Sprintf("  - {name: lo, group: g, kind: http_parallel, url: %q, range: 1MiB, families: [ipv4]}\n", link)

	resp, err := testEnv(t, target).plainClient("ipv4").Get(link)
	if err != nil || resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("nothing reserved: %v", err)
	}
	resp.Body.Close()

	e := reservedEnv(t, target)
	_, err = e.plainClient("ipv4").Get(link)
	var rsv *ReservedError
	if !errors.As(err, &rsv) {
		t.Errorf("reserved: err = %v, want ReservedError", err)
	}
	var un *ErrUnsuitable
	if err := e.Validate(context.Background(), e.Cfg.Target("lo"), "ipv4"); !errors.As(err, &un) || !strings.Contains(err.Error(), "plugins.alt_path.addresses") {
		t.Errorf("validate: err = %v, want the target skipped with a reason that names the setting", err)
	}
	b := e.RunParallel(context.Background(), e.Cfg.Target("lo"), "ipv4", BatchOpts{})
	if b.SetupErr == "" || b.Conns[0].ErrKind != record.ErrDNS {
		t.Errorf("batch: setup error %q, kind %s; want a lookup failure", b.SetupErr, b.Conns[0].ErrKind)
	}
}
````

- [ ] **Step 2: Run them and see them fail**

```bash
go test ./internal/probe -run 'Reserved'
```

Expected: FAIL, with `undefined: ReservedError`.

- [ ] **Step 3: Write the code**

Change `internal/probe/dns.go`:

````diff
--- a/internal/probe/dns.go
+++ b/internal/probe/dns.go
@@ -21,14 +21,19 @@ import (
 type Resolver struct {
 	system *net.Resolver
 	public *net.Resolver
-	mu     sync.Mutex
-	cdn    map[string]string // host -> last CDN guess
+	// reserved addresses belong to the second line (plugins.alt_path): no
+	// lookup returns one, whatever name it is for.
+	reserved []netip.Addr
+	mu       sync.Mutex
+	cdn      map[string]string // host -> last CDN guess
 }
 
-// NewResolver uses publicAddr (host:port) as the fixed public resolver.
-func NewResolver(publicAddr string) *Resolver {
+// NewResolver uses publicAddr (host:port) as the fixed public resolver, and
+// keeps the reserved addresses out of every answer.
+func NewResolver(publicAddr string, reserved []netip.Addr) *Resolver {
 	return &Resolver{
-		system: net.DefaultResolver,
+		reserved: reserved,
+		system:   net.DefaultResolver,
 		public: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
 			var d net.Dialer
 			return d.DialContext(ctx, network, publicAddr)
@@ -54,6 +59,14 @@ func (e *NoAddressError) Error() string {
 
 func (e *NoAddressError) Unwrap() error { return e.Err }
 
+// ReservedError means every address of a name is reserved for the second
+// line, so no normal test can reach it.
+type ReservedError struct{ Host string }
+
+func (e *ReservedError) Error() string {
+	return e.Host + " has no other address than the one plugins.alt_path.addresses reserves for the backup line"
+}
+
 func ipNetwork(family string) string {
 	if family == "ipv6" {
 		return "ip6"
@@ -92,7 +105,19 @@ func lookup(ctx context.Context, r *net.Resolver, host, family string) ([]netip.
 
 // Lookup resolves host for one family through the system resolver.
 func (r *Resolver) Lookup(ctx context.Context, host, family string) ([]netip.Addr, error) {
-	return lookup(ctx, r.system, host, family)
+	addrs, err := lookup(ctx, r.system, host, family)
+	if err != nil {
+		return addrs, err
+	}
+	free := r.unreserved(addrs)
+	if len(free) == 0 && len(addrs) > 0 {
+		return nil, &ReservedError{host}
+	}
+	return free, nil
+}
+
+func (r *Resolver) unreserved(addrs []netip.Addr) []netip.Addr {
+	return slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool { return slices.Contains(r.reserved, a) })
 }
 
 var cdnSuffixes = []struct{ suffix, cdn string }{
@@ -119,6 +144,7 @@ func (r *Resolver) Probe(ctx context.Context, target, host, family string) (sys
 		return sys, nil, err
 	}
 	pub, _ := lookup(ctx, r.public, host, family)
+	pub = r.unreserved(pub)
 	o := record.Obs{TS: time.Now(), Kind: record.ObsDNS, Target: target, Family: family, Detail: host}
 	for _, a := range sys {
 		o.SystemIPs = append(o.SystemIPs, a.String())
````

Change `internal/probe/env.go`:

````diff
--- a/internal/probe/env.go
+++ b/internal/probe/env.go
@@ -66,7 +66,7 @@ func NewEnv(cfg *config.Config, version string, log *slog.Logger) *Env {
 	e.TraceURL = defaultTraceURL
 	e.Budget = NewBudget()
 	e.nextPort = cfg.Capture.PortLo + int(time.Now().UnixNano()%int64(cfg.Capture.PortHi-cfg.Capture.PortLo+1))
-	e.DNS = NewResolver(cfg.DNS.PublicResolver)
+	e.DNS = NewResolver(cfg.DNS.PublicResolver, cfg.Plugins.AltPath.Reserved())
 	e.ASN = NewASNResolver(cfg.ASNLookup != "off")
 	return e
 }
````

Change `internal/probe/http.go`:

````diff
--- a/internal/probe/http.go
+++ b/internal/probe/http.go
@@ -77,14 +77,32 @@ type BatchOpts struct {
 }
 
 // plainClient makes small uninstrumented requests (tokens, redirects,
-// validation) over one IP family.
+// validation) over one IP family. It resolves names through e.DNS, so these
+// requests stay off the addresses reserved for the second line.
 func (e *Env) plainClient(family string) *http.Client {
 	d := &net.Dialer{Timeout: 10 * time.Second}
 	return &http.Client{
 		Timeout: 20 * time.Second,
 		Transport: &http.Transport{
 			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
-				return d.DialContext(ctx, network(family), addr)
+				host, port, err := net.SplitHostPort(addr)
+				if err != nil {
+					return nil, err
+				}
+				ips, err := e.DNS.Lookup(ctx, host, family)
+				if err == nil && len(ips) == 0 {
+					err = fmt.Errorf("no such host %s (%s)", host, family)
+				}
+				if err != nil {
+					return nil, err
+				}
+				var c net.Conn
+				for _, ip := range ips {
+					if c, err = d.DialContext(ctx, network(family), net.JoinHostPort(ip.String(), port)); err == nil {
+						return c, nil
+					}
+				}
+				return nil, err
 			},
 			DisableKeepAlives: true,
 		},
@@ -199,6 +217,7 @@ func setupKind(err error) string {
 		se   *StatusError
 		dns  *net.DNSError
 		na   *NoAddressError
+		rsv  *ReservedError
 		op   *net.OpError
 		cert *tls.CertificateVerificationError
 		rec  tls.RecordHeaderError
@@ -207,7 +226,7 @@ func setupKind(err error) string {
 	switch {
 	case errors.As(err, &se):
 		return record.ErrHTTP
-	case errors.As(err, &dns), errors.As(err, &na):
+	case errors.As(err, &dns), errors.As(err, &na), errors.As(err, &rsv):
 		return record.ErrDNS
 	case errors.As(err, &cert), errors.As(err, &rec), errors.As(err, &al):
 		return record.ErrTLS
@@ -501,6 +520,10 @@ func noFamily(err error) bool {
 // and download targets must serve a 1 MiB Range request.
 func (e *Env) Validate(ctx context.Context, t *config.Target, family string) error {
 	wrap := func(err error) error {
+		var rsv *ReservedError
+		if errors.As(err, &rsv) {
+			return &ErrUnsuitable{rsv.Error()}
+		}
 		if noFamily(err) {
 			return &ErrNoFamily{err}
 		}
````

Change `internal/run/run.go`:

````diff
--- a/internal/run/run.go
+++ b/internal/run/run.go
@@ -297,7 +297,7 @@ func (r *Runner) validate(ctx context.Context, st *runState, p Plan) Plan {
 	}
 	p.Downloads, p.Uploads, p.Longs = check(p.Downloads), check(p.Uploads), check(p.Longs)
 	noAddr := &familyCheck{lacking: map[string][]string{}, ok: map[string]bool{}}
-	p.Connects = r.connectFamilies(ctx, noAddr, p.Connects)
+	p.Connects = r.connectFamilies(ctx, st, noAddr, p.Connects)
 	if ctx.Err() != nil {
 		return p
 	}
@@ -368,7 +368,7 @@ func joinNames(names []string) string {
 // address in them: such a check cannot connect, and its failure would read
 // as a fault. Only a lookup is done, so the connect itself stays the first
 // one to the host; any other lookup error is left to the check to report.
-func (r *Runner) connectFamilies(ctx context.Context, noAddr *familyCheck, ts []*config.Target) []*config.Target {
+func (r *Runner) connectFamilies(ctx context.Context, st *runState, noAddr *familyCheck, ts []*config.Target) []*config.Target {
 	fams := make([][]string, len(ts))
 	var wg sync.WaitGroup
 	for i, t := range ts {
@@ -378,8 +378,11 @@ func (r *Runner) connectFamilies(ctx context.Context, noAddr *familyCheck, ts []
 		}
 		wg.Go(func() {
 			for _, f := range t.Families {
-				if r.hasAddress(ctx, host, f) {
+				var rsv *probe.ReservedError
+				if ok, err := r.hasAddress(ctx, host, f); ok {
 					fams[i] = append(fams[i], f)
+				} else if errors.As(err, &rsv) {
+					st.skip(fmt.Sprintf("%s (%s)", t.Name, famName(f)), rsv.Error())
 				} else if ctx.Err() == nil {
 					noAddr.add(f, t.Name)
 				}
@@ -398,20 +401,24 @@ func (r *Runner) connectFamilies(ctx context.Context, noAddr *familyCheck, ts []
 }
 
 // hasAddress reports whether host may have an address in family: false
-// only when the lookup says it has none.
-func (r *Runner) hasAddress(ctx context.Context, host, family string) bool {
+// only when the lookup says it has none, or none that is not reserved for
+// the second line. The error is the lookup's.
+func (r *Runner) hasAddress(ctx context.Context, host, family string) (bool, error) {
 	if a, err := netip.ParseAddr(host); err == nil {
-		return a.Unmap().Is4() == (family == "ipv4")
+		return a.Unmap().Is4() == (family == "ipv4"), nil
 	}
 	ips, err := r.Env.DNS.Lookup(ctx, host, family)
-	var na *probe.NoAddressError
+	var (
+		na  *probe.NoAddressError
+		rsv *probe.ReservedError
+	)
 	switch {
-	case errors.As(err, &na):
-		return false
+	case errors.As(err, &na), errors.As(err, &rsv):
+		return false, err
 	case err != nil:
-		return ctx.Err() == nil
+		return ctx.Err() == nil, err
 	}
-	return len(ips) > 0
+	return len(ips) > 0, nil
 }
 
 func famName(f string) string {
````

- [ ] **Step 4: Run the tests and see them pass**

```bash
go test ./internal/probe -run 'Reserved'
```

Expected: PASS (`ok` for each package).

- [ ] **Step 5: Check and commit**

```bash
gofmt -l . && make vet && make test
```

Expected: `gofmt` lists nothing, `vet` prints no finding, every package is `ok`.

```bash
git add internal/probe/dns.go internal/probe/env.go internal/probe/http.go internal/probe/reserved_test.go internal/run/run.go
```

```bash
git commit -m "feat: keep addresses reserved for the backup line out of normal tests"
```

---

### Task 6: Re-test over the backup line at a reserved address

A refusal by a reserved address must cost the backup test only, never the normal tests of its target.

**Files:**
- Modify: `internal/probe/backup.go` (lines 4, 10, 23, 25, 31, 36, 38-39, 44, 71-89, 95, 125, 160-161)
- Modify: `internal/probe/followup.go` (lines 96)
- Modify: `internal/probe/http.go` (lines 45, 76, 381, 417)
- Modify: `internal/run/followup.go` (lines 142-143, 159)
- Modify: `internal/run/run.go` (lines 60, 116, 177, 221, 330, 736)
- Test: `internal/probe/backup_test.go`
- Test: `internal/run/backup_test.go`

**Interfaces:**
- Consumes: `probe.Backup`, `FindBackup`, `config.AltPath.Address`, `record.Retest.Server`
- Produces: `probe.Backup.Server netip.Addr`; `probe.Batch.Backup bool`; `probe.BatchOpts.Backup bool`; `FindBackup` checks the address with a 1-byte request; `(*run.Runner).findBackups(ctx, st, []*config.Target)` fills `runState.backups map[string]*probe.Backup`

- [ ] **Step 1: Write the failing tests**

Change `internal/probe/backup_test.go`:

````diff
--- a/internal/probe/backup_test.go
+++ b/internal/probe/backup_test.go
@@ -5,6 +5,7 @@ import (
 	"fmt"
 	"net/http"
 	"net/http/httptest"
+	"net/url"
 	"strings"
 	"sync"
 	"testing"
@@ -111,3 +112,74 @@ func TestBackupRetestSaysWhichLineItUsed(t *testing.T) {
 		}
 	}
 }
+
+// addressEnv is an Env whose alt_path names 127.0.0.1 for "localhost", with
+// a target there. Loopback has one IPv4 address on every system, so it
+// stands for both the normal and the reserved server: the resolver does not
+// hide it, and the server tells requests apart by their order.
+func addressEnv(t *testing.T, srv *httptest.Server) *Env {
+	t.Helper()
+	u, _ := url.Parse(srv.URL)
+	e := testEnv(t, fmt.Sprintf(`  - {name: lo, group: g, kind: http_parallel, url: "http://localhost:%s/f", range: 1MiB, families: [ipv4]}
+plugins: {alt_path: {addresses: {localhost: 127.0.0.1}}}
+`, u.Port()))
+	e.DNS = NewResolver("127.0.0.1:1", nil)
+	return e
+}
+
+func TestFindBackupChecksTheReservedAddress(t *testing.T) {
+	var n int
+	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
+		if n++; n == 4 { // the second check's request to the reserved address
+			w.WriteHeader(http.StatusForbidden)
+			return
+		}
+		w.WriteHeader(http.StatusPartialContent)
+	}))
+	t.Cleanup(srv.Close)
+	e := addressEnv(t, srv)
+	b, err := e.FindBackup(context.Background(), e.Cfg.Target("lo"))
+	if err != nil || b == nil || b.Server.String() != "127.0.0.1" || b.Family() != "ipv4" ||
+		b.TraceURL != strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)+"/cdn-cgi/trace" {
+		t.Fatalf("backup = %+v, %v", b, err)
+	}
+	b, err = e.FindBackup(context.Background(), e.Cfg.Target("lo"))
+	if b != nil || err == nil || err.Error() != "127.0.0.1 cannot serve localhost: it answered HTTP 403" {
+		t.Errorf("backup = %+v, err = %v; want the refusal named", b, err)
+	}
+	if _, refused := e.Budget.Refused("lo"); refused {
+		t.Error("a refusal by the reserved address marked the target as refused")
+	}
+}
+
+func TestFindBackupWithoutAWay(t *testing.T) {
+	srv := rangeServer(t)
+	e := testEnv(t, fmt.Sprintf("  - {name: lo, kind: http_parallel, url: %q, families: [ipv4]}\n", srv.URL))
+	if b, err := e.FindBackup(context.Background(), e.Cfg.Target("lo")); b != nil || err != nil {
+		t.Errorf("no plugin: %+v, %v", b, err)
+	}
+	e = testEnv(t, fmt.Sprintf("  - {name: lo, kind: http_parallel, url: %q, families: [ipv4]}\nplugins: {alt_path: {addresses: {other.example: 192.0.2.1}}}\n", srv.URL))
+	if b, err := e.FindBackup(context.Background(), e.Cfg.Target("lo")); b != nil || err != nil {
+		t.Errorf("another name's address: %+v, %v", b, err)
+	}
+}
+
+// A re-test to a reserved address says which address it used.
+func TestBackupRetestToAReservedAddress(t *testing.T) {
+	srv := rangeServer(t)
+	e := addressEnv(t, srv)
+	bad := &record.Conn{Batch: "b-0007", Target: "lo", Group: "g", Family: "ipv4", Remote: srv.Listener.Addr().String()}
+	b, err := e.FindBackup(context.Background(), e.Cfg.Target("lo"))
+	if err != nil {
+		t.Fatal(err)
+	}
+	res := e.FollowUps(context.Background(), FollowUpSpec{Target: e.Cfg.Target("lo"), Conn: bad, Backup: b})
+	r := res.Retests[len(res.Retests)-1]
+	if r.Kind != record.RetestAltPath || r.Server != "127.0.0.1" || r.Line != record.LineUnproven ||
+		r.Note != "to 127.0.0.1; not shown to use the other line" {
+		t.Errorf("re-test = %+v", r)
+	}
+	if !res.Batches[len(res.Batches)-1].Backup {
+		t.Error("the batch is not marked as one over the second line")
+	}
+}
````

Change `internal/run/backup_test.go`:

````diff
--- a/internal/run/backup_test.go
+++ b/internal/run/backup_test.go
@@ -5,11 +5,13 @@ import (
 	"fmt"
 	"net/http"
 	"net/http/httptest"
+	"net/url"
 	"strings"
 	"sync/atomic"
 	"testing"
 
 	"github.com/mm503/stallhound/internal/config"
+	"github.com/mm503/stallhound/internal/probe"
 	"github.com/mm503/stallhound/internal/record"
 )
 
@@ -49,7 +51,7 @@ func TestBackupRetestThatUsedTheMainLineIsDropped(t *testing.T) {
 		t.Run(name, func(t *testing.T) {
 			shortFollowUpGap(t)
 			r, p := runner(t, server(t, true), server(t, false))
-			r.Cfg.Plugins.AltPath = &config.AltPath{SourceIP: "127.0.0.1"}
+			r.Env.Cfg.Plugins.AltPath = &config.AltPath{SourceIP: "127.0.0.1"}
 			r.Env.TraceURL = trace(t, c.nth).URL
 			rep := r.Run(context.Background(), p)
 			if got := altRetests(rep); len(got) != c.want {
@@ -65,3 +67,77 @@ func TestBackupRetestThatUsedTheMainLineIsDropped(t *testing.T) {
 		})
 	}
 }
+
+// addressRunner checks one target at "localhost", with 127.0.0.1 named as
+// its reserved address. Loopback has one IPv4 address on every system, so it
+// stands for both servers: the resolver does not hide it, and the server
+// tells requests apart by their order.
+func addressRunner(t *testing.T, srv *httptest.Server) (*Runner, Plan) {
+	t.Helper()
+	r, _ := runner(t, srv, srv)
+	u, _ := url.Parse(srv.URL)
+	cfg, err := config.Parse([]byte(fmt.Sprintf(`
+builtin_targets: false
+asn_lookup: off
+targets:
+  - {name: cdn, group: cdn, kind: http_parallel, url: "http://localhost:%s/f", range: 2MiB, timeout: 3s, families: [ipv4]}
+plugins: {alt_path: {addresses: {localhost: 127.0.0.1}}}
+`, u.Port())))
+	if err != nil {
+		t.Fatal(err)
+	}
+	p, err := MakePlan(cfg, r.Opts)
+	if err != nil {
+		t.Fatal(err)
+	}
+	r.Cfg, r.Env.Cfg, r.Env.DNS = cfg, cfg, probe.NewResolver("127.0.0.1:1", nil)
+	return r, p
+}
+
+// A reserved address that cannot serve the name costs the backup test only.
+func TestBadReservedAddressLeavesTheNormalTests(t *testing.T) {
+	whole := server(t, false).Config.Handler
+	var small atomic.Int32
+	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
+		// One-byte requests: the target's validation, then the backup
+		// check's own to the normal server, then the one to the reserved.
+		if r.Header.Get("Range") == "bytes=0-0" && small.Add(1) == 3 {
+			w.WriteHeader(http.StatusForbidden)
+			return
+		}
+		whole.ServeHTTP(w, r)
+	}))
+	t.Cleanup(srv.Close)
+	r, p := addressRunner(t, srv)
+	rep := r.Run(context.Background(), p)
+	if want := "{backup line test of cdn 127.0.0.1 cannot serve localhost: it answered HTTP 403}"; !strings.Contains(fmt.Sprint(rep.Skipped), want) {
+		t.Errorf("skipped = %v, want %s", rep.Skipped, want)
+	}
+	if len(rep.Batches) != 1 || rep.Batches[0].Refused != 0 {
+		t.Errorf("%d batches; want the normal one, not refused", len(rep.Batches))
+	}
+}
+
+// A refusal on the backup line discards that re-test and nothing else.
+func TestRefusedBackupRetestDoesNotRefuseTheTarget(t *testing.T) {
+	shortFollowUpGap(t)
+	// 8 connections in the batch, 8 pinned to the edge, 4 from one port.
+	srv, refused := refusing(t, 20, true)
+	r, p := addressRunner(t, srv)
+	rep := r.Run(context.Background(), p)
+	if refused.Load() == 0 {
+		t.Fatal("nothing was refused; the test does not test anything")
+	}
+	if got := altRetests(rep); len(got) != 0 {
+		t.Errorf("a refused backup re-test counts: %+v", got)
+	}
+	if _, is := r.Env.Budget.Refused("cdn"); is {
+		t.Error("the target is marked as refused")
+	}
+	if notes := strings.Join(rep.Notes, "\n"); !strings.Contains(notes, "the re-test of cdn over the backup line was refused with HTTP 429") {
+		t.Errorf("notes = %s", notes)
+	}
+	if ev := fmt.Sprint(rep.Result.Verdicts); strings.Contains(ev, "answered HTTP 429") || rep.WaitFor != "" {
+		t.Errorf("the refusal reached the verdict: %s, wait for %q", ev, rep.WaitFor)
+	}
+}
````

- [ ] **Step 2: Run them and see them fail**

```bash
go test ./internal/probe ./internal/run -run 'FindBackup|BackupRetest|BadReserved'
```

Expected: FAIL, with `b.Server undefined`, and in `internal/run` `nothing was refused; the test does not test anything`.

- [ ] **Step 3: Write the code**

Change `internal/probe/backup.go`:

````diff
--- a/internal/probe/backup.go
+++ b/internal/probe/backup.go
@@ -2,12 +2,14 @@ package probe
 
 import (
 	"context"
+	"errors"
 	"fmt"
 	"io"
 	"net"
 	"net/http"
 	"net/netip"
 	"net/url"
+	"slices"
 	"strings"
 	"time"
 
@@ -20,28 +22,122 @@ import (
 const defaultTraceURL = "https://speed.cloudflare.com/cdn-cgi/trace"
 
 // Backup is how one target is reached over the second line: from another
-// address of this computer (SourceIP).
+// address of this computer (SourceIP), or at a server address the router
+// sends out that line (Server). One of the two is set.
 type Backup struct {
 	SourceIP string
+	Server   netip.Addr
 	TraceURL string // the page that shows which line a request used
 }
 
 // Family is the IP family the second line is reached over.
 func (b *Backup) Family() string {
-	if a, err := netip.ParseAddr(b.SourceIP); err == nil && a.Unmap().Is6() {
+	a := b.Server
+	if !a.IsValid() {
+		a, _ = netip.ParseAddr(b.SourceIP)
+	}
+	if a.Unmap().Is6() {
 		return "ipv6"
 	}
 	return "ipv4"
 }
 
+// where says how the second line was reached, for a re-test's note.
+func (b *Backup) where() string {
+	if b.Server.IsValid() {
+		return "to " + b.Server.String()
+	}
+	return "from " + b.SourceIP
+}
+
+// opts are the batch options that send a batch over the second line.
+func (b *Backup) opts() BatchOpts {
+	return BatchOpts{SourceIP: b.SourceIP, PinIP: b.Server, Backup: true}
+}
+
 // FindBackup says how t is reached over the second line; nil when the
-// config names no way.
-func (e *Env) FindBackup(_ context.Context, _ *config.Target) (*Backup, error) {
+// config names no way for it. A reserved server address is asked for one
+// byte of the target first: the error is why it cannot serve it. That is
+// the address's fault and not the target's, so it never marks the target as
+// refused.
+func (e *Env) FindBackup(ctx context.Context, t *config.Target) (*Backup, error) {
 	ap := e.Cfg.Plugins.AltPath
 	if ap == nil {
 		return nil, nil
 	}
-	return &Backup{SourceIP: ap.SourceIP, TraceURL: e.TraceURL}, nil
+	if ap.SourceIP != "" {
+		return &Backup{SourceIP: ap.SourceIP, TraceURL: e.TraceURL}, nil
+	}
+	for _, family := range t.Families {
+		if !slices.ContainsFunc(ap.Reserved(), func(a netip.Addr) bool { return a.Is4() == (family == "ipv4") }) {
+			continue
+		}
+		final, hdr, err := e.resolveURL(ctx, t, family)
+		if err != nil {
+			return nil, err
+		}
+		u, err := url.Parse(final)
+		if err != nil {
+			return nil, err
+		}
+		server, ok := ap.Address(u.Hostname())
+		if !ok || server.Is4() != (family == "ipv4") {
+			continue
+		}
+		if err := e.checkServer(ctx, final, hdr, server); err != nil {
+			return nil, fmt.Errorf("%s cannot serve %s: %w", server, u.Hostname(), err)
+		}
+		return &Backup{Server: server, TraceURL: u.Scheme + "://" + u.Host + "/cdn-cgi/trace"}, nil
+	}
+	return nil, nil
+}
+
+// checkServer asks server for the first byte of link.
+func (e *Env) checkServer(ctx context.Context, link string, hdr http.Header, server netip.Addr) error {
+	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
+	if err != nil {
+		return err
+	}
+	req.Header = hdr.Clone()
+	req.Header.Set("User-Agent", e.UserAgent())
+	req.Header.Set("Range", "bytes=0-0")
+	resp, err := pinnedClient(server, "", nil).Do(req)
+	if err != nil {
+		var ue *url.Error
+		if errors.As(err, &ue) {
+			err = ue.Err // the URL is known, and may carry a token
+		}
+		return err
+	}
+	defer resp.Body.Close()
+	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
+		return fmt.Errorf("it answered HTTP %d", resp.StatusCode)
+	}
+	return nil
+}
+
+// pinnedClient makes small uninstrumented requests to one server address,
+// whatever the URL's name resolves to, from sourceIP when that is set.
+// local, when not nil, gets the address each connection came from.
+func pinnedClient(server netip.Addr, sourceIP string, local *netip.Addr) *http.Client {
+	d := &net.Dialer{Timeout: 5 * time.Second}
+	if sourceIP != "" {
+		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(sourceIP)}
+	}
+	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
+		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
+			_, port, err := net.SplitHostPort(addr)
+			if err != nil {
+				return nil, err
+			}
+			c, err := d.DialContext(ctx, network, net.JoinHostPort(server.String(), port))
+			if err == nil && local != nil {
+				*local = c.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
+			}
+			return c, err
+		},
+		DisableKeepAlives: true,
+	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
 }
 
 // seenFrom is the public address a server saw a request come from. own says
@@ -68,31 +164,13 @@ func traceAddr(body []byte) (netip.Addr, bool) {
 // sourceIP (or the default address when that is empty). It is a small
 // request beside the measurements, so it is not instrumented.
 func (e *Env) publicAddr(ctx context.Context, page string, server netip.Addr, sourceIP string) (seenFrom, bool) {
-	d := &net.Dialer{Timeout: 5 * time.Second}
-	if sourceIP != "" {
-		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(sourceIP)}
-	}
-	var local netip.Addr
-	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
-		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
-			_, port, err := net.SplitHostPort(addr)
-			if err != nil {
-				return nil, err
-			}
-			nc, err := d.DialContext(ctx, network, net.JoinHostPort(server.String(), port))
-			if err == nil {
-				local = nc.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
-			}
-			return nc, err
-		},
-		DisableKeepAlives: true,
-	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
 	req, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
 	if err != nil {
 		return seenFrom{}, false
 	}
 	req.Header.Set("User-Agent", e.UserAgent())
-	resp, err := c.Do(req)
+	var local netip.Addr
+	resp, err := pinnedClient(server, sourceIP, &local).Do(req)
 	if err != nil {
 		return seenFrom{}, false
 	}
@@ -122,7 +200,11 @@ func (e *Env) lineProof(ctx context.Context, b *Backup) string {
 	if !ok1 || first.own {
 		return record.LineUnproven
 	}
-	second, ok2 := e.publicAddr(ctx, b.TraceURL, ips[0], b.SourceIP)
+	server := ips[0]
+	if b.Server.IsValid() {
+		server = b.Server
+	}
+	second, ok2 := e.publicAddr(ctx, b.TraceURL, server, b.SourceIP)
 	switch {
 	case !ok2 || second.own:
 		return record.LineUnproven
@@ -157,8 +239,7 @@ func (e *Env) runBackup(ctx context.Context, b *Backup, test func(BatchOpts, str
 	if before == record.LineSame {
 		return sameLine
 	}
-	note := "from " + b.SourceIP
-	batch := test(BatchOpts{SourceIP: b.SourceIP}, note)
+	batch := test(b.opts(), b.where())
 	if batch == nil || ctx.Err() != nil {
 		return ""
 	}
````

Change `internal/probe/followup.go`:

````diff
--- a/internal/probe/followup.go
+++ b/internal/probe/followup.go
@@ -94,6 +94,9 @@ func (e *Env) FollowUps(ctx context.Context, s FollowUpSpec) FollowUpResult {
 		})
 		if i := len(out.Batches) - 1; i >= 0 && out.Batches[i].Line != "" {
 			r := &out.Retests[i]
+			if s.Backup.Server.IsValid() {
+				r.Server = s.Backup.Server.String()
+			}
 			if r.Line = out.Batches[i].Line; r.Line == record.LineUnproven {
 				r.Note += "; not shown to use the other line"
 			}
````

Change `internal/probe/http.go`:

````diff
--- a/internal/probe/http.go
+++ b/internal/probe/http.go
@@ -43,6 +43,9 @@ type Batch struct {
 	// have used it: record.LineProven, LineUnproven, or LineSame, in which
 	// case it does not count.
 	Line string
+	// Backup marks a batch over the second line. A refusal of it is that
+	// line's or that server address's, not the target's.
+	Backup bool
 	// TotalMbps is the combined rate of the batch's connections at their
 	// peak (tcpinfo.PeakMbps); 0 when unknown or when they ran one after
 	// another.
@@ -74,6 +77,7 @@ type BatchOpts struct {
 	SourceIP  string
 	LocalPort int // fixed local port; flows then run one after another
 	Retest    string
+	Backup    bool // over the second line: a refusal does not mark the target
 }
 
 // plainClient makes small uninstrumented requests (tokens, redirects,
@@ -378,7 +382,7 @@ func (e *Env) finish(ctx context.Context, b *Batch, results []*FlowResult, concu
 		b.Conns = append(b.Conns, r.Rec)
 		b.Series[r.Rec] = r.Series
 	}
-	if b.Refused != 0 {
+	if b.Refused != 0 && !b.Backup {
 		e.backOff(b.Target, b.Refused) // once per batch, not once per flow
 	}
 	b.Stats = classify.Batch(b.Conns, e.Cfg.Classify)
@@ -414,7 +418,7 @@ func (e *Env) RunParallel(ctx context.Context, t *config.Target, family string,
 		flows = o.Flows
 	}
 	b := &Batch{ID: e.NewBatchID(), Target: t, Family: family, Start: time.Now(),
-		Series: map[*record.Conn][]tcpinfo.Sample{}, Obs: p.obs}
+		Series: map[*record.Conn][]tcpinfo.Sample{}, Obs: p.obs, Backup: o.Backup}
 	results := make([]*FlowResult, flows)
 	run := func(i int) {
 		results[i] = e.RunFlow(ctx, FlowSpec{
````

Change `internal/run/followup.go`:

````diff
--- a/internal/run/followup.go
+++ b/internal/run/followup.go
@@ -139,8 +139,7 @@ func (r *Runner) followUp(ctx context.Context, st *runState, t *config.Target, c
 		}
 	}
 	since := time.Now()
-	backup, _ := r.Env.FindBackup(ctx, t)
-	res := r.Env.FollowUps(ctx, probe.FollowUpSpec{Target: t, Conn: c, Backup: backup})
+	res := r.Env.FollowUps(ctx, probe.FollowUpSpec{Target: t, Conn: c, Backup: st.backups[t.Name]})
 	if ctx.Err() != nil {
 		return // cut short by Ctrl-C: says nothing about the path
 	}
@@ -156,7 +155,9 @@ func (r *Runner) followUp(ctx context.Context, st *runState, t *config.Target, c
 		}
 		st.mu.Unlock()
 		st.emit(BatchDone{Batch: b})
-		if b.Refused != 0 && st.first("refused/"+t.Name) {
+		if b.Refused != 0 && b.Backup {
+			st.note("the re-test of %s over the backup line was refused with HTTP %d and is not counted", t.Name, b.Refused)
+		} else if b.Refused != 0 && st.first("refused/"+t.Name) {
 			st.note("%s refused a re-test with HTTP %d; that re-test is not counted, and %s is skipped for the rest of this run",
 				t.Name, b.Refused, t.Name)
 		}
````

Change `internal/run/run.go`:

````diff
--- a/internal/run/run.go
+++ b/internal/run/run.go
@@ -57,7 +57,10 @@ type runState struct {
 	// lastStart is when each target's latest batch started, for pacing
 	// follow-ups.
 	lastStart map[string]time.Time
-	once      map[string]bool // keys of notes and skips already given
+	// backups is how each target is reached over the second line. It is set
+	// in pre-flight and only read after.
+	backups map[string]*probe.Backup
+	once    map[string]bool // keys of notes and skips already given
 }
 
 func (s *runState) emit(e Event) {
@@ -113,7 +116,7 @@ func (s *runState) note(format string, a ...any) {
 // batch it cut short, and assesses what finished.
 func (r *Runner) Run(ctx context.Context, p Plan) *Report {
 	start := time.Now()
-	st := &runState{r: r, idleRTT: map[string]*float64{}, lastStart: map[string]time.Time{}, once: map[string]bool{},
+	st := &runState{r: r, idleRTT: map[string]*float64{}, lastStart: map[string]time.Time{}, once: map[string]bool{}, backups: map[string]*probe.Backup{},
 		rep: &Report{Link: r.Link, ConfigPath: r.ConfigPath, Options: r.Opts, Pings: map[string]*PingSummary{}}}
 
 	st.emit(Phase{"pre-flight"})
@@ -175,6 +178,9 @@ func (r *Runner) Run(ctx context.Context, p Plan) *Report {
 	gw0 := r.gateway(ctx, st)
 	opticsRx, opticsLow := r.optics(ctx, st)
 	r.idlePings(ctx, st, p.Pings)
+	if r.Opts.FollowUps {
+		r.findBackups(ctx, st, p.Downloads)
+	}
 
 	r.rounds(ctx, st, p)
 	if len(p.Longs) > 0 && ctx.Err() == nil {
@@ -218,7 +224,7 @@ func (r *Runner) Run(ctx context.Context, p Plan) *Report {
 	// address, which the verdict about them has to say.
 	var refused []assess.Refusal
 	for _, b := range rep.Batches {
-		if b.Refused != 0 && !slices.ContainsFunc(refused, func(x assess.Refusal) bool { return x.Target == b.Target.Name }) {
+		if b.Refused != 0 && !b.Backup && !slices.ContainsFunc(refused, func(x assess.Refusal) bool { return x.Target == b.Target.Name }) {
 			refused = append(refused, assess.Refusal{Target: b.Target.Name, Code: b.Refused})
 		}
 	}
@@ -328,6 +334,27 @@ func (r *Runner) validate(ctx context.Context, st *runState, p Plan) Plan {
 	return p
 }
 
+// findBackups works out how each target is reached over the second line, and
+// says why when a reserved address cannot serve one.
+func (r *Runner) findBackups(ctx context.Context, st *runState, ts []*config.Target) {
+	var wg sync.WaitGroup
+	for _, t := range ts {
+		wg.Go(func() {
+			b, err := r.Env.FindBackup(ctx, t)
+			switch {
+			case ctx.Err() != nil:
+			case err != nil:
+				st.skip("backup line test of "+t.Name, err.Error())
+			case b != nil:
+				st.mu.Lock()
+				st.backups[t.Name] = b
+				st.mu.Unlock()
+			}
+		})
+	}
+	wg.Wait()
+}
+
 // se429 reports whether err is a target's refusal (HTTP 429 or 403), and
 // sets se to it.
 func se429(err error, se **probe.StatusError) bool {
@@ -733,7 +760,7 @@ func nextSteps(rep *Report, capturing bool) []string {
 		}
 	}
 	for _, b := range rep.Batches {
-		if name != "" && b.Refused != 0 && b.Target.Name == name {
+		if name != "" && b.Refused != 0 && !b.Backup && b.Target.Name == name {
 			rep.WaitFor = name
 		}
 	}
````

- [ ] **Step 4: Run the tests and see them pass**

```bash
go test ./internal/probe ./internal/run -run 'FindBackup|BackupRetest|BadReserved'
```

Expected: PASS (`ok` for each package).

- [ ] **Step 5: Check and commit**

```bash
gofmt -l . && make vet && make test
```

Expected: `gofmt` lists nothing, `vet` prints no finding, every package is `ok`.

```bash
git add internal/probe/backup.go internal/probe/backup_test.go internal/probe/followup.go internal/probe/http.go internal/run/backup_test.go internal/run/followup.go internal/run/run.go
```

```bash
git commit -m "feat: re-test over the backup line at a reserved server address"
```

---

### Task 7: Add the `http_short` target kind

Configuration and planning only. The `--short` flag comes in Task 9, together with the code that acts on it.

**Files:**
- Modify: `internal/config/builtin.yaml` (lines 17)
- Modify: `internal/config/config.go` (lines 102, 155, 156, 279, 444, 493, 516, 533)
- Modify: `internal/run/options.go` (lines 23)
- Modify: `internal/run/plan.go` (lines 16, 20, 22-23, 49, 62, 107)
- Test: `internal/config/config_test.go`
- Test: `internal/run/plan_test.go`

**Interfaces:**
- Consumes: nothing
- Produces: `config.KindHTTPShort`; `config.Target.Requests int`; `run.Options.Short bool`; `run.Plan.Shorts []*config.Target`; built-in target `cloudflare-short`

- [ ] **Step 1: Write the failing tests**

Change `internal/config/config_test.go`:

````diff
--- a/internal/config/config_test.go
+++ b/internal/config/config_test.go
@@ -80,6 +80,8 @@ func TestParseSize(t *testing.T) {
 func TestRateLimitRefusal(t *testing.T) {
 	for name, y := range map[string]string{
 		"fast-ping": `targets: [{name: fast-ping, kind: icmp, addr: 1.1.1.1, rate: 50}]`,
+		"many-req":  `targets: [{name: many-req, kind: http_short, url: "https://example.com/f", requests: 401}]`,
+		"fast-req":  `targets: [{name: fast-req, kind: http_short, url: "https://example.com/f", rate: 6}]`,
 		"wide":      `targets: [{name: wide, kind: http_parallel, url: "https://example.com/f", flows: 64}]`,
 	} {
 		if _, err := Parse([]byte(y)); err == nil || !strings.Contains(err.Error(), "exceeds") {
@@ -119,6 +121,10 @@ func TestRejectsOutOfRangeValues(t *testing.T) {
 		"negative long duration":   `targets: [{name: a, kind: http_long, url: "https://example.com/f", duration: -1m}]`,
 		"negative rate cap":        `targets: [{name: a, kind: http_long, url: "https://example.com/f", rate_mbps: -3}]`,
 		"negative upload timeout":  `targets: [{name: a, kind: upload, url: "https://example.com/f", timeout: -1}]`,
+		"too few requests":         `targets: [{name: a, kind: http_short, url: "https://example.com/f", requests: 99}]`,
+		"negative request rate":    `targets: [{name: a, kind: http_short, url: "https://example.com/f", rate: -1}]`,
+		"negative request timeout": `targets: [{name: a, kind: http_short, url: "https://example.com/f", timeout: -1s}]`,
+		"short without a URL":      `targets: [{name: a, kind: http_short}]`,
 		"negative connect timeout": "targets: [{name: a, kind: tcp_connect, addr: \"example.com:443\", timeout: -1s}]",
 		"negative sample interval": "sampling: {tcp_info_interval: -100ms}",
 		"negative snap length":     "capture: {snap_len: -1}",
@@ -136,6 +142,8 @@ func TestRejectsOutOfRangeValues(t *testing.T) {
 	for name, y := range map[string]string{
 		"one flow":      "targets: [" + dl + ", flows: 1}]",
 		"sixteen flows": "targets: [" + dl + ", flows: 16}]",
+		"fewest":        `targets: [{name: a, kind: http_short, url: "https://example.com/f", requests: 100, rate: 5}]`,
+		"most":          `targets: [{name: a, kind: http_short, url: "https://example.com/f", requests: 400}]`,
 		"short snap":    "capture: {snap_len: 96}",
 	} {
 		if _, err := Parse([]byte(y)); err != nil {
@@ -143,3 +151,14 @@ func TestRejectsOutOfRangeValues(t *testing.T) {
 		}
 	}
 }
+
+func TestShortDefaults(t *testing.T) {
+	c, err := Parse(nil)
+	if err != nil {
+		t.Fatal(err)
+	}
+	s := c.Target("cloudflare-short")
+	if s == nil || s.Kind != KindHTTPShort || s.Requests != 200 || s.Rate != 5 || s.Timeout.D() != 5*time.Second || strings.Join(s.Families, ",") != "ipv4" {
+		t.Errorf("built-in short target = %+v", s)
+	}
+}
````

Change `internal/run/plan_test.go`:

````diff
--- a/internal/run/plan_test.go
+++ b/internal/run/plan_test.go
@@ -34,7 +34,7 @@ func TestPlanDefault(t *testing.T) {
 		t.Errorf("downloads = %s", got)
 	}
 	if names(p.Uploads) != "cloudflare-up" || names(p.Connects) != "github-ssh,ghcr-tls" ||
-		names(p.Pings) != "icmp-cloudflare,icmp-github" || len(p.Longs) != 0 || len(p.NDT7) != 0 {
+		names(p.Pings) != "icmp-cloudflare,icmp-github" || len(p.Longs) != 0 || len(p.Shorts) != 0 || len(p.NDT7) != 0 {
 		t.Errorf("plan = %+v", p)
 	}
 }
@@ -133,20 +133,20 @@ func TestPlanSizeRewritesBytesParameter(t *testing.T) {
 func TestPlanNamedTargetsKeepLongAndNDT7(t *testing.T) {
 	o := DefaultOptions()
 	o.Args = []string{"debian-fastly"}
-	o.Long, o.NDT7 = true, true
+	o.Long, o.Short, o.NDT7 = true, true, true
 	p, err := MakePlan(builtins(t), o)
 	if err != nil {
 		t.Fatal(err)
 	}
-	if names(p.Longs) != "leaseweb-long" || names(p.NDT7) != "mlab" {
-		t.Errorf("longs = %q, ndt7 = %q; want leaseweb-long and mlab", names(p.Longs), names(p.NDT7))
+	if names(p.Longs) != "leaseweb-long" || names(p.Shorts) != "cloudflare-short" || names(p.NDT7) != "mlab" {
+		t.Errorf("longs = %q, shorts = %q, ndt7 = %q; want leaseweb-long, cloudflare-short and mlab", names(p.Longs), names(p.Shorts), names(p.NDT7))
 	}
 	if names(p.Uploads) != "" || names(p.Connects) != "" {
 		t.Errorf("a named run gained uploads %q or connects %q", names(p.Uploads), names(p.Connects))
 	}
-	o.Long, o.NDT7 = false, false
-	if p, _ = MakePlan(builtins(t), o); len(p.Longs)+len(p.NDT7) != 0 {
-		t.Errorf("without the flags: longs %q, ndt7 %q", names(p.Longs), names(p.NDT7))
+	o.Long, o.Short, o.NDT7 = false, false, false
+	if p, _ = MakePlan(builtins(t), o); len(p.Longs)+len(p.Shorts)+len(p.NDT7) != 0 {
+		t.Errorf("without the flags: longs %q, shorts %q, ndt7 %q", names(p.Longs), names(p.Shorts), names(p.NDT7))
 	}
 }
 
````

- [ ] **Step 2: Run them and see them fail**

```bash
go test ./internal/config ./internal/run -run 'Parse|Short|Plan|RateLimit|Valid|Config|Kind'
```

Expected: FAIL, with `undefined: KindHTTPShort`.

- [ ] **Step 3: Write the code**

Change `internal/config/builtin.yaml`:

````diff
--- a/internal/config/builtin.yaml
+++ b/internal/config/builtin.yaml
@@ -15,6 +15,10 @@ targets:
   - {name: hetzner-ash, group: control, kind: http_parallel, url: "https://ash-speed.hetzner.com/1GB.bin", flows: 2}
   # Runs only with --long.
   - {name: leaseweb-long, group: control, kind: http_long, url: "http://speedtest.dal13.us.leaseweb.net/10000mb.bin", families: [ipv4]}
+  # Runs only with --short: many small requests, to find a few percent that
+  # are delayed. The page reports the public address a request came from,
+  # which shows the internet line it used.
+  - {name: cloudflare-short, group: cloudflare, kind: http_short, url: "https://speed.cloudflare.com/cdn-cgi/trace", families: [ipv4]}
   # Reachability.
   - {name: github-ssh, kind: tcp_connect, addr: "github.com:22"}
   - {name: ghcr-tls, kind: tcp_connect, addr: "ghcr.io:443"}
````

Change `internal/config/config.go`:

````diff
--- a/internal/config/config.go
+++ b/internal/config/config.go
@@ -100,6 +100,7 @@ const (
 	KindNDT7         = "ndt7"
 	KindICMP         = "icmp"
 	KindTCPConnect   = "tcp_connect"
+	KindHTTPShort    = "http_short"
 )
 
 // ControlGroup is the group name of the non-CDN control targets.
@@ -152,8 +153,11 @@ type Target struct {
 	Timeout  Duration `yaml:"timeout"`
 	Duration Duration `yaml:"duration"`
 	RateMbps float64  `yaml:"rate_mbps"`
-	// Rate is ICMP packets per second for this target, across both sizes.
+	// Rate is, per second, the ICMP packets of this target across both sizes,
+	// or the requests of an http_short one across both internet lines.
 	Rate float64 `yaml:"rate"`
+	// Requests is how many requests http_short makes over each line.
+	Requests int `yaml:"requests"`
 	// TLS forces or disables the TLS handshake for tcp_connect; by default it
 	// is done on port 443.
 	TLS *bool `yaml:"tls"`
@@ -277,6 +281,10 @@ func (t *Target) applyDefaults() {
 		def(&t.Group, "mlab")
 	case KindICMP:
 		defN(&t.Rate, 5)
+	case KindHTTPShort:
+		defN(&t.Requests, 200)
+		defN(&t.Rate, 5)
+		defN(&t.Timeout, Duration(5*time.Second))
 	case KindTCPConnect:
 		defN(&t.Timeout, Duration(5*time.Second))
 		def(&t.Group, "service")
@@ -441,7 +449,7 @@ func (c *Config) validate() error {
 		}
 		seen[t.Name] = true
 		switch t.Kind {
-		case KindHTTPParallel, KindHTTPLong, KindUpload:
+		case KindHTTPParallel, KindHTTPLong, KindUpload, KindHTTPShort:
 			if !strings.HasPrefix(t.URL, "http://") && !strings.HasPrefix(t.URL, "https://") {
 				return fmt.Errorf("target %s: url must be http or https", t.Name)
 			}
@@ -491,6 +499,12 @@ const (
 	maxSnapLen = 65535
 )
 
+// Bounds of http_short's requests.
+const (
+	minShortRequests = 100
+	maxShortRequests = 400
+)
+
 // checkRanges refuses counts, rates and durations that are zero or less
 // once the defaults are in: the probes use them as slice lengths, deadlines
 // and intervals. The upper limits are in RateLimitViolation.
@@ -514,6 +528,15 @@ func (t *Target) checkRanges() error {
 		return positive("duration", t.Duration)
 	case KindUpload, KindTCPConnect:
 		return positive("timeout", t.Timeout)
+	case KindHTTPShort:
+		// Fewer cannot tell a few percent of slow requests from none.
+		if t.Requests < minShortRequests {
+			return fmt.Errorf("requests %d: must be between %d and %d", t.Requests, minShortRequests, maxShortRequests)
+		}
+		if t.Rate <= 0 {
+			return fmt.Errorf("rate %g: must be above zero, and at most 5 per second", t.Rate)
+		}
+		return positive("timeout", t.Timeout)
 	case KindICMP:
 		if t.Rate <= 0 {
 			return fmt.Errorf("rate %g: must be above zero, and at most 5 per second", t.Rate)
@@ -531,6 +554,13 @@ func (t *Target) RateLimitViolation() string {
 		if t.Rate > 5 {
 			return fmt.Sprintf("icmp rate %.1f/s exceeds 5/s; resolvers and CDNs rate-limit faster probes", t.Rate)
 		}
+	case KindHTTPShort:
+		if t.Rate > 5 {
+			return fmt.Sprintf("%.1f requests/s exceeds 5/s; content networks rate-limit faster probes", t.Rate)
+		}
+		if t.Requests > maxShortRequests {
+			return fmt.Sprintf("%d requests exceeds %d per line; servers limit how often one address may ask", t.Requests, maxShortRequests)
+		}
 	case KindHTTPParallel:
 		if t.Flows > 16 {
 			return fmt.Sprintf("%d flows per batch exceeds 16; connection bursts trip SYN rate limits", t.Flows)
````

Change `internal/run/options.go`:

````diff
--- a/internal/run/options.go
+++ b/internal/run/options.go
@@ -21,6 +21,7 @@ type Options struct {
 	Upload    bool
 	Long      bool
 	NDT7      bool
+	Short     bool // many small requests, to find a few percent that are delayed
 	FollowUps bool
 	Controls  bool   // add a control target when targets are named
 	Pcap      string // save captured probe packets here
````

Change `internal/run/plan.go`:

````diff
--- a/internal/run/plan.go
+++ b/internal/run/plan.go
@@ -13,14 +13,14 @@ import (
 // Plan is what one run will probe, in run order. Targets are copies with
 // the options applied; the config is not changed.
 type Plan struct {
-	Downloads, Uploads, Longs, Connects, Pings, NDT7 []*config.Target
+	Downloads, Uploads, Longs, Shorts, Connects, Pings, NDT7 []*config.Target
 }
 
 // MakePlan picks the targets. With no arguments: every configured target,
-// with --long and --ndt7 adding those kinds. With arguments: the named
+// with --long, --short and --ndt7 adding those kinds. With arguments: the named
 // targets and URLs, one control download unless Controls is false, the
-// ping targets, which give the latency baseline, and again what --long and
-// --ndt7 ask for.
+// ping targets, which give the latency baseline, and again what --long,
+// --short and --ndt7 ask for.
 func MakePlan(cfg *config.Config, o Options) (Plan, error) {
 	var p Plan
 	picked := map[string]bool{}
@@ -47,6 +47,8 @@ func MakePlan(cfg *config.Config, o Options) (Plan, error) {
 			p.Uploads = append(p.Uploads, &c)
 		case config.KindHTTPLong:
 			p.Longs = append(p.Longs, &c)
+		case config.KindHTTPShort:
+			p.Shorts = append(p.Shorts, &c)
 		case config.KindTCPConnect:
 			p.Connects = append(p.Connects, &c)
 		case config.KindICMP:
@@ -60,6 +62,7 @@ func MakePlan(cfg *config.Config, o Options) (Plan, error) {
 			t := &cfg.Targets[i]
 			switch {
 			case t.Kind == config.KindHTTPLong && !o.Long,
+				t.Kind == config.KindHTTPShort && !o.Short,
 				t.Kind == config.KindNDT7 && !o.NDT7,
 				t.Kind == config.KindUpload && !o.Upload:
 				continue
@@ -105,6 +108,7 @@ func MakePlan(cfg *config.Config, o Options) (Plan, error) {
 		case t.Kind == config.KindICMP,
 			// Asked for by flag, so they run beside named targets too.
 			t.Kind == config.KindHTTPLong && o.Long,
+			t.Kind == config.KindHTTPShort && o.Short,
 			t.Kind == config.KindNDT7 && o.NDT7:
 			pick(t)
 		}
````

- [ ] **Step 4: Run the tests and see them pass**

```bash
go test ./internal/config ./internal/run -run 'Parse|Short|Plan|RateLimit|Valid|Config|Kind'
```

Expected: PASS (`ok` for each package).

- [ ] **Step 5: Check and commit**

```bash
gofmt -l . && make vet && make test
```

Expected: `gofmt` lists nothing, `vet` prints no finding, every package is `ok`.

```bash
git add internal/config/builtin.yaml internal/config/config.go internal/config/config_test.go internal/run/options.go internal/run/plan.go internal/run/plan_test.go
```

```bash
git commit -m "feat: add the http_short target kind"
```

---

### Task 8: Judge delayed short requests

Pattern 14, as a pure function of the results, in its own file. It runs after the existing rules and does not touch `rules.go` order.

**Files:**
- Modify: `internal/assess/assess.go` (lines 71-73, 131)
- Modify: `internal/assess/rules.go` (lines 25, 34)
- Create: `internal/assess/short.go`
- Modify: `internal/record/record.go` (lines 236)
- Test: `internal/assess/short_internal_test.go` (new)
- Test: `internal/assess/short_test.go` (new)

**Interfaces:**
- Consumes: `record.LineProven`, `record.LineUnproven`
- Produces: `record.Short`; `record.ShortSlowMs = 150`; `assess.Run.Short []record.Short`; `assess.SegMainLine`, `assess.SegBothLines`; pattern 14 "Delayed short requests"

- [ ] **Step 1: Write the failing tests**

Create `internal/assess/short_internal_test.go`:

````go
package assess

import (
	"math"
	"testing"
)

func TestChanceOfMore(t *testing.T) {
	for _, c := range []struct {
		a, b int
		want float64
	}{{5, 0, 0.030}, {4, 0, 0.062}, {7, 1, 0.034}, {6, 1, 0.061}, {9, 2, 0.031}, {0, 0, 1}} {
		if got := chanceOfMore(c.a, 200, c.b, 200); math.Abs(got-c.want) > 0.0006 {
			t.Errorf("%d against %d of 200: %.4f, want %.3f", c.a, c.b, got, c.want)
		}
	}
}
````

Create `internal/assess/short_test.go`:

````go
package assess_test

import (
	"strings"
	"testing"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/record"
)

func short(backup bool, line string, slow int) record.Short {
	return record.Short{Target: "cloudflare-short", Group: "cloudflare", Family: "ipv4", Backup: backup, Line: line,
		Sent: 200, Slow: slow, MedianMs: 58, SlowestMs: 1480}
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
````

- [ ] **Step 2: Run them and see them fail**

```bash
go test ./internal/assess -run 'Short|Chance'
```

Expected: FAIL, with `undefined: chanceOfMore`.

- [ ] **Step 3: Write the code**

Change `internal/assess/assess.go`:

````diff
--- a/internal/assess/assess.go
+++ b/internal/assess/assess.go
@@ -68,9 +68,10 @@ type Run struct {
 	Retests     []record.Retest
 	Refused     []Refusal
 	Captures    []Capture
-	OpticsRx    *float64 // ISP gateway receive power, when the optics plugin ran
-	OpticsLow   *float64 // its low-alarm threshold
-	Failover    bool     // the firewall's gateway status changed during the run
+	OpticsRx    *float64       // ISP gateway receive power, when the optics plugin ran
+	OpticsLow   *float64       // its low-alarm threshold
+	Failover    bool           // the firewall's gateway status changed during the run
+	Short       []record.Short // the short-request check, one per line tested
 }
 
 // Verdict names a pattern from the failure catalog and where the fault is.
@@ -128,7 +129,9 @@ func Assess(r Run, th config.Classify) Result {
 			res.Verdicts = append(res.Verdicts, v)
 		}
 	}
-	res.Suggestions = s.suggestions()
+	delayed, hints := shortRequests(r.Short)
+	res.Verdicts = append(res.Verdicts, delayed...)
+	res.Suggestions = append(s.suggestions(), hints...)
 	sort.SliceStable(res.Verdicts, func(i, j int) bool { return res.Verdicts[i].Groups[0] < res.Verdicts[j].Groups[0] })
 	return res
 }
````

Change `internal/assess/rules.go`:

````diff
--- a/internal/assess/rules.go
+++ b/internal/assess/rules.go
@@ -23,6 +23,8 @@ const (
 	SegUpstream          = "ISP upstream or access line"
 	SegGatewayOrFirewall = "ISP gateway or firewall"
 	SegHostLAN           = "This computer or its LAN segment"
+	SegMainLine          = "Your main line, or its provider's path to that content network"
+	SegBothLines         = "Something both lines share: this computer, the LAN, the router or the content network"
 	SegUnknown           = "Unknown"
 )
 
@@ -32,6 +34,7 @@ var patternNames = map[int]string{
 	6: "CDN edge or origin slowness", 7: "Server or application stall", 8: "Path MTU black hole",
 	9: "IPv6-only fault", 10: "Upload-direction fault", 11: "State flush",
 	12: "Connection-table or flood-protection limits", 13: "Single-host fault",
+	14: "Delayed short requests",
 }
 
 // PatternName returns the catalog name of a pattern number.
````

Create `internal/assess/short.go`:

````go
package assess

import (
	"fmt"
	"math"

	"github.com/mm503/stallhound/internal/record"
)

// A line is affected when at least shortSlowMin of its short requests, and
// at least shortSlowShare of them, were slow. Two lines differ when chance
// alone would give such a difference less often than shortChance.
const (
	shortSlowMin   = 3
	shortSlowShare = 0.01
	shortChance    = 0.05
)

func affectedLine(s *record.Short) bool {
	return s.Slow >= shortSlowMin && share(s.Slow, s.Sent) >= shortSlowShare
}

// chanceOfMore is the one-sided Fisher exact test: how likely line a would
// have at least its number of slow requests if both lines were alike and
// the slow ones fell on either by chance.
func chanceOfMore(aSlow, aSent, bSlow, bSent int) float64 {
	choose := func(n, k int) float64 { // the logarithm of n over k
		a, _ := math.Lgamma(float64(n + 1))
		b, _ := math.Lgamma(float64(k + 1))
		c, _ := math.Lgamma(float64(n - k + 1))
		return a - b - c
	}
	slow := aSlow + bSlow
	all := choose(aSent+bSent, slow)
	var p float64
	for k := aSlow; k <= min(slow, aSent); k++ {
		p += math.Exp(choose(aSent, k) + choose(bSent, slow-k) - all)
	}
	return p
}

// shortRequests judges the short-request checks: pattern 14 for each target
// whose main line had delayed ones, and a hint when only the backup line
// did. It looks at nothing else in the run, and one check never gives more
// than medium.
func shortRequests(shorts []record.Short) (vs []Verdict, hints []string) {
	for i := range shorts {
		m := &shorts[i]
		if m.Backup {
			continue
		}
		var b *record.Short // the backup line's result, when it can be compared
		unproven := false
		for j := range shorts {
			if o := &shorts[j]; o.Backup && o.Target == m.Target && o.Family == m.Family {
				if o.Line == record.LineProven {
					b = o
				} else {
					unproven = true
				}
			}
		}
		if !affectedLine(m) {
			if b != nil && affectedLine(b) {
				hints = append(hints, fmt.Sprintf("Your backup line delayed %d of %d short requests to %s; your main line delayed %d of %d.", b.Slow, b.Sent, b.Target, m.Slow, m.Sent))
			}
			continue
		}
		ev := []string{fmt.Sprintf("%d of %d short requests to %s took at least %d ms longer than the median of %.0f ms, or failed; the slowest answer took %.0f ms",
			m.Slow, m.Sent, m.Target, record.ShortSlowMs, m.MedianMs, m.SlowestMs)}
		seg, conf := SegUnknown, Low
		switch {
		case b == nil && unproven:
			ev = append(ev, "nothing shows that the requests meant for the backup line used it, so the line cannot be told from the server")
		case b == nil:
			ev = append(ev, "only one line was tested, so the line cannot be told from the server")
		case affectedLine(b):
			seg = SegBothLines
			ev = append(ev, fmt.Sprintf("the backup line delayed %d of %d as well, at the same time", b.Slow, b.Sent))
		default:
			seg = SegMainLine
			p := chanceOfMore(m.Slow, m.Sent, b.Slow, b.Sent)
			line := fmt.Sprintf("the backup line delayed %d of %d at the same time", b.Slow, b.Sent)
			if p < shortChance {
				conf = Medium
			} else {
				line += "; a difference that small can be chance"
			}
			ev = append(ev, line)
		}
		v := verdict(14, seg, conf, ev...)
		v.Groups = []string{m.Group}
		vs = append(vs, v)
	}
	return vs, hints
}
````

Change `internal/record/record.go`:

````diff
--- a/internal/record/record.go
+++ b/internal/record/record.go
@@ -234,6 +234,29 @@ const (
 	LineSame     = "same"
 )
 
+// ShortSlowMs is how much longer than its line's median a short request has
+// to take to count as slow. A lost packet that is sent again usually costs
+// about 200 ms or more.
+const ShortSlowMs = 150
+
+// Short is the short-request check over one line.
+type Short struct {
+	Target string `json:"target"`
+	Group  string `json:"group"`
+	Family string `json:"family"`
+	// Backup says the requests were sent over the second line, and Line
+	// whether that was shown: LineProven or LineUnproven.
+	Backup bool   `json:"backup,omitempty"`
+	Line   string `json:"line,omitempty"`
+	Sent   int    `json:"sent"`
+	// Slow counts the requests at least ShortSlowMs over the median and the
+	// Failed ones, which never got their whole answer.
+	Slow      int     `json:"slow"`
+	Failed    int     `json:"failed,omitempty"`
+	MedianMs  float64 `json:"median_ms"`  // dial start to first byte
+	SlowestMs float64 `json:"slowest_ms"` // of the requests that were answered
+}
+
 // Follow-up test kinds.
 const (
 	RetestEdgePin    = "edge_pin"
````

- [ ] **Step 4: Run the tests and see them pass**

```bash
go test ./internal/assess -run 'Short|Chance'
```

Expected: PASS (`ok` for each package).

- [ ] **Step 5: Check and commit**

```bash
gofmt -l . && make vet && make test
```

Expected: `gofmt` lists nothing, `vet` prints no finding, every package is `ok`.

```bash
git add internal/assess/assess.go internal/assess/rules.go internal/assess/short.go internal/assess/short_internal_test.go internal/assess/short_test.go internal/record/record.go
```

```bash
git commit -m "feat: judge delayed short requests"
```

---

### Task 9: Add `--short` on one line

The whole feature for a home with one internet line: requests, progress, verdict and final screen.

**Files:**
- Modify: `cmd/stallhound/main.go` (lines 47, 122, 345)
- Modify: `internal/probe/flow.go` (lines 25-39, 47, 113, 174)
- Modify: `internal/probe/http.go` (lines 578)
- Create: `internal/probe/short.go`
- Modify: `internal/record/record.go` (lines 244)
- Modify: `internal/run/events.go` (lines 31-34, 73, 87-88)
- Modify: `internal/run/plan.go` (lines 145-146)
- Modify: `internal/run/run.go` (lines 159, 184, 232, 238, 304, 457, 746, 767-770)
- Modify: `internal/ui/final.go` (lines 63, 70, 81)
- Modify: `internal/ui/live.go` (lines 64, 126, 141, 264)
- Modify: `internal/ui/plain.go` (lines 36)
- Create: `internal/ui/short.go`
- Test: `internal/probe/short_test.go` (new)
- Test: `internal/run/short_test.go` (new)
- Test: `internal/ui/testdata/final_short_one_line.golden` (new)
- Test: `internal/ui/ui_test.go`

**Interfaces:**
- Consumes: `config.KindHTTPShort`, `run.Plan.Shorts`, `record.Short`, pattern 14
- Produces: `(*probe.Env).RunShort(ctx, *config.Target, family string, progress func(backup bool, done, total int)) (*probe.ShortResult, error)`; `probe.ShortResult{Lines []record.Short, Refused int}`; `probe.FlowSpec.Small`, `probe.FlowResult.Body`; `run.ShortProgress`, `run.ShortDone`; `run.Report.Short`; `record.Short.Host`

- [ ] **Step 1: Write the failing tests**

Create `internal/probe/short_test.go`:

````go
package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/config"
)

// shortEnv has one http_short target at link. Its pace is far above what
// the config allows, so the tests are quick.
func shortEnv(t *testing.T, link string, requests int) (*Env, *config.Target) {
	t.Helper()
	e := testEnv(t, fmt.Sprintf("  - {name: s, group: g, kind: http_short, url: %q, families: [ipv4]}\n", link))
	c := *e.Cfg.Target("s")
	c.Requests, c.Rate, c.Timeout = requests, 200, config.Duration(2*time.Second)
	return e, &c
}

// page serves a small page; nth handles the nth connection itself when it
// returns true. The first request is the one that prepares the check.
func page(t *testing.T, nth func(n int32, w http.ResponseWriter) bool) *httptest.Server {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if nth == nil || !nth(n.Add(1), w) {
			io.WriteString(w, "h=example\nip=192.0.2.7\n")
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestShortCountsSlowRequests(t *testing.T) {
	srv := page(t, func(n int32, w http.ResponseWriter) bool {
		switch n {
		case 10, 20, 30:
			time.Sleep(400 * time.Millisecond)
		case 15: // the connection ends without an answer
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
			return true
		}
		return false
	})
	e, tg := shortEnv(t, srv.URL, 40)
	watched := false
	e.Watch = func(FlowStart) { watched = true }
	var calls, last atomic.Int32
	res, err := e.RunShort(context.Background(), tg, "ipv4", func(backup bool, done, total int) {
		calls.Add(1)
		if done == total && !backup {
			last.Add(1)
		}
	})
	if err != nil || len(res.Lines) != 1 {
		t.Fatalf("result = %+v, %v", res, err)
	}
	s := res.Lines[0]
	if s.Sent != 40 || s.Slow != 4 || s.Failed != 1 || s.Backup || s.Host != "127.0.0.1" {
		t.Errorf("result = %+v; want 40 sent, 4 slow of which 1 failed", s)
	}
	if s.MedianMs <= 0 || s.MedianMs > 150 || s.SlowestMs < 400 {
		t.Errorf("median %.1f ms, slowest %.1f ms", s.MedianMs, s.SlowestMs)
	}
	if calls.Load() != 40 || last.Load() != 1 {
		t.Errorf("progress told %d times, %d of them as the last", calls.Load(), last.Load())
	}
	if watched {
		t.Error("the live view got a row for a short request")
	}
}

// A line that is slow but steady has no slow requests.
func TestShortSteadyDelayIsNotSlow(t *testing.T) {
	srv := page(t, func(int32, http.ResponseWriter) bool { time.Sleep(250 * time.Millisecond); return false })
	e, tg := shortEnv(t, srv.URL, 20)
	res, err := e.RunShort(context.Background(), tg, "ipv4", nil)
	if err != nil || res.Lines[0].Slow != 0 || res.Lines[0].MedianMs < 250 {
		t.Errorf("result = %+v, %v; want none slow", res, err)
	}
}

func TestShortStopsAtARefusal(t *testing.T) {
	var asked atomic.Int32
	srv := page(t, func(n int32, w http.ResponseWriter) bool {
		asked.Store(n)
		if n > 5 {
			w.WriteHeader(http.StatusTooManyRequests)
		}
		return n > 5
	})
	e, tg := shortEnv(t, srv.URL, 200)
	res, err := e.RunShort(context.Background(), tg, "ipv4", nil)
	if err != nil || res.Refused != http.StatusTooManyRequests || len(res.Lines) != 0 {
		t.Fatalf("result = %+v, %v; want a refusal and no result", res, err)
	}
	if asked.Load() > 50 {
		t.Errorf("%d requests were made; want the check to stop soon after the refusal", asked.Load())
	}
}

func TestShortCutShortHasNoResult(t *testing.T) {
	e, tg := shortEnv(t, page(t, nil).URL, 200)
	ctx, cancel := context.WithCancel(context.Background())
	res, err := e.RunShort(ctx, tg, "ipv4", func(_ bool, done, _ int) {
		if done == 5 {
			cancel()
		}
	})
	if res != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("result = %+v, %v; want none", res, err)
	}
}

func TestShortNeedsAPortPerRequest(t *testing.T) {
	e, tg := shortEnv(t, page(t, nil).URL, 200)
	e.Cfg.Capture.PortHi = e.Cfg.Capture.PortLo + 198 // 199 ports
	res, err := e.RunShort(context.Background(), tg, "ipv4", nil)
	if res != nil || err == nil || !strings.Contains(err.Error(), "capture.port_range has 199") {
		t.Errorf("result = %+v, %v; want the port range named", res, err)
	}
}
````

Create `internal/run/short_test.go`:

````go
package run

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/config"
)

// shortRunner checks one http_short target, far faster than a config may
// ask for. nth handles the nth request itself when it returns true; the
// first two are the validation's and the check's own preparing request.
func shortRunner(t *testing.T, requests int, nth func(n int32, w http.ResponseWriter) bool) (*Runner, Plan) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !nth(n.Add(1), w) {
			io.WriteString(w, "ip=192.0.2.7\n")
		}
	}))
	t.Cleanup(srv.Close)
	r, _ := runner(t, srv, srv)
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
builtin_targets: false
asn_lookup: off
targets:
  - {name: short, group: cdn, kind: http_short, url: %q, families: [ipv4]}
`, srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	r.Opts.Short, r.Opts.Repeat = true, 3
	p, err := MakePlan(cfg, r.Opts)
	if err != nil {
		t.Fatal(err)
	}
	p.Shorts[0].Requests, p.Shorts[0].Rate = requests, 200
	r.Cfg, r.Env.Cfg = cfg, cfg
	return r, p
}

// The check runs once whatever --repeat says, and needs no download target.
func TestShortRequestsReachTheVerdict(t *testing.T) {
	r, p := shortRunner(t, 60, func(n int32, _ http.ResponseWriter) bool {
		if n%10 == 0 {
			time.Sleep(400 * time.Millisecond)
		}
		return false
	})
	rep := r.Run(context.Background(), p)
	if len(rep.Short) != 1 || rep.Short[0].Sent != 60 || rep.Short[0].Slow != 6 || rep.Assessed != 1 {
		t.Fatalf("short = %+v, assessed %d; want one result with 6 of 60 slow", rep.Short, rep.Assessed)
	}
	if v := rep.Result.Verdicts; len(v) != 1 || v[0].Pattern != 14 || v[0].Confidence != assess.Low {
		t.Errorf("verdicts = %+v, want pattern 14, low", v)
	}
	if len(rep.Next) != 1 || rep.Next[0] != "stallhound check --short" {
		t.Errorf("next = %q", rep.Next)
	}
	var progress, done int
	for _, e := range r.Sink.(*events).got {
		switch e.(type) {
		case ShortProgress:
			progress++
		case ShortDone:
			done++
		}
	}
	if progress != 60 || done != 1 {
		t.Errorf("%d progress events and %d done, want 60 and 1", progress, done)
	}
}

func TestRefusedShortRequestsHaveNoResult(t *testing.T) {
	r, p := shortRunner(t, 100, func(n int32, w http.ResponseWriter) bool {
		if n > 10 {
			w.WriteHeader(http.StatusTooManyRequests)
		}
		return n > 10
	})
	rep := r.Run(context.Background(), p)
	if len(rep.Short) != 0 || rep.Assessed != 0 || rep.Result.Fault() {
		t.Errorf("short = %+v, verdicts = %+v; want nothing", rep.Short, rep.Result.Verdicts)
	}
	if _, is := r.Env.Budget.Refused("short"); !is {
		t.Error("the target is not marked as refused")
	}
	if notes := strings.Join(rep.Notes, "\n"); !strings.Contains(notes, "short refused a short request with HTTP 429") {
		t.Errorf("notes = %q", notes)
	}
}

func TestInterruptedShortRequestsAreDropped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r, p := shortRunner(t, 100, func(n int32, _ http.ResponseWriter) bool {
		if n == 20 {
			cancel()
		}
		return false
	})
	if rep := r.Run(ctx, p); len(rep.Short) != 0 || rep.Assessed != 0 {
		t.Errorf("short = %+v; want nothing from a check cut short", rep.Short)
	}
}
````

Create `internal/ui/testdata/final_short_one_line.golden`:

````text

Link      en0 Wi-Fi, IPv4 only; results include your Wi-Fi link
Line      unknown: set context.wan_capacity_mbps, or packets a batch loses by filling your line count against the path
Not run   traceroute: needs root: run with sudo

DOWNLOAD         IPv4
debian-fastly    5.94 Gbps  ok
cloudflare-down  5.94 Gbps  ok
leaseweb-dal     5.94 Gbps  ok

Short requests   speed.cloudflare.com
  main line   200 sent   median 58 ms   slowest 1,480 ms   6 slow (1 of them unanswered)

Verdict   Delayed short requests (pattern 14)
Where     Unknown
How sure  low
Affected  cloudflare: cloudflare-short (6 of 200 slow)
Because   - 6 of 200 short requests to cloudflare-short took at least 150 ms longer than the median of 58 ms, or failed; the slowest answer took 1480 ms
          - only one line was tested, so the line cannot be told from the server

Next      stallhound check --short
Moved     1.9 GB in 41 s
````

Change `internal/ui/ui_test.go`:

````diff
--- a/internal/ui/ui_test.go
+++ b/internal/ui/ui_test.go
@@ -615,3 +615,56 @@ func TestEraseStartsAtTheFirstColumn(t *testing.T) {
 		t.Errorf("erase wrote %q", got)
 	}
 }
+
+// shortReport is a run whose short-request check gave lines.
+func shortReport(lines ...record.Short) *run.Report {
+	rep := report(false)
+	for i := range lines {
+		l := &lines[i]
+		l.Target, l.Host, l.Group, l.Family = "cloudflare-short", "speed.cloudflare.com", "cloudflare", "ipv4"
+	}
+	rep.Short = lines
+	var ab []assess.Batch
+	for _, b := range rep.Batches {
+		ab = append(ab, assess.Batch{Conns: b.Conns})
+	}
+	rep.Result = assess.Assess(assess.Run{Batches: ab, Short: lines}, config.Default().Classify)
+	if rep.Result.Fault() {
+		rep.Next = []string{"stallhound check --short"}
+	}
+	return rep
+}
+
+func TestFinalShortOneLine(t *testing.T) {
+	var buf bytes.Buffer
+	Final(&buf, shortReport(record.Short{Sent: 200, Slow: 6, Failed: 1, MedianMs: 58, SlowestMs: 1480}), false, false)
+	golden(t, "final_short_one_line", buf.String())
+}
+
+func TestPlainShort(t *testing.T) {
+	var buf bytes.Buffer
+	p := NewPlain(&buf)
+	p.Event(run.ShortProgress{Target: "cloudflare-short", Done: 3, Total: 200}) // no line of its own
+	p.Event(run.ShortDone{Target: "cloudflare-short", Lines: shortReport(record.Short{Sent: 200, Slow: 6, MedianMs: 58, SlowestMs: 1480}).Short})
+	if want := "cloudflare-short  main line  200 sent  median 58 ms  slowest 1,480 ms  6 slow\n"; !strings.HasSuffix(buf.String(), want) || strings.Count(buf.String(), "\n") != 1 {
+		t.Errorf("got %q, want one line ending in %q", buf.String(), want)
+	}
+}
+
+// The live view has one row per line, and none once the check is done.
+func TestLiveShortProgress(t *testing.T) {
+	var buf bytes.Buffer
+	l := NewLive(&buf, 100, false)
+	l.Event(run.ShortProgress{Target: "cloudflare-short", Done: 50, Total: 200})
+	l.Event(run.ShortProgress{Target: "cloudflare-short", Done: 49, Total: 200}) // ended out of order
+	l.Event(run.ShortProgress{Target: "cloudflare-short", Backup: true, Done: 48, Total: 200})
+	l.redraw(time.Now())
+	out := buf.String()
+	if l.drawn != 2 || !strings.Contains(out, "main line") || !strings.Contains(out, "50 of 200") || !strings.Contains(out, "backup line") || !strings.Contains(out, "48 of 200") {
+		t.Errorf("%d rows drawn, want one per line:\n%s", l.drawn, out)
+	}
+	l.Event(run.ShortDone{Target: "cloudflare-short"})
+	if l.drawn != 0 {
+		t.Errorf("%d rows left after the check ended", l.drawn)
+	}
+}
````

- [ ] **Step 2: Run them and see them fail**

```bash
go test ./internal/probe ./internal/run ./internal/ui -run 'Short'
```

Expected: FAIL, with `e.RunShort undefined`.

- [ ] **Step 3: Write the code**

Change `cmd/stallhound/main.go`:

````diff
--- a/cmd/stallhound/main.go
+++ b/cmd/stallhound/main.go
@@ -45,6 +45,8 @@ Check flags:
   --every DUR      gap between repeats of one target (default 30s, at least 15s)
   --no-up          skip the upload test
   --long           add a 60 s capped-rate transfer
+  --short          add many small requests, to find a few percent that are
+                   delayed (40 s; 80 s with a backup line)
   --ndt7           add an M-Lab NDT test
   --no-followup    skip the automatic follow-up tests
   --no-controls    do not add a control server when targets are named
@@ -120,6 +122,7 @@ func cmdCheck(args []string, stdout, stderr io.Writer) int {
 	fs.DurationVar(&o.Every, "every", 30*time.Second, "")
 	fs.BoolVar(&noUp, "no-up", false, "")
 	fs.BoolVar(&o.Long, "long", false, "")
+	fs.BoolVar(&o.Short, "short", false, "")
 	fs.BoolVar(&o.NDT7, "ndt7", false, "")
 	fs.BoolVar(&noFollow, "no-followup", false, "")
 	fs.BoolVar(&noControls, "no-controls", false, "")
@@ -343,6 +346,8 @@ func cmdTargets(args []string, stdout, stderr io.Writer) int {
 		switch t.Kind {
 		case config.KindHTTPLong:
 			when = " (--long)"
+		case config.KindHTTPShort:
+			when = " (--short)"
 		case config.KindNDT7:
 			when = " (--ndt7)"
 		}
````

Change `internal/probe/flow.go`:

````diff
--- a/internal/probe/flow.go
+++ b/internal/probe/flow.go
@@ -22,21 +22,24 @@ import (
 
 // FlowSpec describes one instrumented HTTP transfer on its own connection.
 type FlowSpec struct {
-	Probe     string
-	Batch     string
-	Target    *config.Target
-	Index     int // position in the batch, from 0
-	Family    string
-	URL       string
-	Header    http.Header
-	IP        netip.Addr // edge IP to connect to
-	Dial      DialOpts
-	Timeout   time.Duration
-	Range     int64   // download: request the first Range bytes (0 = whole object)
-	Upload    int64   // upload: POST this many bytes
-	HoldFor   bool    // reaching the timeout is success (http_long)
-	RateMbps  float64 // download rate cap
-	Retest    string
+	Probe    string
+	Batch    string
+	Target   *config.Target
+	Index    int // position in the batch, from 0
+	Family   string
+	URL      string
+	Header   http.Header
+	IP       netip.Addr // edge IP to connect to
+	Dial     DialOpts
+	Timeout  time.Duration
+	Range    int64   // download: request the first Range bytes (0 = whole object)
+	Upload   int64   // upload: POST this many bytes
+	HoldFor  bool    // reaching the timeout is success (http_long)
+	RateMbps float64 // download rate cap
+	Retest   string
+	// Small says the answer is a small page: up to 64 KiB of it is read and
+	// kept in FlowResult.Body, and Env.Watch is not told about the flow.
+	Small     bool
 	TSOverlay time.Time // batch start, so siblings share a timestamp
 }
 
@@ -45,6 +48,7 @@ type FlowResult struct {
 	Rec    *record.Conn
 	Series []tcpinfo.Sample
 	Status int
+	Body   []byte // of a FlowSpec.Small request
 	// Start is when the connection was dialled: the zero point of Series.
 	// XferStart is when the transfer began (the first response byte for a
 	// download) and End when the flow finished. All are zero when no
@@ -110,7 +114,7 @@ func (e *Env) RunFlow(ctx context.Context, s FlowSpec) *FlowResult {
 			mu.Lock()
 			pc = c
 			mu.Unlock()
-			if e.Watch != nil {
+			if e.Watch != nil && !s.Small {
 				want := s.Range
 				if s.Upload > 0 {
 					want = s.Upload
@@ -172,6 +176,17 @@ func (e *Env) RunFlow(ctx context.Context, s FlowSpec) *FlowResult {
 		case s.Upload > 0:
 			io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
 			rec.Complete = true
+		case s.Small:
+			res.Body, err = io.ReadAll(io.LimitReader(resp.Body, 64<<10))
+			bodyBytes = int64(len(res.Body))
+			switch {
+			case err == nil:
+				rec.Complete = true
+			case ctx.Err() != nil:
+				rec.ErrKind, rec.Err = record.ErrTimeout, fmt.Sprintf("incomplete after %s", s.Timeout)
+			default:
+				rec.ErrKind, rec.Err = record.ErrReset, err.Error()
+			}
 		default:
 			want, why := expectedBody(resp, s)
 			if why != "" {
````

Change `internal/probe/http.go`:

````diff
--- a/internal/probe/http.go
+++ b/internal/probe/http.go
@@ -576,6 +576,9 @@ func (e *Env) Validate(ctx context.Context, t *config.Target, family string) err
 		}
 		return nil
 	}
+	if t.Kind == config.KindHTTPShort {
+		return nil // resolving it was a request like the ones it will make
+	}
 	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, final, nil)
 	req.Header = hdr
 	req.Header.Set("User-Agent", e.UserAgent())
````

Create `internal/probe/short.go`:

````go
package probe

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// ShortResult is one short-request check.
type ShortResult struct {
	Lines []record.Short // the main line's result, when it has one
	// Refused is the HTTP status (429 or 403) with which the server turned
	// the main line's requests away, or 0. That line then has no result.
	Refused int
}

// shortLine collects the answers over one line.
type shortLine struct {
	backup bool
	ips    []netip.Addr
	dial   DialOpts

	mu      sync.Mutex
	done    int
	failed  int
	ttfb    []float64 // of the requests that were answered in full
	refused int
}

// add records one finished request and returns how many there are now.
func (l *shortLine) add(r *FlowResult) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.done++
	switch {
	case backOffStatus(r.Status):
		l.refused = r.Status
	case !r.Rec.Complete || r.Rec.TTFBMs == nil:
		l.failed++
	default:
		l.ttfb = append(l.ttfb, *r.Rec.TTFBMs)
	}
	return l.done
}

func (l *shortLine) refusal() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.refused
}

// result counts the slow requests against the line's own median, so a line
// that is slower but steady has none.
func (l *shortLine) result(t *config.Target, host, family string) record.Short {
	s := record.Short{Target: t.Name, Host: host, Group: t.Group, Family: family, Backup: l.backup,
		Sent: l.done, Slow: l.failed, Failed: l.failed}
	if n := len(l.ttfb); n > 0 {
		slices.Sort(l.ttfb)
		s.MedianMs, s.SlowestMs = (l.ttfb[(n-1)/2]+l.ttfb[n/2])/2, l.ttfb[n-1]
	}
	for _, v := range l.ttfb {
		if v-s.MedianMs >= record.ShortSlowMs {
			s.Slow++
		}
	}
	return s
}

// RunShort makes t.Requests small requests at t.Rate a second, each on a
// connection of its own, and counts the slow ones. A slow request does not
// hold up the next. progress, when not nil, is told after each request; it
// is called from several goroutines. The error says why the check could not
// run; a check cut short by ctx returns ctx's error and no result.
func (e *Env) RunShort(ctx context.Context, t *config.Target, family string, progress func(backup bool, done, total int)) (*ShortResult, error) {
	p, err := e.prepare(ctx, t, family)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(p.url)
	if err != nil {
		return nil, err
	}
	lines := []*shortLine{{ips: p.ips}}
	// Each request takes a new local port. Reusing one that is still closing
	// would make connections fail that the path would have carried.
	total := t.Requests * len(lines)
	if have := e.Cfg.Capture.PortHi - e.Cfg.Capture.PortLo + 1; have < total {
		return nil, fmt.Errorf("it makes %d requests, each from its own port, and capture.port_range has %d", total, have)
	}
	batch, start := e.NewBatchID(), time.Now()
	tick := time.NewTicker(time.Duration(float64(time.Second) / t.Rate))
	defer tick.Stop()
	var wg sync.WaitGroup
	for i := range total {
		if i > 0 {
			select {
			case <-tick.C:
			case <-ctx.Done():
			}
		}
		if ctx.Err() != nil || lines[0].refusal() != 0 {
			break
		}
		l := lines[i%len(lines)]
		wg.Go(func() {
			r := e.RunFlow(ctx, FlowSpec{Probe: config.KindHTTPShort, Batch: batch, Target: t, Index: i, Family: family, URL: p.url,
				Header: p.hdr, IP: l.ips[i/len(lines)%len(l.ips)], Dial: l.dial, Timeout: t.Timeout.D(), Small: true, TSOverlay: start})
			done := l.add(r)
			if progress != nil && ctx.Err() == nil {
				progress(l.backup, done, t.Requests)
			}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if code := lines[0].refusal(); code != 0 {
		return &ShortResult{Refused: code}, nil
	}
	return &ShortResult{Lines: []record.Short{lines[0].result(t, u.Hostname(), family)}}, nil
}
````

Change `internal/record/record.go`:

````diff
--- a/internal/record/record.go
+++ b/internal/record/record.go
@@ -242,6 +242,7 @@ const ShortSlowMs = 150
 // Short is the short-request check over one line.
 type Short struct {
 	Target string `json:"target"`
+	Host   string `json:"host"` // the server name asked
 	Group  string `json:"group"`
 	Family string `json:"family"`
 	// Backup says the requests were sent over the second line, and Line
````

Change `internal/run/events.go`:

````diff
--- a/internal/run/events.go
+++ b/internal/run/events.go
@@ -28,10 +28,26 @@ type Skipped struct{ What, Why string }
 // Note is a remark worth showing the user.
 type Note struct{ Text string }
 
-func (Phase) event()     {}
-func (BatchDone) event() {}
-func (Skipped) event()   {}
-func (Note) event()      {}
+// ShortProgress says how far the short-request check over one line is.
+type ShortProgress struct {
+	Target      string
+	Backup      bool
+	Done, Total int
+}
+
+// ShortDone ends a short-request check: its progress is over. Lines is empty
+// when it has no result.
+type ShortDone struct {
+	Target string
+	Lines  []record.Short
+}
+
+func (Phase) event()         {}
+func (BatchDone) event()     {}
+func (Skipped) event()       {}
+func (Note) event()          {}
+func (ShortProgress) event() {}
+func (ShortDone) event()     {}
 
 // Sink receives a run's events. It may be called from several goroutines.
 type Sink interface{ Event(Event) }
@@ -71,6 +87,7 @@ type Report struct {
 	Pings       map[string]*PingSummary // by batch ID
 	Connects    []*record.Conn
 	Retests     []record.Retest
+	Short       []record.Short      // the short-request check, one per line tested
 	ServerPings []assess.ServerPing // pings to the servers bad connections went to
 	Captures    []assess.Capture
 	Traces      []Trace
@@ -84,7 +101,7 @@ type Report struct {
 	// Declined is why the run stopped at a question, in words that follow
 	// "Stopped": the person chose not to go on. Nothing was tested.
 	Declined string
-	// Assessed is the number of batches the assessment used: finished,
-	// neither re-tests nor refused.
+	// Assessed is the number of results the assessment used: batches that
+	// finished, neither re-tests nor refused, and short-request checks.
 	Assessed int
 }
````

Change `internal/run/plan.go`:

````diff
--- a/internal/run/plan.go
+++ b/internal/run/plan.go
@@ -142,8 +142,8 @@ func applyOverrides(t *config.Target, o Options) {
 }
 
 func (p Plan) check() error {
-	if len(p.Downloads)+len(p.Uploads) == 0 {
-		return fmt.Errorf("nothing to probe: no download or upload target is left")
+	if len(p.Downloads)+len(p.Uploads)+len(p.Shorts) == 0 {
+		return fmt.Errorf("nothing to probe: no download, upload or short-request target is left")
 	}
 	return nil
 }
````

Change `internal/run/run.go`:

````diff
--- a/internal/run/run.go
+++ b/internal/run/run.go
@@ -156,7 +156,7 @@ func (r *Runner) Run(ctx context.Context, p Plan) *Report {
 	if r.Ask != nil && ctx.Err() == nil && len(p.Downloads) > 0 {
 		var names []string
 		code := 0
-		for _, ts := range [][]*config.Target{planned.Downloads, planned.Uploads, planned.Longs} {
+		for _, ts := range [][]*config.Target{planned.Downloads, planned.Uploads, planned.Longs, planned.Shorts} {
 			for _, t := range ts {
 				if c, ok := r.Env.Budget.Refused(t.Name); ok && !slices.Contains(names, t.Name) {
 					names = append(names, t.Name)
@@ -182,6 +182,8 @@ func (r *Runner) Run(ctx context.Context, p Plan) *Report {
 		r.findBackups(ctx, st, p.Downloads)
 	}
 
+	// Before the downloads: a full queue would delay these too.
+	r.shortRequests(ctx, st, p.Shorts)
 	r.rounds(ctx, st, p)
 	if len(p.Longs) > 0 && ctx.Err() == nil {
 		st.emit(Phase{"long downloads"})
@@ -229,13 +231,13 @@ func (r *Runner) Run(ctx context.Context, p Plan) *Report {
 		}
 	}
 	rep.Result = assess.Assess(assess.Run{Batches: st.batches, Connects: rep.Connects, Pings: st.pings,
-		ServerPings: rep.ServerPings, Retests: rep.Retests, Refused: refused, Captures: rep.Captures, OpticsRx: opticsRx, OpticsLow: opticsLow, Failover: failover},
+		ServerPings: rep.ServerPings, Retests: rep.Retests, Refused: refused, Captures: rep.Captures, OpticsRx: opticsRx, OpticsLow: opticsLow, Failover: failover, Short: rep.Short},
 		r.Cfg.Classify)
 	rep.Next = nextSteps(rep, r.Cap != nil)
 	rep.Bytes = r.Env.Budget.Used()
 	rep.Elapsed = time.Since(start)
 	rep.Interrupted = ctx.Err() != nil
-	rep.Assessed = len(st.batches)
+	rep.Assessed = len(st.batches) + len(rep.Short)
 	return rep
 }
 
@@ -301,7 +303,7 @@ func (r *Runner) validate(ctx context.Context, st *runState, p Plan) Plan {
 		}
 		return kept
 	}
-	p.Downloads, p.Uploads, p.Longs = check(p.Downloads), check(p.Uploads), check(p.Longs)
+	p.Downloads, p.Uploads, p.Longs, p.Shorts = check(p.Downloads), check(p.Uploads), check(p.Longs), check(p.Shorts)
 	noAddr := &familyCheck{lacking: map[string][]string{}, ok: map[string]bool{}}
 	p.Connects = r.connectFamilies(ctx, st, noAddr, p.Connects)
 	if ctx.Err() != nil {
@@ -455,6 +457,40 @@ func famName(f string) string {
 	return "IPv4"
 }
 
+// shortRequests runs the short-request checks, once per run however many
+// rounds there are.
+func (r *Runner) shortRequests(ctx context.Context, st *runState, ts []*config.Target) {
+	if len(ts) == 0 || ctx.Err() != nil {
+		return
+	}
+	st.emit(Phase{"short requests"})
+	for _, t := range ts {
+		for _, fam := range t.Families {
+			if ctx.Err() != nil || st.refused(t) {
+				break
+			}
+			res, err := r.Env.RunShort(ctx, t, fam, func(backup bool, done, total int) {
+				st.emit(ShortProgress{Target: t.Name, Backup: backup, Done: done, Total: total})
+			})
+			done := ShortDone{Target: t.Name}
+			switch {
+			case ctx.Err() != nil: // cut short by Ctrl-C: says nothing
+			case err != nil:
+				st.skip("short requests to "+t.Name, err.Error())
+			case res.Refused != 0:
+				r.Env.Budget.Refuse(t.Name, res.Refused)
+				if st.first("refused/" + t.Name) {
+					st.note("%s refused a short request with HTTP %d; the check stopped there and has no result", t.Name, res.Refused)
+				}
+			default:
+				done.Lines = res.Lines
+				st.rep.Short = append(st.rep.Short, res.Lines...)
+			}
+			st.emit(done)
+		}
+	}
+}
+
 // rounds runs every download and then every upload, over each family,
 // Repeat times, keeping repeats of one target Every apart. The connect
 // checks run alongside the first download, so they see the link under load,
@@ -744,6 +780,13 @@ func nextSteps(rep *Report, capturing bool) []string {
 			surest = v
 		}
 	}
+	cmd := "stallhound check"
+	if rep.Options.Config != "" {
+		cmd += " --config " + shellQuote(rep.Options.Config)
+	}
+	if surest.Pattern == 14 {
+		return []string{cmd + " --short"} // more requests are what it takes
+	}
 	target, name := "", ""
 	for _, b := range rep.Batches {
 		if target != "" {
@@ -764,10 +807,6 @@ func nextSteps(rep *Report, capturing bool) []string {
 			rep.WaitFor = name
 		}
 	}
-	cmd := "stallhound check"
-	if rep.Options.Config != "" {
-		cmd += " --config " + shellQuote(rep.Options.Config)
-	}
 	var out []string
 	if !capturing {
 		out = append(out, "sudo "+cmd+" --pcap fault.pcap"+target)
````

Change `internal/ui/final.go`:

````diff
--- a/internal/ui/final.go
+++ b/internal/ui/final.go
@@ -61,13 +61,14 @@ func Final(w io.Writer, rep *run.Report, color, verbose bool) {
 	}
 
 	speeds(w, rep, pal)
+	shorts(w, rep)
 	connections(w, rep, pal, verbose)
 	retests(w, rep, pal, verbose)
 
 	fmt.Fprintln(w)
 	if !rep.Result.Fault() {
 		finished := slices.ContainsFunc(rep.Batches, func(b *probe.Batch) bool { return !isRetest(b) && b.Refused == 0 })
-		if finished {
+		if finished || len(rep.Short) > 0 {
 			fmt.Fprintln(w, pal.bold("Verdict   No fault found"))
 			field(w, "", "Intermittent faults can hide from one run: stallhound check --repeat 10")
 		} else {
@@ -78,7 +79,11 @@ func Final(w io.Writer, rep *run.Report, color, verbose bool) {
 		fmt.Fprintln(w, pal.red(pal.bold(fmt.Sprintf("Verdict   %s (pattern %d)", v.Name, v.Pattern))))
 		field(w, "Where", v.Segment)
 		field(w, "How sure", v.Confidence)
-		field(w, "Affected", affected(rep, v.Groups))
+		if v.Pattern == 14 {
+			field(w, "Affected", slowTargets(rep, v.Groups))
+		} else {
+			field(w, "Affected", affected(rep, v.Groups))
+		}
 		var because []string
 		for _, e := range v.Evidence {
 			because = append(because, "- "+e)
````

Change `internal/ui/live.go`:

````diff
--- a/internal/ui/live.go
+++ b/internal/ui/live.go
@@ -62,6 +62,7 @@ type Live struct {
 	mu      sync.Mutex // guards the rest, and serialises terminal writes
 	batches map[string]*liveBatch
 	order   []string
+	short   []run.ShortProgress // the running short-request check, one per line
 	drawn   int
 	asking  bool // a question waits for its answer: draw nothing under it
 	started bool
@@ -124,6 +125,13 @@ func (l *Live) Event(e run.Event) {
 		l.print(e)
 		return
 	}
+	switch e := e.(type) {
+	case run.ShortProgress:
+		l.progress(e) // drawn at the next tick
+		return
+	case run.ShortDone:
+		l.short = nil
+	}
 	l.drain()
 	l.erase()
 	l.print(e)
@@ -139,6 +147,17 @@ func (l *Live) Event(e run.Event) {
 	l.redraw(time.Now())
 }
 
+// progress keeps the furthest state of each line: requests end in any order.
+func (l *Live) progress(p run.ShortProgress) {
+	for i := range l.short {
+		if s := &l.short[i]; s.Target == p.Target && s.Backup == p.Backup {
+			s.Done = max(s.Done, p.Done)
+			return
+		}
+	}
+	l.short = append(l.short, p)
+}
+
 // print writes one event. A finished batch collapses to its summary line,
 // coloured by its worst connection.
 func (l *Live) print(e run.Event) {
@@ -262,6 +281,10 @@ func (l *Live) redraw(now time.Time) {
 			n++
 		}
 	}
+	for _, p := range l.short {
+		fmt.Fprintln(l.w, truncate(progressRow(p), l.width))
+		n++
+	}
 	l.drawn = n
 }
 
````

Change `internal/ui/plain.go`:

````diff
--- a/internal/ui/plain.go
+++ b/internal/ui/plain.go
@@ -34,6 +34,10 @@ func writeEvent(w io.Writer, e run.Event, pal palette) {
 		fmt.Fprintf(w, "skipped  %s: %s\n", e.What, e.Why)
 	case run.Note:
 		fmt.Fprintf(w, "note     %s\n", e.Text)
+	case run.ShortDone:
+		for _, s := range e.Lines {
+			fmt.Fprintf(w, "%-15s  %s\n", e.Target, strings.Join(shortCells(s), "  "))
+		}
 	case run.BatchDone:
 		if e.Batch.SetupErr == "" { // else there are no connections to list
 			for i, c := range e.Batch.Conns {
````

Create `internal/ui/short.go`:

````go
package ui

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/run"
)

func lineName(backup bool) string {
	if backup {
		return "backup line"
	}
	return "main line"
}

// wholeMs formats milliseconds without decimals, as 1,480 ms.
func wholeMs(v float64) string {
	s := fmt.Sprintf("%.0f", v)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s + " ms"
}

// shortCells are the result of one line's short requests.
func shortCells(s record.Short) []string {
	slow := fmt.Sprintf("%d slow", s.Slow)
	var notes []string
	if s.Failed > 0 {
		notes = append(notes, fmt.Sprintf("%d of them unanswered", s.Failed))
	}
	if s.Backup && s.Line != record.LineProven {
		notes = append(notes, "not shown to use the backup line")
	}
	if len(notes) > 0 {
		slow += " (" + strings.Join(notes, "; ") + ")"
	}
	times := []string{"no answers", ""}
	if s.Failed < s.Sent {
		times = []string{"median " + wholeMs(s.MedianMs), "slowest " + wholeMs(s.SlowestMs)}
	}
	return []string{lineName(s.Backup), fmt.Sprintf("%d sent", s.Sent), times[0], times[1], slow}
}

// shorts prints the short-request checks, a block per target.
func shorts(w io.Writer, rep *run.Report) {
	var targets []string
	for _, s := range rep.Short {
		if slices.Contains(targets, s.Target) {
			continue
		}
		targets = append(targets, s.Target)
		fmt.Fprintf(w, "\nShort requests   %s\n", s.Host)
		tw := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
		for _, l := range rep.Short {
			if l.Target == s.Target {
				fmt.Fprintf(tw, "  %s\n", strings.Join(shortCells(l), "\t"))
			}
		}
		tw.Flush()
	}
}

// slowTargets names the targets whose main line had slow short requests, for
// the verdict about them.
func slowTargets(rep *run.Report, groups []string) string {
	var out []string
	for _, s := range rep.Short {
		if !s.Backup && s.Slow > 0 && slices.Contains(groups, s.Group) {
			out = append(out, fmt.Sprintf("%s: %s (%d of %d slow)", s.Group, s.Target, s.Slow, s.Sent))
		}
	}
	return strings.Join(out, "; ")
}

// progressRow is the live view's line for a running short-request check.
func progressRow(p run.ShortProgress) string {
	return fmt.Sprintf("  %-15s  %-11s  %s  %d of %d", p.Target, lineName(p.Backup), bar(float64(p.Done)/float64(max(p.Total, 1)), barWidth), p.Done, p.Total)
}
````

- [ ] **Step 4: Run the tests and see them pass**

```bash
go test ./internal/probe ./internal/run ./internal/ui -run 'Short'
```

Expected: PASS (`ok` for each package).

- [ ] **Step 5: Check and commit**

```bash
gofmt -l . && make vet && make test
```

Expected: `gofmt` lists nothing, `vet` prints no finding, every package is `ok`.

```bash
git add cmd/stallhound/main.go internal/probe/flow.go internal/probe/http.go internal/probe/short.go internal/probe/short_test.go internal/record/record.go internal/run/events.go internal/run/plan.go internal/run/run.go internal/run/short_test.go internal/ui/final.go internal/ui/live.go internal/ui/plain.go internal/ui/short.go internal/ui/testdata/final_short_one_line.golden internal/ui/ui_test.go
```

```bash
git commit -m "feat: add --short, many small requests to find a few that are delayed"
```

---

### Task 10: Run `--short` over both lines

The comparison: requests take turns between the lines, and each reply shows which line it used.

**Files:**
- Modify: `internal/probe/short.go` (lines 18, 34, 48, 75, 78, 81, 89, 90, 111, 125, 128)
- Modify: `internal/run/run.go` (lines 180, 182, 183, 472, 485)
- Test: `internal/probe/short_test.go`
- Test: `internal/run/short_test.go`
- Test: `internal/ui/testdata/final_short_dropped.golden` (new)
- Test: `internal/ui/testdata/final_short_two_lines.golden` (new)
- Test: `internal/ui/testdata/final_short_unproven.golden` (new)
- Test: `internal/ui/ui_test.go`

**Interfaces:**
- Consumes: `probe.Backup`, `lineProof`, `traceAddr`, `runState.backups`, `RunShort` from Task 9
- Produces: `(*probe.Env).RunShort(ctx, *config.Target, family string, b *probe.Backup, progress func(backup bool, done, total int)) (*probe.ShortResult, error)`; `probe.ShortResult.BackupDropped string`

- [ ] **Step 1: Write the failing tests**

Change `internal/probe/short_test.go`:

````diff
--- a/internal/probe/short_test.go
+++ b/internal/probe/short_test.go
@@ -1,18 +1,22 @@
 package probe
 
 import (
+	"bytes"
 	"context"
 	"errors"
 	"fmt"
 	"io"
+	"log/slog"
 	"net/http"
 	"net/http/httptest"
+	"net/netip"
 	"strings"
 	"sync/atomic"
 	"testing"
 	"time"
 
 	"github.com/mm503/stallhound/internal/config"
+	"github.com/mm503/stallhound/internal/record"
 )
 
 // shortEnv has one http_short target at link. Its pace is far above what
@@ -55,7 +59,7 @@ func TestShortCountsSlowRequests(t *testing.T) {
 	watched := false
 	e.Watch = func(FlowStart) { watched = true }
 	var calls, last atomic.Int32
-	res, err := e.RunShort(context.Background(), tg, "ipv4", func(backup bool, done, total int) {
+	res, err := e.RunShort(context.Background(), tg, "ipv4", nil, func(backup bool, done, total int) {
 		calls.Add(1)
 		if done == total && !backup {
 			last.Add(1)
@@ -83,7 +87,7 @@ func TestShortCountsSlowRequests(t *testing.T) {
 func TestShortSteadyDelayIsNotSlow(t *testing.T) {
 	srv := page(t, func(int32, http.ResponseWriter) bool { time.Sleep(250 * time.Millisecond); return false })
 	e, tg := shortEnv(t, srv.URL, 20)
-	res, err := e.RunShort(context.Background(), tg, "ipv4", nil)
+	res, err := e.RunShort(context.Background(), tg, "ipv4", nil, nil)
 	if err != nil || res.Lines[0].Slow != 0 || res.Lines[0].MedianMs < 250 {
 		t.Errorf("result = %+v, %v; want none slow", res, err)
 	}
@@ -99,7 +103,7 @@ func TestShortStopsAtARefusal(t *testing.T) {
 		return n > 5
 	})
 	e, tg := shortEnv(t, srv.URL, 200)
-	res, err := e.RunShort(context.Background(), tg, "ipv4", nil)
+	res, err := e.RunShort(context.Background(), tg, "ipv4", nil, nil)
 	if err != nil || res.Refused != http.StatusTooManyRequests || len(res.Lines) != 0 {
 		t.Fatalf("result = %+v, %v; want a refusal and no result", res, err)
 	}
@@ -111,7 +115,7 @@ func TestShortStopsAtARefusal(t *testing.T) {
 func TestShortCutShortHasNoResult(t *testing.T) {
 	e, tg := shortEnv(t, page(t, nil).URL, 200)
 	ctx, cancel := context.WithCancel(context.Background())
-	res, err := e.RunShort(ctx, tg, "ipv4", func(_ bool, done, _ int) {
+	res, err := e.RunShort(ctx, tg, "ipv4", nil, func(_ bool, done, _ int) {
 		if done == 5 {
 			cancel()
 		}
@@ -124,8 +128,129 @@ func TestShortCutShortHasNoResult(t *testing.T) {
 func TestShortNeedsAPortPerRequest(t *testing.T) {
 	e, tg := shortEnv(t, page(t, nil).URL, 200)
 	e.Cfg.Capture.PortHi = e.Cfg.Capture.PortLo + 198 // 199 ports
-	res, err := e.RunShort(context.Background(), tg, "ipv4", nil)
+	res, err := e.RunShort(context.Background(), tg, "ipv4", nil, nil)
 	if res != nil || err == nil || !strings.Contains(err.Error(), "capture.port_range has 199") {
 		t.Errorf("result = %+v, %v; want the port range named", res, err)
 	}
 }
+
+func TestCompareLines(t *testing.T) {
+	line := func(own, silent bool, addrs ...string) *shortLine {
+		l := &shortLine{own: own, silent: silent, seen: map[netip.Addr]bool{}}
+		for _, a := range addrs {
+			l.seen[netip.MustParseAddr(a)] = true
+		}
+		return l
+	}
+	const a, a2, b = "203.0.113.7", "203.0.113.8", "198.51.100.9"
+	for name, c := range map[string]struct {
+		main, backup *shortLine
+		want         string
+	}{
+		"two lines":                      {line(false, false, a), line(false, false, b), record.LineProven},
+		"a provider with two addresses":  {line(false, false, a, a2), line(false, false, b), record.LineProven},
+		"one line":                       {line(false, false, a), line(false, false, a), record.LineSame},
+		"changed during the check":       {line(false, false, a), line(false, false, b, a), record.LineSame},
+		"the page reports no address":    {line(false, true), line(false, true), record.LineUnproven},
+		"no answers over the backup":     {line(false, false, a), line(false, false), record.LineUnproven},
+		"nothing translates the address": {line(true, false, a), line(true, false, a), record.LineUnproven},
+	} {
+		if got := compareLines(c.main, c.backup); got != c.want {
+			t.Errorf("%s: %s, want %s", name, got, c.want)
+		}
+	}
+}
+
+// twoLines serves the check over both lines from one loopback server, which
+// tells them apart by turns: the lines take turns, 40 ms apart. The first
+// requests are the preparing one and the line proof's two; then nth handles
+// each, told whether it is the backup line's.
+func twoLines(t *testing.T, requests int, proof [2]string, nth func(i int, backup bool, w http.ResponseWriter)) (*Env, *config.Target, *Backup) {
+	t.Helper()
+	var n atomic.Int32
+	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
+		switch i := int(n.Add(1)) - 1; i {
+		case 0:
+			io.WriteString(w, "ip="+proof[0]+"\n")
+		case 1, 2:
+			io.WriteString(w, "ip="+proof[i-1]+"\n")
+		default:
+			nth((i-3)/2, (i-3)%2 == 1, w)
+		}
+	}))
+	t.Cleanup(srv.Close)
+	e, tg := shortEnv(t, srv.URL, requests)
+	tg.Rate = 25
+	return e, tg, &Backup{Server: netip.MustParseAddr("127.0.0.1"), TraceURL: srv.URL}
+}
+
+func TestShortOverBothLines(t *testing.T) {
+	const a, b = "203.0.113.7", "198.51.100.9"
+	e, tg, backup := twoLines(t, 20, [2]string{a, b}, func(i int, second bool, w http.ResponseWriter) {
+		if second {
+			io.WriteString(w, "ip="+b+"\n")
+			return
+		}
+		if i%5 == 0 {
+			time.Sleep(300 * time.Millisecond)
+		}
+		io.WriteString(w, "ip="+a+"\n")
+	})
+	var log bytes.Buffer
+	e.Log = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
+	res, err := e.RunShort(context.Background(), tg, "ipv4", backup, nil)
+	if err != nil || len(res.Lines) != 2 || res.BackupDropped != "" {
+		t.Fatalf("result = %+v, %v; want two lines", res, err)
+	}
+	m, s := res.Lines[0], res.Lines[1]
+	if m.Backup || m.Sent != 20 || m.Slow != 4 {
+		t.Errorf("main line = %+v, want 4 of 20 slow", m)
+	}
+	if !s.Backup || s.Sent != 20 || s.Slow != 0 || s.Line != record.LineProven {
+		t.Errorf("backup line = %+v, want none slow, and proven", s)
+	}
+	// People share the output: it must not hold their public addresses.
+	if all := fmt.Sprintf("%+v %s", res, log.String()); strings.Contains(all, a) || strings.Contains(all, b) {
+		t.Errorf("a public address is in the result or the log: %s", all)
+	}
+}
+
+func TestShortBackupIsDropped(t *testing.T) {
+	const a, b = "203.0.113.7", "198.51.100.9"
+	for name, c := range map[string]struct {
+		proof  [2]string
+		backup func(i int, w http.ResponseWriter)
+		why    string
+	}{
+		"same line from the start": {[2]string{a, a}, nil, "both tests would use the same line"},
+		"router changes lines": {[2]string{a, b}, func(i int, w http.ResponseWriter) {
+			io.WriteString(w, "ip="+map[bool]string{true: b, false: a}[i < 5]+"\n")
+		}, "the router changed lines during the check"},
+		"refused": {[2]string{a, b}, func(i int, w http.ResponseWriter) {
+			w.WriteHeader(http.StatusForbidden)
+		}, "the server refused a request with HTTP 403"},
+	} {
+		t.Run(name, func(t *testing.T) {
+			t.Parallel()
+			e, tg, backup := twoLines(t, 10, c.proof, func(i int, second bool, w http.ResponseWriter) {
+				// After a refusal only the main line asks, so turns no longer
+				// tell the lines apart.
+				if second && c.backup != nil && (i == 0 || name != "refused") {
+					c.backup(i, w)
+					return
+				}
+				io.WriteString(w, "ip="+a+"\n")
+			})
+			res, err := e.RunShort(context.Background(), tg, "ipv4", backup, nil)
+			if err != nil || len(res.Lines) != 1 || res.Refused != 0 || !strings.Contains(res.BackupDropped, c.why) {
+				t.Fatalf("result = %+v, %v; want the main line only, and %q", res, err, c.why)
+			}
+			if m := res.Lines[0]; m.Backup || m.Sent != 10 || m.Failed != 0 {
+				t.Errorf("main line = %+v, want all 10 requests", m)
+			}
+			if _, refused := e.Budget.Refused("s"); refused {
+				t.Error("the target is marked as refused")
+			}
+		})
+	}
+}
````

Change `internal/run/short_test.go`:

````diff
--- a/internal/run/short_test.go
+++ b/internal/run/short_test.go
@@ -110,3 +110,18 @@ func TestInterruptedShortRequestsAreDropped(t *testing.T) {
 		t.Errorf("short = %+v; want nothing from a check cut short", rep.Short)
 	}
 }
+
+// Without a second line that differs, the reason is on the final screen and
+// the main line's result stands alone.
+func TestShortBackupOnTheSameLineIsExplained(t *testing.T) {
+	r, p := shortRunner(t, 20, func(int32, http.ResponseWriter) bool { return false }) // always the same address
+	r.Env.Cfg.Plugins.AltPath = &config.AltPath{SourceIP: "127.0.0.1"}
+	r.Env.TraceURL = p.Shorts[0].URL
+	rep := r.Run(context.Background(), p)
+	if len(rep.Short) != 1 || rep.Short[0].Backup {
+		t.Errorf("short = %+v, want the main line only", rep.Short)
+	}
+	if got := fmt.Sprint(rep.Skipped); !strings.Contains(got, "{short requests to short over the backup line both tests would use the same line") {
+		t.Errorf("skipped = %s", got)
+	}
+}
````

Create `internal/ui/testdata/final_short_dropped.golden`:

````text

Link      en0 Wi-Fi, IPv4 only; results include your Wi-Fi link
Line      unknown: set context.wan_capacity_mbps, or packets a batch loses by filling your line count against the path
Not run   traceroute: needs root: run with sudo
          short requests to cloudflare-short over the backup line: the router changed lines during the check: the server saw the same public address over both

DOWNLOAD         IPv4
debian-fastly    5.94 Gbps  ok
cloudflare-down  5.94 Gbps  ok
leaseweb-dal     5.94 Gbps  ok

Short requests   speed.cloudflare.com
  main line   200 sent   median 58 ms   slowest 260 ms   1 slow

Verdict   No fault found
          Intermittent faults can hide from one run: stallhound check --repeat 10
Moved     1.9 GB in 41 s
````

Create `internal/ui/testdata/final_short_two_lines.golden`:

````text

Link      en0 Wi-Fi, IPv4 only; results include your Wi-Fi link
Line      unknown: set context.wan_capacity_mbps, or packets a batch loses by filling your line count against the path
Not run   traceroute: needs root: run with sudo

DOWNLOAD         IPv4
debian-fastly    5.94 Gbps  ok
cloudflare-down  5.94 Gbps  ok
leaseweb-dal     5.94 Gbps  ok

Short requests   speed.cloudflare.com
  main line     200 sent   median 58 ms   slowest 1,480 ms   6 slow
  backup line   200 sent   median 71 ms   slowest 96 ms      0 slow

Verdict   Delayed short requests (pattern 14)
Where     Your main line, or its provider's path to that content network
How sure  medium
Affected  cloudflare: cloudflare-short (6 of 200 slow)
Because   - 6 of 200 short requests to cloudflare-short took at least 150 ms longer than the median of 58 ms, or failed; the slowest answer took 1480 ms
          - the backup line delayed 0 of 200 at the same time

Next      stallhound check --short
Moved     1.9 GB in 41 s
````

Create `internal/ui/testdata/final_short_unproven.golden`:

````text

Link      en0 Wi-Fi, IPv4 only; results include your Wi-Fi link
Line      unknown: set context.wan_capacity_mbps, or packets a batch loses by filling your line count against the path
Not run   traceroute: needs root: run with sudo

DOWNLOAD         IPv4
debian-fastly    5.94 Gbps  ok
cloudflare-down  5.94 Gbps  ok
leaseweb-dal     5.94 Gbps  ok

Short requests   speed.cloudflare.com
  main line     200 sent   median 58 ms   slowest 1,480 ms   6 slow
  backup line   200 sent   no answers                        200 slow (200 of them unanswered; not shown to use the backup line)

Verdict   Delayed short requests (pattern 14)
Where     Unknown
How sure  low
Affected  cloudflare: cloudflare-short (6 of 200 slow)
Because   - 6 of 200 short requests to cloudflare-short took at least 150 ms longer than the median of 58 ms, or failed; the slowest answer took 1480 ms
          - nothing shows that the requests meant for the backup line used it, so the line cannot be told from the server

Next      stallhound check --short
Moved     1.9 GB in 41 s
````

Change `internal/ui/ui_test.go`:

````diff
--- a/internal/ui/ui_test.go
+++ b/internal/ui/ui_test.go
@@ -668,3 +668,26 @@ func TestLiveShortProgress(t *testing.T) {
 		t.Errorf("%d rows left after the check ended", l.drawn)
 	}
 }
+
+func TestFinalShortTwoLines(t *testing.T) {
+	var buf bytes.Buffer
+	Final(&buf, shortReport(record.Short{Sent: 200, Slow: 6, MedianMs: 58, SlowestMs: 1480},
+		record.Short{Backup: true, Line: record.LineProven, Sent: 200, MedianMs: 71, SlowestMs: 96}), false, false)
+	golden(t, "final_short_two_lines", buf.String())
+}
+
+func TestFinalShortUnprovenBackup(t *testing.T) {
+	var buf bytes.Buffer
+	Final(&buf, shortReport(record.Short{Sent: 200, Slow: 6, MedianMs: 58, SlowestMs: 1480},
+		record.Short{Backup: true, Line: record.LineUnproven, Sent: 200, Slow: 200, Failed: 200}), false, false)
+	golden(t, "final_short_unproven", buf.String())
+}
+
+func TestFinalShortDroppedBackup(t *testing.T) {
+	rep := shortReport(record.Short{Sent: 200, Slow: 1, MedianMs: 58, SlowestMs: 260})
+	rep.Skipped = append(rep.Skipped, run.Skipped{What: "short requests to cloudflare-short over the backup line",
+		Why: "the router changed lines during the check: the server saw the same public address over both"})
+	var buf bytes.Buffer
+	Final(&buf, rep, false, false)
+	golden(t, "final_short_dropped", buf.String())
+}
````

- [ ] **Step 2: Run them and see them fail**

```bash
go test ./internal/probe ./internal/run ./internal/ui -run 'Short|CompareLines'
```

Expected: FAIL, with `too many arguments in call to e.RunShort`.

- [ ] **Step 3: Write the code**

Change `internal/probe/short.go`:

````diff
--- a/internal/probe/short.go
+++ b/internal/probe/short.go
@@ -15,7 +15,10 @@ import (
 
 // ShortResult is one short-request check.
 type ShortResult struct {
-	Lines []record.Short // the main line's result, when it has one
+	Lines []record.Short // the main line's result, then the backup line's
+	// BackupDropped is why the backup line has no result, when it was to be
+	// tested.
+	BackupDropped string
 	// Refused is the HTTP status (429 or 403) with which the server turned
 	// the main line's requests away, or 0. That line then has no result.
 	Refused int
@@ -32,6 +35,12 @@ type shortLine struct {
 	failed  int
 	ttfb    []float64 // of the requests that were answered in full
 	refused int
+	// What the answers said about the line: the public addresses they
+	// reported, whether one was this computer's own (nothing translates it,
+	// so it does not tell lines apart), and whether one reported none.
+	seen   map[netip.Addr]bool
+	own    bool
+	silent bool
 }
 
 // add records one finished request and returns how many there are now.
@@ -46,6 +55,18 @@ func (l *shortLine) add(r *FlowResult) int {
 		l.failed++
 	default:
 		l.ttfb = append(l.ttfb, *r.Rec.TTFBMs)
+		a, ok := traceAddr(r.Body)
+		if !ok {
+			l.silent = true
+			break
+		}
+		if l.seen == nil {
+			l.seen = map[netip.Addr]bool{}
+		}
+		l.seen[a] = true
+		if local, err := netip.ParseAddrPort(r.Rec.Local); err == nil && local.Addr().Unmap() == a {
+			l.own = true
+		}
 	}
 	return l.done
 }
@@ -73,12 +94,31 @@ func (l *shortLine) result(t *config.Target, host, family string) record.Short {
 	return s
 }
 
+// compareLines says from the answers whether the two lines were different
+// ones: record.LineProven, LineSame or LineUnproven. The addresses stay in
+// memory: they are never printed or logged.
+func compareLines(main, backup *shortLine) string {
+	if main.own || backup.own {
+		return record.LineUnproven
+	}
+	for a := range backup.seen {
+		if main.seen[a] {
+			return record.LineSame
+		}
+	}
+	if main.silent || backup.silent || len(main.seen) == 0 || len(backup.seen) == 0 {
+		return record.LineUnproven
+	}
+	return record.LineProven
+}
+
 // RunShort makes t.Requests small requests at t.Rate a second, each on a
 // connection of its own, and counts the slow ones. A slow request does not
-// hold up the next. progress, when not nil, is told after each request; it
+// hold up the next. With b, it makes as many over the second line, taking
+// turns, so both lines see the same conditions. progress, when not nil, is told after each request; it
 // is called from several goroutines. The error says why the check could not
 // run; a check cut short by ctx returns ctx's error and no result.
-func (e *Env) RunShort(ctx context.Context, t *config.Target, family string, progress func(backup bool, done, total int)) (*ShortResult, error) {
+func (e *Env) RunShort(ctx context.Context, t *config.Target, family string, b *Backup, progress func(backup bool, done, total int)) (*ShortResult, error) {
 	p, err := e.prepare(ctx, t, family)
 	if err != nil {
 		return nil, err
@@ -87,7 +127,19 @@ func (e *Env) RunShort(ctx context.Context, t *config.Target, family string, pro
 	if err != nil {
 		return nil, err
 	}
+	out := &ShortResult{}
 	lines := []*shortLine{{ips: p.ips}}
+	if b != nil && b.Family() == family {
+		if e.lineProof(ctx, b) == record.LineSame {
+			out.BackupDropped = sameLine
+		} else {
+			l := &shortLine{backup: true, ips: p.ips, dial: DialOpts{SourceIP: b.SourceIP}}
+			if b.Server.IsValid() {
+				l.ips = []netip.Addr{b.Server}
+			}
+			lines = append(lines, l)
+		}
+	}
 	// Each request takes a new local port. Reusing one that is still closing
 	// would make connections fail that the path would have carried.
 	total := t.Requests * len(lines)
@@ -109,6 +161,9 @@ func (e *Env) RunShort(ctx context.Context, t *config.Target, family string, pro
 			break
 		}
 		l := lines[i%len(lines)]
+		if l.refusal() != 0 {
+			continue // the backup line's: the main line keeps its pace
+		}
 		wg.Go(func() {
 			r := e.RunFlow(ctx, FlowSpec{Probe: config.KindHTTPShort, Batch: batch, Target: t, Index: i, Family: family, URL: p.url,
 				Header: p.hdr, IP: l.ips[i/len(lines)%len(l.ips)], Dial: l.dial, Timeout: t.Timeout.D(), Small: true, TSOverlay: start})
@@ -122,8 +177,24 @@ func (e *Env) RunShort(ctx context.Context, t *config.Target, family string, pro
 	if ctx.Err() != nil {
 		return nil, ctx.Err()
 	}
-	if code := lines[0].refusal(); code != 0 {
+	main := lines[0]
+	if code := main.refusal(); code != 0 {
 		return &ShortResult{Refused: code}, nil
 	}
-	return &ShortResult{Lines: []record.Short{lines[0].result(t, u.Hostname(), family)}}, nil
+	out.Lines = []record.Short{main.result(t, u.Hostname(), family)}
+	if len(lines) == 1 {
+		return out, nil
+	}
+	backup := lines[1]
+	switch proof := compareLines(main, backup); {
+	case backup.refusal() != 0:
+		out.BackupDropped = fmt.Sprintf("the server refused a request with HTTP %d", backup.refusal())
+	case proof == record.LineSame:
+		out.BackupDropped = "the router changed lines during the check: the server saw the same public address over both"
+	default:
+		r := backup.result(t, u.Hostname(), family)
+		r.Line = proof
+		out.Lines = append(out.Lines, r)
+	}
+	return out, nil
 }
````

Change `internal/run/run.go`:

````diff
--- a/internal/run/run.go
+++ b/internal/run/run.go
@@ -178,9 +178,11 @@ func (r *Runner) Run(ctx context.Context, p Plan) *Report {
 	gw0 := r.gateway(ctx, st)
 	opticsRx, opticsLow := r.optics(ctx, st)
 	r.idlePings(ctx, st, p.Pings)
+	second := p.Shorts
 	if r.Opts.FollowUps {
-		r.findBackups(ctx, st, p.Downloads)
+		second = slices.Concat(second, p.Downloads)
 	}
+	r.findBackups(ctx, st, second)
 
 	// Before the downloads: a full queue would delay these too.
 	r.shortRequests(ctx, st, p.Shorts)
@@ -469,7 +471,7 @@ func (r *Runner) shortRequests(ctx context.Context, st *runState, ts []*config.T
 			if ctx.Err() != nil || st.refused(t) {
 				break
 			}
-			res, err := r.Env.RunShort(ctx, t, fam, func(backup bool, done, total int) {
+			res, err := r.Env.RunShort(ctx, t, fam, st.backups[t.Name], func(backup bool, done, total int) {
 				st.emit(ShortProgress{Target: t.Name, Backup: backup, Done: done, Total: total})
 			})
 			done := ShortDone{Target: t.Name}
@@ -483,6 +485,9 @@ func (r *Runner) shortRequests(ctx context.Context, st *runState, ts []*config.T
 					st.note("%s refused a short request with HTTP %d; the check stopped there and has no result", t.Name, res.Refused)
 				}
 			default:
+				if res.BackupDropped != "" {
+					st.skip("short requests to "+t.Name+" over the backup line", res.BackupDropped)
+				}
 				done.Lines = res.Lines
 				st.rep.Short = append(st.rep.Short, res.Lines...)
 			}
````

- [ ] **Step 4: Run the tests and see them pass**

```bash
go test ./internal/probe ./internal/run ./internal/ui -run 'Short|CompareLines'
```

Expected: PASS (`ok` for each package).

- [ ] **Step 5: Check and commit**

```bash
gofmt -l . && make vet && make test
```

Expected: `gofmt` lists nothing, `vet` prints no finding, every package is `ok`.

```bash
git add internal/probe/short.go internal/probe/short_test.go internal/run/run.go internal/run/short_test.go internal/ui/testdata/final_short_dropped.golden internal/ui/testdata/final_short_two_lines.golden internal/ui/testdata/final_short_unproven.golden internal/ui/ui_test.go
```

```bash
git commit -m "feat: run the short-request check over both internet lines"
```

---

### Task 11: Document the second line and `--short`

The pfSense steps come from general knowledge of pfSense and have not been tried; the text says so.

**Files:**
- Modify: `AGENTS.md` (lines 77, 79)
- Modify: `docs/architecture.md` (lines 9, 24, 55, 154)
- Modify: `docs/configuration.md` (lines 97, 101, 106, 116, 146, 149, 160, 171)
- Modify: `docs/diagnosis.md` (lines 174, 225-227, 285)
- Modify: `docs/usage.md` (lines 18, 107, 121-122, 123, 154)

**Interfaces:**
- Consumes: the behaviour of Tasks 2 to 10
- Produces: nothing

- [ ] **Step 1: Write the documentation**

Change `AGENTS.md`:

````diff
--- a/AGENTS.md
+++ b/AGENTS.md
@@ -74,9 +74,17 @@ rules and thresholds.
 - **Respect the rate limits** in `config.RateLimitViolation` (ICMP 5/s,
   batches of at most 16) and `run.Options.Validate` (repeats of one target at
   least 15 s apart). Each `tcp_connect` target connects once per family per
-  run. Faster probes get rate-limited by CDNs and read as loss that is not
+  run. `http_short` is the exception: at most 5 requests a second and 400 per
+  line, only with `--short`. Faster probes get rate-limited by CDNs and read as loss that is not
   there. Tests must not probe public hosts; use `httptest` servers on
   loopback.
+- **A backup result counts only when `Retest.Line` or `Short.Line` is
+  `LineProven`.** Never treat `LineUnproven` or an empty value as another
+  line. The public addresses compared for it are never printed, logged or put
+  in a record.
+- **Normal tests stay off reserved addresses** (`plugins.alt_path.addresses`):
+  resolve names through `Env.DNS`, which removes them. A refusal by one
+  (`Batch.Backup`) never marks the target as refused.
 - **Rule order in `internal/assess/rules.go` matters.** Specific rules come
   first; pattern 1 is last before the fallback. After any change,
   `TestMotivatingAssess` must still give pattern 1, "ISP network or
````

Change `docs/architecture.md`:

````diff
--- a/docs/architecture.md
+++ b/docs/architecture.md
@@ -7,6 +7,7 @@ verdict. Nothing is stored between runs.
 ```text
 check ─► run.MakePlan ─► run.Runner.Run
                            │ pre-flight: validate, link, privileges, idle ping
+                           │ short requests (--short)
                            │ batches (probe.Env, one target at a time) + ping under load
                            │ upload / long / ndt7
                            │ follow-ups: re-tests, traceroute, capture gaps
@@ -21,7 +22,7 @@ check ─► run.MakePlan ─► run.Runner.Run
 | --- | --- | --- |
 | `cmd/stallhound` | CLI: `check`, `targets`, `version`; flags, signals, choosing the live or plain view | `config`, `evidence`, `probe`, `run`, `ui` |
 | `internal/config` | YAML loading and the config path, built-in targets (`builtin.yaml`), defaults, validation, rate-limit rules | — |
-| `internal/record` | The in-memory record types: `Conn`, `Retest`, `Capture`, `Obs` | — |
+| `internal/record` | The in-memory record types: `Conn`, `Retest`, `Short`, `Capture`, `Obs` | — |
 | `internal/tcpinfo` | `Sample`, the per-connection `Sampler`, the Linux `TCP_INFO` and macOS `TCP_CONNECTION_INFO` readers, `Derive` | — |
 | `internal/classify` | Connection class rules and batch statistics | `config`, `record` |
 | `internal/probe` | The instrumented dialer and every probe; ping, traceroute, link detection, DNS and ASN lookups, the follow-up re-tests, the per-run refusal list and byte counter | `tcpinfo`, `classify`, `record`, `config` |
@@ -52,7 +53,11 @@ named, plus one control and the ping targets when you named some.
    probed, with a note. A `tcp_connect` check is skipped, with a note, in a
    family its host has no address in. Read the gateway and optics plugins.
    Ping each group's ping target for 3 seconds to get an idle baseline, at
-   56 bytes and at 1472 bytes with Don't Fragment.
+   56 bytes and at 1472 bytes with Don't Fragment. With the `alt_path` plugin,
+   work out how each target is reached over the second line
+   (`probe.Env.FindBackup`), and check that a reserved address serves it.
+   `--short` runs its requests here (`probe.Env.RunShort`), before the
+   downloads, because a full queue would delay them too.
 2. **Batches.** One target at a time, so batches do not compete for the
    link: the downloads, then the uploads. Each batch has a ping to its group running alongside, which gives
    the loaded latency. `tcp_connect` checks run alongside the first
@@ -151,7 +156,8 @@ without them goes on without a capture.
 not read the clock. `summary.go` reduces each batch to counts (bad
 connections, out-of-order, stalls, edges, and so on); `rules.go` holds
 `diagnose`, one function that tries the rules in a fixed order for each
-group with a bad batch. See [Diagnosis](diagnosis.md) for the rules.
+group with a bad batch. `short.go` judges the short-request check by itself,
+after those rules. See [Diagnosis](diagnosis.md) for the rules.
 
 ## Platform split
 
````

Change `docs/configuration.md`:

````diff
--- a/docs/configuration.md
+++ b/docs/configuration.md
@@ -94,16 +94,17 @@ target came from.
 | `kind` | all | required | One of the kinds below |
 | `group` | all | `ungrouped` (`service` for `tcp_connect`, `mlab` for `ndt7`) | Content network or provider group |
 | `families` | all but `ndt7` | `[ipv4, ipv6]`, or `[ipv4]` with `ipv6: false` | IP families to probe, as separate batches |
-| `url` | `http_parallel`, `http_long`, `upload` | required | `http://` or `https://` |
+| `url` | `http_parallel`, `http_long`, `upload`, `http_short` | required | `http://` or `https://` |
 | `auth` | `http_parallel`, `http_long` | none | `ghcr_anonymous`: fetch an anonymous pull token for a `https://ghcr.io/v2/<repo>/blobs/<digest>` URL |
 | `flows` | `http_parallel` | `8` | Connections per batch, from 1 to 16 (`-n` overrides it) |
 | `range` | `http_parallel` | `20MiB` | Bytes requested per connection (`--size` overrides it, and also rewrites a `bytes=` query parameter in the URL, as in cloudflare's `__down?bytes=N`, which ignores Range) |
-| `timeout` | `http_parallel`, `upload`, `tcp_connect` | `15s`, `30s`, `5s` | Per-connection deadline. Must be above zero |
+| `timeout` | `http_parallel`, `upload`, `tcp_connect`, `http_short` | `15s`, `30s`, `5s`, `5s` | Per-connection deadline. Must be above zero |
+| `requests` | `http_short` | `200` | Requests over each internet line, from 100 to 400 |
 | `duration` | `http_long` | `60s` | How long the connection is held. Must be above zero |
 | `rate_mbps` | `http_long` | `200` | Download rate cap. Must be above zero |
 | `size` | `upload` | `20MiB` | Bytes posted (`--size` overrides it) |
 | `addr` | `icmp`, `tcp_connect` | required | Host for `icmp`; `host:port` for `tcp_connect` |
-| `rate` | `icmp` | `5` | Echoes per second, shared between the 56-byte and 1472-byte sizes. Above zero, at most 5 |
+| `rate` | `icmp`, `http_short` | `5` | Echoes per second, shared between the 56-byte and 1472-byte sizes; or requests per second, shared between the internet lines. Above zero, at most 5 |
 | `tls` | `tcp_connect` | on for port 443 | Force or skip the TLS handshake |
 
 ### Kinds
@@ -114,6 +115,7 @@ target came from.
 | `http_long` | With `--long` | One connection held for `duration` at `rate_mbps` |
 | `upload` | After the downloads of each round, `--repeat` times, unless `--no-up` | HTTP POST of `size` bytes to a sink |
 | `ndt7` | With `--ndt7` | M-Lab NDT download and upload. The run prints the speeds; the server's retransmission ratio is measured but not used in the verdict |
+| `http_short` | With `--short`, once, before the downloads | `requests` small requests, each on a new connection, over the main line and, with the `alt_path` plugin, the backup line in turn. Counts the slow ones. The URL should be a small page; one that reports the public address a request came from in a line `ip=…`, as Cloudflare's `/cdn-cgi/trace` does, also shows which line was used |
 | `icmp` | Before and during the batches of its `group` | Echo at 56 and 1472 bytes (1452 over IPv6), Don't Fragment set on the large size. Gives the idle baseline, then the latency and loss under load |
 | `tcp_connect` | Once per family, alongside the first download batch | Full TCP connect, plus TLS where applicable |
 
@@ -144,9 +146,13 @@ target or option that breaks them:
 | --- | --- |
 | `icmp` target | `rate` above 5 per second |
 | `http_parallel` target, or `-n` | more than 16 flows per batch |
+| `http_short` target | `rate` above 5 per second, or more than 400 requests |
 | `--every` | below 15 s between repeats of one target |
 
-Each `tcp_connect` target connects once per family per run.
+Each `tcp_connect` target connects once per family per run. `http_short` is the
+one kind that connects to a server many times, which is why it needs `--short`.
+Each of its requests uses its own local port, so `capture.port_range` must have
+as many ports as it makes requests: 400 by default with two lines.
 
 ## `plugins`
 
@@ -157,7 +163,7 @@ been checked against real hardware.
 | --- | --- | --- |
 | `wan_capture` | `ssh` (e.g. `admin@pfsense.lan`), `interface` (the router's WAN interface), `seconds` (default 30, at least 1) | Runs `tcpdump` on the router over SSH during a follow-up and records where loss first appears. It is used only together with the packet capture on this computer (run with `sudo`), which is what tells the test's own connections from other devices' |
 | `gateway` | `ssh`, `command` (default `pfSsh.php playback gatewaystatus`) | Reads gateway status before and after the run; a change is treated as a failover |
-| `alt_path` | `source_ip` | A second address on this computer that the router routes out the backup WAN; used by the backup-WAN re-test |
+| `alt_path` | One of `addresses` and `source_ip` | A second internet line, for the backup-line re-test and `--short`. See [A second internet line](#a-second-internet-line) |
 | `optics` | `kind` (default `bgw320_http`; accepted but not used yet), `url`, `rx_pattern`, `tx_pattern`, `low_threshold` (default 0.5) | Reads optical receive power from the ISP gateway's status page once, at the start of the run |
 
 The SSH plugins run `ssh -o BatchMode=yes`, so you need a key the router
@@ -169,6 +175,63 @@ The optics defaults target an AT&T BGW320 at
 layout and its units are not verified; each pattern is a regular expression
 whose first capture group is the number, and you may need to adjust it.
 
+### A second internet line
+
+`alt_path` tells stallhound how to send a test over your backup line. The
+router does the sending; stallhound does not change its settings. Set one of:
+
+- `addresses`: server addresses that the router sends out the backup line. This
+  computer needs no change.
+- `source_ip`: a second address of this computer that the router sends out it.
+
+```yaml
+plugins:
+  alt_path:
+    addresses:
+      speed.cloudflare.com: 172.67.70.1
+      deb.debian.org: 151.101.194.132
+```
+
+Each key is the server name of a target's URL, after redirects. The address
+must serve that name:
+
+- For `speed.cloudflare.com`, `172.67.70.1` worked on 2026-12-23. Some other
+  Cloudflare addresses answer HTTP 403.
+- For `deb.debian.org`, use one of the name's own addresses
+  (`dig +short deb.debian.org`). Other addresses of its content network fail
+  the certificate check.
+
+stallhound asks each address for one byte before the tests, and lists the
+backup test under `Not run`, with the reason, when it does not answer. No normal
+test uses a reserved address, whatever name it belongs to. A target whose own
+address is reserved is refused.
+
+On pfSense, for each address:
+
+1. Under **System > Routing > Static Routes**, add the address with a `/32`
+   mask, and choose the backup line's gateway.
+2. If the firewall rule that lets your computer out names a gateway or a
+   gateway group, that rule wins over the static route. Add a rule above it for
+   the same address that names the backup gateway.
+
+**Every device on your network then reaches these addresses over the backup
+line**, not only stallhound.
+
+stallhound checks which line was used by asking Cloudflare's `/cdn-cgi/trace`
+page, over both lines, which public address it sees:
+
+| What it sees | What happens |
+| --- | --- |
+| Two addresses | The backup result counts |
+| The same address | The backup result is dropped, with the reason under `Not run`: the route is missing, or the router has switched to the backup line |
+| No answer, or no address translation on your router | The result is shown, marked as not shown to use the other line, and changes nothing |
+
+It compares the addresses in memory and never prints or logs them. With
+`addresses`, each server has to have that page itself. `deb.debian.org` does
+not, so its backup re-tests are always shown and never counted.
+
+This has not been tried with a real router and two lines.
+
 ## Keys that are refused
 
 These belonged to the old background agent. stallhound rejects them with
````

Change `docs/diagnosis.md`:

````diff
--- a/docs/diagnosis.md
+++ b/docs/diagnosis.md
@@ -172,6 +172,9 @@ If no group had a bad batch but ping latency rose by a median of more than
 at medium confidence: the transfers were healthy, and the queue at your
 bottleneck fills under load.
 
+Pattern 14 comes from the short-request check alone; see
+[Delayed short requests](#delayed-short-requests).
+
 Patterns 3 and 5 are not verdicts. Pattern 3 (interconnect congestion at the
 same hours on several days) needs history, so one run cannot find it; loss
 confined to one network comes out as pattern 1 or 6. Pattern 5 (a local
@@ -222,9 +225,45 @@ groups were clean: a test server can be slow by itself. Then:
   a fault fixed to that connection's route: it may come and go, or show only
   while transfers run in parallel. Those few repeats do not lower the
   confidence by themselves.
-- An alternate-path re-test of at least four connections that was clean
-  through the backup WAN raises it one level; one that was also bad lowers it
-  one level.
+- A backup-line re-test of at least four connections changes it only when it
+  was shown to use the other line. One that was also bad lowers it one level.
+  One that was clean raises it one level with `source_ip`. With `addresses` it
+  went to another server address, so it raises it only when the `other_edges`
+  re-test had bad connections too; otherwise a fault in the first server
+  explains the result as well.
+
+### Delayed short requests
+
+`--short` finds a fault that downloads and pings miss: a few percent of small
+requests wait for a lost packet to be sent again. A request is **slow** when its
+first byte takes at least 150 ms longer than the median of its own line, or when
+it fails or times out. A line is **affected** when at least 3 of its requests,
+and at least 1%, were slow.
+
+| Main line | Backup line | Segment | Confidence |
+| --- | --- | --- | --- |
+| Affected | Shown to be another line, not affected, and the difference is unlikely to be chance | The main line, or its provider's path to that content network | Medium |
+| Affected | The same, but the difference can be chance | The same | Low |
+| Affected | Affected | Something both share: this computer, the LAN, the router or the content network | Low |
+| Affected | Not tested, or not shown to be another line | Unknown | Low |
+| Not affected | Affected | No verdict; a hint names the backup line | |
+
+"Unlikely to be chance" is a one-sided Fisher exact test on the two slow counts,
+below 0.05. With 200 requests over each line that takes 5 slow against 0, 7
+against 1 or 9 against 2.
+
+What 200 requests can show, if slow requests are independent:
+
+| True share of slow requests | Chance the line is called affected |
+| --- | --- |
+| 0.15% | 0.4% |
+| 0.5% | 8% |
+| 1% | 32% |
+| 2.5% | 88% |
+| 5% | 99.8% |
+
+So a clean result means no delays were seen in 200 requests, not that the line
+has none.
 
 ### The confidence cap
 
@@ -282,7 +321,7 @@ none was bad:
 | `fixed_port` | Four connections, one after another, from the affected connection's local port to the same edge | A per-connection path fault follows the port; a line fault does not |
 | `family_swap` | A batch over the other IP family | Whether one family is affected |
 | `repeat` | For an upload, instead of the others: the same upload twice more, to the same server | Whether the upload is bad again |
-| `alt_path` | A batch from the `alt_path` source address, routed out the backup WAN | Clean results clear the host, the LAN and the target |
+| `alt_path` | A batch over the backup line: from the `alt_path` source address, or to its reserved server address | When it was shown to use the other line, clean results clear this computer and the LAN, and with a source address the target too |
 | server ping | 56-byte pings to the affected edge IP for 8 s, five a second, with nothing else running | Whether packets to that server are lost with no load at all. The run's other pings go to fixed hosts and say nothing about it |
 
 They run in this order. The fixed-port repeats come before the other edges
````

Change `docs/usage.md`:

````diff
--- a/docs/usage.md
+++ b/docs/usage.md
@@ -16,6 +16,14 @@ stallhound says so on the final screen when it is the link in use. At a
 terminal it also asks before it starts (see
 [Questions before the run](#questions-before-the-run)).
 
+If downloads are fine but pages and small requests sometimes hang for a moment,
+add `--short`. It makes 200 small requests to Cloudflare, five a second, and
+counts the slow ones. That adds about 40 seconds. With a
+[second internet line](configuration.md#a-second-internet-line) set up, it tests
+both lines in turn, in about 80 seconds, and says whether the delays follow the
+line. To run only that check, use
+`stallhound --short --no-controls cloudflare-short`.
+
 A default run moves about 2 GB. Use `--size 5MiB` or `-n 4` on a slow or
 metered connection.
 
@@ -105,6 +113,9 @@ rest of the run, because a refusal says nothing about your connection.
 
 Below the table:
 
+- **Short requests**, with `--short`: for each internet line, how many requests
+  were sent, the median and slowest time to the first byte, and how many were
+  slow: at least 150 ms over that line's median, or without an answer.
 - **Bad connections**: what was measured on each, the slowest three of a
   target first. `-v` lists every connection.
 - **Re-tests of** a target: the follow-up tests that ran (see below), and a
@@ -118,9 +129,10 @@ Below the table:
   built-in servers that are not on a content network are listed as
   "independent test servers".
 - **Because**: the measurements behind the verdict.
-- **Hint**: a suggestion that is not a verdict. The one that exists today
-  is shown when out-of-order packets appeared on every target: "If your
+- **Hint**: a suggestion that is not a verdict. One is shown when
+  out-of-order packets appeared on every target: "If your
   firewall shapes traffic, disable the shaper and run stallhound again."
+  Another says when only your backup line delayed short requests.
 - **Next**: commands that would settle it. When that target refused requests
   during the run, it says to wait first. With more than one verdict they
   name a target of the one the run is surest of. A URL you gave is repeated
@@ -151,7 +163,7 @@ against the same target:
 | Same source port | Four connections, one after another, from the bad connection's local port to the same server. If they are bad again, the fault follows the connection's address and port, which is what a per-connection path fault does |
 | Its other servers | Whether the other addresses of the same content network are clean |
 | Over IPv4, or over IPv6 | Whether only IPv4 or only IPv6 is affected |
-| Backup WAN | With the `alt_path` plugin: whether the same transfer is clean through your backup connection, which clears this computer, your LAN and the target |
+| Backup WAN | With the `alt_path` plugin: whether the same transfer is clean through your backup line, which clears this computer and your LAN. It counts only when it was shown to use that line |
 | Same upload again | For a bad upload, instead of the tests above: the upload twice more, one after another |
 
 Then it pings the affected server itself for 8 seconds, with nothing else
````

- [ ] **Step 2: Read the changed sections once as rendered Markdown**

Check that the tables line up and that these links resolve: `configuration.md#a-second-internet-line`, `diagnosis.md#delayed-short-requests`.

- [ ] **Step 3: Check and commit**

```bash
gofmt -l . && make vet && make test
```

Expected: `gofmt` lists nothing, `vet` prints no finding, every package is `ok`.

```bash
git add AGENTS.md docs/architecture.md docs/configuration.md docs/diagnosis.md docs/usage.md
```

```bash
git commit -m "docs: describe the second internet line and --short"
```

---

## After the last task

- [ ] **Run the check once against the real server** (about 45 s, 1 MB):

```bash
go run ./cmd/stallhound --plain --short --no-controls cloudflare-short
```

Expected: a `Short requests   speed.cloudflare.com` block with `main line   200 sent`. The prototype gave a median of 57 ms, a slowest of 88 ms and 0 slow.

- [ ] **Run it with a reserved address and no route on the router.** Put this in a file outside the repository and pass it with `--config`:

```yaml
plugins:
  alt_path:
    addresses:
      speed.cloudflare.com: 172.67.70.1
```

Expected: under `Not run`, "both tests would use the same line". The prototype gave exactly this.

- [ ] **On the network with two lines**, add the static route from `docs/configuration.md` and run it again. Expected: two rows, main line and backup line. **Nobody has done this yet.** Also unplug the backup line once and note what pfSense does with the address. Until both are done, `alt_path` stays on the unverified list in `AGENTS.md`.

## Where each part of the spec is done

| Spec section | Task |
| --- | --- |
| Configuration and its refusals | 4 |
| Reserved addresses stay out of normal tests | 5 |
| Pre-flight check of the address; refusals that do not count | 6 |
| Showing which line was used | 3 (`source_ip`), 6 (`addresses`) |
| Effect on the verdict | 2 |
| `http_short`, its limits and the built-in target | 7 |
| Counting slow requests | 9; the comparison in 10 |
| Verdict table and Fisher test | 8 |
| On screen, `Next`, exit code | 9, 10 |
| Docs and `AGENTS.md` | 4 (`config.example.yaml`), 9 (help text), 11 |
