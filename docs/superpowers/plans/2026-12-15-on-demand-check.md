# On-demand stallhound Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn stallhound from a background Linux agent into a `stallhound check` command for macOS and Linux that runs parallel transfers on demand, shows each connection live in the terminal, and ends with a verdict on screen.

**Architecture:** The measurement core stays: `probe` (instrumented dialer, batches, ICMP, traceroute, follow-up re-tests), `tcpinfo` (kernel statistics and `Derive`), `classify`, `evidence` (capture ring and pcap gap analysis) and `plugins`. The agent, metrics, report, record I/O and evidence bundles are deleted. A new pure `assess` package replaces the episode engine. A new `run` package orchestrates one run and emits events. A new `ui` package renders them live or as plain text and prints the final screen. `cmd/stallhound` wires these together.

**Tech Stack:** Go 1.27.5, `golang.org/x/sys/unix`, `golang.org/x/net` (`bpf`, `icmp`, `ipv4`, `route`), `golang.org/x/term` (new), `pro-bing`, `gopacket` (`afpacket`, `pcapgo`, `layers`), `yaml.v3`.

**Spec:** `docs/superpowers/specs/2026-12-15-on-demand-check-design.md`. Read it before starting any task.

## Global Constraints

- Static binary: `CGO_ENABLED=0`. Add no dependency that needs cgo.
- Targets: linux/amd64, linux/arm64, darwin/arm64, darwin/amd64. Code that works on only one system goes behind a build tag, with a stub for other systems, so the suite builds everywhere.
- Absent is not zero. A kernel field the OS did not report stays absent (`Sample.Get` returns `ok == false`); derived metrics are nil pointers. Never default a missing reading to 0.
- `internal/assess` never calls `time.Now`; it is a pure function of its input.
- Transfer connections are opened only through `probe.Env.Dial` (or `RunFlow`). One flow is one TCP connection: keep-alives and HTTP/2 stay disabled.
- Captures hold probe traffic only: keep the kernel filter on the probe port range and `Capturer.ours`.
- Rate limits: ICMP at most 5/s per target; one connect per 10 s per target; at most 16 connections per batch; repeats of one target at least 15 s apart.
- HTTP 429 or 403 drops that target for the rest of the run.
- Tests never probe public hosts. Use `httptest` servers on loopback.
- Exit codes of `check`: 0 when there is no fault, 1 when the verdict names a fault, 2 on a usage or runtime error.
- Colour is off when `NO_COLOR` is set or stdout is not a terminal.
- Before every commit run `make vet` and `make test`; both must pass. From Task 12 on, `make vet` also vets darwin.
- Commit subjects are conventional commits (`feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `ci:`, `build:`).
- The `wan_capture`, `gateway`, `optics` and `alt_path` plugins, `ndt7`, IPv6 paths, the macOS BPF reader and the macOS Don't Fragment ping have not been checked on real hardware. Say so in comments and docs; do not claim they work.

## File map

| Path | Change | Responsibility |
| --- | --- | --- |
| `internal/agent/`, `internal/metrics/`, `internal/report/`, `internal/diagnose/` | delete | Agent-only, or replaced by `assess` |
| `deploy/`, `Dockerfile`, `testdata/motivating/` | delete | Agent deployment and replay data |
| `config.example.yaml` | create (from `deploy/config.example.yaml`) | Example user config |
| `internal/config/config.go` | modify | Trimmed keys, strict parse, agent-key refusal, merge with built-ins |
| `internal/config/builtin.yaml` | create | Built-in targets, embedded |
| `internal/config/paths.go` | create | Config file location, `Load` |
| `internal/record/record.go` | modify | In-memory types only |
| `internal/tcpinfo/sample.go`, `derive.go` | modify | New fields, `Last`, `OOO`, macOS fallbacks |
| `internal/tcpinfo/sampler_darwin.go` | create | `TCP_CONNECTION_INFO` reader |
| `internal/probe/budget.go` | rewrite | Per-run byte counter and refusal list |
| `internal/probe/followup.go` | create | Follow-up re-tests (moved from `evidence/bundle.go`) |
| `internal/probe/link*.go` | create | Default interface, Wi-Fi or Ethernet, link speed |
| `internal/probe/icmp.go`, `icmp_darwin.go`, `icmp_other.go` | create | Pings with in-flight handling, macOS Don't Fragment pinger, privilege check |
| `internal/probe/watch.go` | create | Live flow notifications for the UI |
| `internal/evidence/capture_darwin.go` | create | BPF reader for macOS |
| `internal/assess/` | create | `Run`, `Result`, `Assess`, ported rules |
| `internal/run/` | create | Plan, orchestration, events, report |
| `internal/ui/` | create | Plain and live renderers, final screen |
| `cmd/stallhound/main.go` | rewrite | `check`, `targets`, `version` |
| `Makefile`, `.github/workflows/*.yml` | modify | darwin builds, macOS CI |
| `README.md`, `docs/*.md`, `AGENTS.md`, `spec.md` | modify | Documentation |

---

### Task 1: Remove the background agent

Deletes everything that only served the long-running agent. The re-tests move from `evidence/bundle.go` into `probe`, because the run needs them. `main.go` becomes a stub until Task 11. The build stays green throughout.

**Files:**
- Delete: `internal/agent/`, `internal/metrics/`, `internal/report/`, `internal/evidence/bundle.go`, `deploy/stallhound.service`, `deploy/k3s.yaml`, `deploy/grafana-dashboard.json`, `Dockerfile`, `testdata/motivating/`
- Move: `deploy/config.example.yaml` → `config.example.yaml`
- Create: `internal/probe/followup.go`, `internal/probe/followup_test.go`
- Modify: `cmd/stallhound/main.go` (stub), `internal/record/record.go` (drop I/O), `internal/sim/sim_test.go`, `internal/config/config_test.go` (example path), `Makefile` (drop `docker`), `go.mod`/`go.sum` (tidy)

**Interfaces:**
- Produces: `func (e *Env) FollowUps(ctx context.Context, s FollowUpSpec) ([]record.Retest, []*Batch)` and `type FollowUpSpec struct { Target *config.Target; Conn *record.Conn; AltPath *config.AltPath }` in package `probe`.

- [ ] **Step 1: Write the failing test for `FollowUps`**

Create `internal/probe/followup_test.go`:

```go
package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mm503/stallhound/internal/record"
)

// rangeServer serves 1 MiB of zeros for any Range request.
func rangeServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Range", "bytes 0-1048575/1048576")
		w.Header().Set("Content-Length", "1048576")
		w.WriteHeader(http.StatusPartialContent)
		w.Write(make([]byte, 1<<20))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A bad connection to the only edge gets an edge-pinned batch and a
// fixed-source-port repeat. "Other edges" is skipped (there is none), and
// so is the family swap (the target is IPv4 only).
func TestFollowUpsOnOneEdge(t *testing.T) {
	srv := rangeServer(t)
	e := testEnv(t, fmt.Sprintf("  - {name: lo, group: g, kind: http_parallel, url: %q, range: 1MiB, families: [ipv4]}\n", srv.URL))
	tgt := e.Cfg.Target("lo")
	bad := &record.Conn{Target: "lo", Group: "g", Family: "ipv4", Remote: srv.Listener.Addr().String(), Local: "127.0.0.1:47555"}

	rs, bs := e.FollowUps(context.Background(), FollowUpSpec{Target: tgt, Conn: bad})

	var kinds []string
	for _, r := range rs {
		kinds = append(kinds, r.Kind)
		if r.Group != "g" || r.Bad != 0 {
			t.Errorf("%s: group %q, %d bad; want group g, 0 bad", r.Kind, r.Group, r.Bad)
		}
	}
	if fmt.Sprint(kinds) != "[edge_pin fixed_port]" {
		t.Fatalf("re-tests = %v, want [edge_pin fixed_port]", kinds)
	}
	if len(bs) != 2 {
		t.Fatalf("%d batches, want 2", len(bs))
	}
	for _, c := range bs[0].Conns {
		if c.Retest != record.RetestEdgePin {
			t.Errorf("edge-pin connection has Retest %q", c.Retest)
		}
	}
}
```

- [ ] **Step 2: Run it to verify it fails**

Run: `go test ./internal/probe/ -run TestFollowUpsOnOneEdge`
Expected: FAIL to compile: `e.FollowUps undefined`.

- [ ] **Step 3: Create `internal/probe/followup.go`**

This is `Manager.retests` from `internal/evidence/bundle.go`, with the bundle hooks removed and every test always run.

```go
package probe

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// FollowUpSpec says what to re-test after a bad connection.
type FollowUpSpec struct {
	Target  *config.Target
	Conn    *record.Conn    // the worst connection of the bad batch
	AltPath *config.AltPath // optional: a source address routed out the backup WAN
}

// FollowUps runs the follow-up re-tests for one bad connection, in order:
// edge pinning, the CDN's other edges, a fixed source port, a family swap
// and the alternate path. It returns one result per test that ran and the
// batches, for display. Re-test connections carry Conn.Retest, so they never
// count toward a verdict's bad shares.
func (e *Env) FollowUps(ctx context.Context, s FollowUpSpec) ([]record.Retest, []*Batch) {
	t := s.Target
	if t.Kind != config.KindHTTPParallel || s.Conn == nil {
		return nil, nil
	}
	remote, err := netip.ParseAddrPort(s.Conn.Remote)
	if err != nil {
		return nil, nil
	}
	edge := remote.Addr().Unmap()
	localPort := 0
	if local, err := netip.ParseAddrPort(s.Conn.Local); err == nil {
		localPort = int(local.Port())
	}
	family := s.Conn.Family
	var (
		out     []record.Retest
		batches []*Batch
	)
	run := func(kind, fam string, o BatchOpts, note string) {
		if ctx.Err() != nil || e.Budget.BackedOff(t.Name) {
			return
		}
		o.Retest = kind
		b := e.RunParallel(ctx, t, fam, o)
		if b == nil {
			return
		}
		batches = append(batches, b)
		out = append(out, summarizeRetest(kind, t, edge, fam, o.LocalPort, note, b))
	}
	run(record.RetestEdgePin, family, BatchOpts{PinIP: edge}, "")
	run(record.RetestOtherEdges, family, BatchOpts{ExcludeIP: edge}, "")
	if localPort != 0 {
		run(record.RetestFixedPort, family, BatchOpts{PinIP: edge, LocalPort: localPort, Flows: 4}, "")
	}
	other := "ipv6"
	if family == "ipv6" {
		other = "ipv4"
	}
	if slices.Contains(t.Families, other) {
		run(record.RetestFamilySwap, other, BatchOpts{}, "")
	}
	if ap := s.AltPath; ap != nil {
		if src, err := netip.ParseAddr(ap.SourceIP); err == nil && src.Is4() == (family == "ipv4") {
			run(record.RetestAltPath, family, BatchOpts{SourceIP: ap.SourceIP}, "from "+ap.SourceIP)
		}
	}
	return out, batches
}

func summarizeRetest(kind string, t *config.Target, edge netip.Addr, fam string, port int, note string, b *Batch) record.Retest {
	r := record.Retest{Kind: kind, Target: t.Name, Group: t.Group, Edge: edge.String(), Family: fam,
		LocalPort: port, Total: len(b.Conns), Note: note}
	var sum float64
	n, refused := 0, 0
	for _, c := range b.Conns {
		if kind == record.RetestFixedPort && c.ErrKind == record.ErrConnect {
			// Reusing one port to one server can be refused while the
			// previous connection lingers in a NAT or TIME_WAIT table.
			// That says nothing about the path, so it is not counted.
			r.Total--
			refused++
			continue
		}
		if record.IsBad(c.Class) {
			r.Bad++
		}
		if c.OOORatio != nil {
			sum += *c.OOORatio
			n++
		}
	}
	if n > 0 {
		r.MeanOOO = new(sum / float64(n))
	}
	if refused > 0 {
		r.Note = fmt.Sprintf("%d of %d repeats could not connect from the reused port and are not counted", refused, len(b.Conns))
	}
	return r
}
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `go test ./internal/probe/ -run TestFollowUpsOnOneEdge -v`
Expected: PASS.

- [ ] **Step 5: Delete the agent-only code and files**

```bash
git rm -r -q internal/agent internal/metrics internal/report internal/evidence/bundle.go \
  deploy/stallhound.service deploy/k3s.yaml deploy/grafana-dashboard.json Dockerfile testdata/motivating
git mv deploy/config.example.yaml config.example.yaml
```

- [ ] **Step 6: Strip the JSONL I/O from `internal/record/record.go`**

Delete the `Writer` type and everything that belongs to it: `NewWriter`, `(*Writer).write`, `(*Writer).Conn`, `(*Writer).Obs`, `(*Writer).Close`, `(*Writer).Prune`. Also delete the `Read` function. Then remove the imports that are no longer used (`bufio`, `encoding/json`, `fmt`, `os`, `path/filepath`, `sort`, `strings`, `sync`; keep `net` and `time`). Update the package comment so it says the types are in-memory records of one run.

- [ ] **Step 7: Replace `cmd/stallhound/main.go` with a stub**

```go
// Command stallhound diagnoses intermittent per-connection transfer faults
// on a home connection, on demand.
package main

import (
	"fmt"
	"os"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "version", "-v", "--version":
			fmt.Println("stallhound", version)
			return
		}
	}
	fmt.Fprintln(os.Stderr, "usage: stallhound version")
	os.Exit(2)
}
```

- [ ] **Step 8: Fix the tests that referenced deleted code**

In `internal/sim/sim_test.go`, rename `TestWriteTestdata` to `TestMotivatingShape`. Keep the connection-count and class assertions. Delete everything from `if os.Getenv("STALLHOUND_UPDATE_TESTDATA") == ""` to the end of the function, and remove the `os` import. Update the comment to: `// TestMotivatingShape checks the motivating incident's simulated batches.`

In `internal/config/config_test.go`, change the example path in `TestExampleConfig` from `../../deploy/config.example.yaml` to `../../config.example.yaml`.

In `Makefile`, delete the `docker:` target and its recipe, and remove `docker` from `.PHONY`.

- [ ] **Step 9: Tidy modules and verify**

Run: `go mod tidy && go build ./... && make vet && make test`
Expected: all pass. `go.mod` no longer lists `github.com/prometheus/client_golang`. If `go build` reports a remaining reference to a deleted package, delete that reference too; nothing outside the deleted packages should need them.

- [ ] **Step 10: Commit**

```bash
git add -A
git commit -m "refactor!: remove the background agent

The agent, metrics, ISP report, evidence bundles, JSONL records and the
systemd, k3s and Grafana deployment go. The follow-up re-tests move into
probe.FollowUps for the on-demand run."
```

---

### Task 2: Configuration for on-demand runs

Removes the agent's keys and refuses them by name, compiles in the built-in targets, and adds config-file lookup. The budget shrinks to a per-run byte counter and refusal list. `Host` disappears from records.

**Files:**
- Modify: `internal/config/config.go`, `internal/config/config_test.go`, `config.example.yaml`
- Create: `internal/config/builtin.yaml`, `internal/config/paths.go`, `internal/config/paths_test.go`
- Rewrite: `internal/probe/budget.go`
- Modify: `internal/probe/env.go`, `http.go`, `flow.go`, `reach.go`, `ndt7.go`, `followup.go`, `probe_test.go`, `internal/record/record.go`, `internal/sim/sim.go`

**Interfaces:**
- Consumes: `probe.FollowUps` (Task 1).
- Produces:
  - `config.Parse(b []byte) (*Config, error)`: user YAML merged over the built-ins; `b` may be empty.
  - `config.Load(path string) (*Config, string, error)`: returns the file it read, or `""`.
  - `config.DefaultPath() string`, `config.Builtin() []Target`.
  - `Config.BuiltinTargets *bool`.
  - `Capture.Window`, `Capture.MaxBytes`: internal fields, `yaml:"-"`.
  - `probe.NewBudget() *Budget` with `Add(int64)`, `Used() int64`, `Refuse(target string, code int)`, `Refused(target string) (int, bool)`.
  - `NewEnv` now creates the budget itself.

- [ ] **Step 1: Write the failing config tests**

Create `internal/config/paths_test.go`:

```go
package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltinOnly(t *testing.T) {
	c, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"debian-fastly", "cloudflare-down", "cloudflare-up", "leaseweb-dal",
		"clouvider-dal", "hetzner-ash", "leaseweb-long", "github-ssh", "ghcr-tls", "icmp-cloudflare", "icmp-github", "mlab"} {
		if c.Target(name) == nil {
			t.Errorf("built-in target %s missing", name)
		}
	}
	if got := c.Target("debian-fastly").Flows; got != 8 {
		t.Errorf("defaults not applied to built-ins: flows = %d", got)
	}
}

func TestUserTargetReplacesBuiltin(t *testing.T) {
	c, err := Parse([]byte(`
targets:
  - {name: debian-fastly, group: fastly, kind: http_parallel, url: "https://example.com/big", flows: 4}
  - {name: mine, group: mine, kind: http_parallel, url: "https://example.org/big"}
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Target("debian-fastly").URL != "https://example.com/big" || c.Target("debian-fastly").Flows != 4 {
		t.Errorf("user target did not replace the built-in: %+v", c.Target("debian-fastly"))
	}
	if c.Target("mine") == nil || c.Target("cloudflare-down") == nil {
		t.Error("user target not added, or built-ins lost")
	}
}

func TestBuiltinOff(t *testing.T) {
	c, err := Parse([]byte("builtin_targets: false\ntargets: [{name: a, kind: icmp, addr: 1.1.1.1}]"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Targets) != 1 {
		t.Errorf("%d targets, want only the user's one", len(c.Targets))
	}
}

func TestAgentKeysRefused(t *testing.T) {
	for _, y := range []string{
		`listen: ":9799"`,
		`data_dir: /var/lib/stallhound`,
		`budget: {daily_bytes: 1GiB}`,
		`capture: {window: 60s}`,
		`context: {every: 60s}`,
		`targets: [{name: x, kind: http_parallel, url: "https://example.com/f", every: 15m}]`,
	} {
		_, err := Parse([]byte(y))
		if err == nil || !strings.Contains(err.Error(), "old background agent") {
			t.Errorf("%s: err = %v, want a message naming the old background agent", y, err)
		}
	}
}

func TestLoadMissingDefaultUsesBuiltins(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("SUDO_USER", "")
	c, path, err := Load("")
	if err != nil || path != "" || c.Target("debian-fastly") == nil {
		t.Fatalf("Load(\"\") = %v, %q, %v; want built-ins, no path, no error", c != nil, path, err)
	}
}

func TestLoadDefaultFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("SUDO_USER", "")
	p := filepath.Join(dir, "stallhound", "config.yaml")
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte("targets: [{name: mine, kind: icmp, addr: 1.1.1.1}]"), 0o644)
	c, path, err := Load("")
	if err != nil || path != p || c.Target("mine") == nil {
		t.Fatalf("Load(\"\") = %v, %q, %v; want the file at %s", c != nil, path, err, p)
	}
}

func TestLoadExplicitMissingIsAnError(t *testing.T) {
	if _, _, err := Load(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Fatal("a missing -config file must be an error")
	}
}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `go test ./internal/config/`
Expected: FAIL to compile (`Load` has the wrong arity, `BuiltinTargets` is unknown), or FAIL on the agent keys.

- [ ] **Step 3: Create `internal/config/builtin.yaml`**

```yaml
# Built-in targets. A config file replaces any of them by giving a target
# the same name, and turns them all off with builtin_targets: false.
targets:
  # Fastly: where the motivating stalls happened.
  - {name: debian-fastly, group: fastly, kind: http_parallel, url: "https://deb.debian.org/debian/dists/trixie/main/Contents-amd64.gz"}
  # Cloudflare.
  - {name: cloudflare-down, group: cloudflare, kind: http_parallel, url: "https://speed.cloudflare.com/__down?bytes=20971520"}
  - {name: cloudflare-up, group: cloudflare, kind: upload, url: "https://speed.cloudflare.com/__up", size: 20MiB}
  # Controls: servers that are not on a content network.
  - {name: leaseweb-dal, group: control, kind: http_parallel, url: "http://speedtest.dal13.us.leaseweb.net/1000mb.bin"}
  - {name: clouvider-dal, group: control, kind: http_parallel, url: "https://dal.speedtest.clouvider.net/1g.bin"}
  - {name: hetzner-ash, group: control, kind: http_parallel, url: "https://ash-speed.hetzner.com/1GB.bin"}
  # Runs only with --long.
  - {name: leaseweb-long, group: control, kind: http_long, url: "http://speedtest.dal13.us.leaseweb.net/10000mb.bin", families: [ipv4]}
  # Reachability.
  - {name: github-ssh, kind: tcp_connect, addr: "github.com:22"}
  - {name: ghcr-tls, kind: tcp_connect, addr: "ghcr.io:443"}
  - {name: icmp-cloudflare, group: cloudflare, kind: icmp, addr: 1.1.1.1, families: [ipv4]}
  - {name: icmp-github, group: fastly, kind: icmp, addr: 185.199.109.154, families: [ipv4]}
  # Runs only with --ndt7.
  - {name: mlab, kind: ndt7}
```

- [ ] **Step 4: Rework `internal/config/config.go`**

Apply these changes:

1. Replace the `Config` struct:

```go
type Config struct {
	// BuiltinTargets adds the built-in targets (the default). A config
	// target with the same name as a built-in one replaces it.
	BuiltinTargets *bool    `yaml:"builtin_targets"`
	Sampling       Sampling `yaml:"sampling"`
	Classify       Classify `yaml:"classify"`
	Targets        []Target `yaml:"targets"`
	Capture        Capture  `yaml:"capture"`
	Context        Context  `yaml:"context"`
	DNS            DNS      `yaml:"dns"`
	Plugins        Plugins  `yaml:"plugins"`
	// ASNLookup is "cymru" (default) or "off".
	ASNLookup string `yaml:"asn_lookup"`
	// IPv6 probes over IPv6 as well as IPv4 (default true).
	IPv6 *bool `yaml:"ipv6"`
}
```

Keep the existing doc comments on `ASNLookup` and `IPv6`, and keep `IPv6Enabled`.

2. In `Target`, delete the `Every` and `Jitter` fields.

3. Replace `Capture` and `Context`, and delete `Budget`, `Retention` and their default lines:

```go
type Capture struct {
	Interface string `yaml:"interface"`
	// PortRange is the local port range probe connections use, so the
	// kernel filter can pick them out. Keep other software off it.
	PortRange string `yaml:"port_range"`
	SnapLen   int    `yaml:"snap_len"`
	// Window and MaxBytes bound the in-memory ring. They are not
	// configurable: one run fits in them.
	Window   Duration `yaml:"-"`
	MaxBytes Size     `yaml:"-"`
	PortLo   int      `yaml:"-"`
	PortHi   int      `yaml:"-"`
}

type Context struct {
	// Interface overrides the default-route interface.
	Interface string `yaml:"interface"`
	// WANCapacityMbps is your real bottleneck. It lets stallhound tell a
	// batch that filled your link by itself from a path fault.
	WANCapacityMbps float64 `yaml:"wan_capacity_mbps"`
}
```

4. In `applyDefaults`, delete the `HostLabel`, `Listen`, `DataDir`, `Budget.*`, `Retention.*`, `Context.Every`, `Capture.Tail` and `Capture.Window` lines. Then add:

```go
	defN(&c.Capture.Window, Duration(15*time.Minute))
	defN(&c.Capture.MaxBytes, 256*MiB)
```

In `Target.applyDefaults`, delete every `Every` and `Jitter` default.

5. Delete `ParseQuietHours`, `RecordsDir`, `EvidenceDir` and `StateDir`.

6. Replace `RateLimitViolation`. With no schedules, only per-batch limits remain:

```go
// RateLimitViolation reports why a target would break the false-positive
// rules in the failure pattern catalog: rate-limited SYN and ICMP bursts
// read as loss that does not exist. Empty means it is safe.
func (t *Target) RateLimitViolation() string {
	switch t.Kind {
	case KindICMP:
		if t.Rate > 5 {
			return fmt.Sprintf("icmp rate %.1f/s exceeds 5/s; resolvers and CDNs rate-limit faster probes", t.Rate)
		}
	case KindHTTPParallel:
		if t.Flows > 16 {
			return fmt.Sprintf("%d flows per batch exceeds 16; connection bursts trip SYN rate limits", t.Flows)
		}
	}
	return ""
}
```

7. In `validate`:
   - change the empty check to `return fmt.Errorf("no targets: builtin_targets is false and the config file lists none")`;
   - delete the quiet-hours check;
   - at the end of the per-target loop, add:

```go
		if v := t.RateLimitViolation(); v != "" {
			return fmt.Errorf("target %s: %s", t.Name, v)
		}
```

8. Replace `Load` and `Parse`. `Load` moves to `paths.go`. Add the embed and the agent-key check:

```go
//go:embed builtin.yaml
var builtinYAML []byte

// Builtin returns the built-in targets, with no defaults applied.
func Builtin() []Target {
	var doc struct {
		Targets []Target `yaml:"targets"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(builtinYAML))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		panic("config: builtin.yaml: " + err.Error())
	}
	return doc.Targets
}

// Parse reads user YAML, which may be empty, merges it over the built-in
// targets, applies defaults and validates the result.
func Parse(b []byte) (*Config, error) {
	if err := agentOnly(b); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	c := &Config{}
	if len(bytes.TrimSpace(b)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("config: %w", err)
		}
	}
	if c.BuiltinTargets == nil || *c.BuiltinTargets {
		c.Targets = mergeTargets(Builtin(), c.Targets)
	}
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return c, nil
}

// mergeTargets returns the built-ins, any of them replaced by a user target
// of the same name, followed by the user's other targets.
func mergeTargets(builtin, user []Target) []Target {
	out := slices.Clone(builtin)
	at := map[string]int{}
	for i, t := range out {
		at[t.Name] = i
	}
	for _, t := range user {
		if i, ok := at[t.Name]; ok {
			out[i] = t
			continue
		}
		out = append(out, t)
	}
	return out
}

// agentKeys are settings of the old background agent. They are refused by
// name, so an old config file gets a clear message, not "field not found".
var agentKeys = map[string][]string{
	"":        {"host_label", "listen", "data_dir", "budget", "retention", "peers"},
	"capture": {"enabled", "window", "tail", "max_bytes", "zip"},
	"context": {"every"},
	"targets": {"every", "jitter"},
}

func agentOnly(b []byte) error {
	var doc map[string]any
	if err := yaml.Unmarshal(b, &doc); err != nil || doc == nil {
		return nil // the strict decoder reports syntax errors
	}
	bad := func(key string) error {
		return fmt.Errorf("%s is a setting of the old background agent; remove it", key)
	}
	for _, k := range agentKeys[""] {
		if _, ok := doc[k]; ok {
			return bad(k)
		}
	}
	for _, sec := range []string{"capture", "context"} {
		if m, ok := doc[sec].(map[string]any); ok {
			for _, k := range agentKeys[sec] {
				if _, ok := m[k]; ok {
					return bad(sec + "." + k)
				}
			}
		}
	}
	if ts, ok := doc["targets"].([]any); ok {
		for _, t := range ts {
			m, ok := t.(map[string]any)
			if !ok {
				continue
			}
			for _, k := range agentKeys["targets"] {
				if _, ok := m[k]; ok {
					return bad(fmt.Sprintf("targets[%v].%s", m["name"], k))
				}
			}
		}
	}
	return nil
}
```

Imports to add: `bytes`, `embed` (as `_ "embed"`), `errors`, `io`. Remove `os` and `path/filepath` if nothing else uses them.

- [ ] **Step 5: Create `internal/config/paths.go`**

```go
package config

import (
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
)

// DefaultPath is where check looks for a config file when -config is not
// given: $XDG_CONFIG_HOME/stallhound/config.yaml, else
// ~/.config/stallhound/config.yaml, on Linux and macOS alike.
func DefaultPath() string {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" && os.Getenv("SUDO_USER") == "" {
		return filepath.Join(x, "stallhound", "config.yaml")
	}
	return filepath.Join(homeDir(), ".config", "stallhound", "config.yaml")
}

// homeDir is the invoking user's home, also under sudo, so that
// `sudo stallhound` reads the same file as `stallhound`.
func homeDir() string {
	if u := os.Getenv("SUDO_USER"); u != "" && os.Geteuid() == 0 {
		if usr, err := user.Lookup(u); err == nil && usr.HomeDir != "" {
			return usr.HomeDir
		}
		if runtime.GOOS == "darwin" {
			// Without cgo, os/user reads /etc/passwd, which on macOS lists
			// only system accounts.
			return filepath.Join("/Users", u)
		}
	}
	h, _ := os.UserHomeDir()
	return h
}

// Load reads the config file at path, or at DefaultPath when path is "".
// A missing default file is not an error: the built-in targets are used.
// It returns the file it read, or "" when it read none.
func Load(path string) (*Config, string, error) {
	explicit := path != ""
	if !explicit {
		path = DefaultPath()
	}
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrNotExist) && !explicit:
		b, path = nil, ""
	default:
		return nil, "", err
	}
	c, err := Parse(b)
	if err != nil {
		return nil, "", err
	}
	return c, path, nil
}
```

- [ ] **Step 6: Update the existing config tests and the example file**

In `internal/config/config_test.go`:
- `TestRateLimitRefusal`: `Parse` now refuses these targets itself. Replace the body with:

```go
func TestRateLimitRefusal(t *testing.T) {
	for name, y := range map[string]string{
		"fast-ping": `targets: [{name: fast-ping, kind: icmp, addr: 1.1.1.1, rate: 50}]`,
		"wide":      `targets: [{name: wide, kind: http_parallel, url: "https://example.com/f", flows: 64}]`,
	} {
		if _, err := Parse([]byte(y)); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Errorf("%s: err = %v, want a rate-limit refusal", name, err)
		}
	}
	if _, err := Parse([]byte(`targets: [{name: fine, kind: http_parallel, url: "https://example.com/f"}]`)); err != nil {
		t.Errorf("fine refused: %v", err)
	}
}
```

- In `TestRejectsBadConfig`: replace the `"no targets"` case with `"no targets": "builtin_targets: false"`, delete the `"quiet hours"` case, and add `"agent key": "listen: \":9799\""`.
- Run `grep -n 'data_dir\|host_label\|budget\|every:' internal/config/config_test.go`, and delete those keys from every remaining test YAML. In any test that counts targets, add `builtin_targets: false` to its YAML.

Rewrite `config.example.yaml`:

```yaml
# stallhound example configuration. Everything is optional: with no file,
# stallhound uses its built-in targets. Put your copy at
#   ~/.config/stallhound/config.yaml
# or pass it with --config.

# builtin_targets: false     # use only the targets below
# ipv6: false                # probe over IPv4 only (default: both, where routed)

sampling:
  tcp_info_interval: 100ms

classify:
  crawl_fraction: 0.10
  slow_fraction: 0.50
  stall_seconds: 2
  ooo_ratio: 0.02
  upload_retrans_ratio: 0.01

# Probe connections use local ports from port_range so the packet filter can
# pick them out; keep other software off that range.
capture:
  # interface: en0           # default: the default-route interface
  port_range: 47000-47999

context:
  # wan_capacity_mbps: 2500  # your real bottleneck; default: the link speed (Linux only)

# Targets with the name of a built-in replace it; others are added.
# stallhound targets  lists what will run.
targets:
  # A layer blob of a public ghcr.io image. Pick a layer of 20 MiB or more:
  #   crane manifest ghcr.io/cloudnative-pg/postgresql:17 | jq '.layers'
  # - name: ghcr-blob
  #   group: fastly
  #   kind: http_parallel
  #   url: https://ghcr.io/v2/cloudnative-pg/postgresql/blobs/sha256:<digest>
  #   auth: ghcr_anonymous
  - name: cloudfront-example
    group: cloudfront
    kind: http_parallel
    url: https://example.com/a-stable-public-object-of-20MiB-or-more

# Optional plugins. Each one needs something outside this computer, and none
# has been checked against real hardware yet.
# plugins:
#   wan_capture:                # tcpdump on the firewall's WAN port over SSH
#     ssh: admin@pfsense.lan
#     interface: igc0
#   gateway:                    # firewall gateway status (failover events)
#     ssh: admin@pfsense.lan
#   alt_path:
#     source_ip: 192.168.4.250  # a second address the firewall routes out the backup WAN
#   optics:
#     kind: bgw320_http
#     low_threshold: 0.5
```

- [ ] **Step 7: Rewrite `internal/probe/budget.go`**

```go
package probe

import (
	"sync"
	"sync/atomic"
)

// Budget counts the bytes a run moves and remembers targets that refused it
// (HTTP 429 or 403). A refused target is skipped for the rest of the run.
type Budget struct {
	used    atomic.Int64
	mu      sync.Mutex
	refused map[string]int
}

// NewBudget returns an empty budget.
func NewBudget() *Budget { return &Budget{refused: map[string]int{}} }

// Add counts n bytes moved.
func (b *Budget) Add(n int64) { b.used.Add(n) }

// Used is the number of bytes moved so far.
func (b *Budget) Used() int64 { return b.used.Load() }

// Refuse records that target answered with code; the first code is kept.
func (b *Budget) Refuse(target string, code int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.refused[target]; !ok {
		b.refused[target] = code
	}
}

// Refused returns the status a target refused the run with, if it did.
func (b *Budget) Refused(target string) (int, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	code, ok := b.refused[target]
	return code, ok
}
```

In `env.go` `NewEnv`, add `e.Budget = NewBudget()`. In `http.go`, replace `backOff` with:

```go
func (e *Env) backOff(t *config.Target, code int) {
	e.Budget.Refuse(t.Name, code)
	e.Log.Warn("target refused the probe; skipping it for the rest of this run", "target", t.Name, "status", code)
}
```

In `followup.go`, replace `e.Budget.BackedOff(t.Name)` with `refusedTarget(e, t.Name)`, and add:

```go
func refusedTarget(e *Env, name string) bool { _, ok := e.Budget.Refused(name); return ok }
```

In `probe_test.go`:
- In `testEnv`, change the YAML prefix to `"asn_lookup: off\nbuiltin_targets: false\ntargets:\n"` and delete the line `e.Budget = NewBudget(cfg)`.
- Replace `TestBudget` with:

```go
func TestBudget(t *testing.T) {
	b := NewBudget()
	b.Add(3)
	b.Add(4)
	if b.Used() != 7 {
		t.Errorf("used = %d, want 7", b.Used())
	}
	if _, ok := b.Refused("a"); ok {
		t.Fatal("fresh budget has a refusal")
	}
	b.Refuse("a", 429)
	b.Refuse("a", 403)
	if code, ok := b.Refused("a"); !ok || code != 429 {
		t.Errorf("refused = %d, %v; want 429, true", code, ok)
	}
}
```

- [ ] **Step 8: Drop `Host` from records**

Delete the `Host` field from `record.Conn` and from `record.Obs`. Then run `grep -rn 'HostLabel\|Host: ' internal cmd` and remove every `Host: e.Cfg.HostLabel` and `Host: "pam"` assignment it lists (in `probe/http.go`, `flow.go`, `reach.go`, `ndt7.go`, `dns.go` and `sim/sim.go`). Leave `diagnose.New(host, ...)` alone; it is deleted in Task 7.

- [ ] **Step 9: Run all tests**

Run: `go build ./... && make vet && make test`
Expected: PASS, including the six new config tests.

- [ ] **Step 10: Commit**

```bash
git add -A
git commit -m "feat!: on-demand configuration with built-in targets

Agent settings are refused by name. Built-in targets are compiled in and
a config file in ~/.config/stallhound replaces or adds to them. The
budget becomes a per-run byte counter and refusal list."
```

---

### Task 3: TCP statistics on macOS

Adds a `TCP_CONNECTION_INFO` sampler for macOS, the fields it brings, and fallbacks in `Derive` for what macOS does not report. It also adds `Sampler.Last` and `OOO` for the live view (Task 8).

Facts checked on a Mac on 2026-12-15: the call works without root, `Srtt` and `Rttvar` are in milliseconds, and `Rxbytes` counts received bytes. `State` uses BSD numbering (5 is CLOSE_WAIT), so it is not mapped. `Snd_cwnd` is in bytes, so it is not mapped either.

**Files:**
- Modify: `internal/tcpinfo/sample.go`, `internal/tcpinfo/derive.go`, `internal/tcpinfo/derive_test.go`, `internal/tcpinfo/sampler_other.go` (build tag)
- Create: `internal/tcpinfo/sampler_darwin.go`, `internal/tcpinfo/sampler_darwin_test.go`

**Interfaces:**
- Produces:
  - `tcpinfo.RxOOOBytes`, `tcpinfo.TxRetransPkts` (new `Field` values);
  - `Metrics.MinRTTApprox bool`;
  - `func (s *Sampler) Last() (Sample, bool)`;
  - `func OOO(s *Sample) (float64, bool)`: the out-of-order ratio of one sample, segments when known, else bytes;
  - `tcpinfo.NewReader` and `Supported == true` on darwin.

- [ ] **Step 1: Write the failing platform-independent tests**

Append to `internal/tcpinfo/derive_test.go`:

```go
// macOS reports out-of-order bytes, not segments.
func TestDeriveOOOByteFallback(t *testing.T) {
	var s0, s1 Sample
	s0.TMs, s1.TMs = 0, 100
	s0.Set(BytesReceived, 0)
	s1.Set(BytesReceived, 1_000_000)
	s1.Set(RxOOOBytes, 50_000)
	m := Derive([]Sample{s0, s1}, false)
	if m.OOORatio == nil || *m.OOORatio != 0.05 {
		t.Fatalf("OOORatio = %v, want 0.05", m.OOORatio)
	}
	if r, ok := OOO(&s1); !ok || r != 0.05 {
		t.Errorf("OOO(last) = %v, %v; want 0.05, true", r, ok)
	}
}

// With no kernel min_rtt (macOS), the minimum of the smoothed RTT series
// stands in, flagged as approximate.
func TestDeriveMinRTTApprox(t *testing.T) {
	var ss []Sample
	for i, rttMs := range []uint64{40, 12, 30, 90} {
		var s Sample
		s.TMs = float64(i * 100)
		s.Set(RTT, rttMs*1000)
		ss = append(ss, s)
	}
	m := Derive(ss, false)
	if m.MinRTTMs == nil || *m.MinRTTMs != 12 || !m.MinRTTApprox {
		t.Fatalf("MinRTTMs = %v, approx %v; want 12, true", m.MinRTTMs, m.MinRTTApprox)
	}
	if m.QueueP95Ms == nil || *m.QueueP95Ms != 78 {
		t.Errorf("QueueP95Ms = %v, want 78", m.QueueP95Ms)
	}
}

func TestSamplerLast(t *testing.T) {
	var rx, tx atomic.Uint64
	s := Start(time.Now(), time.Hour, nil, &rx, &tx)
	rx.Store(42)
	s.Stop()
	last, ok := s.Last()
	if !ok || last.AppRx != 42 {
		t.Fatalf("Last = %+v, %v; want AppRx 42", last, ok)
	}
}
```

Add `"sync/atomic"` and `"time"` to that file's imports if they are missing.

- [ ] **Step 2: Run them to verify they fail**

Run: `go test ./internal/tcpinfo/`
Expected: FAIL to compile (`RxOOOBytes`, `OOO`, `MinRTTApprox`, `Last` undefined).

- [ ] **Step 3: Add the fields, `Last` and `OOO` to `sample.go`**

In the `Field` constants, insert before `NumFields`:

```go
	RxOOOBytes    // macOS: bytes received out of order
	TxRetransPkts // macOS: packets retransmitted
```

Append `"rx_ooo_bytes", "tx_retrans_pkts"` to `fieldNames`.

Add to `sample.go`:

```go
// Last returns the most recent sample.
func (s *Sampler) Last() (Sample, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.series) == 0 {
		return Sample{}, false
	}
	return s.series[len(s.series)-1], true
}

// OOO is the out-of-order ratio so far: segments where the kernel counts
// them (Linux), else bytes (macOS). ok is false when neither is reported.
func OOO(s *Sample) (float64, bool) {
	if ooo, ok := s.Get(RcvOOOPack); ok {
		if segs, ok := s.Get(DataSegsIn); ok && segs > 0 {
			return float64(ooo) / float64(segs), true
		}
	}
	if ob, ok := s.Get(RxOOOBytes); ok {
		if rb, ok := s.Get(BytesReceived); ok && rb > 0 {
			return float64(ob) / float64(rb), true
		}
	}
	return 0, false
}
```

Note: `Sampler.series` stops growing at `maxSamples`, so after that `Last` returns the last stored sample. That is acceptable: 12,000 samples is 20 minutes at 100 ms.

- [ ] **Step 4: Use `OOO` and the RTT fallback in `derive.go`**

Add the field to `Metrics`:

```go
	MinRTTApprox   bool     `json:"min_rtt_approx,omitempty"` // MinRTTMs is the smallest smoothed RTT seen, not the kernel's minimum
```

Replace the `// Out-of-order ratio.` block with:

```go
	// Out-of-order ratio.
	if r, ok := OOO(last); ok {
		m.OOORatio = ptr(r)
	}
```

Replace the `// RTT and queueing delay` block, from `if rtt, ok := last.Get(RTT)` to the end of the `MinRTT` `if`, with:

```go
	// RTT and queueing delay (rtt - min_rtt, 95th percentile).
	if rtt, ok := last.Get(RTT); ok {
		m.RTTMs = ptr(float64(rtt) / 1000)
	}
	validMin := func(v uint64) bool { return v != 0 && v != ^uint64(0)>>32 }
	if mr, ok := last.Get(MinRTT); ok && validMin(mr) {
		m.MinRTTMs = ptr(float64(mr) / 1000)
		m.QueueP95Ms = queueP95(series, func(s *Sample) (uint64, bool) {
			v, ok := s.Get(MinRTT)
			return v, ok && validMin(v)
		})
	} else if _, ok := last.Get(RTT); ok {
		// No kernel minimum (macOS): use the smallest smoothed RTT seen.
		var mn uint64
		for i := range series {
			if v, ok := series[i].Get(RTT); ok && v > 0 && (mn == 0 || v < mn) {
				mn = v
			}
		}
		if mn > 0 {
			m.MinRTTMs, m.MinRTTApprox = ptr(float64(mn)/1000), true
			m.QueueP95Ms = queueP95(series, func(*Sample) (uint64, bool) { return mn, true })
		}
	}
```

Add the helper:

```go
// queueP95 is the 95th percentile of rtt - min over the series, in ms.
func queueP95(series []Sample, minOf func(*Sample) (uint64, bool)) *float64 {
	var q []float64
	for i := range series {
		r, ok1 := series[i].Get(RTT)
		mn, ok2 := minOf(&series[i])
		if ok1 && ok2 && r >= mn {
			q = append(q, float64(r-mn)/1000)
		}
	}
	if len(q) == 0 {
		return nil
	}
	sort.Float64s(q)
	return ptr(q[min(len(q)-1, len(q)*95/100)])
}
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `go test ./internal/tcpinfo/`
Expected: PASS, including the existing `TestAbsentFields` and `TestDeriveStall`.

- [ ] **Step 6: Write the failing macOS test**

Create `internal/tcpinfo/sampler_darwin_test.go`:

```go
//go:build darwin

package tcpinfo

import (
	"io"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFillMapsDarwinFields(t *testing.T) {
	ci := unix.TCPConnectionInfo{Srtt: 75, Rttvar: 37, Maxseg: 1448, Rcv_wnd: 65535,
		Rxbytes: 1000, Txbytes: 2000, Txretransmitbytes: 30, Txretransmitpackets: 2, Rxoutoforderbytes: 50}
	var s Sample
	fill(&ci, &s)
	for f, want := range map[Field]uint64{RTT: 75000, RTTVar: 37000, SndMSS: 1448, RcvWnd: 65535,
		BytesReceived: 1000, BytesSent: 2000, BytesRetrans: 30, TxRetransPkts: 2, RxOOOBytes: 50} {
		if v, ok := s.Get(f); !ok || v != want {
			t.Errorf("%s = %d, %v; want %d", fieldNames[f], v, ok, want)
		}
	}
	for _, f := range []Field{State, RcvSpace, MinRTT, DataSegsIn, RcvOOOPack, BytesAcked, SndCwnd} {
		if _, ok := s.Get(f); ok {
			t.Errorf("%s present on macOS; it must stay absent", fieldNames[f])
		}
	}
}

func TestReadLiveSocketDarwin(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.Write(make([]byte, 4<<20))
		c.Close()
	}()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.Copy(io.Discard, c)
	read := NewReader(c.(*net.TCPConn))
	if read == nil {
		t.Fatal("NewReader returned nil on darwin")
	}
	var s Sample
	read(&s)
	if v, ok := s.Get(BytesReceived); !ok || v != 4<<20 {
		t.Errorf("BytesReceived = %d, %v; want %d", v, ok, 4<<20)
	}
}
```

- [ ] **Step 7: Run it to verify it fails**

Run: `go test ./internal/tcpinfo/ -run Darwin`
Expected: FAIL to compile (`fill` undefined), or `NewReader returned nil`.

- [ ] **Step 8: Create `internal/tcpinfo/sampler_darwin.go`**

```go
//go:build darwin

package tcpinfo

import (
	"net"

	"golang.org/x/sys/unix"
)

// fill maps macOS's tcp_connection_info onto Sample fields. Srtt and Rttvar
// are in milliseconds there; Sample keeps microseconds. State is left out
// because BSD numbers TCP states differently from Linux, and Snd_cwnd
// because it is in bytes, not segments. Everything Linux has and macOS
// lacks (rcv_space, min_rtt, data_segs_in, rcv_ooopack, bytes_acked, ...)
// stays absent.
func fill(ci *unix.TCPConnectionInfo, s *Sample) {
	s.Set(RTT, uint64(ci.Srtt)*1000)
	s.Set(RTTVar, uint64(ci.Rttvar)*1000)
	s.Set(SndMSS, uint64(ci.Maxseg))
	s.Set(RcvWnd, uint64(ci.Rcv_wnd))
	s.Set(BytesReceived, ci.Rxbytes)
	s.Set(BytesSent, ci.Txbytes)
	s.Set(BytesRetrans, ci.Txretransmitbytes)
	s.Set(TxRetransPkts, ci.Txretransmitpackets)
	s.Set(RxOOOBytes, ci.Rxoutoforderbytes)
}

// NewReader returns a ReadFunc that reads TCP_CONNECTION_INFO from the
// connection. It needs no privileges.
func NewReader(c *net.TCPConn) ReadFunc {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	return func(s *Sample) {
		var (
			ci   *unix.TCPConnectionInfo
			gerr error
		)
		cerr := rc.Control(func(fd uintptr) {
			ci, gerr = unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
		})
		if cerr != nil || gerr != nil || ci == nil {
			return
		}
		fill(ci, s)
	}
}

// Supported reports whether this build reads kernel TCP statistics.
const Supported = true
```

Change the build tag of `internal/tcpinfo/sampler_other.go` to `//go:build !linux && !darwin`, and update its comment to say that systems other than Linux and macOS report every field absent.

- [ ] **Step 9: Run the tests**

Run: `go test ./internal/tcpinfo/ && GOOS=linux go vet ./internal/tcpinfo/ && GOOS=darwin go vet ./internal/tcpinfo/`
Expected: PASS. On the development Mac the darwin tests run natively.

- [ ] **Step 10: Commit**

```bash
git add -A
git commit -m "feat: read per-connection TCP statistics on macOS

TCP_CONNECTION_INFO gives received and out-of-order bytes, retransmits,
RTT and windows without root. Out-of-order falls back to a byte ratio
and minimum RTT to the smallest smoothed RTT where the kernel has no
segment counts or min_rtt."
```

---

### Task 4: Link detection on Linux and macOS

Replaces `probe/context.go`, which only read Linux `/sys` counters, with a `Link`: the default interface, whether it is Wi-Fi, and its speed where the OS reports it. Interface counters are not read any more (see the spec).

**Files:**
- Delete: `internal/probe/context.go`
- Create: `internal/probe/link.go`, `link_linux.go`, `link_darwin.go`, `link_other.go`, `link_test.go`

**Interfaces:**
- Produces:
  - `type Link struct { Iface, Kind string; CapacityMbps float64 }`;
  - constants `LinkEthernet = "ethernet"`, `LinkWiFi = "wifi"`;
  - `func DetectLink(cfg *config.Config) Link`;
  - pure parsers `parseProcRoute(r io.Reader) string` and `parseHardwarePorts(out string) map[string]string` (device → kind).

- [ ] **Step 1: Write the failing tests**

Create `internal/probe/link_test.go`:

```go
package probe

import (
	"strings"
	"testing"

	"github.com/mm503/stallhound/internal/config"
)

func TestParseProcRoute(t *testing.T) {
	const table = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	0001A8C0	00000000	0001	0	0	0	00FFFFFF	0	0	0
eth0	00000000	0101A8C0	0003	0	0	100	00000000	0	0	0
`
	if got := parseProcRoute(strings.NewReader(table)); got != "eth0" {
		t.Errorf("default interface = %q, want eth0", got)
	}
}

func TestParseHardwarePorts(t *testing.T) {
	const out = `
Hardware Port: Ethernet
Device: en0
Ethernet Address: aa:bb:cc:dd:ee:00

Hardware Port: Wi-Fi
Device: en1
Ethernet Address: aa:bb:cc:dd:ee:01

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: N/A
`
	got := parseHardwarePorts(out)
	if got["en0"] != LinkEthernet || got["en1"] != LinkWiFi || got["bridge0"] != "" {
		t.Errorf("kinds = %v", got)
	}
}

func TestDetectLinkHonoursConfig(t *testing.T) {
	cfg, err := config.Parse([]byte("builtin_targets: false\ncontext: {interface: lo-test, wan_capacity_mbps: 2500}\ntargets: [{name: a, kind: icmp, addr: 1.1.1.1}]"))
	if err != nil {
		t.Fatal(err)
	}
	l := DetectLink(cfg)
	if l.Iface != "lo-test" || l.CapacityMbps != 2500 {
		t.Errorf("link = %+v, want the configured interface and capacity", l)
	}
}
```

Create `internal/probe/link_darwin_test.go`, which checks the routing-table reader against `route -n get default`:

```go
//go:build darwin

package probe

import (
	"os/exec"
	"strings"
	"testing"
)

func TestDefaultInterfaceDarwin(t *testing.T) {
	out, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		t.Skip("no default route")
	}
	want := ""
	for line := range strings.Lines(string(out)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "interface: "); ok {
			want = v
		}
	}
	if got := defaultInterface(); got != want {
		t.Errorf("defaultInterface() = %q, route says %q", got, want)
	}
}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `go test ./internal/probe/ -run 'Parse|DetectLink|DefaultInterface'`
Expected: FAIL to compile.

- [ ] **Step 3: Write `link.go`**

```go
package probe

import (
	"bufio"
	"io"
	"strings"

	"github.com/mm503/stallhound/internal/config"
)

// Link kinds.
const (
	LinkEthernet = "ethernet"
	LinkWiFi     = "wifi"
)

// Link is the interface probes leave by.
type Link struct {
	Iface string
	Kind  string // LinkEthernet, LinkWiFi, or "" when unknown
	// CapacityMbps is the configured wan_capacity_mbps, else the link speed
	// where the OS reports it (Linux), else 0.
	CapacityMbps float64
}

// DetectLink finds the default-route interface, unless the config names
// one, and what kind of link it is.
func DetectLink(cfg *config.Config) Link {
	l := Link{Iface: cfg.Context.Interface}
	if l.Iface == "" {
		l.Iface = defaultInterface()
	}
	if l.Iface != "" {
		l.Kind = linkKind(l.Iface)
		l.CapacityMbps = linkSpeedMbps(l.Iface)
	}
	if cfg.Context.WANCapacityMbps > 0 {
		l.CapacityMbps = cfg.Context.WANCapacityMbps
	}
	return l
}

// parseProcRoute returns the interface of the IPv4 default route in a
// /proc/net/route table.
func parseProcRoute(r io.Reader) string {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 2 && fs[1] == "00000000" {
			return fs[0]
		}
	}
	return ""
}

// parseHardwarePorts reads `networksetup -listallhardwareports` output into
// device -> link kind; devices that are neither Wi-Fi nor Ethernet are left
// out.
func parseHardwarePorts(out string) map[string]string {
	kinds := map[string]string{}
	port := ""
	for line := range strings.Lines(out) {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "Hardware Port: "); ok {
			port = v
			continue
		}
		if dev, ok := strings.CutPrefix(line, "Device: "); ok {
			switch {
			case port == "Wi-Fi" || port == "AirPort":
				kinds[dev] = LinkWiFi
			case strings.Contains(port, "Ethernet") || strings.Contains(port, "LAN"):
				kinds[dev] = LinkEthernet
			}
		}
	}
	return kinds
}
```

- [ ] **Step 4: Write the per-OS files**

`link_linux.go`:

```go
//go:build linux

package probe

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func defaultInterface() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	return parseProcRoute(f)
}

func linkKind(iface string) string {
	if _, err := os.Stat(filepath.Join("/sys/class/net", iface, "wireless")); err == nil {
		return LinkWiFi
	}
	if _, err := os.Stat(filepath.Join("/sys/class/net", iface, "device")); err == nil {
		return LinkEthernet
	}
	return ""
}

func linkSpeedMbps(iface string) float64 {
	b, err := os.ReadFile(filepath.Join("/sys/class/net", iface, "speed"))
	if err != nil {
		return 0
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || v >= 1e6 {
		return 0
	}
	return float64(v)
}
```

`link_darwin.go`:

```go
//go:build darwin

package probe

import (
	"net"
	"os/exec"
	"syscall"

	"golang.org/x/net/route"
)

// defaultInterface reads the IPv4 default route from the routing table.
func defaultInterface() string {
	rib, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return ""
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return ""
	}
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Flags&syscall.RTF_GATEWAY == 0 || len(rm.Addrs) <= syscall.RTAX_DST {
			continue
		}
		if dst, ok := rm.Addrs[syscall.RTAX_DST].(*route.Inet4Addr); ok && dst.IP == [4]byte{} {
			if ifc, err := net.InterfaceByIndex(rm.Index); err == nil {
				return ifc.Name
			}
		}
	}
	return ""
}

func linkKind(iface string) string {
	out, err := exec.Command("networksetup", "-listallhardwareports").Output()
	if err != nil {
		return ""
	}
	return parseHardwarePorts(string(out))[iface]
}

// linkSpeedMbps is unknown on macOS; set context.wan_capacity_mbps instead.
func linkSpeedMbps(string) float64 { return 0 }
```

`link_other.go`:

```go
//go:build !linux && !darwin

package probe

func defaultInterface() string     { return "" }
func linkKind(string) string       { return "" }
func linkSpeedMbps(string) float64 { return 0 }
```

- [ ] **Step 5: Delete `context.go`, check, commit**

```bash
git rm -q internal/probe/context.go
go build ./... && go test ./internal/probe/ && make vet && GOOS=darwin go vet ./...
git add -A
git commit -m "feat: detect the default interface and Wi-Fi on Linux and macOS"
```

Expected: build and tests PASS. If `go build` reports a caller of `NewContextReader` or `DefaultInterface`, it is left over from the deleted agent; delete the call.

---

### Task 5: Pings and privileges on both systems

Three fixes to the ping path:
- **macOS cannot set Don't Fragment through pro-bing.** It returns `ErrDFNotSupported`, so the 1472-byte check failed outright. On macOS the IPv4 DF ping gets its own small sender on an unprivileged datagram ICMP socket with `IP_DONTFRAG`. IPv6 routers never fragment, so IPv6 uses pro-bing without the flag.
- **Pings now run without root where the OS allows:** always on macOS, and on Linux when `ping_group_range` permits.
- **A ping cut short at the end of a batch no longer counts its in-flight echoes as lost.**

The task also adds the privilege check that `check` reports.

**Files:**
- Create: `internal/probe/icmp.go`, `internal/probe/icmp_darwin.go`, `internal/probe/icmp_other.go`, `internal/probe/icmp_test.go`, `internal/probe/icmp_darwin_test.go`
- Modify: `internal/probe/reach.go` (`ICMPWindow`)

**Interfaces:**
- Produces:
  - `type Privileges struct { ICMP bool; ICMPWhy string; Raw bool }` and `func DetectPrivileges() Privileges`;
  - `ICMPWindow` keeps its signature and now stops early, with what it has, when ctx ends.
  - Internal: `ping(...) (pingStats, error)` and `echoTracker`.

- [ ] **Step 1: Write the failing tests**

Create `internal/probe/icmp_test.go`:

```go
package probe

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// An echo still unanswered at the end of the series is in flight, not lost.
func TestEchoTrackerInFlight(t *testing.T) {
	var tr echoTracker
	t0 := time.Unix(1000, 0)
	for seq := range 5 {
		tr.sent(seq, t0.Add(time.Duration(seq)*time.Second))
	}
	for _, seq := range []int{0, 1, 2} {
		tr.recv(seq, 4*time.Millisecond)
	}
	tr.recv(2, 4*time.Millisecond) // a duplicate reply counts once
	// seq 3 was sent 1.5 s before the end: lost. seq 4 was sent 0.5 s before: in flight.
	st := tr.stats(t0.Add(4500*time.Millisecond), time.Second)
	if st.sent != 4 || st.recv != 3 || len(st.rtts) != 3 {
		t.Fatalf("stats = %d sent, %d received, %d rtts; want 4, 3, 3", st.sent, st.recv, len(st.rtts))
	}
}

func TestPingLoopback(t *testing.T) {
	st, err := ping(context.Background(), netip.MustParseAddr("127.0.0.1"), "ipv4", 56, 3, 50*time.Millisecond, time.Second, false)
	if err != nil {
		t.Skipf("ICMP not permitted for this user here: %v", err)
	}
	if st.sent != 3 || st.recv != 3 {
		t.Errorf("loopback ping: %d sent, %d received; want 3, 3", st.sent, st.recv)
	}
}
```

Create `internal/probe/icmp_darwin_test.go`:

```go
//go:build darwin

package probe

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestPingDFLoopback(t *testing.T) {
	st, err := pingDF(context.Background(), netip.MustParseAddr("127.0.0.1"), 1472, 3, 50*time.Millisecond, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if st.sent != 3 || st.recv != 3 {
		t.Errorf("%d sent, %d received; want 3, 3", st.sent, st.recv)
	}
}

// lo0's MTU is 16384. A larger echo with Don't Fragment set must not get
// through: that is what the MTU black-hole check relies on.
func TestPingDFRefusesToFragment(t *testing.T) {
	st, err := pingDF(context.Background(), netip.MustParseAddr("127.0.0.1"), 17000, 2, 50*time.Millisecond, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if st.sent != 2 || st.recv != 0 {
		t.Errorf("%d sent, %d received; want 2 sent and none through", st.sent, st.recv)
	}
}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `go test ./internal/probe/ -run 'Echo|Ping'`
Expected: FAIL to compile (`echoTracker`, `ping`, `pingDF` undefined).

- [ ] **Step 3: Create `internal/probe/icmp.go`**

```go
package probe

import (
	"context"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	probing "github.com/prometheus-community/pro-bing"
	"golang.org/x/net/icmp"
)

// inFlightGrace is how long an unanswered echo is treated as still in
// flight when a series stops.
const inFlightGrace = time.Second

type pingStats struct {
	sent, recv int
	rtts       []time.Duration
}

// echoTracker counts echoes. An echo still unanswered within the grace
// period of the end is in flight, not lost: the series was cut short, not
// the path.
type echoTracker struct {
	mu   sync.Mutex
	at   map[int]time.Time
	got  map[int]bool
	rtts []time.Duration
}

func (t *echoTracker) sent(seq int, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.at == nil {
		t.at, t.got = map[int]time.Time{}, map[int]bool{}
	}
	t.at[seq] = at
}

func (t *echoTracker) recv(seq int, rtt time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.at[seq]; !ok || t.got[seq] {
		return
	}
	t.got[seq] = true
	t.rtts = append(t.rtts, rtt)
}

func (t *echoTracker) stats(end time.Time, grace time.Duration) pingStats {
	t.mu.Lock()
	defer t.mu.Unlock()
	var s pingStats
	for seq, at := range t.at {
		switch {
		case t.got[seq]:
			s.sent++
			s.recv++
		case end.Sub(at) >= grace:
			s.sent++
		}
	}
	s.rtts = slices.Clone(t.rtts)
	return s
}

// icmpPrivileged says whether to use raw ICMP sockets. Root on Linux uses
// them; everyone else uses datagram ICMP sockets, which macOS allows for
// all users and Linux allows within net.ipv4.ping_group_range.
func icmpPrivileged() bool { return runtime.GOOS == "linux" && os.Geteuid() == 0 }

// ping sends count echoes with size bytes of payload to ip, interval apart.
// df sets Don't Fragment. pro-bing cannot set it on macOS, so there IPv4
// uses pingDF, and IPv6 goes without (IPv6 routers never fragment).
func ping(ctx context.Context, ip netip.Addr, family string, size, count int, interval, timeout time.Duration, df bool) (pingStats, error) {
	if df && family == "ipv4" && runtime.GOOS == "darwin" {
		return pingDF(ctx, ip, size, count, interval, timeout)
	}
	p := probing.New(ip.String())
	p.SetIPAddr(&net.IPAddr{IP: ip.AsSlice()})
	p.SetNetwork(ipNetwork(family))
	p.SetPrivileged(icmpPrivileged())
	p.Interval, p.Count, p.Timeout, p.Size = interval, count, timeout, size
	if df && runtime.GOOS != "darwin" {
		p.SetDoNotFragment(true)
	}
	var tr echoTracker
	p.OnSend = func(pk *probing.Packet) { tr.sent(pk.Seq, time.Now()) }
	p.OnRecv = func(pk *probing.Packet) { tr.recv(pk.Seq, pk.Rtt) }
	err := p.RunWithContext(ctx)
	st := tr.stats(time.Now(), inFlightGrace)
	if err != nil && st.sent == 0 {
		return st, err
	}
	return st, nil
}

// Privileges says which optional checks this process can run.
type Privileges struct {
	ICMP    bool   // can send echo requests
	ICMPWhy string // why not, when ICMP is false
	Raw     bool   // can open raw sockets, which TCP traceroute needs
}

// DetectPrivileges tries a loopback ping and a raw ICMP socket.
func DetectPrivileges() Privileges {
	var p Privileges
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := ping(ctx, netip.MustParseAddr("127.0.0.1"), "ipv4", 8, 1, 10*time.Millisecond, time.Second, false); err != nil {
		p.ICMPWhy = err.Error()
		if runtime.GOOS == "linux" {
			p.ICMPWhy += " (run with sudo, or allow your group in net.ipv4.ping_group_range)"
		}
	} else {
		p.ICMP = true
	}
	if c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0"); err == nil {
		c.Close()
		p.Raw = true
	}
	return p
}
```

- [ ] **Step 4: Create the macOS Don't Fragment sender and its stub**

`internal/probe/icmp_darwin.go`:

```go
//go:build darwin

package probe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// pingDF sends IPv4 echoes with Don't Fragment set from an unprivileged
// datagram ICMP socket. pro-bing cannot set the bit on macOS. A send that
// fails because the packet would need fragmenting counts as a lost echo.
// Not yet checked against a real path-MTU black hole.
func pingDF(ctx context.Context, ip netip.Addr, size, count int, interval, timeout time.Duration) (pingStats, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP)
	if err != nil {
		return pingStats{}, fmt.Errorf("opening an ICMP socket: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_DONTFRAG, 1); err != nil {
		unix.Close(fd)
		return pingStats{}, fmt.Errorf("setting Don't Fragment: %w", err)
	}
	f := os.NewFile(uintptr(fd), "icmp")
	pc, err := net.FilePacketConn(f)
	f.Close()
	if err != nil {
		return pingStats{}, err
	}
	defer pc.Close()
	stop := context.AfterFunc(ctx, func() { pc.Close() })
	defer stop()

	var tr echoTracker
	deadline := time.Now().Add(time.Duration(count)*interval + timeout)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65536)
		for {
			pc.SetReadDeadline(deadline)
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			b := buf[:n]
			if len(b) >= 20 && b[0]>>4 == 4 {
				b = b[int(b[0]&0x0f)<<2:] // macOS hands datagram ICMP sockets the IP header
			}
			m, err := icmp.ParseMessage(1, b)
			if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
				continue
			}
			if echo, ok := m.Body.(*icmp.Echo); ok {
				tr.mu.Lock()
				at, ok := tr.at[echo.Seq]
				tr.mu.Unlock()
				if ok {
					tr.recv(echo.Seq, time.Since(at))
				}
			}
		}
	}()

	dst := &net.UDPAddr{IP: ip.AsSlice()}
	id := os.Getpid() & 0xffff
	payload := make([]byte, size)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for seq := range count {
		if seq > 0 {
			select {
			case <-ctx.Done():
				return tr.stats(time.Now(), inFlightGrace), nil
			case <-tick.C:
			}
		}
		wb, err := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: seq, Data: payload}}).Marshal(nil)
		if err != nil {
			return pingStats{}, err
		}
		tr.sent(seq, time.Now())
		pc.WriteTo(wb, dst) // EMSGSIZE when DF forbids fragmenting: the echo is lost
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
	return tr.stats(time.Now(), inFlightGrace), nil
}
```

The reader goroutine reads `tr.at` under `tr.mu`, which is unexported but in the same package; that is intended.

`internal/probe/icmp_other.go`:

```go
//go:build !darwin

package probe

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// pingDF is only needed on macOS, where pro-bing cannot set Don't Fragment.
func pingDF(context.Context, netip.Addr, int, int, time.Duration, time.Duration) (pingStats, error) {
	return pingStats{}, errors.New("pingDF is macOS only")
}
```

- [ ] **Step 5: Rewrite `ICMPWindow` in `reach.go` on top of `ping`**

Replace the body of `ICMPWindow`, from `var (` to the end of the function, with:

```go
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		out  []ICMPResult
		rerr error
	)
	for i, size := range []int{ICMPSmall, ICMPLarge} {
		wg.Go(func() {
			if i == 1 {
				time.Sleep(interval / 2) // interleave the two sizes
			}
			payload := size
			if size == ICMPLarge && family == "ipv6" {
				payload = 1452 // 1500 minus the 40-byte IPv6 and 8-byte ICMPv6 headers
			}
			st, err := ping(ctx, ips[0], family, payload, count, interval, window+2*time.Second, size == ICMPLarge)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				rerr = err
				return
			}
			o := record.Obs{TS: time.Now(), Kind: record.ObsICMP, Target: t.Name, Group: t.Group,
				Family: family, Size: size, Sent: st.sent, Recv: st.recv}
			if st.sent > 0 {
				o.LossRatio = new(float64(st.sent-min(st.recv, st.sent)) / float64(st.sent))
			}
			if len(st.rtts) > 0 {
				var sum time.Duration
				for _, r := range st.rtts {
					sum += r
				}
				o.RTTMs = ms(sum / time.Duration(len(st.rtts)))
			}
			out = append(out, ICMPResult{o, st.rtts})
		})
	}
	wg.Wait()
	if len(out) == 0 {
		return nil, rerr
	}
	return out, nil
```

Update the doc comment to add: `It stops early, with what it has, when ctx ends; echoes in flight at that moment are not counted as lost.` Remove the `probing` and `net` imports from `reach.go` if nothing else there uses them.

- [ ] **Step 6: Run the tests**

Run: `go test ./internal/probe/ -run 'Echo|Ping' -v && make vet && GOOS=darwin go vet ./...`
Expected: `TestEchoTrackerInFlight` PASS. On the Mac, `TestPingLoopback`, `TestPingDFLoopback` and `TestPingDFRefusesToFragment` PASS. On Linux without `ping_group_range`, `TestPingLoopback` SKIPs.

If `TestPingDFRefusesToFragment` receives replies, `IP_DONTFRAG` is not taking effect on that macOS version. Stop and report it; do not weaken the test.

- [ ] **Step 7: Commit**

```bash
git add -A
git commit -m "feat: run pings without root and set Don't Fragment on macOS

pro-bing cannot set DF on macOS, so the 1472-byte check gets its own
sender there. Echoes still in flight when a series stops no longer
count as lost. DetectPrivileges reports what the run can do."
```

---

### Task 6: Packet capture on macOS, and a full dump for `--pcap`

**Files:**
- Create: `internal/evidence/capture_darwin.go`, `internal/evidence/capture_darwin_test.go`
- Modify: `internal/evidence/capture_other.go` (build tag), `internal/evidence/capture.go` (`Match.All`, `DumpAll`), `internal/evidence/capture_test.go`

**Interfaces:**
- Produces: `Capturer.Start` on darwin; `func (c *Capturer) DumpAll(w io.Writer) (int, error)`; `Match.All bool`.

- [ ] **Step 1: Write the failing test for `DumpAll`**

Append to `internal/evidence/capture_test.go`:

```go
// DumpAll writes every probe packet held in the ring, from every flow.
func TestDumpAll(t *testing.T) {
	c := NewCapturer(config.Capture{PortLo: 47000, PortHi: 47999, SnapLen: 128, Window: config.Duration(time.Minute), MaxBytes: 1 << 20})
	c.Register(47001)
	c.Register(47002)
	now := time.Now()
	c.ingest(now, 100, frame("192.168.1.2:47001", "151.101.2.132:443", 6, 1, 0))
	c.ingest(now, 100, frame("192.168.1.2:47002", "104.16.1.2:443", 6, 1, 0))
	c.ingest(now, 100, frame("192.168.1.2:50000", "104.16.1.2:443", 6, 1, 0)) // not a probe port
	var buf bytes.Buffer
	n, err := c.DumpAll(&buf)
	if err != nil || n != 2 {
		t.Fatalf("DumpAll = %d packets, %v; want 2", n, err)
	}
}
```

- [ ] **Step 2: Run it to verify it fails**

Run: `go test ./internal/evidence/ -run TestDumpAll`
Expected: FAIL to compile (`DumpAll` undefined).

- [ ] **Step 3: Add `Match.All` and `DumpAll` in `capture.go`**

Add the field to `Match`:

```go
	All       bool           // every probe packet held, for --pcap
```

Make `flow` honour it:

```go
func (m Match) flow(p packet) bool {
	if m.All {
		return true
	}
	return p.src == m.Remote && p.dst.Port() == m.LocalPort || p.dst == m.Remote && p.src.Port() == m.LocalPort
}
```

Add:

```go
// DumpAll writes every probe packet still held in the ring to w as a pcap.
func (c *Capturer) DumpAll(w io.Writer) (int, error) {
	return c.Dump(w, Match{All: true}, 0)
}
```

Run: `go test ./internal/evidence/`
Expected: PASS.

- [ ] **Step 4: Write the macOS capture test**

Create `internal/evidence/capture_darwin_test.go`:

```go
//go:build darwin

package evidence

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/mm503/stallhound/internal/config"
)

// Without root or ChmodBPF, Start must fail with a message that says so,
// never panic. With access, it must be running.
func TestStartDarwin(t *testing.T) {
	out, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		t.Skip("no default route")
	}
	iface := ""
	for line := range strings.Lines(string(out)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "interface: "); ok {
			iface = v
		}
	}
	cfg, _ := config.Parse([]byte("builtin_targets: false\ntargets: [{name: a, kind: icmp, addr: 1.1.1.1}]"))
	c := NewCapturer(cfg.Capture)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := c.Start(ctx, iface); err != nil {
		if !strings.Contains(err.Error(), "/dev/bpf") && !strings.Contains(err.Error(), "Ethernet") {
			t.Fatalf("unhelpful error: %v", err)
		}
		t.Skipf("capture not available here: %v", err)
	}
	if !c.Running() {
		t.Fatal("Start returned nil but the capture is not running")
	}
}
```

- [ ] **Step 5: Create `internal/evidence/capture_darwin.go`**

```go
//go:build darwin

package evidence

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/bpf"
)

// Start opens a BPF device on the interface, attaches the probe-traffic
// filter and captures until ctx ends. It needs root, or read access to
// /dev/bpf* (which Wireshark's ChmodBPF grants). gopacket's bsdbpf is not
// used: it panics when no device can be opened and cannot set a filter.
// Not yet checked on Wi-Fi interfaces.
func (c *Capturer) Start(ctx context.Context, iface string) error {
	if iface == "" {
		return errors.New("no capture interface: set capture.interface")
	}
	fd, err := openBPF()
	if err != nil {
		return err
	}
	fail := func(what string, err error) error {
		syscall.Close(fd)
		return fmt.Errorf("%s on %s: %w", what, iface, err)
	}
	buflen, err := syscall.SetBpfBuflen(fd, 1<<20)
	if err != nil {
		return fail("setting the BPF buffer", err)
	}
	if err := syscall.SetBpfInterface(fd, iface); err != nil {
		return fail("binding BPF", err)
	}
	if err := syscall.SetBpfImmediate(fd, 1); err != nil {
		return fail("setting BPF immediate mode", err)
	}
	if err := syscall.SetBpfTimeout(fd, &syscall.Timeval{Usec: 250000}); err != nil {
		return fail("setting the BPF read timeout", err)
	}
	if dlt, err := syscall.BpfDatalink(fd); err != nil || dlt != syscall.DLT_EN10MB {
		return fail("checking the link type", fmt.Errorf("link type %d is not Ethernet (err %v)", dlt, err))
	}
	raw, err := bpf.Assemble(Filter(c.cfg.PortLo, c.cfg.PortHi, c.cfg.SnapLen))
	if err != nil {
		return fail("assembling the filter", err)
	}
	prog := make([]syscall.BpfInsn, len(raw))
	for i, r := range raw {
		prog[i] = syscall.BpfInsn{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	if err := syscall.SetBpf(fd, prog); err != nil {
		return fail("attaching the probe-traffic filter", err)
	}
	c.mu.Lock()
	c.running = true
	c.mu.Unlock()
	go func() {
		defer syscall.Close(fd)
		defer func() { c.mu.Lock(); c.running = false; c.mu.Unlock() }()
		buf := make([]byte, buflen)
		hdrSize := int(unsafe.Sizeof(syscall.BpfHdr{}))
		for ctx.Err() == nil {
			n, err := syscall.Read(fd, buf)
			if err != nil {
				if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) {
					continue
				}
				return
			}
			for off := 0; off+hdrSize <= n; {
				h := (*syscall.BpfHdr)(unsafe.Pointer(&buf[off]))
				start := off + int(h.Hdrlen)
				end := start + int(h.Caplen)
				if end > n {
					break
				}
				ts := time.Unix(int64(h.Tstamp.Sec), int64(h.Tstamp.Usec)*1000)
				c.ingest(ts, int(h.Datalen), buf[start:end])
				off += bpfWordAlign(int(h.Hdrlen) + int(h.Caplen))
			}
		}
	}()
	return nil
}

// bpfWordAlign rounds up to BPF_ALIGNMENT, sizeof(int32) on macOS.
func bpfWordAlign(x int) int { return (x + 3) &^ 3 }

// openBPF opens the first free /dev/bpf device, read-write as tcpdump does,
// falling back to read-only.
func openBPF() (int, error) {
	var last error
	for i := range 256 {
		name := fmt.Sprintf("/dev/bpf%d", i)
		fd, err := syscall.Open(name, syscall.O_RDWR, 0)
		if errors.Is(err, syscall.EACCES) {
			fd, err = syscall.Open(name, syscall.O_RDONLY, 0)
		}
		if err == nil {
			return fd, nil
		}
		if errors.Is(err, syscall.ENOENT) {
			break
		}
		last = err
	}
	return -1, fmt.Errorf("opening /dev/bpf* (run with sudo, or install Wireshark's ChmodBPF): %w", last)
}
```

`ingest` copies each frame into its ring chunk before returning, so reusing `buf` is safe. Check this in `capture.go` before relying on it: `ingest` must `copy` or `append` the bytes. If it keeps the slice instead, copy in the loop: `c.ingest(ts, int(h.Datalen), append([]byte(nil), buf[start:end]...))`.

Change the build tag of `internal/evidence/capture_other.go` to `//go:build !linux && !darwin`, and change its message to `"packet capture needs Linux or macOS"`.

- [ ] **Step 6: Run the tests and commit**

Run: `go test ./internal/evidence/ -v -run 'Dump|Darwin' && make vet && GOOS=darwin go vet ./...`
Expected: PASS. `TestStartDarwin` SKIPs without BPF access, and PASSes under `sudo go test` or with ChmodBPF.

```bash
git add -A
git commit -m "feat: capture probe traffic on macOS with BPF, and dump it all for --pcap"
```

---

### Task 7: The `assess` package replaces the episode engine

`Assess` judges one run. It is a pure function. The rule bodies are ported from `internal/diagnose/rules.go` with the changes listed below; everything else in them stays word for word, so the evidence lines read the same.

**Files:**
- Create: `internal/assess/assess.go`, `internal/assess/summary.go`, `internal/assess/rules.go`, `internal/assess/assess_test.go`
- Delete: `internal/diagnose/`
- Modify: `internal/record/record.go` (drop `Episode`, `ObsEpisode`, shaper events, `Conn.WANLoad`), `internal/sim/sim.go` (drop the `wanLoad` parameter), `internal/sim/sim_test.go`, `internal/probe/env.go`, `flow.go` and `http.go` (drop `Env.WANLoad`)

**Interfaces:**
- Consumes: `record.Conn`, `record.Retest`, `record.Capture`, `classify.HighOOO`, `classify.UploadLossy`, `config.Classify`, `config.ControlGroup`.
- Produces (package `assess`):

```go
type Batch struct {
	Conns       []*record.Conn
	InflationMs *float64 // ping RTT rise over the idle baseline while the batch ran; nil if unknown
}
type Ping struct {
	Target string
	Size   int // 56 or 1472
	Loaded bool
	Loss   float64
	RTTMs  *float64
}
type Capture struct {
	Group string
	record.Capture
}
type Run struct {
	Batches   []Batch
	Connects  []*record.Conn
	Pings     []Ping
	Retests   []record.Retest
	Captures  []Capture
	OpticsRx  *float64
	OpticsLow *float64
	Failover  bool
}
type Verdict struct {
	Pattern    int
	Name       string
	Segment    string
	Confidence string
	Groups     []string
	Evidence   []string
}
type Result struct {
	Verdicts    []Verdict
	Suggestions []string
}
func (r Result) Fault() bool
func Assess(r Run, th config.Classify) Result
const Low, Medium, High = "low", "medium", "high"
// Seg* constants as in diagnose/rules.go
func PatternName(p int) string
```

- `sim.Batch(seq int, at time.Time, target, group, family, edge string, flows ...Flow) []*record.Conn` (no `wanLoad`).
- `sim.Batches(conns []record.Conn) [][]*record.Conn`: groups consecutive connections by batch ID.

- [ ] **Step 1: Change `sim` and write the failing tests**

In `internal/sim/sim.go`:
- remove the `wanLoad float64` parameter from `Batch` and the `WANLoad: &wanLoad` field;
- in `Motivating`, drop the `0.05` argument from every `Batch` call;
- add:

```go
// Batches groups consecutive connections that share a batch ID and target.
func Batches(conns []record.Conn) [][]*record.Conn {
	var out [][]*record.Conn
	for i := 0; i < len(conns); {
		j := i
		var b []*record.Conn
		for j < len(conns) && conns[j].Batch == conns[i].Batch && conns[j].Target == conns[i].Target {
			b = append(b, &conns[j])
			j++
		}
		out = append(out, b)
		i = j
	}
	return out
}
```

Create `internal/assess/assess_test.go`:

```go
package assess_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/classify"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/sim"
)

var th = config.Default().Classify

type round struct {
	target, group, family, edge string
	inflation                   float64
	flows                       []sim.Flow
}

var (
	lossy   = sim.Flow{Mbps: 300, OOO: 0.08}
	idle    = sim.Flow{Mbps: 2, StallMs: 6000, OOO: 0}
	control = round{"leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", 0, sim.Flows(8, 0, sim.OK)}
)

// rounds builds a run that repeats the rounds n times, a minute apart.
func rounds(n int, rs ...round) assess.Run {
	var r assess.Run
	seq := 0
	for i := range n {
		for j, x := range rs {
			seq++
			at := sim.Start.Add(time.Duration(i)*time.Minute + time.Duration(j)*10*time.Second)
			b := assess.Batch{Conns: sim.Batch(seq, at, x.target, x.group, x.family, x.edge, x.flows...)}
			if x.inflation > 0 {
				b.InflationMs = new(x.inflation)
			}
			r.Batches = append(r.Batches, b)
		}
	}
	return r
}

func motivating() assess.Run {
	conns, obs := sim.Motivating()
	var r assess.Run
	for _, b := range sim.Batches(conns) {
		r.Batches = append(r.Batches, assess.Batch{Conns: b})
	}
	for _, o := range obs {
		if o.Kind == record.ObsICMP && o.LossRatio != nil {
			r.Pings = append(r.Pings, assess.Ping{Target: o.Target, Size: o.Size, Loss: *o.LossRatio, RTTMs: o.RTTMs})
		}
	}
	return r
}

// expect finds the verdict with the wanted pattern and checks it.
func expect(t *testing.T, res assess.Result, pattern int, segment, conf string) assess.Verdict {
	t.Helper()
	for _, v := range res.Verdicts {
		if v.Pattern == pattern {
			if v.Segment != segment || v.Confidence != conf {
				t.Errorf("pattern %d: %q, %s; want %q, %s\nevidence: %v", pattern, v.Segment, v.Confidence, segment, conf, v.Evidence)
			}
			return v
		}
	}
	t.Fatalf("no pattern %d verdict; got %+v", pattern, res.Verdicts)
	return assess.Verdict{}
}

// Acceptance: the motivating incident gives pattern 1, medium.
func TestMotivatingAssess(t *testing.T) {
	res := assess.Assess(motivating(), th)
	if len(res.Verdicts) != 1 {
		t.Fatalf("%d verdicts, want 1: %+v", len(res.Verdicts), res.Verdicts)
	}
	v := expect(t, res, 1, assess.SegISPOrInterconnect, assess.Medium)
	if !slices.Equal(v.Groups, []string{"fastly"}) {
		t.Errorf("groups = %v, want [fastly]", v.Groups)
	}
}

// Acceptance: a WAN capture showing the loss on arrival raises it to high.
func TestWANCaptureRaisesConfidence(t *testing.T) {
	r := motivating()
	r.Captures = append(r.Captures, assess.Capture{Group: "fastly", Capture: *sim.WANCapture(sim.Start).Capture})
	expect(t, assess.Assess(r, th), 1, assess.SegISPOrInterconnect, assess.High)
}

func TestCleanRun(t *testing.T) {
	res := assess.Assess(rounds(1, round{"debian-fastly", "fastly", "ipv4", "151.101.2.132", 0, sim.Flows(8, 0, sim.OK)}, control), th)
	if res.Fault() {
		t.Fatalf("clean run gave %+v", res.Verdicts)
	}
}

func TestAccessLine(t *testing.T) {
	r := rounds(3,
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 3, lossy)},
		round{"cloudflare-down", "cloudflare", "ipv4", "162.159.140.220", 0, sim.Flows(8, 2, lossy)},
		round{"leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", 0, sim.Flows(8, 3, lossy)})
	r.OpticsRx, r.OpticsLow = new(0.189), new(0.5)
	res := assess.Assess(r, th)
	v := expect(t, res, 2, assess.SegAccess, assess.High)
	if len(v.Groups) != 3 || len(res.Verdicts) != 1 {
		t.Errorf("pattern 2 must be one verdict for all groups; got %d verdicts, groups %v", len(res.Verdicts), v.Groups)
	}
}

func TestBufferbloat(t *testing.T) {
	res := assess.Assess(rounds(3,
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 180, sim.Flows(8, 3, sim.Flow{Mbps: 300, OOO: 0.05, QueueMs: 180})},
		control), th)
	expect(t, res, 4, assess.SegLocalBottleneck, assess.High)
}

// Latency under load with otherwise healthy connections is still reported.
func TestRunLevelBufferbloat(t *testing.T) {
	res := assess.Assess(rounds(1,
		round{"debian-fastly", "fastly", "ipv4", "151.101.2.132", 120, sim.Flows(8, 0, sim.OK)},
		round{"leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", 140, sim.Flows(8, 0, sim.OK)}), th)
	expect(t, res, 4, assess.SegLocalBottleneck, assess.Medium)
}

func TestIPv6Only(t *testing.T) {
	expect(t, assess.Assess(rounds(3,
		round{"ghcr-blob", "fastly", "ipv6", "2606:50c0:8001::154", 0, sim.Flows(8, 8, sim.Flow{ErrKind: record.ErrConnect})},
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 0, sim.OK)},
		control), th), 9, assess.SegIPv6, assess.High)
}

func TestEdgeSlowness(t *testing.T) {
	expect(t, assess.Assess(rounds(3,
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 4, idle)},
		round{"debian-fastly", "fastly", "ipv4", "151.101.2.132", 0, sim.Flows(8, 0, sim.OK)},
		control), th), 6, assess.SegCDN, assess.Medium)
}

func TestServerStall(t *testing.T) {
	expect(t, assess.Assess(rounds(3,
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 3, sim.Flow{ErrKind: record.ErrTTFB})},
		control), th), 7, assess.SegServer, assess.Medium)
}

func TestUploadFault(t *testing.T) {
	expect(t, assess.Assess(rounds(3,
		round{"cloudflare-up", "cloudflare", "ipv4", "162.159.140.220", 0, []sim.Flow{{Mbps: 150, Upload: true, Loss: 0.04}}},
		round{"cloudflare-down", "cloudflare", "ipv4", "162.159.140.220", 0, sim.Flows(8, 0, sim.OK)},
		control), th), 10, assess.SegUpstream, assess.Medium)
}

func mtuRun(n int) assess.Run {
	r := rounds(n, round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 8, sim.Flow{ErrKind: record.ErrTLS})}, control)
	r.Pings = []assess.Ping{{Target: "icmp", Size: 56, Loss: 0}, {Target: "icmp", Size: 1472, Loss: 1}}
	return r
}

func TestMTUBlackHole(t *testing.T) {
	expect(t, assess.Assess(mtuRun(3), th), 8, assess.SegPathMTU, assess.High)
}

// One bad batch is capped at medium and says how to confirm it.
func TestSingleBatchCappedAtMedium(t *testing.T) {
	v := expect(t, assess.Assess(mtuRun(1), th), 8, assess.SegPathMTU, assess.Medium)
	if !strings.Contains(strings.Join(v.Evidence, "\n"), "--repeat") {
		t.Errorf("evidence does not point at --repeat: %v", v.Evidence)
	}
}

// A follow-up that reproduces the fault lifts the cap.
func TestReproducingFollowUpKeepsHigh(t *testing.T) {
	r := mtuRun(1)
	r.Retests = []record.Retest{{Kind: record.RetestEdgePin, Group: "fastly", Total: 8, Bad: 8}}
	expect(t, assess.Assess(r, th), 8, assess.SegPathMTU, assess.High)
}

func TestStateFlush(t *testing.T) {
	r := rounds(1, round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 8, sim.Flow{Mbps: 100, ErrKind: record.ErrReset})})
	r.Failover = true
	expect(t, assess.Assess(r, th), 11, assess.SegFirewall, assess.Medium) // one batch: capped
}

func TestShaperSuggestion(t *testing.T) {
	res := assess.Assess(rounds(2,
		round{"ghcr-blob", "fastly", "ipv4", "185.199.109.154", 0, sim.Flows(8, 3, lossy)},
		round{"leaseweb-dal", config.ControlGroup, "ipv4", "108.59.15.1", 0, sim.Flows(8, 3, lossy)}), th)
	if !strings.Contains(strings.Join(res.Suggestions, "\n"), "shaper") {
		t.Errorf("suggestions = %v, want the shaper hint", res.Suggestions)
	}
}

// Eight flows that together fill a 1.7 Gbps WAN see a few percent out of
// order: the batch's own congestion at the bottleneck, not a path fault.
func TestSelfCongestionIsNotLoss(t *testing.T) {
	full := sim.Flow{Mbps: 200, OOO: 0.03}
	build := func(capacityMbps float64, flows ...sim.Flow) assess.Run {
		var r assess.Run
		for i := range 3 {
			for j, tg := range [][3]string{{"leaseweb-dal", config.ControlGroup, "209.58.159.68"}, {"debian-fastly", "fastly", "151.101.2.132"}} {
				conns := sim.Batch(2*i+j, sim.Start.Add(time.Duration(i)*time.Minute), tg[0], tg[1], "ipv4", tg[2], flows...)
				if capacityMbps > 0 {
					var agg float64
					for _, c := range conns {
						agg += c.GoodputMbps
					}
					for _, c := range conns {
						c.SelfLoad = new(agg / capacityMbps)
					}
					classify.Batch(conns, th)
				}
				r.Batches = append(r.Batches, assess.Batch{Conns: conns})
			}
		}
		return r
	}
	if res := assess.Assess(build(1700, sim.Flows(8, 8, full)...), th); res.Fault() {
		t.Errorf("a batch that fills the WAN gave %+v", res.Verdicts)
	}
	if res := assess.Assess(build(0, sim.Flows(8, 8, full)...), th); !res.Fault() {
		t.Error("with no known capacity, 3% out of order on every flow gave no verdict")
	}
	if res := assess.Assess(build(8000, sim.Flows(8, 8, full)...), th); !res.Fault() {
		t.Error("3% out of order at 20% WAN load gave no verdict")
	}
	if res := assess.Assess(build(1400, append(sim.Flows(7, 7, full), sim.Stuck)...), th); !res.Fault() {
		t.Error("a stalled flow in a saturating batch gave no verdict")
	}
}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `go test ./internal/assess/`
Expected: FAIL to compile (package `assess` does not exist).

- [ ] **Step 3: Create `internal/assess/assess.go`**

```go
// Package assess turns one on-demand run into verdicts: which failure
// pattern, which path segment, and how confident. It works by comparison:
// a fault confined to one content network, edge, IP family or direction
// rules out everything that network shares with the clean controls. It is
// a pure function of the run: it does no I/O and never reads the clock.
package assess

import (
	"fmt"
	"sort"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// Confidence levels.
const (
	Low    = "low"
	Medium = "medium"
	High   = "high"
)

// Batch is one finished batch of the run.
type Batch struct {
	Conns []*record.Conn
	// InflationMs is how far the ping RTT rose above the idle baseline
	// while the batch ran; nil when no ping ran alongside it.
	InflationMs *float64
}

// Ping is one ping series at one size.
type Ping struct {
	Target string
	Size   int  // 56 or 1472 bytes of payload
	Loaded bool // sent while a batch ran
	Loss   float64
	RTTMs  *float64
}

// Capture is a capture comparison for a group's affected edge.
type Capture struct {
	Group string
	record.Capture
}

// Run is everything one check measured.
type Run struct {
	Batches   []Batch
	Connects  []*record.Conn // tcp_connect results
	Pings     []Ping
	Retests   []record.Retest
	Captures  []Capture
	OpticsRx  *float64 // ISP gateway receive power, when the optics plugin ran
	OpticsLow *float64 // its low-alarm threshold
	Failover  bool     // the firewall's gateway status changed during the run
}

// Verdict names a pattern from the failure catalog and where the fault is.
type Verdict struct {
	Pattern    int
	Name       string
	Segment    string
	Confidence string
	Groups     []string // the target groups it applies to; "all" for run-wide findings
	Evidence   []string
}

// Result is the assessment of one run.
type Result struct {
	Verdicts    []Verdict // empty when no fault was found
	Suggestions []string  // hints that are not verdicts
}

// Fault reports whether the run found a fault.
func (r Result) Fault() bool { return len(r.Verdicts) > 0 }

// Assess applies the rule table to every group with a bad batch, merges
// verdicts that name the whole connection, and adds suggestions.
func Assess(r Run, th config.Classify) Result {
	s := newState(r, th)
	var res Result
	merged := map[string]int{} // pattern|segment -> index, for whole-connection patterns
	for _, g := range s.badGroups() {
		v := s.diagnose(g)
		if !s.reproduced(g) {
			if v.Confidence == High {
				v.Confidence = Medium
			}
			v.Evidence = append(v.Evidence, "seen in one batch only; run again with --repeat to confirm")
		}
		key := fmt.Sprintf("%d|%s", v.Pattern, v.Segment)
		if i, ok := merged[key]; ok {
			res.Verdicts[i].Groups = append(res.Verdicts[i].Groups, g)
			continue
		}
		v.Groups = []string{g}
		if v.Pattern == 2 || v.Pattern == 4 || v.Pattern == 11 {
			merged[key] = len(res.Verdicts)
		}
		res.Verdicts = append(res.Verdicts, v)
	}
	if len(res.Verdicts) == 0 {
		if v, ok := s.bufferbloat(); ok {
			res.Verdicts = append(res.Verdicts, v)
		}
	}
	res.Suggestions = s.suggestions()
	sort.SliceStable(res.Verdicts, func(i, j int) bool { return res.Verdicts[i].Groups[0] < res.Verdicts[j].Groups[0] })
	return res
}

// reproduced reports whether a group's fault showed more than once: in two
// bad batches, in a follow-up re-test, or in a capture that placed the loss.
func (s *state) reproduced(group string) bool {
	n := 0
	for i := range s.batches {
		if s.batches[i].group == group && s.batches[i].isBad() {
			n++
		}
	}
	if n >= 2 {
		return true
	}
	for _, r := range s.retests {
		if r.Group == group && r.Bad > 0 {
			return true
		}
	}
	for _, c := range s.captures {
		if c.Group == group && (c.LossAt == record.LossUpstream || c.LossAt == record.LossLAN) {
			return true
		}
	}
	return false
}
```

`TestBufferbloat` relies on `batchSum.loaded()` (in `summary.go`, below) treating a batch with `InflationMs` over 50 as loaded, so the pattern 4 rule sees every bad batch as loaded and the control batches as not.

- [ ] **Step 4: Create `internal/assess/summary.go`**

Port from `internal/diagnose/engine.go`:
- the constants `badShareOpen`, `cleanShare`, `senderIdleOOO` and `rttInflationMs` (drop `highLoad`, `shortWindow`, `longWindow`, `historyDays`, `streamIdle`);
- `batchSum`;
- `classRank`;
- `summarize`.

Make these changes:

1. `batchSum` replaces `wanLoad *float64` with `inflation *float64`, and `loaded()` becomes:

```go
// loaded reports a batch during which ping latency rose more than
// rttInflationMs over the idle baseline: the bottleneck queue was full.
func (b *batchSum) loaded() bool { return b.inflation != nil && *b.inflation > rttInflationMs }
```

2. `summarize` becomes a method on `*state`, takes `(b Batch)`, uses `b.Conns`, and sets `inflation: b.InflationMs`. Replace the failover line with:

```go
	if estReset > 0 && s.failover {
		sum.flush = true
	}
```

(Rename the local `s batchSum` to `sum`, since the receiver is now `s`.)

3. Add the state type and its constructor:

```go
type connectObs struct{ bad bool }

type state struct {
	th        config.Classify
	batches   []batchSum
	connects  []connectObs
	pings     []Ping
	retests   []record.Retest
	captures  []Capture
	opticsRx  *float64
	opticsLow *float64
	failover  bool
}

func newState(r Run, th config.Classify) *state {
	s := &state{th: th, pings: r.Pings, retests: r.Retests, captures: r.Captures,
		opticsRx: r.OpticsRx, opticsLow: r.OpticsLow, failover: r.Failover}
	for _, c := range r.Connects {
		slow := c.ConnectMs != nil && *c.ConnectMs >= 1000
		s.connects = append(s.connects, connectObs{bad: c.ErrKind == record.ErrConnect || slow})
	}
	for _, b := range r.Batches {
		var live []*record.Conn
		for _, c := range b.Conns {
			if c.Retest == "" && c.Probe != config.KindTCPConnect {
				live = append(live, c)
			}
		}
		if len(live) > 0 {
			s.batches = append(s.batches, s.summarize(Batch{Conns: live, InflationMs: b.InflationMs}))
		}
	}
	return s
}

// badGroups are the groups with at least one bad batch, sorted.
func (s *state) badGroups() []string {
	seen := map[string]bool{}
	var out []string
	for i := range s.batches {
		if b := &s.batches[i]; b.isBad() && !seen[b.group] {
			seen[b.group] = true
			out = append(out, b.group)
		}
	}
	sort.Strings(out)
	return out
}
```

- [ ] **Step 5: Create `internal/assess/rules.go`**

Port from `internal/diagnose/rules.go`:
- the `Seg*` constants, `patternNames`, `PatternName`, `verdict`, `groupStat`, `share`, `pct`, `raise`;
- `groupStats` and `diagnose`, as methods on `*state`.

Make these changes, and only these:

1. `window(loaded bool)` returns all batches of the run (`&s.batches[i]`), skipping `b.loaded()` ones unless `loaded` is true. There is no time cut.
2. `groupShare(group)` uses `s.groupStats(true)`.
3. `icmpLoss(size)` averages `p.Loss` over all `s.pings` with `p.Size == size`.
4. `latestCapture(group)` returns the last `s.captures` entry with that group and a `LossAt` other than `""` and `record.LossUnknown`.
5. `latestRetest(group, kind)` returns the last `s.retests` entry with that group and kind.
6. In `diagnose`:
   - drop `since` and the episode lookup;
   - in the bad/clean group split, change `g.badBatches >= 2` to `g.badBatches >= 1`, and `g.batches >= 2` to `g.batches >= 1`;
   - pattern 11: drop the `e.now.Sub(b.t) <= 30*time.Minute` condition, and use `s.failover` in place of `e.eventNear(...)`;
   - delete the pattern 13 peer block, the pattern 5 shaper block and the pattern 3 block entirely;
   - pattern 9: change `v4Batches >= 2` to `v4Batches >= 1`;
   - pattern 10: change `dBatches >= 2` to `dBatches >= 1`;
   - pattern 12: count over all `s.connects`; keep the evidence line with `cTotal >= 3` (was 10); delete the `nearLoad` evidence;
   - pattern 2: optics come from `s.opticsRx` and `s.opticsLow`, when both are non-nil. Delete the shaper evidence line (it moves to `suggestions`);
   - pattern 1: replace the cleanControls text `"the control targets on other networks were clean over the same hour"` with `"the control targets on other networks were clean in the same run"`, and `"no clean comparison group in the last hour"` with `"no clean comparison group in this run"`. Replace `"no ICMP data for the same hour"` with `"no ping data in this run"`.
7. Keep `SegHostLAN` and the LAN-capture verdict (pattern 13 with `SegHostLAN`). Change `SegHostLAN` to `"This computer or its LAN segment"`. Delete `SegHost` and `SegInterconnect` if nothing uses them.

Then add:

```go
// bufferbloat reports latency under load when no group had bad batches.
func (s *state) bufferbloat() (Verdict, bool) {
	var infl []float64
	for i := range s.batches {
		if p := s.batches[i].inflation; p != nil {
			infl = append(infl, *p)
		}
	}
	if len(infl) == 0 {
		return Verdict{}, false
	}
	sort.Float64s(infl)
	med := infl[len(infl)/2]
	if med <= rttInflationMs {
		return Verdict{}, false
	}
	v := verdict(4, SegLocalBottleneck, Medium,
		fmt.Sprintf("ping latency rose by a median of %.0f ms while transfers ran (%d batches)", med, len(infl)),
		"the transfers themselves were healthy: the queue at your bottleneck fills under load")
	v.Groups = []string{"all"}
	return v, true
}

// suggestions are hints that are not verdicts.
func (s *state) suggestions() []string {
	var out []string
	groups, withOOO := map[string]bool{}, map[string]bool{}
	for i := range s.batches {
		b := &s.batches[i]
		groups[b.group] = true
		if b.highOOO > 0 {
			withOOO[b.group] = true
		}
	}
	if len(groups) >= 2 && len(withOOO) == len(groups) {
		out = append(out, "Out-of-order packets showed up on every target. If your firewall shapes traffic, disable the shaper and run stallhound again.")
	}
	return out
}
```

- [ ] **Step 6: Run the new tests**

Run: `go test ./internal/assess/ -v`
Expected: PASS. If `TestMotivatingAssess` gives a different pattern, compare the ported `diagnose` with `internal/diagnose/rules.go` line by line before changing a threshold. Rule order must stay: 11, 4, 9, 8, 10, 12, 2, 6, 7, LAN capture, 1, fallback.

- [ ] **Step 7: Delete the engine and agent-only record fields**

```bash
git rm -r -q internal/diagnose
```

In `internal/record/record.go`, delete `Episode`, `ObsEpisode`, the `Episode` field of `Obs`, `EventShaperDisabled`, `EventShaperEnabled` and `Conn.WANLoad`. In `internal/probe`, delete `Env.WANLoad` and every `WANLoad: e.WANLoad()` it is used in (`flow.go`, `http.go`), plus its initialisation in `NewEnv`.

Run: `go build ./... && make vet && make test`
Expected: PASS.

- [ ] **Step 8: Commit**

```bash
git add -A
git commit -m "feat: assess one run instead of tracking episodes

A pure Assess replaces the episode engine. The rules keep their order;
patterns 3, 5 and 13 (peers) need history or a second host and go.
Bufferbloat comes from ping latency under load. A fault seen in one
batch is capped at medium until a repeat or follow-up reproduces it."
```

---

### Task 8: Live flow notifications

The live view needs to know when each connection opens and to read its progress while it runs.

**Files:**
- Create: `internal/probe/watch.go`, `internal/probe/watch_test.go`
- Modify: `internal/probe/env.go` (`Env.Watch`, `Conn.Progress`, `Conn.Last`), `internal/probe/flow.go` (`FlowSpec.Index`, call the hook), `internal/probe/http.go` (set `Index`)

**Interfaces:**
- Produces:

```go
type FlowStart struct {
	Batch  string
	Target string
	Group  string
	Family string
	Index  int   // position in its batch, from 0
	Want   int64 // bytes the flow will move; 0 when unbounded
	Retest string
	Conn   *Conn
}
// Env.Watch func(FlowStart): may be nil; called from the flow's goroutine.
func (c *Conn) Progress() (rx, tx uint64)
func (c *Conn) Last() (tcpinfo.Sample, bool)
```

- [ ] **Step 1: Write the failing test**

Create `internal/probe/watch_test.go`:

```go
package probe

import (
	"context"
	"fmt"
	"sync"
	"testing"
)

func TestWatchSeesEveryFlow(t *testing.T) {
	srv := rangeServer(t)
	e := testEnv(t, fmt.Sprintf("  - {name: lo, group: g, kind: http_parallel, url: %q, range: 1MiB, families: [ipv4]}\n", srv.URL))
	var (
		mu     sync.Mutex
		starts []FlowStart
	)
	e.Watch = func(f FlowStart) { mu.Lock(); starts = append(starts, f); mu.Unlock() }
	b := e.RunParallel(context.Background(), e.Cfg.Target("lo"), "ipv4", BatchOpts{})
	if len(starts) != 8 {
		t.Fatalf("%d flow starts, want 8", len(starts))
	}
	seen := map[int]bool{}
	for _, f := range starts {
		seen[f.Index] = true
		if f.Batch != b.ID || f.Target != "lo" || f.Group != "g" || f.Family != "ipv4" || f.Want != 1<<20 || f.Conn == nil {
			t.Errorf("flow start %+v", f)
		}
		if rx, _ := f.Conn.Progress(); rx == 0 {
			t.Errorf("flow %d: no bytes read", f.Index)
		}
		if _, ok := f.Conn.Last(); !ok {
			t.Errorf("flow %d: no sample", f.Index)
		}
	}
	if len(seen) != 8 {
		t.Errorf("indexes = %v, want 0..7", seen)
	}
}
```

- [ ] **Step 2: Run it to verify it fails**

Run: `go test ./internal/probe/ -run TestWatchSeesEveryFlow`
Expected: FAIL to compile.

- [ ] **Step 3: Implement**

`internal/probe/watch.go`:

```go
package probe

import "github.com/mm503/stallhound/internal/tcpinfo"

// FlowStart tells a watcher that a flow's connection is up. The watcher can
// poll Conn.Progress and Conn.Last until the connection closes.
type FlowStart struct {
	Batch  string
	Target string
	Group  string
	Family string
	Index  int   // position in its batch, from 0
	Want   int64 // bytes the flow will move; 0 when unbounded
	Retest string
	Conn   *Conn
}

// Progress returns the bytes read and written so far.
func (c *Conn) Progress() (rx, tx uint64) { return c.rx.Load(), c.tx.Load() }

// Last returns the latest kernel sample.
func (c *Conn) Last() (tcpinfo.Sample, bool) { return c.sampler.Last() }
```

In `env.go`, add to `Env`:

```go
	// Watch, when set, is told about every flow connection as it opens.
	// It is called from the flow's goroutine and must not block.
	Watch func(FlowStart)
```

In `flow.go`:
- add `Index int // position in the batch, from 0` to `FlowSpec`;
- in `DialContext`, after `pc = c` and `mu.Unlock()`, add:

```go
			if e.Watch != nil {
				want := s.Range
				if s.Upload > 0 {
					want = s.Upload
				}
				e.Watch(FlowStart{Batch: s.Batch, Target: s.Target.Name, Group: s.Target.Group, Family: s.Family,
					Index: s.Index, Want: want, Retest: s.Retest, Conn: c})
			}
```

In `http.go` `RunParallel`, add `Index: i,` to the `FlowSpec` literal inside `run`.

- [ ] **Step 4: Run and commit**

Run: `go test ./internal/probe/ && make vet`
Expected: PASS.

```bash
git add -A
git commit -m "feat: tell a watcher about each flow as it opens"
```

---

### Task 9: The run orchestrator

`run` plans what to probe, runs it in the order the spec gives, emits events for the UI and returns a `Report`. It is the only package that reads the clock to pace repeats. Batches cut short by Ctrl-C are dropped, because a batch aborted by the user says nothing about the path.

**Files:**
- Create: `internal/run/options.go`, `internal/run/plan.go`, `internal/run/events.go`, `internal/run/run.go`, `internal/run/followup.go`, `internal/run/plan_test.go`, `internal/run/run_test.go`
- Modify: `internal/config/config.go` (`NewURLTarget`)

**Interfaces:**
- Consumes:
  - `probe.Env` with `Validate`, `RunParallel`, `RunUpload`, `RunLong`, `RunConnect`, `RunNDT7`, `ICMPWindow`, `FollowUps`, `Trace`, `Budget`;
  - `probe.Privileges`, `probe.Link`;
  - `evidence.Capturer` (`DumpAll`), `evidence.Gaps`, `evidence.Compare`, `evidence.WANCapture`;
  - `plugins.NewOptics`, `plugins.NewGateway`;
  - `assess.Assess`.
- Produces (package `run`):

```go
type Options struct {
	Args      []string
	Flows     int
	Families  []string
	Size      config.Size
	Repeat    int
	Every     time.Duration
	Upload    bool
	Long      bool
	NDT7      bool
	FollowUps bool
	Controls  bool
	Pcap      string
}
func DefaultOptions() Options
func (o Options) Validate() error

type Plan struct{ Downloads, Uploads, Longs, Connects, Pings, NDT7 []*config.Target }
func MakePlan(cfg *config.Config, o Options) (Plan, error)

type Event interface{ event() }
type Phase struct{ Name string }
type BatchDone struct {
	Batch *probe.Batch
	Ping  *PingSummary
}
type Skipped struct{ What, Why string }
type Note struct{ Text string }
type Sink interface{ Event(Event) }
type PingSummary struct {
	Target              string
	Loss56, Loss1472    *float64
	RTTMs, IdleRTTMs    *float64
}

type Trace struct {
	Target, Edge, Text string
	FinalLoss          *float64
}
type Report struct {
	Link        probe.Link
	ConfigPath  string
	Options     Options
	Skipped     []Skipped
	Notes       []string
	Batches     []*probe.Batch
	Pings       map[string]*PingSummary // by batch ID
	Connects    []*record.Conn
	Retests     []record.Retest
	Captures    []assess.Capture
	Traces      []Trace
	Result      assess.Result
	Next        []string
	Bytes       int64
	Elapsed     time.Duration
	PcapPath    string
	Interrupted bool
}

type Runner struct {
	Cfg        *config.Config
	Env        *probe.Env
	Cap        *evidence.Capturer
	CapErr     string
	Privs      probe.Privileges
	Link       probe.Link
	ConfigPath string
	Opts       Options
	Sink       Sink
}
func (r *Runner) Run(ctx context.Context, p Plan) *Report
```

- `config.(*Config).NewURLTarget(name, url string) (Target, error)`.

- [ ] **Step 1: Write the failing plan tests**

Create `internal/run/plan_test.go`:

```go
package run

import (
	"strings"
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/config"
)

func builtins(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func names(ts []*config.Target) string {
	var n []string
	for _, t := range ts {
		n = append(n, t.Name)
	}
	return strings.Join(n, ",")
}

func TestPlanDefault(t *testing.T) {
	p, err := MakePlan(builtins(t), DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if got := names(p.Downloads); got != "debian-fastly,cloudflare-down,leaseweb-dal,clouvider-dal,hetzner-ash" {
		t.Errorf("downloads = %s", got)
	}
	if names(p.Uploads) != "cloudflare-up" || names(p.Connects) != "github-ssh,ghcr-tls" ||
		names(p.Pings) != "icmp-cloudflare,icmp-github" || len(p.Longs) != 0 || len(p.NDT7) != 0 {
		t.Errorf("plan = %+v", p)
	}
}

func TestPlanURLAddsOneControl(t *testing.T) {
	o := DefaultOptions()
	o.Args = []string{"https://example.com/big.bin"}
	p, err := MakePlan(builtins(t), o)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(p.Downloads); got != "example.com,leaseweb-dal" {
		t.Errorf("downloads = %s, want the URL and one control", got)
	}
	if p.Downloads[0].Group != "adhoc" || p.Downloads[0].Flows != 8 {
		t.Errorf("ad-hoc target = %+v", p.Downloads[0])
	}
	if len(p.Uploads) != 0 || len(p.Connects) != 0 || len(p.Pings) != 2 {
		t.Errorf("a named run probes only what was named, plus pings: %+v", p)
	}
	o.Controls = false
	p, _ = MakePlan(builtins(t), o)
	if names(p.Downloads) != "example.com" {
		t.Errorf("--no-controls: downloads = %s", names(p.Downloads))
	}
}

func TestPlanOverridesDoNotTouchConfig(t *testing.T) {
	cfg := builtins(t)
	o := DefaultOptions()
	o.Flows, o.Size, o.Families = 4, 5*config.MiB, []string{"ipv4"}
	p, err := MakePlan(cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	d := p.Downloads[0]
	if d.Flows != 4 || d.Range != 5*config.MiB || strings.Join(d.Families, ",") != "ipv4" {
		t.Errorf("overrides not applied: %+v", d)
	}
	if cfg.Target("debian-fastly").Flows != 8 {
		t.Error("MakePlan changed the config's target")
	}
}

func TestPlanUnknownName(t *testing.T) {
	o := DefaultOptions()
	o.Args = []string{"nope"}
	if _, err := MakePlan(builtins(t), o); err == nil || !strings.Contains(err.Error(), "stallhound targets") {
		t.Errorf("err = %v", err)
	}
}

func TestOptionsValidate(t *testing.T) {
	for name, mod := range map[string]func(*Options){
		"flows":  func(o *Options) { o.Flows = 17 },
		"repeat": func(o *Options) { o.Repeat = 0 },
		"every":  func(o *Options) { o.Repeat, o.Every = 3, 5*time.Second },
	} {
		o := DefaultOptions()
		mod(&o)
		if o.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := DefaultOptions().Validate(); err != nil {
		t.Errorf("defaults refused: %v", err)
	}
}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `go test ./internal/run/`
Expected: FAIL to compile (package `run` does not exist).

- [ ] **Step 3: Add `NewURLTarget` to `internal/config/config.go`**

```go
// NewURLTarget makes an ad-hoc http_parallel target in group "adhoc", with
// the usual defaults, for a URL given on the command line.
func (c *Config) NewURLTarget(name, url string) (Target, error) {
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return Target{}, fmt.Errorf("%q is not an http or https URL", url)
	}
	t := Target{Name: name, Group: "adhoc", Kind: KindHTTPParallel, URL: url}
	t.applyDefaults()
	if !c.IPv6Enabled() {
		t.Families = []string{"ipv4"}
	}
	return t, nil
}
```

- [ ] **Step 4: Create `options.go` and `plan.go`**

`internal/run/options.go`:

```go
// Package run carries out one on-demand check: pre-flight, batches, the
// upload, follow-ups and the assessment. It reports progress as events and
// returns a Report for the final screen.
package run

import (
	"fmt"
	"time"

	"github.com/mm503/stallhound/internal/config"
)

// Options are the choices of one check.
type Options struct {
	Args      []string      // target names or URLs from the command line
	Flows     int           // connections per batch; 0 keeps each target's own
	Families  []string      // limit to these IP families; nil keeps each target's own
	Size      config.Size   // bytes per connection; 0 keeps each target's own
	Repeat    int           // batches per target and family
	Every     time.Duration // gap between repeats of one target
	Upload    bool
	Long      bool
	NDT7      bool
	FollowUps bool
	Controls  bool   // add a control target when targets are named
	Pcap      string // save captured probe packets here
}

// DefaultOptions are the options of a bare `stallhound`.
func DefaultOptions() Options {
	return Options{Repeat: 1, Every: 30 * time.Second, Upload: true, FollowUps: true, Controls: true}
}

// Validate refuses options that break the rate limits.
func (o Options) Validate() error {
	switch {
	case o.Flows > 16:
		return fmt.Errorf("-n %d: at most 16 connections per batch; bursts trip SYN rate limits", o.Flows)
	case o.Repeat < 1:
		return fmt.Errorf("--repeat must be at least 1")
	case o.Repeat > 1 && o.Every < 15*time.Second:
		return fmt.Errorf("--every %s: repeats of one target must be at least 15s apart", o.Every)
	}
	return nil
}
```

`internal/run/plan.go`:

```go
package run

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/mm503/stallhound/internal/config"
)

// Plan is what one run will probe, in run order. Targets are copies with
// the options applied; the config is not changed.
type Plan struct {
	Downloads, Uploads, Longs, Connects, Pings, NDT7 []*config.Target
}

// MakePlan picks the targets. With no arguments: every configured target,
// with --long and --ndt7 adding those kinds. With arguments: the named
// targets and URLs, one control download unless Controls is false, and the
// ping targets, which give the latency baseline.
func MakePlan(cfg *config.Config, o Options) (Plan, error) {
	var p Plan
	picked := map[string]bool{}
	pick := func(t *config.Target) {
		if picked[t.Name] {
			return
		}
		picked[t.Name] = true
		c := *t
		c.Families = slices.Clone(t.Families)
		applyOverrides(&c, o)
		if len(c.Families) == 0 {
			return
		}
		switch c.Kind {
		case config.KindHTTPParallel:
			p.Downloads = append(p.Downloads, &c)
		case config.KindUpload:
			p.Uploads = append(p.Uploads, &c)
		case config.KindHTTPLong:
			p.Longs = append(p.Longs, &c)
		case config.KindTCPConnect:
			p.Connects = append(p.Connects, &c)
		case config.KindICMP:
			p.Pings = append(p.Pings, &c)
		case config.KindNDT7:
			p.NDT7 = append(p.NDT7, &c)
		}
	}
	if len(o.Args) == 0 {
		for i := range cfg.Targets {
			t := &cfg.Targets[i]
			switch {
			case t.Kind == config.KindHTTPLong && !o.Long,
				t.Kind == config.KindNDT7 && !o.NDT7,
				t.Kind == config.KindUpload && !o.Upload:
				continue
			}
			pick(t)
		}
		return p, p.check()
	}
	for _, a := range o.Args {
		if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") {
			u, err := url.Parse(a)
			if err != nil {
				return p, fmt.Errorf("%q: %w", a, err)
			}
			name := u.Hostname()
			for n := 2; picked[name] || cfg.Target(name) != nil; n++ {
				name = fmt.Sprintf("%s-%d", u.Hostname(), n)
			}
			t, err := cfg.NewURLTarget(name, a)
			if err != nil {
				return p, err
			}
			pick(&t)
			continue
		}
		t := cfg.Target(a)
		if t == nil {
			return p, fmt.Errorf("unknown target %q: run `stallhound targets` to list them, or give a URL", a)
		}
		pick(t)
	}
	if o.Controls && !slices.ContainsFunc(p.Downloads, func(t *config.Target) bool { return t.Group == config.ControlGroup }) {
		for i := range cfg.Targets {
			if t := &cfg.Targets[i]; t.Group == config.ControlGroup && t.Kind == config.KindHTTPParallel {
				pick(t)
				break
			}
		}
	}
	for i := range cfg.Targets {
		if t := &cfg.Targets[i]; t.Kind == config.KindICMP {
			pick(t)
		}
	}
	return p, p.check()
}

func applyOverrides(t *config.Target, o Options) {
	if o.Flows > 0 && t.Kind == config.KindHTTPParallel {
		t.Flows = o.Flows
	}
	if o.Size > 0 {
		switch t.Kind {
		case config.KindHTTPParallel:
			t.Range = o.Size
		case config.KindUpload:
			t.Size = o.Size
		}
	}
	if len(o.Families) > 0 {
		t.Families = slices.DeleteFunc(t.Families, func(f string) bool { return !slices.Contains(o.Families, f) })
	}
}

func (p Plan) check() error {
	if len(p.Downloads)+len(p.Uploads) == 0 {
		return fmt.Errorf("nothing to probe: no download or upload target is left")
	}
	return nil
}
```

Run: `go test ./internal/run/ -run 'Plan|Options'`
Expected: PASS.

- [ ] **Step 5: Write the failing run tests**

Create `internal/run/run_test.go`:

```go
package run

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/probe"
)

// server answers "Range: bytes=0-N" with N+1 zero bytes. When stallFirst
// is set, the first request for exactly 2 MiB sends 64 KiB and then hangs:
// the motivating stuck connection in miniature. Validation asks for 1 MiB,
// so it never hangs.
func server(t *testing.T, stallFirst bool) *httptest.Server {
	t.Helper()
	var stalled atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		end := 1<<20 - 1
		if v, ok := strings.CutPrefix(r.Header.Get("Range"), "bytes=0-"); ok {
			end, _ = strconv.Atoi(v)
		}
		n := end + 1
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", end, n))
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
	return srv
}

type events struct {
	mu  sync.Mutex
	got []Event
}

func (e *events) Event(ev Event) { e.mu.Lock(); e.got = append(e.got, ev); e.mu.Unlock() }

func runner(t *testing.T, cdn, ctl *httptest.Server) (*Runner, Plan) {
	t.Helper()
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
builtin_targets: false
asn_lookup: off
targets:
  - {name: cdn, group: cdn, kind: http_parallel, url: %q, range: 2MiB, timeout: 3s, families: [ipv4]}
  - {name: ctl, group: control, kind: http_parallel, url: %q, range: 2MiB, timeout: 3s, families: [ipv4]}
`, cdn.URL, ctl.URL)))
	if err != nil {
		t.Fatal(err)
	}
	o := DefaultOptions()
	p, err := MakePlan(cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	env := probe.NewEnv(cfg, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	return &Runner{Cfg: cfg, Env: env, CapErr: "not in tests", Opts: o, Sink: &events{}}, p
}

func TestRunClean(t *testing.T) {
	r, p := runner(t, server(t, false), server(t, false))
	rep := r.Run(context.Background(), p)
	if rep.Result.Fault() {
		t.Fatalf("clean run gave %+v", rep.Result.Verdicts)
	}
	if len(rep.Batches) != 2 || len(rep.Retests) != 0 {
		t.Errorf("%d batches, %d re-tests; want 2 and 0", len(rep.Batches), len(rep.Retests))
	}
	skipped := fmt.Sprint(rep.Skipped)
	for _, want := range []string{"packet capture", "ping", "traceroute"} {
		if !strings.Contains(skipped, want) {
			t.Errorf("skipped = %s, want %s listed", skipped, want)
		}
	}
	if rep.Bytes < 4*(2<<20) {
		t.Errorf("moved %d bytes; expected at least the two batches", rep.Bytes)
	}
}

func TestRunStuckConnection(t *testing.T) {
	r, p := runner(t, server(t, true), server(t, false))
	rep := r.Run(context.Background(), p)
	if !rep.Result.Fault() {
		t.Fatal("a stalled connection gave no verdict")
	}
	if v := rep.Result.Verdicts[0]; v.Groups[0] != "cdn" {
		t.Errorf("verdict for %v, want cdn", v.Groups)
	}
	if len(rep.Retests) == 0 || rep.Retests[0].Kind != "edge_pin" {
		t.Errorf("re-tests = %+v, want follow-ups to run", rep.Retests)
	}
	done := 0
	for _, ev := range r.Sink.(*events).got {
		if _, ok := ev.(BatchDone); ok {
			done++
		}
	}
	if done != len(rep.Batches) {
		t.Errorf("%d BatchDone events for %d batches", done, len(rep.Batches))
	}
}

// A batch cut short by Ctrl-C says nothing about the path.
func TestInterruptedBatchIsDropped(t *testing.T) {
	r, p := runner(t, server(t, true), server(t, false))
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(1500*time.Millisecond, cancel)
	rep := r.Run(ctx, p)
	if !rep.Interrupted || rep.Result.Fault() {
		t.Errorf("interrupted = %v, fault = %v; want true, false", rep.Interrupted, rep.Result.Fault())
	}
}
```

Run: `go test ./internal/run/ -run TestRun`
Expected: FAIL to compile (`Runner` undefined).

- [ ] **Step 6: Create `events.go`**

Write the event and report types from the Interfaces block in full, each with a doc comment. Each event type gets an `event()` method. Then add:

```go
func (Phase) event()     {}
func (BatchDone) event() {}
func (Skipped) event()   {}
func (Note) event()      {}
```

- [ ] **Step 7: Create `run.go`**

```go
package run

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/evidence"
	"github.com/mm503/stallhound/internal/plugins"
	"github.com/mm503/stallhound/internal/probe"
)

const (
	idlePingWindow = 3 * time.Second
	traceRounds    = 10
)

// Runner carries out one check.
type Runner struct {
	Cfg        *config.Config
	Env        *probe.Env
	Cap        *evidence.Capturer // nil when capture is unavailable
	CapErr     string             // why Cap is nil
	Privs      probe.Privileges
	Link       probe.Link
	ConfigPath string
	Opts       Options
	Sink       Sink
}

// runState accumulates one run's results; its methods are safe for
// concurrent use.
type runState struct {
	r       *Runner
	mu      sync.Mutex
	rep     *Report
	batches []assess.Batch
	pings   []assess.Ping
	idleRTT map[string]*float64 // ping target -> idle 56-byte RTT
}

func (s *runState) emit(e Event) {
	if s.r.Sink != nil {
		s.r.Sink.Event(e)
	}
}

func (s *runState) skip(what, why string) {
	s.mu.Lock()
	s.rep.Skipped = append(s.rep.Skipped, Skipped{what, why})
	s.mu.Unlock()
	s.emit(Skipped{what, why})
}

func (s *runState) note(format string, a ...any) {
	text := fmt.Sprintf(format, a...)
	s.mu.Lock()
	s.rep.Notes = append(s.rep.Notes, text)
	s.mu.Unlock()
	s.emit(Note{text})
}

// Run carries out the plan. When ctx ends it stops starting work, drops the
// batch it cut short, and assesses what finished.
func (r *Runner) Run(ctx context.Context, p Plan) *Report {
	start := time.Now()
	st := &runState{r: r, idleRTT: map[string]*float64{},
		rep: &Report{Link: r.Link, ConfigPath: r.ConfigPath, Options: r.Opts, Pings: map[string]*PingSummary{}}}

	st.emit(Phase{"pre-flight"})
	if r.Cap == nil {
		st.skip("packet capture", r.CapErr)
	}
	if !r.Privs.ICMP {
		st.skip("ping checks", r.Privs.ICMPWhy)
	}
	if !r.Privs.Raw {
		st.skip("traceroute", "needs root: run with sudo")
	}
	if r.Link.Kind == probe.LinkWiFi {
		st.note("%s is Wi-Fi: results include your Wi-Fi link", r.Link.Iface)
	}
	p = r.validate(ctx, st, p)
	gw0 := r.gateway(ctx)
	opticsRx, opticsLow := r.optics(ctx)
	r.idlePings(ctx, st, p.Pings)

	st.emit(Phase{"downloads"})
	r.downloads(ctx, st, p)
	if len(p.Uploads)+len(p.Longs) > 0 && ctx.Err() == nil {
		st.emit(Phase{"upload"})
		for _, t := range p.Uploads {
			r.eachFamily(ctx, st, t, p.Pings, func(ctx context.Context, fam string) *probe.Batch { return r.Env.RunUpload(ctx, t, fam) })
		}
		for _, t := range p.Longs {
			r.eachFamily(ctx, st, t, p.Pings, func(ctx context.Context, fam string) *probe.Batch { return r.Env.RunLong(ctx, t, fam) })
		}
	}
	for _, t := range p.NDT7 {
		if ctx.Err() != nil {
			break
		}
		if _, obs := r.Env.RunNDT7(ctx, t); obs != nil && obs.NDT != nil {
			n := obs.NDT
			st.note("M-Lab NDT (%s): download %.0f Mbps, upload %.0f Mbps", n.Server, n.DownloadMbps, n.UploadMbps)
		}
	}
	if r.Opts.FollowUps && ctx.Err() == nil {
		r.followUps(ctx, st)
	}
	if r.Opts.Pcap != "" {
		r.savePcap(st)
	}
	failover := false
	if gw0 != nil {
		if gw1 := r.gateway(ctx); gw1 != nil && !maps.Equal(gw0, gw1) {
			failover = true
			st.note("the firewall's gateway status changed during the run")
		}
	}

	rep := st.rep
	rep.Result = assess.Assess(assess.Run{Batches: st.batches, Connects: rep.Connects, Pings: st.pings,
		Retests: rep.Retests, Captures: rep.Captures, OpticsRx: opticsRx, OpticsLow: opticsLow, Failover: failover},
		r.Cfg.Classify)
	rep.Next = nextSteps(rep, r.Cap != nil)
	rep.Bytes = r.Env.Budget.Used()
	rep.Elapsed = time.Since(start)
	rep.Interrupted = ctx.Err() != nil
	return rep
}

// validate drops targets and families that cannot be probed, saying why.
func (r *Runner) validate(ctx context.Context, st *runState, p Plan) Plan {
	check := func(ts []*config.Target) []*config.Target {
		fams := make([][]string, len(ts))
		var wg sync.WaitGroup
		for i, t := range ts {
			wg.Go(func() {
				for _, f := range t.Families {
					err := r.Env.Validate(ctx, t, f)
					var nf *probe.ErrNoFamily
					switch {
					case err == nil:
						fams[i] = append(fams[i], f)
					case errors.As(err, &nf):
						st.note("%s has no %s route or address; skipping %s for it", t.Name, famName(f), famName(f))
					default:
						st.skip(fmt.Sprintf("%s (%s)", t.Name, famName(f)), err.Error())
					}
				}
			})
		}
		wg.Wait()
		var kept []*config.Target
		for i, t := range ts {
			if len(fams[i]) > 0 {
				t.Families = fams[i]
				kept = append(kept, t)
			}
		}
		return kept
	}
	p.Downloads, p.Uploads, p.Longs = check(p.Downloads), check(p.Uploads), check(p.Longs)
	return p
}

func famName(f string) string {
	if f == "ipv6" {
		return "IPv6"
	}
	return "IPv4"
}

// downloads runs every download target and family, Repeat times, keeping
// repeats of one target Every apart. The connect checks run alongside the
// first batch, so they see the link under load.
func (r *Runner) downloads(ctx context.Context, st *runState, p Plan) {
	var connects sync.WaitGroup
	first := true
	last := map[string]time.Time{}
	for round := 1; round <= r.Opts.Repeat && ctx.Err() == nil; round++ {
		for _, t := range p.Downloads {
			for _, fam := range t.Families {
				if ctx.Err() != nil {
					break
				}
				key := t.Name + "/" + fam
				if prev, ok := last[key]; ok {
					sleepCtx(ctx, r.Opts.Every-time.Since(prev))
				}
				last[key] = time.Now()
				if first {
					first = false
					for _, c := range p.Connects {
						for _, cf := range c.Families {
							connects.Go(func() {
								rec := r.Env.RunConnect(ctx, c, cf)
								st.mu.Lock()
								st.rep.Connects = append(st.rep.Connects, rec)
								st.mu.Unlock()
							})
						}
					}
				}
				r.oneBatch(ctx, st, t, fam, p.Pings, func(ctx context.Context) *probe.Batch {
					return r.Env.RunParallel(ctx, t, fam, probe.BatchOpts{})
				})
			}
		}
	}
	connects.Wait()
}

func (r *Runner) eachFamily(ctx context.Context, st *runState, t *config.Target, pings []*config.Target, run func(context.Context, string) *probe.Batch) {
	for _, fam := range t.Families {
		if ctx.Err() != nil {
			return
		}
		r.oneBatch(ctx, st, t, fam, pings, func(ctx context.Context) *probe.Batch { return run(ctx, fam) })
	}
}

// oneBatch runs a batch with a ping alongside it, and records both.
func (r *Runner) oneBatch(ctx context.Context, st *runState, t *config.Target, fam string, pings []*config.Target, run func(context.Context) *probe.Batch) {
	if code, ok := r.Env.Budget.Refused(t.Name); ok {
		st.note("%s refused an earlier request with HTTP %d; skipped for the rest of this run", t.Name, code)
		return
	}
	pt := pingFor(t.Group, pings)
	var (
		res []probe.ICMPResult
		wg  sync.WaitGroup
	)
	pctx, stop := context.WithCancel(ctx)
	if pt != nil && r.Privs.ICMP {
		wg.Go(func() { res, _ = r.Env.ICMPWindow(pctx, pt, pt.Families[0], 5*time.Minute) })
	}
	b := run(ctx)
	stop()
	wg.Wait()
	if b == nil || ctx.Err() != nil {
		return // cut short by Ctrl-C: says nothing about the path
	}
	ps, inflation := st.addPings(pt, res, true)
	st.mu.Lock()
	st.rep.Batches = append(st.rep.Batches, b)
	if ps != nil {
		st.rep.Pings[b.ID] = ps
	}
	st.batches = append(st.batches, assess.Batch{Conns: b.Conns, InflationMs: inflation})
	st.mu.Unlock()
	st.emit(BatchDone{Batch: b, Ping: ps})
}

// pingFor picks the ping target of the same group, else the first one.
func pingFor(group string, pings []*config.Target) *config.Target {
	for _, p := range pings {
		if p.Group == group {
			return p
		}
	}
	if len(pings) > 0 {
		return pings[0]
	}
	return nil
}

func (r *Runner) idlePings(ctx context.Context, st *runState, pings []*config.Target) {
	if !r.Privs.ICMP {
		return
	}
	var wg sync.WaitGroup
	for _, t := range pings {
		wg.Go(func() {
			res, err := r.Env.ICMPWindow(ctx, t, t.Families[0], idlePingWindow)
			if err != nil {
				st.skip("ping "+t.Name, err.Error())
				return
			}
			st.addPings(t, res, false)
		})
	}
	wg.Wait()
}

// addPings records ping results for the assessment. For a loaded series it
// returns the summary and the RTT rise over the idle baseline.
func (s *runState) addPings(t *config.Target, res []probe.ICMPResult, loaded bool) (*PingSummary, *float64) {
	if t == nil || len(res) == 0 {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ps := &PingSummary{Target: t.Name, IdleRTTMs: s.idleRTT[t.Name]}
	for _, x := range res {
		o := x.Obs
		if o.LossRatio == nil {
			continue
		}
		s.pings = append(s.pings, assess.Ping{Target: t.Name, Size: o.Size, Loaded: loaded, Loss: *o.LossRatio, RTTMs: o.RTTMs})
		switch o.Size {
		case probe.ICMPSmall:
			ps.Loss56, ps.RTTMs = o.LossRatio, o.RTTMs
			if !loaded {
				s.idleRTT[t.Name] = o.RTTMs
			}
		case probe.ICMPLarge:
			ps.Loss1472 = o.LossRatio
		}
	}
	var inflation *float64
	if ps.RTTMs != nil && ps.IdleRTTMs != nil {
		inflation = new(max(0, *ps.RTTMs-*ps.IdleRTTMs))
	}
	return ps, inflation
}

func (r *Runner) gateway(ctx context.Context) map[string]string {
	g := r.Cfg.Plugins.Gateway
	if g == nil {
		return nil
	}
	m, err := plugins.NewGateway(g).Read(ctx)
	if err != nil {
		return nil
	}
	return m
}

func (r *Runner) optics(ctx context.Context) (rx, low *float64) {
	oc := r.Cfg.Plugins.Optics
	if oc == nil {
		return nil, nil
	}
	o, err := plugins.NewOptics(oc)
	if err != nil {
		return nil, nil
	}
	if rx, _, err = o.Read(ctx); err != nil || rx == nil {
		return nil, nil
	}
	return rx, new(oc.LowThreshold)
}

func (r *Runner) savePcap(st *runState) {
	if r.Cap == nil {
		st.skip("--pcap", r.CapErr)
		return
	}
	f, err := os.Create(r.Opts.Pcap)
	if err != nil {
		st.skip("--pcap", err.Error())
		return
	}
	n, err := r.Cap.DumpAll(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		st.skip("--pcap", err.Error())
		return
	}
	st.rep.PcapPath = r.Opts.Pcap
	st.note("saved %d probe packets to %s", n, r.Opts.Pcap)
}

func sleepCtx(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// nextSteps suggests the commands that would settle the result.
func nextSteps(rep *Report, capturing bool) []string {
	if !rep.Result.Fault() {
		return nil
	}
	target := ""
	bad := map[string]bool{}
	for _, v := range rep.Result.Verdicts {
		for _, g := range v.Groups {
			bad[g] = true
		}
	}
	for _, b := range rep.Batches {
		if bad[b.Target.Group] && b.Target.Kind == config.KindHTTPParallel {
			target = " " + b.Target.Name
			break
		}
	}
	var out []string
	if !capturing {
		out = append(out, "sudo stallhound check --pcap fault.pcap"+target)
	}
	if rep.Options.Repeat == 1 {
		out = append(out, "stallhound check --repeat 10"+target)
	}
	return out
}
```

Check the signatures of `plugins.NewGateway(...).Read` and `plugins.NewOptics(...).Read` against `internal/plugins/plugins.go`, and of `RunNDT7` against `internal/probe/ndt7.go`. Adjust the calls if they differ; do not change the plugins.

- [ ] **Step 8: Create `internal/run/followup.go`**

```go
package run

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/assess"
	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/evidence"
	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
)

// maxFollowUpTargets bounds how long follow-ups take.
const maxFollowUpTargets = 2

type suspect struct {
	t    *config.Target
	conn *record.Conn
	bad  int
}

// followUps re-tests the worst connection of the targets with the most bad
// connections.
func (r *Runner) followUps(ctx context.Context, st *runState) {
	by := map[string]*suspect{}
	for _, b := range st.rep.Batches {
		if b.Target.Kind != config.KindHTTPParallel {
			continue
		}
		for _, c := range b.Conns {
			if c.Retest != "" || !record.IsBad(c.Class) || c.Remote == "" {
				continue
			}
			s := by[b.Target.Name]
			if s == nil {
				s = &suspect{t: b.Target, conn: c}
				by[b.Target.Name] = s
			}
			s.bad++
			if c.GoodputMbps < s.conn.GoodputMbps {
				s.conn = c
			}
		}
	}
	var list []*suspect
	for _, s := range by {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].bad != list[j].bad {
			return list[i].bad > list[j].bad
		}
		return list[i].t.Name < list[j].t.Name
	})
	if len(list) == 0 {
		return
	}
	st.emit(Phase{"follow-ups"})
	for _, s := range list[:min(len(list), maxFollowUpTargets)] {
		if ctx.Err() != nil {
			return
		}
		r.followUp(ctx, st, s.t, s.conn)
	}
}

func (r *Runner) followUp(ctx context.Context, st *runState, t *config.Target, c *record.Conn) {
	remote, err := netip.ParseAddrPort(c.Remote)
	if err != nil {
		return
	}
	edge := remote.Addr().Unmap()
	wan := r.Cfg.Plugins.WANCapture
	var (
		wg      sync.WaitGroup
		wanErr  error
		wanPath string
	)
	if wan != nil {
		if f, err := os.CreateTemp("", "stallhound-wan-*.pcap"); err == nil {
			wanPath = f.Name()
			f.Close()
			defer os.Remove(wanPath)
			wg.Go(func() { wanErr = evidence.WANCapture(ctx, wan, edge, wanPath) })
			sleepCtx(ctx, 2*time.Second) // let tcpdump start on the firewall
		}
	}
	since := time.Now()
	retests, batches := r.Env.FollowUps(ctx, probe.FollowUpSpec{Target: t, Conn: c, AltPath: r.Cfg.Plugins.AltPath})
	for _, b := range batches {
		st.mu.Lock()
		st.rep.Batches = append(st.rep.Batches, b)
		st.mu.Unlock()
		st.emit(BatchDone{Batch: b})
	}
	st.mu.Lock()
	st.rep.Retests = append(st.rep.Retests, retests...)
	st.mu.Unlock()
	if r.Privs.Raw && ctx.Err() == nil {
		tr := r.Env.Trace(ctx, netip.AddrPortFrom(edge, remote.Port()), traceRounds)
		trace := Trace{Target: t.Name, Edge: edge.String(), Text: tr.Text()}
		if l, ok := tr.FinalLoss(); ok {
			trace.FinalLoss = &l
		}
		st.mu.Lock()
		st.rep.Traces = append(st.rep.Traces, trace)
		st.mu.Unlock()
	}
	wg.Wait()

	capt := record.Capture{Target: t.Name, Edge: edge.String(), Trigger: "follow-up"}
	var local evidence.GapStats
	if r.Cap != nil {
		var buf bytes.Buffer
		if _, err := r.Cap.DumpAll(&buf); err == nil {
			if g, err := evidence.Gaps(bytes.NewReader(buf.Bytes()), edge, since); err == nil && g.Segments > 0 {
				local = g
				capt.LocalGapRatio = new(g.Ratio())
			}
		}
	}
	if wanPath != "" {
		if wanErr != nil {
			capt.LossAt = record.LossUnknown
			st.note("WAN capture: %v", wanErr)
		} else if f, err := os.Open(wanPath); err == nil {
			g, err := evidence.Gaps(f, edge, time.Time{})
			f.Close()
			if err == nil {
				capt.WANGapRatio, capt.WANSegments = new(g.Ratio()), g.Segments
				capt.LossAt = evidence.Compare(local, g)
			}
		}
	}
	if capt.LocalGapRatio != nil || capt.LossAt != "" {
		st.mu.Lock()
		st.rep.Captures = append(st.rep.Captures, assess.Capture{Group: t.Group, Capture: capt})
		st.mu.Unlock()
	}
}
```

Check `evidence.GapStats` for the `Segments` field and the `Gaps`/`Compare` signatures in `internal/evidence/analyze.go`; `Gaps(r io.Reader, remote netip.Addr, since time.Time)` and `Compare(local, wan GapStats) string` are what this code expects.

- [ ] **Step 9: Run the tests**

Run: `go test ./internal/run/ -v`
Expected: PASS. `TestRunStuckConnection` takes about 10 s (a 3 s stall plus the follow-ups).

- [ ] **Step 10: Commit**

```bash
make vet && make test
git add -A
git commit -m "feat: orchestrate one on-demand run

Pre-flight checks, batches one target at a time with ping alongside,
upload, follow-ups with traceroute and capture analysis, then Assess.
Batches cut short by Ctrl-C are dropped."
```

---

### Task 10: Terminal output

Three renderers: plain lines for pipes, a live view for terminals, and the final screen. Golden files pin the plain and final output.

**Files:**
- Create: `internal/ui/format.go`, `internal/ui/plain.go`, `internal/ui/live.go`, `internal/ui/final.go`, `internal/ui/ui_test.go`, `internal/ui/testdata/*.golden`

**Interfaces:**
- Consumes: `run.Event`, `run.Report`, `probe.FlowStart`, `tcpinfo.OOO`, `assess.Result`.
- Produces:

```go
func NewPlain(w io.Writer) *Plain // implements run.Sink
func NewLive(w io.Writer, width int, color bool) *Live
func (l *Live) Watch(f probe.FlowStart)
func (l *Live) Event(e run.Event)
func (l *Live) Start()
func (l *Live) Stop()
func Final(w io.Writer, rep *run.Report, color, verbose bool)
```

- [ ] **Step 1: Write the failing golden tests**

Create `internal/ui/ui_test.go`:

```go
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

func (f fakeSource) Progress() (uint64, uint64)    { return f.rx, 0 }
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
```

Run: `go test ./internal/ui/`
Expected: FAIL to compile.

- [ ] **Step 2: Create `format.go`**

```go
// Package ui renders a run: plain lines for pipes and logs, a live view for
// terminals, and the final screen.
package ui

import (
	"fmt"
	"strings"

	"github.com/mm503/stallhound/internal/record"
)

type palette struct{ on bool }

func (p palette) wrap(code, s string) string {
	if !p.on || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}
func (p palette) red(s string) string    { return p.wrap("31", s) }
func (p palette) yellow(s string) string { return p.wrap("33", s) }
func (p palette) bold(s string) string   { return p.wrap("1", s) }
func (p palette) dim(s string) string    { return p.wrap("2", s) }

// class colours a string by connection class.
func (p palette) class(class, s string) string {
	switch class {
	case record.ClassFailed, record.ClassReset, record.ClassStalled, record.ClassCrawl:
		return p.red(s)
	case record.ClassLossy, record.ClassSlow:
		return p.yellow(s)
	}
	return s
}

// mbs formats megabits per second as megabytes per second.
func mbs(mbps float64) string { return fmt.Sprintf("%.1f MB/s", mbps/8) }

func famName(f string) string {
	if f == "ipv6" {
		return "IPv6"
	}
	return "IPv4"
}

func pct(v float64) string { return fmt.Sprintf("%.1f%%", 100*v) }

func bar(frac float64, width int) string {
	n := int(frac*float64(width) + 0.5)
	n = max(0, min(width, n))
	return strings.Repeat("█", n) + strings.Repeat("░", width-n)
}

func humanBytes(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.1f GB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.0f MB", float64(n)/1e6)
	}
	return fmt.Sprintf("%d kB", n/1000)
}

// truncate cuts s to width runes. Escape codes count toward the width, so
// call it before colouring.
func truncate(s string, width int) string {
	r := []rune(s)
	if width > 0 && len(r) > width {
		return string(r[:width])
	}
	return s
}

// connDetail is the class and the signals behind it.
func connDetail(c *record.Conn) string {
	var parts []string
	if c.Class != record.ClassOK && !(c.Class == record.ClassStalled && c.LongestStallMs >= 1000) {
		parts = append(parts, c.Class) // a stall is named with its length below
	}
	if c.OOORatio != nil && *c.OOORatio > 0 {
		parts = append(parts, "ooo "+pct(*c.OOORatio))
	}
	if c.LongestStallMs >= 1000 {
		parts = append(parts, fmt.Sprintf("stalled %.1fs", c.LongestStallMs/1000))
	}
	if c.Err != "" {
		parts = append(parts, c.Err)
	}
	return strings.Join(parts, ", ")
}
```

- [ ] **Step 3: Create `plain.go`**

```go
package ui

import (
	"fmt"
	"io"
	"sync"

	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/run"
)

// Plain writes one line per finished connection and batch. It never moves
// the cursor.
type Plain struct {
	mu sync.Mutex
	w  io.Writer
}

func NewPlain(w io.Writer) *Plain { return &Plain{w: w} }

func (p *Plain) Event(e run.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	writeEvent(p.w, e, palette{})
}

func writeEvent(w io.Writer, e run.Event, pal palette) {
	switch e := e.(type) {
	case run.Phase:
		fmt.Fprintf(w, "%s\n", pal.bold("== "+e.Name))
	case run.Skipped:
		fmt.Fprintf(w, "skipped  %s: %s\n", e.What, e.Why)
	case run.Note:
		fmt.Fprintf(w, "note     %s\n", e.Text)
	case run.BatchDone:
		for i, c := range e.Batch.Conns {
			fmt.Fprintln(w, pal.class(c.Class, connLine(i, c)))
		}
		fmt.Fprintln(w, batchLine(e.Batch, e.Ping))
	}
}

func connLine(i int, c *record.Conn) string {
	remote := c.Remote
	if remote == "" {
		remote = "-"
	}
	line := fmt.Sprintf("  #%-2d %-24s %10s", i+1, remote, mbs(c.GoodputMbps))
	if d := connDetail(c); d != "" {
		line += "  " + d
	}
	return line
}

func batchLine(b *probe.Batch, ps *run.PingSummary) string {
	bad := 0
	for _, c := range b.Conns {
		if record.IsBad(c.Class) || c.Class == record.ClassReset {
			bad++
		}
	}
	kind := ""
	if len(b.Conns) > 0 && b.Conns[0].Retest != "" {
		kind = "  [follow-up: " + b.Conns[0].Retest + "]"
	}
	line := fmt.Sprintf("%s  %s  %d conns  median %s  bad %d%s", b.Target.Name, famName(b.Family),
		len(b.Conns), mbs(b.Stats.MedianMbps), bad, kind)
	if ps != nil && ps.Loss56 != nil {
		line += fmt.Sprintf("  ping loss %s", pct(*ps.Loss56))
		if ps.RTTMs != nil && ps.IdleRTTMs != nil {
			line += fmt.Sprintf(" rtt %.0f ms (idle %.0f)", *ps.RTTMs, *ps.IdleRTTMs)
		}
	}
	return line
}
```

In the golden fixture `b.Stats` is zero, because `sim.Batch` classifies but does not return `Stats`. Either compute `classify.Batch(b.Conns, th)` in the test's `batch` helper and store it in `Stats`, or accept `median 0.0 MB/s` in the golden. Do the former: in `ui_test.go`'s `batch`, set `Stats: classify.Batch(conns, config.Default().Classify)`, and import `classify`.

- [ ] **Step 4: Create `live.go`**

```go
package ui

import (
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/probe"
	"github.com/mm503/stallhound/internal/run"
	"github.com/mm503/stallhound/internal/tcpinfo"
)

const (
	redrawEvery = 200 * time.Millisecond
	barWidth    = 24
	stallAfter  = 2 * time.Second
)

// flowSource is what a live row reads from a connection.
type flowSource interface {
	Progress() (rx, tx uint64)
	Last() (tcpinfo.Sample, bool)
}

type liveFlow struct {
	index     int
	remote    string
	want      int64
	dialStart time.Time
	src       flowSource
	lastRx    uint64
	lastGrow  time.Time
}

type liveBatch struct {
	header string
	flows  []*liveFlow
}

// Live redraws one block of rows per running batch, and prints finished
// batches and messages above it, where they stay.
type Live struct {
	w     io.Writer
	width int
	pal   palette

	mu      sync.Mutex
	batches map[string]*liveBatch
	order   []string
	drawn   int
	stop    chan struct{}
	done    chan struct{}
}

func NewLive(w io.Writer, width int, color bool) *Live {
	return &Live{w: w, width: width, pal: palette{color}, batches: map[string]*liveBatch{},
		stop: make(chan struct{}), done: make(chan struct{})}
}

// Watch is set as probe.Env.Watch.
func (l *Live) Watch(f probe.FlowStart) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.batches[f.Batch]
	if b == nil {
		h := fmt.Sprintf("%s  %s", f.Target, famName(f.Family))
		if f.Retest != "" {
			h += "  [follow-up: " + f.Retest + "]"
		}
		b = &liveBatch{header: h}
		l.batches[f.Batch] = b
		l.order = append(l.order, f.Batch)
	}
	b.flows = append(b.flows, &liveFlow{index: f.Index, remote: f.Conn.RemoteAddr().String(), want: f.Want,
		dialStart: f.Conn.DialStart, src: f.Conn, lastGrow: time.Now()})
}

// Event prints a finished batch or a message above the live block.
func (l *Live) Event(e run.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.erase()
	writeEvent(l.w, e, l.pal)
	if bd, ok := e.(run.BatchDone); ok {
		delete(l.batches, bd.Batch.ID)
		for i, id := range l.order {
			if id == bd.Batch.ID {
				l.order = append(l.order[:i], l.order[i+1:]...)
				break
			}
		}
	}
	l.redraw(time.Now())
}

// Start redraws every 200 ms until Stop.
func (l *Live) Start() {
	go func() {
		defer close(l.done)
		t := time.NewTicker(redrawEvery)
		defer t.Stop()
		for {
			select {
			case <-l.stop:
				return
			case now := <-t.C:
				l.mu.Lock()
				l.redraw(now)
				l.mu.Unlock()
			}
		}
	}()
}

// Stop ends redrawing and clears the live block.
func (l *Live) Stop() {
	close(l.stop)
	<-l.done
	l.mu.Lock()
	l.erase()
	l.mu.Unlock()
}

func (l *Live) erase() {
	if l.drawn > 0 {
		fmt.Fprintf(l.w, "\x1b[%dA\x1b[J", l.drawn)
		l.drawn = 0
	}
}

func (l *Live) redraw(now time.Time) {
	l.erase()
	n := 0
	for _, id := range l.order {
		b := l.batches[id]
		fmt.Fprintln(l.w, l.pal.bold(truncate(b.header, l.width)))
		n++
		for _, f := range b.flows {
			fmt.Fprintln(l.w, row(f, now, l.width, l.pal))
			n++
		}
	}
	l.drawn = n
}

// row is one connection: progress bar, rate, out-of-order share, RTT, and a
// stall timer once nothing has arrived for two seconds.
func row(f *liveFlow, now time.Time, width int, pal palette) string {
	rx, tx := f.src.Progress()
	got := max(rx, tx)
	if got > f.lastRx {
		f.lastRx, f.lastGrow = got, now
	}
	rate := 0.0
	if s := now.Sub(f.dialStart).Seconds(); s > 0 {
		rate = float64(got) * 8 / s / 1e6
	}
	frac := 0.0
	if f.want > 0 {
		frac = float64(got) / float64(f.want)
	}
	ooo, rtt := "  -  ", "  - "
	if s, ok := f.src.Last(); ok {
		if r, ok := tcpinfo.OOO(&s); ok {
			ooo = fmt.Sprintf("%4.1f%%", 100*r)
		}
		if v, ok := s.Get(tcpinfo.RTT); ok {
			rtt = fmt.Sprintf("%3.0f ms", float64(v)/1000)
		}
	}
	line := fmt.Sprintf("  #%-2d %-24s %s %10s  ooo %s  rtt %s", f.index+1, f.remote, bar(frac, barWidth), mbs(rate), ooo, rtt)
	stalled := ""
	if d := now.Sub(f.lastGrow); d >= stallAfter && (f.want == 0 || got < uint64(f.want)) {
		stalled = fmt.Sprintf("  stalled %.1fs", d.Seconds())
	}
	return truncate(line, width-len([]rune(stalled))) + pal.red(stalled)
}
```

In `TestLiveRow` the rate is 1 MiB in 10 s: 0.84 Mbps, which `mbs` shows as `0.1 MB/s`. The OOO is 290/1000, shown as `29.0%`.

- [ ] **Step 5: Create `final.go`**

```go
package ui

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
	"github.com/mm503/stallhound/internal/run"
)

// Final prints the summary table, follow-ups and the verdict.
func Final(w io.Writer, rep *run.Report, color, verbose bool) {
	pal := palette{color}
	fmt.Fprintln(w)
	if rep.Link.Iface != "" {
		line := fmt.Sprintf("Link      %s", rep.Link.Iface)
		if rep.Link.Kind == "wifi" {
			line += "  Wi-Fi  (results include your Wi-Fi link)"
		} else if rep.Link.Kind != "" {
			line += "  " + rep.Link.Kind
		}
		fmt.Fprintln(w, line)
	}
	if rep.ConfigPath != "" {
		fmt.Fprintf(w, "Config    %s\n", rep.ConfigPath)
	}
	for _, s := range rep.Skipped {
		fmt.Fprintf(w, "Skipped   %s: %s\n", s.What, s.Why)
	}
	if rep.Interrupted {
		fmt.Fprintln(w, pal.yellow("Stopped   interrupted; the verdict covers the batches that finished"))
	}

	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TARGET\tFAM\tCONNS\tMEDIAN\tBAD\tWORST")
	for _, b := range rep.Batches {
		if len(b.Conns) > 0 && b.Conns[0].Retest != "" {
			continue
		}
		bad, classes, worst := 0, map[string]bool{}, -1
		for i, c := range b.Conns {
			if record.IsBad(c.Class) || c.Class == record.ClassReset {
				bad++
				classes[c.Class] = true
				if worst < 0 || c.GoodputMbps < b.Conns[worst].GoodputMbps {
					worst = i
				}
			}
		}
		badText, worstText := "0", ""
		if bad > 0 {
			var cs []string
			for _, k := range record.Classes {
				if classes[k] {
					cs = append(cs, k)
				}
			}
			badText = fmt.Sprintf("%d (%s)", bad, strings.Join(cs, ", "))
			worstText = fmt.Sprintf("#%d %s", worst+1, connDetail(b.Conns[worst]))
		}
		if verbose || bad > 0 || b.Target.Kind != config.KindTCPConnect {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\n", b.Target.Name, famName(b.Family), len(b.Conns),
				mbs(b.Stats.MedianMbps), badText, worstText)
		}
	}
	tw.Flush()

	if len(rep.Retests) > 0 || len(rep.Traces) > 0 {
		fmt.Fprintln(w, "\nFollow-ups")
		for _, r := range rep.Retests {
			fmt.Fprintf(w, "  %-22s %d of %d bad", retestName(r), r.Bad, r.Total)
			if r.Note != "" {
				fmt.Fprintf(w, "  (%s)", r.Note)
			}
			fmt.Fprintln(w)
		}
		for _, tr := range rep.Traces {
			if tr.FinalLoss != nil {
				fmt.Fprintf(w, "  traceroute to %-10s %s loss at the last hop\n", tr.Edge, pct(*tr.FinalLoss))
			}
			if verbose {
				fmt.Fprintln(w, tr.Text)
			}
		}
	}

	fmt.Fprintln(w)
	if !rep.Result.Fault() {
		fmt.Fprintln(w, pal.bold("Verdict   No fault found"))
		fmt.Fprintln(w, "          Intermittent faults can hide from one run: stallhound check --repeat 10")
	}
	for _, v := range rep.Result.Verdicts {
		fmt.Fprintln(w, pal.red(pal.bold(fmt.Sprintf("Verdict   %s (pattern %d)", v.Name, v.Pattern))))
		fmt.Fprintf(w, "Where     %s\n", v.Segment)
		fmt.Fprintf(w, "How sure  %s\n", v.Confidence)
		fmt.Fprintf(w, "Affected  %s\n", strings.Join(v.Groups, ", "))
		for i, e := range v.Evidence {
			label := "Because   "
			if i > 0 {
				label = "          "
			}
			fmt.Fprintf(w, "%s%s\n", label, e)
		}
		fmt.Fprintln(w)
	}
	for _, s := range rep.Result.Suggestions {
		fmt.Fprintf(w, "Hint      %s\n", s)
	}
	for i, n := range rep.Next {
		label := "Next      "
		if i > 0 {
			label = "          "
		}
		fmt.Fprintf(w, "%s%s\n", label, n)
	}
	if rep.PcapPath != "" {
		fmt.Fprintf(w, "Saved     %s\n", rep.PcapPath)
	}
	fmt.Fprintf(w, "Moved     %s in %.0f s\n", humanBytes(rep.Bytes), rep.Elapsed.Seconds())
}

func retestName(r record.Retest) string {
	switch r.Kind {
	case record.RetestEdgePin:
		return "pinned to " + r.Edge
	case record.RetestOtherEdges:
		return "other edges"
	case record.RetestFixedPort:
		return fmt.Sprintf("fixed source port %d", r.LocalPort)
	case record.RetestFamilySwap:
		return "over " + famName(r.Family)
	case record.RetestAltPath:
		return "backup WAN"
	}
	return r.Kind
}
```

- [ ] **Step 6: Create the golden files and review them**

Run: `go test ./internal/ui/ -update && go test ./internal/ui/ -v`
Expected: PASS. Then read `internal/ui/testdata/final_fault.golden` and check it against the "Final screen" mock in the spec:
- link line;
- skipped line;
- the table, with `debian-fastly` showing `1 (stalled)` and a WORST of `#1 ooo 29.4%, stalled 12.9s`;
- the follow-up line;
- the Verdict, Where, How sure and Because lines;
- Next;
- Moved.

Fix the renderer, not the golden, if a section is missing.

- [ ] **Step 7: Commit**

```bash
make vet && make test
git add -A
git commit -m "feat: render runs live, as plain lines, and as a final screen"
```

---

### Task 11: The `check`, `targets` and `version` commands

**Files:**
- Rewrite: `cmd/stallhound/main.go`
- Create: `cmd/stallhound/main_test.go`
- Modify: `go.mod` (add `golang.org/x/term`)

**Interfaces:**
- Consumes: everything above.
- Produces: `func run(args []string, stdout, stderr io.Writer) int` in package `main` (the testable entry point). It returns the exit code.

- [ ] **Step 1: Write the failing end-to-end test**

Create `cmd/stallhound/main_test.go`:

```go
package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", end, n))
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
	var out, errb bytes.Buffer
	code := run([]string{"check", "--config", writeConfig(t, serve(t, false), serve(t, false)), "--plain"}, &out, &errb)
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
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("SUDO_USER", "")
	for _, args := range [][]string{{"check", "-n", "64"}, {"check", "--repeat", "2", "--every", "1s"}, {"bogus-command-or-target"}} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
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
```

`{"bogus-command-or-target"}` is treated as `check bogus-command-or-target`. That fails `MakePlan` with "unknown target", so the exit code is 2.

Run: `go test ./cmd/stallhound/`
Expected: FAIL to compile (`run` undefined).

- [ ] **Step 2: Add `golang.org/x/term`**

Run: `go get golang.org/x/term@latest`

- [ ] **Step 3: Write `cmd/stallhound/main.go`**

```go
// Command stallhound diagnoses intermittent per-connection transfer faults
// on a home connection, on demand: it opens parallel transfers, watches
// every connection's kernel TCP statistics, and says where the fault is.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/evidence"
	"github.com/mm503/stallhound/internal/probe"
	runpkg "github.com/mm503/stallhound/internal/run"
	"github.com/mm503/stallhound/internal/ui"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `stallhound finds intermittent per-connection transfer faults on your connection.

Usage:
  stallhound [check] [flags] [URL | target ...]   run a check (the default)
  stallhound targets [--config FILE]              list the targets a check can use
  stallhound version

Check flags:
  -n N             connections per batch (default 8, at most 16)
  -4, -6           IPv4 or IPv6 only
  --size SIZE      bytes per connection, e.g. 5MiB (default 20MiB)
  --repeat N       batches per target (default 1)
  --every DUR      gap between repeats of one target (default 30s, at least 15s)
  --no-up          skip the upload test
  --long           add a 60 s capped-rate transfer
  --ndt7           add an M-Lab NDT test
  --no-followup    skip the automatic follow-up tests
  --no-controls    do not add a control server when targets are named
  --pcap FILE      save the captured probe packets (needs sudo or BPF access)
  --config FILE    config file (default ~/.config/stallhound/config.yaml)
  --plain          line output instead of the live view
  -v               show every connection and the traceroutes

Exit status: 0 no fault found, 1 a fault was found, 2 an error.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	cmd := "check"
	if len(args) > 0 {
		switch args[0] {
		case "check", "targets", "version", "help":
			cmd, args = args[0], args[1:]
		case "-h", "--help":
			cmd = "help"
		case "--version":
			cmd = "version"
		}
	}
	switch cmd {
	case "version":
		fmt.Fprintln(stdout, "stallhound", version)
		return 0
	case "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "targets":
		return cmdTargets(args, stdout, stderr)
	}
	return cmdCheck(args, stdout, stderr)
}

// parseInterspersed parses flags that come before or after positional
// arguments, and returns the positional ones.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	o := runpkg.DefaultOptions()
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	var (
		v4, v6, noUp, noFollow, noControls, plain, verbose bool
		size, cfgPath                                      string
	)
	fs.IntVar(&o.Flows, "n", 0, "")
	fs.BoolVar(&v4, "4", false, "")
	fs.BoolVar(&v6, "6", false, "")
	fs.StringVar(&size, "size", "", "")
	fs.IntVar(&o.Repeat, "repeat", 1, "")
	fs.DurationVar(&o.Every, "every", 30*time.Second, "")
	fs.BoolVar(&noUp, "no-up", false, "")
	fs.BoolVar(&o.Long, "long", false, "")
	fs.BoolVar(&o.NDT7, "ndt7", false, "")
	fs.BoolVar(&noFollow, "no-followup", false, "")
	fs.BoolVar(&noControls, "no-controls", false, "")
	fs.StringVar(&o.Pcap, "pcap", "", "")
	fs.StringVar(&cfgPath, "config", "", "")
	fs.BoolVar(&plain, "plain", false, "")
	fs.BoolVar(&verbose, "v", false, "")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return 2
	}
	o.Args, o.Upload, o.FollowUps, o.Controls = pos, !noUp, !noFollow, !noControls
	switch {
	case v4 && v6:
		fmt.Fprintln(stderr, "stallhound: -4 and -6 together mean both: leave them out")
		return 2
	case v4:
		o.Families = []string{"ipv4"}
	case v6:
		o.Families = []string{"ipv6"}
	}
	if size != "" {
		if o.Size, err = config.ParseSize(size); err != nil {
			fmt.Fprintln(stderr, "stallhound:", err)
			return 2
		}
	}
	if err := o.Validate(); err != nil {
		fmt.Fprintln(stderr, "stallhound:", err)
		return 2
	}
	cfg, path, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, "stallhound:", err)
		return 2
	}
	plan, err := runpkg.MakePlan(cfg, o)
	if err != nil {
		fmt.Fprintln(stderr, "stallhound:", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logLevel := slog.LevelError + 1 // quiet: problems reach the screen as events
	if verbose {
		logLevel = slog.LevelWarn
	}
	env := probe.NewEnv(cfg, version, slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: logLevel})))
	link := probe.DetectLink(cfg)
	env.WANCapacityMbps = link.CapacityMbps
	r := &runpkg.Runner{Cfg: cfg, Env: env, Privs: probe.DetectPrivileges(), Link: link, ConfigPath: path, Opts: o}

	iface := cfg.Capture.Interface
	if iface == "" {
		iface = link.Iface
	}
	capCtx, capStop := context.WithCancel(context.Background())
	defer capStop()
	c := evidence.NewCapturer(cfg.Capture)
	if err := c.Start(capCtx, iface); err != nil {
		r.CapErr = err.Error()
	} else {
		r.Cap, env.Flows = c, c
	}

	f, isFile := stdout.(*os.File)
	tty := !plain && isFile && term.IsTerminal(int(f.Fd()))
	color := tty && os.Getenv("NO_COLOR") == ""
	if tty {
		width := 100
		if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 40 {
			width = w
		}
		live := ui.NewLive(stdout, width, color)
		env.Watch = live.Watch
		r.Sink = live
		live.Start()
		defer live.Stop()
	} else {
		r.Sink = ui.NewPlain(stdout)
	}

	rep := r.Run(ctx, plan)
	if l, ok := r.Sink.(*ui.Live); ok {
		l.Stop()
		r.Sink = nil
	}
	ui.Final(stdout, rep, color, verbose)
	if rep.Result.Fault() {
		return 1
	}
	return 0
}

func cmdTargets(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("targets", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, path, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, "stallhound:", err)
		return 2
	}
	builtin := map[string]config.Target{}
	for _, t := range config.Builtin() {
		builtin[t.Name] = t
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tGROUP\tKIND\tADDRESS\tFROM")
	for _, t := range cfg.Targets {
		addr := t.URL
		if addr == "" {
			addr = t.Addr
		}
		from := "config"
		if b, ok := builtin[t.Name]; ok && b.URL == t.URL && b.Addr == t.Addr {
			from = "built-in"
		}
		when := ""
		switch t.Kind {
		case config.KindHTTPLong:
			when = " (--long)"
		case config.KindNDT7:
			when = " (--ndt7)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s%s\t%s\t%s\n", t.Name, t.Group, t.Kind, when, addr, from)
	}
	tw.Flush()
	if path != "" {
		fmt.Fprintf(stdout, "\nConfig: %s\n", path)
	}
	return 0
}
```

The deferred `live.Stop()` and the explicit `l.Stop()` must not both close the channel. Make `Live.Stop` idempotent with a `sync.Once` in `live.go`: add `stopOnce sync.Once` to `Live`, and wrap the body of `Stop` in `l.stopOnce.Do(func() { ... })`.

- [ ] **Step 4: Run the tests**

Run: `go test ./cmd/stallhound/ -v && make vet && make test`
Expected: PASS. `TestCheckFault` takes about 10 s.

- [ ] **Step 5: Try it for real**

Run: `go run ./cmd/stallhound`
Expected: the live view draws one block per batch, the final screen follows, and the exit code is 0 or 1. Then run `go run ./cmd/stallhound --plain | cat` and confirm there are no escape codes in the output.

This step uses the public built-in targets. It is a manual check, not a test.

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "feat: stallhound check, targets and version commands"
```

---

### Task 12: Builds, CI and releases for macOS

**Files:**
- Modify: `Makefile`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`

- [ ] **Step 1: Update the `Makefile`**

```make
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
PLATFORMS := linux/amd64 linux/arm64 darwin/arm64 darwin/amd64

.PHONY: build test vet dist linux
build:
	go build -ldflags "$(LDFLAGS)" -o stallhound ./cmd/stallhound

# Static binaries for every supported system in dist/.
dist:
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		echo "building $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" \
			-o dist/stallhound-$$os-$$arch ./cmd/stallhound || exit 1; \
	done

# Kept for muscle memory: the Linux binaries only.
linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/stallhound-linux-amd64 ./cmd/stallhound
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/stallhound-linux-arm64 ./cmd/stallhound

test:
	go test ./...

vet:
	go vet ./... && GOOS=linux go vet ./... && GOOS=darwin go vet ./...
```

- [ ] **Step 2: Add a macOS job to CI**

In `.github/workflows/ci.yml`:
- rename the existing job's step `vet (linux and darwin)` to `vet`, and make its run just `make vet`;
- change `make linux` to `make dist`;
- add a second job:

```yaml
  macos:
    runs-on: macos-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-go@v7
        with:
          go-version-file: go.mod
      - name: test
        run: go test ./...
```

Update the header comment so it says the macOS runner runs the suite natively, including the `TCP_CONNECTION_INFO` sampler and the Don't Fragment ping.

- [ ] **Step 3: Attach macOS binaries to releases**

In `.github/workflows/release.yml`, in the `binaries` job:
- replace the build step with:

```yaml
      - name: Build static binaries
        run: |
          make dist VERSION="${TAG#v}"
          cd dist && sha256sum stallhound-* > SHA256SUMS
```

- change the upload command to `gh release upload "$TAG" dist/stallhound-* dist/SHA256SUMS --clobber`;
- update the header comment from "the Linux binaries" to "the Linux and macOS binaries".

- [ ] **Step 4: Verify and commit**

Run: `make vet && make test && make dist && ls dist/`
Expected: four binaries, `stallhound-{linux-amd64,linux-arm64,darwin-arm64,darwin-amd64}`.

```bash
git add Makefile .github/workflows
git commit -m "ci: build, test and release for macOS"
```

---

### Task 13: Documentation

All human docs and `AGENTS.md` must describe the on-demand tool. User-facing text keeps the plain words the project already uses for the ISP: "router", "content network", "independent test servers".

**Files:**
- Rewrite: `README.md`, `docs/architecture.md`
- Create: `docs/usage.md` (replacing `docs/operations.md`)
- Modify: `docs/README.md`, `docs/diagnosis.md`, `docs/configuration.md`, `docs/development.md`, `AGENTS.md`, `spec.md`

- [ ] **Step 1: Rewrite `README.md`**

````markdown
# stallhound

stallhound finds intermittent per-connection transfer faults on your
internet connection: the kind where one of several parallel downloads
crawls while the others finish, and a retry is fast. Ping and speed tests
miss these.

Run it when something feels wrong. It opens parallel transfers to several
content networks and to independent test servers, watches each
connection's TCP statistics live, re-tests anything that looks bad, and
tells you where the fault most likely is: your computer or LAN, your
router, your ISP, or one content network.

It runs on macOS and Linux, needs no configuration, and keeps nothing
between runs.

## Install

Download the binary for your system from the releases page, or build it:

```bash
make build
```

## Use

```bash
stallhound
```

Each batch draws one line per connection while it runs, then the final
screen shows a table per target and a verdict:

```text
Verdict   Per-connection path fault (pattern 1)
Where     ISP network or ISP-to-CDN interconnect
How sure  medium
Because   12.5% of 8 connections to fastly were stalled, crawling, lossy or failed
          ...
Next      stallhound check --repeat 10 debian-fastly
```

| Command | What it does |
| --- | --- |
| `stallhound` | Check against the built-in targets |
| `stallhound https://example.com/big.bin` | Check one URL, with an independent test server for comparison |
| `stallhound --repeat 10` | Ten batches per target, 30 s apart, for faults that come and go |
| `sudo stallhound --pcap fault.pcap` | Also capture and analyse the probe packets |
| `stallhound targets` | List the targets |

Exit status: 0 when no fault was found, 1 when one was, 2 on an error.

## What needs sudo

| Check | Without sudo | With sudo |
| --- | --- | --- |
| Transfers, TCP statistics, DNS | yes | yes |
| Ping (latency under load, large-packet loss) | macOS yes; Linux if `net.ipv4.ping_group_range` allows | yes |
| TCP traceroute | no | yes |
| Packet capture and `--pcap` | no (macOS: yes with Wireshark's ChmodBPF) | yes |

stallhound lists every check it skipped, and why, on the final screen.

## More

- [docs/usage.md](docs/usage.md): using it in the field and reading the verdict
- [docs/diagnosis.md](docs/diagnosis.md): the patterns and thresholds
- [docs/configuration.md](docs/configuration.md): your own targets and plugins
- [docs/architecture.md](docs/architecture.md), [docs/development.md](docs/development.md)
- [The design](docs/superpowers/specs/2026-12-15-on-demand-check-design.md)
````

Keep the existing "Releases" section, with its wording updated to "Linux and macOS binaries".

- [ ] **Step 2: Write `docs/usage.md` and remove `docs/operations.md`**

`git rm docs/operations.md`, then write `docs/usage.md`. It needs these sections, each a few short paragraphs:
1. **When to run it.** Run it while the problem is happening. Use `--repeat 10` when it comes and goes. Run it from a wired computer when you can, because Wi-Fi is part of the path.
2. **Reading the live view.** One row per connection: the bar is progress toward `--size`; MB/s; ooo is the share of data that arrived out of order; rtt; "stalled" appears after 2 s with nothing new. Red means stalled, crawling, failed or reset; yellow means lossy or slow.
3. **Reading the final screen.** The table, follow-ups, Verdict, Where, How sure, Because, Hint, Next. Why one bad batch is at most "medium" until `--repeat` or a follow-up reproduces it.
4. **Follow-up tests.** Edge pinning, other edges, fixed source port, family swap and backup WAN: what each one shows.
5. **Packet captures.** `sudo` or ChmodBPF; `--pcap FILE` opens in Wireshark; the capture holds stallhound's own traffic only.
6. **Taking it to your ISP.** Run `--repeat 10` while the fault happens, keep the final screen and the `--pcap` file, and quote the Because lines.
7. **What it cannot see.** Faults that are absent during the run; the server's own view without `--ndt7`; the unverified plugins.

- [ ] **Step 3: Update the other docs**

- `docs/architecture.md`: replace the agent diagram with this flow, and update the package table to the packages that now exist (`cmd/stallhound`, `config`, `record`, `tcpinfo`, `classify`, `probe`, `evidence`, `plugins`, `assess`, `run`, `ui`, `sim`):

```text
check ─► run.MakePlan ─► run.Runner.Run
                           │ pre-flight: validate, link, privileges, idle ping
                           │ batches (probe.Env, one target at a time) + ping under load
                           │ upload / long / ndt7
                           │ follow-ups: re-tests, traceroute, capture gaps
                           ▼
                      assess.Assess ─► run.Report ─► ui.Final
             events ─► ui.Live / ui.Plain
```

  Keep the "An instrumented connection" section and add a paragraph on `Env.Watch`.
- `docs/diagnosis.md`: replace episodes and rolling windows with the single-run rules. Covering:
  - patterns 3, 5 (now a hint) and 13 (now the LAN-capture verdict only);
  - bufferbloat measured from ping under load against the idle baseline (50 ms);
  - the confidence cap and what lifts it.
- `docs/configuration.md`: document only the kept keys and `builtin_targets`; list the refused agent keys; describe the file location, including under `sudo`.
- `docs/development.md`:
  - darwin tests now run natively on a Mac;
  - Linux-tagged tests still need a Linux container: keep the `debian:trixie` recipe;
  - `make dist`;
  - `go test ./internal/ui -update` for golden files.
- `docs/README.md`: update the index to the new file names.

- [ ] **Step 4: Update `AGENTS.md`**

- Replace the opening paragraph with a description of the on-demand tool, for Linux and macOS.
- Commands table: remove the replay rows and the "Regenerate testdata" row. Add:
  - `make dist` — static binaries for all four systems;
  - `go test ./internal/ui -update` — rewrite golden files;
  - `go run ./cmd/stallhound --plain` — a real check.
- "Where things are": replace `internal/diagnose` with `internal/assess` (`assess.go`, `rules.go`, `summary.go`), drop `internal/agent` and `internal/report`, and add `internal/run` and `internal/ui`. Change `deploy/` to `config.example.yaml`. Note that `internal/evidence` is the capture ring and pcap analysis only.
- "Rules that are easy to break":
  - "The engine does not read the clock" becomes "`assess.Assess` does not read the clock".
  - The rule-order bullet now names `internal/assess/rules.go`, `TestMotivatingAssess` (pattern 1, medium) and `TestWANCaptureRaisesConfidence` (high).
  - Add: "A batch cut short by Ctrl-C is dropped, never assessed."
  - Add: "One bad batch is capped at medium; keep that cap."
- "Platform notes": both Linux-only and darwin-only files now exist (`sampler_darwin.go`, `capture_darwin.go`, `icmp_darwin.go`, `link_darwin.go`), each with a stub for other systems. pro-bing cannot set Don't Fragment on macOS.
- "Config changes": the example is `config.example.yaml` at the root. Built-in targets live in `internal/config/builtin.yaml`. Removed agent keys are listed in `agentKeys`.
- "Not verified against real hardware": add the macOS BPF capture and the macOS DF ping.

- [ ] **Step 5: Mark the old spec superseded**

Insert at the top of `spec.md`, below the title:

```markdown
> **Superseded.** stallhound is now an on-demand tool for macOS and Linux. The current design is
> [docs/superpowers/specs/2026-12-15-on-demand-check-design.md](docs/superpowers/specs/2026-12-15-on-demand-check-design.md).
> This document describes the original background agent and is kept for its failure-pattern catalog
> and motivating incident.
```

- [ ] **Step 6: Check the docs**

Run: `grep -rn 'stallhound run\b\|stallhound replay\|stallhound report\|stallhound status\|/var/lib/stallhound\|Prometheus\|Grafana\|systemd\|k3s' README.md docs AGENTS.md | grep -v superpowers/`
Expected: no matches outside `spec.md` and the historical notes.

- [ ] **Step 7: Commit**

```bash
git add -A
git commit -m "docs: describe the on-demand check for macOS and Linux"
```

---

## Done when

- `make vet && make test` passes on the Mac and in CI on both runners.
- `make dist` builds four static binaries.
- `stallhound` on the Mac, without sudo:
  - shows the live view and the final screen;
  - lists packet capture and traceroute as skipped;
  - exits 0 or 1.
- `sudo stallhound --pcap /tmp/x.pcap` on the Mac writes a pcap that Wireshark opens. This confirms the BPF reader.
- `TestMotivatingAssess` gives pattern 1, medium; `TestWANCaptureRaisesConfidence` gives high.
