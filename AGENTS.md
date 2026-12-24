# stallhound: guide for AI coding agents

stallhound is a Go command-line tool for Linux and macOS that you run when a
home connection misbehaves. It opens parallel transfers to CDNs and
independent control servers, samples each connection's kernel TCP statistics,
classifies each connection against its batch, runs follow-up tests on bad
ones, and prints a verdict: a fault pattern, the path segment and how sure it
is. It keeps nothing between runs. Design:
`docs/superpowers/specs/2026-12-15-on-demand-check-design.md` (`spec.md` is the
superseded agent design, kept for the failure-pattern catalog). Human
documentation: `docs/`.

## Commands

| Task | Command |
| --- | --- |
| Build | `make build` |
| Test | `make test` |
| Vet for host, Linux and macOS | `make vet` |
| Static binaries for all four systems (linux and darwin, amd64 and arm64) | `make dist` |
| Static Linux binaries only | `make linux` |
| One package | `go test ./internal/assess/` |
| Rewrite the UI golden files | `go test ./internal/ui -update` |
| A real check against the public servers | `go run ./cmd/stallhound --plain` |

Run `gofmt -l .`, `make vet` and `make test` before calling a change done;
CI fails on any file `gofmt` lists. Linux-only and
macOS-only files are not compiled by a plain `go build` on the other system:
`make vet` is what catches a broken build for either.

## Where things are

Each package under `internal/` opens with a doc comment saying what it holds.
`docs/architecture.md` explains the data flow; `docs/diagnosis.md` lists the
rules and thresholds.

## Rules that are easy to break

- **Absent is not zero.** A kernel TCP field the system did not report must
  stay absent: `Sample.Get` returns `(value, ok)`, and derived metrics are nil
  pointers. Never default a missing reading to 0; a zero out-of-order count is
  a real measurement. macOS reports fewer fields than Linux.
- **`assess.Assess` does not read the clock.** It is a pure function of the
  run. Do not call `time.Now` in `internal/assess`.
- **Open transfer connections through `probe.Env.Dial`** (or `RunFlow`).
  That is what samples them, counts bytes, and registers the port with the
  capture ring. A plain `net.Dial` in a probe bypasses all three.
- **One flow, one TCP connection.** The per-flow `http.Transport` disables
  keep-alives and HTTP/2 on purpose.
- **Captures hold probe traffic only.** The kernel filter matches the probe
  port range and `Capturer.ours` then checks the registered port and remote.
  Do not widen either. A port is registered together with its remote before
  the dial (`Register(port, remote)`), a failed dial is dropped at once
  (`Forget`), and only a connection that opened gets the closing grace
  period (`Release`). The router's capture is used only over connections
  matched to this computer's own (`evidence.Place`).
- **A batch that could not be prepared is not a connection.** Its one record
  has `Conn.Stage == record.StageSetup` and the kind of error the preparing
  request met; `Batch.SetupErr` is set. It counts as a failure, never as a
  failed connect, and a re-test like it is dropped.
- **A stall needs samples that showed no growth.** `tcpinfo.Derive` measures
  from the last growing sample to the last flat one; two growing samples in
  a row are never a stall, so a paused sampler is not one.
- **A measured download is the range asked for.** `expectedBody` in
  `probe/flow.go` rejects another size or range and `readBody` reads no
  more than was asked; `http_long` keeps its duration-based rules.
- **Follow-up findings belong to their target.** `state.tied` in
  `internal/assess` admits a re-test, capture or server ping only for a
  target of the group that had a bad batch (and, by `Retest.Source`, for
  that batch). Do not look them up by group alone.
- **Each TCP connection has its own sequence numbers.** `evidence.Conns`
  splits a capture by handshake and close; the fixed-port re-test reuses one
  pair of endpoints on purpose.
- **Respect the rate limits** in `config.RateLimitViolation` (ICMP 5/s,
  batches of at most 16) and `run.Options.Validate` (repeats of one target at
  least 15 s apart). Each `tcp_connect` target connects once per family per
  run. `http_short` is the exception: batches of at most 16, 10 requests a
  second on average and 400 per line, only with `--short` or when named.
  Faster probes get rate-limited by CDNs and read as loss that is not there.
  Tests must not probe public hosts; use `httptest` servers on loopback.
- **Short requests are judged by batch.** The requests of one batch run at the
  same time, so one hiccup delays many of them. `internal/assess` needs slow
  ones in 3 batches and compares lines by `Short.SlowBatches`; do not go back
  to counting requests.
- **A backup result counts only when `Retest.Line` or `Short.Line` is
  `LineProven`.** Never treat `LineUnproven` or an empty value as another
  line. The public addresses compared for it are never printed, logged or put
  in a record.
- **Normal tests stay off reserved addresses** (`plugins.alt_path.addresses`):
  resolve names through `Env.DNS`, which removes them. A refusal by one
  (`Batch.Backup`) never marks the target as refused.
- **Rule order in `internal/assess/rules.go` matters.** Specific rules come
  first; pattern 1 is last before the fallback. After any change,
  `TestMotivatingAssess` must still give pattern 1, "ISP network or
  ISP-to-CDN interconnect", medium, and `TestWANCaptureRaisesConfidence` must
  give high.
- **One bad batch is capped at medium; keep that cap.** A repeat means two
  bad batches in the same stream, a follow-up re-test with bad connections,
  or a capture that placed the loss.
- **A batch cut short by Ctrl-C is dropped, never assessed.** So is a batch
  a target refused with HTTP 429 or 403: it is shown but not assessed or
  followed up, and the target is skipped for the rest of the run.
- **An upload has no siblings.** It is one connection, so `compareUploads` in
  `internal/run` sets `Conn.Baseline` to the run's fastest other upload and
  `classify.Batch` compares with that. Without it every speed looks healthy.
- **Streams are per target.** Repeat counting is keyed by target, direction
  and family, so a clean target cannot mask a bad one.
- **Re-test connections do not count toward the verdict** (`Conn.Retest`
  set), and fixed-port repeats that fail to connect are excluded from the
  result.
- **User-facing text avoids jargon.** The final screen, the README and the
  docs say "router", "content network" and "independent test servers", not
  pfSense, CDN or control group.

## Platform notes

- Platform-specific files, each with a stub for other systems:
  `tcpinfo/sampler_linux.go` and `sampler_darwin.go`,
  `evidence/capture_linux.go` and `capture_darwin.go`,
  `probe/icmp_darwin.go` and `link_linux.go` and `link_darwin.go`. Keep new
  platform code behind a build tag with a stub so the suite still runs on
  both systems.
- pro-bing cannot set Don't Fragment on macOS, so `icmp_darwin.go` opens its
  own datagram ICMP socket for the large IPv4 ping.
- Pings run unprivileged on macOS and, on Linux, when `ping_group_range`
  allows. On Linux, root or `CAP_NET_RAW` (for example from `setcap`) uses
  raw ICMP.
- macOS packet capture is a BPF reader of our own on `/dev/bpf*`: gopacket's
  `bsdbpf` panics when no device opens and cannot attach a filter.
- The binary must stay static: `CGO_ENABLED=0`. Do not add a dependency that
  needs cgo.
- darwin tests run natively on a Mac only: CI is Linux-only and just vets and
  cross-compiles the darwin code. Run `make test` on a Mac after changing
  darwin files.
  To run Linux-tagged tests from macOS, cross-compile with `go test -c` and
  run the binary in a `debian:trixie` container; see `docs/development.md`.

## Config changes

`config.Parse` rejects unknown keys. When adding a key, add the struct field,
its default in `applyDefaults`, validation if needed, a line in
`config.example.yaml` at the repository root, and a row in
`docs/configuration.md`. `TestExampleConfig` parses the example file. The
built-in targets live in `internal/config/builtin.yaml`. Keys of the removed
background agent are listed in `agentKeys` and are refused by name.

## Commits and releases

Use conventional commit subjects (`feat:`, `fix:`, `docs:`, `ci:`,
`refactor:`, `test:`); release-please derives the version and changelog from
them. The Makefile injects the version at build time with
`-ldflags "-X main.version=..."` from `git describe`.

## Not verified against real hardware

The `wan_capture`, `gateway` and `optics` plugins, the `ndt7` probe and IPv6
paths have not been exercised against a real firewall or gateway. `alt_path` has
been, on 2026-12-24, only for `http_short` with `addresses` (two lines behind
pfSense); its backup re-tests and `source_ip` have not. The macOS BPF capture
(untested on Wi-Fi interfaces), the macOS Don't Fragment ping (untested against
a real path-MTU black hole), the macOS out-of-order threshold and the Linux
raw-ICMP path with `CAP_NET_RAW` have not been checked on real hardware either.
Treat their behaviour as unconfirmed, and say so rather than assume when
changing them.
