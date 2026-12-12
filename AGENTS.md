# stallhound: guide for AI coding agents

stallhound is a Go agent for Linux that catches intermittent per-connection
TCP transfer faults on a home WAN. It opens parallel transfers to CDNs and
control servers, samples kernel `TCP_INFO` per connection, classifies each
connection against its batch, diagnoses a fault pattern and segment, and
captures evidence. Design: `spec.md`. Human documentation: `docs/`.

## Commands

| Task | Command |
| --- | --- |
| Build | `make build` |
| Test | `make test` |
| Vet for host and Linux | `make vet` |
| Static Linux binaries | `make linux` |
| One package | `go test ./internal/diagnose/` |
| Replay the motivating incident | `go run ./cmd/stallhound replay testdata/motivating` |
| Regenerate `testdata/motivating` | `STALLHOUND_UPDATE_TESTDATA=1 go test ./internal/sim/` |

Run `make vet` and `make test` before calling a change done. Development is
usually on macOS, where Linux-only files are not compiled by plain `go build`:
`make vet` is what catches a broken Linux build.

## Where things are

| Path | What |
| --- | --- |
| `cmd/stallhound/main.go` | CLI subcommands |
| `internal/config` | YAML config, defaults, validation, rate-limit rules |
| `internal/record` | JSONL record types (`Conn`, `Obs`), writer, reader |
| `internal/tcpinfo` | `TCP_INFO` sampler and `Derive` (per-connection metrics) |
| `internal/classify` | Connection classes |
| `internal/probe` | Dialer and all probes, budget, DNS, context |
| `internal/diagnose` | `engine.go` (windows, episodes), `rules.go` (the 13 patterns) |
| `internal/evidence` | Packet ring, pcap analysis, WAN capture, re-tests, bundles |
| `internal/agent` | Schedules, HTTP endpoints, wiring |
| `internal/report` | ISP report |
| `internal/sim` | Synthetic data for tests |
| `deploy/` | Example config, systemd unit, k3s manifest, Grafana dashboard |

`docs/architecture.md` explains the data flow; `docs/diagnosis.md` lists the
rules and thresholds.

## Rules that are easy to break

- **Absent is not zero.** A `TCP_INFO` field the kernel did not report must
  stay absent: `Sample.Get` returns `(value, ok)`, and derived metrics are nil
  pointers. Never default a missing reading to 0; a zero out-of-order count is
  a real measurement.
- **The engine does not read the clock.** `diagnose.Engine` takes "now" from
  the timestamps it is fed, so `Replay` matches a live run. Do not call
  `time.Now` in `internal/diagnose`.
- **Open transfer connections through `probe.Env.Dial`** (or `RunFlow`).
  That is what samples them, counts budget, and registers the port with the
  capture ring. A plain `net.Dial` in a probe bypasses all three.
- **One flow, one TCP connection.** The per-flow `http.Transport` disables
  keep-alives and HTTP/2 on purpose.
- **Captures hold probe traffic only.** The kernel filter matches the probe
  port range and `Capturer.ours` then checks the registered port and remote.
  Do not widen either.
- **Respect the rate limits** in `config.RateLimitViolation` (ICMP 5/s,
  one connect per 10 s, batches of at most 16). Faster probes get
  rate-limited by CDNs and read as loss that is not there. Tests must not
  probe public hosts; use `httptest` servers on loopback.
- **Rule order in `rules.go` matters.** Specific rules come first; pattern 1
  is last before the fallback. After any change, `TestMotivatingReplay` must
  still give pattern 1, "ISP network or ISP-to-CDN interconnect", medium, and
  `TestWANCaptureRaisesConfidence` must give high.
- **Streams are per target.** Consecutive-batch counting is keyed by group,
  target, direction and family, so a clean target cannot mask a bad one.
- **Re-test connections do not count toward episodes** (`Conn.Retest` set),
  and fixed-port repeats that fail to connect are excluded from the result.
- **ISP-facing text avoids jargon.** `internal/report` and the bundle's
  `summary.md` say "router", "content network" and "independent test
  servers", not pfSense, CDN or control group.

## Platform notes

- Linux-only code: `tcpinfo/sampler_linux.go`, `evidence/capture_linux.go`,
  each with a stub for other systems. Keep new Linux-only code behind a build
  tag with a stub so the suite still runs on macOS.
- The binary must stay static: `CGO_ENABLED=0`. Do not add a dependency that
  needs cgo.
- To run Linux-tagged tests from macOS, cross-compile with `go test -c` and
  run the binary in a `debian:trixie` container; see `docs/development.md`.

## Config changes

`config.Parse` rejects unknown keys. When adding a key, add the struct field,
its default in `applyDefaults`, validation if needed, a line in
`deploy/config.example.yaml`, and a row in `docs/configuration.md`.
`TestExampleConfig` parses the example file.

## Commits and releases

Use conventional commit subjects (`feat:`, `fix:`, `docs:`, `ci:`,
`refactor:`, `test:`); the version and changelog are meant to be derived from
them. The Makefile injects the version at build time with
`-ldflags "-X main.version=..."` from `git describe`.

## Not verified against real hardware

The `wan_capture`, `gateway`, `optics` and `alt_path` plugins, the `ndt7`
probe and IPv6 paths have not been exercised against a real firewall or
gateway. Treat their behaviour as unconfirmed, and say so rather than assume
when changing them.
