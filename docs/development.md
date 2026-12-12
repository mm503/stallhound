# Development

## Build and test

Go 1.27 or newer (the code uses `new(expr)` and `sync.WaitGroup.Go`).

```bash
make build
```

```bash
make test
```

```bash
make vet
```

`make vet` vets for the host and for Linux; run it before every commit,
because Linux-only files are not compiled on macOS otherwise. `make linux`
cross-compiles static amd64 and arm64 binaries into `dist/`.

## Testing on real Linux from macOS

The sampler and capture code only runs on Linux. With Docker available,
cross-compile the test binaries and run them in a container, which needs no
Go toolchain inside it:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c -o /tmp/sh/tcpinfo.test ./internal/tcpinfo/
```

```bash
docker run --rm -v /tmp/sh:/t:ro debian:trixie /t/tcpinfo.test -test.v
```

Use `GOARCH=amd64` on an Intel host. To run the whole agent the same way,
build the binary into the mounted directory and start it with a small
configuration; the container's default capabilities include `NET_RAW`.

## What the tests cover

| Package | Covered |
| --- | --- |
| `tcpinfo` | Derived metrics from synthetic series; absent fields; on Linux, a live socket and a short kernel struct |
| `classify` | Every class rule, including the motivating connection |
| `config` | The example configuration, sizes, rate-limit refusals, rejected input |
| `probe` | A batch against a local server where one connection stalls; failure kinds; upload; the budget |
| `evidence` | The BPF filter on the VM, the ring and dump, gap analysis, capture comparison |
| `diagnose` | The motivating replay, the WAN-capture upgrade, episode close, and one scenario for each of patterns 2, 4, 5, 6, 7, 8, 9, 10, 11 and 13 |
| `report` | The motivating report's finding, tables and wording |

Not covered by tests: `agent`, `metrics`, `plugins`, the `ndt7` and ICMP
probes, the traceroute, and the SSH-based WAN capture. Patterns 3 and 12 have
no scenario test.

## The motivating data

`internal/sim` builds the December 2026 incident: one of eight parallel
downloads from a Fastly edge stalls with a 29% out-of-order ratio while its
siblings, Cloudflare and the controls stay clean. `testdata/motivating/` is
that data as JSONL. Regenerate it after changing the record format:

```bash
STALLHOUND_UPDATE_TESTDATA=1 go test ./internal/sim/
```

## Adding a probe kind

1. Add the kind constant, its defaults and its validation in
   `internal/config/config.go`, and a rate limit in `RateLimitViolation`.
2. Implement it in `internal/probe`. Open connections with `Env.Dial` (or
   `Env.RunFlow` for HTTP) so they are sampled, counted against the budget
   and visible to the capture ring.
3. Return `record.Conn` values and classify them with `classify.Batch`.
4. Schedule it in `agent.Run` and `agent.runHeavy`.
5. Document it in [Configuration](configuration.md).

## Adding or changing a diagnosis rule

1. If the rule needs a new signal, collect it in `summarize` (per batch) or
   `AddObs` (per observation) in `internal/diagnose/engine.go`.
2. Add the rule to `diagnose` in `rules.go`. Order matters: specific rules go
   before general ones, and pattern 1 stays last before the fallback.
3. Add a scenario to `engine_test.go` using the `run` and `expect` helpers,
   and check that `TestMotivatingReplay` still yields pattern 1 at medium.
4. Update the table in [Diagnosis](diagnosis.md).

## Conventions

- Commit subjects follow [conventional commits](https://www.conventionalcommits.org)
  (`feat:`, `fix:`, `docs:`, `ci:` ...), so a changelog and version can be
  derived from them.
- A value the kernel or a probe did not report is a nil pointer or an absent
  JSON field, never zero.
- The engine takes time from its inputs, never from the clock.
- Anything shown to an ISP (the report, `summary.md`) avoids firewall and CDN
  jargon.
