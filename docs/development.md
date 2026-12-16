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

`make vet` vets for the host, for Linux and for macOS; run it before every
commit, because the files for the other system are not compiled otherwise.
`make dist` cross-compiles static binaries (`CGO_ENABLED=0`) for
linux/amd64, linux/arm64, darwin/arm64 and darwin/amd64 into `dist/`.
`make linux` builds only the two Linux ones.

CI runs `make vet`, `make test` and `make dist` on Ubuntu only. The darwin
code is vetted and cross-compiled there but its tests are not run, so run
`make test` on a Mac after changing darwin-tagged files.

## Testing on both systems

On a Mac, the darwin-tagged tests (`sampler_darwin_test.go`,
`icmp_darwin_test.go`, `link_darwin_test.go`, `capture_darwin_test.go`) run
natively with `make test`. The Linux-tagged tests do not, and need a Linux
container. With Docker available, cross-compile the test binaries and run
them in a container, which needs no Go toolchain inside it:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c -o /tmp/sh/tcpinfo.test ./internal/tcpinfo/
```

```bash
docker run --rm -v /tmp/sh:/t:ro debian:trixie /t/tcpinfo.test -test.v
```

Use `GOARCH=amd64` on an Intel host. To run the whole tool the same way,
build the binary into the mounted directory and run `stallhound --plain`
in the container; its default capabilities include `NET_RAW`, so ping,
traceroute and capture work there.

A real check against the public servers is `go run ./cmd/stallhound --plain`.
Tests never probe public hosts.

## What the tests cover

| Package | Covered |
| --- | --- |
| `tcpinfo` | Derived metrics from synthetic series; absent fields; a live loopback socket on Linux and on macOS |
| `classify` | Every class rule, including the motivating connection |
| `config` | The example configuration, built-in merging, config paths, sizes, rate-limit refusals, refused agent keys |
| `probe` | A batch against a local server where one connection stalls; failure kinds; upload; the watcher; follow-ups; ping, the macOS Don't Fragment ping and link detection |
| `evidence` | The BPF filter on the VM, the ring, gap analysis, capture comparison, the macOS BPF reader |
| `assess` | The motivating incident, the WAN-capture upgrade, the confidence cap, and one scenario for each of the patterns 2, 4, 6, 7, 8, 9, 10 and 11 and the shaper hint |
| `run` | Plans, batches, follow-ups, refusals and Ctrl-C against loopback servers |
| `ui` | The plain output and the final screen as golden files; the live view's rows, width and collapse |
| `cmd/stallhound` | `check` end to end against loopback servers, with exit codes 0, 1 and 2 |

Not covered by tests: the `plugins`, the `ndt7` probe, the traceroute, and
the SSH-based WAN capture. Patterns 12 and 13 have no scenario test.

## Golden files

`internal/ui/testdata/*.golden` hold the expected plain output and final
screens. After changing the wording or layout, rewrite them and review the
diff:

```bash
go test ./internal/ui -update
```

## The motivating data

`internal/sim` builds the December 2026 incident as Go data: one of eight
parallel downloads from a Fastly edge stalls with a 29% out-of-order ratio
while its siblings, Cloudflare and the controls stay clean. The assess tests
use it, and it must keep giving pattern 1 at medium (and high with a WAN
capture showing the loss).

## Adding a probe kind

1. Add the kind constant, its defaults and its validation in
   `internal/config/config.go`, and a rate limit in `RateLimitViolation`.
2. Implement it in `internal/probe`. Open connections with `Env.Dial` (or
   `Env.RunFlow` for HTTP) so they are sampled, counted and visible to the
   capture ring.
3. Return `record.Conn` values and classify them with `classify.Batch`.
4. Pick it in `run.MakePlan` and run it from `run.Runner.Run`.
5. Document it in [Configuration](configuration.md).

## Adding or changing a diagnosis rule

1. If the rule needs a new signal, collect it in `summarize` in
   `internal/assess/summary.go`, or add it to `assess.Run`.
2. Add the rule to `diagnose` in `internal/assess/rules.go`. Order matters:
   specific rules go before general ones, and pattern 1 stays last before the
   fallback.
3. Add a scenario to `assess_test.go` using the `rounds` and `expect`
   helpers, and check that `TestMotivatingAssess` still yields pattern 1 at
   medium and `TestWANCaptureRaisesConfidence` yields high.
4. Update the table in [Diagnosis](diagnosis.md).

## Conventions

- Commit subjects follow [conventional commits](https://www.conventionalcommits.org)
  (`feat:`, `fix:`, `docs:`, `ci:` ...), so a changelog and version can be
  derived from them.
- A value the kernel or a probe did not report is a nil pointer or an absent
  field, never zero.
- `assess.Assess` takes no clock: it works from its input alone.
- Anything shown to an ISP (the final screen, the docs) avoids firewall and
  CDN jargon.
