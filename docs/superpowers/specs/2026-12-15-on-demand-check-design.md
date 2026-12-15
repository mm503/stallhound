# On-demand stallhound: design

Status: implemented (2026-12-15). This is the design as approved; for
current behaviour see [docs/](../../README.md), which is kept up to date.

## Summary

stallhound changes from a continuously running Linux agent into a command you
run when something feels wrong. One run opens parallel transfers to content
networks and independent control servers, samples every connection's kernel
TCP statistics, shows the connections live in the terminal, runs follow-up
tests if something looks wrong, and ends with a verdict printed on screen. It
keeps no database, writes no reports, and runs on macOS as well as Linux.

The background agent is removed entirely: schedules, JSONL records, episodes,
Prometheus metrics, the Grafana dashboard, the ISP report, evidence bundles and
the systemd and k3s deployment.

The measurement core is kept: the instrumented dialer, the parallel batch, the
per-connection sampler, `Derive`, the connection classes, the diagnosis rules,
the capture ring and its analysis, the follow-up tests, traceroute, ICMP and
the router plugins.

## Goals

1. `stallhound` with no arguments gives a useful answer in about 30 seconds on
   a typical connection, with zero configuration.
2. You can see what is happening while it runs: one live row per connection.
3. The run ends with a plain verdict: likely fault, where in the path, how
   sure, the evidence, and what to try next.
4. Runs on macOS (arm64, amd64) and Linux (amd64, arm64) from one static,
   cgo-free binary.
5. Works without root, and says plainly which checks were skipped for lack of
   privileges.

## Non-goals

- Continuous monitoring, history, trends, or anything that persists between
  runs (beyond an optional `--pcap` file the user asks for).
- Metrics export, dashboards, or a written report.
- Windows.
- Patterns that need history or a second host: pattern 3 (interconnect
  congestion at the same hours on several days) and pattern 13 (one host bad,
  a peer host clean).

## Command line

```text
stallhound [check] [flags] [URL | target-name ...]
stallhound targets            list built-in and configured targets
stallhound version
```

`check` is the default command. With no arguments it probes the built-in
target set. Arguments that are URLs become ad-hoc `http_parallel` targets in
group `adhoc`; arguments that are names select configured or built-in
targets. When the user names targets, one control target is still added so
the verdict has a comparison; `--no-controls` turns that off.

| Flag | Default | Meaning |
| --- | --- | --- |
| `-n` | 8 | Connections per batch (at most 16, the existing rate-limit rule) |
| `-4`, `-6` | both, where routed | Limit to one IP family |
| `--size` | 20MiB | Bytes requested per connection |
| `--repeat N` | 1 | Batches per target |
| `--every` | 30s | Gap between repeats of the same target (minimum 15s) |
| `--up` / `--no-up` | on | Run the upload batch |
| `--long` | off | Add one 60 s capped-rate transfer per control (the old `http_long`) |
| `--ndt7` | off | Add an M-Lab NDT test for the sender-side view |
| `--no-followup` | off | Skip automatic follow-up tests |
| `--pcap FILE` | off | Save captured probe packets to a pcap file |
| `--config FILE` | see Config | Config file to load |
| `--plain` | auto | Line output instead of the live view; automatic when stdout is not a terminal |
| `-v` | off | Show every connection in the final table, not only the bad ones and a sample |

Removed commands: `run`, `validate`, `status`, `capture`, `mark`, `report`,
`replay`. Validation becomes the pre-flight step of `check`.

Exit codes: 0 when no fault was found, 1 when the verdict names a fault, 2 on a
usage or runtime error. This lets scripts and `--repeat` loops branch on the
result.

## One run, step by step

1. **Pre-flight** (parallel, a few seconds)
   - Load config; build the target list.
   - Resolve every target through the system resolver and the fixed public
     resolver; record CDN and disagreement as today. A name with no address in
     a family skips that family and says so.
   - Find the default interface and route; read its type (Ethernet, Wi-Fi)
     and link speed where the OS reports it.
   - Check privileges: raw ICMP or unprivileged ICMP, raw sockets for
     traceroute, packet capture access. Record what will be skipped.
   - Read the router plugins if configured (gateway status, optics).
   - Idle ICMP baseline: 3 s at 5/s, 56 and 1472 bytes with Don't Fragment,
     to one control and one address per content network.
   - Validate each HTTP target (the current `Validate`): unusable targets are
     dropped from the run with the reason shown.
2. **Batches.** One target at a time, so batches do not compete for the link.
   For each target and family: an `http_parallel` batch of `-n` connections,
   with ICMP running to the same group at 5/s during the batch (loaded
   latency). With `--repeat`, the targets are cycled, honouring `--every` per
   target. `tcp_connect` checks run once per target in this phase, within the
   one-per-10-s rule.
3. **Upload batch** to the upload target, unless `--no-up`.
4. **Follow-ups**, when any batch has a `stalled`, `crawl`, `lossy`, `reset`
   or `failed` connection, unless `--no-followup`. These are the existing
   re-tests: edge pinning, fixed source port, family swap, plus a TCP
   traceroute to the affected edge and a control (root only), the WAN capture
   plugin and the alternate-path plugin if configured. Re-test connections
   still do not count toward the verdict's bad shares (`Conn.Retest`).
5. **Verdict** from `Assess` (below), then the final screen.

Ctrl-C stops new work, closes open connections, and prints the verdict for
what has finished so far.

## Screen output

### Live view (terminal)

One block per batch while it runs; each connection is one line, redrawn about
every 200 ms:

```text
cloudflare  IPv4  speed.cloudflare.com  8 conns                     batch 1/1
  #1 104.16.248.249:443  ████████████████████░░░░  92.1 MB/s  ooo 0.0%  rtt  4 ms
  #2 104.16.249.249:443  ███████████████████░░░░░  88.4 MB/s  ooo 0.0%  rtt  5 ms
  #3 104.16.248.249:443  █░░░░░░░░░░░░░░░░░░░░░░░   0.3 MB/s  ooo 29%   rtt  4 ms  stalled 3.2s
  ...
  ping 56B  0/15 lost  rtt 4.1 ms (idle 3.9)     1472B DF  0/15 lost
```

The bar is progress toward `--size`. A connection's class colours its line
once it is known (red for `failed`, `reset`, `stalled`, `crawl`; yellow for
`lossy`, `slow`). When a batch finishes, its block collapses to one summary
line and the next batch starts below it.

Rendering uses ANSI escape codes and `golang.org/x/term` for terminal
detection and width; no TUI framework. Colour is off when `NO_COLOR` is set or
stdout is not a terminal.

### Plain mode

`--plain`, or stdout not a terminal: one line per finished connection and one
per finished batch, then the same final screen. No cursor movement.

### Final screen

```text
Link     en0  Wi-Fi  (results include your Wi-Fi link)
Skipped  traceroute, packet capture: run with sudo for these

TARGET          FAM   CONNS  MEDIAN     BAD                      WORST
debian-fastly   IPv4  8      61 MB/s    2 (stalled, crawl)       #3 ooo 29%, stalled 12.9s
cloudflare      IPv4  8      90 MB/s    0
leaseweb-dal    IPv4  8      74 MB/s    0
...

Follow-ups
  fixed source port 50123 x5   fault followed the port (3 of 5 bad)
  pinned to 151.101.2.132      2 of 8 bad; other edges clean

Verdict  Per-connection path fault (pattern 1)
Where    ISP network or ISP-to-CDN interconnect
How sure medium
Because  2 of 8 connections to Fastly crawled with 29% out-of-order; Cloudflare
         and the independent test servers were clean; ping showed no loss.
Next     sudo stallhound check --pcap fault.pcap debian-fastly
         stallhound check --repeat 10 debian-fastly
Moved    1.9 GB in 41 s
```

A clean run prints `Verdict  No fault found` with the summary table, plus a
reminder that intermittent faults can be missed by one run and the
`--repeat` command line.

## Diagnosis: `Assess`

The episode engine is replaced by a pure function:

```go
func Assess(r Run, th config.Classify) Result
```

`Run` holds the run's batches (connection records with their classes and
derived metrics), ICMP results (idle and loaded, both sizes), connect results,
follow-up results, capture gap statistics, the link context and plugin
readings. `Result` holds the verdict (pattern, segment, confidence, evidence
lines) and the suggested next commands. It does no I/O and does not read the
clock.

Grouping is per target, direction and family, as the streams are today, so a
clean target cannot mask a bad one. The "two consecutive bad batches" rule for
opening an episode is replaced by a confidence cap: a fault seen in one bad
batch gives at most `medium`. The cap is lifted, not raised a step, when the
fault repeats in a second bad batch of the same stream, a follow-up re-test
has bad connections, or a capture placed the loss.

The rule table keeps its order (specific rules first, pattern 1 last before
the fallback) and is ported from `rules.go`:

| Pattern | In the on-demand tool |
| --- | --- |
| 1 per-connection path fault | Kept. WAN capture showing the loss at the firewall still raises it to `high`. |
| 2 access line degradation | Kept. Uses idle and loaded ICMP by size, and optics when the plugin is configured. |
| 3 interconnect congestion | Dropped: needs several days of history. Loss confined to one network is reported as pattern 1 or 6. |
| 4 bufferbloat | Kept, detected differently: loaded ICMP RTT more than 50 ms above the idle baseline, with loss or inflation only during the batches. |
| 5 shaper artefact | Becomes a suggestion. When out-of-order shows on every target, the result adds "If your firewall shapes traffic, disable the shaper and run again." |
| 6 edge or origin slowness | Kept. Edge pinning separates edges within the run. |
| 7 server stall | Kept. |
| 8 path MTU black hole | Kept. Uses the 1472-byte DF ping and the stall-at-first-full-segment signal. |
| 9 IPv6-only fault | Kept. Needs both families in the run. |
| 10 upload fault | Kept. |
| 11 state flush | Kept: every open connection reset within 1 s during the run, plus a failover if the gateway plugin saw one. |
| 12 connection-table limits | Kept at `low` to `medium`: connect timeouts during batches while established connections stay healthy. |
| 13 single-host fault | Dropped: needs a second host. The Wi-Fi caveat covers the common case. |

The self-congestion guard stays: a batch whose own goodput saturates the
known link capacity (`classify.Saturated`) is excluded from loss verdicts, as
in fix 0643423.

## macOS support

| Area | Linux (unchanged) | macOS (new) |
| --- | --- | --- |
| TCP statistics | `TCP_INFO` via `sampler_linux.go` | `TCP_CONNECTION_INFO` via `unix.GetsockoptTCPConnectionInfo` in `sampler_darwin.go` |
| Packet capture | `AF_PACKET` ring, `capture_linux.go` | A small BPF reader of our own on `/dev/bpf*` using the `syscall` package (`capture_darwin.go`), with the same kernel filter program. gopacket's `bsdbpf` is not used: it panics when no BPF device can be opened and cannot attach a filter |
| Default interface | `/proc/net/route` | routing table via `golang.org/x/net/route` |
| Link speed (for the self-congestion guard) | `/sys/class/net/<if>/speed` | unknown unless `context.wan_capacity_mbps` is set. Interface counters are not read on either system: bufferbloat comes from ping, and pattern 13 is dropped |
| Link type | `/sys/class/net/<if>/wireless` | parse `networksetup -listallhardwareports` |
| ICMP | pro-bing, raw or `ping_group_range` | pro-bing unprivileged (datagram ICMP) |
| DF bit on large ping | `IP_MTU_DISCOVER` | `IP_DONTFRAG` |
| Traceroute | raw sockets, root | raw sockets, root |
| WAN capture, gateway plugins | `ssh` binary | `ssh` binary |

macOS fields mapped onto `tcpinfo.Field`:

| macOS field | stallhound use |
| --- | --- |
| `Rxbytes`, `Txbytes` | Progress and goodput |
| `Rxoutoforderbytes` | Out-of-order ratio as bytes / `Rxbytes` (Linux uses segments; the threshold is the same) |
| `Txretransmitbytes`, `Txretransmitpackets` | Upload loss ratio |
| `Srtt`, `Rttvar` | RTT. Minimum RTT is the minimum of the `Srtt` series, flagged as approximate |
| `Rcv_wnd`, `Maxseg` | `RcvWnd`, `SndMSS`. `State` is not mapped: macOS numbers TCP states differently from Linux (5 is CLOSE_WAIT there). `Snd_cwnd` is in bytes, not segments, so it is not mapped either |
| (none) | `BytesAcked` is absent, so upload progress falls back to the bytes written to the socket |

Linux-only fields (`rcv_space`, `rcv_ooopack`, `min_rtt`, `lost`, `reord_seen`,
`dsack_dups`, `pmtu` and others) are absent on macOS, never zero. Metrics that
depend on them (window stuck, segment-based ratio) are nil, and the rules
already treat nil as "no evidence". New fields `RxOOOBytes` and
`TxRetransPkts` are added to `tcpinfo.Field`; `Derive` prefers the segment
ratio and falls back to the byte ratio.

Other systems keep the existing stubs, so the suite still compiles.

## Privileges

| Check | No root | Root (or capture access) |
| --- | --- | --- |
| HTTP batches, TCP statistics, DNS, connect | yes | yes |
| ICMP | macOS yes; Linux if `ping_group_range` allows | yes |
| TCP traceroute | skipped | yes |
| Packet capture, pcap gap analysis, `--pcap` | skipped | yes; on macOS also when `/dev/bpf*` is readable (as with Wireshark's ChmodBPF) |

Skipped checks are listed on the final screen with the reason. Running with
`sudo` must not change where config is read from: it uses `SUDO_USER`'s home
when set.

## Safety

- Rate limits stay as in `config.RateLimitViolation`: ICMP at most 5/s per
  target, one connect per 10 s per target, batches of at most 16.
- A 429 or 403 drops that target for the rest of the run and is shown; there
  is no saved back-off state.
- The run prints the bytes it moved. A default run moves about
  targets x families x `-n` x `--size` (about 2 GB with the built-in set and
  both families); `--size` and `-n` reduce it.
- Captures hold probe traffic only; the kernel filter and `Capturer.ours`
  stay as they are.
- Tests never probe public hosts.

## Configuration

Zero configuration works: the built-in targets (today's
`deploy/config.example.yaml` set: debian-fastly, cloudflare-down,
cloudflare-up, leaseweb-dal, clouvider-dal, hetzner-ash, leaseweb-long,
github-ssh, ghcr-tls, the ICMP targets, mlab) are compiled in with
`go:embed`. The `http_long` and `ndt7` built-ins run only with `--long` and
`--ndt7`.

The optional file is `--config FILE`, else
`$XDG_CONFIG_HOME/stallhound/config.yaml`, else
`~/.config/stallhound/config.yaml` on both systems. Configured targets with
the same name replace built-ins; `builtin_targets: false` turns the built-ins
off.

| Kept keys | Removed keys (rejected with "agent-only setting, remove it") |
| --- | --- |
| `targets` (without `every`, `jitter`) | `host_label`, `listen`, `data_dir` |
| `classify` | `budget` |
| `sampling.tcp_info_interval` | `retention` |
| `capture.port_range`, `capture.snap_len` | `peers` |
| `context.interface`, `context.wan_capacity_mbps` | `capture.enabled`, `window`, `tail`, `max_bytes`, `zip` |
| `dns`, `asn_lookup`, `ipv6` | `context.every` |
| `plugins.*` | targets' `every`, `jitter` |
| `builtin_targets` (new) | |

`config.Parse` still rejects unknown keys. `TestExampleConfig` keeps parsing
`deploy/config.example.yaml`, which is trimmed to the kept keys and moves to
`config.example.yaml` at the repository root (`deploy/` is deleted).

## Code changes by package

| Package | Change |
| --- | --- |
| `cmd/stallhound` | Rewrite: `check`, `targets`, `version`; flag parsing; signal handling |
| `internal/run` (new) | The run orchestrator: pre-flight, batch order, follow-ups, Ctrl-C; emits events to the UI |
| `internal/ui` (new) | Live and plain renderers and the final screen; consumes run events; golden-tested |
| `internal/assess` (new, replaces `diagnose`) | `Run`, `Result`, `Assess`, the ported rule table |
| `internal/diagnose` | Deleted after its rules move to `assess` |
| `internal/tcpinfo` | Add `sampler_darwin.go`, new fields, byte-ratio fallback in `Derive` |
| `internal/probe` | Keep dialer, batches, flow, DNS, connect, ICMP, trace, ndt7. `context.go` split into `link_linux.go` and `link_darwin.go`. `Budget` reduced to the per-run 429/403 drop list and the byte counter; persistence and quiet hours removed. ICMP gains the DF option per OS |
| `internal/evidence` | Keep `Capturer`, `Filter`, `Gaps`, `Compare`, `WANCapture`. Add `capture_darwin.go`. Move the re-tests from `bundle.go` into `probe` (`followup.go`). Delete `Manager`, bundles, `summary.md`, zip and retention |
| `internal/record` | Keep `Conn`, `Retest`, `Capture` as in-memory types; delete the writer, reader and daily rotation |
| `internal/classify` | Unchanged |
| `internal/config` | Remove agent keys; add `builtin_targets`; embedded built-in targets; config path lookup |
| `internal/plugins` | Unchanged |
| `internal/sim` | Produce `assess.Run` fixtures instead of JSONL; `testdata/motivating` becomes a Go fixture |
| `internal/agent`, `internal/metrics`, `internal/report` | Deleted |
| `deploy/` | Deleted (systemd unit, k3s manifest, Grafana dashboard) |
| `go.mod` | Drop `prometheus/client_golang`; add nothing that needs cgo |
| `Makefile`, release workflow | Build and release darwin/arm64 and darwin/amd64 alongside Linux; `make vet` vets darwin and linux |

The rules in AGENTS.md that stay true carry over unchanged: absent is not
zero, `Assess` does not read the clock, transfers go through `probe.Env.Dial`,
one flow is one TCP connection, captures hold probe traffic only, rate limits,
rule order, per-target streams, re-tests excluded.

## Testing

- `TestMotivatingAssess`: the motivating-incident fixture gives pattern 1,
  "ISP network or ISP-to-CDN interconnect", `medium`.
- `TestWANCaptureRaisesConfidence`: the same fixture plus a WAN capture
  showing the loss gives `high`.
- The other pattern tests in `engine_test.go` are ported to `Assess`;
  `TestEpisodeCloses`, `TestHostFault` and `TestShaperArtefact` are replaced by
  a test that out-of-order on every target adds the shaper suggestion.
- New: a single bad batch is capped at `medium`; a reproducing follow-up
  raises it.
- `internal/ui`: golden files for plain output and the final screen
  (clean run, pattern 1, skipped checks).
- `tcpinfo`: `sampler_darwin_test.go` reads a live loopback socket on macOS
  (runs natively on the development Mac) and checks that Linux-only fields are
  absent.
- `probe`: the existing loopback `httptest` tests run on both systems.
- `cmd/stallhound`: an end-to-end test of `check` against loopback servers
  with a test config, checking exit codes 0 and 1.
- CI runs the suite on `ubuntu-latest` and `macos-latest`.

## Documentation

- `README.md`: rewritten around `stallhound check`, with install, a sample
  final screen and the privileges table.
- `docs/operations.md` → `docs/usage.md`: field use, reading the verdict, when
  to use `--repeat` and `sudo`.
- `docs/architecture.md`, `docs/diagnosis.md`, `docs/configuration.md`:
  updated for the run, `Assess` and the trimmed keys.
- `spec.md`: replaced by this design, or marked superseded with a pointer.
- `AGENTS.md`: update the package table, commands, the macOS platform notes
  and the motivating-test names.

## Delivery order

1. `tcpinfo` darwin sampler, `link_darwin.go`, ICMP DF on macOS; suite green
   on both systems.
2. `assess` with ported rules and fixtures; delete `diagnose`.
3. `run` orchestrator and `ui` renderers; new CLI.
4. Delete `agent`, `metrics`, `report`, bundle writing, record I/O, `deploy/`;
   trim config.
5. macOS capture (own BPF reader).
6. Docs, Makefile, release workflow for darwin.

Each step leaves `make vet` and `make test` passing.

## Unverified and open

- Checked on a Mac on 2026-12-15: `TCP_CONNECTION_INFO` is readable without root, `Srtt` is in milliseconds, and `Rxbytes` counts received bytes.
- `Rxoutoforderbytes` and the other `TCP_CONNECTION_INFO` fields must be
  checked on a real Mac against a known-reordering transfer before the
  macOS out-of-order threshold is trusted.
- The macOS BPF reader with the existing classic-BPF filter program is untested on Wi-Fi interfaces.
- `IP_DONTFRAG` behaviour for unprivileged ICMP on macOS is untested.
- The `wan_capture`, `gateway`, `optics` and `alt_path` plugins, `ndt7` and
  IPv6 paths remain unverified against real hardware, as today.
- Default run size (about 2 GB) may be too heavy on slower or metered links;
  revisit `--size` default after field use.
