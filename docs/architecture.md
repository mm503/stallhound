# Architecture

stallhound is one process that runs once. `check` builds a plan, the runner
carries it out and collects the results, and `assess` turns them into a
verdict. Nothing is stored between runs.

```text
check ─► run.MakePlan ─► run.Runner.Run
                           │ pre-flight: validate, link, privileges, idle ping
                           │ short requests (--short)
                           │ batches (probe.Env, one target at a time) + ping under load
                           │ upload / long / ndt7
                           │ follow-ups: re-tests, traceroute, capture gaps
                           ▼
                      assess.Assess ─► run.Report ─► ui.Final
             events ─► ui.Live / ui.Plain
```

## Packages

| Package | Responsibility | Depends on |
| --- | --- | --- |
| `cmd/stallhound` | CLI: `check`, `targets`, `version`; flags, signals, choosing the live or plain view | `config`, `evidence`, `probe`, `run`, `ui` |
| `internal/config` | YAML loading and the config path, built-in targets (`builtin.yaml`), defaults, validation, rate-limit rules | — |
| `internal/record` | The in-memory record types: `Conn`, `Retest`, `Short`, `Capture`, `Obs` | — |
| `internal/tcpinfo` | `Sample`, the per-connection `Sampler`, the Linux `TCP_INFO` and macOS `TCP_CONNECTION_INFO` readers, `Derive` | — |
| `internal/classify` | Connection class rules and batch statistics | `config`, `record` |
| `internal/probe` | The instrumented dialer and every probe; ping, traceroute, link detection, DNS and ASN lookups, the follow-up re-tests, the per-run refusal list and byte counter | `tcpinfo`, `classify`, `record`, `config` |
| `internal/evidence` | The packet ring and its filter (Linux AF_PACKET, macOS BPF), pcap analysis, WAN capture | `record`, `config` |
| `internal/plugins` | Optics scraper and firewall gateway status | `config` |
| `internal/assess` | `Assess`: the rule table, confidence, suggestions | `classify`, `config`, `record` |
| `internal/run` | `MakePlan`, the `Runner`, follow-ups, the events and the `Report` | `assess`, `config`, `evidence`, `plugins`, `probe`, `record` |
| `internal/ui` | The live view, the plain output and the final screen; golden-tested | `config`, `probe`, `record`, `run`, `tcpinfo` |
| `internal/sim` | Synthetic connections, including the motivating incident, for tests | `classify`, `config`, `record` |

`record` and `config` sit at the bottom: nothing they import is internal.
`assess` consumes only `record` types and plain values, so a test can build
a run by hand and assess it.

## One run

`run.MakePlan` picks the targets: every configured target, or the ones you
named, plus one control and the ping targets when you named some.
`Runner.Run` then goes through these steps:

1. **Pre-flight.** Validate every HTTP target and family, dropping the ones
   that cannot be used (an HTTP error status, no Range support, an object
   shorter than the configured range) and saying why. A target that answers
   429 or 403 goes on the refusal list and none of its families is tested.
   When no target can be reached over an IP family, one note says that the
   connection does not have it. A network error during the check, such as a
   transfer that breaks, may be the fault itself: that family is kept and
   probed, with a note. A `tcp_connect` check is skipped, with a note, in a
   family its host has no address in. Read the gateway and optics plugins.
   Ping each group's ping target for 3 seconds to get an idle baseline, at
   56 bytes and at 1472 bytes with Don't Fragment. With the `alt_path` plugin,
   work out how each target is reached over the second line
   (`probe.Env.FindBackup`), and check that a reserved address serves it.
   `--short` runs its requests here (`probe.Env.RunShort`), before the
   downloads, because a full queue would delay them too.
2. **Batches.** One target at a time, so batches do not compete for the
   link: the downloads, then the uploads. Each batch has a ping to its group running alongside, which gives
   the loaded latency. `tcp_connect` checks run alongside the first
   download batch. With `--repeat`, each round runs the downloads and the
   uploads, and repeats of
   one target are at least `--every` apart. A target that answers 429 or 403
   is skipped for the rest of the run.
3. **Long and NDT.** The `http_long` transfer
   with `--long` and the M-Lab test with `--ndt7`.
   Then, when `context.wan_capacity_mbps` is not set, the line speed is
   estimated from the download batches and they are re-classified (see
   [Diagnosis](diagnosis.md#a-batch-that-fills-the-wan-by-itself)). Each upload
   is compared with the fastest other one and re-classified too.
4. **Follow-ups.** For the two targets with the most bad or reset connections:
   re-tests, a ping to the affected server, a traceroute when raw sockets
   are available, and the capture comparison. See [Using stallhound](usage.md#follow-up-tests).
5. **Assess.** `assess.Assess` returns the verdicts and hints; `Run` adds the
   suggested next commands.

A batch cut short by Ctrl-C is dropped, not assessed. Pings and plugins
that fail are listed as skipped with the reason.

The runner reports progress as events (`Phase`, `BatchDone`, `Skipped`,
`Note`) to a `Sink`. `ui.Live` and `ui.Plain` are sinks; the final screen is
printed from the `Report` after the run.

## An instrumented connection

`probe.Env.Dial` is the only way a probe opens a transfer connection:

1. It takes the next local port from the reserved range and registers it,
   with the remote endpoint, with the capture ring before dialling, so the
   SYN is captured and nothing else on that port is.
2. It dials with a fixed local port and `SO_REUSEADDR`, moving to the next
   port if that one is busy. A dial that fails is dropped from the ring's
   registry at once.
3. It wraps the `*net.TCPConn` in `probe.Conn`, which counts bytes and starts
   a `tcpinfo.Sampler`.
4. `Conn.Close` takes the final sample, then closes the socket.

HTTP probes hand each flow its own `http.Transport` with keep-alives and
HTTP/2 disabled, so one request is exactly one TCP connection. TLS and
first-byte timings come from `httptrace`.

`Env.Watch` is how the live view sees a connection. When set, `RunFlow`
calls it once the connection is up, with a `FlowStart` that gives access to
`Conn.Progress` (bytes so far) and `Conn.Last` (the latest kernel sample).
The live view polls those every 200 ms. `Watch` only queues the flow and
never waits for the terminal, so drawing cannot slow a transfer.

### Reading TCP statistics

On Linux, `tcpinfo` does a raw `getsockopt` for `TCP_INFO` rather than
calling `unix.GetsockoptTCPInfo`, because the length the kernel returns is
what says which fields it has. Field offsets come from `unsafe.Offsetof` on
the `x/sys` struct, and a field whose bytes lie past the returned length is
left absent.

On macOS it reads `TCP_CONNECTION_INFO` with
`unix.GetsockoptTCPConnectionInfo`. That struct has fewer fields: the
out-of-order count is in bytes, there is no `min_rtt`, and the TCP state and
congestion window use different units, so they are not mapped. `Derive`
prefers the segment ratio and falls back to the byte ratio.

`Sample` stores values in a fixed array with a presence bitmask. A field the
kernel did not report is absent, never zero.

## The capture ring

`evidence.Capturer.Start` opens the packet source: an AF_PACKET ring
(TPACKET_V3) through gopacket's `afpacket` on Linux, and `/dev/bpf*` read
with the `syscall` package on macOS. Both need privileges, and a run
without them goes on without a capture.

- **Kernel filter** (`evidence.Filter`): classic BPF that passes TCP over
  IPv4 or IPv6 with either port in the probe range and truncates to
  `snap_len`. It is assembled from a small labelled program, tested on the
  pure-Go BPF VM, and attached the same way on both systems.
- **User-space match** (`Capturer.ours`): a packet is kept only if its local
  port is registered and its remote endpoint is the one that port was
  registered with, from before the connection opens. A connection that
  opened stays registered for 3 s after close to catch the FIN and RST; a
  dial that failed does not.
- **Storage**: records are appended to 1 MiB byte chunks; whole chunks are
  dropped when they age out of the 15-minute window or the ring passes
  256 MiB. A run fits in that, so neither is configurable.
- **Output**: `DumpAll` writes every packet in the ring (for `--pcap`) and
  returns the first write error. `Conns` measures missing data per TCP
  connection, and `Place` compares the local capture with the router's over
  the connections both hold (see
  [Diagnosis](diagnosis.md#where-loss-first-appears)).

## Assessment

`assess.Assess(Run, Classify)` is a pure function. It does no I/O and does
not read the clock. `summary.go` reduces each batch to counts (bad
connections, out-of-order, stalls, edges, and so on); `rules.go` holds
`diagnose`, one function that tries the rules in a fixed order for each
group with a bad batch. `short.go` judges the short-request check by itself,
after those rules. See [Diagnosis](diagnosis.md) for the rules.

## Platform split

| File | Linux | macOS | Elsewhere |
| --- | --- | --- | --- |
| `tcpinfo/sampler_*.go` | `TCP_INFO` | `TCP_CONNECTION_INFO` | no reader; kernel fields absent |
| `evidence/capture_*.go` | AF_PACKET ring | BPF reader | `Start` returns an error |
| `probe/link_*.go` | `/proc/net/route`, `/sys/class/net` | routing table, `networksetup` | no link information |
| `probe/icmp_*.go` | pro-bing; raw ICMP when allowed | pro-bing, plus an own socket for Don't Fragment | pro-bing |
| `probe/trace.go`, `probe/sockopt_unix.go` | Unix | Unix | — |

Everything else is portable, so the whole suite runs on both systems except
the Linux-tagged sampler tests on a Mac.

## Known gaps

- `upload` is HTTP POST only.
- The fixed-source-port re-test can come back inconclusive behind a NAT that
  refuses immediate port reuse; those repeats are left out of the count.
- Without `context.wan_capacity_mbps`, the line speed comes from the run's
  own downloads: a run of one target cannot excuse that target's own
  congestion, and uploads are never excused.
- Pattern 3 (interconnect congestion at the same hours on several days)
  needs history, and pattern 13 as originally specified needs a second host,
  so neither can be found by one run.
