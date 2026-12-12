# Architecture

stallhound is one process. Probes produce connection records; the diagnosis
engine turns records into episodes and verdicts; evidence capture runs when
something goes wrong.

```text
 schedules (agent)
      │
      ▼
  probes ──► instrumented connection ──► TCP_INFO series ──► derived metrics
      │            │                                             │
      │            └─ registers its port with the capture ring   ▼
      │                                                classify against batch
      ▼                                                          │
 observations (ICMP, DNS, context, events)                       ▼
      │                                             connection records (JSONL)
      └──────────────► diagnosis engine ◄────────────────────────┤
                            │                                    ▼
                  episode opens / verdict changes         Prometheus metrics
                            │
                            ▼
                    evidence manager ──► bundle (pcap, series, traces, re-tests)
                            │
                            └─ capture and re-test results feed back into the engine
```

## Packages

| Package | Responsibility | Depends on |
| --- | --- | --- |
| `cmd/stallhound` | CLI: flag parsing and the subcommands | `agent`, `diagnose`, `report`, `record`, `config` |
| `internal/config` | YAML loading, defaults, validation, rate-limit rules | — |
| `internal/record` | The JSONL record types (`Conn`, `Obs`), the daily-rotated writer, the reader | — |
| `internal/tcpinfo` | `Sample`, the per-connection `Sampler`, the Linux `TCP_INFO` reader, `Derive` | — |
| `internal/classify` | Connection class rules and batch statistics | `config`, `record` |
| `internal/probe` | The instrumented dialer and every probe; budget; DNS and ASN lookups; context reader | `tcpinfo`, `classify`, `record`, `config` |
| `internal/diagnose` | Rolling windows, episodes, the rule table, `Replay` | `record`, `config` |
| `internal/evidence` | The packet ring and its filter, pcap analysis, WAN capture, re-tests, bundle writing and retention | `probe`, `record`, `config` |
| `internal/plugins` | Optics scraper and firewall gateway status | `config` |
| `internal/metrics` | Prometheus collectors | `record`, `config` |
| `internal/report` | The ISP report | `diagnose`, `record`, `config` |
| `internal/agent` | Schedules, HTTP endpoints, and the wiring between all of the above | everything |
| `internal/sim` | Synthetic record sets, including the motivating incident, for tests and replay | `classify`, `record`, `config` |

`record` and `config` sit at the bottom: nothing they import is internal.
The engine consumes only `record` types, which is why recorded JSONL can be
replayed through it unchanged.

## An instrumented connection

`probe.Env.Dial` is the only way a probe opens a transfer connection:

1. It takes the next local port from the reserved range and registers it with
   the capture ring before dialling, so the SYN is captured.
2. It dials with a fixed local port and `SO_REUSEADDR`, moving to the next
   port if that one is busy.
3. It wraps the `*net.TCPConn` in `probe.Conn`, which counts bytes and starts
   a `tcpinfo.Sampler`.
4. `Conn.Close` takes the final sample, then closes the socket.

HTTP probes hand each flow its own `http.Transport` with keep-alives and
HTTP/2 disabled, so one request is exactly one TCP connection. TLS and
first-byte timings come from `httptrace`.

### Reading `TCP_INFO`

`tcpinfo.NewReader` does a raw `getsockopt` into `unix.TCPInfo` rather than
calling `unix.GetsockoptTCPInfo`, because the length the kernel returns is
what says which fields it has. Field offsets come from `unsafe.Offsetof` on
the `x/sys` struct, and a field whose bytes lie past the returned length is
left absent. `Sample` stores values in a fixed array with a presence bitmask
and writes only present fields to JSON.

## Scheduling

`agent.Run` starts one goroutine per target (per family for ICMP), plus
context, peer and housekeeping loops.

- Transfer probes (`http_parallel`, `http_long`, `upload`, `ndt7`) are
  *heavy*: `Budget.Heavy` serialises them across the whole agent, and each
  checks `Budget.HeavyAllowed` first. Re-tests take the same lock.
- `tcp_connect` and `icmp` run independently of that lock.
- Each transfer loop waits a random 5 to 35 s before its first run, then
  `every` plus up to `jitter`.

## The capture ring

On Linux, `evidence.Capturer.Start` opens an AF_PACKET ring (TPACKET_V3)
through gopacket's `afpacket`, which needs no cgo in the version used here.

- **Kernel filter** (`evidence.Filter`): classic BPF that passes TCP over
  IPv4 or IPv6 with either port in the probe range and truncates to
  `snap_len`. It is assembled from a small labelled program and tested on the
  pure-Go BPF VM.
- **User-space match** (`Capturer.ours`): a packet is kept only if its local
  port is registered and, once the connection is established, its remote
  endpoint matches. A port stays registered for 3 s after close to catch the
  FIN and RST.
- **Storage**: records are appended to 1 MiB byte chunks; whole chunks are
  dropped when they age out of `window` or the ring passes `max_bytes`. No
  per-packet allocation.
- **Dump**: writes the affected flow from the ring to a pcap, then keeps a
  subscriber attached for `tail`, collecting that flow and any probe traffic
  to the same edge IP.

## The diagnosis engine

`diagnose.Engine` is driven by two calls, `AddBatch` and `AddObs`, and keeps
24 hours of batch summaries plus 8 days of per-group hourly totals. It never
reads the clock: "now" is the latest timestamp it has been given, so a replay
behaves exactly like a live run. Each call returns the episode transitions it
caused; the agent logs them, updates metrics and starts captures.

`rules.go` holds `diagnose`, one function that tries the rules in a fixed
order. See [Diagnosis](diagnosis.md) for the table.

## Evidence capture

`evidence.Manager.Trigger` rate-limits per target, returns the bundle name at
once (so the connection record can carry it), and does the work in a
goroutine: the pcap dump, the WAN capture, the re-tests and the traces run
concurrently. Results go back to the agent through `Hooks`, which writes them
as observations and feeds them to the engine.

## Platform split

| File | Linux | Elsewhere |
| --- | --- | --- |
| `tcpinfo/sampler_linux.go` / `sampler_other.go` | Reads `TCP_INFO` | Returns no reader; all kernel fields absent |
| `evidence/capture_linux.go` / `capture_other.go` | AF_PACKET ring | `Start` returns an error; the agent logs it and carries on |
| `probe/trace.go`, `probe/sockopt_unix.go` | Built for any Unix | — |

Everything else is portable, so the whole test suite runs on macOS except
the Linux-tagged sampler tests.

## Known gaps

- `upload` is HTTP POST only; the spec's iperf3 option is not implemented.
- The fixed-source-port re-test can come back inconclusive behind a NAT that
  refuses immediate port reuse.
- The WAN load ratio is derived from the probe host's own interface.
- Loss of a peer or of the firewall plugins is logged, not alerted on.
