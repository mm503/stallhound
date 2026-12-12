# Diagnosis

How stallhound gets from raw connections to a verdict. The thresholds named
here are the defaults; the classification ones are configurable (see
[Configuration](configuration.md#classify)), the engine's are constants in
`internal/diagnose/engine.go`.

## Per-connection metrics

Each probe connection is sampled from dial to close. From the series:

| Metric | Definition |
| --- | --- |
| Goodput | Body bytes over the time from first byte to end; also the median 100 ms interval and the minimum over any 1 s window |
| Stall | A span of at least 500 ms in which the received-byte counter did not grow. The longest one is recorded |
| Out-of-order ratio | `rcv_ooopack / data_segs_in` at close |
| Window stuck | `rcv_space` unchanged for 2 s or more while data still arrived |
| Queueing delay | 95th percentile of `rtt - min_rtt` |
| Upload loss ratio | `bytes_retrans / bytes_sent` |

A field the running kernel does not report is absent from the record, never
zero. Off Linux, byte progress falls back to the probe's own counters and the
kernel-derived metrics are absent.

## Connection classes

Rules are tried in order; the first match wins. Rates are compared with the
median of the connection's own batch.

| Class | Rule |
| --- | --- |
| `failed` | Connect or TLS error, an HTTP error status, or no first byte within the timeout |
| `reset` | Reset or aborted mid-transfer |
| `stalled` | Longest stall of 2 s or more |
| `crawl` | Goodput under 10% of the batch median |
| `lossy` | Out-of-order ratio over 2%, or upload loss ratio over 1%, at any speed, unless the batch filled the WAN itself (below) |
| `slow` | Goodput under 50% of the batch median |
| `ok` | None of the above |

A transfer still incomplete at its deadline is not `failed`; it is classified
by what it did, usually `stalled` or `crawl`. `stalled`, `crawl`, `lossy` and
`failed` are the *bad* classes.

### A batch that fills the WAN by itself

Eight parallel flows can carry more than the WAN does. TCP then finds its
rate by losing packets at the bottleneck, so every flow shows a few percent
out of order. That is the batch's own congestion, not a path fault.

Each batch records its *self-load*: the summed goodput of its concurrent
flows (the single flow's goodput for `http_long` and `upload`) as a share of
the WAN capacity from [`context.wan_capacity_mbps`](configuration.md#context).
When the self-load is over 80%, the out-of-order and upload-loss rules do not
make a connection `lossy`, and those connections do not count as high
out-of-order or lossy uploads in patterns 2, 5 and 10. Stalls, crawls, resets
and failures still count: the batch's own congestion does not explain them.

The self-load is absent when the capacity is unknown, and then nothing
changes. It is only as good as the capacity: with the default, the
interface's link speed, a 10 GbE host behind a 1 Gbps line never looks
saturated. The single capacity also applies to uploads, so on an asymmetric
line an upload rarely counts as saturating.

This is separate from the WAN load ratio below, which is read from the
interface before the batch starts and measures other traffic on the line.

## Episodes

Batches are tracked per stream: one target, over one IP family, in one
direction. That way a clean target cannot mask a bad one in the same group.

- A batch is bad when more than 10% of its connections are bad.
- An episode opens for a **group** when any of its streams has two
  consecutive bad batches, or at once on a state flush.
- It closes when every stream of the group seen in the last two hours has two
  consecutive clean batches.
- While open, the verdict is re-evaluated after every batch and whenever a
  capture, re-test or event arrives. A verdict is never downgraded to
  "unclassified".

## Verdicts

The engine looks at the last hour. A group is *bad* when over 10% of its
connections were bad across at least two bad batches, and *clean* when at
most 5% were, across at least two batches. Batches taken while WAN load was
over 80% count only toward pattern 4.

Rules are tried from the most specific to the most general:

| Order | Pattern | Fires when | Segment | Confidence |
| --- | --- | --- | --- | --- |
| 1 | 11, state flush | All of a batch's established connections (at least three) reset within 1 s of each other, or any reset within 90 s of a failover event | Firewall | High with a failover event, else medium |
| 2 | 13, single-host fault | This host is bad and a peer host reported clean in the last 30 min | This probe host | High |
| 3 | 5, shaper artefact | Out-of-order packets on every group before a `shaper_disabled` mark and gone after it | Firewall | High |
| 4 | 4, bufferbloat | Every bad batch of the group ran under high WAN load, and low-load batches were clean | Local bottleneck | High |
| 5 | 9, IPv6-only fault | Every bad batch was IPv6 and IPv4 batches were clean | Local IPv6 setup or ISP IPv6 | High |
| 6 | 8, path MTU black hole | Connections stalled before a full-size segment, and 1472-byte DF pings lost at least 90% while 56-byte pings passed | Path, often a firewall dropping ICMP | High |
| 7 | 10, upload fault | Every bad batch was an upload with loss over 1%, and downloads were clean | ISP upstream or access line | Medium |
| 8 | 12, connection-table limits | At least half the bad connections failed at connect while established flows were healthy | ISP gateway or firewall | Medium |
| 9 | 2, access line degradation | Every group is bad, the controls included | ISP gateway, fiber or access network | High with optics below threshold, else medium |
| 10 | 3, interconnect congestion | Another group is clean, a bad connection saw queueing delay over 50 ms, and the same hour of day was bad on 3 or more of the last 8 days | ISP-to-CDN interconnect | High from 5 days, else medium |
| 11 | 6, edge or origin slowness | At least half the bad connections were stalled or crawling downloads with an out-of-order ratio of 0.5% or less | CDN | Medium when other edges of the CDN were clean, else low |
| 12 | 7, server stall | At least half the bad connections were established and never received a first byte | Server | Medium |
| 13 | 13, host or LAN fault | A WAN capture shows packets arriving intact and going missing before the host | This probe host or its LAN segment | Medium |
| 14 | 1, per-connection path fault | Not every group is bad, the bad connections average an out-of-order ratio over 2%, and 56-byte ICMP loss is at most 1% (or there is no ICMP data) | ISP network or ISP-to-CDN interconnect | See below |
| 15 | 0, unclassified | Nothing above matched | Unknown | Low |

### Confidence for pattern 1

It starts at medium when a control group was clean, and at low when only
other CDN groups were clean or nothing was. Then:

- A WAN capture showing the loss already present on arrival sets it to high.
- A fixed-source-port re-test in which every repeat was bad raises it one
  level: the fault follows the flow's hash. At least three repeats must have
  connected.
- An alternate-path re-test of at least four connections that was clean
  through the backup WAN raises it one level; one that was also bad lowers it
  one level.

### What two patterns need from you

- **Pattern 5** needs `stallhound mark shaper_disabled` after you turn the
  shaper off. The engine cannot see the firewall's configuration.
- **Pattern 13** (rule 2) needs a second probe host listed in `peers`.

## Follow-up tests

Run during a capture, against the affected target:

| Test | What it does | What it tells you |
| --- | --- | --- |
| `edge_pin` | A batch pinned to the affected edge IP | Whether the edge itself is bad |
| `other_edges` | A batch to the CDN's other edge IPs | Whether the fault is confined to one edge |
| `fixed_port` | Four connections, one after another, from the affected connection's local port to the same edge | A per-connection path fault follows the port; a line fault does not |
| `family_swap` | A batch over the other IP family | Whether one family is affected |
| `alt_path` | A batch from the `alt_path` source address, routed out the backup WAN | Clean results clear the host, the LAN and the target |

Fixed-port repeats that cannot connect are not counted: reusing a port to
the same server can be refused by a NAT or TIME_WAIT table, which says
nothing about the path.

## Where loss first appears

With the `wan_capture` plugin, the firewall's WAN-side capture is compared
with the host's own capture of the same interval. For each, the measure is
the share of inbound data that was missing when a later segment arrived. It
is counted in bytes, because receive offload merges segments at the host but
not at the firewall.

| Result | Condition |
| --- | --- |
| `upstream_of_firewall` | The WAN capture has at least 0.5% missing |
| `between_firewall_and_host` | The host has at least 0.5% missing and the WAN capture under 0.1% |
| `none` | Both under 0.1% |
| `unknown` | Fewer than 50 data segments in the WAN capture, or anything in between |

`none` is common and honest: a per-connection fault hits a minority of
flows, and the re-test connections may all be healthy ones.
