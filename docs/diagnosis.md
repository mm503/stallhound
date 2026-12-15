# Diagnosis

How stallhound gets from raw connections to a verdict. The thresholds named
here are the defaults; the classification ones are configurable (see
[Configuration](configuration.md#classify)), the assessment's are constants
in `internal/assess/summary.go`.

## Per-connection metrics

Each probe connection is sampled from dial to close. From the series:

| Metric | Definition |
| --- | --- |
| Goodput | Body bytes over the time from first byte to end; also the median 100 ms interval and the minimum over any 1 s window |
| Stall | A span of at least 500 ms in which the received-byte counter did not grow. The longest one is recorded |
| Out-of-order ratio | `rcv_ooopack / data_segs_in` at close (Linux); out-of-order bytes over received bytes (macOS) |
| Window stuck | `rcv_space` unchanged for 2 s or more while data still arrived |
| Queueing delay | 95th percentile of `rtt - min_rtt` |
| Upload loss ratio | `bytes_retrans / bytes_sent` |

A field the running kernel does not report is absent, never zero. On macOS
there is no `rcv_space` (so no window-stuck metric), no `min_rtt` (the
smallest smoothed RTT is used and marked approximate). On other
systems, byte progress falls back to the probe's own counters and the kernel-derived
metrics are absent. The rules treat an absent value as "no evidence".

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

Each batch records its *total*: the combined rate of its connections at
their peak. When the transfers took more than a second, it is the most bytes
they moved together in any second of the sampled series (`tcpinfo.PeakMbps`),
and never less than their average over the whole batch; when they took less,
it is everything they moved over the exact time from the first transfer
starting to the last one ending. Either way it is never below the fastest
single connection's rate, which the line carried while that connection ran. Adding up each
connection's own average would overstate it, because connections that finish
at different times never all ran at once. Flows that run one after another
(the fixed-port re-test) use the fastest single flow instead.

The *self-load* is the total as a share of the line speed. When it is over
80%, the out-of-order and upload-loss rules do not make a connection
`lossy`, and those connections do not count as high out-of-order or lossy
uploads in pattern 10 and the shaper hint. Stalls, crawls, resets and
failures still count: the batch's own congestion does not explain them.

The line speed is [`context.wan_capacity_mbps`](configuration.md#context)
when it is set. Otherwise the run estimates it from its own downloads: once
the download batches are done, each target's fastest total is a lower bound
on the line, and each download batch is judged against the fastest *other*
target, then re-classified. The live lines printed earlier keep their first
classes; a note says how many connections stopped counting as lossy, and the
final screen and the verdict use the new classes. Follow-ups are judged
against the same estimate.

A batch is never judged against itself: when only one target ran, as in
`stallhound check --repeat 10 debian-fastly`, there is nothing to compare
it with and its self-load stays absent. Uploads are judged only against the
configured line speed, since many lines are slower up than down. The
interface's own link speed is not used: a 10 GbE port behind a 2 Gbps line
would never look full.

## Assessing a run

`assess.Assess` looks at the whole run at once. It has no history, so there
are no episodes.

Batches are tracked per stream: one target, over one IP family, in one
direction. That way a clean target cannot mask a bad one in the same group.
Follow-up re-tests are not counted as batches, and neither are
`tcp_connect` checks; batches a target refused with HTTP 429 or 403 never
reach the assessment.

- A batch is **bad** when more than 10% of its connections are bad
  (`stalled`, `crawl`, `lossy` or `failed`), or it is a state flush.
- A group is **bad** when it has a bad batch and more than 10% of its
  connections were bad, and **clean** when at most 5% were.
- A batch is **loaded** when ping latency during it was more than 50 ms
  above the idle baseline: the queue at your bottleneck was full. Loaded
  batches are left out of the comparisons between groups, unless every
  batch was loaded, in which case all batches are compared.
- Ping loss uses the idle pings when there are any: loss on pings sent under
  load is the full queue, not the path.

The rule table is applied to each group that has a bad batch. Rules are
tried from the most specific to the most general, and the first that
matches gives the verdict. Verdicts that name the whole connection
(patterns 2, 4 and 11) merge across groups into one.

| Order | Pattern | Fires when | Segment | Confidence |
| --- | --- | --- | --- | --- |
| 1 | 11, state flush | Every bad batch of the group is a flush: at least three established connections reset within 1 s of each other, or any reset while the gateway plugin saw a status change | Firewall | High with a gateway change, else medium |
| 2 | 4, bufferbloat | Every bad batch of the group was loaded, and the unloaded batches were clean. Needs some unloaded batches to compare against | Local bottleneck | High |
| 3 | 9, IPv6-only fault | Every bad batch was IPv6 and the IPv4 batches were clean | Local IPv6 setup or ISP IPv6 | High |
| 4 | 8, path MTU black hole | Connections stalled before a full-size segment, and 1472-byte DF pings lost at least 90% while 56-byte pings lost at most 10% | Path, often a firewall dropping ICMP | High |
| 5 | 10, upload fault | Every bad batch was an upload with loss over 1%, and downloads were clean | ISP upstream or access line | Medium |
| 6 | 12, connection-table limits | At least half the bad connections failed at connect while the rest of the group was healthy | ISP gateway or firewall | Medium |
| 7 | 2, access line degradation | Every group is bad, the controls included | ISP gateway, fiber or access network | High with optics below threshold, else medium |
| 8 | 6, edge or origin slowness | At least half the bad connections were stalled or crawling downloads with an out-of-order ratio of 0.5% or less | CDN | Medium when other edges of the content network were clean, else low |
| 9 | 7, server stall | At least half the bad connections were established and never received a first byte | Server | Medium |
| 10 | 13, LAN capture verdict | A WAN capture shows packets arriving intact at the router and going missing before this computer | This computer or its LAN segment | Medium |
| 11 | 1, per-connection path fault | Not every group is bad, the bad connections average an out-of-order ratio over 2%, and 56-byte ping loss is at most 1% (or there is no ping data) | ISP network or ISP-to-CDN interconnect | See below |
| 12 | 0, unclassified | Nothing above matched | Unknown | Low |

If no group had a bad batch but ping latency rose by a median of more than
50 ms while the transfers ran, the run reports pattern 4 for the whole run
at medium confidence: the transfers were healthy, and the queue at your
bottleneck fills under load.

Patterns 3 and 5 are not verdicts. Pattern 3 (interconnect congestion at the
same hours on several days) needs history, so one run cannot find it; loss
confined to one network comes out as pattern 1 or 6. Pattern 5 (a local
shaper artefact) is a hint: when out-of-order packets show on every target
group, the result suggests turning off the shaper on your router and running
again. Pattern 13 as originally specified (one host bad, a peer clean) needs
a second host, so it only appears as the capture verdict above.

### Confidence for pattern 1

It starts at medium when a control group was clean, and at low when only
other content networks were clean or nothing was. Then:

- A WAN capture showing the loss already present on arrival sets it to high.
- A fixed-source-port re-test in which every repeat was bad raises it one
  level: the fault follows the flow's hash. At least three repeats must have
  connected.
- An alternate-path re-test of at least four connections that was clean
  through the backup WAN raises it one level; one that was also bad lowers it
  one level.

### The confidence cap

One bad batch is capped at medium: a verdict is lowered from high to medium
unless some group it names repeated, and the evidence then says "not
repeated on the same target; run again with --repeat to confirm". A group
repeated when:

- two bad batches belong to the **same stream** (target, direction and
  family). One bad batch on each of two targets is not a repeat; or
- a follow-up re-test of the group had bad connections; or
- a capture placed the loss, upstream of the router or on the LAN side.

`--repeat` is the way to get the first; the follow-ups and a `wan_capture`
plugin give the others.

## Follow-up tests

Run after the batches, against the targets with the most bad connections
(at most two), starting at least 15 s after the target's last batch:

| Test | What it does | What it tells you |
| --- | --- | --- |
| `edge_pin` | A batch pinned to the affected edge IP | Whether the edge itself is bad |
| `other_edges` | A batch to the content network's other edge IPs | Whether the fault is confined to one edge |
| `fixed_port` | Four connections, one after another, from the affected connection's local port to the same edge | A per-connection path fault follows the port; a line fault does not |
| `family_swap` | A batch over the other IP family | Whether one family is affected |
| `alt_path` | A batch from the `alt_path` source address, routed out the backup WAN | Clean results clear the host, the LAN and the target |

Fixed-port repeats that cannot connect are not counted: reusing a port to
the same server can be refused by a NAT or TIME_WAIT table, which says
nothing about the path. A re-test the target refused with 429 or 403 is shown
but not counted.

With root (raw sockets), a TCP traceroute to the affected edge follows. Only
loss at the last hop is shown, since intermediate routers rate-limit their
own replies.

## Where loss first appears

With the `wan_capture` plugin, the router's WAN-side capture of the affected
edge is compared with this computer's own capture of the same interval. For
each, the measure is the share of inbound data that was missing when a later
segment arrived. It is counted in bytes, because receive offload merges
segments at the host but not at the router.

| Result | Condition |
| --- | --- |
| `upstream_of_firewall` | The WAN capture has at least 0.5% missing |
| `between_firewall_and_host` | The host has at least 0.5% missing and the WAN capture under 0.1% |
| `none` | Both under 0.1% |
| `unknown` | Fewer than 50 data segments in the WAN capture, or anything in between |

`none` is common and honest: a per-connection fault hits a minority of
flows, and the re-test connections may all be healthy ones.
