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
| Stall | A span of at least 500 ms over which the received-byte counter was seen standing still: from the last sample that showed growth to the last one that showed none. Two samples that both show growth are never a stall, however far apart a paused sampler put them. The longest one is recorded. An upload is measured by the bytes the server acknowledged or, on macOS, which does not report those, the bytes sent for the first time. Once all of an upload is out, the wait for the server's answer is neither a stall nor part of its goodput |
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
median of the connection's own batch. An upload runs alone, so it is compared
with the fastest other upload of the run instead (another target, IP family
or round). With no other upload there is nothing to compare it with, and it is
never `crawl` or `slow`.

| Class | Rule |
| --- | --- |
| `failed` | Connect or TLS error, an HTTP error status, or no first byte within the timeout |
| `reset` | Reset or aborted mid-transfer |
| `stalled` | Longest stall of 2 s or more |
| `crawl` | Goodput under 10% of the batch median |
| `lossy` | Out-of-order ratio over 2%, or upload loss ratio over 1%, on a connection it held back (below), unless the batch filled the WAN itself (below) |
| `slow` | Goodput under 50% of the batch median |
| `ok` | None of the above |

A transfer still incomplete at its deadline is not `failed`; it is classified
by what it did, usually `stalled` or `crawl`. `stalled`, `crawl`, `lossy` and
`failed` are the *bad* classes.

### Loss that held a connection back

The out-of-order ratio is not a loss rate. One lost packet puts everything
in flight behind it out of order until the retransmission arrives, and the
faster the connection, the more that is. Most transfers end their slow start
by losing a few packets, so a fast, healthy download can show tens of
percent and still finish in a second: 33% at 175 Mbps was measured on a
healthy line.

So the ratio makes a download `lossy` only when the connection was held
back: it did not finish within its timeout, or it stood still for 500 ms or
more (shorter than the 2 s that makes it `stalled`). A connection that
reordered heavily and finished in time is `ok`. The shaper hint counts
out-of-order connections the same way.

Uploads follow the same rule. Their ratio counts retransmitted bytes, which
is a loss rate, but a 20 MiB upload is short: the burst it loses at the end
of slow start, or a Wi-Fi link, puts it over 1% while it still finishes at
full speed. An upload at 184 Mbps over Wi-Fi was measured doing that.

This misses a path that loses packets steadily while every connection still
finishes in time; a larger `--size` or a shorter target `timeout` makes such
a path show.

### A batch that fills the WAN by itself

Eight parallel flows can carry more than the WAN does. TCP then finds its
rate by losing packets at the bottleneck, so every flow shows a few percent
out of order, and on a slow line none finishes in time. That is the batch's
own congestion, not a path fault.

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
against the same estimate, except a backup-line re-test: the backup line's
speed is not known, so neither the estimate nor `wan_capacity_mbps` is used
there.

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

A batch that could not be prepared (the request that finds the server got an
error status, the name did not resolve, the token request failed) opened no
measured connection. It is shown as "could not start" and counts as one
failure of its group, and the evidence says the failure came before any
measured connection opened. It is never a failed connect. A re-test that
could not be prepared is shown and not counted.

A measured download has to be the bytes that were asked for. A response of
another size or range, or a server that ignores the range and sends a whole
object the URL does not bound to about that size, is a `failed` connection
(an object problem, told apart from a transfer that broke off), and no more
than the bytes asked for are read.

- A batch is **bad** when more than 10% of its connections are bad
  (`stalled`, `crawl`, `lossy` or `failed`), or it is a state flush.
- A group is **bad** when it has a bad batch and more than 10% of its
  connections were bad, and **clean** when at most 5% were.
- A batch is **loaded** when ping latency during it was more than 50 ms
  above the idle baseline: the queue at your bottleneck was full. Loaded
  batches are left out of the comparisons between groups, unless every
  batch was loaded, in which case all batches are compared. A batch is
  **unloaded** when that latency was measured and stayed within 50 ms. A
  batch with no ping reading beside it is neither.
- Ping loss uses the idle pings when there are any: loss on pings sent under
  load is the full queue, not the path.

The rule table is applied to each group that has a bad batch. Rules are
tried from the most specific to the most general, and the first that
matches gives the verdict. Verdicts that name the whole connection
(patterns 2, 4 and 11) merge across groups into one.

| Order | Pattern | Fires when | Segment | Confidence |
| --- | --- | --- | --- | --- |
| 1 | 11, state flush | Every bad batch of the group is a flush: at least three connections were still open at the first reset and all of them were reset within 1 s (connections that had already finished do not count against it); or any reset in a run during which the gateway plugin saw a status change | Firewall | High for a full flush with a gateway change, else medium |
| 2 | 4, bufferbloat | Every bad batch of the group was loaded, and the unloaded batches were clean. Needs some batches whose latency was measured and low to compare against | Local bottleneck | High |
| 3 | 9, IPv6-only fault | Every bad batch was IPv6, the IPv4 batches were clean, no other target was clean over IPv6, and at least half of the connections to the bad targets over IPv6 were bad. IPv6 that works to another server, or for most connections, is not a broken setup | Local IPv6 setup or ISP IPv6 | High |
| 4 | 8, path MTU black hole | Connections stalled before a full-size segment, and 1472-byte DF pings lost at least 90% while 56-byte pings lost at most 10% | Path, often a firewall dropping ICMP | High |
| 5 | 10, upload fault | Every bad batch was an upload with loss over 1%, and downloads were clean | ISP upstream or access line | Medium; low when the repeats of the upload were clean |
| 6 | 12, connection-table limits | At least half the bad connections were measured connections that failed at connect, and at least one connection to the same target, over the same IP family, opened and was healthy | ISP gateway or firewall | Medium |
| 7 | 2, access line degradation | Every group is bad, the controls included | ISP gateway, fiber or access network | High with optics below threshold, else medium |
| 8 | 6, edge or origin slowness | At least half the bad connections were stalled or crawling downloads with an out-of-order ratio of 0.5% or less | CDN | Medium when other edges of the content network were clean, else low |
| 9 | 7, server stall | At least half the bad connections were established and never received a first byte | Server | Medium; low when the re-tests did not show it again |
| 10 | 13, LAN capture verdict | A WAN capture shows packets arriving intact at the router and going missing before this computer | This computer or its LAN segment | Medium |
| 11 | 1, per-connection path fault | Not every group is bad, the bad connections average an out-of-order ratio over 2% that sets them apart from the healthy connections beside them or that a re-test to the same server repeated (below), and 56-byte ping loss is at most 1% (or there is no ping data) | ISP network or ISP-to-CDN interconnect | See below |
| 12 | 0, unclassified | Nothing above matched | Unknown | Low |

If no group had a bad batch but ping latency rose by a median of more than
50 ms while the transfers ran, the run reports pattern 4 for the whole run
at medium confidence: the transfers were healthy, and the queue at your
bottleneck fills under load.

Pattern 14 comes from the short-request check alone; see
[Delayed short requests](#delayed-short-requests).

Patterns 3 and 5 are not verdicts. Pattern 3 (interconnect congestion at the
same hours on several days) needs history, so one run cannot find it; loss
confined to one network comes out as pattern 1 or 6. Pattern 5 (a local
shaper artefact) is a hint: when out-of-order packets show on every target
group, the result suggests turning off the shaper on your router and running
again. Pattern 13 as originally specified (one host bad, a peer clean) needs
a second host, so it only appears as the capture verdict above.

### Out-of-order packets that set the bad connections apart

Pattern 1 reads a high out-of-order ratio on the bad connections as loss on
their path. On a fast line the healthy connections show tens of percent too
(see [above](#loss-that-held-a-connection-back)), so the ratio counts only
where it sets the bad connections apart: in each bad batch, their mean must
be more than twice the mean of the healthy connections of the same batch. A
batch with no healthy connection has nothing to compare with, and its ratio
stands by itself.

Pattern 1 needs at least as many bad connections in batches that pass this
test as in batches that do not. Otherwise the result is pattern 0, and the
evidence gives both figures: a connection that stalled with the same ratio
as its healthy neighbours has shown no loss of its own, and nothing places
the fault on the ISP's network.

This has a limit. A slow connection has a small window, so real loss on it
can give a lower ratio than a fast healthy neighbour shows, and where the
healthy ones show 50% or more no ratio could be twice theirs. Such a fault is
reported as pattern 0 until a re-test to the same server (pinned to the edge,
or from the same source port) has bad connections too. Then, when the
independent test servers were clean, it is pattern 1 at low confidence.

### Confidence for pattern 1

It starts at medium when a control group was clean, and at low when only
other content networks were clean or nothing was. It also starts at low when
only a re-test, and not the out-of-order ratio, set the bad connections apart,
and when
the independent test servers are themselves the affected group and other
groups were clean: a test server can be slow by itself. Then:

- A WAN capture showing the loss already present on arrival sets it to high.
- A fixed-source-port re-test in which every repeat was bad raises it one
  level. When the target also had healthy connections, the fault follows the
  flow's hash. When every connection to it was bad, the repeats cannot show
  that; they show the fault without parallel load, so the batch's own
  congestion is not the cause. At least three repeats must have connected.
  When none of the repeats was bad, the evidence says that this counts against
  a fault fixed to that connection's route: it may come and go, or show only
  while transfers run in parallel. Those few repeats do not lower the
  confidence by themselves.
- A backup-line re-test of at least four connections changes it only when it
  was shown to use the other line. One that was also bad lowers it one level,
  unless every bad connection was only `lossy`: the backup line's speed is not
  known, and filling a slower line loses packets too, so that changes nothing.
  One that was clean raises it one level with `source_ip`. With `addresses` it
  went to another server address, so it raises it only when the `other_edges`
  re-test had bad connections too; otherwise a fault in the first server
  explains the result as well. When two targets of the group had such a
  re-test, one that was not shown to use the other line, or was only `lossy`,
  does not hide the other; of two that count, the later one decides.

### Delayed short requests

`--short` finds a fault that downloads and pings miss: a few percent of small
requests wait for a lost packet to be sent again. A request is **slow** when its
first byte takes at least 150 ms longer than the median of its own line, or when
it fails or times out. Requests go out in batches of ten at the same time, one
batch a second. A line is **affected** when at least 1% of its requests were
slow, in at least 3 different batches: one hiccup can delay a whole batch, and
that is one event, not a pattern.

| Main line | Backup line | Segment | Confidence |
| --- | --- | --- | --- |
| Affected | Shown to be another line, not affected, and the difference is unlikely to be chance | The main line, or its provider's path to that content network | Medium |
| Affected | The same, but the difference can be chance | The same | Low |
| Affected | Affected | Something both share: this computer, the LAN, the router or the content network | Low |
| Affected | Not tested, or not shown to be another line | Unknown | Low |
| Not affected | Shown to be another line, affected | No verdict; a hint names the backup line | |

A request that fails counts as slow, so a backup line that is mostly down, with
nearly every request failing, is affected too: when the main line is affected,
that reads as both affected. The result block shows how many requests failed:
got no answer, an HTTP error or only part of the page. When none over the backup
line got a full answer, nothing shows which line they used, and it counts as not
shown to be another line.

With `addresses` the backup requests go to another server address. When the
verdict names the main line, the evidence then says that a fault at the main
line's servers would look the same. The confidence stays as in the table.

"Unlikely to be chance" is a one-sided Fisher exact test, below 0.05, on how many
batches of each line had a slow request. With 40 batches over each line that
takes 5 against 0, 7 against 1 or 8 against 2.

What 400 requests in 40 batches can show, if slow requests are independent:

| True share of slow requests | Chance the line is called affected |
| --- | --- |
| 0.15% | 0.4% |
| 0.5% | 14% |
| 1% | 57% |
| 2.5% | 99% |
| 5% | over 99.9% |

So a clean result means that few or no slow requests were seen in 400, not that
the line has no delays.

### The confidence cap

One bad batch is capped at medium: a verdict is lowered from high to medium
unless some group it names repeated, and the evidence then says "not
repeated on the same target; run again with --repeat to confirm". A group
repeated when:

- two bad batches belong to the **same stream** (target, direction and
  family). One bad batch on each of two targets is not a repeat; or
- a follow-up re-test of one of its targets that had a bad batch had bad
  connections (a backup-line re-test counts only when it was shown to use the
  other line, and not when every bad connection was only `lossy`); or
- a capture for such a target placed the loss, upstream of the router or on
  the LAN side.

Follow-up findings count only for the target they re-tested. A re-test, a
capture or a server ping of another target in the same group (one that only
had a reset, say) neither confirms the fault nor changes the confidence, and
the edge comparison sets one target's affected edge against that same
target's other edges.

`--repeat` is the way to get the first; the follow-ups and a `wan_capture`
plugin give the others.

### Re-tests that did not show it again

In patterns 1, 6, 7 and 0, the follow-up re-tests on the same path (pinned
to the edge, other edges, fixed source port) lower the confidence one level
when they ran at least eight connections and none was bad. In pattern 10 two
clean repeats of the upload do the same. The evidence then
says "the re-tests did not show it again". A fault that picks a minority of
connections can miss eight of them by chance, so this lowers the confidence
and does not clear the fault. Re-tests over the other IP family or the
backup WAN are another path and do not count here.

### A target that refused requests

When an affected target answered a batch or a re-test of the same run with
HTTP 429 or 403, the evidence says so: it was limiting requests from your
address, and its trouble may be that limit and not the path. This does not
change the confidence.

## Follow-up tests

Run after the batches, against the targets with the most bad connections
(at most two; targets with only reset connections come after those),
starting at least 15 s after the target's last batch. The connection that is
re-tested is the target's slowest bad one, or its slowest reset one when
none was bad:

| Test | What it does | What it tells you |
| --- | --- | --- |
| `edge_pin` | A batch pinned to the affected edge IP | Whether the edge itself is bad |
| `other_edges` | A batch to the content network's other edge IPs | Whether the fault is confined to one edge |
| `fixed_port` | Four connections, one after another, from the affected connection's local port to the same edge | A per-connection path fault follows the port; a line fault does not |
| `family_swap` | A batch over the other IP family | Whether one family is affected |
| `repeat` | For an upload, instead of the others: the same upload twice more, to the same server | Whether the upload is bad again |
| `alt_path` | A batch over the backup line: from the `alt_path` source address, or to its reserved server address | When it was shown to use the other line, clean results clear this computer and the LAN, and with a source address the target too |
| server ping | 56-byte pings to the affected edge IP for 8 s, five a second, with nothing else running | Whether packets to that server are lost with no load at all. The run's other pings go to fixed hosts and say nothing about it |

They run in this order. The fixed-port repeats come before the other edges
because they say more for less traffic, and a server that starts refusing
requests partway takes the later tests away.

Fixed-port repeats that cannot connect are not counted: reusing a port to
the same server can be refused by a NAT or TIME_WAIT table, which says
nothing about the path. A re-test the target refused with 429 or 403 is shown
but not counted, and the fixed-port repeats stop at the first refusal. A
target that refused a re-test gets no server ping or traceroute either.

The server ping is evidence in patterns 1, 6, 7 and 0, next to the loss of
the pings to other hosts. It counts as loss when more than 5% of at least
ten echoes went unanswered, and says nothing when none was answered: many
servers do not answer pings. It never changes the confidence, because a
server may also answer pings selectively. It needs ping access, like the
other pings.

With root (raw sockets), a TCP traceroute to the affected edge follows. Only
loss at the last hop is shown, since intermediate routers rate-limit their
own replies.

## Where loss first appears

With the `wan_capture` plugin, the router's WAN-side capture of the affected
edge is compared with this computer's own capture. For each, the measure is
the share of inbound data that was missing when a later segment arrived. It
is counted in bytes, because receive offload merges segments at the host but
not at the router.

Each TCP connection is measured by itself. The fixed-port re-test reuses one
pair of endpoints for several connections on purpose; a new handshake starts
a new connection, and so does data after the server closed, or a jump of
more than 64 MiB when the capture missed the handshake. The distance between
two connections' sequence numbers is not missing data.

The router sees every device's traffic with that server, and its capture runs
for its own fixed time. So only the connections both captures hold are
compared, cut to the time the router's capture ran. A connection is the same
one on both sides when the server's address and port and the server's
initial sequence number agree; address translation changes neither. That
needs the capture on this computer too. When no connection can be matched,
the result is `unknown` and a note says the router's capture was not used.

| Result | Condition |
| --- | --- |
| `upstream_of_firewall` | The WAN capture has at least 0.5% missing |
| `between_firewall_and_host` | The host has at least 0.5% missing and the WAN capture under 0.1% |
| `none` | Both under 0.1% |
| `unknown` | No connection found in both captures, fewer than 50 data segments of them in the WAN capture, or anything in between |

`none` is common and honest: a per-connection fault hits a minority of
flows, and the re-test connections may all be healthy ones.
