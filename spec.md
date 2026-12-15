# stallhound — Spec: Home WAN Transfer Diagnostics Tool

> **Superseded.** stallhound is now an on-demand tool for macOS and Linux. The current design is
> [docs/superpowers/specs/2026-12-15-on-demand-check-design.md](docs/superpowers/specs/2026-12-15-on-demand-check-design.md).
> This document describes the original background agent and is kept for its failure-pattern catalog
> and motivating incident.


## Overview

stallhound is a Go agent for a Linux host behind a home firewall. It continuously opens parallel TCP transfers to several CDNs and control servers, samples each connection's kernel TCP state, classifies every connection, and captures evidence when one degrades. The goal is to catch intermittent, per-connection failures that ping and single-stream speed tests miss, locate them, and prove them to an ISP.

### Motivating incident (December 2026)

Environment: AT&T 5 Gig XGS-PON with a BGW320-505 gateway in IP passthrough, a Netgate 4200 (pfSense Plus) on a 2.5GbE WAN link with failover to a second WAN, and Linux hosts running k3s, Prometheus and Grafana.

| Observation | Measured evidence |
| --- | --- |
| One of several parallel downloads from the same source crawls at KB/s; siblings finish; a retry is fast | apt (deb.debian.org), ghcr.io pulls, GitHub downloads; several devices |
| Stuck ghcr.io connection, kernel view | 114 of 388 received segments out of order, receive space stuck near 26 KB, RTT 4 ms |
| Fresh connection, same blob, same minute | 93 MB/s |
| pfSense WAN capture of the stuck connection | 573 of about 2,028 segments missing on arrival (\~28%); retransmissions also lost (gaps up to 12.9 s); constant TTL 57 |
| ICMP, 10,000 packets at 10 ms to 1.1.1.1 and 185.199.109.154 | 0% loss |
| Gateway optics | Receive power 0.189 against a low-alarm threshold of 0.5 on the gateway's own scale |
| Browser test during an episode | 7.2% loss, upload 203 Mbps (2.1 Gbps two weeks earlier) |
| git push over SSH | Failed once; the retry showed the data had already landed |

The lesson: spot checks pass between episodes, and ICMP takes a single hashed path. Detection needs many TCP connections with distinct ports, per-connection kernel statistics, continuous recording, and evidence captured during the episode.

### Audience

Power users and home-lab operators on multi-gig fiber who run their own firewall (pfSense, OPNsense, Linux) behind an ISP gateway, and who already have, or will add, Prometheus and Grafana.

## Goals and non-goals

stallhound succeeds if, the next time a download crawls, the logs already hold the affected connections, their kernel statistics, a packet capture and a verdict naming the likely fault location.

### Goals

1. **Detect** per-connection degradation (stall, crawl, loss, reset, failed connect) that ICMP and single-stream speed tests miss.
2. **Attribute** each event to a target, CDN, ASN, edge IP, IP family, direction (download or upload) and time of day.
3. **Localize** the fault to a segment of the path (host, firewall, ISP gateway, ISP access, ISP-to-CDN interconnect, CDN edge), with a stated confidence.
4. **Capture evidence during the episode**: per-connection TCP statistics over time, a packet capture and a path trace, bundled for export.
5. **Run continuously** with bounded bandwidth, CPU and storage, and expose Prometheus metrics.
6. **Produce an ISP-ready report** that a support engineer cannot dismiss as a customer-router problem.

### Non-goals

- Simple up/down and latency monitoring: blackbox\_exporter and the firewall's gateway monitor already do it.
- Continuous full packet capture: capture is triggered and limited to probe traffic.
- Precise link-capacity measurement: iperf3, flent and the ISP's own tests cover it.
- macOS and Windows parity in v1: their per-connection TCP statistics are far thinner than Linux's.
- Probing at rates that look like an attack (SYN floods, high-rate ICMP to third parties).

## Failure pattern catalog

stallhound must recognise 13 patterns, each by a signature it can measure. Patterns 1 and 2 are the motivating incident; the rest are common on home multi-gig setups and must not be confused with them.

| # | Pattern | What the user sees | Measurable signature | Typical causes |
| --- | --- | --- | --- | --- |
| 1 | Per-connection path fault | One of several parallel downloads crawls; a retry is fast | A minority of flows in a batch run under 10% of the batch median, with a high out-of-order ratio; siblings to the same edge are fine; ICMP clean | Faulty member of a link bundle or equal-cost path at the ISP or interconnect; per-flow hardware offload bug in the ISP gateway |
| 2 | Access line degradation | Intermittent stalls and loss to every destination, worsening over weeks | Loss on all targets including controls; 1472-byte ICMP loses more than 56-byte; gateway optics near or below threshold | Dirty or bent fiber, failing optic, weak receive light |
| 3 | Interconnect congestion | Slow to one CDN at peak hours | Loss and RTT inflation to one ASN only, clustered at the same hours daily; other CDNs and controls clean | Saturated peering link between ISP and CDN |
| 4 | Self-inflicted bufferbloat | Calls stutter and gateway monitor fails over during big downloads | RTT inflation of 50–500 ms and loss only while the WAN is near capacity | No queue management at the bottleneck (often a speed mismatch, such as 5 Gbps service into a 2.5GbE port) |
| 5 | Local shaper artefact | Throughput below expectation; occasional stuck flows | Out-of-order packets on all flows that disappear when the shaper is disabled | Limiter or shaper reordering packets (pfSense bug #11192) |
| 6 | CDN edge or origin slowness | Slow pulls from one service; nothing else affected | Sender idle: long gaps with no new data, no out-of-order packets, no loss; varies by edge IP; slow time to first byte | Cache miss and origin fill, overloaded edge, per-connection throttling |
| 7 | Server or application stall | apt "Waiting for headers"; request hangs | Connection established, zero bytes received, no loss signals | Server overload, broken HTTP pipelining, application bug |
| 8 | Path MTU black hole | Handshake works, small pages load, large transfers hang | Stall at the first full-size segment; often IPv6 only | ICMP "too big" messages blocked; tunnel or MSS misconfiguration |
| 9 | IPv6-only fault | Some tools hang, browsers seem fine | Failures only on IPv6 batches; IPv4 batches to the same target clean | Broken IPv6 routing, prefix delegation or firewall rules; browsers hide it by falling back to IPv4 |
| 10 | Upload-direction fault | Pushes and uploads slow or fail, downloads fine | High sender-side retransmission on uploads; downloads clean | Upstream optical or scheduling problem, upstream congestion |
| 11 | State flush | Every connection drops at once | All open flows reset within one second; matches a WAN failover or firewall reload | Gateway failover killing states, firewall restart |
| 12 | Connection-table or flood-protection limits | New connections fail under heavy use; open ones keep working | Connect timeouts rise with the rate of new connections; established flows healthy | ISP gateway session table, flood protection features on the gateway |
| 13 | Single-host fault | Only one machine affected | Errors on that host's interface counters; other probe hosts clean | NIC, driver, Wi-Fi, local MTU |

Two false positives must be suppressed. Anycast resolvers and CDNs rate-limit SYN and ICMP bursts, so high-rate probes report loss that does not exist. Saturating the link with the probe itself creates pattern 4, so heavy probes must record WAN load and be excluded from other verdicts while it is high.

## Probe types

The parallel HTTP probe is the core detector; the others give context and help separate the patterns. Defaults are per target and keep total traffic near 30 GB a day.

| Probe | What it does | Default schedule | What it contributes |
| --- | --- | --- | --- |
| `http_parallel` | Opens N connections (default 8) per target, each a Range request for the first 20 MiB, 15 s timeout; connections spread across all resolved edge IPs; separate IPv4 and IPv6 batches | Every 15 min, random jitter of up to 2 min | Per-connection throughput and kernel statistics; detects patterns 1, 2, 3, 5, 6, 8, 9 |
| `http_long` | One connection held for 60 s at a capped rate (default 200 Mbps) | Every 30 min | Catches episodes that begin mid-transfer, like the failed git push |
| `upload` | HTTP POST to an upload sink, or an iperf3 server where available | Every 30 min | Sender-side retransmission and congestion window for the upstream direction (pattern 10) |
| `ndt7` | M-Lab NDT download and upload test | Every 2 h | The server's own TCP statistics for a download, the sender view a local host cannot see |
| `icmp` | Echo at 56 and 1472 bytes, Don't Fragment set on the large size | 5 per s per target, continuous | Baseline loss and RTT; size-dependent loss (pattern 2); path MTU (pattern 8) |
| `tcp_connect` | Full TCP connect plus TLS handshake to host:port (e.g. github.com:22, ghcr.io:443) | 1 per 10 s per target | Handshake loss shows as connect times of 1 s or more (SYN retransmit); feeds pattern 12 |
| `dns` | Resolves every target through the system resolver and one fixed public resolver | Each probe run | Records CDN steering (the same name can point at Akamai today and CloudFront tomorrow) and resolver disagreement |
| `path` | TCP traceroute to one edge IP, 100 probes | On demand, from the evidence trigger | Which hop the loss starts at; only loss that persists to the final hop counts |
| `context` | Reads local interface counters; optional plugins read firewall gateway status and ISP-gateway optics | Every 60 s | WAN load (to discount pattern 4), failover events (pattern 11), optics trend (pattern 2), host errors (pattern 13) |

All probes record the local and remote address and port of every connection, so a stuck connection can be matched to firewall states and packet captures.

## Per-connection TCP instrumentation

Every probe connection is sampled with `getsockopt(TCP_INFO)` every 100 ms from dial to close, giving a time series per connection at negligible cost. This is the layer where the motivating incident was visible: the stuck connection's out-of-order count and frozen receive space identified it before any packet capture.

### Implementation

- Dial through a custom `net.Dialer` wrapped by the HTTP transport, keep the `*net.TCPConn`, and read the struct through `SyscallConn().Control` with `unix.GetsockoptTCPInfo`.
- If the `golang.org/x/sys` struct lags the running kernel, fall back to a raw getsockopt into a locally defined struct, and report fields the kernel lacks as absent, never zero.
- One sampler goroutine per connection, stopped at close; the final sample is taken just before close.

### Fields used

| Kernel fields | Direction | Use |
| --- | --- | --- |
| `bytes_received`, `last_data_recv` | Download | Goodput per interval; stall detection |
| `data_segs_in`, `rcv_ooopack` | Download | Out-of-order ratio, the receiver-side loss and reordering signal |
| `rcv_space`, `rcv_rtt`, `rcv_wnd` | Download | Whether the receive window grows or stays stuck |
| `rtt`, `rttvar`, `min_rtt` | Both | Queueing delay (RTT minus min RTT) versus a path change |
| `bytes_sent`, `bytes_retrans`, `total_retrans`, `lost`, `snd_cwnd`, `reord_seen`, `dsack_dups` | Upload | Sender-side loss, recovery and reordering |
| `pmtu`, `snd_mss`, `rcv_mss`, `advmss` | Both | MTU and MSS anomalies, such as GitHub's unusual 1344-byte segments |
| `state`, `ca_state`, `retransmits`, `backoff` | Both | Timeout and backoff episodes, such as the 12.9 s gaps |

For downloads the local host sees only the receiver side; the sender's retransmissions and congestion window come from `ndt7` or the WAN packet capture.

### Derived per-connection metrics

- Time to connect, TLS handshake and first byte.
- Goodput: mean, median of 100 ms intervals, and minimum over any 1 s window.
- Stalls: count and longest interval in which `bytes_received` did not grow while the transfer was incomplete.
- Out-of-order ratio: `rcv_ooopack / data_segs_in`.
- Window stuck: `rcv_space` unchanged for 2 s or more while data still arrives.
- Queueing delay: `rtt - min_rtt`, 95th percentile.
- Upload loss ratio: `bytes_retrans / bytes_sent`.

### Connection classes

Thresholds are relative to the batch median because absolute rates vary by target and time.

| Class | Rule (first match wins) |
| --- | --- |
| `failed` | Connect or TLS error, or no first byte within the timeout |
| `reset` | Connection reset or aborted mid-transfer |
| `stalled` | Longest stall of 2 s or more |
| `crawl` | Goodput under 10% of the batch median |
| `lossy` | Out-of-order ratio over 2% (download) or upload loss ratio over 1%, at any speed |
| `slow` | Goodput under 50% of the batch median |
| `ok` | None of the above |

Each batch also reports its median, its spread (coefficient of variation) and the share of connections in each class. The motivating stuck connection would classify as `stalled` (gaps up to 12.9 s) and carry a 29% out-of-order ratio; every signal stays in the record whatever the class.

## Diagnosis engine

The engine turns connection classes into a verdict: which pattern, which path segment, and how confident. It works by comparison. A fault confined to one CDN, one edge IP, one IP family or one direction rules out everything that CDN shares with the clean controls.

&#91;embedded content: fault localization · 6 path segments\]

Read top to bottom, a packet travels outward from the probe host; each segment lists the evidence that implicates it (pattern numbers in brackets) and the test that clears it.

### Inputs and grouping

The engine runs after every batch and over rolling 1 h and 24 h windows. It groups connection classes by target, CDN, ASN, edge IP, IP family, direction, probe host and hour of day, and joins them with ICMP, connect, context and capture results for the same window. An **episode** opens when a group's share of `stalled`, `crawl`, `lossy` or `failed` connections exceeds 10% over at least two consecutive batches, and closes after two clean batches.

### Rules

| Evidence | Verdict | Fault segment | Confidence |
| --- | --- | --- | --- |
| Bad connections on one CDN only, controls clean, high out-of-order ratio on the bad ones, ICMP clean | Pattern 1, per-connection path fault | ISP network or ISP-to-CDN interconnect | Medium; **high** when the WAN capture shows the loss arriving at the firewall |
| Bad connections on all targets including controls; large ICMP loses more than small; optics low | Pattern 2, access line degradation | ISP gateway, fiber or access network | High with optics below threshold, else medium |
| Bad connections and RTT inflation on one ASN, repeating at the same hours on 3 or more days | Pattern 3, interconnect congestion | ISP-to-CDN interconnect | Medium to high |
| Loss and RTT inflation only while WAN load is over 80% of capacity | Pattern 4, bufferbloat | Local bottleneck (firewall or the link to the ISP gateway) | High |
| Out-of-order packets on all targets that stop when the shaper is disabled (operator-confirmed toggle) | Pattern 5, shaper artefact | Firewall | High |
| Stalls with no out-of-order packets or retransmissions, sender idle, confined to some edge IPs | Pattern 6, edge or origin slowness | CDN | Medium |
| Zero bytes after the request on an established connection | Pattern 7, server stall | Server | Medium |
| Stall at the first full-size segment; large DF ICMP fails | Pattern 8, path MTU black hole | Path, often a firewall dropping ICMP | High |
| Failures only in IPv6 batches | Pattern 9, IPv6 fault | Local IPv6 setup or ISP IPv6 | High |
| Upload loss ratio over 1% with clean downloads | Pattern 10, upload fault | ISP upstream or access line | Medium |
| All open connections reset within 1 s, coinciding with a failover or reload | Pattern 11, state flush | Firewall | High |
| Connect timeouts that rise with connection rate while established flows stay healthy | Pattern 12, connection-table or flood limits | ISP gateway or firewall | Medium |
| One probe host bad, another host on the same LAN clean | Pattern 13, host fault | That host | High |

### Follow-up tests

When a rule fires, the engine schedules targeted re-tests within the same episode to raise or lower confidence:

1. **Edge pinning:** repeat the batch pinned to the affected edge IP, then to the other edge IPs of the same CDN.
2. **Fixed source port:** repeat one connection several times from the same local port. A per-connection path fault follows the port; a line fault does not.
3. **Family swap:** repeat over the other IP family.
4. **Alternate path (optional):** repeat from a second source address that the firewall routes through the backup WAN. Clean results there exonerate the host, the LAN and the targets, and leave only the primary ISP.
5. **WAN capture (optional):** capture the affected flow on the firewall's WAN interface. Loss already present there places the fault upstream of the firewall, which is how the motivating incident was located.

## Evidence capture

Evidence is captured automatically while an episode is happening, because the fault is usually gone by the time anyone investigates. Each capture produces one self-contained bundle.

### Triggers

- Any connection classified `stalled`, `crawl`, `lossy` or `reset`, at most once per target per 10 min.
- An episode opening (see Diagnosis engine).
- A manual request: `stallhound capture --target <name>`.

### Actions

1. **Local packet capture.** A rolling AF\_PACKET ring holds the last 60 s of probe traffic only (BPF filter on the probe's own connections, 128-byte snap length, 64 MiB cap). On trigger it writes that flow's packets, plus 30 s more, to a pcap.
2. **TCP statistics series.** The full 100 ms `TCP_INFO` series of the affected connection and of two healthy siblings from the same batch, for comparison.
3. **Path trace.** A 100-probe TCP traceroute to the affected edge IP, and one to a control target.
4. **Re-tests.** The follow-up tests from the Diagnosis engine.
5. **WAN capture (optional plugin).** Over SSH to the firewall, `timeout 30 tcpdump -i <wan> -s 128 -w - host <edge ip>`, streamed back. The tool compares losses in the WAN capture against the local capture and records where they first appear.
6. **Context snapshot.** Interface counters, firewall gateway status and the last hour of ISP-gateway optics readings where available.

### Bundle format

One directory per capture, named by timestamp and target, optionally zipped:

| File | Contents |
| --- | --- |
| `manifest.json` | Trigger, verdict and confidence at capture time, tool version, host, targets, addresses and ports |
| `flow.pcap`, `wan.pcap` | Local and (optional) WAN captures |
| `tcpinfo.jsonl` | Statistics series for the affected and sibling connections |
| `trace.txt` | Path traces |
| `retests.jsonl` | Follow-up test results |
| `context.json` | Counters, gateway status, optics |
| `summary.md` | A plain-language summary with the key numbers, ready to paste into an ISP ticket |

Bundles are kept for 30 days or up to 2 GiB, oldest deleted first. Captures contain only probe traffic, never other household traffic.

## Targets and configuration

Targets are grouped by CDN so that every verdict can compare a suspect CDN against the others and against non-CDN controls. Each group needs at least one stable object of 20 MiB or more that supports Range requests.

| Group | Example target | Why it is there |
| --- | --- | --- |
| Fastly | A layer blob of a public ghcr.io image (anonymous token, redirect to the CDN); a large file on deb.debian.org | Where the motivating stalls happened |
| Cloudflare | `speed.cloudflare.com/__down?bytes=20971520` | A second large CDN, also the ICMP baseline (1.1.1.1) |
| CloudFront | Stable public object to be chosen | Game and software downloads (PlayStation downloads resolved to CloudFront during the incident) |
| Akamai | Stable public object to be chosen | Game and OS update downloads |
| Controls | Leaseweb Dallas and Clouvider Dallas test files; Hetzner Ashburn | Non-CDN servers on different networks |
| Service endpoints | `github.com:22`, `ghcr.io:443` for `tcp_connect` | Services the user depends on directly |

### Configuration file

YAML, with defaults for everything except targets. An abridged example:

```yaml
host_label: pam
budget:
  daily_bytes: 30GiB          # probes pause when reached
  quiet_hours: "19:00-22:00"  # optional: skip heavy probes
sampling:
  tcp_info_interval: 100ms
classify:
  crawl_fraction: 0.10
  slow_fraction: 0.50
  stall_seconds: 2
  ooo_ratio: 0.02
  upload_retrans_ratio: 0.01
targets:
  - name: ghcr-blob
    group: fastly
    kind: http_parallel
    url: https://ghcr.io/v2/cloudnative-pg/postgresql/blobs/sha256:20f7c8bc...
    auth: ghcr_anonymous
    flows: 8
    range: 20MiB
    families: [ipv4, ipv6]
    every: 15m
  - name: leaseweb-dal
    group: control
    kind: http_parallel
    url: http://speedtest.dal13.us.leaseweb.net/1000mb.bin
    flows: 8
    range: 20MiB
    every: 15m
  - name: github-ssh
    kind: tcp_connect
    addr: github.com:22
    every: 10s
plugins:
  wan_capture:
    ssh: admin@pfsense.lan
    interface: igc0
  alt_path:
    source_ip: 192.168.4.250   # routed out the backup WAN by a firewall rule
  optics:
    kind: bgw320_http         # scrape receive and transmit power
```

The agent validates every target at start-up (resolves, fetches 1 MiB, checks Range support) and refuses to run probes whose rate limits would break the false-positive rules in the Failure pattern catalog.

## Outputs

stallhound writes four outputs: a raw record per connection, Prometheus metrics for trends, a Grafana dashboard for investigation, and a report for the ISP.

### Connection records (JSONL)

One line per connection, rotated daily, kept 90 days:

```json
{"ts":"2026-12-11T21:31:08-06:00","host":"pam","probe":"http_parallel","batch":"b-7f3a","target":"ghcr-blob","group":"fastly","family":"ipv4","local":"192.168.4.8:47042","remote":"185.199.109.154:443","asn":54113,"class":"stalled","connect_ms":5.1,"tls_ms":12.4,"ttfb_ms":38,"bytes":514199,"goodput_mbps":0.17,"batch_median_mbps":742,"longest_stall_ms":12900,"ooo_ratio":0.29,"rcv_space_max":26518,"rtt_ms":4.0,"min_rtt_ms":2.66,"rcv_mss":1344,"evidence":"2026-12-11T213108_ghcr-blob"}
```

### Prometheus metrics

Served on `:9799/metrics`. Labels are bounded: edge IPs are limited to the 16 most recent per target.

| Metric | Type | Labels |
| --- | --- | --- |
| `stallhound_connections_total` | counter | target, group, family, direction, class |
| `stallhound_goodput_mbps` | histogram | target, group, family, direction |
| `stallhound_ooo_ratio` | histogram | target, group, family |
| `stallhound_stall_seconds` | histogram | target, group, family |
| `stallhound_upload_retrans_ratio` | histogram | target |
| `stallhound_connect_seconds`, `stallhound_ttfb_seconds` | histogram | target, family |
| `stallhound_edge_bad_connections_total` | counter | target, edge\_ip |
| `stallhound_icmp_loss_ratio`, `stallhound_icmp_rtt_seconds` | gauge, histogram | target, size |
| `stallhound_episode_active` | gauge | pattern, segment, group |
| `stallhound_wan_load_ratio`, `stallhound_optics_rx` | gauge | interface or device |
| `stallhound_budget_bytes_used` | gauge | none |

### Grafana dashboard

Shipped as JSON with these panels:

- Share of bad connections by CDN group over time, with the controls overlaid.
- Bad connections by edge IP: a table of the worst offenders.
- Out-of-order ratio heatmap by hour of day and day.
- Goodput spread per batch (median and minimum), by group.
- ICMP loss by size, next to optics receive power.
- Episodes as annotations, linked to their evidence bundles.

### ISP report

`stallhound report --since 7d` writes Markdown, optionally PDF. It leads with the finding in one sentence and its strongest numbers, then: an episode table (start, end, pattern, segment, share of bad connections); the control comparison showing the user's equipment is clean toward other networks; the WAN capture result; and optics readings. The report avoids firewall and CDN jargon an ISP agent could use to deflect, and states that the results reproduce on a device connected directly to the ISP gateway when the alternate-path or gateway-port tests confirm it.

## Implementation and deployment

stallhound is a single static Go binary for Linux, run on the host network so that its connections take exactly the path household traffic takes.

&#91;embedded content: stallhound architecture · probes to verdicts\]

Transfer connections are sampled every 100 ms and classified against their batch; the diagnosis engine combines those classes with reachability and context data, and triggers evidence capture when it finds a fault.

### Language and libraries

Go, because it handles many parallel multi-gigabit transfers in one process, reads `TCP_INFO` through a typed struct, and ships as one static binary.

| Concern | Library |
| --- | --- |
| Socket statistics | `golang.org/x/sys/unix` |
| HTTP transfers | standard `net/http` with a custom dialer |
| ICMP | `prometheus-community/pro-bing` |
| NDT tests | `m-lab/ndt7-client-go` |
| Packet capture | `gopacket` with its AF\_PACKET backend |
| Metrics | `prometheus/client_golang` |
| Configuration | `gopkg.in/yaml.v3` |

### Deployment

- **systemd service** on a Linux host (pam, or the N100 mini PC), with `CAP_NET_RAW` and `CAP_NET_ADMIN` and no other root rights.
- **Or a k3s Deployment** with `hostNetwork: true` and the same two capabilities, pinned to one node. Never on the pod overlay network: its encapsulation and NAT add variables the diagnosis cannot separate.
- Two probe hosts are recommended. Agreement between them rules out host faults (pattern 13).
- A recent Linux kernel (Debian 13 ships 6.12) for the full `TCP_INFO` field set; older kernels run with fields reported absent.

### Safety and resource budgets

| Resource | Default limit |
| --- | --- |
| Download traffic | 30 GiB a day; probes pause at the limit |
| ICMP | 5 packets a second per target |
| New TCP connections | 1 per 10 s per target for `tcp_connect`; batches of 8 for `http_parallel` |
| Concurrent heavy probes | 1 at a time, with random jitter between runs |
| CPU | Under 5% of one core when idle between batches |
| Disk | 2 GiB of evidence, 90 days of records |

Probes use only public test files and public image layers, identify themselves with a `stallhound/<version>` User-Agent, and back off for an hour from any target that returns 429 or 403.

## Milestones and acceptance

v0.1 alone replaces the shell probe with per-connection kernel evidence; each later milestone adds one capability and is accepted against the motivating incident.

| Milestone | Scope | Accepted when |
| --- | --- | --- |
| v0.1 | `http_parallel`, `TCP_INFO` sampler, classification, JSONL, `/metrics` | During a real episode, it records a stuck connection with its out-of-order ratio and stall length, and its siblings as `ok`; idle CPU under 5% |
| v0.2 | `icmp`, `tcp_connect`, `dns`, `upload`, `http_long`, `ndt7`, budgets | Upload loss and SYN-retransmit connect times appear in metrics; the daily budget stops probes at the limit |
| v0.3 | Diagnosis engine, episodes, follow-up tests | A replay of the motivating data yields pattern 1, segment "ISP network or interconnect", medium confidence |
| v0.4 | Evidence bundles, WAN capture plugin, alternate-path plugin | A bundle shows the loss arriving at the firewall's WAN port and raises confidence to high |
| v0.5 | Grafana dashboard, ISP report, optics plugin | The report states the finding in one sentence, with the episode table and the control comparison |

### Open questions

- [ ] Which stable public objects represent CloudFront and Akamai?
- [ ] What units does the BGW320 optics page use, and does it expose readings anywhere other than the web UI?
- [ ] Can the firewall route a dedicated source address out the backup WAN without affecting failover for everything else?
- [ ] Is 30 GiB a day acceptable, or should the default batch drop to 4 connections or 10 MiB?
- [ ] Should a limited macOS build exist for laptop spot checks, given its thinner statistics?
- [ ] Should anonymised results be shareable with other users on the same ISP, to show a problem is not one household's?

## Sources

- [pfSense bug #11192: limiters cause out-of-order packets](https://redmine.pfsense.org/issues/11192)
- [GitHub Community: very slow download speeds from GitHub](https://github.com/orgs/community/discussions/143212)
- [Per-connection slowness to GitHub's Fastly file servers (Oct 2026)](https://github.com/imsoumya18/offcard/issues/5)
- [Slow GHCR path measured on 2026-12-11](https://github.com/wangzitian0/infra2/issues/2400)
- [Intermittent slow transfers to GitHub's CDN on Xfinity](https://forums.xfinity.com/conversations/your-home-network/intermittent-severe-transfer-speed-issues-to-github-cdn/6967a3c570934d0091eb0932)
- [AT&T Fiber peering congestion to Cloudflare (Mar 2026)](https://community.cloudflare.com/t/at-t-fiber-peering-issue-south-east-us/903925)
- [PlayStation download delivery networks (Dec 2026)](https://traffix.ispx.co/events/71)
- [M-Lab NDT](https://www.measurementlab.net/tests/ndt/)
