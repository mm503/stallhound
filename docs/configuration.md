# Configuration

One YAML file; `deploy/config.example.yaml` is a working starting point.
Everything has a default except `targets`. Unknown keys are rejected, so a
typo fails at start-up instead of being ignored.

Sizes accept `KiB`, `MiB`, `GiB` (and `KB`, `MB`, `GB`). Durations use Go
syntax (`100ms`, `15m`, `2h`) plus `d` for days; a bare number is seconds.

## Top level

| Key | Default | Meaning |
| --- | --- | --- |
| `host_label` | the hostname | Name of this probe host in records and reports |
| `listen` | `:9799` | Address for metrics and the HTTP endpoints |
| `data_dir` | `/var/lib/stallhound` | Where records, evidence and state are written |
| `ipv6` | `true` | `false` drops IPv6 from every target's `families` and keeps the M-Lab test connections on IPv4. A target whose `families` lists only `ipv6` is then rejected. With `true`, a family the host has no route for is still skipped at start-up |
| `asn_lookup` | `cymru` | `cymru` looks up each edge IP's ASN through Team Cymru's DNS service (only edge IPs are sent); `off` disables it |
| `peers` | none | Base URLs of other stallhound hosts on the LAN, e.g. `http://n100.lan:9799` |

## `budget`

| Key | Default | Meaning |
| --- | --- | --- |
| `daily_bytes` | `30GiB` | Transfer probes pause for the rest of the day when this is reached |
| `quiet_hours` | none | `"HH:MM-HH:MM"` local time; transfer probes are skipped inside it. May span midnight |

## `sampling`

| Key | Default | Meaning |
| --- | --- | --- |
| `tcp_info_interval` | `100ms` | How often each connection's `TCP_INFO` is read |

## `classify`

| Key | Default | Meaning |
| --- | --- | --- |
| `stall_seconds` | `2` | A longest stall at or above this makes a connection `stalled` |
| `crawl_fraction` | `0.10` | Goodput below this share of the batch median is `crawl` |
| `ooo_ratio` | `0.02` | An out-of-order ratio above this is `lossy` |
| `upload_retrans_ratio` | `0.01` | An upload loss ratio above this is `lossy` |
| `slow_fraction` | `0.50` | Goodput below this share of the batch median is `slow` |

## `capture`

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Run the rolling packet capture |
| `interface` | the default-route interface | Interface to capture on |
| `port_range` | `47000-47999` | Local source ports reserved for probe connections. At least 64 ports, inside 1024-65535. Keep other software off this range |
| `window` | `60s` | How much history the ring keeps |
| `tail` | `30s` | How long a dump keeps collecting after its trigger |
| `max_bytes` | `64MiB` | Memory cap of the ring |
| `snap_len` | `128` | Bytes kept per packet |
| `zip` | `false` | Zip each finished bundle and remove its directory |

## `context`

| Key | Default | Meaning |
| --- | --- | --- |
| `interface` | the default-route interface | Interface whose counters are read |
| `wan_capacity_mbps` | that interface's link speed | Capacity used for the WAN load ratio and for a batch's self-load |
| `every` | `60s` | Sampling interval |

The WAN load ratio comes from this host's own interface counters. It is a
fair proxy when the host is the main traffic source and a weak one otherwise;
set `wan_capacity_mbps` to the real bottleneck (for example 2500 for a
2.5GbE WAN port).

Set it even when this host is not the main traffic source. A batch whose
flows together fill this capacity has its own congestion loss discounted
(see [Diagnosis](diagnosis.md#a-batch-that-fills-the-wan-by-itself)). With the
link-speed default, that only works when the host's link is the bottleneck,
and the agent logs a warning at start-up.

## `dns` and `retention`

| Key | Default | Meaning |
| --- | --- | --- |
| `dns.public_resolver` | `1.1.1.1:53` | The fixed public resolver compared against the system resolver |
| `retention.records_days` | `90` | Days of JSONL records kept |
| `retention.evidence_days` | `30` | Days of evidence bundles kept |
| `retention.evidence_bytes` | `2GiB` | Size cap of the evidence directory |

## `targets`

Every target needs a unique `name` and a `kind`. `group` names the CDN or
network it belongs to; the group `control` is special: it marks non-CDN
servers on other networks, and verdicts compare suspect groups against it.
Configure at least one control target and, ideally, two.

| Key | Applies to | Default | Meaning |
| --- | --- | --- | --- |
| `name` | all | required | Unique name |
| `kind` | all | required | One of the kinds below |
| `group` | all | `ungrouped` (`service` for `tcp_connect`, `mlab` for `ndt7`) | CDN or network group |
| `families` | all but `ndt7` | `[ipv4, ipv6]`, or `[ipv4]` with `ipv6: false` | IP families to probe, as separate batches |
| `every` | all but `icmp` | per kind | Interval between runs |
| `jitter` | transfer probes | per kind | Random extra delay added to each interval |
| `url` | `http_parallel`, `http_long`, `upload` | required | `http://` or `https://` |
| `auth` | `http_parallel`, `http_long` | none | `ghcr_anonymous`: fetch an anonymous pull token for a `https://ghcr.io/v2/<repo>/blobs/<digest>` URL |
| `flows` | `http_parallel` | `8` | Connections per batch |
| `range` | `http_parallel` | `20MiB` | Bytes requested per connection |
| `timeout` | `http_parallel`, `upload`, `tcp_connect` | `15s`, `30s`, `5s` | Per-connection deadline |
| `duration` | `http_long` | `60s` | How long the connection is held |
| `rate_mbps` | `http_long` | `200` | Download rate cap |
| `size` | `upload` | `20MiB` | Bytes posted |
| `addr` | `icmp`, `tcp_connect` | required | Host for `icmp`; `host:port` for `tcp_connect` |
| `rate` | `icmp` | `5` | Echoes per second, shared between the 56-byte and 1472-byte sizes |
| `tls` | `tcp_connect` | on for port 443 | Force or skip the TLS handshake |

### Kinds

| Kind | Default schedule | What it does |
| --- | --- | --- |
| `http_parallel` | every 15 min, up to 2 min jitter | `flows` connections, each a Range request for the first `range` bytes, spread across the resolved edge IPs |
| `http_long` | every 30 min, up to 2 min jitter | One connection held for `duration` at `rate_mbps` |
| `upload` | every 30 min, up to 2 min jitter | HTTP POST of `size` bytes to a sink |
| `ndt7` | every 2 h, up to 5 min jitter | M-Lab NDT download and upload; records the server's own retransmission ratio |
| `icmp` | continuous, 30 s windows | Echo at 56 and 1472 bytes (1452 over IPv6), Don't Fragment set on the large size |
| `tcp_connect` | every 10 s | Full TCP connect, plus TLS where applicable, alternating families |

Download targets must be a stable object of at least `range` bytes that
honours Range requests. An object that ignores Range is accepted only when
its URL bounds it to about `range` bytes, as
`speed.cloudflare.com/__down?bytes=20971520` does.

Redirects and tokens are resolved once per batch, before the measured
connections open, so each flow is a single connection to the CDN edge.

### Rate limits

Anycast resolvers and CDNs rate-limit SYN and ICMP bursts, and a probe that
trips those limits reports loss that does not exist. The agent refuses a
target whose schedule exceeds:

| Kind | Limit |
| --- | --- |
| `icmp` | `rate` above 5 per second |
| `tcp_connect` | `every` below 10 s |
| `http_parallel` | `flows` above 16, or `every` below 5 min |
| `http_long`, `upload` | `every` below 5 min |
| `ndt7` | `every` below 30 min |

## `plugins`

All optional. Each depends on something outside the probe host.

| Plugin | Keys | What it adds |
| --- | --- | --- |
| `wan_capture` | `ssh` (e.g. `admin@pfsense.lan`), `interface` (the firewall's WAN interface), `seconds` (default 30) | Runs `tcpdump` on the firewall over SSH during a capture, writes `wan.pcap`, and records where loss first appears |
| `gateway` | `ssh`, `command` (default `pfSsh.php playback gatewaystatus`) | Reads gateway status every `context.every`; a status change is recorded as a `failover` event |
| `alt_path` | `source_ip` | A second address on this host that the firewall routes out the backup WAN; used by the alternate-path re-test |
| `optics` | `kind` (default `bgw320_http`; accepted but not used yet), `url`, `rx_pattern`, `tx_pattern`, `low_threshold` (default 0.5) | Scrapes optical receive and transmit power from the ISP gateway's status page every 5 context readings |

The SSH plugins run `ssh -o BatchMode=yes`, so the service user needs a key
the firewall accepts and the firewall's host key in `known_hosts`.

The optics defaults target an AT&T BGW320 at
`http://192.168.1.254/cgi-bin/broadbandstatistics.ha`. The page
layout and its units are not verified; each pattern is a regular expression
whose first capture group is the number, and you may need to adjust it.
