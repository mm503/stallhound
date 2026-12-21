# Configuration

stallhound needs no configuration: the built-in targets are compiled in. A
config file lets you add targets, replace built-in ones, tune the
thresholds and turn on plugins. [`config.example.yaml`](../config.example.yaml)
is a working starting point.

## The file

stallhound reads one file:

- the one named by `--config FILE`; a missing file is an error; otherwise
- `$XDG_CONFIG_HOME/stallhound/config.yaml` when `XDG_CONFIG_HOME` is set;
- otherwise `~/.config/stallhound/config.yaml`.

It is the same on Linux and macOS. If the default file does not exist, the
built-in targets are used and nothing is wrong. Under `sudo`, stallhound
ignores `XDG_CONFIG_HOME` and uses `~/.config` in the home directory of the
user who ran `sudo` (`SUDO_USER`), so `sudo stallhound` reads the same file
as `stallhound` run without `XDG_CONFIG_HOME`. `stallhound targets` and the
final screen show which file was used.

Everything has a default. Unknown keys are rejected, so a typo fails at
start-up instead of being ignored. Keys of the old background agent are
rejected by name (see the end of this page).

Sizes accept `KiB`, `MiB`, `GiB` (and `KB`, `MB`, `GB`). Durations use Go
syntax (`100ms`, `15m`, `2h`) plus `d` for days; a bare number is seconds.

## Top level

| Key | Default | Meaning |
| --- | --- | --- |
| `builtin_targets` | `true` | `false` turns the built-in targets off, so only the targets in the file run. A target in the file with the name of a built-in one replaces it |
| `ipv6` | `true` | `false` drops IPv6 from every target's `families` and keeps the M-Lab test connections on IPv4. A target whose `families` lists only `ipv6` is then rejected. With `true`, a family the computer has no route for is still skipped, and the run says so |
| `asn_lookup` | `cymru` | `cymru` looks up each edge IP's ASN through Team Cymru's DNS service (only edge IPs are sent); `off` disables it |

## `sampling`

| Key | Default | Meaning |
| --- | --- | --- |
| `tcp_info_interval` | `100ms` | How often each connection's kernel TCP statistics are read. Must be above zero |

## `classify`

| Key | Default | Meaning |
| --- | --- | --- |
| `stall_seconds` | `2` | A longest stall at or above this makes a connection `stalled` |
| `crawl_fraction` | `0.10` | Goodput below this share of the batch median is `crawl` |
| `ooo_ratio` | `0.02` | An out-of-order ratio above this is `lossy`, on a connection it held back (see [Diagnosis](diagnosis.md#loss-that-held-a-connection-back)) |
| `upload_retrans_ratio` | `0.01` | An upload loss ratio above this is `lossy`, on an upload it held back |
| `slow_fraction` | `0.50` | Goodput below this share of the batch median is `slow` |

## `capture`

| Key | Default | Meaning |
| --- | --- | --- |
| `interface` | the default-route interface | Interface to capture on |
| `port_range` | `47000-47999` | Local source ports reserved for probe connections. At least 64 ports, inside 1024-65535. Keep other software off this range |
| `snap_len` | `128` | Bytes kept per packet, from 96 to 65535 |

The packet ring is held in memory and sized for one run, so its window and
size are not settings.

## `context`

| Key | Default | Meaning |
| --- | --- | --- |
| `interface` | the default-route interface | Interface the link type is read from |
| `wan_capacity_mbps` | estimated from the run's downloads | Your real bottleneck, in Mbps. A batch whose flows together fill it has its own congestion loss discounted (see [Diagnosis](diagnosis.md#a-batch-that-fills-the-wan-by-itself)) |

Set `wan_capacity_mbps` to your line's speed, for example 2000 for a 2 Gbps
line. Without it, each target is compared with the fastest download another
target reached in the same run, which works only when the run has more than
one target, and uploads are not compared at all.

## `dns`

| Key | Default | Meaning |
| --- | --- | --- |
| `public_resolver` | `1.1.1.1:53` | The fixed public resolver compared against the system resolver |

## `targets`

Every target needs a unique `name` and a `kind`. `group` names the content
network or provider it belongs to; the group `control` is special: it marks
independent test servers on other networks, and verdicts compare suspect
groups against it. `stallhound targets` lists what will run and where each
target came from.

| Key | Applies to | Default | Meaning |
| --- | --- | --- | --- |
| `name` | all | required | Unique name |
| `kind` | all | required | One of the kinds below |
| `group` | all | `ungrouped` (`service` for `tcp_connect`, `mlab` for `ndt7`) | Content network or provider group |
| `families` | all but `ndt7` | `[ipv4, ipv6]`, or `[ipv4]` with `ipv6: false` | IP families to probe, as separate batches |
| `url` | `http_parallel`, `http_long`, `upload` | required | `http://` or `https://` |
| `auth` | `http_parallel`, `http_long` | none | `ghcr_anonymous`: fetch an anonymous pull token for a `https://ghcr.io/v2/<repo>/blobs/<digest>` URL |
| `flows` | `http_parallel` | `8` | Connections per batch, from 1 to 16 (`-n` overrides it) |
| `range` | `http_parallel` | `20MiB` | Bytes requested per connection (`--size` overrides it, and also rewrites a `bytes=` query parameter in the URL, as in cloudflare's `__down?bytes=N`, which ignores Range) |
| `timeout` | `http_parallel`, `upload`, `tcp_connect` | `15s`, `30s`, `5s` | Per-connection deadline. Must be above zero |
| `duration` | `http_long` | `60s` | How long the connection is held. Must be above zero |
| `rate_mbps` | `http_long` | `200` | Download rate cap. Must be above zero |
| `size` | `upload` | `20MiB` | Bytes posted (`--size` overrides it) |
| `addr` | `icmp`, `tcp_connect` | required | Host for `icmp`; `host:port` for `tcp_connect` |
| `rate` | `icmp` | `5` | Echoes per second, shared between the 56-byte and 1472-byte sizes. Above zero, at most 5 |
| `tls` | `tcp_connect` | on for port 443 | Force or skip the TLS handshake |

### Kinds

| Kind | In a check | What it does |
| --- | --- | --- |
| `http_parallel` | One batch per target and family, `--repeat` times | `flows` connections, each a Range request for the first `range` bytes, spread across the resolved edge IPs |
| `http_long` | With `--long` | One connection held for `duration` at `rate_mbps` |
| `upload` | After the downloads of each round, `--repeat` times, unless `--no-up` | HTTP POST of `size` bytes to a sink |
| `ndt7` | With `--ndt7` | M-Lab NDT download and upload. The run prints the speeds; the server's retransmission ratio is measured but not used in the verdict |
| `icmp` | Before and during the batches of its `group` | Echo at 56 and 1472 bytes (1452 over IPv6), Don't Fragment set on the large size. Gives the idle baseline, then the latency and loss under load |
| `tcp_connect` | Once per family, alongside the first download batch | Full TCP connect, plus TLS where applicable |

Download targets must be a stable object of at least `range` bytes that
honours Range requests. An object that ignores Range is accepted only when
its URL bounds it to about `range` bytes, as
`speed.cloudflare.com/__down?bytes=20971520` does.

Redirects and tokens are resolved once per batch, before the measured
connections open, so each flow is a single connection to the content
network's edge.

### Naming targets on the command line

`stallhound NAME` runs a configured or built-in target by name, and
`stallhound URL` makes an ad-hoc `http_parallel` target in group `adhoc`.
When you name targets, stallhound adds one control target so the verdict
has a comparison (`--no-controls` turns that off) and the ping targets for
the latency baseline.

### Rate limits

Anycast resolvers and CDNs rate-limit SYN and ICMP bursts, and a probe that
trips those limits reports loss that does not exist. stallhound refuses a
target or option that breaks them:

| What | Limit |
| --- | --- |
| `icmp` target | `rate` above 5 per second |
| `http_parallel` target, or `-n` | more than 16 flows per batch |
| `--every` | below 15 s between repeats of one target |

Each `tcp_connect` target connects once per family per run.

## `plugins`

All optional. Each depends on something outside this computer, and none has
been checked against real hardware.

| Plugin | Keys | What it adds |
| --- | --- | --- |
| `wan_capture` | `ssh` (e.g. `admin@pfsense.lan`), `interface` (the router's WAN interface), `seconds` (default 30, at least 1) | Runs `tcpdump` on the router over SSH during a follow-up and records where loss first appears. It is used only together with the packet capture on this computer (run with `sudo`), which is what tells the test's own connections from other devices' |
| `gateway` | `ssh`, `command` (default `pfSsh.php playback gatewaystatus`) | Reads gateway status before and after the run; a change is treated as a failover |
| `alt_path` | `source_ip` | A second address on this computer that the router routes out the backup WAN; used by the backup-WAN re-test |
| `optics` | `kind` (default `bgw320_http`; accepted but not used yet), `url`, `rx_pattern`, `tx_pattern`, `low_threshold` (default 0.5) | Reads optical receive power from the ISP gateway's status page once, at the start of the run |

The SSH plugins run `ssh -o BatchMode=yes`, so you need a key the router
accepts and its host key in `known_hosts`. A plugin that fails is listed as
skipped, with the reason.

The optics defaults target an AT&T BGW320 at
`http://192.168.1.254/cgi-bin/broadbandstatistics.ha`. The page
layout and its units are not verified; each pattern is a regular expression
whose first capture group is the number, and you may need to adjust it.

## Keys that are refused

These belonged to the old background agent. stallhound rejects them with
"is a setting of the old background agent; remove it":

| Where | Keys |
| --- | --- |
| top level | `host_label`, `listen`, `data_dir`, `budget`, `retention`, `peers` |
| `capture` | `enabled`, `window`, `tail`, `max_bytes`, `zip` |
| `context` | `every` |
| each target | `every`, `jitter` |
