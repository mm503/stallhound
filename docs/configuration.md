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
| `url` | `http_parallel`, `http_long`, `upload`, `http_short` | required | `http://` or `https://` |
| `auth` | `http_parallel`, `http_long` | none | `ghcr_anonymous`: fetch an anonymous pull token for a `https://ghcr.io/v2/<repo>/blobs/<digest>` URL |
| `flows` | `http_parallel`, `http_short` | `8`, `10` | Connections per batch, from 1 to 16 (`-n` overrides it for `http_parallel`) |
| `range` | `http_parallel` | `20MiB` | Bytes requested per connection (`--size` overrides it, and also rewrites a `bytes=` query parameter in the URL, as in cloudflare's `__down?bytes=N`, which ignores Range) |
| `timeout` | `http_parallel`, `upload`, `tcp_connect`, `http_short` | `15s`, `30s`, `5s`, `5s` | Per-connection deadline. Must be above zero |
| `requests` | `http_short` | `400` | Requests over each internet line, from 100 to 400 |
| `duration` | `http_long` | `60s` | How long the connection is held. Must be above zero |
| `rate_mbps` | `http_long` | `200` | Download rate cap. Must be above zero |
| `size` | `upload` | `20MiB` | Bytes posted (`--size` overrides it) |
| `addr` | `icmp`, `tcp_connect` | required | Host for `icmp`; `host:port` for `tcp_connect` |
| `rate` | `icmp`, `http_short` | `5`, `10` | Echoes per second, shared between the 56-byte and 1472-byte sizes; or requests per second on average, shared between the internet lines: with 10 `flows`, one batch a second. Above zero, at most 5 for `icmp` and 10 for `http_short` |
| `tls` | `tcp_connect` | on for port 443 | Force or skip the TLS handshake |

### Kinds

| Kind | In a check | What it does |
| --- | --- | --- |
| `http_parallel` | One batch per target and family, `--repeat` times | `flows` connections, each a Range request for the first `range` bytes, spread across the resolved edge IPs |
| `http_long` | With `--long` | One connection held for `duration` at `rate_mbps` |
| `upload` | After the downloads of each round, `--repeat` times, unless `--no-up` | HTTP POST of `size` bytes to a sink |
| `ndt7` | With `--ndt7` | M-Lab NDT download and upload. The run prints the speeds; the server's retransmission ratio is measured but not used in the verdict |
| `http_short` | With `--short` or when named, once, before the downloads | `requests` small requests, each on a new connection, in batches of `flows` at the same time. With the `alt_path` plugin, as many over the backup line, the batches taking turns. Counts the slow ones. The URL should be a small page; one that reports the public address a request came from in a line `ip=…`, as Cloudflare's `/cdn-cgi/trace` does, also shows which line was used |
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
| `http_short` target | `rate` above 10 per second, more than 16 `flows`, or more than 400 requests |
| `--every` | below 15 s between repeats of one target |

Each `tcp_connect` target connects once per family per run. `http_short` is the
one kind that connects to a server many times, which is why it runs only with
`--short` or when named.
Each of its requests uses its own local port, so `capture.port_range` must have
as many ports as it makes requests: 800 by default with two lines.

## `plugins`

All optional. Each depends on something outside this computer. Only `alt_path`
has been checked against real hardware, and only for
[short requests](#short-requests-over-both-lines).

| Plugin | Keys | What it adds |
| --- | --- | --- |
| `wan_capture` | `ssh` (e.g. `admin@pfsense.lan`), `interface` (the router's WAN interface), `seconds` (default 30, at least 1) | Runs `tcpdump` on the router over SSH during a follow-up and records where loss first appears. It is used only together with the packet capture on this computer (run with `sudo`), which is what tells the test's own connections from other devices' |
| `gateway` | `ssh`, `command` (default `pfSsh.php playback gatewaystatus`) | Reads gateway status before and after the run; a change is treated as a failover |
| `alt_path` | One of `addresses` and `source_ip` | A second internet line, for the backup-line re-test and `--short`. See [A second internet line](#a-second-internet-line) |
| `optics` | `kind` (default `bgw320_http`; accepted but not used yet), `url`, `rx_pattern`, `tx_pattern`, `low_threshold` (default 0.5) | Reads optical receive power from the ISP gateway's status page once, at the start of the run |

The SSH plugins run `ssh -o BatchMode=yes`, so you need a key the router
accepts and its host key in `known_hosts`. A plugin that fails is listed as
skipped, with the reason.

The optics defaults target an AT&T BGW320 at
`http://192.168.1.254/cgi-bin/broadbandstatistics.ha`. The page
layout and its units are not verified; each pattern is a regular expression
whose first capture group is the number, and you may need to adjust it.

### A second internet line

`alt_path` tells stallhound how to send a test over your backup line. The
router does the sending; stallhound does not change its settings. Set one of:

- `addresses`: server addresses that the router sends out the backup line. This
  computer needs no change.
- `source_ip`: a second address of this computer that the router sends out it.

```yaml
plugins:
  alt_path:
    addresses:
      speed.cloudflare.com: 172.67.70.1
      deb.debian.org: 151.101.194.132
```

Each key is the server name of a target's URL, after redirects. The address
must serve that name:

- For `speed.cloudflare.com`, `172.67.70.1` worked on 2026-12-23. Some other
  Cloudflare addresses answer HTTP 403.
- For `deb.debian.org`, use one of the name's own addresses
  (`dig +short deb.debian.org`). Other addresses of its content network fail
  the certificate check.

Before the tests, stallhound asks each address that a planned test needs for one
byte, and lists the backup test under `Not run`, with the reason, when it does
not answer. No normal test uses a reserved address, whatever name it belongs
to. A target whose own address is reserved is refused.

On pfSense, for each address:

1. Under **System > Routing > Static Routes**, add the address with a `/32`
   mask, and choose the backup line's gateway.
2. If the firewall rule that lets your computer out names a gateway or a
   gateway group, that rule wins over the static route. Add a rule above it for
   the same address that names the backup gateway.

**Every device on your network then reaches these addresses over the backup
line**, not only stallhound.

stallhound checks which line was used by asking a `/cdn-cgi/trace` page, over
both lines, which public address it sees. With `source_ip` it asks
Cloudflare's; with `addresses` it asks the target server's own. `--short` also
compares the addresses that its own replies report.

| What it sees | What happens |
| --- | --- |
| Two addresses | The backup result counts |
| The same address | The backup result is dropped, with the reason under `Not run`: the route is missing, or the router has switched to the backup line |
| No answer, or no address translation on your router | The result is shown, marked as not shown to use the other line, and changes nothing |

It compares the addresses in memory and never prints or logs them. With
`addresses`, each server has to have that page itself. `deb.debian.org` does
not, so its backup re-tests are always shown and never counted.

The comparison has one blind spot. If your provider gives one line several
public addresses and picks one by destination, one line can look like two when
you use `addresses`. To check, remove the static route (and the firewall rule,
if you added one) for a moment and run it again: the backup result should be
dropped as the same line. If it still counts, this blind spot applies to your
line.

#### Short requests over both lines

`stallhound --short` asks `https://1.1.1.1/cdn-cgi/trace`, which goes out
whichever line the router has active. With `source_ip`, it also tests the backup
line. With `addresses`, add a target whose server has one address for each line.
`www.cloudflare.com` has two, `104.16.123.96` and `104.16.124.96`:

```yaml
targets:
  - name: cloudflare-www
    group: cloudflare
    kind: http_short
    url: https://www.cloudflare.com/cdn-cgi/trace
    families: [ipv4]
plugins:
  alt_path:
    addresses:
      www.cloudflare.com: 104.16.124.96
```

Send `104.16.124.96` out the backup line on the router, as above. The main
line's requests then use the other address, `104.16.123.96`. Add a route for that
one too if the test should stay on the same line when the router switches over.
"Main line" in the result then means the line that address uses, even while the
router has the other one active.

`stallhound --no-controls cloudflare-www` tests both lines in about 80 seconds,
taking turns every second. With `--short` it runs the `1.1.1.1` check as well.

This was tried on 2026-12-24 with two real lines behind pfSense, one of which
delayed a few percent of small requests. stallhound found 5 slow requests of 400
on that line and none on the other, and named the main line with medium
confidence. The backup-line re-test of a bad download has not been tried with a
real router yet.

## Keys that are refused

These belonged to the old background agent. stallhound rejects them with
"is a setting of the old background agent; remove it":

| Where | Keys |
| --- | --- |
| top level | `host_label`, `listen`, `data_dir`, `budget`, `retention`, `peers` |
| `capture` | `enabled`, `window`, `tail`, `max_bytes`, `zip` |
| `context` | `every` |
| each target | `every`, `jitter` |
