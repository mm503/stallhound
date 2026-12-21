# stallhound

stallhound finds intermittent per-connection transfer faults on your
internet connection: the kind where one of several parallel downloads
crawls while the others finish, and a retry is fast. Ping and speed tests
miss these.

Run it when something feels wrong. It opens parallel transfers to several
content networks and to independent test servers, watches each
connection's TCP statistics live, re-tests anything that looks bad, and
tells you where the fault most likely is: your computer or LAN, your
router, your ISP, or one content network.

It runs on macOS and Linux, needs no configuration, and keeps nothing
between runs.

## Install

Download the binary for your system from the releases page, or build it:

```bash
make build      # ./stallhound, for this computer
make dist       # static binaries in dist/ for linux/amd64, linux/arm64,
                # darwin/arm64 and darwin/amd64
```

The macOS binaries are not signed or notarized. If you download one with a
browser, macOS may refuse to open it; remove the quarantine mark first, or
build from source:

```bash
xattr -d com.apple.quarantine stallhound
```

## Use

```bash
stallhound
```

Each batch draws one line per connection while it runs. The final screen
then shows each target's speed over IPv4 and IPv6, the bad connections, what
the re-tests found, and a verdict:

```text
DOWNLOAD         IPv4
debian-fastly    519 Mbps  1 of 8 bad (stalled)
cloudflare-down  594 Mbps  ok
leaseweb-dal     594 Mbps  ok

Bad connections
  debian-fastly  IPv4 #1  stalled: 0.2 Mbps, 29.4% out of order, stalled 12.9s

Re-tests of debian-fastly (151.101.2.132)
  same source port (50123)  3 of 4 bad

Verdict   Per-connection path fault (pattern 1)
Where     ISP network or ISP-to-CDN interconnect
How sure  medium
Affected  fastly: debian-fastly (1 of 8 bad)
Because   - 1 of 8 connections to fastly (debian-fastly) were stalled, crawling, lossy or failed
          ...
Next      stallhound check --repeat 10 debian-fastly
```

| Command | What it does |
| --- | --- |
| `stallhound` | Check against the built-in targets |
| `stallhound https://example.com/big.bin` | Check one URL, with an independent test server for comparison |
| `stallhound --repeat 10` | Ten batches per target, 30 s apart, for faults that come and go |
| `sudo stallhound --pcap fault.pcap` | Also capture and analyse the probe packets |
| `stallhound targets` | List the targets |

A default run moves about 2 GB. `--size 5MiB` and `-n 4` make it lighter.

Exit status: 0 when no fault was found, 1 when one was (even if Ctrl-C cut
the run short), 2 on an error or when no batch finished, and 130 when Ctrl-C
or a no at a question stopped the run before a fault was found. At a
terminal it asks before testing over Wi-Fi, and before going on without a
server that is refusing requests; `-y` skips the questions.

## What needs sudo

| Check | Without sudo | With sudo |
| --- | --- | --- |
| Transfers, TCP statistics, DNS | yes | yes |
| Ping (latency under load, large-packet loss) | macOS expected to work; Linux if `net.ipv4.ping_group_range` allows | yes |
| TCP traceroute | no | yes |
| Packet capture and `--pcap` | no (macOS: expected to work with Wireshark's ChmodBPF) | yes |

On Linux, a binary with `CAP_NET_RAW` (for example after
`setcap cap_net_raw+ep stallhound`) is expected to ping, trace and capture
without sudo.

Entries marked "expected" have not been checked on real hardware yet; see
"What it cannot see" in [docs/usage.md](docs/usage.md#what-it-cannot-see).

stallhound lists every check it skipped, and why, on the final screen.

## Releases

Releases are cut by [release-please](https://github.com/googleapis/release-please).
Write commit subjects as [conventional commits](https://www.conventionalcommits.org)
(`feat:`, `fix:`, ...); the release workflow keeps a release pull request open
on `main`, and merging it tags the version and attaches static Linux and macOS
binaries for amd64 and arm64 with their checksums.

## More

- [docs/usage.md](docs/usage.md): using it in the field and reading the verdict
- [docs/diagnosis.md](docs/diagnosis.md): the patterns and thresholds
- [docs/configuration.md](docs/configuration.md): your own targets and plugins
- [docs/architecture.md](docs/architecture.md), [docs/development.md](docs/development.md)
- [The design](docs/superpowers/specs/2026-12-15-on-demand-check-design.md)
- [AGENTS.md](AGENTS.md): guide for AI coding agents (`CLAUDE.md` is a symlink to it)
