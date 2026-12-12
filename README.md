# stallhound

A Go agent for a Linux host behind a home firewall. It continuously opens
parallel TCP transfers to several CDNs and to non-CDN control servers, samples
each connection's kernel `TCP_INFO` every 100 ms, classifies every connection
against its batch, and captures evidence while a fault is happening. The
design is in [spec.md](spec.md).

## Build

```bash
make linux      # static binaries in dist/ for amd64 and arm64
make test
```

The agent runs on Linux only: it needs `TCP_INFO` and `AF_PACKET`. It builds
on macOS for development, where kernel fields are reported absent and the
capture ring is off.

## Releases

Releases are cut by [release-please](https://github.com/googleapis/release-please).
Write commit subjects as [conventional commits](https://www.conventionalcommits.org)
(`feat:`, `fix:`, ...); the release workflow keeps a release pull request open
on `main`, and merging it tags the version and attaches static Linux binaries
for amd64 and arm64 with their checksums.

## Run

```bash
stallhound validate -config /etc/stallhound/config.yaml   # check every target
stallhound run      -config /etc/stallhound/config.yaml
```

Start from [deploy/config.example.yaml](deploy/config.example.yaml). Deploy with
[deploy/stallhound.service](deploy/stallhound.service) (systemd) or
[deploy/k3s.yaml](deploy/k3s.yaml) (host network, one node). It needs
`CAP_NET_RAW` and `CAP_NET_ADMIN` and no other root rights.

| Command | What it does |
| --- | --- |
| `stallhound status` | Last-hour summary and open episodes of the running agent |
| `stallhound capture -target NAME` | Run a batch now and write an evidence bundle |
| `stallhound mark shaper_disabled` | Tell the engine the firewall shaper was just turned off (pattern 5) |
| `stallhound report -since 7d -out report.md` | Write the ISP report |
| `stallhound replay PATH...` | Run recorded data through the diagnosis engine |

Try the diagnosis on the motivating incident without a network:

```bash
go run ./cmd/stallhound replay testdata/motivating
```

## Outputs

Under `data_dir` (default `/var/lib/stallhound`):

- `records/conn-YYYY-MM-DD.jsonl`: one line per probe connection, kept 90 days.
- `records/obs-YYYY-MM-DD.jsonl`: ICMP windows, DNS answers, context readings,
  episodes, capture and re-test results.
- `evidence/<timestamp>_<target>/`: one bundle per capture (`manifest.json`,
  `flow.pcap`, `wan.pcap`, `tcpinfo.jsonl`, `trace.txt`, `retests.jsonl`,
  `context.json`, `summary.md`), kept 30 days or 2 GiB.

Prometheus metrics are on `:9799/metrics`; import
[deploy/grafana-dashboard.json](deploy/grafana-dashboard.json) into Grafana.

## Documentation

- [Operations](docs/operations.md): install, commands, evidence bundles, troubleshooting
- [Configuration](docs/configuration.md): every setting and its default
- [Diagnosis](docs/diagnosis.md): classes, episodes, the rule table
- [Architecture](docs/architecture.md) and [Development](docs/development.md)
- [AGENTS.md](AGENTS.md): guide for AI coding agents (`CLAUDE.md` imports it)

## Layout

| Package | Role |
| --- | --- |
| `internal/tcpinfo` | `TCP_INFO` sampler and derived per-connection metrics |
| `internal/classify` | Connection classes relative to the batch median |
| `internal/probe` | Dialer, `http_parallel`, `http_long`, `upload`, `ndt7`, `icmp`, `tcp_connect`, `dns`, path trace, context, budget |
| `internal/diagnose` | Episodes, the 13-pattern rule table, replay |
| `internal/evidence` | Capture ring, WAN capture, re-tests, bundles |
| `internal/report` | ISP report |
| `internal/agent` | Schedules, HTTP endpoints, wiring |
