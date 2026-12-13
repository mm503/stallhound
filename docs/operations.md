# Operations

stallhound runs on a Linux host behind your firewall and uses the host
network, so its connections take the path household traffic takes.

## Requirements

- Linux on amd64 or arm64. A recent kernel (Debian 13 ships 6.12) gives the
  full `TCP_INFO` field set; older kernels run with the missing fields
  reported absent.
- `CAP_NET_RAW` and `CAP_NET_ADMIN`. Without `CAP_NET_RAW` the agent still
  runs, but ICMP, path traces and the packet capture are off.
- A free local port range for probe connections (default 47000-47999).
- `ssh` on the PATH, and key-based login to the firewall, if you use the
  `wan_capture` or `gateway` plugins.

## Install

Build static binaries with `make linux` (output in `dist/`). Then, for systemd:

```bash
sudo useradd --system --home /var/lib/stallhound stallhound
```

```bash
sudo install -m 0755 dist/stallhound-linux-amd64 /usr/local/bin/stallhound
```

```bash
sudo install -D -m 0644 deploy/config.example.yaml /etc/stallhound/config.yaml
```

```bash
sudo install -m 0644 deploy/stallhound.service /etc/systemd/system/stallhound.service
```

Edit `/etc/stallhound/config.yaml` (see [Configuration](configuration.md)),
check it, then start the service:

```bash
sudo -u stallhound stallhound validate -config /etc/stallhound/config.yaml
```

```bash
sudo systemctl enable --now stallhound
```

For k3s, build the image with `make docker`, put your configuration in the
ConfigMap in `deploy/k3s.yaml`, set the node name, and apply it. The pod must
keep `hostNetwork: true`.

Two probe hosts on the same LAN are recommended; list each in the other's
`peers` so that agreement between them rules out a host fault.

## Commands

| Command | What it does |
| --- | --- |
| `stallhound run -config FILE [-debug]` | Run the agent until interrupted |
| `stallhound validate -config FILE` | Check the configuration and every target, then exit non-zero if any target is unusable |
| `stallhound status [-addr URL]` | Print the running agent's last-hour summary and open episodes |
| `stallhound capture -target NAME [-addr URL]` | Run a batch for an `http_parallel` target now and capture an evidence bundle |
| `stallhound mark EVENT [-addr URL]` | Record `shaper_disabled`, `shaper_enabled` or `failover` |
| `stallhound report [-since 7d] [-out FILE] [-pdf] [-host H] [-gateway-host H] [PATH...]` | Write the ISP report |
| `stallhound replay PATH...` | Run recorded data through the diagnosis engine and print every episode transition |
| `stallhound version` | Print the version |

`-config` defaults to `/etc/stallhound/config.yaml` and `-addr` to
`http://127.0.0.1:9799`. `report` and `replay` read the configured records
directory unless you pass files or directories; when you pass paths and no
configuration file exists, they use the default thresholds.

`report -pdf` needs `-out` and `pandoc` on the PATH.

## HTTP endpoints

Served on `listen` (default `:9799`).

| Endpoint | Purpose |
| --- | --- |
| `GET /metrics` | Prometheus metrics |
| `GET /healthz` | Liveness |
| `GET /api/status` | Last-hour summary as JSON; peers read this |
| `POST /api/capture?target=NAME` | What `stallhound capture` calls |
| `POST /api/mark?event=NAME` | What `stallhound mark` calls |

The two POST endpoints answer loopback clients only, because they start probe
traffic or change the diagnosis. The others are open to whoever can reach the
port; there is no authentication.

## What gets written

Everything lives under `data_dir` (default `/var/lib/stallhound`).

| Path | Contents | Kept |
| --- | --- | --- |
| `records/conn-YYYY-MM-DD.jsonl` | One line per probe connection | 90 days |
| `records/obs-YYYY-MM-DD.jsonl` | ICMP windows, DNS answers, context readings, events, episodes, capture and re-test results | 90 days |
| `evidence/<timestamp>_<target>/` | One evidence bundle | 30 days or 2 GiB, oldest deleted first |
| `state/budget.json` | Bytes used today, so a restart does not reset the budget | — |

### Evidence bundles

A bundle is captured when a connection is classified `stalled`, `crawl`,
`lossy` or `reset` (at most once per target every 10 minutes), when an
episode opens, and on `stallhound capture`.

| File | Contents |
| --- | --- |
| `manifest.json` | Trigger, verdict at capture time, tool version, host, target, addresses and ports, notes about anything missing |
| `summary.md` | Plain-language summary with the key numbers, for pasting into an ISP ticket |
| `tcpinfo.jsonl` | The 100 ms `TCP_INFO` series of the affected connection (`role: affected`) and two healthy siblings |
| `flow.pcap` | The affected connection's packets from the ring, plus 30 s of probe traffic to the same edge IP; 128 bytes per packet |
| `wan.pcap` | The firewall's WAN-side capture of that edge IP (`wan_capture` plugin) |
| `trace.txt` | TCP traceroutes to the affected edge and to a control target |
| `retests.jsonl` | Follow-up test results |
| `context.json` | Interface counters, gateway status, the last hour of optics readings |

A bundle takes one to two minutes to complete: the capture tail runs for
30 s and the two traces send 100 probes per hop. Files appear as each step
finishes and `manifest.json` is written last.

The full set of re-tests runs when an episode opens and on a manual capture.
A capture triggered by a single bad connection runs no re-tests, except one
edge-pinned batch when `wan_capture` is configured, which gives the two
captures traffic to compare.

Captures hold probe traffic only: the kernel filter passes TCP on the probe
port range, and the agent keeps a packet only when it matches a registered
probe connection's port and remote address.

## Traffic budget

Every probe byte counts against `budget.daily_bytes` (default 30 GiB). When it
is reached, transfer probes pause until local midnight; ICMP and connect
probes continue. Heavy probes also skip `budget.quiet_hours`.

The spec's per-target defaults add up quickly: one `http_parallel` target on
both IP families uses about 30.7 GiB a day by itself (8 connections × 20 MiB
× 2 families × 96 batches). With several targets, lower `flows` or `range`,
lengthen `every`, or raise the budget, or probes will stop partway through
the day.

A target that answers 429 or 403 is paused for an hour. A batch it refused
is still recorded but does not count toward diagnosis or trigger a capture:
it says nothing about the network path.

## Metrics and dashboard

Scrape `:9799/metrics` with Prometheus and import
`deploy/grafana-dashboard.json` into Grafana. The dashboard's episode panel
and annotations come from `stallhound_episode_active`; bundles themselves stay
on the probe host.

| Metric | Type | Labels |
| --- | --- | --- |
| `stallhound_connections_total` | counter | target, group, family, direction, class |
| `stallhound_goodput_mbps` | histogram | target, group, family, direction |
| `stallhound_ooo_ratio` | histogram | target, group, family |
| `stallhound_stall_seconds` | histogram | target, group, family |
| `stallhound_upload_retrans_ratio` | histogram | target |
| `stallhound_connect_seconds`, `stallhound_ttfb_seconds` | histogram | target, family |
| `stallhound_edge_bad_connections_total` | counter | target, edge_ip (16 most recent per target) |
| `stallhound_icmp_loss_ratio`, `stallhound_icmp_rtt_seconds` | gauge, histogram | target, size |
| `stallhound_episode_active` | gauge | pattern, segment, group |
| `stallhound_wan_load_ratio`, `stallhound_optics_rx` | gauge | interface, device |
| `stallhound_budget_bytes_used` | gauge | none |

## Routine tasks

**Get proof during an episode.** Nothing to do: bundles are captured
automatically. To force one, run `stallhound capture -target NAME`.

**Test for a firewall shaper artefact (pattern 5).** Disable the shaper or
limiter on the firewall, then run `stallhound mark shaper_disabled`. If
out-of-order packets on every target stop, the episode closes with pattern 5.

**Write the ISP report.**

```bash
stallhound report -since 7d -out report.md
```

If a second probe host is plugged directly into the ISP gateway, pass its
records too and name it with `-gateway-host`; the report then states whether
the fault reproduces without your router in the path.

## Troubleshooting

| Symptom in the log | Cause and fix |
| --- | --- |
| `packet capture is off; bundles will have no flow.pcap` | No `CAP_NET_RAW`, not Linux, or no default-route interface found. Grant the capability or set `capture.interface`. |
| `icmp probe failed (needs CAP_NET_RAW)` | Same capability. The agent retries each minute. |
| `refusing target: its schedule would trip rate limits` | The target's rate breaks a limit in [Configuration](configuration.md#rate-limits). Slow it down. |
| `target failed validation ... no Range support` | The object ignores Range requests and is not bounded to about `range` bytes by its URL. Pick another object. |
| `WAN capacity taken from the interface's link speed` or `WAN capacity unknown` | `context.wan_capacity_mbps` is not set. Set it to your line's speed, or a batch that fills the line has its own congestion loss reported as `lossy`. |
| `skipping family: no address or route` | The host has no IPv6 (or IPv4) route, or the name has no address in that family (`github.com has no IPv6 address (no AAAA record ...)`: GitHub does not serve IPv6). That family is skipped, not reported as a fault. Set `ipv6: false` to stop trying IPv6 at all. |
| `skipping probe ... reason="daily budget reached"` | See [Traffic budget](#traffic-budget). |
| `target asked us to back off; pausing it for 1h` | The target returned 429 or 403. Some servers refuse parallel connections; lower its `flows` or drop it. |
| `target could not be validated; probing it anyway` | A network error during the start-up check, such as a transfer that stalled while reading the first MiB. That may be the fault itself, so the target is kept. |
| `optics plugin ... no optics reading found` | The gateway page does not match `rx_pattern`. Adjust the pattern. |
| A re-test notes "repeats could not connect from the reused port" | The fixed-source-port test reuses one port to one server; a NAT or TIME_WAIT table refused the reuse. The result is inconclusive, not a fault. |

Path traces show loss at intermediate hops whenever a router rate-limits its
own ICMP replies. Only loss that persists to the final hop counts.
