# Second line by server address, and a short-request check: design

Status: draft for review (2026-12-23). Nothing here is implemented.

## Why

A home with two internet lines (AT&T and Spectrum behind pfSense) had a fault
stallhound would probably miss. Over AT&T, about 2.5% of short HTTPS requests
to Cloudflare took more than 200 ms, many near 250, 480, 680 and 1,500 ms,
which looks like lost packets being resent. Pings and TCP connects over the
same line were almost clean. Over Spectrum about 0.15% were slow.

Finding that took long-running monitoring plus a way to test both lines at
once. Two parts of it fit an on-demand tool:

1. Reaching the second line by **server address**: the router sends one
   server address out of the second line. This computer needs no extra address.
2. Making **many short requests** and counting the slow ones.

### Gaps in the current code

- `plugins.alt_path` selects the second line by source address only.
- Nothing checks that a backup re-test left by the other line. A clean result
  raises the confidence of pattern 1 and claims to clear "the host, the LAN and
  the target", even if both tests used the same line.
- TLS and first-byte times are recorded, but no rule uses them. A connect
  check counts as slow only from 1 second, and runs once per target and family.

## Goals

- Compare two lines with one static route on the router and no change to this
  computer's network settings.
- Never present a backup result as another line's unless that was shown.
- Detect a fault that delays a few percent of short requests, and say whether
  it follows the line.

## Non-goals

- Continuous monitoring, history or metrics. A run still keeps nothing.
- Running every download on both lines. It would double the data moved (about
  2 GB in a default run) and still miss short-request delays.
- Changing the router. stallhound documents the route; the user adds it.
- More than two lines.

## Part 1: the second line by server address

### Configuration

```yaml
plugins:
  alt_path:
    # Either: server addresses the router sends out the backup line.
    addresses:
      speed.cloudflare.com: 172.67.70.1
      deb.debian.org: 151.101.194.132
    # Or: a second address of this computer that the router sends out it.
    # source_ip: 192.168.4.250
```

Exactly one of `addresses` and `source_ip` is set. `config.Parse` refuses:

- both, or neither;
- a value that is not an IP address, or one address given twice;
- a target whose `addr` or URL host is itself a reserved address, because its
  normal test would then use the backup line.

Each key is the server name that serves the object, after redirects. On the
router, each address needs a static route (a /32) through the backup gateway.
Every device on the network then reaches that address over the backup line;
the docs must say so.

### Choosing an address

The address must serve the same server name. Checked on 2026-12-23:

| Name | Address | Result |
| --- | --- | --- |
| `speed.cloudflare.com` | `172.67.70.1` (not in its DNS answer) | Works |
| `speed.cloudflare.com` | `104.16.123.96`, `104.17.110.184` | HTTP 403 (the first confirmed as Cloudflare error 1034) |
| `deb.debian.org` | Its own four addresses | Work |
| `deb.debian.org` | `199.232.38.132`, another Fastly address | Certificate check fails |

So for Fastly, one of the name's own addresses has to be reserved.

### Reserved addresses stay out of normal tests

Without this, 2 of the 8 `deb.debian.org` connections would use the backup
line and be judged as main-line connections.

`probe.Resolver` gets the reserved set and removes it from every lookup, for
every name. `plainClient`, which today resolves names by itself, must dial an
address from `Resolver.Lookup` as well; otherwise the preparing request can
still use the backup line. If removing the set leaves no address, the lookup
fails with an error that names the setting.

### Pre-flight check of the address

For each configured name that serves a planned download, pre-flight sends one
1-byte range request to the reserved address. If it fails for any reason, the
backup test is skipped for that name, and the final screen says why.

A 403 or 429 from a reserved address must not reach `Budget.Refuse`. That
would drop the target's normal tests because of a badly chosen address. The
same holds for the re-test batch: a refusal there discards the re-test only.

### Showing which line was used

Cloudflare's `/cdn-cgi/trace` page reports the public address a request came
from. Immediately before and after the backup re-test, stallhound asks for it
over both routes and compares:

| Finding | Result | Effect |
| --- | --- | --- |
| The two public addresses differ, both times | `proven` | Counts, as below |
| They are the same, either time | `same` | Re-test dropped, with the reason shown |
| No answer, or no such page at that name | `unproven` | Shown, but never changes the confidence |
| The server saw this computer's own address (no address translation, as with IPv6) | `unproven` | As above: the comparison shows nothing |

- With `source_ip`, the page is asked of `speed.cloudflare.com` from each
  source address. The router routes by source, so one answer covers every
  target.
- With `addresses`, each address has its own route, so each needs its own
  proof. `speed.cloudflare.com` has the page. `deb.debian.org` answers 404, so
  its re-tests are always `unproven`.

The public addresses are compared in memory and never printed or logged:
people share the final screen.

### Effect on the verdict

`record.Retest` gets a `Line` field: `proven` or `unproven`, for `alt_path`
re-tests only. `same` never becomes a re-test. In `rules.go`:

- `unproven`: an evidence line saying the result could not be shown to have
  used the other line. No confidence change.
- `proven`, bad connections: lowers confidence one level, as today.
- `proven`, all clean, `source_ip`: raises it one level, as today.
- `proven`, all clean, `addresses`: raises it one level only if the
  `other_edges` re-test also had bad connections. The backup test went to
  another server address, so otherwise a fault in the original server explains
  the result equally well. The evidence says the result clears this computer
  and the LAN, not the original server.

The cap on a single bad batch does not change.

## Part 2: the short-request check

> Changed on 2026-12-24: the check now makes 400 requests per line, in batches
> of 10 at the same time, one batch a second. A line is affected only with slow
> requests in at least 3 batches, and the two lines are compared by slow
> batches. The numbers below are the first version's; `docs/diagnosis.md` has
> the current ones.

### What it does

`stallhound --short` adds a new target kind, `http_short`, and one built-in:

```yaml
- {name: cloudflare-short, group: cloudflare, kind: http_short, url: "https://speed.cloudflare.com/cdn-cgi/trace", families: [ipv4]}
```

| Key | Default | Limit |
| --- | --- | --- |
| `requests` | 200 per line | 100 to 400 |
| `rate` | 5 per second, both lines together | At most 5 |
| `timeout` | 5 s per request | Above zero |

Each request is a new connection through `RunFlow`, so it is sampled, counted
and captured like any other. When `alt_path` can reach the target, requests
alternate between the lines, so both see the same conditions. The check takes
about 40 seconds on one line and 80 on two.

It runs after the idle pings and before the downloads, because a full queue
would delay short requests too. It runs once, whatever `--repeat` says, and
like `--long` it also runs beside named targets.

The pace was tried on 2026-12-23: 200 requests at about 5 per second to two
addresses all returned 200, with medians of 58 and 59 ms and a maximum of
79 ms.

This is an exception to "each `tcp_connect` target connects once per family
per run". The limits go in `config.RateLimitViolation` and `AGENTS.md`.

### Counting slow requests

A request is slow when dial start to first byte takes at least 150 ms longer
than the median of its own line, or when it fails or times out. A resent
packet usually costs about 200 ms or more. Using each line's own median means
a line with a higher but steady delay is not counted as faulty.

- A 403 or 429 ends the check for that line, with no result. On the main line
  it also refuses the target, as for other kinds.
- A line cut short by Ctrl-C is dropped, never assessed.
- The URL's replies carry the public address, so each request on the built-in
  target shows its own line. If any backup request came from the main line's
  address, the backup result is dropped: the router changed lines mid-check.
- A target without that page still works, but its comparison is `unproven`
  and treated as a single-line result.
- The check needs as many ports in `capture.port_range` as it makes requests.
  With fewer it is skipped with that reason, rather than reusing ports that
  are still closing.

### Verdict

New pattern 14, "Delayed short requests". A line is **affected** when at least
3 requests, and at least 1%, were slow.

| Main line | Backup line | Where | Confidence |
| --- | --- | --- | --- |
| Affected | Proven, not affected, difference significant | The main line, or its provider's path to that content network | Medium |
| Affected | Proven, not affected, difference not significant | Same | Low |
| Affected | Affected | Something both share: this computer, the LAN, the router or the content network | Low |
| Affected | None, or unproven | Unknown: one line cannot separate the line from the server | Low |
| Not affected | Affected | No verdict; a hint that the backup line is the one with delays | |
| Not affected | Not affected, or none | No verdict | |

"Significant" is a one-sided Fisher exact test on the two slow counts, below
0.05. With 200 requests each, that is 5 against 0, 7 against 1 or 9 against 2.
One check never gives high.

What 200 requests can and cannot show, if slow requests are independent:

| True share of slow requests | Chance the line is called affected |
| --- | --- |
| 0.15% (Spectrum, as measured) | 0.4% |
| 0.5% | 8% |
| 1% | 32% |
| 2.5% (AT&T, as measured) | 88% |
| 5% | 99.8% |

With 2.5% on one line and 0.15% on the other, the verdict reaches medium about
47% of the time; the rest of the time it is low or absent. A clean result
therefore says "no delays seen in 200 requests", not that the line is fine.

`assess.Run` gets a `Short` list with one entry per line: requests, slow
count, median, slowest and the line proof. The rule is a separate function
that runs after the existing rules and the bufferbloat check. It does not
touch batches, groups or the order of `rules.go`, so `TestMotivatingAssess`
and `TestWANCaptureRaisesConfidence` are unaffected.

### On screen

The live view shows one progress line per line tested, not a row per
connection, so these flows do not go to `Env.Watch`. The final screen gets a
block with example numbers:

```text
Short requests   speed.cloudflare.com
  main line      200 sent   median 58 ms   slowest 1,480 ms   6 slow
  backup line    200 sent   median 71 ms   slowest 96 ms      0 slow
```

When pattern 14 is the surest verdict, `Next` suggests running `--short`
again. The exit code is 1, as for any verdict.

## Changes by package

| Package | Change |
| --- | --- |
| `config` | `alt_path.addresses`; kind `http_short` with `requests`; validation, limits; the built-in target |
| `probe` | Reserved addresses in `Resolver`; `plainClient` dials through it; public-address lookup; backup batches that do not refuse the target; new `short.go`; a way for `RunFlow` to return a small body |
| `record` | `Retest.Line` |
| `run` | Pre-flight check of reserved addresses; line proof around the re-test; the short-request phase, its progress event and `--short` |
| `assess` | `alt_path` rules by proof; pattern 14 in its own file |
| `ui` | Progress lines, the final block, re-test wording |
| `cmd/stallhound` | `--short` and its help text |
| Docs | `config.example.yaml`, `configuration.md` (with the pfSense route), `diagnosis.md`, `usage.md`, `architecture.md`, `AGENTS.md` |

## Testing

All tests use loopback servers; none probes a public host.

- **config:** both or neither setting, a duplicate address, a target on a
  reserved address, each limit of `http_short`.
- **Resolver:** reserved addresses are gone from every lookup and from the
  preparing request; a name with only reserved addresses gives the named error.
- **Refusals:** a 403 from a reserved address leaves the target's normal tests
  running.
- **Line proof:** different, same, missing page, no address translation, and a
  change between the two readings.
- **Verdicts:** each row of both tables, plus Fisher values at 5-0, 4-0, 7-1
  and 6-1. An unproven clean re-test must not change the confidence.
- **Short requests:** a server that delays a fixed set of replies; a refusal
  midway; Ctrl-C; a port range that is too small.
- **UI:** golden files for one line, two lines and a dropped backup result; no
  golden file or log contains a public address.

## Known limits

- **The route is fixed to one line.** When the router has already switched to
  the backup line, both tests use it. The result is `same`, so there is no
  comparison until the router switches back.
- **A dead backup line.** Whether pfSense then fails the requests or sends
  them out of the main line has not been checked. The line proof covers the
  second case.
- **Different server addresses.** The two lines reach different addresses of
  the same content network, so compare slow counts, not exact times.
- **Fastly results stay unproven** with `addresses`.
- Nothing here has been tried against a real router with two lines. Until it
  has, `AGENTS.md` keeps `alt_path` on its unverified list.

## Order of work

1. Line proof for the existing `source_ip` mode. It fixes the unsupported
   confidence raise and is useful alone.
2. `addresses`, with reserved addresses and the pre-flight check.
3. `--short` on one line.
4. `--short` on both lines, with the comparison verdict.
