# Using stallhound

## When to run it

Run it while the problem is happening: a download that crawls, a `git push`
that hangs, an image pull that stops at 99%. A default run takes about a minute, longer when it runs follow-ups
(which wait 15 seconds) or with `--repeat`.

If the problem comes and goes, run `stallhound --repeat 10`. It takes ten
batches per target, 30 seconds apart, so a fault that shows up for a minute
at a time has a chance of being caught, and a fault that shows up twice in
the same stream counts as repeated (see below).

Run it from a wired computer when you can. Wi-Fi is part of the path, and
stallhound says so on the final screen when it is the link in use. At a
terminal it also asks before it starts (see
[Questions before the run](#questions-before-the-run)).

If downloads are fine but pages and small requests sometimes hang for a moment,
add `--short`. It makes 400 small requests to Cloudflare at `1.1.1.1`, ten at the
same time every second, and counts the slow ones. That adds about 40 seconds. To
run only that check, use `stallhound --short --no-controls cloudflare-short`.

With two internet lines, that check tests the one your router has active. To
test both in one run and see whether the delays follow the line, see
[Short requests over both lines](configuration.md#short-requests-over-both-lines).

A default run moves about 2 GB. Use `--size 5MiB` or `-n 4` on a slow or
metered connection.

## Reading the live view

While a batch runs, each connection has one row:

```text
debian-fastly  IPv4
  #1 151.101.2.132:443      ████████████████████░░░░    737 Mbps  ooo  0.0%  rtt   4 ms
  #3 151.101.2.132:443      █░░░░░░░░░░░░░░░░░░░░░░░    2.4 Mbps  ooo 29.0%  rtt   4 ms  stalled 3.2s
```

- The bar is progress toward `--size`.
- The rate is this one connection's average since it opened, in megabits
  per second like your line's speed. The batch runs 8 connections at once,
  so each gets a share of the line.
- `ooo` is the share of data that arrived out of order. A healthy
  connection is near 0%.
- `rtt` is the connection's round-trip time as the kernel measures it.
- `stalled` appears after 2 seconds with no new data, in red.

When the batch finishes, its rows collapse to one line, coloured by its
worst connection: red for stalled, crawling, failed or reset connections,
yellow for lossy or slow ones. The line shows how many connections ran, their
combined rate at their peak, which is the number to compare with your line's
speed, the median connection's rate (`each`), and `ok` or how many were bad.
Then come the latency measured alongside the batch, the idle latency, and
how many pings were lost, if any. A re-test is marked, for example
`[re-test: same server]`.

With `--short`, the short requests have one row per internet line while they run:

```text
cloudflare-www  one mark per batch: ▁ normal  ▅ slow  ✗ failed
  main line    ▁▁▂▁▆▁▁▁▁▁▁█▁▁▁▁▁▁▁▁····················  200/400  2 slow  slowest 1,513 ms  median 32 ms
  backup line  ▁▁▁▁▁▂▁▁▁▁▁▁▁▁▁▁▁▁▁▁····················  200/400  0 slow  slowest 106 ms  median 67 ms
```

- Each mark is one batch of ten requests, and appears as soon as its first
  answer is in. A dot is a batch with no answer yet.
- The mark shows the slowest answer of its batch: the taller it is, the further
  that answer was over the line's median. `▁`, `▂` and `▃` are normal and green.
  `▅` and taller are slow, 150 ms or more over, and yellow; `█` is a second or
  more over. A red `✗` means that a request failed.
- The numbers are the counts so far. The median settles in the first few
  batches, so an early mark can still change.

When the check ends, the marks stay on the screen under each line's result. A
narrow terminal leaves out the last numbers.

With `--repeat`, each round runs the downloads and then the uploads.

When stdout is not a terminal, or with `--plain`, stallhound prints one line
per finished connection and batch instead, with no cursor movement.
Ctrl-C stops the run; whatever finished is assessed, and anything it cut
short is dropped. A second Ctrl-C quits at once, without the final screen.

## Questions before the run

When you run stallhound at a terminal, it asks before it goes on in two
cases. Enter or `y` goes on; `n` stops, and nothing is tested.

| Question | Why it asks |
| --- | --- |
| Continue over Wi-Fi? | Wi-Fi alone slows and stalls connections, and stallhound cannot tell that from your line. A wired connection gives a cleaner result. It asks before it sends anything |
| Continue without a server? | A server answered the first request with HTTP 429 or 403: it is refusing requests from your address for now, usually after many tests in a short time. The run can go on without it, but if that server is the one you want to test, wait and run again |

`-y` (or `--yes`) skips the questions and goes on. stallhound never asks when
its input or output is not a terminal, so scripts and pipes run as before.
A server that starts refusing later in the run is skipped without a
question.

## Exit status

| Code | When |
| --- | --- |
| 0 | No fault found |
| 1 | A fault was found, even if Ctrl-C cut the run short |
| 2 | A usage or configuration error, or no batch finished that could be assessed (every target skipped or refused); the final screen still says why |
| 130 | Ctrl-C, or a no at a question, stopped the run and no fault was found |

## Reading the final screen

The top lines are `Link` (the interface, whether it is Wi-Fi, and which IP
families were tested), `Line`
(the line speed loss was judged by: yours from the config, or the fastest
download in the run; see
[Diagnosis](diagnosis.md#a-batch-that-fills-the-wan-by-itself)), `Config`
(the file used, when there is one), `Not run` (each check that did not run,
and why) and `Stopped` (when Ctrl-C cut the run short).

IPv6 is tested whenever your connection has it, which can differ from one
network port to the next. `-4`, or `ipv6: false` in the config, turns it off.

Then a table, with one row per target:

| Column | Meaning |
| --- | --- |
| `DOWNLOAD`, `UPLOAD` | The target |
| `IPv4`, `IPv6` | Its speed over that IP family. A download's is the connections' combined rate at their peak: compare it with your line's speed. An upload's is the rate of its one connection. With `--repeat`, the median of the rounds. `-` means it was not tested |
| Last column | `ok`, or how many connections were bad and how, for example `1 of 16 bad (lossy)`. `slower` marks an upload at less than half the speed of the run's fastest other one: worth knowing, but not a fault |

A target that answered HTTP 429 or 403 is shown as `refused (HTTP 429)` with
no rates. It is never assessed or followed up, and it is skipped for the
rest of the run, because a refusal says nothing about your connection.

Below the table:

- **Short requests**, with `--short`: for each internet line, how many requests
  were sent, the median and slowest time to the first byte, and how many were
  slow: at least 150 ms over that line's median, or failed. It also shows in how
  many batches of ten they fell: slow requests in one or two batches can be a
  single hiccup, so they give no verdict. For a target tested over both IPv4
  and IPv6, each row names which.
- **Bad connections**: what was measured on each, the slowest three of a
  target first. `-v` lists every connection.
- **Re-tests of** a target: the follow-up tests that ran (see below), and a
  ping to the affected server.
- **Verdict**: the fault pattern, or "No fault found". If no batch and no
  short requests finished, it says "No result: no batch finished".
- **Where**: the part of the path the fault is most likely in.
- **How sure**: low, medium or high.
- **Affected**: the groups the verdict applies to, each with its targets
  that had bad connections and how many, the most affected first. The
  built-in servers that are not on a content network are listed as
  "independent test servers".
- **Because**: the measurements behind the verdict.
- **Hint**: a suggestion that is not a verdict. One is shown when
  out-of-order packets appeared on every target: "If your
  firewall shapes traffic, disable the shaper and run stallhound again."
  Another says when only your backup line delayed short requests.
- **Next**: commands that would settle it. When that target refused requests
  during the run, it says to wait first. With more than one verdict they
  name a target of the one the run is surest of. A URL you gave is repeated
  as the URL, quoted for the shell and with any password in it replaced, and
  a `--config` you gave is repeated too.
- **Saved**: where `--pcap` wrote the capture, when it did.
- **Moved**: how much data the run moved, and how long it took.

One bad batch gives at most "medium", however clear it looks, because one
batch could be bad luck. A fault counts as repeated when two batches of the
same stream (one target, direction and IP family) were bad, when a follow-up
re-test also came back bad, or when a packet capture placed the loss. That
is what `--repeat` is for. Without one of those, a verdict is never "high".

A clean run says "No fault found" and reminds you that an intermittent fault
can hide from one run. When only the short requests finished, it says that the
result covers only them, and gives the command that repeats them.

## Follow-up tests

When a batch has bad or reset connections, stallhound re-tests the worst
one, for the two targets with the most of them. A target's follow-ups start at
least 15 seconds after its last batch started. Each test is a small batch
against the same target:

| Test | What it shows |
| --- | --- |
| Same server | Whether the one server address the bad connection used is bad |
| Same source port | Four connections, one after another, from the bad connection's local port to the same server. If they are bad again, the fault follows the connection's address and port, which is what a per-connection path fault does |
| Its other servers | Whether the other addresses of the same content network are clean |
| Over IPv4, or over IPv6 | Whether only IPv4 or only IPv6 is affected |
| Backup WAN | With the `alt_path` plugin: whether the same transfer is clean through your backup line, which clears this computer and your LAN. It counts only when it was shown to use that line |
| Same upload again | For a bad upload, instead of the tests above: the upload twice more, one after another |

Then it pings the affected server itself for 8 seconds, with nothing else
running. The pings shown next to each batch go to fixed hosts, so they can
be clean while packets to one server are lost; this one says whether they
are. A server that answers none of them is shown as "no reply": many do not
answer pings, and that says nothing about the path.

With `sudo`, it also runs a TCP traceroute to the affected server. Loss at
hops in the middle usually means a router rate-limits its own replies; only
loss at the last hop counts, and the screen shows only that.

The re-tests add up to five batches against one server. A server that
limits how often one address may test it (the Cloudflare speed test does)
can answer the later ones, and your next run, with HTTP 429. stallhound then
skips it and says so; wait a while before you test that server again.

Use `--no-followup` to skip them.

## Packet captures

stallhound captures its own probe traffic for the whole run, if it can: as
root, or on Linux with `CAP_NET_RAW`, or on macOS when `/dev/bpf*` is
readable (Wireshark's ChmodBPF does that). Without access the capture is
skipped and the final screen says so. If reading the interface fails
partway, `Not run` lists the capture with the error, and `--pcap` and the
follow-ups have only the packets from before it.

On its own, the capture is for you: `--pcap FILE` saves it. It also feeds
one check in the verdict. With the `wan_capture` plugin, stallhound captures
the same server's traffic on your router during the follow-ups and compares
the two: how much of the inbound data was missing when later data arrived,
at the router and at this computer. That tells whether the loss happened
before the router (the ISP side) or between the router and this computer,
and it is what raises a per-connection path fault to "high".

`--pcap FILE` saves the captured packets, up to 128 bytes of each, so
you can open them in Wireshark:

```bash
sudo stallhound --pcap fault.pcap
```

The capture holds stallhound's own traffic only: it matches the probe port
range, and then each connection's own port and server, from before the
connection opens. Your other traffic is not in it.

## Taking it to your ISP

1. Run `stallhound --repeat 10` while the fault is happening, with
   `sudo` and `--pcap fault.pcap` if you can.
2. Keep the final screen: copy it or take a screenshot.
3. Quote the **Because** lines, which give the numbers: how many connections
   were bad, the out-of-order share, and what the independent test servers
   and ping showed.
4. Send the pcap if you saved one. It shows the loss on the wire.

If the verdict points at one content network and the independent test
servers were clean, say so: it is a fault between your ISP and that
network, which the ISP can look into.

## What it cannot see

- Faults that are not there during the run. One run is a sample; use
  `--repeat`.
- The server's side of a download. `--ndt7` adds an M-Lab throughput test and
  prints its speeds, but nothing from the server's side is used in the
  verdict.
- Anything the plugins would show on hardware this project has not tried:
  `wan_capture`, `gateway`, `optics` and, except for short requests with
  `addresses`, `alt_path` have not been checked
  against a real router or gateway, nor have IPv6, the macOS packet capture
  and the macOS Don't Fragment ping.
- Your Wi-Fi. If the link is Wi-Fi, a fault may be in it, and stallhound
  cannot separate that from the rest.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `Not run  packet capture: ...` | No access to capture. Run with `sudo`, or on macOS install Wireshark's ChmodBPF. |
| `Not run  ping checks: ...` | On Linux, run with `sudo`, give the binary `CAP_NET_RAW`, or allow your group in `net.ipv4.ping_group_range`. |
| `Not run  traceroute` | Needs raw sockets: run with `sudo`. |
| `Not run  <target> (IPv4): ...` | The target could not be used, for example it ignores Range requests or its file is shorter than the range each connection asks for. The reason is shown. |
| `could not start: ...` in a batch line | The request that prepares the batch failed (an error status, a name that did not resolve), so no connection was measured. |
| A note that a target has no IPv6 route or address | That family is skipped, not reported as a fault. Use `-4`, or `ipv6: false` in the config, to stop trying. |
| `refused (HTTP 429)` | The server turned away parallel connections. Lower `-n`, or leave the target out. |
| `unknown target`, or an error naming an agent setting | See [Configuration](configuration.md). |
