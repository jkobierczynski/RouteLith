# Routelith

Routelith is an open-source network latency monitor in Rust. It combines
SmokePing-style latency distributions ("smoke" graphs) with PingPlotter-style
hop-by-hop path tracing, measured from federated agents on Linux and Windows,
shipped as one self-contained binary.

**Status:** pre-alpha. M0 (ICMP, scheduler, store, SVG smoke graphs) and M1
(TCP/DNS/HTTP, rollups, web UI, services), M2 (alerts, outputs, reports)
and M3 (agents) are done; so is M3.5 (path monitoring):
`routelith trace`, an unprivileged hop-by-hop trace with a live table,
continuous traces from the server and from agents, a path view, traces
on alert with pinned captures and shared-hop correlation (below). `routelith
check icmp`, `check tcp`, `check dns`, `check http` and `check udp` work
on Linux and Windows, and `routelith server` measures all five kinds of
target. M4 is under way: hop diagnosis, the evidence report, and UDP with
a TWAMP-Light reflector, one-way delays and the DSCP check (below). The server also answers HTTP on `127.0.0.1:8080`
(`listen_ui` in `[server]`; `"off"` turns it off): a web UI with an overview
matrix and smoke graphs per target, a read-only JSON API under `/api/v1`,
server-rendered SVG and PNG graphs (`/api/v1/render/<id>.svg` or `.png`), Prometheus `/metrics` and `/healthz`.

With no users, the UI needs no login, as before; keep it on loopback then.
`routelith ctl user add NAME --role viewer|operator|admin -c routelith.toml`
adds a user (it asks for the password; `--password-stdin` reads it from a
pipe), and from then on the UI shows a login form and the API answers 401
without a caller. Users live in `users.toml` in the data directory
(`users_file` in `[server]` to move it), with Argon2id password hashes;
`ctl user passwd`, `role`, `remove` and `list` change it, and the server
picks changes up within a second, ending a removed user's sessions. A
login is a session cookie (HttpOnly, SameSite=Strict, Secure over TLS;
idle 8 h, 24 h at most) with a CSRF token for writes; scripts and
Prometheus can send HTTP Basic credentials instead. Ten failed logins in
five minutes from one address, or for one name, lock it out for the rest
of that window. `anonymous = true` lets callers without a login read, for a
wall display. `tls_cert` and `tls_key` (PEM files) serve the UI over HTTPS.
Roles: viewers read, operators also add and end silences, admins can do
everything.

Operators silence a raised alert from the overview (its rule on its
target, for 1 hour to 7 days, with a comment saying why), and end added
silences there. Scripts use `POST /api/v1/silences` with JSON
`{"targets": [...], "groups": [...], "alerts": [...], "minutes": 60,
"comment": "..."}` (or `start` and `end` in Unix milliseconds, at most 90
days; `name` is optional), and `DELETE /api/v1/silences/<name>` to end one
now. Added silences are kept in `silences.json` in the data directory, with
who added and ended them, until a week after they end; those in the
configuration file can only be changed there. Without users no one can add
silences, as anyone could reach the UI.
Once a minute the server also records a health snapshot of its own machine
(CPU, NIC errors and drops, default gateways, DNS servers) in
`data/health/`; the target view shows it beside the graphs, so a slow minute
can be told apart from a busy or reconfigured host.

Alert rules are `[[alert]]` tables that targets name in an `alerts` setting
(which cascades from `[defaults]` and groups like `step`): thresholds with
hysteresis (`metric = "median"`, `condition = "> 20ms"`, `for = "3 rounds"`,
`clear = "< 15ms"`) and SmokePing patterns (`type = "loss"`,
`pattern = [">0%", "*3*", ">0%"]`). Raised and cleared alerts, address
changes and server starts and stops go to an event log in `data/events/`
(kept 400 days). The overview lists the alerts raised now and the target view
the target's events; `/api/v1/alerts` lists the alerts raised now,
`/api/v1/events` the event history, and `/metrics` has a gauge per raised
alert plus raise and clear counters.

`[[output]]` tables send events on as they happen: to syslog (`type =
"syslog"`, RFC 5424 or RFC 3164, over UDP, TCP or TLS with octet-counting
framing per RFC 5425) or to a JSON-lines file (`type = "jsonl"`, one event
per line in the event log's shape; the file is reopened for each event, so
logrotate may move it). Each output can take only some event kinds,
targets, groups or rules. Each has its own queue (`queue`, default 1000)
and thread: an unreachable receiver fills only its queue, which then drops
events and counts them (`routelith_output_events_dropped_total`), and the
event in hand is retried with a pause that grows from 1 s to a minute. On a
clean stop the outputs get 5 seconds to send what they hold. RFC 5424
messages put the event's fields in structured data under the SD-ID
`routelith@32473` (32473 is the example enterprise number of RFC 5612;
set `sd_id` if your site has its own) and MSGID is the event kind; RFC
3164 messages have only the old header and the event's text.

On Windows, `type = "eventlog"` writes events to the Application log as
source `Routelith`, for Event Viewer and for forwarding with WEF: event ID
1000 alert raised (warning), 1001 alert cleared, 1002 address changed,
1100 route changed, 1101 AS path changed (warning), 1200 DSCP rewritten
(warning), 1201 DSCP restored, 1202 reflector over its rate (warning), 1203
reflector within its rate again, 3000 server started,
3001 server stopped. The event's text is its first
insertion string; the others are its fields in a fixed order (kind, time,
vantage, target, family, series, rule, value, since, from, to; empty when
the event has none). The MSI and `routelith service install` register the
source, whose message table is built into `routelith.exe`; without that,
Event Viewer still shows the strings but says the description is missing.
The MSI's configuration has an Event Log output.

`type = "webhook"` POSTs each event to a URL, over HTTP or HTTPS
(`ca_file` adds a CA for a private one). `format` picks the body: `json`
(the default; the event as in the event log) or a message for `slack`,
`teams` (an Adaptive Card, for a Teams workflow webhook), `mattermost`,
`ntfy` or `gotify`. With `secret` set, a JSON request is signed:
`X-Routelith-Signature: sha256=<hex>` is the HMAC-SHA256 of
`<X-Routelith-Timestamp>.<body>` under the secret, so the receiver can
check it and refuse stale timestamps. `token` is the ntfy access token or
the Gotify application token; it needs an `https://` URL unless the
receiver is on the same machine (localhost or a loopback address). A 2xx answer is success; 408, 429, 5xx and
network errors are retried; any other answer drops the event and is
counted, as retrying would not help. `url`, `secret` and `token` can name
where the secret is instead of holding it: `${env:NAME}` reads an
environment variable and `${file:/path}` a file, so the configuration file
can be shared. Messages
name only the URL's host, as some URLs are secrets themselves.

`type = "email"` sends one plain-text mail per event over SMTP to the
`to` list, with a PNG of the series' smoke graph attached (the `graph`
span before sending, default `3h`; `"off"` for none). `address` is the
SMTP server; `security` is `starttls` (the default, port 587; the
upgrade must succeed), `tls` (port 465) or `none` (port 25). With
`username`, the `password` must come from `${env:NAME}` or
`${file:/path}`, never the configuration file, and needs `starttls` or
`tls` unless the server is on this machine. A permanent SMTP refusal
(5xx: unknown recipient, failed login) drops the event and counts it; a
temporary one (4xx) and network errors are retried.

A condition can follow the target's own history instead of a fixed value:
`condition = "> baseline_p50_7d * 2 + 5ms"` compares with the median of the
last week's hourly medians (`baseline_<p50|p90|min|max>_<1d|7d|28d>`, from
the hourly tier, refreshed every hour; such a rule cannot raise until the
window holds 24 hourly values, or 18 for a 1-day window). A target's
`parent` (or a group's, for its other targets) names the target it depends
on: a child alert raised while the parent has an alert raised is marked as
suppressed. The mark is decided when the child's alert is raised, and its
clear keeps it; a parent alert raised later does not mark it. `[[silence]]` tables
mark alerts raised in a window (`start` and `end`) or a recurring one (an
`rrule` with FREQ=DAILY or WEEKLY, BYDAY, BYHOUR and BYMINUTE, in UTC, plus a
`duration`), for some targets, groups or rules. A silence that comes into
force while an alert is raised marks that alert from then on, so its clear
is not sent either. Suppressed and silenced
alerts are still logged and shown, and outputs do not send them unless an
output sets `quiet = true`. See
`examples/routelith.toml`.

SLA reports check targets against `[[sla]]` tables (some `targets` or
`groups`, or every target): `availability = "99.9%"` (the share of rounds
that got at least one reply), `loss = "1%"` and `latency = "20ms"` at
`percentile = 95`. A month's report (UTC) comes from the hourly tier, kept
400 days, as a print-ready HTML page, a PDF or CSV: `routelith ctl report
sla -c routelith.toml --month 2026-11 --format html|pdf|csv -o
report.html`, or `GET /api/v1/reports/sla?month=2026-11&format=pdf`; the
overview links last month's and this month's. Each target also shows how much of the month was
measured, and time the server was not measuring counts neither for nor
against it. Hours stored by a version before this one did not count rounds
without a reply; they are counted from the raw rounds while those are kept
(30 days), and otherwise estimated from the hour's loss, which the report
says.

The NIS2 incident timeline builds incidents from the event log: alerts on a
target and its children (through `parent`) belong to the same incident, and
alerts that start within the gap (15 minutes by default) after the last one
ended join it too; an incident still open takes in every later alert below
the same root. Each incident shows when the degradation began, when the first
alert was raised, when it recovered, the affected targets with each alert's
peak loss and median, address changes and server restarts in between, and the
deadlines counted from detection: the early warning within 24 hours, the
notification within 72 hours and the final report a month after that.
Incidents where every alert was silenced are marked planned. Whether an
incident is significant under NIS2 is for people to decide. A month's
timeline (UTC) comes as HTML, JSON or CSV: `routelith ctl report incidents
-c routelith.toml --month 2026-11 --format html|json|csv --gap 15m -o
incidents.html`, or `GET
/api/v1/reports/incidents?month=2026-11&format=json&gap=15` (the gap in
minutes); the overview links this month's and last month's.

Path tracing: `trace = "continuous"` on a target, group or `[defaults]`
makes the server trace the path to the target's address over ICMP (also for
TCP, DNS and HTTP targets; the target's own probe keeps running). Every
`trace_interval` (2.5 s) one probe per TTL is sent, spread over the
interval, up to `max_ttl` (30) until the destination answers, then only up
to its distance. Every `trace_step` (60 s) each hop gets a round, stored as
a series of its own named `<target>#<ttl>` (`routelith ctl render --target
'web#3'` draws hop 3), and every sweep is kept for `trace_raw_days` (7) in
`series/<id>/trace/`. `routelith ctl report path -c routelith.toml --target
web --last 10m` prints the hops (loss, RTT and responders) from the store,
`--json` for scripts, `--vantage <agent>` for an agent's trace. At most `max_trace_targets` (50) targets are traced;
the rest are refused with a warning, and traces count against `max_pps`.
All traces together send at most `trace_max_pps` probes a second (25 on
Windows, where each probe costs about 1.75 ms of CPU in the ICMP API; 100
elsewhere). Past it, every trace's sweeps run evenly further apart than
`trace_interval` (at least one per `trace_step`), and the log says by how
much. The cap also spares the first routers on the path: home routers
often answer only a few Time Exceeded a second and drop traffic when
flooded.

In the web UI, a traced target's page links to its path view
(`#/path/<target>`, with `vantage` and `family` when there are several):
the destination's timeline, the hop table for a focus window (the last 10
minutes; drag across a graph to pick another, and the address keeps it for
a link), a hop's own timeline when you click its row, route changes marked
on every timeline, and the path versions with what changed and their AS
paths.

`GET /api/v1/paths` lists the traces, and `GET /api/v1/paths/<target>`
gives the hop table over a window (the last 10 minutes unless `from`/`to`
or `range` is given; `vantage` and `family` pick the trace): per TTL the
loss, sent, min, median, avg, max, last and jitter, the hop series' id for
its timeline (`/api/v1/series/<id>/data`), and who answered with their
share of the answers (ECMP), reverse DNS name and, given `asn_db`, AS
number, owner and country. Addresses that are never routed on the internet
are labelled (`private`, `cgnat`, `link_local`, `documentation`, `bogon`,
...) and get no AS lookup. `asn_db` is the `ip2asn-combined.tsv.gz` file
from <https://iptoasn.com> (gzipped or not), downloaded by you, so the
server makes no outside requests for it; it is read again when the file
changes. Names are looked up with the system resolver, cached for an hour.
Windows of more than a day, or past `trace_raw_days`, come from the hop
series (`"source": "hop_series"`): the same loss and RTTs, but no
responders. `ctl report path` shows the address classes and AS numbers
too.

Each trace keeps path versions: the routers it goes through. A sweep fits
the current version when every hop that answered is one of that hop's
routers; three sweeps in a row that do not fit, and agree with each other,
are a new version and a `route_changed` event (event ID 1100) with the
hops that changed, such as `hop 3: 192.0.2.3 -> 192.0.2.53`. Load balancing
(ECMP) is not a change: routers seen at one hop in the last 20 sweeps form
one set, and a new version learns its sets for its first 20 sweeps. A lost
reply is a wildcard. With `asn_db`, a new path through other AS numbers is
also an `as_path_changed` event (1101). Versions are kept in
`data_dir/paths/<id>.jsonl`; `GET /api/v1/paths/<target>/versions` lists
them, oldest first, with their AS path. An alert rule can watch for them:

```toml
[[alert]]
name = "route"
type = "route_changed"   # or "as_path_changed"
hold = "10m"             # clears once the new path held this long (1m to 24h)
```

Routelith also reads the hop table for you, the way an experienced
PingPlotter user would, and labels each hop (`diagnosis` in the path API,
the banner and Diagnosis column in the path view, the Diag column of
`routelith trace`):

| Label | Meaning |
| --- | --- |
| `ok` | Nothing to say. |
| `silent` | Never answers (sends no Time Exceeded); left out of the rest. |
| `rate_limited` | Loss or slow replies at this hop that later hops do not show: the router deprioritises replies to itself. Not a forwarding problem. |
| `origin` | Loss of at least 2 % starts here and every later hop, the destination included, loses at least half as much. |
| `downstream` | Carries an earlier origin's loss. |
| `distance` | The median rises by at least 5 ms and 25 % here and stays up to the destination, with a steady spread (p90 − p10): a long link. |
| `congestion` | The same, but the spread rises too: a variable, congested link. |

The first `origin` (else the first `congestion`) is the first bad hop,
named with its AS when `asn_db` is set, and each label carries its
reasoning in words, such as `loss 12 %, hops 6–8 from 0 % → replies to the
router itself are dropped`. The diagnosis needs at least 10 probes at the
last hop. It is a hint: the numbers stay next to it. An alert raised on a
traced target adds the diagnosis of the last ten minutes to its message
(`; path: First bad hop: hop 7, AS64501 ...`) when it names a bad or
rate-limited hop.

For a ticket with your ISP, the evidence report puts one window of a
trace in a single file: the hop table with names and AS numbers, the
diagnosis and its reasoning, the timelines of the destination and of the
first bad hop and the hop before it, the AS path, every route change with
what changed, and the alerts of the target. It comes as self-contained
HTML (graphs inline, nothing fetched) or as a PDF, from the path view's
"Evidence report" links (the shown range, or the window dragged on a
graph), `GET /api/v1/reports/evidence/<target>?range=3h&format=pdf`
(or `from`/`to` in Unix milliseconds; the last hour by default) or

```sh
routelith ctl report evidence -c routelith.toml --target uplink \
    --from 2026-11-29T14:00:00Z --to 2026-11-29T16:00:00Z --format pdf -o uplink.pdf
```

(`--last 3h` instead of `--from`; `--vantage` and `--family` as for
`ctl report path`). `anonymise=true` (`--anonymise`) shows private, CGNAT
and link-local hops as "private hop 3", in every table, graph title and
event, so the report can leave the company without your internal
addressing. The PDF is written by Routelith itself (A4, standard fonts,
graphs as images): no browser or PDF tool is needed.

`/metrics` has `routelith_path_hops`, `routelith_path_changes_total`,
`routelith_path_first_loss_hop` (the lowest hop from which loss reaches the
destination over the last 20 sweeps, 0 for none) and
`routelith_path_first_bad_hop` (the diagnosis's over the last ten minutes,
0 for none) per trace, with `routelith_path_first_bad_asn_info{asn,org}`
(always 1) when that hop's AS is known;
`prometheus_hops = true` in `[server]` adds each hop's
`routelith_path_hop_loss_ratio` and `routelith_path_hop_rtt_seconds` with a
`ttl` label.

`routelith trace <host>` traces from this machine with no server or
configuration (and no root or Administrator). In a terminal it shows a
live table, as mtr does: loss, sent, received and last, min, average,
median, max and standard deviation of the RTT per hop, its diagnosis label
(and the diagnosis line once there are 10 sweeps), every responder of
a load-balanced hop with its share, and names (reverse DNS) next to the
addresses. Keys: `p` pauses (and resumes), `r` resets the numbers, `n`
switches between names and addresses only, `q` quits and prints the
table. `--report` (or output that is not a terminal) prints the table
after `-c` sweeps (10 by default), `--json` as JSON; their layout is
stable for scripts. `-i` sets the interval (1 s), `-m` the highest TTL
(30), `-W` the timeout (2 s), `-4` / `-6` the family. The exit status is 0
when the destination answered, 1 when not, 2 when probes could not leave
this host.

`trace = "on_alert"` traces a target only while one of its alerts is
raised: the trace starts within one `trace_interval` of the round that
raised it (with the rest of that step) and stops `trace_hold` (10 min)
after the alert clears, with `trace_started` and `trace_stopped` events
(1102, 1103). Running on_alert traces count against `max_trace_targets`
and `max_pps` with the continuous ones; one that would go over is not
started, with a `trace_skipped` event (1104). In the path view of such a
target an operator or admin can press "Trace now" to trace it for 10
minutes (`POST /api/v1/paths/<target>/trace-now`, with `vantage` and
`family` like the path API). An agent's on_alert traces run the same way:
the server tells the agent to start one and renews it every minute while
it should run, so an agent that loses the server stops it within 5
minutes. They count against the agent's own budget (50 traces and its
`max_pps`) as if they always ran; an agent older than the server is not
given them.

Every alert on a traced target pins its trace: the sweeps from one
`trace_step` before the raise to `trace_hold` after the clear are copied
to `data_dir/pinned/<id>/` once the span has ended and kept 400 days, long
after the raw tier's 7, as evidence for an ISP ticket ("Trace now" pins its
10 minutes too). The path view lists them under "Pinned captures" with
their hop table and a download; `GET /api/v1/pinned` lists them (`target`,
`vantage`, `family` filter), `GET /api/v1/pinned/<id>` gives a pin's hop
table and `GET /api/v1/pinned/<id>/sweeps` every sweep as JSON.

When two or more traced targets of one vantage alert at once and the
problem starts at a hop their paths share, a `shared_hop` event (1105)
names that hop with its rDNS and ASN, the targets behind it and the
numbers that put it there; `shared_hop_cleared` (1106) follows when it no
longer explains them. The target alerts still fire. A target's problem
starts at the earliest hop from which every answering hop to the
destination shows it: loss at the rule's loss limit (5 % for rules not
about loss), or a median rise of at least half the destination's against
the half hour before the alert. So a router that rate limits its own
replies, or does not answer, does not hide or fake the start. It is
looked for every 15 s from the sweeps of the alerts' span (at most the
last 5 minutes).

History from SmokePing comes over with `routelith ctl import smokeping`,
with the server stopped. It reads `rrdtool dump` XML, so the RRD files can
be dumped on the SmokePing machine and copied over:

```console
$ rrdtool dump /var/lib/smokeping/Gateway.rrd > gateway.xml
$ routelith ctl import smokeping gateway.xml --target gateway --config routelith.toml
imported local/gateway/v4: 863 rounds (2025-11-20 to 2025-11-22), 4249 hourly and 197 daily points (2025-05-07 to 2025-11-19)
```

The newest archive (5-minute rows) becomes raw rounds and the older ones
hourly and daily points. Import a target before the server first measures
it, so its live rounds continue the imported history; a series that
already has data is refused, so import under another `--target` or
`--vantage` then.

```console
$ routelith check icmp example.net -c 5 -i 200ms
ICMP example.net (192.0.2.10): 5 samples, 56-byte payload
  #1    8.412 ms
  ...
--- 5 sent, 5 received, 0.0% loss
rtt min/median/p90/max = 8.305/8.398/8.512/8.512 ms
timing: kernel timestamps (ping socket), precision ±0.05 ms
```

On Linux, ICMP runs without root through ping sockets; the user's group must
be inside `net.ipv4.ping_group_range` (most distributions allow every group by
default). On Windows it uses the ICMP helper API and needs no privileges.

## UDP, one-way delay and DSCP

`probe = "udp"` measures UDP round trips in one of three modes:

- `mode = "reflector"` (the default, port 862): TWAMP-Light test packets
  (RFC 5357, unauthenticated) to a reflector: another Routelith, or a
  router that speaks TWAMP-Light. The round trip leaves out the time the
  reflector held the packet. Each round also gives the forward and return
  delay, stored as the child series `<target>#fwd` and `<target>#rev` and
  drawn under the target's graph. They are only as good as the two clocks:
  a round is flagged unsynced unless both ends say they are synchronised
  (on Linux from the kernel's NTP state; Windows always says it is not),
  and a negative delay from clocks out of step counts as 0.
- `mode = "echo"` (port 7): RFC 862 echo; a reply must match exactly.
- `mode = "unreachable"` (port 33434, Linux only): a closed port's ICMP
  port unreachable is the answer.

`dscp` (0 to 63, or `ef`, `af41`, `cs1`, `be` and so on) marks the test
packets. A Routelith reflector writes the DSCP the packets arrived with
into its answer; when it differs from the one sent, a `dscp_remarked`
event says so ("DSCP ef (46) sent, arrived as be (0)"), and
`dscp_restored` follows when it arrives unchanged again. Only Linux (and
other Unix) senders mark the packets: Windows ignores the request without
its QoS policy API, so a Windows vantage does no DSCP check. Only a Linux
reflector can read the DSCP that arrived; others answer without it. `size` is the UDP
payload (48 to 1472 bytes for a reflector, default 56); a reflector never
answers with more bytes than it got.

A `[reflector]` table, on the server or in an agent's `agent.toml`, runs
the reflector others measure against:

```toml
[reflector]
listen = ["0.0.0.0:862", "[::]:862"]   # a bare address takes port 862
max_pps = 1000            # answered per second, from everyone
per_source_pps = 100      # ... and from one source address
allow = ["192.0.2.0/24"]  # only these sources; empty answers everyone
```

It answers only well-formed test packets, from allowed sources, within
both rates; the rest are counted in
`routelith_reflector_packets_total{result="answered|rate_limited|denied|malformed"}`.
A minute with packets over the rate raises `reflector_overloaded`, and a
quiet minute `reflector_ok` (an agent prints them). Port 862 is below 1024:
on Linux the server needs `CAP_NET_BIND_SERVICE` (or pick a port of 1024
or more); Windows has no such limit, but its firewall must let UDP in.
`routelith reflect` runs a reflector in the foreground without a server,
and `routelith check udp HOST --dscp ef` measures one round:

```text
UDP reflector 192.0.2.10 (192.0.2.10) port 862: 5 samples, 56-byte payload, DSCP ef (46)
  ...
--- 5 sent, 5 received, 0.0% loss
rtt min/median/p90/max = 0.274/0.296/0.303/0.303 ms
one-way min/median/max = fwd 0.204/0.219/0.222 rev 0.070/0.074/0.083 ms (both clocks synchronised)
dscp ef (46) sent, arrived unchanged as ef (46)
```

## Agents

Agents measure from other sites and report to one server (milestone M3). The server accepts them on `listen_agents`, and a group's
`vantages` says who measures it:

```toml
[server]
vantage       = "home"
listen_agents = "0.0.0.0:4443"

[[group]]
name     = "erp"
vantages = ["home", "plant-genk"]   # the server and agent plant-genk
# vantages = ["*"]                  # every enrolled agent and the server
```

A group without `vantages` is measured by the server only. Agents get
their targets from the server when they connect; their series appear
under the agent's name. Groups with
`"*"` include agents enrolled before the server started, so restart the
server after enrolling a new agent for them, as after any configuration
change. An HTTP target's `ca_file` is read on the agent.

At first use the server creates its own CA in `data_dir/ca/`; keep
`ca.key` private. Enrolling an agent takes one token, made on the server:

```console
$ routelith ctl agent add plant-genk -c routelith.toml
Enrollment token for agent plant-genk, valid for 24h, works once:

rlt1-…
```

The agent needs only a small configuration file, `agent.toml`:

```toml
server   = "monitor.example.be:4443"
data_dir = "/var/lib/routelith-agent"
```

```console
$ routelith agent enroll -c agent.toml --token rlt1-…
$ routelith agent run -c agent.toml
```

The token carries the fingerprint of the server's CA, so the agent trusts
only that server, and the agent's private key never leaves it. `routelith
ctl agent list` shows enrolled agents and waiting tokens; `routelith ctl
agent revoke <name>` refuses an agent's certificate from then on and drops
its stream within 10 seconds. Enrolling an agent again (with a new token)
replaces its certificate. An admin logged in to the web UI can do both on
the Agents page too (`POST /api/v1/agents/enroll-token` with `{"name":
…}`, and `DELETE /api/v1/agents/<name>`).

An agent measures only what its own `allow` list lets it, whatever the
server asks, so a server that is broken into cannot turn agents into
scanners:

```toml
allow = ["10.0.0.0/8", "erp.example.be", "*.plant.example", "icmp", "tcp:443"]
```

Entries are addresses or networks, host names (or every name under a
domain with `*.`), and probe types with an optional port (`icmp`, `tcp`,
`tcp:443`, `dns`, `http:8080`). A target must match one entry of each
kind that the list has; no list allows everything. A target given by
host name and allowed only by a network is checked against the address
each round resolves to. Refused series are reported to the server and
shown in the UI, with why.

Every round an agent measures goes to its spool, `data_dir/spool/`, before
it is sent, and stays there until the server has stored it and synced it
to disk. While the server is unreachable the agent keeps measuring; when
it is back the agent sends the backlog in order, and the server drops any
round it already has, so an outage or a restart on either side loses
nothing and stores nothing twice. The spool is bounded at 512 MB or 30
days (`spool_max_mb`, `spool_max_days` in `agent.toml`); beyond that the
oldest rounds are dropped and the agent logs how many. Alerts raised or
cleared by a round more than 10 minutes old are marked late (`"late":
true` in JSON outputs, "late:" before the message elsewhere), so a replay
does not read as something happening now. The server keeps how far it got
with each agent in `data_dir/agents.json`.

The server keeps track of each agent. `/api/v1/agents` lists every
enrolled agent with whether it is connected, from where, its version, OS
and what it can measure, its clock offset, its spool size and backlog,
and rounds it lost. An agent that cannot send ICMP (no permission) or
does not know a probe type says so when it connects; the server leaves
those series out for it and lists them, with why, under `refused`.

Agents trace too: a traced target in a group an agent measures is traced
from the agent as well, and its path view, path versions, route-change
events and hop series appear under the agent's name (`?vantage=<agent>`
in the path API). The server sends the trace with the agent's other
assignments; the agent sends each sweep, and every `trace_step` a round
per hop, through its spool like any other round, so an outage loses no
sweeps. `max_trace_targets` counts per vantage. An agent traces only
when it may send ICMP (it then lists `trace` among what it can measure)
and only what its `allow` list lets it (`icmp` and the target's address),
at most 50 paths, within its `max_pps` and its own `trace_max_pps`; the rest are refused, with
why, like any series. Agents older than the server do not trace: the
server leaves their traces out and lists them as refused.
Every 30 seconds the server measures the agent's clock against its own,
NTP-style; an agent more than 100 ms off is flagged, as its timestamps
are then off by as much. Agents send a health snapshot (CPU, memory,
NIC errors) once a minute, kept in `data_dir/health/<agent>/` like the
server's own.

These go to the event log and the outputs, with the agent's name as
vantage:

| Event | When |
|---|---|
| `agent_enrolled` | An agent used its token. |
| `agent_connected` | First connection since the server started, or back after a reported outage. |
| `agent_disconnected` | Gone for more than 60 seconds (shorter drops are not reported). |
| `agent_revoked` | A revoked agent was turned away (once per server run). |
| `agent_clock_skew`, `agent_clock_ok` | Its clock went beyond 100 ms off, or came back. |
| `agent_rounds_lost` | Rounds it measured never arrived (its spool was full). |
| `mesh_peer_moved` | Where mesh peers measure its reflector changed (see [Meshes](#meshes-between-sites)). |

In the web UI, the overview has a column per vantage; an agent's column
head shows whether it is connected, and a series it refused says so. The
target view stacks one graph per vantage, with "Same y-axis for every
graph" to compare them, and shows each vantage's health. The Agents page
lists every agent with its status, version, OS, timing, clock offset,
spool backlog, lost rounds and last contact, and the series it does not
measure. `/api/v1/health?vantage=<agent>` gives an agent's health
snapshots.

`/metrics` adds `routelith_agent_connected`,
`routelith_agent_clock_offset_seconds`, `routelith_agent_spool_bytes` and
`routelith_agent_rounds_lost_total`, each with an `agent` label.

An alert rule can ask for agreement between vantages, so a problem at
one site does not read as the target being down:

```toml
[[alert]]
name = "down-everywhere"
metric = "loss"
condition = ">= 100%"
for = "2 rounds"
min_vantages = 2   # raised when 2 or more vantages match at once
```

The rule still runs on each vantage's series, but only one alert is
raised per target and family, when `min_vantages` or more vantages match
at the same time, and it clears when fewer do. The server counts, and so
does an agent while it is connected; one gone for more than 60 seconds
(when `agent_disconnected` is logged) no longer does, so a short
reconnect does not clear an alert and raise it again. The alert names
the vantages that matched ("2 of 3 vantages match (home, plant-genk)"),
its event has them under `vantages` and the server's own vantage, and
the UI shows them next to it. For three minutes after the server starts,
a raised alert is not cleared just because an agent has not reconnected
yet. A target measured from fewer vantages than the rule needs never
raises it, and the server says so at start.

## Meshes between sites

A `[[mesh]]` has every agent of a group measure every other one's
reflector, so a WAN, SD-WAN or OT network between sites is watched in
both directions without listing a target per pair (§9.4):

```toml
[[group]]
name     = "sites"
vantages = ["genk", "gent", "hasselt"]   # or ["*"]: every enrolled agent

[[mesh]]
name  = "wan"
group = "sites"
probe = "udp"      # TWAMP-Light, the only probe a mesh takes
dscp  = "af41"     # optional, as for a udp target
step  = "60s"      # step, pings, spread, timeout, size, alerts: as for a target
# family = "v6"    # "v4" (the default) or "v6"
```

Each agent of the mesh needs a `[reflector]` in its `agent.toml`. It
tells the server where the reflector listens when it connects, and the
server has the others measure it there, at the address it connects from:

```toml
[reflector]
listen    = "0.0.0.0:862"
advertise = "203.0.113.5:862"   # optional: where peers reach it, if not
                                # where the server sees it connect from (NAT)
```

Each ordered pair is a series of the agent that measures, named
`mesh:<mesh>/<peer>` (with its `#fwd` and `#rev` one-way delays), so a
mesh of n agents has n × (n − 1) series; a mesh takes at most 50 agents.
The server's own vantage is never part of a mesh. Pairs follow the
agents while the server runs: when an agent connects from a new address,
starts or stops running a reflector, or is revoked, the others get a new
snapshot within a few seconds, and the event log says so
(`mesh_peer_moved`, event ID 1204). A pair to an agent that has not
connected since the server started, runs no reflector or is revoked is
listed as refused, with why. Agents named later in the group, or
enrolled later for `"*"`, join after a restart. Each agent's `allow`
list and its reflector's `allow` still apply: allow the other sites'
addresses (and `udp`) in both.

The overview draws each mesh as a matrix, a row per agent that measures
and a column per agent measured; a cell opens the peer's graphs from
every agent.

## Running as a service

**Linux (systemd):** `packaging/linux/routelith.service` runs
`routelith server --config /etc/routelith/routelith.toml` as a transient
user (`DynamicUser=yes`) that can write only `/var/lib/routelith`, so set
`data_dir = "/var/lib/routelith"`. Installation steps are at the top of the
unit file. ICMP needs no capabilities; see `60-routelith-ping.conf` if your
system keeps `net.ipv4.ping_group_range` closed.

**Windows:** the MSI (`cargo wix -p routelith`, WiX Toolset 3) installs
`routelith.exe` in `Program Files\Routelith\bin`, a starter configuration in
`C:\ProgramData\Routelith\routelith.toml`, and the `Routelith` service, which
runs as `LocalService`, starts with Windows and is restarted after a
failure. Its log is `C:\ProgramData\Routelith\routelith.log`. Without the MSI,
`routelith service install --config <file>` (as Administrator) registers the
same service and `routelith service uninstall` removes it. The service runs
the `routelith.exe` you install it from, so copy it out of `target\release`
first (for example to `C:\Program Files\Routelith\bin`): a rebuild replaces
that file and the access granted to `LocalService` with it, and the service
then fails to start. Keep the configuration, `data_dir` and log outside your
user profile too, for example under `C:\ProgramData\Routelith`. The MSI is
not signed yet.

**Agents** use the same binary (§21.7 G14). On Linux,
`packaging/linux/routelith-agent.service` runs `routelith agent run
--config /etc/routelith/agent.toml` the same way, writing only
`/var/lib/routelith-agent` (`data_dir = "/var/lib/routelith-agent"` in
`agent.toml`). With a dynamic user, enroll as that user, so the service can
read the identity it writes:

```console
$ sudo systemd-run --pipe --wait --quiet -p DynamicUser=yes -p User=routelith-agent \
    -p StateDirectory=routelith-agent \
    /usr/bin/routelith agent enroll -c /etc/routelith/agent.toml --token rlt1-…
$ sudo systemctl enable --now routelith-agent
```

On a server that runs from `routelith.service`, run `ctl agent` commands
the same way, as `-p User=routelith -p StateDirectory=routelith`, or make
tokens on the web UI's Agents page. On Windows, enroll first, then
`routelith service install --agent --config C:\ProgramData\Routelith\agent.toml`
(as Administrator) registers the `RoutelithAgent` service, which runs as
`LocalService` and logs to `routelith-agent.log` next to its configuration;
`routelith service uninstall --agent` removes it. `data_dir` must be an
absolute path, and the install refuses an agent that is not enrolled yet.
The MSI installs the server only.

## Layout

| Path | Contents |
| --- | --- |
| `bin/routelith` | The single binary and its subcommands; `wix/` builds the MSI |
| `packaging/linux` | systemd unit and an optional sysctl drop-in |
| `crates/rl-core` | Domain types: targets, rounds, samples, config schema |
| `crates/rl-sys` | All `unsafe` and OS FFI (the only crate allowed `unsafe`) |
| `crates/rl-probe` | The `Probe` trait and probe implementations |
| `crates/rl-sched` | Round scheduler, phase spreading, rate limiting |
| `crates/rl-store` | smokestore: WAL, day segments, codecs, rollups, health and event logs |
| `crates/rl-render` | Smoke-graph algorithm, SVG rendering and PNG (resvg, embedded Liberation Sans under `fonts/`) |
| `crates/rl-alert` | Alert engine: thresholds with hysteresis, SmokePing patterns |
| `crates/rl-web` | HTTP server: REST API, `/metrics`, the web UI (plain JS in `ui/`) |
| `crates/rl-out` | Outputs: syslog (UDP, TCP, TLS) and JSON-lines files, each with its own queue |
| `crates/rl-fed` | Agents: gRPC protocol (`proto/`, generated code checked in; `gen/` regenerates it), server CA, enrollment |

Later milestones add `rl-path` and `rl-reflector`.

## Building

Requires Rust 1.85 or newer.

```sh
cargo build --release
cargo test --workspace
```

See [DEVELOPMENT.md](DEVELOPMENT.md) for tests, CI, ICMP permissions and
trying Routelith by hand on Linux and Windows.

Supported platforms: Linux x86_64 (glibc and static musl) and Windows x86_64.
macOS is compiled in CI but not a primary target.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).
