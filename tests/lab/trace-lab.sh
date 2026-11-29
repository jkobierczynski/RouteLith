#!/usr/bin/env bash
# Tracer lab for `routelith trace` (architecture doc §21.10, "Tracer").
#
# Runs in a fresh network namespace, so it touches nothing on the host. A
# TUN device carries a fake multi-hop path (tests/lab/pathsim.py): routers
# 192.0.2.1… / 2001:db8:2::1… answer with Time Exceeded, the destination
# 198.51.100.10 / 2001:db8:100::10 with echo replies, each hop 2 ms further
# away. The trace runs as an unprivileged user (nobody, no capabilities),
# for IPv4 and IPv6, and the script checks:
#   - every hop's responder, and the destination at hop 5
#   - 30 % loss on hop 3 only (a router that rate-limits its ICMP), and
#     20 % loss from hop 3 on (loss on the link), each within 5 points
#   - each hop's median RTT within 0.5 ms of its configured delay
# Then `routelith server` traces the rate-limited path continuously, with
# hop 2 load-balanced over two routers. The path API answers while it runs
# (each hop labelled "documentation", both routers at hop 2); switching the
# route from hop 3 on gives one route_changed event within 3 sweeps with
# the right diff, and its alert, and the ECMP hop none (§21.10 "Route
# change"). `ctl report path` reads the hop series and raw sweeps back:
# 30 % loss on hop 3's series only (§21.10 "Hop series"), every sweep kept.
# Each of these traces is diagnosed (§21.11 H2): the rate-limited hop is
# `rate_limited` with no bad hop, the lossy link names hop 4 as `origin`, a
# constant 20 ms step at hop 3 is `distance` and a variable one there is
# `congestion`, the first bad hop. `ctl report evidence` writes the hour as
# HTML and PDF (§21.11 H4).
# The fake path's random loss is seeded, so a run is repeatable.
#
# Works where veth and netem are missing (the cloud sandbox), as long as
# /dev/net/tun exists. Needs root, python3, iproute2 and setpriv.
#
# Usage: sudo tests/lab/trace-lab.sh path/to/routelith
set -euo pipefail

BIN=$(realpath "${1:?usage: $0 path/to/routelith}")
HERE=$(cd "$(dirname "$0")" && pwd)
SWEEPS=${SWEEPS:-300}
UI_PORT=${UI_PORT:-18080}
SERVER_SECS=${SERVER_SECS:-150}
AGENT_PORT=${AGENT_PORT:-18443}
RTT_TOL_MS=${RTT_TOL_MS:-0.5}
# The simulator is a Python script, so its replies are only as punctual as
# the machine is idle. In CI (CI is set) an RTT off by more than
# RTT_TOL_MS fails; elsewhere it is a warning, and only an RTT off by a
# whole hop's delay fails. RTT_STRICT=1 or 0 overrides.
if [[ -n ${CI:-} ]]; then RTT_STRICT=${RTT_STRICT:-1}; else RTT_STRICT=${RTT_STRICT:-0}; fi
export RTT_STRICT

if [[ ${RL_TRACE_LAB_INNER:-} != 1 ]]; then
    exec env RL_TRACE_LAB_INNER=1 unshare --net "$0" "$@"
fi

ip link set lo up
echo "0 2147483647" > /proc/sys/net/ipv4/ping_group_range
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > "$f"; done
ip tuntap add dev rltun0 mode tun
# Some kernels (the cloud sandbox's) have no IPv6 at all.
FAMILIES="4 6"
if [[ ! -d /proc/sys/net/ipv6 ]]; then
    echo "SKIP ipv6: this kernel has no IPv6"
    FAMILIES=4
fi

SIM=
OUT=$(mktemp -d)
cleanup() {
    [[ -n $SIM ]] && kill "$SIM" 2>/dev/null || true
    [[ -n ${AGENT:-} ]] && kill "$AGENT" 2>/dev/null || true
    [[ -n ${SERVER:-} ]] && kill "$SERVER" 2>/dev/null || true
    rm -rf "$OUT"
}
trap cleanup EXIT

start_sim() {
    [[ -n $SIM ]] && { kill "$SIM" 2>/dev/null || true; wait "$SIM" 2>/dev/null || true; }
    ip link set rltun0 down
    env "$@" python3 "$HERE/pathsim.py" rltun0 &
    SIM=$!
    sleep 0.5
    ip link set rltun0 up
    ip addr replace 10.99.0.1/24 dev rltun0
    ip route replace 198.51.100.0/24 dev rltun0
    if [[ $FAMILIES == *6* ]]; then
        ip -6 addr replace 2001:db8:99::1/64 dev rltun0 nodad
        ip -6 route replace 2001:db8:100::/64 dev rltun0
    fi
}

# check NAME JSON HOPS LOSSES(space-separated, percent per hop) DEST
check() {
    python3 - "$@" <<'EOF'
import json, os, sys
name, path, hops, losses, dest, tol, delay = sys.argv[1:8]
r = json.load(open(path))
hops, tol, delay = int(hops), float(tol), float(delay)
want_loss = [float(x) for x in losses.split()]
fail = []
warn = []
got = r["hops"]
if len(got) != hops:
    fail.append(f"{len(got)} hops, want {hops}")
if not r["reached"]:
    fail.append("destination not reached")
for i, h in enumerate(got[:hops]):
    ttl = i + 1
    v6 = ":" in dest
    want = dest if ttl == hops else (f"2001:db8:2::{ttl:x}" if v6 else f"192.0.2.{ttl}")
    addrs = [x["addr"] for x in h["responders"]]
    if addrs != [want]:
        fail.append(f"hop {ttl}: responders {addrs}, want [{want}]")
    loss = 100.0 * (h["sent"] - h["received"]) / h["sent"]
    if abs(loss - want_loss[i]) > 5:
        fail.append(f"hop {ttl}: loss {loss:.1f} %, want {want_loss[i]:.0f} % +- 5")
    med = (h["median_us"] or 0) / 1000.0
    exp = delay * ttl
    off = abs(med - exp)
    if off > tol and (os.environ.get("RTT_STRICT") == "1" or off > delay):
        fail.append(f"hop {ttl}: median {med:.3f} ms, want {exp:.1f} +- {tol} ms")
    elif off > tol:
        warn.append(f"hop {ttl}: median {med:.3f} ms, want {exp:.1f} +- {tol} ms")
    print(f"  {name} hop {ttl}: {','.join(addrs) or '???'} loss {loss:5.1f} % median {med:.3f} ms")
if warn:
    print(f"WARN {name}: RTT off (the simulator's timing on a busy machine; "
          f"fails in CI or with RTT_STRICT=1): " + "; ".join(warn))
if fail:
    print(f"FAIL {name}: " + "; ".join(fail))
    sys.exit(1)
print(f"PASS {name}")
EOF
}

# diag NAME JSON LABELS(space-separated, per hop) FIRST_BAD(0 = none)
diag() {
    python3 - "$@" <<'EOF'
import json, sys
name, path, labels, first = sys.argv[1:5]
d = json.load(open(path)).get("diagnosis")
if d is None:
    print(f"FAIL {name} diagnosis: none")
    sys.exit(1)
got = [h["label"] for h in d["hops"]]
want = labels.split()
bad = d.get("first_bad_hop") or 0
print(f"  {name}: {' '.join(got)}; {d['summary']}")
if got != want or bad != int(first):
    print(f"FAIL {name} diagnosis: labels {got} first bad {bad}, want {want} first bad {first}")
    sys.exit(1)
print(f"PASS {name} diagnosis")
EOF
}

run_trace() { # FAMILY DEST OUTFILE
    setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all \
        "$BIN" trace --json -c "$SWEEPS" -i 100ms -W 1s "$1" "$2" > "$3"
}

status=0
start_sim HOPS=5 LOSSY=3 LOSS=0.3 FORWARD_LOSS=0 HOP_DELAY_MS=2 SEED=1
for fam in $FAMILIES; do
    dest=198.51.100.10; [[ $fam == 6 ]] && dest=2001:db8:100::10
    run_trace "-$fam" "$dest" "$OUT/rate-$fam.json" || true
    check "ipv$fam rate-limited hop" "$OUT/rate-$fam.json" 5 "0 0 30 0 0" "$dest" "$RTT_TOL_MS" 2 || status=1
    diag "ipv$fam rate-limited hop" "$OUT/rate-$fam.json" "ok ok rate_limited ok ok" 0 || status=1
done

start_sim HOPS=5 LOSSY=3 LOSS=0 FORWARD_LOSS=0.2 HOP_DELAY_MS=2 SEED=2
for fam in $FAMILIES; do
    dest=198.51.100.10; [[ $fam == 6 ]] && dest=2001:db8:100::10
    run_trace "-$fam" "$dest" "$OUT/link-$fam.json" || true
    check "ipv$fam lossy link" "$OUT/link-$fam.json" 5 "0 0 0 20 20" "$dest" "$RTT_TOL_MS" 2 || status=1
    diag "ipv$fam lossy link" "$OUT/link-$fam.json" "ok ok ok origin downstream" 4 || status=1
done

# Latency steps from hop 3 on: constant (a long link), then variable (a
# congested one). Only the diagnosis is checked; IPv4 is enough.
start_sim HOPS=5 LOSSY=0 LOSS=0 HOP_DELAY_MS=2 STEP_HOP=3 STEP_MS=20 SEED=4
run_trace -4 198.51.100.10 "$OUT/step.json" || true
diag "distance step" "$OUT/step.json" "ok ok distance ok ok" 0 || status=1
start_sim HOPS=5 LOSSY=0 LOSS=0 HOP_DELAY_MS=2 STEP_HOP=3 STEP_MS=5 JITTER_MS=40 SEED=5
run_trace -4 198.51.100.10 "$OUT/congestion.json" || true
diag "congestion step" "$OUT/congestion.json" "ok ok congestion ok ok" 3 || status=1

# The server: a continuous trace at 0.5 s with 10 s hop rounds, hop 2
# load-balanced over two routers; 20 s before the end the route switches
# from hop 3 on. An agent, "edge", traces the same path for the server
# (§21.9 P10): its sweeps and hop rounds come in over the agent stream.
# "dest2", the same path, is traced on alert (§21.9 P12) from both: its
# alert "always" raises on the first round, which starts the trace (the
# agent's when the server tells it) and pins it. Behind the same routers,
# "sa" and "sb" lose 30 % from hop 3 on and "sc" at its destination only
# (§21.9 P13): one shared_hop names hop 3 for sa and sb, none for sc.
start_sim HOPS=5 LOSSY=3 LOSS=0.3 HOP_DELAY_MS=2 SEED=3 ECMP_HOP=2 SWITCH_FROM=3 \
    DESTS=10,11,12,13 FORWARD_LOSS=0.3 FORWARD_LOSS_DESTS=11,12 DEST_LOSS=13:0.3
# nobody needs to reach the data directory inside mktemp's 0700 folder.
chmod 755 "$OUT"
mkdir "$OUT/data" "$OUT/agent"
chown 65534:65534 "$OUT/data" "$OUT/agent"
cat > "$OUT/server.toml" <<EOF
[server]
data_dir = "$OUT/data"
vantage = "home"
listen_ui = "127.0.0.1:$UI_PORT"
listen_agents = "127.0.0.1:$AGENT_PORT"
anonymous = true

[defaults]
step = "60s"
pings = 5

[[alert]]
name = "route"
type = "route_changed"
hold = "1m"

[[alert]]
name = "always"
metric = "median"
condition = "> 0ms"
for = "1 rounds"

[[group]]
name = "lab"
vantages = ["home", "edge"]
alerts = ["route"]

  [[group.target]]
  name = "dest"
  host = "198.51.100.10"
  trace = "continuous"
  trace_interval = "500ms"
  trace_step = "10s"
  max_ttl = 8

[[group]]
name = "lab2"
vantages = ["home", "edge"]
alerts = ["always"]

  [[group.target]]
  name = "dest2"
  host = "198.51.100.10"
  step = "10s"
  trace = "on_alert"
  trace_interval = "500ms"
  trace_step = "10s"
  trace_hold = "20s"
  max_ttl = 8

[[alert]]
name = "lossy"
metric = "loss"
condition = "> 5%"
# 30 % loss over 20 pings: a round with one lost (5 %) would clear and
# re-raise it, and with it the shared hop; clear only on a clean round.
clear = "< 1%"
for = "1 rounds"

[[group]]
name = "lab3"
alerts = ["lossy"]
step = "10s"
pings = 20
spread = "5s"
trace = "continuous"
trace_interval = "500ms"
trace_step = "10s"
max_ttl = 8

  [[group.target]]
  name = "sa"
  host = "198.51.100.11"

  [[group.target]]
  name = "sb"
  host = "198.51.100.12"

  [[group.target]]
  name = "sc"
  host = "198.51.100.13"
EOF
as_nobody() { setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all "$@"; }
TOKEN=$(as_nobody "$BIN" ctl agent add edge -c "$OUT/server.toml" | grep -o 'rlt1-[^ ]*')
echo lab-password | as_nobody "$BIN" ctl user add op --role operator --password-stdin -c "$OUT/server.toml" > /dev/null || status=1
printf 'server = "127.0.0.1:%d"\ndata_dir = "%s/agent"\n' "$AGENT_PORT" "$OUT" > "$OUT/agent.toml"
# Started directly (not through as_nobody), so $! is the process itself.
setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all \
    "$BIN" server -c "$OUT/server.toml" --stats-interval 0 2> "$OUT/server.log" &
SERVER=$!
sleep 2
as_nobody "$BIN" agent enroll -c "$OUT/agent.toml" --token "$TOKEN" > /dev/null || status=1
setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all \
    "$BIN" agent run -c "$OUT/agent.toml" 2> "$OUT/agent.log" &
AGENT=$!
sleep $((SERVER_SECS - 22))
# The path API while the server runs: the same hops, each labelled
# "documentation" (the lab's addresses are RFC 5737 ones), and both of
# hop 2's routers.
for vantage in home edge; do
python3 - "$UI_PORT" "$vantage" <<'APIEOF' || status=1
import json, sys, urllib.request
vantage = sys.argv[2]
url = f"http://127.0.0.1:{sys.argv[1]}/api/v1/paths/dest?range=3h&vantage={vantage}"
r = json.load(urllib.request.urlopen(url, timeout=10))
hops = r["hops"]
fail = []
if r["trace"]["vantage"] != vantage:
    fail.append(f"the trace of vantage {r['trace']['vantage']}")
if r["source"] != "sweeps" or [h["ttl"] for h in hops] != [1, 2, 3, 4, 5]:
    fail.append(f"source {r['source']}, hops {[h['ttl'] for h in hops]}")
for h in hops:
    classes = {x["class"] for x in h["responders"]}
    if classes != {"documentation"}:
        fail.append(f"hop {h['ttl']}: classes {classes}")
    if "series" not in h:
        fail.append(f"hop {h['ttl']}: no hop series id")
ecmp = sorted(x["addr"] for x in hops[1]["responders"])
if ecmp != ["192.0.2.102", "192.0.2.2"]:
    fail.append(f"hop 2 responders {ecmp}, want 192.0.2.2 and 192.0.2.102")
if not hops[-1]["is_dest"]:
    fail.append("the last hop is not the destination")
# Hop 3 drops its own replies only (§21.11 H2).
d = r.get("diagnosis") or {}
labels = [h["label"] for h in d.get("hops", [])]
if labels != ["ok", "ok", "rate_limited", "ok", "ok"] or d.get("first_bad_hop"):
    fail.append(f"diagnosis {labels}, first bad hop {d.get('first_bad_hop')}: {d.get('summary')}")
if fail:
    print(f"FAIL path API from {vantage}: " + "; ".join(fail))
    sys.exit(1)
print(f"PASS path API from {vantage} ({r['sweeps']} sweeps, hop 3 loss {hops[2]['loss_pct']:.1f} %)")
APIEOF
done
# The on_alert trace from each vantage: started by its alert within a
# step and an interval, with sweeps, a pin still open, and "Trace now" for
# operators only.
python3 - "$UI_PORT" <<'ALERTEOF' || status=1
import base64, json, sys, urllib.error, urllib.request
base = f"http://127.0.0.1:{sys.argv[1]}/api/v1"
get = lambda path: json.load(urllib.request.urlopen(base + path, timeout=10))
def post(target, vantage, auth):
    req = urllib.request.Request(f"{base}/paths/{target}/trace-now?vantage={vantage}", method="POST", data=b"")
    if auth:
        req.add_header("Authorization", "Basic " + base64.b64encode(b"op:lab-password").decode())
    try:
        return urllib.request.urlopen(req, timeout=10).status
    except urllib.error.HTTPError as e:
        return e.code
ev = get("/events?target=dest2&limit=500")["events"]
status = 0
for vantage in ("home", "edge"):
    fail = []
    mine = [e for e in ev if e.get("vantage") == vantage]
    raised = [e for e in mine if e["kind"] == "alert_raised" and e.get("rule") == "always"]
    started = [e for e in mine if e["kind"] == "trace_started"]
    if len(raised) != 1 or len(started) != 1:
        fail.append(f"{len(raised)} raises and {len(started)} trace starts, want 1 each")
    elif not 0 <= started[0]["t"] - raised[0]["t"] <= 10_000 + 1_000:
        fail.append(f"trace started {started[0]['t'] - raised[0]['t']} ms after the alert's round")
    r = get(f"/paths/dest2?range=3h&vantage={vantage}")
    if r["trace"]["mode"] != "on_alert" or not r["trace"].get("running"):
        fail.append(f"trace {r['trace']}")
    if r["sweeps"] < 10 or [h["ttl"] for h in r["hops"]] != [1, 2, 3, 4, 5]:
        fail.append(f"{r['sweeps']} sweeps, hops {[h['ttl'] for h in r['hops']]}")
    pins = get(f"/pinned?target=dest2&vantage={vantage}")["pinned"]
    if len(pins) != 1 or pins[0]["rule"] != "always" or pins[0]["to_ms"] is not None:
        fail.append(f"pins {pins}")
    codes = (post("dest2", vantage, True), post("dest2", vantage, False), post("dest", vantage, True))
    if codes != (200, 403, 409):
        fail.append(f"trace-now answered {codes}, want (200, 403, 409)")
    if fail:
        print(f"FAIL on_alert trace from {vantage}: " + "; ".join(fail))
        status = 1
        continue
    print(f"PASS on_alert trace from {vantage} ({started[0]['t'] - raised[0]['t']} ms after the alert's round, {r['sweeps']} sweeps, pin {pins[0]['id']})")
sys.exit(status)
ALERTEOF
# The shared hop: one, hop 3 (192.0.2.3), for sa and sb; sc alerts, alone.
python3 - "$UI_PORT" <<'SHAREDEOF' || status=1
import json, sys, urllib.request
base = f"http://127.0.0.1:{sys.argv[1]}/api/v1"
ev = json.load(urllib.request.urlopen(f"{base}/events?limit=1000", timeout=10))["events"]
shared = [e for e in ev if e["kind"] == "shared_hop"]
fail = []
if len(shared) != 1:
    fail.append(f"{len(shared)} shared_hop events, want 1: {[e['message'] for e in shared]}")
else:
    e = shared[0]
    if e.get("to") != "192.0.2.3" or e.get("targets") != ["sa", "sb"] or e["vantage"] != "home":
        fail.append(f"shared hop {e.get('to')} for {e.get('targets')} from {e['vantage']}")
if not any(e["kind"] == "alert_raised" and e.get("target") == "sc" for e in ev):
    fail.append("no alert for sc")
if fail:
    print("FAIL shared hop: " + "; ".join(fail))
    sys.exit(1)
print(f"PASS shared hop ({shared[0]['message']})")
SHAREDEOF
# The diagnosis on /metrics (§21.11 H3): loss from hop 3 on for sa, at
# the destination (hop 5) only for sc, none for dest's rate-limited hop.
python3 - "$UI_PORT" <<'METRICSEOF' || status=1
import re, sys, urllib.request
body = urllib.request.urlopen(f"http://127.0.0.1:{sys.argv[1]}/metrics", timeout=10).read().decode()
got = {}
for m in re.finditer(r'^routelith_path_first_bad_hop\{([^}]*)\} (\S+)$', body, re.M):
    labels = dict(re.findall(r'(\w+)="([^"]*)"', m.group(1)))
    if labels.get("vantage") == "home":
        got[labels["target"]] = float(m.group(2))
want = {"sa": 3, "sb": 3, "sc": 5, "dest": 0}
bad = {t: got.get(t) for t, v in want.items() if got.get(t) != v}
if bad:
    print(f"FAIL first bad hop on /metrics: {bad}, want {want}")
    sys.exit(1)
print(f"PASS first bad hop on /metrics ({got})")
METRICSEOF
# Switch the route: one route_changed within 3 sweeps (1.5 s) with the
# right diff, its alert, and no change before it from hop 2's ECMP.
SWITCH_MS=$(date +%s%3N)
kill -USR1 "$SIM"
sleep 20
for vantage in home edge; do
python3 - "$UI_PORT" "$SWITCH_MS" "$vantage" <<'ROUTEEOF' || status=1
import json, sys, urllib.request
base = f"http://127.0.0.1:{sys.argv[1]}/api/v1"
switch = int(sys.argv[2])
vantage = sys.argv[3]
ev = json.load(urllib.request.urlopen(f"{base}/events?target=dest&limit=500", timeout=10))["events"]
ev = [e for e in ev if e.get("vantage") == vantage]
fail = []
routes = [e for e in ev if e["kind"] == "route_changed"]
want = "hop 3: 192.0.2.3 -> 192.0.2.53; hop 4: 192.0.2.4 -> 192.0.2.54"
if len(routes) != 1:
    fail.append(f"{len(routes)} route_changed events, want 1: {[e['message'] for e in routes]}")
else:
    e = routes[0]
    if not switch - 1000 <= e["t"] <= switch + 3000:
        fail.append(f"route_changed at {e['t'] - switch} ms after the switch")
    if want not in e["message"]:
        fail.append(f"diff {e['message']!r}, want {want!r}")
if not any(e["kind"] == "alert_raised" and e.get("rule") == "route" for e in ev):
    fail.append("no alert_raised for the route rule")
v = json.load(urllib.request.urlopen(f"{base}/paths/dest/versions?vantage={vantage}", timeout=10))["versions"]
if len(v) != 2 or v[0]["hops"][1] != ["192.0.2.2", "192.0.2.102"] or not v[1]["current"]:
    fail.append(f"versions {[(x['version'], x['hops']) for x in v]}")
if fail:
    print(f"FAIL route change from {vantage}: " + "; ".join(fail))
    sys.exit(1)
print(f"PASS route change from {vantage} ({routes[0]['t'] - switch} ms after the switch: {want})")
ROUTEEOF
done
kill -INT "$AGENT" 2>/dev/null || true
wait "$AGENT" || true
AGENT=
kill -INT "$SERVER" 2>/dev/null || true
if ! wait "$SERVER"; then
    echo "FAIL server exited with an error"
    status=1
fi
cat "$OUT/server.log"
grep -E "configuration|refused|error" "$OUT/agent.log" | sed 's/^/agent: /' || true
SERVER=
setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all \
    "$BIN" ctl report path -c "$OUT/server.toml" --target dest --last 1h --json > "$OUT/path.json" || status=1
python3 - "$OUT/path.json" "$SERVER_SECS" <<'EOF' || status=1
import json, sys
r = json.load(open(sys.argv[1]))
secs = int(sys.argv[2])
fail = []
hops = r["hops"]
if [h["ttl"] for h in hops] != [1, 2, 3, 4, 5]:
    fail.append(f"hop series {[h['ttl'] for h in hops]}, want 1 to 5")
want = [0, 0, 30, 0, 0]
for h in hops[:5]:
    w = want[h["ttl"] - 1]
    # The seed does not fix the draws here: five targets and the agent
    # share pathsim's generator in whatever order their probes come. Allow
    # four standard deviations of the binomial (at least 5 points): 30 %
    # of ~280 probes is +- 2.7 points per deviation.
    n = max(h["sent"], 1)
    tol = max(5.0, 400 * ((w / 100) * (1 - w / 100) / n) ** 0.5)
    if abs(h["loss_pct"] - w) > tol:
        fail.append(f"hop {h['ttl']}: loss {h['loss_pct']:.1f} %, want {w} % +- {tol:.1f}")
    addrs = sorted(x["addr"] for x in h["responders"])
    t = h["ttl"]
    # Hop 2 is load-balanced; hops 3 and 4 switched routers.
    exp = {1: ["192.0.2.1"], 2: ["192.0.2.102", "192.0.2.2"], 3: ["192.0.2.3", "192.0.2.53"],
           4: ["192.0.2.4", "192.0.2.54"], 5: ["198.51.100.10"]}[t]
    if addrs != exp:
        fail.append(f"hop {t}: responders {addrs}, want {exp}")
    med = (h["median_us"] or 0) / 1000
    print(f"  server hop {h['ttl']}: {','.join(addrs)} loss {h['loss_pct']:5.1f} % "
          f"of {h['sent']} median {med:.3f} ms")
# Sweeps start on 10 s steps: the first may wait up to a step.
if r["sweeps"] < (secs - 12) * 2:
    fail.append(f"{r['sweeps']} raw sweeps, want at least {(secs - 12) * 2}")
if fail:
    print("FAIL server trace: " + "; ".join(fail))
    sys.exit(1)
print(f"PASS server trace ({r['sweeps']} sweeps, {r['rounds']} hop rounds)")
EOF

# The evidence report of the same hour (§21.11 H4), as HTML and PDF.
mkdir -p "$OUT/reports" && chown 65534:65534 "$OUT/reports"
setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all \
    "$BIN" ctl report evidence -c "$OUT/server.toml" --target dest --last 1h -o "$OUT/reports/evidence.html" || status=1
setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all \
    "$BIN" ctl report evidence -c "$OUT/server.toml" --target dest --last 1h --format pdf -o "$OUT/reports/evidence.pdf" || status=1
python3 - "$OUT/reports/evidence.html" "$OUT/reports/evidence.pdf" <<'EOF' || status=1
import sys
html = open(sys.argv[1], encoding="utf-8").read()
pdf = open(sys.argv[2], "rb").read()
fail = []
for want in ["Path evidence: dest", "192.0.2.3", "198.51.100.10", "Route changes", "<svg"]:
    if want not in html:
        fail.append(f"{want!r} not in the HTML report")
for bad in ["<script", "src=\"http", "<link"]:
    if bad in html:
        fail.append(f"{bad!r} in the HTML report")
if not (pdf.startswith(b"%PDF-1.") and pdf.rstrip().endswith(b"%%EOF")):
    fail.append(f"the PDF is not one ({len(pdf)} bytes)")
if fail:
    print("FAIL evidence report: " + "; ".join(fail))
    sys.exit(1)
print(f"PASS evidence report (HTML {len(html)} bytes, PDF {len(pdf)} bytes)")
EOF

exit $status
