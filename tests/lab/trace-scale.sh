#!/usr/bin/env bash
# Trace scale test (architecture doc §21.10 "Scale"): one agent traces 50
# paths at a 2.5 s interval for a server, and must stay under 5 % of one
# core and 40 MB peak RSS while every trace's sweeps reach the server.
#
# Like trace-lab.sh it runs in a fresh network namespace: a TUN device
# carries a fake 5-hop path (tests/lab/pathsim.py) to 50 destinations,
# 198.51.100.20 to .69. The server and the agent run as nobody, with no
# capabilities. The simulator is not counted.
#
# Needs root, python3, iproute2, setpriv and curl; Linux only. On Windows
# the same limits are a hand test (see the M3.5 step 9 hand-test file).
#
# Usage: sudo tests/lab/trace-scale.sh path/to/routelith [seconds]
set -euo pipefail

BIN=$(realpath "${1:?usage: $0 path/to/routelith [seconds]}")
SECS=${2:-120}
HERE=$(cd "$(dirname "$0")" && pwd)
TRACES=50
MAX_CPU_PCT=5
MAX_RSS_KB=$((40 * 1024))
UI_PORT=${UI_PORT:-19080}
AGENT_PORT=${AGENT_PORT:-19443}

if [[ ${RL_TRACE_SCALE_INNER:-} != 1 ]]; then
    exec env RL_TRACE_SCALE_INNER=1 unshare --net "$0" "$@"
fi

ip link set lo up
echo "0 2147483647" > /proc/sys/net/ipv4/ping_group_range
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > "$f"; done
ip tuntap add dev rltun0 mode tun

OUT=$(mktemp -d)
SIM= SERVER= AGENT=
cleanup() {
    for p in $AGENT $SERVER $SIM; do kill "$p" 2>/dev/null || true; done
    rm -rf "$OUT"
}
trap cleanup EXIT

dests=$(seq -s, 20 $((20 + TRACES - 1)))
env HOPS=5 LOSSY=0 HOP_DELAY_MS=2 DESTS="$dests" python3 "$HERE/pathsim.py" rltun0 &
SIM=$!
sleep 1
ip link set rltun0 up
ip addr replace 10.99.0.1/24 dev rltun0
ip route replace 198.51.100.0/24 dev rltun0

chmod 755 "$OUT"
mkdir "$OUT/data" "$OUT/agent"
chown 65534:65534 "$OUT/data" "$OUT/agent"
{
    printf '[server]\ndata_dir = "%s/data"\nvantage = "home"\n' "$OUT"
    printf 'listen_ui = "127.0.0.1:%d"\nlisten_agents = "127.0.0.1:%d"\nanonymous = true\n\n' \
        "$UI_PORT" "$AGENT_PORT"
    printf '[defaults]\nstep = "60s"\npings = 5\n\n'
    printf '[[group]]\nname = "scale"\nvantages = ["edge"]\ntrace = "continuous"\n'
    printf 'trace_interval = "2500ms"\ntrace_step = "60s"\nmax_ttl = 8\n'
    for i in $(seq 0 $((TRACES - 1))); do
        printf '  [[group.target]]\n  name = "t%d"\n  host = "198.51.100.%d"\n' "$i" $((20 + i))
    done
} > "$OUT/server.toml"
as_nobody() { setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all "$@"; }
as_nobody "$BIN" ctl verify --no-resolve "$OUT/server.toml"
TOKEN=$(as_nobody "$BIN" ctl agent add edge -c "$OUT/server.toml" | grep -o 'rlt1-[^ ]*')
# 50 traces of 6 TTLs at 2.5 s want 120 probes/s, above Linux's default
# trace_max_pps of 100; this test measures the full rate.
printf 'server = "127.0.0.1:%d"\ndata_dir = "%s/agent"\ntrace_max_pps = 400\n' "$AGENT_PORT" "$OUT" > "$OUT/agent.toml"
setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all \
    "$BIN" server -c "$OUT/server.toml" --stats-interval 0 2> "$OUT/server.log" &
SERVER=$!
for _ in $(seq 1 100); do
    curl -fsS "http://127.0.0.1:$UI_PORT/healthz" > /dev/null 2>&1 && break
    sleep 0.2
done
as_nobody "$BIN" agent enroll -c "$OUT/agent.toml" --token "$TOKEN" > /dev/null
setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all \
    "$BIN" agent run -c "$OUT/agent.toml" 2> "$OUT/agent.log" &
AGENT=$!
for _ in $(seq 1 300); do
    grep -q "tracing $TRACES paths" "$OUT/agent.log" && break
    kill -0 "$AGENT" 2>/dev/null || break
    sleep 0.1
done
if ! grep -q "tracing $TRACES paths" "$OUT/agent.log"; then
    cat "$OUT/server.log" "$OUT/agent.log" >&2
    echo "FAIL: the agent is not tracing $TRACES paths after 30 s"
    exit 1
fi

uptime_s() { cut -d' ' -f1 /proc/uptime; }
# utime + stime of a process, in clock ticks (fields after the name).
ticks_of() { sed 's/.*) //' "/proc/$1/stat" | awk '{print $12 + $13}'; }
status_kb() { awk -v k="$2:" '$1 == k {print $2}' "/proc/$1/status"; }
tck=$(getconf CLK_TCK)
start=$(uptime_s)
ticks0=$(ticks_of "$AGENT")
sleep "$SECS"
end=$(uptime_s)
ticks1=$(ticks_of "$AGENT")
hwm=$(status_kb "$AGENT" VmHWM)
rss=$(status_kb "$AGENT" VmRSS)
cpu=$(awk -v d=$((ticks1 - ticks0)) -v t="$tck" -v a="$start" -v b="$end" \
    'BEGIN { printf "%.2f", 100 * d / t / (b - a) }')

status=0
# Every trace's sweeps reached the server, from every destination. Sweeps
# start on a trace step (60 s) and go up as they finish, so a trace has
# fewer than the run's length allows: 10 or more is enough here.
python3 - "$UI_PORT" "$TRACES" <<'PYEOF' || status=1
import json, sys, urllib.request
port, n = int(sys.argv[1]), int(sys.argv[2])
short = []
counts = []
for i in range(n):
    url = f"http://127.0.0.1:{port}/api/v1/paths/t{i}?vantage=edge&range=3h"
    r = json.load(urllib.request.urlopen(url, timeout=10))
    reached = bool(r["hops"]) and r["hops"][-1]["is_dest"]
    counts.append(r["sweeps"])
    if r["sweeps"] < 10 or not reached:
        short.append(f"t{i}: {r['sweeps']} sweeps, reached {reached}")
if short:
    print("FAIL sweeps at the server: " + "; ".join(short[:5]))
    sys.exit(1)
print(f"PASS sweeps at the server ({min(counts)} to {max(counts)} per trace, each reaching its destination)")
PYEOF
echo "agent ($TRACES traces at 2.5 s, ${SECS} s): cpu=${cpu} % of one core, rss=$((rss / 1024)) MB, peak rss=$((hwm / 1024)) MB"
if awk -v c="$cpu" -v m="$MAX_CPU_PCT" 'BEGIN { exit !(c < m) }'; then
    echo "PASS agent cpu $cpu % < $MAX_CPU_PCT %"
else
    echo "FAIL agent cpu $cpu % >= $MAX_CPU_PCT %"
    status=1
fi
if (( hwm < MAX_RSS_KB )); then
    echo "PASS agent peak rss $((hwm / 1024)) MB < 40 MB"
else
    echo "FAIL agent peak rss $((hwm / 1024)) MB >= 40 MB"
    status=1
fi
grep -E "refused|error|warning" "$OUT/agent.log" | sed 's/^/agent: /' || true
kill -INT "$AGENT" 2>/dev/null || true
wait "$AGENT" || true
AGENT=
kill -INT "$SERVER" 2>/dev/null || true
wait "$SERVER" || true
SERVER=
exit $status
