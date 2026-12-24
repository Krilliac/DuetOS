#!/usr/bin/env bash
# tools/qemu/lat-bench.sh
#
# WHAT:  Boots a VM with `lat-bench=1` and prints one JSON line with
#          - ring-3 latencies: null syscall, 4 KiB copy in and out, pipe
#            throughput in KB/s, futex ping-pong, map+unmap of 256 pages, once through
#            int 0x80 (native_*) and once through SYSCALL (linux_*);
#          - launch phase times in microseconds for one GUI program
#            (launch_*: the fastest launch after the first one, because a busy
#            host only ever adds time) with launch_median_us and
#            launch_spread_pct, (max - min) / median of the launch totals.
# WHY:   Every launch-time or syscall change needs a before and an after.
# USAGE: tools/qemu/lat-bench.sh [--runs N] [--delay PHASE] [--max-spread PCT]
#        tools/qemu/lat-bench.sh --parse LOG
#          --runs N       boot N times; from the second run on, also compare the
#                         launch total with the first run (default 1)
#          --delay PHASE  add 1 ms to PHASE of every launch (launch-delay=)
#          --max-spread   largest accepted difference between runs (default 40)
#          --parse LOG    parse an existing serial log, boot nothing
# ENV:   DUETOS_PRESET (default x86_64-debug: the option needs a debug kernel),
#        DUETOS_EXTRA_CMDLINE (added to the options above), DUETOS_TIMEOUT
#        (default 300 s), DUETOS_LOGDIR (default: the build directory).
# EXIT:  0 every metric present and nonzero (and runs agree); 1 otherwise.
#
# Compare only runs from the same host, preset and accelerator: the JSON names
# all three. Numbers from TCG say nothing about a real CPU.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PRESET="${DUETOS_PRESET:-x86_64-debug}"
BUILD_DIR="${DUETOS_BUILD_DIR:-${REPO_ROOT}/build/${PRESET}}"
LOG_DIR="${DUETOS_LOGDIR:-${BUILD_DIR}}"
TIMEOUT="${DUETOS_TIMEOUT:-300}"
RUNS=1
DELAY=""
MAX_SPREAD=40
PARSE=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --runs) RUNS="$2"; shift 2 ;;
        --delay) DELAY="$2"; shift 2 ;;
        --max-spread) MAX_SPREAD="$2"; shift 2 ;;
        --parse) PARSE="$2"; shift 2 ;;
        *) echo "usage: $0 [--runs N] [--delay PHASE] [--max-spread PCT] | --parse LOG" >&2; exit 2 ;;
    esac
done

ACCEL="tcg"
[[ -r /dev/kvm && -w /dev/kvm ]] && ACCEL="kvm"

parse_log() {
    python3 - "$1" "${PRESET}" "${ACCEL}" "${DELAY}" "${DUETOS_EXTRA_CMDLINE:-}" <<'PY'
import json, platform, re, statistics, sys

log, preset, accel, delay, extra = sys.argv[1:6]
text = open(log, encoding="utf-8", errors="replace").read()
out = {"host": platform.machine() + "/" + str(__import__("os").cpu_count()), "accel": accel, "preset": preset}
if delay:
    out["delay"] = delay
if extra:
    out["cmdline"] = extra
problems = []
METRICS = ("null_syscall", "copy_in_4k", "copy_out_4k", "pipe", "futex_pingpong", "map_unmap_256p")
UNIT = {"pipe": "kb_s"}
for abi in ("native", "linux"):
    for metric in METRICS:
        found = re.findall(r"\[lat-bench\] %s %s=(\d+)" % (abi, metric), text)
        value = int(found[-1]) if found else 0
        out["%s_%s_%s" % (abi, metric, UNIT.get(metric, "ns"))] = value
        if value == 0:
            problems.append("%s %s missing or zero" % (abi, metric))
problems += re.findall(r"\[lat-bench\] \w+ FAIL[^\n]*", text)

launches = []
for line in re.findall(r'\[launch\] name="lat-gui" ([^\n]*)', text):
    launches.append({k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", line)})
# serial_bytes counts every task's output during the launch. For the launch's own
# share, take the log between the two markers and remove only what is certainly
# not part of it: complete kernel log lines of the network service's polling and
# audit lines that name another process. Everything else counts, so an unknown
# background line makes the number too high, never too low.
FOREIGN = re.compile(
    r"\[t=[0-9.]+ms\] (?:\x1b\[[0-9;]*m)?\[[A-Z]\] (?:\x1b\[[0-9;]*m)?"
    r"(?:net/socket : [^\n]*|cap-audit : [^\n]*pid=0x([0-9a-f]+) [^\n]*|arch/timer : tick [^\n]*)\r?\n")
windows = re.findall(r'\[lat-bench\] launch begin\r?\n(.*?)\[launch\] name="lat-gui"', text, re.S)
if len(windows) != len(launches):
    problems.append("%d log windows for %d launches" % (len(windows), len(launches)))
for launch, window in zip(launches, windows):
    kept = FOREIGN.sub(lambda m: m.group(0) if m.group(1) and int(m.group(1), 16) == launch["pid"] else "", window)
    launch["serial_own"] = len(kept.encode("utf-8", "replace"))
launches = launches[1:]  # the first launch warms caches
out["launches"] = len(launches)
if len(launches) < 3:
    problems.append("only %d measured launches" % len(launches))
else:
    fastest = min(launches, key=lambda l: l["total_us"])
    for key in fastest:
        if key != "pid":
            out["launch_" + key] = fastest[key]
    totals = [l["total_us"] for l in launches]
    out["launch_median_us"] = int(statistics.median(totals))
    out["launch_spread_pct"] = round(100.0 * (max(totals) - min(totals)) / max(1, statistics.median(totals)), 1)
    # A built-in program has no file read and, once its digest is cached, no
    # hash; the other phases always cost something.
    for key in ("total_us", "map", "dll", "bind", "enter", "dlls", "bound", "lookups"):
        if out["launch_" + key] == 0:
            problems.append("launch %s is zero" % key)
trim_pass = text.count("[ring3-dll-trim-smoke] PASS")
trim_fail = len(re.findall(r"\[dll_trim_smoke\] \S+ \w+ = FAIL|\[ring3-dll-trim-smoke\] FAIL", text))
trim_run = re.search(r"\[lat-bench\] dll-trim programs=(0x[0-9a-f]+) names=(0x[0-9a-f]+)", text)
trim_want = int(trim_run.group(1), 16) if trim_run else 0
out["dll_trim_programs"] = trim_pass
out["dll_trim_names"] = int(trim_run.group(2), 16) if trim_run else 0
if "dll-preload=full" in extra:
    pass  # the full list leaves nothing out, so there is nothing to check
elif trim_want == 0 or trim_pass != trim_want or trim_fail != 0:
    problems.append("run-time loading of trimmed DLLs: %d of %d programs passed, %d checks failed" % (trim_pass, trim_want, trim_fail))
if out.get("launch_bytes_hashed", 0) != 0:
    problems.append("a relaunched built-in program hashed %d bytes again" % out["launch_bytes_hashed"])
own = [l["serial_own"] for l in launches if "serial_own" in l]
out["launch_serial_own_median"] = int(statistics.median(own)) if own else 0
# Every window holds all lines of its launch, plus whatever an unlisted service
# printed in it. The smallest window is therefore still an upper bound.
out["launch_serial_own_min"] = min(own) if own else 0
if out["launch_serial_own_min"] == 0:
    problems.append("the launch's own serial output was not measured")
elif "launch-trace=1" not in extra and "launch-slots" not in extra and out["launch_serial_own_min"] >= 1024:
    problems.append("a launch wrote %d bytes to the serial port, limit 1023" % out["launch_serial_own_min"])
slot_rows = re.findall(r'\[launch-slots\] name="lat-gui" image=\S+ slots=(0x[0-9a-f]+)', text)
if slot_rows:  # launch-slots=1: every distinct slot must be bound exactly once
    out["launch_slots"] = sum(int(n, 16) for n in slot_rows) // (len(launches) + 1)
    if out.get("launch_bound", 0) != out["launch_slots"]:
        problems.append("%d slots bound for %d import slots" % (out.get("launch_bound", 0), out["launch_slots"]))
if "[lat-bench] complete" not in text:
    problems.append("benchmark did not complete")
print(json.dumps(out))
for problem in problems:
    print("lat-bench: " + problem, file=sys.stderr)
sys.exit(1 if problems else 0)
PY
}

if [[ -n "${PARSE}" ]]; then
    parse_log "${PARSE}"
    exit $?
fi

mkdir -p "${LOG_DIR}"
EXTRA="lat-bench=1${DELAY:+ launch-delay=${DELAY}}${DUETOS_EXTRA_CMDLINE:+ ${DUETOS_EXTRA_CMDLINE}}"
status=0
first=""
for ((run = 1; run <= RUNS; ++run)); do
    log="${LOG_DIR}/lat-bench-${run}.log"
    : > "${log}"
    DUETOS_PRESET="${PRESET}" DUETOS_BUILD_DIR="${BUILD_DIR}" DUETOS_TIMEOUT="${TIMEOUT}" \
        DUETOS_EXTRA_CMDLINE="${EXTRA}" setsid "${SCRIPT_DIR}/run.sh" > "${log}" 2>&1 < /dev/null &
    pid=$!
    while kill -0 "${pid}" 2>/dev/null; do
        grep -aqE '\[lat-bench\] complete|KERNEL PANIC|DUETOS CRASH' "${log}" && break
        sleep 1
    done
    # The VM is its own process group (setsid), so only this run is stopped.
    kill -TERM -- "-${pid}" 2>/dev/null || true
    wait "${pid}" 2>/dev/null || true
    json="$(parse_log "${log}")" || status=1
    echo "${json}"
    if [[ -z "${first}" ]]; then
        first="${json}"
    else
        python3 - "${first}" "${json}" "${MAX_SPREAD}" <<'PY' || status=1
import json, sys
a, b = json.loads(sys.argv[1]), json.loads(sys.argv[2])
x, y = a.get("launch_total_us", 0), b.get("launch_total_us", 0)
diff = 100.0 * abs(x - y) / max(1, min(x, y)) if x and y else 999.0
print("run-to-run: launch_total_us %d vs %d, difference %.1f%% (limit %s%%)" % (x, y, diff, sys.argv[3]))
sys.exit(0 if diff <= float(sys.argv[3]) else 1)
PY
    fi
done
exit "${status}"
