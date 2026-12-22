#!/usr/bin/env bash
# tools/test/pcie-aer-smoke.sh
#
# Prove that DuetOS reports PCIe link errors (kernel/drivers/pci/pci_aer.cpp).
# Boots tools/qemu/run.sh with an extra e1000e behind a pcie-root-port and
# injects errors with QEMU's HMP `pcie_aer_inject_error`:
#
#   1. a correctable Bad TLP must give one "[W] pci-aer ... corrected error:
#      Bad TLP" line naming the endpoint, and the guest's own `dmesg` (typed
#      into the serial shell) must name the endpoint too -- the log ring keeps
#      less of a line than serial prints;
#   2. after the burst's quiet window, a second Bad TLP must give a second
#      line -- which also shows the status bit was cleared (a bit left set is
#      seen on every poll, so the first burst would never end);
#   3. an uncorrectable Data Link Protocol error must be reported as fatal and
#      a Completion Timeout as non-fatal, one line each.
#
# Before pci_aer existed an injected error left no trace: step 1 FAILs.
#
# Usage:   tools/test/pcie-aer-smoke.sh
# Env:     DUETOS_PRESET     build preset to boot (default x86_64-debug; the boot
#                            uses autologin, which needs a lab build)
#          AER_BOOT_TIMEOUT  secs to reach the second heartbeat (default 240)
#          AER_LINE_TIMEOUT  secs from injection to its line (default 30)
#          AER_QUIET_SECS    secs to wait out a burst (default 45; the kernel
#                            ends a burst after 30 s without that error class)
#          AER_LOG           guest log path (default: mktemp)
# Exit:    0 PASS, 1 FAIL, 2 setup problem.
# Quick analysis:
#   grep -n 'pci-aer' "$AER_LOG"

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PRESET="${DUETOS_PRESET:-x86_64-debug}"
ISO="${REPO_ROOT}/build/${PRESET}/duetos.iso"
BOOT_TIMEOUT="${AER_BOOT_TIMEOUT:-240}"
LINE_TIMEOUT="${AER_LINE_TIMEOUT:-30}"
QUIET_SECS="${AER_QUIET_SECS:-45}"
LOG="${AER_LOG:-$(mktemp "${TMPDIR:-/tmp}/pcie-aer-XXXX.log")}"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/pcie-aer-work-XXXX")" || exit 2
MY_PGID="$(ps -o pgid= "$$" 2>/dev/null | tr -d ' ')"
GUEST_PID=""
cleanup()
{
    rm -rf -- "${WORK}"
    [[ -n "${GUEST_PID}" ]] || return 0
    local pgid
    pgid="$(ps -o pgid= "${GUEST_PID}" 2>/dev/null | tr -d ' ')"
    if [[ -n "${pgid}" && "${pgid}" != "${MY_PGID}" ]]; then
        kill -TERM "-${pgid}" 2>/dev/null || true
        sleep 1
        kill -KILL "-${pgid}" 2>/dev/null || true
    else
        kill -TERM "${GUEST_PID}" 2>/dev/null || true
    fi
}
trap cleanup EXIT

say() { echo "[pcie-aer-smoke] $*"; }
fail()
{
    echo "[pcie-aer-smoke] FAIL: $*" >&2
    echo "---- pci-aer lines ----" >&2
    grep -n 'pci-aer' "${LOG}" >&2 2>/dev/null | tail -n 30
    echo "---- guest log tail ----" >&2
    tail -n 15 "${LOG}" >&2 2>/dev/null || true
    echo "[pcie-aer-smoke] log: ${LOG}" >&2
    exit 1
}

if [[ ! -f "${ISO}" ]]; then
    echo "[pcie-aer-smoke] error: no ISO at ${ISO}; build preset ${PRESET} first" >&2
    exit 2
fi
command -v python3 >/dev/null 2>&1 || {
    echo "[pcie-aer-smoke] error: python3 not found" >&2
    exit 2
}

# COM1 input for the serial shell. Held open read-write so QEMU never sees EOF.
mkfifo "${WORK}/com1.in" && exec 3<>"${WORK}/com1.in" || {
    echo "[pcie-aer-smoke] error: cannot create the COM1 input pipe" >&2
    exit 2
}

say "booting ${PRESET} with an e1000e behind a root port (log: ${LOG})"
setsid env DUETOS_PRESET="${PRESET}" DUETOS_QMP=1 DUETOS_AUTOLOGIN=1 \
    DUETOS_TIMEOUT="$((BOOT_TIMEOUT + 2 * QUIET_SECS + 5 * LINE_TIMEOUT))" \
    "${REPO_ROOT}/tools/qemu/run.sh" \
    -device "pcie-root-port,id=aerport,chassis=7,slot=7" \
    -netdev "user,id=aernet" \
    -device "e1000e,netdev=aernet,bus=aerport,id=aernic,mac=52:54:00:12:34:77" <&3 >"${LOG}" 2>&1 &
GUEST_PID=$!

alive() { kill -0 "${GUEST_PID}" 2>/dev/null; }
paniced() { grep -qE 'PANIC|TRIPLE|kernel oops|KASSERT' "${LOG}" 2>/dev/null; }
# Lines of the guest log that match extended regex $1.
count() { grep -cE -- "$1" "${LOG}" 2>/dev/null || true; }

# wait_count PATTERN N SECS: wait until PATTERN matches at least N lines.
wait_count()
{
    local pattern="$1" want="$2" secs="$3" waited=0
    until (($(count "${pattern}") >= want)); do
        paniced && fail "panic / triple fault"
        alive || fail "guest exited while waiting for: ${pattern}"
        ((waited >= secs)) && return 1
        sleep 1
        waited=$((waited + 1))
    done
}

# The second heartbeat line means the first whole beat ran, so the poller has
# taken its baseline (status left over from boot is cleared, not reported).
wait_count 'kheartbeat : cpus_online' 2 "${BOOT_TIMEOUT}" || fail "no second heartbeat within ${BOOT_TIMEOUT}s"

source "${REPO_ROOT}/tools/qemu/qmp-env.sh"
duetos_resolve_qmp_sock "${REPO_ROOT}"
inject()
{
    python3 - "${DUETOS_QMP_RESOLVED_SOCK}" "pcie_aer_inject_error aernic $1" <<'PY' || fail "injection of $1 failed"
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10)
s.connect(sys.argv[1])
f = s.makefile("rwb", buffering=0)
def command(obj):
    f.write((json.dumps(obj) + "\r\n").encode())
    while True:
        msg = json.loads(f.readline())
        if "return" in msg or "error" in msg:
            return msg
f.readline()  # greeting
command({"execute": "qmp_capabilities"})
r = command({"execute": "human-monitor-command", "arguments": {"command-line": sys.argv[2]}})
out = str(r.get("return", ""))
print("[pcie-aer-smoke] monitor: " + out.strip())
sys.exit(0 if "error" not in r and out.startswith("OK") else 1)
PY
}

# A line: level W or E, the class and type, and the endpoint's BDF and ids. A
# live line has a timestamp in front of the level; a `dmesg` line starts with it.
NIC='0[1-9a-f]:00\.0 8086:10d3'
line_for() { echo "^\[.+\[[WE]\].*pci-aer : $1 .*${NIC}"; }
CORR="$(line_for 'corrected error: Bad TLP')"
FATAL="$(line_for 'fatal error: Data Link Protocol')"
NONFATAL="$(line_for 'non-fatal error: Completion Timeout')"

inject BAD_TLP
wait_count "${CORR}" 1 "${LINE_TIMEOUT}" || fail "injected Bad TLP left no trace within ${LINE_TIMEOUT}s"
say "correctable error reported: $(grep -m1 -E "${CORR}" "${LOG}")"

# The ring holds 64 lines, so ask before the next heartbeat pushes this one out.
dmesg_from=$(($(wc -l <"${LOG}") + 1))
printf '\ndmesg w\n' >&3
waited=0
until tail -n "+${dmesg_from}" "${LOG}" | grep -qE "^\[W\] +pci-aer : corrected error: Bad TLP .*${NIC}"; do
    ((waited < LINE_TIMEOUT)) || fail "dmesg does not name the device of the corrected error"
    sleep 1
    waited=$((waited + 1))
done
say "dmesg names the device"

say "waiting ${QUIET_SECS}s for the burst to end"
sleep "${QUIET_SECS}"
(($(count "${CORR}") == 1)) || fail "expected one line for the first burst, got $(count "${CORR}")"
inject BAD_TLP
wait_count "${CORR}" 2 "${LINE_TIMEOUT}" || fail "second injection was not reported (status not cleared?)"
say "second correctable error reported"

inject DLP
wait_count "${FATAL}" 1 "${LINE_TIMEOUT}" || fail "injected DLP error was not reported as fatal"
inject COMP_TIME
wait_count "${NONFATAL}" 1 "${LINE_TIMEOUT}" || fail "injected completion timeout was not reported as non-fatal"

# Three polls later nothing has repeated.
sleep 15
(($(count "${CORR}") == 2)) || fail "corrected lines: $(count "${CORR}"), expected 2"
(($(count "${FATAL}") == 1)) || fail "fatal lines: $(count "${FATAL}"), expected 1"
(($(count "${NONFATAL}") == 1)) || fail "non-fatal lines: $(count "${NONFATAL}"), expected 1"
paniced && fail "panic / triple fault after injection"
alive || fail "guest exited unexpectedly"
grep -n 'pci-aer' "${LOG}"
say "PASS"
exit 0
