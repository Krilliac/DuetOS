#!/usr/bin/env bash
# tools/test/usb-msc-smoke.sh
#
# Prove the USB mass-storage driver (kernel/drivers/usb/msc_usb.cpp) binds a
# QEMU usb-storage stick on qemu-xhci, registers it as a block device, reads
# LBA 0 correctly, and retires it on hot-unplug:
#
#   1. boot tools/qemu/run.sh with an extra 64 MiB usb-storage stick whose
#      LBA 0 is a deterministic non-zero pattern;
#   2. expect "[usb-msc] online name=usbmsc0 ... lba0-crc32=X" with X equal to
#      the host CRC32 of the image's first 512 bytes (a read of zeros or of the
#      wrong sector cannot pass);
#   3. once boot has reached the 1 Hz ui-ticker (it runs the xHCI health and
#      hotplug sweep), QMP device_del the stick and expect "[usb-msc] detached"
#      (XhciPortDetach -> MscDetachDevice -> BlockDeviceUnregister).
#
# MSC_EARLY_UNPLUG=1 instead pulls the stick right after the online line,
# while early boot (one CPU, no ticker) is still probing it, and expects
# "[block] unregistered name=usbmsc0" within MSC_EARLY_TIMEOUT seconds with no
# EP0 control transfer timing out against the empty port (the in-flight
# removal path: bulk timeout -> port sweep -> session wedged -> worker retire).
#
# Before the driver existed nothing bound the stick: no "[usb-msc] online"
# line appears and this script FAILs.
#
# Usage:   tools/test/usb-msc-smoke.sh
# Env:     DUETOS_PRESET        build preset to boot (default x86_64-debug)
#          MSC_BOOT_TIMEOUT     secs to reach the online line (default 240)
#          MSC_DETACH_TIMEOUT   secs from device_del to the detach line (default 60)
#          MSC_EARLY_UNPLUG     1 = unplug during early boot (see above)
#          MSC_EARLY_TIMEOUT    secs from early device_del to unregister (default 20)
#          MSC_LOG              guest log path (default: mktemp)
# Exit:    0 PASS, 1 FAIL, 2 setup problem.
# Quick analysis:
#   grep -nE '\[usb-msc\]|drivers/usb/msc|\[xhci\].*(detach|connect)' "$MSC_LOG"

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "${REPO_ROOT}/tools/test/guest-log.sh"
PRESET="${DUETOS_PRESET:-x86_64-debug}"
BUILD_DIR="${REPO_ROOT}/build/${PRESET}"
ISO="${BUILD_DIR}/duetos.iso"
BOOT_TIMEOUT="${MSC_BOOT_TIMEOUT:-240}"
DETACH_TIMEOUT="${MSC_DETACH_TIMEOUT:-60}"
EARLY_UNPLUG="${MSC_EARLY_UNPLUG:-0}"
EARLY_TIMEOUT="${MSC_EARLY_TIMEOUT:-20}"
LOG="${MSC_LOG:-$(mktemp "${TMPDIR:-/tmp}/usb-msc-XXXX.log")}"
IMG="$(mktemp "${TMPDIR:-/tmp}/usb-msc-stick-XXXX.img")"

MY_PGID="$(ps -o pgid= "$$" 2>/dev/null | tr -d ' ')"
GUEST_PID=""
GUEST_PGID=""
cleanup()
{
    if [[ -n "${GUEST_PGID}" && "${GUEST_PGID}" != "${MY_PGID}" ]]; then
        kill -TERM "-${GUEST_PGID}" 2>/dev/null || true
        sleep 1
        kill -KILL "-${GUEST_PGID}" 2>/dev/null || true
    elif [[ -n "${GUEST_PID}" ]]; then
        kill -TERM "${GUEST_PID}" 2>/dev/null || true
        sleep 1
        kill -KILL "${GUEST_PID}" 2>/dev/null || true
    fi
    rm -f "${IMG}"
}
trap cleanup EXIT

say() { echo "[usb-msc-smoke] $*"; }
fail()
{
    echo "[usb-msc-smoke] FAIL: $*" >&2
    echo "---- usb-msc lines ----" >&2
    grep -nE '\[usb-msc\]|drivers/usb/msc' "${LOG}" >&2 2>/dev/null | tail -n 30
    echo "---- guest log tail ----" >&2
    tail -n 20 "${LOG}" >&2 2>/dev/null || true
    echo "[usb-msc-smoke] log: ${LOG}" >&2
    exit 1
}

if [[ ! -f "${ISO}" ]]; then
    echo "[usb-msc-smoke] error: no ISO at ${ISO}; build preset ${PRESET} first" >&2
    exit 2
fi
command -v python3 >/dev/null 2>&1 || {
    echo "[usb-msc-smoke] error: python3 not found" >&2
    exit 2
}

# Deterministic non-zero LBA 0 so a read of zeros or of another sector fails.
python3 - "${IMG}" <<'PY' || fail "failed to create 64 MiB stick image"
import os, sys
with open(sys.argv[1], "wb") as f:
    f.truncate(64 * 1024 * 1024)
    f.seek(0)
    f.write(bytes((i * 7 + 3) & 0xFF for i in range(512)))
assert os.path.getsize(sys.argv[1]) == 64 * 1024 * 1024
PY
[[ -s "${IMG}" ]] || fail "stick image missing or empty after creation"
expected=$(python3 -c 'import sys, zlib; print(zlib.crc32(open(sys.argv[1], "rb").read(512)))' "${IMG}") || fail "failed to compute expected LBA 0 CRC32"
[[ "${expected}" =~ ^[0-9]+$ ]] || fail "unexpected CRC32 output: ${expected}"

say "booting ${PRESET} with a usb-storage stick (log: ${LOG})"
setsid env DUETOS_PRESET="${PRESET}" DUETOS_QMP=1 \
    DUETOS_TIMEOUT="$((BOOT_TIMEOUT + DETACH_TIMEOUT + 30))" \
    "${REPO_ROOT}/tools/qemu/run.sh" \
    -drive "if=none,id=stick,format=raw,file=${IMG}" \
    -device "usb-storage,bus=xhci.0,drive=stick,id=stickdev" >"${LOG}" 2>&1 &
GUEST_PID=$!
# Wait (up to ~5s) until setsid(2) moves the child into its own process group
# so cleanup never captures our own PGID and SIGTERMs the script (exit 143) after PASS.
for _ in $(seq 1 50); do
    cand="$(ps -o pgid= "${GUEST_PID}" 2>/dev/null | tr -d ' ')"
    if [[ "${cand}" == "${GUEST_PID}" ]]; then
        GUEST_PGID="${cand}"
        break
    fi
    sleep 0.1
done
[[ -n "${GUEST_PGID}" ]] || fail "guest did not become its own process group leader within 5s (child=${GUEST_PID}, self_pgid=${MY_PGID})"

has() { grep -qF -- "$1" "${LOG}" 2>/dev/null; }
alive() { kill -0 "${GUEST_PID}" 2>/dev/null; }
paniced() { grep -qE '\[panic-precis|CPU EXCEPTION|DOUBLE FAULT|wild-kernel-rip|PANIC|TRIPLE|kernel oops|KASSERT' "${LOG}" 2>/dev/null; }

# 1. Boot until the stick is online. In early-unplug mode, poll tightly (200 ms)
#    so QMP device_del lands during early boot (before ui-ticker spawns) while
#    sysvol-settle / GPT / FAT32 are actively probing usbmsc0. The line counts
#    once it is complete: its last field is the one that is checked.
online() { line="$(finished_line "${LOG}" "[usb-msc] online")"; }
line=""
waited=0
if [[ "${EARLY_UNPLUG}" == "1" ]]; then
    max_polls=$((BOOT_TIMEOUT * 5))
    polls=0
    until online; do
        paniced && fail "panic / triple fault during boot"
        alive || fail "guest exited before the stick came online"
        ((polls >= max_polls)) && fail "no '[usb-msc] online' line within ${BOOT_TIMEOUT}s"
        sleep 0.2
        polls=$((polls + 1))
    done
    waited=$((polls / 5))
else
    until online; do
        paniced && fail "panic / triple fault during boot"
        alive || fail "guest exited before the stick came online"
        ((waited >= BOOT_TIMEOUT)) && fail "no '[usb-msc] online' line within ${BOOT_TIMEOUT}s"
        sleep 1
        waited=$((waited + 1))
    done
fi
say "online after ~${waited}s: ${line}"

# 2. LBA 0 read through the block layer matches the image.
[[ "${line}" == *"name=usbmsc0"* ]] || fail "stick not registered as usbmsc0: ${line}"
got=$(sed -n 's/.*lba0-crc32=\(0x\)\{0,1\}\([0-9A-Fa-f]*\).*/\2/p' <<<"${line}")
[[ -n "${got}" ]] || fail "LBA 0 read failed: ${line}"
if (( 16#${got} != expected )); then
    fail "$(printf 'lba0-crc32 0x%s != expected 0x%08x' "${got}" "${expected}")"
fi
say "$(printf 'LBA 0 CRC32 matches (0x%08x)' "${expected}")"

# 3. Hot-unplug: device_del over QMP. The normal path waits for the ticker
#    that sweeps ports for removal; early mode pulls the stick mid-probe.
if [[ "${EARLY_UNPLUG}" != "1" ]]; then
    waited=0
    until has "ui-ticker spawned"; do
        paniced && fail "panic / triple fault before the ui-ticker"
        alive || fail "guest exited before the ui-ticker started"
        ((waited >= BOOT_TIMEOUT)) && fail "no 'ui-ticker spawned' line within ${BOOT_TIMEOUT}s of online"
        sleep 1
        waited=$((waited + 1))
    done
    say "ui-ticker up ~${waited}s after online; unplugging"
else
    has "ui-ticker spawned" && fail "ui-ticker already spawned before early device_del (missed early-boot window)"
fi
del_line=$(wc -l < "${LOG}" 2>/dev/null || echo 0)
# A string, not a pipe: with pipefail, grep -q leaves at the first match and tail's SIGPIPE would look like "absent".
has_after() { grep -qF -- "$1" <<<"$(tail -n "+$((del_line + 1))" "${LOG}" 2>/dev/null | tr -d '\0')"; }
source "${REPO_ROOT}/tools/qemu/qmp-env.sh"
duetos_resolve_qmp_sock "${REPO_ROOT}"
python3 - "${DUETOS_QMP_RESOLVED_SOCK}" <<'PY' || fail "QMP device_del failed"
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
s.connect(sys.argv[1])
f = s.makefile("rwb", buffering=0)
def send(obj):
    f.write((json.dumps(obj) + "\r\n").encode())
def reply():
    while True:
        msg = json.loads(f.readline())
        if "return" in msg or "error" in msg:
            return msg
f.readline()  # greeting
send({"execute": "qmp_capabilities"})
reply()
send({"execute": "device_del", "arguments": {"id": "stickdev"}})
r = reply()
if "error" in r:
    print(r["error"], file=sys.stderr)
    sys.exit(1)
PY
if [[ "${EARLY_UNPLUG}" == "1" ]]; then
    waited=0
    until has_after "[block] unregistered name=usbmsc0" && has_after "binding retired"; do
        paniced && fail "panic / triple fault after early device_del"
        alive || fail "guest exited before usbmsc0 was unregistered and retired"
        ((waited >= EARLY_TIMEOUT)) && fail "usbmsc0 not unregistered + worker-retired within ${EARLY_TIMEOUT}s of an early device_del"
        sleep 1
        waited=$((waited + 1))
    done
    # Let the stability window settle BEFORE snapshotting the post-del interval
    # so a late ordinary detach or panic during the window cannot slip past.
    sleep 2
    paniced && fail "panic / triple fault during post-removal stability window (early unplug)"
    alive || fail "guest exited unexpectedly during post-removal stability window (early unplug)"
    after_del=$(tail -n "+$((del_line + 1))" "${LOG}" 2>/dev/null || true)
    has "user-control-OUT timed out" && fail "an EP0 control transfer timed out against the empty port"
    if grep -qF "[usb-msc] detached - block device unregistered" <<<"${after_del}"; then
        fail "early unplug fell through to ordinary hotplug detach instead of early worker retirement"
    fi
    timeout_line=$(grep -nF "bulk transfer timed out - device gone" <<<"${after_del}" | head -n1 | cut -d: -f1 || true)
    unreg_line=$(grep -nF "[block] unregistered name=usbmsc0" <<<"${after_del}" | head -n1 | cut -d: -f1 || true)
    retire_line=$(grep -nF "binding retired" <<<"${after_del}" | head -n1 | cut -d: -f1 || true)
    ticker_line=$(grep -nF "ui-ticker spawned" <<<"${after_del}" | head -n1 | cut -d: -f1 || true)
    [[ -n "${timeout_line}" && -n "${unreg_line}" && -n "${retire_line}" ]] || \
        fail "early unplug missing required post-del markers (timeout=${timeout_line:-none} unreg=${unreg_line:-none} retire=${retire_line:-none})"
    if (( timeout_line >= unreg_line || unreg_line >= retire_line )); then
        fail "early unplug marker order invalid (timeout=${timeout_line}, unreg=${unreg_line}, retire=${retire_line})"
    fi
    if [[ -n "${ticker_line}" ]] && (( ticker_line < retire_line )); then
        fail "ui-ticker spawned at post-del line ${ticker_line} before early worker retirement at line ${retire_line}"
    fi
    say "usbmsc0 unregistered + worker-retired ~${waited}s after an early device_del"
    grep -nE '\[usb-msc\]|drivers/usb/msc' "${LOG}" || true
    say "PASS (early unplug)"
    exit 0
fi
waited=0
until has_after "[usb-msc] detached - block device unregistered" && has_after "[block] unregistered name=usbmsc0"; do
    paniced && fail "panic / triple fault after device_del"
    alive || fail "guest exited before the detach line"
    ((waited >= DETACH_TIMEOUT)) && fail "no ordered detach+unregister lines within ${DETACH_TIMEOUT}s of device_del"
    sleep 1
    waited=$((waited + 1))
done
has_after "staging frame quarantined" && fail "normal detach unexpectedly quarantined the staging frame"
has_after "detach drain timed out" && fail "normal detach unexpectedly timed out draining the gate"
sleep 2
paniced && fail "panic / triple fault during post-removal stability window"
alive || fail "guest exited unexpectedly during post-removal stability window"
say "detached ~${waited}s after device_del"
grep -nE '\[usb-msc\]|\[block\] unregistered name=usbmsc0' "${LOG}" || true
say "PASS"
exit 0
