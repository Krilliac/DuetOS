#!/usr/bin/env bash
# USB Audio isochronous playback drain smoke (QEMU).
#
# Boots the `bringup` smoke profile with QEMU's `-device usb-audio` attached
# to the xHCI bus (`xhci.0`) backed by run.sh's `-audiodev none,id=duetsnd`.
# Verifies that xHCI enumerates and configures the USB Audio device, the
# `usb-audio-isoch` playback drain task comes online after its first completed
# isochronous OUT batch, and continues draining subsequent batches with a
# strictly increasing packet count.
#
# Usage: tools/test/usb-audio-isoch-smoke.sh [log-file]
# Env:   DUETOS_PRESET (default x86_64-debug), DUETOS_TIMEOUT (default 300).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PRESET="${DUETOS_PRESET:-x86_64-debug}"
LOG="${1:-${REPO_ROOT}/build/${PRESET}/usb-audio-isoch-smoke.log}"
mkdir -p "$(dirname "${LOG}")"

set +e
DUETOS_SMOKE_PROFILE=bringup \
    DUETOS_TIMEOUT="${DUETOS_TIMEOUT:-300}" \
    "${REPO_ROOT}/tools/qemu/run.sh" \
    -device usb-audio,bus=xhci.0,audiodev=duetsnd \
    </dev/null >"${LOG}" 2>&1
qemu_rc=$?
set -e

fail=0
online_line=$(grep -m1 '\[usb-audio-isoch\] drain online ' "${LOG}" || true)
progress_line=$(grep -m1 '\[usb-audio-isoch\] drain progress ' "${LOG}" || true)
panic_lines=$(grep -cE '\[panic-precis|CPU EXCEPTION|DOUBLE FAULT|wild-kernel-rip|PANIC|TRIPLE|kernel oops|KASSERT' "${LOG}" || true)
any_fail_lines=$(grep -cE '\] FAIL($|[^A-Za-z0-9_])' "${LOG}" || true)

if [[ "${qemu_rc}" != "33" ]]; then
    echo "usb-audio-isoch-smoke: expected clean TestExit qemu_rc=33, got ${qemu_rc}" >&2
    fail=1
fi
if ! grep -q '\[smoke\] profile=bringup complete' "${LOG}"; then
    echo "usb-audio-isoch-smoke: bringup sentinel missing (qemu rc=${qemu_rc})" >&2
    fail=1
fi
if [[ -z "${online_line}" ]]; then
    echo "usb-audio-isoch-smoke: missing '[usb-audio-isoch] drain online' line" >&2
    fail=1
fi
if [[ -z "${progress_line}" ]]; then
    echo "usb-audio-isoch-smoke: missing '[usb-audio-isoch] drain progress' line" >&2
    fail=1
fi
if [[ -n "${online_line}" && -n "${progress_line}" ]]; then
    online_pkts=$(printf '%s\n' "${online_line}" | sed -n 's/.*packets=\([0-9][0-9]*\).*/\1/p')
    progress_pkts=$(printf '%s\n' "${progress_line}" | sed -n 's/.*packets=\([0-9][0-9]*\).*/\1/p')
    if [[ -z "${online_pkts}" || -z "${progress_pkts}" || "${progress_pkts}" -le "${online_pkts}" ]]; then
        echo "usb-audio-isoch-smoke: packet counter did not advance (online=${online_pkts:-?}, progress=${progress_pkts:-?})" >&2
        fail=1
    fi
fi
if [[ "${panic_lines}" != "0" ]]; then
    echo "usb-audio-isoch-smoke: saw ${panic_lines} panic/fault line(s)" >&2
    grep -E '\[panic-precis|CPU EXCEPTION|DOUBLE FAULT|wild-kernel-rip|PANIC|TRIPLE|kernel oops|KASSERT' "${LOG}" >&2 | head -n 10 || true
    fail=1
fi
if [[ "${any_fail_lines}" != "0" ]]; then
    echo "usb-audio-isoch-smoke: saw ${any_fail_lines} self-test FAIL line(s):" >&2
    grep -E '\] FAIL($|[^A-Za-z0-9_])' "${LOG}" >&2 | head -n 10 || true
    fail=1
fi
grep -E '\[usb-audio-isoch\]|\[usb-audio-selftest\]|\[xhci\] enumeration:' "${LOG}" || true
if [[ "${fail}" != "0" ]]; then
    echo "usb-audio-isoch-smoke: FAIL (log: ${LOG})" >&2
    exit 1
fi
echo "usb-audio-isoch-smoke: PASS"
