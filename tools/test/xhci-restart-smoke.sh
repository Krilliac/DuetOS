#!/usr/bin/env bash
# xHCI restart frame-release smoke (QEMU).
#
# Boots the `bringup` smoke profile with `xhci-restart-selftest` on the
# cmdline. After xHCI bring-up the kernel runs XhciRestart once and checks
# that XhciShutdown returned every controller-wide DMA frame InitOne
# recorded (DCBAA, command / event ring, ERST, scratchpad array + buffers),
# then re-initialises the controller and re-enumerates the usb-kbd /
# usb-mouse run.sh attaches.
#
# Pass: one "[xhci-restart-selftest] PASS" line, no FAIL line, the xHCI
# controller brought up twice, and the bringup profile sentinel.
#
# Usage: tools/test/xhci-restart-smoke.sh [log-file]
# Env:   DUETOS_PRESET (default x86_64-debug), DUETOS_TIMEOUT (default 300).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PRESET="${DUETOS_PRESET:-x86_64-debug}"
LOG="${1:-${REPO_ROOT}/build/${PRESET}/xhci-restart-smoke.log}"
mkdir -p "$(dirname "${LOG}")"

set +e
DUETOS_SMOKE_PROFILE=bringup \
    DUETOS_EXTRA_CMDLINE="xhci-restart-selftest" \
    DUETOS_TIMEOUT="${DUETOS_TIMEOUT:-300}" \
    "${REPO_ROOT}/tools/qemu/run.sh" </dev/null >"${LOG}" 2>&1
qemu_rc=$?
set -e

fail=0
pass_lines=$(grep -c '\[xhci-restart-selftest\] PASS' "${LOG}" || true)
fail_lines=$(grep -c '\[xhci-restart-selftest\] FAIL' "${LOG}" || true)
up_lines=$(grep -c '\[xhci\] controllers brought up' "${LOG}" || true)
kbd_bound_lines=$(grep -cE '\[xhci\] enumeration:.*kbd-bound=0x0*1([^0-9a-fA-F]|$)' "${LOG}" || true)
mouse_bound_lines=$(grep -cE '\[xhci\] enumeration:.*mouse-bound=0x0*1([^0-9a-fA-F]|$)' "${LOG}" || true)
panic_lines=$(grep -cE '\[panic-precis|CPU EXCEPTION|DOUBLE FAULT|wild-kernel-rip|PANIC|TRIPLE|kernel oops|KASSERT' "${LOG}" || true)
any_fail_lines=$(grep -cE '\] FAIL($|[^A-Za-z0-9_])' "${LOG}" || true)
if [[ "${qemu_rc}" != "33" ]]; then
    echo "xhci-restart-smoke: expected clean TestExit qemu_rc=33, got ${qemu_rc}" >&2
    fail=1
fi
if [[ "${pass_lines}" != "1" ]]; then
    echo "xhci-restart-smoke: expected 1 PASS line, saw ${pass_lines}" >&2
    fail=1
fi
if [[ "${fail_lines}" != "0" ]]; then
    echo "xhci-restart-smoke: saw ${fail_lines} FAIL line(s):" >&2
    grep '\[xhci-restart-selftest\] FAIL' "${LOG}" >&2 || true
    fail=1
fi
if [[ "${panic_lines}" != "0" ]]; then
    echo "xhci-restart-smoke: saw ${panic_lines} panic/fault line(s)" >&2
    grep -E '\[panic-precis|CPU EXCEPTION|DOUBLE FAULT|wild-kernel-rip|PANIC|TRIPLE|kernel oops|KASSERT' "${LOG}" >&2 | head -n 10 || true
    fail=1
fi
if [[ "${any_fail_lines}" != "0" ]]; then
    echo "xhci-restart-smoke: saw ${any_fail_lines} self-test FAIL line(s):" >&2
    grep -E '\] FAIL($|[^A-Za-z0-9_])' "${LOG}" >&2 | head -n 10 || true
    fail=1
fi
if [[ "${up_lines}" -lt 2 ]]; then
    echo "xhci-restart-smoke: controller brought up ${up_lines} time(s), want >= 2" >&2
    fail=1
fi
if [[ "${kbd_bound_lines}" -lt 2 || "${mouse_bound_lines}" -lt 2 ]]; then
    echo "xhci-restart-smoke: HID re-enumeration missing (kbd_bound=${kbd_bound_lines}, mouse_bound=${mouse_bound_lines}, want >= 2 each)" >&2
    fail=1
fi
if ! grep -q '\[smoke\] profile=bringup complete' "${LOG}"; then
    echo "xhci-restart-smoke: bringup sentinel missing (qemu rc=${qemu_rc})" >&2
    fail=1
fi
grep -E '\[xhci-restart-selftest\]|\[xhci\] (controllers brought up|shutdown|enumeration:)' "${LOG}" || true
if [[ "${fail}" != "0" ]]; then
    echo "xhci-restart-smoke: FAIL (log: ${LOG})" >&2
    exit 1
fi
echo "xhci-restart-smoke: PASS"
