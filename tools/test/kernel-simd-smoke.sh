#!/usr/bin/env bash
# Kernel vector section stress smoke (QEMU).
#
# Boots the `bringup` smoke profile with `simd_probe=1` on the cmdline. For
# 2 s every CPU runs a ring-3 task that keeps a pattern in xmm/ymm0-15 and a
# kernel task that blends in KernelSimdBegin / KernelSimdEnd sections
# (kernel/arch/x86_64/kernel_simd_probe.cpp); the timer and yields switch
# between the two.
#
# Pass: one "[simd-probe] PASS" line for every CPU of the guest, the boot
# self-test's "[kernel-simd-selftest] PASS" line, no FAIL line, no panic, and
# a clean smoke exit.
#
# Usage: tools/test/kernel-simd-smoke.sh [log-file]
# Env:   DUETOS_PRESET (default x86_64-debug), DUETOS_TIMEOUT (default 300),
#        DUETOS_EXPECTED_CPUS (default 4), DUETOS_SIMD_LEVEL (avx2 or sse2:
#        fail unless the kernel reports exactly this level; default any).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PRESET="${DUETOS_PRESET:-x86_64-debug}"
LOG="${1:-${REPO_ROOT}/build/${PRESET}/kernel-simd-smoke.log}"
CPUS="${DUETOS_EXPECTED_CPUS:-4}"
if ! [[ "${CPUS}" =~ ^([1-9]|[12][0-9]|3[0-2])$ ]]; then
    echo "kernel-simd-smoke: invalid DUETOS_EXPECTED_CPUS='${CPUS}' (expected 1..32)" >&2
    exit 1
fi
mkdir -p "$(dirname "${LOG}")"

set +e
DUETOS_SMOKE_PROFILE=bringup \
    DUETOS_EXTRA_CMDLINE="simd_probe=1" \
    DUETOS_SMP="${CPUS}" \
    DUETOS_TIMEOUT="${DUETOS_TIMEOUT:-300}" \
    "${REPO_ROOT}/tools/qemu/run.sh" < /dev/null > "${LOG}" 2>&1
qemu_rc=$?
set -e

fail=0
expect() { # <count> <regex> <what>
    local seen
    seen=$(grep -acE "$2" "${LOG}" || true)
    if [[ "${seen}" != "$1" ]]; then
        echo "kernel-simd-smoke: expected $1 $3 line(s), saw ${seen}" >&2
        grep -aE "$2" "${LOG}" | head -n 10 >&2 || true
        fail=1
    fi
}

if [[ "${qemu_rc}" != "33" ]]; then
    echo "kernel-simd-smoke: expected clean TestExit qemu_rc=33, got ${qemu_rc}" >&2
    fail=1
fi
expect 1 "\\[simd-probe\\] PASS cpus=0x0*$(printf '%x' "${CPUS}") " "stress PASS (cpus=${CPUS})"
expect 1 "\\[kernel-simd-selftest\\] PASS \\(level=${DUETOS_SIMD_LEVEL:-(avx2|sse2)}," "self-test PASS"
expect 0 '\] FAIL($|[^A-Za-z0-9_])' "FAIL"
expect 0 '\[panic-precis|CPU EXCEPTION|DOUBLE FAULT|wild-kernel-rip|PANIC|TRIPLE|kernel oops|KASSERT' "panic / fault"

if [[ "${fail}" != "0" ]]; then
    echo "kernel-simd-smoke: FAIL (log: ${LOG})" >&2
    exit 1
fi
grep -aE '\[simd-probe\] PASS|\[kernel-simd-selftest\] PASS|kernel-simd=' "${LOG}"
echo "kernel-simd-smoke: OK"
