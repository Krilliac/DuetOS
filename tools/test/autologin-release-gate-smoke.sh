#!/usr/bin/env bash
# autologin-release-gate-smoke.sh - boot a NON-lab (shipped, DUETOS_LAB_BUILD=OFF)
# kernel with autologin=1 and assert the login gate stays up.
# Why: the lab gate in boot_bringup.cpp is a security property; this is its
#      runtime proof (the contract test only pins source shape).
# Usage: tools/test/autologin-release-gate-smoke.sh [build-dir]   (default build/x86_64-release)
# Env:   DUETOS_TIMEOUT (default 90)
# Quick: grep -nE 'autologin=1 refused|login gate up|skipping login gate' /tmp/duetos-autologin-gate.*.log
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${1:-${ROOT}/build/x86_64-release}"
# DUETOS_GATE_LOG keeps the serial capture at a known path for a later check.
LOG="${DUETOS_GATE_LOG:-$(mktemp "${TMPDIR:-/tmp}/duetos-autologin-gate.XXXXXX.log")}"
# A tree whose cache says lab=ON is the wrong subject. A tree with no cache
# (CI artifact download) is fine: the log assertions below are the proof.
if grep -qE '^DUETOS_LAB_BUILD:BOOL=(ON|1|TRUE|YES)$' "${BUILD_DIR}/CMakeCache.txt" 2>/dev/null; then
    echo "FAIL: ${BUILD_DIR} is a lab (DUETOS_LAB_BUILD=ON) build tree, not a shipped one" >&2
    exit 1
fi
DUETOS_BUILD_DIR="${BUILD_DIR}" DUETOS_AUTOLOGIN=1 DUETOS_ALLOW_NONLAB_AUTOLOGIN=1 \
    DUETOS_TIMEOUT="${DUETOS_TIMEOUT:-90}" "${ROOT}/tools/qemu/run.sh" >"${LOG}" 2>&1 || true
refused="$(grep -c 'autologin=1 refused' "${LOG}" || true)"
skipped="$(grep -c 'skipping login gate' "${LOG}" || true)"
gate="$(grep -c '\[boot\] login gate up' "${LOG}" || true)"
rc=0
[[ "${refused}" -ge 1 ]] || { echo "FAIL: no 'autologin=1 refused' line (got ${refused})"; rc=1; }
[[ "${skipped}" == 0 ]] || { echo "FAIL: login gate was skipped (${skipped} hits)"; rc=1; }
[[ "${gate}" -ge 1 ]] || { echo "FAIL: '[boot] login gate up' sentinel missing"; rc=1; }
if [[ ${rc} == 0 ]]; then
    echo "PASS: shipped kernel refused autologin=1 (${LOG})"
else
    echo "log: ${LOG}"
fi
exit ${rc}
