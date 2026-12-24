#!/usr/bin/env bash
# tools/test/tpm-shutdown-smoke.sh
#
# Prove that a normal power-off reaches the TPM as an orderly one. Three boots
# share one TPM state:
#
#   1  power button: shutdown-flush-smoke.sh with a TPM; the chip must accept
#      TPM2_Shutdown(CLEAR) before "[shutdown] prepare done"
#   2  must read "[tpm] last shutdown orderly=yes"; then QEMU is killed, which
#      is a power cut
#   3  must read "orderly=no": without this, a TPM that always says yes passes
#
# Usage:   tools/test/tpm-shutdown-smoke.sh [swtpm|standin]   (default swtpm)
#   standin  uses tools/test/tpm-standin.py instead of swtpm. It checks the
#            kernel's side and this script, not a TPM implementation, and adds
#            boot 4: a chip that never answers must not stop the power-off.
# Env:     DUETOS_PRESET       build preset to boot (default x86_64-debug)
#          TS_BOOT_TIMEOUT     secs until the TPM line appears (default 180)
# Exit:    0 PASS, 1 FAIL, 2 setup problem (no ISO, no swtpm).
# Quick analysis:  grep -n '\[tpm\]' <work dir>/boot*.log

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODE="${1:-swtpm}"
export DUETOS_PRESET="${DUETOS_PRESET:-x86_64-debug}"
BOOT_TIMEOUT="${TS_BOOT_TIMEOUT:-180}"

say() { echo "[tpm-shutdown-smoke] $*"; }
[[ -f "${REPO_ROOT}/build/${DUETOS_PRESET}/duetos.iso" ]] || { say "build preset ${DUETOS_PRESET} first" >&2; exit 2; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/tpm-shutdown-XXXXXX")"
STATE="${WORK}/state"
mkdir "${STATE}"
case "${MODE}" in
    standin)
        mkdir "${WORK}/bin"
        printf '#!/bin/sh\nexec python3 "%s" "$@"\n' "${REPO_ROOT}/tools/test/tpm-standin.py" >"${WORK}/bin/swtpm"
        chmod +x "${WORK}/bin/swtpm"
        PATH="${WORK}/bin:${PATH}"
        label="STAND-IN (not swtpm)"
        ;;
    swtpm)
        command -v swtpm >/dev/null || { say "swtpm is not installed" >&2; exit 2; }
        label="$(swtpm --version | head -n 1)"
        ;;
    *) say "usage: $0 [swtpm|standin]" >&2; exit 2 ;;
esac
export DUETOS_TPM=1 DUETOS_TPM_STATE_DIR="${STATE}"

VM=""
# run.sh execs `timeout`, and QEMU is its child: the cut has to hit QEMU
# itself, a SIGKILL to `timeout` alone would leave the VM running.
cut_power()
{
    pkill -KILL -P "${VM}" 2>/dev/null
    kill -KILL "${VM}" 2>/dev/null
}
cleanup()
{
    [[ -n "${VM}" ]] && cut_power
    pkill -f -- "dir=${STATE}" 2>/dev/null
    wait 2>/dev/null
}
trap cleanup EXIT
fail()
{
    say "FAIL (${label}): $*" >&2
    grep -naF "[tpm" "${WORK}"/boot*.log >&2
    say "logs: ${WORK}" >&2
    exit 1
}

# The next boot needs the TPM process of the last one gone.
tpm_gone()
{
    local i
    for ((i = 0; i < 50; i++)); do
        pgrep -f -- "dir=${STATE}" >/dev/null || return 0
        sleep 0.2
    done
    fail "the TPM process outlived its VM"
}

power_off() # <boot number>
{
    SF_LOG="${WORK}/boot$1.log" bash "${REPO_ROOT}/tools/test/shutdown-flush-smoke.sh" || fail "boot $1: no clean power-off"
    tpm_gone
}

power_cut() # <boot number> <yes|no>
{
    local log="${WORK}/boot$1.log" waited=0
    # A time limit of its own, so the VM ends even if this script is killed
    # outright (as watchdog-smoke.sh: a VM once ran on for 100 minutes).
    DUETOS_TIMEOUT="$((BOOT_TIMEOUT + 120))" "${REPO_ROOT}/tools/qemu/run.sh" >"${log}" 2>&1 </dev/null &
    VM=$!
    until grep -qaE '\[tpm\] present=' "${log}"; do
        kill -0 "${VM}" 2>/dev/null || fail "boot $1 ended early"
        ((waited < BOOT_TIMEOUT)) || fail "boot $1: no TPM line after ${BOOT_TIMEOUT}s"
        sleep 1
        waited=$((waited + 1))
    done
    cut_power
    wait "${VM}" 2>/dev/null
    VM=""
    grep -qaF "[tpm] last shutdown orderly=$2" "${log}" || fail "boot $1: expected orderly=$2"
    say "boot $1: orderly=$2"
    tpm_gone
}

say "TPM: ${label}"
power_off 1
power_cut 2 yes
power_cut 3 no
if [[ "${MODE}" == "standin" ]]; then
    export TPM_STANDIN_SILENT_SHUTDOWN=1 SF_TPM_LINE="[tpm] shutdown clear timed out; powering off anyway"
    power_off 4
fi
say "PASS (${label}): orderly after a power-off, not after a power cut"
[[ "${DUETOS_KEEP_WORK:-0}" == "1" ]] || rm -rf "${WORK}"
