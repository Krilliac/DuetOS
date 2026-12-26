#!/usr/bin/env bash
#
# streamed-exe-hash-check.sh -- admission of an EXE too large to buffer.
#
# WHAT: pads a small EXE to 50 MiB (over the 16 MiB streaming threshold) and
#       boots it twice from the FAT32 image:
#         allow  a strict Exploit Guard rule for a digest one digit off: the
#                program must reach ring 3 and the kernel must have hashed
#                exactly the file size, once.
#         deny   the same rule for its own SHA-256 (the EXE has no CFG table, so
#                strict refuses it): no process may start from it.
# WHY:  the digest is computed while the image is being mapped, so this checks
#       that the policy still runs before the program does.
#
# USAGE: tools/test/streamed-exe-hash-check.sh [build-dir]
#        (default build/x86_64-debug; needs the hello_winapi smoke EXE there)
# ENV:   DUETOS_STREAM_MB (default 50), and everything run-exe.sh honours.
# EXIT:  0 both cases hold, 1 a check failed, 2 missing input.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD="${1:-${ROOT}/build/x86_64-debug}"
SIZE_MB="${DUETOS_STREAM_MB:-50}"
SEED="${BUILD}/kernel/hello_winapi/hello_winapi.exe"
[[ -f "${SEED}" ]] || { echo "streamed-exe-hash-check: missing ${SEED}" >&2; exit 2; }

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
cp "${SEED}" "${WORK}/BIGEXE.EXE"
truncate -s "${SIZE_MB}M" "${WORK}/BIGEXE.EXE"
SIZE="$(stat -c %s "${WORK}/BIGEXE.EXE")"
DIGEST="$(sha256sum "${WORK}/BIGEXE.EXE" | cut -d' ' -f1)"
export DUETOS_IMAGE_MB="${DUETOS_IMAGE_MB:-160}" DUETOS_TIMEOUT="${DUETOS_TIMEOUT:-90}"

failed=0
check() { # text, condition result
    if [[ "$2" == 0 ]]; then echo "ok   $1"; else echo "FAIL $1"; failed=1; fi
}

boot() { # case name, digest the strict rule names; prints the serial log path
    mkdir -p "${WORK}/$1"
    DUETOS_LOGDIR="${WORK}/$1" DUETOS_EXTRA_CMDLINE="guard-exploit=sha256=$2:strict" \
        bash "${ROOT}/tools/test/run-exe.sh" "${WORK}/BIGEXE.EXE" BIGEXE.EXE > "${WORK}/$1/run.txt" 2>&1 || true
    ls "${WORK}/$1"/run-exe-*.log
}

other="$([[ "${DIGEST:0:1}" == 0 ]] && echo 1 || echo 0)${DIGEST:1}"
log="$(boot allow "${other}")"
line="$(grep -a '\[launch\] name=".*BIGEXE' "${log}" | head -1 || true)"
echo "${line:-no launch line}"
check "allow: the program reaches ring 3" "$([[ -n "${line}" ]]; echo $?)"
check "allow: ${SIZE} bytes hashed, once" "$([[ "${line}" == *" bytes_hashed=${SIZE} "* ]]; echo $?)"

log="$(boot deny "${DIGEST}")"
check "deny: exploit guard refuses the image" "$(grep -aq 'exploit guard refused image' "${log}"; echo $?)"
check "deny: it never reaches ring 3" "$(! grep -aq '\[launch\] name=".*BIGEXE' "${log}"; echo $?)"
exit "${failed}"
