#!/usr/bin/env bash
#
# build-seh-try-pe.sh — compile + embed seh_try_pe.exe, the real
# MSVC __try/__except/__finally SEH test. Built with
# clang --target=x86_64-pc-windows-msvc -fasync-exceptions (the
# flag that makes clang emit .pdata/.xdata + the
# __C_specific_handler personality over hardware faults), then
# linked with lld-link against our OWN kernel32.lib / ntdll.lib
# import libraries (produced as a side effect of the kernel32 /
# ntdll DLL builds). No MSVC SDK, no CRT.
#
# Usage: build-seh-try-pe.sh <repo_root> <out_header>
#
# SEH_TRY_VARIANT=ucrt (set by build-seh-try-ucrt-pe.sh) builds the same
# source as seh_try_ucrt_pe.exe: lines tagged "[seh_try_ucrt]" and
# ucrtbase.lib linked ahead of ntdll.lib, so __C_specific_handler binds
# through ucrtbase.dll's PE forwarder instead of ntdll directly. If that
# forwarder is missing, the import falls to the kernel thunk fallback
# (ContinueSearch) and every __except is skipped.
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <repo_root> <out_header>" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
SRC="${REPO_ROOT}/userland/apps/seh_try_pe/seh_try_pe.c"
EMBED="${REPO_ROOT}/tools/build/embed-blob.py"
CLANG="${CLANG:-clang}"
LLD_LINK="${LLD_LINK:-lld-link}"

# The kernel32 / ntdll import libs sit next to this header in the
# kernel binary dir (build-{kernel32,ntdll}-dll.sh write their work
# trees there). The CMake dependency edge guarantees they exist.
KDIR="$(dirname "${OUT_HEADER}")"
KERNEL32_LIB="${KDIR}/kernel32/kernel32.lib"
NTDLL_LIB="${KDIR}/ntdll/ntdll.lib"
VARIANT="${SEH_TRY_VARIANT:-}"
case "${VARIANT}" in
    "")
        NAME=seh_try_pe
        SYMBOL=kBinSehTryPeBytes
        VARIANT_DEFS=()
        PRE_LIBS=()
        ;;
    ucrt)
        NAME=seh_try_ucrt_pe
        SYMBOL=kBinSehTryUcrtPeBytes
        VARIANT_DEFS=('-DSEH_TRY_TAG="[seh_try_ucrt]"')
        PRE_LIBS=("${KDIR}/ucrtbase/ucrtbase.lib")
        ;;
    *)
        echo "build-seh-try-pe.sh: unknown SEH_TRY_VARIANT=${VARIANT}" >&2
        exit 2
        ;;
esac
WORK_DIR="${KDIR}/${NAME}"
mkdir -p "${WORK_DIR}"
OBJ="${WORK_DIR}/${NAME}.obj"
EXE="${WORK_DIR}/${NAME}.exe"

for lib in "${KERNEL32_LIB}" "${NTDLL_LIB}" "${PRE_LIBS[@]}"; do
    if [[ ! -s "${lib}" ]]; then
        echo "build-seh-try-pe.sh: missing import lib ${lib}" >&2
        exit 1
    fi
done

# clang's -O1/-O2 optimizer + -fasync-exceptions wedges
# nondeterministically on this TU (observed >6 min, 99% CPU, one
# clang PID spinning in SEH codegen — sometimes a fresh process
# gets unlucky, sometimes not). -O0 is deterministic and fast
# across repeated runs and still emits the full .pdata/.xdata +
# __C_specific_handler (the test needs no optimization). The
# timeout+retry is belt-and-suspenders against any residual
# nondeterministic stall: a fresh clang process re-rolls the
# internal ordering and converges.
CLANG_ARGS=(--target=x86_64-pc-windows-msvc -c -ffreestanding -nostdlib -fno-stack-protector -fno-builtin
            -mno-red-zone -fasync-exceptions -O0 -Wall -Wextra "${VARIANT_DEFS[@]}" "${SRC}" -o "${OBJ}")

_seh_try_ok=0
for _attempt in 1 2 3 4; do
    rm -f "${OBJ}"
    if timeout 120 "${CLANG}" "${CLANG_ARGS[@]}" 2>/dev/null && [[ -s "${OBJ}" ]]; then
        _seh_try_ok=1
        break
    fi
    echo "build-seh-try-pe.sh: clang attempt ${_attempt} stalled/failed — retrying" >&2
done
if [[ "${_seh_try_ok}" -ne 1 ]]; then
    # Last attempt without the timeout wrapper so a genuine compile
    # error surfaces with its diagnostic rather than being masked.
    "${CLANG}" "${CLANG_ARGS[@]}"
fi

rm -f "${EXE}"
"${LLD_LINK}" \
    /nologo \
    /subsystem:console \
    /entry:mainCRTStartup \
    /nodefaultlib \
    "${OBJ}" \
    "${PRE_LIBS[@]}" \
    "${KERNEL32_LIB}" \
    "${NTDLL_LIB}" \
    /out:"${EXE}"

if [[ ! -s "${EXE}" ]]; then
    echo "build-seh-try-pe.sh: lld-link produced no output" >&2
    exit 1
fi

python3 "${EMBED}" \
    "${EXE}" \
    "${OUT_HEADER}" \
    "${SYMBOL}" \
    --namespace "duetos::fs::generated"

echo "build-seh-try-pe.sh: wrote ${OUT_HEADER} (EXE $(stat -c%s "${EXE}") bytes)"
