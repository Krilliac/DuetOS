#!/usr/bin/env bash
# tools/build/build-vcruntime140-dll.sh
#
# Compiles userland/libs/vcruntime140/vcruntime140.c into a
# freestanding x86_64 Windows PE DLL and embeds the bytes as
# a C++ constexpr u8 array for inclusion in the kernel.
#
# Retires the prior memset / memcpy / memmove flat stubs in
# kernel/subsystems/win32/stubs.cpp. Every MSVC-built
# PE calls these routinely (struct copy / zero-init / CRT
# startup), so the via-DLL path fires heavily.
#
# Usage:
#     build-vcruntime140-dll.sh <repo_root> <out_header>
#
# Invoked from kernel/CMakeLists.txt via add_custom_command.

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <repo_root> <out_header>" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
SRC_DIR="${REPO_ROOT}/userland/libs/vcruntime140"
SRC_C="${SRC_DIR}/vcruntime140.c"
SRC_S_CHKSTK="${SRC_DIR}/chkstk.S"
SRC_S_GUARD="${SRC_DIR}/guard_icall.S"
SRC_S_CXX_THROW="${SRC_DIR}/cxx_throw.S"
SRC_S_CXX_FUNCLET="${SRC_DIR}/cxx_funclet.S"
EMBED="${REPO_ROOT}/tools/build/embed-blob.py"

WORK_DIR="$(dirname "${OUT_HEADER}")/vcruntime140"
mkdir -p "${WORK_DIR}"
OBJ_C="${WORK_DIR}/vcruntime140.obj"
OBJ_S_CHKSTK="${WORK_DIR}/chkstk.obj"
OBJ_S_GUARD="${WORK_DIR}/guard_icall.obj"
OBJ_S_CXX_THROW="${WORK_DIR}/cxx_throw.obj"
OBJ_S_CXX_FUNCLET="${WORK_DIR}/cxx_funclet.obj"
DLL="${WORK_DIR}/vcruntime140.dll"

# ntdll import lib (built by build-ntdll-dll.sh into the sibling
# ntdll/ work tree). vcruntime140's C++ EH personality imports the
# real two-pass engine (RtlUnwindEx / NtRaiseException /
# RtlCaptureContext / RtlLookupFunctionEntry) from ntdll. The CMake
# dependency edge guarantees ntdll.lib exists first.
NTDLL_LIB="$(dirname "${OUT_HEADER}")/ntdll/ntdll.lib"
if [[ ! -s "${NTDLL_LIB}" ]]; then
    echo "build-vcruntime140-dll.sh: missing import lib ${NTDLL_LIB}" >&2
    exit 1
fi

CLANG="${CLANG:-clang}"
LLD_LINK="${LLD_LINK:-lld-link}"

"${CLANG}" \
    --target=x86_64-pc-windows-msvc \
    -c \
    -ffreestanding \
    -nostdlib \
    -fno-stack-protector \
    -fno-builtin \
    -fno-builtin-memset \
    -fno-builtin-memcpy \
    -fno-builtin-memmove \
    -mno-red-zone \
    -fasynchronous-unwind-tables \
    -O2 \
    -Wall -Wextra \
    "${SRC_C}" \
    -o "${OBJ_C}"

# Assemble the .S files alongside the C compile. Same target;
# clang's integrated assembler handles them.
"${CLANG}" --target=x86_64-pc-windows-msvc -c -ffreestanding -nostdlib \
    "${SRC_S_CHKSTK}" -o "${OBJ_S_CHKSTK}"
"${CLANG}" --target=x86_64-pc-windows-msvc -c -ffreestanding -nostdlib \
    "${SRC_S_GUARD}" -o "${OBJ_S_GUARD}"
"${CLANG}" --target=x86_64-pc-windows-msvc -c -ffreestanding -nostdlib \
    "${SRC_S_CXX_THROW}" -o "${OBJ_S_CXX_THROW}"
"${CLANG}" --target=x86_64-pc-windows-msvc -c -ffreestanding -nostdlib \
    "${SRC_S_CXX_FUNCLET}" -o "${OBJ_S_CXX_FUNCLET}"

rm -f "${DLL}"

# /base:0x10300000 — moved out of the standard 0x10030000 slot
# because kernel32 has grown past 0x10000 of code+data (it now
# spans 0x10020000..0x10031000) and was overlapping vcruntime140's
# old slot with a "virt already mapped" panic at first PE-import
# DLL load. 0x10300000 is past every DLL in the preload set (the
# last is dwrite at 0x102d0000) with comfortable headroom.
set +e
"${LLD_LINK}" \
    /dll \
    /noentry \
    /nodefaultlib \
    /base:0x10300000 \
    /export:memset \
    /export:memcpy \
    /export:memmove \
    /export:memcmp \
    /export:memchr \
    /export:__C_specific_handler=ntdll.__C_specific_handler \
    /export:__C_specific_handler_noexcept=ntdll.__C_specific_handler \
    /export:__CxxFrameHandler3 \
    /export:__CxxFrameHandler4 \
    /export:_CxxThrowException \
    /export:_purecall \
    /export:__std_terminate \
    /export:__std_exception_copy \
    /export:__std_exception_destroy \
    /export:__std_type_info_compare \
    /export:__std_type_info_hash \
    /export:__std_type_info_name \
    /export:__RTDynamicCast \
    /export:strstr \
    /export:__vcrt_InitializeCriticalSectionEx \
    /export:__vcrt_GetModuleHandleW \
    /export:__vcrt_GetModuleFileNameW \
    /export:__vcrt_LoadLibraryExW \
    /export:__CxxUnwind \
    /export:_fltused \
    /export:__chkstk \
    /export:_guard_dispatch_icall \
    /export:_guard_xfg_dispatch_icall \
    "/export:??_7type_info@@6B@" \
    /out:"${DLL}" \
    "${OBJ_C}" \
    "${OBJ_S_CHKSTK}" \
    "${OBJ_S_GUARD}" \
    "${OBJ_S_CXX_THROW}" \
    "${OBJ_S_CXX_FUNCLET}" \
    "${NTDLL_LIB}" 2>&1 | grep -v "align specified without /driver"
LINK_RC=${PIPESTATUS[0]}
set -e
if [[ ${LINK_RC} -ne 0 ]]; then
    echo "build-vcruntime140-dll.sh: lld-link failed (rc=${LINK_RC})" >&2
    exit "${LINK_RC}"
fi

if [[ ! -s "${DLL}" ]]; then
    echo "build-vcruntime140-dll.sh: lld-link produced no output" >&2
    exit 1
fi

python3 "${EMBED}" \
    "${DLL}" \
    "${OUT_HEADER}" \
    kBinVcruntime140DllBytes \
    --namespace "duetos::fs::generated"

echo "build-vcruntime140-dll.sh: wrote ${OUT_HEADER} (DLL $(stat -c%s "${DLL}") bytes)"
