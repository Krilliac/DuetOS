#!/usr/bin/env bash
# tools/build/build-pe32-wait.sh
#
# Builds userland/apps/pe32_wait (the WaitForMultipleObjects checks as an
# i386 PE32 program) and embeds it as a C header.
#
# The older PE32 fixtures need i686-w64-mingw32-gcc and turn into empty
# blobs on a host that lacks it. This one uses the clang and lld that the
# kernel build needs anyway, plus the mingw-w64 headers, which are the same
# files for i386 and x86_64.
#
# Usage:
#     build-pe32-wait.sh <repo_root> <out_header>
#
# Invoked from kernel/CMakeLists.txt via duetos_embed_blob.

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <repo_root> <out_header>" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
SRC_DIR="${REPO_ROOT}/userland/apps/pe32_wait"
WORK_DIR="$(dirname "${OUT_HEADER}")/pe32_wait"
mkdir -p "${WORK_DIR}"

CLANG="${CLANG:-clang}"
LLD_LINK="${LLD_LINK:-lld-link}"
DLLTOOL="${LLVM_DLLTOOL:-llvm-dlltool}"

HEADERS=""
for dir in "${MINGW_W64_INCLUDE:-}" /usr/share/mingw-w64/include /usr/x86_64-w64-mingw32/include; do
    if [[ -n "${dir}" && -f "${dir}/windows.h" ]]; then
        HEADERS="${dir}"
        break
    fi
done
if [[ -z "${HEADERS}" ]]; then
    echo "build-pe32-wait.sh: no mingw-w64 windows.h found; set MINGW_W64_INCLUDE" >&2
    exit 1
fi

"${CLANG}" \
    --target=i686-w64-mingw32 -c -O2 -Wall -Wextra \
    -ffreestanding -fno-builtin -fno-stack-protector -mno-stack-arg-probe \
    -fno-asynchronous-unwind-tables \
    -isystem "${HEADERS}" -I "${REPO_ROOT}/userland/apps" \
    "${SRC_DIR}/pe32_wait.c" -o "${WORK_DIR}/pe32_wait.obj"

"${DLLTOOL}" -m i386 -k -d "${SRC_DIR}/kernel32_x86.def" -l "${WORK_DIR}/kernel32_x86.lib"

"${LLD_LINK}" \
    /nologo /nodefaultlib /machine:x86 /safeseh:no \
    /subsystem:console /entry:mainCRTStartup \
    /out:"${WORK_DIR}/pe32_wait.exe" \
    "${WORK_DIR}/pe32_wait.obj" "${WORK_DIR}/kernel32_x86.lib"

python3 "${REPO_ROOT}/tools/build/embed-blob.py" \
    "${WORK_DIR}/pe32_wait.exe" "${OUT_HEADER}" \
    kBinPe32WaitBytes --namespace "duetos::fs::generated"
