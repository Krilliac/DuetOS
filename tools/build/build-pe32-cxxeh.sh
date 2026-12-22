#!/usr/bin/env bash
# tools/build/build-pe32-cxxeh.sh
#
# Builds userland/apps/pe32_cxxeh (C++ exceptions in an i386 PE32 program)
# and embeds it as a C header. clang --target=i686-pc-windows-msvc emits the
# same FuncInfo / ThrowInfo tables, registration nodes and funclets as MSVC;
# lld-link binds it to the import libraries the i386 kernel32 and
# vcruntime140 builds leave behind. No MSVC SDK, no CRT.
#
# Usage:
#     build-pe32-cxxeh.sh <repo_root> <out_header>
#
# Invoked from kernel/CMakeLists.txt via duetos_embed_blob.

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <repo_root> <out_header>" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
KDIR="$(dirname "${OUT_HEADER}")"
WORK_DIR="${KDIR}/pe32_cxxeh"
mkdir -p "${WORK_DIR}"

CLANG="${CLANG:-clang}"
LLD_LINK="${LLD_LINK:-lld-link}"
DLLTOOL="${LLVM_DLLTOOL:-llvm-dlltool}"
SRC_DIR="${REPO_ROOT}/userland/apps/pe32_cxxeh"
LIBS=("${KDIR}/kernel32_32/kernel32.lib" "${KDIR}/vcruntime140_32/vcruntime140.lib")

for lib in "${LIBS[@]}"; do
    if [[ ! -s "${lib}" ]]; then
        echo "build-pe32-cxxeh.sh: missing import lib ${lib}" >&2
        exit 1
    fi
done

# -O2: the optimiser keeps the callers' values in registers across the
# calls that throw, which is what the "registers" case is about.
"${CLANG}" \
    --target=i686-pc-windows-msvc -c -O2 -Wall -Wextra -Werror \
    -fexceptions -fcxx-exceptions -fno-rtti \
    -ffreestanding -fno-stack-protector \
    "${SRC_DIR}/pe32_cxxeh.cpp" -o "${WORK_DIR}/pe32_cxxeh.obj"

"${DLLTOOL}" -m i386 -k -d "${SRC_DIR}/msvcrt_x86.def" -l "${WORK_DIR}/msvcrt_x86.lib"

# msvcrt_x86.lib first: vcruntime140.lib has _CxxThrowException as well.
"${LLD_LINK}" \
    /nologo /nodefaultlib /machine:x86 /safeseh:no \
    /subsystem:console /entry:mainCRTStartup \
    /out:"${WORK_DIR}/pe32_cxxeh.exe" \
    "${WORK_DIR}/pe32_cxxeh.obj" "${WORK_DIR}/msvcrt_x86.lib" "${LIBS[@]}"

python3 "${REPO_ROOT}/tools/build/embed-blob.py" \
    "${WORK_DIR}/pe32_cxxeh.exe" "${OUT_HEADER}" \
    kBinPe32CxxEhBytes --namespace "duetos::fs::generated"
