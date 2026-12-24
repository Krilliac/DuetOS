#!/usr/bin/env bash
# build-msiexec.sh - compile + embed msiexec.exe (ramfs /bin/msiexec.exe),
# linked against the kernel32 and msi import libraries of this build.
#
# Usage: build-msiexec.sh <repo_root> <out_header>
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <repo_root> <out_header>" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
CLANG="${CLANG:-clang}"
LLD_LINK="${LLD_LINK:-lld-link}"
KDIR="$(dirname "${OUT_HEADER}")"
WORK_DIR="${KDIR}/msiexec"
mkdir -p "${WORK_DIR}"
OBJ="${WORK_DIR}/msiexec.obj"
EXE="${WORK_DIR}/msiexec.exe"

"${CLANG}" --target=x86_64-pc-windows-msvc -c \
    -ffreestanding -nostdlib -fno-stack-protector -fno-builtin \
    -mno-red-zone -fno-asynchronous-unwind-tables -O2 -Wall -Wextra -Werror \
    "${REPO_ROOT}/userland/apps/msiexec/msiexec.c" -o "${OBJ}"

rm -f "${EXE}"
"${LLD_LINK}" /subsystem:console /entry:mainCRTStartup /nodefaultlib /base:0x140000000 /out:"${EXE}" "${OBJ}" \
    "${KDIR}/kernel32/kernel32.lib" "${KDIR}/msi/msi.lib"

python3 "${REPO_ROOT}/tools/build/embed-blob.py" "${EXE}" "${OUT_HEADER}" kBinMsiexecBytes \
    --namespace "duetos::fs::generated"
echo "build-msiexec.sh: wrote ${OUT_HEADER} (msiexec.exe $(stat -c%s "${EXE}") bytes)"
