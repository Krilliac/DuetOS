#!/usr/bin/env bash
# build-msi-dll.sh - compile + embed msi.dll (Windows Installer subset).
# Unlike the generic stub DLLs it imports from kernel32 / advapi32 / shell32
# (and ntdll for __chkstk), linked against the import libraries those DLL
# builds leave next to the output header.
#
# Usage: build-msi-dll.sh <repo_root> <out_header>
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
WORK_DIR="${KDIR}/msi"
mkdir -p "${WORK_DIR}"
OBJ="${WORK_DIR}/msi.obj"
DLL="${WORK_DIR}/msi.dll"

"${CLANG}" --target=x86_64-pc-windows-msvc -c \
    -ffreestanding -nostdlib -fno-stack-protector -fno-builtin \
    -mno-red-zone -fno-asynchronous-unwind-tables -O2 -Wall -Wextra -Werror \
    "${REPO_ROOT}/userland/libs/msi/msi.c" -o "${OBJ}"

rm -f "${DLL}"
"${LLD_LINK}" /dll /noentry /nodefaultlib /base:0x10560000 /out:"${DLL}" "${OBJ}" \
    "${KDIR}/kernel32/kernel32.lib" "${KDIR}/advapi32/advapi32.lib" \
    "${KDIR}/shell32/shell32.lib" "${KDIR}/ntdll/ntdll.lib"

python3 "${REPO_ROOT}/tools/build/embed-blob.py" "${DLL}" "${OUT_HEADER}" kBinMsiDllBytes \
    --namespace "duetos::fs::generated"
echo "build-msi-dll.sh: wrote ${OUT_HEADER} (msi.dll $(stat -c%s "${DLL}") bytes)"
