#!/usr/bin/env bash
# userland/libs/steam_api/build.sh — build + embed freestanding PE64 steam_api64.dll.
# Usage: build.sh <repo_root> <out_header>

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <repo_root> <out_header>" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
SRC_DIR="${REPO_ROOT}/userland/libs/steam_api"
SRC_C="${SRC_DIR}/steam_api.c"
DEF_FILE="${SRC_DIR}/steam_api.def"
EMBED="${REPO_ROOT}/tools/build/embed-blob.py"

WORK_DIR="$(dirname "${OUT_HEADER}")/steam_api64"
mkdir -p "${WORK_DIR}"
OBJ="${WORK_DIR}/steam_api.obj"
DLL="${WORK_DIR}/steam_api64.dll"

CLANG="${CLANG:-clang}"
LLD_LINK="${LLD_LINK:-lld-link}"

"${CLANG}" \
    --target=x86_64-pc-windows-msvc \
    -c \
    -ffreestanding -nostdlib -fno-stack-protector -fno-builtin \
    -mno-red-zone -fno-asynchronous-unwind-tables \
    -O2 -Wall -Wextra -Werror \
    "${SRC_C}" -o "${OBJ}"

rm -f "${DLL}"
set +e
"${LLD_LINK}" \
    /dll /noentry /nodefaultlib /base:0x10510000 \
    "/def:${DEF_FILE}" \
    /out:"${DLL}" "${OBJ}" 2>&1 | grep -v "align specified without /driver"
LINK_RC=${PIPESTATUS[0]}
set -e
if [[ ${LINK_RC} -ne 0 ]]; then
    echo "steam_api/build.sh: lld-link failed (rc=${LINK_RC})" >&2
    exit "${LINK_RC}"
fi

python3 "${EMBED}" "${DLL}" "${OUT_HEADER}" kBinSteamApi64DllBytes --namespace "duetos::fs::generated"
echo "steam_api/build.sh: wrote ${OUT_HEADER} (steam_api64 $(stat -c%s "${DLL}") bytes)"
