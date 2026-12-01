#!/usr/bin/env bash
# userland/apps/interop_elf_pe/build.sh
#
# Compiles one freestanding PE <-> ELF kernel-pipe interop fixture (either a
# Linux ELF64 or a Windows PE64 importing kernel32.dll) using host LLVM tools
# (clang + ld.lld / lld-link + llvm-dlltool) and embeds it into a generated
# C++ header via tools/build/embed-blob.py.
#
# Usage:
#     build.sh <repo_root> <out_header> <elf|pe> <fixture_name> <cpp_symbol>
#
# Invoked from kernel/CMakeLists.txt via add_custom_command.

set -euo pipefail

if [[ $# -ne 5 ]]; then
    echo "usage: $0 <repo_root> <out_header> <elf|pe> <fixture_name> <cpp_symbol>" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
KIND="$3"
NAME="$4"
SYMBOL="$5"

SRC_DIR="${REPO_ROOT}/userland/apps/interop_elf_pe"
SRC_C="${SRC_DIR}/${NAME}.c"
EMBED="${REPO_ROOT}/tools/build/embed-blob.py"

WORK_DIR="$(dirname "${OUT_HEADER}")/interop_elf_pe_${NAME}"
mkdir -p "${WORK_DIR}"

resolve_tool() {
    local requested="$1"
    shift
    if [[ -n "${requested}" ]] && command -v "${requested}" >/dev/null 2>&1; then
        echo "${requested}"
        return 0
    fi
    local candidate
    for candidate in "$@"; do
        if command -v "${candidate}" >/dev/null 2>&1; then
            echo "${candidate}"
            return 0
        fi
    done
    echo "interop_elf_pe/build.sh: missing required tool (tried ${requested} $*)" >&2
    exit 1
}

CLANG_BIN="$(resolve_tool "${CLANG:-clang}" clang clang-20 clang-19 clang-18 clang-17)"

case "${KIND}" in
    elf)
        LLD_BIN="$(resolve_tool "${LLD:-ld.lld}" ld.lld ld.lld-20 ld.lld-19 ld.lld-18 ld.lld-17)"
        OBJ="${WORK_DIR}/${NAME}.o"
        BIN="${WORK_DIR}/${NAME}.elf"
        rm -f "${OBJ}" "${BIN}"

        "${CLANG_BIN}" \
            --target=x86_64-unknown-none-elf \
            -ffreestanding \
            -nostdlib \
            -fno-pic \
            -fno-pie \
            -mno-red-zone \
            -fno-stack-protector \
            -fno-builtin \
            -fno-asynchronous-unwind-tables \
            -fno-omit-frame-pointer \
            -mno-sse \
            -mno-sse2 \
            -mno-mmx \
            -mgeneral-regs-only \
            -Os \
            -Wall -Wextra -Werror \
            -I"${SRC_DIR}" \
            -c "${SRC_C}" \
            -o "${OBJ}"

        "${LLD_BIN}" \
            -static \
            --no-dynamic-linker \
            -e _start \
            --build-id=none \
            -Ttext=0x400000 \
            -o "${BIN}" \
            "${OBJ}"

        if [[ ! -s "${BIN}" ]]; then
            echo "interop_elf_pe/build.sh: ld.lld produced no ELF output for ${NAME}" >&2
            exit 1
        fi
        ;;
    pe)
        LLD_LINK_BIN="$(resolve_tool "${LLD_LINK:-lld-link}" lld-link lld-link-20 lld-link-19 lld-link-18 lld-link-17)"
        DLLTOOL_BIN="$(resolve_tool "${DLLTOOL:-llvm-dlltool}" llvm-dlltool llvm-dlltool-20 llvm-dlltool-19 llvm-dlltool-18 llvm-dlltool-17 llvm-dlltool-16 x86_64-w64-mingw32-dlltool)"
        OBJ="${WORK_DIR}/${NAME}.obj"
        LIB="${WORK_DIR}/kernel32.lib"
        BIN="${WORK_DIR}/${NAME}.exe"
        rm -f "${OBJ}" "${LIB}" "${BIN}"

        "${DLLTOOL_BIN}" -d "${SRC_DIR}/kernel32.def" -l "${LIB}" -m i386:x86-64

        "${CLANG_BIN}" \
            --target=x86_64-pc-windows-msvc \
            -c \
            -ffreestanding \
            -nostdlib \
            -fno-stack-protector \
            -fno-builtin \
            -mno-red-zone \
            -mno-sse \
            -mno-sse2 \
            -mno-mmx \
            -mgeneral-regs-only \
            -fno-asynchronous-unwind-tables \
            -O2 \
            -Wall -Wextra -Werror \
            -I"${SRC_DIR}" \
            "${SRC_C}" \
            -o "${OBJ}"

        set +e
        "${LLD_LINK_BIN}" \
            /subsystem:console \
            /entry:_start \
            /nodefaultlib \
            /base:0x140000000 \
            /out:"${BIN}" \
            "${OBJ}" \
            "${LIB}" 2>&1 | grep -v "align specified without /driver"
        LINK_RC=${PIPESTATUS[0]}
        set -e
        if [[ ${LINK_RC} -ne 0 || ! -s "${BIN}" ]]; then
            echo "interop_elf_pe/build.sh: lld-link failed for ${NAME} (rc=${LINK_RC})" >&2
            exit 1
        fi
        ;;
    *)
        echo "interop_elf_pe/build.sh: unknown fixture kind '${KIND}' (expected elf or pe)" >&2
        exit 2
        ;;
esac

python3 "${EMBED}" \
    "${BIN}" \
    "${OUT_HEADER}" \
    "${SYMBOL}" \
    --namespace "duetos::fs::generated"

echo "interop_elf_pe/build.sh: wrote ${OUT_HEADER} (${KIND} $(stat -c%s "${BIN}") bytes)"
