#!/usr/bin/env bash
# tools/build/build-top-page-probe.sh
#
# Compiles userland/apps/top_page_probe/top_page_probe.c into a
# freestanding x86_64 Linux-ABI ELF (no libc, no crt: the probe defines
# its own _start and inline syscall asm) and embeds the bytes into a C++
# header via embed-blob.py.
#
# The kernel spawns it through core::SpawnElfLinux only when the boot
# cmdline carries `va_probe=top-page` (kernel/arch/x86_64/va_ceiling_probe.cpp);
# tools/test/top-page-syscall-smoke.sh boots that way and grades the run.
#
# Usage:
#     build-top-page-probe.sh <repo_root> <out_header>
#
# Arguments are absolute paths. Invoked from CMake via
# add_custom_command -- see kernel/CMakeLists.txt.

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <repo_root> <out_header>" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
SRC_C="${REPO_ROOT}/userland/apps/top_page_probe/top_page_probe.c"
EMBED="${REPO_ROOT}/tools/build/embed-blob.py"

WORK_DIR="$(dirname "${OUT_HEADER}")/top_page_probe"
mkdir -p "${WORK_DIR}"

CLANG="${CLANG:-clang}"
LLD="${LLD:-ld.lld}"

# Same flags as build-synxtest.sh: freestanding, no libc, no PIC
# (the kernel ELF loader v0 applies no relocations), no red zone, no
# canary, no unwind tables.
CFLAGS=(
    --target=x86_64-unknown-none-elf
    -ffreestanding
    -nostdlib
    -fno-pic
    -fno-pie
    -mno-red-zone
    -fno-stack-protector
    -fno-builtin
    -fno-asynchronous-unwind-tables
    -fno-omit-frame-pointer
    # GPR-only payload, as build-synxtest.sh (no SSE state assumed).
    -mno-sse
    -mno-sse2
    -mno-mmx
    -mgeneral-regs-only
    -Os
    -Wall -Wextra
)

"${CLANG}" "${CFLAGS[@]}" -c "${SRC_C}" -o "${WORK_DIR}/top_page_probe.o"

# Static, no dynamic loader, no default libs. Entry is `_start`
# (defined by top_page_probe.c). Image base 0x400000, far below the
# ceiling page the probe works at.
"${LLD}" \
    -static \
    --no-dynamic-linker \
    -e _start \
    --build-id=none \
    -Ttext=0x400000 \
    -o "${WORK_DIR}/top_page_probe.elf" \
    "${WORK_DIR}/top_page_probe.o"

if [[ ! -s "${WORK_DIR}/top_page_probe.elf" ]]; then
    echo "build-top-page-probe.sh: lld produced no output" >&2
    exit 1
fi

python3 "${EMBED}" \
    "${WORK_DIR}/top_page_probe.elf" \
    "${OUT_HEADER}" \
    kBinTopPageProbeElfBytes \
    --namespace "duetos::fs::generated"

echo "build-top-page-probe.sh: wrote ${OUT_HEADER} (ELF $(stat -c%s "${WORK_DIR}/top_page_probe.elf") bytes)"
