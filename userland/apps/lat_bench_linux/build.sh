#!/usr/bin/env bash
# userland/apps/lat_bench_linux/build.sh
#
# Compiles lat_bench_linux.c into a freestanding x86_64 Linux-ABI ELF (no
# libc; the source defines its own _start) and embeds it as
# kBinLatBenchLinuxBytes for kernel/proc/lat_bench.cpp.
#
# Usage: build.sh <repo_root> <out_header>
# Invoked from kernel/CMakeLists.txt.

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <repo_root> <out_header>" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
WORK_DIR="$(dirname "${OUT_HEADER}")/lat_bench_linux"
mkdir -p "${WORK_DIR}"

# No SSE: the kernel does not enable it for a bare ELF's threads.
"${CLANG:-clang}" \
    --target=x86_64-unknown-none-elf -ffreestanding -nostdlib -fno-pic -fno-pie \
    -mno-red-zone -fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables \
    -mno-sse -mno-sse2 -mno-mmx -mgeneral-regs-only -O2 -Wall -Wextra -Werror \
    -c -I "${REPO_ROOT}/userland/native-apps/lat_bench" \
    "${REPO_ROOT}/userland/apps/lat_bench_linux/lat_bench_linux.c" \
    -o "${WORK_DIR}/lat_bench_linux.o"
"${LLD:-ld.lld}" -static --no-dynamic-linker -e _start --build-id=none -Ttext=0x400000 \
    -o "${WORK_DIR}/lat_bench_linux.elf" "${WORK_DIR}/lat_bench_linux.o"
python3 "${REPO_ROOT}/tools/build/embed-blob.py" "${WORK_DIR}/lat_bench_linux.elf" \
    "${OUT_HEADER}" kBinLatBenchLinuxBytes --namespace "duetos::fs::generated"
