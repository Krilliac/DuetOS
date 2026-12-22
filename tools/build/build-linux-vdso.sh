#!/usr/bin/env bash
# tools/build/build-linux-vdso.sh
#
# Assembles kernel/subsystems/linux/vdso/vdso.S (with
# -DDUETOS_VDSO_BUILD), links it with vdso.lds into an ELF shared
# object (linux-vdso.so.1: one R+X PT_LOAD at offset/vaddr 0,
# PT_DYNAMIC, DT_HASH + DT_GNU_HASH, symbol version LINUX_2.6),
# strips it, verifies it has no dynamic relocations and fits in one
# 4 KiB page, and embeds the WHOLE stripped ELF as a constexpr u8
# array. The kernel maps those bytes at the vDSO base and reports the
# base as AT_SYSINFO_EHDR.
#
# Output: a C++ header containing kBinLinuxVdsoBytes (the image) plus
# kOffLinuxVdso* constants: each export's offset from the image base
# (== its st_value, because the image is linked at 0).
#
# Usage:
#     build-linux-vdso.sh <repo_root> <out_header>

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <repo_root> <out_header>" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
SRC="${REPO_ROOT}/kernel/subsystems/linux/vdso/vdso.S"
LDS="${REPO_ROOT}/kernel/subsystems/linux/vdso/vdso.lds"
EMBED="${REPO_ROOT}/tools/build/embed-blob.py"

WORK_DIR="$(dirname "${OUT_HEADER}")/linux-vdso"
mkdir -p "${WORK_DIR}"
OBJ="${WORK_DIR}/vdso.o"
ELF="${WORK_DIR}/vdso.elf"
BIN="${WORK_DIR}/vdso.bin"

CLANG="${CLANG:-clang}"
LD="${LD:-ld.lld}"
# Prefer llvm-objcopy, but fall back to GNU binutils objcopy when it is
# absent (e.g. the release-channels CI runner installs clang/lld but not
# the full llvm package). Both support `-O binary --only-section`. A bare
# `OBJCOPY:-llvm-objcopy` default produced a cryptic exit 127 here.
if [[ -z "${OBJCOPY:-}" ]]; then
    if command -v llvm-objcopy >/dev/null 2>&1; then
        OBJCOPY="llvm-objcopy"
    elif command -v objcopy >/dev/null 2>&1; then
        OBJCOPY="objcopy"
    else
        echo "build-linux-vdso.sh: neither llvm-objcopy nor objcopy found on PATH" >&2
        exit 1
    fi
fi

# Assemble for the Linux x86_64 ABI (System V) — this code runs
# in Linux-ELF user processes, NOT in the Windows PE userland.
# DUETOS_VDSO_BUILD enables the body (the kernel's own CMake glob
# compiles the same file to an empty object).
"${CLANG}" --target=x86_64-linux-gnu -ffreestanding -nostdinc \
    -DDUETOS_VDSO_BUILD -fno-pic -c "${SRC}" -o "${OBJ}"

# Link as a shared object with the one-segment script. -Bsymbolic +
# local internal labels mean no dynamic relocations; --hash-style=both
# gives glibc (DT_GNU_HASH) and musl/older loaders (DT_HASH) a table.
"${LD}" -shared -nostdlib -Bsymbolic --no-undefined --build-id=none \
    --hash-style=both -z max-page-size=4096 -z noexecstack \
    -soname=linux-vdso.so.1 -T "${LDS}" -o "${ELF}" "${OBJ}"

# Strip the static symbol table / section noise; .dynsym stays.
"${OBJCOPY}" --strip-all "${ELF}" "${BIN}"

# Sanity: non-empty, fits in one 4 KiB page, no dynamic relocations,
# exactly one PT_LOAD starting at offset 0 / vaddr 0.
SIZE="$(stat -c%s "${BIN}")"
if [[ "${SIZE}" -eq 0 ]]; then
    echo "build-linux-vdso.sh: produced 0-byte image" >&2
    exit 1
fi
if [[ "${SIZE}" -gt 4096 ]]; then
    echo "build-linux-vdso.sh: image ${SIZE} bytes exceeds one page (4096)" >&2
    exit 1
fi
if [[ -z "${READELF:-}" ]]; then
    if command -v llvm-readelf >/dev/null 2>&1; then
        READELF="llvm-readelf"
    elif command -v readelf >/dev/null 2>&1; then
        READELF="readelf"
    else
        echo "build-linux-vdso.sh: neither llvm-readelf nor readelf found on PATH" >&2
        exit 1
    fi
fi
# Not `readelf | grep -q`: with pipefail an early match can end as "no match", and the check would pass.
RELOCS="$("${READELF}" -r "${BIN}")"
if grep -Eq 'R_X86_64_' <<<"${RELOCS}"; then
    echo "build-linux-vdso.sh: vDSO has dynamic relocations; it must be position-independent without them" >&2
    "${READELF}" -r "${BIN}" >&2
    exit 1
fi
LOAD_COUNT="$("${READELF}" -lW "${BIN}" | awk '$1=="LOAD"' | wc -l)"
LOAD_AT_ZERO="$("${READELF}" -lW "${BIN}" | awk '$1=="LOAD" && $2 ~ /^0x0+$/ && $3 ~ /^0x0+$/' | wc -l)"
if [[ "${LOAD_COUNT}" -ne 1 || "${LOAD_AT_ZERO}" -ne 1 ]]; then
    echo "build-linux-vdso.sh: expected exactly one PT_LOAD at offset 0 / vaddr 0" >&2
    "${READELF}" -lW "${BIN}" >&2
    exit 1
fi

python3 "${EMBED}" \
    "${BIN}" \
    "${OUT_HEADER}" \
    kBinLinuxVdsoBytes \
    --namespace "duetos::subsystems::linux::vdso::generated"

# Append per-export offset constants. We pull them from the
# intermediate ELF's symbol table via `nm --defined-only` so a
# reordering of vdso.S doesn't silently desync the kernel-side
# spawn wiring from the actual byte layout. Each known export
# gets a kOffLinuxVdso<Camel> constant; missing exports are a
# hard error so a fat-fingered rename in vdso.S can't ship
# undetected.
# Same llvm-vs-binutils fallback as OBJCOPY above: `nm --defined-only`
# is supported by both llvm-nm and GNU binutils nm.
if [[ -z "${NM:-}" ]]; then
    if command -v llvm-nm >/dev/null 2>&1; then
        NM="llvm-nm"
    elif command -v nm >/dev/null 2>&1; then
        NM="nm"
    else
        echo "build-linux-vdso.sh: neither llvm-nm nor nm found on PATH" >&2
        exit 1
    fi
fi
declare -A WANTED_OFFSETS=(
    [__kernel_rt_sigreturn]=kOffLinuxVdsoRtSigreturn
    [__vdso_clock_gettime]=kOffLinuxVdsoClockGettime
    [__vdso_gettimeofday]=kOffLinuxVdsoGettimeofday
    [__vdso_time]=kOffLinuxVdsoTime
    [__vdso_getcpu]=kOffLinuxVdsoGetcpu
)

# Strip embed-blob.py's 5-level nested namespace closer (each
# closer is on its own line, last 5 non-empty lines of the
# file), append our constants inside the innermost namespace,
# then re-emit the 5 closers. embed-blob.py uses the pre-C++17
# nested form (`namespace duetos { namespace subsystems { ... }`),
# so we close in the same order we strip.
NAMESPACE_TAIL=$'} // namespace generated\n} // namespace vdso\n} // namespace linux\n} // namespace subsystems\n} // namespace duetos'
HEADER_BODY="$(head -n -5 "${OUT_HEADER}")"
{
    echo "${HEADER_BODY}"
    echo ""
    echo "// Per-export byte offsets within kBinLinuxVdsoBytes."
    echo "// Generated from \`${NM} --defined-only\` on the intermediate"
    echo "// ELF, so a reordering of vdso.S can't silently desync."
    for sym in "${!WANTED_OFFSETS[@]}"; do
        # Address is the 1st column of nm output for defined
        # symbols; the image is linked at 0 with its single
        # PT_LOAD at file offset 0 (checked above), so the symbol
        # address IS the offset from the mapping base.
        addr="$(${NM} --defined-only "${ELF}" \
            | awk -v s="${sym}" '$3==s {print $1; exit}')"
        if [[ -z "${addr}" ]]; then
            echo "build-linux-vdso.sh: missing export ${sym} in ${ELF}" >&2
            exit 1
        fi
        printf 'inline constexpr unsigned long %s = 0x%s;\n' \
            "${WANTED_OFFSETS[${sym}]}" "${addr}"
    done
    echo ""
    echo "${NAMESPACE_TAIL}"
} > "${OUT_HEADER}.tmp"
mv "${OUT_HEADER}.tmp" "${OUT_HEADER}"

echo "build-linux-vdso.sh: wrote ${OUT_HEADER} (ELF image ${SIZE} bytes, ${#WANTED_OFFSETS[@]} export offsets)"
