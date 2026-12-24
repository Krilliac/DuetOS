#!/usr/bin/env bash
#
# build-sxs-fixture.sh — build the side-by-side DLL fixture pairs.
#
# WHAT:
#   Compiles userland/libs/sxslib/sxslib.c into sxslib.dll and
#   userland/apps/sxs_test/sxs_test.c into sxstest.exe, with the .exe
#   statically importing two functions from the .dll. A second pair,
#   sxsplug.dll + sxshost.exe, is linked separately: the .exe loads the
#   .dll with LoadLibrary, and the .dll imports a built-in DLL
#   (oleaut32) that the .exe never names. SXSLIB.DLL imports it as well,
#   and a decoy file of that name lies in the same folder.
#
# WHY:
#   Unlike every other PE fixture in this tree, this pair is NOT embedded
#   into the kernel image. Both files are staged onto the FAT32 volume by
#   tools/qemu/run.sh, side by side in the root directory. The .exe can
#   therefore only run if the loader found, gated and bound a DLL that
#   ships beside it on disk — which is exactly the capability under test.
#   Embedding either half would make the test prove nothing.
#
# USAGE:
#   tools/build/build-sxs-fixture.sh --out-dir <dir>
#
#   Produces <dir>/SXSLIB.DLL, <dir>/SXSTEST.EXE, <dir>/SXSPLUG.DLL,
#   <dir>/SXSHOST.EXE and <dir>/oleaut32.dll. The names are the
#   DOS 8.3 short names the FAT32 image builder writes, so the import
#   name recorded in the .exe ("sxslib.dll") matches the on-disk entry
#   case-insensitively with no short-name mangling involved.
#   <dir>/many-files holds how many copies of SXSPLUG.DLL SXSHOST.EXE
#   expects in SXSMANY: one more than the kernel's DLL file cache has slots.
#
# ENV:
#   CC   mingw cross compiler (default x86_64-w64-mingw32-gcc)
#
# EXITS 0 with no output produced when the toolchain is absent — the
# CMake caller treats a missing fixture as "battery row skipped", the
# same contract embed-blob.py --empty provides for embedded fixtures.

set -euo pipefail

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

CC="${CC:-x86_64-w64-mingw32-gcc}"
OUT_DIR=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        *) echo "error: unknown argument $1" >&2; exit 2 ;;
    esac
done

if [[ -z "${OUT_DIR}" ]]; then
    echo "usage: $0 --out-dir <dir>" >&2
    exit 2
fi

if ! command -v "${CC}" >/dev/null 2>&1; then
    echo "[sxs-fixture] ${CC} not found — skipping fixture build" >&2
    exit 0
fi

mkdir -p "${OUT_DIR}"

readonly DLL_SRC="${REPO_ROOT}/userland/libs/sxslib/sxslib.c"
readonly EXE_SRC="${REPO_ROOT}/userland/apps/sxs_test/sxs_test.c"
readonly DLL_OUT="${OUT_DIR}/SXSLIB.DLL"
readonly EXE_OUT="${OUT_DIR}/SXSTEST.EXE"
readonly IMPLIB="${OUT_DIR}/libsxslib.a"

# Freestanding on both halves: DuetOS's PE loader wants a 4096-byte
# SectionAlignment and no CRT startup it cannot satisfy.
COMMON=(-nostdlib -ffreestanding -fno-stack-protector -mno-stack-arg-probe)

# The DLL. --out-implib gives the .exe something to link against; the
# LIBRARY name baked into that import lib is the output basename, which
# is why the output is named sxslib.dll before being copied to the 8.3
# name. -Wl,--enable-auto-image-base is deliberately NOT used: a fixed
# preferred base keeps the loader's ASLR roll the only thing moving it.
"${CC}" "${COMMON[@]}" -shared \
    -Wl,--entry,DllMainCRTStartup \
    -Wl,--out-implib,"${IMPLIB}" \
    -Wl,--image-base,0x10400000 \
    -o "${OUT_DIR}/sxslib.dll" "${DLL_SRC}" -loleaut32
# Two-step rename for case-insensitive filesystems (NTFS via WSL).
mv -f "${OUT_DIR}/sxslib.dll" "${OUT_DIR}/sxslib.dll.tmp"
mv -f "${OUT_DIR}/sxslib.dll.tmp" "${DLL_OUT}"

# The .exe. Imports resolve against the import lib at link time and
# against the on-disk DLL at load time.
"${CC}" "${COMMON[@]}" \
    -e mainCRTStartup \
    -Wl,--subsystem,console \
    -Wl,--entry,mainCRTStartup \
    -o "${EXE_OUT}" "${EXE_SRC}" "${IMPLIB}" -lkernel32

# The run-time pair. No import library: SXSHOST.EXE must not name the plugin or
# anything the plugin needs, or the launch would map it.
"${CC}" "${COMMON[@]}" -shared \
    -Wl,--entry,DllMainCRTStartup \
    -Wl,--image-base,0x10440000 \
    -o "${OUT_DIR}/SXSPLUG.DLL" "${REPO_ROOT}/userland/libs/sxsplug/sxsplug.c" -loleaut32 -lkernel32
CACHE_SLOTS="$(sed -n 's/^constexpr u32 kCacheSlots = \([0-9]\{1,3\}\);$/\1/p' "${REPO_ROOT}/kernel/loader/sxs_dll.cpp")"
if [[ -z "${CACHE_SLOTS}" ]]; then
    echo "[sxs-fixture] kCacheSlots not found in kernel/loader/sxs_dll.cpp" >&2
    exit 1
fi
readonly MANY_FILES=$((CACHE_SLOTS + 1))
echo "${MANY_FILES}" > "${OUT_DIR}/many-files"
"${CC}" "${COMMON[@]}" -DSXS_MANY_FILES="${MANY_FILES}" \
    -e mainCRTStartup \
    -Wl,--subsystem,console \
    -Wl,--entry,mainCRTStartup \
    -o "${OUT_DIR}/SXSHOST.EXE" "${REPO_ROOT}/userland/apps/sxs_plugin/sxs_plugin.c" -lkernel32

# The decoy. The output name is the DLL name in its export table.
"${CC}" "${COMMON[@]}" -shared \
    -Wl,--entry,DllMainCRTStartup \
    -Wl,--image-base,0x10480000 \
    -o "${OUT_DIR}/oleaut32.dll" "${REPO_ROOT}/userland/libs/sxsplug/oleaut32_decoy.c"

echo "[sxs-fixture] built SXSLIB.DLL + SXSTEST.EXE, SXSPLUG.DLL + SXSHOST.EXE and oleaut32.dll in ${OUT_DIR}"
