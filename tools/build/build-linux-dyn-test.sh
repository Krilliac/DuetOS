#!/usr/bin/env bash
# tools/build/build-linux-dyn-test.sh
#
# Builds the dynamic-musl Linux runtime tree used by the third-party-runtime
# plan, step 1, and prints the DUETOS_STAGE_DIRS value that stages it onto
# the FAT32 image root.
#
# Output tree (<out>/stage, mirrors the guest FAT32 root):
#   lib/ld-musl-x86_64.so.1   musl's libc.so (dynamic loader + libc, one file;
#                             FAT32 has no symlinks so it is a real copy)
#   etc/ld-musl-x86_64.path   loader search path file (/lib:/usr/lib)
#   usr/bin/dyn_main          dynamically linked test ELF (PT_INTERP =
#                             /lib/ld-musl-x86_64.so.1)
#   usr/lib/libdynplugin.so   the .so dyn_main dlopen()s
#
# Sources: tests/fixtures/linux-dyn/{dyn_main,dyn_plugin}.c
# Toolchain: musl-gcc from the Debian/Ubuntu `musl musl-tools musl-dev`
# packages (see wiki/tooling/Dev-Host-Setup.md; licence notes in
# third_party/musl/README.md).
#
# Usage:
#   tools/build/build-linux-dyn-test.sh <out_dir>
#
# ENV:
#   MUSL_ROOT   Optional prefix holding an unpacked copy of the three .deb
#               packages (for hosts without root: `apt-get download musl
#               musl-tools musl-dev; dpkg -x <deb> $MUSL_ROOT`). When unset the
#               system musl-gcc is used.
#   REALGCC     Host gcc driver musl-gcc wraps (default x86_64-linux-gnu-gcc,
#               falling back to gcc).
#
# The last stdout line is "DUETOS_STAGE_DIRS=<out>/stage" -style key=value:
#   =<out>/stage   (empty guest prefix = FAT32 root)

set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <out_dir>" >&2
    exit 2
fi

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
readonly SRC_DIR="${REPO_ROOT}/tests/fixtures/linux-dyn"
OUT_DIR="$(mkdir -p "$1" && cd "$1" && pwd)"
readonly OUT_DIR
readonly STAGE="${OUT_DIR}/stage"

REALGCC="${REALGCC:-x86_64-linux-gnu-gcc}"
command -v "${REALGCC}" > /dev/null 2>&1 || REALGCC=gcc

CC_ARGS=()
LIBC_SO=""
if [[ -n "${MUSL_ROOT:-}" ]]; then
    MUSL_ROOT="$(cd "${MUSL_ROOT}" && pwd)"
    LIBDIR="${MUSL_ROOT}/usr/lib/x86_64-linux-musl"
    INCDIR="${MUSL_ROOT}/usr/include/x86_64-linux-musl"
    LIBC_SO="${MUSL_ROOT}/lib/x86_64-linux-musl/libc.so"
    for f in "${LIBDIR}/Scrt1.o" "${LIBDIR}/libc.a" "${INCDIR}/stdio.h" "${LIBC_SO}"; do
        [[ -e "${f}" ]] || { echo "error: MUSL_ROOT incomplete, missing ${f}" >&2; exit 1; }
    done
    # Re-rooted copy of /usr/lib/x86_64-linux-musl/musl-gcc.specs.
    SPECS="${OUT_DIR}/musl-gcc.specs"
    cat > "${SPECS}" << SPEC
%rename cpp_options old_cpp_options

*cpp_options:
-nostdinc -isystem ${INCDIR} -isystem include%s %(old_cpp_options)

*cc1:
%(cc1_cpu) -nostdinc -isystem ${INCDIR} -isystem include%s

*link_libgcc:
-L${LIBDIR} -L .%s

*libgcc:
libgcc.a%s %:if-exists(libgcc_eh.a%s)

*startfile:
%{shared:;static-pie:${LIBDIR}/rcrt1.o; :${LIBDIR}/Scrt1.o} ${LIBDIR}/crti.o crtbeginS.o%s

*endfile:
crtendS.o%s ${LIBDIR}/crtn.o

*link:
-dynamic-linker /lib/ld-musl-x86_64.so.1 -nostdlib %{shared:-shared} %{static:-static} %{static-pie:-static -pie --no-dynamic-linker} %{rdynamic:-export-dynamic}

*esp_link:


*esp_options:


*esp_cpp_options:


SPEC
    CC_ARGS=("${REALGCC}" -specs "${SPECS}")
else
    command -v musl-gcc > /dev/null 2>&1 || {
        echo "error: musl-gcc not found; sudo apt-get install musl musl-tools musl-dev (or set MUSL_ROOT)" >&2
        exit 1
    }
    CC_ARGS=(env "REALGCC=${REALGCC}" musl-gcc)
    LIBC_SO="/lib/x86_64-linux-musl/libc.so"
    [[ -e "${LIBC_SO}" ]] || LIBC_SO="/usr/lib/x86_64-linux-musl/libc.so"
fi
[[ -e "${LIBC_SO}" ]] || { echo "error: musl libc.so not found at ${LIBC_SO}" >&2; exit 1; }
# musl-gcc's own -L only covers /usr/lib/x86_64-linux-musl, which holds libc.a
# but not libc.so: without the libc.so directory first the link silently
# embeds libc.a and the "dynamic" ELF stops exercising the loader.
CC_ARGS+=("-L$(dirname "${LIBC_SO}")")

rm -rf "${STAGE}"
mkdir -p "${STAGE}/lib" "${STAGE}/etc" "${STAGE}/usr/bin" "${STAGE}/usr/lib"

COMMON=(-O2 -Wall -Wextra -Werror -fno-stack-protector)
"${CC_ARGS[@]}" "${COMMON[@]}" -shared -fPIC -o "${STAGE}/usr/lib/libdynplugin.so" "${SRC_DIR}/dyn_plugin.c"
"${CC_ARGS[@]}" "${COMMON[@]}" -pie -fPIE -o "${STAGE}/usr/bin/dyn_main" "${SRC_DIR}/dyn_main.c"
# Into variables first: with pipefail, `readelf | grep -q` fails when grep finds its match before readelf is done.
PLUGIN_RELOCS="$(readelf -rW "${STAGE}/usr/lib/libdynplugin.so")"
MAIN_DYNAMIC="$(readelf -dW "${STAGE}/usr/bin/dyn_main")"
if ! grep -qE '(JUMP_SLOT|GLOB_DAT).*strlen' <<<"${PLUGIN_RELOCS}"; then
    echo "error: libdynplugin.so has no JUMP_SLOT/GLOB_DAT for strlen (call folded away?)" >&2
    exit 1
fi
if ! grep -q 'RELATIVE' <<<"${PLUGIN_RELOCS}"; then
    echo "error: libdynplugin.so has no R_X86_64_RELATIVE relocations" >&2
    exit 1
fi
if ! grep -q 'NEEDED.*libc\.so' <<<"${MAIN_DYNAMIC}"; then
    echo "error: dyn_main has no DT_NEEDED libc.so (linked statically?)" >&2
    exit 1
fi

cp -L "${LIBC_SO}" "${STAGE}/lib/ld-musl-x86_64.so.1"
printf '/lib\n/usr/lib\n' > "${STAGE}/etc/ld-musl-x86_64.path"

# musl is MIT: the notice travels with the staged libc.so.
MUSL_COPYRIGHT=""
for c in "${MUSL_ROOT:-}/usr/share/doc/musl/copyright" /usr/share/doc/musl/copyright; do
    if [[ -f "${c}" ]]; then
        MUSL_COPYRIGHT="${c}"
        break
    fi
done
[[ -n "${MUSL_COPYRIGHT}" ]] || { echo "error: musl copyright file not found (the MIT notice must ship with libc.so)" >&2; exit 1; }
mkdir -p "${STAGE}/usr/share/doc/musl"
cp -L "${MUSL_COPYRIGHT}" "${STAGE}/usr/share/doc/musl/copyright"

echo "[build-linux-dyn-test] staged tree: ${STAGE}" >&2
echo "DUETOS_STAGE_DIRS==${STAGE}"
