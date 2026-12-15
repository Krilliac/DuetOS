#!/usr/bin/env bash
# tools/build/build-msvcp140-dll.sh
#
# Compiles userland/libs/msvcp140/*.c + the matching .def file into
# a freestanding x86_64 Windows PE DLL: the C++ std:: runtime
# (throw helpers, exception_ptr, _Lockit, iostream, C threads layer).
#
# Exports all use mangled C++ names that bash can't pass on
# the command line; they come from msvcp140.def via /def:
# instead of /export:.
#
# msvcp140_throw.c raises real C++ exceptions, so the DLL imports
# vcruntime140.dll (_CxxThrowException, __current_exception) and
# ntdll.dll (RtlLookupFunctionEntry). The import libraries are
# generated here from two tiny .def files, so this script needs no
# build-order edge on the vcruntime140 / ntdll embeds. Frames get
# unwind tables (-fasynchronous-unwind-tables): the C++ EH engine
# walks through the throwing helpers.

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <repo_root> <out_header>" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
SRC_DIR="${REPO_ROOT}/userland/libs/msvcp140"
DEF="${SRC_DIR}/msvcp140.def"
EMBED="${REPO_ROOT}/tools/build/embed-blob.py"

WORK_DIR="$(dirname "${OUT_HEADER}")/msvcp140"
mkdir -p "${WORK_DIR}"
DLL="${WORK_DIR}/msvcp140.dll"

CLANG="${CLANG:-clang}"
LLD_LINK="${LLD_LINK:-lld-link}"
DLLTOOL="${DLLTOOL:-llvm-dlltool}"

resolve_dlltool() {
    local candidate
    for candidate in "${DLLTOOL}" llvm-dlltool llvm-dlltool-20 llvm-dlltool-19 llvm-dlltool-18 llvm-dlltool-17 llvm-dlltool-16 x86_64-w64-mingw32-dlltool; do
        if command -v "${candidate}" >/dev/null 2>&1; then
            echo "${candidate}"
            return 0
        fi
    done
    echo "build-msvcp140-dll.sh: no dlltool found (llvm-dlltool or mingw dlltool required)." >&2
    exit 1
}
DLLTOOL_BIN="$(resolve_dlltool)"

# Import libraries for the DLLs msvcp140_throw.c calls into.
cat > "${WORK_DIR}/vcruntime140.imp.def" <<'DEF_EOF'
LIBRARY vcruntime140.dll
EXPORTS
    _CxxThrowException
    __current_exception
DEF_EOF
cat > "${WORK_DIR}/ntdll.imp.def" <<'DEF_EOF'
LIBRARY ntdll.dll
EXPORTS
    RtlLookupFunctionEntry
DEF_EOF
cat > "${WORK_DIR}/kernel32.imp.def" <<'DEF_EOF'
LIBRARY kernel32.dll
EXPORTS
    FormatMessageA
    LocalFree
DEF_EOF
"${DLLTOOL_BIN}" -m i386:x86-64 -d "${WORK_DIR}/vcruntime140.imp.def" -l "${WORK_DIR}/vcruntime140.imp.lib"
"${DLLTOOL_BIN}" -m i386:x86-64 -d "${WORK_DIR}/ntdll.imp.def" -l "${WORK_DIR}/ntdll.imp.lib"
"${DLLTOOL_BIN}" -m i386:x86-64 -d "${WORK_DIR}/kernel32.imp.def" -l "${WORK_DIR}/kernel32.imp.lib"

OBJS=()
for SRC_C in "${SRC_DIR}"/*.c; do
    OBJ="${WORK_DIR}/$(basename "${SRC_C}" .c).obj"
    "${CLANG}" \
        --target=x86_64-pc-windows-msvc \
        -c \
        -ffreestanding \
        -nostdlib \
        -fno-stack-protector \
        -fno-builtin \
        -mno-red-zone \
        -fasynchronous-unwind-tables \
        -O2 \
        -Wall -Wextra \
        "${SRC_C}" \
        -o "${OBJ}"
    OBJS+=("${OBJ}")
done

rm -f "${DLL}"

set +e
"${LLD_LINK}" \
    /dll \
    /noentry \
    /nodefaultlib \
    /base:0x10080000 \
    /def:"${DEF}" \
    /out:"${DLL}" \
    "${OBJS[@]}" \
    "${WORK_DIR}/vcruntime140.imp.lib" \
    "${WORK_DIR}/ntdll.imp.lib" \
    "${WORK_DIR}/kernel32.imp.lib" 2>&1 | grep -v "align specified without /driver"
LINK_RC=${PIPESTATUS[0]}
set -e
if [[ ${LINK_RC} -ne 0 ]]; then
    echo "build-msvcp140-dll.sh: lld-link failed (rc=${LINK_RC})" >&2
    exit ${LINK_RC}
fi

python3 "${EMBED}" \
    "${DLL}" \
    "${OUT_HEADER}" \
    kBinMsvcp140DllBytes \
    --namespace "duetos::fs::generated"

echo "build-msvcp140-dll.sh: wrote ${OUT_HEADER} (DLL $(stat -c%s "${DLL}") bytes)"
