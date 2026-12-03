#!/usr/bin/env bash
# tools/build/build-stub-dll.sh — generic freestanding Windows PE DLL
# builder. Reads a config file that lists base VA + export names,
# compiles the matching .c source, lld-link's the output.
#
# Usage:
#   build-stub-dll.sh <repo_root> <out_header> <dll_name> <base_va> <export_list>
#
# <dll_name>      short name (e.g. "shlwapi") matching the
#                 directory under userland/libs/ and the .c file
#                 basename.
# <base_va>       DLL load base (hex with 0x prefix).
# <export_list>   comma-separated list of function names to
#                 /export:.

set -euo pipefail

# 6th arg is optional: the basename to use for the embedded DLL
# file (and therefore the PE export-directory "Name" field). When
# omitted it defaults to DLL_NAME. Useful when the on-disk
# directory / source name must avoid a character the standard
# DLL filename includes - e.g. vulkan-1.dll lives in
# userland/libs/vulkan_1/vulkan_1.c because the build script's
# bash-variable expansions don't tolerate dashes, but the PE
# loader needs to see "vulkan-1.dll" as the import target.
if [[ $# -lt 5 || $# -gt 6 ]]; then
    echo "usage: $0 <repo_root> <out_header> <dll_name> <base_va> <export_list> [<out_basename>]" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
DLL_NAME="$3"
BASE_VA="$4"
EXPORTS="$5"
OUT_BASENAME="${6:-${DLL_NAME}}"

SRC_DIR="${REPO_ROOT}/userland/libs/${DLL_NAME}"
SRC_C="${SRC_DIR}/${DLL_NAME}.c"
EMBED="${REPO_ROOT}/tools/build/embed-blob.py"
SYMBOL_NAME="kBin${DLL_NAME^}DllBytes" # e.g. kBinShlwapiDllBytes

# Bash ${foo^} capitalises the first letter. If the DLL name has
# a digit or all-lowercase quirk we want PascalCase approximation.
# Re-derive by hand for the handful of single-word DLL names we
# ship; keep it simple:
case "${DLL_NAME}" in
    shlwapi)   SYMBOL_NAME=kBinShlwapiDllBytes ;;
    shell32)   SYMBOL_NAME=kBinShell32DllBytes ;;
    ole32)     SYMBOL_NAME=kBinOle32DllBytes ;;
    oleaut32)  SYMBOL_NAME=kBinOleaut32DllBytes ;;
    winmm)     SYMBOL_NAME=kBinWinmmDllBytes ;;
    bcrypt)    SYMBOL_NAME=kBinBcryptDllBytes ;;
    bcryptprimitives) SYMBOL_NAME=kBinBcryptprimitivesDllBytes ;;
    psapi)     SYMBOL_NAME=kBinPsapiDllBytes ;;
    d3d9)      SYMBOL_NAME=kBinD3d9DllBytes ;;
    d3d11)     SYMBOL_NAME=kBinD3d11DllBytes ;;
    d3d12)     SYMBOL_NAME=kBinD3d12DllBytes ;;
    d3dcompiler) SYMBOL_NAME=kBinD3dcompilerDllBytes ;;
    dxgi)      SYMBOL_NAME=kBinDxgiDllBytes ;;
    user32)    SYMBOL_NAME=kBinUser32DllBytes ;;
    gdi32)     SYMBOL_NAME=kBinGdi32DllBytes ;;
    ws2_32)    SYMBOL_NAME=kBinWs2_32DllBytes ;;
    wininet)   SYMBOL_NAME=kBinWininetDllBytes ;;
    winhttp)   SYMBOL_NAME=kBinWinhttpDllBytes ;;
    crypt32)   SYMBOL_NAME=kBinCrypt32DllBytes ;;
    comctl32)  SYMBOL_NAME=kBinComctl32DllBytes ;;
    comdlg32)  SYMBOL_NAME=kBinComdlg32DllBytes ;;
    version)   SYMBOL_NAME=kBinVersionDllBytes ;;
    setupapi)  SYMBOL_NAME=kBinSetupapiDllBytes ;;
    iphlpapi)  SYMBOL_NAME=kBinIphlpapiDllBytes ;;
    userenv)   SYMBOL_NAME=kBinUserenvDllBytes ;;
    wtsapi32)  SYMBOL_NAME=kBinWtsapi32DllBytes ;;
    dwmapi)    SYMBOL_NAME=kBinDwmapiDllBytes ;;
    uxtheme)   SYMBOL_NAME=kBinUxthemeDllBytes ;;
    secur32)   SYMBOL_NAME=kBinSecur32DllBytes ;;
    dinput8)   SYMBOL_NAME=kBinDinput8DllBytes ;;
    xinput1_4) SYMBOL_NAME=kBinXinput1_4DllBytes ;;
    xaudio2_8) SYMBOL_NAME=kBinXaudio2_8DllBytes ;;
    dsound)    SYMBOL_NAME=kBinDsoundDllBytes ;;
    ddraw)     SYMBOL_NAME=kBinDdrawDllBytes ;;
    d2d1)      SYMBOL_NAME=kBinD2d1DllBytes ;;
    dwrite)    SYMBOL_NAME=kBinDwriteDllBytes ;;
    mpr)       SYMBOL_NAME=kBinMprDllBytes ;;
    riched32)  SYMBOL_NAME=kBinRiched32DllBytes ;;
    opengl32)  SYMBOL_NAME=kBinOpengl32DllBytes ;;
    hid)       SYMBOL_NAME=kBinHidDllBytes ;;
    imm32)     SYMBOL_NAME=kBinImm32DllBytes ;;
    msimg32)   SYMBOL_NAME=kBinMsimg32DllBytes ;;
    powrprof)  SYMBOL_NAME=kBinPowrprofDllBytes ;;
    xinput1_3) SYMBOL_NAME=kBinXinput1_3DllBytes ;;
    gdiplus)   SYMBOL_NAME=kBinGdiplusDllBytes ;;
    wldap32)   SYMBOL_NAME=kBinWldap32DllBytes ;;
    faultrep)  SYMBOL_NAME=kBinFaultrepDllBytes ;;
    vcruntime140_1) SYMBOL_NAME=kBinVcruntime140_1DllBytes ;;
    rpcrt4)    SYMBOL_NAME=kBinRpcrt4DllBytes ;;
    d3dcompiler_47) SYMBOL_NAME=kBinD3dcompiler47DllBytes ;;
    mmdevapi)  SYMBOL_NAME=kBinMmdevapiDllBytes ;;
    dnsapi)    SYMBOL_NAME=kBinDnsapiDllBytes ;;
    shcore)    SYMBOL_NAME=kBinShcoreDllBytes ;;
    avrt)      SYMBOL_NAME=kBinAvrtDllBytes ;;
    uiautomationcore) SYMBOL_NAME=kBinUiautomationcoreDllBytes ;;
    *)         ;; # leave whatever ${DLL_NAME^} produced
esac

WORK_DIR="$(dirname "${OUT_HEADER}")/${DLL_NAME}"
mkdir -p "${WORK_DIR}"
OBJ="${WORK_DIR}/${DLL_NAME}.obj"
DLL="${WORK_DIR}/${OUT_BASENAME}.dll"

CLANG="${CLANG:-clang}"
LLD_LINK="${LLD_LINK:-lld-link}"

"${CLANG}" \
    --target=x86_64-pc-windows-msvc \
    -c \
    -ffreestanding -nostdlib -fno-stack-protector -fno-builtin \
    -mno-red-zone -fno-asynchronous-unwind-tables \
    -O2 -Wall -Wextra \
    "${SRC_C}" -o "${OBJ}"

# Build /export: args from comma-separated list. An entry may carry
# an explicit ordinal as "name@ordinal" (e.g. "socket@23"); we
# translate that into lld-link's "/export:name,@ordinal" form so the
# generated PE export-directory pins that function at the canonical
# Windows ordinal. This matters for callers that import by ordinal
# (e.g. ftp.exe imports ws2_32 socket/connect/... purely by their
# stable Windows ordinals — name-only exports would bind those
# ordinal slots to the wrong functions). Entries without "@" keep
# lld's default sequential ordinal assignment.
EXPORT_ARGS=()
IFS=',' read -ra NAMES <<< "${EXPORTS}"
for n in "${NAMES[@]}"; do
    if [[ "${n}" == *"@"* ]]; then
        sym="${n%@*}"
        ord="${n##*@}"
        EXPORT_ARGS+=("/export:${sym},@${ord}")
    else
        EXPORT_ARGS+=("/export:${n}")
    fi
done

rm -f "${DLL}"
set +e
"${LLD_LINK}" \
    /dll /noentry /nodefaultlib "/base:${BASE_VA}" \
    "${EXPORT_ARGS[@]}" \
    /out:"${DLL}" "${OBJ}" 2>&1 | grep -v "align specified without /driver"
LINK_RC=${PIPESTATUS[0]}
set -e
if [[ ${LINK_RC} -ne 0 ]]; then
    echo "build-stub-dll.sh: lld-link failed for ${DLL_NAME} (rc=${LINK_RC})" >&2
    exit ${LINK_RC}
fi

python3 "${EMBED}" "${DLL}" "${OUT_HEADER}" "${SYMBOL_NAME}" --namespace "duetos::fs::generated"
echo "build-stub-dll.sh: wrote ${OUT_HEADER} (${DLL_NAME} $(stat -c%s "${DLL}") bytes)"
