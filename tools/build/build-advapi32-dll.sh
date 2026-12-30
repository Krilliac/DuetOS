#!/usr/bin/env bash
# tools/build/build-advapi32-dll.sh — freestanding advapi32.dll build.

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <repo_root> <out_header>" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
SRC_DIR="${REPO_ROOT}/userland/libs/advapi32"
SRC_C="${SRC_DIR}/advapi32.c"
EMBED="${REPO_ROOT}/tools/build/embed-blob.py"

WORK_DIR="$(dirname "${OUT_HEADER}")/advapi32"
mkdir -p "${WORK_DIR}"
DLL="${WORK_DIR}/advapi32.dll"

CLANG="${CLANG:-clang}"
LLD_LINK="${LLD_LINK:-lld-link}"

OBJS=()
for src in "${SRC_C}" "${SRC_DIR}/advapi32_answers.c"; do
    obj="${WORK_DIR}/$(basename "${src}" .c).obj"
    "${CLANG}" \
        --target=x86_64-pc-windows-msvc \
        -c \
        -ffreestanding -nostdlib -fno-stack-protector -fno-builtin \
        -mno-red-zone -fno-asynchronous-unwind-tables \
        -O2 -Wall -Wextra \
        "${src}" -o "${obj}"
    OBJS+=("${obj}")
done

rm -f "${DLL}"
set +e
"${LLD_LINK}" \
    /dll /noentry /nodefaultlib /base:0x100A0000 \
    /export:RegOpenKeyExA /export:RegOpenKeyExW /export:RegOpenKeyA /export:RegOpenKeyW \
    /export:RegCloseKey /export:RegCreateKeyW /export:RegCreateKeyExW \
    /export:RegDeleteKeyW /export:RegDeleteValueW \
    /export:RegEnumKeyW /export:RegEnumKeyExW /export:RegEnumValueW \
    /export:RegQueryValueA /export:RegQueryValueW /export:RegQueryValueExA /export:RegQueryValueExW \
    /export:RegSetValueW /export:RegSetValueExW \
    /export:OpenProcessToken /export:AdjustTokenPrivileges \
    /export:LookupPrivilegeValueA /export:LookupPrivilegeValueW \
    /export:GetUserNameA /export:GetUserNameW \
    /export:SystemFunction036 \
    /export:InitializeSecurityDescriptor \
    /export:IsValidSecurityDescriptor \
    /export:InitializeAcl \
    /export:IsValidSid \
    /export:AllocateAndInitializeSid \
    /export:FreeSid \
    /export:CryptAcquireContextA \
    /export:CryptAcquireContextW \
    /export:CryptReleaseContext \
    /export:CryptCreateHash \
    /export:CryptHashData \
    /export:CryptGetHashParam \
    /export:CryptDestroyHash \
    /export:CryptSetHashParam \
    /export:CryptImportKey \
    /export:CryptGenKey \
    /export:CryptDeriveKey \
    /export:CryptDestroyKey \
    /export:CryptSetKeyParam \
    /export:CryptEncrypt \
    /export:CryptDecrypt \
    /export:CryptGenRandom \
    /export:GetCurrentHwProfileA \
    /export:GetFileSecurityW \
    /export:SetFileSecurityW \
    /export:IsTextUnicode \
    /export:LsaOpenPolicy \
    /export:LsaAddAccountRights \
    /export:LsaClose \
    /export:RegDeleteKeyExW \
    /export:GetSecurityDescriptorLength \
    /export:OpenServiceW \
    /export:StartServiceW \
    /export:QueryServiceStatusEx \
    /export:ControlService \
    /export:AccessCheck \
    /export:AddAccessAllowedAce \
    /export:AddAccessAllowedAceEx \
    /export:AddAccessDeniedAce \
    /export:AddAccessDeniedAceEx \
    /export:CheckTokenMembership \
    /export:ControlTraceW \
    /export:ConvertSecurityDescriptorToStringSecurityDescriptorA \
    /export:ConvertSecurityDescriptorToStringSecurityDescriptorW \
    /export:ConvertStringSecurityDescriptorToSecurityDescriptorA \
    /export:ConvertStringSecurityDescriptorToSecurityDescriptorW \
    /export:EnableTraceEx2 \
    /export:EventEnabled \
    /export:EventRegister \
    /export:EventActivityIdControl /export:GetSecurityInfo /export:SetSecurityInfo \
    /export:EventUnregister \
    /export:EventWrite \
    /export:EventWriteTransfer \
    /export:GetAce \
    /export:GetSecurityDescriptorDacl \
    /export:GetSecurityDescriptorGroup \
    /export:GetSecurityDescriptorOwner \
    /export:GetTokenInformation \
    /export:InitializeSid \
    /export:IsValidAcl \
    /export:MakeSelfRelativeSD \
    /export:MapGenericMask \
    /export:SetEntriesInAclA \
    /export:SetEntriesInAclW \
    /export:SetSecurityDescriptorDacl \
    /export:SetSecurityDescriptorGroup \
    /export:SetSecurityDescriptorOwner \
    /export:SetTokenInformation \
    /export:StartTraceW \
    /out:"${DLL}" "${OBJS[@]}" 2>&1 | grep -v "align specified without /driver"
LINK_RC=${PIPESTATUS[0]}
set -e
if [[ ${LINK_RC} -ne 0 ]]; then
    echo "build-advapi32-dll.sh: lld-link failed (rc=${LINK_RC})" >&2
    exit ${LINK_RC}
fi

python3 "${EMBED}" "${DLL}" "${OUT_HEADER}" kBinAdvapi32DllBytes --namespace "duetos::fs::generated"
echo "build-advapi32-dll.sh: wrote ${OUT_HEADER} (DLL $(stat -c%s "${DLL}") bytes)"
