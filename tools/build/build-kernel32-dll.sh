#!/usr/bin/env bash
# tools/build/build-kernel32-dll.sh
#
# Compiles userland/libs/kernel32/kernel32.c into a
# freestanding x86_64 Windows PE DLL (our own kernel32.dll)
# and embeds the bytes as a C++ constexpr u8 array for
# inclusion in the kernel.
#
# This is the first real retirement of a flat-stubs-page
# entry into a userland DLL: GetCurrentProcessId now lives
# in ring-3 code instead of the kernel-hosted stubs page.
# Future slices extend this DLL with additional exports and remove
# their public kStubsTable rows. Private live trampoline bytes may
# remain until a later bytecode-layout compaction.
#
# Usage:
#     build-kernel32-dll.sh <repo_root> <out_header>
#
# Invoked from kernel/CMakeLists.txt via add_custom_command.

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <repo_root> <out_header>" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
SRC_DIR="${REPO_ROOT}/userland/libs/kernel32"
EMBED="${REPO_ROOT}/tools/build/embed-blob.py"
VERIFY_EXPORTS="${REPO_ROOT}/tools/build/verify-pe-exports.py"
THUNK_RETIREMENT_MANIFEST="${REPO_ROOT}/kernel/subsystems/win32/thunk_retirement_wave1.inc"

# kernel32.dll is split into per-domain translation units (see
# kernel32_internal.h). Compile each *.c to its own .obj and
# lld-link them all into one DLL.
SRC_FILES=(
    "${SRC_DIR}/kernel32.c"
    "${SRC_DIR}/kernel32_interlocked.c"
    "${SRC_DIR}/kernel32_strmem.c"
    "${SRC_DIR}/kernel32_env.c"
    "${SRC_DIR}/kernel32_locale.c"
    "${SRC_DIR}/kernel32_io.c"
    "${SRC_DIR}/kernel32_console.c"
    "${SRC_DIR}/kernel32_sync.c"
    "${SRC_DIR}/kernel32_timer.c"
    "${SRC_DIR}/kernel32_fs.c"
    "${SRC_DIR}/kernel32_path.c"
    "${SRC_DIR}/kernel32_psapi.c"
    "${SRC_DIR}/kernel32_seh.c"
    "${SRC_DIR}/kernel32_resource.c"
    "${SRC_DIR}/kernel32_fiber.c"
    "${SRC_DIR}/kernel32_ansi.c"
    "${SRC_DIR}/seh_capture.S"
    "${SRC_DIR}/raise_exception.S"
)

WORK_DIR="$(dirname "${OUT_HEADER}")/kernel32"
mkdir -p "${WORK_DIR}"
DLL="${WORK_DIR}/kernel32.dll"

# ntdll import lib (built by build-ntdll-dll.sh into the sibling
# ntdll/ work tree). kernel32!RaiseException builds the
# EXCEPTION_RECORD and hands it to ntdll's dispatcher, exactly as
# kernelbase!RaiseException defers to ntdll!RtlRaiseException on
# Windows — the two-pass engine stays in one place. The CMake
# dependency edge guarantees ntdll.lib exists first.
NTDLL_LIB="$(dirname "${OUT_HEADER}")/ntdll/ntdll.lib"
if [[ ! -s "${NTDLL_LIB}" ]]; then
    echo "build-kernel32-dll.sh: missing import lib ${NTDLL_LIB}" >&2
    exit 1
fi

CLANG="${CLANG:-clang}"
LLD_LINK="${LLD_LINK:-lld-link}"

OBJS=()
for src in "${SRC_FILES[@]}"; do
    # Strip both .c and .S to derive the object basename.
    base="$(basename "${src}")"
    base="${base%.c}"
    base="${base%.S}"
    obj="${WORK_DIR}/${base}.obj"
    # .S files go through the same clang invocation — the
    # integrated assembler handles them; the C-only flags below
    # are accepted-and-ignored for assembly input.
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
        "${src}" \
        -o "${obj}"
    OBJS+=("${obj}")
done

rm -f "${DLL}"

# /base:0x10020000 — 1 MiB above customdll2.dll's 0x10010000.
# Headroom for kernel32 as it grows across future slices.
set +e
"${LLD_LINK}" \
    /dll \
    /noentry \
    /nodefaultlib \
    /base:0x10020000 \
    /export:GetCurrentProcessId \
    /export:GetCurrentThreadId \
    /export:GetCurrentProcess \
    /export:GetCurrentThread \
    /export:GetLastError \
    /export:SetLastError \
    /export:ExitProcess \
    `# SEH unwinder foundation (T6-02). Windows forwards these` \
    `# kernel32 -> ntdll; we carry a real copy so the via-dll` \
    `# resolve path binds them instead of the no-op SEH thunk.` \
    /export:RtlCaptureContext \
    /export:RtlLookupFunctionEntry \
    /export:RtlVirtualUnwind \
    /export:RtlCaptureStackBackTrace \
    `# The unwind half of the same family has exactly one body, in` \
    `# ntdll. A PE forwarder is what Windows publishes here and what` \
    `# our loader's forwarder chaser resolves, so kernel32 importers` \
    `# land on the same engine vcruntime140 and ntdll importers use` \
    `# instead of the old no-op SEH thunk.` \
    /export:RtlUnwindEx=ntdll.RtlUnwindEx \
    /export:RtlUnwind=ntdll.RtlUnwind \
    /export:RtlRestoreContext=ntdll.RtlRestoreContext \
    /export:RtlAddFunctionTable=ntdll.RtlAddFunctionTable \
    /export:RtlInstallFunctionTableCallback=ntdll.RtlInstallFunctionTableCallback \
    /export:RtlDeleteFunctionTable=ntdll.RtlDeleteFunctionTable \
    `# RaiseException: real software-exception dispatch (see` \
    `# kernel32_seh.c + raise_exception.S). Replaces the v0 thunk` \
    `# that routed it to SYS_EXIT(dwExceptionCode).` \
    /export:RaiseException \
    /export:TerminateProcess \
    /export:IsDebuggerPresent \
    /export:IsProcessorFeaturePresent \
    /export:SetConsoleCtrlHandler \
    /export:GetStdHandle \
    /export:Sleep \
    /export:SwitchToThread \
    /export:GetTickCount \
    /export:GetTickCount64 \
    /export:InterlockedIncrement \
    /export:InterlockedDecrement \
    /export:InterlockedExchange \
    /export:InterlockedCompareExchange \
    /export:InterlockedExchangeAdd \
    /export:InterlockedAnd \
    /export:InterlockedOr \
    /export:InterlockedXor \
    /export:InterlockedIncrement64 \
    /export:InterlockedDecrement64 \
    /export:InterlockedExchange64 \
    /export:InterlockedCompareExchange64 \
    /export:InterlockedExchangeAdd64 \
    /export:InterlockedAnd64 \
    /export:InterlockedOr64 \
    /export:InterlockedXor64 \
    /export:GetConsoleMode \
    /export:SetConsoleMode \
    /export:GetConsoleCP \
    /export:GetConsoleOutputCP \
    /export:SetConsoleOutputCP \
    /export:OutputDebugStringA \
    /export:OutputDebugStringW \
    /export:GetLogicalDrives \
    /export:GetDriveTypeA \
    /export:GetDriveTypeW \
    /export:IsWow64Process \
    /export:IsWow64Process2 \
    /export:GetModuleHandleExW \
    /export:GetModuleHandleExA \
    /export:FreeLibrary \
    /export:FindResourceW \
    /export:FindResourceA \
    /export:FindResourceExW \
    /export:FindResourceExA \
    /export:LoadResource \
    /export:LockResource \
    /export:SizeofResource \
    /export:FreeResource \
    /export:EnumResourceTypesW \
    /export:EnumResourceNamesW \
    /export:InterlockedPushEntrySList \
    /export:InterlockedPopEntrySList \
    /export:InterlockedFlushSList \
    /export:InitializeSListHead \
    /export:VirtualAlloc \
    /export:VirtualAllocEx \
    /export:VirtualFree \
    /export:VirtualFreeEx \
    /export:VirtualProtect \
    /export:VirtualProtectEx \
    /export:lstrlenA \
    /export:lstrcmpA \
    /export:lstrcmpiA \
    /export:lstrcpyA \
    /export:lstrcatA \
    /export:lstrlenW \
    /export:lstrcmpW \
    /export:lstrcmpiW \
    /export:lstrcpyW \
    /export:lstrcatW \
    /export:GetEnvironmentVariableW \
    /export:GetEnvironmentVariableA \
    /export:SetEnvironmentVariableW \
    /export:SetEnvironmentVariableA \
    /export:ExpandEnvironmentStringsW \
    /export:ExpandEnvironmentStringsA \
    /export:GetEnvironmentStringsW \
    /export:GetEnvironmentStringsA \
    /export:FreeEnvironmentStringsW \
    /export:FreeEnvironmentStringsA \
    /export:GetModuleFileNameW \
    /export:GetModuleFileNameA \
    /export:GetCPInfo \
    /export:LCMapStringW \
    /export:CompareStringW \
    /export:CompareStringA \
    /export:CompareStringEx \
    /export:GetStringTypeW \
    /export:GetStringTypeA \
    /export:GetStringTypeExW \
    /export:FormatMessageW \
    /export:FormatMessageA \
    /export:GetUserDefaultLCID \
    /export:GetSystemDefaultLCID \
    /export:GetThreadLocale \
    /export:SetThreadLocale \
    /export:GetUserDefaultLangID \
    /export:GetSystemDefaultLangID \
    /export:IsValidLocale \
    /export:GetLocaleInfoW \
    /export:AddAtomA \
    /export:FindAtomA \
    /export:DeleteAtom \
    /export:GlobalAddAtomA \
    /export:GlobalFindAtomA \
    /export:GlobalGetAtomNameA \
    /export:GetAtomNameA \
    /export:GlobalDeleteAtom \
    /export:GetTimeZoneInformation \
    /export:GetConsoleScreenBufferInfo \
    /export:SetConsoleCursorPosition \
    /export:GetConsoleCursorInfo \
    /export:SetConsoleCursorInfo \
    /export:SetConsoleTextAttribute \
    /export:FillConsoleOutputAttribute \
    /export:FillConsoleOutputCharacterA \
    /export:FillConsoleOutputCharacterW \
    /export:GetNumberOfConsoleInputEvents \
    /export:ReadConsoleInputA \
    /export:ReadConsoleInputW \
    /export:PeekConsoleInputA \
    /export:PeekConsoleInputW \
    /export:FlushConsoleInputBuffer \
    /export:CreateFileMappingW \
    /export:OpenFileMappingW \
    /export:MapViewOfFile \
    /export:UnmapViewOfFile \
    /export:FlushViewOfFile \
    /export:CreateJobObjectW \
    /export:AssignProcessToJobObject \
    /export:IsProcessInJob \
    /export:TerminateJobObject \
    /export:QueryInformationJobObject \
    /export:CreateIoCompletionPort \
    /export:PostQueuedCompletionStatus \
    /export:GetQueuedCompletionStatus \
    /export:GetQueuedCompletionStatusEx \
    /export:CreateTimerQueue \
    /export:DeleteTimerQueue \
    /export:CreateWaitableTimerW \
    /export:SetWaitableTimer \
    /export:CancelWaitableTimer \
    /export:WTSGetActiveConsoleSessionId \
    /export:ProcessIdToSessionId \
    /export:GetSystemPowerStatus \
    /export:SetThreadExecutionState \
    /export:IsSystemResumeAutomatic \
    /export:GetUserGeoID \
    /export:GetSystemGeoID \
    /export:GetGeoInfoW \
    /export:GetCalendarInfoEx \
    /export:GetCalendarInfoA \
    /export:GetDpiForSystem \
    /export:GetDateFormatA \
    /export:GetTimeFormatA \
    /export:GetNumberFormatA \
    /export:EnumSystemLocalesA \
    /export:GetVolumeInformationW \
    /export:GetDiskFreeSpaceExW \
    /export:GetThreadIOPendingFlag \
    /export:GetPrivateProfileStringA \
    /export:GetPrivateProfileIntA \
    /export:GetProfileStringA \
    /export:GetUserDefaultUILanguage \
    /export:GetSystemDefaultUILanguage \
    /export:SetConsoleTitleA \
    /export:SetConsoleTitleW \
    /export:GetConsoleTitleA \
    /export:GetConsoleTitleW \
    /export:FoldStringW \
    /export:GetCurrencyFormatA \
    /export:OpenThread \
    /export:GetPhysicallyInstalledSystemMemory \
    /export:HeapValidate \
    /export:GetProcessHeaps \
    /export:DuplicateHandle \
    /export:GetHandleInformation \
    /export:SetHandleInformation \
    /export:QueryProcessCycleTime \
    /export:QueryThreadCycleTime \
    /export:GetFileTime \
    /export:GetFileInformationByHandle /export:GetFileInformationByHandleEx \
    /export:GetComputerNameExW \
    /export:GetLogicalDriveStringsA \
    /export:GetProcessHandleCount \
    /export:SetErrorMode \
    /export:GetErrorMode \
    /export:SystemTimeToFileTime \
    /export:FileTimeToSystemTime \
    /export:CompareFileTime \
    /export:OpenProcess \
    /export:CreatePipe \
    /export:VirtualQuery \
    /export:CheckRemoteDebuggerPresent \
    /export:GetProcessId \
    /export:GetThreadId \
    /export:AddVectoredExceptionHandler \
    /export:RemoveVectoredExceptionHandler \
    /export:GetThreadPriorityBoost \
    /export:GetConsoleProcessList \
    /export:GetMaximumProcessorCount \
    /export:GetFullPathNameA /export:GetFullPathNameW \
    /export:WriteFile \
    /export:WriteConsoleA \
    /export:WriteConsoleW \
    /export:ReadConsoleA \
    /export:ReadConsoleW \
    /export:CloseHandle \
    /export:CreateFileA \
    /export:CreateFileW \
    /export:ReadFile \
    /export:GetOverlappedResult \
    /export:GetOverlappedResultEx \
    /export:SetFilePointer \
    /export:SetFilePointerEx \
    /export:GetFileSizeEx \
    /export:GetFileSize \
    /export:GetSystemTimeAsFileTime \
    /export:QueryPerformanceCounter \
    /export:QueryPerformanceFrequency \
    /export:GetProcessHeap \
    /export:HeapAlloc \
    /export:HeapFree \
    /export:HeapSize \
    /export:HeapReAlloc \
    /export:HeapCreate \
    /export:HeapDestroy \
    /export:GetACP \
    /export:GetOEMCP \
    /export:IsValidCodePage \
    /export:MultiByteToWideChar \
    /export:WideCharToMultiByte \
    /export:TlsAlloc \
    /export:TlsFree \
    /export:TlsGetValue \
    /export:TlsSetValue \
    /export:CreateMutexW \
    /export:CreateMutexA \
    /export:ReleaseMutex \
    /export:CreateEventW \
    /export:CreateEventA \
    /export:SetEvent \
    /export:ResetEvent \
    /export:CreateSemaphoreW \
    /export:CreateSemaphoreA /export:CreateSemaphoreExA \
    /export:ReleaseSemaphore \
    /export:WaitForSingleObject \
    /export:WaitForSingleObjectEx \
    /export:InitializeCriticalSection \
    /export:InitializeCriticalSectionEx \
    /export:InitializeCriticalSectionAndSpinCount \
    /export:DeleteCriticalSection \
    /export:EnterCriticalSection \
    /export:LeaveCriticalSection \
    /export:TryEnterCriticalSection \
    /export:InitializeSRWLock \
    /export:AcquireSRWLockExclusive \
    /export:ReleaseSRWLockExclusive \
    /export:TryAcquireSRWLockExclusive \
    /export:AcquireSRWLockShared \
    /export:ReleaseSRWLockShared \
    /export:TryAcquireSRWLockShared \
    /export:InitOnceExecuteOnce \
    /export:InitOnceBeginInitialize \
    /export:InitOnceComplete \
    /export:WaitOnAddress \
    /export:WakeByAddressSingle \
    /export:WakeByAddressAll \
    /export:InitializeConditionVariable \
    /export:SleepConditionVariableCS \
    /export:SleepConditionVariableSRW \
    /export:WakeConditionVariable \
    /export:WakeAllConditionVariable \
    /export:CreateThread \
    /export:ResumeThread \
    /export:SetThreadStackGuarantee \
    /export:GetExitCodeThread \
    /export:ExitThread \
    /export:FreeLibraryAndExitThread \
    /export:GetExitCodeProcess \
    /export:FindFirstFileA /export:FindFirstFileW \
    /export:FindFirstFileExA /export:FindFirstFileExW \
    /export:FindNextFileA /export:FindNextFileW /export:FindClose \
    /export:CreateProcessA /export:CreateProcessW \
    /export:CopyFileA /export:CopyFileW \
    /export:MoveFileA /export:MoveFileW \
    /export:DeleteFileA /export:DeleteFileW \
    /export:GetFileAttributesA /export:GetFileAttributesW \
    /export:GetFileAttributesExA /export:GetFileAttributesExW \
    /export:SetFileAttributesA /export:SetFileAttributesW \
    /export:CreateDirectoryA /export:CreateDirectoryW \
    /export:RemoveDirectoryA /export:RemoveDirectoryW \
    /export:FlushFileBuffers /export:SetEndOfFile \
    /export:GetTempPathA /export:GetTempPathW \
    /export:GetWindowsDirectoryA /export:GetWindowsDirectoryW \
    /export:GetSystemDirectoryA /export:GetSystemDirectoryW \
    /export:GetSystemWindowsDirectoryW \
    /export:GetTempFileNameA /export:GetTempFileNameW \
    /export:LockFile /export:UnlockFile \
    /export:LockFileEx /export:UnlockFileEx \
    /export:GetCommandLineA /export:GetCommandLineW \
    /export:GetCurrentDirectoryA /export:GetCurrentDirectoryW \
    /export:SetCurrentDirectoryA /export:SetCurrentDirectoryW \
    /export:CreateToolhelp32Snapshot \
    /export:Process32FirstW /export:Process32NextW \
    /export:Process32First /export:Process32Next \
    /export:OpenProcess \
    /export:GenerateConsoleCtrlEvent \
    /export:ConvertThreadToFiber /export:ConvertThreadToFiberEx \
    /export:ConvertFiberToThread \
    /export:CreateFiber /export:CreateFiberEx \
    /export:SwitchToFiber /export:DeleteFiber \
    /export:GetCurrentFiber /export:GetFiberData \
    /export:IsThreadAFiber \
    /export:FlsAlloc /export:FlsFree \
    /export:FlsGetValue /export:FlsGetValue2 /export:FlsSetValue \
    /export:GetLogicalDriveStringsW /export:GetLargePageMinimum \
    /export:GetTempPath2A /export:GetTempPath2W \
    /export:IsDBCSLeadByteEx /export:SetFileApisToOEM /export:SetFileApisToANSI \
    /export:FileTimeToDosDateTime /export:DosDateTimeToFileTime \
    /export:LocalFileTimeToFileTime /export:TzSpecificLocalTimeToSystemTime \
    /export:CreateHardLinkW /export:MoveFileWithProgressW \
    /export:CopyFileExW /export:ReplaceFileW /export:GetShortPathNameW \
    /export:FindFirstChangeNotificationW /export:FindNextChangeNotification /export:FindCloseChangeNotification \
    /export:QueryDosDeviceW \
    /export:FindFirstStreamW /export:FindNextStreamW \
    /export:GetFileType /export:GetFinalPathNameByHandleW \
    /export:ReadFileEx /export:WriteFileEx \
    /export:WriteConsoleOutputA /export:WriteConsoleOutputCharacterA \
    /export:SetConsoleWindowInfo /export:Beep /export:AttachConsole \
    /export:GlobalAddAtomW /export:GlobalFindAtomW /export:GlobalGetAtomNameW \
    /export:GetUserDefaultLocaleName /export:IsValidLocaleName /export:LocaleNameToLCID /export:LCIDToLocaleName \
    /export:GetLocaleInfoEx /export:GetDateFormatW /export:GetDateFormatEx /export:GetTimeFormatW /export:GetTimeFormatEx \
    /export:EnumSystemLocalesEx /export:LCMapStringEx \
    /export:HeapLock /export:HeapUnlock /export:HeapWalk /export:HeapQueryInformation \
    /export:GetProcAddress /export:SetUnhandledExceptionFilter /export:UnhandledExceptionFilter \
    /export:EncodePointer /export:DecodePointer /export:SetStdHandle \
    /export:WaitForMultipleObjects /export:WaitForMultipleObjectsEx /export:CreateFile2 \
    /export:ApiSetQueryApiSetPresence /export:ApiSetQueryApiSetPresenceEx \
    /export:MoveFileExW /export:MoveFileExA /export:CreateDirectoryExW /export:PeekNamedPipe \
    /export:AreFileApisANSI /export:IsDBCSLeadByte /export:SetFileTime /export:CancelIo \
    /export:CancelIoEx /export:CancelSynchronousIo \
    /export:DeviceIoControl /export:CreateFileMappingA /export:OpenFileMappingA \
    /export:GetComputerNameW /export:GetLocaleInfoA /export:EnumSystemLocalesW /export:AddDllDirectory \
    /export:SetThreadPriority /export:GetThreadPriority /export:SetInformationJobObject \
    /export:CreateEventExW /export:CreateSemaphoreExW /export:CreateWaitableTimerExW \
    /export:GetSystemTime /export:GetLocalTime /export:GetSystemTimePreciseAsFileTime \
    /export:GlobalMemoryStatusEx /export:GetLogicalProcessorInformation /export:GetLogicalProcessorInformationEx \
    /export:GetProcessGroupAffinity /export:GetNumaHighestNodeNumber /export:GetCurrentProcessorNumber \
    /export:QueryDepthSList /export:GetEnabledXStateFeatures /export:WerRegisterRuntimeExceptionModule \
    /export:CreateMemoryResourceNotification /export:FlushInstructionCache /export:DisableThreadLibraryCalls \
    /export:ReadProcessMemory /export:DebugBreak /export:GetThreadTimes /export:GetProcessTimes \
    /export:GetDynamicTimeZoneInformation /export:PowerCreateRequest /export:PowerSetRequest \
    /export:PowerClearRequest /export:GetConsoleWindow /export:Module32FirstW /export:Module32NextW \
    /export:ReadDirectoryChangesW \
    `# kernel32_ansi.c + FlushViewOfFile: retired constant thunk rows.` \
    /export:GetDiskFreeSpaceExA /export:GetCPInfoExA /export:GetCPInfoExW \
    /export:SetSystemTime /export:VerifyVersionInfoA /export:GetComputerNameA \
    /export:GetEnvironmentStrings /export:GetSystemWindowsDirectoryA \
    /export:GetThreadErrorMode /export:SetThreadErrorMode /export:GetThreadIdealProcessorEx \
    /export:FlushViewOfFile \
    /out:"${DLL}" \
    "${OBJS[@]}" \
    "${NTDLL_LIB}" 2>&1 | grep -v "align specified without /driver"
LINK_RC=${PIPESTATUS[0]}
set -e
if [[ ${LINK_RC} -ne 0 ]]; then
    echo "build-kernel32-dll.sh: lld-link failed (rc=${LINK_RC})" >&2
    exit ${LINK_RC}
fi

if [[ ! -s "${DLL}" ]]; then
    echo "build-kernel32-dll.sh: lld-link produced no output" >&2
    exit 1
fi

python3 "${VERIFY_EXPORTS}" "${DLL}" "${THUNK_RETIREMENT_MANIFEST}"

python3 "${EMBED}" \
    "${DLL}" \
    "${OUT_HEADER}" \
    kBinKernel32DllBytes \
    --namespace "duetos::fs::generated"

echo "build-kernel32-dll.sh: wrote ${OUT_HEADER} (DLL $(stat -c%s "${DLL}") bytes)"
