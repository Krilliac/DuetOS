// kernel32 APIs retired from the legacy kernel thunk table.
//
// The filename is retained because wave 1 introduced the fail-closed
// manifest contract; later retirement waves append to the same source
// of truth instead of creating policy fragments that can drift apart.
//
// This X-macro is the single source of truth for:
//   - the loader's fail-closed policy;
//   - the spawn-time preload contract;
//   - the linked kernel32.dll export verifier; and
//   - fix-journal tooling that must not resurrect retired rows.
//
// Define DUETOS_RETIRED_KERNEL32_IMPORT(name) before including it.
DUETOS_RETIRED_KERNEL32_IMPORT("CreateThread")
DUETOS_RETIRED_KERNEL32_IMPORT("ExitThread")
DUETOS_RETIRED_KERNEL32_IMPORT("FreeLibraryAndExitThread")
DUETOS_RETIRED_KERNEL32_IMPORT("GetExitCodeThread")
DUETOS_RETIRED_KERNEL32_IMPORT("GetCurrentProcess")
DUETOS_RETIRED_KERNEL32_IMPORT("GetCurrentThread")
DUETOS_RETIRED_KERNEL32_IMPORT("GetCurrentProcessId")
DUETOS_RETIRED_KERNEL32_IMPORT("GetCurrentThreadId")
DUETOS_RETIRED_KERNEL32_IMPORT("GetLastError")
DUETOS_RETIRED_KERNEL32_IMPORT("SetLastError")
DUETOS_RETIRED_KERNEL32_IMPORT("InterlockedExchangeAdd")
DUETOS_RETIRED_KERNEL32_IMPORT("InterlockedAnd")
DUETOS_RETIRED_KERNEL32_IMPORT("InterlockedOr")
DUETOS_RETIRED_KERNEL32_IMPORT("InterlockedXor")
DUETOS_RETIRED_KERNEL32_IMPORT("QueryPerformanceCounter")
DUETOS_RETIRED_KERNEL32_IMPORT("QueryPerformanceFrequency")
DUETOS_RETIRED_KERNEL32_IMPORT("GetTickCount")
DUETOS_RETIRED_KERNEL32_IMPORT("GetTickCount64")
DUETOS_RETIRED_KERNEL32_IMPORT("InterlockedIncrement")
DUETOS_RETIRED_KERNEL32_IMPORT("InterlockedDecrement")
DUETOS_RETIRED_KERNEL32_IMPORT("InterlockedExchange")
DUETOS_RETIRED_KERNEL32_IMPORT("InterlockedCompareExchange")
DUETOS_RETIRED_KERNEL32_IMPORT("TlsAlloc")
DUETOS_RETIRED_KERNEL32_IMPORT("TlsFree")
DUETOS_RETIRED_KERNEL32_IMPORT("TlsGetValue")
DUETOS_RETIRED_KERNEL32_IMPORT("TlsSetValue")
DUETOS_RETIRED_KERNEL32_IMPORT("FlsAlloc")
DUETOS_RETIRED_KERNEL32_IMPORT("FlsFree")
DUETOS_RETIRED_KERNEL32_IMPORT("FlsGetValue")
DUETOS_RETIRED_KERNEL32_IMPORT("FlsSetValue")
DUETOS_RETIRED_KERNEL32_IMPORT("ConvertThreadToFiber")
DUETOS_RETIRED_KERNEL32_IMPORT("ConvertThreadToFiberEx")
DUETOS_RETIRED_KERNEL32_IMPORT("ConvertFiberToThread")
DUETOS_RETIRED_KERNEL32_IMPORT("CreateFiber")
DUETOS_RETIRED_KERNEL32_IMPORT("CreateFiberEx")
DUETOS_RETIRED_KERNEL32_IMPORT("SwitchToFiber")
DUETOS_RETIRED_KERNEL32_IMPORT("DeleteFiber")
DUETOS_RETIRED_KERNEL32_IMPORT("GetCurrentFiber")
DUETOS_RETIRED_KERNEL32_IMPORT("GetFiberData")
DUETOS_RETIRED_KERNEL32_IMPORT("IsThreadAFiber")
DUETOS_RETIRED_KERNEL32_IMPORT("GetOverlappedResult")
DUETOS_RETIRED_KERNEL32_IMPORT("GetOverlappedResultEx")
DUETOS_RETIRED_KERNEL32_IMPORT("CreateFileA")
DUETOS_RETIRED_KERNEL32_IMPORT("ReadDirectoryChangesW")
