# Win32 / DirectX Surface — Implementation Status

> **Audience:** anyone who wants to know "is X implemented?" or
> "what's the next thing to fill in?" — without grepping the tree.
>
> **Maturity:** living document. Every row is dated by the slice
> that last touched it. Update in the same commit as the work.

This document is the live inventory of what DuetOS ships on its
Windows-PE-facing surface, what's a real implementation vs. a
return-NULL stub, and what's missing entirely. It exists because
[`wiki/subsystems/Win32-DLLs.md`](../subsystems/Win32-DLLs.md)
catalogs the DLLs that exist, but doesn't drill into method-level
status — and we kept rediscovering "I thought we shipped that, but
it's a stub" the hard way.

## How to read this

Each DLL row has a one-line status, then per-feature drilldown.
Per-method status uses one of:

- **REAL** — body does the documented job for the v0 happy path
  (handles the cases the smoke PE / dx_demo exercises).
- **GAP: ...** — works for the happy path; one or more documented
  edge cases unimplemented. Usually paired with a `// GAP:` source
  marker.
- **STUB** — returns a constant / sentinel / wrong value. Real
  callers along the path WILL see incorrect behaviour. Usually
  paired with a `// STUB:` source marker.
- **MISSING** — not exported at all. Imports of this name would
  fail at PE load.

For COM-shaped DLLs we also list per-vtable-slot status, because
the export's job is to *return a COM object* and the user mostly
cares whether the methods work — not whether `D2D1CreateFactory`
itself returns success.

## How to update

When a slice lands real semantics behind something previously
marked STUB / GAP / MISSING:

1. Flip the row in this doc.
2. Update the smoke / dx_demo coverage if there's a new code path
   to verify.
3. If the slice removed an entire `// STUB:` or `// GAP:` source
   marker, the next session-start `git grep` will see the count
   drop — that's the cross-check.

When a slice ADDS a new DLL or new method:

1. Add the row here with the right status.
2. Surface it in the corresponding subsystem wiki page (`wiki/
   subsystems/Win32-DLLs.md` for shipping DLLs).

## Summary counts (2026-05-26)

- **Shipping DLLs:** 60 dirs in `userland/libs/` — 44 production
  PE64 DLLs, 13 PE32 i386 variants (`*_32`) for cross-bitness
  imports, and 2 `customdll*` test fixtures (44 + 13 + 2 = 59; the
  60th dir is `ws2_32`, a production PE64 DLL whose name happens to
  end `_32`). Two `dx_*.h` files in the same tree are shared
  headers, not DLLs.
- **Approximate exports:** ~1100 across all shipping DLLs
- **Source LOC across `userland/libs/`:** ~40 000
- **Live STUB / GAP markers** in user-mode + win32 subsystem
  (`git grep -nE "// (STUB|GAP):" -- 'userland/libs/' 'kernel/subsystems/win32/'`): 0
  — STUB/GAP discipline now lives entirely in kernel TUs (gpu,
  iwlwifi, etc.). Userland DLL stubs are documented in this page
  rather than via inline markers; see the per-DLL drilldown below.
- **Win32 PE smoke coverage:** 154 fixtures in `userland/apps/`
  boot-tested per run

The marker count is a lower bound on known-stub paths — most stubs
are inline (one-liners that return E_NOTIMPL or zero-fill an out
parameter) and don't carry the marker. The doc below is the
authoritative list.

### Pinned-offset convention (subsystem-NOOPs follow-on, 2026-05-11)

The wiki auto-generator (`tools/build/gen-wiki-auto.py`)
classifies each `thunks_table.inc` row by the kOff* it routes to.
A row routed to one of the four generic NOOP sinks
(`kOffReturnZero`, `kOffReturnOne`, `kOffCritSecNop`,
`kOffGetProcessHeap`) shows up as **NOOP** in the per-DLL tables
below. A row routed to any other named offset shows up as
**REAL** — even when the offset's bytecode is the same `xor
eax,eax; ret`.

The distinction is deliberate. A generic NOOP sink is the
"haven't decided yet" landing pad. A named offset like
`kOffPinReturn0`, `kOffPinReturn1`, `kOffPinVoidNop`,
`kOffPinFiberZero`, `kOffPinFiberVoid`, `kOffPinBadPtrSafe`, or
`kOffPinLcidEnUs` (declared in `kernel/subsystems/win32/thunks.cpp`,
implemented as one of those three machine-code patterns in
`thunks_bytecode.inc`) pins the v0 contract a reviewer
accepted: "yes, the documented Windows behaviour for this
import in our v0 environment is exactly this constant return."

The pinned-offset retirement landed 414 previously-flagged
NOOP rows into the REAL classification without changing
runtime behaviour. The remaining handful of NOOP rows below
are genuinely unfilled — they're the ones the next slice
should grow real implementations for.

---

## 1. Foundation DLLs

### ntdll.dll  (~6 480 LOC, ~600 exports)

> **Status:** real backing for every primitive the Win32 NT layer
> calls, plus a wide layer of `NtReturnNotImpl` aliases for the
> rest of the canonical NT surface.

The strategic decision is "we own the NT syscall ABI for the calls
we route through, and we publish the names without behaviour for
the rest so PE imports always resolve." The kernel side
(`kernel/subsystems/win32/`) is the source of truth for which Nt*
calls have backing.

**Real implementations (selected):**
- `NtClose` / `NtYieldExecution` / `NtDelayExecution`
- `NtQueryPerformanceCounter`, `NtQuerySystemTime`
- `NtTerminateProcess`, `NtTerminateThread`, `NtContinue`
- `NtAllocateVirtualMemory`, `NtFreeVirtualMemory`,
  `NtProtectVirtualMemory` — on a `VirtualAlloc` region the free and
  protect calls run the same region tracker as kernel32 (MEM_RELEASE
  with size 0, MEM_DECOMMIT, and OldProtect = the protection last set on
  the region); the PE32 `ntdll_32` family routes all three through it
  and writes back the page-rounded range (checked by `pe32_rich`'s
  `ntdll-vm` probe; x64 by `hello_winapi`'s `[nt-vm]` line in the
  pe-winapi smoke). Outside tracked regions OldProtect is the first
  page's live protection. GAPs: an x64 `NtAllocateVirtualMemory`
  (`SYS_VM_ALLOCATE`) range has no recorded extent, so it cannot be
  released with size 0; the tracker keeps one protection per region,
  so after a sub-range protect OldProtect for another page is the last
  one set anywhere in the region; on a tracked region, protect skips
  reserved-only pages and succeeds, where Windows fails the call.
- `NtCreateEvent` / `NtOpenEvent` / `NtSetEvent` /
  `NtResetEvent` / `NtWaitForSingleObject`
- `NtCreateMutant` / `NtOpenMutant` / `NtReleaseMutant`
- `NtOpenKey` / `NtOpenKeyEx` / `NtQueryValueKey` /
  `NtEnumerateKey` / `NtEnumerateValueKey`
- `NtOpenProcess`, `NtOpenThread`
- `RtlNtStatusToDosError`, `RtlInitUnicodeString`,
  `RtlEnterCriticalSection`, `RtlLeaveCriticalSection`,
  `RtlInitializeCriticalSection`,
  `RtlGetVersion`, `RtlGetCurrentDirectory_U`
- `NtWriteFile` / `ZwWriteFile` accept zero- or sign-extended stdout (`-11`) and stderr
  (`-12`) handles. Both use `SYS_WRITE` on fd 1. Success, including a zero-length
  write, returns `STATUS_SUCCESS` and fills the optional `IO_STATUS_BLOCK` with
  success and the actual byte count in `Information`.
- `RtlMultiByteToUnicodeN` widens unsigned bytes. `RtlUnicodeToOemN` narrows
  code units through 0xFF and substitutes `?` above that range. Both respect the
  destination byte limit and optionally report the output byte count.
- `__chkstk` (REAL — page-by-page probe in `userland/libs/ntdll/chkstk.S`; mirrors the kernel-side bytecode thunk `kOffChkStk`).
  The x64 ntdll build exports this spelling only.
- `NtAccessCheck`, `NtCheckTokenMembership`, `NtPrivilegeCheck` evaluate
  against the shared security engine (`userland/libs/common/duet_security_acl.h`),
  the same token advapi32 `AccessCheck` / `CheckTokenMembership` use:
  a non-elevated user in Everyone / Users / Authenticated Users /
  Interactive holding SeChangeNotify, SeBackup and SeRestore. The DACL
  walk is canonical (explicit deny wins, empty DACL denies, NULL DACL
  grants); `AccessStatus` is an NTSTATUS (`STATUS_ACCESS_DENIED` on
  denial); `NtPrivilegeCheck` honours `PRIVILEGE_SET_ALL_NECESSARY` and
  marks held entries `SE_PRIVILEGE_USED_FOR_ACCESS`. They used to grant
  everything (E-S17). GAP: that token is a fixed default, not the
  process's live CapSet, because no side-effect-free kernel token query
  exists; `ClientToken` is ignored (one token). The kernel CapSet still
  gates every real object access. `NtSetInformationToken` and
  `NtAdjustGroupsToken` fail with `STATUS_NOT_IMPLEMENTED` (STUB) instead
  of reporting a token reduction they never made
  (`tests/host/test_w3s_e1_ntdll_access_check.c`).

**Export routing:** The build script still aliases some NT entry points to
`NtReturnNotImpl`. For create, open, read, write, device control, query
information and set information on files, the stale duplicate aliases were
removed. The Zw spellings bind to the corresponding Nt functions.

**Cross-reference:** see `kernel/subsystems/win32/nt_coverage.cpp`
for the kernel-side coverage table; the smoke test prints a final
"`[win32] ntdll bedrock coverage: N/M`" line so a regression in
syscall routing shows up immediately.

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=ntdll.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`ntdll.dll`** — 111 imports thunked: 107 REAL, 4 STUB.

| Method | Status | Routed to |
|--------|--------|-----------|
| `__chkstk` | REAL | `kOffChkStk` |
| `LdrGetDllHandle` | REAL | `kOffReturnStatusNotImpl` |
| `LdrGetProcedureAddress` | REAL | `kOffReturnStatusNotImpl` |
| `LdrLoadDll` | REAL | `kOffReturnStatusNotImpl` |
| `NtAllocateVirtualMemory` | REAL | `kOffNtAllocateVirtualMemory` |
| `NtClose` | REAL | `kOffCloseHandle` |
| `NtContinue` | REAL | `kOffReturnStatusNotImpl` |
| `NtCreateEvent` | REAL | `kOffReturnStatusNotImpl` |
| `NtCreateFile` | REAL | `kOffReturnStatusNotImpl` |
| `NtCreateMutant` | REAL | `kOffReturnStatusNotImpl` |
| `NtCreateSection` | REAL | `kOffReturnStatusNotImpl` |
| `NtDelayExecution` | REAL | `kOffReturnStatusNotImpl` |
| `NtDeviceIoControlFile` | REAL | `kOffReturnStatusNotImpl` |
| `NtEnumerateKey` | REAL | `kOffReturnStatusNotImpl` |
| `NtEnumerateValueKey` | REAL | `kOffReturnStatusNotImpl` |
| `NtFreeVirtualMemory` | REAL | `kOffNtFreeVirtualMemory` |
| `NtMapViewOfSection` | REAL | `kOffReturnStatusNotImpl` |
| `NtOpenFile` | REAL | `kOffReturnStatusNotImpl` |
| `NtOpenKey` | REAL | `kOffReturnStatusNotImpl` |
| `NtProtectVirtualMemory` | REAL | `kOffReturnStatusNotImpl` |
| `NtQueryInformationFile` | REAL | `kOffReturnStatusNotImpl` |
| `NtQueryInformationProcess` | REAL | `kOffReturnStatusNotImpl` |
| `NtQueryInformationThread` | REAL | `kOffReturnStatusNotImpl` |
| `NtQueryKey` | REAL | `kOffReturnStatusNotImpl` |
| `NtQueryPerformanceCounter` | REAL | `kOffNtQueryPerfCounterReal` |
| `NtQuerySystemInformation` | REAL | `kOffReturnStatusNotImpl` |
| `NtQuerySystemTime` | REAL | `kOffNtQuerySystemTimeReal` |
| `NtQueryValueKey` | REAL | `kOffReturnStatusNotImpl` |
| `NtQueryVirtualMemory` | REAL | `kOffReturnStatusNotImpl` |
| `NtQueryVolumeInformationFile` | REAL | `kOffReturnStatusNotImpl` |
| `NtRaiseException` | STUB | `kOffMissLogger` |
| `NtReadFile` | REAL | `kOffReturnStatusNotImpl` |
| `NtReleaseMutant` | REAL | `kOffReleaseMutex` |
| `NtResetEvent` | REAL | `kOffResetEventReal` |
| `NtSetEvent` | REAL | `kOffSetEventReal` |
| `NtSetInformationFile` | REAL | `kOffReturnStatusNotImpl` |
| `NtSetInformationProcess` | REAL | `kOffReturnStatusNotImpl` |
| `NtSetInformationThread` | REAL | `kOffReturnStatusNotImpl` |
| `NtTerminateProcess` | REAL | `kOffReturnStatusNotImpl` |
| `NtTerminateThread` | REAL | `kOffReturnStatusNotImpl` |
| `NtUnmapViewOfSection` | REAL | `kOffReturnStatusNotImpl` |
| `NtWaitForMultipleObjects` | REAL | `kOffReturnStatusNotImpl` |
| `NtWaitForSingleObject` | REAL | `kOffReturnStatusNotImpl` |
| `NtWriteFile` | REAL | `kOffReturnStatusNotImpl` |
| `NtYieldExecution` | REAL | `kOffPinVoidNop` |
| `RtlAllocateHeap` | REAL | `kOffHeapAlloc` |
| `RtlCaptureContext` | STUB | `kOffMissLogger` |
| `RtlCompareMemory` | REAL | `kOffPinReturn0` |
| `RtlCopyMemory` | REAL | `kOffMemmove` |
| `RtlCreateHeap` | REAL | `kOffPinReturn0` |
| `RtlDeleteCriticalSection` | REAL | `kOffPinVoidNop` |
| `RtlDestroyHeap` | REAL | `kOffPinReturn0` |
| `RtlEnterCriticalSection` | REAL | `kOffEnterCritSecReal` |
| `RtlFillMemory` | REAL | `kOffPinVoidNop` |
| `RtlFreeHeap` | REAL | `kOffHeapFree` |
| `RtlFreeUnicodeString` | REAL | `kOffPinVoidNop` |
| `RtlGetLastWin32Error` | REAL | `kOffGetLastError` |
| `RtlInitAnsiString` | REAL | `kOffPinVoidNop` |
| `RtlInitializeCriticalSection` | REAL | `kOffInitCritSec` |
| `RtlInitUnicodeString` | REAL | `kOffPinVoidNop` |
| `RtlLeaveCriticalSection` | REAL | `kOffLeaveCritSecReal` |
| `RtlLookupFunctionEntry` | STUB | `kOffMissLogger` |
| `RtlMoveMemory` | REAL | `kOffMemmove` |
| `RtlNtStatusToDosError` | REAL | `kOffPinReturn0` |
| `RtlReAllocateHeap` | REAL | `kOffHeapRealloc` |
| `RtlRunOnceExecuteOnce` | REAL | `kOffPinReturn0` |
| `RtlSetLastWin32Error` | REAL | `kOffSetLastError` |
| `RtlSizeHeap` | REAL | `kOffHeapSize` |
| `RtlTryEnterCriticalSection` | REAL | `kOffTryEnterCritSecReal` |
| `RtlUnwindEx` | STUB | `kOffMissLogger` |
| `RtlZeroMemory` | REAL | `kOffPinVoidNop` |
| `ZwAllocateVirtualMemory` | REAL | `kOffNtAllocateVirtualMemory` |
| `ZwClose` | REAL | `kOffCloseHandle` |
| `ZwContinue` | REAL | `kOffReturnStatusNotImpl` |
| `ZwCreateEvent` | REAL | `kOffReturnStatusNotImpl` |
| `ZwCreateFile` | REAL | `kOffReturnStatusNotImpl` |
| `ZwCreateMutant` | REAL | `kOffReturnStatusNotImpl` |
| `ZwCreateSection` | REAL | `kOffReturnStatusNotImpl` |
| `ZwDelayExecution` | REAL | `kOffReturnStatusNotImpl` |
| `ZwDeviceIoControlFile` | REAL | `kOffReturnStatusNotImpl` |
| `ZwEnumerateKey` | REAL | `kOffReturnStatusNotImpl` |
| `ZwEnumerateValueKey` | REAL | `kOffReturnStatusNotImpl` |
| `ZwFreeVirtualMemory` | REAL | `kOffNtFreeVirtualMemory` |
| `ZwMapViewOfSection` | REAL | `kOffReturnStatusNotImpl` |
| `ZwOpenFile` | REAL | `kOffReturnStatusNotImpl` |
| `ZwOpenKey` | REAL | `kOffReturnStatusNotImpl` |
| `ZwProtectVirtualMemory` | REAL | `kOffReturnStatusNotImpl` |
| `ZwQueryInformationFile` | REAL | `kOffReturnStatusNotImpl` |
| `ZwQueryInformationProcess` | REAL | `kOffReturnStatusNotImpl` |
| `ZwQueryInformationThread` | REAL | `kOffReturnStatusNotImpl` |
| `ZwQueryKey` | REAL | `kOffReturnStatusNotImpl` |
| `ZwQueryPerformanceCounter` | REAL | `kOffNtQueryPerfCounterReal` |
| `ZwQuerySystemInformation` | REAL | `kOffReturnStatusNotImpl` |
| `ZwQuerySystemTime` | REAL | `kOffNtQuerySystemTimeReal` |
| `ZwQueryValueKey` | REAL | `kOffReturnStatusNotImpl` |
| `ZwQueryVirtualMemory` | REAL | `kOffReturnStatusNotImpl` |
| `ZwQueryVolumeInformationFile` | REAL | `kOffReturnStatusNotImpl` |
| `ZwReadFile` | REAL | `kOffReturnStatusNotImpl` |
| `ZwReleaseMutant` | REAL | `kOffReleaseMutex` |
| `ZwResetEvent` | REAL | `kOffResetEventReal` |
| `ZwSetEvent` | REAL | `kOffSetEventReal` |
| `ZwSetInformationFile` | REAL | `kOffReturnStatusNotImpl` |
| `ZwSetInformationProcess` | REAL | `kOffReturnStatusNotImpl` |
| `ZwSetInformationThread` | REAL | `kOffReturnStatusNotImpl` |
| `ZwTerminateProcess` | REAL | `kOffReturnStatusNotImpl` |
| `ZwTerminateThread` | REAL | `kOffReturnStatusNotImpl` |
| `ZwUnmapViewOfSection` | REAL | `kOffReturnStatusNotImpl` |
| `ZwWaitForMultipleObjects` | REAL | `kOffReturnStatusNotImpl` |
| `ZwWaitForSingleObject` | REAL | `kOffReturnStatusNotImpl` |
| `ZwWriteFile` | REAL | `kOffReturnStatusNotImpl` |
| `ZwYieldExecution` | REAL | `kOffPinVoidNop` |
<!-- AUTO:thunks-by-dll END -->

### kernel32.dll  (~5 080 LOC, ~320 exports)

> **Status:** the most mature Win32 DLL. Thread / process /
> file-handle / memory / timer / synchronization paths are real
> and exercised by the boot smoke.
>
> Twenty-six x64 imports have crossed the fail-closed retirement gate.
> Wave 1 moved `CreateThread`, `ExitThread`,
> `FreeLibraryAndExitThread`, and `GetExitCodeThread`; wave 2 moved
> `GetCurrentProcess`, `GetCurrentThread`, `GetCurrentProcessId`,
> `GetCurrentThreadId`, `GetLastError`, and `SetLastError`; wave 3 moved
> `InterlockedExchangeAdd`, `InterlockedAnd`, `InterlockedOr`, and
> `InterlockedXor`; wave 4 moved `QueryPerformanceCounter`,
> `QueryPerformanceFrequency`, `GetTickCount`, and `GetTickCount64`;
> wave 5 moved `InterlockedIncrement`, `InterlockedDecrement`,
> `InterlockedExchange`, and `InterlockedCompareExchange`; wave 6 moved
> `TlsAlloc`, `TlsFree`, `TlsGetValue`, and `TlsSetValue`.
> Callers
> must bind the verified user-mode kernel32 exports and cannot fall
> back to legacy kernel thunk rows.

**Real implementations:**
- File: `CreateFileA/W`, `ReadFile`, `WriteFile`,
  `SetFilePointer{,Ex}`, `GetFileSize{,Ex}`, `GetFileAttributes{A,W}`,
  `CloseHandle`, `FindFirstFileA/W`, `FindNextFileA/W`, `FindClose`,
  `GetCurrentDirectoryA/W`, `SetCurrentDirectoryA/W`,
  `GetFullPathNameA/W`, `GetDiskFreeSpaceA/W`,
  `GetVolumeInformationA/W`,
  `DeleteFileW`, `MoveFileExW`, `CopyFileW`,
  `CreateDirectoryW`, `RemoveDirectoryW`, `GetTempPathW`,
  `GetSystemDirectoryA/W`, `GetWindowsDirectoryW`
- Process: `GetCurrentProcess`, `GetCurrentProcessId`,
  `GetCurrentThread`, `GetCurrentThreadId`, `ExitProcess`, `ExitThread`,
  `FreeLibraryAndExitThread`,
  `GetCommandLineA/W`, `GetEnvironmentVariableA/W`,
  `GetEnvironmentStringsW`, `FreeEnvironmentStringsW`,
  `GetSystemInfo`, `GetVersionExW`, `VerifyVersionInfoW`,
  `VerSetConditionMask`, `GetComputerNameW`,
  `GetUserNameA/W`, `GetStdHandle`, `WriteConsoleA/W`,
  `OutputDebugStringA/W`, per-thread `GetLastError` / `SetLastError`
- Threading: `CreateThread`, `GetExitCodeThread`, `WaitForSingleObject`,
  `WaitForMultipleObjects`, `Sleep`, `SleepEx`,
  `CreateEventA/W`, `OpenEventA/W`, `SetEvent`, `ResetEvent`,
  `PulseEvent`, `CreateMutexA/W`, `OpenMutexA/W`,
  `ReleaseMutex`, `CreateSemaphoreA/W`, `OpenSemaphoreA/W`,
  `ReleaseSemaphore`, `EnterCriticalSection`,
  `LeaveCriticalSection`, `InitializeCriticalSection`,
  `DeleteCriticalSection`, `TryEnterCriticalSection`,
  `InitializeSRWLock`, `AcquireSRWLockExclusive` /
  `Shared`, `ReleaseSRWLockExclusive` / `Shared`,
  `TryAcquireSRWLockExclusive` / `Shared` (true multi-reader /
  single-writer 8-byte bit-packed lock in
  `userland/libs/common/duet_srwlock.h`, backed by
  `WaitOnAddress` / `WakeByAddressSingle` / `WakeByAddressAll`
  with writer-waiter starvation prevention; zero busy-yield
  spinning). Condition variables (`InitializeConditionVariable`,
  `SleepConditionVariableCS` / `SRW` including
  `CONDITION_VARIABLE_LOCKMODE_SHARED`, `WakeConditionVariable`,
  `WakeAllConditionVariable`), address-keyed wait
  (`WaitOnAddress`, `WakeByAddressSingle` / `All`) and the
  explicit one-time-init form (`InitOnceBeginInitialize`,
  `InitOnceComplete`) are real, built on the kernel
  `SYS_WAIT_ON_ADDRESS` / `SYS_WAKE_BY_ADDRESS` futex
  (`kernel/subsystems/win32/waitaddr_syscall.cpp`,
  address-hashed wait queues; bucket collisions degrade to
  spurious wakeups, never lost ones). The condition-variable
  sleep samples the sequence atomically under the lock before
  releasing, so a wake in the gap returns immediately — no lost
  wakeup.
  These bind via the api-set host resolver. The resolver is a
  two-tier lookup: a static curated contract→host table
  (`kernel/loader/apiset_static.cpp`, ~70 entries spanning the
  core / crt / security / service surfaces) is consulted first;
  contracts the table doesn't yet cover fall through to the
  original "first preloaded export by name" heuristic. The boot
  log emits `via-apiset-table` vs `via-apiset-heuristic` so new
  contracts are grep-able and can be promoted into the table.
  Verified by
  `userland/apps/sync_smoke` (`smoke=pe-hello`: CV
  producer/consumer, WaitOnAddress handshake, two-call InitOnce,
  concurrent SRW shared readers, exclusive SRW mutual exclusion,
  and shared `SleepConditionVariableSRW` wake) and hosted
  ASan+UBSan+TSan stress tests in
  `tests/host/test_win32_srw_and_xinput.cpp`. Named
  Create with the same name returns the existing handle;
  Open* succeeds for names registered in this process and
  fails (NULL) otherwise. Cross-process named-namespace is
  T6-04 follow-on.
- TLS: `TlsAlloc`, `TlsFree`, `TlsGetValue`, `TlsSetValue`
- Memory: `VirtualAlloc`, `VirtualFree`, `VirtualProtect`,
  `VirtualQuery`, `HeapCreate`, `HeapDestroy`, `HeapAlloc`,
  <!-- 2026-07-28 -->
  **`VirtualProtect` covers every mapped user page**, not only
  `VirtualAlloc` regions. Until 2026-07-28 it resolved solely through
  the per-process vmap region table, so the loaded image, the thread
  stack and preloaded DLLs all returned FALSE — which stopped the MSVC
  UCRT dead, since it brackets each write to its cached Win32 thunk
  table with `VirtualProtect(PAGE_READWRITE)`/`(PAGE_READONLY)` and
  aborts startup if either fails. Non-region addresses now re-protect
  through the address space, gated to the user half and to already-
  mapped pages, and still refuse every `PAGE_EXECUTE_*` (W^X) and
  `PAGE_GUARD` outside a region.
  <!-- 2026-07-29 -->
  **`PAGE_GUARD` exception delivery (T5-01):** writing to a guard page
  now delivers `STATUS_GUARD_PAGE_VIOLATION` (0x80000001) to the PE's
  SEH/VEH chain before the instruction retries, matching Windows
  behaviour. The guard is still one-shot (cleared on first access).
  GAP: reads to a guard page do not trigger the exception (the v0
  guard implementation strips writability, not accessibility).
  `HeapFree`, `HeapSize`, `HeapReAlloc`, `GetProcessHeap`,
  `GlobalAlloc`, `GlobalFree`, `GlobalLock`, `GlobalUnlock`,
  `LocalAlloc`, `LocalFree` (handles are pointers and lock counts are not
  tracked, so `GlobalUnlock` reports the unlocked state: FALSE with
  `GetLastError() == NO_ERROR`, in both `kernel32` and `kernel32_32`;
  pinned by `advmem_smoke`)
- Time: `GetTickCount`, `GetTickCount64`, `GetSystemTimeAsFileTime`,
  `QueryPerformanceCounter`, `QueryPerformanceFrequency`,
  `Sleep`, `GetSystemTime`, `GetLocalTime`,
  `SystemTimeToFileTime`, `FileTimeToSystemTime`,
  `FileTimeToLocalFileTime`, `LocalFileTimeToFileTime`
- Waitable timers: `CreateWaitableTimerA/W`,
  `SetWaitableTimer`, `CancelWaitableTimer`. Per-process
  16-slot table + lazily-spawned 10 ms polling service
  thread fires `SetEvent` when due_time arrives;
  `TIME_PERIODIC`-equivalent timers re-arm. APC completion
  routines (the `pfnCompletionRoutine` parameter) accepted
  but not invoked — Track 8-02 covers cross-thread APC
  delivery. `CreateWaitableTimerExW` still NOOP.
- Module: `LoadLibraryA/W`, `LoadLibraryExW`, `FreeLibrary`,
  `GetProcAddress`, `GetModuleHandleA/W`,
  `GetModuleFileNameA/W`, `GetModuleHandleExA/W`
- Codepage: `MultiByteToWideChar`, `WideCharToMultiByte`,
  `IsDBCSLeadByte`, `GetACP`, `GetOEMCP`, `GetCPInfo`,
  `IsValidCodePage`, `GetCPInfoExW`
- String: `lstrlenA/W`, `lstrcmpA/W`, `lstrcmpiA/W`,
  `lstrcpyA/W`, `lstrcatA/W`, `lstrcpynA/W`,
  `CompareStringW`, `CompareStringEx`,
  `CharLowerA/W`, `CharUpperA/W`,
  `IsCharAlphaA/W`, `IsCharAlphaNumericA/W`
- NLS formatting (en-US/invariant tables only; pure cores live in
  `kernel32_nls_format.h`, pinned by the hosted test
  `tests/host/test_kernel32_nls.cpp`): `GetNumberFormatA/W` and
  `GetCurrencyFormatA/W` honour the full NUMBERFMT / CURRENCYFMT
  struct (half-up rounding, digit-stack grouping, NegativeOrder,
  the LOCALE_ICURRENCY / LOCALE_INEGCURR currency order tables and
  custom symbol); the W paths carry wide separators / symbols
  end-to-end via sentinel substitution (`nls_widen_expand`), so
  non-ASCII NUMBERFMTW/CURRENCYFMTW separators round-trip.
  `GetDateFormatA/W` / `GetTimeFormatA/W` format pictures are real.
  `LCMapStringW` maps case, treats standalone `NORM_IGNORECASE` as
  a case-fold, and emits `LCMAP_SORTKEY` upcased-ordinal byte keys
  (GAP: no Unicode collation table — code points above 0xFF all
  weigh the same).
- Registry-style: handled via advapi32 (this DLL forwards a few)
- Console: `WriteConsoleA/W`, `ReadConsoleA/W`,
  `GetConsoleMode`, `SetConsoleMode`,
  `GetStdHandle`, `SetStdHandle`,
  `AllocConsole`, `FreeConsole`, `AttachConsole`,
  `GetConsoleScreenBufferInfo` (basic),
  `SetConsoleTextAttribute`, `SetConsoleCursorPosition`,
  `ReadConsoleInputA/W`, `PeekConsoleInputA/W`,
  `FlushConsoleInputBuffer`, `GetNumberOfConsoleInputEvents`.
  `ReadConsoleA/W` block on the kernel-owned `SYS_STDIN_READ` ring
  with `ENABLE_LINE_INPUT` editing + `ENABLE_ECHO_INPUT` echo and
  return CRLF-terminated lines; the `*ConsoleInput*` family
  translates stdin bytes into `KEY_EVENT` `INPUT_RECORD` down/up
  pairs (VK + `uChar` + SHIFT/CTRL control-key state) in a userland
  record queue. `GetNumberOfConsoleInputEvents`,
  `PeekConsoleInputA/W` and `FlushConsoleInputBuffer` no longer see
  only already-drained records: each first probes the kernel stdin
  ring with the non-blocking `SYS_STDIN_PEEK` (231), which reports
  the buffered byte count (and optionally copies) *without*
  advancing the ring tail. Peek and the event count fold parked
  type-ahead together with ring bytes the record queue could not
  hold, counting the residue prospectively at one down/up pair per
  byte; flush snapshots the available count once and drains exactly
  that many bytes through the blocking read, so bytes typed after
  the flush began are correctly treated as post-flush input. The
  probe is host-tested by
  `tests/host/test_kernel32_console_peek.cpp`. GAP: none of these
  block, so a caller polling an empty pipeline legitimately sees
  zero events. With `ENABLE_VIRTUAL_TERMINAL_PROCESSING` set on
  stdout/stderr, written bytes feed a VT tracker that keeps the
  `GetConsoleScreenBufferInfo` mirror (cursor position + attribute
  word) coherent while the bytes still pass unmodified to the
  VT-interpreting sink. Like the Resources family below, these
  console exports resolve from the preloaded `kernel32.dll` EAT —
  the `kOffPinReturn*` rows the auto-generated table lists for
  `ReadConsoleA/W`, `ReadConsoleInputA/W`, `PeekConsoleInputW`,
  `FlushConsoleInputBuffer` and `GetNumberOfConsoleInputEvents` are
  dead fallbacks.
- App-compat: `IsDebuggerPresent`,
  `SetThreadStackGuarantee` — both consult the per-process
  compat sidecar via the cached `SYS_COMPAT_QUERY = 206`
  syscall. `IsDebuggerPresent` returns FALSE either way today
  (no debugger surface); `SetThreadStackGuarantee` returns TRUE
  iff `fake_ok_stack_guarantee=1` is set on the sidecar,
  otherwise FALSE + `ERROR_INVALID_PARAMETER`.
- Path resolution: `SearchPathW` walks the documented safe search
  order (EXE dir, cwd, system dir, Windows dir, then each `PATH`
  element; an explicit `lpPath` replaces the walk) probing with
  `GetFileAttributesW`, appends `lpExt` only when the name has no
  extension of its own, and fills `lpFilePart`. `GetVolumePathNameW`
  returns the drive root that owns a path. `GetLongPathNameW`
  validates existence and returns the path — correct on a
  filesystem with no 8.3 alias namespace (GAP: a short name
  authored on a Windows volume round-trips unchanged).
- `FileTimeToLocalFileTime` subtracts the active zone bias and
  `LocalFileTimeToFileTime` adds it back.
- `SystemTimeToTzSpecificLocalTime` applies `Bias + StandardBias`
  exactly, over the caller's `TIME_ZONE_INFORMATION` or the active
  one (GAP: DST transition rules are not evaluated, so the result
  is always the zone's *standard* time).
- `CompareStringOrdinal` — code-unit comparison with invariant
  upper-case folding. Ordinal is exactly the contract, so this one
  carries no collation caveat.
- `LCIDToLocaleName` / `SetThreadUILanguage` — en-US and the
  invariant / neutral / system-default pseudo-LCIDs resolve;
  anything else fails with `ERROR_INVALID_PARAMETER`.
  `SetThreadUILanguage` returns the LANGID actually in effect,
  which is always en-US (the single installed UI language) — the
  same shape Windows shows on a single-language install.
- Threadpool timers: `CreateThreadpoolTimer`, `SetThreadpoolTimer`,
  `WaitForThreadpoolTimerCallbacks`, `CloseThreadpoolTimer` are
  backed by a real 32-slot table plus a lazily-spawned 10 ms
  polling service thread that *invokes the caller's callback* —
  not a fake handle. Close/Wait drain an in-flight callback before
  returning, so the caller's context is safe to free. GAP: one
  shared service thread runs every callback (a blocking callback
  delays the others), 10 ms is the resolution floor, and
  `TP_CALLBACK_ENVIRON` is accepted but not honoured.
- `QueryFullProcessImageNameW` — real, via `GetModuleFileNameW`.
  The `K32GetModuleFileNameExW` / `K32GetProcessImageFileNameA/W`
  family now routes through the same source instead of returning
  three divergent canned strings (`C:\bin\ring3.exe` vs
  `X:\bin\ring3.exe` vs the bare base name `ring3`).
- `SetFilePointer` and `SetFilePointerEx` use `SYS_FILE_SEEK`. The former accepts a
  signed high/low offset or sign-extends the low word alone. Success updates the
  optional high word, clears last error and returns the low word. Failure sets
  `ERROR_NEGATIVE_SEEK` and returns `INVALID_SET_FILE_POINTER`. A position past
  EOF is legal for both (the next sequential write zero-fills the gap; positional
  `SYS_FILE_WRITE_AT` starting past live EOF is refused); a result below 0 or
  above `INT64_MAX` fails instead of clamping. `SetFilePointerEx` failure returns
  FALSE with `ERROR_NEGATIVE_SEEK` and leaves `*lpNewPosition` untouched.
  `SetEndOfFile` resizes NTFS, FAT32, RamVol and DuetFS handles. A pipe handle
  seeks to 0 without effect.
- `CreateFileMappingW` allocates 64-KiB-aligned `VirtualAlloc` backing outside the
  Win32 heap, capped at 4 MiB, rejects `PAGE_EXECUTE*` protections (W^X), and
  rejects `PAGE_READWRITE` on handles opened read-only. File-backed mappings copy
  bytes from the start of the file and restore the cursor when its position was
  available. `OpenFileMappingW` and `MapViewOfFile` acquire process-local handle
  and view references. `DuplicateHandle` refcounts intra-process duplicates of
  tracked file handles and file-mapping handles (honouring `DUPLICATE_CLOSE_SOURCE`),
  and `CloseHandle`/`UnmapViewOfFile` release them independently. The backing is
  freed after both counts reach zero. File changes are not written back.
- Synchronous `ReadFile` and `WriteFile` on disk file handles loop over the
  kernel's 4 KiB staging syscall so requests larger than 4 KiB complete in a
  single call until EOF or error.
- `FindFirstFileExA/W` delegate to `FindFirstFileA/W`, ignoring the extra filter,
  search and flags arguments. `GetFileAttributesExA/W` support information level 0.
  `GetFileAttributes*` (`SYS_FILE_QUERY_ATTRIBUTES`, also `NtQueryAttributesFile`)
  report `FILE_ATTRIBUTE_DIRECTORY` or `FILE_ATTRIBUTE_NORMAL`, except a DuetFS
  regular file whose stored POSIX mode lacks owner-write (0200), which reports
  `FILE_ATTRIBUTE_READONLY` (DuetFS mode storage, 2026-12-13). GAP:
  `SetFileAttributes*` still reports success without changing anything, so
  setting or clearing read-only does not reach the DuetFS mode.
  `GetFileInformationByHandle` fills the size words from `SYS_FILE_FSTAT` and
  reports size zero if that query fails.
- `GetCurrentDirectoryW` reports the fixed `X:\` root. `GetFullPathNameA/W` retain
  drive-qualified input and expand unqualified paths on drive `X:`. A size probe includes
  the terminator. Success returns the length excluding it and sets optional
  `lpFilePart` to the final component, or NULL when there is none. Relative file
  lookups such as `./name` resolve under `/disk/0`. Runtime DLL loading
  (`LoadLibraryA/W`, `LoadLibraryExA/W`, `FreeLibrary`, `GetModuleHandleExA/W`,
  `DisableThreadLibraryCalls`) runs the full `SYS_DLL_LIFECYCLE` (`233`)
  lifecycle under userland recursive `g_loader_cs` (zero kernel locks held
  during TLS callbacks or `DllMain`), handling nested/transitive SxS loads,
  `DLL_PROCESS_ATTACH`/`DETACH`, `DllMain == FALSE` rollback + `DllUnload`
  unmapping, per-module refcounting, and static-TLS pinning (skipping
  datafile/no-resolve `LoadLibraryEx` loads).
- `FormatMessageA` supports `FORMAT_MESSAGE_ALLOCATE_BUFFER` for system messages
  and returns the allocated string through the caller’s pointer.
- `HeapReAlloc` with `HEAP_ZERO_MEMORY` clears the tail from the old heap size to
  the requested size after successful growth; when an immediately following
  unquarantined free block satisfies the new size, `HeapReAlloc` grows in place
  without copying. `HeapFree` inserts in strictly ascending VA order and
  coalesces adjacent unquarantined blocks (and `TryGrowDefaultHeapLocked` merges
  into a trailing unquarantined free block) within the 80 MiB default heap cap
  (`kWin32MaxDefaultHeapPages = 20480`).

- `GetFileInformationByHandleEx` — `FileStandardInfo` (sizes from
  the real `GetFileSizeEx`), `FileBasicInfo`, and
  `FileAttributeTagInfo` (`ReparseTag = 0`). Every other
  `FILE_INFO_BY_HANDLE_CLASS` fails with
  `ERROR_INVALID_PARAMETER` rather than returning zeroes a caller
  would consume as data.
- `SetFileInformationByHandle` — REAL for `FileAllocationInfo (5)` and
  `FileEndOfFileInfo (6)` via `SYS_FILE_TRUNCATE (232)` (with null,
  buffer-size, negative-length, and handle validation; forwarded from
  `kernelbase.def`). Unbacked classes (`0..22` other than `5`/`6`,
  such as set-times, rename-by-handle, and delete-on-close) return
  FALSE + `ERROR_NOT_SUPPORTED` (`// GAP:`); unknown classes return
  `ERROR_INVALID_PARAMETER`.
- `ConvertFiberToThread` / `IsThreadAFiber` — REAL. `IsThreadAFiber`
  reflects live per-thread fiber state, and `ConvertFiberToThread`
  reverts the active fiber via `SYS_FIBER_DELETE (~0ULL)`
  (`sched::CurrentTaskFiberRevert()`, failing with
  `ERROR_ALREADY_THREAD` on a plain thread and allowing subsequent
  `ConvertThreadToFiber`).

**STUB / GAP:**
- `HeapSetInformation` — GAP. Both documented classes
  (`HeapCompatibilityInformation`,
  `HeapEnableTerminationOnCorruption`) are accepted and recorded
  nowhere; the heap has neither an LFH tier nor block-header
  corruption detection. Unknown classes are refused.
- `GetProductInfo` — GAP. DuetOS has no edition concept; reports
  `PRODUCT_PROFESSIONAL`, consistent with the version
  `GetVersionExW` already reports.
- `VerifyVersionInfoW` / `VerSetConditionMask` — REAL evaluation
  against DuetOS's reported Windows 10.0 build 19041 Workstation
  (`VER_PLATFORM_WIN32_NT`, suite 0) identity, evaluating
  `(Major, Minor, ServicePackMajor, ServicePackMinor)` as a coupled
  lexicographical tuple alongside `BuildNumber`, `PlatformId`,
  `SuiteMask` (`VER_AND`/`VER_OR`), and `ProductType`; fails with
  `ERROR_OLD_WIN_VERSION` (`1150`) or `ERROR_INVALID_PARAMETER` (`87`).
  Verified by `tests/host/test_win32_verify_version.cpp`.
- Deliberately **not** provided (absent is more honest than
  present): `ResolveDelayLoadedAPI` / `DelayLoadFailureHook` —
  resolution needs `GetProcAddress`, which lives only in the
  kernel thunk page and is not linkable from `kernel32.dll`; a
  version that loaded the library but could not bind the export
  would hand back a bogus pointer and crash at the call site.
  This costs nothing in practice: the PE loader binds
  `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT` eagerly at load
  ([`PE-Loader.md`](../subsystems/PE-Loader.md#delay-load-imports)),
  so an image's own `__delayLoadHelper2` — the only caller these
  two entry points have — never runs.
  `RtlUnwind` — the real unwinder is `ntdll!RtlUnwindEx`;
  `kernel32.dll` links `/nodefaultlib` with no import table, so it
  cannot forward, and a kernel32-local copy would be a second
  divergent unwinder.
- File: `LockFile`, `UnlockFile`, `LockFileEx`, `UnlockFileEx`
  return success without locking (no FS write contention in v0)
- Process: `CreateProcessA/W` extracts a bounded quoted or unquoted executable
  token when `lpApplicationName == NULL`, honours an explicit application name,
  and normalizes Win32 drive/backslash paths before spawning. The spawn path carries
  a bounded command line (384-byte buffer). Boot-time
  `peexec_args` uses a 256-byte argument buffer. In `proc_env.cpp` the child gets
  narrow and wide command lines and null-terminated argument vectors, up to 24
  arguments subject to proc-env page space. Caller-supplied environment, current
  directory and creation flags remain gaps. `STARTUPINFO` is
  otherwise mostly ignored. `CreateProcessAsUserW` always fails (no token
  impersonation).
- IPC: anonymous pipes (`CreatePipe`) + named pipes
  (`CreateNamedPipeA/W`, `CreateFileA/W` against `\\.\pipe\NAME`,
  `ConnectNamedPipe`, `DisconnectNamedPipe`, `WaitNamedPipeA/W`)
  ship in v0. Named pipes back onto the kernel `ipc::named_pipes`
  registry + the existing pipe pool. `PIPE_ACCESS_INBOUND` and
  `PIPE_ACCESS_OUTBOUND` are honoured; `PIPE_ACCESS_DUPLEX` is
  rejected (sub-GAP — needs two pool slots). `ConnectNamedPipe`
  is a synchronous no-op that succeeds (no overlapped wait —
  sub-GAP). `PIPE_TYPE_MESSAGE` accepted but reads behave as
  `PIPE_TYPE_BYTE` (no message framing — sub-GAP).
- Job objects are a bounded v0 implementation. Unnamed
  `CreateJobObjectW`, `AssignProcessToJobObject`, `IsProcessInJob`,
  `TerminateJobObject`, `QueryInformationJobObject`, and Job
  `CloseHandle` route through `ntdll` to the native Job syscalls.
  Queries implement basic accounting (class 1), the process-ID list
  (class 3, including header-only/partial buffers), and basic plus I/O
  accounting (class 8; I/O fields are currently zero). Handles carry a
  generation, and closing the last user handle does not sever live
  membership. Named Jobs, security attributes, `OpenJobObject`,
  `SetInformationJobObject`, limits/kill-on-close, and nested Jobs remain
  GAP. Child termination, 33-cycle member-slot reuse, and inherited
  child/grandchild membership still require the dedicated QEMU runtime
  profile in `userland/apps/jobobj_smoke/JOB_RUNTIME_QEMU_TODO.md`.
- Fiber API (`CreateFiber`, `SwitchToFiber`, `DeleteFiber`)
  is GAP: switches but no per-fiber FLS
- Profiling (`QueryProcessCycleTime`, etc.) — STUB
- DPI awareness (`SetProcessDPIAware`, `GetDpiForSystem`) —
  return constant 96 DPI. Manifest-declared DPI awareness is now
  parsed from RT_MANIFEST at load time and stored on
  `Process::manifest.dpi_awareness` (2026-07-30).
  GAP: thunks (`IsProcessDPIAware`, `GetProcessDPIAwareness`) do
  not yet read the parsed value — still return constant 96.
- Resources — REAL as of 2026-07-28. `FindResourceW/A/ExW/ExA`,
  `LoadResource`, `LockResource`, `SizeofResource`, `FreeResource`,
  `EnumResourceTypesW` and `EnumResourceNamesW` walk the module's
  real `.rsrc` through `userland/libs/common/pe_resources.h`, on
  both bitnesses. See
  [`wiki/subsystems/PE-Resources.md`](../subsystems/PE-Resources.md).
  **The auto-generated table below still lists these names against
  `kOffPinReturn0`, and that is accurate but no longer what runs:**
  `ResolveImports` prefers a preloaded DLL's export table over the
  kernel thunk page, so the real `kernel32.dll` export wins and the
  thunk row is now a dead fallback. The rows stay because the table
  is generated from `thunks_table.inc`, which still contains them.

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=kernel32.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`kernel32.dll`** — 369 imports thunked: 369 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `AcquireSRWLockExclusive` | REAL | `kOffSrwAcquireExcl` |
| `AcquireSRWLockShared` | REAL | `kOffSrwAcquireExcl` |
| `AddDllDirectory` | REAL | `kOffPinReturn0` |
| `AddVectoredContinueHandler` | REAL | `kOffPinReturn0` |
| `AddVectoredExceptionHandler` | REAL | `kOffPinReturn0` |
| `AreFileApisANSI` | REAL | `kOffPinReturn1` |
| `CancelIo` | REAL | `kOffPinReturn1` |
| `CancelIoEx` | REAL | `kOffPinReturn1` |
| `CancelSynchronousIo` | REAL | `kOffPinReturn1` |
| `CancelWaitableTimer` | REAL | `kOffPinReturn0` |
| `CloseHandle` | REAL | `kOffCloseHandle` |
| `CompareStringA` | REAL | `kOffReturnTwo` |
| `CompareStringEx` | REAL | `kOffReturnTwo` |
| `CompareStringW` | REAL | `kOffReturnTwo` |
| `ConnectNamedPipe` | REAL | `kOffPinReturn0` |
| `CopyFileW` | REAL | `kOffPinReturn1` |
| `CreateConsoleScreenBuffer` | REAL | `kOffReturnMinus1` |
| `CreateDirectoryW` | REAL | `kOffPinReturn1` |
| `CreateEventA` | REAL | `kOffCreateEventReal` |
| `CreateEventExA` | REAL | `kOffCreateEventReal` |
| `CreateEventExW` | REAL | `kOffCreateEventReal` |
| `CreateEventW` | REAL | `kOffCreateEventReal` |
| `CreateFileMappingA` | REAL | `kOffPinReturn0` |
| `CreateFileMappingA` | REAL | `kOffPinReturn0` |
| `CreateFileMappingW` | REAL | `kOffPinReturn0` |
| `CreateFileMappingW` | REAL | `kOffPinReturn0` |
| `CreateFileW` | REAL | `kOffCreateFileW` |
| `CreateMutexA` | REAL | `kOffCreateMutexW` |
| `CreateMutexExW` | REAL | `kOffCreateMutexW` |
| `CreateMutexW` | REAL | `kOffCreateMutexW` |
| `CreateNamedPipeA` | REAL | `kOffReturnMinus1` |
| `CreateNamedPipeW` | REAL | `kOffReturnMinus1` |
| `CreateRemoteThread` | REAL | `kOffNoCrossProcThread` |
| `CreateRemoteThread` | REAL | `kOffNoCrossProcThread` |
| `CreateSemaphoreA` | REAL | `kOffCreateSemaphoreW` |
| `CreateSemaphoreExA` | REAL | `kOffCreateSemaphoreW` |
| `CreateSemaphoreExW` | REAL | `kOffCreateSemaphoreW` |
| `CreateSemaphoreW` | REAL | `kOffCreateSemaphoreW` |
| `CreateToolhelp32Snapshot` | REAL | `kOffPinReturn1` |
| `CreateWaitableTimerA` | REAL | `kOffPinReturn0` |
| `CreateWaitableTimerExW` | REAL | `kOffPinReturn0` |
| `CreateWaitableTimerW` | REAL | `kOffPinReturn0` |
| `DebugActiveProcess` | REAL | `kOffPinReturn0` |
| `DebugActiveProcessStop` | REAL | `kOffPinReturn0` |
| `DebugBreak` | REAL | `kOffPinVoidNop` |
| `DecodePointer` | REAL | `kOffDecodePointer` |
| `DeleteCriticalSection` | REAL | `kOffPinVoidNop` |
| `DeleteFileA` | REAL | `kOffPinReturn1` |
| `DeleteFileW` | REAL | `kOffPinReturn1` |
| `DeviceIoControl` | REAL | `kOffPinReturn0` |
| `DisableThreadLibraryCalls` | REAL | `kOffPinReturn1` |
| `DisconnectNamedPipe` | REAL | `kOffPinReturn1` |
| `DuplicateHandle` | REAL | `kOffPinReturn0` |
| `DuplicateHandle` | REAL | `kOffPinReturn0` |
| `EncodePointer` | REAL | `kOffDecodePointer` |
| `EnterCriticalSection` | REAL | `kOffEnterCritSecReal` |
| `EnumSystemFirmwareTables` | REAL | `kOffPinReturn0` |
| `EnumSystemLocalesA` | REAL | `kOffPinReturn1` |
| `EnumSystemLocalesW` | REAL | `kOffPinReturn1` |
| `ExitProcess` | REAL | `kOffExitProcess` |
| `ExpandEnvironmentStringsA` | REAL | `kOffPinReturn0` |
| `ExpandEnvironmentStringsW` | REAL | `kOffPinReturn0` |
| `FileTimeToSystemTime` | REAL | `kOffFileTimeToSystemTime` |
| `FillConsoleOutputAttribute` | REAL | `kOffPinReturn1` |
| `FillConsoleOutputCharacterA` | REAL | `kOffPinReturn1` |
| `FillConsoleOutputCharacterW` | REAL | `kOffPinReturn1` |
| `FindFirstFileExA` | REAL | `kOffReturnMinus1` |
| `FindFirstFileExW` | REAL | `kOffReturnMinus1` |
| `FindFirstVolumeW` | REAL | `kOffReturnMinus1` |
| `FindNextVolumeW` | REAL | `kOffPinReturn0` |
| `FindResourceA` | REAL | `kOffPinReturn0` |
| `FindResourceExW` | REAL | `kOffPinReturn0` |
| `FindResourceW` | REAL | `kOffPinReturn0` |
| `FindVolumeClose` | REAL | `kOffPinReturn1` |
| `FlushConsoleInputBuffer` | REAL | `kOffPinReturn1` |
| `FlushFileBuffers` | REAL | `kOffPinReturn1` |
| `FlushViewOfFile` | REAL | `kOffPinReturn1` |
| `FormatMessageA` | REAL | `kOffFormatMessageA` |
| `FormatMessageW` | REAL | `kOffPinReturn0` |
| `FreeEnvironmentStringsA` | REAL | `kOffFreeEnvStringsW` |
| `FreeEnvironmentStringsW` | REAL | `kOffFreeEnvStringsW` |
| `FreeLibrary` | REAL | `kOffPinReturn1` |
| `GenerateConsoleCtrlEvent` | REAL | `kOffPinReturn1` |
| `GetACP` | REAL | `kOffGetConsoleCP` |
| `GetCommandLineA` | REAL | `kOffGetCmdLineA` |
| `GetCommandLineW` | REAL | `kOffGetCmdLineW` |
| `GetCompressedFileSizeA` | REAL | `kOffReturnMinus1` |
| `GetCompressedFileSizeW` | REAL | `kOffReturnMinus1` |
| `GetComputerNameA` | REAL | `kOffGetComputerNameW` |
| `GetComputerNameW` | REAL | `kOffGetComputerNameW` |
| `GetConsoleCP` | REAL | `kOffGetConsoleCP` |
| `GetConsoleMode` | REAL | `kOffGetConsoleMode` |
| `GetConsoleOutputCP` | REAL | `kOffGetConsoleCP` |
| `GetConsoleScreenBufferInfo` | REAL | `kOffGetConsoleScreenBufferInfo` |
| `GetConsoleWindow` | REAL | `kOffPinReturn0` |
| `GetCPInfo` | REAL | `kOffPinReturn1` |
| `GetCPInfoExA` | REAL | `kOffPinReturn1` |
| `GetCPInfoExW` | REAL | `kOffPinReturn1` |
| `GetCurrentDirectoryA` | REAL | `kOffGetCurrentDirW` |
| `GetCurrentDirectoryW` | REAL | `kOffGetCurrentDirW` |
| `GetCurrentProcessorNumber` | REAL | `kOffPinReturn0` |
| `GetDiskFreeSpaceA` | REAL | `kOffPinReturn1` |
| `GetDiskFreeSpaceExA` | REAL | `kOffPinReturn1` |
| `GetDriveTypeA` | REAL | `kOffGetDriveType` |
| `GetDriveTypeW` | REAL | `kOffGetDriveType` |
| `GetDynamicTimeZoneInformation` | REAL | `kOffPinReturn1` |
| `GetEnvironmentStrings` | REAL | `kOffGetEnvBlockW` |
| `GetEnvironmentStringsA` | REAL | `kOffPinReturn0` |
| `GetEnvironmentStringsW` | REAL | `kOffGetEnvBlockW` |
| `GetEnvironmentVariableA` | REAL | `kOffPinReturn0` |
| `GetEnvironmentVariableW` | REAL | `kOffPinReturn0` |
| `GetErrorMode` | REAL | `kOffPinReturn0` |
| `GetExitCodeProcess` | REAL | `kOffGetExitCodeThread` |
| `GetFileAttributesA` | REAL | `kOffReturnMinus1` |
| `GetFileAttributesExA` | REAL | `kOffPinReturn0` |
| `GetFileAttributesExW` | REAL | `kOffPinReturn0` |
| `GetFileAttributesExW` | REAL | `kOffPinReturn0` |
| `GetFileAttributesW` | REAL | `kOffReturnMinus1` |
| `GetFileSize` | REAL | `kOffGetFileSizeEx` |
| `GetFileSizeEx` | REAL | `kOffGetFileSizeEx` |
| `GetFileType` | REAL | `kOffReturnTwo` |
| `GetFullPathNameA` | REAL | `kOffPinReturn0` |
| `GetHandleInformation` | REAL | `kOffPinReturn0` |
| `GetLocaleInfoA` | REAL | `kOffPinReturn0` |
| `GetLocaleInfoEx` | REAL | `kOffPinReturn0` |
| `GetLocaleInfoW` | REAL | `kOffPinReturn0` |
| `GetLocalTime` | REAL | `kOffGetSystemTimeSt` |
| `GetLogicalDrives` | REAL | `kOffGetLogicalDrives` |
| `GetLogicalProcessorInformation` | REAL | `kOffPinReturn0` |
| `GetLogicalProcessorInformationEx` | REAL | `kOffPinReturn0` |
| `GetModuleFileNameA` | REAL | `kOffGetModFileNameW` |
| `GetModuleFileNameW` | REAL | `kOffGetModFileNameW` |
| `GetModuleHandleA` | REAL | `kOffGetModuleHandleW` |
| `GetModuleHandleExA` | REAL | `kOffPinReturn0` |
| `GetModuleHandleExW` | REAL | `kOffPinReturn0` |
| `GetModuleHandleW` | REAL | `kOffGetModuleHandleW` |
| `GetNativeSystemInfo` | REAL | `kOffGetSystemInfo` |
| `GetNumaHighestNodeNumber` | REAL | `kOffPinReturn0` |
| `GetNumberOfConsoleInputEvents` | REAL | `kOffPinReturn0` |
| `GetOEMCP` | REAL | `kOffGetConsoleCP` |
| `GetPriorityClass` | REAL | `kOffReturnPrioNormal` |
| `GetProcAddress` | REAL | `kOffGetProcAddressReal` |
| `GetProcessHeap` | REAL | `kOffGetProcessHeap` |
| `GetProcessTimes` | REAL | `kOffGetProcessTimes` |
| `GetStartupInfoA` | REAL | `kOffGetStartupInfo` |
| `GetStartupInfoW` | REAL | `kOffGetStartupInfo` |
| `GetStdHandle` | REAL | `kOffGetStdHandle` |
| `GetStringTypeA` | REAL | `kOffPinReturn1` |
| `GetStringTypeExW` | REAL | `kOffPinReturn1` |
| `GetStringTypeW` | REAL | `kOffPinReturn1` |
| `GetSystemDefaultLCID` | REAL | `kOffPinLcidEnUs` |
| `GetSystemDefaultUILanguage` | REAL | `kOffPinLcidEnUs` |
| `GetSystemDirectoryA` | REAL | `kOffGetWinDirW` |
| `GetSystemDirectoryW` | REAL | `kOffGetWinDirW` |
| `GetSystemFirmwareTable` | REAL | `kOffPinReturn0` |
| `GetSystemInfo` | REAL | `kOffGetSystemInfo` |
| `GetSystemTime` | REAL | `kOffGetSystemTimeSt` |
| `GetSystemTimeAsFileTime` | REAL | `kOffGetSysTimeFTReal` |
| `GetSystemTimePreciseAsFileTime` | REAL | `kOffGetSysTimeFTReal` |
| `GetSystemTimes` | REAL | `kOffGetSystemTimes` |
| `GetSystemWindowsDirectoryA` | REAL | `kOffGetWinDirW` |
| `GetSystemWindowsDirectoryW` | REAL | `kOffGetWinDirW` |
| `GetTempPathA` | REAL | `kOffGetCurrentDirW` |
| `GetTempPathW` | REAL | `kOffGetCurrentDirW` |
| `GetThreadId` | REAL | `kOffPinReturn0` |
| `GetThreadIdealProcessorEx` | REAL | `kOffPinReturn1` |
| `GetThreadLocale` | REAL | `kOffPinLcidEnUs` |
| `GetThreadPriority` | REAL | `kOffPinReturn0` |
| `GetThreadTimes` | REAL | `kOffGetProcessTimes` |
| `GetTimeZoneInformation` | REAL | `kOffPinReturn1` |
| `GetUserDefaultLCID` | REAL | `kOffPinLcidEnUs` |
| `GetUserDefaultUILanguage` | REAL | `kOffPinLcidEnUs` |
| `GetVersionExA` | REAL | `kOffGetVersionExW` |
| `GetVersionExW` | REAL | `kOffGetVersionExW` |
| `GetVolumeInformationA` | REAL | `kOffPinReturn1` |
| `GetVolumeInformationW` | REAL | `kOffPinReturn1` |
| `GetWindowsDirectoryA` | REAL | `kOffGetWinDirW` |
| `GetWindowsDirectoryW` | REAL | `kOffGetWinDirW` |
| `GlobalMemoryStatusEx` | REAL | `kOffGlobalMemoryStatusEx` |
| `HeapAlloc` | REAL | `kOffHeapAlloc` |
| `HeapCompact` | REAL | `kOffPinReturn0` |
| `HeapCreate` | REAL | `kOffGetProcessHeap` |
| `HeapDestroy` | REAL | `kOffPinReturn1` |
| `HeapFree` | REAL | `kOffHeapFree` |
| `HeapReAlloc` | REAL | `kOffHeapRealloc` |
| `HeapSize` | REAL | `kOffHeapSize` |
| `InitializeConditionVariable` | REAL | `kOffPinVoidNop` |
| `InitializeCriticalSection` | REAL | `kOffInitCritSec` |
| `InitializeCriticalSectionAndSpinCount` | REAL | `kOffInitCritSec` |
| `InitializeCriticalSectionEx` | REAL | `kOffInitCritSec` |
| `InitializeInitOnce` | REAL | `kOffPinVoidNop` |
| `InitializeSListHead` | REAL | `kOffInitSListHead` |
| `InitializeSRWLock` | REAL | `kOffSrwInit` |
| `InitOnceBeginInitialize` | REAL | `kOffPinReturn1` |
| `InitOnceComplete` | REAL | `kOffPinReturn1` |
| `InitOnceExecuteOnce` | REAL | `kOffInitOnceExec` |
| `InitOnceInitialize` | REAL | `kOffSrwInit` |
| `InterlockedAnd64` | REAL | `kOffInterlockedAnd64` |
| `InterlockedCompareExchange64` | REAL | `kOffInterlockedCmpXchg64` |
| `InterlockedDecrement64` | REAL | `kOffInterlockedDec64` |
| `InterlockedExchange64` | REAL | `kOffInterlockedExchg64` |
| `InterlockedExchangeAdd64` | REAL | `kOffInterlockedExchgAdd64` |
| `InterlockedFlushSList` | REAL | `kOffPinReturn0` |
| `InterlockedIncrement64` | REAL | `kOffInterlockedInc64` |
| `InterlockedOr64` | REAL | `kOffInterlockedOr64` |
| `InterlockedPopEntrySList` | REAL | `kOffPinReturn0` |
| `InterlockedPushEntrySList` | REAL | `kOffPinReturn0` |
| `InterlockedXor64` | REAL | `kOffInterlockedXor64` |
| `IsBadCodePtr` | REAL | `kOffPinBadPtrSafe` |
| `IsBadReadPtr` | REAL | `kOffPinBadPtrSafe` |
| `IsBadStringPtrA` | REAL | `kOffPinBadPtrSafe` |
| `IsBadStringPtrW` | REAL | `kOffPinBadPtrSafe` |
| `IsBadWritePtr` | REAL | `kOffPinBadPtrSafe` |
| `IsDBCSLeadByte` | REAL | `kOffPinReturn0` |
| `IsDebuggerPresent` | REAL | `kOffPinReturn0` |
| `IsDebuggerPresent` | REAL | `kOffPinReturn0` |
| `IsProcessorFeaturePresent` | REAL | `kOffPinReturn1` |
| `IsValidCodePage` | REAL | `kOffPinReturn1` |
| `IsValidLocale` | REAL | `kOffPinReturn1` |
| `IsWow64Process` | REAL | `kOffIsWow64` |
| `IsWow64Process2` | REAL | `kOffIsWow64` |
| `LCMapStringA` | REAL | `kOffPinReturn0` |
| `LCMapStringEx` | REAL | `kOffPinReturn0` |
| `LCMapStringW` | REAL | `kOffPinReturn0` |
| `LeaveCriticalSection` | REAL | `kOffLeaveCritSecReal` |
| `LoadLibraryA` | REAL | `kOffPinReturn0` |
| `LoadLibraryExA` | REAL | `kOffPinReturn0` |
| `LoadLibraryExW` | REAL | `kOffPinReturn0` |
| `LoadLibraryW` | REAL | `kOffPinReturn0` |
| `LoadResource` | REAL | `kOffPinReturn0` |
| `LockFile` | REAL | `kOffPinReturn1` |
| `LockFileEx` | REAL | `kOffPinReturn1` |
| `LockResource` | REAL | `kOffPinReturn0` |
| `lstrcmpA` | REAL | `kOffLstrcmpA` |
| `lstrcmpiA` | REAL | `kOffStricmp` |
| `lstrcmpiW` | REAL | `kOffWcsicmp` |
| `lstrcmpW` | REAL | `kOffLstrcmpW` |
| `lstrcpyA` | REAL | `kOffLstrcpyA` |
| `lstrcpyW` | REAL | `kOffLstrcpyW` |
| `lstrlenA` | REAL | `kOffLstrlenA` |
| `lstrlenW` | REAL | `kOffLstrlenW` |
| `MapViewOfFile` | REAL | `kOffPinReturn0` |
| `MapViewOfFileEx` | REAL | `kOffPinReturn0` |
| `MoveFileA` | REAL | `kOffPinReturn1` |
| `MoveFileExA` | REAL | `kOffPinReturn1` |
| `MoveFileExW` | REAL | `kOffPinReturn1` |
| `MoveFileW` | REAL | `kOffPinReturn1` |
| `MsgWaitForMultipleObjects` | REAL | `kOffPinReturn0` |
| `MsgWaitForMultipleObjectsEx` | REAL | `kOffPinReturn0` |
| `MultiByteToWideChar` | REAL | `kOffMBtoWC` |
| `OpenFileMappingA` | REAL | `kOffPinReturn0` |
| `OpenFileMappingW` | REAL | `kOffPinReturn0` |
| `OpenFileMappingW` | REAL | `kOffPinReturn0` |
| `OpenProcess` | REAL | `kOffOpenProcess` |
| `OpenThread` | REAL | `kOffPinReturn0` |
| `OutputDebugStringA` | REAL | `kOffOutputDebugStringA` |
| `OutputDebugStringW` | REAL | `kOffOutputDebugStringW` |
| `PeekConsoleInputW` | REAL | `kOffPinReturn0` |
| `PeekConsoleInputW` | REAL | `kOffPinReturn0` |
| `PeekNamedPipe` | REAL | `kOffPinReturn0` |
| `Process32First` | REAL | `kOffPinReturn0` |
| `Process32FirstW` | REAL | `kOffPinReturn0` |
| `Process32Next` | REAL | `kOffPinReturn0` |
| `Process32NextW` | REAL | `kOffPinReturn0` |
| `QueryDepthSList` | REAL | `kOffPinReturn0` |
| `ReadConsoleA` | REAL | `kOffPinReturn0` |
| `ReadConsoleInputA` | REAL | `kOffPinReturn0` |
| `ReadConsoleInputW` | REAL | `kOffPinReturn0` |
| `ReadConsoleInputW` | REAL | `kOffPinReturn0` |
| `ReadConsoleW` | REAL | `kOffPinReturn0` |
| `ReadDirectoryChangesW` | REAL | `kOffPinReturn0` |
| `ReadFile` | REAL | `kOffReadFile` |
| `ReadProcessMemory` | REAL | `kOffPinReturn0` |
| `RegisterApplicationRestart` | REAL | `kOffPinReturn0` |
| `ReleaseMutex` | REAL | `kOffReleaseMutex` |
| `ReleaseSemaphore` | REAL | `kOffReleaseSemaphore` |
| `ReleaseSRWLockExclusive` | REAL | `kOffSrwReleaseExcl` |
| `ReleaseSRWLockShared` | REAL | `kOffSrwReleaseExcl` |
| `RemoveDirectoryW` | REAL | `kOffPinReturn1` |
| `RemoveDllDirectory` | REAL | `kOffPinReturn1` |
| `RemoveVectoredExceptionHandler` | REAL | `kOffPinReturn0` |
| `ResetEvent` | REAL | `kOffResetEventReal` |
| `ResumeThread` | REAL | `kOffPinReturn0` |
| `RtlCaptureContext` | REAL | `kOffSehNoUnwind` |
| `RtlCaptureStackBackTrace` | REAL | `kOffSehNoUnwind` |
| `RtlDecodePointer` | REAL | `kOffDecodePointer` |
| `RtlEncodePointer` | REAL | `kOffDecodePointer` |
| `RtlLookupFunctionEntry` | REAL | `kOffSehNoUnwind` |
| `RtlPcToFileHeader` | REAL | `kOffPcToFileHeaderNull` |
| `RtlVirtualUnwind` | REAL | `kOffSehNoUnwind` |
| `SetConsoleActiveScreenBuffer` | REAL | `kOffPinReturn1` |
| `SetConsoleCP` | REAL | `kOffPinReturn1` |
| `SetConsoleCtrlHandler` | REAL | `kOffPinReturn1` |
| `SetConsoleCursorPosition` | REAL | `kOffPinReturn1` |
| `SetConsoleMode` | REAL | `kOffPinReturn1` |
| `SetConsoleOutputCP` | REAL | `kOffPinReturn1` |
| `SetConsoleScreenBufferSize` | REAL | `kOffPinReturn1` |
| `SetConsoleTextAttribute` | REAL | `kOffPinReturn1` |
| `SetCurrentDirectoryA` | REAL | `kOffPinReturn1` |
| `SetCurrentDirectoryW` | REAL | `kOffPinReturn1` |
| `SetDefaultDllDirectories` | REAL | `kOffPinReturn1` |
| `SetEndOfFile` | REAL | `kOffPinReturn1` |
| `SetEnvironmentVariableA` | REAL | `kOffPinReturn1` |
| `SetEnvironmentVariableW` | REAL | `kOffPinReturn1` |
| `SetErrorMode` | REAL | `kOffPinReturn0` |
| `SetEvent` | REAL | `kOffSetEventReal` |
| `SetFileAttributesA` | REAL | `kOffPinReturn1` |
| `SetFileAttributesW` | REAL | `kOffPinReturn1` |
| `SetFilePointer` | REAL | `kOffPinReturn0` |
| `SetFilePointerEx` | REAL | `kOffSetFilePtrEx` |
| `SetFileTime` | REAL | `kOffPinReturn1` |
| `SetHandleInformation` | REAL | `kOffPinReturn1` |
| `SetPriorityClass` | REAL | `kOffPinReturn1` |
| `SetProcessAffinityMask` | REAL | `kOffPinReturn1` |
| `SetSearchPathMode` | REAL | `kOffPinReturn1` |
| `SetStdHandle` | REAL | `kOffPinReturn1` |
| `SetSystemTime` | REAL | `kOffPinReturn1` |
| `SetThreadAffinityMask` | REAL | `kOffPinReturn1` |
| `SetThreadErrorMode` | REAL | `kOffPinReturn1` |
| `SetThreadIdealProcessor` | REAL | `kOffPinReturn0` |
| `SetThreadLocale` | REAL | `kOffPinReturn1` |
| `SetThreadPriority` | REAL | `kOffPinReturn1` |
| `SetThreadStackGuarantee` | REAL | `kOffPinReturn0` |
| `SetUnhandledExceptionFilter` | REAL | `kOffSetUnhandledFilter` |
| `SetWaitableTimer` | REAL | `kOffPinReturn0` |
| `SetWaitableTimerEx` | REAL | `kOffPinReturn0` |
| `SizeofResource` | REAL | `kOffPinReturn0` |
| `Sleep` | REAL | `kOffSleep` |
| `SleepConditionVariableCS` | REAL | `kOffPinReturn1` |
| `SleepConditionVariableSRW` | REAL | `kOffPinReturn1` |
| `SleepEx` | REAL | `kOffSleep` |
| `SwitchToThread` | REAL | `kOffSwitchToThread` |
| `SystemTimeToFileTime` | REAL | `kOffSystemTimeToFileTime` |
| `TerminateProcess` | REAL | `kOffTerminateProcess` |
| `TryAcquireSRWLockExclusive` | REAL | `kOffSrwTryAcquireExcl` |
| `TryAcquireSRWLockShared` | REAL | `kOffSrwTryAcquireExcl` |
| `TryEnterCriticalSection` | REAL | `kOffTryEnterCritSecReal` |
| `UnhandledExceptionFilter` | REAL | `kOffUnhandledFilter` |
| `UnlockFile` | REAL | `kOffPinReturn1` |
| `UnlockFileEx` | REAL | `kOffPinReturn1` |
| `UnmapViewOfFile` | REAL | `kOffPinReturn1` |
| `UnregisterApplicationRestart` | REAL | `kOffPinReturn0` |
| `VerifyVersionInfoA` | REAL | `kOffPinReturn1` |
| `VerifyVersionInfoW` | REAL | `kOffPinReturn1` |
| `VerSetConditionMask` | REAL | `kOffPinReturn0` |
| `VirtualAlloc` | REAL | `kOffVirtualAlloc` |
| `VirtualAllocEx` | REAL | `kOffVirtualAlloc` |
| `VirtualFree` | REAL | `kOffVirtualFree` |
| `VirtualFreeEx` | REAL | `kOffVirtualFree` |
| `VirtualLock` | REAL | `kOffPinReturn1` |
| `VirtualProtect` | REAL | `kOffVirtualProtect` |
| `VirtualProtectEx` | REAL | `kOffVirtualProtect` |
| `VirtualQuery` | REAL | `kOffPinReturn0` |
| `VirtualQueryEx` | REAL | `kOffPinReturn0` |
| `VirtualUnlock` | REAL | `kOffPinReturn1` |
| `WaitForInputIdle` | REAL | `kOffPinReturn0` |
| `WaitForMultipleObjects` | REAL | `kOffWaitForMultipleObjects` |
| `WaitForMultipleObjectsEx` | REAL | `kOffWaitForMultipleObjects` |
| `WaitForSingleObject` | REAL | `kOffWaitForObj4` |
| `WaitForSingleObjectEx` | REAL | `kOffWaitForObj4` |
| `WaitNamedPipeA` | REAL | `kOffPinReturn0` |
| `WaitNamedPipeW` | REAL | `kOffPinReturn0` |
| `WakeAllConditionVariable` | REAL | `kOffPinVoidNop` |
| `WakeConditionVariable` | REAL | `kOffPinVoidNop` |
| `WideCharToMultiByte` | REAL | `kOffWCtoMB` |
| `WriteConsoleA` | REAL | `kOffWriteFile` |
| `WriteConsoleW` | REAL | `kOffWriteConsoleW` |
| `WriteFile` | REAL | `kOffWriteFile` |
| `WriteProcessMemory` | REAL | `kOffPinReturn0` |
<!-- AUTO:thunks-by-dll END -->

### kernelbase.dll  (~17 LOC, single export)

Tiny shim — its real exports either forward to kernel32 (via the
linker) or expose primitives the OS uses internally. Not the
focus of any current slice.

### advapi32.dll  (~1 650 LOC, ~150 exports)

`GetFileSecurityW` and `SetFileSecurityW` return FALSE with `ERROR_NOT_SUPPORTED`.
The getter clears the optional required length. `IsTextUnicode` checks the
requested UTF-16LE BOM and zero-high-byte heuristics, sampling at most 64 pairs.

> **Status:** real registry, real ACL bookkeeping, real services
> facade. Auth crypto / LSA are stubs.

**Real implementations:**
- Registry (Reg*): `RegOpenKeyExA/W`, `RegOpenKeyExA`,
  `RegCloseKey`, `RegQueryValueExA/W`, `RegSetValueExA/W`,
  `RegEnumKeyExA/W`, `RegEnumValueA/W`, `RegQueryInfoKeyA/W`,
  `RegCreateKeyExA/W`, `RegDeleteKeyW`, `RegDeleteValueW`,
  `RegFlushKey`, `RegSaveKeyW`, `RegLoadKeyW`
- `RegGetValueW` — open + query + `RRF_RT_*` type check in one
  call, and it delivers the three guarantees `RegQueryValueExW`
  does not: an empty `lpSubKey` queries the key itself, returned
  `REG_SZ` / `REG_EXPAND_SZ` / `REG_MULTI_SZ` data is always
  null-terminated even when the stored bytes are not, and
  `*pcbData` reports the terminated length.  `RRF_ZEROONFAILURE`
  is honoured on a type mismatch.
- `RegDeleteTreeW` — depth-first: enumerates and deletes every
  subkey before its parent (the kernel refuses to delete a key that
  still has subkeys), then the named key, whose values go with it;
  with no subkey it empties `hKey` (subkeys and values) and keeps it.
  A built-in (static) descendant cannot be deleted and stops the walk
  with `ERROR_ACCESS_DENIED`. `RegDeleteKeyA/W` report every failure:
  built-in key or key with subkeys → `ERROR_ACCESS_DENIED`, absent →
  `ERROR_FILE_NOT_FOUND`; a handle whose key was deleted gets
  `ERROR_KEY_DELETED`, and `RegFlushKey` (advapi32.dll and the WoW64
  advapi32_32.dll; the old always-`ERROR_SUCCESS` x64 thunk row is
  gone) / `NtFlushKey` return `ERROR_REGISTRY_IO_FAILED` /
  `STATUS_REGISTRY_IO_FAILED` when the hive write fails and
  `ERROR_ACCESS_DENIED` / `STATUS_ACCESS_DENIED` to a caller without
  `kCapFsWrite`.
- Token / SID basics: `OpenProcessToken`,
  `GetTokenInformation` (**TokenUser only** — returns a real
  `TOKEN_USER` whose `Sid` points at a well-formed
  `S-1-5-21-1-1-1-1000`; every other class is STUB, see below),
  `OpenThreadToken` (FALSE + `ERROR_NO_TOKEN` — DuetOS never
  impersonates, which is the correct Win32 answer and puts callers
  on their `OpenProcessToken` fallback), `IsValidSid`, `EqualSid`,
  `AllocateAndInitializeSid`, `FreeSid`, `GetLengthSid`,
  `GetSidLengthRequired`, `GetSidIdentifierAuthority`,
  `GetSidSubAuthority`, `GetSidSubAuthorityCount`, `CopySid`
- `CreateWellKnownSid` — a well-known SID is a constant defined by
  the spec, not a fact about the machine, so the 20-entry table
  emits byte-for-byte the SIDs Windows emits (`S-1-1-0`,
  `S-1-5-18`, `S-1-5-32-544`, …). GAP: the domain-relative types
  (`>= WinAccountAdministratorSid`) are refused — DuetOS is not
  domain-joined.
- `LookupAccountSidW` / `LookupAccountNameW` — resolve the single
  local user and every well-known SID both directions, with the
  canonical `NT AUTHORITY` / `BUILTIN` domain names and
  `SID_NAME_USE`. Anything else is `ERROR_NONE_MAPPED`, the
  correct answer for a SID this machine does not know.
- Security-descriptor field accessors:
  `SetSecurityDescriptorDacl`, `GetSecurityDescriptorDacl`,
  `SetSecurityDescriptorOwner`, `GetAce`. The stores, loads and
  `SE_DACL_PRESENT` / `SE_*_DEFAULTED` control bits are exact and
  round-trip; `GetAce` walks real ACE headers by `AceSize`.
  **They store, and nothing enforces** — see the security note
  below.
- ETW / WMI trace provider surface: `RegisterTraceGuidsW`,
  `UnregisterTraceGuids`, `GetTraceEnableLevel`,
  `GetTraceEnableFlags`, `GetTraceLoggerHandle`, `TraceMessage`,
  `EventSetInformation`. DuetOS has no trace session
  infrastructure, and "no session enabled" is a state these APIs
  are *specified* for: register succeeds with a zero registration
  handle, enable level and flags are 0, and providers therefore
  take exactly the code path they take on a Windows box with no
  session running. GAP: nothing can ever enable a provider here.
  The one thing this must never do is claim a session IS enabled.

> **Security note — why the descriptor/ACL block cannot be a
> privilege-escalation path.** None of it is an access-control
> decision. DuetOS authority is kernel-owned (durable capabilities
> plus unexpired broker leases, masked by a monotonic grant
> ceiling, evaluated inside the kernel), and the kernel never reads
> a userland `SECURITY_DESCRIPTOR`. A descriptor built here is
> inert caller-owned memory, so a PE cannot widen its own authority
> by writing a permissive DACL nor narrow anyone else's by writing
> a restrictive one — which is what makes the permissive fallbacks
> safe. The corollary is the rule: **if a future slice makes the
> kernel consult one of these structures, these functions stop
> being facades and the parsing has to become real first.**
- Event log facade: `RegisterEventSourceA/W`,
  `DeregisterEventSource`, `ReportEventA/W` —
  collect in serial log, no real EVTX.
- Service control:
  `OpenSCManagerA/W`, `CloseServiceHandle`,
  `OpenServiceA/W`, `QueryServiceStatus{,Ex}`,
  `EnumServicesStatusA/W`,
  `StartServiceA/W`, `ControlService` —
  read against the in-kernel service registry; writes log but
  don't actually start services.
- BCrypt-equivalents: `CryptAcquireContextA/W`,
  `CryptGenRandom`, `SystemFunction036` (`RtlGenRandom`) — fill from
  the kernel CSPRNG (`SYS_RANDOM_BYTES`, 212) in chunks of at most
  1 MiB; a short fill fails (`NTE_FAIL`) instead of degrading to a
  tick-seeded counter. ntdll `RtlGenRandom` uses the same path.
- CryptoAPI hashes: `CryptCreateHash`, `CryptHashData`,
  `CryptGetHashParam`, `CryptDuplicateHash`, `CryptDestroyHash` — REAL in
  **both** the 64-bit `advapi32.dll` and the i386 `advapi32_32.dll` for
  `CALG_MD5`, `CALG_SHA1`, `CALG_SHA_256`: one object core
  (`userland/libs/common/duet_capi_hash.h`) over the MD5/SHA-1/SHA-256
  cores shared with bcrypt (`duet_hash.h`; RFC 1321 / FIPS 180 vectors).
  `HP_HASHVAL` (first read fixes the digest, then `CryptHashData` fails
  `NTE_BAD_HASH_STATE`), `HP_HASHSIZE`, `HP_ALGID`; short buffers fail
  `ERROR_MORE_DATA`. Any other ALG_ID (incl. keyed MAC/HMAC) fails
  `NTE_BAD_ALGID`; a provider other than CryptAcquireContext's handle fails
  `ERROR_INVALID_HANDLE`. Handles carry a slot generation and destroy is a
  CAS on (generation, phase), so concurrent destroys free a slot once.
  Every operation pins its slot; destroy makes the handle fail at once and
  the last pin's release wipes and frees the slot, so a late
  `CryptHashData` racing destroy + re-create never touches the new object.
  `CryptAcquireContextA/W` return the one in-process CSP handle in both
  bitnesses (the i386 DLL used to fail them). `CryptReleaseContext`
  validates the handle (`ERROR_INVALID_HANDLE`) and flags
  (`NTE_BAD_FLAGS`) but keeps no per-acquire count (GAP); no export issues
  key objects, so `CryptDestroyKey` fails `NTE_BAD_KEY` in both bitnesses.

**STUB / GAP:**
- LSA: `LsaOpenPolicy`, `LsaQueryInformationPolicy`,
  `LsaLookupSids`, `LsaLookupNames` — all STUB
- Security: the DLL's `AccessCheck` walks the DACL with the shared
  engine (`duet_security_acl.h`) against a fixed non-elevated token
  (GAP: not the live CapSet); the DLL exports no `PrivilegeCheck`. The
  kernel thunk-table entries for `AccessCheck` and
  `CheckTokenMembership` (`kOffPinReturn1`, table below) still return
  TRUE without writing the out-parameters — STUB. kCap* gating in the
  kernel stays the real check.
- Crypto containers: CryptoAPI keys and signing (`CryptGetUserKey`,
  `CryptSignHashW`, `CryptSetHashParam`; i386 also `CryptDecrypt`,
  `CryptExportKey`, `CryptEnumProvidersW`, `CryptGetProvParam`) — STUB,
  fail with `ERROR_NOT_SUPPORTED`; hashes beyond MD5/SHA-1/SHA-256 fail
  `NTE_BAD_ALGID`
- Eventing: `EvtOpenLog`, `EvtNext`, etc. — STUB
- WMI client: every Wmi* call — STUB
- `GetTokenInformation` for **every class except TokenUser** —
  STUB (fail-closed). Groups, privileges, integrity level and
  elevation state are kernel-owned in DuetOS and have no Win32-token
  projection; unhandled classes now fail closed with `FALSE` and
  `ERROR_NOT_SUPPORTED` (`*used = 0`) instead of returning zeroes
  with `TRUE`.
- `SetTokenInformation` — STUB (fail-closed). Returns `FALSE` +
  `ERROR_NOT_SUPPORTED`; process authority is immutable through the
  Win32 facade.
- `ConvertStringSecurityDescriptorToSecurityDescriptorW` — STUB
  (fail-closed). Returns `FALSE` + `ERROR_NOT_SUPPORTED` with
  `*SecurityDescriptor = NULL` (invalid parameters/revision return
  `ERROR_INVALID_PARAMETER`) instead of allocating an empty NULL-DACL
  `SECURITY_DESCRIPTOR`.
- `SetEntriesInAclW` — STUB. Returns `ERROR_NOT_SUPPORTED` and a
  NULL ACL. Deliberately the loud answer: a caller that checks the
  return value learns its ACL was not built, rather than attaching
  an empty ACL it believes carries its entries.
- `RegNotifyChangeKeyValue` — REAL. Wired to `SYS_REGISTRY`
  `kOpNotifyChangeKey` (`12`), supporting both asynchronous `KEvent`
  signalling (`fAsynchronous = TRUE`) and synchronous waiting
  (`fAsynchronous = FALSE`), `bWatchSubtree`, and
  `REG_NOTIFY_CHANGE_NAME` / `ATTRIBUTES` / `LAST_SET` / `SECURITY`
  filters; pending watches are cancelled and signalled on key close or
  process exit (`tests/host/test_win32_wave6.cpp`).

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=advapi32.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`advapi32.dll`** — 50 imports thunked: 50 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `AccessCheck` | REAL | `kOffPinReturn1` |
| `AdjustTokenPrivileges` | REAL | `kOffPinReturn1` |
| `AdjustTokenPrivileges` | REAL | `kOffPinReturn1` |
| `CheckTokenMembership` | REAL | `kOffPinReturn1` |
| `CryptAcquireContextA` | REAL | `kOffPinReturn0` |
| `CryptCreateHash` | REAL | `kOffPinReturn0` |
| `CryptDestroyHash` | REAL | `kOffPinReturn1` |
| `CryptGetHashParam` | REAL | `kOffPinReturn0` |
| `CryptHashData` | REAL | `kOffPinReturn0` |
| `CryptReleaseContext` | REAL | `kOffPinReturn1` |
| `EventActivityIdControl` | REAL | `kOffPinReturn0` |
| `EventEnabled` | REAL | `kOffPinReturn0` |
| `EventRegister` | REAL | `kOffPinReturn0` |
| `EventUnregister` | REAL | `kOffPinReturn0` |
| `EventWrite` | REAL | `kOffPinReturn0` |
| `EventWriteTransfer` | REAL | `kOffPinReturn0` |
| `GetSecurityInfo` | REAL | `kOffPinReturn0` |
| `GetUserNameA` | REAL | `kOffGetUserNameW` |
| `GetUserNameW` | REAL | `kOffGetUserNameW` |
| `LookupPrivilegeValueA` | REAL | `kOffLookupPrivVal` |
| `LookupPrivilegeValueA` | REAL | `kOffLookupPrivVal` |
| `LookupPrivilegeValueW` | REAL | `kOffLookupPrivVal` |
| `LookupPrivilegeValueW` | REAL | `kOffLookupPrivVal` |
| `OpenProcessToken` | REAL | `kOffOpenProcessToken` |
| `OpenProcessToken` | REAL | `kOffOpenProcessToken` |
| `OpenServiceA` | REAL | `kOffPinReturn0` |
| `OpenServiceW` | REAL | `kOffPinReturn0` |
| `RegCloseKey` | REAL | `kOffPinReturn0` |
| `RegCreateKeyExW` | REAL | `kOffPinReturn0` |
| `RegCreateKeyW` | REAL | `kOffPinReturn0` |
| `RegDeleteKeyW` | REAL | `kOffPinReturn0` |
| `RegDeleteValueW` | REAL | `kOffPinReturn0` |
| `RegEnumKeyExW` | REAL | `kOffReturnTwo` |
| `RegEnumKeyW` | REAL | `kOffReturnTwo` |
| `RegEnumValueW` | REAL | `kOffReturnTwo` |
| `RegOpenKeyA` | REAL | `kOffReturnTwo` |
| `RegOpenKeyExA` | REAL | `kOffReturnTwo` |
| `RegOpenKeyExW` | REAL | `kOffReturnTwo` |
| `RegOpenKeyW` | REAL | `kOffReturnTwo` |
| `RegQueryValueA` | REAL | `kOffReturnTwo` |
| `RegQueryValueExA` | REAL | `kOffReturnTwo` |
| `RegQueryValueExW` | REAL | `kOffReturnTwo` |
| `RegQueryValueW` | REAL | `kOffReturnTwo` |
| `RegSetValueExW` | REAL | `kOffPinReturn0` |
| `RegSetValueW` | REAL | `kOffPinReturn0` |
| `SaferCloseLevel` | REAL | `kOffPinReturn1` |
| `SaferComputeTokenFromLevel` | REAL | `kOffPinReturn0` |
| `SaferCreateLevel` | REAL | `kOffPinReturn0` |
| `SetSecurityInfo` | REAL | `kOffPinReturn0` |
| `SystemFunction036` | REAL | `kOffPinReturn1` |
<!-- AUTO:thunks-by-dll END -->

### msvcrt.dll  (~860 LOC, ~150 exports)

`_iob` is writable PE data with three 48-byte entries for stdin, stdout and
stderr. `__iob_func` returns the first entry. The DLL implements `__getmainargs`
and `__wgetmainargs` using the narrow and wide proc-env pointer chains.
Both CRTs implement `strftime` through the freestanding `duet_strftime_format`
in `userland/libs/common/crt_strftime.h`.

Additional names in the msvcrt export script (including compatibility entry points) include
`__p___argc`, `__p___argv`, `__p___wargv`, `__p__commode`, `__p__fmode`, `atexit`,
`setvbuf`, `setbuf`, `clearerr`, `_lock_file`, `_unlock_file`, `putc`, `getc`, `fgetc`,
`ungetc`, `fgets`, `fgetpos`, `fsetpos`, `tmpnam`, `tmpfile`, `remove`, `_unlink`,
`_isatty`, `_setmode`, `_open_osfhandle`, `_open`, `_wopen`, `_read`, `_write`, `_close`,
`_lseek`, `_lseeki64`, `_fdopen`, `_filelengthi64`, `_stat64`, `_stat64i32`, `_fstat64`,
`_fstat64i32`, `_beginthread`, `_beginthreadex`, `_endthread`, `_endthreadex`, `_strdup`,
`strnlen`, `wcsnlen`, `strerror`, `perror`, `strcpy_s`, `strcoll`, `_strncoll`,
`_stricoll`, `_strnicoll`, `wcscoll`, `_wcsncoll`, `_wcsicoll`, `_wcsnicoll`,
`setlocale`, `localeconv`, `___lc_codepage_func`, `_time32`, `_time64`, `_localtime64`,
`_mktime64`, `_ctime64`, `_vscwprintf`, `vswprintf_s`, `fwprintf`, `mbrtowc`, `mbrlen`,
`mbsrtowcs`, `wcrtomb`.
`__CxxFrameHandler` forwards to `vcruntime140.__CxxFrameHandler3`.

> **Status:** the C runtime functions PE binaries actually link
> against. Exit / heap / stdio / string / time work; floating
> point and locale are stubbed-or-minimal.

**Real implementations:**
- Lifecycle: `_initterm`, `_initterm_e`,
  `__C_specific_handler` (forwards to ntdll's real walker),
  `_amsg_exit`, `_set_app_type`, `__wgetmainargs`,
  `__set_app_type`, `_cexit`, `exit`, `_exit`
- Heap: `malloc`, `calloc`, `realloc`, `free`,
  `_msize`, `_aligned_malloc`, `_aligned_free`
- String: `strlen`, `strcmp`, `strncmp`, `strcpy`,
  `strncpy`, `strcat`, `strncat`, `strchr`, `strrchr`,
  `strstr`, `strpbrk`, `strspn`, `strcspn`,
  `wcslen`, `wcscmp`, `wcscpy`, `wcsstr`,
  `memcpy`, `memmove`, `memset`, `memcmp`, `memchr`
- Conversion: `atoi`, `atol`, `atof`, `_atoi64`,
  `strtol`, `strtoul`, `wcstol`, `wcstoul`,
  `_itoa`, `_ltoa`, `_ultoa`, `_itow`,
  `sprintf`, `_snprintf`, `_vsnprintf`, `swprintf`
- File: `fopen`, `fclose`, `fread`, `fwrite`,
  `fseek`, `ftell`, `fprintf`, `fputs`, `fgets`
  (delegate to kernel32 file APIs)
- Time: `time`, `clock`, `_strtime`, `_strdate`
- Errno: `_errno`, `errno`, `_get_errno`
- Math wrappers (forwards to ucrtbase math)

**STUB / GAP:**
- Locale: `setlocale`, `localeconv`, the `_l`-suffixed family
  — STUB returning C locale
- Wide-stdio: `_wfopen`, `wprintf`, `fwprintf` — GAP (UTF-16
  flow only — no MBCS conversion)
- Signal: `signal`, `raise` — STUB
- FPU status: `_clearfp`, `_statusfp` (and `_controlfp`) are pinned to
  return 0 (`kOffPinReturn0`), so the sticky INEXACT flag raised by
  `1.0/3.0` is never reported — STUB. The auto-table labels these REAL
  because the classifier counts a named pin as REAL. `fpcontrol_smoke`
  asserts `_clearfp() == 0` (`// STUB:`); it flips when real status is
  reported.
- C++ exception layer — `_CxxThrowException` and the two
  `__CxxFrameHandler` personalities are PE forwarders to
  vcruntime140's real implementations (one engine, reachable from
  either import name); `__cxa_*` is still STUB

**Reading the auto-table below.** Its REAL/NOOP classifier only
flags the four bare generic sinks, so a *named* pin counts as REAL
even when the contract behind it is deliberately partial. For the
x64 CRT rows the honest split is:

- **Real** — `??3@YAXPEAX@Z` (operator delete → `free`),
  `?terminate@@YAXXZ`, `_purecall` (both abort, as on Windows),
  `memcpy_s` / `memmove_s` / `wcscpy_s` (bounded copies with the
  Annex K `errno_t` returns).
- **Real** (2026-07-28) — the C++ / SEH personality surface.
  `msvcrt.dll` publishes `__CxxFrameHandler3` /
  `__CxxFrameHandler4` / `_CxxThrowException` as PE forwarders to
  `vcruntime140` and `__C_specific_handler` as one to `ntdll`, so a
  PE that links its EH surface against msvcrt reaches the same
  engine as one that links vcruntime140 or ntdll directly. They
  previously returned `ExceptionContinueSearch` (silently: the
  handler claims "not my frame" and the exception walks past every
  catch block) or terminated.
- **STUB** — the `exception` constructors leave the object
  uninitialised and `?what@` always reports `""`. `_lock` /
  `_unlock` provide no mutual exclusion, so concurrent CRT calls
  race.
- **GAP** — `_wcsicmp` / `_wcsnicmp` are ordinal (no case folding,
  and `_wcsnicmp` ignores its length); `_amsg_exit` exits without
  the CRT diagnostic; `_ismbblead` always answers "not a lead
  byte", correct for every single-byte code page we expose.

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=msvcrt.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`msvcrt.dll`** — 66 imports thunked: 66 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `??1type_info@@UEAA@XZ` | REAL | `kOffReturnThis` |
| `??3@YAXPEAX@Z` | REAL | `kOffFree` |
| `?terminate@@YAXXZ` | REAL | `kOffTerminate` |
| `___mb_cur_max_func` | REAL | `kOffPinReturn1` |
| `__dllonexit` | REAL | `kOffPinReturn0` |
| `__getmainargs` | REAL | `kOffGetMainArgs` |
| `__mb_cur_max_func` | REAL | `kOffPinReturn1` |
| `__p___argc` | REAL | `kOffPArgc` |
| `__p___argv` | REAL | `kOffPArgv` |
| `__p___wargv` | REAL | `kOffPWargv` |
| `__p__commode` | REAL | `kOffPCommode` |
| `__p__environ` | REAL | `kOffPErrno` |
| `__p__fmode` | REAL | `kOffPErrno` |
| `__p__wenviron` | REAL | `kOffPWenviron` |
| `__set_app_type` | REAL | `kOffPinReturn0` |
| `__setusermatherr` | REAL | `kOffSetUsermatherr` |
| `_amsg_exit` | REAL | `kOffTerminate` |
| `_c_exit` | REAL | `kOffPinReturn0` |
| `_callnewh` | REAL | `kOffCallnewhNoop` |
| `_cexit` | REAL | `kOffPinReturn0` |
| `_clearfp` | REAL | `kOffPinReturn0` |
| `_controlfp` | REAL | `kOffPinReturn0` |
| `_CxxThrowException` | REAL | `kOffTerminate` |
| `_errno` | REAL | `kOffPErrno` |
| `_exit` | REAL | `kOffExitProcess` |
| `_get_initial_environment` | REAL | `kOffGetInitialEnv` |
| `_get_initial_wide_environment` | REAL | `kOffGetInitialWideEnv` |
| `_initterm` | REAL | `kOffInitterm` |
| `_initterm_e` | REAL | `kOffInittermE` |
| `_ismbblead` | REAL | `kOffPinReturn0` |
| `_msize` | REAL | `kOffPinReturn0` |
| `_onexit` | REAL | `kOffPinReturn0` |
| `_purecall` | REAL | `kOffTerminate` |
| `_set_invalid_parameter_handler` | REAL | `kOffPinReturn0` |
| `_statusfp` | REAL | `kOffPinReturn0` |
| `_stricmp` | REAL | `kOffStricmp` |
| `_strnicmp` | REAL | `kOffStrnicmp` |
| `_wcsicmp` | REAL | `kOffWcsicmp` |
| `_wcsnicmp` | REAL | `kOffWcsnicmp` |
| `_XcptFilter` | REAL | `kOffPinReturn0` |
| `abort` | REAL | `kOffTerminate` |
| `atoi` | REAL | `kOffPinReturn0` |
| `atol` | REAL | `kOffPinReturn0` |
| `calloc` | REAL | `kOffCalloc` |
| `exit` | REAL | `kOffExitProcess` |
| `fflush` | REAL | `kOffPinReturn0` |
| `fgetc` | REAL | `kOffReturnMinus1` |
| `fputc` | REAL | `kOffFputc` |
| `fputs` | REAL | `kOffFputs` |
| `free` | REAL | `kOffFree` |
| `fwrite` | REAL | `kOffFwrite` |
| `getenv` | REAL | `kOffPinReturn0` |
| `malloc` | REAL | `kOffMalloc` |
| `memcpy_s` | REAL | `kOffMemcpyS` |
| `memmove_s` | REAL | `kOffMemcpyS` |
| `putchar` | REAL | `kOffFputc` |
| `puts` | REAL | `kOffFputs` |
| `realloc` | REAL | `kOffRealloc` |
| `strchr` | REAL | `kOffStrchr` |
| `strcmp` | REAL | `kOffStrcmp` |
| `strcpy` | REAL | `kOffStrcpy` |
| `strlen` | REAL | `kOffStrlen` |
| `strtol` | REAL | `kOffPinReturn0` |
| `strtoul` | REAL | `kOffStrtoul` |
| `wcscpy_s` | REAL | `kOffWcscpyS` |
| `wcslen` | REAL | `kOffWcslen` |
<!-- AUTO:thunks-by-dll END -->

### vcruntime140.dll  (~330 LOC)

Stack-frame / SEH unwind primitives for MSVC-built code.
`__CxxFrameHandler3`, `__CxxFrameHandler4`, `_CxxThrowException`,
`__std_terminate`, `memcpy` / `memset` / `memmove` aliases, and
`__chkstk` are REAL; `__C_specific_handler` is a PE forwarder to
ntdll's real scope-table walker (it used to be a second,
always-ContinueSearch body here). The x64 C++ path uses bounded
table-based unwinding and a two-pass target transfer, including
by-value catches, reference catches, and cross-frame destructor
ordering; `__CxxFrameHandler4` decodes compressed FH4 metadata
(`FuncInfo4`, `UWMap4` `DtorWithObj`/`DtorWithPtrToObj`/`RVA`,
`TryBlockMap4`, `HandlerMap4`, `IPtoStateMap4`/`SepIPtoStateMap4`,
continuation-index `TargetIp`, and `isCatch` `dispFrame`) via
`fh4_decode.h` bounded against `pe_unwind_bounds.h`, with
`[cxxeh-dbg]` logging gated off unless `DUETOS_CXXEH_DBG` is defined
(verified by `tests/host/test_vcruntime_fh4.cpp`). Copy-ctor catch
objects and ESTypeList remain explicit gaps.

**Rethrow (`throw;`) does not work** — the process dies on the
unhandled path. The compiler emits it as
`_CxxThrowException(NULL, NULL)`, leaving the runtime to supply both
the in-flight object and the resume point. Recording the object is
straightforward; the blocking half is that the re-raise's frame walk
arrives back at the *same* function, whose `ControlPc` is still
inside the inner `try`, so the search re-selects the catch it just
left. MSVC resolves this from the tryblock the catch funclet belongs
to, which has to be threaded through the dispatch rather than
recovered from the PC. Verified 2026-07-28 by building the case:
the re-raise faults with an `ACCESS_VIOLATION` at an address inside
`.pdata` — a handler target decoded from a FuncInfo the funclet's
`ControlPc` does not describe.

The DLLs carrying the engine (`vcruntime140`, `ntdll`, `kernel32`)
are compiled **with** unwind tables. Without `.pdata` a function
with a prologue is treated as a leaf by the unwinder (`RIP=[RSP]`,
`RSP+=8`), so any exception raised while inside the engine — a
rethrow, a throw from a destructor during unwind, a fault inside an
`__except` filter — desynchronizes the walk. `cxx_call_funclet` is
hand-written assembly for the same reason: it establishes `rbp` as a
described frame register so the unwinder can recover `RSP` across
its stack realignment.

`/GS` stack-cookie facade (T9-02 v0): `__security_cookie`
holds the documented MSVC default (`0x00002B992DDFA232`),
`__security_init_cookie` is a no-op (no entropy source wired
in), `__security_check_cookie` aborts on mismatch,
`__report_gsfailure` / `__report_rangefailure` aborts.
Per-image cookie randomisation needs the PE loader to read
`IMAGE_LOAD_CONFIG_DIRECTORY.SecurityCookie` and stamp a
fresh value at load time.

CFG / XFG facade (T9-03): `_guard_check_icall` /
`_guard_xfg_check_icall` are no-op; `_guard_dispatch_icall`
/ `_guard_xfg_dispatch_icall` live in
`userland/libs/vcruntime140/guard_icall.S` — both are `jmpq
*%rax` (trust-the-target). Bitmap enforcement is GAP — see
the roadmap note. // GAP: per-image CFG/XFG bitmap walk —
lands with the image-load-config slice.

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=vcruntime140.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`vcruntime140.dll`** — 23 imports thunked: 23 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `__chkstk` | REAL | `kOffChkStk` |
| `__CxxFrameHandler3` | REAL | `kOffTerminate` |
| `__std_exception_copy` | REAL | `kOffPinReturn0` |
| `__std_exception_destroy` | REAL | `kOffPinReturn0` |
| `__std_terminate` | REAL | `kOffTerminate` |
| `__vcrt_InitializeCriticalSectionEx` | REAL | `kOffInitCritSec` |
| `_CxxThrowException` | REAL | `kOffTerminate` |
| `_InterlockedCompareExchange` | REAL | `kOffInterlockedCmpXchg` |
| `_InterlockedCompareExchange64` | REAL | `kOffInterlockedCmpXchg64` |
| `_InterlockedDecrement` | REAL | `kOffInterlockedDec` |
| `_InterlockedDecrement64` | REAL | `kOffInterlockedDec64` |
| `_InterlockedExchange` | REAL | `kOffInterlockedExchg` |
| `_InterlockedExchange64` | REAL | `kOffInterlockedExchg64` |
| `_InterlockedExchangeAdd` | REAL | `kOffInterlockedExchgAdd` |
| `_InterlockedExchangeAdd64` | REAL | `kOffInterlockedExchgAdd64` |
| `_InterlockedIncrement` | REAL | `kOffInterlockedInc` |
| `_InterlockedIncrement64` | REAL | `kOffInterlockedInc64` |
| `_purecall` | REAL | `kOffTerminate` |
| `_purecall` | REAL | `kOffTerminate` |
| `memchr` | REAL | `kOffPinReturn0` |
| `memcpy` | REAL | `kOffMemmove` |
| `memmove` | REAL | `kOffMemmove` |
| `memset` | REAL | `kOffMemset` |
<!-- AUTO:thunks-by-dll END -->

### msvcp140.dll  (~3,400 LOC across `msvcp140.c` + `msvcp140_throw.c`)

The C++ standard-library runtime. Template-heavy STL code (containers,
algorithms, `std::string` members) runs inline in the PE; this DLL carries the
out-of-line runtime those headers import.

- **REAL: C++ exception throw path (`msvcp140_throw.c`).** `std::_Xbad_alloc`,
  `_Xbad_function_call`, `_Xlength_error`, `_Xout_of_range`,
  `_Xinvalid_argument`, `_Xoverflow_error`, `_Xruntime_error` and
  `_Xregex_error` raise real C++ exceptions through
  `vcruntime140!_CxxThrowException`. The MSVC EH metadata (ThrowInfo,
  CatchableTypes, TypeDescriptors named `.?AVout_of_range@std@@` etc., RTTI
  locators behind each vftable) is built in the DLL, so a PE's
  `catch (const std::out_of_range&)` / `catch (const std::exception&)` /
  `catch (std::exception e)` / `catch (...)` match and `what()` returns the
  message. Pinned by `msvcp_pe` (spawned as `ring3-msvcp-pe` in the
  `pe-winapi` smoke profile, which greps every `[msvcp] x-*: PASS` line and
  `[msvcp] RESULT PASS`).
- **REAL: `std::exception_ptr` (`__ExceptionPtr*`).** Create / Destroy / Copy /
  Assign / Compare / Swap / ToBool / CurrentException / CopyException /
  Rethrow over a reference-counted control block that owns a copy of the
  in-flight record and thrown object; a pointer can be rethrown repeatedly.
  Heap exhaustion while capturing returns an immortal pre-built
  `std::bad_alloc` `exception_ptr`. GAP: a foreign (SEH) exception_ptr and an
  object over 1 KiB terminate on rethrow.
- **REAL: `std::_Lockit`.** One recursive mutex per lock kind (`_LOCK_LOCALE`
  ... spare slots) over `_Mtx_*`; both constructors, the destructor and the
  static `_Lockit_ctor/_dtor(int)` pair.
- **REAL: C threads layer.** `_Mtx_*`, `_Cnd_*`, `_Thrd_*`, `xtime_get`,
  `_Query_perf_*`, over `SYS_WAIT_ON_ADDRESS` / `SYS_WAKE_BY_ADDRESS` /
  `SYS_THREAD_CREATE` / `SYS_SLEEP_MS`. Waits really block (the expected value
  is passed by value; it was a pointer before, which made every wait return at
  once). `_Mtx_*` is a three-state futex word; a `_Mtx_timedlock` waiter that
  leaves on timeout re-marks it contended first, so a fast-path locker's unlock
  still wakes the remaining sleepers. The kernel wakes every waiter on an
  address, which hides that hand-off, so the proof is the host test
  `test_b1m_msvcp140_mtx_timedlock` over a strict single-wake futex model;
  `msvcp_pe` smokes the same path on DuetOS.
  `_Thrd_hardware_concurrency` reports 1, matching `GetSystemInfo`.
  STUB: `_Cnd_register_at_thread_exit` / `_Cnd_unregister_at_thread_exit` /
  `_Cnd_do_broadcast_at_thread_exit` (`std::notify_all_at_thread_exit`) need a
  per-thread exit hook user DLLs do not have.
- **REAL: narrow iostreams.** `std::cout`, `std::cerr`, `std::clog` write fd 1
  through `SYS_WRITE`; `std::cin` reads the kernel stdin ring through
  `SYS_STDIN_READ`. Extraction follows MSVC `num_get`: no digit stores 0 and
  sets failbit, integer extraction honours `ios_base::basefield` (`dec`, `oct`,
  `hex` with optional `0x`/`0X`, and `basefield == 0` auto-detect for `0x`/`0`/decimal)
  and clamps overflow to the type limit with failbit, floating-point extraction
  handles `e`/`E` exponents with `+/-HUGE_VAL` on overflow and `0.0` on underflow
  (both setting failbit), and a null destination fails the stream. Inserters for
  `int` / `unsigned` / `long long` / `unsigned long long` / `float` / `double`,
  extractors for the same plus `ios_base` manipulators, `ios_base::flags` /
  `setf` / `unsetf`, `put` / `write` / `read` / `peek`, `setw` (`setprecision` is
  stored but has no effect on output). The base `streambuf` virtuals the DLL calls
  answer as the STL base class does (eof from `overflow` / `underflow` / `pbackfail`,
  `pos_type(-1)` from `seekoff` / `seekpos`). GAP: no locale digit grouping, no
  `wcin`, no `std::getline` instantiation, `cerr` is not a separate stream (it
  shares stdout), `cout` does not honour `std::hex` / `showbase` and the other
  format flags, and `double` prints as fixed point with up to four decimals (not
  `%g`); NaN prints `nan`, an infinity or any finite value of magnitude >= 2^64
  prints `inf` / `-inf`, and a negative value that rounds to zero (including
  `-0.0`) prints `-0`.
- **REAL: `std::random_device`** (`?_Random_device@std@@YAIXZ`): 4 bytes from
  the kernel CSPRNG (`SYS_RANDOM_BYTES`); when the kernel cannot supply them it
  throws `std::runtime_error` through `_Xruntime_error` instead of returning a
  predictable value.
- **STUB: locale.** `std::locale`, facet `_Getcat` / `_Incref` / `_Decref`,
  `_Locinfo`, `ctype` / `codecvt` / `collate` / `numpunct` entry points are
  classic-locale shims (identity conversions, no real facet objects); `_Strcoll`
  / `_Strxfrm` compare bytes. `std::locale("")` and facet lookups beyond the
  classic set do not work.
- **REAL: `std::system_error` and `error_category`.** `generic_category()`,
  `system_category()`, and `iostream_category()` expose MSVC x64's 16-byte
  `error_category` layout (`_Addr` sentinels 3 / 7 / 5 so cross-module
  `operator==` matches header-inline categories), valid RTTI
  `CompleteObjectLocator` headers behind each vftable, and the full 6-slot
  vftable (`dtor`, `name`, `message`, `default_error_condition`,
  `equivalent(error_code, int)`, `equivalent(int, error_condition)`).
  `_Syserror_map` (79 POSIX `errc` entries) and `_Winerror_map` (84 Win32/WSA
  to `errc` entries) match MSVC's `syserror.cpp` tables; `_Winerror_message`,
  `__std_system_error_allocate_message` / `__std_system_error_deallocate_message`,
  and `system_category().message()` route through `kernel32!FormatMessageA` /
  `LocalFree` with `__std_get_string_size_without_trailing_whitespace` trimming.
  `_Throw_Cpp_error(code)` and `_Throw_C_error(code)` throw a real 40-byte
  `std::system_error` (`system_error -> _System_error -> runtime_error ->
  exception`) carrying `error_code(errc, generic_category())` and MSVC's
  composed `"<msg>: <category message>"` `what()`, pinned by
  `test_msvcp140_system_error_w4` and `msvcp_pe`. Remaining GAPs:
  `kernel32!FormatMessageA` currently ships canned US-English text only for
  Win32 codes 0, 2, 3, and 5 (plus a generic fallback) rather than the full
  Windows message table; a by-value catch of a heap-message exception leaks the
  message copy until `vcruntime140`'s `__std_exception_destroy` frees it (it is
  a no-op today); `uncaught_exception(s)` return 0. (`_Xregex_error` now emits
  MSVC v143 / VS 2022 17.13+ per-`error_type` diagnostic messages for codes
  0..14.)

Importing `vcruntime140.dll` (`_CxxThrowException`, `__current_exception`),
`ntdll.dll` (`RtlLookupFunctionEntry`), and `kernel32.dll` (`FormatMessageA`,
`LocalFree`) makes `msvcp140.dll` load those three DLLs as dependencies;
`tools/build/build-msvcp140-dll.sh` generates their import libraries itself.

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=msvcp140.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`msvcp140.dll`** — 18 imports thunked: 18 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@H@Z` | REAL | `kOffReturnThis` |
| `??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@K@Z` | REAL | `kOffReturnThis` |
| `??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@P6AAEAV01@AEAV01@@Z@Z` | REAL | `kOffReturnThis` |
| `?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ` | REAL | `kOffPinVoidNop` |
| `?_Syserror_map@std@@YAPEBDH@Z` | REAL | `kOffPinReturn0` |
| `?_Winerror_map@std@@YAHH@Z` | REAL | `kOffPinReturn0` |
| `?_Winerror_message@std@@YAKKPEADK@Z` | REAL | `kOffPinReturn0` |
| `?_Xbad_alloc@std@@YAXXZ` | REAL | `kOffTerminate` |
| `?_Xlength_error@std@@YAXPEBD@Z` | REAL | `kOffTerminate` |
| `?_Xout_of_range@std@@YAXPEBD@Z` | REAL | `kOffTerminate` |
| `?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ` | REAL | `kOffReturnThis` |
| `?put@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@D@Z` | REAL | `kOffReturnThis` |
| `?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z` | REAL | `kOffPinVoidNop` |
| `?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z` | REAL | `kOffPinReturn0` |
| `?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z` | REAL | `kOffSputn` |
| `?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z` | REAL | `kOffSputn` |
| `?uncaught_exception@std@@YA_NXZ` | REAL | `kOffPinReturn0` |
| `?widen@?$basic_ios@DU?$char_traits@D@std@@@std@@QEBADD@Z` | REAL | `kOffWiden` |
<!-- AUTO:thunks-by-dll END -->

### ucrtbase.dll  (~1 480 LOC, ~250 exports)

The UCRT startup accessors expose narrow and wide argument and environment
pointer chains from proc-env. Its `strftime` shares the formatter used by msvcrt.
The additional names in the UCRT export script include
`putc`, `getc`, `ungetc`, `fgetpos`, `fsetpos`, `clearerr`, `setvbuf`, `setbuf`,
`tmpfile`, `tmpnam`, `tmpnam_s`, `_lock_file`, `_unlock_file`, `strnlen`, `wcsnlen`,
`_strdup`, `strcpy_s`, `_stricoll`, `strcoll`, `_strnicoll`, `_strncoll`, `_wcsicoll`,
`wcscoll`, `_wcsnicoll`, `_wcsncoll`, `strerror`, `perror`, `__p__fmode`, `__p___wargv`,
`__p__environ`, `__p__wenviron`, `_get_initial_wide_environment`,
`_initialize_wide_environment`, `_configure_wide_argv`, `_get_wide_winmain_command_line`,
`_get_narrow_winmain_command_line`, `_execute_onexit_table`, `_get_fmode`,
`_get_osfhandle`, `_fileno`, `_isatty`, `_open`, `_wopen`, `_read`, `_write`, `_lseek`,
`_lseeki64`, `_fdopen`, `_filelengthi64`, `_stat64`, `_stat64i32`, `_fstat64`,
`_fstat64i32`, `remove`, `_unlink`, `_popen`, `localeconv`, `___lc_codepage_func`,
`mbrtowc`, `mbsrtowcs`, `wcrtomb`, `mbrlen`, `_time64`, `_localtime64`, `_mktime64`,
`_ctime64`, `_vscwprintf`, `vswprintf_s`, `fwprintf`.

> **Status:** the modern UCRT split. Heap / stdio / formatting /
> floating-point math implemented; locale / threading deferred.

**Real:** the entire heap (`_malloc_base`, `_free_base`,
`_msize_base`, `_calloc_base`, `_realloc_base`),
the printf/scanf family (vsnprintf with %d %s %x %f basics),
str* / wcs* mirrors of msvcrt, fopen/fread/fwrite/fclose,
math (sqrt, pow, exp, log, sin, cos, tan via Taylor series).

**STUB / GAP:**
- Multi-byte conversion: `mbtowc`, `wctomb` — STUB ASCII passthrough
- Locale-aware printf (`_l` family) — STUB returns same as non-_l
- Threading: `_beginthread`, `_beginthreadex`, `_endthread`,
  `_endthreadex` — REAL via SYS_THREAD_CREATE / SYS_EXIT
  (both flavours route to the same kernel surface; the
  signature difference is purely C-level — kernel doesn't
  care about the start function's return type)
- Atomic helpers — real (forward to compiler intrinsics)

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=ucrtbase.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`ucrtbase.dll`** — 66 imports thunked: 66 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `___mb_cur_max_func` | REAL | `kOffPinReturn1` |
| `__acrt_iob_func` | REAL | `kOffPErrno` |
| `__C_specific_handler` | REAL | `kOffPinReturn1` |
| `__getmainargs` | REAL | `kOffGetMainArgs` |
| `__p___argc` | REAL | `kOffPArgc` |
| `__p___argv` | REAL | `kOffPArgv` |
| `__p___wargv` | REAL | `kOffPWargv` |
| `__p__commode` | REAL | `kOffPCommode` |
| `__p__environ` | REAL | `kOffPErrno` |
| `__p__fmode` | REAL | `kOffPErrno` |
| `__p__wenviron` | REAL | `kOffPWenviron` |
| `__stdio_common_vfprintf` | REAL | `kOffPinReturn0` |
| `__stdio_common_vfwprintf` | REAL | `kOffPinReturn0` |
| `_aligned_free` | REAL | `kOffFree` |
| `_aligned_free` | REAL | `kOffFree` |
| `_aligned_malloc` | REAL | `kOffMalloc` |
| `_aligned_malloc` | REAL | `kOffMalloc` |
| `_callnewh` | REAL | `kOffCallnewhNoop` |
| `_clearfp` | REAL | `kOffPinReturn0` |
| `_errno` | REAL | `kOffPErrno` |
| `_exit` | REAL | `kOffExitProcess` |
| `_fileno` | REAL | `kOffReturnMinus1` |
| `_fseeki64` | REAL | `kOffPinReturn0` |
| `_ftelli64` | REAL | `kOffReturnMinus1` |
| `_get_initial_environment` | REAL | `kOffGetInitialEnv` |
| `_get_initial_wide_environment` | REAL | `kOffGetInitialWideEnv` |
| `_initterm` | REAL | `kOffInitterm` |
| `_initterm_e` | REAL | `kOffInittermE` |
| `_msize` | REAL | `kOffPinReturn0` |
| `_register_thread_local_exe_atexit_callback` | REAL | `kOffRegThreadLocalAtexit` |
| `_seh_filter_exe` | REAL | `kOffSehFilterExe` |
| `_set_invalid_parameter_handler` | REAL | `kOffPinReturn0` |
| `_setmode` | REAL | `kOffPinReturn0` |
| `_statusfp` | REAL | `kOffPinReturn0` |
| `_stricmp` | REAL | `kOffStricmp` |
| `_strnicmp` | REAL | `kOffStrnicmp` |
| `_wcsicmp` | REAL | `kOffWcsicmp` |
| `_wcsnicmp` | REAL | `kOffWcsnicmp` |
| `_wfopen` | REAL | `kOffPinReturn0` |
| `abort` | REAL | `kOffTerminate` |
| `atoi` | REAL | `kOffPinReturn0` |
| `atol` | REAL | `kOffPinReturn0` |
| `calloc` | REAL | `kOffCalloc` |
| `exit` | REAL | `kOffExitProcess` |
| `fflush` | REAL | `kOffPinReturn0` |
| `fgetc` | REAL | `kOffReturnMinus1` |
| `fputc` | REAL | `kOffFputc` |
| `fputs` | REAL | `kOffFputs` |
| `free` | REAL | `kOffFree` |
| `fwrite` | REAL | `kOffFwrite` |
| `getenv` | REAL | `kOffPinReturn0` |
| `malloc` | REAL | `kOffMalloc` |
| `memcpy_s` | REAL | `kOffMemcpyS` |
| `memmove_s` | REAL | `kOffMemcpyS` |
| `putchar` | REAL | `kOffFputc` |
| `puts` | REAL | `kOffFputs` |
| `realloc` | REAL | `kOffRealloc` |
| `strchr` | REAL | `kOffStrchr` |
| `strcmp` | REAL | `kOffStrcmp` |
| `strcpy` | REAL | `kOffStrcpy` |
| `strlen` | REAL | `kOffStrlen` |
| `strtol` | REAL | `kOffPinReturn0` |
| `strtoul` | REAL | `kOffStrtoul` |
| `terminate` | REAL | `kOffTerminate` |
| `wcscpy_s` | REAL | `kOffWcscpyS` |
| `wcslen` | REAL | `kOffWcslen` |
<!-- AUTO:thunks-by-dll END -->

### dbghelp.dll  (~490 LOC, ~30 exports)

> **Status:** symbol-table walker for the boot kernel's own
> symbols. PE-side stack walks return canned data.

**Real:** `SymInitialize`, `SymCleanup`, `SymFromAddr`,
`SymGetLineFromAddr64`, `MiniDumpWriteDump` (writes to
SYS_MINIDUMP), `SymSetOptions`, `SymGetOptions`.

**STUB:** `StackWalk64`, `EnumerateLoadedModules64`, the
WinDbg client API, `SymLoadModuleEx`.

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=dbghelp.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`dbghelp.dll`** — 14 imports thunked: 14 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `MiniDumpWriteDump` | REAL | `kOffPinReturn0` |
| `StackWalk64` | REAL | `kOffPinReturn0` |
| `SymCleanup` | REAL | `kOffPinReturn1` |
| `SymCleanup` | REAL | `kOffPinReturn1` |
| `SymFromAddr` | REAL | `kOffPinReturn0` |
| `SymFromAddr` | REAL | `kOffPinReturn0` |
| `SymFromAddrW` | REAL | `kOffPinReturn0` |
| `SymFunctionTableAccess64` | REAL | `kOffPinReturn0` |
| `SymGetLineFromAddr64` | REAL | `kOffPinReturn0` |
| `SymGetModuleBase64` | REAL | `kOffPinReturn0` |
| `SymInitialize` | REAL | `kOffPinReturn1` |
| `SymInitialize` | REAL | `kOffPinReturn1` |
| `SymInitializeW` | REAL | `kOffPinReturn1` |
| `SymLoadModule64` | REAL | `kOffPinReturn0` |
<!-- AUTO:thunks-by-dll END -->

---

## 2. Windowing / GDI / theming

### user32.dll  (~2 230 LOC, ~140 exports)

> **Status:** core message pump + window lifecycle work; menus
> / dialogs / clipboard real-but-narrow; common controls
> (comctl32) are mostly stubs.

**Real:**
- Lifecycle: `RegisterClassA/W`, `RegisterClassExA/W`,
  `UnregisterClassA/W`, `CreateWindowExA/W`,
  `DestroyWindow`, `ShowWindow`, `MoveWindow`,
  `SetWindowPos`, `IsWindow`, `IsWindowVisible`,
  `IsWindowEnabled`, `GetParent`, `SetParent`,
  `GetActiveWindow`, `SetActiveWindow`,
  `GetForegroundWindow`, `SetForegroundWindow`,
  `GetDesktopWindow`, `EnumWindows`, `FindWindowA/W`,
  `FindWindowExA/W`, `GetClassInfoExW`
- Message pump: `GetMessageA/W`, `PeekMessageA/W`,
  `DispatchMessageA/W`, `TranslateMessage`,
  `SendMessageA/W`, `PostMessageA/W`,
  `PostQuitMessage`, `DefWindowProcA/W`,
  `CallWindowProcA/W`, `SendNotifyMessageA/W`
- Window properties: `GetWindowLongA/W`,
  `SetWindowLongA/W`, `GetWindowLongPtrA/W`,
  `SetWindowLongPtrA/W` (USERDATA + STYLE round-trip),
  `GetWindowRect`, `GetClientRect`,
  `AdjustWindowRect`, `AdjustWindowRectEx`,
  `AdjustWindowRectExForDpi`,
  `GetWindowTextA/W`, `SetWindowTextA/W`,
  `ScreenToClient`, `ClientToScreen`,
  `InvalidateRect`, `ValidateRect`, `UpdateWindow`
- Paint: `BeginPaint`, `EndPaint`, `GetDC`,
  `ReleaseDC`, `GetWindowDC`
- Input: `GetAsyncKeyState`, `GetKeyState`,
  `GetCursorPos`, `SetCursorPos`, `ShowCursor`,
  `LoadCursorA/W`, `SetCursor`,
  `GetCapture`, `SetCapture`, `ReleaseCapture`,
  `GetFocus`, `SetFocus`,
  `ClipCursor`, `GetSysColor`,
  `GetSystemMetrics`
- Timers: `SetTimer`, `KillTimer`
- `MessageBoxA/W` paint a modal compositor window and return the button ID
  selected by mouse or keyboard. Enter selects the default. The wide entry
  narrows text for drawing. `MessageBoxExA/W` delegate and ignore the language ID.
- `CharLowerA/W` and `CharUpperA/W` also accept a single character encoded in
  the low word of the pointer argument.
- `MapDialogRect` scales x by 3/2 and y by 13/8. `GetMonitorInfoA` reports a
  fixed 1024×768 primary monitor. `SystemParametersInfoA/W` supply a 1024×728
  work area for `SPI_GETWORKAREA` and return success for other actions.
- `GetWindowTextLengthA/W` return zero. `DestroyIcon`, `CheckDlgButton` and
  `CheckRadioButton` return success without updating state. `IsDlgButtonChecked`
  returns zero.
- Caret: `CreateCaret`, `DestroyCaret`,
  `ShowCaret`, `HideCaret`, `SetCaretPos`,
  `SetCaretBlinkTime`, `GetCaretBlinkTime` (kernel-backed via
  `SYS_WIN_CARET` ops 0–6 across both 64-bit `user32` and 32-bit
  `user32_32`, with compositor blink cadence clamping and `INFINITE`
  solid-caret support)
- Multimon: `EnumDisplayMonitors`, `MonitorFromWindow`,
  `MonitorFromPoint`, `GetMonitorInfoW`,
  `EnumDisplayDevicesW`, `EnumDisplaySettingsW`
- DPI: `GetDpiForSystem`, `GetDpiForWindow` — return 96
- Beep: `Beep`, `MessageBeep`

**STUB / GAP:**
- Clipboard: `OpenClipboard`, `CloseClipboard`,
  `EmptyClipboard`, `GetClipboardData`, `SetClipboardData`
  — GAP: format conversion is text-only, no CF_DIB / CF_HDROP
- Accelerators: `LoadAcceleratorsA/W`, `TranslateAcceleratorA/W`
  — REAL. RT_ACCELERATOR tables loaded via pe_resources.h;
  TranslateAccelerator matches VK + modifiers and posts
  WM_COMMAND. GAP: named (string) accelerator tables unsupported
- Menus: `CreateMenu`, `CreatePopupMenu`, `DestroyMenu`,
  `AppendMenuA/W`, `InsertMenuA/W`, `RemoveMenu`, `DeleteMenu`,
  `EnableMenuItem`, `CheckMenuItem`, `ModifyMenuA/W`, `GetSubMenu`,
  `GetMenuItemCount`, `GetMenuItemID`, `GetMenuState`,
  `TrackPopupMenu`, `TrackPopupMenuEx` — REAL. HMENU is a
  userland-allocated struct in user32.c; TrackPopupMenu marshals
  into `SYS_WIN_TRACK_POPUP` (173) which drives the kernel menu
  primitive and blocks until the user picks (or cancels). PE
  apps receive `WM_CONTEXTMENU` (0x007B) on right-click-up in
  the client area.
- Menus — submenu marshaling: nested HMENU trees are flattened
  depth-first into a single `TpItemWire[32]` array by the
  userland thunk; each submenu-flagged row carries
  `child_index` / `child_count` back-pointers into the same
  array, validated by the kernel (forward-only, in-bounds, no
  orphans, per-panel cap, depth <= `kMenuMaxStack`).
- Menus — GAPs: `TPM_RIGHTBUTTON` / `TPM_HORIZONTAL` /
  `TPMPARAMS` exclude-rect ignored; concurrent TrackPopupMenu
  from two PE processes serialise on the single-instance kernel
  menu (second caller cancels).
- Menus: `GetMenu`/`SetMenu` (per-HWND HMENU store, round-trips),
  `GetSystemMenu` (synthesizes + caches a standard system menu;
  `bRevert` destroys it) — REAL. `DrawMenuBar` triggers a real
  window redraw (`SYS_WIN_INVALIDATE`) but the compositor has no
  non-client menu band yet, so item glyphs aren't painted — GAP.
  `LoadMenuW` — STUB (needs the `.rsrc` resource loader).
- Dialog manager (in-memory templates): `DialogBoxIndirectParamA/W`,
  `CreateDialogIndirectParamA/W`, `EndDialog`, `IsDialogMessageA/W`,
  `GetDlgItem`, `GetDlgCtrlID`, `GetDlgItemTextA/W`,
  `SetDlgItemTextA/W`, `GetDlgItemInt`, `SetDlgItemInt`,
  `SendDlgItemMessageA/W`, `DefDlgProcA/W` — REAL for in-memory
  classic and extended templates. The parser creates
  the dialog window and child controls, runs a modal message loop
  (DialogBoxIndirectParam) or returns immediately (CreateDialogIndirect),
  and EndDialog unwinds the modal pump with the caller's result code.
  Standard control classes BUTTON (0x0080), EDIT (0x0081), STATIC
  (0x0082), LISTBOX (0x0083), SCROLLBAR (0x0084), COMBOBOX (0x0085)
  use lightweight user-mode `WS_CHILD` records. The dialog paints child
  controls on its own surface.
  GAP: dialog units are approximated (2x multiplier, no font metrics);
  DS_SETFONT is accepted but font data is skipped; tab navigation
  in IsDialogMessage handles VK_TAB only (no mnemonics).
- Dialog manager (resource-based): `DialogBoxParamA/W`,
  `DialogBoxA/W`, `CreateDialogParamA/W`, `CreateDialogA/W` — REAL
  for numbered and named `RT_DIALOG` resources. The PE walker resolves
  either a MAKEINTRESOURCE ordinal or an A/W resource name before the
  parser creates the dialog from `DLGTEMPLATE` or `DLGTEMPLATEEX`. For missing
  main-executable dialog or string resources, x64 user32 also tries an executable
  `.mui` satellite under `/disk/0/`, then `/disk/0/en-US/`, then the short
  `/disk/0/<stem>.MUI` spelling. Its raw and mapped-image buffers are each 64 KiB.
- Accelerator tables: `CreateAcceleratorTableW` returns a sentinel
  handle (0xACE10001; NULL when `n <= 0`), `CopyAcceleratorTableW`
  returns the requested count without copying any entry, and
  `DestroyAcceleratorTable` returns TRUE — all STUB
  (`userland/libs/user32/user32.c`). `accel_smoke` asserts the create
  handle, the echoed count (2) and the destroy TRUE (`// STUB:`); the
  entry round-trip flips it when implemented.
- Hooks: `SetWindowsHookExA/W`, `UnhookWindowsHookEx`,
  `CallNextHookEx` — STUB
- Subclassing: `SetWindowSubclass` lives in comctl32 — STUB
- DDE: `DdeInitializeA/W`, `DdeCreateStringHandleA/W`,
  `DdeFreeStringHandle`, `DdeUninitialize` — STUB
- Scrollbars (`SetScrollInfo` etc.) — STUB
- `LoadStringW` / `LoadStringA` — REAL as of 2026-07-28, both
  bitnesses. Walks the module's real `RT_STRING` bundles via
  `userland/libs/common/pe_resources.h`, including the documented
  `cchBufferMax == 0` pointer-return form. Until that slice these
  returned a fixed `"DuetOS"` placeholder for **every** id, so a
  caption, a menu label and an error message all came back
  identical. `LoadStringA` carries a GAP: narrowing is Latin-1
  truncation, not a codepage conversion.
- `LoadIconA/W` — REAL. Decodes RT_GROUP_ICON -> RT_ICON from the
  PE's .rsrc section into BGRA pixels, creates a GDI bitmap via
  `SYS_GDI_CREATE_COMPAT_BITMAP` + `SYS_GDI_SET_DIBITS`, and
  returns the bitmap handle as HICON. NULL hInstance returns a
  non-NULL sentinel for system icons (`RegisterClassEx` callers
  treat NULL `hIcon` as fatal). Icons up to 64x64 are decoded.
- `LoadCursorA/W` — REAL. NULL hInstance returns IDC_* sentinels
  (existing behaviour). PE hInstance decodes RT_GROUP_CURSOR ->
  RT_CURSOR from .rsrc and registers via `SYS_GDI_CREATE_CURSOR_RGBA`
  (syscall 224), which nearest-neighbour samples to the 12x20
  internal sprite. Cursors up to 64x64 are decoded.
- `LoadImageA/W` — REAL. Dispatches by `IMAGE_ICON` / `IMAGE_CURSOR`
  / `IMAGE_BITMAP` to LoadIcon / LoadCursor / LoadBitmap —
  `IMAGE_BITMAP` now reaches the real RT_BITMAP decoder rather than
  falling through to a stub. GAP: `LR_DEFAULTSIZE`, `LR_SHARED`,
  `LR_LOADFROMFILE` not implemented.
- `LoadBitmapA/W` — REAL on both bitnesses. Decodes RT_BITMAP (a
  packed DIB: `BITMAPINFOHEADER` with no `BITMAPFILEHEADER`;
  32/24/8/4/1bpp `BI_RGB`, bottom-up and top-down) via
  `duet_res_decode_bitmap` into BGRA, then creates a GDI bitmap via
  `SYS_GDI_CREATE_COMPAT_BITMAP` + `SYS_GDI_SET_DIBITS` — the
  returned HBITMAP behaves exactly like one from
  `CreateCompatibleBitmap` + `SetDIBits`. The i386 `user32_32`
  implementation follows the same decode + syscall pair. NULL on any
  failure (Win32 has no system-bitmap fallback). Resources may be
  named as well as numbered — see the named-resource note below.
  GAP: bitmaps larger than 128x128 are rejected (static decode
  buffer).
- `LoadAcceleratorsA/W`, `TranslateAcceleratorA/W` — REAL.
  The kernel now posts Win32 VK codes in `WM_KEYDOWN`/`WM_KEYUP`
  `wParam` (translated from DuetOS `KeyCode` via
  `kernel/subsystems/win32/keycode_vk.h`). `LoadAcceleratorsA/W`
  parse `RT_ACCELERATOR` from the PE's `.rsrc` section via
  `duet_res_find`; `TranslateAcceleratorA/W` match VK + modifier
  state and post `WM_COMMAND`. Tables are copied into a fixed pool of
  four process-owned slots and reclaimed by `DestroyAcceleratorTable`.
- **Named (string) resources — REAL on both bitnesses.**
  `LoadBitmapA/W`, `LoadIconA/W`, `LoadCursorA/W`, `LoadImageA/W`,
  `LoadAcceleratorsA/W`, and resource-based dialog creation accept a
  `.rc` resource declared by name, not just a `MAKEINTRESOURCE`
  ordinal. A pointer at or below
  `0xFFFF` is an ordinal; anything above is a string, which the `A`
  entry points widen before lookup. The comparison is the ASCII
  case-insensitive fold the resource compiler applies, and the two
  key kinds never cross — the string `"7"` does not match ordinal
  7, and ordinal 7 does not match a named entry. Hostile
  `IMAGE_RESOURCE_DIR_STRING_U` forms fail closed: a `Length`
  running past the resource section, a string offset past the
  directory extent, and a name inside the host buffer but outside
  the mapped section extent are all rejected. Host-tested by
  `tests/host/test_pe_named_resources.cpp`. Names longer than 255
  characters are rejected before lookup, so a bounded caller string
  cannot alias a longer resource name. GAP: the `A`-to-`W`
  widening is byte-to-code-point, so names outside Latin-1 in the
  caller's code page will not match.

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=user32.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`user32.dll`** — 100 imports thunked: 100 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `AnyPopup` | REAL | `kOffPinReturn0` |
| `BeginPaint` | REAL | `kOffWinBeginPaint` |
| `BlockInput` | REAL | `kOffPinReturn0` |
| `CallWindowProcA` | REAL | `kOffPinReturn0` |
| `CallWindowProcW` | REAL | `kOffPinReturn0` |
| `CharLowerW` | REAL | `kOffPinReturn0` |
| `CharUpperW` | REAL | `kOffPinReturn0` |
| `ClipCursor` | REAL | `kOffPinReturn1` |
| `CloseClipboard` | REAL | `kOffPinReturn1` |
| `CountClipboardFormats` | REAL | `kOffPinReturn0` |
| `CreateWindowExA` | REAL | `kOffPinReturn1` |
| `CreateWindowExW` | REAL | `kOffPinReturn1` |
| `DefWindowProcA` | REAL | `kOffPinReturn0` |
| `DefWindowProcW` | REAL | `kOffPinReturn0` |
| `DestroyWindow` | REAL | `kOffPinReturn1` |
| `DispatchMessageA` | REAL | `kOffDispatchMessageA` |
| `DispatchMessageW` | REAL | `kOffDispatchMessageA` |
| `DrawTextA` | REAL | `kOffGdiDrawTextA` |
| `DrawTextW` | REAL | `kOffGdiDrawTextW` |
| `EmptyClipboard` | REAL | `kOffPinReturn1` |
| `EnableWindow` | REAL | `kOffPinReturn0` |
| `EndPaint` | REAL | `kOffWinEndPaint` |
| `EnumClipboardFormats` | REAL | `kOffPinReturn0` |
| `FillRect` | REAL | `kOffGdiFillRectUser` |
| `FlashWindow` | REAL | `kOffPinReturn0` |
| `FlashWindowEx` | REAL | `kOffPinReturn0` |
| `GetActiveWindow` | REAL | `kOffPinReturn0` |
| `GetClientRect` | REAL | `kOffPinReturn1` |
| `GetClipboardData` | REAL | `kOffPinReturn0` |
| `GetCursor` | REAL | `kOffPinReturn0` |
| `GetCursorPos` | REAL | `kOffPinReturn1` |
| `GetDC` | REAL | `kOffWinGetDC` |
| `GetDesktopWindow` | REAL | `kOffPinReturn0` |
| `GetForegroundWindow` | REAL | `kOffPinReturn0` |
| `GetMessageA` | REAL | `kOffGetMessageA` |
| `GetMessageW` | REAL | `kOffGetMessageA` |
| `GetProcessWindowStation` | REAL | `kOffPinReturn0` |
| `GetSysColor` | REAL | `kOffGetSysColor` |
| `GetSysColorBrush` | REAL | `kOffGetSysColorBrush` |
| `GetSystemMenu` | REAL | `kOffPinReturn0` |
| `GetSystemMetrics` | REAL | `kOffPinReturn0` |
| `GetSystemMetrics` | REAL | `kOffPinReturn0` |
| `GetWindowRect` | REAL | `kOffPinReturn1` |
| `InvalidateRect` | REAL | `kOffWinInvalidateRect` |
| `IsClipboardFormatAvailable` | REAL | `kOffPinReturn0` |
| `IsIconic` | REAL | `kOffPinReturn0` |
| `IsWindow` | REAL | `kOffPinReturn0` |
| `IsWindowEnabled` | REAL | `kOffPinReturn1` |
| `IsWindowVisible` | REAL | `kOffPinReturn1` |
| `IsZoomed` | REAL | `kOffPinReturn0` |
| `LoadAcceleratorsA` | REAL | `kOffPinReturn1` |
| `LoadAcceleratorsW` | REAL | `kOffPinReturn1` |
| `LoadBitmapA` | REAL | `kOffPinReturn1` |
| `LoadBitmapW` | REAL | `kOffPinReturn1` |
| `LoadCursorA` | REAL | `kOffPinReturn1` |
| `LoadCursorW` | REAL | `kOffPinReturn1` |
| `LoadIconA` | REAL | `kOffPinReturn1` |
| `LoadIconW` | REAL | `kOffPinReturn1` |
| `LoadImageA` | REAL | `kOffPinReturn1` |
| `LoadImageW` | REAL | `kOffPinReturn1` |
| `LoadMenuA` | REAL | `kOffPinReturn1` |
| `LoadMenuW` | REAL | `kOffPinReturn1` |
| `LoadStringA` | REAL | `kOffPinReturn0` |
| `LoadStringW` | REAL | `kOffPinReturn0` |
| `LoadStringW` | REAL | `kOffPinReturn0` |
| `MessageBoxA` | REAL | `kOffPinReturn1` |
| `MessageBoxA` | REAL | `kOffPinReturn1` |
| `MessageBoxExA` | REAL | `kOffPinReturn1` |
| `MessageBoxExW` | REAL | `kOffPinReturn1` |
| `MessageBoxExW` | REAL | `kOffPinReturn1` |
| `MessageBoxW` | REAL | `kOffPinReturn1` |
| `MessageBoxW` | REAL | `kOffPinReturn1` |
| `MoveWindow` | REAL | `kOffPinReturn1` |
| `OpenClipboard` | REAL | `kOffPinReturn0` |
| `PeekMessageA` | REAL | `kOffPeekMessageA` |
| `PeekMessageW` | REAL | `kOffPeekMessageA` |
| `PostMessageA` | REAL | `kOffPinReturn1` |
| `PostMessageW` | REAL | `kOffPinReturn1` |
| `PostQuitMessage` | REAL | `kOffPinReturn0` |
| `PostThreadMessageA` | REAL | `kOffPinReturn1` |
| `PostThreadMessageW` | REAL | `kOffPinReturn1` |
| `RegisterClassA` | REAL | `kOffPinReturn1` |
| `RegisterClassExA` | REAL | `kOffPinReturn1` |
| `RegisterClassExW` | REAL | `kOffPinReturn1` |
| `RegisterClassW` | REAL | `kOffPinReturn1` |
| `ReleaseDC` | REAL | `kOffWinReleaseDC` |
| `SendMessageA` | REAL | `kOffPinReturn0` |
| `SendMessageW` | REAL | `kOffPinReturn0` |
| `SetClipboardData` | REAL | `kOffPinReturn0` |
| `SetCursor` | REAL | `kOffPinReturn0` |
| `SetCursorPos` | REAL | `kOffPinReturn1` |
| `SetWindowPos` | REAL | `kOffPinReturn1` |
| `ShowCursor` | REAL | `kOffPinReturn0` |
| `ShowWindow` | REAL | `kOffPinReturn0` |
| `TranslateAcceleratorA` | REAL | `kOffPinReturn0` |
| `TranslateAcceleratorW` | REAL | `kOffPinReturn0` |
| `TranslateMessage` | REAL | `kOffPinReturn0` |
| `UnregisterClassA` | REAL | `kOffPinReturn1` |
| `UnregisterClassW` | REAL | `kOffPinReturn1` |
| `UpdateWindow` | REAL | `kOffWinUpdateWindow` |
<!-- AUTO:thunks-by-dll END -->

### gdi32.dll  (~830 LOC, ~50 exports)

On compositor windows, GDI `TextOut` uses `FramebufferDrawStringTransparent`.
Only glyph foreground pixels are drawn, preserving the window contents between strokes.

> **Status:** GDI primitives that show up in the compositor's
> display list (FillRect, Rectangle, Ellipse, Line, TextOut,
> SetPixel, BitBlt) are real. Off-screen surfaces are real:
> memory DCs, compatible bitmaps, blits, DIB upload/readback and
> DIB sections all move actual pixels, proven per-boot by
> `userland/apps/surface_smoke` (see below). Fonts are tag-based
> handles. **No anti-aliasing, no outline fonts, no path API.**
>
> **Corrected 2026-07-29.** This section previously listed
> `CreateBitmap`, `CreateDIBSection`, `CreateDIBitmap`,
> `CreatePen` and `StretchBlt` under **Real**. They were not:
> the first four returned NULL unconditionally and `StretchBlt`
> returned success without drawing. `CreateSolidBrush` returned
> a userland sentinel the kernel could not resolve, so every
> fill into a memory DC painted white regardless of the brush.
> All are now genuinely wired. The lesson for this page: an
> export existing is not evidence it works — only a fixture that
> compares pixels is.

**Real:**
- DC: `GetDC`, `ReleaseDC`, `CreateCompatibleDC`,
  `DeleteDC`, `SaveDC`, `RestoreDC`, `GetWindowDC`
- Objects: `CreateSolidBrush`, `CreateBrushIndirect`,
  `CreatePen`, `CreateFontA/W`, `CreateFontIndirectA/W`,
  `CreateBitmap`, `CreateCompatibleBitmap`,
  `CreateDIBSection`, `CreateDIBitmap`, `GetStockObject`,
  `SelectObject`, `DeleteObject`, `GetObjectA/W`
- Off-screen surfaces: `CreateCompatibleBitmap`, `CreateBitmap`,
  `CreateDIBSection`, `CreateDIBitmap`, `SetDIBits`, `GetDIBits`,
  `BitBlt`, `StretchBlt`. Surfaces are kernel-owned BGRA8888
  buffers reached through `SYS_GDI_SET_DIBITS` / `_GET_DIBITS`
  (214 / 215). Each is owned by its creating process and reaped
  at exit; per-process ceiling is 16 objects per kind and 8 MiB
  of pixels.
- Drawing: `FillRect`, `FrameRect`, `Rectangle`,
  `Ellipse`, `LineTo`, `MoveToEx`,
  `Polygon`, `Polyline`,
  `SetPixel`, `SetPixelV`, `GetPixel`,
  `TextOutA/W`, `ExtTextOutA/W` (honours `ETO_CLIPPED` + the
  `lprc` clip-rect by trimming the (text, x) pair to the
  visible columns at the kernel font's 8 px cell width;
  `ETO_OPAQUE` still STUB), `DrawTextA/W`
- GAP: `ExtTextOutA/W` (and the other draw-into-window helpers) reject
  a DC that is not tagged with a window. `GetDC(NULL)` (desktop DC)
  yields hwnd 0, so every `ExtTextOutA` call on it returns FALSE, even
  the fully clipped `ETO_CLIPPED` case where Win32 returns TRUE.
  `gdi_smoke` asserts exactly that FALSE (3 probes, marked
  `// STUB:` in `userland/apps/gdi_smoke/gdi_smoke.c`); a window DC is
  covered by `surface_smoke` / `windowed_hello`. When the desktop DC
  becomes a draw target the three checks flip to TRUE.
- State: `SetBkColor`, `SetBkMode`, `SetMapMode`,
  `SetTextColor`, `SetTextAlign`
- Transfer mode: `SetROP2` / `GetROP2` — REAL. ROP2 is kernel per-DC
  state set via `SYS_GDI_SET_ROP2` (229). All 16 `R2_*` codes are
  implemented per-pixel on memory DCs by `Rop2Apply`
  (`kernel/subsystems/win32/gdi_surface_math.h`) and honoured by the
  line, rect-fill, rect-outline, `PatBlt` and ellipse paths; the
  truth table is host-tested code-by-code in
  `tests/host/test_gdi32_rop2.cpp`. `Rop2NeedsDst` lets the four
  destination-independent codes (`R2_BLACK`, `R2_NOTCOPYPEN`,
  `R2_COPYPEN`, `R2_WHITE`) fill flat instead of
  read-modify-writing, and `R2_NOP` short-circuits to no store at
  all. GAP: window DCs still honour only `R2_BLACK` / `R2_WHITE`,
  applied as a colour transform rather than a read-modify-write
  against the framebuffer — the compositor display list carries a
  colour but no raster-op channel (`// GAP:` markers on the
  window-DC `PatBlt` and `Ellipse` arms of `gdi_objects.cpp`).
- Region API (rect-list): `CreateRectRgn`, `CreateRectRgnIndirect`,
  `CombineRgn`, `SetRectRgn`, `GetRgnBox`, `PtInRegion`,
  `RectInRegion`, `OffsetRgn`, `EqualRgn` — REAL. `CombineRgn` runs
  exact rect-list set algebra for `RGN_AND` / `RGN_OR` / `RGN_XOR` /
  `RGN_DIFF` on multi-rect inputs, collapsing to the bounding box
  only when the exact result exceeds the 8-rect per-region cap; the
  geometry is host-tested (`tests/host/test_gdi32_region.cpp`,
  `tests/host/test_gdi32_region_combine.cpp`). `CreateEllipticRgn`
  is REAL as a scan-line band approximation (bounded to the same
  8-rect cap).
- Clip-region selection: `SelectClipRgn`, `ExtSelectClipRgn`,
  `GetClipRgn`, `OffsetClipRgn`, `IntersectClipRect`,
  `ExcludeClipRect`, `GetClipBox`, `PtVisible`, `RectVisible` —
  REAL. The clip lives user-side in gdi32.c (per-DC region pool) and
  is enforced by the drawing wrappers: exact per-pixel/per-band for
  `FillRect` / `SetPixel`, whole-primitive bounding-box reject for
  outlines, lines and text — GAP (a primitive partially inside the
  clip draws fully or not at all).

**STUB / GAP:**
- DIB depths: 16 / 24 / 32bpp only. Palettised (<= 8bpp) DIBs are
  refused rather than mis-rendered — GAP. 16bpp supports both
  `BI_RGB` X1-R5-G5-B5 and `BI_BITFIELDS` R5-G6-B5 (`0xF800` /
  `0x07E0` / `0x001F`); arbitrary non-555/565 bitfield masks fail
  closed.
- `SetDIBits` / `GetDIBits` transfer whole images only; a partial
  scanline band (`start != 0`, or `scans` short of the height) is
  refused — GAP.
- `GetDIBits(hdc, hbm, 0, 0, NULL, &bmi, ...)` with only `biSize`
  set (`biBitCount == 0`) fills the header from the size recorded
  when gdi32 created the bitmap (bottom-up 32bpp `BI_RGB`,
  `biSizeImage`). Bitmaps gdi32 did not create (or past 64 live
  ones) are not described — GAP. Host test:
  `test_w3eg4_gdi32_dibits`.
- `CreateBitmap` with initial bits accepts 32bpp only; a 24bpp DDB's
  WORD-aligned rows do not match the DWORD DIB stride — GAP.
- `CreateDIBSection` ignores `section` / `offset` (no file-mapping
  backing store) — GAP. Its user-side pixels reach the kernel
  surface on the next `BitBlt` / `StretchBlt`, not on write.
- `GetObjectA/W` returns 0 (no BITMAP/LOGBRUSH introspection) — STUB.
- Path API: gdi32.c carries a real per-DC path recorder —
  `BeginPath`, `EndPath`, `CloseFigure`, `StrokePath`, `FillPath`,
  `StrokeAndFillPath`, `AbortPath`, `GetPath`, `PathToRegion` record
  MoveTo/LineTo segments inside the bracket and replay them.
  `FillPath` / `StrokeAndFillPath` are REAL: the geometry in
  `userland/libs/gdi32/gdi32_fill.h` builds one shared edge list
  across every implicitly-closed subpath, scan-converts it with the
  DC's polygon fill mode (ALTERNATE even-odd / WINDING nonzero),
  and emits horizontal spans — so overlapping subpaths interact
  through the fill rule instead of each filling independently.
  Sampling is half-open (`ytop <= y < ybot`, pixel centre at
  `y + 0.5`), so a vertex shared by two edges counts once.
  Host-tested by `tests/host/test_gdi32_fill.cpp`. Curve recording
  (`PolyBezier`, `PolyBezierTo`, `Arc`, `ArcTo` emitting
  `PT_BEZIERTO`), adaptive de Casteljau `FlattenPath`, and
  pen-width-tracked stroke-ribbon `WidenPath` are REAL via pure
  freestanding geometry in `userland/libs/gdi32/gdi32_path_geom.h`
  (host-tested by `tests/host/test_gdi32_path_geom.cpp` and live in
  `gdi_smoke`; `StrokePath`/`FillPath`/`StrokeAndFillPath`/`PathToRegion`
  implicitly flatten recorded curves). GAP: fixed pools
  (`GDI_PATH_SLOTS` open paths, `GDI_PATH_MAX_PTS` points) fail the
  call on exhaustion.
- Shape regions: `CreateRoundRectRgn`, `CreatePolygonRgn` — STUB
  (`CreateEllipticRgn` is REAL, see above).
- Metafiles: `CreateMetaFile`, `PlayMetaFile` — STUB
- **Font pipeline (v0):** `CreateFontA`/`CreateFontW` route through
  `SYS_GDI_CREATE_FONT` (225) to a kernel font registry with 3
  built-in bitmap fonts (System 8x8, Fixedsys 8x8, Terminal 8x16).
  `SelectObject` on font handles updates the DC's selected font.
  `GetTextMetricsA`/`GetTextMetricsW` return metrics for the DC's
  selected font via `SYS_GDI_GET_TEXT_METRICS` (226).
  `GetTextExtentPoint32A`/`GetTextExtentPoint32W`/`GetCharWidth32A`
  derive cell size from the DC's font. All text-drawing paths
  (`TextOutA`/`W`, `DrawTextA`/`W`) honour the DC's selected font.
  `GetStockObject` returns font handles for `SYSTEM_FONT` (13) and
  `SYSTEM_FIXED_FONT` (16). Per-process font ceiling: 16 handles.
  These DLL exports are resolved from the preloaded gdi32.dll EAT,
  not from the thunk table (the thunk table entries are dead
  fallbacks).
- Outline / TrueType fonts: `EnumFontsW`, `GetGlyphOutline`
  — STUB (no outline font rasteriser; the registry serves only
  bitmap fonts)
- `CreateFontIndirectA`/`CreateFontIndirectW` — STUB (return 0)
- Color management: `SetICMMode`, `GetICMProfile` — STUB
- Printer DC: `CreateDCW("WINSPOOL\\…")` — STUB

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=gdi32.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`gdi32.dll`** — 47 imports thunked: 47 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `BitBlt` | REAL | `kOffGdiBitBltDC` |
| `CreateBitmap` | REAL | `kOffPinReturn1` |
| `CreateBrushIndirect` | REAL | `kOffPinReturn1` |
| `CreateCompatibleBitmap` | REAL | `kOffGdiCreateCompatBmp` |
| `CreateCompatibleDC` | REAL | `kOffGdiCreateCompatDC` |
| `CreateDIBitmap` | REAL | `kOffPinReturn1` |
| `CreateDIBSection` | REAL | `kOffPinReturn1` |
| `CreateFontA` | REAL | `kOffPinReturn1` |
| `CreateFontIndirectA` | REAL | `kOffPinReturn1` |
| `CreateFontIndirectW` | REAL | `kOffPinReturn1` |
| `CreateFontW` | REAL | `kOffPinReturn1` |
| `CreatePen` | REAL | `kOffGdiCreatePen` |
| `CreateSolidBrush` | REAL | `kOffGdiCreateSolidBrush` |
| `DeleteDC` | REAL | `kOffGdiDeleteDC` |
| `DeleteObject` | REAL | `kOffGdiDeleteObject` |
| `DrawTextA` | REAL | `kOffGdiDrawTextA` |
| `DrawTextW` | REAL | `kOffGdiDrawTextW` |
| `Ellipse` | REAL | `kOffGdiEllipseFilled` |
| `ExtTextOutA` | REAL | `kOffPinReturn1` |
| `ExtTextOutW` | REAL | `kOffPinReturn1` |
| `FillRect` | REAL | `kOffGdiFillRectUser` |
| `FrameRect` | REAL | `kOffPinReturn1` |
| `GetDC` | REAL | `kOffPinReturn1` |
| `GetObjectA` | REAL | `kOffPinReturn1` |
| `GetObjectW` | REAL | `kOffPinReturn1` |
| `GetStockObject` | REAL | `kOffGdiGetStockObject` |
| `GetWindowDC` | REAL | `kOffPinReturn1` |
| `LineTo` | REAL | `kOffGdiLineTo` |
| `MoveToEx` | REAL | `kOffGdiMoveToEx` |
| `PatBlt` | REAL | `kOffGdiPatBlt` |
| `Polygon` | REAL | `kOffPinReturn1` |
| `Polyline` | REAL | `kOffPinReturn1` |
| `Rectangle` | REAL | `kOffGdiRectangleFilled` |
| `ReleaseDC` | REAL | `kOffPinReturn1` |
| `RestoreDC` | REAL | `kOffPinReturn1` |
| `SaveDC` | REAL | `kOffPinReturn1` |
| `SelectObject` | REAL | `kOffGdiSelectObject` |
| `SetBkColor` | REAL | `kOffGdiSetBkColor` |
| `SetBkMode` | REAL | `kOffGdiSetBkMode` |
| `SetMapMode` | REAL | `kOffPinReturn1` |
| `SetPixel` | REAL | `kOffGdiSetPixel` |
| `SetPixelV` | REAL | `kOffGdiSetPixel` |
| `SetTextAlign` | REAL | `kOffPinReturn0` |
| `SetTextColor` | REAL | `kOffGdiSetTextColor` |
| `StretchBlt` | REAL | `kOffGdiStretchBltDC` |
| `TextOutA` | REAL | `kOffGdiTextOutA` |
| `TextOutW` | REAL | `kOffGdiTextOutW` |
<!-- AUTO:thunks-by-dll END -->

### comctl32.dll  (~430 LOC, ~50 exports)

> **Status:** every common control is STUB. PEs that probe for
> the controls' existence (which most do at startup) succeed;
> PEs that try to use them get nothing.

`InitCommonControls` also has explicit ordinal 17.
`InitCommonControls` / `InitCommonControlsEx` — return success.
`ImageList_*` — return canned handles. `PropertySheetA/W`,
`TaskDialog`, `TaskDialogIndirect` — STUB.
`SetWindowSubclass` / `RemoveWindowSubclass` /
`DefSubclassProc` — STUB but callable.

### comdlg32.dll  (~160 LOC, ~20 exports)

> **Status:** every common dialog is STUB. Real dialogs need
> the modal-dialog framework which we don't have.

`GetOpenFileNameA/W`, `GetSaveFileNameA/W`,
`ChooseColorA/W`, `ChooseFontA/W`,
`PrintDlgA/W`, `PageSetupDlgA/W`,
`FindTextA/W`, `ReplaceTextA/W` — all STUB return FALSE.

### dwmapi.dll  (~300 LOC, ~25 exports)

DWM (Desktop Window Manager) facade. Every export is STUB:
`DwmIsCompositionEnabled` returns TRUE,
`DwmFlush` is a no-op, `DwmGetWindowAttribute` zero-fills.

### uxtheme.dll  (~550 LOC, ~40 exports)

Theming facade. `OpenThemeData` returns a canned handle that
every other call accepts. `IsThemeActive` returns TRUE.
`DrawThemeBackground` / `DrawThemeText` — STUB no-op.
`BufferedPaint*` — STUB but tracks paint scope.

---

## 3. Path / shell / version helpers

### shlwapi.dll  (~840 LOC, ~44 exports)

> **Status:** path manipulation is REAL. String comparison /
> regex (`PathMatchSpecW`) is REAL with limited glob support.

`Path*`, `Str*`, `PathMatchSpecW` — all REAL for the v0
inventory above. `PathCanonicalizeW` is GAP for `..` walks
above the drive root.

`wnsprintfA/W` — REAL bounded printf; shares the user32
restricted-printf engine (`user32_wsprintf_core.h`, one format
engine for both DLLs) and returns negative on truncation per the
Win32 contract. `StrToIntExA/W` — REAL decimal / `STIF_SUPPORT_HEX`
hex parse (core in `shlwapi_parse.h`). Both are pinned by the
hosted test `tests/host/test_kernel32_nls.cpp`.

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=shlwapi.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`shlwapi.dll`** — 20 imports thunked: 20 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `PathAddBackslashW` | REAL | `kOffPinReturn0` |
| `PathAppendW` | REAL | `kOffPinReturn0` |
| `PathCombineW` | REAL | `kOffPinReturn0` |
| `PathFileExistsA` | REAL | `kOffPinReturn0` |
| `PathFileExistsW` | REAL | `kOffPinReturn0` |
| `PathFindExtensionA` | REAL | `kOffPinReturn0` |
| `PathFindExtensionW` | REAL | `kOffPinReturn0` |
| `PathFindFileNameA` | REAL | `kOffPinReturn0` |
| `PathFindFileNameW` | REAL | `kOffPinReturn0` |
| `PathIsDirectoryW` | REAL | `kOffPinReturn0` |
| `PathRemoveFileSpecW` | REAL | `kOffPinReturn0` |
| `PathStripPathW` | REAL | `kOffPinVoidNop` |
| `StrCmpIA` | REAL | `kOffStricmp` |
| `StrCmpIW` | REAL | `kOffWcsicmp` |
| `StrCmpNIA` | REAL | `kOffStrnicmp` |
| `StrCmpNIW` | REAL | `kOffWcsnicmp` |
| `StrCmpNW` | REAL | `kOffPinReturn0` |
| `StrCmpW` | REAL | `kOffPinReturn0` |
| `StrStrIW` | REAL | `kOffPinReturn0` |
| `StrStrW` | REAL | `kOffPinReturn0` |
<!-- AUTO:thunks-by-dll END -->

### shell32.dll  (~640 LOC, ~14 exports)

`SHBrowseForFolderW` is a compatibility stub. It ignores the browse information
and returns NULL without displaying a folder picker.

`CommandLineToArgvW` — REAL. `SHGetFolderPathW` /
`SHGetFolderPathA` / `SHGetSpecialFolderPathW` /
`SHGetSpecialFolderPathA` — REAL: dispatch the masked
CSIDL value (`CSIDL_FLAG_MASK = 0xFF00`) against a per-CSIDL
path table covering APPDATA / LOCAL\_APPDATA / PROGRAM\_FILES /
PROGRAM\_FILES\_COMMON / WINDOWS / SYSTEM / FONTS / DESKTOP /
PERSONAL / MYMUSIC / MYVIDEO / MYPICTURES / FAVORITES /
PROFILE / COMMON\_APPDATA (= ProgramData) and the Start-Menu /
Recent / SendTo / Templates / Cookies / History / INetCache
sub-trees, all rooted at `X:\Users\duetos` to match the
USERPROFILE convention in `userenv.c`. Unrecognised CSIDLs
fall through to the profile root. `SHGetKnownFolderPath` is
still STUB — it returns `E_FAIL` because the API allocates
the path through `CoTaskMemAlloc`, which shell32 doesn't
import; modern callers should fall back to
`SHGetFolderPathW`. `SHGetDesktopFolder` — GAP: returns a
singleton IShellFolder COM object whose vtable methods all
succeed with empty / sentinel results (zero-item enumeration,
zero attributes, empty GetDisplayNameOf STRRET). Enough that
callers see `S_OK` instead of `class-not-registered`; not
enough to actually navigate the shell namespace.
`ShellExecuteW`, `ShellExecuteExW`, `SHFileOperationW` — STUB.
`ShellAboutW` / `ShellAboutA` — REAL (GUI): creates a real
compositor-backed "About DuetOS" window via `SYS_WIN_CREATE` +
`SYS_WIN_SHOW`, paints a titled client (blue accent bar + the
OS-identity / app / version-text lines) via `SYS_GDI_FILL_RECT`
+ `SYS_GDI_TEXT_OUT`, then runs a bounded ~30 s message-pump
loop so the window stays visible (and the process alive) for a
screendump before returning. This is what makes `winver.exe`'s
dialog appear on the desktop. GAP: not a true modal dialog (no
DLGPROC, no OK-button hit-test) — it self-dismisses on the
timeout or an explicit WM_CLOSE/WM_QUIT.

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=shell32.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`shell32.dll`** — 13 imports thunked: 13 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `CommandLineToArgvW` | REAL | `kOffPinReturn0` |
| `ExtractIconExW` | REAL | `kOffPinReturn0` |
| `ExtractIconW` | REAL | `kOffPinReturn0` |
| `SHCreateDirectoryExW` | REAL | `kOffPinReturn0` |
| `SHCreateDirectoryW` | REAL | `kOffPinReturn0` |
| `ShellExecuteExW` | REAL | `kOffPinReturn1` |
| `ShellExecuteW` | REAL | `kOffPinReturn1` |
| `SHFileOperationW` | REAL | `kOffPinReturn0` |
| `SHGetFolderPathA` | REAL | `kOffPinReturn0` |
| `SHGetFolderPathW` | REAL | `kOffPinReturn0` |
| `SHGetKnownFolderPath` | REAL | `kOffPinReturn0` |
| `SHGetPathFromIDListW` | REAL | `kOffPinReturn1` |
| `SHGetSpecialFolderPathW` | REAL | `kOffPinReturn1` |
<!-- AUTO:thunks-by-dll END -->

### ole32.dll — file-dialog COM objects

`CoCreateInstance(CLSID_FileOpenDialog, IID_IFileOpenDialog, ...)`
and the corresponding `FileSaveDialog` / `IFileSaveDialog` pair
return real per-instance COM objects with `IUnknown` +
`IModalWindow` + `IFileDialog` + `IFileOpenDialog` (or
`IFileSaveDialog`) vtables. Per-method status:

- `IModalWindow::Show` — REAL: returns `S_FALSE` so the caller's
  "user cancelled" branch runs without a real picker UI.
- `IFileDialog::SetOptions` / `SetTitle` / `SetFileName` /
  `SetFileTypes` / `SetFileTypeIndex` / `SetDefaultExtension` /
  `SetOkButtonLabel` / `SetFileNameLabel` / `SetDefaultFolder` /
  `SetFolder` / `SetClientGuid` / `SetFilter` / `Advise` /
  `Unadvise` / `Close` / `ClearClientData` / `AddPlace` — REAL:
  succeed silently (S_OK).
- `IFileDialog::GetResult` / `GetFolder` / `GetCurrentSelection` /
  `GetFileName` / `GetOptions` / `GetFileTypeIndex` — GAP: clear
  the out parameter and return `E_FAIL` so the caller's no-result
  path runs.
- `IFileOpenDialog::GetResults` / `GetSelectedItems` — GAP: same
  empty-result behaviour as the IFileDialog getters.
- `IFileSaveDialog::SetSaveAsItem` / `SetProperties` /
  `SetCollectedProperties` / `ApplyProperties` — REAL (silent
  S_OK); `GetProperties` — GAP (E_FAIL).

A real picker UI requires the compositor's modal-input mode
landing — see [`Compositor`](../subsystems/Compositor.md)
§"Popup Menus" follow-ups.

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=ole32.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`ole32.dll`** — 15 imports thunked: 15 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `CLSIDFromProgID` | REAL | `kOffPinHresultSOk` |
| `CLSIDFromString` | REAL | `kOffPinHresultSOk` |
| `CoCreateInstance` | REAL | `kOffPinHresultSOk` |
| `CoCreateInstanceEx` | REAL | `kOffPinHresultSOk` |
| `CoGetClassObject` | REAL | `kOffPinHresultSOk` |
| `CoInitialize` | REAL | `kOffPinReturn0` |
| `CoInitializeEx` | REAL | `kOffPinReturn0` |
| `CoTaskMemAlloc` | REAL | `kOffPinReturn0` |
| `CoTaskMemFree` | REAL | `kOffPinVoidNop` |
| `CoTaskMemRealloc` | REAL | `kOffPinReturn0` |
| `CoUninitialize` | REAL | `kOffPinVoidNop` |
| `IIDFromString` | REAL | `kOffPinHresultSOk` |
| `OleInitialize` | REAL | `kOffPinReturn0` |
| `OleUninitialize` | REAL | `kOffPinVoidNop` |
| `StringFromCLSID` | REAL | `kOffPinHresultSOk` |
<!-- AUTO:thunks-by-dll END -->

### version.dll  (~290 LOC, ~16 exports)

`GetFileVersionInfoSizeW`, `GetFileVersionInfoW`, `VerQueryValueW`
— REAL: parse the PE's VS_VERSION_INFO resource.
`VerLanguageNameW`, `VerFindFileW`, `VerInstallFileW` — STUB.

### setupapi.dll  (~470 LOC, ~50 exports)

INF / device-installation API. `SetupOpenInfFileW`,
`SetupFindFirstLineA`, `SetupGetLineByIndexA` — REAL for
INI-style INFs. `SetupDi*` (device-info-set families) — STUB.
`CM_*` (configuration manager) — STUB.

### userenv.dll  (~300 LOC, ~30 exports)

`GetUserProfileDirectoryW`, `GetAllUsersProfileDirectoryW`,
`CreateEnvironmentBlock`, `DestroyEnvironmentBlock` — REAL
(thin wrappers over kernel32 env strings).
`LoadUserProfileW`, `RefreshPolicy`, `GetGPOListW` — STUB.

### wtsapi32.dll  (~390 LOC, ~25 exports)

Terminal Services facade. `WTSGetActiveConsoleSessionId` — REAL
(returns 1). `WTSQuerySessionInformationA/W` — GAP (returns
canned values for username / domain / station). The rest STUB.

### psapi.dll  (~440 LOC, ~50 exports)

> **Status:** process / module enumeration REAL — backed by
> the kernel's process table. Performance information is backed
> by scheduler + frame-allocator counters. Working-set mutation/delta
> queries are success-no-op facades.

`EnumProcesses`, `EnumProcessModules`, `GetModuleBaseNameW`,
`GetModuleFileNameExW`, `GetProcessImageFileNameW`,
`GetProcessMemoryInfo`, `QueryFullProcessImageNameW` — REAL.
`GetPerformanceInfo` — GAP (frame totals/free/peak plus process
+ thread counts are kernel-backed; cache, kernel-pool subtotal, and
global handle totals remain zero until those ledgers exist).
`QueryWorkingSet`, `EmptyWorkingSet`, `GetWsChanges` — GAP
(success with an empty/no-op working-set view until the kernel
exports per-process residency telemetry).

---

## 4. Networking

### ws2_32.dll  (~660 LOC, ~50 exports)

> **Status:** synchronous BSD-socket subset is REAL; the
> event/message async tier (`WSAEventSelect` family +
> `WSAAsyncSelect`) is REAL on the `kSockOpPollEvents`
> producer. Completion-port / overlapped primitives
> (`CreateIoCompletionPort`, `GetQueuedCompletionStatus`,
> `GetQueuedCompletionStatusEx`, `PostQueuedCompletionStatus`,
> `GetOverlappedResult`, `GetOverlappedResultEx`, and `WSARecv`/`WSASend`
> IOCP binding) are REAL via `SYS_IOCP_*` / `kSockOpBindIocp`.

**Real:**
- `WSAStartup`, `WSACleanup`, `WSAGetLastError`,
  `WSASetLastError`
- `socket`, `closesocket`, `bind`, `listen`, `connect`,
  `accept`, `send`, `recv`, `sendto`, `recvfrom`, `shutdown`
- `setsockopt`, `getsockopt` (REAL for `SO_KEEPALIVE`, `SO_REUSEADDR`, `TCP_NODELAY` via `SYS_SOCKET_OP`
  `kSockOpSetOpt` / `kSockOpGetOpt`; every other option is still accepted and ignored - STUB),
  `select`, `__WSAFDIsSet`,
  `ioctlsocket` (`FIONBIO` tracks a real per-socket
  non-blocking bit, emulated DLL-side via the poll mask),
  `getsockname`, `getpeername`
- Async tier: `WSAEventSelect`, `WSAEnumNetworkEvents`,
  `WSAWaitForMultipleEvents` (10 ms polling loop) +
  `WSAAsyncSelect` (per-process poller thread posts one FD_*
  event per window message via `SYS_WIN_POST_MSG`; Winsock
  re-arm contract; implicit non-blocking; FD_CONNECT posted
  from the `connect` hook with the real error)
- `WSACreateEvent`, `WSACloseEvent`, `WSASetEvent`,
  `WSAResetEvent`
- Byte order: `htons`, `htonl`, `ntohs`, `ntohl`,
  `htonll`, `ntohll`
- Address: `inet_addr`, `inet_ntoa`, `inet_pton`, `inet_ntop`,
  `gethostname`, `gethostbyname`, `getaddrinfo`,
  `freeaddrinfo`, `getnameinfo`

**STUB:**
- `WSARecv`, `WSASend`, `WSARecvFrom`, `WSASendTo` — STUB
  (no overlapped I/O)
- `WSAIoctl` — GAP (only SIO_GET_INTERFACE_LIST)
- IPv6 socket API — GAP (sockets create but bind fails)
- GAP: non-blocking recv on a *wire* TCP socket over-reports
  `WSAEWOULDBLOCK` (`SocketPollEvents` has no wire FD_READ
  producer; loopback + UDP are exact)

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=ws2_32.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`ws2_32.dll`** — 8 imports thunked: 8 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `WSAAsyncSelect` | REAL | `kOffPinReturn0` |
| `WSAEnumNetworkEvents` | REAL | `kOffPinReturn0` |
| `WSAEventSelect` | REAL | `kOffPinReturn0` |
| `WSARecv` | REAL | `kOffPinReturn0` |
| `WSASend` | REAL | `kOffPinReturn0` |
| `WSASocketA` | REAL | `kOffReturnMinus1` |
| `WSASocketW` | REAL | `kOffReturnMinus1` |
| `WSAWaitForMultipleEvents` | REAL | `kOffPinReturn0` |
<!-- AUTO:thunks-by-dll END -->

### iphlpapi.dll  (~640 LOC, ~60 exports)

> **Status:** read-side adapter / TCP / UDP enumeration REAL.
> ICMP echo REAL via SYS_NET_PING. Modify-side (route / IP
> table mutation) STUB.

`GetAdaptersInfo`, `GetAdaptersAddresses`, `GetIfTable`,
`GetIpAddrTable`, `GetTcpTable`, `GetUdpTable`,
`GetNetworkParams`, `IcmpSendEcho{,2}`, `IcmpCreateFile`,
`Icmp6CreateFile`, `IcmpCloseHandle`, `SendARP` — REAL.

`AddIPAddress`, `DeleteIPAddress`, `CreateIpForwardEntry`,
`DeleteIpForwardEntry`, `SetTcpEntry`,
`NotifyAddrChange`, `NotifyRouteChange`,
`SetIpInterfaceEntry` — STUB.

### wininet.dll  (~1700 LOC, ~50 exports)

> **Status:** plaintext HTTP/1.1 GET works end-to-end (browser_pe +
> mini_browser PEs use it via WinInet and raw WinSock respectively).
> Cookies REAL via in-process LRU table. RFC 1123 time format / parse
> REAL. FTP / cache / async — STUB. GAP: no userland TLS — an
> `https://` URL or `INTERNET_FLAG_SECURE` (on `HttpOpenRequest` or
> `InternetOpenUrl`) fails with `ERROR_INTERNET_SECURITY_CHANNEL_ERROR`
> (12157) before any socket is opened; revisit when an SChannel/TLS
> provider exists.

`InternetOpenA/W`, `InternetConnectA/W`, `HttpOpenRequestA/W`,
`HttpSendRequestA/W`, `HttpAddRequestHeadersA/W`,
`InternetOpenUrlA/W`, `InternetReadFile`, `InternetReadFileExA/W`,
`InternetCloseHandle`, `InternetQueryDataAvailable` — REAL: full HTTP/1.1
GET via the kernel socket pool (SYS_SOCKET_OP, same path ws2_32 uses).
Handle pool of 8 slots; encoding `0x4000 | (kind<<8) | slot` so handles
never collide with NULL or INVALID_HANDLE_VALUE. DNS / connect / send
failures and a reply without a valid `HTTP/` status line fail the call
with the matching WinINet error (12007 / 12029 / 12030 / 12152); there
is no synthesized response. Caller header lengths are honoured
(`-1` = NUL-terminated). `InternetReadFile` transparently decodes
`Transfer-Encoding: chunked` responses (hex size lines, chunk
extensions, inter-chunk + terminal CRLFs stripped) so the caller
only ever sees the entity body — matching the Win32 contract. This
is exercised live: real google.com / example.com `200` responses
are chunked, and the `smoke=browser` profile verifies the decoded
first body line is HTML, not a chunk-size header.

`HttpQueryInfoA/W` — REAL for `STATUS_CODE`, `STATUS_TEXT`,
`RAW_HEADERS`, `RAW_HEADERS_CRLF`, `CONTENT_TYPE`, `CONTENT_LENGTH`,
`LOCATION`, `SERVER`, `VERSION` (and their `FLAG_NUMBER` variants
for `STATUS_CODE` + `CONTENT_LENGTH`).
`InternetTimeFromSystemTimeA/W`, `InternetTimeToSystemTimeA/W`
— REAL: RFC 1123 format / parse round-trip ("Sun, 06 Nov 1994
08:49:37 GMT"). Day-of-week is recomputed via Zeller on parse
so a wrong dow input still parses; format always emits the
Zeller-correct dow.

`InternetWriteFile` — GAP (no chunked POST). FTP family — STUB.
Cookie family (`InternetGetCookieA/W` /
`InternetSetCookieA/W` / their `Ex*` variants) — REAL via a
small in-process cookie store: a 16-entry LRU table of
`(host, name, value)` triples, host extracted from the URL by
parsing `scheme://[userinfo@]host[:port]/...`, host compare
case-insensitive per RFC 6265. `InternetGetCookieA/W` with
NULL `name` walks every matching host entry and concatenates
them as `name1=value1; name2=value2; ...` — the canonical
HTTP `Cookie:` header form. Path / domain / Secure /
HttpOnly / SameSite attributes are dropped — Set just stashes
the triple. Cleared at process exit (no on-disk
persistence).

### winhttp.dll  (~690 LOC, ~35 exports)

> **Status:** session / connect / open-request / send-request
> / read-data REAL over plaintext HTTP. WebSocket / async I/O STUB.
> GAP: no userland TLS — a `WINHTTP_FLAG_SECURE` request fails with
> `ERROR_WINHTTP_SECURE_FAILURE` (12175) before any socket is opened;
> revisit when an SChannel/TLS provider exists.

`WinHttpOpen`, `WinHttpConnect`, `WinHttpOpenRequest`,
`WinHttpSendRequest`, `WinHttpReceiveResponse`,
`WinHttpReadData`, `WinHttpQueryDataAvailable`,
`WinHttpQueryHeaders`, `WinHttpAddRequestHeaders`,
`WinHttpCloseHandle` — REAL. Network failures and malformed replies
fail with the WinHTTP error (12007 / 12029 / 12030 / 12152); there is
no synthesized response. Header lengths are honoured; a resend keeps
`AddRequestHeaders` headers once and replaces the previous send's.

`WinHttpWebSocket*`, `WinHttpSetStatusCallback`,
`WinHttpQueryAuthSchemes`, `WinHttpSetCredentials` — STUB.

### crypt32.dll  (~1 330 LOC, ~50 exports)

> **Status:** thin certificate-store wrapper. PFX parsing is
> partial. Certificate-chain validation is not implemented and fails
> closed. `CryptGenRandom` draws from the kernel CSPRNG
> (`SYS_RANDOM_BYTES`, chunked to 1 MiB; a short fill fails).

`CertOpenStore`, `CertCloseStore`,
`CertFindCertificateInStore`, `CertEnumCertificatesInStore`,
`CertFreeCertificateContext` — REAL for an in-memory store.
`CryptStringToBinaryA/W`, `CryptBinaryToStringA/W` —
REAL (Base64 + hex encodings).
`CryptDecodeObject{,Ex}`, `CryptEncodeObject{,Ex}` — REAL for
a small ASN.1 subset (X.509 fields).

`CertGetCertificateChain` — STUB. `CertVerifyCertificateChainPolicy`
— fails closed: reports `CERT_E_UNTRUSTEDROOT` in the policy status
and returns FALSE with `NTE_NOT_SUPPORTED`; it never reports a chain
as trusted. `CryptVerifyCertificateSignature{,Ex}` — fail closed
(FALSE, `NTE_NOT_SUPPORTED`). GAP: real chain building and signature
verification; revisit with an ASN.1/RSA/ECDSA verifier. PFX import /
export — STUB.
`CryptSignAndEncryptMessage`, `CryptDecryptAndVerifyMessageSignature`
— STUB.

### secur32.dll  (~380 LOC, ~30 exports)

SSPI facade. `AcquireCredentialsHandleA/W`,
`InitializeSecurityContextA/W`, `EncryptMessage`, `DecryptMessage`
— STUB returning success but not actually wrapping data.
`GetUserNameExA/W` — REAL (returns "DUETOS\admin").
`LsaLogonUser`, `LsaCallAuthenticationPackage` — STUB.

---

## 5. Crypto / RNG

### bcryptprimitives.dll

`ProcessPrng` succeeds for zero bytes (including a NULL buffer) and fails for a
NULL buffer with a nonzero length. It tries RDRAND when available, then fills
any remaining bytes with `SYS_RANDOM_BYTES` in chunks of at most 1 MiB. A
short syscall result fails the request.

### bcrypt.dll  (~870 LOC, ~10 exports)

> **Status:** REAL for the algorithm set most callers want.
> Backed by the in-tree SHA-256 / SHA-384 / SHA-512 / SHA-1 / MD5 /
> AES hash + cipher cores. `BCryptGenRandom` (64-bit `bcrypt.dll`)
> draws from **RDRAND** when the CPU advertises it, otherwise from the
> kernel CSPRNG via **`SYS_RANDOM_BYTES`** (212) — cryptographically
> strong on every CPU; it returns `STATUS_UNSUCCESSFUL` if the kernel
> can't fill the buffer rather than degrading to a counter (audit
> GS-01 / ulibs-net-2, CWE-338, fixed). **Known limit:** the 32-bit
> `bcrypt_32.dll` `BCryptGenRandom` is still a v0 in-DLL LCG — wiring
> it to `SYS_RANDOM_BYTES` is gated on verifying the i386 syscall
> arg-passing ABI (the `_32` DLLs pass args in `ebx/ecx/edx`, which the
> native dispatch does not yet remap to `rdi/rsi`).

`BCryptOpenAlgorithmProvider`, `BCryptCloseAlgorithmProvider`,
`BCryptCreateHash`, `BCryptHashData`, `BCryptFinishHash`,
`BCryptDestroyHash`, `BCryptGetProperty`, `BCryptGenRandom`
— REAL for SHA-256, SHA-384, SHA-512, SHA-1, MD5, RNG, and for
HMAC over each hash (`BCRYPT_ALG_HANDLE_HMAC_FLAG`, RFC 2104; the
key is wiped on Destroy, and already on Finish unless the object is
`BCRYPT_HASH_REUSABLE_FLAG`). Verified against RFC 4231 / RFC 2202
vectors. Unknown algorithms fail (`OpenAlgorithmProvider` →
`STATUS_NOT_FOUND`; `CreateHash` on a non-hash provider →
`STATUS_NOT_SUPPORTED`) instead of yielding a placeholder digest.
Hash handles carry a slot generation: after `FinishHash` the object
refuses further use until `DestroyHash` frees it, so a stale handle
cannot touch a reused slot. `BCRYPT_HASH_REUSABLE_FLAG` restarts the
object after Finish. `FinishHash` requires `cbOutput` equal to the
digest size (`STATUS_INVALID_PARAMETER` otherwise).
SHA-384 and SHA-512 share one FIPS 180-4 §6.4 core; SHA-384
differs only in the eight initial-hash values and the
truncated 48-byte output.

`BCryptGenerateSymmetricKey`, `BCryptDestroyKey`,
`BCryptSetProperty`, `BCryptEncrypt`, `BCryptDecrypt` — REAL
for AES-128 + AES-256 in CBC and ECB modes via a FIPS 197
reference core. `SetProperty(BCRYPT_CHAINING_MODE, "...CBC"
| "...ECB")` flips the chaining; `Encrypt` / `Decrypt`
require a 16-byte IV in CBC mode. Verified against FIPS 197
Appendix B (AES-128 KAT) and NIST AES-256 KAT — both match
on first-block + round-trip.

GAP: `BCryptHashData` slots and the AES key slot are
single-threaded (one global of each), so concurrent hashing
or encryption breaks.

MISSING: AES-GCM (no AEAD wrapper), PKCS#7 padding (caller
must pre-pad to 16-byte boundary), RSA / ECC key import /
sign / verify, key derivation (`BCryptDeriveKeyPBKDF2` etc.).

---

## 6. Multimedia

### winmm.dll  (~250 LOC, ~10 exports)

`timeGetTime`, `timeBeginPeriod`, `timeEndPeriod`,
`timeGetDevCaps` — REAL.
`timeSetEvent`, `timeKillEvent` — REAL (T11-04). 16-slot
multimedia-timer table + lazily-spawned 10 ms polling
service thread invokes the registered TIMECALLBACK when
due_time arrives. `TIME_PERIODIC` re-arms; one-shot
self-deactivates. The thread spawns through direct
`SYS_THREAD_CREATE` / `SYS_SLEEP_MS` syscalls because
winmm.dll's build pipeline doesn't link kernel32.dll; a failed
create fails `timeSetEvent` (returns 0) and the next call retries.
Timer ids carry a per-slot generation, so a stale id is refused
(`MMSYSERR_INVALPARAM`) instead of killing the timer that reused
its slot; a spinlock guards the table and is never held across a
callback. `TIME_KILL_SYNCHRONOUS` makes `timeKillEvent` wait for a
callback already running, one-shot timers included (a callback
killing its own timer does not wait). Host test: `test_w3eg4_winmm`.
`PlaySoundW` — STUB silent. `mciSendStringW` — STUB.
`waveOut*` — STUB (T12-03 — needs HDA backend wiring).

### dsound.dll, ddraw.dll, xaudio2_8.dll, xinput1_4.dll

Covered under DirectX peripheral DLLs in §7.

---

## 7. DirectX surface (peer-of-Win32, ~7 000 LOC)

> **Status:** real COM-vtable shapes at canonical Win SDK ABI
> slots; software rasterizer behind D3D9 / D3D11 / D3D12;
> no real GPU; no shader execution; no Z-buffer.
> See [`wiki/subsystems/DirectX.md`](../subsystems/DirectX.md)
> for the live narrative.

### d3d9.dll  (~980 LOC) — `Direct3DCreate9{,Ex}`,
                                  `DuetOS_D3D9_PeekBackBuffer`

**IDirect3D9** vtable slots — REAL: 0..2 IUnknown, 4
GetAdapterCount, 14 GetDeviceCaps, 16 CreateDevice. STUB: 5
GetAdapterIdentifier, 6..13, 15. `Direct3DCreate9Ex` returns
`D3DERR_NOTAVAILABLE` and QueryInterface refuses `IDirect3D9Ex`
(STUB: no Ex vtables) so titles take their `Direct3DCreate9` path
instead of calling Ex slots past the 17-slot table.

**IDirect3DDevice9** vtable slots (canonical d3d9.h order) —
REAL: 0..2 IUnknown, 17 Present, 23 CreateTexture (BGRA8 backing
storage), 26 CreateVertexBuffer, 27 CreateIndexBuffer, 41
BeginScene, 42 EndScene, 43 Clear, 44 SetTransform, 45
GetTransform, 47 SetViewport, 57 SetRenderState, 58
GetRenderState, 65 SetTexture (no-op), 81 DrawPrimitive,
82 DrawIndexedPrimitive, 83 DrawPrimitiveUP, 89 SetFVF, 90
GetFVF, 100 SetStreamSource, 104 SetIndices. SetStreamSource /
SetIndices hold a COM reference on the bound buffer; draws skip any
primitive whose vertex or index lies past the bound buffer's end
(a stream offset or start index past the end is
`D3DERR_INVALIDCALL`). GAP: streams 1..15 are accepted and ignored.
Host test: `test_w3eg4_d3d9`.

STUB: every other slot (Reset, GetSwapChain, GetBackBuffer,
SetMaterial, lighting, clip planes, vertex shaders 91..99,
pixel shaders 106..114, queries 118).

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=d3d9.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`d3d9.dll`** — 2 imports thunked: 2 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `Direct3DCreate9` | REAL | `kOffPinReturn0` |
| `Direct3DCreate9Ex` | REAL | `kOffPinHresultSOk` |
<!-- AUTO:thunks-by-dll END -->

### d3d11.dll  (~1 855 LOC) — `D3D11CreateDevice`, `D3D11CreateDeviceAndSwapChain`

**ID3D11Device** vtable slots — REAL: 0..2 IUnknown, 3
CreateBuffer, 5 CreateTexture2D, 9 CreateRenderTargetView,
11 CreateInputLayout, 12 CreateVertexShader, 15
CreatePixelShader, 20 CreateBlendState, 21
CreateDepthStencilState, 22 CreateRasterizerState, 23
CreateSamplerState, 29 CheckFormatSupport, 30
CheckMultisampleQualityLevels, 33 CheckFeatureSupport, 37
GetFeatureLevel, 40 GetImmediateContext.

STUB: 4 CreateTexture1D, 6 CreateTexture3D, 7
CreateShaderResourceView, 8 CreateUnorderedAccessView,
10 CreateDepthStencilView, 13 CreateGeometryShader,
14 CreateGeometryShaderWithStreamOutput, 16 CreateHullShader,
17 CreateDomainShader, 18 CreateComputeShader, 19
CreateClassLinkage, 24 CreateQuery, 25 CreatePredicate, 26
CreateCounter, 27 CreateDeferredContext, 28 OpenSharedResource.

**ID3D11DeviceContext** (canonical d3d11.h order) — REAL: 0..2
IUnknown, 9 PSSetShader, 11 VSSetShader, 12 DrawIndexed, 13
Draw, 14 Map (validates `map_type` ∈ {READ, WRITE, READ\_WRITE,
WRITE\_DISCARD, WRITE\_NO\_OVERWRITE}; routes WRITE\_NO\_OVERWRITE
on buffers to the same backing storage; rejects
WRITE\_NO\_OVERWRITE on textures with `E_INVALIDARG`; records
the last map\_type per buffer for read-back via
`DuetOS_D3D11_PeekBufferMapType`), 15 Unmap, 17
IASetInputLayout, 18
IASetVertexBuffers, 19 IASetIndexBuffer, 20
DrawIndexedInstanced, 21 DrawInstanced, 24
IASetPrimitiveTopology, 33 OMSetRenderTargets, 35
OMSetBlendState (no-op), 36 OMSetDepthStencilState (no-op),
43 RSSetState (no-op), 44 RSSetViewports, 45
RSSetScissorRects (no-op), 48 UpdateSubresource, 50
ClearRenderTargetView, 110 Flush, 113 GetType.

STUB: every other slot (constant buffers, shader resource
views, samplers, predication, geometry/hull/domain stages,
async queries, indirect draws, dispatch, copy operations,
SOSetTargets, OMSetRenderTargetsAndUnorderedAccessViews,
ClearUnorderedAccessView*, ClearState, ResolveSubresource).

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=d3d11.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`d3d11.dll`** — 4 imports thunked: 4 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `D3D11CreateDevice` | REAL | `kOffPinD3d11NoDevice` |
| `D3D11CreateDevice` | REAL | `kOffPinD3d11NoDevice` |
| `D3D11CreateDeviceAndSwapChain` | REAL | `kOffPinD3d11NoDevice` |
| `D3D11CreateDeviceAndSwapChain` | REAL | `kOffPinD3d11NoDevice` |
<!-- AUTO:thunks-by-dll END -->

### d3d12.dll  (~1 904 LOC) — `D3D12CreateDevice`, `D3D12GetDebugInterface`, `D3D12SerializeRootSignature`

**ID3D12Device** (canonical d3d12.h order) — REAL: 0..2
IUnknown, 7 GetNodeCount, 8 CreateCommandQueue, 9
CreateCommandAllocator, 10 CreateGraphicsPipelineState
(input layout extracted from PSO desc), 11
CreateComputePipelineState (topology-undef PSO), 12
CreateCommandList, 13 CheckFeatureSupport, 14
CreateDescriptorHeap, 15 GetDescriptorHandleIncrementSize,
16 CreateRootSignature, 20 CreateRenderTargetView, 27
CreateCommittedResource (BUFFER + TEXTURE2D dimensions),
36 CreateFence, 37 GetDeviceRemovedReason.

STUB: 17..19 CreateConstantBufferView / SRV / UAV, 21
CreateDepthStencilView, 22 CreateSampler, 23..26
CopyDescriptors{,Simple} / GetResourceAllocationInfo /
GetCustomHeapProperties, 28..35 CreateHeap /
CreatePlacedResource / CreateReservedResource /
CreateSharedHandle / OpenSharedHandle{,ByName} / MakeResident /
Evict, 38..43 GetCopyableFootprints / CreateQueryHeap /
SetStablePowerState / CreateCommandSignature /
GetResourceTiling / GetAdapterLuid.

**ID3D12GraphicsCommandList** (canonical d3d12.h order) —
REAL: 0..2 IUnknown, 8 GetType, 9 Close, 10 Reset, 12
DrawInstanced, 13 DrawIndexedInstanced, 20
IASetPrimitiveTopology, 21 RSSetViewports, 22
RSSetScissorRects (no-op), 25 SetPipelineState, 26
ResourceBarrier (records `current_state` per resource —
TRANSITION barriers update it AND validate StateBefore
matches the recorded state, bumping a per-list mismatch
counter (`DuetOS_D3D12_PeekBarrierMismatchCount`) and
emitting one `[d3d12] ResourceBarrier StateBefore mismatch:
recorded=… declared=… after=…` line via SYS_DEBUG_PRINT for
the first three mismatches; ALIASING / UAV are no-op
success), 29 SetComputeRootSignature (no-op),
30 SetGraphicsRootSignature, 43 IASetIndexBuffer, 44
IASetVertexBuffers (walks `n` views from `start_slot`,
populating each of the 32 IA slots independently so the
PSO's per-element InputSlot can pick the right VB per
attribute), 46 OMSetRenderTargets, 47
ClearDepthStencilView (no-op), 48 ClearRenderTargetView.

STUB: every other slot (all root-table / root-32-bit /
root-CBV/SRV/UAV setters at slots 31..42, ExecuteBundle,
SetDescriptorHeaps, every Begin/End-Query and predicate slot,
ClearUnorderedAccessView*, DiscardResource, SetMarker,
ExecuteIndirect, OMSetBlendFactor, OMSetStencilRef,
SOSetTargets, the Dispatch / CopyBufferRegion / CopyResource /
CopyTiles / ResolveSubresource family).

**ID3D12CommandQueue** — REAL: ExecuteCommandLists, Signal, Wait,
GetTimestampFrequency. STUB: UpdateTileMappings,
CopyTileMappings, GetClockCalibration, GetDesc.

**ID3D12Resource** — REAL: Map, Unmap, GetDesc,
GetGPUVirtualAddress. STUB: WriteToSubresource,
ReadFromSubresource, GetHeapProperties.

**ID3D12Fence** — REAL: GetCompletedValue, SetEventOnCompletion,
Signal. SetEventOnCompletion signals the event at once when the
value is already reached, otherwise from the CPU or queue Signal
that reaches it (up to 16 armed events per fence — GAP); a NULL
event blocks until then. Host test: `test_w3eg4_d3d12_fence`.

**ID3D12RootSignature** / **ID3D12PipelineState** — opaque
handles; QueryInterface + Release work; methods are STUB.

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=d3d12.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`d3d12.dll`** — 4 imports thunked: 4 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `D3D12CreateDevice` | REAL | `kOffPinD3d12NoDevice` |
| `D3D12CreateDevice` | REAL | `kOffPinD3d12NoDevice` |
| `D3D12GetDebugInterface` | REAL | `kOffPinD3d12NoDevice` |
| `D3D12SerializeRootSignature` | REAL | `kOffPinD3d12NoDevice` |
<!-- AUTO:thunks-by-dll END -->

### dxgi.dll  (~795 LOC) — `CreateDXGIFactory{,1,2}`, `DXGIGetDebugInterface{,1}`, `DXGIDeclareAdapterRemovalSupport`

**IDXGIFactory / IDXGIFactory1 / IDXGIFactory2** — REAL:
IUnknown, EnumAdapters, EnumAdapters1, CreateSwapChain,
CreateSwapChainForHwnd, IsCurrent, IsWindowedStereoEnabled.
STUB: MakeWindowAssociation, GetWindowAssociation,
CreateSoftwareAdapter, the stereo / occlusion / shared-resource
families, CreateSwapChainForCoreWindow,
CreateSwapChainForComposition.

**IDXGIAdapter / IDXGIAdapter1** — REAL: GetDesc, GetDesc1,
EnumOutputs. STUB: CheckInterfaceSupport,
GetSharedResourceAdapterLuid.

**IDXGIOutput** — REAL: GetDesc, GetDisplayModeList (1280×720
@60Hz), FindClosestMatchingMode, WaitForVBlank (immediate).
STUB: gamma controls, ownership, GetDisplaySurfaceData,
GetFrameStatistics.

**IDXGISwapChain / IDXGISwapChain1** — REAL: Present, GetBuffer,
GetDesc, ResizeBuffers. GetBuffer hands out the cross-DLL
`DxTex2DBridge` for `IID_ID3D11Texture2D` / `ID3D11Resource` /
`IUnknown` only (any other IID is `E_NOINTERFACE`); each live bridge
pins the chain, and ResizeBuffers returns `DXGI_ERROR_INVALID_CALL`
while one is alive (the DXGI contract), so the back buffer is never
freed under a bridge or a D3D11 view on it (views hold a reference
on the bridge). The D3D11-created swap chain follows the same rule
for its cached back-buffer texture. Host tests:
`test_w3eg4_dxgi_lifetime`, `test_w3eg4_d3d11_lifetime`. STUB: SetFullscreenState,
GetFullscreenState, ResizeTarget, GetContainingOutput,
GetFrameStatistics, GetLastPresentCount.

**Thunked imports (auto-generated from `kernel/subsystems/win32/thunks_table.inc`):**

<!-- AUTO:thunks-by-dll DLL=dxgi.dll START -->
<!-- generated by tools/build/gen-wiki-auto.py — do not edit by hand -->

**`dxgi.dll`** — 6 imports thunked: 6 REAL.

| Method | Status | Routed to |
|--------|--------|-----------|
| `CreateDXGIFactory` | REAL | `kOffPinDxgiNoFactory` |
| `CreateDXGIFactory` | REAL | `kOffPinDxgiNoFactory` |
| `CreateDXGIFactory1` | REAL | `kOffPinDxgiNoFactory` |
| `CreateDXGIFactory1` | REAL | `kOffPinDxgiNoFactory` |
| `CreateDXGIFactory2` | REAL | `kOffPinDxgiNoFactory` |
| `CreateDXGIFactory2` | REAL | `kOffPinDxgiNoFactory` |
<!-- AUTO:thunks-by-dll END -->

### d2d1.dll  (~620 LOC) — `D2D1CreateFactory`

**ID2D1Factory** — REAL: CreateHwndRenderTarget. STUB:
ReloadSystemMetrics, GetDesktopDpi, the rectangle / rounded-
rectangle / ellipse / geometry / stroke-style factory methods,
CreateDxgiSurfaceRenderTarget, CreateDCRenderTarget.

**ID2D1HwndRenderTarget** — REAL, at the SDK `d2d1.h` slots (8
CreateSolidColorBrush, 15..23 Draw/Fill primitives and geometry,
27 DrawText, 30/31 Set/GetTransform, 45/46 axis-aligned clip, 47
Clear, 48 BeginDraw, 49 EndDraw, 53 GetSize, 58 Resize, 59
GetHwnd). Every other slot is an inert stub; the old v0 aliases
at 26/27/28/29/32/38/57 (which ran a different method with a
different signature) are gone. STUB: DrawTextLayout,
DrawGlyphRun, DrawBitmap, FillMesh, every gradient brush, every
bitmap method, layers. Host test: `test_w3eg4_d2d1_slots`.

**ID2D1SolidColorBrush** — REAL: AddRef / Release / vtable
shape. Brush colour mutate / opacity / transform are STUB
(callers re-create the brush).

### dwrite.dll  (~330 LOC) — `DWriteCreateFactory`

**IDWriteFactory** — REAL: CreateTextFormat, CreateTextLayout
(returns object; doesn't actually shape glyphs). STUB:
CreateFontFileReference, CreateFontFace,
CreateTextAnalyzer, the rendering-parameter family.

**IDWriteTextFormat** — 28-slot vtable in SDK order: REAL 3
SetTextAlignment, 11 GetTextAlignment, 18 GetLineSpacing (creation
default: DEFAULT / 0 / 0), 20 GetFontFamilyNameLength, 21
GetFontFamilyName, 25 GetFontSize. The layout inherits the same
slots. Host test: `test_w3eg4_dwrite_slots`.

**IDWriteTextLayout** — REAL: GetMaxWidth (slot 42),
GetMaxHeight (slot 43), GetMetrics (slot 60 — monospace
approximation, fixed cell sizes derived from the requested
font size), HitTestPoint (slot 64 — single-line monospace,
returns column = floor(pointX / cell\_w), trailing-half flag,
inside-bounds flag, and a populated DWRITE\_HIT\_TEST\_METRICS).
STUB: GetClusterMetrics, HitTestTextPosition,
HitTestTextRange, every range-property setter.

### dinput8.dll  (~790 LOC) — `DirectInput8Create`

**IDirectInput8W/A** — REAL: `CreateDevice` (keyboard / mouse / 4-slot
gamepad GUIDs via `GUID_SysKeyboard`, `GUID_SysMouse`, and slot GUIDs
matching `SYS_GAMEPAD_STATE` (230)), `EnumDevices` (`DI8DEVCLASS_ALL` /
`DI8DEVCLASS_POINTER` / `DI8DEVCLASS_KEYBOARD` / `DI8DEVCLASS_GAMECTRL`
and `DI8DEVTYPE_*` filters, A/W instance formatting), `GetDeviceStatus`.
**IDirectInputDevice8W/A** — REAL: `SetDataFormat` (`c_dfDIKeyboard`,
`c_dfDIMouse`, `c_dfDIMouse2`, `c_dfDIJoystick`, `c_dfDIJoystick2` via
size/guid heuristics), `Acquire`, `Unacquire`, `Poll`, `GetCapabilities`
(gamepad axes/buttons/POV caps), `GetProperty`/`SetProperty`
(`DIPROP_RANGE` axis scaling and `DIPROP_BUFFERSIZE` / `DIPROP_DEADZONE`),
`GetDeviceState` (routes keyboard/mouse to `SYS_WIN_GET_KEYSTATE` /
`SYS_WIN_GET_CURSOR` / `SYS_WIN_GET_MOUSE_DELTA`, and gamepads to
`SYS_GAMEPAD_STATE` (230) mapped into `DIJOYSTATE` / `DIJOYSTATE2` with
host contract coverage in `tests/host/test_dinput8_gamepad.cpp`), and
**REAL** force-feedback (`CreateEffect`, `EnumEffects`, `GetEffectInfo`,
`GetForceFeedbackState`, `SendForceFeedbackCommand`, and a 13-slot
`IDirectInputEffect` COM surface with a 16-slot per-device effect pool
routing constant/ramp/periodic force scaling through `SYS_GAMEPAD_RUMBLE`
(234), pinned by `tests/host/test_hid_rumble_ffb.cpp`).

### xinput1_4.dll  (~127 LOC) — `XInputGetState`, `XInputSetState`, `XInputGetCapabilities`, `XInputGetBatteryInformation`, `XInputGetKeystroke`, `XInputEnable`

**Bound to real hardware since 2026-08-05.** Every export issues
`SYS_GAMEPAD_STATE` (230) with a slot index (0..3) and receives a
44-byte kernel-owned wire snapshot of the `hid_gamepad` driver's
slot table. The DLL never hands the kernel report data — the
kernel is the only writer of gamepad state, and the syscall has no
write arm. The userland wire twin (`xinput_wire.h`) mirrors the
kernel twin in `kernel/subsystems/win32/input_syscall.h`; both
sides `static_assert` the 44-byte size, and the kernel rejects any
`rdx` that is not exactly that.

- `XInputGetState` — REAL. Maps the wire snapshot to
  `XINPUT_STATE`: packet number, button mask, both triggers, both
  thumbsticks. A disconnected slot, an out-of-range slot index, or
  a failed syscall all yield `ERROR_DEVICE_NOT_CONNECTED` (1167)
  with a zeroed state.
- `XInputGetCapabilities` — REAL. Maps the wire capability fields
  to `XINPUT_CAPABILITIES`. Motor strengths scale from the
  kernel's 8-bit values to XInput's 16-bit range by `* 257`, so
  `0xFF` maps exactly to `0xFFFF`. The flags filter argument is
  ignored because every DuetOS slot is a gamepad.
- `XInputSetState` — REAL. Validates `vibration != NULL` and slot bounds
  (`ERROR_BAD_ARGUMENTS` = 160), queries slot connection
  (`ERROR_DEVICE_NOT_CONNECTED` = 1167), honours the `XInputEnable` mute
  latch (driving `(0, 0)` while muted and restoring on re-enable), and
  dispatches motor speeds through `SYS_GAMEPAD_RUMBLE` (234, `kCapInput`)
  to the bound xHCI Interrupt-OUT / HID `SET_REPORT` sink (`xinput1_4.dll`
  and `xinput1_3.dll`; pinned by `tests/host/test_hid_rumble_ffb.cpp`).
- `XInputGetBatteryInformation` — GAP: the connection state is
  real, but every connected pad is reported `BATTERY_TYPE_WIRED` /
  `BATTERY_LEVEL_FULL`. No battery level is plumbed through the
  HID driver. Revisit with wireless receivers.
- `XInputGetKeystroke` — REAL. Per-slot (`0..3`) digital edge
  detection across all 14 buttons, 2 analog triggers (threshold
  30), and 2x8-way analog thumbsticks into a bounded `VK_PAD_*`
  ring queue (`userland/libs/common/duet_xinput.h`), with
  `XUSER_INDEX_ANY` (`0xFF`) round-robin polling,
  `ERROR_BAD_ARGUMENTS` rejection on invalid indices/NULL output,
  disconnect queue flush, `ERROR_EMPTY` (4306) when idle, and
  `ERROR_DEVICE_NOT_CONNECTED` (1167) when disconnected.
- `XInputEnable` — REAL. Atomic process-local mute latch
  (default enabled). While disabled (`enable == FALSE`),
  `XInputGetState` returns `ERROR_SUCCESS` with zeroed
  `XINPUT_GAMEPAD` fields while preserving `dwPacketNumber` and
  connection status, and `XInputGetKeystroke` suppresses new
  keydowns while cleanly releasing any held virtual keys.

The kernel side is host-tested by `tests/host/test_hid_gamepad.cpp`
and the gamepad arm of `XhciDescriptorSelfTest` at boot; the wire
ABI is pinned by `tests/host/test_xinput_wire.cpp`, the mute latch
and `VK_PAD_*` keystroke queue are host-tested by
`tests/host/test_win32_srw_and_xinput.cpp`, and the `xinput_smoke`
PE fixture exercises the DLL in the ring-3 battery, where the codes
it checks are the real connection state.

### xaudio2_8.dll  (~315 LOC) — `XAudio2Create`, `CreateAudioReverb`, `CreateAudioVolumeMeter`

**IXAudio2** vtable — REAL: CreateMasteringVoice,
CreateSourceVoice, StartEngine, StopEngine, RegisterForCallbacks /
UnregisterForCallbacks (engine callbacks get OnProcessingPassStart
/ End around each consumption pass). **IXAudio2SourceVoice** —
REAL: SetVolume, GetVolume, Start, Stop, SubmitSourceBuffer
(queues up to 64 buffers, PlayBegin/PlayLength honoured, a buffer
shorter than one frame or a PlayBegin past its end is
`XAUDIO2_E_INVALID_CALL`; a started
voice consumes the queue in order through the duet_audio_mix graph
into `SYS_AUDIO_WRITE`), FlushSourceBuffers, GetState (packed
20-byte `XAUDIO2_VOICE_STATE`), DestroyVoice; the voice callback
gets OnVoiceProcessingPassStart (BytesRequired 0) / End around each
consumption pass and OnBufferStart / OnBufferEnd / OnStreamEnd per
buffer. FlushSourceBuffers reports every dropped buffer through
OnBufferEnd; called from a callback it keeps only a buffer still in
its OnBufferStart (from OnBufferEnd / OnStreamEnd that buffer is
already done, so the whole remaining queue is flushed). No engine
thread: consumption runs synchronously in Start and Submit, so
**every callback runs on the app thread that called Start or
SubmitSourceBuffer**. An app that holds a lock across Submit and
takes the same lock in its voice or engine callback deadlocks here
(on Windows the callbacks come from the XAudio2 engine thread, so
that pattern only blocks briefly). A Submit / Start / Stop from
inside a callback is folded into the running pass, never re-entered.
`LoopBegin` / `LoopLength` / `LoopCount` (including `LoopBegin < PlayBegin`
when `LoopBegin + LoopLength > PlayBegin`), `OnLoopEnd`, and `ExitLoop` are
implemented. GAP: because there is no engine thread, an `XAUDIO2_LOOP_INFINITE`
buffer plays at most one pass per `Start` / `SubmitSourceBuffer` drain and
stays parked at `queue_head` so an infinite loop never hangs the app thread.
`ExitLoop` arms exit so the parked buffer finishes one final pass (`OnLoopEnd`),
plays any post-loop tail, and completes (`OnBufferEnd` / `OnStreamEnd`) on the
next `Start` / `SubmitSourceBuffer` drain (or immediately when called from
inside `OnLoopEnd`). `Stop` pauses the voice without clearing a pending
`ExitLoop` (`ExitLoop -> Stop -> Start` still completes the loop on resume);
`FlushSourceBuffers` drops queued buffers and clears a pending `ExitLoop` when
no buffer remains active. Host test: `test_w3eg4_xaudio2`.

### dsound.dll  (~370 LOC) — `DirectSoundCreate{,8}`, `DirectSoundEnumerateA/W`, `GetDeviceID`

**IDirectSound8** vtable — REAL: SetCooperativeLevel,
CreateSoundBuffer. **IDirectSoundBuffer** — REAL: Lock, Unlock,
Play, Stop, GetCurrentPosition. STUB: audio actually plays
(same gating as XAudio2).

### ddraw.dll  (~380 LOC) — `DirectDrawCreate{,Ex}`, `DirectDrawEnumerateA/W`

**IDirectDraw7** vtable — REAL: SetCooperativeLevel,
SetDisplayMode (recorded but ignored), CreateSurface.
**IDirectDrawSurface7** — REAL: Lock, Unlock, Blt (COLORFILL).
STUB: hardware overlay, video memory paging, palette.

### d3dcompiler.dll  (~1 771 LOC) — `D3DCompile`, `D3DCompile2`, `D3DCreateBlob`, `D3DReflect`, `D3DDisassemble`

**Shipped and preloaded.** Front-ends a real in-process HLSL
compiler. REAL: a recursive-descent lexer/parser over a small HLSL
subset (struct decls, `cbuffer`, function defs, `+ - * /` /
unary-`-` / parenthesised / field-access / call / type-constructor
expressions) and a deterministic DXBC-shaped bytecode emitter
(`DXBC` magic + FNV-1a hash + SHEX/ISGN/OSGN/STAT chunks). Blobs
are wrapped in canonical `ID3DBlob` COM objects; a second compile
of identical source is byte-exact; `D3DReflect` round-trips the
blob; `DuetOS_D3DCompiler_PeekBlobMagic` exposes the magic for
smoke tests.

GAP: the emitted bytecode is **not executed** by the d3d11/d3d12
draw path — the rasterizer stays pass-through. STUB: texture /
sampler grammar, control flow, intrinsic library, optimisation.
`d3dcompiler_47.dll` (versioned alias) is not built today. See
[`wiki/subsystems/DirectX.md`](../subsystems/DirectX.md) for the
HLSL-subset narrative.

### vulkan-1.dll  (~1 043 LOC) — `vkGetInstanceProcAddr`, `vkCreateInstance`, `vkEnumeratePhysicalDevices`, …

**Shipped and preloaded.** Thin thunks over `SYS_VK_CALL`
(syscall 211) into the in-kernel Vulkan ICD
(`kernel/subsystems/graphics/graphics_vk.cpp`). REAL (v0 bind
set): `vkCreateInstance` / `vkDestroyInstance`,
`vkEnumeratePhysicalDevices`, `vkCreateDevice` /
`vkDestroyDevice`, `vkGetDeviceQueue`, `vkDeviceWaitIdle` /
`vkQueueWaitIdle`, `vkEnumerateInstanceVersion`, and the
string→fn-ptr `vkGetInstanceProcAddr` / `vkGetDeviceProcAddr`
lookup.

STUB: buffer/memory/image creation (needs user-mappable shared
memory), command-buffer record+submit, swapchain / surface / WSI,
SPIR-V module create. These return `VK_ERROR_INITIALIZATION_FAILED`
so a caller's `if (result != VK_SUCCESS) return;` early-exit works
cleanly — many apps then fall back to D3D11.

---

## 8. COM / automation

### ole32.dll  (~650 LOC, ~31 exports)

> **Status:** lightweight local COM runtime. `CoInitializeEx` /
> `CoUninitialize` track per-thread apartment mode and init depth;
> class lookup covers both static built-ins and process-local
> `CoRegisterClassObject` factories.

`CoInitialize{,Ex}`, `CoUninitialize`, `OleInitialize`,
`OleUninitialize` — REAL per-thread counters with
`RPC_E_CHANGED_MODE` on apartment-mode conflicts. `CoTaskMemAlloc`,
`CoTaskMemFree`, `CoTaskMemRealloc` — REAL (forward to
HeapAlloc / HeapFree).
`CLSIDFromString`, `IIDFromString`, `StringFromCLSID`,
`StringFromGUID2` — REAL. `CoCreateGuid` — REAL: RFC 4122 v4 GUID
from the kernel CSPRNG (`SYS_RANDOM_BYTES`); fails with
`HRESULT_FROM_WIN32(RPC_S_UUID_NO_ADDRESS)` if the kernel cannot
supply 16 bytes (no fallback generator; same in `ole32_32`). rpcrt4
`UuidCreate` (and `rpcrt4_32`) likewise: v4 UUID from
`SYS_RANDOM_BYTES`, `RPC_S_UUID_NO_ADDRESS` on failure;
`UuidCreateSequential` seeds its clock sequence/node the same way.
`CoGetClassObject`, `CoCreateInstance{,Ex}` — REAL for
registered in-process class factories plus built-in factory
registrations for StdComponentCategoriesMgr / FileOpenDialog /
FileSaveDialog; built-in instances expose safe `IUnknown` identity
only for now; unknown CLSIDs return `REGDB_E_CLASSNOTREG`.
`CoRegisterClassObject`, `CoRevokeClassObject` — REAL process-local
factory table. `RegisterDragDrop`, `RevokeDragDrop`,
`CoInitializeSecurity`, `CoSetProxyBlanket` — compatibility success
facades. `CoGetMalloc`, `GetRunningObjectTable`,
`CreateStreamOnHGlobal`, `GetHGlobalFromStream` — STUB.

**MISSING entirely:** cross-process apartments, RPC marshalling,
OBJREFs, monikers, structured storage (StgCreateStorageEx, etc.),
persistent COM, classic OLE embedding, and a functional IFileDialog /
native picker method surface behind the FileOpenDialog/FileSaveDialog
registrations.

### oleaut32.dll  (~190 LOC, ~10 exports)

The export list in `kernel/CMakeLists.txt` fixes these import ordinals.

| Ordinal | Export |
| ---: | --- |
| 2 | `SysAllocString` |
| 3 | `SysReAllocString` |
| 4 | `SysAllocStringLen` |
| 6 | `SysFreeString` |
| 7 | `SysStringLen` |
| 8 | `VariantInit` |
| 9 | `VariantClear` |
| 10 | `VariantCopy` |
| 149 | `SysStringByteLen` |
| 150 | `SysAllocStringByteLen` |

`VariantInit`, `VariantClear`, `VariantCopy` — REAL for
24-byte x86-64 `VARIANT` / `PROPVARIANT` values (handles `dst == src`
self-copy, frees `VT_BSTR` in `VariantClear`, and deep-copies `VT_BSTR`
in `VariantCopy`).
`SysAllocString`, `SysAllocStringLen`,
`SysAllocStringByteLen`, `SysReAllocString`, `SysFreeString`,
`SysStringLen`, `SysStringByteLen` — REAL.

**MISSING:** type library API (LoadTypeLib, ITypeInfo),
IDispatch interface support, safe-array API beyond basics.

---

## 9. Major DLLs we don't ship at all

A real Windows app reaches into far more DLLs than the 44 we
ship. Here's what's *not* shipped — grouped by what would unlock
if we did. PE imports of these names fail at PeLoad today. DLLs we
**do** ship — including `vulkan-1.dll` and `d3dcompiler.dll` — are
covered in [§7 (DirectX surface)](#7-directx-surface-peer-of-win32-7000-loc)
above and are deliberately absent from this list.

### Graphics / media

- **mfplat.dll** / **mf.dll** / **mfreadwrite.dll** — Media
  Foundation (video / audio playback, capture). Needed for
  any modern video app.
- **wmvcore.dll** — Windows Media legacy.
- **wic.dll** / **windowscodecs.dll** — Windows Imaging
  Component (PNG / JPEG / TIFF / GIF / HEIF decode/encode
  pipeline). Photo viewers + most image-loading apps.
- **d3d10.dll** / **d3d10core.dll** / **d3d10_1.dll** —
  Direct3D 10. Mostly subsumed by D3D11 callers but a few
  legacy apps still link these.
- **d3dcompiler_47.dll** — versioned alias of the shipped
  `d3dcompiler.dll` (see [§7](#7-directx-surface-peer-of-win32-7000-loc));
  available by adding `d3dcompiler_47` to the duetos_stub_dll
  list. Not built today.
- **d3dx*.dll** (d3dx9_43, d3dx10_43, d3dx11_43) — utility
  helpers (mesh loaders, texture loaders, math helpers).
  Many older games still depend on a specific d3dx version.
- **dxva2.dll** / **directxmath**-style helpers — STUB.
- **directcomposition.dll** — DComp surface tree. Modern
  Windows apps + Edge.
- **dwmcore.dll** — DWM internal helpers (we have dwmapi
  but not dwmcore).
- **opencl.dll** — OpenCL ICD loader.
- **printui.dll**, **winspool.drv**, **winspool.dll** —
  printing. Anyone calling PrintDocument loses.

### Audio / video runtime

- **mmdevapi.dll** — modern audio device enumeration.
- **avrt.dll** — AVRT / MMCSS for low-latency audio threads.
- **api-ms-win-mediafoundation-*.dll** — MF API set.
- **dxva2.dll** / **dxgi1_2..6** — newer DXGI revisions
  beyond what we wrap.
- **xinput9_1_0.dll**, **xinput1_2.dll** — older XInput
  revisions; we ship `xinput1_4.dll` and `xinput1_3.dll` (see §11c).

### Networking

- **mswsock.dll** — Winsock SPI provider, completion-port
  primitives (AcceptEx, ConnectEx, TransmitFile).
- **netapi32.dll** — SMB / NetBIOS / Net API.
- **dnsapi.dll** — Win32 DNS resolver.
- **wsock32.dll** — legacy Winsock 1.1.
- **rpcrt4.dll** — RPC runtime. Without it COM is dead.
- **fwpuclnt.dll** — Windows Filtering Platform.
- **iertutil.dll**, **urlmon.dll** — IE / shell URL helpers.
- **bits.dll** — Background Intelligent Transfer Service.

### Identity / security

- **ntdsapi.dll** — Active Directory client.
- **adsiext.dll**, **activeds.dll** — ADSI (Directory Services).
- **schannel.dll** / **ncrypt.dll** — TLS provider, modern
  crypto. We have crypt32 / bcrypt but not the SChannel
  SSPI provider.
- **netlogon.dll**, **kerberos.dll**, **msv1_0.dll** —
  domain auth.

### System / management

- **wbemcomn.dll**, **wbemprox.dll**, **wbemdisp.dll** —
  WMI client + provider. Lots of admin tooling.
- **mmcndmgr.dll**, **wmiprvse** — MMC + WMI host.
- **msi.dll** — Windows Installer. .msi packages can't run.
- **wuapi.dll**, **wuaueng.dll** — Windows Update.
- **sxs.dll** — side-by-side assembly resolution
  (fusion / WinSxS manifests). **Partially addressed
  (2026-07-30):** RT_MANIFEST resources are now parsed at
  PE load time (execution level, DPI awareness, SxS dependency
  names stored on `Process::manifest`). The runtime DLL
  resolution part (version-specific WinSxS directory lookup)
  is still missing — manifests pointing to specific
  common-controls versions still resolve via the flat SxS
  directory rather than version-keyed paths.
- **dbghelp.dll** — we have a stub-shaped one (§1).

### Shell / UX

- **shdocvw.dll**, **shdoc.dll** — IE shell hosting.
- **explorerframe.dll**, **propsys.dll** — Explorer.
- **mshtml.dll** — Trident HTML engine.
- **edgehtml.dll** / **chakra.dll** — Edge legacy.
- **windows.ui.xaml.dll**, **xaml.dll**, **TwinAPI.dll**,
  **windowsudk.dll** — UWP / WinUI / WinRT layer.
  Without these, every modern Windows app fails to start.

### Speech / accessibility / IME

- **sapi.dll** — SAPI5.
- **oleacc.dll**, **uiautomationcore.dll** — accessibility.
- **msctf.dll** — Text Services Framework. (`imm32.dll` is now shipped; see §11c.)

### Storage / removable / device

- **fltlib.dll** — filter manager.
- **virtdisk.dll** — VHD/VHDX support.
- **devmgr.dll** — Device Manager.
- **portabledeviceapi.dll** — Windows Portable Devices.

### Misc commonly-imported

- **cabinet.dll** — CAB compression.
- **cryptui.dll**, **wintrust.dll** — Authenticode UI / cert
  trust verification (without wintrust, no signed-PE check).
- **mscoree.dll** — .NET Framework runtime entry. Without it
  no managed (CLR) executables run.
- **clr.dll**, **mscorlib.dll**, **System.dll** — .NET BCL
  pieces; same gating.
- **vbscript.dll**, **jscript.dll** / **jscript9.dll** — WSH
  script engines.
- **scrobj.dll** — script-component runtime.
- **pdh.dll**, **pdhui.dll** — Performance Counters.
- **wevtapi.dll** — Windows Event Log API.
- **dxgidebug.dll** — DXGI debug runtime (we expose
  DXGIGetDebugInterface but the real debug DLL is separate).
- **api-ms-win-crt-*-l1-1-0.dll** — UCRT API-Set DLLs: REAL as
  forwarders. `kernel/loader/apiset_static.cpp` maps every
  `api-ms-win-crt-*-l1` contract (conio, convert, environment,
  filesystem, heap, locale, math, multibyte, private, process,
  runtime, stdio, string, time, utility) to the single
  `ucrtbase.dll`, so PEs importing through the API-set names
  resolve. No separate shim DLLs exist on disk.

---

## 10. Major Win32 features missing

### Foundational

- **HLSL / DXC compiler** — `D3DCompile` / `D3DCompile2` are
  real in `userland/libs/d3dcompiler/`: lex + parse + DXBC-
  shaped blob emission. `D3DCompileFromFile` and the full DXIL
  toolchain are still missing, and the d3d11/d3d12 draw path
  still ignores the bytecode (closest the GPU gets is the
  pass-through rasterizer in `dx_raster.h`).
- **Real GPU drivers** — DXGK / WDDM, vendor-specific kernel
  miniports (NVIDIA, AMD, Intel). Our "GPU" is a CPU
  rasterizer.
- **Full COM apartments** — STA / MTA / NTA models, message
  filtering, marshalling, OBJREFs, SCM activation.
- **RPC** — Microsoft RPC runtime, MIDL-generated stubs,
  ALPC transport. Without RPC, most Windows IPC dies.
- **NT Kernel APC / DPC mechanisms** — we have a different
  kernel; the NT-shaped APC API is a STUB.
- **Object Manager / NT namespace** — `\??`, `\Device`, `\KernelObjects`
  paths. Most NtCreate* calls don't actually traverse these.
- **PE manifest / SxS resolution** — **parsing landed
  (2026-07-30):** RT_MANIFEST is extracted and parsed at PE load
  time; execution level, DPI awareness, long-path-aware, and SxS
  dependency names stored on `Process::manifest`. Multi-version DLL
  resolution (version-keyed WinSxS directory lookup) is still
  missing; apps that depend on a specific common-controls manifest
  fall back silently to v5.

### Graphics specifics

- **Z-buffer** — D3D depth-stencil binding + test.
- **Texture sampling** — D3D shader resource views,
  sampler states applied in raster.
- **Render-target formats beyond BGRA8** — no R8 / R16F /
  RGBA16F / depth formats.
- **MSAA / anti-aliasing** — every triangle is integer-pixel
  fill.
- **Blending** — `OMSetBlendState` is a no-op; alpha blending
  not honoured by the rasterizer.
- **Compute** — `Dispatch`, UAVs, structured buffers — STUB.
- **Indirect draws** — `DrawInstancedIndirect` etc. — STUB.
- **Multi-stream input layouts** — both D3D11 and D3D12 honour
  all 32 slots: the PSO / input-layout records each element's
  `InputSlot`, the command list / context keeps a 32-entry
  `current_vb_address / size / stride` array, and `Draw*` /
  `DrawIndexed*` route each attribute to the right VB. The
  dx\_demo's `test_d3d12_multistream` covers POSITION on slot 0
  + COLOR on slot 3 end-to-end.
- **Tessellation** — hull / domain / GS shaders not run.

### Process / threading

- **Job objects** — PARTIAL. The unnamed v0 create/assign/query/
  membership/terminate/close path is real; named/opened Jobs, security,
  configured limits, kill-on-close, nesting, and a verdict-bearing
  multi-process QEMU profile are still GAP.
- **Token impersonation / RestrictedSids** — STUB.
- **DACL / SACL enforcement** — advapi32 `AccessCheck` and ntdll
  `NtAccessCheck` evaluate a caller-supplied DACL against a fixed
  userland token, but no kernel object carries a security descriptor:
  the kCap* kernel gate is the real ACL.
- **Async I/O** — `OVERLAPPED`, `IOCompletionPort`, the
  Wait-for-overlapped family — STUB.
- **APC delivery** — `QueueUserAPC` / `WaitForSingleObjectEx`
  alertable wait — STUB.
- **CreateProcessAsUser** / `CreateProcessWithLogon` — STUB.
- **Conditional variables** — `SleepConditionVariableSRW` (both
  exclusive and `CONDITION_VARIABLE_LOCKMODE_SHARED`),
  `SleepConditionVariableCS`, `WakeConditionVariable`, and
  `WakeAllConditionVariable` — REAL (backed by `WaitOnAddress` /
  `WakeByAddress*` in `userland/libs/common/duet_srwlock.h`).
- **Thread pools** — `TpAllocPool`, `TpAllocWork`, the whole
  vista-era thread-pool API — STUB.

### File system / device

- **File-system filters / minifilters** — STUB.
- **Reparse points / symbolic links** — STUB.
- **Mount points** — STUB.
- **Volume Shadow Copy Service** (VSS) — STUB.
- **Transactional NTFS** — STUB.
- **Sparse files** — STUB.

### Networking

- **Overlapped sockets / IOCP** — Core IOCP (`CreateIoCompletionPort`,
  `PostQueuedCompletionStatus`, `GetQueuedCompletionStatus`,
  `GetQueuedCompletionStatusEx`, `GetOverlappedResult`,
  `GetOverlappedResultEx`, and `WSARecv`/`WSASend` IOCP completion
  posting) is **REAL** on PE64 and PE32; file-backed async `ReadFile`/`WriteFile`
  overlapped completion remains DEFERRED.
- **WSAEventSelect** event mode — STUB.
- **TLS via SChannel** — MISSING (we have OpenSSL-style
  primitives in bcrypt but no SSPI provider).
- **HTTP/2**, **HTTP/3** — STUB.
- **WebSocket** beyond the WinHTTP shape — STUB.
- **Network adapter mutate** — STUB.
- **NDIS protocol drivers / WFP filtering** — STUB.

### Audio / video

- **Real audio output** (HDA mixer) — STUB silent.
- **Audio capture** — STUB.
- **MIDI** — STUB.
- **Webcam / WIA / MediaCapture** — STUB.
- **Hardware video decode** (DXVA2 / D3D11 video) — STUB.

### .NET / WinRT

- **CLR runtime** — MISSING entirely. Managed PEs don't load.
- **WinRT activation** — MISSING. UWP apps don't load.
- **WinUI / XAML** — MISSING.
- **API Sets** — partially: ucrtbase exists but the
  api-ms-win-* forwarders don't.

### Window manager / desktop

- **Modal dialogs** — x64 user32 invokes the dialog procedure and pumps messages
  until dismissal. Dialog-unit scaling, tab navigation and child control behavior
  remain limited (see the user32 section).
- **Menus** — `CreatePopupMenu` / `AppendMenu` /
  `TrackPopupMenu` / `DestroyMenu` and the surrounding
  property/state queries are REAL. `GetMenu` / `SetMenu`
  (per-HWND HMENU store) and `GetSystemMenu` (synthesized +
  cached standard system menu) are now REAL; `DrawMenuBar`
  triggers a real window redraw but the compositor paints no
  non-client menu band yet (item glyphs unpainted — GAP).
  `LoadMenu` remains a stub (needs the `.rsrc` loader).
  Submenu marshaling, exclude-rect, and concurrent popups
  across PEs are documented v0 GAPs — see the Menus row in
  the per-method inventory above.
- **MDI** (multiple-document interface) — STUB.
- **Hooks** (CBT, mouse, keyboard, journal) — STUB.
- **Drag and drop** (`DoDragDrop`, IDropTarget) — STUB.
- **Common controls v6** (ListView, TreeView, Toolbar,
  Rebar, etc.) — STUB.
- **Real outline fonts / DirectWrite glyph runs** — STUB
  (we render only the kernel's 8x8 bitmap font).
- **System tray / shell notification icons** — STUB.

### Identity / policy

- **LSA / Kerberos / NTLM / Negotiate** — STUB.
- **Group Policy** — STUB.
- **Active Directory client** — MISSING.
- **CredUI** — STUB.
- **Smart card / PIV** — MISSING.
- **Cert chain validation** — STUB.
- **UAC** — STUB (everything runs in the same security
  context; kCap* gating is per-process).

### Tooling / instrumentation

- **ETW (Event Tracing for Windows)** — `EventRegister` /
  `EventWrite*` / `EventEnabled` / `EventSetInformation` run an
  in-process provider/session registry with a bounded event ring
  (`advapi32`, `advapi32_32`); the per-process `ignore_etw` app-compat
  flag (`<exe>.duetcompat`, `SYS_COMPAT_QUERY` bit 1) turns them into
  success no-ops. `tdh.h` decoding — MISSING (no `tdh.dll`).
- **PerfMon** — STUB.
- **WMI** — STUB.
- **Windows Error Reporting** — STUB.

---

## 11. NT subsystem / kernel-side gaps

The x64 Win32 runtime has the following memory and scheduling behavior.

- The default heap starts at 64 pages (256 KiB), with 16-byte alignment. A
  cleanly exhausted heap grows by at least 64 pages per expansion, up to
  `kWin32MaxDefaultHeapPages` (4096 pages, 16 MiB). Corrupt metadata stops
  allocation without growth. Extra heaps keep their fixed mappings.
- `Win32Vmap` manages the 256 MiB window `[0x40000000, 0x50000000)`. A large
  `MEM_RESERVE` can be populated by incremental sub-range `MEM_COMMIT` calls
  of up to 16 MiB each. Regions of up to 32 pages retain exact per-page commit
  and guard tracking.
- Win32 threads have private TEBs. Stack growth updates the current TEB’s
  `NT_TIB.StackLimit` to the lowest committed address. The scheduler saves and
  restores per-task FPU state using XSAVE or FXSAVE. Application processors
  initialize CR4 and, for XSAVE, XCR0 before running tasks.

This doc focuses on the user-mode DLL surface. The kernel-side
NT subsystem (`kernel/subsystems/win32/`) has its own gap list;
see [`wiki/subsystems/Win32-PE-Subsystem.md`](../subsystems/Win32-PE-Subsystem.md)
and the live counter:

```
[win32] ntdll bedrock coverage: 50 / 292 (generated table = 50)
[win32] ntdll full-table entries: 489
```

The 489 is "every NT syscall on the target Windows version";
50 is the count of Nt* calls with real kernel-side routing
through `nt_coverage.cpp`. The rest return
STATUS_NOT_IMPLEMENTED via `NtReturnNotImpl`.

The split is intentional: every Nt* name resolves at PE load
(import never fails), but only the 50 reach a real syscall
handler. Filling out NT coverage is a long-tail track —
rolling rows from "STATUS_NOT_IMPLEMENTED" to "real" is what
slowly closes the gap with real Windows.

---

## 11b. i386 (PE32) companion DLL set

The kernel preloads a parallel set of i386 (PE32, Machine=0x014C,
OptHdrMagic=0x10B) DLLs into every PE32 process's address space.
They are companions to the 44 PE32+ (x86_64) DLLs listed in section
1; the file basenames inside the build tree differ
(`<dll>_32.dll` source, `<dll>.dll` output, set via
`/out:` basename so the Export Directory's Name field matches the
i386 importer's descriptor). Sources live in
`userland/libs/<dll>_32/`.

Today's i386 surface (539 exports, 13 DLLs) — counted from the
`.def` EXPORTS sections, not estimated:

| DLL          | Exports | Source                                |
|--------------|---------|---------------------------------------|
| kernel32     | 121     | `userland/libs/kernel32_32/`         |
| msvcrt       | 80      | `userland/libs/msvcrt_32/`           |
| user32       | 155     | `userland/libs/user32_32/`           |
| gdi32        | 47      | `userland/libs/gdi32_32/`            |
| advapi32     | 71      | `userland/libs/advapi32_32/`         |
| comctl32     | 5       | `userland/libs/comctl32_32/`         |
| comdlg32     | 1       | `userland/libs/comdlg32_32/`         |
| crypt32      | 10      | `userland/libs/crypt32_32/`          |
| iphlpapi     | 4       | `userland/libs/iphlpapi_32/`         |
| shell32      | 2       | `userland/libs/shell32_32/`          |
| shlwapi      | 1       | `userland/libs/shlwapi_32/`          |
| ws2_32       | 41      | `userland/libs/ws2_32_32/`           |
| bcrypt       | 1       | `userland/libs/bcrypt_32/`           |

The set was sized to cover NetSurf 3.11's 446-import surface; the
function-level audit lives in the git log entry for that slice.

Most exports are safe-ignore stubs. The non-trivial real
implementations:

- `ws2_32_32` drives the kernel socket pool via SYS_SOCKET_OP
  (the same path the PE32+ ws2_32 uses), so PE32 callers get
  real DNS / TCP. `htons` / `ntohs` / `htonl` / `ntohl` are
  real bit-swaps. `inet_addr` / `inet_ntoa` parse real dotted-
  quad strings.
- `kernel32_32` covers full process / thread / heap / time /
  module surface with real syscall trampolines for the
  syscall-backed entries (GetCurrentProcessId, GetTickCount,
  Sleep, etc.) and sentinel returns for the pseudo-handles.
  The static-MSVC-CRT startup path is now covered (added
  2026-06-17, driven by a real 32-bit PE32 application running
  to its CRT): `OutputDebugStringA` (→ debug sink),
  `GetVersionExA` (XP/NT), `Tls{Alloc,Free,GetValue,SetValue}`,
  `GetACP`/`GetOEMCP`/`GetCPInfo`/`IsValidCodePage`,
  `HeapCreate`/`HeapDestroy` (alias the process heap),
  `GetEnvironmentVariableA`, `GetModuleFileNameA`,
  `VirtualQuery` (synthetic MBI), `FlushInstructionCache`.
  Same slice fixed `GetModuleHandleA`, which had been wired to
  the wrong syscall (79 = SYS_WIN_SET_CURSOR instead of 172 =
  SYS_DLL_BASE_BY_NAME) and returned a garbage base — it now
  returns the real EXE/DLL image base, also fixing
  `GetModuleHandleW`/`LoadLibraryA`/`LoadLibraryW`. With this
  surface a static-CRT PE32 clears heap/TLS/locale/SEH-directory
  init and reaches its own application code.
- `kernel32_32` **heap / timing / module resolution were calling the
  wrong syscalls entirely** until 2026-07-26. Six literals across the
  32-bit and 64-bit kernel32 named one syscall in a comment and called
  another:

  | export | called | which is | now |
  |---|---|---|---|
  | `Sleep` | 11 | `SYS_HEAP_ALLOC` | `SYS_SLEEP_MS` 19 |
  | `GetTickCount` | 70 | `SYS_WIN_GET_RECT` | `SYS_PERF_COUNTER` 13 |
  | `HeapAlloc` | 71 | `SYS_WIN_SET_TEXT` | `SYS_HEAPEX_ALLOC` 194 |
  | `HeapFree` | 72 | `SYS_WIN_TIMER_SET` | `SYS_HEAPEX_FREE` 195 |
  | `GetProcAddress` | 80 | `SYS_WIN_SET_CAPTURE` | `SYS_DLL_PROC_ADDRESS` 57 |
  | `CreateWaitableTimerW` (64-bit) | 33 | `SYS_EVENT_WAIT` | `SYS_EVENT_CREATE` 30 |

  None failed loudly — `Sleep` returned instantly while leaking an
  `ms`-byte allocation per call, `GetTickCount` returned a status flag
  rather than a time, and `GetProcAddress` returned a captured-window
  handle cast to `FARPROC`. `GetProcessHeap` also returned a made-up
  `0x12340000` sentinel that `Win32HeapResolveHandle` rejects; it
  returns `0x50000000` now, matching the 64-bit sibling. The heap uses
  the handle-aware **HEAPEX** family (194-197), not the legacy
  `SYS_HEAP_ALLOC`/`FREE` pair, because only HEAPEX carries the heap
  handle the static MSVC CRT allocates through. `HeapSize` (was a
  hardcoded 0) and `HeapReAlloc` (allocated fresh and **did not copy**,
  silently losing data on every CRT realloc) are real now too.

  Guarded by the `win32_syscall_numbers` hosted CTest — see below.
- `kernel32_32` **file I/O is REAL** (added 2026-07-26, the next
  rung after CRT startup — an application that reaches its own
  code opens its own data files). `userland/libs/kernel32_32/`
  `kernel32_32_fs.c` translates `CreateFileA`/`CreateFileW`
  (SYS_FILE_OPEN 20 / SYS_FILE_CREATE 44), `ReadFile` (21),
  `SetFilePointer` (23), `GetFileSize`/`GetFileSizeEx` (24) and
  `GetFileAttributesA`/`W` (SYS_FILE_QUERY_ATTRIBUTES 151) onto the
  same cap-gated syscalls the 64-bit `kernel32_io.c` uses;
  `WriteFile` routes opaque kernel file handles (low tag 0x100..0x10F,
  generation bits 12..30) to
  SYS_FILE_WRITE (43) and `GetFileType` reports FILE_TYPE_DISK for
  them. `CreateFile*` honours `dwCreationDisposition` against the
  two primitives the kernel provides, which is more than the 64-bit
  `CreateFileW` does today (it ignores the disposition and always
  opens). Same slice fixed `CloseHandle`, which dispatched syscall
  4 — SYS_STAT, not SYS_CLOSE (there is no SYS_CLOSE) — so every
  close stat'ed a wild pointer, returned FALSE, and leaked the
  handle slot until process exit; it is SYS_FILE_CLOSE (22) now.
  Per-entry-point GAPs (truncation, 64-bit offsets, overlapped
  I/O, UTF-16 transcode) are listed below and marked in-source.
- `user32_32` and `gdi32_32` are **REAL** as of 2026-07-28 — the
  USER32 rung of the PE32 ladder. Before that slice, every export in
  both files returned a constant and **neither file issued a single
  syscall**: `RegisterClassA` discarded `lpfnWndProc` and returned a
  fake atom 1, `CreateWindowExA` returned NULL, and `GetMessageA`
  returned 0 forever. A PE32 that cleared CRT startup created no
  window, received no message, and spun quietly without ever
  faulting. A present-but-lying export is worse than a missing one:
  a missing import leaves a debuggable `[win32-32miss]` sentinel,
  this left silence.

  Both now drive the same ~40 `SYS_WIN_*` / `SYS_GDI_*` handlers
  (58..100, 65-68/74-76) their 64-bit siblings do. `user32_32` splits
  across `user32_32.c` (class table, window lifecycle, message pump,
  long slots) and `user32_32_misc.c` (geometry, paint, focus, input,
  caret, clipboard, timers); `gdi32_32` gained the objects and draw
  calls. What is real: class registration storing a live WNDPROC,
  window create/destroy/show/move, the full pump (Get / Peek / Post /
  Dispatch / Send / PostQuitMessage), per-window long slots,
  invalidate/validate + BeginPaint/EndPaint, rects and metrics from
  the compositor, focus/activation, key state, cursor, capture,
  timers, clipboard, and the fill / frame / rect / ellipse / line /
  polyline / text / pixel primitives, plus off-screen MemDCs, bitmaps,
  `CreateDIBSection`, `CreateDIBitmap`, `SetDIBits`, `GetDIBits`,
  `BitBlt`, `StretchBlt`, and `CreateFont*` (wired onto kernel GDI
  syscalls `106..123`, `214`, `215`, `225` and `SYS_VIRTUAL_*`, with
  `user32_32`'s `DestroyIcon` freeing kernel `kGdiTagBitmap` handles
  via `SYS_GDI_DELETE_OBJECT`). The remaining GDI32 STUBs — `Arc`,
  `GetPixel`, `SetTextAlign`, `SetMapMode`, `GetObjectA/W`,
  `CreateRectRgnIndirect`, and custom cursor destruction — are marked
  in-source.

  Three i386-specific traps this port had to get right, each a
  silent-corruption bug if missed:

  1. **`MSG` is 28 bytes on i386; the kernel's wire struct is 32.**
     `CopyMsgToUser` blind-writes all 32 bytes to whatever pointer it
     is handed, so passing the caller's real `MSG*` through misaligns
     every field AND scribbles 4 bytes past the end of the caller's
     struct. Both pump entrypoints pass a local wire buffer and
     repack. `pe32_window` plants a canary immediately after its MSG
     and re-checks it on every drain iteration.
  2. **`WNDCLASS` and `WNDCLASSEX` have different i386 offsets.** On
     x86_64 the prepended `cbSize` shares the first 8-byte slot with
     `style`, so `lpfnWndProc` lands at offset 8 in both and the
     64-bit `RegisterClassExW` can legitimately forward to
     `RegisterClassW`. With 4-byte pointers there is no such padding:
     `cbSize` shifts every subsequent field by 4. The 32-bit port
     carries two structs.
  3. **`FillRect`, `FrameRect`, `DrawText`, `GetDC` and `BeginPaint`
     are USER32 exports, not GDI32.** Windows splits the drawing
     surface across the two DLLs by history, not by layer, and an
     importer resolves against whichever DLL Windows homes the symbol
     in. `FillRect` living only in `gdi32_32` sent `pe32_window`'s
     import to the NO-OP catch-all. Both DLLs now speak the shared
     handle ABI in `userland/libs/common/duet32_gdi_abi.h` — one
     definition of the HDC / brush / pen encodings, because both
     sides mint AND consume them.

  The WndProc callback needs no kernel mechanism, despite what
  `window_syscall.cpp`'s file header used to claim: the kernel stores
  the pointer in the `GWLP_WNDPROC` long slot and hands it back, and
  `DispatchMessage` makes a plain in-process indirect call in ring 3.
  That stale comment is corrected.
- `advapi32_32`'s **registry family is REAL** as of 2026-07-28, and it
  is the first Win32 front-end to reach the kernel-owned registry
  instead of carrying its own tree. Before this slice the DLL shipped
  four registry exports and all four were constant-returners:
  `RegOpenKeyExA` always reported ERROR_FILE_NOT_FOUND,
  `RegQueryValueExA` always reported a zero-byte REG_NONE, and
  `RegEnumKeyExA` always reported ERROR_NO_MORE_ITEMS. A PE32 that
  keeps settings in the registry saw an empty, unwritable hive.

  All 28 `Reg*` entry points now drive **SYS_REGISTRY (130)** —
  open / close / flush, query / set / delete value, key enumeration,
  value enumeration, and `RegQueryInfoKey`, in both A and W flavours,
  plus the `RegGetValue` convenience wrapper. That is the kernel's
  mutable tree: values persist through the sidecar pool to
  `REGISTRY.HIV`, and every mutation is cap-gated on `kCapFsWrite`
  inside `DoSetValue` / `DoDeleteValue`, so a sandboxed PE32 gets
  ERROR_ACCESS_DENIED rather than a silent write.

  Note this deliberately does NOT follow the PE32+
  `userland/libs/advapi32/advapi32.c`, which carries a private static
  registry that `kernel/subsystems/win32/registry.cpp` is kept in sync
  with by hand. CLAUDE.md's "one source of truth per resource" rule
  and the kernel tree's extra capabilities (mutability, persistence,
  cap-gating) both argue for the syscall; growing a third copy of the
  tree would have been the wrong direction. Unifying the 64-bit
  sibling onto SYS_REGISTRY is the obvious follow-on.

  Three limits, all marked in-source:

  1. **The kernel stores REG_SZ as NARROW ASCII** (`kRegKeys` spells
     `"DuetOS\0"` as 7 bytes, not 14). The W entry points therefore
     transcode on both edges — wide in on set, wide out on query — so
     an A caller and a W caller each see their own encoding and the
     stored form stays uniform. Non-ASCII is lossy. The 64-bit
     `RegQueryValueExW` hands its narrow bytes straight to a W caller
     and does not do this.
  2. **Key creation and deletion are REAL** (wired 2026-12-04).
     `RegCreateKeyEx{A,W}`, `RegCreateKey{A,W}`, and
     `RegDeleteKey{A,W}` now drive `SYS_REGISTRY (130)`
     `kOpCreateKey = 10` and `kOpDeleteKey = 11` (staging `u64`
     out-handles as 4-byte-aligned `u32` pairs for `duet_syscall6`),
     reporting exact `REG_CREATED_NEW_KEY` (1) /
     `REG_OPENED_EXISTING_KEY` (2) dispositions.
  3. **Eight open keys per process** (`Process::kWin32RegistryCap`).
     A caller that closes what it opens is unaffected.
- `kernel32_32`'s **environment variable family is REAL** (2026-12-04,
  `kernel32_32_env.c` + `kernel32_32_envtable.h`):
  `GetEnvironmentVariable{A,W}`, `SetEnvironmentVariable{A,W}`,
  `ExpandEnvironmentStrings{A,W}`, `GetEnvironmentStrings{,A,W}`, and
  `FreeEnvironmentStrings{A,W}` back onto a spinlock-guarded
  process-local table seeded with WoW64 defaults
  (`PROCESSOR_ARCHITECTURE=x86`, `PROCESSOR_ARCHITEW6432=AMD64`) plus
  `kProcEnvVa` merge and private `HeapAlloc` block snapshots.
- `ole32_32`'s **COM class registry is REAL** (2026-12-04, `ole32_32.c`
  + `ole32_32_clsreg.h`): `CoRegisterClassObject`, `CoRevokeClassObject`,
  `CoGetClassObject`, `CoCreateInstance`, and `CoCreateInstanceEx` use
  `__stdcall` 32-bit COM vtables with a 16-slot in-process class table
  (retaining `AddRef`/`Release` on registered factories) plus
  `HKCR\CLSID\{...}\InprocServer32` fallback over `SYS_REGISTRY (130)`
  + `DllGetClassObject` (`GAP:` `REGCLS_SINGLEUSE` behaves as
  `MULTIPLEUSE` and `REGCLS_SUSPENDED` is not honoured). Verified by
  `tests/host/test_wow64_parity.cpp` and `pe32_smoke`.

  An i386 codegen trap is pinned in the source and is worth knowing
  before touching any six-argument syscall site in a `_32` DLL: an
  `unsigned long long` local wants 8-byte alignment, the incoming
  `__stdcall` frame guarantees only 4, and clang realigns the stack —
  which pins EBP as a frame pointer. `duet_syscall6` needs EBP for
  arg6 once EAX/EBX/ECX/EDX/ESI/EDI are bound, so the whole TU fails
  to compile with "inline assembly requires more registers than
  available". Every u64 the kernel writes is staged as a pair of
  4-byte-aligned u32s instead; the kernel copies those slots with
  `CopyToUser`, which is a byte copy with no alignment expectation.
- `advapi32_32`'s **token / SID tier is a deliberate facade**, and the
  reasons are written into `advapi32_32_sec.c`'s header rather than
  left to be re-derived. One call touches real authority:
  `AdjustTokenPrivileges` hands the caller's TOKEN_PRIVILEGES blob
  verbatim to **SYS_TOKEN_ADJUST (169)**, which maps privilege LUIDs
  to caps and refuses to ADD a cap the process does not hold — so the
  only directions it can move authority are "no change" and "less".
  `LookupPrivilegeValue` is a real name-to-LUID table whose values are
  the same ones `token_syscall.cpp`'s `LuidLowToCap` switches on.
  (The PE32+ sibling's `AdjustTokenPrivileges` returns TRUE without
  calling anything, and its `LookupPrivilegeValueW` returns LUID 1 for
  every name; the 32-bit pair is the more honest of the two.)

  Everything that would REPORT authority answers in the direction that
  cannot be parlayed into any: `GetTokenInformation` fails closed
  (`FALSE` + `ERROR_NOT_SUPPORTED`) on `TokenIntegrityLevel` and
  unimplemented info classes while reporting not-elevated /
  `TokenElevationTypeDefault` on elevation queries, and
  `CheckTokenMembership` always reports not a member.
  `OpenProcessToken` / `OpenThreadToken` fail closed with
  `ERROR_NOT_SUPPORTED` for non-self handles and hand back the same
  `0x1000` pseudo-token sentinel the 64-bit sibling uses for self. The SID and ACL builders
  (`AllocateAndInitializeSid` from a bounded 8-slot pool, `FreeSid`,
  `GetLengthSid`, `IsValidSid`, `EqualSid`, `InitializeAcl`, …) are
  exact structure work on caller memory — nothing in DuetOS consumes a
  SID or an ACL to grant authority, so building one is a data
  operation, not a privilege operation. ETW (`EventRegister` /
  `EventWriteTransfer` / …) succeeds and drops every event; there is
  no trace sink.
- `user32_32` grew the **computation + window-query tier** in the same
  2026-07-28 batch (155 exports, up from 87). Real: the `Char*`
  family, the whole RECT algebra (`PtInRect`, `IntersectRect`,
  `UnionRect`, …), `GetSysColor` / `GetSysColorBrush`, `IsWindow`,
  `GetWindow` (→ SYS_WIN_GET_RELATED), `FindWindowA/W` (→
  SYS_WIN_FIND), `SetParent` (→ SYS_WIN_SET_PARENT),
  `MapWindowPoints`, and `SystemParametersInfo`'s SPI_GETWORKAREA.
  `CreateWindowEx` now installs the real parent link instead of
  discarding its `hWndParent`.

  `GetWindowText` / `GetClassName` / `GetDlgItem` are backed by a new
  per-window record table, because the compositor stores a title but
  exposes no read-back op and has no class concept at all. The table
  also records a child's control id — `CreateWindowEx`'s `hMenu`
  argument under WS_CHILD — which makes the **dialog ITEM surface
  real**: `GetDlgItem`, `SetDlgItemText`, `GetDlgItemText`,
  `SendDlgItemMessage`, `CheckDlgButton`, `IsDlgButtonChecked`,
  `CheckRadioButton`, `SetDlgItemInt`, `GetDlgItemInt`,
  `GetDlgCtrlID`. GAP: the records are per-process, so a title set by
  another process reads back empty.

  The PE32 dialog manager resolves numbered and named dialog templates.
  `DialogBoxParamA/W` run the modal path and `CreateDialogParamA/W` create
  modeless dialogs. `EndDialog` records the result for the modal caller.

  `EnableWindow` / `IsWindowEnabled` round-trip a per-window flag and
  fire WM_ENABLE, but the compositor does not consult it: a disabled
  window still receives input. Closing that needs an enabled bit in
  the kernel window record and a check in the input router.

  One ABI trap: `GetSysColorBrush` must NOT call
  SYS_GDI_GET_SYS_COLOR_BRUSH (128). That op returns a handle from the
  kernel's GDI object table, which is what the PE32+ `gdi32` consumes;
  the i386 pair uses the self-describing encoding in
  `userland/libs/common/duet32_gdi_abi.h`, where a brush IS its
  colour. Handing an i386 caller a kernel-table handle would make
  `FillRect` decode a garbage colour. The brush is minted locally from
  the palette colour returned by SYS_GDI_GET_SYS_COLOR (127).
- Both user32 implementations read PE resources in user space with
  `userland/libs/common/pe_resources.h`. The PE32 DLL implements
  `LoadStringW`, `LoadImageW` and accelerator translation. The x64
  satellite lookup and extended dialog-template support are described in §2.
- `msvcrt_32` provides real string + memory intrinsics
  (memcpy / strlen / strcmp / etc.), kernel-heap `malloc` / `free` /
  `realloc` (`SYS_HEAP_ALLOC`/`FREE`/`REALLOC`), and real stdio
  (`fopen` / `fclose` / `fread` / `fwrite` / `fseek` / `ftell` /
  `rewind` / `fgets` / `fputs` / `fgetc` / `fputc` / `fflush` /
  `feof` / `ferror`) over `SYS_FILE_*`.
  `kernel32_32`'s `GetStdHandle` checks `SYS_GET_INHERITED_STD` (191)
  first, and `Interlocked*` use `__atomic_*` SEQ_CST builtins.
- **The CRT-startup cluster and the sync / time / NLS surface landed
  2026-07-28**, sized off the measured demand across every 32-bit
  `.exe` under a stock `C:\Windows\SysWOW64` (count = distinct
  binaries importing a symbol the i386 set did not provide). The
  five heaviest are all CRT startup — `_except_handler4_common`,
  `_cexit`, `_XcptFilter`, `_controlfp` and `?terminate@@YAXXZ`, at
  ~228 importers each — and nothing 32-bit reaches `main()` without
  them. Because the kernel's flat Win32 thunk page is NOT mapped for
  PE32 images (`spawn.cpp` maps it for x86_64 only), the `_32` DLLs
  cannot alias a thunk; each of these is real code in the DLL.

  REAL (implements its contract):
  - `msvcrt_32`: `_cexit` / `_c_exit` walk a DLL-local LIFO atexit
    table that `_onexit` / `__dllonexit` / `atexit` register into
    (the x86_64 msvcrt thunk rows pin return-0, i.e. registration
    always fails, so `_cexit` had nothing to walk); `_lock` /
    `_unlock` are a 64-slot recursive TID-keyed spin lock;
    `?terminate@@YAXXZ` and `_purecall` abort; `_callnewh` reports
    "no new-handler"; `__wgetmainargs`; `_wcmdln`; `__iob_func`;
    `wcslen` / `wcschr` / `wcsrchr` / `_wcsicmp` / `_wcsnicmp` /
    `_ismbblead`; `memcpy_s` / `memmove_s` (including the
    zero-the-destination-on-violation half most reimplementations
    drop).
  - `kernel32_32`: `GetSystemTime` / `GetSystemTimeAsFileTime`;
    `QueryPerformanceCounter` / `QueryPerformanceFrequency`;
    `LocalAlloc` / `LocalFree`; the mutex / event / semaphore /
    wait set; real recursive `CRITICAL_SECTION` and `SRWLOCK`
    primitives (previously `Enter`/`LeaveCriticalSection` were
    no-ops); `CreateThread` (real WoW64 32-bit thread spawn via 3-arg
    `SYS_THREAD_CREATE` with `dwStackSize`, `TEB32` at `fs:[0]`, 32-bit TLS
    slots, and `kPerThreadExitStub32Off` natural-return stub), `ExitThread`,
    and `GetExitCodeThread`; `MultiByteToWideChar` /
    `WideCharToMultiByte` / `CompareStringW`; `FindClose`;
    `GetModuleHandleEx{A,W}` / `GetModuleFileNameW` /
    `LoadLibraryEx{A,W}` / `OutputDebugStringW`; `RaiseException`
    (dispatches `STATUS_*` through `ntdll_32!RtlRaiseException`) and
    `RtlUnwind`.
  - PE32 SEH3 / SEH4 + hardware fault dispatch (Wave 7, `userland/libs/common/duet_seh32.h`,
    `kernel/subsystems/win32/seh_dispatch.{h,cpp}`): `ntdll_32` exports real
    `KiUserExceptionDispatcher`, `RtlRaiseException`, `NtRaiseException`,
    `NtContinue` (`ZwContinue = NtContinue`), `RtlCaptureContext`, and `RtlUnwind`;
    `vcruntime140_32` (`_except_handler3`, `_except_handler4_common`) and
    `msvcrt_32` (`_except_handler4_common`, `_global_unwind2`, `_local_unwind2`,
    `_NLG_Notify`) walk `fs:[0]` frames, decode XOR'd SEH4 cookie/scope headers,
    run filters and `__finally` unwinds, and resume via `NtContinue`. Hardware
    `#PF`/`#DE` delivery for `CS=0x3B` builds `ExceptionRecord32`/`Context32` on
    the PE32 user stack (validated by `userland/apps/pe32_seh` in `smoke=ring3`
    and `tests/host/test_pe32_seh.cpp`).

  STUB (marked `// STUB:` in-tree, and deliberate — an import the
  loader cannot bind is wired to a stub that SYS_EXITs on first
  call, so a defined export that reports failure is what buys the
  caller its own error branch):
  - `kernel32_32::LoadResource` returns NULL — no PE
    resource-directory walker on the i386 path.

  GAP (correct on the happy path, documented limit):
  - `QueryPerformanceCounter` reports nanoseconds with a 1 GHz
    frequency, matching the x86_64 sibling, but the i386 syscall
    return path is 32 bits wide: `exceptions.S` hands a compat-mode
    caller back only `eax`, so `SYS_NOW_NS`'s 64-bit counter arrives
    truncated and wraps every ~4.295 s. `kernel32_32_qpc.h` rebuilds
    the high half in user space; the sequence is always monotonic
    and exact while the caller polls faster than the wrap period,
    but a process that lets more than ~4.295 s pass between two QPC
    calls under-reports by 4.295 s per missed wrap. Host-tested:
    `tests/host/test_kernel32_32_time.cpp`.
  - `GetSystemTimeAsFileTime` avoids the same truncation by NOT
    using `SYS_GETTIME_FT` (17), whose whole payload is in `rax`.
    It goes through `SYS_GETTIME_ST` (40) + `SYS_ST_TO_FT` (41),
    which move their payload through user pointers, so all 64 bits
    survive. This is the general rule for the i386 set: **a syscall
    that returns a 64-bit value in `rax` is unusable from PE32; use
    the out-pointer form or the value silently truncates.**
  - Named semaphores are process-local on i386.
    `SYS_NAMED_KOBJ_OPEN_OR_CREATE` (185) reads its `init` word as a
    u64 and the semaphore encoding packs `maximum` in the HIGH half;
    arg4 arrives zero-extended from `esi`, so a named semaphore
    created that way would have `max_count == 0` and reject every
    release. `CreateSemaphore*` therefore takes the unnamed
    `SYS_SEM_CREATE` (51) path plus a 16-entry process-local name
    table. Named mutexes and events (32-bit init words) do reach
    the kernel namespace and are shared across processes correctly.
  - `_controlfp` tracks the control word so the CRT's read-back is
    coherent but does not reprogram the x87 / SSE registers;
    `_XcptFilter` selects the caller's terminate path without
    running any unhandled-exception reporting; `HeapSetInformation`
    accepts known compatibility / corruption-termination classes and
    rejects unknown classes with `ERROR_INVALID_PARAMETER`; `DebugBreak`
    is a no-op (no
    `int3` — the trap would be unhandled and kill the guest, which
    is also what the x86_64 thunk table chose);
    `WaitForSingleObjectEx` ignores `bAlertable` (no 32-bit
    `QueueUserAPC` exists to be alerted by); `_vsnwprintf` consumes
    but does not render `%f` / `%e` / `%g`.

  **i386 struct-layout hazard, stated for the whole `_32` set.**
  Every caller-owned Win32 lock struct is half the size on i386
  because its fields are pointer-sized: `CRITICAL_SECTION` is 24
  bytes (40 on x86_64), `SRWLOCK` and `INIT_ONCE` are 4 bytes (8 on
  x86_64). The x86_64 siblings keep their private bookkeeping in
  `long long` slots; copying that shape would write 8 bytes into a
  4-byte `SRWLOCK` and corrupt whatever the guest placed after it —
  compiling clean and surfacing later as a wild fault. Every slot in
  `kernel32_32_sync.c` is a 32-bit `int`. This is the same class as
  the `MSG` (28 vs 32) and `WNDCLASSEX` offset traps recorded for
  `user32_32` above.
- `shlwapi_32::PathAppendA` walks the path and appends a
  separator — the only non-stub in the rest of the surface.
- `advapi32_32::SystemFunction036` and `bcrypt_32::BCryptGenRandom`
  return LCG entropy so consumers see non-zero bytes.

Live verification: `userland/apps/pe32_rich/pe32_rich.c` imports
one or two functions from each i386 DLL and prints a per-DLL
`[pe32-rich] <name> ok` line. Every ring3 boot exercises the
full chain.

Most of those lines only prove the IAT resolved. The
`[pe32-rich] kernel32-fileio ok` line is the exception: it asserts
observable kernel state end-to-end against `/etc/version` — the
returned handle is in the Win32 handle band, `GetFileType` says
FILE_TYPE_DISK, a backwards `SetFilePointer(-4, FILE_END)` lands
where it claims (proved by the following short read, not by the
return value alone), a negative seek from FILE_BEGIN is rejected,
and a read on the closed handle fails, which is what pins the
`CloseHandle` fix. A failure emits
`[ring3-pe32-rich] FAIL kernel32-fileio` plus a `step=NN` line
naming the assertion, and the PE-compat verdict scanner counts it.

Static checks (both run on any host, no cross-toolchain needed, and
both are registered in hosted CTest):

`python3 tools/test/check-syscall-numbers.py` parses the syscall enum
and verifies every literal in `userland/libs` that NAMES the syscall it
means, plus every `SYS_FOO = N` assertion in those sources. Against the
pre-2026-07-26 tree it reports 10 errors covering 7 of the 8 known
historical instances; against the current tree, 0. It deliberately does
not flag bare `SYS_FOO` mentions — prose legitimately names wildcards
(`SYS_WIN_*`) and syscalls that do not exist yet by design — and it
checks the number, not the argument registers.

`python3 tools/test/check-dll-def-exports.py`
cross-checks every `userland/libs/*/*.def` against the definitions
beside it, so an export added without an implementation is caught on
any host, with no cross-toolchain installed. The focused
`kernel32_32_exports_complete` CTest also runs the reverse-direction
check in strict mode for the DLL changed here, catching an implementation
that never reaches its export table. Hosted unit tests for the i386
pure cores: `tests/host/test_kernel32_32_paths.cpp` (path /
seek-resolution), `tests/host/test_kernel32_32_time.cpp` (the QPC
wrap-epoch extension in `kernel32_32_qpc.h`) and
`tests/host/test_kernel32_32_nls.cpp` (the code-page / collation core
in `kernel32_32_nls.h`).

Both i386 companion builders (`tools/build/build-kernel32-32-dll.sh`,
`build-msvcrt-32-dll.sh`) now glob every `.c` in their directory
rather than enumerating two sources, matching the generic
`build-stub-32-dll.sh`. Adding a TU to either DLL needs no
build-system edit; before this, a new TU compiled nowhere and every
export it defined came back as an `lld-link` "undefined symbol". The
CMake `DEPENDS` lists are globbed with `CONFIGURE_DEPENDS` for the
same reason — an enumerated dependency list would let an incremental
build keep a stale DLL, which is a quieter failure than a link error.

What's still GAP for the i386 set:

- No 32-bit Win32 thunks page. Unresolved PE32 imports point at
  the 64-bit catch-all VA (kWin32ThunksVa = 0x60000000), which
  is **unmapped** in PE32 ASs — so the call faults visibly.
  Adequate as a "loud fail" v0; a real 32-bit thunks page lets
  PE32s survive their first unresolved import.
- No 32-bit TEB. PE32 callers that dereference `fs:[0x18]` (TEB
  self-pointer) / `fs:[0x30]` (PEB) fault — fs base is the
  hidden GDT descriptor base, currently zero for PE32 user
  data.
- 32-bit `_chkstk` / `__chkstk` / `_alloca_probe` are REAL —
  `userland/libs/msvcrt_32/chkstk.S` walks ESP page by page,
  probes each page, then adjusts ESP per MSVC's canonical
  i386 chkstk algorithm.
- `kernel32_32` file I/O is REAL (above); the remaining known
  limits, each carrying a `// GAP:` marker in
  `kernel32_32_fs.c`:
  - **No truncation primitive.** `CREATE_ALWAYS` and
    `TRUNCATE_EXISTING` open the existing file instead of zeroing
    it, so a caller rewriting a shorter payload sees the old
    tail. Needs a kernel `SYS_FILE_TRUNCATE` (or an O_TRUNC flag
    on SYS_FILE_OPEN); the 64-bit path has the same hole.
  - **Offsets limited to 0..INT_MAX.** The i386 `int $0x80`
    wrapper returns a signed `int`, so a cursor with bit 31 set is
    indistinguishable from negative errno. The argument registers also
    cannot carry a 64-bit distance, so
    `SetFilePointer` rejects a non-zero
    `lpDistanceToMoveHigh` with ERROR_INVALID_PARAMETER and
    returns the new position's high dword as 0.
    `GetFileSize`/`GetFileSizeEx` are unaffected — the size comes
    back through a caller-supplied u64 slot, not a register.
    First bites on the multi-GB bundled-data rung.
  - **File-backed overlapped I/O & IOCP.** `ReadFile` / `WriteFile` reject a
    non-NULL `lpOverlapped` rather than silently behaving synchronously;
    meanwhile Wave 23 added real 32-bit `CreateIoCompletionPort`,
    `PostQueuedCompletionStatus`, `GetQueuedCompletionStatus`,
    `GetQueuedCompletionStatusEx`, `GetOverlappedResult`, and
    `GetOverlappedResultEx` in `kernel32_32_misc.c` / `kernel32_32.def`.
  - **UTF-16 paths narrow by low byte**, so a `CreateFileW` with
    non-Latin-1 characters gets a mangled name and an honest
    miss. Same as the 64-bit `CreateFileW`.
  - **`GetFileAttributes*` is FAT32-only**, because the kernel
    routes SYS_FILE_QUERY_ATTRIBUTES through
    `fs::routing::StatPathForProcess`. A ramfs path returns
    INVALID_FILE_ATTRIBUTES even though `CreateFileA` opens it.
    Fixed kernel-side, not here; identical on 64-bit.
- `msvcrt_32` stdio (`fopen`, `fclose`, `fread`, `fwrite`, `fseek`,
  `ftell`, `rewind`, `fgets`, `fputs`, `fgetc`, `fputc`, `fflush`,
  `feof`, `ferror`) is rebased onto `SYS_FILE_*` (`userland/libs/msvcrt_32/msvcrt_32_stdio.c`),
  resolving negative/relative seeks to non-negative `SEEK_SET` in
  user space and looping around the 4 KiB kernel I/O stage.
  Host ABI contracts for `gdi32_32_dib.h` and `msvcrt_32_stdio.h` are
  verified in `tests/host/test_pe32_surface_abi.cpp`.

## 11c. Complex Windows Apps & Games Expansion (2026-12)

The `feat/win32-complex-apps-games` branch expanded the shipped PE64 surface
by 11 embedded DLLs (bringing total shipped PE64 DLLs from 44 to 55) along with
loader, VM, SMP, and Vulkan SPIR-V upgrades validated against real Windows
binaries (`vkcube.exe`, `7zFM.exe`, `WinRAR.exe`, `python.exe` 3.12,
`UnityPlayer.dll` / `Black Ice.exe`, `UE3` `VNGame.exe` and `ShaderCompileWorker`).

### New shipped PE64 DLLs

- **`opengl32.dll`** (`0x10400000`, 110 exports + `wglGetProcAddress` GL 1.2..3.3 / WGL ARB/EXT resolver) — **REAL** WGL context lifecycle + software RGBA backbuffer rasterizer presenting via `SYS_VK_CALL` (`VkOp_PresentClient`), wired to `gdi32.dll` (`ChoosePixelFormat`, `DescribePixelFormat`, `GetPixelFormat`, `SetPixelFormat`, `SwapBuffers`).
- **`xinput1_3.dll`** (`0x103A0000`, 11 exports) — **REAL** shared XInput surface with canonical Windows ordinals `@2..@8, @100..@103` (`XInputGetState`, `XInputSetState`, `XInputGetCapabilities`, `XInputEnable`, `XInputGetStateEx`, etc.).
- **`hid.dll`** (`0x10360000`, 26 exports) — **STUB** HID device/preparsed-data/caps API (`HidD_GetHidGuid` returns canonical HID GUID; device queries fail closed).
- **`imm32.dll`** (`0x10370000`, 31 exports) — no IME is installed; the one input context keeps the open status, conversion status, composition form and candidate forms an app sets (getters return them; the form getters fail until set), and `ImmSetCompositionString` fails (no IME to carry it out). Host test: `test_w3eg4_imm32`.
- **`msimg32.dll`** (`0x10380000`, 5 exports) — **STUB** (`AlphaBlend`, `TransparentBlt`, `GradientFill`).
- **`powrprof.dll`** (`0x10390000`, 13 exports) — **STUB** power scheme / suspend-resume notification / capabilities API.
- **`gdiplus.dll`** (`0x103B0000`, 51 exports) — GDI+ startup/shutdown, graphics, pen/brush/path helpers; bitmaps own a straight-ARGB pixel store (`GdipCreateBitmapFromScan0` imports 24/32bpp scan0 data — copied, not aliased (GAP); `GdipBitmapGetPixel` / `SetPixel` bounds-checked; `GdipCloneImage` copies pixels). STUB: `GdipCreateBitmapFromHBITMAP` wraps the handle with fixed 16x16 dimensions and no readable pixels. Host test: `test_w3eg4_gdiplus`.
- **`wldap32.dll`** (`0x103C0000`, 16 canonical ordinal exports `@22..@301`) — **STUB** LDAP client entry points.
- **`faultrep.dll`** (`0x103D0000`, 3 exports) — **STUB** (`ReportFault`, `AddERExcludedApplicationA/W`).
- **`mpr.dll`** (`0x10320000`, 17 exports) — **STUB** `WNet*` network resource enumeration / connection helpers.
- **`riched32.dll`** (`0x10330000`, 2 exports) — **STUB** (`REExtendedRegisterClass`, `CreateTextServices`).

### Core DLL & runtime upgrades

- **Loader & SxS DLL startup:** Multi-module static TLS (`_tls_index`, per-module TLS arrays, runtime TLS callbacks) plus topologically sorted spawn-time SxS `DllMain(DLL_PROCESS_ATTACH)` execution via the `kV0TlsTrampVa` startup trampoline (`kernel/loader/pe_loader.cpp`).
- **Nested subdirectory `LoadLibrary`/`GetModuleHandle`:** `SYS_DLL_LOAD_FROM_PATH` (`kernel/syscall/syscall.cpp`) and `userland/libs/kernel32/kernel32_interlocked.c` accept safe normalized relative subpaths up to 127 bytes (e.g. `MonoBleedingEdge/EmbedRuntime/mono-2.0-bdwgc.dll`) on the process's SxS origin volume while keeping `/lib/` strictly flat leaf-only and rejecting `..`, `.`, `//`, `:`, leading/trailing `/`, and control characters.
- **64-bit high-VA `MEM_RESERVE` arena & 4-vCPU SMP shootdown safety:** Added a 16 GiB lazy-reserve high canonical arena (`kWin32VmapHighVa = 0x0000020000000000`) consuming zero physical frames until `MEM_COMMIT` (`kernel/proc/process.h`, `kernel/subsystems/win32/vmap_syscall.cpp`), and scoped task-context IRQ enablement around `ConfirmedUserTlbShootdown` in `kernel/mm/address_space.cpp` + `vmap_syscall.cpp` so multithreaded `VirtualProtect`/`VirtualFree`/`munmap`/`mprotect` never panic on 4 vCPUs.
- **Vulkan SPIR-V & pipeline shader retention:** SPIR-V executor (`ArrayStride` UBO reads, `Struct` member `BuiltIn::Position`, chained `OpAccessChain`, `OpDPdx`/`OpDPdy`) plus shader module retention across `vkDestroyShaderModule` while referenced by live `VkPipeline` objects.
- **Foundation & GUI DLL coverage:**
  - `ntdll.dll` / `kernel32.dll` / `kernelbase.dll`: `RtlPcToFileHeader` via `SYS_MODULE_BASE_BY_VA` (`207`), `InitializeProcThreadAttributeList` / `UpdateProcThreadAttribute` / `DeleteProcThreadAttributeList`, `CreateDirectoryA/W`, `CreateFileA/W` directory probing returning `ERROR_ACCESS_DENIED` (`5`), `FindFirstFileA/W` (`ERROR_FILE_NOT_FOUND`) & `FindNextFileA/W` (`ERROR_NO_MORE_FILES`), anchored in-place `.` / `..` path collapsing (`kernel32_collapse_dot_segments`), `PathCchSkipRoot` / `PathCchCombineEx`, and timer-queue/wait/thread/pipe/Pss helpers.
  - `vcruntime140.dll` / `ucrtbase.dll` / `msvcrt.dll`: `strchr`/`strrchr`/`wcschr`/`wcsrchr`, `__current_exception*`, `__std_type_info_destroy_list`; `ucrtbase` `ENOENT`/`_doserrno` on open/stat/unlink failure plus CPython string/runtime/env/fs/time/core-math exports; `msvcrt` C++ `operator new`/`delete` (`??2@YAPEAX_K@Z`, `??_U@YAPEAX_K@Z`, `??3@YAXPEAX@Z`, `??_V@YAXPEAX@Z`) and freestanding `sqrt`/`sqrtf`/`pow`/`powf`.
  - `user32.dll` / `gdi32.dll` / `comctl32.dll` / `advapi32.dll` / `ole32.dll` / `shlwapi.dll` / `winmm.dll` / `crypt32.dll`: child `WM_NCCREATE`/`WM_CREATE` dispatch & child paint chrome, `RT_MENU` `LoadMenuA/W`, real `CreateStatusWindowA/W`/`CreateToolbarEx`, `EnumDisplayDevicesA`/`EnumDisplaySettingsA`, `RawInput*`, `DisplayConfig*`, `MsgWaitForMultipleObjects`, `CoCreateGuid`, `PropVariantClear`/`Copy`, `waveIn*`/`waveOutGetDevCaps*`, and CryptoAPI/registry helpers.

## 12. Where to start filling things in

If you're picking up this doc and want a task: scan the STUB
rows above for ones whose **callers exist on disk**. Today's
short list:

1. **`SymGetLineFromAddr64`** in dbghelp — would let
   `process_smoke` print real source-line crash dumps.
2. **`ws2_32!WSARecv` overlapped path** — needs the IOCP
   slice (see Roadmap "IOCP for sockets").
3. **`d2d1!DrawText`** — wire DWrite's monospace metrics
   into the existing FillRect path so single-line text
   renders.

Each row is a small slice that flips one STUB / GAP to REAL
and adds a smoke / dx_demo coverage probe.

---

## 13. Cross-references

- [Win32 DLLs subsystem page](../subsystems/Win32-DLLs.md) —
  per-DLL narratives
- [DirectX page](../subsystems/DirectX.md) — DirectX-specific
  status + ASCII render dump
- [Win32 PE subsystem page](../subsystems/Win32-PE-Subsystem.md)
  — kernel-side NT routing
- [Roadmap](Roadmap.md) — multi-slice tracks
- [Design Decisions](Design-Decisions.md) — why specific
  things look the way they do
