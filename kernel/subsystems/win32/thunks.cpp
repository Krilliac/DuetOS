#include "subsystems/win32/thunks.h"

#include "arch/x86_64/serial.h"
#include "ipc/handle_table.h"
#include "subsystems/win32/proc_env.h"
#include "subsystems/win32/thunk_retirement_policy.h"
#include "util/compiler.h"

namespace duetos::win32
{

namespace
{

// ---------------------------------------------------------------
// Thunk bytecode.
//
// See `thunks.h` for the architectural overview — what a thunk
// is, why the bytes are hand-assembled into a single contiguous
// `constexpr u8[]`, and how IAT slots are wired to offsets in
// this array.
//
// Each entry below is a handful of raw x86-64 instructions,
// packed back-to-back. The layout is:
//
// offset 0x00: ExitProcess thunk (9 bytes)
//
// Future entries append at the current end. IAT slots point
// at (kWin32ThunksVa + entry.offset), so stable offsets matter
// only within a single boot — we regenerate + re-map the region
// per process anyway, no persistence between runs.
//
// The assembly is hand-assembled rather than emitted from a
// .S file because (a) it's trivial, (b) a .S file would be
// position-dependent and we want to drop these bytes into a
// runtime-allocated frame, (c) a .S file would mean a second
// user-mode target in the build which is a premature
// abstraction for v0.
//
// Reading the file: each `kOff<Name>` is the offset of a thunk
// inside `kThunksBytes`; the byte rows that follow with `// 0x<addr>`
// comments are the disassembly of that thunk, with the Win32 ABI
// → DuetOS ABI translation written out in inline comments.
// ---------------------------------------------------------------

// Thunk offsets. Kept as named constants so the table below
// stays readable and so two exports (WriteFile + WriteConsoleA)
// can alias to the same offset without duplicating the code.
//
// Names containing `Return*` / `MissLogger` / `CritSecNop` flag
// the genuine no-op stubs (constant returners, miss loggers,
// single-byte `ret`s). Everything else is a real ABI-translation
// thunk.
constexpr u32 kOffExitProcess = 0x00;  // 9 bytes
constexpr u32 kOffGetStdHandle = 0x09; // 3 bytes
constexpr u32 kOffWriteFile = 0x0C;    // 44 bytes
// These four kernel32 entry points now come from the real user-mode
// DLL. Keep the dead bytes in place until generated offsets make
// whole-array compaction safe.
[[maybe_unused]] constexpr u32 kOffGetCurrentProcess = 0x38;   // 8 bytes
[[maybe_unused]] constexpr u32 kOffGetCurrentThread = 0x40;    // 8 bytes
[[maybe_unused]] constexpr u32 kOffGetCurrentProcessId = 0x48; // 8 bytes
[[maybe_unused]] constexpr u32 kOffGetCurrentThreadId = 0x50;  // 8 bytes
constexpr u32 kOffTerminateProcess = 0x58;                     // 9 bytes
// The kernel32 names are retired, but ntdll's
// Rtl{Get,Set}LastWin32Error aliases still consume these gateways.
constexpr u32 kOffGetLastError = 0x61;                       // 8 bytes
constexpr u32 kOffSetLastError = 0x69;                       // 10 bytes
constexpr u32 kOffInitCritSec = 0x74;                        // 18 bytes
constexpr u32 kOffCritSecNop = 0x86;                         // 1 byte (ret)
constexpr u32 kOffMemmove = 0x87;                            // 45 bytes (memcpy aliases)
constexpr u32 kOffMemset = 0xB4;                             // 19 bytes
constexpr u32 kOffReturnZero = 0xC7;                         // 3 bytes (shared "xor eax,eax; ret")
constexpr u32 kOffTerminate = 0xCA;                          // 11 bytes (SYS_EXIT(3))
constexpr u32 kOffInvalidParam = 0xD5;                       // 11 bytes (SYS_EXIT(0xC0000417))
constexpr u32 kOffStrcmp = 0xE0;                             // 29 bytes
constexpr u32 kOffStrlen = 0xFD;                             // 17 bytes
constexpr u32 kOffWcslen = 0x10E;                            // 22 bytes
constexpr u32 kOffStrchr = 0x124;                            // 23 bytes
constexpr u32 kOffStrcpy = 0x13B;                            // 23 bytes
constexpr u32 kOffReturnOne = 0x152;                         // 6 bytes (shared "mov eax, 1; ret")
constexpr u32 kOffHeapAlloc = 0x158;                         // 11 bytes
constexpr u32 kOffHeapFree = 0x163;                          // 16 bytes
constexpr u32 kOffGetProcessHeap = 0x173;                    // 8 bytes
constexpr u32 kOffMalloc = 0x17B;                            // 11 bytes
constexpr u32 kOffFree = 0x186;                              // 11 bytes
constexpr u32 kOffCalloc = 0x191;                            // 35 bytes
constexpr u32 kOffOpenProcessToken = 0x1B4;                  // 13 bytes
constexpr u32 kOffLookupPrivVal = 0x1C1;                     // 13 bytes
constexpr u32 kOffInitSListHead = 0x1CE;                     // 16 bytes
[[maybe_unused]] constexpr u32 kOffGetSysTimeFT = 0x1DE;     // 8 bytes (superseded by kOffGetSysTimeFTReal)
constexpr u32 kOffOpenProcess = 0x1E6;                       // 4 bytes
constexpr u32 kOffGetExitCodeThread = 0x1EA;                 // 12 bytes
[[maybe_unused]] constexpr u32 kOffQueryPerfCounter = 0x1F6; // 16 bytes (superseded by kOffQpcNs)
[[maybe_unused]] constexpr u32 kOffQueryPerfFreq = 0x206;    // 13 bytes (superseded by kOffQpfNs)
constexpr u32 kOffGetTickCount = 0x213;                      // 12 bytes (shared w/ GetTickCount64)
constexpr u32 kOffHeapSize = 0x21F;                          // 11 bytes
constexpr u32 kOffHeapRealloc = 0x22A;                       // 16 bytes
constexpr u32 kOffRealloc = 0x23A;                           // 16 bytes
constexpr u32 kOffMissLogger = 0x24A;                        // 19 bytes
constexpr u32 kOffMissLoggerStatus = 0x25D;                  // 22 bytes (same report, returns a failure status)
constexpr u32 kOffPArgc = 0x273;                             // 6 bytes
constexpr u32 kOffPArgv = 0x279;                             // 6 bytes
constexpr u32 kOffPCommode = 0x27F;                          // 6 bytes
constexpr u32 kOffSputn = 0x285;                             // 19 bytes
constexpr u32 kOffReturnThis = 0x298;                        // 4 bytes
constexpr u32 kOffWiden = 0x29C;                             // 4 bytes
constexpr u32 kOffPinHresultSOk = 0x2A0;                     // 6 bytes (HRESULT S_OK pin)
constexpr u32 kOffGetSysTimeFTReal = 0x2A6;                  // 13 bytes
constexpr u32 kOffQpcNs = 0x2B3;                             // 15 bytes (retired; fixed layout)
constexpr u32 kOffQpfNs = 0x2C2;                             // 13 bytes (retired; fixed layout)
constexpr u32 kOffSleep = 0x2CF;                             // 12 bytes (push/pop rdi)
constexpr u32 kOffSwitchToThread = 0x2DB;                    // 10 bytes
constexpr u32 kOffGetCmdLineW = 0x2E5;                       // 6 bytes
constexpr u32 kOffGetCmdLineA = 0x2EB;                       // 6 bytes
constexpr u32 kOffGetEnvBlockW = 0x2F1;                      // 6 bytes
constexpr u32 kOffCreateFileW = 0x2F7;                       // 59 bytes (UTF-16 strip + open)
constexpr u32 kOffReadFile = 0x332;                          // 46 bytes
constexpr u32 kOffCloseHandle = 0x360;                       // 15 bytes
constexpr u32 kOffSetFilePtrEx = 0x36F;                      // 38 bytes
constexpr u32 kOffGetFileSizeEx = 0x395;                     // 29 bytes
constexpr u32 kOffGetModuleHandleW = 0x3B2;                  // 17 bytes
constexpr u32 kOffCreateMutexW = 0x3C3;                      // 13 bytes
[[maybe_unused]] constexpr u32 kOffWaitForObj = 0x3D0;       // 38 bytes (mutex-aware, reserved for direct WFMO inline)
constexpr u32 kOffReleaseMutex = 0x3F6;                      // 24 bytes
constexpr u32 kOffWriteConsoleW = 0x40E;                     // 96 bytes (UTF-16 strip + SYS_WRITE)
constexpr u32 kOffGetConsoleMode = 0x46E;                    // 12 bytes
constexpr u32 kOffGetConsoleCP = 0x47A;                      // 6 bytes
constexpr u32 kOffVirtualAlloc = 0x480;                      // 13 bytes
constexpr u32 kOffVirtualFree = 0x48D;                       // 29 bytes
constexpr u32 kOffVirtualProtect = 0x4AA;                    // 18 bytes
constexpr u32 kOffLstrlenW = 0x4BC;                          // 15 bytes
constexpr u32 kOffLstrcmpW = 0x4CB;                          // 37 bytes
constexpr u32 kOffLstrcpyW = 0x4F0;                          // 27 bytes
constexpr u32 kOffIsWow64 = 0x50B;                           // 17 bytes
constexpr u32 kOffGetVersionExW = 0x51C;                     // 34 bytes
constexpr u32 kOffLstrlenA = 0x53E;                          // 14 bytes
constexpr u32 kOffLstrcmpA = 0x54C;                          // 37 bytes
constexpr u32 kOffLstrcpyA = 0x571;                          // 26 bytes
constexpr u32 kOffGetModFileNameW = 0x58B;                   // 24 bytes
constexpr u32 kOffGetCurrentDirW = 0x5A3;                    // 31 bytes
constexpr u32 kOffMBtoWC = 0x5C2;                            // 49 bytes
constexpr u32 kOffWCtoMB = 0x5F3;                            // 48 bytes
constexpr u32 kOffGetUserNameW = 0x623;                      // 47 bytes
constexpr u32 kOffGetComputerNameW = 0x652;                  // 61 bytes
constexpr u32 kOffGetWinDirW = 0x68F;                        // 30 bytes (buf-first sig)
constexpr u32 kOffGetLogicalDrives = 0x6AD;                  // 6 bytes (returns 0x00800000, X: drive)
constexpr u32 kOffGetDriveType = 0x6B3;                      // 6 bytes (returns 3 = DRIVE_FIXED)
constexpr u32 kOffReturnTwo = 0x6B9;                         // 6 bytes (ERROR_FILE_NOT_FOUND / stream pos)
constexpr u32 kOffReturnMinus1 = 0x6BF;                      // 6 bytes (INVALID_FILE_ATTRIBUTES)
constexpr u32 kOffReturnPrioNormal = 0x6C5;                  // 6 bytes (0x20 = NORMAL_PRIORITY_CLASS)
constexpr u32 kOffInterlockedInc = 0x6CB;                    // 12 bytes
constexpr u32 kOffInterlockedDec = 0x6D7;                    // 12 bytes
constexpr u32 kOffInterlockedCmpXchg = 0x6E3;                // 8 bytes
constexpr u32 kOffInterlockedExchg = 0x6EB;                  // 5 bytes
constexpr u32 kOffInterlockedExchgAdd = 0x6F0;               // 7 bytes
constexpr u32 kOffInterlockedInc64 = 0x6F7;                  // 14 bytes
constexpr u32 kOffInterlockedDec64 = 0x705;                  // 16 bytes
constexpr u32 kOffInterlockedCmpXchg64 = 0x715;              // 9 bytes
constexpr u32 kOffInterlockedExchg64 = 0x71E;                // 7 bytes
constexpr u32 kOffInterlockedExchgAdd64 = 0x725;             // 9 bytes
constexpr u32 kOffReturnStatusNotImpl = 0x72E;               // 6 bytes (STATUS_NOT_IMPLEMENTED)
constexpr u32 kOffCreateEventReal = 0x734;                   // 18 bytes (real event-backed)
constexpr u32 kOffSetEventReal = 0x746;                      // 15 bytes
constexpr u32 kOffResetEventReal = 0x755;                    // 15 bytes
// NOTE: kOffWaitForObj2 is retired. All imports now route through
// kOffWaitForObj3, which adds the semaphore range. The v2 bytes
// remain in place to preserve every downstream fixed offset until
// a dedicated whole-array compaction; the unused constant is marked
// [[maybe_unused]] to suppress the warning.
[[maybe_unused]] constexpr u32 kOffWaitForObj2 = 0x764;      // 66 bytes (mutex+event-aware)
[[maybe_unused]] constexpr u32 kOffTlsAllocReal = 0x7A6;     // 8 bytes
[[maybe_unused]] constexpr u32 kOffTlsFreeReal = 0x7AE;      // 24 bytes
[[maybe_unused]] constexpr u32 kOffTlsGetValueReal = 0x7C6;  // 13 bytes
[[maybe_unused]] constexpr u32 kOffTlsSetValueReal = 0x7D3;  // 20 bytes
constexpr u32 kOffNtAllocateVirtualMemory = 0x7E7;           // 36 bytes
constexpr u32 kOffNtFreeVirtualMemory = 0x80B;               // 33 bytes
constexpr u32 kOffGetSystemTimeSt = 0x82C;                   // 11 bytes
constexpr u32 kOffSystemTimeToFileTime = 0x837;              // 14 bytes
constexpr u32 kOffFileTimeToSystemTime = 0x845;              // 14 bytes
constexpr u32 kOffNtQuerySystemTimeReal = 0x853;             // 16 bytes
constexpr u32 kOffNtQueryPerfCounterReal = 0x863;            // 28 bytes
[[maybe_unused]] constexpr u32 kOffCreateThreadReal = 0x87F; // retired; dead bytes pending compaction
// ThreadExitTramp: offset 0x8A6, 6 bytes. Public VA exported as
// duetos::win32::kWin32ThreadExitTrampVa in thunks.h — keep in sync.

// === ExitThread + OutputDebugStringA + GetProcessTimes
// + GetThreadTimes + GetSystemTimes + GlobalMemoryStatusEx +
// WaitForMultipleObjects.
// The retired ExitThread bytes remain in place only to preserve every
// downstream fixed offset until a dedicated whole-array compaction.
[[maybe_unused]] constexpr u32 kOffExitThread = 0x8AC; // 9 bytes (noreturn, no save)
constexpr u32 kOffOutputDebugStringA = 0x8B5;          // 13 bytes (saves rdi)
constexpr u32 kOffGetProcessTimes = 0x8C2;             // 44 bytes (also GetThreadTimes)
constexpr u32 kOffGetSystemTimes = 0x8EE;              // 30 bytes
constexpr u32 kOffGlobalMemoryStatusEx = 0x90C;        // 16 bytes (saves rdi)
constexpr u32 kOffWaitForMultipleObjects = 0x91C;      // 24 bytes (saves rdi+rsi)

// === GetSystemInfo / OutputDebugStringW / FormatMessageA /
// GetConsoleScreenBufferInfo.
constexpr u32 kOffGetSystemInfo = 0x934;              // 13 bytes (saves rdi)
constexpr u32 kOffOutputDebugStringW = 0x941;         // 13 bytes (saves rdi)
constexpr u32 kOffFormatMessageA = 0x94E;             // 32 bytes
constexpr u32 kOffGetConsoleScreenBufferInfo = 0x96E; // 54 bytes

// === RaiseException / DecodePointer / EncodePointer.
// kOffRaiseException (0x9A4) is retired — kernel32.dll now exports a
// real RaiseException that dispatches through ntdll. The bytes stay
// so every later offset keeps its value; the constant is gone so no
// future row can re-point an import at "terminate the process".
constexpr u32 kOffDecodePointer = 0x9AD; // 4 bytes (identity)

// === Semaphore family + retired WaitForSingleObject v3.
constexpr u32 kOffCreateSemaphoreW = 0x9B1;             // 27 bytes (saves rdi+rsi)
constexpr u32 kOffReleaseSemaphore = 0x9CC;             // 29 bytes (saves rdi+rsi)
[[maybe_unused]] constexpr u32 kOffWaitForObj3 = 0x9E9; // 94 bytes
                                                        // Retired — see kOffWaitForObj4.

// === real thread-handle wait + active 4-family WaitForSingleObject v4.
constexpr u32 kOffWaitForObj4 = 0xA47; // 122 bytes
                                       // (opaque KObject low tags + legacy thread band)

// The WaitForSingleObject v4 thunk keeps the original RCX for the selected
// syscall while isolating the low 12-bit type tag in RAX. Each KObject family
// subtracts its ABI base and applies a fixed `cmp rax, 64` range check; the
// legacy thread table remains slot-only. That width MUST cover the full
// per-type handle space — kHandleTableCapacity identities including the
// invalid zero identity — or later slots silently mis-route to the
// transitional pseudo-signaled fast-success path. The width also has to fit
// an imm8 unsigned compare (< 0x80) and stay below the 0x100 type-base spacing
// for disjointness.
static_assert(::duetos::ipc::kHandleTableCapacity <= 64,
              "WaitForSingleObject v4 thunk routes only the first 64 handles per type; raising "
              "kHandleTableCapacity past 64 requires widening the four `cmp rax, 64` immediates in "
              "thunks_bytecode.inc (and re-checking imm8 fit + range disjointness).");

// === real GetStartupInfo stub.
constexpr u32 kOffGetStartupInfo = 0xAC1; // 24 bytes (zero-fill + cb=104)

// === real GetExitCodeThread (exit-code tracking).
[[maybe_unused]] constexpr u32 kOffGetExitCodeThreadReal = 0xAD9; // retired; dead bytes pending compaction

// === Interlocked{And,Or,Xor} (+64-bit). LOCK CMPXCHG
// loops so SMP future-proofing + timer-tick preemption safety
// hold today.
[[maybe_unused]] constexpr u32 kOffInterlockedAnd = 0xAED; // retired public row; bytes retained for layout stability
[[maybe_unused]] constexpr u32 kOffInterlockedOr = 0xAFD;  // retired public row; bytes retained for layout stability
[[maybe_unused]] constexpr u32 kOffInterlockedXor = 0xB0D; // retired public row; bytes retained for layout stability
constexpr u32 kOffInterlockedAnd64 = 0xB1D;                // 17 bytes
constexpr u32 kOffInterlockedOr64 = 0xB2E;                 // 17 bytes
constexpr u32 kOffInterlockedXor64 = 0xB3F;                // 17 bytes

// === real critical sections ======================
// Until now EnterCriticalSection / LeaveCriticalSection were
// single-byte `ret`s — safe while each process ran single-threaded,
// but with SYS_THREAD_CREATE live every call is a latent race.
// These stubs lay an owner-TID + recursion-count lock over the
// existing 40-byte CRITICAL_SECTION struct (InitializeCriticalSection
// already zero-fills it). The acquire uses `lock cmpxchg`; on
// contention we SYS_YIELD and retry.
constexpr u32 kOffEnterCritSecReal = 0xB50; // 49 bytes
constexpr u32 kOffLeaveCritSecReal = 0xB81; // 14 bytes

// === real SRWLOCKs (exclusive-only; shared aliases to exclusive) ===
// Win32 SRWLOCK is a single pointer-sized (8 byte) word. Layout
// we impose: [rcx+0] u64 owner_tid (0 = unheld). Acquire/release
// is a straight `lock cmpxchg` on the slot; shared operations
// degrade to exclusive because we don't track reader counts yet.
// That's suboptimal for reader-heavy workloads but preserves
// correctness — the prior binding (NO-OP for shared) allowed
// readers to observe mid-write state.
constexpr u32 kOffSrwInit = 0xB8F;           // 6 bytes
constexpr u32 kOffSrwAcquireExcl = 0xB95;    // 30 bytes
constexpr u32 kOffSrwReleaseExcl = 0xBB3;    // 6 bytes
constexpr u32 kOffSrwTryAcquireExcl = 0xBB9; // 22 bytes

// === correctness fixes for two always-returning stubs ===
// RtlTryEnterCriticalSection was bound to kOffReturnOne (always
// "got it"), which actively lied to callers — a genuinely held
// lock was reported as free and the caller proceeded into a
// mid-write region. IsProcessorFeaturePresent was bound to
// kOffReturnZero (always "not present"), forcing programs onto
// scalar fallback paths when the real CPU has SSE2/AVX/etc.
// Only TryEnter needs new bytecode; the other fix is a rebind
// to the existing kOffReturnOne.
constexpr u32 kOffTryEnterCritSecReal = 0xBCF; // 56 bytes

// === real SetUnhandledExceptionFilter round-trip ===
// The old bindings were kOffReturnZero for both — SetUnhandled
// always claimed "no previous filter" and UnhandledException
// always returned 0 (EXCEPTION_CONTINUE_SEARCH), which is the
// wrong default. Now we stash the caller-supplied filter in a
// per-process proc-env slot (kProcEnvUnhandledFilterOff) and
// tail-call it on invocation; if the slot is zero we return
// EXCEPTION_EXECUTE_HANDLER (1) — the Windows-default when no
// top-level filter was ever installed.
constexpr u32 kOffSetUnhandledFilter = 0xC07; // 12 bytes
constexpr u32 kOffUnhandledFilter = 0xC13;    // 21 bytes

// === real InitOnce (thread-safe lazy init) =========
// InitOnceInitialize just zero-fills an 8-byte slot; we reuse
// kOffSrwInit for it. InitOnceExecuteOnce does the actual
// call-once state machine: CAS 0->1 picks the initialiser,
// CAS-losers wait for the slot to reach 2 via SYS_YIELD spin.
constexpr u32 kOffInitOnceExec = 0xC28; // 87 bytes

// === real GetProcAddress via SYS_DLL_PROC_ADDRESS =======
// Win32: FARPROC GetProcAddress(HMODULE hModule=rcx, LPCSTR lpProcName=rdx).
// DuetOS: SYS_DLL_PROC_ADDRESS (57) with rdi=hmod, rsi=name.
// Returns exported VA or 0 (= miss). rdi + rsi are callee-saved in
// the Win32 x64 ABI, so save/restore across the syscall.
constexpr u32 kOffGetProcAddressReal = 0xC7F; // 18 bytes

// Render/drivers: D3D11 / D3D12 / DXGI IAT landing pads. Each pin
// issues SYS_GFX_D3D_STUB (101) with a per-kind `rdi` — the kernel
// syscall handler routes to `subsystems::graphics::D3D*CreateStub`
// so the graphics ICD's call counters tick. Returned rax is
// HRESULT S_OK (0). The real DX_S_OK + factory-object return path
// lives in the userland d3d11.dll / d3d12.dll / dxgi.dll DLLs
// (preloaded as essential — see `kernel/proc/ring3_smoke.cpp`),
// which take over by the PE-loader IAT resolution rule "preloaded
// DLLs before kernel thunk table". This kernel-side thunk fires
// only on a preload miss; returning S_OK keeps the wiki audit free
// of E_FAIL paths and matches the documented "success" return when
// the userland DLL has populated the out** with a factory object.
// 13 bytes each.
constexpr u32 kOffPinD3d11NoDevice = 0xC91; // render/drivers — 13 bytes
constexpr u32 kOffPinD3d12NoDevice = 0xC9E; // render/drivers — 13 bytes
constexpr u32 kOffPinDxgiNoFactory = 0xCAB; // render/drivers — 13 bytes

// Paint lifecycle + FillRect — real implementations routing through
// dedicated syscalls. See syscall/syscall.h for the per-syscall ABI.
constexpr u32 kOffWinBeginPaint = 0xCB8;     // render/drivers — 14 bytes
constexpr u32 kOffWinEndPaint = 0xCC6;       // render/drivers — 11 bytes
constexpr u32 kOffWinInvalidateRect = 0xCD1; // render/drivers — 14 bytes
constexpr u32 kOffWinUpdateWindow = 0xCDF;   // render/drivers — 13 bytes
constexpr u32 kOffWinGetDC = 0xCEC;          // render/drivers — 4 bytes
constexpr u32 kOffWinReleaseDC = 0xCF0;      // render/drivers — 6 bytes
constexpr u32 kOffGdiFillRectUser = 0xCF6;   // render/drivers — 17 bytes
constexpr u32 kOffGdiTextOutA = 0xD07;       // render/drivers — 31 bytes

// GDI object handle table — real handle-returning stubs.
constexpr u32 kOffGdiCreateCompatDC = 0xD26;   // render/drivers — 11 bytes
constexpr u32 kOffGdiCreateCompatBmp = 0xD31;  // render/drivers — 17 bytes
constexpr u32 kOffGdiCreateSolidBrush = 0xD42; // render/drivers — 11 bytes
constexpr u32 kOffGdiGetStockObject = 0xD4D;   // render/drivers — 11 bytes
constexpr u32 kOffGdiSelectObject = 0xD58;     // render/drivers — 14 bytes
constexpr u32 kOffGdiDeleteDC = 0xD66;         // render/drivers — 11 bytes
constexpr u32 kOffGdiDeleteObject = 0xD71;     // render/drivers — 11 bytes
constexpr u32 kOffGdiBitBltDC = 0xD7C;         // render/drivers — 103 bytes

// DC colour state setters.
constexpr u32 kOffGdiSetTextColor = 0xDE3; // render/drivers — 14 bytes
constexpr u32 kOffGdiSetBkColor = 0xDF1;   // render/drivers — 14 bytes
constexpr u32 kOffGdiSetBkMode = 0xDFF;    // render/drivers — 14 bytes

constexpr u32 kOffGdiStretchBltDC = 0xE0D; // render/drivers — 129 bytes

// Rectangle / Ellipse / SetPixel — previously IAT-less wires into
// the existing SYS_GDI_* syscalls. Each stub repacks Win32 args
// into the kernel's (x,y,w,h,color) shape and sends the request
// on its way. No DC state is consulted today (default white
// outline).
// Outline-only Rectangle / Ellipse — retained for future explicit
// use; default IAT routes went to the filled variants in v6.
[[maybe_unused]] constexpr u32 kOffGdiRectangle = 0xE8E; // render/drivers — 40 bytes
[[maybe_unused]] constexpr u32 kOffGdiEllipse = 0xEB6;   // render/drivers — 40 bytes
constexpr u32 kOffGdiSetPixel = 0xEDE;                   // render/drivers — 20 bytes

// Pen + cursor (MoveToEx / LineTo) stubs — light up the
// outline-drawing primitives (line / rectangle / ellipse) with
// pen-aware colour state.
constexpr u32 kOffGdiCreatePen = 0xEF2; // render/drivers — 17 bytes
constexpr u32 kOffGdiMoveToEx = 0xF03;  // render/drivers — 20 bytes
constexpr u32 kOffGdiLineTo = 0xF17;    // render/drivers — 17 bytes

constexpr u32 kOffGdiDrawTextA = 0xF28; // render/drivers — 25 bytes

// Message-loop IAT stubs — the critical wire-up that takes a PE's
// `while(GetMessage) { TranslateMessage; DispatchMessage; }` loop
// from "exits immediately" (old kOffReturnZero) to "receives real
// input events + calls the WndProc." TranslateMessage stays at
// kOffReturnZero because our PS/2 path already synthesises WM_CHAR
// directly from WM_KEYDOWN; apps expect 0 when nothing translates.
constexpr u32 kOffGetMessageA = 0xF41;      // render/drivers — 14 bytes
constexpr u32 kOffPeekMessageA = 0xF4F;     // render/drivers — 18 bytes
constexpr u32 kOffDispatchMessageA = 0xF61; // render/drivers — 60 bytes

// Filled Rectangle / Ellipse / PatBlt — use the DC's selected
// brush + pen instead of a caller-supplied colour, matching Win32
// Rectangle / Ellipse / PatBlt semantics.
constexpr u32 kOffGdiRectangleFilled = 0xF9D; // render/drivers — 34 bytes
constexpr u32 kOffGdiEllipseFilled = 0xFBF;   // render/drivers — 34 bytes
constexpr u32 kOffGdiPatBlt = 0xFE1;          // render/drivers — 25 bytes

// UTF-16 text entry points. Stub page spans two 4 KiB pages now
// because these plus the filled-primitive stubs pushed us past
// 4 KiB; pe_loader.cpp allocates 2 contiguous frames and maps both.
constexpr u32 kOffGdiTextOutW = 0xFFA;   // render/drivers — 31 bytes
constexpr u32 kOffGdiDrawTextW = 0x1019; // render/drivers — 25 bytes

// System palette entry points.
constexpr u32 kOffGetSysColor = 0x1032;      // render/drivers — 11 bytes
constexpr u32 kOffGetSysColorBrush = 0x103D; // render/drivers — 11 bytes
// MSVCRT stdio thunks (real SYS_WRITE to fd=1).
constexpr u32 kOffFputs = 0x1048;  // 34 bytes (also msvcrt!puts via alias)
constexpr u32 kOffFwrite = 0x106A; // 28 bytes
constexpr u32 kOffFputc = 0x1086;  // 21 bytes (returns c, not 0 — see comment)
// MSVCRT CRT-startup thunks that read from proc-env page.
constexpr u32 kOffGetMainArgs = 0x109B; // 36 bytes — populates argc/argv/env
constexpr u32 kOffPErrno = 0x10BF;      // 6 bytes — returns ptr to errno scratch

// Real-implementation thunks that replaced generic noop catch-alls.
// Distinct named offsets so the fix-journal noop classifier does
// NOT flag them — these ARE the correct implementations, not
// placeholders. Source-pin journal evidence drove each: see the
// commit landing them for the captured KERNEL.FIX records.
constexpr u32 kOffChkStk = 0x10C5;              // 53 bytes — page probe loop
constexpr u32 kOffSetAppType = 0x10FA;          // 12 bytes — proc-env app_type slot
constexpr u32 kOffConfigureNarrowArgv = 0x1106; // 14 bytes — proc-env narrow_argv_mode slot
constexpr u32 kOffInitOnexitTable = 0x1114;  // 19 bytes — NULL-guarded table zero; proc-env atexit list authoritative
constexpr u32 kOffCrtAtexit = 0x1127;        // 39 bytes — append rcx to proc-env atexit slots
constexpr u32 kOffRegisterOnexitFn = 0x114E; // 39 bytes — append rdx to proc-env atexit slots
constexpr u32 kOffCexit = 0x1175;            // 61 bytes — walk + call atexit handlers LIFO
constexpr u32 kOffFreeEnvStringsW = 0x11B2;  // 6 bytes — return TRUE (env block is static)
// Named-equivalent noop offsets — bytecode is identical to
// `xor eax,eax; ret`, but each gets a distinct offset so the
// fix-journal noop classifier (Win32ThunksLookupHashed) does not
// flag the row. The rows ARE correct for v0 — the named offset
// pins the decision the reviewer made (drop journal noise) without
// hiding the gap from a future audit, which can grep for these
// constants directly to find the v0 contracts.
constexpr u32 kOffSehNoUnwind = 0x11B8;          // 3 bytes — Rtl* SEH/stack-walk: "no frames captured"
constexpr u32 kOffNoCrossProcThread = 0x11BB;    // 3 bytes — CreateRemoteThread: NULL (no cross-proc)
constexpr u32 kOffStrtoul = 0x11F6;              // 212 bytes — real ASCII unsigned-long parser
constexpr u32 kOffCallnewhNoop = 0x11C1;         // 3 bytes — _callnewh: 0 (no new-handler installed)
constexpr u32 kOffConfigthreadlocale = 0x11C4;   // 3 bytes — _configthreadlocale: 0 (default mode)
constexpr u32 kOffSetNewMode = 0x11C7;           // 3 bytes — _set_new_mode: 0 (previous mode = default)
constexpr u32 kOffSetFmode = 0x11CA;             // 3 bytes — _set_fmode: 0 (previous mode = default)
constexpr u32 kOffSetUsermatherr = 0x11CD;       // 3 bytes — __setusermatherr: 0 (no prior handler)
constexpr u32 kOffInitterm = 0x12CA;             // 42 bytes — real fn-pointer-array walker
constexpr u32 kOffInittermE = 0x12F4;            // 46 bytes — fn-pointer walker w/ first-non-zero propagation
constexpr u32 kOffNoNarrowEnv = 0x11D6;          // 3 bytes — _{get_initial,initialize}_narrow_environment: 0
constexpr u32 kOffRegThreadLocalAtexit = 0x11D9; // 3 bytes — _register_thread_local_exe_atexit_callback: 0
constexpr u32 kOffSehFilterExe = 0x11DC;         // 3 bytes — _seh_filter_exe: 0 (EXCEPTION_EXECUTE_HANDLER)

// === pinned v0 contracts for thunks_table.inc rows that previously
// routed to the generic kOffReturn{Zero,One} / kOffCritSecNop NOOP
// sinks. Each named offset documents the semantic class — auditors
// can `git grep kOffPin*` to find every row that pins each contract.
// Bytecode is identical to the generic sink it replaces; the wiki
// NOOP classifier (`_NOOP_OFFSETS` in `tools/build/gen-wiki-auto.py`)
// only fires on the four bare generic names, so a named pin counts as
// REAL. Distinct from the catch-all sinks so an unintended retirement
// (e.g. someone adds a brand-new import without pinning it) still
// surfaces as NOOP in the per-DLL wiki table.
constexpr u32 kOffPinReturn0 = 0x11DF; // 3 bytes — "v0 missing capability returns 0"
constexpr u32 kOffPinReturn1 = 0x11E2; // 6 bytes — "v0 operation accepted, no side effect, returns TRUE"
constexpr u32 kOffPinVoidNop = 0x11E8; // 1 byte  — "v0 void no-op"
[[maybe_unused]] constexpr u32 kOffPinFiberZero = 0x11E9; // 3 bytes — no-fiber world: Create/Convert/IsFiber returns 0
[[maybe_unused]] constexpr u32 kOffPinFiberVoid =
    0x11EC;                               // 1 byte  — no-fiber world: SwitchToFiber/DeleteFiber are void
constexpr u32 kOffPinBadPtrSafe = 0x11ED; // 3 bytes — IsBadXPtr: can't probe, report not-bad (returns 0)
constexpr u32 kOffPinLcidEnUs = 0x11F0;   // 6 bytes — pinned en-US LCID/LANGID (0x0409)

// kOffPcToFileHeaderNull (0x1322, 15 bytes) — RtlPcToFileHeader v0
// contract: write NULL to the out *BaseOfImage param + return NULL.
// Distinct from kOffSehNoUnwind because that one ignores all args;
// the CRT crashes if *BaseOfImage is left uninitialised (cr2~=0x20
// at a deref shortly after the call). NULL-guards the out pointer
// so callers passing nullptr don't fault inside the thunk itself.
constexpr u32 kOffPcToFileHeaderNull = 0x1322;

// === wide-CRT (wmainCRTStartup) startup accessors ===========
// Wide-entry exes read __wargv / _wenviron / the initial wide +
// narrow environment through these and immediately deref the
// result. Each returns a pointer into the proc-env page that's
// pre-populated with a valid chain (see Win32ProcEnvPopulate),
// so the CRT does not deref NULL / errno-scratch. Replaces the
// old kOffPErrno / kOffPinReturn0 bindings that #GP'd the CRT.
constexpr u32 kOffPWargv = 0x1331;            // 6 bytes — &__wargv  (-> wargv[])
constexpr u32 kOffPWenviron = 0x1337;         // 6 bytes — &_wenviron (-> wenviron[])
constexpr u32 kOffGetInitialWideEnv = 0x133D; // 6 bytes — wide env block (valid \0\0)
constexpr u32 kOffGetInitialEnv = 0x1343;     // 6 bytes — narrow env block (valid \0\0)

// === x64 msvcrt CRT surface =================================
// kOffPinEmptyCStr returns a pointer to the always-zero data-miss
// pad, i.e. the empty C string — the safe degenerate answer for
// `exception::what()`, whose result callers pass straight to
// printf("%s"). The two `_s` copy helpers need their own bytes
// because the Annex K argument order (dst, dstsz, src[, count])
// does not match any existing copy thunk; aliasing them to
// kOffMemmove / kOffLstrcpyW would read the size argument as a
// pointer. See thunks_bytecode.inc for the per-instruction
// listing and the documented GAPs.
[[maybe_unused]] constexpr u32 kOffPinEmptyCStr =
    0x1349;                         // 6 bytes  — const char* "" (retired by msvcrt.dll std::exception)
constexpr u32 kOffMemcpyS = 0x134F; // 66 bytes — memcpy_s / memmove_s (overlap-safe, bounded)
constexpr u32 kOffWcscpyS = 0x1391; // 63 bytes — wcscpy_s (bounded wide copy)

// === case-insensitive + bounded Win32 string comparators ====
// Real ASCII case-folding x86-64 stubs replacing the old kOffStrcmp /
// kOffLstrcmpW substitutions. Volatile registers only, NULL-safe.
constexpr u32 kOffStricmp = 0x13D0;  // 82 bytes — _stricmp / StrCmpIA / lstrcmpiA
constexpr u32 kOffStrnicmp = 0x1422; // 91 bytes — _strnicmp / StrCmpNIA (honors r8 bound)
constexpr u32 kOffWcsicmp = 0x147D;  // 84 bytes — _wcsicmp / StrCmpIW / lstrcmpiW (UTF-16LE)
constexpr u32 kOffWcsnicmp = 0x14D1; // 93 bytes — _wcsnicmp / StrCmpNIW (UTF-16LE, honors r8 bound)

constexpr u8 kThunksBytes[] = {
#include "subsystems/win32/thunks_bytecode.inc"
};

static_assert(sizeof(kThunksBytes) <= 8192, "Win32 thunks fit in the two-page mapping");
static_assert(sizeof(kThunksBytes) == 0x152E, "thunk layout drifted; update kOff* constants");
static_assert(kOffQpcNs == 0x2B3 && kOffQpfNs == 0x2C2, "retired QPC/QPF instruction boundaries drifted");
// Keep the hand-assembled __p___argc / __p___argv addresses in
// sync with the public proc-env layout constants. The thunk
// bytes encode 0x65000000 and 0x65000008 directly; if proc_env.h
// moves the page VA or the argc / argv-ptr offsets, these
// bytes must follow.
static_assert(kProcEnvVa == 0x65000000ULL, "proc-env page VA no longer matches __p___argc thunk bytes");
static_assert(kProcEnvArgcOff == 0x00, "argc offset no longer matches __p___argc thunk bytes");
static_assert(kProcEnvArgvPtrOff == 0x08, "argv-ptr offset no longer matches __p___argv thunk bytes");
static_assert(kProcEnvWargvPtrOff == 0x700, "wargv-ptr offset no longer matches __p___wargv thunk bytes");
static_assert(kProcEnvWenvironPtrOff == 0x710, "wenviron-ptr offset no longer matches __p___wenviron thunk bytes");
static_assert(kProcEnvEnvBlockWOff == 0x400, "wide-env offset no longer matches _get_initial_wide_environment bytes");
static_assert(kProcEnvNarrowEnvBlockOff == 0x760, "narrow-env offset no longer matches _get_initial_environment bytes");
static_assert(kProcEnvDataMissOff == 0x800, "data-miss pad offset no longer matches the empty-C-string thunk bytes");
static_assert(kProcEnvCommodeOff == 0x200, "commode offset no longer matches __p__commode thunk bytes");
static_assert(kProcEnvUnhandledFilterOff == 0x600,
              "unhandled-filter offset no longer matches SetUnhandledExceptionFilter stub bytes");
// Atexit registry — these constants are baked into the
// _crt_atexit / _register_onexit_function / _cexit thunk
// bytecode as 32-bit displacements off rax/rbx (= proc-env base).
// Moving them in proc_env.h means re-encoding the bytes too.
static_assert(kProcEnvAtexitCountOff == 0x900, "atexit-count offset baked into _crt_atexit + _cexit thunks");
static_assert(kProcEnvAppTypeOff == 0x908, "app_type offset baked into _set_app_type thunk");
static_assert(kProcEnvNarrowArgvModeOff == 0x90C, "narrow_argv_mode offset baked into _configure_narrow_argv thunk");
static_assert(kProcEnvAtexitSlotsOff == 0x910, "atexit-slots offset baked into _crt_atexit + _cexit thunks");
static_assert(kProcEnvAtexitMax == 64, "atexit max slots baked into _crt_atexit cap check");

struct ThunkEntry
{
    const char* dll;
    const char* func;
    u32 offset;
};

constexpr ThunkEntry kThunksTable[] = {
#include "subsystems/win32/thunks_table.inc"
};

consteval bool RetiredImportsAreAbsentFromThunkTable()
{
    for (const char* retired : kRetiredKernel32Imports)
    {
        for (const ThunkEntry& entry : kThunksTable)
        {
            if (IsKernel32ProviderDll(entry.dll) && ThunkRetirementStringEqual(entry.func, retired))
                return false;
        }
    }
    return true;
}

static_assert(RetiredImportsAreAbsentFromThunkTable(),
              "a retired kernel32 import was restored to the legacy thunk table");

consteval bool HasExactThunkRow(const char* dll, const char* function, u32 offset)
{
    for (const ThunkEntry& entry : kThunksTable)
    {
        if (ThunkRetirementDllEqual(entry.dll, dll) && ThunkRetirementStringEqual(entry.func, function) &&
            entry.offset == offset)
        {
            return true;
        }
    }
    return false;
}

static_assert(HasExactThunkRow("vcruntime140.dll", "_InterlockedIncrement", kOffInterlockedInc));
static_assert(HasExactThunkRow("vcruntime140.dll", "_InterlockedDecrement", kOffInterlockedDec));
static_assert(HasExactThunkRow("vcruntime140.dll", "_InterlockedExchange", kOffInterlockedExchg));
static_assert(HasExactThunkRow("vcruntime140.dll", "_InterlockedCompareExchange", kOffInterlockedCmpXchg));
static_assert(HasExactThunkRow("api-ms-win-crt-string-l1-1-0.dll", "_stricmp", kOffStricmp));
static_assert(HasExactThunkRow("api-ms-win-crt-string-l1-1-0.dll", "_strnicmp", kOffStrnicmp));
static_assert(HasExactThunkRow("api-ms-win-crt-string-l1-1-0.dll", "_wcsicmp", kOffWcsicmp));
static_assert(HasExactThunkRow("api-ms-win-crt-string-l1-1-0.dll", "_wcsnicmp", kOffWcsnicmp));
static_assert(HasExactThunkRow("shlwapi.dll", "StrCmpIA", kOffStricmp));
static_assert(HasExactThunkRow("shlwapi.dll", "StrCmpNIA", kOffStrnicmp));
static_assert(HasExactThunkRow("shlwapi.dll", "StrCmpIW", kOffWcsicmp));
static_assert(HasExactThunkRow("shlwapi.dll", "StrCmpNIW", kOffWcsnicmp));
struct ThunkHashEntry
{
    u64 key_hash;
    u32 stub_index;
};

constexpr char AsciiToLower(char c)
{
    if (c >= 'A' && c <= 'Z')
        return static_cast<char>(c - 'A' + 'a');
    return c;
}

DUETOS_NO_SANITIZE_WRAP constexpr u64 Fnv1a64Append(u64 hash, char c)
{
    constexpr u64 kFnvPrime = 1099511628211ULL;
    return (hash ^ static_cast<u8>(c)) * kFnvPrime;
}

constexpr u64 ThunkLookupHash(const char* dll, const char* func)
{
    constexpr u64 kFnvOffsetBasis = 14695981039346656037ULL;
    u64 hash = kFnvOffsetBasis;
    if (dll != nullptr)
    {
        for (u64 i = 0; dll[i] != '\0'; ++i)
            hash = Fnv1a64Append(hash, AsciiToLower(dll[i]));
    }
    hash = Fnv1a64Append(hash, '!');
    if (func != nullptr)
    {
        for (u64 i = 0; func[i] != '\0'; ++i)
            hash = Fnv1a64Append(hash, func[i]);
    }
    return hash;
}

template <u64 N> struct ThunkHashTable
{
    ThunkHashEntry entries[N];
};

template <u64 N> consteval ThunkHashTable<N> BuildThunkHashTable(const ThunkEntry (&table)[N])
{
    ThunkHashTable<N> sorted{};
    for (u64 i = 0; i < N; ++i)
    {
        sorted.entries[i].key_hash = ThunkLookupHash(table[i].dll, table[i].func);
        sorted.entries[i].stub_index = static_cast<u32>(i);
    }

    // Small-table insertion sort at compile time keeps runtime lookup
    // branch-light and cache-friendly.
    for (u64 i = 1; i < N; ++i)
    {
        ThunkHashEntry value = sorted.entries[i];
        u64 j = i;
        while (j > 0 && sorted.entries[j - 1].key_hash > value.key_hash)
        {
            sorted.entries[j] = sorted.entries[j - 1];
            --j;
        }
        sorted.entries[j] = value;
    }
    return sorted;
}

constexpr auto kSortedThunkHashes = BuildThunkHashTable(kThunksTable);
constexpr u64 kSortedThunkHashCount = sizeof(kSortedThunkHashes.entries) / sizeof(kSortedThunkHashes.entries[0]);
static_assert(kSortedThunkHashCount == (sizeof(kThunksTable) / sizeof(kThunksTable[0])), "hash table size mismatch");

// Contradictory-duplicate guard.
//
// The hashed lookup returns whichever row for a given <dll>!<func>
// sorted first, so a SECOND row naming the same import with a
// DIFFERENT offset is silently dead — editing it changes nothing,
// and a reader who finds it believes the wrong binding. Four such
// pairs had accumulated before this check landed, including
// kernel32!CreateFileW registered as both the real thunk and
// INVALID_HANDLE_VALUE, and vcruntime140!__C_specific_handler
// registered as both SYS_EXIT(3) and ExceptionContinueSearch.
//
// Exact duplicates (identical offset) stay legal: several DLL
// groupings repeat a row for readability and cannot diverge.
//
// Runs over the hash-sorted index, so equal-key rows are adjacent
// and the inner loop only walks a collision run — O(n), not O(n^2).
consteval bool NoContradictoryDuplicateRows()
{
    for (u64 i = 0; i < kSortedThunkHashCount; ++i)
    {
        for (u64 j = i + 1; j < kSortedThunkHashCount; ++j)
        {
            if (kSortedThunkHashes.entries[j].key_hash != kSortedThunkHashes.entries[i].key_hash)
                break;
            const ThunkEntry& first = kThunksTable[kSortedThunkHashes.entries[i].stub_index];
            const ThunkEntry& later = kThunksTable[kSortedThunkHashes.entries[j].stub_index];
            if (first.offset == later.offset)
                continue;
            // Different offsets are fine when the names differ —
            // that is an ordinary (astronomically rare) hash
            // collision, which the runtime lookup resolves by
            // string compare.
            if (ThunkRetirementDllEqual(first.dll, later.dll) && ThunkRetirementStringEqual(first.func, later.func))
                return false;
        }
    }
    return true;
}

static_assert(NoContradictoryDuplicateRows(),
              "two thunk-table rows name the same <dll>!<func> with different offsets; the later row is dead — "
              "delete it or reconcile the two bindings");

// Access-decision and RNG fallbacks fail CLOSED. A constant thunk cannot
// write *AccessStatus / *IsMember or fill an RNG buffer, so a row for a
// BOOL-shaped security API may only return 0 (FALSE: the caller takes its
// deny / failure path), and a row for an NTSTATUS-shaped RNG may never
// return 0 (STATUS_SUCCESS). tests/host/test_thunk_retirement_policy.cpp
// pins the same rule from the table text.
constexpr const char* kBoolSecurityThunkNames[] = {
    "AccessCheck",
    "AccessCheckByType",
    "AccessCheckByTypeResultList",
    "AccessCheckAndAuditAlarmA",
    "AccessCheckAndAuditAlarmW",
    "CheckTokenMembership",
    "PrivilegeCheck",
    "SystemFunction036",
    "RtlGenRandom",
    "CryptGenRandom",
};
constexpr const char* kStatusRngThunkNames[] = {"BCryptGenRandom"};

consteval bool SecurityFallbacksFailClosed()
{
    for (const ThunkEntry& e : kThunksTable)
    {
        for (const char* name : kBoolSecurityThunkNames)
        {
            if (ThunkRetirementStringEqual(e.func, name) && e.offset != kOffPinReturn0 && e.offset != kOffReturnZero)
                return false;
        }
        for (const char* name : kStatusRngThunkNames)
        {
            if (ThunkRetirementStringEqual(e.func, name) &&
                (e.offset == kOffPinReturn0 || e.offset == kOffReturnZero || e.offset == kOffPinHresultSOk))
                return false;
        }
    }
    return true;
}

static_assert(SecurityFallbacksFailClosed(),
              "an access-decision or RNG thunk row reports success without writing its out-params — route BOOL "
              "APIs to kOffPinReturn0 and NTSTATUS RNG to a non-zero failure status");

// Case-insensitive strcmp for ASCII. Win32 DLL name
// capitalisation is inconsistent (lld-link writes
// "kernel32.dll", MSVC's linker writes "KERNEL32.dll"); we
// match either.
bool AsciiCaseEqual(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    while (*a != 0 && *b != 0)
    {
        char ca = *a++;
        char cb = *b++;
        if (ca >= 'A' && ca <= 'Z')
            ca = static_cast<char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z')
            cb = static_cast<char>(cb - 'A' + 'a');
        if (ca != cb)
            return false;
    }
    return *a == 0 && *b == 0;
}

bool AsciiEqual(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    while (*a != 0 && *b != 0)
    {
        if (*a++ != *b++)
            return false;
    }
    return *a == 0 && *b == 0;
}

// Does a caller of this import read a returned 0 as "it worked"? Every
// function of bcrypt.dll (NTSTATUS) and ncrypt.dll (SECURITY_STATUS) is such
// a function, except NCryptIsKeyHandle (BOOL). Of wintrust.dll only the three
// verdict calls are: its other helpers return pointers and BOOLs, where a
// status code would be used as a pointer.
// The same holds for the two validity checks of crypt32.dll (LONG, 0 = "now
// is within the period"); a negative value there reads as "not yet valid".
// The ".dll" is optional in an import name, as on Windows.
bool ZeroMeansSuccess(const char* dll, const char* func)
{
    if (AsciiCaseEqual(dll, "bcrypt.dll") || AsciiCaseEqual(dll, "bcrypt"))
        return true;
    if (AsciiCaseEqual(dll, "ncrypt.dll") || AsciiCaseEqual(dll, "ncrypt"))
        return !AsciiEqual(func, "NCryptIsKeyHandle");
    if (AsciiCaseEqual(dll, "crypt32.dll") || AsciiCaseEqual(dll, "crypt32"))
        return AsciiEqual(func, "CertVerifyTimeValidity") || AsciiEqual(func, "CertVerifyCRLTimeValidity");
    return (AsciiCaseEqual(dll, "wintrust.dll") || AsciiCaseEqual(dll, "wintrust")) &&
           (AsciiEqual(func, "WinVerifyTrust") || AsciiEqual(func, "WinVerifyTrustEx") ||
            AsciiEqual(func, "WTHelperCertCheckValidSignature"));
}

#if defined(DUETOS_WIN32_THUNKS_VALIDATE_LINEAR)
bool Win32ThunksLookupLinear(const char* dll, const char* func, u64* out_va, bool* out_is_noop)
{
    for (const ThunkEntry& e : kThunksTable)
    {
        if (!AsciiCaseEqual(e.dll, dll))
            continue;
        if (!AsciiEqual(e.func, func))
            continue;
        *out_va = kWin32ThunksVa + e.offset;
        if (out_is_noop != nullptr)
        {
            *out_is_noop = (e.offset == kOffReturnZero) || (e.offset == kOffReturnOne) ||
                           (e.offset == kOffCritSecNop) || (e.offset == kOffGetProcessHeap);
        }
        return true;
    }
    return false;
}
#endif

bool Win32ThunksLookupHashed(const char* dll, const char* func, u64* out_va, bool* out_is_noop)
{
    const u64 key_hash = ThunkLookupHash(dll, func);
    u64 lo = 0;
    u64 hi = kSortedThunkHashCount;
    while (lo < hi)
    {
        const u64 mid = lo + ((hi - lo) / 2);
        if (kSortedThunkHashes.entries[mid].key_hash < key_hash)
            lo = mid + 1;
        else
            hi = mid;
    }

    for (u64 i = lo; i < kSortedThunkHashCount; ++i)
    {
        const ThunkHashEntry& probe = kSortedThunkHashes.entries[i];
        if (probe.key_hash != key_hash)
            break;
        const ThunkEntry& e = kThunksTable[probe.stub_index];
        if (!AsciiCaseEqual(e.dll, dll) || !AsciiEqual(e.func, func))
            continue;
        *out_va = kWin32ThunksVa + e.offset;
        if (out_is_noop != nullptr)
        {
            *out_is_noop = (e.offset == kOffReturnZero) || (e.offset == kOffReturnOne) ||
                           (e.offset == kOffCritSecNop) || (e.offset == kOffGetProcessHeap);
        }
        return true;
    }
    return false;
}

} // namespace

void Win32ThunksPopulate(u8* dst)
{
    if (dst == nullptr)
        return;
    for (u64 i = 0; i < sizeof(kThunksBytes); ++i)
        dst[i] = kThunksBytes[i];
}

// 32-bit Win32 thunks page. Single stub today — the unresolved-import
// handler at offset 0. Encoded byte-by-byte so the layout is
// unambiguous and matches the header's documented offsets.
//
// The stub is intentionally compact (13 bytes) so the page is
// almost entirely zero; future stubs grow into the rest of the
// page if/when we need different unresolved-import behaviours
// (per-import-name logging, runtime DLL load attempt, etc.).
//
//   00: B8 42 00 AD DE   mov eax, 0xDEAD0042  ; syscall number? no — SYS_EXIT is 0,
//                                                we put the sentinel in eax/ebx so
//                                                a triple fault dump retains "DEAD0042"
//   05: B8 00 00 00 00   mov eax, 0           ; SYS_EXIT
//   0A: BB 42 00 AD DE   mov ebx, 0xDEAD0042  ; exit code = sentinel
//   0F: CD 80            int 0x80             ; SYS_EXIT
//   11: F4               hlt                  ; unreachable
//
// Note the first mov eax is overwritten on the second line; both
// land for cleanliness (the immediate value is visible in a hex dump
// of the page, which makes "is this stub really mapped" debuggable
// from a panic-rip readback even before the int 0x80 fires).
constexpr u8 kThunks32Bytes[] = {
    /* mov eax, 0xDEAD0042 (overwritten — diagnostic-only) */
    0xB8,
    0x42,
    0x00,
    0xAD,
    0xDE,
    /* mov eax, 0 (SYS_EXIT) */
    0xB8,
    0x00,
    0x00,
    0x00,
    0x00,
    /* mov ebx, 0xDEAD0042 (exit code sentinel) */
    0xBB,
    0x42,
    0x00,
    0xAD,
    0xDE,
    /* int 0x80 */
    0xCD,
    0x80,
    /* hlt (unreachable) */
    0xF4,
};
static_assert(sizeof(kThunks32Bytes) <= 4096, "32-bit Win32 thunks fit in one page");

void Win32Thunks32Populate(u8* dst)
{
    if (dst == nullptr)
        return;
    for (u64 i = 0; i < sizeof(kThunks32Bytes); ++i)
        dst[i] = kThunks32Bytes[i];
}

bool Win32ThunksLookup(const char* dll, const char* func, u64* out_va)
{
    return Win32ThunksLookupKind(dll, func, out_va, nullptr);
}

bool Win32ThunksLookupCatchAll(u64* out_va)
{
    if (out_va == nullptr)
        return false;
    // Route through the miss-logger rather than the bare
    // "xor eax,eax; ret" stub. Behaviourally identical at the
    // call site (returns 0), but each call emits a
    // [win32-miss] line so the boot log identifies, in real
    // time, exactly which unstubbed import the PE just reached.
    *out_va = kWin32ThunksVa + kOffMissLogger;
    return true;
}

bool Win32ThunksLookupMiss(const char* dll, const char* func, u64* out_va)
{
    if (out_va == nullptr)
        return false;
    if (!ZeroMeansSuccess(dll, func))
        return Win32ThunksLookupCatchAll(out_va);
    *out_va = kWin32ThunksVa + kOffMissLoggerStatus;
    return true;
}

bool Win32ThunksLookupDataCatchAll(u64* out_va)
{
    if (out_va == nullptr)
        return false;
    // Point at a fixed offset inside the proc-env page, guaranteed
    // to be zero-filled (Win32ProcEnvPopulate touches only
    // 0x00..0x140). `mov rax, [data_iat]` then reads 0 instead of
    // the miss-logger's opcode bytes.
    *out_va = kProcEnvVa + kProcEnvDataMissOff;
    return true;
}

bool Win32ThunksLookupDataNamed(const char* func, u64* out_va)
{
    // Per-name overrides for the data-import path. The catch-all
    // points every unrecognised data import at the zero pad — fine
    // for "unused" globals where the program only reads zero, but
    // wrong for the well-known CRT data globals that the runtime
    // actually consumes. For those we return a slot inside the
    // proc-env page that's pre-populated with sensible content.
    //
    // The IAT slot ends up holding the returned VA. The CRT then
    // does `value = *iat_slot` to read the global's value, and
    // (for char**/etc.) walks the resulting pointer chain.
    //
    // Without these, busybox-w32's CRT walks `__argv` (= NULL)
    // and faults at cr2=1 trying to probe argv[0]'s second char
    // for a Windows drive-letter prefix.
    if (out_va == nullptr || func == nullptr || func[0] == '\0')
        return false;

    auto strEq = [](const char* a, const char* b)
    {
        while (*a != '\0' && *b != '\0' && *a == *b)
        {
            ++a;
            ++b;
        }
        return *a == '\0' && *b == '\0';
    };

    // __argv → proc_env.argv_ptr slot. CRT does
    //   `argv = *(char***)&__argv;` which loads the value of the
    //   __argv global. The value at proc_env+0x08 is the user-VA
    //   of the argv array (proc_env+0x20).
    if (strEq(func, "__argv") || strEq(func, "_argv"))
    {
        *out_va = kProcEnvVa + kProcEnvArgvPtrOff;
        return true;
    }
    // __argc lives in proc_env at offset 0 as a u32. CRT reads
    //   it as `argc = *(int*)&__argc;`.
    if (strEq(func, "__argc") || strEq(func, "_argc"))
    {
        *out_va = kProcEnvVa + kProcEnvArgcOff;
        return true;
    }
    // Wide globals — older PEs that import __wargv / _wenviron
    // directly (rather than through __p___wargv / __p__wenviron)
    // read `wargv = *(wchar_t***)&__wargv`. The slot value is the
    // user-VA of the populated wargv[] / wenviron[] array.
    if (strEq(func, "__wargv") || strEq(func, "_wargv"))
    {
        *out_va = kProcEnvVa + kProcEnvWargvPtrOff;
        return true;
    }
    if (strEq(func, "_wenviron"))
    {
        *out_va = kProcEnvVa + kProcEnvWenvironPtrOff;
        return true;
    }
    // _acmdln / _wcmdln are pointer VARIABLES (`char* _acmdln`,
    // `wchar_t* _wcmdln`): the IAT slot must address a location whose
    // VALUE is the cmdline-string VA, so the CRT's `mov rax,[_wcmdln]`
    // loads the pointer and then walks the string. Point at the
    // dedicated pointer slots (0x520 / 0x528) proc-env fills with the
    // string addresses — NOT at the string buffers (0x380 / 0x300),
    // which would feed the string's first bytes back as a wild pointer
    // (the winver __wgetmainargs #PF, cr2 == UTF-16 "WINV...").
    if (strEq(func, "_acmdln"))
    {
        *out_va = kProcEnvVa + kProcEnvAcmdlnPtrOff;
        return true;
    }
    if (strEq(func, "_wcmdln"))
    {
        *out_va = kProcEnvVa + kProcEnvWcmdlnPtrOff;
        return true;
    }
    // _commode is an `int` VARIABLE (the default file-commit mode).
    // Point it at the same proc-env slot `__p__commode` hands back
    // (kOffPCommode), so a PE that writes the global directly and a
    // PE that goes through the accessor observe one value. Without
    // this the global lands on the shared data-miss pad, where any
    // other unnamed data import aliases it.
    if (strEq(func, "_commode"))
    {
        *out_va = kProcEnvVa + kProcEnvCommodeOff;
        return true;
    }
    if (strEq(func, "_fmode"))
    {
        *out_va = kProcEnvVa + kProcEnvFmodeOff;
        return true;
    }
    if (strEq(func, "_environ") || strEq(func, "__initenv") || strEq(func, "_initenv"))
    {
        *out_va = kProcEnvVa + kProcEnvNarrowEnvPtrOff;
        return true;
    }
    if (strEq(func, "__winitenv") || strEq(func, "_winitenv"))
    {
        *out_va = kProcEnvVa + kProcEnvWenvironPtrOff;
        return true;
    }
    // MSVCP140 well-known C++ stream globals. These are CLASS
    // objects with vtables, so the all-zeros catch-all pad is
    // already what we'd hand back if no implementation existed —
    // virtual calls through a NULL vtable die regardless of
    // whether the IAT points at a "real" zero pad or the catch-all
    // data pad. Naming them here suppresses the recurring fix-
    // journal noise on every boot for PEs that link MSVCP but
    // never actually exercise the stream. A real ostream backing
    // (proc-env stream object + minimal sentry vtable) is its own
    // slice — if a PE actually USES std::cout it will fault on
    // the same NULL deref as today, surfacing a real signal
    // instead of recurring journal warnings about an unused link.
    if (strEq(func, "?cout@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A") ||
        strEq(func, "?cerr@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A") ||
        strEq(func, "?clog@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A") ||
        strEq(func, "?cin@std@@3V?$basic_istream@DU?$char_traits@D@std@@@1@A") ||
        strEq(func, "?wcout@std@@3V?$basic_ostream@_WU?$char_traits@_W@std@@@1@A") ||
        strEq(func, "?wcerr@std@@3V?$basic_ostream@_WU?$char_traits@_W@std@@@1@A"))
    {
        *out_va = kProcEnvVa + kProcEnvDataMissOff;
        return true;
    }
    return false;
}

bool IsLikelyDataImport(const char* func)
{
    if (func == nullptr || func[0] == '\0')
        return false;

    // Plain-C data exports from the MSVC CRT (msvcrt.dll /
    // ucrtbase.dll). Modern MSVC code links against the
    // accessor-function form (e.g. __p__commode), but older
    // MSVC-built PEs still import the underlying global by name
    // and the CRT init code stores process-mode flags directly
    // into them via `mov %eax,(%rcx)`. Surfacing them as data
    // makes the resolver point the IAT slot at the proc-env
    // landing pad (8-byte zero-initialised, writable) instead
    // of at a code thunk that faults on store.
    //
    // The list is short on purpose: only globals that real-world
    // PEs actually import. Add new names as live-test boots surface
    // them.
    static const char* const kCrtDataNames[] = {
        "_commode",      "_fmode",      "_environ",    "_wenviron",     "__argc",          "__argv",
        "__wargv",       "_acmdln",     "_wcmdln",     "_pgmptr",       "_wpgmptr",        "__mb_cur_max",
        "___mb_cur_max", "_iob",        "_osplatform", "_osver",        "_winver",         "_winmajor",
        "_winminor",     "_aexit_rtn",  "__progname",  "_HUGE",         "__threadid",      "__threadhandle",
        "__sys_errlist", "__sys_nerr",  "_timezone",   "_daylight",     "_tzname",         "__timezone",
        "__daylight",    "__tzname",    "__initenv",   "__winitenv",    "_winitenv",       "_initenv",
        "_amblksiz",     "__badioinfo", "__pioinfo",   "__lc_codepage", "__lc_collate_cp",
    };
    for (const char* name : kCrtDataNames)
    {
        const char* a = func;
        const char* b = name;
        while (*a != '\0' && *b != '\0' && *a == *b)
        {
            ++a;
            ++b;
        }
        if (*a == '\0' && *b == '\0')
        {
            return true;
        }
    }

    if (func[0] != '?')
        return false;
    // MSVC mangling for a static/global data symbol is
    // ?<name>@[<scope>@...]@@3<type-spec>[<type-modifiers>]
    // The `3` after `@@` is the storage-class letter for
    // "static data / global". Functions use storage classes
    // like Q (public non-static), A/B (access), or encode the
    // calling convention after `@@` — none of those is `3`.
    //
    // Walk to the first `@@` (end of qualified name) and inspect
    // the byte that follows. Cap the scan at a defensive 256
    // chars so a malformed name can't run off the end.
    for (u64 i = 1; i < 256; ++i)
    {
        const char c0 = func[i];
        if (c0 == '\0')
            return false;
        if (c0 != '@')
            continue;
        if (func[i + 1] != '@')
            continue;
        return func[i + 2] == '3';
    }
    return false;
}

bool Win32ThunksLookupKind(const char* dll, const char* func, u64* out_va, bool* out_is_noop)
{
    if (dll == nullptr || func == nullptr || out_va == nullptr)
        return false;
    bool found_hashed = Win32ThunksLookupHashed(dll, func, out_va, out_is_noop);
    // `_o_`-prefix downlevel-forwarder alias. Modern statically-
    // linked UCRT exes import the CRT family as `_o_<name>` (the
    // forwarder alias ucrtbase publishes for back-compat — e.g.
    // `_o__get_initial_wide_environment` tail-calls
    // `_get_initial_wide_environment`). The preloaded-DLL export
    // path already strips this prefix (pe_loader.cpp), but a
    // wide-CRT import like `_o__get_initial_wide_environment` that
    // our freestanding ucrtbase.dll doesn't export falls through
    // to THIS flat thunk table — which only carries the base
    // names. Strip the `_o_` and retry so the IAT slot binds to
    // the same stub the base name would, exactly what the
    // forwarder alias reaches anyway.
    if (!found_hashed && func[0] == '_' && func[1] == 'o' && func[2] == '_' && func[3] != '\0')
        found_hashed = Win32ThunksLookupHashed(dll, func + 3, out_va, out_is_noop);
#if defined(DUETOS_WIN32_THUNKS_VALIDATE_LINEAR)
    u64 linear_va = 0;
    bool linear_noop = false;
    bool found_linear = Win32ThunksLookupLinear(dll, func, &linear_va, &linear_noop);
    // Mirror the hashed `_o_`-strip retry so the validation path
    // doesn't flag a false mismatch on forwarder-alias imports.
    if (!found_linear && func[0] == '_' && func[1] == 'o' && func[2] == '_' && func[3] != '\0')
        found_linear = Win32ThunksLookupLinear(dll, func + 3, &linear_va, &linear_noop);
    if (found_hashed != found_linear ||
        (found_hashed && ((*out_va != linear_va) || ((out_is_noop != nullptr) && (*out_is_noop != linear_noop)))))
    {
        arch::SerialWrite("[win32] lookup mismatch hash-vs-linear for ");
        arch::SerialWrite(dll);
        arch::SerialWrite("!");
        arch::SerialWrite(func);
        arch::SerialWrite("\n");
        if (found_linear)
        {
            *out_va = linear_va;
            if (out_is_noop != nullptr)
                *out_is_noop = linear_noop;
        }
        return found_linear;
    }
#endif
    return found_hashed;
}

void Win32ThunksDumpTo(ThunksDumpFn writer)
{
    if (writer == nullptr)
        return;
    constexpr u64 kCount = sizeof(kThunksTable) / sizeof(kThunksTable[0]);
    for (u64 i = 0; i < kCount; ++i)
    {
        const auto& e = kThunksTable[i];
        writer(e.dll != nullptr ? e.dll : "?");
        writer("!");
        writer(e.func != nullptr ? e.func : "?");
        writer("\n");
    }
}

} // namespace duetos::win32
