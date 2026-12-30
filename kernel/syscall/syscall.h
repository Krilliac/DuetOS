#pragma once

#include "arch/x86_64/traps.h"
#include "util/types.h"

/*
 * DuetOS syscall gate — v0.
 *
 * One vector today: 0x80, reached from ring 3 via `int 0x80`. The gate
 * is a DPL=3 interrupt descriptor, so ring-3 code can issue the int
 * without #GP'ing; once delivered, the trap frame lands on the current
 * task's RSP0 kernel stack and isr_common calls into
 * `core::SyscallDispatch` via the main TrapDispatch.
 *
 * Calling convention (v0):
 *   - Syscall number in rax.
 *   - Args in rdi, rsi, rdx (up to three for the first pass — extend to
 *     r10, r8, r9 when a real consumer needs it).
 *   - Return value in rax. A syscall that never returns (SYS_exit)
 *     simply tail-calls sched::SchedExit from inside the dispatcher;
 *     the half-consumed trap frame is abandoned with its task.
 *
 * Syscall numbers are ABI — once published, NEVER renumber. Add new
 * numbers at the tail of the enum; retired numbers stay with a
 * `// reserved — do not reuse` comment.
 *
 * Context: kernel. `SyscallInit` runs once after IdtInit, before any
 * user task is spawned.
 */

namespace duetos::core
{

// Native performance snapshot ABI used by psapi!GetPerformanceInfo
// and kernel32!K32GetPerformanceInfo. Field order mirrors Win32's
// PERFORMANCE_INFORMATION on x64: cb (u32), then SIZE_T counters,
// then DWORD counts. Memory counters are page counts except PageSize.
struct SystemPerformanceInfo
{
    u32 cb;
    u32 _pad0;
    u64 CommitTotal;
    u64 CommitLimit;
    u64 CommitPeak;
    u64 PhysicalTotal;
    u64 PhysicalAvailable;
    u64 SystemCache;
    u64 KernelTotal;
    u64 KernelPaged;
    u64 KernelNonpaged;
    u64 PageSize;
    u32 HandleCount;
    u32 ProcessCount;
    u32 ThreadCount;
    u32 _pad1;
};
static_assert(sizeof(SystemPerformanceInfo) == 104, "x64 PERFORMANCE_INFORMATION-compatible size");

// The same snapshot followed by figures PERFORMANCE_INFORMATION has no field
// for. A caller asks for it by passing its size; new fields go at the end.
struct SystemPerformanceInfoEx
{
    SystemPerformanceInfo base;
    u64 InstalledPages; // all RAM fitted; PhysicalTotal is the usable part
};
static_assert(sizeof(SystemPerformanceInfoEx) == 112, "published ABI size");

enum SyscallNumber : u64
{
    SYS_EXIT = 0,
    SYS_GETPID = 1,
    SYS_WRITE = 2,
    SYS_YIELD = 3,
    // SYS_STAT: rdi = user pointer to NUL-terminated path, rsi = user
    // pointer to a u64 output slot that receives the file size.
    // Returns 0 on success, -1 on any failure (path not found, path
    // out of jail, bad user pointer, or cap missing). Gated on
    // kCapFsRead. Path lookup is anchored at CurrentProcess()->root
    // — a sandboxed process's namespace is its subtree only.
    SYS_STAT = 4,
    // SYS_READ: rdi = user pointer to NUL-terminated path, rsi = user
    // pointer to destination buffer, rdx = buffer capacity in bytes.
    // Returns number of bytes actually written on success (≤ both
    // the file size and the buffer capacity), 0 for an empty file,
    // or -1 on failure (cap missing, path out of jail, not a file,
    // bad user pointers). Gated on kCapFsRead; lookup is anchored
    // at CurrentProcess()->root.
    SYS_READ = 5,
    // SYS_DROPCAPS: rdi = bitmask of caps to remove from the
    // calling process's CapSet. Always succeeds (dropping a cap
    // the process doesn't hold is a no-op). The drop is
    // irreversible — there's no SYS_GRANTCAPS. Useful pattern:
    // a process starts trusted, does trusted initialization,
    // then SYS_DROPCAPS'es down to a minimal set before parsing
    // untrusted input. Returns 0 always. No cap check on the
    // syscall itself (anyone can make themselves LESS
    // privileged).
    SYS_DROPCAPS = 6,
    // SYS_SPAWN: rdi = user pointer to NUL-terminated ELF path,
    // rsi = path length (caller-supplied to bound the CopyFromUser).
    // Returns the new child pid on success, or (u64)-1 on any
    // failure (cap missing, path out of jail, not a file, invalid
    // ELF, OOM). Gated on kCapFsRead (file-path access is the
    // observable primitive) — a sandbox without it can't name
    // a binary to spawn in the first place. The child inherits
    // the caller's CapSet + namespace root (POSIX fork+exec
    // shape: spawn-from-path, same privileges down).
    SYS_SPAWN = 7,
    // SYS_GETPROCID: no args. Returns CurrentProcess()->pid —
    // distinct from SYS_GETPID, which returns the scheduler's
    // task id. Win32's GetCurrentProcessId/GetCurrentThreadId
    // map to this pair: process id is the `Process` struct's
    // pid (what `[proc] create pid=N` logs); thread id is the
    // scheduler task id (what `[sched] created task id=N`
    // logs). In v0 each process has exactly one task, but the
    // two IDs already come from different counters — the
    // stubs in kernel/subsystems/win32 need to distinguish.
    SYS_GETPROCID = 8,
    // SYS_GETLASTERROR / SYS_SETLASTERROR: Win32 last-error
    // read/write. GetLastError takes no args and returns the
    // caller's task-local Win32 error slot. SetLastError takes
    // rdi = new error code (low 32 bits) and returns the previous
    // value in rax for diagnostics. Both are unprivileged — a
    // thread's own error slot is not cap-gated. Real Windows stores
    // this in the TEB at offset 0x68; until the full writable TEB
    // lands, DuetOS stores the value on the scheduler Task so
    // threads in the same Process do not race each other.
    SYS_GETLASTERROR = 9,
    SYS_SETLASTERROR = 10,

    // SYS_HEAP_ALLOC / SYS_HEAP_FREE: Win32 process-heap
    // allocator backends. HEAP_ALLOC takes rdi = size in bytes,
    // returns the user VA of the allocation (0 on OOM).
    // HEAP_FREE takes rdi = pointer returned by a prior
    // HEAP_ALLOC, returns 0 (value ignored by the user stubs).
    //
    // Unprivileged: every Win32 process gets its own heap
    // region mapped at 0x50000000 when the PE loader stands
    // up the stubs page. The kernel32 stubs HeapAlloc /
    // HeapFree / malloc / free / calloc trampoline through
    // these syscalls. See kernel/subsystems/win32/heap.h.
    SYS_HEAP_ALLOC = 11,
    SYS_HEAP_FREE = 12,

    // SYS_PERF_COUNTER: no args. Returns the kernel tick
    // counter from arch::TimerTicks() — a monotonically
    // increasing u64, incremented at kTickFrequencyHz
    // (100 Hz → 10 ms resolution). Used by the Win32
    // QueryPerformanceCounter / GetTickCount stubs; the
    // kernel32 stub can convert ticks → ms or hand the raw
    // value through.
    //
    // Unprivileged — exposing the tick counter leaks boot
    // time and timing info, but so does any millisecond-
    // resolution clock; we accept it.
    SYS_PERF_COUNTER = 13,

    // SYS_HEAP_SIZE: rdi = user pointer previously returned
    // by SYS_HEAP_ALLOC. Returns the block's payload
    // capacity in bytes (the rounded-up allocation size
    // recorded in the block header, minus the 16-byte
    // header). Returns 0 for a null pointer or a pointer
    // outside the caller's heap region. Backs Win32
    // HeapSize.
    SYS_HEAP_SIZE = 14,

    // SYS_HEAP_REALLOC: rdi = existing user pointer (may be
    // 0 to request a fresh allocation), rsi = new requested
    // size in bytes. Returns the new user VA (possibly
    // equal to rdi if the existing block already fit) or 0
    // on failure. Semantics: if rdi == 0, equivalent to
    // SYS_HEAP_ALLOC(rsi). If rsi == 0, frees rdi and
    // returns 0 (ucrt-realloc convention). Otherwise, if
    // the existing block's payload is already >= rsi the
    // same pointer comes back unchanged; if not, a new
    // block is allocated, the old payload is copied across,
    // and the old block is freed. Backs Win32 HeapReAlloc,
    // ucrt realloc, msvcrt realloc.
    SYS_HEAP_REALLOC = 15,

    // SYS_WIN32_MISS_LOG: rdi = the miss-logger trampoline's own
    // RETURN ADDRESS (the byte just past the call that reached
    // it). No arguments beyond that; no meaningful return value
    // (the trampoline zeroes rax itself).
    //
    // The handler decodes that return address back to the IAT
    // slot VA — recognising both `FF 15 disp32`
    // (call qword [rip+disp32]) and `E8 rel32` into an
    // `FF 25` import thunk — looks the slot up in
    // `CurrentProcess()->win32_iat_misses`, and emits a
    // `[win32-miss] fn=... slot=... called-from=... in-module=...`
    // line so the boot log tells us, in real time, exactly which
    // unstubbed import the PE just reached and from where.
    //
    // rdi used to carry the already-decoded slot VA, with the
    // decode done in the trampoline's hand-assembled bytes. That
    // version knew only the `E8` shape and validated it with a
    // single byte compare, so a release-built DLL using the `FF 15`
    // shape produced a confidently wrong address roughly once every
    // 256 imports. Decoding here keeps the arithmetic next to the
    // checked user-copy path and lets a shape we cannot read be
    // reported as unread rather than guessed at.
    //
    // Unprivileged — the trampoline is our own code, the decode
    // reads only this process's own mappings through
    // `mm::CopyFromUser`, and the lookup reads only this process's
    // own table.
    SYS_WIN32_MISS_LOG = 16,

    // SYS_GETTIME_FT: returns the current wall-clock time as a
    // Windows FILETIME — a u64 count of 100-nanosecond intervals
    // since 1601-01-01 00:00:00 UTC. No arguments. Reads the
    // CMOS RTC, converts, returns in rax. Used by the Win32
    // `GetSystemTimeAsFileTime` stub to replace the old
    // "write 0 and return" placeholder with a real timestamp.
    SYS_GETTIME_FT = 17,

    // SYS_NOW_NS: returns nanoseconds since boot in rax. No args.
    // Backed by the HPET counter × femtosecond-period / 1e6 —
    // ~70 ns resolution on QEMU (14.318 MHz HPET), nanosecond
    // resolution on modern chipsets. Used by the Win32
    // QueryPerformanceCounter stub for a sub-millisecond
    // high-resolution clock.
    SYS_NOW_NS = 18,

    // SYS_SLEEP_MS: rdi = milliseconds to block. Returns 0 on
    // wake. Special-cased: rdi == 0 behaves like SYS_YIELD (drop
    // the current time slice, reschedule). Otherwise the caller
    // is moved to the sleep queue and woken by the timer tick
    // after at least `rdi` ms have elapsed.
    //
    // Resolution is bounded by the scheduler tick (100 Hz today
    // = 10 ms grain). A request for 5 ms still sleeps a full
    // tick — Sleep semantics are "at least", never "at most".
    // Backs Win32 `Sleep` and `SleepEx`.
    //
    // Unprivileged. The only resource consumed is a slot on the
    // sleep queue, which is per-process bounded by the existing
    // task budget.
    SYS_SLEEP_MS = 19,

    // SYS_FILE_OPEN: rdi = user pointer to NUL-terminated ASCII
    // path, rsi = path-length cap (caller-supplied to bound the
    // CopyFromUser). Returns an opaque positive Win32 file handle:
    // low tag bits 0 through 11 are 0x100 through 0x10F and the non-zero
    // slot generation occupies bits 12 through 30. Returns u64(-1) on any
    // failure (cap missing, path out of jail, not a file, no free
    // slot, bad user pointer).
    // Gated on kCapFsRead — same gate as SYS_READ / SYS_STAT.
    // Granted access (fs/win32_file_access.h): when rsi bit 31 is set,
    // rdx = Win32 dwDesiredAccess, normalized into the handle's mask;
    // reads need FILE_READ_DATA, writes / truncation FILE_WRITE_DATA or
    // FILE_APPEND_DATA, SetFileTime FILE_WRITE_ATTRIBUTES. Without the
    // bit (legacy callers; rdx is not read) the handle gets read and
    // write data, as before. Share mode: when rsi bit 30 is set, r10 =
    // Win32 dwShareMode, stored with the handle; a FAT32 file held by a
    // handle without FILE_SHARE_DELETE makes SYS_FILE_UNLINK /
    // SYS_FILE_RENAME fail with STATUS_SHARING_VIOLATION. Without the bit
    // the handle shares everything.
    //
    // The handle stays valid until SYS_FILE_CLOSE; reads via
    // SYS_FILE_READ advance a per-handle cursor that starts at 0.
    // Backs Win32 CreateFileA. CreateFileW does its own UTF-16
    // → ASCII strip in the user-mode stub before issuing this
    // syscall.
    SYS_FILE_OPEN = 20,

    // SYS_FILE_READ: rdi = handle (Win32-shaped), rsi = user dst
    // buffer, rdx = byte count cap. Returns bytes actually
    // copied (≤ both `rdx` and remaining bytes in the file from
    // the cursor) on success, 0 at EOF, u64(-1) on failure
    // (closed handle, bad user pointer). Advances the per-handle
    // cursor by the returned count. Unprivileged — the caller
    // already proved cap ownership at SYS_FILE_OPEN.
    SYS_FILE_READ = 21,

    // SYS_FILE_CLOSE: rdi = handle. Returns 0 on success or no-op
    // (closing an already-closed / never-opened handle is a
    // documented no-op in the Win32 contract). Frees the slot
    // for re-use. Unprivileged.
    SYS_FILE_CLOSE = 22,

    // SYS_FILE_SEEK: rdi = handle, rsi = signed offset, rdx =
    // whence (0 = SET, 1 = CUR, 2 = END). Returns the new
    // cursor position (relative to file start) on success, or
    // u64(-1) on failure. v0 clamps the cursor to [0, file_size]
    // — seeking past EOF lands at file_size, seeking before
    // start lands at 0. Backs Win32 SetFilePointerEx.
    SYS_FILE_SEEK = 23,

    // SYS_FILE_FSTAT: rdi = handle, rsi = user pointer to a
    // u64 output slot that receives the file size in bytes.
    // Returns 0 on success, u64(-1) on bad handle / bad user
    // pointer. Does NOT modify the read cursor (unlike
    // SYS_FILE_SEEK with SEEK_END which would). Backs Win32
    // GetFileSizeEx + GetFileSize.
    SYS_FILE_FSTAT = 24,

    // SYS_MUTEX_CREATE: rdi = bInitialOwner (0 or 1).
    // Allocates a per-process KMutex and returns a positive opaque handle
    // whose low tag identifies the mutex slot and whose high bits carry its
    // generation. On bInitialOwner=1 the calling task is
    // recorded as the owner with recursion=1 — subsequent
    // SYS_MUTEX_WAIT calls from the same task increment
    // recursion (Win32 mutexes are recursive). Returns u64(-1)
    // on slot exhaustion. Backs Win32 CreateMutexW / CreateMutexA.
    SYS_MUTEX_CREATE = 25,

    // SYS_MUTEX_WAIT: rdi = mutex handle, rsi = timeout in ms
    // (0xFFFFFFFF = INFINITE). Returns:
    //   0           — WAIT_OBJECT_0   (got the mutex)
    //   0x102       — WAIT_TIMEOUT    (woken by timer, not by release)
    //   u64(-1)     — WAIT_FAILED     (bad handle)
    // Recursive: if the owner is the calling task, recursion++ and
    // we return WAIT_OBJECT_0 immediately. Otherwise blocks on the
    // mutex's waitqueue with the given timeout. ReleaseMutex's
    // hand-off sets owner=us before waking, so the lock is already
    // ours on return. The active WaitForSingleObject v4 adapter preserves
    // the full opaque value for the syscall, classifies generation-tagged
    // mutex/event/semaphore handles by their low 12-bit tag, and still routes
    // the legacy slot-only thread band. Unknown types take the transitional
    // user-mode pseudo-signal path.
    SYS_MUTEX_WAIT = 26,

    // SYS_MUTEX_RELEASE: rdi = mutex handle. Returns 0 on
    // success, u64(-1) on bad handle or non-owner release
    // (ERROR_NOT_OWNER). Decrements recursion; on reaching 0,
    // clears owner and hands off to the longest-waiting blocker
    // (FIFO via WaitQueueWakeOne) — that waiter's SYS_MUTEX_WAIT
    // call returns WAIT_OBJECT_0 with the lock already theirs.
    // Backs Win32 ReleaseMutex.
    SYS_MUTEX_RELEASE = 27,

    // SYS_VMAP: rdi = byte size (rounded up to next page).
    // Allocates the next N = ceil(size / 4096) physical frames
    // via AllocateFrame and maps them RW + NX + User into the
    // caller's address space at Process::vmap_base +
    // vmap_pages_used * 4096, then bumps vmap_pages_used.
    // Returns the base VA of the allocation on success, or 0
    // on failure (arena exhausted / OOM).
    //
    // v0 is bump-only — SYS_VUNMAP is a documented leak so
    // there's no fragmentation/coalescing to worry about. A
    // second slice can replace this with a region tracker
    // when a workload genuinely needs reclaim.
    //
    // Unprivileged. Pages are mapped into the caller's own AS,
    // bounded by kWin32VmapCapPages (128 = 512 KiB per process).
    // Backs Win32 VirtualAlloc with flAllocationType covering
    // MEM_COMMIT | MEM_RESERVE; flProtect is silently coerced
    // to RW+NX (the DuetOS W^X policy — no W+X pages).
    SYS_VMAP = 28,

    // SYS_VUNMAP: rdi = VA, rsi = size. Returns 0 on success,
    // u64(-1) on failure. v0 is a NO-OP that validates the VA
    // falls inside the vmap arena + returns 0 — no physical
    // reclaim. A leak, logged as such, but deterministic: the
    // kernel's per-process frame budget eventually clamps a
    // runaway allocator. Backs Win32 VirtualFree.
    SYS_VUNMAP = 29,

    // SYS_EVENT_CREATE: rdi = bManualReset (0 or 1),
    // rsi = bInitialState (0 or 1). Allocates a per-process KEvent and
    // returns its positive generation-tagged opaque handle on success,
    // u64(-1) on table exhaustion.
    //
    // Manual-reset events stay signaled after a wait succeeds;
    // auto-reset events clear the signal on successful wait.
    // Backs Win32 CreateEventW / CreateEventA / CreateEventExW.
    SYS_EVENT_CREATE = 30,

    // SYS_EVENT_SET: rdi = event handle. Marks the event
    // signaled and wakes waiters:
    //   * Manual-reset: wakes ALL waiters; signal stays set.
    //   * Auto-reset: wakes ONE waiter; auto-clears the signal
    //     if a waiter was woken (matches Win32 docs).
    // Returns 0 on success, u64(-1) on bad handle. Backs Win32
    // SetEvent.
    SYS_EVENT_SET = 31,

    // SYS_EVENT_RESET: rdi = event handle. Clears the signal.
    // Returns 0 on success, u64(-1) on bad handle. Backs Win32
    // ResetEvent. Mostly a no-op for auto-reset events (they
    // auto-clear anyway).
    SYS_EVENT_RESET = 32,

    // SYS_EVENT_WAIT: rdi = event handle, rsi = timeout_ms.
    // Returns WAIT_OBJECT_0 (0) on success, WAIT_TIMEOUT (0x102)
    // on timeout, or u64(-1) on bad handle. Same shape as
    // SYS_MUTEX_WAIT. Blocking semantics:
    //   * Already signaled: return immediately; auto-reset events
    //     clear the signal first.
    //   * Not signaled: block on the event's waitqueue; timeout
    //     via WaitQueueBlockTimeout.
    //   * INFINITE timeout (0xFFFFFFFF): block forever via
    //     WaitQueueBlock.
    SYS_EVENT_WAIT = 33,

    // SYS_TLS_ALLOC: no args. Returns the lowest unused TLS
    // slot index (0..63) or u64(-1) if all 64 slots are in use.
    // Sets the corresponding bit in Process::tls_slot_in_use.
    // Backs Win32 TlsAlloc (+FlsAlloc aliases).
    SYS_TLS_ALLOC = 34,

    // SYS_TLS_FREE: rdi = slot index. Returns 0 on success,
    // u64(-1) on bad index / unallocated slot. Clears the
    // in-use bit and advances the slot's lifetime generation.
    // Failure sets task-local LastError to ERROR_INVALID_PARAMETER.
    // Backs Win32 TlsFree.
    SYS_TLS_FREE = 35,

    // SYS_TLS_GET: rdi = slot index. Returns the calling task's
    // stored u64 value, or 0 for an unset/stale/invalid index.
    // Sets task-local LastError to ERROR_SUCCESS for an in-range
    // index or ERROR_INVALID_PARAMETER for an out-of-range index.
    // Backs Win32 TlsGetValue.
    SYS_TLS_GET = 36,

    // SYS_TLS_SET: rdi = slot index, rsi = value. Returns 0
    // on success; a bad index returns u64(-1) and sets
    // ERROR_INVALID_PARAMETER. Silently succeeds
    // even if the slot was allocated and then freed — caller
    // is responsible for tracking which slots are live.
    // Backs Win32 TlsSetValue.
    SYS_TLS_SET = 37,

    // SYS_BP_INSTALL: install a hardware breakpoint on the
    // current task. rdi = va, rsi = BpKind (1=exec, 2=write,
    // 3=read/write) OR'd with flags (bit 4 = suspend-on-hit),
    // rdx = length (1/2/4/8). Returns a non-zero breakpoint id
    // on success, or u64(-1) on error. Requires kCapDebug on
    // the caller's process. The BP rides per-task DR state,
    // so context switches preserve it; other tasks running on
    // other CPUs don't see it.
    //
    // Suspend-on-hit (rsi |= 0x10): when this BP fires on a
    // ring-3 instruction, the hitting task is parked on a
    // wait-queue and the scheduler picks something else. An
    // operator drives resume/step/inspect via the `bp` shell
    // command (phase 3 has no ring-3 inspect syscall yet —
    // the caller either suspends itself and waits for an
    // external resumer, or a sibling task resumes it).
    SYS_BP_INSTALL = 38,

    // SYS_BP_REMOVE: remove a breakpoint previously returned
    // by SYS_BP_INSTALL. rdi = id. Returns 0 on success,
    // u64(-1) on unknown id. Requires kCapDebug. Removing a
    // BP that belongs to a different process returns -1
    // (BPs are scoped per-process).
    SYS_BP_REMOVE = 39,

    // SYS_GETTIME_ST: rdi = user pointer to a 16-byte SYSTEMTIME
    // struct. Samples the RTC and fills the struct in place with
    // year/month/dayOfWeek/day/hour/minute/second/milliseconds.
    // Returns 0 on success, u64(-1) on EFAULT.
    //
    // Companion to SYS_GETTIME_FT (17): FT returns a u64 FILETIME
    // in rax; ST writes a SYSTEMTIME into the caller's buffer.
    // The Win32 GetSystemTime / GetLocalTime stubs route through
    // this; LocalTime is the same as SystemTime until we have a
    // timezone database.
    SYS_GETTIME_ST = 40,

    // SYS_ST_TO_FT: rdi = user pointer to an input SYSTEMTIME,
    // rsi = user pointer to an output FILETIME. Converts the 8
    // WORD calendar fields to a 100-ns-tick count since
    // 1601-01-01 UTC. Returns 0 on success; u64(-1) on EFAULT
    // or on out-of-range input (year < 1601, month 0 or > 12,
    // day 0 or > 31). Backs Win32 SystemTimeToFileTime.
    SYS_ST_TO_FT = 41,

    // SYS_FT_TO_ST: rdi = user pointer to an input FILETIME,
    // rsi = user pointer to an output SYSTEMTIME. Reverse of
    // SYS_ST_TO_FT. Backs Win32 FileTimeToSystemTime.
    SYS_FT_TO_ST = 42,

    // SYS_FILE_WRITE: rdi = opaque positive Win32 file handle
    // with low tag 0x100 through 0x10F and non-zero generation in bits 12 through 30,
    // rsi = user pointer to source bytes, rdx = byte count.
    // Writes `rdx` bytes at the handle's current cursor and
    // advances the cursor by the bytes-written count. Returns
    // bytes written (0..rdx) or u64(-1) on bad handle / bad
    // user pointer / EOF-no-grow / I/O failure / cap denied.
    //
    // Cap-gated on kCapFsWrite. Backing dispatch:
    //   Ramfs  → -1 (ramfs is .rodata, refuses writes).
    //   Fat32  → in-place when cursor+rdx <= file_size; otherwise
    //            Fat32WriteAtPath grows the cluster chain and
    //            patches the dir entry's size. Routing keeps the
    //            in-volume path captured at open / create time.
    //            Handles whose original path didn't fit in the
    //            64-byte cap fall back to in-place + short-write
    //            at EOF.
    //
    // Backs Win32 WriteFile / WriteFileEx for handle-based I/O.
    SYS_FILE_WRITE = 43,

    // SYS_FILE_CREATE: rdi = user pointer to NUL-terminated
    // ASCII path, rsi = path-buffer cap (bytes), rdx = user
    // pointer to initial bytes (may be 0/null for empty file),
    // r10 = initial byte count. Creates the file at `path` with
    // `r10` bytes of initial content; returns an opaque positive
    // Win32 file handle with low tag 0x100 through 0x10F and non-zero
    // generation in bits 12 through 30 on success, u64(-1)
    // on failure (bad path / cap denied / parent-dir missing /
    // duplicate name / OOM / I/O failure).
    //
    // Cap-gated on kCapFsWrite. Path routing follows the same
    // /disk/<idx>/<rest> convention as SYS_FILE_OPEN; ramfs
    // paths fail (no create on read-only backing). Fat32 paths
    // call Fat32CreateAtPath under the hood, then look up the
    // freshly-planted entry and allocate a handle pointing at
    // it — so the caller can immediately write/read the new
    // file via the same handle.
    //
    // Backs Win32 CreateFileW with dwCreationDisposition =
    // CREATE_NEW or CREATE_ALWAYS.
    SYS_FILE_CREATE = 44,

    // SYS_THREAD_CREATE: rdi = user-mode start VA (thread
    // proc), rsi = user-mode parameter (passed as RCX on x64
    // thread entry or [esp+4] on i386 PE32 __stdcall entry),
    // rdx = requested stack reserve in bytes (0 = default
    // 64 KiB; clamped to [64 KiB, 4 MiB] and page-aligned).
    // Bit 31 of rdx, with the bits above it clear, starts the
    // thread suspended: it runs after SYS_THREAD_RESUME.
    // Spawns a new Task sharing the caller's Process +
    // AddressSpace + cap set with a guarded demand-grown stack
    // from `UserStackArena` and a private per-thread TEB/TLS.
    //
    // Returns a Win32 pseudo-handle (kWin32ThreadBase +
    // slot_idx, i.e. 0x400..0x417) on success, u64(-1) on bad
    // start VA / cap denied / slot-table full / stack-arena
    // exhausted / Task-creation failure. Cap-gated on
    // kCapSpawnThread.
    //
    // v0 limitations documented at Process::Win32ThreadHandle.
    // Backs Win32 CreateThread / CreateRemoteThread-on-self.
    SYS_THREAD_CREATE = 45,

    // SYS_DEBUG_PRINT: rdi = user pointer to NUL-terminated ASCII
    // string. Emits "[odbg] ..." on serial. Cap-gated on
    // kCapSerialConsole. Backs Win32 OutputDebugStringA.
    SYS_DEBUG_PRINT = 46,

    // SYS_MEM_STATUS: rdi = user pointer to a 64-byte Win32
    // MEMORYSTATUSEX struct. Populates from frame allocator
    // stats. Backs Win32 GlobalMemoryStatusEx.
    SYS_MEM_STATUS = 47,

    // SYS_WAIT_MULTI: rdi = count, rsi = user pointer to handle
    // array, rdx = mode (bWaitAll, or an alertable mode), r10 =
    // timeout_ms. Blocks without polling. Returns WAIT_OBJECT_0+i /
    // WAIT_ABANDONED_0+i / WAIT_IO_COMPLETION / STATUS_ALERTED /
    // WAIT_TIMEOUT / WAIT_FAILED. Full ABI in
    // subsystems/win32/wait_syscall.h. Backs Win32
    // WaitForMultipleObjects(Ex).
    SYS_WAIT_MULTI = 48,

    // SYS_SYSTEM_INFO: rdi = user pointer to Win32 SYSTEM_INFO
    // (48 bytes). Populates with x86_64 constants. Backs
    // GetSystemInfo / GetNativeSystemInfo.
    SYS_SYSTEM_INFO = 49,

    // SYS_DEBUG_PRINTW: rdi = user pointer to NUL-terminated
    // UTF-16LE string. Strips to ASCII, emits "[odbgw] ...".
    // Backs Win32 OutputDebugStringW.
    SYS_DEBUG_PRINTW = 50,

    // SYS_SEM_CREATE: rdi = initial count, rsi = max count.
    // Returns a positive generation-tagged opaque handle whose low tag is
    // 0x501..0x53F (internal table identities 1..63), or -1. Bits 12..30
    // carry the non-zero, non-wrapping generation. Backs Win32
    // CreateSemaphoreW / CreateSemaphoreA.
    SYS_SEM_CREATE = 51,

    // SYS_SEM_RELEASE: rdi = handle, rsi = release count.
    // Returns PREVIOUS count on success. Wakes up to rsi
    // waiters. Backs Win32 ReleaseSemaphore.
    SYS_SEM_RELEASE = 52,

    // SYS_SEM_WAIT: rdi = the full opaque handle, rsi = timeout_ms.
    // Blocks until count > 0, decrements, returns 0 (WAIT_OBJECT_0).
    // Dispatched by the low-tag semaphore classifier in the active
    // WaitForSingleObject v4 adapter.
    SYS_SEM_WAIT = 53,

    // SYS_THREAD_WAIT: rdi = thread handle (0x400..0x417),
    // rsi = timeout_ms. Blocks on the per-slot wait queue until exited.
    // Dispatched by the thread range in WaitForSingleObject v4.
    SYS_THREAD_WAIT = 54,

    // SYS_THREAD_EXIT_CODE: rdi = thread handle (0x400..0x417).
    // Returns the recorded exit code (u32) as u64, or 0x103
    // (STILL_ACTIVE) if the thread is still running. Returns
    // u64(-1) on bad handle. The kernel writes this slot from
    // SYS_EXIT when a Win32 thread task dies.
    // Backs Win32 GetExitCodeThread.
    SYS_THREAD_EXIT_CODE = 55,

    // SYS_NT_INVOKE: Windows NT syscall forwarding gateway.
    // rdi = NT syscall number (e.g. 0x0F for NtClose).
    // rsi..r9 carry up to five NT-ABI arguments.
    // Returns the translated NTSTATUS in rax, or
    // STATUS_NOT_IMPLEMENTED (0xC0000002) for any NT number not
    // yet wired into the NT→Linux translator.
    //
    // Purpose: lets a user-mode ntdll.dll shim forward NT calls
    // into the kernel without every individual NT stub needing
    // its own SYS_* number. The kernel-side translator (in
    // subsystems/translation/translate.cpp::NtTranslateToLinux)
    // maps a small set of NT calls (NtClose, NtYieldExecution,
    // NtDelayExecution, NtQueryPerformanceCounter,
    // NtGetCurrentProcessorNumber, NtFlushBuffersFile,
    // NtGetTickCount, NtQuerySystemTime, NtTerminateThread,
    // NtTerminateProcess) onto matching Linux handlers in
    // subsystems/linux/syscall.cpp.
    //
    // This is the Windows→Linux fallback path: anything a Win32
    // subsystem needs that already has a Linux implementation
    // can be reached via this bridge rather than reinvented on
    // the native side.
    //
    // Moved to 56 from the original 46 during the merge of
    // claude/refactor-inspect-command into the win32 development
    // branch — the win32 work had already published 46..55.
    SYS_NT_INVOKE = 56,

    // SYS_DLL_PROC_ADDRESS: Win32 GetProcAddress, table-backed.
    // rdi = HMODULE (the DLL's load base VA; 0 = "any
    //       registered DLL", matches the common case where the
    //       caller already narrows to a specific DLL by name
    //       via our future GetModuleHandle path).
    // rsi = user pointer to a NUL-terminated ASCII function
    //       name. Bounded-copied via CopyFromUser.
    //
    // Returns the absolute VA of the exported function on hit,
    // or 0 on miss (module not in the process's DLL table,
    // name not exported, forwarder — forwarder chasing not yet
    // implemented).
    //
    // Part of the DLL-loader work. Replaces the
    // return-zero GetProcAddress stub.
    SYS_DLL_PROC_ADDRESS = 57,

    // Windowing family — bridge user32.dll's CreateWindowExA/W /
    // DestroyWindow / ShowWindow / MessageBox stubs into the
    // kernel-mode compositor + window registry that live in
    // kernel/drivers/video/widget.{h,cpp}. v0: ring-3 PEs can
    // register a rectangle with a title, have the compositor
    // paint it in z-order with the rest of the desktop, and tear
    // it down on exit. No message pump yet — GetMessage still
    // returns 0 (WM_QUIT). No keyboard/mouse dispatch to the
    // target window yet — input routes to the native console
    // as before.
    //
    // SYS_WIN_CREATE — register a window in the compositor.
    //   rdi = x (u32, framebuffer coord)
    //   rsi = y (u32)
    //   rdx = width (u32; clamped to framebuffer width)
    //   r10 = height (u32; clamped to framebuffer height)
    //   r8  = user pointer to NUL-terminated ASCII title
    //         (bounded copy, truncated to kWinTitleMax bytes).
    //         May be null → falls back to a generic "WINDOW"
    //         label so the chrome still has a visible title bar.
    //   rax = non-zero HWND on success (biased +1 so handle 0
    //         can continue to mean "failure" per Win32 convention).
    //         0 on failure (no free slots, OOM for the title copy,
    //         or fault on the title pointer).
    //
    // Cap-gated on kCapWindow — a future bit in CapSet; for v0
    // every process has the cap implicitly so the bridge works
    // out of the box.
    SYS_WIN_CREATE = 58,

    // SYS_WIN_DESTROY — tear down a window registered via
    // SYS_WIN_CREATE.
    //   rdi = HWND returned by SYS_WIN_CREATE (biased; kernel
    //         unbiases before touching the registry).
    //   rax = 1 on success, 0 on invalid handle.
    //
    // Triggers a DesktopCompose under the compositor lock so
    // the window visually disappears in the same call.
    SYS_WIN_DESTROY = 59,

    // SYS_WIN_SHOW — map Win32 ShowWindow(cmd) onto our
    // compositor. Only two behaviours matter for v0:
    //   cmd == 0 (SW_HIDE) → close the window (same as
    //     DESTROY, but the HWND stays allocated so a
    //     subsequent ShowWindow(SW_SHOW*) could in principle
    //     re-map — not implemented yet; hidden windows stay
    //     hidden for the process's lifetime).
    //   cmd != 0 (anything "show"-ish)            → raise +
    //     compose.
    //   rdi = HWND (biased)
    //   rsi = cmd
    //   rax = 0 (Win32 ShowWindow's "BOOL — was the window
    //         previously visible" is always reported as FALSE
    //         here; we don't track visibility history).
    SYS_WIN_SHOW = 60,

    // SYS_WIN_MSGBOX — synchronous message-box surrogate. No
    // modal dialog is drawn in v0; the text + caption are
    // emitted to the serial console as a single [msgbox]
    // record so the call is visible + debuggable, if the caller
    // holds kCapSerialConsole (control bytes show as '?'). IDOK
    // is returned either way, so callers that branch on the
    // result continue along the "user clicked OK" path.
    //   rdi = user pointer to NUL-terminated ASCII text
    //         (bounded to kWinMsgBoxTextMax)
    //   rsi = user pointer to NUL-terminated ASCII caption
    //         (bounded to kWinTitleMax; nullable → "MessageBox")
    //   rax = 1 (IDOK)
    SYS_WIN_MSGBOX = 61,

    // SYS_WIN_PEEK_MSG — non-blocking dequeue of one pending
    // message for the current process.
    //   rdi = user pointer to a 4×u64 output slot:
    //         [hwnd_biased, message, wparam, lparam]
    //   rsi = HWND filter (biased) — 0 = any window owned by
    //         the caller's pid. Non-zero restricts to that one
    //         window's queue.
    //   rdx = bRemove (0 = peek only, non-zero = dequeue).
    //   rax = 1 if a message was available (and, if bRemove,
    //         removed from the queue), 0 if nothing pending.
    // Backs Win32 PeekMessageA / PeekMessageW.
    SYS_WIN_PEEK_MSG = 62,

    // SYS_WIN_GET_MSG — blocking dequeue of one pending message.
    //   rdi = user pointer to a 4×u64 output slot (same layout
    //         as PEEK_MSG).
    //   rsi = HWND filter (biased) — 0 = any.
    //   rax = 2 (kWinGetMsgInboundSend / DUET_WIN_GET_MSG_INBOUND_SEND) when
    //         an inbound cross-task SendMessage is pending for the calling
    //         task (output slot untouched; caller drains SYS_WIN_SEND_MSG
    //         OP_PUMP_INBOUND and retries), 1 for a regular message, 0 if the
    //         message was WM_QUIT (caller breaks its message loop), u64(-1)
    //         on bad user pointer.
    // Blocks on the compositor wait queue with cancellable sequence checks.
    // Backs Win32 GetMessageA / GetMessageW.
    SYS_WIN_GET_MSG = 63,

    // SYS_WIN_POST_MSG — enqueue a message to a window.
    //   rdi = HWND (biased)
    //   rsi = message code (UINT — WM_* id)
    //   rdx = wParam
    //   r10 = lParam
    //   rax = 1 on success, 0 on invalid handle.
    // The message is appended to the target window's ring;
    // overflow drops the oldest and the call still reports
    // success (classic input-queue policy).
    // Backs Win32 PostMessageA / PostMessageW.
    SYS_WIN_POST_MSG = 64,

    // SYS_GDI_FILL_RECT — record a solid-fill primitive in a
    // window's client-area display list. The compositor replays
    // the list after chrome on every DesktopCompose.
    //   rdi = HWND (biased)
    //   rsi = x (i32 client-local)
    //   rdx = y (i32 client-local)
    //   r10 = w (i32)
    //   r8  = h (i32)
    //   r9  = COLORREF in Win32 0x00BBGGRR form; the kernel
    //         re-packs to the framebuffer's 0x00RRGGBB layout
    //         before storage.
    //   rax = 1 on success, 0 on invalid handle.
    // Backs Win32 gdi32 FillRect + Rectangle's fill path.
    SYS_GDI_FILL_RECT = 65,

    // SYS_GDI_TEXT_OUT — record an ASCII TextOut primitive.
    //   rdi = HWND (biased)
    //   rsi = x (i32 client-local)
    //   rdx = y (i32 client-local)
    //   r10 = user pointer to text (bounded to kWinTextOutMax
    //         bytes, non-ASCII stored as '?')
    //   r8  = text length (bytes; truncated to cap)
    //   r9  = COLORREF (0x00BBGGRR; repacked like FILL_RECT)
    //   rax = 1 on success, 0 on bad handle / bad user pointer.
    // Backs Win32 gdi32 TextOutA / TextOutW.
    SYS_GDI_TEXT_OUT = 66,

    // SYS_GDI_RECTANGLE — record a 1-px outline primitive.
    //   rdi..r9 same as SYS_GDI_FILL_RECT.
    // Backs Win32 gdi32 Rectangle (outline half only in v0 —
    // fill is the caller's job via FillRect first).
    SYS_GDI_RECTANGLE = 67,

    // SYS_GDI_CLEAR — drop every recorded primitive for a
    // window (backs WM_PAINT with bErase = TRUE +
    // InvalidateRect / BeginPaint reset).
    //   rdi = HWND (biased)
    //   rax = 1 on success, 0 on invalid handle.
    SYS_GDI_CLEAR = 68,

    // SYS_WIN_MOVE — reposition + optionally resize a window.
    //   rdi = HWND (biased)
    //   rsi = x (u32, framebuffer coord) — ignored if r9 bit 0
    //   rdx = y (u32)                     — ignored if r9 bit 0
    //   r10 = w (u32; 0 = "don't change")
    //   r8  = h (u32; 0 = "don't change")
    //   r9  = flags: bit 0 = nomove (SWP_NOMOVE), bit 1 = nosize
    //         (SWP_NOSIZE). Neither set = move + resize.
    //   rax = 1 on success, 0 on invalid handle.
    // Backs Win32 MoveWindow / SetWindowPos.
    SYS_WIN_MOVE = 69,

    // SYS_WIN_GET_RECT — read back a window's geometry.
    //   rdi = HWND (biased)
    //   rsi = rect selector: 0 = window rect (outer bounds,
    //         framebuffer coords), 1 = client rect (local,
    //         origin always 0,0; right/bottom = client w/h).
    //   rdx = user pointer to a 16-byte RECT (left, top, right,
    //         bottom; int32 each).
    //   rax = 1 on success, 0 on bad handle / bad user pointer.
    // Backs Win32 GetWindowRect + GetClientRect.
    SYS_WIN_GET_RECT = 70,

    // SYS_WIN_SET_TEXT — overwrite a window's title in place.
    //   rdi = HWND (biased)
    //   rsi = user pointer to ASCII text (NUL-terminated)
    //   rax = 1 on success, 0 on invalid handle / bad pointer.
    // Backs Win32 SetWindowTextA; SetWindowTextW does its own
    // UTF-16 → ASCII strip on the user side first.
    SYS_WIN_SET_TEXT = 71,

    // SYS_WIN_TIMER_SET — install or update a per-window timer.
    //   rdi = HWND (biased)
    //   rsi = timer_id (u32; caller-assigned)
    //   rdx = interval in ms (rounds up to scheduler ticks)
    //   rax = timer_id on success, 0 on failure (bad handle,
    //         timer table full, or interval == 0).
    // Backs Win32 SetTimer. Timer ticker posts WM_TIMER
    // (wParam = timer_id) to the window every interval.
    SYS_WIN_TIMER_SET = 72,

    // SYS_WIN_TIMER_KILL — remove a timer.
    //   rdi = HWND (biased)
    //   rsi = timer_id
    //   rax = 1 on success, 0 if unknown. Backs Win32 KillTimer.
    SYS_WIN_TIMER_KILL = 73,

    // SYS_GDI_LINE — record a Bresenham line primitive.
    //   rdi = HWND (biased)
    //   rsi = x0, rdx = y0, r10 = x1, r8 = y1 (i32 client-local)
    //   r9  = COLORREF. Backs Win32 LineTo + MoveToEx+LineTo.
    SYS_GDI_LINE = 74,

    // SYS_GDI_ELLIPSE — 1-px outline inside a bounding box.
    //   Same arg shape as SYS_GDI_FILL_RECT. Backs Win32 Ellipse.
    SYS_GDI_ELLIPSE = 75,

    // SYS_GDI_SET_PIXEL — single-pixel primitive.
    //   rdi = HWND, rsi = x, rdx = y, r10 = COLORREF.
    //   Backs Win32 SetPixel / SetPixelV.
    SYS_GDI_SET_PIXEL = 76,

    // SYS_WIN_GET_KEYSTATE — async keyboard state query.
    //   rdi = virtual-key / character code (low 8 bits used).
    //   rax = Win32-style short: high bit set iff currently
    //         held; low bit set iff toggled (v1: toggled bit
    //         not tracked — always 0). Backs Win32 GetKeyState
    //         + GetAsyncKeyState.
    //   Served to the owner of the active window or a kCapInput
    //   holder; anyone else (and everyone during login or the
    //   secure screen) reads 0.
    SYS_WIN_GET_KEYSTATE = 77,

    // SYS_WIN_GET_CURSOR — read cursor position.
    //   rdi = user pointer to a 2×i32 POINT (x, y).
    //   rax = 1 on success, 0 on bad pointer. Backs
    //         GetCursorPos.
    SYS_WIN_GET_CURSOR = 78,

    // SYS_WIN_SET_CURSOR — move cursor.
    //   rdi = x, rsi = y (framebuffer coords; clamped).
    //   rax = 1 on success. Backs SetCursorPos.
    SYS_WIN_SET_CURSOR = 79,

    // SYS_WIN_SET_CAPTURE — grab mouse for `HWND`.
    //   rdi = HWND.
    //   rax = previously-captured HWND (biased; 0 if none).
    //         Backs Win32 SetCapture.
    SYS_WIN_SET_CAPTURE = 80,

    // SYS_WIN_RELEASE_CAPTURE — release capture. No args.
    //   rax = 1 always. Backs Win32 ReleaseCapture.
    SYS_WIN_RELEASE_CAPTURE = 81,

    // SYS_WIN_GET_CAPTURE — query captured HWND. No args.
    //   rax = biased HWND, or 0 if none. Backs Win32 GetCapture.
    SYS_WIN_GET_CAPTURE = 82,

    // SYS_WIN_CLIP_SET_TEXT — replace clipboard text.
    //   rdi = user pointer to NUL-terminated UTF-8, at most
    //         32 KiB with the NUL (null clears).
    //   rax = 1 when stored; 0 when refused (same rule as
    //         SYS_WIN_GET_KEYSTATE), too long or unreadable.
    //         Backs Win32 SetClipboardData via user32.
    SYS_WIN_CLIP_SET_TEXT = 83,

    // SYS_WIN_CLIP_GET_TEXT — read clipboard text.
    //   rdi = user buffer pointer (0 = return the length only),
    //   rsi = buffer capacity. UTF-8, cut on a character
    //         boundary.
    //   rax = bytes copied without the NUL (0 if empty / bad
    //         pointer / zero cap / refused, see
    //         SYS_WIN_GET_KEYSTATE). Backs Win32
    //         GetClipboardData.
    SYS_WIN_CLIP_GET_TEXT = 84,

    // SYS_WIN_GET_LONG — read a per-window long slot.
    //   rdi = HWND (biased)
    //   rsi = slot index (0=WNDPROC, 1=USERDATA, 2/3=extra)
    //   rax = 64-bit value, 0 on bad handle / index.
    // Backs Win32 GetWindowLongPtrA / SetWindowLongA / etc.
    SYS_WIN_GET_LONG = 85,

    // SYS_WIN_SET_LONG — write a per-window long slot.
    //   rdi = HWND, rsi = index, rdx = value.
    //   rax = previous value. Backs SetWindowLongPtrA.
    SYS_WIN_SET_LONG = 86,

    // SYS_WIN_INVALIDATE — mark a window client-dirty.
    //   rdi = HWND, rsi = bErase (ignored in v1; display-list
    //         replay always repaints the whole client).
    //   rax = 1 on success, 0 on bad handle.
    // Next pump-drain posts WM_PAINT. Backs Win32 InvalidateRect
    // (with nullptr rect and erase = FALSE).
    SYS_WIN_INVALIDATE = 87,

    // SYS_WIN_VALIDATE — clear dirty bit without painting.
    //   rdi = HWND. rax = 1 on success. Backs ValidateRect
    //   + the implicit validate inside EndPaint.
    SYS_WIN_VALIDATE = 88,

    // SYS_WIN_GET_ACTIVE — read the currently-active HWND.
    //   rax = biased HWND of the active window, or 0 if none.
    // Backs GetActiveWindow / GetForegroundWindow.
    SYS_WIN_GET_ACTIVE = 89,

    // SYS_WIN_SET_ACTIVE — make `HWND` the active + topmost.
    //   rdi = HWND. rax = previous active (biased; 0 if none).
    // Backs SetActiveWindow / SetForegroundWindow.
    SYS_WIN_SET_ACTIVE = 90,

    // SYS_WIN_GET_METRIC — read a GetSystemMetrics selector.
    //   rdi = SM_* index (see user32 stub).
    //   rax = integer metric; 0 for unknown indices. Matches
    //   Win32 (programs tolerate 0 for unsupported selectors).
    SYS_WIN_GET_METRIC = 91,

    // SYS_WIN_ENUM — fill an array with biased HWNDs of every
    // alive window in registration order.
    //   rdi = user pointer to u64[cap]
    //   rsi = cap (#entries)
    //   rax = actual count written (≤ cap).
    // Backs EnumWindows via a client-side loop that calls the
    // user callback per-HWND.
    SYS_WIN_ENUM = 92,

    // SYS_WIN_FIND — find a window by title.
    //   rdi = user pointer to ASCII title (NUL-terminated)
    //   rax = biased HWND of first match, or 0. Title compare
    //   is case-insensitive (Win32 convention). Backs
    //   FindWindowA / FindWindowW (W variant flattens client-
    //   side).
    SYS_WIN_FIND = 93,

    // SYS_WIN_SET_PARENT — set a window's parent HWND.
    //   rdi = HWND (child, biased), rsi = HWND (parent, biased;
    //         0 = clear/top-level).
    //   rax = previous parent (biased; 0 if none).
    // Backs Win32 SetParent.
    SYS_WIN_SET_PARENT = 94,

    // SYS_WIN_GET_PARENT — read a window's parent HWND.
    //   rdi = HWND. rax = biased parent or 0. Backs GetParent.
    SYS_WIN_GET_PARENT = 95,

    // SYS_WIN_GET_RELATED — walk the window relationship graph.
    //   rdi = HWND, rsi = rel kind (0=Next, 1=Prev, 2=First,
    //         3=Last, 4=Child, 5=Owner).
    //   rax = biased HWND, or 0. Backs Win32 GetWindow.
    SYS_WIN_GET_RELATED = 96,

    // SYS_WIN_SET_FOCUS — move keyboard focus to HWND.
    //   rdi = HWND (0 = clear focus).
    //   rax = biased HWND of previous focus, or 0.
    // Fires WM_KILLFOCUS on the old focus + WM_SETFOCUS on the
    // new. Backs Win32 SetFocus.
    SYS_WIN_SET_FOCUS = 97,

    // SYS_WIN_GET_FOCUS — read current focus HWND.
    //   rax = biased HWND of focus, or 0. Backs Win32 GetFocus.
    SYS_WIN_GET_FOCUS = 98,

    // SYS_WIN_CARET — combined caret control.
    //   rdi = op (0=Create, 1=Destroy, 2=SetPos, 3=Show, 4=Hide,
    //             5=GetBlinkTime, 6=SetBlinkTime)
    //   rsi = arg1 (Create: width; SetPos: x; SetBlinkTime: msec [1..0xFFFFFFFF];
    //               Destroy/Show/Hide/GetBlinkTime: 0)
    //   rdx = arg2 (Create: height; SetPos: y)
    //   r10 = arg3 (Create: HWND owner; else unused)
    //   rax = op 5: blink period in ms (default 500, 0xFFFFFFFF = solid);
    //         ops 0..4, 6: 1 on success, 0 on bad op / missing kCapInput (op 6) /
    //         non-owner. Backs Win32 CreateCaret / DestroyCaret / SetCaretPos /
    //         ShowCaret / HideCaret / GetCaretBlinkTime / SetCaretBlinkTime.
    SYS_WIN_CARET = 99,

    // SYS_WIN_BEEP — sound the PC speaker (blocking).
    //   rdi = frequency in Hz (0 = use Win32 MB_OK default 800)
    //   rsi = duration in ms (0 = 100 ms default)
    //   rax = 1 if played, 0 if the speaker isn't usable.
    // Backs Win32 MessageBeep + Beep.
    SYS_WIN_BEEP = 100,

    // SYS_GFX_D3D_STUB — trace + return E_FAIL from a D3D/DXGI IAT
    // stub. rdi = kind:
    //   1 = D3D11CreateDevice / D3D11CreateDeviceAndSwapChain
    //   2 = D3D12CreateDevice / D3D12GetDebugInterface /
    //       D3D12SerializeRootSignature
    //   3 = CreateDXGIFactory / CreateDXGIFactory1 / 2
    // rax = HRESULT (0x80004005 for any valid kind; 0 on bad kind).
    // Routes to subsystems::graphics::D3D11CreateDeviceStub /
    // D3D12CreateDeviceStub / DxgiCreateFactoryStub so the graphics
    // ICD's handle-table counters tick every time a PE invokes one
    // of these entry points — visible via the `gfx` shell command.
    SYS_GFX_D3D_STUB = 101,

    // SYS_GDI_BITBLT — record a BitBlt into a window's display list.
    //   rdi = HWND (biased Win32 handle, same convention as the
    //         other SYS_GDI_* syscalls)
    //   rsi = dst_x (client-relative, i32)
    //   rdx = dst_y
    //   r10 = src_w (pixels, must be <= kWinBlitMaxPx / src_h)
    //   r8  = src_h
    //   r9  = user VA of `src_w * src_h` BGRA8888 pixels (row-major,
    //         no padding)
    // rax = 1 on success, 0 on bad handle / pool full / copy-from-
    // user fault / too large. Pixel data is copied into the kernel
    // compositor's per-window blit pool immediately; the user
    // buffer can be freed on return. Replayed by the compositor at
    // DesktopCompose time.
    SYS_GDI_BITBLT = 102,

    // SYS_WIN_BEGIN_PAINT — Win32 BeginPaint.
    //   rdi = HWND (biased)
    //   rsi = user VA of PAINTSTRUCT (72 B) to fill. Layout must
    //         match Win32:
    //             off 0 : HDC hdc (set to hwnd cast as HDC)
    //             off 8 : BOOL fErase (set to 1 if dirty)
    //             off 12: RECT rcPaint (set to client-rect
    //                     (0, 0, client_w, client_h))
    //             off 28: BOOL fRestore (zeroed)
    //             off 32: BOOL fIncUpdate (zeroed)
    //             off 36: BYTE rgbReserved[32] (zeroed)
    //   rax = HDC on success, 0 on bad handle / copy-to-user fault.
    // Side effect: clears the window's dirty flag (equivalent to an
    // implicit ValidateRect at BeginPaint time, matching Win32).
    SYS_WIN_BEGIN_PAINT = 103,

    // SYS_WIN_END_PAINT — Win32 EndPaint.
    //   rdi = HWND (biased). rsi = PAINTSTRUCT* (ignored).
    //   rax = 1. v0 no-op; dirty clear already happened at BeginPaint.
    SYS_WIN_END_PAINT = 104,

    // SYS_GDI_FILL_RECT_USER — Win32 FillRect equivalent with user-
    // mode RECT pointer.
    //   rdi = HWND (biased)
    //   rsi = user VA of RECT { i32 left, top, right, bottom }
    //   rdx = colour (treated as RGB u32; HBRUSH handles from
    //         GetStockObject map poorly but the rect still paints)
    //   rax = 1 on success, 0 on bad handle / copy-from-user fault.
    // Recomposes the desktop after recording.
    SYS_GDI_FILL_RECT_USER = 105,

    // SYS_GDI_CREATE_COMPAT_DC — CreateCompatibleDC. rdi = hdc_src
    // (ignored in v0). rax = new memory HDC (tagged handle) or 0.
    SYS_GDI_CREATE_COMPAT_DC = 106,

    // SYS_GDI_CREATE_COMPAT_BITMAP — CreateCompatibleBitmap.
    // rdi = hdc (ignored), rsi = width, rdx = height.
    // rax = HBITMAP (tagged) or 0. Pixels are KMalloc'd BGRA8888,
    // row-major, pitch = width*4.
    SYS_GDI_CREATE_COMPAT_BITMAP = 107,

    // SYS_GDI_CREATE_SOLID_BRUSH — CreateSolidBrush.
    // rdi = COLORREF (0x00BBGGRR Win32 layout). rax = HBRUSH.
    SYS_GDI_CREATE_SOLID_BRUSH = 108,

    // SYS_GDI_GET_STOCK_OBJECT — GetStockObject.
    // rdi = stock index (0..5 for brushes; others return 0 in v0).
    // rax = stable HBRUSH handle, or 0 for unsupported index.
    SYS_GDI_GET_STOCK_OBJECT = 109,

    // SYS_GDI_SELECT_OBJECT — SelectObject.
    // rdi = HDC, rsi = HGDIOBJ. Returns previously-selected object
    // in rax. For memory DCs we currently only track the selected
    // HBITMAP; brush/pen selections are a no-op pass-through (the
    // handle comes back unchanged).
    SYS_GDI_SELECT_OBJECT = 110,

    // SYS_GDI_DELETE_DC — DeleteDC.
    // rdi = HDC. Frees a memory DC; no-op (returns 1) on window DCs
    // or invalid handles. rax = 1/0.
    SYS_GDI_DELETE_DC = 111,

    // SYS_GDI_DELETE_OBJECT — DeleteObject.
    // rdi = HGDIOBJ. Frees a bitmap's pixel buffer or drops a
    // non-stock brush. Stock brushes are a safe no-op. rax = 1/0.
    SYS_GDI_DELETE_OBJECT = 112,

    // SYS_GDI_SET_TEXT_COLOR — SetTextColor on a memDC.
    //   rdi = HDC, rsi = COLORREF (0x00BBGGRR).
    //   rax = previous COLORREF. For window HDCs the call is a
    //   round-trip: returns `rsi` unchanged so SetTextColor /
    //   GetTextColor pairs keep their Win32 semantics, but the
    //   window-DC value doesn't actually take effect anywhere.
    SYS_GDI_SET_TEXT_COLOR = 114,

    // SYS_GDI_SET_BK_COLOR — SetBkColor. Same shape as SET_TEXT_COLOR.
    SYS_GDI_SET_BK_COLOR = 115,

    // SYS_GDI_SET_BK_MODE — SetBkMode. rdi = HDC, rsi = mode
    //   (1 = TRANSPARENT, 2 = OPAQUE). rax = previous mode.
    SYS_GDI_SET_BK_MODE = 116,

    // SYS_GDI_STRETCH_BLT_DC — Win32 StretchBlt (11-arg). `rdi`
    // points at a user-stack struct of 11 u64 slots in this order:
    //   +0x00 HDC hdcDst        +0x38 int src_x
    //   +0x08 int dst_x         +0x40 int src_y
    //   +0x10 int dst_y         +0x48 int src_w
    //   +0x18 int dst_w         +0x50 int src_h
    //   +0x20 int dst_h         +0x58 DWORD rop
    //   +0x28 HDC hdcSrc
    // Scales `src_w × src_h` down / up to `dst_w × dst_h` via
    // nearest-neighbor sampling. Capped at `kWinBlitMaxPx` on the
    // destination. SRCCOPY-equivalent; ROP ignored in v0.
    SYS_GDI_STRETCH_BLT_DC = 117,

    // SYS_GDI_CREATE_PEN — Win32 CreatePen.
    //   rdi = style (ignored in v0), rsi = width, rdx = COLORREF.
    //   rax = HPEN (tagged). v0 only supports solid pens.
    SYS_GDI_CREATE_PEN = 118,

    // SYS_GDI_MOVE_TO_EX — Win32 MoveToEx.
    //   rdi = HDC, rsi = x, rdx = y, r10 = user LPPOINT (may be 0).
    //   If `r10` != 0, writes the previous cur pos as { LONG, LONG }.
    //   rax = 1 on success, 0 on invalid HDC / copy-to-user fault.
    SYS_GDI_MOVE_TO_EX = 119,

    // SYS_GDI_LINE_TO — Win32 LineTo.
    //   rdi = HDC, rsi = x1 (end), rdx = y1. Reads DC cur pos,
    //   draws a 1-px line to (x1, y1) in the DC's selected pen
    //   colour (BLACK_PEN implicit if none), updates cur pos.
    //   Works on both memDCs (Bresenham into bitmap) and window
    //   HDCs (display-list line prim + recompose).
    SYS_GDI_LINE_TO = 120,

    // SYS_GDI_DRAW_TEXT_USER — Win32 DrawTextA.
    //   rdi = HDC
    //   rsi = user text pointer
    //   rdx = text length (-1 for NUL-terminated)
    //   r10 = user LPRECT (bounding RECT in client coords)
    //   r8  = format flags (DT_SINGLELINE / DT_CENTER / DT_VCENTER /
    //                       DT_RIGHT / DT_LEFT / DT_TOP)
    //   rax = height of the drawn text in pixels on success, or 0
    //         on bad handle / copy-from-user fault. Single-line
    //         only in v0.
    SYS_GDI_DRAW_TEXT_USER = 121,

    // SYS_GDI_RECTANGLE_FILLED — fill + outline a rect using the
    // DC's currently-selected brush (fill) + pen (outline).
    //   rdi = HDC, rsi = x, rdx = y, r10 = w, r8 = h.
    //   rax = 1 / 0. v0: window path records two display-list
    //   primitives (FillRect + Rectangle); memDC path paints
    //   bitmap + draws four Bresenham edges.
    SYS_GDI_RECTANGLE_FILLED = 122,

    // SYS_GDI_ELLIPSE_FILLED — Win32 Ellipse. Same arg shape as
    // SYS_GDI_RECTANGLE_FILLED: the DC's brush fills, its pen draws the
    // outline, on a memory DC and on a window alike.
    SYS_GDI_ELLIPSE_FILLED = 123,

    // SYS_GDI_PAT_BLT — fill a rect with the DC's current brush.
    // ROP is ignored in v0 (treated as PATCOPY).
    //   rdi = HDC, rsi = x, rdx = y, r10 = w, r8 = h.
    SYS_GDI_PAT_BLT = 124,

    // SYS_GDI_TEXT_OUT_W — UTF-16 sibling of SYS_GDI_TEXT_OUT.
    // Same arg shape; `r8` is the length in wchar_t units (not
    // bytes). Kernel copies in, strips each u16 to ASCII (> 0x7F
    // becomes '?'), then feeds the ASCII path.
    SYS_GDI_TEXT_OUT_W = 125,

    // SYS_GDI_DRAW_TEXT_W — UTF-16 sibling of SYS_GDI_DRAW_TEXT_USER.
    // Same shape; `rdx` (len) is in wchar_ts (-1 = NUL-terminated).
    SYS_GDI_DRAW_TEXT_W = 126,

    // SYS_GDI_GET_SYS_COLOR — Win32 GetSysColor.
    //   rdi = nIndex (COLOR_WINDOW=5, COLOR_BTNFACE=15, etc.)
    //   rax = COLORREF for that palette slot, or 0x00C0C0C0
    //         (classic grey) for unknown indices.
    SYS_GDI_GET_SYS_COLOR = 127,

    // SYS_GDI_GET_SYS_COLOR_BRUSH — Win32 GetSysColorBrush.
    //   rdi = nIndex. rax = HBRUSH pre-registered at boot time
    //         for the matching colour, or 0 for unknown indices.
    // Never needs DeleteObject (stock-like — app must not free).
    SYS_GDI_GET_SYS_COLOR_BRUSH = 128,

    // SYS_GDI_BITBLT_DC — Win32 BitBlt (9-arg). `rdi` points at a
    // user-stack-resident struct of 9 u64 slots in this order:
    //   +0x00  HDC   hdcDst
    //   +0x08  int   x      (low 32 meaningful; upper ignored)
    //   +0x10  int   y
    //   +0x18  int   cx
    //   +0x20  int   cy
    //   +0x28  HDC   hdcSrc
    //   +0x30  int   x1
    //   +0x38  int   y1
    //   +0x40  DWORD rop    (treated as SRCCOPY for any value in v0)
    // Effect: the pixels `(x1, y1, cx, cy)` of `hdcSrc` are copied to
    // `(x, y)` of `hdcDst`. Either one is a memory DC (its selected
    // HBITMAP) or an HWND of the caller. A window source reads the
    // client area as the window's own display list composes it, black
    // outside; a window destination records a Blit and recomposes.
    // rax = 1 on success, 0 on any validation failure.
    // Capped at `kWinBlitMaxPx` total pixels per call.
    SYS_GDI_BITBLT_DC = 113,

    // SYS_WIN32_CUSTOM — multiplexed entry point for the Win32
    // subsystem's custom diagnostics + safety extensions. Sub-op
    // is in rdi (see win32::custom::kOp* constants); rsi/rdx/r10
    // are op-specific. Per-process state is lazy-allocated on the
    // first SetPolicy call and lives on Process::win32_custom_state.
    // Default policy = 0 — every feature is opt-in so apps that
    // probe Windows-buggy behaviour are unaffected.
    SYS_WIN32_CUSTOM = 129,

    // SYS_REGISTRY — multiplexed entry point for the kernel-side
    // Win32 registry. Sub-op in rdi (see
    // duetos::subsystems::win32::registry::kOp*: 1=OpenKey, 2=Close,
    // 3=QueryValue, 4=SetValue, 5=DeleteValue, 6=FlushKey,
    // 7=EnumerateValue, 8=QueryKey, 9=EnumerateKey, 10=CreateKey,
    // 11=DeleteKey, 12=NotifyChangeKey); the rest of the arg layout is
    // per-op (registry.h documents each op).
    //
    // Backs both ntdll.dll's Nt*Key syscalls and advapi32.dll's Reg*
    // family as one kernel-authoritative store (static well-known keys +
    // dynamic keys + mutable sidecar persisted to REGISTRY.HIV + change-
    // notification watch table).
    //
    // Returns NTSTATUS in rax (kNtStatusSuccess = 0,
    // STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034, etc.) — the
    // registry surface is the only kernel syscall today that
    // reports NTSTATUS rather than -errno or 0/1, because every
    // caller (NtOpenKey, NtQueryValueKey, Reg*) is bound to that
    // contract on the Win32 side.
    SYS_REGISTRY = 130,

    // SYS_PROCESS_OPEN — open a handle to another process by PID.
    //   rdi = target PID (u64).
    //   rax = kernel handle in [kWin32ProcessBase, +kWin32ProcessCap)
    //         on success, 0 on any failure (no such PID, kCapDebug
    //         not held, table full).
    //
    // Cap-gated on kCapDebug — same gate that protects the
    // breakpoint surface. Cross-process inspection is the same
    // privilege class: a process WITHOUT kCapDebug cannot peek
    // at another process at all, even just to enumerate its
    // existence.
    //
    // Holds a refcount on the target via `ProcessRetain` so the
    // handle keeps the target alive past its own task's exit.
    // CloseHandle / NtClose's by-range dispatch in DoFileClose
    // calls `ProcessRelease` when the slot is freed.
    //
    // Backs ntdll.dll's NtOpenProcess (and kernel32.dll's
    // OpenProcess once that DLL is rewritten to call this
    // syscall).
    SYS_PROCESS_OPEN = 131,

    // SYS_PROCESS_VM_READ — read from another process's user
    // memory. Backs ntdll.dll's NtReadVirtualMemory (and
    // kernel32.dll's ReadProcessMemory once it's rewritten).
    //   rdi = target process handle (kWin32ProcessBase + idx);
    //   rsi = target VA (in the target's user AS);
    //   rdx = caller's destination buffer (in the caller's AS);
    //   r10 = byte count at most kSyscallProcessVmMax;
    //   r8  = optional u64 copied-count output VA (0 disables writeback);
    //   rax = NTSTATUS (0 = success, otherwise an
    //         STATUS_INVALID_HANDLE / STATUS_ACCESS_VIOLATION /
    //         STATUS_ACCESS_DENIED / STATUS_INVALID_PARAMETER).
    // Returns STATUS_SUCCESS for a full bounded request, STATUS_PARTIAL_COPY
    // for a nonzero short transfer, STATUS_ACCESS_VIOLATION for a zero-byte
    // fault, or STATUS_INVALID_PARAMETER for an oversized direct request.
    //
    // The caller does NOT need kCapDebug a SECOND time for the
    // read — kCapDebug was already enforced at SYS_PROCESS_OPEN,
    // and a process holding a real handle has by definition
    // already passed that gate. Re-checking on every read is
    // belt-and-braces but costs nothing measurable; we do it
    // anyway so a cap that's revoked between open and use
    // (a future feature) takes effect immediately.
    //
    // Implementation: moves bounded chunks through an address-space
    // transaction-copy API. PTE resolution, permission validation,
    // and direct-map access are one mutation lifetime; caller-side
    // CopyToUser runs after that transaction. Stops at the first
    // inaccessible page. A nonzero partial transfer returns
    // STATUS_PARTIAL_COPY (0x8000000D) with the count populated;
    // a zero-byte fault returns STATUS_ACCESS_VIOLATION.
    SYS_PROCESS_VM_READ = 132,

    // SYS_PROCESS_VM_WRITE — write to another process's user
    // memory. Backs ntdll.dll's NtWriteVirtualMemory (and
    // kernel32.dll's WriteProcessMemory once it's rewritten).
    //   rdi = target process handle;
    //   rsi = target VA (in the target's user AS);
    //   rdx = caller's source buffer (in the caller's AS);
    //   r10 = byte count at most kSyscallProcessVmMax;
    //   r8  = optional u64 written-count output VA (0 disables writeback);
    //   rax = NTSTATUS as for SYS_PROCESS_VM_READ.
    // Returns the same full, partial, fault, and oversized-request NTSTATUS
    // contract as SYS_PROCESS_VM_READ.
    //
    // Symmetric to the read path but with caller and target
    // roles swapped. Same partial-copy behaviour at the first
    // unmapped target page. There is NO COW: a write to a page
    // the target has READ-ONLY mapped is REFUSED, not silently
    // satisfied via the always-writable kernel direct map. The
    // transaction-copy handler writes a page only if its leaf PTE is
    // present + user + writable from the target's own view — so
    // this path can't write memory a native process couldn't
    // (closes the W^X / RO-page isolation hole). A refused page
    // surfaces as a partial copy, exactly like an unmapped page.
    SYS_PROCESS_VM_WRITE = 133,

    // SYS_PROCESS_VM_QUERY — query the mapping state of one
    // address in a target process. Backs ntdll.dll's
    // NtQueryVirtualMemory (with MemoryBasicInformation class).
    //   rdi = target process handle
    //   rsi = target VA to probe
    //   rdx = caller VA of a `Win32MemoryBasicInfo` (48 bytes)
    //         to fill — see syscall.cpp for the layout. The
    //         layout is byte-compatible with the prefix of
    //         Win32 MEMORY_BASIC_INFORMATION that v0 actually
    //         populates; a future expansion can grow it.
    //   rax = NTSTATUS (0 = success).
    //
    // v0 returns a single-page region: BaseAddress = the
    // 4 KiB-aligned start of the page containing rsi,
    // RegionSize = 4096, State = MEM_COMMIT (0x1000) if mapped
    // or MEM_FREE (0x10000) if unmapped, Protect =
    // PAGE_READWRITE (0x04) for any mapped page (we don't track
    // per-page flags yet), Type = MEM_PRIVATE (0x20000).
    // Coalescing adjacent regions is a follow-up — Windows
    // returns the largest contiguous run with identical
    // attributes, but for v0 callers (a debugger probing where
    // the heap starts, a malware probe walking the AS) the
    // page-at-a-time answer is correct, just verbose.
    SYS_PROCESS_VM_QUERY = 134,

    // SYS_THREAD_SUSPEND — increment the target thread's
    // suspend count. Backs ntdll.dll's NtSuspendThread (and
    // kernel32.dll's SuspendThread once that DLL is rewritten).
    //   rdi = local CreateThread handle or a foreign handle
    //         returned by SYS_THREAD_OPEN.
    //   rax = previous suspend count on success (a small
    //         non-negative number) or u64(-1) on any error
    //         (handle not in caller's table, target dead, etc.).
    //
    // Cap-gated on kCapDebug because the same operation accepts a
    // foreign handle (a creator may still RESUME its own child, see
    // SYS_THREAD_RESUME). The scheduler resolves the row's immutable
    // TID under its lifetime lock; no Task pointer escapes into
    // the process handle table.
    SYS_THREAD_SUSPEND = 135,

    // SYS_THREAD_RESUME — decrement the target thread's
    // suspend count. Same arg / return shape as
    // SYS_THREAD_SUSPEND. A resume that takes the count from
    // 1 → 0 makes the target eligible to run again (the kernel
    // pushes it onto the runqueue Ready); a resume that hits
    // count == 0 is a no-op returning 0. Resume on a thread
    // with prior count > 1 just decrements without unparking.
    // The thread handle a spawn returned for the caller's own child
    // needs no kCapDebug while the child's authority stays within
    // the caller's (ProcessMayControlChild). Nor does a handle to a
    // thread of the caller itself.
    SYS_THREAD_RESUME = 136,

    // SYS_THREAD_GET_CONTEXT — read the suspended target's
    // user-mode register state into a caller-supplied buffer.
    // SYS_THREAD_SET_CONTEXT — overwrite the register state
    // that the target's next iretq-to-user-mode will restore.
    //
    //   rdi = thread handle (caller's win32_threads[] entry).
    //   rsi = user pointer to a Win32Context buffer (defined
    //         in this header — first 0x100 bytes of the Win32
    //         CONTEXT struct: P1Home..P6Home, ContextFlags,
    //         MxCsr, Seg×6, EFlags, Dr0..Dr3+Dr6+Dr7, GP regs
    //         Rax..R15, Rip).
    //   rdx = ContextFlags filter (CONTEXT_INTEGER /
    //         CONTEXT_CONTROL / CONTEXT_FULL — the v0
    //         implementation honours INTEGER + CONTROL). The
    //         FLOATING_POINT / DEBUG_REGISTERS / SEGMENTS
    //         classes are accepted in the flags but only the
    //         segment selectors and rflags get touched on
    //         SET; Dr0..7 + XMM/FPU are deferred to a follow-
    //         up slice.
    //   rax = NTSTATUS — 0 on success, 0xC0000008 (invalid
    //         handle) when the handle isn't in the caller's
    //         table, 0xC000000D (invalid parameter) when the
    //         target isn't suspended OR has no user trap
    //         frame yet (never entered user mode), 0xC0000022
    //         (access denied) when kCapDebug is missing.
    //
    // Cap-gated on kCapDebug, same threat class as cross-AS
    // VM read/write — reading another thread's RIP / RSP /
    // GPRs is the same level of inspection power.
    //
    // SET sanitisation: cs / ss are forced to the user-mode
    // selectors, ds/es/fs/gs to user data; rflags has IF set
    // and IOPL forced to 0 + privileged bits cleared. A
    // malicious caller cannot use NtSetContextThread to
    // escalate the target to ring 0 or to mask interrupts.
    SYS_THREAD_GET_CONTEXT = 137,
    SYS_THREAD_SET_CONTEXT = 138,

    // SYS_THREAD_OPEN — promote a TID to a kernel handle the
    // caller can pass to NtSuspendThread / NtGetContextThread /
    // etc. against a thread in a DIFFERENT process. Backs
    // ntdll.dll's NtOpenThread.
    //
    //   rdi = target TID (the unique Task::id, not the PID).
    //   rax = handle (kWin32ForeignThreadBase + idx) on
    //         success, 0 (NULL handle) on any failure: TID
    //         not live, target is a kernel-only task with no
    //         Process identity, foreign-thread table full,
    //         caller missing kCapDebug.
    //
    // Cap-gated on kCapDebug — same threat class as
    // SYS_PROCESS_OPEN, since the produced handle unlocks
    // SUSPEND / RESUME / GET / SET_CONTEXT against a target
    // outside the caller's process.
    //
    // Lifetime semantics: the row stores only the immutable,
    // non-reused scheduler TID. Every operation re-resolves that
    // TID under the scheduler lock, so exit/reaping cannot leave
    // a stale Task or Process pointer. NtClose clears the row and
    // permits its numeric slot to be reused.
    SYS_THREAD_OPEN = 139,

    // Win32 section objects (kernel-resident pools of physical
    // frames mappable into one or more process address spaces).
    // v0 anonymous (pagefile-backed) only — file-backed
    // sections (FileHandle != 0) return STATUS_NOT_IMPLEMENTED.
    //
    // SYS_SECTION_CREATE — create an anonymous section.
    //   rdi = size_bytes (1..kSectionMaxBytes; rounds up to
    //         a multiple of 4 KiB).
    //   rsi = Win32 PAGE_* protection on creation.
    //   rax = positive opaque section handle on success: low tag
    //         0x900..0x907 plus nonzero generation bits 12..30.
    //         Returns 0 (NULL handle) on any failure.
    //
    // SYS_SECTION_MAP — map a section's whole range into a
    // target process's AS. Self-process map (process_handle =
    // -1, NtCurrentProcess()) needs no extra cap; cross-
    // process map cap-gated on kCapDebug — process hollowing
    // is the same threat class as cross-AS VM read/write.
    //   rdi = section handle (in calling process).
    //   rsi = process handle (in calling process), or -1 for
    //         self.
    //   rdx = inout u64* base_va. Caller writes a hint (or
    //         0 for "kernel-picks"); kernel reads the hint
    //         and overwrites with the chosen base.
    //   r10 = inout u64* view_size. Kernel writes the
    //         actual mapped size in bytes (page-rounded
    //         section size). Caller's value is ignored
    //         beyond bounds-checking the buffer.
    //   r8  = Win32 PAGE_* view protection.
    //   rax = NTSTATUS (0 = success).
    //
    // SYS_SECTION_UNMAP — unmap a previously-installed view.
    //   rdi = process handle (in calling process), or -1
    //         for self.
    //   rsi = base_va of the view to unmap.
    //   rax = NTSTATUS.
    SYS_SECTION_CREATE = 140,
    SYS_SECTION_MAP = 141,
    SYS_SECTION_UNMAP = 142,

    // Filesystem mutation. Path-based; routes through
    // fs::routing (fat32 paths only in v0). Both gated on
    // kCapFs at the syscall layer.
    //   SYS_FILE_UNLINK — rdi = const char* user_path,
    //                     rsi = path_len (excluding NUL).
    //                     rax = 0 on success, NTSTATUS on
    //                     failure.
    //   SYS_FILE_RENAME — rdi = const char* user_src,
    //                     rsi = src_len,
    //                     rdx = const char* user_dst,
    //                     r10 = dst_len.
    SYS_FILE_UNLINK = 143,
    SYS_FILE_RENAME = 144,

    // Process / thread termination + introspection.
    //   SYS_PROCESS_TERMINATE — rdi = ProcessHandle (NtCurrentProcess
    //                           = -1, 0xFFFFFFFF from PE32 → every
    //                           thread of the caller; foreign Win32
    //                           proc handle → walk every Task whose
    //                           process == target and signal each
    //                           for termination; cap-gated on
    //                           kCapDebug for the foreign case, except
    //                           through the handle a spawn returned for
    //                           the caller's own child, which needs only
    //                           ProcessMayControlChild).
    //                           rsi = exit status (passed through to
    //                           SchedExit on the self path).
    //                           rax = number of tasks signalled, or
    //                           NTSTATUS on failure.
    //   SYS_THREAD_TERMINATE  — rdi = ThreadHandle (caller-local or
    //                           foreign via NtOpenThread; cap-gated
    //                           on kCapDebug for the foreign case).
    //                           rsi = exit status.
    //                           rax = 0 on success, NTSTATUS on
    //                           failure.
    //   SYS_PROCESS_QUERY_INFO — rdi = ProcessHandle, rsi = info class
    //                           (0 = ProcessBasicInformation), rdx =
    //                           user buffer, r10 = buffer cap, r8 =
    //                           user u32* return_length.
    //                           rax = NTSTATUS.
    SYS_PROCESS_TERMINATE = 145,
    SYS_THREAD_TERMINATE = 146,
    SYS_PROCESS_QUERY_INFO = 147,

    // Per-process VM management (NtAllocate / NtFree /
    // NtProtectVirtualMemory).
    //   SYS_VM_ALLOCATE — rdi = ProcessHandle (-1 = self),
    //                     rsi = base_addr (0 = pick any aligned),
    //                     rdx = size in bytes (rounded up to a
    //                     page),
    //                     r10 = AllocationType (MEM_COMMIT |
    //                     MEM_RESERVE; v0 treats both as "commit"),
    //                     r8  = protect flags (PAGE_*; W^X is
    //                     silently enforced — RWX downgrades to
    //                     RW), r9 = user u64* base out (set on
    //                     success).
    //                     rax = NTSTATUS.
    //   SYS_VM_FREE     — rdi = ProcessHandle, rsi = base_addr,
    //                     rdx = size, r10 = FreeType (exactly one
    //                     of MEM_DECOMMIT / MEM_RELEASE; Win32
    //                     VirtualAlloc regions follow the tracker's
    //                     full contract, incl. size-0 release).
    //                     rax = NTSTATUS.
    //   SYS_VM_PROTECT  — rdi = ProcessHandle, rsi = base_addr,
    //                     rdx = size, r10 = new protect flags,
    //                     r8  = user u32* old protect (out).
    //                     rax = NTSTATUS.
    SYS_VM_ALLOCATE = 148,
    SYS_VM_FREE = 149,
    SYS_VM_PROTECT = 150,

    // SYS_FILE_QUERY_ATTRIBUTES — path-based file metadata
    // lookup (no handle required). Backs NtQueryAttributesFile /
    // NtQueryFullAttributesFile.
    //   rdi = const char* user_path (NUL-terminated).
    //   rsi = path_len (excluding NUL); must be in [1, 256).
    //   rdx = u8* user out buffer (FILE_NETWORK_OPEN_INFORMATION
    //         layout = 56 bytes: 4×FILETIME, AllocationSize,
    //         EndOfFile, FileAttributes, Reserved).
    //   r10 = buffer cap.
    //   rax = NTSTATUS.
    SYS_FILE_QUERY_ATTRIBUTES = 151,

    // SYS_EXECVE — replace the calling task's image in place.
    // Backs Linux execve() and (eventually) Win32 process spawn.
    //   rdi = const char* user_path (NUL-terminated, max 256).
    //   rsi = path_len.
    // v0 ignores argv/envp (reads no user-supplied stack args);
    // a static ELF that doesn't read its argv/envp boots through.
    // Returns NTSTATUS / -errno on failure; on success the
    // syscall doesn't return — iretq lands at the new entry.
    // Cap-gated on kCapFsRead (path lookup + read) AND
    // kCapSpawnThread (the new image runs as the same task,
    // but we treat exec as the natural symmetric gate).
    SYS_EXECVE = 152,

    // SYS_SOCKET_OP — multi-op shape, matches SYS_REGISTRY.
    // Routes Win32 ws2_32.dll into the same kernel socket pool
    // that backs the Linux ABI's BSD socket family. The Win32
    // subsystem isolation rule applies: ws2_32 is a facade; the
    // gate is kCapNet on every socket op.
    //
    //   rdi = op (kSockOp* below)
    //   rsi/rdx/r10/r8/r9 = op-specific args
    //
    //   kSockOpCreate  (1): rsi = domain (AF_INET=2),
    //                       rdx = type (SOCK_STREAM=1 / SOCK_DGRAM=2).
    //                       Returns kernel socket pool index >= 0
    //                       on success, negative errno on failure.
    //                       (Win32 maps to SOCKET handle externally.)
    //   kSockOpBind    (2): rsi = sock idx, rdx = user sockaddr_in*,
    //                       r10 = addrlen.
    //   kSockOpConnect (3): rsi = sock idx, rdx = user sockaddr_in*,
    //                       r10 = addrlen.
    //   kSockOpListen  (4): rsi = sock idx, rdx = backlog.
    //   kSockOpAccept  (5): rsi = sock idx, rdx = user sockaddr_in*,
    //                       r10 = user addrlen pointer.
    //   kSockOpSendto  (6): rsi = sock idx, rdx = user buf,
    //                       r10 = len, r8 = user dest sockaddr,
    //                       r9 = dest addrlen.
    //   kSockOpRecvfrom(7): rsi = sock idx, rdx = user buf,
    //                       r10 = cap, r8 = user src sockaddr,
    //                       r9 = user addrlen ptr.
    //   kSockOpShutdown(8): rsi = sock idx, rdx = how (0/1/2).
    //   kSockOpClose   (9): rsi = sock idx.
    //   kSockOpGetSock (10): rsi = sock idx, rdx = user sockaddr,
    //                        r10 = user addrlen ptr.
    //   kSockOpGetPeer (11): rsi = sock idx, rdx = user sockaddr,
    //                        r10 = user addrlen ptr.
    //   kSockOpAcceptFlags (21): rsi = sock idx, rdx = user sockaddr*,
    //                            r10 = user addrlen ptr, r8 = flags
    //                            (kSockAcceptNonblock = 0x1; unknown bits -> -EINVAL).
    //
    // Every op cap-gated on kCapNet — withheld → -EACCES.
    SYS_SOCKET_OP = 153,

    // SYS_DIR_OPEN — open a directory handle for enumeration.
    //   rdi = const char* user_path, NUL-terminated; '/disk/<idx>'
    //         routes to a FAT32 volume, anything else falls back
    //         to the per-process Ramfs root.
    // Returns kWin32DirBase + idx (= 0xA00..0xA07) on success, or
    // -1 on miss / pool full. Cap-gated on kCapFsRead.
    //
    // SYS_DIR_NEXT — advance to the next entry.
    //   rdi = HANDLE
    //   rsi = struct Win32DirEntryReport*  (kernel writes a fixed
    //         96-byte record: name (64 bytes), attributes (u32),
    //         size (u64), reserved padding to 96).
    // Returns 1 on success, 0 at end-of-iteration, -1 on bad handle.
    //
    // SYS_DIR_CLOSE is folded into the existing SYS_FILE_CLOSE
    // dispatch (which already covers the win32 handle ranges).
    SYS_DIR_OPEN = 154,
    SYS_DIR_NEXT = 155,
    // SYS_DIR_REWIND — reset a directory handle's iterator back to
    // the first entry. Backs NtQueryDirectoryFile's RestartScan
    // parameter. rdi = HANDLE. Returns 0 on success, -1 on bad
    // handle. Does NOT re-snapshot the directory — the entries
    // captured at OPEN time stay frozen.
    SYS_DIR_REWIND = 156,

    // SYS_DIR_NOTIFY — backs NtNotifyChangeDirectoryFile.
    //   rdi = HANDLE  (must be a kWin32DirBase-range dir handle)
    //   rsi = u32 filter (FILE_NOTIFY_CHANGE_*)
    //   rdx = u8 watch_subtree (0 = immediate children only; non-zero =
    //         component-bounded descendants formatted with '\\' separators)
    //   r10 = u64 user_buffer  (FILE_NOTIFY_INFORMATION sequence)
    //   r8  = u32 buffer_len
    // Blocks until the watched path has at least one change event,
    // then writes a single FILE_NOTIFY_INFORMATION record (caller
    // loops). Returns bytes written or -1 on bad handle / overrun.
    SYS_DIR_NOTIFY = 157,

    // SYS_PROCESS_SPAWN — backs CreateProcessA / CreateProcessW
    // and (eventually) NtCreateUserProcess. Reads the named PE /
    // ELF off FAT32, autodetects format by magic, dispatches to
    // SpawnPeFile / SpawnElfFile. Returns the new pid or -1.
    SYS_PROCESS_SPAWN = 158,

    // IOCP — async I/O completion ports. Backed by the KObject-
    // shaped ipc::IocpPort in the per-process kobj_handles table.
    // Public identities are positive generation-tagged opaque handles with
    // low tags 0xB01..0xB3F; bits 12..30 carry the non-zero generation.
    // SYS_IOCP_POST (213) is the Win32-shaped
    // PostQueuedCompletionStatus entry; SET keeps the NT-shaped
    // NtSetIoCompletion argument order.
    SYS_IOCP_CREATE = 159,
    SYS_IOCP_SET = 160,
    SYS_IOCP_REMOVE = 161,
    SYS_IOCP_CLOSE = 162,

    // JobObject — process-grouping container.
    SYS_JOB_CREATE = 163,
    SYS_JOB_ASSIGN = 164,
    SYS_JOB_IS_IN = 165,
    SYS_JOB_TERMINATE = 166,
    SYS_JOB_QUERY = 167,
    SYS_JOB_CLOSE = 168,

    // SYS_TOKEN_ADJUST — backs NtAdjustPrivilegesToken /
    // AdjustTokenPrivileges. Walks a TOKEN_PRIVILEGES blob (u32
    // PrivilegeCount + PrivilegeCount × 12-byte LUID_AND_ATTRIBUTES)
    // and translates Win32 privilege LUIDs to the caller's CapSet.
    //   - Enable a privilege whose mapped cap is held → no-op success.
    //   - Enable a privilege whose mapped cap is NOT held → the
    //     handler refuses to grant the cap (kernel never adds caps
    //     from user space), records a "not all assigned" status for
    //     the call, and clears the requested SE_PRIVILEGE_ENABLED
    //     attribute in the optional PreviousState writeback.
    //   - SE_PRIVILEGE_REMOVED on a privilege with a mapped cap
    //     drops the cap (CapSetRemove).
    //   - SeBackup / SeRestore off or on: a flag, the file caps stay;
    //     "on" without the file cap → not all assigned, never a prompt.
    //   - DisableAllPrivileges switches all four modelled privileges off.
    //
    //   rdi = u32 disable_all       (0 / 1)
    //   rsi = const u8* user_new    (TOKEN_PRIVILEGES*; ignored if disable_all)
    //   rdx = u32 user_new_byte_len (0 if disable_all == 1)
    //   r10 = u8* user_prev         (optional TOKEN_PRIVILEGES* writeback; 0 = skip)
    //   r8  = u32 user_prev_byte_cap
    //
    // Returns:
    //   0  on full success (every requested attribute applied),
    //   1  on STATUS_NOT_ALL_ASSIGNED (some enable-requests refused
    //      because their cap was withheld; PreviousState filled with
    //      what was actually assigned),
    //  -1  on bad copy / oversized blob / bad PrivilegeCount.
    SYS_TOKEN_ADJUST = 169,

    // SYS_WIN_GET_MOUSE_DELTA — drain the kernel's per-event mouse
    // accumulator. DirectInput's `IDirectInputDevice8::GetDeviceState`
    // for mouse devices needs raw motion (not poll-to-poll cursor
    // diffing — programmatic SetCursor warps would corrupt that).
    //   rdi = user pointer to a 16-byte DIMOUSESTATE-shaped buffer
    //         { i32 dx, i32 dy, i32 dz_wheel, u8 buttons[4] }.
    //         dx/dy/dz are accumulated since the last drain and
    //         zeroed on read; buttons is a snapshot of the current
    //         button state (not accumulated).
    //   rax = 1 on success, 0 on bad pointer.
    SYS_WIN_GET_MOUSE_DELTA = 170,

    // SYS_STDIN_READ — drain up to N cooked ASCII bytes from the
    // calling process's per-process stdin ring. Backs the userland
    // libc's `read(STDIN_FILENO, buf, len)` call.
    //   rdi = user pointer to a destination byte buffer.
    //   rsi = capacity in bytes (must be > 0; values larger than
    //         the kernel's 256-byte ring are clamped per call —
    //         POSIX read() returns "as much as is ready," not
    //         "fill the buffer").
    //   rax = number of bytes copied (≥ 1 on success), or
    //         (u64)-1 on bad parameters / bad user pointer.
    // Blocks until at least one byte is available. The producer
    // is the kbd-reader task in core/main.cpp, which pushes
    // printable / Enter / Backspace bytes to the registered
    // stdin focus once login is closed.
    SYS_STDIN_READ = 171,

    // SYS_DLL_BASE_BY_NAME — look up a DLL in the calling
    // process's image table by name and return its base VA. Backs
    // GetModuleHandleW("kernel32.dll") and LoadLibraryW(known-
    // preloaded name). Case-insensitive, ignores `.dll` suffix
    // mismatches so callers can pass either form.
    //   rdi = user pointer to NUL-terminated ASCII name.
    //         "/lib/<name>" finds a built-in DLL only, not one of that
    //         name from beside the program.
    //   rsi = name length in bytes (excluding the NUL),
    //         capped at 63, the "/lib/" not counted.
    //   rax = base VA on hit, 0 on miss / bad pointer / oversize.
    SYS_DLL_BASE_BY_NAME = 172,

    // SYS_WIN_TRACK_POPUP — display a modal popup menu and block
    // until the user picks an item (or dismisses). Backs USER32's
    // TrackPopupMenu / TrackPopupMenuEx for PE apps.
    //   rdi = user pointer to a TrackPopupReq struct (see below):
    //         u32 count;            // total items in flat array
    //                               //  (root + every submenu's
    //                               //  flattened children); <= 32
    //         u32 root_count;       // items[0..root_count) form
    //                               //  the root menu; <= 12
    //         u32 flags;            // TPM_RETURNCMD = 0x0100;
    //                               //  cleared = also post WM_COMMAND
    //         i32 screen_x, screen_y;
    //         u64 hwnd_biased;      // owner; receives WM_COMMAND
    //         struct {
    //             u32 action_id;    // nonzero on leaf rows;
    //                               //  ignored on submenu rows
    //             u32 flags;        // disabled/checked/separator/
    //                               //  submenu (kMenuItemFlag*)
    //             i32 child_index;  // -1 = leaf row, else index
    //                               //  into items[] where this
    //                               //  row's submenu begins
    //                               //  (must be > self_index;
    //                               //  forward-only kills cycles)
    //             u32 child_count;  // children at child_index;
    //                               //  0 iff child_index == -1
    //             char label[32];   // ASCII, NUL-terminated;
    //                               //  non-ASCII -> '?'
    //         } items[32];
    //   rsi = u32 max_count          // sanity cap; reject larger
    //   rax = chosen action_id (0 = cancelled / nothing selected
    //         or a submenu-row click — submenu rows open their
    //         child panel instead of firing an action).
    // Single-instance: a second concurrent call cancels with
    // action_id = 0. Effective panel depth (root + nested
    // submenus) is capped at kMenuMaxStack = 4.
    SYS_WIN_TRACK_POPUP = 173,

    // SYS_GDI_SET_CURSOR — request a cursor-shape change for the
    // duration of the calling process's mouse interactions. The
    // kernel honours the request only while the cursor is over a
    // window owned by the calling pid; outside that window the
    // mouse loop's hit-test takes over (Hand over buttons,
    // IBeam over text, etc.). Backs Win32 USER32!SetCursor.
    //   rdi = u32 shape    // GdiCursorShape enum (below)
    //   rax = previous shape (so callers can restore on
    //         WM_SETCURSOR completion).
    // Out-of-range `shape` is clamped to Arrow.
    SYS_GDI_SET_CURSOR = 174,

    // SYS_GDI_CREATE_CURSOR — register a custom cursor sprite
    // from PE-side memory. Returns a u32 HCURSOR sentinel
    // (≥ 256) the PE then hands to SetCursor via the existing
    // SYS_GDI_SET_CURSOR path.
    //   rdi = const u8* mask_ptr   // 240 bytes (12*20). Each
    //                               // byte: 0=transparent,
    //                               // 1=outline, 2=fill.
    //   rsi = u32 size             // sanity-check; must == 240
    //   rdx = (y_hot << 8) | x_hot // hotspot inside sprite,
    //                               //   x_hot < 12, y_hot < 20.
    //                               //   0 = sprite top-left.
    //   rax = HCURSOR sentinel (≥ 256), or 0 on failure
    //         (table full / size mismatch / hotspot OOR / bad
    //         pointer).
    SYS_GDI_CREATE_CURSOR = 175,

    // POSIX-shaped filesystem mutation surface for DuetFS-mounted
    // paths. The kernel routes paths whose longest mount-prefix is
    // a DuetFS mount through the duetfs FFI (kernel/fs/duetfs/);
    // non-DuetFS paths return -1 (other backends will hook in as
    // they grow these primitives). Every entry is gated on
    // kCapFsWrite at the syscall layer.
    //
    //   SYS_FILE_MKDIR    — rdi = const char* user_path,
    //                       rsi = path_len (excluding NUL).
    //                       rax = 0 on success, NTSTATUS on failure.
    //   SYS_FILE_SYMLINK  — rdi = const char* user_path (the symlink),
    //                       rsi = path_len,
    //                       rdx = const char* user_target,
    //                       r10 = target_len.
    //                       rax = 0 on success.
    //   SYS_FILE_LINK     — rdi = const char* user_existing,
    //                       rsi = existing_len,
    //                       rdx = const char* user_new,
    //                       r10 = new_len.
    //                       rax = 0 on success.
    //   SYS_FILE_READLINK — rdi = const char* user_path,
    //                       rsi = path_len,
    //                       rdx = user u8* dst (kernel writes the
    //                             link target verbatim, NUL-terminated),
    //                       r10 = dst_max.
    //                       rax = bytes copied (excluding NUL) on success,
    //                             0xFFFFFFFFFFFFFFFFu on failure.
    SYS_FILE_MKDIR = 180,
    SYS_FILE_SYMLINK = 181,
    SYS_FILE_LINK = 182,
    SYS_FILE_READLINK = 183,

    // SYS_SYSTEM_PERFORMANCE_INFO — fills SystemPerformanceInfo
    // with kernel-owned scheduler + frame-allocator counters.
    //   rdi = user SystemPerformanceInfo*
    //   rsi = byte capacity, must be >= sizeof(SystemPerformanceInfo);
    //         with room for SystemPerformanceInfoEx that is written instead
    // Returns 0 on success, -1 on bad pointer / short buffer.
    SYS_SYSTEM_PERFORMANCE_INFO = 184,

    // SYS_NAMED_KOBJ_OPEN_OR_CREATE — kernel-resident named-object
    // namespace lookup. Backs Win32 Create{Mutex,Event,Semaphore}
    // and Open{Mutex,Event,Semaphore} when a name is provided.
    //   rdi = type (0 = mutex, 1 = event, 2 = semaphore)
    //   rsi = user const char* name (UTF-8 NUL-terminated)
    //   rdx = name length cap (caller-supplied; max 64)
    //   r10 = init_state_or_owner — type-specific:
    //         mutex:     bInitialOwner (0 / 1)
    //         event:     bit 0 = manual_reset, bit 1 = initial_state
    //         semaphore: low 32 = initial count, high 32 = maximum
    //   r8  = open_only (1 = OpenMutex/Event/Semaphore semantics —
    //         fail with -ENOENT if no existing entry; 0 = create on
    //         miss)
    //   rdi = 3 is the split-count semaphore form for PE32 callers
    //         (whose r10 high half is always zero): r10 = initial
    //         count, r9 = maximum count (non-zero, >= initial). It
    //         names the same object kind as type 2.
    //   rdi | 0x100 asks whether the object was already there: then
    //         bit 31 of the returned handle is set. Strip it.
    // Returns: handle (with kWin32{Mutex,Event,Semaphore}Base
    // bias added) on success, (u64)-1 on bad params / OOM /
    // open-only-miss.
    SYS_NAMED_KOBJ_OPEN_OR_CREATE = 185,

    // SYS_WIN32_CREATE_PIPE — anonymous cross-process pipe.
    // Backs Win32 CreatePipe in `userland/libs/kernel32`.
    //   rdi = user u64* read_handle_out  — caller-allocated
    //   rsi = user u64* write_handle_out — caller-allocated
    // Returns 0 on success, (u64)-1 on table-full / pipe-pool-full.
    // On success both pointers receive opaque positive Win32 file handles
    // with low tag 0x100 through 0x10F and non-zero generation in bits 12 through 30.
    // The two handles share a kernel
    // pipe pool slot — reads on the read end consume bytes that
    // writes on the write end appended, regardless of which
    // process holds either handle.
    SYS_WIN32_CREATE_PIPE = 186,

    // SYS_QUEUE_USER_APC — kernel-resident APC queue insertion.
    // Backs Win32 QueueUserAPC and ntdll!NtQueueApcThread for the
    // cross-thread same-process delivery case. The kernel queue is
    // owned by the TARGET task's process: we resolve the target tid
    // to its Process via SchedFindTaskByTid, then push a slot onto
    // that process's `apc_slots[]` table. Cross-process delivery
    // additionally requires kCapDebug: rdi may then be a foreign
    // thread handle from SYS_THREAD_OPEN or a raw foreign TID, and
    // pfn is a VA in the TARGET process.
    //   rdi = u64 target_tid          // 0 / -2 / current tid = self
    //   rsi = u64 pfn                  // user-mode PAPCFUNC VA
    //   rdx = u64 data                 // NormalContext (1st pfn arg)
    //   r10 = u64 arg1                 // SystemArgument1 (2nd pfn arg)
    //   r8  = u64 arg2                 // SystemArgument2 (3rd pfn arg)
    // Returns 0 on success, (u64)-1 on table-full / cross-process
    // without kCapDebug / unknown tid. Cap-gated on kCapSpawnThread (the same gate
    // that lets the caller create a thread it could otherwise
    // QueueUserAPC against). Single-arg callers (legacy
    // QueueUserAPC) leave r10/r8 zeroed; the kernel stores them
    // verbatim and the drain path copies them back regardless.
    SYS_QUEUE_USER_APC = 187,

    // SYS_DRAIN_USER_APC — pop one APC targeted at the calling
    // task. Drained in registration order. Caller invokes the
    // returned (pfn, data, arg1, arg2) from user mode after this
    // syscall returns; the kernel does not invoke user code.
    //   rdi = u64* user out_pfn        // VA written on success
    //   rsi = u64* user out_data       // VA written on success
    //   rdx = u64* user out_arg1       // NULL = skip (legacy callers)
    //   r10 = u64* user out_arg2       // NULL = skip (legacy callers)
    // Returns 1 if an APC was drained, 0 if the queue was empty
    // for the caller, (u64)-1 on bad user pointer. The pfn / data
    // out pointers are mandatory; arg1 / arg2 are optional so
    // legacy callers built against the original 2-pointer ABI
    // continue to work without modification.
    SYS_DRAIN_USER_APC = 188,

    // SYS_PRIORITY_CLASS — get/set the calling process's Win32
    // priority class. Stored on Process; the MLFQ scheduler derives
    // each task's base band from it (SchedBandForProcess:
    // REALTIME/HIGH -> High, ABOVE_NORMAL -> AboveNormal,
    // BELOW_NORMAL/IDLE -> Low, else Normal) and re-bands on change.
    // A Linux scheduling-policy band set on a task (sched_setscheduler)
    // takes precedence over the class (SchedBandForTask).
    //   rdi = u64 op                  // 1 = set, anything else = get
    //   rsi = u32 new_class            // ignored unless op == 1
    // Returns the current (post-op) priority class; 0 only when
    // there is no current process. A set with an unknown class is
    // ignored. Lowering and NORMAL are unprivileged; raising above
    // Normal (ABOVE_NORMAL / HIGH / REALTIME) needs kCapSchedPriority,
    // and a denied raise leaves the class unchanged. Affects only
    // the caller's Process — no cross-process priority knob today.
    SYS_PRIORITY_CLASS = 189,

    // SYS_PROCESS_SPAWN_EX — extended subprocess spawn carrying
    // an inheritable-stdio bundle. Backs CreateProcess when
    // STARTF_USESTDHANDLES is set on the STARTUPINFO. Same path
    // resolution rules as SYS_PROCESS_SPAWN (158); the additional
    // bundle pins (stdin, stdout, stderr) handles from the
    // caller's win32_handles table that the spawner copies into
    // the child's table before ring-3 entry.
    //   rdi = const char* user path           // NUL-terminated
    //   rsi = u64 flags                        // bit 0 selects the optional command-line pointer in r10
    //   rdx = const ProcessSpawnStdio* bundle  // 24 bytes; nullptr = no inheritance
    // Returns the new pid on success, (u64)-1 on failure (any
    // inherited handle resolves to a non-pipe / non-file slot,
    // child handle table full, target path unreadable).
    SYS_PROCESS_SPAWN_EX = 190,

    // SYS_GET_INHERITED_STD — read one of the calling process's
    // inherited stdio handles. Backs kernel32!GetStdHandle's
    // pre-check before falling back to the legacy pseudo-handle.
    //   rdi = u64 idx                  // 0=stdin, 1=stdout, 2=stderr
    // Returns the inherited opaque positive Win32 file handle with low tag
    // 0x100 through 0x10F and non-zero generation in bits 12 through 30 on success,
    // 0 if no inheritance was set up at spawn,
    // (u64)-1 on bad idx.
    SYS_GET_INHERITED_STD = 191,

    // SYS_HEAPEX_CREATE — allocate a fresh secondary heap.
    // Backs Win32 HeapCreate.
    //   rdi = u64 pages   (clamped to kWin32ExtraHeapPagesMax)
    // Returns the heap handle (also the base VA) on success,
    // 0 on table-full / OOM.
    SYS_HEAPEX_CREATE = 192,

    // SYS_HEAPEX_DESTROY — tear down a secondary heap.
    // Returns 1 on success, 0 on bad handle. The default heap
    // is non-destroyable; HeapDestroy on it returns 1 (no-op).
    //   rdi = u64 heap_handle
    SYS_HEAPEX_DESTROY = 193,

    // SYS_HEAPEX_ALLOC — allocate from a specific heap.
    // Backs Win32 HeapAlloc(hHeap, ...).
    //   rdi = u64 heap_handle (0 = default)
    //   rsi = u64 size
    // Returns user VA or 0 on OOM.
    SYS_HEAPEX_ALLOC = 194,

    // SYS_HEAPEX_FREE — free a block from a specific heap.
    //   rdi = u64 heap_handle
    //   rsi = u64 ptr
    // Returns 0.
    SYS_HEAPEX_FREE = 195,

    // SYS_HEAPEX_SIZE — payload size of a block in a specific
    // heap. Returns bytes or 0 on bad handle / pointer.
    //   rdi = u64 heap_handle
    //   rsi = u64 ptr
    SYS_HEAPEX_SIZE = 196,

    // SYS_HEAPEX_REALLOC — resize a block in a specific heap.
    //   rdi = u64 heap_handle
    //   rsi = u64 ptr        (0 = alloc)
    //   rdx = u64 new_size   (0 = free)
    // Returns the new VA or 0 on failure.
    SYS_HEAPEX_REALLOC = 197,

    // SYS_AUDIO_DEVICE_INFO — query the audio backend for
    // playback-device presence + capabilities, capture capabilities,
    // and live HDA stream DMA byte positions.
    //   rdi = u64 op
    //         0 = number of HDA-class output devices
    //         1 = playback sample rate (Hz), 48000 if active
    //         2 = playback channels (2)
    //         3 = playback bit depth (16)
    //         4 = number of HDA-class capture devices (0 or 1)
    //         5 = capture sample rate (Hz), 48000 if capture active
    //         6 = capture channels (2 if capture active)
    //         7 = capture bit depth (16 if capture active)
    //         8 = current playback DMA StreamPos() in bytes
    //         9 = current capture DMA CaptureStreamPos() in bytes
    //        10 = 1 + frames this process has written to stream rsi and
    //             not yet heard, 0 if there is no active playback output
    //   rsi = u64 stream id 0..7 of SYS_AUDIO_WRITE (op 10 only)
    // Returns the queried value, or 0 on bad op / no device.
    SYS_AUDIO_DEVICE_INFO = 198,

    // SYS_AUDIO_WRITE — submit interleaved S16LE-stereo PCM to the
    // in-kernel HDA audio backend and ensure the stream is running.
    // Backs Win32 winmm `waveOutWrite`.
    //   rdi = const i16* user pointer to PCM samples [L,R,L,R,...]
    //   rsi = u64 byte length of the PCM buffer
    //   rdx = u64 stream id 0..7: each stream of a process has its own
    //         write position, all of them are mixed
    // The kernel bounded-copies (CopyFromUser, capped at the
    // backend ring size), mixes at the stream's write position and
    // flips the stream RUN bit. Returns the number of frames accepted
    // (short when the ring is full), or 0 if no audio backend is
    // active / bad arguments. Audible output
    // additionally requires a routed codec path (see
    // subsystems::audio::CodecRouted) — absent on QEMU virtual
    // codecs, where the bytes are still DMA'd.
    // (Value 210 — grouped here with SYS_AUDIO_DEVICE_INFO for
    // readability; 199 was already taken by SYS_VIRTUAL_ALLOC.)
    SYS_AUDIO_WRITE = 210,

    // SYS_VIRTUAL_ALLOC — region-tracking VirtualAlloc with
    // reserve/commit split (T5-01). Backs Win32
    // kernel32!VirtualAlloc.
    //   rdi = u64 size_bytes        // rounded up to page multiples
    //   rsi = u64 alloc_type         // MEM_RESERVE (0x2000) | MEM_COMMIT (0x1000)
    //   rdx = u64 protection         // PAGE_READONLY / READWRITE / NOACCESS / etc.
    //   r10 = u64 hint_va            // 0 = pick from arena bump cursor; non-zero
    //                                //  resolves to existing region for COMMIT
    //                                //  on a prior RESERVE
    // Returns the region's base VA on success (each call returns
    // the SAME base when committing into a prior reservation), or
    // 0 on table-full / OOM / invalid args. v0 enforcement:
    //  - MEM_RESERVE alone allocates a region slot, no frames,
    //    no page-table mappings.
    //  - MEM_COMMIT alone (hint_va == 0) is alloc-and-commit in
    //    one shot: behaves like the old SYS_VMAP.
    //  - MEM_RESERVE | MEM_COMMIT is alloc-and-commit.
    //  - MEM_COMMIT with hint_va inside an existing reservation
    //    commits the touched range without allocating a new
    //    region.
    SYS_VIRTUAL_ALLOC = 199,

    // SYS_VIRTUAL_FREE — region-tracking VirtualFree.
    //   rdi = u64 base_va
    //   rsi = u64 size_bytes        // 0 with MEM_RELEASE = release the
    //                                //  whole region
    //   rdx = u64 free_type         // MEM_DECOMMIT (0x4000) | MEM_RELEASE (0x8000)
    // Returns 1 on success, 0 on bad VA / size / type mix.
    // MEM_DECOMMIT unmaps the matching pages but keeps the
    // reservation. MEM_RELEASE unmaps every committed page +
    // clears the region slot.
    SYS_VIRTUAL_FREE = 200,

    // SYS_VIRTUAL_PROTECT — region-tracking VirtualProtect.
    //   rdi = u64 base_va
    //   rsi = u64 size_bytes
    //   rdx = u64 new_protection    // raw PAGE_*
    //   r10 = u64* old_prot_out     // user-supplied; receives the
    //                                //  previous protection of base_va
    // Returns 1 on success, 0 on miss / W^X violation.
    // v0 honours PAGE_READONLY, PAGE_READWRITE, PAGE_NOACCESS;
    // PAGE_EXECUTE_* are rejected because vmap pages are
    // permanently NX (W^X enforcement).
    SYS_VIRTUAL_PROTECT = 201,

    // SYS_NAMED_PIPE_CREATE — server-side CreateNamedPipe.
    // Backs Win32 CreateNamedPipeA / CreateNamedPipeW.
    //
    //   rdi = const char* user name      // bare pipe name (no
    //                                    //  "\\.\pipe\" prefix; the
    //                                    //  userland thunk strips it)
    //   rsi = u64 name_len               // without the terminator, which
    //                                    //  must follow (0 = up to the cap)
    //   rdx = u64 open_mode              // PIPE_ACCESS_INBOUND (1)
    //                                    //  or PIPE_ACCESS_OUTBOUND (2);
    //                                    //  PIPE_ACCESS_DUPLEX (3) is
    //                                    //  rejected — sub-GAP
    // Returns an opaque positive Win32 file handle with low tag 0x100 through
    // 0x10F and non-zero generation in bits 12 through 30 for the server
    // end on success, (u64)-1 on:
    //   - bad open_mode (DUPLEX or unrecognised)
    //   - name already registered (ERROR_PIPE_BUSY shape)
    //   - registry / handle-table / pipe-pool full
    // The server end's CloseHandle releases the registry entry; if
    // no client connected before close, the orphan opposite-end ref
    // is also released so the pipe pool slot frees.
    SYS_NAMED_PIPE_CREATE = 202,

    // SYS_NAMED_PIPE_OPEN — client-side CreateFile against a
    // "\\.\pipe\NAME" path. Backs Win32 CreateFileW prefix
    // recognition in `userland/libs/kernel32`.
    //
    //   rdi = const char* user name      // bare pipe name
    //   rsi = u64 name_len                 // as for SYS_NAMED_PIPE_CREATE
    // Returns an opaque positive Win32 file handle with low tag 0x100 through
    // 0x10F and non-zero generation in bits 12 through 30 for the client end
    // on success, (u64)-1 on miss (name not registered, server end
    // already closed) or handle-table full, (u64)-2 while the server has a
    // client that it has not disconnected (ERROR_PIPE_BUSY). The client's handle
    // does not touch the registry on close — it's an ordinary
    // pipe-pool handle from that point onward.
    SYS_NAMED_PIPE_OPEN = 203,

    // SYS_DIAG_FAULT_INJECT — trigger one of the kernel's
    // deliberate fault-injection classes (see
    // kernel/diag/fault_inject.h). Cap-gated on kCapDiag via
    // kSyscallCapTable; without the cap the syscall returns
    // -EACCES and the call is recorded as a sandbox denial.
    //
    //   rdi = FaultClass enum value (1 = NullDeref, 2 = Panic, 3 = OomSlab)
    // Returns:
    //   0                     on a clean OomSlab drain.
    //   -EINVAL               for an out-of-range FaultClass.
    //   -ENOSYS / kernel halt for NullDeref / Panic — those are
    //                         non-returning and the trap or panic
    //                         path is what the caller sees instead
    //                         of an rax value.
    //
    // The "named caller" justifying this syscall is the kernel-shell
    // `fault-inject` command. No v0 ring-3 CLI tool ships against
    // this number; future userland diagnostics could call it
    // directly if they hold kCapDiag.
    SYS_DIAG_FAULT_INJECT = 204,

    // SYS_DLL_LOAD_FROM_PATH — first half of a real LoadLibraryExW:
    // find <name> among the built-in DLLs of the process's bitness
    // (by name, alias or API-set name) or beside the program, map it
    // and every DLL it needs, bind them, register them in the calling
    // process's image table, and return the base VA.
    // Idempotent: if a DLL with this name (or an exports-table DLL
    // name matching the same basename) is already registered in
    // the process, the existing base VA is returned without
    // re-mapping.
    //
    //   rdi = user pointer to a NUL-terminated ASCII basename
    //         (e.g. "customdll.dll") or a relative subpath, which is
    //         looked up beside the program only, or "/lib/<basename>"
    //         for a built-in DLL only.
    //   rsi = name length in bytes (excluding NUL), capped at 127.
    //   rax = base VA on success, 0 on miss / bad pointer /
    //         a DLL it needs that cannot be mapped / image-table full.
    //
    // Cap: kCapFsRead (same gate as SYS_FILE_READ).
    //
    // This is the kernel half of `LoadLibraryW`/`LoadLibraryExW`
    // in `userland/libs/kernel32/`. The userland thunk first calls
    // `GetModuleHandleW` (existing SYS_DLL_BASE_BY_NAME path) and
    // only invokes this syscall on miss, so the existing
    // preloaded-DLL fast path stays untouched.
    SYS_DLL_LOAD_FROM_PATH = 205,

    // SYS_COMPAT_QUERY — return the per-process app-compat policy
    // flags as a packed bitmask. No args (every other register is
    // ignored). Returns:
    //
    //   bit 0  kCompatBitIgnoreDebugger          ignore_debugger_present
    //   bit 1  kCompatBitIgnoreEtw               ignore_etw
    //   bit 2  kCompatBitFakeOkStackGuarantee    fake_ok_stack_guarantee
    //   bit 3  kCompatBitApplied                 sidecar parsed at least once
    //   bits 4..63                               reserved, always zero
    //
    // No cap is gated on this call: a process is allowed to read
    // its own compat-policy flags, and the kernel never reveals
    // anything else here. Userland DLLs (kernel32, advapi32, …)
    // cache the result at first call and consult the cached bits
    // on every subsequent per-API decision — see the pattern
    // documented above the cache in `userland/libs/kernel32/`.
    //
    // ABI is stable from this commit forward: bit assignments
    // are part of `enum CompatPolicyBits` below and won't be
    // reshuffled. New flags append at bit 4 and beyond.
    SYS_COMPAT_QUERY = 206,

    // SYS_MODULE_BASE_BY_VA — reverse-map an absolute user VA to
    // the load base of the module (main EXE image or any preloaded
    // DLL) that contains it. Arg: rdi = VA. Returns the module
    // base VA, or 0 if the VA lies in no known module. No cap
    // gated — a process may ask which of its own images owns a
    // pointer. Backs the cross-module `RtlLookupFunctionEntry`
    // used by ntdll's SEH frame walk so a stack that crosses the
    // EXE↔kernel32↔ntdll boundary still resolves each frame's
    // `.pdata`. ABI stable from this commit.
    SYS_MODULE_BASE_BY_VA = 207,

    // SYS_WAIT_ON_ADDRESS — address-keyed wait (the Win32
    // WaitOnAddress primitive; the foundation V8/Chrome build
    // SRW locks + condition variables on). Args: rdi = user VA of
    // the watched word, rsi = the expected value (by value, low
    // `size` bytes significant), rdx = size in bytes (1/2/4/8),
    // r10 = timeout in ms (0xFFFFFFFF = infinite). The kernel
    // compares *addr against the expected value under a lock; if
    // they already differ it returns immediately, otherwise it
    // blocks the caller on an address-hashed wait queue until a
    // SYS_WAKE_BY_ADDRESS or the timeout. Returns 1 if woken or
    // the value already differed (caller must re-check — spurious
    // wakeups are allowed, exactly as Win32 documents), 0 on
    // timeout. No cap gated. ABI stable from this commit.
    SYS_WAIT_ON_ADDRESS = 208,

    // SYS_WAKE_BY_ADDRESS — wake waiters parked on a VA via
    // SYS_WAIT_ON_ADDRESS. Args: rdi = user VA, rsi = 0 for
    // WakeByAddressSingle (best effort), 1 for WakeByAddressAll.
    // The kernel wakes the waiters in the address's hash bucket;
    // each re-checks its watched word and re-waits if unchanged,
    // so a bucket collision is at worst a spurious wakeup, never a
    // lost one. No cap gated. ABI stable from this commit.
    SYS_WAKE_BY_ADDRESS = 209,

    // SYS_VK_CALL — dispatch a Vulkan ICD call from userland into
    // the in-kernel Vulkan ICD. One generic syscall with an
    // opcode-based dispatch on the first argument: rdi selects the
    // operation (VkOp enum below), rdx/r10/r8/r9 carry per-op
    // arguments (rsi is unused and zero-padded by userland), return is the per-op return value. This is the
    // bridge that lets `userland/libs/vulkan_1/vulkan-1.dll`
    // implement the standard Vulkan entry points (vkCreateInstance,
    // vkGetInstanceProcAddr, vkCreateDevice, vkQueueSubmit, ...)
    // as thin thunks that marshal arguments + invoke this syscall.
    //
    // Why one syscall instead of one per Vulkan call: the Vulkan
    // ABI is ~600 entry points; baking each into a syscall number
    // would burn the entire remaining slot space. Each op-code in
    // VkOp is a forever-stable ABI value, but the syscall number
    // stays at 211 for the whole subsystem.
    //
    // Capability gate: kCapGraphics (TODO when the cap lands;
    // today the cap-gating happens one layer up, at the Win32
    // dispatch entry — see Subsystem-Isolation.md for the rule).
    SYS_VK_CALL = 211,

    // SYS_RANDOM_BYTES — fill a user buffer with cryptographically-strong
    // random bytes from the kernel CSPRNG (core::RandomFillBytes, RDSEED/
    // RDRAND-seeded). Args: rdi = user buffer VA, rsi = length. Returns the
    // number of bytes written (== length on success, a short count if the
    // copy faulted part-way, 0 on a bad/zero buffer). NOT cap-gated: reading
    // entropy is a universally-available primitive (cf. Linux getrandom(2)),
    // so denying it protects nothing a native process couldn't already do;
    // the kernel still validates [buf, len] lies in the caller's user half.
    // The length is capped (kRandomBytesMax) so one call can't pin a CPU.
    // Backs userland/libs/bcrypt BCryptGenRandom on RDRAND-absent hardware.
    // ABI stable from this commit.
    SYS_RANDOM_BYTES = 212,

    // SYS_IOCP_POST — backs PostQueuedCompletionStatus: enqueue a
    // caller-fabricated completion (STATUS_SUCCESS) on an IOCP
    // handle. Thin Win32-shaped wrapper over the kernel IocpPort's
    // IocpTryPost; pairs with SYS_IOCP_REMOVE for the dequeue side.
    //   rdi = u64 IOCP handle (positive opaque token; low tag
    //         0xB01..0xB3F, generation in bits 12..30)
    //   rsi = u64 dwNumberOfBytesTransferred
    //   rdx = u64 dwCompletionKey
    //   r10 = u64 lpOverlapped (opaque user VA; never dereferenced
    //         by the kernel — handed back verbatim on dequeue)
    //   rax = 0 on success, (u64)-1 on bad handle / missing Write
    //         right / full or closed port.
    // ABI stable from this commit.
    SYS_IOCP_POST = 213,

    // Upload device-independent bitmap bits INTO a kernel GDI
    // surface. Backs gdi32!SetDIBits, !CreateBitmap (when the caller
    // supplies initial bits), !CreateDIBitmap, and the flush half of
    // !CreateDIBSection.
    //   rdi = HBITMAP (owner-checked; another process's handle fails)
    //   rsi = user pointer to the DIB pixel array
    //   rdx = width in pixels
    //   r10 = height; NEGATIVE means top-down, positive bottom-up
    //   r8  = bits per pixel (16 / 24 / 32 only) in low 16 bits, optionally
    //         OR'd with kDibFormatRgb565Flag (0x10000) when bpp == 16 to
    //         select BI_BITFIELDS R5-G6-B5 instead of BI_RGB X1-R5-G5-B5;
    //         unknown high bits or flag on non-16bpp fail closed
    //   r9  = size in bytes of the buffer at rsi, per the caller
    //   rax = rows transferred, 0 on refusal
    // Rows are DWORD-padded per the Win32 DIB convention. The r9
    // claim must cover the image the other arguments describe, or
    // nothing is read. Six register arguments, no struct — the i386
    // stub uses the same numbers through duet_syscall6.
    // ABI stable from this commit.
    SYS_GDI_SET_DIBITS = 214,

    // Download a kernel GDI surface back out as DIB bits. Same
    // argument shape as SYS_GDI_SET_DIBITS, with rsi as the
    // destination. Backs gdi32!GetDIBits.
    // ABI stable from this commit.
    SYS_GDI_GET_DIBITS = 215,

    // ===================================================================
    // Win32 Fiber + Fiber-Local Storage (FLS) family.
    //
    // Fibers are cooperative user-mode threads within a single OS thread.
    // Each fiber has its own stack, register context, and FLS slots.
    // SwitchToFiber saves/restores the full GP register set + RSP + RIP
    // via trap-frame manipulation in the syscall handler.
    // ===================================================================

    // SYS_FIBER_CONVERT — convert the calling thread into a fiber.
    //   rdi = fiber_data (arbitrary user pointer stored at TEB+0x20).
    //   rax = non-zero fiber address on success (the kernel-assigned
    //         fiber index + 1), 0 on failure (already a fiber, or
    //         fiber table full). Backs ConvertThreadToFiber /
    //         ConvertThreadToFiberEx.
    SYS_FIBER_CONVERT = 216,

    // SYS_FIBER_CREATE — create a new fiber with its own stack.
    //   rdi = start_address (user VA of the fiber entry function).
    //   rsi = fiber_data (arbitrary user pointer).
    //   rdx = stack_size (0 = default 64 KiB; otherwise rounded up
    //         to page size).
    //   rax = non-zero fiber address on success, 0 on failure (table
    //         full, bad start VA, OOM for stack). Backs CreateFiber /
    //         CreateFiberEx.
    SYS_FIBER_CREATE = 217,

    // SYS_FIBER_SWITCH — switch from the current fiber to a target.
    //   rdi = target fiber address (as returned by CONVERT or CREATE).
    //   The handler saves the current fiber's GP regs + RSP + RIP from
    //   the trap frame, loads the target fiber's saved context into the
    //   trap frame, updates TEB+0x20 (FiberData), and returns via iretq
    //   — execution resumes in the target fiber's context. Backs
    //   SwitchToFiber.
    SYS_FIBER_SWITCH = 218,

    // SYS_FIBER_DELETE — delete a fiber and free its stack, or revert
    // the calling thread from fiber back to a plain thread.
    //   rdi = fiber address (1..kFiberCap), OR kFiberRevertSentinel
    //         (~0ULL) to revert the active fiber back to a plain thread
    //         (backs ConvertFiberToThread without allocating a new
    //         syscall number; rdi=0 still returns u64(-1) so
    //         DeleteFiber(NULL) fails). Returns 0 on success, u64(-1) on
    //         bad address or non-fiber thread. Deleting the CURRENT fiber
    //         by address terminates the thread (same as ExitThread).
    //         Backs DeleteFiber / ConvertFiberToThread.
    SYS_FIBER_DELETE = 219,

    // SYS_FLS_ALLOC — allocate a Fiber-Local Storage slot.
    //   rdi = cleanup callback VA (0 = no callback). Returns the
    //         slot index (0..31) or u64(-1) if all slots are in use.
    //         FLS slots are per-process; VALUES are per-fiber.
    //         Backs FlsAlloc.
    SYS_FLS_ALLOC = 220,

    // SYS_FLS_FREE — free a previously allocated FLS slot.
    //   rdi = slot index. Returns 0 on success, u64(-1) on bad
    //         index / unallocated. Backs FlsFree.
    SYS_FLS_FREE = 221,

    // SYS_FLS_GET — read the calling fiber's FLS slot value.
    //   rdi = slot index. Returns the stored u64 value, or 0 for
    //         an unset / stale / invalid index. If the calling
    //         thread is not a fiber, falls back to per-thread
    //         storage (same as TLS). Backs FlsGetValue.
    SYS_FLS_GET = 222,

    // SYS_FLS_SET — write the calling fiber's FLS slot value.
    //   rdi = slot index, rsi = value. Returns 0 on success,
    //         u64(-1) on bad index. Backs FlsSetValue.
    SYS_FLS_SET = 223,

    // SYS_GDI_CREATE_CURSOR_RGBA — register or unregister a custom cursor.
    //   Create mode (rdi != 0):
    //     Register a custom cursor from an RGBA pixel buffer of arbitrary
    //     dimensions. The kernel samples the image down to its internal
    //     sprite size (12x20) and converts to the 3-level mask format.
    //     rdi = const u32* rgba_pixels (user pointer, w*h u32s, BGRA8888)
    //     rsi = u64 packed (width | height << 16)
    //     rdx = u64 packed (x_hot | y_hot << 8)
    //     Returns: custom cursor slot id (>= 256) on success, 0 on failure.
    //   Destroy mode (rdi == 0 && rsi == 0 && rdx != 0):
    //     Unregister a previously registered custom cursor slot owned by the
    //     calling process.
    //     rdx = custom cursor slot id (>= 256)
    //     Returns: 1 on success, 0 on failure.
    // ABI stable from this commit.
    SYS_GDI_CREATE_CURSOR_RGBA = 224,

    // SYS_GDI_CREATE_FONT — create a logical font from attributes.
    //   rdi = pointer to user-land struct:
    //         { u64 height, u64 weight, u64 italic, u64 charset,
    //           char face_name[32] }
    //   rax <- HFONT handle (kGdiTagFont | index), or 0 on failure.
    SYS_GDI_CREATE_FONT = 225,

    // SYS_GDI_GET_TEXT_METRICS — fill a TEXTMETRICA struct for the
    // DC's currently-selected font.
    //   rdi = HDC
    //   rsi = pointer to user-land TEXTMETRICA (57 bytes)
    //   rax <- 1 on success, 0 on failure.
    SYS_GDI_GET_TEXT_METRICS = 226,

    // SYS_SERVICE_ENDPOINT_OP — authenticated native ServiceEndpoint ingress.
    //   rdi = pointer to duet_service_endpoint_request_v1 followed by
    //         at most 4096 inline frame bytes
    //   rsi = exact request bytes
    //   rdx = pointer to duet_service_endpoint_result_v1 followed by
    //         caller-reserved inline receive storage
    //   r10 = bounded result capacity
    // The fixed control block contains no pointers. Identity and authority are
    // derived from CurrentProcess plus generation-bearing kernel objects. The
    // exact writable result pages are leased before any irreversible endpoint
    // transition and released on every syscall exit.
    SYS_SERVICE_ENDPOINT_OP = 227,

    // SYS_SERVICE_CONTROL — versioned native service lifecycle control.
    //   rdi = pointer to fixed duet_service_control_request_v1
    //   rsi = exact request size
    //   rdx = pointer to fixed duet_service_control_result_v1
    //   r10 = exact result capacity
    // The wire structures contain no pointers or capability masks. Operations
    // 1-2 derive the exact current service instance; operations 3-8 require
    // kCapServiceControl inside the mixed-policy ingress.
    SYS_SERVICE_CONTROL = 228,

    // SYS_GDI_SET_ROP2 — SetROP2. rdi = HDC, rsi = R2_* mode (1..16).
    // Sets the per-DC binary raster op consulted by the kernel draw
    // paths (PatBlt / filled rectangle / LineTo on memory DCs).
    SYS_GDI_SET_ROP2 = 229,

    // SYS_GAMEPAD_STATE — read-only snapshot of one HID gamepad slot.
    //   rdi = slot index (0..3, XInput's XUSER_MAX_COUNT slots)
    //   rsi = user pointer to a GamepadStateWire (44 bytes, see
    //         subsystems/win32/input_syscall.h)
    //   rdx = wire-struct size; must equal 44 exactly (versioning
    //         guard — a future v2 wire bumps the size)
    // The kernel copies packet number, XINPUT_GAMEPAD-shaped pad
    // state, XINPUT_CAPABILITIES-shaped capabilities, a per-slot
    // connected flag, and the connected-slot bitmask from the HID
    // gamepad driver (kernel/drivers/input/hid_gamepad.h) into the
    // caller's buffer. A disconnected slot is NOT an error — the
    // wire struct comes back with connected = 0 and zeroed pad
    // state so xinput1_4.dll can return ERROR_DEVICE_NOT_CONNECTED.
    // The guest supplies only a slot index; it never hands the
    // kernel raw HID report data.
    //   rax = 0 on success, u64(-1) on bad slot / size / copy fault.
    // Gated on kCapInput (cap_table.def) like the sibling
    // SYS_WIN_GET_KEYSTATE / SYS_WIN_GET_MOUSE_DELTA input reads.
    SYS_GAMEPAD_STATE = 230,

    // SYS_STDIN_PEEK — non-blocking probe of the calling process's
    // stdin ring. Backs kernel32's GetNumberOfConsoleInputEvents /
    // PeekConsoleInput / FlushConsoleInputBuffer, which must see
    // bytes still parked in the kernel ring without consuming them.
    //   rdi = user pointer to a destination byte buffer, or 0 for
    //         the count-only form.
    //   rsi = capacity in bytes (0 = count-only).
    //   rax = total bytes currently buffered (0 when empty), or
    //         (u64)-1 on a bad user pointer. When rdi/rsi are
    //         non-zero, up to min(rsi, available) bytes are copied
    //         WITHOUT advancing the ring tail — a subsequent
    //         SYS_STDIN_READ returns the same bytes.
    // Never blocks. Claims stdin focus like SYS_STDIN_READ so a
    // poll-before-read consumer starts receiving keyboard bytes.
    SYS_STDIN_PEEK = 231,

    // SYS_FILE_TRUNCATE — resize an open writable Win32 file handle.
    // Backs kernel32 SetEndOfFile (rsi = -1, truncating/extending to
    // the handle's current cursor) and UCRT _chsize/_chsize_s
    // (rsi >= 0, setting explicit byte size).
    //   rdi = Win32 file handle
    //   rsi = target size in bytes, or (u64)-1 to use current cursor
    //   rax = 0 on success, (u64)-1 on bad handle / read-only backing /
    //         I/O error.
    // Gated on kCapFsWrite (cap_table.def) or a path grant that covers the target.
    SYS_FILE_TRUNCATE = 232,

    // SYS_DLL_LIFECYCLE — kernel state machine supporting ring-3
    // LoadLibrary / FreeLibrary / GetModuleHandleEx / DisableThreadLibraryCalls.
    // Multiplexes `DllLifecycleOp` (`rdi`) across pending-attach batch setup/
    // commit/rollback, TLS callback lookup, refcount/pin ops, and dependency-
    // ordered FreeLibrary teardown without holding kernel locks across ring-3
    // DllMain execution.
    //   rdi = DllLifecycleOp
    //   rsi, rdx, r10 = operation-specific scalars / user pointers
    //   rax = non-zero / count on success, 0 on error or miss
    SYS_DLL_LIFECYCLE = 233,

    // SYS_GAMEPAD_RUMBLE — drive the rumble motors of one HID gamepad.
    //   rdi = slot index (0 to 3);
    //   rsi = left strong motor speed (0 to 65535);
    //   rdx = right weak motor speed (0 to 65535).
    // The kernel records the commanded speeds, encodes the slot's
    // output report (HID Output report from the descriptor, else the
    // generic XInput-style 8-byte report) and writes it through the
    // transport the USB layer bound to the slot — xHCI Interrupt-OUT
    // when the interface has an OUT endpoint, HID SET_REPORT on EP0
    // otherwise. The write runs in process context with no spinlock
    // held. Redundant repeats of the last accepted speeds are not
    // re-sent.
    // Returns 0 on success, u64(-1) on bad/disconnected slot, bad speed, or error.
    // Gated on kCapInput (cap_table.def) like SYS_GAMEPAD_STATE; the
    // handler re-checks the capability as a belt-and-braces layer.
    SYS_GAMEPAD_RUMBLE = 234,

    // SYS_AUDIO_READ — read captured interleaved S16LE-stereo PCM frames
    // from the in-kernel HDA capture ring.
    //   rdi = i16* user destination buffer
    //   rsi = u64 byte capacity of destination buffer
    // Returns frames copied, or 0 if capture inactive / empty / fault.
    SYS_AUDIO_READ = 235,

    // SYS_WIN_CONTROLS_DISPATCH — dispatch a multiplexed Win32 controls,
    // menu, dialog, or flat scrollbar call into ControlsDispatchRegistry.
    //   rdi = u64 op (WinControlsOp opcode 1..22)
    //   rsi = WinControlsRequest* user request pointer
    //   rdx = u64 request byte size (must equal sizeof(WinControlsRequest))
    // Returns 0 on success, or a negative errno on failure.
    SYS_WIN_CONTROLS_DISPATCH = 236,

    // SYS_D2D_CALL — execute a bounded Direct2D / DirectWrite graphics
    // operation (target lifecycle, batched draw list, pixel readback, text
    // measurement or hit-test).
    //   rdi = u64 op (D2dSyscallOp 1..6)
    //   rsi = void* user request pointer
    //   rdx = u64 request byte size (must match op request struct size)
    // Returns 0 on success, or a negative kD2dSyscallErr* code on failure.
    SYS_D2D_CALL = 237,

    // SYS_CHECKPOINT_OP — save, restore, list, verify, or remove process
    // checkpoint snapshots backed by the kernel CheckpointSessionRegistry.
    //   rdi = u64 op (CheckpointOp)
    //   rsi = CheckpointOpRequest* user request pointer
    //   rdx = u64 request byte size (must equal sizeof(CheckpointOpRequest))
    // Returns 0 on success, or a negative errno on failure.
    SYS_CHECKPOINT_OP = 238,

    // SYS_LIVEPATCH_OP — verify, stage, commit, revert, or query signed
    // kernel livepatch bundles (requires kCapDiag and kCapServiceControl).
    //   rdi = u64 op (LivepatchOp)
    //   rsi = LivepatchOpRequest* user request pointer
    //   rdx = u64 request byte size (must equal sizeof(LivepatchOpRequest))
    // Returns 0 on success, or a negative errno on failure.
    SYS_LIVEPATCH_OP = 239,

    // SYS_WIN32_EXT_OP - versioned, register-multiplexed Win32
    // compatibility ops (subsystems/win32/compat_ext_syscall.h).
    //   rdi = u64 op (kWin32Ext*: 1 FileSeek64, 2 FileGetTimes,
    //         3 FileSetTimes, 4 WinOwner, 5 WinGetText,
    //         6 ThreadTimerSet, 7 ThreadTimerKill, 8 KbdLayout,
    //         9 ThreadAlive, 10 SignalAndWait)
    //   rsi / rdx / r10 = op-specific (see the header)
    // Returns an op-specific value; u64(-1) (or 0 where the op says
    // so) on a bad argument, faulting user pointer or denied cap.
    // Usable from PE32: every 64-bit quantity travels through memory.
    SYS_WIN32_EXT_OP = 240,

    // SYS_GDI_EXT - register-multiplexed window GDI display-list ops
    // (subsystems/win32/gdi_ext_abi.h).
    //   rdi = u64 op (kGdiExtOp*: 1 SetClip, 2 FillShape, 3 Stroke,
    //         4 BlitRop, 5 Text, 6 GetPixel)
    //   rsi = HWND (memory-DC handles are rejected)
    //   rdx = user pointer to the op's GdiExt* argument block
    //   r10 = byte size of that block (must equal sizeof the struct)
    // Returns 1 on success and 0 on failure; GetPixel returns the
    // COLORREF or 0xFFFFFFFF. Usable from PE32: every pointer in an
    // argument block is a u64 field.
    SYS_GDI_EXT = 241,

    // SYS_FILE_READ_AT - positional ReadFile (OVERLAPPED.Offset).
    //   rdi = opaque Win32 file handle (as SYS_FILE_READ)
    //   rsi = user destination buffer
    //   rdx = byte count cap (at most 4096 per call)
    //   r10 = file offset bits 0..31, r8 = file offset bits 32..63
    //         (both registers' upper halves must be zero, so a PE32
    //         caller can pass the full 64-bit offset)
    // Returns the bytes copied (0 at or past EOF) or u64(-1). Reads at
    // the offset without using or moving the handle cursor; pipes fail.
    SYS_FILE_READ_AT = 242,

    // SYS_FILE_WRITE_AT - positional WriteFile (OVERLAPPED.Offset).
    //   rdi / rsi / rdx / r10 / r8 as SYS_FILE_READ_AT (rsi = source)
    // Returns the bytes written or u64(-1). The offset may equal but not
    // exceed the current file size (no holes); the write may grow the
    // file. The handle cursor is neither used nor moved; pipes fail.
    // Requires kCapFsWrite (cap_table.def) or a path grant that covers the
    // target, like SYS_FILE_WRITE.
    SYS_FILE_WRITE_AT = 243,

    // SYS_PTY_IOCTL - terminal control on a pseudo-terminal handle.
    //   rdi = opaque file handle from SYS_FILE_OPEN("/dev/ptmx") (master)
    //         or SYS_FILE_OPEN("/dev/pts/<N>") (slave), or one inherited
    //         as stdio through SYS_PROCESS_SPAWN_EX
    //   rsi = request (low 32 bits): TIOCGPTN 0x80045430, TIOCSPTLCK
    //         0x40045431, TIOCGWINSZ 0x5413, TIOCSWINSZ 0x5414, TCGETS
    //         0x5401, TCSETS 0x5402, TCSETSW 0x5403, TCSETSF 0x5404,
    //         FIONREAD 0x541B, and the DuetOS readiness query
    //         kIoctlDuetPtyPoll 0x80044450 (u32 mask: 0x1 readable,
    //         0x4 writable, 0x8 error, 0x10 hangup)
    //   rdx = user pointer to the request's argument
    //   r10 = byte size of the argument; must equal the request's size
    //         (u32 = 4, winsize = 8, PtyTermios = 20)
    // Returns 0, or a negative errno: -EBADF (dead handle), -ENOTTY (not
    // a pseudo-terminal, or the request does not apply to this end),
    // -EINVAL (bad size or value), -EFAULT (bad user pointer).
    // Reads and writes on these handles never block: SYS_FILE_READ
    // returns u64(-1) when nothing is readable and SYS_FILE_WRITE returns
    // 0 when the peer ring is full; callers wait with kIoctlDuetPtyPoll.
    SYS_PTY_IOCTL = 244,

    // SYS_FILE_SET_MODE - masked permission-bit update (Win32 SetFileAttributes
    // FILE_ATTRIBUTE_READONLY).
    //   rdi = user path (NUL-terminated, as SYS_FILE_MKDIR), rsi = path length
    //         excluding the NUL (1..255)
    //   rdx = clear_bits, r10 = set_bits: the stored mode becomes
    //         (mode & ~clear_bits) | set_bits. Only 0777 may be named; setuid /
    //         setgid / sticky bits, or a bit in both masks, are refused.
    // Only DuetFS stores a mode; every other backend fails with
    // STATUS_NOT_SUPPORTED. The new mode is metadata only: authority stays
    // capability-based, so a read-only mode does not make a later write fail.
    // Requires kCapFsWrite (cap_table.def). Returns an NT status:
    // STATUS_SUCCESS (0), STATUS_INVALID_PARAMETER (0xC000000D),
    // STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034), STATUS_NOT_SUPPORTED
    // (0xC00000BB), STATUS_ACCESS_DENIED (0xC0000022; read-only volume or a
    // canary / persistence wall), STATUS_UNSUCCESSFUL (0xC0000001).
    SYS_FILE_SET_MODE = 245,

    // SYS_WIN32_DPI_AWARENESS - per-process Win32 DPI awareness, the one
    // kernel-held source of truth user32 (IsProcessDPIAware,
    // SetProcessDPIAware, SetProcessDpiAwarenessContext) and shcore
    // (Get/SetProcessDpiAwareness) share.
    //   rdi = op (low 32 bits): 0 GET, 1 SET
    //   rsi = value for SET (low 32 bits): 0 unaware, 1 system,
    //         2 per-monitor, 3 per-monitor V2
    // Returns the state byte (value | 0x80 once locked by the manifest or the
    // first SET), or -1 (invalid op / value) / -2 (already set). Unprivileged:
    // it touches only the caller's own Process::win32_dpi_state
    // (subsystems/win32/dpi_syscall.cpp, policy dpi_awareness_policy.h).
    SYS_WIN32_DPI_AWARENESS = 246,

    // SYS_WIN_SEND_MSG - synchronous cross-thread Win32 SendMessage broker
    // backed by GuiSendService / GuiSendBroker (userland/libs/common/duet_gui_send.h).
    //   rdi = op (1=BEGIN, 2=WAIT_OR_PUMP, 3=REPLY, 4=CANCEL, 5=PUMP_INBOUND)
    //   rsi = user pointer to 64-byte DuetGuiSendPacket
    //   rdx = byte length, must equal sizeof(DuetGuiSendPacket) (64)
    // Returns non-negative DUET_GUI_SEND_STATUS_* (mirrored in packet.status)
    // or a negative errno (-EINVAL, -EFAULT, -EINTR). Same-process HWND
    // ownership and kernel-private cookie ownership are enforced in
    // subsystems/win32/window_syscall.cpp::DoWinSendMsg.
    SYS_WIN_SEND_MSG = 247,
};

// Vulkan syscall op-codes. Used as the `rdi` value to SYS_VK_CALL
// to select which Vulkan ICD entry the syscall should forward to.
// Numbers are part of the ABI: once published, never change.
enum VkOp : u64
{
    // Lifecycle
    kVkOpCreateInstance = 0,  // rdx = VkInstance* out_handle (kernel returns 0/non-zero)
    kVkOpDestroyInstance = 1, // rdx = VkInstance handle
    kVkOpEnumeratePhysicalDevices =
        2,                   // rdx = instance, r10 = u32* count, r8 = VkPhysicalDevice* out (or 0 to query count)
    kVkOpCreateDevice = 3,   // rdx = phys, r10 = VkDevice* out
    kVkOpDestroyDevice = 4,  // rdx = device handle
    kVkOpGetDeviceQueue = 5, // rdx = device, r10 = VkQueue* out
    kVkOpDeviceWaitIdle = 6, // rdx = device
    kVkOpQueueWaitIdle = 7,  // rdx = queue
    // Properties
    kVkOpGetInstanceVersion = 8, // rdx = u32* version_out; returns 0/non-zero
    // Diagnostic
    kVkOpGetStatsCounter = 9, // rdx = counter id (see VkStatsCounter), returns the counter value
    // End-to-end clear: routes a userland "clear the framebuffer"
    // call through the Vulkan ICD's FramebufferFillRect path. Lets
    // d3d11's ClearRenderTargetView (and any other v0 caller) drive
    // a Vulkan clear without building the full
    // Instance->Device->CmdBuf->Submit ladder by hand. rdx = packed
    // 0xAARRGGBB color word.
    kVkOpClearFramebufferRgba = 10,
    // WSI ops — minimal "open a surface, present pixels" set so a
    // userland Vulkan PE can drive the compositor without
    // building a full swapchain ladder.
    kVkOpCreateSurfaceDuet = 11, // rdx = instance, r10 = VkSurfaceKHR* out
    kVkOpDestroySurface = 12,    // rdx = instance, r10 = surface
    kVkOpPresent = 13,           // rdx = packed argb (currently ignored); flushes the framebuffer
    // Memory / buffer / shader-module ops. Copy-based marshalling
    // (the kernel takes its own copy of any caller-supplied
    // payload) keeps the syscall ABI flat — no shared-memory
    // mapping needed.
    kVkOpCreateShaderModule = 14,  // rdx = device, r10 = const u32* code, r8 = u64 code_size_bytes;
                                   // rax = VkShaderModule handle on success, 0 on failure.
    kVkOpAllocateMemory = 15,      // rdx = device, r10 = u64 size; rax = VkDeviceMemory handle.
    kVkOpFreeMemory = 16,          // rdx = device, r10 = memory; rax = 1 on success.
    kVkOpCreateBuffer = 17,        // rdx = device, r10 = u64 size; rax = VkBuffer handle.
    kVkOpDestroyShaderModule = 18, // rdx = device, r10 = shader_module
    kVkOpDestroyBuffer = 19,       // rdx = device, r10 = buffer
    // Bind / map / image-create — the next layer after
    // create-memory/buffer for a PE that wants to upload texture
    // data or vertex data through the ICD.
    kVkOpBindBufferMemory = 20, // rdx=device, r10=buffer, r8=memory, r9=offset; rax=1 on success.
    kVkOpMapMemory = 21,        // rdx = device, r10 = memory; rax = user pointer (kernel space-shared) or 0.
                                // Since v0 has no per-process VM, the returned pointer is directly
                                // dereferenceable by userland — the same address the kernel handed back
                                // from vkMapMemory.
    kVkOpUnmapMemory = 22,      // rdx = device, r10 = memory
    kVkOpCreateImage = 23,      // rdx = device, r10 = u32 width, r8 = u32 height, r9 = u32 flags;
                                // rax = VkImage handle. Format is hardcoded BGRA8 for v0.
    kVkOpDestroyImage = 24,     // rdx = device, r10 = image
    kVkOpBindImageMemory = 25,  // rdx = device, r10 = image, r8 = memory, r9 = offset
    // Command buffer recording + submit. A userland PE that owns
    // its own cmd buffer ladder + records draws can drive the
    // full Vulkan path; the earlier DuetOS_Vk_ClearFramebufferRgba
    // shortcut remains for the simple cases.
    kVkOpCreateCommandPool = 26,     // rdx=device; rax = VkCommandPool
    kVkOpDestroyCommandPool = 27,    // rdx=device, r10=pool
    kVkOpAllocateCommandBuffer = 28, // rdx=device, r10=pool; rax = VkCommandBuffer
    kVkOpBeginCommandBuffer = 29,    // rdx=cb; rax = 1
    kVkOpEndCommandBuffer = 30,      // rdx=cb -> 1 ok, 0 failed, 2 a command was refused for lack of memory
    kVkOpCmdClearColorImage = 31,    // rdx=cb, r10=image, r8=packed argb
    kVkOpQueueSubmit = 32,           // rdx=queue, r10=cb
    // Pipeline + render pass + draw — the rest of the v0 graphics
    // ladder. Together with the cmd-buffer ops above, a Vulkan PE
    // can build a complete graphics pipeline, bind a shader,
    // record a draw, and submit it.
    kVkOpCreatePipelineLayout = 33,   // rdx=device; rax = VkPipelineLayout
    kVkOpDestroyPipelineLayout = 34,  // rdx=device, r10=layout
    kVkOpCreateRenderPass = 35,       // rdx=device; rax = VkRenderPass (single-attachment v0)
    kVkOpDestroyRenderPass = 36,      // rdx=device, r10=render_pass
    kVkOpCreateGraphicsPipeline = 37, // rdx=device, r10=layout, r8=vs, r9=fs; rax = VkPipeline
    kVkOpCreateComputePipeline = 38,  // rdx=device, r10=layout, r8=cs; rax = VkPipeline
    kVkOpDestroyPipeline = 39,        // rdx=device, r10=pipeline
    kVkOpCmdBindPipeline = 40,        // rdx=cb, r10=pipeline
    kVkOpCmdDraw = 41,                // rdx=cb, r10=(vertex_count<<32)|first_vertex
    kVkOpCmdDispatch = 42,            // rdx=cb, r10=group_x, r8=group_y, r9=group_z
    // Record-side bind ops + descriptor update.
    kVkOpCmdBindVertexBuffer = 43, // rdx=cb, r10=binding, r8=buffer, r9=offset
    kVkOpCmdBindIndexBuffer = 44,  // rdx=cb, r10=buffer, r8=offset, r9=index_type
    kVkOpUpdateDescriptorSet = 45, // rdx=set, r10=binding, r8=type, r9=resource_handle
    // Descriptor pool + set create/alloc.
    kVkOpCreateDescriptorSetLayout = 46,  // rdx=device; rax = VkDescriptorSetLayout
    kVkOpDestroyDescriptorSetLayout = 47, // rdx=device, r10=layout
    kVkOpCreateDescriptorPool = 48,       // rdx=device, r10=max_sets; rax = VkDescriptorPool
    kVkOpDestroyDescriptorPool = 49,      // rdx=device, r10=pool
    kVkOpAllocateDescriptorSet = 50,      // rdx=device, r10=pool, r8=layout; rax = VkDescriptorSet
    kVkOpCmdBindDescriptorSet = 51,       // rdx=cb, r10=layout, r8=first_set, r9=set
    // Release the command-buffer slot a kVkOpAllocateCommandBuffer
    // call took, for a caller that keeps its pool (e.g. the D3D11
    // Vulkan backend between frames). kVkOpDestroyCommandPool frees
    // the buffers that are left in the pool.
    kVkOpFreeCommandBuffer = 52, // rdx=device, r10=pool, r8=cb; rax = 1 on success
    // Physical-device property queries, sync primitives, views/framebuffers,
    // render-pass/draw/copy recording, and multi-cb fence submit.
    kVkOpGetPhysicalDeviceProperties = 53,       // rdx=phys, r10=user VkPhysicalDeviceProperties*; rax=1/0
    kVkOpGetPhysicalDeviceMemoryProperties = 54, // rdx=phys, r10=user VkPhysicalDeviceMemoryProperties*; rax=1/0
    kVkOpGetPhysicalDeviceQueueFamilyProperties =
        55,                       // rdx=phys, r10=count*, r8=out*; rax=VkResult+1 (0=err,1=ok,6=incomp)
    kVkOpCreateImageView = 56,    // rdx=dev, r10=image; rax=VkImageView
    kVkOpDestroyImageView = 57,   // rdx=dev, r10=view
    kVkOpCreateFramebuffer = 58,  // rdx=dev, r10=rp, r8=att, r9=(w<<32)|h; rax=VkFramebuffer
    kVkOpDestroyFramebuffer = 59, // rdx=dev, r10=fb
    kVkOpCreateFence = 60,        // rdx=dev, r10=signalled; rax=VkFence
    kVkOpDestroyFence = 61,       // rdx=dev, r10=fence
    kVkOpWaitForFences =
        62, // rdx=dev, r10=count|any<<32, r8=fences*, r9=ns; rax=0..2, (elapsed_ns<<2)|3, or <0 err (vk_fence_wait.h)
    kVkOpResetFences = 63,                // rdx=dev, r10=fence; rax=1/0
    kVkOpGetFenceStatus = 64,             // rdx=dev, r10=fence; rax=VkResult (0=signalled, 1=unsignalled, <0 err)
    kVkOpCreateSemaphore = 65,            // rdx=dev; rax=VkSemaphore
    kVkOpDestroySemaphore = 66,           // rdx=dev, r10=semaphore
    kVkOpCreateSampler = 67,              // rdx=dev, r10=packed(addr_u|(addr_v<<8)|(mag_filter<<16)); rax=VkSampler
    kVkOpDestroySampler = 68,             // rdx=dev, r10=sampler
    kVkOpCmdBeginRenderPass = 69,         // rdx=cb, r10=user VkBeginRenderPassArgsDuet*; rax=1/0
    kVkOpCmdEndRenderPass = 70,           // rdx=cb; rax=1/0
    kVkOpCmdNextSubpass = 71,             // rdx=cb, r10=contents; rax=1/0
    kVkOpCmdDrawIndexed = 72,             // rdx=cb, r10=(cnt<<32)|first, r8=(u32(voff)<<32)|inst, r9=first_inst
    kVkOpCmdCopyBuffer = 73,              // rdx=cb, r10=user VkCopyBufferArgsDuet*; rax=1/0
    kVkOpCmdCopyBufferToImage = 74,       // rdx=cb, r10=user VkCopyBufferToImageArgsDuet* (48 bytes); rax=1/0
    kVkOpCmdPipelineBarrier = 75,         // rdx=cb, r10=src, r8=dst, r9=flags; rax=1/0
    kVkOpCmdSetViewportScissor = 76,      // rdx=cb, r10=1: scissor r8=(x<<32)|y, r9=(w<<32)|h; r10=0: r8=VkViewport*
    kVkOpResetCommandBuffer = 77,         // rdx=cb; rax=1/0
    kVkOpResetCommandPool = 78,           // rdx=dev, r10=pool, r8=flags; rax=1/0
    kVkOpQueueSubmitWithFence = 79,       // rdx=queue, r10=cb_count, r8=cbs*, r9=fence; rax=1/0, 2=device lost
    kVkOpCmdPushConstants = 80,           // rdx=cb, r10=layout, r8=(off<<32)|size, r9=values*; rax=1/0
    kVkOpSetPipelineState = 81,           // rdx=pipeline, r10=user VkPipelineStateDuet* (size first); rax=1/0
    kVkOpPresentClient = 82,              // rdx=HWND, r10=w, r8=h, r9=u32* pixels; rax=1/0
    kVkOpUpdateDescriptorSetSampled = 83, // rdx=set, r10=(type<<32)|binding, r8=handle, r9=sampler; rax=1/0
    kVkOpCmdDrawInstanced = 84,           // rdx=cb, r10=(vertex_count<<32)|first_vertex, r8=(instances<<32)|first
};

// Diagnostic counter IDs for kVkOpGetStatsCounter. Exposes the
// existing GraphicsStats fields without dragging the full struct
// across the syscall boundary. Numbers are ABI-stable.
enum VkStatsCounter : u64
{
    kVkStatsInstanceLive = 0,
    kVkStatsDeviceLive = 1,
    kVkStatsCommandBufferLive = 2,
    kVkStatsSpirvProgramsBuilt = 3,
    kVkStatsSpirvEntryPointExecutions = 4,
    kVkStatsShaderRasterDrawsPainted = 5,
    kVkStatsShaderRasterDrawsSkipped = 6,
    kVkStatsClearPixelsPainted = 7,
    kVkStatsTrianglesDrawn = 8,
    kVkStatsQueueSubmits = 9,
    // Pixels written by vkCmdClearColorImage replay against an
    // image-backed (host-visible, non-scanout) render target — the
    // path the D3D11→Vulkan back buffer uses. Distinct from
    // kVkStatsClearPixelsPainted, which counts scanout clears only.
    kVkStatsImageClearPixels = 10,
};

// Stable bit assignments for SYS_COMPAT_QUERY's return value.
// Mirrors the boolean fields on `CompatPolicy` in
// `kernel/loader/compat_shim.h`; the userland-side DLLs see this
// enum (via the syscall return), the kernel-side handler packs
// the boolean fields into these bits.
enum CompatPolicyBits : u64
{
    kCompatBitIgnoreDebugger = 1ULL << 0,
    kCompatBitIgnoreEtw = 1ULL << 1,
    kCompatBitFakeOkStackGuarantee = 1ULL << 2,
    kCompatBitApplied = 1ULL << 3,
};

// Inheritable stdio bundle for SYS_PROCESS_SPAWN_EX. Each entry
// is an opaque positive Win32 file handle in the caller's table with low tag
// 0x100 through 0x10F and non-zero generation in bits 12 through 30. Zero means "child
// inherits no handle for this stream" — child's GetStdHandle
// returns the legacy pseudo-handle. The kernel-side spawner
// resolves each non-zero handle in the parent, then materialises
// a matching child-side handle that points at the same backing
// pipe / file. Layout is part of the SYS_PROCESS_SPAWN_EX ABI.
struct ProcessSpawnStdio
{
    u64 stdin_handle;  // Win32 file handle (0 = no inheritance)
    u64 stdout_handle; // Win32 file handle (0 = no inheritance)
    u64 stderr_handle; // Win32 file handle (0 = no inheritance)
};
static_assert(sizeof(ProcessSpawnStdio) == 24, "SYS_PROCESS_SPAWN_EX ABI: stdio bundle is 24 bytes");

/// Cursor-shape values the PE side hands the kernel via
/// SYS_GDI_SET_CURSOR. Mirrors the kernel's internal
/// `duetos::drivers::video::CursorShape` enum but kept as a
/// freestanding type so the syscall ABI doesn't depend on a
/// kernel header. Stable from this commit forward.
enum GdiCursorShape : u32
{
    kGdiCursorArrow = 0,
    kGdiCursorIBeam = 1,
    kGdiCursorHand = 2,
    kGdiCursorWait = 3,
    kGdiCursorResizeNS = 4,
    kGdiCursorResizeEW = 5,
    kGdiCursorResizeNESW = 6,
    kGdiCursorResizeNWSE = 7,
};

// Cross-language record returned by SYS_DIR_NEXT. 96 bytes, exact
// layout reproduced verbatim by the kernel32.c FindFirstFile /
// FindNextFile thunks before they marshal into WIN32_FIND_DATAW.
// Stable on disk: the size + field order is part of the SYS_DIR_NEXT
// ABI.
struct Win32DirEntryReport
{
    char name[64];  // 8.3 / LFN entry name, NUL-terminated
    u32 attributes; // FAT-style attribute byte zero-extended
    u32 _pad;
    u64 size_bytes; // 0 for directories
    u8 _reserved[16];
};

inline constexpr u64 kSockOpCreate = 1;
inline constexpr u64 kSockOpBind = 2;
inline constexpr u64 kSockOpConnect = 3;
inline constexpr u64 kSockOpListen = 4;
inline constexpr u64 kSockOpAccept = 5;
inline constexpr u64 kSockOpSendto = 6;
inline constexpr u64 kSockOpRecvfrom = 7;
inline constexpr u64 kSockOpShutdown = 8;
inline constexpr u64 kSockOpClose = 9;
inline constexpr u64 kSockOpGetSock = 10;
inline constexpr u64 kSockOpGetPeer = 11;
// kSockOpResolveA: blocking A-record lookup. rsi = user const char*
// hostname (NUL-terminated, ≤256 bytes). rdx = user u32* out_be_ipv4.
// Returns 0 on success (out_be_ipv4 written in network byte order),
// -ENOENT (-2) when the name has no address, -ETIMEDOUT (-110) without an
// answer, -EAGAIN (-11) when too many lookups were running all the time or
// the resolver failed, -EINVAL (-22) when the lookup could not be sent,
// -ENETDOWN (-100) without a configured resolver. Routes to NetDnsResolveA against
// the active interface's DHCP- or static-supplied resolver and waits 3 s at
// most for its answer. With DoH or DoQ on, the encrypted exchange comes first
// and its time on top: up to 5 s for its turn, then the exchange itself.
inline constexpr u64 kSockOpResolveA = 12;
// kSockOpGetLease: snapshot the current active IPv4 configuration into the caller-
// supplied SocketLeaseInfo buffer. rsi = user SocketLeaseInfo* out.
// rdx = user-supplied buffer size (must be >= sizeof(SocketLeaseInfo);
// short buffers fail with -ERANGE = -34).
//
// SocketLeaseInfo layout (40 bytes):
//   +0  u32 valid          1 if DHCP/static/driver IPv4 is active; 0 = not yet
//   +4  u32 ip_be          IPv4 in network byte order (0 if !valid)
//   +8  u32 netmask_be     subnet mask, network byte order (0 if unavailable)
//   +12 u32 gateway_be     default gateway, network byte order
//   +16 u32 dns_be         primary DNS, network byte order
//   +20 u32 lease_seconds  remaining lease seconds (0 = unknown / no decay)
//   +24 u8  mac[6]         hardware MAC of the bound interface
//   +30 u8  iface_index    NIC index in the kernel's iface table
//   +31 u8  config_source  0=None, 1=Driver, 2=Dhcp, 3=Static
//   +32 u8  reserved[8]    zeroed by the kernel
inline constexpr u64 kSockOpGetLease = 13;
// kSockOpPollEvents: non-blocking readiness probe for the Winsock
// async surface. rsi = u32 sock idx. Returns an FD_* bitmask in
// rax (see `net::SocketPollEvents`), 0 for dead idx. Drives the
// producer side of `WSAEnumNetworkEvents` /
// `WSAWaitForMultipleEvents`: every Enum / Wait call probes here
// and ORs the result into the per-binding pending mask.
inline constexpr u64 kSockOpPollEvents = 14;
// kSockOpSetOpt / kSockOpGetOpt: Winsock socket options. rsi = sock idx, rdx = level, r10 = option name (Winsock
// numbering: SOL_SOCKET 0xFFFF, IPPROTO_TCP 6), r8 = i32 value (SetOpt only). Mapped options: SO_KEEPALIVE (0x0008),
// SO_REUSEADDR (0x0004), SO_SNDTIMEO (0x1005) and SO_RCVTIMEO (0x1006) at SOL_SOCKET and TCP_NODELAY (0x0001) at
// IPPROTO_TCP. SetOpt returns 0; GetOpt returns 0 or 1, or the timeout in milliseconds (0 = none). A timeout is a
// DWORD: 0 and 0xFFFFFFFF mean none, and GetOpt reports at most 0xFFFFF000. Unmapped options return 0 (accepted and
// ignored). Ops 15-18 are the sock_iocp ops, so these take 19 and 20.
inline constexpr u64 kSockOpSetOpt = 19;
inline constexpr u64 kSockOpGetOpt = 20;
// kSockOpAcceptFlags: accept with explicit flags in r8 (keeps kSockOpAccept's
// 3-arg contract intact for 32-bit ws2op3 callers that leave r8/edi untouched).
// rsi = listener sock idx, rdx = user sockaddr*, r10 = user addrlen ptr,
// r8 = flags (kSockAcceptNonblock = 0x1; unknown bits -> -EINVAL). Returns
// accepted sock idx >= 0, -EAGAIN (-11) when non-blocking with no queued peer,
// -EBADF for foreign/dead listener, or -EINVAL on listener/flag error.
inline constexpr u64 kSockOpAcceptFlags = 21;
inline constexpr u64 kSockAcceptNonblock = 0x1;

// Win32 CONTEXT — first 0x100 bytes (integer + control + the
// segment / rflags slot). Field order and offsets match the
// Microsoft x64 CONTEXT layout exactly so a PE that ships its
// own winnt.h can pass a pointer through unchanged. Anything
// beyond Rip (XMM0..XMM15, the AVX vector regs, debug-control
// MSRs) is unimplemented in v0 — NtGetContextThread leaves
// those bytes untouched on the caller side; NtSetContextThread
// ignores them.
//
// Stable on the kernel side; the userland-side ntdll thunks
// re-cast to / from `CONTEXT` for the caller's API contract.
struct alignas(16) Win32Context
{
    u64 P1Home;       // +0x000
    u64 P2Home;       // +0x008
    u64 P3Home;       // +0x010
    u64 P4Home;       // +0x018
    u64 P5Home;       // +0x020
    u64 P6Home;       // +0x028
    u32 ContextFlags; // +0x030
    u32 MxCsr;        // +0x034
    u16 SegCs;        // +0x038
    u16 SegDs;        // +0x03A
    u16 SegEs;        // +0x03C
    u16 SegFs;        // +0x03E
    u16 SegGs;        // +0x040
    u16 SegSs;        // +0x042
    u32 EFlags;       // +0x044
    u64 Dr0;          // +0x048
    u64 Dr1;          // +0x050
    u64 Dr2;          // +0x058
    u64 Dr3;          // +0x060
    u64 Dr6;          // +0x068
    u64 Dr7;          // +0x070
    u64 Rax;          // +0x078
    u64 Rcx;          // +0x080
    u64 Rdx;          // +0x088
    u64 Rbx;          // +0x090
    u64 Rsp;          // +0x098
    u64 Rbp;          // +0x0A0
    u64 Rsi;          // +0x0A8
    u64 Rdi;          // +0x0B0
    u64 R8;           // +0x0B8
    u64 R9;           // +0x0C0
    u64 R10;          // +0x0C8
    u64 R11;          // +0x0D0
    u64 R12;          // +0x0D8
    u64 R13;          // +0x0E0
    u64 R14;          // +0x0E8
    u64 R15;          // +0x0F0
    u64 Rip;          // +0x0F8
};
static_assert(sizeof(Win32Context) == 0x100, "Win32Context first-0x100 layout must match Microsoft x64 CONTEXT");
static_assert(__builtin_offsetof(Win32Context, ContextFlags) == 0x030, "ContextFlags offset");
static_assert(__builtin_offsetof(Win32Context, Rax) == 0x078, "Rax offset");
static_assert(__builtin_offsetof(Win32Context, Rip) == 0x0F8, "Rip offset");

// ContextFlags bits — Microsoft contract.
constexpr u32 kContextX86_64 = 0x00100000;
constexpr u32 kContextControl = kContextX86_64 | 0x00000001;
constexpr u32 kContextInteger = kContextX86_64 | 0x00000002;
constexpr u32 kContextSegments = kContextX86_64 | 0x00000004;
constexpr u32 kContextFloatingPoint = kContextX86_64 | 0x00000008;
constexpr u32 kContextDebugRegisters = kContextX86_64 | 0x00000010;
constexpr u32 kContextFull = kContextControl | kContextInteger | kContextSegments;

/// Cap on the byte count a single SYS_PROCESS_VM_READ /
/// SYS_PROCESS_VM_WRITE may move. 16 KiB is plenty for the v0
/// caller surface (debugger reads of PEB / PROCESS_BASIC_INFORMATION
/// / TEB / thread context, malware probes scanning for sentinel
/// patterns) and bounds the kernel's per-call work. The kernel rejects
/// larger direct requests; ntdll splits its public NT calls into chunks.
inline constexpr u64 kSyscallProcessVmMax = 16384;

/// Install the DPL=3 IDT gate for vector 0x80. Must run after IdtInit
/// (the IDT must already be loaded) and before any ring-3 entry.
/// Upper bound on path-argument length for SYS_STAT / SYS_FILE_OPEN
/// / SYS_READ etc. Bounds the on-kernel-stack bounce buffer the
/// copy-in path uses so there's no unbounded user-controlled copy.
inline constexpr u64 kSyscallPathMax = 256;

/// Upper bound on the NUL-terminated string SYS_DEBUG_PRINT will
/// scan/emit. Matches kSyscallWriteMax so the kernel-stack bounce
/// buffer reuses the same ceiling.
inline constexpr u64 kSyscallDebugPrintMax = 256;

/// Cap on the number of handles a single SYS_WAIT_MULTI call may
/// pass. Matches the Win32 MAXIMUM_WAIT_OBJECTS (64). Bounds the
/// kernel-stack bounce array the syscall uses.
inline constexpr u64 kSyscallWaitMultiMax = 64;

/// Bounded copy-in length for window titles (SYS_WIN_CREATE) and
/// MessageBox captions (SYS_WIN_MSGBOX). Keeps the on-kernel-stack
/// bounce buffer tiny. Titles longer than this are silently
/// truncated — Win32 already allows arbitrary UI truncation.
inline constexpr u64 kWinTitleMax = 64;

/// Bounded copy-in length for MessageBox body text. 256 bytes is a
/// comfortable single-line budget and keeps the serial record
/// human-readable.
inline constexpr u64 kWinMsgBoxTextMax = 256;

struct Process;

/// True iff `start_va` is denied by `proc`'s active GuardCF target table.
/// Cross-process thread/APC entry setters must pass the TARGET process so a
/// non-CFG caller cannot bypass a CFG-enforcing target (gm:s44:01, gm:s44:02).
bool ThreadStartCfgDenied(const Process* proc, u64 start_va);

void SyscallInit();

/// Called from arch::TrapDispatch when frame->vector == 0x80. Examines
/// the trap frame's rax (syscall number) and dispatches. Returning
/// writes frame->rax with the syscall's return value; SYS_exit never
/// returns.
void SyscallDispatch(arch::TrapFrame* frame);

} // namespace duetos::core
