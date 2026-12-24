/*
 * DuetOS — ABI translation unit: implementation.
 *
 * Companion to translate.h — see there for the public
 * translation entry points (Linux <-> DuetOS native, NT ->
 * DuetOS native).
 *
 * WHAT
 *   Bidirectional conversion between foreign-ABI syscall
 *   numbers / argument shapes / errno values and the DuetOS
 *   native equivalents. Used by:
 *     - the Linux subsystem (`syscall` instruction path) when
 *       a SYS_NT_INVOKE arrives from a Win32 PE that wants to
 *       reuse the Linux ABI (rare but supported);
 *     - the NT->Linux translator that lets ntdll Nt* calls
 *       fall through to a Linux SYS_* on the native side.
 *
 * HOW
 *   Translation tables are static arrays sorted by foreign
 *   syscall number. Argument-shape conversion (fd ordering,
 *   open() flags, mmap protection bits) is per-syscall hand
 *   code — too irregular to drive from a generic table.
 *
 *   Errno mapping: Linux errno is positive, NTSTATUS is a
 *   sign-bit-encoded 32-bit space, DuetOS native uses a
 *   `Result<T, ErrorCode>` enum class. This file owns the
 *   tables + helpers that map between them.
 */

#include "subsystems/translation/translate.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "arch/x86_64/timer.h"
#include "arch/x86_64/traps.h"
#include "crypto/wipe.h"
#include "log/klog.h"
#include "proc/process.h"
#include "util/random.h"
#include "syscall/syscall_names.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "sched/sched.h"
#include "subsystems/linux/linux_syscall_table_generated.h"
#include "subsystems/linux/syscall.h"
#include "subsystems/win32/apc_syscall.h"
#include "subsystems/win32/heap.h"
#include "subsystems/win32/nt_syscall_table_generated.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

namespace duetos::subsystems::translation
{

namespace
{

// NTSTATUS values we produce for the NT→Linux translator. Only
// the handful we actually need; Windows defines many more.
//   STATUS_SUCCESS              (0)          — fall-through success
//   STATUS_UNSUCCESSFUL         (0xC0000001) — catch-all failure
//   STATUS_NOT_IMPLEMENTED      (0xC0000002) — no translation
//   STATUS_INVALID_INFO_CLASS   (0xC0000003) — unsupported info class
//   STATUS_INFO_LENGTH_MISMATCH (0xC0000004) — wrong info buffer size
//   STATUS_INVALID_HANDLE       (0xC0000008) — bad handle
//   STATUS_INVALID_PARAMETER    (0xC000000D) — bad arg shape
//   STATUS_ACCESS_DENIED        (0xC0000022) — cap denied
constexpr i64 kStatusSuccess = 0;
constexpr i64 kStatusUserApc = 0x000000C0ll;
constexpr i64 kStatusAlerted = 0x00000101ll;
constexpr i64 kStatusUnsuccessful = static_cast<i64>(0xC0000001ll);
constexpr i64 kStatusNotImplemented = static_cast<i64>(0xC0000002ll);
constexpr i64 kStatusInvalidInfoClass = static_cast<i64>(0xC0000003ll);
constexpr i64 kStatusInfoLengthMismatch = static_cast<i64>(0xC0000004ll);
constexpr i64 kStatusInvalidHandle = static_cast<i64>(0xC0000008ll);
constexpr i64 kStatusInvalidParam = static_cast<i64>(0xC000000Dll);
constexpr i64 kStatusAccessDenied = static_cast<i64>(0xC0000022ll);

// Native hit counter. Bucketed on syscall_nr & 0x3FF (native
// dispatch is 0..30; one bucket per nr is plenty). Simple
// static table — no dynamic growth needed at this scale.
constinit HitTable g_native_hits = {};

// Translator overhead telemetry. Cheap RDTSC delta around each
// gap-fill call — answers "what does the translator cost?" with
// real numbers instead of guesses. TSC is monotonic on single-
// CPU x86_64; `__rdtsc()` is serialising-free which is exactly
// what we want for low-overhead sampling (we'd pay 30-ish cycles
// for the read itself, versus hundreds-to-thousands for the
// actual gap-fill work we're trying to measure).
struct OverheadTally
{
    u64 calls = 0;
    u64 cycles_total = 0;
    u64 cycles_max = 0;
};
constinit OverheadTally g_native_overhead = {};

// NT-translation telemetry. NT calls don't share the native
// bucket array because the number spaces overlap (NT 0x1D3 is
// a valid native nr too); a separate summary tally keeps the
// CI assertion unambiguous. `calls` counts handled translations
// only; misses are reported separately via the miss-log path.
constinit OverheadTally g_nt_overhead = {};
constinit u64 g_nt_miss_total = 0;

// Miss-log sampling state. Hot probe paths can call unknown numbers
// thousands of times; writing every miss to COM1 dominates runtime.
// Keep the first few misses fully visible, then sample at powers of
// two (1,2,3,4,8,16,...) so long runs still show progress.
struct MissSampleTable
{
    u32 seen[1024] = {};
    u32 suppressed[1024] = {};
    u64 emitted_total = 0;
    u64 suppressed_total = 0;
    u64 suppressed_reported = 0;
};
constinit MissSampleTable g_native_miss_sampling = {};

// System-default locale + UI language. Real Windows persists these
// to HKLM\SYSTEM\CurrentControlSet\Control\Nls\Language and reads
// them at boot. v0 keeps them in-memory only — `NtSetDefaultLocale`
// / `NtSetDefaultUILanguage` writes here, `NtQueryDefault*` reads
// from here. Initialised to en-US (0x0409) so a fresh boot matches
// the historical hard-coded behaviour. Plain `u32` / `u16` atomics
// are enough — the values are unrelated and writes are rare, so
// torn-read across the pair is not a concern.
constinit u32 g_default_lcid = 0x0409u;
constinit u16 g_default_langid = 0x0409u;

inline u64 ReadTsc()
{
    return ::duetos::arch::TscRead();
}

// SMP: every translator counter is bumped lock-free from whichever CPU
// takes the syscall, so each field is touched only through relaxed
// __atomic builtins — a plain `++` lost increments when two CPUs raced
// on the same slot. Relaxed ordering is enough: the counters order
// nothing else, and readers accept a slightly stale snapshot.
void BumpOverhead(OverheadTally& t, u64 delta)
{
    __atomic_fetch_add(&t.calls, 1ull, __ATOMIC_RELAXED);
    __atomic_fetch_add(&t.cycles_total, delta, __ATOMIC_RELAXED);
    u64 seen_max = __atomic_load_n(&t.cycles_max, __ATOMIC_RELAXED);
    while (delta > seen_max)
    {
        // A failed CAS reloads `seen_max`; stop once another CPU has
        // already published a max at least as large.
        if (__atomic_compare_exchange_n(&t.cycles_max, &seen_max, delta, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
            break;
    }
}

// Relaxed saturating increment for a u32 telemetry slot: pins at
// 0xFFFFFFFF instead of wrapping back to zero.
void SaturatingBump(u32& slot)
{
    u32 current = __atomic_load_n(&slot, __ATOMIC_RELAXED);
    while (current != 0xFFFFFFFFu)
    {
        if (__atomic_compare_exchange_n(&slot, &current, current + 1u, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
            break;
    }
}

// Snapshot of an OverheadTally for the dump paths. The three loads are
// independent, so the trio can be momentarily inconsistent under load
// (e.g. calls one ahead of cycles_total); each value is still exact.
OverheadTally SnapshotOverhead(const OverheadTally& t)
{
    OverheadTally out;
    out.calls = __atomic_load_n(&t.calls, __ATOMIC_RELAXED);
    out.cycles_total = __atomic_load_n(&t.cycles_total, __ATOMIC_RELAXED);
    out.cycles_max = __atomic_load_n(&t.cycles_max, __ATOMIC_RELAXED);
    return out;
}

void BumpHits(HitTable& t, u64 nr)
{
    SaturatingBump(t.buckets[nr & 0x3FF]);
}

bool ShouldLogMiss(MissSampleTable& t, u64 nr)
{
    constexpr u32 kFirstAlways = 3;
    const u64 idx = nr & 0x3FF;
    // The atomic add hands every racing caller a distinct `seen`, so
    // exactly one of them wins each sampled slot (1,2,3,4,8,16,...).
    const u32 seen = __atomic_add_fetch(&t.seen[idx], 1u, __ATOMIC_RELAXED);
    if (seen <= kFirstAlways || (seen & (seen - 1u)) == 0u)
    {
        __atomic_fetch_add(&t.emitted_total, 1ull, __ATOMIC_RELAXED);
        return true;
    }

    SaturatingBump(t.suppressed[idx]);
    __atomic_fetch_add(&t.suppressed_total, 1ull, __ATOMIC_RELAXED);
    return false;
}

// One-shot summary of misses we've suppressed (sampled out)
// since the last dump. Reports cumulative + delta so the
// telemetry consumer can both see history and watch the rate.
void DumpSuppressedMissSummary(const char* origin, MissSampleTable& t)
{
    const u64 cum = __atomic_load_n(&t.suppressed_total, __ATOMIC_RELAXED);
    // Advance the reported watermark only forwards: two concurrent
    // dumps that sampled `cum` in the opposite order must not move it
    // back (which would make the next delta underflow).
    u64 reported = __atomic_load_n(&t.suppressed_reported, __ATOMIC_RELAXED);
    while (cum > reported)
    {
        if (__atomic_compare_exchange_n(&t.suppressed_reported, &reported, cum, true, __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED))
            break;
    }
    const u64 delta = (cum > reported) ? (cum - reported) : 0;
    const u64 emitted = __atomic_load_n(&t.emitted_total, __ATOMIC_RELAXED);
    arch::SerialLineGuard guard;
    arch::SerialWrite("[translate-miss-suppressed] ");
    arch::SerialWrite(origin);
    arch::SerialWrite(" cumulative=");
    arch::SerialWriteHex(cum);
    arch::SerialWrite(" delta=");
    arch::SerialWriteHex(delta);
    arch::SerialWrite(" emitted=");
    arch::SerialWriteHex(emitted);
    arch::SerialWrite("\n");
}

// Log prefix so boot-log grep is easy.
void LogTranslation(const char* origin, u64 nr, const char* target)
{
    arch::SerialLineGuard guard;
    arch::SerialWrite("[translate] ");
    arch::SerialWrite(origin);
    arch::SerialWrite("/");
    arch::SerialWriteHex(nr);
    arch::SerialWrite(" -> ");
    arch::SerialWrite(target);
    arch::SerialWrite("\n");
}

// Linux syscall-number-to-name lookup now comes from
// `linux_syscall_table_generated.h` (374 entries covering the full
// x86_64 ABI: 0..334 + 424..462). The generator flags which numbers
// have a live Do* handler in syscall.cpp so the miss-path log line
// can distinguish "known, unimplemented" from "unknown number".

// Names for the experimental "extension" native syscalls synthesised
// in this TU (kNativeClockNs etc., 0x200..0x211). These numbers are
// not part of the SyscallNumber enum — they live as anonymous-enum
// constants further down — so they can't ride the shared
// kSyscallNames table; we keep them here next to the values they
// describe.
struct NativeExtName
{
    u64 nr;
    const char* name;
};
constexpr NativeExtName kNativeExtNames[] = {
    {0x200, "NativeClockNs"},
    {0x201, "NativeGetRandom"},
    {0x210, "NativeWin32Alloc"},
    {0x211, "NativeWin32Free"},
};

// Full per-call state (known/implemented/unknown) for the more
// informative miss-path log. Returns HandlerState::Unknown for
// numbers outside the generated table.
::duetos::subsystems::linux::HandlerState LinuxState(u64 nr)
{
    const auto* entry = ::duetos::subsystems::linux::LinuxSyscallLookup(nr);
    return (entry != nullptr) ? entry->state : ::duetos::subsystems::linux::HandlerState::Unknown;
}

const char* NativeName(u64 nr)
{
    if (const char* name = ::duetos::core::SyscallNumberName(nr); name != nullptr)
        return name;
    for (const auto& e : kNativeExtNames)
    {
        if (e.nr == nr)
            return e.name;
    }
    return nullptr;
}

// Miss log — rich single-line record so one `grep '[<origin>-miss]'`
// tells you the number, name (when known), caller RIP, and all six
// syscall-ABI arg registers. Arg interpretation varies per syscall,
// but having the raw values in the log is usually enough to figure
// out what the user program was trying to do (e.g. seeing rdi=0x3,
// rsi=<ptr>, rdx=0x200 on an `openat` miss tells you fd=3, some
// path pointer, flags=O_RDWR|O_CLOEXEC).
//
// Linux ABI: rax=nr, args in rdi, rsi, rdx, r10, r8, r9.
// Native ABI (int 0x80): rax=nr, args in rdi, rsi, rdx.
void LogMiss(const char* origin, arch::TrapFrame* f, const char* name)
{
    using ::duetos::subsystems::linux::HandlerState;
    const bool is_linux = (origin != nullptr && origin[0] == 'l' && origin[1] == 'i'); // "linux"
    const HandlerState st = is_linux ? LinuxState(f->rax) : HandlerState::Unknown;

    arch::SerialLineGuard guard;
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    SerialWrite("[");
    SerialWrite(origin);
    SerialWrite("-miss] nr=");
    SerialWriteHex(f->rax);
    SerialWrite(" name=\"");
    SerialWrite(name ? name : "<unknown>");
    SerialWrite("\"");
    // For Linux misses, append the handler state so it's obvious
    // from the log whether this was an unknown ABI number or a known-
    // but-unimplemented syscall.
    if (is_linux)
    {
        SerialWrite(" state=");
        switch (st)
        {
        case HandlerState::Implemented:
            SerialWrite("implemented");
            break;
        case HandlerState::Unimplemented:
            SerialWrite("unimplemented");
            break;
        case HandlerState::Unknown:
            SerialWrite("unknown-nr");
            break;
        default:
            SerialWrite("invalid-state");
            break;
        }
    }
    SerialWrite(" rip=");
    SerialWriteHex(f->rip);
    SerialWrite(" args=[");
    SerialWriteHex(f->rdi);
    SerialWrite(",");
    SerialWriteHex(f->rsi);
    SerialWrite(",");
    SerialWriteHex(f->rdx);
    SerialWrite(",");
    SerialWriteHex(f->r10);
    SerialWrite(",");
    SerialWriteHex(f->r8);
    SerialWrite(",");
    SerialWriteHex(f->r9);
    SerialWrite("]\n");
}

// ----- native → Linux/Win32 translations -----

// Experimental native syscall numbers whose body we synthesise
// by borrowing from Linux. The native dispatch table hasn't
// committed to specific numbers for these, so we're picking
// un-used ones well past the current SYS_* range. Any native
// caller using them is doing so ahead of a formal primary
// handler — useful in practice for kernel-side probes.
enum : u64
{
    kNativeClockNs = 0x200,    // returns NowNs() directly in rax
    kNativeGetRandom = 0x201,  // u64 buf, u64 count -> count (via xorshift)
    kNativeWin32Alloc = 0x210, // u64 size -> user_ptr (via Win32 heap)
    kNativeWin32Free = 0x211,  // u64 user_ptr -> 0
};

// Native: "give me monotonic nanoseconds" — trivially available
// via the already-exposed LinuxNowNs helper.
i64 NativeClockNs(arch::TrapFrame* /*f*/)
{
    return static_cast<i64>(linux::LinuxNowNs());
}

// Native: getrandom(buf, count) — not implemented in core/syscall,
// but the Linux handler exists. Reinvoke via a synthetic inner
// frame: stash the arguments where LinuxGetRandom would expect
// them and call the existing helper.
// Routes through the shared kernel entropy pool
// (`core::RandomFillBytes`) so user-mode callers get the same
// RDSEED/RDRAND backing the rest of the kernel uses.
i64 NativeGetRandom(arch::TrapFrame* f)
{
    const u64 user_buf = f->rdi;
    u64 count = f->rsi;
    if (count == 0)
        return 0;
    if (count > 4096)
        count = 4096;
    // Per-call on the kernel stack, NOT process-shared static: a
    // timer preemption between RandomFillBytes and CopyToUser would
    // otherwise let another process's getrandom output overwrite
    // this caller's buffer — cross-process leakage of key/ASLR
    // seed material.
    u8 tmp[4096];
    crypto::ScopeWipe wipe_tmp{tmp, sizeof(tmp)};
    core::RandomFillBytes(tmp, count);
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), tmp, count))
        return -14; // -EFAULT
    return static_cast<i64>(count);
}

// Native: Win32HeapAlloc proxy — a non-Win32 process that wants
// Win32-style heap semantics can reach it through the TU. Uses
// the same per-process heap the Win32 PE loader sets up; caller
// gets back an 8-aligned user pointer or 0 on failure.
i64 NativeWin32Alloc(arch::TrapFrame* f)
{
    auto* p = core::CurrentProcess();
    if (p == nullptr)
        return 0;
    return static_cast<i64>(::duetos::win32::Win32HeapAlloc(p, f->rdi));
}

// Native: Win32HeapFree proxy.
i64 NativeWin32Free(arch::TrapFrame* f)
{
    auto* p = core::CurrentProcess();
    if (p == nullptr)
        return 0;
    ::duetos::win32::Win32HeapFree(p, f->rdi);
    return 0;
}

// ---------------------------------------------------------------
// NT → Linux translator.
//
// Each NtDo<Name> handler reads NT-ABI arguments out of the
// trap frame (rsi..r9 — remember rdi carries the NT number
// for SYS_NT_INVOKE), fabricates the Linux-ABI arg shape the
// matching Linux* wrapper expects, and maps the POSIX errno
// return to an NTSTATUS.
//
// Signature convention: each NtDo<Name> returns the final
// NTSTATUS directly; the SYS_NT_INVOKE dispatcher writes that
// into frame->rax as the caller-visible return.
// ---------------------------------------------------------------

// Bedrock NT syscall numbers we translate. Kept as a handful
// with clean 1:1 Linux mappings — expand as real ntdll-shim
// demand arrives. Numbers come from the j00ru table embedded in
// `kernel/subsystems/win32/nt_syscall_table_generated.h`.
enum : u64
{
    kNtClose = 0x000F,
    kNtYieldExecution = 0x0046,
    kNtDelayExecution = 0x0034,
    kNtQueryPerformanceCounter = 0x0031,
    kNtGetCurrentProcessorNumber = 0x00FC,
    kNtTerminateThread = 0x0053,
    kNtTerminateProcess = 0x002C,
    kNtFlushBuffersFile = 0x004B,
    kNtGetTickCount = 0x0171,
    kNtQuerySystemTime = 0x005A,
    // v0 safe synthetic-success calls — NT semantics are a no-op
    // in our subset, so a one-line success keeps the ntdll shim
    // moving without pretending we honour every info class.
    kNtSetInformationThread = 0x000D,
    kNtQueryDefaultLocale = 0x0015,
    kNtQueryDefaultUILanguage = 0x0044,
    kNtSetDefaultLocale = 0x019D,
    kNtSetDefaultUILanguage = 0x019E,
    kNtFlushInstructionCache = 0x00F1,
    kNtAlertThread = 0x0070,
    kNtTestAlert = 0x01D3,
};

// POSIX errno (Linux helpers return negative) → NTSTATUS.
i64 ErrnoToNtStatus(i64 posix_rv)
{
    if (posix_rv >= 0)
        return kStatusSuccess;
    switch (-posix_rv)
    {
    case 9: // EBADF
        return kStatusInvalidHandle;
    case 13: // EACCES
    case 1:  // EPERM
        return kStatusAccessDenied;
    case 14: // EFAULT
    case 22: // EINVAL
        return kStatusInvalidParam;
    case 38: // ENOSYS
        return kStatusNotImplemented;
    default:
        return kStatusUnsuccessful;
    }
}

// NtClose(HANDLE). In v0 every Win32 handle comes from our own
// stable numbering; FAT32 fds (linux-ABI) occupy [3, 16). Forward
// to LinuxClose when the argument looks like an fd; for the
// Win32-shaped handle ranges, return success (the Win32
// file-close path is SYS_FILE_CLOSE and ntdll should route there
// separately).
i64 NtDoClose(arch::TrapFrame* f)
{
    const u64 h = f->rsi;
    if (h >= 3 && h < 16)
    {
        const i64 rv = ::duetos::subsystems::linux::LinuxClose(h);
        return ErrnoToNtStatus(rv);
    }
    // Out-of-our-range handle: treat as already-closed success.
    // Win32 CloseHandle is defined to succeed on previously-
    // closed handles anyway.
    return kStatusSuccess;
}

// NtYieldExecution(): drop the remaining time slice.
i64 NtDoYieldExecution(arch::TrapFrame* /*f*/)
{
    ::duetos::subsystems::linux::LinuxSchedYield();
    return kStatusSuccess;
}

// NtDelayExecution(BOOLEAN Alertable, PLARGE_INTEGER Interval).
// Interval is in 100 ns units, negative means relative.
// Converted to scheduler ticks and slept via SchedSleepTicks.
i64 NtDoDelayExecution(arch::TrapFrame* f)
{
    const u64 user_interval = f->rdx;
    if (user_interval == 0)
        return kStatusInvalidParam;
    // Read the LARGE_INTEGER (i64) from user space.
    i64 interval = 0;
    if (!mm::CopyFromUser(&interval, reinterpret_cast<const void*>(user_interval), sizeof(interval)))
        return kStatusInvalidParam;
    // Negative = relative (the common case for Sleep(ms)) and runs on
    // the monotonic tick. Positive = an absolute FILETIME deadline
    // (100 ns ticks since 1601-01-01 UTC), measured against the same
    // wall clock NtQuerySystemTime / SYS_GETTIME_FT report.
    u64 ns = 0;
    // NT FILETIME ticks are 100 ns each. A user-supplied interval of
    // i64-min would underflow `-interval`, and any large absolute
    // value would overflow `interval * 100`. Cap to a max sleep of
    // UINT64_MAX/100 units (≈ 1.84e19 ns ≈ 584 years) so the
    // downstream tick math stays well-formed.
    constexpr u64 kMaxIntervalUnits = 0xFFFFFFFFFFFFFFFFULL / 100ULL;
    if (interval < 0)
    {
        // Symmetric absolute-value: -i64-min wraps in two's complement
        // so handle the extreme via the unsigned literal.
        const u64 abs_val = (interval == (-static_cast<i64>(0x7FFFFFFFFFFFFFFFLL) - 1)) ? 0x8000000000000000ULL
                                                                                        : static_cast<u64>(-interval);
        const u64 capped = (abs_val > kMaxIntervalUnits) ? kMaxIntervalUnits : abs_val;
        ns = capped * 100ull;
    }
    else
    {
        // The deadline is a FILETIME, so "now" must be one too: the
        // old code diffed it against ns-since-boot, turning a deadline
        // one second away into a ~425-year sleep.
        // GAP: the wall clock is the 1 s-resolution CMOS RTC sample and
        // a later wall-clock step does not re-arm a sleeping deadline —
        // revisit when timekeeper carries a sub-second, steppable clock.
        const u64 now_ft = ::duetos::time::RealtimeFiletime();
        if (now_ft == 0)
            return kStatusUnsuccessful; // RTC unreadable: no wall clock to wait against
        const u64 deadline_ft = static_cast<u64>(interval);
        const u64 remaining = (deadline_ft > now_ft) ? (deadline_ft - now_ft) : 0;
        const u64 capped = (remaining > kMaxIntervalUnits) ? kMaxIntervalUnits : remaining;
        ns = capped * 100ull;
    }
    struct
    {
        i64 tv_sec;
        i64 tv_nsec;
    } req{static_cast<i64>(ns / 1'000'000'000ull), static_cast<i64>(ns % 1'000'000'000ull)};
    // Build a temporary bounce buffer in kernel — user_rem=0.
    // LinuxNanosleep reads via CopyFromUser, so we need a user-
    // accessible address. Instead, call the internal helper
    // directly by faking: for v0 we just compute the tick count
    // and SchedSleepTicks. Simpler than round-tripping.
    const u64 total_ns = static_cast<u64>(req.tv_sec) * 1'000'000'000ull + static_cast<u64>(req.tv_nsec);
    // Round up without `total_ns + tick - 1`, which wraps for a capped
    // near-UINT64_MAX sleep and turned it into a zero-tick return.
    const u64 ticks = total_ns / sched::kSchedTickNs + ((total_ns % sched::kSchedTickNs) != 0 ? 1u : 0u);
    if (ticks > 0)
        sched::SchedSleepTicks(ticks);
    return kStatusSuccess;
}

// NtQueryPerformanceCounter(PLARGE_INTEGER Counter, PLARGE_INTEGER
// Frequency): counter = NowNs(), freq = 1_000_000_000 (1 GHz virtual).
i64 NtDoQueryPerformanceCounter(arch::TrapFrame* f)
{
    const u64 user_counter = f->rsi;
    const u64 user_freq = f->rdx;
    if (user_counter == 0)
        return kStatusInvalidParam;
    const i64 counter = static_cast<i64>(::duetos::subsystems::linux::LinuxNowNs());
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_counter), &counter, sizeof(counter)))
        return kStatusInvalidParam;
    if (user_freq != 0)
    {
        const i64 freq = 1'000'000'000;
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_freq), &freq, sizeof(freq)))
            return kStatusInvalidParam;
    }
    return kStatusSuccess;
}

// NtGetCurrentProcessorNumber(): BSP-only → 0.
i64 NtDoGetCurrentProcessorNumber(arch::TrapFrame* /*f*/)
{
    return 0;
}

// NtTerminateThread(HANDLE Thread, NTSTATUS ExitStatus). NULL and
// NtCurrentThread() (-2) both mean the calling thread, which exits through
// the Linux current-task exit (never the whole process). Termination intent is
// cooperative: both helpers return through this translator so its scopes and
// the native dispatcher's telemetry unwind before the outer cancellation
// boundary performs the non-returning task teardown. Any other handle used to
// fall through to that same self-exit, so "terminate that thread" killed the
// caller instead; it is now refused without touching the caller.
i64 NtDoTerminateThread(arch::TrapFrame* f)
{
    constexpr u64 kCurrentThread = static_cast<u64>(-2);
    const u64 handle = f->rsi;
    if (handle != 0 && handle != kCurrentThread)
    {
        // GAP: local and foreign thread handles are only served by native
        // SYS_THREAD_TERMINATE (handle table + kCapDebug for foreign) —
        // revisit if a raw SYS_NT_INVOKE caller needs them.
        return kStatusNotImplemented;
    }
    const u64 exit_status = f->rdx;
    return ::duetos::subsystems::linux::LinuxExit(exit_status);
}

// NtTerminateProcess(HANDLE Process, NTSTATUS ExitStatus). Self
// (NtCurrentProcess() == -1) ends the WHOLE process through the same kernel
// path as native SYS_PROCESS_TERMINATE: the caller publishes its own exit
// request first (so its reason and status win), then SchedKillByProcess
// flags every sibling task and closes the Process to new threads. Like the
// thread helper it returns through this translator; the native dispatcher's
// outer cancellation boundary performs the non-returning teardown.
i64 NtDoTerminateProcess(arch::TrapFrame* f)
{
    constexpr u64 kCurrentProcess = static_cast<u64>(-1);
    const u64 handle = f->rsi;
    const u32 exit_status = static_cast<u32>(f->rdx);
    if (handle != kCurrentProcess)
    {
        // GAP: NULL (all threads but the caller) and foreign handles are only
        // served by native SYS_PROCESS_TERMINATE (kCapDebug + handle table) —
        // revisit if a raw SYS_NT_INVOKE caller needs them.
        return kStatusNotImplemented;
    }
    core::Process* self = core::CurrentProcess();
    if (self == nullptr)
        return kStatusInvalidHandle;
    sched::SchedRequestCurrentExit(sched::KillReason::ExplicitExit, exit_status);
    (void)sched::SchedKillByProcess(self, exit_status);
    return kStatusSuccess;
}

// NtFlushBuffersFile(HANDLE, PIO_STATUS_BLOCK): forward to fsync
// when the handle looks like an fd. Linux fsync refuses a pipe, socket or
// tty with EINVAL, but Windows FlushFileBuffers succeeds on a pipe handle
// (nothing buffered to flush), so EINVAL is success here.
i64 NtDoFlushBuffersFile(arch::TrapFrame* f)
{
    const u64 h = f->rsi;
    if (h < 3 || h >= 16)
        return kStatusInvalidHandle;
    constexpr i64 kLinuxEinval = -22;
    const i64 rv = ::duetos::subsystems::linux::LinuxFsync(h);
    return ErrnoToNtStatus(rv == kLinuxEinval ? 0 : rv);
}

// NtGetTickCount(): milliseconds since boot.
i64 NtDoGetTickCount(arch::TrapFrame* /*f*/)
{
    const u64 ns = ::duetos::subsystems::linux::LinuxNowNs();
    return static_cast<i64>(ns / 1'000'000ull);
}

// NtQuerySystemTime(PLARGE_INTEGER Time): current wall-clock time as
// a FILETIME (100 ns ticks since 1601-01-01 UTC). Same source as the
// Win32 SYS_GETTIME_FT path (GetSystemTimeAsFileTime), so the two
// surfaces always agree. It used to report ns-since-boot / 100, i.e. a
// date in January 1601.
// GAP: 1 s resolution (CMOS RTC sample) — revisit with a sub-second
// wall clock in kernel/time/timekeeper.
i64 NtDoQuerySystemTime(arch::TrapFrame* f)
{
    const u64 user_time = f->rsi;
    if (user_time == 0)
        return kStatusInvalidParam;
    const i64 ft = static_cast<i64>(::duetos::time::RealtimeFiletime());
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_time), &ft, sizeof(ft)))
        return kStatusInvalidParam;
    return kStatusSuccess;
}

// Per-TID metadata recorded by NtSetInformationThread when the
// underlying scheduler struct does not carry a dedicated field
// (ThreadHideFromDebugger). Protected by a leaf spinlock that is
// never held across CopyFromUser, logging, or scheduler calls.
constexpr u32 kHiddenThreadRingCap = 64;
constinit sync::SpinLock g_thread_meta_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};
constinit u64 g_hidden_tids[kHiddenThreadRingCap] = {};
constinit u32 g_hidden_tids_next = 0;

void RecordHiddenFromDebugger(u64 tid)
{
    if (tid == 0)
        return;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_thread_meta_lock);
    for (u32 i = 0; i < kHiddenThreadRingCap; ++i)
    {
        if (g_hidden_tids[i] == tid)
        {
            sync::SpinLockRelease(g_thread_meta_lock, flags);
            return;
        }
    }
    g_hidden_tids[g_hidden_tids_next % kHiddenThreadRingCap] = tid;
    ++g_hidden_tids_next;
    sync::SpinLockRelease(g_thread_meta_lock, flags);
}

// Resolve a Win32 thread handle belonging to `caller` to its immutable
// scheduler TID. Handles pseudo-handles (0, -1, -2, 0xFFFFFFFF, 0xFFFFFFFE),
// Process::win32_threads handles, and direct same-process TIDs.
bool ResolveSameProcessThreadHandle(core::Process* caller, u64 handle, u64* out_tid, bool* out_is_self)
{
    if (caller == nullptr || out_tid == nullptr)
        return false;
    const u64 self_tid = sched::CurrentTaskId();
    if (handle == 0 || handle == static_cast<u64>(-1) || handle == static_cast<u64>(-2) || handle == 0xFFFFFFFFULL ||
        handle == 0xFFFFFFFEULL)
    {
        *out_tid = self_tid;
        if (out_is_self != nullptr)
            *out_is_self = true;
        return self_tid != ~0ULL;
    }
    if (handle >= core::Process::kWin32ThreadBase &&
        handle < core::Process::kWin32ThreadBase + core::Process::kWin32ThreadCap)
    {
        const u64 slot = handle - core::Process::kWin32ThreadBase;
        u64 tid = 0;
        const sync::IrqFlags flags = sync::SpinLockAcquire(caller->win32_thread_lock);
        const auto& h = caller->win32_threads[slot];
        if (h.in_use && !h.creating && !h.exited)
            tid = h.tid;
        sync::SpinLockRelease(caller->win32_thread_lock, flags);
        if (tid == 0)
            return false;
        *out_tid = tid;
        if (out_is_self != nullptr)
            *out_is_self = (tid == self_tid);
        return true;
    }
    if (sched::SchedTaskBelongsToProcessByTid(handle, caller))
    {
        *out_tid = handle;
        if (out_is_self != nullptr)
            *out_is_self = (handle == self_tid);
        return true;
    }
    return false;
}

// Windows THREADINFOCLASS values supported by NtSetInformationThread.
enum : u64
{
    kThreadZeroTlsCell = 1,
    kThreadPriority = 2,
    kThreadBasePriority = 3,
    kThreadAffinityMask = 4,
    kThreadImpersonationToken = 5,
    kThreadQuerySetWin32StartAddress = 9,
    kThreadIdealProcessor = 13,
    kThreadHideFromDebugger = 17,
    kThreadNameInformation = 38,
};

constexpr u64 kUserCanonicalVaLimit = ::duetos::mm::kUserCanonicalTopExclusive;

// NtSetInformationThread(HANDLE Thread, THREADINFOCLASS Class,
// PVOID Info, ULONG Length).
// Validates the target handle (same-process only), checks exact
// per-class buffer length, copies user payloads via CopyFromUser,
// and dispatches onto existing scheduler / Win32 / Process APIs.
i64 NtDoSetInformationThread(arch::TrapFrame* f)
{
    core::Process* caller = core::CurrentProcess();
    if (caller == nullptr)
        return kStatusInvalidHandle;

    const u64 handle = f->rsi;
    const u64 info_class = f->rdx & 0xFFFFFFFFULL;
    const u64 info_va = f->r10;
    const u64 info_len = f->r8 & 0xFFFFFFFFULL;

    u64 target_tid = 0;
    bool is_self = false;
    if (!ResolveSameProcessThreadHandle(caller, handle, &target_tid, &is_self))
        return kStatusInvalidHandle;

    switch (info_class)
    {
    case kThreadZeroTlsCell:
    {
        if (info_len != sizeof(u32))
            return kStatusInfoLengthMismatch;
        if (info_va == 0)
            return kStatusInvalidParam;
        u32 slot = 0;
        if (!mm::CopyFromUser(&slot, reinterpret_cast<const void*>(info_va), sizeof(slot)))
            return kStatusInvalidParam;
        if (slot >= core::Process::kWin32TlsCap)
            return kStatusInvalidParam;
        u64 generation = 0;
        {
            sync::SpinLockGuard guard(caller->tls_lock);
            generation = caller->tls_slot_generation[slot];
        }
        if (is_self)
            sched::SetCurrentTaskTlsSlotValue(slot, generation, 0);
        return kStatusSuccess;
    }

    case kThreadPriority:
    case kThreadBasePriority:
    {
        if (info_len != sizeof(i32))
            return kStatusInfoLengthMismatch;
        if (info_va == 0)
            return kStatusInvalidParam;
        i32 prio = 0;
        if (!mm::CopyFromUser(&prio, reinterpret_cast<const void*>(info_va), sizeof(prio)))
            return kStatusInvalidParam;

        u32 new_class = 0x20u; // NORMAL_PRIORITY_CLASS
        if (info_class == kThreadPriority)
        {
            // Absolute NT KPRIORITY in [0..31].
            if (prio < 0 || prio > 31)
                return kStatusInvalidParam;
            if (prio <= 3)
                new_class = 0x40u; // IDLE_PRIORITY_CLASS
            else if (prio <= 6)
                new_class = 0x4000u; // BELOW_NORMAL_PRIORITY_CLASS
            else if (prio <= 9)
                new_class = 0x20u; // NORMAL_PRIORITY_CLASS
            else if (prio <= 12)
                new_class = 0x8000u; // ABOVE_NORMAL_PRIORITY_CLASS
            else if (prio <= 15)
                new_class = 0x80u; // HIGH_PRIORITY_CLASS
            else
                new_class = 0x100u; // REALTIME_PRIORITY_CLASS
        }
        else
        {
            // Relative Win32/NT base priority increment in [-15..15].
            if (prio < -15 || prio > 15)
                return kStatusInvalidParam;
            if (prio <= -15)
                new_class = 0x40u; // IDLE_PRIORITY_CLASS
            else if (prio < 0)
                new_class = 0x4000u; // BELOW_NORMAL_PRIORITY_CLASS
            else if (prio == 0)
                new_class = 0x20u; // NORMAL_PRIORITY_CLASS
            else if (prio == 1)
                new_class = 0x8000u; // ABOVE_NORMAL_PRIORITY_CLASS
            else if (prio < 15)
                new_class = 0x80u; // HIGH_PRIORITY_CLASS
            else
                new_class = 0x100u; // REALTIME_PRIORITY_CLASS
        }

        const bool elevates = (new_class == 0x8000u || new_class == 0x80u || new_class == 0x100u);
        if (elevates && !core::ProcessHasCap(caller, core::kCapSchedPriority))
            return kStatusAccessDenied;

        __atomic_store_n(&caller->win32_priority_class, new_class, __ATOMIC_RELEASE);
        return kStatusSuccess;
    }

    case kThreadAffinityMask:
    {
        if (info_len != sizeof(u64))
            return kStatusInfoLengthMismatch;
        if (info_va == 0)
            return kStatusInvalidParam;
        u64 mask = 0;
        if (!mm::CopyFromUser(&mask, reinterpret_cast<const void*>(info_va), sizeof(mask)))
            return kStatusInvalidParam;
        if (mask == 0)
            return kStatusInvalidParam;
        const u32 mask32 = static_cast<u32>(mask & 0xFFFFFFFFULL);
        if (mask32 == 0)
            return kStatusInvalidParam;
        const sched::AffinityResult res = sched::SchedSetAffinityMaskByTid(target_tid, mask32);
        if (res == sched::AffinityResult::Success)
            return kStatusSuccess;
        if (res == sched::AffinityResult::InvalidMask)
            return kStatusInvalidParam;
        return kStatusInvalidHandle;
    }

    case kThreadIdealProcessor:
    {
        if (info_len != sizeof(u32))
            return kStatusInfoLengthMismatch;
        if (info_va == 0)
            return kStatusInvalidParam;
        u32 cpu = 0;
        if (!mm::CopyFromUser(&cpu, reinterpret_cast<const void*>(info_va), sizeof(cpu)))
            return kStatusInvalidParam;
        // MAXIMUM_PROCESSORS (64 on x64) is Windows' "no preference / query" sentinel.
        constexpr u32 kMaximumProcessors = 64u;
        if (cpu == kMaximumProcessors)
            return kStatusSuccess;
        const u32 cpu_limit = arch::SmpCpuIdLimit();
        const u32 online_bound = (cpu_limit > 0u) ? cpu_limit : 1u;
        if (cpu >= online_bound)
            return kStatusInvalidParam;
        const sched::AffinityResult res = sched::SchedSetAffinityByTid(target_tid, cpu);
        if (res == sched::AffinityResult::Success)
            return kStatusSuccess;
        if (res == sched::AffinityResult::InvalidMask)
            return kStatusInvalidParam;
        return kStatusInvalidHandle;
    }

    case kThreadHideFromDebugger:
    {
        // Windows requires ThreadInformationLength == 0 for ThreadHideFromDebugger.
        if (info_len != 0)
            return kStatusInfoLengthMismatch;
        RecordHiddenFromDebugger(target_tid);
        return kStatusSuccess;
    }

    case kThreadQuerySetWin32StartAddress:
    {
        if (info_len != sizeof(u64))
            return kStatusInfoLengthMismatch;
        if (info_va == 0)
            return kStatusInvalidParam;
        u64 start_va = 0;
        if (!mm::CopyFromUser(&start_va, reinterpret_cast<const void*>(info_va), sizeof(start_va)))
            return kStatusInvalidParam;
        if (start_va >= kUserCanonicalVaLimit)
            return kStatusInvalidParam;
        return kStatusSuccess;
    }

    case kThreadImpersonationToken:
    {
        if (info_len != sizeof(u64))
            return kStatusInfoLengthMismatch;
        if (info_va == 0)
            return kStatusInvalidParam;
        u64 token_handle = 0;
        if (!mm::CopyFromUser(&token_handle, reinterpret_cast<const void*>(info_va), sizeof(token_handle)))
            return kStatusInvalidParam;
        // NULL token reverts impersonation to the process's primary token.
        if (token_handle == 0)
            return kStatusSuccess;
        // Accept DuetOS OpenProcessToken handle (1) and Windows pseudo-token handles (-4/-5/-6).
        const bool known_self_token = (token_handle == 1ULL) || (token_handle == static_cast<u64>(-4)) ||
                                      (token_handle == static_cast<u64>(-5)) ||
                                      (token_handle == static_cast<u64>(-6)) || (token_handle == 0xFFFFFFFCULL) ||
                                      (token_handle == 0xFFFFFFFBULL) || (token_handle == 0xFFFFFFFAULL);
        return known_self_token ? kStatusSuccess : kStatusInvalidHandle;
    }

    case kThreadNameInformation:
    {
        struct UnicodeString64
        {
            u16 length;
            u16 maximum_length;
            u32 pad;
            u64 buffer;
        };
        static_assert(sizeof(UnicodeString64) == 16, "UNICODE_STRING on x86_64 must be 16 bytes");
        if (info_len != sizeof(UnicodeString64))
            return kStatusInfoLengthMismatch;
        if (info_va == 0)
            return kStatusInvalidParam;
        UnicodeString64 us{};
        if (!mm::CopyFromUser(&us, reinterpret_cast<const void*>(info_va), sizeof(us)))
            return kStatusInvalidParam;
        if ((us.length & 1u) != 0u || us.length > us.maximum_length)
            return kStatusInvalidParam;
        constexpr u32 kMaxThreadNameBytes = 2048u;
        if (us.length > kMaxThreadNameBytes)
            return kStatusInvalidParam;
        if (us.length > 0u)
        {
            if (us.buffer == 0 || us.buffer >= kUserCanonicalVaLimit ||
                us.buffer + static_cast<u64>(us.length) > kUserCanonicalVaLimit)
                return kStatusInvalidParam;
            // Validate readability of the entire UTF-16LE buffer in bounded chunks.
            u8 chunk[256];
            u32 copied = 0;
            while (copied < us.length)
            {
                const u32 rem = static_cast<u32>(us.length) - copied;
                const u32 take = (rem < sizeof(chunk)) ? rem : static_cast<u32>(sizeof(chunk));
                if (!mm::CopyFromUser(chunk, reinterpret_cast<const void*>(us.buffer + copied), take))
                    return kStatusInvalidParam;
                copied += take;
            }
        }
        return kStatusSuccess;
    }

    default:
        return kStatusInvalidInfoClass;
    }
}

// The default locale and the default UI language are one value each for the
// whole system, and every process reads them back until reboot. Setting them
// is a system setting like a registry write and needs the same capability;
// SYS_NT_INVOKE itself has no cap row, so the gate is here.
bool CallerMaySetSystemLocale()
{
    const core::Process* caller = core::CurrentProcess();
    if (caller != nullptr && core::ProcessHasCap(caller, core::kCapFsWrite))
        return true;
    (void)core::RecordSandboxDenial(core::kCapFsWrite);
    return false;
}

// NtQueryDefaultLocale(BOOLEAN UserProfile, PLCID DefaultLocaleId).
// Reads the system-default LCID from `g_default_lcid`, seeded to
// en-US (0x0409) and writable via `NtSetDefaultLocale`. The ntdll
// shim that asks at startup just wants a stable value to thread
// through to the user-mode locale tables.
i64 NtDoQueryDefaultLocale(arch::TrapFrame* f)
{
    const u64 user_lcid = f->rdx;
    if (user_lcid == 0)
        return kStatusInvalidParam;
    const u32 lcid = __atomic_load_n(&g_default_lcid, __ATOMIC_ACQUIRE);
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_lcid), &lcid, sizeof(lcid)))
        return kStatusInvalidParam;
    return kStatusSuccess;
}

// NtSetDefaultLocale(BOOLEAN UserProfile, LCID DefaultLocaleId).
// Sets the system-default LCID consulted by `NtQueryDefaultLocale`.
// Real Windows persists the value to the registry (HKLM\SYSTEM\...);
// DuetOS v0 keeps it in-memory only — a fresh boot resets to en-US.
// LCID == 0 is rejected (`STATUS_INVALID_PARAMETER`) the same way
// real Windows does; any other value is accepted without an
// is-this-a-known-LCID check (the same shape `NtQueryDefaultLocale`
// returns is whatever was stored).
//
// `UserProfile` is intentionally ignored — DuetOS v0 has no per-user
// locale split; the system default is the only knob. Real Windows
// would route a TRUE value through `HKEY_CURRENT_USER` instead, but
// the user-mode side just stores both copies through the same
// kernel value.
i64 NtDoSetDefaultLocale(arch::TrapFrame* f)
{
    const u64 user_profile = f->rsi;
    const u64 new_lcid = f->rdx;
    (void)user_profile;
    if (!CallerMaySetSystemLocale())
        return kStatusAccessDenied;
    if (new_lcid == 0)
        return kStatusInvalidParam;
    __atomic_store_n(&g_default_lcid, static_cast<u32>(new_lcid & 0xFFFFFFFFu), __ATOMIC_RELEASE);
    return kStatusSuccess;
}

// NtQueryDefaultUILanguage(PLANGID DefaultUILanguageId). Reads the
// system-default UI LangID from `g_default_langid`, seeded to en-US
// (0x0409) and writable via `NtSetDefaultUILanguage`.
i64 NtDoQueryDefaultUILanguage(arch::TrapFrame* f)
{
    const u64 user_langid = f->rsi;
    if (user_langid == 0)
        return kStatusInvalidParam;
    const u16 langid = __atomic_load_n(&g_default_langid, __ATOMIC_ACQUIRE);
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_langid), &langid, sizeof(langid)))
        return kStatusInvalidParam;
    return kStatusSuccess;
}

// NtSetDefaultUILanguage(LANGID DefaultUILanguageId). Sets the
// system-default UI LangID consulted by `NtQueryDefaultUILanguage`.
// Same persistence note as `NtSetDefaultLocale` — v0 is in-memory
// only. LANGID == 0 is rejected; any other value is accepted.
i64 NtDoSetDefaultUILanguage(arch::TrapFrame* f)
{
    const u64 new_langid = f->rsi;
    if (!CallerMaySetSystemLocale())
        return kStatusAccessDenied;
    if (new_langid == 0)
        return kStatusInvalidParam;
    __atomic_store_n(&g_default_langid, static_cast<u16>(new_langid & 0xFFFFu), __ATOMIC_RELEASE);
    return kStatusSuccess;
}

// NtFlushInstructionCache(HANDLE Process, PVOID Addr, SIZE_T Len):
// x86_64 has coherent instruction caches across stores in the
// same address space, so a same-process flush is architecturally
// a no-op. Cross-process flushes would need IPI fan-out; v0
// doesn't ship cross-process JIT, so synthetic success is correct
// for the only callers we see.
i64 NtDoFlushInstructionCache(arch::TrapFrame* /*f*/)
{
    return kStatusSuccess;
}

// NtAlertThread(HANDLE ThreadHandle): mark the target same-process thread's
// per-task `alerted` flag so its next NtTestAlert observes STATUS_ALERTED.
i64 NtDoAlertThread(arch::TrapFrame* f)
{
    core::Process* caller = core::CurrentProcess();
    if (caller == nullptr)
        return kStatusInvalidHandle;

    const u64 handle = f->rsi;
    u64 target_tid = 0;
    if (!ResolveSameProcessThreadHandle(caller, handle, &target_tid, nullptr))
        return kStatusInvalidHandle;

    if (!sched::SchedTaskSetAlerted(target_tid))
        return kStatusInvalidHandle;
    ipc::KWaitListSignal(&caller->alert_waiters);
    return kStatusSuccess;
}

// NtTestAlert(): consume the calling task's per-task alert flag and check
// whether any user-mode APC is pending in its process queue. Returns:
//   STATUS_ALERTED  (0x00000101) — the thread's alert flag was set (now cleared)
//   STATUS_USER_APC (0x000000C0) — at least one user APC is queued for this task
//   STATUS_SUCCESS  (0x00000000) — neither alert nor user APC pending
i64 NtDoTestAlert(arch::TrapFrame* /*f*/)
{
    const bool was_alerted = sched::SchedTaskTestAndClearAlert();
    const bool has_pending_apc = win32::HasPendingUserApcForCurrentTask();
    if (was_alerted)
        return kStatusAlerted;
    if (has_pending_apc)
        return kStatusUserApc;
    return kStatusSuccess;
}

// Log an NT-translation entry so the boot log is grep-able.
void LogNtTranslation(u64 nt_nr, const char* target)
{
    arch::SerialLineGuard guard;
    arch::SerialWrite("[nt-translate] ");
    arch::SerialWriteHex(nt_nr);
    arch::SerialWrite(" -> ");
    arch::SerialWrite(target);
    arch::SerialWrite("\n");
}

} // namespace

// Public name-lookup helpers — the generated Linux + NT syscall
// tables compile in here, so any subsystem that wants to log a
// syscall by name comes through these single entry points.
const char* LinuxName(u64 nr)
{
    const auto* entry = ::duetos::subsystems::linux::LinuxSyscallLookup(nr);
    return (entry != nullptr) ? entry->name : nullptr;
}

const char* NtName(u64 nr)
{
    if (nr > 0xFFFF)
        return nullptr;
    const auto* entry = ::duetos::subsystems::win32::NtSyscallByNumber(u16(nr));
    return (entry != nullptr) ? entry->nt_name : nullptr;
}

const HitTable& NativeHitsRead()
{
    return g_native_hits;
}

Result NativeGapFill(arch::TrapFrame* frame)
{
    KLOG_TRACE_SCOPE("translate", "NativeGapFill");
    const u64 tsc_entry = ReadTsc();
    const u64 nr = frame->rax;
    Result r{false, 0};
    switch (nr)
    {
    case kNativeClockNs:
        LogTranslation("native", nr, "linux-self:NowNs");
        r = {true, NativeClockNs(frame)};
        break;
    case kNativeGetRandom:
        LogTranslation("native", nr, "synthetic:xorshift-from-rdtsc");
        r = {true, NativeGetRandom(frame)};
        break;
    case kNativeWin32Alloc:
        LogTranslation("native", nr, "win32:HeapAlloc");
        r = {true, NativeWin32Alloc(frame)};
        break;
    case kNativeWin32Free:
        LogTranslation("native", nr, "win32:HeapFree");
        r = {true, NativeWin32Free(frame)};
        break;
    default:
        if (ShouldLogMiss(g_native_miss_sampling, nr))
            LogMiss("native", frame, NativeName(nr));
        break;
    }
    if (r.handled)
        BumpHits(g_native_hits, nr);
    BumpOverhead(g_native_overhead, ReadTsc() - tsc_entry);
    return r;
}

// Translate an NT syscall invocation into a call on a Linux
// primitive. See translate.h for the ABI. NT-number lives in
// frame->rdi (SYS_NT_INVOKE convention); each handler re-reads
// rsi..r9 for its specific NT-ABI arguments.
Result NtTranslateToLinux(arch::TrapFrame* frame)
{
    KLOG_TRACE_SCOPE("translate", "NtTranslateToLinux");
    const u64 tsc_entry = ReadTsc();
    const u64 nt_nr = frame->rdi;
    Result r{false, 0};
    switch (nt_nr)
    {
    case kNtClose:
        LogNtTranslation(nt_nr, "linux:close");
        r = {true, NtDoClose(frame)};
        break;
    case kNtYieldExecution:
        LogNtTranslation(nt_nr, "linux:sched_yield");
        r = {true, NtDoYieldExecution(frame)};
        break;
    case kNtDelayExecution:
        LogNtTranslation(nt_nr, "linux:nanosleep");
        r = {true, NtDoDelayExecution(frame)};
        break;
    case kNtQueryPerformanceCounter:
        LogNtTranslation(nt_nr, "linux:clock_gettime");
        r = {true, NtDoQueryPerformanceCounter(frame)};
        break;
    case kNtGetCurrentProcessorNumber:
        LogNtTranslation(nt_nr, "synthetic:zero");
        r = {true, NtDoGetCurrentProcessorNumber(frame)};
        break;
    case kNtFlushBuffersFile:
        LogNtTranslation(nt_nr, "linux:fsync");
        r = {true, NtDoFlushBuffersFile(frame)};
        break;
    case kNtGetTickCount:
        LogNtTranslation(nt_nr, "linux:now-ns/ms");
        r = {true, NtDoGetTickCount(frame)};
        break;
    case kNtQuerySystemTime:
        LogNtTranslation(nt_nr, "native:realtime-filetime");
        r = {true, NtDoQuerySystemTime(frame)};
        break;
    case kNtSetInformationThread:
        LogNtTranslation(nt_nr, "native:set-information-thread");
        r = {true, NtDoSetInformationThread(frame)};
        break;
    case kNtQueryDefaultLocale:
        LogNtTranslation(nt_nr, "native:default-lcid");
        r = {true, NtDoQueryDefaultLocale(frame)};
        break;
    case kNtSetDefaultLocale:
        LogNtTranslation(nt_nr, "native:set-default-lcid");
        r = {true, NtDoSetDefaultLocale(frame)};
        break;
    case kNtQueryDefaultUILanguage:
        LogNtTranslation(nt_nr, "native:default-langid");
        r = {true, NtDoQueryDefaultUILanguage(frame)};
        break;
    case kNtSetDefaultUILanguage:
        LogNtTranslation(nt_nr, "native:set-default-langid");
        r = {true, NtDoSetDefaultUILanguage(frame)};
        break;
    case kNtFlushInstructionCache:
        LogNtTranslation(nt_nr, "synthetic:icache-coherent-x86");
        r = {true, NtDoFlushInstructionCache(frame)};
        break;
    case kNtAlertThread:
        LogNtTranslation(nt_nr, "native:alert-thread");
        r = {true, NtDoAlertThread(frame)};
        break;
    case kNtTestAlert:
        LogNtTranslation(nt_nr, "native:test-alert");
        r = {true, NtDoTestAlert(frame)};
        break;
    case kNtTerminateThread:
        LogNtTranslation(nt_nr, "linux:exit");
        r = {true, NtDoTerminateThread(frame)};
        break;
    case kNtTerminateProcess:
        LogNtTranslation(nt_nr, "native:process-terminate");
        r = {true, NtDoTerminateProcess(frame)};
        break;
    default:
        // Nothing wired for this NT number — let the caller see
        // STATUS_NOT_IMPLEMENTED so the ntdll shim can bail
        // cleanly. Log once at the same sampling cadence as the
        // Linux-miss path.
        __atomic_fetch_add(&g_nt_miss_total, 1ull, __ATOMIC_RELAXED);
        if (ShouldLogMiss(g_native_miss_sampling, nt_nr))
        {
            const char* name = NtName(nt_nr);
            arch::SerialLineGuard guard;
            arch::SerialWrite("[nt-translate-miss] nt_nr=");
            arch::SerialWriteHex(nt_nr);
            arch::SerialWrite(" name=\"");
            arch::SerialWrite(name ? name : "<unknown>");
            arch::SerialWrite("\"\n");
        }
        r = {false, kStatusNotImplemented};
        break;
    }
    if (r.handled)
        BumpOverhead(g_nt_overhead, ReadTsc() - tsc_entry);
    return r;
}

// Emit a one-shot summary of translator overhead. Called by the
// kheartbeat loop so the numbers roll into the normal telemetry
// cadence without a dedicated shell command. Format:
//   [translate-overhead] native calls=N total_c=C avg_c=A max_c=M
//   [translate-overhead] nt     calls=N total_c=C avg_c=A max_c=M
// Cycles are raw TSC deltas; on the QEMU host TSC runs at the
// CPU's nominal frequency (qemu reports a fixed rate) so dividing
// by that frequency yields nanoseconds. We emit raw cycles and
// let the reader do the conversion — the host kernel's dmesg can
// tell you the TSC Hz.
void TranslatorOverheadDump()
{
    const OverheadTally native_snap = SnapshotOverhead(g_native_overhead);
    const u64 native_calls = native_snap.calls;
    const u64 native_total_c = native_snap.cycles_total;
    const u64 native_max_c = native_snap.cycles_max;
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[translate-overhead] native calls=");
        arch::SerialWriteHex(native_calls);
        arch::SerialWrite(" total_c=");
        arch::SerialWriteHex(native_total_c);
        if (native_calls > 0)
        {
            arch::SerialWrite(" avg_c=");
            arch::SerialWriteHex(native_total_c / native_calls);
        }
        arch::SerialWrite(" max_c=");
        arch::SerialWriteHex(native_max_c);
        arch::SerialWrite("\n");
    }

    const OverheadTally nt_snap = SnapshotOverhead(g_nt_overhead);
    const u64 nt_calls = nt_snap.calls;
    const u64 nt_total_c = nt_snap.cycles_total;
    const u64 nt_max_c = nt_snap.cycles_max;
    const u64 nt_miss_total = __atomic_load_n(&g_nt_miss_total, __ATOMIC_RELAXED);
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[translate-overhead] nt     calls=");
        arch::SerialWriteHex(nt_calls);
        arch::SerialWrite(" total_c=");
        arch::SerialWriteHex(nt_total_c);
        if (nt_calls > 0)
        {
            arch::SerialWrite(" avg_c=");
            arch::SerialWriteHex(nt_total_c / nt_calls);
        }
        arch::SerialWrite(" max_c=");
        arch::SerialWriteHex(nt_max_c);
        arch::SerialWrite(" miss_total=");
        arch::SerialWriteHex(nt_miss_total);
        arch::SerialWrite("\n");
    }

    DumpSuppressedMissSummary("native", g_native_miss_sampling);
}

// One-shot, end-of-boot structured summary that CI smoke harnesses
// grep for. Single line, space-separated `key=hexvalue` pairs so
// `tools/qemu/run-fix-cycle.sh`-style consumers can `awk` against
// it without parsing the multi-line overhead dump. Keys are stable;
// adding new ones is backwards-compatible.
void TranslatorBootSummaryEmit()
{
    const OverheadTally native_snap = SnapshotOverhead(g_native_overhead);
    const u64 native_calls = native_snap.calls;
    const u64 native_total_c = native_snap.cycles_total;
    const u64 native_max_c = native_snap.cycles_max;
    const u64 native_miss_emitted = __atomic_load_n(&g_native_miss_sampling.emitted_total, __ATOMIC_RELAXED);
    const u64 native_miss_suppressed = __atomic_load_n(&g_native_miss_sampling.suppressed_total, __ATOMIC_RELAXED);
    const OverheadTally nt_snap = SnapshotOverhead(g_nt_overhead);
    const u64 nt_calls = nt_snap.calls;
    const u64 nt_total_c = nt_snap.cycles_total;
    const u64 nt_max_c = nt_snap.cycles_max;
    const u64 nt_miss_total = __atomic_load_n(&g_nt_miss_total, __ATOMIC_RELAXED);

    arch::SerialLineGuard guard;
    arch::SerialWrite("[smoke] translate_summary");
    arch::SerialWrite(" native_calls=");
    arch::SerialWriteHex(native_calls);
    arch::SerialWrite(" native_total_c=");
    arch::SerialWriteHex(native_total_c);
    arch::SerialWrite(" native_max_c=");
    arch::SerialWriteHex(native_max_c);
    arch::SerialWrite(" native_miss_emitted=");
    arch::SerialWriteHex(native_miss_emitted);
    arch::SerialWrite(" native_miss_suppressed=");
    arch::SerialWriteHex(native_miss_suppressed);
    arch::SerialWrite(" nt_calls=");
    arch::SerialWriteHex(nt_calls);
    arch::SerialWrite(" nt_total_c=");
    arch::SerialWriteHex(nt_total_c);
    arch::SerialWrite(" nt_max_c=");
    arch::SerialWriteHex(nt_max_c);
    arch::SerialWrite(" nt_miss_total=");
    arch::SerialWriteHex(nt_miss_total);
    arch::SerialWrite("\n");
}

} // namespace duetos::subsystems::translation
