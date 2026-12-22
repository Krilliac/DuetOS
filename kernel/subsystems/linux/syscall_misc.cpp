/*
 * DuetOS — Linux ABI: miscellaneous handlers.
 *
 * Sibling TU of syscall.cpp. Catch-all for handlers that don't
 * fit any of the per-domain slices (cred, fd, file, fs_mut,
 * io, mm, path, proc, rlimit, sched, sig, stub, time): arch_prctl,
 * uname, set_tid_address, sysinfo, getrandom, futex, personality,
 * pause, flock, get/setpriority, getcpu, prctl, getrusage,
 * poll/ppoll/select/pselect6, getdents64, set/get_robust_list,
 * readlink (with the /proc/self/exe special case).
 *
 * arch_prctl(ARCH_SET_FS) plants the musl TLS anchor in MSR_FS_BASE;
 * the rdmsr/wrmsr scaffolding is duplicated TU-locally so this
 * file doesn't depend on syscall.cpp's anon-namespace WriteMsr.
 */

#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/devpts_linux.h"
#include "subsystems/linux/linux_caps.h"
#include "subsystems/linux/syscall_async_io.h"
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/linux_file_locks.h"

#include "log/klog.h"
#include "proc/process.h"
#include "syscall/random_user.h"
#include "util/nospec.h"
#include "util/random.h"
#include "fs/fat32.h"
#include "fs/vfs.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

namespace duetos::subsystems::linux::internal
{

static_assert(kLinuxCapEperm == kEPERM, "linux_caps.h EPERM must match syscall_internal.h");
static_assert(kLinuxCapEinval == kEINVAL, "linux_caps.h EINVAL must match syscall_internal.h");
static_assert(kDuetCapFsReadBit == static_cast<u32>(core::kCapFsRead), "kDuetCapFsReadBit drift");
static_assert(kDuetCapDebugBit == static_cast<u32>(core::kCapDebug), "kDuetCapDebugBit drift");
static_assert(kDuetCapFsWriteBit == static_cast<u32>(core::kCapFsWrite), "kDuetCapFsWriteBit drift");
static_assert(kDuetCapNetBit == static_cast<u32>(core::kCapNet), "kDuetCapNetBit drift");
static_assert(kDuetCapNetAdminBit == static_cast<u32>(core::kCapNetAdmin), "kDuetCapNetAdminBit drift");
static_assert(kDuetCapDiagBit == static_cast<u32>(core::kCapDiag), "kDuetCapDiagBit drift");
static_assert(kDuetCapSchedPriorityBit == static_cast<u32>(core::kCapSchedPriority), "kDuetCapSchedPriorityBit drift");

// Defined in pidfd_splice.cpp / syscall_file.cpp — forward-declared here so
// this TU doesn't need to edit shared syscall_internal.h.
u64 LinuxPollEventSequenceSnapshot();
const u64* LinuxPollEventSequenceAddress();
sched::WaitQueue* LinuxPollEventWq();
i64 LinuxResolveReadlink(core::Process* p, const char* path, char* out, u64 cap);

i64 LinuxFutexWakeAddress(core::Process* proc, u64 uaddr, u32 max_wake, u32 bitset = 0xFFFFFFFFu);

// Defined in signal_deliver.cpp (declared in signal_deliver.h).
void LinuxSignalReleaseThread(u64 pid, u64 tid);

namespace
{

// MSR number for FS.base — the musl/glibc TLS anchor that arch_prctl
// (ARCH_SET_FS) writes. Duplicated here from syscall.cpp's anon
// namespace so this TU is self-contained.
constexpr u32 kMsrFsBase = 0xC0000100;

// ARCH_* codes for arch_prctl (linux/arch/x86/include/uapi/asm/prctl.h).
constexpr u64 kArchSetGs = 0x1001;
constexpr u64 kArchSetFs = 0x1002;
constexpr u64 kArchGetFs = 0x1003;
constexpr u64 kArchGetGs = 0x1004;

constexpr i64 kFutexEtimedout = -110;
constexpr u64 kMiscUserHalfMaxExclusive = ::duetos::mm::kUserCanonicalTopExclusive;

void WriteMsr(u32 msr, u64 value)
{
    const u32 lo = static_cast<u32>(value & 0xFFFFFFFFu);
    const u32 hi = static_cast<u32>(value >> 32);
    asm volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));
}

// Futex waiter pool. Every blocked waiter owns a slot (`in_use == true`)
// until it leaves DoFutex; wakers only match `in_use && active` slots,
// clear `active`, set `woken`, advance `wake_seq` (monotonic forever so
// recycled slots never ABA), and wake `slot.wq` AFTER releasing g_futex_lock.
constexpr u64 kFutexMaxWaiters = 128;

// What a futex word is, as futex(2) defines it. A word in memory that several
// mappings see (MAP_SHARED, memfd, System V) is its physical address, so any
// process that maps the page reaches it, at any virtual address: `as` is null.
// Every other word is a virtual address in one address space; a copy-on-write
// break may move its page without losing the waiters.
struct FutexKey
{
    const mm::AddressSpace* as;
    u64 addr;

    bool operator==(const FutexKey&) const = default;
};

struct FutexWaiter
{
    bool in_use;
    bool active;
    bool woken;
    FutexKey key;
    // Where the waiter itself sees the word. The address space outlives the
    // row: its owner is a thread inside DoFutex.
    const mm::AddressSpace* as;
    u64 uaddr;
    u32 bitset;
    u64 wake_seq;
    sched::WaitQueue wq;
};
FutexWaiter g_futex_waiters[kFutexMaxWaiters]{};
constinit sync::SpinLock g_futex_lock = {
    .next_ticket = 0,
    .now_serving = 0,
    .owner_cpu = 0xFFFFFFFFu,
    .class_id = sync::kLockClassUnclassified,
};

// `uaddr` seen through leaf PTE `pte`. An absent page gives the private key.
FutexKey FutexKeyFromPte(const mm::AddressSpace* as, u64 uaddr, u64 pte)
{
    if (!mm::UserPteIsSharedObject(pte))
        return {as, uaddr};
    return {nullptr, (pte & mm::kCowPteAddrMask) | (uaddr & (mm::kPageSize - 1))};
}

// Key of a word of the calling process. FUTEX_PRIVATE_FLAG promises that only
// threads of this address space use the word, which saves the page-table walk.
FutexKey FutexKeyOf(const core::Process* self, u64 uaddr, bool is_private)
{
    if (is_private)
        return {self->as, uaddr};
    const u64 page_va = uaddr & ~(mm::kPageSize - 1);
    u64 pte = mm::AddressSpaceProbePteRaw(self->as, page_va);
    if (pte == 0)
    {
        // A file page this process has not touched yet: fault it in.
        u32 word = 0;
        if (mm::CopyFromUser(&word, reinterpret_cast<const void*>(uaddr), sizeof(word)))
            pte = mm::AddressSpaceProbePteRaw(self->as, page_va);
    }
    return FutexKeyFromPte(self->as, uaddr, pte);
}

// False once the page behind a shared word was unmapped or replaced under the
// waiter. Its frame may serve another object by now. Takes the address space's
// regions_lock (g_futex_lock -> regions_lock, never the other way round).
bool FutexWaiterKeyHolds(const FutexWaiter& w)
{
    if (w.key.as != nullptr)
        return true;
    const u64 pte = mm::AddressSpaceProbePteRaw(w.as, w.uaddr & ~(mm::kPageSize - 1));
    return FutexKeyFromPte(w.as, w.uaddr, pte) == w.key;
}

// Caller holds g_futex_lock. A waiter with a stale key must not take a wake
// that is meant for the new user of the frame.
bool FutexWaiterMatches(const FutexWaiter& w, const FutexKey& key)
{
    return w.in_use && w.active && w.key == key && FutexWaiterKeyHolds(w);
}

// Caller holds g_futex_lock; wakes the row's queue after dropping it.
void FutexMarkWokenLocked(FutexWaiter& w)
{
    w.active = false;
    w.woken = true;
    const u64 prev = __atomic_load_n(&w.wake_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&w.wake_seq, prev + 1, __ATOMIC_RELEASE);
}

i64 FutexWakeKey(const FutexKey& key, u32 max_wake, u32 bitset)
{
    if (max_wake == 0 || bitset == 0)
        return 0;
    u32 to_wake[kFutexMaxWaiters];
    u32 woken = 0;

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_futex_lock);
    for (u64 i = 0; i < kFutexMaxWaiters && woken < max_wake; ++i)
    {
        FutexWaiter& w = g_futex_waiters[i];
        if ((w.bitset & bitset) == 0 || !FutexWaiterMatches(w, key))
            continue;
        FutexMarkWokenLocked(w);
        to_wake[woken++] = static_cast<u32>(i);
    }
    sync::SpinLockRelease(g_futex_lock, flags);

    for (u32 i = 0; i < woken; ++i)
        (void)sched::WaitQueueWakeAll(&g_futex_waiters[to_wake[i]].wq);
    return static_cast<i64>(woken);
}

u64 MsToTicksCeil(u64 ms)
{
    if (ms == 0)
        return 0;
    const u64 q = ms / 10;
    const u64 r = ms % 10;
    return q + (r != 0 ? 1 : 0);
}

u64 NsToTicksCeil(u64 ns)
{
    if (ns == 0)
        return 0;
    constexpr u64 kNsPerTick = 10'000'000ULL; // 100 Hz timer tick
    const u64 q = ns / kNsPerTick;
    const u64 r = ns % kNsPerTick;
    return q + (r != 0 ? 1 : 0);
}

bool MatchProcSelfOrPidExe(const char* path, u64 pid)
{
    if (path == nullptr)
        return false;
    const char kSelf[] = "/proc/self/exe";
    bool self_match = true;
    for (u64 i = 0; i < sizeof(kSelf); ++i)
    {
        if (path[i] != kSelf[i])
        {
            self_match = false;
            break;
        }
    }
    if (self_match)
        return true;

    const char kProc[] = "/proc/";
    for (u64 i = 0; i < 6; ++i)
    {
        if (path[i] != kProc[i])
            return false;
    }
    u64 idx = 6;
    if (path[idx] < '0' || path[idx] > '9')
        return false;
    u64 parsed = 0;
    while (path[idx] >= '0' && path[idx] <= '9')
    {
        const u64 digit = static_cast<u64>(path[idx] - '0');
        if (parsed > (0xFFFFFFFFFFFFFFFFULL - digit) / 10)
            return false;
        parsed = parsed * 10 + digit;
        ++idx;
    }
    if (parsed != pid)
        return false;
    return path[idx] == '/' && path[idx + 1] == 'e' && path[idx + 2] == 'x' && path[idx + 3] == 'e' &&
           path[idx + 4] == '\0';
}

i32 SignExtend12(u32 v)
{
    v &= 0xFFFu;
    if ((v & 0x800u) != 0)
        return static_cast<i32>(v | 0xFFFFF000u);
    return static_cast<i32>(v);
}

} // namespace

// The user-visible end of a thread: zero *clear_child_tid and wake one futex
// waiter (pthread_join), and give back the thread's sigaltstack row. Runs once
// per thread, on the thread itself, for exit(2) and for every kind of kill
// (sched.cpp FinalizeCurrentCancellation). May sleep: the user page can be
// copy-on-write.
void LinuxOnThreadExitClearTid()
{
    sched::Task* self = sched::CurrentTask();
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return;
    // The process's fork-inherited sigaltstack and sibling rows are untouched.
    LinuxSignalReleaseThread(proc->pid, sched::CurrentTaskId());

    const u64 ctid_va = sched::SchedLinuxClearChildTid(self);
    sched::SchedLinuxClearChildTidStore(self, 0);
    // Linux mm_release(): nobody is left to join the last thread.
    if (ctid_va == 0 || ctid_va >= kMiscUserHalfMaxExclusive || (ctid_va & 3u) != 0 ||
        sched::SchedProcessReadyForExec(proc))
        return;
    const u32 zero = 0;
    (void)mm::CopyToUser(reinterpret_cast<void*>(ctid_va), &zero, sizeof(zero));
    (void)LinuxFutexWakeAddress(proc, ctid_va, 1);
}

i64 DoSetTidAddress(u64 user_tid_ptr)
{
    sched::SchedLinuxClearChildTidStore(sched::CurrentTask(), user_tid_ptr);
    return static_cast<i64>(sched::CurrentTaskId());
}

// Linux: readlink(path, buf, bufsiz). Handles /proc/self/exe and
// /proc/<pid>/exe directly, and delegates /proc/self/fd/<N> + VFS
// symlinks to LinuxResolveReadlink (syscall_file.cpp).
i64 DoReadlink(u64 user_path, u64 user_buf, u64 bufsiz)
{
    // Linux SYSCALL_DEFINE3(readlink, ..., int, bufsiz) / do_readlinkat:
    // narrow the register to 32-bit signed `int`, reject <= 0 with -EINVAL
    // before copying the path or touching the filesystem, and bound the copy
    // by the narrowed count.
    const i32 bufsiz32 = static_cast<i32>(bufsiz);
    if (bufsiz32 <= 0)
        return kEINVAL;
    const u64 max_bytes = static_cast<u64>(bufsiz32);

    char path[256];
    const auto copy = mm::CopyUserCString(path, sizeof(path), reinterpret_cast<const void*>(user_path));
    if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (copy.status == mm::UserStringCopyStatus::NoTerminator)
        return kENAMETOOLONG;

    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEINVAL;

    char out[256];
    u64 out_len = 0;
    if (MatchProcSelfOrPidExe(path, p->pid))
    {
        const char* label = (p->linux_task_name[0] != '\0') ? p->linux_task_name : p->name;
        if (label == nullptr || label[0] == '\0')
            return kEINVAL;
        if (label[0] != '/')
            out[out_len++] = '/';
        const char* n = label;
        while (*n != '\0' && out_len + 1 < sizeof(out))
            out[out_len++] = *n++;
    }
    else
    {
        const i64 resolved = LinuxResolveReadlink(p, path, out, sizeof(out));
        if (resolved < 0)
            return resolved;
        out_len = static_cast<u64>(resolved);
    }

    const u64 to_copy = (out_len < max_bytes) ? out_len : max_bytes;
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), out, to_copy))
        return kEFAULT;
    return static_cast<i64>(to_copy);
}

// FUTEX_WAKE on a word of the calling process `proc`. Not for FUTEX_PRIVATE.
i64 LinuxFutexWakeAddress(core::Process* proc, u64 uaddr, u32 max_wake, u32 bitset)
{
    if (proc == nullptr || max_wake == 0 || bitset == 0)
        return 0;
    return FutexWakeKey(FutexKeyOf(proc, uaddr, /*is_private=*/false), max_wake, bitset);
}

// Linux: futex(uaddr, op, val, timeout/val2, uaddr2, val3).
// Real WaitQueue-backed blocking futex supporting WAIT, WAKE, REQUEUE,
// CMP_REQUEUE, WAKE_OP, WAIT_BITSET, WAKE_BITSET with relative/absolute
// timeouts, bitset filtering, and signal/task cancellation.
i64 DoFutex(u64 uaddr, u64 op, u64 val, u64 timeout, u64 uaddr2, u64 val3)
{
    constexpr u64 kFutexWait = 0;
    constexpr u64 kFutexWake = 1;
    constexpr u64 kFutexRequeue = 3;
    constexpr u64 kFutexCmpRequeue = 4;
    constexpr u64 kFutexWakeOp = 5;
    constexpr u64 kFutexWaitBitset = 9;
    constexpr u64 kFutexWakeBitset = 10;
    constexpr u64 kFutexOpMask = 0x7F;
    constexpr u64 kFutexPrivateFlag = 0x80;
    constexpr u64 kFutexClockRealtime = 0x100;
    constexpr u32 kFutexBitsetAny = 0xFFFFFFFFu;

    if (uaddr == 0 || (uaddr & 3u) != 0 || uaddr >= kMiscUserHalfMaxExclusive)
        return kEINVAL;

    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEINVAL;

    const u64 base_op = op & kFutexOpMask;
    const bool is_private = (op & kFutexPrivateFlag) != 0;

    if (base_op == kFutexWait || base_op == kFutexWaitBitset)
    {
        const u32 bitset = (base_op == kFutexWaitBitset) ? static_cast<u32>(val3) : kFutexBitsetAny;
        if (bitset == 0)
            return kEINVAL;

        bool has_timeout = false;
        u64 deadline_tick = 0;
        if (timeout != 0)
        {
            struct Timespec
            {
                i64 tv_sec;
                i64 tv_nsec;
            } ts{};
            if (!mm::CopyFromUser(&ts, reinterpret_cast<const void*>(timeout), sizeof(ts)))
                return kEFAULT;
            if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1'000'000'000LL)
                return kEINVAL;
            has_timeout = true;
            u64 rel_ticks = 0;
            if (base_op == kFutexWait)
            {
                // Relative timeout.
                const u64 sec_ticks = (static_cast<u64>(ts.tv_sec) > (0xFFFFFFFFFFFFFFFFULL / 100))
                                          ? 0x7FFFFFFFFFFFFFFFULL
                                          : static_cast<u64>(ts.tv_sec) * 100;
                const u64 nsec_ticks = NsToTicksCeil(static_cast<u64>(ts.tv_nsec));
                rel_ticks =
                    (sec_ticks > 0x7FFFFFFFFFFFFFFFULL - nsec_ticks) ? 0x7FFFFFFFFFFFFFFFULL : sec_ticks + nsec_ticks;
            }
            else
            {
                // FUTEX_WAIT_BITSET uses an absolute deadline (CLOCK_MONOTONIC or CLOCK_REALTIME).
                (void)kFutexClockRealtime;
                const u64 now_ns = NowNs();
                const u64 target_ns =
                    (static_cast<u64>(ts.tv_sec) > (0xFFFFFFFFFFFFFFFFULL / 1'000'000'000ULL))
                        ? 0xFFFFFFFFFFFFFFFFULL
                        : static_cast<u64>(ts.tv_sec) * 1'000'000'000ULL + static_cast<u64>(ts.tv_nsec);
                if (target_ns <= now_ns)
                    rel_ticks = 0;
                else
                    rel_ticks = NsToTicksCeil(target_ns - now_ns);
            }
            const u64 now_tick = sched::SchedNowTicks();
            deadline_tick =
                (rel_ticks > 0xFFFFFFFFFFFFFFFFULL - now_tick) ? 0xFFFFFFFFFFFFFFFFULL : now_tick + rel_ticks;
        }

        // Fast check before claiming a waiter slot avoids lock traffic on
        // the common uncontended mismatch path.
        u32 cur = 0;
        if (!mm::CopyFromUser(&cur, reinterpret_cast<const void*>(uaddr), sizeof(cur)))
            return kEFAULT;
        if (cur != static_cast<u32>(val))
            return kEAGAIN;
        if (has_timeout && deadline_tick <= sched::SchedNowTicks())
            return kFutexEtimedout;

        // Claim a waiter slot BEFORE re-reading *uaddr so a concurrent
        // FUTEX_WAKE racing our CopyFromUser cannot be lost.
        const FutexKey key = FutexKeyOf(p, uaddr, is_private);
        u64 slot_idx = kFutexMaxWaiters;
        u64 observed = 0;
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(g_futex_lock);
            for (u64 i = 0; i < kFutexMaxWaiters; ++i)
            {
                if (!g_futex_waiters[i].in_use)
                {
                    FutexWaiter& w = g_futex_waiters[i];
                    w.in_use = true;
                    w.active = true;
                    w.woken = false;
                    w.key = key;
                    w.as = p->as;
                    w.uaddr = uaddr;
                    w.bitset = bitset;
                    observed = __atomic_load_n(&w.wake_seq, __ATOMIC_ACQUIRE);
                    slot_idx = i;
                    break;
                }
            }
            sync::SpinLockRelease(g_futex_lock, flags);
        }
        if (slot_idx == kFutexMaxWaiters)
            return kENOMEM;

        // Authoritative value check after registration (outside spinlock).
        if (!mm::CopyFromUser(&cur, reinterpret_cast<const void*>(uaddr), sizeof(cur)))
        {
            bool cascade_wake = false;
            {
                const sync::IrqFlags flags = sync::SpinLockAcquire(g_futex_lock);
                cascade_wake = g_futex_waiters[slot_idx].woken;
                g_futex_waiters[slot_idx].active = false;
                g_futex_waiters[slot_idx].in_use = false;
                sync::SpinLockRelease(g_futex_lock, flags);
            }
            if (cascade_wake)
                (void)FutexWakeKey(key, 1, bitset);
            return kEFAULT;
        }
        if (cur != static_cast<u32>(val))
        {
            bool cascade_wake = false;
            {
                const sync::IrqFlags flags = sync::SpinLockAcquire(g_futex_lock);
                cascade_wake = g_futex_waiters[slot_idx].woken;
                g_futex_waiters[slot_idx].active = false;
                g_futex_waiters[slot_idx].in_use = false;
                sync::SpinLockRelease(g_futex_lock, flags);
            }
            if (cascade_wake)
                (void)FutexWakeKey(key, 1, bitset);
            return kEAGAIN;
        }

        // Block until explicitly woken, timed out, or cancelled.
        FutexWaiter& slot = g_futex_waiters[slot_idx];
        for (;;)
        {
            u64 step_ticks = 20; // 200 ms chunk for unbounded waits
            if (has_timeout)
            {
                const u64 now_tick = sched::SchedNowTicks();
                if (now_tick >= deadline_tick)
                {
                    bool was_woken = false;
                    const sync::IrqFlags flags = sync::SpinLockAcquire(g_futex_lock);
                    was_woken = slot.woken;
                    slot.active = false;
                    slot.in_use = false;
                    sync::SpinLockRelease(g_futex_lock, flags);
                    return was_woken ? 0 : kFutexEtimedout;
                }
                const u64 remaining = deadline_tick - now_tick;
                step_ticks = remaining < 20 ? remaining : 20;
            }

            const sched::WaitQueueBlockResult wr = sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(
                &slot.wq, &slot.wake_seq, observed, step_ticks);

            const sync::IrqFlags flags = sync::SpinLockAcquire(g_futex_lock);
            if (slot.woken)
            {
                slot.active = false;
                slot.in_use = false;
                sync::SpinLockRelease(g_futex_lock, flags);
                return 0;
            }
            if (wr == sched::WaitQueueBlockResult::Cancelled)
            {
                slot.active = false;
                slot.in_use = false;
                sync::SpinLockRelease(g_futex_lock, flags);
                return kEINTR;
            }
            if (!FutexWaiterKeyHolds(slot))
            {
                // Wakes for this word no longer find the row. End the wait like
                // a spurious wake-up: the program reads the word again.
                slot.active = false;
                slot.in_use = false;
                sync::SpinLockRelease(g_futex_lock, flags);
                return 0;
            }
            observed = __atomic_load_n(&slot.wake_seq, __ATOMIC_ACQUIRE);
            sync::SpinLockRelease(g_futex_lock, flags);
        }
    }

    if (base_op == kFutexWake || base_op == kFutexWakeBitset)
    {
        const u32 bitset = (base_op == kFutexWakeBitset) ? static_cast<u32>(val3) : kFutexBitsetAny;
        if (bitset == 0)
            return kEINVAL;
        const i32 count_signed = static_cast<i32>(val);
        if (count_signed <= 0)
            return 0;
        return FutexWakeKey(FutexKeyOf(p, uaddr, is_private), static_cast<u32>(count_signed), bitset);
    }

    if (base_op == kFutexRequeue || base_op == kFutexCmpRequeue)
    {
        if (uaddr2 == 0 || (uaddr2 & 3u) != 0 || uaddr2 >= kMiscUserHalfMaxExclusive)
            return kEINVAL;
        if (base_op == kFutexCmpRequeue)
        {
            u32 cur = 0;
            if (!mm::CopyFromUser(&cur, reinterpret_cast<const void*>(uaddr), sizeof(cur)))
                return kEFAULT;
            if (cur != static_cast<u32>(val3))
                return kEAGAIN;
        }
        const u32 max_wake = static_cast<i32>(val) > 0 ? static_cast<u32>(val) : 0u;
        const u32 max_requeue = static_cast<i32>(timeout) > 0 ? static_cast<u32>(timeout) : 0u;
        u32 to_wake[kFutexMaxWaiters];
        u32 to_wake_count = 0;
        u32 woken = 0;
        u32 requeued = 0;
        const FutexKey from = FutexKeyOf(p, uaddr, is_private);
        const FutexKey to = FutexKeyOf(p, uaddr2, is_private);

        const sync::IrqFlags flags = sync::SpinLockAcquire(g_futex_lock);
        for (u64 i = 0; i < kFutexMaxWaiters; ++i)
        {
            FutexWaiter& w = g_futex_waiters[i];
            if (!FutexWaiterMatches(w, from))
                continue;
            if (woken < max_wake)
            {
                FutexMarkWokenLocked(w);
                to_wake[to_wake_count++] = static_cast<u32>(i);
                ++woken;
            }
            else if (requeued < max_requeue)
            {
                if (w.as == p->as)
                {
                    w.key = to;
                    w.uaddr = uaddr2;
                }
                else
                {
                    // Where another process maps the second word is unknown, so
                    // the row could not be checked later. Wake it instead: a
                    // futex wait may always end early.
                    FutexMarkWokenLocked(w);
                    to_wake[to_wake_count++] = static_cast<u32>(i);
                }
                ++requeued;
            }
            else
            {
                break;
            }
        }
        sync::SpinLockRelease(g_futex_lock, flags);

        for (u32 i = 0; i < to_wake_count; ++i)
            (void)sched::WaitQueueWakeAll(&g_futex_waiters[to_wake[i]].wq);
        return static_cast<i64>(base_op == kFutexCmpRequeue ? (woken + requeued) : woken);
    }

    if (base_op == kFutexWakeOp)
    {
        if (uaddr2 == 0 || (uaddr2 & 3u) != 0 || uaddr2 >= kMiscUserHalfMaxExclusive)
            return kEINVAL;
        const u32 encoded = static_cast<u32>(val3);
        const u32 op_code = (encoded >> 28) & 0xFu;
        const u32 cmp_code = (encoded >> 24) & 0xFu;
        i32 oparg = SignExtend12((encoded >> 12) & 0xFFFu);
        const i32 cmparg = SignExtend12(encoded & 0xFFFu);
        if ((op_code & 0x8u) != 0)
        {
            const u32 shift = static_cast<u32>(oparg) & 31u;
            oparg = static_cast<i32>(1u << shift);
        }

        u32 oldval = 0;
        if (!mm::CopyFromUser(&oldval, reinterpret_cast<const void*>(uaddr2), sizeof(oldval)))
            return kEFAULT;
        u32 newval = oldval;
        switch (op_code & 0x7u)
        {
        case 0: // FUTEX_OP_SET
            newval = static_cast<u32>(oparg);
            break;
        case 1: // FUTEX_OP_ADD
            newval = oldval + static_cast<u32>(oparg);
            break;
        case 2: // FUTEX_OP_OR
            newval = oldval | static_cast<u32>(oparg);
            break;
        case 3: // FUTEX_OP_ANDN
            newval = oldval & ~static_cast<u32>(oparg);
            break;
        case 4: // FUTEX_OP_XOR
            newval = oldval ^ static_cast<u32>(oparg);
            break;
        default:
            return kENOSYS;
        }
        if (!mm::CopyToUser(reinterpret_cast<void*>(uaddr2), &newval, sizeof(newval)))
            return kEFAULT;

        const u32 wake1 = static_cast<i32>(val) > 0 ? static_cast<u32>(val) : 0u;
        const u32 wake2 = static_cast<i32>(timeout) > 0 ? static_cast<u32>(timeout) : 0u;
        i64 total = FutexWakeKey(FutexKeyOf(p, uaddr, is_private), wake1, kFutexBitsetAny);

        const i32 old_s = static_cast<i32>(oldval);
        bool cmp_ok = false;
        switch (cmp_code)
        {
        case 0:
            cmp_ok = (old_s == cmparg);
            break;
        case 1:
            cmp_ok = (old_s != cmparg);
            break;
        case 2:
            cmp_ok = (old_s < cmparg);
            break;
        case 3:
            cmp_ok = (old_s <= cmparg);
            break;
        case 4:
            cmp_ok = (old_s > cmparg);
            break;
        case 5:
            cmp_ok = (old_s >= cmparg);
            break;
        default:
            return kENOSYS;
        }
        if (cmp_ok && wake2 > 0)
            total += FutexWakeKey(FutexKeyOf(p, uaddr2, is_private), wake2, kFutexBitsetAny);
        return total;
    }

    return kENOSYS;
}

// Linux: getrandom(buf, count, flags), from the kernel random pool. The flag
// rules and their order are those of v6.12 drivers/char/random.c. A request
// above 256 bytes ends early, with the count so far, at a deliverable signal,
// a kill or an unwritable page. RandomFillUser keeps interrupts on for the bulk
// of the work, so the length a program asks for does not hold up the CPU.
i64 DoGetRandom(u64 user_buf, u64 count, u64 flags)
{
    constexpr u32 kGrndNonblock = 1;
    constexpr u32 kGrndRandom = 2;
    constexpr u32 kGrndInsecure = 4;
    constexpr u64 kMaxBytes = (u64{32} << 20) - 1; // getrandom(2)

    const u32 f = static_cast<u32>(flags); // `unsigned int` in the Linux ABI
    if ((f & ~(kGrndNonblock | kGrndRandom | kGrndInsecure)) != 0)
        return kEINVAL;
    if ((f & kGrndRandom) != 0 && (f & kGrndInsecure) != 0)
        return kEINVAL;
    if (!core::RandomIsSeeded() && (f & kGrndInsecure) == 0)
    {
        if ((f & kGrndNonblock) != 0)
            return kEAGAIN;
        // GAP: Linux waits here until the pool is seeded - revisit when every supported machine has an entropy
        // source; today one without any would wait for ever.
        KLOG_ONCE_WARN("linux/random", "getrandom served from an unseeded pool");
    }
    if (count > kMaxBytes)
        count = kMaxBytes;

    if (count == 0)
        return 0;
    const u64 done = core::RandomFillUser(
        user_buf, count,
        [] { return sched::SchedCurrentTaskKillPending() || LinuxWaitInterrupted(core::CurrentProcess()); });
    return done != 0 ? static_cast<i64>(done) : kEFAULT;
}

// Linux: sysinfo(info). Fills the kernel's current memory + uptime
// + load info. mem_unit=4096 so callers reading totalram*mem_unit
// see real bytes.
i64 DoSysinfo(u64 user_info)
{
    if (user_info == 0)
        return kEFAULT;
    struct Info
    {
        i64 uptime;
        u64 loads[3];
        u64 totalram;
        u64 freeram;
        u64 sharedram;
        u64 bufferram;
        u64 totalswap;
        u64 freeswap;
        u16 procs;
        u16 pad;
        u64 totalhigh;
        u64 freehigh;
        u32 mem_unit;
        u8 pad2[4];
    } info;
    info.uptime = static_cast<i64>(BoottimeNowNs() / 1'000'000'000ull);
    info.loads[0] = 0;
    info.loads[1] = 0;
    info.loads[2] = 0;
    info.totalram = mm::TotalFrames();
    info.freeram = mm::FreeFramesCount();
    info.sharedram = 0;
    info.bufferram = 0;
    info.totalswap = 0;
    info.freeswap = 0;
    info.totalhigh = 0;
    info.freehigh = 0;
    info.procs = 1;
    info.pad = 0;
    info.mem_unit = 4096;
    for (u64 i = 0; i < sizeof(info.pad2); ++i)
        info.pad2[i] = 0;
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_info), &info, sizeof(info)))
        return kEFAULT;
    return 0;
}

// Linux: getrusage(who, usage). Returns resource-usage stats.
namespace
{
constexpr i64 kRusageSelf = 0;
constexpr i64 kRusageChildren = -1;
constexpr i64 kRusageThread = 1;
} // namespace

i64 DoGetrusage(u64 who, u64 user_buf)
{
    if (user_buf == 0)
        return kEFAULT;
    const i64 who_signed = static_cast<i64>(who);
    if (who_signed != kRusageSelf && who_signed != kRusageChildren && who_signed != kRusageThread)
        return kEINVAL;

    struct Rusage
    {
        i64 ru_utime_sec, ru_utime_usec;
        i64 ru_stime_sec, ru_stime_usec;
        i64 ru_pad[14];
    } ru;
    ru.ru_utime_sec = 0;
    ru.ru_utime_usec = 0;
    ru.ru_stime_sec = 0;
    ru.ru_stime_usec = 0;
    for (u64 i = 0; i < 14; ++i)
        ru.ru_pad[i] = 0;
    // CPU ticks (100 Hz scheduler tick) from the per-task / per-process
    // utime-stime accounting: SELF = whole process, THREAD = calling task,
    // CHILDREN = reaped descendants (Linux cutime / cstime).
    u64 utime_ticks = 0;
    u64 stime_ticks = 0;
    if (who_signed == kRusageThread)
    {
        sched::SchedCurrentTaskCpuTicks(&utime_ticks, &stime_ticks);
    }
    else
    {
        core::LinuxCpuTimes cpu{};
        core::ProcessLinuxCpuTimes(core::CurrentProcess(), &cpu);
        utime_ticks = who_signed == kRusageChildren ? cpu.cutime_ticks : cpu.utime_ticks;
        stime_ticks = who_signed == kRusageChildren ? cpu.cstime_ticks : cpu.stime_ticks;
    }
    const u64 utime_us = utime_ticks * (sched::kSchedTickNs / 1000ull);
    const u64 stime_us = stime_ticks * (sched::kSchedTickNs / 1000ull);
    ru.ru_utime_sec = static_cast<i64>(utime_us / 1'000'000ull);
    ru.ru_utime_usec = static_cast<i64>(utime_us % 1'000'000ull);
    ru.ru_stime_sec = static_cast<i64>(stime_us / 1'000'000ull);
    ru.ru_stime_usec = static_cast<i64>(stime_us % 1'000'000ull);
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), &ru, sizeof(ru)))
        return kEFAULT;
    return 0;
}

// Linux: poll(fds, nfds, timeout_ms). Real blocking poll over
// LinuxFdEpollReady + the shared LinuxPollEventWq sequence waitqueue.
namespace
{
constexpr u32 kPollIn = 0x0001u;
constexpr u32 kPollOut = 0x0004u;
constexpr u32 kPollErr = 0x0008u;
constexpr u32 kPollHup = 0x0010u;
constexpr i16 kPollNval = 0x0020;
constexpr u64 kPollMaxFds = 64;

i64 SleepPollTimeoutMs(i64 timeout_ms)
{
    if (timeout_ms <= 0)
        return 0;
    const u64 ticks = MsToTicksCeil(static_cast<u64>(timeout_ms));
    const u64 now = sched::SchedNowTicks();
    const u64 deadline = (ticks > 0xFFFFFFFFFFFFFFFFULL - now) ? 0xFFFFFFFFFFFFFFFFULL : now + ticks;
    while (true)
    {
        const u64 cur = sched::SchedNowTicks();
        if (cur >= deadline)
            return 0;
        const u64 rem = deadline - cur;
        u64 step = rem < 20 ? rem : 20;
        const u64 observed = LinuxPollEventSequenceSnapshot();
        if (core::Process* p = core::CurrentProcess(); p != nullptr)
        {
            if (LinuxWaitInterrupted(p))
                return kEINTR;
            step = LinuxWaitClampTicks(p, deadline, step);
        }
        const sched::WaitQueueBlockResult wr = sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(
            LinuxPollEventWq(), LinuxPollEventSequenceAddress(), observed, step);
        if (wr == sched::WaitQueueBlockResult::Cancelled)
            return kEINTR;
    }
}

i64 DoSelectCommon(u64 nfds, u64 user_rfds, u64 user_wfds, u64 user_efds, i64 timeout_ms)
{
    constexpr u64 kSelectMaxFds = 1024;
    if (nfds > kSelectMaxFds)
        return kEINVAL;

    if (nfds == 0)
    {
        return SleepPollTimeoutMs(timeout_ms);
    }

    const u64 word_count = (nfds + 63) / 64;
    const u64 byte_count = word_count * sizeof(u64);
    u64 r_in[16]{};
    u64 w_in[16]{};
    u64 e_in[16]{};
    if (user_rfds != 0 && !mm::CopyFromUser(r_in, reinterpret_cast<const void*>(user_rfds), byte_count))
        return kEFAULT;
    if (user_wfds != 0 && !mm::CopyFromUser(w_in, reinterpret_cast<const void*>(user_wfds), byte_count))
        return kEFAULT;
    if (user_efds != 0 && !mm::CopyFromUser(e_in, reinterpret_cast<const void*>(user_efds), byte_count))
        return kEFAULT;

    core::Process* p = core::CurrentProcess();
    constexpr u64 kFdCap = sizeof(core::Process::linux_fds) / sizeof(core::Process::LinuxFd);

    const bool infinite = (timeout_ms < 0);
    const bool nonblocking = (timeout_ms == 0);
    u64 deadline_tick = 0;
    if (!infinite && !nonblocking)
    {
        const u64 ticks = MsToTicksCeil(static_cast<u64>(timeout_ms));
        const u64 now = sched::SchedNowTicks();
        deadline_tick = (ticks > 0xFFFFFFFFFFFFFFFFULL - now) ? 0xFFFFFFFFFFFFFFFFULL : now + ticks;
    }

    u64 r_out[16]{};
    u64 w_out[16]{};
    u64 e_out[16]{};

    while (true)
    {
        const u64 observed = LinuxPollEventSequenceSnapshot();
        for (u64 i = 0; i < word_count; ++i)
        {
            r_out[i] = 0;
            w_out[i] = 0;
            e_out[i] = 0;
        }
        i64 ready_bits = 0;
        u64 step = 10;
        for (u64 fd = 0; fd < nfds; ++fd)
        {
            const u64 w = fd / 64;
            const u64 bit = 1ULL << (fd % 64);
            const bool want_r = (user_rfds != 0) && ((r_in[w] & bit) != 0);
            const bool want_w = (user_wfds != 0) && ((w_in[w] & bit) != 0);
            const bool want_e = (user_efds != 0) && ((e_in[w] & bit) != 0);
            if (!want_r && !want_w && !want_e)
                continue;
            if (p == nullptr || fd >= kFdCap)
                return kEBADF;
            const u64 masked_fd = util::MaskedIndex(fd, kFdCap);
            core::LinuxFdAcquired acquired{};
            if (!core::LinuxFdAcquire(p, static_cast<u32>(masked_fd), 0, &acquired))
                return kEBADF;
            u32 interest = 0;
            if (want_r)
                interest |= kPollIn;
            if (want_w)
                interest |= kPollOut;
            if (want_e)
                interest |= kPollErr | kPollHup;
            const u32 got = LinuxFdEpollReady(acquired, interest, p);
            step = LinuxFdPollStepTicks(acquired, interest, step);
            core::LinuxFdAcquiredRelease(&acquired);
            if (want_r && (got & (kPollIn | kPollHup | kPollErr)) != 0)
            {
                r_out[w] |= bit;
                ++ready_bits;
            }
            if (want_w && (got & (kPollOut | kPollErr)) != 0)
            {
                w_out[w] |= bit;
                ++ready_bits;
            }
            if (want_e && (got & (kPollErr | kPollHup)) != 0)
            {
                e_out[w] |= bit;
                ++ready_bits;
            }
        }

        if (ready_bits > 0 || nonblocking)
        {
            if (user_rfds != 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_rfds), r_out, byte_count))
                return kEFAULT;
            if (user_wfds != 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_wfds), w_out, byte_count))
                return kEFAULT;
            if (user_efds != 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_efds), e_out, byte_count))
                return kEFAULT;
            return ready_bits;
        }

        if (!infinite)
        {
            const u64 now = sched::SchedNowTicks();
            if (now >= deadline_tick)
            {
                if (user_rfds != 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_rfds), r_out, byte_count))
                    return kEFAULT;
                if (user_wfds != 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_wfds), w_out, byte_count))
                    return kEFAULT;
                if (user_efds != 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_efds), e_out, byte_count))
                    return kEFAULT;
                return 0;
            }
            const u64 remaining = deadline_tick - now;
            step = remaining < step ? remaining : step;
        }
        if (core::Process* sp = core::CurrentProcess(); sp != nullptr)
        {
            if (LinuxWaitInterrupted(sp))
                return kEINTR;
            step = LinuxWaitClampTicks(sp, infinite ? ~u64{0} : deadline_tick, step);
        }

        const sched::WaitQueueBlockResult wr = sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(
            LinuxPollEventWq(), LinuxPollEventSequenceAddress(), observed, step);
        if (wr == sched::WaitQueueBlockResult::Cancelled)
            return kEINTR;
    }
}

} // namespace

i64 DoPoll(u64 user_fds, u64 nfds, i64 timeout_ms)
{
    // Linux poll(2) passes timeout as a signed 32-bit int; sign-extend from
    // 32 bits so callers passing -1 in edx (0xFFFFFFFF) are treated as infinite.
    const i64 signed_timeout = static_cast<i64>(static_cast<i32>(timeout_ms));
    if (nfds == 0)
    {
        // POSIX sleep idiom when timeout_ms > 0; immediate 0 when
        // timeout_ms <= 0 (also preserves synxtest/synfull zero-arg probes).
        return SleepPollTimeoutMs(signed_timeout);
    }
    if (user_fds == 0)
        return kEFAULT;
    if (nfds > kPollMaxFds)
        return kEINVAL;

    struct PollFd
    {
        i32 fd;
        i16 events;
        i16 revents;
    } fds[kPollMaxFds]{};
    if (!mm::CopyFromUser(&fds[0], reinterpret_cast<const void*>(user_fds), nfds * sizeof(PollFd)))
        return kEFAULT;

    core::Process* p = core::CurrentProcess();
    constexpr u64 kFdCap = sizeof(core::Process::linux_fds) / sizeof(core::Process::LinuxFd);

    const bool infinite = (signed_timeout < 0);
    const bool nonblocking = (signed_timeout == 0);
    u64 deadline_tick = 0;
    if (!infinite && !nonblocking)
    {
        const u64 ticks = MsToTicksCeil(static_cast<u64>(signed_timeout));
        const u64 now = sched::SchedNowTicks();
        deadline_tick = (ticks > 0xFFFFFFFFFFFFFFFFULL - now) ? 0xFFFFFFFFFFFFFFFFULL : now + ticks;
    }

    while (true)
    {
        const u64 observed = LinuxPollEventSequenceSnapshot();
        i64 ready = 0;
        u64 step = 10; // 100 ms fallback chunk matching epoll_wait
        for (u64 i = 0; i < nfds; ++i)
        {
            fds[i].revents = 0;
            if (fds[i].fd < 0)
                continue;
            if (p == nullptr || static_cast<u64>(fds[i].fd) >= kFdCap)
            {
                fds[i].revents = kPollNval;
                ++ready;
                continue;
            }
            // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
            const u64 masked_fd = util::MaskedIndex(static_cast<u64>(fds[i].fd), kFdCap);
            core::LinuxFdAcquired acquired{};
            if (!core::LinuxFdAcquire(p, static_cast<u32>(masked_fd), 0, &acquired))
            {
                fds[i].revents = kPollNval;
                ++ready;
                continue;
            }
            // Reuse epoll's readiness predicate: POLLIN / POLLOUT / POLLERR /
            // POLLHUP match EPOLLIN / EPOLLOUT / EPOLLERR / EPOLLHUP.
            const u32 want = (static_cast<u32>(fds[i].events) & (kPollIn | kPollOut)) | kPollErr | kPollHup;
            const u32 got = LinuxFdEpollReady(acquired, want, p);
            step = LinuxFdPollStepTicks(acquired, want, step);
            if (got != 0)
            {
                fds[i].revents = static_cast<i16>(got);
                ++ready;
            }
            core::LinuxFdAcquiredRelease(&acquired);
        }

        if (ready > 0 || nonblocking)
        {
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_fds), &fds[0], nfds * sizeof(PollFd)))
                return kEFAULT;
            return ready;
        }

        if (!infinite)
        {
            const u64 now = sched::SchedNowTicks();
            if (now >= deadline_tick)
            {
                if (!mm::CopyToUser(reinterpret_cast<void*>(user_fds), &fds[0], nfds * sizeof(PollFd)))
                    return kEFAULT;
                return 0;
            }
            const u64 remaining = deadline_tick - now;
            step = remaining < step ? remaining : step;
        }

        // Nothing ready: a handled signal (or an expiring timer's) ends the
        // wait with -EINTR; otherwise block no later than the next real-time
        // timer deadline.
        if (p != nullptr)
        {
            if (LinuxWaitInterrupted(p))
                return kEINTR;
            step = LinuxWaitClampTicks(p, infinite ? ~u64{0} : deadline_tick, step);
        }
        const sched::WaitQueueBlockResult wr = sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(
            LinuxPollEventWq(), LinuxPollEventSequenceAddress(), observed, step);
        if (wr == sched::WaitQueueBlockResult::Cancelled)
            return kEINTR;
    }
}

// Linux: select(nfds, rfds, wfds, efds, timeout).
i64 DoSelect(u64 nfds, u64 rfds, u64 wfds, u64 efds, u64 timeout)
{
    i64 timeout_ms = -1;
    if (timeout != 0)
    {
        struct Timeval
        {
            i64 tv_sec;
            i64 tv_usec;
        } tv{};
        if (!mm::CopyFromUser(&tv, reinterpret_cast<const void*>(timeout), sizeof(tv)))
            return kEFAULT;
        if (tv.tv_sec < 0 || tv.tv_usec < 0 || tv.tv_usec >= 1'000'000LL)
            return kEINVAL;
        if (tv.tv_sec == 0 && tv.tv_usec == 0)
        {
            timeout_ms = 0;
        }
        else if (tv.tv_sec > 0x0000'0000'7FFF'FFFFLL / 1000)
        {
            timeout_ms = 0x0000'0000'7FFF'FFFFLL;
        }
        else
        {
            timeout_ms = tv.tv_sec * 1000 + (tv.tv_usec + 999) / 1000;
        }
    }
    return DoSelectCommon(nfds, rfds, wfds, efds, timeout_ms);
}

// Linux: getdents64(fd, buf, count). Reads as many linux_dirent64
// records as fit in the user buffer from a directory fd opened
// via open(path) on a directory (state 11 routes to the win32
// directory-snapshot pool). Returns total bytes written, 0 at
// end of stream, or a negative errno.
//
// linux_dirent64 layout:
//   u64 d_ino
//   i64 d_off
//   u16 d_reclen
//   u8  d_type   (DT_DIR=4 / DT_REG=8 / DT_UNKNOWN=0)
//   char d_name[]  NUL-terminated, padded so d_reclen is a
//                  multiple of 8.
i64 DoGetdents64(u64 fd, u64 user_buf, u64 count)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    // Linux distinguishes "bad fd" from "fd is valid but not a
    // directory": getdents64 on a regular file / pipe / socket
    // returns -ENOTDIR, not -EBADF.
    if (acquired.snapshot.state == 2 && (LinuxDevPtsIsFd(acquired.snapshot) || LinuxCgroupIsFd(acquired.snapshot)))
    {
        core::LinuxFdIoGuard guard{};
        if (!core::LinuxFdIoGuardEnter(&acquired, &guard))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEBADF;
        }
        core::Process::LinuxFd snap{};
        if (!core::LinuxFdRefreshAcquired(p, static_cast<u32>(fd), &acquired, &guard, &snap))
        {
            core::LinuxFdIoGuardExit(&guard);
            core::LinuxFdAcquiredRelease(&acquired);
            return kEBADF;
        }
        u64 cursor = 0;
        if (!core::LinuxFdIoGuardGetOffset(&guard, &cursor))
        {
            core::LinuxFdIoGuardExit(&guard);
            core::LinuxFdAcquiredRelease(&acquired);
            return kEBADF;
        }
        const i64 got = LinuxDevPtsIsFd(snap) ? LinuxDevPtsGetdents64(snap, user_buf, count, &cursor)
                                              : LinuxCgroupGetdents64(snap, user_buf, count, &cursor);
        if (got > 0 && !core::LinuxFdIoGuardSetOffset(&guard, cursor))
        {
            core::LinuxFdIoGuardExit(&guard);
            core::LinuxFdAcquiredRelease(&acquired);
            return kEBADF;
        }
        core::LinuxFdIoGuardExit(&guard);
        core::LinuxFdAcquiredRelease(&acquired);
        return got;
    }
    if (acquired.snapshot.state != 11)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kENOTDIR;
    }
    core::LinuxFdIoGuard guard{};
    if (!core::LinuxFdIoGuardEnter(&acquired, &guard))
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }
    const u32 dslot = acquired.snapshot.first_cluster;
    if (dslot >= core::Process::kWin32DirCap)
    {
        core::LinuxFdIoGuardExit(&guard);
        core::LinuxFdAcquiredRelease(&acquired);
        return kEINVAL;
    }
    auto& dh = p->win32_dirs[dslot];
    if (!dh.in_use || dh.entries == nullptr)
    {
        core::LinuxFdIoGuardExit(&guard);
        core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }
    auto* entries = static_cast<fs::fat32::DirEntry*>(dh.entries);
    u8 stage[1024];
    u64 emitted = 0;
    u32 next_index = dh.next_index;
    while (next_index < dh.entry_count)
    {
        const auto& e = entries[next_index];
        // Compute name length (cap to 255 chars to fit in u16
        // d_reclen with the 19-byte header + NUL).
        u32 nlen = 0;
        while (nlen < sizeof(e.name) - 1 && e.name[nlen] != '\0')
            ++nlen;
        u32 record = 19 + nlen + 1;  // header(19) + name + NUL
        record = (record + 7) & ~7u; // align to 8
        if (emitted + record > count || emitted + record > sizeof(stage))
            break;
        u8* r = stage + emitted;
        const u64 d_ino = static_cast<u64>(e.first_cluster ? e.first_cluster : (next_index + 1));
        const i64 d_off = static_cast<i64>(next_index + 1);
        const u16 d_reclen = static_cast<u16>(record);
        const u8 d_type = (e.attributes & 0x10) ? 4 /*DT_DIR*/ : 8 /*DT_REG*/;
        for (u32 i = 0; i < 8; ++i)
            r[i] = static_cast<u8>((d_ino >> (i * 8)) & 0xFF);
        for (u32 i = 0; i < 8; ++i)
            r[8 + i] = static_cast<u8>((d_off >> (i * 8)) & 0xFF);
        r[16] = static_cast<u8>(d_reclen & 0xFF);
        r[17] = static_cast<u8>((d_reclen >> 8) & 0xFF);
        r[18] = d_type;
        for (u32 i = 0; i < nlen; ++i)
            r[19 + i] = static_cast<u8>(e.name[i]);
        r[19 + nlen] = 0;
        // Zero the alignment tail.
        for (u32 i = 19 + nlen + 1; i < record; ++i)
            r[i] = 0;
        emitted += record;
        ++next_index;
    }
    if (emitted == 0)
    {
        core::LinuxFdIoGuardExit(&guard);
        core::LinuxFdAcquiredRelease(&acquired);
        return 0;
    }
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), stage, emitted))
    {
        core::LinuxFdIoGuardExit(&guard);
        core::LinuxFdAcquiredRelease(&acquired);
        return kEFAULT;
    }
    dh.next_index = next_index;
    core::LinuxFdIoGuardExit(&guard);
    core::LinuxFdAcquiredRelease(&acquired);
    return static_cast<i64>(emitted);
}

// Linux: set_robust_list / get_robust_list. No robust-futex
// machinery — accept set as no-op, return success on get.
i64 DoSetRobustList(u64 head, u64 len)
{
    (void)head;
    (void)len;
    return 0;
}
i64 DoGetRobustList(u64 pid, u64 user_head_ptr, u64 user_len_ptr)
{
    (void)pid;
    (void)user_head_ptr;
    (void)user_len_ptr;
    return 0;
}

// Linux: arch_prctl(code, addr). musl's CRT plants the TLS anchor
// in FS.base via ARCH_SET_FS. ARCH_GET_FS reads it back.
// ARCH_SET_GS / ARCH_GET_GS are refused — exposing MSR_GS_BASE to
// user mode would alias our per-CPU area.
i64 DoArchPrctl(u64 code, u64 addr)
{
    // Canonical user-half ceiling — bit 47 set marks kernel-half on
    // x86_64. ARCH_SET_FS plants `addr` into MSR_FS_BASE; if the
    // process is allowed to plant a kernel address there, a single
    // `mov rax, [fs:0]` from ring 3 dereferences kernel memory via
    // the segment-base addition. SMEP/SMAP don't see this — the
    // addressing happens before the page walk's U-bit check decides
    // what to do — so the only place to gate is here, BEFORE the MSR
    // write commits.
    constexpr u64 kUserHalfMaxExclusive = ::duetos::mm::kUserCanonicalTopExclusive;
    switch (code)
    {
    case kArchSetFs:
        if (addr >= kUserHalfMaxExclusive)
            return kEINVAL;
        WriteMsr(kMsrFsBase, addr);
        return 0;
    case kArchGetFs:
    {
        u32 lo, hi;
        asm volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(kMsrFsBase));
        const u64 v = (static_cast<u64>(hi) << 32) | lo;
        if (!mm::CopyToUser(reinterpret_cast<void*>(addr), &v, sizeof(v)))
        {
            return kEFAULT;
        }
        return 0;
    }
    case kArchSetGs:
    case kArchGetGs:
        return kEINVAL;
    default:
        return kEINVAL;
    }
}

// Linux: uname(buf). Static six-field utsname response.
i64 DoUname(u64 user_buf)
{
    constexpr u64 kFieldLen = 65;
    constexpr u64 kFields = 6;
    constexpr u64 kTotalLen = kFieldLen * kFields;
    u8 kbuf[kTotalLen];
    for (u64 i = 0; i < kTotalLen; ++i)
        kbuf[i] = 0;
    auto set_field = [&](u64 field_idx, const char* s)
    {
        u8* dst = kbuf + field_idx * kFieldLen;
        for (u64 i = 0; s[i] != 0 && i < kFieldLen - 1; ++i)
        {
            dst[i] = static_cast<u8>(s[i]);
        }
    };
    set_field(0, "Linux");
    set_field(1, "duetos");
    set_field(2, "6.6.0-duetos");
    set_field(3, "#1 SMP DuetOS");
    set_field(4, "x86_64");
    set_field(5, "(none)");
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), kbuf, kTotalLen))
    {
        return kEFAULT;
    }
    return 0;
}

// pause(): suspend until a signal with a handler is pending (it is then
// delivered on this syscall's return and pause reports -EINTR, Linux
// -ERESTARTNOHAND). ITIMER_REAL / POSIX real-time expiries raise their
// signal while the caller sleeps (LinuxInterruptibleWait).
i64 DoPause()
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEINTR;
    (void)LinuxInterruptibleWait(p, ~u64{0});
    return kEINTR;
}

// flock(fd, op): whole-file advisory lock owned by the open file description
// (kernel/fs/locks.h via linux_file_locks.h). LOCK_SH / LOCK_EX / LOCK_UN,
// optionally | LOCK_NB. A conflicting request with LOCK_NB fails -EAGAIN
// (EWOULDBLOCK); without it the caller waits (a handled signal ends the wait
// with -EINTR). dup'd and fork-inherited fds share the lock; it is released
// by LOCK_UN or when the last reference to the OFD is dropped.
i64 DoFlock(u64 fd, u64 op)
{
    constexpr u64 kLockSh = 1;
    constexpr u64 kLockEx = 2;
    constexpr u64 kLockNb = 4;
    constexpr u64 kLockUn = 8;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    const u64 cmd = op & ~kLockNb;
    i64 rc = kEINVAL;
    if (cmd == kLockSh || cmd == kLockEx || cmd == kLockUn)
    {
        const u8 type =
            cmd == kLockUn ? fs::locks::kLockUnlock : (cmd == kLockEx ? fs::locks::kLockWrite : fs::locks::kLockRead);
        rc = LinuxFlockAcquired(p, acquired, type, (op & kLockNb) != 0);
    }
    core::LinuxFdAcquiredRelease(&acquired);
    return rc;
}

// personality(persona): query/set the process's execution
// personality. v0 only ever runs as the default Linux personality.
i64 DoPersonality(u64 persona)
{
    (void)persona;
    return 0;
}

// getpriority / setpriority: nice-value query/set. Flat
// scheduler — return 0 (neutral nice value); accept set as no-op.
i64 DoGetpriority(u64 which, u64 who)
{
    (void)who;
    // PRIO_PROCESS=0, PRIO_PGRP=1, PRIO_USER=2 — anything else
    // is invalid input.
    if (which > 2)
        return kEINVAL;
    // Linux returns 20 - actual_nice, where actual_nice is 0
    // for the default. Userspace decodes it as nice = 20 - rv.
    // Returning 20 means "default nice (0)" in their idiom.
    return 20;
}
i64 DoSetpriority(u64 which, u64 who, u64 prio)
{
    (void)who;
    if (which > 2)
        return kEINVAL;
    // prio is a 32-bit signed value. Linux clamps to [-20, 19]
    // and only privileged callers can lower nice. v0 doesn't
    // model nice; accept any value as no-op.
    (void)prio;
    return 0;
}

// getcpu(cpu, node, tcache): which CPU are we on. BSP-only — 0.
i64 DoGetcpu(u64 user_cpu, u64 user_node, u64 user_tcache)
{
    (void)user_tcache;
    const u32 zero = 0;
    if (user_cpu != 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_cpu), &zero, sizeof(zero)))
        return kEFAULT;
    if (user_node != 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_node), &zero, sizeof(zero)))
        return kEFAULT;
    return 0;
}

// ppoll / pselect6: poll/select with a sigmask + timespec timeout.
i64 DoPpoll(u64 user_fds, u64 nfds, u64 user_ts, u64 user_sigmask, u64 sigsetsize)
{
    i64 timeout_ms = -1;
    if (user_ts != 0)
    {
        struct
        {
            i64 sec;
            i64 nsec;
        } ts{};
        if (!mm::CopyFromUser(&ts, reinterpret_cast<const void*>(user_ts), sizeof(ts)))
            return kEFAULT;
        if (ts.sec < 0 || ts.nsec < 0 || ts.nsec >= 1'000'000'000LL)
            return kEINVAL;
        if (ts.sec == 0 && ts.nsec == 0)
            timeout_ms = 0;
        else if (ts.sec > 0x0000'0000'7FFF'FFFFLL / 1000)
            timeout_ms = 0x0000'0000'7FFF'FFFFLL;
        else
            timeout_ms = ts.sec * 1000 + (ts.nsec + 999'999LL) / 1'000'000LL;
    }
    if (user_sigmask == 0)
        return DoPoll(user_fds, nfds, timeout_ms);
    if (sigsetsize != kLinuxSigsetBytes)
        return kEINVAL;
    u64 mask = 0;
    if (!mm::CopyFromUser(&mask, reinterpret_cast<const void*>(user_sigmask), sizeof(mask)))
        return kEFAULT;
    core::Process* p = core::CurrentProcess();
    const u64 tid = sched::CurrentTaskId();
    if (p == nullptr)
        return DoPoll(user_fds, nfds, timeout_ms);
    if (!LinuxSigsuspendBegin(p, tid, mask))
        return kEINTR;
    const i64 rc = DoPoll(user_fds, nfds, timeout_ms);
    if (rc != kEINTR)
        LinuxSigsuspendRestoreIfPending(p, tid);
    return rc;
}

i64 DoPselect6(u64 nfds, u64 r, u64 w, u64 e, u64 user_ts, u64 user_sigmask)
{
    i64 timeout_ms = -1;
    if (user_ts != 0)
    {
        struct
        {
            i64 sec;
            i64 nsec;
        } ts{};
        if (!mm::CopyFromUser(&ts, reinterpret_cast<const void*>(user_ts), sizeof(ts)))
            return kEFAULT;
        if (ts.sec < 0 || ts.nsec < 0 || ts.nsec >= 1'000'000'000LL)
            return kEINVAL;
        if (ts.sec == 0 && ts.nsec == 0)
            timeout_ms = 0;
        else if (ts.sec > 0x0000'0000'7FFF'FFFFLL / 1000)
            timeout_ms = 0x0000'0000'7FFF'FFFFLL;
        else
            timeout_ms = ts.sec * 1000 + (ts.nsec + 999'999LL) / 1'000'000LL;
    }
    if (user_sigmask == 0)
        return DoSelectCommon(nfds, r, w, e, timeout_ms);
    struct
    {
        u64 ss;
        u64 ss_len;
    } sigarg{};
    if (!mm::CopyFromUser(&sigarg, reinterpret_cast<const void*>(user_sigmask), sizeof(sigarg)))
        return kEFAULT;
    if (sigarg.ss == 0)
        return DoSelectCommon(nfds, r, w, e, timeout_ms);
    if (sigarg.ss_len != kLinuxSigsetBytes)
        return kEINVAL;
    u64 mask = 0;
    if (!mm::CopyFromUser(&mask, reinterpret_cast<const void*>(sigarg.ss), sizeof(mask)))
        return kEFAULT;
    core::Process* p = core::CurrentProcess();
    const u64 tid = sched::CurrentTaskId();
    if (p == nullptr)
        return DoSelectCommon(nfds, r, w, e, timeout_ms);
    if (!LinuxSigsuspendBegin(p, tid, mask))
        return kEINTR;
    const i64 rc = DoSelectCommon(nfds, r, w, e, timeout_ms);
    if (rc != kEINTR)
        LinuxSigsuspendRestoreIfPending(p, tid);
    return rc;
}

// prctl(option, arg2, arg3, arg4, arg5): wide multiplexed call.
// Accept the most common options musl + bionic exercise at startup;
// reject the rest with -EINVAL.
//   PR_SET_NAME (15) / PR_GET_NAME (16) — accept; PR_GET_NAME
//                       returns Process::name.
//   PR_SET_DUMPABLE (4) / PR_GET_DUMPABLE (3) — accept (no core dumps).
//   PR_SET_PDEATHSIG (1) / PR_GET_PDEATHSIG (2) — accept (no parent
//                       death tracking).
//   PR_SET_SECCOMP (22) — refuse with -EINVAL (no filter engine).
i64 DoPrctl(u64 option, u64 arg2, u64 arg3, u64 arg4, u64 arg5)
{
    constexpr u64 kPrSetPdeathsig = 1;
    constexpr u64 kPrGetPdeathsig = 2;
    constexpr u64 kPrGetDumpable = 3;
    constexpr u64 kPrSetDumpable = 4;
    constexpr u64 kPrSetName = 15;
    constexpr u64 kPrGetName = 16;
    constexpr u64 kPrSetSeccomp = 22;
    switch (option)
    {
    case kPrSetPdeathsig:
    case kPrSetDumpable:
        return 0;
    case kPrGetPdeathsig:
        return 0;
    case kPrGetDumpable:
        return 1;
    case kPrGetName:
    {
        if (arg2 == 0)
            return kEFAULT;
        const core::Process* p = core::CurrentProcess();
        char buf[16];
        for (u32 i = 0; i < sizeof(buf); ++i)
            buf[i] = 0;
        // Prefer the Linux per-task name when set; fall back to
        // the Process's immutable creation name otherwise.
        if (p != nullptr && p->linux_task_name[0] != 0)
        {
            for (u32 i = 0; i < sizeof(buf) - 1 && p->linux_task_name[i] != 0; ++i)
                buf[i] = p->linux_task_name[i];
            if (!mm::CopyToUser(reinterpret_cast<void*>(arg2), buf, sizeof(buf)))
                return kEFAULT;
            return 0;
        }
        if (p != nullptr && p->name != nullptr)
        {
            for (u32 i = 0; i + 1 < sizeof(buf) && p->name[i] != 0; ++i)
                buf[i] = p->name[i];
        }
        if (!mm::CopyToUser(reinterpret_cast<void*>(arg2), buf, sizeof(buf)))
            return kEFAULT;
        return 0;
    }
    case kPrSetName:
    {
        if (arg2 == 0)
            return kEFAULT;
        core::Process* p = core::CurrentProcess();
        if (p == nullptr)
            return kEINVAL;
        char buf[core::Process::kLinuxTaskNameCap];
        const auto copy = mm::CopyUserCStringTruncating(buf, sizeof(buf), reinterpret_cast<const void*>(arg2));
        if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
            return kEFAULT;
        for (u32 i = 0; i < sizeof(buf); ++i)
            p->linux_task_name[i] = buf[i];
        p->linux_task_name[sizeof(buf) - 1] = '\0';
        return 0;
    }
    case kPrSetSeccomp:
        return kEINVAL;
    // Common-but-niche options accepted as no-ops. v0 doesn't
    // model these fully (no real cap-bounding-set, no THP, no
    // no-new-privs enforcement) but real binaries handle the
    // accept-as-noop response gracefully.
    case 7: // PR_GET_KEEPCAPS — capabilities preserved across uid change
        return 0;
    case 8: // PR_SET_KEEPCAPS
        return 0;
    case 9: // PR_GET_FPEMU — FP emulation flag (deprecated)
        return 0;
    case 10: // PR_SET_FPEMU
        return 0;
    case 11: // PR_GET_FPEXC — FP exception mode
        return 0;
    case 12: // PR_SET_FPEXC
        return 0;
    case 13:      // PR_GET_TIMING
        return 0; // PR_TIMING_STATISTICAL
    case 14:      // PR_SET_TIMING
        return 0;
    case 17:      // PR_GET_ENDIAN — process endianness (PPC-specific)
        return 0; // little-endian (PR_ENDIAN_LITTLE)
    case 18:      // PR_SET_ENDIAN
        return 0;
    case 19:      // PR_GET_SECCOMP — companion to kPrSetSeccomp
        return 0; // SECCOMP_MODE_DISABLED
    // --- Security-affecting options: kernel-authoritative ---------------
    //
    // Backed by kernel-owned `core::Process::no_new_privs` (enforced by
    // `security::BrokerRequestElevation` and monotonic `cap_ceiling` lowering)
    // and per-process `LinuxCapState` (`subsystems/linux/linux_caps.h`),
    // synchronized under `Process::security_state_lock`, inherited on
    // fork/clone, and preserved across execve. Linux capability operations
    // never widen DuetOS `core::Cap` authority; bounding-set drops lower
    // `cap_ceiling` via `core::ProcessCapsDropMask` on group exhaustion.
    case kPrCapbsetRead: // 23: PR_CAPBSET_READ — bounding-set introspection
    {
        const core::Process* p = core::CurrentProcess();
        if (p == nullptr)
            return kEINVAL;
        return core::ProcessLinuxPrctlCapBsetRead(p, arg2);
    }
    case kPrCapbsetDrop: // 24: PR_CAPBSET_DROP — monotonic bounding-set drop
    {
        core::Process* p = core::CurrentProcess();
        if (p == nullptr)
            return kEINVAL;
        return core::ProcessLinuxPrctlCapBsetDrop(p, arg2);
    }
    case 25:      // PR_GET_TSC — process TSC access
        return 0; // PR_TSC_ENABLE
    case 26:      // PR_SET_TSC
        return 0;
    case kPrGetSecurebits: // 27: PR_GET_SECUREBITS
    {
        const core::Process* p = core::CurrentProcess();
        if (p == nullptr)
            return kEINVAL;
        return static_cast<i64>(core::ProcessLinuxPrctlGetSecurebits(p));
    }
    case kPrSetSecurebits: // 28: PR_SET_SECUREBITS
    {
        core::Process* p = core::CurrentProcess();
        if (p == nullptr)
            return kEINVAL;
        return core::ProcessLinuxPrctlSetSecurebits(p, arg2);
    }
    case 29: // PR_SET_TIMERSLACK
        return 0;
    case 30:          // PR_GET_TIMERSLACK
        return 50000; // 50us — Linux's default
    case 35:          // PR_SET_MM — modify MM fields. Accepted as no-op.
        return 0;
    case 36: // PR_SET_PTRACER — limit ptracer pid
        return 0;
    case 37: // PR_SET_CHILD_SUBREAPER
        return 0;
    case kPrSetNoNewPrivs: // 38: PR_SET_NO_NEW_PRIVS
    {
        const i64 valid = PrctlValidateSetNoNewPrivs(arg2, arg3, arg4, arg5);
        if (valid != 0)
            return valid;
        core::Process* p = core::CurrentProcess();
        if (p == nullptr)
            return kEINVAL;
        core::ProcessSetNoNewPrivs(p);
        return 0;
    }
    case kPrGetNoNewPrivs: // 39: PR_GET_NO_NEW_PRIVS
    {
        const core::Process* p = core::CurrentProcess();
        if (p == nullptr)
            return kEINVAL;
        return PrctlGetNoNewPrivs(core::ProcessGetNoNewPrivs(p), arg2, arg3, arg4, arg5);
    }
    case 40: // PR_GET_TID_ADDRESS
        return 0;
    case 41: // PR_SET_THP_DISABLE
        return 0;
    case 42: // PR_GET_THP_DISABLE
        return 0;
    case kPrCapAmbient: // 47: PR_CAP_AMBIENT — ambient capability set
    {
        core::Process* p = core::CurrentProcess();
        if (p == nullptr)
            return kEINVAL;
        return core::ProcessLinuxPrctlCapAmbient(p, arg2, arg3, arg4, arg5);
    }
    case 53: // PR_SET_VMA — name a VMA. Accepted no-op.
        return 0;
    case 55: // PR_GET_SPECULATION_CTRL — Spectre / Meltdown
        return 0;
    case 56: // PR_SET_SPECULATION_CTRL
        return 0;
    case 57: // PR_GET_TAGGED_ADDR_CTRL — ARM tagged-addr (x86 N/A)
        return 0;
    case 58: // PR_SET_TAGGED_ADDR_CTRL
        return 0;
    default:
        return kEINVAL;
    }
}

// =============================================================
// readlinkat + legacy getdents.
// =============================================================

// readlinkat(dirfd, path, buf, bufsiz) — sign-extend 32-bit dirfd
// (AT_FDCWD == -100 arrives zero-extended as 0xFFFFFF9C in rdi), ignore
// dirfd for absolute paths per POSIX, and resolve relative paths against
// a real open directory fd when dirfd != AT_FDCWD.
i64 DoReadlinkat(i64 dirfd, u64 user_path, u64 user_buf, u64 bufsiz)
{
    // Linux SYSCALL_DEFINE4(readlinkat, ..., int, bufsiz) / do_readlinkat:
    // narrow the register to 32-bit signed `int` (matching dirfd below),
    // reject <= 0 with -EINVAL before copying the path or resolving dirfd,
    // and bound the copy by the narrowed count.
    const i32 bufsiz32 = static_cast<i32>(bufsiz);
    if (bufsiz32 <= 0)
        return kEINVAL;
    const u64 max_bytes = static_cast<u64>(bufsiz32);

    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    if (dirfd == kAtFdCwd)
        return DoReadlink(user_path, user_buf, bufsiz);

    char raw_path[256];
    const auto copy = mm::CopyUserCString(raw_path, sizeof(raw_path), reinterpret_cast<const void*>(user_path));
    if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (copy.status == mm::UserStringCopyStatus::NoTerminator)
        return kENAMETOOLONG;
    if (raw_path[0] == '/')
        return DoReadlink(user_path, user_buf, bufsiz);

    core::Process* p = core::CurrentProcess();
    constexpr u64 kFdCap = sizeof(core::Process::linux_fds) / sizeof(core::Process::LinuxFd);
    if (p == nullptr || dirfd < 0 || static_cast<u64>(dirfd) >= kFdCap)
        return kEBADF;

    const u64 masked_fd = util::MaskedIndex(static_cast<u64>(dirfd), kFdCap);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(masked_fd), 0, &acquired))
        return kEBADF;
    char base_dir[256]{};
    u64 plen = 0;
    while (plen + 1 < sizeof(base_dir) && plen < sizeof(acquired.snapshot.path) && acquired.snapshot.path[plen] != '\0')
    {
        base_dir[plen] = acquired.snapshot.path[plen];
        ++plen;
    }
    base_dir[plen] = '\0';
    core::LinuxFdAcquiredRelease(&acquired);
    if (plen == 0)
        return kEBADF;

    char full_path[256]{};
    if (!fs::VfsCanonicalizePath(base_dir, raw_path, full_path, sizeof(full_path)))
        return kENAMETOOLONG;

    char out[256];
    u64 out_len = 0;
    if (MatchProcSelfOrPidExe(full_path, p->pid))
    {
        const char* label = (p->linux_task_name[0] != '\0') ? p->linux_task_name : p->name;
        if (label == nullptr || label[0] == '\0')
            return kEINVAL;
        if (label[0] != '/')
            out[out_len++] = '/';
        const char* n = label;
        while (*n != '\0' && out_len + 1 < sizeof(out))
            out[out_len++] = *n++;
    }
    else
    {
        const i64 resolved = LinuxResolveReadlink(p, full_path, out, sizeof(out));
        if (resolved < 0)
            return resolved;
        out_len = static_cast<u64>(resolved);
    }

    const u64 to_copy = (out_len < max_bytes) ? out_len : max_bytes;
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), out, to_copy))
        return kEFAULT;
    return static_cast<i64>(to_copy);
}

// getdents(fd, dirp, count) — pre-2.6.4 directory iteration.
// The legacy `struct linux_dirent` packs d_type as a hidden
// trailing byte at offset reclen-1 instead of an explicit
// field. This is the real format-conversion implementation —
// we walk the same FAT32 dir entries getdents64 reads, but
// emit the older record layout so musl/glibc-built-against-
// 2.6.3 binaries get the bytes they expect.
//
// Legacy struct layout:
//   u64 d_ino
//   u64 d_off
//   u16 d_reclen
//   char d_name[]   (NUL-terminated)
//   ... padding to align ...
//   u8 d_type       (LAST byte of the record; offset reclen-1)
i64 DoGetdents(u64 fd, u64 user_buf, u64 count)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;
    if (acquired.snapshot.state != 11)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kENOTDIR;
    }
    core::LinuxFdIoGuard guard{};
    if (!core::LinuxFdIoGuardEnter(&acquired, &guard))
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }
    const u32 dslot = acquired.snapshot.first_cluster;
    if (dslot >= core::Process::kWin32DirCap)
    {
        core::LinuxFdIoGuardExit(&guard);
        core::LinuxFdAcquiredRelease(&acquired);
        return kEINVAL;
    }
    auto& dh = p->win32_dirs[dslot];
    if (!dh.in_use || dh.entries == nullptr)
    {
        core::LinuxFdIoGuardExit(&guard);
        core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }
    auto* entries = static_cast<fs::fat32::DirEntry*>(dh.entries);
    u8 stage[1024];
    u64 emitted = 0;
    u32 next_index = dh.next_index;
    while (next_index < dh.entry_count)
    {
        const auto& e = entries[next_index];
        u32 nlen = 0;
        while (nlen < sizeof(e.name) - 1 && e.name[nlen] != '\0')
            ++nlen;
        // header(18) + name + NUL + d_type(1)
        u32 record = 18 + nlen + 1 + 1;
        record = (record + 7) & ~7u; // align to 8
        if (emitted + record > count || emitted + record > sizeof(stage))
            break;
        u8* r = stage + emitted;
        const u64 d_ino = static_cast<u64>(e.first_cluster ? e.first_cluster : (next_index + 1));
        const i64 d_off = static_cast<i64>(next_index + 1);
        const u16 d_reclen = static_cast<u16>(record);
        const u8 d_type = (e.attributes & 0x10) ? 4 /*DT_DIR*/ : 8 /*DT_REG*/;
        for (u32 i = 0; i < 8; ++i)
            r[i] = static_cast<u8>((d_ino >> (i * 8)) & 0xFF);
        for (u32 i = 0; i < 8; ++i)
            r[8 + i] = static_cast<u8>((d_off >> (i * 8)) & 0xFF);
        r[16] = static_cast<u8>(d_reclen & 0xFF);
        r[17] = static_cast<u8>((d_reclen >> 8) & 0xFF);
        // d_name from offset 18.
        for (u32 i = 0; i < nlen; ++i)
            r[18 + i] = static_cast<u8>(e.name[i]);
        r[18 + nlen] = 0;
        // Zero the alignment tail (between NUL and the d_type
        // byte at reclen-1).
        for (u32 i = 18 + nlen + 1; i < record - 1; ++i)
            r[i] = 0;
        // d_type as the LAST byte of the record.
        r[record - 1] = d_type;
        emitted += record;
        ++next_index;
    }
    if (emitted == 0)
    {
        core::LinuxFdIoGuardExit(&guard);
        core::LinuxFdAcquiredRelease(&acquired);
        return 0;
    }
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), stage, emitted))
    {
        core::LinuxFdIoGuardExit(&guard);
        core::LinuxFdAcquiredRelease(&acquired);
        return kEFAULT;
    }
    dh.next_index = next_index;
    core::LinuxFdIoGuardExit(&guard);
    core::LinuxFdAcquiredRelease(&acquired);
    return static_cast<i64>(emitted);
}

} // namespace duetos::subsystems::linux::internal
