// Deep-pass wave 3 lane w3u-bh (triage group H: Linux process / time /
// signals / stubs). Compiled verbatim from the kernel via host_kernel_function:
//   syscall_time.cpp   DoClockGetTime / DoClockGetres / DoNanosleep /
//                      DoClockNanosleep (+ LinuxCpuClockNowNs, ClockAxisNowNs,
//                      SleepRelativeNs, ReadSleepRequestNs, SleepRelativeWithRem)
//                      B35 TIMER_ABSTIME + clock id, B53 2^64 ns wrap,
//                      B54 clock_getres id, per-thread CPU clocks limited to
//                      the caller's thread group
//   syscall_sig.cpp    DoRtSigaction / DoRtSigprocmask / DoRtSigpending /
//                      DoRtSigtimedwait, LinuxSignalDeliverInfo (+ the
//                      fatal-default predicate)
//                      B55 sigsetsize, rt_sigtimedwait was a -EINTR stub, a
//                      blocked fatal-default signal stays pending for sigwait
//   signal_deliver.cpp LinuxClaimSignal / LinuxUnclaimSignal /
//                      LinuxResolveClaimedTimer / LinuxFillClaimedSiginfo /
//                      LinuxInterruptibleWaitUntil (shared claim + wait);
//                      PickEligible / LinuxWaitInterrupted (+ PendingForThread)
//                      in a nested namespace: the return-path pick and the
//                      wait check share one rule (Terminate after unblock,
//                      SIGKILL / SIGSTOP skipped, Linux default-action set)
//   syscall_async_io.cpp DoEpollPwait                U17 sigmask
//   syscall_aux.cpp    DoSeccomp                     U24 GET_ACTION_AVAIL
//   syscall_stub.cpp   DoSyslog / DoAcct / DoSync / DoSyncfs  U23 / U25 / U3
// Plus the pure rules of linux_time_rules.h and linux_exit_work.h. The
// clocks, the scheduler, the signal sets, the fd table and the FAT32 volume
// registry are recording fakes.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "fs/duetfs.h"
#include "fs/fat32.h"
#include "proc/process.h"
#include "sched/exited_task_cpu_table.h"
#include "sched/sched.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/linux_time_rules.h"
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"
#include "util/nospec.h"

#include <cstring>

using duetos::i32;
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

void* const kBadUser = reinterpret_cast<void*>(0xBAD0);
constexpr u64 kTick = duetos::sched::kSchedTickNs;
constexpr u64 kSec = 1'000'000'000ULL;

duetos::core::Process g_proc{};
duetos::core::Process g_other_proc{}; // pid 42 (a live foreign process)

// Clocks and the scheduler tick.
u64 g_ticks = 1000;
u64 g_mono_ns = 0;
u64 g_wall_ns = 0;
// Interruptible-wait model.
u32 g_wait_calls = 0;
// Extra fake CPU ticks every CPU clock reads (C1 sleeps).
u64 g_cpu_bonus_ticks = 0;
// LinuxInterruptibleWait advances the fake CPU clocks too.
bool g_cpu_follow_wait = false;
bool g_sib_alive = true;
bool g_other_proc_exited = false;
u64 g_sib_exit_bonus_ticks = 0;
bool g_sib_exit_on_wait = false;
bool g_other_proc_exit_on_wait = false;
bool g_other_proc_race_on_lifecycle = false;
u64 g_other_proc_race_bonus = 0;
u32 g_sib_exit_intervening_exits = 0;
u32 g_legacy_tid_clock_calls = 0;
duetos::sched::ExitedTaskCpuTable g_exit_table{};
u64 g_last_wait_ticks = 0;       // deadline - now of the last wait
i64 g_wall_step_once = 0;        // added to the wall clock during the next wait
u64 g_interrupt_after = 0;       // != 0: the wait ends Interrupted after this many ticks
bool g_wait_interrupted = false; // LinuxWaitInterrupted (a handled signal is pending)

// Signal model.
u64 g_shared = 0; // process-wide pending
u64 g_thread = 0; // calling thread's private pending
duetos::core::LinuxSigInfo g_info[65] = {};
bool g_has_info[65] = {};
u64 g_seq = 0;
u64 g_publish_on_block = 0;     // published into g_shared by the next block
void (*g_on_block)() = nullptr; // run (once) by the next block instead, e.g. a kill(2) from another task
bool g_cancel_block = false;    // the next block reports task cancellation
bool g_rearm = false;           // ProcessLinuxSignalTakeInfo: another queued instance remains
u32 g_unclaims = 0;
u64 g_mask = 0;
u32 g_update_mask_calls = 0;

// epoll_pwait / sigsuspend model.
u32 g_epoll_calls = 0;
i64 g_epoll_rc = 0;
bool g_suspend_ok = true;
u32 g_suspend_begins = 0;
u64 g_suspend_mask = 0;
u32 g_suspend_restores = 0;

// Send path.
u64 g_handler[65] = {};   // LinuxSignalGetHandlerVa
u32 g_sends = 0;          // ProcessLinuxSignalSend calls (publishes into g_shared / g_thread)
u32 g_kills = 0;          // SchedKillByProcess calls
u32 g_group_exit_sig = 0; // ProcessLinuxPublishGroupExit exit_signal
u32 g_poll_wakes = 0;     // LinuxPollEventWake calls
u32 g_alarm_checks = 0;   // LinuxAlarmCheckAndRaise calls
u64 g_alarm_publish = 0;  // a due timer: published into g_shared by the next LinuxAlarmCheckAndRaise

// FAT32 volume registry / fd table / caps. Slots 0..3: 0 writable, 1 empty,
// 2 read-only (foreign interop mount), 3 writable.
duetos::fs::fat32::Volume g_volumes[4] = {};
bool g_volume_used[4] = {true, false, true, true};
u32 g_volume_syncs = 0;
u32 g_synced_mask = 0;
// Per-volume lock (Fat32BeginBestEffortForVolume): held bits, busy (timed
// out) bits, and a Fat32ForgetVolume that unpublishes a slot while the
// caller waits for its lock.
u32 g_lock_held_mask = 0;
u32 g_lock_busy_mask = 0;
u32 g_lock_begins = 0;
u32 g_lock_ends = 0;
u32 g_unlocked_flushes = 0;
i32 g_forget_on_lock = -1;
bool g_fd_open = true;
bool g_fs_write_cap = true;
u32 g_fsync_calls = 0;
i64 g_fsync_rc = 0;
u32 g_duetfs_mounts = 2;
u32 g_duetfs_flushes = 0;
u32 g_duetfs_flushed_mask = 0;
u32 g_poll_calls = 0;
i64 g_poll_rc = 0;
i64 g_poll_last_timeout = 0;
u32 g_select_calls = 0;
i64 g_select_rc = 0;
i64 g_select_last_timeout = 0;

void ResetAll()
{
    g_ticks = 1000;
    g_mono_ns = 100 * kSec;
    g_wall_ns = 1000 * kSec;
    g_wait_calls = 0;
    g_cpu_bonus_ticks = 0;
    g_cpu_follow_wait = false;
    g_sib_alive = true;
    g_other_proc_exited = false;
    g_sib_exit_bonus_ticks = 0;
    g_sib_exit_on_wait = false;
    g_other_proc_exit_on_wait = false;
    g_other_proc_race_on_lifecycle = false;
    g_other_proc_race_bonus = 0;
    g_sib_exit_intervening_exits = 0;
    g_legacy_tid_clock_calls = 0;
    g_exit_table = duetos::sched::ExitedTaskCpuTable{};
    g_last_wait_ticks = 0;
    g_wall_step_once = 0;
    g_interrupt_after = 0;
    g_wait_interrupted = false;
    g_shared = 0;
    g_thread = 0;
    std::memset(g_info, 0, sizeof(g_info));
    std::memset(g_has_info, 0, sizeof(g_has_info));
    g_seq = 0;
    g_publish_on_block = 0;
    g_on_block = nullptr;
    g_cancel_block = false;
    g_rearm = false;
    g_unclaims = 0;
    g_mask = 0;
    g_update_mask_calls = 0;
    g_epoll_calls = 0;
    g_epoll_rc = 0;
    g_suspend_ok = true;
    g_suspend_begins = 0;
    g_suspend_mask = 0;
    g_suspend_restores = 0;
    std::memset(g_handler, 0, sizeof(g_handler));
    g_sends = 0;
    g_kills = 0;
    g_group_exit_sig = 0;
    g_poll_wakes = 0;
    g_alarm_checks = 0;
    g_alarm_publish = 0;
    g_proc.linux_vdso_rt_sigreturn_va = 0x7FFF0000;
    for (auto& action : g_proc.linux_sigactions)
        action = duetos::core::Process::LinuxSigAction{};
    for (u32 i = 0; i < 4; ++i)
    {
        g_volumes[i] = duetos::fs::fat32::Volume{};
        g_volumes[i].read_only = (i == 2);
        g_volume_used[i] = (i != 1);
    }
    g_lock_held_mask = 0;
    g_lock_busy_mask = 0;
    g_lock_begins = 0;
    g_lock_ends = 0;
    g_unlocked_flushes = 0;
    g_forget_on_lock = -1;
    g_volume_syncs = 0;
    g_synced_mask = 0;
    g_fd_open = true;
    g_fs_write_cap = true;
    g_fsync_calls = 0;
    g_fsync_rc = 0;
    g_duetfs_mounts = 2;
    g_duetfs_flushes = 0;
    g_duetfs_flushed_mask = 0;
    g_poll_calls = 0;
    g_poll_rc = 0;
    g_poll_last_timeout = 0;
    g_select_calls = 0;
    g_select_rc = 0;
    g_select_last_timeout = 0;
}

constexpr u64 Bit(u32 sig)
{
    return 1ULL << (sig - 1);
}

struct Ts
{
    i64 sec;
    i64 nsec;
};

u64 U(const void* p)
{
    return reinterpret_cast<u64>(p);
}

} // namespace

// ---- fakes: memory, process, scheduler ----
namespace duetos::mm
{
bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    if (user_src == nullptr || user_src == kBadUser)
        return false;
    std::memcpy(kernel_dst, user_src, len);
    return true;
}
bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    if (user_dst == nullptr || user_dst == kBadUser)
        return false;
    std::memcpy(user_dst, kernel_src, len);
    return true;
}
} // namespace duetos::mm

namespace duetos::sched
{
u64 SchedNowTicks()
{
    return g_ticks;
}
void SchedSleepTicks(u64 ticks)
{
    g_ticks += ticks;
}
u64 CurrentTaskId()
{
    return 7;
}
// Tasks: 7 = the caller, 8 = a sibling thread of the caller, 99 = a thread of
// another process (e.g. a Win32 or native task). CPU ticks: 5 user + 1 system.
void SchedCurrentTaskCpuTicks(u64* utime_out, u64* stime_out)
{
    *utime_out = 5 + g_cpu_bonus_ticks;
    *stime_out = 1;
}
bool SchedTaskBelongsToProcessByTid(u64 target_tid, const core::Process* process)
{
    ++g_legacy_tid_clock_calls;
    if (target_tid == 8 && !g_sib_alive)
        return false;
    return process == &g_proc && (target_tid == 7 || target_tid == 8);
}
bool SchedTaskCpuTicksById(u64 target_tid, u64* utime_out, u64* stime_out)
{
    ++g_legacy_tid_clock_calls;
    if (target_tid == 8 && !g_sib_alive)
        return false;
    if (target_tid != 7 && target_tid != 8 && target_tid != 99)
        return false;
    *utime_out = 5 + g_cpu_bonus_ticks;
    *stime_out = 1;
    return true;
}
void SchedCpuClockWaiterRegister(ExitedTaskCpuWaiter* waiter, u64 target_tid, const core::Process* owner)
{
    if (waiter == nullptr || owner == nullptr)
        return;
    g_exit_table.RegisterWaiter(waiter, target_tid, owner->pid);
}
void SchedCpuClockWaiterUnregister(ExitedTaskCpuWaiter* waiter)
{
    g_exit_table.UnregisterWaiter(waiter);
}
bool SchedTaskCpuTicksForOwner(u64 target_tid, const core::Process* owner, u64* utime_out, u64* stime_out,
                               bool* alive_out, const ExitedTaskCpuWaiter* waiter)
{
    if (owner != &g_proc || (target_tid != 7 && target_tid != 8))
        return false;
    if (target_tid == 8 && !g_sib_alive)
    {
        if (!g_exit_table.LookupExited(target_tid, owner->pid, waiter, utime_out, stime_out))
            return false;
        if (alive_out != nullptr)
            *alive_out = false;
        return true;
    }
    *utime_out = 5 + g_cpu_bonus_ticks;
    *stime_out = 1;
    if (alive_out != nullptr)
        *alive_out = true;
    return true;
}
core::Process* SchedFindProcessByPidRetained(u64 target_pid)
{
    return (target_pid == 42 && !g_other_proc_exited) ? &g_other_proc : nullptr;
}
u64 SchedKillByProcess(core::Process*, u32)
{
    ++g_kills;
    return 1;
}
Task* CurrentTask()
{
    return reinterpret_cast<Task*>(static_cast<uintptr_t>(1));
}
u64 SchedLinuxSigBlocked(const Task*)
{
    return g_mask;
}
u64 SchedLinuxSignalTarget(const core::Process*, u64 sig_bit, u64)
{
    return ((g_mask & sig_bit) == 0) ? 7ULL : 0ULL;
}
// rt_sigtimedwait's block: time passes by `ticks`, or a pending signal is
// published (which moves the sequence).
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64*, u64, u64 ticks)
{
    ++g_wait_calls;
    if (g_cancel_block)
    {
        g_cancel_block = false;
        return WaitQueueBlockResult::Cancelled;
    }
    if (g_on_block != nullptr)
    {
        void (*const hook)() = g_on_block;
        g_on_block = nullptr;
        hook();
        return WaitQueueBlockResult::SequenceChanged;
    }
    if (g_publish_on_block != 0)
    {
        g_shared |= g_publish_on_block;
        g_publish_on_block = 0;
        ++g_seq;
        return WaitQueueBlockResult::SequenceChanged;
    }
    g_ticks += ticks;
    return WaitQueueBlockResult::TimedOut;
}
} // namespace duetos::sched

// ---- fakes: process signal state, caps, fd table ----
namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
bool ProcessHasCap(const Process*, Cap cap)
{
    return cap == kCapFsWrite ? g_fs_write_cap : true;
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
// Every cap is held here (see ProcessHasCap), so the subset rule always passes.
bool ProcessMayDebug(const Process*, const Process*)
{
    return true;
}
void ProcessRelease(Process*) {}
ProcessLifecycleState ProcessLifecycleLoad(const Process* p)
{
    if (p == &g_other_proc && g_other_proc_race_on_lifecycle && g_wait_calls >= 1)
    {
        // Deterministic B3 race: target advances final CPU ticks AND publishes
        // Exited BETWEEN SleepCpuClock's first ProcessLinuxCpuTimes read and
        // this acquire lifecycle load.
        g_other_proc_race_on_lifecycle = false;
        g_cpu_bonus_ticks += g_other_proc_race_bonus;
        g_other_proc_exited = true;
        return ProcessLifecycleState::Exited;
    }
    if (p == &g_other_proc && g_other_proc_exited)
        return ProcessLifecycleState::Exited;
    return ProcessLifecycleState::Published;
}
void ProcessLinuxCpuTimes(const Process*, LinuxCpuTimes* out)
{
    *out = LinuxCpuTimes{};
    out->utime_ticks = 5 + g_cpu_bonus_ticks;
    out->stime_ticks = 1;
}
i64 ProcessLinuxSignalSend(Process*, const LinuxSigInfo& info, u64 target_tid, bool, bool* queued_out,
                           bool* thread_directed_out)
{
    ++g_sends;
    const bool directed = (target_tid != 0);
    if (directed)
        g_thread |= Bit(info.signo);
    else
        g_shared |= Bit(info.signo);
    g_has_info[info.signo] = true;
    g_info[info.signo] = info;
    if (queued_out != nullptr)
        *queued_out = true;
    if (thread_directed_out != nullptr)
        *thread_directed_out = directed;
    return 0;
}
bool ProcessLinuxPublishGroupExit(Process*, bool, u8 exit_signal, u32)
{
    g_group_exit_sig = exit_signal;
    return true;
}
u64 ProcessLinuxSignalPendingSnapshot(const Process*)
{
    return g_shared;
}
u64 ProcessLinuxThreadSignalPendingSnapshot(const Process*, u64)
{
    return g_thread;
}
bool ProcessLinuxThreadSignalClaim(Process*, u64, u32 signum, LinuxSigInfo* info_out, bool* has_info_out)
{
    if ((g_thread & Bit(signum)) == 0)
        return false;
    g_thread &= ~Bit(signum);
    *has_info_out = g_has_info[signum];
    *info_out = g_info[signum];
    return true;
}
bool ProcessLinuxSignalClaimPending(Process*, u32 signum)
{
    if ((g_shared & Bit(signum)) == 0)
        return false;
    g_shared &= ~Bit(signum);
    return true;
}
bool ProcessLinuxSignalTakeInfo(Process*, u32 signum, LinuxSigInfo* info_out, bool* rearm_out)
{
    *rearm_out = g_rearm;
    *info_out = g_info[signum];
    return g_has_info[signum];
}
void ProcessLinuxSignalRestorePending(Process*, u64 signal_mask)
{
    g_shared |= signal_mask;
}
u64 ProcessLinuxSignalEventSequenceSnapshot(const Process*)
{
    return g_seq;
}
void ProcessLinuxSignalUnclaim(Process*, u64 tid, u32 signum, const LinuxSigInfo*)
{
    ++g_unclaims;
    if (tid != 0)
        g_thread |= Bit(signum);
    else
        g_shared |= Bit(signum);
}
void ProcessLinuxSignalDiscard(Process*, u32 signum)
{
    g_shared &= ~Bit(signum);
}
bool LinuxFdAcquire(Process*, u32, u8, LinuxFdAcquired* acquired)
{
    *acquired = LinuxFdAcquired{};
    return g_fd_open;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired*) {}
} // namespace duetos::core

namespace duetos::fs::fat32
{
u32 Fat32VolumeCount()
{
    return 4;
}
const Volume* Fat32Volume(u32 index)
{
    return index < 4 && g_volume_used[index] ? &g_volumes[index] : nullptr;
}
bool Fat32VolumeIsReadOnly(const Volume* v)
{
    return v == nullptr || v->read_only;
}
Fat32SyncResult Fat32SyncStatus(const Volume* v)
{
    ++g_volume_syncs;
    const u32 bit = 1u << static_cast<u32>(v - g_volumes);
    g_synced_mask |= bit;
    if ((g_lock_held_mask & bit) == 0)
        ++g_unlocked_flushes;
    return Fat32SyncResult::Failed; // sync() reports 0 whatever the flush did
}
bool Fat32BeginBestEffortForVolume(const Volume* v, u64)
{
    ++g_lock_begins;
    const u32 index = static_cast<u32>(v - g_volumes);
    if ((g_lock_busy_mask & (1u << index)) != 0)
        return false; // still held by another task after the bound
    if (g_forget_on_lock == static_cast<i32>(index))
        g_volume_used[index] = false; // Fat32ForgetVolume unpublished it, now waits for this lock
    g_lock_held_mask |= 1u << index;
    return true;
}
void Fat32EndBestEffortForVolume(const Volume* v)
{
    ++g_lock_ends;
    g_lock_held_mask &= ~(1u << static_cast<u32>(v - g_volumes));
}
} // namespace duetos::fs::fat32

namespace duetos::fs::duetfs
{
u32 DiskMountCount()
{
    return g_duetfs_mounts;
}
bool DiskMountFlush(u32 index)
{
    if (index >= g_duetfs_mounts)
        return false;
    ++g_duetfs_flushes;
    g_duetfs_flushed_mask |= (1u << index);
    return true;
}
} // namespace duetos::fs::duetfs

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

// ---- fakes: time::BoottimeOffsetNs (L21a: CLOCK_BOOTTIME = MONOTONIC + S3 sleep) ----
namespace duetos::time
{
u64 g_boot_offset_ns = 0;
u64 BoottimeOffsetNs()
{
    return g_boot_offset_ns;
}
} // namespace duetos::time

// ---- fakes: Linux layer neighbours ----
namespace duetos::subsystems::linux::internal
{
i32 g_ntp_tai = 0;

u64 VdsoCoherentNs(bool realtime)
{
    return realtime ? g_wall_ns : g_mono_ns;
}
u64 NowNs()
{
    return g_mono_ns;
}
bool ClockHonorsOffset(u64 clk_id)
{
    return clk_id == 0 || clk_id == 5;
}
LinuxWaitResult LinuxInterruptibleWait(core::Process*, u64 deadline_tick)
{
    ++g_wait_calls;
    g_last_wait_ticks = deadline_tick - g_ticks;
    u64 advance = g_last_wait_ticks;
    LinuxWaitResult result = LinuxWaitResult::Deadline;
    if (g_interrupt_after != 0 && g_interrupt_after < advance)
    {
        advance = g_interrupt_after;
        result = LinuxWaitResult::Interrupted;
    }
    g_ticks += advance;
    if (g_cpu_follow_wait)
        g_cpu_bonus_ticks += advance;
    if (g_sib_exit_on_wait)
    {
        g_sib_exit_on_wait = false;
        g_cpu_bonus_ticks += g_sib_exit_bonus_ticks;
        g_sib_alive = false;
        g_exit_table.RecordExit(8, g_proc.pid, 5 + g_cpu_bonus_ticks, 1);
        for (u32 i = 0; i < g_sib_exit_intervening_exits; ++i)
            g_exit_table.RecordExit(1000ULL + i, 999ULL, 1, 0);
    }
    if (g_other_proc_exit_on_wait)
    {
        g_other_proc_exit_on_wait = false;
        g_cpu_bonus_ticks += g_sib_exit_bonus_ticks;
        g_other_proc_exited = true;
    }
    g_mono_ns += advance * kTick;
    g_wall_ns += advance * kTick;
    g_wall_ns = static_cast<u64>(static_cast<i64>(g_wall_ns) + g_wall_step_once);
    g_wall_step_once = 0;
    return result;
}
bool LinuxWaitInterrupted(core::Process*)
{
    return g_wait_interrupted;
}
u64 LinuxSignalGetHandlerVa(const core::Process*, u32 signum)
{
    return g_handler[signum];
}
void LinuxPollEventWake()
{
    ++g_poll_wakes;
}
u64 LinuxWaitClampTicks(const core::Process*, u64 deadline_tick, u64 max_step)
{
    if (g_ticks >= deadline_tick)
        return 0;
    const u64 left = deadline_tick - g_ticks;
    return left < max_step ? left : max_step;
}
bool LinuxSigsuspendBegin(core::Process*, u64, u64 temp_mask)
{
    ++g_suspend_begins;
    g_suspend_mask = temp_mask;
    return g_suspend_ok;
}
void LinuxSigsuspendRestoreIfPending(core::Process*, u64)
{
    ++g_suspend_restores;
}
// fsync's per-volume flush (syscall_io.cpp); syncfs delegates to it.
i64 DoFsync(u64)
{
    ++g_fsync_calls;
    return g_fsync_rc;
}
i64 DoEpollWait(u64, u64, u64, u64)
{
    ++g_epoll_calls;
    return g_epoll_rc;
}
i64 DoPoll(u64, u64, i64 timeout_ms)
{
    ++g_poll_calls;
    g_poll_last_timeout = timeout_ms;
    return g_poll_rc;
}
i64 DoSelectCommon(u64, u64, u64, u64, i64 timeout_ms)
{
    ++g_select_calls;
    g_select_last_timeout = timeout_ms;
    return g_select_rc;
}
bool LinuxSignalUpdateMask(core::Process*, u64, bool apply_new, u64 set, u64* old_mask_out)
{
    ++g_update_mask_calls;
    if (old_mask_out != nullptr)
        *old_mask_out = g_mask;
    if (apply_new)
        g_mask = set;
    return true;
}
void LinuxSignalExchangeAction(core::Process*, u32, const core::Process::LinuxSigAction*,
                               core::Process::LinuxSigAction* old_action_out)
{
    if (old_action_out != nullptr)
        *old_action_out = core::Process::LinuxSigAction{};
}
u32 LinuxTimerSignalDequeued(core::Process*, i32)
{
    return 0;
}
void LinuxAlarmCheckAndRaise(core::Process*)
{
    ++g_alarm_checks;
    g_shared |= g_alarm_publish;
    g_alarm_publish = 0;
}

// ---- the kernel code under test (verbatim) ----
#include "bh_cpu_clock_now.inc"
#include "bh_clock_axis_now.inc"
#include "bh_boottime_now.inc"
#include "bh_sleep_relative.inc"
#include "bh_read_sleep_request.inc"
#include "bh_copy_rem_out.inc"
#include "bh_sleep_relative_rem.inc"
#include "bh_cpu_clock_max_rate.inc"
#include "bh_sleep_cpu_clock.inc"
#include "bh_clock_gettime.inc"
#include "bh_nanosleep.inc"
#include "bh_clock_getres.inc"
#include "bh_clock_nanosleep.inc"
#include "bh_claim_signal.inc"
#include "bh_unclaim_signal.inc"
#include "bh_resolve_claimed_timer.inc"
#include "bh_fill_claimed_siginfo.inc"
#include "bh_wait_until.inc"
#include "bh_fatal_default.inc"
#include "bh_deliver_info.inc"
#include "bh_rt_sigaction.inc"
#include "bh_rt_sigprocmask.inc"
#include "bh_rt_sigpending.inc"
#include "bh_rt_sigtimedwait.inc"
#include "bh_epoll_pwait.inc"
#include "bh_seccomp.inc"
#include "bh_syslog.inc"
#include "bh_acct.inc"
#include "bh_sync.inc"
#include "bh_syncfs.inc"
#include "bh_ppoll.inc"
#include "bh_pselect6.inc"

// signal_deliver.cpp's return-path pick and interruptible-wait check,
// verbatim, in a nested namespace: the cases above drive the waits through
// the LinuxWaitInterrupted fake; these drive the real one.
namespace verbatim_pick
{
constexpr u64 kSaRestorer = 0x04000000; // signal_deliver.cpp
::duetos::sync::SpinLock g_signal_deliver_lock{};
#include "bh_pending_for_thread.inc"
#include "bh_pick_eligible.inc"
#include "bh_wait_interrupted.inc"
} // namespace verbatim_pick

// syscall_timer.cpp's TIMER_ABSTIME deadline mapping, verbatim (L21a).
namespace verbatim_timer
{
using ::duetos::core::Process;
#include "bh_timer_abs_deadline.inc"
} // namespace verbatim_timer
} // namespace duetos::subsystems::linux::internal

using namespace duetos::subsystems::linux::internal;

namespace
{

void TestTimeRules()
{
    // B53: 2^64 ns exactly used to compute 0.
    EXPECT_EQ(LinuxTimespecToNs(18446744073LL, 709551616LL), ~u64{0});
    EXPECT_EQ(LinuxTimespecToNs(0x7FFF'FFFF'FFFF'FFFFLL, 999'999'999LL), ~u64{0});
    EXPECT_EQ(LinuxTimespecToNs(18446744073LL, 709551615LL), ~u64{0});
    EXPECT_EQ(LinuxTimespecToNs(2, 5), 2 * kSec + 5);
    EXPECT_EQ(LinuxNsToTicksCeil(~u64{0}, kTick), ~u64{0} / kTick + 1);
    EXPECT_EQ(LinuxNsToTicksCeil(1, kTick), 1u);
    EXPECT_EQ(LinuxNsToTicksCeil(0, kTick), 0u);
    EXPECT_EQ(LinuxNsToTicksCeil(kTick, kTick), 1u);
    EXPECT_EQ(LinuxAbsSleepRemainingNs(5, 9), 0u);
    EXPECT_EQ(LinuxAbsSleepRemainingNs(9, 5), 4u);

    struct Row
    {
        i64 id;
        LinuxClockAxis axis;
        i64 read_rc;
        i64 nsleep_rc;
    };
    const Row rows[] = {
        {0, LinuxClockAxis::Wall, 0, 0},
        {1, LinuxClockAxis::Monotonic, 0, 0},
        {2, LinuxClockAxis::ProcessCpu, 0, 0},
        {3, LinuxClockAxis::ThreadCpu, 0, kEOPNOTSUPP}, // clock_thread has no nsleep op
        {4, LinuxClockAxis::Monotonic, 0, kEOPNOTSUPP},
        {5, LinuxClockAxis::Wall, 0, kEOPNOTSUPP},
        {6, LinuxClockAxis::Monotonic, 0, kEOPNOTSUPP},
        {7, LinuxClockAxis::Boottime, 0, 0},
        {8, LinuxClockAxis::Alarm, kEINVAL, kEOPNOTSUPP},
        {9, LinuxClockAxis::Alarm, kEINVAL, kEOPNOTSUPP},
        {10, LinuxClockAxis::Invalid, kEINVAL, kEINVAL},
        {11, LinuxClockAxis::Tai, 0, 0},
        {12, LinuxClockAxis::Invalid, kEINVAL, kEINVAL},
        {99, LinuxClockAxis::Invalid, kEINVAL, kEINVAL},
        // Dynamic CPU clocks reach posix_cpu_nsleep: decided after the request is read.
        {LinuxMakeCpuClockId(42, false, 2), LinuxClockAxis::ProcessCpu, 0, 0},
        {LinuxMakeCpuClockId(42, true, 2), LinuxClockAxis::ThreadCpu, 0, 0},
        {LinuxMakeCpuClockId(0, true, 2), LinuxClockAxis::ThreadCpu, 0, 0},
        {LinuxMakeCpuClockId(42, false, 3), LinuxClockAxis::Invalid, kEINVAL, kEOPNOTSUPP}, // clock fd: no nsleep op
    };
    for (const Row& r : rows)
    {
        const LinuxPosixClock c = LinuxClassifyPosixClock(static_cast<u64>(r.id));
        EXPECT_TRUE(c.axis == r.axis);
        EXPECT_EQ(c.read_rc, r.read_rc);
        EXPECT_EQ(c.nanosleep_rc, r.nsleep_rc);
        EXPECT_EQ(c.dynamic_cpu, r.id < 0 && c.axis != LinuxClockAxis::Invalid);
    }
    // clockid_t is an int: high bits of the register are ignored.
    EXPECT_TRUE(LinuxClassifyPosixClock(0xFFFF'FFFF'0000'0001ULL).axis == LinuxClockAxis::Monotonic);
}

// B53: a 2^64 ns request is a (practically) endless sleep, not a no-op.
void TestNanosleepNoWrap()
{
    ResetAll();
    g_interrupt_after = 7; // a handled signal ends it
    Ts req{18446744073LL, 709551616LL};
    Ts rem{-1, -1};
    EXPECT_EQ(DoNanosleep(U(&req), U(&rem)), kEINTR);
    EXPECT_EQ(g_wait_calls, 1u);
    EXPECT_TRUE(g_last_wait_ticks > 1'000'000'000ULL);
    EXPECT_TRUE(rem.sec > 1'000'000'000LL);

    ResetAll();
    Ts small{0, 25'000'000}; // 25 ms -> 3 ticks, full sleep zeroes rem
    rem = Ts{-1, -1};
    EXPECT_EQ(DoNanosleep(U(&small), U(&rem)), 0);
    EXPECT_EQ(g_last_wait_ticks, 3u);
    EXPECT_EQ(rem.sec, 0);
    EXPECT_EQ(rem.nsec, 0);
    Ts bad{0, 1'000'000'000};
    EXPECT_EQ(DoNanosleep(U(&bad), 0), kEINVAL);
    EXPECT_EQ(DoNanosleep(U(kBadUser), 0), kEFAULT);
}

// B35: TIMER_ABSTIME is honoured and the clock id is checked.
void TestClockNanosleep()
{
    const Ts canary{0x5A5A, 0x5A5A};
    // Absolute deadline already passed (monotonic now = 100 s): 0 at once,
    // no wait, rem untouched.
    ResetAll();
    Ts past{50, 0};
    Ts rem = canary;
    EXPECT_EQ(DoClockNanosleep(1, kLinuxTimerAbstime, U(&past), U(&rem)), 0);
    EXPECT_EQ(g_wait_calls, 0u);
    EXPECT_EQ(rem.sec, canary.sec);
    EXPECT_EQ(rem.nsec, canary.nsec);

    // Absolute deadline 25 ms ahead: one 3-tick sleep (not 100.025 s).
    ResetAll();
    Ts soon{100, 25'000'000};
    EXPECT_EQ(DoClockNanosleep(1, kLinuxTimerAbstime, U(&soon), U(&rem)), 0);
    EXPECT_EQ(g_wait_calls, 1u);
    EXPECT_EQ(g_last_wait_ticks, 3u);

    // CLOCK_REALTIME stepped back 1 s during the sleep: sleep again.
    ResetAll();
    g_wall_step_once = -static_cast<i64>(kSec);
    Ts wall{1000, 500'000'000};
    EXPECT_EQ(DoClockNanosleep(0, kLinuxTimerAbstime, U(&wall), 0), 0);
    EXPECT_EQ(g_wait_calls, 2u);
    EXPECT_EQ(g_last_wait_ticks, 100u);
    EXPECT_TRUE(g_wall_ns >= 1000 * kSec + 500'000'000ULL);

    // Interrupted absolute sleep: -EINTR, rem never written.
    ResetAll();
    g_interrupt_after = 2;
    Ts later{105, 0};
    rem = canary;
    EXPECT_EQ(DoClockNanosleep(1, kLinuxTimerAbstime, U(&later), U(&rem)), kEINTR);
    EXPECT_EQ(rem.sec, canary.sec);

    // CLOCK_TAI = CLOCK_REALTIME + the adjtimex TAI offset.
    ResetAll();
    g_ntp_tai = 37;
    Ts tai{1037, 0};
    EXPECT_EQ(DoClockNanosleep(11, kLinuxTimerAbstime, U(&tai), 0), 0);
    EXPECT_EQ(g_wait_calls, 0u);
    g_ntp_tai = 0;

    // Relative sleep: unknown flag bits are ignored, rem is written.
    ResetAll();
    Ts rel{0, 10'000'000};
    rem = canary;
    EXPECT_EQ(DoClockNanosleep(7, 0x10, U(&rel), U(&rem)), 0);
    EXPECT_EQ(g_last_wait_ticks, 1u);
    EXPECT_EQ(rem.sec, 0);

    // The clock is checked before the request is read.
    ResetAll();
    EXPECT_EQ(DoClockNanosleep(10, 0, 0, 0), kEINVAL);
    EXPECT_EQ(DoClockNanosleep(99, 0, U(&rel), 0), kEINVAL);
    EXPECT_EQ(DoClockNanosleep(3, 0, U(&rel), 0), kEOPNOTSUPP); // raw syscall: no nsleep op
    EXPECT_EQ(DoClockNanosleep(4, 0, U(&rel), 0), kEOPNOTSUPP);
    EXPECT_EQ(DoClockNanosleep(5, 0, U(&rel), 0), kEOPNOTSUPP);
    EXPECT_EQ(DoClockNanosleep(8, kLinuxTimerAbstime, U(&rel), 0), kEOPNOTSUPP);
    EXPECT_EQ(g_wait_calls, 0u);
    EXPECT_EQ(DoClockNanosleep(1, 0, U(kBadUser), 0), kEFAULT);
    Ts neg{-1, 0};
    EXPECT_EQ(DoClockNanosleep(1, kLinuxTimerAbstime, U(&neg), 0), kEINVAL);

    // Dynamic CPU clocks (posix_cpu_nsleep): the request is read first; a
    // per-thread clock naming pid 0 or the caller's own tid (7) is -EINVAL; a
    // thread outside the caller's group (99) or a missing pid is -EINVAL; a
    // valid process / sibling-thread clock sleeps (TestCpuClockSleep).
    ResetAll();
    const auto cpu = [](u64 id, bool perthread)
    { return static_cast<u64>(static_cast<i64>(LinuxMakeCpuClockId(id, perthread, 2))); };
    EXPECT_EQ(DoClockNanosleep(cpu(0, true), 0, U(kBadUser), 0), kEFAULT);
    EXPECT_EQ(DoClockNanosleep(cpu(0, true), 0, U(&rel), 0), kEINVAL);
    EXPECT_EQ(DoClockNanosleep(cpu(7, true), 0, U(&rel), 0), kEINVAL);
    EXPECT_EQ(DoClockNanosleep(cpu(99, true), 0, U(&rel), 0), kEINVAL);
    EXPECT_EQ(DoClockNanosleep(cpu(1234, true), 0, U(&rel), 0), kEINVAL);
    EXPECT_EQ(DoClockNanosleep(cpu(777, false), 0, U(&rel), 0), kEINVAL);
    EXPECT_EQ(g_wait_calls, 0u);
}

// C1: clock_nanosleep on CPU-time clocks sleeps until the clock reaches the
// deadline instead of reporting -EOPNOTSUPP.
void TestCpuClockSleep()
{
    const Ts canary{0x5A5A, 0x5A5A};
    Ts rel{0, 35'000'000};
    Ts rem = canary;
    // PROCESS_CPUTIME_ID (static id 2), relative: polls once per tick until the
    // process clock (which advances with wall time here) passes 35 ms.
    ResetAll();
    g_cpu_follow_wait = true;
    EXPECT_EQ(DoClockNanosleep(2, 0, U(&rel), U(&rem)), 0);
    EXPECT_EQ(g_wait_calls, 4u);
    EXPECT_EQ(rem.sec, canary.sec); // rem is written only when interrupted

    // A sibling thread's CPU clock advances at most 1 CPU ns per wall ns, so a
    // single wall sleep of the whole remainder (4 ticks) suffices.
    ResetAll();
    g_cpu_follow_wait = true;
    const u64 sib = static_cast<u64>(static_cast<i64>(LinuxMakeCpuClockId(8, true, 2)));
    EXPECT_EQ(DoClockNanosleep(sib, 0, U(&rel), 0), 0);
    EXPECT_EQ(g_wait_calls, 1u);
    EXPECT_EQ(g_last_wait_ticks, 4u);

    // A dynamic process clock naming this process.
    ResetAll();
    g_cpu_follow_wait = true;
    const u64 self_proc = static_cast<u64>(static_cast<i64>(LinuxMakeCpuClockId(0, false, 2)));
    EXPECT_EQ(DoClockNanosleep(self_proc, 0, U(&rel), 0), 0);
    EXPECT_EQ(g_wait_calls, 4u);

    // Interrupted relative sleep: -EINTR, rem = CPU time still to sleep.
    ResetAll();
    g_cpu_follow_wait = true;
    g_interrupt_after = 1;
    rem = canary;
    EXPECT_EQ(DoClockNanosleep(sib, 0, U(&rel), U(&rem)), kEINTR);
    EXPECT_EQ(rem.sec, 0);
    EXPECT_EQ(rem.nsec, 25'000'000);

    // TIMER_ABSTIME: a deadline the clock already passed returns 0 at once;
    // a later one sleeps; rem is never written.
    ResetAll();
    Ts passed{0, 60'000'000};
    rem = canary;
    EXPECT_EQ(DoClockNanosleep(2, kLinuxTimerAbstime, U(&passed), U(&rem)), 0);
    EXPECT_EQ(g_wait_calls, 0u);
    EXPECT_EQ(rem.sec, canary.sec);
    g_cpu_follow_wait = true;
    Ts later{0, 100'000'000};
    EXPECT_EQ(DoClockNanosleep(2, kLinuxTimerAbstime, U(&later), U(&rem)), 0);
    EXPECT_EQ(g_wait_calls, 4u);
    EXPECT_EQ(rem.sec, canary.sec);
    // Interrupted absolute sleep: -EINTR, rem untouched.
    ResetAll();
    g_interrupt_after = 1;
    EXPECT_EQ(DoClockNanosleep(sib, kLinuxTimerAbstime, U(&later), U(&rem)), kEINTR);
    EXPECT_EQ(rem.sec, canary.sec);

    // The raw THREAD_CPUTIME_ID stays -EOPNOTSUPP; the caller's own thread
    // clock stays -EINVAL.
    ResetAll();
    EXPECT_EQ(DoClockNanosleep(3, 0, U(&rel), 0), kEOPNOTSUPP);
    EXPECT_EQ(DoClockNanosleep(static_cast<u64>(static_cast<i64>(LinuxMakeCpuClockId(7, true, 2))), 0, U(&rel), 0),
              kEINVAL);
    EXPECT_EQ(g_wait_calls, 0u);

    // Sibling thread crosses deadline AND exits during sleep_wall (independent
    // of wall-time coupling): terminal ticks satisfy deadline -> returns 0
    // immediately without falling into wait_signal() indefinitely!
    ResetAll();
    g_sib_exit_bonus_ticks = 4; // +40 ms > 35 ms relative request
    g_sib_exit_on_wait = true;
    EXPECT_EQ(DoClockNanosleep(sib, 0, U(&rel), U(&rem)), 0);
    EXPECT_EQ(g_wait_calls, 1u); // only the single bounded sleep step; NO infinite wait_signal

    // Sibling thread advances +20 ms and exits BEFORE reaching 35 ms deadline:
    // first wait finishes normally (4 ticks < 10), then dead-target wait_signal()
    // is interrupted and reports exact terminal remainder 15 ms (not stale 35 ms).
    ResetAll();
    g_sib_exit_bonus_ticks = 2; // +20 ms < 35 ms
    g_sib_exit_on_wait = true;
    g_interrupt_after = 10;
    rem = canary;
    EXPECT_EQ(DoClockNanosleep(sib, 0, U(&rel), U(&rem)), kEINTR);
    EXPECT_EQ(g_wait_calls, 2u);
    EXPECT_EQ(rem.sec, 0);
    EXPECT_EQ(rem.nsec, 15'000'000);

    // Foreign process clock (pid 42): target crosses deadline and exits during
    // sleep_wall -> retained Process still exposes terminal CPU ticks -> returns 0!
    ResetAll();
    g_sib_exit_bonus_ticks = 4; // +40 ms > 35 ms
    g_other_proc_exit_on_wait = true;
    const u64 other_proc = static_cast<u64>(static_cast<i64>(LinuxMakeCpuClockId(42, false, 2)));
    EXPECT_EQ(DoClockNanosleep(other_proc, 0, U(&rel), U(&rem)), 0);
    EXPECT_EQ(g_wait_calls, 1u);

    // B3: Process CPU-clock exit race — target advances final ticks past
    // deadline and publishes Exited BETWEEN SleepCpuClock's first
    // ProcessLinuxCpuTimes read and ProcessLifecycleLoad -> re-read captures
    // terminal ticks and returns 0 without entering wait_signal()!
    ResetAll();
    g_other_proc_race_on_lifecycle = true;
    g_other_proc_race_bonus = 4; // +40 ms > 35 ms
    EXPECT_EQ(DoClockNanosleep(other_proc, 0, U(&rel), U(&rem)), 0);
    EXPECT_EQ(g_wait_calls, 1u);

    // B4: >64 intervening unrelated thread exits overwrite the entire global
    // 64-entry ring while the sleeper is in sleep_wall -> registered waiter
    // still delivers the target's exact terminal sample (no Gone / hang)!
    ResetAll();
    g_sib_exit_bonus_ticks = 4; // +40 ms > 35 ms
    g_sib_exit_on_wait = true;
    g_sib_exit_intervening_exits = 80; // > kRingCap (64)
    EXPECT_EQ(DoClockNanosleep(sib, 0, U(&rel), U(&rem)), 0);
    EXPECT_EQ(g_wait_calls, 1u);
    EXPECT_EQ(g_exit_table.ActiveWaiterCount(), 0u); // cleanly unregistered on exit
    // Confirm the ring really evicted tid 8 (unregistered lookup returns false).
    {
        u64 u_tmp = 0;
        u64 s_tmp = 0;
        EXPECT_TRUE(!g_exit_table.LookupExited(8, g_proc.pid, nullptr, &u_tmp, &s_tmp));
    }

    // B4 early-exit remainder across >64 intervening exits: exact terminal
    // remainder (15 ms), never stale 35 ms!
    ResetAll();
    g_sib_exit_bonus_ticks = 2; // +20 ms < 35 ms
    g_sib_exit_on_wait = true;
    g_sib_exit_intervening_exits = 80; // > kRingCap (64)
    g_interrupt_after = 10;
    rem = canary;
    EXPECT_EQ(DoClockNanosleep(sib, 0, U(&rel), U(&rem)), kEINTR);
    EXPECT_EQ(g_wait_calls, 2u);
    EXPECT_EQ(rem.sec, 0);
    EXPECT_EQ(rem.nsec, 15'000'000);
    EXPECT_EQ(g_exit_table.ActiveWaiterCount(), 0u);

    // L10 r4 B2: sibling CPU-clock reads (clock_gettime and clock_nanosleep
    // initial check) MUST route through SchedTaskCpuTicksForOwner without
    // touching the legacy SchedTaskBelongsToProcessByTid / SchedTaskCpuTicksById
    // helpers, and MUST reject an already-exited sibling even when its terminal
    // ticks remain in g_exit_table.
    ResetAll();
    Ts ts_out{};
    EXPECT_EQ(DoClockGetTime(sib, U(&ts_out)), 0);
    EXPECT_EQ(g_legacy_tid_clock_calls, 0u);
    g_sib_alive = false;
    g_exit_table.RecordExit(8, g_proc.pid, 9, 2);
    EXPECT_EQ(DoClockGetTime(sib, U(&ts_out)), kEINVAL);
    EXPECT_EQ(DoClockNanosleep(sib, 0, U(&rel), 0), kEINVAL);
    EXPECT_EQ(g_legacy_tid_clock_calls, 0u);

    // L10 r4 B4: intrusive stack-owned waiter list supports >32 concurrent
    // sleepers with zero fixed cap and preserves every waiter's terminal ticks
    // across >64 intervening exits that completely overwrite the recent ring.
    ResetAll();
    constexpr u32 kManyWaiters = 48;
    duetos::sched::ExitedTaskCpuWaiter many[kManyWaiters]{};
    for (u32 i = 0; i < kManyWaiters; ++i)
        g_exit_table.RegisterWaiter(&many[i], 100ULL + i, g_proc.pid);
    EXPECT_EQ(g_exit_table.ActiveWaiterCount(), kManyWaiters);
    for (u32 i = 0; i < kManyWaiters; ++i)
        g_exit_table.RecordExit(100ULL + i, g_proc.pid, 10ULL + i, 20ULL + i);
    for (u32 i = 0; i < 80; ++i)
        g_exit_table.RecordExit(2000ULL + i, 999ULL, 1, 1);
    for (u32 i = 0; i < kManyWaiters; ++i)
    {
        u64 u_got = 0;
        u64 s_got = 0;
        EXPECT_TRUE(g_exit_table.LookupExited(100ULL + i, g_proc.pid, &many[i], &u_got, &s_got));
        EXPECT_EQ(u_got, 10ULL + i);
        EXPECT_EQ(s_got, 20ULL + i);
    }
    // Unregister in mixed order (even indices then odd indices) to exercise head/mid/tail unlink.
    for (u32 i = 0; i < kManyWaiters; i += 2)
        g_exit_table.UnregisterWaiter(&many[i]);
    EXPECT_EQ(g_exit_table.ActiveWaiterCount(), kManyWaiters / 2);
    for (u32 i = 1; i < kManyWaiters; i += 2)
        g_exit_table.UnregisterWaiter(&many[i]);
    EXPECT_EQ(g_exit_table.ActiveWaiterCount(), 0u);
}

void TestCpuSleepArithmetic()
{
    constexpr u64 kT = 10'000'000;
    constexpr u64 kMax = ~static_cast<u64>(0);
    EXPECT_EQ(LinuxCpuSleepDeadlineNs(5'000, 1'000, false), 6'000u);
    EXPECT_EQ(LinuxCpuSleepDeadlineNs(5'000, 1'000, true), 5'000u);
    EXPECT_EQ(LinuxCpuSleepDeadlineNs(kMax - 10, 100, false), kMax);
    EXPECT_EQ(LinuxCpuSleepStepNs(100, 100, 1, kT), 0u);
    EXPECT_EQ(LinuxCpuSleepStepNs(35'000'000, 0, 1, kT), 35'000'000u);
    EXPECT_EQ(LinuxCpuSleepStepNs(80'000'000, 0, 4, kT), 20'000'000u);
    EXPECT_EQ(LinuxCpuSleepStepNs(35'000'000, 0, 4, kT), kT);
    EXPECT_EQ(LinuxCpuSleepStepNs(35'000'000, 0, 0, kT), 35'000'000u);
    EXPECT_EQ(LinuxCpuSleepStepNs(kMax, 0, kMax, kT), kT);
}

void TestCpuSleepLoop()
{
    constexpr u64 kT = 10'000'000;
    {
        u64 clk = 0;
        int steps = 0;
        const LinuxCpuSleepOutcome o = LinuxCpuSleepLoop(
            0, 35'000'000, ~u64{0}, kT,
            [&](u64* v)
            {
                *v = clk;
                return LinuxCpuClockSample::Alive;
            },
            [&](u64)
            {
                clk += kT;
                ++steps;
                return false;
            },
            [] {});
        EXPECT_EQ(o.rc, 0);
        EXPECT_EQ(steps, 4);
    }
    {
        u64 clk = 0;
        int steps = 0;
        const LinuxCpuSleepOutcome o = LinuxCpuSleepLoop(
            0, 35'000'000, 1, kT,
            [&](u64* v)
            {
                *v = clk;
                return LinuxCpuClockSample::Alive;
            },
            [&](u64)
            {
                clk += kT;
                return ++steps == 2;
            },
            [] {});
        EXPECT_EQ(o.rc, kEINTR);
        EXPECT_EQ(o.rem_ns, 15'000'000u);
    }
    {
        u64 clk = 0;
        const LinuxCpuSleepOutcome o = LinuxCpuSleepLoop(
            0, 5'000'000, 1, kT,
            [&](u64* v)
            {
                *v = clk;
                return LinuxCpuClockSample::Alive;
            },
            [&](u64)
            {
                clk += kT;
                return true;
            },
            [] {});
        EXPECT_EQ(o.rc, 0); // a signal after the deadline was crossed still reports 0
    }
    {
        // Target exited AFTER crossing deadline: returns 0 without wait_signal().
        int waited = 0;
        const LinuxCpuSleepOutcome o = LinuxCpuSleepLoop(
            3'000'000, 13'000'000, 1, kT,
            [](u64* v)
            {
                *v = 15'000'000;
                return LinuxCpuClockSample::Exited;
            },
            [](u64) { return false; }, [&] { ++waited; });
        EXPECT_EQ(waited, 0);
        EXPECT_EQ(o.rc, 0);
    }
    {
        // Target advanced from 3ms to 8ms and exited BEFORE 13ms deadline:
        // waits for signal, reports exact remainder 5ms (not stale 10ms).
        int waited = 0;
        const LinuxCpuSleepOutcome o = LinuxCpuSleepLoop(
            3'000'000, 13'000'000, 1, kT,
            [](u64* v)
            {
                *v = 8'000'000;
                return LinuxCpuClockSample::Exited;
            },
            [](u64) { return false; }, [&] { ++waited; });
        EXPECT_EQ(waited, 1);
        EXPECT_EQ(o.rc, kEINTR);
        EXPECT_EQ(o.rem_ns, 5'000'000u);
    }
    {
        int waited = 0;
        const LinuxCpuSleepOutcome o = LinuxCpuSleepLoop(
            3'000'000, 13'000'000, 1, kT, [](u64*) { return LinuxCpuClockSample::Gone; }, [](u64) { return false; },
            [&] { ++waited; });
        EXPECT_EQ(waited, 1);
        EXPECT_EQ(o.rc, kEINTR);
        EXPECT_EQ(o.rem_ns, 10'000'000u);
    }
}

// B54: clock_getres validates the id like clock_gettime (even with res NULL).
void TestClockGetres()
{
    ResetAll();
    Ts res{-1, -1};
    EXPECT_EQ(DoClockGetres(0, U(&res)), 0);
    EXPECT_EQ(res.sec, 0);
    EXPECT_EQ(res.nsec, static_cast<i64>(kTick));
    EXPECT_EQ(DoClockGetres(1, 0), 0);
    EXPECT_EQ(DoClockGetres(99, 0), kEINVAL);
    EXPECT_EQ(DoClockGetres(10, U(&res)), kEINVAL);
    EXPECT_EQ(DoClockGetres(8, U(&res)), kEINVAL);
    EXPECT_EQ(DoClockGetres(static_cast<u64>(static_cast<i64>(LinuxMakeCpuClockId(777, false, 2))), U(&res)), kEINVAL);
    EXPECT_EQ(DoClockGetres(static_cast<u64>(static_cast<i64>(LinuxMakeCpuClockId(42, false, 2))), U(&res)), 0);
    EXPECT_EQ(DoClockGetres(1, U(kBadUser)), kEFAULT);

    // Per-thread CPU clocks only inside the caller's thread group: a foreign
    // live thread (99) reads exactly like a missing one (no tid oracle).
    EXPECT_EQ(DoClockGetres(static_cast<u64>(static_cast<i64>(LinuxMakeCpuClockId(8, true, 2))), 0), 0);
    EXPECT_EQ(DoClockGetres(static_cast<u64>(static_cast<i64>(LinuxMakeCpuClockId(99, true, 2))), 0), kEINVAL);
    EXPECT_EQ(DoClockGetres(static_cast<u64>(static_cast<i64>(LinuxMakeCpuClockId(1234, true, 2))), 0), kEINVAL);
}

// sysinfo(2).uptime and /proc/uptime read BoottimeNowNs: MONOTONIC plus S3 sleep.
void TestBoottimeNowNs()
{
    ResetAll();
    duetos::time::g_boot_offset_ns = 0;
    EXPECT_EQ(BoottimeNowNs(), 100 * kSec);
    duetos::time::g_boot_offset_ns = 330ULL * 1'000'000'000ULL;
    EXPECT_EQ(BoottimeNowNs(), 430 * kSec);
    duetos::time::g_boot_offset_ns = ~0ULL;
    EXPECT_EQ(BoottimeNowNs(), ~0ULL);
    duetos::time::g_boot_offset_ns = 0;
}

// L21a: timer_settime(TIMER_ABSTIME) on a CLOCK_BOOTTIME timer. The value
// comes from clock_gettime(CLOCK_BOOTTIME), which includes the S3 sleep total,
// while the timer table runs on the monotonic axis: the deadline must be the
// value minus the sleep, not the raw value (which fires late by every sleep).
void TestBoottimeTimerAbstime()
{
    ResetAll();
    using verbatim_timer::TimerAbsDeadlineToMono;
    using P = duetos::core::Process;
    LinuxCpuClockId c{};
    EXPECT_EQ(LinuxTimerClassifyClock(7, &c), 0);
    EXPECT_TRUE(c.kind == LinuxClockKind::Boottime);
    EXPECT_EQ(LinuxTimerClassifyClock(1, &c), 0);
    EXPECT_TRUE(c.kind == LinuxClockKind::Monotonic);

    duetos::time::g_boot_offset_ns = 330ULL * kSec; // 330 s asleep so far
    const u64 boot_now = ClockAxisNowNs(LinuxClockAxis::Boottime);
    EXPECT_EQ(boot_now, g_mono_ns + 330ULL * kSec);
    const u64 off = duetos::time::BoottimeOffsetNs();
    // clock_gettime(CLOCK_BOOTTIME) + 1 s, armed absolute: fires in 1 s.
    EXPECT_EQ(TimerAbsDeadlineToMono(P::kLinuxTimerClockBoottime, boot_now + kSec, 0, off, g_mono_ns, g_mono_ns),
              g_mono_ns + kSec);
    // A BOOTTIME value already in the past (or below the offset) fires now, never 0.
    EXPECT_EQ(TimerAbsDeadlineToMono(P::kLinuxTimerClockBoottime, boot_now - kSec, 0, off, g_mono_ns, g_mono_ns),
              g_mono_ns);
    EXPECT_EQ(TimerAbsDeadlineToMono(P::kLinuxTimerClockBoottime, 5, 0, off, 0, 0), 1u);
    // MONOTONIC values stay as they are while the vDSO and the kernel clock agree; REALTIME goes through the wall pair.
    EXPECT_EQ(TimerAbsDeadlineToMono(P::kLinuxTimerClockMonotonic, g_mono_ns + kSec, 0, off, g_mono_ns, g_mono_ns),
              g_mono_ns + kSec);
    EXPECT_EQ(
        TimerAbsDeadlineToMono(P::kLinuxTimerClockRealtime, g_wall_ns + 2 * kSec, g_wall_ns, off, g_mono_ns, g_mono_ns),
        g_mono_ns + 2 * kSec);
    // The helper saturates instead of wrapping.
    EXPECT_EQ(LinuxTimerAbsBoottimeToMono(~0ULL, 0, 10, 10), ~0ULL);
    EXPECT_EQ(LinuxTimerAbsBoottimeToMono(~0ULL, ~0ULL, 10, 10), 10u);
    duetos::time::g_boot_offset_ns = 0;
}

void TestClockGettime()
{
    ResetAll();
    Ts ts{-1, -1};
    EXPECT_EQ(DoClockGetTime(0, U(&ts)), 0);
    EXPECT_EQ(ts.sec, 1000);
    EXPECT_EQ(DoClockGetTime(1, U(&ts)), 0);
    EXPECT_EQ(ts.sec, 100);
    // CLOCK_BOOTTIME (7) is the coherent MONOTONIC read plus the S3 sleep total.
    EXPECT_EQ(DoClockGetTime(7, U(&ts)), 0);
    EXPECT_EQ(ts.sec, 100); // nothing slept: BOOTTIME == MONOTONIC
    duetos::time::g_boot_offset_ns = 330ULL * 1'000'000'000ULL;
    EXPECT_EQ(DoClockGetTime(7, U(&ts)), 0);
    EXPECT_EQ(ts.sec, 430); // MONOTONIC (100 s) + 330 s asleep
    EXPECT_EQ(DoClockGetTime(1, U(&ts)), 0);
    EXPECT_EQ(ts.sec, 100); // MONOTONIC does not count the sleep
    duetos::time::g_boot_offset_ns = ~0ULL;
    EXPECT_EQ(DoClockGetTime(7, U(&ts)), 0);
    EXPECT_EQ(static_cast<u64>(ts.sec), ~0ULL / 1'000'000'000ULL); // saturates
    duetos::time::g_boot_offset_ns = 0;
    g_ntp_tai = 37;
    EXPECT_EQ(DoClockGetTime(11, U(&ts)), 0);
    EXPECT_EQ(ts.sec, 1037);
    g_ntp_tai = 0;
    ts = Ts{-1, -1};
    EXPECT_EQ(DoClockGetTime(99, U(&ts)), kEINVAL);
    EXPECT_EQ(DoClockGetTime(10, U(&ts)), kEINVAL);
    EXPECT_EQ(DoClockGetTime(8, U(&ts)), kEINVAL);
    EXPECT_EQ(ts.sec, -1);
    EXPECT_EQ(DoClockGetTime(static_cast<u64>(static_cast<i64>(LinuxMakeCpuClockId(42, false, 3))), U(&ts)), kEINVAL);

    // CLOCK_THREAD_CPUTIME_ID reads the caller's ticks (5 user + 1 system);
    // a foreign thread's clock is refused and leaves the buffer alone.
    ts = Ts{-1, -1};
    EXPECT_EQ(DoClockGetTime(3, U(&ts)), 0);
    EXPECT_EQ(static_cast<u64>(ts.sec) * kSec + static_cast<u64>(ts.nsec), 6 * kTick);
    ts = Ts{-1, -1};
    EXPECT_EQ(DoClockGetTime(static_cast<u64>(static_cast<i64>(LinuxMakeCpuClockId(99, true, 2))), U(&ts)), kEINVAL);
    EXPECT_EQ(ts.sec, -1);
    EXPECT_EQ(DoClockGetTime(static_cast<u64>(static_cast<i64>(LinuxMakeCpuClockId(8, true, 2))), U(&ts)), 0);
}

// B55: sigsetsize must be sizeof(sigset_t) (rt_sigpending: at most).
void TestSigsetsize()
{
    ResetAll();
    u64 set = Bit(10);
    u64 old = 0;
    EXPECT_EQ(DoRtSigprocmask(0, U(&set), U(&old), 0), kEINVAL);
    EXPECT_EQ(DoRtSigprocmask(0, U(&set), U(&old), 4), kEINVAL);
    EXPECT_EQ(DoRtSigprocmask(0, U(&set), U(&old), 16), kEINVAL);
    EXPECT_EQ(g_update_mask_calls, 0u);
    EXPECT_EQ(DoRtSigprocmask(2, U(&set), U(&old), 8), 0);
    EXPECT_EQ(g_mask, Bit(10));

    u64 act[4] = {0, 0, 0, 0};
    EXPECT_EQ(DoRtSigaction(10, U(act), 0, 0), kEINVAL);
    EXPECT_EQ(DoRtSigaction(10, U(act), 0, 16), kEINVAL);
    EXPECT_EQ(DoRtSigaction(10, U(act), 0, 8), 0);

    g_shared = Bit(10) | Bit(40);
    EXPECT_EQ(DoRtSigpending(0, 0), 0); // nothing to copy
    u64 pend = ~u64{0};
    EXPECT_EQ(DoRtSigpending(U(&pend), 16), kEINVAL);
    EXPECT_EQ(DoRtSigpending(U(&pend), 4), 0); // low 4 bytes only
    EXPECT_EQ(pend, 0xFFFF'FFFF'0000'0000ULL | Bit(10));
    EXPECT_EQ(DoRtSigpending(U(&pend), 8), 0);
    EXPECT_EQ(pend, Bit(10) | Bit(40));
    EXPECT_EQ(DoRtSigpending(U(kBadUser), 8), kEFAULT);
}

// rt_sigtimedwait used to return -EINTR unconditionally (sigwait looped).
void TestSigtimedwait()
{
    duetos::subsystems::linux::internal::LinuxSiginfoT info{};
    const u64 usr1 = Bit(10);
    const u64 usr2 = Bit(12);
    Ts zero{0, 0};

    ResetAll();
    EXPECT_EQ(DoRtSigtimedwait(U(&usr1), 0, 0, 4), kEINVAL);

    // A queued SIGUSR1 is taken, with its sender info.
    ResetAll();
    g_shared = usr1;
    g_has_info[10] = true;
    g_info[10] = duetos::core::LinuxSigInfo{10, 0, -1, 77, 1000, 0, 0x1234};
    EXPECT_EQ(DoRtSigtimedwait(U(&usr1), U(&info), 0, 8), 10);
    EXPECT_EQ(info.si_signo, 10);
    EXPECT_EQ(info.si_code, -1);
    EXPECT_EQ(info.fields.kill.si_pid, 77);
    EXPECT_EQ(g_shared, 0u);

    // The thread's private set goes first.
    ResetAll();
    g_shared = usr1;
    g_thread = usr2;
    const u64 both = usr1 | usr2;
    EXPECT_EQ(DoRtSigtimedwait(U(&both), 0, 0, 8), 12);
    EXPECT_EQ(g_shared, usr1);

    // SIGKILL is never taken; nothing else pending + zero timeout: -EAGAIN.
    ResetAll();
    g_shared = Bit(9);
    const u64 kill_set = Bit(9);
    EXPECT_EQ(DoRtSigtimedwait(U(&kill_set), 0, U(&zero), 8), kEAGAIN);
    EXPECT_EQ(g_shared, Bit(9));

    // 25 ms timeout, nothing arrives: -EAGAIN after 3 ticks.
    ResetAll();
    Ts t25{0, 25'000'000};
    EXPECT_EQ(DoRtSigtimedwait(U(&usr1), 0, U(&t25), 8), kEAGAIN);
    EXPECT_EQ(g_ticks, 1003u);

    // A signal published while blocked wakes the wait and is taken.
    ResetAll();
    g_publish_on_block = usr1;
    EXPECT_EQ(DoRtSigtimedwait(U(&usr1), U(&info), 0, 8), 10);
    EXPECT_EQ(info.si_code, duetos::subsystems::linux::internal::kLinuxSiKernel);
    EXPECT_EQ(g_wait_calls, 1u);

    // A handled signal outside the set ends the wait; so does cancellation.
    ResetAll();
    g_wait_interrupted = true;
    EXPECT_EQ(DoRtSigtimedwait(U(&usr1), 0, 0, 8), kEINTR);
    ResetAll();
    g_cancel_block = true;
    EXPECT_EQ(DoRtSigtimedwait(U(&usr1), 0, 0, 8), kEINTR);

    // Another queued instance remains: its bit is re-published.
    ResetAll();
    g_shared = usr1;
    g_rearm = true;
    EXPECT_EQ(DoRtSigtimedwait(U(&usr1), 0, 0, 8), 10);
    EXPECT_EQ(g_shared, usr1);

    // A failed info copy-out puts the signal back.
    ResetAll();
    g_shared = usr1;
    EXPECT_EQ(DoRtSigtimedwait(U(&usr1), U(kBadUser), 0, 8), kEFAULT);
    EXPECT_EQ(g_unclaims, 1u);
    EXPECT_EQ(g_shared, usr1);

    // Zero timeout polls once and never sleeps: -EAGAIN even with a handled
    // signal outside the set pending (Linux returns -EINTR only for a sleep a
    // signal cut short); a timer due now is raised before the poll.
    ResetAll();
    g_wait_interrupted = true;
    EXPECT_EQ(DoRtSigtimedwait(U(&usr1), 0, U(&zero), 8), kEAGAIN);
    EXPECT_EQ(g_wait_calls, 0u);
    ResetAll();
    g_wait_interrupted = true;
    g_shared = usr1;
    EXPECT_EQ(DoRtSigtimedwait(U(&usr1), 0, U(&zero), 8), 10);
    ResetAll();
    const u64 alrm = Bit(14);
    g_alarm_publish = alrm;
    EXPECT_EQ(DoRtSigtimedwait(U(&alrm), 0, U(&zero), 8), 14);
    EXPECT_EQ(g_alarm_checks, 1u);

    ResetAll();
    Ts bad{0, -1};
    EXPECT_EQ(DoRtSigtimedwait(U(&usr1), 0, U(&bad), 8), kEINVAL);
    EXPECT_EQ(DoRtSigtimedwait(U(kBadUser), 0, 0, 8), kEFAULT);
}

// Shared claim helpers (signal_deliver.cpp) and the readiness-checked wait.
void TestSharedClaim()
{
    using duetos::subsystems::linux::internal::LinuxClaimedSignal;
    ResetAll();
    LinuxClaimedSignal c{};
    EXPECT_FALSE(LinuxClaimSignal(&g_proc, 7, Bit(10), &c));
    g_shared = Bit(3) | Bit(10);
    g_thread = Bit(12);
    // The thread's private set first, even with a lower process-wide signal.
    EXPECT_TRUE(LinuxClaimSignal(&g_proc, 7, Bit(3) | Bit(12), &c));
    EXPECT_EQ(c.sig, 12u);
    EXPECT_EQ(c.thread_tid, 7u);
    // Then the lowest process-wide one; `rearm` reports a remaining instance.
    g_rearm = true;
    EXPECT_TRUE(LinuxClaimSignal(&g_proc, 7, Bit(3) | Bit(10), &c));
    EXPECT_EQ(c.sig, 3u);
    EXPECT_EQ(c.thread_tid, 0u);
    EXPECT_TRUE(c.rearm);
    EXPECT_EQ(g_shared, Bit(10));
    LinuxUnclaimSignal(&g_proc, c);
    EXPECT_EQ(g_shared, Bit(3) | Bit(10));

    // A timer instance resolves its overrun once; a bare bitmap raise is SI_KERNEL.
    ResetAll();
    g_shared = Bit(14);
    g_has_info[14] = true;
    g_info[14] = duetos::core::LinuxSigInfo{14, 0, duetos::core::kLinuxSiTimerCode, 3, 0, 0, 0};
    EXPECT_TRUE(LinuxClaimSignal(&g_proc, 7, Bit(14), &c));
    duetos::subsystems::linux::internal::LinuxSiginfoT info{};
    LinuxFillClaimedSiginfo(&g_proc, c, &info);
    EXPECT_EQ(c.info.status, duetos::subsystems::linux::internal::kLinuxTimerOverrunResolved);
    EXPECT_EQ(info.si_code, duetos::core::kLinuxSiTimerCode);
    c = LinuxClaimedSignal{};
    c.sig = 10;
    LinuxFillClaimedSiginfo(&g_proc, c, &info);
    EXPECT_EQ(info.si_code, duetos::subsystems::linux::internal::kLinuxSiKernel);

    // The pure return-path rule shared by delivery and interruptible waits.
    EXPECT_TRUE(LinuxClassifyUnblockedSignal(15, 0, true) == LinuxUnblockedSignalAction::Terminate);
    EXPECT_TRUE(LinuxClassifyUnblockedSignal(17, 0, false) == LinuxUnblockedSignalAction::Keep);
    EXPECT_TRUE(LinuxClassifyUnblockedSignal(15, 1, true) == LinuxUnblockedSignalAction::Keep);
    EXPECT_TRUE(LinuxClassifyUnblockedSignal(10, 0x401000, true) == LinuxUnblockedSignalAction::RunHandler);
    // SIGKILL / SIGSTOP: applied by the send path, never by the return path.
    EXPECT_TRUE(LinuxClassifyUnblockedSignal(9, 0, true) == LinuxUnblockedSignalAction::Keep);
    EXPECT_TRUE(LinuxClassifyUnblockedSignal(19, 0, false) == LinuxUnblockedSignalAction::Keep);

    // Readiness-checked wait: Ready, Deadline, Interrupted, Cancelled.
    ResetAll();
    bool flag = true;
    const auto ready = [](void* raw) -> bool { return *static_cast<bool*>(raw); };
    EXPECT_TRUE(LinuxInterruptibleWaitUntil(&g_proc, ~u64{0}, ready, &flag) == LinuxWaitResult::Ready);
    flag = false;
    EXPECT_TRUE(LinuxInterruptibleWaitUntil(&g_proc, g_ticks + 3, ready, &flag) == LinuxWaitResult::Deadline);
    EXPECT_EQ(g_ticks, 1003u);
    g_wait_interrupted = true;
    EXPECT_TRUE(LinuxInterruptibleWaitUntil(&g_proc, ~u64{0}, nullptr, nullptr) == LinuxWaitResult::Interrupted);
    g_wait_interrupted = false;
    g_cancel_block = true;
    EXPECT_TRUE(LinuxInterruptibleWaitUntil(&g_proc, ~u64{0}, ready, &flag) == LinuxWaitResult::Cancelled);
}

void SendSigtermFromAnotherTask()
{
    const duetos::core::LinuxSigInfo term{15, 0, duetos::core::kLinuxSiUserCode, 55, 0, 0, 0};
    (void)LinuxSignalDeliverInfo(&g_proc, term, 0, true, nullptr);
}

// Linux default actions: only the ignore set, SIGCONT and the stop set do not
// terminate. SIGALRM / SIGVTALRM / SIGPROF, the core-dump class and the
// real-time signals all do (review: the old allow-list missed them).
void TestFatalDefaultSet()
{
    const u32 non_terminating[] = {17, 18, 19, 20, 21, 22, 23, 28};
    for (u32 sig = 1; sig <= 64; ++sig)
    {
        bool expect_fatal = true;
        for (const u32 n : non_terminating)
            expect_fatal = expect_fatal && sig != n;
        EXPECT_EQ(LinuxSignalIsFatalDefault(sig), expect_fatal);
    }
    EXPECT_TRUE(LinuxSignalIsFatalDefault(14)); // SIGALRM
    EXPECT_TRUE(LinuxSignalIsFatalDefault(26)); // SIGVTALRM
    EXPECT_TRUE(LinuxSignalIsFatalDefault(27)); // SIGPROF
    EXPECT_TRUE(LinuxSignalIsFatalDefault(4));  // SIGILL
    EXPECT_TRUE(LinuxSignalIsFatalDefault(31)); // SIGSYS
    EXPECT_TRUE(LinuxSignalIsFatalDefault(34)); // SIGRTMIN
    EXPECT_TRUE(LinuxSignalIsFatalDefault(64)); // SIGRTMAX
    EXPECT_FALSE(LinuxSignalIsFatalDefault(0));
    EXPECT_FALSE(LinuxSignalIsFatalDefault(65));

    // Unblocked SIG_DFL SIGALRM sent with kill(2): terminates at send time.
    ResetAll();
    const duetos::core::LinuxSigInfo alrm{14, 0, duetos::core::kLinuxSiUserCode, 55, 0, 0, 0};
    EXPECT_EQ(LinuxSignalDeliverInfo(&g_proc, alrm, 0, true, nullptr), 0);
    EXPECT_EQ(g_kills, 1u);
    EXPECT_EQ(g_group_exit_sig, 14u);
}

// Review BLOCKING (round 3): the "kill when unblocked" half, on the real
// PickEligible / LinuxWaitInterrupted (signal_deliver.cpp). A pending SIG_DFL
// fatal-default signal the thread no longer blocks is picked as Terminate and
// ends a wait; SIG_IGN, a non-fatal default, and SIGKILL / SIGSTOP are not
// acted on; a handled one runs its handler.
void TestReturnPathPick()
{
    using verbatim_pick::LinuxWaitInterrupted;
    using verbatim_pick::PickEligible;
    u64 dropped = 0;
    u64 rearm = 0;
    bool fatal = false;

    // SIGTERM sent while blocked (left pending by the send path), then unblocked.
    ResetAll();
    const duetos::core::LinuxSigInfo term{15, 0, duetos::core::kLinuxSiUserCode, 55, 0, 0, 0};
    g_mask = Bit(15);
    EXPECT_EQ(LinuxSignalDeliverInfo(&g_proc, term, 0, true, nullptr), 0);
    EXPECT_EQ(g_kills, 0u);
    EXPECT_EQ(PickEligible(&g_proc, 7, dropped, rearm, fatal), 0u); // still blocked
    EXPECT_FALSE(fatal);
    EXPECT_FALSE(LinuxWaitInterrupted(&g_proc));
    g_mask = 0; // sigprocmask(SIG_UNBLOCK) / sigreturn / end of sigsuspend
    EXPECT_EQ(PickEligible(&g_proc, 7, dropped, rearm, fatal), 15u);
    EXPECT_TRUE(fatal);
    EXPECT_TRUE(LinuxWaitInterrupted(&g_proc)); // sigsuspend returns, the return path terminates
    EXPECT_EQ(g_alarm_checks, 2u);              // each check raises due timers first

    // Same signal at SIG_IGN, or a non-fatal default: nothing to do, no -EINTR loop.
    ResetAll();
    g_shared = Bit(15);
    g_proc.linux_sigactions[15].handler_va = 1;
    EXPECT_EQ(PickEligible(&g_proc, 7, dropped, rearm, fatal), 0u);
    EXPECT_FALSE(fatal);
    EXPECT_FALSE(LinuxWaitInterrupted(&g_proc));
    ResetAll();
    g_shared = Bit(17) | Bit(28); // SIGCHLD, SIGWINCH at SIG_DFL
    EXPECT_EQ(PickEligible(&g_proc, 7, dropped, rearm, fatal), 0u);
    EXPECT_FALSE(LinuxWaitInterrupted(&g_proc));

    // SIGKILL / SIGSTOP pending: the send path applied them; neither the pick
    // nor the wait check acts (the kill cancels the wait instead).
    ResetAll();
    g_shared = Bit(9) | Bit(19);
    EXPECT_EQ(PickEligible(&g_proc, 7, dropped, rearm, fatal), 0u);
    EXPECT_FALSE(fatal);
    EXPECT_FALSE(LinuxWaitInterrupted(&g_proc));

    // A handled signal (lower number) runs its handler first; not Terminate.
    ResetAll();
    g_shared = Bit(15);
    g_thread = Bit(10);
    g_proc.linux_sigactions[10].handler_va = 0x401000;
    EXPECT_EQ(PickEligible(&g_proc, 7, dropped, rearm, fatal), 10u);
    EXPECT_FALSE(fatal);
    EXPECT_TRUE(LinuxWaitInterrupted(&g_proc));

    // An interval timer's SIGALRM at SIG_DFL (raised straight into the pending
    // set, never through the send path) terminates on the return path; it is
    // raised by the wait check's own timer pass.
    ResetAll();
    g_alarm_publish = Bit(14);
    EXPECT_TRUE(LinuxWaitInterrupted(&g_proc));
    EXPECT_EQ(PickEligible(&g_proc, 7, dropped, rearm, fatal), 14u);
    EXPECT_TRUE(fatal);
    ResetAll();
    g_shared = Bit(35); // a real-time signal at SIG_DFL
    EXPECT_EQ(PickEligible(&g_proc, 7, dropped, rearm, fatal), 35u);
    EXPECT_TRUE(fatal);
    EXPECT_EQ(dropped, 0u);
}

// Review BLOCKING 1: a fatal-default signal the target blocks stays pending
// (Linux applies the fatal action only to an unblocked signal), so the
// block-then-sigwait pattern receives SIGTERM instead of dying.
void TestBlockedFatalDefault()
{
    const u32 kSigterm = 15;
    const duetos::core::LinuxSigInfo term{kSigterm, 0, duetos::core::kLinuxSiUserCode, 55, 0, 0, 0};
    const u64 set = Bit(kSigterm);

    // Unblocked, SIG_DFL: terminate at send time, status names SIGTERM.
    ResetAll();
    EXPECT_EQ(LinuxSignalDeliverInfo(&g_proc, term, 0, true, nullptr), 0);
    EXPECT_EQ(g_kills, 1u);
    EXPECT_EQ(g_group_exit_sig, kSigterm);
    EXPECT_EQ(g_poll_wakes, 1u); // epoll / poll waiters see it at once

    // Blocked: left pending, then taken by sigwait (default action never applied).
    ResetAll();
    g_mask = set;
    EXPECT_EQ(LinuxSignalDeliverInfo(&g_proc, term, 0, true, nullptr), 0);
    EXPECT_EQ(g_kills, 0u);
    EXPECT_EQ(g_shared, set);
    duetos::subsystems::linux::internal::LinuxSiginfoT info{};
    EXPECT_EQ(DoRtSigtimedwait(U(&set), U(&info), 0, 8), static_cast<i64>(kSigterm));
    EXPECT_EQ(info.fields.kill.si_pid, 55);
    EXPECT_EQ(g_shared, 0u);
    EXPECT_EQ(g_kills, 0u);

    // Blocked, sent while the waiter sleeps: the wait wakes and takes it.
    ResetAll();
    g_mask = set;
    g_on_block = &SendSigtermFromAnotherTask;
    EXPECT_EQ(DoRtSigtimedwait(U(&set), 0, 0, 8), static_cast<i64>(kSigterm));
    EXPECT_EQ(g_kills, 0u);
    EXPECT_EQ(g_wait_calls, 1u);

    // SIGKILL cannot be blocked; SIG_IGN drops without publishing; a blocked
    // non-fatal default (SIGCHLD) just stays pending.
    ResetAll();
    g_mask = ~u64{0};
    const duetos::core::LinuxSigInfo sigkill_info{9, 0, duetos::core::kLinuxSiUserCode, 55, 0, 0, 0};
    EXPECT_EQ(LinuxSignalDeliverInfo(&g_proc, sigkill_info, 0, true, nullptr), 0);
    EXPECT_EQ(g_kills, 1u);
    ResetAll();
    g_handler[kSigterm] = 1;
    EXPECT_EQ(LinuxSignalDeliverInfo(&g_proc, term, 0, true, nullptr), 0);
    EXPECT_EQ(g_sends, 0u);
    EXPECT_EQ(g_kills, 0u);
    ResetAll();
    const duetos::core::LinuxSigInfo chld{17, 0, duetos::core::kLinuxCldExitedCode, 55, 0, 0, 0};
    EXPECT_EQ(LinuxSignalDeliverInfo(&g_proc, chld, 0, true, nullptr), 0);
    EXPECT_EQ(g_kills, 0u);
    EXPECT_EQ(g_shared, Bit(17));
}

// U17: epoll_pwait installs the caller's sigmask for the wait.
void TestEpollPwait()
{
    ResetAll();
    EXPECT_EQ(DoEpollPwait(3, 0, 1, 0, 0, 0), 0); // NULL mask: plain epoll_wait
    EXPECT_EQ(g_epoll_calls, 1u);
    EXPECT_EQ(g_suspend_begins, 0u);

    ResetAll();
    u64 mask = Bit(17);
    EXPECT_EQ(DoEpollPwait(3, 0, 1, 0, U(&mask), 4), kEINVAL);
    EXPECT_EQ(DoEpollPwait(3, 0, 1, 0, U(kBadUser), 8), kEFAULT);
    EXPECT_EQ(g_epoll_calls, 0u);

    // Events ready: the original mask is restored before returning.
    ResetAll();
    g_epoll_rc = 2;
    EXPECT_EQ(DoEpollPwait(3, 0, 1, 0, U(&mask), 8), 2);
    EXPECT_EQ(g_suspend_begins, 1u);
    EXPECT_EQ(g_suspend_mask, Bit(17));
    EXPECT_EQ(g_suspend_restores, 1u);

    // -EINTR: the handler frame (or the syscall exit) owns the restore.
    ResetAll();
    g_epoll_rc = kEINTR;
    EXPECT_EQ(DoEpollPwait(3, 0, 1, 0, U(&mask), 8), kEINTR);
    EXPECT_EQ(g_suspend_restores, 0u);

    // Another thread holds the saved-mask slot: -EINTR, no wait.
    ResetAll();
    g_suspend_ok = false;
    EXPECT_EQ(DoEpollPwait(3, 0, 1, 0, U(&mask), 8), kEINTR);
    EXPECT_EQ(g_epoll_calls, 0u);
}

// U23 / U24 / U25: no fake success from acct, seccomp, syslog.
void TestStubs()
{
    ResetAll();
    const u32 kill_process = 0x80000000u;
    EXPECT_EQ(DoSeccomp(2, 0, U(&kill_process)), kEOPNOTSUPP);
    EXPECT_EQ(DoSeccomp(2, 1, U(&kill_process)), kEINVAL);
    EXPECT_EQ(DoSeccomp(2, 0, 0), kEFAULT);
    EXPECT_EQ(DoSeccomp(1, 0, 0), kEINVAL);

    char buf[128];
    std::memset(buf, 0, sizeof(buf));
    for (u64 type = 0; type <= 11; ++type)
        EXPECT_EQ(DoSyslog(type, U(buf), sizeof(buf)), kEPERM);
    EXPECT_EQ(buf[0], 0); // nothing handed out

    EXPECT_EQ(DoAcct(0), kENOSYS);
}

// U3 (stub half): sync flushes the writable FAT32 volumes through the fs
// layer; syncfs is fsync's per-volume flush.
void TestSync()
{
    // Every writable FAT32 volume, through the fs layer's flush; not the empty
    // slot 1, not the read-only slot 2. Also flushes every registered on-disk
    // DuetFS mount through DiskMountFlush. The fake flush fails: sync still 0.
    ResetAll();
    EXPECT_EQ(DoSync(), 0);
    EXPECT_EQ(g_synced_mask, (1u << 0) | (1u << 3));
    EXPECT_EQ(g_volume_syncs, 2u);
    EXPECT_EQ(g_duetfs_flushes, 2u);
    EXPECT_EQ(g_duetfs_flushed_mask, (1u << 0) | (1u << 1));
    // Each flush runs under that volume's lock, and every lock is released.
    EXPECT_EQ(g_unlocked_flushes, 0u);
    EXPECT_EQ(g_lock_begins, g_lock_ends);
    EXPECT_EQ(g_lock_held_mask, 0u);

    // Review IMPORTANT: a Fat32ForgetVolume racing sync() (slot 3 unpublished
    // while sync waits for its lock) must not be flushed through the zeroed slot.
    ResetAll();
    g_forget_on_lock = 3;
    EXPECT_EQ(DoSync(), 0);
    EXPECT_EQ(g_synced_mask, 1u << 0);
    EXPECT_EQ(g_lock_begins, g_lock_ends);
    // A volume whose lock stays busy past the bound is skipped, not waited on forever.
    ResetAll();
    g_lock_busy_mask = 1u << 0;
    EXPECT_EQ(DoSync(), 0);
    EXPECT_EQ(g_synced_mask, 1u << 3);
    EXPECT_EQ(g_lock_held_mask, 0u);

    ResetAll();
    g_fs_write_cap = false;
    EXPECT_EQ(DoSync(), 0);
    EXPECT_EQ(g_volume_syncs, 0u);
    EXPECT_EQ(g_duetfs_flushes, 0u);

    ResetAll();
    EXPECT_EQ(DoSyncfs(3), 0);
    EXPECT_EQ(g_fsync_calls, 1u);
    g_fsync_rc = kEINVAL; // pipe / tty / virtual file: nothing to write back
    EXPECT_EQ(DoSyncfs(3), 0);
    g_fsync_rc = kEIO;
    EXPECT_EQ(DoSyncfs(3), kEIO);
    g_fsync_rc = kEBADF;
    EXPECT_EQ(DoSyncfs(99), kEBADF);
}

// Held patch w3u-bh (U17 sibling): ppoll / pselect6 honour user_sigmask.
void TestPpollAndPselect6Sigmask()
{
    // ppoll: bad sigsetsize -> -EINVAL before calling DoPoll.
    ResetAll();
    u64 mask = Bit(10);
    EXPECT_EQ(DoPpoll(0, 0, 0, U(&mask), 4), kEINVAL);
    EXPECT_EQ(g_poll_calls, 0u);

    // ppoll: unreadable mask -> -EFAULT.
    ResetAll();
    EXPECT_EQ(DoPpoll(0, 0, 0, U(kBadUser), kLinuxSigsetBytes), kEFAULT);
    EXPECT_EQ(g_poll_calls, 0u);

    // ppoll: valid mask installs sigsuspend and restores when rc != -EINTR.
    ResetAll();
    g_poll_rc = 1;
    EXPECT_EQ(DoPpoll(0, 0, 0, U(&mask), kLinuxSigsetBytes), 1);
    EXPECT_EQ(g_poll_calls, 1u);
    EXPECT_EQ(g_suspend_begins, 1u);
    EXPECT_EQ(g_suspend_mask, mask);
    EXPECT_EQ(g_suspend_restores, 1u);

    // ppoll: on -EINTR, leaves saved mask armed for the return-to-user path.
    ResetAll();
    g_poll_rc = kEINTR;
    EXPECT_EQ(DoPpoll(0, 0, 0, U(&mask), kLinuxSigsetBytes), kEINTR);
    EXPECT_EQ(g_suspend_begins, 1u);
    EXPECT_EQ(g_suspend_restores, 0u);

    // ppoll: if another thread already holds the saved-mask slot, -EINTR immediately.
    ResetAll();
    g_suspend_ok = false;
    EXPECT_EQ(DoPpoll(0, 0, 0, U(&mask), kLinuxSigsetBytes), kEINTR);
    EXPECT_EQ(g_poll_calls, 0u);

    // pselect6: unreadable 6th arg struct -> -EFAULT.
    ResetAll();
    EXPECT_EQ(DoPselect6(0, 0, 0, 0, 0, U(kBadUser)), kEFAULT);
    EXPECT_EQ(g_select_calls, 0u);

    // pselect6: ss == 0 skips sigmask (even if ss_len != 8).
    ResetAll();
    struct
    {
        u64 ss;
        u64 ss_len;
    } sigarg{0, 0};
    EXPECT_EQ(DoPselect6(0, 0, 0, 0, 0, U(&sigarg)), 0);
    EXPECT_EQ(g_select_calls, 1u);
    EXPECT_EQ(g_suspend_begins, 0u);

    // pselect6: ss != 0 with wrong ss_len -> -EINVAL.
    ResetAll();
    sigarg = {U(&mask), 4};
    EXPECT_EQ(DoPselect6(0, 0, 0, 0, 0, U(&sigarg)), kEINVAL);
    EXPECT_EQ(g_select_calls, 0u);

    // pselect6: unreadable ss -> -EFAULT.
    ResetAll();
    sigarg = {U(kBadUser), kLinuxSigsetBytes};
    EXPECT_EQ(DoPselect6(0, 0, 0, 0, 0, U(&sigarg)), kEFAULT);
    EXPECT_EQ(g_select_calls, 0u);

    // pselect6: valid ss installs mask and restores when rc != -EINTR.
    ResetAll();
    sigarg = {U(&mask), kLinuxSigsetBytes};
    g_select_rc = 2;
    EXPECT_EQ(DoPselect6(0, 0, 0, 0, 0, U(&sigarg)), 2);
    EXPECT_EQ(g_select_calls, 1u);
    EXPECT_EQ(g_suspend_begins, 1u);
    EXPECT_EQ(g_suspend_mask, mask);
    EXPECT_EQ(g_suspend_restores, 1u);

    // pselect6: on -EINTR, leaves saved mask armed for the return path.
    ResetAll();
    sigarg = {U(&mask), kLinuxSigsetBytes};
    g_select_rc = kEINTR;
    EXPECT_EQ(DoPselect6(0, 0, 0, 0, 0, U(&sigarg)), kEINTR);
    EXPECT_EQ(g_suspend_begins, 1u);
    EXPECT_EQ(g_suspend_restores, 0u);
}

} // namespace

int main()
{
    TestTimeRules();
    TestNanosleepNoWrap();
    TestClockNanosleep();
    TestCpuClockSleep();
    TestCpuSleepArithmetic();
    TestCpuSleepLoop();
    TestClockGetres();
    TestClockGettime();
    TestBoottimeNowNs();
    TestBoottimeTimerAbstime();
    TestSigsetsize();
    TestSigtimedwait();
    TestSharedClaim();
    TestBlockedFatalDefault();
    TestFatalDefaultSet();
    TestReturnPathPick();
    TestEpollPwait();
    TestStubs();
    TestSync();
    TestPpollAndPselect6Sigmask();
    return duetos_host_test::finish_main("linux_time_sig_w3ubh");
}
