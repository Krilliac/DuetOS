/*
 * DuetOS — Linux ABI: scheduler-policy and affinity handlers.
 *
 * Sibling TU of syscall.cpp. Houses sched_setaffinity /
 * sched_getaffinity / sched_{get,set}scheduler /
 * sched_{get,set}param / sched_get_priority_{max,min} /
 * sched_rr_get_interval.
 *
 * Wave 22 wires sched_{get,set}scheduler, sched_{get,set}param,
 * sched_get_priority_{min,max}, and sched_rr_get_interval onto the
 * freestanding POSIX real-time scheduler policy engine
 * (`duetos::proc::cgroup::RtPolicyAdapter` over a static-BSS,
 * spinlock-guarded `duetos::sched::rt::RtRunqueueState`), a bounded
 * per-TID non-RT policy table (`SCHED_BATCH`/`SCHED_IDLE`), and
 * `sched::SchedSetTaskLinuxRtPolicy` in kernel builds:
 *   - `SCHED_FIFO` / `SCHED_RR` (priorities 1..99) require
 *     `kCapSchedPriority` or `kCapDebug` (`-EPERM` when unprivileged).
 *   - Cross-process `sched_setscheduler`/`sched_setparam` mutations
 *     require `kCapDebug` (matching `ResolveAffinityTid`).
 *   - `SCHED_OTHER` / `SCHED_BATCH` / `SCHED_IDLE` require priority 0
 *     and allow unprivileged lowering/dequeue from the RT runqueue while
 *     preserving `SCHED_BATCH`/`SCHED_IDLE` visibility via `sched_getscheduler`.
 *   - Live TID validation preserves `-ESRCH` for dead/missing TIDs (with
 *     TOCTOU rollback if the task exits concurrently), `-EFAULT` for
 *     null/unmapped user pointers, and `-EINVAL` for negative PIDs or
 *     out-of-range policies/priorities.
 *
 * sched_yield lives with the rest of the process-control entry
 * points; this TU is exclusively the policy / affinity surface.
 */

#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/syscall_internal.h"

#include "mm/address_space.h"
#include "proc/cgroup_fs.h"
#include "proc/process.h"
#include "sched/rt_policy.h"
#include "sched/sched.h"

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "sync/spinlock.h"
#endif

#if !defined(DUETOS_HOSTED_TEST) && !defined(DUETOS_HOST_TEST)
namespace duetos::sched
{
bool SchedSetTaskLinuxRtPolicy(u64 tid, u32 linux_policy, i32 rt_priority);
} // namespace duetos::sched
#endif

namespace duetos::subsystems::linux::internal
{

// Defined in signal_deliver.cpp (stubbed in host tests that link syscall_sched
// standalone): blocks signals on the exiting thread and wakes siblings if any
// shared pending signals remain.
void LinuxSignalRetargetOnThreadExit(::duetos::core::Process* p, u64 tid);

namespace
{

inline constexpr u64 kMaxPolicyU32 = 0x7FFFFFFFULL;
inline constexpr u64 kMaxTidU32 = 0xFFFFFFFFULL;
inline constexpr u64 kNsPerSecond = 1'000'000'000ULL;
inline constexpr u32 kMaxNonRtPolicyEntries = 128u;

struct NonRtPolicySlot
{
    u32 tid;
    u8 policy;
    bool in_use;
};

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
struct SchedRtSpinLock
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

constinit SchedRtSpinLock g_linux_rt_lock = {};

class SchedRtLockGuard
{
  public:
    explicit SchedRtLockGuard(SchedRtSpinLock& lock) : m_lock(lock)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        while (_InterlockedExchange(&m_lock.state, 1L) != 0L)
        {
            _mm_pause();
        }
#else
        while (__atomic_exchange_n(&m_lock.state, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
#endif
    }

    ~SchedRtLockGuard()
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_lock.state, 0L);
#else
        __atomic_store_n(&m_lock.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    SchedRtLockGuard(const SchedRtLockGuard&) = delete;
    SchedRtLockGuard& operator=(const SchedRtLockGuard&) = delete;

  private:
    SchedRtSpinLock& m_lock;
};
#else
constinit sync::SpinLock g_linux_rt_lock = {};
using SchedRtLockGuard = sync::SpinLockGuard;
#endif

// Live Linux RT scheduler policy state — kept strictly in static BSS, never
// on a kernel stack.
constinit sched::rt::RtRunqueueState g_linux_rt_rq = {};
constinit proc::cgroup::RtPolicyAdapter g_linux_rt_adapter(&g_linux_rt_rq, proc::cgroup::kLinuxDefaultTickNs);
constinit NonRtPolicySlot g_non_rt_policies[kMaxNonRtPolicyEntries] = {};

// Isolated static-BSS RT runqueue for boot/host self-test verification so
// live task scheduling state is never perturbed.
constinit sched::rt::RtRunqueueState g_selftest_rt_rq = {};

void EnsureRtRunqueueInitLocked()
{
    if (!g_linux_rt_rq.initialized)
    {
        sched::rt::RtRunqueueInit(&g_linux_rt_rq, 0u);
        g_linux_rt_adapter.BindRunqueue(&g_linux_rt_rq);
    }
}

void ClearNonRtPolicyLocked(u32 tid)
{
    for (u32 i = 0u; i < kMaxNonRtPolicyEntries; ++i)
    {
        if (g_non_rt_policies[i].in_use && g_non_rt_policies[i].tid == tid)
        {
            g_non_rt_policies[i] = NonRtPolicySlot{};
            return;
        }
    }
}

bool HasCapacityForNonRtPolicyLocked(u32 tid)
{
    for (u32 i = 0u; i < kMaxNonRtPolicyEntries; ++i)
    {
        if (g_non_rt_policies[i].in_use && g_non_rt_policies[i].tid == tid)
        {
            return true;
        }
    }
    for (u32 i = 0u; i < kMaxNonRtPolicyEntries; ++i)
    {
        if (!g_non_rt_policies[i].in_use)
        {
            return true;
        }
    }
    return false;
}

void StoreNonRtPolicyLocked(u32 tid, i32 policy)
{
    if (policy != proc::cgroup::kLinuxSchedBatch && policy != proc::cgroup::kLinuxSchedIdle)
    {
        ClearNonRtPolicyLocked(tid);
        return;
    }

    u32 free_idx = kMaxNonRtPolicyEntries;
    for (u32 i = 0u; i < kMaxNonRtPolicyEntries; ++i)
    {
        if (g_non_rt_policies[i].in_use && g_non_rt_policies[i].tid == tid)
        {
            g_non_rt_policies[i].policy = static_cast<u8>(policy);
            return;
        }
        if (!g_non_rt_policies[i].in_use && free_idx == kMaxNonRtPolicyEntries)
        {
            free_idx = i;
        }
    }
    if (free_idx < kMaxNonRtPolicyEntries)
    {
        g_non_rt_policies[free_idx].tid = tid;
        g_non_rt_policies[free_idx].policy = static_cast<u8>(policy);
        g_non_rt_policies[free_idx].in_use = true;
    }
}

i64 GetEffectivePolicyLocked(u32 tid)
{
    const i64 rt_pol = g_linux_rt_adapter.GetScheduler(tid);
    if (rt_pol < 0 || rt_pol == proc::cgroup::kLinuxSchedFifo || rt_pol == proc::cgroup::kLinuxSchedRr)
    {
        return rt_pol;
    }
    for (u32 i = 0u; i < kMaxNonRtPolicyEntries; ++i)
    {
        if (g_non_rt_policies[i].in_use && g_non_rt_policies[i].tid == tid)
        {
            return static_cast<i64>(g_non_rt_policies[i].policy);
        }
    }
    return proc::cgroup::kLinuxSchedOther;
}

bool CallerHasRtCap(const core::Process* caller)
{
    if (caller == nullptr)
    {
        return false;
    }
    // debug-access: not-required (self scheduling-class privilege; foreign targets are checked in ResolveAffinityTid/ResolveSchedTid)
    return core::ProcessHasCap(caller, core::kCapSchedPriority) || core::ProcessHasCap(caller, core::kCapDebug);
}

i64 ResolveAffinityTid(u64 pid, u64* tid_out)
{
    if (tid_out == nullptr)
    {
        return kEINVAL;
    }
    const u64 tid = (pid == 0) ? sched::CurrentTaskId() : pid;
    core::ScopedProcessRef owner(sched::SchedFindProcessByTidRetained(tid));
    if (!owner)
    {
        return kESRCH;
    }

    core::Process* caller = core::CurrentProcess();
    if (owner.Get() != caller)
    {
        // Cross-thread-group affinity requires CAP_SYS_NICE on
        // Linux; kCapDebug is our closest analog.
        if (caller == nullptr || !core::ProcessHasCap(caller, core::kCapDebug) ||
            !core::ProcessMayDebug(caller, owner.Get()))
        {
            return kEPERM;
        }
    }
    // Task IDs are monotonic and never reused. The scheduler-owned by-TID
    // operation below repeats lookup and consumes the Task under
    // g_sched_lock; if it exited after this authorization snapshot the
    // operation returns NotFound/AlreadyDead instead of dereferencing it.
    *tid_out = tid;
    return 0;
}

i64 ResolveSchedTid(u64 pid, bool require_cross_proc_cap, u32* tid_out, bool* has_rt_cap_out)
{
    if (tid_out == nullptr)
    {
        return kEINVAL;
    }
    if (static_cast<i64>(pid) < 0 || static_cast<i32>(pid) < 0)
    {
        return kEINVAL;
    }

    const u64 tid = (pid == 0ULL) ? sched::CurrentTaskId() : pid;
    if (tid == 0ULL || tid > kMaxTidU32)
    {
        return kESRCH;
    }

    core::ScopedProcessRef owner(sched::SchedFindProcessByTidRetained(tid));
    if (!owner)
    {
        return kESRCH;
    }

    core::Process* caller = core::CurrentProcess();
    if (require_cross_proc_cap && owner.Get() != caller)
    {
        // Cross-process scheduling policy mutation requires `kCapDebug`
        // (matching `ResolveAffinityTid` and process.h's cap boundary —
        // `kCapSchedPriority` alone is strictly self-scoped).
        if (caller == nullptr || !core::ProcessHasCap(caller, core::kCapDebug))
        {
            core::RecordSandboxDenial(core::kCapDebug);
            return kEPERM;
        }
        if (!core::ProcessMayDebug(caller, owner.Get()))
            return kEPERM;
    }

    *tid_out = static_cast<u32>(tid);
    if (has_rt_cap_out != nullptr)
    {
        *has_rt_cap_out = CallerHasRtCap(caller);
    }
    return 0;
}

} // namespace

// sched_setaffinity(pid, cpusetsize, mask): hard-pin the target
// thread to a CPU set. The kernel cpumask is 32 bits wide
// (acpi::kMaxCpus); we consume the low 4 bytes of the user
// cpu_set_t and hand them to the scheduler, which intersects with
// the online set and rejects an empty result.
i64 DoSchedSetaffinity(u64 pid, u64 cpusetsize, u64 user_mask)
{
    if (user_mask == 0)
    {
        return kEFAULT;
    }
    if (cpusetsize == 0)
    {
        return kEINVAL;
    }
    u8 raw[8] = {0};
    const u64 to_copy = cpusetsize < sizeof(raw) ? cpusetsize : sizeof(raw);
    if (!mm::CopyFromUser(raw, reinterpret_cast<const void*>(user_mask), to_copy))
    {
        return kEFAULT;
    }
    u32 mask = 0;
    for (u32 i = 0; i < to_copy && i < 4u; ++i)
    {
        mask |= static_cast<u32>(raw[i]) << (i * 8u);
    }
    if (mask == 0)
    {
        return kEINVAL;
    }
    u64 target_tid = 0;
    const i64 resolve_result = ResolveAffinityTid(pid, &target_tid);
    if (resolve_result != 0)
    {
        return resolve_result;
    }
    // SchedSetAffinityMask intersects with the online set and
    // fails when nothing is left — surface that as -EINVAL, the
    // errno Linux returns for a mask with no usable CPU.
    const sched::AffinityResult result = sched::SchedSetAffinityMaskByTid(target_tid, mask);
    if (result == sched::AffinityResult::InvalidMask)
    {
        return kEINVAL;
    }
    return (result == sched::AffinityResult::Success) ? 0 : kESRCH;
}

// sched_getaffinity: report the target thread's effective mask.
// Linux returns the number of bytes written into the user buffer.
i64 DoSchedGetaffinity(u64 pid, u64 cpusetsize, u64 user_mask)
{
    if (user_mask == 0)
    {
        return kEFAULT;
    }
    const u64 bytes = (cpusetsize < 8) ? cpusetsize : 8;
    if (bytes == 0)
    {
        return kEINVAL;
    }
    u64 target_tid = 0;
    const i64 resolve_result = ResolveAffinityTid(pid, &target_tid);
    if (resolve_result != 0)
    {
        return resolve_result;
    }
    u32 m = 0;
    const sched::AffinityResult result = sched::SchedGetAffinityMaskByTid(target_tid, &m);
    if (result != sched::AffinityResult::Success)
    {
        return (result == sched::AffinityResult::InvalidMask) ? kEINVAL : kESRCH;
    }
    u8 out[8] = {0};
    for (u32 i = 0; i < 4u; ++i)
    {
        out[i] = static_cast<u8>((m >> (i * 8u)) & 0xFFu);
    }
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_mask), out, bytes))
    {
        return kEFAULT;
    }
    return static_cast<i64>(bytes);
}

// sched_getscheduler(pid): return the target task's live Linux scheduling
// policy (`SCHED_OTHER`, `SCHED_FIFO`, `SCHED_RR`, `SCHED_BATCH`, or `SCHED_IDLE`).
i64 DoSchedGetscheduler(u64 pid)
{
    u32 target_tid = 0u;
    const i64 resolve_rc = ResolveSchedTid(pid, false, &target_tid, nullptr);
    if (resolve_rc != 0)
    {
        return resolve_rc;
    }

    SchedRtLockGuard guard(g_linux_rt_lock);
    EnsureRtRunqueueInitLocked();
    return GetEffectivePolicyLocked(target_tid);
}

// sched_setscheduler(pid, policy, param): transition a live task between
// `SCHED_OTHER`/`BATCH`/`IDLE` (priority 0, unprivileged lowering permitted)
// and `SCHED_FIFO`/`SCHED_RR` (priority 1..99, requires `kCapSchedPriority`
// or `kCapDebug`; cross-process requires `kCapDebug`).
i64 DoSchedSetscheduler(u64 pid, u64 policy, u64 user_param)
{
    if (user_param == 0ULL)
    {
        return kEFAULT;
    }
    i32 prio = 0;
    if (!mm::CopyFromUser(&prio, reinterpret_cast<const void*>(user_param), sizeof(prio)))
    {
        return kEFAULT;
    }
    if (policy > kMaxPolicyU32)
    {
        return kEINVAL;
    }

    u32 target_tid = 0u;
    bool has_rt_cap = false;
    const i64 resolve_rc = ResolveSchedTid(pid, true, &target_tid, &has_rt_cap);
    if (resolve_rc != 0)
    {
        return resolve_rc;
    }

    const i32 pol_i32 = static_cast<i32>(policy);
    i64 rc = 0;
    {
        // Hold g_linux_rt_lock across SchedSetTaskLinuxRtPolicy (strict
        // g_linux_rt_lock -> g_sched_lock order; never inverted because
        // sched.cpp never calls back into syscall_sched under g_sched_lock)
        // so concurrent policy writes for the same TID cannot commit the
        // adapter table and live Task in opposite orders.
        SchedRtLockGuard guard(g_linux_rt_lock);
        EnsureRtRunqueueInitLocked();

        if ((pol_i32 == proc::cgroup::kLinuxSchedBatch || pol_i32 == proc::cgroup::kLinuxSchedIdle) && prio == 0 &&
            !HasCapacityForNonRtPolicyLocked(target_tid))
        {
            return kEAGAIN;
        }

        rc = g_linux_rt_adapter.SetScheduler(target_tid, pol_i32, prio, has_rt_cap);
        if (rc == 0)
        {
            StoreNonRtPolicyLocked(target_tid, pol_i32);
#if !defined(DUETOS_HOSTED_TEST) && !defined(DUETOS_HOST_TEST)
            if (!sched::SchedSetTaskLinuxRtPolicy(static_cast<u64>(target_tid), static_cast<u32>(pol_i32), prio))
            {
                // Task exited concurrently after ResolveSchedTid: roll back
                // inside the same critical section so no slot leaks.
                if (g_linux_rt_rq.initialized)
                {
                    (void)sched::rt::RtDequeue(&g_linux_rt_rq, target_tid);
                }
                ClearNonRtPolicyLocked(target_tid);
                rc = kESRCH;
            }
#endif
        }
    }
    if (rc == kEPERM)
    {
        core::RecordSandboxDenial(core::kCapSchedPriority);
        return rc;
    }
    return rc;
}

// sched_getparam(pid, param): read the target task's live static scheduling
// priority (`0` for non-RT classes, `1..99` for `SCHED_FIFO`/`SCHED_RR`).
i64 DoSchedGetparam(u64 pid, u64 user_param)
{
    if (user_param == 0ULL)
    {
        return kEFAULT;
    }

    u32 target_tid = 0u;
    const i64 resolve_rc = ResolveSchedTid(pid, false, &target_tid, nullptr);
    if (resolve_rc != 0)
    {
        return resolve_rc;
    }

    i32 prio = 0;
    i64 rc = 0;
    {
        SchedRtLockGuard guard(g_linux_rt_lock);
        EnsureRtRunqueueInitLocked();
        rc = g_linux_rt_adapter.GetParam(target_tid, &prio);
    }
    if (rc != 0)
    {
        return rc;
    }
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_param), &prio, sizeof(prio)))
    {
        return kEFAULT;
    }
    return 0;
}

// sched_setparam(pid, param): update the target task's static scheduling
// priority without changing its policy class.
i64 DoSchedSetparam(u64 pid, u64 user_param)
{
    if (user_param == 0ULL)
    {
        return kEFAULT;
    }
    i32 prio = 0;
    if (!mm::CopyFromUser(&prio, reinterpret_cast<const void*>(user_param), sizeof(prio)))
    {
        return kEFAULT;
    }

    u32 target_tid = 0u;
    bool has_rt_cap = false;
    const i64 resolve_rc = ResolveSchedTid(pid, true, &target_tid, &has_rt_cap);
    if (resolve_rc != 0)
    {
        return resolve_rc;
    }

    i64 rc = 0;
    {
        SchedRtLockGuard guard(g_linux_rt_lock);
        EnsureRtRunqueueInitLocked();
        rc = g_linux_rt_adapter.SetParam(target_tid, prio, has_rt_cap);
#if !defined(DUETOS_HOSTED_TEST) && !defined(DUETOS_HOST_TEST)
        if (rc == 0)
        {
            const i64 effective_policy = GetEffectivePolicyLocked(target_tid);
            if (effective_policy >= 0 && !sched::SchedSetTaskLinuxRtPolicy(static_cast<u64>(target_tid),
                                                                           static_cast<u32>(effective_policy), prio))
            {
                if (g_linux_rt_rq.initialized)
                {
                    (void)sched::rt::RtDequeue(&g_linux_rt_rq, target_tid);
                }
                ClearNonRtPolicyLocked(target_tid);
                rc = kESRCH;
            }
        }
#endif
    }
    if (rc == kEPERM)
    {
        core::RecordSandboxDenial(core::kCapSchedPriority);
        return rc;
    }
    return rc;
}

// sched_get_priority_max/min(policy): static priority range for `policy`.
i64 DoSchedGetPriorityMax(u64 policy)
{
    if (policy > kMaxPolicyU32)
    {
        return kEINVAL;
    }
    return proc::cgroup::LinuxSchedGetPriorityMax(static_cast<i32>(policy));
}

i64 DoSchedGetPriorityMin(u64 policy)
{
    if (policy > kMaxPolicyU32)
    {
        return kEINVAL;
    }
    return proc::cgroup::LinuxSchedGetPriorityMin(static_cast<i32>(policy));
}

// sched_rr_get_interval(pid, tp): return the target task's SCHED_RR timeslice
// (`0` for `SCHED_FIFO`, `rr_quantum_ticks * tick_ns` for `SCHED_RR`, default
// RR quantum for non-RT classes).
i64 DoSchedRrGetInterval(u64 pid, u64 user_ts)
{
    if (user_ts == 0ULL)
    {
        return kEFAULT;
    }

    u32 target_tid = 0u;
    const i64 resolve_rc = ResolveSchedTid(pid, false, &target_tid, nullptr);
    if (resolve_rc != 0)
    {
        return resolve_rc;
    }

    u64 interval_ns = 0ULL;
    i64 rc = 0;
    {
        SchedRtLockGuard guard(g_linux_rt_lock);
        EnsureRtRunqueueInitLocked();
        rc = g_linux_rt_adapter.RrGetInterval(target_tid, &interval_ns);
    }
    if (rc != 0)
    {
        return rc;
    }

    struct LinuxTimespec
    {
        i64 tv_sec;
        i64 tv_nsec;
    };
    const LinuxTimespec ts{
        static_cast<i64>(interval_ns / kNsPerSecond),
        static_cast<i64>(interval_ns % kNsPerSecond),
    };
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_ts), &ts, sizeof(ts)))
    {
        return kEFAULT;
    }
    return 0;
}

void LinuxSchedOnTaskExitImpl(u64 tid)
{
    if (tid == 0ULL || tid > kMaxTidU32)
    {
        return;
    }
    const u32 tid_u32 = static_cast<u32>(tid);
    SchedRtLockGuard guard(g_linux_rt_lock);
    if (g_linux_rt_rq.initialized)
    {
        (void)sched::rt::RtDequeue(&g_linux_rt_rq, tid_u32);
    }
    ClearNonRtPolicyLocked(tid_u32);
}

void LinuxSchedResetRtStateForTestImpl()
{
    SchedRtLockGuard guard(g_linux_rt_lock);
    sched::rt::RtRunqueueInit(&g_linux_rt_rq, 0u);
    g_linux_rt_adapter.BindRunqueue(&g_linux_rt_rq);
    for (u32 i = 0u; i < kMaxNonRtPolicyEntries; ++i)
    {
        g_non_rt_policies[i] = NonRtPolicySlot{};
    }
}

bool LinuxSchedRtSelfTestStepImpl()
{
    using namespace proc::cgroup;

    // 1. Verify syscall priority-bound entry points directly (including
    //    64-bit truncation rejection).
    if (DoSchedGetPriorityMin(static_cast<u64>(kLinuxSchedOther)) != 0 ||
        DoSchedGetPriorityMax(static_cast<u64>(kLinuxSchedOther)) != 0 ||
        DoSchedGetPriorityMin(static_cast<u64>(kLinuxSchedBatch)) != 0 ||
        DoSchedGetPriorityMax(static_cast<u64>(kLinuxSchedIdle)) != 0 ||
        DoSchedGetPriorityMin(static_cast<u64>(kLinuxSchedFifo)) != 1 ||
        DoSchedGetPriorityMax(static_cast<u64>(kLinuxSchedFifo)) != 99 ||
        DoSchedGetPriorityMin(static_cast<u64>(kLinuxSchedRr)) != 1 ||
        DoSchedGetPriorityMax(static_cast<u64>(kLinuxSchedRr)) != 99 || DoSchedGetPriorityMin(99ULL) != kEINVAL ||
        DoSchedGetPriorityMax(0x100000001ULL) != kEINVAL)
    {
        return false;
    }

    // 2. Ensure live static-BSS RT runqueue initializes cleanly under its lock.
    {
        SchedRtLockGuard guard(g_linux_rt_lock);
        EnsureRtRunqueueInitLocked();
        if (!g_linux_rt_rq.initialized || g_linux_rt_adapter.Runqueue() != &g_linux_rt_rq)
        {
            return false;
        }
    }

    // 3. Exercise isolated static-BSS RT runqueue through RtPolicyAdapter:
    //    capability gating, priority bounds, FIFO->RR transitions, SetParam,
    //    RrGetInterval, and unprivileged lowering back to SCHED_OTHER.
    sched::rt::RtRunqueueInit(&g_selftest_rt_rq, 0u);
    const RtPolicyAdapter adapter(&g_selftest_rt_rq, kLinuxDefaultTickNs);

    if (adapter.SetScheduler(101u, kLinuxSchedFifo, 50, false) != kCgroupFsErrPerm ||
        adapter.SetScheduler(101u, kLinuxSchedFifo, 0, true) != kCgroupFsErrInval ||
        adapter.SetScheduler(101u, kLinuxSchedRr, 100, true) != kCgroupFsErrInval ||
        adapter.SetScheduler(101u, kLinuxSchedOther, 1, true) != kCgroupFsErrInval)
    {
        return false;
    }

    i32 prio = -1;
    u64 interval_ns = 1ULL;
    if (adapter.SetScheduler(101u, kLinuxSchedFifo, 50, true) != 0 || adapter.GetScheduler(101u) != kLinuxSchedFifo ||
        adapter.GetParam(101u, &prio) != 0 || prio != 50 || adapter.RrGetInterval(101u, &interval_ns) != 0 ||
        interval_ns != 0ULL)
    {
        return false;
    }

    if (adapter.SetParam(101u, 75, false) != kCgroupFsErrPerm || adapter.SetParam(101u, 0, true) != kCgroupFsErrInval ||
        adapter.SetParam(101u, 75, true) != 0 || adapter.GetParam(101u, &prio) != 0 || prio != 75)
    {
        return false;
    }

    if (adapter.SetScheduler(101u, kLinuxSchedRr, 40, true) != 0 || adapter.GetScheduler(101u) != kLinuxSchedRr ||
        adapter.GetParam(101u, &prio) != 0 || prio != 40 || adapter.RrGetInterval(101u, &interval_ns) != 0 ||
        interval_ns != static_cast<u64>(sched::rt::kRtDefaultRrQuantumTicks) * kLinuxDefaultTickNs)
    {
        return false;
    }

    if (adapter.SetScheduler(101u, kLinuxSchedOther, 0, false) != 0 || adapter.GetScheduler(101u) != kLinuxSchedOther ||
        adapter.GetParam(101u, &prio) != 0 || prio != 0 || g_selftest_rt_rq.queued_count != 0u)
    {
        return false;
    }

    return true;
}

} // namespace duetos::subsystems::linux::internal

namespace duetos::subsystems::linux
{

void LinuxSchedOnTaskExit(u64 tid)
{
    internal::LinuxSchedOnTaskExitImpl(tid);
    // Release the CLONE_THREAD pids.max charge this task holds (if any).
    LinuxCgroupOnTaskExit(tid);
    // Linux discards a dead thread's private pending set (tgkill /
    // SIGEV_THREAD_ID instances) with the thread. Runs on the exiting task
    // itself (SchedExitTerminal / the Linux exit path), so CurrentProcess()
    // is the owning Process; the call takes only the sigqueue leaf lock.
    core::ProcessLinuxSignalReleaseThread(core::CurrentProcess(), tid);
    internal::LinuxSignalRetargetOnThreadExit(core::CurrentProcess(), tid);
    internal::LinuxTimerOnThreadExit(core::CurrentProcess(), tid);
}

void LinuxSchedResetRtStateForTest()
{
    internal::LinuxSchedResetRtStateForTestImpl();
}

bool LinuxSchedRtSelfTestStep()
{
    return internal::LinuxSchedRtSelfTestStepImpl();
}

} // namespace duetos::subsystems::linux
