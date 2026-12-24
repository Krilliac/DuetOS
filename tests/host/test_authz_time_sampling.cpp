// Regression test for B5 and B27 (LG-proc-authz-time):
//   - B5:  RecordFsChangeCheckLevel must sample time::TickCount() inside
//          g_authorization_lock so a preempted writer cannot deliver a stale
//          tick after a faster writer and latch FsWriteRateExceeded.
//   - B27: ProcessCapsSnapshot, ProcessInspectAuthorization,
//          ProcessCapsGrantLease, ProcessCapsDisableMask, and
//          ProcessCapsDropMask must sample time::MonotonicNs() inside
//          g_authorization_lock so a preempted caller cannot clear active
//          leases or latch lease_time_regressed.
//
// Extracts the real production functions from kernel/proc/process.cpp via
// host_kernel_function(...) and compiles them against the real
// kernel/proc/authorization_context.cpp with a host SpinLock shim that tracks
// lock ownership depth. Also verifies that a genuine clock regression observed
// inside the lock still fails closed.

#include "host_test_helper.h"
#include "proc/authorization_context.h"
#include "proc/process.h"

#include <atomic>
#include <memory>
#include <mutex>
#include <thread>

#include "proc/authorization_context.cpp"

namespace
{

std::mutex g_host_auth_mutex;
thread_local duetos::u32 t_auth_lock_depth = 0;

struct ClockHookState
{
    std::atomic<bool> armed{false};
    std::atomic<bool> saw_lock_held{false};
    std::atomic<bool> preemptor_ran{false};
    duetos::u64 stale_value = 100;
    duetos::u64 newer_value = 101;
    std::atomic<bool> in_preemptor{false};
    void (*preemptor)(void*) = nullptr;
    void* preemptor_ctx = nullptr;

    void Reset(duetos::u64 stale, duetos::u64 newer, void (*fn)(void*), void* ctx)
    {
        armed.store(true, std::memory_order_release);
        saw_lock_held.store(false, std::memory_order_release);
        preemptor_ran.store(false, std::memory_order_release);
        in_preemptor.store(false, std::memory_order_release);
        stale_value = stale;
        newer_value = newer;
        preemptor = fn;
        preemptor_ctx = ctx;
    }

    duetos::u64 Sample()
    {
        if (in_preemptor.load(std::memory_order_acquire))
        {
            return newer_value;
        }
        if (armed.exchange(false, std::memory_order_acq_rel))
        {
            const bool held = (t_auth_lock_depth > 0);
            saw_lock_held.store(held, std::memory_order_release);
            if (!held && preemptor != nullptr)
            {
                // Pre-fix path: lock is not held during clock read, so another
                // thread can record `newer_value` before this caller enters
                // with `stale_value`.
                preemptor_ran.store(true, std::memory_order_release);
                std::thread worker(
                    [this]()
                    {
                        in_preemptor.store(true, std::memory_order_release);
                        preemptor(preemptor_ctx);
                        in_preemptor.store(false, std::memory_order_release);
                    });
                worker.join();
            }
            return stale_value;
        }
        return newer_value;
    }
};

ClockHookState g_tick_hook;
ClockHookState g_mono_hook;

} // namespace

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock&)
{
    g_host_auth_mutex.lock();
    ++t_auth_lock_depth;
    return IrqFlags{0};
}

core::Result<IrqFlags> SpinLockTryAcquire(SpinLock&)
{
    if (!g_host_auth_mutex.try_lock())
    {
        return core::Err{core::ErrorCode::Busy};
    }
    ++t_auth_lock_depth;
    return IrqFlags{0};
}

void SpinLockRelease(SpinLock&, IrqFlags)
{
    --t_auth_lock_depth;
    g_host_auth_mutex.unlock();
}

} // namespace duetos::sync

namespace duetos::time
{

u64 TickCount()
{
    return g_tick_hook.Sample();
}

u64 MonotonicNs()
{
    return g_mono_hook.Sample();
}

} // namespace duetos::time

#ifndef KLOG_ONCE_WARN
#define KLOG_ONCE_WARN(tag, msg) ((void)0)
#endif

namespace duetos::core
{

bool ProcessGetNoNewPrivs(const Process*)
{
    return false;
}

#include "ats_process_caps_snapshot.inc"
#include "ats_process_inspect_authz.inc"
#include "ats_process_grant_lease.inc"
#include "ats_process_disable_mask.inc"
#include "ats_process_drop_mask.inc"
#include "ats_record_fs_write_level.inc"

} // namespace duetos::core

namespace
{

using duetos::i32;
using duetos::u64;
using namespace duetos::core;

constexpr u64 Bit(Cap cap)
{
    return 1ULL << static_cast<duetos::u32>(cap);
}

std::unique_ptr<Process> MakeProcess(CapSet durable, CapSet ceiling)
{
    auto proc = std::make_unique<Process>();
    proc->authorization = kInvalidAuthorizationContextKey;
    EXPECT_TRUE(AuthorizationCreateTrusted(durable, ceiling, 1000, &proc->authorization));
    return proc;
}

void TestFsWriteTickSampledUnderLock()
{
    auto proc = MakeProcess(CapSetEmpty(), CapSetEmpty());
    EXPECT_FALSE(AuthorizationRecordFsWrite(proc->authorization, 99, 1).time_regression);

    auto preempt_writer = [](void* raw)
    {
        auto* p = static_cast<Process*>(raw);
        EXPECT_EQ(RecordFsChangeCheckLevel(p, FsChange::Overwrite, 1), -1);
    };

    g_tick_hook.Reset(/*stale=*/100, /*newer=*/101, preempt_writer, proc.get());
    const i32 level = RecordFsChangeCheckLevel(proc.get(), FsChange::Overwrite, 1);

    EXPECT_TRUE(g_tick_hook.saw_lock_held.load(std::memory_order_acquire));
    EXPECT_FALSE(g_tick_hook.preemptor_ran.load(std::memory_order_acquire));
    EXPECT_EQ(level, -1);

    g_tick_hook.in_preemptor.store(true, std::memory_order_release);
    preempt_writer(proc.get());
    g_tick_hook.in_preemptor.store(false, std::memory_order_release);

    AuthorizationContextSnapshot snap{};
    EXPECT_TRUE(AuthorizationTrySnapshotNoExpire(proc->authorization, &snap));
    EXPECT_FALSE(snap.fs_write_time_regressed);
    EXPECT_FALSE(snap.fs_write_threshold_latched);
    EXPECT_EQ(snap.fs_write_bytes_total, 3ULL);
    EXPECT_EQ(snap.last_fs_write_tick, 101ULL);

    // Genuine clock regression sampled inside the lock still fails closed.
    g_tick_hook.Reset(/*stale=*/90, /*newer=*/102, nullptr, nullptr);
    EXPECT_EQ(RecordFsChangeCheckLevel(proc.get(), FsChange::Overwrite, 1), 0);
    EXPECT_TRUE(g_tick_hook.saw_lock_held.load(std::memory_order_acquire));
    EXPECT_TRUE(AuthorizationTrySnapshotNoExpire(proc->authorization, &snap));
    EXPECT_TRUE(snap.fs_write_time_regressed);
    EXPECT_TRUE(snap.fs_write_threshold_latched);

    EXPECT_TRUE(AuthorizationRelease(&proc->authorization));
}

void TestLeaseMonotonicSampledUnderLock()
{
    const CapSet net{Bit(kCapNet)};
    const CapSet fs_and_net{Bit(kCapFsRead) | Bit(kCapNet)};

    auto preempt_snapshot = [](void* raw)
    {
        auto* p = static_cast<Process*>(raw);
        EXPECT_TRUE(CapSetHas(ProcessCapsSnapshot(p), kCapNet));
    };

    // 1. ProcessCapsSnapshot
    {
        auto proc = MakeProcess(CapSetEmpty(), fs_and_net);
        EXPECT_TRUE(AuthorizationGrantLease(proc->authorization, kCapNet, 99, 500, 1));
        g_mono_hook.Reset(100, 101, preempt_snapshot, proc.get());
        const CapSet caps = ProcessCapsSnapshot(proc.get());
        EXPECT_TRUE(g_mono_hook.saw_lock_held.load(std::memory_order_acquire));
        EXPECT_FALSE(g_mono_hook.preemptor_ran.load(std::memory_order_acquire));
        EXPECT_TRUE(CapSetHas(caps, kCapNet));
        AuthorizationContextSnapshot snap{};
        EXPECT_TRUE(AuthorizationTrySnapshotNoExpire(proc->authorization, &snap));
        EXPECT_FALSE(snap.lease_time_regressed);

        // Genuine lease clock regression sampled inside the lock still clears leases.
        g_mono_hook.Reset(50, 102, nullptr, nullptr);
        const CapSet regressed_caps = ProcessCapsSnapshot(proc.get());
        EXPECT_FALSE(CapSetHas(regressed_caps, kCapNet));
        EXPECT_TRUE(AuthorizationTrySnapshotNoExpire(proc->authorization, &snap));
        EXPECT_TRUE(snap.lease_time_regressed);
        EXPECT_TRUE(AuthorizationRelease(&proc->authorization));
    }

    // 2. ProcessInspectAuthorization
    {
        auto proc = MakeProcess(CapSetEmpty(), fs_and_net);
        EXPECT_TRUE(AuthorizationGrantLease(proc->authorization, kCapNet, 99, 500, 1));
        g_mono_hook.Reset(100, 101, preempt_snapshot, proc.get());
        AuthorizationContextSnapshot out{};
        EXPECT_TRUE(ProcessInspectAuthorization(proc.get(), &out));
        EXPECT_TRUE(g_mono_hook.saw_lock_held.load(std::memory_order_acquire));
        EXPECT_FALSE(g_mono_hook.preemptor_ran.load(std::memory_order_acquire));
        EXPECT_FALSE(out.lease_time_regressed);
        EXPECT_TRUE((out.effective_bits & Bit(kCapNet)) != 0);
        EXPECT_TRUE(AuthorizationRelease(&proc->authorization));
    }

    // 3. ProcessCapsGrantLease
    {
        auto proc = MakeProcess(CapSetEmpty(), fs_and_net);
        EXPECT_TRUE(AuthorizationGrantLease(proc->authorization, kCapNet, 99, 500, 1));
        g_mono_hook.Reset(100, 101, preempt_snapshot, proc.get());
        EXPECT_TRUE(ProcessCapsGrantLease(proc.get(), kCapFsRead, 500, 1));
        EXPECT_TRUE(g_mono_hook.saw_lock_held.load(std::memory_order_acquire));
        EXPECT_FALSE(g_mono_hook.preemptor_ran.load(std::memory_order_acquire));
        AuthorizationContextSnapshot snap{};
        EXPECT_TRUE(AuthorizationTrySnapshotNoExpire(proc->authorization, &snap));
        EXPECT_FALSE(snap.lease_time_regressed);
        EXPECT_TRUE((snap.lease_bits & Bit(kCapNet)) != 0);
        EXPECT_TRUE((snap.lease_bits & Bit(kCapFsRead)) != 0);
        EXPECT_TRUE(AuthorizationRelease(&proc->authorization));
    }

    // 4. ProcessCapsDisableMask
    {
        auto proc = MakeProcess(CapSetEmpty(), net);
        EXPECT_TRUE(AuthorizationGrantLease(proc->authorization, kCapNet, 99, 500, 1));
        g_mono_hook.Reset(100, 101, preempt_snapshot, proc.get());
        const CapSet before = ProcessCapsDisableMask(proc.get(), 0);
        EXPECT_TRUE(g_mono_hook.saw_lock_held.load(std::memory_order_acquire));
        EXPECT_FALSE(g_mono_hook.preemptor_ran.load(std::memory_order_acquire));
        EXPECT_TRUE(CapSetHas(before, kCapNet));
        AuthorizationContextSnapshot snap{};
        EXPECT_TRUE(AuthorizationTrySnapshotNoExpire(proc->authorization, &snap));
        EXPECT_FALSE(snap.lease_time_regressed);
        EXPECT_TRUE(AuthorizationRelease(&proc->authorization));
    }

    // 5. ProcessCapsDropMask
    {
        auto proc = MakeProcess(CapSetEmpty(), net);
        EXPECT_TRUE(AuthorizationGrantLease(proc->authorization, kCapNet, 99, 500, 1));
        g_mono_hook.Reset(100, 101, preempt_snapshot, proc.get());
        const CapSet before = ProcessCapsDropMask(proc.get(), 0);
        EXPECT_TRUE(g_mono_hook.saw_lock_held.load(std::memory_order_acquire));
        EXPECT_FALSE(g_mono_hook.preemptor_ran.load(std::memory_order_acquire));
        EXPECT_TRUE(CapSetHas(before, kCapNet));
        AuthorizationContextSnapshot snap{};
        EXPECT_TRUE(AuthorizationTrySnapshotNoExpire(proc->authorization, &snap));
        EXPECT_FALSE(snap.lease_time_regressed);
        EXPECT_TRUE(AuthorizationRelease(&proc->authorization));
    }
}

} // namespace

int main()
{
    TestFsWriteTickSampledUnderLock();
    TestLeaseMonotonicSampledUnderLock();
    return duetos_host_test::finish_main("test_authz_time_sampling");
}
