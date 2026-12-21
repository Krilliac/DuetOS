#pragma once

#include "drivers/gpu/gpu_domain_lock.h"
#include "util/types.h"

/*
 * DuetOS -- drivers/gpu domain lock: the one instance and its task-aware
 * entry points. See gpu_domain_lock.h for the ownership and lock-order
 * rules.
 *
 * Who takes it:
 *   - GpuShutdown / GpuInit (driver-domain restart) and DisplaySetMode:
 *     kGpuDomainRestartBudgetNs (1 s).
 *   - virtio-gpu entry points (flush, DPMS toggle, scanout setup / restore /
 *     reset, probe, bring-up, display info) and GpuSnapshot:
 *     kGpuDomainWaitBudgetNs (250 ms). They block while a restart runs; past
 *     the budget they fail visibly (WARN / false) instead of waiting forever.
 *
 * Thread affinity: task context. Waiting yields when the caller may
 * (interrupts on, scheduler running) and pauses otherwise. Once a kernel
 * panic is in progress every acquire is immediate and non-recursive, so the
 * BSOD present never waits on, and never re-enters, a device another CPU
 * (or the panicking task itself) was driving.
 */

namespace duetos::drivers::gpu
{

inline constexpr u64 kGpuDomainRestartBudgetNs = 1000ull * 1000ull * 1000ull;
inline constexpr u64 kGpuDomainWaitBudgetNs = 250ull * 1000ull * 1000ull;

/// Bounded, recursive acquire for the calling task. True when held; every
/// true return needs one GpuDomainUnlock.
[[nodiscard]] bool GpuDomainTryLockFor(u64 budget_ns);

/// Release one level. The caller must hold the lock.
void GpuDomainUnlock();

/// True iff the calling task holds the lock.
bool GpuDomainLockHeld();

/// True iff a kernel panic (or host-test panic simulation) is active.
/// Callers on panic paths must skip blocking allocator/reclaim work.
bool GpuDomainInPanic();

/// RAII bounded scope. Check Held() before touching guarded state.
class GpuDomainScope
{
  public:
    explicit GpuDomainScope(u64 budget_ns = kGpuDomainWaitBudgetNs) : m_held(GpuDomainTryLockFor(budget_ns)) {}
    ~GpuDomainScope()
    {
        if (m_held)
            GpuDomainUnlock();
    }
    GpuDomainScope(const GpuDomainScope&) = delete;
    GpuDomainScope& operator=(const GpuDomainScope&) = delete;

    bool Held() const { return m_held; }

  private:
    bool m_held;
};

/// Test seam (boot self-test and host tests): the lock core itself, so a
/// test can hold the domain under a foreign token and prove that every
/// entry point fails closed.
GpuDomainLockCore& GpuDomainLockForTest();

/// Test seam: cap every acquire's wait budget at `cap_ns` (0 = no cap), so
/// a test that makes many entry points wait out a foreign owner does not
/// spend their full budgets. A real waiter that races the capped window
/// only gives up early, which every caller already handles.
void GpuDomainTestSetBudgetCap(u64 cap_ns);

/// Boot self-test: holds the domain under a foreign token and checks that
/// GpuSnapshot, the virtio-gpu flush and DisplaySetMode fail closed, then
/// that the flush works again after release. Prints
/// "[gpu-domain-selftest] PASS" or "... FAIL". Boot task, before the
/// desktop composes.
void GpuDomainSelfTest();

/// Starts the restart-vs-flush/modeset/DPMS stress when the boot cmdline
/// has `gpu-restart-stress=1` (default off; see
/// tools/test/gpu-restart-stress-smoke.sh). Call once the scheduler runs.
void GpuRestartStressStartIfRequested();

#if defined(DUETOS_HOST_TEST)
/// Host tests: make the acquire path behave as it does once a kernel panic
/// is in progress.
void GpuDomainTestSetPanic(bool in_panic);
#endif

} // namespace duetos::drivers::gpu
