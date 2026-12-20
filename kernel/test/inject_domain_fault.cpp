/*
 * DuetOS - synthetic per-domain fault injection (smoke=domain-fault).
 *
 * Built only with DUETOS_INJECT_DOMAIN_FAULT (kernel/CMakeLists.txt,
 * OFF by default; the CI domain-fault leg configures it ON in its own
 * build dir). SmokeProfileSleepAndExit calls InjectDomainFaultSmoke()
 * under `smoke=domain-fault`; nothing else runs this code, so a flagged
 * kernel booted without that profile behaves exactly like an unflagged
 * one.
 *
 * The smoke registers fault domain "selftest.inject", binds a one-
 * instruction region to it (EXTABLE_BIND_REGISTER_LABEL) and loads from
 * a non-canonical address inside that region. The kernel #GP reaches
 * the trap dispatcher, which finds the domain-tagged extable row,
 * rewrites RIP to the fixup label and queues a fault-react report; the
 * heartbeat dumps the domain (FaultReactDrainPending) and restarts it
 * (FaultDomainTick: teardown, then init) on its next beat. PASS needs
 * all of it: the load faulted and was fixed up in-frame, teardown ran
 * before init, and the domain is Running again.
 *
 * The fixup is a label in the SAME asm statement as the faulting load:
 * the dispatcher only rewrites RIP (no call frame is synthesised), so
 * the fixup resumes inside this function's own frame (see
 * debug/extable_bind.h). A non-canonical address is a #GP whatever the
 * page tables map, and it keeps the access off the #PF arm's
 * user-page-fault resolver (CR2 near 0 is a user-half address).
 *
 * Context: kernel task (the smoke-profile boot task). Never a trap
 * handler.
 */

#include "test/inject_domain_fault.h"

#include "arch/x86_64/serial.h"
#include "util/types.h"

#ifdef DUETOS_INJECT_DOMAIN_FAULT

#include "debug/extable_bind.h"
#include "debug/probes.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/driver_domain.h"
#include "security/fault_domain.h"
#include "util/result.h"

namespace duetos::test
{

namespace
{

// First non-canonical address above the user half (+0x10): a load from
// it raises #GP regardless of the page tables.
constexpr u64 kInjectBadAddress = 0x0000800000000010ULL;

// The heartbeat beats every 500 ticks (diag/heartbeat.cpp kHeartbeatTicks,
// 5 s at 100 Hz). Allow four beats for the dump + restart to drain.
constexpr u64 kRestartWaitTicks = 2000;
constexpr u64 kPollTicks = 10;
// InjectInit dwells this long after bumping its counter, before it returns
// to FaultDomainRestart (which only then stores Running and bumps
// restart_count). Three poll periods, so every run puts at least two smoke
// polls inside the "hooks ran, restart not returned" window: a verdict taken
// on the hook counters alone then fails every time, not only when a poll
// happens to land in the few milliseconds the bare init takes.
constexpr u64 kInitDwellTicks = 3 * kPollTicks;

constinit ::duetos::core::FaultDomainId g_inject_domain = ::duetos::core::kFaultDomainInvalid;
// Written by the heartbeat thread (restart hooks), read by the smoke task.
constinit u32 g_inject_init_calls = 0;
constinit u32 g_inject_teardown_calls = 0;
// Order stamps: the hook that ran last takes the next value, so a restart
// that ran init before teardown (or init twice) is caught.
constinit u32 g_inject_order = 0;
constinit u32 g_inject_last_init_order = 0;
constinit u32 g_inject_last_teardown_order = 0;

::duetos::core::Result<void> InjectInit()
{
    __atomic_store_n(&g_inject_last_init_order, __atomic_add_fetch(&g_inject_order, 1u, __ATOMIC_ACQ_REL),
                     __ATOMIC_RELEASE);
    __atomic_fetch_add(&g_inject_init_calls, 1u, __ATOMIC_RELEASE);
    KLOG_INFO("test/inject", "selftest.inject init");
    // Heartbeat task context (FaultDomainTick): sleeping is allowed, and the
    // beat is delayed once by 300 ms in a smoke-only build.
    sched::SchedSleepTicks(kInitDwellTicks);
    return {};
}

::duetos::core::Result<void> InjectTeardown()
{
    __atomic_store_n(&g_inject_last_teardown_order, __atomic_add_fetch(&g_inject_order, 1u, __ATOMIC_ACQ_REL),
                     __ATOMIC_RELEASE);
    __atomic_fetch_add(&g_inject_teardown_calls, 1u, __ATOMIC_RELEASE);
    KLOG_INFO("test/inject", "selftest.inject teardown");
    return {};
}

// Returns true when the load faulted and the dispatcher resumed us at the
// fixup label; false when the load completed (no fault: nothing proven).
// One asm statement, so the compiler can neither schedule other code into
// [begin, end) nor assume register state at the fixup. noinline: the
// labels must be emitted exactly once.
[[gnu::noinline]] bool InjectDomainFault()
{
    u64 faulted = 0;
    asm volatile(".local _extbind_inject_region_begin, _extbind_inject_region_end, _extbind_inject_region_fixup\n"
                 "_extbind_inject_region_begin:\n"
                 "movq (%1), %0\n"
                 "_extbind_inject_region_end:\n"
                 "xorl %k0, %k0\n"
                 "jmp 1f\n"
                 "_extbind_inject_region_fixup:\n"
                 "movl $1, %k0\n"
                 "1:\n"
                 : "=&r"(faulted)
                 : "r"(kInjectBadAddress)
                 : "memory");
    return faulted != 0;
}

// Register the domain and bind the region. The domain id is published only
// once the extable row is installed: the smoke never faults without a row
// (that fault would be an unrecoverable kernel #GP).
bool RegisterInjectDomain()
{
    if (g_inject_domain != ::duetos::core::kFaultDomainInvalid)
        return true;
    static constinit bool s_attempted = false;
    if (s_attempted)
        return false; // a failed bind already consumed the registry slot; never register the name twice
    s_attempted = true;

    const ::duetos::core::FaultDomainId id =
        ::duetos::security::RegisterDriverDomain("selftest.inject", &InjectInit, &InjectTeardown);
    if (id == ::duetos::core::kFaultDomainInvalid)
        return false;
    if (!EXTABLE_BIND_REGISTER_LABEL(inject_region, id, "test/inject.region"))
        return false;
    g_inject_domain = id;
    return true;
}

// Cross-CPU reads of fields FaultDomainRestart writes on the heartbeat
// thread. restart_count's storage is a plain u32 (util::Saturating lays
// out as its underlying type); state is a u8-backed enum read through an
// unsigned-char lvalue, which may alias any object.
u32 LoadRestartCount(const ::duetos::core::FaultDomain* d)
{
    return __atomic_load_n(&d->restart_count.value, __ATOMIC_ACQUIRE);
}

::duetos::core::ModuleState LoadState(const ::duetos::core::FaultDomain* d)
{
    return static_cast<::duetos::core::ModuleState>(
        __atomic_load_n(reinterpret_cast<const volatile u8*>(&d->state), __ATOMIC_ACQUIRE));
}

void ReportFail(const char* why, u64 probe_value)
{
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[inject-domain] FAIL (");
        arch::SerialWrite(why);
        arch::SerialWrite(")\n");
    }
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, probe_value);
}

} // namespace

bool InjectDomainFaultSmoke()
{
    if (!RegisterInjectDomain())
    {
        ReportFail("register selftest.inject or bind its extable row failed", 0x21B1u);
        return false;
    }
    const u32 init_base = __atomic_load_n(&g_inject_init_calls, __ATOMIC_ACQUIRE);
    const u32 teardown_base = __atomic_load_n(&g_inject_teardown_calls, __ATOMIC_ACQUIRE);
    const ::duetos::core::FaultDomain* d = ::duetos::core::FaultDomainGet(g_inject_domain);
    if (d == nullptr)
    {
        ReportFail("selftest.inject domain id did not resolve", 0x21B5u);
        return false;
    }
    const u32 restart_base = LoadRestartCount(d);

    if (!InjectDomainFault())
    {
        ReportFail("bound load did not fault", 0x21B2u);
        return false;
    }

    // Done means FaultDomainRestart has RETURNED, not merely that the hooks
    // ran: the init hook bumps its counter from inside d.init(), while the
    // heartbeat CPU still holds the domain in Crashed (FaultDomainTick) and
    // only stores Running and bumps restart_count after init returns. On an
    // SMP boot this task can observe the counters in that window, so the
    // loop waits (inside the same bounded budget) until restart_count has
    // advanced AND state reads Running. Both stores are plain on the writer
    // side, so neither is used as a fence for the other: each is polled.
    bool hooks_ran = false;
    for (u64 waited = 0; waited < kRestartWaitTicks; waited += kPollTicks)
    {
        const u32 inits = __atomic_load_n(&g_inject_init_calls, __ATOMIC_ACQUIRE);
        const u32 teardowns = __atomic_load_n(&g_inject_teardown_calls, __ATOMIC_ACQUIRE);
        hooks_ran = inits > init_base && teardowns > teardown_base;
        const bool restart_returned =
            LoadRestartCount(d) > restart_base && LoadState(d) == ::duetos::core::ModuleState::Running;
        if (hooks_ran && restart_returned)
        {
            const bool one_restart =
                inits == init_base + 1 && teardowns == teardown_base + 1 && LoadRestartCount(d) == restart_base + 1;
            const bool ordered = __atomic_load_n(&g_inject_last_teardown_order, __ATOMIC_ACQUIRE) <
                                 __atomic_load_n(&g_inject_last_init_order, __ATOMIC_ACQUIRE);
            if (!one_restart || !ordered)
            {
                ReportFail("restart ran out of order or more than once", 0x21B3u);
                return false;
            }
            arch::SerialLineGuard line;
            arch::SerialWrite("[inject-domain] PASS (fixup + dump + heartbeat restart) waited_ticks=");
            arch::SerialWriteHex(waited);
            arch::SerialWrite("\n");
            return true;
        }
        sched::SchedSleepTicks(kPollTicks);
    }
    if (hooks_ran)
    {
        ReportFail("hooks ran but the domain never returned to Running within 20 s", 0x21B6u);
        return false;
    }
    ReportFail("selftest.inject not restarted within 20 s", 0x21B4u);
    return false;
}

} // namespace duetos::test

#else // !DUETOS_INJECT_DOMAIN_FAULT

namespace duetos::test
{

bool InjectDomainFaultSmoke()
{
    arch::SerialLineGuard line;
    arch::SerialWrite("[inject-domain] FAIL (kernel built without DUETOS_INJECT_DOMAIN_FAULT)\n");
    return false;
}

} // namespace duetos::test

#endif // DUETOS_INJECT_DOMAIN_FAULT
