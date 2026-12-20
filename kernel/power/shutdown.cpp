#include "power/shutdown.h"

#include "arch/x86_64/serial.h"
#include "log/klog.h"
#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/traps.h"
#include "sched/sched.h"
#endif

/*
 * Registry + orchestrator for power/shutdown.h. Host-testable: no port
 * I/O and no ACPI; the panic probe, the RFLAGS.IF probe and the loser's
 * yield are host seams under DUETOS_HOST_TEST.
 *
 * Threading: registration is boot-only (single-threaded); afterwards the
 * table is read-only. g_state is the only shared mutable word and is
 * accessed with __atomic builtins only.
 */

namespace duetos::power
{

namespace
{

struct Hook
{
    const char* name;
    ShutdownPhase phase;
    ShutdownHook fn;
};

// Latch states for PowerShutdownPrepare.
constexpr u32 kStateIdle = 0;
constexpr u32 kStateRunning = 1;
constexpr u32 kStateDone = 2;

constinit Hook g_hooks[kPowerShutdownMaxHooks]{};
constinit u32 g_hook_count = 0;
constinit u32 g_state = kStateIdle;

#if defined(DUETOS_HOST_TEST)
constinit bool g_host_panicking = false;
constinit bool g_host_irqs_off = false;
constinit void (*g_host_yield)() = nullptr;
#endif

bool PanicActive()
{
#if defined(DUETOS_HOST_TEST)
    return g_host_panicking;
#else
    return arch::PanicInProgress();
#endif
}

bool InterruptsEnabled()
{
#if defined(DUETOS_HOST_TEST)
    return !g_host_irqs_off;
#else
    constexpr u64 kRflagsIf = 1ULL << 9;
    return (arch::ReadRflags() & kRflagsIf) != 0;
#endif
}

void YieldWhileWaiting()
{
#if defined(DUETOS_HOST_TEST)
    if (g_host_yield != nullptr)
        g_host_yield();
#else
    sched::SchedYield();
#endif
}

// Append the decimal form of `v` to `buf` at `*len` (bounded by `cap`,
// which leaves room for the caller's terminator).
void AppendDec(char* buf, u32 cap, u32* len, u32 v)
{
    char digits[10];
    u32 n = 0;
    do
    {
        digits[n++] = static_cast<char>('0' + (v % 10u));
        v /= 10u;
    } while (v != 0u && n < sizeof(digits));
    while (n > 0u && *len + 1u < cap)
        buf[(*len)++] = digits[--n];
}

void AppendStr(char* buf, u32 cap, u32* len, const char* s)
{
    for (u32 i = 0; s[i] != '\0' && *len + 1u < cap; ++i)
        buf[(*len)++] = s[i];
}

// One raw-serial line built in a stack buffer and written with ONE call,
// so a peer CPU's klog cannot split it (smokes grep these lines).
void SentinelWithCount(const char* prefix, u32 value)
{
    char line[64];
    constexpr u32 kTextCap = sizeof(line) - 1u; // one byte kept for '\n'
    u32 len = 0;
    AppendStr(line, kTextCap, &len, prefix);
    AppendDec(line, kTextCap, &len, value);
    line[len++] = '\n';
    line[len] = '\0';
    arch::SerialWrite(line);
}

u32 RunPhase(ShutdownPhase phase, ShutdownKind kind)
{
    u32 ran = 0;
    for (u32 i = 0; i < g_hook_count; ++i)
    {
        if (g_hooks[i].phase != phase)
            continue;
        KLOG_DEBUG_S("power/shutdown", "running hook", "name", g_hooks[i].name);
        g_hooks[i].fn(kind);
        ++ran;
    }
    return ran;
}

// Shared context gate. Returns false (and says why on serial) when the
// hooks must not run: they sleep on driver mutexes.
bool HooksMayRun(const char* who)
{
    if (PanicActive())
    {
        KLOG_WARN_S("power/shutdown", "panic in progress; storage flush skipped", "caller", who);
        arch::SerialWrite("[shutdown] prepare skipped panic\n");
        return false;
    }
    if (!InterruptsEnabled())
    {
        KLOG_WARN_S("power/shutdown", "called with interrupts off; storage flush skipped", "caller", who);
        arch::SerialWrite("[shutdown] prepare skipped irqs-off\n");
        return false;
    }
    return true;
}

} // namespace

bool PowerShutdownRegister(const char* name, ShutdownPhase phase, ShutdownHook hook)
{
    if (name == nullptr || hook == nullptr)
        return false;
    if (g_hook_count >= kPowerShutdownMaxHooks)
    {
        KLOG_ERROR_S("power/shutdown", "hook table full; shutdown flush incomplete", "name", name);
        return false;
    }
    g_hooks[g_hook_count++] = Hook{name, phase, hook};
    return true;
}

u32 PowerShutdownPrepare(ShutdownKind kind)
{
    // The gate runs before the latch, so a skipped call (panic, IF=0)
    // does not consume it.
    if (!HooksMayRun("shutdown"))
        return 0;

    u32 expected = kStateIdle;
    if (!__atomic_compare_exchange_n(&g_state, &expected, kStateRunning, /*weak=*/false, __ATOMIC_ACQ_REL,
                                     __ATOMIC_ACQUIRE))
    {
        // Another caller is flushing (or has flushed). Wait for it: its
        // hooks are bounded, and returning now would let our caller reset
        // the chipset in the middle of FLUSH CACHE / CC.SHN.
        while (__atomic_load_n(&g_state, __ATOMIC_ACQUIRE) != kStateDone)
            YieldWhileWaiting();
        return 0;
    }

    // Structural sentinels (raw serial): the shutdown smoke greps them,
    // and klog's own sinks may already be offline by the end.
    arch::SerialWrite(kind == ShutdownKind::Reboot ? "[shutdown] prepare kind=reboot\n"
                                                   : "[shutdown] prepare kind=poweroff\n");
    u32 ran = RunPhase(ShutdownPhase::Filesystem, kind);
    ran += RunPhase(ShutdownPhase::BlockFlush, kind);
    ran += RunPhase(ShutdownPhase::ControllerOff, kind);
    __atomic_store_n(&g_state, kStateDone, __ATOMIC_RELEASE);
    SentinelWithCount("[shutdown] prepare done hooks=", ran);
    return ran;
}

u32 PowerFlushStorage()
{
    if (__atomic_load_n(&g_state, __ATOMIC_ACQUIRE) != kStateIdle)
        return 0;
    if (!HooksMayRun("flush"))
        return 0;
    // The caller may lose power without coming back (S3 that never
    // wakes), so hooks see PowerOff.
    u32 ran = RunPhase(ShutdownPhase::Filesystem, ShutdownKind::PowerOff);
    ran += RunPhase(ShutdownPhase::BlockFlush, ShutdownKind::PowerOff);
    SentinelWithCount("[power] storage flush hooks=", ran);
    return ran;
}

#if defined(DUETOS_HOST_TEST)
void PowerShutdownResetForHostTest()
{
    for (u32 i = 0; i < kPowerShutdownMaxHooks; ++i)
        g_hooks[i] = {};
    g_hook_count = 0;
    __atomic_store_n(&g_state, kStateIdle, __ATOMIC_RELEASE);
    g_host_panicking = false;
    g_host_irqs_off = false;
    g_host_yield = nullptr;
}

void PowerShutdownSetPanicForHostTest(bool panicking)
{
    g_host_panicking = panicking;
}

void PowerShutdownSetIrqsOffForHostTest(bool off)
{
    g_host_irqs_off = off;
}

void PowerShutdownSetYieldForHostTest(void (*yield)())
{
    g_host_yield = yield;
}
#endif

} // namespace duetos::power
