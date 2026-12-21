#include "drivers/gpu/dpms.h"

#include "core/panic.h"
#include "drivers/gpu/gpu_domain.h"

namespace duetos::drivers::gpu
{

namespace
{

u8 g_state = static_cast<u8>(DpmsState::On);
DpmsTransitionFn g_hook = nullptr;
void* g_hook_ctx = nullptr;
u64 g_transitions = 0;

bool StateValid(DpmsState s)
{
    const u8 v = u8(s);
    return v <= u8(DpmsState::Off);
}

} // namespace

const char* DpmsStateName(DpmsState s)
{
    switch (s)
    {
    case DpmsState::On:
        return "On";
    case DpmsState::Standby:
        return "Standby";
    case DpmsState::Suspend:
        return "Suspend";
    case DpmsState::Off:
        return "Off";
    }
    return "?";
}

void DpmsInit()
{
    GpuDomainScope domain;
    __atomic_store_n(&g_state, static_cast<u8>(DpmsState::On), __ATOMIC_RELEASE);
    g_hook = nullptr;
    g_hook_ctx = nullptr;
    __atomic_store_n(&g_transitions, 0u, __ATOMIC_RELEASE);
}

void DpmsRegisterHook(DpmsTransitionFn fn, void* ctx)
{
    // Serialise hook + ctx publication under the GPU domain lock so concurrent
    // DpmsSetState / DpmsReapply callers never observe a torn (fn, ctx) pair.
    GpuDomainScope domain;
    if (!domain.Held())
        return;
    g_hook = fn;
    g_hook_ctx = ctx;
}

bool DpmsSetState(DpmsState target)
{
    if (!StateValid(target))
        return false;
    // Serialised with a driver-domain restart's DpmsReapply: without this
    // a reapply could read the old state after this transition's hook ran
    // but before the commit below, and leave the scanout off under "On".
    GpuDomainScope domain;
    if (!domain.Held())
        return false; // domain busy past the budget: refused, state unchanged
    const DpmsState cur = static_cast<DpmsState>(__atomic_load_n(&g_state, __ATOMIC_ACQUIRE));
    if (target == cur)
        return true; // idempotent

    if (g_hook != nullptr)
    {
        if (!g_hook(cur, target, g_hook_ctx))
            return false; // driver vetoed
    }
    __atomic_store_n(&g_state, static_cast<u8>(target), __ATOMIC_RELEASE);
    __atomic_fetch_add(&g_transitions, 1u, __ATOMIC_RELEASE);
    return true;
}

DpmsState DpmsGet()
{
    return static_cast<DpmsState>(__atomic_load_n(&g_state, __ATOMIC_ACQUIRE));
}

u64 DpmsTransitionCount()
{
    return __atomic_load_n(&g_transitions, __ATOMIC_ACQUIRE);
}

bool DpmsReapply()
{
    GpuDomainScope domain;
    if (!domain.Held())
        return false; // domain busy past the budget: refused, state unchanged
    const DpmsState cur = static_cast<DpmsState>(__atomic_load_n(&g_state, __ATOMIC_ACQUIRE));
    if (cur == DpmsState::On || g_hook == nullptr)
        return true;

    // Drive the backend from On to the bookkeeper's low-power state.
    if (g_hook(DpmsState::On, cur, g_hook_ctx))
        return true;

    // A live backend refused the low-power state and the hook rolled the
    // others back on: report what the screen actually shows.
    __atomic_store_n(&g_state, static_cast<u8>(DpmsState::On), __ATOMIC_RELEASE);
    __atomic_fetch_add(&g_transitions, 1u, __ATOMIC_RELEASE);
    return false;
}

namespace
{

// Self-test scaffolding.
struct TestCtx
{
    u32 calls;
    DpmsState last_from;
    DpmsState last_to;
    bool veto_next;
};

bool RecordHook(DpmsState from, DpmsState to, void* ctx)
{
    auto* tc = static_cast<TestCtx*>(ctx);
    tc->last_from = from;
    tc->last_to = to;
    ++tc->calls;
    if (tc->veto_next)
    {
        tc->veto_next = false;
        return false;
    }
    return true;
}

} // namespace

void DpmsSelfTest()
{
    // DpmsInit() below drops the registered hook. Keep whatever was live
    // (display_power.cpp's backend hook, if this ever runs after it is
    // registered) and put it back on exit, so a self-test can never leave
    // DPMS transitions and DpmsReapply without their backend.
    const DpmsTransitionFn saved_hook = g_hook;
    void* const saved_ctx = g_hook_ctx;

    // Init.
    DpmsInit();
    KASSERT(DpmsGet() == DpmsState::On, "drivers/gpu/dpms", "init state wrong");
    KASSERT(DpmsTransitionCount() == 0, "drivers/gpu/dpms", "init counter wrong");

    // Idempotent transition: On→On returns true and doesn't bump.
    KASSERT(DpmsSetState(DpmsState::On), "drivers/gpu/dpms", "On→On should succeed");
    KASSERT(DpmsTransitionCount() == 0, "drivers/gpu/dpms", "On→On bumped counter");

    // Transition without a hook: bookkeeper-only mode.
    KASSERT(DpmsSetState(DpmsState::Standby), "drivers/gpu/dpms", "On→Standby (no hook) failed");
    KASSERT(DpmsGet() == DpmsState::Standby, "drivers/gpu/dpms", "post-transition state wrong");
    KASSERT(DpmsTransitionCount() == 1, "drivers/gpu/dpms", "transition count wrong (1)");

    // Register a hook + transition through it.
    TestCtx tc = {};
    DpmsRegisterHook(RecordHook, &tc);
    KASSERT(DpmsSetState(DpmsState::Suspend), "drivers/gpu/dpms", "Standby→Suspend (hook) failed");
    KASSERT(tc.calls == 1, "drivers/gpu/dpms", "hook call count wrong");
    KASSERT(tc.last_from == DpmsState::Standby && tc.last_to == DpmsState::Suspend, "drivers/gpu/dpms",
            "hook from/to wrong");
    KASSERT(DpmsTransitionCount() == 2, "drivers/gpu/dpms", "transition count wrong (2)");

    // Hook veto: state stays at Suspend.
    tc.veto_next = true;
    KASSERT(!DpmsSetState(DpmsState::Off), "drivers/gpu/dpms", "veto should block");
    KASSERT(DpmsGet() == DpmsState::Suspend, "drivers/gpu/dpms", "veto must preserve state");
    KASSERT(tc.calls == 2, "drivers/gpu/dpms", "veto-call count wrong");
    KASSERT(DpmsTransitionCount() == 2, "drivers/gpu/dpms", "veto bumped counter");

    // Direct any→any transition is legal per the spec.
    KASSERT(DpmsSetState(DpmsState::Off), "drivers/gpu/dpms", "Suspend→Off failed");
    KASSERT(DpmsSetState(DpmsState::On), "drivers/gpu/dpms", "Off→On failed");
    KASSERT(DpmsGet() == DpmsState::On, "drivers/gpu/dpms", "Off→On state wrong");

    // Detach hook.
    DpmsRegisterHook(nullptr, nullptr);
    KASSERT(DpmsSetState(DpmsState::Suspend), "drivers/gpu/dpms", "post-detach transition failed");
    KASSERT(DpmsGet() == DpmsState::Suspend, "drivers/gpu/dpms", "post-detach state wrong");

    // Reset.
    DpmsInit();
    KASSERT(DpmsGet() == DpmsState::On, "drivers/gpu/dpms", "re-init state wrong");

    // DpmsReapply legs, self-contained (own init, own counters).
    TestCtx rt = {};
    DpmsRegisterHook(RecordHook, &rt);
    KASSERT(DpmsReapply() && rt.calls == 0, "drivers/gpu/dpms", "reapply in On called hook");
    KASSERT(DpmsSetState(DpmsState::Off), "drivers/gpu/dpms", "On->Off before reapply failed");
    const u32 calls_before = rt.calls;
    const u64 count_before = DpmsTransitionCount();
    KASSERT(DpmsReapply(), "drivers/gpu/dpms", "reapply in Off failed");
    KASSERT(rt.calls == calls_before + 1u && rt.last_from == DpmsState::On && rt.last_to == DpmsState::Off,
            "drivers/gpu/dpms", "reapply hook call wrong");
    KASSERT(DpmsGet() == DpmsState::Off && DpmsTransitionCount() == count_before, "drivers/gpu/dpms",
            "reapply moved state/counter");
    rt.veto_next = true;
    KASSERT(!DpmsReapply() && DpmsGet() == DpmsState::On && DpmsTransitionCount() == count_before + 1u,
            "drivers/gpu/dpms", "vetoed reapply fallback wrong");

    DpmsInit();
    DpmsRegisterHook(saved_hook, saved_ctx);
}

} // namespace duetos::drivers::gpu
