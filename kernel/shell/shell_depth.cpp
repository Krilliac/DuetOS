/*
 * DuetOS kernel shell: per-invocation-chain recursion depths.
 * See shell_depth.h for the contract.
 */

#include "shell/shell_depth.h"

#ifndef DUETOS_HOST_TEST
#include "sched/sched.h"
#endif

namespace duetos::core::shell::internal
{

struct Slot
{
    u64 owner; // 0 = free; otherwise the owning task's ShellChainKey()
    u32 refs;  // live DispatchChain frames of the owner (owner-only)
    DispatchDepths depths;
    ShellStopHookFn stop_hook; // owner-only, like stop_ctx
    void* stop_ctx;
};

namespace
{

constinit Slot g_slots[kDispatchChainSlots] = {};

u64 LoadOwner(const Slot& s)
{
    return __atomic_load_n(&s.owner, __ATOMIC_ACQUIRE);
}

} // namespace

DispatchChain::DispatchChain() : m_slot(nullptr)
{
    const u64 key = ShellChainKey();
    // Nested Dispatch on this task: join the chain it already owns.
    for (Slot& s : g_slots)
    {
        if (LoadOwner(s) == key)
        {
            ++s.refs;
            m_slot = &s;
            return;
        }
    }
    // Outermost Dispatch on this task: claim a free slot.
    for (Slot& s : g_slots)
    {
        u64 expected = 0;
        if (__atomic_compare_exchange_n(&s.owner, &expected, key, /*weak=*/false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        {
            s.refs = 1;
            s.depths = DispatchDepths{0, 0, 0, 0};
            s.stop_hook = nullptr;
            s.stop_ctx = nullptr;
            m_slot = &s;
            return;
        }
    }
}

DispatchChain::~DispatchChain()
{
    if (m_slot == nullptr)
        return;
    if (--m_slot->refs == 0)
        __atomic_store_n(&m_slot->owner, u64{0}, __ATOMIC_RELEASE);
}

DispatchDepths& DispatchChain::Depths()
{
    return m_slot->depths;
}

u32 DispatchChain::Nesting() const
{
    return m_slot->refs - (m_slot->stop_hook != nullptr ? 1u : 0u);
}

u32 DispatchChain::Index() const
{
    return static_cast<u32>(m_slot - g_slots);
}

DispatchStopHook::DispatchStopHook(ShellStopHookFn hook, void* ctx)
{
    if (m_chain.m_slot != nullptr)
    {
        m_chain.m_slot->stop_hook = hook;
        m_chain.m_slot->stop_ctx = ctx;
    }
}

DispatchStopHook::~DispatchStopHook()
{
    if (m_chain.m_slot != nullptr)
    {
        m_chain.m_slot->stop_hook = nullptr;
        m_chain.m_slot->stop_ctx = nullptr;
    }
}

bool ShellChainStopRequested()
{
    const u64 key = ShellChainKey();
    for (const Slot& s : g_slots)
    {
        if (LoadOwner(s) == key)
        {
            return s.stop_hook != nullptr && s.stop_hook(s.stop_ctx);
        }
    }
    return false;
}

u32 DispatchChainSlotsInUse()
{
    u32 n = 0;
    for (const Slot& s : g_slots)
    {
        if (LoadOwner(s) != 0)
            ++n;
    }
    return n;
}

#ifndef DUETOS_HOST_TEST
u64 ShellChainKey()
{
    // CurrentTaskId() is ~0 before the scheduler is up (single-threaded
    // boot); +1 maps that to 0, so give it its own non-zero key.
    const u64 id = duetos::sched::CurrentTaskId();
    return (id == ~u64{0}) ? ~u64{0} : id + 1;
}
#endif

} // namespace duetos::core::shell::internal
