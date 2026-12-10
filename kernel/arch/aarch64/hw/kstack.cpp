#include "arch/aarch64/hw/kstack.h"

#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/mmu.h"
#include "arch/aarch64/hw/spinlock.h"
#include "mm/frame_allocator.h"

/*
 * DuetOS - AArch64 guarded kernel stacks (see kstack.h).
 */

namespace duetos::arch::aarch64::hw
{

namespace
{

constexpr u64 kPagesPerStack = kKstackBytes / kPageSize;

IrqSpinLock g_lock;
u64 g_used[kKstackSlots / 64] = {};
u32 g_hint = 0;
u32 g_in_use = 0;

u64 SlotBase(u32 slot)
{
    return kKstackVBase + static_cast<u64>(slot) * kKstackSlotBytes;
}

bool TakeSlot(u32* out)
{
    IrqSpinGuard guard(g_lock);
    for (u32 n = 0; n < kKstackSlots; ++n)
    {
        const u32 s = (g_hint + n) % kKstackSlots;
        if ((g_used[s / 64] & (1ULL << (s % 64))) == 0)
        {
            g_used[s / 64] |= 1ULL << (s % 64);
            g_hint = (s + 1) % kKstackSlots; // rotate: a freed slot is reused last
            ++g_in_use;
            *out = s;
            return true;
        }
    }
    return false;
}

void ReleaseSlot(u32 slot)
{
    IrqSpinGuard guard(g_lock);
    g_used[slot / 64] &= ~(1ULL << (slot % 64));
    --g_in_use;
}

// Unmap pages [0, mapped) of the stack half of `slot` and free them.
void UnmapPages(u32 slot, u64 mapped)
{
    const u64 stack = SlotBase(slot) + kKstackBytes;
    for (u64 i = 0; i < mapped; ++i)
    {
        const u64 pa = MmuUnmapKernelPage(stack + i * kPageSize);
        if (pa != 0)
        {
            mm::FreeFrame(pa);
        }
    }
}

} // namespace

bool KstackAlloc(KernelStack* out)
{
    u32 slot = 0;
    if (!TakeSlot(&slot))
    {
        return false;
    }
    const u64 stack = SlotBase(slot) + kKstackBytes;
    for (u64 i = 0; i < kPagesPerStack; ++i)
    {
        auto f = mm::AllocateFrame();
        if (!f.has_value() || !MmuMapKernelPage(stack + i * kPageSize, f.value()))
        {
            if (f.has_value())
            {
                mm::FreeFrame(f.value());
            }
            UnmapPages(slot, i);
            ReleaseSlot(slot);
            return false;
        }
    }
    out->base = stack;
    out->top = stack + kKstackBytes;
    out->slot = slot;
    return true;
}

void KstackFree(u32 slot)
{
    if (slot >= kKstackSlots)
    {
        return;
    }
    UnmapPages(slot, kPagesPerStack);
    ReleaseSlot(slot);
}

bool KstackGuardHit(u64 va, u32* out_slot)
{
    if (va < kKstackVBase || va >= kKstackVBase + kKstackSlots * kKstackSlotBytes)
    {
        return false;
    }
    if ((va & (1ULL << kKstackGuardBit)) != 0)
    {
        return false; // stack half
    }
    *out_slot = static_cast<u32>((va - kKstackVBase) / kKstackSlotBytes);
    return true;
}

u32 KstackInUse()
{
    return __atomic_load_n(&g_in_use, __ATOMIC_RELAXED);
}

} // namespace duetos::arch::aarch64::hw
