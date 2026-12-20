#include "subsystems/win32/dpi_syscall.h"

#include "arch/x86_64/traps.h"
#include "proc/process.h"
#include "subsystems/win32/dpi_awareness_policy.h"

namespace duetos::subsystems::win32
{

void DoDpiAwareness(arch::TrapFrame* frame)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = static_cast<u64>(kDpiErrInvalid);
        return;
    }
    const u32 op = static_cast<u32>(frame->rdi);
    const u32 value = static_cast<u32>(frame->rsi);
    u8 cur = __atomic_load_n(&proc->win32_dpi_state, __ATOMIC_ACQUIRE);
    if (op == kDpiOpGet)
    {
        frame->rax = cur;
        return;
    }
    if (op != kDpiOpSet)
    {
        frame->rax = static_cast<u64>(kDpiErrInvalid);
        return;
    }
    for (;;)
    {
        u8 next = 0;
        const DpiSetResult r = DpiAwarenessNextState(cur, value, next);
        if (r != DpiSetResult::Applied)
        {
            frame->rax = static_cast<u64>(r == DpiSetResult::AlreadySet ? kDpiErrAlreadySet : kDpiErrInvalid);
            return;
        }
        if (__atomic_compare_exchange_n(&proc->win32_dpi_state, &cur, next, /*weak=*/false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
        {
            frame->rax = next;
            return;
        }
        // The failed CAS reloaded `cur`; it is locked now, so the next pass
        // reports AlreadySet.
    }
}

} // namespace duetos::subsystems::win32
