#pragma once

/*
 * DuetOS: how close the running code is to the end of its kernel stack.
 *
 * For code that recurses over data from outside (web pages, scripts, firmware
 * AML). Frame sizes differ too much between paths for a depth limit alone, so
 * the caller also measures the stack it has left and gives up in time.
 *
 * Only the kernel-stack arena (mm/kstack.h) is measured. On any other stack,
 * the 1 MiB boot stack included, the answer is always "not near": pair it with
 * a depth limit that fits those.
 */

#include "mm/kstack.h"
#include "util/types.h"

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

namespace duetos::mm
{

// Return an approximation of the current native stack-frame address.
// Uses __builtin_frame_address(0) under Clang/GCC (preserving the freestanding
// kernel build verbatim), _AddressOfReturnAddress() under MSVC, and a volatile
// stack anchor as a portable fallback.
inline u64 CurrentStackFrameAddr()
{
#if defined(__clang__) || defined(__GNUC__)
    return static_cast<u64>(reinterpret_cast<uptr>(__builtin_frame_address(0)));
#elif defined(_MSC_VER)
    return static_cast<u64>(reinterpret_cast<uptr>(_AddressOfReturnAddress()));
#else
    volatile u8 anchor = 0;
    return static_cast<u64>(reinterpret_cast<uptr>(const_cast<const u8*>(&anchor)));
#endif
}

// Pure boundary predicate: true iff `frameAddr` lies inside the kernel-stack
// arena and within `margin` bytes of its slot's guard page. Exposed so host
// tests can verify exact guard-page arithmetic independently of the host stack.
inline bool IsStackFrameNearKernelGuard(u64 frameAddr, u64 margin)
{
    if (frameAddr >= kKernelStackArenaBase && frameAddr < kKernelStackArenaBase + kKernelStackArenaBytes)
    {
        const u64 offInSlot = (frameAddr - kKernelStackArenaBase) % kKernelStackSlotBytes;
        const u64 guardBytes = kKernelStackGuardPages * kPageSize;
        if (margin >= kKernelStackSlotBytes - guardBytes)
        {
            return true;
        }
        return offInSlot <= guardBytes + margin;
    }
    return false;
}

// True when the current frame is within `margin` bytes of this thread's
// kernel-stack guard page. The caller MUST give up then: there is no way to
// recover from the guard-page #PF.
inline bool KernelStackNearGuard(u64 margin)
{
    return IsStackFrameNearKernelGuard(CurrentStackFrameAddr(), margin);
}

} // namespace duetos::mm
