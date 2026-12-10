#pragma once

#include "util/types.h"

/*
 * DuetOS - AArch64 data-cache maintenance by VA to the Point of Coherency.
 *
 * Used by non-coherent DMA paths (mm/dma.cpp DmaSyncForDevice /
 * DmaSyncForCpu) and anything else that shares memory with a bus master
 * that does not snoop the CPU caches.
 *
 *   DcacheCleanRange            DC CVAC  - push CPU writes out to PoC
 *                                          (CPU -> device)
 *   DcacheInvalidateRange       DC IVAC  - drop stale lines so the CPU
 *                                          re-reads memory (device -> CPU);
 *                                          partial head/tail lines use
 *                                          DC CIVAC so bytes outside the
 *                                          range that share the line are
 *                                          not discarded
 *   DcacheCleanInvalidateRange  DC CIVAC - both
 *
 * Every helper finishes with DSB SY so the maintenance is complete (and
 * visible to agents outside the inner-shareable domain, i.e. DMA masters)
 * before the caller rings a doorbell or reads DMA'd data.
 *
 * Line size: CTR_EL0.DminLine (log2 of the smallest D-cache line in
 * words), read once per call - cheap (no trap at EL1; SCTLR_EL1.UCT only
 * gates EL0). Ranges are rounded outward to whole lines.
 *
 * Preconditions: `va` must be a normal-memory mapping (DC by VA on an
 * unmapped VA faults like a load). Safe from any EL1 context, including
 * IRQ context; no locks, no allocation. Cost: one DC per line, O(len/64).
 *
 * aarch64-only: including this header on another architecture is an
 * error, so arch-neutral callers must guard the include with
 * `#if defined(__aarch64__)`.
 */

#if !defined(__aarch64__)
#error "arch/aarch64/cache.h is aarch64-only; guard the include with #if defined(__aarch64__)"
#endif

namespace duetos::arch::aarch64
{

inline u64 DcacheMinLineSize()
{
    u64 ctr = 0;
    asm volatile("mrs %0, ctr_el0" : "=r"(ctr));
    return 4ULL << ((ctr >> 16) & 0xFULL);
}

inline void DcacheCleanRange(const volatile void* va, u64 len)
{
    if (len == 0)
    {
        return;
    }
    const u64 line = DcacheMinLineSize();
    const u64 start = reinterpret_cast<u64>(va) & ~(line - 1);
    const u64 end = reinterpret_cast<u64>(va) + len;
    for (u64 p = start; p < end; p += line)
    {
        asm volatile("dc cvac, %0" ::"r"(p) : "memory");
    }
    asm volatile("dsb sy" ::: "memory");
}

inline void DcacheCleanInvalidateRange(const volatile void* va, u64 len)
{
    if (len == 0)
    {
        return;
    }
    const u64 line = DcacheMinLineSize();
    const u64 start = reinterpret_cast<u64>(va) & ~(line - 1);
    const u64 end = reinterpret_cast<u64>(va) + len;
    for (u64 p = start; p < end; p += line)
    {
        asm volatile("dc civac, %0" ::"r"(p) : "memory");
    }
    asm volatile("dsb sy" ::: "memory");
}

inline void DcacheInvalidateRange(const volatile void* va, u64 len)
{
    if (len == 0)
    {
        return;
    }
    const u64 line = DcacheMinLineSize();
    const u64 mask = line - 1;
    u64 start = reinterpret_cast<u64>(va);
    u64 end = start + len;
    // Partial lines at either edge may hold live CPU data outside the
    // range: clean+invalidate them instead of discarding.
    if ((start & mask) != 0)
    {
        start &= ~mask;
        asm volatile("dc civac, %0" ::"r"(start) : "memory");
        start += line;
    }
    if ((end & mask) != 0)
    {
        end &= ~mask;
        if (end >= start)
        {
            asm volatile("dc civac, %0" ::"r"(end) : "memory");
        }
    }
    for (u64 p = start; p < end; p += line)
    {
        asm volatile("dc ivac, %0" ::"r"(p) : "memory");
    }
    asm volatile("dsb sy" ::: "memory");
}

} // namespace duetos::arch::aarch64
