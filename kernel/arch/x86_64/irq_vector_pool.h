#pragma once

#include "util/types.h"

/*
 * DuetOS -- dynamic IRQ vector pool (x86_64).
 *
 * Owns the allocation state behind `arch::IrqAllocVector` /
 * `arch::IrqFreeVector`. Split out of traps.cpp so the allocation
 * policy is a pure, host-testable unit with no IDT / LAPIC coupling.
 *
 * Policy:
 *   - The pool spans vectors [kIrqPoolFirst, kIrqPoolLast]. 0..31 are CPU
 *     exceptions, 32..47 the ISA/IOAPIC band, 240..254 the kernel IPI band,
 *     0xFF the LAPIC spurious vector; none of those are ever handed out
 *     because they sit outside the pool range (static_asserts below).
 *   - A vector inside the pool range that a kernel component installs at a
 *     fixed number (the syscall gate, the VT-d fault IRQ) is listed ONCE in
 *     `kIrqPoolReservedVectors`; `IrqVectorIsPoolAllocatable` is the single
 *     predicate every allocation goes through. Adding a fixed vector means
 *     adding it to that table, never patching an allocator loop.
 *   - Allocation is next-fit from a rotating cursor, so a just-freed vector
 *     is the LAST one reused. That keeps a late interrupt from a torn-down
 *     device away from the next device's handler for as long as possible.
 *   - Freed vectors return to the pool. A failed bind must free its vector
 *     (the old monotonic cursor leaked one per failure).
 *
 * Concurrency: lock-free. Each vector's ownership bit is claimed with an
 * atomic fetch-or and released with an atomic fetch-and, so concurrent
 * Alloc/Free from any CPU or IRQ context are safe. The cursor is a hint only
 * (relaxed); a stale cursor costs a longer scan, never a double grant.
 *
 * Ownership: the kernel holds one instance (in traps.cpp, constinit). The
 * type is trivially copyable for host tests only; the kernel never copies it.
 */

namespace duetos::arch
{

inline constexpr u8 kIrqPoolFirst = 48;
inline constexpr u8 kIrqPoolLast = 239;

/// INT 0x80: the native syscall gate (DPL=3, installed by SyscallInit).
/// Mirrors `kSyscallVector` in syscall.cpp / traps.cpp (static_assert there).
inline constexpr u8 kIrqPoolSyscallVector = 0x80;
/// VT-d fault-event IRQ. Mirrors `drivers::iommu::kVtdFaultIrqVector`
/// (static_assert in traps.cpp).
inline constexpr u8 kIrqPoolVtdFaultVector = 0x58;

/// Every fixed-number vector that lies inside the pool range.
inline constexpr u8 kIrqPoolReservedVectors[] = {kIrqPoolSyscallVector, kIrqPoolVtdFaultVector};

/// True iff `vector` may be handed out by the dynamic pool.
constexpr bool IrqVectorIsPoolAllocatable(u32 vector)
{
    if (vector < kIrqPoolFirst || vector > kIrqPoolLast)
        return false;
    for (const u8 reserved : kIrqPoolReservedVectors)
    {
        if (vector == reserved)
            return false;
    }
    return true;
}

static_assert(!IrqVectorIsPoolAllocatable(0x20), "ISA timer vector must not be allocatable");
static_assert(!IrqVectorIsPoolAllocatable(0x80), "syscall gate must not be allocatable");
static_assert(!IrqVectorIsPoolAllocatable(0x58), "VT-d fault vector must not be allocatable");
static_assert(!IrqVectorIsPoolAllocatable(0xF7) && !IrqVectorIsPoolAllocatable(0xFA),
              "kernel IPI band must not be allocatable");
static_assert(!IrqVectorIsPoolAllocatable(0xFF), "spurious vector must not be allocatable");

class IrqVectorPool
{
  public:
    /// Claim a free allocatable vector. Returns 0 when the pool is exhausted
    /// (0 is never a valid pool vector, so callers keep their `== 0` check).
    u8 Alloc()
    {
        constexpr u32 kSpan = u32(kIrqPoolLast) - u32(kIrqPoolFirst) + 1u;
        const u32 start = __atomic_load_n(&m_cursor, __ATOMIC_RELAXED) % kSpan;
        for (u32 step = 0; step < kSpan; ++step)
        {
            const u32 slot = (start + step) % kSpan;
            const u32 vector = u32(kIrqPoolFirst) + slot;
            if (!IrqVectorIsPoolAllocatable(vector))
                continue;
            const u64 bit = 1ULL << (vector & 63u);
            const u64 prev = __atomic_fetch_or(&m_used[vector >> 6], bit, __ATOMIC_ACQ_REL);
            if ((prev & bit) != 0)
                continue; // already owned
            __atomic_store_n(&m_cursor, (slot + 1u) % kSpan, __ATOMIC_RELAXED);
            return static_cast<u8>(vector);
        }
        return 0;
    }

    /// Mark `vector` permanently owned without handing it out (a component
    /// installed it at a fixed number). Returns false if it was already
    /// owned or is not a pool vector.
    bool Claim(u8 vector)
    {
        if (!IrqVectorIsPoolAllocatable(vector))
            return false;
        const u64 bit = 1ULL << (vector & 63u);
        return (__atomic_fetch_or(&m_used[vector >> 6], bit, __ATOMIC_ACQ_REL) & bit) == 0;
    }

    /// Return `vector` to the pool. Returns false (and changes nothing) when
    /// `vector` is not a pool vector or is not currently allocated.
    bool Free(u8 vector)
    {
        if (!IrqVectorIsPoolAllocatable(vector))
            return false;
        const u64 bit = 1ULL << (vector & 63u);
        return (__atomic_fetch_and(&m_used[vector >> 6], ~bit, __ATOMIC_ACQ_REL) & bit) != 0;
    }

    bool IsAllocated(u8 vector) const
    {
        const u64 bit = 1ULL << (vector & 63u);
        return (__atomic_load_n(&m_used[vector >> 6], __ATOMIC_ACQUIRE) & bit) != 0;
    }

  private:
    u64 m_used[4] = {};
    u32 m_cursor = 0;
};

} // namespace duetos::arch
