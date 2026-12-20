#pragma once

#include "util/types.h"

/*
 * DuetOS -- PCI device-table sequence counter (pure, host-testable).
 *
 * Every writer of the PCI device table (PciEnumerate, PciTeardown,
 * PciRescan, PciTryRescan) already owns the PCI cycle mutex in pci.cpp,
 * so writers never overlap. This header adds the reader side: a seqcount
 * the writer bumps to odd before it touches the table and back to even
 * when the table is complete again. A reader copies a record, then
 * accepts the copy only if the count was even and unchanged across the
 * copy (Boehm's seqlock pattern). A reader never blocks a writer and
 * never takes a lock, so it is safe from any context.
 *
 * Unlike sync::SeqLock, the writer side here does not hold a spinlock:
 * enumeration maps MMIO, sizes BARs and logs, which is too long to run
 * with IRQs off. Writer exclusion comes from the cycle mutex instead.
 *
 * Context: any. Zero-initialisation (`PciTableSeq x{}`) is complete.
 */

namespace duetos::drivers::pci::detail
{

struct PciTableSeq
{
    u64 seq; // even = stable table, odd = a writer is rewriting it
};

/// Writer, cycle owner only: mark the table as being rewritten. Stores to
/// the table issued after this call cannot become visible before the odd
/// count does.
inline void PciTableWriteBegin(PciTableSeq& s)
{
    const u64 v = __atomic_load_n(&s.seq, __ATOMIC_RELAXED);
    __atomic_store_n(&s.seq, v + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
}

/// Writer, cycle owner only: publish the rewritten table (count even again).
inline void PciTableWriteEnd(PciTableSeq& s)
{
    const u64 v = __atomic_load_n(&s.seq, __ATOMIC_RELAXED);
    __atomic_store_n(&s.seq, v + 1u, __ATOMIC_RELEASE);
}

inline u64 PciTableReadBegin(const PciTableSeq& s)
{
    return __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
}

/// True when the reads issued since `PciTableReadBegin` returned `begin`
/// saw one stable table: `begin` was even and no writer started since.
inline bool PciTableReadValid(const PciTableSeq& s, u64 begin)
{
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return (begin & 1u) == 0u && __atomic_load_n(&s.seq, __ATOMIC_RELAXED) == begin;
}

/// Run `copy()` inside a stable window, at most `max_tries` times, calling
/// `pause()` between attempts. Returns true when one attempt saw a stable
/// table (the copy is coherent); false when every attempt overlapped a
/// writer (a rescan is in flight). `copy` must be idempotent and must not
/// dereference pointers it loaded until this returns true.
template <typename CopyFn, typename PauseFn>
bool PciTableSnapshot(const PciTableSeq& s, u32 max_tries, CopyFn copy, PauseFn pause)
{
    for (u32 attempt = 0u; attempt < max_tries; ++attempt)
    {
        const u64 begin = PciTableReadBegin(s);
        if ((begin & 1u) == 0u)
        {
            copy();
            if (PciTableReadValid(s, begin))
            {
                return true;
            }
        }
        pause();
    }
    return false;
}

/// A reader's index is live only below the published count; at or past it
/// (a reader that raced a rescan) the record is absent, not a caller bug.
inline constexpr bool PciIndexLive(u64 index, u64 live_count)
{
    return index < live_count;
}

} // namespace duetos::drivers::pci::detail
