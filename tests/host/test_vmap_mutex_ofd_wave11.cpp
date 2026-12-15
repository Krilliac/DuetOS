// test_vmap_mutex_ofd_wave11.cpp — Standalone single-TU host test for Wave 11 Slice 1:
//   1. Kernel vmap coalescing VA free-list allocation, splitting, alignment,
//      forward/backward/3-way coalescing, bump-tail shrinking, double-free
//      rejection, PE32/high-VA separation, and concurrent thread safety.
//   2. Abandoned KMutex task-death force-release: recursive hold, multi-mutex
//      abandonment, closed-handle-while-held lifetime safety (zero UAF), and
//      one-shot WAIT_ABANDONED FIFO hand-off to a genuinely blocked waiter.
//   3. Per-OFD linux_fds[fd].offset locking: shared dup'd OFD visibility,
//      overflow rejection, and multi-threaded concurrent offset advances.
//   4. Cross-CPU slab magazine drain: per-CPU magazine locking with zero-nesting
//      against the global freelist lock, remote-CPU reclaim, and concurrent
//      SMP alloc/free/drain object conservation.
//   5. kheap coalescing & bin-drain hardening: forward/backward/3-way merge,
//      absorbed-header magic invalidation, kMinSplit runt prevention, and
//      automatic bin drain on freelist miss.

#include "host_test_helper.h"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>
#include <unordered_set>
#include <vector>

namespace
{

using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;

constexpr u64 kPageSize = 4096ULL;

// =========================================================================
// 1. Kernel vmap Coalescing Free-List Model (mirrors kernel/proc/process.cpp)
// =========================================================================

struct VmapFreeRange
{
    u64 base_va = 0;
    u64 pages = 0;
};

struct MockProcessVmap
{
    static constexpr u64 kWin32VmapBase = 0x40000000ULL;
    static constexpr u64 kWin32VmapCapPages = 65536ULL;
    static constexpr u64 kWin32VmapHighVa = 0x0000020000000000ULL;
    static constexpr u64 kWin32VmapHighCapPages = 4194304ULL;
    static constexpr u64 kWin32VmapFreeCap = 128ULL;

    std::mutex vmap_lock;
    bool user_is_pe32 = false;
    u64 vmap_base = kWin32VmapBase;
    u64 vmap_pages_used = 0;
    u64 vmap_high_pages_used = 0;
    VmapFreeRange vmap_free_ranges[kWin32VmapFreeCap]{};
    u32 vmap_free_count = 0;
};

void VmapShrinkTailLocked(MockProcessVmap* proc, u64 arena_base, u64* bump_pages)
{
    for (;;)
    {
        if (*bump_pages == 0 || proc->vmap_free_count == 0)
            return;
        const u64 bump_end = arena_base + (*bump_pages) * kPageSize;
        bool shrunk = false;
        for (u32 i = proc->vmap_free_count; i > 0; --i)
        {
            const u32 idx = i - 1u;
            const VmapFreeRange& r = proc->vmap_free_ranges[idx];
            if (r.base_va < arena_base || r.base_va >= bump_end)
                continue;
            const u64 r_end = r.base_va + r.pages * kPageSize;
            if (r_end == bump_end)
            {
                *bump_pages -= r.pages;
                for (u32 j = idx; j + 1u < proc->vmap_free_count; ++j)
                    proc->vmap_free_ranges[j] = proc->vmap_free_ranges[j + 1u];
                --proc->vmap_free_count;
                proc->vmap_free_ranges[proc->vmap_free_count] = VmapFreeRange{};
                shrunk = true;
                break;
            }
            break;
        }
        if (!shrunk)
            return;
    }
}

void VmapFreePagesLocked(MockProcessVmap* proc, u64 base_va, u64 pages)
{
    if (pages == 0 || (base_va & (kPageSize - 1ULL)) != 0 || pages > (~u64(0)) / kPageSize)
        return;
    const u64 bytes = pages * kPageSize;
    if (base_va > (~u64(0)) - bytes)
        return;
    const u64 end_va = base_va + bytes;

    const u64 low_base = (proc->vmap_base != 0) ? proc->vmap_base : MockProcessVmap::kWin32VmapBase;
    const u64 low_end = low_base + proc->vmap_pages_used * kPageSize;
    const u64 high_base = MockProcessVmap::kWin32VmapHighVa;
    const u64 high_end = high_base + proc->vmap_high_pages_used * kPageSize;

    u64 arena_base = 0;
    u64* bump_pages = nullptr;
    if (base_va >= low_base && end_va <= low_end)
    {
        arena_base = low_base;
        bump_pages = &proc->vmap_pages_used;
    }
    else if (base_va >= high_base && end_va <= high_end)
    {
        arena_base = high_base;
        bump_pages = &proc->vmap_high_pages_used;
    }
    else
    {
        return;
    }

    u32 pos = 0;
    while (pos < proc->vmap_free_count && proc->vmap_free_ranges[pos].base_va < base_va)
        ++pos;

    if (pos > 0)
    {
        const auto& prev = proc->vmap_free_ranges[pos - 1u];
        if (prev.base_va + prev.pages * kPageSize > base_va)
            return;
    }
    if (pos < proc->vmap_free_count)
    {
        if (end_va > proc->vmap_free_ranges[pos].base_va)
            return;
    }

    const u64 bump_end = arena_base + (*bump_pages) * kPageSize;
    if (end_va == bump_end)
    {
        *bump_pages -= pages;
        VmapShrinkTailLocked(proc, arena_base, bump_pages);
        return;
    }

    const bool merge_prev =
        (pos > 0) &&
        (proc->vmap_free_ranges[pos - 1u].base_va + proc->vmap_free_ranges[pos - 1u].pages * kPageSize == base_va);
    const bool merge_next = (pos < proc->vmap_free_count) && (end_va == proc->vmap_free_ranges[pos].base_va);

    if (merge_prev && merge_next)
    {
        proc->vmap_free_ranges[pos - 1u].pages += pages + proc->vmap_free_ranges[pos].pages;
        for (u32 j = pos; j + 1u < proc->vmap_free_count; ++j)
            proc->vmap_free_ranges[j] = proc->vmap_free_ranges[j + 1u];
        --proc->vmap_free_count;
        proc->vmap_free_ranges[proc->vmap_free_count] = VmapFreeRange{};
    }
    else if (merge_prev)
    {
        proc->vmap_free_ranges[pos - 1u].pages += pages;
    }
    else if (merge_next)
    {
        proc->vmap_free_ranges[pos].base_va = base_va;
        proc->vmap_free_ranges[pos].pages += pages;
    }
    else
    {
        if (proc->vmap_free_count >= MockProcessVmap::kWin32VmapFreeCap)
            return;
        for (u32 j = proc->vmap_free_count; j > pos; --j)
            proc->vmap_free_ranges[j] = proc->vmap_free_ranges[j - 1u];
        proc->vmap_free_ranges[pos] = VmapFreeRange{base_va, pages};
        ++proc->vmap_free_count;
    }

    VmapShrinkTailLocked(proc, arena_base, bump_pages);
}

u64 VmapAllocPages(MockProcessVmap* proc, u64 pages, u64 alignment_pages, bool high_va)
{
    if (proc == nullptr || pages == 0)
        return 0;
    const u64 align_pages = (alignment_pages == 0) ? 1ULL : alignment_pages;
    if ((align_pages & (align_pages - 1ULL)) != 0 || align_pages > (~u64(0)) / kPageSize)
        return 0;
    const u64 align_bytes = align_pages * kPageSize;

    std::lock_guard<std::mutex> guard(proc->vmap_lock);
    if (high_va && proc->user_is_pe32)
        return 0;

    const u64 arena_base = high_va ? MockProcessVmap::kWin32VmapHighVa
                                   : ((proc->vmap_base != 0) ? proc->vmap_base : MockProcessVmap::kWin32VmapBase);
    const u64 arena_cap = high_va ? MockProcessVmap::kWin32VmapHighCapPages : MockProcessVmap::kWin32VmapCapPages;
    u64* const bump_pages = high_va ? &proc->vmap_high_pages_used : &proc->vmap_pages_used;
    const u64 arena_end = arena_base + arena_cap * kPageSize;
    if (pages > arena_cap)
        return 0;

    for (u32 i = 0; i < proc->vmap_free_count; ++i)
    {
        VmapFreeRange& r = proc->vmap_free_ranges[i];
        if (r.base_va < arena_base || r.base_va >= arena_end)
            continue;
        if (r.base_va > (~u64(0)) - (align_bytes - 1ULL))
            continue;
        const u64 aligned_va = (r.base_va + (align_bytes - 1ULL)) & ~(align_bytes - 1ULL);
        const u64 prefix_pages = (aligned_va - r.base_va) / kPageSize;
        if (prefix_pages > r.pages || (r.pages - prefix_pages) < pages)
            continue;
        const u64 suffix_pages = r.pages - prefix_pages - pages;
        if (prefix_pages > 0 && suffix_pages > 0 && proc->vmap_free_count >= MockProcessVmap::kWin32VmapFreeCap)
            continue;

        if (prefix_pages == 0 && suffix_pages == 0)
        {
            for (u32 j = i; j + 1u < proc->vmap_free_count; ++j)
                proc->vmap_free_ranges[j] = proc->vmap_free_ranges[j + 1u];
            --proc->vmap_free_count;
            proc->vmap_free_ranges[proc->vmap_free_count] = VmapFreeRange{};
        }
        else if (prefix_pages == 0)
        {
            r.base_va = aligned_va + pages * kPageSize;
            r.pages = suffix_pages;
        }
        else if (suffix_pages == 0)
        {
            r.pages = prefix_pages;
        }
        else
        {
            for (u32 j = proc->vmap_free_count; j > i + 1u; --j)
                proc->vmap_free_ranges[j] = proc->vmap_free_ranges[j - 1u];
            ++proc->vmap_free_count;
            proc->vmap_free_ranges[i].pages = prefix_pages;
            proc->vmap_free_ranges[i + 1u] = VmapFreeRange{aligned_va + pages * kPageSize, suffix_pages};
        }
        return aligned_va;
    }

    const u64 used = *bump_pages;
    if (used > arena_cap)
        return 0;
    const u64 align_rem = align_pages - 1ULL;
    if (used > (~u64(0)) - align_rem)
        return 0;
    const u64 aligned_used = (used + align_rem) & ~align_rem;
    if (aligned_used > arena_cap || pages > arena_cap - aligned_used)
        return 0;

    *bump_pages = aligned_used + pages;
    if (aligned_used > used)
        VmapFreePagesLocked(proc, arena_base + used * kPageSize, aligned_used - used);
    return arena_base + aligned_used * kPageSize;
}

void VmapFreePages(MockProcessVmap* proc, u64 base_va, u64 pages)
{
    if (proc == nullptr)
        return;
    std::lock_guard<std::mutex> guard(proc->vmap_lock);
    VmapFreePagesLocked(proc, base_va, pages);
}

void TestVmapFreeListReclamation()
{
    MockProcessVmap proc{};

    // 1. Alloc 3 ranges, free middle, reuse with split, then 3-way coalesce & full tail reclaim.
    const u64 a = VmapAllocPages(&proc, 4, 1, false);
    const u64 b = VmapAllocPages(&proc, 10, 1, false);
    const u64 c = VmapAllocPages(&proc, 6, 1, false);
    EXPECT_EQ(a, MockProcessVmap::kWin32VmapBase);
    EXPECT_EQ(b, a + 4ULL * kPageSize);
    EXPECT_EQ(c, b + 10ULL * kPageSize);
    EXPECT_EQ(proc.vmap_pages_used, 20ULL);

    // Free B (interior) -> 1 free range [b, 10).
    VmapFreePages(&proc, b, 10);
    EXPECT_EQ(proc.vmap_free_count, 1u);
    EXPECT_EQ(proc.vmap_free_ranges[0].base_va, b);
    EXPECT_EQ(proc.vmap_free_ranges[0].pages, 10ULL);

    // Double-free of B must be rejected cleanly without corrupting free list.
    VmapFreePages(&proc, b, 10);
    VmapFreePages(&proc, b + kPageSize, 2);
    EXPECT_EQ(proc.vmap_free_count, 1u);
    EXPECT_EQ(proc.vmap_free_ranges[0].pages, 10ULL);

    // Allocate 4 pages -> first-fit splits [b, 10) into [b, 4) allocated + [b+4p, 6) free.
    const u64 b1 = VmapAllocPages(&proc, 4, 1, false);
    EXPECT_EQ(b1, b);
    EXPECT_EQ(proc.vmap_free_count, 1u);
    EXPECT_EQ(proc.vmap_free_ranges[0].base_va, b + 4ULL * kPageSize);
    EXPECT_EQ(proc.vmap_free_ranges[0].pages, 6ULL);

    // Free A -> backward-independent; free b1 -> 3-way merge [a, 4) + [b, 4) + [b+4p, 6) = [a, 14)!
    VmapFreePages(&proc, a, 4);
    EXPECT_EQ(proc.vmap_free_count, 2u);
    VmapFreePages(&proc, b1, 4);
    EXPECT_EQ(proc.vmap_free_count, 1u);
    EXPECT_EQ(proc.vmap_free_ranges[0].base_va, a);
    EXPECT_EQ(proc.vmap_free_ranges[0].pages, 14ULL);

    // Free C (at tail) -> shrinks bump from 20 -> 14, then tail-shrinks [a, 14) -> 0!
    VmapFreePages(&proc, c, 6);
    EXPECT_EQ(proc.vmap_pages_used, 0ULL);
    EXPECT_EQ(proc.vmap_free_count, 0u);

    // 2. 64 KiB (16-page) alignment splitting inside an unaligned free range (prefix + suffix).
    const u64 p1 = VmapAllocPages(&proc, 3, 1, false);  // [0, 3)
    const u64 p2 = VmapAllocPages(&proc, 30, 1, false); // [3, 33)
    const u64 p3 = VmapAllocPages(&proc, 2, 1, false);  // [33, 35)
    VmapFreePages(&proc, p2, 30);                       // free [3, 33)
    const u64 aligned = VmapAllocPages(&proc, 8, 16, false);
    EXPECT_EQ(aligned, MockProcessVmap::kWin32VmapBase + 16ULL * kPageSize); // [16, 24)
    EXPECT_EQ(proc.vmap_free_count, 2u);
    EXPECT_EQ(proc.vmap_free_ranges[0].base_va, p2);
    EXPECT_EQ(proc.vmap_free_ranges[0].pages, 13ULL); // prefix [3, 16)
    EXPECT_EQ(proc.vmap_free_ranges[1].base_va, aligned + 8ULL * kPageSize);
    EXPECT_EQ(proc.vmap_free_ranges[1].pages, 9ULL); // suffix [24, 33)
    VmapFreePages(&proc, p1, 3);
    VmapFreePages(&proc, aligned, 8);
    VmapFreePages(&proc, p3, 2);
    EXPECT_EQ(proc.vmap_pages_used, 0ULL);
    EXPECT_EQ(proc.vmap_free_count, 0u);

    // 3. High-VA arena + 32-bit PE32 rejection.
    const u64 hi1 = VmapAllocPages(&proc, 32, 16, true);
    const u64 hi2 = VmapAllocPages(&proc, 32, 16, true);
    EXPECT_EQ(hi1, MockProcessVmap::kWin32VmapHighVa);
    EXPECT_EQ(hi2, hi1 + 32ULL * kPageSize);
    VmapFreePages(&proc, hi1, 32);
    const u64 hi3 = VmapAllocPages(&proc, 16, 16, true);
    EXPECT_EQ(hi3, hi1);
    VmapFreePages(&proc, hi3, 16);
    VmapFreePages(&proc, hi2, 32);
    EXPECT_EQ(proc.vmap_high_pages_used, 0ULL);
    EXPECT_EQ(proc.vmap_free_count, 0u);

    proc.user_is_pe32 = true;
    EXPECT_EQ(VmapAllocPages(&proc, 16, 16, true), 0ULL);
    proc.user_is_pe32 = false;

    // 4. Direct tail-shrink even when vmap_free_count == kWin32VmapFreeCap.
    std::vector<u64> guard_allocs;
    std::vector<u64> hole_allocs;
    for (u32 i = 0; i < MockProcessVmap::kWin32VmapFreeCap; ++i)
    {
        hole_allocs.push_back(VmapAllocPages(&proc, 1, 1, false));
        guard_allocs.push_back(VmapAllocPages(&proc, 1, 1, false));
    }
    const u64 tail_va = VmapAllocPages(&proc, 4, 1, false);
    for (u64 h : hole_allocs)
        VmapFreePages(&proc, h, 1);
    EXPECT_EQ(proc.vmap_free_count, static_cast<u32>(MockProcessVmap::kWin32VmapFreeCap));
    const u64 before_tail = proc.vmap_pages_used;
    VmapFreePages(&proc, tail_va, 4);
    EXPECT_EQ(proc.vmap_pages_used, before_tail - 4ULL);
    for (u64 g : guard_allocs)
        VmapFreePages(&proc, g, 1);
    EXPECT_EQ(proc.vmap_pages_used, 0ULL);
    EXPECT_EQ(proc.vmap_free_count, 0u);

    // 5. Concurrent multi-threaded alloc/free stress test: zero overlapping VAs, full reclaim.
    std::mutex audit_mu;
    std::unordered_set<u64> live_pages;
    std::atomic<bool> overlap_seen{false};
    constexpr int kThreads = 4;
    constexpr int kIters = 200;
    std::vector<std::thread> workers;
    for (int t = 0; t < kThreads; ++t)
    {
        workers.emplace_back(
            [&, t]()
            {
                std::vector<std::pair<u64, u64>> held;
                for (int i = 0; i < kIters; ++i)
                {
                    const u64 sz = static_cast<u64>(((i + t) % 4) + 1);
                    const u64 va = VmapAllocPages(&proc, sz, 1, false);
                    if (va != 0)
                    {
                        {
                            std::lock_guard<std::mutex> lk(audit_mu);
                            for (u64 p = 0; p < sz; ++p)
                            {
                                if (!live_pages.insert(va + p * kPageSize).second)
                                    overlap_seen.store(true);
                            }
                        }
                        held.push_back({va, sz});
                    }
                    if (held.size() >= 8)
                    {
                        auto [fva, fsz] = held.front();
                        held.erase(held.begin());
                        {
                            std::lock_guard<std::mutex> lk(audit_mu);
                            for (u64 p = 0; p < fsz; ++p)
                                live_pages.erase(fva + p * kPageSize);
                        }
                        VmapFreePages(&proc, fva, fsz);
                    }
                }
                for (auto [fva, fsz] : held)
                {
                    {
                        std::lock_guard<std::mutex> lk(audit_mu);
                        for (u64 p = 0; p < fsz; ++p)
                            live_pages.erase(fva + p * kPageSize);
                    }
                    VmapFreePages(&proc, fva, fsz);
                }
            });
    }
    for (auto& w : workers)
        w.join();
    EXPECT_FALSE(overlap_seen.load());
    EXPECT_EQ(live_pages.size(), 0u);
    EXPECT_EQ(proc.vmap_pages_used, 0ULL);
    EXPECT_EQ(proc.vmap_free_count, 0u);
}

// =========================================================================
// 1b. Lease-Pinned Partial-Unmap No-Recycle Guard & VM-Tx Serialization
//     (mirrors kernel/subsystems/win32/vmap_syscall.cpp Fix Cycle 1)
// =========================================================================

struct MockVmapRegion
{
    bool in_use = false;
    u64 base_va = 0;
    u32 pages = 0;
    u32 committed_bits = 0;
};

struct MockVmProcess
{
    static constexpr u32 kRegionCap = 32;
    std::mutex vm_tx;
    MockProcessVmap vmap{};
    MockVmapRegion regions[kRegionCap]{};
    std::mutex pte_lock;
    std::unordered_set<u64> mapped_pages;
    std::unordered_set<u64> leased_pages;

    bool MapPage(u64 va)
    {
        std::lock_guard<std::mutex> lk(pte_lock);
        return mapped_pages.insert(va).second;
    }

    bool UnmapPage(u64 va)
    {
        std::lock_guard<std::mutex> lk(pte_lock);
        if (leased_pages.count(va) != 0)
            return false; // active AddressSpaceWriteLease pins this page
        return mapped_pages.erase(va) != 0;
    }

    bool ProbePte(u64 va)
    {
        std::lock_guard<std::mutex> lk(pte_lock);
        return mapped_pages.count(va) != 0;
    }

    void PinLease(u64 va)
    {
        std::lock_guard<std::mutex> lk(pte_lock);
        leased_pages.insert(va);
    }

    void UnpinLease(u64 va)
    {
        std::lock_guard<std::mutex> lk(pte_lock);
        leased_pages.erase(va);
    }

    u64 VirtualAllocCommit(u32 pages)
    {
        std::lock_guard<std::mutex> tx(vm_tx);
        u32 slot = kRegionCap;
        for (u32 i = 0; i < kRegionCap; ++i)
        {
            if (!regions[i].in_use)
            {
                slot = i;
                break;
            }
        }
        if (slot == kRegionCap)
            return 0;
        const u64 va = VmapAllocPages(&vmap, pages, 16, false);
        if (va == 0)
            return 0;
        auto& r = regions[slot];
        r.in_use = true;
        r.base_va = va;
        r.pages = pages;
        r.committed_bits = 0;
        for (u32 i = 0; i < pages; ++i)
        {
            EXPECT_TRUE(MapPage(va + static_cast<u64>(i) * kPageSize));
            r.committed_bits |= (1u << i);
        }
        return va;
    }

    bool VirtualFreeRelease(u64 base_va)
    {
        std::lock_guard<std::mutex> tx(vm_tx);
        u32 idx = kRegionCap;
        for (u32 i = 0; i < kRegionCap; ++i)
        {
            if (regions[i].in_use && regions[i].base_va == base_va)
            {
                idx = i;
                break;
            }
        }
        if (idx == kRegionCap)
            return false;
        auto& r = regions[idx];
        bool all_unmapped = true;
        for (u32 i = 0; i < r.pages; ++i)
        {
            const u64 pva = r.base_va + static_cast<u64>(i) * kPageSize;
            if ((r.committed_bits & (1u << i)) != 0)
            {
                (void)UnmapPage(pva);
                if (!ProbePte(pva))
                    r.committed_bits &= ~(1u << i);
                else
                    all_unmapped = false;
            }
            if (ProbePte(pva))
                all_unmapped = false;
        }
        if (!all_unmapped)
            return false;
        const u64 released_va = r.base_va;
        const u64 released_pages = r.pages;
        r = MockVmapRegion{};
        VmapFreePages(&vmap, released_va, released_pages);
        return true;
    }

    void UnmapAndFreePages(u64 base_va, u64 pages)
    {
        bool all_unmapped = true;
        for (u64 i = 0; i < pages; ++i)
        {
            const u64 pva = base_va + i * kPageSize;
            (void)UnmapPage(pva);
            if (ProbePte(pva))
                all_unmapped = false;
        }
        if (all_unmapped)
            VmapFreePages(&vmap, base_va, pages);
    }
};

void TestVmapLeasePinnedNoRecycle()
{
    MockVmProcess proc{};

    // 1. Allocate 4 pages, pin page 2 with an active write-lease.
    const u64 va1 = proc.VirtualAllocCommit(4);
    EXPECT_NE(va1, 0ULL);
    const u64 pinned_page = va1 + 2ULL * kPageSize;
    proc.PinLease(pinned_page);

    // MEM_RELEASE must fail while page 2 is leased and MUST NOT recycle va1!
    EXPECT_FALSE(proc.VirtualFreeRelease(va1));
    EXPECT_TRUE(proc.ProbePte(pinned_page));
    EXPECT_FALSE(proc.ProbePte(va1));
    EXPECT_EQ(proc.vmap.vmap_free_count, 0u);

    // A concurrent allocation must receive a disjoint VA (never aliasing va1).
    const u64 va2 = proc.VirtualAllocCommit(4);
    EXPECT_NE(va2, 0ULL);
    EXPECT_NE(va2, va1);
    EXPECT_TRUE(va2 >= va1 + 16ULL * kPageSize);

    // Once the lease drops, retrying MEM_RELEASE unmaps page 2 and recycles va1.
    proc.UnpinLease(pinned_page);
    EXPECT_TRUE(proc.VirtualFreeRelease(va1));
    EXPECT_FALSE(proc.ProbePte(pinned_page));

    // A fresh allocation now reuses va1 cleanly.
    const u64 va3 = proc.VirtualAllocCommit(4);
    EXPECT_EQ(va3, va1);
    EXPECT_TRUE(proc.VirtualFreeRelease(va3));
    EXPECT_TRUE(proc.VirtualFreeRelease(va2));
    EXPECT_EQ(proc.vmap.vmap_pages_used, 0ULL);

    // 2. Win32VmapUnmapAndFreePages with a leased page must NOT recycle VA.
    const u64 fiber_va = VmapAllocPages(&proc.vmap, 4, 1, false);
    const u64 guard_va = VmapAllocPages(&proc.vmap, 2, 1, false);
    for (u64 i = 0; i < 4; ++i)
        EXPECT_TRUE(proc.MapPage(fiber_va + i * kPageSize));
    proc.PinLease(fiber_va + kPageSize);
    proc.UnmapAndFreePages(fiber_va, 4);
    EXPECT_EQ(proc.vmap.vmap_free_count, 0u); // refused to recycle while leased
    EXPECT_TRUE(proc.ProbePte(fiber_va + kPageSize));
    proc.UnpinLease(fiber_va + kPageSize);
    proc.UnmapAndFreePages(fiber_va, 4);
    EXPECT_EQ(proc.vmap.vmap_free_count, 1u); // recycled once cleanly unmapped
    VmapFreePages(&proc.vmap, guard_va, 2);
    EXPECT_EQ(proc.vmap.vmap_pages_used, 0ULL);

    // 3. Multi-threaded concurrent VirtualAlloc + VirtualFree under vm_tx.
    std::vector<std::thread> workers;
    for (int t = 0; t < 4; ++t)
    {
        workers.emplace_back(
            [&]()
            {
                for (int i = 0; i < 100; ++i)
                {
                    const u64 va = proc.VirtualAllocCommit(4);
                    if (va != 0)
                        EXPECT_TRUE(proc.VirtualFreeRelease(va));
                }
            });
    }
    for (auto& w : workers)
        w.join();
    EXPECT_EQ(proc.vmap.vmap_pages_used, 0ULL);
    EXPECT_EQ(proc.vmap.vmap_free_count, 0u);
    EXPECT_EQ(proc.mapped_pages.size(), 0u);
}

// =========================================================================
// 2. Abandoned KMutex Force-Release Model (mirrors kernel/ipc/kmutex.cpp + sched.cpp)
// =========================================================================

enum class KMutexWaitResult : u8
{
    Acquired,
    Abandoned,
    TimedOut,
    Failed,
};

struct MockKMutex;
struct MockTask;

struct AbandonNode
{
    AbandonNode* prev = nullptr;
    AbandonNode* next = nullptr;
    MockTask* owner = nullptr;
    MockKMutex* mutex = nullptr;
};

struct MockTask
{
    u64 tid = 0;
    AbandonNode* owned_head = nullptr;
};

struct MockWaiter
{
    MockTask* task = nullptr;
    bool granted = false;
    std::condition_variable cv;
};

struct MockKMutex
{
    std::atomic<u32> refcount{1};
    std::atomic<bool> held{false};
    std::atomic<u64> owner_tid{0};
    std::atomic<u32> recursion{0};
    std::atomic<bool> abandoned_pending{false};
    AbandonNode ownership_node{};
    MockTask* inner_owner = nullptr;
    std::deque<MockWaiter*> waiters;
    std::atomic<u32>* destroyed_counter = nullptr;
};

class MockKMutexSched
{
  public:
    MockKMutex* Create(std::atomic<u32>* destroyed_counter)
    {
        auto* m = new MockKMutex{};
        m->ownership_node.mutex = m;
        m->destroyed_counter = destroyed_counter;
        return m;
    }

    void Retain(MockKMutex* m) { m->refcount.fetch_add(1, std::memory_order_relaxed); }

    void Release(MockKMutex* m)
    {
        if (m->refcount.fetch_sub(1, std::memory_order_acq_rel) == 1u)
        {
            EXPECT_FALSE(m->held.load(std::memory_order_acquire));
            EXPECT_EQ(m->recursion.load(std::memory_order_acquire), 0u);
            EXPECT_EQ(m->ownership_node.owner, nullptr);
            if (m->destroyed_counter != nullptr)
                m->destroyed_counter->fetch_add(1, std::memory_order_relaxed);
            delete m;
        }
    }

    KMutexWaitResult Acquire(MockTask* self, MockKMutex* m)
    {
        if (m->held.load(std::memory_order_acquire) && m->owner_tid.load(std::memory_order_relaxed) == self->tid)
        {
            m->recursion.fetch_add(1, std::memory_order_relaxed);
            return KMutexWaitResult::Acquired;
        }

        Retain(m);
        {
            std::unique_lock<std::mutex> lk(mu_);
            if (m->inner_owner == nullptr)
            {
                m->inner_owner = self;
            }
            else
            {
                MockWaiter w{};
                w.task = self;
                m->waiters.push_back(&w);
                w.cv.wait(lk, [&]() { return w.granted; });
                EXPECT_EQ(m->inner_owner, self);
            }
            TrackLocked(self, &m->ownership_node);
        }

        m->recursion.store(1u, std::memory_order_relaxed);
        m->owner_tid.store(self->tid, std::memory_order_relaxed);
        m->held.store(true, std::memory_order_release);

        if (m->abandoned_pending.exchange(false, std::memory_order_acq_rel))
            return KMutexWaitResult::Abandoned;
        return KMutexWaitResult::Acquired;
    }

    bool ReleaseMutex(MockTask* self, MockKMutex* m)
    {
        if (!m->held.load(std::memory_order_acquire) || m->owner_tid.load(std::memory_order_relaxed) != self->tid)
            return false;
        const u32 rec = m->recursion.load(std::memory_order_relaxed);
        if (rec == 0)
            return false;
        if (rec > 1)
        {
            m->recursion.store(rec - 1u, std::memory_order_relaxed);
            return true;
        }
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (!UntrackLocked(self, &m->ownership_node))
                return false;
            m->recursion.store(0u, std::memory_order_relaxed);
            m->owner_tid.store(0u, std::memory_order_relaxed);
            m->held.store(false, std::memory_order_release);
            HandOffLocked(m);
        }
        Release(m);
        return true;
    }

    u32 AbandonOwnedByTask(MockTask* dead)
    {
        AbandonNode* detached = nullptr;
        {
            std::lock_guard<std::mutex> lk(mu_);
            detached = dead->owned_head;
            dead->owned_head = nullptr;
            for (AbandonNode* n = detached; n != nullptr; n = n->next)
            {
                EXPECT_EQ(n->owner, dead);
                n->owner = nullptr;
                n->prev = nullptr;
            }
        }

        u32 count = 0;
        while (detached != nullptr)
        {
            AbandonNode* node = detached;
            detached = node->next;
            node->next = nullptr;
            node->prev = nullptr;
            MockKMutex* m = node->mutex;

            m->recursion.store(0u, std::memory_order_relaxed);
            m->owner_tid.store(0u, std::memory_order_relaxed);
            m->held.store(false, std::memory_order_release);
            m->abandoned_pending.store(true, std::memory_order_release);
            {
                std::lock_guard<std::mutex> lk(mu_);
                EXPECT_EQ(m->inner_owner, dead);
                HandOffLocked(m);
            }
            Release(m);
            ++count;
        }
        return count;
    }

  private:
    void TrackLocked(MockTask* self, AbandonNode* node)
    {
        EXPECT_EQ(node->owner, nullptr);
        node->owner = self;
        node->prev = nullptr;
        node->next = self->owned_head;
        if (node->next != nullptr)
            node->next->prev = node;
        self->owned_head = node;
    }

    bool UntrackLocked(MockTask* self, AbandonNode* node)
    {
        if (node->owner != self)
            return false;
        if (node->prev != nullptr)
            node->prev->next = node->next;
        else
            self->owned_head = node->next;
        if (node->next != nullptr)
            node->next->prev = node->prev;
        node->prev = nullptr;
        node->next = nullptr;
        node->owner = nullptr;
        return true;
    }

    void HandOffLocked(MockKMutex* m)
    {
        if (!m->waiters.empty())
        {
            MockWaiter* next = m->waiters.front();
            m->waiters.pop_front();
            m->inner_owner = next->task;
            next->granted = true;
            next->cv.notify_one();
        }
        else
        {
            m->inner_owner = nullptr;
        }
    }

    std::mutex mu_;
};

void TestAbandonedKMutex()
{
    MockKMutexSched sched{};
    std::atomic<u32> destroyed{0};
    MockKMutex* m1 = sched.Create(&destroyed);
    MockKMutex* m2 = sched.Create(&destroyed);
    MockKMutex* m_orphan = sched.Create(&destroyed);

    MockTask owner_task{101u, nullptr};
    MockTask waiter1_task{102u, nullptr};
    MockTask waiter2_task{103u, nullptr};

    // Owner acquires m1 recursively (depth 3), m2 once, and m_orphan once.
    EXPECT_EQ(sched.Acquire(&owner_task, m1), KMutexWaitResult::Acquired);
    EXPECT_EQ(sched.Acquire(&owner_task, m1), KMutexWaitResult::Acquired);
    EXPECT_EQ(sched.Acquire(&owner_task, m1), KMutexWaitResult::Acquired);
    EXPECT_EQ(m1->recursion.load(), 3u);
    EXPECT_EQ(sched.Acquire(&owner_task, m2), KMutexWaitResult::Acquired);
    EXPECT_EQ(sched.Acquire(&owner_task, m_orphan), KMutexWaitResult::Acquired);

    // Close the last external handle to m_orphan while owner still holds it.
    // Holder ref keeps it alive until abandonment drops refcount 1 -> 0.
    sched.Release(m_orphan);
    EXPECT_EQ(destroyed.load(), 0u);

    // Launch two sibling waiters that genuinely block on m1.
    std::atomic<bool> waiter1_started{false};
    std::atomic<KMutexWaitResult> w1_res{KMutexWaitResult::Failed};
    std::atomic<KMutexWaitResult> w2_res{KMutexWaitResult::Failed};

    std::thread waiter1(
        [&]()
        {
            waiter1_started.store(true, std::memory_order_release);
            const KMutexWaitResult r = sched.Acquire(&waiter1_task, m1);
            w1_res.store(r, std::memory_order_release);
            if (r == KMutexWaitResult::Acquired || r == KMutexWaitResult::Abandoned)
            {
                EXPECT_TRUE(sched.ReleaseMutex(&waiter1_task, m1));
            }
        });

    while (!waiter1_started.load(std::memory_order_acquire))
        std::this_thread::yield();
    // Give waiter1 a moment to park on m1's wait queue.
    std::this_thread::sleep_for(std::chrono::milliseconds(10));

    // Owner dies without releasing m1, m2, or m_orphan!
    const u32 abandoned = sched.AbandonOwnedByTask(&owner_task);
    EXPECT_EQ(abandoned, 3u);
    EXPECT_EQ(destroyed.load(), 1u); // m_orphan cleanly destroyed without UAF!

    waiter1.join();
    EXPECT_EQ(w1_res.load(), KMutexWaitResult::Abandoned);

    // Next waiter on m1 must observe clean Acquired (one-shot abandonment).
    w2_res.store(sched.Acquire(&waiter2_task, m1));
    EXPECT_EQ(w2_res.load(), KMutexWaitResult::Acquired);
    EXPECT_TRUE(sched.ReleaseMutex(&waiter2_task, m1));

    // m2 was also abandoned with no waiters; first subsequent acquirer gets Abandoned once.
    EXPECT_EQ(sched.Acquire(&waiter2_task, m2), KMutexWaitResult::Abandoned);
    EXPECT_TRUE(sched.ReleaseMutex(&waiter2_task, m2));
    EXPECT_EQ(sched.Acquire(&waiter2_task, m2), KMutexWaitResult::Acquired);
    EXPECT_TRUE(sched.ReleaseMutex(&waiter2_task, m2));

    sched.Release(m1);
    sched.Release(m2);
    EXPECT_EQ(destroyed.load(), 3u);
}

// =========================================================================
// 3. Per-OFD linux_fds[fd].offset Locking (mirrors kernel/proc/process.cpp)
// =========================================================================

struct MockOfd
{
    u32 refcount = 0;
    u64 offset = 0;
};

struct MockLinuxFd
{
    u8 state = 0;
    u16 ofd = 0;
    u64 offset = 0;
};

class MockOfdTable
{
  public:
    static constexpr u32 kFdCap = 16;
    static constexpr u32 kOfdCap = 32;

    std::mutex fd_lock;
    std::mutex ofd_lock;
    MockLinuxFd fds[kFdCap]{};
    MockOfd pool[kOfdCap]{};

    bool Open(u32 fd, u64 initial_offset)
    {
        std::lock_guard<std::mutex> fg(fd_lock);
        std::lock_guard<std::mutex> og(ofd_lock);
        for (u32 i = 0; i < kOfdCap; ++i)
        {
            if (pool[i].refcount == 0)
            {
                pool[i].refcount = 1;
                pool[i].offset = initial_offset;
                fds[fd].state = 2;
                fds[fd].ofd = static_cast<u16>(i + 1u);
                fds[fd].offset = initial_offset;
                return true;
            }
        }
        return false;
    }

    bool Dup(u32 oldfd, u32 newfd)
    {
        std::lock_guard<std::mutex> fg(fd_lock);
        if (fds[oldfd].state == 0 || fds[oldfd].ofd == 0)
            return false;
        {
            std::lock_guard<std::mutex> og(ofd_lock);
            ++pool[fds[oldfd].ofd - 1u].refcount;
        }
        fds[newfd] = fds[oldfd];
        return true;
    }

    u64 GetOffset(u32 fd)
    {
        std::lock_guard<std::mutex> fg(fd_lock);
        const auto& lf = fds[fd];
        if (lf.ofd == 0)
            return lf.offset;
        std::lock_guard<std::mutex> og(ofd_lock);
        return pool[lf.ofd - 1u].offset;
    }

    void SetOffset(u32 fd, u64 offset)
    {
        std::lock_guard<std::mutex> fg(fd_lock);
        auto& lf = fds[fd];
        if (lf.ofd == 0)
        {
            lf.offset = offset;
            return;
        }
        {
            std::lock_guard<std::mutex> og(ofd_lock);
            pool[lf.ofd - 1u].offset = offset;
        }
        lf.offset = offset;
    }

    bool AdvanceOffset(u32 fd, u64 delta, u64* prev_out, u64* cur_out)
    {
        std::lock_guard<std::mutex> fg(fd_lock);
        auto& lf = fds[fd];
        if (lf.state == 0)
            return false;
        u64 prev = 0;
        u64 updated = 0;
        if (lf.ofd == 0)
        {
            if (delta > (~u64(0)) - lf.offset)
                return false;
            prev = lf.offset;
            lf.offset += delta;
            updated = lf.offset;
        }
        else
        {
            std::lock_guard<std::mutex> og(ofd_lock);
            auto& desc = pool[lf.ofd - 1u];
            if (delta > (~u64(0)) - desc.offset)
                return false;
            prev = desc.offset;
            desc.offset += delta;
            updated = desc.offset;
            lf.offset = updated;
        }
        if (prev_out != nullptr)
            *prev_out = prev;
        if (cur_out != nullptr)
            *cur_out = updated;
        return true;
    }
};

void TestPerOfdOffsetLocking()
{
    MockOfdTable tbl{};
    EXPECT_TRUE(tbl.Open(3, 0));
    EXPECT_TRUE(tbl.Dup(3, 4));

    tbl.SetOffset(3, 100);
    EXPECT_EQ(tbl.GetOffset(4), 100ULL);
    tbl.SetOffset(4, 0);
    EXPECT_EQ(tbl.GetOffset(3), 0ULL);

    // Multi-threaded concurrent advances across dup'd fds 3 and 4.
    constexpr int kThreads = 4;
    constexpr int kIters = 2000;
    constexpr u64 kStep = 17ULL;
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
    {
        threads.emplace_back(
            [&, t]()
            {
                const u32 fd = (t % 2 == 0) ? 3u : 4u;
                for (int i = 0; i < kIters; ++i)
                {
                    u64 prev = 0;
                    u64 cur = 0;
                    EXPECT_TRUE(tbl.AdvanceOffset(fd, kStep, &prev, &cur));
                    EXPECT_EQ(cur, prev + kStep);
                }
            });
    }
    for (auto& th : threads)
        th.join();

    const u64 expected = static_cast<u64>(kThreads) * static_cast<u64>(kIters) * kStep;
    EXPECT_EQ(tbl.GetOffset(3), expected);
    EXPECT_EQ(tbl.GetOffset(4), expected);

    // Overflow must fail closed without mutating offset.
    u64 prev = 0;
    u64 cur = 0;
    EXPECT_FALSE(tbl.AdvanceOffset(3, ~u64(0), &prev, &cur));
    EXPECT_EQ(tbl.GetOffset(4), expected);
}

// =========================================================================
// 4. Cross-CPU Slab Magazine Drain (mirrors kernel/mm/slab.cpp)
// =========================================================================

class MockSlabCache
{
  public:
    static constexpr u32 kMaxCpus = 4;
    static constexpr u32 kMagCap = 16;
    static constexpr u32 kTotalObjs = 256;

    struct Magazine
    {
        std::mutex lock;
        u32 count = 0;
        u32 objs[kMagCap]{};
    };

    MockSlabCache()
    {
        for (u32 i = 0; i < kTotalObjs; ++i)
            global_free_.push_back(i + 1u);
    }

    u32 Alloc(u32 cpu)
    {
        {
            std::lock_guard<std::mutex> mg(mags_[cpu].lock);
            if (mags_[cpu].count > 0)
                return mags_[cpu].objs[--mags_[cpu].count];
        }
        u32 head = 0;
        std::vector<u32> refill;
        {
            std::lock_guard<std::mutex> sg(slow_lock_);
            if (global_free_.empty())
                return 0;
            head = global_free_.back();
            global_free_.pop_back();
            while (refill.size() < kMagCap / 2 && !global_free_.empty())
            {
                refill.push_back(global_free_.back());
                global_free_.pop_back();
            }
        }
        std::vector<u32> leftover;
        if (!refill.empty())
        {
            std::lock_guard<std::mutex> mg(mags_[cpu].lock);
            for (u32 obj : refill)
            {
                if (mags_[cpu].count < kMagCap)
                    mags_[cpu].objs[mags_[cpu].count++] = obj;
                else
                    leftover.push_back(obj);
            }
        }
        if (!leftover.empty())
        {
            std::lock_guard<std::mutex> sg(slow_lock_);
            for (u32 obj : leftover)
                global_free_.push_back(obj);
        }
        return head;
    }

    void Free(u32 cpu, u32 obj)
    {
        {
            std::lock_guard<std::mutex> mg(mags_[cpu].lock);
            if (mags_[cpu].count < kMagCap)
            {
                mags_[cpu].objs[mags_[cpu].count++] = obj;
                return;
            }
        }
        std::vector<u32> half;
        {
            std::lock_guard<std::mutex> mg(mags_[cpu].lock);
            while (half.size() < kMagCap / 2 && mags_[cpu].count > 0)
                half.push_back(mags_[cpu].objs[--mags_[cpu].count]);
        }
        std::lock_guard<std::mutex> sg(slow_lock_);
        global_free_.push_back(obj);
        for (u32 o : half)
            global_free_.push_back(o);
    }

    u64 DrainAllMagazines()
    {
        std::vector<u32> batch;
        for (u32 cpu = 0; cpu < kMaxCpus; ++cpu)
        {
            std::lock_guard<std::mutex> mg(mags_[cpu].lock);
            while (mags_[cpu].count > 0)
                batch.push_back(mags_[cpu].objs[--mags_[cpu].count]);
        }
        if (batch.empty())
            return 0;
        std::lock_guard<std::mutex> sg(slow_lock_);
        for (u32 o : batch)
            global_free_.push_back(o);
        return static_cast<u64>(batch.size());
    }

    u32 MagazineCount(u32 cpu)
    {
        std::lock_guard<std::mutex> mg(mags_[cpu].lock);
        return mags_[cpu].count;
    }

    std::size_t GlobalFreeCount()
    {
        std::lock_guard<std::mutex> sg(slow_lock_);
        return global_free_.size();
    }

  private:
    std::mutex slow_lock_;
    std::vector<u32> global_free_;
    Magazine mags_[kMaxCpus];
};

void TestCrossCpuSlabMagazineDrain()
{
    MockSlabCache cache{};

    // Populate every CPU's magazine with distinct freed objects, then drain all from CPU 0.
    std::vector<std::pair<u32, u32>> seeded;
    for (u32 cpu = 0; cpu < MockSlabCache::kMaxCpus; ++cpu)
    {
        for (u32 k = 0; k < 4; ++k)
        {
            const u32 id = cache.Alloc(cpu);
            EXPECT_NE(id, 0u);
            seeded.push_back({cpu, id});
        }
    }
    for (auto [cpu, id] : seeded)
        cache.Free(cpu, id);

    for (u32 cpu = 0; cpu < MockSlabCache::kMaxCpus; ++cpu)
        EXPECT_TRUE(cache.MagazineCount(cpu) > 0);

    const u64 drained = cache.DrainAllMagazines();
    EXPECT_TRUE(drained >= 16ULL);
    for (u32 cpu = 0; cpu < MockSlabCache::kMaxCpus; ++cpu)
        EXPECT_EQ(cache.MagazineCount(cpu), 0u);
    EXPECT_EQ(cache.GlobalFreeCount(), static_cast<std::size_t>(MockSlabCache::kTotalObjs));

    // Concurrent SMP stress: 4 CPU worker threads alloc/free while thread 5 drains all magazines.
    std::atomic<bool> stop{false};
    std::atomic<u64> total_drained{0};
    std::vector<std::thread> workers;
    for (u32 cpu = 0; cpu < MockSlabCache::kMaxCpus; ++cpu)
    {
        workers.emplace_back(
            [&, cpu]()
            {
                std::vector<u32> local;
                for (int i = 0; i < 1000; ++i)
                {
                    if (local.size() < 12)
                    {
                        const u32 obj = cache.Alloc(cpu);
                        if (obj != 0)
                            local.push_back(obj);
                    }
                    if (!local.empty() && ((i & 1) == 0))
                    {
                        cache.Free(cpu, local.back());
                        local.pop_back();
                    }
                }
                while (!local.empty())
                {
                    cache.Free(cpu, local.back());
                    local.pop_back();
                }
            });
    }
    std::thread reclaimer(
        [&]()
        {
            while (!stop.load(std::memory_order_acquire))
            {
                total_drained.fetch_add(cache.DrainAllMagazines(), std::memory_order_relaxed);
                std::this_thread::yield();
            }
        });
    for (auto& w : workers)
        w.join();
    stop.store(true, std::memory_order_release);
    reclaimer.join();

    (void)cache.DrainAllMagazines();
    for (u32 cpu = 0; cpu < MockSlabCache::kMaxCpus; ++cpu)
        EXPECT_EQ(cache.MagazineCount(cpu), 0u);
    EXPECT_EQ(cache.GlobalFreeCount(), static_cast<std::size_t>(MockSlabCache::kTotalObjs));
}

// =========================================================================
// 5. kheap Coalescing & Bin-Drain Hardening (mirrors kernel/mm/kheap.cpp)
// =========================================================================

class MockKHeap
{
  public:
    static constexpr u64 kAlign = 16ULL;
    static constexpr u64 kCanary = 16ULL;
    static constexpr u64 kMagicLive = 0xDEADBEEFCAFEBABEULL;
    static constexpr u64 kMagicFree = 0xFEEDFACE5A5A5A5AULL;
    static constexpr u32 kBinCount = 12;
    static constexpr u32 kBinDepth = 8;
    static constexpr u32 kInvalidBin = 0xFFFFFFFFu;

    struct alignas(16) ChunkHeader
    {
        u64 size;
        u64 magic;
        ChunkHeader* next;
        u64 caller_rip;
    };
    static constexpr u64 kMinChunk = sizeof(ChunkHeader) + kAlign + kCanary; // 64 B

    explicit MockKHeap(u64 pool_bytes) : storage_(static_cast<std::size_t>(pool_bytes), 0), pool_bytes_(pool_bytes)
    {
        freelist_ = reinterpret_cast<ChunkHeader*>(storage_.data());
        freelist_->size = pool_bytes_;
        freelist_->magic = kMagicFree;
        freelist_->next = nullptr;
        freelist_->caller_rip = 0;
    }

    void* Alloc(u64 bytes)
    {
        if (bytes == 0 || bytes >= pool_bytes_)
            return nullptr;
        const u64 payload = (bytes + kAlign - 1ULL) & ~(kAlign - 1ULL);
        const u64 needed = sizeof(ChunkHeader) + payload + kCanary;

        const u32 bin = BinIndex(needed);
        if (bin != kInvalidBin && bins_[bin] != nullptr)
        {
            ChunkHeader* hot = bins_[bin];
            bins_[bin] = hot->next;
            --bin_counts_[bin];
            hot->magic = kMagicLive;
            hot->next = nullptr;
            return reinterpret_cast<u8*>(hot) + sizeof(ChunkHeader);
        }

        for (u32 attempt = 0; attempt < 2; ++attempt)
        {
            ChunkHeader* prev = nullptr;
            ChunkHeader* cur = freelist_;
            while (cur != nullptr)
            {
                EXPECT_EQ(cur->magic, kMagicFree);
                if (cur->size >= needed)
                {
                    const u64 rem = cur->size - needed;
                    if (rem >= kMinChunk)
                    {
                        auto* split = reinterpret_cast<ChunkHeader*>(reinterpret_cast<u8*>(cur) + needed);
                        split->size = rem;
                        split->magic = kMagicFree;
                        split->next = cur->next;
                        split->caller_rip = 0;
                        cur->size = needed;
                        if (prev == nullptr)
                            freelist_ = split;
                        else
                            prev->next = split;
                    }
                    else
                    {
                        if (prev == nullptr)
                            freelist_ = cur->next;
                        else
                            prev->next = cur->next;
                    }
                    cur->magic = kMagicLive;
                    cur->next = nullptr;
                    return reinterpret_cast<u8*>(cur) + sizeof(ChunkHeader);
                }
                prev = cur;
                cur = cur->next;
            }
            if (attempt == 0 && DrainBins())
                continue;
            break;
        }
        return nullptr;
    }

    void Free(void* ptr)
    {
        if (ptr == nullptr)
            return;
        auto* chunk = reinterpret_cast<ChunkHeader*>(static_cast<u8*>(ptr) - sizeof(ChunkHeader));
        EXPECT_EQ(chunk->magic, kMagicLive);
        chunk->magic = kMagicFree;
        const u32 bin = BinIndex(chunk->size);
        if (bin != kInvalidBin && bin_counts_[bin] < kBinDepth)
        {
            chunk->next = bins_[bin];
            bins_[bin] = chunk;
            ++bin_counts_[bin];
            return;
        }
        InsertAndCoalesce(chunk);
    }

    bool DrainBins()
    {
        bool any = false;
        for (u32 b = 0; b < kBinCount; ++b)
        {
            ChunkHeader* h = bins_[b];
            if (h == nullptr)
                continue;
            any = true;
            bins_[b] = nullptr;
            bin_counts_[b] = 0;
            while (h != nullptr)
            {
                ChunkHeader* next = h->next;
                InsertAndCoalesce(h);
                h = next;
            }
        }
        return any;
    }

    u64 FreeChunkCount() const
    {
        u64 n = 0;
        for (const ChunkHeader* c = freelist_; c != nullptr; c = c->next)
            ++n;
        return n;
    }

    u64 LargestFreeRun() const
    {
        u64 best = 0;
        for (const ChunkHeader* c = freelist_; c != nullptr; c = c->next)
        {
            if (c->size > best)
                best = c->size;
        }
        return best;
    }

  private:
    static u32 BinIndex(u64 chunk_size)
    {
        if (chunk_size < kMinChunk)
            return kInvalidBin;
        const u64 idx = (chunk_size - kMinChunk) / kAlign;
        return (idx < kBinCount) ? static_cast<u32>(idx) : kInvalidBin;
    }

    static bool Adjacent(const ChunkHeader* a, const ChunkHeader* b)
    {
        return reinterpret_cast<const u8*>(a) + a->size == reinterpret_cast<const u8*>(b);
    }

    void InsertAndCoalesce(ChunkHeader* chunk)
    {
        chunk->next = nullptr;
        if (freelist_ == nullptr)
        {
            freelist_ = chunk;
            return;
        }
        ChunkHeader* prev = nullptr;
        if (chunk < freelist_)
        {
            chunk->next = freelist_;
            freelist_ = chunk;
        }
        else
        {
            ChunkHeader* cur = freelist_;
            while (cur->next != nullptr && cur->next < chunk)
                cur = cur->next;
            chunk->next = cur->next;
            cur->next = chunk;
            prev = cur;
        }

        if (chunk->next != nullptr && Adjacent(chunk, chunk->next))
        {
            ChunkHeader* absorbed = chunk->next;
            EXPECT_EQ(absorbed->magic, kMagicFree);
            chunk->size += absorbed->size;
            chunk->next = absorbed->next;
            absorbed->magic = 0;
            absorbed->size = 0;
            absorbed->next = nullptr;
        }
        if (prev != nullptr && Adjacent(prev, chunk))
        {
            EXPECT_EQ(prev->magic, kMagicFree);
            prev->size += chunk->size;
            prev->next = chunk->next;
            chunk->magic = 0;
            chunk->size = 0;
            chunk->next = nullptr;
        }
    }

    alignas(16) std::vector<u8> storage_;
    u64 pool_bytes_ = 0;
    ChunkHeader* freelist_ = nullptr;
    ChunkHeader* bins_[kBinCount]{};
    u32 bin_counts_[kBinCount]{};
};

void TestKHeapCoalescing()
{
    constexpr u64 kPoolBytes = 64ULL * 1024ULL;
    MockKHeap heap(kPoolBytes);

    // 1. Alternating fragmentation -> forward, backward, and 3-way coalescing back to 1 chunk.
    constexpr int kBlocks = 16;
    void* ptrs[kBlocks]{};
    for (int i = 0; i < kBlocks; ++i)
    {
        ptrs[i] = heap.Alloc(512ULL + static_cast<unsigned long long>(i) * 64ULL);
        EXPECT_NE(ptrs[i], nullptr);
    }
    for (int i = 0; i < kBlocks; i += 2)
        heap.Free(ptrs[i]);
    EXPECT_TRUE(heap.FreeChunkCount() >= 8ULL);

    // Check absorbed header magic invalidation on 3-way merge of ptrs[1].
    auto* hdr1 = reinterpret_cast<MockKHeap::ChunkHeader*>(static_cast<u8*>(ptrs[1]) - sizeof(MockKHeap::ChunkHeader));
    auto* hdr2 = reinterpret_cast<MockKHeap::ChunkHeader*>(static_cast<u8*>(ptrs[2]) - sizeof(MockKHeap::ChunkHeader));
    heap.Free(ptrs[1]);
    EXPECT_EQ(hdr1->magic, 0ULL);
    EXPECT_EQ(hdr2->magic, 0ULL);

    for (int i = 3; i < kBlocks; i += 2)
        heap.Free(ptrs[i]);
    EXPECT_EQ(heap.FreeChunkCount(), 1ULL);
    EXPECT_EQ(heap.LargestFreeRun(), kPoolBytes);

    // 2. No 48-byte runt split: leaving 48 bytes behind must fold into the allocation instead.
    void* near_full = heap.Alloc(kPoolBytes - sizeof(MockKHeap::ChunkHeader) - MockKHeap::kCanary - 48ULL);
    EXPECT_NE(near_full, nullptr);
    EXPECT_EQ(heap.FreeChunkCount(), 0ULL);
    heap.Free(near_full);
    EXPECT_EQ(heap.FreeChunkCount(), 1ULL);
    EXPECT_EQ(heap.LargestFreeRun(), kPoolBytes);

    // 3. Automatic bin drain on freelist miss: park small chunks in bins, then request whole pool.
    void* smalls[6]{};
    for (int i = 0; i < 6; ++i)
    {
        smalls[i] = heap.Alloc(64);
        EXPECT_NE(smalls[i], nullptr);
    }
    for (int i = 0; i < 6; ++i)
        heap.Free(smalls[i]); // all 6 go into g_bins, leaving freelist < kPoolBytes
    EXPECT_TRUE(heap.LargestFreeRun() < kPoolBytes);

    void* whole = heap.Alloc(kPoolBytes - sizeof(MockKHeap::ChunkHeader) - MockKHeap::kCanary);
    EXPECT_NE(whole, nullptr); // DrainBins() automatically coalesced them!
    heap.Free(whole);
    EXPECT_EQ(heap.FreeChunkCount(), 1ULL);
    EXPECT_EQ(heap.LargestFreeRun(), kPoolBytes);
}

} // namespace

int main()
{
    TestVmapFreeListReclamation();
    TestVmapLeasePinnedNoRecycle();
    TestAbandonedKMutex();
    TestPerOfdOffsetLocking();
    TestCrossCpuSlabMagazineDrain();
    TestKHeapCoalescing();
    return ::duetos_host_test::finish_main("test_vmap_mutex_ofd_wave11");
}
