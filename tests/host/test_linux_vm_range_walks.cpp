// The Linux memory calls must cost what is mapped, not what is asked for:
// huge sparse ranges finish at once, and munmap has no size limit. Runs the
// real syscall_mm.cpp, plus the real sparse page-table walk.

#include "host_test_helper.h"
#include "linux_mm_rig.h"

#if __has_include("mm/sparse_pte_walk.h")
#include "mm/sparse_pte_walk.h"
#define HAVE_SPARSE_WALK 1
#endif

using namespace linux_mm_rig;

namespace
{
constexpr u64 kMiB = 1024 * 1024;

void TestMunmapHasNoSizeLimit()
{
    Reset();
    constexpr u64 kBase = 0x40000000;
    constexpr u64 kPages = 100 * kMiB / 4096;
    for (u64 i = 0; i < kPages; ++i)
        AddPage(kBase + i * 4096, nullptr, false);
    // Nor does each page cost a scan of the ledger.
    Bounded("munmap 100 MiB", [] { EXPECT_EQ(li::DoMunmap(kBase, 100 * kMiB), i64{0}); });
    EXPECT_EQ(g_pages.size(), size_t{0});
    EXPECT_EQ(g_charged_bytes, -static_cast<i64>(100 * kMiB));
}

void TestMunmapSkipsHoles()
{
    Reset();
    AddPage(0x40000000, nullptr, false);
    AddPage(0x500000000000, nullptr, false);
    Bounded("munmap across a 80 TiB hole",
            [] { EXPECT_EQ(li::DoMunmap(0x40000000, 0x500000001000 - 0x40000000), i64{0}); });
    EXPECT_EQ(g_pages.size(), size_t{0});
    EXPECT_TRUE(g_steps < 1000);
}

void TestHugeMmapFailsAtOnce()
{
    Reset();
    g_proc.linux_mmap_cursor = 0x10000000000;
    Bounded("mmap 8 TiB", [] { EXPECT_EQ(MmapAnon(u64{1} << 43, kPrivateAnon), i64{-12}); });
    EXPECT_TRUE(g_steps < 1000);
    EXPECT_EQ(g_allocated, u64{0});
    EXPECT_EQ(g_charged_bytes, i64{0});
    EXPECT_EQ(g_proc.linux_mmap_cursor, u64{0x10000000000});

    // Over the budget by one page: refused before a frame is taken.
    Reset();
    Bounded("mmap over budget", [] { EXPECT_EQ(MmapAnon((kFrameBudget + 1) * 4096, kPrivateAnon), i64{-12}); });
    EXPECT_EQ(g_allocated, u64{0});

    // MAP_FIXED over existing pages may reuse their share of the budget.
    Reset();
    const i64 first = MmapAnon(4 * 4096, kPrivateAnon);
    EXPECT_TRUE(first > 0);
    EXPECT_EQ(li::DoMmap(static_cast<u64>(first), 4 * 4096, kProtRw, kPrivateAnon | 0x10, ~u64{0}, 0), first);
    EXPECT_EQ(OwnedPages(), u64{4});
    EXPECT_EQ(g_charged_bytes, i64{4 * 4096});

    // The same for the resident pages of a file mapping it replaces, as a
    // dynamic loader does for .bss: clearing the target frees their share
    // (subsystems-1). Eight resident pages, two pages of budget left.
    Reset();
    constexpr u64 kFile = 0x50000000;
    constexpr u64 kElsewhere = 0x60000000;
    g_file_vmas.push_back({kFile, kFile + 8 * 4096});
    for (u64 i = 0; i < 8; ++i)
        AddPage(kFile + i * 4096, nullptr, false);
    for (u64 i = 0; i < kFrameBudget - 8 - 2; ++i)
        AddPage(kElsewhere + i * 4096, nullptr, false);
    // Eleven pages are one more than clearing can make room for: refused, and
    // the file mapping keeps its pages.
    EXPECT_EQ(li::DoMmap(kFile, 11 * 4096, kProtRw, kPrivateAnon | 0x10, ~u64{0}, 0), i64{-12});
    EXPECT_EQ(OwnedPages(), kFrameBudget - 2);
    EXPECT_TRUE(g_pages.count(kFile) == 1 && InFileVma(kFile));
    // Ten fit exactly: the eight freed and the two that were left.
    EXPECT_EQ(li::DoMmap(kFile, 10 * 4096, kProtRw, kPrivateAnon | 0x10, ~u64{0}, 0), static_cast<i64>(kFile));
    EXPECT_EQ(OwnedPages(), kFrameBudget);
    EXPECT_FALSE(InFileVma(kFile));
    // File pages were never charged to the cgroup: all ten new pages are.
    EXPECT_EQ(g_charged_bytes, i64{10 * 4096});
}

void TestCursorSkipsWhatIsMapped()
{
    Reset();
    const u64 cursor = g_proc.linux_mmap_cursor;
    // 600 single pages with one-page gaps: no gap fits two pages.
    for (u64 i = 0; i < 600; ++i)
        AddPage(cursor + i * 2 * 4096, nullptr, false);
    EXPECT_EQ(li::AdvanceMmapCursorPastOccupied(&g_proc, 2 * 4096), cursor + 599 * 2 * 4096 + 4096);
    // Borrowed pages count as occupied too.
    Reset();
    AddPage(cursor, nullptr, true);
    EXPECT_EQ(li::AdvanceMmapCursorPastOccupied(&g_proc, 4096), cursor + 4096);
    // A free start is kept, however large the range is.
    Reset();
    g_proc.linux_mmap_cursor = 0x10000000000;
    Bounded("cursor over 8 TiB",
            [] { EXPECT_EQ(li::AdvanceMmapCursorPastOccupied(&g_proc, u64{1} << 43), u64{0x10000000000}); });
    EXPECT_TRUE(g_steps < 1000);
    Bounded("present check over 8 TiB",
            [] { EXPECT_TRUE(!li::RangeHasAnyPresentPte(g_as, 0x10000000000, u64{1} << 43)); });
}

void TestMremapShrinkIsBounded()
{
    Reset();
    constexpr u64 kBase = 0x40000000;
    for (u64 i = 0; i < 4; ++i)
        AddPage(kBase + i * 4096, nullptr, false);
    Bounded("mremap shrink from 64 TiB",
            [] { EXPECT_EQ(li::DoMremap(kBase, u64{1} << 46, 4096, 0, 0), static_cast<i64>(kBase)); });
    EXPECT_EQ(g_pages.size(), size_t{1});
    EXPECT_EQ(g_charged_bytes, i64{-3 * 4096});
    EXPECT_TRUE(g_steps < 1000);
}

void TestMprotectIsLinear()
{
    Reset();
    constexpr u64 kBase = 0x40000000;
    constexpr u64 kPages = 100 * kMiB / 4096;
    for (u64 i = 0; i < kPages; ++i)
        AddPage(kBase + i * 4096, nullptr, false);
    Bounded("mprotect 100 MiB", [] { EXPECT_EQ(li::DoMprotect(kBase, 100 * kMiB, 1), i64{0}); });
    u64 still_writable = 0;
    for (const auto& [va, page] : g_pages)
        still_writable += (page.pte & mm::kPageWritable) != 0 ? 1 : 0;
    EXPECT_EQ(still_writable, u64{0});

    // A file mapping nobody touched yet, last in a long list of mappings.
    Reset();
    for (u64 i = 0; i < 4000; ++i)
        g_file_vmas.push_back({0x10000000 + i * 8192, 0x10000000 + i * 8192 + 4096});
    g_file_vmas.push_back({kBase, kBase + 100 * kMiB});
    Bounded("mprotect 100 MiB of an untouched file mapping",
            [] { EXPECT_EQ(li::DoMprotect(kBase, 100 * kMiB, 1), i64{0}); });
    // Neighbouring mappings cover a range together; a hole behind them is found.
    g_file_vmas.push_back({kBase + 100 * kMiB, kBase + 101 * kMiB});
    Bounded("mprotect across two file mappings", [] { EXPECT_EQ(li::DoMprotect(kBase, 101 * kMiB, 1), i64{0}); });
    Bounded("mprotect into a hole", [] { EXPECT_EQ(li::DoMprotect(kBase, 101 * kMiB + 4096, 1), i64{-12}); });
}

#if defined(HAVE_SPARSE_WALK)
// Real walk over simulated page tables.
void TestSparseWalk()
{
    std::map<u64, std::array<u64, 512>> tables;
    u64 next = 0x1000;
    const auto fresh = [&]
    {
        next += 0x1000;
        tables[next].fill(0);
        return next;
    };
    const u64 root = fresh();
    const auto map = [&](u64 va)
    {
        u64 table = root;
        for (u32 shift : {39u, 30u, 21u})
        {
            u64& entry = tables[table][(va >> shift) & 511];
            if (entry == 0)
            {
                const u64 child = fresh();
                tables[table][(va >> shift) & 511] = child | 7;
                table = child;
            }
            else
                table = entry & ~u64{4095};
        }
        tables[table][(va >> 12) & 511] = 0xABC007;
    };
    const auto table_of = [&](u64 phys) -> const u64* { return tables.at(phys).data(); };
    const auto find = [&](u64 va, u64 hi, u64* rounds)
    {
        u64 at = va;
        *rounds = 0;
        while (at < hi)
        {
            ++*rounds;
            const mm::SparseWalkStep step = mm::NextPresentLeaf(tables.at(root).data(), at, hi, 512, table_of);
            if (step.found)
                return step.va;
            EXPECT_TRUE(step.va > at);
            if (step.va <= at)
                break;
            at = step.va;
        }
        return ~u64{0};
    };
    constexpr u64 kTop = 0x7FFFFFFFF000;
    u64 rounds = 0;
    EXPECT_EQ(find(0, kTop, &rounds), ~u64{0});
    EXPECT_TRUE(rounds <= 2);
    map(0x40000000);
    map(0x401FF000);
    map(0x5555555FF000);
    EXPECT_EQ(find(0, kTop, &rounds), u64{0x40000000});
    EXPECT_EQ(find(0x40000000, 0x40001000, &rounds), u64{0x40000000});
    EXPECT_EQ(find(0x40001000, kTop, &rounds), u64{0x401FF000});
    EXPECT_EQ(find(0x40001000, 0x401FF000, &rounds), ~u64{0});
    EXPECT_EQ(find(0x40200000, kTop, &rounds), u64{0x5555555FF000});
    EXPECT_TRUE(rounds <= 8);
    EXPECT_EQ(find(0x555555600000, kTop, &rounds), ~u64{0});
}
#endif
} // namespace

int main()
{
    TestMunmapHasNoSizeLimit();
    TestMunmapSkipsHoles();
    TestHugeMmapFailsAtOnce();
    TestCursorSkipsWhatIsMapped();
    TestMremapShrinkIsBounded();
    TestMprotectIsLinear();
#if defined(HAVE_SPARSE_WALK)
    TestSparseWalk();
#else
    constexpr bool kHaveSparseWalk = false;
    EXPECT_TRUE(kHaveSparseWalk);
#endif
    return ::duetos_host_test::finish_main("linux_vm_range_walks");
}
