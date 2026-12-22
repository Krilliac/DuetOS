// MAP_SHARED means shared: anonymous shared pages stay shared across fork, and
// madvise() never clears an object other mappings still use. Real
// syscall_mm.cpp on the model address space of linux_mm_rig.h.

#include "host_test_helper.h"
#include "linux_mm_rig.h"

using namespace linux_mm_rig;

namespace
{
constexpr u64 kBase = 0x40000000;
constexpr u64 kDontneed = 4;
constexpr u64 kFree = 8;
constexpr u64 kRemove = 9;

u8 At(u64 va)
{
    return (*g_pages.at(va & ~u64{4095}).data)[va & 4095];
}

void TestSharedAnonymousSurvivesFork()
{
    Reset();
    const i64 shared = MmapAnon(2 * 4096, kSharedAnon);
    const i64 priv = MmapAnon(4096, kPrivateAnon);
    EXPECT_TRUE(shared > 0 && priv > 0);
    if (shared <= 0 || priv <= 0)
        return;
    const u64 shared_pte = g_pages.at(static_cast<u64>(shared) + 4096).pte;
    const u64 private_pte = g_pages.at(static_cast<u64>(priv)).pte;
    EXPECT_TRUE((shared_pte & mm::kPageUserShared) != 0);
    EXPECT_TRUE((private_pte & mm::kPageUserShared) == 0);
    EXPECT_TRUE(mm::CowClassifyForFork(shared_pte, false) == mm::CowForkKind::ShareShared);
    EXPECT_TRUE(mm::CowClassifyForFork(private_pte, false) == mm::CowForkKind::ShareCow);
}

// One borrowed page (a memfd or System V mapping), one owned private page and
// one anonymous MAP_SHARED page, all full of 'A'.
void Setup()
{
    Reset();
    AddPage(kBase, NewData('A'), true);
    AddPage(kBase + 4096, NewData('A'), false);
    AddPage(kBase + 2 * 4096, NewData('A'), false, kUserRw | mm::kPageUserShared);
    AddPage(kBase + 4 * 4096, NewData('A'), true);
    AddPage(kBase + 5 * 4096, NewData('A'), false);
}

void TestDontneedKeepsSharedObjects()
{
    Setup();
    EXPECT_EQ(li::DoMadvise(kBase, 6 * 4096, kDontneed), i64{0});
    EXPECT_EQ(At(kBase), u8{'A'});
    EXPECT_EQ(At(kBase + 4096), u8{0});
    EXPECT_EQ(At(kBase + 4096 + 4095), u8{0});
    EXPECT_EQ(At(kBase + 2 * 4096), u8{'A'});
    EXPECT_EQ(At(kBase + 4 * 4096), u8{'A'});
    EXPECT_EQ(At(kBase + 5 * 4096), u8{0});
}

void TestFreeRefusesSharedObjects()
{
    Setup();
    EXPECT_EQ(li::DoMadvise(kBase, 5 * 4096, kFree), i64{-22});
    EXPECT_EQ(At(kBase + 4096), u8{'A'}); // refused before any page is touched
    EXPECT_EQ(li::DoMadvise(kBase + 4 * 4096, 4096, kFree), i64{-22});
    EXPECT_EQ(li::DoMadvise(kBase + 4096, 4096, kFree), i64{0});
    EXPECT_EQ(At(kBase + 4096), u8{0});
}

void TestRemoveClearsTheObject()
{
    Setup();
    EXPECT_EQ(li::DoMadvise(kBase, 4096, kRemove), i64{0});
    EXPECT_EQ(At(kBase), u8{0});
    EXPECT_EQ(li::DoMadvise(kBase + 2 * 4096, 4096, kRemove), i64{0});
    EXPECT_EQ(At(kBase + 2 * 4096), u8{0});
    // Only a writable shared mapping may punch a hole.
    EXPECT_EQ(li::DoMadvise(kBase + 4096, 4096, kRemove), i64{-22});
    EXPECT_EQ(At(kBase + 4096), u8{'A'});
    g_pages.at(kBase + 4 * 4096).pte = kUserRw & ~mm::kPageWritable;
    EXPECT_EQ(li::DoMadvise(kBase + 4 * 4096, 4096, kRemove), i64{-13});
    EXPECT_EQ(At(kBase + 4 * 4096), u8{'A'});
}

void TestLargeDontneed()
{
    Reset();
    constexpr u64 kPages = 100 * 256; // 100 MiB
    const auto data = NewData('A');
    for (u64 i = 0; i < kPages; ++i)
        AddPage(kBase + i * 4096, i == kPages - 1 ? NewData('A') : data, false);
    EXPECT_EQ(li::DoMadvise(kBase, kPages * 4096, kDontneed), i64{0});
    EXPECT_EQ(At(kBase + (kPages - 1) * 4096), u8{0});
}

// One shared page among many private ones must not make every private page cost
// a scan of the ledger.
void TestLargeDontneedWithOneSharedPage()
{
    Reset();
    constexpr u64 kPages = 100 * 256; // 100 MiB
    const auto data = NewData('A');
    for (u64 i = 0; i < kPages; ++i)
        AddPage(kBase + i * 4096, data, false);
    AddPage(kBase + kPages * 4096, NewData('S'), false, kUserRw | mm::kPageUserShared);
    AddPage(kBase + (kPages + 1) * 4096, NewData('B'), true);
    Bounded("madvise over 100 MiB and two shared pages",
            [] { EXPECT_EQ(li::DoMadvise(kBase, (kPages + 2) * 4096, kDontneed), i64{0}); });
    EXPECT_EQ(At(kBase), u8{0});
    EXPECT_EQ(At(kBase + kPages * 4096), u8{'S'});
    EXPECT_EQ(At(kBase + (kPages + 1) * 4096), u8{'B'});
}

// Moving the pages by copying them would cut them off from the other sharers.
void TestMovingRemapRefusesSharedPages()
{
    Setup();
    EXPECT_EQ(li::DoMremap(kBase + 2 * 4096, 4096, 2 * 4096, 1, 0), i64{-22});
    EXPECT_EQ(li::DoMremap(kBase, 4096, 2 * 4096, 1, 0), i64{-22});
    EXPECT_EQ(At(kBase + 2 * 4096), u8{'A'});
}
} // namespace

int main()
{
    TestSharedAnonymousSurvivesFork();
    TestDontneedKeepsSharedObjects();
    TestFreeRefusesSharedObjects();
    TestRemoveClearsTheObject();
    TestLargeDontneed();
    TestLargeDontneedWithOneSharedPage();
    TestMovingRemapRefusesSharedPages();
    return ::duetos_host_test::finish_main("linux_shared_pages");
}
