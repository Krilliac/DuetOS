// brk(2) downwards gives the pages back, and the heap can grow again with
// zero-filled memory. Real syscall_mm.cpp on the model of linux_mm_rig.h.

#include "host_test_helper.h"
#include "linux_mm_rig.h"

using namespace linux_mm_rig;

namespace
{
constexpr u64 kBase = 0x10000000;
constexpr u64 kMiB = 1024 * 1024;

void TestShrinkThenGrow()
{
    Reset();
    EXPECT_EQ(li::DoBrk(kBase + kMiB), static_cast<i64>(kBase + kMiB));
    EXPECT_EQ(OwnedPages(), u64{256});
    EXPECT_EQ(li::DoBrk(kBase), static_cast<i64>(kBase));
    EXPECT_EQ(OwnedPages(), u64{0});
    EXPECT_EQ(g_charged_bytes, i64{0});
    EXPECT_EQ(li::DoBrk(kBase + kMiB), static_cast<i64>(kBase + kMiB));
    EXPECT_EQ(OwnedPages(), u64{256});
    EXPECT_EQ(g_charged_bytes, static_cast<i64>(kMiB));
}

void TestTailOfTheLastPageIsZeroed()
{
    Reset();
    EXPECT_EQ(li::DoBrk(kBase + 2 * 4096), static_cast<i64>(kBase + 2 * 4096));
    g_pages.at(kBase).data->fill('A');
    g_pages.at(kBase + 4096).data->fill('A');
    EXPECT_EQ(li::DoBrk(kBase + 100), static_cast<i64>(kBase + 100));
    EXPECT_EQ(OwnedPages(), u64{1});
    EXPECT_EQ(li::DoBrk(kBase + 2 * 4096), static_cast<i64>(kBase + 2 * 4096));
    const auto& first = *g_pages.at(kBase).data;
    EXPECT_EQ(first[99], u8{'A'});
    EXPECT_EQ(first[100], u8{0});
    EXPECT_EQ(first[4095], u8{0});
    EXPECT_EQ((*g_pages.at(kBase + 4096).data)[0], u8{0});
}

void TestSealedHeapDoesNotShrink()
{
    Reset();
    EXPECT_EQ(li::DoBrk(kBase + 4 * 4096), static_cast<i64>(kBase + 4 * 4096));
    g_pages.at(kBase + 4096).data->fill('A');
    g_seal_lo = kBase + 4096;
    g_seal_hi = kBase + 2 * 4096;
    EXPECT_EQ(li::DoBrk(kBase), static_cast<i64>(kBase + 4 * 4096));
    EXPECT_EQ(OwnedPages(), u64{4});
    // Not even the tail of a kept page.
    EXPECT_EQ(li::DoBrk(kBase + 4096 + 100), static_cast<i64>(kBase + 4 * 4096));
    EXPECT_EQ((*g_pages.at(kBase + 4096).data)[200], u8{'A'});
    // Above the seal it still shrinks.
    EXPECT_EQ(li::DoBrk(kBase + 2 * 4096), static_cast<i64>(kBase + 2 * 4096));
    EXPECT_EQ(OwnedPages(), u64{2});
}
} // namespace

int main()
{
    TestShrinkThenGrow();
    TestTailOfTheLastPageIsZeroed();
    TestSealedHeapDoesNotShrink();
    return ::duetos_host_test::finish_main("linux_brk_shrink");
}
