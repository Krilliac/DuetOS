// Hosted test for the shared MMIO arena table (kernel/mm/mmio_map_cache.h)
// behind mm::MapMmioShared (lane L18, msix-table-remap-per-route): lookup
// matches only a range wholly inside a recorded window (no u64 overflow),
// insert refuses empty entries and a full table, and the UnmapMmio guard
// sees any VA overlap with a recorded window.

#include "host_test_helper.h"

#include "mm/mmio_map_cache.h"

using duetos::u32;
using duetos::u64;
using duetos::uptr;
using namespace duetos::mm;

namespace
{

void TestLookup()
{
    static MmioMapCache c{};
    constexpr uptr kVa = 0xFFFFFFFFC0001000ULL;
    EXPECT_EQ(MmioMapCacheLookup(c, 0xFEBF0000ULL, 0x100), 0u);
    EXPECT_TRUE(MmioMapCacheInsert(c, 0xFEBF0000ULL, 0x2000, kVa));
    EXPECT_EQ(MmioMapCacheLookup(c, 0xFEBF0000ULL, 0x100), kVa);
    EXPECT_EQ(MmioMapCacheLookup(c, 0xFEBF1800ULL, 0x800), kVa + 0x1800);
    EXPECT_EQ(MmioMapCacheLookup(c, 0xFEBF1800ULL, 0x801), 0u); // overruns by one byte
    EXPECT_EQ(MmioMapCacheLookup(c, 0xFEBEF000ULL, 0x10), 0u);  // below the window
    EXPECT_EQ(MmioMapCacheLookup(c, 0xFEBF2000ULL, 0x10), 0u);  // starts at window end
    EXPECT_EQ(MmioMapCacheLookup(c, 0xFEBF0000ULL, 0), 0u);
    EXPECT_EQ(MmioMapCacheLookup(c, 0xFEBF0010ULL, ~0ULL), 0u); // overflow guard
}

void TestInsertRefusals()
{
    static MmioMapCache c{};
    constexpr uptr kVa = 0xFFFFFFFFC0001000ULL;
    EXPECT_FALSE(MmioMapCacheInsert(c, 0x1000, 0, kVa));
    EXPECT_FALSE(MmioMapCacheInsert(c, 0x1000, 0x1000, 0));
    while (c.count < kMmioMapCacheSlots)
    {
        const u32 n = c.count;
        EXPECT_TRUE(MmioMapCacheInsert(c, 0x100000ULL + u64(n) * 0x1000, 0x1000, kVa + 0x10000 + u64(n) * 0x1000));
    }
    EXPECT_FALSE(MmioMapCacheInsert(c, 0xF0000000ULL, 0x1000, kVa));
    EXPECT_EQ(MmioMapCacheLookup(c, 0xF0000000ULL, 0x10), 0u);
    EXPECT_EQ(c.count, kMmioMapCacheSlots);
}

void TestVirtOverlap()
{
    static MmioMapCache c{};
    constexpr uptr kVa = 0xFFFFFFFFC0004000ULL;
    EXPECT_FALSE(MmioMapCacheOverlapsVirt(c, kVa, 0x1000));
    EXPECT_TRUE(MmioMapCacheInsert(c, 0xFEB00000ULL, 0x2000, kVa));
    EXPECT_TRUE(MmioMapCacheOverlapsVirt(c, kVa, 0x1000));
    EXPECT_TRUE(MmioMapCacheOverlapsVirt(c, kVa + 0x1FFF, 1));
    EXPECT_TRUE(MmioMapCacheOverlapsVirt(c, kVa - 0x1000, 0x1001));  // tail touches the window
    EXPECT_FALSE(MmioMapCacheOverlapsVirt(c, kVa - 0x1000, 0x1000)); // ends right before it
    EXPECT_FALSE(MmioMapCacheOverlapsVirt(c, kVa + 0x2000, 0x1000)); // starts right after it
    EXPECT_FALSE(MmioMapCacheOverlapsVirt(c, kVa, 0));
    EXPECT_TRUE(MmioMapCacheOverlapsVirt(c, kVa + 0x1000, ~0ULL)); // clamps, no wrap
}

} // namespace

int main()
{
    TestLookup();
    TestInsertRefusals();
    TestVirtOverlap();
    return ::duetos_host_test::finish_main("test_mmio_map_cache");
}
