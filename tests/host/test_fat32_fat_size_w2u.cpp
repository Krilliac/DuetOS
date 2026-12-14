// w2u: Fat32Format's FAT size must follow Microsoft fatgen103 for FAT32,
// including the "TmpVal2 = TmpVal2 / 2" step. Before the fix the halving was
// missing, so a 64 MiB ESP got a 508-sector FAT where its 129008 clusters need
// 1008 sectors, and mtools rejected the volume ("Too few sectors in FAT").
//
// Worked example, ESP of 131072 sectors, 1 sector per cluster, 32 reserved,
// 2 FATs:
//   TmpVal1 = 131072 - (32 + 0)         = 131040
//   TmpVal2 = (256 * 1) + 2             = 258
//   TmpVal2 = 258 / 2                   = 129          (FAT32 only)
//   FATSz   = (131040 + 128) / 129      = 1016
// Data clusters = (131072 - 32 - 2 * 1016) / 1 = 129008; they need
// (129008 + 2) * 4 / 512 = 1007.9 -> 1008 sectors, which 1016 covers. Without
// the halving: (131040 + 257) / 258 = 508 < 1008. mformat (mtools 4.0) lays
// the same volume out with a 1009-sector FAT, i.e. inside [needed, fatgen].

#include "host_test_helper.h"

#include "fs/fat32_geometry.h"

#include <fstream>
#include <iterator>
#include <string>

namespace
{

using namespace duetos;
using duetos::fs::fat32::ComputeFat32SizeSectors;

constexpr u32 kReserved = 32;
constexpr u32 kFats = 2;

struct Case
{
    u64 sectors;
    u32 spc;
    u32 fat_size; // fatgen103 by hand
};

// Disk sizes the installer produces (64 MiB ESP, 256 MiB / 512 MiB / 1 GiB /
// 4 GiB / 16 GiB system partitions) with PickSectorsPerCluster's choices.
constexpr Case kCases[] = {
    {131072, 1, 1016},  {66600, 1, 517},    {524288, 1, 4064},     {1048576, 8, 1023},
    {2097152, 8, 2046}, {8388608, 8, 8184}, {33554432, 16, 16376},
};

void TestKnownGood()
{
    for (const Case& c : kCases)
        EXPECT_EQ(ComputeFat32SizeSectors(c.sectors, kReserved, c.spc, kFats), c.fat_size);
}

void TestFatCoversItsClusters()
{
    for (const Case& c : kCases)
    {
        const u32 fat = ComputeFat32SizeSectors(c.sectors, kReserved, c.spc, kFats);
        const u64 clusters = (c.sectors - kReserved - u64(kFats) * fat) / c.spc;
        const u64 needed_sectors = ((clusters + 2) * 4 + 511) / 512;
        EXPECT_TRUE(fat >= needed_sectors);                            // the invariant mtools enforces
        EXPECT_TRUE(fat - needed_sectors <= needed_sectors / 100 + 8); // fatgen103 over-allocates under 1%
    }
    // The pre-fix formula (no halving) fails that invariant on the ESP.
    const u64 old_fat = (131072 - 32 + 257) / 258;
    EXPECT_EQ(old_fat, 508u);
    EXPECT_TRUE(old_fat < ((129008ull + 2) * 4 + 511) / 512);
}

void TestInvalidInput()
{
    EXPECT_EQ(ComputeFat32SizeSectors(131072, kReserved, 0, kFats), 0u);
    EXPECT_EQ(ComputeFat32SizeSectors(131072, kReserved, 1, 0), 0u);
    EXPECT_EQ(ComputeFat32SizeSectors(32, kReserved, 1, kFats), 0u);
    EXPECT_EQ(ComputeFat32SizeSectors(10, kReserved, 1, kFats), 0u);
}

// The formatter must keep delegating to the shared helper (no private copy of
// the formula to drift again) and must not carry the pre-fix expression.
void TestFormatterUsesHelper()
{
    std::ifstream in(std::string(DUETOS_KERNEL_DIR) + "/fs/fat32_format.cpp", std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    EXPECT_TRUE(!text.empty());
    EXPECT_TRUE(text.find("ComputeFat32SizeSectors(") != std::string::npos);
    EXPECT_TRUE(text.find("tmp_val_2") == std::string::npos);
}

} // namespace

int main()
{
    TestKnownGood();
    TestFatCoversItsClusters();
    TestInvalidInput();
    TestFormatterUsesHelper();
    return ::duetos_host_test::finish_main("fat32_fat_size_w2u");
}
