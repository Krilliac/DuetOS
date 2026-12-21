// MapAndAppend asks DllLoadAtFreeBase for a VA before DllLoad runs. Supply
// parsed image metadata, deterministic ASLR rolls, and a mapper that records
// its input.
#include "host_test_helper.h"
#include "loader/pe_loader.h"
#include "loader/sxs_dll.h"
#include "mm/address_space.h"

#include <initializer_list>

namespace
{
using namespace duetos;
struct Extent
{
    u64 base, size;
};
struct Candidate
{
    Extent extent;
    bool dynamic, pe32;
};
Candidate incoming;
u64 roll;
unsigned maps;
Extent mapped{}; // what the address space reports beside the set
} // namespace

namespace duetos::core
{
bool PeIsDynamicBase(const u8*, u64)
{
    return incoming.dynamic;
}
u64 PeImageSizeOf(const u8*, u64)
{
    return incoming.extent.size;
}
u64 PePreferredBaseOf(const u8*, u64)
{
    return incoming.extent.base;
}
bool PeIsPe32(const u8*, u64)
{
    return incoming.pe32;
}
u64 RandomU64()
{
    return roll;
}

DllLoadResult DllLoad(const u8* bytes, u64 len, mm::AddressSpace*, u64 delta)
{
    ++maps;
    DllLoadResult result{};
    result.status = DllLoadStatus::Ok;
    result.image.file = bytes;
    result.image.file_len = len;
    result.image.base_va = incoming.extent.base + delta;
    result.image.size = incoming.extent.size;
    return result;
}
const char* DllLoadStatusName(DllLoadStatus)
{
    return "";
}
bool PeResolveImportsForLoadedImage(const u8*, u64, mm::AddressSpace*, u64, const DllImage*, u64)
{
    return true;
}
} // namespace duetos::core

namespace duetos::mm
{
u64 AddressSpaceUserOccupantEnd(AddressSpace*, u64 lo, u64 hi)
{
    return mapped.size != 0 && mapped.base < hi && lo < mapped.base + mapped.size ? mapped.base + mapped.size : 0;
}
} // namespace duetos::mm

namespace duetos::loader
{
namespace
{
struct SerialLineGuard
{
    ~SerialLineGuard() {}
};
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
#include "sxs_map_and_append.inc"

void Check(Candidate candidate, std::initializer_list<Extent> occupied, u64 expected, u64 random_roll = 0)
{
    incoming = candidate;
    roll = random_roll;
    maps = 0;
    core::DllImage images[8]{};
    u64 count = 0;
    for (auto extent : occupied)
    {
        images[count].base_va = extent.base;
        images[count++].size = extent.size;
    }
    const u8 file[] = {0};
    EXPECT_EQ(MapAndAppend("test.dll", file, sizeof(file), nullptr, {images, &count, 8}), expected);
    EXPECT_EQ(maps, expected == 0 ? 0u : 1u);
    EXPECT_EQ(count, occupied.size() + (expected == 0 ? 0u : 1u));
    if (expected != 0)
        EXPECT_EQ(images[occupied.size()].base_va, expected);
}
} // namespace
} // namespace duetos::loader

int main()
{
    using duetos::loader::Check;
    namespace core = duetos::core;
    using duetos::u64;
    using duetos::u8;
    constexpr auto preferred = 0x10000000ull;
    const std::initializer_list<Extent> os = {{0x10200000, 0x1f0100}, {preferred, 0x200000}};
    Check({{preferred, 0x20000}, true, false}, os, 0x10400000);
    Check({{preferred, 0x20000}, false, false}, os, 0);
    Check({{0x10400000, 0x20000}, false, false}, os, 0x10400000);
    Check({{preferred, 0x20000}, true, false}, os, 0x10500000, 0x50);

    // Half-open intervals: touching the band's lower edge is legal,
    // crossing it is not. Recheck occupied images after skipping the band.
    Check({{0x4fff0000, 0x10000}, false, true}, {}, 0x4fff0000);
    Check({{0x4fff0000, 0x20000}, true, true}, {}, 0x80000000);
    Check({{0x60000000, 0x20000}, true, true}, {{0x80000000, 0x11000}}, 0x80020000);
    Check({{0x60000000, 0x20000}, false, true}, {}, 0);
    Check({{0x80000000, 0x10000}, false, true}, {}, 0x80000000);

    Check({{0xffff0000, 0x10000}, true, true}, {}, 0xffff0000, 1);
    Check({{0xffff0000, 0x10001}, true, true}, {}, 0);
    Check({{~0ull - 0xffff, 0x20000}, true, false}, {}, 0, 2);
    Check({{preferred, ~0ull}, true, false}, {}, 0);
    Check({{preferred, 0x10000}, true, false}, {{preferred, ~0ull}}, 0);
    // Placement also keeps clear of the EXE image and of other mappings, and
    // says so when it cannot.
    core::DllImage images[2]{};
    u64 count = 0;
    bool map_failed = false;
    const u8 file[] = {0};
    incoming = {{preferred, 0x20000}, true, false};
    roll = 0;
    mapped = {preferred + 0x40000, 0x1000};
    const duetos::loader::DllSet set{images, &count, 2, {preferred, 0x40000}, &map_failed};
    EXPECT_EQ(duetos::loader::MapAndAppend("test.dll", file, sizeof(file), nullptr, set), preferred + 0x50000);
    EXPECT_FALSE(map_failed);
    incoming = {{preferred, 0x20000}, false, false};
    EXPECT_EQ(duetos::loader::MapAndAppend("test.dll", file, sizeof(file), nullptr, set), u64{0});
    EXPECT_TRUE(map_failed);
    return duetos_host_test::finish_main("sxs_reloc");
}
