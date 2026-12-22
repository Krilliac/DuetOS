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
unsigned queries;
auto load_status = duetos::core::DllLoadStatus::Ok;
const duetos::u8 pe32_file[] = {0}; // always reads as PE32, whatever `incoming` says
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
bool PeIsPe32(const u8* bytes, u64)
{
    return bytes == pe32_file || incoming.pe32;
}
u64 RandomU64()
{
    return roll;
}

DllLoadResult DllLoad(const u8* bytes, u64 len, mm::AddressSpace*, u64 delta)
{
    ++maps;
    DllLoadResult result{};
    result.status = load_status;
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
    ++queries;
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
    // ImageBase 0 comes from the file: the image is placed above the unmapped
    // first 64 KiB, or (no DYNAMICBASE) refused. Nothing is ever mapped at 0.
    Check({{0, 0x20000}, true, false}, {}, 0x10000);
    Check({{0, 0x20000}, true, true}, {}, 0x10000);
    Check({{0, 0x20000}, false, false}, {}, 0);
    // Headers the PE parser refuses give no extents to vet: DllLoad, with its
    // own more lenient parser, must not run at the file's ImageBase unchecked.
    Check({{0, 0}, true, false}, {}, 0);
    // Placement also keeps clear of the EXE image and of other mappings, and
    // says so when it cannot.
    core::DllImage images[2]{};
    u64 count = 0;
    auto failure = duetos::loader::SxsLoadFailure::None;
    const u8 file[] = {0};
    incoming = {{preferred, 0x20000}, true, false};
    roll = 0;
    mapped = {preferred + 0x40000, 0x1000};
    const duetos::loader::DllSet set{images, &count, 2, {preferred, 0x40000}, &failure};
    EXPECT_EQ(duetos::loader::MapAndAppend("test.dll", file, sizeof(file), nullptr, set), preferred + 0x50000);
    EXPECT_TRUE(failure == duetos::loader::SxsLoadFailure::None);
    incoming = {{preferred, 0x20000}, false, false};
    EXPECT_EQ(duetos::loader::MapAndAppend("test.dll", file, sizeof(file), nullptr, set), u64{0});
    EXPECT_TRUE(failure == duetos::loader::SxsLoadFailure::NoBase);

    // A DLL that was found but not loaded says why, and only a full address
    // space is "no base".
    using duetos::loader::SxsLoadFailure;
    mapped = {};
    const auto attempt = [&](Candidate candidate)
    {
        incoming = candidate;
        failure = SxsLoadFailure::None;
        count = 0;
        EXPECT_EQ(duetos::loader::MapAndAppend("test.dll", file, sizeof(file), nullptr, set), u64{0});
        return failure;
    };
    const Candidate small{{preferred, 0x20000}, true, false};
    load_status = core::DllLoadStatus::MapFailed;
    EXPECT_TRUE(attempt(small) == SxsLoadFailure::MapFailed);
    for (const auto status : {core::DllLoadStatus::HeaderParseFailed, core::DllLoadStatus::NotADll,
                              core::DllLoadStatus::RelocFailed, core::DllLoadStatus::ExportParseFailed})
    {
        load_status = status;
        EXPECT_TRUE(attempt(small) == SxsLoadFailure::BadImage);
    }
    load_status = core::DllLoadStatus::Ok;
    failure = SxsLoadFailure::None;
    images[0] = {};
    images[0].file = pe32_file;
    images[0].file_len = sizeof(pe32_file);
    count = 1; // a PE32 process; `file` is a 64-bit DLL
    EXPECT_EQ(duetos::loader::MapAndAppend("test.dll", file, sizeof(file), nullptr, set), u64{0});
    EXPECT_TRUE(failure == SxsLoadFailure::BadImage);
    images[0] = {};
    EXPECT_TRUE(attempt({{0, 0x20000}, false, false}) == SxsLoadFailure::NoBase);
    EXPECT_TRUE(attempt({{0, 0}, true, false}) == SxsLoadFailure::BadImage);

    EXPECT_EQ(duetos::loader::SxsLoadError(SxsLoadFailure::None), 126u);
    EXPECT_EQ(duetos::loader::SxsLoadError(SxsLoadFailure::NoBase), 8u);
    EXPECT_EQ(duetos::loader::SxsLoadError(SxsLoadFailure::MapFailed), 8u);
    EXPECT_EQ(duetos::loader::SxsLoadError(SxsLoadFailure::BadImage), 193u);

    // The address-space query cannot vet more than 65534 pages: such an image
    // is refused at once, without walking user space.
    queries = 0;
    EXPECT_TRUE(attempt({{preferred, 0xFFFF000}, true, false}) == SxsLoadFailure::NoBase);
    EXPECT_EQ(queries, 0u);
    count = 0;
    incoming = {{0x80000000, 0xFFFE000}, false, false}; // the largest vettable image, clear of the arenas
    EXPECT_EQ(duetos::loader::MapAndAppend("test.dll", file, sizeof(file), nullptr, set), u64{0x80000000});
    return duetos_host_test::finish_main("sxs_reloc");
}
