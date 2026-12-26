// Covers kernel/loader/dll_base_picker.h: where LoadLibrary, the spawn-time
// preload and the side-by-side loader may map a DLL.
#include "host_test_helper.h"
#include "loader/dll_base_picker.h"

#include <initializer_list>
#include <set>
#include <utility>
#include <vector>

namespace
{
using namespace duetos;
using loader::DllBasePick;
using loader::DllBaseRange;
using loader::DllBaseRequest;

struct Rng
{
    u64 state;
    u64 operator()()
    {
        // splitmix64
        u64 z = (state += 0x9E3779B97F4A7C15ull);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    }
};

// Preferred base and SizeOfImage of the PE32+ DLLs of an x86_64-debug build.
constexpr DllBaseRange kRealDlls[] = {
    {0x10000000, 0x3000},   {0x10010000, 0x4000},  {0x10020000, 0x3E000}, {0x10040000, 0x13000}, {0x10060000, 0x17000},
    {0x10070000, 0x4000},   {0x10080000, 0x19000}, {0x10090000, 0x6000},  {0x100A0000, 0x17000}, {0x100B0000, 0x6000},
    {0x100C0000, 0x5000},   {0x100D0000, 0xA000},  {0x100E0000, 0x3000},  {0x100F0000, 0x5000},  {0x10100000, 0xA000},
    {0x10110000, 0x4000},   {0x10120000, 0x7000},  {0x10130000, 0x12000}, {0x10140000, 0xC000},  {0x10150000, 0x7000},
    {0x10160000, 0x111000}, {0x10180000, 0x23000}, {0x10190000, 0xC000},  {0x101A0000, 0x23000}, {0x101B0000, 0xF000},
    {0x101C0000, 0x8000},   {0x101D0000, 0x4000},  {0x101E0000, 0x3000},  {0x101F0000, 0x3000},  {0x10200000, 0x3000},
    {0x10210000, 0x6000},   {0x10220000, 0x4000},  {0x10230000, 0x4000},  {0x10240000, 0x4000},  {0x10250000, 0x4000},
    {0x10260000, 0x4000},   {0x10270000, 0xB000},  {0x10280000, 0x4000},  {0x10290000, 0x7000},  {0x102A0000, 0x5000},
    {0x102B0000, 0x4000},   {0x102C0000, 0x9000},  {0x102D0000, 0x6000},  {0x102E0000, 0xA000},  {0x102F0000, 0xC000},
    {0x10300000, 0x22000},  {0x10310000, 0x4000},  {0x10320000, 0x3000},  {0x10330000, 0x3000},  {0x10360000, 0x3000},
    {0x10370000, 0x4000},   {0x10380000, 0x3000},  {0x10390000, 0x3000},  {0x103A0000, 0x4000},  {0x103B0000, 0x4000},
    {0x103C0000, 0x4000},   {0x103D0000, 0x3000},  {0x10400000, 0x60000}, {0x10480000, 0x23000}, {0x104C0000, 0x3000},
    {0x104D0000, 0xA000},   {0x104E0000, 0xB000},  {0x104F0000, 0x7000},  {0x10500000, 0x3000},  {0x10510000, 0x10000},
    {0x10530000, 0x3000},   {0x10540000, 0x3000},  {0x10550000, 0x4000},  {0x10560000, 0x18000},
};

constexpr DllBaseRange kSubsystemBlock{0x50000000, 0x30000000};
// Spelled out again on purpose: the arenas a relocatable DLL stays out of.
constexpr DllBaseRange kLowArenas{0x20000000, 0x30000000};
constexpr DllBaseRange kHighArena{0x0000020000000000ull, 0x400000000ull};

DllBaseRequest Curated(u64 size, u64 preferred, bool dynamic = true, bool pe32 = false)
{
    return DllBaseRequest{size, preferred, dynamic, pe32, 0x1000, 256};
}

DllBasePick Pick(const DllBaseRequest& req, const std::vector<DllBaseRange>& taken, Rng& rng)
{
    return loader::PickDllBase(
        req, taken.size(), [&](u64 i) { return taken[i]; }, [&] { return rng(); }, [](u64, u64) { return u64{0}; });
}

bool Overlaps(u64 base, u64 size, const DllBaseRange& r)
{
    // 128-bit free: every range used here either ends below 2^64 or saturates.
    const u64 r_end = r.size > ~0ull - r.base ? ~0ull : r.base + r.size;
    return r.size != 0 && r.base < base + size && base < r_end;
}

// Every property a returned base must have.
void ExpectValid(const DllBaseRequest& req, const std::vector<DllBaseRange>& taken, const DllBasePick& pick)
{
    EXPECT_TRUE(pick.found);
    if (!pick.found)
        return;
    const u64 limit = req.pe32 ? 0x100000000ull : 0x00007FFF00000000ull;
    EXPECT_TRUE(pick.base >= req.preferred_base); // DllLoad takes an unsigned delta
    EXPECT_EQ((pick.base - req.preferred_base) & 0xFFF, u64{0});
    EXPECT_TRUE(pick.base < limit && req.image_size <= limit - pick.base);
    EXPECT_FALSE(Overlaps(pick.base, req.image_size, kSubsystemBlock));
    if (req.dynamic_base)
    {
        EXPECT_FALSE(Overlaps(pick.base, req.image_size, kLowArenas));
        EXPECT_FALSE(Overlaps(pick.base, req.image_size, kHighArena));
    }
    for (const DllBaseRange& r : taken)
        EXPECT_FALSE(Overlaps(pick.base, req.image_size, r));
}

void WindowFullyTaken()
{
    // Everything the 32 rolls can reach is mapped: the fault seen in CI.
    const std::vector<DllBaseRange> taken = {{0x10530000, 0x100000 + 0x3000}};
    const auto req = Curated(0x3000, 0x10530000);
    for (u64 seed = 0; seed < 64; ++seed)
    {
        Rng rng{seed};
        ExpectValid(req, taken, Pick(req, taken, rng));
    }
}

// A crowded roll window must not send the image far away: the fallback stays in
// the near window while that has room.
void FallbackStaysNear()
{
    const std::vector<DllBaseRange> low = {{0x10530000, 0x100000 + 0x3000}};
    const std::vector<DllBaseRange> high = {{0x180000000ull, 0x100000 + 0x3000}};
    for (u64 seed = 0; seed < 64; ++seed)
    {
        Rng rng{seed};
        const DllBasePick low_pick = Pick(Curated(0x3000, 0x10530000), low, rng);
        EXPECT_TRUE(low_pick.found && low_pick.base < 0x20000000);
        const DllBasePick high_pick = Pick(Curated(0x3000, 0x180000000ull), high, rng);
        EXPECT_TRUE(high_pick.found && high_pick.base < 0x190000000ull);
    }
}

// The only free near slot is just above the roll window: a scan that starts
// past it has to wrap around to find it.
void FallbackWraps()
{
    constexpr u64 preferred = 0x10530000;
    constexpr u64 hole = preferred + 0x200000;
    const std::vector<DllBaseRange> taken = {{preferred, hole - preferred},
                                             {hole + 0x3000, 0x20000000 - hole - 0x3000}};
    for (const bool pe32 : {false, true})
    {
        for (u64 seed = 0; seed < 64; ++seed)
        {
            Rng rng{seed};
            const DllBasePick pick = Pick(Curated(0x3000, preferred, true, pe32), taken, rng);
            EXPECT_TRUE(pick.found);
            EXPECT_EQ(pick.base, hole);
        }
    }
}

// With no room left below a mapping arena, the image goes past the arena.
void SkipsTheMappingArenas()
{
    const std::vector<DllBaseRange> low_full = {{0x10530000, 0x20000000 - 0x10530000}};
    const std::vector<DllBaseRange> high_full = {{0x1FFFFFF0000ull, 0x10000}};
    for (u64 seed = 0; seed < 64; ++seed)
    {
        Rng rng{seed};
        for (const bool pe32 : {false, true})
        {
            const auto req = Curated(0x3000, 0x10530000, true, pe32);
            const DllBasePick pick = Pick(req, low_full, rng);
            ExpectValid(req, low_full, pick);
            EXPECT_TRUE(pick.base >= 0x80000000ull);
        }
        const auto req = Curated(0x3000, 0x1FFFFFF0000ull);
        const DllBasePick pick = Pick(req, high_full, rng);
        ExpectValid(req, high_full, pick);
        EXPECT_TRUE(pick.base >= 0x20400000000ull);
    }
}

// Nearly full PE32 layouts with at most two holes, checked against a slot by
// slot reference: a base is found whenever a free 64 KiB slot exists.
void CrowdedLayoutsAgainstReference()
{
    constexpr u64 preferred = 0xEFF00000; // near window, then 1 MiB above it
    constexpr u64 top = 0x100000000ull;
    u64 found = 0;
    u64 none = 0;
    for (u64 seed = 0; seed < 600; ++seed)
    {
        Rng rng{seed * 31 + 11};
        const u64 size = ((rng() % 16) + 1) * 0x1000;
        std::set<u64> pages; // free pages
        for (u64 holes = rng() % 3; holes > 0; --holes)
        {
            const u64 first = preferred + (rng() % ((top - preferred) / 0x1000)) * 0x1000;
            const u64 len = ((rng() % 48) + 1) * 0x1000;
            for (u64 va = first; va < first + len && va < top; va += 0x1000)
                pages.insert(va);
        }
        std::vector<DllBaseRange> taken;
        u64 from = preferred;
        for (const u64 va : pages)
        {
            if (va > from)
                taken.push_back({from, va - from});
            from = va + 0x1000;
        }
        if (from < top)
            taken.push_back({from, top - from});

        bool exists = false;
        for (u64 base = preferred; !exists && base + size <= top; base += 0x10000)
        {
            exists = true;
            for (const DllBaseRange& r : taken)
                exists = exists && !Overlaps(base, size, r);
        }

        const auto req = Curated(size, preferred, true, true);
        const DllBasePick pick = Pick(req, taken, rng);
        EXPECT_TRUE(pick.found || !exists);
        if (pick.found)
            ExpectValid(req, taken, pick);
        ++(pick.found ? found : none);
        if (duetos_host_test::failure_count() != 0)
            return;
    }
    EXPECT_TRUE(found > 100 && none > 100); // both outcomes were exercised
}

void NothingFree()
{
    Rng rng{1};
    const std::vector<DllBaseRange> all = {{0, ~0ull}};
    EXPECT_FALSE(Pick(Curated(0x3000, 0x10530000), all, rng).found);
    EXPECT_FALSE(Pick(Curated(0x3000, 0x10530000, false), all, rng).found);
    const std::vector<DllBaseRange> low4g = {{0, 0x100000000ull}};
    EXPECT_FALSE(Pick(Curated(0x3000, 0x10530000, true, true), low4g, rng).found);
}

void Pe32StaysBelow4GiB()
{
    const std::vector<DllBaseRange> taken = {{0x10000000, 0x200000}};
    const auto req = Curated(0x20000, 0x10000000, true, true);
    Rng rng{7};
    for (int i = 0; i < 64; ++i)
        ExpectValid(req, taken, Pick(req, taken, rng));
    // A preferred base next to the top: one slot only.
    const auto top = Curated(0x10000, 0xFFFF0000, true, true);
    ExpectValid(top, {}, Pick(top, {}, rng));
    EXPECT_FALSE(Pick(Curated(0x10001, 0xFFFF0000, true, true), {}, rng).found);
}

void NoDynamicBase()
{
    Rng rng{3};
    const auto req = Curated(0x20000, 0x10000000, false);
    const DllBasePick free_pick = Pick(req, {}, rng);
    EXPECT_TRUE(free_pick.found);
    EXPECT_EQ(free_pick.base, u64{0x10000000});
    EXPECT_FALSE(Pick(req, {{0x10010000, 0x1000}}, rng).found);
    EXPECT_FALSE(Pick(Curated(0x20000, 0x60000000, false), {}, rng).found);
}

void HostileSizesAndBases()
{
    Rng rng{4};
    EXPECT_FALSE(Pick(Curated(0, 0x10000000), {}, rng).found);
    EXPECT_FALSE(Pick(Curated(~0ull, 0x10000000), {}, rng).found);
    EXPECT_FALSE(Pick(Curated(0x20000, ~0ull - 0xFFFF), {}, rng).found);
    EXPECT_FALSE(Pick(Curated(0x20000, 0x00007FFEFFFF0000ull), {}, rng).found);
    EXPECT_FALSE(Pick(Curated(0x10000, 0x10000000), {{0x10000000, ~0ull}}, rng).found);
    // PE32 with the keep-out ranges between the preferred base and any fit.
    EXPECT_FALSE(Pick(Curated(0x90000000, 0x30000000, true, true), {}, rng).found);
    DllBaseRequest no_slots = Curated(0x10000, 0x10000000);
    no_slots.roll_slots = 0;
    ExpectValid(no_slots, {}, Pick(no_slots, {}, rng));
}

// ImageBase 0: a relocatable image goes above the unmapped first 64 KiB, and
// without DYNAMICBASE there is no base to give.
void ImageBaseZero()
{
    Rng rng{9};
    for (const bool pe32 : {false, true})
    {
        const auto req = Curated(0x10000, 0, true, pe32);
        const DllBasePick pick = Pick(req, {}, rng);
        ExpectValid(req, {}, pick);
        EXPECT_TRUE(pick.base >= 0x10000);
        EXPECT_FALSE(Pick(Curated(0x10000, 0, false, pe32), {}, rng).found);
    }
}

// Random layouts over the real DLL table: map the DLLs one by one through the
// picker, in random order, with random extra mappings in the way.
void RealDllLayouts()
{
    constexpr u64 kCount = sizeof(kRealDlls) / sizeof(kRealDlls[0]);
    for (u64 seed = 0; seed < 400; ++seed)
    {
        Rng rng{seed * 977 + 5};
        std::vector<u64> order(kCount);
        for (u64 i = 0; i < kCount; ++i)
            order[i] = i;
        for (u64 i = kCount - 1; i > 0; --i)
            std::swap(order[i], order[rng() % (i + 1)]);

        std::vector<DllBaseRange> taken = {{0x140000000ull, 0x80000}};
        for (u64 extra = rng() % 8; extra > 0; --extra)
            taken.push_back({0x10000000 + (rng() % 0x900) * 0x1000, ((rng() % 64) + 1) * 0x1000});
        for (u64 i : order)
        {
            const bool pe32 = (seed & 1) != 0;
            const auto req = Curated(kRealDlls[i].size, kRealDlls[i].base, true, pe32);
            const DllBasePick pick = Pick(req, taken, rng);
            ExpectValid(req, taken, pick); // free space always exists here
            if (!pick.found)
                return;
            taken.push_back({pick.base, req.image_size});
        }
        if (duetos_host_test::failure_count() != 0)
            return; // one bad layout is enough output
    }
}

u64 DistinctBases(const DllBaseRequest& req, const std::vector<DllBaseRange>& taken)
{
    std::set<u64> seen;
    for (u64 seed = 0; seed < 256; ++seed)
    {
        Rng rng{seed};
        const DllBasePick pick = Pick(req, taken, rng);
        ExpectValid(req, taken, pick);
        if (duetos_host_test::failure_count() != 0)
            break;
        seen.insert(pick.base);
    }
    return seen.size();
}

void BothPathsKeepEntropy()
{
    const auto req = Curated(0x3000, 0x10530000);
    EXPECT_TRUE(DistinctBases(req, {}) > 100);                                // random rolls
    EXPECT_TRUE(DistinctBases(req, {{0x10530000, 0x100000 + 0x3000}}) > 100); // fallback scan
}

// A preferred base that the keep-out ranges swallow (older MinGW DLLs use
// 0x6xxxxxxx) must still give many bases, not the first one past the range.
void KeptOutPreferredBaseKeepsEntropy()
{
    for (const bool pe32 : {false, true})
    {
        EXPECT_TRUE(DistinctBases(Curated(0x3000, 0x30000000, true, pe32), {}) > 100);
        EXPECT_TRUE(DistinctBases(Curated(0x3000, 0x64940000, true, pe32), {}) > 100);
        // Starts below the arenas but does not fit there.
        EXPECT_TRUE(DistinctBases(Curated(0x20000, 0x1FFF0000, true, pe32), {}) > 100);
    }
    EXPECT_TRUE(DistinctBases(Curated(0x3000, 0x0000020000000000ull), {}) > 100); // high arena
}

} // namespace

int main()
{
    WindowFullyTaken();
    FallbackStaysNear();
    FallbackWraps();
    SkipsTheMappingArenas();
    CrowdedLayoutsAgainstReference();
    NothingFree();
    Pe32StaysBelow4GiB();
    NoDynamicBase();
    HostileSizesAndBases();
    RealDllLayouts();
    BothPathsKeepEntropy();
    ImageBaseZero();
    KeptOutPreferredBaseKeepsEntropy();
    return duetos_host_test::finish_main("dll_base_picker");
}
