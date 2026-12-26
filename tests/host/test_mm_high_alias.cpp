// The high physical map (MEM-02): RAM above 1 GiB gets a second kernel alias.
// Runs the real mm/page.cpp and the real map builder (mm/high_map.h) against
// firmware memory maps, and checks the resulting page tables entry by entry.

#include "host_test_helper.h"

#include "core/panic.h"
#include "log/klog.h"
#include "mm/high_map.h"
#include "mm/kpti_roots.h"
#include "mm/page.h"

#include <cstdlib>
#include <map>
#include <memory>
#include <string>
#include <vector>

using namespace duetos;
using namespace duetos::mm;

namespace
{
struct HostPanic
{
    std::string what;
};
} // namespace

namespace duetos::core
{
void PanicWithValue(const char*, const char* message, u64)
{
    throw HostPanic{message};
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace
{
constexpr u64 kMiB = 1ULL << 20;
constexpr u64 kGiB = 1ULL << 30;

struct Range
{
    u64 base;
    u64 end;
    bool usable;
};

HighMapRuns Collect(const std::vector<Range>& ranges)
{
    return HighMapCollect(
        [&](auto&& cb)
        {
            for (const Range& r : ranges)
            {
                cb(r.base, r.end, r.usable);
            }
        });
}

bool Is(const HighMapRuns& got, const std::vector<HighMapRun>& want)
{
    bool same = got.count == want.size();
    for (u32 i = 0; same && i < got.count; ++i)
    {
        same = got.run[i].base == want[i].base && got.run[i].end == want[i].end;
    }
    return same;
}

template <typename Fn> bool Panics(Fn fn)
{
    try
    {
        fn();
    }
    catch (const HostPanic&)
    {
        return true;
    }
    return false;
}

// What a real 8 GiB PC reports: RAM below the PCI hole, the hole, RAM from 4 GiB up.
const std::vector<Range> kPc = {
    {0, 0x9FC00, true},
    {kMiB, 2 * kGiB, true},
    {0xB0000000ULL, 0xC0000000ULL, false},
    {4 * kGiB, 10 * kGiB, true},
    {0xFEFFC000ULL, 0xFF000000ULL, false},
};

void TestCollect()
{
    EXPECT_TRUE(Is(Collect(kPc), {{kGiB, 2 * kGiB}, {4 * kGiB, 10 * kGiB}}));
    // Nothing above 1 GiB: no map at all.
    EXPECT_TRUE(Is(Collect({{0, kGiB, true}}), {}));
    EXPECT_TRUE(Is(Collect({}), {}));
    // Ragged ends shrink inwards to whole 2 MiB pieces; less than one piece is dropped.
    EXPECT_TRUE(
        Is(Collect({{2 * kGiB + 0x1000, 2 * kGiB + 9 * kMiB, true}}), {{2 * kGiB + 2 * kMiB, 2 * kGiB + 8 * kMiB}}));
    EXPECT_TRUE(Is(Collect({{2 * kGiB + 0x1000, 2 * kGiB + 3 * kMiB, true}}), {}));
    // Firmware that lists one range in unordered, touching or overlapping parts.
    EXPECT_TRUE(Is(Collect({{3 * kGiB + 0x5000, 4 * kGiB, true},
                            {2 * kGiB, 3 * kGiB + 0x5000, true},
                            {2 * kGiB + 64 * kMiB, 2 * kGiB + 65 * kMiB, true}}),
                   {{2 * kGiB, 4 * kGiB}}));
    // Unusable memory wins over a usable range that covers it, whatever the order.
    EXPECT_TRUE(Is(Collect({{2 * kGiB + 100 * kMiB, 2 * kGiB + 101 * kMiB, false}, {2 * kGiB, 3 * kGiB, true}}),
                   {{2 * kGiB, 2 * kGiB + 100 * kMiB}, {2 * kGiB + 102 * kMiB, 3 * kGiB}}));
    // Unusable at the very start, twice in a row, and to the very end.
    EXPECT_TRUE(Is(Collect({{2 * kGiB, 3 * kGiB, true},
                            {2 * kGiB + 2 * kMiB, 2 * kGiB + 4 * kMiB, false},
                            {2 * kGiB - kMiB, 2 * kGiB + 2 * kMiB, false},
                            {3 * kGiB - 2 * kMiB, ~0ULL, false}}),
                   {{2 * kGiB + 4 * kMiB, 3 * kGiB - 2 * kMiB}}));
    EXPECT_TRUE(Is(Collect({{2 * kGiB, 3 * kGiB, true}, {kGiB, 4 * kGiB, false}}), {}));
    // An unusable range of no length takes nothing away, wherever it lies.
    EXPECT_TRUE(Is(Collect({{2 * kGiB, 3 * kGiB, true},
                            {2 * kGiB, 2 * kGiB, false},
                            {2 * kGiB + 0x1000, 2 * kGiB + 0x1000, false},
                            {2 * kGiB + 5 * kMiB, 2 * kGiB + 5 * kMiB, false},
                            {3 * kGiB, 3 * kGiB, false},
                            {2 * kGiB + 9 * kMiB, 2 * kGiB + 9 * kMiB, true},
                            {5 * kGiB, 5 * kGiB, true}}),
                   {{2 * kGiB, 3 * kGiB}}));
    // More RAM than one PML4 slot can map.
    EXPECT_TRUE(Is(Collect({{4 * kGiB, 2048 * kGiB, true}}), {{4 * kGiB, 512 * kGiB}}));
    // More runs than the table holds.
    std::vector<Range> many;
    for (u64 i = 0; i < 40; ++i)
    {
        many.push_back({2 * kGiB + i * 8 * kMiB, 2 * kGiB + i * 8 * kMiB + 4 * kMiB, true});
    }
    EXPECT_EQ(Collect(many).count, HighMapRuns::kMax);
    // Firmware that breaks the RAM below 4 GiB into many pieces still has most
    // of it in one piece above: the largest runs are kept, in ascending order,
    // wherever they lie.
    const std::vector<Range> small = many;
    many.push_back({4 * kGiB, 16 * kGiB, true});
    const HighMapRuns kept = Collect(many);
    EXPECT_EQ(kept.count, HighMapRuns::kMax);
    EXPECT_TRUE(HighMapContains(kept, 4 * kGiB) && HighMapContains(kept, 16 * kGiB - 1));
    EXPECT_EQ(kept.left_out, (41 - HighMapRuns::kMax) * 4 * kMiB);
    many = small;
    many.insert(many.begin(), {kGiB + 512 * kMiB, 2 * kGiB - 8 * kMiB, true});
    many[20].end += 2 * kMiB;
    const HighMapRuns mixed = Collect(many);
    EXPECT_EQ(mixed.count, HighMapRuns::kMax);
    EXPECT_TRUE(HighMapContains(mixed, kGiB + 512 * kMiB) && HighMapContains(mixed, many[20].base));
    for (u32 i = 1; i < mixed.count; ++i)
    {
        EXPECT_TRUE(mixed.run[i - 1].end <= mixed.run[i].base);
    }
    // Exactly as many as the table holds.
    const std::vector<Range> full(small.begin(), small.begin() + HighMapRuns::kMax);
    const HighMapRuns exact = Collect(full);
    EXPECT_EQ(exact.count, HighMapRuns::kMax);
    EXPECT_TRUE(exact.run[HighMapRuns::kMax - 1].base == full.back().base);
    EXPECT_EQ(exact.left_out, 0u);
}

// Page tables in host memory, addressed by made-up physical addresses.
struct Tables
{
    std::map<u64, std::unique_ptr<u64[]>> pages;
    u64 next = 0x200000;
    u64 budget = ~0ULL;

    u64 Alloc()
    {
        if (budget == 0)
        {
            return 0;
        }
        --budget;
        next += 0x1000;
        pages[next] = std::make_unique<u64[]>(512);
        return next;
    }
    u64* Virt(u64 phys) { return pages.at(phys).get(); }
};

// Translate `va` and collect the leaf's flags. 0 when unmapped.
u64 Translate(Tables& t, const u64* pml4, u64 va, u64* leaf_flags, u64* leaf_size)
{
    constexpr u64 kAddr = 0x000FFFFFFFFFF000ULL;
    const u64* table = pml4;
    for (u32 shift = 39; shift >= 12; shift -= 9)
    {
        const u64 e = table[(va >> shift) & 0x1FF];
        if ((e & 1) == 0)
        {
            return 0;
        }
        if (shift < 39 && (e & 0x80) != 0)
        {
            *leaf_flags = e & ~kAddr;
            *leaf_size = 1ULL << shift;
            return (e & kAddr) + (va & ((1ULL << shift) - 1));
        }
        table = t.Virt(e & kAddr);
    }
    return 0;
}

void TestBuild(bool gib_pages)
{
    const HighMapRuns runs = Collect({{kGiB, 2 * kGiB - 6 * kMiB, true}, {4 * kGiB, 6 * kGiB + 10 * kMiB, true}});
    Tables t;
    std::vector<u64> pml4(1024, 0); // kernel root and KPTI user root
    HighMapLeaves leaves[HighMapRuns::kMax] = {};
    EXPECT_TRUE(HighMapBuild(
        pml4.data(), runs, gib_pages, [&] { return t.Alloc(); }, [&](u64 p) { return t.Virt(p); }, leaves));
    // The boot log prints these, so they must be what is really in the tables.
    for (u32 i = 0; i < runs.count; ++i)
    {
        const bool above_4g = runs.run[i].base >= 4 * kGiB;
        EXPECT_EQ(leaves[i].gib, (gib_pages && above_4g) ? u64{2} : u64{0});
        EXPECT_EQ(leaves[i].gib * kGiB + leaves[i].mib2 * 2 * kMiB, runs.run[i].end - runs.run[i].base);
    }
    // 2 MiB steps over everything the slot could reach up to 8 GiB: mapped
    // exactly where there is RAM, to the right place, writable, supervisor-only,
    // not executable.
    for (u64 phys = 0; phys < 8 * kGiB; phys += 2 * kMiB)
    {
        u64 flags = 0;
        u64 size = 0;
        const u64 got = Translate(t, pml4.data(), kHighMapBase + phys + 0x1234, &flags, &size);
        const bool ram = HighMapContains(runs, phys);
        EXPECT_EQ(got, ram ? phys + 0x1234 : 0);
        if (ram)
        {
            EXPECT_EQ(flags, 0x8000000000000083ULL);
            EXPECT_EQ(size, (gib_pages && phys >= 4 * kGiB && phys < 6 * kGiB) ? kGiB : 2 * kMiB);
        }
    }
    for (u64 slot = 0; slot < 512; ++slot)
    {
        EXPECT_EQ(pml4[slot] != 0, slot == kHighMapPml4Index);
    }

    // KPTI: a user root built from these tables does not carry the slot, and the
    // validator the boot self-test uses rejects one that does.
    const u64 tramp = t.Alloc();
    const auto to_virt = [&](u64 p) { return t.Virt(p); };
    const auto no_entry = [](u64) { return false; };
    kpti::BuildUserRoot(pml4.data(), tramp | 3);
    EXPECT_EQ(kpti::UserRootOf(pml4.data())[kHighMapPml4Index], u64{0});
    EXPECT_FALSE(kpti::RootMapsVa(kpti::UserRootOf(pml4.data()), kHighMapBase + 4 * kGiB, to_virt));
    EXPECT_TRUE(kpti::ValidateUserRoot(pml4.data(), tramp | 3, to_virt, no_entry).fault == kpti::UserRootFault::kNone);
    pml4[512 + kHighMapPml4Index] = pml4[kHighMapPml4Index];
    EXPECT_TRUE(kpti::ValidateUserRoot(pml4.data(), tramp | 3, to_virt, no_entry).fault ==
                kpti::UserRootFault::kKernelHalfPresent);
}

void TestBuildOutOfTables()
{
    for (u64 budget = 0; budget < 3; ++budget)
    {
        Tables t;
        t.budget = budget;
        std::vector<u64> pml4(512, 0);
        const bool ok = HighMapBuild(
            pml4.data(), Collect({{4 * kGiB, 5 * kGiB, true}}), false, [&] { return t.Alloc(); },
            [&](u64 p) { return t.Virt(p); });
        EXPECT_EQ(ok, budget >= 2);
    }
}

void TestAlias()
{
    const u64 first_high = kGiB;
    // Before the map exists nothing above the low map has an address.
    EXPECT_TRUE(Panics([&] { (void)PhysToVirt(first_high); }));
    EXPECT_TRUE(Panics([&] { (void)VirtToPhys(reinterpret_cast<void*>(kHighMapBase + first_high)); }));

    PublishHighPhysMap(Collect(kPc));
    // The low map is unchanged.
    EXPECT_EQ(reinterpret_cast<uptr>(PhysToVirt(kGiB - 1)), kKernelVirtualBase + kGiB - 1);
    for (u64 phys : {first_high, 2 * kGiB - 1, 4 * kGiB, 7 * kGiB + 0x1238, 10 * kGiB - 1})
    {
        void* const va = PhysToVirt(phys);
        EXPECT_EQ(reinterpret_cast<uptr>(va), kHighMapBase + phys);
        EXPECT_EQ(VirtToPhys(va), phys);
    }
    // Holes, device windows and everything past RAM stay unreachable.
    for (u64 phys : {2 * kGiB, u64{0xB0000000}, u64{0xFEE00000}, 4 * kGiB - 1, 10 * kGiB, 1ULL << 39, ~0ULL})
    {
        EXPECT_TRUE(Panics([&] { (void)PhysToVirt(phys); }));
        EXPECT_TRUE(Panics([&] { (void)VirtToPhys(reinterpret_cast<void*>(kHighMapBase + phys)); }));
    }
    // The low 1 GiB has one address only, not a second one in the high slot.
    EXPECT_TRUE(Panics([&] { (void)VirtToPhys(reinterpret_cast<void*>(kHighMapBase + 0x100000)); }));
    // TryVirtToPhys answers "may a driver give this buffer to a device": never
    // for high memory, a 32-bit device would write somewhere else.
    PhysAddr out = 0;
    EXPECT_FALSE(TryVirtToPhys(kHighMapBase + 4 * kGiB, &out));
}
} // namespace

int main()
{
    TestCollect();
    TestBuild(false);
    TestBuild(true);
    TestBuildOutOfTables();
    TestAlias();
    return duetos_host_test::finish_main("mm_high_alias");
}
