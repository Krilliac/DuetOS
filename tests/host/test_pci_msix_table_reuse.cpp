// Hosted test for gap-error-path-resource-leaks:msix-table-remap-per-route
// (lane L18). PciMsixRouteSimple (and, once it exists, its MapMsixTable
// helper) is extracted verbatim from kernel/drivers/pci/pci.cpp and run
// against fakes: binding the same device's MSI-X table again (one bind per
// virtio queue / config vector, every driver restart or rescan) must reuse
// the first arena mapping. The MMIO arena is a bump allocator that never
// reclaims VA, so a per-route mm::MapMmio leaked at least a page per bind.

#include "host_test_helper.h"

#include "drivers/pci/pci.h"
#include "mm/paging.h"

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::uptr;

namespace
{
// A fake MMIO arena: each fresh mapping bumps the cursor by whole pages.
alignas(4096) u8 g_arena[16 * 4096];
u64 g_cursor = 0;
u32 g_fresh_maps = 0;
u32 g_enable_calls = 0;

// The shared-window table the fake MapMmioShared keeps (keyed by page).
struct SharedWin
{
    u64 base_phys;
    u64 bytes;
    uptr virt;
};
SharedWin g_shared[8];
u32 g_shared_count = 0;

void* BumpMap(u64 phys, u64 bytes)
{
    const u64 page_off = phys & 0xFFFu;
    const u64 total = (page_off + bytes + 0xFFFu) & ~u64{0xFFFu};
    if (g_cursor + total > sizeof(g_arena))
        return nullptr;
    u8* base = g_arena + g_cursor;
    g_cursor += total;
    ++g_fresh_maps;
    return base + page_off;
}

void ResetFakes()
{
    g_cursor = 0;
    g_fresh_maps = 0;
    g_enable_calls = 0;
    g_shared_count = 0;
}
} // namespace

namespace duetos::mm
{
void* MapMmio(PhysAddr phys, u64 bytes)
{
    return BumpMap(phys, bytes);
}
void* MapMmioShared(PhysAddr phys, u64 bytes)
{
    for (u32 i = 0; i < g_shared_count; ++i)
    {
        const SharedWin& w = g_shared[i];
        if (phys >= w.base_phys && phys - w.base_phys < w.bytes && bytes <= w.bytes - (phys - w.base_phys))
            return reinterpret_cast<void*>(w.virt + (phys - w.base_phys));
    }
    void* v = BumpMap(phys, bytes);
    if (v != nullptr && g_shared_count < 8u)
    {
        const u64 base = phys & ~u64{0xFFFu};
        const u64 total = ((phys & 0xFFFu) + bytes + 0xFFFu) & ~u64{0xFFFu};
        g_shared[g_shared_count++] =
            SharedWin{base, total, reinterpret_cast<uptr>(v) - static_cast<uptr>(phys & 0xFFFu)};
    }
    return v;
}
} // namespace duetos::mm

namespace duetos::drivers::pci
{
bool PciMsixFind(DeviceAddress, MsixInfo* info)
{
    *info = MsixInfo{};
    info->cap_offset = 0x40;
    info->table_bir = 1;
    info->table_offset = 0x2010; // not page aligned on purpose
    info->table_size = 4;
    return true;
}
Bar PciReadBar(DeviceAddress, u8 index)
{
    if (index != 1u)
        return Bar{};
    return Bar{.address = 0xFEB00000ULL,
               .size = 0x4000u,
               .is_io = false,
               .is_64bit = false,
               .is_prefetchable = false,
               ._pad = false};
}
void PciMsixSetEntry(volatile void*, u16, u16, u8, u8) {}
void PciMsixUnmaskEntry(volatile void*, u16, u16) {}
void PciMsixEnable(DeviceAddress)
{
    ++g_enable_calls;
}
bool PciValidateMsixBar(DeviceAddress, const MsixInfo& info, const Bar& bar, u64* out_phys, u64* out_bytes)
{
    static constexpr detail::E820Range kHostRam[] = {
        {0x00000000ULL, 0x80000000ULL, 1u, 0u},
    };
    return detail::ValidateMsixTableGeometry(info.table_bir, bar, info.table_offset, info.table_size, out_phys,
                                             out_bytes) &&
           !detail::MmioBarExcludedByE820(bar.address, bar.size, kHostRam, 1u, true);
}

// pci.cpp's file-local table-map pair (used by the post-fix route path).
struct MsixTableMap
{
    volatile u8* base;
    u64 phys;
};

#include "pmtr_map_msix_table.inc"
#include "pmtr_route_simple.inc"
} // namespace duetos::drivers::pci

namespace pci = duetos::drivers::pci;

namespace
{

void TestRebindReusesTableMapping()
{
    ResetFakes();
    const pci::DeviceAddress addr{.bus = 0, .device = 3, .function = 0, ._pad = 0};
    auto first = pci::PciMsixRouteSimple(addr, 0, 0, 0x40);
    EXPECT_TRUE(first.has_value());
    if (!first.has_value())
        return;
    const u64 after_first = g_cursor;
    EXPECT_EQ(g_fresh_maps, 1u);
    EXPECT_EQ(first.value().table_phys, 0xFEB02010ULL);

    // Queue vector, config vector, then a driver-domain restart: same table.
    for (u16 entry = 1; entry < 4; ++entry)
    {
        auto again = pci::PciMsixRouteSimple(addr, entry, 0, static_cast<u8>(0x40 + entry));
        EXPECT_TRUE(again.has_value());
        if (!again.has_value())
            continue;
        EXPECT_TRUE(again.value().table_base == first.value().table_base);
        EXPECT_EQ(again.value().table_phys, first.value().table_phys);
    }
    EXPECT_EQ(g_fresh_maps, 1u);      // pre-fix: 4 (one MapMmio per route)
    EXPECT_EQ(g_cursor, after_first); // pre-fix: the arena grew per route
    EXPECT_EQ(g_enable_calls, 4u);

    // The table VA keeps the sub-page offset of the table.
    const uptr va = reinterpret_cast<uptr>(first.value().table_base);
    EXPECT_EQ(va & 0xFFFu, 0x010u);
}

void TestRefusalsUnchanged()
{
    ResetFakes();
    const pci::DeviceAddress addr{.bus = 0, .device = 3, .function = 0, ._pad = 0};
    auto out_of_range = pci::PciMsixRouteSimple(addr, 4, 0, 0x40); // table_size == 4
    EXPECT_FALSE(out_of_range.has_value());
    EXPECT_EQ(g_fresh_maps, 0u);
}

} // namespace

int main()
{
    TestRebindReusesTableMapping();
    TestRefusalsUnchanged();
    return ::duetos_host_test::finish_main("test_pci_msix_table_reuse");
}
