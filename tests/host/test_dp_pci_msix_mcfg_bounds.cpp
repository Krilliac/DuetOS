// SPDX-License-Identifier: MIT
//
// Behavioral host regression test for db:s15:00 and db:s15:01:
// - Verifies AcpiParseMcfgEntries and PlanEcamWindow reject wrapping, unaligned,
//   low-1MiB, and >= 2^52 MCFG base addresses and spans.
// - Compiles MapMcfgRecord, PciMsixFind, and MapMsixTable verbatim from
//   kernel/drivers/pci/pci.cpp against a synthetic Multiboot2 E820 memory map
//   and enumerated PCI BAR table, verifying that:
//   * MapMcfgRecord rejects ECAM ranges overlapping RAM or outside E820 Reserved
//     (and fails closed when no E820 snapshot is present).
//   * MapMsixTable rejects BARs overlapping RAM/ACPI/NVS, < 1 MiB, address == 0,
//     overlapping ECAM, overlapping another PCI device's BAR, overlapping another
//     BAR of the same device, or mismatched against boot-enumerated BARs.
//   * PciMsixFind rejects cap offsets < 0x40 or > 0xF4 (preventing u8 wrap).

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "drivers/pci/pci.h"
#include "mm/multiboot2.h"

#include <cstring>
#include <vector>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;

#undef KASSERT
#define KASSERT(cond, sub, msg)                                                                                        \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(cond);                                                                                                  \
        (void)(sub);                                                                                                   \
        (void)(msg);                                                                                                   \
    } while (0)
#define KLOG_WARN_V(sub, msg, val)                                                                                     \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(sub);                                                                                                   \
        (void)(msg);                                                                                                   \
        (void)(val);                                                                                                   \
    } while (0)

namespace
{

std::vector<u8> g_mb2_buf;
bool g_mb2_present = false;

u32 g_map_mmio_calls = 0;
u64 g_last_map_mmio_phys = 0;
u64 g_last_map_mmio_bytes = 0;
u32 g_map_mmio_shared_calls = 0;
u64 g_last_shared_phys = 0;
u64 g_last_shared_bytes = 0;

alignas(4096) u8 g_fake_mmio[4096];

u8 g_fake_cap_offset = 0x50u;
// 4 MSI-X table entries (Table Size N-1 == 3).
u16 g_fake_msg_ctrl = 3u;
// BIR 1, table offset 0x1000.
u32 g_fake_table_reg = 0x00001001u;
u32 g_fake_pba_reg = 0x00002001u;
u32 g_cfg_reads = 0;

duetos::drivers::pci::Bar g_fake_bar{};

void PutLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void PutLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void PutLe64(u8* p, u64 v)
{
    PutLe32(p, static_cast<u32>(v & 0xFFFFFFFFULL));
    PutLe32(p + 4, static_cast<u32>(v >> 32u));
}

struct MmapSpec
{
    u64 base;
    u64 len;
    u32 type;
};

void BuildMb2Snapshot(const MmapSpec* entries, usize count)
{
    const u32 mmap_tag_size = static_cast<u32>(16u + count * 24u);
    const u32 mmap_aligned = (mmap_tag_size + 7u) & ~7u;
    const u32 total_size = 8u + mmap_aligned + 8u;
    g_mb2_buf.assign(total_size, 0u);
    PutLe32(g_mb2_buf.data() + 0, total_size);
    PutLe32(g_mb2_buf.data() + 4, 0u);
    u8* tag = g_mb2_buf.data() + 8;
    PutLe32(tag + 0, duetos::mm::kMultibootTagMmap);
    PutLe32(tag + 4, mmap_tag_size);
    PutLe32(tag + 8, 24u);
    PutLe32(tag + 12, 0u);
    for (usize i = 0; i < count; ++i)
    {
        u8* e = tag + 16u + i * 24u;
        PutLe64(e + 0, entries[i].base);
        PutLe64(e + 8, entries[i].len);
        PutLe32(e + 16, entries[i].type);
        PutLe32(e + 20, 0u);
    }
    u8* end_tag = g_mb2_buf.data() + 8u + mmap_aligned;
    PutLe32(end_tag + 0, duetos::mm::kMultibootTagEnd);
    PutLe32(end_tag + 4, 8u);
    g_mb2_present = true;
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::sync
{
struct SpinLock
{
};
struct SpinLockGuard
{
    explicit SpinLockGuard(SpinLock&) {}
};
} // namespace duetos::sync

namespace duetos::mm
{
const void* MultibootInfoSnapshot()
{
    return g_mb2_present ? g_mb2_buf.data() : nullptr;
}
u64 MultibootInfoSnapshotSize()
{
    return g_mb2_present ? static_cast<u64>(g_mb2_buf.size()) : 0ULL;
}
void* MapMmio(u64 phys, u64 bytes)
{
    ++g_map_mmio_calls;
    g_last_map_mmio_phys = phys;
    g_last_map_mmio_bytes = bytes;
    return g_fake_mmio;
}
void* MapMmioShared(u64 phys, u64 bytes)
{
    ++g_map_mmio_shared_calls;
    g_last_shared_phys = phys;
    g_last_shared_bytes = bytes;
    return g_fake_mmio;
}
} // namespace duetos::mm

namespace duetos::drivers::pci
{

namespace
{

sync::SpinLock g_pci_config_lock{};

struct EcamWindow
{
    u64 phys;
    volatile u8* virt;
    u16 segment;
    u8 start_bus;
    u8 end_bus;
};

EcamWindow g_ecam_windows[kMaxEcamWindows]{};
u32 g_ecam_window_count = 0;

struct EnumerationBarSet
{
    u64 key;
    Bar bars[6];
};
constexpr u32 kMaxEnumerationBarSets = static_cast<u32>(kMaxDevices);
EnumerationBarSet g_enum_bar_sets[kMaxEnumerationBarSets]{};
u32 g_enum_bar_set_count = 0;

struct MsixTableMap
{
    volatile u8* base;
    u64 phys;
};

#ifdef DUETOS_PCI_HAS_E820_RANGE
constexpr u32 kMaxE820Ranges = 256u;
detail::E820Range g_e820_ranges[kMaxE820Ranges]{};
u32 g_e820_range_count = 0;
bool g_e820_loaded = false;
bool g_e820_valid = false;
#endif

void ResetPciGlobals()
{
    g_map_mmio_calls = 0;
    g_last_map_mmio_phys = 0;
    g_last_map_mmio_bytes = 0;
    g_map_mmio_shared_calls = 0;
    g_last_shared_phys = 0;
    g_last_shared_bytes = 0;
    g_cfg_reads = 0;
    std::memset(g_ecam_windows, 0, sizeof(g_ecam_windows));
    g_ecam_window_count = 0;
    std::memset(g_enum_bar_sets, 0, sizeof(g_enum_bar_sets));
    g_enum_bar_set_count = 0;
#ifdef DUETOS_PCI_HAS_E820_RANGE
    std::memset(g_e820_ranges, 0, sizeof(g_e820_ranges));
    g_e820_range_count = 0;
    g_e820_loaded = false;
    g_e820_valid = false;
#endif
}

void SeedEnumeratedDevice(DeviceAddress addr, u16 vid, u16 did, u8 slot, const Bar& bar)
{
    const u64 key = (static_cast<u64>(addr.bus) << 48u) | (static_cast<u64>(addr.device) << 40u) |
                    (static_cast<u64>(addr.function) << 32u) | (static_cast<u64>(vid) << 16u) | static_cast<u64>(did);
    for (u32 i = 0; i < g_enum_bar_set_count; ++i)
    {
        if (g_enum_bar_sets[i].key == key)
        {
            g_enum_bar_sets[i].bars[slot] = bar;
            return;
        }
    }
    EnumerationBarSet& s = g_enum_bar_sets[g_enum_bar_set_count++];
    s.key = key;
    s.bars[slot] = bar;
}

} // namespace

u8 PciFindCapability(DeviceAddress, u8)
{
    return g_fake_cap_offset;
}
u16 PciConfigRead16(DeviceAddress, u8)
{
    ++g_cfg_reads;
    return g_fake_msg_ctrl;
}
u32 PciConfigRead32(DeviceAddress, u8 off)
{
    ++g_cfg_reads;
    if (off == static_cast<u8>(g_fake_cap_offset + 4u))
    {
        return g_fake_table_reg;
    }
    return g_fake_pba_reg;
}
Bar PciReadBar(DeviceAddress, u8)
{
    return g_fake_bar;
}

#include "dppci_ensure_mmap.inc"
#include "dppci_validate_ecam_range.inc"
#include "dppci_validate_msix_bar.inc"
#include "dppci_msix_find.inc"
#include "dppci_map_msix_table.inc"
#include "dppci_map_mcfg_record.inc"

} // namespace duetos::drivers::pci

namespace
{

namespace pci = duetos::drivers::pci;
namespace acpi = duetos::acpi;
namespace mm = duetos::mm;

constexpr u64 kMiB = 1ULL << 20u;

void WriteMcfgEntry(u8* dst, u64 base, u16 seg, u8 start_bus, u8 end_bus)
{
    PutLe64(dst + 0, base);
    PutLe16(dst + 8, seg);
    dst[10] = start_bus;
    dst[11] = end_bus;
    PutLe32(dst + 12, 0u);
}

void TestMcfgOverflowAndAlignmentRejected()
{
    // db:s15:01 exact trigger: base 0xFFFFFFFFFFF00000, seg=0, bus 1..1 wraps to phys 0.
    constexpr u32 kTableLen = acpi::kMcfgHeaderBytes + 4u * acpi::kMcfgEntryBytes;
    u8 raw[kTableLen]{};
    raw[0] = 'M';
    raw[1] = 'C';
    raw[2] = 'F';
    raw[3] = 'G';
    PutLe32(raw + 4, kTableLen);
    // Entry 0 wraps to 0; entry 1 is not 1 MiB aligned; entry 2 is >= 2^52; entry 3 is valid.
    WriteMcfgEntry(raw + acpi::kMcfgHeaderBytes + 0u * 16u, 0xFFFFFFFFFFF00000ULL, 0u, 1u, 1u);
    WriteMcfgEntry(raw + acpi::kMcfgHeaderBytes + 1u * 16u, 0x00000000E0001000ULL, 0u, 0u, 15u);
    WriteMcfgEntry(raw + acpi::kMcfgHeaderBytes + 2u * 16u, 0x0010000000000000ULL, 0u, 0u, 15u);
    WriteMcfgEntry(raw + acpi::kMcfgHeaderBytes + 3u * 16u, 0x00000000E0000000ULL, 0u, 0u, 15u);

    acpi::McfgRecord parsed[acpi::kMaxMcfgEntries]{};
    const u32 count = acpi::AcpiParseMcfgEntries(raw, kTableLen, parsed, acpi::kMaxMcfgEntries);
    EXPECT_EQ(count, 1u);
    if (count >= 1u)
    {
        EXPECT_EQ(parsed[0].base_address, 0xE0000000ULL);
    }

    // PlanEcamWindow must reject wrapping, unaligned, low-1MiB, and >= 2^52 spans.
    EXPECT_FALSE(pci::detail::PlanEcamWindow(0xFFFFFFFFFFF00000ULL, 0u, 1u, 1u, 64ULL * kMiB).valid);
    EXPECT_FALSE(pci::detail::PlanEcamWindow(0x00000000E0001000ULL, 0u, 0u, 15u, 64ULL * kMiB).valid);
    EXPECT_FALSE(pci::detail::PlanEcamWindow(0x0000000000080000ULL, 0u, 0u, 0u, 64ULL * kMiB).valid);
    EXPECT_FALSE(pci::detail::PlanEcamWindow(0x000FFFFFFF000000ULL, 0u, 0u, 31u, 64ULL * kMiB).valid);
    EXPECT_FALSE(pci::detail::PlanEcamWindow((1ULL << 52u) - kMiB, 0u, 0u, 1u, 64ULL * kMiB).valid);

    const auto good = pci::detail::PlanEcamWindow(0xE0000000ULL, 0u, 0u, 15u, 64ULL * kMiB);
    EXPECT_TRUE(good.valid);
    EXPECT_EQ(good.phys_base, 0xE0000000ULL);
    EXPECT_EQ(good.map_bytes, 16ULL * kMiB);
}

void TestMapMcfgRecordRequiresReservedOutsideRam()
{
    const MmapSpec map[] = {
        {0x0000000000000000ULL, 0x00000000000A0000ULL, mm::kMmapTypeAvailable},
        {0x0000000000100000ULL, 0x000000001FF00000ULL, mm::kMmapTypeAvailable},
        {0x00000000E0000000ULL, 0x0000000010000000ULL, mm::kMmapTypeReserved},
    };
    BuildMb2Snapshot(map, 3u);

    // 1. MCFG pointing into system RAM must be refused.
    pci::ResetPciGlobals();
    u64 budget = pci::kMaxEcamTotalBytes;
    const acpi::McfgRecord ram_rec{0x0000000010000000ULL, 0u, 0u, 15u};
    pci::MapMcfgRecord(ram_rec, budget);
    EXPECT_EQ(g_map_mmio_calls, 0u);
    EXPECT_EQ(pci::g_ecam_window_count, 0u);

    // 2. MCFG in unlisted hole (not E820 Reserved) must be refused.
    pci::ResetPciGlobals();
    budget = pci::kMaxEcamTotalBytes;
    const acpi::McfgRecord hole_rec{0x0000000090000000ULL, 0u, 0u, 15u};
    pci::MapMcfgRecord(hole_rec, budget);
    EXPECT_EQ(g_map_mmio_calls, 0u);
    EXPECT_EQ(pci::g_ecam_window_count, 0u);

    // 3. MCFG extending past E820 Reserved end (0xEF000000 + 32 MiB > 0xF0000000) refused.
    pci::ResetPciGlobals();
    budget = pci::kMaxEcamTotalBytes;
    const acpi::McfgRecord partial_rec{0x00000000EF000000ULL, 0u, 0u, 31u};
    pci::MapMcfgRecord(partial_rec, budget);
    EXPECT_EQ(g_map_mmio_calls, 0u);
    EXPECT_EQ(pci::g_ecam_window_count, 0u);

    // 4. Valid MCFG fully inside E820 Reserved maps cleanly.
    pci::ResetPciGlobals();
    budget = pci::kMaxEcamTotalBytes;
    const acpi::McfgRecord ok_rec{0x00000000E0000000ULL, 0u, 0u, 15u};
    pci::MapMcfgRecord(ok_rec, budget);
    EXPECT_EQ(g_map_mmio_calls, 1u);
    EXPECT_EQ(g_last_map_mmio_phys, 0xE0000000ULL);
    EXPECT_EQ(pci::g_ecam_window_count, 1u);

    // 5. Missing Multiboot2 snapshot fails closed.
    g_mb2_present = false;
    pci::ResetPciGlobals();
    budget = pci::kMaxEcamTotalBytes;
    pci::MapMcfgRecord(ok_rec, budget);
    EXPECT_EQ(g_map_mmio_calls, 0u);
    EXPECT_EQ(pci::g_ecam_window_count, 0u);
}

void TestMsixTableRejectsRamPeerBarEcamAndWrap()
{
    const MmapSpec map[] = {
        {0x0000000000000000ULL, 0x00000000000A0000ULL, mm::kMmapTypeAvailable},
        {0x0000000000100000ULL, 0x000000001FA00000ULL, mm::kMmapTypeAvailable},
        {0x000000001FB7F000ULL, 0x0000000000080000ULL, mm::kMmapTypeAcpiNvs},
        {0x00000000E0000000ULL, 0x0000000010000000ULL, mm::kMmapTypeReserved},
    };
    BuildMb2Snapshot(map, 4u);

    const pci::DeviceAddress dev_a{.bus = 0, .device = 3, .function = 0, ._pad = 0};
    const pci::DeviceAddress dev_b{.bus = 0, .device = 2, .function = 0, ._pad = 0};
    pci::MsixInfo info{};
    info.cap_offset = 0x50u;
    info.table_bir = 1u;
    info.table_offset = 0x1000u;
    info.table_size = 4u;

    // 1. Hostile MSI-X BAR pointing into Available RAM (db:s15:00 exact trigger).
    pci::ResetPciGlobals();
    g_fake_bar = pci::Bar{0x00200000ULL, 0x4000ULL, false, false, false, false};
    auto r_ram = pci::MapMsixTable(dev_a, info);
    EXPECT_FALSE(r_ram.has_value());
    EXPECT_EQ(g_map_mmio_shared_calls, 0u);

    // 2. Hostile BAR pointing into ACPI NVS.
    pci::ResetPciGlobals();
    g_fake_bar = pci::Bar{0x1FB80000ULL, 0x4000ULL, false, false, false, false};
    EXPECT_FALSE(pci::MapMsixTable(dev_a, info).has_value());
    EXPECT_EQ(g_map_mmio_shared_calls, 0u);

    // 3. Unprogrammed BAR (address == 0) and low-1MiB BAR.
    pci::ResetPciGlobals();
    g_fake_bar = pci::Bar{0ULL, 0x4000ULL, false, true, true, false};
    EXPECT_FALSE(pci::MapMsixTable(dev_a, info).has_value());
    g_fake_bar = pci::Bar{0x00080000ULL, 0x4000ULL, false, false, false, false};
    EXPECT_FALSE(pci::MapMsixTable(dev_a, info).has_value());
    EXPECT_EQ(g_map_mmio_shared_calls, 0u);

    // 4. Hostile BAR overlapping another PCI device's enumerated BAR.
    pci::ResetPciGlobals();
    const pci::Bar peer_bar{0xFEB00000ULL, 0x4000ULL, false, false, false, false};
    pci::SeedEnumeratedDevice(dev_b, 0x1B36u, 0x0010u, 0u, peer_bar);
    g_fake_bar = peer_bar;
    EXPECT_FALSE(pci::MapMsixTable(dev_a, info).has_value());
    EXPECT_EQ(g_map_mmio_shared_calls, 0u);

    // 5. Hostile BAR overlapping another BAR slot on the same device.
    pci::ResetPciGlobals();
    const pci::Bar own_bar0{0xFEB10000ULL, 0x4000ULL, false, false, false, false};
    pci::SeedEnumeratedDevice(dev_a, 0x1AF4u, 0x1041u, 0u, own_bar0);
    pci::SeedEnumeratedDevice(dev_a, 0x1AF4u, 0x1041u, 1u, own_bar0);
    g_fake_bar = own_bar0;
    EXPECT_FALSE(pci::MapMsixTable(dev_a, info).has_value());
    EXPECT_EQ(g_map_mmio_shared_calls, 0u);

    // 6. Hostile BAR overlapping a mapped ECAM window.
    pci::ResetPciGlobals();
    pci::g_ecam_windows[0] = pci::EcamWindow{0xE0000000ULL, g_fake_mmio, 0u, 0u, 15u};
    pci::g_ecam_window_count = 1u;
    g_fake_bar = pci::Bar{0xE0100000ULL, 0x4000ULL, false, false, false, false};
    EXPECT_FALSE(pci::MapMsixTable(dev_a, info).has_value());
    EXPECT_EQ(g_map_mmio_shared_calls, 0u);

    // 7. Post-enumeration BAR mutation (enumerated at 0xFEB10000, live returns 0xFEB20000).
    pci::ResetPciGlobals();
    const pci::Bar enum_bar{0xFEB10000ULL, 0x4000ULL, false, false, false, false};
    pci::SeedEnumeratedDevice(dev_a, 0x1AF4u, 0x1041u, 1u, enum_bar);
    g_fake_bar = pci::Bar{0xFEB20000ULL, 0x4000ULL, false, false, false, false};
    EXPECT_FALSE(pci::MapMsixTable(dev_a, info).has_value());
    EXPECT_EQ(g_map_mmio_shared_calls, 0u);

    // 8. Valid MSI-X BAR in PCI MMIO hole succeeds.
    pci::ResetPciGlobals();
    const pci::Bar valid_bar{0xFEB10000ULL, 0x4000ULL, false, false, false, false};
    pci::SeedEnumeratedDevice(dev_b, 0x1B36u, 0x0010u, 0u, peer_bar);
    pci::SeedEnumeratedDevice(dev_a, 0x1AF4u, 0x1041u, 1u, valid_bar);
    g_fake_bar = valid_bar;
    auto r_ok = pci::MapMsixTable(dev_a, info);
    EXPECT_TRUE(r_ok.has_value());
    EXPECT_EQ(g_map_mmio_shared_calls, 1u);
    EXPECT_EQ(g_last_shared_phys, 0xFEB11000ULL);
    EXPECT_EQ(g_last_shared_bytes, 64ULL);

    // 9. PciMsixFind rejects cap offsets < 0x40 or > 0xF4 (u8 wrap into header 0x00/0x04).
    pci::ResetPciGlobals();
    g_fake_cap_offset = 0xFCu;
    pci::MsixInfo found{};
    EXPECT_FALSE(pci::PciMsixFind(dev_a, &found));
    EXPECT_EQ(g_cfg_reads, 0u);
    g_fake_cap_offset = 0x10u;
    EXPECT_FALSE(pci::PciMsixFind(dev_a, &found));
    EXPECT_EQ(g_cfg_reads, 0u);
}

} // namespace

int main()
{
    TestMcfgOverflowAndAlignmentRejected();
    TestMapMcfgRecordRequiresReservedOutsideRam();
    TestMsixTableRejectsRamPeerBarEcamAndWrap();
    return ::duetos_host_test::finish_main("test_dp_pci_msix_mcfg_bounds");
}
