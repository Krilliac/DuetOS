// DuetOS — Wave 25 Track 15 host unit tests (Storage & USB Depth):
//   - kernel/drivers/storage/nvme_ns.h     (CNS=0x02 NvmeParseActiveNsList, DSM/TRIM range
//                                           formatting & command builder + no-disk-write refusal)
//   - kernel/drivers/storage/nvme_quirks.h (2016-2026 APST/HMB quirk descriptors,
//                                           NvmeLookupQuirk, NvmeHmbRecommendedBytes)
//   - kernel/drivers/storage/nvme.h        (public NVMe surface)
//   - kernel/drivers/storage/ahci.h        (SATA NCQ READ/WRITE FPDMA QUEUED FIS builder,
//                                           32-slot AhciNcqTracker, AhciPortLinkEvent / COMRESET)
//   - kernel/drivers/storage/raid.h        (RAID-1 degraded-read & mirror consistency,
//                                           RAID-5 parity compute/verify & degraded XOR recovery)
//   - kernel/drivers/usb/uas.h             (UasTransportQueue stream tags, ReadReady/WriteReady,
//                                           Sense/Response matching, overlapped-tag, TMF abort)
//   - kernel/drivers/usb/msc_scsi.{h,cpp}  (automatic UAS-vs-BBB protocol selector & UAS wiring)

#include "host_test_helper.h"

#include "core/boot_safety_policy.h"
#include "drivers/storage/ahci.h"
#include "drivers/storage/nvme.h"
#include "drivers/storage/nvme_ns.h"
#include "drivers/storage/nvme_quirks.h"
#include "drivers/storage/raid.h"
#include "drivers/usb/msc_scsi.h"
#include "drivers/usb/uas.h"

#include <cstring>

namespace
{

using namespace duetos;
using namespace duetos::drivers::storage;

void WriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void WriteLe64(u8* p, u64 v)
{
    for (u32 i = 0u; i < 8u; ++i)
    {
        p[i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
    }
}

u32 ReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 ReadLe64(const u8* p)
{
    u64 v = 0ULL;
    for (u32 i = 0u; i < 8u; ++i)
    {
        v |= static_cast<u64>(p[i]) << (i * 8u);
    }
    return v;
}

// ---------------------------------------------------------------------------
// 1. NVMe CNS=0x02 Active Namespace List + Multi-NS Identify
// ---------------------------------------------------------------------------
void TestNvmeActiveNsList()
{
    u8 page[kNvmeIdentifyPageBytes] = {};
    u32 nsids[kNvmeMaxNamespaces] = {};
    u32 total_seen = 99u;

    // Null / empty / short-buffer fail-closed checks.
    EXPECT_EQ(NvmeParseActiveNsList(nullptr, sizeof(page), nsids, kNvmeMaxNamespaces, &total_seen), 0u);
    EXPECT_EQ(total_seen, 0u);
    EXPECT_EQ(NvmeParseActiveNsList(page, 3u, nsids, kNvmeMaxNamespaces, &total_seen), 0u);
    EXPECT_EQ(NvmeParseActiveNsList(page, sizeof(page), nullptr, kNvmeMaxNamespaces, &total_seen), 0u);
    EXPECT_EQ(NvmeParseActiveNsList(page, sizeof(page), nsids, 0u, &total_seen), 0u);
    EXPECT_EQ(NvmeParseActiveNsList(page, sizeof(page), nsids, kNvmeMaxNamespaces, &total_seen), 0u);

    // Multi-namespace list alongside NSID 1, with broadcast skip, duplicate skip,
    // and hard stop at first zero entry (trailing 77/88 must be ignored).
    const u32 entries[] = {1u, 2u, kNvmeBroadcastNsid, 5u, 2u, 9u, 1u, 14u, 0u, 77u, 88u};
    for (u32 i = 0u; i < sizeof(entries) / sizeof(entries[0]); ++i)
    {
        WriteLe32(page + static_cast<usize>(i) * 4u, entries[i]);
    }

    const u32 count = NvmeParseActiveNsList(page, sizeof(page), nsids, kNvmeMaxNamespaces, &total_seen);
    EXPECT_EQ(count, 5u);
    EXPECT_EQ(total_seen, 5u);
    EXPECT_EQ(nsids[0], 1u);
    EXPECT_EQ(nsids[1], 2u);
    EXPECT_EQ(nsids[2], 5u);
    EXPECT_EQ(nsids[3], 9u);
    EXPECT_EQ(nsids[4], 14u);

    // Cap smaller than list length reports truncation accurately via total_seen.
    u32 small_nsids[2] = {};
    const u32 capped = NvmeParseActiveNsList(page, sizeof(page), small_nsids, 2u, &total_seen);
    EXPECT_EQ(capped, 2u);
    EXPECT_EQ(total_seen, 5u);
    EXPECT_EQ(small_nsids[0], 1u);
    EXPECT_EQ(small_nsids[1], 2u);

    // Partial buffer length (12 bytes = 3 entries: 1, 2, broadcast -> 2 valid).
    const u32 partial = NvmeParseActiveNsList(page, 12u, nsids, kNvmeMaxNamespaces, &total_seen);
    EXPECT_EQ(partial, 2u);
    EXPECT_EQ(total_seen, 2u);
    EXPECT_EQ(nsids[0], 1u);
    EXPECT_EQ(nsids[1], 2u);

    // 3-arg full-page convenience overload matches exactly.
    EXPECT_EQ(NvmeParseActiveNsList(page, nsids, kNvmeMaxNamespaces), 5u);

    // Multi-namespace Identify (CNS=0x00) decode for NSID 1 (512B) and NSID 2 (4096B).
    u8 id_ns1[kNvmeIdentifyPageBytes] = {};
    WriteLe64(id_ns1 + 0u, 1024000ULL);
    WriteLe64(id_ns1 + 8u, 1024000ULL);
    id_ns1[26u] = 0u;
    id_ns1[128u + 2u] = 9u; // 512 B
    NvmeNamespaceDesc desc1{};
    EXPECT_TRUE(NvmeParseIdentifyNamespace(nsids[0], id_ns1, &desc1));
    EXPECT_TRUE(desc1.active);
    EXPECT_EQ(desc1.nsid, 1u);
    EXPECT_EQ(desc1.sector_size, 512u);

    u8 id_ns2[kNvmeIdentifyPageBytes] = {};
    WriteLe64(id_ns2 + 0u, 512000ULL);
    WriteLe64(id_ns2 + 8u, 512000ULL);
    id_ns2[26u] = 1u;
    id_ns2[128u + 4u + 2u] = 12u; // 4096 B
    NvmeNamespaceDesc desc2{};
    EXPECT_TRUE(NvmeParseIdentifyNamespace(nsids[1], id_ns2, &desc2));
    EXPECT_TRUE(desc2.active);
    EXPECT_EQ(desc2.nsid, 2u);
    EXPECT_EQ(desc2.sector_size, 4096u);
}

// ---------------------------------------------------------------------------
// 2. NVMe Dataset Management / TRIM Range Formatter & Command Builder
// ---------------------------------------------------------------------------
void TestNvmeDsmTrim()
{
    constexpr u64 kNsSectors = 100000ULL;
    const NvmeDsmRange ranges[3] = {
        {0x00000001u, 64u, 100u},
        {0x00000000u, 256u, 5000u},
        {0x00000004u, 1000u, 99000u}, // ends exactly at kNsSectors
    };

    u8 wire[kNvmeIdentifyPageBytes] = {};
    usize wire_bytes = 0u;
    NvmeDsmCommand cmd{};

    // Happy path: format 3 ranges and build DSM TRIM command.
    EXPECT_TRUE(NvmeFormatDsmRanges(ranges, 3u, kNsSectors, /*no_disk_write=*/false, /*read_only=*/false, wire,
                                    sizeof(wire), &wire_bytes));
    EXPECT_EQ(wire_bytes, 3u * kNvmeDsmRangeWireBytes);
    EXPECT_EQ(ReadLe32(wire + 0u), 0x00000001u);
    EXPECT_EQ(ReadLe32(wire + 4u), 64u);
    EXPECT_EQ(ReadLe64(wire + 8u), 100ULL);
    EXPECT_EQ(ReadLe32(wire + 16u), 0u);
    EXPECT_EQ(ReadLe32(wire + 20u), 256u);
    EXPECT_EQ(ReadLe64(wire + 24u), 5000ULL);
    EXPECT_EQ(ReadLe32(wire + 32u), 0x00000004u);
    EXPECT_EQ(ReadLe32(wire + 36u), 1000u);
    EXPECT_EQ(ReadLe64(wire + 40u), 99000ULL);

    EXPECT_TRUE(NvmeBuildDsmTrimCommand(/*nsid=*/1u, kNsSectors, ranges, 3u, /*range_buf_phys=*/0x00200000ULL,
                                        /*no_disk_write=*/false, /*read_only=*/false, &cmd));
    EXPECT_TRUE(cmd.valid);
    EXPECT_EQ(cmd.cdw0, static_cast<u32>(kNvmeIoOpDatasetManagement));
    EXPECT_EQ(cmd.nsid, 1u);
    EXPECT_EQ(cmd.prp1, 0x00200000ULL);
    EXPECT_EQ(cmd.prp2, 0ULL);
    EXPECT_EQ(cmd.cdw10, 2u); // NR = 3 - 1 = 2
    EXPECT_EQ(cmd.cdw11, kNvmeDsmAttrDeallocate);
    EXPECT_EQ(cmd.range_count, 3u);

    // Optional IDR/IDW flags combine cleanly with AD (1<<2).
    EXPECT_TRUE(NvmeBuildDsmTrimCommand(2u, kNsSectors, ranges, 3u, 0x00200000ULL, false, false, &cmd,
                                        kNvmeDsmAttrIdr | kNvmeDsmAttrIdw));
    EXPECT_EQ(cmd.cdw11, kNvmeDsmAttrDeallocate | kNvmeDsmAttrIdr | kNvmeDsmAttrIdw);
    // Reserved attribute bits in CDW11 rejected.
    EXPECT_FALSE(NvmeBuildDsmTrimCommand(2u, kNsSectors, ranges, 3u, 0x00200000ULL, false, false, &cmd, 1u << 5u));
    EXPECT_FALSE(cmd.valid);

    // Strict no-disk-write and read-only refusal (including BootNoDiskWrite() policy).
    ::duetos::core::BootSafetyPolicyInit("no-disk-write=1");
    EXPECT_TRUE(::duetos::core::BootNoDiskWrite());
    EXPECT_FALSE(NvmeFormatDsmRanges(ranges, 3u, kNsSectors, ::duetos::core::BootNoDiskWrite(), false, wire,
                                     sizeof(wire), &wire_bytes));
    EXPECT_EQ(wire_bytes, 0u);
    EXPECT_FALSE(NvmeBuildDsmTrimCommand(1u, kNsSectors, ranges, 3u, 0x00200000ULL, ::duetos::core::BootNoDiskWrite(),
                                         false, &cmd));
    EXPECT_FALSE(cmd.valid);
    ::duetos::core::BootSafetyPolicyInit("");
    EXPECT_FALSE(::duetos::core::BootNoDiskWrite());

    EXPECT_FALSE(
        NvmeFormatDsmRanges(ranges, 3u, kNsSectors, false, /*read_only=*/true, wire, sizeof(wire), &wire_bytes));
    EXPECT_FALSE(NvmeBuildDsmTrimCommand(1u, kNsSectors, ranges, 3u, 0x00200000ULL, false, /*read_only=*/true, &cmd));
    EXPECT_FALSE(cmd.valid);

    // Capacity overflow, zero-length range, and u64 wraparound refusal.
    const NvmeDsmRange overflow_cap = {0u, 1001u, 99000u};
    EXPECT_FALSE(NvmeFormatDsmRanges(&overflow_cap, 1u, kNsSectors, false, false, wire, sizeof(wire), &wire_bytes));
    EXPECT_FALSE(NvmeBuildDsmTrimCommand(1u, kNsSectors, &overflow_cap, 1u, 0x00200000ULL, false, false, &cmd));

    const NvmeDsmRange start_oob = {0u, 1u, kNsSectors};
    EXPECT_FALSE(NvmeBuildDsmTrimCommand(1u, kNsSectors, &start_oob, 1u, 0x00200000ULL, false, false, &cmd));

    const NvmeDsmRange zero_len = {0u, 0u, 10u};
    EXPECT_FALSE(NvmeBuildDsmTrimCommand(1u, kNsSectors, &zero_len, 1u, 0x00200000ULL, false, false, &cmd));

    const NvmeDsmRange wrap_u64 = {0u, 16u, ~0ULL - 4ULL};
    EXPECT_FALSE(NvmeBuildDsmTrimCommand(1u, ~0ULL, &wrap_u64, 1u, 0x00200000ULL, false, false, &cmd));

    // Invalid NSID, zero PRP1, empty/oversized range count, short output buffer.
    EXPECT_FALSE(NvmeBuildDsmTrimCommand(0u, kNsSectors, ranges, 1u, 0x00200000ULL, false, false, &cmd));
    EXPECT_FALSE(
        NvmeBuildDsmTrimCommand(kNvmeBroadcastNsid, kNsSectors, ranges, 1u, 0x00200000ULL, false, false, &cmd));
    EXPECT_FALSE(NvmeBuildDsmTrimCommand(1u, kNsSectors, ranges, 1u, 0u, false, false, &cmd));
    EXPECT_FALSE(NvmeBuildDsmTrimCommand(1u, kNsSectors, ranges, 0u, 0x00200000ULL, false, false, &cmd));
    EXPECT_FALSE(
        NvmeBuildDsmTrimCommand(1u, kNsSectors, ranges, kNvmeDsmMaxRanges + 1u, 0x00200000ULL, false, false, &cmd));
    EXPECT_FALSE(NvmeFormatDsmRanges(ranges, 3u, kNsSectors, false, false, wire, 47u, &wire_bytes));

    // Max 256 ranges fit cleanly into one 4 KiB page with CDW10 = 255.
    NvmeDsmRange full_ranges[kNvmeDsmMaxRanges] = {};
    for (u32 i = 0u; i < kNvmeDsmMaxRanges; ++i)
    {
        full_ranges[i] = NvmeDsmRange{0u, 4u, static_cast<u64>(i) * 8ULL};
    }
    EXPECT_TRUE(
        NvmeFormatDsmRanges(full_ranges, kNvmeDsmMaxRanges, kNsSectors, false, false, wire, sizeof(wire), &wire_bytes));
    EXPECT_EQ(wire_bytes, 4096u);
    EXPECT_TRUE(
        NvmeBuildDsmTrimCommand(1u, kNsSectors, full_ranges, kNvmeDsmMaxRanges, 0x00300000ULL, false, false, &cmd));
    EXPECT_EQ(cmd.cdw10, 255u);
}

// ---------------------------------------------------------------------------
// 3. NVMe APST & HMB Quirk Table + NvmeLookupQuirk / NvmeHmbRecommendedBytes
// ---------------------------------------------------------------------------
void TestNvmeQuirksAndHmb()
{
    // Verify 2016-2026 consumer NVMe SSD families via NvmeLookupQuirk.
    const NvmeQuirkMatch s970 = NvmeLookupQuirk(kNvmeVidSamsung, 0xA808u);
    const NvmeQuirkMatch s980 = NvmeLookupQuirk(kNvmeVidSamsung, 0xA809u);
    const NvmeQuirkMatch s990p = NvmeLookupQuirk(kNvmeVidSamsung, 0xA80Cu);
    const NvmeQuirkMatch s990e = NvmeLookupQuirk(kNvmeVidSamsung, 0xA80Du);
    const NvmeQuirkMatch sn770 = NvmeLookupQuirk(kNvmeVidWdSandisk, 0x5017u);
    const NvmeQuirkMatch sn850x = NvmeLookupQuirk(kNvmeVidWdSandisk, 0x5030u);
    const NvmeQuirkMatch cp3 = NvmeLookupQuirk(kNvmeVidCrucialMicron, 0x540Au);
    const NvmeQuirkMatch cp5 = NvmeLookupQuirk(kNvmeVidCrucialMicron, 0x5403u);
    const NvmeQuirkMatch ct500 = NvmeLookupQuirk(kNvmeVidCrucialMicron, 0x5415u);
    const NvmeQuirkMatch p31 = NvmeLookupQuirk(kNvmeVidSkHynix, 0x174Au);
    const NvmeQuirkMatch p41 = NvmeLookupQuirk(kNvmeVidSkHynix, 0x1959u);
    const NvmeQuirkMatch e18 = NvmeLookupQuirk(kNvmeVidPhison, 0x5018u);
    const NvmeQuirkMatch e26 = NvmeLookupQuirk(kNvmeVidPhison, 0x5026u);
    const NvmeQuirkMatch kc3000 = NvmeLookupQuirk(kNvmeVidKingston, 0x5013u);

    EXPECT_TRUE(s970.matched && (s970.flags & kNvmeQuirkDisableApst) != 0u);
    EXPECT_TRUE(s980.matched && (s980.flags & kNvmeQuirkDisableHmb) != 0u);
    EXPECT_TRUE(s990p.matched && (s990p.flags & kNvmeQuirkForcePmActive) != 0u);
    EXPECT_TRUE(s990e.matched && (s990e.flags & kNvmeQuirkCapHmb) != 0u);
    EXPECT_TRUE(sn770.matched && (sn770.flags & kNvmeQuirkDisableHmb) != 0u);
    EXPECT_TRUE(sn850x.matched && (sn850x.flags & kNvmeQuirkDisableApst) != 0u);
    EXPECT_TRUE(cp3.matched && (cp3.flags & kNvmeQuirkCapHmb) != 0u);
    EXPECT_TRUE(cp5.matched && (cp5.flags & kNvmeQuirkApstMaxLatency) != 0u);
    EXPECT_TRUE(ct500.matched && (ct500.flags & kNvmeQuirkApstMaxLatency) != 0u);
    EXPECT_EQ(ct500.apst_max_latency_us, 25000u);
    EXPECT_TRUE(p31.matched && (p31.flags & kNvmeQuirkApstMaxLatency) != 0u);
    EXPECT_TRUE(p41.matched && (p41.flags & kNvmeQuirkNoSanitize) != 0u);
    EXPECT_TRUE(e18.matched && e18.max_queue_depth == 32u);
    EXPECT_TRUE(e26.matched && e26.max_queue_depth == 32u);
    EXPECT_TRUE(kc3000.matched && (kc3000.flags & kNvmeQuirkDisableApst) != 0u);
    EXPECT_EQ(kc3000.max_queue_depth, 32u);

    // OEM model-string fallbacks for Crucial T500 and Kingston KC3000.
    const NvmeQuirkMatch oem_t500 = NvmeLookupQuirk(0x1111u, 0x2222u, "CT2000T500SSD8");
    EXPECT_TRUE(oem_t500.matched);
    EXPECT_EQ(oem_t500.apst_max_latency_us, 25000u);

    const NvmeQuirkMatch oem_kc3000 = NvmeLookupQuirk(0x1111u, 0x2222u, "KINGSTON SKC3000D2048G");
    EXPECT_TRUE(oem_kc3000.matched);
    EXPECT_TRUE((oem_kc3000.flags & kNvmeQuirkNoSanitize) != 0u);

    // QEMU NVMe controller remains quirk-free.
    const NvmeQuirkMatch qemu = NvmeLookupQuirk(0x1B36u, 0x0010u, "QEMU NVMe Ctrl");
    EXPECT_FALSE(qemu.matched);
    EXPECT_EQ(qemu.flags, kNvmeQuirkNone);

    // HMB sizing recommendations via NvmeHmbRecommendedBytes.
    NvmeControllerCaps hmb_caps{};
    hmb_caps.hmb_supported = true;
    hmb_caps.hmb_preferred_pages = 32768u; // 128 MiB preferred
    hmb_caps.hmb_min_pages = 4096u;        // 16 MiB minimum
    hmb_caps.hmb_preferred_bytes = 128ULL * 1024ULL * 1024ULL;
    hmb_caps.hmb_min_bytes = 16ULL * 1024ULL * 1024ULL;
    hmb_caps.apst_supported = true;

    // WD SN770 & Samsung 980 disable HMB fail-closed (returns 0).
    EXPECT_EQ(NvmeHmbRecommendedBytes(hmb_caps, sn770, 256ULL * 1024ULL * 1024ULL), 0ULL);
    EXPECT_EQ(NvmeHmbRecommendedBytes(hmb_caps, s980, 256ULL * 1024ULL * 1024ULL), 0ULL);

    // Crucial P3 caps 128 MiB HMPRE down to 64 MiB even with 256 MiB host budget.
    EXPECT_EQ(NvmeHmbRecommendedBytes(hmb_caps, cp3, 256ULL * 1024ULL * 1024ULL), 64ULL * 1024ULL * 1024ULL);

    // Host budget smaller than HMPRE clamps cleanly to 4 KiB page alignment.
    EXPECT_EQ(NvmeHmbRecommendedBytes(hmb_caps, cp3, (32ULL * 1024ULL * 1024ULL) + 123u), 32ULL * 1024ULL * 1024ULL);

    // Host budget below HMMIN fails closed to 0 (never under-allocate HMB).
    EXPECT_EQ(NvmeHmbRecommendedBytes(hmb_caps, cp3, 8ULL * 1024ULL * 1024ULL), 0ULL);

    // Controller without HMB support returns 0.
    NvmeControllerCaps no_hmb{};
    EXPECT_EQ(NvmeHmbRecommendedBytes(no_hmb, qemu), 0ULL);

    EXPECT_TRUE(NvmeApstShouldDisable(hmb_caps, qemu));
    EXPECT_TRUE(NvmeApstShouldDisable(no_hmb, kc3000));
    EXPECT_FALSE(NvmeApstShouldDisable(no_hmb, qemu));
}

// ---------------------------------------------------------------------------
// 4. AHCI SATA NCQ FIS Builder, 32-Slot Tracker, & Port Link / COMRESET Plan
// ---------------------------------------------------------------------------
void TestAhciNcqAndHotplug()
{
    constexpr u64 kDriveSectors = 0x0000000200000000ULL; // > 4 Gi sectors (48-bit LBA)
    const u64 test_lba = 0x0000000123456789ULL;

    // 4a. READ_FPDMA_QUEUED (0x60) FIS wire encoding.
    AhciNcqFis fis{};
    EXPECT_TRUE(AhciBuildNcqFis(/*is_write=*/false, /*tag=*/17u, test_lba, /*sector_count=*/0x0104u,
                                /*no_disk_write=*/true, &fis, kDriveSectors, /*fua=*/true, /*priority=*/2u,
                                /*pm_port=*/3u));
    EXPECT_EQ(fis.fis_type, kAhciFisTypeRegH2d);
    EXPECT_EQ(fis.pmport_c, static_cast<u8>(0x80u | 3u));
    EXPECT_EQ(fis.command, kAtaCmdReadFpdmaQueued);
    EXPECT_EQ(fis.featurel, 0x04u); // sector count low byte
    EXPECT_EQ(fis.featureh, 0x01u); // sector count high byte
    EXPECT_EQ(fis.lba0, 0x89u);
    EXPECT_EQ(fis.lba1, 0x67u);
    EXPECT_EQ(fis.lba2, 0x45u);
    EXPECT_EQ(fis.lba3, 0x23u);
    EXPECT_EQ(fis.lba4, 0x01u);
    EXPECT_EQ(fis.lba5, 0x00u);
    EXPECT_EQ(fis.device, 0xC0u);                      // LBA bit 6 + FUA bit 7
    EXPECT_EQ(fis.countl, static_cast<u8>(17u << 3u)); // NCQ tag in bits 7:3
    EXPECT_EQ(fis.counth, static_cast<u8>(2u << 6u));  // priority in bits 7:6

    // 4b. WRITE_FPDMA_QUEUED (0x61) strictly refused under no-disk-write.
    EXPECT_FALSE(AhciBuildNcqFis(/*is_write=*/true, 0u, 100u, 8u, /*no_disk_write=*/true, &fis, kDriveSectors));
    EXPECT_EQ(fis.command, 0u);
    EXPECT_TRUE(AhciBuildNcqFis(/*is_write=*/true, 5u, 100u, 8u, /*no_disk_write=*/false, &fis, kDriveSectors));
    EXPECT_EQ(fis.command, kAtaCmdWriteFpdmaQueued);
    EXPECT_EQ(fis.countl, static_cast<u8>(5u << 3u));

    // Invalid parameters rejected fail-closed.
    EXPECT_FALSE(AhciBuildNcqFis(false, 32u, 0u, 1u, false, &fis, kDriveSectors));                // tag >= 32
    EXPECT_FALSE(AhciBuildNcqFis(false, 0u, 0u, 0u, false, &fis, kDriveSectors));                 // 0 sectors
    EXPECT_FALSE(AhciBuildNcqFis(false, 0u, kAhciLba48Limit, 1u, false, &fis));                   // > 48-bit LBA
    EXPECT_FALSE(AhciBuildNcqFis(false, 0u, kDriveSectors - 2u, 4u, false, &fis, kDriveSectors)); // capacity overflow
    EXPECT_FALSE(AhciBuildNcqFis(false, 0u, 0u, 1u, false, &fis, kDriveSectors, false, 3u));      // priority > 2

    // READ LOG EXT (0x2F) Log Page 0x10 error-log clear FIS.
    EXPECT_TRUE(AhciBuildNcqErrorLogFis(&fis, 0u));
    EXPECT_EQ(fis.command, kAtaCmdReadLogExt);
    EXPECT_EQ(fis.lba0, kAtaLogNcqCommandError);
    EXPECT_EQ(fis.countl, 1u);

    // 4c. 32-slot AhciNcqTracker lifecycle.
    AhciNcqTracker tracker{};
    tracker.Init(32u, /*no_disk_write_enabled=*/true);
    EXPECT_EQ(tracker.InFlightCount(), 0u);

    // Write refused while no-disk-write active; read succeeds.
    u8 tag = 0xFFu;
    EXPECT_FALSE(tracker.Allocate(/*is_write=*/true, 10u, 4u, 1000u, &tag, &fis, kDriveSectors));
    EXPECT_EQ(tracker.write_refused_count, 1u);
    EXPECT_EQ(tracker.InFlightCount(), 0u);

    tracker.SetNoDiskWrite(false);
    // Fill all 32 slots.
    for (u32 i = 0u; i < 32u; ++i)
    {
        EXPECT_TRUE(tracker.Allocate((i & 1u) != 0u, static_cast<u64>(i) * 8ULL, 8u, 1000u + i * 10u, &tag, &fis,
                                     kDriveSectors));
        EXPECT_EQ(tag, static_cast<u8>(i));
    }
    EXPECT_EQ(tracker.InFlightCount(), 32u);
    EXPECT_EQ(tracker.active_mask, 0xFFFFFFFFu);

    // 33rd allocation fails cleanly when full.
    EXPECT_FALSE(tracker.Allocate(false, 999u, 1u, 2000u, &tag, &fis, kDriveSectors));

    // Complete slots 0..15 via PxSACT bitmap clear (hw_sact keeps bits 16..31 set).
    const u32 done_mask = tracker.CompleteBySact(0xFFFF0000u);
    EXPECT_EQ(done_mask, 0x0000FFFFu);
    EXPECT_EQ(tracker.InFlightCount(), 16u);
    EXPECT_EQ(tracker.completed_count, 16u);

    // Timeout abort: slots 16..20 submitted at 1160..1200 ms; with now=6200 ms and
    // timeout=5000 ms, slots with submit_ms <= 1200 (16..20) time out!
    const u32 to_mask = tracker.AbortTimedOut(/*now_ms=*/6200u, /*timeout_ms=*/5000u);
    EXPECT_EQ(to_mask, 0x001F0000u); // bits 16, 17, 18, 19, 20
    EXPECT_TRUE(tracker.error_log_pending);
    EXPECT_EQ(tracker.timeout_count, 5u);

    // While error_log_pending is latched, new allocations are fenced off.
    EXPECT_FALSE(tracker.Allocate(false, 500u, 1u, 6300u, &tag, &fis, kDriveSectors));

    // Clearing NCQ error log (page 0x10) un-fences tracker and clears remaining slots.
    const u32 cleared_mask = tracker.ClearErrorLog(/*failed_tag=*/16u, true);
    EXPECT_EQ(cleared_mask, 0xFFE00000u); // remaining 11 active slots (21..31)
    EXPECT_FALSE(tracker.error_log_pending);
    EXPECT_TRUE(tracker.last_failed_tag_valid);
    EXPECT_EQ(tracker.last_failed_tag, 16u);
    EXPECT_EQ(tracker.InFlightCount(), 0u);

    // Allocations work again immediately after error log clear.
    EXPECT_TRUE(tracker.Allocate(false, 42u, 2u, 7000u, &tag, &fis, kDriveSectors));
    EXPECT_EQ(tracker.InFlightCount(), 1u);

    // 4d. AhciPortLinkEvent (PxSSTS/PxSERR decode, surprise removal, COMRESET).
    // Healthy Gen3 active link.
    const AhciPortLinkEvent healthy = AhciEvaluatePortLinkEvent(true, 0x00000133u, 0u, tracker.active_mask);
    EXPECT_TRUE(healthy.link_up && healthy.phy_active);
    EXPECT_EQ(healthy.det, 3u);
    EXPECT_EQ(healthy.spd, 3u);
    EXPECT_EQ(healthy.ipm, 1u);
    EXPECT_EQ(static_cast<u8>(healthy.action), static_cast<u8>(AhciPortRecoveryAction::None));
    EXPECT_FALSE(healthy.abort_in_flight);

    // Slumber low-power link -> WakeFromLowPower.
    const AhciPortLinkEvent slumber = AhciEvaluatePortLinkEvent(true, 0x00000633u, 0u, 0u);
    EXPECT_TRUE(slumber.link_up && !slumber.phy_active);
    EXPECT_EQ(slumber.ipm, 6u);
    EXPECT_EQ(static_cast<u8>(slumber.action), static_cast<u8>(AhciPortRecoveryAction::WakeFromLowPower));

    // Surprise removal (DET=0, DIAG.N|DIAG.X) while 1 NCQ command is in flight.
    const AhciPortLinkEvent yank = AhciEvaluatePortLinkEvent(
        true, 0x00000000u, kAhciSerrDiagPhyRdyChange | kAhciSerrDiagExchanged, tracker.active_mask);
    EXPECT_FALSE(yank.link_up);
    EXPECT_TRUE(yank.phyrdy_changed && yank.device_exchanged);
    EXPECT_TRUE(yank.abort_in_flight && yank.stop_cmd_engine && yank.clear_serr_rw1c);
    EXPECT_FALSE(yank.issue_comreset);
    EXPECT_EQ(static_cast<u8>(yank.action), static_cast<u8>(AhciPortRecoveryAction::AbortAndDetach));
    const u32 aborted_on_yank = AhciApplyPortLinkEvent(&tracker, yank);
    EXPECT_NE(aborted_on_yank, 0u);
    EXPECT_EQ(tracker.InFlightCount(), 0u);

    // Fatal protocol error with device present -> AbortAndComreset.
    EXPECT_TRUE(tracker.Allocate(false, 88u, 4u, 8000u, &tag, &fis, kDriveSectors));
    const AhciPortLinkEvent fatal =
        AhciEvaluatePortLinkEvent(true, 0x00000133u, kAhciSerrErrProtocol, tracker.active_mask);
    EXPECT_TRUE(fatal.fatal_serr && fatal.abort_in_flight && fatal.stop_cmd_engine && fatal.issue_comreset);
    EXPECT_EQ(static_cast<u8>(fatal.action), static_cast<u8>(AhciPortRecoveryAction::AbortAndComreset));
    EXPECT_NE(AhciApplyPortLinkEvent(&tracker, fatal), 0u);
    EXPECT_EQ(tracker.InFlightCount(), 0u);

    // All-ones MMIO surprise-removal does NOT touch command engine or SERR.
    const AhciPortLinkEvent mmio_gone = AhciEvaluatePortLinkEvent(true, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000005u);
    EXPECT_TRUE(mmio_gone.mmio_gone && mmio_gone.abort_in_flight);
    EXPECT_FALSE(mmio_gone.stop_cmd_engine);
    EXPECT_FALSE(mmio_gone.clear_serr_rw1c);
    EXPECT_EQ(static_cast<u8>(mmio_gone.action), static_cast<u8>(AhciPortRecoveryAction::AbortAndDetach));

    // Offline port whose link returns (DET=3, IPM=1) -> ReprobeAndAttach.
    const AhciPortLinkEvent reinsert = AhciEvaluatePortLinkEvent(false, 0x00000133u, kAhciSerrDiagPhyRdyChange, 0u);
    EXPECT_EQ(static_cast<u8>(reinsert.action), static_cast<u8>(AhciPortRecoveryAction::ReprobeAndAttach));
}

// ---------------------------------------------------------------------------
// 5. RAID-1 Degraded-Read & Mirror Verify + RAID-5 Stripe Parity & Recovery
// ---------------------------------------------------------------------------
void TestRaid1AndRaid5Verification()
{
    // 5a. RAID-1 degraded-read planning & mirror consistency verification.
    const RaidMemberHealth r1_healthy[2] = {RaidMemberHealth::Online, RaidMemberHealth::Online};
    Raid1DegradedReadResult plan{};
    EXPECT_TRUE(Raid1PlanDegradedRead(r1_healthy, 2u, 1u, &plan));
    EXPECT_TRUE(plan.ok && !plan.degraded);
    EXPECT_EQ(plan.selected_member, 1u);
    EXPECT_EQ(plan.healthy_count, 2u);

    const RaidMemberHealth r1_degraded[2] = {RaidMemberHealth::Faulted, RaidMemberHealth::Online};
    EXPECT_TRUE(Raid1PlanDegradedRead(r1_degraded, 2u, 0u, &plan));
    EXPECT_TRUE(plan.ok && plan.degraded);
    EXPECT_EQ(plan.selected_member, 1u);
    EXPECT_EQ(plan.faulted_count, 1u);

    const RaidMemberHealth r1_dead[2] = {RaidMemberHealth::Faulted, RaidMemberHealth::Faulted};
    EXPECT_FALSE(Raid1PlanDegradedRead(r1_dead, 2u, 0u, &plan));
    EXPECT_FALSE(plan.ok);

    u8 leg0[64] = {};
    u8 leg1[64] = {};
    for (u32 i = 0u; i < 64u; ++i)
    {
        leg0[i] = static_cast<u8>(0x30u + i);
        leg1[i] = static_cast<u8>(0x30u + i);
    }
    const u8* r1_blocks[2] = {leg0, leg1};
    usize mismatch_byte = 999u;
    u32 mismatch_member = 999u;
    EXPECT_TRUE(Raid1VerifyMirrorConsistency(r1_blocks, r1_healthy, 2u, 64u, &mismatch_byte, &mismatch_member));

    // Inject silent bit flip on leg 1 at byte 29.
    leg1[29] ^= 0x80u;
    EXPECT_FALSE(Raid1VerifyMirrorConsistency(r1_blocks, r1_healthy, 2u, 64u, &mismatch_byte, &mismatch_member));
    EXPECT_EQ(mismatch_byte, 29u);
    EXPECT_EQ(mismatch_member, 1u);

    // 5b. RAID-5 geometry, superblock roundtrip, rotating left-symmetric parity,
    // XOR parity verification, and single-fault degraded reconstruction.
    const u64 r5_members[4] = {100u, 100u, 100u, 100u};
    u64 r5_sectors = 0u;
    EXPECT_TRUE(RaidComputeArraySectors(RaidLevel::Raid5, r5_members, 4u, 8u, &r5_sectors));
    // floor(100/8)=12 stripes * 8 = 96 usable/member * 3 data members = 288 sectors.
    EXPECT_EQ(r5_sectors, 288u);
    u64 bad_r5_sectors = 0u;
    EXPECT_FALSE(RaidComputeArraySectors(RaidLevel::Raid5, r5_members, 2u, 8u, &bad_r5_sectors)); // <3 members

    const u8 uuid[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    DuetRaidSuperblock sb_in{};
    RaidSuperblockInit(&sb_in, RaidLevel::Raid5, 8u, 4u, 1u, 512u, r5_sectors, 100u, 1u, uuid);
    u8 sb_raw[kRaidSuperblockBytes] = {};
    DuetRaidSuperblock sb_out{};
    EXPECT_TRUE(RaidSuperblockEncode(sb_in, sb_raw));
    EXPECT_TRUE(RaidSuperblockDecode(sb_raw, &sb_out));
    EXPECT_EQ(static_cast<u8>(sb_out.level), static_cast<u8>(RaidLevel::Raid5));

    // Left-symmetric parity rotates 3 -> 2 -> 1 -> 0 across stripe rows 0..3.
    for (u64 row = 0u; row < 4u; ++row)
    {
        Raid5StripeLocation loc{};
        EXPECT_TRUE(Raid5LocateSector(4u, 8u, row * 24ULL + 3ULL, &loc));
        EXPECT_EQ(loc.stripe_row, row);
        EXPECT_EQ(loc.parity_member, static_cast<u32>(3u - row));
        EXPECT_NE(loc.data_member, loc.parity_member);
        EXPECT_EQ(loc.member_lba, row * 8ULL + 3ULL);
    }

    // Build 3 data blocks + XOR parity block for a 4-disk RAID-5 stripe.
    u8 d0[64] = {};
    u8 d1[64] = {};
    u8 d2[64] = {};
    u8 par[64] = {};
    for (u32 i = 0u; i < 64u; ++i)
    {
        d0[i] = static_cast<u8>(0xA5u ^ i);
        d1[i] = static_cast<u8>(0x5Au + i * 3u);
        d2[i] = static_cast<u8>(0x11u + i * 7u);
    }
    const u8* data_only[3] = {d0, d1, d2};
    EXPECT_TRUE(Raid5ComputeParity(data_only, 3u, 64u, par));

    const u8* full_stripe[4] = {d0, d1, d2, par};
    EXPECT_TRUE(Raid5VerifyStripeParity(full_stripe, 4u, 64u, &mismatch_byte));

    // Degraded reconstruction of faulted data member 1 matches d1 bit-for-bit.
    const RaidMemberHealth r5_deg[4] = {
        RaidMemberHealth::Online,
        RaidMemberHealth::Faulted,
        RaidMemberHealth::Online,
        RaidMemberHealth::Online,
    };
    const u8* deg_stripe[4] = {d0, nullptr, d2, par};
    u8 rebuilt[64] = {};
    EXPECT_TRUE(Raid5ReconstructDegradedBlock(deg_stripe, r5_deg, 4u, 1u, 64u, rebuilt));
    EXPECT_EQ(std::memcmp(rebuilt, d1, 64u), 0);

    // Double-fault (two non-Online members) fails closed cleanly.
    const RaidMemberHealth r5_double_fault[4] = {
        RaidMemberHealth::Online,
        RaidMemberHealth::Faulted,
        RaidMemberHealth::Faulted,
        RaidMemberHealth::Online,
    };
    EXPECT_FALSE(Raid5ReconstructDegradedBlock(deg_stripe, r5_double_fault, 4u, 1u, 64u, rebuilt));

    // Corrupting 1 bit in parity triggers Raid5VerifyStripeParity with exact byte offset.
    par[41] ^= 0x04u;
    EXPECT_FALSE(Raid5VerifyStripeParity(full_stripe, 4u, 64u, &mismatch_byte));
    EXPECT_EQ(mismatch_byte, 41u);
}

// ---------------------------------------------------------------------------
// 6. USB UAS Live Transport Queue + Automatic UAS-vs-BBB Protocol Selector
// ---------------------------------------------------------------------------
void TestUasQueueAndProtocolSelector()
{
    using namespace duetos::drivers::usb::uas;
    using namespace duetos::drivers::usb::msc;

    // Dual-alt-setting USB 3.x Mass Storage configuration descriptor:
    //   - Alt 0: Bulk-Only BBB (0x08/0x06/0x50) with Bulk IN 0x81 + Bulk OUT 0x02
    //   - Alt 1: UAS (0x08/0x06/0x62) with 4 pipes (CMD 0x01, STATUS 0x81, DIN 0x82, DOUT 0x02) + 32 streams
    // Total length: 9 (cfg) + 9 (alt0) + 14 (2 eps) + 9 (alt1) + 4*(7+6+4) = 109 bytes.
    const u8 dual_cfg[] = {
        // Config descriptor (9 bytes)
        9u,
        kDescTypeConfig,
        109u,
        0u,
        1u,
        1u,
        0u,
        0x80u,
        50u,
        // Alt 0: BBB interface (9 bytes) + 2 bulk endpoints (14 bytes)
        9u,
        kDescTypeInterface,
        0u,
        0u,
        2u,
        kUsbClassMsc,
        kUsbSubClassScsi,
        kUsbProtoBbb,
        0u,
        7u,
        kDescTypeEndpoint,
        0x81u,
        0x02u,
        0x00u,
        0x02u,
        0u,
        7u,
        kDescTypeEndpoint,
        0x02u,
        0x02u,
        0x00u,
        0x02u,
        0u,
        // Alt 1: UAS interface (9 bytes) + 4 pipes with SS companion + Pipe Usage
        9u,
        kDescTypeInterface,
        0u,
        1u,
        4u,
        kUsbClassMsc,
        kUsbSubClassScsi,
        kUsbProtoUas,
        0u,
        // Command pipe (OUT 0x01)
        7u,
        kDescTypeEndpoint,
        0x01u,
        0x02u,
        0x00u,
        0x04u,
        0u,
        6u,
        kDescTypeSsEpCompanion,
        15u,
        0u,
        0u,
        0u,
        4u,
        kDescTypePipeUsage,
        kPipeIdCommand,
        0u,
        // Status pipe (IN 0x81, 2^5 = 32 streams)
        7u,
        kDescTypeEndpoint,
        0x81u,
        0x02u,
        0x00u,
        0x04u,
        0u,
        6u,
        kDescTypeSsEpCompanion,
        15u,
        5u,
        0u,
        0u,
        4u,
        kDescTypePipeUsage,
        kPipeIdStatus,
        0u,
        // Data-In pipe (IN 0x82, 32 streams)
        7u,
        kDescTypeEndpoint,
        0x82u,
        0x02u,
        0x00u,
        0x04u,
        0u,
        6u,
        kDescTypeSsEpCompanion,
        15u,
        5u,
        0u,
        0u,
        4u,
        kDescTypePipeUsage,
        kPipeIdDataIn,
        0u,
        // Data-Out pipe (OUT 0x02, 32 streams)
        7u,
        kDescTypeEndpoint,
        0x02u,
        0x02u,
        0x00u,
        0x04u,
        0u,
        6u,
        kDescTypeSsEpCompanion,
        15u,
        5u,
        0u,
        0u,
        4u,
        kDescTypePipeUsage,
        kPipeIdDataOut,
        0u,
    };

    // 6a. Protocol selection matrix: SuperSpeed -> UAS, HighSpeed -> UAS (1 stream),
    //     FullSpeed -> BBB fallback, allow_uas=false -> BBB fallback.
    MscProtocolSelection sel{};
    EXPECT_TRUE(MscSelectTransportProtocol(dual_cfg, sizeof(dual_cfg), MscUsbSpeed::SuperSpeed, &sel, true, 16u));
    EXPECT_EQ(static_cast<u8>(sel.protocol), static_cast<u8>(MscTransportProtocol::Uas));
    EXPECT_FALSE(sel.fell_back_to_bbb);
    EXPECT_EQ(sel.negotiated_streams, 16u); // clamped by host_max_streams=16
    EXPECT_EQ(sel.uas_pipes.alt_setting, 1u);

    EXPECT_TRUE(MscSelectTransportProtocol(dual_cfg, sizeof(dual_cfg), MscUsbSpeed::HighSpeed, &sel, true, 32u));
    EXPECT_EQ(static_cast<u8>(sel.protocol), static_cast<u8>(MscTransportProtocol::Uas));
    EXPECT_EQ(sel.negotiated_streams, 1u); // HS UAS without SS bulk streams

    EXPECT_TRUE(MscSelectTransportProtocol(dual_cfg, sizeof(dual_cfg), MscUsbSpeed::FullSpeed, &sel, true, 32u));
    EXPECT_EQ(static_cast<u8>(sel.protocol), static_cast<u8>(MscTransportProtocol::Bbb));
    EXPECT_TRUE(sel.fell_back_to_bbb);
    EXPECT_EQ(sel.negotiated_streams, 0u);
    EXPECT_EQ(sel.bbb_pipes.bulk_in_ep, 0x81u);
    EXPECT_EQ(sel.bbb_pipes.bulk_out_ep, 0x02u);

    EXPECT_TRUE(MscSelectTransportProtocol(dual_cfg, sizeof(dual_cfg), MscUsbSpeed::SuperSpeed, &sel, false, 32u));
    EXPECT_EQ(static_cast<u8>(sel.protocol), static_cast<u8>(MscTransportProtocol::Bbb));
    EXPECT_TRUE(sel.fell_back_to_bbb);

    // BBB-only config falls back cleanly to BBB even on SuperSpeed.
    const u8 bbb_only_cfg[] = {
        9u,
        kDescTypeConfig,
        32u,
        0u,
        1u,
        1u,
        0u,
        0x80u,
        50u,
        9u,
        kDescTypeInterface,
        0u,
        0u,
        2u,
        kUsbClassMsc,
        kUsbSubClassScsi,
        kUsbProtoBbb,
        0u,
        7u,
        kDescTypeEndpoint,
        0x81u,
        0x02u,
        0x00u,
        0x02u,
        0u,
        7u,
        kDescTypeEndpoint,
        0x02u,
        0x02u,
        0x00u,
        0x02u,
        0u,
    };
    EXPECT_TRUE(MscSelectTransportProtocol(bbb_only_cfg, sizeof(bbb_only_cfg), MscUsbSpeed::SuperSpeed, &sel));
    EXPECT_EQ(static_cast<u8>(sel.protocol), static_cast<u8>(MscTransportProtocol::Bbb));
    EXPECT_TRUE(sel.fell_back_to_bbb);

    // MscUasSessionInit refuses BBB selection.
    UasTransportQueue queue{};
    EXPECT_FALSE(MscUasSessionInit(&queue, sel));

    // Re-select SuperSpeed UAS with 4 streams for thorough queue lifecycle testing.
    EXPECT_TRUE(MscSelectTransportProtocol(dual_cfg, sizeof(dual_cfg), MscUsbSpeed::SuperSpeed, &sel, true, 4u));
    EXPECT_TRUE(MscUasSessionInit(&queue, sel));
    EXPECT_EQ(queue.MaxStreams(), 4u);
    EXPECT_EQ(queue.ActiveCount(), 0u);

    // 6b. Enqueue READ(16) via MSC/UAS bridge -> ReadReady -> DataTransferred -> SenseIU -> Reap.
    u8 wire[64] = {};
    usize wire_len = 0u;
    u16 tag_r = 0u;
    EXPECT_TRUE(MscUasBuildRead16(&queue, /*lun=*/0u, /*lba=*/0x100000001ULL, /*blocks=*/8u, /*bs=*/512u, wire,
                                  sizeof(wire), &wire_len, &tag_r));
    EXPECT_EQ(tag_r, 1u);
    EXPECT_EQ(wire_len, kCommandIuMinBytes);
    EXPECT_EQ(queue.ActiveCount(), 1u);

    // Wrong Ready IU direction (WriteReady for DataIn read) rejected with protocol error.
    u8 ready_wire[8] = {};
    usize ready_len = 0u;
    EXPECT_TRUE(EncodeReadyIu(kIuIdWriteReady, tag_r, ready_wire, sizeof(ready_wire), &ready_len));
    EXPECT_FALSE(queue.OnReadyIuBytes(ready_wire, ready_len));
    EXPECT_EQ(queue.protocol_error_count, 1u);

    // Correct ReadReady advances slot to DataPhaseReady.
    EXPECT_TRUE(EncodeReadyIu(kIuIdReadReady, tag_r, ready_wire, sizeof(ready_wire), &ready_len));
    EXPECT_TRUE(queue.OnReadyIuBytes(ready_wire, ready_len));

    UasQueueSlot peek{};
    EXPECT_TRUE(queue.GetSlot(tag_r, &peek));
    EXPECT_EQ(static_cast<u8>(peek.state), static_cast<u8>(UasSlotState::DataPhaseReady));

    // Overrun data transfer rejected; exact 4096 bytes succeeds.
    EXPECT_FALSE(queue.MarkDataTransferred(tag_r, 8192u));
    EXPECT_TRUE(queue.MarkDataTransferred(tag_r, 4096u));

    // Matching Sense IU completes the command.
    SenseIu sense_ok{};
    sense_ok.tag = tag_r;
    sense_ok.scsi_status = 0x00u; // GOOD
    EXPECT_EQ(static_cast<u8>(queue.OnSenseIu(sense_ok)), static_cast<u8>(UasMatchResult::SenseMatched));

    UasQueueSlot reaped{};
    EXPECT_TRUE(queue.ReapCompleted(tag_r, &reaped));
    EXPECT_EQ(reaped.tag, tag_r);
    EXPECT_EQ(reaped.transferred_bytes, 4096u);
    EXPECT_EQ(reaped.scsi_status, 0x00u);
    EXPECT_EQ(queue.ActiveCount(), 0u);

    // 6c. WRITE(16) strictly refused under no_disk_write=true; accepted under false with WriteReady.
    u16 tag_w = 0u;
    EXPECT_FALSE(
        MscUasBuildWrite16(&queue, 0u, 200u, 2u, 512u, /*no_disk_write=*/true, wire, sizeof(wire), &wire_len, &tag_w));
    EXPECT_EQ(queue.ActiveCount(), 0u);

    EXPECT_TRUE(
        MscUasBuildWrite16(&queue, 0u, 200u, 2u, 512u, /*no_disk_write=*/false, wire, sizeof(wire), &wire_len, &tag_w));
    EXPECT_EQ(tag_w, 2u);
    EXPECT_TRUE(queue.OnReadyIu(ReadyIu{kIuIdWriteReady, tag_w}));

    // 6d. Overlapped-tag detection (host-side duplicate tag AND device Response IU 0x0A).
    const u8 tur_cdb[6] = {kScsiTestUnitReady, 0u, 0u, 0u, 0u, 0u};
    EXPECT_EQ(static_cast<u8>(queue.EnqueueCommandWithTag(tag_w, 0u, tur_cdb, 6u, UasDataDir::None, 0u, wire,
                                                          sizeof(wire), &wire_len)),
              static_cast<u8>(UasEnqueueStatus::OverlappedTag));
    EXPECT_EQ(queue.overlapped_tag_count, 1u);

    u16 tag_inq = 0u;
    EXPECT_TRUE(MscUasBuildInquiry(&queue, 0u, 36u, wire, sizeof(wire), &wire_len, &tag_inq));
    ResponseIu overlap_rsp{};
    overlap_rsp.tag = tag_inq;
    overlap_rsp.response_code = kRespOverlappedTag;
    EXPECT_EQ(static_cast<u8>(queue.OnResponseIu(overlap_rsp)), static_cast<u8>(UasMatchResult::OverlappedTag));
    EXPECT_EQ(queue.overlapped_tag_count, 2u);
    EXPECT_TRUE(queue.ReapCompleted(tag_inq, &reaped));
    EXPECT_EQ(static_cast<u8>(reaped.state), static_cast<u8>(UasSlotState::ErrorOverlapped));

    // 6e. Task Management IU (`ABORT TASK`) lifecycle targeting in-flight `tag_w`.
    u16 tmf_tag = 0u;
    EXPECT_TRUE(queue.EnqueueAbortTask(tag_w, UasEncodeSimpleLun(0u), &tmf_tag, wire, sizeof(wire), &wire_len));
    EXPECT_EQ(wire_len, kTaskMgmtIuBytes);
    EXPECT_NE(tmf_tag, tag_w);

    TaskMgmtIu decoded_tmf{};
    EXPECT_TRUE(DecodeTaskMgmtIu(wire, wire_len, &decoded_tmf));
    EXPECT_EQ(decoded_tmf.tag, tmf_tag);
    EXPECT_EQ(decoded_tmf.function, kTmfAbortTask);
    EXPECT_EQ(decoded_tmf.task_tag, tag_w);

    EXPECT_TRUE(queue.GetSlot(tag_w, &peek));
    EXPECT_EQ(static_cast<u8>(peek.state), static_cast<u8>(UasSlotState::AbortPending));

    // Device responds with Task Management Complete -> target transitions to Aborted.
    ResponseIu tmf_rsp{};
    tmf_rsp.tag = tmf_tag;
    tmf_rsp.response_code = kRespTaskMgmtComplete;
    EXPECT_EQ(static_cast<u8>(queue.OnResponseIu(tmf_rsp)), static_cast<u8>(UasMatchResult::TaskMgmtCompleted));
    EXPECT_EQ(queue.aborted_count, 1u);

    EXPECT_TRUE(queue.ReapCompleted(tmf_tag, &reaped));
    EXPECT_TRUE(reaped.is_tmf);
    EXPECT_TRUE(queue.ReapCompleted(tag_w, &reaped));
    EXPECT_EQ(static_cast<u8>(reaped.state), static_cast<u8>(UasSlotState::Aborted));
    EXPECT_EQ(queue.ActiveCount(), 0u);

    // 6f. Saturation across all 4 streams + clean QueueFull rejection.
    u16 tags[4] = {};
    for (u32 i = 0u; i < 4u; ++i)
    {
        EXPECT_TRUE(MscUasBuildReadCapacity16(&queue, 0u, 32u, wire, sizeof(wire), &wire_len, &tags[i]));
        EXPECT_TRUE(tags[i] >= 1u && tags[i] <= 4u);
    }
    u16 extra_tag = 0u;
    EXPECT_FALSE(MscUasBuildReadCapacity16(&queue, 0u, 32u, wire, sizeof(wire), &wire_len, &extra_tag));
    EXPECT_EQ(extra_tag, 0u);
    queue.Reset();
    EXPECT_EQ(queue.ActiveCount(), 0u);
}

} // namespace

int main()
{
    TestNvmeActiveNsList();
    TestNvmeDsmTrim();
    TestNvmeQuirksAndHmb();
    TestAhciNcqAndHotplug();
    TestRaid1AndRaid5Verification();
    TestUasQueueAndProtocolSelector();
    return ::duetos_host_test::finish_main("storage_nvme_ahci_uas_wave25");
}
