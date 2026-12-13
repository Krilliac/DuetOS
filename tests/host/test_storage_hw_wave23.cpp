// Host unit tests for Wave 23 Track 6 (Storage Hardware Breadth & FL-04):
//   - kernel/drivers/storage/nvme_quirks.h (FL-04 timeout budget & post-deadline
//     recheck, SMART/Health LID 0x02 decoder, NVMe quirk table & queue-depth cap,
//     CMB decoder, Identify Controller HMB/APST/MDTS parser, no-disk-write policy)
//   - kernel/drivers/storage/nvme_ns.h     (NVMe 2.0 64-LBAF FLBAS index decoding)
//   - kernel/drivers/storage/nvme.h        (kMaxNvmeControllers & public surface)
//   - kernel/drivers/storage/ahci.h        (ATA IDENTIFY 512n/512e/4Kn sector-size
//     parser, CAP.SSS staggered spin-up predicate, 64-bit DMA address bounds,
//     no-disk-write policy)

#include "drivers/storage/ahci.h"
#include "drivers/storage/nvme.h"
#include "drivers/storage/nvme_ns.h"
#include "drivers/storage/nvme_quirks.h"
#include "host_test_helper.h"

#include <cstring>

using namespace duetos;
using namespace duetos::drivers::storage;

namespace
{

void WriteLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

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

void TestFl04TimeoutBudgetAndDeadlineRecheck()
{
    // Bare metal honors silicon CAP.TO * 500 + 500 ms cushion.
    EXPECT_EQ(NvmeEvaluateTimeoutBudget(0u, false), 500u);
    EXPECT_EQ(NvmeEvaluateTimeoutBudget(7500u, false), 8000u);
    EXPECT_EQ(NvmeEvaluateTimeoutBudget(15000u, false), 15500u);
    EXPECT_EQ(NvmeEvaluateTimeoutBudget(30000u, false), 30500u);
    EXPECT_EQ(NvmeEvaluateTimeoutBudget(~0ULL, false), ~0ULL);
    EXPECT_EQ(NvmeEvaluateTimeoutBudget(~0ULL - 100ULL, false), ~0ULL);

    // Emulator (QEMU TCG) lifts the floor to 30000 ms to survive host scheduling stalls,
    // while preserving larger CAP.TO budgets.
    EXPECT_EQ(NvmeEvaluateTimeoutBudget(0u, true), 30000u);
    EXPECT_EQ(NvmeEvaluateTimeoutBudget(7500u, true), 30000u);
    EXPECT_EQ(NvmeEvaluateTimeoutBudget(14500u, true), 30000u);
    EXPECT_EQ(NvmeEvaluateTimeoutBudget(15000u, true), 30000u);
    EXPECT_EQ(NvmeEvaluateTimeoutBudget(30000u, true), 30500u);
    EXPECT_EQ(NvmeEvaluateTimeoutBudget(25000u, true), 30000u);
    EXPECT_EQ(NvmeEvaluateTimeoutBudget(40000u, true), 40500u);
    EXPECT_EQ(NvmeEvaluateTimeoutBudget(~0ULL, true), ~0ULL);

    // Before deadline: always StillPending regardless of CQ DW3 contents.
    EXPECT_EQ(static_cast<u8>(NvmeCompletionCheckAfterDeadline(false, 0x00010001u, 1u)),
              static_cast<u8>(NvmeDeadlineOutcome::StillPending));
    EXPECT_EQ(static_cast<u8>(NvmeCompletionCheckAfterDeadline(false, 0x00000001u, 1u)),
              static_cast<u8>(NvmeDeadlineOutcome::StillPending));

    // After deadline: matching phase bit (bit 16) rescues late-observed DMA completion.
    const u32 dw3_phase1_ok = (1u << 16u) | 0x0042u;
    const u32 dw3_phase0_ok = (0u << 16u) | 0x0042u;
    const u32 dw3_phase1_err = (0x0002u << 17u) | (1u << 16u) | 0x0042u;

    EXPECT_EQ(static_cast<u8>(NvmeCompletionCheckAfterDeadline(true, dw3_phase1_ok, 1u)),
              static_cast<u8>(NvmeDeadlineOutcome::CompletedOnRecheck));
    EXPECT_EQ(static_cast<u8>(NvmeCompletionCheckAfterDeadline(true, dw3_phase1_err, 1u)),
              static_cast<u8>(NvmeDeadlineOutcome::CompletedOnRecheck));
    EXPECT_EQ(static_cast<u8>(NvmeCompletionCheckAfterDeadline(true, dw3_phase0_ok, 0u)),
              static_cast<u8>(NvmeDeadlineOutcome::CompletedOnRecheck));

    // After deadline: non-matching phase bit reports TimedOut.
    EXPECT_EQ(static_cast<u8>(NvmeCompletionCheckAfterDeadline(true, dw3_phase0_ok, 1u)),
              static_cast<u8>(NvmeDeadlineOutcome::TimedOut));
    EXPECT_EQ(static_cast<u8>(NvmeCompletionCheckAfterDeadline(true, dw3_phase1_ok, 0u)),
              static_cast<u8>(NvmeDeadlineOutcome::TimedOut));
}

void TestNvmeSmartHealthLogParser()
{
    u8 page[kNvmeSmartLogBytes] = {};
    NvmeSmartLog log{};

    EXPECT_FALSE(NvmeParseSmartHealthLog(nullptr, &log));
    EXPECT_FALSE(NvmeParseSmartHealthLog(page, nullptr));

    // Healthy consumer NVMe drive: 315 K (42 C), 100% spare, 10% threshold, 0 errors.
    page[0] = 0x00u; // critical_warning
    WriteLe16(page + 1, 315u);
    page[3] = 100u; // available_spare
    page[4] = 10u;  // available_spare_threshold
    page[5] = 4u;   // percentage_used
    WriteLe64(page + 32, 123456ULL);
    WriteLe64(page + 48, 654321ULL);
    WriteLe64(page + 112, 42ULL);
    WriteLe64(page + 128, 1200ULL);
    WriteLe64(page + 144, 2ULL);
    WriteLe64(page + 160, 0ULL); // media_errors_lo
    WriteLe64(page + 168, 0ULL); // media_errors_hi
    WriteLe64(page + 176, 0ULL); // num_err_log_entries_lo

    EXPECT_TRUE(NvmeParseSmartHealthLog(page, &log));
    EXPECT_TRUE(log.valid);
    EXPECT_EQ(log.critical_warning, 0u);
    EXPECT_EQ(log.temperature_kelvin, 315u);
    EXPECT_TRUE(log.temperature_valid);
    EXPECT_EQ(log.temperature_celsius, 42);
    EXPECT_EQ(log.available_spare, 100u);
    EXPECT_EQ(log.available_spare_threshold, 10u);
    EXPECT_EQ(log.percentage_used, 4u);
    EXPECT_EQ(log.data_units_read_lo, 123456ULL);
    EXPECT_EQ(log.data_units_written_lo, 654321ULL);
    EXPECT_EQ(log.power_cycles_lo, 42ULL);
    EXPECT_EQ(log.power_on_hours_lo, 1200ULL);
    EXPECT_EQ(log.unsafe_shutdowns_lo, 2ULL);
    EXPECT_EQ(log.media_errors_lo, 0ULL);
    EXPECT_EQ(log.media_errors_hi, 0ULL);
    EXPECT_FALSE(NvmeSmartIsCritical(log));

    // Sub-zero & zero-Kelvin edge cases.
    EXPECT_EQ(NvmeKelvinToCelsius(273u), 0);
    EXPECT_EQ(NvmeKelvinToCelsius(263u), -10);
    WriteLe16(page + 1, 0u);
    EXPECT_TRUE(NvmeParseSmartHealthLog(page, &log));
    EXPECT_FALSE(log.temperature_valid);
    EXPECT_EQ(log.temperature_celsius, 0);

    // Critical warning bit trips NvmeSmartIsCritical.
    WriteLe16(page + 1, 358u); // 85 C
    page[0] = 0x02u;           // temperature threshold
    EXPECT_TRUE(NvmeParseSmartHealthLog(page, &log));
    EXPECT_EQ(log.temperature_celsius, 85);
    EXPECT_TRUE(NvmeSmartIsCritical(log));

    // Media errors (low or high 64-bit half) trip NvmeSmartIsCritical.
    page[0] = 0x00u;
    WriteLe64(page + 160, 7ULL);
    EXPECT_TRUE(NvmeParseSmartHealthLog(page, &log));
    EXPECT_EQ(log.media_errors_lo, 7ULL);
    EXPECT_TRUE(NvmeSmartIsCritical(log));

    WriteLe64(page + 160, 0ULL);
    WriteLe64(page + 168, 1ULL);
    EXPECT_TRUE(NvmeParseSmartHealthLog(page, &log));
    EXPECT_TRUE(NvmeSmartIsCritical(log));

    // Available spare below threshold trips NvmeSmartIsCritical.
    WriteLe64(page + 168, 0ULL);
    page[3] = 5u;
    page[4] = 10u;
    EXPECT_TRUE(NvmeParseSmartHealthLog(page, &log));
    EXPECT_TRUE(NvmeSmartIsCritical(log));
}

void TestNvmeQuirkTableAndCaps()
{
    // Samsung 970 / 980 / 990
    const NvmeQuirkMatch s970 = NvmeLookupQuirks(kNvmeVidSamsung, 0xA808u);
    EXPECT_TRUE(s970.matched);
    EXPECT_TRUE((s970.flags & kNvmeQuirkDisableApst) != 0u);

    const NvmeQuirkMatch s980 = NvmeLookupQuirks(kNvmeVidSamsung, 0xA809u);
    EXPECT_TRUE(s980.matched);
    EXPECT_TRUE((s980.flags & kNvmeQuirkDisableHmb) != 0u);
    EXPECT_TRUE((s980.flags & kNvmeQuirkCapQueueDepth) != 0u);
    EXPECT_EQ(s980.max_queue_depth, 32u);
    EXPECT_EQ(NvmeApplyQueueDepthQuirk(64u, 256u, s980), 32u);
    EXPECT_EQ(NvmeApplyQueueDepthQuirk(64u, 16u, s980), 16u);

    const NvmeQuirkMatch s980p = NvmeLookupQuirks(kNvmeVidSamsung, 0xA80Au);
    EXPECT_TRUE(s980p.matched);
    EXPECT_TRUE((s980p.flags & kNvmeQuirkNoSanitize) != 0u);

    const NvmeQuirkMatch s990p = NvmeLookupQuirks(kNvmeVidSamsung, 0xA80Cu);
    EXPECT_TRUE(s990p.matched);
    EXPECT_TRUE((s990p.flags & kNvmeQuirkDisableApst) != 0u);
    EXPECT_TRUE((s990p.flags & kNvmeQuirkForcePmActive) != 0u);

    // WD SN770 / SN850X
    const NvmeQuirkMatch sn770 = NvmeLookupQuirks(kNvmeVidWdSandisk, 0x5017u);
    EXPECT_TRUE(sn770.matched);
    EXPECT_TRUE((sn770.flags & kNvmeQuirkDisableApst) != 0u);
    EXPECT_TRUE((sn770.flags & kNvmeQuirkDisableHmb) != 0u);
    EXPECT_EQ(NvmeApplyQueueDepthQuirk(64u, 128u, sn770), 32u);

    const NvmeQuirkMatch sn850x = NvmeLookupQuirks(kNvmeVidWdSandisk, 0x5030u);
    EXPECT_TRUE(sn850x.matched);
    EXPECT_TRUE((sn850x.flags & kNvmeQuirkDisableApst) != 0u);

    // Crucial, SK hynix P41, Phison E18/E26, Intel 670p
    const NvmeQuirkMatch crucial = NvmeLookupQuirks(kNvmeVidCrucialMicron, 0x540Au);
    EXPECT_TRUE(crucial.matched);
    EXPECT_TRUE((crucial.flags & kNvmeQuirkCapQueueDepth) != 0u);

    const NvmeQuirkMatch p41 = NvmeLookupQuirks(kNvmeVidSkHynix, 0x1959u);
    EXPECT_TRUE(p41.matched);
    EXPECT_TRUE((p41.flags & kNvmeQuirkDisableApst) != 0u);
    EXPECT_TRUE((p41.flags & kNvmeQuirkNoSanitize) != 0u);

    const NvmeQuirkMatch e18 = NvmeLookupQuirks(kNvmeVidPhison, 0x5018u);
    EXPECT_TRUE(e18.matched);
    EXPECT_TRUE((e18.flags & kNvmeQuirkCapQueueDepth) != 0u);
    EXPECT_EQ(e18.max_queue_depth, 32u);

    const NvmeQuirkMatch e26 = NvmeLookupQuirks(kNvmeVidPhison, 0x5026u);
    EXPECT_TRUE(e26.matched);
    EXPECT_TRUE((e26.flags & kNvmeQuirkNoSanitize) != 0u);

    const NvmeQuirkMatch i670p = NvmeLookupQuirks(kNvmeVidIntel, 0xF1AAu);
    EXPECT_TRUE(i670p.matched);
    EXPECT_TRUE((i670p.flags & kNvmeQuirkDisableApst) != 0u);
    EXPECT_EQ(i670p.max_queue_depth, 32u);

    // OEM model-string fallback for rebranded Phison E26.
    const NvmeQuirkMatch oem_e26 = NvmeLookupQuirks(0x1234u, 0x5678u, "Corsair MP700 Phison E26 2TB");
    EXPECT_TRUE(oem_e26.matched);
    EXPECT_TRUE((oem_e26.flags & kNvmeQuirkCapQueueDepth) != 0u);

    // Unknown / QEMU NVMe controller gets zero quirks.
    const NvmeQuirkMatch qemu = NvmeLookupQuirks(0x1B36u, 0x0010u, "QEMU NVMe Ctrl");
    EXPECT_FALSE(qemu.matched);
    EXPECT_EQ(qemu.flags, kNvmeQuirkNone);
    EXPECT_EQ(NvmeApplyQueueDepthQuirk(64u, 128u, qemu), 64u);

    // CMB decoding (BAR2, SZU=2 [1 MiB], SZ=16, OFST=4, SQS|CQS|RDS|WDS).
    NvmeCmbInfo cmb{};
    const u32 cmbloc = 2u | (4u << 12u);
    const u32 cmbsz = 0x1Bu | (2u << 8u) | (16u << 12u);
    EXPECT_TRUE(NvmeDecodeCmb(cmbloc, cmbsz, &cmb));
    EXPECT_TRUE(cmb.present);
    EXPECT_EQ(cmb.bar_index, 2u);
    EXPECT_EQ(cmb.size_units_code, 2u);
    EXPECT_TRUE(cmb.sq_support);
    EXPECT_TRUE(cmb.cq_support);
    EXPECT_FALSE(cmb.lists_support);
    EXPECT_TRUE(cmb.read_data_support);
    EXPECT_TRUE(cmb.write_data_support);
    EXPECT_EQ(cmb.offset_bytes, 4ULL * 1024ULL * 1024ULL);
    EXPECT_EQ(cmb.size_bytes, 16ULL * 1024ULL * 1024ULL);

    // Invalid CMB cases fail closed.
    EXPECT_FALSE(NvmeDecodeCmb(cmbloc, 0u, &cmb));
    EXPECT_FALSE(cmb.present);
    EXPECT_FALSE(NvmeDecodeCmb(6u | (1u << 12u), cmbsz, &cmb));          // BIR > 5
    EXPECT_FALSE(NvmeDecodeCmb(cmbloc, (7u << 8u) | (1u << 12u), &cmb)); // SZU > 6

    // Identify Controller Capabilities (HMB + APST + MDTS + VWC + SANICAP).
    u8 id_page[kNvmeIdentifyPageBytes] = {};
    WriteLe16(id_page + 0u, kNvmeVidWdSandisk);
    WriteLe16(id_page + 2u, kNvmeVidWdSandisk);
    std::memcpy(id_page + 24u, "WD_BLACK SN770 1TB      ", 24u);
    std::memcpy(id_page + 64u, "731120WD", 8u);
    id_page[77u] = 5u;                 // MDTS = 2^5 * 4096 = 128 KiB
    id_page[263u] = 4u;                // NPSS = 4 (5 power states)
    id_page[265u] = 0x01u;             // APSTA bit 0 = APST supported
    WriteLe32(id_page + 272u, 16384u); // HMPRE = 64 MiB
    WriteLe32(id_page + 276u, 4096u);  // HMMIN = 16 MiB
    WriteLe32(id_page + 328u, 0x03u);  // SANICAP
    WriteLe32(id_page + 516u, 4u);     // NN = 4
    id_page[525u] = 0x01u;             // VWC = 1

    NvmeControllerCaps caps{};
    EXPECT_TRUE(NvmeParseIdentifyControllerCaps(id_page, &caps));
    EXPECT_EQ(caps.vendor_id, kNvmeVidWdSandisk);
    EXPECT_STREQ(caps.model, "WD_BLACK SN770 1TB");
    EXPECT_STREQ(caps.firmware, "731120WD");
    EXPECT_EQ(caps.mdts_max_bytes, 131072u);
    EXPECT_EQ(caps.npss, 4u);
    EXPECT_TRUE(caps.apst_supported);
    EXPECT_TRUE(caps.hmb_supported);
    EXPECT_EQ(caps.hmb_preferred_pages, 16384u);
    EXPECT_EQ(caps.hmb_min_pages, 4096u);
    EXPECT_EQ(caps.hmb_preferred_bytes, 64ULL * 1024ULL * 1024ULL);
    EXPECT_EQ(caps.hmb_min_bytes, 16ULL * 1024ULL * 1024ULL);
    EXPECT_EQ(caps.sanitize_caps, 0x03u);
    EXPECT_EQ(caps.num_namespaces, 4u);
    EXPECT_TRUE(caps.volatile_write_cache);

    // Oversized MDTS clamps safely without undefined shift behavior.
    id_page[77u] = 255u;
    EXPECT_TRUE(NvmeParseIdentifyControllerCaps(id_page, &caps));
    EXPECT_EQ(caps.mdts_max_bytes, 0x80000000u);

    // NVMe 2.0 64-LBAF namespace decode (NLBAF=20, FLBAS bits 6:5 = 1, bits 3:0 = 2 => LBAF 18).
    u8 ns_page[kNvmeIdentifyPageBytes] = {};
    WriteLe64(ns_page + 0u, 2048000ULL);
    WriteLe64(ns_page + 8u, 2048000ULL);
    ns_page[25u] = 20u;                  // NLBAF >= 16 enables 6-bit LBAF index
    ns_page[26u] = (1u << 5u) | 2u;      // LBAF index = 16 + 2 = 18
    ns_page[128u + 18u * 4u + 2u] = 12u; // 4096 B
    NvmeNamespaceDesc ns{};
    EXPECT_TRUE(NvmeParseIdentifyNamespace(1u, ns_page, &ns));
    EXPECT_TRUE(ns.active);
    EXPECT_EQ(ns.sector_size, 4096u);
    EXPECT_EQ(kMaxNvmeControllers, 4u);
}

void TestNoDiskWriteContract()
{
    EXPECT_TRUE(NvmeWriteMutationAllowed(false));
    EXPECT_FALSE(NvmeWriteMutationAllowed(true));
    EXPECT_TRUE(AhciWriteMutationAllowed(false));
    EXPECT_FALSE(AhciWriteMutationAllowed(true));
}

void TestAhciIdentify512e4KnAndSpinup()
{
    u16 words[kAhciIdentifyWords] = {};
    AhciIdentifyGeometry geom{};

    // Null / empty reject.
    EXPECT_FALSE(AhciParseIdentifyGeometry(nullptr, &geom));
    EXPECT_FALSE(AhciParseIdentifyGeometry(words, nullptr));
    EXPECT_FALSE(AhciParseIdentifyGeometry(words, &geom));
    EXPECT_FALSE(geom.valid);

    // 1. Legacy 512n LBA28-only drive.
    words[60] = 0x0000u;
    words[61] = 0x0010u; // 0x100000 = 1,048,576 sectors
    EXPECT_TRUE(AhciParseIdentifyGeometry(words, &geom));
    EXPECT_TRUE(geom.valid);
    EXPECT_EQ(geom.sector_count, 0x100000ULL);
    EXPECT_EQ(geom.logical_sector_size, 512u);
    EXPECT_EQ(geom.physical_sector_size, 512u);
    EXPECT_FALSE(geom.lba48_supported);
    EXPECT_FALSE(geom.is_512e);
    EXPECT_FALSE(geom.is_4kn);

    // 2. 512e LBA48 drive (Word 106: bit 14=1 valid, bit 13=1 multi-logical/phys, exp=3 => 8*512=4096).
    std::memset(words, 0, sizeof(words));
    words[83] = 1u << 10u; // LBA48 supported
    words[100] = 0x0000u;
    words[101] = 0x1000u;
    words[102] = 0x0002u; // > 4 Gi sectors
    words[103] = 0x0000u;
    words[106] = 0x6003u; // bit 15=0, bit 14=1, bit 13=1, bit 12=0, exp=3
    EXPECT_TRUE(AhciParseIdentifyGeometry(words, &geom));
    EXPECT_TRUE(geom.valid);
    EXPECT_TRUE(geom.lba48_supported);
    EXPECT_EQ(geom.sector_count, (2ULL << 32u) | (0x1000ULL << 16u));
    EXPECT_EQ(geom.logical_sector_size, 512u);
    EXPECT_EQ(geom.physical_sector_size, 4096u);
    EXPECT_TRUE(geom.is_512e);
    EXPECT_FALSE(geom.is_4kn);

    // 3. 4Kn native drive (Word 106: bit 14=1, bit 12=1; Words 117..118 = 2048 words = 4096 B).
    words[106] = 0x5000u; // bit 15=0, bit 14=1, bit 13=0, bit 12=1
    words[117] = 2048u;
    words[118] = 0u;
    EXPECT_TRUE(AhciParseIdentifyGeometry(words, &geom));
    EXPECT_TRUE(geom.valid);
    EXPECT_EQ(geom.logical_sector_size, 4096u);
    EXPECT_EQ(geom.physical_sector_size, 4096u);
    EXPECT_TRUE(geom.is_4kn);
    EXPECT_FALSE(geom.is_512e);

    // 4. Invalid Word 106 (bit 15 == 1) is ignored cleanly per ACS-4 -> defaults to 512 B.
    words[106] = 0xD000u;
    words[117] = 0u;
    EXPECT_TRUE(AhciParseIdentifyGeometry(words, &geom));
    EXPECT_EQ(geom.logical_sector_size, 512u);
    EXPECT_FALSE(geom.is_4kn);

    // 5. Malformed Word 106 bit 12 logical sector sizes fail closed.
    words[106] = 0x5000u;
    const u16 bad_words_lo[] = {0u, 128u, 300u, 4096u};
    for (u16 bad : bad_words_lo)
    {
        words[117] = bad;
        words[118] = 0u;
        EXPECT_FALSE(AhciParseIdentifyGeometry(words, &geom));
        EXPECT_FALSE(geom.valid);
    }
    words[117] = 2048u;
    words[118] = 1u; // > 4 KiB
    EXPECT_FALSE(AhciParseIdentifyGeometry(words, &geom));
    EXPECT_FALSE(geom.valid);

    // 6. Staggered spin-up (CAP.SSS + PxCMD.SUD/POD + PxSSTS).
    EXPECT_FALSE(AhciNeedsStaggeredSpinup(0u, 0u, 0u));
    EXPECT_TRUE(AhciNeedsStaggeredSpinup(kAhciCapSss, 0u, 0x00000133u));
    EXPECT_TRUE(AhciNeedsStaggeredSpinup(kAhciCapSss, kAhciCmdSud, 0x00000133u));
    EXPECT_TRUE(AhciNeedsStaggeredSpinup(kAhciCapSss, kAhciCmdSud | kAhciCmdPod, 0x00000000u));
    EXPECT_TRUE(AhciNeedsStaggeredSpinup(kAhciCapSss, kAhciCmdSud | kAhciCmdPod, 0x00000131u));
    EXPECT_FALSE(AhciNeedsStaggeredSpinup(kAhciCapSss, kAhciCmdSud | kAhciCmdPod, 0x00000133u));

    // 7. 64-bit DMA address bounds (CAP.S64A).
    EXPECT_FALSE(AhciDmaAddrSupported(0u, 4096u, true));
    EXPECT_FALSE(AhciDmaAddrSupported(0x100000u, 0u, true));
    EXPECT_FALSE(AhciDmaAddrSupported(~0ULL - 100ULL, 512u, true));
    EXPECT_TRUE(AhciDmaAddrSupported(0x100000u, 4096u, false));
    EXPECT_TRUE(AhciDmaAddrSupported(0xFFFFF000ULL, 4096u, false));
    EXPECT_FALSE(AhciDmaAddrSupported(0xFFFFF000ULL, 8192u, false));
    EXPECT_FALSE(AhciDmaAddrSupported(0x100000000ULL, 4096u, false));
    EXPECT_TRUE(AhciDmaAddrSupported(0x100000000ULL, 4096u, true));
    EXPECT_TRUE(AhciDmaAddrSupported(0x400000000ULL, 32768u, true));
}

} // namespace

int main()
{
    TestFl04TimeoutBudgetAndDeadlineRecheck();
    TestNvmeSmartHealthLogParser();
    TestNvmeQuirkTableAndCaps();
    TestNoDiskWriteContract();
    TestAhciIdentify512e4KnAndSpinup();
    return ::duetos_host_test::finish_main("storage_hw_wave23");
}
