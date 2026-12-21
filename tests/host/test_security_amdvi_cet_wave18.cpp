// Hosted unit tests for Wave 18 Hardware Security Hardening Phase 2:
//   1. AMD-Vi MMIO register offsets, 256-bit DTE encode/decode, 4 KiB Command
//      Buffer descriptors, 128-bit Event Log decoder, 3/4-level I/O PDE/PTE
//      helpers, IVMD identity range builder, and amdvi.cpp MMIO/ring/walk paths.
//   2. Intel CET supervisor shadow-stack token priming (`CetBuildSupervisorToken`,
//      `CetSeedSupervisorTokenStack`) and `#CP` error-code diagnostics.
//   3. Per-Image Exploit Guard Matrix (`ImageMitigationPolicy`, bounds-safe
//      PE32/PE32+ & ELF64 extractors, fixed-capacity policy table, serializer
//      and fail-closed parser).
//
// Linked production kernel TU (with DUETOS_HOST_TEST=1):
//   - kernel/drivers/iommu/amdvi.cpp

#include "host_test_helper.h"

#include "arch/x86_64/cet.h"
#include "core/panic.h"
#include "drivers/iommu/amdvi.h"
#include "drivers/iommu/amdvi_regs.h"
#include "security/guard_mitigations.h"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace duetos::core
{
void Panic(const char*, const char*)
{
    std::abort();
}
void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::arch;
using namespace duetos::drivers::iommu;
using namespace duetos::drivers::iommu::amdvi;
using namespace duetos::security;

void WriteLe16(std::vector<u8>& buf, usize off, u16 v)
{
    buf[off + 0] = static_cast<u8>(v & 0xFFu);
    buf[off + 1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void WriteLe32(std::vector<u8>& buf, usize off, u32 v)
{
    buf[off + 0] = static_cast<u8>(v & 0xFFu);
    buf[off + 1] = static_cast<u8>((v >> 8u) & 0xFFu);
    buf[off + 2] = static_cast<u8>((v >> 16u) & 0xFFu);
    buf[off + 3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void WriteLe64(std::vector<u8>& buf, usize off, u64 v)
{
    for (usize i = 0; i < 8u; ++i)
        buf[off + i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
}

// ---------------------------------------------------------------------------
// 1. AMD-Vi Registers, DTE, Command/Event Rings, Paging, IVMD & MMIO Tests
// ---------------------------------------------------------------------------

void TestAmdViRegsAndDte()
{
    // Verify exact architectural MMIO register offsets.
    EXPECT_EQ(reg::DeviceTableBase, 0x0000u);
    EXPECT_EQ(reg::CommandBufferBase, 0x0008u);
    EXPECT_EQ(reg::EventLogBase, 0x0010u);
    EXPECT_EQ(reg::Control, 0x0018u);
    EXPECT_EQ(reg::ExclusionBase, 0x0020u);
    EXPECT_EQ(reg::ExclusionLimit, 0x0028u);
    EXPECT_EQ(reg::ExtFeature, 0x0030u);
    EXPECT_EQ(reg::CmdHead, 0x2000u);
    EXPECT_EQ(reg::CmdTail, 0x2008u);
    EXPECT_EQ(reg::EventHead, 0x2010u);
    EXPECT_EQ(reg::EventTail, 0x2018u);
    EXPECT_EQ(reg::Status, 0x2020u);

    // Base register encodings.
    EXPECT_EQ(EncodeDeviceTableBase(0x0000000020000FFFULL, 4096u), 0x0000000020000000ULL);
    EXPECT_EQ(EncodeDeviceTableBase(0x0000000020000000ULL, 65536u), 0x000000002000000FULL);
    EXPECT_EQ(EncodeDeviceTableBase(0x0000000020000000ULL, 2u * 1024u * 1024u), 0x00000000200001FFULL);
    // Clamp out-of-range sizes safely.
    EXPECT_EQ(EncodeDeviceTableBase(0x0000000020000000ULL, 0u), 0x0000000020000000ULL);
    EXPECT_EQ(EncodeDeviceTableBase(0x0000000020000000ULL, 8u * 1024u * 1024u), 0x00000000200001FFULL);

    EXPECT_EQ(EncodeRingBase(0x0000000030000FFFULL, kRingLen256), (8ULL << 56) | 0x0000000030000000ULL);
    EXPECT_EQ(EncodeRingBase(0x0000000030000000ULL, 3u), (8ULL << 56) | 0x0000000030000000ULL);
    EXPECT_EQ(EncodeRingBase(0x0000000030000000ULL, 20u), (15ULL << 56) | 0x0000000030000000ULL);

    // 256-bit DTE encode/decode round-trip (4-level & 3-level).
    AmdViDteConfig cfg{};
    cfg.valid = true;
    cfg.tv = true;
    cfg.mode = kDteMode4Level;
    cfg.page_table_root = 0x00000000ABCD0000ULL;
    cfg.domain_id = 0x3A5Bu;
    cfg.ir = true;
    cfg.iw = true;
    cfg.sys_mgt = 3u;
    cfg.iv = true;
    cfg.init_pass = true;
    cfg.ext_int_pass = true;
    cfg.nmi_pass = true;
    SetLintPass(cfg, true);
    cfg.allow_exclusion = true;
    cfg.iotlb_enable = true;

    const AmdViDte dte = EncodeDte(cfg);
    EXPECT_EQ(dte.qword[0] & kDteQ0Valid, kDteQ0Valid);
    EXPECT_EQ(dte.qword[0] & kDteQ0Tv, kDteQ0Tv);
    EXPECT_EQ((dte.qword[0] & kDteQ0ModeMask) >> kDteQ0ModeShift, 4ULL);
    EXPECT_EQ(dte.qword[0] & kDteQ0PtRootMask, 0x00000000ABCD0000ULL);
    EXPECT_EQ(dte.qword[0] & (kDteQ0Ir | kDteQ0Iw), kDteQ0Ir | kDteQ0Iw);
    EXPECT_EQ(dte.qword[1] & kDteQ1DomainIdMask, 0x3A5BULL);
    EXPECT_EQ((dte.qword[1] & kDteQ1SysMgtMask) >> kDteQ1SysMgtShift, 3ULL);
    EXPECT_EQ(dte.qword[2] & kDteQ2Iv, kDteQ2Iv);
    EXPECT_EQ(dte.qword[2] & kDteQ2InitPass, kDteQ2InitPass);
    EXPECT_EQ(dte.qword[2] & kDteQ2ExtIntPass, kDteQ2ExtIntPass);
    EXPECT_EQ(dte.qword[2] & kDteQ2NmiPass, kDteQ2NmiPass);
    EXPECT_EQ(dte.qword[2] & kDteQ2Lint0Pass, kDteQ2Lint0Pass);
    EXPECT_EQ(dte.qword[2] & kDteQ2Lint1Pass, kDteQ2Lint1Pass);

    const AmdViDteConfig dec = DecodeDte(dte);
    EXPECT_TRUE(dec.valid);
    EXPECT_TRUE(dec.tv);
    EXPECT_EQ(dec.mode, kDteMode4Level);
    EXPECT_EQ(dec.page_table_root, 0x00000000ABCD0000ULL);
    EXPECT_EQ(dec.domain_id, 0x3A5Bu);
    EXPECT_TRUE(dec.ir);
    EXPECT_TRUE(dec.iw);
    EXPECT_EQ(dec.sys_mgt, 3u);
    EXPECT_TRUE(dec.iv);
    EXPECT_TRUE(dec.init_pass);
    EXPECT_TRUE(dec.ext_int_pass);
    EXPECT_TRUE(dec.nmi_pass);
    EXPECT_TRUE(dec.lint0_pass);
    EXPECT_TRUE(dec.lint1_pass);
    EXPECT_TRUE(dec.allow_exclusion);
    EXPECT_TRUE(dec.iotlb_enable);

    // 3-level mode with LintPass off, IW off.
    AmdViDteConfig cfg3{};
    cfg3.valid = true;
    cfg3.tv = true;
    cfg3.mode = kDteMode3Level;
    cfg3.page_table_root = 0x0000000055550000ULL;
    cfg3.domain_id = 7u;
    cfg3.ir = true;
    cfg3.iw = false;
    SetLintPass(cfg3, false);
    const AmdViDteConfig dec3 = DecodeDte(EncodeDte(cfg3));
    EXPECT_EQ(dec3.mode, kDteMode3Level);
    EXPECT_EQ(dec3.page_table_root, 0x0000000055550000ULL);
    EXPECT_TRUE(dec3.ir);
    EXPECT_FALSE(dec3.iw);
    EXPECT_FALSE(dec3.lint0_pass);
    EXPECT_FALSE(dec3.lint1_pass);
}

void TestAmdViCommandsEventsPagingAndIvmd()
{
    // Command descriptors.
    const AmdViCommand cw = MakeCmdCompletionWait(0x0000000012345678ULL, 0xDEADBEEFCAFEBABEULL, true, true, true);
    EXPECT_EQ(CommandOpcode(cw), static_cast<u8>(AmdViCmdOpcode::CompletionWait));
    EXPECT_EQ(cw.qword[0] & (kCmdCwStore | kCmdCwInterrupt | kCmdCwFlushQueue),
              kCmdCwStore | kCmdCwInterrupt | kCmdCwFlushQueue);
    EXPECT_EQ(cw.qword[0] & kCmdCwStoreAddrMask, 0x0000000012345678ULL);
    EXPECT_EQ(cw.qword[1], 0xDEADBEEFCAFEBABEULL);

    const AmdViCommand cw_nostore = MakeCmdCompletionWait(0x12345678ULL, 0x9999ULL, false, true, false);
    EXPECT_EQ(cw_nostore.qword[0] & kCmdCwStore, 0ULL);
    EXPECT_EQ(cw_nostore.qword[0] & kCmdCwStoreAddrMask, 0ULL);
    EXPECT_EQ(cw_nostore.qword[1], 0ULL);

    const AmdViCommand inv_dev = MakeCmdInvalidateDevtabEntry(0x0128u);
    EXPECT_EQ(CommandOpcode(inv_dev), static_cast<u8>(AmdViCmdOpcode::InvalidateDevtabEntry));
    EXPECT_EQ(inv_dev.qword[0] & 0xFFFFULL, 0x0128ULL);

    const AmdViCommand inv_dev_all = MakeCmdInvalidateDevtabAll();
    const AmdViCommand inv_all = MakeCmdInvalidateIommuAll();
    EXPECT_EQ(CommandOpcode(inv_dev_all), static_cast<u8>(AmdViCmdOpcode::InvalidateIommuAll));
    EXPECT_EQ(CommandOpcode(inv_all), static_cast<u8>(AmdViCmdOpcode::InvalidateIommuAll));

    const AmdViCommand inv_pg = MakeCmdInvalidateIommuPages(42u, kCmdInvPagesAllAddr, true, true);
    EXPECT_EQ(CommandOpcode(inv_pg), static_cast<u8>(AmdViCmdOpcode::InvalidateIommuPages));
    EXPECT_EQ((inv_pg.qword[0] >> 32) & 0xFFFFULL, 42ULL);
    EXPECT_EQ(inv_pg.qword[1], kCmdInvPagesAllAddr | kCmdInvPagesPde | kCmdInvPagesSize);

    // Event Log 128-bit decoder covering all 7 spec-required events + unknown.
    struct EventCase
    {
        u8 code;
        AmdViEventCode expected;
        const char* name;
    };
    const EventCase cases[] = {
        {0x01u, AmdViEventCode::IllegalDevTableEntry, "ILLEGAL_DEV_TABLE_ENTRY"},
        {0x02u, AmdViEventCode::IoPageFault, "IO_PAGE_FAULT"},
        {0x03u, AmdViEventCode::DevTabHardwareError, "DEV_TAB_HARDWARE_ERROR"},
        {0x04u, AmdViEventCode::PageTabHardwareError, "PAGE_TAB_HARDWARE_ERROR"},
        {0x05u, AmdViEventCode::IllegalCommandError, "ILLEGAL_COMMAND_ERROR"},
        {0x06u, AmdViEventCode::CommandHardwareError, "COMMAND_HARDWARE_ERROR"},
        {0x07u, AmdViEventCode::IotlbInvTimeout, "IOTLB_INV_TIMEOUT"},
    };
    for (const auto& tc : cases)
    {
        AmdViRawEvent raw{};
        raw.qword[0] = (static_cast<u64>(tc.code) << kEventCodeShift) |
                       (static_cast<u64>(kEventFlagRw | kEventFlagPr) << 48) | (0x0077ULL << 32) | 0x0210ULL;
        raw.qword[1] = 0x0000000123456000ULL;
        const AmdViEvent ev = DecodeEvent(raw);
        EXPECT_TRUE(ev.valid);
        EXPECT_EQ(ev.code, tc.expected);
        EXPECT_EQ(ev.raw_code, tc.code);
        EXPECT_EQ(ev.device_id, 0x0210u);
        EXPECT_EQ(ev.domain_id, 0x0077u);
        EXPECT_EQ(ev.flags, static_cast<u16>(kEventFlagRw | kEventFlagPr));
        EXPECT_EQ(ev.address, 0x0000000123456000ULL);
        EXPECT_STREQ(EventCodeName(ev.code), tc.name);
    }
    const AmdViEvent bad_ev = DecodeEvent(0x0AULL << kEventCodeShift, 0ULL);
    EXPECT_FALSE(bad_ev.valid);
    EXPECT_EQ(bad_ev.code, AmdViEventCode::Unknown);
    EXPECT_STREQ(EventCodeName(bad_ev.code), "UNKNOWN");

    // AMD I/O PDE/PTE bit helpers.
    const u64 dir_e = MakeIoDirEntry(0x0000000011223000ULL, kPteNextLevelPdpt, true, true, true);
    EXPECT_TRUE(PteIsPresent(dir_e));
    EXPECT_EQ(PteNextLevel(dir_e), kPteNextLevelPdpt);
    EXPECT_EQ(dir_e & (kPtePresent | kPteFc | kPteIr | kPteIw), kPtePresent | kPteFc | kPteIr | kPteIw);
    EXPECT_EQ(PteLeafPageSizeBytes(dir_e), 0ULL);

    const u64 pte4k = MakeIoLeafPte4K(0x0000000044556000ULL, true, false, false);
    EXPECT_TRUE(PteIsPresent(pte4k));
    EXPECT_EQ(PteNextLevel(pte4k), kPteNextLevelLeaf4K);
    EXPECT_EQ(PteLeafPageSizeBytes(pte4k), kPageBytes);
    EXPECT_EQ(PteLeafPhysBase(pte4k), 0x0000000044556000ULL);
    EXPECT_EQ(pte4k & kPteIr, kPteIr);
    EXPECT_EQ(pte4k & kPteIw, 0ULL);

    const u64 pde2m = MakeIoLeafPde2M(0x0000000000600000ULL, true, true, true);
    EXPECT_TRUE(PteIsLargeLeaf(pde2m));
    EXPECT_EQ(PteLeafPageSizeBytes(pde2m), kMiB2);
    EXPECT_EQ(PteLeafPhysBase(pde2m), 0x0000000000600000ULL);
    EXPECT_EQ(pde2m & kPteFc, kPteFc);

    const u64 pdpte1g = MakeIoLeafPdpte1G(3ULL * kGiB, true, true, false);
    EXPECT_TRUE(PteIsLargeLeaf(pdpte1g));
    EXPECT_EQ(PteLeafPageSizeBytes(pdpte1g), kGiB);
    EXPECT_EQ(PteLeafPhysBase(pdpte1g), 3ULL * kGiB);

    // IVMD identity region range builder.
    const AmdViIvmdRange r_all =
        BuildIvmdIdentityRange(0x20u, kIvmdFlagUnity | kIvmdFlagIr | kIvmdFlagIw, 0u, 0u, 0x000C0123ULL, 0x0000F500ULL);
    EXPECT_TRUE(r_all.valid);
    EXPECT_EQ(r_all.phys_start, 0x000C0000ULL);
    EXPECT_EQ(r_all.phys_end, 0x000D0000ULL);
    EXPECT_EQ(r_all.devid_start, 0x0000u);
    EXPECT_EQ(r_all.devid_end, 0xFFFFu);
    EXPECT_TRUE(r_all.unity && r_all.ir && r_all.iw && !r_all.exclusion);

    const AmdViIvmdRange r_range =
        BuildIvmdIdentityRange(0x22u, kIvmdFlagExclusion | kIvmdFlagIr, 0x0100u, 0x01FFu, 0x100000ULL, 0x2000ULL);
    EXPECT_TRUE(r_range.valid);
    EXPECT_EQ(r_range.devid_start, 0x0100u);
    EXPECT_EQ(r_range.devid_end, 0x01FFu);
    EXPECT_TRUE(r_range.exclusion && r_range.ir && !r_range.iw);

    // Reject invalid / overflowing IVMD regions.
    EXPECT_FALSE(BuildIvmdIdentityRange(0x20u, kIvmdFlagUnity, 0u, 0u, 0x1000ULL, 0ULL).valid);
    EXPECT_FALSE(BuildIvmdIdentityRange(0x20u, kIvmdFlagUnity, 0u, 0u, ~0ULL - 0x100ULL, 0x200ULL).valid);
    EXPECT_FALSE(BuildIvmdIdentityRange(0x22u, kIvmdFlagUnity, 0x0200u, 0x0100u, 0x1000ULL, 0x1000ULL).valid);
    EXPECT_FALSE(BuildIvmdIdentityRange(0x20u, kIvmdFlagUnity, 0u, 0u, 1ULL << 52, 0x1000ULL).valid);
    EXPECT_FALSE(BuildIvmdIdentityRange(0x99u, kIvmdFlagUnity, 0u, 0u, 0x1000ULL, 0x1000ULL).valid);
}

void TestAmdViMmioAndWalkProductionTu()
{
    AmdViResetForHostTest();

    alignas(16) std::array<u8, kMmioWindowBytes> mmio{};
    AmdViCommandRing4K cmd_ring{};
    AmdViEventRing4K ev_ring{};
    u64 cw_word = 0ULL;

    auto write64 = [&](u32 off, u64 val) { *reinterpret_cast<volatile u64*>(mmio.data() + off) = val; };
    auto read64 = [&](u32 off) -> u64 { return *reinterpret_cast<volatile u64*>(mmio.data() + off); };

    // 1. Decode EFR from MMIO + fallback when MMIO EFR is 0.
    const u64 efr_val =
        kEfrPreFSup | kEfrNxSup | kEfrIaSup | kEfrXtSup | (2ULL << kEfrHatsShift) | (0x14ULL << kEfrPasMaxShift);
    write64(kRegExtFeature, efr_val);
    AmdViIommuInfo info{};
    info.register_base_phys = 0xFEB80000ULL;
    info.register_mmio = mmio.data();
    info.cmd_buf_phys = 0x0000000010400000ULL;
    info.cmd_buf_virt = &cmd_ring;
    info.event_log_phys = 0x0000000010500000ULL;
    info.event_log_virt = &ev_ring;
    info.completion_phys = 0x0000000010600000ULL;
    info.completion_virt = &cw_word;

    AmdViDecodeFromMmio(&info, mmio.data());
    EXPECT_EQ(info.efr_raw, efr_val);
    EXPECT_TRUE(info.pref_sup && info.nx_sup && info.ia_sup && info.xt_sup);
    EXPECT_FALSE(info.ppr_sup || info.ga_sup);
    EXPECT_EQ(info.hats, 2u);
    EXPECT_EQ(info.pas_max, 0x14u);

    // Fallback EFR from IVHD when MMIO EFR reads 0.
    write64(kRegExtFeature, 0ULL);
    AmdViIommuInfo fallback_info{};
    AmdViDecodeFromMmio(&fallback_info, mmio.data(), kEfrNxSup | kEfrPprSup);
    EXPECT_TRUE(fallback_info.nx_sup && fallback_info.ppr_sup && !fallback_info.ia_sup);

    // 2. Program MMIO with ia_sup=true (INVALIDATE_IOMMU_ALL + COMPLETION_WAIT).
    AmdViPagingState paging{};
    paging.dev_table_phys = 0x0000000020000000ULL;
    paging.dev_table_bytes = 64u * 1024u;
    paging.dev_table_entries = paging.dev_table_bytes / 32u;
    paging.pml4_phys = 0x0000000020100000ULL;
    paging.pdpt_phys = 0x0000000020200000ULL;
    paging.pt_levels = 4u;

    auto prog_r = AmdViProgramOneMmio(info, paging, /*wait_hw_ready=*/false);
    EXPECT_TRUE(prog_r.has_value());
    EXPECT_TRUE(info.enabled);
    EXPECT_EQ(read64(kRegDeviceTableBase), EncodeDeviceTableBase(paging.dev_table_phys, paging.dev_table_bytes));
    EXPECT_EQ(read64(kRegCommandBufferBase), EncodeRingBase(info.cmd_buf_phys, kRingLen256));
    EXPECT_EQ(read64(kRegEventLogBase), EncodeRingBase(info.event_log_phys, kRingLen256));
    EXPECT_EQ(read64(kRegControl) & (kCtrlIommuEn | kCtrlCmdBufEn | kCtrlEventLogEn),
              kCtrlIommuEn | kCtrlCmdBufEn | kCtrlEventLogEn);
    EXPECT_EQ(CommandOpcode(cmd_ring.entries[0]), static_cast<u8>(AmdViCmdOpcode::InvalidateIommuAll));
    EXPECT_EQ(CommandOpcode(cmd_ring.entries[1]), static_cast<u8>(AmdViCmdOpcode::CompletionWait));
    EXPECT_EQ(read64(kRegCmdTail), 32ULL);

    // Re-calling AmdViProgramOneMmio when IommuEn is already set is an idempotent no-op.
    auto prog_again = AmdViProgramOneMmio(info, paging, /*wait_hw_ready=*/false);
    EXPECT_TRUE(prog_again.has_value());
    EXPECT_EQ(read64(kRegCmdTail), 32ULL);

    // 3. Program MMIO with ia_sup=false (gm:s13:02):
    //    (a) wait_hw_ready=false must fail closed because the 256-slot ring
    //        cannot hold the full DTE + 65,536-domain invalidation without
    //        hardware progress.
    write64(kRegControl, 0ULL);
    info.enabled = false;
    info.ia_sup = false;
    auto prog_legacy_nowait = AmdViProgramOneMmio(info, paging, /*wait_hw_ready=*/false);
    EXPECT_FALSE(prog_legacy_nowait.has_value());
    EXPECT_FALSE(info.enabled);
    EXPECT_EQ(read64(kRegControl) & kCtrlIommuEn, 0ULL);

    //    (b) With a simulated hardware CmdTail responder and wait_hw_ready=true,
    //        ia_sup=false completes batched DTE + all-domain invalidation.
    struct LegacySimState
    {
        void* mmio = nullptr;
        AmdViCommandRing4K* ring = nullptr;
        volatile u64* cw = nullptr;
        u32 devtab_cmds = 0u;
        u32 page_cmds = 0u;
        u32 cw_cmds = 0u;
    };
    static LegacySimState g_leg_sim{};
    g_leg_sim = LegacySimState{mmio.data(), &cmd_ring, &cw_word, 0u, 0u, 0u};
    AmdViSetHostMmioWriteHookForHostTest(
        [](void* base, u32 off, u64 val)
        {
            if (base != g_leg_sim.mmio)
                return;
            if (off == kRegControl)
            {
                u64 st = 0ULL;
                if ((val & kCtrlCmdBufEn) != 0ULL)
                    st |= kStatusCmdBufRun;
                if ((val & kCtrlEventLogEn) != 0ULL)
                    st |= kStatusEventLogRun;
                std::memcpy(static_cast<u8*>(base) + kRegStatus, &st, sizeof(st));
                return;
            }
            if (off != kRegCmdTail)
                return;
            u64 head = 0ULL;
            std::memcpy(&head, static_cast<u8*>(base) + kRegCmdHead, sizeof(head));
            u32 h = static_cast<u32>(head & kRingPtrMask);
            const u32 t = static_cast<u32>(val & kRingPtrMask);
            while (h != t)
            {
                const AmdViCommand& c = g_leg_sim.ring->entries[h / kRingEntryBytes];
                const u8 op = CommandOpcode(c);
                if (op == static_cast<u8>(AmdViCmdOpcode::InvalidateDevtabEntry))
                    ++g_leg_sim.devtab_cmds;
                else if (op == static_cast<u8>(AmdViCmdOpcode::InvalidateIommuPages))
                    ++g_leg_sim.page_cmds;
                else if (op == static_cast<u8>(AmdViCmdOpcode::CompletionWait))
                {
                    ++g_leg_sim.cw_cmds;
                    if ((c.qword[0] & kCmdCwStore) != 0ULL)
                        *g_leg_sim.cw = c.qword[1];
                }
                h = RingAdvanceOffset(h, kRing4KBytes);
            }
            const u64 new_head = static_cast<u64>(h);
            std::memcpy(static_cast<u8*>(base) + kRegCmdHead, &new_head, sizeof(new_head));
        });
    auto prog_legacy = AmdViProgramOneMmio(info, paging, /*wait_hw_ready=*/true);
    AmdViSetHostMmioWriteHookForHostTest(nullptr);
    EXPECT_TRUE(prog_legacy.has_value());
    EXPECT_TRUE(info.enabled);
    EXPECT_EQ(g_leg_sim.devtab_cmds, paging.dev_table_entries);
    EXPECT_EQ(g_leg_sim.page_cmds, 65536u);
    EXPECT_TRUE(g_leg_sim.cw_cmds >= 260u);

    // 4. Command ring wrap-around + full-ring backpressure.
    write64(kRegCmdHead, 0ULL);
    info.cmd_tail_offset = kRing4KBytes - kRingEntryBytes; // last slot before wrap -> next_tail == 0 == head -> full!
    EXPECT_FALSE(AmdViEnqueueCommand(info, MakeCmdInvalidateIommuAll()));
    write64(kRegCmdHead, 16ULL); // advance head so slot 255 fits and wraps tail to 0
    EXPECT_TRUE(AmdViEnqueueCommand(info, MakeCmdInvalidateIommuAll()));
    EXPECT_EQ(info.cmd_tail_offset, 0u);
    EXPECT_EQ(read64(kRegCmdTail), 0ULL);

    // 5. Event Log ring drain across wrap-around + AmdViPollEvents stats.
    EXPECT_TRUE(AmdViRegisterFakeIommuForHostTest(info));
    EXPECT_TRUE(AmdViAvailable());
    EXPECT_EQ(AmdViIommuCount(), 1u);
    EXPECT_NE(AmdViGetIommu(0u), nullptr);
    EXPECT_EQ(AmdViGetIommu(1u), nullptr);

    // Place 2 events wrapping from slot 255 -> slot 0.
    ev_ring.entries[255].qword[0] = (static_cast<u64>(AmdViEventCode::IoPageFault) << kEventCodeShift) | 0x0010ULL;
    ev_ring.entries[255].qword[1] = 0x00000000BAD00000ULL;
    ev_ring.entries[0].qword[0] = (static_cast<u64>(AmdViEventCode::IotlbInvTimeout) << kEventCodeShift) | 0x0028ULL;
    ev_ring.entries[0].qword[1] = 0x00000000FEE00000ULL;
    write64(kRegEventHead, 255u * kRingEntryBytes);
    write64(kRegEventTail, 1u * kRingEntryBytes);
    write64(kRegStatus, kStatusEventOverflow | kStatusEventLogInt);

    const u32 drained = AmdViPollEvents();
    EXPECT_EQ(drained, 2u);
    EXPECT_EQ(read64(kRegEventHead), 16ULL);
    const AmdViEventStats snap = AmdViEventStatsSnapshot();
    EXPECT_EQ(snap.events_drained, 2ULL);
    EXPECT_EQ(snap.overflows, 1ULL);
    EXPECT_EQ(snap.last_event.code, AmdViEventCode::IotlbInvTimeout);
    EXPECT_EQ(snap.last_event.device_id, 0x0028u);

    // 6. Software table walk (4-level, 3-level, mode=0 passthrough, RO write deny, OOB IOVA).
    alignas(32) AmdViDte dtes[4]{};
    alignas(64) std::array<u64, 512> pml4{};
    alignas(64) std::array<u64, 512> pdpt{};
    constexpr u64 kPml4Phys = 0x0000000010100000ULL;
    constexpr u64 kPdptPhys = 0x0000000010200000ULL;

    pml4[0] = MakeIoDirEntry(kPdptPhys, kPteNextLevelPdpt, true, true, false);
    for (u32 i = 0; i < 512u; ++i)
        pdpt[i] = MakeIoLeafPdpte1G(static_cast<u64>(i) * kGiB, true, true, false);

    AmdViDteConfig d4{};
    d4.valid = true;
    d4.tv = true;
    d4.mode = kDteMode4Level;
    d4.page_table_root = kPml4Phys;
    d4.ir = true;
    d4.iw = true;
    dtes[0] = EncodeDte(d4);

    AmdViDteConfig d3 = d4;
    d3.mode = kDteMode3Level;
    d3.page_table_root = kPdptPhys;
    d3.iw = false; // read-only
    dtes[1] = EncodeDte(d3);

    AmdViDteConfig d0 = d4;
    d0.mode = kDteModeDisabled;
    dtes[2] = EncodeDte(d0);

    auto w0 =
        AmdViWalkTables(dtes, 4u, pml4.data(), kPml4Phys, pdpt.data(), kPdptPhys, 0u, (5ULL * kGiB) + 0x1234ULL, true);
    EXPECT_TRUE(w0.has_value());
    EXPECT_EQ(w0.value(), (5ULL * kGiB) + 0x1234ULL);

    auto w1_rd = AmdViWalkTables(dtes, 4u, pml4.data(), kPml4Phys, pdpt.data(), kPdptPhys, 1u, 0x80005000ULL, false);
    EXPECT_TRUE(w1_rd.has_value());
    EXPECT_EQ(w1_rd.value(), 0x80005000ULL);

    auto w1_wr = AmdViWalkTables(dtes, 4u, pml4.data(), kPml4Phys, pdpt.data(), kPdptPhys, 1u, 0x80005000ULL, true);
    EXPECT_FALSE(w1_wr.has_value());
    EXPECT_EQ(w1_wr.error(), core::ErrorCode::PermissionDenied);

    auto w1_oob = AmdViWalkTables(dtes, 4u, pml4.data(), kPml4Phys, pdpt.data(), kPdptPhys, 1u, 1ULL << 39, false);
    EXPECT_FALSE(w1_oob.has_value());
    EXPECT_EQ(w1_oob.error(), core::ErrorCode::InvalidArgument);

    auto w2 =
        AmdViWalkTables(dtes, 4u, pml4.data(), kPml4Phys, pdpt.data(), kPdptPhys, 2u, 0x0000123456789000ULL, true);
    EXPECT_TRUE(w2.has_value());
    EXPECT_EQ(w2.value(), 0x0000123456789000ULL);

    // Invalid DTE (slot 3 zeroed) -> NotFound.
    auto w3 = AmdViWalkTables(dtes, 4u, pml4.data(), kPml4Phys, pdpt.data(), kPdptPhys, 3u, 0x1000ULL, false);
    EXPECT_FALSE(w3.has_value());
    EXPECT_EQ(w3.error(), core::ErrorCode::NotFound);

    // Valid=1, TV=0, Mode=0 -> must fail closed (AMD IOMMU Spec §2.2.2 Table 7).
    AmdViDteConfig d0_notv = d4;
    d0_notv.tv = false;
    d0_notv.mode = kDteModeDisabled;
    dtes[3] = EncodeDte(d0_notv);
    auto w3_notv = AmdViWalkTables(dtes, 4u, pml4.data(), kPml4Phys, pdpt.data(), kPdptPhys, 3u, 0x1000ULL, false);
    EXPECT_FALSE(w3_notv.has_value());
    EXPECT_EQ(w3_notv.error(), core::ErrorCode::NotFound);

    AmdViResetForHostTest();
}

// ---------------------------------------------------------------------------
// 2. Intel CET Supervisor Shadow-Stack Token Priming + #CP Diagnostics Tests
// ---------------------------------------------------------------------------

void TestCetSupervisorTokenAndCpDecode()
{
    constexpr u64 kHigherBase = 0xFFFF800020000000ULL;
    constexpr u64 kValidSspTop = kHigherBase + 4096ULL - 8ULL;

    // CetBuildSupervisorToken: bit 0 = 0 (unbusy), bits 2:1 = 0, self-referential higher-half SSP.
    const u64 token = CetBuildSupervisorToken(kValidSspTop);
    EXPECT_EQ(token, kValidSspTop);
    EXPECT_EQ(token & kCetSupervisorTokenBusyBit, 0ULL);
    EXPECT_EQ(token & kCetSupervisorTokenReservedMask, 0ULL);
    EXPECT_TRUE(CetIsValidSupervisorToken(token, kValidSspTop, false));
    EXPECT_FALSE(CetIsValidSupervisorToken(token, kValidSspTop, true));
    EXPECT_TRUE(CetIsValidSupervisorToken(token | kCetSupervisorTokenBusyBit, kValidSspTop, true));
    EXPECT_FALSE(CetIsValidSupervisorToken(token | 0x2ULL, kValidSspTop, false));
    EXPECT_FALSE(CetIsValidSupervisorToken(token | 0x4ULL, kValidSspTop, false));
    EXPECT_FALSE(CetIsValidSupervisorToken(token, kValidSspTop - 8ULL, false));

    // Reject lower-half, zero, and misaligned SSPs.
    EXPECT_EQ(CetBuildSupervisorToken(0ULL), 0ULL);
    EXPECT_EQ(CetBuildSupervisorToken(0x00007FFFFFFFEFF8ULL), 0ULL);
    EXPECT_EQ(CetBuildSupervisorToken(kHigherBase + 1ULL), 0ULL);
    EXPECT_EQ(CetBuildSupervisorToken(kHigherBase + 4ULL), 0ULL);
    EXPECT_EQ(CetBuildSupervisorToken(kHigherBase + 7ULL), 0ULL);

    // CetSeedSupervisorTokenStack: zeroes poisoned slots and primes self-referential token.
    alignas(16) std::array<u64, 128> shadow_stack{};
    shadow_stack.fill(0xCAFEBABE12345678ULL);

    // 2-arg call on a host user-space pointer MUST fail closed (non-higher-half).
    EXPECT_EQ(CetSeedSupervisorTokenStack(shadow_stack.data(), shadow_stack.size() * sizeof(u64)), 0ULL);

    // 3-arg call with synthetic higher-half kernel mapping primes cleanly.
    const u64 seeded_ssp =
        CetSeedSupervisorTokenStack(shadow_stack.data(), shadow_stack.size() * sizeof(u64), kHigherBase);
    const u64 expected_top = kHigherBase + shadow_stack.size() * sizeof(u64) - sizeof(u64);
    EXPECT_EQ(seeded_ssp, expected_top);
    for (usize i = 0; i + 1u < shadow_stack.size(); ++i)
        EXPECT_EQ(shadow_stack[i], 0ULL);
    EXPECT_EQ(shadow_stack.back(), expected_top);
    EXPECT_TRUE(CetIsValidSupervisorToken(shadow_stack.back(), seeded_ssp, false));

    // Edge rejections: nullptr, <16 bytes, non-8-byte-aligned length/VA, VA wrap-around.
    EXPECT_EQ(CetSeedSupervisorTokenStack(nullptr, 64ULL, kHigherBase), 0ULL);
    EXPECT_EQ(CetSeedSupervisorTokenStack(shadow_stack.data(), 8ULL, kHigherBase), 0ULL);
    EXPECT_EQ(CetSeedSupervisorTokenStack(shadow_stack.data(), 20ULL, kHigherBase), 0ULL);
    EXPECT_EQ(CetSeedSupervisorTokenStack(shadow_stack.data(), 64ULL, kHigherBase + 4ULL), 0ULL);
    EXPECT_EQ(CetSeedSupervisorTokenStack(shadow_stack.data(), 64ULL, ~0ULL - 16ULL), 0ULL);

    // Verify CetComputeEnablePlan accepts the primed SSP cleanly (backwards-compatibility).
    CetStatus st{};
    st.ss_supported = true;
    st.ibt_supported = true;
    const CetEnablePlan plan = CetComputeEnablePlan(st, seeded_ssp, kCetCr0WpBit, true);
    EXPECT_TRUE(plan.should_enable);
    EXPECT_TRUE(plan.enable_ss);
    EXPECT_TRUE(plan.enable_ibt);
    EXPECT_TRUE(plan.set_pl0_ssp);
    EXPECT_EQ(plan.reason, CetPlanReason::kReady);

    // #CP error-code mnemonic decoding (Intel SDM Vol. 3A §6.15).
    EXPECT_STREQ(CetDecodeControlProtectionFault(1ULL), "NEAR_RET");
    EXPECT_STREQ(CetDecodeControlProtectionFault(2ULL), "FAR_RET_IRET");
    EXPECT_STREQ(CetDecodeControlProtectionFault(3ULL), "ENDBRANCH");
    EXPECT_STREQ(CetDecodeControlProtectionFault(4ULL), "RSTORSSP");
    EXPECT_STREQ(CetDecodeControlProtectionFault(5ULL), "SETSSBSY");
    EXPECT_STREQ(CetDecodeControlProtectionFault(0ULL), "UNKNOWN");
    EXPECT_STREQ(CetDecodeControlProtectionFault(6ULL), "UNKNOWN");
    EXPECT_STREQ(CetDecodeControlProtectionFault(0x7FFFULL), "UNKNOWN");
    EXPECT_STREQ(CetDecodeControlProtectionFault(0x10001ULL), "UNKNOWN");

    // Bit 15 (ENCL) preserves the underlying #CP reason code.
    EXPECT_STREQ(CetDecodeControlProtectionFault(1ULL | kCetCpEnclaveBit), "NEAR_RET");
    EXPECT_STREQ(CetDecodeControlProtectionFault(3ULL | kCetCpEnclaveBit), "ENDBRANCH");
    EXPECT_STREQ(CetDecodeControlProtectionFault(5ULL | kCetCpEnclaveBit), "SETSSBSY");
    EXPECT_STREQ(CetDecodeControlProtectionFault(0ULL | kCetCpEnclaveBit), "UNKNOWN");
    EXPECT_EQ(CetClassifyControlProtectionFault(4ULL), CetCpFaultKind::kRstorssp);
}

// ---------------------------------------------------------------------------
// 3. Per-Image Exploit Guard Matrix Tests
// ---------------------------------------------------------------------------

std::vector<u8> BuildSyntheticPe(bool is_pe64, u16 dll_chars, u32 ex_dll_chars, bool wx_section, bool signed_dir,
                                 bool debug_via_rva_only = false)
{
    std::vector<u8> pe(1024u, 0u);
    pe[0] = 'M';
    pe[1] = 'Z';
    constexpr usize kPeOff = 0x40u;
    WriteLe32(pe, 0x3Cu, static_cast<u32>(kPeOff));

    pe[kPeOff + 0] = 'P';
    pe[kPeOff + 1] = 'E';
    WriteLe16(pe, kPeOff + 4u + 2u, 1u); // NumberOfSections
    const u16 opt_size = is_pe64 ? 240u : 224u;
    WriteLe16(pe, kPeOff + 4u + 16u, opt_size);

    constexpr usize kOptOff = kPeOff + 24u;
    WriteLe16(pe, kOptOff + 0u, is_pe64 ? kPeOptHdr64Magic : kPeOptHdr32Magic);
    WriteLe32(pe, kOptOff + 60u, 0x200u); // SizeOfHeaders
    WriteLe16(pe, kOptOff + 70u, dll_chars);

    const usize num_dirs_off = is_pe64 ? 108u : 92u;
    const usize dirs_off = is_pe64 ? 112u : 96u;
    WriteLe32(pe, kOptOff + num_dirs_off, 16u);

    if (signed_dir)
    {
        WriteLe32(pe, kOptOff + dirs_off + kPeDataDirSecurity * 8u + 0u, 0x380u);
        WriteLe32(pe, kOptOff + dirs_off + kPeDataDirSecurity * 8u + 4u, 0x20u);
    }

    if (ex_dll_chars != 0u)
    {
        WriteLe32(pe, kOptOff + dirs_off + kPeDataDirDebug * 8u + 0u, 0x1000u); // Debug Dir RVA
        WriteLe32(pe, kOptOff + dirs_off + kPeDataDirDebug * 8u + 4u, 28u);     // 1 entry
        // Debug directory entry at file offset 0x200 (mapped at RVA 0x1000).
        WriteLe32(pe, 0x200u + 12u, kImageDebugTypeExDllCharacteristics);
        WriteLe32(pe, 0x200u + 16u, 4u);
        WriteLe32(pe, 0x200u + 20u, 0x1040u);                          // AddressOfRawData (RVA)
        WriteLe32(pe, 0x200u + 24u, debug_via_rva_only ? 0u : 0x240u); // PointerToRawData
        WriteLe32(pe, 0x240u, ex_dll_chars);
    }

    const usize sec_off = kOptOff + opt_size;
    pe[sec_off + 0] = '.';
    pe[sec_off + 1] = 't';
    pe[sec_off + 2] = 'e';
    pe[sec_off + 3] = 'x';
    pe[sec_off + 4] = 't';
    WriteLe32(pe, sec_off + 8u, 0x200u);
    WriteLe32(pe, sec_off + 12u, 0x1000u);
    WriteLe32(pe, sec_off + 16u, 0x180u);
    WriteLe32(pe, sec_off + 20u, 0x200u);
    WriteLe32(pe, sec_off + 36u, wx_section ? (kPeScnMemExecute | kPeScnMemWrite) : kPeScnMemExecute);
    return pe;
}

std::vector<u8> BuildSyntheticElf64(bool is_pie, bool exec_stack, bool wx_load)
{
    std::vector<u8> elf(256u, 0u);
    elf[0] = 0x7Fu;
    elf[1] = 'E';
    elf[2] = 'L';
    elf[3] = 'F';
    elf[4] = 2u; // ELFCLASS64
    WriteLe16(elf, 16u, is_pie ? 3u /* ET_DYN */ : 2u /* ET_EXEC */);
    WriteLe64(elf, 32u, 64ULL); // e_phoff
    WriteLe16(elf, 54u, 56u);   // e_phentsize
    WriteLe16(elf, 56u, 2u);    // e_phnum

    // PHDR 0: PT_LOAD
    WriteLe32(elf, 64u + 0u, 1u); // PT_LOAD
    WriteLe32(elf, 64u + 4u, wx_load ? 0x7u /* R|W|X */ : 0x5u /* R|X */);

    // PHDR 1: PT_GNU_STACK
    WriteLe32(elf, 64u + 56u + 0u, 0x6474E551u); // PT_GNU_STACK
    WriteLe32(elf, 64u + 56u + 4u, exec_stack ? 0x7u : 0x6u);
    return elf;
}

void TestPeAndElfMitigationExtractionAndBounds()
{
    // 1. Hardened PE32+ passes Strict policy.
    const auto pe64_hard = BuildSyntheticPe(
        /*is_pe64=*/true,
        static_cast<u16>(kImageDllCharacteristicsDynamicBase | kImageDllCharacteristicsNxCompat |
                         kImageDllCharacteristicsGuardCf | kImageDllCharacteristicsHighEntropyVa),
        kImageDllCharacteristicsExCetCompat | kImageDllCharacteristicsExForwardCfiCompat, /*wx_section=*/false,
        /*signed_dir=*/true);
    const PeMitigationInfo info64 = ExtractPeMitigationInfo(pe64_hard.data(), pe64_hard.size());
    EXPECT_TRUE(info64.valid);
    EXPECT_TRUE(info64.is_pe32_plus);
    EXPECT_TRUE(info64.has_dynamic_base);
    EXPECT_TRUE(info64.has_nx_compat);
    EXPECT_TRUE(info64.has_guard_cf);
    EXPECT_TRUE(info64.has_high_entropy_va);
    EXPECT_TRUE(info64.has_cet_compat);
    EXPECT_TRUE(info64.has_forward_cfi);
    EXPECT_FALSE(info64.has_wx_section);
    EXPECT_TRUE(info64.has_cert_table);
    EXPECT_FALSE(info64.authenticode_verified);

    // Every Strict requirement except signature is met. block_unsigned
    // fails closed (A-S9): a certificate table is not a signature.
    ImageMitigationPolicy strict_no_sig = ImageMitigationPolicy::Strict();
    strict_no_sig.block_unsigned = false;
    const MitigationEvalResult ok_res = EvaluatePeMitigations(info64, strict_no_sig);
    EXPECT_TRUE(ok_res.compliant);
    EXPECT_EQ(ok_res.violation_mask, kViolationNone);
    EXPECT_EQ(ok_res.violation_count, 0u);
    const MitigationEvalResult strict_res = EvaluatePeMitigations(info64, ImageMitigationPolicy::Strict());
    EXPECT_FALSE(strict_res.compliant);
    EXPECT_EQ(strict_res.violation_mask, kViolationUnsigned);

    // 2. PE32 with RVA-only Debug Directory resolution.
    const auto pe32 = BuildSyntheticPe(
        /*is_pe64=*/false,
        static_cast<u16>(kImageDllCharacteristicsDynamicBase | kImageDllCharacteristicsNxCompat |
                         kImageDllCharacteristicsGuardCf),
        kImageDllCharacteristicsExCetCompat, /*wx_section=*/false, /*signed_dir=*/false,
        /*debug_via_rva_only=*/true);
    const PeMitigationInfo info32 = ExtractPeMitigationInfo(pe32.data(), pe32.size());
    EXPECT_TRUE(info32.valid);
    EXPECT_FALSE(info32.is_pe32_plus);
    EXPECT_TRUE(info32.has_dynamic_base && info32.has_nx_compat && info32.has_guard_cf && info32.has_cet_compat);
    EXPECT_FALSE(info32.has_high_entropy_va || info32.has_forward_cfi || info32.has_cert_table);

    // Verify each of the 8 policy flags triggers its exact violation bit on a weak PE.
    const auto pe_weak = BuildSyntheticPe(/*is_pe64=*/true, 0u, 0u, /*wx_section=*/true, /*signed_dir=*/false);
    const PeMitigationInfo weak_info = ExtractPeMitigationInfo(pe_weak.data(), pe_weak.size());
    EXPECT_TRUE(weak_info.valid);
    const MitigationEvalResult weak_all = EvaluatePeMitigations(weak_info, ImageMitigationPolicy::Strict());
    EXPECT_FALSE(weak_all.compliant);
    EXPECT_EQ(weak_all.violation_count, 8u);
    EXPECT_EQ(weak_all.violation_mask, kViolationNx | kViolationAslr | kViolationHighEntropyVa | kViolationCfg |
                                           kViolationCetSs | kViolationCetIbt | kViolationStrictWx |
                                           kViolationUnsigned);

    // Single-flag isolation tests.
    for (u32 bit = 0; bit < 8u; ++bit)
    {
        const u32 flag_mask = 1u << bit;
        const ImageMitigationPolicy single = ImageMitigationPolicy::FromBitmask(flag_mask);
        const MitigationEvalResult r = EvaluatePeMitigations(weak_info, single);
        EXPECT_FALSE(r.compliant);
        EXPECT_EQ(r.violation_mask, flag_mask);
        EXPECT_EQ(r.violation_count, 1u);
    }

    // 3. Exhaustive truncation sweep: every prefix length 0..size-1 must NEVER read OOB.
    EXPECT_FALSE(ExtractPeMitigationInfo(nullptr, 0u).valid);
    EXPECT_FALSE(ExtractPeMitigationInfo(nullptr, 1024u).valid);
    for (usize trunc = 0; trunc < pe64_hard.size(); ++trunc)
    {
        const PeMitigationInfo t = ExtractPeMitigationInfo(pe64_hard.data(), trunc);
        // Any truncated prefix < optional-header end (0x58 + 240 = 328) must be invalid.
        if (trunc < 0x58u + 240u)
            EXPECT_FALSE(t.valid);
    }

    // 4. Hostile/corrupt PE headers with integer-overflowing fields -> zero OOB, fail-closed.
    {
        auto hostile = pe64_hard;
        WriteLe32(hostile, 0x3Cu, 0xFFFFFFFCu); // huge e_lfanew
        EXPECT_FALSE(ExtractPeMitigationInfo(hostile.data(), hostile.size()).valid);

        hostile = pe64_hard;
        WriteLe16(hostile, 0x40u + 4u + 16u, 0xFFFFu); // huge SizeOfOptionalHeader
        EXPECT_FALSE(ExtractPeMitigationInfo(hostile.data(), hostile.size()).valid);

        hostile = pe64_hard;
        WriteLe16(hostile, 0x40u + 4u + 2u, 0xFFFFu);                                 // huge NumberOfSections
        WriteLe32(hostile, 0x58u + 108u, 0xFFFFFFFFu);                                // huge NumberOfRvaAndSizes
        WriteLe32(hostile, 0x58u + 112u + kPeDataDirSecurity * 8u + 0u, 0xFFFFFFF0u); // OOB cert offset
        WriteLe32(hostile, 0x58u + 112u + kPeDataDirSecurity * 8u + 4u, 0x100u);
        WriteLe32(hostile, 0x200u + 24u, 0xFFFFFFFEu); // OOB debug PointerToRawData
        const PeMitigationInfo h_info = ExtractPeMitigationInfo(hostile.data(), hostile.size());
        EXPECT_TRUE(h_info.valid);
        EXPECT_FALSE(h_info.has_cert_table);
        EXPECT_FALSE(h_info.has_cet_compat);
    }

    // Corrupt image under non-permissive policy fails closed with kViolationMalformedImage.
    const PeMitigationInfo bad_info = ExtractPeMitigationInfo(pe64_hard.data(), 16u);
    EXPECT_TRUE(EvaluatePeMitigations(bad_info, ImageMitigationPolicy::Permissive()).compliant);
    const MitigationEvalResult bad_strict = EvaluatePeMitigations(bad_info, ImageMitigationPolicy::Baseline());
    EXPECT_FALSE(bad_strict.compliant);
    EXPECT_EQ(bad_strict.violation_mask, kViolationMalformedImage);

    // 5. ELF64 mitigation extraction & evaluation.
    const auto elf_clean = BuildSyntheticElf64(/*is_pie=*/true, /*exec_stack=*/false, /*wx_load=*/false);
    const auto elf_bad = BuildSyntheticElf64(/*is_pie=*/false, /*exec_stack=*/true, /*wx_load=*/true);
    EXPECT_TRUE(EvaluateElfMitigations(ExtractElfMitigationInfo(elf_clean.data(), elf_clean.size()),
                                       ImageMitigationPolicy::Baseline())
                    .compliant);
    const MitigationEvalResult elf_res = EvaluateElfMitigations(
        ExtractElfMitigationInfo(elf_bad.data(), elf_bad.size()), ImageMitigationPolicy::Baseline());
    EXPECT_FALSE(elf_res.compliant);
    EXPECT_EQ(elf_res.violation_mask, kViolationNx | kViolationAslr | kViolationStrictWx);
}

void TestMitigationTableAndSerializerParser()
{
    ImageMitigationTable tbl{};
    EXPECT_EQ(tbl.Count(), 0u);
    EXPECT_EQ(tbl.DefaultPolicy(), ImageMitigationPolicy::Permissive());

    // Set rules, verify case-insensitive + basename matching and upsert.
    EXPECT_TRUE(tbl.SetRule("browser.exe", ImageMitigationPolicy::Strict()));
    EXPECT_TRUE(tbl.SetRule("legacy.exe", ImageMitigationPolicy::Baseline()));
    EXPECT_TRUE(tbl.SetRule("*", ImageMitigationPolicy::Baseline())); // sets default policy
    EXPECT_EQ(tbl.Count(), 2u);
    EXPECT_EQ(tbl.DefaultPolicy(), ImageMitigationPolicy::Baseline());

    EXPECT_EQ(tbl.ResolvePolicy("BROWSER.EXE"), ImageMitigationPolicy::Strict());
    EXPECT_EQ(tbl.ResolvePolicy("/apps/Browser.exe"), ImageMitigationPolicy::Strict());
    EXPECT_EQ(tbl.ResolvePolicy("C:\\Program Files\\App\\LEGACY.EXE"), ImageMitigationPolicy::Baseline());
    EXPECT_EQ(tbl.ResolvePolicy("unknown.exe"), ImageMitigationPolicy::Baseline());

    // Upsert updates existing entry without growing count.
    ImageMitigationPolicy custom{};
    custom.nx_required = true;
    custom.cet_ss = true;
    EXPECT_TRUE(tbl.SetRule("LEGACY.EXE", custom));
    EXPECT_EQ(tbl.Count(), 2u);
    EXPECT_EQ(tbl.ResolvePolicy("legacy.exe"), custom);

    // Serialize -> Parse round-trip.
    char serialized[2048] = {};
    usize written = 0u;
    EXPECT_TRUE(SerializeMitigationPolicyTable(tbl, serialized, sizeof(serialized), &written));
    EXPECT_TRUE(written > 0u);

    ImageMitigationTable roundtrip{};
    const MitigationParseStats st = ParseMitigationPolicyTable(serialized, written, roundtrip);
    EXPECT_EQ(st.parsed, 3u); // "*" + browser.exe + legacy.exe
    EXPECT_EQ(st.rejected, 0u);
    EXPECT_EQ(st.dropped_full, 0u);
    EXPECT_EQ(roundtrip.DefaultPolicy(), tbl.DefaultPolicy());
    EXPECT_EQ(roundtrip.Count(), tbl.Count());
    EXPECT_EQ(roundtrip.ResolvePolicy("browser.exe"), ImageMitigationPolicy::Strict());
    EXPECT_EQ(roundtrip.ResolvePolicy("legacy.exe"), custom);

    // Parser rejects malformed lines fail-closed while accepting valid lines and skipping comments.
    const char* mixed = "# comment line\n"
                        "\n"
                        "good.exe=nx,aslr,heva,cfg,cet_ss,cet_ibt,wx,signed\n"
                        "optout.exe=none\n"
                        "bad_no_equals\n"
                        "=nx\n"
                        "empty_val.exe=\n"
                        "unknown_flag.exe=nx,bogus_flag\n"
                        "empty_csv.exe=nx,,aslr\n"
                        "contradiction.exe=none,nx\n";
    ImageMitigationTable parsed_tbl{};
    const MitigationParseStats pstats = ParseMitigationPolicyTable(mixed, std::strlen(mixed), parsed_tbl);
    EXPECT_EQ(pstats.parsed, 2u);
    EXPECT_EQ(pstats.rejected, 6u);
    EXPECT_EQ(pstats.dropped_full, 0u);
    EXPECT_EQ(parsed_tbl.ResolvePolicy("good.exe"), ImageMitigationPolicy::Strict());
    EXPECT_EQ(parsed_tbl.ResolvePolicy("optout.exe"), ImageMitigationPolicy::Permissive());

    // Bounded capacity cap (64 rules) + removal.
    ImageMitigationTable cap_tbl{};
    for (u32 i = 0; i < kMaxImageMitigationRules; ++i)
    {
        char name[32];
        std::snprintf(name, sizeof(name), "app_%02u.exe", i);
        EXPECT_TRUE(cap_tbl.SetRule(name, ImageMitigationPolicy::Baseline()));
    }
    EXPECT_EQ(cap_tbl.Count(), kMaxImageMitigationRules);
    EXPECT_FALSE(cap_tbl.SetRule("overflow_app.exe", ImageMitigationPolicy::Strict()));
    EXPECT_TRUE(cap_tbl.RemoveRule("APP_00.EXE"));
    EXPECT_EQ(cap_tbl.Count(), kMaxImageMitigationRules - 1u);
    EXPECT_TRUE(cap_tbl.SetRule("overflow_app.exe", ImageMitigationPolicy::Strict()));
    EXPECT_EQ(cap_tbl.Count(), kMaxImageMitigationRules);

    // Reject empty & overlong (>= 64 char) names.
    EXPECT_FALSE(cap_tbl.SetRule("", ImageMitigationPolicy::Baseline()));
    EXPECT_FALSE(cap_tbl.SetRule(nullptr, ImageMitigationPolicy::Baseline()));
    char long_name[80];
    std::memset(long_name, 'a', 70);
    long_name[70] = '\0';
    EXPECT_FALSE(cap_tbl.SetRule(long_name, ImageMitigationPolicy::Baseline()));
}

} // namespace

int main()
{
    TestAmdViRegsAndDte();
    TestAmdViCommandsEventsPagingAndIvmd();
    TestAmdViMmioAndWalkProductionTu();
    TestCetSupervisorTokenAndCpDecode();
    TestPeAndElfMitigationExtractionAndBounds();
    TestMitigationTableAndSerializerParser();
    return ::duetos_host_test::finish_main("security_amdvi_cet_wave18");
}
