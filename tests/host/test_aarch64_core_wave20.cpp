// Hosted unit tests for Wave 20 Track 13: AArch64 Core (GICv3, VMSAv8-64 4-Level MMU,
// ARMv8 Generic Timer, and Aarch64CoreSelfTest).
//
// Linked production kernel TUs:
//   - kernel/arch/aarch64/gicv3.cpp
//   - kernel/arch/aarch64/mmu_arm64.cpp
//   - kernel/arch/aarch64/timer_arm64.cpp

#include "host_test_helper.h"
#include "crypto_host_shims.h"

#include "arch/aarch64/gicv3.h"
#include "arch/aarch64/mmu_arm64.h"
#include "arch/aarch64/timer_arm64.h"

#include <memory>

namespace
{

using namespace duetos;
using namespace duetos::arch::aarch64;

// ---------------------------------------------------------------------------
// Synthetic GICv3 MMIO model for host tests
// ---------------------------------------------------------------------------

struct MockGicMmio
{
    static constexpr u64 kDistBase = 0x08000000ULL;
    static constexpr u64 kRedistBase = 0x080A0000ULL;

    u32 gicd_ctlr = 0u;
    u32 gicd_typer = 3u; // ITLinesNumber=3 -> 128 INTIDs (SPIs 32..127).
    u32 gicd_rwp_polls = 0u;
    bool gicd_rwp_stuck = false;
    u32 gicd_igroupr[4] = {};
    u32 gicd_isenabler[4] = {};
    u32 gicd_icfgr[8] = {};
    u32 gicd_ipriorityr[32] = {};
    u64 gicd_irouter[128] = {};

    u32 gicr_ctlr = 0u;
    u32 gicr_waker = gicr::kWakerProcessorSleep | gicr::kWakerChildrenAsleep;
    u32 gicr_wake_polls = 3u;
    bool gicr_waker_stuck = false;
    u32 gicr_igroupr0 = 0u;
    u32 gicr_isenabler0 = 0u;
    u32 gicr_icfgr1 = 0u;
    u32 gicr_ipriorityr[8] = {};
};

u32 MockGicRead32(void* ctx, u64 base, u32 off)
{
    auto* m = static_cast<MockGicMmio*>(ctx);
    if (base == MockGicMmio::kDistBase)
    {
        if (off == gicd::kCtlr)
        {
            if (m->gicd_rwp_stuck)
            {
                return m->gicd_ctlr | gicd::kCtlrRwp;
            }
            if (m->gicd_rwp_polls > 0u)
            {
                --m->gicd_rwp_polls;
                return m->gicd_ctlr | gicd::kCtlrRwp;
            }
            return m->gicd_ctlr;
        }
        if (off == gicd::kTyper)
        {
            return m->gicd_typer;
        }
        if (off >= gicd::kIgrouprBase && off < gicd::kIgrouprBase + 16u)
        {
            return m->gicd_igroupr[(off - gicd::kIgrouprBase) / 4u];
        }
        if (off >= gicd::kIsenablerBase && off < gicd::kIsenablerBase + 16u)
        {
            return m->gicd_isenabler[(off - gicd::kIsenablerBase) / 4u];
        }
        if (off >= gicd::kIcfgrBase && off < gicd::kIcfgrBase + 32u)
        {
            return m->gicd_icfgr[(off - gicd::kIcfgrBase) / 4u];
        }
        if (off >= gicd::kIpriorityrBase && off < gicd::kIpriorityrBase + 128u)
        {
            return m->gicd_ipriorityr[(off - gicd::kIpriorityrBase) / 4u];
        }
        if (off >= gicd::kIrouterBase && off < gicd::kIrouterBase + 128u * 8u)
        {
            const u32 rel = off - gicd::kIrouterBase;
            const u32 idx = rel / 8u;
            const bool hi = (rel & 4u) != 0u;
            return hi ? static_cast<u32>(m->gicd_irouter[idx] >> 32u)
                      : static_cast<u32>(m->gicd_irouter[idx] & 0xFFFFFFFFULL);
        }
        return 0u;
    }

    if (base == MockGicMmio::kRedistBase)
    {
        if (off == gicr::kCtlr)
        {
            return m->gicr_ctlr;
        }
        if (off == gicr::kWaker)
        {
            if (!m->gicr_waker_stuck && (m->gicr_waker & gicr::kWakerProcessorSleep) == 0u &&
                (m->gicr_waker & gicr::kWakerChildrenAsleep) != 0u)
            {
                if (m->gicr_wake_polls > 0u)
                {
                    --m->gicr_wake_polls;
                }
                if (m->gicr_wake_polls == 0u)
                {
                    m->gicr_waker &= ~gicr::kWakerChildrenAsleep;
                }
            }
            return m->gicr_waker;
        }
        if (off == gicr::kIgroupr0)
        {
            return m->gicr_igroupr0;
        }
        if (off == gicr::kIsenabler0)
        {
            return m->gicr_isenabler0;
        }
        if (off == gicr::kIcfgr1)
        {
            return m->gicr_icfgr1;
        }
        if (off >= gicr::kIpriorityrBase && off < gicr::kIpriorityrBase + 32u)
        {
            return m->gicr_ipriorityr[(off - gicr::kIpriorityrBase) / 4u];
        }
    }
    return 0u;
}

void MockGicWrite32(void* ctx, u64 base, u32 off, u32 val)
{
    auto* m = static_cast<MockGicMmio*>(ctx);
    if (base == MockGicMmio::kDistBase)
    {
        if (off == gicd::kCtlr)
        {
            m->gicd_ctlr = val & ~gicd::kCtlrRwp;
            m->gicd_rwp_polls = 2u;
            return;
        }
        if (off >= gicd::kIgrouprBase && off < gicd::kIgrouprBase + 16u)
        {
            m->gicd_igroupr[(off - gicd::kIgrouprBase) / 4u] = val;
            return;
        }
        if (off >= gicd::kIsenablerBase && off < gicd::kIsenablerBase + 16u)
        {
            m->gicd_isenabler[(off - gicd::kIsenablerBase) / 4u] |= val;
            return;
        }
        if (off >= gicd::kIcenablerBase && off < gicd::kIcenablerBase + 16u)
        {
            m->gicd_isenabler[(off - gicd::kIcenablerBase) / 4u] &= ~val;
            m->gicd_rwp_polls = 1u;
            return;
        }
        if (off >= gicd::kIcfgrBase && off < gicd::kIcfgrBase + 32u)
        {
            m->gicd_icfgr[(off - gicd::kIcfgrBase) / 4u] = val;
            return;
        }
        if (off >= gicd::kIpriorityrBase && off < gicd::kIpriorityrBase + 128u)
        {
            m->gicd_ipriorityr[(off - gicd::kIpriorityrBase) / 4u] = val;
            return;
        }
        if (off >= gicd::kIrouterBase && off < gicd::kIrouterBase + 128u * 8u)
        {
            const u32 rel = off - gicd::kIrouterBase;
            const u32 idx = rel / 8u;
            if ((rel & 4u) != 0u)
            {
                m->gicd_irouter[idx] = (m->gicd_irouter[idx] & 0xFFFFFFFFULL) | (static_cast<u64>(val) << 32u);
            }
            else
            {
                m->gicd_irouter[idx] = (m->gicd_irouter[idx] & 0xFFFFFFFF00000000ULL) | static_cast<u64>(val);
            }
            return;
        }
        return;
    }

    if (base == MockGicMmio::kRedistBase)
    {
        if (off == gicr::kWaker)
        {
            const u32 children = m->gicr_waker & gicr::kWakerChildrenAsleep;
            m->gicr_waker = (val & gicr::kWakerProcessorSleep) | children;
            return;
        }
        if (off == gicr::kIgroupr0)
        {
            m->gicr_igroupr0 = val;
            return;
        }
        if (off == gicr::kIsenabler0)
        {
            m->gicr_isenabler0 |= val;
            return;
        }
        if (off == gicr::kIcenabler0)
        {
            m->gicr_isenabler0 &= ~val;
            return;
        }
        if (off == gicr::kIcfgr1)
        {
            m->gicr_icfgr1 = val;
            return;
        }
        if (off >= gicr::kIpriorityrBase && off < gicr::kIpriorityrBase + 32u)
        {
            m->gicr_ipriorityr[(off - gicr::kIpriorityrBase) / 4u] = val;
            return;
        }
    }
}

u64 MockGicRead64(void* ctx, u64 base, u32 off)
{
    auto* m = static_cast<MockGicMmio*>(ctx);
    if (base == MockGicMmio::kDistBase && off >= gicd::kIrouterBase)
    {
        const u32 idx = (off - gicd::kIrouterBase) / 8u;
        if (idx < 128u)
        {
            return m->gicd_irouter[idx];
        }
    }
    return 0u;
}

void MockGicWrite64(void* ctx, u64 base, u32 off, u64 val)
{
    auto* m = static_cast<MockGicMmio*>(ctx);
    if (base == MockGicMmio::kDistBase && off >= gicd::kIrouterBase)
    {
        const u32 idx = (off - gicd::kIrouterBase) / 8u;
        if (idx < 128u)
        {
            m->gicd_irouter[idx] = val;
        }
    }
}

// ---------------------------------------------------------------------------
// 1. GICv3 Tests
// ---------------------------------------------------------------------------

void TestGicV3IntIdAndEncoding()
{
    // Register offsets match ARM GICv3 specification.
    EXPECT_EQ(gicd::kCtlr, 0x0000u);
    EXPECT_EQ(gicd::kTyper, 0x0004u);
    EXPECT_EQ(gicd::kIgrouprBase, 0x0080u);
    EXPECT_EQ(gicd::kIsenablerBase, 0x0100u);
    EXPECT_EQ(gicd::kIcenablerBase, 0x0180u);
    EXPECT_EQ(gicd::kIpriorityrBase, 0x0400u);
    EXPECT_EQ(gicd::kIcfgrBase, 0x0C00u);
    EXPECT_EQ(gicd::kIrouterBase, 0x6000u);
    EXPECT_EQ(GicdIrouterOffset(32u), 0x6100u);
    EXPECT_EQ(gicr::kWaker, 0x0014u);
    EXPECT_EQ(gicr::kIgroupr0, 0x10080u);
    EXPECT_EQ(gicr::kIsenabler0, 0x10100u);
    EXPECT_EQ(gicr::kIcenabler0, 0x10180u);
    EXPECT_EQ(gicr::kIpriorityrBase, 0x10400u);

    // INTID class boundaries.
    EXPECT_EQ(ClassifyIntId(0u), IntIdClass::kSgi);
    EXPECT_EQ(ClassifyIntId(15u), IntIdClass::kSgi);
    EXPECT_EQ(ClassifyIntId(16u), IntIdClass::kPpi);
    EXPECT_EQ(ClassifyIntId(31u), IntIdClass::kPpi);
    EXPECT_EQ(ClassifyIntId(32u), IntIdClass::kSpi);
    EXPECT_EQ(ClassifyIntId(1019u), IntIdClass::kSpi);
    EXPECT_EQ(ClassifyIntId(1020u), IntIdClass::kSpecial);
    EXPECT_EQ(ClassifyIntId(1023u), IntIdClass::kSpecial);
    EXPECT_EQ(ClassifyIntId(1024u), IntIdClass::kInvalid);

    // Max SPI computation from GICD_TYPER.ITLinesNumber.
    EXPECT_EQ(ComputeMaxSpiIntId(0u), 31u);
    EXPECT_EQ(ComputeMaxSpiIntId(1u), 63u);
    EXPECT_EQ(ComputeMaxSpiIntId(3u), 127u);
    EXPECT_EQ(ComputeMaxSpiIntId(31u), 1019u);

    EXPECT_TRUE(IsValidInterruptIntId(0u, 63u));
    EXPECT_TRUE(IsValidInterruptIntId(30u, 63u));
    EXPECT_TRUE(IsValidInterruptIntId(63u, 63u));
    EXPECT_FALSE(IsValidInterruptIntId(64u, 63u));
    EXPECT_FALSE(IsValidInterruptIntId(1023u, 1019u));

    // 64-bit IROUTER affinity encode/decode.
    const CpuAffinity aff{0x12u, 0x34u, 0x56u, 0x78u};
    const u64 irouter = EncodeIrouter(aff, false);
    EXPECT_EQ(irouter, 0x0000001200345678ULL);
    bool irm = true;
    const CpuAffinity decoded = DecodeIrouter(irouter, &irm);
    EXPECT_FALSE(irm);
    EXPECT_EQ(decoded.aff3, static_cast<u8>(0x12u));
    EXPECT_EQ(decoded.aff2, static_cast<u8>(0x34u));
    EXPECT_EQ(decoded.aff1, static_cast<u8>(0x56u));
    EXPECT_EQ(decoded.aff0, static_cast<u8>(0x78u));

    const u64 irouter_1ofn = EncodeIrouter(aff, true);
    EXPECT_EQ((irouter_1ofn & gicd::kIrouterIrm), gicd::kIrouterIrm);
    (void)DecodeIrouter(irouter_1ofn, &irm);
    EXPECT_TRUE(irm);

    const CpuAffinity mpidr_aff = DecodeMpidrAffinity(0x000000AA80BBCCDDULL);
    EXPECT_EQ(mpidr_aff.aff3, static_cast<u8>(0xAAu));
    EXPECT_EQ(mpidr_aff.aff2, static_cast<u8>(0xBBu));
    EXPECT_EQ(mpidr_aff.aff1, static_cast<u8>(0xCCu));
    EXPECT_EQ(mpidr_aff.aff0, static_cast<u8>(0xDDu));

    // ICC_SGI1R_EL1 targeted, RS, and broadcast encoding.
    Sgi1Request sgi_req{};
    sgi_req.intid = 9u;
    sgi_req.target_list = 0x0005u; // PEs 0 and 2 in range.
    sgi_req.aff1 = 0x11u;
    sgi_req.aff2 = 0x22u;
    sgi_req.aff3 = 0x33u;
    sgi_req.rs = 2u;
    sgi_req.irm_all_other_pes = false;

    u64 sgi1r = 0u;
    EXPECT_TRUE(EncodeSgi1r(sgi_req, &sgi1r));
    const Sgi1Request sgi_dec = DecodeSgi1r(sgi1r);
    EXPECT_EQ(sgi_dec.intid, static_cast<u8>(9u));
    EXPECT_EQ(sgi_dec.target_list, static_cast<u16>(0x0005u));
    EXPECT_EQ(sgi_dec.aff1, static_cast<u8>(0x11u));
    EXPECT_EQ(sgi_dec.aff2, static_cast<u8>(0x22u));
    EXPECT_EQ(sgi_dec.aff3, static_cast<u8>(0x33u));
    EXPECT_EQ(sgi_dec.rs, static_cast<u8>(2u));
    EXPECT_FALSE(sgi_dec.irm_all_other_pes);

    // Broadcast IRM=1.
    Sgi1Request bcast{};
    bcast.intid = 3u;
    bcast.irm_all_other_pes = true;
    EXPECT_TRUE(EncodeSgi1r(bcast, &sgi1r));
    EXPECT_EQ(sgi1r, ((3ULL << 24u) | (1ULL << 40u)));

    // Invalid SGI requests rejected.
    Sgi1Request bad_sgi = sgi_req;
    bad_sgi.intid = 16u;
    EXPECT_FALSE(EncodeSgi1r(bad_sgi, &sgi1r));
    bad_sgi = sgi_req;
    bad_sgi.rs = 16u;
    EXPECT_FALSE(EncodeSgi1r(bad_sgi, &sgi1r));
    bad_sgi = sgi_req;
    bad_sgi.target_list = 0u;
    EXPECT_FALSE(EncodeSgi1r(bad_sgi, &sgi1r));
}

void TestGicV3ControllerInitAndRouting()
{
    MockGicMmio mmio{};
    GicRegOps ops{};
    ops.ctx = &mmio;
    ops.read32 = &MockGicRead32;
    ops.write32 = &MockGicWrite32;
    ops.read64 = &MockGicRead64;
    ops.write64 = &MockGicWrite64;

    GicV3State gic{};
    EXPECT_EQ(gic.InitDistributor(ops, MockGicMmio::kDistBase, 64u), GicStatus::kOk);
    EXPECT_TRUE(gic.dist_initialized);
    EXPECT_EQ(gic.max_spi_intid, 127u);
    EXPECT_EQ(mmio.gicd_ctlr, (gicd::kCtlrAreNs | gicd::kCtlrEnableGrp1Ns));
    EXPECT_EQ(mmio.gicd_igroupr[1], 0xFFFFFFFFu);

    // Redistributor WAKER handshake (ProcessorSleep -> 0, ChildrenAsleep -> 0).
    EXPECT_EQ(gic.InitRedistributor(MockGicMmio::kRedistBase), GicStatus::kOk);
    EXPECT_TRUE(gic.redist_initialized);
    EXPECT_EQ((mmio.gicr_waker & (gicr::kWakerProcessorSleep | gicr::kWakerChildrenAsleep)), 0u);
    EXPECT_EQ(mmio.gicr_igroupr0, 0xFFFFFFFFu);

    // SGI rejects level trigger; accepts edge trigger.
    EXPECT_EQ(gic.ConfigureInt(4u, 0x20u, TriggerMode::kLevel, true), GicStatus::kUnsupportedOperation);
    EXPECT_EQ(gic.ConfigureInt(4u, 0x20u, TriggerMode::kEdge, true), GicStatus::kOk);
    EXPECT_EQ(gic.SetEnabled(4u, true), GicStatus::kOk);
    EXPECT_EQ((mmio.gicr_isenabler0 & (1u << 4u)), (1u << 4u));

    // PPI 30 (EL1 physical timer): level-sensitive, priority 0x30.
    EXPECT_EQ(gic.ConfigureInt(kEl1PhysTimerPpi, 0x30u, TriggerMode::kLevel, true), GicStatus::kOk);
    EXPECT_EQ(gic.SetEnabled(kEl1PhysTimerPpi, true), GicStatus::kOk);
    EXPECT_EQ((mmio.gicr_ipriorityr[30u / 4u] >> ((30u % 4u) * 8u)) & 0xFFu, 0x30u);

    // SPI 77: edge-triggered, priority 0x55, routed to Aff3=2, Aff2=1, Aff1=0, Aff0=3.
    EXPECT_EQ(gic.ConfigureInt(77u, 0x55u, TriggerMode::kEdge, true), GicStatus::kOk);
    EXPECT_EQ((mmio.gicd_ipriorityr[77u / 4u] >> ((77u % 4u) * 8u)) & 0xFFu, 0x55u);
    const u32 expected_cfg_bit = 1u << (((77u % 16u) * 2u) + 1u);
    EXPECT_EQ((mmio.gicd_icfgr[77u / 16u] & expected_cfg_bit), expected_cfg_bit);
    EXPECT_EQ(gic.SetEnabled(77u, true), GicStatus::kOk);
    EXPECT_EQ((mmio.gicd_isenabler[77u / 32u] & (1u << (77u % 32u))), (1u << (77u % 32u)));
    EXPECT_EQ(gic.SetEnabled(77u, false), GicStatus::kOk);
    EXPECT_EQ((mmio.gicd_isenabler[77u / 32u] & (1u << (77u % 32u))), 0u);

    const CpuAffinity route_target{2u, 1u, 0u, 3u};
    EXPECT_EQ(gic.SetSpiRoute(77u, route_target, false), GicStatus::kOk);
    CpuAffinity read_back{};
    bool read_irm = true;
    EXPECT_EQ(gic.ReadSpiRoute(77u, &read_back, &read_irm), GicStatus::kOk);
    EXPECT_FALSE(read_irm);
    EXPECT_EQ(read_back.aff3, static_cast<u8>(2u));
    EXPECT_EQ(read_back.aff2, static_cast<u8>(1u));
    EXPECT_EQ(read_back.aff1, static_cast<u8>(0u));
    EXPECT_EQ(read_back.aff0, static_cast<u8>(3u));

    // Out-of-range SPI and non-SPI route attempts fail cleanly.
    EXPECT_EQ(gic.SetSpiRoute(128u, route_target, false), GicStatus::kInvalidIntId);
    EXPECT_EQ(gic.SetSpiRoute(30u, route_target, false), GicStatus::kInvalidIntId);

    // BuildSgi with high Aff0 (RS = 2, bit = 3 -> Aff0 = 35).
    u64 sgi_reg = 0u;
    const CpuAffinity high_aff{0u, 1u, 4u, 35u};
    EXPECT_EQ(gic.BuildSgi(7u, high_aff, false, &sgi_reg), GicStatus::kOk);
    const Sgi1Request sgi_dec = DecodeSgi1r(sgi_reg);
    EXPECT_EQ(sgi_dec.intid, static_cast<u8>(7u));
    EXPECT_EQ(sgi_dec.rs, static_cast<u8>(2u));
    EXPECT_EQ(sgi_dec.target_list, static_cast<u16>(1u << 3u));

    // Verify 32-bit fallback for 64-bit IROUTER when read64/write64 are nullptr.
    GicRegOps ops32 = ops;
    ops32.read64 = nullptr;
    ops32.write64 = nullptr;
    GicV3State gic32{};
    EXPECT_EQ(gic32.InitDistributor(ops32, MockGicMmio::kDistBase, 64u), GicStatus::kOk);
    const CpuAffinity fallback_target{0x0Fu, 0x0Eu, 0x0Du, 0x0Cu};
    EXPECT_EQ(gic32.SetSpiRoute(48u, fallback_target, false), GicStatus::kOk);
    CpuAffinity fb_read{};
    EXPECT_EQ(gic32.ReadSpiRoute(48u, &fb_read, nullptr), GicStatus::kOk);
    EXPECT_EQ(fb_read.aff3, static_cast<u8>(0x0Fu));
    EXPECT_EQ(fb_read.aff2, static_cast<u8>(0x0Eu));
    EXPECT_EQ(fb_read.aff1, static_cast<u8>(0x0Du));
    EXPECT_EQ(fb_read.aff0, static_cast<u8>(0x0Cu));

    // Timeout checks: stuck WAKER and stuck RWP.
    MockGicMmio stuck_waker{};
    stuck_waker.gicr_waker_stuck = true;
    GicRegOps stuck_waker_ops = ops;
    stuck_waker_ops.ctx = &stuck_waker;
    GicV3State gic_waker_fail{};
    EXPECT_EQ(gic_waker_fail.InitRedistributor(stuck_waker_ops, MockGicMmio::kRedistBase, 8u),
              GicStatus::kWakerTimeout);

    MockGicMmio stuck_rwp{};
    stuck_rwp.gicd_rwp_stuck = true;
    GicRegOps stuck_rwp_ops = ops;
    stuck_rwp_ops.ctx = &stuck_rwp;
    GicV3State gic_rwp_fail{};
    EXPECT_EQ(gic_rwp_fail.InitDistributor(stuck_rwp_ops, MockGicMmio::kDistBase, 8u), GicStatus::kRwpTimeout);
}

// ---------------------------------------------------------------------------
// 2. AArch64 4-Level 4 KiB MMU Tests
// ---------------------------------------------------------------------------

void TestMmuMairTcrAndDescriptors()
{
    // MAIR_EL1 default encoding: [0]=0x00, [1]=0x44, [2]=0xFF, [3]=0x04.
    const u64 mair = BuildDefaultMairEl1();
    EXPECT_EQ((mair >> 0u) & 0xFFULL, 0x00ULL);
    EXPECT_EQ((mair >> 8u) & 0xFFULL, 0x44ULL);
    EXPECT_EQ((mair >> 16u) & 0xFFULL, 0xFFULL);
    EXPECT_EQ((mair >> 24u) & 0xFFULL, 0x04ULL);

    // TCR_EL1 default encoding: T0SZ=16, T1SZ=16, TG0=4K (0), TG1=4K (2), IPS=48-bit (5).
    const u64 tcr = BuildDefaultTcrEl1();
    EXPECT_EQ(tcr & 0x3FULL, 16ULL);
    EXPECT_EQ((tcr >> 12u) & 0x3ULL, static_cast<u64>(TcrShareability::kInnerShareable));
    EXPECT_EQ((tcr >> 14u) & 0x3ULL, static_cast<u64>(TcrGranule0::k4K));
    EXPECT_EQ((tcr >> 16u) & 0x3FULL, 16ULL);
    EXPECT_EQ((tcr >> 28u) & 0x3ULL, static_cast<u64>(TcrShareability::kInnerShareable));
    EXPECT_EQ((tcr >> 30u) & 0x3ULL, static_cast<u64>(TcrGranule1::k4K));
    EXPECT_EQ((tcr >> 32u) & 0x7ULL, static_cast<u64>(TcrIps::k48Bit));
    EXPECT_EQ((tcr >> 36u) & 0x1ULL, 1ULL);

    // Invalid T0SZ / T1SZ rejected.
    TcrConfig bad_tcr{};
    bad_tcr.t0sz = 15u;
    u64 out_tcr = 0u;
    EXPECT_FALSE(BuildTcrEl1(bad_tcr, &out_tcr));
    bad_tcr.t0sz = 16u;
    bad_tcr.t1sz = 40u;
    EXPECT_FALSE(BuildTcrEl1(bad_tcr, &out_tcr));

    // Strict W^X refusal on all writable + executable combinations.
    PageAttrs wx_el1{};
    wx_el1.ap = AccessPerm::kEl1RwEl0None;
    wx_el1.pxn = false;
    wx_el1.uxn = true;
    EXPECT_TRUE(ViolatesWx(wx_el1));
    u64 desc = 0u;
    EXPECT_EQ(MakePageDesc4K(0x10000ULL, wx_el1, &desc), MmuStatus::kWxViolation);
    EXPECT_EQ(MakeBlockDesc2M(0x200000ULL, wx_el1, &desc), MmuStatus::kWxViolation);
    EXPECT_EQ(MakeBlockDesc1G(0x40000000ULL, wx_el1, &desc), MmuStatus::kWxViolation);

    PageAttrs wx_el0{};
    wx_el0.ap = AccessPerm::kEl1RwEl0Rw;
    wx_el0.pxn = true;
    wx_el0.uxn = false;
    EXPECT_TRUE(ViolatesWx(wx_el0));
    EXPECT_EQ(MakePageDesc4K(0x10000ULL, wx_el0, &desc), MmuStatus::kWxViolation);

    // Misaligned / out-of-range physical address rejected.
    PageAttrs ro_exec{};
    ro_exec.ap = AccessPerm::kEl1RoEl0None;
    ro_exec.pxn = false;
    ro_exec.uxn = true;
    EXPECT_FALSE(ViolatesWx(ro_exec));
    EXPECT_EQ(MakePageDesc4K(0x10004ULL, ro_exec, &desc), MmuStatus::kAlignmentFault);
    EXPECT_EQ(MakeBlockDesc2M(0x100000ULL, ro_exec, &desc), MmuStatus::kAlignmentFault);
    EXPECT_EQ(MakeBlockDesc1G(0x20000000ULL, ro_exec, &desc), MmuStatus::kAlignmentFault);
    EXPECT_EQ(MakePageDesc4K(1ULL << 48u, ro_exec, &desc), MmuStatus::kAlignmentFault);
    EXPECT_EQ(MakeTableDesc(0x10001ULL, &desc), MmuStatus::kAlignmentFault);

    // Valid descriptors encode exact type and attributes.
    EXPECT_EQ(MakePageDesc4K(0x12345000ULL, ro_exec, &desc), MmuStatus::kOk);
    EXPECT_EQ((desc & kDescTypeMask), kDescPage);
    EXPECT_EQ((desc & kArm64TableOaMask), 0x12345000ULL);
    EXPECT_EQ((desc & kDescAfBit), kDescAfBit);
    EXPECT_EQ((desc & kDescPxnBit), 0ULL);
    EXPECT_EQ((desc & kDescUxnBit), kDescUxnBit);
    EXPECT_EQ((desc >> kDescApShift) & 0x3ULL, static_cast<u64>(AccessPerm::kEl1RoEl0None));
}

void TestMmuMapperWalkAndFaults()
{
    auto mmu = std::make_unique<Arm64MmuMapper>();
    EXPECT_EQ(mmu->Init(0x0000000040000000ULL), MmuStatus::kOk);
    EXPECT_EQ(mmu->UsedTablePages(), 2u);
    EXPECT_EQ(mmu->FreeTablePages(), kArm64PoolPages - 2u);
    EXPECT_EQ(mmu->Ttbr0El1(), 0x0000000040000000ULL);
    EXPECT_EQ(mmu->Ttbr1El1(), 0x0000000040001000ULL);

    // TTBR0: user RW+NX data page and user RO+X code page.
    PageAttrs user_rw{};
    user_rw.attr_idx = MairIndex::kNormalWbWa;
    user_rw.ap = AccessPerm::kEl1RwEl0Rw;
    user_rw.pxn = true;
    user_rw.uxn = true;
    user_rw.non_global = true;

    PageAttrs user_rx{};
    user_rx.attr_idx = MairIndex::kNormalWbWa;
    user_rx.ap = AccessPerm::kEl1RoEl0Ro;
    user_rx.pxn = true;
    user_rx.uxn = false;
    user_rx.non_global = true;

    const u64 va_user_data = 0x0000000000400000ULL;
    const u64 pa_user_data = 0x0000000051000000ULL;
    const u64 va_user_code = 0x0000000000401000ULL;
    const u64 pa_user_code = 0x0000000051001000ULL;

    EXPECT_EQ(mmu->Map4K(va_user_data, pa_user_data, user_rw), MmuStatus::kOk);
    EXPECT_EQ(mmu->Map4K(va_user_code, pa_user_code, user_rx), MmuStatus::kOk);
    // Double mapping refused.
    EXPECT_EQ(mmu->Map4K(va_user_data, pa_user_data, user_rw), MmuStatus::kAlreadyMapped);

    // Translate user data at offset 0x238.
    const TranslateResult r_udata = mmu->TranslateVa(va_user_data + 0x238ULL, AccessType::kWrite, ExecLevel::kEl0, 8u);
    EXPECT_EQ(r_udata.status, MmuStatus::kOk);
    EXPECT_EQ(r_udata.ttbr, TtbrSelect::kTtbr0);
    EXPECT_EQ(r_udata.level, static_cast<u8>(3u));
    EXPECT_EQ(r_udata.phys_addr, pa_user_data + 0x238ULL);

    // User data is NX at both EL0 and EL1.
    EXPECT_EQ(mmu->TranslateVa(va_user_data, AccessType::kExecute, ExecLevel::kEl0).status,
              MmuStatus::kPermissionFault);
    EXPECT_EQ(mmu->TranslateVa(va_user_data, AccessType::kExecute, ExecLevel::kEl1).status,
              MmuStatus::kPermissionFault);

    // Alignment fault on 8-byte access to offset +0x3.
    EXPECT_EQ(mmu->TranslateVa(va_user_data + 3ULL, AccessType::kRead, ExecLevel::kEl0, 8u).status,
              MmuStatus::kAlignmentFault);

    // User code is executable at EL0, not writable at EL0 or EL1, and PXN at EL1.
    EXPECT_EQ(mmu->TranslateVa(va_user_code + 0x10ULL, AccessType::kExecute, ExecLevel::kEl0, 4u).status,
              MmuStatus::kOk);
    EXPECT_EQ(mmu->TranslateVa(va_user_code, AccessType::kWrite, ExecLevel::kEl0).status, MmuStatus::kPermissionFault);
    EXPECT_EQ(mmu->TranslateVa(va_user_code, AccessType::kWrite, ExecLevel::kEl1).status, MmuStatus::kPermissionFault);
    EXPECT_EQ(mmu->TranslateVa(va_user_code, AccessType::kExecute, ExecLevel::kEl1).status,
              MmuStatus::kPermissionFault);

    // TTBR1: 2 MiB kernel RW+NX block and 1 GiB device MMIO block.
    PageAttrs kern_rw{};
    kern_rw.attr_idx = MairIndex::kNormalWbWa;
    kern_rw.ap = AccessPerm::kEl1RwEl0None;
    kern_rw.pxn = true;
    kern_rw.uxn = true;

    const u64 va_kern_2m = 0xFFFF000040200000ULL;
    const u64 pa_kern_2m = 0x0000000080200000ULL;
    EXPECT_EQ(mmu->Map2M(va_kern_2m, pa_kern_2m, kern_rw), MmuStatus::kOk);

    const TranslateResult r_k2m = mmu->TranslateVa(va_kern_2m + 0x123450ULL, AccessType::kWrite, ExecLevel::kEl1, 8u);
    EXPECT_EQ(r_k2m.status, MmuStatus::kOk);
    EXPECT_EQ(r_k2m.ttbr, TtbrSelect::kTtbr1);
    EXPECT_EQ(r_k2m.level, static_cast<u8>(2u));
    EXPECT_TRUE(r_k2m.is_block_2m);
    EXPECT_EQ(r_k2m.phys_addr, pa_kern_2m + 0x123450ULL);

    // EL0 cannot read or write kernel-only TTBR1 block.
    EXPECT_EQ(mmu->TranslateVa(va_kern_2m, AccessType::kRead, ExecLevel::kEl0).status, MmuStatus::kPermissionFault);
    // Unmap4K on a 2M block refuses with alignment fault.
    EXPECT_EQ(mmu->Unmap4K(va_kern_2m), MmuStatus::kAlignmentFault);

    // Non-canonical VA hole faults at level 0.
    const TranslateResult r_hole = mmu->TranslateVa(0x0001000000000000ULL, AccessType::kRead, ExecLevel::kEl1);
    EXPECT_EQ(r_hole.status, MmuStatus::kTranslationFault);
    EXPECT_EQ(r_hole.ttbr, TtbrSelect::kInvalid);
    EXPECT_EQ(r_hole.level, static_cast<u8>(0u));

    // Access Flag = 0 triggers permission/AF fault.
    PageAttrs no_af = kern_rw;
    no_af.access_flag = false;
    const u64 va_no_af = 0xFFFF000000008000ULL;
    EXPECT_EQ(mmu->Map4K(va_no_af, 0x0000000060008000ULL, no_af), MmuStatus::kOk);
    EXPECT_EQ(mmu->TranslateVa(va_no_af, AccessType::kRead, ExecLevel::kEl1).status, MmuStatus::kPermissionFault);

    // Unmap4K removes mapping cleanly and allows remapping.
    EXPECT_EQ(mmu->Unmap4K(va_user_data), MmuStatus::kOk);
    const TranslateResult r_unmapped = mmu->TranslateVa(va_user_data, AccessType::kRead, ExecLevel::kEl0);
    EXPECT_EQ(r_unmapped.status, MmuStatus::kTranslationFault);
    EXPECT_EQ(r_unmapped.level, static_cast<u8>(3u));
    EXPECT_EQ(mmu->Unmap4K(va_user_data), MmuStatus::kNotMapped);
    EXPECT_EQ(mmu->Map4K(va_user_data, pa_user_data + 0x2000ULL, user_rw), MmuStatus::kOk);
    EXPECT_EQ(mmu->TranslateVa(va_user_data, AccessType::kRead, ExecLevel::kEl0).phys_addr, pa_user_data + 0x2000ULL);

    // Fixed-pool exhaustion check (64 table pages total) + clean rollback on OOM.
    auto oom_mmu = std::make_unique<Arm64MmuMapper>();
    EXPECT_EQ(oom_mmu->Init(0x0000000040000000ULL), MmuStatus::kOk);
    // Each distinct L0 slot consumes 3 table pages (L1 + L2 + L3).
    // 62 free pages -> 20 distinct L0 slots succeed (60 pages), leaving 2 free pages;
    // the 21st needs 3 pages and must fail with kOutOfTablePages without leaking!
    for (u64 slot = 0u; slot < 20u; ++slot)
    {
        const u64 va = slot << 39u;
        const u64 pa = 0x0000000050000000ULL + (slot * kArm64PageSize);
        EXPECT_EQ(oom_mmu->Map4K(va, pa, kern_rw), MmuStatus::kOk);
    }
    EXPECT_EQ(oom_mmu->FreeTablePages(), 2u);
    EXPECT_EQ(oom_mmu->Map4K(20ULL << 39u, 0x0000000050100000ULL, kern_rw), MmuStatus::kOutOfTablePages);
    EXPECT_EQ(oom_mmu->FreeTablePages(), 2u);
}

// ---------------------------------------------------------------------------
// 3. ARMv8 Generic Timer Tests
// ---------------------------------------------------------------------------

void TestGenericTimerConversionAndDeadlines()
{
    // Overflow-safe conversions across multiple frequencies.
    EXPECT_EQ(NsToTicks(0u, 62500000ULL), 0ULL);
    EXPECT_EQ(NsToTicks(1000000000ULL, 0ULL), 0ULL);
    EXPECT_EQ(TicksToNs(1000ULL, 0ULL), 0ULL);

    // 62.5 MHz (QEMU virt): 16 ns per tick.
    EXPECT_EQ(NsToTicks(1000000000ULL, 62500000ULL), 62500000ULL);
    EXPECT_EQ(TicksToNs(62500000ULL, 62500000ULL), 1000000000ULL);
    EXPECT_EQ(NsToTicks(1600ULL, 62500000ULL), 100ULL);
    EXPECT_EQ(TicksToNs(100ULL, 62500000ULL), 1600ULL);

    // 24 MHz: 1 second = 24,000,000 ticks; 500 ms = 12,000,000 ticks.
    EXPECT_EQ(NsToTicks(500000000ULL, 24000000ULL), 12000000ULL);
    EXPECT_EQ(TicksToNs(12000000ULL, 24000000ULL), 500000000ULL);

    // Large values where naive (ns * cntfrq) overflows u64 (> 2^64).
    const u64 large_ns = 1000000000000000ULL; // 10^15 ns (~11.57 days).
    const u64 large_ticks = NsToTicks(large_ns, 62500000ULL);
    EXPECT_EQ(large_ticks, 62500000000000ULL);
    EXPECT_EQ(TicksToNs(large_ticks, 62500000ULL), large_ns);

    // 1 GHz identity even near UINT64_MAX.
    EXPECT_EQ(NsToTicks(0xFFFFFFFFFFFFFFFFULL, 1000000000ULL), 0xFFFFFFFFFFFFFFFFULL);
    EXPECT_EQ(TicksToNs(0xFFFFFFFFFFFFFFFFULL, 1000000000ULL), 0xFFFFFFFFFFFFFFFFULL);

    // True u64 quotient saturation when result exceeds UINT64_MAX.
    u64 sat_q = 0u;
    EXPECT_FALSE(MulDivU64(0xFFFFFFFFFFFFFFFFULL, 2000000000ULL, 1000000000ULL, &sat_q));
    EXPECT_EQ(sat_q, 0xFFFFFFFFFFFFFFFFULL);
    EXPECT_EQ(NsToTicks(0xFFFFFFFFFFFFFFFFULL, 2000000000ULL), 0xFFFFFFFFFFFFFFFFULL);

    // Exact division with max-u64 denominator boundary.
    u64 rem = 0u;
    EXPECT_TRUE(MulDivU64(0x8000000000000000ULL, 2ULL, 0xFFFFFFFFFFFFFFFFULL, &sat_q, &rem));
    EXPECT_EQ(sat_q, 1ULL);
    EXPECT_EQ(rem, 1ULL);

    // Controller init rejection on zero frequency or null ops.
    SyntheticArm64TimerRegs regs{};
    regs.Reset(0u, 0u);
    Arm64GenericTimer timer{};
    EXPECT_EQ(timer.Init(TimerRegOps{}), TimerStatus::kInvalidArg);
    EXPECT_EQ(timer.Init(MakeSyntheticTimerOps(&regs)), TimerStatus::kInvalidFrequency);

    // One-shot nanosecond deadline + IRQ firing simulation.
    regs.Reset(62500000ULL, 5000ULL);
    EXPECT_EQ(timer.Init(MakeSyntheticTimerOps(&regs)), TimerStatus::kOk);
    EXPECT_EQ(timer.FrequencyHz(), 62500000ULL);
    EXPECT_EQ(timer.NowTicks(), 5000ULL);
    EXPECT_FALSE(timer.IsIrqPending());

    // Arm 2 ms (125,000 ticks -> CVAL = 130,000).
    EXPECT_EQ(timer.ArmOneShotNs(2000000ULL), TimerStatus::kOk);
    EXPECT_EQ(regs.cntp_cval_el0, 130000ULL);
    EXPECT_FALSE(timer.PollExpired());
    EXPECT_FALSE(timer.IsIrqPending());

    regs.AdvanceTicks(124999ULL);
    EXPECT_FALSE(timer.PollExpired());
    EXPECT_FALSE(timer.HandleIrq());

    regs.AdvanceTicks(1ULL);
    EXPECT_TRUE(timer.PollExpired());
    EXPECT_TRUE(timer.IsIrqPending());
    EXPECT_TRUE(regs.IsIrqAsserted());

    // Masking IRQ keeps ISTATUS set but suppresses IRQ pending.
    EXPECT_EQ(timer.MaskIrq(true), TimerStatus::kOk);
    EXPECT_TRUE(timer.PollExpired());
    EXPECT_FALSE(timer.IsIrqPending());
    EXPECT_FALSE(regs.IsIrqAsserted());

    // Unmasking re-asserts IRQ; HandleIrq consumes and disarms.
    EXPECT_EQ(timer.MaskIrq(false), TimerStatus::kOk);
    EXPECT_TRUE(timer.IsIrqPending());
    u64 irq_tick = 0u;
    EXPECT_TRUE(timer.HandleIrq(&irq_tick));
    EXPECT_EQ(irq_tick, 130000ULL);
    EXPECT_EQ(timer.IrqCount(), 1ULL);
    EXPECT_FALSE(timer.IsIrqPending());

    // Signed TVAL programming: positive countdown and negative immediate fire.
    EXPECT_EQ(timer.ArmOneShotTval(500), TimerStatus::kOk);
    EXPECT_EQ(regs.cntp_cval_el0, 130500ULL);
    EXPECT_FALSE(timer.IsIrqPending());
    regs.AdvanceTicks(500ULL);
    EXPECT_TRUE(timer.HandleIrq());
    EXPECT_EQ(timer.IrqCount(), 2ULL);

    EXPECT_EQ(timer.ArmOneShotTval(-10), TimerStatus::kOk);
    EXPECT_TRUE(timer.PollExpired());
    EXPECT_TRUE(timer.IsIrqPending());
    EXPECT_TRUE(timer.HandleIrq());
    EXPECT_EQ(timer.IrqCount(), 3ULL);

    // Deadline overflow near UINT64_MAX rejected cleanly.
    regs.Reset(62500000ULL, 0xFFFFFFFFFFFFFFF0ULL);
    EXPECT_EQ(timer.Init(MakeSyntheticTimerOps(&regs)), TimerStatus::kOk);
    EXPECT_EQ(timer.ArmOneShotTicks(32ULL), TimerStatus::kDeadlineOverflow);
}

// ---------------------------------------------------------------------------
// 4. Kernel Self-Test Entry Point Verification
// ---------------------------------------------------------------------------

void TestAarch64CoreSelfTest()
{
    g_crypto_serial.clear();
    Aarch64CoreSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[aarch64-core-selftest] PASS") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestGicV3IntIdAndEncoding();
    TestGicV3ControllerInitAndRouting();
    TestMmuMairTcrAndDescriptors();
    TestMmuMapperWalkAndFaults();
    TestGenericTimerConversionAndDeadlines();
    TestAarch64CoreSelfTest();
    return ::duetos_host_test::finish_main("test_aarch64_core_wave20");
}
