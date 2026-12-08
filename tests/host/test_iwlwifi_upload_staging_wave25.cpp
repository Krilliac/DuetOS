// test_iwlwifi_upload_staging_wave25.cpp — Wave 25 Track 02 host unit tests:
//   - kernel/drivers/net/iwlwifi_upload.{h,cpp}:
//       * Explicit FH DMA channel descriptor & register programming plan (`IwlUploadBuildChannelPlan`)
//       * `IwlFwDmaLoadMode::StagedOnly` vs `IwlFwDmaLoadMode::LiveSiliconGated`
//       * Strict register sequence order: buffer base (FH_MEM_CBBC_QUEUE) -> length
//         (FH_TCSR_CHNL_TX_BUF_STS_REG) -> config kick (FH_TCSR_CHNL_TX_CONFIG_REG) ->
//         status poll (FH_TCSR_TX_STATUS_REG) -> DMA buffer release
//       * Timeout rollback without use-after-free (PAUSE + quiesce confirm vs quarantine on hang
//         and PCIe all-ones 0xFFFFFFFF hot-unplug sentinel)
//       * Fail-closed live kernel HW-gate enforcement (`IwlUploadIsLiveSiliconKickEnabled`,
//         `IwlUploadLoadSection` zero-MMIO proof, `IwlUploadSelfTest`)

#include "host_test_helper.h"

#include "drivers/net/iwlwifi_rings.h"
#include "drivers/net/iwlwifi_upload.h"
#include "mm/dma.h"

#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace
{

duetos::u32 g_dma_live_allocs = 0u;
duetos::u64 g_dma_next_phys = 0x00200000ULL;

} // namespace

// ---------------------------------------------------------------------------
// Hosted stubs for kernel DMA allocator used by iwlwifi_upload.cpp.
// ---------------------------------------------------------------------------
namespace duetos::mm
{

::duetos::core::Result<DmaBuffer> AllocDmaCoherent(u64 bytes, Zone zone)
{
    if (bytes == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u64 rounded = (bytes + 4095ULL) & ~4095ULL;
    void* mem = std::calloc(1u, static_cast<std::size_t>(rounded));
    if (mem == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    const u64 phys = g_dma_next_phys;
    g_dma_next_phys += rounded + 4096ULL;
    ++g_dma_live_allocs;
    return DmaBuffer{phys, mem, rounded, zone};
}

void FreeDmaCoherent(const DmaBuffer& buf)
{
    if (buf.virt != nullptr)
    {
        std::free(buf.virt);
        if (g_dma_live_allocs > 0u)
            --g_dma_live_allocs;
    }
}

void DmaSyncForDevice(const DmaBuffer&, u64, u64) {}
void DmaSyncForCpu(const DmaBuffer&, u64, u64) {}

} // namespace duetos::mm

namespace
{

using namespace duetos;
using namespace duetos::drivers::net;

enum class TraceKind : u8
{
    MmioWrite = 0,
    MmioRead = 1,
    PollMask = 2,
    ReleaseDma = 3,
};

struct TraceEvent
{
    TraceKind kind;
    u32 reg_offset;
    u32 value;
    bool dma_still_live;
};

struct MockFhHw
{
    mm::DmaBuffer dma_buf{};
    bool dma_live = false;
    u32 tx_config_reg = FhTcsrChnlTxConfigReg(kIwlFwDmaServiceChannel);
    u32 done_mask = 0u;

    // Scripted hardware response behavior.
    u32 complete_on_poll = 0u;      // 1-based read index when done_mask asserts (0 = never)
    u32 quiesce_after_pause = 0u;   // 1-based read index AFTER PAUSE write when idle asserts (0 = never)
    bool return_all_ones = false;   // simulate PCIe hot-unplug / BAR-gone 0xFFFFFFFF
    bool poll_mask_succeeds = true; // return value when custom poll_mask hook is wired
    u32 poll_mask_report_polls = 2u;

    u32 reads_total = 0u;
    u32 reads_since_pause = 0u;
    bool pause_seen = false;
    bool release_during_poll_violation = false;
    std::vector<TraceEvent> events;
};

void MockMmioWrite32(void* ctx, u32 reg_offset, u32 value)
{
    auto* hw = static_cast<MockFhHw*>(ctx);
    hw->events.push_back(TraceEvent{TraceKind::MmioWrite, reg_offset, value, hw->dma_live});
    if (reg_offset == hw->tx_config_reg && value == kFhTcsrTxConfigDmaChnlPause)
    {
        hw->pause_seen = true;
        hw->reads_since_pause = 0u;
    }
}

u32 MockMmioRead32(void* ctx, u32 reg_offset)
{
    auto* hw = static_cast<MockFhHw*>(ctx);
    if (!hw->dma_live)
        hw->release_during_poll_violation = true;
    ++hw->reads_total;
    if (hw->pause_seen)
        ++hw->reads_since_pause;

    u32 val = 0u;
    if (hw->return_all_ones)
    {
        val = 0xFFFFFFFFu;
    }
    else if (!hw->pause_seen)
    {
        if (hw->complete_on_poll > 0u && hw->reads_total >= hw->complete_on_poll)
            val = hw->done_mask;
    }
    else
    {
        if (hw->quiesce_after_pause > 0u && hw->reads_since_pause >= hw->quiesce_after_pause)
            val = hw->done_mask;
    }

    hw->events.push_back(TraceEvent{TraceKind::MmioRead, reg_offset, val, hw->dma_live});
    return val;
}

bool MockPollMask(void* ctx, u32 reg_offset, u32 mask, u32 expect, u32 /*max_polls*/, u32* polls_out)
{
    auto* hw = static_cast<MockFhHw*>(ctx);
    if (!hw->dma_live)
        hw->release_during_poll_violation = true;
    hw->events.push_back(TraceEvent{TraceKind::PollMask, reg_offset, mask & expect, hw->dma_live});
    if (polls_out != nullptr)
        *polls_out = hw->poll_mask_report_polls;
    return hw->poll_mask_succeeds;
}

void MockReleaseDma(void* ctx)
{
    auto* hw = static_cast<MockFhHw*>(ctx);
    hw->events.push_back(TraceEvent{TraceKind::ReleaseDma, 0u, 0u, hw->dma_live});
    if (hw->dma_live)
    {
        mm::FreeDmaCoherent(hw->dma_buf);
        hw->dma_buf = {};
        hw->dma_live = false;
    }
}

void ForceCleanupQuarantinedDma(MockFhHw& hw)
{
    if (hw.dma_live)
    {
        mm::FreeDmaCoherent(hw.dma_buf);
        hw.dma_buf = {};
        hw.dma_live = false;
    }
}

IwlFwDmaPlan MakeStagedPlan(const std::vector<u8>& payload, u64 dma_base, void* staging_virt, u64 staging_cap)
{
    const IwlFwSection sec{payload.data(), static_cast<u32>(payload.size())};
    IwlFwDmaPlan plan{};
    auto sr = IwlUploadStageDmaChunks(sec, dma_base, staging_virt, staging_cap, &plan);
    EXPECT_TRUE(sr.has_value());
    EXPECT_TRUE(plan.valid);
    return plan;
}

// ===========================================================================
// 1. DMA Channel Plan Generation & Bounds Validation
// ===========================================================================
void TestChannelPlanGenerationAndValidation()
{
    constexpr u32 kSecSize = 12288u; // 3 * 4096 B, 4-byte aligned
    std::vector<u8> payload(kSecSize);
    for (u32 i = 0u; i < kSecSize; ++i)
        payload[i] = static_cast<u8>((i * 29u + 11u) & 0xFFu);

    constexpr u64 kBaseDma = 0x0000000320001000ULL; // 36-bit, 256-byte aligned
    const IwlFwDmaPlan dma_plan = MakeStagedPlan(payload, kBaseDma, nullptr, 0ULL);

    IwlFwDmaChannelPlan chan{};
    auto r =
        IwlUploadBuildChannelPlan(dma_plan, kIwlFwDmaServiceChannel, 2u, IwlFwDmaLoadMode::LiveSiliconGated, &chan);
    EXPECT_TRUE(r.has_value());
    EXPECT_TRUE(chan.valid);
    EXPECT_EQ(chan.channel, kIwlFwDmaServiceChannel);
    EXPECT_EQ(chan.section_index, 2u);
    EXPECT_EQ(chan.dma_base_addr, kBaseDma);
    EXPECT_EQ(chan.transfer_bytes, kSecSize);
    EXPECT_EQ(chan.tfd_count, dma_plan.tfd_count);
    EXPECT_EQ(chan.section_crc32, dma_plan.section_crc32);
    EXPECT_EQ(chan.mode, IwlFwDmaLoadMode::LiveSiliconGated);

    // Exact FH register offsets & encoded values for service channel 9.
    EXPECT_EQ(chan.cbbc_queue_reg, FhMemCbbcQueueReg(9u));
    EXPECT_EQ(chan.cbbc_queue_reg, 0x19F4u);
    EXPECT_EQ(chan.cbbc_queue_val, static_cast<u32>(kBaseDma >> 8u));
    EXPECT_EQ(chan.tx_buf_len_reg, FhTcsrChnlTxBufLenReg(9u));
    EXPECT_EQ(chan.tx_buf_len_reg, 0x1E28u);
    EXPECT_EQ(chan.tx_buf_len_val, kSecSize);
    EXPECT_EQ(chan.tx_config_reg, FhTcsrChnlTxConfigReg(9u));
    EXPECT_EQ(chan.tx_config_reg, 0x1E20u);
    EXPECT_EQ(chan.tx_config_kick_val, kFhTcsrTxConfigKickValue);
    EXPECT_EQ(chan.tx_config_pause_val, kFhTcsrTxConfigDmaChnlPause);
    EXPECT_EQ(chan.tx_status_reg, kFhTcsrTxStatusReg);
    EXPECT_EQ(chan.tx_status_reg, 0x1EA0u);
    EXPECT_EQ(chan.tx_status_done_mask, FhTcsrTxStatusDmaCompleteBit(9u));
    EXPECT_EQ(chan.tx_status_done_mask, 1u << 25u);

    // Ordered write sequence: [0] buffer base -> [1] length -> [2] config kick.
    EXPECT_EQ(chan.write_seq_count, kIwlFwDmaPlanRegOpCount);
    EXPECT_EQ(chan.write_seq[0].reg_offset, chan.cbbc_queue_reg);
    EXPECT_EQ(chan.write_seq[0].value, chan.cbbc_queue_val);
    EXPECT_EQ(chan.write_seq[1].reg_offset, chan.tx_buf_len_reg);
    EXPECT_EQ(chan.write_seq[1].value, chan.tx_buf_len_val);
    EXPECT_EQ(chan.write_seq[2].reg_offset, chan.tx_config_reg);
    EXPECT_EQ(chan.write_seq[2].value, chan.tx_config_kick_val);

    // Channel 0 sanity check (different stride offsets and status bit).
    IwlFwDmaChannelPlan chan0{};
    EXPECT_TRUE(IwlUploadBuildChannelPlan(dma_plan, 0u, 0u, IwlFwDmaLoadMode::StagedOnly, &chan0).has_value());
    EXPECT_EQ(chan0.cbbc_queue_reg, 0x19D0u);
    EXPECT_EQ(chan0.tx_config_reg, 0x1D00u);
    EXPECT_EQ(chan0.tx_buf_len_reg, 0x1D08u);
    EXPECT_EQ(chan0.tx_status_done_mask, 1u << 16u);

    // Negative validation: null output, invalid dma_plan, bad channel, non-256B CBBC base,
    // invalid mode, and 36-bit DMA overflow must all fail and zero `*out_chan_plan`.
    EXPECT_FALSE(IwlUploadBuildChannelPlan(dma_plan, 0u, 0u, IwlFwDmaLoadMode::StagedOnly, nullptr).has_value());

    IwlFwDmaPlan invalid_plan = dma_plan;
    invalid_plan.valid = false;
    auto r_inv = IwlUploadBuildChannelPlan(invalid_plan, 0u, 0u, IwlFwDmaLoadMode::StagedOnly, &chan);
    EXPECT_FALSE(r_inv.has_value());
    EXPECT_EQ(r_inv.error(), core::ErrorCode::InvalidArgument);
    EXPECT_FALSE(chan.valid);

    auto r_bad_ch = IwlUploadBuildChannelPlan(dma_plan, kIwlFwDmaMaxChannels, 0u, IwlFwDmaLoadMode::StagedOnly, &chan);
    EXPECT_FALSE(r_bad_ch.has_value());
    EXPECT_EQ(r_bad_ch.error(), core::ErrorCode::InvalidArgument);

    // 4-byte aligned (passes TFD staging) but NOT 256-byte CBBC aligned -> rejected.
    const IwlFwDmaPlan unaligned_cbbc = MakeStagedPlan(payload, 0x00100004ULL, nullptr, 0ULL);
    auto r_align =
        IwlUploadBuildChannelPlan(unaligned_cbbc, kIwlFwDmaServiceChannel, 0u, IwlFwDmaLoadMode::StagedOnly, &chan);
    EXPECT_FALSE(r_align.has_value());
    EXPECT_EQ(r_align.error(), core::ErrorCode::InvalidArgument);

    auto r_mode = IwlUploadBuildChannelPlan(dma_plan, 0u, 0u, static_cast<IwlFwDmaLoadMode>(99u), &chan);
    EXPECT_FALSE(r_mode.has_value());
    EXPECT_EQ(r_mode.error(), core::ErrorCode::InvalidArgument);

    IwlFwDmaPlan overflow_plan = dma_plan;
    overflow_plan.base_dma_addr = kIwlTfdMaxDmaAddr & ~0xFFULL;
    auto r_ov = IwlUploadBuildChannelPlan(overflow_plan, 0u, 0u, IwlFwDmaLoadMode::LiveSiliconGated, &chan);
    EXPECT_FALSE(r_ov.has_value());
    EXPECT_EQ(r_ov.error(), core::ErrorCode::Overflow);
}

// ===========================================================================
// 2. StagedOnly Mode: Zero MMIO Writes + Immediate Safe DMA Release
// ===========================================================================
void TestStagedOnlyModeZeroMmioAndSafeRelease()
{
    const u32 allocs_before = g_dma_live_allocs;
    std::vector<u8> payload(2048u, 0xA5u);

    auto dma_res = mm::AllocDmaCoherent(payload.size(), mm::Zone::Dma32);
    EXPECT_TRUE(dma_res.has_value());
    const IwlFwDmaPlan dma_plan =
        MakeStagedPlan(payload, dma_res.value().phys, dma_res.value().virt, dma_res.value().bytes);

    IwlFwDmaChannelPlan chan{};
    EXPECT_TRUE(IwlUploadBuildChannelPlan(dma_plan, kIwlFwDmaServiceChannel, 0u, IwlFwDmaLoadMode::StagedOnly, &chan)
                    .has_value());

    MockFhHw hw{};
    hw.dma_buf = dma_res.value();
    hw.dma_live = true;
    hw.done_mask = chan.tx_status_done_mask;

    IwlUploadDmaOps ops{};
    ops.ctx = &hw;
    ops.mmio_write32 = &MockMmioWrite32;
    ops.mmio_read32 = &MockMmioRead32;
    ops.release_dma = &MockReleaseDma;
    ops.silicon_verified = true; // StagedOnly must STILL never touch MMIO even if true.

    IwlUploadSectionExecResult exec_res{};
    auto r = IwlUploadExecuteSectionStaged(chan, ops, 8u, &exec_res);
    EXPECT_TRUE(r.has_value());
    EXPECT_EQ(exec_res.mode, IwlFwDmaLoadMode::StagedOnly);
    EXPECT_EQ(exec_res.reg_writes_issued, 0u);
    EXPECT_EQ(exec_res.status_polls, 0u);
    EXPECT_FALSE(exec_res.dma_kicked);
    EXPECT_FALSE(exec_res.dma_completed);
    EXPECT_FALSE(exec_res.rollback_pause_issued);
    EXPECT_TRUE(exec_res.dma_released);

    EXPECT_EQ(hw.events.size(), static_cast<std::size_t>(1u));
    EXPECT_EQ(hw.events[0].kind, TraceKind::ReleaseDma);
    EXPECT_FALSE(hw.dma_live);
    EXPECT_EQ(g_dma_live_allocs, allocs_before);
}

// ===========================================================================
// 3. Verified Live Register Sequence Order:
//    buffer base -> length -> config kick -> status poll -> DMA free
// ===========================================================================
void TestLiveRegisterOrderAndDeferredDmaFree()
{
    const u32 allocs_before = g_dma_live_allocs;
    std::vector<u8> payload(4096u);
    for (u32 i = 0u; i < 4096u; ++i)
        payload[i] = static_cast<u8>((i * 13u + 5u) & 0xFFu);

    // Part A: mmio_read32 polling loop (completes on 4th poll).
    {
        auto dma_res = mm::AllocDmaCoherent(payload.size(), mm::Zone::Dma32);
        EXPECT_TRUE(dma_res.has_value());
        const IwlFwDmaPlan dma_plan =
            MakeStagedPlan(payload, dma_res.value().phys, dma_res.value().virt, dma_res.value().bytes);

        IwlFwDmaChannelPlan chan{};
        EXPECT_TRUE(
            IwlUploadBuildChannelPlan(dma_plan, kIwlFwDmaServiceChannel, 1u, IwlFwDmaLoadMode::LiveSiliconGated, &chan)
                .has_value());

        MockFhHw hw{};
        hw.dma_buf = dma_res.value();
        hw.dma_live = true;
        hw.tx_config_reg = chan.tx_config_reg;
        hw.done_mask = chan.tx_status_done_mask;
        hw.complete_on_poll = 4u;

        IwlUploadDmaOps ops{};
        ops.ctx = &hw;
        ops.mmio_write32 = &MockMmioWrite32;
        ops.mmio_read32 = &MockMmioRead32;
        ops.release_dma = &MockReleaseDma;
        ops.silicon_verified = true;

        IwlUploadSectionExecResult exec_res{};
        auto r = IwlUploadExecuteSectionStaged(chan, ops, 10u, &exec_res);
        EXPECT_TRUE(r.has_value());
        EXPECT_TRUE(exec_res.dma_kicked);
        EXPECT_TRUE(exec_res.dma_completed);
        EXPECT_FALSE(exec_res.rollback_pause_issued);
        EXPECT_FALSE(exec_res.rollback_quiesced);
        EXPECT_TRUE(exec_res.dma_released);
        EXPECT_EQ(exec_res.reg_writes_issued, 3u);
        EXPECT_EQ(exec_res.status_polls, 4u);
        EXPECT_FALSE(hw.release_during_poll_violation);
        EXPECT_FALSE(hw.dma_live);
        EXPECT_EQ(g_dma_live_allocs, allocs_before);

        // Exact event sequence: 3 writes + 4 reads + 1 release = 8 events.
        EXPECT_EQ(hw.events.size(), static_cast<std::size_t>(8u));
        if (hw.events.size() == 8u)
        {
            // [0] Buffer base -> FH_MEM_CBBC_QUEUE(9)
            EXPECT_EQ(hw.events[0].kind, TraceKind::MmioWrite);
            EXPECT_EQ(hw.events[0].reg_offset, FhMemCbbcQueueReg(kIwlFwDmaServiceChannel));
            EXPECT_EQ(hw.events[0].value, static_cast<u32>(dma_res.value().phys >> 8u));
            EXPECT_TRUE(hw.events[0].dma_still_live);

            // [1] Length -> FH_TCSR_CHNL_TX_BUF_STS_REG(9)
            EXPECT_EQ(hw.events[1].kind, TraceKind::MmioWrite);
            EXPECT_EQ(hw.events[1].reg_offset, FhTcsrChnlTxBufLenReg(kIwlFwDmaServiceChannel));
            EXPECT_EQ(hw.events[1].value, 4096u);
            EXPECT_TRUE(hw.events[1].dma_still_live);

            // [2] Config kick -> FH_TCSR_CHNL_TX_CONFIG_REG(9)
            EXPECT_EQ(hw.events[2].kind, TraceKind::MmioWrite);
            EXPECT_EQ(hw.events[2].reg_offset, FhTcsrChnlTxConfigReg(kIwlFwDmaServiceChannel));
            EXPECT_EQ(hw.events[2].value, kFhTcsrTxConfigKickValue);
            EXPECT_TRUE(hw.events[2].dma_still_live);

            // [3..6] Status polls -> FH_TCSR_TX_STATUS_REG (DMA MUST remain live on every poll!)
            for (std::size_t i = 3u; i <= 6u; ++i)
            {
                EXPECT_EQ(hw.events[i].kind, TraceKind::MmioRead);
                EXPECT_EQ(hw.events[i].reg_offset, kFhTcsrTxStatusReg);
                EXPECT_TRUE(hw.events[i].dma_still_live);
            }
            EXPECT_EQ(hw.events[3].value, 0u);
            EXPECT_EQ(hw.events[5].value, 0u);
            EXPECT_EQ(hw.events[6].value, chan.tx_status_done_mask);

            // [7] DMA release strictly AFTER completion bit observed!
            EXPECT_EQ(hw.events[7].kind, TraceKind::ReleaseDma);
            EXPECT_TRUE(hw.events[7].dma_still_live);
        }
    }

    // Part B: custom `ops.poll_mask` seam.
    {
        auto dma_res = mm::AllocDmaCoherent(payload.size(), mm::Zone::Dma32);
        EXPECT_TRUE(dma_res.has_value());
        const IwlFwDmaPlan dma_plan =
            MakeStagedPlan(payload, dma_res.value().phys, dma_res.value().virt, dma_res.value().bytes);

        IwlFwDmaChannelPlan chan{};
        EXPECT_TRUE(IwlUploadBuildChannelPlan(dma_plan, 3u, 0u, IwlFwDmaLoadMode::LiveSiliconGated, &chan).has_value());

        MockFhHw hw{};
        hw.dma_buf = dma_res.value();
        hw.dma_live = true;
        hw.tx_config_reg = chan.tx_config_reg;
        hw.done_mask = chan.tx_status_done_mask;
        hw.poll_mask_succeeds = true;
        hw.poll_mask_report_polls = 3u;

        IwlUploadDmaOps ops{};
        ops.ctx = &hw;
        ops.mmio_write32 = &MockMmioWrite32;
        ops.poll_mask = &MockPollMask;
        ops.release_dma = &MockReleaseDma;
        ops.silicon_verified = true;

        IwlUploadSectionExecResult exec_res{};
        auto r = IwlUploadExecuteSectionStaged(chan, ops, 12u, &exec_res);
        EXPECT_TRUE(r.has_value());
        EXPECT_TRUE(exec_res.dma_completed);
        EXPECT_TRUE(exec_res.dma_released);
        EXPECT_EQ(exec_res.status_polls, 3u);
        EXPECT_EQ(hw.events.size(), static_cast<std::size_t>(5u));
        if (hw.events.size() == 5u)
        {
            EXPECT_EQ(hw.events[3].kind, TraceKind::PollMask);
            EXPECT_EQ(hw.events[3].reg_offset, kFhTcsrTxStatusReg);
            EXPECT_EQ(hw.events[3].value, FhTcsrTxStatusDmaCompleteBit(3u));
            EXPECT_TRUE(hw.events[3].dma_still_live);
            EXPECT_EQ(hw.events[4].kind, TraceKind::ReleaseDma);
        }
        EXPECT_EQ(g_dma_live_allocs, allocs_before);
    }
}

// ===========================================================================
// 4. Timeout Rollback Without Use-After-Free
// ===========================================================================
void TestTimeoutRollbackWithoutUseAfterFree()
{
    const u32 allocs_before = g_dma_live_allocs;
    std::vector<u8> payload(1024u, 0x5Au);

    // Subtest A: Hung DMA engine (never sets done bit even after PAUSE).
    // Must issue PAUSE, poll quiesce window, and REFUSE to free DMA (no UAF!).
    {
        auto dma_res = mm::AllocDmaCoherent(payload.size(), mm::Zone::Dma32);
        EXPECT_TRUE(dma_res.has_value());
        const IwlFwDmaPlan dma_plan =
            MakeStagedPlan(payload, dma_res.value().phys, dma_res.value().virt, dma_res.value().bytes);

        IwlFwDmaChannelPlan chan{};
        EXPECT_TRUE(
            IwlUploadBuildChannelPlan(dma_plan, kIwlFwDmaServiceChannel, 0u, IwlFwDmaLoadMode::LiveSiliconGated, &chan)
                .has_value());

        MockFhHw hw{};
        hw.dma_buf = dma_res.value();
        hw.dma_live = true;
        hw.tx_config_reg = chan.tx_config_reg;
        hw.done_mask = chan.tx_status_done_mask;
        hw.complete_on_poll = 0u;
        hw.quiesce_after_pause = 0u;

        IwlUploadDmaOps ops{};
        ops.ctx = &hw;
        ops.mmio_write32 = &MockMmioWrite32;
        ops.mmio_read32 = &MockMmioRead32;
        ops.release_dma = &MockReleaseDma;
        ops.silicon_verified = true;

        IwlUploadSectionExecResult exec_res{};
        auto r = IwlUploadExecuteSectionStaged(chan, ops, 5u, &exec_res);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Timeout);
        EXPECT_TRUE(exec_res.dma_kicked);
        EXPECT_FALSE(exec_res.dma_completed);
        EXPECT_TRUE(exec_res.rollback_pause_issued);
        EXPECT_FALSE(exec_res.rollback_quiesced);
        EXPECT_FALSE(exec_res.dma_released);       // quarantined — ZERO UAF!
        EXPECT_EQ(exec_res.reg_writes_issued, 4u); // 3 kick + 1 pause
        EXPECT_EQ(exec_res.status_polls, 10u);     // 5 kick polls + 5 quiesce polls
        EXPECT_TRUE(hw.dma_live);
        EXPECT_EQ(g_dma_live_allocs, allocs_before + 1u);

        // Verify PAUSE write happened strictly after kick polls and NO ReleaseDma occurred.
        EXPECT_EQ(hw.events.size(), static_cast<std::size_t>(14u));
        if (hw.events.size() == 14u)
        {
            EXPECT_EQ(hw.events[8].kind, TraceKind::MmioWrite);
            EXPECT_EQ(hw.events[8].reg_offset, chan.tx_config_reg);
            EXPECT_EQ(hw.events[8].value, kFhTcsrTxConfigDmaChnlPause);
            for (const auto& ev : hw.events)
                EXPECT_NE(ev.kind, TraceKind::ReleaseDma);
        }

        // Release test fixture memory now that UAF-prevention has been proven.
        ForceCleanupQuarantinedDma(hw);
        EXPECT_EQ(g_dma_live_allocs, allocs_before);
    }

    // Subtest B: Slow DMA engine times out on kick, then quiesces cleanly after PAUSE.
    // Must free DMA ONLY AFTER quiesce confirmation!
    {
        auto dma_res = mm::AllocDmaCoherent(payload.size(), mm::Zone::Dma32);
        EXPECT_TRUE(dma_res.has_value());
        const IwlFwDmaPlan dma_plan =
            MakeStagedPlan(payload, dma_res.value().phys, dma_res.value().virt, dma_res.value().bytes);

        IwlFwDmaChannelPlan chan{};
        EXPECT_TRUE(
            IwlUploadBuildChannelPlan(dma_plan, kIwlFwDmaServiceChannel, 0u, IwlFwDmaLoadMode::LiveSiliconGated, &chan)
                .has_value());

        MockFhHw hw{};
        hw.dma_buf = dma_res.value();
        hw.dma_live = true;
        hw.tx_config_reg = chan.tx_config_reg;
        hw.done_mask = chan.tx_status_done_mask;
        hw.complete_on_poll = 0u;
        hw.quiesce_after_pause = 2u;

        IwlUploadDmaOps ops{};
        ops.ctx = &hw;
        ops.mmio_write32 = &MockMmioWrite32;
        ops.mmio_read32 = &MockMmioRead32;
        ops.release_dma = &MockReleaseDma;
        ops.silicon_verified = true;

        IwlUploadSectionExecResult exec_res{};
        auto r = IwlUploadExecuteSectionStaged(chan, ops, 4u, &exec_res);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Timeout);
        EXPECT_TRUE(exec_res.dma_kicked);
        EXPECT_FALSE(exec_res.dma_completed);
        EXPECT_TRUE(exec_res.rollback_pause_issued);
        EXPECT_TRUE(exec_res.rollback_quiesced);
        EXPECT_TRUE(exec_res.dma_released);
        EXPECT_FALSE(hw.release_during_poll_violation);
        EXPECT_EQ(exec_res.reg_writes_issued, 4u);
        EXPECT_EQ(exec_res.status_polls, 6u); // 4 kick + 2 rollback quiesce
        EXPECT_FALSE(hw.dma_live);
        EXPECT_EQ(g_dma_live_allocs, allocs_before);

        // 3 writes + 4 kick reads + 1 pause write + 2 rollback reads + 1 release = 11 events.
        EXPECT_EQ(hw.events.size(), static_cast<std::size_t>(11u));
        if (hw.events.size() == 11u)
        {
            EXPECT_EQ(hw.events[7].kind, TraceKind::MmioWrite);
            EXPECT_EQ(hw.events[7].reg_offset, chan.tx_config_reg);
            EXPECT_EQ(hw.events[7].value, kFhTcsrTxConfigDmaChnlPause);
            EXPECT_EQ(hw.events[9].kind, TraceKind::MmioRead);
            EXPECT_EQ(hw.events[9].value, chan.tx_status_done_mask);
            EXPECT_TRUE(hw.events[9].dma_still_live);
            EXPECT_EQ(hw.events[10].kind, TraceKind::ReleaseDma);
        }
    }

    // Subtest C: PCIe link-gone / hot-unplug all-ones (0xFFFFFFFF) must NEVER
    // falsely match DMA-complete or rollback quiesce!
    {
        auto dma_res = mm::AllocDmaCoherent(payload.size(), mm::Zone::Dma32);
        EXPECT_TRUE(dma_res.has_value());
        const IwlFwDmaPlan dma_plan =
            MakeStagedPlan(payload, dma_res.value().phys, dma_res.value().virt, dma_res.value().bytes);

        IwlFwDmaChannelPlan chan{};
        EXPECT_TRUE(
            IwlUploadBuildChannelPlan(dma_plan, kIwlFwDmaServiceChannel, 0u, IwlFwDmaLoadMode::LiveSiliconGated, &chan)
                .has_value());

        MockFhHw hw{};
        hw.dma_buf = dma_res.value();
        hw.dma_live = true;
        hw.tx_config_reg = chan.tx_config_reg;
        hw.done_mask = chan.tx_status_done_mask;
        hw.return_all_ones = true;

        IwlUploadDmaOps ops{};
        ops.ctx = &hw;
        ops.mmio_write32 = &MockMmioWrite32;
        ops.mmio_read32 = &MockMmioRead32;
        ops.release_dma = &MockReleaseDma;
        ops.silicon_verified = true;

        IwlUploadSectionExecResult exec_res{};
        auto r = IwlUploadExecuteSectionStaged(chan, ops, 3u, &exec_res);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Timeout);
        EXPECT_FALSE(exec_res.dma_completed);
        EXPECT_FALSE(exec_res.rollback_quiesced);
        EXPECT_FALSE(exec_res.dma_released);
        EXPECT_TRUE(hw.dma_live);

        ForceCleanupQuarantinedDma(hw);
        EXPECT_EQ(g_dma_live_allocs, allocs_before);
    }
}

// ===========================================================================
// 5. Fail-Closed HW-Gate Enforcement & Live Kernel LoadSection Proof
// ===========================================================================
void TestFailClosedHwGateEnforcement()
{
    const u32 allocs_before = g_dma_live_allocs;

    // Live kernel silicon kick gate must default to false.
    EXPECT_FALSE(IwlUploadIsLiveSiliconKickEnabled());

    std::vector<u8> payload(512u);
    for (u32 i = 0u; i < 512u; ++i)
        payload[i] = static_cast<u8>((i * 37u + 9u) & 0xFFu);

    // 1. LiveSiliconGated with silicon_verified == false -> Unsupported, ZERO MMIO, safe DMA free.
    {
        auto dma_res = mm::AllocDmaCoherent(payload.size(), mm::Zone::Dma32);
        EXPECT_TRUE(dma_res.has_value());
        const IwlFwDmaPlan dma_plan =
            MakeStagedPlan(payload, dma_res.value().phys, dma_res.value().virt, dma_res.value().bytes);

        IwlFwDmaChannelPlan chan{};
        EXPECT_TRUE(
            IwlUploadBuildChannelPlan(dma_plan, kIwlFwDmaServiceChannel, 0u, IwlFwDmaLoadMode::LiveSiliconGated, &chan)
                .has_value());

        MockFhHw hw{};
        hw.dma_buf = dma_res.value();
        hw.dma_live = true;
        hw.tx_config_reg = chan.tx_config_reg;
        hw.done_mask = chan.tx_status_done_mask;

        IwlUploadDmaOps ops{};
        ops.ctx = &hw;
        ops.mmio_write32 = &MockMmioWrite32;
        ops.mmio_read32 = &MockMmioRead32;
        ops.release_dma = &MockReleaseDma;
        ops.silicon_verified = false;

        IwlUploadSectionExecResult exec_res{};
        auto r = IwlUploadExecuteSectionStaged(chan, ops, 8u, &exec_res);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Unsupported);
        EXPECT_EQ(exec_res.reg_writes_issued, 0u);
        EXPECT_EQ(exec_res.status_polls, 0u);
        EXPECT_FALSE(exec_res.dma_kicked);
        EXPECT_FALSE(exec_res.dma_completed);
        EXPECT_TRUE(exec_res.dma_released);
        EXPECT_EQ(hw.events.size(), static_cast<std::size_t>(1u));
        EXPECT_EQ(hw.events[0].kind, TraceKind::ReleaseDma);
        EXPECT_EQ(g_dma_live_allocs, allocs_before);
    }

    // 2. Tampered out-of-order write_seq (kick before base) must be rejected with ZERO MMIO.
    {
        const IwlFwDmaPlan dma_plan = MakeStagedPlan(payload, 0x00300000ULL, nullptr, 0ULL);
        IwlFwDmaChannelPlan bad_chan{};
        EXPECT_TRUE(IwlUploadBuildChannelPlan(dma_plan, kIwlFwDmaServiceChannel, 0u, IwlFwDmaLoadMode::LiveSiliconGated,
                                              &bad_chan)
                        .has_value());
        const IwlFwDmaRegOp tmp = bad_chan.write_seq[0];
        bad_chan.write_seq[0] = bad_chan.write_seq[2];
        bad_chan.write_seq[2] = tmp;

        MockFhHw hw{};
        IwlUploadDmaOps ops{};
        ops.ctx = &hw;
        ops.mmio_write32 = &MockMmioWrite32;
        ops.mmio_read32 = &MockMmioRead32;
        ops.release_dma = &MockReleaseDma;
        ops.silicon_verified = true;

        IwlUploadSectionExecResult exec_res{};
        auto r = IwlUploadExecuteSectionStaged(bad_chan, ops, 8u, &exec_res);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::InvalidArgument);
        EXPECT_EQ(hw.events.size(), static_cast<std::size_t>(0u));
    }

    // 3. Verified LiveSiliconGated with missing mmio_write32 or zero max_polls rejects cleanly.
    {
        auto dma_res = mm::AllocDmaCoherent(payload.size(), mm::Zone::Dma32);
        EXPECT_TRUE(dma_res.has_value());
        const IwlFwDmaPlan dma_plan =
            MakeStagedPlan(payload, dma_res.value().phys, dma_res.value().virt, dma_res.value().bytes);
        IwlFwDmaChannelPlan chan{};
        EXPECT_TRUE(IwlUploadBuildChannelPlan(dma_plan, 0u, 0u, IwlFwDmaLoadMode::LiveSiliconGated, &chan).has_value());

        MockFhHw hw{};
        hw.dma_buf = dma_res.value();
        hw.dma_live = true;

        IwlUploadDmaOps ops{};
        ops.ctx = &hw;
        ops.mmio_write32 = nullptr;
        ops.mmio_read32 = &MockMmioRead32;
        ops.release_dma = &MockReleaseDma;
        ops.silicon_verified = true;

        IwlUploadSectionExecResult exec_res{};
        auto r = IwlUploadExecuteSectionStaged(chan, ops, 8u, &exec_res);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::InvalidArgument);
        EXPECT_FALSE(exec_res.dma_kicked);
        EXPECT_TRUE(exec_res.dma_released);
        EXPECT_EQ(g_dma_live_allocs, allocs_before);
    }

    // 4. Live kernel `IwlUploadLoadSection` against a zeroed fake BAR0 MUST stay strictly
    //    fail-closed (ErrorCode::Unsupported), write ZERO bytes into BAR0, stage + CRC-32 verify,
    //    and free its DMA staging allocation cleanly without leaking.
    {
        alignas(4) u8 fake_bar[0x2000] = {};
        NicInfo nic{};
        nic.mmio_virt = fake_bar;
        nic.mmio_size = sizeof(fake_bar);

        const IwlFwSection sec{payload.data(), static_cast<u32>(payload.size())};
        IwlUploadResult upload_res{};
        auto kr = IwlUploadLoadSection(nic, sec, 0u, &upload_res);
        EXPECT_FALSE(kr.has_value());
        EXPECT_EQ(kr.error(), core::ErrorCode::Unsupported);

        // Prove ZERO BAR0 bytes were touched (no FH_TFDB_BASE, CBBC, or FH_TX_CONFIG writes).
        bool any_mmio_written = false;
        for (std::size_t i = 0u; i < sizeof(fake_bar); ++i)
        {
            if (fake_bar[i] != 0u)
            {
                any_mmio_written = true;
                break;
            }
        }
        EXPECT_FALSE(any_mmio_written);

        // Staging metadata is recorded honestly; sections_uploaded stays 0 because live kick was gated.
        EXPECT_EQ(upload_res.tfds_staged, 1u);
        EXPECT_EQ(upload_res.last_section_crc32,
                  IwlUploadComputeCrc32(payload.data(), static_cast<u32>(payload.size())));
        EXPECT_EQ(upload_res.sections_uploaded, 0u);
        EXPECT_EQ(upload_res.bytes_uploaded, 0u);
        EXPECT_EQ(g_dma_live_allocs, allocs_before);

        // Empty section is a clean no-op; null MMIO fails with InvalidArgument and zero DMA allocs.
        const IwlFwSection empty_sec{nullptr, 0u};
        EXPECT_TRUE(IwlUploadLoadSection(nic, empty_sec, 1u, &upload_res).has_value());

        NicInfo null_nic{};
        null_nic.mmio_virt = nullptr;
        auto nr = IwlUploadLoadSection(null_nic, sec, 0u, &upload_res);
        EXPECT_FALSE(nr.has_value());
        EXPECT_EQ(nr.error(), core::ErrorCode::InvalidArgument);
        EXPECT_EQ(g_dma_live_allocs, allocs_before);
    }

    // 5. Boot-time self-test remains completely clean with zero MMIO and zero leaks.
    IwlUploadSelfTest();
    EXPECT_EQ(g_dma_live_allocs, allocs_before);
}

} // namespace

int main()
{
    TestChannelPlanGenerationAndValidation();
    TestStagedOnlyModeZeroMmioAndSafeRelease();
    TestLiveRegisterOrderAndDeferredDmaFree();
    TestTimeoutRollbackWithoutUseAfterFree();
    TestFailClosedHwGateEnforcement();
    return ::duetos_host_test::finish_main("iwlwifi_upload_staging_wave25");
}
