#include "drivers/net/iwlwifi_upload.h"

#include "core/panic.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/zone.h"
#include "net/wireless/wifi_diag.h"
#include "time/tick.h"

namespace duetos::drivers::net
{

namespace
{

namespace diag = duetos::net::wireless::diag;
namespace mm = duetos::mm;

u32 Mmio32Read(const NicInfo& n, u32 off)
{
    if (n.mmio_virt == nullptr || static_cast<u64>(off) + sizeof(u32) > n.mmio_size)
        return 0xFFFFFFFFu;
    const u32 v = *reinterpret_cast<volatile u32*>(static_cast<u8*>(n.mmio_virt) + off);
    diag::Record(diag::Layer::FwUpload, "csr-r", off, v, 0, 0, "iwl");
    return v;
}

void Mmio32Write(const NicInfo& n, u32 off, u32 v)
{
    if (n.mmio_virt == nullptr || static_cast<u64>(off) + sizeof(u32) > n.mmio_size)
        return;
    *reinterpret_cast<volatile u32*>(static_cast<u8*>(n.mmio_virt) + off) = v;
    diag::Record(diag::Layer::FwUpload, "csr-w", off, v, 0, 0, "iwl");
}

void Mmio32SetBit(const NicInfo& n, u32 off, u32 bit)
{
    Mmio32Write(n, off, Mmio32Read(n, off) | bit);
}

void Mmio32ClearBit(const NicInfo& n, u32 off, u32 bit)
{
    Mmio32Write(n, off, Mmio32Read(n, off) & ~bit);
}

bool PollMaskWithTimeout(NicInfo& n, u32 off, u32 mask, u32 expect, u32 timeout_ticks, u32* polls_out)
{
    const u64 deadline = duetos::time::TickCount() + timeout_ticks;
    u32 polls = 0;
    for (;;)
    {
        ++polls;
        const u32 v = Mmio32Read(n, off);
        if ((v != 0xFFFFFFFFu || expect == 0xFFFFFFFFu) && ((v & mask) == expect))
        {
            if (polls_out != nullptr)
                *polls_out = polls;
            diag::RecordOk(diag::Layer::FwUpload, "poll-hit", off, mask, polls);
            return true;
        }
        if (duetos::time::TickCount() >= deadline)
        {
            if (polls_out != nullptr)
                *polls_out = polls;
            diag::RecordErr(diag::Layer::FwUpload, "poll-timeout", static_cast<u32>(::duetos::core::ErrorCode::Timeout),
                            off, mask, polls);
            return false;
        }
    }
}

bool PrepareCardHw(NicInfo& n, IwlUploadResult* r)
{
    diag::RecordOk(diag::Layer::FwUpload, "stage-prepare", 0, 0, 0);
    Mmio32Write(n, kCsrLedReg, 0);
    Mmio32Write(n, kCsrIntMask, 0);
    Mmio32Write(n, kCsrInt, 0xFFFFFFFFu);
    Mmio32Write(n, kCsrFhIntStatus, 0xFFFFFFFFu);
    Mmio32SetBit(n, kCsrGpCntrlReg, kCsrGpCntrlInitDone);
    u32 polls = 0;
    if (!PollMaskWithTimeout(n, kCsrGpCntrlReg, kCsrGpCntrlMacClockReady, kCsrGpCntrlMacClockReady, 50, &polls))
    {
        if (r != nullptr)
            r->alive_wait_polls = polls;
        return false;
    }
    return true;
}

bool SwReset(NicInfo& n, IwlUploadResult* r)
{
    diag::RecordOk(diag::Layer::FwUpload, "stage-swreset", 0, 0, 0);
    Mmio32SetBit(n, kCsrReset, kCsrResetStopMaster);
    u32 polls = 0;
    if (!PollMaskWithTimeout(n, kCsrReset, kCsrResetMaster, kCsrResetMaster, 100, &polls))
    {
        diag::RecordErr(diag::Layer::FwUpload, "swreset-master-tmo",
                        static_cast<u32>(::duetos::core::ErrorCode::Timeout), polls, 0, 0);
        if (r != nullptr)
            r->alive_wait_polls = polls;
        return false;
    }
    Mmio32SetBit(n, kCsrReset, kCsrResetSwReset);
    {
        const u64 wait_until = duetos::time::TickCount() + 2;
        while (duetos::time::TickCount() < wait_until)
        {
            // Early boot busy-wait (~20 ms at 100 Hz) for reset latch.
        }
    }
    Mmio32ClearBit(n, kCsrReset, kCsrResetSwReset);
    return true;
}

bool NicInit(NicInfo& n)
{
    diag::RecordOk(diag::Layer::FwUpload, "stage-nic-init", 0, 0, 0);
    Mmio32SetBit(n, kCsrGpCntrlReg, kCsrGpCntrlMacAccessReq);
    u32 polls = 0;
    if (!PollMaskWithTimeout(n, kCsrGpCntrlReg, kCsrGpCntrlMacAccessEna, kCsrGpCntrlMacAccessEna, 50, &polls))
    {
        diag::RecordErr(diag::Layer::FwUpload, "nicinit-mac-access-tmo",
                        static_cast<u32>(::duetos::core::ErrorCode::Timeout), polls, 0, 0);
        return false;
    }
    return true;
}

struct KernelSectionDmaCtx
{
    NicInfo* nic;
    mm::DmaBuffer dma_buf;
    bool released;
};

void KernelSectionMmioWrite32(void* ctx, u32 reg_offset, u32 value)
{
    auto* c = static_cast<KernelSectionDmaCtx*>(ctx);
    if (c != nullptr && c->nic != nullptr)
        Mmio32Write(*c->nic, reg_offset, value);
}

u32 KernelSectionMmioRead32(void* ctx, u32 reg_offset)
{
    auto* c = static_cast<KernelSectionDmaCtx*>(ctx);
    if (c == nullptr || c->nic == nullptr)
        return 0xFFFFFFFFu;
    return Mmio32Read(*c->nic, reg_offset);
}

bool KernelSectionPollMask(void* ctx, u32 reg_offset, u32 mask, u32 expect, u32 max_polls, u32* polls_out)
{
    auto* c = static_cast<KernelSectionDmaCtx*>(ctx);
    if (c == nullptr || c->nic == nullptr)
    {
        if (polls_out != nullptr)
            *polls_out = 0u;
        return false;
    }
    return PollMaskWithTimeout(*c->nic, reg_offset, mask, expect, max_polls, polls_out);
}

void KernelSectionReleaseDma(void* ctx)
{
    auto* c = static_cast<KernelSectionDmaCtx*>(ctx);
    if (c != nullptr && !c->released)
    {
        mm::FreeDmaCoherent(c->dma_buf);
        c->released = true;
    }
}

bool PollStatusOps(const IwlUploadDmaOps& ops, u32 reg_offset, u32 mask, u32 expect, u32 max_polls, u32* polls_out)
{
    if (ops.poll_mask != nullptr)
    {
        u32 polls = 0u;
        const bool matched = ops.poll_mask(ops.ctx, reg_offset, mask, expect, max_polls, &polls);
        if (polls_out != nullptr)
            *polls_out = polls;
        return matched;
    }
    u32 polls = 0u;
    for (u32 i = 0u; i < max_polls; ++i)
    {
        ++polls;
        const u32 v = ops.mmio_read32(ops.ctx, reg_offset);
        if (v != 0xFFFFFFFFu && ((v & mask) == expect))
        {
            if (polls_out != nullptr)
                *polls_out = polls;
            return true;
        }
    }
    if (polls_out != nullptr)
        *polls_out = polls;
    return false;
}

::duetos::core::Result<void> LoadSection(NicInfo& n, const IwlFwSection& sec, u32 sec_index, IwlUploadResult* r)
{
    return IwlUploadLoadSection(n, sec, sec_index, r);
}

} // namespace

bool IwlUploadIsLiveSiliconKickEnabled()
{
    // Live FH_TCSR_CHNL_TX_CONFIG_REG kick remains strictly fail-closed until
    // verified on real Intel wireless BAR0 silicon.
    return false;
}

::duetos::core::Result<void> IwlUploadBuildChannelPlan(const IwlFwDmaPlan& dma_plan, u32 channel, u32 section_index,
                                                       IwlFwDmaLoadMode mode, IwlFwDmaChannelPlan* out_chan_plan)
{
    if (out_chan_plan == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *out_chan_plan = {};

    if (!dma_plan.valid || channel >= kIwlFwDmaMaxChannels)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (mode != IwlFwDmaLoadMode::StagedOnly && mode != IwlFwDmaLoadMode::LiveSiliconGated)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (dma_plan.total_bytes == 0u || (dma_plan.total_bytes & (kIwlFwChunkAlignBytes - 1u)) != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (dma_plan.tfd_count == 0u || dma_plan.tfd_count > kIwlFwMaxStagedTfds)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (dma_plan.base_dma_addr == 0ULL ||
        (dma_plan.base_dma_addr & static_cast<u64>(kIwlFwCbbcAlignBytes - 1u)) != 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (dma_plan.base_dma_addr > kIwlTfdMaxDmaAddr ||
        dma_plan.base_dma_addr + static_cast<u64>(dma_plan.total_bytes) - 1ULL > kIwlTfdMaxDmaAddr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    const u32 cbbc_reg = FhMemCbbcQueueReg(channel);
    const u32 cbbc_val = static_cast<u32>(dma_plan.base_dma_addr >> 8u);
    const u32 buf_len_reg = FhTcsrChnlTxBufLenReg(channel);
    const u32 buf_len_val = dma_plan.total_bytes;
    const u32 cfg_reg = FhTcsrChnlTxConfigReg(channel);
    const u32 status_mask = FhTcsrTxStatusDmaCompleteBit(channel);

    out_chan_plan->channel = channel;
    out_chan_plan->section_index = section_index;
    out_chan_plan->dma_base_addr = dma_plan.base_dma_addr;
    out_chan_plan->transfer_bytes = dma_plan.total_bytes;
    out_chan_plan->tfd_count = dma_plan.tfd_count;
    out_chan_plan->section_crc32 = dma_plan.section_crc32;
    out_chan_plan->mode = mode;

    out_chan_plan->cbbc_queue_reg = cbbc_reg;
    out_chan_plan->cbbc_queue_val = cbbc_val;
    out_chan_plan->tx_buf_len_reg = buf_len_reg;
    out_chan_plan->tx_buf_len_val = buf_len_val;
    out_chan_plan->tx_config_reg = cfg_reg;
    out_chan_plan->tx_config_kick_val = kFhTcsrTxConfigKickValue;
    out_chan_plan->tx_config_pause_val = kFhTcsrTxConfigDmaChnlPause;
    out_chan_plan->tx_status_reg = kFhTcsrTxStatusReg;
    out_chan_plan->tx_status_done_mask = status_mask;

    // Strict register order: [0] buffer base -> [1] length -> [2] config kick.
    out_chan_plan->write_seq[0] = IwlFwDmaRegOp{cbbc_reg, cbbc_val};
    out_chan_plan->write_seq[1] = IwlFwDmaRegOp{buf_len_reg, buf_len_val};
    out_chan_plan->write_seq[2] = IwlFwDmaRegOp{cfg_reg, kFhTcsrTxConfigKickValue};
    out_chan_plan->write_seq_count = kIwlFwDmaPlanRegOpCount;
    out_chan_plan->valid = true;
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> IwlUploadExecuteSectionStaged(const IwlFwDmaChannelPlan& chan_plan,
                                                           const IwlUploadDmaOps& ops, u32 max_polls,
                                                           IwlUploadSectionExecResult* out_result)
{
    IwlUploadSectionExecResult local_res{};
    local_res.mode = chan_plan.mode;

    if (!chan_plan.valid || chan_plan.write_seq_count != kIwlFwDmaPlanRegOpCount ||
        chan_plan.channel >= kIwlFwDmaMaxChannels || chan_plan.tx_status_reg == 0u ||
        chan_plan.tx_status_done_mask == 0u || chan_plan.write_seq[0].reg_offset != chan_plan.cbbc_queue_reg ||
        chan_plan.write_seq[1].reg_offset != chan_plan.tx_buf_len_reg ||
        chan_plan.write_seq[2].reg_offset != chan_plan.tx_config_reg)
    {
        if (out_result != nullptr)
            *out_result = local_res;
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    if (chan_plan.mode == IwlFwDmaLoadMode::StagedOnly)
    {
        // Software-only staging: hardware never saw the DMA buffer, so release is safe.
        if (ops.release_dma != nullptr)
        {
            ops.release_dma(ops.ctx);
            local_res.dma_released = true;
        }
        diag::RecordOk(diag::Layer::FwUpload, "section-dma-staged", chan_plan.section_index, chan_plan.tfd_count,
                       chan_plan.section_crc32);
        if (out_result != nullptr)
            *out_result = local_res;
        return ::duetos::core::Result<void>{};
    }

    if (chan_plan.mode != IwlFwDmaLoadMode::LiveSiliconGated)
    {
        if (out_result != nullptr)
            *out_result = local_res;
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    // Fail-closed silicon gate: NEVER touch live FH kick registers without explicit verification.
    if (!ops.silicon_verified)
    {
        diag::RecordErr(diag::Layer::FwUpload, "section-hw-gated",
                        static_cast<u32>(::duetos::core::ErrorCode::Unsupported), chan_plan.section_index,
                        chan_plan.channel, 0);
        if (ops.release_dma != nullptr)
        {
            ops.release_dma(ops.ctx);
            local_res.dma_released = true;
        }
        if (out_result != nullptr)
            *out_result = local_res;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    if (ops.mmio_write32 == nullptr || (ops.poll_mask == nullptr && ops.mmio_read32 == nullptr) || max_polls == 0u)
    {
        if (ops.release_dma != nullptr)
        {
            ops.release_dma(ops.ctx);
            local_res.dma_released = true;
        }
        if (out_result != nullptr)
            *out_result = local_res;
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    // Program FH DMA channel in strict order: buffer base -> length -> config kick.
    for (u32 i = 0u; i < chan_plan.write_seq_count; ++i)
    {
        ops.mmio_write32(ops.ctx, chan_plan.write_seq[i].reg_offset, chan_plan.write_seq[i].value);
        ++local_res.reg_writes_issued;
    }
    local_res.dma_kicked = true;

    // Await DMA-complete status bit BEFORE releasing the DMA buffer.
    u32 polls = 0u;
    const bool done = PollStatusOps(ops, chan_plan.tx_status_reg, chan_plan.tx_status_done_mask,
                                    chan_plan.tx_status_done_mask, max_polls, &polls);
    local_res.status_polls = polls;
    if (done)
    {
        local_res.dma_completed = true;
        if (ops.release_dma != nullptr)
        {
            ops.release_dma(ops.ctx);
            local_res.dma_released = true;
        }
        diag::RecordOk(diag::Layer::FwUpload, "section-dma-done", chan_plan.section_index, polls,
                       chan_plan.section_crc32);
        if (out_result != nullptr)
            *out_result = local_res;
        return ::duetos::core::Result<void>{};
    }

    // Timeout rollback: pause the DMA channel and confirm quiesce before freeing DMA
    // memory. If hardware fails to quiesce, intentionally quarantine the DMA buffer
    // (`dma_released == false`) rather than risking DMA use-after-free.
    ops.mmio_write32(ops.ctx, chan_plan.tx_config_reg, chan_plan.tx_config_pause_val);
    ++local_res.reg_writes_issued;
    local_res.rollback_pause_issued = true;

    const u32 quiesce_budget = (max_polls < kIwlFwDmaRollbackQuiescePolls) ? max_polls : kIwlFwDmaRollbackQuiescePolls;
    u32 rollback_polls = 0u;
    const bool quiesced = PollStatusOps(ops, chan_plan.tx_status_reg, chan_plan.tx_status_done_mask,
                                        chan_plan.tx_status_done_mask, quiesce_budget, &rollback_polls);
    local_res.status_polls += rollback_polls;
    local_res.rollback_quiesced = quiesced;

    if (quiesced && ops.release_dma != nullptr)
    {
        ops.release_dma(ops.ctx);
        local_res.dma_released = true;
    }

    diag::RecordErr(diag::Layer::FwUpload, "section-dma-tmo", static_cast<u32>(::duetos::core::ErrorCode::Timeout),
                    chan_plan.section_index, local_res.status_polls, quiesced ? 1u : 0u);
    if (out_result != nullptr)
        *out_result = local_res;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
}

::duetos::core::Result<void> IwlUploadLoadSection(NicInfo& n, const IwlFwSection& sec, u32 sec_index,
                                                  IwlUploadResult* r)
{
    if (sec.data == nullptr || sec.size == 0u)
        return ::duetos::core::Result<void>{};
    if (n.mmio_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    diag::RecordOk(diag::Layer::FwUpload, "section-load-start", sec_index, sec.size, 0);

    // Stage section payload into a DMA-coherent Dma32 buffer and pack bounded
    // 4-byte-aligned multi-TB TFD descriptors with CRC-32 verification.
    auto dma_res = mm::AllocDmaCoherent(sec.size, mm::Zone::Dma32);
    if (!dma_res.has_value())
    {
        diag::RecordErr(diag::Layer::FwUpload, "section-dma-oom", static_cast<u32>(dma_res.error()), sec_index,
                        sec.size, 0);
        return ::duetos::core::Err{dma_res.error()};
    }

    IwlFwDmaPlan plan{};
    auto stage_res =
        IwlUploadStageDmaChunks(sec, dma_res.value().phys, dma_res.value().virt, dma_res.value().bytes, &plan);
    if (!stage_res.has_value())
    {
        diag::RecordErr(diag::Layer::FwUpload, "section-stage-fail", static_cast<u32>(stage_res.error()), sec_index,
                        sec.size, 0);
        mm::FreeDmaCoherent(dma_res.value());
        return ::duetos::core::Err{stage_res.error()};
    }

    mm::DmaSyncForDevice(dma_res.value(), 0, sec.size);

    IwlFwDmaChannelPlan chan_plan{};
    auto plan_res = IwlUploadBuildChannelPlan(plan, kIwlFwDmaServiceChannel, sec_index,
                                              IwlFwDmaLoadMode::LiveSiliconGated, &chan_plan);
    if (!plan_res.has_value())
    {
        diag::RecordErr(diag::Layer::FwUpload, "section-plan-fail", static_cast<u32>(plan_res.error()), sec_index,
                        sec.size, 0);
        mm::FreeDmaCoherent(dma_res.value());
        return ::duetos::core::Err{plan_res.error()};
    }

    if (r != nullptr)
    {
        r->tfds_staged += plan.tfd_count;
        r->last_section_crc32 = plan.section_crc32;
    }

    // Execute through the HW-gated channel staging seam. DMA release happens ONLY
    // inside `KernelSectionReleaseDma` once `IwlUploadExecuteSectionStaged` proves
    // either the live kick never occurred, DMA completed, or the paused channel
    // quiesced — ZERO premature FreeDmaCoherent before hardware completion.
    KernelSectionDmaCtx dma_ctx{&n, dma_res.value(), false};
    IwlUploadDmaOps ops{};
    ops.ctx = &dma_ctx;
    ops.mmio_write32 = &KernelSectionMmioWrite32;
    ops.mmio_read32 = &KernelSectionMmioRead32;
    ops.poll_mask = &KernelSectionPollMask;
    ops.release_dma = &KernelSectionReleaseDma;
    ops.silicon_verified = IwlUploadIsLiveSiliconKickEnabled();

    IwlUploadSectionExecResult exec_res{};
    auto exec_status = IwlUploadExecuteSectionStaged(chan_plan, ops, kIwlUploadDefaultTimeoutTicks, &exec_res);
    if (exec_status.has_value() && exec_res.dma_completed && r != nullptr)
    {
        ++r->sections_uploaded;
        r->bytes_uploaded += sec.size;
    }
    return exec_status;
}

u32 IwlUploadComputeCrc32(const u8* data, u32 len)
{
    if (data == nullptr || len == 0)
        return 0u;
    u32 crc = 0xFFFFFFFFu;
    for (u32 i = 0; i < len; ++i)
    {
        crc ^= static_cast<u32>(data[i]);
        for (u32 bit = 0; bit < 8u; ++bit)
        {
            const u32 mask = ((crc & 1u) != 0u) ? 0xFFFFFFFFu : 0u;
            crc = (crc >> 1u) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

::duetos::core::Result<void> IwlUploadStageDmaChunks(const IwlFwSection& sec, u64 dma_base, void* staging_virt,
                                                     u64 staging_cap, IwlFwDmaPlan* out_plan)
{
    if (out_plan == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *out_plan = {};

    if (sec.data == nullptr || sec.size == 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if ((sec.size & (kIwlFwChunkAlignBytes - 1u)) != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (dma_base == 0ULL || (dma_base & static_cast<u64>(kIwlFwChunkAlignBytes - 1u)) != 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (dma_base > kIwlTfdMaxDmaAddr || dma_base + static_cast<u64>(sec.size) - 1ULL > kIwlTfdMaxDmaAddr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
    if (staging_virt != nullptr && staging_cap < static_cast<u64>(sec.size))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    const u32 src_crc = IwlUploadComputeCrc32(sec.data, sec.size);
    if (staging_virt != nullptr)
    {
        auto* dst = static_cast<u8*>(staging_virt);
        for (u32 i = 0; i < sec.size; ++i)
            dst[i] = sec.data[i];
        const u32 staged_crc = IwlUploadComputeCrc32(dst, sec.size);
        if (staged_crc != src_crc)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    u32 offset = 0;
    u32 tfd_idx = 0;
    u32 total_tbs = 0;
    while (offset < sec.size)
    {
        if (tfd_idx >= kIwlFwMaxStagedTfds)
        {
            *out_plan = {};
            return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
        }
        IwlTfdSegment segs[kIwlTfdMaxTbs] = {};
        u32 seg_count = 0;
        while (offset < sec.size && seg_count < kIwlTfdMaxTbs)
        {
            const u32 rem = sec.size - offset;
            const u32 chunk = (rem > kIwlFwChunkMaxBytes) ? kIwlFwChunkMaxBytes : rem;
            segs[seg_count++] = IwlTfdSegment{dma_base + static_cast<u64>(offset), chunk};
            offset += chunk;
        }
        auto br = IwlTfdBuildScatterGather(&out_plan->tfds[tfd_idx], segs, seg_count);
        if (!br.has_value())
        {
            *out_plan = {};
            return ::duetos::core::Err{br.error()};
        }
        ++tfd_idx;
        total_tbs += seg_count;
    }

    out_plan->tfd_count = tfd_idx;
    out_plan->total_tb_count = total_tbs;
    out_plan->total_bytes = sec.size;
    out_plan->section_crc32 = src_crc;
    out_plan->base_dma_addr = dma_base;
    out_plan->valid = true;
    return ::duetos::core::Result<void>{};
}

const char* IwlUploadStageName(IwlUploadStage s)
{
    switch (s)
    {
    case IwlUploadStage::Idle:
        return "idle";
    case IwlUploadStage::PrepareCard:
        return "prepare";
    case IwlUploadStage::SwReset:
        return "swreset";
    case IwlUploadStage::NicInit:
        return "nic-init";
    case IwlUploadStage::SectionLoad:
        return "section-load";
    case IwlUploadStage::AliveWait:
        return "alive-wait";
    case IwlUploadStage::Complete:
        return "complete";
    case IwlUploadStage::Failed:
        return "failed";
    default:
        return "?";
    }
}

::duetos::core::Result<void> IwlUploadDrive(NicInfo& n, const IwlFirmwareParsed& parsed, IwlUploadResult* result)
{
    KLOG_TRACE_SCOPE("drivers/net/iwlwifi_upload", "IwlUploadDrive");
    if (n.mmio_virt == nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_upload",
                    "Drive: NicInfo.mmio_virt is null — cannot reach hardware");
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    if (result != nullptr)
        *result = {};

    KLOG_INFO_AS(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_upload", "starting microcode upload", "fw",
                 parsed.human_readable);
    diag::RecordOk(diag::Layer::FwUpload, "drive-start", parsed.ver_packed, parsed.total_records, n.chip_id,
                   parsed.human_readable);

    if (!PrepareCardHw(n, result))
    {
        KLOG_ERROR_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_upload",
                     "PrepareCardHw timed out (MAC clock ready bit)");
        if (result != nullptr)
            result->failed_at = IwlUploadStage::PrepareCard;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    }
    if (!SwReset(n, result))
    {
        KLOG_ERROR_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_upload", "SwReset stop-master timed out");
        if (result != nullptr)
            result->failed_at = IwlUploadStage::SwReset;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    }
    if (!NicInit(n))
    {
        KLOG_ERROR_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_upload",
                     "NicInit MAC-access enable timed out");
        if (result != nullptr)
            result->failed_at = IwlUploadStage::NicInit;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    }

    ::duetos::core::Result<void> sec_res{};
    if (parsed.sec_rt_count > 0)
    {
        sec_res = LoadSection(n, parsed.sec_rt_first, 0, result);
    }
    else
    {
        const IwlFwSection legacy_sections[4] = {parsed.inst, parsed.data, parsed.init, parsed.init_data};
        for (u32 i = 0u; i < 4u; ++i)
        {
            sec_res = LoadSection(n, legacy_sections[i], i, result);
            if (!sec_res.has_value())
                break;
        }
    }
    if (!sec_res.has_value())
    {
        if (result != nullptr)
            result->failed_at = IwlUploadStage::SectionLoad;
        return ::duetos::core::Err{sec_res.error()};
    }

    u32 polls = 0;
    const bool alive =
        PollMaskWithTimeout(n, kCsrInt, kCsrIntBitAlive, kCsrIntBitAlive, kIwlUploadDefaultTimeoutTicks, &polls);
    if (result != nullptr)
    {
        result->alive_wait_polls = polls;
        result->last_csr_int = Mmio32Read(n, kCsrInt);
        result->last_gp_cntrl = Mmio32Read(n, kCsrGpCntrlReg);
    }
    if (!alive)
    {
        if (result != nullptr)
        {
            result->failed_at = IwlUploadStage::AliveWait;
            result->ok = false;
        }
        KLOG_ERROR_AV(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_upload",
                      "ALIVE notification timeout — firmware did not start; polls", static_cast<u64>(polls));
        diag::RecordErr(diag::Layer::FwUpload, "alive-tmo", static_cast<u32>(::duetos::core::ErrorCode::Timeout), polls,
                        0, 0);
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    }
    Mmio32Write(n, kCsrInt, kCsrIntBitAlive);
    if (result != nullptr)
    {
        result->ok = true;
        result->failed_at = IwlUploadStage::Complete;
    }
    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_upload", "firmware ALIVE — upload complete");
    diag::RecordOk(diag::Layer::FwUpload, "alive-ok", polls, 0, n.chip_id);
    return ::duetos::core::Result<void>{};
}

void IwlUploadSelfTest()
{
    KLOG_TRACE_SCOPE("drivers/net/iwlwifi_upload", "IwlUploadSelfTest");
    NicInfo n{};
    n.mmio_virt = nullptr;
    IwlFirmwareParsed parsed{};
    IwlUploadResult r{};
    auto ur = IwlUploadDrive(n, parsed, &r);
    KASSERT(!ur.has_value(), "drivers/net/iwlwifi_upload", "drive without MMIO must fail");
    KASSERT(IwlUploadStageName(IwlUploadStage::Idle)[0] == 'i', "drivers/net/iwlwifi_upload",
            "stage name table broken");

    // Verify software-side firmware DMA TFD staging + CRC-32 without touching MMIO.
    u8 fw_src[64] = {};
    u8 fw_dst[64] = {};
    for (u32 i = 0; i < sizeof(fw_src); ++i)
        fw_src[i] = static_cast<u8>((i * 7u + 3u) & 0xFFu);
    IwlFwSection sec{fw_src, static_cast<u32>(sizeof(fw_src))};
    IwlFwDmaPlan plan{};
    auto sr = IwlUploadStageDmaChunks(sec, 0x00100000ULL, fw_dst, sizeof(fw_dst), &plan);
    KASSERT(sr.has_value() && plan.valid, "drivers/net/iwlwifi_upload", "DMA chunk staging failed");
    KASSERT(plan.tfd_count == 1u && plan.total_tb_count == 1u && plan.total_bytes == sizeof(fw_src),
            "drivers/net/iwlwifi_upload", "DMA chunk staging counts wrong");
    KASSERT(plan.section_crc32 == IwlUploadComputeCrc32(fw_dst, static_cast<u32>(sizeof(fw_dst))),
            "drivers/net/iwlwifi_upload", "DMA staged CRC mismatch");

    // Verify explicit FH DMA channel plan + StagedOnly & fail-closed HW-gate without touching MMIO.
    KASSERT(!IwlUploadIsLiveSiliconKickEnabled(), "drivers/net/iwlwifi_upload",
            "live silicon kick must stay fail-closed by default");
    IwlFwDmaChannelPlan staged_chan{};
    auto cp = IwlUploadBuildChannelPlan(plan, kIwlFwDmaServiceChannel, 0u, IwlFwDmaLoadMode::StagedOnly, &staged_chan);
    KASSERT(cp.has_value() && staged_chan.valid && staged_chan.write_seq_count == kIwlFwDmaPlanRegOpCount,
            "drivers/net/iwlwifi_upload", "channel plan build failed");
    IwlUploadDmaOps noop_ops{};
    IwlUploadSectionExecResult exec_res{};
    auto es = IwlUploadExecuteSectionStaged(staged_chan, noop_ops, 4u, &exec_res);
    KASSERT(es.has_value() && !exec_res.dma_kicked && exec_res.reg_writes_issued == 0u, "drivers/net/iwlwifi_upload",
            "StagedOnly execution must not touch MMIO");

    IwlFwDmaChannelPlan gated_chan{};
    auto gp =
        IwlUploadBuildChannelPlan(plan, kIwlFwDmaServiceChannel, 0u, IwlFwDmaLoadMode::LiveSiliconGated, &gated_chan);
    KASSERT(gp.has_value() && gated_chan.valid, "drivers/net/iwlwifi_upload", "gated channel plan build failed");
    auto gs = IwlUploadExecuteSectionStaged(gated_chan, noop_ops, 4u, &exec_res);
    KASSERT(!gs.has_value() && gs.error() == ::duetos::core::ErrorCode::Unsupported && !exec_res.dma_kicked &&
                exec_res.reg_writes_issued == 0u,
            "drivers/net/iwlwifi_upload", "unverified LiveSiliconGated must fail closed with zero MMIO");
}

} // namespace duetos::drivers::net
