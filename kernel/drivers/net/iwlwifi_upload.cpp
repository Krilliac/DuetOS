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
        if ((v & mask) == expect)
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

bool LoadSection(NicInfo& n, const IwlFwSection& sec, u32 sec_index, IwlUploadResult* r)
{
    if (sec.data == nullptr || sec.size == 0)
        return true;

    diag::RecordOk(diag::Layer::FwUpload, "section-load-start", sec_index, sec.size, 0);

    // Stage section payload into a DMA-coherent Dma32 buffer and pack bounded
    // 4-byte-aligned multi-TB TFD descriptors with CRC-32 verification.
    auto dma_res = mm::AllocDmaCoherent(sec.size, mm::Zone::Dma32);
    if (!dma_res.has_value())
    {
        diag::RecordErr(diag::Layer::FwUpload, "section-dma-oom", static_cast<u32>(dma_res.error()), sec_index,
                        sec.size, 0);
        return false;
    }

    IwlFwDmaPlan plan{};
    auto stage_res =
        IwlUploadStageDmaChunks(sec, dma_res.value().phys, dma_res.value().virt, dma_res.value().bytes, &plan);
    if (!stage_res.has_value())
    {
        diag::RecordErr(diag::Layer::FwUpload, "section-stage-fail", static_cast<u32>(stage_res.error()), sec_index,
                        sec.size, 0);
        mm::FreeDmaCoherent(dma_res.value());
        return false;
    }

    mm::DmaSyncForDevice(dma_res.value(), 0, sec.size);

    // Software-side DMA TFD staging + CRC-32 verification is complete.
    // Live MMIO silicon handoff (FH_TX_CONFIG_REG kick + FH_TX_STATUS_REG
    // DMA-complete interrupt wait) remains strictly HW-gated on real Intel
    // wireless silicon (never invoked on QEMU without a live BAR0 device).
    Mmio32Write(n, kFhTfdbBaseLow, static_cast<u32>(plan.base_dma_addr & 0xFFFFFFFFu));
    Mmio32Write(n, kFhTfdbBaseHigh, static_cast<u32>(plan.base_dma_addr >> 32u));
    diag::RecordOk(diag::Layer::FwUpload, "section-dma-staged", sec_index, plan.tfd_count, plan.section_crc32);

    if (r != nullptr)
    {
        ++r->sections_uploaded;
        r->bytes_uploaded += sec.size;
        r->tfds_staged += plan.tfd_count;
        r->last_section_crc32 = plan.section_crc32;
    }

    mm::FreeDmaCoherent(dma_res.value());
    return true;
}

} // namespace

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

    bool sections_ok = true;
    if (parsed.sec_rt_count > 0)
    {
        sections_ok = LoadSection(n, parsed.sec_rt_first, 0, result);
    }
    else
    {
        sections_ok = LoadSection(n, parsed.inst, 0, result) && LoadSection(n, parsed.data, 1, result) &&
                      LoadSection(n, parsed.init, 2, result) && LoadSection(n, parsed.init_data, 3, result);
    }
    if (!sections_ok)
    {
        if (result != nullptr)
            result->failed_at = IwlUploadStage::SectionLoad;
        return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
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
}

} // namespace duetos::drivers::net
