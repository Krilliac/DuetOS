#include "drivers/net/ath9k_htc_upload.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/usb/xhci.h"
#include "log/klog.h"
#include "net/wireless/wifi_diag.h"

namespace duetos::drivers::net
{

namespace
{

namespace diag = duetos::net::wireless::diag;

u32 WvalueForAddress(u32 addr)
{
    // Linux hif_usb encodes the byte address into wValue by
    // shifting right 8: the bootrom recovers `addr & ~0xFF` by
    // shifting wValue back left 8. The low 8 bits of `addr` are
    // therefore always zero on the wire. Our chunk sizes are 4 KiB
    // and load addresses are page-aligned, so this is exact for
    // every plan we generate.
    return (addr >> 8) & 0xFFFFu;
}

} // namespace

const char* AthHtcUploadStageName(AthHtcUploadStage s)
{
    switch (s)
    {
    case AthHtcUploadStage::Idle:
        return "idle";
    case AthHtcUploadStage::PlanReady:
        return "plan-ready";
    case AthHtcUploadStage::StreamingChunks:
        return "streaming-chunks";
    case AthHtcUploadStage::SendingComplete:
        return "sending-complete";
    case AthHtcUploadStage::Complete:
        return "complete";
    case AthHtcUploadStage::Failed:
        return "failed";
    }
    return "?";
}

::duetos::core::Result<void> AthHtcBuildUploadPlan(const AthHtcFirmwareParsed& parsed, AthHtcUploadPlan* plan)
{
    if (plan == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *plan = {};
    if (!parsed.valid || parsed.declared_size == 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    if (parsed.chunk_count == 0 || parsed.chunk_count > kAthHtcMaxPlanChunks)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    if (parsed.load_address == 0 || parsed.entry_address == 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    plan->target = parsed.target;
    plan->load_address = parsed.load_address;
    plan->entry_address = parsed.entry_address;
    plan->chunk_count = parsed.chunk_count;
    // Chunks go to the download base; completion names the per-target
    // text address (Linux hif_usb.c: firm_offset >> 8), not the base.
    plan->finalize_wvalue = WvalueForAddress(parsed.entry_address);

    u32 remaining = parsed.declared_size;
    u32 offset = 0;
    for (u32 i = 0; i < parsed.chunk_count; ++i)
    {
        const u32 len = (remaining > kAthHtcDownloadChunkBytes) ? kAthHtcDownloadChunkBytes : remaining;
        plan->chunks[i].offset = offset;
        plan->chunks[i].length = len;
        plan->chunks[i].wvalue = WvalueForAddress(parsed.load_address + offset);
        offset += len;
        remaining -= len;
    }
    if (remaining != 0 || offset != parsed.declared_size)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> AthHtcUploadDrive(u8 slot_id, const u8* blob, u32 blob_size, const AthHtcUploadPlan& plan,
                                               AthHtcUploadResult* result)
{
    KLOG_TRACE_SCOPE("drivers/net/ath9k_htc", "UploadDrive");
    AthHtcUploadResult tmp{};
    AthHtcUploadResult& r = (result != nullptr) ? *result : tmp;
    r = {};
    r.failed_at = AthHtcUploadStage::Idle;
    r.chunks_planned = plan.chunk_count;
    diag::RecordOk(diag::Layer::FwUpload, "ath-plan-ready", slot_id, plan.chunk_count, plan.load_address, "ath9k_htc");

    if (slot_id == 0 || blob == nullptr || blob_size == 0)
    {
        r.failed_at = AthHtcUploadStage::PlanReady;
        diag::RecordErr(diag::Layer::FwUpload, "ath-bad-args",
                        static_cast<u32>(::duetos::core::ErrorCode::InvalidArgument), slot_id, 0, 0);
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    if (plan.chunk_count == 0 || plan.chunk_count > kAthHtcMaxPlanChunks)
    {
        r.failed_at = AthHtcUploadStage::PlanReady;
        diag::RecordErr(diag::Layer::FwUpload, "ath-bad-plan", static_cast<u32>(::duetos::core::ErrorCode::Corrupt),
                        plan.chunk_count, 0, 0);
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    r.failed_at = AthHtcUploadStage::StreamingChunks;
    for (u32 i = 0; i < plan.chunk_count; ++i)
    {
        const AthHtcChunkPlan& c = plan.chunks[i];
        if (c.offset + c.length > blob_size)
        {
            diag::RecordErr(diag::Layer::FwUpload, "ath-oob-chunk",
                            static_cast<u32>(::duetos::core::ErrorCode::Corrupt), i, c.offset, c.length);
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        const bool ok = drivers::usb::xhci::XhciControlOut(slot_id, kAthHtcVendorOutDevice, kAthHtcReqFirmwareDownload,
                                                           static_cast<u16>(c.wvalue), /*wIndex=*/0, blob + c.offset,
                                                           static_cast<u16>(c.length));
        r.last_chunk_bytes = c.length;
        r.last_wvalue = c.wvalue;
        if (!ok)
        {
            diag::RecordErr(diag::Layer::FwUpload, "ath-chunk-fail",
                            static_cast<u32>(::duetos::core::ErrorCode::IoError), i, c.wvalue, c.length);
            return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
        }
        ++r.chunks_sent;
        r.bytes_sent += c.length;
    }

    r.failed_at = AthHtcUploadStage::SendingComplete;
    const bool fin_ok =
        drivers::usb::xhci::XhciControlOut(slot_id, kAthHtcVendorOutDevice, kAthHtcReqFirmwareDownloadComplete,
                                           static_cast<u16>(plan.finalize_wvalue), /*wIndex=*/0,
                                           /*buf=*/nullptr, /*len=*/0);
    if (!fin_ok)
    {
        diag::RecordErr(diag::Layer::FwUpload, "ath-finalize-fail",
                        static_cast<u32>(::duetos::core::ErrorCode::IoError), slot_id, plan.finalize_wvalue, 0);
        return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
    }
    r.failed_at = AthHtcUploadStage::Complete;
    r.ok = true;
    diag::RecordOk(diag::Layer::FwUpload, "ath-upload-ok", slot_id, r.chunks_sent, r.bytes_sent, "ath9k_htc");
    return ::duetos::core::Result<void>{};
}

void AthHtcUploadSelfTest()
{
    // Build a plan for a synthetic 51 KiB AR9271 blob and verify
    // every chunk's offset, length, and wValue. Plan construction
    // is pure-function — we don't need an xHCI device to test it.
    // One 72 KiB scratch serves both plans: AR9271 uses the first
    // 51 KiB, AR7010 all of it.
    constexpr u32 kSize = 51u * 1024;
    constexpr u32 kSize7010 = 72u * 1024;
    static u8 buf[kSize7010];
    for (u32 i = 0; i < kSize7010; ++i)
        buf[i] = static_cast<u8>((i + 0x10u) & 0xFFu);

    AthHtcFirmwareParsed parsed{};
    KASSERT(AthHtcFirmwareParse(buf, kSize, AthHtcTarget::Ar9271, &parsed).has_value(), "drivers/net/ath9k_htc_upload",
            "synthetic AR9271 parse should succeed");

    AthHtcUploadPlan plan{};
    auto br = AthHtcBuildUploadPlan(parsed, &plan);
    KASSERT(br.has_value(), "drivers/net/ath9k_htc_upload", "plan build should succeed");
    KASSERT(plan.target == AthHtcTarget::Ar9271, "drivers/net/ath9k_htc_upload", "plan target wrong");
    KASSERT(plan.load_address == kAthHtcDownloadBase, "drivers/net/ath9k_htc_upload", "plan download base wrong");
    KASSERT(plan.entry_address == kAthHtcEntryAddrAr9271, "drivers/net/ath9k_htc_upload", "plan entry addr wrong");
    KASSERT(plan.chunk_count == 13u, "drivers/net/ath9k_htc_upload", "plan chunk_count wrong");

    u32 acc = 0;
    for (u32 i = 0; i < plan.chunk_count; ++i)
    {
        KASSERT(plan.chunks[i].offset == acc, "drivers/net/ath9k_htc_upload", "plan offset wrong");
        const u32 expect = (i == plan.chunk_count - 1) ? (kSize - acc) : kAthHtcDownloadChunkBytes;
        KASSERT(plan.chunks[i].length == expect, "drivers/net/ath9k_htc_upload", "plan length wrong");
        const u32 expect_wval = ((kAthHtcDownloadBase + acc) >> 8) & 0xFFFFu;
        KASSERT(plan.chunks[i].wvalue == expect_wval, "drivers/net/ath9k_htc_upload", "plan wvalue wrong");
        acc += plan.chunks[i].length;
    }
    KASSERT(acc == kSize, "drivers/net/ath9k_htc_upload", "plan total bytes mismatch");
    // Chunks start at the download base (0x501000 >> 8); completion names
    // AR9271_FIRMWARE_TEXT >> 8, not the base (Linux hif_usb.c).
    KASSERT(plan.chunks[0].wvalue == 0x5010u, "drivers/net/ath9k_htc_upload", "AR9271 first chunk wvalue wrong");
    KASSERT(plan.finalize_wvalue == 0x9030u, "drivers/net/ath9k_htc_upload", "AR9271 finalize wvalue wrong");

    // AR7010: a 72 KiB image (inside both size bands) downloads to the
    // SAME base as AR9271 and finalizes at AR7010_FIRMWARE_TEXT >> 8.
    {
        AthHtcFirmwareParsed p7010{};
        KASSERT(AthHtcFirmwareParse(buf, kSize7010, AthHtcTarget::Ar7010, &p7010).has_value(),
                "drivers/net/ath9k_htc_upload", "synthetic AR7010 parse should succeed");
        // Static: a plan is ~1.5 KiB; keep the boot-thread stack small.
        static AthHtcUploadPlan plan7010;
        KASSERT(AthHtcBuildUploadPlan(p7010, &plan7010).has_value(), "drivers/net/ath9k_htc_upload",
                "AR7010 plan build should succeed");
        KASSERT(plan7010.target == AthHtcTarget::Ar7010, "drivers/net/ath9k_htc_upload", "AR7010 plan target wrong");
        KASSERT(plan7010.chunk_count == 18u, "drivers/net/ath9k_htc_upload", "AR7010 plan chunk_count wrong");
        KASSERT(plan7010.chunks[0].wvalue == 0x5010u, "drivers/net/ath9k_htc_upload",
                "AR7010 first chunk wvalue must be the shared download base");
        KASSERT(plan7010.chunks[17].wvalue == 0x5120u, "drivers/net/ath9k_htc_upload",
                "AR7010 last chunk wvalue wrong");
        KASSERT(plan7010.finalize_wvalue == 0x9060u, "drivers/net/ath9k_htc_upload", "AR7010 finalize wvalue wrong");
    }

    // Drive() with slot_id=0 must reject without touching xHCI.
    AthHtcUploadResult result{};
    auto bad = AthHtcUploadDrive(/*slot_id=*/0, buf, kSize, plan, &result);
    KASSERT(!bad.has_value() && bad.error() == ::duetos::core::ErrorCode::InvalidArgument,
            "drivers/net/ath9k_htc_upload", "drive with slot=0 should reject");
    KASSERT(result.failed_at == AthHtcUploadStage::PlanReady, "drivers/net/ath9k_htc_upload",
            "drive should stop at PlanReady on bad args");

    // Invalid parsed (valid=false) plan build must reject.
    {
        AthHtcFirmwareParsed not_valid{};
        AthHtcUploadPlan p{};
        auto b = AthHtcBuildUploadPlan(not_valid, &p);
        KASSERT(!b.has_value() && b.error() == ::duetos::core::ErrorCode::Corrupt, "drivers/net/ath9k_htc_upload",
                "invalid parsed should fail to plan");
    }

    // A parsed record without an entry address cannot be finalized.
    {
        AthHtcFirmwareParsed no_entry = parsed;
        no_entry.entry_address = 0;
        AthHtcUploadPlan p{};
        auto b = AthHtcBuildUploadPlan(no_entry, &p);
        KASSERT(!b.has_value() && b.error() == ::duetos::core::ErrorCode::Corrupt, "drivers/net/ath9k_htc_upload",
                "zero entry address should fail to plan");
    }

    arch::SerialWrite("[ath9k-htc-upload] selftest pass\n");
}

} // namespace duetos::drivers::net
