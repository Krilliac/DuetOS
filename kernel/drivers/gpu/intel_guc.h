#pragma once

#include "drivers/gpu/intel_forcewake.h"
#include "util/types.h"

/*
 * DuetOS — Intel Gen12+ / Xe / Xe2 GuC submission contracts.
 *
 * Pure, freestanding wire-format encoders/decoders and layout validators for
 * the Intel Graphics microController (GuC) Host-to-GuC (H2G) and GuC-to-Host
 * (G2H) Command Transport Buffers (CTB), Additional Data Structures (ADS),
 * Logical Ring Context (LRC) descriptors, and core H2G submission actions
 * across Gen12/Xe-LP, DG2/Alchemist, Meteor/Arrow Lake, and Xe2 Lunar Lake /
 * Battlemage.
 *
 * No MMIO is performed by this module; live GuC upload/enable remains gated
 * behind `IntelSafeModeEnabled()` and verified silicon bring-up.
 */

namespace duetos::drivers::gpu::intel
{

// ---- GuC CTB wire format constants --------------------------------

inline constexpr u32 kGucCtbFormatHxg = 0u;
inline constexpr u32 kGucCtbHeaderDwords = 2u; // transport word + HXG word
inline constexpr u32 kGucCtbMinRingDwords = 16u;
inline constexpr u32 kGucCtbMaxRingDwords = 65536u;
inline constexpr u32 kGucCtbMaxPayloadDwords = 62u;
inline constexpr u32 kGucCtbMaxMsgDwords = kGucCtbHeaderDwords + kGucCtbMaxPayloadDwords;
inline constexpr u32 kGucMaxPendingFences = 32u;
inline constexpr u32 kGucMaxContextId = 65535u;
inline constexpr u32 kGucPageBytes = 4096u;
inline constexpr u32 kGucDefaultH2gRingDwords = 1024u; // 4 KiB H2G CTB ring
inline constexpr u32 kGucDefaultG2hRingDwords = 1024u; // 4 KiB G2H CTB ring
inline constexpr u32 kGucDefaultLrcRingBytes = 16384u; // 16 KiB per-context ring
inline constexpr u64 kGucDefaultLrcaBaseGgtt = 0x00100000ull;
inline constexpr u64 kGucDefaultRingBaseGgtt = 0x08000000ull;
inline constexpr u32 kGucLrcSlotStrideBytes = 16u * kGucPageBytes;

// CTB descriptor status bits (shared between Host and GuC).
inline constexpr u32 kGucCtbStatusOk = 0u;
inline constexpr u32 kGucCtbStatusOverflow = 1u << 0u;
inline constexpr u32 kGucCtbStatusUnderflow = 1u << 1u;
inline constexpr u32 kGucCtbStatusCorrupt = 1u << 2u;
inline constexpr u32 kGucCtbStatusUnused = 1u << 3u;

// GuC CTB transport word (DW0):
//   [31:28] format (0 = HXG)
//   [27:16] len    (dwords following DW0, i.e., 1 + payload_dwords)
//   [15:0]  fence  (16-bit request/response correlation token)
inline constexpr u32 kGucCtbFormatShift = 28u;
inline constexpr u32 kGucCtbLenShift = 16u;
inline constexpr u32 kGucCtbLenMask = 0x0FFFu;
inline constexpr u32 kGucCtbFenceMask = 0xFFFFu;

// GuC HXG header word (DW1):
//   [31]    origin (0 = Host/H2G, 1 = GuC/G2H)
//   [30:28] type   (GucHxgType)
//   [27:16] data0  (sub-data / error code / response status)
//   [15:0]  action (H2G/G2H action ID or failure hint)
inline constexpr u32 kGucHxgOriginShift = 31u;
inline constexpr u32 kGucHxgTypeShift = 28u;
inline constexpr u32 kGucHxgData0Shift = 16u;
inline constexpr u32 kGucHxgData0Mask = 0x0FFFu;
inline constexpr u32 kGucHxgActionMask = 0xFFFFu;

// Canonical GuC H2G action opcodes (GuC ABI v70+).
inline constexpr u16 kGucActionSchedContextModeSet = 0x1000u;
inline constexpr u16 kGucActionContextSubmit = 0x1002u;
inline constexpr u16 kGucActionRegisterContext = 0x4502u;
inline constexpr u16 kGucActionRegisterCtb = 0x4505u;
inline constexpr u16 kGucActionDeregisterCtb = 0x4506u;

enum class GucCtbDirection : u8
{
    H2G = 0u, // Host -> GuC (origin = 0)
    G2H = 1u, // GuC -> Host (origin = 1)
};

enum class GucHxgType : u8
{
    Request = 0u,
    FastRequest = 1u,
    Event = 2u,
    NoResponseRetry = 5u,
    ResponseFailure = 6u,
    ResponseSuccess = 7u,
};

enum class GucCtbStatus : u8
{
    Ok = 0u,
    InvalidArgument,
    RingFull,
    RingEmpty,
    CorruptDescriptor,
    CorruptHeader,
    BufferTooSmall,
    DirectionMismatch,
    FenceMismatch,
    FenceTableFull,
    UnsupportedGen,
};

// Shared 64-byte cacheline-aligned CTB ring descriptor (`guc_ct_buffer_desc`).
struct alignas(64) GucCtbDesc
{
    u32 head;
    u32 tail;
    u32 status;
    u32 reserved[13];
};
static_assert(sizeof(GucCtbDesc) == 64u, "GucCtbDesc must be one 64-byte cacheline");

// Decoded CTB message header (transport + HXG).
struct GucCtbHeader
{
    u8 format = 0u;
    GucCtbDirection origin = GucCtbDirection::H2G;
    GucHxgType type = GucHxgType::Request;
    u16 fence = 0u;
    u16 action = 0u;
    u16 data0 = 0u;
    u16 payload_dwords = 0u;
};

struct GucCtbChannel
{
    GucCtbDesc* desc = nullptr;
    u32* ring = nullptr;
    u32 size_dwords = 0u;
    GucCtbDirection direction = GucCtbDirection::H2G;
};

struct GucPendingFence
{
    bool in_use = false;
    u16 fence = 0u;
    u16 action = 0u;
    u32 context_id = 0u;
};

struct GucFenceTable
{
    u16 next_fence = 1u;
    u32 active_count = 0u;
    GucPendingFence entries[kGucMaxPendingFences]{};
};

// Pure transport/HXG word codecs.
constexpr u32 GucEncodeTransportWord(const GucCtbHeader& hdr)
{
    const u32 len = 1u + static_cast<u32>(hdr.payload_dwords);
    return ((static_cast<u32>(hdr.format) & 0xFu) << kGucCtbFormatShift) | ((len & kGucCtbLenMask) << kGucCtbLenShift) |
           (static_cast<u32>(hdr.fence) & kGucCtbFenceMask);
}

constexpr u32 GucEncodeHxgWord(const GucCtbHeader& hdr)
{
    const u32 origin = (hdr.origin == GucCtbDirection::G2H) ? 1u : 0u;
    return (origin << kGucHxgOriginShift) | ((static_cast<u32>(hdr.type) & 0x7u) << kGucHxgTypeShift) |
           ((static_cast<u32>(hdr.data0) & kGucHxgData0Mask) << kGucHxgData0Shift) |
           (static_cast<u32>(hdr.action) & kGucHxgActionMask);
}

constexpr bool GucDecodeHeaderWords(u32 transport_dw, u32 hxg_dw, GucCtbHeader* out)
{
    if (out == nullptr)
        return false;
    const u8 format = static_cast<u8>((transport_dw >> kGucCtbFormatShift) & 0xFu);
    const u32 len = (transport_dw >> kGucCtbLenShift) & kGucCtbLenMask;
    if (format != kGucCtbFormatHxg || len == 0u)
        return false;
    const u32 payload_dwords = len - 1u;
    if (payload_dwords > kGucCtbMaxPayloadDwords)
        return false;
    const u8 type_raw = static_cast<u8>((hxg_dw >> kGucHxgTypeShift) & 0x7u);
    if (type_raw == 3u || type_raw == 4u)
        return false;

    out->format = format;
    out->origin = (((hxg_dw >> kGucHxgOriginShift) & 1u) != 0u) ? GucCtbDirection::G2H : GucCtbDirection::H2G;
    out->type = static_cast<GucHxgType>(type_raw);
    out->fence = static_cast<u16>(transport_dw & kGucCtbFenceMask);
    out->action = static_cast<u16>(hxg_dw & kGucHxgActionMask);
    out->data0 = static_cast<u16>((hxg_dw >> kGucHxgData0Shift) & kGucHxgData0Mask);
    out->payload_dwords = static_cast<u16>(payload_dwords);
    return true;
}

// CTB lifecycle, ring math, enqueue, dequeue, and fence correlation.
GucCtbStatus GucCtbInit(GucCtbChannel* ch, GucCtbDesc* desc, u32* ring, u32 size_dwords, GucCtbDirection dir);
bool GucCtbDescValid(const GucCtbDesc& desc, u32 size_dwords);
u32 GucCtbUsedDwords(const GucCtbDesc& desc, u32 size_dwords);
u32 GucCtbFreeDwords(const GucCtbDesc& desc, u32 size_dwords);

GucCtbStatus GucCtbEnqueue(GucCtbChannel& ch, const GucCtbHeader& hdr, const u32* payload, u32 payload_dwords);
GucCtbStatus GucCtbDequeue(GucCtbChannel& ch, GucCtbHeader* out_hdr, u32* out_payload, u32 payload_cap,
                           u32* out_payload_dwords);

void GucFenceTableReset(GucFenceTable* table);
GucCtbStatus GucFenceAlloc(GucFenceTable* table, u16 action, u32 context_id, u16* out_fence);
GucCtbStatus GucFenceComplete(GucFenceTable* table, const GucCtbHeader& g2h_reply, u16* out_action,
                              u32* out_context_id);

// ---- GuC ADS & LRC Layout Validator (Gen12 / DG2 / MTL / Xe2) -----

enum class GucEngineClass : u8
{
    Render = 0u,       // RCS
    VideoDecode = 1u,  // VCS
    VideoEnhance = 2u, // VECS
    Blitter = 3u,      // BCS
    Compute = 4u,      // CCS (DG2 / MTL / ARL / LNL / Xe2 BMG)
};

struct GucArchProfile
{
    IntelGpuGen gen;
    bool guc_submission_supported;
    bool supports_compute_class;
    bool has_media_gt;
    bool xe2_lrc_format;
    u32 abi_major;
    u32 abi_minor;
    u32 rcs_lrc_pages;
    u32 ccs_lrc_pages;
    u32 bcs_lrc_pages;
    u32 vcs_lrc_pages;
    u32 min_ads_bytes;
};

constexpr GucArchProfile GucProfileForDevice(u16 device_id)
{
    const IntelGpuGen gen = IntelClassifyGen(device_id);
    switch (gen)
    {
    case IntelGpuGen::Gen12XeLp:
        return GucArchProfile{gen, true, false, false, false, 70u, 20u, 14u, 0u, 3u, 3u, 16u * kGucPageBytes};
    case IntelGpuGen::XeHpgAlchemist:
        return GucArchProfile{gen, true, true, false, false, 70u, 20u, 14u, 14u, 3u, 3u, 20u * kGucPageBytes};
    case IntelGpuGen::XeLpgMeteorLake:
        return GucArchProfile{gen, true, true, true, false, 70u, 29u, 14u, 14u, 3u, 3u, 24u * kGucPageBytes};
    case IntelGpuGen::Xe2Battlemage:
        return GucArchProfile{gen, true, true, true, true, 70u, 36u, 16u, 16u, 4u, 4u, 32u * kGucPageBytes};
    case IntelGpuGen::Gen9:
    case IntelGpuGen::Gen11:
    case IntelGpuGen::Unknown:
        break;
    }
    return GucArchProfile{gen, false, false, false, false, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
}

constexpr u32 GucLrcRequiredBytes(u16 device_id, GucEngineClass engine_class)
{
    const GucArchProfile p = GucProfileForDevice(device_id);
    if (!p.guc_submission_supported)
        return 0u;
    switch (engine_class)
    {
    case GucEngineClass::Render:
        return p.rcs_lrc_pages * kGucPageBytes;
    case GucEngineClass::Compute:
        return p.supports_compute_class ? (p.ccs_lrc_pages * kGucPageBytes) : 0u;
    case GucEngineClass::Blitter:
        return p.bcs_lrc_pages * kGucPageBytes;
    case GucEngineClass::VideoDecode:
    case GucEngineClass::VideoEnhance:
        return p.vcs_lrc_pages * kGucPageBytes;
    }
    return 0u;
}

struct GucAdsRegion
{
    u32 offset;
    u32 size;
};

struct GucAdsLayout
{
    u32 total_bytes;
    GucAdsRegion scheduler_policies;
    GucAdsRegion gt_system_info;
    GucAdsRegion reg_state_list;
    GucAdsRegion golden_lrc;
    GucAdsRegion capture_list;
    GucAdsRegion private_data;
};

bool GucAdsBuildLayout(u16 device_id, GucAdsLayout* out);
bool GucAdsValidateLayout(u16 device_id, const GucAdsLayout& ads);

struct GucLrcDescriptor
{
    u64 lrca_ggtt = 0u;
    u64 ring_buffer_ggtt = 0u;
    u32 lrc_size_bytes = 0u;
    u32 ring_size_bytes = 0u;
    u32 context_id = 0u;
    GucEngineClass engine_class = GucEngineClass::Render;
    u8 engine_instance = 0u;
    bool privileged = true;
};

// Hardware LRC descriptor bitfields (Gen12–Xe2).
inline constexpr u64 kGucLrcDescValid = 1ull << 0u;
inline constexpr u64 kGucLrcDescAddr64Bit = 3ull << 3u;
inline constexpr u64 kGucLrcDescPrivileged = 1ull << 8u;
inline constexpr u64 kGucLrcDescXe2Format = 1ull << 11u;
inline constexpr u64 kGucLrcDescAddrMask = 0x00000000FFFFF000ull;

bool GucLrcValidate(u16 device_id, const GucLrcDescriptor& desc);
u64 GucEncodeLrcDesc64(u16 device_id, const GucLrcDescriptor& desc);
bool GucBuildLrcTemplate(u16 device_id, u32 context_id, GucEngineClass engine_class, u8 engine_instance,
                         bool privileged, GucLrcDescriptor* out_lrc, u64* out_desc64);

// ---- GuC H2G Action Encoders & Decoders ---------------------------

struct GucRegisterCtbArgs
{
    u64 desc_ggtt = 0u;
    u64 buff_ggtt = 0u;
    u32 size_bytes = 0u;
    GucCtbDirection direction = GucCtbDirection::H2G;
};

struct GucRegisterContextArgs
{
    GucLrcDescriptor lrc{};
    u64 hwsp_ggtt = 0u;
    u64 wq_desc_ggtt = 0u;
    u64 wq_base_ggtt = 0u;
    u32 wq_size_bytes = 0u;
    u32 flags = 0u;
};

struct GucSchedContextModeArgs
{
    u32 context_id = 0u;
    bool enable = true;
    bool immediate = false;
};

struct GucContextSubmitArgs
{
    u32 context_id = 0u;
    u32 ring_tail_bytes = 0u;
    u32 fence_seq = 0u;
};

inline constexpr u32 kGucRegisterCtbPayloadDwords = 4u;
inline constexpr u32 kGucRegisterContextPayloadDwords = 8u;
inline constexpr u32 kGucSchedContextModePayloadDwords = 2u;
inline constexpr u32 kGucContextSubmitPayloadDwords = 3u;

GucCtbStatus GucBuildRegisterCtb(const GucRegisterCtbArgs& args, u16 fence, GucCtbHeader* out_hdr,
                                 u32 out_payload[kGucRegisterCtbPayloadDwords]);
GucCtbStatus GucBuildRegisterContext(u16 device_id, const GucRegisterContextArgs& args, u16 fence,
                                     GucCtbHeader* out_hdr, u32 out_payload[kGucRegisterContextPayloadDwords]);
GucCtbStatus GucBuildSchedContextModeSet(const GucSchedContextModeArgs& args, u16 fence, GucCtbHeader* out_hdr,
                                         u32 out_payload[kGucSchedContextModePayloadDwords]);
GucCtbStatus GucBuildContextSubmit(const GucContextSubmitArgs& args, u16 fence, GucCtbHeader* out_hdr,
                                   u32 out_payload[kGucContextSubmitPayloadDwords]);

GucCtbStatus GucSendRegisterCtb(GucCtbChannel& h2g, GucFenceTable& fences, const GucRegisterCtbArgs& args,
                                u16* out_fence);
GucCtbStatus GucSendRegisterContext(u16 device_id, GucCtbChannel& h2g, GucFenceTable& fences,
                                    const GucRegisterContextArgs& args, u16* out_fence);
GucCtbStatus GucSendSchedContextModeSet(GucCtbChannel& h2g, GucFenceTable& fences, const GucSchedContextModeArgs& args,
                                        u16* out_fence);
GucCtbStatus GucSendContextSubmit(GucCtbChannel& h2g, GucFenceTable& fences, const GucContextSubmitArgs& args,
                                  u16* out_fence);

// Pure boot self-test (emits `[gpu/intel/guc] selftest PASS (...)` in kernel).
void IntelGucSelfTest();

} // namespace duetos::drivers::gpu::intel
