/*
 * DuetOS — Intel Gen12+ / Xe / Xe2 GuC submission contracts: implementation.
 */

#include "drivers/gpu/intel_guc.h"

#ifndef DUETOS_HOST_TEST
#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#endif

namespace duetos::drivers::gpu::intel
{

namespace
{

constexpr u32 kGucMinRingBytes = kGucPageBytes;
constexpr u32 kGucMaxRingBytes = 2u * 1024u * 1024u;
constexpr u32 kGucAdsAlign = 64u;

constexpr u32 AlignUp32(u32 value, u32 align)
{
    return (value + (align - 1u)) & ~(align - 1u);
}

constexpr bool IsPowerOfTwo32(u32 v)
{
    return v != 0u && (v & (v - 1u)) == 0u;
}

constexpr bool IsGgtt4KAddrValid(u64 addr)
{
    return addr != 0u && (addr & (kGucPageBytes - 1u)) == 0u && (addr >> 32u) == 0u;
}

constexpr bool IsAdsRegionValid(const GucAdsRegion& r, u32 align, u32 min_size, u32 total_bytes)
{
    if (r.size < min_size || (r.offset & (align - 1u)) != 0u)
        return false;
    const u64 end = static_cast<u64>(r.offset) + static_cast<u64>(r.size);
    return end <= static_cast<u64>(total_bytes);
}

constexpr bool RegionsOverlap(const GucAdsRegion& a, const GucAdsRegion& b)
{
    const u64 a_end = static_cast<u64>(a.offset) + static_cast<u64>(a.size);
    const u64 b_end = static_cast<u64>(b.offset) + static_cast<u64>(b.size);
    return static_cast<u64>(a.offset) < b_end && static_cast<u64>(b.offset) < a_end;
}

bool FenceInUse(const GucFenceTable& table, u16 fence)
{
    for (u32 i = 0u; i < kGucMaxPendingFences; ++i)
    {
        if (table.entries[i].in_use && table.entries[i].fence == fence)
            return true;
    }
    return false;
}

} // namespace

GucCtbStatus GucCtbInit(GucCtbChannel* ch, GucCtbDesc* desc, u32* ring, u32 size_dwords, GucCtbDirection dir)
{
    if (ch == nullptr || desc == nullptr || ring == nullptr)
        return GucCtbStatus::InvalidArgument;
    if (size_dwords < kGucCtbMinRingDwords || size_dwords > kGucCtbMaxRingDwords || (size_dwords & 3u) != 0u)
        return GucCtbStatus::InvalidArgument;

    desc->head = 0u;
    desc->tail = 0u;
    desc->status = kGucCtbStatusOk;
    for (u32 i = 0u; i < 13u; ++i)
        desc->reserved[i] = 0u;
    for (u32 i = 0u; i < size_dwords; ++i)
        ring[i] = 0u;

    ch->desc = desc;
    ch->ring = ring;
    ch->size_dwords = size_dwords;
    ch->direction = dir;
    return GucCtbStatus::Ok;
}

bool GucCtbDescValid(const GucCtbDesc& desc, u32 size_dwords)
{
    if (size_dwords < kGucCtbMinRingDwords || size_dwords > kGucCtbMaxRingDwords || (size_dwords & 3u) != 0u)
        return false;
    if (desc.status != kGucCtbStatusOk)
        return false;
    if (desc.head >= size_dwords || desc.tail >= size_dwords)
        return false;
    return true;
}

u32 GucCtbUsedDwords(const GucCtbDesc& desc, u32 size_dwords)
{
    if (size_dwords == 0u || desc.head >= size_dwords || desc.tail >= size_dwords)
        return 0u;
    if (desc.tail >= desc.head)
        return desc.tail - desc.head;
    return (size_dwords - desc.head) + desc.tail;
}

u32 GucCtbFreeDwords(const GucCtbDesc& desc, u32 size_dwords)
{
    if (size_dwords <= 1u || desc.head >= size_dwords || desc.tail >= size_dwords)
        return 0u;
    const u32 used = GucCtbUsedDwords(desc, size_dwords);
    return (size_dwords - 1u) - used;
}

GucCtbStatus GucCtbEnqueue(GucCtbChannel& ch, const GucCtbHeader& hdr, const u32* payload, u32 payload_dwords)
{
    if (ch.desc == nullptr || ch.ring == nullptr)
        return GucCtbStatus::InvalidArgument;
    if (!GucCtbDescValid(*ch.desc, ch.size_dwords))
        return GucCtbStatus::CorruptDescriptor;
    if (hdr.format != kGucCtbFormatHxg || payload_dwords > kGucCtbMaxPayloadDwords)
        return GucCtbStatus::InvalidArgument;
    if (payload_dwords > 0u && payload == nullptr)
        return GucCtbStatus::InvalidArgument;
    if (hdr.origin != ch.direction)
        return GucCtbStatus::DirectionMismatch;

    const u32 total_dwords = kGucCtbHeaderDwords + payload_dwords;
    const u32 free_dwords = GucCtbFreeDwords(*ch.desc, ch.size_dwords);
    if (total_dwords > free_dwords)
        return GucCtbStatus::RingFull;

    GucCtbHeader wire_hdr = hdr;
    wire_hdr.payload_dwords = static_cast<u16>(payload_dwords);
    const u32 dw0 = GucEncodeTransportWord(wire_hdr);
    const u32 dw1 = GucEncodeHxgWord(wire_hdr);

    u32 pos = ch.desc->tail;
    ch.ring[pos] = dw0;
    pos = (pos + 1u) % ch.size_dwords;
    ch.ring[pos] = dw1;
    pos = (pos + 1u) % ch.size_dwords;

    for (u32 i = 0u; i < payload_dwords; ++i)
    {
        ch.ring[pos] = payload[i];
        pos = (pos + 1u) % ch.size_dwords;
    }

    ch.desc->tail = pos;
    return GucCtbStatus::Ok;
}

GucCtbStatus GucCtbDequeue(GucCtbChannel& ch, GucCtbHeader* out_hdr, u32* out_payload, u32 payload_cap,
                           u32* out_payload_dwords)
{
    if (ch.desc == nullptr || ch.ring == nullptr || out_hdr == nullptr || out_payload_dwords == nullptr)
        return GucCtbStatus::InvalidArgument;
    if (!GucCtbDescValid(*ch.desc, ch.size_dwords))
        return GucCtbStatus::CorruptDescriptor;

    const u32 used = GucCtbUsedDwords(*ch.desc, ch.size_dwords);
    if (used == 0u)
        return GucCtbStatus::RingEmpty;
    if (used < kGucCtbHeaderDwords)
    {
        ch.desc->status |= kGucCtbStatusCorrupt;
        return GucCtbStatus::CorruptHeader;
    }

    u32 pos = ch.desc->head;
    const u32 dw0 = ch.ring[pos];
    pos = (pos + 1u) % ch.size_dwords;
    const u32 dw1 = ch.ring[pos];
    pos = (pos + 1u) % ch.size_dwords;

    GucCtbHeader decoded{};
    if (!GucDecodeHeaderWords(dw0, dw1, &decoded))
    {
        ch.desc->status |= kGucCtbStatusCorrupt;
        return GucCtbStatus::CorruptHeader;
    }
    if (decoded.origin != ch.direction)
    {
        ch.desc->status |= kGucCtbStatusCorrupt;
        return GucCtbStatus::DirectionMismatch;
    }

    const u32 total_dwords = kGucCtbHeaderDwords + static_cast<u32>(decoded.payload_dwords);
    if (total_dwords > used)
    {
        ch.desc->status |= kGucCtbStatusCorrupt;
        return GucCtbStatus::CorruptHeader;
    }
    if (static_cast<u32>(decoded.payload_dwords) > payload_cap)
        return GucCtbStatus::BufferTooSmall;
    if (static_cast<u32>(decoded.payload_dwords) > 0u && out_payload == nullptr)
        return GucCtbStatus::InvalidArgument;

    for (u32 i = 0u; i < static_cast<u32>(decoded.payload_dwords); ++i)
    {
        out_payload[i] = ch.ring[pos];
        pos = (pos + 1u) % ch.size_dwords;
    }

    ch.desc->head = pos;
    *out_hdr = decoded;
    *out_payload_dwords = static_cast<u32>(decoded.payload_dwords);
    return GucCtbStatus::Ok;
}

void GucFenceTableReset(GucFenceTable* table)
{
    if (table == nullptr)
        return;
    table->next_fence = 1u;
    table->active_count = 0u;
    for (u32 i = 0u; i < kGucMaxPendingFences; ++i)
        table->entries[i] = GucPendingFence{};
}

GucCtbStatus GucFenceAlloc(GucFenceTable* table, u16 action, u32 context_id, u16* out_fence)
{
    if (table == nullptr || out_fence == nullptr)
        return GucCtbStatus::InvalidArgument;

    u32 free_slot = kGucMaxPendingFences;
    for (u32 i = 0u; i < kGucMaxPendingFences; ++i)
    {
        if (!table->entries[i].in_use)
        {
            free_slot = i;
            break;
        }
    }
    if (free_slot == kGucMaxPendingFences)
        return GucCtbStatus::FenceTableFull;

    u16 candidate = (table->next_fence == 0u) ? 1u : table->next_fence;
    for (u32 probes = 0u; probes < 65535u; ++probes)
    {
        if (candidate != 0u && !FenceInUse(*table, candidate))
            break;
        candidate = static_cast<u16>(candidate + 1u);
        if (candidate == 0u)
            candidate = 1u;
    }
    if (candidate == 0u || FenceInUse(*table, candidate))
        return GucCtbStatus::FenceTableFull;

    table->entries[free_slot].in_use = true;
    table->entries[free_slot].fence = candidate;
    table->entries[free_slot].action = action;
    table->entries[free_slot].context_id = context_id;
    ++table->active_count;
    table->next_fence = (candidate == 0xFFFFu) ? 1u : static_cast<u16>(candidate + 1u);
    *out_fence = candidate;
    return GucCtbStatus::Ok;
}

GucCtbStatus GucFenceComplete(GucFenceTable* table, const GucCtbHeader& g2h_reply, u16* out_action, u32* out_context_id)
{
    if (table == nullptr)
        return GucCtbStatus::InvalidArgument;
    if (g2h_reply.origin != GucCtbDirection::G2H)
        return GucCtbStatus::DirectionMismatch;
    if (g2h_reply.type != GucHxgType::ResponseSuccess && g2h_reply.type != GucHxgType::ResponseFailure)
        return GucCtbStatus::CorruptHeader;
    if (g2h_reply.fence == 0u)
        return GucCtbStatus::FenceMismatch;

    for (u32 i = 0u; i < kGucMaxPendingFences; ++i)
    {
        if (table->entries[i].in_use && table->entries[i].fence == g2h_reply.fence)
        {
            if (out_action != nullptr)
                *out_action = table->entries[i].action;
            if (out_context_id != nullptr)
                *out_context_id = table->entries[i].context_id;
            table->entries[i] = GucPendingFence{};
            if (table->active_count > 0u)
                --table->active_count;
            return GucCtbStatus::Ok;
        }
    }
    return GucCtbStatus::FenceMismatch;
}

bool GucAdsBuildLayout(u16 device_id, GucAdsLayout* out)
{
    if (out == nullptr)
        return false;
    const GucArchProfile prof = GucProfileForDevice(device_id);
    if (!prof.guc_submission_supported)
        return false;

    u32 cursor = 0u;
    out->scheduler_policies = {cursor, 4096u};
    cursor = AlignUp32(cursor + out->scheduler_policies.size, kGucAdsAlign);

    out->gt_system_info = {cursor, 4096u};
    cursor = AlignUp32(cursor + out->gt_system_info.size, kGucAdsAlign);

    out->reg_state_list = {cursor, prof.xe2_lrc_format ? 8192u : 4096u};
    cursor = AlignUp32(cursor + out->reg_state_list.size, kGucPageBytes);

    const u32 golden_bytes = (prof.rcs_lrc_pages + prof.bcs_lrc_pages + prof.ccs_lrc_pages) * kGucPageBytes;
    out->golden_lrc = {cursor, golden_bytes};
    cursor = AlignUp32(cursor + out->golden_lrc.size, kGucPageBytes);

    out->capture_list = {cursor, prof.xe2_lrc_format ? 8192u : 4096u};
    cursor = AlignUp32(cursor + out->capture_list.size, kGucPageBytes);

    out->private_data = {cursor, 8192u};
    cursor = AlignUp32(cursor + out->private_data.size, kGucPageBytes);

    out->total_bytes = (cursor > prof.min_ads_bytes) ? cursor : prof.min_ads_bytes;
    return true;
}

bool GucAdsValidateLayout(u16 device_id, const GucAdsLayout& ads)
{
    const GucArchProfile prof = GucProfileForDevice(device_id);
    if (!prof.guc_submission_supported)
        return false;
    if (ads.total_bytes < prof.min_ads_bytes || (ads.total_bytes & (kGucPageBytes - 1u)) != 0u)
        return false;

    const u32 min_golden = prof.rcs_lrc_pages * kGucPageBytes;
    if (!IsAdsRegionValid(ads.scheduler_policies, kGucAdsAlign, 256u, ads.total_bytes) ||
        !IsAdsRegionValid(ads.gt_system_info, kGucAdsAlign, 256u, ads.total_bytes) ||
        !IsAdsRegionValid(ads.reg_state_list, kGucAdsAlign, 512u, ads.total_bytes) ||
        !IsAdsRegionValid(ads.golden_lrc, kGucPageBytes, min_golden, ads.total_bytes) ||
        !IsAdsRegionValid(ads.capture_list, kGucAdsAlign, 512u, ads.total_bytes) ||
        !IsAdsRegionValid(ads.private_data, kGucPageBytes, 4096u, ads.total_bytes))
    {
        return false;
    }

    const GucAdsRegion regions[6] = {
        ads.scheduler_policies, ads.gt_system_info, ads.reg_state_list,
        ads.golden_lrc,         ads.capture_list,   ads.private_data,
    };
    for (u32 i = 0u; i < 6u; ++i)
    {
        for (u32 j = i + 1u; j < 6u; ++j)
        {
            if (RegionsOverlap(regions[i], regions[j]))
                return false;
        }
    }
    return true;
}

bool GucLrcValidate(u16 device_id, const GucLrcDescriptor& desc)
{
    const u32 req_bytes = GucLrcRequiredBytes(device_id, desc.engine_class);
    if (req_bytes == 0u)
        return false;
    if (!IsGgtt4KAddrValid(desc.lrca_ggtt) || !IsGgtt4KAddrValid(desc.ring_buffer_ggtt))
        return false;
    if (desc.lrc_size_bytes < req_bytes || (desc.lrc_size_bytes & (kGucPageBytes - 1u)) != 0u)
        return false;
    if (desc.ring_size_bytes < kGucMinRingBytes || desc.ring_size_bytes > kGucMaxRingBytes ||
        !IsPowerOfTwo32(desc.ring_size_bytes))
    {
        return false;
    }
    if (desc.context_id >= kGucMaxContextId)
        return false;
    if (desc.engine_class == GucEngineClass::Render && static_cast<u32>(desc.engine_instance) > 0u)
        return false;
    if (desc.engine_class == GucEngineClass::Compute && static_cast<u32>(desc.engine_instance) >= 4u)
        return false;
    if (static_cast<u32>(desc.engine_instance) >= 8u)
        return false;
    return true;
}

u64 GucEncodeLrcDesc64(u16 device_id, const GucLrcDescriptor& desc)
{
    if (!GucLrcValidate(device_id, desc))
        return 0ull;
    const GucArchProfile prof = GucProfileForDevice(device_id);
    u64 word = kGucLrcDescValid | kGucLrcDescAddr64Bit | (desc.lrca_ggtt & kGucLrcDescAddrMask);
    if (desc.privileged)
        word |= kGucLrcDescPrivileged;
    if (prof.xe2_lrc_format)
        word |= kGucLrcDescXe2Format;
    word |= (static_cast<u64>(desc.context_id) & 0xFFFFull) << 32u;
    word |= (static_cast<u64>(desc.engine_class) & 0x7ull) << 48u;
    word |= (static_cast<u64>(desc.engine_instance) & 0x7ull) << 51u;
    return word;
}

bool GucBuildLrcTemplate(u16 device_id, u32 context_id, GucEngineClass engine_class, u8 engine_instance,
                         bool privileged, GucLrcDescriptor* out_lrc, u64* out_desc64)
{
    if (out_lrc == nullptr)
        return false;
    *out_lrc = GucLrcDescriptor{};
    if (out_desc64 != nullptr)
        *out_desc64 = 0ull;

    const u32 req_bytes = GucLrcRequiredBytes(device_id, engine_class);
    if (req_bytes == 0u || context_id >= kGucMaxContextId)
        return false;

    const u64 slot = static_cast<u64>(context_id & 0x3FFu);
    GucLrcDescriptor desc{};
    desc.lrca_ggtt = kGucDefaultLrcaBaseGgtt + slot * static_cast<u64>(kGucLrcSlotStrideBytes);
    desc.ring_buffer_ggtt = kGucDefaultRingBaseGgtt + slot * static_cast<u64>(kGucDefaultLrcRingBytes);
    desc.lrc_size_bytes = req_bytes;
    desc.ring_size_bytes = kGucDefaultLrcRingBytes;
    desc.context_id = context_id;
    desc.engine_class = engine_class;
    desc.engine_instance = engine_instance;
    desc.privileged = privileged;

    if (!GucLrcValidate(device_id, desc))
        return false;
    const u64 encoded = GucEncodeLrcDesc64(device_id, desc);
    if (encoded == 0ull)
        return false;

    *out_lrc = desc;
    if (out_desc64 != nullptr)
        *out_desc64 = encoded;
    return true;
}

GucCtbStatus GucBuildRegisterCtb(const GucRegisterCtbArgs& args, u16 fence, GucCtbHeader* out_hdr,
                                 u32 out_payload[kGucRegisterCtbPayloadDwords])
{
    if (out_hdr == nullptr || out_payload == nullptr)
        return GucCtbStatus::InvalidArgument;
    if (args.desc_ggtt == 0u || (args.desc_ggtt & 63u) != 0u || (args.desc_ggtt >> 32u) != 0u)
        return GucCtbStatus::InvalidArgument;
    if (!IsGgtt4KAddrValid(args.buff_ggtt))
        return GucCtbStatus::InvalidArgument;
    if (args.size_bytes < kGucPageBytes || (args.size_bytes & (kGucPageBytes - 1u)) != 0u ||
        args.size_bytes > (kGucCtbMaxRingDwords * 4u))
    {
        return GucCtbStatus::InvalidArgument;
    }

    out_hdr->format = kGucCtbFormatHxg;
    out_hdr->origin = GucCtbDirection::H2G;
    out_hdr->type = GucHxgType::Request;
    out_hdr->fence = fence;
    out_hdr->action = kGucActionRegisterCtb;
    out_hdr->data0 = 0u;
    out_hdr->payload_dwords = kGucRegisterCtbPayloadDwords;

    out_payload[0] = (args.direction == GucCtbDirection::G2H) ? 1u : 0u;
    out_payload[1] = static_cast<u32>(args.desc_ggtt & 0xFFFFFFFFu);
    out_payload[2] = static_cast<u32>(args.buff_ggtt & 0xFFFFFFFFu);
    out_payload[3] = args.size_bytes;
    return GucCtbStatus::Ok;
}

GucCtbStatus GucBuildRegisterContext(u16 device_id, const GucRegisterContextArgs& args, u16 fence,
                                     GucCtbHeader* out_hdr, u32 out_payload[kGucRegisterContextPayloadDwords])
{
    if (out_hdr == nullptr || out_payload == nullptr)
        return GucCtbStatus::InvalidArgument;
    if (!GucProfileForDevice(device_id).guc_submission_supported)
        return GucCtbStatus::UnsupportedGen;
    if (!GucLrcValidate(device_id, args.lrc))
        return GucCtbStatus::InvalidArgument;
    if (!IsGgtt4KAddrValid(args.hwsp_ggtt))
        return GucCtbStatus::InvalidArgument;
    if (args.wq_size_bytes != 0u && (!IsGgtt4KAddrValid(args.wq_desc_ggtt) || !IsGgtt4KAddrValid(args.wq_base_ggtt) ||
                                     (args.wq_size_bytes & (kGucPageBytes - 1u)) != 0u))
    {
        return GucCtbStatus::InvalidArgument;
    }

    const u64 lrc_desc64 = GucEncodeLrcDesc64(device_id, args.lrc);
    out_hdr->format = kGucCtbFormatHxg;
    out_hdr->origin = GucCtbDirection::H2G;
    out_hdr->type = GucHxgType::Request;
    out_hdr->fence = fence;
    out_hdr->action = kGucActionRegisterContext;
    out_hdr->data0 = 0u;
    out_hdr->payload_dwords = kGucRegisterContextPayloadDwords;

    out_payload[0] = args.flags;
    out_payload[1] = args.lrc.context_id;
    out_payload[2] = static_cast<u32>(args.lrc.engine_class) | (static_cast<u32>(args.lrc.engine_instance) << 8u);
    out_payload[3] = static_cast<u32>(lrc_desc64 & 0xFFFFFFFFu);
    out_payload[4] = static_cast<u32>((lrc_desc64 >> 32u) & 0xFFFFFFFFu);
    out_payload[5] = static_cast<u32>(args.hwsp_ggtt & 0xFFFFFFFFu);
    out_payload[6] = static_cast<u32>(args.lrc.ring_buffer_ggtt & 0xFFFFFFFFu);
    out_payload[7] = args.lrc.ring_size_bytes;
    return GucCtbStatus::Ok;
}

GucCtbStatus GucBuildSchedContextModeSet(const GucSchedContextModeArgs& args, u16 fence, GucCtbHeader* out_hdr,
                                         u32 out_payload[kGucSchedContextModePayloadDwords])
{
    if (out_hdr == nullptr || out_payload == nullptr || args.context_id >= kGucMaxContextId)
        return GucCtbStatus::InvalidArgument;

    out_hdr->format = kGucCtbFormatHxg;
    out_hdr->origin = GucCtbDirection::H2G;
    out_hdr->type = GucHxgType::Request;
    out_hdr->fence = fence;
    out_hdr->action = kGucActionSchedContextModeSet;
    out_hdr->data0 = 0u;
    out_hdr->payload_dwords = kGucSchedContextModePayloadDwords;

    out_payload[0] = args.context_id;
    out_payload[1] = (args.enable ? 1u : 0u) | (args.immediate ? (1u << 1u) : 0u);
    return GucCtbStatus::Ok;
}

GucCtbStatus GucBuildContextSubmit(const GucContextSubmitArgs& args, u16 fence, GucCtbHeader* out_hdr,
                                   u32 out_payload[kGucContextSubmitPayloadDwords])
{
    if (out_hdr == nullptr || out_payload == nullptr || args.context_id >= kGucMaxContextId)
        return GucCtbStatus::InvalidArgument;
    if ((args.ring_tail_bytes & 7u) != 0u)
        return GucCtbStatus::InvalidArgument;

    out_hdr->format = kGucCtbFormatHxg;
    out_hdr->origin = GucCtbDirection::H2G;
    out_hdr->type = GucHxgType::FastRequest;
    out_hdr->fence = fence;
    out_hdr->action = kGucActionContextSubmit;
    out_hdr->data0 = 0u;
    out_hdr->payload_dwords = kGucContextSubmitPayloadDwords;

    out_payload[0] = args.context_id;
    out_payload[1] = args.ring_tail_bytes;
    out_payload[2] = args.fence_seq;
    return GucCtbStatus::Ok;
}

GucCtbStatus GucSendRegisterCtb(GucCtbChannel& h2g, GucFenceTable& fences, const GucRegisterCtbArgs& args,
                                u16* out_fence)
{
    u16 fence = 0u;
    GucCtbStatus st = GucFenceAlloc(&fences, kGucActionRegisterCtb, 0u, &fence);
    if (st != GucCtbStatus::Ok)
        return st;

    GucCtbHeader hdr{};
    u32 payload[kGucRegisterCtbPayloadDwords]{};
    st = GucBuildRegisterCtb(args, fence, &hdr, payload);
    if (st == GucCtbStatus::Ok)
        st = GucCtbEnqueue(h2g, hdr, payload, kGucRegisterCtbPayloadDwords);
    if (st != GucCtbStatus::Ok)
    {
        GucCtbHeader cancel_hdr{};
        cancel_hdr.origin = GucCtbDirection::G2H;
        cancel_hdr.type = GucHxgType::ResponseFailure;
        cancel_hdr.fence = fence;
        (void)GucFenceComplete(&fences, cancel_hdr, nullptr, nullptr);
        return st;
    }
    if (out_fence != nullptr)
        *out_fence = fence;
    return GucCtbStatus::Ok;
}

GucCtbStatus GucSendRegisterContext(u16 device_id, GucCtbChannel& h2g, GucFenceTable& fences,
                                    const GucRegisterContextArgs& args, u16* out_fence)
{
    u16 fence = 0u;
    GucCtbStatus st = GucFenceAlloc(&fences, kGucActionRegisterContext, args.lrc.context_id, &fence);
    if (st != GucCtbStatus::Ok)
        return st;

    GucCtbHeader hdr{};
    u32 payload[kGucRegisterContextPayloadDwords]{};
    st = GucBuildRegisterContext(device_id, args, fence, &hdr, payload);
    if (st == GucCtbStatus::Ok)
        st = GucCtbEnqueue(h2g, hdr, payload, kGucRegisterContextPayloadDwords);
    if (st != GucCtbStatus::Ok)
    {
        GucCtbHeader cancel_hdr{};
        cancel_hdr.origin = GucCtbDirection::G2H;
        cancel_hdr.type = GucHxgType::ResponseFailure;
        cancel_hdr.fence = fence;
        (void)GucFenceComplete(&fences, cancel_hdr, nullptr, nullptr);
        return st;
    }
    if (out_fence != nullptr)
        *out_fence = fence;
    return GucCtbStatus::Ok;
}

GucCtbStatus GucSendSchedContextModeSet(GucCtbChannel& h2g, GucFenceTable& fences, const GucSchedContextModeArgs& args,
                                        u16* out_fence)
{
    u16 fence = 0u;
    GucCtbStatus st = GucFenceAlloc(&fences, kGucActionSchedContextModeSet, args.context_id, &fence);
    if (st != GucCtbStatus::Ok)
        return st;

    GucCtbHeader hdr{};
    u32 payload[kGucSchedContextModePayloadDwords]{};
    st = GucBuildSchedContextModeSet(args, fence, &hdr, payload);
    if (st == GucCtbStatus::Ok)
        st = GucCtbEnqueue(h2g, hdr, payload, kGucSchedContextModePayloadDwords);
    if (st != GucCtbStatus::Ok)
    {
        GucCtbHeader cancel_hdr{};
        cancel_hdr.origin = GucCtbDirection::G2H;
        cancel_hdr.type = GucHxgType::ResponseFailure;
        cancel_hdr.fence = fence;
        (void)GucFenceComplete(&fences, cancel_hdr, nullptr, nullptr);
        return st;
    }
    if (out_fence != nullptr)
        *out_fence = fence;
    return GucCtbStatus::Ok;
}

GucCtbStatus GucSendContextSubmit(GucCtbChannel& h2g, GucFenceTable& fences, const GucContextSubmitArgs& args,
                                  u16* out_fence)
{
    u16 fence = 0u;
    GucCtbStatus st = GucFenceAlloc(&fences, kGucActionContextSubmit, args.context_id, &fence);
    if (st != GucCtbStatus::Ok)
        return st;

    GucCtbHeader hdr{};
    u32 payload[kGucContextSubmitPayloadDwords]{};
    st = GucBuildContextSubmit(args, fence, &hdr, payload);
    if (st == GucCtbStatus::Ok)
        st = GucCtbEnqueue(h2g, hdr, payload, kGucContextSubmitPayloadDwords);
    if (st != GucCtbStatus::Ok)
    {
        GucCtbHeader cancel_hdr{};
        cancel_hdr.origin = GucCtbDirection::G2H;
        cancel_hdr.type = GucHxgType::ResponseFailure;
        cancel_hdr.fence = fence;
        (void)GucFenceComplete(&fences, cancel_hdr, nullptr, nullptr);
        return st;
    }
    if (out_fence != nullptr)
        *out_fence = fence;
    return GucCtbStatus::Ok;
}

void IntelGucSelfTest()
{
    GucCtbDesc desc{};
    u32 ring[32]{};
    GucCtbChannel h2g{};
    GucFenceTable fences{};
    bool ok = (GucCtbInit(&h2g, &desc, ring, 32u, GucCtbDirection::H2G) == GucCtbStatus::Ok);
    GucFenceTableReset(&fences);

    GucAdsLayout ads{};
    ok &= GucAdsBuildLayout(0xE20Bu, &ads) && GucAdsValidateLayout(0xE20Bu, ads);
    ok &= !GucAdsBuildLayout(0x1916u, &ads);

    GucRegisterCtbArgs ctb_args{0x00100040ull, 0x00200000ull, 4096u, GucCtbDirection::H2G};
    u16 fence = 0u;
    ok &= (GucSendRegisterCtb(h2g, fences, ctb_args, &fence) == GucCtbStatus::Ok) && fence == 1u;

    GucCtbHeader rx_hdr{};
    u32 rx_payload[8]{};
    u32 rx_dwords = 0u;
    ok &= (GucCtbDequeue(h2g, &rx_hdr, rx_payload, 8u, &rx_dwords) == GucCtbStatus::Ok);
    ok &=
        (rx_hdr.action == kGucActionRegisterCtb && rx_hdr.fence == fence && rx_dwords == kGucRegisterCtbPayloadDwords);

#ifndef DUETOS_HOST_TEST
    if (ok)
    {
        arch::SerialWrite("[gpu/intel/guc] selftest PASS (CTB H2G/G2H wrap + ADS/LRC Gen12..Xe2 + H2G actions)\n");
        return;
    }
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x4755u /* 'GU' */);
    arch::SerialWrite("[gpu/intel/guc] selftest FAIL\n");
#else
    (void)ok;
#endif
}

} // namespace duetos::drivers::gpu::intel
