#include "drivers/net/mt7925_dma.h"

namespace duetos::drivers::net
{

namespace
{

constexpr u32 kMaxFirmwareRegions = 32u;
constexpr u32 kMcuHardwareDesc1 = 0x80010000u;
constexpr u16 kMcuLegacyQueueId = 0x8000u;
constexpr u8 kMcuPacketTypeId = 0xA0u;

void ZeroBytes(u8* buf, u32 count)
{
    for (u32 i = 0; i < count; ++i)
        buf[i] = 0u;
}

void CopyBytes(u8* dst, const u8* src, u32 count)
{
    for (u32 i = 0; i < count; ++i)
        dst[i] = src[i];
}

void PutLe16(u8* dst, u16 val)
{
    dst[0] = static_cast<u8>(val & 0xFFu);
    dst[1] = static_cast<u8>((val >> 8u) & 0xFFu);
}

void PutLe32(u8* dst, u32 val)
{
    dst[0] = static_cast<u8>(val & 0xFFu);
    dst[1] = static_cast<u8>((val >> 8u) & 0xFFu);
    dst[2] = static_cast<u8>((val >> 16u) & 0xFFu);
    dst[3] = static_cast<u8>((val >> 24u) & 0xFFu);
}

u32 ReadLe32(const u8* src)
{
    return static_cast<u32>(src[0]) | (static_cast<u32>(src[1]) << 8u) | (static_cast<u32>(src[2]) << 16u) |
           (static_cast<u32>(src[3]) << 24u);
}

u64 WfdmaAddressLimit(MtWfdmaVersion version)
{
    switch (version)
    {
    case MtWfdmaVersion::V2:
        return kMtWfdmaV2AddressLimit;
    case MtWfdmaVersion::V3:
        return kMtWfdmaV3AddressLimit;
    default:
        return 0ull;
    }
}

bool ValidateDmaRange(MtWfdmaVersion version, u64 addr, u64 length)
{
    const u64 limit = WfdmaAddressLimit(version);
    if (limit == 0ull || addr == 0ull || addr >= limit)
        return false;
    if (length > limit - addr)
        return false;
    return true;
}

u32 Crc32Update(u32 crc, const u8* data, u32 length)
{
    for (u32 i = 0; i < length; ++i)
    {
        crc ^= static_cast<u32>(data[i]);
        for (u32 bit = 0; bit < 8u; ++bit)
        {
            const u32 mask = ((crc & 1u) != 0u) ? 0xFFFFFFFFu : 0u;
            crc = (crc >> 1u) ^ (0xEDB88320u & mask);
        }
    }
    return crc;
}

u32 McuHardwareDesc0(u32 total_bytes, u8 queue_idx)
{
    return (total_bytes & 0xFFFFu) | (2u << 23u) | (static_cast<u32>(queue_idx & 0x7Fu) << 25u);
}

} // namespace

const char* MtWfdmaStatusName(MtWfdmaStatus status)
{
    constexpr const char* kNames[] = {
        "ok",
        "invalid-argument",
        "not-initialized",
        "ring-full",
        "ring-empty",
        "ring-count-invalid",
        "dma-address-invalid",
        "dma-alignment-invalid",
        "segment-length-invalid",
        "segment-count-invalid",
        "buffer-too-small",
        "frame-truncated",
        "malformed-descriptor",
        "crc-mismatch",
        "firmware-invalid",
        "chunk-overflow",
        "hardware-gated",
    };
    static_assert(sizeof(kNames) / sizeof(kNames[0]) == static_cast<u32>(MtWfdmaStatus::HardwareGated) + 1u,
                  "MtWfdmaStatusName table must cover every MtWfdmaStatus value");
    const u32 idx = static_cast<u32>(status);
    if (idx >= sizeof(kNames) / sizeof(kNames[0]))
        return "unknown";
    return kNames[idx];
}

// ---------------------------------------------------------------------------
// WFDMA v2 / v3 descriptor codec & ring controller
// ---------------------------------------------------------------------------

MtWfdmaStatus MtWfdmaEncodeDesc(MtWfdmaVersion version, const MtWfdmaDescFields& fields, MtWfdmaDesc* out_desc)
{
    if (out_desc != nullptr)
        *out_desc = {};
    if (out_desc == nullptr)
        return MtWfdmaStatus::InvalidArgument;

    const u64 limit = WfdmaAddressLimit(version);
    if (limit == 0ull)
        return MtWfdmaStatus::InvalidArgument;
    if (fields.sd_len0 > kMtWfdmaMaxSegmentBytes || fields.sd_len1 > kMtWfdmaMaxSegmentBytes)
        return MtWfdmaStatus::SegmentLengthInvalid;
    if (version == MtWfdmaVersion::V3 && fields.token_id > kMtWfdmaV3MaxToken)
        return MtWfdmaStatus::InvalidArgument;

    if (fields.sd_len0 > 0u)
    {
        if (!ValidateDmaRange(version, fields.buf0_dma, fields.sd_len0))
            return MtWfdmaStatus::DmaAddressInvalid;
    }
    else if (fields.buf0_dma >= limit)
    {
        return MtWfdmaStatus::DmaAddressInvalid;
    }

    if (fields.sd_len1 > 0u)
    {
        if (!ValidateDmaRange(version, fields.buf1_dma, fields.sd_len1))
            return MtWfdmaStatus::DmaAddressInvalid;
    }
    else if (fields.buf1_dma >= limit)
    {
        return MtWfdmaStatus::DmaAddressInvalid;
    }

    u32 ctrl = (fields.sd_len1 & kMtWfdmaCtrlSdLen1Mask) |
               ((fields.sd_len0 << kMtWfdmaCtrlSdLen0Shift) & kMtWfdmaCtrlSdLen0Mask);
    if (fields.ls1)
        ctrl |= kMtWfdmaCtrlLs1;
    if (fields.burst)
        ctrl |= kMtWfdmaCtrlBurst;
    if (fields.ls0)
        ctrl |= kMtWfdmaCtrlLs0;
    if (fields.ddone)
        ctrl |= kMtWfdmaCtrlDdone;

    u32 info = 0u;
    if (version == MtWfdmaVersion::V2)
    {
        info = static_cast<u32>(fields.token_id) & kMtWfdmaV2TokenMask;
    }
    else
    {
        const u32 hi0 = static_cast<u32>((fields.buf0_dma >> 32u) & 0xFull);
        const u32 hi1 = static_cast<u32>((fields.buf1_dma >> 32u) & 0xFull);
        info = ((hi0 << kMtWfdmaV3Buf0HiShift) & kMtWfdmaV3Buf0HiMask) |
               ((hi1 << kMtWfdmaV3Buf1HiShift) & kMtWfdmaV3Buf1HiMask) |
               ((static_cast<u32>(fields.token_id) << kMtWfdmaV3TokenShift) & kMtWfdmaV3TokenMask);
    }

    out_desc->buf0 = static_cast<u32>(fields.buf0_dma & 0xFFFFFFFFull);
    out_desc->ctrl = ctrl;
    out_desc->buf1 = static_cast<u32>(fields.buf1_dma & 0xFFFFFFFFull);
    out_desc->info = info;
    return MtWfdmaStatus::Ok;
}

MtWfdmaStatus MtWfdmaDecodeDesc(MtWfdmaVersion version, const MtWfdmaDesc& desc, MtWfdmaDescFields* out_fields)
{
    if (out_fields != nullptr)
        *out_fields = {};
    if (out_fields == nullptr || WfdmaAddressLimit(version) == 0ull)
        return MtWfdmaStatus::InvalidArgument;

    u64 buf0 = static_cast<u64>(desc.buf0);
    u64 buf1 = static_cast<u64>(desc.buf1);
    u16 token = 0u;
    if (version == MtWfdmaVersion::V2)
    {
        token = static_cast<u16>(desc.info & kMtWfdmaV2TokenMask);
    }
    else
    {
        const u64 hi0 = static_cast<u64>((desc.info & kMtWfdmaV3Buf0HiMask) >> kMtWfdmaV3Buf0HiShift);
        const u64 hi1 = static_cast<u64>((desc.info & kMtWfdmaV3Buf1HiMask) >> kMtWfdmaV3Buf1HiShift);
        buf0 |= (hi0 << 32u);
        buf1 |= (hi1 << 32u);
        token = static_cast<u16>((desc.info & kMtWfdmaV3TokenMask) >> kMtWfdmaV3TokenShift);
    }

    out_fields->buf0_dma = buf0;
    out_fields->buf1_dma = buf1;
    out_fields->sd_len0 = (desc.ctrl & kMtWfdmaCtrlSdLen0Mask) >> kMtWfdmaCtrlSdLen0Shift;
    out_fields->sd_len1 = desc.ctrl & kMtWfdmaCtrlSdLen1Mask;
    out_fields->token_id = token;
    out_fields->ls0 = (desc.ctrl & kMtWfdmaCtrlLs0) != 0u;
    out_fields->ls1 = (desc.ctrl & kMtWfdmaCtrlLs1) != 0u;
    out_fields->burst = (desc.ctrl & kMtWfdmaCtrlBurst) != 0u;
    out_fields->ddone = (desc.ctrl & kMtWfdmaCtrlDdone) != 0u;
    return MtWfdmaStatus::Ok;
}

MtWfdmaStatus MtWfdmaDescMarkDone(MtWfdmaDesc* desc, u32 actual_sd_len0, u32 actual_sd_len1)
{
    if (desc == nullptr)
        return MtWfdmaStatus::InvalidArgument;
    if (actual_sd_len0 > kMtWfdmaMaxSegmentBytes || actual_sd_len1 > kMtWfdmaMaxSegmentBytes)
        return MtWfdmaStatus::SegmentLengthInvalid;

    u32 ctrl = desc->ctrl;
    ctrl &= ~(kMtWfdmaCtrlSdLen0Mask | kMtWfdmaCtrlSdLen1Mask);
    ctrl |= (actual_sd_len1 & kMtWfdmaCtrlSdLen1Mask);
    ctrl |= ((actual_sd_len0 << kMtWfdmaCtrlSdLen0Shift) & kMtWfdmaCtrlSdLen0Mask);
    ctrl |= kMtWfdmaCtrlDdone;
    desc->ctrl = ctrl;
    return MtWfdmaStatus::Ok;
}

u32 MtWfdmaRing::AdvanceIdx(u32 idx, bool count_wrap)
{
    const u32 next = idx + 1u;
    if (next == capacity_)
    {
        if (count_wrap)
            ++wrap_count_;
        return 0u;
    }
    return next;
}

MtWfdmaStatus MtWfdmaRing::Init(MtWfdmaDesc* descriptors, u64 ring_dma_base, u32 capacity, MtWfdmaVersion version,
                                MtWfdmaDirection direction)
{
    initialized_ = false;
    descriptors_ = nullptr;
    ring_dma_base_ = 0ull;
    capacity_ = 0u;
    cpu_idx_ = 0u;
    dma_idx_ = 0u;
    queued_ = 0u;
    wrap_count_ = 0u;
    total_submitted_packets_ = 0ull;
    total_completed_packets_ = 0ull;
    total_submitted_descs_ = 0ull;
    total_completed_descs_ = 0ull;

    if (descriptors == nullptr || WfdmaAddressLimit(version) == 0ull)
        return MtWfdmaStatus::InvalidArgument;
    if (direction != MtWfdmaDirection::Tx && direction != MtWfdmaDirection::Rx)
        return MtWfdmaStatus::InvalidArgument;
    if (capacity < kMtWfdmaMinRingDescs || capacity > kMtWfdmaMaxRingDescs)
        return MtWfdmaStatus::RingCountInvalid;
    if (ring_dma_base == 0ull)
        return MtWfdmaStatus::DmaAddressInvalid;
    if ((ring_dma_base & (kMtWfdmaDescBytes - 1u)) != 0ull)
        return MtWfdmaStatus::DmaAlignmentInvalid;

    const u64 ring_bytes = static_cast<u64>(capacity) * kMtWfdmaDescBytes;
    if (!ValidateDmaRange(version, ring_dma_base, ring_bytes))
        return MtWfdmaStatus::DmaAddressInvalid;

    for (u32 i = 0; i < capacity; ++i)
        descriptors[i] = {};

    descriptors_ = descriptors;
    ring_dma_base_ = ring_dma_base;
    capacity_ = capacity;
    version_ = version;
    direction_ = direction;
    initialized_ = true;
    return MtWfdmaStatus::Ok;
}

MtWfdmaStatus MtWfdmaRing::EnqueueTx(const MtWfdmaSegment* segments, u32 segment_count, u16 token_id,
                                     u32* out_descs_used)
{
    if (out_descs_used != nullptr)
        *out_descs_used = 0u;
    if (!initialized_)
        return MtWfdmaStatus::NotInitialized;
    if (direction_ != MtWfdmaDirection::Tx || segments == nullptr)
        return MtWfdmaStatus::InvalidArgument;
    if (segment_count == 0u || segment_count > kMtWfdmaMaxTxSegments)
        return MtWfdmaStatus::SegmentCountInvalid;
    if (version_ == MtWfdmaVersion::V3 && token_id > kMtWfdmaV3MaxToken)
        return MtWfdmaStatus::InvalidArgument;

    // Atomic validation pass before mutating any ring state.
    if ((segments[0].dma_addr & 3ull) != 0ull)
        return MtWfdmaStatus::DmaAlignmentInvalid;

    for (u32 i = 0; i < segment_count; ++i)
    {
        if (segments[i].length == 0u || segments[i].length > kMtWfdmaMaxSegmentBytes)
            return MtWfdmaStatus::SegmentLengthInvalid;
        if (!ValidateDmaRange(version_, segments[i].dma_addr, segments[i].length))
            return MtWfdmaStatus::DmaAddressInvalid;
    }

    const u32 descs_needed = (segment_count + 1u) / 2u;
    if (descs_needed > FreeSlots())
        return MtWfdmaStatus::RingFull;

    // Encode pairs of segments into WFDMA descriptors.
    for (u32 seg_idx = 0; seg_idx < segment_count; seg_idx += 2u)
    {
        const bool has_seg1 = (seg_idx + 1u) < segment_count;
        MtWfdmaDescFields fields = {};
        fields.buf0_dma = segments[seg_idx].dma_addr;
        fields.sd_len0 = segments[seg_idx].length;
        fields.ls0 = (!has_seg1) && (seg_idx == segment_count - 1u);
        if (has_seg1)
        {
            fields.buf1_dma = segments[seg_idx + 1u].dma_addr;
            fields.sd_len1 = segments[seg_idx + 1u].length;
            fields.ls1 = (seg_idx + 1u == segment_count - 1u);
        }
        fields.token_id = token_id;
        fields.burst = false;
        fields.ddone = false;

        MtWfdmaDesc encoded = {};
        const MtWfdmaStatus st = MtWfdmaEncodeDesc(version_, fields, &encoded);
        if (st != MtWfdmaStatus::Ok)
            return st;

        descriptors_[cpu_idx_] = encoded;
        cpu_idx_ = AdvanceIdx(cpu_idx_, true);
    }

    queued_ += descs_needed;
    ++total_submitted_packets_;
    total_submitted_descs_ += descs_needed;
    if (out_descs_used != nullptr)
        *out_descs_used = descs_needed;
    return MtWfdmaStatus::Ok;
}

MtWfdmaStatus MtWfdmaRing::PostRxBuffer(u64 buf_dma_addr, u32 buf_len, u16 token_id)
{
    if (!initialized_)
        return MtWfdmaStatus::NotInitialized;
    if (direction_ != MtWfdmaDirection::Rx)
        return MtWfdmaStatus::InvalidArgument;
    if (FreeSlots() == 0u)
        return MtWfdmaStatus::RingFull;
    if (buf_len == 0u || buf_len > kMtWfdmaMaxSegmentBytes)
        return MtWfdmaStatus::SegmentLengthInvalid;
    if (buf_dma_addr == 0ull)
        return MtWfdmaStatus::DmaAddressInvalid;
    if ((buf_dma_addr & 3ull) != 0ull)
        return MtWfdmaStatus::DmaAlignmentInvalid;
    if (!ValidateDmaRange(version_, buf_dma_addr, buf_len))
        return MtWfdmaStatus::DmaAddressInvalid;
    if (version_ == MtWfdmaVersion::V3 && token_id > kMtWfdmaV3MaxToken)
        return MtWfdmaStatus::InvalidArgument;

    MtWfdmaDescFields fields = {};
    fields.buf0_dma = buf_dma_addr;
    fields.sd_len0 = buf_len;
    fields.ls0 = true;
    fields.token_id = token_id;
    fields.ddone = false;

    MtWfdmaDesc encoded = {};
    const MtWfdmaStatus st = MtWfdmaEncodeDesc(version_, fields, &encoded);
    if (st != MtWfdmaStatus::Ok)
        return st;

    descriptors_[cpu_idx_] = encoded;
    cpu_idx_ = AdvanceIdx(cpu_idx_, true);
    ++queued_;
    ++total_submitted_packets_;
    ++total_submitted_descs_;
    return MtWfdmaStatus::Ok;
}

MtWfdmaStatus MtWfdmaRing::DrainTxCompletions(MtWfdmaCompletion* out_completions, u32 max_completions, u32* out_count)
{
    if (out_count != nullptr)
        *out_count = 0u;
    if (!initialized_)
        return MtWfdmaStatus::NotInitialized;
    if (direction_ != MtWfdmaDirection::Tx || out_completions == nullptr || out_count == nullptr ||
        max_completions == 0u)
    {
        return MtWfdmaStatus::InvalidArgument;
    }

    u32 drained = 0u;
    while (drained < max_completions && queued_ > 0u)
    {
        u32 scan_idx = dma_idx_;
        u32 packet_descs = 0u;
        u32 total_bytes = 0u;
        u64 first_buf = 0ull;
        u16 token = 0u;
        bool saw_last = false;
        bool chain_done = true;

        while (packet_descs < queued_)
        {
            MtWfdmaDescFields f = {};
            const MtWfdmaStatus dec = MtWfdmaDecodeDesc(version_, descriptors_[scan_idx], &f);
            if (dec != MtWfdmaStatus::Ok)
                return dec;
            if (!f.ddone)
            {
                chain_done = false;
                break;
            }
            if (packet_descs == 0u)
            {
                first_buf = f.buf0_dma;
                token = f.token_id;
            }
            const u32 desc_bytes = f.sd_len0 + f.sd_len1;
            if (desc_bytes > 0xFFFFFFFFu - total_bytes)
                return MtWfdmaStatus::MalformedDescriptor;
            total_bytes += desc_bytes;
            ++packet_descs;

            if (f.ls0 || f.ls1)
            {
                saw_last = true;
                break;
            }
            scan_idx = AdvanceIdx(scan_idx, false);
        }

        if (!chain_done)
            break;
        if (!saw_last)
            return MtWfdmaStatus::MalformedDescriptor;

        MtWfdmaCompletion comp = {};
        comp.first_desc_idx = dma_idx_;
        comp.desc_count = packet_descs;
        comp.total_bytes = total_bytes;
        comp.first_buf_dma = first_buf;
        comp.token_id = token;
        out_completions[drained] = comp;
        ++drained;

        for (u32 step = 0u; step < packet_descs; ++step)
            dma_idx_ = AdvanceIdx(dma_idx_, false);
        queued_ -= packet_descs;
        ++total_completed_packets_;
        total_completed_descs_ += packet_descs;
    }

    *out_count = drained;
    return MtWfdmaStatus::Ok;
}

MtWfdmaStatus MtWfdmaRing::DrainRxCompletions(MtWfdmaCompletion* out_completions, u32 max_completions, u32* out_count)
{
    if (out_count != nullptr)
        *out_count = 0u;
    if (!initialized_)
        return MtWfdmaStatus::NotInitialized;
    if (direction_ != MtWfdmaDirection::Rx || out_completions == nullptr || out_count == nullptr ||
        max_completions == 0u)
    {
        return MtWfdmaStatus::InvalidArgument;
    }

    u32 drained = 0u;
    while (drained < max_completions && queued_ > 0u)
    {
        u32 scan_idx = dma_idx_;
        u32 packet_descs = 0u;
        u32 total_bytes = 0u;
        u64 first_buf = 0ull;
        u16 token = 0u;
        bool saw_last = false;
        bool chain_done = true;

        while (packet_descs < queued_)
        {
            MtWfdmaDescFields f = {};
            const MtWfdmaStatus dec = MtWfdmaDecodeDesc(version_, descriptors_[scan_idx], &f);
            if (dec != MtWfdmaStatus::Ok)
                return dec;
            if (!f.ddone)
            {
                chain_done = false;
                break;
            }
            if (packet_descs == 0u)
            {
                first_buf = f.buf0_dma;
                token = f.token_id;
            }
            const u32 desc_bytes = f.sd_len0 + f.sd_len1;
            if (desc_bytes == 0u || desc_bytes > 0xFFFFFFFFu - total_bytes)
                return MtWfdmaStatus::MalformedDescriptor;
            total_bytes += desc_bytes;
            ++packet_descs;

            if (f.ls0 || f.ls1)
            {
                saw_last = true;
                break;
            }
            scan_idx = AdvanceIdx(scan_idx, false);
        }

        if (!chain_done)
            break;
        if (!saw_last)
            return MtWfdmaStatus::MalformedDescriptor;

        MtWfdmaCompletion comp = {};
        comp.first_desc_idx = dma_idx_;
        comp.desc_count = packet_descs;
        comp.total_bytes = total_bytes;
        comp.first_buf_dma = first_buf;
        comp.token_id = token;
        out_completions[drained] = comp;
        ++drained;

        for (u32 step = 0u; step < packet_descs; ++step)
            dma_idx_ = AdvanceIdx(dma_idx_, false);
        queued_ -= packet_descs;
        ++total_completed_packets_;
        total_completed_descs_ += packet_descs;
    }

    *out_count = drained;
    return MtWfdmaStatus::Ok;
}

// ---------------------------------------------------------------------------
// MediaTek Connac2 / Connac3 TXD & RXD packet builders / parsers
// ---------------------------------------------------------------------------

MtWfdmaStatus MtTxdEncode(MtConnacGen gen, const MtTxdConfig& cfg, u8* out_buf, u32 out_capacity)
{
    if (out_buf == nullptr)
        return MtWfdmaStatus::InvalidArgument;
    if (out_capacity < kMtTxdBytes)
        return MtWfdmaStatus::BufferTooSmall;
    if (gen != MtConnacGen::Connac2 && gen != MtConnacGen::Connac3)
        return MtWfdmaStatus::InvalidArgument;

    const u16 max_wlan_idx = (gen == MtConnacGen::Connac3) ? static_cast<u16>(0x0FFFu) : static_cast<u16>(0x03FFu);
    if (cfg.total_bytes < kMtTxdBytes || cfg.queue_idx > 0x7Fu || cfg.wlan_idx > max_wlan_idx || cfg.tid > 7u ||
        cfg.hdr_pad_2b > 3u || cfg.band_idx > 3u || cfg.own_mac > 63u || cfg.frame_type > 3u ||
        cfg.frame_subtype > 15u || cfg.rem_tx_count > 31u || cfg.seq_num > 0x0FFFu || cfg.fixed_rate_code > 0x3FFFu ||
        cfg.bw > 3u)
    {
        return MtWfdmaStatus::InvalidArgument;
    }

    const u8 pkt_fmt_u8 = static_cast<u8>(cfg.pkt_format);
    const u8 hdr_fmt_u8 = static_cast<u8>(cfg.hdr_format);
    if (pkt_fmt_u8 > 3u || hdr_fmt_u8 > 3u)
        return MtWfdmaStatus::InvalidArgument;

    if ((cfg.hdr_bytes & 1u) != 0u || cfg.hdr_bytes > 30u)
        return MtWfdmaStatus::InvalidArgument;
    if (cfg.hdr_format == MtTxdHdrFormat::Wifi80211 || cfg.hdr_format == MtTxdHdrFormat::Wifi80211Enhanced)
    {
        if (cfg.hdr_bytes < 24u || cfg.total_bytes < static_cast<u16>(kMtTxdBytes + cfg.hdr_bytes))
            return MtWfdmaStatus::InvalidArgument;
    }

    const u32 hdr_info = static_cast<u32>(cfg.hdr_bytes / 2u) & 0xFu;

    const u32 dw0 = static_cast<u32>(cfg.total_bytes) | (static_cast<u32>(pkt_fmt_u8) << 23u) |
                    (static_cast<u32>(cfg.queue_idx) << 25u);

    u32 dw1 = static_cast<u32>(cfg.wlan_idx) | (hdr_info << 12u) | (static_cast<u32>(hdr_fmt_u8) << 16u) |
              (static_cast<u32>(cfg.tid) << 18u) | (static_cast<u32>(cfg.hdr_pad_2b) << 21u) |
              (static_cast<u32>(cfg.band_idx) << 23u) | (static_cast<u32>(cfg.own_mac) << 25u);
    if (cfg.long_format)
        dw1 |= (1u << 31u);

    u32 dw2 = static_cast<u32>(cfg.frame_subtype) | (static_cast<u32>(cfg.frame_type) << 4u) |
              (static_cast<u32>(cfg.max_tx_time) << 16u);
    if (cfg.fixed_rate_enable)
        dw2 |= (1u << 12u);
    if (cfg.no_ack)
        dw2 |= (1u << 14u);
    if (cfg.protect)
        dw2 |= (1u << 15u);

    u32 dw3 = (static_cast<u32>(cfg.rem_tx_count) << 11u) | (static_cast<u32>(cfg.seq_num) << 16u);
    if (cfg.sn_valid)
        dw3 |= (1u << 28u);
    if (cfg.ba_disable)
        dw3 |= (1u << 29u);

    const u32 dw4 = cfg.pn_low;

    u32 dw5 = static_cast<u32>(cfg.pid) | (static_cast<u32>(cfg.pn_high) << 16u);
    if (cfg.txs_long_fmt)
        dw5 |= (1u << 8u);
    if (cfg.txs_to_mcu)
        dw5 |= (1u << 9u);
    if (cfg.txs_to_host)
        dw5 |= (1u << 10u);

    u32 dw6 = static_cast<u32>(cfg.fixed_rate_code) | (static_cast<u32>(cfg.bw) << 14u);
    if (cfg.fixed_bw)
        dw6 |= (1u << 16u);

    u32 dw7 = 0u;
    if (cfg.hw_amsdu)
        dw7 |= (1u << 15u);

    PutLe32(out_buf + 0u, dw0);
    PutLe32(out_buf + 4u, dw1);
    PutLe32(out_buf + 8u, dw2);
    PutLe32(out_buf + 12u, dw3);
    PutLe32(out_buf + 16u, dw4);
    PutLe32(out_buf + 20u, dw5);
    PutLe32(out_buf + 24u, dw6);
    PutLe32(out_buf + 28u, dw7);
    return MtWfdmaStatus::Ok;
}

MtWfdmaStatus MtTxdDecode(MtConnacGen gen, const u8* buf, u32 buf_len, MtTxdConfig* out_cfg)
{
    if (out_cfg != nullptr)
        *out_cfg = {};
    if (buf == nullptr || out_cfg == nullptr)
        return MtWfdmaStatus::InvalidArgument;
    if (gen != MtConnacGen::Connac2 && gen != MtConnacGen::Connac3)
        return MtWfdmaStatus::InvalidArgument;
    if (buf_len < kMtTxdBytes)
        return MtWfdmaStatus::FrameTruncated;

    const u32 dw0 = ReadLe32(buf + 0u);
    const u32 dw1 = ReadLe32(buf + 4u);
    const u32 dw2 = ReadLe32(buf + 8u);
    const u32 dw3 = ReadLe32(buf + 12u);
    const u32 dw4 = ReadLe32(buf + 16u);
    const u32 dw5 = ReadLe32(buf + 20u);
    const u32 dw6 = ReadLe32(buf + 24u);
    const u32 dw7 = ReadLe32(buf + 28u);

    const u16 total_bytes = static_cast<u16>(dw0 & 0xFFFFu);
    if (total_bytes < kMtTxdBytes)
        return MtWfdmaStatus::MalformedDescriptor;

    const u16 wlan_raw = static_cast<u16>(dw1 & 0x0FFFu);
    if (gen == MtConnacGen::Connac2 && wlan_raw > 0x03FFu)
        return MtWfdmaStatus::MalformedDescriptor;

    MtTxdConfig cfg = {};
    cfg.total_bytes = total_bytes;
    cfg.pkt_format = static_cast<MtTxdPktFormat>((dw0 >> 23u) & 0x3u);
    cfg.queue_idx = static_cast<u8>((dw0 >> 25u) & 0x7Fu);
    cfg.wlan_idx = wlan_raw;
    cfg.hdr_bytes = static_cast<u8>(((dw1 >> 12u) & 0xFu) * 2u);
    cfg.hdr_format = static_cast<MtTxdHdrFormat>((dw1 >> 16u) & 0x3u);
    cfg.tid = static_cast<u8>((dw1 >> 18u) & 0x7u);
    cfg.hdr_pad_2b = static_cast<u8>((dw1 >> 21u) & 0x3u);
    cfg.band_idx = static_cast<u8>((dw1 >> 23u) & 0x3u);
    cfg.own_mac = static_cast<u8>((dw1 >> 25u) & 0x3Fu);
    cfg.long_format = (dw1 & (1u << 31u)) != 0u;

    if (cfg.hdr_format == MtTxdHdrFormat::Wifi80211 || cfg.hdr_format == MtTxdHdrFormat::Wifi80211Enhanced)
    {
        if (cfg.hdr_bytes < 24u || cfg.total_bytes < static_cast<u16>(kMtTxdBytes + cfg.hdr_bytes))
            return MtWfdmaStatus::MalformedDescriptor;
    }

    cfg.frame_subtype = static_cast<u8>(dw2 & 0xFu);
    cfg.frame_type = static_cast<u8>((dw2 >> 4u) & 0x3u);
    cfg.fixed_rate_enable = (dw2 & (1u << 12u)) != 0u;
    cfg.no_ack = (dw2 & (1u << 14u)) != 0u;
    cfg.protect = (dw2 & (1u << 15u)) != 0u;
    cfg.max_tx_time = static_cast<u8>((dw2 >> 16u) & 0xFFu);

    cfg.rem_tx_count = static_cast<u8>((dw3 >> 11u) & 0x1Fu);
    cfg.seq_num = static_cast<u16>((dw3 >> 16u) & 0x0FFFu);
    cfg.sn_valid = (dw3 & (1u << 28u)) != 0u;
    cfg.ba_disable = (dw3 & (1u << 29u)) != 0u;

    cfg.pn_low = dw4;
    cfg.pid = static_cast<u8>(dw5 & 0xFFu);
    cfg.txs_long_fmt = (dw5 & (1u << 8u)) != 0u;
    cfg.txs_to_mcu = (dw5 & (1u << 9u)) != 0u;
    cfg.txs_to_host = (dw5 & (1u << 10u)) != 0u;
    cfg.pn_high = static_cast<u16>((dw5 >> 16u) & 0xFFFFu);

    cfg.fixed_rate_code = static_cast<u16>(dw6 & 0x3FFFu);
    cfg.bw = static_cast<u8>((dw6 >> 14u) & 0x3u);
    cfg.fixed_bw = (dw6 & (1u << 16u)) != 0u;

    cfg.hw_amsdu = (dw7 & (1u << 15u)) != 0u;

    *out_cfg = cfg;
    return MtWfdmaStatus::Ok;
}

u32 MtRxdGroupExtensionBytes(u8 group_mask)
{
    u32 extra = 0u;
    if ((group_mask & kMtRxdGroup4) != 0u)
        extra += 16u;
    if ((group_mask & kMtRxdGroup1) != 0u)
        extra += 16u;
    if ((group_mask & kMtRxdGroup2) != 0u)
        extra += 8u;
    if ((group_mask & kMtRxdGroup3) != 0u)
        extra += 16u;
    if ((group_mask & kMtRxdGroup5) != 0u)
        extra += 24u;
    return extra;
}

MtWfdmaStatus MtRxdNormalEncode(MtConnacGen gen, const MtRxdNormalInfo& info, u8* out_buf, u32 out_capacity,
                                u32* out_header_bytes)
{
    if (out_header_bytes != nullptr)
        *out_header_bytes = 0u;
    if (out_buf == nullptr || out_header_bytes == nullptr)
        return MtWfdmaStatus::InvalidArgument;
    if (gen != MtConnacGen::Connac2 && gen != MtConnacGen::Connac3)
        return MtWfdmaStatus::InvalidArgument;

    const u16 max_wlan_idx = (gen == MtConnacGen::Connac3) ? static_cast<u16>(0x0FFFu) : static_cast<u16>(0x03FFu);
    if (info.wlan_idx > max_wlan_idx || (info.group_mask & ~0x1Fu) != 0u || info.band_idx > 3u || info.sec_mode > 15u ||
        info.bssid > 63u || info.tid > 15u || info.seq_num > 0x0FFFu || info.frag_num > 15u)
    {
        return MtWfdmaStatus::InvalidArgument;
    }

    const u32 ext_bytes = MtRxdGroupExtensionBytes(info.group_mask);
    const u32 pad_bytes = info.hdr_offset_2b ? 2u : 0u;
    const u32 header_bytes = kMtRxdNormalBaseBytes + ext_bytes + pad_bytes;
    if (info.rx_byte_count < header_bytes)
        return MtWfdmaStatus::InvalidArgument;
    if (out_capacity < header_bytes)
        return MtWfdmaStatus::BufferTooSmall;

    const u32 dw0 = static_cast<u32>(info.rx_byte_count) | (static_cast<u32>(MtRxdPktType::Normal) << 27u);

    u32 dw1 = static_cast<u32>(info.wlan_idx) | (static_cast<u32>(info.group_mask) << 16u) |
              (static_cast<u32>(info.band_idx) << 26u) | (static_cast<u32>(info.sec_mode) << 28u);
    if (info.hdr_offset_2b)
        dw1 |= (1u << 21u);

    u32 dw2 = static_cast<u32>(info.bssid) | (static_cast<u32>(info.channel) << 8u) |
              (static_cast<u32>(info.mac_hdr_len) << 16u);
    if (info.hdr_trans)
        dw2 |= (1u << 7u);
    if (info.fcs_err)
        dw2 |= (1u << 24u);
    if (info.icv_err)
        dw2 |= (1u << 25u);
    if (info.tkip_mic_err)
        dw2 |= (1u << 26u);
    if (info.len_mismatch)
        dw2 |= (1u << 27u);
    if (info.deamsdu_err)
        dw2 |= (1u << 28u);
    if (info.ampdu)
        dw2 |= (1u << 29u);
    if (info.amsdu)
        dw2 |= (1u << 30u);

    u32 dw3 =
        static_cast<u32>(info.tid) | (static_cast<u32>(info.seq_num) << 4u) | (static_cast<u32>(info.frag_num) << 16u);
    if (info.unicast_to_me)
        dw3 |= (1u << 24u);
    if (info.multicast)
        dw3 |= (1u << 25u);
    if (info.broadcast)
        dw3 |= (1u << 26u);

    const u32 dw4 = info.timestamp_low;
    const u32 dw5 = static_cast<u32>(static_cast<u8>(info.rssi0_dbm)) |
                    (static_cast<u32>(static_cast<u8>(info.rssi1_dbm)) << 8u) | (static_cast<u32>(info.snr) << 16u) |
                    (static_cast<u32>(info.rx_rate_mode) << 24u);

    PutLe32(out_buf + 0u, dw0);
    PutLe32(out_buf + 4u, dw1);
    PutLe32(out_buf + 8u, dw2);
    PutLe32(out_buf + 12u, dw3);
    PutLe32(out_buf + 16u, dw4);
    PutLe32(out_buf + 20u, dw5);
    if (ext_bytes + pad_bytes > 0u)
        ZeroBytes(out_buf + kMtRxdNormalBaseBytes, ext_bytes + pad_bytes);

    *out_header_bytes = header_bytes;
    return MtWfdmaStatus::Ok;
}

MtWfdmaStatus MtRxdTxsEncode(const MtTxsEntry* entries, u32 entry_count, u8* out_buf, u32 out_capacity, u32* out_bytes)
{
    if (out_bytes != nullptr)
        *out_bytes = 0u;
    if (entries == nullptr || out_buf == nullptr || out_bytes == nullptr || entry_count == 0u ||
        entry_count > kMtRxdMaxTxsEntries)
    {
        return MtWfdmaStatus::InvalidArgument;
    }

    const u32 total_bytes = 4u + entry_count * kMtRxdTxsEntryBytes;
    if (out_capacity < total_bytes)
        return MtWfdmaStatus::BufferTooSmall;

    const u32 dw0 =
        (total_bytes & 0xFFFFu) | ((entry_count & 0x1Fu) << 16u) | (static_cast<u32>(MtRxdPktType::Txs) << 27u);
    PutLe32(out_buf, dw0);

    for (u32 i = 0; i < entry_count; ++i)
    {
        const MtTxsEntry& e = entries[i];
        if (e.wlan_idx > 0x0FFFu || e.seq_num > 0x0FFFu || e.txs_format > 31u)
            return MtWfdmaStatus::InvalidArgument;

        u8* dst = out_buf + 4u + i * kMtRxdTxsEntryBytes;
        ZeroBytes(dst, kMtRxdTxsEntryBytes);

        u32 edw0 = static_cast<u32>(e.tx_rate) | (static_cast<u32>(e.tx_count) << 16u) |
                   (static_cast<u32>(e.txs_format) << 27u);
        if (e.ack_error)
            edw0 |= (1u << 24u);
        if (e.mpdu_retry_limit)
            edw0 |= (1u << 25u);
        if (e.tx_ok)
            edw0 |= (1u << 26u);

        const u32 edw1 = e.timestamp;
        const u32 edw2 =
            static_cast<u32>(e.wlan_idx) | (static_cast<u32>(e.pid) << 16u) | (static_cast<u32>(e.tid) << 24u);
        const u32 edw3 = static_cast<u32>(e.seq_num) | (static_cast<u32>(e.tx_time_us) << 16u);

        PutLe32(dst + 0u, edw0);
        PutLe32(dst + 4u, edw1);
        PutLe32(dst + 8u, edw2);
        PutLe32(dst + 12u, edw3);
    }

    *out_bytes = total_bytes;
    return MtWfdmaStatus::Ok;
}

MtWfdmaStatus MtRxdRxvEncode(const MtRxvInfo& info, u8* out_buf, u32 out_capacity, u32* out_bytes)
{
    if (out_bytes != nullptr)
        *out_bytes = 0u;
    if (out_buf == nullptr || out_bytes == nullptr || info.bw > 15u || info.nss > 15u)
        return MtWfdmaStatus::InvalidArgument;

    constexpr u32 kTotalBytes = 4u + kMtRxdRxvBytes;
    if (out_capacity < kTotalBytes)
        return MtWfdmaStatus::BufferTooSmall;

    const u32 dw0 = (kTotalBytes & 0xFFFFu) | (1u << 16u) | (static_cast<u32>(MtRxdPktType::Rxv) << 27u);
    const u32 dw1 = static_cast<u32>(info.rcpi0) | (static_cast<u32>(info.rcpi1) << 8u) |
                    (static_cast<u32>(info.tx_mode) << 16u) | (static_cast<u32>(info.mcs) << 24u);
    const u32 dw2 = static_cast<u32>(info.bw) | (static_cast<u32>(info.nss) << 4u) |
                    (static_cast<u32>(info.gi_ltf) << 8u) | (static_cast<u32>(info.channel) << 16u);
    const u32 dw3 = info.rx_airtime_us;

    PutLe32(out_buf + 0u, dw0);
    PutLe32(out_buf + 4u, dw1);
    PutLe32(out_buf + 8u, dw2);
    PutLe32(out_buf + 12u, dw3);
    PutLe32(out_buf + 16u, 0u);

    *out_bytes = kTotalBytes;
    return MtWfdmaStatus::Ok;
}

MtWfdmaStatus MtRxdParse(MtConnacGen gen, const u8* buf, u32 buf_len, MtRxdParsed* out_parsed)
{
    if (out_parsed != nullptr)
        *out_parsed = {};
    if (buf == nullptr || out_parsed == nullptr)
        return MtWfdmaStatus::InvalidArgument;
    if (gen != MtConnacGen::Connac2 && gen != MtConnacGen::Connac3)
        return MtWfdmaStatus::InvalidArgument;
    if (buf_len < 4u)
        return MtWfdmaStatus::FrameTruncated;

    const u32 dw0 = ReadLe32(buf);
    const u16 total_bytes = static_cast<u16>(dw0 & 0xFFFFu);
    const u8 raw_type = static_cast<u8>((dw0 >> 27u) & 0x1Fu);
    if (total_bytes < 4u || total_bytes > buf_len)
        return MtWfdmaStatus::FrameTruncated;

    MtRxdParsed staged = {};
    staged.pkt_type = static_cast<MtRxdPktType>(raw_type);
    staged.total_bytes = total_bytes;

    if (staged.pkt_type == MtRxdPktType::Normal || staged.pkt_type == MtRxdPktType::NormalMcu)
    {
        if (total_bytes < kMtRxdNormalBaseBytes)
            return MtWfdmaStatus::FrameTruncated;

        const u32 dw1 = ReadLe32(buf + 4u);
        const u32 dw2 = ReadLe32(buf + 8u);
        const u32 dw3 = ReadLe32(buf + 12u);
        const u32 dw4 = ReadLe32(buf + 16u);
        const u32 dw5 = ReadLe32(buf + 20u);

        const u16 wlan_raw = static_cast<u16>(dw1 & 0x0FFFu);
        if (gen == MtConnacGen::Connac2 && wlan_raw > 0x03FFu)
            return MtWfdmaStatus::MalformedDescriptor;

        const u8 group_mask = static_cast<u8>((dw1 >> 16u) & 0x1Fu);
        const bool hdr_offset_2b = (dw1 & (1u << 21u)) != 0u;
        const u32 payload_offset =
            kMtRxdNormalBaseBytes + MtRxdGroupExtensionBytes(group_mask) + (hdr_offset_2b ? 2u : 0u);
        if (payload_offset > total_bytes)
            return MtWfdmaStatus::FrameTruncated;

        MtRxdNormalInfo& n = staged.normal;
        n.rx_byte_count = total_bytes;
        n.wlan_idx = wlan_raw;
        n.group_mask = group_mask;
        n.hdr_offset_2b = hdr_offset_2b;
        n.band_idx = static_cast<u8>((dw1 >> 26u) & 0x3u);
        n.sec_mode = static_cast<u8>((dw1 >> 28u) & 0xFu);

        n.bssid = static_cast<u8>(dw2 & 0x3Fu);
        n.hdr_trans = (dw2 & (1u << 7u)) != 0u;
        n.channel = static_cast<u8>((dw2 >> 8u) & 0xFFu);
        n.mac_hdr_len = static_cast<u8>((dw2 >> 16u) & 0xFFu);
        n.fcs_err = (dw2 & (1u << 24u)) != 0u;
        n.icv_err = (dw2 & (1u << 25u)) != 0u;
        n.tkip_mic_err = (dw2 & (1u << 26u)) != 0u;
        n.len_mismatch = (dw2 & (1u << 27u)) != 0u;
        n.deamsdu_err = (dw2 & (1u << 28u)) != 0u;
        n.ampdu = (dw2 & (1u << 29u)) != 0u;
        n.amsdu = (dw2 & (1u << 30u)) != 0u;

        n.tid = static_cast<u8>(dw3 & 0xFu);
        n.seq_num = static_cast<u16>((dw3 >> 4u) & 0x0FFFu);
        n.frag_num = static_cast<u8>((dw3 >> 16u) & 0xFu);
        n.unicast_to_me = (dw3 & (1u << 24u)) != 0u;
        n.multicast = (dw3 & (1u << 25u)) != 0u;
        n.broadcast = (dw3 & (1u << 26u)) != 0u;

        n.timestamp_low = dw4;
        n.rssi0_dbm = static_cast<i8>(dw5 & 0xFFu);
        n.rssi1_dbm = static_cast<i8>((dw5 >> 8u) & 0xFFu);
        n.snr = static_cast<u8>((dw5 >> 16u) & 0xFFu);
        n.rx_rate_mode = static_cast<u8>((dw5 >> 24u) & 0xFFu);
        n.payload_offset = payload_offset;
        n.payload_bytes = static_cast<u32>(total_bytes) - payload_offset;
    }
    else if (staged.pkt_type == MtRxdPktType::Txs)
    {
        const u32 count = (dw0 >> 16u) & 0x1Fu;
        if (count == 0u || count > kMtRxdMaxTxsEntries)
            return MtWfdmaStatus::MalformedDescriptor;
        const u32 required_bytes = 4u + count * kMtRxdTxsEntryBytes;
        if (total_bytes < required_bytes)
            return MtWfdmaStatus::FrameTruncated;

        staged.txs_count = count;
        for (u32 i = 0; i < count; ++i)
        {
            const u8* src = buf + 4u + i * kMtRxdTxsEntryBytes;
            const u32 edw0 = ReadLe32(src + 0u);
            const u32 edw1 = ReadLe32(src + 4u);
            const u32 edw2 = ReadLe32(src + 8u);
            const u32 edw3 = ReadLe32(src + 12u);

            MtTxsEntry& e = staged.txs_entries[i];
            e.tx_rate = static_cast<u16>(edw0 & 0xFFFFu);
            e.tx_count = static_cast<u8>((edw0 >> 16u) & 0xFFu);
            e.ack_error = (edw0 & (1u << 24u)) != 0u;
            e.mpdu_retry_limit = (edw0 & (1u << 25u)) != 0u;
            e.tx_ok = (edw0 & (1u << 26u)) != 0u;
            e.txs_format = static_cast<u8>((edw0 >> 27u) & 0x1Fu);
            e.timestamp = edw1;
            e.wlan_idx = static_cast<u16>(edw2 & 0x0FFFu);
            e.pid = static_cast<u8>((edw2 >> 16u) & 0xFFu);
            e.tid = static_cast<u8>((edw2 >> 24u) & 0xFFu);
            e.seq_num = static_cast<u16>(edw3 & 0x0FFFu);
            e.tx_time_us = static_cast<u16>((edw3 >> 16u) & 0xFFFFu);
        }
    }
    else if (staged.pkt_type == MtRxdPktType::Rxv)
    {
        if (total_bytes < 4u + kMtRxdRxvBytes)
            return MtWfdmaStatus::FrameTruncated;

        const u32 dw1 = ReadLe32(buf + 4u);
        const u32 dw2 = ReadLe32(buf + 8u);
        const u32 dw3 = ReadLe32(buf + 12u);

        staged.rxv.rcpi0 = static_cast<u8>(dw1 & 0xFFu);
        staged.rxv.rcpi1 = static_cast<u8>((dw1 >> 8u) & 0xFFu);
        staged.rxv.tx_mode = static_cast<u8>((dw1 >> 16u) & 0xFFu);
        staged.rxv.mcs = static_cast<u8>((dw1 >> 24u) & 0xFFu);
        staged.rxv.bw = static_cast<u8>(dw2 & 0xFu);
        staged.rxv.nss = static_cast<u8>((dw2 >> 4u) & 0xFu);
        staged.rxv.gi_ltf = static_cast<u8>((dw2 >> 8u) & 0xFFu);
        staged.rxv.channel = static_cast<u8>((dw2 >> 16u) & 0xFFu);
        staged.rxv.rx_airtime_us = dw3;
    }
    else if (staged.pkt_type != MtRxdPktType::TxFreeNotify)
    {
        return MtWfdmaStatus::MalformedDescriptor;
    }

    *out_parsed = staged;
    return MtWfdmaStatus::Ok;
}

// ---------------------------------------------------------------------------
// MCU Command Envelopes & Firmware Scatter-Download Staging Engine
// ---------------------------------------------------------------------------

u32 MtCrc32(const u8* data, u32 length)
{
    if (data == nullptr || length == 0u)
        return 0u;
    return ~Crc32Update(0xFFFFFFFFu, data, length);
}

MtWfdmaStatus MtMcuBuildLegacyCommand(u8 cmd_id, u8 sequence, u8 destination, u8 set_query, const u8* payload,
                                      u16 payload_len, u8* out_buf, u32 out_capacity, u32* out_bytes)
{
    if (out_bytes != nullptr)
        *out_bytes = 0u;
    if (out_buf == nullptr || out_bytes == nullptr)
        return MtWfdmaStatus::InvalidArgument;
    if (payload_len > 0u && payload == nullptr)
        return MtWfdmaStatus::InvalidArgument;
    if (sequence == 0u || sequence > 15u || set_query == 2u || (destination != 0u && destination != 2u))
        return MtWfdmaStatus::InvalidArgument;

    const u32 total_bytes = kMtMcuLegacyHeaderBytes + static_cast<u32>(payload_len);
    if (total_bytes > 0xFFFFu)
        return MtWfdmaStatus::SegmentLengthInvalid;
    if (out_capacity < total_bytes)
        return MtWfdmaStatus::BufferTooSmall;

    ZeroBytes(out_buf, kMtMcuLegacyHeaderBytes);
    PutLe32(out_buf + 0u, McuHardwareDesc0(total_bytes, kMtMcuQueueCmd));
    PutLe32(out_buf + 4u, kMcuHardwareDesc1);
    PutLe16(out_buf + 32u, static_cast<u16>(total_bytes - 32u));
    PutLe16(out_buf + 34u, kMcuLegacyQueueId);
    out_buf[36] = cmd_id;
    out_buf[37] = kMcuPacketTypeId;
    out_buf[38] = set_query;
    out_buf[39] = sequence;
    out_buf[40] = 0u;
    out_buf[41] = 0u;
    out_buf[42] = destination;
    out_buf[43] = 0u;

    if (payload_len > 0u)
        CopyBytes(out_buf + kMtMcuLegacyHeaderBytes, payload, payload_len);

    *out_bytes = total_bytes;
    return MtWfdmaStatus::Ok;
}

MtWfdmaStatus MtMcuBuildUnifiedCommand(u16 cmd_id, u8 sequence, u8 options, const u8* payload, u16 payload_len,
                                       u8* out_buf, u32 out_capacity, u32* out_bytes)
{
    if (out_bytes != nullptr)
        *out_bytes = 0u;
    if (out_buf == nullptr || out_bytes == nullptr)
        return MtWfdmaStatus::InvalidArgument;
    if (payload_len > 0u && payload == nullptr)
        return MtWfdmaStatus::InvalidArgument;
    if (sequence == 0u || sequence > 15u || (options & ~0x7u) != 0u || (options & kMtMcuUniOptUniCmd) == 0u)
        return MtWfdmaStatus::InvalidArgument;

    const u32 total_bytes = kMtMcuUnifiedHeaderBytes + static_cast<u32>(payload_len);
    if (total_bytes > 0xFFFFu)
        return MtWfdmaStatus::SegmentLengthInvalid;
    if (out_capacity < total_bytes)
        return MtWfdmaStatus::BufferTooSmall;

    ZeroBytes(out_buf, kMtMcuUnifiedHeaderBytes);
    PutLe32(out_buf + 0u, McuHardwareDesc0(total_bytes, kMtMcuQueueCmd));
    PutLe32(out_buf + 4u, kMcuHardwareDesc1);
    PutLe16(out_buf + 32u, static_cast<u16>(total_bytes - 32u));
    PutLe16(out_buf + 34u, cmd_id);
    out_buf[36] = 0u;
    out_buf[37] = kMcuPacketTypeId;
    out_buf[38] = 0u;
    out_buf[39] = sequence;
    PutLe16(out_buf + 40u, 0u);
    out_buf[42] = 0u;
    out_buf[43] = options;

    if (payload_len > 0u)
        CopyBytes(out_buf + kMtMcuUnifiedHeaderBytes, payload, payload_len);

    *out_bytes = total_bytes;
    return MtWfdmaStatus::Ok;
}

MtWfdmaStatus MtMcuBuildPatchSemControl(bool acquire, u8 sequence, u8* out_buf, u32 out_capacity, u32* out_bytes)
{
    u8 payload[4] = {};
    PutLe32(payload, acquire ? kMtPatchSemGet : kMtPatchSemRelease);
    return MtMcuBuildLegacyCommand(kMcuCmdPatchSemControl, sequence, 0u, 1u, payload, static_cast<u16>(sizeof(payload)),
                                   out_buf, out_capacity, out_bytes);
}

MtWfdmaStatus MtMcuBuildPatchStartReq(u32 target_addr, u32 length, u32 data_mode, u8 sequence, u8* out_buf,
                                      u32 out_capacity, u32* out_bytes)
{
    if (target_addr == 0u || length == 0u)
    {
        if (out_bytes != nullptr)
            *out_bytes = 0u;
        return MtWfdmaStatus::InvalidArgument;
    }
    u8 payload[12] = {};
    PutLe32(payload + 0u, target_addr);
    PutLe32(payload + 4u, length);
    PutLe32(payload + 8u, data_mode);
    return MtMcuBuildLegacyCommand(kMcuCmdPatchStartReq, sequence, 0u, 1u, payload, static_cast<u16>(sizeof(payload)),
                                   out_buf, out_capacity, out_bytes);
}

MtWfdmaStatus MtMcuBuildPatchFinishReq(u8 sequence, u8* out_buf, u32 out_capacity, u32* out_bytes)
{
    u8 payload[4] = {};
    PutLe32(payload, 0u);
    return MtMcuBuildLegacyCommand(kMcuCmdPatchFinishReq, sequence, 0u, 1u, payload, static_cast<u16>(sizeof(payload)),
                                   out_buf, out_capacity, out_bytes);
}

MtWfdmaStatus MtMcuBuildTargetAddressLenReq(u32 target_addr, u32 length, u32 data_mode, u8 sequence, u8* out_buf,
                                            u32 out_capacity, u32* out_bytes)
{
    if (target_addr == 0u || length == 0u)
    {
        if (out_bytes != nullptr)
            *out_bytes = 0u;
        return MtWfdmaStatus::InvalidArgument;
    }
    u8 payload[12] = {};
    PutLe32(payload + 0u, target_addr);
    PutLe32(payload + 4u, length);
    PutLe32(payload + 8u, data_mode);
    return MtMcuBuildLegacyCommand(kMcuCmdTargetAddressLenReq, sequence, 0u, 1u, payload,
                                   static_cast<u16>(sizeof(payload)), out_buf, out_capacity, out_bytes);
}

MtWfdmaStatus MtMcuBuildFwStartReq(u32 start_override_addr, bool use_override, u8 sequence, u8* out_buf,
                                   u32 out_capacity, u32* out_bytes)
{
    if (use_override && start_override_addr == 0u)
    {
        if (out_bytes != nullptr)
            *out_bytes = 0u;
        return MtWfdmaStatus::InvalidArgument;
    }
    u8 payload[8] = {};
    PutLe32(payload + 0u, use_override ? 1u : 0u);
    PutLe32(payload + 4u, use_override ? start_override_addr : 0u);
    return MtMcuBuildLegacyCommand(kMcuCmdFwStartReq, sequence, 0u, 1u, payload, static_cast<u16>(sizeof(payload)),
                                   out_buf, out_capacity, out_bytes);
}

MtWfdmaStatus MtMcuBuildFwScatterPacket(const u8* chunk_data, u32 chunk_len, u8* out_buf, u32 out_capacity,
                                        u32* out_bytes)
{
    if (out_bytes != nullptr)
        *out_bytes = 0u;
    if (chunk_data == nullptr || out_buf == nullptr || out_bytes == nullptr)
        return MtWfdmaStatus::InvalidArgument;
    if (chunk_len == 0u || chunk_len > kMtFwScatterChunkMaxBytes)
        return MtWfdmaStatus::SegmentLengthInvalid;

    const u32 total_bytes = kMtMcuFwdlScatterHeaderBytes + chunk_len;
    if (out_capacity < total_bytes)
        return MtWfdmaStatus::BufferTooSmall;

    ZeroBytes(out_buf, kMtMcuFwdlScatterHeaderBytes);
    PutLe32(out_buf + 0u, McuHardwareDesc0(total_bytes, kMtMcuQueueFwdl));
    PutLe32(out_buf + 4u, kMcuHardwareDesc1);
    CopyBytes(out_buf + kMtMcuFwdlScatterHeaderBytes, chunk_data, chunk_len);
    *out_bytes = total_bytes;
    return MtWfdmaStatus::Ok;
}

MtWfdmaStatus MtFwBuildStagingPlan(Mt76Family family, const u8* rom_patch, u32 rom_patch_size, const u8* wifi_ram,
                                   u32 wifi_ram_size, MtFwScatterChunk* out_chunks, u32 max_chunks,
                                   MtFwStagingPlan* out_plan)
{
    if (out_plan != nullptr)
        *out_plan = {};
    if (rom_patch == nullptr || wifi_ram == nullptr || out_chunks == nullptr || out_plan == nullptr || max_chunks == 0u)
        return MtWfdmaStatus::InvalidArgument;
    if (!Mt76FamilyHasPreflightProfile(family))
        return MtWfdmaStatus::InvalidArgument;

    mt7921::FirmwareSummary patch_summary = {};
    if (mt7921::ValidateFirmwareContainer(mt7921::FirmwareKind::RomPatch, rom_patch, rom_patch_size, &patch_summary) !=
        mt7921::Status::Ok)
    {
        return MtWfdmaStatus::FirmwareInvalid;
    }

    mt7921::FirmwareSummary ram_summary = {};
    if (mt7921::ValidateFirmwareContainer(mt7921::FirmwareKind::WifiRam, wifi_ram, wifi_ram_size, &ram_summary) !=
        mt7921::Status::Ok)
    {
        return MtWfdmaStatus::FirmwareInvalid;
    }

    if (patch_summary.requires_encrypted_download || ram_summary.requires_encrypted_download)
        return MtWfdmaStatus::FirmwareInvalid;

    mt7921::FirmwareRegionDescriptor patch_regions[kMaxFirmwareRegions] = {};
    mt7921::FirmwareRegionDescriptor ram_regions[kMaxFirmwareRegions] = {};
    u32 patch_region_count = 0u;
    u32 ram_region_count = 0u;

    if (mt7921::ExtractFirmwareRegions(mt7921::FirmwareKind::RomPatch, rom_patch, rom_patch_size, patch_regions,
                                       kMaxFirmwareRegions, &patch_region_count) != mt7921::Status::Ok)
    {
        return MtWfdmaStatus::FirmwareInvalid;
    }
    if (mt7921::ExtractFirmwareRegions(mt7921::FirmwareKind::WifiRam, wifi_ram, wifi_ram_size, ram_regions,
                                       kMaxFirmwareRegions, &ram_region_count) != mt7921::Status::Ok)
    {
        return MtWfdmaStatus::FirmwareInvalid;
    }

    u32 chunk_cursor = 0u;
    u32 patch_chunks = 0u;
    u32 patch_crc = 0xFFFFFFFFu;

    for (u32 r = 0; r < patch_region_count; ++r)
    {
        const mt7921::FirmwareRegionDescriptor& reg = patch_regions[r];
        if (!reg.downloadable)
            continue;

        u32 offset_in_region = 0u;
        u16 chunk_idx = 0u;
        while (offset_in_region < reg.payload_bytes)
        {
            if (chunk_cursor >= max_chunks)
                return MtWfdmaStatus::ChunkOverflow;

            const u32 rem = reg.payload_bytes - offset_in_region;
            const u32 chunk_len = (rem > kMtFwScatterChunkMaxBytes) ? kMtFwScatterChunkMaxBytes : rem;
            const u32 file_off = reg.file_offset + offset_in_region;
            const u32 chip_addr = reg.target_address + offset_in_region;

            MtFwScatterChunk chunk = {};
            chunk.stage = MtFwStageKind::RomPatch;
            chunk.region_index = static_cast<u16>(r);
            chunk.chunk_index_in_region = chunk_idx;
            chunk.file_offset = file_off;
            chunk.chip_target_addr = chip_addr;
            chunk.length = chunk_len;
            chunk.data_mode = reg.data_mode;
            chunk.crc32 = MtCrc32(rom_patch + file_off, chunk_len);
            chunk.is_region_first = (offset_in_region == 0u);
            chunk.is_region_last = (offset_in_region + chunk_len == reg.payload_bytes);

            patch_crc = Crc32Update(patch_crc, rom_patch + file_off, chunk_len);
            out_chunks[chunk_cursor] = chunk;
            ++chunk_cursor;
            ++patch_chunks;
            ++chunk_idx;
            offset_in_region += chunk_len;
        }
    }

    u32 ram_chunks = 0u;
    u32 ram_download_bytes = 0u;
    u32 ram_crc = 0xFFFFFFFFu;

    for (u32 r = 0; r < ram_region_count; ++r)
    {
        const mt7921::FirmwareRegionDescriptor& reg = ram_regions[r];
        if (!reg.downloadable)
            continue;

        u32 offset_in_region = 0u;
        u16 chunk_idx = 0u;
        while (offset_in_region < reg.payload_bytes)
        {
            if (chunk_cursor >= max_chunks)
                return MtWfdmaStatus::ChunkOverflow;

            const u32 rem = reg.payload_bytes - offset_in_region;
            const u32 chunk_len = (rem > kMtFwScatterChunkMaxBytes) ? kMtFwScatterChunkMaxBytes : rem;
            const u32 file_off = reg.file_offset + offset_in_region;
            const u32 chip_addr = reg.target_address + offset_in_region;

            MtFwScatterChunk chunk = {};
            chunk.stage = MtFwStageKind::WifiRam;
            chunk.region_index = static_cast<u16>(r);
            chunk.chunk_index_in_region = chunk_idx;
            chunk.file_offset = file_off;
            chunk.chip_target_addr = chip_addr;
            chunk.length = chunk_len;
            chunk.data_mode = reg.data_mode;
            chunk.crc32 = MtCrc32(wifi_ram + file_off, chunk_len);
            chunk.is_region_first = (offset_in_region == 0u);
            chunk.is_region_last = (offset_in_region + chunk_len == reg.payload_bytes);

            ram_crc = Crc32Update(ram_crc, wifi_ram + file_off, chunk_len);
            out_chunks[chunk_cursor] = chunk;
            ++chunk_cursor;
            ++ram_chunks;
            ++chunk_idx;
            offset_in_region += chunk_len;
            ram_download_bytes += chunk_len;
        }
    }

    MtFwStagingPlan plan = {};
    plan.family = family;
    plan.wfdma_version = (family == Mt76Family::Mt7925) ? MtWfdmaVersion::V3 : MtWfdmaVersion::V2;
    plan.rom_patch_region_count = patch_summary.region_count;
    plan.rom_patch_chunk_count = patch_chunks;
    plan.rom_patch_payload_bytes = patch_summary.payload_bytes;
    plan.rom_patch_crc32 = (patch_summary.payload_bytes > 0u) ? ~patch_crc : 0u;
    plan.wifi_ram_region_count = ram_summary.region_count;
    plan.wifi_ram_download_region_count = ram_summary.download_region_count;
    plan.wifi_ram_chunk_count = ram_chunks;
    plan.wifi_ram_payload_bytes = ram_download_bytes;
    plan.wifi_ram_crc32 = (ram_download_bytes > 0u) ? ~ram_crc : 0u;
    plan.total_chunk_count = chunk_cursor;
    // Control sequence: PATCH_SEM(GET) + PATCH_START*R_patch + PATCH_FINISH +
    // PATCH_SEM(RELEASE) + TARGET_ADDRESS_LEN*R_ram_dl + FW_START.
    plan.total_mcu_control_cmds = 4u + patch_summary.region_count + ram_summary.download_region_count;
    plan.start_override_address = ram_summary.start_override_address;
    plan.has_start_override = (ram_summary.start_override_address != 0u);
    plan.live_mmio_gated = true;

    *out_plan = plan;
    return MtWfdmaStatus::Ok;
}

MtWfdmaStatus MtFwVerifyChunkCrc(const MtFwScatterChunk& chunk, const u8* source_blob, u32 source_blob_size)
{
    if (source_blob == nullptr)
        return MtWfdmaStatus::InvalidArgument;
    if (chunk.length == 0u || chunk.length > kMtFwScatterChunkMaxBytes)
        return MtWfdmaStatus::SegmentLengthInvalid;
    if (chunk.file_offset > source_blob_size || chunk.length > source_blob_size - chunk.file_offset)
        return MtWfdmaStatus::FirmwareInvalid;

    const u32 actual_crc = MtCrc32(source_blob + chunk.file_offset, chunk.length);
    if (actual_crc != chunk.crc32)
        return MtWfdmaStatus::CrcMismatch;
    return MtWfdmaStatus::Ok;
}

MtWfdmaStatus MtFwExecuteLiveHardwareStage(Mt76Family family)
{
    // [HW-GATED] Zero BAR0 MMIO writes on unverified silicon.
    (void)family;
    return MtWfdmaStatus::HardwareGated;
}

} // namespace duetos::drivers::net
