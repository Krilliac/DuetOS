#include "drivers/net/rtw89_dma.h"

namespace duetos::drivers::net::rtw89
{

namespace
{

constexpr u64 kU64Max = ~0ull;
constexpr u64 kU32Space = 0x100000000ull;

bool IsPowerOfTwoU32(u32 v)
{
    return v != 0u && (v & (v - 1u)) == 0u;
}

bool IsPowerOfTwoU64(u64 v)
{
    return v != 0ull && (v & (v - 1ull)) == 0ull;
}

bool AddOverflowsU64(u64 a, u64 b)
{
    return b > kU64Max - a;
}

u16 ReadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u));
}

u32 ReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

void WriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void CopyBytes(u8* dst, const u8* src, u32 len)
{
    for (u32 i = 0; i < len; ++i)
        dst[i] = src[i];
}

void ZeroBytes(u8* dst, u64 len)
{
    for (u64 i = 0; i < len; ++i)
        dst[i] = 0u;
}

bool IsZeroBytes(const u8* src, u32 len)
{
    for (u32 i = 0; i < len; ++i)
    {
        if (src[i] != 0u)
            return false;
    }
    return true;
}

bool QselValid(Rtw89TxQsel qsel)
{
    switch (qsel)
    {
    case Rtw89TxQsel::Be:
    case Rtw89TxQsel::Bk:
    case Rtw89TxQsel::Vi:
    case Rtw89TxQsel::Vo:
    case Rtw89TxQsel::Mgmt:
    case Rtw89TxQsel::High:
    case Rtw89TxQsel::FwCmd:
        return true;
    default:
        return false;
    }
}

bool CategoryValid(u8 cat)
{
    return cat <= static_cast<u8>(Rtw89H2cCategory::Outsrc);
}

bool SectionKindValid(u8 kind)
{
    return kind == static_cast<u8>(Rtw89FwSectionKind::Dmem) || kind == static_cast<u8>(Rtw89FwSectionKind::Imem) ||
           kind == static_cast<u8>(Rtw89FwSectionKind::Emem);
}

bool FwTypeValid(u8 fw_type)
{
    return fw_type <= static_cast<u8>(Rtw89FwType::Bbmcu);
}

u32 Crc32Update(u32 crc, const u8* data, u64 length)
{
    for (u64 i = 0; i < length; ++i)
    {
        crc ^= static_cast<u32>(data[i]);
        for (u32 bit = 0; bit < 8u; ++bit)
        {
            const u32 poly = (crc & 1u) != 0u ? 0xEDB88320u : 0u;
            crc = (crc >> 1u) ^ poly;
        }
    }
    return crc;
}

Rtw89Status LatchFailure(Rtw89PreflightContract* contract, Rtw89Status status)
{
    if (contract != nullptr)
    {
        contract->phase = Rtw89PreflightPhase::Failed;
        contract->last_status = status;
        contract->hw_mmio_allowed = false;
    }
    return status;
}

Rtw89Status ValidateRingGeometry(Rtw89RingKind kind, u64 dma_base, u32 capacity, u64* out_ring_bytes)
{
    if (out_ring_bytes != nullptr)
        *out_ring_bytes = 0ull;
    if (static_cast<u8>(kind) >= static_cast<u8>(Rtw89RingKind::Count))
        return Rtw89Status::RingConfigInvalid;
    if (!IsPowerOfTwoU32(capacity) || capacity < kMinRingEntries || capacity > kMaxRingEntries)
        return Rtw89Status::RingConfigInvalid;
    if (dma_base == 0ull || (dma_base & (kRingBaseAlignBytes - 1ull)) != 0ull)
        return Rtw89Status::AlignmentInvalid;

    const u64 desc_bytes = Rtw89RingKindIsTx(kind) ? static_cast<u64>(kTxbdBytes) : static_cast<u64>(kRxbdBytes);
    const u64 ring_bytes = static_cast<u64>(capacity) * desc_bytes;
    if (AddOverflowsU64(dma_base, ring_bytes))
        return Rtw89Status::AddressOverflow;

    if (out_ring_bytes != nullptr)
        *out_ring_bytes = ring_bytes;
    return Rtw89Status::Ok;
}

} // namespace

const char* Rtw89StatusName(Rtw89Status status)
{
    constexpr const char* kNames[] = {
        "ok",
        "invalid-argument",
        "unsupported-device",
        "wrong-pci-class",
        "wrong-bar",
        "bar-too-small",
        "address-overflow",
        "alignment-invalid",
        "ring-config-invalid",
        "ring-full",
        "ring-empty",
        "descriptor-invalid",
        "firmware-too-small",
        "firmware-too-large",
        "firmware-header-invalid",
        "firmware-section-count-invalid",
        "firmware-section-out-of-bounds",
        "firmware-section-overlap",
        "firmware-checksum-mismatch",
        "h2c-packet-invalid",
        "c2h-packet-invalid",
        "buffer-too-small",
        "ring-set-incomplete",
        "invalid-state-transition",
        "hw-gated",
    };
    static_assert(sizeof(kNames) / sizeof(kNames[0]) == static_cast<u32>(Rtw89Status::HwGated) + 1u,
                  "Rtw89StatusName table mismatch");
    const u32 idx = static_cast<u32>(status);
    if (idx >= sizeof(kNames) / sizeof(kNames[0]))
        return "unknown";
    return kNames[idx];
}

Rtw89Status Rtw89ChipFromPciId(u16 vendor_id, u16 device_id, Rtw89ChipInfo* out_info)
{
    if (out_info != nullptr)
        *out_info = {};
    if (out_info == nullptr)
        return Rtw89Status::InvalidArgument;
    if (vendor_id != kPciVendorRealtek)
        return Rtw89Status::UnsupportedDevice;

    switch (device_id)
    {
    case kPciDeviceRtl8852ae:
        *out_info = {
            kPciVendorRealtek,      device_id, Rtw89ChipGen::AxGen1, kRequiredBarIndex, 2u, false, false, "RTL8852AE",
            "rtw89/rtw8852a_fw.bin"};
        return Rtw89Status::Ok;
    case kPciDeviceRtl8852be:
        *out_info = {
            kPciVendorRealtek,        device_id, Rtw89ChipGen::AxGen1, kRequiredBarIndex, 2u, false, false, "RTL8852BE",
            "rtw89/rtw8852b_fw-1.bin"};
        return Rtw89Status::Ok;
    case kPciDeviceRtl8852ce:
        *out_info = {
            kPciVendorRealtek,      device_id, Rtw89ChipGen::AxGen1, kRequiredBarIndex, 2u, true, false, "RTL8852CE",
            "rtw89/rtw8852c_fw.bin"};
        return Rtw89Status::Ok;
    case kPciDeviceRtl8922ae:
        *out_info = {
            kPciVendorRealtek,      device_id, Rtw89ChipGen::BeGen2, kRequiredBarIndex, 2u, true, true, "RTL8922AE",
            "rtw89/rtw8922a_fw.bin"};
        return Rtw89Status::Ok;
    default:
        return Rtw89Status::UnsupportedDevice;
    }
}

Rtw89Status Rtw89TxbdEncode(const Rtw89TxbdParams& params, Rtw89Txbd* out_desc)
{
    if (out_desc != nullptr)
        *out_desc = {};
    if (out_desc == nullptr)
        return Rtw89Status::InvalidArgument;
    if (params.length == 0u || params.length > kMaxTxbdLen)
        return Rtw89Status::DescriptorInvalid;
    if (params.psb == 0u)
        return Rtw89Status::DescriptorInvalid;
    if ((params.flags & static_cast<u16>(~kTxbdFlagKnownMask)) != 0u)
        return Rtw89Status::DescriptorInvalid;
    if (params.dma_addr == 0ull || (params.dma_addr & (kBufferDmaAlignBytes - 1ull)) != 0ull)
        return Rtw89Status::AlignmentInvalid;
    if (AddOverflowsU64(params.dma_addr, static_cast<u64>(params.length)))
        return Rtw89Status::AddressOverflow;

    const u8 min_psb = Rtw89ComputePsb(params.length);
    if (params.psb < min_psb)
        return Rtw89Status::DescriptorInvalid;

    u32 w0 = static_cast<u32>(params.length) & kTxbdLenMask;
    w0 |= (static_cast<u32>(params.psb) & kTxbdPsbMask) << kTxbdPsbShift;
    if (params.ls)
        w0 |= kTxbdLsBit;
    w0 |= kTxbdDma64Bit;

    out_desc->dword0 = w0;
    out_desc->addr_lo = static_cast<u32>(params.dma_addr & 0xFFFFFFFFull);
    out_desc->addr_hi = static_cast<u32>(params.dma_addr >> 32u);
    out_desc->dword3 = static_cast<u32>(params.wp_seq) | (static_cast<u32>(params.flags) << 16u);
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89TxbdDecode(const Rtw89Txbd& desc, Rtw89TxbdParams* out_params)
{
    if (out_params != nullptr)
        *out_params = {};
    if (out_params == nullptr)
        return Rtw89Status::InvalidArgument;

    if ((desc.dword0 & kTxbdDma64Bit) == 0u)
        return Rtw89Status::DescriptorInvalid;
    // Reserved bits [29:24] and [15:14] must be zero.
    if ((desc.dword0 & 0x3F00C000u) != 0u)
        return Rtw89Status::DescriptorInvalid;

    const u16 length = static_cast<u16>(desc.dword0 & kTxbdLenMask);
    const u8 psb = static_cast<u8>((desc.dword0 >> kTxbdPsbShift) & kTxbdPsbMask);
    const u16 flags = static_cast<u16>((desc.dword3 >> 16u) & 0xFFFFu);
    const u64 dma_addr = static_cast<u64>(desc.addr_lo) | (static_cast<u64>(desc.addr_hi) << 32u);

    if (length == 0u || length > kMaxTxbdLen || psb == 0u || psb < Rtw89ComputePsb(length))
        return Rtw89Status::DescriptorInvalid;
    if ((flags & static_cast<u16>(~kTxbdFlagKnownMask)) != 0u)
        return Rtw89Status::DescriptorInvalid;
    if (dma_addr == 0ull || (dma_addr & (kBufferDmaAlignBytes - 1ull)) != 0ull)
        return Rtw89Status::AlignmentInvalid;
    if (AddOverflowsU64(dma_addr, static_cast<u64>(length)))
        return Rtw89Status::AddressOverflow;

    out_params->dma_addr = dma_addr;
    out_params->length = length;
    out_params->psb = psb;
    out_params->ls = (desc.dword0 & kTxbdLsBit) != 0u;
    out_params->wp_seq = static_cast<u16>(desc.dword3 & 0xFFFFu);
    out_params->flags = flags;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89TxwdEncode(const Rtw89TxwdParams& params, Rtw89Txwd* out_wd)
{
    if (out_wd != nullptr)
        *out_wd = {};
    if (out_wd == nullptr)
        return Rtw89Status::InvalidArgument;
    if (params.tx_pkt_size == 0u || params.tx_pkt_size > kMaxMpduBytes)
        return Rtw89Status::DescriptorInvalid;
    if (!QselValid(params.qsel) || params.mac_id > 127u || params.tid > 15u || params.sec_type > 15u ||
        params.sec_key_id > 3u || params.data_rate > 0x1FFu || params.data_bw > 3u || params.gi_ltf > 7u ||
        params.sw_seq > 0xFFFu || params.pkt_id > 0xFFFu || params.lifetime_sel > 7u || params.band_sel > 1u ||
        params.port_id > 7u)
    {
        return Rtw89Status::DescriptorInvalid;
    }

    u32 w0 = static_cast<u32>(params.tx_pkt_size);
    w0 |= static_cast<u32>(params.wp_offset) << 16u;
    w0 |= (static_cast<u32>(params.mac_id) & 0x7Fu) << 24u;
    if (params.hw_ssn_sel)
        w0 |= 1u << 31u;

    u32 w1 = static_cast<u32>(params.qsel) & 0x3Fu;
    w1 |= (static_cast<u32>(params.tid) & 0xFu) << 6u;
    if (params.wd_page)
        w1 |= 1u << 12u;
    if (params.disable_data_fb)
        w1 |= 1u << 13u;
    if (params.enable_hw_seq)
        w1 |= 1u << 14u;
    if (params.sec_en)
        w1 |= 1u << 15u;
    w1 |= (static_cast<u32>(params.sec_type) & 0xFu) << 16u;
    w1 |= (static_cast<u32>(params.sec_key_id) & 0x3u) << 20u;

    u32 w2 = static_cast<u32>(params.data_rate) & 0x1FFu;
    w2 |= (static_cast<u32>(params.data_bw) & 0x3u) << 10u;
    w2 |= (static_cast<u32>(params.gi_ltf) & 0x7u) << 12u;
    if (params.use_rate_sel)
        w2 |= 1u << 15u;
    w2 |= static_cast<u32>(params.max_agg_num) << 16u;
    if (params.agg_en)
        w2 |= 1u << 24u;

    u32 w3 = static_cast<u32>(params.sw_seq) & 0xFFFu;
    w3 |= (static_cast<u32>(params.pkt_id) & 0xFFFu) << 12u;
    w3 |= (static_cast<u32>(params.lifetime_sel) & 0x7u) << 24u;

    u32 w4 = static_cast<u32>(params.hdr_len);
    w4 |= (static_cast<u32>(params.band_sel) & 0x1u) << 16u;
    w4 |= (static_cast<u32>(params.port_id) & 0x7u) << 17u;

    out_wd->dword0 = w0;
    out_wd->dword1 = w1;
    out_wd->dword2 = w2;
    out_wd->dword3 = w3;
    out_wd->dword4 = w4;
    out_wd->dword5 = 0u;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89TxwdDecode(const Rtw89Txwd& wd, Rtw89TxwdParams* out_params)
{
    if (out_params != nullptr)
        *out_params = {};
    if (out_params == nullptr)
        return Rtw89Status::InvalidArgument;

    // Reserved bits must be zero.
    if ((wd.dword1 & 0xFFC00C00u) != 0u || (wd.dword2 & 0xFE000200u) != 0u || (wd.dword3 & 0xF8000000u) != 0u ||
        (wd.dword4 & 0xFFF0FF00u) != 0u || wd.dword5 != 0u)
    {
        return Rtw89Status::DescriptorInvalid;
    }

    const u16 pkt_size = static_cast<u16>(wd.dword0 & 0xFFFFu);
    const auto qsel = static_cast<Rtw89TxQsel>(wd.dword1 & 0x3Fu);
    if (pkt_size == 0u || pkt_size > kMaxMpduBytes || !QselValid(qsel))
        return Rtw89Status::DescriptorInvalid;

    out_params->tx_pkt_size = pkt_size;
    out_params->wp_offset = static_cast<u8>((wd.dword0 >> 16u) & 0xFFu);
    out_params->mac_id = static_cast<u8>((wd.dword0 >> 24u) & 0x7Fu);
    out_params->hw_ssn_sel = (wd.dword0 & (1u << 31u)) != 0u;
    out_params->qsel = qsel;
    out_params->tid = static_cast<u8>((wd.dword1 >> 6u) & 0xFu);
    out_params->wd_page = (wd.dword1 & (1u << 12u)) != 0u;
    out_params->disable_data_fb = (wd.dword1 & (1u << 13u)) != 0u;
    out_params->enable_hw_seq = (wd.dword1 & (1u << 14u)) != 0u;
    out_params->sec_en = (wd.dword1 & (1u << 15u)) != 0u;
    out_params->sec_type = static_cast<u8>((wd.dword1 >> 16u) & 0xFu);
    out_params->sec_key_id = static_cast<u8>((wd.dword1 >> 20u) & 0x3u);
    out_params->data_rate = static_cast<u16>(wd.dword2 & 0x1FFu);
    out_params->data_bw = static_cast<u8>((wd.dword2 >> 10u) & 0x3u);
    out_params->gi_ltf = static_cast<u8>((wd.dword2 >> 12u) & 0x7u);
    out_params->use_rate_sel = (wd.dword2 & (1u << 15u)) != 0u;
    out_params->max_agg_num = static_cast<u8>((wd.dword2 >> 16u) & 0xFFu);
    out_params->agg_en = (wd.dword2 & (1u << 24u)) != 0u;
    out_params->sw_seq = static_cast<u16>(wd.dword3 & 0xFFFu);
    out_params->pkt_id = static_cast<u16>((wd.dword3 >> 12u) & 0xFFFu);
    out_params->lifetime_sel = static_cast<u8>((wd.dword3 >> 24u) & 0x7u);
    out_params->hdr_len = static_cast<u8>(wd.dword4 & 0xFFu);
    out_params->band_sel = static_cast<u8>((wd.dword4 >> 16u) & 0x1u);
    out_params->port_id = static_cast<u8>((wd.dword4 >> 17u) & 0x7u);
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89RxbdEncode(const Rtw89RxbdParams& params, Rtw89Rxbd* out_desc)
{
    if (out_desc != nullptr)
        *out_desc = {};
    if (out_desc == nullptr)
        return Rtw89Status::InvalidArgument;
    if (params.buf_size < kMinRxBufBytes || params.buf_size > kMaxRxBufBytes)
        return Rtw89Status::DescriptorInvalid;
    if (params.rx_pkt_len > params.buf_size)
        return Rtw89Status::DescriptorInvalid;
    if ((params.status_flags & static_cast<u16>(~kRxbdFlagKnownMask)) != 0u)
        return Rtw89Status::DescriptorInvalid;
    if (params.dma_addr == 0ull || (params.dma_addr & (kBufferDmaAlignBytes - 1ull)) != 0ull)
        return Rtw89Status::AlignmentInvalid;
    if (AddOverflowsU64(params.dma_addr, static_cast<u64>(params.buf_size)))
        return Rtw89Status::AddressOverflow;

    u32 w0 = static_cast<u32>(params.buf_size) & kRxbdBufSizeMask;
    if (params.fs)
        w0 |= kRxbdFsBit;
    if (params.ls)
        w0 |= kRxbdLsBit;
    w0 |= (static_cast<u32>(params.rx_pkt_len) & kRxbdPktLenMask) << kRxbdPktLenShift;
    if (params.crc32_err)
        w0 |= kRxbdCrc32ErrBit;
    if (params.icv_err)
        w0 |= kRxbdIcvErrBit;

    out_desc->dword0 = w0;
    out_desc->addr_lo = static_cast<u32>(params.dma_addr & 0xFFFFFFFFull);
    out_desc->addr_hi = static_cast<u32>(params.dma_addr >> 32u);
    out_desc->dword3 = static_cast<u32>(params.tag) | (static_cast<u32>(params.status_flags) << 16u);
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89RxbdDecode(const Rtw89Rxbd& desc, Rtw89RxbdParams* out_params)
{
    if (out_params != nullptr)
        *out_params = {};
    if (out_params == nullptr)
        return Rtw89Status::InvalidArgument;

    const u16 buf_size = static_cast<u16>(desc.dword0 & kRxbdBufSizeMask);
    const u16 rx_pkt_len = static_cast<u16>((desc.dword0 >> kRxbdPktLenShift) & kRxbdPktLenMask);
    const u16 status_flags = static_cast<u16>((desc.dword3 >> 16u) & 0xFFFFu);
    const u64 dma_addr = static_cast<u64>(desc.addr_lo) | (static_cast<u64>(desc.addr_hi) << 32u);

    if (buf_size < kMinRxBufBytes || buf_size > kMaxRxBufBytes)
        return Rtw89Status::DescriptorInvalid;
    if (rx_pkt_len > buf_size)
        return Rtw89Status::DescriptorInvalid;
    if ((status_flags & static_cast<u16>(~kRxbdFlagKnownMask)) != 0u)
        return Rtw89Status::DescriptorInvalid;
    if (dma_addr == 0ull || (dma_addr & (kBufferDmaAlignBytes - 1ull)) != 0ull)
        return Rtw89Status::AlignmentInvalid;
    if (AddOverflowsU64(dma_addr, static_cast<u64>(buf_size)))
        return Rtw89Status::AddressOverflow;

    out_params->dma_addr = dma_addr;
    out_params->buf_size = buf_size;
    out_params->rx_pkt_len = rx_pkt_len;
    out_params->fs = (desc.dword0 & kRxbdFsBit) != 0u;
    out_params->ls = (desc.dword0 & kRxbdLsBit) != 0u;
    out_params->crc32_err = (desc.dword0 & kRxbdCrc32ErrBit) != 0u;
    out_params->icv_err = (desc.dword0 & kRxbdIcvErrBit) != 0u;
    out_params->tag = static_cast<u16>(desc.dword3 & 0xFFFFu);
    out_params->status_flags = status_flags;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89RxwdEncode(const Rtw89RxwdMeta& meta, Rtw89Rxwd* out_wd)
{
    if (out_wd != nullptr)
        *out_wd = {};
    if (out_wd == nullptr)
        return Rtw89Status::InvalidArgument;
    if (meta.pkt_size == 0u || meta.pkt_size > kMaxRxBufBytes || meta.shift_bytes > 3u ||
        (meta.drv_info_bytes % 8u) != 0u || (meta.drv_info_bytes / 8u) > 15u || meta.data_rate > 0x1FFu ||
        meta.gi_ltf > 7u || meta.bw > 7u || meta.tid > 15u || meta.seq_num > 0xFFFu || meta.frag_num > 15u ||
        meta.rssi_dbm < -110 || meta.rssi_dbm > 17 || meta.sec_type > 15u || meta.ppdu_type > 15u || meta.band > 1u ||
        meta.bssid_cam_idx > 127u)
    {
        return Rtw89Status::DescriptorInvalid;
    }

    const u32 rssi_raw = static_cast<u32>((static_cast<i32>(meta.rssi_dbm) + 110) * 2);

    u32 w0 = static_cast<u32>(meta.pkt_size) & 0x3FFFu;
    if (meta.long_rxdesc)
        w0 |= 1u << 14u;
    w0 |= (static_cast<u32>(meta.shift_bytes) & 0x3u) << 16u;
    w0 |= (static_cast<u32>(meta.drv_info_bytes / 8u) & 0xFu) << 18u;
    if (meta.is_c2h)
        w0 |= 1u << 22u;
    if (meta.crc32_err)
        w0 |= 1u << 23u;
    if (meta.icv_err)
        w0 |= 1u << 24u;
    if (meta.phy_status)
        w0 |= 1u << 25u;

    u32 w1 = static_cast<u32>(meta.data_rate) & 0x1FFu;
    w1 |= (static_cast<u32>(meta.gi_ltf) & 0x7u) << 9u;
    w1 |= (static_cast<u32>(meta.bw) & 0x7u) << 12u;
    w1 |= static_cast<u32>(meta.mac_id) << 16u;
    w1 |= (static_cast<u32>(meta.tid) & 0xFu) << 24u;

    u32 w2 = static_cast<u32>(meta.seq_num) & 0xFFFu;
    w2 |= (static_cast<u32>(meta.frag_num) & 0xFu) << 12u;
    w2 |= (rssi_raw & 0xFFu) << 16u;
    w2 |= static_cast<u32>(meta.channel) << 24u;

    u32 w4 = static_cast<u32>(meta.sec_type) & 0xFu;
    if (meta.decrypted)
        w4 |= 1u << 4u;
    w4 |= (static_cast<u32>(meta.ppdu_type) & 0xFu) << 8u;
    w4 |= (static_cast<u32>(meta.band) & 0x1u) << 12u;

    u32 w5 = meta.addr_cam_hit ? 1u : 0u;
    w5 |= (static_cast<u32>(meta.bssid_cam_idx) & 0x7Fu) << 1u;

    out_wd->dword0 = w0;
    out_wd->dword1 = w1;
    out_wd->dword2 = w2;
    out_wd->dword3 = meta.freerun_cnt;
    out_wd->dword4 = w4;
    out_wd->dword5 = w5;
    out_wd->dword6 = 0u;
    out_wd->dword7 = 0u;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89RxwdDecode(const Rtw89Rxwd& wd, Rtw89RxwdMeta* out_meta)
{
    if (out_meta != nullptr)
        *out_meta = {};
    if (out_meta == nullptr)
        return Rtw89Status::InvalidArgument;

    const u16 pkt_size = static_cast<u16>(wd.dword0 & 0x3FFFu);
    if (pkt_size == 0u || pkt_size > kMaxRxBufBytes)
        return Rtw89Status::DescriptorInvalid;

    const u32 rssi_raw = (wd.dword2 >> 16u) & 0xFFu;
    out_meta->pkt_size = pkt_size;
    out_meta->long_rxdesc = (wd.dword0 & (1u << 14u)) != 0u;
    out_meta->shift_bytes = static_cast<u8>((wd.dword0 >> 16u) & 0x3u);
    out_meta->drv_info_bytes = static_cast<u8>(((wd.dword0 >> 18u) & 0xFu) * 8u);
    out_meta->is_c2h = (wd.dword0 & (1u << 22u)) != 0u;
    out_meta->crc32_err = (wd.dword0 & (1u << 23u)) != 0u;
    out_meta->icv_err = (wd.dword0 & (1u << 24u)) != 0u;
    out_meta->phy_status = (wd.dword0 & (1u << 25u)) != 0u;
    out_meta->data_rate = static_cast<u16>(wd.dword1 & 0x1FFu);
    out_meta->gi_ltf = static_cast<u8>((wd.dword1 >> 9u) & 0x7u);
    out_meta->bw = static_cast<u8>((wd.dword1 >> 12u) & 0x7u);
    out_meta->mac_id = static_cast<u8>((wd.dword1 >> 16u) & 0xFFu);
    out_meta->tid = static_cast<u8>((wd.dword1 >> 24u) & 0xFu);
    out_meta->seq_num = static_cast<u16>(wd.dword2 & 0xFFFu);
    out_meta->frag_num = static_cast<u8>((wd.dword2 >> 12u) & 0xFu);
    out_meta->rssi_dbm = static_cast<i16>(static_cast<i32>(rssi_raw / 2u) - 110);
    out_meta->channel = static_cast<u8>((wd.dword2 >> 24u) & 0xFFu);
    out_meta->freerun_cnt = wd.dword3;
    out_meta->sec_type = static_cast<u8>(wd.dword4 & 0xFu);
    out_meta->decrypted = (wd.dword4 & (1u << 4u)) != 0u;
    out_meta->ppdu_type = static_cast<u8>((wd.dword4 >> 8u) & 0xFu);
    out_meta->band = static_cast<u8>((wd.dword4 >> 12u) & 0x1u);
    out_meta->addr_cam_hit = (wd.dword5 & 1u) != 0u;
    out_meta->bssid_cam_idx = static_cast<u8>((wd.dword5 >> 1u) & 0x7Fu);
    return Rtw89Status::Ok;
}

bool Rtw89RingKindIsTx(Rtw89RingKind kind)
{
    return kind == Rtw89RingKind::TxData || kind == Rtw89RingKind::TxMgmt || kind == Rtw89RingKind::TxH2c ||
           kind == Rtw89RingKind::TxFwDl;
}

Rtw89Status Rtw89PciRingInit(Rtw89PciRing* ring, Rtw89RingKind kind, u64 dma_base, void* desc_virt, u32 capacity)
{
    if (ring != nullptr)
        *ring = {};
    if (ring == nullptr || desc_virt == nullptr)
        return Rtw89Status::InvalidArgument;

    u64 ring_bytes = 0ull;
    const Rtw89Status st = ValidateRingGeometry(kind, dma_base, capacity, &ring_bytes);
    if (st != Rtw89Status::Ok)
        return st;

    ZeroBytes(static_cast<u8*>(desc_virt), ring_bytes);
    ring->kind = kind;
    ring->dma_base = dma_base;
    ring->desc_virt = desc_virt;
    ring->capacity = capacity;
    ring->host_idx = 0u;
    ring->hw_idx = 0u;
    ring->pending_count = 0u;
    ring->submitted_count = 0u;
    ring->completed_count = 0u;
    ring->dropped_count = 0u;
    ring->initialized = true;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89PciRingSubmitTx(Rtw89PciRing* ring, const Rtw89TxbdParams& params, u32* out_slot)
{
    if (out_slot != nullptr)
        *out_slot = 0u;
    if (ring == nullptr || !ring->initialized || ring->desc_virt == nullptr)
        return Rtw89Status::InvalidArgument;
    if (!Rtw89RingKindIsTx(ring->kind))
        return Rtw89Status::RingConfigInvalid;
    if (ring->pending_count >= ring->capacity - 1u)
        return Rtw89Status::RingFull;

    Rtw89Txbd encoded{};
    const Rtw89Status st = Rtw89TxbdEncode(params, &encoded);
    if (st != Rtw89Status::Ok)
        return st;

    auto* table = static_cast<Rtw89Txbd*>(ring->desc_virt);
    const u32 slot = ring->host_idx;
    table[slot] = encoded;
    ring->host_idx = (slot + 1u) & (ring->capacity - 1u);
    ++ring->pending_count;
    ++ring->submitted_count;
    if (out_slot != nullptr)
        *out_slot = slot;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89PciRingReclaimTx(Rtw89PciRing* ring, u32 new_hw_idx, u32* out_reclaimed)
{
    if (out_reclaimed != nullptr)
        *out_reclaimed = 0u;
    if (ring == nullptr || !ring->initialized)
        return Rtw89Status::InvalidArgument;
    if (!Rtw89RingKindIsTx(ring->kind))
        return Rtw89Status::RingConfigInvalid;
    if (new_hw_idx >= ring->capacity)
        return Rtw89Status::DescriptorInvalid;

    const u32 delta = (new_hw_idx - ring->hw_idx) & (ring->capacity - 1u);
    if (delta > ring->pending_count)
        return Rtw89Status::DescriptorInvalid;

    ring->hw_idx = new_hw_idx;
    ring->pending_count -= delta;
    ring->completed_count += delta;
    if (out_reclaimed != nullptr)
        *out_reclaimed = delta;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89PciRingPostRx(Rtw89PciRing* ring, const Rtw89RxbdParams& params, u32* out_slot)
{
    if (out_slot != nullptr)
        *out_slot = 0u;
    if (ring == nullptr || !ring->initialized || ring->desc_virt == nullptr)
        return Rtw89Status::InvalidArgument;
    if (Rtw89RingKindIsTx(ring->kind))
        return Rtw89Status::RingConfigInvalid;
    if (ring->pending_count >= ring->capacity - 1u)
        return Rtw89Status::RingFull;

    Rtw89Rxbd encoded{};
    const Rtw89Status st = Rtw89RxbdEncode(params, &encoded);
    if (st != Rtw89Status::Ok)
        return st;

    auto* table = static_cast<Rtw89Rxbd*>(ring->desc_virt);
    const u32 slot = ring->host_idx;
    table[slot] = encoded;
    ring->host_idx = (slot + 1u) & (ring->capacity - 1u);
    ++ring->pending_count;
    ++ring->submitted_count;
    if (out_slot != nullptr)
        *out_slot = slot;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89PciRingDrainRx(Rtw89PciRing* ring, u32 new_hw_idx, Rtw89RxCompletion* out_items, u32 max_items,
                                u32* out_drained)
{
    if (out_drained != nullptr)
        *out_drained = 0u;
    if (ring == nullptr || !ring->initialized || ring->desc_virt == nullptr)
        return Rtw89Status::InvalidArgument;
    if (Rtw89RingKindIsTx(ring->kind))
        return Rtw89Status::RingConfigInvalid;
    if (max_items > 0u && out_items == nullptr)
        return Rtw89Status::InvalidArgument;
    if (new_hw_idx >= ring->capacity)
        return Rtw89Status::DescriptorInvalid;

    const u32 available = (new_hw_idx - ring->hw_idx) & (ring->capacity - 1u);
    if (available > ring->pending_count)
        return Rtw89Status::DescriptorInvalid;

    const u32 to_consume = (max_items == 0u || available < max_items) ? available : max_items;
    auto* table = static_cast<Rtw89Rxbd*>(ring->desc_virt);
    u32 drained = 0u;
    for (u32 n = 0u; n < to_consume; ++n)
    {
        const u32 slot = ring->hw_idx;
        Rtw89RxbdParams decoded{};
        const Rtw89Status st = Rtw89RxbdDecode(table[slot], &decoded);
        ring->hw_idx = (slot + 1u) & (ring->capacity - 1u);
        --ring->pending_count;
        if (st != Rtw89Status::Ok || (decoded.status_flags & kRxbdFlagDone) == 0u || decoded.rx_pkt_len == 0u)
        {
            ++ring->dropped_count;
            continue;
        }
        ++ring->completed_count;
        if (out_items != nullptr && drained < max_items)
        {
            out_items[drained].slot_index = slot;
            out_items[drained].dma_addr = decoded.dma_addr;
            out_items[drained].buf_size = decoded.buf_size;
            out_items[drained].rx_pkt_len = decoded.rx_pkt_len;
            out_items[drained].tag = decoded.tag;
            out_items[drained].fs = decoded.fs;
            out_items[drained].ls = decoded.ls;
            out_items[drained].is_c2h = (decoded.status_flags & kRxbdFlagC2h) != 0u;
            out_items[drained].crc32_err = decoded.crc32_err;
            out_items[drained].icv_err = decoded.icv_err;
            ++drained;
        }
    }
    if (out_drained != nullptr)
        *out_drained = drained;
    return Rtw89Status::Ok;
}

u32 Rtw89Crc32(const u8* data, u64 length)
{
    if (data == nullptr && length != 0ull)
        return 0u;
    const u32 crc = Crc32Update(0xFFFFFFFFu, data, length);
    return ~crc;
}

Rtw89Status Rtw89ParseFirmwareContainer(const u8* blob, u64 blob_bytes, u16 expected_chip_id,
                                        Rtw89FwSectionPlan* out_plan)
{
    if (out_plan != nullptr)
        *out_plan = {};
    if (blob == nullptr || out_plan == nullptr)
        return Rtw89Status::InvalidArgument;
    if (blob_bytes < kFwHeaderBytes)
        return Rtw89Status::FirmwareTooSmall;
    if (blob_bytes > kMaxFwBytes)
        return Rtw89Status::FirmwareTooLarge;

    if (ReadLe32(blob + 0u) != kFwMagic)
        return Rtw89Status::FirmwareHeaderInvalid;

    const u8 major_ver = blob[4];
    const u8 minor_ver = blob[5];
    const u8 sub_ver = blob[6];
    const u8 sub_idx = blob[7];
    const u16 chip_id = ReadLe16(blob + 8u);
    const u8 fw_type_raw = blob[10];
    const u32 section_count = blob[11];
    const u32 commit_id = ReadLe32(blob + 12u);
    const u32 declared_total = ReadLe32(blob + 16u);
    const u32 stored_hdr_crc = ReadLe32(blob + 20u);

    if (expected_chip_id != 0u && chip_id != expected_chip_id)
        return Rtw89Status::UnsupportedDevice;
    Rtw89ChipInfo chip_info{};
    if (Rtw89ChipFromPciId(kPciVendorRealtek, chip_id, &chip_info) != Rtw89Status::Ok)
        return Rtw89Status::UnsupportedDevice;
    if (!FwTypeValid(fw_type_raw))
        return Rtw89Status::FirmwareHeaderInvalid;
    if (section_count == 0u || section_count > kMaxFwSections)
        return Rtw89Status::FirmwareSectionCountInvalid;
    if (static_cast<u64>(declared_total) != blob_bytes)
        return Rtw89Status::FirmwareHeaderInvalid;
    // Reserved header bytes [24..63] must be zero.
    if (!IsZeroBytes(blob + 24u, kFwHeaderBytes - 24u))
        return Rtw89Status::FirmwareHeaderInvalid;

    const u64 table_end = static_cast<u64>(kFwHeaderBytes) + static_cast<u64>(section_count) * kFwSectionHdrBytes;
    if (table_end > blob_bytes)
        return Rtw89Status::FirmwareSectionOutOfBounds;

    // Verify header + section table IEEE CRC-32 (with header_checksum field [20..23] zeroed).
    u8 header_copy[kFwHeaderBytes] = {};
    CopyBytes(header_copy, blob, kFwHeaderBytes);
    WriteLe32(header_copy + 20u, 0u);
    u32 computed_crc = Crc32Update(0xFFFFFFFFu, header_copy, kFwHeaderBytes);
    computed_crc = Crc32Update(computed_crc, blob + kFwHeaderBytes, table_end - kFwHeaderBytes);
    computed_crc = ~computed_crc;
    if (computed_crc != stored_hdr_crc)
        return Rtw89Status::FirmwareChecksumMismatch;

    Rtw89FwSectionPlan staged{};
    staged.chip_id = chip_id;
    staged.major_ver = major_ver;
    staged.minor_ver = minor_ver;
    staged.sub_ver = sub_ver;
    staged.sub_idx = sub_idx;
    staged.fw_type = static_cast<Rtw89FwType>(fw_type_raw);
    staged.commit_id = commit_id;
    staged.section_count = section_count;
    staged.header_crc32 = stored_hdr_crc;

    u64 total_payload = 0ull;
    for (u32 i = 0u; i < section_count; ++i)
    {
        const u8* sec = blob + kFwHeaderBytes + static_cast<u64>(i) * kFwSectionHdrBytes;
        const u32 dl_addr = ReadLe32(sec + 0u);
        const u32 size = ReadLe32(sec + 4u);
        const u32 file_offset = ReadLe32(sec + 8u);
        const u32 payload_crc32 = ReadLe32(sec + 12u);
        const u8 kind_raw = sec[16];
        const u8 flags = sec[17];
        const u16 reserved = ReadLe16(sec + 18u);

        if (!SectionKindValid(kind_raw) || (flags & static_cast<u8>(~kFwSecFlagKnownMask)) != 0u || reserved != 0u)
            return Rtw89Status::FirmwareHeaderInvalid;
        if (dl_addr == 0u || (dl_addr & 3u) != 0u || size == 0u || (size & 3u) != 0u || (file_offset & 3u) != 0u)
            return Rtw89Status::AlignmentInvalid;
        if (static_cast<u64>(file_offset) < table_end ||
            static_cast<u64>(file_offset) + static_cast<u64>(size) > blob_bytes ||
            static_cast<u64>(dl_addr) + static_cast<u64>(size) > kU32Space)
        {
            return Rtw89Status::FirmwareSectionOutOfBounds;
        }

        // Reject overlapping file slices or overlapping device target ranges.
        const u64 file_start = file_offset;
        const u64 file_end = file_start + size;
        const u64 dev_start = dl_addr;
        const u64 dev_end = dev_start + size;
        for (u32 prior = 0u; prior < i; ++prior)
        {
            const Rtw89FwSectionEntry& p = staged.sections[prior];
            const u64 p_file_start = p.file_offset;
            const u64 p_file_end = p_file_start + p.size;
            const u64 p_dev_start = p.dl_addr;
            const u64 p_dev_end = p_dev_start + p.size;
            if (file_start < p_file_end && p_file_start < file_end)
                return Rtw89Status::FirmwareSectionOverlap;
            if (dev_start < p_dev_end && p_dev_start < dev_end)
                return Rtw89Status::FirmwareSectionOverlap;
        }

        const bool verify_crc = (flags & kFwSecFlagVerifyCrc) != 0u;
        if (verify_crc)
        {
            const u32 actual_crc = Rtw89Crc32(blob + file_offset, size);
            if (actual_crc != payload_crc32)
                return Rtw89Status::FirmwareChecksumMismatch;
        }

        const auto kind = static_cast<Rtw89FwSectionKind>(kind_raw);
        staged.sections[i].kind = kind;
        staged.sections[i].dl_addr = dl_addr;
        staged.sections[i].file_offset = file_offset;
        staged.sections[i].size = size;
        staged.sections[i].payload_crc32 = payload_crc32;
        staged.sections[i].verify_crc = verify_crc;
        staged.sections[i].download_required = (flags & kFwSecFlagDownloadRequired) != 0u;

        total_payload += size;
        if (kind == Rtw89FwSectionKind::Dmem)
            staged.dmem_bytes += size;
        else if (kind == Rtw89FwSectionKind::Imem)
            staged.imem_bytes += size;
        else if (kind == Rtw89FwSectionKind::Emem)
            staged.emem_bytes += size;
    }

    staged.total_payload_bytes = static_cast<u32>(total_payload);
    *out_plan = staged;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89H2cEncode(const Rtw89H2cPacket& pkt, u8* out_buf, u32 out_cap, u32* out_written)
{
    if (out_written != nullptr)
        *out_written = 0u;
    if (out_buf == nullptr)
        return Rtw89Status::InvalidArgument;
    if (pkt.type > 1u || !CategoryValid(static_cast<u8>(pkt.cat)))
        return Rtw89Status::H2cPacketInvalid;
    if (pkt.payload_len > 0u && pkt.payload == nullptr)
        return Rtw89Status::InvalidArgument;

    const u32 total_len = kH2cHeaderBytes + static_cast<u32>(pkt.payload_len);
    if (total_len > kMaxH2cPacketBytes)
        return Rtw89Status::H2cPacketInvalid;
    if (total_len > out_cap)
        return Rtw89Status::BufferTooSmall;

    u32 w0 = static_cast<u32>(pkt.type) & 0x3u;
    w0 |= (static_cast<u32>(pkt.cat) & 0x3Fu) << 2u;
    w0 |= static_cast<u32>(pkt.cls) << 8u;
    w0 |= static_cast<u32>(pkt.func) << 16u;
    if (pkt.request_ack)
        w0 |= 1u << 24u;
    if (pkt.done_ack)
        w0 |= 1u << 25u;

    const u32 w1 = (total_len & 0x3FFFu) | (static_cast<u32>(pkt.h2c_seq) << 16u);

    WriteLe32(out_buf + 0u, w0);
    WriteLe32(out_buf + 4u, w1);
    if (pkt.payload_len > 0u)
        CopyBytes(out_buf + kH2cHeaderBytes, pkt.payload, pkt.payload_len);

    if (out_written != nullptr)
        *out_written = total_len;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89H2cDecode(const u8* buf, u32 buf_len, Rtw89H2cPacket* out_pkt)
{
    if (out_pkt != nullptr)
        *out_pkt = {};
    if (buf == nullptr || out_pkt == nullptr)
        return Rtw89Status::InvalidArgument;
    if (buf_len < kH2cHeaderBytes || buf_len > kMaxH2cPacketBytes)
        return Rtw89Status::H2cPacketInvalid;

    const u32 w0 = ReadLe32(buf + 0u);
    const u32 w1 = ReadLe32(buf + 4u);
    if ((w0 & 0xFC000000u) != 0u || (w1 & 0x0000C000u) != 0u)
        return Rtw89Status::H2cPacketInvalid;

    const u8 type = static_cast<u8>(w0 & 0x3u);
    const u8 cat_raw = static_cast<u8>((w0 >> 2u) & 0x3Fu);
    const u32 total_len = w1 & 0x3FFFu;
    if (type > 1u || !CategoryValid(cat_raw) || total_len != buf_len)
        return Rtw89Status::H2cPacketInvalid;

    out_pkt->type = type;
    out_pkt->cat = static_cast<Rtw89H2cCategory>(cat_raw);
    out_pkt->cls = static_cast<u8>((w0 >> 8u) & 0xFFu);
    out_pkt->func = static_cast<u8>((w0 >> 16u) & 0xFFu);
    out_pkt->request_ack = (w0 & (1u << 24u)) != 0u;
    out_pkt->done_ack = (w0 & (1u << 25u)) != 0u;
    out_pkt->h2c_seq = static_cast<u16>((w1 >> 16u) & 0xFFFFu);
    out_pkt->payload_len = static_cast<u16>(total_len - kH2cHeaderBytes);
    out_pkt->payload = out_pkt->payload_len > 0u ? (buf + kH2cHeaderBytes) : nullptr;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89C2hEncode(const Rtw89C2hPacket& pkt, u8* out_buf, u32 out_cap, u32* out_written)
{
    if (out_written != nullptr)
        *out_written = 0u;
    if (out_buf == nullptr)
        return Rtw89Status::InvalidArgument;
    if (!CategoryValid(static_cast<u8>(pkt.cat)) || pkt.cls > 0x3Fu)
        return Rtw89Status::C2hPacketInvalid;
    if (pkt.payload_len > 0u && pkt.payload == nullptr)
        return Rtw89Status::InvalidArgument;

    const u32 total_len = kC2hHeaderBytes + static_cast<u32>(pkt.payload_len);
    if (total_len > kMaxC2hPacketBytes)
        return Rtw89Status::C2hPacketInvalid;
    if (total_len > out_cap)
        return Rtw89Status::BufferTooSmall;

    u32 w0 = static_cast<u32>(pkt.cat) & 0x3u;
    w0 |= (static_cast<u32>(pkt.cls) & 0x3Fu) << 2u;
    w0 |= static_cast<u32>(pkt.func) << 8u;
    w0 |= static_cast<u32>(pkt.status) << 16u;
    w0 |= static_cast<u32>(pkt.c2h_seq) << 24u;

    const u32 w1 = (total_len & 0x3FFFu) | (static_cast<u32>(pkt.h2c_seq_echo) << 16u);

    WriteLe32(out_buf + 0u, w0);
    WriteLe32(out_buf + 4u, w1);
    if (pkt.payload_len > 0u)
        CopyBytes(out_buf + kC2hHeaderBytes, pkt.payload, pkt.payload_len);

    if (out_written != nullptr)
        *out_written = total_len;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89C2hDecode(const u8* buf, u32 buf_len, Rtw89C2hPacket* out_pkt)
{
    if (out_pkt != nullptr)
        *out_pkt = {};
    if (buf == nullptr || out_pkt == nullptr)
        return Rtw89Status::InvalidArgument;
    if (buf_len < kC2hHeaderBytes || buf_len > kMaxC2hPacketBytes)
        return Rtw89Status::C2hPacketInvalid;

    const u32 w0 = ReadLe32(buf + 0u);
    const u32 w1 = ReadLe32(buf + 4u);
    if ((w1 & 0x0000C000u) != 0u)
        return Rtw89Status::C2hPacketInvalid;

    const u8 cat_raw = static_cast<u8>(w0 & 0x3u);
    const u32 total_len = w1 & 0x3FFFu;
    if (!CategoryValid(cat_raw) || total_len != buf_len)
        return Rtw89Status::C2hPacketInvalid;

    out_pkt->cat = static_cast<Rtw89H2cCategory>(cat_raw);
    out_pkt->cls = static_cast<u8>((w0 >> 2u) & 0x3Fu);
    out_pkt->func = static_cast<u8>((w0 >> 8u) & 0xFFu);
    out_pkt->status = static_cast<u8>((w0 >> 16u) & 0xFFu);
    out_pkt->c2h_seq = static_cast<u8>((w0 >> 24u) & 0xFFu);
    out_pkt->h2c_seq_echo = static_cast<u16>((w1 >> 16u) & 0xFFFFu);
    out_pkt->payload_len = static_cast<u16>(total_len - kC2hHeaderBytes);
    out_pkt->payload = out_pkt->payload_len > 0u ? (buf + kC2hHeaderBytes) : nullptr;
    return Rtw89Status::Ok;
}

void Rtw89PreflightInit(Rtw89PreflightContract* contract)
{
    if (contract == nullptr)
        return;
    *contract = {};
    contract->phase = Rtw89PreflightPhase::Cold;
    contract->last_status = Rtw89Status::Ok;
    contract->hw_mmio_allowed = false;
}

Rtw89Status Rtw89PreflightAcceptIdentity(Rtw89PreflightContract* contract, const Rtw89PciIdentity& identity)
{
    if (contract == nullptr)
        return Rtw89Status::InvalidArgument;
    if (contract->phase != Rtw89PreflightPhase::Cold)
        return LatchFailure(contract, Rtw89Status::InvalidStateTransition);

    Rtw89ChipInfo info{};
    const Rtw89Status chip_st = Rtw89ChipFromPciId(identity.vendor_id, identity.device_id, &info);
    if (chip_st != Rtw89Status::Ok)
        return LatchFailure(contract, chip_st);
    if (identity.base_class != kPciBaseClassNetwork || identity.subclass != kPciSubclassOther ||
        identity.programming_interface != kPciProgIfZero)
    {
        return LatchFailure(contract, Rtw89Status::WrongPciClass);
    }
    if (identity.revision_id == 0xFFu)
        return LatchFailure(contract, Rtw89Status::UnsupportedDevice);
    if (identity.subsystem_known && (identity.subsystem_vendor_id == 0xFFFFu ||
                                     identity.subsystem_device_id == 0xFFFFu || identity.subsystem_vendor_id == 0u))
    {
        return LatchFailure(contract, Rtw89Status::UnsupportedDevice);
    }

    if (contract->generation == 0ull)
        contract->generation = 1ull;
    contract->device_id = info.device_id;
    contract->chip_gen = info.gen;
    contract->phase = Rtw89PreflightPhase::IdentityAccepted;
    contract->last_status = Rtw89Status::Ok;
    contract->hw_mmio_allowed = false;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89PreflightAcceptBar(Rtw89PreflightContract* contract, const Rtw89BarResource& bar)
{
    if (contract == nullptr)
        return Rtw89Status::InvalidArgument;
    if (contract->phase != Rtw89PreflightPhase::IdentityAccepted || contract->generation == 0ull)
        return LatchFailure(contract, Rtw89Status::InvalidStateTransition);

    if (!bar.present || !bar.memory_space || !bar.is_64_bit || !bar.mapped_uncached || bar.index != kRequiredBarIndex ||
        bar.physical_base == 0ull)
    {
        return LatchFailure(contract, Rtw89Status::WrongBar);
    }
    if (bar.extent_bytes < kMinimumBarBytes || bar.mapped_bytes < kMinimumBarBytes)
        return LatchFailure(contract, Rtw89Status::BarTooSmall);
    if (bar.mapped_bytes > bar.extent_bytes || !IsPowerOfTwoU64(bar.extent_bytes))
        return LatchFailure(contract, Rtw89Status::WrongBar);
    if (AddOverflowsU64(bar.physical_base, bar.extent_bytes - 1ull))
        return LatchFailure(contract, Rtw89Status::AddressOverflow);
    if ((bar.physical_base & (bar.extent_bytes - 1ull)) != 0ull)
        return LatchFailure(contract, Rtw89Status::AlignmentInvalid);

    contract->phase = Rtw89PreflightPhase::BarAccepted;
    contract->last_status = Rtw89Status::Ok;
    contract->hw_mmio_allowed = false;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89PreflightAcceptFirmware(Rtw89PreflightContract* contract, const u8* blob, u64 blob_bytes,
                                         Rtw89FwSectionPlan* out_plan)
{
    if (out_plan != nullptr)
        *out_plan = {};
    if (contract == nullptr)
        return Rtw89Status::InvalidArgument;
    if (contract->phase != Rtw89PreflightPhase::BarAccepted || contract->generation == 0ull)
        return LatchFailure(contract, Rtw89Status::InvalidStateTransition);

    Rtw89FwSectionPlan plan{};
    const Rtw89Status st = Rtw89ParseFirmwareContainer(blob, blob_bytes, contract->device_id, &plan);
    if (st != Rtw89Status::Ok)
        return LatchFailure(contract, st);

    contract->staged_section_count = plan.section_count;
    contract->staged_payload_bytes = plan.total_payload_bytes;
    contract->phase = Rtw89PreflightPhase::FirmwareStaged;
    contract->last_status = Rtw89Status::Ok;
    contract->hw_mmio_allowed = false;
    if (out_plan != nullptr)
        *out_plan = plan;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89PreflightAcceptRings(Rtw89PreflightContract* contract, const Rtw89RingSpec* specs, u32 spec_count)
{
    if (contract == nullptr)
        return Rtw89Status::InvalidArgument;
    if (contract->phase != Rtw89PreflightPhase::FirmwareStaged || contract->generation == 0ull)
        return LatchFailure(contract, Rtw89Status::InvalidStateTransition);
    if (specs == nullptr || spec_count == 0u || spec_count > static_cast<u32>(Rtw89RingKind::Count))
        return LatchFailure(contract, Rtw89Status::RingSetIncomplete);

    constexpr u32 kMaxKinds = static_cast<u32>(Rtw89RingKind::Count);
    u64 starts[kMaxKinds] = {};
    u64 ends[kMaxKinds] = {};
    u32 seen_mask = 0u;
    for (u32 i = 0u; i < spec_count; ++i)
    {
        const u32 kind_idx = static_cast<u32>(specs[i].kind);
        if (kind_idx >= kMaxKinds || (seen_mask & (1u << kind_idx)) != 0u)
            return LatchFailure(contract, Rtw89Status::RingSetIncomplete);

        u64 ring_bytes = 0ull;
        const Rtw89Status st = ValidateRingGeometry(specs[i].kind, specs[i].dma_base, specs[i].capacity, &ring_bytes);
        if (st != Rtw89Status::Ok)
            return LatchFailure(contract, st);

        const u64 s = specs[i].dma_base;
        const u64 e = s + ring_bytes;
        for (u32 p = 0u; p < i; ++p)
        {
            if (s < ends[p] && starts[p] < e)
                return LatchFailure(contract, Rtw89Status::RingConfigInvalid);
        }
        starts[i] = s;
        ends[i] = e;
        seen_mask |= 1u << kind_idx;
    }

    // Require at minimum TxData, TxH2c, TxFwDl, RxData, RxC2h.
    constexpr u32 kRequiredMask =
        (1u << static_cast<u32>(Rtw89RingKind::TxData)) | (1u << static_cast<u32>(Rtw89RingKind::TxH2c)) |
        (1u << static_cast<u32>(Rtw89RingKind::TxFwDl)) | (1u << static_cast<u32>(Rtw89RingKind::RxData)) |
        (1u << static_cast<u32>(Rtw89RingKind::RxC2h));
    if ((seen_mask & kRequiredMask) != kRequiredMask)
        return LatchFailure(contract, Rtw89Status::RingSetIncomplete);

    contract->phase = Rtw89PreflightPhase::HwGatedReady;
    contract->last_status = Rtw89Status::Ok;
    contract->hw_mmio_allowed = false; // Strictly [HW-GATED]
    return Rtw89Status::Ok;
}

bool Rtw89PreflightMayTouchMmio(const Rtw89PreflightContract& contract)
{
    (void)contract;
    return false; // Live MMIO is strictly [HW-GATED] until real hardware bring-up is audited.
}

Rtw89Status Rtw89PreflightRequestMmioAccess(const Rtw89PreflightContract* contract)
{
    if (contract == nullptr)
        return Rtw89Status::InvalidArgument;
    return Rtw89Status::HwGated;
}

Rtw89Status Rtw89PreflightBeginTeardown(Rtw89PreflightContract* contract)
{
    if (contract == nullptr)
        return Rtw89Status::InvalidArgument;
    if (contract->phase == Rtw89PreflightPhase::Cold || contract->phase == Rtw89PreflightPhase::TeardownPending)
        return LatchFailure(contract, Rtw89Status::InvalidStateTransition);

    contract->phase = Rtw89PreflightPhase::TeardownPending;
    contract->last_status = Rtw89Status::Ok;
    contract->hw_mmio_allowed = false;
    return Rtw89Status::Ok;
}

Rtw89Status Rtw89PreflightFinishTeardown(Rtw89PreflightContract* contract)
{
    if (contract == nullptr)
        return Rtw89Status::InvalidArgument;
    if (contract->phase != Rtw89PreflightPhase::TeardownPending)
        return LatchFailure(contract, Rtw89Status::InvalidStateTransition);
    if (contract->generation == kU64Max)
        return LatchFailure(contract, Rtw89Status::AddressOverflow);

    ++contract->generation;
    contract->device_id = 0u;
    contract->chip_gen = Rtw89ChipGen::None;
    contract->staged_section_count = 0u;
    contract->staged_payload_bytes = 0u;
    contract->phase = Rtw89PreflightPhase::Cold;
    contract->last_status = Rtw89Status::Ok;
    contract->hw_mmio_allowed = false;
    return Rtw89Status::Ok;
}

} // namespace duetos::drivers::net::rtw89
