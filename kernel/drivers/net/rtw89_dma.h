#pragma once

#include "util/types.h"

/*
 * DuetOS — Realtek rtw89 PCIe Wi-Fi 6/6E/7 DMA & firmware staging engine.
 *
 * Covers the clean-room freestanding hardware contracts for:
 *   - RTL8852AE (0x10EC:0x8852) — Wi-Fi 6 (AX Gen1)
 *   - RTL8852BE (0x10EC:0xB852) — Wi-Fi 6 (AX Gen1)
 *   - RTL8852CE (0x10EC:0xC852) — Wi-Fi 6E (AX Gen1)
 *   - RTL8922AE (0x10EC:0x8922) — Wi-Fi 7 (BE Gen2)
 *
 * Components:
 *   1. TXBD (16-byte 64-bit DMA Buffer Descriptor with psb/ls/length),
 *      TXWD (24-byte TX Word Descriptor), RXBD (16-byte RX Buffer Descriptor),
 *      and RXWD (32-byte RX Word Descriptor) wire codecs.
 *   2. `Rtw89PciRing` producer/consumer ring state machine for TXBD submission/
 *      reclamation and RXBD posting/completion draining with bounds, alignment,
 *      and runaway hardware-pointer rejection.
 *   3. `rtw89` firmware container header & DMEM/IMEM/EMEM section table parser
 *      (`Rtw89FwSectionPlan`) with bounds, non-overlap, and IEEE CRC-32 checks.
 *   4. H2C (Host-to-Chip) and C2H (Chip-to-Host) command packet codecs
 *      (`Rtw89H2cHeader`, `Rtw89C2hHeader`).
 *   5. Fail-closed preflight contract (`Rtw89PreflightContract`) keeping all
 *      live MMIO strictly `[HW-GATED]`.
 *
 * Context: pure freestanding C++23 (`util/types.h` only), zero STL, zero
 * floating-point/SSE, zero live MMIO or kernel global state.
 */

namespace duetos::drivers::net::rtw89
{

inline constexpr u16 kPciVendorRealtek = 0x10ECu;
inline constexpr u16 kPciDeviceRtl8852ae = 0x8852u;
inline constexpr u16 kPciDeviceRtl8852be = 0xB852u;
inline constexpr u16 kPciDeviceRtl8852ce = 0xC852u;
inline constexpr u16 kPciDeviceRtl8922ae = 0x8922u;

inline constexpr u8 kPciBaseClassNetwork = 0x02u;
inline constexpr u8 kPciSubclassOther = 0x80u;
inline constexpr u8 kPciProgIfZero = 0x00u;

inline constexpr u8 kRequiredBarIndex = 2u;
inline constexpr u64 kMinimumBarBytes = 0x10000ull; // 64 KiB BAR2 register aperture

inline constexpr u32 kTxbdBytes = 16u;
inline constexpr u32 kTxwdBytes = 24u;
inline constexpr u32 kRxbdBytes = 16u;
inline constexpr u32 kRxwdBytes = 32u;
inline constexpr u32 kH2cHeaderBytes = 8u;
inline constexpr u32 kC2hHeaderBytes = 8u;

inline constexpr u32 kMinRingEntries = 16u;
inline constexpr u32 kMaxRingEntries = 4096u;
inline constexpr u64 kRingBaseAlignBytes = 16ull;
inline constexpr u64 kBufferDmaAlignBytes = 4ull;

inline constexpr u32 kPsbPageBytes = 128u;
inline constexpr u32 kMaxTxbdLen = 0x3FFFu; // 14-bit buffer length ceiling (16383 B)
inline constexpr u32 kMaxMpduBytes = 11454u;
inline constexpr u32 kMinRxBufBytes = 64u;
inline constexpr u32 kMaxRxBufBytes = 0x3FFFu;
inline constexpr u32 kMaxH2cPacketBytes = 2048u;
inline constexpr u32 kMaxC2hPacketBytes = 2048u;

inline constexpr u32 kFwMagic = 0x39385752u; // "RW89" little-endian
inline constexpr u32 kFwHeaderBytes = 64u;
inline constexpr u32 kFwSectionHdrBytes = 20u;
inline constexpr u32 kMaxFwSections = 16u;
inline constexpr u64 kMaxFwBytes = 4ull * 1024ull * 1024ull;

// TXBD dword0 / dword3 bit definitions.
inline constexpr u32 kTxbdLenMask = 0x00003FFFu;
inline constexpr u32 kTxbdPsbShift = 16u;
inline constexpr u32 kTxbdPsbMask = 0xFFu;
inline constexpr u32 kTxbdLsBit = 1u << 30u;
inline constexpr u32 kTxbdDma64Bit = 1u << 31u;

inline constexpr u16 kTxbdFlagData = 0x0001u;
inline constexpr u16 kTxbdFlagMgmt = 0x0002u;
inline constexpr u16 kTxbdFlagH2c = 0x0004u;
inline constexpr u16 kTxbdFlagFwDl = 0x0008u;
inline constexpr u16 kTxbdFlagKnownMask = 0x000Fu;

// RXBD dword0 / dword3 bit definitions.
inline constexpr u32 kRxbdBufSizeMask = 0x00003FFFu;
inline constexpr u32 kRxbdFsBit = 1u << 14u;
inline constexpr u32 kRxbdLsBit = 1u << 15u;
inline constexpr u32 kRxbdPktLenShift = 16u;
inline constexpr u32 kRxbdPktLenMask = 0x3FFFu;
inline constexpr u32 kRxbdCrc32ErrBit = 1u << 30u;
inline constexpr u32 kRxbdIcvErrBit = 1u << 31u;

inline constexpr u16 kRxbdFlagDone = 0x0001u;
inline constexpr u16 kRxbdFlagC2h = 0x0002u;
inline constexpr u16 kRxbdFlagKnownMask = 0x0003u;

// Firmware section flags.
inline constexpr u8 kFwSecFlagVerifyCrc = 0x01u;
inline constexpr u8 kFwSecFlagDownloadRequired = 0x02u;
inline constexpr u8 kFwSecFlagKnownMask = 0x03u;

enum class Rtw89Status : u8
{
    Ok = 0,
    InvalidArgument,
    UnsupportedDevice,
    WrongPciClass,
    WrongBar,
    BarTooSmall,
    AddressOverflow,
    AlignmentInvalid,
    RingConfigInvalid,
    RingFull,
    RingEmpty,
    DescriptorInvalid,
    FirmwareTooSmall,
    FirmwareTooLarge,
    FirmwareHeaderInvalid,
    FirmwareSectionCountInvalid,
    FirmwareSectionOutOfBounds,
    FirmwareSectionOverlap,
    FirmwareChecksumMismatch,
    H2cPacketInvalid,
    C2hPacketInvalid,
    BufferTooSmall,
    RingSetIncomplete,
    InvalidStateTransition,
    HwGated,
};

const char* Rtw89StatusName(Rtw89Status status);

enum class Rtw89ChipGen : u8
{
    None = 0,
    AxGen1, // RTL8852AE / RTL8852BE / RTL8852CE
    BeGen2, // RTL8922AE (Wi-Fi 7)
};

struct Rtw89ChipInfo
{
    u16 vendor_id;
    u16 device_id;
    Rtw89ChipGen gen;
    u8 preferred_bar;
    u8 max_spatial_streams;
    bool supports_6ghz;
    bool supports_wifi7;
    const char* name;
    const char* offline_fw_path;
};

Rtw89Status Rtw89ChipFromPciId(u16 vendor_id, u16 device_id, Rtw89ChipInfo* out_info);

// ---------------------------------------------------------------------------
// Wire descriptors (naturally aligned, zero struct padding).
// ---------------------------------------------------------------------------

struct Rtw89Txbd
{
    u32 dword0;  // bits[13:0]=len, bits[23:16]=psb, bit[30]=ls, bit[31]=dma64
    u32 addr_lo; // DMA address [31:0]
    u32 addr_hi; // DMA address [63:32]
    u32 dword3;  // bits[15:0]=wp_seq, bits[31:16]=flags
};
static_assert(sizeof(Rtw89Txbd) == kTxbdBytes, "Rtw89Txbd size drift");

struct Rtw89TxbdParams
{
    u64 dma_addr;
    u16 length;
    u8 psb; // page size buffer count in 128B units (1..255)
    bool ls;
    u16 wp_seq;
    u16 flags;
};

struct Rtw89Txwd
{
    u32 dword0; // txpktsize[15:0], wp_offset[23:16], macid[30:24], hw_ssn_sel[31]
    u32 dword1; // qsel[5:0], tid[9:6], wd_page[12], disdatafb[13], en_hwseq[14], sec_en[15], sec_type[19:16],
                // sec_keyid[21:20]
    u32 dword2; // data_rate[8:0], data_bw[11:10], gi_ltf[14:12], userate_sel[15], max_agg_num[23:16], agg_en[24]
    u32 dword3; // sw_seq[11:0], pkt_id[23:12], lifetime_sel[26:24]
    u32 dword4; // hdr_len[7:0], band_sel[16], port_id[19:17]
    u32 dword5; // reserved / checksum (0)
};
static_assert(sizeof(Rtw89Txwd) == kTxwdBytes, "Rtw89Txwd size drift");

enum class Rtw89TxQsel : u8
{
    Be = 0,
    Bk = 1,
    Vi = 2,
    Vo = 3,
    Mgmt = 18,
    High = 19,
    FwCmd = 20,
};

struct Rtw89TxwdParams
{
    u16 tx_pkt_size;
    u8 wp_offset;
    u8 mac_id;
    bool hw_ssn_sel;
    Rtw89TxQsel qsel;
    u8 tid;
    bool wd_page;
    bool disable_data_fb;
    bool enable_hw_seq;
    bool sec_en;
    u8 sec_type;
    u8 sec_key_id;
    u16 data_rate;
    u8 data_bw;
    u8 gi_ltf;
    bool use_rate_sel;
    u8 max_agg_num;
    bool agg_en;
    u16 sw_seq;
    u16 pkt_id;
    u8 lifetime_sel;
    u8 hdr_len;
    u8 band_sel;
    u8 port_id;
};

struct Rtw89Rxbd
{
    u32 dword0;  // bits[13:0]=buf_size, bit[14]=fs, bit[15]=ls, bits[29:16]=rx_pkt_len, bit[30]=crc32_err,
                 // bit[31]=icv_err
    u32 addr_lo; // DMA address [31:0]
    u32 addr_hi; // DMA address [63:32]
    u32 dword3;  // bits[15:0]=tag, bits[31:16]=status_flags
};
static_assert(sizeof(Rtw89Rxbd) == kRxbdBytes, "Rtw89Rxbd size drift");

struct Rtw89RxbdParams
{
    u64 dma_addr;
    u16 buf_size;
    u16 rx_pkt_len;
    bool fs;
    bool ls;
    bool crc32_err;
    bool icv_err;
    u16 tag;
    u16 status_flags;
};

struct Rtw89Rxwd
{
    u32 dword0; // pkt_size[13:0], rxd_len[14], shift[17:16], drv_info_size[21:18], is_c2h[22], crc32_err[23],
                // icv_err[24], phy_status[25]
    u32 dword1; // data_rate[8:0], gi_ltf[11:9], bw[14:12], macid[23:16], tid[27:24]
    u32 dword2; // seq_num[11:0], frag_num[15:12], rssi_raw[23:16], channel[31:24]
    u32 dword3; // freerun_cnt
    u32 dword4; // sec_type[3:0], decrypted[4], ppdu_type[11:8], band[12]
    u32 dword5; // addr_cam_hit[0], bssid_cam_idx[7:1]
    u32 dword6; // user_id[7:0], he_tb_flag[8]
    u32 dword7; // reserved
};
static_assert(sizeof(Rtw89Rxwd) == kRxwdBytes, "Rtw89Rxwd size drift");

struct Rtw89RxwdMeta
{
    u16 pkt_size;
    bool long_rxdesc;
    u8 shift_bytes;
    u8 drv_info_bytes;
    bool is_c2h;
    bool crc32_err;
    bool icv_err;
    bool phy_status;
    u16 data_rate;
    u8 gi_ltf;
    u8 bw;
    u8 mac_id;
    u8 tid;
    u16 seq_num;
    u8 frag_num;
    i16 rssi_dbm;
    u8 channel;
    u32 freerun_cnt;
    u8 sec_type;
    bool decrypted;
    u8 ppdu_type;
    u8 band;
    bool addr_cam_hit;
    u8 bssid_cam_idx;
};

constexpr u8 Rtw89ComputePsb(u32 total_bytes)
{
    if (total_bytes == 0u)
        return 0u;
    const u32 pages = (total_bytes + (kPsbPageBytes - 1u)) / kPsbPageBytes;
    return pages > kTxbdPsbMask ? static_cast<u8>(kTxbdPsbMask) : static_cast<u8>(pages);
}

Rtw89Status Rtw89TxbdEncode(const Rtw89TxbdParams& params, Rtw89Txbd* out_desc);
Rtw89Status Rtw89TxbdDecode(const Rtw89Txbd& desc, Rtw89TxbdParams* out_params);

Rtw89Status Rtw89TxwdEncode(const Rtw89TxwdParams& params, Rtw89Txwd* out_wd);
Rtw89Status Rtw89TxwdDecode(const Rtw89Txwd& wd, Rtw89TxwdParams* out_params);

Rtw89Status Rtw89RxbdEncode(const Rtw89RxbdParams& params, Rtw89Rxbd* out_desc);
Rtw89Status Rtw89RxbdDecode(const Rtw89Rxbd& desc, Rtw89RxbdParams* out_params);

Rtw89Status Rtw89RxwdEncode(const Rtw89RxwdMeta& meta, Rtw89Rxwd* out_wd);
Rtw89Status Rtw89RxwdDecode(const Rtw89Rxwd& wd, Rtw89RxwdMeta* out_meta);

// ---------------------------------------------------------------------------
// PCIe TXBD / RXBD ring engine (`Rtw89PciRing`).
// ---------------------------------------------------------------------------

enum class Rtw89RingKind : u8
{
    TxData = 0,
    TxMgmt,
    TxH2c,
    TxFwDl,
    RxData,
    RxC2h,
    Count,
};

struct Rtw89RxCompletion
{
    u32 slot_index;
    u64 dma_addr;
    u16 buf_size;
    u16 rx_pkt_len;
    u16 tag;
    bool fs;
    bool ls;
    bool is_c2h;
    bool crc32_err;
    bool icv_err;
};

struct Rtw89PciRing
{
    Rtw89RingKind kind;
    u64 dma_base;
    void* desc_virt;
    u32 capacity;
    u32 host_idx;
    u32 hw_idx;
    u32 pending_count;
    u32 submitted_count;
    u32 completed_count;
    u32 dropped_count;
    bool initialized;
};

bool Rtw89RingKindIsTx(Rtw89RingKind kind);

Rtw89Status Rtw89PciRingInit(Rtw89PciRing* ring, Rtw89RingKind kind, u64 dma_base, void* desc_virt, u32 capacity);
Rtw89Status Rtw89PciRingSubmitTx(Rtw89PciRing* ring, const Rtw89TxbdParams& params, u32* out_slot);
Rtw89Status Rtw89PciRingReclaimTx(Rtw89PciRing* ring, u32 new_hw_idx, u32* out_reclaimed);
Rtw89Status Rtw89PciRingPostRx(Rtw89PciRing* ring, const Rtw89RxbdParams& params, u32* out_slot);
Rtw89Status Rtw89PciRingDrainRx(Rtw89PciRing* ring, u32 new_hw_idx, Rtw89RxCompletion* out_items, u32 max_items,
                                u32* out_drained);

// ---------------------------------------------------------------------------
// Firmware container header & DMEM/IMEM/EMEM section table parser.
// ---------------------------------------------------------------------------

enum class Rtw89FwType : u8
{
    Normal = 0,
    Wowlan = 1,
    Bbmcu = 2,
};

enum class Rtw89FwSectionKind : u8
{
    Unknown = 0,
    Dmem = 1,
    Imem = 2,
    Emem = 3,
};

struct Rtw89FwSectionEntry
{
    Rtw89FwSectionKind kind;
    u32 dl_addr;
    u32 file_offset;
    u32 size;
    u32 payload_crc32;
    bool verify_crc;
    bool download_required;
};

struct Rtw89FwSectionPlan
{
    u16 chip_id;
    u8 major_ver;
    u8 minor_ver;
    u8 sub_ver;
    u8 sub_idx;
    Rtw89FwType fw_type;
    u32 commit_id;
    u32 section_count;
    u32 total_payload_bytes;
    u32 dmem_bytes;
    u32 imem_bytes;
    u32 emem_bytes;
    u32 header_crc32;
    Rtw89FwSectionEntry sections[kMaxFwSections];
};

u32 Rtw89Crc32(const u8* data, u64 length);

Rtw89Status Rtw89ParseFirmwareContainer(const u8* blob, u64 blob_bytes, u16 expected_chip_id,
                                        Rtw89FwSectionPlan* out_plan);

// ---------------------------------------------------------------------------
// H2C (Host-to-Chip) and C2H (Chip-to-Host) command packet codecs.
// ---------------------------------------------------------------------------

enum class Rtw89H2cCategory : u8
{
    Test = 0,
    Mac = 1,
    Outsrc = 2,
};

struct Rtw89H2cHeader
{
    u32 w0; // type[1:0], cat[7:2], cls[15:8], func[23:16], rack[24], done_ack[25], rsvd[31:26]
    u32 w1; // total_len[13:0], rsvd[15:14], h2c_seq[31:16]
};
static_assert(sizeof(Rtw89H2cHeader) == kH2cHeaderBytes, "Rtw89H2cHeader size drift");

struct Rtw89H2cPacket
{
    u8 type; // 0 = cmd, 1 = data
    Rtw89H2cCategory cat;
    u8 cls;
    u8 func;
    bool request_ack;
    bool done_ack;
    u16 h2c_seq;
    const u8* payload;
    u16 payload_len;
};

struct Rtw89C2hHeader
{
    u32 w0; // cat[1:0], cls[7:2], func[15:8], status[23:16], c2h_seq[31:24]
    u32 w1; // total_len[13:0], rsvd[15:14], h2c_seq_echo[31:16]
};
static_assert(sizeof(Rtw89C2hHeader) == kC2hHeaderBytes, "Rtw89C2hHeader size drift");

struct Rtw89C2hPacket
{
    Rtw89H2cCategory cat;
    u8 cls;
    u8 func;
    u8 status;
    u8 c2h_seq;
    u16 h2c_seq_echo;
    const u8* payload;
    u16 payload_len;
};

Rtw89Status Rtw89H2cEncode(const Rtw89H2cPacket& pkt, u8* out_buf, u32 out_cap, u32* out_written);
Rtw89Status Rtw89H2cDecode(const u8* buf, u32 buf_len, Rtw89H2cPacket* out_pkt);

Rtw89Status Rtw89C2hEncode(const Rtw89C2hPacket& pkt, u8* out_buf, u32 out_cap, u32* out_written);
Rtw89Status Rtw89C2hDecode(const u8* buf, u32 buf_len, Rtw89C2hPacket* out_pkt);

// ---------------------------------------------------------------------------
// Fail-closed preflight state machine (`Rtw89PreflightContract`) [HW-GATED].
// ---------------------------------------------------------------------------

struct Rtw89PciIdentity
{
    u16 vendor_id;
    u16 device_id;
    u16 subsystem_vendor_id;
    u16 subsystem_device_id;
    u8 base_class;
    u8 subclass;
    u8 programming_interface;
    u8 revision_id;
    bool subsystem_known;
};

struct Rtw89BarResource
{
    u64 physical_base;
    u64 extent_bytes;
    u64 mapped_bytes;
    u8 index;
    bool present;
    bool memory_space;
    bool is_64_bit;
    bool mapped_uncached;
};

struct Rtw89RingSpec
{
    Rtw89RingKind kind;
    u64 dma_base;
    u32 capacity;
};

enum class Rtw89PreflightPhase : u8
{
    Cold = 0,
    IdentityAccepted,
    BarAccepted,
    FirmwareStaged,
    HwGatedReady,
    TeardownPending,
    Failed,
};

struct Rtw89PreflightContract
{
    Rtw89PreflightPhase phase;
    Rtw89Status last_status;
    u64 generation;
    u16 device_id;
    Rtw89ChipGen chip_gen;
    u32 staged_section_count;
    u32 staged_payload_bytes;
    bool hw_mmio_allowed; // Always false — live MMIO is strictly [HW-GATED].
};

void Rtw89PreflightInit(Rtw89PreflightContract* contract);
Rtw89Status Rtw89PreflightAcceptIdentity(Rtw89PreflightContract* contract, const Rtw89PciIdentity& identity);
Rtw89Status Rtw89PreflightAcceptBar(Rtw89PreflightContract* contract, const Rtw89BarResource& bar);
Rtw89Status Rtw89PreflightAcceptFirmware(Rtw89PreflightContract* contract, const u8* blob, u64 blob_bytes,
                                         Rtw89FwSectionPlan* out_plan);
Rtw89Status Rtw89PreflightAcceptRings(Rtw89PreflightContract* contract, const Rtw89RingSpec* specs, u32 spec_count);
bool Rtw89PreflightMayTouchMmio(const Rtw89PreflightContract& contract);
Rtw89Status Rtw89PreflightRequestMmioAccess(const Rtw89PreflightContract* contract);
Rtw89Status Rtw89PreflightBeginTeardown(Rtw89PreflightContract* contract);
Rtw89Status Rtw89PreflightFinishTeardown(Rtw89PreflightContract* contract);

} // namespace duetos::drivers::net::rtw89
