#pragma once

#include "drivers/net/mt76.h"
#include "drivers/net/mt7921_contract.h"
#include "util/types.h"

/*
 * DuetOS — MediaTek MT7921 / MT7922 / MT7925 WFDMA v2/v3 Ring, Connac2/3
 * TXD/RXD Packet Builder/Parser, and Firmware Scatter-Download Staging Engine.
 *
 * Clean-room freestanding implementation covering:
 *   - 16-byte WFDMA hardware descriptors (`MtWfdmaDesc`) for both WFDMA v2
 *     (MT7921/MT7922, 32-bit DMA space) and WFDMA v3 (MT7925, 36-bit extended
 *     DMA addresses packed into `desc.info`).
 *   - Multi-segment scatter-gather TX ring encoder and RX/TX `DDONE`
 *     completion drainer (`MtWfdmaRing`) over caller-owned descriptor arrays.
 *   - Connac2/Connac3 8-dword (32-byte) TXD (TXWI) and RXD (RXWI Normal,
 *     TXS status, and RXV PHY telemetry) builders and parsers.
 *   - MCU Legacy + Unified Command and Firmware Scatter-Download envelope
 *     builders (`MCU_CMD_TARGET_ADDRESS_LEN_REQ`, `MCU_CMD_FW_SCATTER`,
 *     `MCU_CMD_PATCH_START_REQ`, `MCU_CMD_PATCH_FINISH_REQ`,
 *     `MCU_CMD_PATCH_SEM_CONTROL`, `MCU_CMD_FW_START_REQ`) plus IEEE CRC-32
 *     and bounded 4 KiB chunk staging over validated ROM patch + RAM images.
 *
 * Hardware safety: this module performs ZERO PCI BAR0 MMIO reads or writes.
 * Live-silicon execution remains strictly fail-closed (`[HW-GATED]`).
 *
 * Threading:
 *   - Stateless encode/decode/CRC/planner functions: [any context, reentrant].
 *   - `MtWfdmaRing` methods: [single owning TX/RX queue context], not thread-safe.
 */

namespace duetos::drivers::net
{

// ---------------------------------------------------------------------------
// WFDMA v2 / v3 hardware descriptor constants & status taxonomy
// ---------------------------------------------------------------------------

inline constexpr u32 kMtWfdmaDescBytes = 16u;
inline constexpr u32 kMtWfdmaMinRingDescs = 2u;
inline constexpr u32 kMtWfdmaMaxRingDescs = 4096u;
inline constexpr u32 kMtWfdmaMaxSegmentBytes = 0x3FFFu; // 14-bit SD_LEN0 / SD_LEN1 (16383 bytes)
inline constexpr u32 kMtWfdmaMaxTxSegments = 16u;
inline constexpr u64 kMtWfdmaV2AddressLimit = 0x100000000ull; // 32-bit DMA (4 GiB)
inline constexpr u64 kMtWfdmaV3AddressLimit = 1ull << 36;     // 36-bit DMA (64 GiB)

// MtWfdmaDesc::ctrl bitfields (MediaTek Connac2/Connac3 WFDMA ABI).
inline constexpr u32 kMtWfdmaCtrlSdLen1Mask = 0x00003FFFu;
inline constexpr u32 kMtWfdmaCtrlLs1 = 1u << 14;
inline constexpr u32 kMtWfdmaCtrlBurst = 1u << 15;
inline constexpr u32 kMtWfdmaCtrlSdLen0Shift = 16u;
inline constexpr u32 kMtWfdmaCtrlSdLen0Mask = 0x3FFF0000u;
inline constexpr u32 kMtWfdmaCtrlLs0 = 1u << 30;
inline constexpr u32 kMtWfdmaCtrlDdone = 1u << 31;

// MtWfdmaDesc::info bitfields.
inline constexpr u32 kMtWfdmaV2TokenMask = 0x0000FFFFu;
inline constexpr u32 kMtWfdmaV3Buf0HiShift = 0u;
inline constexpr u32 kMtWfdmaV3Buf0HiMask = 0x0000000Fu;
inline constexpr u32 kMtWfdmaV3Buf1HiShift = 16u;
inline constexpr u32 kMtWfdmaV3Buf1HiMask = 0x000F0000u;
inline constexpr u32 kMtWfdmaV3TokenShift = 20u;
inline constexpr u32 kMtWfdmaV3TokenMask = 0xFFF00000u;
inline constexpr u16 kMtWfdmaV3MaxToken = 0x0FFFu;

enum class MtWfdmaVersion : u8
{
    V2 = 2, // MT7921 / MT7922 (Connac2, 32-bit DMA addresses)
    V3 = 3, // MT7925 (Connac3, 36-bit extended DMA addresses in desc.info)
};

enum class MtWfdmaDirection : u8
{
    Tx = 0,
    Rx = 1,
};

enum class MtWfdmaStatus : u8
{
    Ok = 0,
    InvalidArgument,
    NotInitialized,
    RingFull,
    RingEmpty,
    RingCountInvalid,
    DmaAddressInvalid,
    DmaAlignmentInvalid,
    SegmentLengthInvalid,
    SegmentCountInvalid,
    BufferTooSmall,
    FrameTruncated,
    MalformedDescriptor,
    CrcMismatch,
    FirmwareInvalid,
    ChunkOverflow,
    HardwareGated,
};

const char* MtWfdmaStatusName(MtWfdmaStatus status);

/// Hardware 16-byte WFDMA v2/v3 descriptor (little-endian).
struct MtWfdmaDesc
{
    u32 buf0; // Segment 0 DMA address [31:0]
    u32 ctrl; // sd_len1[13:0] | ls1[14] | burst[15] | sd_len0[29:16] | ls0[30] | ddone[31]
    u32 buf1; // Segment 1 DMA address [31:0]
    u32 info; // V2: token[15:0]; V3: buf0[35:32] at [3:0], buf1[35:32] at [19:16], token[11:0] at [31:20]
};
static_assert(sizeof(MtWfdmaDesc) == kMtWfdmaDescBytes, "MtWfdmaDesc must be exactly 16 bytes");

struct MtWfdmaDescFields
{
    u64 buf0_dma;
    u64 buf1_dma;
    u32 sd_len0;
    u32 sd_len1;
    u16 token_id;
    bool ls0;
    bool ls1;
    bool burst;
    bool ddone;
};

struct MtWfdmaSegment
{
    u64 dma_addr;
    u32 length;
};

struct MtWfdmaCompletion
{
    u32 first_desc_idx;
    u32 desc_count;
    u32 total_bytes;
    u64 first_buf_dma;
    u16 token_id;
};

MtWfdmaStatus MtWfdmaEncodeDesc(MtWfdmaVersion version, const MtWfdmaDescFields& fields, MtWfdmaDesc* out_desc);
MtWfdmaStatus MtWfdmaDecodeDesc(MtWfdmaVersion version, const MtWfdmaDesc& desc, MtWfdmaDescFields* out_fields);

/// Mark a descriptor as hardware-completed (`DDONE=1`) with actual transferred
/// segment lengths, preserving `ls0`, `ls1`, and `burst` bits.
MtWfdmaStatus MtWfdmaDescMarkDone(MtWfdmaDesc* desc, u32 actual_sd_len0, u32 actual_sd_len1);

/// Multi-segment scatter-gather TX / RX descriptor ring controller.
/// Operates exclusively on caller-owned descriptor memory (no heap, no MMIO).
class MtWfdmaRing
{
  public:
    MtWfdmaRing() = default;

    MtWfdmaStatus Init(MtWfdmaDesc* descriptors, u64 ring_dma_base, u32 capacity, MtWfdmaVersion version,
                       MtWfdmaDirection direction);

    /// Atomically enqueue a 1..16 segment scatter-gather TX packet (packed 2
    /// segments per WFDMA descriptor). Segment 0 must be 4-byte aligned.
    MtWfdmaStatus EnqueueTx(const MtWfdmaSegment* segments, u32 segment_count, u16 token_id, u32* out_descs_used);

    /// Post a single 4-byte-aligned RX receive buffer descriptor.
    MtWfdmaStatus PostRxBuffer(u64 buf_dma_addr, u32 buf_len, u16 token_id);

    /// Drain completed TX packets whose entire descriptor chain has `DDONE=1`.
    MtWfdmaStatus DrainTxCompletions(MtWfdmaCompletion* out_completions, u32 max_completions, u32* out_count);

    /// Drain completed RX descriptors/chains with `DDONE=1`.
    MtWfdmaStatus DrainRxCompletions(MtWfdmaCompletion* out_completions, u32 max_completions, u32* out_count);

    bool IsInitialized() const { return initialized_; }
    MtWfdmaVersion Version() const { return version_; }
    MtWfdmaDirection Direction() const { return direction_; }
    u32 Capacity() const { return capacity_; }
    u32 UsedSlots() const { return queued_; }
    u32 FreeSlots() const { return initialized_ ? (capacity_ - 1u - queued_) : 0u; }
    u32 CpuIdx() const { return cpu_idx_; }
    u32 DmaIdx() const { return dma_idx_; }
    u32 WrapCount() const { return wrap_count_; }
    u64 SubmittedPackets() const { return total_submitted_packets_; }
    u64 CompletedPackets() const { return total_completed_packets_; }
    u64 SubmittedDescs() const { return total_submitted_descs_; }
    u64 CompletedDescs() const { return total_completed_descs_; }
    u64 RingDmaBase() const { return ring_dma_base_; }

  private:
    u32 AdvanceIdx(u32 idx, bool count_wrap);

    MtWfdmaDesc* descriptors_ = nullptr;
    u64 ring_dma_base_ = 0;
    u32 capacity_ = 0;
    u32 cpu_idx_ = 0;
    u32 dma_idx_ = 0;
    u32 queued_ = 0;
    u32 wrap_count_ = 0;
    u64 total_submitted_packets_ = 0;
    u64 total_completed_packets_ = 0;
    u64 total_submitted_descs_ = 0;
    u64 total_completed_descs_ = 0;
    MtWfdmaVersion version_ = MtWfdmaVersion::V2;
    MtWfdmaDirection direction_ = MtWfdmaDirection::Tx;
    bool initialized_ = false;
};

// ---------------------------------------------------------------------------
// MediaTek Connac2 / Connac3 TXD (TXWI 8-dword) & RXD (Normal + TXS + RXV)
// ---------------------------------------------------------------------------

inline constexpr u32 kMtTxdBytes = 32u;           // 8 dwords (long TXD/TXWI)
inline constexpr u32 kMtRxdNormalBaseBytes = 24u; // 6 dwords base Normal RXD
inline constexpr u32 kMtRxdTxsEntryBytes = 32u;   // 8 dwords per TXS entry
inline constexpr u32 kMtRxdRxvBytes = 16u;        // 4 dwords RXV block
inline constexpr u32 kMtRxdMaxTxsEntries = 8u;

enum class MtConnacGen : u8
{
    Connac2 = 2, // MT7921 / MT7922
    Connac3 = 3, // MT7925
};

enum class MtTxdPktFormat : u8
{
    Tx80211 = 0,
    Cmd = 1,
    Fwdl = 2,
    Tx8023 = 3,
};

enum class MtTxdHdrFormat : u8
{
    Eth8023 = 0,
    Cmd = 1,
    Wifi80211 = 2,
    Wifi80211Enhanced = 3,
};

struct MtTxdConfig
{
    u16 total_bytes; // Includes 32-byte TXD + frame bytes
    MtTxdPktFormat pkt_format;
    u8 queue_idx; // 7-bit WFDMA/LMAC queue index (0..127)
    u16 wlan_idx; // 10-bit on Connac2 (0..1023), 12-bit on Connac3 (0..4095)
    MtTxdHdrFormat hdr_format;
    u8 hdr_bytes;  // 802.11 MAC header length (even, 24..30 when Wifi80211)
    u8 tid;        // 3-bit QoS TID (0..7)
    u8 hdr_pad_2b; // 2-bit header padding indicator (0..3)
    u8 band_idx;   // 2-bit band index (0..3)
    u8 own_mac;    // 6-bit own MAC/BSSID index (0..63)
    bool long_format;

    u8 frame_type;    // 2-bit 802.11 FC type (0=Mgmt, 1=Ctrl, 2=Data)
    u8 frame_subtype; // 4-bit 802.11 FC subtype (0..15)
    bool fixed_rate_enable;
    bool no_ack;
    bool protect;
    u8 max_tx_time; // 8-bit remaining TX time

    u8 rem_tx_count; // 5-bit retry budget (0..31)
    u16 seq_num;     // 12-bit 802.11 sequence number (0..4095)
    bool sn_valid;
    bool ba_disable;

    u32 pn_low;
    u16 pn_high;
    u8 pid; // Packet ID correlated with TXS completion
    bool txs_to_host;
    bool txs_to_mcu;
    bool txs_long_fmt;

    u16 fixed_rate_code; // 14-bit fixed rate code (MCS/mode/NSS)
    u8 bw;               // 2-bit bandwidth (0=20, 1=40, 2=80, 3=160/320)
    bool fixed_bw;
    bool hw_amsdu;
};

MtWfdmaStatus MtTxdEncode(MtConnacGen gen, const MtTxdConfig& cfg, u8* out_buf, u32 out_capacity);
MtWfdmaStatus MtTxdDecode(MtConnacGen gen, const u8* buf, u32 buf_len, MtTxdConfig* out_cfg);

// RXD group presence bitmask in DW1[20:16].
inline constexpr u8 kMtRxdGroup4 = 1u << 0; // +16 bytes
inline constexpr u8 kMtRxdGroup1 = 1u << 1; // +16 bytes
inline constexpr u8 kMtRxdGroup2 = 1u << 2; // +8 bytes
inline constexpr u8 kMtRxdGroup3 = 1u << 3; // +16 bytes
inline constexpr u8 kMtRxdGroup5 = 1u << 4; // +24 bytes

enum class MtRxdPktType : u8
{
    Txs = 0,          // TX Status report
    Rxv = 1,          // TX/RX Vector (PHY stats)
    Normal = 2,       // Normal 802.11 / 802.3 received frame
    TxFreeNotify = 3, // TX token free notification
    NormalMcu = 7,    // MCU event frame
};

struct MtRxdNormalInfo
{
    u16 rx_byte_count; // Total bytes including RXD + groups + optional pad + payload
    u16 wlan_idx;      // 10-bit Connac2 / 12-bit Connac3
    u8 group_mask;     // 5-bit kMtRxdGroup* mask
    bool hdr_offset_2b;
    u8 band_idx;
    u8 sec_mode;
    u8 bssid;
    bool hdr_trans;
    u8 channel;
    u8 mac_hdr_len;
    bool fcs_err;
    bool icv_err;
    bool tkip_mic_err;
    bool len_mismatch;
    bool deamsdu_err;
    bool ampdu;
    bool amsdu;
    u8 tid;
    u16 seq_num;
    u8 frag_num;
    bool unicast_to_me;
    bool multicast;
    bool broadcast;
    u32 timestamp_low;
    i8 rssi0_dbm;
    i8 rssi1_dbm;
    u8 snr;
    u8 rx_rate_mode;
    u32 payload_offset; // Computed by encoder/parser
    u32 payload_bytes;  // Computed by encoder/parser
};

struct MtTxsEntry
{
    u16 tx_rate;
    u8 tx_count;
    bool ack_error;
    bool mpdu_retry_limit;
    bool tx_ok;
    u8 txs_format;
    u32 timestamp;
    u16 wlan_idx;
    u8 pid;
    u8 tid;
    u16 seq_num;
    u16 tx_time_us;
};

struct MtRxvInfo
{
    u8 rcpi0;
    u8 rcpi1;
    u8 tx_mode;
    u8 mcs;
    u8 bw;
    u8 nss;
    u8 gi_ltf;
    u8 channel;
    u32 rx_airtime_us;
};

struct MtRxdParsed
{
    MtRxdPktType pkt_type;
    u16 total_bytes;
    MtRxdNormalInfo normal;
    u32 txs_count;
    MtTxsEntry txs_entries[kMtRxdMaxTxsEntries];
    MtRxvInfo rxv;
};

u32 MtRxdGroupExtensionBytes(u8 group_mask);
MtWfdmaStatus MtRxdNormalEncode(MtConnacGen gen, const MtRxdNormalInfo& info, u8* out_buf, u32 out_capacity,
                                u32* out_header_bytes);
MtWfdmaStatus MtRxdTxsEncode(const MtTxsEntry* entries, u32 entry_count, u8* out_buf, u32 out_capacity, u32* out_bytes);
MtWfdmaStatus MtRxdRxvEncode(const MtRxvInfo& info, u8* out_buf, u32 out_capacity, u32* out_bytes);
MtWfdmaStatus MtRxdParse(MtConnacGen gen, const u8* buf, u32 buf_len, MtRxdParsed* out_parsed);

// ---------------------------------------------------------------------------
// MCU Command Envelopes & Firmware Scatter-Download Staging Engine
// ---------------------------------------------------------------------------

inline constexpr u8 kMcuCmdTargetAddressLenReq = 0x01u;
inline constexpr u8 kMcuCmdFwStartReq = 0x02u;
inline constexpr u8 kMcuCmdPatchStartReq = 0x05u;
inline constexpr u8 kMcuCmdPatchFinishReq = 0x07u;
inline constexpr u8 kMcuCmdPatchSemControl = 0x10u;
inline constexpr u8 kMcuCmdFwScatter = 0xEEu;

inline constexpr u32 kMtMcuLegacyHeaderBytes = 64u;
inline constexpr u32 kMtMcuUnifiedHeaderBytes = 48u;
inline constexpr u32 kMtMcuFwdlScatterHeaderBytes = 32u;
inline constexpr u32 kMtFwScatterChunkMaxBytes = 4096u;
inline constexpr u8 kMtMcuQueueCmd = 0x20u;
inline constexpr u8 kMtMcuQueueFwdl = 0x1Eu;
inline constexpr u32 kMtPatchSemRelease = 0u;
inline constexpr u32 kMtPatchSemGet = 1u;
inline constexpr u8 kMtMcuUniOptAck = 0x01u;
inline constexpr u8 kMtMcuUniOptUniCmd = 0x02u;
inline constexpr u8 kMtMcuUniOptSetQuery = 0x04u;

/// Standard IEEE 802.3 CRC-32 (polynomial 0xEDB88320).
u32 MtCrc32(const u8* data, u32 length);

/// Build a 64-byte-header Legacy MCU command envelope (verified against
/// `mt7921::ValidateMcuEnvelope(Legacy, ...)`).
MtWfdmaStatus MtMcuBuildLegacyCommand(u8 cmd_id, u8 sequence, u8 destination, u8 set_query, const u8* payload,
                                      u16 payload_len, u8* out_buf, u32 out_capacity, u32* out_bytes);

/// Build a 48-byte-header Unified MCU command envelope (verified against
/// `mt7921::ValidateMcuEnvelope(Unified, ...)`).
MtWfdmaStatus MtMcuBuildUnifiedCommand(u16 cmd_id, u8 sequence, u8 options, const u8* payload, u16 payload_len,
                                       u8* out_buf, u32 out_capacity, u32* out_bytes);

MtWfdmaStatus MtMcuBuildPatchSemControl(bool acquire, u8 sequence, u8* out_buf, u32 out_capacity, u32* out_bytes);
MtWfdmaStatus MtMcuBuildPatchStartReq(u32 target_addr, u32 length, u32 data_mode, u8 sequence, u8* out_buf,
                                      u32 out_capacity, u32* out_bytes);
MtWfdmaStatus MtMcuBuildPatchFinishReq(u8 sequence, u8* out_buf, u32 out_capacity, u32* out_bytes);
MtWfdmaStatus MtMcuBuildTargetAddressLenReq(u32 target_addr, u32 length, u32 data_mode, u8 sequence, u8* out_buf,
                                            u32 out_capacity, u32* out_bytes);
MtWfdmaStatus MtMcuBuildFwStartReq(u32 start_override_addr, bool use_override, u8 sequence, u8* out_buf,
                                   u32 out_capacity, u32* out_bytes);

/// Build an `MCU_CMD_FW_SCATTER` packet: 32-byte FWDL TXD (`Q_IDX=0x1E`,
/// `PKT_FMT=2`, `DW1=0x80010000`) + bounded `<= 4096`-byte firmware chunk.
MtWfdmaStatus MtMcuBuildFwScatterPacket(const u8* chunk_data, u32 chunk_len, u8* out_buf, u32 out_capacity,
                                        u32* out_bytes);

enum class MtFwStageKind : u8
{
    RomPatch = 0,
    WifiRam = 1,
};

struct MtFwScatterChunk
{
    MtFwStageKind stage;
    u16 region_index;
    u16 chunk_index_in_region;
    u32 file_offset;
    u32 chip_target_addr;
    u32 length;
    u32 data_mode;
    u32 crc32;
    bool is_region_first;
    bool is_region_last;
};

struct MtFwStagingPlan
{
    Mt76Family family;
    MtWfdmaVersion wfdma_version;
    u32 rom_patch_region_count;
    u32 rom_patch_chunk_count;
    u32 rom_patch_payload_bytes;
    u32 rom_patch_crc32;
    u32 wifi_ram_region_count;
    u32 wifi_ram_download_region_count;
    u32 wifi_ram_chunk_count;
    u32 wifi_ram_payload_bytes;
    u32 wifi_ram_crc32;
    u32 total_chunk_count;
    u32 total_mcu_control_cmds;
    u32 start_override_address;
    bool has_start_override;
    bool live_mmio_gated; // Always true ([HW-GATED]).
};

/// Build a deterministic, CRC-verified scatter-download staging plan (bounded
/// <= 4 KiB DMA chunks) from validated ROM patch + Wi-Fi RAM containers.
MtWfdmaStatus MtFwBuildStagingPlan(Mt76Family family, const u8* rom_patch, u32 rom_patch_size, const u8* wifi_ram,
                                   u32 wifi_ram_size, MtFwScatterChunk* out_chunks, u32 max_chunks,
                                   MtFwStagingPlan* out_plan);

/// Verify a single scatter chunk's bounds and IEEE CRC-32 against its source
/// firmware image.
MtWfdmaStatus MtFwVerifyChunkCrc(const MtFwScatterChunk& chunk, const u8* source_blob, u32 source_blob_size);

/// Fail-closed hardware execution gate. Always returns
/// `MtWfdmaStatus::HardwareGated` (`[HW-GATED]`, zero BAR0 writes).
MtWfdmaStatus MtFwExecuteLiveHardwareStage(Mt76Family family);

} // namespace duetos::drivers::net
