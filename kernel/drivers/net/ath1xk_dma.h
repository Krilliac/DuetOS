#pragma once

#include "util/types.h"

/*
 * DuetOS — Qualcomm ath11k / ath12k MHI/BHI & HAL SRNG DMA staging engine.
 *
 * Covers the clean-room freestanding hardware contracts for:
 *   - QCA6390 (0x17CB:0x1101) — ath11k Wi-Fi 6
 *   - WCN6855 (0x17CB:0x1103) — ath11k Wi-Fi 6E
 *   - QCN9074 (0x17CB:0x1104) — ath11k Wi-Fi 6E
 *   - WCN7850 (0x17CB:0x1107) — ath12k Wi-Fi 7
 *
 * Components:
 *   1. MHI (Modem Host Interface) Channel Context (64 B), Event Ring Context
 *      (64 B), and Transfer Ring Element (TRE, 16 B) codecs with strict bounds,
 *      alignment, and pointer-in-ring invariants.
 *   2. BHI (Boot Host Interface) firmware ELF32/ELF64 AMSS scatter-segment
 *      staging planner (`Ath1xkBhiPlan`).
 *   3. HAL SRNG (Shared Ring) TCL data/cmd & WBM/REO completion ring encoder/
 *      drainer (`Ath1xkSrngRing`) with DWORD-indexed head/tail wrap-around,
 *      loop-counter tracking, and 64-byte ring base alignment checks.
 *   4. Fail-closed hardware preflight gate (`Ath1xkPreflightContract`) keeping
 *      all live MMIO strictly `[HW-GATED]`.
 *
 * Context: pure freestanding C++23 (`util/types.h` only), zero STL, zero
 * floating-point/SSE, zero live MMIO or kernel global state.
 */

namespace duetos::drivers::net::ath1xk
{

inline constexpr u16 kPciVendorQualcomm = 0x17CBu;
inline constexpr u16 kPciDeviceQca6390 = 0x1101u;
inline constexpr u16 kPciDeviceWcn6855 = 0x1103u;
inline constexpr u16 kPciDeviceQcn9074 = 0x1104u;
inline constexpr u16 kPciDeviceWcn7850 = 0x1107u;

inline constexpr u8 kPciBaseClassNetwork = 0x02u;
inline constexpr u8 kPciSubclassOther = 0x80u;
inline constexpr u8 kPciProgIfZero = 0x00u;

inline constexpr u8 kRequiredBarIndex = 0u;
inline constexpr u64 kMinBarBytesAth11kClient = 0x100000ull; // 1 MiB (QCA6390 / WCN6855)
inline constexpr u64 kMinBarBytesHighEnd = 0x200000ull;      // 2 MiB (QCN9074 / WCN7850)

// MHI constants.
inline constexpr u32 kMhiChannelContextBytes = 64u;
inline constexpr u32 kMhiEventContextBytes = 64u;
inline constexpr u32 kMhiTreBytes = 16u;
inline constexpr u32 kMhiMinRingEntries = 16u;
inline constexpr u32 kMhiMaxRingEntries = 4096u;
inline constexpr u32 kMhiMaxEventRings = 64u;
inline constexpr u32 kMhiMaxMsiVectors = 32u;
inline constexpr u32 kMhiMaxTreLen = 0xFFFFu;
inline constexpr u64 kMhiRingAlignBytes = 16ull;

// BHI constants.
inline constexpr u64 kBhiMaxImageBytes = 16ull * 1024ull * 1024ull;
inline constexpr u32 kBhiMaxProgramHeaders = 64u;
inline constexpr u32 kBhiMaxScatterEntries = 64u;
inline constexpr u64 kBhiStagingAlignBytes = 4096ull;
inline constexpr u32 kBhiMinChunkBytes = 4096u;
inline constexpr u32 kBhiMaxChunkBytes = 65536u;

// HAL SRNG constants.
inline constexpr u32 kSrngDescDwords = 8u;
inline constexpr u32 kSrngDescBytes = kSrngDescDwords * sizeof(u32); // 32 bytes
inline constexpr u32 kSrngMinEntries = 16u;
inline constexpr u32 kSrngMaxEntries = 4096u;
inline constexpr u64 kSrngBaseAlignBytes = 64ull;
inline constexpr u64 kHalMaxDmaAddr40Bit = 0xFFFFFFFFFFull;
inline constexpr u32 kHalMaxSwCookie = 0xFFFFFu;
inline constexpr u8 kHalMaxRbm = 0x0Fu;

// WBM/REO completion flags (bits[31:24] of info1).
inline constexpr u8 kCompFlagFirstMsdu = 0x01u;
inline constexpr u8 kCompFlagLastMsdu = 0x02u;
inline constexpr u8 kCompFlagMpduErr = 0x04u;
inline constexpr u8 kCompFlagTxAcked = 0x08u;
inline constexpr u8 kCompFlagKnownMask = 0x0Fu;

enum class Ath1xkStatus : u8
{
    Ok = 0,
    InvalidArgument,
    UnsupportedDevice,
    WrongPciClass,
    WrongBar,
    BarTooSmall,
    AddressOverflow,
    AlignmentInvalid,
    MhiContextInvalid,
    MhiTreInvalid,
    BhiImageTooSmall,
    BhiImageTooLarge,
    BhiElfInvalid,
    BhiSegmentCountInvalid,
    BhiSegmentOutOfBounds,
    BhiSegmentOverlap,
    BhiStagingExhausted,
    SrngConfigInvalid,
    SrngFull,
    SrngEmpty,
    SrngDescriptorInvalid,
    SrngRingSetIncomplete,
    InvalidStateTransition,
    HwGated,
};

const char* Ath1xkStatusName(Ath1xkStatus status);

enum class Ath1xkGeneration : u8
{
    None = 0,
    Ath11kWifi6,
    Ath11kWifi6E,
    Ath12kWifi7,
};

struct Ath1xkChipInfo
{
    u16 vendor_id;
    u16 device_id;
    Ath1xkGeneration generation;
    u8 preferred_bar;
    u64 min_bar_bytes;
    bool supports_6ghz;
    bool supports_wifi7;
    const char* name;
    const char* offline_amss_path;
    const char* offline_m3_path;
    const char* offline_board_path;
};

Ath1xkStatus Ath1xkChipFromPciId(u16 vendor_id, u16 device_id, Ath1xkChipInfo* out_info);

// ---------------------------------------------------------------------------
// MHI Channel Context, Event Ring Context, and 16-byte TRE codecs.
// ---------------------------------------------------------------------------

enum class MhiChannelState : u8
{
    Disabled = 0,
    Enabled = 1,
    Running = 2,
    Suspended = 3,
    Stop = 4,
    Error = 5,
};

enum class MhiBurstMode : u8
{
    Disable = 2,
    Enable = 3,
};

enum class MhiChannelType : u8
{
    Outbound = 1, // Host -> Device (UL)
    Inbound = 2,  // Device -> Host (DL)
};

struct Ath1xkMhiChannelContext
{
    u32 chcfg;
    u32 chtype;
    u32 erindex;
    u32 reserved0;
    u64 rbase;
    u64 rlen;
    u64 rp;
    u64 wp;
    u64 reserved1[2];
};
static_assert(sizeof(Ath1xkMhiChannelContext) == kMhiChannelContextBytes, "Ath1xkMhiChannelContext size drift");

struct Ath1xkMhiChannelConfig
{
    MhiChannelState state;
    MhiBurstMode burst_mode;
    u8 poll_cfg;
    MhiChannelType type;
    u32 er_index;
    u64 ring_base_dma;
    u64 ring_len_bytes;
    u64 read_ptr_dma;
    u64 write_ptr_dma;
};

struct Ath1xkMhiEventContext
{
    u32 intmod; // bits[15:0]=intmodc, bits[31:16]=intmodt
    u32 ertype; // 1 = valid event ring
    u32 msivec;
    u32 reserved0;
    u64 rbase;
    u64 rlen;
    u64 rp;
    u64 wp;
    u64 reserved1[2];
};
static_assert(sizeof(Ath1xkMhiEventContext) == kMhiEventContextBytes, "Ath1xkMhiEventContext size drift");

struct Ath1xkMhiEventConfig
{
    u16 intmod_count;
    u16 intmod_time_ms;
    u32 msi_vector;
    u64 ring_base_dma;
    u64 ring_len_bytes;
    u64 read_ptr_dma;
    u64 write_ptr_dma;
};

enum class MhiTreType : u8
{
    Noop = 1,
    Transfer = 2,
    ResetChannel = 16,
    StopChannel = 17,
    StartChannel = 18,
};

struct Ath1xkMhiTre
{
    u64 ptr;
    u32 dword0; // bits[15:0]=len, bits[31:16]=reserved(0)
    u32 dword1; // bit[0]=chain, bit[8]=ieob, bit[9]=ieot, bit[10]=bei, bits[23:16]=type, bits[31:24]=chid
};
static_assert(sizeof(Ath1xkMhiTre) == kMhiTreBytes, "Ath1xkMhiTre size drift");

struct Ath1xkMhiTreParams
{
    MhiTreType type;
    u8 channel_id;
    u64 buffer_dma;
    u16 length;
    bool chain;
    bool ieob;
    bool ieot;
    bool bei;
};

Ath1xkStatus Ath1xkMhiChannelContextEncode(const Ath1xkMhiChannelConfig& cfg, Ath1xkMhiChannelContext* out_ctx);
Ath1xkStatus Ath1xkMhiChannelContextDecode(const Ath1xkMhiChannelContext& ctx, Ath1xkMhiChannelConfig* out_cfg);

Ath1xkStatus Ath1xkMhiEventContextEncode(const Ath1xkMhiEventConfig& cfg, Ath1xkMhiEventContext* out_ctx);
Ath1xkStatus Ath1xkMhiEventContextDecode(const Ath1xkMhiEventContext& ctx, Ath1xkMhiEventConfig* out_cfg);

Ath1xkStatus Ath1xkMhiTreEncode(const Ath1xkMhiTreParams& params, Ath1xkMhiTre* out_tre);
Ath1xkStatus Ath1xkMhiTreDecode(const Ath1xkMhiTre& tre, Ath1xkMhiTreParams* out_params);

// ---------------------------------------------------------------------------
// BHI (Boot Host Interface) ELF32/ELF64 AMSS scatter-segment staging plan.
// ---------------------------------------------------------------------------

struct Ath1xkBhiScatterEntry
{
    u64 host_dma_addr;
    u64 device_paddr;
    u32 file_offset;
    u32 byte_length;
    u16 phdr_index;
    bool last_chunk_of_segment;
};

struct Ath1xkBhiPlan
{
    bool is_elf64;
    u16 elf_machine;
    u64 entry_point;
    u32 load_segment_count;
    u32 scatter_entry_count;
    u64 total_file_bytes;
    u64 total_mem_bytes;
    u64 staging_dma_used;
    Ath1xkBhiScatterEntry entries[kBhiMaxScatterEntries];
};

Ath1xkStatus Ath1xkBuildBhiStagingPlan(const u8* image, u64 image_bytes, u64 staging_dma_base, u64 staging_dma_bytes,
                                       u32 max_chunk_bytes, Ath1xkBhiPlan* out_plan);

// ---------------------------------------------------------------------------
// HAL SRNG (Shared Ring) TCL data/cmd & WBM/REO completion ring engine.
// ---------------------------------------------------------------------------

enum class Ath1xkSrngType : u8
{
    TclData = 0,
    TclCmd,
    Wbm2SwRelease,
    Reo2SwDst,
    Sw2ReoCmd,
    Count,
};

enum class Ath1xkSrngDir : u8
{
    Src = 0,
    Dst = 1,
};

struct Ath1xkTclDataDesc
{
    u32 buf_addr_lo;
    u32 buf_addr_hi_info; // addr[39:32] in [7:0], rbm in [11:8], sw_cookie in [31:12]
    u32 info0;            // encap_type[1:0], data_len[31:16]
    u32 info1;            // tid[7:0], vdev_id[15:8], search_type[19:16], lm_id[23:20], flags[31:24]
    u32 info2;            // pkt_offset[15:0], hlos_tid[31:16]
    u32 info3;            // search_index[19:0]
    u32 info4;            // metadata / timestamp
    u32 info5;            // ring_seq[19:0], loop_cnt[31:24]
};
static_assert(sizeof(Ath1xkTclDataDesc) == kSrngDescBytes, "Ath1xkTclDataDesc size drift");

struct Ath1xkTclDataParams
{
    u64 buf_dma_addr; // 40-bit DMA address
    u8 rbm;           // Return Buffer Manager ID (0..15)
    u32 sw_cookie;    // 20-bit host descriptor cookie
    u8 encap_type;    // 0=raw, 1=native-wifi, 2=ethernet, 3=802.3
    u16 data_len;     // 1..16383
    u8 tid;           // 0..15
    u8 vdev_id;       // 0..31
    u8 search_type;   // 0..3
    u8 lm_id;         // 0..3
    u8 flags;
    u16 pkt_offset;
    u32 search_index; // 20-bit peer AST index
    u32 metadata;
    u32 ring_seq; // 20-bit sequence tag
};

struct Ath1xkWbmReoCompDesc
{
    u32 buf_addr_lo;
    u32 buf_addr_hi_info; // addr[39:32] in [7:0], rbm in [11:8], sw_cookie in [31:12]
    u32 info0;            // rel_src[3:0], push_reason[7:4], status[15:8], msdu_len[31:16]
    u32 info1;            // peer_id[15:0], tid[23:16], flags[31:24]
    u32 info2;            // seq_num[15:0], retry_count[23:16]
    u32 info3;            // rssi_comb[15:0], phy_rate[31:16]
    u32 info4;            // timestamp
    u32 info5;            // loop_cnt[31:24]
};
static_assert(sizeof(Ath1xkWbmReoCompDesc) == kSrngDescBytes, "Ath1xkWbmReoCompDesc size drift");

struct Ath1xkWbmReoCompParams
{
    u64 buf_dma_addr;
    u8 rbm;
    u32 sw_cookie;
    u8 rel_src;
    u8 push_reason;
    u8 status;
    u16 msdu_len;
    u16 peer_id;
    u8 tid;
    u8 flags;
    u16 seq_num;
    u8 retry_count;
    u16 rssi_comb;
    u16 phy_rate;
    u32 timestamp;
    u8 loop_cnt;
};

struct Ath1xkSrngRing
{
    Ath1xkSrngType type;
    Ath1xkSrngDir dir;
    u64 dma_base;
    u32* ring_virt;
    u32 entry_dwords;
    u32 entry_count;
    u32 ring_dwords;
    u32 hp; // Head Pointer in DWORDs (multiple of entry_dwords)
    u32 tp; // Tail Pointer in DWORDs (multiple of entry_dwords)
    u32 pending_entries;
    u8 loop_cnt;
    u32 produced_count;
    u32 consumed_count;
    u32 wrap_count;
    bool initialized;
};

Ath1xkSrngDir Ath1xkSrngDirectionForType(Ath1xkSrngType type);

Ath1xkStatus Ath1xkSrngInit(Ath1xkSrngRing* ring, Ath1xkSrngType type, u64 dma_base, u32* ring_virt, u32 entry_count);
Ath1xkStatus Ath1xkSrngEnqueueTclData(Ath1xkSrngRing* ring, const Ath1xkTclDataParams& params, u32* out_entry_index);
Ath1xkStatus Ath1xkSrngDecodeTclData(const Ath1xkTclDataDesc& desc, Ath1xkTclDataParams* out_params, u8* out_loop_cnt);
Ath1xkStatus Ath1xkSrngAdvanceSrcTail(Ath1xkSrngRing* ring, u32 new_tp_dwords, u32* out_reclaimed);
Ath1xkStatus Ath1xkSrngPublishDstEntry(Ath1xkSrngRing* ring, const Ath1xkWbmReoCompParams& params,
                                       u32* out_entry_index);
Ath1xkStatus Ath1xkSrngDrainDst(Ath1xkSrngRing* ring, Ath1xkWbmReoCompParams* out_items, u32 max_items,
                                u32* out_drained);

// ---------------------------------------------------------------------------
// Fail-closed hardware preflight gate (`Ath1xkPreflightContract`) [HW-GATED].
// ---------------------------------------------------------------------------

struct Ath1xkPciIdentity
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

struct Ath1xkBarResource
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

struct Ath1xkSrngSpec
{
    Ath1xkSrngType type;
    u64 dma_base;
    u32 entry_count;
};

enum class Ath1xkPreflightPhase : u8
{
    Cold = 0,
    IdentityAccepted,
    BarAccepted,
    MhiConfigured,
    BhiStaged,
    HwGatedReady,
    TeardownPending,
    Failed,
};

struct Ath1xkPreflightContract
{
    Ath1xkPreflightPhase phase;
    Ath1xkStatus last_status;
    u64 generation;
    u16 device_id;
    Ath1xkGeneration chip_gen;
    u64 required_bar_bytes;
    u32 bhi_scatter_count;
    u64 bhi_total_bytes;
    bool hw_mmio_allowed; // Always false — live MMIO is strictly [HW-GATED].
};

void Ath1xkPreflightInit(Ath1xkPreflightContract* contract);
Ath1xkStatus Ath1xkPreflightAcceptIdentity(Ath1xkPreflightContract* contract, const Ath1xkPciIdentity& identity);
Ath1xkStatus Ath1xkPreflightAcceptBar(Ath1xkPreflightContract* contract, const Ath1xkBarResource& bar);
Ath1xkStatus Ath1xkPreflightAcceptMhi(Ath1xkPreflightContract* contract, const Ath1xkMhiChannelConfig& ul_channel,
                                      const Ath1xkMhiChannelConfig& dl_channel, const Ath1xkMhiEventConfig& event_ring);
Ath1xkStatus Ath1xkPreflightAcceptBhi(Ath1xkPreflightContract* contract, const u8* image, u64 image_bytes,
                                      u64 staging_dma_base, u64 staging_dma_bytes, u32 max_chunk_bytes,
                                      Ath1xkBhiPlan* out_plan);
Ath1xkStatus Ath1xkPreflightAcceptSrngSet(Ath1xkPreflightContract* contract, const Ath1xkSrngSpec* specs,
                                          u32 spec_count);
bool Ath1xkPreflightMayTouchMmio(const Ath1xkPreflightContract& contract);
Ath1xkStatus Ath1xkPreflightRequestMmioAccess(const Ath1xkPreflightContract* contract);
Ath1xkStatus Ath1xkPreflightBeginTeardown(Ath1xkPreflightContract* contract);
Ath1xkStatus Ath1xkPreflightFinishTeardown(Ath1xkPreflightContract* contract);

} // namespace duetos::drivers::net::ath1xk
