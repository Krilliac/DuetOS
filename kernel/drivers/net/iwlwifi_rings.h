#pragma once

#include "drivers/net/net.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — iwlwifi TX (TFD) + RX (RBD + rb_stts) DMA ring engine.
 *
 * The iwlwifi TX queue is a Transmit Frame Descriptor (TFD) ring;
 * each entry is 128 bytes covering up to 20 scatter-gather DMA
 * transfer buffers (TBs) with 36-bit physical DMA addresses and
 * 12-bit lengths (1..4095 bytes per TB).
 *
 * The RX path supports both Intel hardware generations:
 *   - Gen1 Legacy 32-bit shifted RBD (4 B/entry, phys >> 8, 256-byte
 *     aligned, addressing up to 40-bit physical memory), and
 *   - Gen2 Modern 64-bit RBD (8 B/entry, full 64-bit physical address).
 *
 * RX completion draining consumes hardware-closed slots from the
 * DMA-coherent `rb_stts` status block (`closed_rb_num`), extracts
 * packet length / RSSI / PHY rate metadata, delivers frame slices
 * to a caller callback, and recycles/replenishes each RBD slot cleanly.
 *
 * Layout per Linux iwlwifi/iwl-fh.h:
 *   TFD: 256-entry ring, 128 B/entry, 32 KiB total, 256-byte alignment.
 *   RBD: 256-entry ring, 4 B/entry (Legacy32Shift8) or 8 B/entry (Modern64).
 *
 * All MMIO accesses are strictly guarded when `mmio_virt == nullptr`
 * or out of BAR bounds so QEMU / host-test runs never perform unsafe
 * MMIO.
 */

namespace duetos::drivers::net
{

inline constexpr u32 kIwlTxRingSize = 256;
inline constexpr u32 kIwlRxRingSize = 256;
inline constexpr u32 kIwlTfdBytes = 128;
inline constexpr u32 kIwlTfdMaxTbs = 20;
inline constexpr u32 kIwlTfdMaxTbLen = 0xFFFu;           // 12-bit length max = 4095 bytes
inline constexpr u64 kIwlTfdMaxDmaAddr = 0xFFFFFFFFFULL; // 36-bit TFD TB DMA address ceiling
inline constexpr u32 kIwlRbdBytes = 8;                   // default Modern64 entry width
inline constexpr u32 kIwlRbdLegacy32Bytes = 4;           // Gen1 Legacy 32-bit shifted RBD
inline constexpr u32 kIwlRbdModern64Bytes = 8;           // Gen2 Modern 64-bit RBD
inline constexpr u32 kIwlRbdLegacyShift = 8;             // Legacy32Shift8 shifts phys >> 8
inline constexpr u64 kIwlRbdLegacyAlignMask = 0xFFULL;   // 256-byte alignment requirement
inline constexpr u64 kIwlRbdLegacyMaxPhys = 0xFFFFFFFF00ULL;
inline constexpr u32 kIwlRxDataBufBytes = 4096;
inline constexpr u32 kIwlRxLenMask = 0x3FFFu;        // 14-bit RX packet payload length mask
inline constexpr u16 kIwlRbSttsClosedMask = 0x0FFFu; // 12-bit modular closed_rb_num index
inline constexpr u32 kIwlNumTxQueues = 4;            // command + 3 priority queues

// Flow Handler (FH) register offsets — TX / RX ring programming.
inline constexpr u32 kFhTfdbBaseLow = 0x1900;
inline constexpr u32 kFhTfdbBaseHigh = 0x1904;
inline constexpr u32 kFhTcsrChnlNumRb = 0x1A00;
inline constexpr u32 kFhTcsrChnlTxBuf = 0x1A04;
inline constexpr u32 kFhTcsrChnlTxConfig = 0x1A08;
inline constexpr u32 kFhRscsrChnl0Stts = 0x1B00;
inline constexpr u32 kFhRscsrChnl0Wptr = 0x1BC0;
inline constexpr u32 kFhRscsrChnl0Rbdcb = 0x1BC8;
inline constexpr u32 kFhRscsrChnl0Sbrb = 0x1BCC;

// HBUS target write-pointer register — the TX doorbell. Modern
// iwlwifi (7000-series and later) writes (queue_id << 8) | new_wptr
// to this single MMIO offset to publish a freshly-built TFD.
inline constexpr u32 kHbusTargWrptr = 0x460;

// SCD (Scheduler) per-queue read-pointer registers. The chip
// publishes its TX read pointer here once a frame is on the air;
// the driver advances `tail` to match. Layout per Linux iwlwifi
// `iwl-prph.h`: SCD_BASE=0xa02c00, queue 0's RDPTR at +0x68,
// each subsequent queue +4. The pointer is a 9-bit modular index
// (mod 512); we mask with `(ring_size - 1)` to fit our 256-entry
// rings.
inline constexpr u32 kScdQueueRdptr0 = 0xa02c68;
inline constexpr u32 kScdQueueRdptrStride = 4;

// Standard iwlwifi RX command ID for 802.11 MPDU delivery.
inline constexpr u8 kIwlRxCmdMpdu = 0xC0u;

/// RBD physical-address encoding generation.
enum class IwlRbdFormat : u8
{
    Legacy32Shift8 = 0, // Gen1 (<7000-series): 32-bit entry storing (phys >> 8)
    Modern64 = 1,       // Gen2 (7000-series+): 64-bit entry storing full phys address
};

// Portable packed on-wire TFD + RX status structures (Clang/GCC + MSVC /W4 /WX).
#ifdef _MSC_VER
#pragma pack(push, 1)
#endif

struct
#ifndef _MSC_VER
    __attribute__((packed))
#endif
    IwlTfdTb
{
    u32 addr_lo;
    u16 hi_n_len; // bits[3:0] = addr[35:32], bits[15:4] = len[11:0]
};

struct
#ifndef _MSC_VER
    __attribute__((packed))
#endif
    IwlTfd
{
    u8 reserved[3];
    u8 num_tbs; // bits[4:0] = number of active transfer buffers (1..20)
    IwlTfdTb tbs[kIwlTfdMaxTbs];
    u32 pad;
};

/// Hardware-written RX status block (`rb_stts`) per Linux `struct iwl_rb_status`.
struct
#ifndef _MSC_VER
    __attribute__((packed))
#endif
    IwlRbStatus
{
    u16 closed_rb_num;   // bits[11:0] = index of last RB closed by hardware
    u16 closed_fr_num;   // last closed frame number
    u16 finished_rb_num; // last finished RB
    u16 finished_fr_num; // last finished frame
    u32 reserved[2];
};

/// RX DMA packet header placed at the start of each filled RX data slot.
struct
#ifndef _MSC_VER
    __attribute__((packed))
#endif
    IwlRxPacketHeader
{
    u32 len_n_flags;  // bits[13:0] = payload byte length, bits[31:14] = flags
    u8 cmd_id;        // e.g. kIwlRxCmdMpdu (0xC0)
    u8 group_id;      // command group (0 = legacy, 1 = DATA_PATH_GROUP)
    u16 sequence;     // RX queue / sequence identifier
    i8 rssi_dbm;      // received signal strength (dBm)
    u8 channel;       // 802.11 channel number
    u16 rate_n_flags; // PHY rate / modulation flags
};

#ifdef _MSC_VER
#pragma pack(pop)
#endif

static_assert(sizeof(IwlTfdTb) == 6, "IwlTfdTb layout drift");
static_assert(sizeof(IwlTfd) == kIwlTfdBytes, "TFD layout drift");
static_assert(sizeof(IwlRbStatus) == 16, "IwlRbStatus layout drift");
static_assert(sizeof(IwlRxPacketHeader) == 12, "IwlRxPacketHeader layout drift");

/// One scatter-gather DMA segment for `IwlTfdBuildScatterGather`.
struct IwlTfdSegment
{
    u64 dma_addr; // 36-bit physical DMA address (1..kIwlTfdMaxDmaAddr)
    u32 length;   // 1..kIwlTfdMaxTbLen (12-bit TFD TB length)
};

/// Decoded RX frame metadata delivered to `IwlRxDeliverFn`.
struct IwlRxFrameMeta
{
    u32 slot_index;
    u32 frame_len;
    u32 flags;
    u8 cmd_id;
    u8 group_id;
    u16 sequence;
    i8 rssi_dbm;
    u8 channel;
    u16 rate_n_flags;
};

using IwlRxDeliverFn = void (*)(const IwlRxFrameMeta& meta, const u8* frame_data, u32 frame_len, void* ctx);

struct IwlTxRing
{
    u32 queue_id;
    u32 size;
    u32 entry_bytes;
    u32 head;        // next write index
    u32 tail;        // next completion index
    u64 dma_addr;    // physical base (0 if not allocated)
    void* virt_base; // kernel-virtual base
    u32 doorbell_count;
    u32 completion_count;
    u32 stuck_polls; // consecutive polls where head == tail and a TX was outstanding
};

struct IwlRxRing
{
    u32 size;
    u32 entry_bytes;
    u32 read_index;
    u32 write_index;
    u64 dma_addr;
    void* virt_base;
    u64 data_pool_phys;
    void* data_pool_virt;
    u32 data_buf_bytes;
    u64 rb_stts_dma_addr;
    void* rb_stts_virt;
    IwlRbdFormat rbd_format;
    u32 frames_received;
    u32 ring_advance_count;
    u32 replenish_count;
    u32 malformed_packets;
};

struct IwlRingState
{
    IwlTxRing tx_queues[kIwlNumTxQueues];
    IwlRxRing rx_ring;
    bool initialized;
};

/// Build a multi-TB scatter-gather TFD covering up to 20 DMA segments.
/// Validates 12-bit length bounds (1..4095) and 36-bit DMA address bounds
/// (including segment end address). On failure zeroes `*out_tfd`.
/// Returns total byte length across all encoded TBs.
::duetos::core::Result<u32> IwlTfdBuildScatterGather(IwlTfd* out_tfd, const IwlTfdSegment* segments, u32 segment_count);

/// Build a header/payload split TFD for an IEEE 802.11 MAC header + MSDU
/// payload. TB[0] maps the MAC header (`mac_hdr_len` in 10..4095 B); if
/// `msdu_len > 0`, TB[1..N] map contiguous <= 4095-byte chunks of `msdu_dma`.
/// Returns total byte length across all encoded TBs.
::duetos::core::Result<u32> IwlTfdBuildHeaderPayload(IwlTfd* out_tfd, u64 mac_hdr_dma, u32 mac_hdr_len, u64 msdu_dma,
                                                     u32 msdu_len);

/// Decode transfer buffer `tb_index` from an encoded TFD.
::duetos::core::Result<IwlTfdSegment> IwlTfdDecodeTb(const IwlTfd& tfd, u32 tb_index);

/// Write one RBD entry in either `Legacy32Shift8` (phys >> 8, 256B-aligned)
/// or `Modern64` (full 64-bit phys) format.
::duetos::core::Result<void> IwlRbdWriteEntry(IwlRxRing& rx, u32 slot, u64 phys_addr);

/// Read and decode one RBD entry back to a 64-bit physical address.
::duetos::core::Result<u64> IwlRbdReadEntry(const IwlRxRing& rx, u32 slot);

/// Initialize TX/RX rings using the default `IwlRbdFormat::Modern64` format.
::duetos::core::Result<void> IwlRingsInit(NicInfo& n, IwlRingState* state);

/// Initialize TX/RX rings with an explicit RBD format (`Legacy32Shift8` or `Modern64`).
::duetos::core::Result<void> IwlRingsInitWithFormat(NicInfo& n, IwlRingState* state, IwlRbdFormat rbd_format);

::duetos::core::Result<void> IwlRingsTeardown(NicInfo& n, IwlRingState* state);

/// Submit a single contiguous frame on `queue_id` using the queue's scratch buffer.
::duetos::core::Result<void> IwlRingsSubmitTx(NicInfo& n, IwlRingState* state, u32 queue_id, const u8* frame,
                                              u32 frame_len);

/// Submit a pre-mapped multi-TB scatter-gather TFD directly on `queue_id`.
::duetos::core::Result<void> IwlRingsSubmitTxScatterGather(NicInfo& n, IwlRingState* state, u32 queue_id,
                                                           const IwlTfdSegment* segments, u32 segment_count);

/// Drain completed RX descriptors using the `rb_stts` status ring (`closed_rb_num`
/// wrap-around), extract 802.11 RX metadata header, deliver frame slices to
/// `deliver`, and recycle/replenish every consumed RBD slot cleanly.
/// `max_frames == 0` drains all currently closed slots. Returns number of valid
/// frames delivered.
u32 IwlRingsConsumeRxBatch(NicInfo& n, IwlRingState* state, u32 max_frames, IwlRxDeliverFn deliver, void* ctx);

/// Drain the RX ring. Services any pending `rb_stts` completions.
/// Returns the number of frames processed.
u32 IwlRingsServiceRx(NicInfo& n, IwlRingState* state);

/// Poll TX completions on `queue_id`: reads the chip's SCD read
/// pointer for the queue, advances `tail` to match, and reclaims
/// each completed slot.
u32 IwlRingsPollTxCompletions(NicInfo& n, IwlRingState* state, u32 queue_id);

/// Test seam for `IwlRingsPollTxCompletions` — same bookkeeping,
/// but the chip-side read pointer is supplied by the caller
/// instead of being read from MMIO.
u32 IwlRingsApplyTxCompletions(IwlRingState* state, u32 queue_id, u32 chip_rdptr);

/// Per-NIC singleton activation.
::duetos::core::Result<void> IwlRingsActivate(NicInfo& n);

/// Tear down the singleton ring state and clear the owner.
void IwlRingsDeactivate();

/// Watch-task service hook.
u32 IwlRingsServicePending(NicInfo& n);

void IwlRingsSelfTest();

} // namespace duetos::drivers::net
