// Host tests for Wave 25 Track 07: MediaTek MT7921/MT7922/MT7925 WFDMA v2/v3
// descriptor rings, Connac2/3 TXD/RXD codecs, MCU command & firmware
// scatter-download staging, and fail-closed preflight profiles.

#include "drivers/net/mt76.h"
#include "drivers/net/mt76_fw.h"
#include "drivers/net/mt7921_contract.h"
#include "drivers/net/mt7925_dma.h"
#include "host_test_helper.h"

#include <cstring>

using namespace duetos;
using namespace duetos::drivers::net;

namespace
{

void ClearBuf(u8* buf, u32 count)
{
    for (u32 i = 0; i < count; ++i)
        buf[i] = 0u;
}

void PutLe32(u8* buf, u32 val)
{
    buf[0] = static_cast<u8>(val & 0xFFu);
    buf[1] = static_cast<u8>((val >> 8u) & 0xFFu);
    buf[2] = static_cast<u8>((val >> 16u) & 0xFFu);
    buf[3] = static_cast<u8>((val >> 24u) & 0xFFu);
}

void PutBe32(u8* buf, u32 val)
{
    buf[0] = static_cast<u8>((val >> 24u) & 0xFFu);
    buf[1] = static_cast<u8>((val >> 16u) & 0xFFu);
    buf[2] = static_cast<u8>((val >> 8u) & 0xFFu);
    buf[3] = static_cast<u8>(val & 0xFFu);
}

u32 ReadLe32(const u8* buf)
{
    return static_cast<u32>(buf[0]) | (static_cast<u32>(buf[1]) << 8u) | (static_cast<u32>(buf[2]) << 16u) |
           (static_cast<u32>(buf[3]) << 24u);
}

// Synthetic 2-region ROM patch:
//   Header (96B) + 2 region entries (128B) = 224B table_end
//   Region 0: 5000B at offset 224 -> target 0x00900000 (2 chunks: 4096 + 904)
//   Region 1: 1000B at offset 5224 -> target 0x00904000 (1 chunk: 1000)
constexpr u32 kSynthPatchRegion0Bytes = 5000u;
constexpr u32 kSynthPatchRegion1Bytes = 1000u;
constexpr u32 kSynthPatchTableEnd = 96u + 2u * 64u;
constexpr u32 kSynthPatchTotalBytes = kSynthPatchTableEnd + kSynthPatchRegion0Bytes + kSynthPatchRegion1Bytes;

void BuildSyntheticRomPatch(u8* buf)
{
    ClearBuf(buf, kSynthPatchTotalBytes);
    PutBe32(buf + 32u, 0x44332211u);
    PutBe32(buf + 44u, 2u);

    // Region 0
    PutBe32(buf + 96u + 0u, 0x00040002u);
    PutBe32(buf + 96u + 4u, kSynthPatchTableEnd);
    PutBe32(buf + 96u + 8u, kSynthPatchRegion0Bytes);
    PutBe32(buf + 96u + 12u, 0x00900000u);
    PutBe32(buf + 96u + 16u, kSynthPatchRegion0Bytes);
    PutBe32(buf + 96u + 20u, 0xFFFFFFFFu);

    // Region 1
    PutBe32(buf + 160u + 0u, 0x00040002u);
    PutBe32(buf + 160u + 4u, kSynthPatchTableEnd + kSynthPatchRegion0Bytes);
    PutBe32(buf + 160u + 8u, kSynthPatchRegion1Bytes);
    PutBe32(buf + 160u + 12u, 0x00904000u);
    PutBe32(buf + 160u + 16u, kSynthPatchRegion1Bytes);
    PutBe32(buf + 160u + 20u, 0xFFFFFFFFu);

    for (u32 i = kSynthPatchTableEnd; i < kSynthPatchTotalBytes; ++i)
        buf[i] = static_cast<u8>((i * 13u + 5u) & 0xFFu);
}

// Synthetic 3-region Wi-Fi RAM image:
//   Region 0: 9000B downloadable + start_override (0x20), target 0x00915000 (3 chunks: 4096 + 4096 + 808)
//   Region 1: 4096B downloadable, target 0x02015C00 (1 exact 4 KiB chunk)
//   Region 2: 512B non-download metadata (0x40), skipped by scatter download
//   Table: 3 * 40B = 120B; Trailer: 36B
constexpr u32 kSynthRamRegion0Bytes = 9000u;
constexpr u32 kSynthRamRegion1Bytes = 4096u;
constexpr u32 kSynthRamRegion2Bytes = 512u;
constexpr u32 kSynthRamPayloadBytes = kSynthRamRegion0Bytes + kSynthRamRegion1Bytes + kSynthRamRegion2Bytes;
constexpr u32 kSynthRamTableOffset = kSynthRamPayloadBytes;
constexpr u32 kSynthRamTrailerOffset = kSynthRamTableOffset + 3u * 40u;
constexpr u32 kSynthRamTotalBytes = kSynthRamTrailerOffset + 36u;

void BuildSyntheticWifiRam(u8* buf)
{
    ClearBuf(buf, kSynthRamTotalBytes);
    for (u32 i = 0u; i < kSynthRamPayloadBytes; ++i)
        buf[i] = static_cast<u8>((i * 29u + 11u) & 0xFFu);

    // Region 0 (downloadable + override start address)
    PutLe32(buf + kSynthRamTableOffset + 16u, 0x00915000u);
    PutLe32(buf + kSynthRamTableOffset + 20u, kSynthRamRegion0Bytes);
    buf[kSynthRamTableOffset + 24u] = 0x20u;

    // Region 1 (downloadable, exact 4096B chunk)
    PutLe32(buf + kSynthRamTableOffset + 40u + 16u, 0x02015C00u);
    PutLe32(buf + kSynthRamTableOffset + 40u + 20u, kSynthRamRegion1Bytes);
    buf[kSynthRamTableOffset + 40u + 24u] = 0x00u;

    // Region 2 (non-download metadata)
    PutLe32(buf + kSynthRamTableOffset + 80u + 16u, 0u);
    PutLe32(buf + kSynthRamTableOffset + 80u + 20u, kSynthRamRegion2Bytes);
    buf[kSynthRamTableOffset + 80u + 24u] = 0x40u;

    // Trailer (36B)
    buf[kSynthRamTrailerOffset + 0u] = 0x0Du;
    buf[kSynthRamTrailerOffset + 1u] = 1u;
    buf[kSynthRamTrailerOffset + 2u] = 3u; // region_count
    buf[kSynthRamTrailerOffset + 3u] = 2u; // format version 2
    buf[kSynthRamTrailerOffset + 4u] = 1u;
}

void TestWfdmaV2MultiSegmentAndWraparound()
{
    MtWfdmaDesc ring_mem[6] = {};
    MtWfdmaRing tx_ring;
    EXPECT_EQ(tx_ring.Init(ring_mem, 0x00200000ull, 6u, MtWfdmaVersion::V2, MtWfdmaDirection::Tx), MtWfdmaStatus::Ok);
    EXPECT_TRUE(tx_ring.IsInitialized());
    EXPECT_EQ(tx_ring.Capacity(), 6u);
    EXPECT_EQ(tx_ring.FreeSlots(), 5u);
    EXPECT_EQ(tx_ring.UsedSlots(), 0u);
    EXPECT_EQ(tx_ring.WrapCount(), 0u);

    // 3-segment TX packet -> 2 descriptors (desc 0: seg0+seg1, desc 1: seg2 with ls0=1).
    const MtWfdmaSegment pkt1[3] = {
        {0x01001000ull, 32u},
        {0x01002004ull, 128u},
        {0x01003008ull, 512u},
    };
    u32 descs_used = 0u;
    EXPECT_EQ(tx_ring.EnqueueTx(pkt1, 3u, 0x1234u, &descs_used), MtWfdmaStatus::Ok);
    EXPECT_EQ(descs_used, 2u);
    EXPECT_EQ(tx_ring.UsedSlots(), 2u);
    EXPECT_EQ(tx_ring.FreeSlots(), 3u);
    EXPECT_EQ(tx_ring.CpuIdx(), 2u);

    MtWfdmaDescFields f0 = {};
    MtWfdmaDescFields f1 = {};
    EXPECT_EQ(MtWfdmaDecodeDesc(MtWfdmaVersion::V2, ring_mem[0], &f0), MtWfdmaStatus::Ok);
    EXPECT_EQ(MtWfdmaDecodeDesc(MtWfdmaVersion::V2, ring_mem[1], &f1), MtWfdmaStatus::Ok);
    EXPECT_EQ(f0.buf0_dma, 0x01001000ull);
    EXPECT_EQ(f0.sd_len0, 32u);
    EXPECT_EQ(f0.buf1_dma, 0x01002004ull);
    EXPECT_EQ(f0.sd_len1, 128u);
    EXPECT_FALSE(f0.ls0);
    EXPECT_FALSE(f0.ls1);
    EXPECT_FALSE(f0.ddone);
    EXPECT_EQ(f0.token_id, 0x1234u);

    EXPECT_EQ(f1.buf0_dma, 0x01003008ull);
    EXPECT_EQ(f1.sd_len0, 512u);
    EXPECT_EQ(f1.sd_len1, 0u);
    EXPECT_TRUE(f1.ls0);
    EXPECT_FALSE(f1.ls1);
    EXPECT_FALSE(f1.ddone);

    // 4-segment TX packet -> 2 descriptors (desc 2, desc 3 with ls1=1).
    const MtWfdmaSegment pkt2[4] = {
        {0x02001000ull, 32u},
        {0x02002000ull, 64u},
        {0x02003000ull, 100u},
        {0x02004000ull, 200u},
    };
    EXPECT_EQ(tx_ring.EnqueueTx(pkt2, 4u, 0x5678u, &descs_used), MtWfdmaStatus::Ok);
    EXPECT_EQ(descs_used, 2u);
    EXPECT_EQ(tx_ring.UsedSlots(), 4u);
    EXPECT_EQ(tx_ring.FreeSlots(), 1u);

    // Partial DDONE on desc 0 only must NOT drain pkt1 prematurely.
    EXPECT_EQ(MtWfdmaDescMarkDone(&ring_mem[0], 32u, 128u), MtWfdmaStatus::Ok);
    MtWfdmaCompletion comps[4] = {};
    u32 comp_count = 0u;
    EXPECT_EQ(tx_ring.DrainTxCompletions(comps, 4u, &comp_count), MtWfdmaStatus::Ok);
    EXPECT_EQ(comp_count, 0u);
    EXPECT_EQ(tx_ring.UsedSlots(), 4u);

    // Complete desc 1, desc 2, desc 3 -> drain both packets.
    EXPECT_EQ(MtWfdmaDescMarkDone(&ring_mem[1], 512u, 0u), MtWfdmaStatus::Ok);
    EXPECT_EQ(MtWfdmaDescMarkDone(&ring_mem[2], 32u, 64u), MtWfdmaStatus::Ok);
    EXPECT_EQ(MtWfdmaDescMarkDone(&ring_mem[3], 100u, 200u), MtWfdmaStatus::Ok);
    EXPECT_EQ(tx_ring.DrainTxCompletions(comps, 4u, &comp_count), MtWfdmaStatus::Ok);
    EXPECT_EQ(comp_count, 2u);
    EXPECT_EQ(comps[0].first_desc_idx, 0u);
    EXPECT_EQ(comps[0].desc_count, 2u);
    EXPECT_EQ(comps[0].total_bytes, 672u);
    EXPECT_EQ(comps[0].first_buf_dma, 0x01001000ull);
    EXPECT_EQ(comps[0].token_id, 0x1234u);
    EXPECT_EQ(comps[1].first_desc_idx, 2u);
    EXPECT_EQ(comps[1].desc_count, 2u);
    EXPECT_EQ(comps[1].total_bytes, 396u);
    EXPECT_EQ(comps[1].token_id, 0x5678u);
    EXPECT_EQ(tx_ring.UsedSlots(), 0u);
    EXPECT_EQ(tx_ring.DmaIdx(), 4u);

    // Push a 5-segment packet (3 descriptors) across the wraparound boundary (indices 4, 5, 0).
    const MtWfdmaSegment pkt3[5] = {
        {0x03000000ull, 32u}, {0x03000100ull, 40u}, {0x03000200ull, 50u}, {0x03000300ull, 60u}, {0x03000400ull, 70u},
    };
    EXPECT_EQ(tx_ring.EnqueueTx(pkt3, 5u, 0x00AAu, &descs_used), MtWfdmaStatus::Ok);
    EXPECT_EQ(descs_used, 3u);
    EXPECT_EQ(tx_ring.CpuIdx(), 1u);
    EXPECT_EQ(tx_ring.WrapCount(), 1u);

    EXPECT_EQ(MtWfdmaDescMarkDone(&ring_mem[4], 32u, 40u), MtWfdmaStatus::Ok);
    EXPECT_EQ(MtWfdmaDescMarkDone(&ring_mem[5], 50u, 60u), MtWfdmaStatus::Ok);
    EXPECT_EQ(MtWfdmaDescMarkDone(&ring_mem[0], 70u, 0u), MtWfdmaStatus::Ok);
    EXPECT_EQ(tx_ring.DrainTxCompletions(comps, 4u, &comp_count), MtWfdmaStatus::Ok);
    EXPECT_EQ(comp_count, 1u);
    EXPECT_EQ(comps[0].first_desc_idx, 4u);
    EXPECT_EQ(comps[0].desc_count, 3u);
    EXPECT_EQ(comps[0].total_bytes, 252u);
    EXPECT_EQ(comps[0].token_id, 0x00AAu);
    EXPECT_EQ(tx_ring.DmaIdx(), 1u);
    EXPECT_EQ(tx_ring.UsedSlots(), 0u);
    EXPECT_EQ(tx_ring.SubmittedPackets(), 3ull);
    EXPECT_EQ(tx_ring.CompletedPackets(), 3ull);
}

void TestWfdmaV3Extended36BitAndRejections()
{
    MtWfdmaDesc ring_mem[4] = {};
    MtWfdmaRing ring;

    // 36-bit high DMA ring base must fail on WFDMA v2 and succeed on WFDMA v3.
    const u64 high_ring_base = 0x0000000A12340000ull;
    EXPECT_EQ(ring.Init(ring_mem, high_ring_base, 4u, MtWfdmaVersion::V2, MtWfdmaDirection::Tx),
              MtWfdmaStatus::DmaAddressInvalid);
    EXPECT_EQ(ring.Init(ring_mem, high_ring_base + 8ull, 4u, MtWfdmaVersion::V3, MtWfdmaDirection::Tx),
              MtWfdmaStatus::DmaAlignmentInvalid);
    EXPECT_EQ(ring.Init(ring_mem, 0x0000001000000000ull, 4u, MtWfdmaVersion::V3, MtWfdmaDirection::Tx),
              MtWfdmaStatus::DmaAddressInvalid);
    EXPECT_EQ(ring.Init(ring_mem, high_ring_base, 1u, MtWfdmaVersion::V3, MtWfdmaDirection::Tx),
              MtWfdmaStatus::RingCountInvalid);
    EXPECT_EQ(ring.Init(ring_mem, high_ring_base, 4097u, MtWfdmaVersion::V3, MtWfdmaDirection::Tx),
              MtWfdmaStatus::RingCountInvalid);

    EXPECT_EQ(ring.Init(ring_mem, high_ring_base, 4u, MtWfdmaVersion::V3, MtWfdmaDirection::Tx), MtWfdmaStatus::Ok);
    EXPECT_EQ(ring.FreeSlots(), 3u);

    // 2-segment packet using 36-bit addresses (top nibbles 0xF and 0x7) + 12-bit token 0xABC.
    const MtWfdmaSegment segs_v3[2] = {
        {0x0000000F80001000ull, 64u},
        {0x00000007C0002004ull, 1500u},
    };
    u32 used = 0u;
    EXPECT_EQ(ring.EnqueueTx(segs_v3, 2u, 0x0ABCu, &used), MtWfdmaStatus::Ok);
    EXPECT_EQ(used, 1u);

    // Inspect raw hardware descriptor encoding of extended 36-bit DMA address bits in `info`.
    EXPECT_EQ(ring_mem[0].buf0, 0x80001000u);
    EXPECT_EQ(ring_mem[0].buf1, 0xC0002004u);
    EXPECT_EQ(ring_mem[0].info & kMtWfdmaV3Buf0HiMask, 0x0000000Fu);
    EXPECT_EQ((ring_mem[0].info & kMtWfdmaV3Buf1HiMask) >> kMtWfdmaV3Buf1HiShift, 0x7u);
    EXPECT_EQ((ring_mem[0].info & kMtWfdmaV3TokenMask) >> kMtWfdmaV3TokenShift, 0xABCu);

    MtWfdmaDescFields dec = {};
    EXPECT_EQ(MtWfdmaDecodeDesc(MtWfdmaVersion::V3, ring_mem[0], &dec), MtWfdmaStatus::Ok);
    EXPECT_EQ(dec.buf0_dma, 0x0000000F80001000ull);
    EXPECT_EQ(dec.buf1_dma, 0x00000007C0002004ull);
    EXPECT_EQ(dec.sd_len0, 64u);
    EXPECT_EQ(dec.sd_len1, 1500u);
    EXPECT_FALSE(dec.ls0);
    EXPECT_TRUE(dec.ls1);
    EXPECT_EQ(dec.token_id, 0x0ABCu);

    // Rejection checks must leave ring state untouched (UsedSlots stays 1, CpuIdx stays 1).
    const MtWfdmaSegment misaligned[1] = {{0x0000000100001002ull, 64u}};
    EXPECT_EQ(ring.EnqueueTx(misaligned, 1u, 1u, &used), MtWfdmaStatus::DmaAlignmentInvalid);

    const MtWfdmaSegment too_big[1] = {{0x0000000100001000ull, kMtWfdmaMaxSegmentBytes + 1u}};
    EXPECT_EQ(ring.EnqueueTx(too_big, 1u, 1u, &used), MtWfdmaStatus::SegmentLengthInvalid);

    const MtWfdmaSegment zero_len[1] = {{0x0000000100001000ull, 0u}};
    EXPECT_EQ(ring.EnqueueTx(zero_len, 1u, 1u, &used), MtWfdmaStatus::SegmentLengthInvalid);

    const MtWfdmaSegment past_36bit[1] = {{0x0000001000000000ull, 64u}};
    EXPECT_EQ(ring.EnqueueTx(past_36bit, 1u, 1u, &used), MtWfdmaStatus::DmaAddressInvalid);

    const MtWfdmaSegment crosses_36bit[1] = {{0x0000000FFFFFF000ull, 8192u}};
    EXPECT_EQ(ring.EnqueueTx(crosses_36bit, 1u, 1u, &used), MtWfdmaStatus::DmaAddressInvalid);

    EXPECT_EQ(ring.EnqueueTx(segs_v3, 2u, 0x1000u, &used), MtWfdmaStatus::InvalidArgument);
    EXPECT_EQ(ring.EnqueueTx(segs_v3, 0u, 1u, &used), MtWfdmaStatus::SegmentCountInvalid);
    EXPECT_EQ(ring.EnqueueTx(segs_v3, kMtWfdmaMaxTxSegments + 1u, 1u, &used), MtWfdmaStatus::SegmentCountInvalid);

    // Overflow rejection: only 2 free slots left, requesting 3 descriptors (6 segments) must fail atomically.
    const MtWfdmaSegment six_segs[6] = {
        {0x0000000100010000ull, 32u}, {0x0000000100011000ull, 32u}, {0x0000000100012000ull, 32u},
        {0x0000000100013000ull, 32u}, {0x0000000100014000ull, 32u}, {0x0000000100015000ull, 32u},
    };
    EXPECT_EQ(ring.EnqueueTx(six_segs, 6u, 5u, &used), MtWfdmaStatus::RingFull);
    EXPECT_EQ(ring.UsedSlots(), 1u);
    EXPECT_EQ(ring.CpuIdx(), 1u);

    // V2 32-bit boundary crossing rejection via MtWfdmaEncodeDesc.
    MtWfdmaDescFields v2_overflow = {};
    v2_overflow.buf0_dma = 0xFFFFF800ull;
    v2_overflow.sd_len0 = 4096u;
    MtWfdmaDesc dummy = {};
    EXPECT_EQ(MtWfdmaEncodeDesc(MtWfdmaVersion::V2, v2_overflow, &dummy), MtWfdmaStatus::DmaAddressInvalid);
}

void TestWfdmaRxDdoneDrainAndErrors()
{
    MtWfdmaDesc rx_mem[4] = {};
    MtWfdmaRing rx_ring;
    EXPECT_EQ(rx_ring.Init(rx_mem, 0x0000000C40000000ull, 4u, MtWfdmaVersion::V3, MtWfdmaDirection::Rx),
              MtWfdmaStatus::Ok);

    // Wrong direction call rejected.
    const MtWfdmaSegment seg[1] = {{0x0000000C40010000ull, 64u}};
    u32 used = 0u;
    EXPECT_EQ(rx_ring.EnqueueTx(seg, 1u, 1u, &used), MtWfdmaStatus::InvalidArgument);

    // Misaligned RX buffer rejected.
    EXPECT_EQ(rx_ring.PostRxBuffer(0x0000000C40010002ull, 2048u, 1u), MtWfdmaStatus::DmaAlignmentInvalid);

    // Post 3 RX buffers (fills ring to max capacity - 1).
    EXPECT_EQ(rx_ring.PostRxBuffer(0x0000000D20001000ull, 2048u, 0x101u), MtWfdmaStatus::Ok);
    EXPECT_EQ(rx_ring.PostRxBuffer(0x0000000E30002000ull, 2048u, 0x102u), MtWfdmaStatus::Ok);
    EXPECT_EQ(rx_ring.PostRxBuffer(0x0000000F40003000ull, 2048u, 0x103u), MtWfdmaStatus::Ok);
    EXPECT_EQ(rx_ring.PostRxBuffer(0x0000000F40004000ull, 2048u, 0x104u), MtWfdmaStatus::RingFull);

    // Complete first two RX buffers with actual received frame sizes.
    EXPECT_EQ(MtWfdmaDescMarkDone(&rx_mem[0], 118u, 0u), MtWfdmaStatus::Ok);
    EXPECT_EQ(MtWfdmaDescMarkDone(&rx_mem[1], 1480u, 0u), MtWfdmaStatus::Ok);

    MtWfdmaCompletion rx_comps[4] = {};
    u32 count = 0u;
    EXPECT_EQ(rx_ring.DrainRxCompletions(rx_comps, 4u, &count), MtWfdmaStatus::Ok);
    EXPECT_EQ(count, 2u);
    EXPECT_EQ(rx_comps[0].first_buf_dma, 0x0000000D20001000ull);
    EXPECT_EQ(rx_comps[0].total_bytes, 118u);
    EXPECT_EQ(rx_comps[0].token_id, 0x101u);
    EXPECT_EQ(rx_comps[1].first_buf_dma, 0x0000000E30002000ull);
    EXPECT_EQ(rx_comps[1].total_bytes, 1480u);
    EXPECT_EQ(rx_comps[1].token_id, 0x102u);
    EXPECT_EQ(rx_ring.UsedSlots(), 1u);

    // Zero-byte DDONE RX descriptor must be rejected as MalformedDescriptor.
    EXPECT_EQ(MtWfdmaDescMarkDone(&rx_mem[2], 0u, 0u), MtWfdmaStatus::Ok);
    EXPECT_EQ(rx_ring.DrainRxCompletions(rx_comps, 4u, &count), MtWfdmaStatus::MalformedDescriptor);

    // Unterminated DDONE descriptor (ls0=0, ls1=0) must be rejected as MalformedDescriptor.
    rx_mem[2].ctrl = (128u << kMtWfdmaCtrlSdLen0Shift) | kMtWfdmaCtrlDdone;
    EXPECT_EQ(rx_ring.DrainRxCompletions(rx_comps, 4u, &count), MtWfdmaStatus::MalformedDescriptor);
}

void TestConnac2And3TxdRxdRoundTrip()
{
    // 1. Connac2 (MT7921/MT7922) 802.11 management frame TXD round-trip.
    MtTxdConfig mgmt = {};
    mgmt.total_bytes = 32u + 24u + 80u;
    mgmt.pkt_format = MtTxdPktFormat::Tx80211;
    mgmt.queue_idx = 0x10u; // ALTX management queue
    mgmt.wlan_idx = 0x03FFu;
    mgmt.hdr_format = MtTxdHdrFormat::Wifi80211;
    mgmt.hdr_bytes = 24u;
    mgmt.tid = 0u;
    mgmt.hdr_pad_2b = 1u;
    mgmt.band_idx = 1u;
    mgmt.own_mac = 12u;
    mgmt.long_format = true;
    mgmt.frame_type = 0u;    // Management
    mgmt.frame_subtype = 4u; // Probe Request
    mgmt.fixed_rate_enable = true;
    mgmt.no_ack = true;
    mgmt.protect = false;
    mgmt.max_tx_time = 20u;
    mgmt.rem_tx_count = 7u;
    mgmt.seq_num = 0x5A5u;
    mgmt.sn_valid = true;
    mgmt.ba_disable = true;
    mgmt.pid = 0x33u;
    mgmt.txs_to_host = true;
    mgmt.fixed_rate_code = 0x004Bu;
    mgmt.bw = 0u;
    mgmt.fixed_bw = true;

    u8 txd_buf[kMtTxdBytes] = {};
    EXPECT_EQ(MtTxdEncode(MtConnacGen::Connac2, mgmt, txd_buf, static_cast<u32>(sizeof(txd_buf))), MtWfdmaStatus::Ok);
    MtTxdConfig decoded_mgmt = {};
    EXPECT_EQ(MtTxdDecode(MtConnacGen::Connac2, txd_buf, static_cast<u32>(sizeof(txd_buf)), &decoded_mgmt),
              MtWfdmaStatus::Ok);
    EXPECT_EQ(decoded_mgmt.total_bytes, mgmt.total_bytes);
    EXPECT_EQ(decoded_mgmt.pkt_format, mgmt.pkt_format);
    EXPECT_EQ(decoded_mgmt.queue_idx, mgmt.queue_idx);
    EXPECT_EQ(decoded_mgmt.wlan_idx, mgmt.wlan_idx);
    EXPECT_EQ(decoded_mgmt.hdr_format, mgmt.hdr_format);
    EXPECT_EQ(decoded_mgmt.hdr_bytes, mgmt.hdr_bytes);
    EXPECT_EQ(decoded_mgmt.hdr_pad_2b, mgmt.hdr_pad_2b);
    EXPECT_EQ(decoded_mgmt.band_idx, mgmt.band_idx);
    EXPECT_EQ(decoded_mgmt.own_mac, mgmt.own_mac);
    EXPECT_TRUE(decoded_mgmt.long_format);
    EXPECT_EQ(decoded_mgmt.frame_type, 0u);
    EXPECT_EQ(decoded_mgmt.frame_subtype, 4u);
    EXPECT_TRUE(decoded_mgmt.fixed_rate_enable);
    EXPECT_TRUE(decoded_mgmt.no_ack);
    EXPECT_EQ(decoded_mgmt.rem_tx_count, 7u);
    EXPECT_EQ(decoded_mgmt.seq_num, 0x5A5u);
    EXPECT_TRUE(decoded_mgmt.sn_valid);
    EXPECT_TRUE(decoded_mgmt.ba_disable);
    EXPECT_EQ(decoded_mgmt.pid, 0x33u);
    EXPECT_TRUE(decoded_mgmt.txs_to_host);
    EXPECT_EQ(decoded_mgmt.fixed_rate_code, 0x004Bu);
    EXPECT_TRUE(decoded_mgmt.fixed_bw);

    // Connac2 rejects 12-bit wlan_idx (> 0x3FF), Connac3 accepts it.
    MtTxdConfig data_c3 = {};
    data_c3.total_bytes = 32u + 26u + 1400u;
    data_c3.pkt_format = MtTxdPktFormat::Tx80211;
    data_c3.queue_idx = 2u; // AC_VI
    data_c3.wlan_idx = 0x0E12u;
    data_c3.hdr_format = MtTxdHdrFormat::Wifi80211;
    data_c3.hdr_bytes = 26u; // QoS 802.11 header
    data_c3.tid = 6u;
    data_c3.band_idx = 2u;
    data_c3.own_mac = 3u;
    data_c3.long_format = true;
    data_c3.frame_type = 2u;    // Data
    data_c3.frame_subtype = 8u; // QoS Data
    data_c3.protect = true;
    data_c3.rem_tx_count = 15u;
    data_c3.seq_num = 0x0F01u;
    data_c3.sn_valid = true;
    data_c3.pn_low = 0x11223344u;
    data_c3.pn_high = 0x5566u;
    data_c3.pid = 0x7Bu;
    data_c3.txs_to_host = true;
    data_c3.txs_long_fmt = true;
    data_c3.bw = 3u; // 160/320 MHz
    data_c3.hw_amsdu = true;

    EXPECT_EQ(MtTxdEncode(MtConnacGen::Connac2, data_c3, txd_buf, static_cast<u32>(sizeof(txd_buf))),
              MtWfdmaStatus::InvalidArgument);
    EXPECT_EQ(MtTxdEncode(MtConnacGen::Connac3, data_c3, txd_buf, static_cast<u32>(sizeof(txd_buf))),
              MtWfdmaStatus::Ok);
    EXPECT_EQ(MtTxdDecode(MtConnacGen::Connac2, txd_buf, static_cast<u32>(sizeof(txd_buf)), &decoded_mgmt),
              MtWfdmaStatus::MalformedDescriptor);

    MtTxdConfig decoded_c3 = {};
    EXPECT_EQ(MtTxdDecode(MtConnacGen::Connac3, txd_buf, static_cast<u32>(sizeof(txd_buf)), &decoded_c3),
              MtWfdmaStatus::Ok);
    EXPECT_EQ(decoded_c3.wlan_idx, 0x0E12u);
    EXPECT_EQ(decoded_c3.hdr_bytes, 26u);
    EXPECT_EQ(decoded_c3.tid, 6u);
    EXPECT_TRUE(decoded_c3.protect);
    EXPECT_EQ(decoded_c3.pn_low, 0x11223344u);
    EXPECT_EQ(decoded_c3.pn_high, 0x5566u);
    EXPECT_EQ(decoded_c3.pid, 0x7Bu);
    EXPECT_TRUE(decoded_c3.txs_long_fmt);
    EXPECT_EQ(decoded_c3.bw, 3u);
    EXPECT_TRUE(decoded_c3.hw_amsdu);

    // Invalid TXD lengths / small buffer rejected.
    EXPECT_EQ(MtTxdEncode(MtConnacGen::Connac3, data_c3, txd_buf, 31u), MtWfdmaStatus::BufferTooSmall);
    EXPECT_EQ(MtTxdDecode(MtConnacGen::Connac3, txd_buf, 16u, &decoded_c3), MtWfdmaStatus::FrameTruncated);

    // 2. Normal RXD (Connac3) with Group1|Group2|Group4 (+40B) + hdr_offset_2b (+2B) = 66B header.
    MtRxdNormalInfo rx_in = {};
    rx_in.group_mask = static_cast<u8>(kMtRxdGroup1 | kMtRxdGroup2 | kMtRxdGroup4);
    rx_in.hdr_offset_2b = true;
    const u32 expected_hdr = kMtRxdNormalBaseBytes + 16u + 8u + 16u + 2u; // 66
    rx_in.rx_byte_count = static_cast<u16>(expected_hdr + 200u);
    rx_in.wlan_idx = 0x0C34u;
    rx_in.band_idx = 2u;
    rx_in.sec_mode = 4u; // CCMP
    rx_in.bssid = 5u;
    rx_in.hdr_trans = false;
    rx_in.channel = 149u;
    rx_in.mac_hdr_len = 26u;
    rx_in.ampdu = true;
    rx_in.tid = 5u;
    rx_in.seq_num = 1234u;
    rx_in.frag_num = 0u;
    rx_in.unicast_to_me = true;
    rx_in.timestamp_low = 0xAABBCCDDu;
    rx_in.rssi0_dbm = static_cast<i8>(-47);
    rx_in.rssi1_dbm = static_cast<i8>(-52);
    rx_in.snr = 34u;
    rx_in.rx_rate_mode = 0x0Du; // EHT

    u8 rxd_pkt[300] = {};
    u32 rxd_hdr_bytes = 0u;
    EXPECT_EQ(
        MtRxdNormalEncode(MtConnacGen::Connac3, rx_in, rxd_pkt, static_cast<u32>(sizeof(rxd_pkt)), &rxd_hdr_bytes),
        MtWfdmaStatus::Ok);
    EXPECT_EQ(rxd_hdr_bytes, expected_hdr);

    MtRxdParsed parsed = {};
    EXPECT_EQ(MtRxdParse(MtConnacGen::Connac3, rxd_pkt, rx_in.rx_byte_count, &parsed), MtWfdmaStatus::Ok);
    EXPECT_EQ(parsed.pkt_type, MtRxdPktType::Normal);
    EXPECT_EQ(parsed.normal.wlan_idx, 0x0C34u);
    EXPECT_EQ(parsed.normal.payload_offset, expected_hdr);
    EXPECT_EQ(parsed.normal.payload_bytes, 200u);
    EXPECT_EQ(parsed.normal.channel, 149u);
    EXPECT_EQ(parsed.normal.seq_num, 1234u);
    EXPECT_EQ(parsed.normal.rssi0_dbm, static_cast<i8>(-47));
    EXPECT_EQ(parsed.normal.rssi1_dbm, static_cast<i8>(-52));
    EXPECT_EQ(parsed.normal.snr, 34u);
    EXPECT_TRUE(parsed.normal.ampdu);
    EXPECT_TRUE(parsed.normal.unicast_to_me);
    EXPECT_FALSE(parsed.normal.fcs_err);

    // Truncated RXD rejected.
    EXPECT_EQ(MtRxdParse(MtConnacGen::Connac3, rxd_pkt, rx_in.rx_byte_count - 1u, &parsed),
              MtWfdmaStatus::FrameTruncated);

    // 3. TXS RXD round-trip (2 status entries).
    MtTxsEntry txs_in[2] = {};
    txs_in[0].tx_rate = 0x024Du;
    txs_in[0].tx_count = 1u;
    txs_in[0].tx_ok = true;
    txs_in[0].txs_format = 1u;
    txs_in[0].timestamp = 0x10203040u;
    txs_in[0].wlan_idx = 0x0042u;
    txs_in[0].pid = 0x7Bu;
    txs_in[0].tid = 6u;
    txs_in[0].seq_num = 0x0F01u;
    txs_in[0].tx_time_us = 310u;

    txs_in[1].tx_rate = 0x0104u;
    txs_in[1].tx_count = 8u;
    txs_in[1].ack_error = true;
    txs_in[1].mpdu_retry_limit = true;
    txs_in[1].tx_ok = false;
    txs_in[1].wlan_idx = 0x0099u;
    txs_in[1].pid = 0x7Cu;
    txs_in[1].seq_num = 0x0F02u;

    u8 txs_buf[128] = {};
    u32 txs_bytes = 0u;
    EXPECT_EQ(MtRxdTxsEncode(txs_in, 2u, txs_buf, static_cast<u32>(sizeof(txs_buf)), &txs_bytes), MtWfdmaStatus::Ok);
    EXPECT_EQ(txs_bytes, 4u + 2u * kMtRxdTxsEntryBytes);
    EXPECT_EQ(MtRxdParse(MtConnacGen::Connac3, txs_buf, txs_bytes, &parsed), MtWfdmaStatus::Ok);
    EXPECT_EQ(parsed.pkt_type, MtRxdPktType::Txs);
    EXPECT_EQ(parsed.txs_count, 2u);
    EXPECT_TRUE(parsed.txs_entries[0].tx_ok);
    EXPECT_EQ(parsed.txs_entries[0].pid, 0x7Bu);
    EXPECT_EQ(parsed.txs_entries[0].seq_num, 0x0F01u);
    EXPECT_EQ(parsed.txs_entries[0].tx_time_us, 310u);
    EXPECT_TRUE(parsed.txs_entries[1].ack_error);
    EXPECT_TRUE(parsed.txs_entries[1].mpdu_retry_limit);
    EXPECT_FALSE(parsed.txs_entries[1].tx_ok);

    // 4. RXV RXD round-trip (Wi-Fi 7 EHT 320 MHz telemetry).
    MtRxvInfo rxv_in = {};
    rxv_in.rcpi0 = 148u;
    rxv_in.rcpi1 = 142u;
    rxv_in.tx_mode = 13u; // EHT-MU
    rxv_in.mcs = 13u;     // 4096-QAM
    rxv_in.bw = 4u;       // 320 MHz
    rxv_in.nss = 2u;
    rxv_in.gi_ltf = 3u;
    rxv_in.channel = 37u; // 6 GHz
    rxv_in.rx_airtime_us = 420u;

    u8 rxv_buf[32] = {};
    u32 rxv_bytes = 0u;
    EXPECT_EQ(MtRxdRxvEncode(rxv_in, rxv_buf, static_cast<u32>(sizeof(rxv_buf)), &rxv_bytes), MtWfdmaStatus::Ok);
    EXPECT_EQ(rxv_bytes, 4u + kMtRxdRxvBytes);
    EXPECT_EQ(MtRxdParse(MtConnacGen::Connac3, rxv_buf, rxv_bytes, &parsed), MtWfdmaStatus::Ok);
    EXPECT_EQ(parsed.pkt_type, MtRxdPktType::Rxv);
    EXPECT_EQ(parsed.rxv.rcpi0, 148u);
    EXPECT_EQ(parsed.rxv.mcs, 13u);
    EXPECT_EQ(parsed.rxv.bw, 4u);
    EXPECT_EQ(parsed.rxv.nss, 2u);
    EXPECT_EQ(parsed.rxv.channel, 37u);
    EXPECT_EQ(parsed.rxv.rx_airtime_us, 420u);
}

void TestMcuEnvelopesAndFirmwareScatterStaging()
{
    // Verify standard IEEE 802.3 CRC-32 test vector ("123456789" -> 0xCBF43926).
    const u8 check_vec[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    EXPECT_EQ(MtCrc32(check_vec, 9u), 0xCBF43926u);

    // Build and cross-validate all MCU command envelopes against mt7921::ValidateMcuEnvelope.
    u8 cmd_buf[128] = {};
    constexpr u32 kCmdBufCap = static_cast<u32>(sizeof(cmd_buf));
    u32 cmd_bytes = 0u;
    mt7921::McuSummary mcu = {};

    EXPECT_EQ(MtMcuBuildPatchSemControl(true, 1u, cmd_buf, kCmdBufCap, &cmd_bytes), MtWfdmaStatus::Ok);
    EXPECT_EQ(mt7921::ValidateMcuEnvelope(mt7921::McuEnvelopeKind::Legacy, cmd_buf, cmd_bytes, &mcu),
              mt7921::Status::Ok);
    EXPECT_EQ(mcu.command_id, kMcuCmdPatchSemControl);
    EXPECT_EQ(mcu.payload_bytes, 4u);
    EXPECT_EQ(ReadLe32(cmd_buf + kMtMcuLegacyHeaderBytes), kMtPatchSemGet);

    EXPECT_EQ(MtMcuBuildPatchStartReq(0x00900000u, 5000u, 0x80000000u, 2u, cmd_buf, kCmdBufCap, &cmd_bytes),
              MtWfdmaStatus::Ok);
    EXPECT_EQ(mt7921::ValidateMcuEnvelope(mt7921::McuEnvelopeKind::Legacy, cmd_buf, cmd_bytes, &mcu),
              mt7921::Status::Ok);
    EXPECT_EQ(mcu.command_id, kMcuCmdPatchStartReq);
    EXPECT_EQ(mcu.payload_bytes, 12u);
    EXPECT_EQ(ReadLe32(cmd_buf + kMtMcuLegacyHeaderBytes + 0u), 0x00900000u);
    EXPECT_EQ(ReadLe32(cmd_buf + kMtMcuLegacyHeaderBytes + 4u), 5000u);

    EXPECT_EQ(MtMcuBuildPatchFinishReq(3u, cmd_buf, kCmdBufCap, &cmd_bytes), MtWfdmaStatus::Ok);
    EXPECT_EQ(mt7921::ValidateMcuEnvelope(mt7921::McuEnvelopeKind::Legacy, cmd_buf, cmd_bytes, &mcu),
              mt7921::Status::Ok);
    EXPECT_EQ(mcu.command_id, kMcuCmdPatchFinishReq);

    EXPECT_EQ(MtMcuBuildTargetAddressLenReq(0x00915000u, 9000u, 0x80000000u, 4u, cmd_buf, kCmdBufCap, &cmd_bytes),
              MtWfdmaStatus::Ok);
    EXPECT_EQ(mt7921::ValidateMcuEnvelope(mt7921::McuEnvelopeKind::Legacy, cmd_buf, cmd_bytes, &mcu),
              mt7921::Status::Ok);
    EXPECT_EQ(mcu.command_id, kMcuCmdTargetAddressLenReq);
    EXPECT_EQ(mcu.payload_bytes, 12u);

    EXPECT_EQ(MtMcuBuildFwStartReq(0x00915000u, true, 5u, cmd_buf, kCmdBufCap, &cmd_bytes), MtWfdmaStatus::Ok);
    EXPECT_EQ(mt7921::ValidateMcuEnvelope(mt7921::McuEnvelopeKind::Legacy, cmd_buf, cmd_bytes, &mcu),
              mt7921::Status::Ok);
    EXPECT_EQ(mcu.command_id, kMcuCmdFwStartReq);
    EXPECT_EQ(mcu.payload_bytes, 8u);
    EXPECT_EQ(ReadLe32(cmd_buf + kMtMcuLegacyHeaderBytes + 0u), 1u);
    EXPECT_EQ(ReadLe32(cmd_buf + kMtMcuLegacyHeaderBytes + 4u), 0x00915000u);

    // Unified MCU command envelope (48-byte header).
    const u8 uni_payload[8] = {0xAAu, 0xBBu, 0xCCu, 0xDDu, 1u, 2u, 3u, 4u};
    EXPECT_EQ(MtMcuBuildUnifiedCommand(0x0024u, 6u,
                                       static_cast<u8>(kMtMcuUniOptAck | kMtMcuUniOptUniCmd | kMtMcuUniOptSetQuery),
                                       uni_payload, 8u, cmd_buf, kCmdBufCap, &cmd_bytes),
              MtWfdmaStatus::Ok);
    EXPECT_EQ(mt7921::ValidateMcuEnvelope(mt7921::McuEnvelopeKind::Unified, cmd_buf, cmd_bytes, &mcu),
              mt7921::Status::Ok);
    EXPECT_EQ(mcu.descriptor_bytes, 48u);
    EXPECT_EQ(mcu.command_id, 0x0024u);
    EXPECT_EQ(mcu.payload_bytes, 8u);

    // Build synthetic ROM patch + Wi-Fi RAM containers and generate full scatter-download plan.
    static u8 patch_blob[kSynthPatchTotalBytes];
    static u8 ram_blob[kSynthRamTotalBytes];
    BuildSyntheticRomPatch(patch_blob);
    BuildSyntheticWifiRam(ram_blob);

    MtFwScatterChunk chunks[16] = {};
    MtFwStagingPlan plan = {};
    EXPECT_EQ(MtFwBuildStagingPlan(Mt76Family::Mt7925, patch_blob, kSynthPatchTotalBytes, ram_blob, kSynthRamTotalBytes,
                                   chunks, 16u, &plan),
              MtWfdmaStatus::Ok);
    EXPECT_EQ(plan.family, Mt76Family::Mt7925);
    EXPECT_EQ(plan.wfdma_version, MtWfdmaVersion::V3);
    EXPECT_EQ(plan.rom_patch_region_count, 2u);
    EXPECT_EQ(plan.rom_patch_chunk_count, 3u);
    EXPECT_EQ(plan.rom_patch_payload_bytes, 6000u);
    EXPECT_EQ(plan.wifi_ram_region_count, 3u);
    EXPECT_EQ(plan.wifi_ram_download_region_count, 2u);
    EXPECT_EQ(plan.wifi_ram_chunk_count, 4u);
    EXPECT_EQ(plan.wifi_ram_payload_bytes, 13096u);
    EXPECT_EQ(plan.total_chunk_count, 7u);
    EXPECT_EQ(plan.total_mcu_control_cmds, 8u); // 4 fixed + 2 patch + 2 downloadable RAM
    EXPECT_TRUE(plan.has_start_override);
    EXPECT_EQ(plan.start_override_address, 0x00915000u);
    EXPECT_TRUE(plan.live_mmio_gated);

    // Verify every scatter chunk <= 4096B, CRC-32 valid, and can be framed as MCU_CMD_FW_SCATTER
    // and queued onto a WFDMA v3 FWDL ring at 36-bit DMA addresses.
    MtWfdmaDesc fwdl_descs[16] = {};
    MtWfdmaRing fwdl_ring;
    EXPECT_EQ(fwdl_ring.Init(fwdl_descs, 0x0000000B00000000ull, 16u, MtWfdmaVersion::V3, MtWfdmaDirection::Tx),
              MtWfdmaStatus::Ok);

    static u8 scatter_pkt[kMtMcuFwdlScatterHeaderBytes + kMtFwScatterChunkMaxBytes];
    for (u32 i = 0u; i < plan.total_chunk_count; ++i)
    {
        const MtFwScatterChunk& c = chunks[i];
        EXPECT_TRUE(c.length >= 1u && c.length <= kMtFwScatterChunkMaxBytes);
        const u8* src_blob = (c.stage == MtFwStageKind::RomPatch) ? patch_blob : ram_blob;
        const u32 src_size = (c.stage == MtFwStageKind::RomPatch) ? kSynthPatchTotalBytes : kSynthRamTotalBytes;
        EXPECT_EQ(MtFwVerifyChunkCrc(c, src_blob, src_size), MtWfdmaStatus::Ok);

        u32 scatter_bytes = 0u;
        EXPECT_EQ(MtMcuBuildFwScatterPacket(src_blob + c.file_offset, c.length, scatter_pkt,
                                            static_cast<u32>(sizeof(scatter_pkt)), &scatter_bytes),
                  MtWfdmaStatus::Ok);
        EXPECT_EQ(scatter_bytes, kMtMcuFwdlScatterHeaderBytes + c.length);
        const u32 dw0 = ReadLe32(scatter_pkt);
        EXPECT_EQ(dw0 & 0xFFFFu, scatter_bytes);
        EXPECT_EQ((dw0 >> 23u) & 0x3u, 2u);
        EXPECT_EQ((dw0 >> 25u) & 0x7Fu, static_cast<u32>(kMtMcuQueueFwdl));

        const MtWfdmaSegment seg = {0x0000000B10000000ull + static_cast<u64>(i) * 8192ull, scatter_bytes};
        u32 used = 0u;
        EXPECT_EQ(fwdl_ring.EnqueueTx(&seg, 1u, static_cast<u16>(i + 1u), &used), MtWfdmaStatus::Ok);
        EXPECT_EQ(used, 1u);
        EXPECT_EQ(MtWfdmaDescMarkDone(&fwdl_descs[i], scatter_bytes, 0u), MtWfdmaStatus::Ok);
    }

    MtWfdmaCompletion fwdl_comps[16] = {};
    u32 fwdl_drained = 0u;
    EXPECT_EQ(fwdl_ring.DrainTxCompletions(fwdl_comps, 16u, &fwdl_drained), MtWfdmaStatus::Ok);
    EXPECT_EQ(fwdl_drained, 7u);
    EXPECT_EQ(fwdl_ring.UsedSlots(), 0u);

    // Bit-flip corruption must fail chunk CRC verification.
    patch_blob[chunks[0].file_offset] ^= 0x01u;
    EXPECT_EQ(MtFwVerifyChunkCrc(chunks[0], patch_blob, kSynthPatchTotalBytes), MtWfdmaStatus::CrcMismatch);
    patch_blob[chunks[0].file_offset] ^= 0x01u;

    // Chunk array too small must fail with ChunkOverflow.
    MtFwStagingPlan small_plan = {};
    EXPECT_EQ(MtFwBuildStagingPlan(Mt76Family::Mt7922, patch_blob, kSynthPatchTotalBytes, ram_blob, kSynthRamTotalBytes,
                                   chunks, 6u, &small_plan),
              MtWfdmaStatus::ChunkOverflow);

    // Read-only mt76_fw staging-pair verification agrees with scatter chunk count & metadata.
    Mt76FirmwareStagingVerification verify = {};
    auto vr = Mt76FirmwareVerifyStagingPair(Mt76Family::Mt7922, patch_blob, kSynthPatchTotalBytes, ram_blob,
                                            kSynthRamTotalBytes, &verify);
    EXPECT_TRUE(vr.has_value());
    EXPECT_TRUE(verify.valid);
    EXPECT_EQ(verify.total_scatter_chunks, 7u);
    EXPECT_EQ(verify.rom_patch_regions, 2u);
    EXPECT_EQ(verify.wifi_ram_download_regions, 2u);
    EXPECT_EQ(verify.start_override_address, 0x00915000u);

    // Live hardware execution gate MUST fail closed ([HW-GATED]).
    EXPECT_EQ(MtFwExecuteLiveHardwareStage(Mt76Family::Mt7921), MtWfdmaStatus::HardwareGated);
    EXPECT_EQ(MtFwExecuteLiveHardwareStage(Mt76Family::Mt7922), MtWfdmaStatus::HardwareGated);
    EXPECT_EQ(MtFwExecuteLiveHardwareStage(Mt76Family::Mt7925), MtWfdmaStatus::HardwareGated);
}

void TestMt7921Mt7922Mt7925FailClosedPreflight()
{
    // Verify profile specs for MT7921, MT7922, MT7925.
    mt7921::ChipProfileSpec s7921 = {};
    mt7921::ChipProfileSpec s7922 = {};
    mt7921::ChipProfileSpec s7925 = {};
    EXPECT_EQ(mt7921::GetChipProfileSpec(mt7921::ChipProfile::Mt7921, &s7921), mt7921::Status::Ok);
    EXPECT_EQ(mt7921::GetChipProfileSpec(mt7921::ChipProfile::Mt7922, &s7922), mt7921::Status::Ok);
    EXPECT_EQ(mt7921::GetChipProfileSpec(mt7921::ChipProfile::Mt7925, &s7925), mt7921::Status::Ok);

    EXPECT_EQ(s7921.wfdma_version, 2u);
    EXPECT_EQ(s7921.dma_address_bits, 32u);
    EXPECT_EQ(s7921.minimum_bar_bytes, mt7921::kMinimumBarBytes);
    EXPECT_FALSE(s7921.live_mmio_authorized);

    EXPECT_EQ(s7922.wfdma_version, 2u);
    EXPECT_EQ(s7922.primary_device_id, 0x7922u);
    EXPECT_EQ(s7922.alternate_device_id, 0x0616u);
    EXPECT_FALSE(s7922.live_mmio_authorized);

    EXPECT_EQ(s7925.wfdma_version, 3u);
    EXPECT_EQ(s7925.dma_address_bits, 36u);
    EXPECT_EQ(s7925.minimum_bar_bytes, mt7921::kMinimumBarBytesMt7925);
    EXPECT_FALSE(s7925.live_mmio_authorized);

    EXPECT_FALSE(mt7921::ProfileLiveMmioAuthorized(mt7921::ChipProfile::Mt7921));
    EXPECT_FALSE(mt7921::ProfileLiveMmioAuthorized(mt7921::ChipProfile::Mt7922));
    EXPECT_FALSE(mt7921::ProfileLiveMmioAuthorized(mt7921::ChipProfile::Mt7925));

    // MT7922 identity accepts 14C3:7922, 14C3:0616, and ITTIM 0B48:7922; rejects 14C3:7925.
    mt7921::PciIdentity id = {0x14C3u, 0x0616u, 0x105Bu, 0xE0C6u, 0x02u, 0x80u, 0x00u, 0x00u, true};
    EXPECT_EQ(mt7921::ValidateIdentityForProfile(mt7921::ChipProfile::Mt7922, id), mt7921::Status::Ok);
    id.device_id = 0x7922u;
    EXPECT_EQ(mt7921::ValidateIdentityForProfile(mt7921::ChipProfile::Mt7922, id), mt7921::Status::Ok);
    id.vendor_id = 0x0B48u;
    EXPECT_EQ(mt7921::ValidateIdentityForProfile(mt7921::ChipProfile::Mt7922, id), mt7921::Status::Ok);
    id.vendor_id = 0x14C3u;
    id.device_id = 0x7925u;
    EXPECT_EQ(mt7921::ValidateIdentityForProfile(mt7921::ChipProfile::Mt7922, id), mt7921::Status::WrongPciIdentity);
    EXPECT_EQ(mt7921::ValidateIdentityForProfile(mt7921::ChipProfile::Mt7925, id), mt7921::Status::Ok);

    // MT7925 requires 2 MiB BAR0 (1 MiB BAR0 fails with BarTooSmall) and supports 36-bit DMA rings.
    mt7921::BarResource bar_1m = {0x0000007C02200000ull, 0x100000ull, 0x100000ull, 0u, true, true, true, true};
    mt7921::BarResource bar_2m = {0x0000007C02200000ull, 0x200000ull, 0x200000ull, 0u, true, true, true, true};
    EXPECT_EQ(mt7921::ValidateBarForProfile(mt7921::ChipProfile::Mt7922, bar_1m), mt7921::Status::Ok);
    EXPECT_EQ(mt7921::ValidateBarForProfile(mt7921::ChipProfile::Mt7925, bar_1m), mt7921::Status::BarTooSmall);
    EXPECT_EQ(mt7921::ValidateBarForProfile(mt7921::ChipProfile::Mt7925, bar_2m), mt7921::Status::Ok);

    const mt7921::RingLayout high_ring = {mt7921::RingKind::DataTx, 0x0000000900100000ull, 2048u, 16u};
    u64 ring_bytes = 0u;
    EXPECT_EQ(mt7921::ValidateRingLayoutForProfile(mt7921::ChipProfile::Mt7922, high_ring, &ring_bytes),
              mt7921::Status::RingDmaAddressInvalid);
    EXPECT_EQ(mt7921::ValidateRingLayoutForProfile(mt7921::ChipProfile::Mt7925, high_ring, &ring_bytes),
              mt7921::Status::Ok);
    EXPECT_EQ(ring_bytes, 2048ull * 16ull);

    // Full MT7925 profile contract lifecycle with 36-bit rings.
    static u8 patch_blob[kSynthPatchTotalBytes];
    static u8 ram_blob[kSynthRamTotalBytes];
    BuildSyntheticRomPatch(patch_blob);
    BuildSyntheticWifiRam(ram_blob);

    const mt7921::RingLayout mt7925_rings[] = {
        {mt7921::RingKind::DataTx, 0x0000000900100000ull, 2048u, 16u},
        {mt7921::RingKind::McuCommandTx, 0x0000000900108000ull, 256u, 16u},
        {mt7921::RingKind::FirmwareDownloadTx, 0x0000000900109000ull, 128u, 16u},
        {mt7921::RingKind::DataRx, 0x000000090010A000ull, 1536u, 16u},
        {mt7921::RingKind::McuEventRx, 0x0000000900110000ull, 8u, 16u},
        {mt7921::RingKind::McuWaRx, 0x0000000900111000ull, 512u, 16u},
    };
    mt7921::ContractState st = {};
    EXPECT_EQ(mt7921::ContractAcceptIdentityForProfile(&st, mt7921::ChipProfile::Mt7925, id), mt7921::Status::Ok);
    EXPECT_EQ(mt7921::ContractAcceptBarForProfile(&st, mt7921::ChipProfile::Mt7925, bar_2m), mt7921::Status::Ok);
    EXPECT_EQ(mt7921::ContractAcceptFirmwareSet(&st, patch_blob, kSynthPatchTotalBytes, ram_blob, kSynthRamTotalBytes),
              mt7921::Status::Ok);
    EXPECT_EQ(mt7921::ContractAcceptRingSetForProfile(&st, mt7921::ChipProfile::Mt7925, mt7925_rings,
                                                      static_cast<u64>(mt7921::RingKind::Count)),
              mt7921::Status::Ok);
    EXPECT_EQ(st.phase, mt7921::ContractPhase::ReadyForHardwareBringUp);

    // Read-only Mt76PreflightEvaluate & fail-closed Mt76Matches / Mt76BringUp (zero MMIO).
    struct Case
    {
        u16 vid;
        u16 did;
        u64 bar_bytes;
        Mt76Family family;
        u8 wfdma_ver;
    };
    const Case cases[] = {
        {0x14C3u, 0x7961u, 0x100000ull, Mt76Family::Mt7921, 2u},
        {0x14C3u, 0x0616u, 0x100000ull, Mt76Family::Mt7922, 2u},
        {0x14C3u, 0x7922u, 0x100000ull, Mt76Family::Mt7922, 2u},
        {0x14C3u, 0x7925u, 0x200000ull, Mt76Family::Mt7925, 3u},
    };

    for (const Case& c : cases)
    {
        NicInfo nic = {};
        nic.vendor_id = c.vid;
        nic.device_id = c.did;
        nic.subsystem_vendor_id = 0x105Bu;
        nic.subsystem_device_id = 0xE0C6u;
        nic.class_code = 0x02u;
        nic.subclass = 0x80u;
        nic.programming_interface = 0x00u;
        nic.revision_id = 0x00u;
        nic.subsystem_known = true;
        nic.mmio_phys = 0x0000007C02200000ull;
        nic.mmio_size = c.bar_bytes;
        nic.mmio_virt = nullptr; // Proves zero MMIO dereference
        nic.mmio_bar = 0u;

        Mt76PreflightReport rep = {};
        EXPECT_TRUE(Mt76PreflightEvaluate(nic, &rep));
        EXPECT_EQ(rep.family, c.family);
        EXPECT_EQ(rep.wfdma_version, c.wfdma_ver);
        EXPECT_TRUE(rep.identity_valid);
        EXPECT_TRUE(rep.bar_valid);
        EXPECT_TRUE(rep.hw_gated);
        EXPECT_TRUE(rep.rom_patch_basename != nullptr);
        EXPECT_TRUE(rep.wifi_ram_basename != nullptr);
        EXPECT_TRUE(rep.gate_reason != nullptr && std::strstr(rep.gate_reason, "[HW-GATED]") != nullptr);

        // Live-silicon bring-up remains strictly fail-closed.
        EXPECT_FALSE(Mt76Matches(c.vid, c.did));
        EXPECT_FALSE(Mt76BringUp(nic));
        EXPECT_FALSE(nic.driver_online);
        EXPECT_EQ(nic.chip_id, 0u);
    }

    EXPECT_STREQ(Mt76RomPatchBasenameForFamily(Mt76Family::Mt7921), mt7921::kRomPatchFirmwarePath);
    EXPECT_STREQ(Mt76RomPatchBasenameForFamily(Mt76Family::Mt7922), mt7921::kMt7922RomPatchFirmwarePath);
    EXPECT_STREQ(Mt76RomPatchBasenameForFamily(Mt76Family::Mt7925), mt7921::kMt7925RomPatchFirmwarePath);
    EXPECT_TRUE(Mt76RomPatchBasenameForFamily(Mt76Family::Unknown) == nullptr);
}

} // namespace

int main()
{
    TestWfdmaV2MultiSegmentAndWraparound();
    TestWfdmaV3Extended36BitAndRejections();
    TestWfdmaRxDdoneDrainAndErrors();
    TestConnac2And3TxdRxdRoundTrip();
    TestMcuEnvelopesAndFirmwareScatterStaging();
    TestMt7921Mt7922Mt7925FailClosedPreflight();
    return duetos_host_test::finish_main("mt792x_wifi_dma_wave25");
}
