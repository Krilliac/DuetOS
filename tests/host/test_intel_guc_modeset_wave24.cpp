// Hosted ASan+UBSan & MSVC /W4 /WX unit tests for Wave 24 Track 08:
//   1. Gen12+/Xe2 XY_FAST_COPY_BLT (Linear/TileX/Tile4), MI_FLUSH_DW 64-bit QWord fence,
//      MI_SEMAPHORE_WAIT, and MI_ARB_CHECK encoders (kernel/drivers/gpu/intel_gpu_cmds.h)
//   2. GuC CTB H2G/G2H ring wrap, full/corrupt rejection, fence correlation, ADS & LRC
//      layout validation across Gen12/DG2/MTL/LNL/Xe2, and H2G actions (kernel/drivers/gpu/intel_guc.{h,cpp})
//   3. DisplayPort 1.4 DPCD CR+EQ link-training state machine, retry caps & down-training
//      fallback (kernel/drivers/gpu/intel_display.h)
//   4. Intel Pipe/Transcoder timing planner (Gen9–Xe2, DDI-A..E), DP M/N ratio, HDMI TMDS
//      clock & CTA-861 AVI InfoFrame encoder (kernel/drivers/gpu/intel_display.h)
//   5. Multi-monitor connector & HPD debounce topology manager, EDID/CVT mode selection,
//      spanning/mirror layouts, primary failover on unplug, and connector-aware modeset
//      queries (kernel/drivers/gpu/display_connector.{h,cpp}, kernel/drivers/gpu/modeset.h)
//
// Linked production kernel TUs (with DUETOS_HOST_TEST=1):
//   - kernel/drivers/gpu/intel_guc.cpp
//   - kernel/drivers/gpu/display_connector.cpp

#include "host_test_helper.h"

#include "drivers/gpu/display_connector.h"
#include "drivers/gpu/intel_display.h"
#include "drivers/gpu/intel_gpu_cmds.h"
#include "drivers/gpu/intel_guc.h"
#include "drivers/gpu/modeset.h"

#include <array>

using namespace duetos_host_test;
using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

void FinalizeEdidChecksum(std::array<u8, 128>& edid)
{
    u32 sum = 0u;
    for (u32 i = 0u; i < 127u; ++i)
        sum += edid[i];
    edid[127] = static_cast<u8>((256u - (sum & 0xFFu)) & 0xFFu);
}

std::array<u8, 128> MakeEdidWithDtd(u32 pclk_khz, u16 h_act, u16 h_blk, u16 h_so, u16 h_sp, u16 v_act, u16 v_blk,
                                    u16 v_so, u16 v_sp)
{
    std::array<u8, 128> edid{};
    edid[0] = 0x00u;
    for (u32 i = 1u; i <= 6u; ++i)
        edid[i] = 0xFFu;
    edid[7] = 0x00u;
    edid[18] = 1u;
    edid[19] = 4u;
    for (u32 s = 0u; s < 8u; ++s)
    {
        edid[38u + s * 2u] = 0x01u;
        edid[38u + s * 2u + 1u] = 0x01u;
    }

    const u32 pclk10 = pclk_khz / 10u;
    const u32 ha = static_cast<u32>(h_act);
    const u32 hb = static_cast<u32>(h_blk);
    const u32 va = static_cast<u32>(v_act);
    const u32 vb = static_cast<u32>(v_blk);
    const u32 hso = static_cast<u32>(h_so);
    const u32 hsp = static_cast<u32>(h_sp);
    const u32 vso = static_cast<u32>(v_so);
    const u32 vsp = static_cast<u32>(v_sp);
    u8* d = edid.data() + 54u;
    d[0] = static_cast<u8>(pclk10 & 0xFFu);
    d[1] = static_cast<u8>((pclk10 >> 8u) & 0xFFu);
    d[2] = static_cast<u8>(ha & 0xFFu);
    d[3] = static_cast<u8>(hb & 0xFFu);
    d[4] = static_cast<u8>((((ha >> 8u) & 0x0Fu) << 4u) | ((hb >> 8u) & 0x0Fu));
    d[5] = static_cast<u8>(va & 0xFFu);
    d[6] = static_cast<u8>(vb & 0xFFu);
    d[7] = static_cast<u8>((((va >> 8u) & 0x0Fu) << 4u) | ((vb >> 8u) & 0x0Fu));
    d[8] = static_cast<u8>(hso & 0xFFu);
    d[9] = static_cast<u8>(hsp & 0xFFu);
    d[10] = static_cast<u8>(((vso & 0x0Fu) << 4u) | (vsp & 0x0Fu));
    d[11] = static_cast<u8>((((hso >> 8u) & 0x03u) << 6u) | (((hsp >> 8u) & 0x03u) << 4u) |
                            (((vso >> 4u) & 0x03u) << 2u) | ((vsp >> 4u) & 0x03u));
    d[17] = 0x1Eu; // digital separate +H +V
    FinalizeEdidChecksum(edid);
    return edid;
}

// ---------------------------------------------------------------------------
// 1. Gen12+/Xe2 XY_FAST_COPY_BLT, MI_FLUSH_DW, MI_SEMAPHORE_WAIT, MI_ARB_CHECK
// ---------------------------------------------------------------------------

void TestGen12Xe2CommandEncoders()
{
    using namespace duetos::drivers::gpu::intel;

    // XY_FAST_COPY_BLT: Linear -> Tile4.
    const FastCopyBltParams p_lin_t4{
        0x0000000180000000ull,
        4096u,
        16u,
        32u,
        272u,
        160u,
        IntelBltTiling::Tile4,
        0x0000000240000000ull,
        1024u,
        8u,
        4u,
        IntelBltTiling::Linear,
    };
    EXPECT_TRUE(IsFastCopyBltValid(p_lin_t4));
    const FastCopyBltPacket pkt_t4 = EncodeFastCopyBlt(p_lin_t4);
    EXPECT_EQ(pkt_t4.dw[0], 0x50804008u);
    EXPECT_EQ(pkt_t4.dw[1], kXyFastCopyBr13DstTile4 | kXyFastCopyBr13Depth32 | 1024u);
    EXPECT_EQ(pkt_t4.dw[2], (32u << 16u) | 16u);
    EXPECT_EQ(pkt_t4.dw[3], (160u << 16u) | 272u);
    EXPECT_EQ(pkt_t4.dw[4], 0x80000000u);
    EXPECT_EQ(pkt_t4.dw[5], 0x00000001u);
    EXPECT_EQ(pkt_t4.dw[6], (4u << 16u) | 8u);
    EXPECT_EQ(pkt_t4.dw[7], 1024u); // linear src pitch in bytes
    EXPECT_EQ(pkt_t4.dw[8], 0x40000000u);
    EXPECT_EQ(pkt_t4.dw[9], 0x00000002u);

    // XY_FAST_COPY_BLT: Tile4 -> Linear and TileX -> TileX.
    const FastCopyBltParams p_t4_lin{
        0x0000000010000000ull,
        7680u,
        0u,
        0u,
        1920u,
        1080u,
        IntelBltTiling::Linear,
        0x0000000020000000ull,
        7680u,
        0u,
        0u,
        IntelBltTiling::Tile4,
    };
    EXPECT_TRUE(IsFastCopyBltValid(p_t4_lin));
    const FastCopyBltPacket pkt_t4_lin = EncodeFastCopyBlt(p_t4_lin);
    EXPECT_EQ(pkt_t4_lin.dw[0], 0x50A00008u);
    EXPECT_EQ(pkt_t4_lin.dw[1], kXyFastCopyBr13SrcTile4 | kXyFastCopyBr13Depth32 | 7680u);
    EXPECT_EQ(pkt_t4_lin.dw[7], 1920u); // Tile4 src pitch in dwords

    const FastCopyBltParams p_tx_tx{
        0x0000000030000000ull, 4096u, 0u, 0u, 512u, 512u, IntelBltTiling::TileX, 0x0000000040000000ull, 2048u, 0u, 0u,
        IntelBltTiling::TileX,
    };
    EXPECT_TRUE(IsFastCopyBltValid(p_tx_tx));
    const FastCopyBltPacket pkt_tx = EncodeFastCopyBlt(p_tx_tx);
    EXPECT_EQ(pkt_tx.dw[0], 0x50902008u);
    EXPECT_EQ(pkt_tx.dw[1], kXyFastCopyBr13Depth32 | 1024u);
    EXPECT_EQ(pkt_tx.dw[7], 512u);

    // Negative XY_FAST_COPY_BLT parameter validation.
    FastCopyBltParams bad = p_tx_tx;
    bad.dst_pitch_bytes = 256u; // TileX requires 512B alignment
    EXPECT_FALSE(IsFastCopyBltValid(bad));
    bad = p_lin_t4;
    bad.dst_pitch_bytes = 64u; // Tile4 requires 128B alignment
    EXPECT_FALSE(IsFastCopyBltValid(bad));
    bad = p_lin_t4;
    bad.dst_va = 1ull << 48u; // > 48-bit VA
    EXPECT_FALSE(IsFastCopyBltValid(bad));
    bad = p_lin_t4;
    bad.dst_x2 = bad.dst_x1; // empty width
    EXPECT_FALSE(IsFastCopyBltValid(bad));

    // MI_FLUSH_DW 64-bit QWord fence writer.
    EXPECT_TRUE(IsMiFlushDwAddrValid(0x0000000180001000ull));
    EXPECT_FALSE(IsMiFlushDwAddrValid(0ull));
    EXPECT_FALSE(IsMiFlushDwAddrValid(0x0000000180001004ull)); // not 8-byte aligned
    EXPECT_FALSE(IsMiFlushDwAddrValid(1ull << 48u));

    const MiFlushDwPacket f_ggtt = EncodeMiFlushDwFence(0x00000003CAFE0008ull, 0x1122334455667788ull, true, true, true);
    EXPECT_EQ(f_ggtt.dw[0],
              kMiFlushDwOpcode | kMiFlushDwPostSyncImm | kMiFlushDwTlbInvalidate | kMiFlushDwNotifyEnable | 3u);
    EXPECT_EQ(f_ggtt.dw[1], 0xCAFE0008u | kMiFlushDwUseGgtt);
    EXPECT_EQ(f_ggtt.dw[2], 0x00000003u);
    EXPECT_EQ(f_ggtt.dw[3], 0x55667788u);
    EXPECT_EQ(f_ggtt.dw[4], 0x11223344u);

    const MiFlushDwPacket f_ppgtt =
        EncodeMiFlushDwFence(0x0000000020004000ull, 0x0000000000000099ull, false, false, false);
    EXPECT_EQ(f_ppgtt.dw[0], 0x13004003u);
    EXPECT_EQ(f_ppgtt.dw[1], 0x20004000u);
    EXPECT_EQ(f_ppgtt.dw[3], 0x99u);
    EXPECT_EQ(f_ppgtt.dw[4], 0u);

    // MI_SEMAPHORE_WAIT across compare ops, GGTT/PPGTT, poll/signal modes.
    EXPECT_TRUE(IsMiSemaphoreAddrValid(0x0000000100000004ull));
    EXPECT_FALSE(IsMiSemaphoreAddrValid(0x0000000100000002ull));
    EXPECT_FALSE(IsMiSemaphoreAddrValid(0ull));

    const MiSemaphoreWaitPacket sw_ge =
        EncodeMiSemaphoreWait(0x0000000240002004ull, 0x12345678u, MiSemaphoreCompareOp::GreaterOrEqual, true, true);
    EXPECT_EQ(sw_ge.dw[0], 0x0E409002u);
    EXPECT_EQ(sw_ge.dw[1], 0x12345678u);
    EXPECT_EQ(sw_ge.dw[2], 0x40002004u);
    EXPECT_EQ(sw_ge.dw[3], 0x00000002u);

    const MiSemaphoreWaitPacket sw_eq =
        EncodeMiSemaphoreWait(0x0000000010000000ull, 7u, MiSemaphoreCompareOp::Equal, false, false);
    EXPECT_EQ(sw_eq.dw[0], kMiSemaphoreWaitCmd | (4u << kMiSemaphoreCompareShift) | 2u);
    EXPECT_EQ(sw_eq.dw[1], 7u);

    // MI_ARB_CHECK.
    EXPECT_EQ(EncodeMiArbCheck(false), 0x02800000u);
    EXPECT_EQ(EncodeMiArbCheck(true), 0x02800001u);

    // Preserve Wave 23 kMiFlushDw & IntelSelectBltKind contracts.
    EXPECT_EQ(kMiFlushDw, 0x13000001u);
    EXPECT_EQ(static_cast<int>(IntelSelectBltKind(0x1916u)), static_cast<int>(IntelBltKind::LegacyColorBlt));
    EXPECT_EQ(static_cast<int>(IntelSelectBltKind(0xE20Bu)), static_cast<int>(IntelBltKind::FastColorBlt));
}

// ---------------------------------------------------------------------------
// 2. GuC CTB H2G/G2H ring wrap, full/corrupt rejection & fence correlation
// ---------------------------------------------------------------------------

void TestGucCtbRingWrapAndCorruption()
{
    using namespace duetos::drivers::gpu::intel;

    GucCtbDesc desc{};
    u32 ring[24]{};
    GucCtbChannel h2g{};

    // Reject invalid ring dimensions.
    EXPECT_EQ(static_cast<int>(GucCtbInit(&h2g, &desc, ring, 12u, GucCtbDirection::H2G)),
              static_cast<int>(GucCtbStatus::InvalidArgument));
    EXPECT_EQ(static_cast<int>(GucCtbInit(&h2g, &desc, ring, 18u, GucCtbDirection::H2G)),
              static_cast<int>(GucCtbStatus::InvalidArgument));
    EXPECT_EQ(static_cast<int>(GucCtbInit(&h2g, &desc, ring, 24u, GucCtbDirection::H2G)),
              static_cast<int>(GucCtbStatus::Ok));
    EXPECT_EQ(GucCtbFreeDwords(desc, 24u), 23u);

    // Repeatedly enqueue + dequeue 6-dword messages (2 header + 4 payload) to
    // force both header and payload splits across the ring[23] -> ring[0] wrap.
    for (u32 iter = 0u; iter < 12u; ++iter)
    {
        GucCtbHeader tx{};
        tx.origin = GucCtbDirection::H2G;
        tx.type = GucHxgType::Request;
        tx.fence = static_cast<u16>(iter + 1u);
        tx.action = kGucActionContextSubmit;
        tx.data0 = static_cast<u16>(iter & 0xFFu);
        const u32 payload[4] = {0xA0000000u + iter, 0xB0000000u + iter, 0xC0000000u + iter, 0xD0000000u + iter};

        EXPECT_EQ(static_cast<int>(GucCtbEnqueue(h2g, tx, payload, 4u)), static_cast<int>(GucCtbStatus::Ok));
        EXPECT_EQ(GucCtbUsedDwords(desc, 24u), 6u);

        // BufferTooSmall must leave head untouched so the real dequeue succeeds.
        GucCtbHeader rx{};
        u32 tiny[2]{};
        u32 rx_len = 0u;
        const u32 head_before = desc.head;
        EXPECT_EQ(static_cast<int>(GucCtbDequeue(h2g, &rx, tiny, 2u, &rx_len)),
                  static_cast<int>(GucCtbStatus::BufferTooSmall));
        EXPECT_EQ(desc.head, head_before);

        u32 out_payload[4]{};
        EXPECT_EQ(static_cast<int>(GucCtbDequeue(h2g, &rx, out_payload, 4u, &rx_len)),
                  static_cast<int>(GucCtbStatus::Ok));
        EXPECT_EQ(rx_len, 4u);
        EXPECT_EQ(rx.fence, tx.fence);
        EXPECT_EQ(rx.action, tx.action);
        EXPECT_EQ(rx.data0, tx.data0);
        for (u32 k = 0u; k < 4u; ++k)
            EXPECT_EQ(out_payload[k], payload[k]);
        EXPECT_EQ(GucCtbUsedDwords(desc, 24u), 0u);
    }

    // Fill ring to capacity (23 usable dwords -> three 6-dw msgs = 18 dw, 5 free)
    // and confirm a 4th 6-dw msg returns RingFull without mutating tail.
    GucCtbHeader fill_hdr{};
    fill_hdr.origin = GucCtbDirection::H2G;
    fill_hdr.type = GucHxgType::FastRequest;
    fill_hdr.action = kGucActionContextSubmit;
    const u32 p4[4] = {1u, 2u, 3u, 4u};
    for (u32 i = 0u; i < 3u; ++i)
    {
        fill_hdr.fence = static_cast<u16>(100u + i);
        EXPECT_EQ(static_cast<int>(GucCtbEnqueue(h2g, fill_hdr, p4, 4u)), static_cast<int>(GucCtbStatus::Ok));
    }
    const u32 full_tail = desc.tail;
    EXPECT_EQ(static_cast<int>(GucCtbEnqueue(h2g, fill_hdr, p4, 4u)), static_cast<int>(GucCtbStatus::RingFull));
    EXPECT_EQ(desc.tail, full_tail);

    // Direction mismatch rejected on enqueue.
    GucCtbHeader wrong_dir = fill_hdr;
    wrong_dir.origin = GucCtbDirection::G2H;
    EXPECT_EQ(static_cast<int>(GucCtbEnqueue(h2g, wrong_dir, nullptr, 0u)),
              static_cast<int>(GucCtbStatus::DirectionMismatch));

    // Corrupt descriptor rejection (head out-of-bounds).
    desc.head = 99u;
    GucCtbHeader rx_bad{};
    u32 rx_buf[8]{};
    u32 rx_len = 0u;
    EXPECT_EQ(static_cast<int>(GucCtbDequeue(h2g, &rx_bad, rx_buf, 8u, &rx_len)),
              static_cast<int>(GucCtbStatus::CorruptDescriptor));

    // Corrupt header rejection: message claims payload larger than ring `used`.
    EXPECT_EQ(static_cast<int>(GucCtbInit(&h2g, &desc, ring, 24u, GucCtbDirection::G2H)),
              static_cast<int>(GucCtbStatus::Ok));
    GucCtbHeader big{};
    big.origin = GucCtbDirection::G2H;
    big.type = GucHxgType::ResponseSuccess;
    big.fence = 5u;
    big.payload_dwords = 10u; // claims 12 dwords total
    ring[0] = GucEncodeTransportWord(big);
    ring[1] = GucEncodeHxgWord(big);
    desc.head = 0u;
    desc.tail = 4u; // only 4 dwords present!
    EXPECT_EQ(static_cast<int>(GucCtbDequeue(h2g, &rx_bad, rx_buf, 8u, &rx_len)),
              static_cast<int>(GucCtbStatus::CorruptHeader));
    EXPECT_TRUE((desc.status & kGucCtbStatusCorrupt) != 0u);
    // Subsequent operations fail closed because descriptor status latched corrupt.
    EXPECT_EQ(static_cast<int>(GucCtbDequeue(h2g, &rx_bad, rx_buf, 8u, &rx_len)),
              static_cast<int>(GucCtbStatus::CorruptDescriptor));

    // Fence table allocation, wraparound 0xFFFF -> 1, completion & mismatch rejection.
    GucFenceTable ft{};
    GucFenceTableReset(&ft);
    ft.next_fence = 0xFFFEu;
    u16 f1 = 0u;
    u16 f2 = 0u;
    u16 f3 = 0u;
    EXPECT_EQ(static_cast<int>(GucFenceAlloc(&ft, kGucActionRegisterCtb, 0u, &f1)), static_cast<int>(GucCtbStatus::Ok));
    EXPECT_EQ(static_cast<int>(GucFenceAlloc(&ft, kGucActionRegisterContext, 7u, &f2)),
              static_cast<int>(GucCtbStatus::Ok));
    EXPECT_EQ(static_cast<int>(GucFenceAlloc(&ft, kGucActionContextSubmit, 7u, &f3)),
              static_cast<int>(GucCtbStatus::Ok));
    EXPECT_EQ(f1, u16(0xFFFEu));
    EXPECT_EQ(f2, u16(0xFFFFu));
    EXPECT_EQ(f3, u16(1u)); // skipped 0 cleanly!

    GucCtbHeader g2h_ok{};
    g2h_ok.origin = GucCtbDirection::G2H;
    g2h_ok.type = GucHxgType::ResponseSuccess;
    g2h_ok.fence = f2;
    u16 matched_act = 0u;
    u32 matched_ctx = 0u;
    EXPECT_EQ(static_cast<int>(GucFenceComplete(&ft, g2h_ok, &matched_act, &matched_ctx)),
              static_cast<int>(GucCtbStatus::Ok));
    EXPECT_EQ(matched_act, kGucActionRegisterContext);
    EXPECT_EQ(matched_ctx, 7u);
    // Duplicate completion must fail with FenceMismatch.
    EXPECT_EQ(static_cast<int>(GucFenceComplete(&ft, g2h_ok, nullptr, nullptr)),
              static_cast<int>(GucCtbStatus::FenceMismatch));
}

// ---------------------------------------------------------------------------
// 3. GuC ADS / LRC layout validation across Gen12/DG2/MTL/LNL/Xe2 & H2G actions
// ---------------------------------------------------------------------------

void TestGucAdsLrcAndH2gActions()
{
    using namespace duetos::drivers::gpu::intel;

    // Gen9 / Gen11 / Unknown do not use Gen12+ GuC submission here.
    GucAdsLayout ads{};
    EXPECT_FALSE(GucAdsBuildLayout(0x1916u, &ads)); // SKL
    EXPECT_FALSE(GucAdsBuildLayout(0x8A52u, &ads)); // ICL
    EXPECT_FALSE(GucAdsBuildLayout(0x1234u, &ads)); // Unknown

    // Supported Gen12/Xe-LP, DG2, MTL/ARL, LNL, Xe2 BMG device IDs.
    const u16 supported_ids[] = {0x9A49u, 0x4680u, 0x56A0u, 0x7D55u, 0x64A0u, 0xE20Bu};
    for (u16 did : supported_ids)
    {
        EXPECT_TRUE(GucAdsBuildLayout(did, &ads));
        EXPECT_TRUE(GucAdsValidateLayout(did, ads));
    }

    // Tampered ADS layout (overlapping regions / unaligned golden LRC) rejected.
    EXPECT_TRUE(GucAdsBuildLayout(0xE20Bu, &ads));
    GucAdsLayout overlap = ads;
    overlap.gt_system_info.offset = overlap.scheduler_policies.offset + 128u;
    EXPECT_FALSE(GucAdsValidateLayout(0xE20Bu, overlap));

    GucAdsLayout bad_align = ads;
    bad_align.golden_lrc.offset += 64u; // must be 4 KiB page-aligned
    EXPECT_FALSE(GucAdsValidateLayout(0xE20Bu, bad_align));

    // LRC descriptors: CCS unsupported on Gen12/Xe-LP, supported on DG2/MTL/Xe2.
    GucLrcDescriptor ccs_lrc{};
    ccs_lrc.lrca_ggtt = 0x00400000ull;
    ccs_lrc.ring_buffer_ggtt = 0x00500000ull;
    ccs_lrc.lrc_size_bytes = 14u * kGucPageBytes;
    ccs_lrc.ring_size_bytes = 16384u;
    ccs_lrc.context_id = 3u;
    ccs_lrc.engine_class = GucEngineClass::Compute;
    ccs_lrc.engine_instance = 0u;
    ccs_lrc.privileged = false;

    EXPECT_FALSE(GucLrcValidate(0x9A49u, ccs_lrc)); // TGL has no CCS
    EXPECT_TRUE(GucLrcValidate(0x56A0u, ccs_lrc));  // DG2 supports 14-page CCS
    EXPECT_TRUE(GucLrcValidate(0x7D55u, ccs_lrc));  // MTL supports 14-page CCS
    EXPECT_FALSE(GucLrcValidate(0xE20Bu, ccs_lrc)); // Xe2 BMG requires 16-page CCS!

    ccs_lrc.lrc_size_bytes = 16u * kGucPageBytes;
    EXPECT_TRUE(GucLrcValidate(0xE20Bu, ccs_lrc));
    const u64 bmg_desc = GucEncodeLrcDesc64(0xE20Bu, ccs_lrc);
    EXPECT_TRUE((bmg_desc & kGucLrcDescValid) != 0ull);
    EXPECT_TRUE((bmg_desc & kGucLrcDescXe2Format) != 0ull);
    EXPECT_EQ(bmg_desc & kGucLrcDescAddrMask, 0x00400000ull);
    EXPECT_EQ((bmg_desc >> 32u) & 0xFFFFull, 3ull);

    const u64 dg2_desc = GucEncodeLrcDesc64(0x56A0u, ccs_lrc);
    EXPECT_TRUE((dg2_desc & kGucLrcDescValid) != 0ull);
    EXPECT_TRUE((dg2_desc & kGucLrcDescXe2Format) == 0ull);

    // End-to-end H2G action sequence: REGISTER_CTB -> REGISTER_CONTEXT -> SCHED_CONTEXT_MODE_SET -> CONTEXT_SUBMIT.
    GucCtbDesc h2g_desc{};
    u32 h2g_ring[64]{};
    GucCtbChannel h2g{};
    GucFenceTable fences{};
    EXPECT_EQ(static_cast<int>(GucCtbInit(&h2g, &h2g_desc, h2g_ring, 64u, GucCtbDirection::H2G)),
              static_cast<int>(GucCtbStatus::Ok));
    GucFenceTableReset(&fences);

    u16 f_ctb = 0u;
    u16 f_reg = 0u;
    u16 f_mode = 0u;
    u16 f_sub = 0u;

    const GucRegisterCtbArgs reg_ctb{0x00100040ull, 0x00101000ull, 4096u, GucCtbDirection::H2G};
    EXPECT_EQ(static_cast<int>(GucSendRegisterCtb(h2g, fences, reg_ctb, &f_ctb)), static_cast<int>(GucCtbStatus::Ok));

    GucRegisterContextArgs reg_ctx{};
    reg_ctx.lrc = ccs_lrc;
    reg_ctx.hwsp_ggtt = 0x00600000ull;
    EXPECT_EQ(static_cast<int>(GucSendRegisterContext(0x1916u, h2g, fences, reg_ctx, &f_reg)),
              static_cast<int>(GucCtbStatus::UnsupportedGen));
    EXPECT_EQ(fences.active_count, 1u); // failed send rolled back its fence cleanly!

    EXPECT_EQ(static_cast<int>(GucSendRegisterContext(0xE20Bu, h2g, fences, reg_ctx, &f_reg)),
              static_cast<int>(GucCtbStatus::Ok));
    EXPECT_EQ(static_cast<int>(GucSendSchedContextModeSet(h2g, fences, {3u, true, true}, &f_mode)),
              static_cast<int>(GucCtbStatus::Ok));
    EXPECT_EQ(static_cast<int>(GucSendContextSubmit(h2g, fences, {3u, 64u, 42u}, &f_sub)),
              static_cast<int>(GucCtbStatus::Ok));
    EXPECT_EQ(static_cast<int>(GucSendContextSubmit(h2g, fences, {3u, 60u, 43u}, nullptr)),
              static_cast<int>(GucCtbStatus::InvalidArgument)); // non-qword tail rejected
    EXPECT_EQ(fences.active_count, 4u);

    const u16 expected_actions[4] = {
        kGucActionRegisterCtb,
        kGucActionRegisterContext,
        kGucActionSchedContextModeSet,
        kGucActionContextSubmit,
    };
    const u16 expected_fences[4] = {f_ctb, f_reg, f_mode, f_sub};
    for (u32 i = 0u; i < 4u; ++i)
    {
        GucCtbHeader rx{};
        u32 pl[16]{};
        u32 pl_dw = 0u;
        EXPECT_EQ(static_cast<int>(GucCtbDequeue(h2g, &rx, pl, 16u, &pl_dw)), static_cast<int>(GucCtbStatus::Ok));
        EXPECT_EQ(rx.action, expected_actions[i]);
        EXPECT_EQ(rx.fence, expected_fences[i]);

        GucCtbHeader reply{};
        reply.origin = GucCtbDirection::G2H;
        reply.type = GucHxgType::ResponseSuccess;
        reply.fence = rx.fence;
        u16 done_act = 0u;
        EXPECT_EQ(static_cast<int>(GucFenceComplete(&fences, reply, &done_act, nullptr)),
                  static_cast<int>(GucCtbStatus::Ok));
        EXPECT_EQ(done_act, expected_actions[i]);
    }
    EXPECT_EQ(fences.active_count, 0u);
}

// ---------------------------------------------------------------------------
// 4. DisplayPort 1.4 DPCD CR + EQ link-training state machine & fallback
// ---------------------------------------------------------------------------

void TestDpcdLinkTrainingAndFallback()
{
    using namespace duetos::drivers::gpu::intel;

    // Native DPCD AUX read/write encoders.
    const u8 bw_pair[2] = {static_cast<u8>(DpLinkRate::Hbr3),
                           static_cast<u8>(4u | static_cast<u32>(kDpLaneCountEnhancedFrame))};
    const DpAuxMessage wr = EncodeDpAuxNativeWrite(kDpcdLinkBwSet, bw_pair, 2u);
    EXPECT_EQ(wr.tx_bytes, 6u);
    EXPECT_EQ(wr.data[0], 0x80010001u);
    EXPECT_EQ(wr.data[1], 0x1E840000u);
    EXPECT_EQ(EncodeDpAuxNativeRead(0x100000u, 1u).tx_bytes, 0u); // > 20-bit DPCD address rejected

    // Nominal HBR3 x4 CR (swing 0 -> 1 -> 2, pre 0 -> 1) + EQ (TPS4) -> Trained.
    DpLinkTrainingConfig cfg{};
    cfg.max_rate = DpLinkRate::Hbr3;
    cfg.max_lanes = 4u;
    cfg.supports_tps3 = true;
    cfg.supports_tps4 = true;

    DpLinkTrainingState st = DpLinkTrainingInit(cfg);
    EXPECT_EQ(static_cast<int>(st.phase), static_cast<int>(DpTrainingPhase::ClockRecovery));
    EXPECT_EQ(static_cast<int>(st.active_pattern), static_cast<int>(DpTrainingPattern::Tps1));
    EXPECT_EQ(static_cast<int>(st.current_rate), static_cast<int>(DpLinkRate::Hbr3));
    EXPECT_EQ(st.current_lanes, u8(4u));

    // Step 1: CR not done yet; sink asks for swing=1, pre=1 on all 4 lanes (nibble = (1<<2)|1 = 0x5 -> 0x55).
    EXPECT_EQ(static_cast<int>(DpLinkTrainingStep(cfg, &st, {0x00u, 0x00u, 0x00u, 0x55u, 0x55u, true})),
              static_cast<int>(DpTrainingPhase::ClockRecovery));
    EXPECT_EQ(st.voltage_swing[0], u8(1u));
    EXPECT_EQ(st.pre_emphasis[0], u8(1u));
    EXPECT_EQ(st.lane_set_bytes[0], DpEncodeTrainingLaneSet(1u, 1u));

    // Step 2: All 4 lanes CR_DONE (0x11, 0x11) -> transitions to EQ with TPS4.
    EXPECT_EQ(static_cast<int>(DpLinkTrainingStep(cfg, &st, {0x11u, 0x11u, 0x00u, 0x55u, 0x55u, true})),
              static_cast<int>(DpTrainingPhase::ChannelEqualization));
    EXPECT_EQ(static_cast<int>(st.active_pattern), static_cast<int>(DpTrainingPattern::Tps4));

    // Step 3: EQ in progress (CR + EQ done, missing symbol lock/interlane align) -> sink asks swing=2, pre=2 (clamped
    // to pre=1 because swing+pre <= 3!).
    EXPECT_EQ(static_cast<int>(DpLinkTrainingStep(cfg, &st, {0x33u, 0x33u, 0x00u, 0xAAu, 0xAAu, true})),
              static_cast<int>(DpTrainingPhase::ChannelEqualization));
    EXPECT_EQ(st.voltage_swing[0], u8(2u));
    EXPECT_EQ(st.pre_emphasis[0], u8(1u)); // clamped cleanly

    // Step 4: Full EQ + symbol lock + interlane align -> Trained!
    EXPECT_EQ(static_cast<int>(DpLinkTrainingStep(cfg, &st, {0x77u, 0x77u, kDpInterlaneAlignDone, 0xAAu, 0xAAu, true})),
              static_cast<int>(DpTrainingPhase::Trained));
    EXPECT_EQ(static_cast<int>(st.active_pattern), static_cast<int>(DpTrainingPattern::Disabled));
    EXPECT_EQ(st.fallback_count, u8(0u));

    // Fallback down-training on CR same-voltage retry cap: HBR2 x4 -> HBR x4 -> RBR x4 -> RBR x2 -> RBR x1 -> Failed.
    DpLinkTrainingConfig fb_cfg{};
    fb_cfg.max_rate = DpLinkRate::Hbr2;
    fb_cfg.max_lanes = 4u;
    fb_cfg.cr_max_same_voltage_tries = 2u;
    fb_cfg.eq_max_tries = 2u;
    fb_cfg.allow_fallback = true;

    DpLinkTrainingState fb = DpLinkTrainingInit(fb_cfg);
    // 2 failed CR steps at same swing=0 -> drops HBR2 -> HBR.
    (void)DpLinkTrainingStep(fb_cfg, &fb, {0x00u, 0x00u, 0x00u, 0x00u, 0x00u, true});
    (void)DpLinkTrainingStep(fb_cfg, &fb, {0x00u, 0x00u, 0x00u, 0x00u, 0x00u, true});
    EXPECT_EQ(static_cast<int>(fb.phase), static_cast<int>(DpTrainingPhase::ClockRecovery));
    EXPECT_EQ(static_cast<int>(fb.current_rate), static_cast<int>(DpLinkRate::Hbr));
    EXPECT_EQ(fb.current_lanes, u8(4u));
    EXPECT_EQ(fb.fallback_count, u8(1u));

    // CR succeeds at HBR x4 -> enters EQ (TPS2), then CR is lost mid-EQ -> drops HBR -> RBR x4!
    EXPECT_EQ(static_cast<int>(DpLinkTrainingStep(fb_cfg, &fb, {0x11u, 0x11u, 0x00u, 0x00u, 0x00u, true})),
              static_cast<int>(DpTrainingPhase::ChannelEqualization));
    EXPECT_EQ(static_cast<int>(fb.active_pattern), static_cast<int>(DpTrainingPattern::Tps2));
    EXPECT_EQ(static_cast<int>(DpLinkTrainingStep(fb_cfg, &fb, {0x01u, 0x11u, 0x00u, 0x00u, 0x00u, true})),
              static_cast<int>(DpTrainingPhase::ClockRecovery));
    EXPECT_EQ(static_cast<int>(fb.current_rate), static_cast<int>(DpLinkRate::Rbr));
    EXPECT_EQ(fb.current_lanes, u8(4u));
    EXPECT_EQ(fb.fallback_count, u8(2u));

    // AUX failure steps down RBR x4 -> RBR x2 -> RBR x1 -> Failed.
    (void)DpLinkTrainingStep(fb_cfg, &fb, {0u, 0u, 0u, 0u, 0u, false});
    EXPECT_EQ(fb.current_lanes, u8(2u));
    (void)DpLinkTrainingStep(fb_cfg, &fb, {0u, 0u, 0u, 0u, 0u, false});
    EXPECT_EQ(fb.current_lanes, u8(1u));
    EXPECT_EQ(static_cast<int>(DpLinkTrainingStep(fb_cfg, &fb, {0u, 0u, 0u, 0u, 0u, false})),
              static_cast<int>(DpTrainingPhase::Failed));
}

// ---------------------------------------------------------------------------
// 5. Intel Pipe/Transcoder timing planner, DP M/N & HDMI TMDS/AVI InfoFrame
// ---------------------------------------------------------------------------

void TestIntelPipeTimingDpMnAndHdmiAvi()
{
    using namespace duetos::drivers::gpu;
    using namespace duetos::drivers::gpu::intel;

    // Pipe / DDI register map across Gen9–Xe2.
    EXPECT_EQ(IntelTransHTotalReg(IntelPipe::PipeA), 0x60000ull);
    EXPECT_EQ(IntelTransHBlankReg(IntelPipe::PipeB), 0x61004ull);
    EXPECT_EQ(IntelTransHSyncReg(IntelPipe::PipeC), 0x62008ull);
    EXPECT_EQ(IntelTransVTotalReg(IntelPipe::PipeD), 0x6300Cull);
    EXPECT_EQ(IntelTransDataM1Reg(IntelPipe::PipeA), 0x60030ull);
    EXPECT_EQ(IntelTransLinkN1Reg(IntelPipe::PipeB), 0x61044ull);
    EXPECT_EQ(IntelDdiBufCtlReg(0u), 0x64000ull);
    EXPECT_EQ(IntelDdiBufCtlReg(4u), 0x64400ull);
    EXPECT_EQ(IntelDdiBufCtlReg(5u), 0ull);

    // 1920x1080@60 CTA-861 VIC 16 timing (148.5 MHz, HTotal 2200, VTotal 1125).
    EdidDtd m1080{};
    m1080.pixel_clock_khz = 148500u;
    m1080.h_active = 1920u;
    m1080.h_blanking = 280u;
    m1080.h_sync_offset = 88u;
    m1080.h_sync_pulse = 44u;
    m1080.v_active = 1080u;
    m1080.v_blanking = 45u;
    m1080.v_sync_offset = 4u;
    m1080.v_sync_pulse = 5u;
    m1080.h_sync_positive = true;
    m1080.v_sync_positive = true;

    // Gen9 rejects Pipe D (only 3 pipes A..C); Xe2 BMG accepts Pipe D + DDI-E.
    EXPECT_FALSE(PlanIntelPipeTimingRegs(0x1916u, IntelPipe::PipeD, 0u, m1080).valid);
    const IntelPipeTimingRegs skl_a = PlanIntelPipeTimingRegs(0x1916u, IntelPipe::PipeA, 1u, m1080);
    EXPECT_TRUE(skl_a.valid);
    EXPECT_EQ(skl_a.htotal, ((2200u - 1u) << 16u) | (1920u - 1u));
    EXPECT_EQ(skl_a.hblank, ((2200u - 1u) << 16u) | (1920u - 1u));
    EXPECT_EQ(skl_a.hsync, ((2052u - 1u) << 16u) | (2008u - 1u));
    EXPECT_EQ(skl_a.vtotal, ((1125u - 1u) << 16u) | (1080u - 1u));
    EXPECT_EQ(skl_a.vblank, ((1125u - 1u) << 16u) | (1080u - 1u));
    EXPECT_EQ(skl_a.vsync, ((1089u - 1u) << 16u) | (1084u - 1u));
    EXPECT_EQ(skl_a.pipesrc, ((1920u - 1u) << 16u) | (1080u - 1u));

    const IntelPipeTimingRegs bmg_d = PlanIntelPipeTimingRegs(0xE20Bu, IntelPipe::PipeD, 4u, m1080);
    EXPECT_TRUE(bmg_d.valid);
    EXPECT_EQ(bmg_d.ddi_port, 4u);

    // Reject impossible timing (sync extends past blanking) and OOB DDI.
    EdidDtd bad_timing = m1080;
    bad_timing.h_sync_offset = 260u; // 260 + 44 = 304 > 280 blanking
    EXPECT_FALSE(PlanIntelPipeTimingRegs(0xE20Bu, IntelPipe::PipeA, 0u, bad_timing).valid);
    EXPECT_FALSE(PlanIntelPipeTimingRegs(0xE20Bu, IntelPipe::PipeA, 5u, m1080).valid);

    // DP M/N ratios: 1080p60 8-bpc on HBR2 x4 & 4K60 10-bpc on HBR3 x4.
    const IntelDpLinkMN mn_1080 = ComputeIntelDpLinkMN(148500u, 8u, DpLinkRate::Hbr2, 4u);
    EXPECT_TRUE(mn_1080.valid);
    EXPECT_EQ(mn_1080.data_n, kIntelDpDataNDefault);
    EXPECT_EQ(mn_1080.link_n, kIntelDpLinkNDefault);
    EXPECT_TRUE(mn_1080.data_m > 0u && mn_1080.data_m < mn_1080.data_n);
    EXPECT_EQ((mn_1080.trans_datam1_reg >> kIntelDpTuSizeShift) & 0x3Fu, 63u);

    const IntelDpLinkMN mn_4k10 = ComputeIntelDpLinkMN(594000u, 10u, DpLinkRate::Hbr3, 4u);
    EXPECT_TRUE(mn_4k10.valid);
    EXPECT_TRUE(mn_4k10.data_m < mn_4k10.data_n);
    EXPECT_FALSE(ComputeIntelDpLinkMN(594000u, 10u, DpLinkRate::Hbr, 4u).valid); // exceeds HBR x4

    // HDMI TMDS clock planning & scrambling threshold (> 340 MHz).
    const IntelHdmiTmdsPlan hdmi_1080_8 = ComputeIntelHdmiTmdsClock(148500u, 8u);
    EXPECT_TRUE(hdmi_1080_8.valid);
    EXPECT_EQ(hdmi_1080_8.tmds_clock_khz, 148500u);
    EXPECT_FALSE(hdmi_1080_8.scrambling_required);

    const IntelHdmiTmdsPlan hdmi_1080_10 = ComputeIntelHdmiTmdsClock(148500u, 10u);
    EXPECT_TRUE(hdmi_1080_10.valid);
    EXPECT_EQ(hdmi_1080_10.tmds_clock_khz, 185625u);

    const IntelHdmiTmdsPlan hdmi_4k_8 = ComputeIntelHdmiTmdsClock(594000u, 8u);
    EXPECT_TRUE(hdmi_4k_8.valid);
    EXPECT_EQ(hdmi_4k_8.tmds_clock_khz, 594000u);
    EXPECT_TRUE(hdmi_4k_8.scrambling_required);
    EXPECT_FALSE(ComputeIntelHdmiTmdsClock(594000u, 12u).valid); // 891 MHz > 600 MHz HDMI 2.0 cap

    // HDMI AVI InfoFrame encoding + checksum integrity.
    HdmiAviInfoFrameConfig avi_cfg{};
    avi_cfg.color_space = HdmiColorSpace::Rgb;
    avi_cfg.rgb_quant = HdmiRgbQuantRange::Full;
    avi_cfg.vic = 16u;
    avi_cfg.picture_aspect = 2u;
    avi_cfg.colorimetry = 2u;
    HdmiAviInfoFrame avi = EncodeHdmiAviInfoFrame(avi_cfg);
    EXPECT_EQ(avi.bytes[0], kHdmiAviInfoFrameType);
    EXPECT_EQ(avi.bytes[1], kHdmiAviInfoFrameVersion);
    EXPECT_EQ(avi.bytes[2], kHdmiAviInfoFrameLength);
    EXPECT_EQ(avi.bytes[7], u8(16u));
    EXPECT_TRUE(VerifyHdmiAviInfoFrameChecksum(avi));
    EXPECT_EQ(avi.dip_dw[0] & 0xFFu, u32(kHdmiAviInfoFrameType));

    // Tampering one byte invalidates the InfoFrame checksum.
    avi.bytes[7] = static_cast<u8>(static_cast<u32>(avi.bytes[7]) ^ 0x01u);
    EXPECT_FALSE(VerifyHdmiAviInfoFrameChecksum(avi));
}

// ---------------------------------------------------------------------------
// 6. Multi-monitor HPD debounce, EDID/CVT selection, layouts & failover
// ---------------------------------------------------------------------------

void TestMultiMonitorHotplugAndModesetQueries()
{
    using namespace duetos::drivers::gpu;

    DisplayTopologyManager mgr{};
    DisplayTopologyInit(&mgr, 50u);

    const u32 c_edp = DisplayTopologyRegisterConnector(&mgr, DisplayConnectorKind::Edp, 0u, "eDP-1");
    const u32 c_dp = DisplayTopologyRegisterConnector(&mgr, DisplayConnectorKind::DisplayPort, 1u, "DP-1");
    const u32 c_hdmi = DisplayTopologyRegisterConnector(&mgr, DisplayConnectorKind::Hdmi, 2u, "HDMI-1");
    const u32 c_virt = DisplayTopologyRegisterConnector(&mgr, DisplayConnectorKind::Virtual, 3u, "Virtual-1");
    EXPECT_EQ(c_edp, 0u);
    EXPECT_EQ(c_dp, 1u);
    EXPECT_EQ(c_hdmi, 2u);
    EXPECT_EQ(c_virt, 3u);
    // 5th connector must be rejected cleanly.
    EXPECT_EQ(DisplayTopologyRegisterConnector(&mgr, DisplayConnectorKind::Hdmi, 4u, "HDMI-2"),
              kDisplayInvalidConnector);

    // HPD connect glitch shorter than debounce (50 ms) is absorbed without changing state.
    EXPECT_FALSE(DisplayTopologyNotifyHpd(&mgr, c_edp, true, 100ull));
    EXPECT_FALSE(DisplayTopologyPollHpd(&mgr, 130ull));
    EXPECT_FALSE(DisplayTopologyNotifyHpd(&mgr, c_edp, false, 140ull)); // bounced low
    EXPECT_FALSE(DisplayTopologyPollHpd(&mgr, 200ull));
    EXPECT_EQ(DisplayTopologyGetSnapshot(mgr).connected_count, 0u);

    // Steady connect on eDP, DP, and HDMI past 50 ms debounce.
    EXPECT_FALSE(DisplayTopologyNotifyHpd(&mgr, c_edp, true, 300ull));
    EXPECT_FALSE(DisplayTopologyNotifyHpd(&mgr, c_dp, true, 300ull));
    EXPECT_FALSE(DisplayTopologyNotifyHpd(&mgr, c_hdmi, true, 300ull));
    EXPECT_FALSE(DisplayTopologyPollHpd(&mgr, 349ull));
    EXPECT_TRUE(DisplayTopologyPollHpd(&mgr, 350ull));

    // Apply EDIDs: eDP = 1920x1080 DTD, DP = 2560x1440 DTD, HDMI = corrupt EDID -> CVT 1024x768 fallback.
    const auto edid_1080 = MakeEdidWithDtd(148500u, 1920u, 280u, 88u, 44u, 1080u, 45u, 4u, 5u);
    const auto edid_1440 = MakeEdidWithDtd(241500u, 2560u, 160u, 48u, 32u, 1440u, 41u, 3u, 5u);
    auto bad_edid = edid_1080;
    bad_edid[127] = static_cast<u8>(static_cast<u32>(bad_edid[127]) ^ 0xFFu);

    EXPECT_TRUE(DisplayTopologyApplyEdid(&mgr, c_edp, edid_1080.data(), static_cast<u32>(edid_1080.size())));
    EXPECT_TRUE(DisplayTopologyApplyEdid(&mgr, c_dp, edid_1440.data(), static_cast<u32>(edid_1440.size())));
    EXPECT_FALSE(DisplayTopologyApplyEdid(&mgr, c_hdmi, bad_edid.data(), static_cast<u32>(bad_edid.size())));

    const DisplayConnector* p_edp = DisplayTopologyGetConnector(mgr, c_edp);
    const DisplayConnector* p_dp = DisplayTopologyGetConnector(mgr, c_dp);
    const DisplayConnector* p_hdmi = DisplayTopologyGetConnector(mgr, c_hdmi);
    EXPECT_TRUE(p_edp != nullptr && p_dp != nullptr && p_hdmi != nullptr);
    if (p_edp == nullptr || p_dp == nullptr || p_hdmi == nullptr)
        return;
    EXPECT_EQ(static_cast<int>(p_edp->preferred_mode.source), static_cast<int>(DisplayModeSource::EdidPreferredDtd));
    EXPECT_EQ(p_edp->preferred_mode.width, u16(1920u));
    EXPECT_EQ(p_dp->preferred_mode.width, u16(2560u));
    EXPECT_EQ(static_cast<int>(p_hdmi->preferred_mode.source), static_cast<int>(DisplayModeSource::FallbackCvt));
    EXPECT_EQ(p_hdmi->preferred_mode.width, kDisplayFallbackWidth);
    EXPECT_EQ(p_hdmi->preferred_mode.height, kDisplayFallbackHeight);

    // ExtendHorizontal layout: eDP(0,0 1920x1080) + DP(1920,0 2560x1440) + HDMI(4480,0 1024x768).
    DisplayTopologySnapshot snap = DisplayTopologyGetSnapshot(mgr);
    EXPECT_EQ(snap.connected_count, 3u);
    EXPECT_EQ(snap.primary_index, c_edp);
    EXPECT_EQ(snap.virtual_width, 1920u + 2560u + 1024u);
    EXPECT_EQ(snap.virtual_height, 1440u);
    EXPECT_EQ(p_edp->layout.x, 0);
    EXPECT_EQ(p_dp->layout.x, 1920);
    EXPECT_EQ(p_hdmi->layout.x, 4480);

    // Mirror layout clamps all heads to common minimum (1024 x 768) at (0, 0).
    EXPECT_TRUE(DisplayTopologySetLayoutMode(&mgr, DisplayLayoutMode::Mirror));
    snap = DisplayTopologyGetSnapshot(mgr);
    EXPECT_EQ(snap.virtual_width, 1024u);
    EXPECT_EQ(snap.virtual_height, 768u);
    EXPECT_EQ(p_dp->layout.x, 0);
    EXPECT_EQ(p_dp->layout.width, 1024u);

    // Switch back to ExtendVertical and verify Y coordinates.
    EXPECT_TRUE(DisplayTopologySetLayoutMode(&mgr, DisplayLayoutMode::ExtendVertical));
    snap = DisplayTopologyGetSnapshot(mgr);
    EXPECT_EQ(snap.virtual_width, 2560u);
    EXPECT_EQ(snap.virtual_height, 1080u + 1440u + 768u);
    EXPECT_EQ(p_edp->layout.y, 0);
    EXPECT_EQ(p_dp->layout.y, 1080);
    EXPECT_EQ(p_hdmi->layout.y, 2520);

    // Connector-aware mode list query from modeset.h.
    DisplayMode modes[8]{};
    u32 mode_count = 0u;
    EXPECT_TRUE(DisplayBuildConnectorModeList(mgr, c_dp, modes, 8u, &mode_count));
    EXPECT_EQ(mode_count, 1u + kDisplayStandardModeCount);
    EXPECT_EQ(modes[0].width, 2560u);
    EXPECT_EQ(modes[0].height, 1440u);
    // Disconnected connector returns false.
    EXPECT_FALSE(DisplayBuildConnectorModeList(mgr, c_virt, modes, 8u, &mode_count));
    EXPECT_EQ(mode_count, 0u);

    // Primary failover on unplug: unplug eDP -> fails over to DP (priority DP > HDMI).
    EXPECT_TRUE(DisplayTopologySetLayoutMode(&mgr, DisplayLayoutMode::ExtendHorizontal));
    EXPECT_FALSE(DisplayTopologyNotifyHpd(&mgr, c_edp, false, 500ull));
    EXPECT_TRUE(DisplayTopologyPollHpd(&mgr, 560ull));
    snap = DisplayTopologyGetSnapshot(mgr);
    EXPECT_EQ(snap.connected_count, 2u);
    EXPECT_EQ(snap.primary_index, c_dp);
    EXPECT_EQ(snap.failover_count, 1u);
    EXPECT_EQ(p_dp->layout.x, 0);
    EXPECT_EQ(p_hdmi->layout.x, 2560);

    // Unplug DP -> fails over to HDMI; unplug HDMI -> headless (`has_primary == false`).
    EXPECT_FALSE(DisplayTopologyNotifyHpd(&mgr, c_dp, false, 600ull));
    EXPECT_TRUE(DisplayTopologyPollHpd(&mgr, 660ull));
    snap = DisplayTopologyGetSnapshot(mgr);
    EXPECT_EQ(snap.primary_index, c_hdmi);
    EXPECT_EQ(snap.failover_count, 2u);
    EXPECT_EQ(p_hdmi->layout.x, 0);

    EXPECT_FALSE(DisplayTopologyNotifyHpd(&mgr, c_hdmi, false, 700ull));
    EXPECT_TRUE(DisplayTopologyPollHpd(&mgr, 760ull));
    snap = DisplayTopologyGetSnapshot(mgr);
    EXPECT_FALSE(snap.has_primary);
    EXPECT_EQ(snap.connected_count, 0u);
    EXPECT_EQ(snap.virtual_width, 0u);
}

} // namespace

int main()
{
    TestGen12Xe2CommandEncoders();
    TestGucCtbRingWrapAndCorruption();
    TestGucAdsLrcAndH2gActions();
    TestDpcdLinkTrainingAndFallback();
    TestIntelPipeTimingDpMnAndHdmiAvi();
    TestMultiMonitorHotplugAndModesetQueries();
    return finish_main("intel_guc_modeset_wave24");
}
