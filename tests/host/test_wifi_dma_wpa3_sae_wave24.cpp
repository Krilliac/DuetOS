// test_wifi_dma_wpa3_sae_wave24.cpp — Wave 24 Track 11 host unit tests:
//   - kernel/drivers/net/iwlwifi_rings.{h,cpp}:
//       * Multi-TB scatter-gather TFD builder (up to 20 TBs, 12-bit length, 36-bit DMA, overflow rejection)
//       * IEEE 802.11 MAC header + MSDU payload TFD split
//       * Gen1 Legacy 32-bit shifted RBD (phys >> 8) + Gen2 Modern 64-bit RBD
//       * RX rb_stts completion drain across 255 -> 0 wrap-around, metadata decode, malformed drop, RBD recycle
//       * IwlRingsSelfTest() with mmio_virt == nullptr
//   - kernel/drivers/net/iwlwifi_upload.{h,cpp}:
//       * Multi-TFD firmware DMA chunk staging, 4-byte alignment checks, IEEE CRC-32 verification
//       * IwlUploadSelfTest() with mmio_virt == nullptr
//   - kernel/net/wireless/wpa3_sae.{h,cpp} + eapol.{h,cpp} + fourway.{h,cpp}:
//       * RFC 4493 AES-128-CMAC KATs & AKM 00-0F-AC:8 (SAE) / 00-0F-AC:2 (PSK) handoff
//       * Full 2-party WPA3-SAE Dragonfly P-256 handshake (Hunting-and-Pecking + H2E SSWU)
//       * Anti-Clogging Token (Status=76) retry (raw H&P + H2E Extension IE 255/93)
//       * PMK/PMKID derivation & end-to-end EAPOL 4-way handshake (M1 PMKID KDE -> M2 -> encrypted M3 GTK -> M4)
//       * Security negatives: reflection attack, tampered Confirm MAC, replay, out-of-range scalars,
//         off-curve elements, H2E->H&P downgrade, truncated frames.

#include "host_test_helper.h"

#include "crypto/aes.h"
#include "crypto/aes_keywrap.h"
#include "crypto/sha256.h"
#include "debug/probes.h"
#include "drivers/net/iwlwifi_rings.h"
#include "drivers/net/iwlwifi_upload.h"
#include "mm/dma.h"
#include "net/wireless/eapol.h"
#include "net/wireless/fourway.h"
#include "net/wireless/wpa3_sae.h"
#include "util/random.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace
{

duetos::u32 g_dma_live_allocs = 0;
duetos::u64 g_dma_next_phys = 0x00100000ULL;
duetos::u64 g_rng_state = 0x9E3779B97F4A7C15ULL;

duetos::u64 SplitMix64Next()
{
    g_rng_state += 0x9E3779B97F4A7C15ULL;
    duetos::u64 z = g_rng_state;
    z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31u);
}

void WriteLe16(duetos::u8* p, duetos::u32 off, duetos::u16 v)
{
    p[off] = static_cast<duetos::u8>(v & 0xFFu);
    p[off + 1u] = static_cast<duetos::u8>((v >> 8u) & 0xFFu);
}

void WriteLe32(duetos::u8* p, duetos::u32 off, duetos::u32 v)
{
    p[off] = static_cast<duetos::u8>(v & 0xFFu);
    p[off + 1u] = static_cast<duetos::u8>((v >> 8u) & 0xFFu);
    p[off + 2u] = static_cast<duetos::u8>((v >> 16u) & 0xFFu);
    p[off + 3u] = static_cast<duetos::u8>((v >> 24u) & 0xFFu);
}

duetos::u32 ReadLe32(const duetos::u8* p, duetos::u32 off)
{
    return static_cast<duetos::u32>(p[off]) | (static_cast<duetos::u32>(p[off + 1u]) << 8u) |
           (static_cast<duetos::u32>(p[off + 2u]) << 16u) | (static_cast<duetos::u32>(p[off + 3u]) << 24u);
}

} // namespace

// ---------------------------------------------------------------------------
// Hosted stubs for kernel DMA, debug probe, and deterministic CSPRNG.
// ---------------------------------------------------------------------------
namespace duetos::debug
{
void ProbeFire(ProbeId, duetos::u64, duetos::u64) {}
} // namespace duetos::debug

namespace duetos::core
{
u64 RandomU64()
{
    return SplitMix64Next();
}

void RandomFillBytes(void* buf, u64 len)
{
    if (buf == nullptr || len == 0)
        return;
    auto* p = static_cast<u8*>(buf);
    u64 i = 0;
    while (i < len)
    {
        const u64 r = SplitMix64Next();
        for (u32 b = 0; b < 8u && i < len; ++b, ++i)
            p[i] = static_cast<u8>((r >> (b * 8u)) & 0xFFu);
    }
}
// false: the boot-clock-only pool that key consumers must refuse.
static bool g_pool_seeded = true;
bool RandomIsSeeded()
{
    return g_pool_seeded;
}
} // namespace duetos::core

namespace duetos::mm
{
::duetos::core::Result<DmaBuffer> AllocDmaCoherent(u64 bytes, Zone zone)
{
    if (bytes == 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u64 rounded = (bytes + 4095ULL) & ~4095ULL;
    void* mem = std::calloc(1, static_cast<std::size_t>(rounded));
    if (mem == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    const u64 phys = g_dma_next_phys;
    g_dma_next_phys += rounded + 4096ULL;
    ++g_dma_live_allocs;
    return DmaBuffer{phys, mem, rounded, zone};
}

void FreeDmaCoherent(const DmaBuffer& buf)
{
    if (buf.virt != nullptr)
    {
        std::free(buf.virt);
        if (g_dma_live_allocs > 0)
            --g_dma_live_allocs;
    }
}

void DmaSyncForDevice(const DmaBuffer&, u64, u64) {}
void DmaSyncForCpu(const DmaBuffer&, u64, u64) {}
} // namespace duetos::mm

namespace
{

using namespace duetos;
using namespace duetos::drivers::net;
using namespace duetos::net::wireless;

// ===========================================================================
// 1. Multi-TB Scatter-Gather TFD & Header/Payload Split
// ===========================================================================
void TestTfdScatterGather()
{
    // 20-TB scatter-gather TFD with 36-bit DMA addresses and varied 12-bit lengths.
    IwlTfdSegment segs[kIwlTfdMaxTbs] = {};
    u32 expected_total = 0;
    for (u32 i = 0; i < kIwlTfdMaxTbs; ++i)
    {
        const u64 hi_nibble = static_cast<u64>(i & 0xFu);
        segs[i].dma_addr = (hi_nibble << 32u) | (0x10000000ULL + static_cast<u64>(i) * 0x1000ULL);
        segs[i].length = (i == kIwlTfdMaxTbs - 1u) ? kIwlTfdMaxTbLen : (64u + i * 17u);
        expected_total += segs[i].length;
    }

    IwlTfd tfd{};
    auto res = IwlTfdBuildScatterGather(&tfd, segs, kIwlTfdMaxTbs);
    EXPECT_TRUE(res.has_value());
    EXPECT_EQ(res.value(), expected_total);
    EXPECT_EQ(tfd.num_tbs, static_cast<u8>(kIwlTfdMaxTbs));
    EXPECT_EQ(tfd.pad, 0u);

    for (u32 i = 0; i < kIwlTfdMaxTbs; ++i)
    {
        auto dec = IwlTfdDecodeTb(tfd, i);
        EXPECT_TRUE(dec.has_value());
        EXPECT_EQ(dec.value().dma_addr, segs[i].dma_addr);
        EXPECT_EQ(dec.value().length, segs[i].length);
    }
    EXPECT_FALSE(IwlTfdDecodeTb(tfd, kIwlTfdMaxTbs).has_value());

    // Overflow & invalid argument rejections.
    IwlTfdSegment too_many[kIwlTfdMaxTbs + 1u] = {};
    for (u32 i = 0; i < kIwlTfdMaxTbs + 1u; ++i)
        too_many[i] = IwlTfdSegment{0x1000ULL + i * 0x100ULL, 64u};
    auto r_many = IwlTfdBuildScatterGather(&tfd, too_many, kIwlTfdMaxTbs + 1u);
    EXPECT_FALSE(r_many.has_value());
    EXPECT_EQ(r_many.error(), core::ErrorCode::Overflow);
    EXPECT_EQ(static_cast<u32>(tfd.num_tbs), 0u);

    const IwlTfdSegment bad_len_zero{0x1000ULL, 0u};
    EXPECT_FALSE(IwlTfdBuildScatterGather(&tfd, &bad_len_zero, 1u).has_value());

    const IwlTfdSegment bad_len_hi{0x1000ULL, kIwlTfdMaxTbLen + 1u};
    auto r_len_hi = IwlTfdBuildScatterGather(&tfd, &bad_len_hi, 1u);
    EXPECT_FALSE(r_len_hi.has_value());
    EXPECT_EQ(r_len_hi.error(), core::ErrorCode::Overflow);

    const IwlTfdSegment bad_addr_37bit{0x1000000000ULL, 64u};
    auto r_addr = IwlTfdBuildScatterGather(&tfd, &bad_addr_37bit, 1u);
    EXPECT_FALSE(r_addr.has_value());
    EXPECT_EQ(r_addr.error(), core::ErrorCode::Overflow);

    const IwlTfdSegment bad_end_cross{kIwlTfdMaxDmaAddr, 2u};
    auto r_cross = IwlTfdBuildScatterGather(&tfd, &bad_end_cross, 1u);
    EXPECT_FALSE(r_cross.has_value());
    EXPECT_EQ(r_cross.error(), core::ErrorCode::Overflow);

    // Header/payload split for 802.11 MAC header + multi-chunk MSDU (9000 B -> 4095 + 4095 + 810).
    auto hp = IwlTfdBuildHeaderPayload(&tfd, 0x0000000300002000ULL, 26u, 0x0000000700010000ULL, 9000u);
    EXPECT_TRUE(hp.has_value());
    EXPECT_EQ(hp.value(), 9026u);
    EXPECT_EQ(static_cast<u32>(tfd.num_tbs), 4u);
    EXPECT_EQ(IwlTfdDecodeTb(tfd, 0u).value().length, 26u);
    EXPECT_EQ(IwlTfdDecodeTb(tfd, 1u).value().length, 4095u);
    EXPECT_EQ(IwlTfdDecodeTb(tfd, 2u).value().length, 4095u);
    EXPECT_EQ(IwlTfdDecodeTb(tfd, 2u).value().dma_addr, 0x0000000700010000ULL + 4095ULL);
    EXPECT_EQ(IwlTfdDecodeTb(tfd, 3u).value().length, 810u);

    // Reject too-short MAC header (< 10 B) and MSDU exceeding 19 payload TBs.
    EXPECT_FALSE(IwlTfdBuildHeaderPayload(&tfd, 0x1000ULL, 9u, 0x2000ULL, 100u).has_value());
    EXPECT_FALSE(IwlTfdBuildHeaderPayload(&tfd, 0x1000ULL, 24u, 0x2000ULL, 19u * kIwlTfdMaxTbLen + 1u).has_value());

    // Preserve existing boot self-test cleanly with mmio_virt == nullptr.
    const u32 allocs_before = g_dma_live_allocs;
    IwlRingsSelfTest();
    EXPECT_EQ(g_dma_live_allocs, allocs_before);
}

// ===========================================================================
// 2. Gen1 Legacy 32-bit Shifted RBD vs Gen2 Modern 64-bit RBD
// ===========================================================================
void TestRbdFormats()
{
    NicInfo nic{};
    nic.mmio_virt = nullptr;
    const u32 allocs_before = g_dma_live_allocs;

    // Legacy32Shift8 ring init + raw 32-bit wire verification + bounds checks.
    {
        IwlRingState state{};
        EXPECT_TRUE(IwlRingsInitWithFormat(nic, &state, IwlRbdFormat::Legacy32Shift8).has_value());
        EXPECT_EQ(state.rx_ring.rbd_format, IwlRbdFormat::Legacy32Shift8);
        EXPECT_EQ(state.rx_ring.entry_bytes, kIwlRbdLegacy32Bytes);

        const auto* raw32 = static_cast<const volatile u32*>(state.rx_ring.virt_base);
        for (u32 i = 0; i < kIwlRxRingSize; ++i)
        {
            const u64 want_phys = state.rx_ring.data_pool_phys + static_cast<u64>(i) * kIwlRxDataBufBytes;
            EXPECT_EQ(raw32[i], static_cast<u32>(want_phys >> kIwlRbdLegacyShift));
            auto dec = IwlRbdReadEntry(state.rx_ring, i);
            EXPECT_TRUE(dec.has_value());
            EXPECT_EQ(dec.value(), want_phys);
        }

        // 40-bit 256-byte-aligned address round-trips; misaligned or >40-bit fails.
        const u64 phys40 = 0x000000ABCD123400ULL;
        EXPECT_TRUE(IwlRbdWriteEntry(state.rx_ring, 0u, phys40).has_value());
        EXPECT_EQ(raw32[0], 0xABCD1234u);
        EXPECT_EQ(IwlRbdReadEntry(state.rx_ring, 0u).value(), phys40);

        EXPECT_FALSE(IwlRbdWriteEntry(state.rx_ring, 0u, 0x00001001ULL).has_value());
        auto ov = IwlRbdWriteEntry(state.rx_ring, 0u, 0x0000010000000000ULL);
        EXPECT_FALSE(ov.has_value());
        EXPECT_EQ(ov.error(), core::ErrorCode::Overflow);

        EXPECT_TRUE(IwlRingsTeardown(nic, &state).has_value());
        EXPECT_EQ(g_dma_live_allocs, allocs_before);
    }

    // Modern64 ring init + full 64-bit address fidelity.
    {
        IwlRingState state{};
        EXPECT_TRUE(IwlRingsInitWithFormat(nic, &state, IwlRbdFormat::Modern64).has_value());
        EXPECT_EQ(state.rx_ring.rbd_format, IwlRbdFormat::Modern64);
        EXPECT_EQ(state.rx_ring.entry_bytes, kIwlRbdModern64Bytes);

        const u64 phys64 = 0x00007FFF12345678ULL;
        EXPECT_TRUE(IwlRbdWriteEntry(state.rx_ring, 7u, phys64).has_value());
        EXPECT_EQ(IwlRbdReadEntry(state.rx_ring, 7u).value(), phys64);

        // Submit multi-TB SG TFD on queue 1 and reclaim cleanly.
        const IwlTfdSegment sg[2] = {{0x0000000100100000ULL, 24u}, {0x0000000200200000ULL, 512u}};
        EXPECT_TRUE(IwlRingsSubmitTxScatterGather(nic, &state, 1u, sg, 2u).has_value());
        EXPECT_EQ(state.tx_queues[1].head, 1u);
        EXPECT_EQ(state.tx_queues[1].doorbell_count, 1u);
        EXPECT_EQ(IwlRingsApplyTxCompletions(&state, 1u, 1u), 1u);
        EXPECT_EQ(state.tx_queues[1].tail, 1u);

        EXPECT_TRUE(IwlRingsTeardown(nic, &state).has_value());
        EXPECT_EQ(g_dma_live_allocs, allocs_before);
    }
}

// ===========================================================================
// 3. RX Status-Ring (`rb_stts`) Completion Wrap-Around & Replenishment
// ===========================================================================
struct RxCaptureItem
{
    IwlRxFrameMeta meta;
    std::vector<u8> payload;
};

void CaptureRxFrame(const IwlRxFrameMeta& meta, const u8* data, u32 len, void* ctx)
{
    auto* list = static_cast<std::vector<RxCaptureItem>*>(ctx);
    RxCaptureItem item{};
    item.meta = meta;
    item.payload.assign(data, data + len);
    list->push_back(item);
}

void WriteSyntheticRxSlot(IwlRxRing& rx, u32 slot, u32 payload_len, u8 tag_byte, i8 rssi_dbm, u8 channel, u16 rate)
{
    auto* buf = static_cast<u8*>(rx.data_pool_virt) + static_cast<u64>(slot) * rx.data_buf_bytes;
    WriteLe32(buf, 0u, (1u << 31u) | (payload_len & kIwlRxLenMask));
    buf[4] = kIwlRxCmdMpdu;
    buf[5] = 1u;
    WriteLe16(buf, 6u, static_cast<u16>(0x4000u + slot));
    buf[8] = static_cast<u8>(rssi_dbm);
    buf[9] = channel;
    WriteLe16(buf, 10u, rate);
    const u32 safe_fill = (payload_len <= rx.data_buf_bytes - sizeof(IwlRxPacketHeader)) ? payload_len : 0u;
    for (u32 i = 0; i < safe_fill; ++i)
        buf[sizeof(IwlRxPacketHeader) + i] = static_cast<u8>((tag_byte + i) & 0xFFu);
}

void RunRxWrapAroundTestForFormat(IwlRbdFormat fmt)
{
    alignas(4) u8 fake_bar[0x2000] = {};
    NicInfo nic{};
    nic.mmio_virt = fake_bar;
    nic.mmio_size = sizeof(fake_bar);

    IwlRingState state{};
    const u32 allocs_before = g_dma_live_allocs;
    EXPECT_TRUE(IwlRingsInitWithFormat(nic, &state, fmt).has_value());

    // Position read_index at 253 and write 6 frames spanning wrap-around: 253, 254, 255, 0, 1, 2.
    state.rx_ring.read_index = 253u;
    const u32 slots[6] = {253u, 254u, 255u, 0u, 1u, 2u};
    for (u32 i = 0; i < 6u; ++i)
    {
        WriteSyntheticRxSlot(state.rx_ring, slots[i], 32u + i * 8u, static_cast<u8>(0x50u + i),
                             static_cast<i8>(-45 - static_cast<int>(i)), static_cast<u8>(36u + i * 4u),
                             static_cast<u16>(0x0100u + i));
    }

    // Corrupt RBD entry 255 to zero before drain so we prove replenishment rewrites it.
    if (fmt == IwlRbdFormat::Legacy32Shift8)
        static_cast<volatile u32*>(state.rx_ring.virt_base)[255] = 0u;
    else
        static_cast<volatile u64*>(state.rx_ring.virt_base)[255] = 0ULL;

    // Hardware updates rb_stts->closed_rb_num = 3 (with upper modular wrap bits 0x0103).
    WriteLe16(static_cast<u8*>(state.rx_ring.rb_stts_virt), 0u, 0x0103u);

    std::vector<RxCaptureItem> captured;
    // Drain in two batches: first 4 slots (253, 254, 255, 0), then remaining 2 (1, 2).
    EXPECT_EQ(IwlRingsConsumeRxBatch(nic, &state, 4u, &CaptureRxFrame, &captured), 4u);
    EXPECT_EQ(state.rx_ring.read_index, 1u);
    EXPECT_EQ(state.rx_ring.write_index, 0u);
    EXPECT_EQ(ReadLe32(fake_bar, kFhRscsrChnl0Wptr), 0u);

    EXPECT_EQ(IwlRingsConsumeRxBatch(nic, &state, 10u, &CaptureRxFrame, &captured), 2u);
    EXPECT_EQ(state.rx_ring.read_index, 3u);
    EXPECT_EQ(state.rx_ring.write_index, 2u);
    EXPECT_EQ(ReadLe32(fake_bar, kFhRscsrChnl0Wptr), 2u);
    EXPECT_EQ(state.rx_ring.frames_received, 6u);
    EXPECT_EQ(state.rx_ring.replenish_count, 6u);
    EXPECT_EQ(static_cast<u32>(captured.size()), 6u);

    for (u32 i = 0; i < 6u; ++i)
    {
        EXPECT_EQ(captured[i].meta.slot_index, slots[i]);
        EXPECT_EQ(captured[i].meta.frame_len, 32u + i * 8u);
        EXPECT_EQ(captured[i].meta.cmd_id, kIwlRxCmdMpdu);
        EXPECT_EQ(captured[i].meta.rssi_dbm, static_cast<i8>(-45 - static_cast<int>(i)));
        EXPECT_EQ(captured[i].meta.channel, static_cast<u8>(36u + i * 4u));
        EXPECT_EQ(captured[i].meta.rate_n_flags, static_cast<u16>(0x0100u + i));
        EXPECT_EQ(captured[i].payload[0], static_cast<u8>(0x50u + i));
        // Verify RBD entry was replenished with the slot's physical address.
        const u64 want_phys = state.rx_ring.data_pool_phys + static_cast<u64>(slots[i]) * kIwlRxDataBufBytes;
        EXPECT_EQ(IwlRbdReadEntry(state.rx_ring, slots[i]).value(), want_phys);
    }

    // Malformed packets (len=0 and oversized len=4090 > 4084) must be dropped without wedging ring.
    WriteSyntheticRxSlot(state.rx_ring, 3u, 0u, 0u, -60, 1u, 1u);
    WriteSyntheticRxSlot(state.rx_ring, 4u, 4090u, 0u, -60, 1u, 1u);
    WriteLe16(static_cast<u8*>(state.rx_ring.rb_stts_virt), 0u, 5u);
    EXPECT_EQ(IwlRingsConsumeRxBatch(nic, &state, 0u, &CaptureRxFrame, &captured), 0u);
    EXPECT_EQ(state.rx_ring.malformed_packets, 2u);
    EXPECT_EQ(state.rx_ring.read_index, 5u);
    EXPECT_EQ(state.rx_ring.replenish_count, 8u);
    EXPECT_EQ(static_cast<u32>(captured.size()), 6u);

    EXPECT_TRUE(IwlRingsTeardown(nic, &state).has_value());
    EXPECT_EQ(g_dma_live_allocs, allocs_before);
}

void TestRxCompletionDrainWrapAround()
{
    RunRxWrapAroundTestForFormat(IwlRbdFormat::Modern64);
    RunRxWrapAroundTestForFormat(IwlRbdFormat::Legacy32Shift8);
}

// ===========================================================================
// 4. Firmware DMA TFD Chunk Staging
// ===========================================================================
void TestFirmwareDmaStaging()
{
    // IEEE 802.3 CRC-32 standard check value ("123456789" -> 0xCBF43926).
    const u8 kat[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    EXPECT_EQ(IwlUploadComputeCrc32(kat, 9u), 0xCBF43926u);

    // Multi-TFD section: 22 full 4092-byte chunks + 512-byte tail = 90536 bytes -> 2 TFDs (20 TBs + 3 TBs).
    constexpr u32 kSecSize = 22u * kIwlFwChunkMaxBytes + 512u;
    std::vector<u8> fw_src(kSecSize);
    std::vector<u8> fw_stage(kSecSize, 0u);
    for (u32 i = 0; i < kSecSize; ++i)
        fw_src[i] = static_cast<u8>((i * 131u + 17u) & 0xFFu);

    const IwlFwSection sec{fw_src.data(), kSecSize};
    IwlFwDmaPlan plan{};
    const u64 base_dma = 0x0000000120000000ULL;
    auto sr = IwlUploadStageDmaChunks(sec, base_dma, fw_stage.data(), fw_stage.size(), &plan);
    EXPECT_TRUE(sr.has_value());
    EXPECT_TRUE(plan.valid);
    EXPECT_EQ(plan.tfd_count, 2u);
    EXPECT_EQ(plan.total_tb_count, 23u);
    EXPECT_EQ(plan.total_bytes, kSecSize);
    EXPECT_EQ(static_cast<u32>(plan.tfds[0].num_tbs), 20u);
    EXPECT_EQ(static_cast<u32>(plan.tfds[1].num_tbs), 3u);
    EXPECT_EQ(plan.section_crc32, IwlUploadComputeCrc32(fw_stage.data(), kSecSize));
    EXPECT_EQ(std::memcmp(fw_src.data(), fw_stage.data(), kSecSize), 0);

    // Verify exact DMA addresses and lengths of first, 20th, 21st, and final TBs.
    auto tb0 = IwlTfdDecodeTb(plan.tfds[0], 0u);
    auto tb19 = IwlTfdDecodeTb(plan.tfds[0], 19u);
    auto tb20 = IwlTfdDecodeTb(plan.tfds[1], 0u);
    auto tb22 = IwlTfdDecodeTb(plan.tfds[1], 2u);
    EXPECT_TRUE(tb0.has_value() && tb19.has_value() && tb20.has_value() && tb22.has_value());
    EXPECT_EQ(tb0.value().dma_addr, base_dma);
    EXPECT_EQ(tb0.value().length, kIwlFwChunkMaxBytes);
    EXPECT_EQ(tb19.value().dma_addr, base_dma + 19ULL * kIwlFwChunkMaxBytes);
    EXPECT_EQ(tb20.value().dma_addr, base_dma + 20ULL * kIwlFwChunkMaxBytes);
    EXPECT_EQ(tb22.value().dma_addr, base_dma + 22ULL * kIwlFwChunkMaxBytes);
    EXPECT_EQ(tb22.value().length, 512u);

    // Negative staging checks: misaligned size, misaligned DMA base, BufferTooSmall, 36-bit overflow.
    const IwlFwSection bad_align{fw_src.data(), 65u};
    EXPECT_FALSE(IwlUploadStageDmaChunks(bad_align, base_dma, fw_stage.data(), fw_stage.size(), &plan).has_value());
    EXPECT_FALSE(IwlUploadStageDmaChunks(sec, base_dma + 2ULL, fw_stage.data(), fw_stage.size(), &plan).has_value());
    auto small_res = IwlUploadStageDmaChunks(sec, base_dma, fw_stage.data(), 1024u, &plan);
    EXPECT_FALSE(small_res.has_value());
    EXPECT_EQ(small_res.error(), core::ErrorCode::BufferTooSmall);
    auto ov_res = IwlUploadStageDmaChunks(sec, kIwlTfdMaxDmaAddr - 3ULL, nullptr, 0u, &plan);
    EXPECT_FALSE(ov_res.has_value());
    EXPECT_EQ(ov_res.error(), core::ErrorCode::Overflow);

    // Preserve boot self-test with mmio_virt == nullptr.
    IwlUploadSelfTest();
}

// ===========================================================================
// 5. WPA3-SAE Dragonfly (H&P + H2E) + Anti-Clogging + EAPOL 4-Way Integration
// ===========================================================================
void TestRfc4493AesCmacAndEapolAkm()
{
    // RFC 4493 §4 Test Vectors (0, 16, 40, 64 bytes).
    const u8 key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    const u8 msg64[64] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73,
                          0x93, 0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7,
                          0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4,
                          0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45,
                          0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10};
    const u8 want0[16] = {0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
                          0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46};
    const u8 want16[16] = {0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
                           0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c};
    const u8 want40[16] = {0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30,
                           0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27};
    const u8 want64[16] = {0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92,
                           0xfc, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3c, 0xfe};

    u8 tag[16] = {};
    EXPECT_TRUE(EapolAes128Cmac(key, nullptr, 0u, tag).has_value());
    EXPECT_EQ(std::memcmp(tag, want0, 16u), 0);
    EXPECT_TRUE(EapolAes128Cmac(key, msg64, 16u, tag).has_value());
    EXPECT_EQ(std::memcmp(tag, want16, 16u), 0);
    EXPECT_TRUE(EapolAes128Cmac(key, msg64, 40u, tag).has_value());
    EXPECT_EQ(std::memcmp(tag, want40, 16u), 0);
    EXPECT_TRUE(EapolAes128Cmac(key, msg64, 64u, tag).has_value());
    EXPECT_EQ(std::memcmp(tag, want64, 16u), 0);

    // AKM Suite selector encode/decode (00-0F-AC:2 PSK vs 00-0F-AC:8 SAE).
    u8 sel[4] = {};
    EapolEncodeAkmSuiteSelector(EapolAkmSuite::Sae, sel);
    EXPECT_EQ(static_cast<u32>(sel[0]), 0x00u);
    EXPECT_EQ(static_cast<u32>(sel[1]), 0x0Fu);
    EXPECT_EQ(static_cast<u32>(sel[2]), 0xACu);
    EXPECT_EQ(static_cast<u32>(sel[3]), 0x08u);
    EXPECT_EQ(EapolParseAkmSuiteSelector(sel), EapolAkmSuite::Sae);

    EapolEncodeAkmSuiteSelector(EapolAkmSuite::Psk, sel);
    EXPECT_EQ(EapolParseAkmSuiteSelector(sel), EapolAkmSuite::Psk);

    // Existing EAPOL self-test must pass cleanly.
    EapolSelfTest();
}

void RunTwoPartySaeHandshake(SaePweMethod method, bool test_fourway)
{
    const u8 sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    const u8 ssid[] = "DuetOS-WPA3-Lab";
    const u8 pass[] = "correct-horse-battery-staple";

    SaeConfig sta_cfg{};
    std::memcpy(sta_cfg.own_mac, sta_mac, 6u);
    std::memcpy(sta_cfg.peer_mac, ap_mac, 6u);
    sta_cfg.ssid = ssid;
    sta_cfg.ssid_len = 15u;
    sta_cfg.password = pass;
    sta_cfg.password_len = 28u;
    sta_cfg.method = method;

    SaeConfig ap_cfg = sta_cfg;
    std::memcpy(ap_cfg.own_mac, ap_mac, 6u);
    std::memcpy(ap_cfg.peer_mac, sta_mac, 6u);

    SaeContext sta{};
    SaeContext ap{};
    EXPECT_TRUE(SaeInit(sta, sta_cfg).has_value());
    EXPECT_TRUE(SaeInit(ap, ap_cfg).has_value());
    EXPECT_EQ(sta.state, SaeState::Nothing);
    EXPECT_EQ(ap.state, SaeState::Nothing);

    // Both sides must derive the exact same on-curve PWE regardless of MAC order.
    EXPECT_TRUE(SaeValidatePoint(sta.pwe).has_value());
    EXPECT_EQ(std::memcmp(sta.pwe.x, ap.pwe.x, kSaeFieldBytes), 0);
    EXPECT_EQ(std::memcmp(sta.pwe.y, ap.pwe.y, kSaeFieldBytes), 0);

    // STA sends Commit #1 (Nothing -> Committed).
    u8 sta_commit1[256] = {};
    u32 sta_commit1_len = 0;
    EXPECT_TRUE(SaeBuildCommit(sta, nullptr, nullptr, sta_commit1, sizeof(sta_commit1), &sta_commit1_len).has_value());
    EXPECT_EQ(sta.state, SaeState::Committed);
    EXPECT_EQ(sta_commit1_len, kSaeCommitMinBytes);

    // AP challenges STA with Status=76 Anti-Clogging Token before accepting Commit.
    u8 token[24] = {};
    for (u32 i = 0; i < sizeof(token); ++i)
        token[i] = static_cast<u8>(0xC0u + i);
    u8 clog_req[128] = {};
    u32 clog_req_len = 0;
    const bool use_h2e_ie = (method == SaePweMethod::HashToElement);
    EXPECT_TRUE(SaeEncodeAntiCloggingRejection(kSaeGroupP256, token, sizeof(token), use_h2e_ie, clog_req,
                                               sizeof(clog_req), &clog_req_len)
                    .has_value());

    SaeCommitAction act = SaeCommitAction::None;
    EXPECT_TRUE(SaeProcessCommit(sta, clog_req, clog_req_len, &act).has_value());
    EXPECT_EQ(act, SaeCommitAction::RetryWithToken);
    EXPECT_EQ(sta.state, SaeState::Committed);
    EXPECT_EQ(sta.anti_clogging_retries, 1u);
    EXPECT_EQ(sta.anti_clogging_token_len, static_cast<u32>(sizeof(token)));

    // STA retries Commit #2 carrying the Anti-Clogging Token (same scalar/element).
    u8 sta_commit2[256] = {};
    u32 sta_commit2_len = 0;
    EXPECT_TRUE(SaeBuildCommit(sta, nullptr, nullptr, sta_commit2, sizeof(sta_commit2), &sta_commit2_len).has_value());
    EXPECT_TRUE(sta_commit2_len > kSaeCommitMinBytes);

    SaeCommitFrame decoded_retry{};
    EXPECT_TRUE(SaeDecodeCommit(sta_commit2, sta_commit2_len, &decoded_retry).has_value());
    EXPECT_EQ(decoded_retry.anti_clogging_token_len, static_cast<u32>(sizeof(token)));
    EXPECT_EQ(std::memcmp(decoded_retry.anti_clogging_token, token, sizeof(token)), 0);
    EXPECT_EQ(std::memcmp(decoded_retry.scalar, sta.own_scalar, kSaeScalarBytes), 0);

    // AP generates its own Commit (Nothing -> Committed), then both process peer Commits.
    u8 ap_commit[256] = {};
    u32 ap_commit_len = 0;
    EXPECT_TRUE(SaeBuildCommit(ap, nullptr, nullptr, ap_commit, sizeof(ap_commit), &ap_commit_len).has_value());
    EXPECT_EQ(ap.state, SaeState::Committed);

    SaeCommitAction ap_act = SaeCommitAction::None;
    EXPECT_TRUE(SaeProcessCommit(ap, sta_commit2, sta_commit2_len, &ap_act).has_value());
    EXPECT_EQ(ap_act, SaeCommitAction::SendConfirm);
    EXPECT_EQ(ap.state, SaeState::Confirmed);

    SaeCommitAction sta_act = SaeCommitAction::None;
    EXPECT_TRUE(SaeProcessCommit(sta, ap_commit, ap_commit_len, &sta_act).has_value());
    EXPECT_EQ(sta_act, SaeCommitAction::SendConfirm);
    EXPECT_EQ(sta.state, SaeState::Confirmed);

    // Both parties MUST derive identical KCK, PMK, and PMKID!
    EXPECT_TRUE(sta.keys_derived && ap.keys_derived);
    EXPECT_EQ(std::memcmp(sta.kck, ap.kck, kSaeKckBytes), 0);
    EXPECT_EQ(std::memcmp(sta.pmk, ap.pmk, kSaePmkBytes), 0);
    EXPECT_EQ(std::memcmp(sta.pmkid, ap.pmkid, kSaePmkidBytes), 0);

    // Exchange Confirm frames -> Confirmed -> Accepted.
    u8 sta_confirm[64] = {};
    u32 sta_confirm_len = 0;
    EXPECT_TRUE(SaeBuildConfirm(sta, sta_confirm, sizeof(sta_confirm), &sta_confirm_len).has_value());
    EXPECT_EQ(sta_confirm_len, kSaeConfirmFrameBytes);

    u8 ap_confirm[64] = {};
    u32 ap_confirm_len = 0;
    EXPECT_TRUE(SaeBuildConfirm(ap, ap_confirm, sizeof(ap_confirm), &ap_confirm_len).has_value());
    EXPECT_EQ(ap_confirm_len, kSaeConfirmFrameBytes);

    EXPECT_TRUE(SaeProcessConfirm(ap, sta_confirm, sta_confirm_len).has_value());
    EXPECT_EQ(ap.state, SaeState::Accepted);

    EXPECT_TRUE(SaeProcessConfirm(sta, ap_confirm, ap_confirm_len).has_value());
    EXPECT_EQ(sta.state, SaeState::Accepted);

    // Replaying an identical send_confirm counter (1 <= peer_rc=1) must fail.
    EXPECT_FALSE(SaeProcessConfirm(sta, ap_confirm, ap_confirm_len).has_value());

    // Wire WPA3-SAE PMK + PMKID handoff into EAPOL 4-way handshake (AKM 00-0F-AC:8).
    if (test_fourway)
    {
        EapolPmkHandoff handoff{};
        EXPECT_TRUE(SaeExportEapolHandoff(sta, &handoff).has_value());
        EXPECT_TRUE(handoff.valid && handoff.pmkid_valid);
        EXPECT_EQ(handoff.akm, EapolAkmSuite::Sae);
        EXPECT_TRUE(handoff.use_kdf_sha256);
        EXPECT_TRUE(handoff.use_aes_cmac_mic);
        EXPECT_EQ(handoff.key_descriptor_version, kKdvAesCmac);
        EXPECT_EQ(std::memcmp(handoff.pmk, sta.pmk, kEapolPmkBytes), 0);
        EXPECT_EQ(std::memcmp(handoff.pmkid, sta.pmkid, kEapolPmkidBytes), 0);

        FourWayContext fw{};
        FourWayInit(fw, handoff.pmk, sta_mac, ap_mac, handoff.use_kdf_sha256, handoff.use_aes_cmac_mic);

        // AP builds M1 carrying the SAE PMKID KDE.
        u8 pmkid_kde[32] = {};
        u32 pmkid_kde_len = 0;
        EXPECT_TRUE(EapolBuildPmkidKde(handoff.pmkid, pmkid_kde, sizeof(pmkid_kde), &pmkid_kde_len).has_value());
        EXPECT_EQ(pmkid_kde_len, kEapolPmkidKdeBytes);

        u8 extracted_pmkid[16] = {};
        EXPECT_TRUE(EapolExtractPmkidKde(pmkid_kde, pmkid_kde_len, extracted_pmkid).has_value());
        EXPECT_EQ(std::memcmp(extracted_pmkid, sta.pmkid, 16u), 0);

        EapolKeyFrame m1{};
        m1.version = 3u;
        m1.packet_type = kEapolPacketTypeKey;
        m1.descriptor_type = kEapolKeyDescriptorRsn;
        m1.key_info = kKiKeyType | kKiAck | kKdvAesCmac;
        m1.key_length = 16u;
        for (u32 i = 0; i < 32u; ++i)
            m1.key_nonce[i] = static_cast<u8>(0x30u + i);
        m1.replay_counter[7] = 1u;
        m1.key_data = pmkid_kde;
        m1.key_data_len = static_cast<u16>(pmkid_kde_len);

        u8 m1_buf[256] = {};
        u32 m1_len = 0;
        EXPECT_TRUE(EapolKeyBuild(m1, m1_buf, sizeof(m1_buf), &m1_len).has_value());
        EXPECT_TRUE(FourWayProcessIncoming(fw, m1_buf, m1_len).has_value());
        EXPECT_EQ(fw.state, FourWayState::AwaitingM3);
        EXPECT_TRUE(fw.ptk_valid);

        // STA builds M2 (signed with AES-128-CMAC under SAE KCK).
        const u8 sae_rsn_ie[20] = {0x30, 0x12, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00,
                                   0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x08};
        u8 m2_buf[256] = {};
        u32 m2_len = 0;
        EXPECT_TRUE(
            FourWayBuildOutgoing(fw, sae_rsn_ie, sizeof(sae_rsn_ie), m2_buf, sizeof(m2_buf), &m2_len).has_value());
        EXPECT_TRUE(EapolMicVerifyForAkm(m2_buf, m2_len, FourWayKck(fw), kKckBytes, EapolAkmSuite::Sae).has_value());
        EXPECT_FALSE(EapolMicVerifyForAkm(m2_buf, m2_len, FourWayKck(fw), kKckBytes, EapolAkmSuite::Psk).has_value());

        // AP builds AES-KW-wrapped M3 carrying GTK + AES-128-CMAC MIC.
        u8 m3_kd[32] = {};
        m3_kd[0] = 0xDDu;
        m3_kd[1] = 22u;
        m3_kd[2] = 0x00u;
        m3_kd[3] = 0x0Fu;
        m3_kd[4] = 0xACu;
        m3_kd[5] = 0x01u;
        m3_kd[6] = 0x02u;
        m3_kd[7] = 0x00u;
        for (u32 i = 0; i < 16u; ++i)
            m3_kd[8u + i] = static_cast<u8>(0x90u + i);
        m3_kd[24] = 0xDDu;

        u8 m3_wrapped[40] = {};
        crypto::AesCtx kek_ctx{};
        crypto::AesKeyExpand128(kek_ctx, FourWayKek(fw));
        EXPECT_TRUE(crypto::AesKeyWrap(kek_ctx, m3_kd, 32u, m3_wrapped));

        EapolKeyFrame m3{};
        m3.version = 3u;
        m3.packet_type = kEapolPacketTypeKey;
        m3.descriptor_type = kEapolKeyDescriptorRsn;
        m3.key_info = kKiKeyType | kKiAck | kKiMic | kKiInstall | kKiSecure | kKiEncrypted | kKdvAesCmac;
        m3.key_length = 16u;
        std::memcpy(m3.key_nonce, m1.key_nonce, 32u);
        m3.replay_counter[7] = 2u;
        m3.key_data = m3_wrapped;
        m3.key_data_len = 40u;

        u8 m3_buf[256] = {};
        u32 m3_len = 0;
        EXPECT_TRUE(EapolKeyBuild(m3, m3_buf, sizeof(m3_buf), &m3_len).has_value());
        EXPECT_TRUE(EapolMicPatchForAkm(m3_buf, m3_len, FourWayKck(fw), kKckBytes, EapolAkmSuite::Sae).has_value());
        EXPECT_TRUE(FourWayProcessIncoming(fw, m3_buf, m3_len).has_value());
        EXPECT_EQ(fw.state, FourWayState::AwaitingM4Ack);
        EXPECT_TRUE(fw.gtk_valid);
        EXPECT_EQ(fw.gtk_len, 16u);
        EXPECT_EQ(static_cast<u32>(fw.gtk_index), 2u);
        EXPECT_EQ(static_cast<u32>(fw.gtk[0]), 0x90u);
        EXPECT_EQ(static_cast<u32>(fw.gtk[15]), 0x9Fu);

        // STA builds M4 and verifies AES-128-CMAC MIC.
        u8 m4_buf[256] = {};
        u32 m4_len = 0;
        EXPECT_TRUE(FourWayBuildOutgoing(fw, nullptr, 0u, m4_buf, sizeof(m4_buf), &m4_len).has_value());
        EXPECT_TRUE(EapolMicVerifyForAkm(m4_buf, m4_len, FourWayKck(fw), kKckBytes, EapolAkmSuite::Sae).has_value());
    }

    SaeWipe(sta);
    SaeWipe(ap);
    u8 zeros[32] = {};
    EXPECT_EQ(std::memcmp(sta.pmk, zeros, 32u), 0);
    EXPECT_EQ(std::memcmp(sta.kck, zeros, 32u), 0);
}

void TestWpa3SaeHandshakesAndEapol()
{
    TestRfc4493AesCmacAndEapolAkm();

    // Verify H&P and H2E derive distinct on-curve PWEs for the same inputs.
    const u8 mac_a[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const u8 mac_b[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    const u8 ssid[] = "DuetOS-WPA3-Lab";
    const u8 pass[] = "correct-horse-battery-staple";
    SaePoint pwe_hp{};
    SaePoint pwe_h2e{};
    EXPECT_TRUE(SaeDerivePweHuntingPecking(mac_a, mac_b, pass, 28u, nullptr, 0u, 40u, &pwe_hp).has_value());
    EXPECT_TRUE(SaeDerivePweH2e(mac_a, mac_b, ssid, 15u, pass, 28u, nullptr, 0u, &pwe_h2e).has_value());
    EXPECT_NE(std::memcmp(pwe_hp.x, pwe_h2e.x, kSaeFieldBytes), 0);

    RunTwoPartySaeHandshake(SaePweMethod::HuntingAndPecking, false);
    RunTwoPartySaeHandshake(SaePweMethod::HashToElement, true);
}

// ===========================================================================
// 6. WPA3-SAE Security Negative Tests
// ===========================================================================
void TestWpa3SaeNegativeSecurity()
{
    const u8 sta_mac[6] = {0x02, 0x01, 0x02, 0x03, 0x04, 0x05};
    const u8 ap_mac[6] = {0x02, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5};
    const u8 ssid[] = "SecurityNet";
    const u8 pass[] = "s3cur3-wpa3-secret";

    SaeConfig cfg{};
    std::memcpy(cfg.own_mac, sta_mac, 6u);
    std::memcpy(cfg.peer_mac, ap_mac, 6u);
    cfg.ssid = ssid;
    cfg.ssid_len = 11u;
    cfg.password = pass;
    cfg.password_len = 18u;
    cfg.method = SaePweMethod::HashToElement;

    SaeContext sta{};
    EXPECT_TRUE(SaeInit(sta, cfg).has_value());

    u8 commit[128] = {};
    u32 commit_len = 0;
    // No credited entropy: the secret scalars would come from clock readings.
    duetos::core::g_pool_seeded = false;
    EXPECT_FALSE(SaeBuildCommit(sta, nullptr, nullptr, commit, sizeof(commit), &commit_len).has_value());
    EXPECT_EQ(commit_len, 0u);
    duetos::core::g_pool_seeded = true;
    EXPECT_TRUE(SaeBuildCommit(sta, nullptr, nullptr, commit, sizeof(commit), &commit_len).has_value());
    EXPECT_EQ(sta.state, SaeState::Committed);

    // 1. Reflection attack: echoing STA's own Commit frame back MUST be rejected!
    SaeCommitAction act = SaeCommitAction::None;
    auto refl = SaeProcessCommit(sta, commit, commit_len, &act);
    EXPECT_FALSE(refl.has_value());
    EXPECT_EQ(refl.error(), core::ErrorCode::Corrupt);
    EXPECT_EQ(sta.reflection_rejects, 1u);
    EXPECT_EQ(sta.state, SaeState::Committed);
    EXPECT_FALSE(sta.keys_derived);

    // 2. Method downgrade attack: H&P commit (status=0) sent to an H2E context MUST fail.
    u8 downgrade[128] = {};
    std::memcpy(downgrade, commit, commit_len);
    WriteLe16(downgrade, 4u, kSaeStatusSuccess);
    downgrade[8 + 31] ^= 0x01u; // alter scalar so it doesn't hit reflection first
    EXPECT_FALSE(SaeProcessCommit(sta, downgrade, commit_len, &act).has_value());

    // 3. Out-of-range scalars: 0, 1, P-256 order r, and all-0xFF.
    u8 s_zero[32] = {};
    u8 s_one[32] = {};
    s_one[31] = 1u;
    const u8 s_order_r[32] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
                              0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
                              0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};
    u8 s_max[32];
    std::memset(s_max, 0xFF, sizeof(s_max));
    EXPECT_FALSE(SaeValidateScalar(s_zero).has_value());
    EXPECT_FALSE(SaeValidateScalar(s_one).has_value());
    EXPECT_FALSE(SaeValidateScalar(s_order_r).has_value());
    EXPECT_FALSE(SaeValidateScalar(s_max).has_value());

    u8 bad_commit[128] = {};
    std::memcpy(bad_commit, commit, commit_len);
    std::memcpy(bad_commit + 8u, s_order_r, 32u);
    SaeCommitFrame parsed{};
    EXPECT_FALSE(SaeDecodeCommit(bad_commit, commit_len, &parsed).has_value());

    // 4. Off-curve element point rejection.
    SaePoint off_curve = sta.own_element;
    off_curve.y[31] ^= 0x01u;
    EXPECT_FALSE(SaeValidatePoint(off_curve).has_value());
    std::memcpy(bad_commit, commit, commit_len);
    bad_commit[8u + 32u + 32u + 31u] ^= 0x01u;
    EXPECT_FALSE(SaeDecodeCommit(bad_commit, commit_len, &parsed).has_value());

    // 5. Truncated commit and confirm frames + wrong group ID.
    EXPECT_FALSE(SaeDecodeCommit(commit, 7u, &parsed).has_value());
    EXPECT_FALSE(SaeDecodeCommit(commit, kSaeCommitMinBytes - 1u, &parsed).has_value());
    std::memcpy(bad_commit, commit, commit_len);
    WriteLe16(bad_commit, 6u, 20u); // Group 20 (P-384), unsupported
    EXPECT_FALSE(SaeDecodeCommit(bad_commit, commit_len, &parsed).has_value());

    SaeConfirmFrame cparsed{};
    u8 short_confirm[kSaeConfirmFrameBytes - 1u] = {};
    EXPECT_FALSE(SaeDecodeConfirm(short_confirm, sizeof(short_confirm), &cparsed).has_value());

    // 6. Bad Confirm MAC: complete Commit exchange with a valid peer, then tamper Confirm MAC.
    SaeConfig ap_cfg = cfg;
    std::memcpy(ap_cfg.own_mac, ap_mac, 6u);
    std::memcpy(ap_cfg.peer_mac, sta_mac, 6u);
    SaeContext ap{};
    EXPECT_TRUE(SaeInit(ap, ap_cfg).has_value());

    u8 ap_commit[128] = {};
    u32 ap_commit_len = 0;
    EXPECT_TRUE(SaeBuildCommit(ap, nullptr, nullptr, ap_commit, sizeof(ap_commit), &ap_commit_len).has_value());
    EXPECT_TRUE(SaeProcessCommit(ap, commit, commit_len, &act).has_value());
    EXPECT_TRUE(SaeProcessCommit(sta, ap_commit, ap_commit_len, &act).has_value());

    u8 ap_confirm[64] = {};
    u32 ap_confirm_len = 0;
    EXPECT_TRUE(SaeBuildConfirm(ap, ap_confirm, sizeof(ap_confirm), &ap_confirm_len).has_value());

    // Flip 1 bit inside the 32-byte HMAC-SHA256 confirm tag.
    ap_confirm[12] ^= 0x80u;
    auto bad_conf = SaeProcessConfirm(sta, ap_confirm, ap_confirm_len);
    EXPECT_FALSE(bad_conf.has_value());
    EXPECT_EQ(bad_conf.error(), core::ErrorCode::Corrupt);
    EXPECT_EQ(sta.confirm_failures, 1u);
    EXPECT_EQ(sta.state, SaeState::Confirmed);

    // Exporting EAPOL handoff before Accepted MUST fail!
    EapolPmkHandoff handoff{};
    auto bad_exp = SaeExportEapolHandoff(sta, &handoff);
    EXPECT_FALSE(bad_exp.has_value());
    EXPECT_EQ(bad_exp.error(), core::ErrorCode::BadState);

    SaeWipe(sta);
    SaeWipe(ap);
}

} // namespace

int main()
{
    TestTfdScatterGather();
    TestRbdFormats();
    TestRxCompletionDrainWrapAround();
    TestFirmwareDmaStaging();
    TestWpa3SaeHandshakesAndEapol();
    TestWpa3SaeNegativeSecurity();
    return ::duetos_host_test::finish_main("test_wifi_dma_wpa3_sae_wave24");
}
