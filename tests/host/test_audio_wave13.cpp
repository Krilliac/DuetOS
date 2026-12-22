// Hosted unit tests for Wave 13 Slice 3 (Audio Depth):
//   1. HDA DMA Position Buffer (DPLBASE/DPUBASE) encoding, entry decoding, and
//      SD_LPIB fallback.
//   2. HDA capture/input stream DMA ring wrap-around, DMA sync, and overrun
//      accounting.
//   3. Multi-producer kernel mixer per-PID cursor reuse, saturating mix,
//      owner cleanup, and LRU eviction at kMaxAudioProducers capacity.
//   4. Userland duet_audio_mix.h format conversion (U8/S16/S24/S32/F32),
//      mono->stereo upmix, surround downmix, linear resampling, per-channel
//      gain/matrix, saturating accumulation, WinMM/DSound volume math, and
//      WAVEFORMATEX/WAVEFORMATEXTENSIBLE parsing.

#include "drivers/audio/hda.h"
#include "host_test_helper.h"
#include "subsystems/audio/audio_backend.h"

#include "../../userland/libs/common/duet_audio_mix.h"

#include <cmath>
#include <cstdint>

using namespace duetos;
using namespace duetos::drivers::audio::hda;
using namespace duetos::subsystems::audio;

namespace
{

void TestHdaPosBufEncodeDecodeAndLpibFallback()
{
    // DPLBASE masks low 7 bits (128-byte alignment) and sets bit 0 when enabled.
    EXPECT_EQ(EncodeDplbase(0x000000011234567Full, true), 0x12345601u);
    EXPECT_EQ(EncodeDplbase(0x000000011234567Full, false), 0x12345600u);
    EXPECT_EQ(EncodeDplbase(0x0000000000000C00ull, true), 0x00000C01u);
    EXPECT_EQ(EncodeDpubase(0x0000000512345600ull), 0x00000005u);
    EXPECT_EQ(EncodeDpubase(0x0000000000100C00ull), 0x00000000u);

    // DMA Position Buffer entries are 8 bytes (2 DWORDs) per stream descriptor.
    u32 posbuf[kHdaPosBufMaxStreams * 2u] = {};
    posbuf[0] = 512u;  // sd 0 (input)
    posbuf[1] = 0u;    // reserved
    posbuf[8] = 4096u; // sd 4 (output)
    posbuf[9] = 0u;
    EXPECT_EQ(DecodePosBufEntry(posbuf, 0, 8), 512u);
    EXPECT_EQ(DecodePosBufEntry(posbuf, 4, 8), 4096u);
    EXPECT_EQ(DecodePosBufEntry(posbuf, 8, 8), 0u); // out of total_streams
    EXPECT_EQ(DecodePosBufEntry(nullptr, 0, 8), 0u);

    // SelectStreamPosition prefers valid in-range posbuf when enabled.
    EXPECT_EQ(SelectStreamPosition(2048u, true, 1024u, 16384u), 2048u);
    // Disabled posbuf -> falls back to SD_LPIB.
    EXPECT_EQ(SelectStreamPosition(2048u, false, 1024u, 16384u), 1024u);
    // Emulator leaves posbuf 0 while LPIB advances -> falls back to SD_LPIB.
    EXPECT_EQ(SelectStreamPosition(0u, true, 1024u, 16384u), 1024u);
    // Out-of-range posbuf (>= CBL) -> falls back to SD_LPIB.
    EXPECT_EQ(SelectStreamPosition(16384u, true, 1024u, 16384u), 1024u);
    EXPECT_EQ(SelectStreamPosition(32768u, true, 768u, 16384u), 768u);
    // Unchecked CBL (0) still accepts non-zero posbuf.
    EXPECT_EQ(SelectStreamPosition(4096u, true, 100u, 0u), 4096u);
}

void TestCaptureRingWrapSyncAndOverrun()
{
    constexpr u32 kCapFrames = 16u;
    AudioCaptureRingState st{};
    CaptureRingInit(&st, kCapFrames);
    i16 ring[kCapFrames * kChannels] = {};

    // Empty ring returns 0 frames.
    i16 out[kCapFrames * kChannels] = {};
    EXPECT_EQ(CaptureRingAvailableFrames(&st), 0u);
    EXPECT_EQ(CaptureRingRead(&st, ring, out, 4u), 0u);

    // Write 10 frames, read 6, then write 10 more to force wrap across kCapFrames=16.
    i16 chunk_a[10u * kChannels] = {};
    for (u32 f = 0; f < 10u; ++f)
    {
        chunk_a[f * 2u + 0u] = static_cast<i16>(100 + static_cast<i16>(f));
        chunk_a[f * 2u + 1u] = static_cast<i16>(-100 - static_cast<i16>(f));
    }
    EXPECT_EQ(CaptureRingWriteInject(&st, ring, chunk_a, 10u), 10u);
    EXPECT_EQ(CaptureRingAvailableFrames(&st), 10u);

    EXPECT_EQ(CaptureRingRead(&st, ring, out, 6u), 6u);
    EXPECT_EQ(CaptureRingAvailableFrames(&st), 4u);
    for (u32 f = 0; f < 6u; ++f)
    {
        EXPECT_EQ(out[f * 2u + 0u], static_cast<i16>(100 + static_cast<i16>(f)));
        EXPECT_EQ(out[f * 2u + 1u], static_cast<i16>(-100 - static_cast<i16>(f)));
    }

    // Write 10 more frames (frames 10..15, then wrap 0..3). Total unread = 14 <= 16.
    i16 chunk_b[10u * kChannels] = {};
    for (u32 f = 0; f < 10u; ++f)
    {
        chunk_b[f * 2u + 0u] = static_cast<i16>(200 + static_cast<i16>(f));
        chunk_b[f * 2u + 1u] = static_cast<i16>(-200 - static_cast<i16>(f));
    }
    EXPECT_EQ(CaptureRingWriteInject(&st, ring, chunk_b, 10u), 10u);
    EXPECT_EQ(st.overrun_count, 0u);
    EXPECT_EQ(CaptureRingAvailableFrames(&st), 14u);

    // Read all 14 remaining frames (4 tail of chunk_a + 10 wrapped chunk_b).
    EXPECT_EQ(CaptureRingRead(&st, ring, out, 16u), 14u);
    EXPECT_EQ(CaptureRingAvailableFrames(&st), 0u);
    for (u32 f = 0; f < 4u; ++f)
    {
        EXPECT_EQ(out[f * 2u + 0u], static_cast<i16>(106 + static_cast<i16>(f)));
        EXPECT_EQ(out[f * 2u + 1u], static_cast<i16>(-106 - static_cast<i16>(f)));
    }
    for (u32 f = 0; f < 10u; ++f)
    {
        EXPECT_EQ(out[(4u + f) * 2u + 0u], static_cast<i16>(200 + static_cast<i16>(f)));
        EXPECT_EQ(out[(4u + f) * 2u + 1u], static_cast<i16>(-200 - static_cast<i16>(f)));
    }

    // Overrun: inject 24 frames (> kCapFrames=16) without reading.
    i16 big[24u * kChannels] = {};
    for (u32 f = 0; f < 24u; ++f)
    {
        big[f * 2u + 0u] = static_cast<i16>(1000 + static_cast<i16>(f));
        big[f * 2u + 1u] = static_cast<i16>(-1000 - static_cast<i16>(f));
    }
    EXPECT_EQ(CaptureRingWriteInject(&st, ring, big, 24u), 24u);
    EXPECT_EQ(st.overrun_count, 1u);
    EXPECT_EQ(CaptureRingAvailableFrames(&st), kCapFrames);
    // Reading must return the newest 16 frames (big[8..23]).
    EXPECT_EQ(CaptureRingRead(&st, ring, out, kCapFrames), kCapFrames);
    for (u32 f = 0; f < kCapFrames; ++f)
    {
        EXPECT_EQ(out[f * 2u + 0u], static_cast<i16>(1008 + static_cast<i16>(f)));
        EXPECT_EQ(out[f * 2u + 1u], static_cast<i16>(-1008 - static_cast<i16>(f)));
    }

    // DMA position sync across cyclic wrap boundary (frame 12 -> frame 2 = +6 frames).
    CaptureRingInit(&st, kCapFrames);
    CaptureRingSyncDmaPos(&st, 12u * kBytesPerFrame);
    EXPECT_EQ(CaptureRingAvailableFrames(&st), 12u);
    EXPECT_EQ(CaptureRingRead(&st, ring, out, 12u), 12u);
    CaptureRingSyncDmaPos(&st, 2u * kBytesPerFrame);
    EXPECT_EQ(CaptureRingAvailableFrames(&st), 6u);
}

void TestMultiProducerOwnerReuseCleanupAndLruEviction()
{
    constexpr u32 kRingFrames = 64u;
    constexpr u32 kLeadFrames = 8u;
    AudioCursorTable table{};
    CursorTableInit(&table, kRingFrames, kLeadFrames);
    i16 ring[kRingFrames * kChannels] = {};

    // Two PIDs writing concurrently mix via saturating-add, while sequential
    // writes from the same PID advance its cursor without re-allocating a slot.
    const i16 a1[2 * kChannels] = {20000, -20000, 1000, -1000};
    const i16 a2[2 * kChannels] = {300, -300, 400, -400};
    const i16 b1[2 * kChannels] = {20000, -20000, 500, 250};

    EXPECT_EQ(CursorTableWriteForOwner(&table, ring, 101ULL, a1, 2u, 0u), 2u);
    EXPECT_EQ(CursorTableWriteForOwner(&table, ring, 101ULL, a2, 2u, 0u), 2u);
    EXPECT_EQ(CursorTableWriteForOwner(&table, ring, 202ULL, b1, 2u, 0u), 2u);

    // Frame 8 (anchor): 20000+20000 saturates to 32767, -20000-20000 to -32768.
    EXPECT_EQ(ring[kLeadFrames * 2u + 0u], 32767);
    EXPECT_EQ(ring[kLeadFrames * 2u + 1u], -32768);
    // Frame 9: 1000+500 = 1500, -1000+250 = -750.
    EXPECT_EQ(ring[(kLeadFrames + 1u) * 2u + 0u], 1500);
    EXPECT_EQ(ring[(kLeadFrames + 1u) * 2u + 1u], -750);
    // Frames 10..11: PID 101's second write remains untouched by PID 202.
    EXPECT_EQ(ring[(kLeadFrames + 2u) * 2u + 0u], 300);
    EXPECT_EQ(ring[(kLeadFrames + 3u) * 2u + 1u], -400);

    // Owner cleanup frees only PID 101, leaving PID 202 intact.
    EXPECT_EQ(CursorTableReleaseForOwner(&table, 101ULL), 1u);
    EXPECT_EQ(CursorTableReleaseForOwner(&table, 101ULL), 0u);
    EXPECT_EQ(CursorTableReleaseForOwner(&table, 202ULL), 1u);

    // Fill all kMaxAudioProducers (8) slots with PIDs 1..8.
    CursorTableInit(&table, kRingFrames, kLeadFrames);
    const i16 unit[2] = {10, -10};
    for (u32 i = 0; i < kMaxAudioProducers; ++i)
    {
        EXPECT_EQ(CursorTableWriteForOwner(&table, ring, static_cast<u64>(i + 1u), unit, 1u, 0u), 1u);
    }
    // Touch PID 1 again so PID 2 becomes the least-recently-used slot.
    EXPECT_EQ(CursorTableWriteForOwner(&table, ring, 1ULL, unit, 1u, 0u), 1u);
    // Writing from a 9th PID (99) must evict PID 2 (LRU), preserving PID 1.
    EXPECT_EQ(CursorTableWriteForOwner(&table, ring, 99ULL, unit, 1u, 0u), 1u);
    EXPECT_EQ(CursorTableReleaseForOwner(&table, 2ULL), 0u);  // evicted
    EXPECT_EQ(CursorTableReleaseForOwner(&table, 99ULL), 1u); // installed
    EXPECT_EQ(CursorTableReleaseForOwner(&table, 1ULL), 1u);  // preserved

    // Explicit CursorTableAcquire slots (owner_bound == false) must NEVER
    // collide with, be evicted by, or be released by owner_pid == 0 calls.
    CursorTableInit(&table, kRingFrames, kLeadFrames);
    const u32 explicit_id = CursorTableAcquire(&table, 0xCAFEu);
    EXPECT_NE(explicit_id, kInvalidProducerId);
    const u32 pid0_id = CursorTableFindOrAcquireOwner(&table, 0ULL);
    EXPECT_NE(pid0_id, kInvalidProducerId);
    EXPECT_NE(pid0_id, explicit_id);
    EXPECT_EQ(CursorTableReleaseForOwner(&table, 0ULL), 1u);
    AudioProducerCursorInfo exp_info{};
    EXPECT_TRUE(CursorTableQuery(&table, explicit_id, &exp_info));
    EXPECT_EQ(exp_info.owner_tag, 0xCAFEu);
    // Fill remaining 7 slots with explicit AcquireProducer slots -> table full
    // with zero owner-bound slots; FindOrAcquireOwner must refuse to steal them.
    for (u32 i = 1; i < kMaxAudioProducers; ++i)
        EXPECT_NE(CursorTableAcquire(&table, 0x1000u + i), kInvalidProducerId);
    EXPECT_EQ(CursorTableFindOrAcquireOwner(&table, 777ULL), kInvalidProducerId);
}

void TestForgedBlockAlignCanonicalStride()
{
    // Blocking #7 regression: untrusted nBlockAlign (< ch*bps and > ch*bps)
    // must be ignored in favor of canonical tight stride ch * bytes_per_sample
    // so capture/render staging buffers cannot over-read or overflow.
    auto make_wfx = [](unsigned short tag, unsigned short ch, unsigned int rate, unsigned short align,
                       unsigned short bits, unsigned char out[18])
    {
        std::memset(out, 0, 18);
        out[0] = static_cast<unsigned char>(tag & 0xFFu);
        out[1] = static_cast<unsigned char>((tag >> 8) & 0xFFu);
        out[2] = static_cast<unsigned char>(ch & 0xFFu);
        out[3] = static_cast<unsigned char>((ch >> 8) & 0xFFu);
        out[4] = static_cast<unsigned char>(rate & 0xFFu);
        out[5] = static_cast<unsigned char>((rate >> 8) & 0xFFu);
        out[6] = static_cast<unsigned char>((rate >> 16) & 0xFFu);
        out[7] = static_cast<unsigned char>((rate >> 24) & 0xFFu);
        out[12] = static_cast<unsigned char>(align & 0xFFu);
        out[13] = static_cast<unsigned char>((align >> 8) & 0xFFu);
        out[14] = static_cast<unsigned char>(bits & 0xFFu);
        out[15] = static_cast<unsigned char>((bits >> 8) & 0xFFu);
    };

    unsigned char wfx[18];
    unsigned int fmt = 0, ch = 0, rate = 0, bits = 0, align = 0;

    // S16 / 2ch: forged tiny align (1) and forged huge align (64) -> canonical 4.
    make_wfx(1u, 2u, 48000u, 1u, 16u, wfx);
    EXPECT_EQ(duet_audio_parse_waveformat(wfx, &fmt, &ch, &rate, &bits, &align), 1);
    EXPECT_EQ(fmt, DUET_AUDIO_FMT_S16);
    EXPECT_EQ(align, 4u);

    make_wfx(1u, 2u, 48000u, 64u, 16u, wfx);
    EXPECT_EQ(duet_audio_parse_waveformat(wfx, &fmt, &ch, &rate, &bits, &align), 1);
    EXPECT_EQ(align, 4u);

    // S24 / 2ch: forged tiny align (2) and huge align (32) -> canonical 6.
    make_wfx(1u, 2u, 48000u, 2u, 24u, wfx);
    EXPECT_EQ(duet_audio_parse_waveformat(wfx, &fmt, &ch, &rate, &bits, &align), 1);
    EXPECT_EQ(fmt, DUET_AUDIO_FMT_S24);
    EXPECT_EQ(align, 6u);

    make_wfx(1u, 2u, 48000u, 32u, 24u, wfx);
    EXPECT_EQ(duet_audio_parse_waveformat(wfx, &fmt, &ch, &rate, &bits, &align), 1);
    EXPECT_EQ(align, 6u);

    // F32 / 4ch: forged tiny align (2) and huge align (128) -> canonical 16;
    // verify tight conversion into exact-sized buffer triggers zero ASan OOB.
    make_wfx(3u, 4u, 48000u, 2u, 32u, wfx);
    EXPECT_EQ(duet_audio_parse_waveformat(wfx, &fmt, &ch, &rate, &bits, &align), 1);
    EXPECT_EQ(fmt, DUET_AUDIO_FMT_F32);
    EXPECT_EQ(ch, 4u);
    EXPECT_EQ(align, 16u);
    EXPECT_EQ(align, ch * duet_audio_bytes_per_sample(fmt));

    const short stereo_in[2 * 2] = {16384, -16384, 0, 32767};
    unsigned char exact_dst[2 * 16] = {};
    EXPECT_EQ(duet_audio_convert_from_s16_stereo(stereo_in, 2u, exact_dst, fmt, ch), 2u);
    const unsigned int ch0_bits =
        static_cast<unsigned int>(exact_dst[0]) | (static_cast<unsigned int>(exact_dst[1]) << 8) |
        (static_cast<unsigned int>(exact_dst[2]) << 16) | (static_cast<unsigned int>(exact_dst[3]) << 24);
    EXPECT_EQ(ch0_bits, 0x3F000000u); // +0.5f

    make_wfx(3u, 4u, 48000u, 128u, 32u, wfx);
    EXPECT_EQ(duet_audio_parse_waveformat(wfx, &fmt, &ch, &rate, &bits, &align), 1);
    EXPECT_EQ(align, 16u);
}

void TestUserlandMixFormatConversions()
{
    // U8 -> S16 stereo (mono upmix): 0 -> -32768, 128 -> 0, 255 -> 32512.
    const unsigned char u8_mono[3] = {0u, 128u, 255u};
    DuetAudioMixParams p{};
    duet_audio_params_init_default(&p);
    p.src_format = DUET_AUDIO_FMT_U8;
    p.src_channels = 1u;
    short out[8 * 2] = {};
    EXPECT_EQ(duet_audio_mix_to_s16_stereo(u8_mono, 3u, &p, out, 8u, 0), 3u);
    EXPECT_EQ(out[0], -32768);
    EXPECT_EQ(out[1], -32768);
    EXPECT_EQ(out[2], 0);
    EXPECT_EQ(out[3], 0);
    EXPECT_EQ(out[4], 32512);
    EXPECT_EQ(out[5], 32512);

    // S24 LE packed -> S16: +0x7FFFFF -> +32767, -0x800000 -> -32768, 0 -> 0.
    const unsigned char s24_stereo[2 * 2 * 3] = {
        0xFFu, 0xFFu, 0x7Fu, // frame 0 L = +max
        0x00u, 0x00u, 0x80u, // frame 0 R = -min
        0x00u, 0x00u, 0x00u, // frame 1 L = 0
        0x00u, 0x00u, 0x40u, // frame 1 R = +16384
    };
    duet_audio_params_init_default(&p);
    p.src_format = DUET_AUDIO_FMT_S24;
    p.src_channels = 2u;
    EXPECT_EQ(duet_audio_mix_to_s16_stereo(s24_stereo, 2u, &p, out, 8u, 0), 2u);
    EXPECT_EQ(out[0], 32767);
    EXPECT_EQ(out[1], -32768);
    EXPECT_EQ(out[2], 0);
    EXPECT_EQ(out[3], 16384);

    // F32 IEEE-754 bit conversion including clamp, NaN, +/-Inf, and round-trip.
    EXPECT_EQ(duet_audio_f32_bits_to_s16(0x00000000u), 0);      // +0.0f
    EXPECT_EQ(duet_audio_f32_bits_to_s16(0x3F000000u), 16384);  // +0.5f
    EXPECT_EQ(duet_audio_f32_bits_to_s16(0xBF000000u), -16384); // -0.5f
    EXPECT_EQ(duet_audio_f32_bits_to_s16(0x3F800000u), 32767);  // +1.0f
    EXPECT_EQ(duet_audio_f32_bits_to_s16(0xBF800000u), -32768); // -1.0f
    EXPECT_EQ(duet_audio_f32_bits_to_s16(0x40200000u), 32767);  // +2.5f clamped
    EXPECT_EQ(duet_audio_f32_bits_to_s16(0xC0200000u), -32768); // -2.5f clamped
    EXPECT_EQ(duet_audio_f32_bits_to_s16(0x7FC00000u), 0);      // quiet NaN -> 0
    EXPECT_EQ(duet_audio_f32_bits_to_s16(0x7F800000u), 32767);  // +Inf -> +32767
    EXPECT_EQ(duet_audio_f32_bits_to_s16(0xFF800000u), -32768); // -Inf -> -32768

    // Round-trip S16 -> F32 bits -> S16 across key samples.
    const short rt_samples[6] = {-32768, -16384, -1, 0, 1, 32767};
    for (int i = 0; i < 6; ++i)
    {
        const unsigned int fbits = duet_audio_s16_to_f32_bits(rt_samples[i]);
        EXPECT_EQ(duet_audio_f32_bits_to_s16(fbits), rt_samples[i]);
    }

    // F32 stereo buffer through duet_audio_mix_to_s16_stereo.
    const float f32_stereo[4] = {0.5f, -0.25f, 1.5f, -1.5f};
    duet_audio_params_init_default(&p);
    p.src_format = DUET_AUDIO_FMT_F32;
    p.src_channels = 2u;
    EXPECT_EQ(duet_audio_mix_to_s16_stereo(f32_stereo, 2u, &p, out, 8u, 0), 2u);
    EXPECT_EQ(out[0], 16384);
    EXPECT_EQ(out[1], -8192);
    EXPECT_EQ(out[2], 32767);
    EXPECT_EQ(out[3], -32768);
}

void TestUserlandResamplingGainMatrixAndAccumulate()
{
    // Linear resampling: 24 kHz -> 48 kHz (2x upsample) interpolates midpoint.
    const short ramp_24k[3 * 2] = {0, 0, 1000, -1000, 2000, -2000};
    DuetAudioMixParams p{};
    duet_audio_params_init_default(&p);
    p.src_format = DUET_AUDIO_FMT_S16;
    p.src_channels = 2u;
    p.src_sample_rate = 24000u;
    p.dst_sample_rate = 48000u;
    short up[16 * 2] = {};
    const unsigned int up_frames = duet_audio_mix_to_s16_stereo(ramp_24k, 3u, &p, up, 16u, 0);
    EXPECT_EQ(up_frames, 6u);
    EXPECT_EQ(up[0], 0);
    EXPECT_EQ(up[2], 500);
    EXPECT_EQ(up[3], -500);
    EXPECT_EQ(up[4], 1000);
    EXPECT_EQ(up[6], 1500);
    EXPECT_EQ(up[8], 2000);

    // 44.1 kHz -> 48 kHz exact frame ratio: 441 source frames -> 480 dst frames.
    short src_441[441 * 2] = {};
    short dst_480[512 * 2] = {};
    for (unsigned int i = 0; i < 441u; ++i)
    {
        src_441[i * 2u + 0u] = 4000;
        src_441[i * 2u + 1u] = -4000;
    }
    p.src_sample_rate = 44100u;
    p.dst_sample_rate = 48000u;
    const unsigned int resampled = duet_audio_mix_to_s16_stereo(src_441, 441u, &p, dst_480, 512u, 0);
    EXPECT_EQ(resampled, 480u);
    EXPECT_EQ(dst_480[0], 4000);
    EXPECT_EQ(dst_480[1], -4000);
    EXPECT_EQ(dst_480[479 * 2 + 0], 4000);
    EXPECT_EQ(dst_480[479 * 2 + 1], -4000);

    // 96 kHz -> 48 kHz (2x downsample): 8 frames -> 4 frames.
    short src_96k[8 * 2] = {};
    for (unsigned int i = 0; i < 8u; ++i)
    {
        src_96k[i * 2u + 0u] = static_cast<short>(1000 * static_cast<int>(i));
        src_96k[i * 2u + 1u] = static_cast<short>(-1000 * static_cast<int>(i));
    }
    p.src_sample_rate = 96000u;
    p.dst_sample_rate = 48000u;
    short down[8 * 2] = {};
    EXPECT_EQ(duet_audio_mix_to_s16_stereo(src_96k, 8u, &p, down, 8u, 0), 4u);
    EXPECT_EQ(down[0], 0);
    EXPECT_EQ(down[2], 2000);
    EXPECT_EQ(down[4], 4000);
    EXPECT_EQ(down[6], 6000);

    // Channel matrix swap (L <- R, R <- L) + 0.5x master gain + saturating accumulate.
    const short in_pair[2] = {20000, -10000};
    duet_audio_params_init_default(&p);
    p.src_channels = 2u;
    p.master_gain_q15 = duet_audio_float_to_gain_q15(0.5f);
    p.use_matrix = 1;
    p.matrix_q15[0] = 0;
    p.matrix_q15[1] = DUET_AUDIO_Q15_UNITY; // L <- R
    p.matrix_q15[2] = DUET_AUDIO_Q15_UNITY; // R <- L
    p.matrix_q15[3] = 0;
    short mix[2] = {};
    EXPECT_EQ(duet_audio_mix_to_s16_stereo(in_pair, 1u, &p, mix, 1u, 0), 1u);
    EXPECT_EQ(mix[0], -5000); // 0.5 * (-10000)
    EXPECT_EQ(mix[1], 10000); // 0.5 * 20000

    // Accumulate a loud voice on top to verify saturating clamp.
    const short loud[2] = {30000, 30000};
    duet_audio_params_init_default(&p);
    EXPECT_EQ(duet_audio_mix_to_s16_stereo(loud, 1u, &p, mix, 1u, 1), 1u);
    EXPECT_EQ(mix[0], 25000); // -5000 + 30000
    EXPECT_EQ(mix[1], 32767); // 10000 + 30000 saturates to 32767

    // WinMM 16-bit volume & DirectSound millibel helpers.
    EXPECT_EQ(duet_audio_u16vol_to_q15(0x0000u), 0);
    EXPECT_EQ(duet_audio_u16vol_to_q15(0x8000u), 16384);
    EXPECT_EQ(duet_audio_u16vol_to_q15(0xFFFFu), DUET_AUDIO_Q15_UNITY);
    EXPECT_EQ(duet_audio_millibel_to_q15(0), DUET_AUDIO_Q15_UNITY);
    EXPECT_EQ(duet_audio_millibel_to_q15(-600), 16384);
    EXPECT_EQ(duet_audio_millibel_to_q15(-1200), 8192);
    EXPECT_EQ(duet_audio_millibel_to_q15(-10000), 0);

    // WAVEFORMATEXTENSIBLE (IEEE_FLOAT 32-bit 44.1 kHz mono) parsing.
    unsigned char wfex[40] = {};
    wfex[0] = 0xFEu;
    wfex[1] = 0xFFu; // WAVE_FORMAT_EXTENSIBLE
    wfex[2] = 1u;    // 1 channel
    wfex[4] = static_cast<unsigned char>(44100u & 0xFFu);
    wfex[5] = static_cast<unsigned char>((44100u >> 8) & 0xFFu);
    wfex[12] = 4u; // block align
    wfex[14] = 32u;
    wfex[16] = 22u; // cbSize
    wfex[24] = 3u;  // KSDATAFORMAT_SUBTYPE_IEEE_FLOAT
    unsigned int fmt = 0, ch = 0, rate = 0, bits = 0, align = 0;
    EXPECT_EQ(duet_audio_parse_waveformat(wfex, &fmt, &ch, &rate, &bits, &align), 1);
    EXPECT_EQ(fmt, DUET_AUDIO_FMT_F32);
    EXPECT_EQ(ch, 1u);
    EXPECT_EQ(rate, 44100u);
    EXPECT_EQ(bits, 32u);
    EXPECT_EQ(align, 4u);

    // Reverse conversion S16 stereo -> F32 mono (capture client path).
    const short cap_in[2] = {16384, 16384};
    unsigned char cap_f32[4] = {};
    EXPECT_EQ(duet_audio_convert_from_s16_stereo(cap_in, 1u, cap_f32, DUET_AUDIO_FMT_F32, 1u), 1u);
    const unsigned int cap_bits = static_cast<unsigned int>(cap_f32[0]) | (static_cast<unsigned int>(cap_f32[1]) << 8) |
                                  (static_cast<unsigned int>(cap_f32[2]) << 16) |
                                  (static_cast<unsigned int>(cap_f32[3]) << 24);
    EXPECT_EQ(cap_bits, 0x3F000000u); // +0.5f
}

// A format the mixer cannot read must be refused, not mixed as 16-bit PCM.
void TestUnsupportedFormatsRefused()
{
    struct Case
    {
        unsigned tag, channels, rate, bits, subformat;
    };
    static const Case kRefused[] = {
        {2, 1, 22050, 4, 0},       // MS ADPCM
        {6, 1, 8000, 8, 0},        // A-law
        {7, 1, 8000, 8, 0},        // mu-law
        {0xFFFE, 2, 48000, 16, 2}, // extensible, unknown subformat
        {1, 0, 48000, 16, 0},      // no channels
        {1, 9, 48000, 16, 0},      // too many channels
        {1, 2, 1000, 16, 0},       // rate out of range
        {1, 2, 48000, 12, 0},      // PCM depth that does not exist
        {3, 2, 48000, 16, 0},      // float is 32-bit here
    };
    for (const Case& c : kRefused)
    {
        unsigned char wfx[40] = {};
        const unsigned fields[][3] = {{0, c.tag, 2},
                                      {2, c.channels, 2},
                                      {4, c.rate, 4},
                                      {14, c.bits, 2},
                                      {16, c.tag == 0xFFFE ? 22u : 0u, 2},
                                      {24, c.subformat, 4}};
        for (const auto& f : fields)
            for (unsigned i = 0; i < f[2]; ++i)
                wfx[f[0] + i] = static_cast<unsigned char>(f[1] >> (8 * i));
        unsigned int fmt = 77, ch = 77, rate = 77, bits = 77, align = 77;
        EXPECT_EQ(duet_audio_parse_waveformat(wfx, &fmt, &ch, &rate, &bits, &align), DUET_AUDIO_PARSE_UNSUPPORTED);
        EXPECT_TRUE(fmt == 77 && ch == 77 && rate == 77 && bits == 77 && align == 77);
    }
    // A PCMWAVEFORMAT is 16 bytes: cbSize must not be read for plain PCM.
    unsigned char* pcm = new unsigned char[16]();
    pcm[0] = 1;
    pcm[2] = 2;
    pcm[4] = 0x44;
    pcm[5] = 0xAC; // 44100
    pcm[14] = 16;
    unsigned int fmt = 0, ch = 0, rate = 0, bits = 0, align = 0;
    EXPECT_EQ(duet_audio_parse_waveformat(pcm, &fmt, &ch, &rate, &bits, &align), 1);
    EXPECT_TRUE(rate == 44100 && align == 4);
    delete[] pcm;
    EXPECT_EQ(duet_audio_parse_waveformat(nullptr, &fmt, &ch, &rate, &bits, &align), 0);
    EXPECT_TRUE(rate == 48000 && ch == 2);
}

} // namespace

int main()
{
    TestUnsupportedFormatsRefused();
    TestHdaPosBufEncodeDecodeAndLpibFallback();
    TestCaptureRingWrapSyncAndOverrun();
    TestMultiProducerOwnerReuseCleanupAndLruEviction();
    TestUserlandMixFormatConversions();
    TestUserlandResamplingGainMatrixAndAccumulate();
    TestForgedBlockAlignCanonicalStride();
    return ::duetos_host_test::finish_main("audio_wave13");
}
