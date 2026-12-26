// Hosted unit tests for kernel/subsystems/audio/audio_backend.h
// (LPIB-anchored per-producer write-cursor table and saturating-add mixer).

#include "host_test_helper.h"
#include "subsystems/audio/audio_backend.h"

using namespace duetos;
using namespace duetos::subsystems::audio;

namespace
{

constexpr u32 kTestRingFrames = 64;
constexpr u32 kTestLeadFrames = 8;

void ZeroRing(i16* ring, u32 frames)
{
    for (u32 i = 0; i < frames * kChannels; ++i)
        ring[i] = 0;
}

void TestMultiProducerConcurrentAndSequentialMix()
{
    AudioCursorTable table{};
    CursorTableInit(&table, kTestRingFrames, kTestLeadFrames);
    i16 ring[kTestRingFrames * kChannels] = {};

    const u32 p0 = CursorTableAcquire(&table, 0xA0u);
    const u32 p1 = CursorTableAcquire(&table, 0xB1u);
    EXPECT_NE(p0, kInvalidProducerId);
    EXPECT_NE(p1, kInvalidProducerId);
    EXPECT_NE(p0, p1);

    // LPIB at byte 40 -> frame 10 (4 bytes/frame). Anchor = 10 + 8 = 18.
    constexpr u32 kLpibBytes = 10 * kBytesPerFrame;
    const i16 p0_chunk1[4 * kChannels] = {1000, -1000, 2000, -2000, 3000, -3000, 4000, -4000};
    const i16 p0_chunk2[2 * kChannels] = {500, -500, 600, -600};
    const i16 p1_chunk1[4 * kChannels] = {250, 500, 250, 500, 250, 500, 250, 500};

    // Producer 0 writes 4 frames -> lands at frames [18..21], cursor -> 22.
    EXPECT_EQ(CursorTableWritePcm(&table, ring, p0, p0_chunk1, 4, kLpibBytes), 4u);
    // Producer 0 writes 2 more frames sequentially -> lands at [22..23], cursor -> 24.
    EXPECT_EQ(CursorTableWritePcm(&table, ring, p0, p0_chunk2, 2, kLpibBytes), 2u);
    // Producer 1 writes 4 frames concurrently at same LPIB -> anchors at 18,
    // saturating-adds onto Producer 0's frames [18..21] without touching [22..23].
    EXPECT_EQ(CursorTableWritePcm(&table, ring, p1, p1_chunk1, 4, kLpibBytes), 4u);

    EXPECT_EQ(ring[18 * kChannels + 0], 1250);
    EXPECT_EQ(ring[18 * kChannels + 1], -500);
    EXPECT_EQ(ring[19 * kChannels + 0], 2250);
    EXPECT_EQ(ring[19 * kChannels + 1], -1500);
    EXPECT_EQ(ring[20 * kChannels + 0], 3250);
    EXPECT_EQ(ring[20 * kChannels + 1], -2500);
    EXPECT_EQ(ring[21 * kChannels + 0], 4250);
    EXPECT_EQ(ring[21 * kChannels + 1], -3500);
    // Producer 0's second chunk at [22..23] remains intact.
    EXPECT_EQ(ring[22 * kChannels + 0], 500);
    EXPECT_EQ(ring[22 * kChannels + 1], -500);
    EXPECT_EQ(ring[23 * kChannels + 0], 600);
    EXPECT_EQ(ring[23 * kChannels + 1], -600);

    AudioProducerCursorInfo info0{};
    AudioProducerCursorInfo info1{};
    EXPECT_TRUE(CursorTableQuery(&table, p0, &info0));
    EXPECT_TRUE(CursorTableQuery(&table, p1, &info1));
    EXPECT_EQ(info0.write_frame, 24u);
    EXPECT_EQ(info0.frames_written, 6ULL);
    EXPECT_EQ(info0.underrun_count, 0u);
    EXPECT_EQ(info1.write_frame, 22u);
    EXPECT_EQ(info1.frames_written, 4ULL);
    EXPECT_EQ(info1.underrun_count, 0u);
}

void TestMultiProducerWrapAroundAndStaleHorizonClear()
{
    AudioCursorTable table{};
    CursorTableInit(&table, kTestRingFrames, kTestLeadFrames);
    i16 ring[kTestRingFrames * kChannels];
    // Pre-fill ring with non-zero stale garbage beyond the initial clear horizon.
    for (u32 i = 0; i < kTestRingFrames * kChannels; ++i)
        ring[i] = 7777;
    table.clear_abs_frame = 0;

    const u32 p0 = CursorTableAcquire(&table, 1u);
    const u32 p1 = CursorTableAcquire(&table, 2u);
    EXPECT_NE(p0, kInvalidProducerId);
    EXPECT_NE(p1, kInvalidProducerId);

    // LPIB at frame 52 -> anchor at 52 + 8 = 60. Writing 8 frames wraps across
    // frames 60, 61, 62, 63, 0, 1, 2, 3 and leaves write_frame == 4.
    constexpr u32 kLpibWrapBytes = 52 * kBytesPerFrame;
    i16 a_samples[8 * kChannels];
    i16 b_samples[8 * kChannels];
    for (u32 f = 0; f < 8; ++f)
    {
        a_samples[f * kChannels + 0] = static_cast<i16>(100 + static_cast<i16>(f * 10));
        a_samples[f * kChannels + 1] = static_cast<i16>(-100 - static_cast<i16>(f * 10));
        b_samples[f * kChannels + 0] = 50;
        b_samples[f * kChannels + 1] = -25;
    }

    EXPECT_EQ(CursorTableWritePcm(&table, ring, p0, a_samples, 8, kLpibWrapBytes), 8u);
    EXPECT_EQ(CursorTableWritePcm(&table, ring, p1, b_samples, 8, kLpibWrapBytes), 8u);

    for (u32 f = 0; f < 8; ++f)
    {
        const u32 idx = ((60u + f) % kTestRingFrames) * kChannels;
        // Stale 7777 must have been cleared before p0 + p1 mixed.
        EXPECT_EQ(ring[idx + 0], static_cast<i16>(150 + static_cast<i16>(f * 10)));
        EXPECT_EQ(ring[idx + 1], static_cast<i16>(-125 - static_cast<i16>(f * 10)));
    }

    AudioProducerCursorInfo info0{};
    EXPECT_TRUE(CursorTableQuery(&table, p0, &info0));
    EXPECT_EQ(info0.write_frame, 4u);
    EXPECT_EQ(info0.write_abs_frame, 68ULL);
}

void TestLpibCatchUpAndUnderrunReset()
{
    AudioCursorTable table{};
    CursorTableInit(&table, kTestRingFrames, kTestLeadFrames);
    i16 ring[kTestRingFrames * kChannels] = {};

    const u32 p0 = CursorTableAcquire(&table, 42u);
    EXPECT_NE(p0, kInvalidProducerId);

    const i16 burst[2 * kChannels] = {1200, -1200, 1400, -1400};
    // Initial write at LPIB=0 -> anchors at frame 8, writes [8..9], cursor -> 10.
    EXPECT_EQ(CursorTableWritePcm(&table, ring, p0, burst, 2, /*lpib_bytes=*/0), 2u);

    // Hardware DMA advances LPIB to frame 20 -> anchor becomes 28 (> cursor 10).
    // Next write must detect the underrun, bump underrun_count to 1, catch up
    // to frame 28, and write [28..29].
    EXPECT_EQ(CursorTableWritePcm(&table, ring, p0, burst, 2, 20 * kBytesPerFrame), 2u);
    AudioProducerCursorInfo info{};
    EXPECT_TRUE(CursorTableQuery(&table, p0, &info));
    EXPECT_EQ(info.underrun_count, 1u);
    EXPECT_EQ(info.write_frame, 30u);
    EXPECT_EQ(ring[28 * kChannels + 0], 1200);
    EXPECT_EQ(ring[29 * kChannels + 1], -1400);

    // Explicit ResetProducer re-anchors on the next write without counting as
    // an underrun.
    EXPECT_TRUE(CursorTableResetProducer(&table, p0));
    EXPECT_EQ(CursorTableWritePcm(&table, ring, p0, burst, 2, 32 * kBytesPerFrame), 2u);
    EXPECT_TRUE(CursorTableQuery(&table, p0, &info));
    EXPECT_EQ(info.underrun_count, 1u);
    // Anchor at 32 + 8 = 40, wrote 2 frames -> write_frame = 42.
    EXPECT_EQ(info.write_frame, 42u);

    // CursorTableOnSilence resets active cursors to re-anchor on next write.
    ZeroRing(ring, kTestRingFrames);
    CursorTableOnSilence(&table);
    EXPECT_EQ(CursorTableWritePcm(&table, ring, p0, burst, 2, 32 * kBytesPerFrame), 2u);
    EXPECT_TRUE(CursorTableQuery(&table, p0, &info));
    EXPECT_EQ(info.underrun_count, 1u);
    EXPECT_EQ(info.write_frame, 42u);
}

void TestSaturatingMixClampingAndMasterGain()
{
    AudioCursorTable table{};
    CursorTableInit(&table, kTestRingFrames, kTestLeadFrames);
    i16 ring[kTestRingFrames * kChannels] = {};

    const u32 p0 = CursorTableAcquire(&table, 1u);
    const u32 p1 = CursorTableAcquire(&table, 2u);
    EXPECT_NE(p0, kInvalidProducerId);
    EXPECT_NE(p1, kInvalidProducerId);

    const i16 loud_a[2] = {30000, -30000};
    const i16 loud_b[2] = {25000, -25000};
    EXPECT_EQ(CursorTableWritePcm(&table, ring, p0, loud_a, 1, 0), 1u);
    EXPECT_EQ(CursorTableWritePcm(&table, ring, p1, loud_b, 1, 0), 1u);
    EXPECT_EQ(ring[kTestLeadFrames * kChannels + 0], 32767);
    EXPECT_EQ(ring[kTestLeadFrames * kChannels + 1], -32768);

    // Master gain at 50% scales samples by 1/2 before mixing; mute zeroes them.
    EXPECT_EQ(CursorTableWritePcm(&table, ring, p0, loud_a, 1, 0, /*master_volume=*/50, /*muted=*/false), 1u);
    EXPECT_EQ(CursorTableWritePcm(&table, ring, p1, loud_b, 1, 0, /*master_volume=*/50, /*muted=*/true), 1u);
    const u32 frame1 = kTestLeadFrames + 1;
    EXPECT_EQ(ring[frame1 * kChannels + 0], 15000);
    EXPECT_EQ(ring[frame1 * kChannels + 1], -15000);
}

void TestProducerSlotCapacityAndRelease()
{
    AudioCursorTable table{};
    CursorTableInit(&table, kTestRingFrames, kTestLeadFrames);

    u32 ids[kMaxAudioProducers] = {};
    for (u32 i = 0; i < kMaxAudioProducers; ++i)
    {
        ids[i] = CursorTableAcquire(&table, i + 100u);
        EXPECT_EQ(ids[i], i);
    }
    EXPECT_EQ(CursorTableAcquire(&table, 999u), kInvalidProducerId);

    EXPECT_TRUE(CursorTableRelease(&table, ids[3]));
    EXPECT_FALSE(CursorTableRelease(&table, ids[3]));
    EXPECT_EQ(CursorTableAcquire(&table, 555u), 3u);
}

// SYS_AUDIO_DEVICE_INFO op 10: how much of a process's own sound is still to
// be heard, across a wrap of the DMA position and after it ran dry.
void TestQueuedForOwner()
{
    AudioCursorTable table{};
    CursorTableInit(&table, kTestRingFrames, kTestLeadFrames);
    i16 ring[kTestRingFrames * kChannels] = {};
    const i16 burst[20 * kChannels] = {};
    EXPECT_EQ(CursorTableQueuedForOwner(&table, 7u), 0u);
    EXPECT_EQ(CursorTableWriteForOwner(&table, ring, 7u, burst, 20, 50 * kBytesPerFrame), 20u);
    EXPECT_EQ(CursorTableQueuedForOwner(&table, 7u), 20u + kTestLeadFrames);
    EXPECT_EQ(CursorTableQueuedForOwner(&table, 8u), 0u);
    CursorTableSyncLpib(&table, 2 * kBytesPerFrame); // 16 frames on, past the end of the 64-frame ring
    EXPECT_EQ(CursorTableQueuedForOwner(&table, 7u), 12u);
    CursorTableSyncLpib(&table, 30 * kBytesPerFrame);
    EXPECT_EQ(CursorTableQueuedForOwner(&table, 7u), 0u);
}

// Two streams of one process (two audio DLLs): each has its own write position
// and its own level, and they are summed.
void TestStreamsOfOneOwner()
{
    AudioCursorTable table{};
    CursorTableInit(&table, kTestRingFrames, kTestLeadFrames);
    i16 ring[kTestRingFrames * kChannels] = {};
    i16 one[20 * kChannels];
    i16 two[20 * kChannels];
    for (u32 i = 0; i < 20 * kChannels; ++i)
    {
        one[i] = 1000;
        two[i] = 2000;
    }
    const auto write = [&](const i16* pcm, u32 frames, u32 stream)
    { return CursorTableWriteForOwner(&table, ring, 7u, pcm, frames, 0, 100, false, kBytesPerFrame, stream); };
    EXPECT_EQ(write(one, 20, 1), 20u);
    EXPECT_EQ(CursorTableQueuedForOwner(&table, 7u, 1), 20u + kTestLeadFrames);
    EXPECT_EQ(CursorTableQueuedForOwner(&table, 7u, 4), 0u);
    EXPECT_EQ(write(two, 10, 4), 10u);
    EXPECT_EQ(CursorTableQueuedForOwner(&table, 7u, 1), 20u + kTestLeadFrames);
    EXPECT_EQ(CursorTableQueuedForOwner(&table, 7u, 4), 10u + kTestLeadFrames);
    EXPECT_EQ(ring[kTestLeadFrames * kChannels], 3000);
    EXPECT_EQ(ring[(kTestLeadFrames + 10) * kChannels], 1000);
    // The process ends: all its streams go.
    EXPECT_EQ(CursorTableReleaseForOwner(&table, 7u), 2u);
}

} // namespace

bool RingIsSilent(const i16* ring, u32 frames)
{
    for (u32 i = 0; i < frames * kChannels; ++i)
        if (ring[i] != 0)
            return false;
    return true;
}

// A short sound is heard once: after one turn of the ring nothing of it is left.
void TestPlayedFramesBecomeSilence()
{
    AudioCursorTable table{};
    CursorTableInit(&table);
    static i16 ring[kBufferFrames * kChannels] = {};
    static i16 sound[480 * kChannels];
    for (i16& s : sound)
        s = 1000;
    const u32 id = CursorTableAcquire(&table);
    EXPECT_EQ(CursorTableWritePcm(&table, ring, id, sound, 480, 0), 480u);
    EXPECT_EQ(CursorTableRetirePlayed(&table, ring, 0), 0u);
    // Not one frame goes before it was played.
    const u32 end = kDefaultLeadFrames + 480u;
    EXPECT_EQ(CursorTableRetirePlayed(&table, ring, (end - 1u) * kBytesPerFrame), 0u);
    EXPECT_EQ(ring[(end - 1u) * kChannels], 1000);
    EXPECT_EQ(ring[(end - 2u) * kChannels], 0);
    u32 idle = 0;
    for (u32 pos = end; pos < kBufferFrames; pos += 512u)
        idle = CursorTableRetirePlayed(&table, ring, pos * kBytesPerFrame);
    EXPECT_TRUE(RingIsSilent(ring, kBufferFrames));
    EXPECT_TRUE(idle > 0u);
    // The idle count goes on over many turns, and a new sound ends it.
    for (u32 turn = 0; turn < 40u * 8u; ++turn)
        idle = CursorTableRetirePlayed(&table, ring, (turn % 8u) * (kBufferFrames / 8u) * kBytesPerFrame);
    EXPECT_TRUE(idle >= kIdleStopFrames);
    const u32 now = 7u * (kBufferFrames / 8u) * kBytesPerFrame;
    EXPECT_EQ(CursorTableWritePcm(&table, ring, id, sound, 480, now), 480u);
    EXPECT_EQ(CursorTableRetirePlayed(&table, ring, now), 0u);
}

// A producer that keeps the ring full loses nothing to the service: what the DMA
// engine reads is what was written, across the end of the ring and with a second
// producer that comes and goes.
void TestServiceKeepsQueuedFrames()
{
    AudioCursorTable table{};
    CursorTableInit(&table, kTestRingFrames, kTestLeadFrames);
    i16 ring[kTestRingFrames * kChannels] = {};
    const u32 a = CursorTableAcquire(&table);
    i16 next = 1;
    u64 pos = 0;
    i16 heard = 0;
    for (u32 round = 0; round < 200u; ++round)
    {
        const u32 lpib = static_cast<u32>(pos % kTestRingFrames) * kBytesPerFrame;
        for (;;)
        {
            const i16 frame[kChannels] = {next, next};
            if (CursorTableWritePcm(&table, ring, a, frame, 1, lpib) == 0u)
                break;
            ++next;
        }
        if (round % 3u != 0u)
            (void)CursorTableRetirePlayed(&table, ring, lpib);
        for (u32 f = 0; f < 5u + round % 30u; ++f, ++pos)
        {
            const i16 s = ring[(pos % kTestRingFrames) * kChannels];
            if (pos < kTestLeadFrames)
                EXPECT_EQ(s, 0);
            else
                EXPECT_EQ(s, ++heard);
        }
    }
}

int main()
{
    TestPlayedFramesBecomeSilence();
    TestServiceKeepsQueuedFrames();
    TestMultiProducerConcurrentAndSequentialMix();
    TestMultiProducerWrapAroundAndStaleHorizonClear();
    TestLpibCatchUpAndUnderrunReset();
    TestSaturatingMixClampingAndMasterGain();
    TestProducerSlotCapacityAndRelease();
    TestQueuedForOwner();
    TestStreamsOfOneOwner();
    return ::duetos_host_test::finish_main("audio_cursors");
}
