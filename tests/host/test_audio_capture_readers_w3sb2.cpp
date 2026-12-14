// Wave 3 lane w3s-b2 (triage B-S4 remainder): per-process capture read
// cursors. Compiles kernel/subsystems/audio/audio_backend.cpp verbatim
// against a host-backed capture ring (AudioHostTestReset with
// activate_capture_ring) and drives the real ReadCapturePcmS16Stereo /
// WriteCaptureTestPattern / ReleaseProducersForOwner paths.
//
// Before the fix the capture ring had ONE read cursor shared by every
// caller: two processes holding kCapInput split the stream between them (a
// frame the first one read was gone for the second), and the microphone was
// never stopped once started. Now each owner reads through its own cursor,
// a new owner starts at the write head (no backlog), the table never evicts
// a live recorder, and process teardown (ReleaseProducersForOwner) releases
// the owner's cursor.

#include "host_test_helper.h"

#include "subsystems/audio/audio_backend.h"
#include "subsystems/audio/audio_capture_readers.h"

namespace
{
using duetos::i16;
using duetos::u32;
using duetos::u64;
namespace audio = duetos::subsystems::audio;

constexpr u64 kPidA = 0x1001;
constexpr u64 kPidB = 0x1002;

void MakePattern(i16* out, u32 frames, i16 base)
{
    for (u32 i = 0; i < frames * audio::kChannels; ++i)
        out[i] = static_cast<i16>(base + static_cast<i16>(i));
}

bool SamePcm(const i16* a, const i16* b, u32 frames)
{
    for (u32 i = 0; i < frames * audio::kChannels; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

void TestTwoRecordersEachGetWholeStream()
{
    audio::AudioHostTestReset(/*activate_hda_ring=*/false, /*activate_capture_ring=*/true);
    i16 pat[8 * audio::kChannels];
    MakePattern(pat, 8, 100);
    i16 out_a[8 * audio::kChannels] = {};
    i16 out_b[8 * audio::kChannels] = {};

    // First reads register both cursors at the write head.
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kPidA, out_a, 8), 0u);
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kPidB, out_b, 8), 0u);
    EXPECT_EQ(audio::WriteCaptureTestPattern(pat, 8), 8u);

    // A reads everything; B must still see every frame A consumed.
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kPidA, out_a, 8), 8u);
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kPidB, out_b, 8), 8u);
    EXPECT_TRUE(SamePcm(out_a, pat, 8));
    EXPECT_TRUE(SamePcm(out_b, pat, 8));

    // Neither re-reads what it already consumed.
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kPidA, out_a, 8), 0u);
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kPidB, out_b, 8), 0u);
}

void TestCursorsAreIndependentUnderPartialReads()
{
    audio::AudioHostTestReset(false, true);
    i16 pat[6 * audio::kChannels];
    MakePattern(pat, 6, -300);
    i16 out[6 * audio::kChannels] = {};
    (void)audio::ReadCapturePcmS16Stereo(kPidA, out, 1);
    (void)audio::ReadCapturePcmS16Stereo(kPidB, out, 1);
    EXPECT_EQ(audio::WriteCaptureTestPattern(pat, 6), 6u);

    // A reads in two halves while B reads in one go; B's result does not
    // depend on how far A has advanced.
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kPidA, out, 2), 2u);
    EXPECT_TRUE(SamePcm(out, pat, 2));
    i16 out_b[6 * audio::kChannels] = {};
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kPidB, out_b, 6), 6u);
    EXPECT_TRUE(SamePcm(out_b, pat, 6));
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kPidA, out, 6), 4u);
    EXPECT_TRUE(SamePcm(out, pat + 2 * audio::kChannels, 4));
}

void TestNewRecorderGetsNoBacklog()
{
    audio::AudioHostTestReset(false, true);
    i16 pat[4 * audio::kChannels];
    MakePattern(pat, 4, 7);
    i16 out[4 * audio::kChannels] = {};
    (void)audio::ReadCapturePcmS16Stereo(kPidA, out, 1);
    EXPECT_EQ(audio::WriteCaptureTestPattern(pat, 4), 4u);
    // B starts recording after the audio was captured: it gets none of it.
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kPidB, out, 4), 0u);
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kPidA, out, 4), 4u);
}

void TestTeardownReleasesCursor()
{
    audio::AudioHostTestReset(false, true);
    i16 pat[4 * audio::kChannels];
    MakePattern(pat, 4, 50);
    i16 out[4 * audio::kChannels] = {};
    (void)audio::ReadCapturePcmS16Stereo(kPidA, out, 1);
    EXPECT_EQ(audio::WriteCaptureTestPattern(pat, 4), 4u);

    // Process exit hook releases the capture cursor (no playback slot held,
    // so the producer count it returns stays 0).
    EXPECT_EQ(audio::ReleaseProducersForOwner(kPidA), 0u);
    EXPECT_TRUE(!audio::ReleaseCaptureReaderForOwner(kPidA));
    // A recycled PID re-registers at the write head instead of inheriting
    // the dead process's unread audio.
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kPidA, out, 4), 0u);
}

void TestFullTableNeverEvictsLiveRecorder()
{
    audio::AudioHostTestReset(false, true);
    i16 out[2 * audio::kChannels] = {};
    for (u32 i = 0; i < audio::kMaxCaptureReaders; ++i)
        (void)audio::ReadCapturePcmS16Stereo(0x2000 + i, out, 1);
    i16 pat[2 * audio::kChannels];
    MakePattern(pat, 2, 900);
    EXPECT_EQ(audio::WriteCaptureTestPattern(pat, 2), 2u);

    // A ninth recorder is refused rather than displacing a live one.
    constexpr u64 kLate = 0x3000;
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kLate, out, 2), 0u);
    for (u32 i = 0; i < audio::kMaxCaptureReaders; ++i)
    {
        i16 got[2 * audio::kChannels] = {};
        EXPECT_EQ(audio::ReadCapturePcmS16Stereo(0x2000 + i, got, 2), 2u);
        EXPECT_TRUE(SamePcm(got, pat, 2));
    }

    // Once a recorder exits the late one gets a slot.
    EXPECT_TRUE(audio::ReleaseCaptureReaderForOwner(0x2000));
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kLate, out, 2), 0u); // registers at head
    EXPECT_EQ(audio::WriteCaptureTestPattern(pat, 2), 2u);
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kLate, out, 2), 2u);
}

void TestRingResetRealignsCursors()
{
    audio::AudioHostTestReset(false, true);
    i16 pat[4 * audio::kChannels];
    MakePattern(pat, 4, 11);
    i16 out[4 * audio::kChannels] = {};
    (void)audio::ReadCapturePcmS16Stereo(kPidA, out, 1);
    EXPECT_EQ(audio::WriteCaptureTestPattern(pat, 4), 4u);
    // Silence re-inits the ring (write position back to 0); the cursor must
    // follow, or the next 4 injected frames would be hidden behind it.
    audio::CaptureWriteSilence();
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kPidA, out, 4), 0u);
    EXPECT_EQ(audio::WriteCaptureTestPattern(pat, 4), 4u);
    EXPECT_EQ(audio::ReadCapturePcmS16Stereo(kPidA, out, 4), 4u);
    EXPECT_TRUE(SamePcm(out, pat, 4));
}

void TestSlowReaderOverrunSnapsForward()
{
    // Pure reader-table check: a reader more than one ring behind snaps to
    // the oldest frame still in the ring and counts its own overrun, without
    // touching the shared ring state or another reader.
    audio::AudioCaptureRingState ring{};
    audio::CaptureRingInit(&ring, 4);
    audio::AudioCaptureReaderTable table{};
    const u32 slow = audio::CaptureReaderFindOrAcquire(&table, &ring, kPidA);
    EXPECT_TRUE(slow != audio::kInvalidCaptureReader);
    i16 samples[4 * audio::kChannels];
    MakePattern(samples, 4, 0);
    ring.write_abs_frame = 10; // 10 frames captured into a 4-frame ring
    const u32 fresh = audio::CaptureReaderFindOrAcquire(&table, &ring, kPidB);
    i16 out[4 * audio::kChannels] = {};
    EXPECT_EQ(audio::CaptureReaderRead(&table.slots[slow], &ring, samples, out, 4), 4u);
    EXPECT_EQ(table.slots[slow].overrun_count, 1u);
    EXPECT_EQ(table.slots[slow].read_abs_frame, 10ull);
    EXPECT_EQ(table.slots[fresh].read_abs_frame, 10ull);
    EXPECT_EQ(table.slots[fresh].overrun_count, 0u);
    EXPECT_EQ(ring.read_abs_frame, 0ull);
    EXPECT_EQ(audio::CaptureReaderCount(&table), 2u);
}

} // namespace

int main()
{
    TestTwoRecordersEachGetWholeStream();
    TestCursorsAreIndependentUnderPartialReads();
    TestNewRecorderGetsNoBacklog();
    TestTeardownReleasesCursor();
    TestFullTableNeverEvictsLiveRecorder();
    TestRingResetRealignsCursors();
    TestSlowReaderOverrunSnapsForward();
    return duetos_host_test::finish_main("audio_capture_readers_w3sb2");
}
