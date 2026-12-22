// g-win-audio RV1, the kernel half: what a program hears and is told when
// another one plays too. A USB output had one first-in first-out ring for
// everybody: two programs played one after the other at half speed, a write
// that did not fit threw away the oldest sound, and SYS_AUDIO_DEVICE_INFO
// op 10 reported everybody's frames to each of them. Drives the shipping
// audio_backend.cpp and usb_audio.cpp.

#include "host_test_helper.h"

#include "drivers/usb/usb_audio.h"
#include "subsystems/audio/audio_backend.h"

#include <vector>

namespace
{
using namespace duetos;
namespace audio = duetos::subsystems::audio;
namespace usb = duetos::drivers::usb;

constexpr u64 kPidA = 0x101;
constexpr u64 kPidB = 0x202;
constexpr u64 kPidC = 0x303;

// UAC1, stereo 16 bit, 44.1 and 48 kHz.
constexpr u8 kUac1[] = {
    0x09, 0x02, 0x68, 0x00, 0x02, 0x01, 0x00, 0x80, 0x32, 0x09, 0x04, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
    0x09, 0x24, 0x01, 0x00, 0x01, 0x28, 0x00, 0x01, 0x01, 0x0C, 0x24, 0x02, 0x01, 0x01, 0x01, 0x00, 0x02, 0x03,
    0x00, 0x00, 0x00, 0x0A, 0x24, 0x06, 0x02, 0x01, 0x01, 0x03, 0x00, 0x00, 0x00, 0x09, 0x24, 0x03, 0x03, 0x01,
    0x03, 0x00, 0x02, 0x00, 0x09, 0x04, 0x01, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x09, 0x04, 0x01, 0x01, 0x01,
    0x01, 0x02, 0x00, 0x00, 0x07, 0x24, 0x01, 0x01, 0x01, 0x01, 0x00, 0x0E, 0x24, 0x02, 0x01, 0x02, 0x02, 0x10,
    0x02, 0x44, 0xAC, 0x00, 0x80, 0xBB, 0x00, 0x07, 0x05, 0x01, 0x01, 0xC0, 0x00, 0x01,
};

std::vector<i16> Tone(u32 frames, i16 value)
{
    return std::vector<i16>(static_cast<size_t>(frames) * 2u, value);
}

// Take `frames` out of the ring as the isochronous drain does.
std::vector<i16> Drain(u32 frames)
{
    std::vector<i16> out(static_cast<size_t>(frames) * 2u, 0);
    const u32 got = usb::UsbAudioPopPcmS16Stereo(usb::UsbAudioPrimaryDevice(), out.data(), frames);
    out.resize(static_cast<size_t>(got) * 2u);
    return out;
}

bool AllAre(const std::vector<i16>& pcm, size_t from_frame, size_t to_frame, i16 value)
{
    if (pcm.size() < to_frame * 2u)
        return false;
    for (size_t i = from_frame * 2u; i < to_frame * 2u; ++i)
    {
        if (pcm[i] != value)
            return false;
    }
    return true;
}

void SelectUsb()
{
    usb::UsbAudioResetAll();
    audio::AudioHostTestReset(/*activate_hda_ring=*/true);
    EXPECT_TRUE(usb::UsbAudioAttachFromConfig(/*slot_id=*/5u, kUac1, sizeof(kUac1)));
    EXPECT_TRUE(usb::UsbAudioSetIsochDrainOnline(5u, true));
    EXPECT_TRUE(audio::AudioSetOutputBackend(audio::AudioOutputBackend::UsbAudio));
}

void TestTwoProgramsAreMixed()
{
    SelectUsb();
    const auto a = Tone(480, 1000);
    const auto b = Tone(480, 2000);
    EXPECT_EQ(audio::WritePcmForOwner(kPidA, a.data(), 480u), 480u);
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidA), 480u);
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidB), 0u); // A's sound is not B's
    EXPECT_EQ(audio::WritePcmForOwner(kPidB, b.data(), 480u), 480u);
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidA), 480u);
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidB), 480u);
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidC), 0u);

    // A goes on for longer than B: the overlap is the sum, the rest is A's.
    EXPECT_EQ(audio::WritePcmForOwner(kPidA, a.data(), 240u), 240u);
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidA), 720u);
    const auto heard = Drain(480u);
    EXPECT_TRUE(AllAre(heard, 0u, 480u, 3000));
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidA), 240u);
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidB), 0u);
    // B ran dry: its next sound starts now, over what A still has queued.
    EXPECT_EQ(audio::WritePcmForOwner(kPidB, b.data(), 480u), 480u);
    const auto rest = Drain(usb::kUsbAudioRingFrames);
    EXPECT_EQ(rest.size(), size_t{480u * 2u});
    EXPECT_TRUE(AllAre(rest, 0u, 240u, 3000));
    EXPECT_TRUE(AllAre(rest, 240u, 480u, 2000));
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidA), 0u);
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidB), 0u);
}

// Two audio DLLs of one program, on either output.
void TestStreamsOfOneProgram()
{
    const auto a = Tone(480, 1000);
    const auto b = Tone(480, 2000);
    SelectUsb();
    EXPECT_EQ(audio::WritePcmForOwner(kPidA, a.data(), 480u, 1u), 480u);
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidA, 4u), 0u);
    EXPECT_EQ(audio::WritePcmForOwner(kPidA, b.data(), 480u, 4u), 480u);
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidA, 1u), 480u);
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidA, 4u), 480u);
    EXPECT_TRUE(AllAre(Drain(480u), 0u, 480u, 3000));
    EXPECT_EQ(audio::WritePcmForOwner(kPidA, a.data(), 480u, audio::kMaxStreamsPerOwner), 0u);

    // One program in the user's mixer list, with one volume.
    audio::AudioOwnerMixerEntry list[4] = {};
    EXPECT_EQ(audio::AudioListOwnerMixers(list, 4u), 1u);
    EXPECT_TRUE(audio::AudioSetOwnerVolume(kPidA, 50u));
    EXPECT_EQ(audio::WritePcmForOwner(kPidA, a.data(), 480u, 1u), 480u);
    EXPECT_EQ(audio::WritePcmForOwner(kPidA, b.data(), 480u, 4u), 480u);
    EXPECT_TRUE(AllAre(Drain(480u), 0u, 480u, 1500));

    EXPECT_TRUE(audio::AudioSetOutputBackend(audio::AudioOutputBackend::Hda));
    EXPECT_TRUE(audio::AudioSetOwnerVolume(kPidA, 100u));
    EXPECT_EQ(audio::WritePcmForOwner(kPidA, a.data(), 480u, 1u), 480u);
    EXPECT_EQ(audio::WritePcmForOwner(kPidA, b.data(), 480u, 4u), 480u);
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidA, 1u), 480u + audio::kDefaultLeadFrames);
    EXPECT_EQ(audio::AudioHostTestMixerRing()[audio::kDefaultLeadFrames * 2u], 3000);
    EXPECT_EQ(audio::ReleaseProducersForOwner(kPidA), 2u);
}

// A full ring takes no more; nothing that was accepted is thrown away.
void TestShortWrites()
{
    SelectUsb();
    std::vector<i16> ramp(static_cast<size_t>(usb::kUsbAudioRingFrames + 500u) * 2u);
    for (size_t i = 0; i < ramp.size(); ++i)
        ramp[i] = static_cast<i16>(i / 2u);
    const u32 total = usb::kUsbAudioRingFrames + 500u;
    u32 at = audio::WritePcmForOwner(kPidA, ramp.data(), total);
    EXPECT_EQ(at, usb::kUsbAudioRingFrames);
    EXPECT_EQ(audio::WritePcmForOwner(kPidA, ramp.data() + at * 2u, total - at), 0u);
    // The other program still gets its place.
    const auto quiet = Tone(100, 0);
    EXPECT_EQ(audio::WritePcmForOwner(kPidB, quiet.data(), 100u), 100u);
    std::vector<i16> heard = Drain(600u);
    at += audio::WritePcmForOwner(kPidA, ramp.data() + at * 2u, total - at);
    EXPECT_EQ(at, total);
    const auto more = Drain(usb::kUsbAudioRingFrames);
    heard.insert(heard.end(), more.begin(), more.end());
    EXPECT_TRUE(heard == ramp);
}

// Unplugged and plugged in again, or cleared: nobody's old position counts.
void TestReplugAndClear()
{
    SelectUsb();
    const auto a = Tone(480, 1000);
    const auto b = Tone(480, 2000);
    EXPECT_EQ(audio::WritePcmForOwner(kPidA, a.data(), 480u), 480u);
    (void)Drain(480u);
    EXPECT_EQ(audio::WritePcmForOwner(kPidA, a.data(), 480u), 480u);
    EXPECT_TRUE(usb::UsbAudioDetachSlot(5u));
    EXPECT_TRUE(usb::UsbAudioAttachFromConfig(5u, kUac1, sizeof(kUac1)));
    EXPECT_TRUE(usb::UsbAudioSetIsochDrainOnline(5u, true));
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidA), 0u);
    EXPECT_EQ(audio::WritePcmForOwner(kPidA, a.data(), 480u), 480u);
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidA), 480u);

    audio::WriteSilence();
    EXPECT_EQ(audio::QueuedFramesForOwner(kPidA), 0u);
    EXPECT_EQ(audio::WritePcmForOwner(kPidB, b.data(), 480u), 480u);
    EXPECT_TRUE(AllAre(Drain(480u), 0u, 480u, 2000));
    usb::UsbAudioResetAll();
}
} // namespace

int main()
{
    TestTwoProgramsAreMixed();
    TestStreamsOfOneProgram();
    TestShortWrites();
    TestReplugAndClear();
    return ::duetos_host_test::finish_main("gwa_usb_mix");
}
