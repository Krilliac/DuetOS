// Host test: USB Audio is an audible output only once its isochronous drain is
// online, and UsbAudioIsochFillPacket paces through UsbAudioIsochPacer, drains
// PCM frames, zero-fills underruns, clamps tight buffers, and follows rate changes.

#include "drivers/usb/usb_audio.h"
#include "subsystems/audio/audio_backend.h"

#include <cstdio>

using namespace duetos;
using namespace duetos::drivers::usb;
namespace aud = duetos::subsystems::audio;

namespace
{

int g_fail = 0;

void Check(bool ok, const char* what, int line)
{
    if (!ok)
    {
        std::printf("FAIL line %d: %s\n", line, what);
        ++g_fail;
    }
}

#define CHECK(c) Check((c), #c, __LINE__)

// UAC1 speaker: AC header + IT(USB streaming) + OT(speaker); AS alt 1 = PCM,
// 2 ch, 16-bit, 44.1 kHz and 48 kHz, isoch OUT 0x01 adaptive, MPS 192, bInterval 1.
constexpr u8 kUac1Speaker[] = {
    9,    2,    103,  0,    2,    1,    0,    0x80, 50,               // configuration (103 B)
    9,    4,    0,    0,    0,    1,    1,    0,    0,                // AC interface
    9,    0x24, 0x01, 0x00, 0x01, 30,   0,    1,    1,                // AC header, AS iface 1
    12,   0x24, 0x02, 1,    0x01, 0x01, 0,    2,    0x03, 0,    0, 0, // IT USB streaming
    9,    0x24, 0x03, 2,    0x01, 0x03, 0,    1,    0,                // OT speaker
    9,    4,    1,    0,    0,    1,    2,    0,    0,                // AS alt 0 (zero bandwidth)
    9,    4,    1,    1,    1,    1,    2,    0,    0,                // AS alt 1
    7,    0x24, 0x01, 1,    1,    0x01, 0x00,                         // AS general, PCM
    14,   0x24, 0x02, 1,    2,    2,    16,   2,    0x44, 0xAC, 0,    // format type I: 44100 Hz
    0x80, 0xBB, 0,                                                    //                48000 Hz
    9,    5,    0x01, 0x09, 0xC0, 0x00, 1,    0,    0,                // isoch OUT EP 0x01, MPS 192
    7,    0x25, 0x01, 0x00, 0,    0,    0,                            // CS endpoint
};

constexpr u8 kSlot = 5u;

i16 ReadLe16Signed(const u8* p)
{
    return static_cast<i16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

void TestRegisteredIsNotOutput()
{
    UsbAudioResetAll();
    CHECK(UsbAudioAttachFromConfig(kSlot, kUac1Speaker, static_cast<u32>(sizeof(kUac1Speaker))));
    CHECK(UsbAudioDeviceCount() == 1u);
    CHECK(UsbAudioPrimarySlot() == kSlot);
    CHECK(!UsbAudioHasActiveOutput());
    CHECK(aud::AudioResolveEffectiveBackend(aud::AudioOutputBackend::UsbAudio, true, UsbAudioHasActiveOutput()) ==
          aud::AudioOutputBackend::Hda);
    CHECK(aud::AudioResolveEffectiveBackend(aud::AudioOutputBackend::Hda, false, UsbAudioHasActiveOutput()) ==
          aud::AudioOutputBackend::Hda);
}

void TestDrainOnlineAndFillPacket()
{
    UsbAudioIsochEndpointInfo ep{};
    CHECK(UsbAudioPlaybackEndpoint(kSlot, &ep));
    CHECK(ep.ep_addr == 0x01u);
    CHECK(ep.w_max_packet == 192u);
    CHECK(ep.b_interval == 1u);
    CHECK(ep.as_iface == 1u);
    CHECK(ep.alt_setting == 1u);
    CHECK(ep.sample_rate_hz == 48000u);
    CHECK(ep.s16_stereo);

    CHECK(UsbAudioSetIsochDrainOnline(kSlot, true));
    CHECK(UsbAudioHasActiveOutput());
    UsbAudioPrimaryInfo pinfo{};
    CHECK(UsbAudioPrimaryGetInfo(&pinfo));
    CHECK(pinfo.attached && pinfo.isoch_drain_online && pinfo.slot_id == kSlot && pinfo.sample_rate_hz == 48000u &&
          pinfo.channels == 2u && pinfo.bit_resolution == 16u && pinfo.version == UsbAudioVersion::Uac1 &&
          !pinfo.has_uac2_clock);
    CHECK(aud::AudioResolveEffectiveBackend(aud::AudioOutputBackend::UsbAudio, true, UsbAudioHasActiveOutput()) ==
          aud::AudioOutputBackend::UsbAudio);
    CHECK(!UsbAudioSetIsochDrainOnline(static_cast<u8>(kSlot + 1u), true));

    // Push 48 frames (1 ms at 48 kHz) and verify UsbAudioIsochFillPacket drains them.
    i16 pcm[48u * 2u] = {};
    for (u32 i = 0u; i < 48u * 2u; ++i)
        pcm[i] = static_cast<i16>(i + 1u);
    CHECK(UsbAudioPrimaryPushPcmS16Stereo(pcm, 48u) == 48u);

    u8 pkt[256] = {};
    CHECK(UsbAudioIsochFillPacket(kSlot, pkt, static_cast<u32>(sizeof(pkt)), 1000u) == 192u);
    CHECK(ReadLe16Signed(pkt + 0u) == 1);
    CHECK(ReadLe16Signed(pkt + 190u) == 96);

    u64 pkts_filled = 0u;
    u64 underruns = 0u;
    CHECK(UsbAudioIsochStats(kSlot, &pkts_filled, &underruns));
    CHECK(pkts_filled == 1u && underruns == 0u);

    // Empty ring yields 192 bytes of silence and bumps underrun frames by 48.
    pkt[0] = 0x5Au;
    pkt[191] = 0xA5u;
    CHECK(UsbAudioIsochFillPacket(kSlot, pkt, static_cast<u32>(sizeof(pkt)), 1000u) == 192u);
    CHECK(ReadLe16Signed(pkt + 0u) == 0);
    CHECK(ReadLe16Signed(pkt + 190u) == 0);
    CHECK(UsbAudioIsochStats(kSlot, &pkts_filled, &underruns));
    CHECK(pkts_filled == 2u && underruns == 48u);

    // Buffer smaller than one stereo S16 frame returns 0.
    CHECK(UsbAudioIsochFillPacket(kSlot, pkt, 3u, 1000u) == 0u);
}

void TestRateChangeAndTightMpsClamp()
{
    // Switching rate via UsbAudioPrimarySetSampleRate (same path AudioRequestSampleRate
    // drives) updates the device's UsbAudioIsochPacer: 10 ms at 44.1 kHz = 441 frames.
    u32 applied = 0u;
    CHECK(UsbAudioPrimarySetSampleRate(44100u, &applied));
    CHECK(applied == 44100u);

    u8 pkt[256] = {};
    u32 total_frames_10ms = 0u;
    u32 saw_44 = 0u;
    u32 saw_45 = 0u;
    for (u32 ms = 0u; ms < 10u; ++ms)
    {
        const u32 bytes = UsbAudioIsochFillPacket(kSlot, pkt, static_cast<u32>(sizeof(pkt)), 1000u);
        CHECK(bytes == 176u || bytes == 180u);
        const u32 frames = bytes / 4u;
        saw_44 += (frames == 44u) ? 1u : 0u;
        saw_45 += (frames == 45u) ? 1u : 0u;
        total_frames_10ms += frames;
    }
    CHECK(total_frames_10ms == 441u);
    CHECK(saw_44 == 9u && saw_45 == 1u);

    // Tight 176-byte buffer at 44.1 kHz must clamp the 45-frame packet to 176 bytes
    // instead of returning 0 and taking the drain offline.
    for (u32 ms = 0u; ms < 10u; ++ms)
    {
        const u32 bytes = UsbAudioIsochFillPacket(kSlot, pkt, 176u, 1000u);
        CHECK(bytes == 176u);
    }

    // Detach clears output and primary slot.
    CHECK(UsbAudioDetachSlot(kSlot));
    CHECK(!UsbAudioHasActiveOutput());
    CHECK(UsbAudioPrimarySlot() == 0u);
}

} // namespace

int main()
{
    TestRegisteredIsNotOutput();
    TestDrainOnlineAndFillPacket();
    TestRateChangeAndTightMpsClamp();
    if (g_fail == 0)
        std::printf("usb_audio_isoch_gate: PASS\n");
    return g_fail == 0 ? 0 : 1;
}
