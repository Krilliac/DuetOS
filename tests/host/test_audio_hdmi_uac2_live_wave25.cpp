// test_audio_hdmi_uac2_live_wave25.cpp — hosted unit tests for Wave 25 Track 05:
//   1. Live HDA HDMI/DP unsolicited RIRB PD+ELDV -> GET_PIN_SENSE -> ELD v2 read &
//      parse -> capability caching -> ELD-validated HDA HDMI verb emission sequence
//      (SET_CONVERTER_FORMAT, SET_CONVERTER_CHAN_COUNT, SET_DIGI_CONVERT_1/2/3,
//      8x SET_HDMI_CHAN_SLOT, CEA-861 Audio InfoFrame DIP, pin unmute/OUT_EN,
//      stream tag, unsol enable) via injectable verb transport (zero HDA MMIO),
//      while preserving default analog Speaker selection in FindFirstOutputPath().
//   2. Multi-channel 5.1 / 44.1 kHz & 7.1 / 96 kHz -> 48 kHz stereo S16LE fixed-point
//      downmix + Hermite resampling directly into the live audio_backend mixer ring
//      and active UAC 2.0 playback ring via AudioWritePcmConverted().
//   3. UAC 2.0 live Feature Unit volume (Q8.8 dB) / mute / CS_SAM_FREQ_CONTROL
//      synchronization via AudioSetMasterVolume / AudioSetMuted / AudioRequestSampleRate
//      and AudioGetActiveEndpointCapabilities().
//   4. Live UAC 2.0 UsbAudioIsochPacer microframe packet planning, watermark
//      underrun/overrun guards, 16.16 feedback tracking, and hot-unplug fallback.
//
// Covers:
//   - kernel/drivers/audio/hda.{h,cpp}
//   - kernel/drivers/audio/hda_hdmi.{h,cpp}
//   - kernel/drivers/usb/usb_audio.{h,cpp}
//   - kernel/subsystems/audio/audio_backend.{h,cpp}

#include "host_test_helper.h"

#undef ASSERT_TRUE
#define ASSERT_TRUE(cond)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FATAL: ASSERT_TRUE(%s)\n", __FILE__, __LINE__, #cond);                        \
            ++::duetos_host_test::failure_count();                                                                     \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

#include "drivers/audio/hda.h"
#include "drivers/audio/hda_hdmi.h"
#include "drivers/usb/usb_audio.h"
#include "subsystems/audio/audio_backend.h"

#include <atomic>
#include <chrono>
#include <thread>

using namespace duetos;
using namespace duetos_host_test;
namespace hda = duetos::drivers::audio::hda;
namespace usb = duetos::drivers::usb;
namespace audio = duetos::subsystems::audio;

namespace
{

void WriteLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void WriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void WriteLe64(u8* p, u64 v)
{
    WriteLe32(p, static_cast<u32>(v & 0xFFFFFFFFULL));
    WriteLe32(p + 4u, static_cast<u32>(v >> 32u));
}

i32 AbsI32(i32 v)
{
    return (v < 0) ? -v : v;
}

// Synthetic Realtek ALC4080 UAC 2.0 full-duplex Configuration Descriptor (268 bytes):
//   Clock Source #40 (programmable), Clock Source #41 (fixed), Clock Selector #50 -> {40, 41},
//   Feature Unit #2 (Mute+Vol RW on iface 0), Playback alt 2 (16-bit stereo, EP 0x01, MPS 192).
constexpr u8 kAlc4080Uac2Config[] = {
    0x09, 0x02, 0x0C, 0x01, 0x03, 0x01, 0x00, 0x80, 0x32, 0x08, 0x0B, 0x00, 0x03, 0x01, 0x00, 0x20, 0x00, 0x09,
    0x04, 0x00, 0x00, 0x00, 0x01, 0x01, 0x20, 0x00, 0x09, 0x24, 0x01, 0x00, 0x02, 0x01, 0x6E, 0x00, 0x00, 0x08,
    0x24, 0x0A, 40,   0x03, 0x07, 0x00, 0x00, 0x08, 0x24, 0x0A, 41,   0x01, 0x05, 0x00, 0x00, 0x09, 0x24, 0x0B,
    50,   0x02, 40,   41,   0x03, 0x00, 0x11, 0x24, 0x02, 0x01, 0x01, 0x01, 0x00, 50,   0x02, 0x03, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x24, 0x06, 0x02, 0x01, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x24, 0x03, 0x03, 0x02, 0x03, 0x00, 0x02, 50,   0x00, 0x00, 0x00, 0x11,
    0x24, 0x02, 0x04, 0x01, 0x02, 0x00, 41,   0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x24,
    0x03, 0x05, 0x01, 0x01, 0x00, 0x04, 41,   0x00, 0x00, 0x00, 0x09, 0x04, 0x01, 0x00, 0x00, 0x01, 0x02, 0x20,
    0x00, 0x09, 0x04, 0x01, 0x01, 0x01, 0x01, 0x02, 0x20, 0x00, 0x10, 0x24, 0x01, 0x01, 0x00, 0x01, 0x01, 0x00,
    0x00, 0x00, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x06, 0x24, 0x02, 0x01, 0x04, 0x18, 0x07, 0x05, 0x01, 0x05,
    0x80, 0x01, 0x01, 0x09, 0x04, 0x01, 0x02, 0x01, 0x01, 0x02, 0x20, 0x00, 0x10, 0x24, 0x01, 0x01, 0x00, 0x01,
    0x01, 0x00, 0x00, 0x00, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x06, 0x24, 0x02, 0x01, 0x02, 0x10, 0x07, 0x05,
    0x01, 0x05, 0xC0, 0x00, 0x01, 0x09, 0x04, 0x02, 0x00, 0x00, 0x01, 0x02, 0x20, 0x00, 0x09, 0x04, 0x02, 0x01,
    0x01, 0x01, 0x02, 0x20, 0x00, 0x10, 0x24, 0x01, 0x05, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x02, 0x03, 0x00,
    0x00, 0x00, 0x00, 0x06, 0x24, 0x02, 0x01, 0x04, 0x20, 0x07, 0x05, 0x82, 0x05, 0x80, 0x01, 0x01,
};
static_assert(sizeof(kAlc4080Uac2Config) == 268u, "ALC4080 config size mismatch");

struct MockHdaVerbSink
{
    u32 pin_sense;
    u8 eld_buf[64];
    u32 eld_len;
    bool eld_valid_bit;
    u32 verb_count;
    u32 verbs[256];
};

u32 MockVerbTransport(void* ctx, u32 encoded_verb, bool* out_timed_out)
{
    if (out_timed_out != nullptr)
        *out_timed_out = false;
    auto* m = static_cast<MockHdaVerbSink*>(ctx);
    if (m == nullptr)
        return 0u;

    if (m->verb_count < 256u)
        m->verbs[m->verb_count++] = encoded_verb;

    const u32 verb12 = (encoded_verb >> 8u) & 0xFFFu;
    const u8 data8 = static_cast<u8>(encoded_verb & 0xFFu);

    if (verb12 == hda::kHdaVerbGetPinSense)
        return m->pin_sense;
    if (verb12 == hda::kHdaVerbGetHdmiDipSize && data8 == hda::kHdaDipSizeEldBuffer)
        return m->eld_len;
    if (verb12 == hda::kHdaVerbGetHdmiEldData)
    {
        if (!m->eld_valid_bit || static_cast<u32>(data8) >= m->eld_len)
            return 0u;
        return hda::kHdaEldDataValidBit | static_cast<u32>(m->eld_buf[data8]);
    }
    return 0u;
}

u32 BuildLgOledEld(u8 out_eld[48])
{
    std::memset(out_eld, 0, 48u);
    out_eld[0] = static_cast<u8>(hda::kHdaEldVersionV2 << 3u);
    out_eld[2] = 11u; // 44B baseline -> 48B total
    out_eld[4] = static_cast<u8>((3u << 5u) | 10u);
    out_eld[5] = static_cast<u8>((2u << 4u) | (0u << 2u) | 0x03u); // 2 SADs, HDMI, S_AI=1, HDCP=1
    out_eld[6] = 20u;                                              // 40 ms aud_synch_delay
    out_eld[7] =
        static_cast<u8>(hda::kHdaSpkFlFr | hda::kHdaSpkLfe | hda::kHdaSpkFc | hda::kHdaSpkRlRr | hda::kHdaSpkRlcRrc);
    WriteLe64(out_eld + 8u, 0x1122334455667788ULL);
    WriteLe16(out_eld + 16u, 0x1E6Du);
    WriteLe16(out_eld + 18u, 0x5C01u);
    std::memcpy(out_eld + 20u, "LG OLED C4", 10u);
    // SAD 0: LPCM, 8ch, 32k..192k (0x7F), 16/20/24-bit (0x07)
    out_eld[30] = static_cast<u8>((1u << 3u) | 7u);
    out_eld[31] = 0x7Fu;
    out_eld[32] = 0x07u;
    // SAD 1: AC-3, 6ch, 48k, 640 kbps
    out_eld[33] = static_cast<u8>((2u << 3u) | 5u);
    out_eld[34] = hda::kHdaSadRate48k;
    out_eld[35] = 80u;
    return 48u;
}

// ---------------------------------------------------------------------------
// 1. Live HDA HDMI Unsolicited PD+ELDV -> ELD Parse -> Verb Sequence & Fallback
// ---------------------------------------------------------------------------

void TestHdaHdmiUnsolEldAndVerbSequence()
{
    hda::HdaHostTestReset();
    usb::UsbAudioResetAll();
    audio::AudioHostTestReset(/*activate_hda_ring=*/true);

    MockHdaVerbSink mock{};
    mock.eld_len = BuildLgOledEld(mock.eld_buf);
    mock.eld_valid_bit = true;
    mock.pin_sense = 0u;
    hda::HdaSetVerbTransport(&MockVerbTransport, &mock);

    // Seed onboard analog Speaker (codec 0, Realtek ALC1220) + GPU HDMI pin (codec 1).
    constexpr u32 kCfgIntSpeaker = 0x90100010u;
    constexpr u32 kCfgHdmiOut = 0x18560010u;
    hda::HdaHostTestSeedCodecAndJack(/*codec_slot=*/0u, 0x10EC1220u, /*dac=*/0x02u, /*pin=*/0x14u, kCfgIntSpeaker,
                                     false, false);
    hda::HdaHostTestSeedCodecAndJack(/*codec_slot=*/1u, 0x10DE00A4u, /*dac=*/0x03u, /*pin=*/0x05u, kCfgHdmiOut, true,
                                     false);

    const i32 hdmi_idx_i =
        hda::HdaRegisterHdmiPin(/*codec=*/1u, /*pin=*/0x05u, /*dac=*/0x03u, hda::HdaDefaultDevice::DigitalOtherOut,
                                /*unsol_tag=*/0x15u);
    ASSERT_TRUE(hdmi_idx_i >= 0);
    const u32 hdmi_idx = static_cast<u32>(hdmi_idx_i);
    EXPECT_EQ(hda::HdaHdmiPinCount(), 1u);

    // Without PD+ELDV, analog Speaker path stays completely intact and HDMI is unavailable.
    auto analog_r = hda::FindFirstOutputPath();
    ASSERT_TRUE(analog_r.has_value());
    EXPECT_EQ(analog_r.value().codec, 0u);
    EXPECT_EQ(analog_r.value().pin_node, 0x14u);
    EXPECT_EQ(static_cast<u8>(analog_r.value().target), static_cast<u8>(hda::HdaDefaultDevice::Speaker));
    EXPECT_FALSE(hda::HdaHasActiveHdmiOutput());
    EXPECT_FALSE(audio::AudioIsHdaHdmiAvailable());
    EXPECT_FALSE(audio::AudioSetOutputBackend(audio::AudioOutputBackend::HdaHdmi));

    // Non-unsolicited RIRB entry (bit 4 clear) must be ignored.
    EXPECT_FALSE(hda::HdaHandleUnsolicitedResponse((0x15u << 26u) | 0x03u, 0x01u));

    // Unsolicited event 1: PD=1, ELDV=0 (sink plugged, EDID/ELD not ready yet).
    mock.pin_sense = hda::kHdaPinSensePdBit;
    mock.verb_count = 0u;
    EXPECT_TRUE(hda::HdaHandleUnsolicitedResponse((0x15u << 26u) | 0x01u, hda::kHdaRirbExUnsolBit | 1u));
    hda::HdaHdmiEndpointInfo info{};
    ASSERT_TRUE(hda::HdaGetHdmiPinInfo(hdmi_idx, &info));
    EXPECT_TRUE(info.presence_detect);
    EXPECT_FALSE(info.eld_valid);
    EXPECT_FALSE(info.eld_parsed);
    EXPECT_FALSE(hda::HdaHasActiveHdmiOutput());

    // Unsolicited event 2: PD=1, ELDV=1 -> triggers GET_PIN_SENSE + ELD read + HdaParseEld.
    mock.pin_sense = hda::kHdaPinSensePdBit | hda::kHdaPinSenseEldvBit;
    mock.verb_count = 0u;
    EXPECT_TRUE(hda::HdaHandleUnsolicitedResponse((0x15u << 26u) | 0x03u, hda::kHdaRirbExUnsolBit | 1u));
    ASSERT_TRUE(hda::HdaGetHdmiPinInfo(hdmi_idx, &info));
    EXPECT_TRUE(info.presence_detect);
    EXPECT_TRUE(info.eld_valid);
    EXPECT_TRUE(info.eld_parsed);
    EXPECT_STREQ(info.eld.monitor_name, "LG OLED C4");
    EXPECT_EQ(info.max_lpcm_channels, 8u);
    EXPECT_EQ(info.best_lpcm_rate_hz, 48000u);
    EXPECT_TRUE(info.eld.hdcp);
    EXPECT_TRUE(hda::HdaHasActiveHdmiOutput());
    EXPECT_TRUE(audio::AudioIsHdaHdmiAvailable());

    // Confirm default analog output path STILL prefers internal Speaker!
    auto analog_after = hda::FindFirstOutputPath();
    ASSERT_TRUE(analog_after.has_value());
    EXPECT_EQ(analog_after.value().codec, 0u);
    EXPECT_EQ(analog_after.value().pin_node, 0x14u);

    // Unsupported LPCM configs fail closed before emitting any verbs.
    mock.verb_count = 0u;
    auto bad_bits = hda::HdaConfigureHdmiOutput(hdmi_idx, 48000u, 2u, 32u, 1u);
    EXPECT_FALSE(bad_bits.has_value());
    EXPECT_EQ(bad_bits.error(), ::duetos::core::ErrorCode::Unsupported);
    EXPECT_EQ(mock.verb_count, 0u);

    auto bad_rate = hda::HdaConfigureHdmiOutput(hdmi_idx, 22050u, 2u, 16u, 1u);
    EXPECT_FALSE(bad_rate.has_value());
    EXPECT_EQ(bad_rate.error(), ::duetos::core::ErrorCode::Unsupported);
    EXPECT_EQ(mock.verb_count, 0u);

    // Configure 5.1 / 96 kHz / 24-bit on stream tag 2 -> verify full verb sequence!
    mock.verb_count = 0u;
    auto cfg_r = hda::HdaConfigureHdmiOutput(hdmi_idx, 96000u, 6u, 24u, /*stream_tag=*/2u);
    ASSERT_TRUE(cfg_r.has_value());

    bool saw_fmt_96k_24b_6ch = false;
    bool saw_chan_count_6 = false;
    bool saw_dig1 = false;
    bool saw_dig2 = false;
    bool saw_dig3 = false;
    bool saw_pin_out = false;
    bool saw_stream_tag2 = false;
    bool saw_unsol_en = false;
    u8 captured_slots[8] = {};
    u32 slot_count = 0u;
    u8 captured_dip[hda::kHdaAudioInfoFrameBytes] = {};
    u32 dip_count = 0u;
    bool saw_dip_disable = false;
    bool saw_dip_index0 = false;
    bool saw_dip_best_effort = false;

    for (u32 i = 0u; i < mock.verb_count; ++i)
    {
        const u32 v = mock.verbs[i];
        const u8 codec = static_cast<u8>((v >> 28u) & 0x0Fu);
        const u8 node = static_cast<u8>((v >> 20u) & 0xFFu);
        const u32 v4 = (v >> 16u) & 0x0Fu;
        const u32 v12 = (v >> 8u) & 0xFFFu;
        const u8 d8 = static_cast<u8>(v & 0xFFu);
        const u16 d16 = static_cast<u16>(v & 0xFFFFu);

        EXPECT_EQ(codec, 1u);
        if (v4 == 0x2u && node == 0x03u && d16 == 0x0835u) // 96 kHz (mult=1), 24-bit (3), 6ch (5)
            saw_fmt_96k_24b_6ch = true;
        if (v12 == hda::kHdaVerbSetConverterChanCount && node == 0x03u && d8 == 5u)
            saw_chan_count_6 = true;
        if (v12 == hda::kHdaVerbSetDigiConvert1 && node == 0x03u && d8 == hda::kHdaDig1Digen)
            saw_dig1 = true;
        if (v12 == hda::kHdaVerbSetDigiConvert2 && node == 0x03u && d8 == hda::kHdaDig2Kae)
            saw_dig2 = true;
        if (v12 == hda::kHdaVerbSetDigiConvert3 && node == 0x03u && d8 == hda::kHdaDig3Kae)
            saw_dig3 = true;
        if (v12 == hda::kHdaVerbSetHdmiChanSlot && node == 0x05u && slot_count < 8u)
            captured_slots[slot_count++] = d8;
        if (v12 == hda::kHdaVerbSetHdmiDipXmit && node == 0x05u && d8 == hda::kHdaDipXmitDisable)
            saw_dip_disable = true;
        if (v12 == hda::kHdaVerbSetHdmiDipIndex && node == 0x05u && d8 == 0x00u)
            saw_dip_index0 = true;
        if (v12 == hda::kHdaVerbSetHdmiDipData && node == 0x05u && dip_count < hda::kHdaAudioInfoFrameBytes)
            captured_dip[dip_count++] = d8;
        if (v12 == hda::kHdaVerbSetHdmiDipXmit && node == 0x05u && d8 == hda::kHdaDipXmitBestEffort)
            saw_dip_best_effort = true;
        if (v12 == hda::kHdaVerbSetPinWidgetControl && node == 0x05u && d8 == hda::kHdaPinCtlOutEnable)
            saw_pin_out = true;
        if (v12 == hda::kHdaVerbSetConverterStream && node == 0x03u && d8 == 0x20u)
            saw_stream_tag2 = true;
        if (v12 == hda::kHdaVerbSetUnsolEnable && node == 0x05u && d8 == 0x95u)
            saw_unsol_en = true;
    }

    EXPECT_TRUE(saw_fmt_96k_24b_6ch);
    EXPECT_TRUE(saw_chan_count_6);
    EXPECT_TRUE(saw_dig1);
    EXPECT_TRUE(saw_dig2);
    EXPECT_TRUE(saw_dig3);
    EXPECT_EQ(slot_count, 8u);
    EXPECT_EQ(captured_slots[0], 0x00u); // FL -> slot 0
    EXPECT_EQ(captured_slots[1], 0x11u); // FR -> slot 1
    EXPECT_EQ(captured_slots[2], 0x32u); // LFE -> slot 2
    EXPECT_EQ(captured_slots[3], 0x23u); // FC -> slot 3
    EXPECT_EQ(captured_slots[4], 0x44u); // RL -> slot 4
    EXPECT_EQ(captured_slots[5], 0x55u); // RR -> slot 5
    EXPECT_EQ(captured_slots[6], 0xF6u);
    EXPECT_EQ(captured_slots[7], 0xF7u);
    EXPECT_TRUE(saw_dip_disable);
    EXPECT_TRUE(saw_dip_index0);
    EXPECT_EQ(dip_count, hda::kHdaAudioInfoFrameBytes);
    EXPECT_TRUE(hda::HdaVerifyAudioInfoFrameChecksum(captured_dip, dip_count));
    EXPECT_EQ(captured_dip[4], 5u);                        // CC = 6 - 1
    EXPECT_EQ(captured_dip[7], hda::kHdaCeaCaSurround5_1); // CA = 0x0B
    EXPECT_TRUE(saw_dip_best_effort);
    EXPECT_TRUE(saw_pin_out);
    EXPECT_TRUE(saw_stream_tag2);
    EXPECT_TRUE(saw_unsol_en);

    // Select HdaHdmi backend & verify endpoint capabilities + sample-rate propagation.
    EXPECT_TRUE(audio::AudioSetOutputBackend(audio::AudioOutputBackend::HdaHdmi));
    EXPECT_EQ(static_cast<u8>(audio::AudioGetOutputBackend()), static_cast<u8>(audio::AudioOutputBackend::HdaHdmi));

    audio::AudioEndpointCaps caps{};
    ASSERT_TRUE(audio::AudioGetActiveEndpointCapabilities(&caps));
    EXPECT_TRUE(caps.valid);
    EXPECT_EQ(static_cast<u8>(caps.backend), static_cast<u8>(audio::AudioOutputBackend::HdaHdmi));
    EXPECT_EQ(caps.active_sample_rate_hz, 96000u);
    EXPECT_EQ(caps.max_channels, 8u);
    EXPECT_EQ(caps.active_channels, 6u);
    EXPECT_EQ(caps.bits_per_sample, 24u);
    EXPECT_TRUE(caps.hdmi_eld_valid);
    EXPECT_TRUE(caps.hdmi_hdcp);
    EXPECT_STREQ(caps.name, "LG OLED C4");

    // Request ELD-supported 192 kHz, then unsupported 22.05 kHz (falls back to 48 kHz).
    EXPECT_EQ(audio::AudioRequestSampleRate(192000u), 192000u);
    EXPECT_EQ(audio::AudioGetActiveSampleRate(), 192000u);
    EXPECT_EQ(audio::AudioRequestSampleRate(22050u), 48000u);
    EXPECT_EQ(audio::AudioGetActiveSampleRate(), 48000u);

    // Unsolicited hot-unplug (PD=0, ELDV=0) clears ELD and falls back to Hda analog!
    mock.pin_sense = 0u;
    EXPECT_TRUE(hda::HdaHandleUnsolicitedResponse((0x15u << 26u) | 0x00u, hda::kHdaRirbExUnsolBit | 1u));
    ASSERT_TRUE(hda::HdaGetHdmiPinInfo(hdmi_idx, &info));
    EXPECT_FALSE(info.presence_detect);
    EXPECT_FALSE(info.eld_valid);
    EXPECT_FALSE(info.eld_parsed);
    EXPECT_FALSE(hda::HdaHasActiveHdmiOutput());
    EXPECT_EQ(static_cast<u8>(audio::AudioGetOutputBackend()), static_cast<u8>(audio::AudioOutputBackend::Hda));

    hda::HdaSetVerbTransport(nullptr, nullptr);
}

// ---------------------------------------------------------------------------
// 2. 5.1/44.1 kHz & 7.1/96 kHz -> 48 kHz Stereo Mixer Ring Conversion
// ---------------------------------------------------------------------------

void TestPcmConvertedMixerIngress51To48kStereo()
{
    hda::HdaHostTestReset();
    usb::UsbAudioResetAll();
    audio::AudioHostTestReset(/*activate_hda_ring=*/true);

    const i16* ring = audio::AudioHostTestMixerRing();
    ASSERT_TRUE(ring != nullptr);

    // 441 frames of 5.1 @ 44.1 kHz -> EXACTLY 480 stereo frames @ 48 kHz!
    //   FL=4000, FR=-4000, FC=10000, LFE=8000 (excluded), RL=2000, RR=-2000
    //   L = 4000 + round(10000 * 0.7071) + round(2000 * 0.7071) = 12485
    //   R = -4000 + round(10000 * 0.7071) - round(2000 * 0.7071) = 1657
    static i16 src_51_441[441u * 6u] = {};
    for (u32 f = 0u; f < 441u; ++f)
    {
        src_51_441[f * 6u + 0u] = 4000;
        src_51_441[f * 6u + 1u] = -4000;
        src_51_441[f * 6u + 2u] = 10000;
        src_51_441[f * 6u + 3u] = 8000;
        src_51_441[f * 6u + 4u] = 2000;
        src_51_441[f * 6u + 5u] = -2000;
    }

    const u32 offset = 16u;
    const u32 written = audio::AudioWritePcmConverted(src_51_441, 441u, 44100u, 6u, offset);
    EXPECT_EQ(written, 480u);

    // Guard frames outside [offset, offset + 480) stay silent.
    EXPECT_EQ(ring[0], 0);
    EXPECT_EQ(ring[(offset - 1u) * 2u], 0);
    EXPECT_EQ(ring[(offset + 480u) * 2u], 0);

    // Verify converted stereo samples across the entire 480-frame span.
    for (u32 f = 0u; f < 480u; ++f)
    {
        const i16 l = ring[(offset + f) * 2u + 0u];
        const i16 r = ring[(offset + f) * 2u + 1u];
        EXPECT_TRUE(AbsI32(static_cast<i32>(l) - 12485) <= 2);
        EXPECT_TRUE(AbsI32(static_cast<i32>(r) - 1657) <= 2);
    }

    // Master volume at 50% + additive saturating mix on top of existing ring samples.
    audio::AudioSetMasterVolume(50u);
    const i16 loud_51[6] = {32767, 32767, 32767, 0, 32767, 32767}; // downmix clamps to +32767 -> 50% = +16383
    EXPECT_EQ(audio::AudioWritePcmConverted(loud_51, 1u, 48000u, 6u, offset), 1u);
    EXPECT_TRUE(AbsI32(static_cast<i32>(ring[offset * 2u + 0u]) - (12485 + 16383)) <= 2);

    // Full-scale overload saturates cleanly to +32767 / -32768 without wraparound.
    audio::AudioSetMasterVolume(100u);
    audio::WriteSilence();
    const i16 max_pos_51[6] = {32767, 32767, 32767, 32767, 32767, 32767};
    const i16 max_neg_51[6] = {-32768, -32768, -32768, -32768, -32768, -32768};
    EXPECT_EQ(audio::AudioWritePcmConverted(max_pos_51, 1u, 48000u, 6u, 0u), 1u);
    EXPECT_EQ(audio::AudioWritePcmConverted(max_neg_51, 1u, 48000u, 6u, 1u), 1u);
    EXPECT_EQ(ring[0], 32767);
    EXPECT_EQ(ring[1], 32767);
    EXPECT_EQ(ring[2], -32768);
    EXPECT_EQ(ring[3], -32768);

    // 7.1 @ 96 kHz -> 48 kHz stereo (480 input frames -> 240 output frames).
    audio::WriteSilence();
    static i16 src_71_96k[480u * 8u] = {};
    for (u32 f = 0u; f < 480u; ++f)
    {
        src_71_96k[f * 8u + 0u] = 6000;  // FL
        src_71_96k[f * 8u + 1u] = -6000; // FR
        src_71_96k[f * 8u + 6u] = 4000;  // SL (+2828)
        src_71_96k[f * 8u + 7u] = -4000; // SR (-2828)
    }
    EXPECT_EQ(audio::AudioWritePcmConverted(src_71_96k, 480u, 96000u, 8u, 0u), 240u);
    EXPECT_TRUE(AbsI32(static_cast<i32>(ring[100u * 2u + 0u]) - 8828) <= 2);
    EXPECT_TRUE(AbsI32(static_cast<i32>(ring[100u * 2u + 1u]) - (-8828)) <= 2);

    // Invalid parameters rejected cleanly.
    EXPECT_EQ(audio::AudioWritePcmConverted(nullptr, 10u, 48000u, 2u, 0u), 0u);
    EXPECT_EQ(audio::AudioWritePcmConverted(max_pos_51, 0u, 48000u, 6u, 0u), 0u);
    EXPECT_EQ(audio::AudioWritePcmConverted(max_pos_51, 1u, 0u, 6u, 0u), 0u);
    EXPECT_EQ(audio::AudioWritePcmConverted(max_pos_51, 1u, 48000u, 0u, 0u), 0u);
    EXPECT_EQ(audio::AudioWritePcmConverted(max_pos_51, 1u, 48000u, 9u, 0u), 0u);
}

// ---------------------------------------------------------------------------
// 3. UAC 2.0 Live Volume/Mute/Sample-Rate Synchronization & Capabilities
// ---------------------------------------------------------------------------

void TestUac2LiveControlSyncAndRatePropagation()
{
    hda::HdaHostTestReset();
    usb::UsbAudioResetAll();
    audio::AudioHostTestReset(/*activate_hda_ring=*/true);

    ASSERT_TRUE(usb::UsbAudioAttachFromConfig(/*slot_id=*/3u, kAlc4080Uac2Config, sizeof(kAlc4080Uac2Config)));
    EXPECT_FALSE(audio::AudioIsUsbAudioAvailable());
    ASSERT_TRUE(usb::UsbAudioSetIsochDrainOnline(/*slot_id=*/3u, true));
    EXPECT_TRUE(audio::AudioIsUsbAudioAvailable());

    // Apply UAC 2.0 CS_SAM_FREQ_CONTROL RANGE block: 44.1k, 48k, 96k..192k step 48k, 384k.
    u8 clk_range[2u + 4u * 12u] = {};
    WriteLe16(clk_range + 0u, 4u);
    WriteLe32(clk_range + 2u, 44100u);
    WriteLe32(clk_range + 6u, 44100u);
    WriteLe32(clk_range + 10u, 0u);
    WriteLe32(clk_range + 14u, 48000u);
    WriteLe32(clk_range + 18u, 48000u);
    WriteLe32(clk_range + 22u, 0u);
    WriteLe32(clk_range + 26u, 96000u);
    WriteLe32(clk_range + 30u, 192000u);
    WriteLe32(clk_range + 34u, 48000u);
    WriteLe32(clk_range + 38u, 384000u);
    WriteLe32(clk_range + 42u, 384000u);
    WriteLe32(clk_range + 46u, 0u);
    ASSERT_TRUE(usb::UsbAudioPrimaryApplyClockFreqRange(clk_range, static_cast<u32>(sizeof(clk_range))));

    // Apply UAC 2.0 FU_VOLUME_CONTROL RANGE block: -64.0 dB..0.0 dB, 0.5 dB step.
    u8 vol_range[8] = {};
    WriteLe16(vol_range + 0u, 1u);
    WriteLe16(vol_range + 2u, static_cast<u16>(static_cast<i16>(-16384)));
    WriteLe16(vol_range + 4u, 0u);
    WriteLe16(vol_range + 6u, 128u);
    ASSERT_TRUE(usb::UsbAudioPrimaryApplyVolumeRange(vol_range, static_cast<u32>(sizeof(vol_range))));

    ASSERT_TRUE(audio::AudioSetOutputBackend(audio::AudioOutputBackend::UsbAudio));
    EXPECT_EQ(static_cast<u8>(audio::AudioGetOutputBackend()), static_cast<u8>(audio::AudioOutputBackend::UsbAudio));

    audio::AudioEndpointCaps caps{};
    ASSERT_TRUE(audio::AudioGetActiveEndpointCapabilities(&caps));
    EXPECT_TRUE(caps.valid);
    EXPECT_EQ(static_cast<u8>(caps.backend), static_cast<u8>(audio::AudioOutputBackend::UsbAudio));
    EXPECT_EQ(caps.active_sample_rate_hz, 48000u);
    EXPECT_EQ(caps.max_channels, 2u);
    EXPECT_EQ(caps.bits_per_sample, 16u);
    EXPECT_TRUE(caps.supports_volume_control);
    EXPECT_TRUE(caps.supports_mute_control);
    EXPECT_TRUE(caps.supports_uac2_clock);
    EXPECT_STREQ(caps.name, "USB Audio 2.0");

    // Master volume -> stages UAC 2.0 FU_VOLUME_CONTROL SET CUR in Q8.8 dB!
    audio::AudioSetMasterVolume(50u);
    EXPECT_EQ(audio::AudioGetMasterVolume(), 50u);

    usb::UsbAudioControlRequest vol_req{};
    usb::UsbAudioControlRequest mute_req{};
    usb::UsbAudioControlRequest rate_req{};
    ASSERT_TRUE(usb::UsbAudioPrimaryGetLastControlRequests(&vol_req, &mute_req, &rate_req));
    EXPECT_TRUE(vol_req.valid);
    EXPECT_EQ(vol_req.setup.bm_request_type, usb::kUac2ReqTypeOut);
    EXPECT_EQ(vol_req.setup.b_request, usb::kUac2ReqCur);
    EXPECT_EQ(vol_req.setup.w_value, 0x0200u); // FU_VOLUME_CONTROL, master ch 0
    EXPECT_EQ(vol_req.setup.w_index, 0x0200u); // entity 2, iface 0
    EXPECT_EQ(vol_req.setup.w_length, 2u);
    EXPECT_EQ(vol_req.payload_len, 2u);
    const i16 wire_vol =
        static_cast<i16>(static_cast<u16>(vol_req.payload[0]) | (static_cast<u16>(vol_req.payload[1]) << 8u));
    EXPECT_EQ(wire_vol, -8192); // -32.0 dB Q8.8
    const usb::UsbAudioDevice* dev = usb::UsbAudioPrimaryDevice();
    ASSERT_TRUE(dev != nullptr);
    EXPECT_EQ(dev->volume_q8_8, -8192);

    // Mute -> stages UAC 2.0 FU_MUTE_CONTROL SET CUR while preserving volume!
    audio::AudioSetMuted(true);
    ASSERT_TRUE(usb::UsbAudioPrimaryGetLastControlRequests(&vol_req, &mute_req, &rate_req));
    EXPECT_TRUE(mute_req.valid);
    EXPECT_EQ(mute_req.setup.bm_request_type, usb::kUac2ReqTypeOut);
    EXPECT_EQ(mute_req.setup.b_request, usb::kUac2ReqCur);
    EXPECT_EQ(mute_req.setup.w_value, 0x0100u); // FU_MUTE_CONTROL, master ch 0
    EXPECT_EQ(mute_req.setup.w_index, 0x0200u);
    EXPECT_EQ(mute_req.setup.w_length, 1u);
    EXPECT_EQ(mute_req.payload[0], 1u);
    EXPECT_EQ(audio::AudioGetMasterVolume(), 50u);

    audio::AudioSetMuted(false);
    ASSERT_TRUE(usb::UsbAudioPrimaryGetLastControlRequests(&vol_req, &mute_req, &rate_req));
    EXPECT_EQ(mute_req.payload[0], 0u);

    // Sample-rate request clamps to closest parsed UAC 2.0 range (130k -> 144k),
    // stages CS_SAM_FREQ_CONTROL SET CUR on clock source 40, and updates IsochPacer!
    EXPECT_EQ(audio::AudioRequestSampleRate(130000u), 144000u);
    EXPECT_EQ(audio::AudioGetActiveSampleRate(), 144000u);
    ASSERT_TRUE(usb::UsbAudioPrimaryGetLastControlRequests(&vol_req, &mute_req, &rate_req));
    EXPECT_TRUE(rate_req.valid);
    EXPECT_EQ(rate_req.setup.bm_request_type, usb::kUac2ReqTypeOut);
    EXPECT_EQ(rate_req.setup.b_request, usb::kUac2ReqCur);
    EXPECT_EQ(rate_req.setup.w_value, 0x0100u);
    EXPECT_EQ(rate_req.setup.w_index, static_cast<u16>(40u << 8u));
    EXPECT_EQ(rate_req.setup.w_length, 4u);
    u32 decoded_rate = 0u;
    ASSERT_TRUE(usb::UsbAudioDecodeClockFreqCur(rate_req.payload, rate_req.payload_len, &decoded_rate));
    EXPECT_EQ(decoded_rate, 144000u);
    EXPECT_EQ(dev->sample_rate_hz, 144000u);
    EXPECT_EQ(dev->isoch_pacer.sample_rate_hz, 144000u);

    // AudioWritePcmConverted into active UAC 2.0 playback ring at 48 kHz.
    EXPECT_EQ(audio::AudioRequestSampleRate(48000u), 48000u);
    audio::AudioSetMasterVolume(100u);
    usb::UsbAudioPrimaryClearRing();

    static i16 uac_51_441[441u * 6u] = {};
    for (u32 f = 0u; f < 441u; ++f)
    {
        uac_51_441[f * 6u + 0u] = 5000;
        uac_51_441[f * 6u + 1u] = -5000;
    }
    EXPECT_EQ(audio::AudioWritePcmConverted(uac_51_441, 441u, 44100u, 6u, 0u), 480u);
    usb::UsbAudioDevice* mut_dev = usb::UsbAudioPrimaryDevice();
    ASSERT_TRUE(mut_dev != nullptr);
    EXPECT_EQ(usb::UsbAudioAvailableFrames(mut_dev), 480u);
    i16 popped[4 * 2] = {};
    EXPECT_EQ(usb::UsbAudioPopPcmS16Stereo(mut_dev, popped, 4u), 4u);
    EXPECT_TRUE(AbsI32(static_cast<i32>(popped[0]) - 5000) <= 2);
    EXPECT_TRUE(AbsI32(static_cast<i32>(popped[1]) - (-5000)) <= 2);
}

// ---------------------------------------------------------------------------
// 4. Live UAC 2.0 IsochPacer Packet Planning, Watermarks, Feedback & Fallback
// ---------------------------------------------------------------------------

void TestUac2LiveIsochPacerAndHotUnplugFallback()
{
    hda::HdaHostTestReset();
    usb::UsbAudioResetAll();
    audio::AudioHostTestReset(/*activate_hda_ring=*/true);

    ASSERT_TRUE(usb::UsbAudioAttachFromConfig(/*slot_id=*/4u, kAlc4080Uac2Config, sizeof(kAlc4080Uac2Config)));
    EXPECT_FALSE(audio::AudioIsUsbAudioAvailable());
    EXPECT_FALSE(audio::AudioSetOutputBackend(audio::AudioOutputBackend::UsbAudio));
    ASSERT_TRUE(usb::UsbAudioSetIsochDrainOnline(/*slot_id=*/4u, true));
    ASSERT_TRUE(audio::AudioSetOutputBackend(audio::AudioOutputBackend::UsbAudio));

    // Switch live device to 44.1 kHz -> pacer re-initializes to 44.1 kHz High-Speed (8000 uframes/s).
    EXPECT_EQ(audio::AudioRequestSampleRate(44100u), 44100u);
    usb::UsbAudioDevice* dev = usb::UsbAudioPrimaryDevice();
    ASSERT_TRUE(dev != nullptr);
    EXPECT_TRUE(dev->isoch_pacer.initialized);
    EXPECT_EQ(static_cast<u8>(dev->isoch_pacer.speed), static_cast<u8>(usb::UsbAudioIsochSpeed::HighSpeed8000Hz));
    EXPECT_EQ(dev->isoch_pacer.sample_rate_hz, 44100u);

    // Keep ring at mid-band (half full) so watermark guards stay inactive,
    // and verify 80 microframes (10 ms) plan EXACTLY 441 frames!
    usb::UsbAudioPrimaryClearRing();
    constexpr u32 kHalf = usb::kUsbAudioRingFrames / 2u;
    static i16 mid_fill[kHalf * 2u] = {};
    EXPECT_EQ(usb::UsbAudioPushPcmS16Stereo(dev, mid_fill, kHalf), kHalf);

    u32 planned_10ms = 0u;
    for (u32 u = 0u; u < 80u; ++u)
    {
        usb::UsbAudioIsochPacketPlan plan{};
        ASSERT_TRUE(usb::UsbAudioPrimaryPlanIsochPacket(&plan));
        EXPECT_TRUE(plan.frame_count == 5u || plan.frame_count == 6u);
        EXPECT_EQ(plan.byte_count, plan.frame_count * 4u);
        EXPECT_FALSE(plan.underrun_guard_active);
        EXPECT_FALSE(plan.overrun_guard_active);
        planned_10ms += plan.frame_count;
    }
    EXPECT_EQ(planned_10ms, 441u);

    // Switch to 48 kHz (exact 6 frames/uframe) and exercise watermark guards + 16.16 feedback.
    EXPECT_EQ(audio::AudioRequestSampleRate(48000u), 48000u);

    // High watermark (>= 75% full) -> overrun guard nudges +1 frame to 7.
    usb::UsbAudioPrimaryClearRing();
    constexpr u32 kHigh = usb::kUsbAudioRingFrames / 8u * 7u;
    static i16 high_fill[kHigh * 2u] = {};
    EXPECT_EQ(usb::UsbAudioPushPcmS16Stereo(dev, high_fill, kHigh), kHigh);
    usb::UsbAudioIsochPacketPlan plan{};
    ASSERT_TRUE(usb::UsbAudioPrimaryPlanIsochPacket(&plan));
    EXPECT_EQ(plan.frame_count, 7u);
    EXPECT_TRUE(plan.overrun_guard_active);

    // Low watermark (<= 25% full) -> underrun guard trims -1 frame to 5.
    usb::UsbAudioPrimaryClearRing();
    EXPECT_EQ(usb::UsbAudioPushPcmS16Stereo(dev, mid_fill, 100u), 100u);
    ASSERT_TRUE(usb::UsbAudioPrimaryPlanIsochPacket(&plan));
    EXPECT_EQ(plan.frame_count, 5u);
    EXPECT_TRUE(plan.underrun_guard_active);

    // Near-empty ring (2 frames) -> clamps strictly to 2 frames (zero underrun).
    usb::UsbAudioPrimaryClearRing();
    EXPECT_EQ(usb::UsbAudioPushPcmS16Stereo(dev, mid_fill, 2u), 2u);
    ASSERT_TRUE(usb::UsbAudioPrimaryPlanIsochPacket(&plan));
    EXPECT_EQ(plan.frame_count, 2u);
    EXPECT_TRUE(plan.underrun_guard_active);

    // Apply valid 16.16 HS feedback (-1000 ppm around 6.0 frames/uframe -> 392823) and reject wild feedback.
    u8 fb_good[4] = {};
    WriteLe32(fb_good, 392823u);
    EXPECT_TRUE(usb::UsbAudioPrimaryApplyIsochFeedback(fb_good, 4u));
    EXPECT_TRUE(dev->isoch_pacer.last_drift_ppm <= -900 && dev->isoch_pacer.last_drift_ppm >= -1100);
    u8 fb_bad[4] = {0xFFu, 0xFFu, 0xFFu, 0x0Fu};
    EXPECT_FALSE(usb::UsbAudioPrimaryApplyIsochFeedback(fb_bad, 4u));

    // Hot-unplug USB Audio device -> automatically falls back to Hda analog!
    EXPECT_TRUE(usb::UsbAudioDetachSlot(4u));
    EXPECT_FALSE(audio::AudioIsUsbAudioAvailable());
    EXPECT_EQ(static_cast<u8>(audio::AudioGetOutputBackend()), static_cast<u8>(audio::AudioOutputBackend::Hda));

    audio::AudioEndpointCaps caps{};
    ASSERT_TRUE(audio::AudioGetActiveEndpointCapabilities(&caps));
    EXPECT_EQ(static_cast<u8>(caps.backend), static_cast<u8>(audio::AudioOutputBackend::Hda));
    EXPECT_STREQ(caps.name, "HDA Analog");
}

// ---------------------------------------------------------------------------
// Review W3: verb transport is serialised; codec route is arbitrated.
// ---------------------------------------------------------------------------

struct ConcurrencyProbe
{
    std::atomic<int> inside{0};
    std::atomic<int> max_inside{0};
    std::atomic<u32> calls{0};
};

u32 ProbeVerbTransport(void* ctx, u32 encoded_verb, bool* out_timed_out)
{
    auto* p = static_cast<ConcurrencyProbe*>(ctx);
    if (out_timed_out != nullptr)
        *out_timed_out = false;
    const int now = p->inside.fetch_add(1) + 1;
    int prev = p->max_inside.load();
    while (now > prev && !p->max_inside.compare_exchange_weak(prev, now))
    {
    }
    // Hold the "CORB slot" long enough that an unserialised second issuer
    // would certainly overlap.
    std::this_thread::sleep_for(std::chrono::microseconds(50));
    p->calls.fetch_add(1);
    p->inside.fetch_sub(1);
    return encoded_verb ^ 0xA5A5A5A5u;
}

void TestHdaVerbTransportSerialised()
{
    hda::HdaHostTestReset();
    ConcurrencyProbe probe{};
    hda::HdaSetVerbTransport(&ProbeVerbTransport, &probe);
    const drivers::audio::AudioControllerInfo ctrl{};
    constexpr int kThreads = 4;
    constexpr int kVerbsPerThread = 100;
    std::atomic<int> wrong{0};
    std::thread workers[kThreads];
    for (int t = 0; t < kThreads; ++t)
    {
        workers[t] = std::thread(
            [&, t]()
            {
                for (int i = 0; i < kVerbsPerThread; ++i)
                {
                    const u8 node = static_cast<u8>(1 + ((t * kVerbsPerThread + i) % 200));
                    const u32 verb = (static_cast<u32>(node) << 20) | (0xF00u << 8) | 0x04u;
                    if (hda::IssueVerbAndPoll(ctrl, 0u, node, 0xF00u, 0x04u) != (verb ^ 0xA5A5A5A5u))
                        wrong.fetch_add(1);
                }
            });
    }
    for (auto& w : workers)
        w.join();
    hda::HdaSetVerbTransport(nullptr, nullptr);
    EXPECT_EQ(probe.calls.load(), static_cast<u32>(kThreads * kVerbsPerThread));
    EXPECT_EQ(probe.max_inside.load(), 1);
    EXPECT_EQ(wrong.load(), 0);
}

// Lane B leftover (cycle 2): a verb's timeout is reported per call, never
// through a shared "last verb timed out" flag that another task's verb can
// overwrite between DispatchVerb releasing the verb lock and the caller
// reading it. Codec 1 always times out, codec 2 always answers; a thread
// reading codec 1's ELD must see Timeout every time while another thread
// keeps codec 2 busy. (The TSan tree also flags the old shared flag as a
// data race.)
u32 SplitVerbTransport(void*, u32 encoded_verb, bool* out_timed_out)
{
    const u32 codec = (encoded_verb >> 28) & 0xFu;
    *out_timed_out = codec == 1u;
    return (codec == 1u) ? 0u : 0x80000000u;
}

void TestHdaVerbTimeoutIsPerCall()
{
    hda::HdaHostTestReset();
    hda::HdaSetVerbTransport(&SplitVerbTransport, nullptr);
    const drivers::audio::AudioControllerInfo ctrl{};
    constexpr int kIters = 20000;
    std::atomic<bool> stop{false};
    std::atomic<int> wrong{0};
    std::thread busy(
        [&]()
        {
            while (!stop.load(std::memory_order_relaxed))
                (void)hda::IssueVerbAndPoll(ctrl, 2u, 3u, 0xF00u, 0x04u);
        });
    for (int i = 0; i < kIters; ++i)
    {
        u8 eld[256];
        u32 len = 0;
        const auto r = hda::CodecReadEld(ctrl, 1u, 3u, eld, static_cast<u32>(sizeof(eld)), &len);
        if (r.has_value() || r.error() != ::duetos::core::ErrorCode::Timeout)
            wrong.fetch_add(1);
    }
    stop.store(true);
    busy.join();
    hda::HdaSetVerbTransport(nullptr, nullptr);
    EXPECT_EQ(wrong.load(), 0);
}

void TestHdaRouteArbitration()
{
    hda::HdaHostTestReset();
    using hda::HdaRouteOwner;
    using hda::StreamDirection;
    EXPECT_EQ(static_cast<u8>(hda::HdaRouteOwnerOf(StreamDirection::Output)), static_cast<u8>(HdaRouteOwner::None));
    // The PCM layer (boot tone / sink) takes the output route first...
    EXPECT_TRUE(hda::HdaClaimRoute(StreamDirection::Output, HdaRouteOwner::PcmLayer));
    EXPECT_TRUE(hda::HdaClaimRoute(StreamDirection::Output, HdaRouteOwner::PcmLayer)); // idempotent
    // ...so the backend cannot re-point the DAC at its own SD.
    EXPECT_FALSE(hda::HdaClaimRoute(StreamDirection::Output, HdaRouteOwner::AudioBackend));
    // Directions are independent.
    EXPECT_TRUE(hda::HdaClaimRoute(StreamDirection::Input, HdaRouteOwner::AudioBackend));
    EXPECT_FALSE(hda::HdaClaimRoute(StreamDirection::Input, HdaRouteOwner::PcmLayer));
    // A stale release by the non-owner is a no-op.
    hda::HdaReleaseRoute(StreamDirection::Output, HdaRouteOwner::AudioBackend);
    EXPECT_EQ(static_cast<u8>(hda::HdaRouteOwnerOf(StreamDirection::Output)), static_cast<u8>(HdaRouteOwner::PcmLayer));
    EXPECT_FALSE(hda::HdaClaimRoute(StreamDirection::Output, HdaRouteOwner::None));
    // Owner release hands the route over.
    hda::HdaReleaseRoute(StreamDirection::Output, HdaRouteOwner::PcmLayer);
    EXPECT_TRUE(hda::HdaClaimRoute(StreamDirection::Output, HdaRouteOwner::AudioBackend));
    EXPECT_FALSE(hda::HdaClaimRoute(StreamDirection::Output, HdaRouteOwner::PcmLayer));
    hda::HdaReleaseRoute(StreamDirection::Output, HdaRouteOwner::AudioBackend);
    hda::HdaReleaseRoute(StreamDirection::Input, HdaRouteOwner::AudioBackend);
    EXPECT_EQ(static_cast<u8>(hda::HdaRouteOwnerOf(StreamDirection::Input)), static_cast<u8>(HdaRouteOwner::None));
}

} // namespace

int main()
{
    TestHdaVerbTransportSerialised();
    TestHdaVerbTimeoutIsPerCall();
    TestHdaRouteArbitration();
    TestHdaHdmiUnsolEldAndVerbSequence();
    TestPcmConvertedMixerIngress51To48kStereo();
    TestUac2LiveControlSyncAndRatePropagation();
    TestUac2LiveIsochPacerAndHotUnplugFallback();
    return finish_main("audio_hdmi_uac2_live_wave25");
}
