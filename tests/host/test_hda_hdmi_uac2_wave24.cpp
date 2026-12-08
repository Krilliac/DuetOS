// test_hda_hdmi_uac2_wave24.cpp — hosted unit tests for Wave 24 Track 15:
//   1. HDA HDMI/DP ELD v2 parser (valid HDMI & DisplayPort blobs, monitor name,
//      CEA-861 SADs: LPCM / AC-3 / E-AC-3 / DTS / TrueHD, speaker alloc,
//      aud_synch_delay, port/mfg/product IDs, fail-closed malformed/truncated rejection).
//   2. HDA Digital Converter (`SET_DIGI_CONVERT_1/2/3`), CEA-861 Audio InfoFrame
//      (`0x84` v1 len 10 + modulo-256 checksum), `SET_HDMI_CHAN_SLOT` (`0x734`)
//      2.0 / 5.1 / 7.1 mapping, unsolicited RIRB + `GET_PIN_SENSE` (`PD` + `ELDV`),
//      and HDMI/DP pin routing discovery (preserving analog preference).
//   3. Freestanding Multi-Format PCM Converter (`S16_LE` / `S24_3LE` / `S32_LE`),
//      5.1 / 7.1 -> stereo clamped downmixer, and linear/Hermite streaming
//      resampler (`44.1 kHz <-> 48 kHz / 96 kHz`).
//   4. UAC 2.0 `CS_SAM_FREQ_CONTROL` (`CUR` + `RANGE` sub-range list & closest
//      rate selection), `CS_CLOCK_VALID_CONTROL`, `CX_CLOCK_SELECTOR_CONTROL`,
//      Feature Unit `FU_MUTE_CONTROL` / `FU_VOLUME_CONTROL` (Q8.8 1/256 dB +
//      safe clamp), and `UsbAudioIsochPacer` (`10.14` FS 1000 Hz & `16.16` HS
//      8000 Hz pacing, feedback drift tracking, underrun/overrun guards).
//
// Covers:
//   - kernel/drivers/audio/hda_hdmi.{h,cpp}
//   - kernel/drivers/audio/hda_codec_quirks.h
//   - kernel/drivers/audio/hda_jack.h
//   - kernel/drivers/usb/usb_audio.{h,cpp}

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

#include "drivers/audio/hda_codec_quirks.h"
#include "drivers/audio/hda_hdmi.h"
#include "drivers/usb/usb_audio.h"

using namespace duetos;
using namespace duetos_host_test;
namespace hda = duetos::drivers::audio::hda;
namespace usb = duetos::drivers::usb;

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

// ---------------------------------------------------------------------------
// 1. ELD v2 Parser (valid HDMI + DP blobs + fail-closed malformed/truncated)
// ---------------------------------------------------------------------------

void TestHdaEldV2Parser()
{
    // Build a full valid ELD v2 HDMI blob:
    //   Header (4B) + Baseline fixed (16B) + Monitor Name "LG OLED C4" (10B)
    //   + 5 SADs (15B) = 45B -> padded to 48B (baseline_dwords = 11 -> 44B baseline).
    u8 eld_hdmi[48] = {};
    eld_hdmi[0] = static_cast<u8>(hda::kHdaEldVersionV2 << 3u); // ELD_Ver = 2
    eld_hdmi[2] = 11u;                                          // Baseline_ELD_Len = 11 dwords (44 B)
    // Byte 4: CEA_EDID_Ver = 3 (CEA-861-D), MNL = 10
    eld_hdmi[4] = static_cast<u8>((3u << 5u) | 10u);
    // Byte 5: SAD_Count = 5, Conn_Type = 0 (HDMI), S_AI = 1, HDCP = 1
    eld_hdmi[5] = static_cast<u8>((5u << 4u) | (0u << 2u) | 0x03u);
    // Byte 6: Aud_Synch_Delay = 25 -> 50 ms
    eld_hdmi[6] = 25u;
    // Byte 7: Speaker Allocation = FL/FR | LFE | FC | RL/RR | RLC/RRC (7.1)
    eld_hdmi[7] =
        static_cast<u8>(hda::kHdaSpkFlFr | hda::kHdaSpkLfe | hda::kHdaSpkFc | hda::kHdaSpkRlRr | hda::kHdaSpkRlcRrc);
    // Bytes 8..15: Port_ID
    WriteLe64(eld_hdmi + 8u, 0x0102030405060708ULL);
    // Bytes 16..17: Manufacture_ID ("GSM" = 0x1E6D), Bytes 18..19: Product_ID = 0x5C01
    WriteLe16(eld_hdmi + 16u, 0x1E6Du);
    WriteLe16(eld_hdmi + 18u, 0x5C01u);
    // Bytes 20..29: Monitor name "LG OLED C4"
    const char name[] = "LG OLED C4";
    std::memcpy(eld_hdmi + 20u, name, 10u);
    // Bytes 30..44: 5 CEA-861 SADs
    //   SAD 0: LPCM (1), 8ch (7), 32k..192k (0x7F), 16/20/24-bit (0x07)
    eld_hdmi[30] = static_cast<u8>((1u << 3u) | 7u);
    eld_hdmi[31] = 0x7Fu;
    eld_hdmi[32] = 0x07u;
    //   SAD 1: AC-3 (2), 6ch (5), 32k/44.1k/48k (0x07), max bitrate 640 kbps (80 * 8)
    eld_hdmi[33] = static_cast<u8>((2u << 3u) | 5u);
    eld_hdmi[34] = 0x07u;
    eld_hdmi[35] = 80u;
    //   SAD 2: DTS (7), 6ch (5), 44.1k/48k/96k (0x16), max bitrate 1536 kbps (192 * 8)
    eld_hdmi[36] = static_cast<u8>((7u << 3u) | 5u);
    eld_hdmi[37] = static_cast<u8>(hda::kHdaSadRate44k1 | hda::kHdaSadRate48k | hda::kHdaSadRate96k);
    eld_hdmi[38] = 192u;
    //   SAD 3: E-AC-3 (10), 8ch (7), 48k (0x04), profile 0x01
    eld_hdmi[39] = static_cast<u8>((10u << 3u) | 7u);
    eld_hdmi[40] = hda::kHdaSadRate48k;
    eld_hdmi[41] = 0x01u;
    //   SAD 4: TrueHD/MAT (12), 8ch (7), 48k/96k/192k (0x54), MLP flag 0x01
    eld_hdmi[42] = static_cast<u8>((12u << 3u) | 7u);
    eld_hdmi[43] = static_cast<u8>(hda::kHdaSadRate48k | hda::kHdaSadRate96k | hda::kHdaSadRate192k);
    eld_hdmi[44] = 0x01u;

    hda::HdaEldInfo parsed{};
    ASSERT_TRUE(hda::HdaParseEld(eld_hdmi, static_cast<u32>(sizeof(eld_hdmi)), &parsed));
    EXPECT_TRUE(parsed.valid);
    EXPECT_EQ(parsed.eld_ver, hda::kHdaEldVersionV2);
    EXPECT_EQ(parsed.baseline_eld_len_dwords, 11u);
    EXPECT_EQ(parsed.cea_edid_ver, 3u);
    EXPECT_EQ(parsed.monitor_name_len, 10u);
    EXPECT_STREQ(parsed.monitor_name, "LG OLED C4");
    EXPECT_EQ(static_cast<u8>(parsed.conn_type), static_cast<u8>(hda::HdaEldConnType::Hdmi));
    EXPECT_TRUE(parsed.supports_ai);
    EXPECT_TRUE(parsed.hdcp);
    EXPECT_EQ(parsed.aud_synch_delay_raw, 25u);
    EXPECT_EQ(parsed.aud_synch_delay_ms, 50u);
    EXPECT_EQ(parsed.speaker_alloc_block, eld_hdmi[7]);
    EXPECT_EQ(parsed.port_id, 0x0102030405060708ULL);
    EXPECT_EQ(parsed.manufacture_id, 0x1E6Du);
    EXPECT_EQ(parsed.product_id, 0x5C01u);
    EXPECT_EQ(parsed.sad_count, 5u);

    // SAD query helpers.
    EXPECT_EQ(hda::HdaEldMaxLpcmChannels(parsed), 8u);
    EXPECT_TRUE(hda::HdaEldSupportsLpcm(parsed, 48000u, 2u, 16u));
    EXPECT_TRUE(hda::HdaEldSupportsLpcm(parsed, 192000u, 8u, 24u));
    EXPECT_TRUE(hda::HdaEldSupportsLpcm(parsed, 32000u, 6u, 20u));
    EXPECT_FALSE(hda::HdaEldSupportsLpcm(parsed, 48000u, 9u, 16u));
    EXPECT_FALSE(hda::HdaEldSupportsLpcm(parsed, 48000u, 2u, 32u));
    EXPECT_TRUE(hda::HdaEldSupportsFormat(parsed, hda::HdaAudioCodingType::Ac3));
    EXPECT_TRUE(hda::HdaEldSupportsFormat(parsed, hda::HdaAudioCodingType::Dts));
    EXPECT_TRUE(hda::HdaEldSupportsFormat(parsed, hda::HdaAudioCodingType::EAc3));
    EXPECT_TRUE(hda::HdaEldSupportsFormat(parsed, hda::HdaAudioCodingType::TrueHd));
    EXPECT_FALSE(hda::HdaEldSupportsFormat(parsed, hda::HdaAudioCodingType::Dsd));
    EXPECT_EQ(parsed.sads[1].max_bitrate_kbps, 640u);
    EXPECT_EQ(parsed.sads[2].max_bitrate_kbps, 1536u);
    EXPECT_EQ(hda::HdaEldBestLpcmRate(parsed, 96000u), 96000u);
    EXPECT_EQ(hda::HdaEldBestLpcmRate(parsed, 22050u), 48000u);

    // Valid DisplayPort ELD with max 16-byte monitor name + 1 stereo LPCM SAD.
    u8 eld_dp[40] = {};
    eld_dp[0] = static_cast<u8>(hda::kHdaEldVersionV2 << 3u);
    eld_dp[2] = 9u; // 36 bytes baseline -> total 40 bytes
    eld_dp[4] = static_cast<u8>((3u << 5u) | 16u);
    eld_dp[5] = static_cast<u8>((1u << 4u) | (1u << 2u)); // 1 SAD, DisplayPort
    eld_dp[6] = 0u;
    eld_dp[7] = hda::kHdaSpkFlFr;
    std::memcpy(eld_dp + 20u, "DELL U2723QE DP1", 16u);
    eld_dp[36] = static_cast<u8>((1u << 3u) | 1u); // LPCM 2ch
    eld_dp[37] = static_cast<u8>(hda::kHdaSadRate44k1 | hda::kHdaSadRate48k);
    eld_dp[38] = static_cast<u8>(hda::kHdaSadLpcm16Bit | hda::kHdaSadLpcm24Bit);

    hda::HdaEldInfo dp_info{};
    ASSERT_TRUE(hda::HdaParseEld(eld_dp, static_cast<u32>(sizeof(eld_dp)), &dp_info));
    EXPECT_EQ(static_cast<u8>(dp_info.conn_type), static_cast<u8>(hda::HdaEldConnType::DisplayPort));
    EXPECT_STREQ(dp_info.monitor_name, "DELL U2723QE DP1");
    EXPECT_EQ(hda::HdaEldMaxLpcmChannels(dp_info), 2u);
    EXPECT_TRUE(hda::HdaEldSupportsLpcm(dp_info, 48000u, 2u, 24u));
    EXPECT_FALSE(hda::HdaEldSupportsLpcm(dp_info, 96000u, 2u, 16u));

    // Malformed & truncated ELD blobs — all MUST fail closed with zero OOB reads!
    hda::HdaEldInfo bad{};
    EXPECT_FALSE(hda::HdaParseEld(nullptr, 48u, &bad));
    EXPECT_FALSE(hda::HdaParseEld(eld_hdmi, 19u, &bad)); // < 20B minimum
    EXPECT_FALSE(hda::HdaParseEld(eld_hdmi, 44u, &bad)); // baseline_end(48) > len(44)

    // Wrong ELD version (v1 and v3 rejected).
    u8 wrong_ver[48] = {};
    std::memcpy(wrong_ver, eld_hdmi, sizeof(eld_hdmi));
    wrong_ver[0] = static_cast<u8>(1u << 3u);
    EXPECT_FALSE(hda::HdaParseEld(wrong_ver, static_cast<u32>(sizeof(wrong_ver)), &bad));
    wrong_ver[0] = static_cast<u8>(3u << 3u);
    EXPECT_FALSE(hda::HdaParseEld(wrong_ver, static_cast<u32>(sizeof(wrong_ver)), &bad));

    // MNL > 16 rejected.
    u8 bad_mnl[48] = {};
    std::memcpy(bad_mnl, eld_hdmi, sizeof(eld_hdmi));
    bad_mnl[4] = static_cast<u8>((3u << 5u) | 17u);
    EXPECT_FALSE(hda::HdaParseEld(bad_mnl, static_cast<u32>(sizeof(bad_mnl)), &bad));

    // Reserved connection type (2 and 3) rejected.
    u8 bad_conn[48] = {};
    std::memcpy(bad_conn, eld_hdmi, sizeof(eld_hdmi));
    bad_conn[5] = static_cast<u8>((5u << 4u) | (2u << 2u));
    EXPECT_FALSE(hda::HdaParseEld(bad_conn, static_cast<u32>(sizeof(bad_conn)), &bad));

    // Baseline length too small for declared SAD count (overflows baseline_end).
    u8 bad_sad_len[48] = {};
    std::memcpy(bad_sad_len, eld_hdmi, sizeof(eld_hdmi));
    bad_sad_len[2] = 6u; // baseline_end = 28, cannot fit MNL=10 + 5*3 SADs = 45
    EXPECT_FALSE(hda::HdaParseEld(bad_sad_len, static_cast<u32>(sizeof(bad_sad_len)), &bad));

    // Baseline length < 4 dwords (< 16 bytes) rejected.
    u8 bad_base[48] = {};
    std::memcpy(bad_base, eld_hdmi, sizeof(eld_hdmi));
    bad_base[2] = 3u;
    EXPECT_FALSE(hda::HdaParseEld(bad_base, static_cast<u32>(sizeof(bad_base)), &bad));

    // Reserved SAD coding type (0) rejected fail-closed.
    u8 bad_sad_fmt[48] = {};
    std::memcpy(bad_sad_fmt, eld_hdmi, sizeof(eld_hdmi));
    bad_sad_fmt[33] = 0x05u; // format code 0 (Reserved)
    EXPECT_FALSE(hda::HdaParseEld(bad_sad_fmt, static_cast<u32>(sizeof(bad_sad_fmt)), &bad));
    EXPECT_FALSE(bad.valid);
}

// ---------------------------------------------------------------------------
// 2. Digital Converter, Audio InfoFrame, Channel-Slot Verbs, Unsol & Routing
// ---------------------------------------------------------------------------

void TestHdaDigCvtInfoFrameChannelSlotAndRouting()
{
    // Digital Converter 1/2/3 payload encoding.
    const u8 dig1_lpcm = hda::HdaEncodeDigCvt1(/*digen=*/true, /*non_audio=*/false, /*pro=*/false);
    EXPECT_EQ(dig1_lpcm, 0x01u);
    const u8 dig1_ac3_pro = hda::HdaEncodeDigCvt1(/*digen=*/true, /*non_audio=*/true, /*pro=*/true);
    EXPECT_EQ(dig1_ac3_pro, static_cast<u8>(hda::kHdaDig1Digen | hda::kHdaDig1NonAudio | hda::kHdaDig1Pro));
    EXPECT_EQ(dig1_ac3_pro, 0x61u);

    const u8 dig2_kae = hda::HdaEncodeDigCvt2(/*category_code=*/0x02u, /*keep_alive_enable=*/true);
    EXPECT_EQ(dig2_kae, 0x82u);
    const u8 dig3_kae = hda::HdaEncodeDigCvt3(/*keep_alive_enable=*/true, /*content_type=*/0x01u);
    EXPECT_EQ(dig3_kae, 0x81u);

    // 32-bit HDA verb layout check.
    const u32 v_dig1 = hda::HdaBuildVerb(/*codec=*/2u, /*node=*/0x03u, hda::kHdaVerbSetDigiConvert1, dig1_lpcm);
    EXPECT_EQ(v_dig1, 0x20370D01u);

    // CEA-861 Audio InfoFrame: 2.0, 5.1, and 7.1 checksum validation.
    const u8 ch_cases[3] = {2u, 6u, 8u};
    const u8 ca_cases[3] = {hda::kHdaCeaCaStereo2_0, hda::kHdaCeaCaSurround5_1, hda::kHdaCeaCaSurround7_1};
    for (u32 i = 0u; i < 3u; ++i)
    {
        EXPECT_EQ(hda::HdaDefaultSpeakerAllocationCa(ch_cases[i]), ca_cases[i]);
        hda::HdaAudioInfoFrameParams p{};
        p.channels = ch_cases[i];
        p.speaker_alloc_ca = ca_cases[i];
        u8 frame[hda::kHdaAudioInfoFrameBytes] = {};
        EXPECT_EQ(hda::HdaBuildAudioInfoFrame(p, frame, static_cast<u32>(sizeof(frame))), hda::kHdaAudioInfoFrameBytes);
        EXPECT_EQ(frame[0], 0x84u);
        EXPECT_EQ(frame[1], 0x01u);
        EXPECT_EQ(frame[2], 0x0Au);
        EXPECT_EQ(frame[4], static_cast<u8>(ch_cases[i] - 1u));
        EXPECT_EQ(frame[7], ca_cases[i]);
        EXPECT_TRUE(hda::HdaVerifyAudioInfoFrameChecksum(frame, static_cast<u32>(sizeof(frame))));

        // Flip 1 bit -> checksum verification must fail closed.
        frame[7] ^= 0x01u;
        EXPECT_FALSE(hda::HdaVerifyAudioInfoFrameChecksum(frame, static_cast<u32>(sizeof(frame))));
    }

    // Reject undersized buffer / invalid channel count.
    u8 tiny[8] = {};
    hda::HdaAudioInfoFrameParams bad_p{};
    bad_p.channels = 2u;
    EXPECT_EQ(hda::HdaBuildAudioInfoFrame(bad_p, tiny, static_cast<u32>(sizeof(tiny))), 0u);
    bad_p.channels = 9u;
    u8 full_frame[hda::kHdaAudioInfoFrameBytes] = {};
    EXPECT_EQ(hda::HdaBuildAudioInfoFrame(bad_p, full_frame, static_cast<u32>(sizeof(full_frame))), 0u);

    // SET_HDMI_CHAN_SLOT (0x734) mappings for 2.0, 5.1, and 7.1.
    u8 slots2[8] = {};
    EXPECT_EQ(hda::HdaEncodeChannelSlotMap(hda::HdaChannelLayout::Stereo2_0, slots2, 8u), 8u);
    EXPECT_EQ(slots2[0], 0x00u);
    EXPECT_EQ(slots2[1], 0x11u);
    EXPECT_EQ(slots2[2], 0xF2u);
    EXPECT_EQ(slots2[7], 0xF7u);

    u8 slots51[8] = {};
    EXPECT_EQ(hda::HdaEncodeChannelSlotMap(hda::HdaChannelLayout::Surround5_1, slots51, 8u), 8u);
    EXPECT_EQ(slots51[0], 0x00u); // FL -> slot 0
    EXPECT_EQ(slots51[1], 0x11u); // FR -> slot 1
    EXPECT_EQ(slots51[2], 0x32u); // LFE (ch3) -> slot 2
    EXPECT_EQ(slots51[3], 0x23u); // FC  (ch2) -> slot 3
    EXPECT_EQ(slots51[4], 0x44u); // RL -> slot 4
    EXPECT_EQ(slots51[5], 0x55u); // RR -> slot 5
    EXPECT_EQ(slots51[6], 0xF6u);
    EXPECT_EQ(slots51[7], 0xF7u);

    u32 verbs71[8] = {};
    EXPECT_EQ(hda::HdaBuildChannelSlotMapVerbs(0u, 0x05u, hda::HdaChannelLayout::Surround7_1, verbs71, 8u), 8u);
    EXPECT_EQ(verbs71[2], 0x00573432u); // codec=0, pin=5, verb=0x734, data=0x32
    EXPECT_EQ(verbs71[3], 0x00573423u); // codec=0, pin=5, verb=0x734, data=0x23
    EXPECT_EQ(verbs71[7], 0x00573477u); // RRC -> slot 7

    // Pin Sense (PD + ELDV) & Unsolicited RIRB decoder.
    const hda::HdaPinSenseStatus dig_both = hda::HdaDecodePinSense(0xC0000000u, /*is_digital_pin=*/true);
    EXPECT_TRUE(dig_both.presence_detect);
    EXPECT_TRUE(dig_both.eld_valid);
    EXPECT_FALSE(dig_both.impedance_valid);

    const hda::HdaPinSenseStatus dig_pd_only = hda::HdaDecodePinSense(0x80000000u, /*is_digital_pin=*/true);
    EXPECT_TRUE(dig_pd_only.presence_detect);
    EXPECT_FALSE(dig_pd_only.eld_valid);

    const hda::HdaPinSenseStatus analog_sense = hda::HdaDecodePinSense(0x80000123u, /*is_digital_pin=*/false);
    EXPECT_TRUE(analog_sense.presence_detect);
    EXPECT_FALSE(analog_sense.eld_valid);
    EXPECT_TRUE(analog_sense.impedance_valid);
    EXPECT_EQ(analog_sense.impedance_raw, 0x123u);

    const u8 unsol_en = hda::HdaEncodeUnsolEnable(true, 0x15u);
    EXPECT_EQ(unsol_en, 0x95u);
    const hda::HdaUnsolResponse ur = hda::HdaDecodeRirbUnsol((0x15u << 26u) | 0x03u, 0x12u);
    EXPECT_TRUE(ur.is_unsolicited);
    EXPECT_EQ(ur.codec_addr, 2u);
    EXPECT_EQ(ur.tag, 0x15u);
    EXPECT_TRUE(ur.pd_flag);
    EXPECT_TRUE(ur.eldv_flag);

    // HDMI/DP pin discovery prefers connected PD+ELDV pin while analog routing
    // in `HdaSelectOutputCandidate` continues to prefer internal Speaker!
    constexpr u32 kCfgIntSpeaker = 0x90100010u;
    constexpr u32 kCfgHdmiOut = 0x18560010u;
    hda::HdaPinCandidate pins[3] = {};
    pins[0] = {0u, 0x14u, 0x02u, 0x10EC1220u, hda::HdaDecodePinConfigDefaultPure(kCfgIntSpeaker), false, false, false};
    pins[1] = {1u, 0x05u, 0x03u, 0x10DE00A4u, hda::HdaDecodePinConfigDefaultPure(kCfgHdmiOut), true, true, false};
    pins[2] = {1u, 0x06u, 0x03u, 0x10DE00A4u, hda::HdaDecodePinConfigDefaultPure(kCfgHdmiOut), true, true, true};

    EXPECT_EQ(hda::HdaSelectOutputCandidate(pins, 3u), 0);     // Analog speaker preserved!
    EXPECT_EQ(hda::HdaSelectHdmiOutputCandidate(pins, 3u), 2); // HDMI pin with PD+ELDV wins!

    // Disconnected HDMI pins return -1 for HDMI discovery.
    pins[1].jack_present = false;
    pins[2].jack_present = false;
    EXPECT_EQ(hda::HdaSelectHdmiOutputCandidate(pins, 3u), -1);
}

// ---------------------------------------------------------------------------
// 3. Multi-Format PCM Converter, 5.1/7.1 Downmixer, & Linear/Hermite Resampler
// ---------------------------------------------------------------------------

void TestPcmConverterDownmixerAndResampler()
{
    // Format round-trips: S16_LE -> S24_3LE -> S32_LE -> S16_LE (exact for S16 domain).
    const i16 src_s16[5] = {0, 1, -1, 32767, -32768};
    u8 buf_s24[5 * 3] = {};
    u8 buf_s32[5 * 4] = {};
    i16 out_s16[5] = {};

    EXPECT_EQ(hda::PcmConvertSamples(reinterpret_cast<const u8*>(src_s16), hda::PcmSampleFormat::S16Le, buf_s24,
                                     hda::PcmSampleFormat::S24_3Le, 5u),
              5u);
    EXPECT_EQ(hda::PcmConvertSamples(buf_s24, hda::PcmSampleFormat::S24_3Le, buf_s32, hda::PcmSampleFormat::S32Le, 5u),
              5u);
    EXPECT_EQ(hda::PcmConvertSamples(buf_s32, hda::PcmSampleFormat::S32Le, reinterpret_cast<u8*>(out_s16),
                                     hda::PcmSampleFormat::S16Le, 5u),
              5u);
    for (u32 i = 0u; i < 5u; ++i)
        EXPECT_EQ(out_s16[i], src_s16[i]);

    // Verify S24_3LE positive max (+8388607) and negative min (-8388608) round-trip.
    const u8 s24_extremes[6] = {0xFFu, 0xFFu, 0x7Fu, 0x00u, 0x00u, 0x80u};
    u8 s24_rt[6] = {};
    u8 s32_tmp[8] = {};
    EXPECT_EQ(
        hda::PcmConvertSamples(s24_extremes, hda::PcmSampleFormat::S24_3Le, s32_tmp, hda::PcmSampleFormat::S32Le, 2u),
        2u);
    EXPECT_EQ(hda::PcmConvertSamples(s32_tmp, hda::PcmSampleFormat::S32Le, s24_rt, hda::PcmSampleFormat::S24_3Le, 2u),
              2u);
    EXPECT_EQ(std::memcmp(s24_extremes, s24_rt, 6u), 0);

    // 5.1 -> Stereo safe clamped downmix:
    //   Frame 0: Pure FC = 20000 -> L = R = round(20000 * 0.7071) = 14142
    //   Frame 1: Coherent full-scale positive (+32767 on all ch) -> clamps to +32767 (no wrap!)
    //   Frame 2: Coherent full-scale negative (-32768 on all ch) -> clamps to -32768 (no wrap!)
    const i16 in_51[3 * 6] = {
        0,      0,      20000,  10000,  0,      0,      // Frame 0: FC + LFE
        32767,  32767,  32767,  32767,  32767,  32767,  // Frame 1: positive overload
        -32768, -32768, -32768, -32768, -32768, -32768, // Frame 2: negative overload
    };
    i16 dm_51[3 * 2] = {};
    EXPECT_EQ(hda::PcmDownmixToStereoS16(in_51, 6u, 3u, dm_51, /*include_lfe=*/false), 3u);
    EXPECT_TRUE(AbsI32(static_cast<i32>(dm_51[0]) - 14142) <= 1);
    EXPECT_EQ(dm_51[0], dm_51[1]);
    EXPECT_EQ(dm_51[2], 32767);
    EXPECT_EQ(dm_51[3], 32767);
    EXPECT_EQ(dm_51[4], -32768);
    EXPECT_EQ(dm_51[5], -32768);

    // 7.1 -> Stereo downmix with LFE included + side channels active.
    const i16 in_71[8] = {10000, -10000, 0, 4000, 0, 0, 10000, -10000};
    i16 dm_71[2] = {};
    EXPECT_EQ(hda::PcmDownmixToStereoS16(in_71, 8u, 1u, dm_71, /*include_lfe=*/true), 1u);
    // L = 10000 + 2000 (0.5*LFE) + 7071 (0.7071*SL) = 19071
    // R = -10000 + 2000 - 7071 = -15071
    EXPECT_TRUE(AbsI32(static_cast<i32>(dm_71[0]) - 19071) <= 2);
    EXPECT_TRUE(AbsI32(static_cast<i32>(dm_71[1]) - (-15071)) <= 2);

    // Resampler exact rational frame counts:
    //   1) 44.1 kHz -> 48 kHz (441 frames -> EXACTLY 480 frames, Hermite)
    //   2) 48 kHz -> 44.1 kHz (480 frames -> EXACTLY 441 frames, Linear)
    //   3) 48 kHz -> 96 kHz   (480 frames -> EXACTLY 960 frames, Hermite)
    //   4) DC & linear ramp preservation check!
    static i16 in_441[441 * 2] = {};
    static i16 out_480[480 * 2] = {};
    static i16 rt_441[441 * 2] = {};
    static i16 out_960[960 * 2] = {};

    for (u32 f = 0u; f < 441u; ++f)
    {
        in_441[f * 2u + 0u] = 12345;                     // Left: exact DC
        in_441[f * 2u + 1u] = static_cast<i16>(f * 50u); // Right: linear ramp
    }

    hda::PcmResamplerState rs_up{};
    ASSERT_TRUE(hda::PcmResamplerInit(&rs_up, 44100u, 48000u, 2u, hda::PcmResampleMode::Hermite));
    u32 consumed = 0u;
    const u32 produced_48 = hda::PcmResampleProcessS16(&rs_up, in_441, 441u, out_480, 480u, &consumed);
    EXPECT_EQ(produced_48, 480u);
    EXPECT_EQ(consumed, 441u);
    // DC channel stays exact across all 480 frames.
    for (u32 f = 0u; f < 480u; ++f)
        EXPECT_EQ(out_480[f * 2u + 0u], 12345);
    // Interior linear ramp midpoint (frame 240 of 480 corresponds to input 220.5 -> 220.5 * 50 = 11025).
    EXPECT_TRUE(AbsI32(static_cast<i32>(out_480[240u * 2u + 1u]) - 11025) <= 2);

    // Downsample 48 kHz -> 44.1 kHz (Linear).
    hda::PcmResamplerState rs_dn{};
    ASSERT_TRUE(hda::PcmResamplerInit(&rs_dn, 48000u, 44100u, 2u, hda::PcmResampleMode::Linear));
    const u32 produced_441 = hda::PcmResampleProcessS16(&rs_dn, out_480, 480u, rt_441, 441u, &consumed);
    EXPECT_EQ(produced_441, 441u);
    EXPECT_EQ(consumed, 480u);
    EXPECT_EQ(rt_441[200u * 2u + 0u], 12345);

    // Upsample 48 kHz -> 96 kHz (Hermite, exact 2x).
    hda::PcmResamplerState rs_96{};
    ASSERT_TRUE(hda::PcmResamplerInit(&rs_96, 48000u, 96000u, 2u, hda::PcmResampleMode::Hermite));
    const u32 produced_96 = hda::PcmResampleProcessS16(&rs_96, out_480, 480u, out_960, 960u, &consumed);
    EXPECT_EQ(produced_96, 960u);
    EXPECT_EQ(consumed, 480u);
    EXPECT_EQ(out_960[500u * 2u + 0u], 12345);

    // Streaming chunk continuity: 44.1k -> 48k in two chunks (220 + 221) yields 480 total frames!
    hda::PcmResamplerState rs_stream{};
    ASSERT_TRUE(hda::PcmResamplerInit(&rs_stream, 44100u, 48000u, 2u, hda::PcmResampleMode::Hermite));
    u32 c1 = 0u;
    u32 c2 = 0u;
    const u32 p1 = hda::PcmResampleProcessS16(&rs_stream, in_441, 220u, out_480, 480u, &c1);
    const u32 p2 = hda::PcmResampleProcessS16(&rs_stream, in_441 + 220u * 2u, 221u, out_480 + p1 * 2u, 480u - p1, &c2);
    EXPECT_EQ(p1 + p2, 480u);
    EXPECT_EQ(c1 + c2, 441u);
    EXPECT_EQ(out_480[p1 * 2u + 0u], 12345);

    // Invalid resampler init parameters rejected.
    hda::PcmResamplerState bad_rs{};
    EXPECT_FALSE(hda::PcmResamplerInit(&bad_rs, 0u, 48000u, 2u));
    EXPECT_FALSE(hda::PcmResamplerInit(&bad_rs, 48000u, 48000u, 0u));
    EXPECT_FALSE(hda::PcmResamplerInit(&bad_rs, 48000u, 48000u, 9u));
}

// ---------------------------------------------------------------------------
// 4. UAC 2.0 Clock Control (CUR/RANGE/VALID), FU Q8.8 Volume & Isoch Pacer
// ---------------------------------------------------------------------------

void TestUac2ClockVolumeAndIsochPacer()
{
    // Confirm existing Wave 23 self-test invariant still passes cleanly.
    usb::UsbAudioSelfTest();

    // UAC 2.0 CS_SAM_FREQ_CONTROL SET CUR / GET CUR (ALC4080 clock_source_id=40, iface=0).
    usb::UsbAudioSetupPacket setup{};
    u8 rate_payload[4] = {};
    ASSERT_TRUE(usb::UsbAudioBuildClockFreqSetCur(0u, 40u, 96000u, &setup, rate_payload));
    EXPECT_EQ(setup.bm_request_type, usb::kUac2ReqTypeOut);
    EXPECT_EQ(setup.b_request, usb::kUac2ReqCur);
    EXPECT_EQ(setup.w_value, 0x0100u);
    EXPECT_EQ(setup.w_index, static_cast<u16>((40u << 8u) | 0u));
    EXPECT_EQ(setup.w_length, 4u);
    u32 decoded_hz = 0u;
    ASSERT_TRUE(usb::UsbAudioDecodeClockFreqCur(rate_payload, 4u, &decoded_hz));
    EXPECT_EQ(decoded_hz, 96000u);

    ASSERT_TRUE(usb::UsbAudioBuildClockFreqGetCur(0u, 40u, &setup));
    EXPECT_EQ(setup.bm_request_type, usb::kUac2ReqTypeIn);
    EXPECT_EQ(setup.b_request, usb::kUac2ReqCur);
    EXPECT_EQ(setup.w_value, 0x0100u);

    // CS_CLOCK_VALID_CONTROL GET CUR + decode (0=invalid, 1=valid, >=2 rejected).
    ASSERT_TRUE(usb::UsbAudioBuildClockValidGetCur(0u, 40u, &setup));
    EXPECT_EQ(setup.bm_request_type, usb::kUac2ReqTypeIn);
    EXPECT_EQ(setup.w_value, 0x0200u);
    EXPECT_EQ(setup.w_length, 1u);
    const u8 valid_yes[1] = {1u};
    const u8 valid_no[1] = {0u};
    const u8 valid_bad[1] = {2u};
    bool clk_ok = false;
    EXPECT_TRUE(usb::UsbAudioDecodeClockValidCur(valid_yes, 1u, &clk_ok));
    EXPECT_TRUE(clk_ok);
    EXPECT_TRUE(usb::UsbAudioDecodeClockValidCur(valid_no, 1u, &clk_ok));
    EXPECT_FALSE(clk_ok);
    EXPECT_FALSE(usb::UsbAudioDecodeClockValidCur(valid_bad, 1u, &clk_ok));

    // CX_CLOCK_SELECTOR_CONTROL SET CUR (ALC4080 selector 50 -> pin 1).
    u8 sel_pin[1] = {};
    ASSERT_TRUE(usb::UsbAudioBuildClockSelectorSetCur(0u, 50u, 1u, &setup, sel_pin));
    EXPECT_EQ(setup.w_value, 0x0100u);
    EXPECT_EQ(setup.w_index, static_cast<u16>(50u << 8u));
    EXPECT_EQ(sel_pin[0], 1u);

    // CS_SAM_FREQ_CONTROL RANGE Layout-3 parser (3 discrete + 1 stepped range = 50 bytes).
    u8 range_buf[2u + 4u * 12u] = {};
    WriteLe16(range_buf + 0u, 4u);
    // Sub-range 0: discrete 44100 Hz
    WriteLe32(range_buf + 2u, 44100u);
    WriteLe32(range_buf + 6u, 44100u);
    WriteLe32(range_buf + 10u, 0u);
    // Sub-range 1: discrete 48000 Hz
    WriteLe32(range_buf + 14u, 48000u);
    WriteLe32(range_buf + 18u, 48000u);
    WriteLe32(range_buf + 22u, 0u);
    // Sub-range 2: stepped 96000..192000 step 48000 (96k, 144k, 192k)
    WriteLe32(range_buf + 26u, 96000u);
    WriteLe32(range_buf + 30u, 192000u);
    WriteLe32(range_buf + 34u, 48000u);
    // Sub-range 3: discrete 384000 Hz
    WriteLe32(range_buf + 38u, 384000u);
    WriteLe32(range_buf + 42u, 384000u);
    WriteLe32(range_buf + 46u, 0u);

    usb::UsbAudioClockRangeList ranges{};
    ASSERT_TRUE(usb::UsbAudioParseClockFreqRange(range_buf, static_cast<u32>(sizeof(range_buf)), &ranges));
    EXPECT_EQ(ranges.total_sub_ranges, 4u);
    EXPECT_EQ(ranges.stored_count, 4u);

    u32 picked = 0u;
    EXPECT_TRUE(
        usb::UsbAudioParseClockFreqRangeAndSelect(range_buf, static_cast<u32>(sizeof(range_buf)), 48000u, &picked));
    EXPECT_EQ(picked, 48000u);
    EXPECT_EQ(usb::UsbAudioClockRangeSelectClosest(ranges, 46000u), 44100u); // |44100-46000|=1900 < |48000-46000|=2000
    EXPECT_EQ(usb::UsbAudioClockRangeSelectClosest(ranges, 47000u), 48000u);
    EXPECT_EQ(usb::UsbAudioClockRangeSelectClosest(ranges, 130000u), 144000u); // nearest stepped rate
    EXPECT_EQ(usb::UsbAudioClockRangeSelectClosest(ranges, 500000u), 384000u);

    // Malformed RANGE blocks fail closed with zero OOB reads.
    EXPECT_FALSE(usb::UsbAudioParseClockFreqRange(range_buf, 10u, &ranges)); // truncated
    u8 bad_range[14] = {};
    WriteLe16(bad_range, 1u);
    WriteLe32(bad_range + 2u, 48000u);
    WriteLe32(bad_range + 6u, 96000u);
    WriteLe32(bad_range + 10u, 0u); // dMAX > dMIN with dRES == 0 -> invalid!
    EXPECT_FALSE(usb::UsbAudioParseClockFreqRange(bad_range, static_cast<u32>(sizeof(bad_range)), &ranges));

    // Feature Unit FU_MUTE_CONTROL & FU_VOLUME_CONTROL (1/256 dB Q8.8 + safe clamp).
    EXPECT_EQ(usb::UsbAudioEncodeVolumeQ8_8(0), 0);
    EXPECT_EQ(usb::UsbAudioEncodeVolumeQ8_8(-6000), -1536); // -6.0 dB = -6 * 256
    EXPECT_EQ(usb::UsbAudioEncodeVolumeQ8_8(12500), 3200);  // +12.5 dB = 12.5 * 256
    EXPECT_EQ(usb::UsbAudioEncodeVolumeQ8_8(-200000), usb::kUac2VolMinDbQ8_8);
    EXPECT_EQ(usb::UsbAudioEncodeVolumeQ8_8(200000), usb::kUac2VolMaxDbQ8_8);
    EXPECT_EQ(usb::UsbAudioDecodeVolumeMilliDb(-1536), -6000);

    // Clamp & resolution snap (min=-64 dB = -16384, max=0 dB = 0, res=0.5 dB = 128).
    const i16 min_v = -16384;
    const i16 max_v = 0;
    const u16 res_v = 128u;
    EXPECT_EQ(usb::UsbAudioClampVolumeQ8_8(-20000, min_v, max_v, res_v), -16384);
    EXPECT_EQ(usb::UsbAudioClampVolumeQ8_8(500, min_v, max_v, res_v), 0);
    EXPECT_EQ(usb::UsbAudioClampVolumeQ8_8(-1500, min_v, max_v, res_v), -1536); // snaps to -6.0 dB
    EXPECT_EQ(usb::UsbAudioPercentToVolumeQ8_8(0u, min_v, max_v, res_v), -16384);
    EXPECT_EQ(usb::UsbAudioPercentToVolumeQ8_8(50u, min_v, max_v, res_v), -8192);
    EXPECT_EQ(usb::UsbAudioPercentToVolumeQ8_8(100u, min_v, max_v, res_v), 0);
    EXPECT_EQ(usb::UsbAudioPercentToVolumeQ8_8(255u, min_v, max_v, res_v), 0);

    u8 mute_buf[1] = {};
    ASSERT_TRUE(usb::UsbAudioBuildFeatureMuteSetCur(0u, 2u, 0u, true, &setup, mute_buf));
    EXPECT_EQ(setup.w_value, 0x0100u);
    EXPECT_EQ(setup.w_index, 0x0200u);
    EXPECT_EQ(mute_buf[0], 1u);

    u8 vol_buf[2] = {};
    ASSERT_TRUE(usb::UsbAudioBuildFeatureVolumeSetCur(0u, 2u, 1u, -1500, min_v, max_v, res_v, &setup, vol_buf));
    EXPECT_EQ(setup.w_value, 0x0201u); // FU_VOLUME_CONTROL, channel 1
    EXPECT_EQ(setup.w_index, 0x0200u);
    EXPECT_EQ(setup.w_length, 2u);
    const i16 wire_vol = static_cast<i16>(static_cast<u16>(vol_buf[0]) | (static_cast<u16>(vol_buf[1]) << 8u));
    EXPECT_EQ(wire_vol, -1536);

    // Parse Layout-2 Volume RANGE block.
    u8 vol_range[8] = {};
    WriteLe16(vol_range + 0u, 1u);
    WriteLe16(vol_range + 2u, static_cast<u16>(min_v));
    WriteLe16(vol_range + 4u, static_cast<u16>(max_v));
    WriteLe16(vol_range + 6u, res_v);
    i16 r_min = 0;
    i16 r_max = 0;
    u16 r_res = 0u;
    ASSERT_TRUE(
        usb::UsbAudioParseFeatureVolumeRange(vol_range, static_cast<u32>(sizeof(vol_range)), &r_min, &r_max, &r_res));
    EXPECT_EQ(r_min, min_v);
    EXPECT_EQ(r_max, max_v);
    EXPECT_EQ(r_res, res_v);

    // Isochronous Pacer 1: Full-Speed 1000 Hz @ 44.1 kHz stereo S16 (4 B/frame) + 10.14 feedback.
    usb::UsbAudioIsochPacer fs_pacer{};
    ASSERT_TRUE(usb::UsbAudioIsochPacerInit(&fs_pacer, usb::UsbAudioIsochSpeed::FullSpeed1000Hz, 44100u, 2u, 2u, 200u));
    u32 fs_frames_10ms = 0u;
    for (u32 i = 0u; i < 10u; ++i)
    {
        usb::UsbAudioIsochPacketPlan plan{};
        ASSERT_TRUE(usb::UsbAudioIsochPlanPacket(&fs_pacer, 0u, 0u, &plan));
        EXPECT_TRUE(plan.frame_count == 44u || plan.frame_count == 45u);
        EXPECT_EQ(plan.byte_count, plan.frame_count * 4u);
        fs_frames_10ms += plan.frame_count;
    }
    EXPECT_EQ(fs_frames_10ms, 441u); // Exact 44.1 frames/ms over 10 ms!

    // Apply 10.14 feedback (+2000 ppm faster -> ~44.1882 frames/ms -> q10_14 = 723980 = 0x0B0C0C).
    const u32 fb_10_14 = 723980u;
    const u8 fb_fs[3] = {
        static_cast<u8>(fb_10_14 & 0xFFu),
        static_cast<u8>((fb_10_14 >> 8u) & 0xFFu),
        static_cast<u8>((fb_10_14 >> 16u) & 0xFFu),
    };
    ASSERT_TRUE(usb::UsbAudioIsochApplyFeedback(&fs_pacer, fb_fs, 3u));
    EXPECT_EQ(fs_pacer.feedback_updates, 1ULL);
    EXPECT_TRUE(fs_pacer.last_drift_ppm >= 1900 && fs_pacer.last_drift_ppm <= 2100);

    // Corrupt out-of-band feedback (> +5%) rejected fail-closed.
    const u8 fb_wild[3] = {0xFFu, 0xFFu, 0x3Fu};
    EXPECT_FALSE(usb::UsbAudioIsochApplyFeedback(&fs_pacer, fb_wild, 3u));
    EXPECT_EQ(fs_pacer.feedback_rejected, 1u);

    // Isochronous Pacer 2: High-Speed 8000 Hz @ 44.1 kHz stereo S24_3LE (6 B/frame) + 16.16 feedback.
    usb::UsbAudioIsochPacer hs_pacer{};
    ASSERT_TRUE(usb::UsbAudioIsochPacerInit(&hs_pacer, usb::UsbAudioIsochSpeed::HighSpeed8000Hz, 44100u, 2u, 3u, 64u));
    u32 hs_frames_10ms = 0u;
    for (u32 i = 0u; i < 80u; ++i)
    {
        usb::UsbAudioIsochPacketPlan plan{};
        ASSERT_TRUE(usb::UsbAudioIsochPlanPacket(&hs_pacer, 0u, 0u, &plan));
        EXPECT_TRUE(plan.frame_count == 5u || plan.frame_count == 6u);
        EXPECT_EQ(plan.byte_count, plan.frame_count * 6u);
        hs_frames_10ms += plan.frame_count;
    }
    EXPECT_EQ(hs_frames_10ms, 441u); // Exact 5.5125 frames/uframe * 80 uframes = 441!

    // Apply 16.16 feedback (-1000 ppm slower: 361267 * 0.999 ≈ 360906).
    u8 fb_hs[4] = {};
    WriteLe32(fb_hs, 360906u);
    ASSERT_TRUE(usb::UsbAudioIsochApplyFeedback(&hs_pacer, fb_hs, 4u));
    EXPECT_TRUE(hs_pacer.last_drift_ppm <= -900 && hs_pacer.last_drift_ppm >= -1100);

    // Ring watermark underrun/overrun protection at 48 kHz High-Speed (6 frames/uframe).
    usb::UsbAudioIsochPacer guard_pacer{};
    ASSERT_TRUE(
        usb::UsbAudioIsochPacerInit(&guard_pacer, usb::UsbAudioIsochSpeed::HighSpeed8000Hz, 48000u, 2u, 2u, 64u));
    usb::UsbAudioIsochPacketPlan plan{};

    // Nominal mid-band (512 / 1024 = 50%): exact 6 frames, no guard triggered.
    ASSERT_TRUE(usb::UsbAudioIsochPlanPacket(&guard_pacer, 512u, 1024u, &plan));
    EXPECT_EQ(plan.frame_count, 6u);
    EXPECT_FALSE(plan.underrun_guard_active);
    EXPECT_FALSE(plan.overrun_guard_active);

    // High watermark (900 / 1024 >= 75%): nudges +1 frame -> 7 frames to prevent overrun.
    ASSERT_TRUE(usb::UsbAudioIsochPlanPacket(&guard_pacer, 900u, 1024u, &plan));
    EXPECT_EQ(plan.frame_count, 7u);
    EXPECT_TRUE(plan.overrun_guard_active);
    EXPECT_EQ(guard_pacer.overrun_adjustments, 1u);

    // Low watermark (100 / 1024 <= 25%): trims -1 frame -> 5 frames to prevent underrun.
    ASSERT_TRUE(usb::UsbAudioIsochPlanPacket(&guard_pacer, 100u, 1024u, &plan));
    EXPECT_EQ(plan.frame_count, 5u);
    EXPECT_TRUE(plan.underrun_guard_active);
    EXPECT_EQ(guard_pacer.underrun_adjustments, 1u);

    // Near-empty ring (2 frames available): clamps strictly to 2 frames (zero underrun!).
    ASSERT_TRUE(usb::UsbAudioIsochPlanPacket(&guard_pacer, 2u, 1024u, &plan));
    EXPECT_EQ(plan.frame_count, 2u);
    EXPECT_TRUE(plan.underrun_guard_active);
    EXPECT_EQ(guard_pacer.underrun_adjustments, 2u);
}

} // namespace

int main()
{
    TestHdaEldV2Parser();
    TestHdaDigCvtInfoFrameChannelSlotAndRouting();
    TestPcmConverterDownmixerAndResampler();
    TestUac2ClockVolumeAndIsochPacer();
    return finish_main("hda_hdmi_uac2_wave24");
}
