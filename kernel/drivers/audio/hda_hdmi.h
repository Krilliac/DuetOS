#pragma once

#include "util/types.h"

/*
 * DuetOS — HDA HDMI/DisplayPort digital audio (ELD v2 parser, Digital
 * Converter & DIP Audio InfoFrame / channel-slot verb builders, PD+ELDV
 * unsolicited pin-sense decoding) and freestanding multi-format PCM
 * resampler / channel downmixer.
 *
 * Freestanding: depends solely on `util/types.h`, uses integer fixed-point
 * math only (no FPU/SSE, no heap, no kernel-only headers), so both the
 * bare-metal x86_64 kernel (`hda.cpp`) and hosted Clang-18 ASan+UBSan /
 * MSVC `/W4 /WX` tests exercise the exact same implementation.
 *
 * References:
 *   - Intel HDA Spec rev 1.0a + ECN HDA034-A2 (Digital Display Audio):
 *     ELD v2 memory structure (§7.3.3.36 / §7.3.4.12), Digital Converter
 *     Control (§7.3.3.9), DIP InfoFrame (§7.3.3.37), ASP Channel Mapping
 *     (§7.3.3.39 / §7.3.3.42), Pin Sense PD+ELDV (§7.3.3.15).
 *   - CEA-861-D/G: Short Audio Descriptors (§7.5.2), Audio InfoFrame (§6.6).
 */

namespace duetos::drivers::audio::hda
{

// ---------------------------------------------------------------------------
// HDA HDMI/DP verb & bitfield constants (HDA 1.0a + ECN HDA034-A2).
// ---------------------------------------------------------------------------

inline constexpr u32 kHdaVerbSetUnsolEnable = 0x708u;
inline constexpr u32 kHdaVerbGetUnsolEnable = 0xF08u;
inline constexpr u32 kHdaVerbSetDigiConvert1 = 0x70Du;
inline constexpr u32 kHdaVerbGetDigiConvert1 = 0xF0Du;
inline constexpr u32 kHdaVerbSetDigiConvert2 = 0x70Eu;
inline constexpr u32 kHdaVerbSetDigiConvert3 = 0x73Eu;
inline constexpr u32 kHdaVerbSetConverterChanCount = 0x72Du;
inline constexpr u32 kHdaVerbGetConverterChanCount = 0xF2Du;
inline constexpr u32 kHdaVerbGetHdmiDipSize = 0xF2Eu;
inline constexpr u32 kHdaVerbGetHdmiEldData = 0xF2Fu;
inline constexpr u32 kHdaVerbSetHdmiDipIndex = 0x730u;
inline constexpr u32 kHdaVerbSetHdmiDipData = 0x731u;
inline constexpr u32 kHdaVerbSetHdmiDipXmit = 0x732u;
inline constexpr u32 kHdaVerbGetHdmiDipXmit = 0xF32u;
inline constexpr u32 kHdaVerbSetHdmiChanSlot = 0x734u;
inline constexpr u32 kHdaVerbGetHdmiChanSlot = 0xF34u;

// GET_HDMI_DIP_SIZE (verb 0xF2E) selector bits.
inline constexpr u8 kHdaDipSizeInfoFrame = 0x00u;
inline constexpr u8 kHdaDipSizeEldBuffer = 0x08u;

// SET_HDMI_DIP_XMIT (verb 0x732) transmission control modes.
inline constexpr u8 kHdaDipXmitDisable = 0x00u;
inline constexpr u8 kHdaDipXmitOnce = 0x80u;
inline constexpr u8 kHdaDipXmitBestEffort = 0xC0u;

// SET_DIGI_CONVERT_1 (verb 0x70D) bit flags (§7.3.3.9).
inline constexpr u8 kHdaDig1Digen = 1u << 0u;    // Digital Enable
inline constexpr u8 kHdaDig1V = 1u << 1u;        // Validity flag
inline constexpr u8 kHdaDig1Vcfg = 1u << 2u;     // Validity Config
inline constexpr u8 kHdaDig1Pre = 1u << 3u;      // Pre-emphasis
inline constexpr u8 kHdaDig1Copy = 1u << 4u;     // Copyright asserted
inline constexpr u8 kHdaDig1NonAudio = 1u << 5u; // Non-PCM (AC-3/DTS/compressed)
inline constexpr u8 kHdaDig1Pro = 1u << 6u;      // Professional mode (AES/EBU)
inline constexpr u8 kHdaDig1Level = 1u << 7u;    // Generation Level

// SET_DIGI_CONVERT_2 (verb 0x70E) & SET_DIGI_CONVERT_3 (verb 0x73E) flags.
inline constexpr u8 kHdaDig2CcMask = 0x7Fu;  // 7-bit Category Code
inline constexpr u8 kHdaDig2Kae = 1u << 7u;  // Keep-Alive Enable (byte 1)
inline constexpr u8 kHdaDig3IctMask = 0x0Fu; // IEC 60958-3 Content Type
inline constexpr u8 kHdaDig3Kae = 1u << 7u;  // Keep-Alive Enable (ECN DIG3)

// GET_PIN_SENSE (verb 0xF09) bits for Digital Display (HDMI/DP) pin widgets.
inline constexpr u32 kHdaPinSensePdBit = 1u << 31u;   // Presence Detect
inline constexpr u32 kHdaPinSenseEldvBit = 1u << 30u; // ELD Valid
// GET_HDMI_ELD_DATA (verb 0xF2F) bit 31 indicates valid ELD byte readback.
inline constexpr u32 kHdaEldDataValidBit = 1u << 31u;

// RIRB response-extended (high dword) flags (HDA spec §3.6.3).
inline constexpr u32 kHdaRirbExCodecMask = 0x0Fu;
inline constexpr u32 kHdaRirbExUnsolBit = 1u << 4u;

// SET_UNSOLICITED_ENABLE (verb 0x708) payload bits (§7.3.3.14).
inline constexpr u8 kHdaUnsolEnableBit = 0x80u;
inline constexpr u8 kHdaUnsolTagMask = 0x3Fu;

// ---------------------------------------------------------------------------
// ELD (EDID-Like Data) v2 parser types & constants.
// ---------------------------------------------------------------------------

inline constexpr u8 kHdaEldVersionV2 = 0x02u;
inline constexpr u32 kHdaEldHeaderBytes = 4u;
inline constexpr u32 kHdaEldMinBaselineBytes = 16u;
inline constexpr u32 kHdaEldMinTotalBytes = kHdaEldHeaderBytes + kHdaEldMinBaselineBytes;
inline constexpr u32 kHdaEldMaxMonitorNameLen = 16u;
inline constexpr u32 kHdaEldMaxSads = 15u;

// CEA-861 Short Audio Descriptor (SAD) Audio Format Codes (bits [6:3]).
enum class HdaAudioCodingType : u8
{
    Reserved = 0x00u,
    Lpcm = 0x01u,
    Ac3 = 0x02u,
    Mpeg1 = 0x03u,
    Mp3 = 0x04u,
    Mpeg2 = 0x05u,
    AacLc = 0x06u,
    Dts = 0x07u,
    Atrac = 0x08u,
    Dsd = 0x09u,
    EAc3 = 0x0Au,
    DtsHd = 0x0Bu,
    TrueHd = 0x0Cu, // MAT / MLP / Dolby TrueHD
    Dst = 0x0Du,
    WmaPro = 0x0Eu,
    Extension = 0x0Fu,
};

// ELD Connection Type (byte 5, bits [3:2]).
enum class HdaEldConnType : u8
{
    Hdmi = 0x00u,
    DisplayPort = 0x01u,
};

// CEA-861 SAD sample-rate bitmask (SAD byte 1, bits [6:0]).
inline constexpr u8 kHdaSadRate32k = 1u << 0u;
inline constexpr u8 kHdaSadRate44k1 = 1u << 1u;
inline constexpr u8 kHdaSadRate48k = 1u << 2u;
inline constexpr u8 kHdaSadRate88k2 = 1u << 3u;
inline constexpr u8 kHdaSadRate96k = 1u << 4u;
inline constexpr u8 kHdaSadRate176k4 = 1u << 5u;
inline constexpr u8 kHdaSadRate192k = 1u << 6u;

// CEA-861 LPCM SAD bit-depth bitmask (SAD byte 2, bits [2:0]).
inline constexpr u8 kHdaSadLpcm16Bit = 1u << 0u;
inline constexpr u8 kHdaSadLpcm20Bit = 1u << 1u;
inline constexpr u8 kHdaSadLpcm24Bit = 1u << 2u;

// CEA-861 Speaker Allocation Data Block (ELD byte 7) bitmask.
inline constexpr u8 kHdaSpkFlFr = 1u << 0u;
inline constexpr u8 kHdaSpkLfe = 1u << 1u;
inline constexpr u8 kHdaSpkFc = 1u << 2u;
inline constexpr u8 kHdaSpkRlRr = 1u << 3u;
inline constexpr u8 kHdaSpkRc = 1u << 4u;
inline constexpr u8 kHdaSpkFlcFrc = 1u << 5u;
inline constexpr u8 kHdaSpkRlcRrc = 1u << 6u;

struct HdaEldSad
{
    HdaAudioCodingType format;
    u8 max_channels;      // 1..8
    u8 sample_rate_mask;  // kHdaSadRate* bitmask (32k..192k)
    u8 lpcm_bit_mask;     // kHdaSadLpcm* bitmask when format == Lpcm
    u16 max_bitrate_kbps; // byte2 * 8 for compressed formats 2..8
    u8 byte2_raw;         // raw SAD byte 2 (profile/extension flags)
};

struct HdaEldInfo
{
    bool valid;
    u8 eld_ver;
    u8 baseline_eld_len_dwords;
    u8 cea_edid_ver;
    u8 monitor_name_len;
    char monitor_name[kHdaEldMaxMonitorNameLen + 1u]; // NUL-terminated
    HdaEldConnType conn_type;
    bool supports_ai;
    bool hdcp;
    u8 aud_synch_delay_raw; // raw ELD byte 6 (units of 2 ms, 0..250 valid)
    u16 aud_synch_delay_ms; // 0..500 ms (0 if unknown/reserved)
    u8 speaker_alloc_block; // CEA-861 FLR speaker mask
    u64 port_id;
    u16 manufacture_id;
    u16 product_id;
    u8 sad_count;
    HdaEldSad sads[kHdaEldMaxSads];
};

/// Parse and validate an HDA ELD v2 memory blob fail-closed with zero OOB reads.
/// Rejects null pointers, truncated buffers, non-v2 ELD versions, invalid
/// baseline length, `monitor_name_len > 16`, reserved connection types,
/// truncated SAD lists, and malformed SAD coding types.
bool HdaParseEld(const u8* buf, u32 len, HdaEldInfo* out);

/// Map a sample rate in Hz (32000..192000) to its `kHdaSadRate*` mask bit,
/// or 0 if unsupported by CEA-861 SADs.
u8 HdaSampleRateToSadBit(u32 sample_rate_hz);

/// True iff `eld` advertises an LPCM SAD supporting `(rate_hz, channels, bits)`.
bool HdaEldSupportsLpcm(const HdaEldInfo& eld, u32 sample_rate_hz, u8 channels, u8 bits_per_sample);

/// Highest LPCM channel count advertised across all LPCM SADs in `eld` (0 if none).
u8 HdaEldMaxLpcmChannels(const HdaEldInfo& eld);

/// True iff `eld` advertises at least one SAD matching `format`.
bool HdaEldSupportsFormat(const HdaEldInfo& eld, HdaAudioCodingType format);

/// Pick the best LPCM sample rate supported by `eld`, preferring `preferred_hz`
/// (default 48000 Hz), then 48000, 44100, 96000, 192000, 88200, 176400, 32000.
u32 HdaEldBestLpcmRate(const HdaEldInfo& eld, u32 preferred_hz = 48000u);

// ---------------------------------------------------------------------------
// Digital Converter, Audio InfoFrame (DIP), Channel Slot & Unsol Builders.
// ---------------------------------------------------------------------------

/// Encode 32-bit HDA 12-bit-verb / 8-bit-data command word (HDA spec §7.3.1).
inline constexpr u32 HdaBuildVerb(u8 codec, u8 node, u32 verb12, u8 data8)
{
    return (static_cast<u32>(codec & 0x0Fu) << 28u) | (static_cast<u32>(node) << 20u) | ((verb12 & 0xFFFu) << 8u) |
           static_cast<u32>(data8);
}

/// Encode `SET_DIGI_CONVERT_1` (verb `0x70D`) 8-bit payload.
inline constexpr u8 HdaEncodeDigCvt1(bool digen, bool non_audio = false, bool pro = false, bool validity = false,
                                     bool vcfg = false, bool pre_emphasis = false, bool copy = false,
                                     bool level = false)
{
    u8 v = 0u;
    if (digen)
        v = static_cast<u8>(v | kHdaDig1Digen);
    if (validity)
        v = static_cast<u8>(v | kHdaDig1V);
    if (vcfg)
        v = static_cast<u8>(v | kHdaDig1Vcfg);
    if (pre_emphasis)
        v = static_cast<u8>(v | kHdaDig1Pre);
    if (copy)
        v = static_cast<u8>(v | kHdaDig1Copy);
    if (non_audio)
        v = static_cast<u8>(v | kHdaDig1NonAudio);
    if (pro)
        v = static_cast<u8>(v | kHdaDig1Pro);
    if (level)
        v = static_cast<u8>(v | kHdaDig1Level);
    return v;
}

/// Encode `SET_DIGI_CONVERT_2` (verb `0x70E`) 8-bit payload:
/// bits `[6:0]` = Category Code, bit `7` = Keep-Alive Enable (`KAE`).
inline constexpr u8 HdaEncodeDigCvt2(u8 category_code, bool keep_alive_enable = false)
{
    u8 v = static_cast<u8>(category_code & kHdaDig2CcMask);
    if (keep_alive_enable)
        v = static_cast<u8>(v | kHdaDig2Kae);
    return v;
}

/// Encode `SET_DIGI_CONVERT_3` (verb `0x73E`) 8-bit payload (HDA ECN):
/// bits `[3:0]` = IEC 60958-3 Content Type (`ICT`), bit `7` = Keep-Alive Enable.
inline constexpr u8 HdaEncodeDigCvt3(bool keep_alive_enable, u8 content_type = 0u)
{
    u8 v = static_cast<u8>(content_type & kHdaDig3IctMask);
    if (keep_alive_enable)
        v = static_cast<u8>(v | kHdaDig3Kae);
    return v;
}

// CEA-861 Audio InfoFrame constants (Type 0x84, Version 1, Payload Length 10).
inline constexpr u8 kHdaAudioInfoFrameType = 0x84u;
inline constexpr u8 kHdaAudioInfoFrameVersion = 0x01u;
inline constexpr u8 kHdaAudioInfoFramePayloadLen = 10u;
inline constexpr u32 kHdaAudioInfoFrameBytes = 14u; // HB0..HB2 (3) + PB0 checksum (1) + PB1..PB10 (10)

// Standard CEA-861 Channel/Speaker Allocation (CA) codes (Table 28).
inline constexpr u8 kHdaCeaCaStereo2_0 = 0x00u;   // FL, FR
inline constexpr u8 kHdaCeaCaSurround5_1 = 0x0Bu; // FL, FR, LFE, FC, RL, RR
inline constexpr u8 kHdaCeaCaSurround7_1 = 0x13u; // FL, FR, LFE, FC, RL, RR, RLC, RRC

/// Channel layouts supported by channel-slot mapping and InfoFrame CA helpers.
enum class HdaChannelLayout : u8
{
    Stereo2_0 = 0,
    Surround5_1 = 1,
    Surround7_1 = 2,
};

struct HdaAudioInfoFrameParams
{
    u8 channels;         // 0 = refer to stream header, or 2..8
    u8 speaker_alloc_ca; // CEA-861 CA byte (0x00=2.0, 0x0B=5.1, 0x13=7.1)
    u8 coding_type;      // 0 = refer to stream header (required by HDMI)
    u8 sample_freq_code; // 0 = refer to stream header (1=32k .. 7=192k)
    u8 sample_size_code; // 0 = refer to stream header (1=16b, 2=20b, 3=24b)
    bool downmix_inhibit;
    u8 level_shift_db; // 0..15 dB
    u8 lfe_playback_level;
};

/// Default CEA-861 Speaker Allocation CA byte for a channel count (2 -> 0x00,
/// 6 -> 0x0B, 8 -> 0x13).
u8 HdaDefaultSpeakerAllocationCa(u8 channels);

/// Build a 14-byte HDMI CEA-861 Audio InfoFrame (`HB0=0x84`, `HB1=0x01`,
/// `HB2=0x0A`, `PB0=checksum`, `PB1..PB10`) into `out_buf[0..13]`.
/// Returns `kHdaAudioInfoFrameBytes` (14) on success, or 0 on invalid arguments.
u32 HdaBuildAudioInfoFrame(const HdaAudioInfoFrameParams& params, u8* out_buf, u32 out_cap);

/// Verify a 14-byte CEA-861 Audio InfoFrame header (`0x84`, `0x01`, `0x0A`) and
/// modulo-256 checksum across all 14 bytes.
bool HdaVerifyAudioInfoFrameChecksum(const u8* frame, u32 len);

/// Encode one `SET_HDMI_CHAN_SLOT` (verb `0x734`) payload byte:
/// bits `[7:4]` = converter channel index (0..7, or `0xF` = silent/unmapped),
/// bits `[3:0]` = HDMI/DP ASP slot index (0..7).
inline constexpr u8 HdaEncodeChannelSlotByte(u8 converter_channel, u8 hdmi_asp_slot)
{
    return static_cast<u8>(((converter_channel & 0x0Fu) << 4u) | (hdmi_asp_slot & 0x0Fu));
}

/// Populate the 8 `SET_HDMI_CHAN_SLOT` (`0x734`) payload bytes for 2.0, 5.1,
/// or 7.1 PCM-to-CEA speaker slot mapping (handling the SMPTE FC/LFE swap on
/// 5.1/7.1 and marking unused slots with `0xF` in the upper nibble).
/// Returns 8 on success, or 0 on null pointer / invalid layout.
u32 HdaEncodeChannelSlotMap(HdaChannelLayout layout, u8* out_payloads, u32 cap);

/// Build 8 full 32-bit `SET_HDMI_CHAN_SLOT` (`0x734`) HDA verb words targeting
/// `(codec, pin_node)` for `layout`. Returns 8 on success, or 0 on error.
u32 HdaBuildChannelSlotMapVerbs(u8 codec, u8 pin_node, HdaChannelLayout layout, u32* out_verbs, u32 cap);

/// Pin-sense decoded status from `GET_PIN_SENSE` (`0xF09`).
struct HdaPinSenseStatus
{
    bool presence_detect; // bit 31 (PD)
    bool eld_valid;       // bit 30 (ELDV, digital display pins only)
    bool impedance_valid; // true for analog pins when bits[30:0] != 0
    u32 impedance_raw;    // bits[30:0] for analog pins, 0 for digital
};

/// Decode `GET_PIN_SENSE` (`0xF09`) response for digital (HDMI/DP: PD + ELDV)
/// or analog (PD + impedance) pin widgets.
inline constexpr HdaPinSenseStatus HdaDecodePinSense(u32 raw_sense, bool is_digital_pin)
{
    HdaPinSenseStatus st{};
    st.presence_detect = (raw_sense & kHdaPinSensePdBit) != 0u;
    if (is_digital_pin)
    {
        st.eld_valid = (raw_sense & kHdaPinSenseEldvBit) != 0u;
        st.impedance_valid = false;
        st.impedance_raw = 0u;
    }
    else
    {
        st.eld_valid = false;
        st.impedance_raw = raw_sense & 0x7FFFFFFFu;
        st.impedance_valid = (st.impedance_raw != 0u);
    }
    return st;
}

/// Decoded RIRB unsolicited response entry (HDA spec §3.6.3 / §7.3.3.14).
struct HdaUnsolResponse
{
    bool is_unsolicited; // RIRB resp_ex bit 4
    u8 codec_addr;       // RIRB resp_ex bits [3:0]
    u8 tag;              // resp_lo bits [31:26] (6-bit unsol tag)
    bool pd_flag;        // resp_lo bit 0 (digital jack PD hint)
    bool eldv_flag;      // resp_lo bit 1 (digital jack ELDV hint)
    u32 raw_payload;     // full resp_lo
};

/// Decode a 64-bit RIRB entry (`resp_lo`, `resp_ex`) for unsolicited PD/ELDV
/// hot-plug events.
inline constexpr HdaUnsolResponse HdaDecodeRirbUnsol(u32 resp_lo, u32 resp_ex)
{
    HdaUnsolResponse u{};
    u.is_unsolicited = (resp_ex & kHdaRirbExUnsolBit) != 0u;
    u.codec_addr = static_cast<u8>(resp_ex & kHdaRirbExCodecMask);
    u.tag = static_cast<u8>((resp_lo >> 26u) & kHdaUnsolTagMask);
    u.pd_flag = (resp_lo & 0x01u) != 0u;
    u.eldv_flag = (resp_lo & 0x02u) != 0u;
    u.raw_payload = resp_lo;
    return u;
}

/// Encode `SET_UNSOLICITED_ENABLE` (`0x708`) 8-bit payload.
inline constexpr u8 HdaEncodeUnsolEnable(bool enable, u8 tag)
{
    const u8 t = static_cast<u8>(tag & kHdaUnsolTagMask);
    return enable ? static_cast<u8>(kHdaUnsolEnableBit | t) : t;
}

// ---------------------------------------------------------------------------
// Freestanding Multi-Format PCM Converter, Channel Downmixer, & Resampler.
// ---------------------------------------------------------------------------

inline constexpr u32 kPcmMaxChannels = 8u;

enum class PcmSampleFormat : u8
{
    S16Le = 0,   // Signed 16-bit little-endian (2 bytes/sample)
    S24_3Le = 1, // Signed 24-bit packed little-endian (3 bytes/sample)
    S32Le = 2,   // Signed 32-bit little-endian (4 bytes/sample)
};

enum class PcmResampleMode : u8
{
    Linear = 0,
    Hermite = 1, // 4-point Catmull-Rom cubic Hermite (fixed-point)
};

/// Bytes per single channel sample for `fmt` (2, 3, or 4; 0 if invalid).
u32 PcmBytesPerSample(PcmSampleFormat fmt);

/// Read one sample in `fmt` and normalize MSB-aligned into signed 32-bit PCM.
i32 PcmReadSampleS32(const u8* src, PcmSampleFormat fmt);

/// Quantize a normalized signed 32-bit PCM sample into `fmt` with rounding
/// and saturation clamping (zero wraparound, lossless round-trip for S16/S24).
void PcmWriteSampleS32(u8* dst, PcmSampleFormat fmt, i32 sample_s32);

/// Convert `sample_count` scalar samples from `src_fmt` to `dst_fmt`.
/// Returns number of samples converted (0 on null/invalid format).
u32 PcmConvertSamples(const u8* src, PcmSampleFormat src_fmt, u8* dst, PcmSampleFormat dst_fmt, u32 sample_count);

/// Safe clamped multichannel -> stereo downmixer (`S16_LE` interleaved).
/// Supports 1 (mono), 2 (stereo), 6 (5.1: FL,FR,FC,LFE,RL,RR), and
/// 8 (7.1: FL,FR,FC,LFE,RL,RR,SL,SR) input channels using ITU-R BS.775
/// `-3 dB` (`0.7071`) center/surround coefficients and `i64` saturation.
/// Returns stereo frames written (0 on invalid arguments).
u32 PcmDownmixToStereoS16(const i16* src, u8 src_channels, u32 frame_count, i16* dst_stereo, bool include_lfe = false);

/// Safe clamped multichannel -> stereo downmixer (`S32_LE` interleaved).
u32 PcmDownmixToStereoS32(const i32* src, u8 src_channels, u32 frame_count, i32* dst_stereo, bool include_lfe = false);

/// Combined format-converting multichannel -> stereo downmixer.
u32 PcmDownmixFormatToStereo(const u8* src, PcmSampleFormat src_fmt, u8 src_channels, u32 frame_count, u8* dst,
                             PcmSampleFormat dst_fmt, bool include_lfe = false);

/// Streaming fixed-point PCM resampler state (exact rational phase accumulator,
/// 4-frame history ring per channel for seamless linear/Hermite chunking).
struct PcmResamplerState
{
    u32 src_rate_hz;
    u32 dst_rate_hz;
    u8 channels;
    PcmResampleMode mode;
    u64 phase_int;
    u32 phase_rem;
    u32 history_valid;
    i32 history[4][kPcmMaxChannels];
};

/// Initialize (or reset) a `PcmResamplerState`. Validates rates in
/// `[8000, 384000]` Hz and `channels` in `[1, kPcmMaxChannels]`.
bool PcmResamplerInit(PcmResamplerState* st, u32 src_rate_hz, u32 dst_rate_hz, u8 channels,
                      PcmResampleMode mode = PcmResampleMode::Hermite);

/// Resample `src_frames` interleaved frames from `src_fmt` to `dst_fmt`,
/// writing up to `dst_cap_frames` output frames. Updates `*out_src_consumed`
/// (if non-null) with input frames consumed. Returns output frames produced.
u32 PcmResampleProcessFormat(PcmResamplerState* st, const u8* src, PcmSampleFormat src_fmt, u32 src_frames, u8* dst,
                             PcmSampleFormat dst_fmt, u32 dst_cap_frames, u32* out_src_consumed = nullptr);

/// Convenience wrapper resampling interleaved `S16_LE` buffers.
u32 PcmResampleProcessS16(PcmResamplerState* st, const i16* src, u32 src_frames, i16* dst, u32 dst_cap_frames,
                          u32* out_src_consumed = nullptr);

} // namespace duetos::drivers::audio::hda
