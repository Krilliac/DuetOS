#include "drivers/audio/hda_hdmi.h"

namespace duetos::drivers::audio::hda
{

namespace
{

constexpr i64 kS32Min64 = -2147483648LL;
constexpr i64 kS32Max64 = 2147483647LL;
constexpr i64 kS16Min64 = -32768LL;
constexpr i64 kS16Max64 = 32767LL;

// Fixed-point Q15 downmix gains (32768 = 1.0):
//   -3.01 dB = 1/sqrt(2) ≈ 0.70710678 -> 23170 / 32768
//   -6.02 dB = 0.5                    -> 16384 / 32768
constexpr i64 kDownmixUnityQ15 = 32768LL;
constexpr i64 kDownmixMinus3dBQ15 = 23170LL;
constexpr i64 kDownmixMinus6dBQ15 = 16384LL;

void ZeroMem(void* ptr, u32 len)
{
    auto* p = static_cast<u8*>(ptr);
    for (u32 i = 0u; i < len; ++i)
        p[i] = 0u;
}

u16 ReadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | static_cast<u16>(static_cast<u16>(p[1]) << 8u));
}

u32 ReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 ReadLe64(const u8* p)
{
    const u64 lo = static_cast<u64>(ReadLe32(p));
    const u64 hi = static_cast<u64>(ReadLe32(p + 4u));
    return lo | (hi << 32u);
}

i32 ClampS32(i64 v)
{
    if (v < kS32Min64)
        return static_cast<i32>(kS32Min64);
    if (v > kS32Max64)
        return static_cast<i32>(kS32Max64);
    return static_cast<i32>(v);
}

i16 ClampS16(i64 v)
{
    if (v < kS16Min64)
        return static_cast<i16>(kS16Min64);
    if (v > kS16Max64)
        return static_cast<i16>(kS16Max64);
    return static_cast<i16>(v);
}

i64 DivRoundShift15(i64 v)
{
    if (v >= 0LL)
        return (v + 16384LL) / 32768LL;
    return (v - 16384LL) / 32768LL;
}

// Exact arithmetic shift right by `bits` (1..30) avoiding signed overflow.
i64 ArithShiftRight64(i64 v, u32 bits)
{
    const i64 divisor = 1LL << bits;
    if (v >= 0LL)
        return v / divisor;
    // Floor division for negative values (matches two's-complement >>).
    return -(((-v) + (divisor - 1LL)) / divisor);
}

// 4-point Catmull-Rom cubic Hermite interpolation in pure i64 fixed-point.
// `frac_q16` is in [0, 65535] representing t = frac_q16 / 65536 between y1 and y2.
i32 InterpolateHermiteS32(i32 y0_i, i32 y1_i, i32 y2_i, i32 y3_i, u32 frac_q16)
{
    if (frac_q16 == 0u)
        return y1_i;

    const i64 y0 = static_cast<i64>(y0_i);
    const i64 y1 = static_cast<i64>(y1_i);
    const i64 y2 = static_cast<i64>(y2_i);
    const i64 y3 = static_cast<i64>(y3_i);
    const i64 t = static_cast<i64>(frac_q16);

    // 2 * c3 = -y0 + 3*y1 - 3*y2 + y3
    // 2 * c2 = 2*y0 - 5*y1 + 4*y2 - y3
    // 2 * c1 = y2 - y0
    // y(t) = y1 + t * (2*c1 + t * (2*c2 + t * (2*c3))) / 2
    const i64 d3 = -y0 + 3LL * y1 - 3LL * y2 + y3;
    const i64 d2 = 2LL * y0 - 5LL * y1 + 4LL * y2 - y3;
    const i64 d1 = y2 - y0;

    i64 acc = ArithShiftRight64(d3 * t, 16u);
    acc = ArithShiftRight64((acc + d2) * t, 16u);
    acc = ArithShiftRight64((acc + d1) * t, 17u);
    return ClampS32(y1 + acc);
}

i32 InterpolateLinearS32(i32 y1_i, i32 y2_i, u32 frac_q16)
{
    if (frac_q16 == 0u)
        return y1_i;
    const i64 y1 = static_cast<i64>(y1_i);
    const i64 diff = static_cast<i64>(y2_i) - y1;
    const i64 delta = ArithShiftRight64(diff * static_cast<i64>(frac_q16), 16u);
    return ClampS32(y1 + delta);
}

void DownmixFrameS32(const i32* in_ch, u8 src_channels, bool include_lfe, i32* out_l, i32* out_r)
{
    if (src_channels == 1u)
    {
        *out_l = in_ch[0];
        *out_r = in_ch[0];
        return;
    }
    if (src_channels == 2u)
    {
        *out_l = in_ch[0];
        *out_r = in_ch[1];
        return;
    }

    // Standard SMPTE/WAV multichannel order:
    //   5.1: [0=FL, 1=FR, 2=FC, 3=LFE, 4=RL, 5=RR]
    //   7.1: [0=FL, 1=FR, 2=FC, 3=LFE, 4=RL, 5=RR, 6=SL, 7=SR]
    i64 left = static_cast<i64>(in_ch[0]) * kDownmixUnityQ15;
    i64 right = static_cast<i64>(in_ch[1]) * kDownmixUnityQ15;

    if (src_channels >= 3u)
    {
        const i64 fc = static_cast<i64>(in_ch[2]) * kDownmixMinus3dBQ15;
        left += fc;
        right += fc;
    }
    if (src_channels >= 4u && include_lfe)
    {
        const i64 lfe = static_cast<i64>(in_ch[3]) * kDownmixMinus6dBQ15;
        left += lfe;
        right += lfe;
    }
    if (src_channels >= 6u)
    {
        left += static_cast<i64>(in_ch[4]) * kDownmixMinus3dBQ15;
        right += static_cast<i64>(in_ch[5]) * kDownmixMinus3dBQ15;
    }
    if (src_channels >= 8u)
    {
        left += static_cast<i64>(in_ch[6]) * kDownmixMinus3dBQ15;
        right += static_cast<i64>(in_ch[7]) * kDownmixMinus3dBQ15;
    }

    *out_l = ClampS32(DivRoundShift15(left));
    *out_r = ClampS32(DivRoundShift15(right));
}

i32 ReadResampleSourceSample(const PcmResamplerState& st, const u8* src, PcmSampleFormat src_fmt, u32 src_bps,
                             u32 src_frames, i64 frame_idx, u8 ch)
{
    if (frame_idx < 0LL)
    {
        if (st.history_valid == 0u)
        {
            const u32 off = static_cast<u32>(ch) * src_bps;
            return PcmReadSampleS32(src + off, src_fmt);
        }
        // frame_idx == -1 -> history[3], -2 -> history[2], etc.
        const i64 back = -frame_idx;
        const u32 clamped_back =
            (back > static_cast<i64>(st.history_valid)) ? st.history_valid : static_cast<u32>(back);
        const u32 h_idx = 4u - clamped_back;
        return st.history[h_idx][ch];
    }

    const u32 clamped_idx =
        (frame_idx >= static_cast<i64>(src_frames)) ? (src_frames - 1u) : static_cast<u32>(frame_idx);
    const u32 byte_off = (clamped_idx * static_cast<u32>(st.channels) + static_cast<u32>(ch)) * src_bps;
    return PcmReadSampleS32(src + byte_off, src_fmt);
}

void PushHistoryFrame(PcmResamplerState* st, const u8* src, PcmSampleFormat src_fmt, u32 src_bps, u32 frame_idx)
{
    for (u32 slot = 0u; slot < 3u; ++slot)
    {
        for (u8 ch = 0u; ch < st->channels; ++ch)
            st->history[slot][ch] = st->history[slot + 1u][ch];
    }
    for (u8 ch = 0u; ch < st->channels; ++ch)
    {
        const u32 off = (frame_idx * static_cast<u32>(st->channels) + static_cast<u32>(ch)) * src_bps;
        st->history[3][ch] = PcmReadSampleS32(src + off, src_fmt);
    }
    if (st->history_valid < 4u)
        ++st->history_valid;
}

} // namespace

// ---------------------------------------------------------------------------
// ELD v2 Parser.
// ---------------------------------------------------------------------------

bool HdaParseEld(const u8* buf, u32 len, HdaEldInfo* out)
{
    if (out == nullptr)
        return false;
    ZeroMem(out, static_cast<u32>(sizeof(*out)));

    if (buf == nullptr || len < kHdaEldMinTotalBytes)
        return false;

    const u8 eld_ver = static_cast<u8>((buf[0] >> 3u) & 0x1Fu);
    if (eld_ver != kHdaEldVersionV2)
        return false;

    const u8 baseline_dwords = buf[2];
    const u32 baseline_bytes = static_cast<u32>(baseline_dwords) * 4u;
    if (baseline_bytes < kHdaEldMinBaselineBytes)
        return false;

    const u32 baseline_end = kHdaEldHeaderBytes + baseline_bytes;
    if (baseline_end > len)
        return false;

    const u8 cea_edid_ver = static_cast<u8>((buf[4] >> 5u) & 0x07u);
    const u8 mnl = static_cast<u8>(buf[4] & 0x1Fu);
    if (mnl > kHdaEldMaxMonitorNameLen)
        return false;

    const u8 sad_count = static_cast<u8>((buf[5] >> 4u) & 0x0Fu);
    const u8 conn_raw = static_cast<u8>((buf[5] >> 2u) & 0x03u);
    if (conn_raw > static_cast<u8>(HdaEldConnType::DisplayPort))
        return false;

    const u32 sad_offset = kHdaEldMinTotalBytes + static_cast<u32>(mnl);
    const u32 sad_bytes = static_cast<u32>(sad_count) * 3u;
    if (sad_offset + sad_bytes > baseline_end)
        return false;

    out->eld_ver = eld_ver;
    out->baseline_eld_len_dwords = baseline_dwords;
    out->cea_edid_ver = cea_edid_ver;
    out->monitor_name_len = mnl;
    out->conn_type = static_cast<HdaEldConnType>(conn_raw);
    out->supports_ai = ((buf[5] & 0x02u) != 0u);
    out->hdcp = ((buf[5] & 0x01u) != 0u);

    out->aud_synch_delay_raw = buf[6];
    out->aud_synch_delay_ms = (buf[6] <= 0xFAu) ? static_cast<u16>(static_cast<u16>(buf[6]) * 2u) : 0u;
    out->speaker_alloc_block = buf[7];
    out->port_id = ReadLe64(buf + 8u);
    out->manufacture_id = ReadLe16(buf + 16u);
    out->product_id = ReadLe16(buf + 18u);

    for (u8 i = 0u; i < mnl; ++i)
    {
        const u8 ch = buf[kHdaEldMinTotalBytes + i];
        out->monitor_name[i] = static_cast<char>(ch);
    }
    out->monitor_name[mnl] = '\0';

    out->sad_count = sad_count;
    for (u8 i = 0u; i < sad_count; ++i)
    {
        const u8* s = buf + sad_offset + static_cast<u32>(i) * 3u;
        const u8 fmt_code = static_cast<u8>((s[0] >> 3u) & 0x0Fu);
        if (fmt_code == static_cast<u8>(HdaAudioCodingType::Reserved))
        {
            ZeroMem(out, static_cast<u32>(sizeof(*out)));
            return false;
        }

        HdaEldSad& dst = out->sads[i];
        dst.format = static_cast<HdaAudioCodingType>(fmt_code);
        dst.max_channels = static_cast<u8>((s[0] & 0x07u) + 1u);
        dst.sample_rate_mask = static_cast<u8>(s[1] & 0x7Fu);
        dst.byte2_raw = s[2];
        if (dst.format == HdaAudioCodingType::Lpcm)
        {
            dst.lpcm_bit_mask = static_cast<u8>(s[2] & 0x07u);
            dst.max_bitrate_kbps = 0u;
        }
        else if (fmt_code >= static_cast<u8>(HdaAudioCodingType::Ac3) &&
                 fmt_code <= static_cast<u8>(HdaAudioCodingType::Atrac))
        {
            dst.lpcm_bit_mask = 0u;
            dst.max_bitrate_kbps = static_cast<u16>(static_cast<u16>(s[2]) * 8u);
        }
        else
        {
            dst.lpcm_bit_mask = 0u;
            dst.max_bitrate_kbps = 0u;
        }
    }

    out->valid = true;
    return true;
}

u8 HdaSampleRateToSadBit(u32 sample_rate_hz)
{
    switch (sample_rate_hz)
    {
    case 32000u:
        return kHdaSadRate32k;
    case 44100u:
        return kHdaSadRate44k1;
    case 48000u:
        return kHdaSadRate48k;
    case 88200u:
        return kHdaSadRate88k2;
    case 96000u:
        return kHdaSadRate96k;
    case 176400u:
        return kHdaSadRate176k4;
    case 192000u:
        return kHdaSadRate192k;
    default:
        return 0u;
    }
}

bool HdaEldSupportsLpcm(const HdaEldInfo& eld, u32 sample_rate_hz, u8 channels, u8 bits_per_sample)
{
    if (!eld.valid || channels == 0u || channels > 8u)
        return false;
    const u8 rate_bit = HdaSampleRateToSadBit(sample_rate_hz);
    if (rate_bit == 0u)
        return false;

    u8 bit_mask = 0u;
    if (bits_per_sample == 16u)
        bit_mask = kHdaSadLpcm16Bit;
    else if (bits_per_sample == 20u)
        bit_mask = kHdaSadLpcm20Bit;
    else if (bits_per_sample == 24u)
        bit_mask = kHdaSadLpcm24Bit;
    else
        return false;

    for (u8 i = 0u; i < eld.sad_count && i < kHdaEldMaxSads; ++i)
    {
        const HdaEldSad& sad = eld.sads[i];
        if (sad.format != HdaAudioCodingType::Lpcm)
            continue;
        if (sad.max_channels >= channels && (sad.sample_rate_mask & rate_bit) != 0u &&
            (sad.lpcm_bit_mask & bit_mask) != 0u)
        {
            return true;
        }
    }
    return false;
}

u8 HdaEldMaxLpcmChannels(const HdaEldInfo& eld)
{
    if (!eld.valid)
        return 0u;
    u8 best = 0u;
    for (u8 i = 0u; i < eld.sad_count && i < kHdaEldMaxSads; ++i)
    {
        if (eld.sads[i].format == HdaAudioCodingType::Lpcm && eld.sads[i].max_channels > best)
            best = eld.sads[i].max_channels;
    }
    return best;
}

bool HdaEldSupportsFormat(const HdaEldInfo& eld, HdaAudioCodingType format)
{
    if (!eld.valid)
        return false;
    for (u8 i = 0u; i < eld.sad_count && i < kHdaEldMaxSads; ++i)
    {
        if (eld.sads[i].format == format)
            return true;
    }
    return false;
}

u32 HdaEldBestLpcmRate(const HdaEldInfo& eld, u32 preferred_hz)
{
    if (!eld.valid)
        return 0u;
    if (preferred_hz != 0u && HdaEldSupportsLpcm(eld, preferred_hz, 2u, 16u))
        return preferred_hz;

    static constexpr u32 kRates[] = {48000u, 44100u, 96000u, 192000u, 88200u, 176400u, 32000u};
    for (u32 i = 0u; i < sizeof(kRates) / sizeof(kRates[0]); ++i)
    {
        if (HdaEldSupportsLpcm(eld, kRates[i], 2u, 16u))
            return kRates[i];
    }
    // Fall back to any LPCM bit depth if sink advertises only 24-bit LPCM.
    for (u32 i = 0u; i < sizeof(kRates) / sizeof(kRates[0]); ++i)
    {
        if (HdaEldSupportsLpcm(eld, kRates[i], 2u, 24u))
            return kRates[i];
    }
    return 0u;
}

// ---------------------------------------------------------------------------
// CEA-861 Audio InfoFrame & Channel Slot Mapping.
// ---------------------------------------------------------------------------

u8 HdaDefaultSpeakerAllocationCa(u8 channels)
{
    if (channels >= 8u)
        return kHdaCeaCaSurround7_1;
    if (channels >= 6u)
        return kHdaCeaCaSurround5_1;
    if (channels == 4u)
        return 0x08u; // FL, FR, RL, RR
    if (channels == 3u)
        return 0x02u; // FL, FR, FC
    return kHdaCeaCaStereo2_0;
}

u32 HdaBuildAudioInfoFrame(const HdaAudioInfoFrameParams& params, u8* out_buf, u32 out_cap)
{
    if (out_buf == nullptr || out_cap < kHdaAudioInfoFrameBytes)
        return 0u;
    if (params.channels > 8u)
        return 0u;

    ZeroMem(out_buf, kHdaAudioInfoFrameBytes);

    // Header bytes (HB0..HB2).
    out_buf[0] = kHdaAudioInfoFrameType;
    out_buf[1] = kHdaAudioInfoFrameVersion;
    out_buf[2] = kHdaAudioInfoFramePayloadLen;

    // PB1: CT[7:4] | 0 | CC[2:0] (CC = channels - 1 when channels >= 2, else 0).
    const u8 cc = (params.channels >= 2u) ? static_cast<u8>((params.channels - 1u) & 0x07u) : 0u;
    const u8 ct = static_cast<u8>((params.coding_type & 0x0Fu) << 4u);
    out_buf[4] = static_cast<u8>(ct | cc);

    // PB2: 000 | SF[4:2] | SS[1:0].
    const u8 sf = static_cast<u8>((params.sample_freq_code & 0x07u) << 2u);
    const u8 ss = static_cast<u8>(params.sample_size_code & 0x03u);
    out_buf[5] = static_cast<u8>(sf | ss);

    // PB3: Reserved (0).
    out_buf[6] = 0u;

    // PB4: Channel/Speaker Allocation CA byte.
    out_buf[7] = params.speaker_alloc_ca;

    // PB5: DM_INH[7] | LSV[6:3] | 0 | LFEPBL[1:0].
    const u8 dm_inh = params.downmix_inhibit ? 0x80u : 0x00u;
    const u8 lsv = static_cast<u8>((params.level_shift_db & 0x0Fu) << 3u);
    const u8 lfe = static_cast<u8>(params.lfe_playback_level & 0x03u);
    out_buf[8] = static_cast<u8>(dm_inh | lsv | lfe);

    // PB0 (byte 3): Checksum so sum(out_buf[0..13]) mod 256 == 0.
    u32 sum = 0u;
    for (u32 i = 0u; i < kHdaAudioInfoFrameBytes; ++i)
        sum += static_cast<u32>(out_buf[i]);
    out_buf[3] = static_cast<u8>((256u - (sum & 0xFFu)) & 0xFFu);

    return kHdaAudioInfoFrameBytes;
}

bool HdaVerifyAudioInfoFrameChecksum(const u8* frame, u32 len)
{
    if (frame == nullptr || len < kHdaAudioInfoFrameBytes)
        return false;
    if (frame[0] != kHdaAudioInfoFrameType || frame[1] != kHdaAudioInfoFrameVersion ||
        frame[2] != kHdaAudioInfoFramePayloadLen)
    {
        return false;
    }
    u32 sum = 0u;
    for (u32 i = 0u; i < kHdaAudioInfoFrameBytes; ++i)
        sum += static_cast<u32>(frame[i]);
    return (sum & 0xFFu) == 0u;
}

u32 HdaEncodeChannelSlotMap(HdaChannelLayout layout, u8* out_payloads, u32 cap)
{
    if (out_payloads == nullptr || cap < 8u)
        return 0u;

    // Map PCM converter channels to CEA-861 HDMI/DP ASP slots (0..7).
    // Standard WAV/SMPTE PCM channel indices:
    //   0=FL, 1=FR, 2=FC, 3=LFE, 4=RL, 5=RR, 6=RLC/SL, 7=RRC/SR
    // Standard CEA-861 CA=0x0B (5.1) & CA=0x13 (7.1) ASP slot indices:
    //   0=FL, 1=FR, 2=LFE, 3=FC, 4=RL, 5=RR, 6=RLC, 7=RRC
    // Unused slots are explicitly silenced with converter channel 0xF.
    switch (layout)
    {
    case HdaChannelLayout::Stereo2_0:
        out_payloads[0] = HdaEncodeChannelSlotByte(0u, 0u);
        out_payloads[1] = HdaEncodeChannelSlotByte(1u, 1u);
        out_payloads[2] = HdaEncodeChannelSlotByte(0x0Fu, 2u);
        out_payloads[3] = HdaEncodeChannelSlotByte(0x0Fu, 3u);
        out_payloads[4] = HdaEncodeChannelSlotByte(0x0Fu, 4u);
        out_payloads[5] = HdaEncodeChannelSlotByte(0x0Fu, 5u);
        out_payloads[6] = HdaEncodeChannelSlotByte(0x0Fu, 6u);
        out_payloads[7] = HdaEncodeChannelSlotByte(0x0Fu, 7u);
        return 8u;
    case HdaChannelLayout::Surround5_1:
        out_payloads[0] = HdaEncodeChannelSlotByte(0u, 0u); // FL -> slot 0
        out_payloads[1] = HdaEncodeChannelSlotByte(1u, 1u); // FR -> slot 1
        out_payloads[2] = HdaEncodeChannelSlotByte(3u, 2u); // LFE -> slot 2
        out_payloads[3] = HdaEncodeChannelSlotByte(2u, 3u); // FC -> slot 3
        out_payloads[4] = HdaEncodeChannelSlotByte(4u, 4u); // RL -> slot 4
        out_payloads[5] = HdaEncodeChannelSlotByte(5u, 5u); // RR -> slot 5
        out_payloads[6] = HdaEncodeChannelSlotByte(0x0Fu, 6u);
        out_payloads[7] = HdaEncodeChannelSlotByte(0x0Fu, 7u);
        return 8u;
    case HdaChannelLayout::Surround7_1:
        out_payloads[0] = HdaEncodeChannelSlotByte(0u, 0u); // FL -> slot 0
        out_payloads[1] = HdaEncodeChannelSlotByte(1u, 1u); // FR -> slot 1
        out_payloads[2] = HdaEncodeChannelSlotByte(3u, 2u); // LFE -> slot 2
        out_payloads[3] = HdaEncodeChannelSlotByte(2u, 3u); // FC -> slot 3
        out_payloads[4] = HdaEncodeChannelSlotByte(4u, 4u); // RL -> slot 4
        out_payloads[5] = HdaEncodeChannelSlotByte(5u, 5u); // RR -> slot 5
        out_payloads[6] = HdaEncodeChannelSlotByte(6u, 6u); // RLC -> slot 6
        out_payloads[7] = HdaEncodeChannelSlotByte(7u, 7u); // RRC -> slot 7
        return 8u;
    }
    return 0u;
}

u32 HdaBuildChannelSlotMapVerbs(u8 codec, u8 pin_node, HdaChannelLayout layout, u32* out_verbs, u32 cap)
{
    if (out_verbs == nullptr || cap < 8u || codec >= 15u || pin_node == 0u)
        return 0u;

    u8 payloads[8] = {};
    const u32 n = HdaEncodeChannelSlotMap(layout, payloads, 8u);
    if (n != 8u)
        return 0u;

    for (u32 i = 0u; i < 8u; ++i)
        out_verbs[i] = HdaBuildVerb(codec, pin_node, kHdaVerbSetHdmiChanSlot, payloads[i]);
    return 8u;
}

// ---------------------------------------------------------------------------
// Freestanding Multi-Format PCM Converter, Downmixer, & Resampler.
// ---------------------------------------------------------------------------

u32 PcmBytesPerSample(PcmSampleFormat fmt)
{
    switch (fmt)
    {
    case PcmSampleFormat::S16Le:
        return 2u;
    case PcmSampleFormat::S24_3Le:
        return 3u;
    case PcmSampleFormat::S32Le:
        return 4u;
    }
    return 0u;
}

i32 PcmReadSampleS32(const u8* src, PcmSampleFormat fmt)
{
    if (src == nullptr)
        return 0;
    switch (fmt)
    {
    case PcmSampleFormat::S16Le:
    {
        const u32 raw16 = static_cast<u32>(src[0]) | (static_cast<u32>(src[1]) << 8u);
        return static_cast<i32>(raw16 << 16u);
    }
    case PcmSampleFormat::S24_3Le:
    {
        const u32 raw24 =
            static_cast<u32>(src[0]) | (static_cast<u32>(src[1]) << 8u) | (static_cast<u32>(src[2]) << 16u);
        return static_cast<i32>(raw24 << 8u);
    }
    case PcmSampleFormat::S32Le:
        return static_cast<i32>(ReadLe32(src));
    }
    return 0;
}

void PcmWriteSampleS32(u8* dst, PcmSampleFormat fmt, i32 sample_s32)
{
    if (dst == nullptr)
        return;
    switch (fmt)
    {
    case PcmSampleFormat::S16Le:
    {
        const i32 rounded = ClampS32(static_cast<i64>(sample_s32) + 0x8000LL);
        const u16 v16 = static_cast<u16>(static_cast<u32>(rounded) >> 16u);
        dst[0] = static_cast<u8>(v16 & 0xFFu);
        dst[1] = static_cast<u8>((v16 >> 8u) & 0xFFu);
        return;
    }
    case PcmSampleFormat::S24_3Le:
    {
        const i32 rounded = ClampS32(static_cast<i64>(sample_s32) + 0x80LL);
        const u32 v24 = static_cast<u32>(rounded) >> 8u;
        dst[0] = static_cast<u8>(v24 & 0xFFu);
        dst[1] = static_cast<u8>((v24 >> 8u) & 0xFFu);
        dst[2] = static_cast<u8>((v24 >> 16u) & 0xFFu);
        return;
    }
    case PcmSampleFormat::S32Le:
    {
        const u32 v32 = static_cast<u32>(sample_s32);
        dst[0] = static_cast<u8>(v32 & 0xFFu);
        dst[1] = static_cast<u8>((v32 >> 8u) & 0xFFu);
        dst[2] = static_cast<u8>((v32 >> 16u) & 0xFFu);
        dst[3] = static_cast<u8>((v32 >> 24u) & 0xFFu);
        return;
    }
    }
}

u32 PcmConvertSamples(const u8* src, PcmSampleFormat src_fmt, u8* dst, PcmSampleFormat dst_fmt, u32 sample_count)
{
    const u32 src_bps = PcmBytesPerSample(src_fmt);
    const u32 dst_bps = PcmBytesPerSample(dst_fmt);
    if (src == nullptr || dst == nullptr || src_bps == 0u || dst_bps == 0u)
        return 0u;

    for (u32 i = 0u; i < sample_count; ++i)
    {
        const i32 s32 = PcmReadSampleS32(src + i * src_bps, src_fmt);
        PcmWriteSampleS32(dst + i * dst_bps, dst_fmt, s32);
    }
    return sample_count;
}

u32 PcmDownmixToStereoS16(const i16* src, u8 src_channels, u32 frame_count, i16* dst_stereo, bool include_lfe)
{
    if (src == nullptr || dst_stereo == nullptr || src_channels == 0u || src_channels > kPcmMaxChannels)
        return 0u;

    for (u32 f = 0u; f < frame_count; ++f)
    {
        const i16* in_frame = src + f * static_cast<u32>(src_channels);
        if (src_channels == 1u)
        {
            dst_stereo[f * 2u + 0u] = in_frame[0];
            dst_stereo[f * 2u + 1u] = in_frame[0];
            continue;
        }
        if (src_channels == 2u)
        {
            dst_stereo[f * 2u + 0u] = in_frame[0];
            dst_stereo[f * 2u + 1u] = in_frame[1];
            continue;
        }

        i64 left = static_cast<i64>(in_frame[0]) * kDownmixUnityQ15;
        i64 right = static_cast<i64>(in_frame[1]) * kDownmixUnityQ15;
        if (src_channels >= 3u)
        {
            const i64 fc = static_cast<i64>(in_frame[2]) * kDownmixMinus3dBQ15;
            left += fc;
            right += fc;
        }
        if (src_channels >= 4u && include_lfe)
        {
            const i64 lfe = static_cast<i64>(in_frame[3]) * kDownmixMinus6dBQ15;
            left += lfe;
            right += lfe;
        }
        if (src_channels >= 6u)
        {
            left += static_cast<i64>(in_frame[4]) * kDownmixMinus3dBQ15;
            right += static_cast<i64>(in_frame[5]) * kDownmixMinus3dBQ15;
        }
        if (src_channels >= 8u)
        {
            left += static_cast<i64>(in_frame[6]) * kDownmixMinus3dBQ15;
            right += static_cast<i64>(in_frame[7]) * kDownmixMinus3dBQ15;
        }
        dst_stereo[f * 2u + 0u] = ClampS16(DivRoundShift15(left));
        dst_stereo[f * 2u + 1u] = ClampS16(DivRoundShift15(right));
    }
    return frame_count;
}

u32 PcmDownmixToStereoS32(const i32* src, u8 src_channels, u32 frame_count, i32* dst_stereo, bool include_lfe)
{
    if (src == nullptr || dst_stereo == nullptr || src_channels == 0u || src_channels > kPcmMaxChannels)
        return 0u;

    for (u32 f = 0u; f < frame_count; ++f)
    {
        const i32* in_frame = src + f * static_cast<u32>(src_channels);
        i32 out_l = 0;
        i32 out_r = 0;
        DownmixFrameS32(in_frame, src_channels, include_lfe, &out_l, &out_r);
        dst_stereo[f * 2u + 0u] = out_l;
        dst_stereo[f * 2u + 1u] = out_r;
    }
    return frame_count;
}

u32 PcmDownmixFormatToStereo(const u8* src, PcmSampleFormat src_fmt, u8 src_channels, u32 frame_count, u8* dst,
                             PcmSampleFormat dst_fmt, bool include_lfe)
{
    const u32 src_bps = PcmBytesPerSample(src_fmt);
    const u32 dst_bps = PcmBytesPerSample(dst_fmt);
    if (src == nullptr || dst == nullptr || src_bps == 0u || dst_bps == 0u || src_channels == 0u ||
        src_channels > kPcmMaxChannels)
    {
        return 0u;
    }

    i32 frame_s32[kPcmMaxChannels] = {};
    for (u32 f = 0u; f < frame_count; ++f)
    {
        const u8* in_ptr = src + f * static_cast<u32>(src_channels) * src_bps;
        for (u8 ch = 0u; ch < src_channels; ++ch)
            frame_s32[ch] = PcmReadSampleS32(in_ptr + static_cast<u32>(ch) * src_bps, src_fmt);

        i32 out_l = 0;
        i32 out_r = 0;
        DownmixFrameS32(frame_s32, src_channels, include_lfe, &out_l, &out_r);

        u8* out_ptr = dst + f * 2u * dst_bps;
        PcmWriteSampleS32(out_ptr, dst_fmt, out_l);
        PcmWriteSampleS32(out_ptr + dst_bps, dst_fmt, out_r);
    }
    return frame_count;
}

bool PcmResamplerInit(PcmResamplerState* st, u32 src_rate_hz, u32 dst_rate_hz, u8 channels, PcmResampleMode mode)
{
    if (st == nullptr)
        return false;
    ZeroMem(st, static_cast<u32>(sizeof(*st)));
    if (src_rate_hz < 8000u || src_rate_hz > 384000u || dst_rate_hz < 8000u || dst_rate_hz > 384000u)
        return false;
    if (channels == 0u || channels > kPcmMaxChannels)
        return false;

    st->src_rate_hz = src_rate_hz;
    st->dst_rate_hz = dst_rate_hz;
    st->channels = channels;
    st->mode = mode;
    return true;
}

u32 PcmResampleProcessFormat(PcmResamplerState* st, const u8* src, PcmSampleFormat src_fmt, u32 src_frames, u8* dst,
                             PcmSampleFormat dst_fmt, u32 dst_cap_frames, u32* out_src_consumed)
{
    if (out_src_consumed != nullptr)
        *out_src_consumed = 0u;
    if (st == nullptr || src == nullptr || dst == nullptr || src_frames == 0u || dst_cap_frames == 0u)
        return 0u;
    if (st->src_rate_hz == 0u || st->dst_rate_hz == 0u || st->channels == 0u || st->channels > kPcmMaxChannels)
        return 0u;

    const u32 src_bps = PcmBytesPerSample(src_fmt);
    const u32 dst_bps = PcmBytesPerSample(dst_fmt);
    if (src_bps == 0u || dst_bps == 0u)
        return 0u;

    u32 out_written = 0u;
    while (out_written < dst_cap_frames && st->phase_int < static_cast<u64>(src_frames))
    {
        const i64 base_idx = static_cast<i64>(st->phase_int);
        const u32 frac_q16 = static_cast<u32>((static_cast<u64>(st->phase_rem) << 16u) / st->dst_rate_hz);

        u8* out_frame = dst + out_written * static_cast<u32>(st->channels) * dst_bps;
        for (u8 ch = 0u; ch < st->channels; ++ch)
        {
            const i32 y1 = ReadResampleSourceSample(*st, src, src_fmt, src_bps, src_frames, base_idx, ch);
            const i32 y2 = ReadResampleSourceSample(*st, src, src_fmt, src_bps, src_frames, base_idx + 1LL, ch);

            i32 sample_out = y1;
            if (st->mode == PcmResampleMode::Hermite)
            {
                const i32 y0 = ReadResampleSourceSample(*st, src, src_fmt, src_bps, src_frames, base_idx - 1LL, ch);
                const i32 y3 = ReadResampleSourceSample(*st, src, src_fmt, src_bps, src_frames, base_idx + 2LL, ch);
                sample_out = InterpolateHermiteS32(y0, y1, y2, y3, frac_q16);
            }
            else
            {
                sample_out = InterpolateLinearS32(y1, y2, frac_q16);
            }
            PcmWriteSampleS32(out_frame + static_cast<u32>(ch) * dst_bps, dst_fmt, sample_out);
        }

        ++out_written;
        const u64 acc = static_cast<u64>(st->phase_rem) + static_cast<u64>(st->src_rate_hz);
        st->phase_int += acc / static_cast<u64>(st->dst_rate_hz);
        st->phase_rem = static_cast<u32>(acc % static_cast<u64>(st->dst_rate_hz));
    }

    const u32 consumed = (st->phase_int >= static_cast<u64>(src_frames)) ? src_frames : static_cast<u32>(st->phase_int);
    if (consumed > 0u)
    {
        const u32 start = (consumed > 4u) ? (consumed - 4u) : 0u;
        for (u32 f = start; f < consumed; ++f)
            PushHistoryFrame(st, src, src_fmt, src_bps, f);
        st->phase_int -= static_cast<u64>(consumed);
    }

    if (out_src_consumed != nullptr)
        *out_src_consumed = consumed;
    return out_written;
}

u32 PcmResampleProcessS16(PcmResamplerState* st, const i16* src, u32 src_frames, i16* dst, u32 dst_cap_frames,
                          u32* out_src_consumed)
{
    return PcmResampleProcessFormat(st, reinterpret_cast<const u8*>(src), PcmSampleFormat::S16Le, src_frames,
                                    reinterpret_cast<u8*>(dst), PcmSampleFormat::S16Le, dst_cap_frames,
                                    out_src_consumed);
}

} // namespace duetos::drivers::audio::hda
