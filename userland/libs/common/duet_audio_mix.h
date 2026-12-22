/*
 * userland/libs/common/duet_audio_mix.h
 *
 * Freestanding pure-C software audio mixing, format conversion, gain/matrix
 * scaling, and linear resampling helpers shared across DuetOS userland audio
 * DLLs (xaudio2_8, mmdevapi, winmm, winmm_32, dsound) and hosted unit tests.
 *
 * Design invariants:
 *   - Zero libc / kernel header dependencies (freestanding C11 and C++23).
 *   - Pure 32/64-bit integer fixed-point DSP (no FPU instructions, no _fltused,
 *     no _ftol2, no 64-bit integer division helpers on i686 PE32).
 *   - Exact IEEE-754 F32 <-> S16LE bit conversion with NaN/Inf/clamp handling.
 */

#ifndef DUETOS_COMMON_DUET_AUDIO_MIX_H
#define DUETOS_COMMON_DUET_AUDIO_MIX_H

#ifdef __cplusplus
extern "C"
{
#endif

#define DUET_AUDIO_FMT_S16 0u
#define DUET_AUDIO_FMT_U8 1u
#define DUET_AUDIO_FMT_S24 2u
#define DUET_AUDIO_FMT_F32 3u
#define DUET_AUDIO_FMT_S32 4u

#define DUET_AUDIO_Q15_UNITY 32768
#define DUET_AUDIO_MAX_CHANNELS 8u
#define DUET_AUDIO_DEFAULT_RATE 48000u

    static inline short duet_audio_sat_s16(int v)
    {
        if (v > 32767)
            return (short)32767;
        if (v < -32768)
            return (short)-32768;
        return (short)v;
    }

    static inline short duet_audio_sat_add_s16(short a, short b)
    {
        return duet_audio_sat_s16((int)a + (int)b);
    }

    /* Scale an integer value by a signed Q15 gain (32768 = 1.0) using 64-bit
 * multiply + shift (no 64-bit division, safe on i686 PE32 /nodefaultlib). */
    static inline int duet_audio_scale_q15_i32(int sample, int gain_q15)
    {
        if (gain_q15 == DUET_AUDIO_Q15_UNITY)
            return sample;
        if (gain_q15 == 0 || sample == 0)
            return 0;
        long long prod = (long long)sample * (long long)gain_q15;
        if (prod >= 0)
            return (int)(prod >> 15);
        return -(int)((-prod) >> 15);
    }

    static inline short duet_audio_scale_q15(short sample, int gain_q15)
    {
        return duet_audio_sat_s16(duet_audio_scale_q15_i32((int)sample, gain_q15));
    }

    /* Convert raw IEEE-754 binary32 bits (normalized [-1.0, +1.0]) to S16LE.
 * NaN -> 0; +/-Inf or |x| >= 1.0 -> +32767 / -32768. Pure integer bit math. */
    static inline short duet_audio_f32_bits_to_s16(unsigned int bits)
    {
        unsigned int sign = bits >> 31;
        unsigned int exp = (bits >> 23) & 0xFFu;
        unsigned int frac = bits & 0x7FFFFFu;
        if (exp == 0xFFu)
        {
            if (frac != 0u)
                return (short)0;                        /* NaN */
            return sign ? (short)-32768 : (short)32767; /* +/-Inf */
        }
        if (exp >= 127u)
            return sign ? (short)-32768 : (short)32767; /* |x| >= 1.0 */
        if (exp < 112u)
            return (short)0;             /* |x| < 2^-15 */
        unsigned int shift = 135u - exp; /* 9..23 */
        unsigned int mant = 0x800000u | frac;
        int mag = (int)(mant >> shift);
        return sign ? (short)(-mag) : (short)mag;
    }

    /* Encode an S16 sample into IEEE-754 binary32 bits in [-1.0, +1.0). */
    static inline unsigned int duet_audio_s16_to_f32_bits(short sample)
    {
        if (sample == 0)
            return 0u;
        if (sample == (short)-32768)
            return 0xBF800000u; /* -1.0f */
        unsigned int sign = (sample < 0) ? 1u : 0u;
        unsigned int mag = (unsigned int)(sample < 0 ? -(int)sample : (int)sample);
        unsigned int msb = 0u;
        for (int b = 14; b >= 0; --b)
        {
            if ((mag & (1u << (unsigned int)b)) != 0u)
            {
                msb = (unsigned int)b;
                break;
            }
        }
        unsigned int exp = 112u + msb;
        unsigned int frac = (mag << (23u - msb)) & 0x7FFFFFu;
        return (sign << 31) | (exp << 23) | frac;
    }

    /* Convert raw IEEE-754 binary32 gain bits to signed Q15 fixed-point
 * (1.0f = 32768, clamped to +/-16.0f = +/-524288). Pure integer bit math. */
    static inline int duet_audio_f32_bits_to_gain_q15(unsigned int bits)
    {
        unsigned int sign = bits >> 31;
        unsigned int exp = (bits >> 23) & 0xFFu;
        unsigned int frac = bits & 0x7FFFFFu;
        if (exp == 0xFFu)
        {
            if (frac != 0u)
                return 0; /* NaN */
            return sign ? -(16 * DUET_AUDIO_Q15_UNITY) : (16 * DUET_AUDIO_Q15_UNITY);
        }
        if (exp < 112u)
            return 0;
        if (exp >= 131u)
            return sign ? -(16 * DUET_AUDIO_Q15_UNITY) : (16 * DUET_AUDIO_Q15_UNITY);
        unsigned int shift = 135u - exp; /* 5..23 */
        unsigned int mant = 0x800000u | frac;
        int mag = (int)(mant >> shift);
        return sign ? -mag : mag;
    }

    static inline int duet_audio_float_to_gain_q15(float v)
    {
        const unsigned char* p = (const unsigned char*)&v;
        unsigned int bits =
            ((unsigned int)p[0]) | ((unsigned int)p[1] << 8) | ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
        return duet_audio_f32_bits_to_gain_q15(bits);
    }

    /* WinMM 16-bit per-channel volume (0x0000..0xFFFF) -> Q15 gain (0..32768). */
    static inline int duet_audio_u16vol_to_q15(unsigned int v16)
    {
        if (v16 >= 0xFFFFu)
            return DUET_AUDIO_Q15_UNITY;
        if (v16 == 0u)
            return 0;
        return (int)((v16 + 1u) >> 1);
    }

    /* DirectSound millibel attenuation (0 = 0 dB .. -10000 = -100 dB) -> Q15 gain.
 * Piecewise-linear interpolation across exact 6 dB halving steps (pure int). */
    static inline int duet_audio_millibel_to_q15(int mb)
    {
        if (mb >= 0)
            return DUET_AUDIO_Q15_UNITY;
        if (mb <= -9600)
            return 0;
        unsigned int atten = (unsigned int)(-mb);
        unsigned int steps = atten / 600u; /* each 600 mB = -6 dB = 1/2 amplitude */
        unsigned int rem = atten % 600u;
        if (steps >= 15u)
            return 0;
        int hi = DUET_AUDIO_Q15_UNITY >> steps;
        int lo = hi >> 1;
        return hi - ((hi - lo) * (int)rem) / 600;
    }

    static inline unsigned int duet_audio_bytes_per_sample(unsigned int fmt)
    {
        switch (fmt)
        {
        case DUET_AUDIO_FMT_U8:
            return 1u;
        case DUET_AUDIO_FMT_S16:
            return 2u;
        case DUET_AUDIO_FMT_S24:
            return 3u;
        case DUET_AUDIO_FMT_F32:
        case DUET_AUDIO_FMT_S32:
            return 4u;
        default:
            return 2u;
        }
    }

    static inline short duet_audio_read_sample_s16(const unsigned char* base, unsigned int sample_idx, unsigned int fmt)
    {
        switch (fmt)
        {
        case DUET_AUDIO_FMT_U8:
        {
            int v = ((int)base[sample_idx] - 128) * 256;
            return duet_audio_sat_s16(v);
        }
        case DUET_AUDIO_FMT_S16:
        {
            const unsigned char* p = base + sample_idx * 2u;
            unsigned int u = (unsigned int)p[0] | ((unsigned int)p[1] << 8);
            return (short)(unsigned short)u;
        }
        case DUET_AUDIO_FMT_S24:
        {
            /* 24-bit signed LE [b0, b1, b2]: top 16 bits are [b1, b2]. */
            const unsigned char* p = base + sample_idx * 3u;
            unsigned int u = (unsigned int)p[1] | ((unsigned int)p[2] << 8);
            return (short)(unsigned short)u;
        }
        case DUET_AUDIO_FMT_F32:
        {
            const unsigned char* p = base + sample_idx * 4u;
            unsigned int bits = (unsigned int)p[0] | ((unsigned int)p[1] << 8) | ((unsigned int)p[2] << 16) |
                                ((unsigned int)p[3] << 24);
            return duet_audio_f32_bits_to_s16(bits);
        }
        case DUET_AUDIO_FMT_S32:
        {
            /* 32-bit signed LE [b0, b1, b2, b3]: top 16 bits are [b2, b3]. */
            const unsigned char* p = base + sample_idx * 4u;
            unsigned int u = (unsigned int)p[2] | ((unsigned int)p[3] << 8);
            return (short)(unsigned short)u;
        }
        default:
            return (short)0;
        }
    }

    static inline void duet_audio_write_sample_from_s16(unsigned char* base, unsigned int sample_idx, unsigned int fmt,
                                                        short s)
    {
        switch (fmt)
        {
        case DUET_AUDIO_FMT_U8:
            base[sample_idx] = (unsigned char)(((int)s / 256) + 128);
            break;
        case DUET_AUDIO_FMT_S16:
        {
            unsigned short u = (unsigned short)s;
            unsigned char* p = base + sample_idx * 2u;
            p[0] = (unsigned char)(u & 0xFFu);
            p[1] = (unsigned char)((u >> 8) & 0xFFu);
            break;
        }
        case DUET_AUDIO_FMT_S24:
        {
            unsigned short u = (unsigned short)s;
            unsigned char* p = base + sample_idx * 3u;
            p[0] = 0u;
            p[1] = (unsigned char)(u & 0xFFu);
            p[2] = (unsigned char)((u >> 8) & 0xFFu);
            break;
        }
        case DUET_AUDIO_FMT_F32:
        {
            unsigned int bits = duet_audio_s16_to_f32_bits(s);
            unsigned char* p = base + sample_idx * 4u;
            p[0] = (unsigned char)(bits & 0xFFu);
            p[1] = (unsigned char)((bits >> 8) & 0xFFu);
            p[2] = (unsigned char)((bits >> 16) & 0xFFu);
            p[3] = (unsigned char)((bits >> 24) & 0xFFu);
            break;
        }
        case DUET_AUDIO_FMT_S32:
        {
            unsigned short u = (unsigned short)s;
            unsigned char* p = base + sample_idx * 4u;
            p[0] = 0u;
            p[1] = 0u;
            p[2] = (unsigned char)(u & 0xFFu);
            p[3] = (unsigned char)((u >> 8) & 0xFFu);
            break;
        }
        default:
            break;
        }
    }

    /* Parse a Windows WAVEFORMATEX (18 bytes) or WAVEFORMATEXTENSIBLE (40 bytes).
 * Returns 1 if parsed cleanly, 0 if wfx is NULL (outputs set to 48k/2ch/S16). */
    static inline int duet_audio_parse_waveformat(const void* wfx, unsigned int* out_fmt, unsigned int* out_ch,
                                                  unsigned int* out_rate, unsigned int* out_bits,
                                                  unsigned int* out_block_align)
    {
        unsigned int fmt = DUET_AUDIO_FMT_S16;
        unsigned int ch = 2u;
        unsigned int rate = DUET_AUDIO_DEFAULT_RATE;
        unsigned int bits = 16u;
        unsigned int align = 4u;

        if (wfx != (const void*)0)
        {
            const unsigned char* w = (const unsigned char*)wfx;
            unsigned int tag = (unsigned int)w[0] | ((unsigned int)w[1] << 8);
            unsigned int w_ch = (unsigned int)w[2] | ((unsigned int)w[3] << 8);
            unsigned int w_rate = (unsigned int)w[4] | ((unsigned int)w[5] << 8) | ((unsigned int)w[6] << 16) |
                                  ((unsigned int)w[7] << 24);
            unsigned int w_bits = (unsigned int)w[14] | ((unsigned int)w[15] << 8);
            unsigned int cb_size = (unsigned int)w[16] | ((unsigned int)w[17] << 8);

            if (w_ch >= 1u && w_ch <= DUET_AUDIO_MAX_CHANNELS)
                ch = w_ch;
            if (w_rate >= 4000u && w_rate <= 192000u)
                rate = w_rate;
            if (w_bits == 8u || w_bits == 16u || w_bits == 24u || w_bits == 32u)
                bits = w_bits;

            unsigned int eff_tag = tag;
            if (tag == 0xFFFEu && cb_size >= 22u)
            {
                /* WAVEFORMATEXTENSIBLE SubFormat Data1 at offset +24:
             * 0x00000001 = KSDATAFORMAT_SUBTYPE_PCM
             * 0x00000003 = KSDATAFORMAT_SUBTYPE_IEEE_FLOAT */
                unsigned int sub_d1 = (unsigned int)w[24] | ((unsigned int)w[25] << 8) | ((unsigned int)w[26] << 16) |
                                      ((unsigned int)w[27] << 24);
                if (sub_d1 == 3u)
                    eff_tag = 3u;
                else if (sub_d1 == 1u)
                    eff_tag = 1u;
            }

            if (eff_tag == 3u && bits == 32u)
                fmt = DUET_AUDIO_FMT_F32;
            else if (bits == 8u)
                fmt = DUET_AUDIO_FMT_U8;
            else if (bits == 24u)
                fmt = DUET_AUDIO_FMT_S24;
            else if (bits == 32u)
                fmt = DUET_AUDIO_FMT_S32;
            else
                fmt = DUET_AUDIO_FMT_S16;

            /* Always enforce canonical tight frame stride matching the
             * mixer/converter loops; ignore untrusted nBlockAlign. */
            align = ch * duet_audio_bytes_per_sample(fmt);
        }

        if (out_fmt)
            *out_fmt = fmt;
        if (out_ch)
            *out_ch = ch;
        if (out_rate)
            *out_rate = rate;
        if (out_bits)
            *out_bits = bits;
        if (out_block_align)
            *out_block_align = align;
        return wfx != (const void*)0;
    }

    /* 1 when the mixer can play this WAVEFORMATEX(TENSIBLE): PCM or IEEE float
     * with a sample size, channel count and rate it knows. */
    static inline int duet_audio_format_ok(const void* wfx)
    {
        const unsigned char* w = (const unsigned char*)wfx;
        unsigned int tag = (unsigned int)w[0] | ((unsigned int)w[1] << 8);
        const unsigned int ch = (unsigned int)w[2] | ((unsigned int)w[3] << 8);
        const unsigned int rate =
            (unsigned int)w[4] | ((unsigned int)w[5] << 8) | ((unsigned int)w[6] << 16) | ((unsigned int)w[7] << 24);
        const unsigned int bits = (unsigned int)w[14] | ((unsigned int)w[15] << 8);
        if (tag == 0xFFFEu && ((unsigned int)w[16] | ((unsigned int)w[17] << 8)) >= 22u) /* cbSize */
            tag = (unsigned int)w[24] | ((unsigned int)w[25] << 8);
        if (ch < 1u || ch > DUET_AUDIO_MAX_CHANNELS || rate < 4000u || rate > 192000u)
            return 0;
        if (tag == 3u)
            return bits == 32u;
        return tag == 1u && (bits == 8u || bits == 16u || bits == 24u || bits == 32u);
    }

    typedef struct DuetAudioMixParams
    {
        unsigned int src_format;
        unsigned int src_channels;
        unsigned int src_sample_rate;
        unsigned int dst_sample_rate;
        int master_gain_q15;
        int channel_gain_q15[DUET_AUDIO_MAX_CHANNELS];
        int use_matrix;
        int matrix_q15[2u * DUET_AUDIO_MAX_CHANNELS]; /* row 0 = L, row 1 = R; col = src ch */
    } DuetAudioMixParams;

    static inline void duet_audio_params_init_default(DuetAudioMixParams* p)
    {
        if (!p)
            return;
        p->src_format = DUET_AUDIO_FMT_S16;
        p->src_channels = 2u;
        p->src_sample_rate = DUET_AUDIO_DEFAULT_RATE;
        p->dst_sample_rate = DUET_AUDIO_DEFAULT_RATE;
        p->master_gain_q15 = DUET_AUDIO_Q15_UNITY;
        for (unsigned int i = 0u; i < DUET_AUDIO_MAX_CHANNELS; ++i)
            p->channel_gain_q15[i] = DUET_AUDIO_Q15_UNITY;
        p->use_matrix = 0;
        for (unsigned int i = 0u; i < 2u * DUET_AUDIO_MAX_CHANNELS; ++i)
            p->matrix_q15[i] = 0;
    }

    /* Share of source channel `c` in the left (0) or right (1) output of the
     * standard surround downmix: FL/FR + 0.707*FC + 0.5*LFE + RL/RR + SL/SR. */
    static inline int duet_audio_downmix_q15(unsigned int c, unsigned int right)
    {
        if (c == 2u)
            return 23170; /* ~0.7071 */
        if (c == 3u)
            return 16384; /* 0.5 */
        return (c & 1u) == right ? DUET_AUDIO_Q15_UNITY : 0;
    }

    /* Give the left and the right output a gain each (waveOut volume,
     * DirectSound volume and pan). Set src_channels first. */
    static inline void duet_audio_params_set_lr_gain(DuetAudioMixParams* p, int gain_l, int gain_r)
    {
        const unsigned int ch = p->src_channels;
        p->use_matrix = 1;
        for (unsigned int c = 0u; c < ch && c < DUET_AUDIO_MAX_CHANNELS; ++c)
        {
            p->matrix_q15[c] = ch == 1u ? gain_l : duet_audio_scale_q15_i32(gain_l, duet_audio_downmix_q15(c, 0u));
            p->matrix_q15[ch + c] = ch == 1u ? gain_r : duet_audio_scale_q15_i32(gain_r, duet_audio_downmix_q15(c, 1u));
        }
    }

    /* Channel mapping of one frame (source samples with the channel gains
     * already applied) to a stereo pair: 2xN matrix, or the default up/downmix,
     * then the master gain. */
    static inline void duet_audio_map_frame(const DuetAudioMixParams* params, unsigned int ch, const int* ch_s,
                                            short* out_sl, short* out_sr)
    {
        int out_l = 0;
        int out_r = 0;
        if (params->use_matrix)
        {
            for (unsigned int c = 0u; c < ch; ++c)
            {
                out_l += duet_audio_scale_q15_i32(ch_s[c], params->matrix_q15[c]);
                out_r += duet_audio_scale_q15_i32(ch_s[c], params->matrix_q15[ch + c]);
            }
        }
        else if (ch == 1u)
        {
            out_l = ch_s[0];
            out_r = ch_s[0];
        }
        else if (ch == 2u)
        {
            out_l = ch_s[0];
            out_r = ch_s[1];
        }
        else
        {
            for (unsigned int c = 0u; c < ch; ++c)
            {
                out_l += duet_audio_scale_q15_i32(ch_s[c], duet_audio_downmix_q15(c, 0u));
                out_r += duet_audio_scale_q15_i32(ch_s[c], duet_audio_downmix_q15(c, 1u));
            }
        }

        out_l = duet_audio_scale_q15_i32(out_l, params->master_gain_q15);
        out_r = duet_audio_scale_q15_i32(out_r, params->master_gain_q15);
        *out_sl = duet_audio_sat_s16(out_l);
        *out_sr = duet_audio_sat_s16(out_r);
    }

/* Position of a stream that is converted in several calls. Between two calls
 * the read position is either on the last frame of the previous piece (its
 * samples are kept in prev[], waiting for the next frame to interpolate
 * towards) or `skip` frames into the next piece. Zeroed = start of a stream;
 * reset on open, seek and flush. One thread at a time. */
#define DUET_AUDIO_HAS_STREAM_STATE 1
    typedef struct DuetAudioStreamState
    {
        unsigned int phase; /* position between two source frames, in 1/dst_rate */
        unsigned int skip;
        int have_prev;
        short prev[DUET_AUDIO_MAX_CHANNELS];
    } DuetAudioStreamState;

    static inline void duet_audio_stream_reset(DuetAudioStreamState* st)
    {
        st->phase = 0u;
        st->skip = 0u;
        st->have_prev = 0;
        for (unsigned int c = 0u; c < DUET_AUDIO_MAX_CHANNELS; ++c)
            st->prev[c] = 0;
    }

    /* The converter behind both entry points below. `final`: nothing follows
     * this piece, so its last frame is held instead of kept in the state. */
    static inline unsigned int duet_audio_convert(DuetAudioStreamState* st, const unsigned char* src,
                                                  unsigned int src_frames, unsigned int* src_used,
                                                  const DuetAudioMixParams* params, short* dst_stereo,
                                                  unsigned int max_dst_frames, int accumulate, int final)
    {
        unsigned int ch = params->src_channels;
        if (ch == 0u)
            ch = 2u;
        if (ch > DUET_AUDIO_MAX_CHANNELS)
            ch = DUET_AUDIO_MAX_CHANNELS;

        const unsigned int src_rate = params->src_sample_rate ? params->src_sample_rate : DUET_AUDIO_DEFAULT_RATE;
        const unsigned int dst_rate = params->dst_sample_rate ? params->dst_sample_rate : DUET_AUDIO_DEFAULT_RATE;
        const unsigned int fmt = params->src_format;

        unsigned int shift = 0u;
        unsigned int denom_u = dst_rate;
        while (denom_u > 16384u)
        {
            denom_u >>= 1;
            ++shift;
        }
        const int denom = (denom_u > 0u) ? (int)denom_u : 1;

        if (src_rate == dst_rate || st->phase >= dst_rate)
        {
            /* No fractional position at equal rates (or after a rate change). */
            st->phase = 0u;
            st->have_prev = 0;
        }

        unsigned int src_idx = st->skip; /* the frame at the read position; with have_prev: the one after it */
        unsigned int out_i = 0u;
        while (out_i < max_dst_frames && src_idx < src_frames)
        {
            int ch_s[DUET_AUDIO_MAX_CHANNELS] = {0};
            if (st->phase == 0u)
            {
                for (unsigned int c = 0u; c < ch; ++c)
                    ch_s[c] = (int)duet_audio_read_sample_s16(src, src_idx * ch + c, fmt);
            }
            else
            {
                unsigned int next_idx = src_idx;
                if (!st->have_prev)
                {
                    if (src_idx + 1u < src_frames)
                    {
                        next_idx = src_idx + 1u;
                    }
                    else if (!final)
                    {
                        /* The frame to interpolate towards is in the next piece. */
                        for (unsigned int c = 0u; c < ch; ++c)
                            st->prev[c] = duet_audio_read_sample_s16(src, src_idx * ch + c, fmt);
                        st->have_prev = 1;
                        ++src_idx;
                        break;
                    }
                }
                const int num = (int)(st->phase >> shift);
                for (unsigned int c = 0u; c < ch; ++c)
                {
                    const int s0 =
                        st->have_prev ? (int)st->prev[c] : (int)duet_audio_read_sample_s16(src, src_idx * ch + c, fmt);
                    const int s1 = (int)duet_audio_read_sample_s16(src, next_idx * ch + c, fmt);
                    ch_s[c] = s0 + ((s1 - s0) * num) / denom;
                }
            }
            for (unsigned int c = 0u; c < ch; ++c)
                ch_s[c] = duet_audio_scale_q15_i32(ch_s[c], params->channel_gain_q15[c]);

            short sl = 0;
            short sr = 0;
            duet_audio_map_frame(params, ch, ch_s, &sl, &sr);
            if (accumulate)
            {
                sl = duet_audio_sat_add_s16(dst_stereo[out_i * 2u + 0u], sl);
                sr = duet_audio_sat_add_s16(dst_stereo[out_i * 2u + 1u], sr);
            }
            dst_stereo[out_i * 2u + 0u] = sl;
            dst_stereo[out_i * 2u + 1u] = sr;
            ++out_i;

            if (src_rate == dst_rate)
            {
                ++src_idx;
                continue;
            }
            st->phase += src_rate;
            while (st->phase >= dst_rate)
            {
                st->phase -= dst_rate;
                if (st->have_prev)
                    st->have_prev = 0; /* the read position moves on to src_idx */
                else
                    ++src_idx;
            }
        }
        if (src_idx > src_frames)
        {
            st->skip = src_idx - src_frames;
            src_idx = src_frames;
        }
        else
        {
            st->skip = 0u;
        }
        if (src_used)
            *src_used = src_idx;
        return out_i;
    }

    /* Mix/convert a source PCM buffer into interleaved S16LE stereo at
 * params->dst_sample_rate. Supports U8/S16/S24/S32/F32, 1..8 channels,
 * linear resampling, per-channel volume, 2xN output matrix, master gain,
 * and saturating accumulation when accumulate != 0. Returns dst frames written.
 * The buffer is a whole sound: a stream in pieces needs the function below. */
    static inline unsigned int duet_audio_mix_to_s16_stereo(const void* src_bytes, unsigned int src_frames,
                                                            const DuetAudioMixParams* params, short* dst_stereo,
                                                            unsigned int max_dst_frames, int accumulate)
    {
        if (!src_bytes || !params || !dst_stereo || src_frames == 0u || max_dst_frames == 0u)
            return 0u;
        DuetAudioStreamState st;
        duet_audio_stream_reset(&st);
        return duet_audio_convert(&st, (const unsigned char*)src_bytes, src_frames, (unsigned int*)0, params,
                                  dst_stereo, max_dst_frames, accumulate, 1);
    }

    /* Convert the next piece of a stream. The pieces joined give the same output
     * as one call over the whole stream, however they are cut; only the frame or
     * two that need a source frame after the last piece are missing. Stops when
     * the output is full or the piece is used up: *src_used tells how many source
     * frames to drop before the next call. Returns dst frames written. */
    static inline unsigned int duet_audio_stream_mix(DuetAudioStreamState* st, const void* src_bytes,
                                                     unsigned int src_frames, unsigned int* src_used,
                                                     const DuetAudioMixParams* params, short* dst_stereo,
                                                     unsigned int max_dst_frames, int accumulate)
    {
        if (src_used)
            *src_used = 0u;
        if (!st || !src_bytes || !params || !dst_stereo || src_frames == 0u || max_dst_frames == 0u)
            return 0u;
        return duet_audio_convert(st, (const unsigned char*)src_bytes, src_frames, src_used, params, dst_stereo,
                                  max_dst_frames, accumulate, 0);
    }

    /* Convert captured S16LE stereo 48 kHz frames into a client's requested
 * channel count and sample format (for WASAPI IAudioCaptureClient). */
    static inline unsigned int duet_audio_convert_from_s16_stereo(const short* src_stereo, unsigned int src_frames,
                                                                  void* dst_bytes, unsigned int dst_fmt,
                                                                  unsigned int dst_channels)
    {
        if (!src_stereo || !dst_bytes || src_frames == 0u || dst_channels == 0u)
            return 0u;
        if (dst_channels > DUET_AUDIO_MAX_CHANNELS)
            dst_channels = DUET_AUDIO_MAX_CHANNELS;
        unsigned char* dst = (unsigned char*)dst_bytes;
        for (unsigned int f = 0u; f < src_frames; ++f)
        {
            short l = src_stereo[f * 2u + 0u];
            short r = src_stereo[f * 2u + 1u];
            unsigned int base = f * dst_channels;
            if (dst_channels == 1u)
            {
                short mono = (short)(((int)l + (int)r) / 2);
                duet_audio_write_sample_from_s16(dst, base, dst_fmt, mono);
            }
            else
            {
                duet_audio_write_sample_from_s16(dst, base + 0u, dst_fmt, l);
                duet_audio_write_sample_from_s16(dst, base + 1u, dst_fmt, r);
                for (unsigned int c = 2u; c < dst_channels; ++c)
                    duet_audio_write_sample_from_s16(dst, base + c, dst_fmt, (short)0);
            }
        }
        return src_frames;
    }

#ifdef __cplusplus
}
#endif

#endif /* DUETOS_COMMON_DUET_AUDIO_MIX_H */
