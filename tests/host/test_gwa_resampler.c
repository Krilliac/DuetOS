/* g-win-audio: a stream converted piece by piece must be the stream
 * converted in one go. The five Win32 audio DLLs hand non-48 kHz sound to the
 * mixer in small pieces; with no state between the calls every piece started
 * at phase 0 again and was rounded up to a whole output frame, so one second
 * of 44.1 kHz became 48246 frames with a waveform break at each joint. */
#include "w2a_c_check.h"

#include <stdlib.h>

#include "../../userland/libs/common/duet_audio_mix.h"

#define SRC_FRAMES 44100u
#define OUT_MAX 50000u

/* Whole-stream conversion through the stateless entry point. */
static unsigned convert_once(const short* src, unsigned frames, const DuetAudioMixParams* mp, short* out)
{
    return duet_audio_mix_to_s16_stereo(src, frames, mp, out, OUT_MAX, 0);
}

/* The way a DLL does it: `piece` source frames per call, `room` output frames
 * at most per call. */
static unsigned convert_pieces(const short* src, unsigned frames, const DuetAudioMixParams* mp, short* out,
                               unsigned piece, unsigned room)
{
    unsigned got = 0u;
#ifdef DUET_AUDIO_HAS_STREAM_STATE
    DuetAudioStreamState st;
    duet_audio_stream_reset(&st);
#endif
    for (unsigned off = 0u; off < frames; off += piece)
    {
        unsigned n = frames - off;
        if (n > piece)
            n = piece;
#ifdef DUET_AUDIO_HAS_STREAM_STATE
        unsigned used = 0u;
        for (;;)
        {
            unsigned eaten = 0u;
            const unsigned made = duet_audio_stream_mix(&st, src + (off + used) * 2u, n - used, &eaten, mp,
                                                        out + got * 2u, room, 0);
            got += made;
            used += eaten;
            if (used >= n && made < room)
                break;
            if (made == 0u && eaten == 0u)
            {
                W2A_EXPECT(!"no progress");
                return got;
            }
        }
#else
        (void)room;
        got += duet_audio_mix_to_s16_stereo(src + off * 2u, n, mp, out + got * 2u, OUT_MAX - got, 0);
#endif
    }
    return got;
}

/* A 1 kHz-ish wave without libm: a second-order integer resonator. */
static void make_wave(short* pcm, unsigned frames)
{
    long long a = 0;
    long long b = 1423; /* 10000 * sin(2 pi 1000 / 44100) */
    for (unsigned i = 0u; i < frames; ++i)
    {
        pcm[i * 2u] = (short)a;
        pcm[i * 2u + 1u] = (short)-a;
        const long long c = (b * 129733LL) / 65536LL - a; /* 2 cos(w) in Q16 */
        a = b;
        b = c;
        if (b > 12000 || b < -12000)
            b = b > 0 ? 9000 : -9000;
    }
}

static void check_rate(unsigned rate, unsigned frames, unsigned piece, unsigned room, unsigned want)
{
    short* src = (short*)malloc((size_t)frames * 4u);
    short* one = (short*)calloc(OUT_MAX, 4u);
    short* many = (short*)calloc(OUT_MAX, 4u);
    make_wave(src, frames);
    DuetAudioMixParams mp;
    duet_audio_params_init_default(&mp);
    mp.src_sample_rate = rate;
    const unsigned n_one = convert_once(src, frames, &mp, one);
    const unsigned n_many = convert_pieces(src, frames, &mp, many, piece, room);
    printf("rate %u piece %u: single pass %u, pieces %u\n", rate, piece, n_one, n_many);
    /* A stream cannot know its last frame is the last: the output frames that
     * lie behind it (at most 48000 / rate) wait for a next piece. */
    W2A_EXPECT(n_many + 1u + 48000u / rate >= want && n_many <= want + 1u);
    unsigned first_bad = 0xFFFFFFFFu;
    const unsigned cmp = n_one < n_many ? n_one : n_many;
    for (unsigned i = 0u; i < cmp * 2u; ++i)
    {
        if (one[i] != many[i])
        {
            first_bad = i / 2u;
            break;
        }
    }
    if (first_bad != 0xFFFFFFFFu)
        printf("rate %u piece %u: first difference at frame %u\n", rate, piece, first_bad);
    W2A_EXPECT(first_bad == 0xFFFFFFFFu);
    free(src);
    free(one);
    free(many);
}

int main(void)
{
    check_rate(44100u, SRC_FRAMES, 117u, 256u, 48000u);
    check_rate(22050u, 22050u, 58u, 256u, 48000u);
    check_rate(96000u, 48000u, 128u, 256u, 24000u);
    check_rate(192000u, 48000u, 3u, 256u, 12000u); /* pieces shorter than one step */
    check_rate(48000u, 24000u, 117u, 256u, 24000u);
    check_rate(44100u, SRC_FRAMES, 117u, 7u, 48000u); /* output room ends mid-piece */
    return w2a_finish("gwa_resampler");
}
