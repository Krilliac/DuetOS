/* g-win-audio RV1: a program that uses two of the audio DLLs, DirectSound for
 * music and waveOut for the rest. Each DLL has its own engine, and each engine
 * asked the kernel how much of the whole process's sound was queued: while one
 * kept 50 ms queued the other never mixed, so its sound was lost and its
 * "buffer done" never came. Links the shipping winmm.c (here) and dsound.c
 * (test_gwa_two_dlls_dsound.c) on one fake device. */
#include "w2a_c_check.h"

#define FAD_SHARED
#include "duet_audio_fake_device.h"
#include "test_gwa_two_dlls.h"

#define __stdcall
static unsigned long long winmm_now_ms(void)
{
    return g_fad.now_ms;
}
static long long winmm_thread_create(unsigned (*fn)(void*), void* arg)
{
    return fad_thread_create(fn, arg);
}
static void winmm_sleep_ms(unsigned ms)
{
    fad_sleep(ms);
}
static void winmm_wait(unsigned* addr, unsigned expected, unsigned ms)
{
    fad_park(ms, addr, expected);
}
static void winmm_wake(unsigned* addr)
{
    duet_ae_sys_wake(addr);
}
static void winmm_event_set(void* h)
{
    fad_event((size_t)h);
}
static void winmm_event_reset(void* h)
{
    (void)h;
}
static unsigned winmm_current_tid(void)
{
    return duet_ae_sys_tid();
}
static long long winmm_audio_device_info(long long op)
{
    return fad_info((unsigned long long)op);
}
static long long winmm_audio_read(void* dst, unsigned long bytes)
{
    (void)dst;
    (void)bytes;
    return 0;
}

#define DUETOS_WINMM_HOST_TEST 1
#define __declspec(x)
#include "../../userland/libs/winmm/winmm.c"
#undef __declspec

typedef struct Hdr
{
    char* data;
    unsigned length, recorded;
    unsigned long long user;
    unsigned flags, loops;
    struct Hdr* next;
    unsigned long long reserved;
} Hdr;

#define WAVE 1000 /* every waveOut sample */
#define MUSIC 7   /* every DirectSound sample */

static unsigned frames_of(short value)
{
    unsigned n = 0;
    for (unsigned i = 0; g_fad.rec && i < g_fad.rec_frames && i < FAD_REC_MAX; ++i)
        n += g_fad.rec[i * 2u] == value;
    return n;
}

static short g_pcm[48000 * 2];

/* Write `ms` of waveOut sound and return when it was done, 0 = not in 3 s. */
static unsigned play_wave(unsigned ms)
{
    static const unsigned char fmt[18] = {1, 0, 2, 0, 0x80, 0xBB, 0, 0, 0, 0xEE, 2, 0, 4, 0, 16, 0, 0, 0};
    HANDLE h = NULL;
    Hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.data = (char*)g_pcm;
    hdr.length = ms * 192u;
    W2A_EXPECT(waveOutOpen(&h, 0xFFFFFFFFu, fmt, NULL, 0, 0) == 0);
    (void)waveOutPrepareHeader(h, &hdr, sizeof(hdr));
    const unsigned t0 = g_fad.now_ms;
    W2A_EXPECT(waveOutWrite(h, &hdr, sizeof(hdr)) == 0);
    while ((hdr.flags & 1u) == 0u && g_fad.now_ms - t0 < 3000u)
        fad_advance(1);
    const unsigned took = (hdr.flags & 1u) != 0u ? g_fad.now_ms - t0 : 0u;
    (void)waveOutReset(h);
    W2A_EXPECT(waveOutClose(h) == 0);
    return took;
}

static void check_wave_over_music(int uneven)
{
    g_fad.uneven = uneven;
    void* music = two_dlls_ds_play(300, MUSIC, 1);
    fad_advance(400);
    fad_forget();
    const unsigned t0 = g_fad.now_ms;
    const unsigned took = play_wave(200);
    fad_advance(100);
    const unsigned passed = g_fad.now_ms - t0;
    printf("uneven=%d: 200 ms of waveOut over music done after %u ms, %u of 9600 frames, music %u frames in %u ms\n",
           uneven, took, frames_of(WAVE), frames_of(MUSIC), passed);
    W2A_EXPECT(took >= 195u && took <= 240u);
    W2A_EXPECT(frames_of(WAVE) == 9600u);
    /* The music goes on meanwhile, at its own speed. */
    W2A_EXPECT(frames_of(MUSIC) >= (passed - 25u) * 48u && frames_of(MUSIC) <= (passed + 25u) * 48u);
    W2A_EXPECT(two_dlls_ds_playing(music));
    two_dlls_ds_free(music);
    fad_advance(100);
}

/* The other way round: an effect ends while a long waveOut sound plays. */
static void check_effect_over_wave(void)
{
    static const unsigned char fmt[18] = {1, 0, 2, 0, 0x80, 0xBB, 0, 0, 0, 0xEE, 2, 0, 4, 0, 16, 0, 0, 0};
    g_fad.uneven = 1;
    HANDLE h = NULL;
    Hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.data = (char*)g_pcm;
    hdr.length = sizeof(g_pcm);
    fad_forget();
    W2A_EXPECT(waveOutOpen(&h, 0, fmt, NULL, 0, 0) == 0);
    (void)waveOutPrepareHeader(h, &hdr, sizeof(hdr));
    W2A_EXPECT(waveOutWrite(h, &hdr, sizeof(hdr)) == 0);
    fad_advance(300);
    void* effect = two_dlls_ds_play(100, MUSIC, 0);
    fad_advance(50);
    W2A_EXPECT(two_dlls_ds_playing(effect));
    fad_advance(100);
    printf("a 100 ms effect over waveOut: playing after 150 ms = %d, %u of 4800 frames\n", two_dlls_ds_playing(effect),
           frames_of(MUSIC));
    W2A_EXPECT(!two_dlls_ds_playing(effect));
    W2A_EXPECT(frames_of(MUSIC) == 4800u);
    fad_advance(600);
    W2A_EXPECT((hdr.flags & 1u) != 0u && frames_of(WAVE) == 48000u);
    two_dlls_ds_free(effect);
    (void)waveOutReset(h);
    W2A_EXPECT(waveOutClose(h) == 0);
    fad_advance(100);
}

int main(void)
{
    for (unsigned i = 0; i < 48000u * 2u; ++i)
        g_pcm[i] = WAVE;
    check_wave_over_music(1);
    check_wave_over_music(0);
    check_effect_over_wave();
    W2A_EXPECT(fad_threads_alive() == 0);
    return w2a_finish("gwa_two_dlls");
}
