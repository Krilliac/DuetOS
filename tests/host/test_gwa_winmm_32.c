/* g-win-audio: the PE32 winmm. waveOutGetNumDevs claimed one device when the
 * machine has none and waveOutOpen never asked; waveOutWrite lost everything
 * after 83 ms and nothing was ever signalled. The queue itself is the shared
 * duet_waveout.h that test_gwa_winmm covers; this checks the 32-bit exports. */
#include "w2a_c_check.h"

#include "duet_audio_fake_device.h"

/* Stand-ins for duet32_syscall.h. Its arguments are 32 bits wide, so sample
 * data cannot be followed here: writes through it only count frames. */
#define DUETOS_COMMON_DUET32_SYSCALL_H
static int duet_syscall0(int nr)
{
    (void)nr;
    return (int)(g_fad.now_ms / 10u);
}
static int duet_syscall1(int nr, unsigned a1)
{
    return nr == 198 ? (int)fad_info(a1) : -1;
}
static int duet_syscall2(int nr, unsigned a1, unsigned a2)
{
    static const char zeros[FAD_RING * 4u];
    (void)a1;
    return nr == 210 ? (int)fad_write(zeros, a2) : -1;
}

#define __stdcall
#define __declspec(x)
#include "../../userland/libs/winmm_32/winmm_32.c"
#undef __declspec

int main(void)
{
    static short pcm[48000 * 2];
    for (unsigned i = 0; i < 48000; ++i)
        pcm[i * 2] = pcm[i * 2 + 1] = (short)i;
    static const unsigned char fmt[18] = {1, 0, 2, 0, 0x80, 0xBB, 0, 0, 0, 0xEE, 2, 0, 4, 0, 16, 0, 0, 0};

    HWAVEOUT h = (HWAVEOUT)1;
    g_fad.no_device = 1;
    W2A_EXPECT(waveOutGetNumDevs() == 0u);
    W2A_EXPECT(waveOutOpen(&h, 0xFFFFFFFFu, fmt, 0, 0, 0) == 6u && h == NULL);
    g_fad.no_device = 0;
    W2A_EXPECT(waveOutGetNumDevs() == 1u);

    WAVEHDR32 hdr; /* the DLL's own type: WAVEHDR with short field names */
    memset(&hdr, 0, sizeof(hdr));
    hdr.data = (char*)pcm;
    hdr.length = sizeof(pcm);
    W2A_EXPECT(waveOutOpen(&h, 0xFFFFFFFFu, fmt, 0x304, 0, 0x50000u /* CALLBACK_EVENT */) == 0u);
    fad_forget();
    W2A_EXPECT(waveOutPrepareHeader(h, &hdr, sizeof(hdr)) == 0u);
    W2A_EXPECT(waveOutWrite(h, &hdr, sizeof(hdr)) == 0u);
    W2A_EXPECT((hdr.flags & 1u) == 0u);
    fad_advance(400);
    W2A_EXPECT(waveOutPause(h) == 0u);
    fad_advance(100);
    const unsigned at_pause = g_fad.rec_frames;
    fad_advance(400);
    W2A_EXPECT(g_fad.rec_frames == at_pause && at_pause < 48000u);
    W2A_EXPECT(waveOutRestart(h) == 0u);
    fad_advance(550);
    W2A_EXPECT((hdr.flags & 1u) == 0u);
    fad_advance(150);
    W2A_EXPECT((hdr.flags & 1u) != 0u);
    W2A_EXPECT(g_fad.events == 1u && g_fad.event_h[0] == 0x304u);
    printf("%u of 48000 frames arrived\n", g_fad.rec_frames);
    W2A_EXPECT(g_fad.rec_frames == 48000u && g_fad.rec && memcmp(g_fad.rec, pcm, sizeof(pcm)) == 0);
    MMTIME32 t;
    memset(&t, 0, sizeof(t));
    t.wType = 1u; /* TIME_MS */
    W2A_EXPECT(waveOutGetPosition(h, &t, sizeof(t)) == 0u && t.cb == 1000u);
    W2A_EXPECT(waveOutClose(h) == 0u);
    W2A_EXPECT(fad_threads_alive() == 0);
    return w2a_finish("gwa_winmm_32");
}
