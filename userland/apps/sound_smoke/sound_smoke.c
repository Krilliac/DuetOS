/*
 * sound_smoke — exercise winmm sound APIs beyond timing.
 *
 *   PlaySoundW (NULL flush)
 *   waveOutGetNumDevs
 *   midiOutGetNumDevs
 *   mciSendStringA (skipped — needs MCI device)
 *   sndPlaySoundA(NULL)
 *   waveOutOpen / PrepareHeader / Write / Reset / Close
 *
 * The waveOut part plays 200 ms and wants WOM_DONE at about that time. The
 * callback uses 256 KB of stack, as one that decodes sound may. The
 * program ends with a second stream open and playing, as many programs do.
 */
#include "smoke_common.h"
#include <mmsystem.h>

static void OutDec(unsigned long v)
{
    char buf[16];
    int len = 0;
    if (v == 0)
        buf[len++] = '0';
    else
    {
        char rev[16];
        int r = 0;
        while (v != 0)
        {
            rev[r++] = (char)('0' + (v % 10));
            v /= 10;
        }
        for (int j = 0; j < r; ++j)
            buf[len++] = rev[r - 1 - j];
    }
    buf[len] = '\0';
    SmokeOut(buf);
}

static volatile LONG g_done = 0;
static short g_pcm[9600 * 2]; /* 200 ms at 48 kHz stereo */

static __attribute__((noinline)) int UseStack(int frames)
{
    volatile char part[2048]; /* less than a page: the stack grows page by page */
    part[0] = (char)frames;
    part[sizeof(part) - 1] = 1;
    return frames == 0 ? part[0] : UseStack(frames - 1) + part[sizeof(part) - 1];
}

static volatile LONG g_stack_parts = 0;

static void CALLBACK OnWave(HWAVEOUT h, UINT msg, DWORD_PTR user, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h;
    (void)user;
    (void)p1;
    (void)p2;
    if (msg == WOM_DONE)
    {
        g_stack_parts = UseStack(128);
        g_done = 1;
    }
}

static void PlayWave(void)
{
    WAVEFORMATEX fmt = {WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0};
    static WAVEHDR first;
    static WAVEHDR last;
    for (int i = 0; i < 9600; ++i)
        g_pcm[i * 2] = g_pcm[i * 2 + 1] = (short)((i % 96) < 48 ? 1500 : -1500); /* 500 Hz */

    HWAVEOUT h = NULL;
    MMRESULT r = waveOutOpen(&h, WAVE_MAPPER, &fmt, (DWORD_PTR)OnWave, 0, CALLBACK_FUNCTION);
    first.lpData = (LPSTR)g_pcm;
    first.dwBufferLength = sizeof(g_pcm);
    if (r == MMSYSERR_NOERROR)
        r = waveOutPrepareHeader(h, &first, sizeof(first));
    const DWORD t0 = GetTickCount();
    if (r == MMSYSERR_NOERROR)
        r = waveOutWrite(h, &first, sizeof(first));
    const BOOL early = g_done != 0;
    while (r == MMSYSERR_NOERROR && g_done == 0 && GetTickCount() - t0 < 3000)
        Sleep(10);
    const DWORD ms = GetTickCount() - t0;
    SmokeOut("[sound_smoke] waveOut 200 ms, ms    = ");
    OutDec((unsigned long)ms);
    SmokeOut("\r\n[sound_smoke] waveOut WOM_DONE     = ");
    SmokeExpect(r == MMSYSERR_NOERROR && !early && g_done != 0 && ms >= 150 && (first.dwFlags & WHDR_DONE) != 0,
                "PASS\r\n", "FAIL\r\n");
    SmokeOut("[sound_smoke] 256 KB in callback   = ");
    SmokeExpect(g_stack_parts == 128, "PASS\r\n", "FAIL\r\n");
    if (h)
    {
        r = waveOutUnprepareHeader(h, &first, sizeof(first));
        if (r == MMSYSERR_NOERROR)
            r = waveOutClose(h);
    }
    SmokeOut("[sound_smoke] waveOutClose         = ");
    SmokeExpect(r == MMSYSERR_NOERROR, "PASS\r\n", "FAIL\r\n");

    /* Left open and playing on purpose. */
    last.lpData = (LPSTR)g_pcm;
    last.dwBufferLength = sizeof(g_pcm);
    r = waveOutOpen(&h, WAVE_MAPPER, &fmt, 0, 0, CALLBACK_NULL);
    if (r == MMSYSERR_NOERROR)
        r = waveOutPrepareHeader(h, &last, sizeof(last));
    if (r == MMSYSERR_NOERROR)
        r = waveOutWrite(h, &last, sizeof(last));
    SmokeOut("[sound_smoke] waveOut left playing = ");
    SmokeExpect(r == MMSYSERR_NOERROR, "PASS\r\n", "FAIL\r\n");
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[sound_smoke] starting\r\n");

    UINT wo = waveOutGetNumDevs();
    SmokeOut("[sound_smoke] waveOutGetNumDevs   = ");
    SmokeOut("PASS count=");
    OutDec((unsigned long)wo);
    SmokeOut("\r\n");

    UINT mo = midiOutGetNumDevs();
    SmokeOut("[sound_smoke] midiOutGetNumDevs   = ");
    SmokeOut("PASS count=");
    OutDec((unsigned long)mo);
    SmokeOut("\r\n");

    /* PlaySoundW(NULL) flushes any current sound; on a system
     * with no audio it should still return TRUE. */
    BOOL ps = PlaySoundW(NULL, NULL, 0);
    SmokeOut("[sound_smoke] PlaySoundW(NULL)    = ");
    SmokeOut("returned\r\n");
    (void)ps;

    BOOL sps = sndPlaySoundA(NULL, 0);
    SmokeOut("[sound_smoke] sndPlaySoundA(NULL) = ");
    SmokeOut("returned\r\n");
    (void)sps;

    if (wo != 0)
        PlayWave();

    SmokeOut("[sound_smoke] done\r\n");
    SmokeFinish("ring3-sound-smoke");
}
