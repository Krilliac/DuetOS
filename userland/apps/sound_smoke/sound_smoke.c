/*
 * sound_smoke — exercise winmm sound APIs beyond timing.
 *
 *   PlaySoundW (NULL flush)
 *   waveOutGetNumDevs
 *   midiOutGetNumDevs
 *   mciSendStringA (skipped — needs MCI device)
 *   sndPlaySoundA(NULL)
 *
 * v0: audio is not wired into Win32 yet. Smoke value =
 * "doesn't trap when game tries audio init".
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

    SmokeOut("[sound_smoke] done\r\n");
    SmokeFinish("ring3-sound-smoke");
}
