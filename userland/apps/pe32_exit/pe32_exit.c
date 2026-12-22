/*
 * pe32_exit - a 32-bit program that ends with ExitProcess while a waveOut
 * stream is open and playing.
 *
 * waveOutOpen starts the sound engine's thread inside this process, and only
 * the last waveOutClose ends it. ExitProcess must therefore end every thread,
 * or the process stays and proc3_smoke, which starts this program as
 * /bin/pe32_exit.exe and waits for it, runs into its timeout.
 *
 * Exit code: 0x32 with the stream open, 0x33 on a machine without a sound
 * device (a sleeping thread stands in for the engine), 0xBAD otherwise.
 */
#include <windows.h>
#include <mmsystem.h>

static short g_pcm[48000]; /* 500 ms at 48 kHz stereo, silent */

static DWORD WINAPI Sleeper(LPVOID unused)
{
    (void)unused;
    for (;;)
        Sleep(1000);
}

static UINT LeaveSoundOpen(void)
{
    static const WAVEFORMATEX fmt = {WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0};
    static WAVEHDR hdr;
    HWAVEOUT h = NULL;

    if (waveOutGetNumDevs() == 0)
        return CreateThread(NULL, 0, Sleeper, NULL, 0, NULL) != NULL ? 0x33u : 0xBADu;
    if (waveOutOpen(&h, WAVE_MAPPER, &fmt, 0, 0, CALLBACK_NULL) != MMSYSERR_NOERROR)
        return 0xBADu;
    hdr.lpData = (LPSTR)g_pcm;
    hdr.dwBufferLength = sizeof(g_pcm);
    if (waveOutPrepareHeader(h, &hdr, sizeof(hdr)) != MMSYSERR_NOERROR ||
        waveOutWrite(h, &hdr, sizeof(hdr)) != MMSYSERR_NOERROR)
        return 0xBADu;
    return 0x32u;
}

void __cdecl mainCRTStartup(void)
{
    const UINT code = LeaveSoundOpen();
    Sleep(50); /* the other thread is running, not only created */
    ExitProcess(code);
}
