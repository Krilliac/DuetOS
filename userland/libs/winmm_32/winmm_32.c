/*
 * userland/libs/winmm_32/winmm_32.c
 *
 * Freestanding DuetOS winmm.dll (i386 / PE32 companion) — multimedia
 * timers and PCM waveOut audio wired to SYS_AUDIO_DEVICE_INFO (198)
 * and SYS_AUDIO_WRITE (210).
 */

#include "../common/duet32_syscall.h"

typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned short WCHAR;
typedef unsigned int UINT;
typedef unsigned int DWORD;
typedef unsigned int MMRESULT;
typedef int BOOL;
typedef void* HWAVEOUT;

#define MMSYSERR_NOERROR 0u
#define MMSYSERR_INVALHANDLE 5u
#define MMSYSERR_INVALPARAM 11u

typedef struct _WAVEHDR32
{
    char* lpData;
    DWORD dwBufferLength;
    DWORD dwBytesRecorded;
    DWORD dwUser;
    DWORD dwFlags;
    DWORD dwLoops;
    struct _WAVEHDR32* lpNext;
    DWORD reserved;
} WAVEHDR32;

typedef struct _TIMECAPS32
{
    UINT wPeriodMin;
    UINT wPeriodMax;
} TIMECAPS32;

typedef struct _MMTIME32
{
    UINT wType;
    DWORD cb;
    DWORD pad[2];
} MMTIME32;

static DWORD g_wave_bytes_written = 0;
static DWORD g_wave_volume = 0xFFFFFFFFu;

__declspec(dllexport) DWORD __stdcall timeGetTime(void)
{
    return (DWORD)((unsigned)duet_syscall0(13 /* SYS_PERF_COUNTER */) * 10u);
}

__declspec(dllexport) MMRESULT __stdcall timeBeginPeriod(UINT uPeriod)
{
    (void)uPeriod;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT __stdcall timeEndPeriod(UINT uPeriod)
{
    (void)uPeriod;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT __stdcall timeGetDevCaps(TIMECAPS32* ptc, UINT cbtc)
{
    if (ptc == (TIMECAPS32*)0 || cbtc < sizeof(TIMECAPS32))
        return MMSYSERR_INVALPARAM;
    ptc->wPeriodMin = 1u;
    ptc->wPeriodMax = 1000000u;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) UINT __stdcall waveOutGetNumDevs(void)
{
    int rv = duet_syscall1(198 /* SYS_AUDIO_DEVICE_INFO */, 0u);
    return rv > 0 ? (UINT)rv : 1u;
}

__declspec(dllexport) MMRESULT __stdcall waveOutOpen(HWAVEOUT* phwo, UINT uDeviceID, const void* pwfx, DWORD dwCallback,
                                                     DWORD dwInstance, DWORD fdwOpen)
{
    (void)uDeviceID;
    (void)pwfx;
    (void)dwCallback;
    (void)dwInstance;
    (void)fdwOpen;
    if (phwo != (HWAVEOUT*)0)
        *phwo = (HWAVEOUT)0x0000A001u;
    g_wave_bytes_written = 0;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT __stdcall waveOutPrepareHeader(HWAVEOUT hwo, WAVEHDR32* pwh, UINT cbwh)
{
    (void)hwo;
    if (pwh == (WAVEHDR32*)0 || cbwh < sizeof(WAVEHDR32))
        return MMSYSERR_INVALPARAM;
    pwh->dwFlags |= 0x00000002u; /* WHDR_PREPARED */
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT __stdcall waveOutUnprepareHeader(HWAVEOUT hwo, WAVEHDR32* pwh, UINT cbwh)
{
    (void)hwo;
    if (pwh == (WAVEHDR32*)0 || cbwh < sizeof(WAVEHDR32))
        return MMSYSERR_INVALPARAM;
    pwh->dwFlags &= ~0x00000002u;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT __stdcall waveOutWrite(HWAVEOUT hwo, WAVEHDR32* pwh, UINT cbwh)
{
    if (hwo == (HWAVEOUT)0)
        return MMSYSERR_INVALHANDLE;
    if (pwh == (WAVEHDR32*)0 || cbwh < sizeof(WAVEHDR32))
        return MMSYSERR_INVALPARAM;
    if (pwh->lpData != (char*)0 && pwh->dwBufferLength > 0)
    {
        (void)duet_syscall2(210 /* SYS_AUDIO_WRITE */, (unsigned)pwh->lpData, pwh->dwBufferLength);
        g_wave_bytes_written += pwh->dwBufferLength;
    }
    pwh->dwFlags |= 0x00000001u; /* WHDR_DONE */
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT __stdcall waveOutReset(HWAVEOUT hwo)
{
    (void)hwo;
    g_wave_bytes_written = 0;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT __stdcall waveOutPause(HWAVEOUT hwo)
{
    (void)hwo;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT __stdcall waveOutRestart(HWAVEOUT hwo)
{
    (void)hwo;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT __stdcall waveOutClose(HWAVEOUT hwo)
{
    (void)hwo;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT __stdcall waveOutGetPosition(HWAVEOUT hwo, MMTIME32* pmmt, UINT cbmmt)
{
    (void)hwo;
    if (pmmt == (MMTIME32*)0 || cbmmt < 8u)
        return MMSYSERR_INVALPARAM;
    pmmt->wType = 0x0004u; /* TIME_BYTES */
    pmmt->cb = g_wave_bytes_written;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT __stdcall waveOutGetVolume(HWAVEOUT hwo, DWORD* pdwVolume)
{
    (void)hwo;
    if (pdwVolume == (DWORD*)0)
        return MMSYSERR_INVALPARAM;
    *pdwVolume = g_wave_volume;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT __stdcall waveOutSetVolume(HWAVEOUT hwo, DWORD dwVolume)
{
    (void)hwo;
    g_wave_volume = dwVolume;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) BOOL __stdcall PlaySoundA(const char* pszSound, void* hmod, DWORD fdwSound)
{
    (void)pszSound;
    (void)hmod;
    (void)fdwSound;
    return 1;
}

__declspec(dllexport) BOOL __stdcall PlaySoundW(const WCHAR* pszSound, void* hmod, DWORD fdwSound)
{
    (void)pszSound;
    (void)hmod;
    (void)fdwSound;
    return 1;
}

__declspec(dllexport) UINT __stdcall joyGetNumDevs(void)
{
    return 0u;
}

__declspec(dllexport) UINT __stdcall midiOutGetNumDevs(void)
{
    return 0u;
}
