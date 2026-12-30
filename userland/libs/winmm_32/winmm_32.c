/*
 * userland/libs/winmm_32/winmm_32.c
 *
 * Freestanding DuetOS winmm.dll (i386 / PE32 companion) — multimedia
 * timers and PCM waveOut audio (common/duet_waveout.h, shared with the
 * x64 DLL).
 */

#include "../common/duet32_syscall.h"
#include "../common/duet_ms_clock.h"
#include "../common/duet_waveout.h"

typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned short WCHAR;
typedef unsigned int UINT;
typedef unsigned int DWORD;
typedef unsigned int MMRESULT;
typedef int BOOL;
typedef void* HWAVEOUT;

#define MMSYSERR_NOERROR 0u
#define MMSYSERR_INVALPARAM 11u

typedef DuetWaveHdr WAVEHDR32;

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

static unsigned winmm32_ticks(void)
{
    return (unsigned)duet_syscall0(13 /* SYS_PERF_COUNTER */);
}
static unsigned winmm32_now_ns(void)
{
    return (unsigned)duet_syscall0(18 /* SYS_NOW_NS, the low half */);
}

__declspec(dllexport) DWORD __stdcall timeGetTime(void)
{
    static unsigned long long point __attribute__((aligned(8)));
    return duet_ms_clock_read(&point, winmm32_ticks, winmm32_now_ns);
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
    return duet_wo_device_count();
}

__declspec(dllexport) MMRESULT __stdcall waveOutOpen(HWAVEOUT* phwo, UINT uDeviceID, const void* pwfx, DWORD dwCallback,
                                                     DWORD dwInstance, DWORD fdwOpen)
{
    return duet_wo_open((DuetAePtr*)phwo, uDeviceID, pwfx, dwCallback, dwInstance, fdwOpen);
}

__declspec(dllexport) MMRESULT __stdcall waveOutPrepareHeader(HWAVEOUT hwo, WAVEHDR32* pwh, UINT cbwh)
{
    return duet_wo_prepare((DuetAePtr)hwo, pwh, cbwh);
}

__declspec(dllexport) MMRESULT __stdcall waveOutUnprepareHeader(HWAVEOUT hwo, WAVEHDR32* pwh, UINT cbwh)
{
    return duet_wo_unprepare((DuetAePtr)hwo, pwh, cbwh);
}

__declspec(dllexport) MMRESULT __stdcall waveOutWrite(HWAVEOUT hwo, WAVEHDR32* pwh, UINT cbwh)
{
    return duet_wo_write((DuetAePtr)hwo, pwh, cbwh);
}

__declspec(dllexport) MMRESULT __stdcall waveOutReset(HWAVEOUT hwo)
{
    return duet_wo_reset((DuetAePtr)hwo);
}

__declspec(dllexport) MMRESULT __stdcall waveOutPause(HWAVEOUT hwo)
{
    return duet_wo_pause((DuetAePtr)hwo, 1);
}

__declspec(dllexport) MMRESULT __stdcall waveOutRestart(HWAVEOUT hwo)
{
    return duet_wo_pause((DuetAePtr)hwo, 0);
}

__declspec(dllexport) MMRESULT __stdcall waveOutClose(HWAVEOUT hwo)
{
    return duet_wo_close((DuetAePtr)hwo);
}

__declspec(dllexport) MMRESULT __stdcall waveOutGetPosition(HWAVEOUT hwo, MMTIME32* pmmt, UINT cbmmt)
{
    return duet_wo_position((DuetAePtr)hwo, (DuetAeU32*)pmmt, cbmmt);
}

__declspec(dllexport) MMRESULT __stdcall waveOutGetVolume(HWAVEOUT hwo, DWORD* pdwVolume)
{
    (void)hwo;
    if (pdwVolume == (DWORD*)0)
        return MMSYSERR_INVALPARAM;
    *pdwVolume = __atomic_load_n(&g_duet_wo_volume, __ATOMIC_RELAXED);
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT __stdcall waveOutSetVolume(HWAVEOUT hwo, DWORD dwVolume)
{
    (void)hwo;
    __atomic_store_n(&g_duet_wo_volume, dwVolume, __ATOMIC_RELAXED);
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
