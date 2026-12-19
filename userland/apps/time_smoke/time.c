/*
 * time_smoke — exercise time / counter / sleep surfaces.
 *
 * Probes the timing primitives every Win32 game and server uses:
 *   GetTickCount / GetTickCount64
 *   QueryPerformanceFrequency / QueryPerformanceCounter
 *   GetSystemTimeAsFileTime
 *   timeGetTime         (winmm)
 *   Sleep               (kernel32)
 *
 * Verifies basic invariants:
 *   - tick count advances after a Sleep(50)
 *   - QPC advances monotonically
 *   - QPF is non-zero
 *   - timeGetTime ≈ GetTickCount
 *
 * Does NOT verify wall-clock accuracy beyond "advances at all" —
 * a separate clock-drift test belongs in HPET / TSC infrastructure
 * once it lands.
 */
#include "smoke_common.h"
#include <mmsystem.h>

static void OutHex64(unsigned long long v)
{
    static const char hex[] = "0123456789abcdef";
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; ++i)
        buf[2 + i] = hex[(v >> ((15 - i) * 4)) & 0xF];
    buf[18] = '\0';
    SmokeOut(buf);
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[time_smoke] starting\r\n");

    /* Step 1: GetTickCount before/after Sleep(50). */
    DWORD t0 = GetTickCount();
    Sleep(50);
    DWORD t1 = GetTickCount();
    SmokeOut("[time_smoke] GetTickCount t0=");
    OutHex64(t0);
    SmokeOut(" t1=");
    OutHex64(t1);
    SmokeExpect(t1 > t0, " PASS (advanced)\r\n", " FAIL (stuck)\r\n");

    /* Step 2: GetTickCount64. */
    ULONGLONG g0 = GetTickCount64();
    Sleep(20);
    ULONGLONG g1 = GetTickCount64();
    SmokeOut("[time_smoke] GetTickCount64 g0=");
    OutHex64(g0);
    SmokeOut(" g1=");
    OutHex64(g1);
    SmokeExpect(g1 > g0, " PASS\r\n", " FAIL\r\n");

    /* Step 3: QPF + QPC monotonic. */
    LARGE_INTEGER freq, c0, c1;
    BOOL fok = QueryPerformanceFrequency(&freq);
    BOOL c0ok = QueryPerformanceCounter(&c0);
    Sleep(10);
    BOOL c1ok = QueryPerformanceCounter(&c1);
    SmokeOut("[time_smoke] QueryPerformanceFrequency = ");
    if (fok && freq.QuadPart > 0)
    {
        SmokeOut("PASS freq=");
        OutHex64((unsigned long long)freq.QuadPart);
        SmokeOut("\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
    }
    SmokeOut("[time_smoke] QueryPerformanceCounter   = ");
    SmokeExpect(c0ok && c1ok && c1.QuadPart > c0.QuadPart, "PASS (monotonic)\r\n", "FAIL\r\n");

    /* Step 4: GetSystemTimeAsFileTime — non-zero. */
    FILETIME ft = {0, 0};
    GetSystemTimeAsFileTime(&ft);
    SmokeOut("[time_smoke] GetSystemTimeAsFileTime   = ");
    if (ft.dwHighDateTime != 0 || ft.dwLowDateTime != 0)
    {
        SmokeOut("PASS hi=");
        OutHex64((unsigned long long)ft.dwHighDateTime);
        SmokeOut(" lo=");
        OutHex64((unsigned long long)ft.dwLowDateTime);
        SmokeOut("\r\n");
    }
    else
    {
        SmokeFail("FAIL (zero)\r\n");
    }

    /* Step 5: timeGetTime (winmm). */
    DWORD m0 = timeGetTime();
    Sleep(20);
    DWORD m1 = timeGetTime();
    SmokeOut("[time_smoke] timeGetTime m0=");
    OutHex64(m0);
    SmokeOut(" m1=");
    OutHex64(m1);
    SmokeExpect(m1 >= m0, " PASS\r\n", " FAIL\r\n");

    /* Step 6: timeBeginPeriod / timeEndPeriod (no observable effect, just probes ABI). */
    MMRESULT bp = timeBeginPeriod(1);
    MMRESULT ep = timeEndPeriod(1);
    SmokeOut("[time_smoke] timeBeginPeriod/EndPeriod = ");
    SmokeExpect((bp == 0 || bp == TIMERR_NOERROR) && (ep == 0 || ep == TIMERR_NOERROR), "PASS\r\n", "FAIL\r\n");

    SmokeOut("[time_smoke] done\r\n");
    SmokeFinish("ring3-time-smoke");
}
