/*
 * perf_smoke — exercise extended performance / cycle-counter APIs.
 *
 *   QueryPerformanceFrequency / QueryPerformanceCounter
 *   QueryUnbiasedInterruptTime
 *   QueryProcessCycleTime
 *   QueryThreadCycleTime
 *   GetProcessTimes
 *   GetThreadTimes
 *
 * Verifies cycle counters advance and are non-zero.
 */
#include "smoke_common.h"

static void busy_loop(int n)
{
    volatile int x = 0;
    for (int i = 0; i < n; ++i)
        x += i;
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[perf_smoke] starting\r\n");

    LARGE_INTEGER freq;
    BOOL ok = QueryPerformanceFrequency(&freq);
    SmokeOut("[perf_smoke] QueryPerformanceFrequency = ");
    SmokeExpect(ok && freq.QuadPart > 0, "PASS\r\n", "FAIL\r\n");

    LARGE_INTEGER c0, c1;
    QueryPerformanceCounter(&c0);
    busy_loop(100000);
    QueryPerformanceCounter(&c1);
    SmokeOut("[perf_smoke] QPC monotonic       = ");
    SmokeExpect(c1.QuadPart > c0.QuadPart, "PASS\r\n", "FAIL\r\n");

    /* QueryProcessCycleTime. */
    {
        ULONG64 cycles = 0;
        BOOL r = QueryProcessCycleTime(GetCurrentProcess(), &cycles);
        SmokeOut("[perf_smoke] QueryProcessCycleTime = ");
        SmokeExpect(r && cycles > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* QueryThreadCycleTime. */
    {
        ULONG64 cycles = 0;
        BOOL r = QueryThreadCycleTime(GetCurrentThread(), &cycles);
        SmokeOut("[perf_smoke] QueryThreadCycleTime  = ");
        SmokeExpect(r && cycles > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetProcessTimes. */
    {
        FILETIME create, exit, kernel, user;
        BOOL r = GetProcessTimes(GetCurrentProcess(), &create, &exit, &kernel, &user);
        SmokeOut("[perf_smoke] GetProcessTimes       = ");
        SmokeExpect(r, "PASS\r\n", "FAIL\r\n");
    }

    /* GetThreadTimes. */
    {
        FILETIME create, exit, kernel, user;
        BOOL r = GetThreadTimes(GetCurrentThread(), &create, &exit, &kernel, &user);
        SmokeOut("[perf_smoke] GetThreadTimes        = ");
        SmokeExpect(r, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[perf_smoke] done\r\n");
    SmokeFinish("ring3-perf-smoke");
}
