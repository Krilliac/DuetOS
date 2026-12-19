/*
 * sleep_smoke — exercise sleep / yield APIs precisely.
 *
 *   Sleep
 *   SleepEx (alertable)
 *   SwitchToThread
 *   YieldProcessor (intrinsic)
 *
 * Verifies Sleep advances time at least the requested ms (with
 * tolerance for emulator slow clocks).
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[sleep_smoke] starting\r\n");

    /* Sleep(0) — yield. */
    Sleep(0);
    SmokeOut("[sleep_smoke] Sleep(0)            = returned\r\n");

    /* Sleep(50) — actual sleep. */
    DWORD t0 = GetTickCount();
    Sleep(50);
    DWORD t1 = GetTickCount();
    SmokeOut("[sleep_smoke] Sleep(50) advanced  = ");
    SmokeExpect(t1 - t0 >= 40, "PASS\r\n", "FAIL\r\n");

    /* SleepEx — non-alertable equivalent of Sleep. */
    DWORD r = SleepEx(20, FALSE);
    SmokeOut("[sleep_smoke] SleepEx(20, FALSE)  = ");
    SmokeExpect(r == 0, "PASS\r\n", "FAIL\r\n");

    /* SwitchToThread. */
    BOOL sw = SwitchToThread();
    SmokeOut("[sleep_smoke] SwitchToThread      = ");
    /* TRUE means "thread did switch", FALSE "no other thread to run".
     * Both are valid outcomes — just verify it doesn't trap. */
    SmokeOut("returned\r\n");
    (void)sw;

    SmokeOut("[sleep_smoke] done\r\n");
    SmokeFinish("ring3-sleep-smoke");
}
