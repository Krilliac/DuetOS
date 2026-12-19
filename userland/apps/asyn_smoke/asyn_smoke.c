/*
 * asyn_smoke — exercise async-procedure-call surface.
 *
 *   CreateWaitableTimer
 *   SetWaitableTimer (relative timeout)
 *   CancelWaitableTimer
 *   QueueUserAPC (skipped)
 *   RegisterWaitForSingleObject (skipped)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[asyn_smoke] starting\r\n");

    HANDLE t = CreateWaitableTimerW(NULL, FALSE, NULL);
    SmokeOut("[asyn_smoke] CreateWaitableTimerW = ");
    SmokeExpect(t != NULL, "PASS\r\n", "FAIL\r\n");

    if (t != NULL)
    {
        LARGE_INTEGER due = {0};
        due.QuadPart = -100 * 10000LL; /* 100 ms relative (negative) */
        BOOL set = SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE);
        SmokeOut("[asyn_smoke] SetWaitableTimer    = ");
        SmokeExpect(set, "PASS\r\n", "FAIL\r\n");

        DWORD r = WaitForSingleObject(t, 500);
        SmokeOut("[asyn_smoke] WaitForSingleObject(timer) = ");
        SmokeExpect(r == WAIT_OBJECT_0, "PASS\r\n", "FAIL\r\n");

        BOOL c = CancelWaitableTimer(t);
        SmokeOut("[asyn_smoke] CancelWaitableTimer = ");
        SmokeExpect(c, "PASS\r\n", "FAIL\r\n");

        CloseHandle(t);
    }

    SmokeOut("[asyn_smoke] done\r\n");
    SmokeFinish("ring3-asyn-smoke");
}
