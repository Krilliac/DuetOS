/*
 * timer_smoke — exercise SetTimer / KillTimer (window timers),
 * CreateTimerQueue / DeleteTimerQueue, the waitable-timer surface
 * (CreateWaitableTimer / SetWaitableTimer / WaitForSingleObject),
 * and the multimedia-timer surface (timeSetEvent + TIMECALLBACK).
 */
#include "smoke_common.h"
#include <mmsystem.h>

static volatile LONG g_mm_callback_fired = 0;

static void __stdcall mm_timer_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)id;
    (void)msg;
    (void)p1;
    (void)p2;
    if (user == 0xC0FFEEU)
        g_mm_callback_fired = 1;
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[timer_smoke] starting\r\n");

    /* SetTimer(NULL, 0, ms, NULL) — schedules a WM_TIMER msg. */
    UINT_PTR id = SetTimer(NULL, 0, 100, NULL);
    SmokeOut("[timer_smoke] SetTimer            = ");
    SmokeExpect(id != 0, "PASS\r\n", "FAIL\r\n");

    if (id != 0)
    {
        BOOL k = KillTimer(NULL, id);
        SmokeOut("[timer_smoke] KillTimer           = ");
        SmokeExpect(k, "PASS\r\n", "FAIL\r\n");
    }

    /* CreateTimerQueue. */
    {
        HANDLE q = CreateTimerQueue();
        SmokeOut("[timer_smoke] CreateTimerQueue    = ");
        SmokeExpect(q != NULL, "PASS\r\n", "FAIL\r\n");
        if (q != NULL)
        {
            BOOL d = DeleteTimerQueue(q);
            SmokeOut("[timer_smoke] DeleteTimerQueue    = ");
            SmokeExpect(d, "PASS\r\n", "FAIL\r\n");
        }
    }

    /* CreateWaitableTimer + SetWaitableTimer + WaitForSingleObject.
     * Schedule fire 50 ms out (negative LARGE_INTEGER = relative
     * 100-ns intervals from now). Wait up to 500 ms — comfortably
     * past the 50 ms due time + the polling-thread's 10 ms cadence.
     * If the wait completes within budget, the polling-service-thread
     * path actually fired SetEvent. */
    {
        HANDLE wt = CreateWaitableTimerW(NULL, TRUE, NULL);
        SmokeOut("[timer_smoke] CreateWaitableTimer = ");
        SmokeExpect(wt != NULL, "PASS\r\n", "FAIL\r\n");
        if (wt != NULL)
        {
            LARGE_INTEGER due;
            due.QuadPart = -((LONGLONG)50 * 10000); /* 50 ms */
            BOOL set_ok = SetWaitableTimer(wt, &due, 0, NULL, NULL, FALSE);
            SmokeOut("[timer_smoke] SetWaitableTimer    = ");
            SmokeExpect(set_ok, "PASS\r\n", "FAIL\r\n");
            DWORD wr = WaitForSingleObject(wt, 500);
            SmokeOut("[timer_smoke] WaitForTimer fire   = ");
            SmokeExpect(wr == WAIT_OBJECT_0, "PASS\r\n", "FAIL\r\n");
            CloseHandle(wt);
        }
    }

    /* timeSetEvent — winmm multimedia timer. Schedule a 50 ms one-shot
     * with the test's user value, sleep ~150 ms, check that the
     * callback has fired. */
    {
        g_mm_callback_fired = 0;
        UINT mm_id = timeSetEvent(50, 5, mm_timer_cb, 0xC0FFEEU, TIME_ONESHOT);
        SmokeOut("[timer_smoke] timeSetEvent        = ");
        SmokeExpect(mm_id != 0, "PASS\r\n", "FAIL\r\n");
        Sleep(150);
        SmokeOut("[timer_smoke] mm callback fired   = ");
        SmokeExpect(g_mm_callback_fired, "PASS\r\n", "FAIL\r\n");
        if (mm_id != 0)
            timeKillEvent(mm_id);
    }

    SmokeOut("[timer_smoke] done\r\n");
    SmokeFinish("ring3-timer-smoke");
}
