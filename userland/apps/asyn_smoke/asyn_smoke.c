/*
 * asyn_smoke — exercise async-procedure-call surface.
 *
 *   CreateWaitableTimer
 *   SetWaitableTimer (relative timeout)
 *   CancelWaitableTimer
 *   QueueUserAPC (skipped)
 *   CreateTimerQueueTimer / DeleteTimerQueueTimer
 *   RegisterWaitForSingleObject / UnregisterWaitEx
 */
#include "smoke_common.h"

static volatile LONG g_calls;
static volatile LONG g_timed_out;

static VOID CALLBACK OnFire(PVOID arg, BOOLEAN timed_out)
{
    g_timed_out = timed_out;
    InterlockedIncrement(&g_calls);
    SetEvent((HANDLE)arg);
}

/* A program that takes a new timer for every wait. */
static void TestTimerPerWait(void)
{
    int ok = 1;
    for (int i = 0; i < 100 && ok; ++i)
    {
        HANDLE t = CreateWaitableTimerW(NULL, TRUE, NULL);
        LARGE_INTEGER due;
        due.QuadPart = -1;
        ok = t != NULL && SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE);
        if (ok && i % 20 == 0)
            ok = WaitForSingleObject(t, 5000) == WAIT_OBJECT_0;
        if (t != NULL)
            ok = CloseHandle(t) && ok;
    }
    SmokeCheck("[asyn_smoke] 100 timers in turn = ", ok, "PASS\r\n", "FAIL\r\n");
}

static void TestTimerQueue(void)
{
    HANDLE done = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE t = NULL;
    g_calls = 0;
    int ok = CreateTimerQueueTimer(&t, NULL, OnFire, done, 50, 0, WT_EXECUTEDEFAULT);
    ok = ok && WaitForSingleObject(done, 5000) == WAIT_OBJECT_0 && g_timed_out == TRUE;
    ok = ok && DeleteTimerQueueTimer(NULL, t, INVALID_HANDLE_VALUE) && g_calls == 1;
    SmokeCheck("[asyn_smoke] queue timer calls back = ", ok, "PASS\r\n", "FAIL\r\n");

    ok = CreateTimerQueueTimer(&t, NULL, OnFire, done, 10, 30, WT_EXECUTEDEFAULT);
    for (int i = 0; ok && i < 3; ++i)
        ok = WaitForSingleObject(done, 5000) == WAIT_OBJECT_0;
    ok = ok && DeleteTimerQueueTimer(NULL, t, INVALID_HANDLE_VALUE);
    const LONG after = g_calls;
    Sleep(100);
    ok = ok && g_calls == after;
    SmokeCheck("[asyn_smoke] periodic until deleted = ", ok, "PASS\r\n", "FAIL\r\n");
    CloseHandle(done);
}

static void TestRegisteredWait(void)
{
    HANDLE object = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE done = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE wait = NULL;
    g_calls = 0;
    int ok = RegisterWaitForSingleObject(&wait, object, OnFire, done, INFINITE, WT_EXECUTEDEFAULT);
    SetEvent(object);
    ok = ok && WaitForSingleObject(done, 5000) == WAIT_OBJECT_0 && g_timed_out == FALSE;
    ok = ok && UnregisterWaitEx(wait, INVALID_HANDLE_VALUE);
    /* The object is the program's own again. */
    SetEvent(object);
    ok = ok && WaitForSingleObject(object, 1000) == WAIT_OBJECT_0 && g_calls == 1;
    SmokeCheck("[asyn_smoke] registered wait calls back = ", ok, "PASS\r\n", "FAIL\r\n");

    ok = RegisterWaitForSingleObject(&wait, object, OnFire, done, 50, WT_EXECUTEONLYONCE);
    ok = ok && WaitForSingleObject(done, 5000) == WAIT_OBJECT_0 && g_timed_out == TRUE;
    ok = ok && UnregisterWaitEx(wait, INVALID_HANDLE_VALUE);
    SmokeCheck("[asyn_smoke] registered wait times out = ", ok, "PASS\r\n", "FAIL\r\n");
    CloseHandle(object);
    CloseHandle(done);
}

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

    TestTimerPerWait();
    TestTimerQueue();
    TestRegisteredWait();

    SmokeOut("[asyn_smoke] done\r\n");
    SmokeFinish("ring3-asyn-smoke");
}
