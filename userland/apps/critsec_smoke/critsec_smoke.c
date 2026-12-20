/*
 * critsec_smoke — exercise critical-section APIs.
 *
 * Critical sections are kernel32's lightweight per-process
 * mutex (no kernel transition for uncontended acquires). Every
 * MSVC C++ runtime relies on them for static-init guards.
 *   InitializeCriticalSection
 *   InitializeCriticalSectionAndSpinCount
 *   EnterCriticalSection / LeaveCriticalSection (recursive)
 *   TryEnterCriticalSection (non-blocking)
 *   DeleteCriticalSection
 *
 * Single-threaded test: verifies recursive acquire works, verifies
 * the count balances. Real contention testing needs a second
 * thread which thread_stress already does.
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[critsec_smoke] starting\r\n");

    CRITICAL_SECTION cs;
    InitializeCriticalSection(&cs);
    SmokeOut("[critsec_smoke] InitializeCriticalSection   = returned\r\n");

    /* Recursive acquire — same thread should succeed N times. */
    EnterCriticalSection(&cs);
    EnterCriticalSection(&cs);
    EnterCriticalSection(&cs);
    SmokeOut("[critsec_smoke] EnterCriticalSection x3     = returned (no deadlock)\r\n");

    LeaveCriticalSection(&cs);
    LeaveCriticalSection(&cs);
    LeaveCriticalSection(&cs);
    SmokeOut("[critsec_smoke] LeaveCriticalSection x3     = returned (balanced)\r\n");

    /* TryEnterCriticalSection on a free CS. */
    BOOL got = TryEnterCriticalSection(&cs);
    SmokeOut("[critsec_smoke] TryEnterCriticalSection     = ");
    SmokeExpect(got, "PASS\r\n", "FAIL\r\n");
    if (got)
        LeaveCriticalSection(&cs);

    DeleteCriticalSection(&cs);
    SmokeOut("[critsec_smoke] DeleteCriticalSection       = returned\r\n");

    /* InitializeCriticalSectionAndSpinCount. */
    CRITICAL_SECTION cs2;
    BOOL ok = InitializeCriticalSectionAndSpinCount(&cs2, 4000);
    SmokeOut("[critsec_smoke] InitializeCSWithSpinCount   = ");
    SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    if (ok)
    {
        EnterCriticalSection(&cs2);
        LeaveCriticalSection(&cs2);
        DeleteCriticalSection(&cs2);
    }

    SmokeOut("[critsec_smoke] done\r\n");
    SmokeFinish("ring3-critsec-smoke");
}
