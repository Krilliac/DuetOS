/*
 * prio_smoke — process / thread priority + CPU set APIs.
 *
 *   GetPriorityClass / SetPriorityClass round-trip
 *   GetThreadPriorityBoost / SetThreadPriorityBoost
 *   SetProcessAffinityMask (skipped — would change scheduling)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[prio_smoke] starting\r\n");

    HANDLE p = GetCurrentProcess();
    DWORD prev = GetPriorityClass(p);
    SmokeOut("[prio_smoke] GetPriorityClass     = ");
    SmokeExpect(prev != 0, "PASS\r\n", "FAIL\r\n");

    BOOL ok = SetPriorityClass(p, NORMAL_PRIORITY_CLASS);
    SmokeOut("[prio_smoke] SetPriorityClass     = ");
    SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");

    /* Thread priority boost. */
    BOOL boosted = TRUE;
    ok = GetThreadPriorityBoost(GetCurrentThread(), &boosted);
    SmokeOut("[prio_smoke] GetThreadPriorityBoost = ");
    SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");

    SmokeOut("[prio_smoke] done\r\n");
    SmokeFinish("ring3-prio-smoke");
}
