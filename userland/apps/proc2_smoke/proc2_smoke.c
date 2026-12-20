/*
 * proc2_smoke — extended process-introspection / control APIs.
 *
 *   GetExitCodeProcess (on self — should return STILL_ACTIVE)
 *   GetPriorityClass / SetPriorityClass
 *   GetProcessAffinityMask
 *   GetProcessHandleCount
 *   GetProcessIoCounters (skipped — needs IO_COUNTERS)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[proc2_smoke] starting\r\n");

    HANDLE me = GetCurrentProcess();

    /* GetExitCodeProcess on self — STILL_ACTIVE (259). */
    {
        DWORD ec = 0;
        BOOL ok = GetExitCodeProcess(me, &ec);
        SmokeOut("[proc2_smoke] GetExitCodeProcess  = ");
        SmokeExpect(ok && ec == STILL_ACTIVE, "PASS (STILL_ACTIVE)\r\n", "FAIL\r\n");
    }

    /* GetPriorityClass. */
    {
        DWORD pc = GetPriorityClass(me);
        SmokeOut("[proc2_smoke] GetPriorityClass    = ");
        SmokeExpect(pc != 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetProcessAffinityMask. */
    {
        DWORD_PTR proc_mask = 0, sys_mask = 0;
        BOOL ok = GetProcessAffinityMask(me, &proc_mask, &sys_mask);
        SmokeOut("[proc2_smoke] GetProcessAffinityMask = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    /* GetProcessHandleCount. */
    {
        DWORD cnt = 0;
        BOOL ok = GetProcessHandleCount(me, &cnt);
        SmokeOut("[proc2_smoke] GetProcessHandleCount = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[proc2_smoke] done\r\n");
    SmokeFinish("ring3-proc2-smoke");
}
