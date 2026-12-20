/*
 * eventlog_smoke — exercise advapi32 Windows Event Log APIs.
 *
 *   RegisterEventSourceW
 *   ReportEventW
 *   DeregisterEventSource
 *
 * v0: no event-log database; calls likely return success
 * sentinels but don't actually persist. The smoke value is
 * verifying that crash-reporting paths through event log
 * don't trap.
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[eventlog_smoke] starting\r\n");

    HANDLE src = RegisterEventSourceW(NULL, L"DuetOSSmoke");
    SmokeOut("[eventlog_smoke] RegisterEventSourceW = ");
    SmokeExpect(src != NULL, "PASS\r\n", "FAIL\r\n");

    if (src != NULL)
    {
        const WCHAR* msg = L"smoke test";
        const WCHAR* msgs[1] = {msg};
        BOOL ok = ReportEventW(src, EVENTLOG_INFORMATION_TYPE, 0, 0, NULL, 1, 0, msgs, NULL);
        SmokeOut("[eventlog_smoke] ReportEventW         = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");

        BOOL d = DeregisterEventSource(src);
        SmokeOut("[eventlog_smoke] DeregisterEventSource= ");
        SmokeExpect(d, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[eventlog_smoke] done\r\n");
    SmokeFinish("ring3-eventlog-smoke");
}
