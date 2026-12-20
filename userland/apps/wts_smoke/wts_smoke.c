/*
 * wts_smoke — exercise wtsapi32 terminal-services APIs.
 *
 *   WTSGetActiveConsoleSessionId
 *   WTSQuerySessionInformationW (skipped — needs session)
 *   WTSEnumerateSessionsW (skipped)
 *   ProcessIdToSessionId
 */
#include "smoke_common.h"
#include <wtsapi32.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[wts_smoke] starting\r\n");

    DWORD sid = WTSGetActiveConsoleSessionId();
    SmokeOut("[wts_smoke] WTSGetActiveConsoleSessionId = ");
    SmokeExpect(sid != 0xFFFFFFFFu, "PASS\r\n", "FAIL\r\n");

    /* ProcessIdToSessionId. */
    {
        DWORD sid2 = 0;
        BOOL ok = ProcessIdToSessionId(GetCurrentProcessId(), &sid2);
        SmokeOut("[wts_smoke] ProcessIdToSessionId = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[wts_smoke] done\r\n");
    SmokeFinish("ring3-wts-smoke");
}
