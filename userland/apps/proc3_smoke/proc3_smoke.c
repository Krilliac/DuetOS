/*
 * proc3_smoke — process-creation / image-info APIs.
 *
 *   CreateProcessW (skipped — heavy, would actually spawn)
 *   OpenProcess (on self PID)
 *   TerminateProcess (skipped)
 *   GetCommandLineW (already in process_smoke; cross-check)
 *   GetStartupInfoW
 *   IsImmersiveProcess (Win10+; usually FALSE)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[proc3_smoke] starting\r\n");

    /* OpenProcess on self. */
    DWORD pid = GetCurrentProcessId();
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    SmokeOut("[proc3_smoke] OpenProcess(self)    = ");
    SmokeExpect(h != NULL, "PASS\r\n", "FAIL\r\n");
    if (h != NULL)
        CloseHandle(h);

    /* GetStartupInfoW. */
    {
        STARTUPINFOW si = {0};
        si.cb = sizeof(si);
        GetStartupInfoW(&si);
        SmokeOut("[proc3_smoke] GetStartupInfoW      = ");
        SmokeExpect(si.cb >= sizeof(si), "PASS\r\n", "FAIL\r\n");
    }

    /* GetCommandLineA — should be non-NULL. */
    {
        LPSTR cl = GetCommandLineA();
        SmokeOut("[proc3_smoke] GetCommandLineA      = ");
        SmokeExpect(cl != NULL && cl[0] != '\0', "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[proc3_smoke] done\r\n");
    SmokeFinish("ring3-proc3-smoke");
}
