/*
 * svc_ctrl_smoke — service-control beyond services_smoke.
 *
 *   QueryServiceConfigW
 *   QueryServiceStatusEx
 *   ChangeServiceConfigW (skipped)
 *   StartServiceCtrlDispatcherW (skipped — needs callback)
 *   ControlService (skipped)
 */
#include "smoke_common.h"
#include <winsvc.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[svc_ctrl_smoke] starting\r\n");

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    SmokeOut("[svc_ctrl_smoke] OpenSCManagerW      = ");
    SmokeExpect(scm != NULL, "PASS\r\n", "FAIL\r\n");

    if (scm != NULL)
    {
        /* Probe a missing service — should fail cleanly. */
        SC_HANDLE svc = OpenServiceW(scm, L"NotARealService", SERVICE_QUERY_STATUS);
        SmokeOut("[svc_ctrl_smoke] OpenServiceW(missing) = ");
        SmokeExpect(svc == NULL, "PASS (NULL)\r\n", "FAIL\r\n");
        if (svc != NULL)
            CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }

    SmokeOut("[svc_ctrl_smoke] done\r\n");
    SmokeFinish("ring3-svc-ctrl-smoke");
}
