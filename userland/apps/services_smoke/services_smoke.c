/*
 * services_smoke — exercise advapi32 service-control APIs.
 *
 * Probes the SCM surface every Windows service installer / control
 * tool uses. v0 has no service framework yet so most are STUB:
 *   OpenSCManagerW
 *   EnumServicesStatusW (callback — skipped)
 *   OpenServiceW
 *   CreateServiceW (skipped — would mutate state)
 *   QueryServiceStatus
 *   ControlService (skipped)
 *   CloseServiceHandle
 */
#include "smoke_common.h"
#include <winsvc.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[services_smoke] starting\r\n");

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    SmokeOut("[services_smoke] OpenSCManagerW       = ");
    SmokeExpect(scm != NULL, "PASS\r\n", "FAIL\r\n");

    if (scm != NULL)
    {
        /* OpenServiceW on a service that doesn't exist — should
         * fail cleanly, not trap. */
        SC_HANDLE svc = OpenServiceW(scm, L"DuetOSDefinitelyMissingService", SERVICE_QUERY_STATUS);
        SmokeOut("[services_smoke] OpenServiceW(missing) = ");
        SmokeExpect(svc == NULL, "PASS (NULL, as expected)\r\n", "FAIL\r\n");
        if (svc != NULL)
            CloseServiceHandle(svc);

        BOOL c = CloseServiceHandle(scm);
        SmokeOut("[services_smoke] CloseServiceHandle    = ");
        SmokeExpect(c, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[services_smoke] done\r\n");
    SmokeFinish("ring3-services-smoke");
}
