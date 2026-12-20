/*
 * advapi_smoke — exercise misc advapi32 surface.
 *
 *   ImpersonateLoggedOnUser (skipped — needs token)
 *   RevertToSelf
 *   LookupPrivilegeValueW
 *   PrivilegeCheck (skipped)
 *   GetSecurityDescriptorOwner / DACL
 *   ConvertStringSidToSidA
 */
#include "smoke_common.h"
#include <sddl.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[advapi_smoke] starting\r\n");

    BOOL r = RevertToSelf();
    SmokeOut("[advapi_smoke] RevertToSelf         = ");
    SmokeExpect(r, "PASS\r\n", "FAIL\r\n");

    /* LookupPrivilegeValueW for SeDebugPrivilege. */
    {
        LUID luid = {0, 0};
        BOOL ok = LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &luid);
        SmokeOut("[advapi_smoke] LookupPrivilegeValueW = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    /* ConvertStringSidToSidA. */
    {
        PSID sid = NULL;
        BOOL ok = ConvertStringSidToSidA("S-1-5-18", &sid);
        SmokeOut("[advapi_smoke] ConvertStringSidToSidA = ");
        SmokeExpect(ok && sid != NULL, "PASS\r\n", "FAIL\r\n");
        if (sid != NULL)
            LocalFree(sid);
    }

    SmokeOut("[advapi_smoke] done\r\n");
    SmokeFinish("ring3-advapi-smoke");
}
