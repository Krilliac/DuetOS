/*
 * cap_smoke — capability / token-info APIs.
 *
 *   GetCurrentProcessToken (pseudo-handle)
 *   PrivilegeCheck (skipped — needs LUID)
 *   CheckTokenMembership (skipped)
 *   ImpersonateSelf
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[cap_smoke] starting\r\n");

    BOOL ok = ImpersonateSelf(SecurityImpersonation);
    SmokeOut("[cap_smoke] ImpersonateSelf      = ");
    SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");

    BOOL r = RevertToSelf();
    SmokeOut("[cap_smoke] RevertToSelf         = ");
    SmokeExpect(r, "PASS\r\n", "FAIL\r\n");

    SmokeOut("[cap_smoke] done\r\n");
    SmokeFinish("ring3-cap-smoke");
}
