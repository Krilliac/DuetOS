/*
 * wmi_smoke — exercise the COM/WMI startup surface.
 *
 *   CoInitializeSecurity
 *   CoInitializeEx (already in com_smoke)
 *
 * v0: WMI is not available. Smoke = "doesn't trap when an
 * installer probes WMI".
 */
#include "smoke_common.h"
#include <objbase.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[wmi_smoke] starting\r\n");

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    SmokeOut("[wmi_smoke] CoInitializeEx        = ");
    SmokeExpect(SUCCEEDED(hr), "PASS\r\n", "FAIL\r\n");

    /* CoInitializeSecurity. */
    {
        HRESULT s = CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
                                         NULL, EOAC_NONE, NULL);
        SmokeOut("[wmi_smoke] CoInitializeSecurity  = ");
        SmokeExpect(SUCCEEDED(s) || s == RPC_E_TOO_LATE, "PASS\r\n", "FAIL\r\n");
    }

    CoUninitialize();
    SmokeOut("[wmi_smoke] done\r\n");
    SmokeFinish("ring3-wmi-smoke");
}
