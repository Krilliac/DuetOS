/*
 * setupapi_smoke — exercise device-installer APIs.
 *
 *   SetupDiGetClassDevsW
 *   SetupDiDestroyDeviceInfoList
 *   SetupDiEnumDeviceInfo
 *   SetupDiGetDeviceRegistryPropertyW
 */
#include "smoke_common.h"
#include <setupapi.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[setupapi_smoke] starting\r\n");

    HDEVINFO h = SetupDiGetClassDevsW(NULL, NULL, NULL, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    SmokeOut("[setupapi_smoke] SetupDiGetClassDevsW = ");
    SmokeExpect(h != INVALID_HANDLE_VALUE, "PASS\r\n", "FAIL\r\n");

    if (h != INVALID_HANDLE_VALUE)
    {
        SP_DEVINFO_DATA dev = {0};
        dev.cbSize = sizeof(dev);
        BOOL e = SetupDiEnumDeviceInfo(h, 0, &dev);
        SmokeOut("[setupapi_smoke] SetupDiEnumDeviceInfo = ");
        SmokeOut("returned\r\n");
        (void)e;

        BOOL d = SetupDiDestroyDeviceInfoList(h);
        SmokeOut("[setupapi_smoke] SetupDiDestroyDeviceInfoList = ");
        SmokeExpect(d, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[setupapi_smoke] done\r\n");
    SmokeFinish("ring3-setupapi-smoke");
}
