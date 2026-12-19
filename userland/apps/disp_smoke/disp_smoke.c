/*
 * disp_smoke — display-mode / monitor enumeration APIs.
 *
 *   EnumDisplaySettingsW
 *   ChangeDisplaySettingsW (skipped — would change display)
 *   GetSystemMetricsForDpi (Win10+)
 *   GetDpiForSystem
 *   GetDpiForWindow (skipped — needs window)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[disp_smoke] starting\r\n");

    /* EnumDisplaySettingsW for current mode. */
    {
        DEVMODEW dm = {0};
        dm.dmSize = sizeof(dm);
        BOOL ok = EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm);
        SmokeOut("[disp_smoke] EnumDisplaySettingsW = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    /* GetDpiForSystem. */
    {
        UINT dpi = GetDpiForSystem();
        SmokeOut("[disp_smoke] GetDpiForSystem      = ");
        SmokeExpect(dpi > 0, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[disp_smoke] done\r\n");
    SmokeFinish("ring3-disp-smoke");
}
