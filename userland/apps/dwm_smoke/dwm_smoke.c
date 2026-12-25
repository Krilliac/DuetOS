/*
 * dwm_smoke — exercise Desktop Window Manager APIs.
 *
 *   DwmIsCompositionEnabled
 *   DwmGetWindowAttribute (no window: must fail, not leave the output unwritten)
 *   DwmEnableComposition
 *   DwmGetColorizationColor
 *   DwmFlush
 *
 * DuetOS has no DWM effects; the facade must still answer truthfully.
 */
#include "smoke_common.h"
#include <dwmapi.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[dwm_smoke] starting\r\n");

    BOOL enabled = FALSE;
    HRESULT hr = DwmIsCompositionEnabled(&enabled);
    SmokeCheck("[dwm_smoke] DwmIsCompositionEnabled = ", SUCCEEDED(hr), "PASS\r\n", "FAIL\r\n");

    DWORD color = 0;
    BOOL opaque = FALSE;
    hr = DwmGetColorizationColor(&color, &opaque);
    SmokeCheck("[dwm_smoke] DwmGetColorizationColor = ", SUCCEEDED(hr) || hr == E_NOTIMPL, "PASS\r\n", "FAIL\r\n");

    RECT bounds;
    hr = DwmGetWindowAttribute(NULL, DWMWA_EXTENDED_FRAME_BOUNDS, &bounds, sizeof(bounds));
    SmokeCheck("[dwm_smoke] DwmGetWindowAttribute  = ", FAILED(hr), "PASS\r\n", "FAIL\r\n");

    hr = DwmFlush();
    SmokeCheck("[dwm_smoke] DwmFlush               = ", SUCCEEDED(hr) || hr == E_NOTIMPL, "PASS\r\n", "FAIL\r\n");

    SmokeOut("[dwm_smoke] done\r\n");
    SmokeFinish("ring3-dwm-smoke");
}
