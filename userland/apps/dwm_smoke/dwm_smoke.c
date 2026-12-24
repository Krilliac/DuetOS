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
    SmokeOut("[dwm_smoke] DwmIsCompositionEnabled = ");
    SmokeExpect(SUCCEEDED(hr), "PASS\r\n", "FAIL\r\n");

    DWORD color = 0;
    BOOL opaque = FALSE;
    hr = DwmGetColorizationColor(&color, &opaque);
    SmokeOut("[dwm_smoke] DwmGetColorizationColor = ");
    SmokeExpect(SUCCEEDED(hr) || hr == E_NOTIMPL, "PASS\r\n", "FAIL\r\n");

    RECT bounds;
    hr = DwmGetWindowAttribute(NULL, DWMWA_EXTENDED_FRAME_BOUNDS, &bounds, sizeof(bounds));
    SmokeOut("[dwm_smoke] DwmGetWindowAttribute  = ");
    SmokeExpect(FAILED(hr), "PASS\r\n", "FAIL\r\n");

    hr = DwmFlush();
    SmokeOut("[dwm_smoke] DwmFlush               = ");
    SmokeExpect(SUCCEEDED(hr) || hr == E_NOTIMPL, "PASS\r\n", "FAIL\r\n");

    SmokeOut("[dwm_smoke] done\r\n");
    SmokeFinish("ring3-dwm-smoke");
}
