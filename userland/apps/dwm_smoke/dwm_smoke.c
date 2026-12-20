/*
 * dwm_smoke — exercise Desktop Window Manager APIs.
 *
 *   DwmIsCompositionEnabled
 *   DwmGetWindowAttribute (skipped — needs HWND)
 *   DwmEnableComposition
 *   DwmGetColorizationColor
 *   DwmFlush
 *
 * v0: DWM is not implemented; calls return E_NOTIMPL or sentinel.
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

    hr = DwmFlush();
    SmokeOut("[dwm_smoke] DwmFlush               = ");
    SmokeExpect(SUCCEEDED(hr) || hr == E_NOTIMPL, "PASS\r\n", "FAIL\r\n");

    SmokeOut("[dwm_smoke] done\r\n");
    SmokeFinish("ring3-dwm-smoke");
}
