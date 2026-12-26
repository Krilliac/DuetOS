/*
 * multimon_smoke — exercise multi-monitor / display APIs.
 *
 *   GetSystemMetrics(SM_CXSCREEN/SM_CYSCREEN)
 *   GetSystemMetrics(SM_CMONITORS)
 *   EnumDisplayMonitors (callback)
 *   MonitorFromPoint
 *   GetMonitorInfoW
 *   EnumDisplayDevicesW
 *
 * v0: compositor is single-monitor. Most should PASS with a
 * primary monitor reported.
 */
#include "smoke_common.h"

static int g_mon_count = 0;
static RECT g_mon_rect;
static BOOL CALLBACK mon_cb(HMONITOR h, HDC dc, LPRECT r, LPARAM p)
{
    (void)h;
    (void)dc;
    (void)p;
    g_mon_rect = *r;
    ++g_mon_count;
    return TRUE;
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[multimon_smoke] starting\r\n");

    int cx = GetSystemMetrics(SM_CXSCREEN);
    int cy = GetSystemMetrics(SM_CYSCREEN);
    SmokeOut("[multimon_smoke] GetSystemMetrics(screen) = ");
    SmokeExpect(cx > 0 && cy > 0, "PASS\r\n", "FAIL\r\n");

    int nm = GetSystemMetrics(SM_CMONITORS);
    SmokeOut("[multimon_smoke] GetSystemMetrics(SM_CMONITORS) = ");
    SmokeExpect(nm >= 1, "PASS\r\n", "FAIL\r\n");

    /* EnumDisplayMonitors. */
    g_mon_count = 0;
    BOOL ok = EnumDisplayMonitors(NULL, NULL, mon_cb, 0);
    SmokeOut("[multimon_smoke] EnumDisplayMonitors  = ");
    SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");

    /* MonitorFromPoint(0,0) — should return the primary monitor. */
    {
        POINT pt = {0, 0};
        HMONITOR m = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
        SmokeOut("[multimon_smoke] MonitorFromPoint     = ");
        SmokeExpect(m != NULL, "PASS\r\n", "FAIL\r\n");
    }

    /* The monitor is the size of the current mode, and the work area is what
     * a maximised window gets: SPI_GETWORKAREA must agree. */
    {
        POINT pt = {0, 0};
        MONITORINFO mi;
        RECT spi = {0, 0, 0, 0};
        mi.cbSize = sizeof(mi);
        BOOL r = GetMonitorInfoW(MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY), &mi);
        SmokeOut("[multimon_smoke] GetMonitorInfoW = GetSystemMetrics = ");
        SmokeExpect(r && mi.rcMonitor.left == 0 && mi.rcMonitor.top == 0 && mi.rcMonitor.right == cx &&
                        mi.rcMonitor.bottom == cy && g_mon_count == 1 && g_mon_rect.right == cx &&
                        g_mon_rect.bottom == cy,
                    "PASS\r\n", "FAIL\r\n");
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &spi, 0);
        SmokeOut("[multimon_smoke] work area            = ");
        SmokeExpect(r && mi.rcWork.left >= 0 && mi.rcWork.top >= 0 && mi.rcWork.right <= cx && mi.rcWork.bottom <= cy &&
                        mi.rcWork.left < mi.rcWork.right && mi.rcWork.top < mi.rcWork.bottom &&
                        spi.left == mi.rcWork.left && spi.top == mi.rcWork.top && spi.right == mi.rcWork.right &&
                        spi.bottom == mi.rcWork.bottom,
                    "PASS\r\n", "FAIL\r\n");
    }

    /* EnumDisplayDevicesW. */
    {
        DISPLAY_DEVICEW dd = {0};
        dd.cb = sizeof(dd);
        BOOL r = EnumDisplayDevicesW(NULL, 0, &dd, 0);
        SmokeOut("[multimon_smoke] EnumDisplayDevicesW  = ");
        SmokeExpect(r, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[multimon_smoke] done\r\n");
    SmokeFinish("ring3-multimon-smoke");
}
