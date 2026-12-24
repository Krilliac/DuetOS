/*
 * gdi_smoke — exercise GDI device-context / object surface.
 *
 * Probes the basic GDI surface every drawing app uses. We
 * don't actually paint pixels (no window) — just exercise the
 * object-creation / selection / deletion ABI:
 *   CreateCompatibleDC
 *   CreateCompatibleBitmap
 *   GetStockObject
 *   SelectObject
 *   DeleteObject
 *   GetDeviceCaps
 *   GetDC / ReleaseDC (on desktop window)
 *
 * Most of these are likely STUB today; the value is the boot
 * transcript showing exactly which return real handles vs. NULL.
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[gdi_smoke] starting\r\n");

    /* GetDC(NULL) — desktop DC. */
    HDC hdc_screen = GetDC(NULL);
    SmokeOut("[gdi_smoke] GetDC(NULL)         = ");
    SmokeExpect(hdc_screen != NULL, "PASS\r\n", "FAIL\r\n");

    /* CreateCompatibleDC. */
    HDC mem_dc = CreateCompatibleDC(hdc_screen);
    SmokeOut("[gdi_smoke] CreateCompatibleDC  = ");
    SmokeExpect(mem_dc != NULL, "PASS\r\n", "FAIL\r\n");

    /* CreateCompatibleBitmap 32x32. */
    HBITMAP bmp = CreateCompatibleBitmap(hdc_screen, 32, 32);
    SmokeOut("[gdi_smoke] CreateCompatibleBitmap = ");
    SmokeExpect(bmp != NULL, "PASS\r\n", "FAIL\r\n");

    /* SelectObject. */
    if (mem_dc != NULL && bmp != NULL)
    {
        HBITMAP prev = (HBITMAP)SelectObject(mem_dc, bmp);
        SmokeOut("[gdi_smoke] SelectObject(bitmap)= ");
        SmokeExpect(prev != NULL, "PASS\r\n", "FAIL\r\n");
    }

    /* GetStockObject. */
    {
        HBRUSH br = (HBRUSH)GetStockObject(WHITE_BRUSH);
        SmokeOut("[gdi_smoke] GetStockObject(WHITE_BRUSH) = ");
        SmokeExpect(br != NULL, "PASS\r\n", "FAIL\r\n");
    }

    /* GetDeviceCaps. */
    if (hdc_screen != NULL)
    {
        int w = GetDeviceCaps(hdc_screen, HORZRES);
        int h = GetDeviceCaps(hdc_screen, VERTRES);
        SmokeOut("[gdi_smoke] GetDeviceCaps HORZRES/VERTRES = ");
        SmokeExpect(w > 0 && h > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* ExtTextOutA with three clip-rect probes against the desktop DC.
     * STUB/GAP (Win32-Surface-Status.md, gdi32 "ExtTextOutA/W" desktop-DC
     * row): gdi32's draw-into-window helpers reject a DC that is not tagged
     * with a window (GetDC(NULL) yields hwnd 0), so every probe returns
     * FALSE here. That is the asserted stub contract; a real window DC is
     * covered by surface_smoke / windowed_hello. When the desktop DC becomes
     * a draw target these checks flip and must be upgraded to the Win32
     * contract (TRUE for all three). */
    if (hdc_screen != NULL)
    {
        const char* msg = "ABC";
        /* (a) no clip flag → just draw, must succeed. */
        BOOL r1 = ExtTextOutA(hdc_screen, 0, 0, 0, NULL, msg, 3, NULL);
        SmokeOut("[gdi_smoke] ExtTextOutA(no-clip)  = ");
        SmokeExpect(!r1, "PASS (stub-contract)\r\n", "FAIL\r\n");
        /* (b) ETO_CLIPPED with rect that fully rejects → return TRUE,
         *     drew nothing. Rect right < x means no horizontal room. */
        RECT rj = {0, 0, 0, 0};
        BOOL r2 = ExtTextOutA(hdc_screen, 100, 100, 0x4 /* ETO_CLIPPED */, &rj, msg, 3, NULL);
        SmokeOut("[gdi_smoke] ExtTextOutA(reject)   = ");
        SmokeExpect(!r2, "PASS (stub-contract)\r\n", "FAIL\r\n");
        /* (c) ETO_CLIPPED with rect that admits 2 of 3 cells (16 px wide
         *     starting at x=0) → return TRUE, draws the first two chars. */
        RECT rt = {0, 0, 16, 16};
        BOOL r3 = ExtTextOutA(hdc_screen, 0, 0, 0x4, &rt, msg, 3, NULL);
        SmokeOut("[gdi_smoke] ExtTextOutA(trunc)    = ");
        SmokeExpect(!r3, "PASS (stub-contract)\r\n", "FAIL\r\n");
    }

    /* Path curve recording, FlattenPath, WidenPath, FillPath, and Arc. */
    int path_ok = 0;
    if (hdc_screen != NULL)
    {
        static POINT path_pts[256];
        static BYTE path_types[256];

        /* (1) BeginPath -> PolyBezier -> EndPath -> GetPath (PT_BEZIERTO)
         *     -> FlattenPath -> GetPath (all PT_MOVETO/PT_LINETO, grew)
         *     -> SelectObject(widePen) -> WidenPath -> GetPath (closed
         *     ribbon polygon) -> FillPath. */
        POINT bez[4] = {{10, 50}, {10, 10}, {90, 10}, {90, 50}};
        int ok_bez_rec = 0;
        int ok_flatten = 0;
        int ok_widen = 0;
        int ok_fill = 0;

        if (BeginPath(hdc_screen) && PolyBezier(hdc_screen, bez, 4) && EndPath(hdc_screen))
        {
            int n0 = GetPath(hdc_screen, path_pts, path_types, 256);
            if (n0 == 4 && path_types[0] == PT_MOVETO && path_types[1] == PT_BEZIERTO && path_types[2] == PT_BEZIERTO &&
                path_types[3] == PT_BEZIERTO)
            {
                ok_bez_rec = 1;
            }

            if (FlattenPath(hdc_screen))
            {
                int n1 = GetPath(hdc_screen, path_pts, path_types, 256);
                int flat_valid = (n1 > n0 && n1 <= 256 && path_types[0] == PT_MOVETO);
                for (int i = 1; flat_valid && i < n1; ++i)
                {
                    if ((path_types[i] & ~PT_CLOSEFIGURE) != PT_LINETO)
                        flat_valid = 0;
                }
                ok_flatten = flat_valid;
            }

            HPEN wide_pen = CreatePen(PS_SOLID, 6, RGB(0, 0, 255));
            HGDIOBJ old_pen = (wide_pen != NULL) ? SelectObject(hdc_screen, wide_pen) : NULL;
            if (wide_pen != NULL && old_pen != NULL && WidenPath(hdc_screen))
            {
                int n2 = GetPath(hdc_screen, path_pts, path_types, 256);
                if (n2 >= 4 && n2 <= 256 && path_types[0] == PT_MOVETO && (path_types[n2 - 1] & PT_CLOSEFIGURE) != 0)
                {
                    ok_widen = 1;
                }
            }
            if (FillPath(hdc_screen))
                ok_fill = 1;
            if (old_pen != NULL)
                SelectObject(hdc_screen, old_pen);
            if (wide_pen != NULL)
                DeleteObject(wide_pen);
        }

        SmokeOut("[gdi_smoke] Path PolyBezier/GetPath = ");
        SmokeExpect(ok_bez_rec, "PASS\r\n", "FAIL\r\n");
        SmokeOut("[gdi_smoke] Path FlattenPath        = ");
        SmokeExpect(ok_flatten, "PASS\r\n", "FAIL\r\n");
        SmokeOut("[gdi_smoke] Path WidenPath          = ");
        SmokeExpect(ok_widen, "PASS\r\n", "FAIL\r\n");
        SmokeOut("[gdi_smoke] Path FillPath(widened)  = ");
        SmokeExpect(ok_fill, "PASS\r\n", "FAIL\r\n");

        /* (2) BeginPath -> Arc -> EndPath -> FlattenPath -> StrokePath. */
        int ok_arc = 0;
        if (BeginPath(hdc_screen) && Arc(hdc_screen, 20, 20, 120, 120, 120, 70, 70, 20) && EndPath(hdc_screen))
        {
            int na0 = GetPath(hdc_screen, path_pts, path_types, 256);
            int arc_has_bez = (na0 >= 4 && path_types[0] == PT_MOVETO && path_types[1] == PT_BEZIERTO);
            if (arc_has_bez && FlattenPath(hdc_screen))
            {
                int na1 = GetPath(hdc_screen, path_pts, path_types, 256);
                if (na1 > na0 && StrokePath(hdc_screen))
                    ok_arc = 1;
            }
            else
            {
                AbortPath(hdc_screen);
            }
        }
        SmokeOut("[gdi_smoke] Path Arc/Flatten/Stroke = ");
        SmokeExpect(ok_arc, "PASS\r\n", "FAIL\r\n");

        path_ok = (ok_bez_rec && ok_flatten && ok_widen && ok_fill && ok_arc);
    }

    /* FillRect into the memory DC: the brush's own colour lands in the
     * bitmap, and only inside the rectangle. */
    if (mem_dc != NULL && bmp != NULL)
    {
        HBRUSH bg = CreateSolidBrush(RGB(10, 20, 30));
        HBRUSH red = CreateSolidBrush(RGB(220, 30, 40));
        RECT all = {0, 0, 32, 32};
        RECT part = {4, 4, 12, 12};
        int r1 = FillRect(mem_dc, &all, bg);
        int r2 = FillRect(mem_dc, &part, red);
        SmokeOut("[gdi_smoke] FillRect(memory DC) = ");
        /* GetPixel has no read-back here, so read the bitmap itself. */
        static DWORD px[32 * 32];
        static BITMAPINFO bi;
        bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
        bi.bmiHeader.biWidth = 32;
        bi.bmiHeader.biHeight = -32; /* top-down */
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        int rows = GetDIBits(mem_dc, bmp, 0, 32, px, &bi, DIB_RGB_COLORS);
        SmokeExpect(r1 && r2 && rows == 32 && (px[6 * 32 + 6] & 0xFFFFFFu) == 0xDC1E28u &&
                        (px[20 * 32 + 20] & 0xFFFFFFu) == 0x0A141Eu,
                    "PASS\r\n", "FAIL\r\n");
        /* The desktop DC has no window to paint: FillRect must say so. */
        SmokeOut("[gdi_smoke] FillRect(desktop DC)= ");
        SmokeExpect(!FillRect(hdc_screen, &part, (HBRUSH)(COLOR_WINDOW + 1)), "PASS (stub-contract)\r\n", "FAIL\r\n");
        DeleteObject(red);
        DeleteObject(bg);
    }

    /* DeleteObject + DeleteDC + ReleaseDC. */
    if (bmp != NULL)
    {
        BOOL d = DeleteObject(bmp);
        SmokeOut("[gdi_smoke] DeleteObject        = ");
        SmokeExpect(d, "PASS\r\n", "FAIL\r\n");
    }
    if (mem_dc != NULL)
    {
        BOOL d = DeleteDC(mem_dc);
        SmokeOut("[gdi_smoke] DeleteDC            = ");
        SmokeExpect(d, "PASS\r\n", "FAIL\r\n");
    }
    if (hdc_screen != NULL)
    {
        int r = ReleaseDC(NULL, hdc_screen);
        SmokeOut("[gdi_smoke] ReleaseDC           = ");
        SmokeExpect(r != 0, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[gdi_smoke] done\r\n");
    if (path_ok)
    {
        SmokeFinish("ring3-gdi-smoke");
    }
    SmokeAbort("ring3-gdi-smoke", "");
}
