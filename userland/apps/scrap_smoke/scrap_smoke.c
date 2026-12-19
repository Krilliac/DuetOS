/*
 * scrap_smoke — exercise odd / rarely-touched user32 surface
 * not covered elsewhere.
 *
 *   ExitWindowsEx (skipped — would shutdown)
 *   GetCursor / SetCursor
 *   GetCaretBlinkTime / SetCaretBlinkTime (already in stub list)
 *   AnyPopup
 *   GetGUIThreadInfo (skipped)
 *   BlockInput
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[scrap_smoke] starting\r\n");

    /* GetCaretBlinkTime — sane default. */
    UINT bt = GetCaretBlinkTime();
    SmokeOut("[scrap_smoke] GetCaretBlinkTime    = ");
    SmokeExpect(bt > 0 && bt != INFINITE, "PASS\r\n", "FAIL\r\n");

    /* AnyPopup — there are no popups in the smoke environment;
     * should return FALSE. */
    BOOL pop = AnyPopup();
    SmokeOut("[scrap_smoke] AnyPopup             = ");
    SmokeExpect(!pop, "PASS (FALSE)\r\n", "FAIL\r\n");

    /* SetCursor(NULL) — round-trip with GetCursor. */
    {
        HCURSOR prev = SetCursor(NULL);
        SetCursor(prev);
        SmokeOut("[scrap_smoke] SetCursor round-trip = returned\r\n");
    }

    /* GetCursor. */
    {
        HCURSOR c = GetCursor();
        SmokeOut("[scrap_smoke] GetCursor            = ");
        SmokeOut("returned\r\n");
        (void)c;
    }

    /* BlockInput(FALSE) — no admin, returns FALSE. */
    {
        BOOL b = BlockInput(FALSE);
        SmokeOut("[scrap_smoke] BlockInput(FALSE)    = ");
        SmokeOut("returned\r\n");
        (void)b;
    }

    SmokeOut("[scrap_smoke] done\r\n");
    SmokeFinish("ring3-scrap-smoke");
}
