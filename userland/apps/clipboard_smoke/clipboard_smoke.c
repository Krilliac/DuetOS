/*
 * clipboard_smoke — exercise user32 clipboard surface.
 *
 * Probes the cut/copy/paste plumbing every editor uses:
 *   OpenClipboard(NULL)
 *   EmptyClipboard
 *   SetClipboardData(CF_TEXT, hdata)  (skipped — needs HGLOBAL)
 *   GetClipboardData(CF_TEXT)
 *   IsClipboardFormatAvailable
 *   CloseClipboard
 *   CountClipboardFormats
 *
 * v0: clipboard is likely STUB. Smoke = doesn't trap.
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[clipboard_smoke] starting\r\n");

    BOOL open = OpenClipboard(NULL);
    SmokeOut("[clipboard_smoke] OpenClipboard         = ");
    SmokeExpect(open, "PASS\r\n", "FAIL\r\n");

    if (open)
    {
        /* Emptied while open, so the next two checks are deterministic. */
        SmokeOut("[clipboard_smoke] EmptyClipboard        = ");
        SmokeExpect(EmptyClipboard() != FALSE, "PASS\r\n", "FAIL\r\n");

        SmokeOut("[clipboard_smoke] IsClipboardFormatAvailable = ");
        SmokeExpect(!IsClipboardFormatAvailable(CF_TEXT), "PASS (no, as expected)\r\n", "FAIL\r\n");

        SmokeOut("[clipboard_smoke] CountClipboardFormats = ");
        SmokeExpect(CountClipboardFormats() == 0, "PASS\r\n", "FAIL\r\n");

        SmokeOut("[clipboard_smoke] CloseClipboard        = ");
        SmokeExpect(CloseClipboard() != FALSE, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[clipboard_smoke] done\r\n");
    SmokeFinish("ring3-clipboard-smoke");
}
