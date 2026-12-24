/*
 * clipboard_smoke — exercise user32 clipboard surface.
 *
 * Probes the cut/copy/paste plumbing every editor uses:
 *   OpenClipboard(NULL)
 *   EmptyClipboard
 *   SetClipboardData(CF_UNICODETEXT) from an HGLOBAL
 *   GetClipboardData(CF_UNICODETEXT / CF_TEXT)
 *   IsClipboardFormatAvailable
 *   CloseClipboard
 *   CountClipboardFormats
 *
 * The kernel refuses the clipboard to everyone while the login gate is up, and
 * the boot battery may start this program before anyone signed in. So it waits
 * for the first EmptyClipboard that is served, and reports SKIP if none is.
 * No call tells it why it was refused, so a clipboard that is broken for every
 * caller also ends as SKIP: only a PASS shows that the clipboard works.
 */
#include "smoke_common.h"

/* Well below the battery watchdog's 10 minutes, which wait for every row. */
#define GATE_WAIT_MS 60000u
#define GATE_POLL_MS 500u

static BOOL EmptyOnceServed(void)
{
    DWORD waited;
    for (waited = 0; !EmptyClipboard(); waited += GATE_POLL_MS)
    {
        if (waited >= GATE_WAIT_MS)
            return FALSE;
        if (waited == 0)
            SmokeOut("[clipboard_smoke] refused; waiting for the sign-in\r\n");
        Sleep(GATE_POLL_MS);
    }
    return TRUE;
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[clipboard_smoke] starting\r\n");

    BOOL open = OpenClipboard(NULL);
    SmokeOut("[clipboard_smoke] OpenClipboard         = ");
    SmokeExpect(open, "PASS\r\n", "FAIL\r\n");

    if (open)
    {
        /* Emptied while open, so the next two checks are deterministic. */
        if (!EmptyOnceServed())
        {
            SmokeSkip("ring3-clipboard-smoke", "clipboard refused for 60 s: nobody signed in?");
            return;
        }
        SmokeOut("[clipboard_smoke] EmptyClipboard        = served\r\n");

        SmokeOut("[clipboard_smoke] IsClipboardFormatAvailable = ");
        SmokeExpect(!IsClipboardFormatAvailable(CF_TEXT), "PASS (no, as expected)\r\n", "FAIL\r\n");

        SmokeOut("[clipboard_smoke] CountClipboardFormats = ");
        SmokeExpect(CountClipboardFormats() == 0, "PASS\r\n", "FAIL\r\n");

        /* "caf<e-acute> <euro>" out and back through the kernel clipboard. */
        static const WCHAR kText[] = {'c', 'a', 'f', 0xE9, ' ', 0x20AC, 0};
        BOOL same = FALSE;
        HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, sizeof(kText));
        if (mem != NULL)
        {
            WCHAR* w = (WCHAR*)GlobalLock(mem);
            for (int i = 0; i < 7; ++i)
                w[i] = kText[i];
            GlobalUnlock(mem);
            SmokeOut("[clipboard_smoke] SetClipboardData      = ");
            SmokeExpect(SetClipboardData(CF_UNICODETEXT, mem) != NULL, "PASS\r\n", "FAIL\r\n");
        }
        HANDLE got = GetClipboardData(CF_UNICODETEXT);
        if (got != NULL)
        {
            const WCHAR* w = (const WCHAR*)GlobalLock(got);
            same = TRUE;
            for (int i = 0; i < 7; ++i)
                if (w[i] != kText[i])
                    same = FALSE;
            GlobalUnlock(got);
        }
        SmokeOut("[clipboard_smoke] Unicode round trip    = ");
        SmokeExpect(same, "PASS\r\n", "FAIL\r\n");
        got = GetClipboardData(CF_TEXT);
        SmokeOut("[clipboard_smoke] synthesized CF_TEXT   = ");
        SmokeExpect(got != NULL && ((const unsigned char*)got)[3] == 0xE9 && ((const unsigned char*)got)[5] == 0x80,
                    "PASS\r\n", "FAIL\r\n");
        SmokeOut("[clipboard_smoke] format available now  = ");
        SmokeExpect(IsClipboardFormatAvailable(CF_UNICODETEXT) && CountClipboardFormats() == 2, "PASS\r\n", "FAIL\r\n");

        SmokeOut("[clipboard_smoke] CloseClipboard        = ");
        SmokeExpect(CloseClipboard() != FALSE, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[clipboard_smoke] done\r\n");
    SmokeFinish("ring3-clipboard-smoke");
}
