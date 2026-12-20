/*
 * wndmsg_smoke — exercise SendMessage / wndproc lookup APIs.
 *
 *   SendMessageA / SendMessageW (to NULL → broadcast, returns 0)
 *   GetWindowThreadProcessId (skipped — needs HWND)
 *   GetSystemMenu (skipped)
 *   IsWindowVisible / IsWindowEnabled (probe NULL behavior)
 *   IsDialogMessage (skipped)
 *   GetParent on NULL
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[wndmsg_smoke] starting\r\n");

    /* IsWindowVisible(NULL) — should return FALSE. */
    BOOL v = IsWindowVisible(NULL);
    SmokeOut("[wndmsg_smoke] IsWindowVisible(NULL)= ");
    SmokeExpect(!v, "PASS (FALSE, as expected)\r\n", "FAIL\r\n");

    /* IsWindowEnabled(NULL) — should return FALSE. */
    BOOL e = IsWindowEnabled(NULL);
    SmokeOut("[wndmsg_smoke] IsWindowEnabled(NULL)= ");
    SmokeExpect(!e, "PASS (FALSE, as expected)\r\n", "FAIL\r\n");

    /* GetParent(NULL) — should return NULL. */
    HWND p = GetParent(NULL);
    SmokeOut("[wndmsg_smoke] GetParent(NULL)      = ");
    SmokeExpect(p == NULL, "PASS (NULL)\r\n", "FAIL\r\n");

    /* IsWindow(NULL) — FALSE. */
    BOOL iw = IsWindow(NULL);
    SmokeOut("[wndmsg_smoke] IsWindow(NULL)       = ");
    SmokeExpect(!iw, "PASS (FALSE)\r\n", "FAIL\r\n");

    /* SendMessageA on NULL hwnd — broadcasts. Just verify it
     * doesn't trap. */
    LRESULT r = SendMessageA(NULL, WM_NULL, 0, 0);
    SmokeOut("[wndmsg_smoke] SendMessageA(NULL)   = ");
    SmokeOut("returned\r\n");
    (void)r;

    /* GetSystemMenu(NULL,FALSE) — NULL or sentinel. */
    HMENU m = GetSystemMenu(NULL, FALSE);
    SmokeOut("[wndmsg_smoke] GetSystemMenu(NULL)  = ");
    SmokeOut("returned\r\n");
    (void)m;

    SmokeOut("[wndmsg_smoke] done\r\n");
    SmokeFinish("ring3-wndmsg-smoke");
}
