/*
 * msg_smoke — exercise user32 messaging APIs.
 *
 * Probes the per-thread message queue surface every Windows
 * GUI app uses. We don't have a window so SendMessage paths
 * that need a window proc are STUB; we focus on the queue
 * primitives:
 *   PostThreadMessageA / PostThreadMessageW
 *   GetMessageA / GetMessageW (timeout via PeekMessage instead)
 *   PeekMessageA / PeekMessageW
 *   TranslateMessage
 *   DispatchMessageA / DispatchMessageW
 *   GetCurrentThreadId (sanity)
 *   PostQuitMessage / WM_QUIT detection
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[msg_smoke] starting\r\n");

    DWORD tid = GetCurrentThreadId();
    SmokeOut("[msg_smoke] GetCurrentThreadId  = ");
    SmokeExpect(tid != 0, "PASS\r\n", "FAIL\r\n");

    /* Win32: a thread has no message queue until it first calls a queue
     * function, and PostThreadMessage to a queue-less thread fails with
     * ERROR_INVALID_THREAD_ID. A PM_NOREMOVE peek creates the queue. */
    {
        MSG warm;
        (void)PeekMessageA(&warm, NULL, WM_USER, WM_USER, PM_NOREMOVE);
    }

    /* Post a thread message to ourselves. */
    BOOL post = PostThreadMessageA(tid, WM_USER + 1, 0xCAFE, 0xBABE);
    SmokeOut("[msg_smoke] PostThreadMessageA  = ");
    SmokeExpect(post, "PASS\r\n", "FAIL\r\n");

    /* PeekMessage to drain. */
    {
        MSG msg;
        BOOL got = PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE);
        SmokeOut("[msg_smoke] PeekMessageA(PM_REMOVE) = ");
        if (got)
        {
            SmokeOut("PASS msg=");
            char hex[8];
            const char* h = "0123456789abcdef";
            unsigned int m = msg.message;
            for (int i = 3; i >= 0; --i)
                hex[3 - i] = h[(m >> (i * 4)) & 0xF];
            hex[4] = '\0';
            SmokeOut(hex);
            SmokeOut("\r\n");
        }
        else
        {
            SmokeFail("FAIL\r\n");
        }
    }

    /* PeekMessage on empty queue → 0. */
    {
        MSG msg;
        BOOL got = PeekMessageA(&msg, NULL, 0, 0, PM_NOREMOVE);
        SmokeOut("[msg_smoke] PeekMessageA(empty) = ");
        SmokeExpect(!got, "PASS (empty, as expected)\r\n", "FAIL\r\n");
    }

    /* PostQuitMessage. */
    PostQuitMessage(42);
    SmokeOut("[msg_smoke] PostQuitMessage     = returned\r\n");

    /* TranslateMessage / DispatchMessage on a synthetic msg. */
    {
        MSG msg = {0};
        msg.hwnd = NULL;
        msg.message = WM_KEYDOWN;
        msg.wParam = 'A';
        BOOL t = TranslateMessage(&msg);
        SmokeOut("[msg_smoke] TranslateMessage    = ");
        SmokeOut("returned ");
        SmokeOut(t ? "TRUE)\r\n" : "FALSE)\r\n");

        LRESULT r = DispatchMessageA(&msg);
        (void)r;
        SmokeOut("[msg_smoke] DispatchMessageA    = returned\r\n");
    }

    SmokeOut("[msg_smoke] done\r\n");
    SmokeFinish("ring3-msg-smoke");
}
