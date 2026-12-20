/*
 * iocp2_smoke — verify IOCP across multiple posts.
 *
 *   CreateIoCompletionPort + Post x N + Get x N + Close
 *
 * Validates a stress-light pattern: post 4 completions, drain 4.
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[iocp2_smoke] starting\r\n");

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    SmokeOut("[iocp2_smoke] CreateIoCompletionPort = ");
    SmokeExpect(iocp != NULL, "PASS\r\n", "FAIL\r\n");

    if (iocp != NULL)
    {
        int posted = 0;
        for (int i = 0; i < 4; ++i)
            if (PostQueuedCompletionStatus(iocp, (DWORD)i, (ULONG_PTR)i, NULL))
                ++posted;
        SmokeOut("[iocp2_smoke] Post x4              = ");
        SmokeExpect(posted == 4, "PASS\r\n", "FAIL\r\n");

        int got = 0;
        for (int i = 0; i < 4; ++i)
        {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            OVERLAPPED* ov = NULL;
            if (GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 100))
                ++got;
        }
        SmokeOut("[iocp2_smoke] Get x4               = ");
        SmokeExpect(got == 4, "PASS\r\n", "FAIL\r\n");

        CloseHandle(iocp);
    }

    SmokeOut("[iocp2_smoke] done\r\n");
    SmokeFinish("ring3-iocp2-smoke");
}
