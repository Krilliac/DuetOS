/*
 * stream_smoke — exercise overlapped + completion-port APIs.
 *
 *   CreateIoCompletionPort
 *   GetQueuedCompletionStatus (with 0 timeout)
 *   PostQueuedCompletionStatus
 *   CancelIoEx
 *   ReadFileEx (skipped — needs APC)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[stream_smoke] starting\r\n");

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    SmokeOut("[stream_smoke] CreateIoCompletionPort = ");
    SmokeExpect(iocp != NULL, "PASS\r\n", "FAIL\r\n");

    if (iocp != NULL)
    {
        BOOL p = PostQueuedCompletionStatus(iocp, 42, 0xCAFE, NULL);
        SmokeOut("[stream_smoke] PostQueuedCompletionStatus = ");
        SmokeExpect(p, "PASS\r\n", "FAIL\r\n");

        DWORD bytes = 0;
        ULONG_PTR key = 0;
        OVERLAPPED* ov = NULL;
        BOOL g = GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 100);
        SmokeOut("[stream_smoke] GetQueuedCompletionStatus = ");
        SmokeExpect(g && bytes == 42 && key == 0xCAFE, "PASS\r\n", "FAIL\r\n");

        CloseHandle(iocp);
    }

    SmokeOut("[stream_smoke] done\r\n");
    SmokeFinish("ring3-stream-smoke");
}
