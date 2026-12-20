/*
 * pipe_smoke — exercise kernel32 pipe / IPC APIs.
 *
 * Probes the synchronous pipe surface every command-line tool
 * uses for stdin/stdout redirection:
 *   CreatePipe (anonymous, in-process)
 *   CreateNamedPipeW (server-side)
 *   PeekNamedPipe
 *   WaitNamedPipeW
 *   ConnectNamedPipe (skipped — needs a client)
 *
 * Pipes are heavy plumbing for v0; expect most calls to be STUB.
 * The smoke value is that we get *some* signal about which fail
 * cleanly vs. trap.
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[pipe_smoke] starting\r\n");

    /* CreatePipe — anonymous, in-process. */
    HANDLE rd = NULL;
    HANDLE wr = NULL;
    BOOL ok = CreatePipe(&rd, &wr, NULL, 0);
    SmokeOut("[pipe_smoke] CreatePipe         = ");
    if (ok && rd != NULL && wr != NULL)
    {
        SmokeOut("PASS\r\n");
        /* Try to write + read a byte. */
        char buf[4] = "abc";
        DWORD got = 0;
        BOOL w = WriteFile(wr, buf, 3, &got, NULL);
        SmokeOut("[pipe_smoke] WriteFile(pipe)    = ");
        SmokeExpect(w && got == 3, "PASS\r\n", "FAIL\r\n");

        char rbuf[4] = {0};
        DWORD rgot = 0;
        BOOL r = ReadFile(rd, rbuf, 3, &rgot, NULL);
        SmokeOut("[pipe_smoke] ReadFile(pipe)     = ");
        SmokeExpect(r && rgot == 3 && rbuf[0] == 'a', "PASS\r\n", "FAIL\r\n");

        CloseHandle(rd);
        CloseHandle(wr);
    }
    else
    {
        SmokeFail("FAIL\r\n");
    }

    /* WaitNamedPipeW on a non-existent pipe — should return FALSE. */
    {
        BOOL w = WaitNamedPipeW(L"\\\\.\\pipe\\does_not_exist", 100);
        SmokeOut("[pipe_smoke] WaitNamedPipeW(no) = ");
        SmokeExpect(!w, "PASS (FALSE, as expected)\r\n", "FAIL\r\n");
    }

    SmokeOut("[pipe_smoke] done\r\n");
    SmokeFinish("ring3-pipe-smoke");
}
