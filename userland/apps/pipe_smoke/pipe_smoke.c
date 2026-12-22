/*
 * pipe_smoke — exercise kernel32 pipe / IPC APIs.
 *
 * Probes the synchronous pipe surface every command-line tool
 * uses for stdin/stdout redirection:
 *   CreatePipe, ReadFile, WriteFile, GetFileType, PeekNamedPipe
 *   a read that returns what is there while the writer stays open
 *   broken pipe after the other side has gone, anonymous and named
 *   WaitNamedPipe, which must not count as a client
 */
#include "smoke_common.h"

static HANDLE g_stream_rd;
static HANDLE g_stream_wr;
static HANDLE g_release_writer;
static volatile DWORD g_stream_got;

static DWORD WINAPI StreamWriter(LPVOID arg)
{
    DWORD put = 0;
    (void)arg;
    WriteFile(g_stream_wr, "stream", 6, &put, NULL);
    WaitForSingleObject(g_release_writer, INFINITE);
    CloseHandle(g_stream_wr);
    return 0;
}

static DWORD WINAPI StreamReader(LPVOID arg)
{
    static char big[4096];
    DWORD got = 0;
    (void)arg;
    if (ReadFile(g_stream_rd, big, sizeof(big), &got, NULL))
        g_stream_got = got;
    return 0;
}

/* ReadFile with room for 4096 bytes returns the 6 that are there, although
 * the writer keeps its end open. */
static void CheckReadReturnsWhatIsThere(void)
{
    g_release_writer = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!CreatePipe(&g_stream_rd, &g_stream_wr, NULL, 0) || g_release_writer == NULL)
    {
        SmokeFail("[pipe_smoke] stream setup       = FAIL\r\n");
        return;
    }
    HANDLE writer = CreateThread(NULL, 0, StreamWriter, NULL, 0, NULL);
    HANDLE reader = CreateThread(NULL, 0, StreamReader, NULL, 0, NULL);
    const DWORD waited = WaitForSingleObject(reader, 1000);
    SmokeOut("[pipe_smoke] ReadFile(partial)  = ");
    SmokeExpect(waited == WAIT_OBJECT_0 && g_stream_got == 6, "PASS\r\n", "FAIL\r\n");
    SetEvent(g_release_writer);
    WaitForSingleObject(writer, 5000);
    WaitForSingleObject(reader, 5000);
    CloseHandle(writer);
    CloseHandle(reader);
    CloseHandle(g_stream_rd);
    CloseHandle(g_release_writer);
}

/* A server that reads must see its client go, and WaitNamedPipe is no client. */
static void CheckNamedPipePeerClose(void)
{
    static const char name[] = "\\\\.\\pipe\\pipe_smoke_peer";
    char buf[8] = {0};
    DWORD n = 0;
    DWORD avail = 9;
    HANDLE server = CreateNamedPipeA(name, PIPE_ACCESS_INBOUND, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    SmokeOut("[pipe_smoke] CreateNamedPipe    = ");
    if (!SmokeExpect(server != INVALID_HANDLE_VALUE, "PASS\r\n", "FAIL\r\n"))
        return;
    const BOOL listed = WaitNamedPipeA(name, 100);
    /* Still no client: the pipe is empty, not broken. */
    SmokeOut("[pipe_smoke] WaitNamedPipe      = ");
    SmokeExpect(listed && PeekNamedPipe(server, NULL, 0, NULL, &avail, NULL) && avail == 0, "PASS\r\n", "FAIL\r\n");

    for (int round = 0; round < 2; ++round)
    {
        HANDLE client = CreateFileA(name, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        const BOOL sent = client != INVALID_HANDLE_VALUE && WriteFile(client, "bye", 3, &n, NULL) && n == 3;
        if (client != INVALID_HANDLE_VALUE)
            CloseHandle(client);
        const BOOL got = sent && ReadFile(server, buf, sizeof(buf), &n, NULL) && n == 3 && buf[0] == 'b';
        /* Peek first: it never waits, so a server that is not told fails here
         * instead of hanging in ReadFile. */
        SetLastError(0);
        const BOOL gone =
            got && !PeekNamedPipe(server, NULL, 0, NULL, &avail, NULL) && GetLastError() == ERROR_BROKEN_PIPE;
        SetLastError(0);
        const BOOL ended = gone && !ReadFile(server, buf, sizeof(buf), &n, NULL) && GetLastError() == ERROR_BROKEN_PIPE;
        SmokeOut(round == 0 ? "[pipe_smoke] client gone        = " : "[pipe_smoke] next client gone   = ");
        SmokeExpect(ended, "PASS\r\n", "FAIL\r\n");
        const BOOL empty = DisconnectNamedPipe(server) && PeekNamedPipe(server, NULL, 0, NULL, &avail, NULL);
        SmokeOut("[pipe_smoke] DisconnectNamedPipe= ");
        SmokeExpect(empty && avail == 0, "PASS\r\n", "FAIL\r\n");
    }
    CloseHandle(server);
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[pipe_smoke] starting\r\n");

    /* CreatePipe — anonymous. */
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

        char pbuf[4] = {0};
        DWORD copied = 0;
        DWORD avail = 0;
        BOOL p = PeekNamedPipe(rd, pbuf, 3, &copied, &avail, NULL);
        SmokeOut("[pipe_smoke] PeekNamedPipe      = ");
        SmokeExpect(p && avail == 3 && copied == 3 && pbuf[2] == 'c', "PASS\r\n", "FAIL\r\n");
        SmokeOut("[pipe_smoke] GetFileType(pipe)  = ");
        SmokeExpect(GetFileType(rd) == FILE_TYPE_PIPE, "PASS\r\n", "FAIL\r\n");

        char rbuf[4] = {0};
        DWORD rgot = 0;
        BOOL r = ReadFile(rd, rbuf, 3, &rgot, NULL);
        SmokeOut("[pipe_smoke] ReadFile(pipe)     = ");
        SmokeExpect(r && rgot == 3 && rbuf[0] == 'a', "PASS\r\n", "FAIL\r\n");

        CloseHandle(wr);
        SetLastError(0);
        p = PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL);
        SmokeOut("[pipe_smoke] Peek(writer gone)  = ");
        SmokeExpect(!p && GetLastError() == ERROR_BROKEN_PIPE, "PASS\r\n", "FAIL\r\n");
        CloseHandle(rd);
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

    CheckReadReturnsWhatIsThere();
    CheckNamedPipePeerClose();

    SmokeOut("[pipe_smoke] done\r\n");
    SmokeFinish("ring3-pipe-smoke");
}
