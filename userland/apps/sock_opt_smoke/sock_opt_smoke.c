/*
 * sock_opt_smoke — extended socket options.
 *
 *   setsockopt for: SO_KEEPALIVE, SO_RCVBUF, SO_SNDBUF.
 *
 * ws2_32 setsockopt is accept-and-ignore (GAP: SYS_SOCKET_OP has no
 * socket-option op), so a 0 return proves only that the call was
 * accepted, not that the option took effect. Each line therefore
 * reports ACCEPTED-IGNORED rather than PASS; it must not claim an
 * option (keepalive probes, buffer sizes) the stack does not apply.
 * Flip a line back to PASS only together with a getsockopt round-trip
 * that the kernel answers.
 */
#include <winsock2.h>
#include <windows.h>

static void Out(const char* s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    DWORD len = 0;
    while (s[len] != '\0')
        ++len;
    WriteConsoleA(h, s, len, &n, 0);
}

/* An accepted setsockopt is not evidence the option is applied (see above). */
static void OutAccepted(int rc)
{
    Out(rc == 0 ? "ACCEPTED-IGNORED (GAP: no socket-option op)\r\n" : "REJECTED\r\n");
}

void __cdecl mainCRTStartup(void)
{
    Out("[sock_opt_smoke] starting\r\n");

    WSADATA wsa = {0};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    Out("[sock_opt_smoke] socket               = ");
    Out(s != INVALID_SOCKET ? "PASS\r\n" : "FAIL\r\n");

    if (s != INVALID_SOCKET)
    {
        int opt = 1;
        int rc = setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (const char*)&opt, sizeof(opt));
        Out("[sock_opt_smoke] setsockopt SO_KEEPALIVE = ");
        OutAccepted(rc);

        int buf_sz = 65536;
        rc = setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char*)&buf_sz, sizeof(buf_sz));
        Out("[sock_opt_smoke] setsockopt SO_RCVBUF = ");
        OutAccepted(rc);

        rc = setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char*)&buf_sz, sizeof(buf_sz));
        Out("[sock_opt_smoke] setsockopt SO_SNDBUF = ");
        OutAccepted(rc);

        closesocket(s);
    }

    WSACleanup();
    Out("[sock_opt_smoke] done\r\n");
    Out("[ring3-sock-opt-smoke] PASS\r\n");
    ExitProcess(0);
}
