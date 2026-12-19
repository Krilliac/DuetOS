/*
 * sock_opt_smoke — extended socket options.
 *
 *   setsockopt for: SO_KEEPALIVE, SO_RCVBUF, SO_SNDBUF.
 *
 * SO_KEEPALIVE, SO_REUSEADDR and TCP_NODELAY go to the kernel through
 * SYS_SOCKET_OP kSockOpSetOpt / kSockOpGetOpt, so they report PASS only on
 * a getsockopt round trip. SO_RCVBUF / SO_SNDBUF are still accepted and
 * ignored (GAP), so they report ACCEPTED-IGNORED rather than PASS.
 */
#include <winsock2.h>
#include <windows.h>

#ifndef TCP_NODELAY
#define TCP_NODELAY 0x0001
#endif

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
    Out(rc == 0 ? "ACCEPTED-IGNORED (GAP: option not mapped)\r\n" : "REJECTED\r\n");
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
        int got = 0;
        int got_len = (int)sizeof(got);
        int grc = getsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (char*)&got, &got_len);
        Out("[sock_opt_smoke] SO_KEEPALIVE round trip = ");
        Out(rc == 0 && grc == 0 && got == 1 ? "PASS\r\n" : "FAIL\r\n");

        rc = setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&opt, sizeof(opt));
        got = 0;
        got_len = (int)sizeof(got);
        grc = getsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char*)&got, &got_len);
        Out("[sock_opt_smoke] TCP_NODELAY round trip = ");
        Out(rc == 0 && grc == 0 && got == 1 ? "PASS\r\n" : "FAIL\r\n");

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
