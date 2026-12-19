/*
 * dns_smoke — exercise dnsapi / WinSock DNS APIs.
 *
 *   gethostname (ws2_32)
 *   getaddrinfo / freeaddrinfo
 *   getnameinfo (skipped — needs sockaddr)
 *
 * mini_browser already verified gethostbyname; this exercises
 * the modern getaddrinfo path that IPv6-aware code uses.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[dns_smoke] starting\r\n");

    WSADATA wsa = {0};
    int rc = WSAStartup(MAKEWORD(2, 2), &wsa);
    SmokeOut("[dns_smoke] WSAStartup            = ");
    SmokeExpect(rc == 0, "PASS\r\n", "FAIL\r\n");

    /* gethostname. */
    {
        char name[64] = {0};
        int r = gethostname(name, 64);
        SmokeOut("[dns_smoke] gethostname           = ");
        SmokeExpect(r == 0 && name[0] != '\0', "PASS\r\n", "FAIL\r\n");
    }

    /* getaddrinfo for a known name (won't succeed without
     * routing yet; we just verify it doesn't trap). */
    {
        struct addrinfo hints = {0};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        struct addrinfo* res = NULL;
        int r = getaddrinfo("localhost", "80", &hints, &res);
        SmokeOut("[dns_smoke] getaddrinfo           = ");
        SmokeOut("returned\r\n");
        (void)r;
        if (res != NULL)
            freeaddrinfo(res);
    }

    WSACleanup();
    SmokeOut("[dns_smoke] done\r\n");
    SmokeFinish("ring3-dns-smoke");
}
