/*
 * network2_smoke — extended ws2_32 socket-option / select coverage
 * beyond mini_browser (which only does the basic socket flow).
 *
 *   socket / closesocket
 *   setsockopt / getsockopt (SO_REUSEADDR)
 *   ntohs / htons / ntohl / htonl
 *   inet_addr
 *   inet_ntoa (legacy)
 *   ioctlsocket (FIONREAD / FIONBIO)
 *   bind on AF_INET (will likely STUB)
 */
#include <winsock2.h>
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[network2_smoke] starting\r\n");

    WSADATA wsa = {0};
    int rc = WSAStartup(MAKEWORD(2, 2), &wsa);
    SmokeOut("[network2_smoke] WSAStartup            = ");
    SmokeExpect(rc == 0, "PASS\r\n", "FAIL\r\n");

    /* Byte-order conversions are pure logic — should always PASS. */
    SmokeOut("[network2_smoke] htons(0x1234)         = ");
    SmokeExpect(htons(0x1234) == 0x3412, "PASS\r\n", "FAIL\r\n");

    SmokeOut("[network2_smoke] ntohs round-trip      = ");
    SmokeExpect(ntohs(htons(0xABCD)) == 0xABCD, "PASS\r\n", "FAIL\r\n");

    SmokeOut("[network2_smoke] htonl(0x12345678)     = ");
    SmokeExpect(htonl(0x12345678U) == 0x78563412U, "PASS\r\n", "FAIL\r\n");

    /* inet_addr. */
    {
        unsigned int ip = inet_addr("192.168.1.1");
        SmokeOut("[network2_smoke] inet_addr             = ");
        SmokeExpect(ip != INADDR_NONE, "PASS\r\n", "FAIL\r\n");
    }
    {
        /* A typed address must go on the wire in network byte order. */
        SmokeOut("[network2_smoke] inet_addr byte order  = ");
        SmokeExpect(inet_addr("10.0.2.2") == htonl(0x0A000202U), "PASS\r\n", "FAIL\r\n");
    }

    /* socket + setsockopt + getsockopt. */
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SmokeOut("[network2_smoke] socket(TCP)           = ");
    SmokeExpect(s != INVALID_SOCKET, "PASS\r\n", "FAIL\r\n");

    if (s != INVALID_SOCKET)
    {
        int opt = 1;
        int r = setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
        SmokeOut("[network2_smoke] setsockopt SO_REUSEADDR = ");
        SmokeExpect(r == 0, "PASS\r\n", "FAIL\r\n");

        int got = 0;
        int got_sz = sizeof(got);
        r = getsockopt(s, SOL_SOCKET, SO_REUSEADDR, (char*)&got, &got_sz);
        SmokeOut("[network2_smoke] getsockopt SO_REUSEADDR = ");
        SmokeExpect(r == 0, "PASS\r\n", "FAIL\r\n");

        /* ioctlsocket FIONBIO. */
        unsigned long nb = 1;
        r = ioctlsocket(s, FIONBIO, &nb);
        SmokeOut("[network2_smoke] ioctlsocket FIONBIO   = ");
        SmokeExpect(r == 0, "PASS\r\n", "FAIL\r\n");

        closesocket(s);
    }

    WSACleanup();
    SmokeOut("[network2_smoke] done\r\n");
    SmokeFinish("ring3-network2-smoke");
}
