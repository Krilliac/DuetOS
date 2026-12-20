/*
 * select_smoke — exercise WinSock select / WSAEventSelect surface.
 *
 *   select on a fresh socket (should return 0 — no events)
 *   WSACreateEvent / WSACloseEvent
 *   WSAEventSelect (skipped — heavy)
 *   FD_ZERO / FD_SET (macros — pure logic)
 */
#include <winsock2.h>
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[select_smoke] starting\r\n");

    WSADATA wsa = {0};
    int rc = WSAStartup(MAKEWORD(2, 2), &wsa);
    SmokeOut("[select_smoke] WSAStartup          = ");
    SmokeExpect(rc == 0, "PASS\r\n", "FAIL\r\n");

    /* FD_ZERO / FD_SET / FD_ISSET — pure logic. */
    {
        fd_set s;
        FD_ZERO(&s);
        FD_SET((SOCKET)42, &s);
        SmokeOut("[select_smoke] FD_ZERO + FD_SET    = ");
        SmokeExpect(FD_ISSET((SOCKET)42, &s), "PASS\r\n", "FAIL\r\n");
    }

    /* select with empty fdsets and 0 timeout. */
    {
        struct timeval tv = {0, 0};
        int n = select(0, NULL, NULL, NULL, &tv);
        int err = WSAGetLastError();
        SmokeOut("[select_smoke] select empty        = ");
        /* Winsock contract: all three sets empty/NULL is an error, not "0 ready". */
        SmokeExpect(n == SOCKET_ERROR && err == WSAEINVAL, "PASS (WSAEINVAL)\r\n", "FAIL\r\n");
    }

    /* WSACreateEvent / WSACloseEvent. */
    {
        WSAEVENT e = WSACreateEvent();
        SmokeOut("[select_smoke] WSACreateEvent      = ");
        SmokeExpect(e != WSA_INVALID_EVENT, "PASS\r\n", "FAIL\r\n");
        if (e != WSA_INVALID_EVENT)
        {
            BOOL c = WSACloseEvent(e);
            SmokeOut("[select_smoke] WSACloseEvent       = ");
            SmokeExpect(c, "PASS\r\n", "FAIL\r\n");
        }
    }

    WSACleanup();
    SmokeOut("[select_smoke] done\r\n");
    SmokeFinish("ring3-select-smoke");
}
