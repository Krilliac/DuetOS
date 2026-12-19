/*
 * winhttp_smoke — exercise winhttp HTTP client surface.
 *
 * WinHTTP is the modern Windows HTTP/HTTPS client (the one Visual
 * Studio's "Connected Services" path uses). Wire-level different
 * from WinInet despite similar shape:
 *   WinHttpOpen     (session)
 *   WinHttpConnect  (session→server)
 *   WinHttpOpenRequest
 *   WinHttpSendRequest
 *   WinHttpReceiveResponse
 *   WinHttpReadData
 *   WinHttpCloseHandle
 *
 * Targets www.google.com:80 plain HTTP (TLS not yet implemented).
 * Same expected response as mini_browser: HTTP 426 Upgrade Required.
 */
#include "smoke_common.h"
#include <winhttp.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[winhttp_smoke] starting\r\n");

    HINTERNET sess = WinHttpOpen(L"DuetOS-winhttp/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME,
                                 WINHTTP_NO_PROXY_BYPASS, 0);
    SmokeOut("[winhttp_smoke] WinHttpOpen          = ");
    if (sess == NULL)
    {
        SmokeFail("FAIL (NULL)\r\n");
        SmokeOut("[winhttp_smoke] done\r\n");
        SmokeAbort("ring3-winhttp-smoke", "open");
    }
    SmokeOut("PASS\r\n");

    HINTERNET conn = WinHttpConnect(sess, L"www.google.com", INTERNET_DEFAULT_HTTP_PORT, 0);
    SmokeOut("[winhttp_smoke] WinHttpConnect       = ");
    if (conn == NULL)
    {
        SmokeFail("FAIL\r\n");
        WinHttpCloseHandle(sess);
        SmokeOut("[winhttp_smoke] done\r\n");
        SmokeAbort("ring3-winhttp-smoke", "connect");
    }
    SmokeOut("PASS\r\n");

    HINTERNET req =
        WinHttpOpenRequest(conn, L"GET", L"/", L"HTTP/1.0", WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    SmokeOut("[winhttp_smoke] WinHttpOpenRequest   = ");
    if (req == NULL)
    {
        SmokeFail("FAIL\r\n");
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(sess);
        SmokeOut("[winhttp_smoke] done\r\n");
        SmokeAbort("ring3-winhttp-smoke", "open-request");
    }
    SmokeOut("PASS\r\n");

    BOOL ok = WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
    SmokeOut("[winhttp_smoke] WinHttpSendRequest   = ");
    /* Sending needs egress. A failure here is environmental (no route /
     * DNS), like the wininet smoke: report it as SKIP and do not count it. */
    SmokeOut(ok ? "PASS\r\n" : "SKIP (environmental: no network)\r\n");

    if (ok)
    {
        ok = WinHttpReceiveResponse(req, NULL);
        SmokeOut("[winhttp_smoke] WinHttpReceiveResponse = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");

        if (ok)
        {
            char buf[128] = {0};
            DWORD got = 0;
            ok = WinHttpReadData(req, buf, sizeof(buf) - 1, &got);
            SmokeOut("[winhttp_smoke] WinHttpReadData      = ");
            if (ok && got > 0)
            {
                buf[got] = '\0';
                /* Truncate at first newline. */
                for (DWORD i = 0; i < got; ++i)
                    if (buf[i] == '\r' || buf[i] == '\n')
                    {
                        buf[i] = '\0';
                        break;
                    }
                SmokeOut("PASS reply: ");
                SmokeOut(buf);
                SmokeOut("\r\n");
            }
            else
            {
                SmokeFail("FAIL\r\n");
            }
        }
    }

    WinHttpCloseHandle(req);
    WinHttpCloseHandle(conn);
    WinHttpCloseHandle(sess);

    SmokeOut("[winhttp_smoke] done\r\n");
    SmokeFinish("ring3-winhttp-smoke");
}
