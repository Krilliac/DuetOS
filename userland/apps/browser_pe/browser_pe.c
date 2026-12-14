/*
 * browser_pe — WinInet-based "browser" PE for DuetOS.
 *
 * Drives the same Open / Connect / Request / Send / Read / Close flow
 * any real Win32 browser uses, but layered on WinInet instead of raw
 * WinSock. Each request exercises:
 *
 *   - InternetOpenA          (session — User-Agent string)
 *   - InternetOpenUrlA       (one-shot URL fetch: parse + DNS + TCP +
 *                             HTTP/1.1 GET + headers + first body bytes)
 *   - HttpQueryInfoA         (status code, content type, content length,
 *                             location for redirect, full raw headers)
 *   - InternetReadFile       (drain body bytes)
 *   - InternetCloseHandle    (release session + request)
 *
 * Three URLs are exercised in sequence so a single boot covers:
 *   1. http://www.google.com/                 — well-known live host
 *   2. http://example.com/                    — RFC 7230 reference site
 *   3. http://www.google.com/path-not-found   — 404 surface
 *
 * Verdict: every fetch must end in one of two accepted outcomes --
 *   data   : an HTTP response (status 100-599) whose first body chunk,
 *            if any, is text and not a fabricated placeholder, or
 *   neterr : InternetOpenUrlA failed with a network error code (DNS,
 *            connect, connection aborted/reset, timeout, empty or
 *            non-HTTP reply).
 * Anything else (wrong error code, a status query that fails on an open
 * request, a fake body) is FAIL. So the smoke stays green on CI hosts
 * without egress, yet a broken WinInet cannot pass it. The completion
 * line names the counts: "[ring3-browser-pe] PASS outcome=... data=N
 * neterr=M" or "[ring3-browser-pe] FAIL ...".
 */
#include <windows.h>
#include <wininet.h>

/* WinInet network failure codes (wininet.h); defined here so the accepted
 * set is explicit and independent of header version. */
#define BPE_ERR_TIMEOUT 12002u
#define BPE_ERR_NAME_NOT_RESOLVED 12007u
#define BPE_ERR_CANNOT_CONNECT 12029u
#define BPE_ERR_CONNECTION_ABORTED 12030u
#define BPE_ERR_CONNECTION_RESET 12031u
#define BPE_ERR_INVALID_SERVER_RESPONSE 12152u

enum
{
    kFetchFail = 0,
    kFetchData = 1,
    kFetchNetErr = 2,
};

static void Out(const char* s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    DWORD len = 0;
    while (s[len] != '\0')
        ++len;
    WriteConsoleA(h, s, len, &n, 0);
}

static void OutNum(DWORD v)
{
    char buf[12];
    int n = 0;
    if (v == 0)
    {
        buf[n++] = '0';
    }
    else
    {
        char rev[12];
        int r = 0;
        while (v != 0)
        {
            rev[r++] = (char)('0' + (v % 10u));
            v /= 10u;
        }
        for (int i = r - 1; i >= 0; --i)
            buf[n++] = rev[i];
    }
    buf[n] = 0;
    Out(buf);
}

static void TruncateAtCRLF(char* buf, DWORD len)
{
    for (DWORD i = 0; i < len; ++i)
    {
        if (buf[i] == '\r' || buf[i] == '\n')
        {
            buf[i] = '\0';
            return;
        }
    }
    buf[len] = '\0';
}

static int IsNetworkError(DWORD e)
{
    return e == BPE_ERR_TIMEOUT || e == BPE_ERR_NAME_NOT_RESOLVED || e == BPE_ERR_CANNOT_CONNECT ||
           e == BPE_ERR_CONNECTION_ABORTED || e == BPE_ERR_CONNECTION_RESET || e == BPE_ERR_INVALID_SERVER_RESPONSE;
}

/* First body chunk must look like HTTP entity text: no NUL bytes and not
 * the "DuetOS hello" placeholder an old WinInet fabricated offline. */
static int BodyLooksReal(const char* b, DWORD n)
{
    static const char kFake[] = "DuetOS hello";
    for (DWORD i = 0; i < n; ++i)
    {
        if (b[i] == '\0')
            return 0;
    }
    DWORD k = 0;
    while (kFake[k] != '\0' && k < n && b[k] == kFake[k])
        ++k;
    return kFake[k] != '\0';
}

static int Fetch(HINTERNET sess, const char* url)
{
    Out("[browser_pe] GET ");
    Out(url);
    Out("\r\n");

    HINTERNET req = InternetOpenUrlA(sess, url, NULL, 0, INTERNET_FLAG_NO_AUTO_REDIRECT | INTERNET_FLAG_NO_COOKIES, 0);
    if (req == NULL)
    {
        const DWORD err = GetLastError();
        Out("[browser_pe]   open-url failed, error ");
        OutNum(err);
        if (IsNetworkError(err))
        {
            Out(" (network)\r\n");
            return kFetchNetErr;
        }
        Out(" (unexpected)\r\n");
        return kFetchFail;
    }

    DWORD status = 0;
    DWORD slen = sizeof(status);
    if (!HttpQueryInfoA(req, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &status, &slen, NULL) || status < 100 ||
        status > 599)
    {
        Out("[browser_pe]   status: query failed on an open request\r\n");
        InternetCloseHandle(req);
        return kFetchFail;
    }
    Out("[browser_pe]   status: ");
    OutNum(status);
    Out("\r\n");

    char ctype[128];
    DWORD clen = sizeof(ctype);
    if (HttpQueryInfoA(req, HTTP_QUERY_CONTENT_TYPE, ctype, &clen, NULL))
    {
        ctype[clen < sizeof(ctype) ? clen : sizeof(ctype) - 1] = '\0';
        Out("[browser_pe]   content-type: ");
        Out(ctype);
        Out("\r\n");
    }

    DWORD clenval = 0;
    DWORD cllen = sizeof(clenval);
    if (HttpQueryInfoA(req, HTTP_QUERY_CONTENT_LENGTH | HTTP_QUERY_FLAG_NUMBER, &clenval, &cllen, NULL))
    {
        Out("[browser_pe]   content-length: ");
        OutNum(clenval);
        Out("\r\n");
    }

    /* If this is a redirect, show the Location: target. */
    if (status >= 300 && status < 400)
    {
        char loc[256];
        DWORD llen = sizeof(loc);
        if (HttpQueryInfoA(req, HTTP_QUERY_LOCATION, loc, &llen, NULL))
        {
            loc[llen < sizeof(loc) ? llen : sizeof(loc) - 1] = '\0';
            Out("[browser_pe]   location: ");
            Out(loc);
            Out("\r\n");
        }
    }

    /* Drain a single chunk of body just for the log. */
    char body[256];
    DWORD got = 0;
    BOOL ok = InternetReadFile(req, body, sizeof(body) - 1, &got);
    if (!ok)
    {
        Out("[browser_pe]   body: read failed\r\n");
        InternetCloseHandle(req);
        return kFetchFail;
    }
    if (got > sizeof(body) - 1)
        got = sizeof(body) - 1;
    if (got > 0 && !BodyLooksReal(body, got))
    {
        Out("[browser_pe]   body: not HTTP entity text\r\n");
        InternetCloseHandle(req);
        return kFetchFail;
    }
    if (got > 0)
    {
        body[got] = '\0';
        TruncateAtCRLF(body, got);
        Out("[browser_pe]   body[0]: ");
        Out(body);
        Out("\r\n");
    }
    else
    {
        Out("[browser_pe]   body: empty\r\n");
    }

    InternetCloseHandle(req);
    return kFetchData;
}

void __cdecl mainCRTStartup(void)
{
    Out("[browser_pe] starting\r\n");

    HINTERNET sess = InternetOpenA("DuetOS-Browser/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    if (sess == NULL)
    {
        Out("[browser_pe] InternetOpenA FAIL\r\n");
        Out("[ring3-browser-pe] FAIL internetopen\r\n");
        ExitProcess(1);
    }

    static const char* const kUrls[] = {
        "http://www.google.com/",
        "http://example.com/",
        "http://www.google.com/path-not-found",
    };
    DWORD data = 0;
    DWORD neterr = 0;
    DWORD failed = 0;
    for (DWORD i = 0; i < sizeof(kUrls) / sizeof(kUrls[0]); ++i)
    {
        const int r = Fetch(sess, kUrls[i]);
        if (r == kFetchData)
            ++data;
        else if (r == kFetchNetErr)
            ++neterr;
        else
            ++failed;
    }

    InternetCloseHandle(sess);
    Out("[browser_pe] done\r\n");
    if (failed != 0)
    {
        Out("[ring3-browser-pe] FAIL failed=");
        OutNum(failed);
        Out("\r\n");
        ExitProcess(1);
    }
    Out("[ring3-browser-pe] PASS outcome=");
    Out(neterr == 0 ? "data" : (data == 0 ? "neterr" : "mixed"));
    Out(" data=");
    OutNum(data);
    Out(" neterr=");
    OutNum(neterr);
    Out("\r\n");
    ExitProcess(0);
}
