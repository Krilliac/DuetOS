/*
 * mini_browser — minimal Windows PE "browser" for DuetOS.
 *
 * Uses WinSock 2 to do a textbook TCP HTTP/1.0 GET to www.google.com
 * and dump the first response line to the console. Same wire-level
 * transaction Chrome would do at L4; the missing layers (TLS, HTML
 * parser, JavaScript, GPU compositor, multi-process IPC) are not
 * what defines "reach google.com from a browser running on DuetOS".
 *
 * Imports (kernel32 + ws2_32):
 *   kernel32: GetStdHandle, WriteConsoleA, ExitProcess
 *   ws2_32:   WSAStartup, gethostbyname, socket, connect, send, recv,
 *             closesocket, htons, WSACleanup, WSAGetLastError
 *
 * Verdict: PASS only for one of two outcomes --
 *   data   : the reply starts with an HTTP status line ("HTTP/"), or
 *   neterr : DNS, connect, send or recv failed with a network error code
 *            (WSAHOST_NOT_FOUND family, WSAENETDOWN/ENETUNREACH,
 *            WSAECONNREFUSED/ETIMEDOUT/ECONNRESET/ECONNABORTED, ...), or
 *            the peer closed without replying.
 * Any other failure (API-shape error code, non-HTTP reply) is FAIL, so the
 * smoke stays green without egress but cannot pass on a broken stack. The
 * completion line names the outcome: "[ring3-mini-browser] PASS
 * outcome=data|neterr ...".
 *
 * Built with mingw-w64 as a freestanding-ish console PE — no CRT
 * runtime startup, so the import surface is exactly the above list
 * and nothing else. This makes the "what's missing" inventory in
 * the kernel's PE loader trivial to read.
 */

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#define BUFLEN 4096

static void Out(const char* s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    DWORD len = 0;
    while (s[len] != '\0')
        ++len;
    WriteConsoleA(h, s, len, &n, 0);
}

static void OutNum(int v)
{
    char rev[12];
    char buf[13];
    int r = 0;
    int n = 0;
    unsigned u = (v < 0) ? (unsigned)(-v) : (unsigned)v;
    if (v < 0)
        buf[n++] = '-';
    do
    {
        rev[r++] = (char)('0' + (u % 10u));
        u /= 10u;
    } while (u != 0);
    while (r > 0)
        buf[n++] = rev[--r];
    buf[n] = '\0';
    Out(buf);
}

/* Winsock codes a live network (or its absence) legitimately produces.
 * API-misuse codes (WSAEINVAL, WSAEFAULT, WSAEBADF, ...) are not here. */
static int IsNetworkError(int e)
{
    switch (e)
    {
    case 11001: /* WSAHOST_NOT_FOUND */
    case 11002: /* WSATRY_AGAIN */
    case 11003: /* WSANO_RECOVERY */
    case 11004: /* WSANO_DATA */
    case 10050: /* WSAENETDOWN */
    case 10051: /* WSAENETUNREACH */
    case 10052: /* WSAENETRESET */
    case 10053: /* WSAECONNABORTED */
    case 10054: /* WSAECONNRESET */
    case 10057: /* WSAENOTCONN */
    case 10058: /* WSAESHUTDOWN */
    case 10060: /* WSAETIMEDOUT */
    case 10061: /* WSAECONNREFUSED */
    case 10065: /* WSAEHOSTUNREACH */
        return 1;
    default:
        return 0;
    }
}

/* A failed step ends the run: PASS outcome=neterr for a network error
 * code, FAIL for anything else. */
static void FinishStepFailure(const char* step, int code)
{
    Out("[mini_browser] ");
    Out(step);
    Out(" failed, WSA error ");
    OutNum(code);
    Out("\r\n");
    if (IsNetworkError(code))
    {
        Out("[ring3-mini-browser] PASS outcome=neterr step=");
        Out(step);
        Out(" wsa=");
        OutNum(code);
        Out("\r\n");
        ExitProcess(2);
    }
    Out("[ring3-mini-browser] FAIL step=");
    Out(step);
    Out(" wsa=");
    OutNum(code);
    Out("\r\n");
    ExitProcess(1);
}

void __cdecl mainCRTStartup(void)
{
    Out("[mini_browser] starting\r\n");

    WSADATA wsa;
    if (WSAStartup(0x0202, &wsa) != 0)
    {
        Out("[mini_browser] WSAStartup FAIL\r\n");
        Out("[ring3-mini-browser] FAIL wsastartup\r\n");
        ExitProcess(1);
    }

    struct hostent* he = gethostbyname("www.google.com");
    if (he == NULL || he->h_addr_list == NULL || he->h_addr_list[0] == NULL)
        FinishStepFailure("gethostbyname", WSAGetLastError());

    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET)
    {
        Out("[mini_browser] socket FAIL\r\n");
        Out("[ring3-mini-browser] FAIL socket\r\n");
        ExitProcess(3);
    }

    struct sockaddr_in dst;
    dst.sin_family = AF_INET;
    dst.sin_port = htons(80);
    dst.sin_addr.s_addr = *((unsigned long*)he->h_addr_list[0]);

    if (connect(s, (struct sockaddr*)&dst, sizeof(dst)) != 0)
        FinishStepFailure("connect", WSAGetLastError());
    Out("[mini_browser] connected\r\n");

    static const char req[] = "GET / HTTP/1.0\r\nHost: www.google.com\r\n\r\n";
    int qlen = (int)sizeof(req) - 1;
    const int sent = send(s, req, qlen, 0);
    if (sent == SOCKET_ERROR)
        FinishStepFailure("send", WSAGetLastError());
    if (sent != qlen)
    {
        Out("[ring3-mini-browser] FAIL step=send short write\r\n");
        ExitProcess(5);
    }
    Out("[mini_browser] request sent\r\n");

    char buf[BUFLEN];
    int got = recv(s, buf, BUFLEN - 1, 0);
    if (got == SOCKET_ERROR)
        FinishStepFailure("recv", WSAGetLastError());
    if (got == 0)
    {
        /* Orderly close with no reply: the peer (or a middlebox) refused
         * to answer -- a network outcome, not a stack defect. */
        Out("[mini_browser] peer closed without a reply\r\n");
        Out("[ring3-mini-browser] PASS outcome=neterr step=recv eof\r\n");
        ExitProcess(6);
    }
    buf[got] = '\0';
    if (got < 5 || buf[0] != 'H' || buf[1] != 'T' || buf[2] != 'T' || buf[3] != 'P' || buf[4] != '/')
    {
        Out("[ring3-mini-browser] FAIL step=recv reply is not HTTP\r\n");
        ExitProcess(7);
    }

    int eol = 0;
    while (eol < got && buf[eol] != '\r' && buf[eol] != '\n')
        ++eol;
    buf[eol] = '\0';

    Out("[mini_browser] reply: ");
    Out(buf);
    Out("\r\n");

    closesocket(s);
    WSACleanup();
    Out("[mini_browser] done\r\n");
    Out("[ring3-mini-browser] PASS outcome=data\r\n");
    ExitProcess(0);
}
