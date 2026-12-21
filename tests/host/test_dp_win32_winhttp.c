/* Deep Pass FIX-dp-win32-libs (db:s65:00):
 * winhttp!WinHttpSendRequest + WinHttpWriteData must:
 *  1) auto-emit Content-Length when dwTotalLength > 0 and caller did not supply
 *     Content-Length or Transfer-Encoding,
 *  2) actually transmit streamed body chunks over the live socket in
 *     WinHttpWriteData (handling partial sends cleanly),
 *  3) fail closed on unsent requests, writes exceeding dwTotalLength, or
 *     socket send errors instead of silently returning TRUE with fake byte counts. */
#include "w2a_c_check.h"
#include "w2a_sock_mock.h"

#define DUETOS_WINHTTP_HOST_TEST 1
static void whttp_set_last_error(unsigned int err)
{
    g_w2a_last_error = err;
}
static long long winhttp_sock_op(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
    return w2a_sock_op(op, a1, a2, a3, a4, a5);
}
#define __declspec(x)
#include "../../userland/libs/winhttp/winhttp.c"
#undef __declspec

static const wchar_t16 kHost[] = {'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0};
static const wchar_t16 kPost[] = {'P', 'O', 'S', 'T', 0};
static const wchar_t16 kPath[] = {'/', 'a', 'p', 'i', 0};

typedef struct
{
    HANDLE session;
    HANDLE connect;
    HANDLE request;
} Chain;

static Chain open_chain(void)
{
    Chain c;
    c.session = WinHttpOpen((const wchar_t16*)0, 0, (const wchar_t16*)0, (const wchar_t16*)0, 0);
    c.connect = WinHttpConnect(c.session, kHost, 80, 0);
    c.request =
        WinHttpOpenRequest(c.connect, kPost, kPath, (const wchar_t16*)0, (const wchar_t16*)0, (const wchar_t16**)0, 0);
    return c;
}

static void close_chain(Chain* c)
{
    WinHttpCloseHandle(c->request);
    WinHttpCloseHandle(c->connect);
    WinHttpCloseHandle(c->session);
}

static void test_streamed_write_data_and_auto_content_length(void)
{
    w2a_sock_reset();
    g_w2a_sock.send_cap = 2; /* force partial-write looping */
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");

    Chain c = open_chain();
    /* Send 2 optional bytes out of 7 total; remaining 5 come via WinHttpWriteData. */
    W2A_EXPECT(WinHttpSendRequest(c.request, (const wchar_t16*)0, 0, (void*)"ab", 2, 7, 0) == 1);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "Content-Length: 7\r\n") != (char*)0);

    DWORD written = 0;
    W2A_EXPECT(WinHttpWriteData(c.request, "cdefg", 5, &written) == 1);
    W2A_EXPECT(written == 5u);

    const char* blank = strstr(g_w2a_sock.wire, "\r\n\r\n");
    W2A_EXPECT(blank != (char*)0 && strcmp(blank + 4, "abcdefg") == 0);

    /* Writing past declared dwTotalLength must fail closed. */
    written = 99u;
    W2A_EXPECT(WinHttpWriteData(c.request, "x", 1, &written) == 0);
    W2A_EXPECT(written == 0u);

    W2A_EXPECT(WinHttpReceiveResponse(c.request, (void*)0) == 1);
    close_chain(&c);
}

static void test_write_data_error_and_state_checks(void)
{
    w2a_sock_reset();
    Chain c = open_chain();

    /* Before WinHttpSendRequest: must fail closed. */
    DWORD written = 77u;
    W2A_EXPECT(WinHttpWriteData(c.request, "abc", 3, &written) == 0);
    W2A_EXPECT(written == 0u);
    W2A_EXPECT(g_w2a_sock.wire_len == 0u);

    /* After SendRequest, inject socket send failure on WriteData. */
    W2A_EXPECT(WinHttpSendRequest(c.request, (const wchar_t16*)0, 0, (void*)0, 0, 5, 0) == 1);
    g_w2a_sock.send_rc = -1;
    written = 88u;
    W2A_EXPECT(WinHttpWriteData(c.request, "hello", 5, &written) == 0);
    W2A_EXPECT(written == 0u);

    close_chain(&c);
}

int main(void)
{
    test_streamed_write_data_and_auto_content_length();
    test_write_data_error_and_state_checks();
    return w2a_finish("dp_win32_winhttp");
}
