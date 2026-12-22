/* WinINet deep-pass fixes:
 *   E-S16: DNS / socket / connect / send / response failures are reported
 *          (HttpSendRequest / InternetReadFile / HttpQueryInfo FALSE,
 *          InternetOpenUrl NULL) with the real ERROR_INTERNET_* code; the old
 *          canned "HTTP/1.1 200 OK / DuetOS hello" response is gone.
 *   E-S9 (WinINet half): https:// and INTERNET_FLAG_SECURE requests fail with
 *          ERROR_INTERNET_SECURITY_CHANNEL_ERROR before any socket exists;
 *          they are neither faked nor sent in plaintext.
 *   E-S15 (WinINet half): wide header lengths are honoured.
 * Includes the shipping wininet.c with SYS_SOCKET_OP and SYS_SETLASTERROR
 * replaced by recording mocks (DUETOS_WININET_HOST_TEST). */
#include "w2a_c_check.h"
#include "w2a_sock_mock.h"

#define DUETOS_WININET_HOST_TEST 1
static void wininet_set_last_error(unsigned int err)
{
    g_w2a_last_error = err;
}
static long long wininet_op(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
    return w2a_sock_op(op, a1, a2, a3, a4, a5);
}
#define __declspec(x)
#include "../../userland/libs/wininet/wininet.c"
#undef __declspec

#define T_HTTP_QUERY_STATUS_CODE 19u
#define T_HTTP_QUERY_FLAG_NUMBER 0x20000000u

static HANDLE open_session(void)
{
    return InternetOpenA("w2a", 1, (const char*)0, (const char*)0, 0);
}

static void test_https_url_fails_without_fake_or_plaintext(void)
{
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\n\r\nshould-never-be-read");
    HANDLE sess = open_session();
    g_w2a_last_error = 0;
    HANDLE req = InternetOpenUrlA(sess, "https://bank.example/login", (const char*)0, 0, 0, 0);
    W2A_EXPECT(req == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 12157u); /* ERROR_INTERNET_SECURITY_CHANNEL_ERROR */
    W2A_EXPECT(g_w2a_sock.op_count[W2A_SOP_RESOLVE_A] == 0);
    W2A_EXPECT(g_w2a_sock.op_count[W2A_SOP_CREATE] == 0);
    W2A_EXPECT(g_w2a_sock.wire_len == 0);
    InternetCloseHandle(sess);
}

static void test_http_url_with_secure_flag_fails(void)
{
    /* http:// scheme but INTERNET_FLAG_SECURE: TLS is still required. */
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\n\r\nshould-never-be-read");
    HANDLE sess = open_session();
    g_w2a_last_error = 0;
    W2A_EXPECT(InternetOpenUrlA(sess, "http://bank.example/login", (const char*)0, 0, 0x00800000u, 0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 12157u);
    W2A_EXPECT(g_w2a_sock.op_count[W2A_SOP_CREATE] == 0);
    W2A_EXPECT(g_w2a_sock.wire_len == 0);
    static const wchar_t16 kUrlW[] = {'h', 't', 't', 'p', ':', '/', '/', 'b', '.', 'e', 'x', '/', 0};
    g_w2a_last_error = 0;
    W2A_EXPECT(InternetOpenUrlW(sess, kUrlW, (const wchar_t16*)0, 0, 0x00800000u, 0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 12157u);
    W2A_EXPECT(g_w2a_sock.wire_len == 0);
    InternetCloseHandle(sess);
}

static void test_secure_flag_request_fails(void)
{
    w2a_sock_reset();
    HANDLE sess = open_session();
    HANDLE conn = InternetConnectA(sess, "bank.example", 443, (const char*)0, (const char*)0, 3, 0, 0);
    HANDLE req = HttpOpenRequestA(conn, "GET", "/", (const char*)0, (const char*)0, (const char**)0,
                                  0x00800000u /* INTERNET_FLAG_SECURE */, 0);
    W2A_EXPECT(req != (HANDLE)0);
    g_w2a_last_error = 0;
    W2A_EXPECT(HttpSendRequestA(req, (const char*)0, 0, (void*)0, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 12157u);
    W2A_EXPECT(g_w2a_sock.op_count[W2A_SOP_CREATE] == 0);
    W2A_EXPECT(g_w2a_sock.wire_len == 0);
    DWORD status = 0;
    DWORD len = sizeof(status);
    W2A_EXPECT(HttpQueryInfoA(req, T_HTTP_QUERY_STATUS_CODE | T_HTTP_QUERY_FLAG_NUMBER, &status, &len, (DWORD*)0) == 0);
    W2A_EXPECT(status != 200u);
    char buf[32];
    DWORD got = 9;
    W2A_EXPECT(InternetReadFile(req, buf, sizeof(buf), &got) == 0);
    W2A_EXPECT(got == 0);
    InternetCloseHandle(req);
    InternetCloseHandle(conn);
    InternetCloseHandle(sess);
}

/* No answer in time says nothing about the name; every other failure stays "not resolved". */
static void test_dns_timeout_is_a_timeout(void)
{
    static const struct
    {
        long long rc;
        DWORD err;
    } cases[] = {{-110, 12002u}, {-11, 12007u}, {-2, 12007u}, {-22, 12007u}};
    for (unsigned int i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        w2a_sock_reset();
        g_w2a_sock.resolve_rc = cases[i].rc;
        HANDLE sess = open_session();
        g_w2a_last_error = 0;
        W2A_EXPECT(InternetOpenUrlA(sess, "http://slow.example/", (const char*)0, 0, 0, 0) == (HANDLE)0);
        W2A_EXPECT(g_w2a_last_error == cases[i].err);
        W2A_EXPECT(g_w2a_sock.op_count[W2A_SOP_CREATE] == 0);
        InternetCloseHandle(sess);
    }
}

static void test_dns_failure_is_not_200(void)
{
    w2a_sock_reset();
    g_w2a_sock.resolve_rc = -1;
    HANDLE sess = open_session();
    g_w2a_last_error = 0;
    W2A_EXPECT(InternetOpenUrlA(sess, "http://no-such-host.invalid/", (const char*)0, 0, 0, 0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 12007u); /* ERROR_INTERNET_NAME_NOT_RESOLVED */

    HANDLE conn = InternetConnectA(sess, "no-such-host.invalid", 80, (const char*)0, (const char*)0, 3, 0, 0);
    HANDLE req = HttpOpenRequestA(conn, "GET", "/", (const char*)0, (const char*)0, (const char**)0, 0, 0);
    W2A_EXPECT(HttpSendRequestA(req, (const char*)0, 0, (void*)0, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 12007u);
    DWORD status = 0;
    DWORD len = sizeof(status);
    W2A_EXPECT(HttpQueryInfoA(req, T_HTTP_QUERY_STATUS_CODE | T_HTTP_QUERY_FLAG_NUMBER, &status, &len, (DWORD*)0) == 0);
    W2A_EXPECT(status != 200u);
    char buf[32];
    DWORD got = 5;
    W2A_EXPECT(InternetReadFile(req, buf, sizeof(buf), &got) == 0);
    W2A_EXPECT(got == 0);
    InternetCloseHandle(req);
    InternetCloseHandle(conn);
    InternetCloseHandle(sess);
}

static void test_connect_send_and_reply_failures(void)
{
    HANDLE sess = open_session();

    w2a_sock_reset();
    g_w2a_sock.connect_rc = -1;
    W2A_EXPECT(InternetOpenUrlA(sess, "http://example.com/", (const char*)0, 0, 0, 0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 12029u); /* ERROR_INTERNET_CANNOT_CONNECT */
    W2A_EXPECT(g_w2a_sock.op_count[W2A_SOP_CLOSE] == 1);

    w2a_sock_reset();
    g_w2a_sock.send_rc = -1;
    W2A_EXPECT(InternetOpenUrlA(sess, "http://example.com/", (const char*)0, 0, 0, 0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 12030u); /* ERROR_INTERNET_CONNECTION_ABORTED */

    /* Connected but the server sends nothing parseable. */
    w2a_sock_reset();
    W2A_EXPECT(InternetOpenUrlA(sess, "http://example.com/", (const char*)0, 0, 0, 0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 12152u); /* ERROR_HTTP_INVALID_SERVER_RESPONSE */

    /* Every failed open released its slot: the pool still has room. */
    for (int i = 0; i < 4; ++i)
    {
        w2a_sock_reset();
        w2a_sock_set_reply("HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno");
        HANDLE req = InternetOpenUrlA(sess, "http://example.com/missing", (const char*)0, 0, 0, 0);
        W2A_EXPECT(req != (HANDLE)0);
        DWORD status = 0;
        DWORD len = sizeof(status);
        W2A_EXPECT(HttpQueryInfoA(req, T_HTTP_QUERY_STATUS_CODE | T_HTTP_QUERY_FLAG_NUMBER, &status, &len, (DWORD*)0) ==
                   1);
        W2A_EXPECT(status == 404u);
        char body[8];
        DWORD got = 0;
        W2A_EXPECT(InternetReadFile(req, body, sizeof(body), &got) == 1);
        W2A_EXPECT(got == 2 && body[0] == 'n' && body[1] == 'o');
        InternetCloseHandle(req);
    }
    InternetCloseHandle(sess);
}

static void test_wide_header_length_honoured(void)
{
    wchar_t16 hdr[48];
    const char* real = "X-C: 3";
    for (int i = 0; i < 6; ++i)
        hdr[i] = (wchar_t16)real[i];
    for (int i = 6; i < 47; ++i)
        hdr[i] = (wchar_t16)'Z';
    hdr[47] = 0;

    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    HANDLE sess = open_session();
    HANDLE conn = InternetConnectA(sess, "example.com", 80, (const char*)0, (const char*)0, 3, 0, 0);
    HANDLE req = HttpOpenRequestA(conn, "GET", "/", (const char*)0, (const char*)0, (const char**)0, 0, 0);
    W2A_EXPECT(HttpSendRequestW(req, hdr, 6, (void*)0, 0) == 1);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "X-C: 3") != 0);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "ZZ") == 0);
    InternetCloseHandle(req);
    InternetCloseHandle(conn);
    InternetCloseHandle(sess);
}

int main(void)
{
    test_https_url_fails_without_fake_or_plaintext();
    test_http_url_with_secure_flag_fails();
    test_secure_flag_request_fails();
    test_dns_failure_is_not_200();
    test_dns_timeout_is_a_timeout();
    test_connect_send_and_reply_failures();
    test_wide_header_length_honoured();
    return w2a_finish("w2a_wininet");
}
