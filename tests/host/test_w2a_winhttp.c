/* WinHTTP deep-pass fixes:
 *   E-S9 : a WINHTTP_FLAG_SECURE request is never sent in plaintext; with no
 *          TLS client it fails with ERROR_WINHTTP_SECURE_FAILURE before any
 *          socket exists.
 *   E-S16: DNS / socket / connect / send / receive failures return FALSE
 *          with the real ERROR_WINHTTP_* code; no synthetic "200 OK".
 *   E-S15: the WinHttpSendRequest header length is honoured (and -1L means
 *          NUL-terminated); bytes past it never reach the wire.
 * Includes the shipping winhttp.c with SYS_SOCKET_OP and SYS_SETLASTERROR
 * replaced by recording mocks (DUETOS_WINHTTP_HOST_TEST). */
#include "w2a_c_check.h"
#include "w2a_sock_mock.h"

#define DUETOS_WINHTTP_HOST_TEST 1
static void whttp_set_last_error(unsigned int err)
{
    g_w2a_last_error = err;
}
static unsigned int whttp_get_last_error(void)
{
    return g_w2a_last_error;
}
static long long winhttp_sock_op(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
    return w2a_sock_op(op, a1, a2, a3, a4, a5);
}
#define __declspec(x)
#include "../../userland/libs/winhttp/winhttp.c"
#undef __declspec

static const wchar_t16 kHost[] = {'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0};
static const wchar_t16 kGet[] = {'G', 'E', 'T', 0};
static const wchar_t16 kPath[] = {'/', 's', 'e', 'c', 'r', 'e', 't', 0};

typedef struct
{
    HANDLE session;
    HANDLE connect;
    HANDLE request;
} Chain;

static Chain open_chain(unsigned short port, DWORD request_flags)
{
    Chain c;
    c.session = WinHttpOpen((const wchar_t16*)0, 0, (const wchar_t16*)0, (const wchar_t16*)0, 0);
    c.connect = WinHttpConnect(c.session, kHost, port, 0);
    c.request = WinHttpOpenRequest(c.connect, kGet, kPath, (const wchar_t16*)0, (const wchar_t16*)0,
                                   (const wchar_t16**)0, request_flags);
    return c;
}

static void close_chain(Chain* c)
{
    WinHttpCloseHandle(c->request);
    WinHttpCloseHandle(c->connect);
    WinHttpCloseHandle(c->session);
}

static DWORD query_status(HANDLE req, BOOL* ok)
{
    DWORD code = 0;
    DWORD len = sizeof(code);
    *ok = WinHttpQueryHeaders(req, 19u | 0x20000000u, (const wchar_t16*)0, &code, &len, (DWORD*)0);
    return code;
}

static void test_secure_request_never_plaintext(void)
{
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\n\r\nplaintext-body");
    Chain c = open_chain(443, WINHTTP_FLAG_SECURE);
    W2A_EXPECT(c.request != (HANDLE)0);
    g_w2a_last_error = 0;
    W2A_EXPECT(WinHttpSendRequest(c.request, (const wchar_t16*)0, 0, (void*)0, 0, 0, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 12175u); /* ERROR_WINHTTP_SECURE_FAILURE */
    W2A_EXPECT(g_w2a_sock.op_count[W2A_SOP_CREATE] == 0);
    W2A_EXPECT(g_w2a_sock.op_count[W2A_SOP_SENDTO] == 0);
    W2A_EXPECT(g_w2a_sock.wire_len == 0);
    W2A_EXPECT(WinHttpReceiveResponse(c.request, (void*)0) == 0);
    BOOL ok = 1;
    (void)query_status(c.request, &ok);
    W2A_EXPECT(ok == 0);
    char buf[64];
    DWORD got = 77;
    W2A_EXPECT(WinHttpReadData(c.request, buf, sizeof(buf), &got) == 0);
    W2A_EXPECT(got == 0);
    close_chain(&c);
}

static void test_dns_failure_is_not_200(void)
{
    w2a_sock_reset();
    g_w2a_sock.resolve_rc = -1;
    Chain c = open_chain(80, 0);
    g_w2a_last_error = 0;
    W2A_EXPECT(WinHttpSendRequest(c.request, (const wchar_t16*)0, 0, (void*)0, 0, 0, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 12007u); /* ERROR_WINHTTP_NAME_NOT_RESOLVED */
    W2A_EXPECT(WinHttpReceiveResponse(c.request, (void*)0) == 0);
    BOOL ok = 1;
    const DWORD code = query_status(c.request, &ok);
    W2A_EXPECT(ok == 0);
    W2A_EXPECT(code != 200u);
    char buf[64];
    DWORD got = 0;
    W2A_EXPECT(WinHttpReadData(c.request, buf, sizeof(buf), &got) == 0);
    W2A_EXPECT(got == 0);
    close_chain(&c);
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
        Chain c = open_chain(80, 0);
        g_w2a_last_error = 0;
        W2A_EXPECT(WinHttpSendRequest(c.request, (const wchar_t16*)0, 0, (void*)0, 0, 0, 0) == 0);
        W2A_EXPECT(g_w2a_last_error == cases[i].err);
        W2A_EXPECT(g_w2a_sock.op_count[W2A_SOP_CREATE] == 0);
        close_chain(&c);
    }
}

static void test_connect_and_socket_failures(void)
{
    w2a_sock_reset();
    g_w2a_sock.connect_rc = -1;
    Chain c = open_chain(80, 0);
    g_w2a_last_error = 0;
    W2A_EXPECT(WinHttpSendRequest(c.request, (const wchar_t16*)0, 0, (void*)0, 0, 0, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 12029u); /* ERROR_WINHTTP_CANNOT_CONNECT */
    W2A_EXPECT(g_w2a_sock.op_count[W2A_SOP_CLOSE] == 1);
    W2A_EXPECT(g_w2a_sock.op_count[W2A_SOP_SENDTO] == 0);
    BOOL ok = 1;
    (void)query_status(c.request, &ok);
    W2A_EXPECT(ok == 0);
    close_chain(&c);

    w2a_sock_reset();
    g_w2a_sock.create_rc = -1;
    c = open_chain(80, 0);
    W2A_EXPECT(WinHttpSendRequest(c.request, (const wchar_t16*)0, 0, (void*)0, 0, 0, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 12029u);
    close_chain(&c);

    w2a_sock_reset();
    g_w2a_sock.send_rc = -1;
    c = open_chain(80, 0);
    W2A_EXPECT(WinHttpSendRequest(c.request, (const wchar_t16*)0, 0, (void*)0, 0, 0, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 12030u); /* ERROR_WINHTTP_CONNECTION_ERROR */
    close_chain(&c);

    /* Server closes without a reply: receive fails, no status invented. */
    w2a_sock_reset();
    c = open_chain(80, 0);
    W2A_EXPECT(WinHttpSendRequest(c.request, (const wchar_t16*)0, 0, (void*)0, 0, 0, 0) == 1);
    W2A_EXPECT(WinHttpReceiveResponse(c.request, (void*)0) == 0);
    W2A_EXPECT(g_w2a_last_error == 12030u);
    (void)query_status(c.request, &ok);
    W2A_EXPECT(ok == 0);
    {
        char rb[16];
        DWORD rgot = 3;
        DWORD avail = 3;
        g_w2a_last_error = 0;
        W2A_EXPECT(WinHttpReadData(c.request, rb, sizeof(rb), &rgot) == 0);
        W2A_EXPECT(rgot == 0);
        W2A_EXPECT(g_w2a_last_error == 12030u);
        W2A_EXPECT(WinHttpQueryDataAvailable(c.request, &avail) == 0);
        W2A_EXPECT(avail == 0);
    }
    close_chain(&c);

    /* Non-HTTP bytes are not a response either. */
    w2a_sock_reset();
    w2a_sock_set_reply("garbage that is not http at all\r\n\r\n");
    c = open_chain(80, 0);
    W2A_EXPECT(WinHttpSendRequest(c.request, (const wchar_t16*)0, 0, (void*)0, 0, 0, 0) == 1);
    W2A_EXPECT(WinHttpReceiveResponse(c.request, (void*)0) == 0);
    W2A_EXPECT(g_w2a_last_error == 12152u); /* ERROR_WINHTTP_INVALID_SERVER_RESPONSE */
    close_chain(&c);
}

static void test_header_length_honoured(void)
{
    /* "X-A: 1" followed by bytes that are NOT part of the header and no NUL
     * for a long way: with hlen = 6 only the first six chars may be sent. */
    wchar_t16 hdr[64];
    const char* real = "X-A: 1";
    for (int i = 0; i < 6; ++i)
        hdr[i] = (wchar_t16)real[i];
    for (int i = 6; i < 63; ++i)
        hdr[i] = (wchar_t16)'Z';
    hdr[63] = 0;

    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 204 No Content\r\n\r\n");
    Chain c = open_chain(80, 0);
    W2A_EXPECT(WinHttpSendRequest(c.request, hdr, 6, (void*)0, 0, 0, 0) == 1);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "X-A: 1\r\n") != 0);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "ZZ") == 0);
    W2A_EXPECT(strncmp(g_w2a_sock.wire, "GET /secret HTTP/1.1\r\n", 22) == 0);
    W2A_EXPECT(WinHttpReceiveResponse(c.request, (void*)0) == 1);
    BOOL ok = 0;
    W2A_EXPECT(query_status(c.request, &ok) == 204u);
    W2A_EXPECT(ok == 1);
    close_chain(&c);

    /* (DWORD)-1L: header is NUL-terminated. */
    wchar_t16 hdr2[16];
    const char* h2 = "X-B: 2";
    for (int i = 0; i < 6; ++i)
        hdr2[i] = (wchar_t16)h2[i];
    hdr2[6] = 0;
    for (int i = 7; i < 16; ++i)
        hdr2[i] = (wchar_t16)'Q';
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\n\r\nhi");
    c = open_chain(80, 0);
    W2A_EXPECT(WinHttpSendRequest(c.request, hdr2, 0xFFFFFFFFu, (void*)0, 0, 0, 0) == 1);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "X-B: 2\r\n") != 0);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "Q") == 0);
    char body[16];
    DWORD got = 0;
    W2A_EXPECT(WinHttpReadData(c.request, body, sizeof(body), &got) == 1);
    W2A_EXPECT(got == 2 && body[0] == 'h' && body[1] == 'i');
    close_chain(&c);
}

static int count_occurrences(const char* hay, const char* needle)
{
    int n = 0;
    const size_t len = strlen(needle);
    for (const char* p = strstr(hay, needle); p; p = strstr(p + len, needle))
        ++n;
    return n;
}

static void test_resend_does_not_duplicate_headers(void)
{
    static const wchar_t16 kAdded[] = {'X', '-', 'K', ':', ' ', 'a', 0};
    static const wchar_t16 kSent[] = {'X', '-', 'S', ':', ' ', 'b', 0};
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 401 Unauthorized\r\n\r\n");
    Chain c = open_chain(80, 0);
    W2A_EXPECT(WinHttpAddRequestHeaders(c.request, kAdded, 0xFFFFFFFFu, 0) == 1);
    W2A_EXPECT(WinHttpSendRequest(c.request, kSent, 0xFFFFFFFFu, (void*)0, 0, 0, 0) == 1);
    W2A_EXPECT(WinHttpReceiveResponse(c.request, (void*)0) == 1);
    /* Resend, e.g. after the auth challenge. */
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\n\r\nok");
    g_w2a_sock.wire_len = 0;
    g_w2a_sock.wire[0] = 0;
    W2A_EXPECT(WinHttpSendRequest(c.request, kSent, 0xFFFFFFFFu, (void*)0, 0, 0, 0) == 1);
    W2A_EXPECT(count_occurrences(g_w2a_sock.wire, "X-K: a\r\n") == 1);
    W2A_EXPECT(count_occurrences(g_w2a_sock.wire, "X-S: b\r\n") == 1);
    W2A_EXPECT(WinHttpReceiveResponse(c.request, (void*)0) == 1);
    BOOL ok = 0;
    W2A_EXPECT(query_status(c.request, &ok) == 200u);
    close_chain(&c);
}

int main(void)
{
    test_secure_request_never_plaintext();
    test_dns_failure_is_not_200();
    test_dns_timeout_is_a_timeout();
    test_connect_and_socket_failures();
    test_header_length_honoured();
    test_resend_does_not_duplicate_headers();
    return w2a_finish("w2a_winhttp");
}
