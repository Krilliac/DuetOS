/* LG-win32-userland-libs (triage-E U24): HttpSendRequestA must send the
 * lpOptional entity body of a POST/PUT, with a matching Content-Length, and
 * must refuse (not truncate) a body larger than the request buffer.
 * The body only ever follows a complete header block: a request line +
 * header block that does not fit, or caller headers that would be clipped,
 * fail with ERROR_INSUFFICIENT_BUFFER before anything reaches the wire, and
 * an unterminated last caller header line still gets its blank line.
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

static HANDLE open_req(HANDLE* sess, HANDLE* conn, const char* verb)
{
    *sess = InternetOpenA("lg", 1, (const char*)0, (const char*)0, 0);
    *conn = InternetConnectA(*sess, "example.test", 80, (const char*)0, (const char*)0, 3, 0, 0);
    return HttpOpenRequestA(*conn, verb, "/submit", (const char*)0, (const char*)0, (const char**)0, 0, 0);
}

static void test_post_body_reaches_the_wire(void)
{
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    HANDLE s, c;
    HANDLE r = open_req(&s, &c, "POST");
    W2A_EXPECT(r != (HANDLE)0);
    static const char body[] = "name=duet&v=1";
    BOOL ok = HttpSendRequestA(r, "Content-Type: application/x-www-form-urlencoded\r\n", (DWORD)-1, (void*)body,
                               (DWORD)(sizeof(body) - 1));
    W2A_EXPECT(ok == 1);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "POST /submit HTTP/1.1\r\n") == g_w2a_sock.wire);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "Content-Length: 13\r\n") != (char*)0);
    const char* blank = strstr(g_w2a_sock.wire, "\r\n\r\n");
    W2A_EXPECT(blank != (char*)0);
    W2A_EXPECT(blank != (char*)0 && strcmp(blank + 4, "name=duet&v=1") == 0);
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);
}

static void test_put_binary_body_and_caller_content_length(void)
{
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 204 No Content\r\n\r\n");
    HANDLE s, c;
    HANDLE r = open_req(&s, &c, "PUT");
    static const unsigned char body[5] = {'a', 0, 'b', 0xFF, 'c'};
    W2A_EXPECT(HttpSendRequestA(r, "content-length: 5\r\n", (DWORD)-1, (void*)body, 5) == 1);
    /* the caller's header is honoured, not duplicated */
    const char* first = strstr(g_w2a_sock.wire, "ontent-Length");
    const char* lower = strstr(g_w2a_sock.wire, "content-length: 5");
    W2A_EXPECT(first == (char*)0 && lower != (char*)0);
    const char* blank = strstr(g_w2a_sock.wire, "\r\n\r\n");
    W2A_EXPECT(blank != (char*)0 && g_w2a_sock.wire_len == (unsigned long)((blank + 4 - g_w2a_sock.wire) + 5));
    W2A_EXPECT(blank != (char*)0 && memcmp(blank + 4, body, 5) == 0);
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);
}

static void test_oversize_body_is_refused_not_truncated(void)
{
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\n\r\n");
    HANDLE s, c;
    HANDLE r = open_req(&s, &c, "POST");
    static char big[WININET_BODY_MAX + 1];
    memset(big, 'x', sizeof(big));
    g_w2a_last_error = 0;
    W2A_EXPECT(HttpSendRequestA(r, (const char*)0, 0, big, (DWORD)sizeof(big)) == 0);
    W2A_EXPECT(g_w2a_last_error == 122u); /* ERROR_INSUFFICIENT_BUFFER */
    W2A_EXPECT(g_w2a_sock.wire_len == 0);
    /* The rejection is not sticky: a retry with a smaller body works. */
    W2A_EXPECT(HttpSendRequestA(r, (const char*)0, 0, big, 5) == 1);
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);
}

static void test_get_has_no_content_length(void)
{
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\n\r\n");
    HANDLE s, c;
    HANDLE r = open_req(&s, &c, "GET");
    W2A_EXPECT(HttpSendRequestA(r, (const char*)0, 0, (void*)0, 0) == 1);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "Content-Length") == (char*)0);
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);
}

static void test_chunked_upload_path_is_not_faked(void)
{
    w2a_sock_reset();
    HANDLE s, c;
    HANDLE r = open_req(&s, &c, "POST");
    DWORD written = 99;
    g_w2a_last_error = 0;
    W2A_EXPECT(InternetWriteFile(r, "abc", 3, &written) == 0);
    W2A_EXPECT(written == 0 && g_w2a_last_error == 120u);
    g_w2a_last_error = 0;
    W2A_EXPECT(HttpSendRequestExA(r, (void*)0, (void*)0, 0, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 120u);
    g_w2a_last_error = 0;
    W2A_EXPECT(HttpSendRequestExW(r, (void*)0, (void*)0, 0, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 120u);
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);
}

/* No socket op of any kind happened: nothing resolved, created or sent. */
static int nothing_reached_the_wire(void)
{
    return g_w2a_sock.wire_len == 0 && g_w2a_sock.op_count[W2A_SOP_RESOLVE_A] == 0 &&
           g_w2a_sock.op_count[W2A_SOP_CREATE] == 0 && g_w2a_sock.op_count[W2A_SOP_SENDTO] == 0;
}

/* A 1023-byte request path (the HttpOpenRequestA maximum). */
static const char* long_path(void)
{
    static char path[WININET_PATH_MAX];
    path[0] = '/';
    for (int i = 1; i < WININET_PATH_MAX - 1; ++i)
        path[i] = 'p';
    path[WININET_PATH_MAX - 1] = 0;
    return path;
}

/* About 1000 bytes of caller headers that end with the caller's own
 * Content-Length line (the line a clipped block loses first). */
static const char* long_headers(void)
{
    static char h[1001];
    static const char kTail[] = "\r\nContent-Length: 5\r\n";
    const int tail = (int)(sizeof(kTail) - 1);
    memcpy(h, "X-Pad: ", 7);
    for (int i = 7; i < 1000 - tail; ++i)
        h[i] = 'h';
    memcpy(h + 1000 - tail, kTail, (size_t)tail);
    h[1000] = 0;
    return h;
}

static void test_header_block_overflow_sends_nothing(void)
{
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    HANDLE s = InternetOpenA("lg", 1, (const char*)0, (const char*)0, 0);
    HANDLE c = InternetConnectA(s, "example.test", 80, (const char*)0, (const char*)0, 3, 0, 0);
    HANDLE r = HttpOpenRequestA(c, "POST", long_path(), (const char*)0, (const char*)0, (const char**)0, 0, 0);
    W2A_EXPECT(r != (HANDLE)0);
    static const char body[] = "hello";
    g_w2a_last_error = 0;
    W2A_EXPECT(HttpSendRequestA(r, long_headers(), (DWORD)-1, (void*)body, 5) == 0);
    W2A_EXPECT(g_w2a_last_error == 122u); /* ERROR_INSUFFICIENT_BUFFER */
    W2A_EXPECT(nothing_reached_the_wire());
    W2A_EXPECT(strstr(g_w2a_sock.wire, "hello") == (char*)0);
    /* Not sticky: the same handle with short headers sends a complete request. */
    W2A_EXPECT(HttpSendRequestA(r, "X-A: 1\r\n", (DWORD)-1, (void*)body, 5) == 1);
    const char* blank = strstr(g_w2a_sock.wire, "\r\n\r\n");
    W2A_EXPECT(blank != (char*)0 && strcmp(blank + 4, "hello") == 0);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "Content-Length: 5\r\nX-A: 1\r\n\r\nhello") != (char*)0);
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);
}

static void test_lazy_send_overflow_sends_nothing(void)
{
    /* HttpAddRequestHeadersA + InternetReadFile (no HttpSendRequest): the
     * lazy send refuses the oversize block too. */
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    HANDLE s = InternetOpenA("lg", 1, (const char*)0, (const char*)0, 0);
    HANDLE c = InternetConnectA(s, "example.test", 80, (const char*)0, (const char*)0, 3, 0, 0);
    HANDLE r = HttpOpenRequestA(c, "GET", long_path(), (const char*)0, (const char*)0, (const char**)0, 0, 0);
    W2A_EXPECT(HttpAddRequestHeadersA(r, long_headers(), (DWORD)-1, 0) == 1);
    char buf[8];
    DWORD got = 7;
    g_w2a_last_error = 0;
    W2A_EXPECT(InternetReadFile(r, buf, sizeof(buf), &got) == 0);
    W2A_EXPECT(got == 0 && g_w2a_last_error == 122u);
    W2A_EXPECT(nothing_reached_the_wire());
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);
}

static void test_caller_headers_are_not_clipped(void)
{
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\n\r\n");
    HANDLE s, c;
    HANDLE r = open_req(&s, &c, "POST");
    /* 1100 bytes: more than the 1023-byte header store. */
    static char big[1101];
    memset(big, 'h', 1100);
    memcpy(big, "X-Big: ", 7);
    big[1100] = 0;
    g_w2a_last_error = 0;
    W2A_EXPECT(HttpSendRequestA(r, big, (DWORD)-1, (void*)"abc", 3) == 0);
    W2A_EXPECT(g_w2a_last_error == 122u);
    W2A_EXPECT(nothing_reached_the_wire());

    /* The wide entry point refuses it too instead of clipping it. */
    static wchar_t16 wbig[1101];
    for (int i = 0; i < 1100; ++i)
        wbig[i] = (wchar_t16)big[i];
    wbig[1100] = 0;
    g_w2a_last_error = 0;
    W2A_EXPECT(HttpSendRequestW(r, wbig, (DWORD)-1, (void*)"abc", 3) == 0);
    W2A_EXPECT(g_w2a_last_error == 122u);
    W2A_EXPECT(nothing_reached_the_wire());

    /* HttpAddRequestHeadersA / W: whole or not at all. */
    W2A_EXPECT(HttpAddRequestHeadersA(r, "A: 1", (DWORD)-1, 0) == 1);
    g_w2a_last_error = 0;
    W2A_EXPECT(HttpAddRequestHeadersA(r, big, (DWORD)-1, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 122u);
    g_w2a_last_error = 0;
    W2A_EXPECT(HttpAddRequestHeadersW(r, wbig, (DWORD)-1, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 122u);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "hhhh") == (char*)0);
    /* Separate blocks never run together into one header line. */
    W2A_EXPECT(HttpAddRequestHeadersA(r, "B: 2", (DWORD)-1, 0) == 1);
    W2A_EXPECT(strcmp(g_pool[wininet_decode_handle(r, WININET_KIND_REQUEST)].extra_headers, "A: 1\r\nB: 2") == 0);
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);

    /* InternetOpenUrlA: an oversize header block opens nothing and sends nothing. */
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\n\r\n");
    s = InternetOpenA("lg", 1, (const char*)0, (const char*)0, 0);
    g_w2a_last_error = 0;
    W2A_EXPECT(InternetOpenUrlA(s, "http://example.test/x", big, (DWORD)-1, 0, 0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 122u);
    W2A_EXPECT(nothing_reached_the_wire());
    InternetCloseHandle(s);
}

static void test_unterminated_header_line_still_ends_the_block(void)
{
    /* "X-A: 1" with no CRLF: the body must follow a blank line, not be
     * glued onto the header section. */
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\n\r\n");
    HANDLE s, c;
    HANDLE r = open_req(&s, &c, "POST");
    W2A_EXPECT(HttpSendRequestA(r, "X-A: 1", (DWORD)-1, (void*)"abc", 3) == 1);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "X-A: 1\r\n\r\nabc") != (char*)0);
    const char* blank = strstr(g_w2a_sock.wire, "\r\n\r\n");
    W2A_EXPECT(blank != (char*)0 && strcmp(blank + 4, "abc") == 0);
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);
}

static void test_header_length_past_the_nul_is_bounded(void)
{
    /* An explicit dwHeadersLength larger than the NUL-terminated text: the
     * block ends at the NUL (nothing past it is read) and is not refused. */
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\n\r\n");
    HANDLE s, c;
    HANDLE r = open_req(&s, &c, "POST");
    static const char h[] = "X-A: 1\r\n";
    W2A_EXPECT(HttpSendRequestA(r, h, 2000, (void*)"abc", 3) == 1);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "X-A: 1\r\n\r\nabc") != (char*)0);
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);
}

static void test_header_block_above_kernel_send_clamp_goes_out_whole(void)
{
    /* The kernel clamps each stream send to 1500 bytes and returns the count.
     * A 1501-2048 byte header block must be looped out in full, so the
     * Content-Length line and the blank line are on the wire before the body. */
    w2a_sock_reset();
    g_w2a_sock.send_cap = 1500;
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\n\r\n");
    HANDLE s, c;
    s = InternetOpenA("lg", 1, (const char*)0, (const char*)0, 0);
    c = InternetConnectA(s, "example.test", 80, (const char*)0, (const char*)0, 3, 0, 0);
    HANDLE r = HttpOpenRequestA(c, "POST", long_path(), (const char*)0, (const char*)0, (const char**)0, 0, 0);
    W2A_EXPECT(r != (HANDLE)0);
    static char hdr[601];
    memcpy(hdr, "X-Pad: ", 7);
    for (int i = 7; i < 598; ++i)
        hdr[i] = 'h';
    memcpy(hdr + 598, "\r\n", 3);
    W2A_EXPECT(HttpSendRequestA(r, hdr, (DWORD)-1, (void*)"hello", 5) == 1);
    const char* blank = strstr(g_w2a_sock.wire, "\r\n\r\n");
    W2A_EXPECT(blank != (char*)0);
    if (blank != (char*)0)
    {
        W2A_EXPECT((unsigned long)(blank - g_w2a_sock.wire) + 4 > 1500);
        W2A_EXPECT(strcmp(blank + 4, "hello") == 0);
        W2A_EXPECT(strstr(g_w2a_sock.wire, "Content-Length: 5\r\n") != (char*)0);
    }
    W2A_EXPECT(g_w2a_sock.op_count[W2A_SOP_SENDTO] >= 3);
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);
}

static void test_zero_progress_header_send_aborts_before_body(void)
{
    /* A send that accepts nothing must abort the request: the body is never
     * sent after a header block that did not go out. */
    w2a_sock_reset();
    g_w2a_sock.send_rc = -1;
    HANDLE s, c;
    HANDLE r = open_req(&s, &c, "POST");
    W2A_EXPECT(HttpSendRequestA(r, (const char*)0, 0, (void*)"hello", 5) == 0);
    W2A_EXPECT(g_w2a_sock.wire_len == 0);
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);
}

int main(void)
{
    test_header_block_above_kernel_send_clamp_goes_out_whole();
    test_zero_progress_header_send_aborts_before_body();
    test_chunked_upload_path_is_not_faked();
    test_post_body_reaches_the_wire();
    test_put_binary_body_and_caller_content_length();
    test_oversize_body_is_refused_not_truncated();
    test_get_has_no_content_length();
    test_header_block_overflow_sends_nothing();
    test_lazy_send_overflow_sends_nothing();
    test_caller_headers_are_not_clipped();
    test_unterminated_header_line_still_ends_the_block();
    test_header_length_past_the_nul_is_bounded();
    return w2a_finish("lgwin_wininet_body");
}
