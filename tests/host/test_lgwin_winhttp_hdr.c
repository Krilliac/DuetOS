/* LG-win32-userland-libs (U24 review follow-up, WinHTTP copy): caller header
 * blocks are taken whole or not at all. WinHttpSendRequest used to clip
 * caller headers to 255 chars (and WinHttpAddRequestHeaders to what was left
 * of the 512-byte store) and still send the lpOptional body after them, so a
 * clipped Content-Length line misframed the body. Now an oversize block
 * fails with ERROR_INSUFFICIENT_BUFFER before any socket exists, and the
 * handle stays usable.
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
static const wchar_t16 kPost[] = {'P', 'O', 'S', 'T', 0};
static const wchar_t16 kPath[] = {'/', 'u', 'p', 0};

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

static int nothing_reached_the_wire(void)
{
    return g_w2a_sock.wire_len == 0 && g_w2a_sock.op_count[W2A_SOP_RESOLVE_A] == 0 &&
           g_w2a_sock.op_count[W2A_SOP_CREATE] == 0 && g_w2a_sock.op_count[W2A_SOP_SENDTO] == 0;
}

/* `len` chars of "X-Pad: hhh..." that end with the caller's own
 * "Content-Length: 5" line (the line a clipped block loses first). */
static void make_headers(wchar_t16* w, int len)
{
    static const char kHead[] = "X-Pad: ";
    static const char kTail[] = "\r\nContent-Length: 5\r\n";
    const int tail = (int)(sizeof(kTail) - 1);
    for (int i = 0; i < len; ++i)
        w[i] = (wchar_t16)'h';
    for (int i = 0; i < 7; ++i)
        w[i] = (wchar_t16)kHead[i];
    for (int i = 0; i < tail; ++i)
        w[len - tail + i] = (wchar_t16)kTail[i];
    w[len] = 0;
}

static void test_send_request_refuses_clipped_headers(void)
{
    static wchar_t16 hdrs[601];
    make_headers(hdrs, 600);
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\n\r\n");
    Chain c = open_chain();
    g_w2a_last_error = 0;
    W2A_EXPECT(WinHttpSendRequest(c.request, hdrs, 0xFFFFFFFFu, (void*)"hello", 5, 5, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 122u); /* ERROR_INSUFFICIENT_BUFFER */
    W2A_EXPECT(nothing_reached_the_wire());
    /* An explicit length past the store is refused the same way. */
    g_w2a_last_error = 0;
    W2A_EXPECT(WinHttpSendRequest(c.request, hdrs, 600, (void*)"hello", 5, 5, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 122u);
    W2A_EXPECT(nothing_reached_the_wire());
    /* Not sticky: a block that fits (300 chars, over the old 255 clip) goes
     * out whole with the body after the blank line. */
    static wchar_t16 fits[301];
    make_headers(fits, 300);
    W2A_EXPECT(WinHttpSendRequest(c.request, fits, 0xFFFFFFFFu, (void*)"hello", 5, 5, 0) == 1);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "Content-Length: 5\r\n\r\nhello") != (char*)0);
    const char* blank = strstr(g_w2a_sock.wire, "\r\n\r\n");
    W2A_EXPECT(blank != (char*)0 && strcmp(blank + 4, "hello") == 0);
    close_chain(&c);
}

static void test_add_request_headers_whole_or_nothing(void)
{
    static wchar_t16 big[601];
    make_headers(big, 600);
    static const wchar_t16 kA[] = {'A', ':', ' ', '1', 0};
    w2a_sock_reset();
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\n\r\n");
    Chain c = open_chain();
    W2A_EXPECT(WinHttpAddRequestHeaders(c.request, kA, 0xFFFFFFFFu, 0) == 1);
    g_w2a_last_error = 0;
    W2A_EXPECT(WinHttpAddRequestHeaders(c.request, big, 0xFFFFFFFFu, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 122u);
    /* A block that fits the store but not what is left of it is refused. */
    static wchar_t16 rest[511];
    make_headers(rest, 510);
    g_w2a_last_error = 0;
    W2A_EXPECT(WinHttpAddRequestHeaders(c.request, rest, 0xFFFFFFFFu, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 122u);
    /* Nothing of the refused blocks was stored. */
    W2A_EXPECT(WinHttpSendRequest(c.request, (const wchar_t16*)0, 0, (void*)"hello", 5, 5, 0) == 1);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "A: 1\r\n\r\nhello") != (char*)0);
    W2A_EXPECT(strstr(g_w2a_sock.wire, "X-Pad") == (char*)0);
    close_chain(&c);
}

static void test_optional_body_above_kernel_send_clamp_goes_out_whole(void)
{
    /* The kernel clamps each stream send to 1500 bytes and returns the count
     * sent: a 4000-byte lpOptional body must be looped out in full. */
    static char body[4000];
    for (int i = 0; i < 4000; ++i)
        body[i] = (char)('a' + (i % 26));
    w2a_sock_reset();
    g_w2a_sock.send_cap = 1500;
    w2a_sock_set_reply("HTTP/1.1 200 OK\r\n\r\n");
    Chain c = open_chain();
    W2A_EXPECT(WinHttpSendRequest(c.request, (const wchar_t16*)0, 0, body, 4000, 4000, 0) == 1);
    const char* blank = strstr(g_w2a_sock.wire, "\r\n\r\n");
    W2A_EXPECT(blank != (char*)0);
    if (blank != (char*)0)
        W2A_EXPECT(memcmp(blank + 4, body, 4000) == 0 &&
                   g_w2a_sock.wire_len == (unsigned long)(blank + 4 - g_w2a_sock.wire) + 4000);
    close_chain(&c);
}

int main(void)
{
    test_send_request_refuses_clipped_headers();
    test_add_request_headers_whole_or_nothing();
    test_optional_body_above_kernel_send_clamp_goes_out_whole();
    return w2a_finish("lgwin_winhttp_hdr");
}
