/* DP-03 (WinINet): split headers in many pieces, cut-off downloads reported
 * as errors, socket timeouts from InternetSetOption, CR/LF refused in the
 * request line, and atomic handle allocation. Includes the shipping
 * wininet.c with SYS_SOCKET_OP and SYS_SETLASTERROR replaced by mocks. */
#include "w2a_c_check.h"
#include "w2a_sock_mock.h"

#include <pthread.h>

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

typedef struct
{
    HANDLE session;
    HANDLE connect;
    HANDLE request;
} Chain;

static Chain open_get(void)
{
    Chain c;
    c.session = InternetOpenA("dp", 1, (const char*)0, (const char*)0, 0);
    c.connect = InternetConnectA(c.session, "example.com", 80, (const char*)0, (const char*)0, 3, 0, 0);
    c.request = HttpOpenRequestA(c.connect, "GET", "/", (const char*)0, (const char*)0, (const char**)0, 0, 0);
    return c;
}

static void close_chain(Chain* c)
{
    InternetCloseHandle(c->request);
    InternetCloseHandle(c->connect);
    InternetCloseHandle(c->session);
}

/* Read the whole body in 7-byte reads. 1 = clean end, 0 = a read failed. */
static int read_all(HANDLE req, char* out, DWORD cap)
{
    DWORD total = 0;
    for (int i = 0; i < 1000; ++i)
    {
        DWORD got = 0;
        const DWORD want = cap - 1 - total < 7 ? cap - 1 - total : 7;
        if (!InternetReadFile(req, out + total, want, &got))
            return 0;
        if (got == 0)
        {
            out[total] = 0;
            return 1;
        }
        total += got;
    }
    return 0;
}

static void expect_body(const char* want)
{
    char body[256];
    Chain c = open_get();
    W2A_EXPECT(HttpSendRequestA(c.request, (const char*)0, 0, (void*)0, 0) == 1);
    const int ok = read_all(c.request, body, sizeof(body));
    if (!ok || strcmp(body, want) != 0)
        printf("  body '%s', want '%s'\n", ok ? body : "<read failed>", want);
    W2A_EXPECT(ok && strcmp(body, want) == 0);
    close_chain(&c);
}

static void expect_read_error(DWORD err)
{
    char body[256];
    Chain c = open_get();
    W2A_EXPECT(HttpSendRequestA(c.request, (const char*)0, 0, (void*)0, 0) == 1);
    g_w2a_last_error = 0;
    W2A_EXPECT(read_all(c.request, body, sizeof(body)) == 0);
    W2A_EXPECT(g_w2a_last_error == err);
    close_chain(&c);
}

static void test_headers_in_many_pieces(void)
{
    static const char kResp[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    static char pieces[sizeof(kResp)][2];
    w2a_sock_reset();
    for (unsigned i = 0; i + 1 < sizeof(kResp); ++i) /* one byte per recv */
    {
        pieces[i][0] = kResp[i];
        pieces[i][1] = 0;
        w2a_sock_add_segment(pieces[i]);
    }
    expect_body("hello");
}

static void test_truncated_bodies(void)
{
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello");
    g_w2a_sock.recv_end = -107; /* reset */
    expect_read_error(12030u);

    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello");
    g_w2a_sock.recv_end = 0; /* orderly close with half the body missing */
    expect_read_error(12030u);

    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel");
    g_w2a_sock.recv_end = 0;
    expect_read_error(12030u);

    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    g_w2a_sock.recv_end = -110; /* keep-alive server: the length ends the body */
    expect_body("ok");

    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n");
    expect_body("hello");
}

static void test_data_available_after_buffer_drains(void)
{
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab");
    w2a_sock_add_segment("cd");
    Chain c = open_get();
    W2A_EXPECT(HttpSendRequestA(c.request, (const char*)0, 0, (void*)0, 0) == 1);
    char body[16] = {0};
    DWORD total = 0;
    for (int i = 0; i < 8; ++i)
    {
        DWORD avail = 0;
        DWORD got = 0;
        W2A_EXPECT(InternetQueryDataAvailable(c.request, &avail, 0, 0) == 1);
        if (avail == 0)
            break;
        W2A_EXPECT(InternetReadFile(c.request, body + total, avail, &got) == 1);
        total += got;
    }
    W2A_EXPECT(total == 4 && memcmp(body, "abcd", 4) == 0);
    close_chain(&c);
}

static void test_timeouts(void)
{
    /* A silent peer: no header ever arrives. */
    w2a_sock_reset();
    w2a_sock_add_segment("");
    g_w2a_sock.seg_idx = 1;
    g_w2a_sock.recv_end = -110;
    Chain c = open_get();
    DWORD ms = 200;
    W2A_EXPECT(InternetSetOptionA(c.request, 6 /* RECEIVE_TIMEOUT */, &ms, sizeof(ms)) == 1);
    ms = 300;
    W2A_EXPECT(InternetSetOptionA(c.request, 5 /* SEND_TIMEOUT */, &ms, sizeof(ms)) == 1);
    g_w2a_last_error = 0;
    W2A_EXPECT(HttpSendRequestA(c.request, (const char*)0, 0, (void*)0, 0) == 0);
    W2A_EXPECT(w2a_sock_option(0x1006) == 200);
    W2A_EXPECT(w2a_sock_option(0x1005) == 300);
    W2A_EXPECT(g_w2a_last_error == 12002u); /* ERROR_INTERNET_TIMEOUT */
    close_chain(&c);

    /* Set on the session, inherited by the request; a silent server is
     * bounded even when the program sets nothing. */
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    Chain d;
    d.session = InternetOpenA("dp", 1, (const char*)0, (const char*)0, 0);
    ms = 1500;
    W2A_EXPECT(InternetSetOptionW(d.session, 6, &ms, sizeof(ms)) == 1);
    d.connect = InternetConnectA(d.session, "example.com", 80, (const char*)0, (const char*)0, 3, 0, 0);
    d.request = HttpOpenRequestA(d.connect, "GET", "/", (const char*)0, (const char*)0, (const char**)0, 0, 0);
    W2A_EXPECT(HttpSendRequestA(d.request, (const char*)0, 0, (void*)0, 0) == 1);
    W2A_EXPECT(w2a_sock_option(0x1006) == 1500);
    W2A_EXPECT(w2a_sock_option(0x1005) == 30000);
    close_chain(&d);
}

static void test_control_characters_refused(void)
{
    w2a_sock_reset();
    Chain c = open_get();
    g_w2a_last_error = 0;
    W2A_EXPECT(HttpOpenRequestA(c.connect, "GET", "/a\r\nX: 1", 0, 0, 0, 0, 0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 87u);
    W2A_EXPECT(HttpOpenRequestA(c.connect, "GET\n", "/", 0, 0, 0, 0, 0) == (HANDLE)0);
    W2A_EXPECT(InternetConnectA(c.session, "h\r\nx", 80, 0, 0, 3, 0, 0) == (HANDLE)0);
    g_w2a_last_error = 0;
    W2A_EXPECT(InternetOpenUrlA(c.session, "http://example.com/a\r\nX: 1", 0, 0, 0, 0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 87u);
    W2A_EXPECT(g_w2a_sock.wire_len == 0);
    close_chain(&c);
}

static int g_slot_owner[256];
static int g_slot_shared;

static void* alloc_worker(void* arg)
{
    (void)arg;
    for (int i = 0; i < 100000; ++i)
    {
        HANDLE h = InternetOpenA("dp", 1, (const char*)0, (const char*)0, 0);
        if (h == (HANDLE)0)
            continue;
        const unsigned slot = (unsigned)((unsigned long long)h & 0xFFu);
        if (__atomic_exchange_n(&g_slot_owner[slot], 1, __ATOMIC_SEQ_CST) != 0)
            __atomic_store_n(&g_slot_shared, 1, __ATOMIC_SEQ_CST);
        __atomic_store_n(&g_slot_owner[slot], 0, __ATOMIC_SEQ_CST);
        InternetCloseHandle(h);
    }
    return 0;
}

static void test_concurrent_handle_allocation(void)
{
    pthread_t threads[3];
    for (int i = 0; i < 3; ++i)
        W2A_EXPECT(pthread_create(&threads[i], 0, alloc_worker, 0) == 0);
    for (int i = 0; i < 3; ++i)
        pthread_join(threads[i], 0);
    W2A_EXPECT(g_slot_shared == 0);
}

int main(void)
{
    test_headers_in_many_pieces();
    test_truncated_bodies();
    test_data_available_after_buffer_drains();
    test_timeouts();
    test_control_characters_refused();
    test_concurrent_handle_allocation();
    return w2a_finish("dp_win32_wininet");
}
