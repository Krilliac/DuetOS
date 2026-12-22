/* DP-03 (WinINet): split headers in many pieces, cut-off downloads reported
 * as errors, socket timeouts from InternetSetOption, CR/LF refused in the
 * request line, atomic handle allocation, and the INTERNET_BUFFERS members
 * InternetReadFileEx uses. Includes the shipping
 * wininet.c with SYS_SOCKET_OP and SYS_SETLASTERROR replaced by mocks. */
#define _POSIX_C_SOURCE 200809L /* pthread_barrier_t */

#include "w2a_c_check.h"
#include "w2a_sock_mock.h"

#include <pthread.h>
#include <stdint.h>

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

#include "w2a_chunk_limits.h"

static void query_until_error(void)
{
    Chain c = open_get();
    W2A_EXPECT(HttpSendRequestA(c.request, (const char*)0, 0, (void*)0, 0) == 1);
    int failed = 0;
    for (int i = 0; i < 8 && !failed; ++i)
    {
        char body[64];
        DWORD avail = 0;
        DWORD got = 0;
        g_w2a_last_error = 0;
        failed = !InternetQueryDataAvailable(c.request, &avail, 0, 0);
        if (!failed &&
            (avail == 0 || !InternetReadFile(c.request, body, avail < sizeof(body) ? avail : sizeof(body), &got)))
            break;
    }
    W2A_EXPECT(failed && g_w2a_last_error == 12152u);
    close_chain(&c);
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

static Chain g_blocked;
static HANDLE g_reopened;

static void close_blocked_request(void)
{
    InternetCloseHandle(g_blocked.request);
}

/* The freed slot is taken again before the blocked call returns. */
static void reopen_blocked_request(void)
{
    InternetCloseHandle(g_blocked.request);
    g_reopened = HttpOpenRequestA(g_blocked.connect, "GET", "/", (const char*)0, (const char*)0, (const char**)0, 0, 0);
}

/* The handle is closed while HttpSendRequest or InternetReadFile is blocked
 * in recv: the call fails as cancelled, closes no socket it does not own and
 * leaves the freed (or reused) slot alone. recv_end is what that recv then
 * returns. */
static void cancel_in_head(long long recv_end, void (*hook)(void))
{
    w2a_sock_reset();
    w2a_sock_add_segment("");
    g_w2a_sock.seg_idx = 1;
    g_w2a_sock.recv_end = recv_end;
    g_blocked = open_get();
    g_w2a_sock.on_recv = hook;
    g_w2a_last_error = 0;
    W2A_EXPECT(HttpSendRequestA(g_blocked.request, (const char*)0, 0, (void*)0, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == 12017u); /* ERROR_INTERNET_OPERATION_CANCELLED */
    W2A_EXPECT(g_w2a_sock.stray_closes == 0);
}

static void cancel_in_body(long long recv_end)
{
    char body[32];
    DWORD got = 0;
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello");
    g_w2a_sock.recv_end = recv_end;
    g_blocked = open_get();
    W2A_EXPECT(HttpSendRequestA(g_blocked.request, (const char*)0, 0, (void*)0, 0) == 1);
    W2A_EXPECT(InternetReadFile(g_blocked.request, body, sizeof(body), &got) == 1 && got == 5);
    g_w2a_sock.on_recv = close_blocked_request;
    g_w2a_last_error = 0;
    W2A_EXPECT(InternetReadFile(g_blocked.request, body, sizeof(body), &got) == 0);
    W2A_EXPECT(g_w2a_last_error == 12017u);
    W2A_EXPECT(g_w2a_sock.stray_closes == 0);
    close_chain(&g_blocked);
}

static void test_close_while_blocked(void)
{
    cancel_in_head(-9, close_blocked_request);
    close_chain(&g_blocked);
    cancel_in_head(0, close_blocked_request);
    close_chain(&g_blocked);

    cancel_in_head(-9, reopen_blocked_request);
    W2A_EXPECT(g_reopened != (HANDLE)0);
    g_blocked.request = g_reopened;
    /* The new request carries no error from the cancelled one. */
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    W2A_EXPECT(HttpSendRequestA(g_blocked.request, (const char*)0, 0, (void*)0, 0) == 1);
    close_chain(&g_blocked);

    cancel_in_body(0);
    cancel_in_body(-9);
}

/* INTERNET_BUFFERS as documented, x64: the DLL has to fill the caller's
 * buffer and dwBufferLength and leave every other member alone. */
typedef struct TestBuffers
{
    DWORD dwStructSize;
    struct TestBuffers* Next;
    const char* lpcszHeader;
    DWORD dwHeadersLength;
    DWORD dwHeadersTotal;
    void* lpvBuffer;
    DWORD dwBufferLength;
    DWORD dwBufferTotal;
    DWORD dwOffsetLow;
    DWORD dwOffsetHigh;
} TestBuffers;
_Static_assert(__builtin_offsetof(TestBuffers, lpvBuffer) == 32, "x64 lpvBuffer");
_Static_assert(__builtin_offsetof(TestBuffers, dwBufferLength) == 40, "x64 dwBufferLength");
_Static_assert(sizeof(TestBuffers) == 56, "x64 INTERNET_BUFFERS");

typedef BOOL (*ReadFileExFn)(HANDLE, void*, DWORD, unsigned long long);

/* headers[] is what the two header-length DWORDs hold; none of it may be used
 * as an address or a size. */
static void read_body_ex(ReadFileExFn read_ex, DWORD headers_length, DWORD headers_total)
{
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world");
    Chain c = open_get();
    W2A_EXPECT(HttpSendRequestA(c.request, (const char*)0, 0, (void*)0, 0) == 1);

    char chunk[8];
    char body[32] = {0};
    DWORD total = 0;
    for (int i = 0; i < 8; ++i)
    {
        TestBuffers b;
        memset(&b, 0, sizeof(b));
        b.dwStructSize = sizeof(b);
        b.dwHeadersLength = headers_length;
        b.dwHeadersTotal = headers_total;
        b.lpvBuffer = chunk;
        b.dwBufferLength = sizeof(chunk);
        W2A_EXPECT(read_ex(c.request, &b, 0, 0) == 1);
        W2A_EXPECT(b.lpvBuffer == (void*)chunk);
        W2A_EXPECT(b.dwHeadersLength == headers_length && b.dwHeadersTotal == headers_total);
        W2A_EXPECT(b.dwBufferLength <= sizeof(chunk));
        if (b.dwBufferLength == 0 || b.dwBufferLength > sizeof(chunk) || total + b.dwBufferLength >= sizeof(body))
            break;
        memcpy(body + total, chunk, b.dwBufferLength);
        total += b.dwBufferLength;
    }
    W2A_EXPECT(total == 11 && memcmp(body, "hello world", 11) == 0);
    close_chain(&c);
}

static void test_read_file_ex_buffers(void)
{
    read_body_ex(InternetReadFileExA, 0, 0);
    read_body_ex(InternetReadFileExW, 0, 0);

    /* Header lengths that spell the address of a canary. */
    static char canary[64];
    const unsigned long long at = (unsigned long long)(uintptr_t)canary;
    read_body_ex(InternetReadFileExA, (DWORD)at, (DWORD)(at >> 32));
    for (unsigned i = 0; i < sizeof(canary); ++i)
        W2A_EXPECT(canary[i] == 0);
}

/* Two threads close one handle: the second close starts while the first is
 * inside the socket close, and the program opens another request before the
 * first one finishes. The socket is closed once and the new request lives. */
static void test_close_during_close(void)
{
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    g_blocked = open_get();
    W2A_EXPECT(HttpSendRequestA(g_blocked.request, (const char*)0, 0, (void*)0, 0) == 1);
    g_reopened = (HANDLE)0;
    g_w2a_sock.on_close = reopen_blocked_request;
    InternetCloseHandle(g_blocked.request);
    W2A_EXPECT(g_w2a_sock.op_count[W2A_SOP_CLOSE] == 1);
    W2A_EXPECT(g_reopened != (HANDLE)0);
    g_blocked.request = g_reopened;
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    W2A_EXPECT(HttpSendRequestA(g_blocked.request, (const char*)0, 0, (void*)0, 0) == 1);
    close_chain(&g_blocked);
}

static HANDLE g_stale_request;

static void close_stale_request(void)
{
    InternetCloseHandle(g_stale_request);
}

/* InternetOpenUrl takes the slot of a request that is closed a second time
 * while the new one is still connecting: its handle does not exist yet, so the
 * late close must not end it. */
static void test_late_close_spares_open_url(void)
{
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    HANDLE session = InternetOpenA("dp", 1, (const char*)0, (const char*)0, 0);
    HANDLE connect = InternetConnectA(session, "example.com", 80, (const char*)0, (const char*)0, 3, 0, 0);
    g_stale_request = HttpOpenRequestA(connect, "GET", "/", (const char*)0, (const char*)0, (const char**)0, 0, 0);
    InternetCloseHandle(g_stale_request);
    g_w2a_sock.on_recv = close_stale_request;
    HANDLE h = InternetOpenUrlA(session, "http://example.com/", (const char*)0, 0, 0, 0);
    W2A_EXPECT(h == g_stale_request); /* the same slot, or this proves nothing */
    char body[8];
    W2A_EXPECT(h != (HANDLE)0 && read_all(h, body, sizeof(body)) == 1 && strcmp(body, "ok") == 0);
    InternetCloseHandle(h);
    InternetCloseHandle(connect);
    InternetCloseHandle(session);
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

static int set_own_timeout(HANDLE h)
{
    DWORD ms = 1000;
    return InternetSetOptionA(h, 6u /* INTERNET_OPTION_RECEIVE_TIMEOUT */, &ms, sizeof(ms));
}

static HANDLE g_shared_session;
static HANDLE g_own_session;
static pthread_barrier_t g_close_barrier;
static int g_own_handle_lost;

#define CLOSE_ROUNDS 20000

static void* close_worker(void* arg)
{
    (void)arg;
    for (int i = 0; i < CLOSE_ROUNDS; ++i)
    {
        pthread_barrier_wait(&g_close_barrier);
        InternetCloseHandle(g_shared_session);
        pthread_barrier_wait(&g_close_barrier);
    }
    return 0;
}

/* Opens and uses handles of another kind meanwhile: no stale close names them. */
static void* own_handle_worker(void* arg)
{
    (void)arg;
    for (int i = 0; i < CLOSE_ROUNDS * 2; ++i)
    {
        HANDLE h = InternetConnectA(g_own_session, "example.com", 80, (const char*)0, (const char*)0, 3, 0, 0);
        if (h == (HANDLE)0)
            continue;
        if (!set_own_timeout(h))
            __atomic_store_n(&g_own_handle_lost, 1, __ATOMIC_SEQ_CST);
        InternetCloseHandle(h);
    }
    return 0;
}

static void test_concurrent_close_of_one_handle(void)
{
    pthread_t threads[3];
    g_own_session = InternetOpenA("dp", 1, (const char*)0, (const char*)0, 0);
    W2A_EXPECT(pthread_barrier_init(&g_close_barrier, 0, 3) == 0);
    W2A_EXPECT(pthread_create(&threads[0], 0, close_worker, 0) == 0);
    W2A_EXPECT(pthread_create(&threads[1], 0, close_worker, 0) == 0);
    W2A_EXPECT(pthread_create(&threads[2], 0, own_handle_worker, 0) == 0);
    for (int i = 0; i < CLOSE_ROUNDS; ++i)
    {
        g_shared_session = InternetOpenA("dp", 1, (const char*)0, (const char*)0, 0);
        pthread_barrier_wait(&g_close_barrier);
        pthread_barrier_wait(&g_close_barrier);
    }
    for (int i = 0; i < 3; ++i)
        pthread_join(threads[i], 0);
    pthread_barrier_destroy(&g_close_barrier);
    InternetCloseHandle(g_own_session);
    W2A_EXPECT(g_own_handle_lost == 0);
}

/* One thread sets a session's timeouts while another opens connections from
 * it: legal, so neither may read half of what the other writes. */
#define TIMEOUT_ROUNDS 500

static void* set_timeouts_worker(void* session)
{
    for (int i = 0; i < TIMEOUT_ROUNDS; ++i)
        W2A_EXPECT(set_own_timeout((HANDLE)session) == 1);
    return 0;
}

static void test_timeouts_set_while_connecting(void)
{
    pthread_t thread;
    HANDLE session = InternetOpenA("dp", 1, (const char*)0, (const char*)0, 0);
    W2A_EXPECT(session != (HANDLE)0);
    W2A_EXPECT(pthread_create(&thread, 0, set_timeouts_worker, session) == 0);
    for (int i = 0; i < TIMEOUT_ROUNDS; ++i)
    {
        HANDLE connect = InternetConnectA(session, "example.com", 80, (const char*)0, (const char*)0, 3, 0, 0);
        W2A_EXPECT(connect != (HANDLE)0);
        InternetCloseHandle(connect);
    }
    pthread_join(thread, 0);
    InternetCloseHandle(session);
}

/* Handle values no open returned: kind 0 (what a free slot holds), a slot past
 * the pool, an unknown kind, no magic, more than 16 bits. */
static void test_made_up_handles(void)
{
    static const unsigned long long kBad[] = {0x4000u, 0x4001u, 0x4005u,  0x41ffu, 0x4106u,
                                              0x4f00u, 0x100u,  0x14100u, ~0ull};
    w2a_sock_reset();
    for (unsigned i = 0; i < sizeof(kBad) / sizeof(kBad[0]); ++i)
    {
        HANDLE h = (HANDLE)kBad[i];
        W2A_EXPECT(set_own_timeout(h) == 0);
        W2A_EXPECT(InternetCloseHandle(h) == 0);
    }
}

int main(void)
{
    test_headers_in_many_pieces();
    test_truncated_bodies();
    test_chunk_framing_limits(query_until_error);
    test_data_available_after_buffer_drains();
    test_timeouts();
    test_control_characters_refused();
    test_close_while_blocked();
    test_read_file_ex_buffers();
    test_made_up_handles();
    test_concurrent_handle_allocation();
    test_close_during_close();
    test_late_close_spares_open_url();
    test_concurrent_close_of_one_handle();
    test_timeouts_set_while_connecting();
    return w2a_finish("dp_win32_wininet");
}
