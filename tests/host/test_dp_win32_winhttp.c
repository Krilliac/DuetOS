/* Deep Pass FIX-dp-win32-libs (db:s65:00):
 * winhttp!WinHttpSendRequest + WinHttpWriteData must:
 *  1) auto-emit Content-Length when dwTotalLength > 0 and caller did not supply
 *     Content-Length or Transfer-Encoding,
 *  2) actually transmit streamed body chunks over the live socket in
 *     WinHttpWriteData (handling partial sends cleanly),
 *  3) fail closed on unsent requests, writes exceeding dwTotalLength, or
 *     socket send errors instead of silently returning TRUE with fake byte counts. */
#define _POSIX_C_SOURCE 200809L /* pthread_barrier_t */

#include "w2a_c_check.h"
#include "w2a_sock_mock.h"

#include <pthread.h>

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

/* DP-03: response framing, timeouts, request-line injection and handle
 * allocation. */

static const wchar_t16 kGet[] = {'G', 'E', 'T', 0};

/* A sent GET with the segmented reply queued by the caller. */
static Chain open_get(void)
{
    Chain c;
    c.session = WinHttpOpen((const wchar_t16*)0, 0, (const wchar_t16*)0, (const wchar_t16*)0, 0);
    c.connect = WinHttpConnect(c.session, kHost, 80, 0);
    c.request =
        WinHttpOpenRequest(c.connect, kGet, kPath, (const wchar_t16*)0, (const wchar_t16*)0, (const wchar_t16**)0, 0);
    return c;
}

static int send_get(const Chain* c)
{
    return WinHttpSendRequest(c->request, (const wchar_t16*)0, 0, (void*)0, 0, 0, 0);
}

/* Read the whole body. 1 = clean end, 0 = a read failed. */
static int read_all(HANDLE req, char* out, DWORD cap, DWORD* total)
{
    *total = 0;
    for (int i = 0; i < 1000; ++i)
    {
        DWORD got = 0;
        if (!WinHttpReadData(req, out + *total, cap - 1 - *total < 7 ? cap - 1 - *total : 7, &got))
            return 0;
        if (got == 0)
        {
            out[*total] = 0;
            return 1;
        }
        *total += got;
    }
    return 0;
}

static void expect_body(const char* want)
{
    char body[256];
    DWORD n = 0;
    Chain c = open_get();
    W2A_EXPECT(send_get(&c) == 1);
    W2A_EXPECT(WinHttpReceiveResponse(c.request, (void*)0) == 1);
    const int ok = read_all(c.request, body, sizeof(body), &n);
    W2A_EXPECT(ok == 1);
    if (!ok || strcmp(body, want) != 0)
        printf("  body '%s', want '%s'\n", ok ? body : "<read failed>", want);
    W2A_EXPECT(ok && strcmp(body, want) == 0);
    close_chain(&c);
}

/* The body must fail with `err` rather than end cleanly. */
static void expect_read_error(DWORD err)
{
    char body[256];
    DWORD n = 0;
    Chain c = open_get();
    W2A_EXPECT(send_get(&c) == 1);
    W2A_EXPECT(WinHttpReceiveResponse(c.request, (void*)0) == 1);
    g_w2a_last_error = 0;
    W2A_EXPECT(read_all(c.request, body, sizeof(body), &n) == 0);
    W2A_EXPECT(g_w2a_last_error == err);
    close_chain(&c);
}

/* WinHttpReadDataEx returns the Win32 error itself, not a yes/no. */
static void expect_read_ex_result(HANDLE request, DWORD want)
{
    char buf[64];
    DWORD got = 0;
    DWORD rc = 0;
    for (int i = 0; i < 16; ++i)
    {
        rc = WinHttpReadDataEx(request, buf, sizeof(buf), &got, 0, 0, (const void*)0);
        if (rc != 0 || got == 0)
            break;
    }
    if (rc != want)
        printf("  WinHttpReadDataEx %u, want %u\n", rc, want);
    W2A_EXPECT(rc == want);
}

static void test_read_data_ex_errors(void)
{
    static const struct
    {
        long long recv_end;
        DWORD want;
    } kCases[] = {{-107, 12030u}, {-110, 12002u}};
    for (unsigned i = 0; i < 2; ++i)
    {
        w2a_sock_reset();
        w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello");
        g_w2a_sock.recv_end = kCases[i].recv_end;
        Chain c = open_get();
        W2A_EXPECT(send_get(&c) == 1);
        expect_read_ex_result(c.request, kCases[i].want);
        close_chain(&c);
    }
    expect_read_ex_result((HANDLE)0, 6u); /* ERROR_INVALID_HANDLE */

    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    Chain c = open_get();
    W2A_EXPECT(send_get(&c) == 1);
    expect_read_ex_result(c.request, 0u);
    close_chain(&c);
}

static void test_split_headers(void)
{
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Le");
    w2a_sock_add_segment("ngth: 5\r\nX-A: b\r\n\r");
    w2a_sock_add_segment("\nhel");
    w2a_sock_add_segment("lo");
    expect_body("hello");
}

static void test_truncated_bodies(void)
{
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello");
    g_w2a_sock.recv_end = -107; /* the kernel's answer after a reset */
    expect_read_error(12030u);

    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello");
    g_w2a_sock.recv_end = 0; /* orderly close, half the body missing */
    expect_read_error(12030u);

    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel");
    g_w2a_sock.recv_end = 0;
    expect_read_error(12030u);

    /* Close-delimited: an orderly close is the end, a reset is not. */
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\n\r\nall of it");
    expect_body("all of it");
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\n\r\nsome of");
    g_w2a_sock.recv_end = -107;
    expect_read_error(12030u);
}

static void test_chunked_and_complete_bodies(void)
{
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r");
    w2a_sock_add_segment("\nhel\r\n2;x=y\r\nl");
    w2a_sock_add_segment("o\r\n0\r\n\r\n");
    g_w2a_sock.recv_end = -110; /* never reached: the last chunk ends the body */
    expect_body("hello");

    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    g_w2a_sock.recv_end = -110; /* a keep-alive server: the length ends the body */
    expect_body("ok");

    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
    expect_body("hi");
}

#include "w2a_chunk_limits.h"

static void query_until_error(void)
{
    Chain c = open_get();
    W2A_EXPECT(send_get(&c) == 1);
    int failed = 0;
    for (int i = 0; i < 8 && !failed; ++i)
    {
        char body[64];
        DWORD avail = 0;
        DWORD got = 0;
        g_w2a_last_error = 0;
        failed = !WinHttpQueryDataAvailable(c.request, &avail);
        if (!failed &&
            (avail == 0 || !WinHttpReadData(c.request, body, avail < sizeof(body) ? avail : sizeof(body), &got)))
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
    W2A_EXPECT(send_get(&c) == 1);
    W2A_EXPECT(WinHttpReceiveResponse(c.request, (void*)0) == 1);
    char body[16] = {0};
    DWORD total = 0;
    for (int i = 0; i < 8; ++i)
    {
        DWORD avail = 0;
        DWORD got = 0;
        W2A_EXPECT(WinHttpQueryDataAvailable(c.request, &avail) == 1);
        if (avail == 0)
            break;
        W2A_EXPECT(WinHttpReadData(c.request, body + total, avail, &got) == 1);
        total += got;
    }
    W2A_EXPECT(total == 4 && memcmp(body, "abcd", 4) == 0);
    close_chain(&c);
}

static void test_timeouts(void)
{
    /* The documented defaults reach the socket: 30 s send and receive. */
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    Chain c = open_get();
    W2A_EXPECT(send_get(&c) == 1);
    W2A_EXPECT(w2a_sock_option(0x1006) == 30000);
    W2A_EXPECT(w2a_sock_option(0x1005) == 30000);
    close_chain(&c);

    /* A silent peer with a 200 ms receive timeout. */
    w2a_sock_reset();
    w2a_sock_add_segment("");
    g_w2a_sock.recv_end = -110;
    g_w2a_sock.seg_idx = 1;
    c = open_get();
    W2A_EXPECT(WinHttpSetTimeouts(c.request, 0, 60000, 300, 200) == 1);
    W2A_EXPECT(send_get(&c) == 1);
    W2A_EXPECT(w2a_sock_option(0x1006) == 200);
    W2A_EXPECT(w2a_sock_option(0x1005) == 300);
    g_w2a_last_error = 0;
    W2A_EXPECT(WinHttpReceiveResponse(c.request, (void*)0) == 0);
    W2A_EXPECT(g_w2a_last_error == 12002u); /* ERROR_WINHTTP_TIMEOUT */
    close_chain(&c);

    /* -1 and 0 are infinite; anything lower is refused. */
    c = open_get();
    W2A_EXPECT(WinHttpSetTimeouts(c.session, 0, 0, -1, -1) == 1);
    g_w2a_last_error = 0;
    W2A_EXPECT(WinHttpSetTimeouts(c.session, 0, 0, 0, -2) == 0);
    W2A_EXPECT(g_w2a_last_error == 87u);
    close_chain(&c);
}

static void test_header_limit(void)
{
    static char big[70000];
    const char* head = "HTTP/1.1 200 OK\r\nX-Pad: ";
    memset(big, 'a', sizeof(big) - 1);
    memcpy(big, head, strlen(head));
    w2a_sock_reset();
    w2a_sock_add_segment(big);
    Chain c = open_get();
    W2A_EXPECT(send_get(&c) == 1);
    g_w2a_last_error = 0;
    W2A_EXPECT(WinHttpReceiveResponse(c.request, (void*)0) == 0);
    W2A_EXPECT(g_w2a_last_error == 12182u); /* ERROR_WINHTTP_HEADER_SIZE_OVERFLOW */
    close_chain(&c);
}

static void test_control_characters_refused(void)
{
    static const wchar_t16 kBadPath[] = {'/', 'a', '\r', '\n', 'X', ':', ' ', '1', 0};
    static const wchar_t16 kBadVerb[] = {'G', 'E', 'T', '\n', 0};
    static const wchar_t16 kBadHost[] = {'h', '\r', '\n', 'x', 0};
    w2a_sock_reset();
    Chain c = open_get();
    g_w2a_last_error = 0;
    W2A_EXPECT(WinHttpOpenRequest(c.connect, kGet, kBadPath, 0, 0, 0, 0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 87u);
    W2A_EXPECT(WinHttpOpenRequest(c.connect, kBadVerb, kPath, 0, 0, 0, 0) == (HANDLE)0);
    W2A_EXPECT(WinHttpConnect(c.session, kBadHost, 80, 0) == (HANDLE)0);
    close_chain(&c);
}

static Chain g_blocked;
static HANDLE g_reopened;

static void close_blocked_request(void)
{
    WinHttpCloseHandle(g_blocked.request);
}

/* The freed slot is taken again before the blocked call returns. */
static void reopen_blocked_request(void)
{
    WinHttpCloseHandle(g_blocked.request);
    g_reopened = WinHttpOpenRequest(g_blocked.connect, kGet, kPath, (const wchar_t16*)0, (const wchar_t16*)0,
                                    (const wchar_t16**)0, 0);
}

/* The handle is closed while ReceiveResponse or ReadData is blocked in recv:
 * the call fails as cancelled, closes no socket it does not own and leaves the
 * freed (or reused) slot alone. recv_end is what that recv then returns. */
static void cancel_in_head(long long recv_end, void (*hook)(void))
{
    w2a_sock_reset();
    w2a_sock_add_segment("");
    g_w2a_sock.seg_idx = 1;
    g_w2a_sock.recv_end = recv_end;
    g_blocked = open_get();
    W2A_EXPECT(send_get(&g_blocked) == 1);
    g_w2a_sock.on_recv = hook;
    g_w2a_last_error = 0;
    W2A_EXPECT(WinHttpReceiveResponse(g_blocked.request, (void*)0) == 0);
    W2A_EXPECT(g_w2a_last_error == 12017u); /* ERROR_WINHTTP_OPERATION_CANCELLED */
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
    W2A_EXPECT(send_get(&g_blocked) == 1);
    W2A_EXPECT(WinHttpReceiveResponse(g_blocked.request, (void*)0) == 1);
    W2A_EXPECT(WinHttpReadData(g_blocked.request, body, sizeof(body), &got) == 1 && got == 5);
    g_w2a_sock.on_recv = close_blocked_request;
    g_w2a_last_error = 0;
    W2A_EXPECT(WinHttpReadData(g_blocked.request, body, sizeof(body), &got) == 0);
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
    W2A_EXPECT(send_get(&g_blocked) == 1);
    W2A_EXPECT(WinHttpReceiveResponse(g_blocked.request, (void*)0) == 1);
    close_chain(&g_blocked);

    cancel_in_body(0);
    cancel_in_body(-9);
}

/* Two threads close one handle: the second close starts while the first is
 * inside the socket close, and the program opens another request before the
 * first one finishes. The socket is closed once and the new request lives. */
static void test_close_during_close(void)
{
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    g_blocked = open_get();
    W2A_EXPECT(send_get(&g_blocked) == 1);
    g_reopened = (HANDLE)0;
    g_w2a_sock.on_close = reopen_blocked_request;
    WinHttpCloseHandle(g_blocked.request);
    W2A_EXPECT(g_w2a_sock.op_count[W2A_SOP_CLOSE] == 1);
    W2A_EXPECT(g_reopened != (HANDLE)0);
    g_blocked.request = g_reopened;
    w2a_sock_reset();
    w2a_sock_add_segment("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    W2A_EXPECT(send_get(&g_blocked) == 1);
    close_chain(&g_blocked);
}

static int g_slot_owner[256];
static int g_slot_shared;

static void* alloc_worker(void* arg)
{
    (void)arg;
    for (int i = 0; i < 100000; ++i)
    {
        HANDLE h = WinHttpOpen((const wchar_t16*)0, 0, (const wchar_t16*)0, (const wchar_t16*)0, 0);
        if (h == (HANDLE)0)
            continue;
        const unsigned slot = (unsigned)((unsigned long long)h & 0xFFu);
        if (__atomic_exchange_n(&g_slot_owner[slot], 1, __ATOMIC_SEQ_CST) != 0)
            __atomic_store_n(&g_slot_shared, 1, __ATOMIC_SEQ_CST);
        __atomic_store_n(&g_slot_owner[slot], 0, __ATOMIC_SEQ_CST);
        WinHttpCloseHandle(h);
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
        WinHttpCloseHandle(g_shared_session);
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
        HANDLE h = WinHttpConnect(g_own_session, kHost, 80, 0);
        if (h == (HANDLE)0)
            continue;
        if (!WinHttpSetTimeouts(h, 0, 0, 1000, 1000))
            __atomic_store_n(&g_own_handle_lost, 1, __ATOMIC_SEQ_CST);
        WinHttpCloseHandle(h);
    }
    return 0;
}

static void test_concurrent_close_of_one_handle(void)
{
    pthread_t threads[3];
    g_own_session = WinHttpOpen((const wchar_t16*)0, 0, (const wchar_t16*)0, (const wchar_t16*)0, 0);
    W2A_EXPECT(pthread_barrier_init(&g_close_barrier, 0, 3) == 0);
    W2A_EXPECT(pthread_create(&threads[0], 0, close_worker, 0) == 0);
    W2A_EXPECT(pthread_create(&threads[1], 0, close_worker, 0) == 0);
    W2A_EXPECT(pthread_create(&threads[2], 0, own_handle_worker, 0) == 0);
    for (int i = 0; i < CLOSE_ROUNDS; ++i)
    {
        g_shared_session = WinHttpOpen((const wchar_t16*)0, 0, (const wchar_t16*)0, (const wchar_t16*)0, 0);
        pthread_barrier_wait(&g_close_barrier);
        pthread_barrier_wait(&g_close_barrier);
    }
    for (int i = 0; i < 3; ++i)
        pthread_join(threads[i], 0);
    pthread_barrier_destroy(&g_close_barrier);
    WinHttpCloseHandle(g_own_session);
    W2A_EXPECT(g_own_handle_lost == 0);
}

/* One thread sets a session's timeouts while another opens connections from
 * it: legal, so neither may read half of what the other writes. */
#define TIMEOUT_ROUNDS 500

static void* set_timeouts_worker(void* session)
{
    for (int i = 0; i < TIMEOUT_ROUNDS; ++i)
        W2A_EXPECT(WinHttpSetTimeouts((HANDLE)session, 0, 0, 1000 + i, 1000 + i) == 1);
    return 0;
}

static void test_timeouts_set_while_connecting(void)
{
    pthread_t thread;
    HANDLE session = WinHttpOpen((const wchar_t16*)0, 0, (const wchar_t16*)0, (const wchar_t16*)0, 0);
    W2A_EXPECT(session != (HANDLE)0);
    W2A_EXPECT(pthread_create(&thread, 0, set_timeouts_worker, session) == 0);
    for (int i = 0; i < TIMEOUT_ROUNDS; ++i)
    {
        HANDLE connect = WinHttpConnect(session, kHost, 80, 0);
        W2A_EXPECT(connect != (HANDLE)0);
        WinHttpCloseHandle(connect);
    }
    pthread_join(thread, 0);
    WinHttpCloseHandle(session);
}

/* Handle values no open returned: kind 0 (what a free slot holds), a slot past
 * the pool, an unknown kind, no magic, more than 16 bits. */
static void test_made_up_handles(void)
{
    static const unsigned long long kBad[] = {0x5000u, 0x5001u, 0x5005u,  0x51ffu, 0x5106u,
                                              0x5f00u, 0x100u,  0x15100u, ~0ull};
    w2a_sock_reset();
    for (unsigned i = 0; i < sizeof(kBad) / sizeof(kBad[0]); ++i)
    {
        HANDLE h = (HANDLE)kBad[i];
        g_w2a_last_error = 0;
        W2A_EXPECT(WinHttpSetTimeouts(h, 0, 0, 1000, 1000) == 0);
        W2A_EXPECT(g_w2a_last_error == 6u);
        W2A_EXPECT(WinHttpReceiveResponse(h, (void*)0) == 0);
    }
}

int main(void)
{
    test_streamed_write_data_and_auto_content_length();
    test_write_data_error_and_state_checks();
    test_split_headers();
    test_truncated_bodies();
    test_chunked_and_complete_bodies();
    test_read_data_ex_errors();
    test_chunk_framing_limits(query_until_error);
    test_data_available_after_buffer_drains();
    test_timeouts();
    test_header_limit();
    test_control_characters_refused();
    test_close_while_blocked();
    test_made_up_handles();
    test_concurrent_handle_allocation();
    test_close_during_close();
    test_concurrent_close_of_one_handle();
    test_timeouts_set_while_connecting();
    return w2a_finish("dp_win32_winhttp");
}
