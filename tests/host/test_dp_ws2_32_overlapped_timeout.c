/* SO_RCVTIMEO and SO_SNDTIMEO bound blocking calls only. An overlapped
 * operation on a socket that has them stays pending when the time runs out
 * and completes once, with the data. Includes the shipping ws2_32.c; the
 * kernel socket is a script of results, one per send or receive, in which
 * -110 (-ETIMEDOUT) is a wait that ran out. */
#include "w2a_c_check.h"

#include <setjmp.h>

#define DUETOS_WS2_32_HOST_TEST 1
#define DUETOS_WS2_32_HOST_EVENTS 1

#define FD_READ_BIT 0x01
#define FD_WRITE_BIT 0x02
#define SOCK 5u

typedef struct
{
    long long rv;
    char fill;       /* byte the kernel writes on a successful receive */
    int close_after; /* the program closes the socket while the call waits */
} Step;

static Step g_script[8];
static int g_steps;
static int g_calls; /* sends and receives issued */
static long g_poll;

static struct
{
    void* ov;
    unsigned long long bytes;
    unsigned long long status;
} g_done[8];
static int g_done_count;

static void close_under_the_call(void);

static long long ws2_op(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
    (void)a1;
    (void)a5;
    if (op == 14) /* kSockOpPollEvents */
        return g_poll;
    if (op == 18) /* kSockOpCompleteIocp: socket, bytes, overlapped, status, event */
    {
        g_done[g_done_count].bytes = (unsigned long long)a2;
        g_done[g_done_count].ov = (void*)(unsigned long long)a3;
        g_done[g_done_count].status = (unsigned long long)a4;
        ++g_done_count;
        return 0;
    }
    if (op == 6 || op == 7) /* kSockOpSendto / kSockOpRecvfrom */
    {
        if (g_calls >= g_steps)
        {
            printf("  unexpected transfer %d\n", g_calls);
            ++g_w2a_failures;
            return -107;
        }
        const Step step = g_script[g_calls++];
        if (step.close_after)
            close_under_the_call();
        if (op == 7 && step.rv > 0)
            memset((void*)(unsigned long long)a2, step.fill, (size_t)(step.rv < a3 ? step.rv : a3));
        return step.rv;
    }
    return 0;
}

static jmp_buf g_worker_idle;
static void ws2_event_set(void* handle)
{
    (void)handle;
}
static long long ws2_event_wait(void* handle, unsigned long timeout_ms)
{
    (void)handle;
    (void)timeout_ms;
    longjmp(g_worker_idle, 1); /* nothing left to do: leave the worker */
}

#define __declspec(x)
#include "../../userland/libs/ws2_32/ws2_32.c"
#undef __declspec

static void close_under_the_call(void)
{
    (void)closesocket(SOCK);
}

static void reset(const Step* script, int steps, long poll)
{
    memcpy(g_script, script, (size_t)steps * sizeof(*script));
    g_steps = steps;
    g_calls = 0;
    g_poll = poll;
    g_done_count = 0;
    /* The worker exists already; the test calls its loop itself. */
    g_ws2_ov_wake_ev = (void*)0x40;
    g_ws2_ov_worker_started = 2;
}

static void run_worker(void)
{
    if (setjmp(g_worker_idle) == 0)
        ws2_ov_worker_thread((void*)0);
}

static unsigned long long ov_status(const unsigned long long* ov)
{
    return ov[0];
}

static void test_pending_recv_outlives_the_timeout(void)
{
    static const Step script[] = {{-110, 0, 0}, {-110, 0, 0}, {6, 'a', 0}};
    unsigned long long ov[4] = {0};
    char buf[8] = {0};
    WS2_WSABUF b = {.len = sizeof(buf), .buf = buf};
    reset(script, 3, FD_WRITE_BIT);
    W2A_EXPECT(WSARecv(SOCK, &b, 1, (DWORD*)0, (DWORD*)0, ov, (void*)0) == SOCKET_ERROR);
    W2A_EXPECT(WSAGetLastError() == WSA_IO_PENDING);
    W2A_EXPECT(ov_status(ov) == WS2_STATUS_PENDING);
    run_worker();
    W2A_EXPECT(g_calls == 3);
    W2A_EXPECT(g_done_count == 1);
    W2A_EXPECT(g_done[0].ov == ov && g_done[0].status == 0 && g_done[0].bytes == 6);
    W2A_EXPECT(ov_status(ov) == 0 && ov[1] == 6);
    W2A_EXPECT(memcmp(buf, "aaaaaa\0\0", 8) == 0);
}

/* Two receives on one socket get its data in the order they were posted. */
static void test_timeout_keeps_the_order(void)
{
    static const Step script[] = {{-110, 0, 0}, {3, 'a', 0}, {-110, 0, 0}, {3, 'b', 0}};
    unsigned long long ov1[4] = {0};
    unsigned long long ov2[4] = {0};
    char buf1[4] = {0};
    char buf2[4] = {0};
    WS2_WSABUF b1 = {.len = 3, .buf = buf1};
    WS2_WSABUF b2 = {.len = 3, .buf = buf2};
    reset(script, 4, FD_WRITE_BIT);
    (void)WSARecv(SOCK, &b1, 1, (DWORD*)0, (DWORD*)0, ov1, (void*)0);
    (void)WSARecv(SOCK, &b2, 1, (DWORD*)0, (DWORD*)0, ov2, (void*)0);
    run_worker();
    W2A_EXPECT(g_done_count == 2);
    W2A_EXPECT(g_done[0].ov == ov1 && g_done[0].status == 0 && g_done[0].bytes == 3);
    W2A_EXPECT(g_done[1].ov == ov2 && g_done[1].status == 0 && g_done[1].bytes == 3);
    W2A_EXPECT(memcmp(buf1, "aaa", 4) == 0);
    W2A_EXPECT(memcmp(buf2, "bbb", 4) == 0);
}

static void test_pending_recv_still_reports_errors_and_eof(void)
{
    static const Step dead[] = {{-110, 0, 0}, {-107, 0, 0}};
    static const Step eof[] = {{-110, 0, 0}, {0, 0, 0}};
    unsigned long long ov[4] = {0};
    char buf[4];
    WS2_WSABUF b = {.len = sizeof(buf), .buf = buf};
    reset(dead, 2, FD_WRITE_BIT);
    (void)WSARecv(SOCK, &b, 1, (DWORD*)0, (DWORD*)0, ov, (void*)0);
    run_worker();
    W2A_EXPECT(g_calls == 2);
    W2A_EXPECT(g_done_count == 1 && g_done[0].status == WS2_STATUS_UNSUCCESSFUL && g_done[0].bytes == 0);

    reset(eof, 2, FD_WRITE_BIT);
    (void)WSARecv(SOCK, &b, 1, (DWORD*)0, (DWORD*)0, ov, (void*)0);
    run_worker();
    W2A_EXPECT(g_calls == 2);
    W2A_EXPECT(g_done_count == 1 && g_done[0].status == 0 && g_done[0].bytes == 0);
}

/* A closed socket's number can belong to a new socket at once: the old
 * operation must not go on there. */
static void test_close_ends_the_operation(void)
{
    static const Step script[] = {{-110, 0, 1}, {6, 'x', 0}};
    unsigned long long ov[4] = {0};
    char buf[8] = {0};
    WS2_WSABUF b = {.len = sizeof(buf), .buf = buf};
    reset(script, 2, FD_WRITE_BIT);
    (void)WSARecv(SOCK, &b, 1, (DWORD*)0, (DWORD*)0, ov, (void*)0);
    run_worker();
    W2A_EXPECT(g_calls == 1);
    W2A_EXPECT(g_done_count == 1 && g_done[0].status == WS2_STATUS_UNSUCCESSFUL && g_done[0].bytes == 0);

    /* Closed before the worker got to it. */
    reset(script, 2, FD_WRITE_BIT);
    (void)WSARecv(SOCK, &b, 1, (DWORD*)0, (DWORD*)0, ov, (void*)0);
    (void)closesocket(SOCK);
    run_worker();
    W2A_EXPECT(g_calls == 0);
    W2A_EXPECT(g_done_count == 1 && g_done[0].status == WS2_STATUS_UNSUCCESSFUL);
}

/* The overlapped forms that do their work in the call itself. */
static void test_calls_without_the_worker(void)
{
    static const Step recv_script[] = {{-110, 0, 0}, {4, 'r', 0}};
    static const Step send_script[] = {{-110, 0, 0}, {4, 0, 0}};
    unsigned long long ov[4] = {0};
    char buf[4] = {0};
    DWORD n = 0;
    WS2_WSABUF b = {.len = sizeof(buf), .buf = buf};

    reset(recv_script, 2, FD_READ_BIT);
    W2A_EXPECT(WSARecv(SOCK, &b, 1, &n, (DWORD*)0, ov, (void*)0) == 0);
    W2A_EXPECT(n == 4 && g_calls == 2 && g_done_count == 1 && g_done[0].status == 0 && g_done[0].bytes == 4);

    reset(recv_script, 2, FD_WRITE_BIT);
    n = 0;
    W2A_EXPECT(WSARecvFrom(SOCK, &b, 1, &n, (DWORD*)0, (void*)0, (INT*)0, ov, (void*)0) == 0);
    W2A_EXPECT(n == 4 && g_calls == 2 && g_done_count == 1 && g_done[0].status == 0 && g_done[0].bytes == 4);

    reset(send_script, 2, FD_WRITE_BIT);
    n = 0;
    W2A_EXPECT(WSASend(SOCK, &b, 1, &n, 0, ov, (void*)0) == 0);
    W2A_EXPECT(n == 4 && g_calls == 2 && g_done_count == 1 && g_done[0].status == 0 && g_done[0].bytes == 4);
}

/* A blocking call still ends at the timeout, with or without WSA in its name. */
static void test_blocking_calls_time_out(void)
{
    static const Step script[] = {{-110, 0, 0}, {4, 'n', 0}};
    char buf[4];
    DWORD n = 9;
    WS2_WSABUF b = {.len = sizeof(buf), .buf = buf};

    reset(script, 2, FD_WRITE_BIT);
    W2A_EXPECT(recv(SOCK, buf, sizeof(buf), 0) == SOCKET_ERROR && WSAGetLastError() == WSAETIMEDOUT && g_calls == 1);
    reset(script, 2, FD_WRITE_BIT);
    W2A_EXPECT(recvfrom(SOCK, buf, sizeof(buf), 0, (void*)0, (INT*)0) == SOCKET_ERROR && g_calls == 1);
    reset(script, 2, FD_WRITE_BIT);
    W2A_EXPECT(send(SOCK, buf, sizeof(buf), 0) == SOCKET_ERROR && WSAGetLastError() == WSAETIMEDOUT && g_calls == 1);
    reset(script, 2, FD_WRITE_BIT);
    W2A_EXPECT(sendto(SOCK, buf, sizeof(buf), 0, (void*)0, 0) == SOCKET_ERROR && g_calls == 1);
    reset(script, 2, FD_WRITE_BIT);
    W2A_EXPECT(WSARecv(SOCK, &b, 1, &n, (DWORD*)0, (void*)0, (void*)0) == SOCKET_ERROR);
    W2A_EXPECT(WSAGetLastError() == WSAETIMEDOUT && g_calls == 1 && n == 0 && g_done_count == 0);
    reset(script, 2, FD_WRITE_BIT);
    W2A_EXPECT(WSASend(SOCK, &b, 1, &n, 0, (void*)0, (void*)0) == SOCKET_ERROR);
    W2A_EXPECT(WSAGetLastError() == WSAETIMEDOUT && g_calls == 1 && g_done_count == 0);
}

int main(void)
{
    test_pending_recv_outlives_the_timeout();
    test_timeout_keeps_the_order();
    test_pending_recv_still_reports_errors_and_eof();
    test_close_ends_the_operation();
    test_calls_without_the_worker();
    test_blocking_calls_time_out();
    return w2a_finish("dp_ws2_32_overlapped_timeout");
}
