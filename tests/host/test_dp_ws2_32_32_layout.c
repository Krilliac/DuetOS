/* DP-02 (PE32 half): the i386 ws2_32 must use the 32-bit layouts -- a
 * 400-byte WSADATA (the 64-bit 408 overran the caller by 8), SOCKET = 4 bytes
 * with fd_set entries at +4, a select that leaves only ready sockets in the
 * sets -- plus network byte order from inet_addr, and the i386 iphlpapi must
 * not answer "buffer too small, need 0 bytes" (callers retry forever).
 * Includes the shipping ws2_32_32.c and iphlpapi_32.c with the syscall
 * trampolines replaced by mocks. Only calls that pass no pointer through a
 * syscall are exercised: the DLL truncates pointers to 32 bits. */
#include "w2a_c_check.h"

#include "../../kernel/net/socket_timeout.h"

#define DUETOS_WS2_32_32_HOST_TEST 1

static long long g_poll_ready[64]; /* kSockOpPollEvents answer per socket */
static int g_next_rv;
static unsigned long long g_slept_ms;
static unsigned long long g_ready_after_ms; /* when set, a poll answers FD_READ once this much time was slept */

static int ws2op1(int op, int a1)
{
    if (op == 14 && g_ready_after_ms != 0)
        return g_slept_ms >= g_ready_after_ms;
    if (op == 14 && a1 >= 0 && a1 < 64)
        return (int)g_poll_ready[a1];
    return g_next_rv;
}
static int ws2op2(int op, int a1, int a2)
{
    (void)op;
    (void)a1;
    (void)a2;
    return g_next_rv;
}
static int ws2op3(int op, int a1, int a2, int a3)
{
    (void)op;
    (void)a1;
    (void)a2;
    (void)a3;
    return g_next_rv;
}
static int g_setopt_name;
static int g_setopt_value;
static unsigned long long g_timeout_ticks;
static int ws2op5(int op, int a1, int a2, int a3, int a4, int a5)
{
    (void)a1;
    (void)a2;
    (void)a5;
    if (op == 19) /* kSockOpSetOpt: level, name, value */
    {
        g_setopt_name = a3;
        g_setopt_value = a4;
        g_timeout_ticks = DuetSockTimeoutTicks((unsigned int)a4, 100);
    }
    if (op == 20) /* kSockOpGetOpt: the low 32 bits reach EAX */
        return (int)DuetSockTimeoutMs(g_timeout_ticks, 100);
    return g_next_rv;
}
static void ws2_sleep_ms(unsigned int ms)
{
    g_slept_ms += ms;
}

#define __declspec(x)
#define __stdcall
#include "../../userland/libs/iphlpapi_32/iphlpapi_32.c"
#include "../../userland/libs/ws2_32_32/ws2_32_32.c"
#undef __declspec

typedef struct
{
    unsigned int count;
    unsigned int fds[64];
} FdSet32;

static void test_wsadata(void)
{
    unsigned char wsa[400 + 16];
    memset(wsa, 0xA5, sizeof(wsa));
    W2A_EXPECT(WSAStartup(0x0202, wsa) == 0);
    W2A_EXPECT(wsa[0] == 2 && wsa[1] == 2 && wsa[2] == 2 && wsa[3] == 2);
    for (unsigned i = 400; i < sizeof(wsa); ++i)
        W2A_EXPECT(wsa[i] == 0xA5);
}

static void test_inet(void)
{
    DWORD v = inet_addr("1.2.3.4");
    const unsigned char* b = (const unsigned char*)&v;
    W2A_EXPECT(b[0] == 1 && b[1] == 2 && b[2] == 3 && b[3] == 4);
    W2A_EXPECT(strcmp(inet_ntoa(inet_addr("10.0.2.2")), "10.0.2.2") == 0);
    W2A_EXPECT(inet_addr("255.255.255.255") == 0xFFFFFFFFu);
    W2A_EXPECT(inet_addr("1.2.3.400") == 0xFFFFFFFFu);
}

static void test_fd_isset(void)
{
    FdSet32 set = {3, {3, 7, 9}};
    W2A_EXPECT(__WSAFDIsSet(3, (void*)&set) == 1);
    W2A_EXPECT(__WSAFDIsSet(7, (void*)&set) == 1);
    W2A_EXPECT(__WSAFDIsSet(9, (void*)&set) == 1);
    W2A_EXPECT(__WSAFDIsSet(5, (void*)&set) == 0);
}

static void test_select(void)
{
    const int tv_zero[2] = {0, 0};
    const int tv_30ms[2] = {0, 30000};
    memset(g_poll_ready, 0, sizeof(g_poll_ready));
    g_poll_ready[7] = 0x01; /* FD_READ */
    g_poll_ready[9] = 0x02; /* FD_WRITE */

    FdSet32 rd = {2, {3, 7}};
    FdSet32 wr = {1, {9}};
    FdSet32 ex = {1, {3}};
    W2A_EXPECT(select(0, &rd, &wr, &ex, tv_zero) == 2);
    W2A_EXPECT(rd.count == 1 && rd.fds[0] == 7);
    W2A_EXPECT(wr.count == 1 && wr.fds[0] == 9);
    W2A_EXPECT(ex.count == 0);

    FdSet32 idle = {1, {3}};
    g_slept_ms = 0;
    W2A_EXPECT(select(0, &idle, (void*)0, (void*)0, tv_30ms) == 0);
    W2A_EXPECT(idle.count == 0);
    W2A_EXPECT(g_slept_ms == 30);

    FdSet32 none = {0, {0}};
    g_wsa_last_error = 0;
    W2A_EXPECT(select(0, &none, (void*)0, (void*)0, tv_zero) == -1);
    W2A_EXPECT(g_wsa_last_error == 10022); /* WSAEINVAL */
}

/* A server with idle sockets blocks in select for weeks: past 2^31 ms, which
 * is 24.8 days, the loop must still only wait. */
static void test_select_blocks_past_int_ms(void)
{
    FdSet32 idle = {1, {3}};
    g_slept_ms = 0;
    g_ready_after_ms = 0x80000000ull + 100;
    W2A_EXPECT(select(0, &idle, (void*)0, (void*)0, (void*)0) == 1);
    W2A_EXPECT(idle.count == 1 && g_slept_ms >= g_ready_after_ms);
    g_ready_after_ms = 0;
}

static void test_datagram_failures(void)
{
    g_next_rv = -11; /* -EAGAIN from the kernel */
    W2A_EXPECT(sendto(3, "x", 1, 0, (const void*)0, 0) == -1);
    W2A_EXPECT(recvfrom(3, (void*)0, 0, 0, (void*)0, (INT*)0) == -1);
    g_next_rv = 4;
    W2A_EXPECT(sendto(3, "abcd", 4, 0, (const void*)0, 0) == 4);
    W2A_EXPECT(recvfrom(3, (void*)0, 4, 0, (void*)0, (INT*)0) == 4);
}

static void test_timeout_options(void)
{
    DWORD ms = 200;
    g_next_rv = 0;
    W2A_EXPECT(setsockopt(3, 0xFFFF, 0x1006, &ms, sizeof(ms)) == 0);
    W2A_EXPECT(g_setopt_name == 0x1006 && g_setopt_value == 200);

    /* The option is a DWORD: INFINITE and other large values are accepted,
     * and a large read-back is not mistaken for -errno. */
    ms = 0xFFFFFFFFu;
    W2A_EXPECT(setsockopt(3, 0xFFFF, 0x1006, &ms, sizeof(ms)) == 0);
    W2A_EXPECT(g_timeout_ticks == 0);
    ms = 0x80000001u;
    W2A_EXPECT(setsockopt(3, 0xFFFF, 0x1005, &ms, sizeof(ms)) == 0);
    INT out = 0;
    INT len = sizeof(out);
    W2A_EXPECT(getsockopt(3, 0xFFFF, 0x1005, &out, &len) == 0 && (DWORD)out == 0x80000002u);
}

static void test_iphlpapi(void)
{
    ULONG size = 15000;
    W2A_EXPECT(GetAdaptersAddresses(0, 0, (void*)0, (void*)0, &size) == 232u); /* ERROR_NO_DATA */
    W2A_EXPECT(size == 0);
}

static void test_name_lookup_failures(void)
{
    static const int kCases[][2] = {{-11, 11002}, {-110, 11002}, {-2, 11001}, {-22, 11001}};
    for (unsigned i = 0; i < sizeof(kCases) / sizeof(kCases[0]); ++i)
    {
        g_next_rv = kCases[i][0];
        g_wsa_last_error = 0;
        W2A_EXPECT(gethostbyname("busy.example") == (void*)0);
        W2A_EXPECT(g_wsa_last_error == kCases[i][1]);
    }
}

int main(void)
{
    test_name_lookup_failures();
    test_wsadata();
    test_inet();
    test_fd_isset();
    test_select();
    test_select_blocks_past_int_ms();
    test_datagram_failures();
    test_timeout_options();
    test_iphlpapi();
    return w2a_finish("dp_ws2_32_32_layout");
}
