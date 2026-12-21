/* DP-02 (64-bit half): numeric IPv4 addresses must come back in network byte
 * order (inet_addr / getaddrinfo handed out 2.2.0.10 for "10.0.2.2"), only
 * the two localhost names may short-circuit DNS, and inet_pton reports the
 * documented failures. Includes the shipping ws2_32.c with SYS_SOCKET_OP and
 * the heap calls replaced by mocks. */
#include "w2a_c_check.h"

#include "../../kernel/net/socket_timeout.h"

#define DUETOS_WS2_32_HOST_TEST 1
#define DUETOS_WS2_32_HOST_HEAP 1

static unsigned int g_resolve_calls;
static long long g_setopt_name;
static long long g_setopt_value;
static unsigned long long g_timeout_ticks;
static long long ws2_op(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
    (void)a1;
    (void)a5;
    if (op == 19) /* kSockOpSetOpt: level, name, value */
    {
        g_setopt_name = a3;
        g_setopt_value = a4;
        const long long ticks = DuetSockTimeoutTicks((unsigned int)a4, 100);
        if (ticks < 0)
            return ticks;
        g_timeout_ticks = (unsigned long long)ticks;
        return 0;
    }
    if (op == 20) /* kSockOpGetOpt */
        return DuetSockTimeoutMs(g_timeout_ticks, 100);
    if (op == 12) /* kSockOpResolveA: answer 93.184.216.34 */
    {
        static const unsigned char ip[4] = {93, 184, 216, 34};
        ++g_resolve_calls;
        memcpy((void*)(unsigned long long)a2, ip, sizeof(ip));
        return 0;
    }
    return -1;
}

static _Alignas(16) unsigned char g_heap[512];
static void* ws2_alloc(unsigned long bytes)
{
    return bytes <= sizeof(g_heap) ? g_heap : (void*)0;
}
static void ws2_free(void* p)
{
    (void)p;
}

#define __declspec(x)
#include "../../userland/libs/ws2_32/ws2_32.c"
#undef __declspec

static int bytes_are(const void* p, unsigned a, unsigned b, unsigned c, unsigned d)
{
    const unsigned char* u = (const unsigned char*)p;
    return u[0] == a && u[1] == b && u[2] == c && u[3] == d;
}

static void test_inet_addr(void)
{
    DWORD v = inet_addr("1.2.3.4");
    W2A_EXPECT(bytes_are(&v, 1, 2, 3, 4));
    v = inet_addr("10.0.2.2");
    W2A_EXPECT(bytes_are(&v, 10, 0, 2, 2));
    W2A_EXPECT(strcmp(inet_ntoa(inet_addr("10.0.2.2")), "10.0.2.2") == 0);
    W2A_EXPECT(inet_addr("255.255.255.255") == 0xFFFFFFFFu);
    W2A_EXPECT(inet_addr("256.0.0.1") == 0xFFFFFFFFu);
    W2A_EXPECT(inet_addr("1.2.3") == 0xFFFFFFFFu);
    W2A_EXPECT(inet_addr("") == 0xFFFFFFFFu);
    W2A_EXPECT(inet_addr((const char*)0) == 0xFFFFFFFFu);
}

static void test_inet_pton_ntop(void)
{
    unsigned char out[4] = {0, 0, 0, 0};
    char text[16];
    W2A_EXPECT(inet_pton(2, "1.2.3.4", out) == 1);
    W2A_EXPECT(bytes_are(out, 1, 2, 3, 4));
    W2A_EXPECT(inet_ntop(2, out, text, sizeof(text)) == text && strcmp(text, "1.2.3.4") == 0);
    W2A_EXPECT(inet_pton(2, "255.255.255.255", out) == 1);
    W2A_EXPECT(bytes_are(out, 255, 255, 255, 255));
    W2A_EXPECT(inet_pton(2, "example.com", out) == 0);

    g_wsa_last_error = 0;
    W2A_EXPECT(inet_pton(1234, "1.2.3.4", out) == -1);
    W2A_EXPECT(g_wsa_last_error == 10047); /* WSAEAFNOSUPPORT */
    g_wsa_last_error = 0;
    W2A_EXPECT(inet_pton(2, (const char*)0, out) == -1);
    W2A_EXPECT(g_wsa_last_error == 10014); /* WSAEFAULT */
}

static void resolve(const char* node, unsigned a, unsigned b, unsigned c, unsigned d, unsigned dns_calls)
{
    void* res = (void*)0;
    g_resolve_calls = 0;
    W2A_EXPECT(getaddrinfo(node, "80", (const void*)0, &res) == 0);
    if (res == (void*)0)
    {
        W2A_EXPECT(res != (void*)0);
        return;
    }
    const WS2_ADDRINFO* ai = (const WS2_ADDRINFO*)res;
    const unsigned char* sa = (const unsigned char*)ai->ai_addr;
    if (!bytes_are(sa + 4, a, b, c, d) || g_resolve_calls != dns_calls)
        printf("  %s -> %u.%u.%u.%u, %u DNS call(s)\n", node, sa[4], sa[5], sa[6], sa[7], g_resolve_calls);
    W2A_EXPECT(bytes_are(sa + 4, a, b, c, d));
    W2A_EXPECT(sa[2] == 0 && sa[3] == 80); /* sin_port */
    W2A_EXPECT(g_resolve_calls == dns_calls);
    freeaddrinfo(res);
}

static void test_getaddrinfo(void)
{
    resolve("10.0.2.2", 10, 0, 2, 2, 0);
    resolve("255.255.255.255", 255, 255, 255, 255, 0);
    resolve("localhost", 127, 0, 0, 1, 0);
    resolve("LocalHost", 127, 0, 0, 1, 0);
    resolve("localhost.localdomain", 127, 0, 0, 1, 0);
    resolve("localhost.example.com", 93, 184, 216, 34, 1);
    resolve("localhostile", 93, 184, 216, 34, 1);
}

static void test_wsadata_and_fdset(void)
{
    unsigned char wsa[408 + 16];
    memset(wsa, 0xA5, sizeof(wsa));
    W2A_EXPECT(WSAStartup(0x0202, wsa) == 0);
    W2A_EXPECT(wsa[0] == 2 && wsa[1] == 2);
    for (unsigned i = 408; i < sizeof(wsa); ++i)
        W2A_EXPECT(wsa[i] == 0xA5);

    struct
    {
        unsigned int count;
        unsigned long long fds[64]; /* SOCKET is 8 bytes: array at +8 */
    } set = {2, {3, 7}};
    W2A_EXPECT(__WSAFDIsSet(7, &set) == 1);
    W2A_EXPECT(__WSAFDIsSet(5, &set) == 0);
}

/* SO_RCVTIMEO / SO_SNDTIMEO reach the kernel socket (they used to be
 * accepted and dropped, so a silent peer hung recv for good). */
static void test_timeout_options(void)
{
    DWORD ms = 200;
    W2A_EXPECT(setsockopt(3, 0xFFFF, 0x1006, &ms, sizeof(ms)) == 0);
    W2A_EXPECT(g_setopt_name == 0x1006 && g_setopt_value == 200);
    ms = 300;
    W2A_EXPECT(setsockopt(3, 0xFFFF, 0x1005, &ms, sizeof(ms)) == 0);
    W2A_EXPECT(g_setopt_name == 0x1005 && g_setopt_value == 300);
    INT out = 0;
    INT len = sizeof(out);
    W2A_EXPECT(getsockopt(3, 0xFFFF, 0x1006, &out, &len) == 0 && out == 300);

    /* The option is a DWORD: INFINITE and other large values are accepted. */
    ms = 0xFFFFFFFFu;
    g_wsa_last_error = 0;
    W2A_EXPECT(setsockopt(3, 0xFFFF, 0x1006, &ms, sizeof(ms)) == 0);
    W2A_EXPECT(g_wsa_last_error == 0 && g_timeout_ticks == 0);
    ms = 0x80000001u;
    W2A_EXPECT(setsockopt(3, 0xFFFF, 0x1005, &ms, sizeof(ms)) == 0);
    W2A_EXPECT(getsockopt(3, 0xFFFF, 0x1005, &out, &len) == 0 && (DWORD)out == 0x8000000Au);
}

int main(void)
{
    test_timeout_options();
    test_inet_addr();
    test_inet_pton_ntop();
    test_getaddrinfo();
    test_wsadata_and_fdset();
    return w2a_finish("dp_ws2_32_addr");
}
