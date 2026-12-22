/* w2a3: ws2_32 folded ETIMEDOUT, ECONNREFUSED, EHOSTUNREACH, ECONNRESET and
 * most other kernel socket errnos into WSAEINVAL, so callers could not tell
 * a refused or timed-out connect from API misuse. The table-driven
 * wsa_translate_errno now maps each errno the kernel socket layer returns
 * to its Winsock code. This test checks every table row against an
 * independent expectation list (values from the Windows SDK winerror.h
 * and Linux asm-generic/errno*.h) and the unknown-code default.
 * w2a5: the table was audited against the SYS_SOCKET_OP sources; -1 (only a
 * cancelled kSockOpWaitEvents wait) and -2 (AF_UNIX only) have no row, and
 * WSAWaitForMultipleEvents maps a cancelled wait to WSAEINTR and bad
 * handles / counts to WSA_INVALID_HANDLE / WSA_INVALID_PARAMETER.
 * Includes the shipping ws2_32.c with a scripted ws2_op. */
#include "w2a_c_check.h"

/* Scripted SYS_SOCKET_OP trampoline (DUETOS_WS2_32_HOST_TEST seam). */
#define DUETOS_WS2_32_HOST_TEST 1
static long long g_ws2_next_rv;
static long long g_ws2_last_op;
static long long ws2_op(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
    (void)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    (void)a5;
    g_ws2_last_op = op;
    return g_ws2_next_rv;
}

#define __declspec(x)
#include "../../userland/libs/ws2_32/ws2_32.c"
#undef __declspec

typedef struct
{
    int linux_errno;
    int wsa;
} Expect;

/* Reachable rows (kernel source named in ws2_32.c) then defensive rows. */
static const Expect kExpect[] = {
    {4, 10004},   {9, 10038},   {11, 10035},  {13, 10013},  {14, 10014},  {22, 10022},  {23, 10024},  {32, 10058},
    {39, 10039},  {88, 10038},  {97, 10047},  {98, 10048},  {99, 10049},  {100, 10050}, {101, 10051}, {107, 10057},
    {110, 10060}, {24, 10024},  {34, 10014},  {89, 10039},  {90, 10040},  {91, 10041},  {92, 10042},  {93, 10043},
    {94, 10044},  {95, 10045},  {96, 10046},  {102, 10052}, {103, 10053}, {104, 10054}, {105, 10055}, {106, 10056},
    {108, 10058}, {111, 10061}, {112, 10064}, {113, 10065}, {114, 10037}, {115, 10036},
};
static void test_every_row(void)
{
    const unsigned n_expect = sizeof(kExpect) / sizeof(kExpect[0]);
    const unsigned n_table = sizeof(kWsaErrnoMap) / sizeof(kWsaErrnoMap[0]);
    W2A_EXPECT(n_table == n_expect);
    for (unsigned i = 0; i < n_expect; ++i)
    {
        const int got = wsa_translate_errno(-(long long)kExpect[i].linux_errno);
        if (got != kExpect[i].wsa)
            printf("  errno %d -> %d, want %d\n", kExpect[i].linux_errno, got, kExpect[i].wsa);
        W2A_EXPECT(got == kExpect[i].wsa);
    }
    /* Every table row is covered by the expectation list. */
    for (unsigned t = 0; t < n_table; ++t)
    {
        int found = 0;
        for (unsigned i = 0; i < n_expect; ++i)
            found |= kExpect[i].linux_errno == (int)kWsaErrnoMap[t].linux_errno;
        W2A_EXPECT(found);
    }
}

static void test_unknown_codes(void)
{
    /* -1 (unspecific), -2 (ENOENT: AF_UNIX only, refused by SYS_SOCKET_OP),
     * -12 / -38 (no SYS_SOCKET_OP source) and junk report WSAEINVAL. */
    W2A_EXPECT(wsa_translate_errno(-1) == WSAEINVAL);
    W2A_EXPECT(wsa_translate_errno(-2) == WSAEINVAL);
    W2A_EXPECT(wsa_translate_errno(-12) == WSAEINVAL);
    W2A_EXPECT(wsa_translate_errno(-38) == WSAEINVAL);
    W2A_EXPECT(wsa_translate_errno(-200) == WSAEINVAL);
    W2A_EXPECT(wsa_translate_errno(-(1LL << 40)) == WSAEINVAL);
}

/* WSAWaitForMultipleEvents maps kSockOpWaitEvents failures by meaning:
 * a cancelled wait (-1) is WSAEINTR, a bad event handle (-9) is
 * WSA_INVALID_HANDLE, a bad count (-22) is WSA_INVALID_PARAMETER. */
static void test_wait_failures(void)
{
    WSAEVENT_t ev[2] = {(WSAEVENT_t)0x10, (WSAEVENT_t)0x20};
    static const struct
    {
        long long rv;
        int wsa;
    } kCases[] = {{-1, 10004}, {-9, 6}, {-22, 87}, {-14, 10014}, {-13, 10013}};
    for (unsigned i = 0; i < sizeof(kCases) / sizeof(kCases[0]); ++i)
    {
        g_ws2_next_rv = kCases[i].rv;
        g_ws2_last_op = 0;
        g_wsa_last_error = 0;
        W2A_EXPECT(WSAWaitForMultipleEvents(2, ev, 0, 100, 0) == 0xFFFFFFFFu);
        W2A_EXPECT(g_ws2_last_op == 16);
        if (g_wsa_last_error != kCases[i].wsa)
            printf("  wait rv %lld -> %d, want %d\n", kCases[i].rv, g_wsa_last_error, kCases[i].wsa);
        W2A_EXPECT(g_wsa_last_error == kCases[i].wsa);
    }
    g_ws2_next_rv = 1;
    W2A_EXPECT(WSAWaitForMultipleEvents(2, ev, 0, 100, 0) == 1u);
}

/* A busy or silent resolver says nothing about the name: "try again", not "host not found". */
static void test_name_lookup_failures(void)
{
    static const struct
    {
        long long rv;
        int wsa;
    } kCases[] = {{-11, 11002}, {-110, 11002}, {-2, 11001}, {-22, 11001}};
    for (unsigned i = 0; i < sizeof(kCases) / sizeof(kCases[0]); ++i)
    {
        g_ws2_next_rv = kCases[i].rv;
        g_wsa_last_error = 0;
        W2A_EXPECT(gethostbyname("busy.example") == (void*)0);
        W2A_EXPECT(g_wsa_last_error == kCases[i].wsa);
        void* list = (void*)0;
        g_wsa_last_error = 0;
        W2A_EXPECT(getaddrinfo("busy.example", (const char*)0, (const void*)0, (void*)&list) == kCases[i].wsa);
        W2A_EXPECT(g_wsa_last_error == kCases[i].wsa);
    }
}

int main(void)
{
    test_name_lookup_failures();
    test_every_row();
    test_unknown_codes();
    test_wait_failures();
    return w2a_finish("w2a_ws2_32_errno");
}
