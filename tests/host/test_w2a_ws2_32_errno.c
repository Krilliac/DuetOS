/* w2a3: ws2_32 folded ETIMEDOUT, ECONNREFUSED, EHOSTUNREACH, ECONNRESET and
 * most other kernel socket errnos into WSAEINVAL, so callers could not tell
 * a refused or timed-out connect from API misuse. The table-driven
 * wsa_translate_errno now maps each errno the kernel socket layer returns
 * to its Winsock code. This test checks every table row against an
 * independent expectation list (values from the Windows SDK winerror.h
 * and Linux asm-generic/errno*.h) and the unknown-code default.
 * Includes the shipping ws2_32.c. */
#include "w2a_c_check.h"

#define __declspec(x)
#include "../../userland/libs/ws2_32/ws2_32.c"
#undef __declspec

typedef struct
{
    int linux_errno;
    int wsa;
} Expect;

static const Expect kExpect[] = {
    {1, 10013},   {2, 10049},   {4, 10004},   {9, 10038},   {11, 10035},  {12, 10055},  {13, 10013},
    {14, 10014},  {22, 10022},  {23, 10024},  {24, 10024},  {32, 10058},  {34, 10014},  {38, 10045},
    {39, 10039},  {88, 10038},  {89, 10039},  {90, 10040},  {91, 10041},  {92, 10042},  {93, 10043},
    {94, 10044},  {95, 10045},  {96, 10046},  {97, 10047},  {98, 10048},  {99, 10049},  {100, 10050},
    {101, 10051}, {102, 10052}, {103, 10053}, {104, 10054}, {105, 10055}, {106, 10056}, {107, 10057},
    {108, 10058}, {110, 10060}, {111, 10061}, {112, 10064}, {113, 10065}, {114, 10037}, {115, 10036},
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
    /* -1 is SyscallGate's cap refusal; -2 is ENOENT for an unbound AF_UNIX path. */
    W2A_EXPECT(wsa_translate_errno(-1) == WSAEACCES);
    W2A_EXPECT(wsa_translate_errno(-2) == WSAEADDRNOTAVAIL);
    W2A_EXPECT(wsa_translate_errno(-3) == WSAEINVAL);
    W2A_EXPECT(wsa_translate_errno(-200) == WSAEINVAL);
    W2A_EXPECT(wsa_translate_errno(-(1LL << 40)) == WSAEINVAL);
}

int main(void)
{
    test_every_row();
    test_unknown_codes();
    return w2a_finish("w2a_ws2_32_errno");
}
