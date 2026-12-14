/* E-S10: advapi32 SystemFunction036 (RtlGenRandom) and CryptGenRandom must
 * draw every byte from the kernel CSPRNG (SYS_RANDOM_BYTES), chunked to the
 * kernel's 1 MiB cap, and fail on any short count -- never a tick-seeded
 * LCG. Includes the shipping advapi32.c with its two syscall wrappers
 * replaced by recording mocks (DUETOS_ADVAPI32_HOST_TEST). */
#include "w2a_c_check.h"

#include <stdlib.h>

typedef unsigned int W2A_DWORD;

#define DUETOS_ADVAPI32_HOST_TEST 1
static void adv_set_last_error(W2A_DWORD err)
{
    g_w2a_last_error = err;
}
static long long adv_random_bytes(void* buf, unsigned long long len)
{
    return w2a_mock_random_bytes(buf, len);
}
#define __declspec(x)
#include "../../userland/libs/advapi32/advapi32.c"
#undef __declspec

static void test_bytes_come_from_kernel(void)
{
    unsigned char got[64];
    unsigned char want[64];
    memset(got, 0, sizeof(got));
    w2a_rng_reset();
    const unsigned int start = g_w2a_rng_stream;
    W2A_EXPECT(SystemFunction036(got, sizeof(got)) == 1);
    W2A_EXPECT(g_w2a_rng_calls == 1);
    W2A_EXPECT(g_w2a_rng_last_len == sizeof(got));
    w2a_rng_expected(want, sizeof(want), start);
    W2A_EXPECT(memcmp(got, want, sizeof(got)) == 0);

    /* A second draw is the next slice of the kernel stream, not a replay. */
    unsigned char got2[64];
    W2A_EXPECT(SystemFunction036(got2, sizeof(got2)) == 1);
    W2A_EXPECT(memcmp(got, got2, sizeof(got)) != 0);
    W2A_EXPECT(g_w2a_rng_calls == 2);
}

static void test_short_count_fails(void)
{
    unsigned char buf[32];
    w2a_rng_reset();
    g_w2a_rng_short_by = 1;
    W2A_EXPECT(SystemFunction036(buf, sizeof(buf)) == 0);
    w2a_rng_reset();
    g_w2a_rng_fail = 1;
    W2A_EXPECT(SystemFunction036(buf, sizeof(buf)) == 0);

    g_w2a_last_error = 0;
    W2A_EXPECT(CryptGenRandom(0, sizeof(buf), buf) == 0);
    W2A_EXPECT(g_w2a_last_error == 0x80090020u); /* NTE_FAIL */
    w2a_rng_reset();
}

static void test_large_request_is_chunked(void)
{
    const unsigned int len = (unsigned int)W2A_KERNEL_RANDOM_MAX + 5u;
    unsigned char* buf = (unsigned char*)malloc(len);
    W2A_EXPECT(buf != 0);
    if (!buf)
        return;
    w2a_rng_reset();
    W2A_EXPECT(SystemFunction036(buf, len) == 1);
    W2A_EXPECT(g_w2a_rng_calls == 2);
    W2A_EXPECT(g_w2a_rng_bytes == len);
    free(buf);
}

static void test_argument_edges(void)
{
    w2a_rng_reset();
    W2A_EXPECT(SystemFunction036((void*)0, 0) == 1);
    W2A_EXPECT(SystemFunction036((void*)0, 16) == 0);
    W2A_EXPECT(g_w2a_rng_calls == 0);
    unsigned char b[8];
    W2A_EXPECT(CryptGenRandom(0, sizeof(b), b) == 1);
    W2A_EXPECT(g_w2a_rng_calls == 1);
}

int main(void)
{
    test_bytes_come_from_kernel();
    test_short_count_fails();
    test_large_request_is_chunked();
    test_argument_edges();
    return w2a_finish("w2a_advapi32_rng");
}
