/* E-S10: ntdll RtlGenRandom must draw every byte from the kernel CSPRNG
 * (SYS_RANDOM_BYTES), chunked to the kernel's 1 MiB cap, and fail on any
 * short count -- never a tick-seeded LCG. Includes the shipping
 * ntdll_seh.c with its SYS_RANDOM_BYTES wrapper replaced by a recording
 * mock (DUETOS_NTDLL_SEH_HOST_TEST). */
#include "w2a_c_check.h"

#include <stdlib.h>

#define DUETOS_NTDLL_SEH_HOST_TEST 1
static long long ntdll_random_bytes(void* buf, unsigned long long len)
{
    return w2a_mock_random_bytes(buf, len);
}
#define __declspec(x)
#include "../../userland/libs/ntdll/ntdll_seh.c"
#undef __declspec

/* RtlCaptureContext lives in seh_trampolines.S in the real DLL; the RNG
 * paths never reach it, but the included TU references it. */
void RtlCaptureContext(void* ctx)
{
    (void)ctx;
}

static void test_bytes_come_from_kernel(void)
{
    unsigned char got[48];
    unsigned char want[48];
    memset(got, 0, sizeof(got));
    w2a_rng_reset();
    const unsigned int start = g_w2a_rng_stream;
    W2A_EXPECT(RtlGenRandom(got, sizeof(got)) == 1);
    W2A_EXPECT(g_w2a_rng_calls == 1);
    W2A_EXPECT(g_w2a_rng_last_len == sizeof(got));
    w2a_rng_expected(want, sizeof(want), start);
    W2A_EXPECT(memcmp(got, want, sizeof(got)) == 0);

    unsigned char got2[48];
    W2A_EXPECT(RtlGenRandom(got2, sizeof(got2)) == 1);
    W2A_EXPECT(memcmp(got, got2, sizeof(got)) != 0);
}

static void test_short_count_fails(void)
{
    unsigned char buf[32];
    w2a_rng_reset();
    g_w2a_rng_short_by = 3;
    W2A_EXPECT(RtlGenRandom(buf, sizeof(buf)) == 0);
    w2a_rng_reset();
    g_w2a_rng_fail = 1;
    W2A_EXPECT(RtlGenRandom(buf, sizeof(buf)) == 0);
    w2a_rng_reset();
}

static void test_large_request_is_chunked(void)
{
    const unsigned int len = 2u * (unsigned int)W2A_KERNEL_RANDOM_MAX + 7u;
    unsigned char* buf = (unsigned char*)malloc(len);
    W2A_EXPECT(buf != 0);
    if (!buf)
        return;
    w2a_rng_reset();
    W2A_EXPECT(RtlGenRandom(buf, len) == 1);
    W2A_EXPECT(g_w2a_rng_calls == 3);
    W2A_EXPECT(g_w2a_rng_bytes == len);
    free(buf);
}

static void test_argument_edges(void)
{
    w2a_rng_reset();
    W2A_EXPECT(RtlGenRandom((void*)0, 0) == 1);
    W2A_EXPECT(RtlGenRandom((void*)0, 16) == 0);
    W2A_EXPECT(g_w2a_rng_calls == 0);
}

int main(void)
{
    test_bytes_come_from_kernel();
    test_short_count_fails();
    test_large_request_is_chunked();
    test_argument_edges();
    return w2a_finish("w2a_ntdll_rng");
}
