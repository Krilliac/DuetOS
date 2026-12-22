/* bcryptprimitives!ProcessPrng: Rust and Go programs take hash seeds and keys
 * from it, so every byte must come from the kernel CSPRNG, which checks the CPU
 * generator. Includes the shipping DLL source with its syscall replaced. */
#include "w2a_c_check.h"

#include <stdlib.h>

#define DUETOS_BCRYPTPRIMITIVES_HOST_TEST 1
static long long bcp_random_bytes(unsigned char* buf, unsigned long long len)
{
    return w2a_mock_random_bytes(buf, len);
}
/* A CPU generator that is stuck at all-ones and still reports success. */
__attribute__((unused)) static int bcp_has_rdrand(void)
{
    return 1;
}
__attribute__((unused)) static int bcp_rdrand_u64(unsigned long long* out)
{
    *out = ~0ULL;
    return 1;
}
#define __declspec(x)
#include "../../userland/libs/bcryptprimitives/bcryptprimitives.c"
#undef __declspec

int main(void)
{
    unsigned char buf[33];
    memset(buf, 0, sizeof(buf));
    w2a_rng_reset();
    W2A_EXPECT(ProcessPrng(buf, 32) == 1);
    W2A_EXPECT(g_w2a_rng_bytes == 32);
    W2A_EXPECT(buf[32] == 0);
    int stuck = 1;
    for (int i = 0; i < 32; ++i)
        stuck &= buf[i] == 0xFF;
    W2A_EXPECT(!stuck);

    W2A_EXPECT(ProcessPrng((unsigned char*)0, 0) == 1);
    W2A_EXPECT(ProcessPrng((unsigned char*)0, 1) == 0);

    /* Above the kernel's per-call cap, and a short count is a failure. */
    const unsigned long long len = W2A_KERNEL_RANDOM_MAX + 3u;
    unsigned char* big = (unsigned char*)malloc(len);
    W2A_EXPECT(big != 0);
    if (big)
    {
        w2a_rng_reset();
        W2A_EXPECT(ProcessPrng(big, len) == 1);
        W2A_EXPECT(g_w2a_rng_calls == 2 && g_w2a_rng_bytes == len);
        w2a_rng_reset();
        g_w2a_rng_short_by = 1;
        W2A_EXPECT(ProcessPrng(big, 64) == 0);
        free(big);
    }
    return w2a_finish("bcryptprimitives_prng");
}
