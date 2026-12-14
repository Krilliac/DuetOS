/* Review cycle 1 (missed RNG path): rpcrt4 UuidCreate / UuidCreateSequential
 * take their randomness only from SYS_RANDOM_BYTES. The old helper tested
 * `== 0` against a syscall that returns the byte count, so every success
 * fell through to a perf-counter-seeded SplitMix64 and a failure left the
 * buffer uninitialised. Now: kernel bytes verbatim (plus v4/variant bits),
 * RPC_S_UUID_NO_ADDRESS on a short count, no fallback generator.
 * Includes the shipping rpcrt4.c with DUETOS_RPCRT4_HOST_TEST mocks. */
#include "w2a_c_check.h"

#include <stdlib.h>

#define DUETOS_RPCRT4_HOST_TEST 1
static unsigned long long g_perf = 1000ULL;
static void* rpc_alloc(unsigned long long bytes)
{
    return malloc(bytes ? (size_t)bytes : 1u);
}
static void rpc_free(void* p)
{
    free(p);
}
static long long rpc_random_bytes(void* dst, unsigned long long len)
{
    return w2a_mock_random_bytes(dst, len);
}
static unsigned long long rpc_perf_counter(void)
{
    g_perf += 17ULL;
    return g_perf;
}
static void rpc_exit_exception(long exception)
{
    (void)exception;
    abort();
}
#define __declspec(x)
#include "../../userland/libs/rpcrt4/rpcrt4.c"
#undef __declspec

static void test_uuid_from_kernel_bytes(void)
{
    w2a_rng_reset();
    const unsigned int start = g_w2a_rng_stream;
    DUET_UUID u;
    memset(&u, 0, sizeof(u));
    W2A_EXPECT(UuidCreate(&u) == RPC_S_OK);
    W2A_EXPECT(g_w2a_rng_calls == 1);
    W2A_EXPECT(g_w2a_rng_last_len == 16);
    unsigned char raw[16];
    w2a_rng_expected(raw, 16, start);
    W2A_EXPECT(u.Data1 ==
               ((unsigned)raw[0] | ((unsigned)raw[1] << 8) | ((unsigned)raw[2] << 16) | ((unsigned)raw[3] << 24)));
    W2A_EXPECT(u.Data2 == (unsigned short)(raw[4] | (raw[5] << 8)));
    W2A_EXPECT(u.Data3 == (unsigned short)(((raw[6] | (raw[7] << 8)) & 0x0FFF) | 0x4000));
    W2A_EXPECT(u.Data4[0] == (unsigned char)((raw[8] & 0x3F) | 0x80));
    for (int i = 1; i < 8; ++i)
        W2A_EXPECT(u.Data4[i] == raw[8 + i]);
}

static void test_rng_failure_fails_closed(void)
{
    DUET_UUID u;
    memset(&u, 0xEE, sizeof(u));
    w2a_rng_reset();
    g_w2a_rng_short_by = 1;
    W2A_EXPECT(UuidCreate(&u) == RPC_S_UUID_NO_ADDRESS);
    w2a_rng_reset();
    g_w2a_rng_fail = 1;
    W2A_EXPECT(UuidCreate(&u) == RPC_S_UUID_NO_ADDRESS);
    /* Sequential UUIDs need a random clock/node seed first. */
    W2A_EXPECT(UuidCreateSequential(&u) == RPC_S_UUID_NO_ADDRESS);
    w2a_rng_reset();
    W2A_EXPECT(UuidCreateSequential(&u) == RPC_S_OK);
    W2A_EXPECT(((u.Data3 >> 12) & 0xF) == 1);
}

int main(void)
{
    test_uuid_from_kernel_bytes();
    test_rng_failure_fails_closed();
    return w2a_finish("w2a_uuid_rpcrt4");
}
