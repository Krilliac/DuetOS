/* Review cycle 1 (missed RNG path): PE32 rpcrt4_32 UuidCreate takes its 16
 * bytes only from SYS_RANDOM_BYTES; a short read returns
 * RPC_S_UUID_NO_ADDRESS instead of a perf-counter-seeded LCG UUID.
 * Includes the shipping rpcrt4_32.c with DUETOS_RPCRT4_32_HOST_TEST. */
#include "w2a_c_check.h"

#define DUETOS_RPCRT4_32_HOST_TEST 1
#define __declspec(x)
#define __stdcall
static int rpc32_random16(unsigned char b[16]);
#include "../../userland/libs/rpcrt4_32/rpcrt4_32.c"
#undef __declspec
static int rpc32_random16(unsigned char b[16])
{
    return w2a_mock_random_bytes(b, 16) == 16;
}

static void test_uuid(void)
{
    w2a_rng_reset();
    const unsigned int start = g_w2a_rng_stream;
    RpcUuid u;
    memset(&u, 0, sizeof(u));
    W2A_EXPECT(UuidCreate(&u) == RPC32_S_OK);
    W2A_EXPECT(g_w2a_rng_calls == 1);
    unsigned char raw[16];
    w2a_rng_expected(raw, 16, start);
    W2A_EXPECT(u.Data1 ==
               ((unsigned)raw[0] | ((unsigned)raw[1] << 8) | ((unsigned)raw[2] << 16) | ((unsigned)raw[3] << 24)));
    W2A_EXPECT(((u.Data3 >> 12) & 0xF) == 4);
    W2A_EXPECT((u.Data3 & 0x0FFF) == ((raw[6] | (raw[7] << 8)) & 0x0FFF));
    W2A_EXPECT((u.Data4[0] & 0xC0) == 0x80);
    for (int i = 1; i < 8; ++i)
        W2A_EXPECT(u.Data4[i] == raw[8 + i]);

    w2a_rng_reset();
    g_w2a_rng_short_by = 4;
    W2A_EXPECT(UuidCreate(&u) == RPC32_S_UUID_NO_ADDRESS);
    w2a_rng_reset();
}

int main(void)
{
    test_uuid();
    return w2a_finish("w2a_uuid_rpcrt4_32");
}
