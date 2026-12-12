/* Review cycle 1 (missed RNG path): ole32 CoCreateGuid was a tick-seeded
 * LCG. It now takes 16 bytes from SYS_RANDOM_BYTES (v4 + variant bits set)
 * and fails with HRESULT_FROM_WIN32(RPC_S_UUID_NO_ADDRESS) on a short read.
 * Includes the shipping ole32.c with DUETOS_OLE32_RANDOM_HOST_TEST. */
#include "w2a_c_check.h"

#define DUETOS_OLE32_RANDOM_HOST_TEST 1
#define __stdcall
static long long ole_sys_random_bytes(void* buf, unsigned long long len)
{
    return w2a_mock_random_bytes(buf, len);
}
#define __declspec(x)
#include "../../userland/libs/ole32/ole32.c"
#undef __declspec

static void test_guid(void)
{
    w2a_rng_reset();
    const unsigned int start = g_w2a_rng_stream;
    struct Guid g;
    memset(&g, 0, sizeof(g));
    W2A_EXPECT(CoCreateGuid(&g) == S_OK);
    W2A_EXPECT(g_w2a_rng_calls == 1);
    unsigned char raw[16];
    w2a_rng_expected(raw, 16, start);
    W2A_EXPECT(g.data1 ==
               ((unsigned)raw[0] | ((unsigned)raw[1] << 8) | ((unsigned)raw[2] << 16) | ((unsigned)raw[3] << 24)));
    W2A_EXPECT(g.data2 == (unsigned short)(raw[4] | (raw[5] << 8)));
    W2A_EXPECT(g.data3 == (unsigned short)(((raw[6] | (raw[7] << 8)) & 0x0FFF) | 0x4000));
    W2A_EXPECT(g.data4[0] == (unsigned char)((raw[8] & 0x3F) | 0x80));
    for (int i = 1; i < 8; ++i)
        W2A_EXPECT(g.data4[i] == raw[8 + i]);

    struct Guid before;
    memset(&before, 0xEE, sizeof(before));
    struct Guid g2 = before;
    w2a_rng_reset();
    g_w2a_rng_short_by = 1;
    W2A_EXPECT(CoCreateGuid(&g2) == 0x800706CBu);
    W2A_EXPECT(memcmp(&g2, &before, sizeof(g2)) == 0);
    w2a_rng_reset();
    W2A_EXPECT(CoCreateGuid((struct Guid*)0) == E_POINTER);
}

int main(void)
{
    test_guid();
    return w2a_finish("w2a_uuid_ole32");
}
