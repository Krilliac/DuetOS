/* Review cycle 1 (missed RNG path): PE32 ole32_32 CoCreateGuid takes its 16
 * bytes only from SYS_RANDOM_BYTES (no LCG fallback on a short read) and
 * puts the RFC 4122 version nibble in the high nibble of Data3 -- the old
 * code set it in the low byte (buf[6]) of the little-endian Data3.
 * Includes the shipping ole32_32.c with DUETOS_OLE32_32_HOST_TEST. */
#include "w2a_c_check.h"

#define DUETOS_OLE32_32_HOST_TEST 1
#define __declspec(x)
#define __stdcall
static int ole32_32_random16(unsigned char buf[16]);
#include "../../userland/libs/ole32_32/ole32_32.c"
#undef __declspec
static int ole32_32_random16(unsigned char buf[16])
{
    return w2a_mock_random_bytes(buf, 16) == 16;
}

/* DCOM entry points live in ole32_32_dcom.c, which this TU does not
 * include; the GUID path never reaches them. */
int Ole32DcomCreateInstanceEx(const Ole32Guid* clsid, const void* server_info, unsigned count, void* results)
{
    (void)clsid;
    (void)server_info;
    (void)count;
    (void)results;
    return -1;
}
int Ole32DcomGetClassObject(const Ole32Guid* clsid, const void* server_info, const Ole32Guid* riid, void** ppv)
{
    (void)clsid;
    (void)server_info;
    (void)riid;
    (void)ppv;
    return -1;
}
void Ole32DcomSetDefaultAuthnLevel(unsigned level)
{
    (void)level;
}

static void test_guid(void)
{
    w2a_rng_reset();
    const unsigned int start = g_w2a_rng_stream;
    GUID32 g;
    memset(&g, 0, sizeof(g));
    W2A_EXPECT(CoCreateGuid(&g) == S_OK);
    W2A_EXPECT(g_w2a_rng_calls == 1);
    unsigned char raw[16];
    w2a_rng_expected(raw, 16, start);
    W2A_EXPECT(g.Data1 ==
               ((unsigned)raw[0] | ((unsigned)raw[1] << 8) | ((unsigned)raw[2] << 16) | ((unsigned)raw[3] << 24)));
    W2A_EXPECT(((g.Data3 >> 12) & 0xF) == 4);
    W2A_EXPECT((g.Data3 & 0x0FFF) == ((raw[6] | (raw[7] << 8)) & 0x0FFF));
    W2A_EXPECT((g.Data4[0] & 0xC0) == 0x80);
    for (int i = 1; i < 8; ++i)
        W2A_EXPECT(g.Data4[i] == raw[8 + i]);

    w2a_rng_reset();
    g_w2a_rng_fail = 1;
    W2A_EXPECT(CoCreateGuid(&g) == (HRESULT)0x800706CBu);
    w2a_rng_reset();
}

int main(void)
{
    test_guid();
    return w2a_finish("w2a_uuid_ole32_32");
}
