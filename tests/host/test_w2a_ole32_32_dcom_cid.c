/* w2a2: ole32_32 DCOM causality IDs (dcom_new_cid) come only from
 * SYS_RANDOM_BYTES. When the kernel cannot supply 16 bytes there is no
 * fallback: RemRelease is skipped (nothing allocated, nothing sent) and a
 * proxy call such as IClassFactory::LockServer returns E_UNEXPECTED before
 * touching the interface. Includes the shipping ole32_32_dcom.c with
 * DUETOS_OLE32_32_DCOM_HOST_TEST. */
#include "w2a_c_check.h"

#include <stdlib.h>

#define DUETOS_OLE32_32_DCOM_HOST_TEST 1
#define __declspec(x)
#define __stdcall
static int dcom_random16(unsigned char b[16]);
#include "../../userland/libs/ole32_32/ole32_32_dcom.c"
#undef __declspec

static int g_allocs = 0;

static int dcom_random16(unsigned char b[16])
{
    return w2a_mock_random_bytes(b, 16) == 16;
}

/* ole32_32.c provides these in the real DLL; the RemRelease path would
 * allocate its request through them, so the count shows whether it ran. */
void* CoTaskMemAlloc(unsigned n)
{
    ++g_allocs;
    return malloc(n ? n : 1u);
}
void CoTaskMemFree(void* p)
{
    free(p);
}

static void test_cid_from_kernel(void)
{
    w2a_rng_reset();
    const unsigned int start = g_w2a_rng_stream;
    RpcUuid cid;
    memset(&cid, 0, sizeof(cid));
    W2A_EXPECT(dcom_new_cid(&cid) == 1);
    W2A_EXPECT(g_w2a_rng_calls == 1);
    unsigned char raw[16];
    w2a_rng_expected(raw, 16, start);
    W2A_EXPECT(cid.Data1 ==
               ((unsigned)raw[0] | ((unsigned)raw[1] << 8) | ((unsigned)raw[2] << 16) | ((unsigned)raw[3] << 24)));
    W2A_EXPECT(((cid.Data3 >> 12) & 0xF) == 4);
    W2A_EXPECT((cid.Data4[0] & 0xC0) == 0x80);
}

static void test_rng_failure(void)
{
    RpcUuid cid;
    w2a_rng_reset();
    g_w2a_rng_short_by = 1;
    W2A_EXPECT(dcom_new_cid(&cid) == 0);

    /* RemRelease: skipped entirely -- no request built, exporter untouched. */
    DcomExporter e;
    memset(&e, 0, sizeof(e));
    DcomRemRef ref;
    memset(&ref, 0, sizeof(ref));
    g_allocs = 0;
    w2a_rng_reset();
    g_w2a_rng_fail = 1;
    dcom_rem_release(&e, &ref, 1);
    W2A_EXPECT(g_allocs == 0);
    W2A_EXPECT(g_w2a_rng_calls == 1);

    /* LockServer: E_UNEXPECTED before the (here NULL) interface is used. */
    w2a_rng_reset();
    g_w2a_rng_fail = 1;
    W2A_EXPECT(dcom_LockServer((void*)0, 1) == (HRESULT)DCOM_E_UNEXPECTED);
    w2a_rng_reset();
}

int main(void)
{
    test_cid_from_kernel();
    test_rng_failure();
    return w2a_finish("w2a_ole32_32_dcom_cid");
}
