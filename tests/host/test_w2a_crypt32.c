/* crypt32 deep-pass fixes:
 *   E-S10: CryptGenRandom draws every byte from the kernel CSPRNG
 *          (SYS_RANDOM_BYTES), chunked to the 1 MiB cap, and fails with
 *          NTE_FAIL on a short count -- never a tick-seeded LCG.
 *   E-S12: chain-policy and signature verification fail closed: with no
 *          X.509 verifier in the DLL, garbage (or anything) must never be
 *          reported as trusted / valid.
 * Includes the shipping crypt32.c with its syscall wrappers replaced by
 * recording mocks (DUETOS_CRYPT32_HOST_TEST). */
#include "w2a_c_check.h"

#include <stdlib.h>

#define DUETOS_CRYPT32_HOST_TEST 1
static void crypt32_set_last_error(unsigned int err)
{
    g_w2a_last_error = err;
}
static long long crypt32_random_bytes(void* buf, unsigned long long len)
{
    return w2a_mock_random_bytes(buf, len);
}
#define __declspec(x)
#include "../../userland/libs/crypt32/crypt32.c"
#undef __declspec

typedef struct
{
    unsigned int cbSize;
    unsigned int dwError;
    int lChainIndex;
    int lElementIndex;
    void* pvExtraPolicyStatus;
} TestPolicyStatus;

static void test_rng_from_kernel(void)
{
    unsigned char got[40];
    unsigned char want[40];
    w2a_rng_reset();
    const unsigned int start = g_w2a_rng_stream;
    W2A_EXPECT(CryptGenRandom(0, sizeof(got), got) == 1);
    W2A_EXPECT(g_w2a_rng_calls == 1);
    w2a_rng_expected(want, sizeof(want), start);
    W2A_EXPECT(memcmp(got, want, sizeof(got)) == 0);

    w2a_rng_reset();
    g_w2a_rng_short_by = 1;
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptGenRandom(0, sizeof(got), got) == 0);
    W2A_EXPECT(g_w2a_last_error == 0x80090020u); /* NTE_FAIL */

    w2a_rng_reset();
    const unsigned int big = (unsigned int)W2A_KERNEL_RANDOM_MAX + 1u;
    unsigned char* buf = (unsigned char*)malloc(big);
    W2A_EXPECT(buf != 0);
    if (buf)
    {
        W2A_EXPECT(CryptGenRandom(0, big, buf) == 1);
        W2A_EXPECT(g_w2a_rng_calls == 2);
        W2A_EXPECT(g_w2a_rng_bytes == big);
        free(buf);
    }
    w2a_rng_reset();
}

static void test_chain_policy_fails_closed(void)
{
    unsigned char garbage_chain[64];
    for (unsigned int i = 0; i < sizeof(garbage_chain); ++i)
        garbage_chain[i] = (unsigned char)(0xA5u ^ i);
    TestPolicyStatus st;
    memset(&st, 0, sizeof(st));
    st.cbSize = (unsigned int)sizeof(st);
    st.lChainIndex = 7;
    st.lElementIndex = 9;
    g_w2a_last_error = 0;
    const BOOL ok =
        CertVerifyCertificateChainPolicy((const void*)4 /* CERT_CHAIN_POLICY_SSL */, garbage_chain, (void*)0, &st);
    W2A_EXPECT(ok == 0);
    W2A_EXPECT(st.dwError != 0);
    W2A_EXPECT(st.dwError == 0x800B0109u); /* CERT_E_UNTRUSTEDROOT */
    W2A_EXPECT(st.cbSize == sizeof(st));   /* caller input left intact */
    W2A_EXPECT(st.lChainIndex == -1);
    W2A_EXPECT(st.lElementIndex == -1);
    W2A_EXPECT(g_w2a_last_error != 0);

    /* Caller forgot cbSize: dwError must still read as "not trusted". */
    memset(&st, 0, sizeof(st));
    W2A_EXPECT(CertVerifyCertificateChainPolicy((const void*)1, (void*)0, (void*)0, &st) == 0);
    W2A_EXPECT(st.dwError != 0);

    W2A_EXPECT(CertVerifyCertificateChainPolicy((const void*)1, (void*)0, (void*)0, (void*)0) == 0);
}

static void test_signature_verification_fails_closed(void)
{
    unsigned char garbage_der[96];
    for (unsigned int i = 0; i < sizeof(garbage_der); ++i)
        garbage_der[i] = (unsigned char)(i * 7u + 1u);
    unsigned char garbage_key[32];
    memset(garbage_key, 0x5A, sizeof(garbage_key));
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptVerifyCertificateSignature(0, 1 /* X509_ASN_ENCODING */, garbage_der, sizeof(garbage_der),
                                               garbage_key) == 0);
    W2A_EXPECT(g_w2a_last_error != 0);
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptVerifyCertificateSignatureEx(0, 1, 1, garbage_der, 1, garbage_key, 0, (void*)0) == 0);
    W2A_EXPECT(g_w2a_last_error != 0);
}

int main(void)
{
    test_rng_from_kernel();
    test_chain_policy_fails_closed();
    test_signature_verification_fails_closed();
    return w2a_finish("w2a_crypt32");
}
