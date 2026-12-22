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

typedef struct
{
    unsigned int cbData;
    unsigned char* pbData;
} TestDataBlob;

static void test_dpapi_fails_closed(void)
{
    unsigned char in_bytes[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    TestDataBlob in = {sizeof(in_bytes), in_bytes};
    TestDataBlob out = {0x1234u, (unsigned char*)0x1};
    wchar_t16 descbuf[2] = {'x', 0};
    wchar_t16* desc = descbuf;

    g_w2a_last_error = 0;
    W2A_EXPECT(CryptProtectData(&in, descbuf, (void*)0, (void*)0, (void*)0, 0, &out) == 0);
    W2A_EXPECT(g_w2a_last_error == 0x80090029u); /* NTE_NOT_SUPPORTED */
    W2A_EXPECT(out.cbData == 0 && out.pbData == (unsigned char*)0);
    W2A_EXPECT(in.cbData == sizeof(in_bytes) && in.pbData == in_bytes && in_bytes[7] == 8); /* input untouched */

    out.cbData = 0x1234u;
    out.pbData = (unsigned char*)0x1;
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptUnprotectData(&in, &desc, (void*)0, (void*)0, (void*)0, 0, &out) == 0);
    W2A_EXPECT(g_w2a_last_error == 0x80090029u);
    W2A_EXPECT(out.cbData == 0 && out.pbData == (unsigned char*)0);
    W2A_EXPECT(desc == (wchar_t16*)0);
    /* NULL out-params must not fault. */
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptUnprotectData(&in, (wchar_t16**)0, (void*)0, (void*)0, (void*)0, 0, (void*)0) == 0);
    W2A_EXPECT(g_w2a_last_error == 0x80090029u);
}

static void test_fail_closed_exports_set_last_error(void)
{
    unsigned char buf[8];
    DWORD sz = 77;
    void* chain = (void*)1;
    wchar_t16 wbuf[4];
    memset(wbuf, 0xFF, sizeof(wbuf));

#define L23_EXPECT_ERR(expr, code)                                                                                     \
    do                                                                                                                 \
    {                                                                                                                  \
        g_w2a_last_error = 0;                                                                                          \
        (void)(expr);                                                                                                  \
        W2A_EXPECT(g_w2a_last_error == (code));                                                                        \
    } while (0)
    L23_EXPECT_ERR(CertOpenStore((void*)0, 0, (HANDLE)0, 0, (void*)0), 0x80090029u);
    L23_EXPECT_ERR(CertFindCertificateInStore((HANDLE)0, 0, 0, 0, (void*)0, (void*)0), 0x80092004u);
    L23_EXPECT_ERR(CertEnumCertificatesInStore((HANDLE)0, (void*)0), 0x80092004u);
    L23_EXPECT_ERR(CertGetCertificateContextProperty((void*)0, 3, buf, &sz), 0x80092004u);
    W2A_EXPECT(sz == 0);
    L23_EXPECT_ERR(CertSetCertificateContextProperty((void*)0, 3, 0, buf), 0x80090029u);
    L23_EXPECT_ERR(CryptStringToBinaryW(wbuf, 0, 1, buf, &sz, (DWORD*)0, (DWORD*)0), 0x80090029u);
    L23_EXPECT_ERR(CryptBinaryToStringW(buf, 4, 1, wbuf, &sz), 0x80090029u);
    L23_EXPECT_ERR(CryptDecodeObject(1, (void*)1, buf, 4, 0, buf, &sz), 0x80090029u);
    L23_EXPECT_ERR(CryptDecodeObjectEx(1, (void*)1, buf, 4, 0, (void*)0, buf, &sz), 0x80090029u);
    L23_EXPECT_ERR(CryptEncodeObject(1, (void*)1, buf, buf, &sz), 0x80090029u);
    L23_EXPECT_ERR(CryptEncodeObjectEx(1, (void*)1, buf, 0, (void*)0, buf, &sz), 0x80090029u);
    L23_EXPECT_ERR(CertCreateCertificateContext(1, buf, 4), 0x80090029u);
    L23_EXPECT_ERR(CertGetCertificateChain((HANDLE)0, (void*)0, (void*)0, (HANDLE)0, (void*)0, 0, (void*)0, &chain),
                   0x80090029u);
    W2A_EXPECT(chain == (void*)0);
    L23_EXPECT_ERR(CryptMsgOpenToDecode(1, 0, 0, 0, (void*)0, (void*)0), 0x80090029u);
    L23_EXPECT_ERR(CryptMsgUpdate((HANDLE)0, buf, 4, 1), 0x80090029u);
    L23_EXPECT_ERR(CryptMsgGetParam((HANDLE)0, 1, 0, buf, &sz), 0x80090029u);
    L23_EXPECT_ERR(PFXImportCertStore((void*)0, wbuf, 0), 0x80090029u);
    L23_EXPECT_ERR(CertAddEncodedCertificateToStore((HANDLE)0, 1, buf, 4, 1, (const void**)0), 0x80090029u);
#undef L23_EXPECT_ERR

    /* A zero-length name buffer must not be written. */
    wbuf[0] = 0x5A5A;
    W2A_EXPECT(CertGetNameStringW((void*)0, 4, 0, (void*)0, wbuf, 0) == 1);
    W2A_EXPECT(wbuf[0] == 0x5A5A);
    {
        char abuf[2] = {'Q', 'Q'};
        W2A_EXPECT(CertGetNameStringA((void*)0, 4, 0, (void*)0, abuf, 0) == 1);
        W2A_EXPECT(abuf[0] == 'Q');
    }
}

static void hash_hex(unsigned long long hh, char* hex, DWORD* n_out)
{
    unsigned char dig[32];
    DWORD n = sizeof(dig);
    static const char k[] = "0123456789abcdef";
    W2A_EXPECT(CryptGetHashParam(hh, 2 /* HP_HASHVAL */, dig, &n, 0) == 1);
    for (DWORD i = 0; i < n; ++i)
    {
        hex[i * 2] = k[dig[i] >> 4];
        hex[i * 2 + 1] = k[dig[i] & 15];
    }
    hex[n * 2] = 0;
    *n_out = n;
}

static void test_hash_shared_core(void)
{
    static const struct
    {
        DWORD alg;
        const char* want;
    } kat[] = {
        {0x8003u, "900150983cd24fb0d6963f7d28e17f72"},
        {0x8004u, "a9993e364706816aba3e25717850c26c9cd0d89d"},
        {0x800Cu, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
    };
    for (unsigned i = 0; i < 3; ++i)
    {
        unsigned long long hh = 0;
        char hex[80];
        DWORD n = 0;
        g_w2a_last_error = 0;
        W2A_EXPECT(CryptCreateHash(DUET_CAPI_PROV_HANDLE, kat[i].alg, 0, 0, &hh) == 1);
        W2A_EXPECT(hh != 0);
        W2A_EXPECT(CryptHashData(hh, (const unsigned char*)"abc", 3, 0) == 1);
        hash_hex(hh, hex, &n);
        W2A_EXPECT(strcmp(hex, kat[i].want) == 0);
        /* Hashing after the digest is read is a bad hash state. */
        g_w2a_last_error = 0;
        W2A_EXPECT(CryptHashData(hh, (const unsigned char*)"x", 1, 0) == 0);
        W2A_EXPECT(g_w2a_last_error == 0x8009000Cu); /* NTE_BAD_HASH_STATE */
        W2A_EXPECT(CryptDestroyHash(hh) == 1);
        /* Destroyed handle: every operation reports NTE_BAD_HASH. */
        g_w2a_last_error = 0;
        W2A_EXPECT(CryptHashData(hh, (const unsigned char*)"x", 1, 0) == 0);
        W2A_EXPECT(g_w2a_last_error == 0x80090002u);
        g_w2a_last_error = 0;
        W2A_EXPECT(CryptDestroyHash(hh) == 0);
        W2A_EXPECT(g_w2a_last_error == 0x80090002u);
    }
    /* A garbage handle is not destroyable. */
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptDestroyHash(0xDEADull) == 0);
    W2A_EXPECT(g_w2a_last_error == 0x80090002u);
    /* A foreign provider handle is ERROR_INVALID_HANDLE; unknown algorithm is NTE_BAD_ALGID. */
    {
        unsigned long long hh = 99;
        g_w2a_last_error = 0;
        W2A_EXPECT(CryptCreateHash(0x1234ull, 0x8003u, 0, 0, &hh) == 0);
        W2A_EXPECT(g_w2a_last_error == 6u);
        W2A_EXPECT(hh == 0);
        g_w2a_last_error = 0;
        W2A_EXPECT(CryptCreateHash(DUET_CAPI_PROV_HANDLE, 0x6801u /* CALG_RC4 */, 0, 0, &hh) == 0);
        W2A_EXPECT(g_w2a_last_error == 0x80090008u);
    }
    /* A recreated slot never honours the stale handle (generation check). */
    {
        unsigned long long a = 0, b = 0;
        W2A_EXPECT(CryptCreateHash(DUET_CAPI_PROV_HANDLE, 0x8004u, 0, 0, &a) == 1);
        W2A_EXPECT(CryptDestroyHash(a) == 1);
        W2A_EXPECT(CryptCreateHash(DUET_CAPI_PROV_HANDLE, 0x8004u, 0, 0, &b) == 1);
        W2A_EXPECT(a != b);
        g_w2a_last_error = 0;
        W2A_EXPECT(CryptHashData(a, (const unsigned char*)"x", 1, 0) == 0);
        W2A_EXPECT(CryptDestroyHash(b) == 1);
    }
    /* More than the old 4 slots can be live at once. */
    {
        unsigned long long hs[8];
        for (int i = 0; i < 8; ++i)
            W2A_EXPECT(CryptCreateHash(DUET_CAPI_PROV_HANDLE, 0x800Cu, 0, 0, &hs[i]) == 1);
        for (int i = 0; i < 8; ++i)
            W2A_EXPECT(CryptDestroyHash(hs[i]) == 1);
    }
}

/* The documented query-then-allocate sequence: the size reported for a NULL
 * buffer must hold everything the second call writes. The buffer is allocated at
 * exactly that size, so ASan sees any byte past it. */
static void test_binary_to_string_size_matches_output(void)
{
    static const unsigned int formats[] = {0u /* BASE64HEADER */, 1u /* BASE64 */, 3u /* REQUESTHEADER */, 4u /* HEX */,
                                           0xcu /* HEXRAW */};
    static const unsigned int flags[] = {0u, 0x80000000u /* NOCR */, 0x40000000u /* NOCRLF */};
    unsigned char data[200];
    for (unsigned int i = 0; i < sizeof(data); ++i)
        data[i] = (unsigned char)(i * 7u + 1u);
    for (unsigned int f = 0; f < sizeof(formats) / sizeof(formats[0]); ++f)
    {
        for (unsigned int g = 0; g < 3u; ++g)
        {
            for (unsigned int len = 1; len <= sizeof(data); ++len)
            {
                const unsigned int mode = formats[f] | flags[g];
                DWORD need = 0;
                W2A_EXPECT(CryptBinaryToStringA(data, len, mode, (char*)0, &need) == 1);
                char* out = (char*)malloc(need);
                DWORD got = need;
                W2A_EXPECT(out != 0 && CryptBinaryToStringA(data, len, mode, out, &got) == 1);
                W2A_EXPECT(got + 1u == need);
                W2A_EXPECT(out != 0 && strlen(out) == got);
                /* BASE64 text ends with a new line unless NOCRLF asks for none. */
                if (out != 0 && formats[f] <= 3u && got > 0)
                    W2A_EXPECT((out[got - 1u] == '\n') == (flags[g] != 0x40000000u));
                free(out);
            }
        }
    }
}

int main(void)
{
    test_binary_to_string_size_matches_output();
    test_rng_from_kernel();
    test_chain_policy_fails_closed();
    test_signature_verification_fails_closed();
    test_dpapi_fails_closed();
    test_fail_closed_exports_set_last_error();
    test_hash_shared_core();
    return w2a_finish("w2a_crypt32");
}
