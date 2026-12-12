/* w2a2: advapi32 CryptCreateHash / CryptHashData / CryptGetHashParam
 * returned an FNV-style mix labelled MD5/SHA-1/SHA-256. They now run the
 * shared reference cores (userland/libs/common/duet_hash.h): RFC 1321 and
 * FIPS 180 known-answer vectors must match, HP_HASHVAL / HP_HASHSIZE /
 * HP_ALGID follow CSP semantics, unsupported ALG_IDs fail NTE_BAD_ALGID,
 * and a destroyed handle never reaches a reused slot. Includes the shipping
 * advapi32.c with DUETOS_ADVAPI32_HOST_TEST mocks. */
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

#define PROV 0xC597001ULL

static void unhex(const char* hex, unsigned char* out)
{
    for (size_t i = 0; hex[2 * i]; ++i)
    {
        unsigned int v = 0;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (unsigned char)v;
    }
}

/* Hash msg (split in two calls when long enough) and compare the digest. */
static int kat(unsigned int algid, const char* msg, const char* want_hex)
{
    unsigned long long h = 0;
    if (!CryptCreateHash(PROV, algid, 0, 0, &h))
        return 0;
    const size_t n = strlen(msg);
    const size_t first = n / 3;
    if (!CryptHashData(h, (const unsigned char*)msg, (DWORD)first, 0))
        return 0;
    if (!CryptHashData(h, (const unsigned char*)msg + first, (DWORD)(n - first), 0))
        return 0;
    unsigned char want[32];
    unhex(want_hex, want);
    const DWORD want_len = (DWORD)(strlen(want_hex) / 2);
    unsigned char got[32];
    DWORD got_len = sizeof(got);
    if (!CryptGetHashParam(h, ADV_HP_HASHVAL, got, &got_len, 0))
        return 0;
    const int ok = got_len == want_len && memcmp(got, want, want_len) == 0;
    return CryptDestroyHash(h) && ok;
}

static void test_known_answers(void)
{
    static const char k448[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    /* RFC 1321 appendix A.5 */
    W2A_EXPECT(kat(0x8003, "", "d41d8cd98f00b204e9800998ecf8427e"));
    W2A_EXPECT(kat(0x8003, "abc", "900150983cd24fb0d6963f7d28e17f72"));
    W2A_EXPECT(kat(0x8003, "message digest", "f96b697d7cb7938d525a2f31aaf161d0"));
    /* FIPS 180 examples */
    W2A_EXPECT(kat(0x8004, "abc", "a9993e364706816aba3e25717850c26c9cd0d89d"));
    W2A_EXPECT(kat(0x8004, k448, "84983e441c3bd26ebaae4aa1f95129e5e54670f1"));
    W2A_EXPECT(kat(0x800C, "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    W2A_EXPECT(kat(0x800C, "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    W2A_EXPECT(kat(0x800C, k448, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
}

static void test_params_and_state(void)
{
    unsigned long long h = 0;
    W2A_EXPECT(CryptCreateHash(PROV, 0x8004, 0, 0, &h) == 1);
    unsigned char buf[32];
    DWORD len = 0;
    W2A_EXPECT(CryptGetHashParam(h, ADV_HP_ALGID, (unsigned char*)0, &len, 0) == 1 && len == 4);
    len = sizeof(buf);
    W2A_EXPECT(CryptGetHashParam(h, ADV_HP_ALGID, buf, &len, 0) == 1 && len == 4 && buf[0] == 0x04 && buf[1] == 0x80);
    len = sizeof(buf);
    W2A_EXPECT(CryptGetHashParam(h, ADV_HP_HASHSIZE, buf, &len, 0) == 1 && len == 4 && buf[0] == 20);
    len = 2;
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptGetHashParam(h, ADV_HP_HASHSIZE, buf, &len, 0) == 0 && len == 4);
    W2A_EXPECT(g_w2a_last_error == ERROR_MORE_DATA);
    /* Size query and a short buffer do not finish the hash. */
    len = 0;
    W2A_EXPECT(CryptGetHashParam(h, ADV_HP_HASHVAL, (unsigned char*)0, &len, 0) == 1 && len == 20);
    len = 19;
    W2A_EXPECT(CryptGetHashParam(h, ADV_HP_HASHVAL, buf, &len, 0) == 0 && len == 20);
    W2A_EXPECT(g_w2a_last_error == ERROR_MORE_DATA);
    W2A_EXPECT(CryptHashData(h, (const unsigned char*)"abc", 3, 0) == 1);
    len = sizeof(buf);
    W2A_EXPECT(CryptGetHashParam(h, ADV_HP_HASHVAL, buf, &len, 0) == 1 && len == 20);
    unsigned char want[20];
    unhex("a9993e364706816aba3e25717850c26c9cd0d89d", want);
    W2A_EXPECT(memcmp(buf, want, 20) == 0);
    /* Finished: same digest again, no more data accepted. */
    unsigned char again[32];
    len = sizeof(again);
    W2A_EXPECT(CryptGetHashParam(h, ADV_HP_HASHVAL, again, &len, 0) == 1 && memcmp(again, want, 20) == 0);
    W2A_EXPECT(CryptHashData(h, (const unsigned char*)"x", 1, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == ADV_NTE_BAD_HASH_STATE);
    len = sizeof(buf);
    W2A_EXPECT(CryptGetHashParam(h, 0x77, buf, &len, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == ADV_NTE_BAD_TYPE);
    W2A_EXPECT(CryptDestroyHash(h) == 1);
}

static void test_refusals(void)
{
    unsigned long long h = 0x1234;
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptCreateHash(PROV, 0x800D /* CALG_SHA_384 */, 0, 0, &h) == 0 && h == 0);
    W2A_EXPECT(g_w2a_last_error == ADV_NTE_BAD_ALGID);
    W2A_EXPECT(CryptCreateHash(PROV, 0x8009 /* CALG_HMAC */, 0, 0, &h) == 0);
    W2A_EXPECT(g_w2a_last_error == ADV_NTE_BAD_ALGID);
    W2A_EXPECT(CryptCreateHash(PROV, 0x6610 /* CALG_AES_256 */, 0, 0, &h) == 0);
    W2A_EXPECT(g_w2a_last_error == ADV_NTE_BAD_ALGID);
    W2A_EXPECT(CryptCreateHash(0x5555, 0x8003, 0, 0, &h) == 0);
    W2A_EXPECT(g_w2a_last_error == ADV_NTE_BAD_UID);
    W2A_EXPECT(CryptCreateHash(PROV, 0x8003, 0, 1, &h) == 0);
    W2A_EXPECT(g_w2a_last_error == ADV_NTE_BAD_FLAGS);
    W2A_EXPECT(CryptCreateHash(PROV, 0x8003, 0x77, 0, &h) == 0);
    W2A_EXPECT(g_w2a_last_error == ADV_NTE_BAD_KEY);

    /* Stale handle after destroy + slot reuse. */
    unsigned long long a = 0;
    W2A_EXPECT(CryptCreateHash(PROV, 0x8003, 0, 0, &a) == 1);
    W2A_EXPECT(CryptDestroyHash(a) == 1);
    unsigned long long b = 0;
    W2A_EXPECT(CryptCreateHash(PROV, 0x800C, 0, 0, &b) == 1);
    W2A_EXPECT((a & 0xFFFFFFFFULL) == (b & 0xFFFFFFFFULL) && a != b);
    W2A_EXPECT(CryptHashData(a, (const unsigned char*)"x", 1, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == ADV_NTE_BAD_HASH);
    W2A_EXPECT(CryptDestroyHash(a) == 0);
    unsigned char buf[32];
    DWORD len = sizeof(buf);
    W2A_EXPECT(CryptGetHashParam(b, ADV_HP_HASHVAL, buf, &len, 0) == 1 && len == 32);
    unsigned char want[32];
    unhex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", want);
    W2A_EXPECT(memcmp(buf, want, 32) == 0);
    W2A_EXPECT(CryptDestroyHash(b) == 1);
    W2A_EXPECT(CryptDestroyHash(0xA5000001ULL + 99) == 0);
}

int main(void)
{
    test_known_answers();
    test_params_and_state();
    test_refusals();
    return w2a_finish("w2a_advapi32_crypthash");
}
