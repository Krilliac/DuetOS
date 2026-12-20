/* w2a3: the i386 advapi32_32 CryptAcquireContext returned FALSE and
 * CryptCreateHash / CryptHashData / CryptGetHashParam returned 0 with no
 * last error. They now share the 64-bit DLL's CryptoAPI hash core
 * (common/duet_capi_hash.h) with the 32-bit handle encoding: this test runs
 * the RFC 1321 / FIPS 180 vectors, CryptDuplicateHash, the 32-bit handle
 * shape, stale-handle refusal and the last errors of the unimplemented key
 * calls. Includes the shipping advapi32_32.c (DUETOS_ADVAPI32_32_HOST_TEST);
 * the 32-bit HANDLE values are carried in host pointers.
 * w2a5: generation wrap and the shared thread races (w2a_capi_race.h) run
 * over the DUET_CAPI_HANDLE32 encoding. */
#include "w2a_c_check.h"

#define DUETOS_ADVAPI32_32_HOST_TEST 1
#define __declspec(x)
#define __stdcall
static void adv32_set_last_error(unsigned err);
static int duet32_csprng_fill(void* buf, unsigned len);
#include "../../userland/libs/advapi32_32/advapi32_32.c"
#undef __declspec

static int duet32_csprng_fill(void* buf, unsigned len)
{
    return w2a_mock_random_bytes(buf, len) == (long long)len;
}

static void adv32_set_last_error(unsigned err)
{
    g_w2a_last_error = err;
}

static void unhex(const char* hex, unsigned char* out)
{
    for (size_t i = 0; hex[2 * i]; ++i)
    {
        unsigned int v = 0;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (unsigned char)v;
    }
}

static int kat(HCRYPTPROV prov, DWORD algid, const char* msg, const char* want_hex)
{
    HCRYPTHASH h = 0;
    if (!CryptCreateHash(prov, algid, 0, 0, &h))
        return 0;
    if (((unsigned long)h & 0xFF000000ul) != 0xA5000000ul || ((unsigned long)h >> 32) != 0)
        return 0; /* must fit a 32-bit HCRYPTHASH */
    if (!CryptHashData(h, (const BYTE*)msg, (DWORD)strlen(msg), 0))
        return 0;
    unsigned char got[32], want[32];
    DWORD len = sizeof(got);
    if (!CryptGetHashParam(h, DUET_CAPI_HP_HASHVAL, got, &len, 0))
        return 0;
    unhex(want_hex, want);
    const int ok = len == strlen(want_hex) / 2 && memcmp(got, want, len) == 0;
    return CryptDestroyHash(h) && ok;
}

#include "w2a_capi_race.h"

/* The 20-bit generation wraps: destroying generation GEN_MASK frees the
 * slot as generation 0, and the old handle stays refused. */
static void test_gen_wrap(void)
{
    const unsigned int slot = 5;
    DuetCapiHash* st = &g_duet_capi_hashes[slot];
    W2A_EXPECT(DUET_CAPI_PHASE(st->state) == DUET_CAPI_FREE && st->pins == 0);
    st->state = (DUET_CAPI_GEN_MASK << 2) | DUET_CAPI_LIVE;
    st->alg_id = DUET_CAPI_CALG_MD5;
    st->hash_len = 16;
    const unsigned long long h = duet_capi_encode(slot, DUET_CAPI_GEN_MASK);
    W2A_EXPECT(h == (0xA5000000ull | (0xFFFFFull << 4) | slot));
    W2A_EXPECT(duet_capi_destroy(h) == 0);
    W2A_EXPECT(st->state == 0);
    W2A_EXPECT(duet_capi_hash_data(h, (const unsigned char*)"x", 1, 0) == DUET_CAPI_NTE_BAD_HASH);
    W2A_EXPECT(duet_capi_destroy(h) == DUET_CAPI_NTE_BAD_HASH);
}

int main(void)
{
    HCRYPTPROV prov = 0;
    W2A_EXPECT(CryptAcquireContextA(&prov, 0, 0, 1, 0xF0000000u) == 1);
    W2A_EXPECT((unsigned long)prov == DUET_CAPI_PROV_HANDLE);
    W2A_EXPECT(kat(prov, 0x8003, "abc", "900150983cd24fb0d6963f7d28e17f72"));
    W2A_EXPECT(kat(prov, 0x8004, "abc", "a9993e364706816aba3e25717850c26c9cd0d89d"));
    W2A_EXPECT(kat(prov, 0x800C, "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    HCRYPTHASH h = (HCRYPTHASH)1;
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptCreateHash(prov, 0x800D, 0, 0, &h) == 0 && h == 0);
    W2A_EXPECT(g_w2a_last_error == DUET_CAPI_NTE_BAD_ALGID);
    W2A_EXPECT(CryptCreateHash((HCRYPTPROV)0x1234, 0x8003, 0, 0, &h) == 0);
    W2A_EXPECT(g_w2a_last_error == DUET_CAPI_ERROR_INVALID_HANDLE);

    /* No key object is ever issued; release validates the provider. */
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptDestroyKey((HCRYPTKEY)0xA5000011u) == 0 && g_w2a_last_error == DUET_CAPI_NTE_BAD_KEY);
    W2A_EXPECT(CryptDestroyKey((HCRYPTKEY)0) == 0 && g_w2a_last_error == DUET_CAPI_ERROR_INVALID_PARAMETER);
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptReleaseContext((HCRYPTPROV)0x1234, 0) == 0 && g_w2a_last_error == DUET_CAPI_ERROR_INVALID_HANDLE);
    W2A_EXPECT(CryptReleaseContext(prov, 1) == 0 && g_w2a_last_error == DUET_CAPI_NTE_BAD_FLAGS);
    W2A_EXPECT(CryptReleaseContext(prov, 0) == 1);

    /* Duplicate continues independently; stale handle refused after destroy. */
    HCRYPTHASH a = 0, b = 0;
    W2A_EXPECT(CryptCreateHash(prov, 0x800C, 0, 0, &a) == 1);
    W2A_EXPECT(CryptHashData(a, (const BYTE*)"ab", 2, 0) == 1);
    W2A_EXPECT(CryptDuplicateHash(a, (DWORD*)0, 0, &b) == 1);
    W2A_EXPECT(CryptHashData(b, (const BYTE*)"c", 1, 0) == 1);
    unsigned char got[32], want[32];
    DWORD len = sizeof(got);
    W2A_EXPECT(CryptGetHashParam(b, DUET_CAPI_HP_HASHVAL, got, &len, 0) == 1);
    unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", want);
    W2A_EXPECT(memcmp(got, want, 32) == 0);
    W2A_EXPECT(CryptDestroyHash(a) == 1 && CryptDestroyHash(b) == 1);
    W2A_EXPECT(CryptHashData(a, (const BYTE*)"x", 1, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == DUET_CAPI_NTE_BAD_HASH);
    W2A_EXPECT(CryptDestroyHash(a) == 0);

    /* Unimplemented key calls fail with a last error, never silently. */
    g_w2a_last_error = 0;
    HCRYPTKEY k = (HCRYPTKEY)1;
    W2A_EXPECT(CryptGetUserKey(prov, 1, &k) == 0 && k == 0 && g_w2a_last_error == ADV32_ERROR_NOT_SUPPORTED);
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptSetHashParam(0, 1, 0, 0) == 0 && g_w2a_last_error == DUET_CAPI_NTE_BAD_HASH); /* no such hash */
    test_gen_wrap();
    /* Races with the DUET_CAPI_HANDLE32 (20-bit generation) encoding. */
    w2a_race_late_hash_data();
    w2a_race_duplicate();
    w2a_race_key_hmac();
    w2a_race_key_cipher();
    return w2a_finish("w2a_advapi32_32_crypthash");
}
