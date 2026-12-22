/* bcrypt.dll AES key surface (LSEC-sec-crypto):
 *   - an unrecognised ChainingMode value is refused (STATUS_NOT_SUPPORTED),
 *     never downgraded to CBC; only exact CBC / ECB are accepted;
 *   - padding_info (BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO) and flags
 *     (BCRYPT_BLOCK_PADDING) are refused instead of silently ignored;
 *   - BCryptDestroyKey wipes the key schedule, key handles carry a slot
 *     generation (a stale handle never aliases the next key in the slot),
 *     and a stale / double destroy is STATUS_INVALID_HANDLE;
 *   - generation wrap never makes a stale handle resolve again;
 *   - CBC / ECB NIST SP 800-38A KATs still pass.
 * Includes the shipping bcrypt.c with its RNG wrapper replaced
 * (DUETOS_BCRYPT_HOST_TEST). */
#include "w2a_c_check.h"

#include <stdlib.h>

#define DUETOS_BCRYPT_HOST_TEST 1
static long long bcrypt_random_bytes(unsigned char* buf, unsigned long long len)
{
    return w2a_mock_random_bytes(buf, len);
}
__attribute__((unused)) static int has_rdrand(void)
{
    return 0;
}
__attribute__((unused)) static int rdrand_u64(unsigned long long* out)
{
    (void)out;
    return 0;
}
#define __declspec(x)
#include "../../userland/libs/bcrypt/bcrypt.c"
#undef __declspec

static const unsigned char kKey[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                       0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
static const unsigned char kPt[16] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
                                      0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};
/* SP 800-38A F.2.1 block 1 (IV 000102..0f) and F.1.1 block 1. */
static const unsigned char kCbcCt[16] = {0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46,
                                         0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d};
static const unsigned char kEcbCt[16] = {0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60,
                                         0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97};

/* ASCII -> UTF-16. Returns the byte length including the NUL. */
static ULONG to_w(const char* s, wchar_t16* out, ULONG cap_units)
{
    ULONG i = 0;
    for (; s[i] != '\0' && i + 1 < cap_units; ++i)
        out[i] = (wchar_t16)(unsigned char)s[i];
    out[i] = 0;
    return (i + 1u) * 2u;
}

static HANDLE new_key(void)
{
    unsigned char secret[16];
    for (int i = 0; i < 16; ++i)
        secret[i] = kKey[i];
    HANDLE k = 0;
    W2A_EXPECT(BCryptGenerateSymmetricKey(BCRYPT_ALG_AES, &k, 0, 0, secret, 16, 0) == STATUS_SUCCESS);
    return k;
}

static NTSTATUS enc(HANDLE k, void* info, ULONG flags, unsigned char ct[16])
{
    unsigned char in[16];
    unsigned char iv[16];
    for (int i = 0; i < 16; ++i)
    {
        in[i] = kPt[i];
        iv[i] = (unsigned char)i;
    }
    ULONG used = 0;
    return BCryptEncrypt(k, in, 16, info, iv, 16, ct, 16, &used, flags);
}

static int eq16(const unsigned char* a, const unsigned char* b)
{
    for (int i = 0; i < 16; ++i)
        if (a[i] != b[i])
            return 0;
    return 1;
}

static void test_chaining_modes_and_flags(void)
{
    wchar_t16 prop[32];
    wchar_t16 val[32];
    unsigned char ct[16];
    unsigned char auth_info[96] = {0};
    to_w("ChainingMode", prop, 32);

    HANDLE k = new_key();
    W2A_EXPECT(enc(k, 0, 0, ct) == STATUS_SUCCESS);
    W2A_EXPECT(eq16(ct, kCbcCt));

    /* GCM is refused and the key stays CBC. */
    ULONG vlen = to_w("ChainingModeGCM", val, 32);
    W2A_EXPECT(BCryptSetProperty(k, prop, (unsigned char*)val, vlen, 0) == STATUS_NOT_SUPPORTED);
    W2A_EXPECT(enc(k, 0, 0, ct) == STATUS_SUCCESS);
    W2A_EXPECT(eq16(ct, kCbcCt));

    /* Near misses are refused. */
    vlen = to_w("ChainingModeECBX", val, 32);
    W2A_EXPECT(BCryptSetProperty(k, prop, (unsigned char*)val, vlen, 0) == STATUS_NOT_SUPPORTED);
    vlen = to_w("ChainingModeEC", val, 32);
    W2A_EXPECT(BCryptSetProperty(k, prop, (unsigned char*)val, vlen, 0) == STATUS_NOT_SUPPORTED);
    W2A_EXPECT(enc(k, 0, 0, ct) == STATUS_SUCCESS);
    W2A_EXPECT(eq16(ct, kCbcCt));

    /* Odd byte length is malformed UTF-16. */
    vlen = to_w("ChainingModeECB", val, 32);
    W2A_EXPECT(BCryptSetProperty(k, prop, (unsigned char*)val, vlen - 1u, 0) == STATUS_INVALID_PARAMETER);

    /* Exact ECB, with and without the terminating NUL in cbInput. */
    W2A_EXPECT(BCryptSetProperty(k, prop, (unsigned char*)val, vlen - 2u, 0) == STATUS_SUCCESS);
    W2A_EXPECT(enc(k, 0, 0, ct) == STATUS_SUCCESS);
    W2A_EXPECT(eq16(ct, kEcbCt));
    /* ... and exact CBC switches it back. */
    vlen = to_w("ChainingModeCBC", val, 32);
    W2A_EXPECT(BCryptSetProperty(k, prop, (unsigned char*)val, vlen, 0) == STATUS_SUCCESS);
    W2A_EXPECT(enc(k, 0, 0, ct) == STATUS_SUCCESS);
    W2A_EXPECT(eq16(ct, kCbcCt));

    /* Authenticated-cipher info and padding flags are refused both ways. */
    W2A_EXPECT(enc(k, auth_info, 0, ct) == STATUS_NOT_SUPPORTED);
    W2A_EXPECT(enc(k, 0, 1u, ct) == STATUS_NOT_SUPPORTED);
    {
        unsigned char in[16];
        unsigned char iv[16] = {0};
        unsigned char out[16];
        ULONG used = 0;
        for (int i = 0; i < 16; ++i)
            in[i] = kCbcCt[i];
        W2A_EXPECT(BCryptDecrypt(k, in, 16, auth_info, iv, 16, out, 16, &used, 0) == STATUS_NOT_SUPPORTED);
        W2A_EXPECT(BCryptDecrypt(k, in, 16, 0, iv, 16, out, 16, &used, 1u) == STATUS_NOT_SUPPORTED);
    }
    W2A_EXPECT(BCryptDestroyKey(k) == STATUS_SUCCESS);
}

static void test_destroy_wipes_and_handles_are_generational(void)
{
    unsigned char ct[16];
    HANDLE k = new_key();
    AesKeySlot* slot = key_slot_from_handle(k);
    W2A_EXPECT(slot != 0);
    W2A_EXPECT(BCryptDestroyKey(k) == STATUS_SUCCESS);
    if (slot != 0)
    {
        const unsigned char* rk = (const unsigned char*)slot->round_keys;
        unsigned char nonzero = 0;
        for (unsigned long i = 0; i < sizeof(slot->round_keys); ++i)
            nonzero |= rk[i];
        W2A_EXPECT(nonzero == 0);
        W2A_EXPECT(slot->in_use == 0);
    }

    /* The slot is reused with a different handle; the stale one is dead. */
    HANDLE k2 = new_key();
    W2A_EXPECT(key_slot_from_handle(k2) == slot);
    W2A_EXPECT(k2 != k);
    W2A_EXPECT(enc(k, 0, 0, ct) == STATUS_INVALID_PARAMETER);
    W2A_EXPECT(BCryptDestroyKey(k) == STATUS_INVALID_HANDLE);
    W2A_EXPECT(enc(k2, 0, 0, ct) == STATUS_SUCCESS);
    W2A_EXPECT(eq16(ct, kCbcCt));

    /* A stale handle is refused by SetProperty as well. */
    {
        wchar_t16 prop[32];
        wchar_t16 val[32];
        to_w("ChainingMode", prop, 32);
        ULONG vlen = to_w("ChainingModeECB", val, 32);
        W2A_EXPECT(BCryptSetProperty(k, prop, (unsigned char*)val, vlen, 0) != STATUS_SUCCESS);
        W2A_EXPECT(enc(k2, 0, 0, ct) == STATUS_SUCCESS);
        W2A_EXPECT(eq16(ct, kCbcCt));
    }

    /* Many reuse cycles: no previously issued (destroyed) handle ever
     * resolves again, and each live handle works. */
    {
        HANDLE old[40];
        unsigned int n = 0;
        W2A_EXPECT(BCryptDestroyKey(k2) == STATUS_SUCCESS);
        old[n++] = k2;
        for (; n < 40; ++n)
        {
            HANDLE cur = new_key();
            W2A_EXPECT(enc(cur, 0, 0, ct) == STATUS_SUCCESS);
            for (unsigned int j = 0; j < n; ++j)
                W2A_EXPECT(key_slot_from_handle(old[j]) == 0);
            W2A_EXPECT(BCryptDestroyKey(cur) == STATUS_SUCCESS);
            old[n] = cur;
        }
    }

    /* Hash handles, the AES provider pseudo-handle and junk never resolve as keys. */
    W2A_EXPECT(key_slot_from_handle(BCRYPT_ALG_AES) == 0);
    W2A_EXPECT(key_slot_from_handle((HANDLE)(ULONG_PTR)BCRYPT_HASH_HANDLE_BASE) == 0);
    W2A_EXPECT(key_slot_from_handle(0) == 0);
    W2A_EXPECT(key_slot_from_handle((HANDLE)(ULONG_PTR)(BCRYPT_KEY_HANDLE_BASE + 0x100000000ULL * 77u + 1u)) == 0);
    W2A_EXPECT(BCryptDestroyKey(BCRYPT_ALG_AES) == STATUS_INVALID_HANDLE);
}

/* BCRYPT_AES_CBC_ALG_HANDLE / BCRYPT_AES_ECB_ALG_HANDLE carry their mode. */
static void test_pseudo_handles(void)
{
    /* FIPS 197 Appendix C.1. */
    static const unsigned char fips_ct[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
                                              0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
    unsigned char secret[16];
    unsigned char pt[16];
    unsigned char ct[16];
    for (int i = 0; i < 16; ++i)
    {
        secret[i] = (unsigned char)i;
        pt[i] = (unsigned char)(i * 0x11);
    }
    HANDLE k = 0;
    ULONG used = 0;
    W2A_EXPECT(BCryptGenerateSymmetricKey((HANDLE)0x1B1, &k, 0, 0, secret, 16, 0) == STATUS_SUCCESS);
    W2A_EXPECT(BCryptEncrypt(k, pt, 16, 0, 0, 0, ct, 16, &used, 0) == STATUS_SUCCESS);
    W2A_EXPECT(memcmp(ct, fips_ct, 16) == 0);
    W2A_EXPECT(BCryptDestroyKey(k) == STATUS_SUCCESS || k == 0);

    for (int i = 0; i < 16; ++i)
        secret[i] = kKey[i];
    k = 0;
    W2A_EXPECT(BCryptGenerateSymmetricKey((HANDLE)0x1A1, &k, 0, 0, secret, 16, 0) == STATUS_SUCCESS);
    W2A_EXPECT(enc(k, 0, 0, ct) == STATUS_SUCCESS);
    W2A_EXPECT(memcmp(ct, kCbcCt, 16) == 0);
    W2A_EXPECT(BCryptDestroyKey(k) == STATUS_SUCCESS || k == 0);

    /* AES-GCM is not implemented, and a pseudo-handle has no settable property. */
    W2A_EXPECT(BCryptGenerateSymmetricKey((HANDLE)0x1E1, &k, 0, 0, secret, 16, 0) != STATUS_SUCCESS);
    static const wchar_t16 prop[] = {'C', 'h', 'a', 'i', 'n', 'i', 'n', 'g', 'M', 'o', 'd', 'e', 0};
    wchar_t16 mode[32];
    const ULONG mode_len = to_w("ChainingModeECB", mode, 32);
    W2A_EXPECT(BCryptSetProperty((HANDLE)0x1A1, prop, (unsigned char*)mode, mode_len, 0) != STATUS_SUCCESS);
}

int main(void)
{
    test_chaining_modes_and_flags();
    test_destroy_wipes_and_handles_are_generational();
    test_pseudo_handles();
    return w2a_finish("bcrypt_symmetric");
}
