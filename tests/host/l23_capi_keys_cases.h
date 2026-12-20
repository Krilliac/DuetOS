/* L23: shared CryptoAPI key / HMAC / AES cases, run once over the 64-bit
 * advapi32.c exports and once over the i386 advapi32_32.c exports. The
 * includer defines CAPI_H (the handle type of the DLL under test), the PROV
 * constant and the g_w2a_last_error recorder before including this file.
 * Expected vectors: RFC 2202 / RFC 4231 for HMAC; AES-CBC ciphertexts and the
 * CryptDeriveKey expansion were generated with Python hashlib / cryptography;
 * the KP_IV case is NIST SP 800-38A F.2.1 / F.2.2 (CBC-AES128). */

static void l23_unhex(const char* hex, unsigned char* out)
{
    for (size_t i = 0; hex[2 * i]; ++i)
    {
        unsigned int v = 0;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (unsigned char)v;
    }
}

static int l23_hex_eq(const unsigned char* got, size_t n, const char* want_hex)
{
    unsigned char want[64];
    if (strlen(want_hex) != 2 * n)
        return 0;
    l23_unhex(want_hex, want);
    return memcmp(got, want, n) == 0;
}

/* PLAINTEXTKEYBLOB: bType 8, bVersion 2, reserved 0, aiKeyAlg, dwKeySize, key. */
static unsigned l23_blob(unsigned char* blob, unsigned alg, const unsigned char* key, unsigned klen)
{
    blob[0] = 8;
    blob[1] = 2;
    blob[2] = blob[3] = 0;
    blob[4] = (unsigned char)alg;
    blob[5] = (unsigned char)(alg >> 8);
    blob[6] = blob[7] = 0;
    blob[8] = (unsigned char)klen;
    blob[9] = (unsigned char)(klen >> 8);
    blob[10] = blob[11] = 0;
    memcpy(blob + 12, key, klen);
    return 12 + klen;
}

static int l23_hmac(CAPI_H prov, unsigned hash_alg, const unsigned char* key, unsigned klen, const char* msg,
                    const char* want_hex, size_t want_len)
{
    unsigned char blob[12 + 256];
    const unsigned bl = l23_blob(blob, 0x6602u /* CALG_RC2 */, key, klen);
    CAPI_H hk = 0, hh = 0;
    if (!CryptImportKey(prov, blob, bl, 0, 0x0100u /* CRYPT_IPSEC_HMAC_KEY */, &hk))
        return 0;
    if (!CryptCreateHash(prov, 0x8009u /* CALG_HMAC */, hk, 0, &hh))
        return 0;
    /* Before HP_HMAC_INFO the hash is unusable. */
    if (CryptHashData(hh, (const unsigned char*)msg, (DWORD)strlen(msg), 0) ||
        g_w2a_last_error != DUET_CAPI_NTE_BAD_HASH_STATE)
        return 0;
    HMAC_INFO_T info;
    memset(&info, 0, sizeof(info));
    info.HashAlgid = hash_alg;
    if (!CryptSetHashParam(hh, 5 /* HP_HMAC_INFO */, (const unsigned char*)&info, 0))
        return 0;
    /* The HMAC outlives its key object. */
    if (!CryptDestroyKey(hk))
        return 0;
    if (!CryptHashData(hh, (const unsigned char*)msg, (DWORD)strlen(msg), 0))
        return 0;
    unsigned char got[32];
    DWORD len = sizeof(got);
    if (!CryptGetHashParam(hh, 2 /* HP_HASHVAL */, got, &len, 0) || len != want_len)
        return 0;
    const int ok = l23_hex_eq(got, len, want_hex);
    return CryptDestroyHash(hh) && ok;
}

static void test_hmac_vectors(CAPI_H prov)
{
    unsigned char k[131];
    memset(k, 0x0b, 20);
    W2A_EXPECT(l23_hmac(prov, 0x8003, k, 16, "Hi There", "9294727a3638bb1c13f48ef8158bfc9d", 16));
    W2A_EXPECT(l23_hmac(prov, 0x8004, k, 20, "Hi There", "b617318655057264e28bc0b6fb378c8ef146be00", 20));
    W2A_EXPECT(l23_hmac(prov, 0x800C, k, 20, "Hi There",
                        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", 32));
    const char* jefe_msg = "what do ya want for nothing?";
    W2A_EXPECT(
        l23_hmac(prov, 0x8003, (const unsigned char*)"Jefe", 4, jefe_msg, "750c783e6ab0b503eaa86e310a5db738", 16));
    W2A_EXPECT(l23_hmac(prov, 0x8004, (const unsigned char*)"Jefe", 4, jefe_msg,
                        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79", 20));
    W2A_EXPECT(l23_hmac(prov, 0x800C, (const unsigned char*)"Jefe", 4, jefe_msg,
                        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32));
    /* Keys longer than the 64-byte block are hashed first. */
    memset(k, 0xaa, sizeof(k));
    const char* big = "Test Using Larger Than Block-Size Key - Hash Key First";
    W2A_EXPECT(l23_hmac(prov, 0x8003, k, 80, big, "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd", 16));
    W2A_EXPECT(l23_hmac(prov, 0x8004, k, 80, big, "aa4ae5e15272d00e95705637ce8a3b55ed402112", 20));
    W2A_EXPECT(
        l23_hmac(prov, 0x800C, k, 131, big, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", 32));
}

static void test_hmac_errors(CAPI_H prov)
{
    unsigned char key[16], blob[12 + 256];
    memset(key, 0x42, sizeof(key));
    CAPI_H hk = 0, hh = 0, hmd5 = 0;

    /* CALG_HMAC needs a key; a hash handle is not a key. */
    W2A_EXPECT(!CryptCreateHash(prov, 0x8009, 0, 0, &hh) && g_w2a_last_error == DUET_CAPI_NTE_BAD_KEY);
    W2A_EXPECT(CryptCreateHash(prov, 0x8003, 0, 0, &hmd5));
    W2A_EXPECT(!CryptCreateHash(prov, 0x8009, hmd5, 0, &hh) && g_w2a_last_error == DUET_CAPI_NTE_BAD_KEY);
    /* Kind confusion: destroying a hash as a key (and a key as a hash) is refused and frees nothing. */
    W2A_EXPECT(!CryptDestroyKey(hmd5) && g_w2a_last_error == DUET_CAPI_NTE_BAD_KEY);
    unsigned bl = l23_blob(blob, 0x6602, key, 16);
    W2A_EXPECT(CryptImportKey(prov, blob, bl, 0, 0, &hk));
    W2A_EXPECT(!CryptDestroyHash(hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_HASH);
    unsigned char d[1] = {1};
    W2A_EXPECT(!CryptHashData(hk, d, 1, 0) && g_w2a_last_error == DUET_CAPI_NTE_BAD_HASH);
    W2A_EXPECT(CryptDestroyHash(hmd5));
    /* A destroyed key is stale; double destroy fails. */
    W2A_EXPECT(CryptDestroyKey(hk));
    W2A_EXPECT(!CryptDestroyKey(hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_KEY);

    /* HP_HMAC_INFO validation. */
    W2A_EXPECT(CryptImportKey(prov, blob, bl, 0, 0, &hk));
    W2A_EXPECT(CryptCreateHash(prov, 0x8009, hk, 0, &hh));
    HMAC_INFO_T info;
    memset(&info, 0, sizeof(info));
    info.HashAlgid = 0x8003;
    W2A_EXPECT(!CryptSetHashParam(hh, 2 /* HP_HASHVAL */, (const unsigned char*)&info, 0) &&
               g_w2a_last_error == DUET_CAPI_NTE_BAD_TYPE);
    /* A non-HMAC_INFO parameter must not read the buffer as an HMAC_INFO: a
     * 4-byte heap buffer would be an out-of-bounds read under ASan. */
    {
        unsigned char* tiny = (unsigned char*)malloc(4);
        W2A_EXPECT(tiny != 0);
        memset(tiny, 0, 4);
        W2A_EXPECT(!CryptSetHashParam(hh, 2 /* HP_HASHVAL */, tiny, 0) && g_w2a_last_error == DUET_CAPI_NTE_BAD_TYPE);
        free(tiny);
    }
    W2A_EXPECT(!CryptSetHashParam(hh, 5, 0, 0) && g_w2a_last_error == DUET_CAPI_ERROR_INVALID_PARAMETER);
    W2A_EXPECT(!CryptSetHashParam(hh, 5, (const unsigned char*)&info, 1) &&
               g_w2a_last_error == DUET_CAPI_NTE_BAD_FLAGS);
    info.HashAlgid = 0x8001; /* MD2: not supported */
    W2A_EXPECT(!CryptSetHashParam(hh, 5, (const unsigned char*)&info, 0) &&
               g_w2a_last_error == DUET_CAPI_NTE_BAD_ALGID);
    info.HashAlgid = 0x8003;
    static const unsigned char pad[1] = {0x36};
    info.pbInnerString = pad;
    info.cbInnerString = 1;
    W2A_EXPECT(!CryptSetHashParam(hh, 5, (const unsigned char*)&info, 0) && g_w2a_last_error == DUET_CAPI_NTE_BAD_DATA);
    info.cbInnerString = 0;
    info.pbInnerString = 0;
    W2A_EXPECT(CryptSetHashParam(hh, 5, (const unsigned char*)&info, 0));
    W2A_EXPECT(!CryptSetHashParam(hh, 5, (const unsigned char*)&info, 0) &&
               g_w2a_last_error == DUET_CAPI_NTE_BAD_HASH_STATE); /* set once */
    /* HP_HMAC_INFO on a plain hash is a type error. */
    W2A_EXPECT(CryptCreateHash(prov, 0x8004, 0, 0, &hmd5));
    W2A_EXPECT(!CryptSetHashParam(hmd5, 5, (const unsigned char*)&info, 0) &&
               g_w2a_last_error == DUET_CAPI_NTE_BAD_TYPE);
    W2A_EXPECT(CryptDestroyHash(hmd5));
    W2A_EXPECT(CryptDestroyHash(hh));
    W2A_EXPECT(CryptDestroyKey(hk));

    /* Import validation. */
    W2A_EXPECT(!CryptImportKey(prov, blob, bl, 0, 0x80, &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_FLAGS);
    W2A_EXPECT(!CryptImportKey(prov, blob, bl, (CAPI_H)1, 0, &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_KEY);
    W2A_EXPECT(!CryptImportKey(prov, blob, 8, 0, 0, &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_DATA);
    unsigned char bad[12 + 16];
    memcpy(bad, blob, bl);
    bad[0] = 6; /* PUBLICKEYBLOB */
    W2A_EXPECT(!CryptImportKey(prov, bad, bl, 0, 0, &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_TYPE && hk == 0);
    memcpy(bad, blob, bl);
    bad[1] = 3;
    W2A_EXPECT(!CryptImportKey(prov, bad, bl, 0, 0, &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_VER);
    memcpy(bad, blob, bl);
    bad[4] = 0x03;
    bad[5] = 0x80; /* a hash ALG_ID is not a key ALG_ID */
    W2A_EXPECT(!CryptImportKey(prov, bad, bl, 0, 0, &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_ALGID);
    memcpy(bad, blob, bl);
    bad[8] = 200; /* dwKeySize larger than the blob */
    W2A_EXPECT(!CryptImportKey(prov, bad, bl, 0, 0, &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_DATA);
    /* A 32-byte RC2 key needs CRYPT_IPSEC_HMAC_KEY. */
    unsigned char big[32];
    memset(big, 7, sizeof(big));
    bl = l23_blob(blob, 0x6602, big, 32);
    W2A_EXPECT(!CryptImportKey(prov, blob, bl, 0, 0, &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_DATA);
    W2A_EXPECT(CryptImportKey(prov, blob, bl, 0, 0x100, &hk));
    W2A_EXPECT(CryptDestroyKey(hk));
    /* A foreign provider handle is refused. */
    bl = l23_blob(blob, 0x6602, key, 16);
    W2A_EXPECT(!CryptImportKey((CAPI_H)0x1234, blob, bl, 0, 0, &hk) &&
               g_w2a_last_error == DUET_CAPI_ERROR_INVALID_HANDLE);
}

static int l23_aes_roundtrip(CAPI_H prov, CAPI_H hk, const char* want_hex, size_t want_len)
{
    const char* pt = "hello DuetOS AES CBC test message!!";
    const DWORD n = (DWORD)strlen(pt);
    unsigned char buf[64];
    memcpy(buf, pt, n);
    DWORD len = n;
    /* Size query, then a short buffer, then the real call. */
    if (!CryptEncrypt(hk, 0, 1, 0, 0, &len, 0) || len != want_len)
        return 0;
    len = n;
    if (CryptEncrypt(hk, 0, 1, 0, buf, &len, n) || g_w2a_last_error != DUET_CAPI_ERROR_MORE_DATA || len != want_len)
        return 0;
    len = n;
    if (!CryptEncrypt(hk, 0, 1, 0, buf, &len, sizeof(buf)) || len != want_len)
        return 0;
    if (want_hex && !l23_hex_eq(buf, len, want_hex))
        return 0;
    /* Final resets the chain, so the same key decrypts what it encrypted. */
    if (!CryptDecrypt(hk, 0, 1, 0, buf, &len) || len != n || memcmp(buf, pt, n) != 0)
        return 0;
    (void)prov;
    return 1;
}

static void test_aes(CAPI_H prov)
{
    unsigned char k128[16], k256[32], blob[12 + 32];
    for (unsigned i = 0; i < 32; ++i)
        k256[i] = (unsigned char)i;
    memcpy(k128, k256, 16);
    CAPI_H hk = 0;
    const char* want128 =
        "fe59445917688b7428e59f61c06320c036db692a037e7959ccd5f3e77c1a202eb3254bdac48c814cbdc8d6f7c3892bf4";
    const char* want256 =
        "aaa2559242faede64d4e8c4efe8f58de86dd8f54e433e06283e04bafd5f64fa3f12ab703d28b183648130b720f9a1f0a";
    unsigned bl = l23_blob(blob, 0x660E /* CALG_AES_128 */, k128, 16);
    W2A_EXPECT(CryptImportKey(prov, blob, bl, 0, 0, &hk));
    W2A_EXPECT(l23_aes_roundtrip(prov, hk, want128, 48));
    W2A_EXPECT(l23_aes_roundtrip(prov, hk, want128, 48)); /* reusable after Final */
    W2A_EXPECT(CryptDestroyKey(hk));
    bl = l23_blob(blob, 0x6610 /* CALG_AES_256 */, k256, 32);
    W2A_EXPECT(CryptImportKey(prov, blob, bl, 0, 0, &hk));
    W2A_EXPECT(l23_aes_roundtrip(prov, hk, want256, 48));

    /* Chained, non-final calls equal one Final call: 32 bytes now, 3 bytes + pad later. */
    unsigned char buf[64];
    const char* pt = "hello DuetOS AES CBC test message!!";
    memcpy(buf, pt, 35);
    DWORD len = 32;
    W2A_EXPECT(CryptEncrypt(hk, 0, 0, 0, buf, &len, 64) && len == 32);
    W2A_EXPECT(l23_hex_eq(buf, 32, "aaa2559242faede64d4e8c4efe8f58de86dd8f54e433e06283e04bafd5f64fa3"));
    len = 3;
    W2A_EXPECT(CryptEncrypt(hk, 0, 1, 0, buf + 32, &len, 32) && len == 16);
    W2A_EXPECT(l23_hex_eq(buf + 32, 16, "f12ab703d28b183648130b720f9a1f0a"));
    /* A length of 0xFFFFFFF0 with Final would wrap n + pad to 0, pass the
     * buffer check and write the padding out of bounds. Must fail closed, and
     * must not touch the buffer, in both size-query and data forms. */
    len = 0xFFFFFFF0u;
    W2A_EXPECT(!CryptEncrypt(hk, 0, 1, 0, 0, &len, 0) && g_w2a_last_error == DUET_CAPI_ERROR_INVALID_PARAMETER &&
               len == 0xFFFFFFF0u);
    len = 0xFFFFFFF0u;
    W2A_EXPECT(!CryptEncrypt(hk, 0, 1, 0, buf, &len, 64) && g_w2a_last_error == DUET_CAPI_ERROR_INVALID_PARAMETER &&
               len == 0xFFFFFFF0u);
    len = 0xFFFFFFFFu;
    W2A_EXPECT(!CryptEncrypt(hk, 0, 1, 0, buf, &len, 64) && g_w2a_last_error == DUET_CAPI_ERROR_INVALID_PARAMETER);
    /* Non-final input must be block-aligned. */
    len = 5;
    W2A_EXPECT(!CryptEncrypt(hk, 0, 0, 0, buf, &len, 64) && g_w2a_last_error == DUET_CAPI_NTE_BAD_DATA);
    /* Bad padding fails closed; flags and a hash argument are refused. */
    unsigned char ct[16];
    memset(ct, 0x5a, sizeof(ct));
    len = 16;
    W2A_EXPECT(!CryptDecrypt(hk, 0, 1, 0, ct, &len) && g_w2a_last_error == DUET_CAPI_NTE_BAD_DATA);
    len = 15;
    W2A_EXPECT(!CryptDecrypt(hk, 0, 1, 0, ct, &len) && g_w2a_last_error == DUET_CAPI_NTE_BAD_DATA);
    len = 16;
    W2A_EXPECT(!CryptDecrypt(hk, 0, 1, 0x40 /* CRYPT_OAEP */, ct, &len) && g_w2a_last_error == DUET_CAPI_NTE_BAD_FLAGS);
    W2A_EXPECT(!CryptDecrypt(hk, (CAPI_H)0x1234, 1, 0, ct, &len) && g_w2a_last_error == DUET_CAPI_NTE_BAD_HASH);
    W2A_EXPECT(!CryptDecrypt((CAPI_H)0x1234, 0, 1, 0, ct, &len) && g_w2a_last_error == DUET_CAPI_NTE_BAD_KEY);
    W2A_EXPECT(CryptDestroyKey(hk));
    W2A_EXPECT(!CryptEncrypt(hk, 0, 1, 0, buf, &len, 64) && g_w2a_last_error == DUET_CAPI_NTE_BAD_KEY); /* stale */

    /* Legacy ciphers import (HMAC keys) but never encrypt. */
    unsigned char k5[5] = {1, 2, 3, 4, 5};
    bl = l23_blob(blob, 0x6801 /* CALG_RC4 */, k5, 5);
    W2A_EXPECT(CryptImportKey(prov, blob, bl, 0, 0, &hk));
    len = 16;
    memset(buf, 0, sizeof(buf));
    W2A_EXPECT(!CryptEncrypt(hk, 0, 1, 0, buf, &len, 64) && g_w2a_last_error == DUET_CAPI_NTE_BAD_ALGID);
    W2A_EXPECT(CryptDestroyKey(hk));
    /* AES key size must match the ALG_ID. */
    bl = l23_blob(blob, 0x660E, k256, 32);
    W2A_EXPECT(!CryptImportKey(prov, blob, bl, 0, 0, &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_DATA);
}

static void test_gen_derive(CAPI_H prov)
{
    CAPI_H hk = 0, hh = 0;
    /* CryptGenKey: AES only, flags validated, handles are real keys. */
    W2A_EXPECT(CryptGenKey(prov, 0x660E, 0, &hk));
    W2A_EXPECT(l23_aes_roundtrip(prov, hk, 0, 48));
    W2A_EXPECT(CryptDestroyKey(hk));
    W2A_EXPECT(CryptGenKey(prov, 0x6610, (256u << 16) | 1u, &hk));
    W2A_EXPECT(CryptDestroyKey(hk));
    W2A_EXPECT(!CryptGenKey(prov, 0x6610, (128u << 16), &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_FLAGS && hk == 0);
    W2A_EXPECT(!CryptGenKey(prov, 0x6602 /* RC2 */, 0, &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_ALGID);
    W2A_EXPECT(!CryptGenKey(prov, 0x6801 /* RC4 */, 0, &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_ALGID);
    W2A_EXPECT(!CryptGenKey(prov, 0x6601 /* DES */, 0, &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_ALGID);
    W2A_EXPECT(!CryptGenKey(prov, 0x660F /* AES-192 */, 0, &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_ALGID);
    W2A_EXPECT(!CryptGenKey((CAPI_H)0x1234, 0x660E, 0, &hk) && g_w2a_last_error == DUET_CAPI_ERROR_INVALID_HANDLE);

    /* CryptDeriveKey. */
    const unsigned char* pw = (const unsigned char*)"password";
    W2A_EXPECT(CryptCreateHash(prov, 0x8004, 0, 0, &hh) && CryptHashData(hh, pw, 8, 0));
    W2A_EXPECT(CryptDeriveKey(prov, 0x660E, hh, 0, &hk));
    W2A_EXPECT(l23_aes_roundtrip(
        prov, hk, "37342c2c958d3bbf3bf6c02efa7054ef27735fd659502157acb83c580ebb0d1ef63605bf7a068717d67461404478dd40",
        48));
    W2A_EXPECT(CryptDestroyKey(hk));
    /* SHA-1 (20 bytes) is shorter than an AES-256 key: the 0x36 / 0x5C expansion. */
    W2A_EXPECT(CryptDeriveKey(prov, 0x6610, hh, 0, &hk));
    W2A_EXPECT(l23_aes_roundtrip(
        prov, hk, "452b38616baf7c5f3b7f1c81ee9f5b471b5a2eadb7f70d79d15bb9b333af30abdcd20ee2bdcb8fd08e62ec007ece5fdd",
        48));
    W2A_EXPECT(CryptDestroyKey(hk));
    /* CryptDeriveKey completes the base hash (Windows: NTE_BAD_HASH_STATE on a
     * later CryptHashData, HP_HASHVAL still readable). */
    unsigned char dg[20];
    DWORD dl = 20;
    W2A_EXPECT(!CryptHashData(hh, pw, 8, 0) && g_w2a_last_error == DUET_CAPI_NTE_BAD_HASH_STATE);
    W2A_EXPECT(CryptGetHashParam(hh, 2, dg, &dl, 0) && dl == 20);
    W2A_EXPECT(l23_hex_eq(dg, 20, "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"));
    /* A finished hash derives from its fixed digest. */
    W2A_EXPECT(CryptDeriveKey(prov, 0x660E, hh, 0, &hk));
    W2A_EXPECT(CryptDestroyKey(hk));
    W2A_EXPECT(CryptDestroyHash(hh));
    /* SHA-256 is SHA-2: the leading digest bytes, no expansion (Windows vectors). */
    W2A_EXPECT(CryptCreateHash(prov, 0x800C, 0, 0, &hh) && CryptHashData(hh, pw, 8, 0));
    W2A_EXPECT(CryptDeriveKey(prov, 0x660E, hh, 0, &hk));
    W2A_EXPECT(l23_aes_roundtrip(
        prov, hk, "e47956323614c100e61143c3998ea56773a92cc3607ec1b74280395f6a9e20e0a26a4b8764930573b734785f7ec1bf1b",
        48));
    W2A_EXPECT(CryptDestroyKey(hk));
    W2A_EXPECT(CryptDeriveKey(prov, 0x6610, hh, 0, &hk));
    W2A_EXPECT(l23_aes_roundtrip(
        prov, hk, "657ec67fa9b14ab63366cb8007f92f4eb7d96da5271542d2ab79dd96ce0883218f95f405fecfcfe817a23668d92ade0d",
        48));
    W2A_EXPECT(CryptDestroyKey(hk));
    W2A_EXPECT(CryptDestroyHash(hh));
    W2A_EXPECT(CryptCreateHash(prov, 0x8003, 0, 0, &hh) && CryptHashData(hh, pw, 8, 0));
    /* MD5 -> AES-128 expands too (16-byte digest, 16-byte key): Windows value. */
    W2A_EXPECT(CryptDeriveKey(prov, 0x660E, hh, 0, &hk));
    W2A_EXPECT(l23_aes_roundtrip(
        prov, hk, "f5871a84ff53a63a6e0ccd5bfeef08e4c7290168f3a3499434d163f39455f109ea355e5ae9f1a6b041fe22b3241c0355",
        48));
    W2A_EXPECT(CryptDestroyKey(hk));
    W2A_EXPECT(CryptDeriveKey(prov, 0x6610, hh, 0, &hk));
    W2A_EXPECT(l23_aes_roundtrip(
        prov, hk, "f052d5cdf66a221fe74301aa620ce2141ecf60d86bea6376e383ec3765c3760bf1c96100103cb1ec914a924e0f53ba39",
        48));
    W2A_EXPECT(CryptDestroyKey(hk));
    W2A_EXPECT(!CryptDeriveKey(prov, 0x6801, hh, 0, &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_ALGID);
    W2A_EXPECT(!CryptDeriveKey(prov, 0x660E, (CAPI_H)0x1234, 0, &hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_HASH);
    W2A_EXPECT(CryptDestroyHash(hh));
}

/* A destroyed key's slot is wiped (raw key bytes, schedule and IV), and a key
 * handle is invalid once its slot is recreated as a hash. */
static void test_key_wipe(CAPI_H prov)
{
    unsigned char k[16], blob[12 + 16];
    memset(k, 0xC3, sizeof(k));
    const unsigned bl = l23_blob(blob, 0x660E, k, 16);
    CAPI_H hk = 0;
    W2A_EXPECT(CryptImportKey(prov, blob, bl, 0, 0, &hk));
    unsigned slot = 0, gen = 0;
    W2A_EXPECT(duet_capi_decode((unsigned long long)(unsigned long)hk, &slot, &gen));
    const DuetCapiHash* st = &g_duet_capi_hashes[slot];
    W2A_EXPECT(st->key[0] == 0xC3 && st->key_len == 16 && st->aes_rounds == 10);
    W2A_EXPECT(CryptDestroyKey(hk));
    int clean = 1;
    for (unsigned i = 0; i < sizeof(st->key); ++i)
        clean &= st->key[i] == 0;
    for (unsigned i = 0; i < sizeof(st->rk); ++i)
        clean &= st->rk[i] == 0;
    W2A_EXPECT(clean && st->key_len == 0 && st->aes_rounds == 0);
    CAPI_H hh = 0;
    W2A_EXPECT(CryptCreateHash(prov, 0x8003, 0, 0, &hh));
    W2A_EXPECT(!CryptDestroyKey(hk) && g_w2a_last_error == DUET_CAPI_NTE_BAD_KEY); /* stale handle */
    W2A_EXPECT(CryptDestroyHash(hh));

    /* An HMAC's raw key is wiped once the digest is read. */
    CAPI_H hm = 0;
    W2A_EXPECT(CryptImportKey(prov, blob, bl, 0, 0, &hk));
    W2A_EXPECT(CryptCreateHash(prov, 0x8009, hk, 0, &hm));
    HMAC_INFO_T info;
    memset(&info, 0, sizeof(info));
    info.HashAlgid = 0x800C;
    W2A_EXPECT(CryptSetHashParam(hm, 5, (const unsigned char*)&info, 0));
    unsigned mslot = 0;
    W2A_EXPECT(duet_capi_decode((unsigned long long)(unsigned long)hm, &mslot, &gen));
    unsigned char out[32];
    DWORD ol = 32;
    W2A_EXPECT(CryptGetHashParam(hm, 2, out, &ol, 0));
    clean = 1;
    for (unsigned i = 0; i < sizeof(g_duet_capi_hashes[0].key); ++i)
        clean &= g_duet_capi_hashes[mslot].key[i] == 0;
    W2A_EXPECT(clean);
    W2A_EXPECT(CryptDestroyHash(hm));
    W2A_EXPECT(CryptDestroyKey(hk));
}

/* CryptSetKeyParam: KP_IV drives the CBC chain (NIST SP 800-38A F.2.1 / F.2.2),
 * Final returns the chain to that IV, and everything this core cannot honour
 * fails with a last error instead of silently encrypting under IV 0. */
static void test_set_key_param(CAPI_H prov)
{
    unsigned char key[16], iv[16], blob[12 + 16], buf[48], pt[32];
    l23_unhex("2b7e151628aed2a6abf7158809cf4f3c", key);
    l23_unhex("000102030405060708090a0b0c0d0e0f", iv);
    l23_unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51", pt);
    const char* ct_hex = "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2";
    unsigned bl = l23_blob(blob, 0x660E /* CALG_AES_128 */, key, 16);
    CAPI_H hk = 0;
    W2A_EXPECT(CryptImportKey(prov, blob, bl, 0, 0, &hk));

    /* Default IV is zero: block 1 differs from the NIST ciphertext. */
    memcpy(buf, pt, 32);
    DWORD len = 16;
    W2A_EXPECT(CryptEncrypt(hk, 0, 0, 0, buf, &len, sizeof(buf)) && len == 16);
    W2A_EXPECT(!l23_hex_eq(buf, 16, "7649abac8119b246cee98e9b12e9197d"));

    /* KP_IV restarts the chain from the new IV, mid-stream state discarded. */
    W2A_EXPECT(CryptSetKeyParam(hk, 1 /* KP_IV */, iv, 0));
    memcpy(buf, pt, 32);
    len = 32;
    W2A_EXPECT(CryptEncrypt(hk, 0, 0, 0, buf, &len, sizeof(buf)) && len == 32);
    W2A_EXPECT(l23_hex_eq(buf, 32, ct_hex));
    /* Final (an empty last chunk: one pad block) returns the chain to KP_IV,
     * not to zero: the next message starts with the NIST block again. */
    len = 0;
    W2A_EXPECT(CryptEncrypt(hk, 0, 1, 0, buf + 32, &len, 16) && len == 16);
    memcpy(buf, pt, 16);
    len = 16;
    W2A_EXPECT(CryptEncrypt(hk, 0, 0, 0, buf, &len, sizeof(buf)) && len == 16);
    W2A_EXPECT(l23_hex_eq(buf, 16, "7649abac8119b246cee98e9b12e9197d"));
    /* Decrypt under the same IV (set again to drop the open chain). */
    W2A_EXPECT(CryptSetKeyParam(hk, 1, iv, 0));
    l23_unhex(ct_hex, buf);
    len = 32;
    W2A_EXPECT(CryptDecrypt(hk, 0, 0, 0, buf, &len) && len == 32 && memcmp(buf, pt, 32) == 0);
    /* A whole padded message round-trips under the IV and differs from IV 0. */
    W2A_EXPECT(CryptSetKeyParam(hk, 1, iv, 0));
    W2A_EXPECT(l23_aes_roundtrip(prov, hk, 0, 48));
    memcpy(buf, "hello DuetOS AES CBC test message!!", 35);
    len = 35;
    W2A_EXPECT(CryptEncrypt(hk, 0, 1, 0, buf, &len, sizeof(buf)) && len == 48);
    W2A_EXPECT(!l23_hex_eq(buf, 16, "fe59445917688b7428e59f61c06320c0"));

    /* The mode and padding this core runs are accepted; nothing else is. */
    unsigned char dw[4] = {1, 0, 0, 0};
    W2A_EXPECT(CryptSetKeyParam(hk, 4 /* KP_MODE */, dw, 0));    /* CRYPT_MODE_CBC */
    W2A_EXPECT(CryptSetKeyParam(hk, 3 /* KP_PADDING */, dw, 0)); /* PKCS5_PADDING */
    /* 2 is CRYPT_MODE_ECB as a mode and RANDOM_PADDING as a padding. */
    dw[0] = 2;
    W2A_EXPECT(!CryptSetKeyParam(hk, 4, dw, 0) && g_w2a_last_error == DUET_CAPI_NTE_BAD_DATA);
    W2A_EXPECT(!CryptSetKeyParam(hk, 3, dw, 0) && g_w2a_last_error == DUET_CAPI_NTE_BAD_DATA);
    W2A_EXPECT(!CryptSetKeyParam(hk, 2 /* KP_SALT */, iv, 0) && g_w2a_last_error == DUET_CAPI_NTE_BAD_TYPE);
    W2A_EXPECT(!CryptSetKeyParam(hk, 1, iv, 1) && g_w2a_last_error == DUET_CAPI_NTE_BAD_FLAGS);
    W2A_EXPECT(!CryptSetKeyParam(hk, 1, 0, 0) && g_w2a_last_error == DUET_CAPI_ERROR_INVALID_PARAMETER);
    W2A_EXPECT(!CryptSetKeyParam(0, 1, iv, 0) && g_w2a_last_error == DUET_CAPI_ERROR_INVALID_PARAMETER);
    /* A refused call leaves the IV alone. */
    memcpy(buf, pt, 16);
    len = 16;
    W2A_EXPECT(CryptEncrypt(hk, 0, 0, 0, buf, &len, sizeof(buf)) && len == 16);
    W2A_EXPECT(l23_hex_eq(buf, 16, "7649abac8119b246cee98e9b12e9197d"));

    /* Wrong kind, non-cipher key, stale handle; the IV is wiped on destroy. */
    CAPI_H hh = 0;
    W2A_EXPECT(CryptCreateHash(prov, 0x8003 /* CALG_MD5 */, 0, 0, &hh));
    W2A_EXPECT(!CryptSetKeyParam(hh, 1, iv, 0) && g_w2a_last_error == DUET_CAPI_NTE_BAD_KEY);
    W2A_EXPECT(CryptDestroyHash(hh));
    unsigned slot = 0, gen = 0;
    W2A_EXPECT(duet_capi_decode((unsigned long long)(unsigned long)hk, &slot, &gen));
    const DuetCapiHash* st = &g_duet_capi_hashes[slot];
    W2A_EXPECT(memcmp(st->iv0, iv, 16) == 0);
    W2A_EXPECT(CryptDestroyKey(hk));
    int clean = 1;
    for (unsigned i = 0; i < 16; ++i)
        clean &= st->iv0[i] == 0 && st->iv[i] == 0;
    W2A_EXPECT(clean);
    W2A_EXPECT(!CryptSetKeyParam(hk, 1, iv, 0) && g_w2a_last_error == DUET_CAPI_NTE_BAD_KEY);
    unsigned char k5[5] = {1, 2, 3, 4, 5};
    bl = l23_blob(blob, 0x6801 /* CALG_RC4 */, k5, 5);
    W2A_EXPECT(CryptImportKey(prov, blob, bl, 0, 0, &hk));
    W2A_EXPECT(!CryptSetKeyParam(hk, 1, iv, 0) && g_w2a_last_error == DUET_CAPI_NTE_BAD_ALGID);
    W2A_EXPECT(CryptDestroyKey(hk));
    /* A new key in the reused slot starts from the zero IV again. */
    bl = l23_blob(blob, 0x660E, key, 16);
    W2A_EXPECT(CryptImportKey(prov, blob, bl, 0, 0, &hk));
    memcpy(buf, pt, 16);
    len = 16;
    W2A_EXPECT(CryptEncrypt(hk, 0, 0, 0, buf, &len, sizeof(buf)) && len == 16);
    W2A_EXPECT(!l23_hex_eq(buf, 16, "7649abac8119b246cee98e9b12e9197d"));
    W2A_EXPECT(CryptDestroyKey(hk));
}

static void l23_capi_keys_run(CAPI_H prov)
{
    test_hmac_vectors(prov);
    test_hmac_errors(prov);
    test_aes(prov);
    test_set_key_param(prov);
    test_gen_derive(prov);
    test_key_wipe(prov);
}
