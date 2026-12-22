/* bcrypt deep-pass fixes:
 *   E-S11: BCRYPT_ALG_HANDLE_HMAC_FLAG + the BCryptCreateHash secret produce
 *          a real RFC 2104 HMAC, checked against RFC 4231 (HMAC-SHA-256/384/
 *          512) and RFC 2202 (HMAC-SHA-1/MD5) vectors. A secret on a plain
 *          hash provider, and the HMAC flag on a non-hash algorithm, are
 *          refused instead of silently returning an unkeyed digest.
 *   E-S10 sibling: BCryptGenRandom's kernel path is chunked to the 1 MiB
 *          per-call cap instead of failing every request above it.
 *   Review cycle 1: hash handles carry a slot generation, Finish leaves the
 *          object allocated (finished) until Destroy, so a stale handle can
 *          never destroy another caller's reused slot; BCRYPT_HASH_REUSABLE_
 *          FLAG restarts the object; cbOutput must equal the digest size;
 *          unknown algorithms are refused instead of yielding a zero digest.
 *   win32-rng-one-kernel-source: every byte comes from the kernel, and the
 *          handle / buffer / flag rules of BCryptGenRandom.
 * Includes the shipping bcrypt.c with its SYS_RANDOM_BYTES wrapper replaced
 * (DUETOS_BCRYPT_HOST_TEST). */
#include "w2a_c_check.h"

#include <stdlib.h>

#define DUETOS_BCRYPT_HOST_TEST 1
static long long bcrypt_random_bytes(unsigned char* buf, unsigned long long len)
{
    return w2a_mock_random_bytes(buf, len);
}
/* A CPU generator that is stuck at all-ones and still reports success. A DLL
 * that reads RDRAND itself (instead of asking the kernel, which checks the
 * source) returns it as random data. */
__attribute__((unused)) static int has_rdrand(void)
{
    return 1;
}
__attribute__((unused)) static int rdrand_u64(unsigned long long* out)
{
    *out = ~0ULL;
    return 1;
}
#define __declspec(x)
#include "../../userland/libs/bcrypt/bcrypt.c"
#undef __declspec

static const wchar_t16 kSha256[] = {'S', 'H', 'A', '2', '5', '6', 0};
static const wchar_t16 kSha384[] = {'S', 'H', 'A', '3', '8', '4', 0};
static const wchar_t16 kSha512[] = {'S', 'H', 'A', '5', '1', '2', 0};
static const wchar_t16 kSha1[] = {'S', 'H', 'A', '1', 0};
static const wchar_t16 kMd5[] = {'M', 'D', '5', 0};
static const wchar_t16 kAes[] = {'A', 'E', 'S', 0};

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    return c - 'a' + 10;
}

static unsigned int unhex(const char* hex, unsigned char* out)
{
    unsigned int n = 0;
    for (; hex[2 * n] != 0; ++n)
        out[n] = (unsigned char)((hex_nibble(hex[2 * n]) << 4) | hex_nibble(hex[2 * n + 1]));
    return n;
}

/* Run one HMAC through the public CNG surface and compare with `hex`. */
static int hmac_matches(const wchar_t16* alg_name, const unsigned char* key, unsigned int key_len, const char* msg,
                        const char* hex)
{
    HANDLE alg = 0;
    if (BCryptOpenAlgorithmProvider(&alg, alg_name, (const wchar_t16*)0, BCRYPT_ALG_HANDLE_HMAC_FLAG) != STATUS_SUCCESS)
        return 0;
    HANDLE h = 0;
    unsigned char keybuf[256];
    memcpy(keybuf, key, key_len);
    if (BCryptCreateHash(alg, &h, (unsigned char*)0, 0, keybuf, key_len, 0) != STATUS_SUCCESS)
        return 0;
    /* Feed the message in two pieces to cover streaming. */
    const unsigned int mlen = (unsigned int)strlen(msg);
    const unsigned int split = mlen / 3u;
    if (BCryptHashData(h, (unsigned char*)msg, split, 0) != STATUS_SUCCESS)
        return 0;
    if (BCryptHashData(h, (unsigned char*)msg + split, mlen - split, 0) != STATUS_SUCCESS)
        return 0;
    unsigned char want[64];
    const unsigned int want_len = unhex(hex, want);
    unsigned char got[64];
    memset(got, 0, sizeof(got));
    if (BCryptFinishHash(h, got, want_len, 0) != STATUS_SUCCESS)
        return 0;
    if (BCryptDestroyHash(h) != STATUS_SUCCESS)
        return 0;
    (void)BCryptCloseAlgorithmProvider(alg, 0);
    return memcmp(got, want, want_len) == 0;
}

static void test_rfc4231_vectors(void)
{
    unsigned char k0b[20];
    memset(k0b, 0x0b, sizeof(k0b));
    unsigned char kaa[131];
    memset(kaa, 0xaa, sizeof(kaa));
    const unsigned char jefe[] = {'J', 'e', 'f', 'e'};
    static const char kLargeKeyMsg[] = "Test Using Larger Than Block-Size Key - Hash Key First";

    /* RFC 4231 test case 1 */
    W2A_EXPECT(
        hmac_matches(kSha256, k0b, 20, "Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
    W2A_EXPECT(hmac_matches(kSha384, k0b, 20, "Hi There",
                            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c"
                            "faea9ea9076ede7f4af152e8b2fa9cb6"));
    W2A_EXPECT(hmac_matches(kSha512, k0b, 20, "Hi There",
                            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
                            "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"));
    /* RFC 4231 test case 2 */
    W2A_EXPECT(hmac_matches(kSha256, jefe, 4, "what do ya want for nothing?",
                            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    /* RFC 4231 test case 6 (key longer than the block: hashed first) */
    W2A_EXPECT(hmac_matches(kSha256, kaa, 131, kLargeKeyMsg,
                            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
    W2A_EXPECT(hmac_matches(kSha512, kaa, 131, kLargeKeyMsg,
                            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352"
                            "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"));
    /* RFC 2202 test case 1 */
    W2A_EXPECT(hmac_matches(kSha1, k0b, 20, "Hi There", "b617318655057264e28bc0b6fb378c8ef146be00"));
    W2A_EXPECT(hmac_matches(kMd5, k0b, 16, "Hi There", "9294727a3638bb1c13f48ef8158bfc9d"));
}

static void test_plain_hash_unchanged_and_secret_refused(void)
{
    HANDLE alg = 0;
    W2A_EXPECT(BCryptOpenAlgorithmProvider(&alg, kSha256, (const wchar_t16*)0, 0) == STATUS_SUCCESS);
    HANDLE h = 0;
    W2A_EXPECT(BCryptCreateHash(alg, &h, (unsigned char*)0, 0, (unsigned char*)0, 0, 0) == STATUS_SUCCESS);
    W2A_EXPECT(BCryptHashData(h, (unsigned char*)"Hi There", 8, 0) == STATUS_SUCCESS);
    unsigned char got[32];
    unsigned char want[32];
    W2A_EXPECT(BCryptFinishHash(h, got, sizeof(got), 0) == STATUS_SUCCESS);
    unhex("cc6d5896d770101ef0280c943a2d3c3f24cd5b11464a5186daf7a238477162ac", want);
    W2A_EXPECT(memcmp(got, want, sizeof(want)) == 0);
    W2A_EXPECT(BCryptDestroyHash(h) == STATUS_SUCCESS);

    /* A secret on a non-HMAC provider would yield an unkeyed "MAC". */
    unsigned char key[4] = {1, 2, 3, 4};
    h = 0;
    W2A_EXPECT(BCryptCreateHash(alg, &h, (unsigned char*)0, 0, key, sizeof(key), 0) != STATUS_SUCCESS);

    /* HMAC over a non-hash algorithm is not supported. */
    HANDLE aes = (HANDLE)1;
    W2A_EXPECT(BCryptOpenAlgorithmProvider(&aes, kAes, (const wchar_t16*)0, BCRYPT_ALG_HANDLE_HMAC_FLAG) ==
               STATUS_NOT_SUPPORTED);
    W2A_EXPECT(aes == (HANDLE)0);

    /* The HMAC provider still reports the underlying digest length. */
    HANDLE hm = 0;
    W2A_EXPECT(BCryptOpenAlgorithmProvider(&hm, kSha384, (const wchar_t16*)0, BCRYPT_ALG_HANDLE_HMAC_FLAG) ==
               STATUS_SUCCESS);
    static const wchar_t16 kDigestLen[] = {'H', 'a', 's', 'h', 'D', 'i', 'g', 'e', 's',
                                           't', 'L', 'e', 'n', 'g', 't', 'h', 0};
    unsigned char out[4] = {0, 0, 0, 0};
    ULONG rl = 0;
    W2A_EXPECT(BCryptGetProperty(hm, kDigestLen, out, sizeof(out), &rl, 0) == STATUS_SUCCESS);
    W2A_EXPECT(out[0] == 48 && out[1] == 0);
}

static void test_finish_then_destroy_lifecycle(void)
{
    HANDLE alg = 0;
    W2A_EXPECT(BCryptOpenAlgorithmProvider(&alg, kSha256, (const wchar_t16*)0, BCRYPT_ALG_HANDLE_HMAC_FLAG) ==
               STATUS_SUCCESS);
    unsigned char key[8] = {9, 9, 9, 9, 9, 9, 9, 9};
    HANDLE h = 0;
    W2A_EXPECT(BCryptCreateHash(alg, &h, (unsigned char*)0, 0, key, sizeof(key), 0) == STATUS_SUCCESS);
    unsigned int slot = 0;
    HashKind kind = HK_NONE;
    W2A_EXPECT(decode_hash_handle(h, &slot, &kind) == 1);
    unsigned char out[32];
    W2A_EXPECT(BCryptFinishHash(h, out, sizeof(out), 0) == STATUS_SUCCESS);
    /* Finished, not freed: the slot cannot be handed to anyone else yet,
     * and the object refuses further use. */
    W2A_EXPECT(g_hash_slots[slot].in_use == 1);
    /* One-shot object: the HMAC key is gone as soon as Finish returns. */
    int key_wiped = 1;
    for (unsigned int i = 0; i < sizeof(g_hash_slots[slot].opad_key); ++i)
        key_wiped &= g_hash_slots[slot].opad_key[i] == 0;
    W2A_EXPECT(key_wiped);
    W2A_EXPECT(BCryptHashData(h, out, 4, 0) == STATUS_INVALID_HANDLE);
    W2A_EXPECT(BCryptFinishHash(h, out, sizeof(out), 0) == STATUS_INVALID_HANDLE);
    W2A_EXPECT(BCryptDestroyHash(h) == STATUS_SUCCESS);
    int all_zero = 1;
    for (unsigned int i = 0; i < sizeof(g_hash_slots[slot].opad_key); ++i)
        all_zero &= g_hash_slots[slot].opad_key[i] == 0;
    W2A_EXPECT(all_zero);
    W2A_EXPECT(g_hash_slots[slot].in_use == 0);

    /* Another caller reuses the slot; the first caller's stale handle must
     * neither destroy nor feed it. */
    HANDLE h2 = 0;
    W2A_EXPECT(BCryptCreateHash(alg, &h2, (unsigned char*)0, 0, key, sizeof(key), 0) == STATUS_SUCCESS);
    unsigned int slot2 = 99;
    W2A_EXPECT(decode_hash_handle(h2, &slot2, &kind) == 1);
    W2A_EXPECT(slot2 == slot);
    W2A_EXPECT(h2 != h);
    W2A_EXPECT(BCryptDestroyHash(h) == STATUS_INVALID_HANDLE);
    W2A_EXPECT(BCryptHashData(h, out, 4, 0) == STATUS_INVALID_HANDLE);
    /* Nor may it read the reused slot's properties. */
    static const wchar_t16 kDigestLen[] = {'H', 'a', 's', 'h', 'D', 'i', 'g', 'e', 's',
                                           't', 'L', 'e', 'n', 'g', 't', 'h', 0};
    unsigned char prop[4] = {0};
    ULONG got_len = 0;
    W2A_EXPECT(BCryptGetProperty(h, kDigestLen, prop, sizeof(prop), &got_len, 0) != STATUS_SUCCESS);
    W2A_EXPECT(BCryptGetProperty(h2, kDigestLen, prop, sizeof(prop), &got_len, 0) == STATUS_SUCCESS);
    W2A_EXPECT(got_len == 4 && prop[0] == 32);
    W2A_EXPECT(g_hash_slots[slot].in_use == 1);
    W2A_EXPECT(g_hash_slots[slot].hmac == 1);
    W2A_EXPECT(BCryptHashData(h2, (unsigned char*)"Hi There", 8, 0) == STATUS_SUCCESS);
    W2A_EXPECT(BCryptFinishHash(h2, out, sizeof(out), 0) == STATUS_SUCCESS);
    W2A_EXPECT(BCryptDestroyHash(h2) == STATUS_SUCCESS);
}

static void test_output_size_and_reusable(void)
{
    HANDLE alg = 0;
    W2A_EXPECT(BCryptOpenAlgorithmProvider(&alg, kSha256, (const wchar_t16*)0, 0) == STATUS_SUCCESS);
    HANDLE h = 0;
    W2A_EXPECT(BCryptCreateHash(alg, &h, (unsigned char*)0, 0, (unsigned char*)0, 0, 0) == STATUS_SUCCESS);
    unsigned char out[64];
    W2A_EXPECT(BCryptFinishHash(h, out, 16, 0) == STATUS_INVALID_PARAMETER); /* would truncate */
    W2A_EXPECT(BCryptFinishHash(h, out, 64, 0) == STATUS_INVALID_PARAMETER);
    W2A_EXPECT(BCryptFinishHash(h, out, 32, 0) == STATUS_SUCCESS);
    W2A_EXPECT(BCryptDestroyHash(h) == STATUS_SUCCESS);

    /* Reusable HMAC: after Finish the object restarts keyed, so the same
     * input gives the same MAC twice. */
    unsigned char k0b[20];
    memset(k0b, 0x0b, sizeof(k0b));
    HANDLE hm = 0;
    W2A_EXPECT(BCryptOpenAlgorithmProvider(&hm, kSha256, (const wchar_t16*)0, BCRYPT_ALG_HANDLE_HMAC_FLAG) ==
               STATUS_SUCCESS);
    W2A_EXPECT(BCryptCreateHash(hm, &h, (unsigned char*)0, 0, k0b, sizeof(k0b), 0x20 /* REUSABLE */) == STATUS_SUCCESS);
    unsigned char want[32];
    unhex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", want);
    for (int round = 0; round < 2; ++round)
    {
        W2A_EXPECT(BCryptHashData(h, (unsigned char*)"Hi There", 8, 0) == STATUS_SUCCESS);
        memset(out, 0, sizeof(out));
        W2A_EXPECT(BCryptFinishHash(h, out, 32, 0) == STATUS_SUCCESS);
        W2A_EXPECT(memcmp(out, want, 32) == 0);
    }
    W2A_EXPECT(BCryptDestroyHash(h) == STATUS_SUCCESS);
    W2A_EXPECT(BCryptCreateHash(hm, &h, (unsigned char*)0, 0, k0b, sizeof(k0b), 0x40) == STATUS_INVALID_PARAMETER);
}

static void test_unknown_algorithm_refused(void)
{
    static const wchar_t16 kBogus[] = {'S', 'H', 'A', '9', '9', '9', 0};
    static const wchar_t16 kRng[] = {'R', 'N', 'G', 0};
    HANDLE alg = (HANDLE)1;
    W2A_EXPECT(BCryptOpenAlgorithmProvider(&alg, kBogus, (const wchar_t16*)0, 0) == STATUS_NOT_FOUND);
    W2A_EXPECT(alg == (HANDLE)0);
    HANDLE h = (HANDLE)1;
    W2A_EXPECT(BCryptCreateHash((HANDLE)0x2000, &h, (unsigned char*)0, 0, (unsigned char*)0, 0, 0) ==
               STATUS_NOT_SUPPORTED);
    W2A_EXPECT(h == (HANDLE)0);
    HANDLE aes = 0;
    W2A_EXPECT(BCryptOpenAlgorithmProvider(&aes, kAes, (const wchar_t16*)0, 0) == STATUS_SUCCESS);
    W2A_EXPECT(BCryptCreateHash(aes, &h, (unsigned char*)0, 0, (unsigned char*)0, 0, 0) == STATUS_NOT_SUPPORTED);
    unsigned char out[32];
    W2A_EXPECT(BCryptHashData((HANDLE)0x3000, out, 4, 0) != STATUS_SUCCESS);
    W2A_EXPECT(BCryptFinishHash((HANDLE)0x3000, out, sizeof(out), 0) != STATUS_SUCCESS);
    /* The RNG provider is real: BCryptGenRandom works with its handle. */
    HANDLE rng = 0;
    W2A_EXPECT(BCryptOpenAlgorithmProvider(&rng, kRng, (const wchar_t16*)0, 0) == STATUS_SUCCESS);
    w2a_rng_reset();
    W2A_EXPECT(BCryptGenRandom(rng, out, 16, 0) == STATUS_SUCCESS);
    W2A_EXPECT(g_w2a_rng_calls == 1);
}

static void test_genrandom_kernel_path_chunked(void)
{
    const ULONG len = (ULONG)W2A_KERNEL_RANDOM_MAX + 3u;
    unsigned char* buf = (unsigned char*)malloc(len);
    W2A_EXPECT(buf != 0);
    if (!buf)
        return;
    w2a_rng_reset();
    W2A_EXPECT(BCryptGenRandom((HANDLE)0, buf, len, 2) == STATUS_SUCCESS);
    W2A_EXPECT(g_w2a_rng_calls == 2);
    W2A_EXPECT(g_w2a_rng_bytes == len);
    w2a_rng_reset();
    g_w2a_rng_short_by = 1;
    W2A_EXPECT(BCryptGenRandom((HANDLE)0, buf, 64, 2) == STATUS_UNSUCCESSFUL);
    w2a_rng_reset();
    free(buf);
}

static void test_genrandom_only_kernel_bytes(void)
{
    unsigned char buf[32];
    memset(buf, 0, sizeof(buf));
    w2a_rng_reset();
    W2A_EXPECT(BCryptGenRandom((HANDLE)0, buf, sizeof(buf), 2) == STATUS_SUCCESS);
    W2A_EXPECT(g_w2a_rng_bytes == sizeof(buf));
    int stuck = 1;
    for (unsigned i = 0; i < sizeof(buf); ++i)
        stuck &= buf[i] == 0xFF;
    W2A_EXPECT(!stuck);
}

static void test_genrandom_arguments(void)
{
    unsigned char buf[32];
    w2a_rng_reset();
    /* Nothing was generated, so nothing may report success. */
    W2A_EXPECT(BCryptGenRandom((HANDLE)0, (unsigned char*)0, 32, 2) == STATUS_INVALID_PARAMETER);
    /* A NULL handle needs BCRYPT_USE_SYSTEM_PREFERRED_RNG. */
    W2A_EXPECT(BCryptGenRandom((HANDLE)0, buf, sizeof(buf), 0) == STATUS_INVALID_HANDLE);
    HANDLE sha = 0;
    W2A_EXPECT(BCryptOpenAlgorithmProvider(&sha, kSha256, (const wchar_t16*)0, 0) == STATUS_SUCCESS);
    W2A_EXPECT(BCryptGenRandom(sha, buf, sizeof(buf), 0) == STATUS_INVALID_HANDLE);
    W2A_EXPECT(g_w2a_rng_calls == 0);
    W2A_EXPECT(BCryptGenRandom((HANDLE)0, buf, 0, 2) == STATUS_SUCCESS);
    W2A_EXPECT(BCryptGenRandom((HANDLE)0, (unsigned char*)0, 0, 2) == STATUS_SUCCESS);
}

/* The CNG algorithm pseudo-handles (Windows 10): constants that work wherever
 * an algorithm handle does, with no BCryptOpenAlgorithmProvider call. */
static int pseudo_digest_is(ULONG_PTR handle, const unsigned char* key, ULONG key_len, const char* msg, const char* hex)
{
    unsigned char want[64];
    unsigned char got[64];
    const unsigned int n = unhex(hex, want);
    unsigned char keybuf[32];
    for (ULONG i = 0; i < key_len; ++i)
        keybuf[i] = key[i];
    HANDLE h = 0;
    if (BCryptCreateHash((HANDLE)handle, &h, (unsigned char*)0, 0, keybuf, key_len, 0) != STATUS_SUCCESS)
        return 0;
    int ok = BCryptHashData(h, (unsigned char*)msg, (ULONG)strlen(msg), 0) == STATUS_SUCCESS &&
             BCryptFinishHash(h, got, n, 0) == STATUS_SUCCESS && memcmp(got, want, n) == 0;
    return BCryptDestroyHash(h) == STATUS_SUCCESS && ok;
}

static unsigned pseudo_property(ULONG_PTR handle, const char* name)
{
    wchar_t16 w[32];
    unsigned i = 0;
    for (; name[i] != 0; ++i)
        w[i] = (wchar_t16)name[i];
    w[i] = 0;
    unsigned char out[4] = {0, 0, 0, 0};
    ULONG got = 0;
    if (BCryptGetProperty((HANDLE)handle, w, out, 4, &got, 0) != STATUS_SUCCESS || got != 4)
        return 0;
    return (unsigned)out[0] | ((unsigned)out[1] << 8);
}

static void test_pseudo_handles(void)
{
    /* FIPS 180-4 / RFC 1321 "abc". */
    W2A_EXPECT(pseudo_digest_is(0x21, 0, 0, "abc", "900150983cd24fb0d6963f7d28e17f72"));
    W2A_EXPECT(pseudo_digest_is(0x31, 0, 0, "abc", "a9993e364706816aba3e25717850c26c9cd0d89d"));
    W2A_EXPECT(
        pseudo_digest_is(0x41, 0, 0, "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    W2A_EXPECT(pseudo_digest_is(0x51, 0, 0, "abc",
                                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
                                "8086072ba1e7cc2358baeca134c825a7"));
    W2A_EXPECT(pseudo_digest_is(0x61, 0, 0, "abc",
                                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"));
    /* RFC 4231 case 1 and RFC 2202 case 1: "Hi There" under 0x0b keys. */
    unsigned char key[20];
    memset(key, 0x0b, sizeof(key));
    W2A_EXPECT(pseudo_digest_is(0x91, key, 16, "Hi There", "9294727a3638bb1c13f48ef8158bfc9d"));
    W2A_EXPECT(pseudo_digest_is(0xA1, key, 20, "Hi There", "b617318655057264e28bc0b6fb378c8ef146be00"));
    W2A_EXPECT(pseudo_digest_is(0xB1, key, 20, "Hi There",
                                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
    W2A_EXPECT(pseudo_digest_is(0xC1, key, 20, "Hi There",
                                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c"
                                "faea9ea9076ede7f4af152e8b2fa9cb6"));
    W2A_EXPECT(pseudo_digest_is(0xD1, key, 20, "Hi There",
                                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
                                "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"));

    W2A_EXPECT(pseudo_property(0x61, "HashDigestLength") == 64);
    W2A_EXPECT(pseudo_property(0xB1, "HashDigestLength") == 32);
    W2A_EXPECT(pseudo_property(0x61, "BlockLength") == 128);
    W2A_EXPECT(pseudo_property(0x1A1, "BlockLength") == 16);
    W2A_EXPECT(pseudo_property((ULONG_PTR)BCRYPT_ALG_AES, "BlockLength") == 16);

    unsigned char buf[16];
    w2a_rng_reset();
    W2A_EXPECT(BCryptGenRandom((HANDLE)0x81, buf, sizeof(buf), 0) == STATUS_SUCCESS);
    W2A_EXPECT(g_w2a_rng_bytes == sizeof(buf));

    /* Constants of algorithms that are not implemented, and a secret on a plain
     * hash, stay refused. */
    HANDLE h = (HANDLE)1;
    W2A_EXPECT(BCryptCreateHash((HANDLE)0x11, &h, 0, 0, 0, 0, 0) == STATUS_NOT_SUPPORTED && h == 0); /* MD2 */
    W2A_EXPECT(BCryptCreateHash((HANDLE)0x1A1, &h, 0, 0, 0, 0, 0) == STATUS_NOT_SUPPORTED);
    W2A_EXPECT(BCryptCreateHash((HANDLE)0x41, &h, 0, 0, key, 16, 0) == STATUS_INVALID_PARAMETER);
    W2A_EXPECT(BCryptGenRandom((HANDLE)0x41, buf, sizeof(buf), 0) == STATUS_INVALID_HANDLE);
    W2A_EXPECT(pseudo_property(0xE1, "BlockLength") == 0); /* RSA */
}

int main(void)
{
    test_rfc4231_vectors();
    test_plain_hash_unchanged_and_secret_refused();
    test_finish_then_destroy_lifecycle();
    test_output_size_and_reusable();
    test_unknown_algorithm_refused();
    test_genrandom_kernel_path_chunked();
    test_genrandom_only_kernel_bytes();
    test_genrandom_arguments();
    test_pseudo_handles();
    return w2a_finish("w2a_bcrypt");
}
