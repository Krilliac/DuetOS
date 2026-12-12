/* bcrypt deep-pass fixes:
 *   E-S11: BCRYPT_ALG_HANDLE_HMAC_FLAG + the BCryptCreateHash secret produce
 *          a real RFC 2104 HMAC, checked against RFC 4231 (HMAC-SHA-256/384/
 *          512) and RFC 2202 (HMAC-SHA-1/MD5) vectors. A secret on a plain
 *          hash provider, and the HMAC flag on a non-hash algorithm, are
 *          refused instead of silently returning an unkeyed digest.
 *   E-S10 sibling: BCryptGenRandom's kernel path is chunked to the 1 MiB
 *          per-call cap instead of failing every request above it.
 * Includes the shipping bcrypt.c with its SYS_RANDOM_BYTES wrapper and
 * RDRAND probe replaced (DUETOS_BCRYPT_HOST_TEST). */
#include "w2a_c_check.h"

#include <stdlib.h>

#define DUETOS_BCRYPT_HOST_TEST 1
static int g_w2a_has_rdrand = 0;
static long long bcrypt_random_bytes(unsigned char* buf, unsigned long long len)
{
    return w2a_mock_random_bytes(buf, len);
}
static int has_rdrand(void)
{
    return g_w2a_has_rdrand;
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

static void test_hmac_key_wiped_on_finish(void)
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
    int all_zero = 1;
    for (unsigned int i = 0; i < sizeof(g_hash_slots[slot].opad_key); ++i)
        all_zero &= g_hash_slots[slot].opad_key[i] == 0;
    W2A_EXPECT(all_zero);
    W2A_EXPECT(g_hash_slots[slot].in_use == 0);
}

static void test_genrandom_kernel_path_chunked(void)
{
    g_w2a_has_rdrand = 0;
    const ULONG len = (ULONG)W2A_KERNEL_RANDOM_MAX + 3u;
    unsigned char* buf = (unsigned char*)malloc(len);
    W2A_EXPECT(buf != 0);
    if (!buf)
        return;
    w2a_rng_reset();
    W2A_EXPECT(BCryptGenRandom((HANDLE)0, buf, len, 0) == STATUS_SUCCESS);
    W2A_EXPECT(g_w2a_rng_calls == 2);
    W2A_EXPECT(g_w2a_rng_bytes == len);
    w2a_rng_reset();
    g_w2a_rng_short_by = 1;
    W2A_EXPECT(BCryptGenRandom((HANDLE)0, buf, 64, 0) == STATUS_UNSUCCESSFUL);
    w2a_rng_reset();
    free(buf);
}

int main(void)
{
    test_rfc4231_vectors();
    test_plain_hash_unchanged_and_secret_refused();
    test_hmac_key_wiped_on_finish();
    test_genrandom_kernel_path_chunked();
    return w2a_finish("w2a_bcrypt");
}
