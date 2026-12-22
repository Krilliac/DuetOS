/*
 * userland/libs/bcrypt/bcrypt.c — minimal CNG implementation.
 * Hashes: SHA-1, SHA-256/384/512 and MD5 (real implementations), each
 * also as RFC 2104 HMAC via BCRYPT_ALG_HANDLE_HMAC_FLAG. Symmetric:
 * AES-128/256 CBC/ECB, no padding: other chaining modes (GCM, CCM, CFB),
 * BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO and BCRYPT_BLOCK_PADDING are
 * refused with STATUS_NOT_SUPPORTED, never downgraded to plain CBC.
 * Unknown algorithms are refused (STATUS_NOT_FOUND /
 * STATUS_NOT_SUPPORTED), never served by a placeholder digest.
 * BCryptGenRandom takes every byte from the kernel CSPRNG
 * (SYS_RANDOM_BYTES); this DLL never executes RDRAND.
 *
 * NOTE: kernel/crypto/sha256.cpp has a parallel implementation
 * for kernel-side hashing. They are kept separate intentionally —
 * userland/libs/<dll> DLLs are freestanding (CLAUDE.md "Subsystem
 * isolation"), and SHA-256 is a pure function with no shared state
 * to coordinate. The "one source of truth" rule applies to
 * stateful resources (TCP, VFS, registry, window manager), not
 * pure-function libraries.
 */

typedef int BOOL;
typedef unsigned long NTSTATUS;
typedef unsigned long ULONG;
typedef unsigned long long ULONG_PTR;
typedef void* HANDLE;
typedef unsigned short wchar_t16;

#define STATUS_SUCCESS 0UL
#define STATUS_NOT_FOUND 0xC0000225UL
#define STATUS_INVALID_PARAMETER 0xC000000DUL
#define STATUS_UNSUCCESSFUL 0xC0000001UL
#define STATUS_NOT_SUPPORTED 0xC00000BBUL
#define STATUS_INVALID_HANDLE 0xC0000008UL

/* BCryptOpenAlgorithmProvider dwFlags (bcrypt.h). */
#define BCRYPT_ALG_HANDLE_HMAC_FLAG 0x00000008UL
/* BCryptGenRandom dwFlags (bcrypt.h). */
#define BCRYPT_USE_SYSTEM_PREFERRED_RNG 0x00000002UL
/* BCryptCreateHash dwFlags (bcrypt.h): the object restarts after Finish. */
#define BCRYPT_HASH_REUSABLE_FLAG 0x00000020UL

/* MD5 / SHA-1 / SHA-256: shared with advapi32.dll's CryptoAPI hashes. */
#include "../common/duet_hash.h"

/* SHA-512 reference (FIPS 180-4 §6.4). Same shape as SHA-256 but
 * 64-bit words, 80 rounds, 1024-bit blocks, 128-bit length pad.
 * SHA-384 reuses the entire core — only the eight initial-hash
 * values and the truncated output (48 bytes vs 64) differ. The
 * 128-bit length field is encoded as { 8 zero bytes, 8 bytes of
 * bitlen big-endian } since `bitlen` is a u64 (callers are bounded
 * by 2^61 input bytes, well below the 2^125-byte limit). */
typedef struct
{
    unsigned long long h[8];
    unsigned char buf[128];
    unsigned long long bitlen;
    unsigned int buflen;
} Sha512;

static const unsigned long long kSha512K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL,
    0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL, 0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL, 0x983e5152ee66dfabULL,
    0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL,
    0x53380d139d95b3dfULL, 0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL, 0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL,
    0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL, 0xca273eceea26619cULL,
    0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL, 0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL};

static unsigned long long rotr64(unsigned long long x, unsigned int n)
{
    return (x >> n) | (x << (64 - n));
}

static void Sha512Init(Sha512* s)
{
    s->h[0] = 0x6a09e667f3bcc908ULL;
    s->h[1] = 0xbb67ae8584caa73bULL;
    s->h[2] = 0x3c6ef372fe94f82bULL;
    s->h[3] = 0xa54ff53a5f1d36f1ULL;
    s->h[4] = 0x510e527fade682d1ULL;
    s->h[5] = 0x9b05688c2b3e6c1fULL;
    s->h[6] = 0x1f83d9abfb41bd6bULL;
    s->h[7] = 0x5be0cd19137e2179ULL;
    s->bitlen = 0;
    s->buflen = 0;
}

static void Sha384Init(Sha512* s)
{
    s->h[0] = 0xcbbb9d5dc1059ed8ULL;
    s->h[1] = 0x629a292a367cd507ULL;
    s->h[2] = 0x9159015a3070dd17ULL;
    s->h[3] = 0x152fecd8f70e5939ULL;
    s->h[4] = 0x67332667ffc00b31ULL;
    s->h[5] = 0x8eb44a8768581511ULL;
    s->h[6] = 0xdb0c2e0d64f98fa7ULL;
    s->h[7] = 0x47b5481dbefa4fa4ULL;
    s->bitlen = 0;
    s->buflen = 0;
}

static void Sha512Block(Sha512* s, const unsigned char* p)
{
    unsigned long long w[80];
    for (int i = 0; i < 16; ++i)
        w[i] = ((unsigned long long)p[i * 8] << 56) | ((unsigned long long)p[i * 8 + 1] << 48) |
               ((unsigned long long)p[i * 8 + 2] << 40) | ((unsigned long long)p[i * 8 + 3] << 32) |
               ((unsigned long long)p[i * 8 + 4] << 24) | ((unsigned long long)p[i * 8 + 5] << 16) |
               ((unsigned long long)p[i * 8 + 6] << 8) | (unsigned long long)p[i * 8 + 7];
    for (int i = 16; i < 80; ++i)
    {
        unsigned long long s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        unsigned long long s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    unsigned long long a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3];
    unsigned long long e = s->h[4], f = s->h[5], g = s->h[6], hh = s->h[7];
    for (int i = 0; i < 80; ++i)
    {
        unsigned long long S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        unsigned long long ch = (e & f) ^ (~e & g);
        unsigned long long t1 = hh + S1 + ch + kSha512K[i] + w[i];
        unsigned long long S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        unsigned long long mj = (a & b) ^ (a & c) ^ (b & c);
        unsigned long long t2 = S0 + mj;
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    s->h[0] += a;
    s->h[1] += b;
    s->h[2] += c;
    s->h[3] += d;
    s->h[4] += e;
    s->h[5] += f;
    s->h[6] += g;
    s->h[7] += hh;
}

static void Sha512Update(Sha512* s, const unsigned char* p, unsigned int n)
{
    s->bitlen += (unsigned long long)n * 8;
    while (n > 0)
    {
        unsigned int take = 128 - s->buflen;
        if (take > n)
            take = n;
        for (unsigned int i = 0; i < take; ++i)
            s->buf[s->buflen + i] = p[i];
        s->buflen += take;
        p += take;
        n -= take;
        if (s->buflen == 128)
        {
            Sha512Block(s, s->buf);
            s->buflen = 0;
        }
    }
}

/* Common finaliser. out_len must be 48 (SHA-384) or 64 (SHA-512). */
static void Sha512Final(Sha512* s, unsigned char* out, unsigned int out_len)
{
    s->buf[s->buflen++] = 0x80;
    if (s->buflen > 112)
    {
        while (s->buflen < 128)
            s->buf[s->buflen++] = 0;
        Sha512Block(s, s->buf);
        s->buflen = 0;
    }
    while (s->buflen < 112)
        s->buf[s->buflen++] = 0;
    /* High 64 bits of the 128-bit length always zero (capped at 2^61
     * input bytes by bitlen's u64 width). Low 64 bits are bitlen big-endian. */
    for (int i = 0; i < 8; ++i)
        s->buf[112 + i] = 0;
    unsigned long long bl = s->bitlen;
    for (int i = 7; i >= 0; --i)
        s->buf[120 + i] = (unsigned char)(bl >> ((7 - i) * 8));
    Sha512Block(s, s->buf);
    const unsigned int words = out_len / 8;
    for (unsigned int i = 0; i < words; ++i)
    {
        out[i * 8 + 0] = (unsigned char)(s->h[i] >> 56);
        out[i * 8 + 1] = (unsigned char)(s->h[i] >> 48);
        out[i * 8 + 2] = (unsigned char)(s->h[i] >> 40);
        out[i * 8 + 3] = (unsigned char)(s->h[i] >> 32);
        out[i * 8 + 4] = (unsigned char)(s->h[i] >> 24);
        out[i * 8 + 5] = (unsigned char)(s->h[i] >> 16);
        out[i * 8 + 6] = (unsigned char)(s->h[i] >> 8);
        out[i * 8 + 7] = (unsigned char)(s->h[i] >> 0);
    }
}

#include "../common/duet_aes.h" /* AES block cipher: aes_key_expansion / aes_encrypt_block / aes_decrypt_block */

/* CBC mode. `len` must be a multiple of 16 (the bcrypt API surface
 * accepts a NoPadding flag — we never insert PKCS#7 padding here,
 * so the caller is responsible for padding to a 16-byte boundary).
 * `iv` is the initial 16-byte vector; modified in place to the
 * final ciphertext block so chained calls continue cleanly. */
static void aes_cbc_encrypt(const unsigned char* in, unsigned int len, const unsigned char* round_keys, int Nr,
                            unsigned char* iv, unsigned char* out)
{
    unsigned char block[16];
    for (unsigned int off = 0; off < len; off += 16)
    {
        for (int i = 0; i < 16; ++i)
            block[i] = (unsigned char)(in[off + i] ^ iv[i]);
        aes_encrypt_block(block, round_keys, Nr);
        for (int i = 0; i < 16; ++i)
        {
            out[off + i] = block[i];
            iv[i] = block[i];
        }
    }
}

static void aes_cbc_decrypt(const unsigned char* in, unsigned int len, const unsigned char* round_keys, int Nr,
                            unsigned char* iv, unsigned char* out)
{
    unsigned char block[16];
    unsigned char next_iv[16];
    for (unsigned int off = 0; off < len; off += 16)
    {
        for (int i = 0; i < 16; ++i)
        {
            block[i] = in[off + i];
            next_iv[i] = in[off + i];
        }
        aes_decrypt_block(block, round_keys, Nr);
        for (int i = 0; i < 16; ++i)
        {
            out[off + i] = (unsigned char)(block[i] ^ iv[i]);
            iv[i] = next_iv[i];
        }
    }
}

/* Algorithm-id matching: BCryptOpenAlgorithmProvider passes a UTF-16
 * algorithm name (e.g. L"SHA256", L"SHA1", L"MD5"). Each match
 * function checks for exact equality. */
static int wstr_eq(const wchar_t16* a, const char* b)
{
    if (!a)
        return 0;
    for (int i = 0;; ++i)
    {
        if (a[i] != (wchar_t16)(unsigned char)b[i])
            return 0;
        if (b[i] == 0)
            return 1;
    }
}

static int IsSha256(const wchar_t16* algid)
{
    return wstr_eq(algid, "SHA256");
}
static int IsSha384(const wchar_t16* algid)
{
    return wstr_eq(algid, "SHA384");
}
static int IsSha512(const wchar_t16* algid)
{
    return wstr_eq(algid, "SHA512");
}
static int IsSha1(const wchar_t16* algid)
{
    return wstr_eq(algid, "SHA1");
}
static int IsMd5(const wchar_t16* algid)
{
    return wstr_eq(algid, "MD5");
}
static int IsAes(const wchar_t16* algid)
{
    return wstr_eq(algid, "AES");
}
static int IsRng(const wchar_t16* algid)
{
    return wstr_eq(algid, "RNG");
}

/* Hash/key handles are process-local tagged integers backed by small
 * static slot pools. That keeps this freestanding DLL heap-free while
 * allowing independent Win32 threads to hold different BCrypt objects
 * concurrently. Operations on the SAME handle are still caller-serialized
 * just like any mutable streaming hash/key object; operations on different
 * handles never share digest/key state. */
typedef enum
{
    HK_NONE = 0,
    HK_SHA256 = 1,
    HK_SHA1 = 2,
    HK_MD5 = 3,
    HK_SHA384 = 4,
    HK_SHA512 = 5,
} HashKind;

#define BCRYPT_ALG_SHA256 ((HANDLE)0x2001)
#define BCRYPT_ALG_SHA1 ((HANDLE)0x2002)
#define BCRYPT_ALG_MD5 ((HANDLE)0x2003)
#define BCRYPT_ALG_SHA384 ((HANDLE)0x2004)
#define BCRYPT_ALG_SHA512 ((HANDLE)0x2005)
#define BCRYPT_ALG_AES ((HANDLE)0x2006)
/* BCRYPT_RNG_ALGORITHM: only meaningful as the BCryptGenRandom provider. */
#define BCRYPT_ALG_RNG ((HANDLE)0x2007)

/* HMAC variants of the hash providers: BCryptOpenAlgorithmProvider with
 * BCRYPT_ALG_HANDLE_HMAC_FLAG returns the base hash handle with this bit
 * set, so BCryptCreateHash knows to key the object (RFC 2104). */
#define BCRYPT_ALG_HMAC_BIT 0x100ULL

#define BCRYPT_HASH_HANDLE_BASE 0x30000000ULL
#define BCRYPT_HASH_HANDLE_STRIDE 0x100ULL
#define BCRYPT_KEY_HANDLE_BASE 0x40000000ULL
#define BCRYPT_KEY_HANDLE_STRIDE 0x100ULL

#define BCRYPT_MAX_HASH_SLOTS 16
#define BCRYPT_MAX_AES_KEYS 8

/* Largest hash block (SHA-384/512: 128 bytes) and digest (SHA-512: 64). */
#define BCRYPT_MAX_HASH_BLOCK 128u
#define BCRYPT_MAX_DIGEST 64u

typedef union
{
    Sha256 sha256;
    Sha1 sha1;
    Md5 md5;
    Sha512 sha512; /* SHA-384 and SHA-512 share the core. */
} HashState;

typedef struct
{
    volatile int in_use;
    /* Bumped on every release, before in_use clears. A handle carries the
     * generation it was issued under, so a stale handle (for example
     * Destroy after another thread reused the slot) never matches. */
    volatile unsigned int gen;
    HashKind kind;
    HashState u;
    /* HMAC (RFC 2104): when hmac != 0, `u` is the inner hash, already fed
     * (K0 xor ipad), and opad_key holds (K0 xor opad) for the outer pass
     * in BCryptFinishHash. Key material is wiped on destroy. */
    int hmac;
    unsigned char opad_key[BCRYPT_MAX_HASH_BLOCK];
    /* BCryptFinishHash ends a non-reusable object: later Hash/Finish fail
     * until BCryptDestroyHash frees the slot. */
    int finished;
    /* BCRYPT_HASH_REUSABLE_FLAG: `u` as it stood right after creation
     * (including HMAC keying), restored after each Finish. */
    int reusable;
    HashState reuse_init;
} HashSlot;

typedef struct
{
    volatile int in_use;
    unsigned char round_keys[240];
    int rounds;
    unsigned int chain_mode;
    /* Handle generation: bumped by BCryptDestroyKey before the slot is released,
     * carried in the high 32 bits of the key handle (same scheme as the hash
     * handles), so a destroyed key's handle never resolves to the next key
     * placed in this slot. */
    unsigned int gen;
} AesKeySlot;

static HashSlot g_hash_slots[BCRYPT_MAX_HASH_SLOTS];

/* Handle layout: low 32 bits = BASE + slot*STRIDE + kind, high 32 bits =
 * the slot generation at issue time. */
static HANDLE make_hash_handle(unsigned int slot, HashKind kind, unsigned int gen)
{
    return (
        HANDLE)(ULONG_PTR)(((ULONG_PTR)gen << 32) |
                           (BCRYPT_HASH_HANDLE_BASE + ((ULONG_PTR)slot * BCRYPT_HASH_HANDLE_STRIDE) + (ULONG_PTR)kind));
}

static unsigned int hash_handle_gen(HANDLE h)
{
    return (unsigned int)((ULONG_PTR)h >> 32);
}

static int decode_hash_handle(HANDLE h, unsigned int* slot_out, HashKind* kind_out)
{
    const ULONG_PTR v = (ULONG_PTR)h & 0xFFFFFFFFULL;
    if (v < BCRYPT_HASH_HANDLE_BASE)
        return 0;
    const ULONG_PTR off = v - BCRYPT_HASH_HANDLE_BASE;
    const unsigned int slot = (unsigned int)(off / BCRYPT_HASH_HANDLE_STRIDE);
    const unsigned int kind = (unsigned int)(off % BCRYPT_HASH_HANDLE_STRIDE);
    if (slot >= BCRYPT_MAX_HASH_SLOTS || kind == HK_NONE || kind > HK_SHA512)
        return 0;
    *slot_out = slot;
    *kind_out = (HashKind)kind;
    return 1;
}

static HashSlot* hash_slot_from_handle(HANDLE h, HashKind want)
{
    unsigned int slot = 0;
    HashKind kind = HK_NONE;
    if (!decode_hash_handle(h, &slot, &kind))
        return 0;
    HashSlot* s = &g_hash_slots[slot];
    if (!s->in_use || s->gen != hash_handle_gen(h) || s->kind != kind || (want != HK_NONE && kind != want))
        return 0;
    return s;
}

static int alg_is_hmac(HANDLE alg)
{
    const ULONG_PTR v = (ULONG_PTR)alg;
    return (v & BCRYPT_ALG_HMAC_BIT) != 0 && (v & ~BCRYPT_ALG_HMAC_BIT) >= (ULONG_PTR)BCRYPT_ALG_SHA256 &&
           (v & ~BCRYPT_ALG_HMAC_BIT) <= (ULONG_PTR)BCRYPT_ALG_SHA512;
}

/* Strip the HMAC bit so size/kind lookups see the underlying hash. */
static HANDLE alg_base(HANDLE alg)
{
    return alg_is_hmac(alg) ? (HANDLE)((ULONG_PTR)alg & ~BCRYPT_ALG_HMAC_BIT) : alg;
}

/* CNG algorithm pseudo-handles (bcrypt.h, Windows 10): constants that are
 * valid wherever an algorithm handle is. They map to this DLL's own provider
 * values; every other value, including the constants of algorithms that are
 * not implemented here, comes back unchanged and is refused by the caller.
 * The two AES constants name a chaining mode, which only
 * BCryptGenerateSymmetricKey reads. */
#define BCRYPT_AES_ECB_ALG_HANDLE ((HANDLE)0x1B1)

static HANDLE alg_from_pseudo(HANDLE h)
{
    switch ((ULONG_PTR)h)
    {
    case 0x21:
        return BCRYPT_ALG_MD5;
    case 0x31:
        return BCRYPT_ALG_SHA1;
    case 0x41:
        return BCRYPT_ALG_SHA256;
    case 0x51:
        return BCRYPT_ALG_SHA384;
    case 0x61:
        return BCRYPT_ALG_SHA512;
    case 0x81:
        return BCRYPT_ALG_RNG;
    case 0x91:
        return (HANDLE)((ULONG_PTR)BCRYPT_ALG_MD5 | BCRYPT_ALG_HMAC_BIT);
    case 0xA1:
        return (HANDLE)((ULONG_PTR)BCRYPT_ALG_SHA1 | BCRYPT_ALG_HMAC_BIT);
    case 0xB1:
        return (HANDLE)((ULONG_PTR)BCRYPT_ALG_SHA256 | BCRYPT_ALG_HMAC_BIT);
    case 0xC1:
        return (HANDLE)((ULONG_PTR)BCRYPT_ALG_SHA384 | BCRYPT_ALG_HMAC_BIT);
    case 0xD1:
        return (HANDLE)((ULONG_PTR)BCRYPT_ALG_SHA512 | BCRYPT_ALG_HMAC_BIT);
    case 0x1A1:
    case 0x1B1:
        return BCRYPT_ALG_AES;
    default:
        return h;
    }
}

static unsigned int hash_size_for_alg(HANDLE alg)
{
    alg = alg_base(alg);
    if (alg == BCRYPT_ALG_SHA256)
        return 32;
    if (alg == BCRYPT_ALG_SHA1)
        return 20;
    if (alg == BCRYPT_ALG_MD5)
        return 16;
    if (alg == BCRYPT_ALG_SHA384)
        return 48;
    if (alg == BCRYPT_ALG_SHA512)
        return 64;
    return 0;
}

__declspec(dllexport) NTSTATUS BCryptOpenAlgorithmProvider(HANDLE* h, const wchar_t16* algid,
                                                           const wchar_t16* implementation, ULONG flags)
{
    (void)implementation;
    if (h == 0)
        return STATUS_INVALID_PARAMETER;
    if ((flags & BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0)
    {
        /* HMAC is only defined over the hash algorithms implemented
         * here; anything else must not silently hand back an unkeyed
         * provider. */
        HANDLE base = (HANDLE)0;
        if (IsSha256(algid))
            base = BCRYPT_ALG_SHA256;
        else if (IsSha384(algid))
            base = BCRYPT_ALG_SHA384;
        else if (IsSha512(algid))
            base = BCRYPT_ALG_SHA512;
        else if (IsSha1(algid))
            base = BCRYPT_ALG_SHA1;
        else if (IsMd5(algid))
            base = BCRYPT_ALG_MD5;
        if (base == (HANDLE)0)
        {
            *h = (HANDLE)0;
            return STATUS_NOT_SUPPORTED;
        }
        *h = (HANDLE)((ULONG_PTR)base | BCRYPT_ALG_HMAC_BIT);
        return STATUS_SUCCESS;
    }
    if (IsSha256(algid))
        *h = BCRYPT_ALG_SHA256;
    else if (IsSha384(algid))
        *h = BCRYPT_ALG_SHA384;
    else if (IsSha512(algid))
        *h = BCRYPT_ALG_SHA512;
    else if (IsSha1(algid))
        *h = BCRYPT_ALG_SHA1;
    else if (IsMd5(algid))
        *h = BCRYPT_ALG_MD5;
    else if (IsAes(algid))
        *h = BCRYPT_ALG_AES;
    else if (IsRng(algid))
        *h = BCRYPT_ALG_RNG;
    else
    {
        /* Unknown algorithm: no provider, rather than a handle that would
         * later produce an all-zero "digest". */
        *h = (HANDLE)0;
        return STATUS_NOT_FOUND;
    }
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS BCryptCloseAlgorithmProvider(HANDLE h, ULONG flags)
{
    (void)h;
    (void)flags;
    return STATUS_SUCCESS;
}

static HashKind hash_kind_for_alg(HANDLE alg)
{
    alg = alg_base(alg);
    if (alg == BCRYPT_ALG_SHA256)
        return HK_SHA256;
    if (alg == BCRYPT_ALG_SHA1)
        return HK_SHA1;
    if (alg == BCRYPT_ALG_MD5)
        return HK_MD5;
    if (alg == BCRYPT_ALG_SHA384)
        return HK_SHA384;
    if (alg == BCRYPT_ALG_SHA512)
        return HK_SHA512;
    return HK_NONE;
}

static void hash_state_init(HashState* u, HashKind kind)
{
    if (kind == HK_SHA256)
        Sha256Init(&u->sha256);
    else if (kind == HK_SHA384)
        Sha384Init(&u->sha512);
    else if (kind == HK_SHA512)
        Sha512Init(&u->sha512);
    else if (kind == HK_SHA1)
        Sha1Init(&u->sha1);
    else if (kind == HK_MD5)
        Md5Init(&u->md5);
}

static void hash_state_update(HashState* u, HashKind kind, const unsigned char* in, unsigned int len)
{
    if (kind == HK_SHA256)
        Sha256Update(&u->sha256, in, len);
    else if (kind == HK_SHA384 || kind == HK_SHA512)
        Sha512Update(&u->sha512, in, len);
    else if (kind == HK_SHA1)
        Sha1Update(&u->sha1, in, len);
    else if (kind == HK_MD5)
        Md5Update(&u->md5, in, len);
}

/* Finalise into out (>= BCRYPT_MAX_DIGEST bytes); returns the digest length. */
static ULONG hash_state_final(HashState* u, HashKind kind, unsigned char* out)
{
    if (kind == HK_SHA256)
    {
        Sha256Final(&u->sha256, out);
        return 32;
    }
    if (kind == HK_SHA384)
    {
        Sha512Final(&u->sha512, out, 48);
        return 48;
    }
    if (kind == HK_SHA512)
    {
        Sha512Final(&u->sha512, out, 64);
        return 64;
    }
    if (kind == HK_SHA1)
    {
        Sha1Final(&u->sha1, out);
        return 20;
    }
    if (kind == HK_MD5)
    {
        Md5Final(&u->md5, out);
        return 16;
    }
    return 0;
}

static ULONG digest_size_for_kind(HashKind kind)
{
    if (kind == HK_SHA256)
        return 32;
    if (kind == HK_SHA384)
        return 48;
    if (kind == HK_SHA512)
        return 64;
    if (kind == HK_SHA1)
        return 20;
    if (kind == HK_MD5)
        return 16;
    return 0;
}

static unsigned int hash_block_for_kind(HashKind kind)
{
    return (kind == HK_SHA384 || kind == HK_SHA512) ? 128u : 64u;
}

/* Wipe secret-bearing memory through a volatile pointer so the stores
 * are not elided as dead. */
static void bcrypt_wipe(void* p, unsigned int n)
{
    volatile unsigned char* b = (volatile unsigned char*)p;
    for (unsigned int i = 0; i < n; ++i)
        b[i] = 0;
}

static void hash_slot_init(HashSlot* slot, HashKind kind)
{
    slot->kind = kind;
    slot->hmac = 0;
    hash_state_init(&slot->u, kind);
}

/* Byte copy of a hash state (explicit loop: this DLL has no memcpy). */
static void hash_state_copy(HashState* dst, const HashState* src)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* p = (const unsigned char*)src;
    for (unsigned int i = 0; i < (unsigned int)sizeof(HashState); ++i)
        d[i] = p[i];
}

/* RFC 2104 keying: K0 = key (hashed first if longer than the block),
 * zero-padded to the block size. The inner hash absorbs K0 xor 0x36 now;
 * K0 xor 0x5c is kept for the outer hash in BCryptFinishHash. */
static void hash_slot_init_hmac(HashSlot* slot, HashKind kind, const unsigned char* key, ULONG key_len)
{
    const unsigned int block = hash_block_for_kind(kind);
    unsigned char k0[BCRYPT_MAX_HASH_BLOCK];
    for (unsigned int i = 0; i < block; ++i)
        k0[i] = 0;
    if (key_len > block)
    {
        HashState tmp;
        unsigned char digest[BCRYPT_MAX_DIGEST];
        hash_state_init(&tmp, kind);
        hash_state_update(&tmp, kind, key, key_len);
        const ULONG dlen = hash_state_final(&tmp, kind, digest);
        for (ULONG i = 0; i < dlen; ++i)
            k0[i] = digest[i];
        bcrypt_wipe(digest, sizeof(digest));
        bcrypt_wipe(&tmp, sizeof(tmp));
    }
    else
    {
        for (ULONG i = 0; i < key_len; ++i)
            k0[i] = key[i];
    }

    unsigned char ipad[BCRYPT_MAX_HASH_BLOCK];
    for (unsigned int i = 0; i < block; ++i)
    {
        ipad[i] = (unsigned char)(k0[i] ^ 0x36u);
        slot->opad_key[i] = (unsigned char)(k0[i] ^ 0x5Cu);
    }
    slot->kind = kind;
    slot->hmac = 1;
    hash_state_init(&slot->u, kind);
    hash_state_update(&slot->u, kind, ipad, block);
    bcrypt_wipe(ipad, sizeof(ipad));
    bcrypt_wipe(k0, sizeof(k0));
}

/* Release a slot: wipe any HMAC key and digest state, retire the
 * generation so outstanding handles go stale, then publish free. */
static void hash_slot_release(HashSlot* slot)
{
    bcrypt_wipe(slot->opad_key, sizeof(slot->opad_key));
    bcrypt_wipe(&slot->u, sizeof(slot->u));
    bcrypt_wipe(&slot->reuse_init, sizeof(slot->reuse_init));
    slot->hmac = 0;
    slot->finished = 0;
    slot->reusable = 0;
    slot->kind = HK_NONE;
    slot->gen = slot->gen + 1u;
    __sync_synchronize();
    slot->in_use = 0;
}

__declspec(dllexport) NTSTATUS BCryptCreateHash(HANDLE alg, HANDLE* hash, unsigned char* obj, ULONG obj_len,
                                                unsigned char* secret, ULONG secret_len, ULONG flags)
{
    (void)obj;
    (void)obj_len;
    if (hash == 0)
        return STATUS_INVALID_PARAMETER;
    if ((flags & ~BCRYPT_HASH_REUSABLE_FLAG) != 0)
        return STATUS_INVALID_PARAMETER;

    alg = alg_from_pseudo(alg);
    const int hmac = alg_is_hmac(alg);
    /* A secret is only meaningful for an HMAC provider. Accepting one on a
     * plain hash would hand back an unkeyed digest the caller believes is
     * a MAC, so refuse it. */
    if (!hmac && secret_len != 0)
        return STATUS_INVALID_PARAMETER;
    if (hmac && secret_len != 0 && secret == 0)
        return STATUS_INVALID_PARAMETER;

    const HashKind kind = hash_kind_for_alg(alg);
    if (kind == HK_NONE)
    {
        /* AES, RNG or an unknown handle: there is no hash to create. */
        *hash = (HANDLE)0;
        return STATUS_NOT_SUPPORTED;
    }

    for (unsigned int i = 0; i < BCRYPT_MAX_HASH_SLOTS; ++i)
    {
        HashSlot* slot = &g_hash_slots[i];
        if (__sync_bool_compare_and_swap(&slot->in_use, 0, 1))
        {
            if (hmac)
                hash_slot_init_hmac(slot, kind, secret, secret_len);
            else
                hash_slot_init(slot, kind);
            slot->finished = 0;
            slot->reusable = (flags & BCRYPT_HASH_REUSABLE_FLAG) != 0;
            if (slot->reusable)
                hash_state_copy(&slot->reuse_init, &slot->u);
            *hash = make_hash_handle(i, kind, slot->gen);
            return STATUS_SUCCESS;
        }
    }

    return STATUS_INVALID_PARAMETER;
}

__declspec(dllexport) NTSTATUS BCryptHashData(HANDLE h, unsigned char* in, ULONG len, ULONG flags)
{
    (void)flags;
    if (len != 0 && in == 0)
        return STATUS_INVALID_PARAMETER;

    HashSlot* slot = hash_slot_from_handle(h, HK_NONE);
    if (slot == 0 || slot->finished)
        return STATUS_INVALID_HANDLE;

    hash_state_update(&slot->u, slot->kind, in, len);
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS BCryptFinishHash(HANDLE h, unsigned char* out, ULONG len, ULONG flags)
{
    (void)flags;
    if (out == 0)
        return STATUS_INVALID_PARAMETER;

    HashSlot* slot = hash_slot_from_handle(h, HK_NONE);
    if (slot == 0 || slot->finished)
        return STATUS_INVALID_HANDLE;
    /* cbOutput must be exactly the hash/MAC size; never truncate. */
    if (len != digest_size_for_kind(slot->kind))
        return STATUS_INVALID_PARAMETER;

    unsigned char tmp[BCRYPT_MAX_DIGEST];
    ULONG digest_len = hash_state_final(&slot->u, slot->kind, tmp);
    if (slot->hmac)
    {
        /* Outer pass: H((K0 xor opad) || inner_digest). */
        const unsigned int block = hash_block_for_kind(slot->kind);
        hash_state_init(&slot->u, slot->kind);
        hash_state_update(&slot->u, slot->kind, slot->opad_key, block);
        hash_state_update(&slot->u, slot->kind, tmp, digest_len);
        digest_len = hash_state_final(&slot->u, slot->kind, tmp);
    }

    for (ULONG i = 0; i < digest_len; ++i)
        out[i] = tmp[i];
    bcrypt_wipe(tmp, sizeof(tmp));

    /* The slot stays allocated until BCryptDestroyHash. A reusable
     * object keeps its keyed initial state; a one-shot object wipes its
     * state and HMAC key now, since nothing can use them again. */
    if (slot->reusable)
        hash_state_copy(&slot->u, &slot->reuse_init);
    else
    {
        bcrypt_wipe(&slot->u, sizeof(slot->u));
        bcrypt_wipe(slot->opad_key, sizeof(slot->opad_key));
        slot->finished = 1;
    }
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS BCryptDestroyHash(HANDLE h)
{
    HashSlot* slot = hash_slot_from_handle(h, HK_NONE);
    if (slot == 0)
        return STATUS_INVALID_HANDLE;
    hash_slot_release(slot);
    return STATUS_SUCCESS;
}

/* ----- Symmetric AES surface --------------------------------------- */

/* Chaining mode tags. Default is CBC; SetProperty(BCRYPT_CHAINING_MODE,
 * L"ChainingModeECB" / "ChainingModeCBC") flips it. */
#define BCRYPT_CHAIN_CBC 0u
#define BCRYPT_CHAIN_ECB 1u

static AesKeySlot g_aes_keys[BCRYPT_MAX_AES_KEYS];

/* Key slot lifecycle: in_use 0 = free, 2 = being built or torn down (no
 * lookup resolves it), 1 = live. */

/* Handle layout, same as the hash handles: low 32 bits = BASE +
 * slot*STRIDE + 1, high 32 bits = the slot generation at issue time. */
static HANDLE make_key_handle(unsigned int slot)
{
    return (HANDLE)(ULONG_PTR)(((ULONG_PTR)g_aes_keys[slot].gen << 32) |
                               (BCRYPT_KEY_HANDLE_BASE + ((ULONG_PTR)slot * BCRYPT_KEY_HANDLE_STRIDE) + 1ULL));
}

static AesKeySlot* key_slot_from_handle(HANDLE h)
{
    const ULONG_PTR v = (ULONG_PTR)h & 0xFFFFFFFFULL;
    const unsigned int gen = (unsigned int)((ULONG_PTR)h >> 32);
    if (v < BCRYPT_KEY_HANDLE_BASE)
        return 0;
    const ULONG_PTR off = v - BCRYPT_KEY_HANDLE_BASE;
    const ULONG_PTR slot = off / BCRYPT_KEY_HANDLE_STRIDE;
    const ULONG_PTR tag = off % BCRYPT_KEY_HANDLE_STRIDE;
    if (slot >= BCRYPT_MAX_AES_KEYS || tag != 1)
        return 0;
    AesKeySlot* k = &g_aes_keys[slot];
    if (k->in_use != 1 || k->gen != gen)
        return 0;
    return k;
}

__declspec(dllexport) NTSTATUS BCryptGenerateSymmetricKey(HANDLE alg, HANDLE* out_key, unsigned char* key_obj,
                                                          ULONG key_obj_len, unsigned char* secret, ULONG secret_len,
                                                          ULONG flags)
{
    (void)key_obj;
    (void)key_obj_len;
    (void)flags;
    if (out_key == 0 || secret == 0)
        return STATUS_INVALID_PARAMETER;
    const unsigned int chain_mode = alg == BCRYPT_AES_ECB_ALG_HANDLE ? BCRYPT_CHAIN_ECB : BCRYPT_CHAIN_CBC;
    if (alg_from_pseudo(alg) != BCRYPT_ALG_AES)
        return STATUS_INVALID_PARAMETER;
    if (secret_len != 16 && secret_len != 32)
        return STATUS_INVALID_PARAMETER;

    for (unsigned int i = 0; i < BCRYPT_MAX_AES_KEYS; ++i)
    {
        /* 0 -> 2 reserves the slot. Lookups resolve only in_use == 1, so the
         * handle goes live after the key schedule is complete, and a racing
         * BCryptDestroyKey (CAS 1 -> 2) cannot wipe a half-built key. */
        if (__sync_bool_compare_and_swap(&g_aes_keys[i].in_use, 0, 2))
        {
            AesKeySlot* slot = &g_aes_keys[i];
            slot->rounds = aes_key_expansion(secret, (unsigned int)secret_len, slot->round_keys);
            slot->chain_mode = chain_mode;
            *out_key = make_key_handle(i);
            __sync_synchronize();
            slot->in_use = 1;
            return STATUS_SUCCESS;
        }
    }

    return STATUS_INVALID_PARAMETER;
}

__declspec(dllexport) NTSTATUS BCryptDestroyKey(HANDLE k)
{
    AesKeySlot* slot = key_slot_from_handle(k);
    if (slot == 0)
        return STATUS_INVALID_HANDLE;
    /* 1 -> 2 claims the teardown: a racing destroy of the same handle loses
     * the CAS and reports an invalid handle. Lookups require in_use == 1,
     * so nothing resolves the slot while it is wiped. */
    if (!__sync_bool_compare_and_swap(&slot->in_use, 1, 2))
        return STATUS_INVALID_HANDLE;
    bcrypt_wipe(slot->round_keys, sizeof(slot->round_keys));
    slot->rounds = 0;
    slot->chain_mode = BCRYPT_CHAIN_CBC;
    slot->gen = slot->gen + 1u;
    __sync_synchronize();
    slot->in_use = 0;
    return STATUS_SUCCESS;
}

/* True iff the UTF-16 value is exactly `name`: it either ends at value_len
 * or is NUL-terminated within it. Never reads past value_len. */
static int chain_mode_value_is(const unsigned char* value, ULONG value_len, const char* name)
{
    const wchar_t16* w = (const wchar_t16*)value;
    const ULONG units = value_len / 2u;
    ULONG i = 0;
    for (; name[i] != '\0'; ++i)
    {
        if (i >= units || w[i] != (wchar_t16)(unsigned char)name[i])
            return 0;
    }
    return i == units || w[i] == 0;
}

__declspec(dllexport) NTSTATUS BCryptSetProperty(HANDLE h, const wchar_t16* prop, unsigned char* value, ULONG value_len,
                                                 ULONG flags)
{
    (void)flags;
    if (prop == 0)
        return STATUS_INVALID_PARAMETER;
    /* The only property we honour is the AES chaining mode. The
     * value is a UTF-16 string ("ChainingModeCBC" / "ECB"). */
    AesKeySlot* slot = key_slot_from_handle(h);
    if (slot != 0 && wstr_eq(prop, "ChainingMode"))
    {
        if (value == 0 || value_len < 2 || (value_len & 1u))
            return STATUS_INVALID_PARAMETER;
        if (chain_mode_value_is(value, value_len, "ChainingModeCBC"))
            slot->chain_mode = BCRYPT_CHAIN_CBC;
        else if (chain_mode_value_is(value, value_len, "ChainingModeECB"))
            slot->chain_mode = BCRYPT_CHAIN_ECB;
        else
            /* GAP: GCM / CCM / CFB (BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO) are not implemented;
             * refused, never downgraded to unauthenticated CBC. Revisit when an AEAD caller lands. */
            return STATUS_NOT_SUPPORTED;
        return STATUS_SUCCESS;
    }
    return STATUS_NOT_FOUND;
}

__declspec(dllexport) NTSTATUS BCryptEncrypt(HANDLE k, unsigned char* in, ULONG in_len, void* padding_info,
                                             unsigned char* iv, ULONG iv_len, unsigned char* out, ULONG out_len,
                                             ULONG* used, ULONG flags)
{
    if (used)
        *used = 0;
    AesKeySlot* key = key_slot_from_handle(k);
    if (key == 0)
        return STATUS_INVALID_PARAMETER;
    /* GAP: no BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO (GCM/CCM tags) and no BCRYPT_BLOCK_PADDING (PKCS#7):
     * refused rather than silently ignored, so a caller never gets an untagged or unpadded result it
     * believes is authenticated or padded. Revisit with the AEAD / padding slice. */
    if (padding_info != 0 || flags != 0)
        return STATUS_NOT_SUPPORTED;
    if (in == 0)
        return STATUS_INVALID_PARAMETER;
    if (in_len == 0 || (in_len & 15u))
        return STATUS_INVALID_PARAMETER;
    /* Sizing pass: caller passes out == NULL to learn how big the
     * ciphertext will be. AES is length-preserving, so we report
     * in_len. */
    if (out == 0)
    {
        if (used)
            *used = in_len;
        return STATUS_SUCCESS;
    }
    if (out_len < in_len)
        return STATUS_INVALID_PARAMETER;
    if (key->chain_mode == BCRYPT_CHAIN_CBC)
    {
        if (iv == 0 || iv_len != 16)
            return STATUS_INVALID_PARAMETER;
        aes_cbc_encrypt(in, in_len, key->round_keys, key->rounds, iv, out);
    }
    else
    {
        for (ULONG off = 0; off < in_len; off += 16)
        {
            unsigned char block[16];
            for (int i = 0; i < 16; ++i)
                block[i] = in[off + i];
            aes_encrypt_block(block, key->round_keys, key->rounds);
            for (int i = 0; i < 16; ++i)
                out[off + i] = block[i];
        }
    }
    if (used)
        *used = in_len;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS BCryptDecrypt(HANDLE k, unsigned char* in, ULONG in_len, void* padding_info,
                                             unsigned char* iv, ULONG iv_len, unsigned char* out, ULONG out_len,
                                             ULONG* used, ULONG flags)
{
    if (used)
        *used = 0;
    AesKeySlot* key = key_slot_from_handle(k);
    if (key == 0)
        return STATUS_INVALID_PARAMETER;
    /* GAP: no BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO (GCM/CCM tags) and no BCRYPT_BLOCK_PADDING (PKCS#7):
     * refused rather than silently ignored, so a caller never gets an untagged or unpadded result it
     * believes is authenticated or padded. Revisit with the AEAD / padding slice. */
    if (padding_info != 0 || flags != 0)
        return STATUS_NOT_SUPPORTED;
    if (in == 0)
        return STATUS_INVALID_PARAMETER;
    if (in_len == 0 || (in_len & 15u))
        return STATUS_INVALID_PARAMETER;
    if (out == 0)
    {
        if (used)
            *used = in_len;
        return STATUS_SUCCESS;
    }
    if (out_len < in_len)
        return STATUS_INVALID_PARAMETER;
    if (key->chain_mode == BCRYPT_CHAIN_CBC)
    {
        if (iv == 0 || iv_len != 16)
            return STATUS_INVALID_PARAMETER;
        aes_cbc_decrypt(in, in_len, key->round_keys, key->rounds, iv, out);
    }
    else
    {
        for (ULONG off = 0; off < in_len; off += 16)
        {
            unsigned char block[16];
            for (int i = 0; i < 16; ++i)
                block[i] = in[off + i];
            aes_decrypt_block(block, key->round_keys, key->rounds);
            for (int i = 0; i < 16; ++i)
                out[off + i] = block[i];
        }
    }
    if (used)
        *used = in_len;
    return STATUS_SUCCESS;
}

/* BCryptGetProperty handles the property names Windows callers most
 * often query: "HashDigestLength", "ObjectLength", "BlockLength".
 * Other properties return STATUS_NOT_FOUND. */
__declspec(dllexport) NTSTATUS BCryptGetProperty(HANDLE h, const wchar_t16* prop, unsigned char* out, ULONG len,
                                                 ULONG* result_len, ULONG flags)
{
    (void)flags;
    if (!prop)
        return STATUS_INVALID_PARAMETER;
    h = alg_from_pseudo(h);
    unsigned int sz = hash_size_for_alg(h);
    unsigned int block_len = 64;
    unsigned int object_len = (unsigned int)sizeof(HashSlot);
    HashKind handle_kind = HK_NONE;
    /* A hash handle is only honoured while its slot generation matches:
     * a stale handle must not read properties of a reused slot. */
    const HashSlot* hslot = sz == 0 ? hash_slot_from_handle(h, HK_NONE) : (const HashSlot*)0;
    if (hslot)
        handle_kind = hslot->kind;
    if (sz == 0 && hslot)
    {
        if (handle_kind == HK_SHA256)
            sz = 32;
        else if (handle_kind == HK_SHA384)
            sz = 48;
        else if (handle_kind == HK_SHA512)
            sz = 64;
        else if (handle_kind == HK_SHA1)
            sz = 20;
        else if (handle_kind == HK_MD5)
            sz = 16;
    }
    /* SHA-384 / SHA-512 use a 1024-bit (128 B) block; everything else
     * we ship is 512-bit (64 B). Object-length reports the slot payload
     * this heap-free implementation reserves per streaming hash. */
    const HANDLE base_alg = alg_base(h);
    const int is_sha512_family = (base_alg == BCRYPT_ALG_SHA384 || base_alg == BCRYPT_ALG_SHA512 ||
                                  handle_kind == HK_SHA384 || handle_kind == HK_SHA512);
    if (is_sha512_family)
        block_len = 128;
    else if (base_alg == BCRYPT_ALG_AES)
        block_len = 16;
    /* Only live handles answer: a hash algorithm or hash object (sz set),
     * or the AES / RNG providers. Anything else - including a stale hash
     * handle - is refused rather than described with zero lengths. */
    if (sz == 0 && base_alg != BCRYPT_ALG_AES && base_alg != BCRYPT_ALG_RNG)
        return STATUS_INVALID_HANDLE;
    if (wstr_eq(prop, "HashDigestLength"))
    {
        if (sz == 0)
            return STATUS_NOT_SUPPORTED;
        if (result_len)
            *result_len = 4;
        if (!out)
            return STATUS_SUCCESS;
        if (len < 4)
            return STATUS_INVALID_PARAMETER;
        out[0] = (unsigned char)(sz & 0xFF);
        out[1] = (unsigned char)((sz >> 8) & 0xFF);
        out[2] = 0;
        out[3] = 0;
        return STATUS_SUCCESS;
    }
    if (wstr_eq(prop, "ObjectLength") || wstr_eq(prop, "BlockLength"))
    {
        unsigned int v;
        if (wstr_eq(prop, "BlockLength"))
            v = block_len;
        else
            v = object_len;
        if (result_len)
            *result_len = 4;
        if (!out)
            return STATUS_SUCCESS;
        if (len < 4)
            return STATUS_INVALID_PARAMETER;
        out[0] = (unsigned char)(v & 0xFF);
        out[1] = (unsigned char)((v >> 8) & 0xFF);
        out[2] = (unsigned char)((v >> 16) & 0xFF);
        out[3] = (unsigned char)((v >> 24) & 0xFF);
        return STATUS_SUCCESS;
    }
    if (result_len)
        *result_len = len;
    return STATUS_NOT_FOUND;
}

/* BCryptGenRandom draws every byte from the kernel CSPRNG through
 * SYS_RANDOM_BYTES (212). It never executes RDRAND itself: the kernel mixes
 * that source in while its health checks pass, and a CPU generator that is
 * stuck at one value with the carry flag set looks healthy from here. If the
 * kernel cannot fill the buffer the call FAILS (STATUS_UNSUCCESSFUL); there
 * is no fallback generator. */
#define SYS_RANDOM_BYTES 212
/* The kernel caps one SYS_RANDOM_BYTES call at 1 MiB (kRandomBytesMax). */
#define BCRYPT_RANDOM_CHUNK_MAX (1ULL << 20)

#ifndef DUETOS_BCRYPT_HOST_TEST
/* Returns the byte count written; a short count means the kernel refused
 * the buffer or faulted part-way. Host tests supply their own definitions
 * (DUETOS_BCRYPT_HOST_TEST). */
static long long bcrypt_random_bytes(unsigned char* buf, unsigned long long len)
{
    long long got;
    __asm__ volatile("int $0x80"
                     : "=a"(got)
                     : "a"((long long)SYS_RANDOM_BYTES), "D"((long long)(unsigned long long)buf), "S"((long long)len)
                     : "memory");
    return got;
}
#endif /* DUETOS_BCRYPT_HOST_TEST */

__declspec(dllexport) NTSTATUS BCryptGenRandom(HANDLE alg, unsigned char* buf, ULONG len, ULONG flags)
{
    /* A NULL handle asks for the system generator and needs the flag. */
    alg = alg_from_pseudo(alg);
    if (alg == (HANDLE)0 ? (flags & BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 : alg != BCRYPT_ALG_RNG)
        return STATUS_INVALID_HANDLE;
    if (len == 0)
        return STATUS_SUCCESS;
    if (!buf)
        return STATUS_INVALID_PARAMETER;

    ULONG i = 0;
    while (i < len)
    {
        const unsigned long long room = (unsigned long long)(len - i);
        const unsigned long long chunk = room < BCRYPT_RANDOM_CHUNK_MAX ? room : BCRYPT_RANDOM_CHUNK_MAX;
        const long long got = bcrypt_random_bytes(buf + i, chunk);
        if (got < 0 || (unsigned long long)got != chunk)
            return STATUS_UNSUCCESSFUL;
        i += (ULONG)chunk;
    }
    return STATUS_SUCCESS;
}
