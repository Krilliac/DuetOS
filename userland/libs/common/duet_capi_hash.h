/*
 * userland/libs/common/duet_capi_hash.h -- legacy CryptoAPI hash and key
 * objects (CryptCreateHash / CryptHashData / CryptGetHashParam /
 * CryptSetHashParam / CryptDestroyHash / CryptDuplicateHash, CryptImportKey /
 * CryptGenKey / CryptDeriveKey / CryptSetKeyParam / CryptEncrypt /
 * CryptDecrypt / CryptDestroyKey) for CALG_MD5, CALG_SHA1, CALG_SHA_256, CALG_HMAC over
 * those three, and AES-128 / AES-256 in CBC mode with PKCS#5 padding, shared
 * by the 64-bit advapi32.dll and the i386 advapi32_32.dll so both bitnesses
 * run one implementation over the duet_hash.h and duet_aes.h reference cores.
 * Key objects (ALG_CLASS_DATA_ENCRYPT ALG_IDs) live in the same slot table as
 * hashes; the ALG_ID class tells the two kinds apart and every operation
 * refuses the wrong kind. Any other hash ALG_ID fails NTE_BAD_ALGID; no
 * placeholder digest is ever produced. RC2, RC4 and DES keys can be imported
 * (to key an HMAC) but never encrypt: CryptEncrypt / CryptDecrypt on them
 * fail NTE_BAD_ALGID.
 *
 * Header-only, static functions: each including DLL gets its own table
 * (per process), no cross-DLL coupling, no heap, no libc. Every entry
 * point returns 0 on success or the Win32 error code the export must set
 * with SetLastError before returning FALSE; provider validation and the
 * last-error call stay in the DLL.
 *
 * Objects live in a fixed 16-slot table. Each slot has one atomic state
 * word: generation << 2 | phase (0 free, 1 live, 2 destroyed but still
 * pinned, 3 being wiped).
 * Create/Duplicate claim free -> live and Destroy claims live ->
 * destroying with a CAS on the whole word, so of two concurrent destroys
 * exactly one wins and a stale handle (older generation) can never claim
 * a slot another thread re-created.
 *
 * Every operation that touches an object (HashData, GetHashParam, the
 * source of Duplicate) pins the slot first: it increments the slot's pin
 * count, then re-reads the state word and keeps the pin only if the slot
 * is still live with the handle's generation. Destroy moves live ->
 * destroying, which makes every later pin fail (a late call on the
 * handle reports NTE_BAD_HASH), and returns at once. The slot is wiped
 * and freed (destroying -> wiping -> free, next generation) by whichever
 * thread sees it destroying with no pins left: the destroyer itself, or
 * the last operation to unpin. So an operation already running on the
 * object finishes on that object, and a re-create can never reuse the
 * slot under it. Pin and destroy use full-barrier __sync operations, so
 * either the pinner sees "destroying" and backs out, or the reclaimer
 * sees the pin and leaves the wipe to that pin's release. Nothing ever
 * waits. Hashing one object from two threads at once remains the caller's
 * bug (same contract as Windows CSPs). Only 32-bit atomics are used (the
 * i386 DLL has no lock-free 64-bit RMW without cmpxchg8b).
 *
 * Handle encoding: 64-bit DLLs put the generation in the high 32 bits
 * (30 significant bits). A DLL that defines DUET_CAPI_HANDLE32 (i386,
 * HCRYPTHASH is 32 bits) gets 0xA5000000 | gen(20 bits) << 4 | slot, so
 * a stale handle aliases a live one only after 2^20 reuses of its slot.
 */
#ifndef DUETOS_COMMON_DUET_CAPI_HASH_H
#define DUETOS_COMMON_DUET_CAPI_HASH_H

#include "duet_aes.h"
#include "duet_hash.h"

#define DUET_CAPI_CALG_MD5 0x8003u
#define DUET_CAPI_CALG_SHA1 0x8004u
#define DUET_CAPI_CALG_SHA_256 0x800Cu
#define DUET_CAPI_CALG_HMAC 0x8009u
#define DUET_CAPI_CALG_RC2 0x6602u
#define DUET_CAPI_CALG_AES_128 0x660Eu
#define DUET_CAPI_CALG_AES_192 0x660Fu
#define DUET_CAPI_CALG_AES_256 0x6610u
#define DUET_CAPI_ALG_CLASS_MASK 0xE000u
#define DUET_CAPI_ALG_CLASS_DATA_ENCRYPT 0x6000u
#define DUET_CAPI_HP_HMAC_INFO 0x0005u
#define DUET_CAPI_PLAINTEXTKEYBLOB 0x08u
#define DUET_CAPI_CUR_BLOB_VERSION 0x02u
#define DUET_CAPI_KEYBLOB_HDR 12u /* BLOBHEADER (8) + dwKeySize (4) */
#define DUET_CAPI_CRYPT_EXPORTABLE 0x0001u
#define DUET_CAPI_CRYPT_IPSEC_HMAC_KEY 0x0100u
#define DUET_CAPI_RC2_PLAIN_MAX 16u /* RC2 keys above this need CRYPT_IPSEC_HMAC_KEY */
#define DUET_CAPI_KEY_MAX 256u
#define DUET_CAPI_HMAC_BLOCK 64u /* MD5 / SHA-1 / SHA-256 block size */
#define DUET_CAPI_AES_BLOCK 16u
#define DUET_CAPI_HP_ALGID 0x0001u
#define DUET_CAPI_HP_HASHVAL 0x0002u
#define DUET_CAPI_HP_HASHSIZE 0x0004u
#define DUET_CAPI_KP_IV 1u
#define DUET_CAPI_KP_PADDING 3u
#define DUET_CAPI_KP_MODE 4u
#define DUET_CAPI_PKCS5_PADDING 1u
#define DUET_CAPI_CRYPT_MODE_CBC 1u
#define DUET_CAPI_CRYPT_USERDATA 0x0001u
#define DUET_CAPI_ERROR_INVALID_HANDLE 6u
#define DUET_CAPI_ERROR_INVALID_PARAMETER 87u
#define DUET_CAPI_ERROR_MORE_DATA 234u
#define DUET_CAPI_NTE_BAD_HASH 0x80090002u
#define DUET_CAPI_NTE_BAD_DATA 0x80090005u
#define DUET_CAPI_NTE_BAD_VER 0x80090007u
#define DUET_CAPI_NTE_BAD_KEY 0x80090003u
#define DUET_CAPI_NTE_BAD_ALGID 0x80090008u
#define DUET_CAPI_NTE_BAD_FLAGS 0x80090009u
#define DUET_CAPI_NTE_BAD_TYPE 0x8009000Au
#define DUET_CAPI_NTE_BAD_HASH_STATE 0x8009000Cu
#define DUET_CAPI_NTE_NO_MEMORY 0x8009000Eu
/* The CSP handle CryptAcquireContext hands out in both bitnesses. */
#define DUET_CAPI_PROV_HANDLE 0xC597001u

#define DUET_CAPI_SLOTS 16u
#define DUET_CAPI_FREE 0u
#define DUET_CAPI_LIVE 1u
#define DUET_CAPI_DESTROYING 2u /* unreachable; waiting for pins to drain */
/* WIPING: one thread owns the slot exclusively, reclaiming it or building a
 * new object (duet_capi_claim .. duet_capi_publish); never pinnable. */
#define DUET_CAPI_WIPING 3u
#define DUET_CAPI_PHASE(s) ((s) & 3u)
#define DUET_CAPI_GEN(s) ((s) >> 2)

#ifdef DUET_CAPI_HANDLE32
#define DUET_CAPI_GEN_MASK 0xFFFFFu
#else
#define DUET_CAPI_GEN_MASK 0x3FFFFFFFu
#endif

typedef union
{
    Md5 md5;
    Sha1 sha1;
    Sha256 sha256;
} DuetCapiHashCtx;

typedef struct
{
    volatile unsigned int state;           /* generation << 2 | phase */
    volatile unsigned int pins;            /* operations in flight on this slot */
    unsigned int alg_id;                   /* hash ALG_ID, CALG_HMAC, or a key object's data-encrypt ALG_ID */
    unsigned int hash_len;                 /* digest bytes; 0 for keys and for an HMAC before HP_HMAC_INFO */
    int finished;                          /* HP_HASHVAL was read: the digest is fixed */
    unsigned int inner_alg;                /* CALG_HMAC only: hash chosen by HP_HMAC_INFO, 0 until then */
    unsigned int key_len;                  /* key object: raw key bytes; HMAC: raw key, then 64 once armed */
    int aes_rounds;                        /* key object: 10 or 14 when it can encrypt, else 0 */
    unsigned char key[DUET_CAPI_KEY_MAX];  /* key object raw bytes; HMAC: raw key, then the 64-byte K0 */
    unsigned char rk[240];                 /* key object: AES round keys */
    unsigned char iv[DUET_CAPI_AES_BLOCK]; /* key object: CBC chaining value */
    /* key object: KP_IV, where every message's chain starts (zero by default) */
    unsigned char iv0[DUET_CAPI_AES_BLOCK];
    unsigned char digest[32];
    DuetCapiHashCtx u;
} DuetCapiHash;

static DuetCapiHash g_duet_capi_hashes[DUET_CAPI_SLOTS];

static void duet_capi_wipe(void* p, unsigned long n)
{
    volatile unsigned char* b = (volatile unsigned char*)p;
    for (unsigned long i = 0; i < n; ++i)
        b[i] = 0;
}

#define DUET_CAPI_MAYBE_UNUSED __attribute__((unused))

static unsigned long long duet_capi_encode(unsigned int slot, unsigned int gen)
{
#ifdef DUET_CAPI_HANDLE32
    return 0xA5000000ull | ((unsigned long long)(gen & DUET_CAPI_GEN_MASK) << 4) | slot;
#else
    return ((unsigned long long)gen << 32) | (0xA5000001ull + slot);
#endif
}

/* Slot index and generation named by a handle; 0 if it is not one of ours. */
static int duet_capi_decode(unsigned long long h, unsigned int* slot, unsigned int* gen)
{
#ifdef DUET_CAPI_HANDLE32
    if ((h & 0xFF000000ull) != 0xA5000000ull || (h >> 32) != 0)
        return 0;
    *slot = (unsigned int)(h & 0xFu);
    *gen = (unsigned int)((h >> 4) & DUET_CAPI_GEN_MASK);
    return 1;
#else
    const unsigned long long low = h & 0xFFFFFFFFull;
    if (low < 0xA5000001ull || low >= 0xA5000001ull + DUET_CAPI_SLOTS)
        return 0;
    *slot = (unsigned int)(low - 0xA5000001ull);
    *gen = (unsigned int)(h >> 32);
    return 1;
#endif
}

/* Pin the live object a handle names, or return 0 (stale generation,
 * freed, being destroyed or foreign). A non-null result must be released
 * with duet_capi_unpin once the caller has finished with the object. */
static void duet_capi_unpin(DuetCapiHash* st);

/* Wipe and free a destroyed slot once no operation holds it. Called by the
 * destroyer and by every unpin; the CAS to "wiping" lets exactly one of
 * them do it. Callers come straight from a seq_cst RMW (the destroy CAS or
 * the unpin decrement), and the pins load is seq_cst too, so it pairs with
 * duet_capi_pin's increment + state load (store-buffer pattern). */
static void duet_capi_try_reclaim(DuetCapiHash* st)
{
    const unsigned int s = __atomic_load_n(&st->state, __ATOMIC_SEQ_CST);
    if (DUET_CAPI_PHASE(s) != DUET_CAPI_DESTROYING || __atomic_load_n(&st->pins, __ATOMIC_SEQ_CST) != 0)
        return;
    /* No new pin can succeed (the slot is not live), so once this CAS wins
     * no operation touches the object again. */
    if (!__sync_bool_compare_and_swap(&st->state, s, (s & ~3u) | DUET_CAPI_WIPING))
        return;
    duet_capi_wipe(&st->u, sizeof(st->u));
    duet_capi_wipe(st->digest, sizeof(st->digest));
    duet_capi_wipe(st->key, sizeof(st->key));
    duet_capi_wipe(st->rk, sizeof(st->rk));
    duet_capi_wipe(st->iv, sizeof(st->iv));
    duet_capi_wipe(st->iv0, sizeof(st->iv0));
    st->key_len = 0;
    st->aes_rounds = 0;
    st->inner_alg = 0;
    st->finished = 0;
    st->alg_id = 0;
    st->hash_len = 0;
    /* Release: the wipe is visible before a claimer sees the slot free. */
    __atomic_store_n(&st->state, ((DUET_CAPI_GEN(s) + 1u) & DUET_CAPI_GEN_MASK) << 2, __ATOMIC_RELEASE);
}

static DuetCapiHash* duet_capi_pin(unsigned long long h)
{
    unsigned int slot = 0;
    unsigned int gen = 0;
    if (!duet_capi_decode(h, &slot, &gen))
        return 0;
    DuetCapiHash* st = &g_duet_capi_hashes[slot];
    /* seq_cst increment then seq_cst load: either this load sees the
     * destroyer's CAS, or the reclaimer's pins load sees this pin. */
    __sync_fetch_and_add(&st->pins, 1u);
    const unsigned int s = __atomic_load_n(&st->state, __ATOMIC_SEQ_CST);
    if (DUET_CAPI_PHASE(s) != DUET_CAPI_LIVE || DUET_CAPI_GEN(s) != gen)
    {
        duet_capi_unpin(st); /* may be the release a pending reclaim waits on */
        return 0;
    }
    return st;
}

static void duet_capi_unpin(DuetCapiHash* st)
{
    if (__sync_sub_and_fetch(&st->pins, 1u) == 0)
        duet_capi_try_reclaim(st);
}

/* Key objects carry an ALG_CLASS_DATA_ENCRYPT ALG_ID; everything else is a hash. */
static int duet_capi_is_key_alg(unsigned int alg)
{
    return (alg & DUET_CAPI_ALG_CLASS_MASK) == DUET_CAPI_ALG_CLASS_DATA_ENCRYPT;
}

/* Pin a live object of the wanted kind (want_key 1 = key, 0 = hash), or 0.
 * A handle of the other kind is refused so a hash handle can never be
 * destroyed or used as a key (and vice versa). */
static DuetCapiHash* duet_capi_pin_kind(unsigned long long h, int want_key)
{
    DuetCapiHash* st = duet_capi_pin(h);
    if (!st)
        return 0;
    if (duet_capi_is_key_alg(st->alg_id) != want_key)
    {
        duet_capi_unpin(st);
        return 0;
    }
    return st;
}

/* Digest size of a hash core, 0 when there is none. */
static unsigned int duet_capi_digest_len(unsigned int alg)
{
    if (alg == DUET_CAPI_CALG_MD5)
        return 16;
    if (alg == DUET_CAPI_CALG_SHA1)
        return 20;
    if (alg == DUET_CAPI_CALG_SHA_256)
        return 32;
    return 0;
}

static void duet_capi_ctx_init(DuetCapiHashCtx* c, unsigned int alg)
{
    if (alg == DUET_CAPI_CALG_MD5)
        Md5Init(&c->md5);
    else if (alg == DUET_CAPI_CALG_SHA1)
        Sha1Init(&c->sha1);
    else
        Sha256Init(&c->sha256);
}

static void duet_capi_ctx_update(DuetCapiHashCtx* c, unsigned int alg, const unsigned char* data, unsigned int len)
{
    if (alg == DUET_CAPI_CALG_MD5)
        Md5Update(&c->md5, data, len);
    else if (alg == DUET_CAPI_CALG_SHA1)
        Sha1Update(&c->sha1, data, len);
    else
        Sha256Update(&c->sha256, data, len);
}

static void duet_capi_ctx_final(DuetCapiHashCtx* c, unsigned int alg, unsigned char* out)
{
    if (alg == DUET_CAPI_CALG_MD5)
        Md5Final(&c->md5, out);
    else if (alg == DUET_CAPI_CALG_SHA1)
        Sha1Final(&c->sha1, out);
    else
        Sha256Final(&c->sha256, out);
}

/* One-shot digest of `len` bytes with hash `alg`. */
static void duet_capi_digest(unsigned int alg, const unsigned char* data, unsigned int len, unsigned char* out)
{
    DuetCapiHashCtx c;
    duet_capi_ctx_init(&c, alg);
    duet_capi_ctx_update(&c, alg, data, len);
    duet_capi_ctx_final(&c, alg, out);
    duet_capi_wipe(&c, sizeof(c));
}

/* HP_HMAC_INFO accepted: derive K0 (RFC 2104: a key longer than the 64-byte
 * block is hashed first, then zero-padded) and start the inner hash over
 * K0 ^ ipad. The raw key is replaced by K0 and wiped when the digest is read. */
static void duet_capi_arm_hmac(DuetCapiHash* st, unsigned int hash_alg)
{
    unsigned char k0[DUET_CAPI_HMAC_BLOCK];
    for (unsigned int i = 0; i < DUET_CAPI_HMAC_BLOCK; ++i)
        k0[i] = 0;
    if (st->key_len > DUET_CAPI_HMAC_BLOCK)
        duet_capi_digest(hash_alg, st->key, st->key_len, k0);
    else
        for (unsigned int i = 0; i < st->key_len; ++i)
            k0[i] = st->key[i];
    duet_capi_wipe(st->key, sizeof(st->key));
    for (unsigned int i = 0; i < DUET_CAPI_HMAC_BLOCK; ++i)
        st->key[i] = k0[i];
    st->key_len = DUET_CAPI_HMAC_BLOCK;
    st->inner_alg = hash_alg;
    st->hash_len = duet_capi_digest_len(hash_alg);
    for (unsigned int i = 0; i < DUET_CAPI_HMAC_BLOCK; ++i)
        k0[i] ^= 0x36u;
    duet_capi_ctx_init(&st->u, hash_alg);
    duet_capi_ctx_update(&st->u, hash_alg, k0, DUET_CAPI_HMAC_BLOCK);
    duet_capi_wipe(k0, sizeof(k0));
}

/* Claim a free slot (free -> building); 0 when all are in use. The slot stays
 * in the WIPING phase, which duet_capi_pin refuses, until the caller has set
 * every field (alg_id first among them) and calls duet_capi_publish: a
 * concurrent operation on the predictable handle value can never see a
 * half-built object, nor read a not-yet-typed slot as a hash. */
static DuetCapiHash* duet_capi_claim(unsigned long long* handle)
{
    for (unsigned int i = 0; i < DUET_CAPI_SLOTS; ++i)
    {
        DuetCapiHash* st = &g_duet_capi_hashes[i];
        const unsigned int s = __atomic_load_n(&st->state, __ATOMIC_ACQUIRE);
        if (DUET_CAPI_PHASE(s) != DUET_CAPI_FREE || !__sync_bool_compare_and_swap(&st->state, s, s | DUET_CAPI_WIPING))
            continue;
        *handle = duet_capi_encode(i, DUET_CAPI_GEN(s));
        return st;
    }
    return 0;
}

/* building -> live. Seq_cst store: every field written since duet_capi_claim
 * is visible to a thread whose pin sees the live state. */
static void duet_capi_publish(DuetCapiHash* st)
{
    const unsigned int s = __atomic_load_n(&st->state, __ATOMIC_RELAXED);
    __atomic_store_n(&st->state, (s & ~3u) | DUET_CAPI_LIVE, __ATOMIC_SEQ_CST);
}

/* CryptCreateHash core (the DLL has already validated hProv). CALG_HMAC takes
 * a key object (hkey) whose bytes are copied in, so the hash does not depend
 * on the key's lifetime; it stays unusable until HP_HMAC_INFO names the hash. */
static unsigned int duet_capi_create(unsigned int algid, unsigned long long hkey, unsigned int flags,
                                     unsigned long long* out)
{
    if (!out)
        return DUET_CAPI_ERROR_INVALID_PARAMETER;
    *out = 0;
    if (flags != 0)
        return DUET_CAPI_NTE_BAD_FLAGS;
    const unsigned int len = duet_capi_digest_len(algid);
    DuetCapiHash* key = 0;
    if (algid == DUET_CAPI_CALG_HMAC)
    {
        key = duet_capi_pin_kind(hkey, 1);
        if (!key)
            return DUET_CAPI_NTE_BAD_KEY;
    }
    else if (len == 0)
        return DUET_CAPI_NTE_BAD_ALGID; /* includes the other keyed MAC ALG_IDs */
    else if (hkey != 0)
        return DUET_CAPI_NTE_BAD_KEY; /* MD5/SHA take no key */
    unsigned long long h = 0;
    DuetCapiHash* st = duet_capi_claim(&h);
    if (!st)
    {
        if (key)
            duet_capi_unpin(key);
        return DUET_CAPI_NTE_NO_MEMORY;
    }
    st->alg_id = algid;
    st->hash_len = len;
    st->finished = 0;
    st->inner_alg = 0;
    st->key_len = 0;
    if (key)
    {
        for (unsigned int i = 0; i < key->key_len; ++i)
            st->key[i] = key->key[i];
        st->key_len = key->key_len;
        duet_capi_unpin(key);
    }
    else
        duet_capi_ctx_init(&st->u, algid);
    duet_capi_publish(st);
    *out = h;
    return 0;
}

/* CryptDuplicateHash core: an independent copy of the current state
 * (running or finished). reserved_set: pdwReserved was non-NULL. */
DUET_CAPI_MAYBE_UNUSED static unsigned int duet_capi_duplicate(unsigned long long h, int reserved_set,
                                                               unsigned int flags, unsigned long long* out)
{
    if (!out || reserved_set)
        return DUET_CAPI_ERROR_INVALID_PARAMETER;
    *out = 0;
    if (flags != 0)
        return DUET_CAPI_NTE_BAD_FLAGS;
    DuetCapiHash* src = duet_capi_pin_kind(h, 0);
    if (!src)
        return DUET_CAPI_NTE_BAD_HASH;
    unsigned long long nh = 0;
    DuetCapiHash* dst = duet_capi_claim(&nh);
    if (!dst)
    {
        duet_capi_unpin(src);
        return DUET_CAPI_NTE_NO_MEMORY;
    }
    dst->alg_id = src->alg_id;
    dst->hash_len = src->hash_len;
    dst->finished = src->finished;
    dst->inner_alg = src->inner_alg;
    dst->key_len = src->key_len;
    const unsigned char* from = (const unsigned char*)&src->u;
    unsigned char* to = (unsigned char*)&dst->u;
    for (unsigned long i = 0; i < sizeof(dst->u); ++i)
        to[i] = from[i];
    for (unsigned long i = 0; i < sizeof(dst->digest); ++i)
        dst->digest[i] = src->digest[i];
    for (unsigned long i = 0; i < sizeof(dst->key); ++i)
        dst->key[i] = src->key[i];
    duet_capi_unpin(src);
    duet_capi_publish(dst);
    *out = nh;
    return 0;
}

/* CryptHashData on a pinned object. */
static unsigned int duet_capi_update(DuetCapiHash* st, const unsigned char* data, unsigned int len, unsigned int flags)
{
    if ((flags & ~DUET_CAPI_CRYPT_USERDATA) != 0)
        return DUET_CAPI_NTE_BAD_FLAGS;
    if (st->finished)
        return DUET_CAPI_NTE_BAD_HASH_STATE;
    if (st->alg_id == DUET_CAPI_CALG_HMAC && st->inner_alg == 0)
        return DUET_CAPI_NTE_BAD_HASH_STATE; /* HP_HMAC_INFO not set yet */
    if (len != 0 && !data)
        return DUET_CAPI_ERROR_INVALID_PARAMETER;
    duet_capi_ctx_update(&st->u, st->alg_id == DUET_CAPI_CALG_HMAC ? st->inner_alg : st->alg_id, data, len);
    return 0;
}

static unsigned int duet_capi_hash_data(unsigned long long h, const unsigned char* data, unsigned int len,
                                        unsigned int flags)
{
    DuetCapiHash* st = duet_capi_pin_kind(h, 0);
    if (!st)
        return DUET_CAPI_NTE_BAD_HASH;
    const unsigned int err = duet_capi_update(st, data, len, flags);
    duet_capi_unpin(st);
    return err;
}

/* DWORD-valued HP_* parameter: size query with data NULL; ERROR_MORE_DATA
 * (with the needed size) for a short buffer. */
static unsigned int duet_capi_put_dword(unsigned int v, unsigned char* data, unsigned int* len)
{
    if (!data)
    {
        *len = 4u;
        return 0;
    }
    if (*len < 4u)
    {
        *len = 4u;
        return DUET_CAPI_ERROR_MORE_DATA;
    }
    data[0] = (unsigned char)(v & 0xFFu);
    data[1] = (unsigned char)((v >> 8) & 0xFFu);
    data[2] = (unsigned char)((v >> 16) & 0xFFu);
    data[3] = (unsigned char)((v >> 24) & 0xFFu);
    *len = 4u;
    return 0;
}

/* Fix the digest (first HP_HASHVAL read): HMAC finishes the inner hash, then
 * hashes K0 ^ opad followed by the inner digest. Key material is wiped. */
static void duet_capi_finish(DuetCapiHash* st)
{
    if (st->alg_id == DUET_CAPI_CALG_HMAC)
    {
        const unsigned int alg = st->inner_alg;
        unsigned char inner[32];
        unsigned char pad[DUET_CAPI_HMAC_BLOCK];
        duet_capi_ctx_final(&st->u, alg, inner);
        for (unsigned int i = 0; i < DUET_CAPI_HMAC_BLOCK; ++i)
            pad[i] = (unsigned char)(st->key[i] ^ 0x5Cu);
        duet_capi_ctx_init(&st->u, alg);
        duet_capi_ctx_update(&st->u, alg, pad, DUET_CAPI_HMAC_BLOCK);
        duet_capi_ctx_update(&st->u, alg, inner, st->hash_len);
        duet_capi_ctx_final(&st->u, alg, st->digest);
        duet_capi_wipe(inner, sizeof(inner));
        duet_capi_wipe(pad, sizeof(pad));
        duet_capi_wipe(st->key, sizeof(st->key));
        st->key_len = 0;
    }
    else
        duet_capi_ctx_final(&st->u, st->alg_id, st->digest);
    duet_capi_wipe(&st->u, sizeof(st->u));
    st->finished = 1;
}

/* CryptGetHashParam on a pinned object. */
static unsigned int duet_capi_param(DuetCapiHash* st, unsigned int param, unsigned char* data, unsigned int* len,
                                    unsigned int flags)
{
    if (!len)
        return DUET_CAPI_ERROR_INVALID_PARAMETER;
    if (flags != 0)
        return DUET_CAPI_NTE_BAD_FLAGS;
    if (param == DUET_CAPI_HP_ALGID)
        return duet_capi_put_dword(st->alg_id, data, len);
    if (param == DUET_CAPI_HP_HASHSIZE)
        return duet_capi_put_dword(st->hash_len, data, len);
    if (param != DUET_CAPI_HP_HASHVAL)
        return DUET_CAPI_NTE_BAD_TYPE;
    if (st->alg_id == DUET_CAPI_CALG_HMAC && st->inner_alg == 0)
        return DUET_CAPI_NTE_BAD_HASH_STATE; /* HP_HMAC_INFO not set yet */

    const unsigned int n = st->hash_len;
    if (!data)
    {
        *len = n; /* size query does not finish the hash */
        return 0;
    }
    if (*len < n)
    {
        *len = n;
        return DUET_CAPI_ERROR_MORE_DATA;
    }
    /* First read fixes the digest; later reads return the same value and
     * CryptHashData then fails NTE_BAD_HASH_STATE (CSP semantics). */
    if (!st->finished)
        duet_capi_finish(st);
    for (unsigned int i = 0; i < n; ++i)
        data[i] = st->digest[i];
    *len = n;
    return 0;
}

static unsigned int duet_capi_get_param(unsigned long long h, unsigned int param, unsigned char* data,
                                        unsigned int* len, unsigned int flags)
{
    DuetCapiHash* st = duet_capi_pin_kind(h, 0);
    if (!st)
        return DUET_CAPI_NTE_BAD_HASH;
    const unsigned int err = duet_capi_param(st, param, data, len, flags);
    duet_capi_unpin(st);
    return err;
}

/* CryptSetHashParam core. The DLL unpacks HMAC_INFO (its pointer width
 * differs per bitness): have_info = pbData non-NULL, custom_pads = a
 * non-empty pbInnerString / pbOuterString was supplied.
 * GAP: only HP_HMAC_INFO is settable; installing HP_HASHVAL needs a signature
 * engine - revisit with CryptVerifySignature.
 * GAP: custom HMAC_INFO pad strings are refused (RFC 2104 0x36/0x5C only) -
 * revisit if a caller needs them. */
DUET_CAPI_MAYBE_UNUSED static unsigned int duet_capi_set_param(unsigned long long h, unsigned int param, int have_info,
                                                               unsigned int hash_alg, int custom_pads,
                                                               unsigned int flags)
{
    DuetCapiHash* st = duet_capi_pin_kind(h, 0);
    if (!st)
        return DUET_CAPI_NTE_BAD_HASH;
    unsigned int err = 0;
    if (flags != 0)
        err = DUET_CAPI_NTE_BAD_FLAGS;
    else if (param != DUET_CAPI_HP_HMAC_INFO)
        err = DUET_CAPI_NTE_BAD_TYPE; // GAP: HP_HASHVAL set unsupported (see above)
    else if (!have_info)
        err = DUET_CAPI_ERROR_INVALID_PARAMETER;
    else if (st->alg_id != DUET_CAPI_CALG_HMAC)
        err = DUET_CAPI_NTE_BAD_TYPE;
    else if (st->inner_alg != 0 || st->finished)
        err = DUET_CAPI_NTE_BAD_HASH_STATE;
    else if (duet_capi_digest_len(hash_alg) == 0)
        err = DUET_CAPI_NTE_BAD_ALGID;
    else if (custom_pads)
        err = DUET_CAPI_NTE_BAD_DATA; // GAP: custom pads refused (see above)
    else
        duet_capi_arm_hmac(st, hash_alg);
    duet_capi_unpin(st);
    return err;
}

/* Destroy an object of the wanted kind. The kind is checked on a pin first so
 * CryptDestroyHash on a key (or CryptDestroyKey on a hash) fails instead of
 * freeing the wrong object; the generation CAS below still decides which of
 * several racing destroys wins. */
static unsigned int duet_capi_destroy_kind(unsigned long long h, int want_key, unsigned int bad)
{
    unsigned int slot = 0;
    unsigned int gen = 0;
    if (!duet_capi_decode(h, &slot, &gen) || gen > DUET_CAPI_GEN_MASK)
        return bad;
    DuetCapiHash* pin = duet_capi_pin_kind(h, want_key);
    if (!pin)
        return bad;
    duet_capi_unpin(pin);
    DuetCapiHash* st = &g_duet_capi_hashes[slot];
    /* Claim exactly this generation's live object; a racing destroy (or a
     * stale handle after the slot was re-created) loses the CAS. */
    if (!__sync_bool_compare_and_swap(&st->state, (gen << 2) | DUET_CAPI_LIVE, (gen << 2) | DUET_CAPI_DESTROYING))
        return bad;
    /* Later pins now fail. Reclaim now if nothing is in flight; otherwise
     * the last operation to unpin reclaims the slot. */
    duet_capi_try_reclaim(st);
    return 0;
}

static unsigned int duet_capi_destroy(unsigned long long h)
{
    return duet_capi_destroy_kind(h, 0, DUET_CAPI_NTE_BAD_HASH);
}

DUET_CAPI_MAYBE_UNUSED static unsigned int duet_capi_destroy_key(unsigned long long h)
{
    return duet_capi_destroy_kind(h, 1, DUET_CAPI_NTE_BAD_KEY);
}

/* ------------------------------------------------------------------ keys */

static unsigned int duet_capi_le32(const unsigned char* p)
{
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8) | ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}

/* Expand the AES schedule for a key object that can encrypt (AES-128 with 16
 * bytes or AES-256 with 32 bytes); any other key stays HMAC-only. */
static void duet_capi_key_prepare(DuetCapiHash* st)
{
    st->aes_rounds = 0;
    for (unsigned int i = 0; i < DUET_CAPI_AES_BLOCK; ++i)
    {
        st->iv[i] = 0;
        st->iv0[i] = 0;
    }
    if ((st->alg_id == DUET_CAPI_CALG_AES_128 && st->key_len == 16u) ||
        (st->alg_id == DUET_CAPI_CALG_AES_256 && st->key_len == 32u))
        st->aes_rounds = aes_key_expansion(st->key, st->key_len, st->rk);
}

/* A cipher ALG_ID this core can run: AES-128 / AES-256 (owner decision 19). */
static unsigned int duet_capi_aes_key_bytes(unsigned int alg)
{
    if (alg == DUET_CAPI_CALG_AES_128)
        return 16u;
    if (alg == DUET_CAPI_CALG_AES_256)
        return 32u;
    return 0u;
}

/* Key-size bits CryptGenKey / CryptDeriveKey accept in the high word of dwFlags:
 * 0 (take the ALG_ID's size) or exactly the ALG_ID's size. */
static unsigned int duet_capi_check_key_flags(unsigned int alg_bytes, unsigned int flags)
{
    const unsigned int bits = flags >> 16;
    if ((flags & 0xFFFFu & ~DUET_CAPI_CRYPT_EXPORTABLE) != 0)
        return DUET_CAPI_NTE_BAD_FLAGS;
    if (bits != 0 && bits != alg_bytes * 8u)
        return DUET_CAPI_NTE_BAD_FLAGS;
    return 0;
}

/* CryptImportKey core for a PLAINTEXTKEYBLOB: BLOBHEADER{bType, bVersion,
 * reserved, aiKeyAlg}, dwKeySize, key bytes. The DLL has validated hProv.
 * hpubkey must be 0. Any data-encrypt ALG_ID imports (so an RC2-class key can
 * key an HMAC, as on Windows); only AES-128 / AES-256 keys can encrypt. */
DUET_CAPI_MAYBE_UNUSED static unsigned int duet_capi_import_key(const unsigned char* blob, unsigned int blob_len,
                                                                unsigned long long hpubkey, unsigned int flags,
                                                                unsigned long long* out)
{
    if (!out)
        return DUET_CAPI_ERROR_INVALID_PARAMETER;
    *out = 0;
    if (!blob)
        return DUET_CAPI_ERROR_INVALID_PARAMETER;
    if (hpubkey != 0)
        return DUET_CAPI_NTE_BAD_KEY;
    if ((flags & ~(DUET_CAPI_CRYPT_EXPORTABLE | DUET_CAPI_CRYPT_IPSEC_HMAC_KEY)) != 0)
        return DUET_CAPI_NTE_BAD_FLAGS;
    if (blob_len < DUET_CAPI_KEYBLOB_HDR)
        return DUET_CAPI_NTE_BAD_DATA;
    if (blob[0] != DUET_CAPI_PLAINTEXTKEYBLOB)
        return DUET_CAPI_NTE_BAD_TYPE;
    if (blob[1] != DUET_CAPI_CUR_BLOB_VERSION)
        return DUET_CAPI_NTE_BAD_VER;
    const unsigned int alg = duet_capi_le32(blob + 4);
    const unsigned int klen = duet_capi_le32(blob + 8);
    if (!duet_capi_is_key_alg(alg))
        return DUET_CAPI_NTE_BAD_ALGID;
    if (klen == 0 || klen > DUET_CAPI_KEY_MAX || klen > blob_len - DUET_CAPI_KEYBLOB_HDR)
        return DUET_CAPI_NTE_BAD_DATA;
    if (alg == DUET_CAPI_CALG_RC2 && klen > DUET_CAPI_RC2_PLAIN_MAX && (flags & DUET_CAPI_CRYPT_IPSEC_HMAC_KEY) == 0)
        return DUET_CAPI_NTE_BAD_DATA;
    if ((alg == DUET_CAPI_CALG_AES_128 && klen != 16u) || (alg == DUET_CAPI_CALG_AES_192 && klen != 24u) ||
        (alg == DUET_CAPI_CALG_AES_256 && klen != 32u))
        return DUET_CAPI_NTE_BAD_DATA;
    unsigned long long h = 0;
    DuetCapiHash* st = duet_capi_claim(&h);
    if (!st)
        return DUET_CAPI_NTE_NO_MEMORY;
    st->alg_id = alg;
    st->hash_len = 0;
    st->finished = 0;
    st->inner_alg = 0;
    st->key_len = klen;
    for (unsigned int i = 0; i < klen; ++i)
        st->key[i] = blob[DUET_CAPI_KEYBLOB_HDR + i];
    duet_capi_key_prepare(st);
    duet_capi_publish(st);
    *out = h;
    return 0;
}

/* CryptGenKey core for AES-128 / AES-256. `rnd` holds `rnd_len` bytes from the
 * DLL's CSPRNG (at least the key size). RC2 / RC4 / DES and AES-192 fail
 * NTE_BAD_ALGID.
 * The IV is zero until CryptSetKeyParam(KP_IV) sets one.
 * GAP: the key cannot be exported (no CryptExportKey) - revisit with that export. */
DUET_CAPI_MAYBE_UNUSED static unsigned int duet_capi_gen_key(unsigned int alg, unsigned int flags,
                                                             const unsigned char* rnd, unsigned int rnd_len,
                                                             unsigned long long* out)
{
    if (!out)
        return DUET_CAPI_ERROR_INVALID_PARAMETER;
    *out = 0;
    const unsigned int klen = duet_capi_aes_key_bytes(alg);
    if (klen == 0)
        return DUET_CAPI_NTE_BAD_ALGID;
    const unsigned int ferr = duet_capi_check_key_flags(klen, flags);
    if (ferr)
        return ferr;
    if (!rnd || rnd_len < klen)
        return DUET_CAPI_ERROR_INVALID_PARAMETER;
    unsigned long long h = 0;
    DuetCapiHash* st = duet_capi_claim(&h);
    if (!st)
        return DUET_CAPI_NTE_NO_MEMORY;
    st->alg_id = alg;
    st->hash_len = 0;
    st->finished = 0;
    st->inner_alg = 0;
    st->key_len = klen;
    for (unsigned int i = 0; i < klen; ++i)
        st->key[i] = rnd[i];
    duet_capi_key_prepare(st);
    duet_capi_publish(st);
    *out = h;
    return 0;
}

/* CryptDeriveKey core. The base hash is completed (a later CryptHashData fails
 * NTE_BAD_HASH_STATE, as on Windows). Key bytes: a SHA-2 digest (SHA-256, the
 * only one supported) supplies its leading bytes; for every other hash (MD5,
 * SHA-1) the CryptoAPI expansion H(0x36-pad ^ digest) || H(0x5C-pad ^ digest)
 * is applied for AES keys regardless of the key length (MS Learn CryptDeriveKey
 * Remarks; verified against Windows 11 for AES-128 and AES-256).
 * GAP: an HMAC hash cannot seed a key (NTE_BAD_HASH_STATE) - revisit if needed. */
DUET_CAPI_MAYBE_UNUSED static unsigned int duet_capi_derive_key(unsigned int alg, unsigned long long hhash,
                                                                unsigned int flags, unsigned long long* out)
{
    if (!out)
        return DUET_CAPI_ERROR_INVALID_PARAMETER;
    *out = 0;
    const unsigned int klen = duet_capi_aes_key_bytes(alg);
    if (klen == 0)
        return DUET_CAPI_NTE_BAD_ALGID;
    const unsigned int ferr = duet_capi_check_key_flags(klen, flags);
    if (ferr)
        return ferr;
    DuetCapiHash* src = duet_capi_pin_kind(hhash, 0);
    if (!src)
        return DUET_CAPI_NTE_BAD_HASH;
    if (src->alg_id == DUET_CAPI_CALG_HMAC)
    {
        duet_capi_unpin(src);
        return DUET_CAPI_NTE_BAD_HASH_STATE;
    }
    const unsigned int halg = src->alg_id;
    const unsigned int dlen = src->hash_len;
    unsigned char dg[32];
    /* Windows completes the base hash here: a later CryptHashData fails
     * NTE_BAD_HASH_STATE and HP_HASHVAL still returns this digest. */
    if (!src->finished)
        duet_capi_finish(src);
    for (unsigned int i = 0; i < 32u; ++i)
        dg[i] = src->digest[i];
    duet_capi_unpin(src);
    unsigned char mat[64];
    if (halg == DUET_CAPI_CALG_SHA_256)
    {
        for (unsigned int i = 0; i < klen; ++i)
            mat[i] = dg[i];
    }
    else
    {
        unsigned char b1[DUET_CAPI_HMAC_BLOCK];
        unsigned char b2[DUET_CAPI_HMAC_BLOCK];
        for (unsigned int i = 0; i < DUET_CAPI_HMAC_BLOCK; ++i)
        {
            b1[i] = 0x36u;
            b2[i] = 0x5Cu;
        }
        for (unsigned int i = 0; i < dlen; ++i)
        {
            b1[i] ^= dg[i];
            b2[i] ^= dg[i];
        }
        duet_capi_digest(halg, b1, DUET_CAPI_HMAC_BLOCK, mat);
        duet_capi_digest(halg, b2, DUET_CAPI_HMAC_BLOCK, mat + dlen);
        duet_capi_wipe(b1, sizeof(b1));
        duet_capi_wipe(b2, sizeof(b2));
    }
    duet_capi_wipe(dg, sizeof(dg));
    unsigned long long h = 0;
    DuetCapiHash* st = duet_capi_claim(&h);
    if (!st)
    {
        duet_capi_wipe(mat, sizeof(mat));
        return DUET_CAPI_NTE_NO_MEMORY;
    }
    st->alg_id = alg;
    st->hash_len = 0;
    st->finished = 0;
    st->inner_alg = 0;
    st->key_len = klen;
    for (unsigned int i = 0; i < klen; ++i)
        st->key[i] = mat[i];
    duet_capi_wipe(mat, sizeof(mat));
    duet_capi_key_prepare(st);
    duet_capi_publish(st);
    *out = h;
    return 0;
}

/* Start the next message: the CBC chain goes back to the key's IV. */
static void duet_capi_chain_reset(DuetCapiHash* st)
{
    for (unsigned int i = 0; i < DUET_CAPI_AES_BLOCK; ++i)
        st->iv[i] = st->iv0[i];
}

/* CryptSetKeyParam core. KP_IV copies one AES block (16 bytes, which the
 * caller must supply) as the key's IV and restarts the CBC chain from it, so
 * it is meant to be set before a message, not in the middle of one. KP_MODE
 * accepts CRYPT_MODE_CBC and KP_PADDING accepts PKCS5_PADDING (the only mode
 * and padding this core runs; each is a DWORD); any other value fails
 * NTE_BAD_DATA and any other parameter NTE_BAD_TYPE, so a caller that asks
 * for something else never gets a silent substitute. A key that cannot
 * encrypt (RC2 / RC4 / DES / AES-192, HMAC-only) fails NTE_BAD_ALGID. Setting
 * the IV while another thread encrypts with the same key is the caller's bug
 * (same contract as the cipher calls).
 * GAP: KP_SALT, KP_EFFECTIVE_KEYLEN, KP_PERMISSIONS and the other key
 * parameters are not settable (NTE_BAD_TYPE) - revisit if a caller needs one. */
DUET_CAPI_MAYBE_UNUSED static unsigned int duet_capi_set_key_param(unsigned long long hkey, unsigned int param,
                                                                   const unsigned char* data, unsigned int flags)
{
    if (flags != 0)
        return DUET_CAPI_NTE_BAD_FLAGS;
    DuetCapiHash* st = duet_capi_pin_kind(hkey, 1);
    if (!st)
        return DUET_CAPI_NTE_BAD_KEY;
    unsigned int err = 0;
    if (!data)
        err = DUET_CAPI_ERROR_INVALID_PARAMETER;
    else if (st->aes_rounds == 0)
        err = DUET_CAPI_NTE_BAD_ALGID;
    else if (param == DUET_CAPI_KP_IV)
    {
        for (unsigned int i = 0; i < DUET_CAPI_AES_BLOCK; ++i)
            st->iv0[i] = data[i];
        duet_capi_chain_reset(st);
    }
    else if (param == DUET_CAPI_KP_MODE)
    {
        if (duet_capi_le32(data) != DUET_CAPI_CRYPT_MODE_CBC)
            err = DUET_CAPI_NTE_BAD_DATA; // GAP: CBC only (see above)
    }
    else if (param == DUET_CAPI_KP_PADDING)
    {
        if (duet_capi_le32(data) != DUET_CAPI_PKCS5_PADDING)
            err = DUET_CAPI_NTE_BAD_DATA; // GAP: PKCS#5 only (see above)
    }
    else
        err = DUET_CAPI_NTE_BAD_TYPE;
    duet_capi_unpin(st);
    return err;
}

/* CryptEncrypt / CryptDecrypt core: AES-CBC, PKCS#5 padding on the final
 * block. The chaining value lives in the key object, so a stream may be fed in
 * several Final == 0 calls (each a multiple of 16 bytes); Final == 1 pads (or
 * unpads) and resets the chain to the key's IV (KP_IV, zero by default) so
 * the key can start a new message. hhash must be 0 and flags must be 0.
 * GAP: hashing the plaintext through hHash is not supported (NTE_BAD_HASH) - revisit
 * if a caller signs-and-encrypts in one call.
 * GAP: CBC with PKCS#5 padding only (KP_MODE / KP_PADDING accept nothing else) - revisit if a caller needs ECB / CFB or no padding. */
DUET_CAPI_MAYBE_UNUSED static unsigned int duet_capi_cipher(unsigned long long hkey, unsigned long long hhash,
                                                            int final, unsigned int flags, int encrypt,
                                                            unsigned char* data, unsigned int* len, unsigned int buflen)
{
    if (!len)
        return DUET_CAPI_ERROR_INVALID_PARAMETER;
    if (flags != 0)
        return DUET_CAPI_NTE_BAD_FLAGS;
    if (hhash != 0)
        return DUET_CAPI_NTE_BAD_HASH;
    DuetCapiHash* st = duet_capi_pin_kind(hkey, 1);
    if (!st)
        return DUET_CAPI_NTE_BAD_KEY;
    unsigned int err = 0;
    const unsigned int n = *len;
    if (st->aes_rounds == 0)
    {
        err = DUET_CAPI_NTE_BAD_ALGID; /* RC2 / RC4 / DES / AES-192: import-only */
    }
    else if (encrypt)
    {
        /* n + pad must fit in 32 bits: n == 0xFFFFFFF0 with Final pads 16 and
         * would wrap total to 0, skipping the size check and writing out of bounds. */
        if (n >= 0xFFFFFFF0u)
            err = DUET_CAPI_ERROR_INVALID_PARAMETER;
        else if (!final && (n % DUET_CAPI_AES_BLOCK) != 0)
            err = DUET_CAPI_NTE_BAD_DATA;
        else
        {
            const unsigned int pad = final ? DUET_CAPI_AES_BLOCK - (n % DUET_CAPI_AES_BLOCK) : 0u;
            const unsigned int total = n + pad;
            if (!data)
                *len = total; /* size query */
            else if (buflen < total)
            {
                *len = total;
                err = DUET_CAPI_ERROR_MORE_DATA;
            }
            else
            {
                for (unsigned int i = 0; i < pad; ++i)
                    data[n + i] = (unsigned char)pad;
                for (unsigned int off = 0; off < total; off += DUET_CAPI_AES_BLOCK)
                {
                    unsigned char* blk = data + off;
                    for (unsigned int i = 0; i < DUET_CAPI_AES_BLOCK; ++i)
                        blk[i] ^= st->iv[i];
                    aes_encrypt_block(blk, st->rk, st->aes_rounds);
                    for (unsigned int i = 0; i < DUET_CAPI_AES_BLOCK; ++i)
                        st->iv[i] = blk[i];
                }
                if (final)
                    duet_capi_chain_reset(st);
                *len = total;
            }
        }
    }
    else if (!data)
        err = DUET_CAPI_ERROR_INVALID_PARAMETER;
    else if ((n % DUET_CAPI_AES_BLOCK) != 0 || (final && n == 0))
        err = DUET_CAPI_NTE_BAD_DATA;
    else
    {
        for (unsigned int off = 0; off < n; off += DUET_CAPI_AES_BLOCK)
        {
            unsigned char* blk = data + off;
            unsigned char ct[DUET_CAPI_AES_BLOCK];
            for (unsigned int i = 0; i < DUET_CAPI_AES_BLOCK; ++i)
                ct[i] = blk[i];
            aes_decrypt_block(blk, st->rk, st->aes_rounds);
            for (unsigned int i = 0; i < DUET_CAPI_AES_BLOCK; ++i)
            {
                blk[i] ^= st->iv[i];
                st->iv[i] = ct[i];
            }
        }
        unsigned int out_len = n;
        if (final)
        {
            const unsigned int p = data[n - 1];
            unsigned int bad = (p == 0u || p > DUET_CAPI_AES_BLOCK) ? 1u : 0u;
            for (unsigned int i = 1; i <= DUET_CAPI_AES_BLOCK; ++i)
            {
                /* Branch-free: every pad byte position is visited regardless of p
                 * (n >= 16 here, so data[n - i] is in bounds). */
                const unsigned int in_pad = 0u - (unsigned int)(i <= p);
                bad |= in_pad & (unsigned int)(data[n - i] != (unsigned char)p);
            }
            duet_capi_chain_reset(st);
            if (bad)
                err = DUET_CAPI_NTE_BAD_DATA;
            else
                out_len = n - p;
        }
        if (!err)
            *len = out_len;
    }
    duet_capi_unpin(st);
    return err;
}

#endif /* DUETOS_COMMON_DUET_CAPI_HASH_H */
