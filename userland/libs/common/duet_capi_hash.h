/*
 * userland/libs/common/duet_capi_hash.h -- legacy CryptoAPI hash objects
 * (CryptCreateHash / CryptHashData / CryptGetHashParam / CryptDestroyHash /
 * CryptDuplicateHash) for CALG_MD5, CALG_SHA1 and CALG_SHA_256, shared by
 * the 64-bit advapi32.dll and the i386 advapi32_32.dll so both bitnesses
 * run one implementation over the duet_hash.h reference cores. Any other
 * ALG_ID fails NTE_BAD_ALGID; no placeholder digest is ever produced.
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

#include "duet_hash.h"

#define DUET_CAPI_CALG_MD5 0x8003u
#define DUET_CAPI_CALG_SHA1 0x8004u
#define DUET_CAPI_CALG_SHA_256 0x800Cu
#define DUET_CAPI_HP_ALGID 0x0001u
#define DUET_CAPI_HP_HASHVAL 0x0002u
#define DUET_CAPI_HP_HASHSIZE 0x0004u
#define DUET_CAPI_CRYPT_USERDATA 0x0001u
#define DUET_CAPI_ERROR_INVALID_HANDLE 6u
#define DUET_CAPI_ERROR_INVALID_PARAMETER 87u
#define DUET_CAPI_ERROR_MORE_DATA 234u
#define DUET_CAPI_NTE_BAD_HASH 0x80090002u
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
#define DUET_CAPI_WIPING 3u     /* one thread is reclaiming the slot */
#define DUET_CAPI_PHASE(s) ((s) & 3u)
#define DUET_CAPI_GEN(s) ((s) >> 2)

#ifdef DUET_CAPI_HANDLE32
#define DUET_CAPI_GEN_MASK 0xFFFFFu
#else
#define DUET_CAPI_GEN_MASK 0x3FFFFFFFu
#endif

typedef struct
{
    volatile unsigned int state; /* generation << 2 | phase */
    volatile unsigned int pins;  /* operations in flight on this slot */
    unsigned int alg_id;
    unsigned int hash_len;
    int finished; /* HP_HASHVAL was read: the digest is fixed */
    unsigned char digest[32];
    union
    {
        Md5 md5;
        Sha1 sha1;
        Sha256 sha256;
    } u;
} DuetCapiHash;

static DuetCapiHash g_duet_capi_hashes[DUET_CAPI_SLOTS];

static void duet_capi_wipe(void* p, unsigned long n)
{
    volatile unsigned char* b = (volatile unsigned char*)p;
    for (unsigned long i = 0; i < n; ++i)
        b[i] = 0;
}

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

/* Claim a free slot (free -> live); 0 when all are in use. */
static DuetCapiHash* duet_capi_claim(unsigned long long* handle)
{
    for (unsigned int i = 0; i < DUET_CAPI_SLOTS; ++i)
    {
        DuetCapiHash* st = &g_duet_capi_hashes[i];
        const unsigned int s = __atomic_load_n(&st->state, __ATOMIC_ACQUIRE);
        if (DUET_CAPI_PHASE(s) != DUET_CAPI_FREE || !__sync_bool_compare_and_swap(&st->state, s, s | DUET_CAPI_LIVE))
            continue;
        *handle = duet_capi_encode(i, DUET_CAPI_GEN(s));
        return st;
    }
    return 0;
}

/* CryptCreateHash core (the DLL has already validated hProv). */
static unsigned int duet_capi_create(unsigned int algid, unsigned long long hkey, unsigned int flags,
                                     unsigned long long* out)
{
    if (!out)
        return DUET_CAPI_ERROR_INVALID_PARAMETER;
    *out = 0;
    if (flags != 0)
        return DUET_CAPI_NTE_BAD_FLAGS;
    unsigned int len = 0;
    if (algid == DUET_CAPI_CALG_MD5)
        len = 16;
    else if (algid == DUET_CAPI_CALG_SHA1)
        len = 20;
    else if (algid == DUET_CAPI_CALG_SHA_256)
        len = 32;
    else
        return DUET_CAPI_NTE_BAD_ALGID; /* includes keyed MAC/HMAC ALG_IDs */
    if (hkey != 0)
        return DUET_CAPI_NTE_BAD_KEY; /* MD5/SHA take no key */
    unsigned long long h = 0;
    DuetCapiHash* st = duet_capi_claim(&h);
    if (!st)
        return DUET_CAPI_NTE_NO_MEMORY;
    st->alg_id = algid;
    st->hash_len = len;
    st->finished = 0;
    if (algid == DUET_CAPI_CALG_MD5)
        Md5Init(&st->u.md5);
    else if (algid == DUET_CAPI_CALG_SHA1)
        Sha1Init(&st->u.sha1);
    else
        Sha256Init(&st->u.sha256);
    *out = h;
    return 0;
}

/* CryptDuplicateHash core: an independent copy of the current state
 * (running or finished). reserved_set: pdwReserved was non-NULL. */
static unsigned int duet_capi_duplicate(unsigned long long h, int reserved_set, unsigned int flags,
                                        unsigned long long* out)
{
    if (!out || reserved_set)
        return DUET_CAPI_ERROR_INVALID_PARAMETER;
    *out = 0;
    if (flags != 0)
        return DUET_CAPI_NTE_BAD_FLAGS;
    DuetCapiHash* src = duet_capi_pin(h);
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
    const unsigned char* from = (const unsigned char*)&src->u;
    unsigned char* to = (unsigned char*)&dst->u;
    for (unsigned long i = 0; i < sizeof(dst->u); ++i)
        to[i] = from[i];
    for (unsigned long i = 0; i < sizeof(dst->digest); ++i)
        dst->digest[i] = src->digest[i];
    duet_capi_unpin(src);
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
    if (len != 0 && !data)
        return DUET_CAPI_ERROR_INVALID_PARAMETER;
    if (st->alg_id == DUET_CAPI_CALG_MD5)
        Md5Update(&st->u.md5, data, len);
    else if (st->alg_id == DUET_CAPI_CALG_SHA1)
        Sha1Update(&st->u.sha1, data, len);
    else
        Sha256Update(&st->u.sha256, data, len);
    return 0;
}

static unsigned int duet_capi_hash_data(unsigned long long h, const unsigned char* data, unsigned int len,
                                        unsigned int flags)
{
    DuetCapiHash* st = duet_capi_pin(h);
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
    {
        if (st->alg_id == DUET_CAPI_CALG_MD5)
            Md5Final(&st->u.md5, st->digest);
        else if (st->alg_id == DUET_CAPI_CALG_SHA1)
            Sha1Final(&st->u.sha1, st->digest);
        else
            Sha256Final(&st->u.sha256, st->digest);
        duet_capi_wipe(&st->u, sizeof(st->u));
        st->finished = 1;
    }
    for (unsigned int i = 0; i < n; ++i)
        data[i] = st->digest[i];
    *len = n;
    return 0;
}

static unsigned int duet_capi_get_param(unsigned long long h, unsigned int param, unsigned char* data,
                                        unsigned int* len, unsigned int flags)
{
    DuetCapiHash* st = duet_capi_pin(h);
    if (!st)
        return DUET_CAPI_NTE_BAD_HASH;
    const unsigned int err = duet_capi_param(st, param, data, len, flags);
    duet_capi_unpin(st);
    return err;
}

static unsigned int duet_capi_destroy(unsigned long long h)
{
    unsigned int slot = 0;
    unsigned int gen = 0;
    if (!duet_capi_decode(h, &slot, &gen) || gen > DUET_CAPI_GEN_MASK)
        return DUET_CAPI_NTE_BAD_HASH;
    DuetCapiHash* st = &g_duet_capi_hashes[slot];
    /* Claim exactly this generation's live object; a racing destroy (or a
     * stale handle after the slot was re-created) loses the CAS. */
    if (!__sync_bool_compare_and_swap(&st->state, (gen << 2) | DUET_CAPI_LIVE, (gen << 2) | DUET_CAPI_DESTROYING))
        return DUET_CAPI_NTE_BAD_HASH;
    /* Later pins now fail. Reclaim now if nothing is in flight; otherwise
     * the last operation to unpin reclaims the slot. */
    duet_capi_try_reclaim(st);
    return 0;
}

#endif /* DUETOS_COMMON_DUET_CAPI_HASH_H */
