/* Thread races on the shared CryptoAPI hash core
 * (userland/libs/common/duet_capi_hash.h), included by the 64-bit
 * advapi32 test and by the i386 advapi32_32 test (which builds the core
 * with DUET_CAPI_HANDLE32, the 20-bit generation encoding). Both races
 * destroy an object while another thread is using it and then re-create
 * into the freed slot:
 *  - w2a_race_late_hash_data: HashData hammers the handle. The new
 *    object's digest must be exact and a HashData that starts after the
 *    destroy returned must fail.
 *  - w2a_race_duplicate: Duplicate copies the source repeatedly. Every
 *    duplicate that succeeds must carry the source's running state, and a
 *    Duplicate that starts after the destroy returned must fail.
 * The includer provides w2a_c_check.h and the core. */
#ifndef DUETOS_TESTS_HOST_W2A_CAPI_RACE_H
#define DUETOS_TESTS_HOST_W2A_CAPI_RACE_H

#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <string.h>

#define W2A_RACE_ITERS 1500

static const unsigned char kW2aSha1Abc[20] = {0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
                                              0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d};

/* g_w2a_race_handle is set before pthread_create (which orders it for the
 * worker). destroyed / calls cross threads while both run, so they are
 * sequentially consistent atomics: a worker that loads destroyed == 1 runs
 * its next operation after the destroy returned. late_ok / bad_dup are
 * written only by the worker and read only after pthread_join. */
static unsigned long long g_w2a_race_handle;
static atomic_int g_w2a_race_destroyed;
static atomic_int g_w2a_race_calls;
static int g_w2a_race_late_ok;
static int g_w2a_race_bad_dup;
static unsigned char g_w2a_race_buf[8192];

/* SHA-1 of the object after appending tail; 1 if it equals SHA-1("abc"). */
static int w2a_race_finish_is_abc(unsigned long long h, const char* tail)
{
    unsigned char got[20];
    unsigned int len = sizeof(got);
    unsigned int tail_len = 0;
    while (tail[tail_len])
        ++tail_len;
    if (duet_capi_hash_data(h, (const unsigned char*)tail, tail_len, 0) != 0)
        return 0;
    if (duet_capi_get_param(h, DUET_CAPI_HP_HASHVAL, got, &len, 0) != 0 || len != 20)
        return 0;
    return memcmp(got, kW2aSha1Abc, 20) == 0;
}

/* Create retry: the freed slot comes back once an in-flight op unpins. */
static unsigned long long w2a_race_create(void)
{
    unsigned long long h = 0;
    for (long spin = 0; spin < (1L << 24) && duet_capi_create(DUET_CAPI_CALG_SHA1, 0, 0, &h) != 0; ++spin)
        sched_yield();
    return h;
}

static void* w2a_race_hash_thread(void* arg)
{
    (void)arg;
    for (;;)
    {
        const int destroyed_before = atomic_load(&g_w2a_race_destroyed);
        const unsigned int err = duet_capi_hash_data(g_w2a_race_handle, g_w2a_race_buf, sizeof(g_w2a_race_buf), 0);
        atomic_fetch_add(&g_w2a_race_calls, 1);
        if (err != 0)
            return 0;
        if (destroyed_before)
            g_w2a_race_late_ok = 1;
    }
}

static void* w2a_race_dup_thread(void* arg)
{
    (void)arg;
    for (;;)
    {
        const int destroyed_before = atomic_load(&g_w2a_race_destroyed);
        unsigned long long d = 0;
        const unsigned int err = duet_capi_duplicate(g_w2a_race_handle, 0, 0, &d);
        atomic_fetch_add(&g_w2a_race_calls, 1);
        if (err == DUET_CAPI_NTE_NO_MEMORY)
            continue;
        if (err != 0)
            return 0;
        if (destroyed_before)
            g_w2a_race_late_ok = 1;
        /* The source holds "ab", so the copy plus "c" must be SHA-1("abc"). */
        if (!w2a_race_finish_is_abc(d, "c"))
            g_w2a_race_bad_dup = 1;
        duet_capi_destroy(d);
    }
}

/* One iteration: every slot but two is filled, so the re-create lands in
 * a slot that was just in use. */
static void w2a_race_run(void* (*worker)(void*), int dup_mode, int iter, int* corrupt, int* late_ok, int* bad_dup,
                         int* destroy_failed)
{
    unsigned long long fill[DUET_CAPI_SLOTS];
    unsigned nfill = 0;
    W2A_EXPECT(duet_capi_create(DUET_CAPI_CALG_SHA1, 0, 0, &g_w2a_race_handle) == 0);
    if (dup_mode)
        W2A_EXPECT(duet_capi_hash_data(g_w2a_race_handle, (const unsigned char*)"ab", 2, 0) == 0);
    while (nfill < DUET_CAPI_SLOTS - 2 && duet_capi_create(DUET_CAPI_CALG_SHA1, 0, 0, &fill[nfill]) == 0)
        ++nfill;
    atomic_store(&g_w2a_race_destroyed, 0);
    atomic_store(&g_w2a_race_calls, 0);
    g_w2a_race_late_ok = 0;
    g_w2a_race_bad_dup = 0;
    pthread_t t;
    pthread_create(&t, 0, worker, 0);
    while (atomic_load(&g_w2a_race_calls) < 1 + (iter & 3))
    {
    }
    for (volatile int d = 0; d < (iter * 37) % 2000; ++d)
    {
    }
    if (duet_capi_destroy(g_w2a_race_handle) != 0)
        ++*destroy_failed;
    atomic_store(&g_w2a_race_destroyed, 1);
    const unsigned long long nh = w2a_race_create();
    if (nh == 0 || !w2a_race_finish_is_abc(nh, "abc"))
        ++*corrupt;
    pthread_join(t, 0);
    if (g_w2a_race_late_ok)
        ++*late_ok;
    if (g_w2a_race_bad_dup)
        ++*bad_dup;
    duet_capi_destroy(nh);
    for (unsigned i = 0; i < nfill; ++i)
        duet_capi_destroy(fill[i]);
}

static void w2a_race_check(const char* name, void* (*worker)(void*), int dup_mode)
{
    for (unsigned i = 0; i < sizeof(g_w2a_race_buf); ++i)
        g_w2a_race_buf[i] = (unsigned char)(i * 131u + 7u);
    int corrupt = 0;
    int late_ok = 0;
    int bad_dup = 0;
    int destroy_failed = 0;
    for (int iter = 0; iter < W2A_RACE_ITERS; ++iter)
        w2a_race_run(worker, dup_mode, iter, &corrupt, &late_ok, &bad_dup, &destroy_failed);
    if (corrupt || late_ok || bad_dup || destroy_failed)
        printf("  %s: corrupt=%d late_ok=%d bad_dup=%d destroy_failed=%d\n", name, corrupt, late_ok, bad_dup,
               destroy_failed);
    W2A_EXPECT(destroy_failed == 0);
    W2A_EXPECT(corrupt == 0);
    W2A_EXPECT(late_ok == 0);
    W2A_EXPECT(bad_dup == 0);
}

static void w2a_race_late_hash_data(void)
{
    w2a_race_check("late_hash_data", w2a_race_hash_thread, 0);
}

static void w2a_race_duplicate(void)
{
    w2a_race_check("duplicate", w2a_race_dup_thread, 1);
}

/* Key objects share the hash slots, so a pin or kind bug shows up when a key
 * is destroyed while other threads use it:
 *  - w2a_race_key_hmac: CryptCreateHash(CALG_HMAC, key) pins the key and copies
 *    its bytes. Every HMAC object that is created must carry the intact key
 *    (never the zeroed bytes of a wiped slot) and a create that starts after
 *    CryptDestroyKey returned must fail.
 *  - w2a_race_key_cipher: CryptEncrypt on the key, same two rules. */
static unsigned long long g_w2a_race_key;

static unsigned long long w2a_race_new_key(void)
{
    unsigned char blob[12 + 16];
    blob[0] = 8;
    blob[1] = 2;
    blob[2] = 0;
    blob[3] = 0;
    blob[4] = 0x0Eu; /* CALG_AES_128 0x660E, little endian */
    blob[5] = 0x66u;
    blob[6] = 0;
    blob[7] = 0;
    blob[8] = 16;
    blob[9] = blob[10] = blob[11] = 0;
    for (unsigned i = 0; i < 16; ++i)
        blob[12 + i] = 0xC3u;
    unsigned long long h = 0;
    for (long spin = 0; spin < (1L << 24) && duet_capi_import_key(blob, sizeof(blob), 0, 0, &h) != 0; ++spin)
        sched_yield();
    return h;
}

static void* w2a_race_key_hmac_thread(void* arg)
{
    (void)arg;
    for (;;)
    {
        const int destroyed_before = atomic_load(&g_w2a_race_destroyed);
        unsigned long long hh = 0;
        const unsigned int err = duet_capi_create(DUET_CAPI_CALG_HMAC, g_w2a_race_key, 0, &hh);
        atomic_fetch_add(&g_w2a_race_calls, 1);
        if (err == DUET_CAPI_NTE_NO_MEMORY)
            continue;
        if (err != 0)
            return 0;
        if (destroyed_before)
            g_w2a_race_late_ok = 1;
        unsigned int slot = 0, gen = 0;
        if (!duet_capi_decode(hh, &slot, &gen))
            g_w2a_race_bad_dup = 1;
        else
        {
            const DuetCapiHash* st = &g_duet_capi_hashes[slot];
            int intact = st->key_len == 16u && st->alg_id == DUET_CAPI_CALG_HMAC;
            for (unsigned i = 0; i < 16u; ++i)
                intact &= st->key[i] == 0xC3u;
            if (!intact)
                g_w2a_race_bad_dup = 1;
        }
        duet_capi_destroy(hh);
    }
}

static void* w2a_race_key_cipher_thread(void* arg)
{
    (void)arg;
    for (;;)
    {
        const int destroyed_before = atomic_load(&g_w2a_race_destroyed);
        unsigned char buf[32];
        unsigned int len = 16;
        memset(buf, 0x5A, sizeof(buf));
        const unsigned int err = duet_capi_cipher(g_w2a_race_key, 0, 1, 0, 1, buf, &len, sizeof(buf));
        atomic_fetch_add(&g_w2a_race_calls, 1);
        if (err != 0)
            return 0;
        if (destroyed_before)
            g_w2a_race_late_ok = 1;
        if (len != 32u)
            g_w2a_race_bad_dup = 1;
    }
}

static void w2a_race_key_run(void* (*worker)(void*), int iter, int* corrupt, int* late_ok, int* bad,
                             int* destroy_failed)
{
    unsigned long long fill[DUET_CAPI_SLOTS];
    unsigned nfill = 0;
    g_w2a_race_key = w2a_race_new_key();
    W2A_EXPECT(g_w2a_race_key != 0);
    while (nfill < DUET_CAPI_SLOTS - 3 && duet_capi_create(DUET_CAPI_CALG_SHA1, 0, 0, &fill[nfill]) == 0)
        ++nfill;
    atomic_store(&g_w2a_race_destroyed, 0);
    atomic_store(&g_w2a_race_calls, 0);
    g_w2a_race_late_ok = 0;
    g_w2a_race_bad_dup = 0;
    pthread_t t;
    pthread_create(&t, 0, worker, 0);
    while (atomic_load(&g_w2a_race_calls) < 1 + (iter & 3))
    {
    }
    for (volatile int d = 0; d < (iter * 37) % 2000; ++d)
    {
    }
    if (duet_capi_destroy_key(g_w2a_race_key) != 0)
        ++*destroy_failed;
    atomic_store(&g_w2a_race_destroyed, 1);
    /* The freed slot comes back as a hash: a stale key handle must not reach it. */
    const unsigned long long nh = w2a_race_create();
    if (nh == 0 || !w2a_race_finish_is_abc(nh, "abc"))
        ++*corrupt;
    pthread_join(t, 0);
    if (g_w2a_race_late_ok)
        ++*late_ok;
    if (g_w2a_race_bad_dup)
        ++*bad;
    duet_capi_destroy(nh);
    for (unsigned i = 0; i < nfill; ++i)
        duet_capi_destroy(fill[i]);
}

static void w2a_race_key_check(const char* name, void* (*worker)(void*))
{
    int corrupt = 0;
    int late_ok = 0;
    int bad = 0;
    int destroy_failed = 0;
    for (int iter = 0; iter < W2A_RACE_ITERS; ++iter)
        w2a_race_key_run(worker, iter, &corrupt, &late_ok, &bad, &destroy_failed);
    if (corrupt || late_ok || bad || destroy_failed)
        printf("  %s: corrupt=%d late_ok=%d bad=%d destroy_failed=%d\n", name, corrupt, late_ok, bad, destroy_failed);
    W2A_EXPECT(destroy_failed == 0);
    W2A_EXPECT(corrupt == 0);
    W2A_EXPECT(late_ok == 0);
    W2A_EXPECT(bad == 0);
}

static void w2a_race_key_hmac(void)
{
    w2a_race_key_check("key_hmac", w2a_race_key_hmac_thread);
}

static void w2a_race_key_cipher(void)
{
    w2a_race_key_check("key_cipher", w2a_race_key_cipher_thread);
}

#endif /* DUETOS_TESTS_HOST_W2A_CAPI_RACE_H */
