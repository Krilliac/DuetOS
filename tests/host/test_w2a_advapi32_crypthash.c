/* w2a2: advapi32 CryptCreateHash / CryptHashData / CryptGetHashParam
 * returned an FNV-style mix labelled MD5/SHA-1/SHA-256. They now run the
 * shared reference cores (userland/libs/common/duet_hash.h): RFC 1321 and
 * FIPS 180 known-answer vectors must match, HP_HASHVAL / HP_HASHSIZE /
 * HP_ALGID follow CSP semantics, unsupported ALG_IDs fail NTE_BAD_ALGID,
 * and a destroyed handle never reaches a reused slot.
 * w2a3: concurrent CryptDestroyHash of one handle frees it exactly once and
 * never frees a slot a third thread re-created; CryptDuplicateHash copies
 * the running state; a bad provider fails ERROR_INVALID_HANDLE.
 * w2a4: CryptHashData racing CryptDestroyHash + a re-create in the same
 * slot never touches the new object: operations pin the slot, destroy
 * makes the handle fail at once, and the slot is wiped only when the last
 * pin is released. CryptDestroyKey / CryptReleaseContext validate.
 * Includes the shipping advapi32.c with DUETOS_ADVAPI32_HOST_TEST mocks. */
#include "w2a_c_check.h"

#include <pthread.h>
#include <sched.h>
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
    if (!CryptGetHashParam(h, DUET_CAPI_HP_HASHVAL, got, &got_len, 0))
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
    W2A_EXPECT(CryptGetHashParam(h, DUET_CAPI_HP_ALGID, (unsigned char*)0, &len, 0) == 1 && len == 4);
    len = sizeof(buf);
    W2A_EXPECT(CryptGetHashParam(h, DUET_CAPI_HP_ALGID, buf, &len, 0) == 1 && len == 4 && buf[0] == 0x04 &&
               buf[1] == 0x80);
    len = sizeof(buf);
    W2A_EXPECT(CryptGetHashParam(h, DUET_CAPI_HP_HASHSIZE, buf, &len, 0) == 1 && len == 4 && buf[0] == 20);
    len = 2;
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptGetHashParam(h, DUET_CAPI_HP_HASHSIZE, buf, &len, 0) == 0 && len == 4);
    W2A_EXPECT(g_w2a_last_error == ERROR_MORE_DATA);
    /* Size query and a short buffer do not finish the hash. */
    len = 0;
    W2A_EXPECT(CryptGetHashParam(h, DUET_CAPI_HP_HASHVAL, (unsigned char*)0, &len, 0) == 1 && len == 20);
    len = 19;
    W2A_EXPECT(CryptGetHashParam(h, DUET_CAPI_HP_HASHVAL, buf, &len, 0) == 0 && len == 20);
    W2A_EXPECT(g_w2a_last_error == ERROR_MORE_DATA);
    W2A_EXPECT(CryptHashData(h, (const unsigned char*)"abc", 3, 0) == 1);
    len = sizeof(buf);
    W2A_EXPECT(CryptGetHashParam(h, DUET_CAPI_HP_HASHVAL, buf, &len, 0) == 1 && len == 20);
    unsigned char want[20];
    unhex("a9993e364706816aba3e25717850c26c9cd0d89d", want);
    W2A_EXPECT(memcmp(buf, want, 20) == 0);
    /* Finished: same digest again, no more data accepted. */
    unsigned char again[32];
    len = sizeof(again);
    W2A_EXPECT(CryptGetHashParam(h, DUET_CAPI_HP_HASHVAL, again, &len, 0) == 1 && memcmp(again, want, 20) == 0);
    W2A_EXPECT(CryptHashData(h, (const unsigned char*)"x", 1, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == DUET_CAPI_NTE_BAD_HASH_STATE);
    len = sizeof(buf);
    W2A_EXPECT(CryptGetHashParam(h, 0x77, buf, &len, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == DUET_CAPI_NTE_BAD_TYPE);
    W2A_EXPECT(CryptDestroyHash(h) == 1);
}

static void test_refusals(void)
{
    unsigned long long h = 0x1234;
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptCreateHash(PROV, 0x800D /* CALG_SHA_384 */, 0, 0, &h) == 0 && h == 0);
    W2A_EXPECT(g_w2a_last_error == DUET_CAPI_NTE_BAD_ALGID);
    W2A_EXPECT(CryptCreateHash(PROV, 0x8009 /* CALG_HMAC */, 0, 0, &h) == 0);
    W2A_EXPECT(g_w2a_last_error == DUET_CAPI_NTE_BAD_ALGID);
    W2A_EXPECT(CryptCreateHash(PROV, 0x6610 /* CALG_AES_256 */, 0, 0, &h) == 0);
    W2A_EXPECT(g_w2a_last_error == DUET_CAPI_NTE_BAD_ALGID);
    W2A_EXPECT(CryptCreateHash(0x5555, 0x8003, 0, 0, &h) == 0);
    W2A_EXPECT(g_w2a_last_error == ERROR_INVALID_HANDLE);
    W2A_EXPECT(CryptCreateHash(PROV, 0x8003, 0, 1, &h) == 0);
    W2A_EXPECT(g_w2a_last_error == DUET_CAPI_NTE_BAD_FLAGS);
    W2A_EXPECT(CryptCreateHash(PROV, 0x8003, 0x77, 0, &h) == 0);
    W2A_EXPECT(g_w2a_last_error == DUET_CAPI_NTE_BAD_KEY);

    /* Stale handle after destroy + slot reuse. */
    unsigned long long a = 0;
    W2A_EXPECT(CryptCreateHash(PROV, 0x8003, 0, 0, &a) == 1);
    W2A_EXPECT(CryptDestroyHash(a) == 1);
    unsigned long long b = 0;
    W2A_EXPECT(CryptCreateHash(PROV, 0x800C, 0, 0, &b) == 1);
    W2A_EXPECT((a & 0xFFFFFFFFULL) == (b & 0xFFFFFFFFULL) && a != b);
    W2A_EXPECT(CryptHashData(a, (const unsigned char*)"x", 1, 0) == 0);
    W2A_EXPECT(g_w2a_last_error == DUET_CAPI_NTE_BAD_HASH);
    W2A_EXPECT(CryptDestroyHash(a) == 0);
    unsigned char buf[32];
    DWORD len = sizeof(buf);
    W2A_EXPECT(CryptGetHashParam(b, DUET_CAPI_HP_HASHVAL, buf, &len, 0) == 1 && len == 32);
    unsigned char want[32];
    unhex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", want);
    W2A_EXPECT(memcmp(buf, want, 32) == 0);
    W2A_EXPECT(CryptDestroyHash(b) == 1);
    W2A_EXPECT(CryptDestroyHash(0xA5000001ULL + 99) == 0);

    /* No key object is ever issued; release validates the provider. */
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptDestroyKey(0x1234) == 0 && g_w2a_last_error == DUET_CAPI_NTE_BAD_KEY);
    W2A_EXPECT(CryptDestroyKey(0) == 0 && g_w2a_last_error == DUET_CAPI_ERROR_INVALID_PARAMETER);
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptReleaseContext(0x5555, 0) == 0 && g_w2a_last_error == ERROR_INVALID_HANDLE);
    W2A_EXPECT(CryptReleaseContext(PROV, 1) == 0 && g_w2a_last_error == DUET_CAPI_NTE_BAD_FLAGS);
    W2A_EXPECT(CryptReleaseContext(PROV, 0) == 1);
}

static void test_duplicate(void)
{
    unsigned long long a = 0;
    W2A_EXPECT(CryptCreateHash(PROV, 0x800C, 0, 0, &a) == 1);
    W2A_EXPECT(CryptHashData(a, (const unsigned char*)"ab", 2, 0) == 1);
    unsigned long long b = 0;
    W2A_EXPECT(CryptDuplicateHash(a, (DWORD*)0, 0, &b) == 1 && b != 0 && b != a);
    /* Both continue independently from the shared prefix "ab". */
    W2A_EXPECT(CryptHashData(a, (const unsigned char*)"c", 1, 0) == 1);
    W2A_EXPECT(CryptHashData(b, (const unsigned char*)"cd", 2, 0) == 1);
    unsigned char da[32], db[32], want[32];
    DWORD la = sizeof(da), lb = sizeof(db);
    W2A_EXPECT(CryptGetHashParam(a, DUET_CAPI_HP_HASHVAL, da, &la, 0) == 1);
    W2A_EXPECT(CryptGetHashParam(b, DUET_CAPI_HP_HASHVAL, db, &lb, 0) == 1);
    unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", want); /* "abc" */
    W2A_EXPECT(memcmp(da, want, 32) == 0);
    unhex("88d4266fd4e6338d13b845fcf289579d209c897823b9217da3e161936f031589", want); /* "abcd" */
    W2A_EXPECT(memcmp(db, want, 32) == 0);
    unsigned long long c = 0;
    DWORD reserved = 0;
    W2A_EXPECT(CryptDuplicateHash(a, &reserved, 0, &c) == 0 && g_w2a_last_error == ERROR_INVALID_PARAMETER);
    W2A_EXPECT(CryptDuplicateHash(a, (DWORD*)0, 1, &c) == 0 && g_w2a_last_error == DUET_CAPI_NTE_BAD_FLAGS);
    W2A_EXPECT(CryptDestroyHash(a) == 1 && CryptDestroyHash(b) == 1);
    W2A_EXPECT(CryptDuplicateHash(a, (DWORD*)0, 0, &c) == 0 && g_w2a_last_error == DUET_CAPI_NTE_BAD_HASH);
}

/* Two threads destroy the same handle while a third creates a new object
 * (which may land in the freed slot). Exactly one destroy may succeed and
 * the new object must survive. */
static unsigned long long g_race_handle;
static volatile int g_race_go;
static volatile int g_race_ok[2];
static unsigned long long g_race_new;

static void* race_destroy(void* arg)
{
    const int idx = (int)(long)arg;
    while (!g_race_go)
    {
    }
    g_race_ok[idx] = CryptDestroyHash(g_race_handle);
    return 0;
}

static void* race_create(void* arg)
{
    (void)arg;
    while (!g_race_go)
    {
    }
    unsigned long long h = 0;
    for (int spin = 0; spin < 64 && h == 0; ++spin)
    {
        if (!CryptCreateHash(PROV, 0x8003, 0, 0, &h))
            h = 0;
    }
    g_race_new = h;
    return 0;
}

static void test_concurrent_destroy(void)
{
    int double_free = 0;
    int lost_new = 0;
    for (int iter = 0; iter < 4000; ++iter)
    {
        /* Fill every other slot so the freed slot is the likely reuse. */
        unsigned long long fill[DUET_CAPI_SLOTS];
        unsigned nfill = 0;
        W2A_EXPECT(CryptCreateHash(PROV, 0x8004, 0, 0, &g_race_handle) == 1);
        while (nfill < DUET_CAPI_SLOTS - 1 && CryptCreateHash(PROV, 0x8004, 0, 0, &fill[nfill]))
            ++nfill;
        g_race_go = 0;
        g_race_ok[0] = g_race_ok[1] = 0;
        g_race_new = 0;
        pthread_t t[3];
        pthread_create(&t[0], 0, race_destroy, (void*)0L);
        pthread_create(&t[1], 0, race_destroy, (void*)1L);
        pthread_create(&t[2], 0, race_create, 0);
        __sync_synchronize();
        g_race_go = 1;
        for (int i = 0; i < 3; ++i)
            pthread_join(t[i], 0);
        if (g_race_ok[0] + g_race_ok[1] != 1)
            ++double_free;
        if (g_race_new != 0)
        {
            DWORD len = 0;
            if (!CryptGetHashParam(g_race_new, DUET_CAPI_HP_HASHSIZE, (unsigned char*)0, &len, 0))
                ++lost_new;
            CryptDestroyHash(g_race_new);
        }
        for (unsigned i = 0; i < nfill; ++i)
            CryptDestroyHash(fill[i]);
    }
    if (double_free || lost_new)
        printf("  double_free=%d lost_new=%d\n", double_free, lost_new);
    W2A_EXPECT(double_free == 0);
    W2A_EXPECT(lost_new == 0);
}

/* Destroy while an operation holds the object: the handle fails at once,
 * the pinned holder still sees its object, and the slot is wiped and
 * freed (next generation) when the pin is released. */
static void test_destroy_deferred(void)
{
    unsigned long long h = 0;
    W2A_EXPECT(CryptCreateHash(PROV, 0x8003, 0, 0, &h) == 1);
    DuetCapiHash* st = duet_capi_pin(h);
    W2A_EXPECT(st != 0);
    if (!st)
        return;
    const unsigned int gen = DUET_CAPI_GEN(st->state);
    W2A_EXPECT(CryptDestroyHash(h) == 1);
    W2A_EXPECT(DUET_CAPI_PHASE(st->state) == DUET_CAPI_DESTROYING);
    g_w2a_last_error = 0;
    W2A_EXPECT(CryptHashData(h, (const unsigned char*)"abc", 3, 0) == 0 && g_w2a_last_error == DUET_CAPI_NTE_BAD_HASH);
    W2A_EXPECT(CryptDestroyHash(h) == 0);
    W2A_EXPECT(st->alg_id == 0x8003); /* not wiped under the pin */
    duet_capi_unpin(st);
    W2A_EXPECT(st->state == (((gen + 1u) & DUET_CAPI_GEN_MASK) << 2));
    W2A_EXPECT(st->alg_id == 0 && st->pins == 0);
}

/* One thread hammers CryptHashData on a handle while the main thread
 * destroys it and re-creates an object that lands in the same slot (every
 * other slot is occupied). The new object's digest must be exact, and a
 * HashData that starts after the destroy returned must fail. */
static unsigned long long g_late_handle;
static volatile int g_late_destroyed;
static volatile int g_late_calls;
static volatile int g_late_ok_after_destroy;
static unsigned char g_late_buf[8192];

static void* late_hammer(void* arg)
{
    (void)arg;
    for (;;)
    {
        const int destroyed_before = g_late_destroyed;
        __sync_synchronize();
        const BOOL ok = CryptHashData(g_late_handle, g_late_buf, sizeof(g_late_buf), 0);
        __sync_fetch_and_add(&g_late_calls, 1);
        if (!ok)
            return 0;
        if (destroyed_before)
            g_late_ok_after_destroy = 1;
    }
}

static void test_late_hash_data(void)
{
    unsigned char want[20];
    unhex("a9993e364706816aba3e25717850c26c9cd0d89d", want);
    int corrupt = 0;
    int late_ok = 0;
    int reused = 0;
    int destroy_failed = 0;
    for (int iter = 0; iter < 1500; ++iter)
    {
        unsigned long long fill[DUET_CAPI_SLOTS];
        unsigned nfill = 0;
        W2A_EXPECT(CryptCreateHash(PROV, 0x8004, 0, 0, &g_late_handle) == 1);
        while (nfill < DUET_CAPI_SLOTS - 1 && CryptCreateHash(PROV, 0x8004, 0, 0, &fill[nfill]))
            ++nfill;
        g_late_destroyed = 0;
        g_late_calls = 0;
        g_late_ok_after_destroy = 0;
        pthread_t t;
        pthread_create(&t, 0, late_hammer, 0);
        /* Let the hammer get going, then land the destroy at a varying
         * offset inside one of its updates. */
        while (g_late_calls < 1 + (iter & 3))
        {
        }
        for (volatile int d = 0; d < (iter * 37) % 2000; ++d)
        {
        }
        if (!CryptDestroyHash(g_late_handle))
            ++destroy_failed;
        __sync_synchronize();
        g_late_destroyed = 1;
        /* The only free slot comes back once the hammer's in-flight
         * update (if any) releases its pin. */
        unsigned long long nh = 0;
        for (long spin = 0; spin < (1L << 24) && !CryptCreateHash(PROV, 0x8004, 0, 0, &nh); ++spin)
            sched_yield();
        if ((nh & 0xFFFFFFFFULL) == (g_late_handle & 0xFFFFFFFFULL))
            ++reused;
        unsigned char got[20];
        DWORD len = sizeof(got);
        if (!CryptHashData(nh, (const unsigned char*)"abc", 3, 0) ||
            !CryptGetHashParam(nh, DUET_CAPI_HP_HASHVAL, got, &len, 0) || len != 20 || memcmp(got, want, 20) != 0)
            ++corrupt;
        pthread_join(t, 0);
        if (g_late_ok_after_destroy)
            ++late_ok;
        CryptDestroyHash(nh);
        for (unsigned i = 0; i < nfill; ++i)
            CryptDestroyHash(fill[i]);
    }
    if (corrupt || late_ok || destroy_failed)
        printf("  corrupt=%d late_ok=%d destroy_failed=%d reused=%d\n", corrupt, late_ok, destroy_failed, reused);
    W2A_EXPECT(reused == 1500); /* every other slot is held by fill[] */
    W2A_EXPECT(destroy_failed == 0);
    W2A_EXPECT(corrupt == 0);
    W2A_EXPECT(late_ok == 0);
}

int main(void)
{
    test_known_answers();
    test_params_and_state();
    test_refusals();
    test_duplicate();
    test_concurrent_destroy();
    test_destroy_deferred();
    test_late_hash_data();
    return w2a_finish("w2a_advapi32_crypthash");
}
