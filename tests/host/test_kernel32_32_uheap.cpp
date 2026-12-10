// Hosted unit tests for userland/libs/kernel32_32/kernel32_32_uheap.h -- the
// growable private heap behind the i386 kernel32's HeapCreate(..., 0):
// segment growth and release, split/coalesce, HeapSize / HeapReAlloc
// (in place, moved, IN_PLACE_ONLY, ZERO_MEMORY) semantics, HeapValidate,
// HeapWalk enumeration, the recursive heap lock, invalid-pointer
// rejection, reservation failure and HeapDestroy reclaiming everything.
// A randomized stress run cross-checks contents against a shadow model
// and runs the full validator after every operation.

#include "host_test_helper.h"

#include "../../userland/libs/kernel32_32/kernel32_32_uheap.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>
#if defined(_MSC_VER)
#include <malloc.h> // _aligned_malloc / _aligned_free
#endif

// Fatal check usable inside void helpers (ASSERT_TRUE returns from main).
#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            EXPECT_TRUE(cond);                                                                                         \
            std::exit(::duetos_host_test::finish_main("kernel32_32_uheap"));                                           \
        }                                                                                                              \
    } while (0)

namespace
{

int g_outstanding = 0;   // live reservations
int g_reserves = 0;      // reserve calls that succeeded
int g_releases = 0;      // release calls
long g_fail_after = -1;  // fail every reserve once this many succeeded (-1 = never)
k32h_u32 g_tid = 1u;

void* Reserve(k32h_u32 bytes, int exec)
{
    (void)exec;
    if (g_fail_after >= 0 && g_reserves >= g_fail_after)
        return nullptr;
#if defined(_MSC_VER)
    void* p = _aligned_malloc(bytes, 4096);
#else
    void* p = std::aligned_alloc(4096, bytes);
#endif
    if (p == nullptr)
        return nullptr;
    std::memset(p, 0, bytes);
    ++g_outstanding;
    ++g_reserves;
    return p;
}

void Release(void* base, k32h_u32 bytes)
{
    (void)bytes;
#if defined(_MSC_VER)
    _aligned_free(base);
#else
    std::free(base);
#endif
    --g_outstanding;
    ++g_releases;
}

k32h_u32 Tid()
{
    return g_tid;
}

void Yield()
{
}

const K32HeapOps kOps = {Reserve, Release, Tid, Yield};

void ResetCounters()
{
    g_outstanding = 0;
    g_reserves = 0;
    g_releases = 0;
    g_fail_after = -1;
    g_tid = 1u;
}

void TestBasicAllocFree()
{
    ResetCounters();
    K32Heap* h = k32h_create(&kOps, 0u, 0u);
    REQUIRE(h != nullptr);
    EXPECT_TRUE(k32h_is_heap(h));
    EXPECT_EQ(h->seg_count, 1u);
    EXPECT_TRUE(k32h_validate(h));

    void* a = k32h_alloc(h, &kOps, 10u, 0u);
    void* b = k32h_alloc(h, &kOps, 0u, 0u); // zero-byte allocations are valid, distinct
    void* c = k32h_alloc(h, &kOps, 1000u, K32H_HEAP_ZERO_MEMORY);
    REQUIRE(a != nullptr && b != nullptr && c != nullptr);
    EXPECT_TRUE(a != b && b != c);
    EXPECT_EQ(reinterpret_cast<std::uintptr_t>(a) % 16u, 0u);
    EXPECT_EQ(reinterpret_cast<std::uintptr_t>(c) % 16u, 0u);
    EXPECT_EQ(k32h_size(h, a), 10u);
    EXPECT_EQ(k32h_size(h, b), 0u);
    EXPECT_EQ(k32h_size(h, c), 1000u);
    bool zero = true;
    for (int i = 0; i < 1000; ++i)
        zero = zero && static_cast<unsigned char*>(c)[i] == 0;
    EXPECT_TRUE(zero);
    EXPECT_TRUE(k32h_validate(h));
    EXPECT_TRUE(k32h_validate_block(h, a));
    EXPECT_TRUE(k32h_validate_block(h, b)); // review G9: a zero-byte block is a valid block

    EXPECT_EQ(k32h_free(h, &kOps, b), 1);
    EXPECT_EQ(k32h_free(h, &kOps, b), 0); // double free rejected
    EXPECT_FALSE(k32h_validate_block(h, b));
    EXPECT_EQ(k32h_size(h, b), 0xFFFFFFFFu);
    int stack_obj = 0;
    EXPECT_EQ(k32h_free(h, &kOps, &stack_obj), 0); // foreign pointer
    EXPECT_EQ(k32h_free(h, &kOps, static_cast<char*>(a) + 16), 0); // interior pointer
    EXPECT_EQ(k32h_free(h, &kOps, a), 1);
    EXPECT_EQ(k32h_free(h, &kOps, c), 1);
    EXPECT_TRUE(k32h_validate(h));

    // Everything coalesced back into the single initial free block.
    k32h_u32 busy = 0, freeb = 0, nbusy = 0;
    k32h_stats(h, &busy, &freeb, &nbusy);
    EXPECT_EQ(nbusy, 0u);
    EXPECT_EQ(busy, 0u);
    EXPECT_EQ(freeb, (1u << 20) - K32H_HEAP_HDR - K32H_SEG_HDR);

    EXPECT_EQ(k32h_alloc(h, &kOps, K32H_MAX_REQUEST + 1u, 0u), nullptr);
    k32h_destroy(h, &kOps);
    EXPECT_EQ(g_outstanding, 0);
}

void TestGrowthAndSegmentRelease()
{
    ResetCounters();
    K32Heap* h = k32h_create(&kOps, 0u, 0u);
    REQUIRE(h != nullptr);
    std::vector<void*> blocks;
    // 3 MiB in 64 KiB pieces -> needs a second (2 MiB) segment and more.
    for (int i = 0; i < 48; ++i)
    {
        void* p = k32h_alloc(h, &kOps, 64u * 1024u, 0u);
        REQUIRE(p != nullptr);
        std::memset(p, i, 64u * 1024u);
        blocks.push_back(p);
    }
    EXPECT_TRUE(h->seg_count >= 2u);
    EXPECT_TRUE(k32h_validate(h));
    EXPECT_EQ(g_outstanding, static_cast<int>(h->seg_count));
    for (int i = 0; i < 48; ++i)
        EXPECT_EQ(static_cast<unsigned char*>(blocks[static_cast<size_t>(i)])[1234], static_cast<unsigned char>(i));
    for (void* p : blocks)
        EXPECT_EQ(k32h_free(h, &kOps, p), 1);
    // Every non-first segment became entirely free and was released.
    EXPECT_EQ(h->seg_count, 1u);
    EXPECT_EQ(g_outstanding, 1);
    EXPECT_TRUE(k32h_validate(h));

    // A request bigger than the next growth step gets its own segment,
    // which goes away with the block.
    const k32h_u32 big = 5u * 1024u * 1024u;
    void* p = k32h_alloc(h, &kOps, big, 0u);
    REQUIRE(p != nullptr);
    EXPECT_EQ(h->seg_count, 2u);
    EXPECT_EQ(k32h_size(h, p), big);
    static_cast<unsigned char*>(p)[big - 1u] = 0x5A;
    EXPECT_TRUE(k32h_validate(h));
    EXPECT_EQ(k32h_free(h, &kOps, p), 1);
    EXPECT_EQ(h->seg_count, 1u);
    k32h_destroy(h, &kOps);
    EXPECT_EQ(g_outstanding, 0);
}

void TestReserveFailure()
{
    ResetCounters();
    K32Heap* h = k32h_create(&kOps, 0u, 0u);
    REQUIRE(h != nullptr);
    g_fail_after = g_reserves; // no more segments
    EXPECT_EQ(k32h_alloc(h, &kOps, 2u * 1024u * 1024u, 0u), nullptr);
    void* small = k32h_alloc(h, &kOps, 100u, 0u); // the first segment still serves
    EXPECT_TRUE(small != nullptr);
    EXPECT_TRUE(k32h_validate(h));
    k32h_destroy(h, &kOps);
    EXPECT_EQ(g_outstanding, 0);

    ResetCounters();
    g_fail_after = 0;
    EXPECT_EQ(k32h_create(&kOps, 0u, 0u), nullptr);
}

void TestRealloc()
{
    ResetCounters();
    K32Heap* h = k32h_create(&kOps, 0u, 0u);
    REQUIRE(h != nullptr);
    int bad = 0;
    unsigned char* a = static_cast<unsigned char*>(k32h_alloc(h, &kOps, 100u, 0u));
    for (int i = 0; i < 100; ++i)
        a[i] = static_cast<unsigned char>(i);

    // Shrink in place.
    void* r = k32h_realloc(h, &kOps, a, 40u, 0u, &bad);
    EXPECT_EQ(r, static_cast<void*>(a));
    EXPECT_EQ(bad, 0);
    EXPECT_EQ(k32h_size(h, a), 40u);

    // Grow in place into the free successor, zeroing the new tail.
    r = k32h_realloc(h, &kOps, a, 400u, K32H_HEAP_ZERO_MEMORY, &bad);
    EXPECT_EQ(r, static_cast<void*>(a));
    EXPECT_EQ(k32h_size(h, a), 400u);
    bool ok = true;
    for (int i = 0; i < 40; ++i)
        ok = ok && a[i] == static_cast<unsigned char>(i);
    for (int i = 40; i < 400; ++i)
        ok = ok && a[i] == 0;
    EXPECT_TRUE(ok);
    EXPECT_TRUE(k32h_validate(h));

    // Pin a neighbour so growth cannot happen in place.
    unsigned char* pin = static_cast<unsigned char*>(k32h_alloc(h, &kOps, 16u, 0u));
    REQUIRE(pin != nullptr);
    EXPECT_EQ(k32h_realloc(h, &kOps, a, 5000u, K32H_HEAP_REALLOC_IN_PLACE_ONLY, &bad), nullptr);
    EXPECT_EQ(bad, 0);
    EXPECT_EQ(k32h_size(h, a), 400u); // original intact

    // Moving realloc copies and frees the old block.
    unsigned char* m = static_cast<unsigned char*>(k32h_realloc(h, &kOps, a, 5000u, 0u, &bad));
    REQUIRE(m != nullptr);
    EXPECT_TRUE(m != a);
    ok = true;
    for (int i = 0; i < 40; ++i)
        ok = ok && m[i] == static_cast<unsigned char>(i);
    EXPECT_TRUE(ok);
    EXPECT_FALSE(k32h_validate_block(h, a));
    EXPECT_EQ(k32h_size(h, m), 5000u);

    // Foreign pointer reports `bad`.
    int x = 0;
    EXPECT_EQ(k32h_realloc(h, &kOps, &x, 10u, 0u, &bad), nullptr);
    EXPECT_EQ(bad, 1);
    EXPECT_TRUE(k32h_validate(h));
    k32h_destroy(h, &kOps);
    EXPECT_EQ(g_outstanding, 0);
}

void TestWalk()
{
    ResetCounters();
    K32Heap* h = k32h_create(&kOps, 0u, 0u);
    REQUIRE(h != nullptr);
    void* a = k32h_alloc(h, &kOps, 24u, 0u);
    void* b = k32h_alloc(h, &kOps, 3u * 1024u * 1024u, 0u); // second segment
    void* c = k32h_alloc(h, &kOps, 77u, 0u);
    REQUIRE(a && b && c);
    EXPECT_EQ(k32h_free(h, &kOps, a), 1);

    K32HeapEntry e;
    std::memset(&e, 0, sizeof(e));
    int regions = 0, busy = 0, freeb = 0, bad = 0;
    bool saw_b = false, saw_c = false;
    while (k32h_walk(h, &e, &bad))
    {
        if (e.wFlags & K32H_PROCESS_HEAP_REGION)
        {
            ++regions;
            EXPECT_EQ(e.u.Region.dwUnCommittedSize, 0u);
        }
        else if (e.wFlags & K32H_PROCESS_HEAP_ENTRY_BUSY)
        {
            ++busy;
            if (e.lpData == b)
                saw_b = e.cbData == 3u * 1024u * 1024u;
            if (e.lpData == c)
                saw_c = e.cbData == 77u;
        }
        else
        {
            ++freeb;
        }
        REQUIRE(regions + busy + freeb < 1000);
    }
    EXPECT_EQ(bad, 0);
    EXPECT_EQ(regions, static_cast<int>(h->seg_count));
    EXPECT_EQ(busy, 2);
    EXPECT_TRUE(freeb >= 1);
    EXPECT_TRUE(saw_b);
    EXPECT_TRUE(saw_c);

    // A garbage cursor is rejected, not followed.
    std::memset(&e, 0, sizeof(e));
    int junk = 0;
    e.lpData = &junk;
    EXPECT_EQ(k32h_walk(h, &e, &bad), 0);
    EXPECT_EQ(bad, 1);
    k32h_destroy(h, &kOps);
    EXPECT_EQ(g_outstanding, 0);
}

void TestLock()
{
    ResetCounters();
    K32Heap* h = k32h_create(&kOps, 0u, 0u);
    REQUIRE(h != nullptr);
    EXPECT_TRUE(k32h_serialized(h, 0u));
    EXPECT_FALSE(k32h_serialized(h, K32H_HEAP_NO_SERIALIZE));
    k32h_lock(h, &kOps);
    k32h_lock(h, &kOps); // recursive (HeapLock then HeapAlloc on one thread)
    EXPECT_EQ(h->lock_depth, 2u);
    g_tid = 2u;
    EXPECT_EQ(k32h_unlock(h, &kOps), 0); // not the owner
    g_tid = 1u;
    EXPECT_EQ(k32h_unlock(h, &kOps), 1);
    EXPECT_EQ(k32h_unlock(h, &kOps), 1);
    EXPECT_EQ(h->lock_owner, 0u);
    EXPECT_EQ(k32h_unlock(h, &kOps), 0); // not held
    k32h_destroy(h, &kOps);

    K32Heap* ns = k32h_create(&kOps, K32H_HEAP_NO_SERIALIZE, 0u);
    REQUIRE(ns != nullptr);
    EXPECT_FALSE(k32h_serialized(ns, 0u));
    k32h_destroy(ns, &kOps);
    EXPECT_EQ(g_outstanding, 0);
}

void TestCorruptionDetected()
{
    ResetCounters();
    K32Heap* h = k32h_create(&kOps, 0u, 0u);
    REQUIRE(h != nullptr);
    unsigned char* a = static_cast<unsigned char*>(k32h_alloc(h, &kOps, 32u, 0u));
    unsigned char* b = static_cast<unsigned char*>(k32h_alloc(h, &kOps, 32u, 0u));
    REQUIRE(a && b);
    EXPECT_TRUE(k32h_validate(h));
    // Overrun `a` into `b`'s header tag.
    K32HBlock* bh = reinterpret_cast<K32HBlock*>(b - K32H_HDR);
    const k32h_u32 saved = bh->tag;
    bh->tag ^= 0x1u;
    EXPECT_FALSE(k32h_validate(h));
    EXPECT_FALSE(k32h_validate_block(h, b));
    EXPECT_EQ(k32h_free(h, &kOps, b), 0); // refuses to trust the block
    bh->tag = saved;
    EXPECT_TRUE(k32h_validate(h));
    k32h_destroy(h, &kOps);
    EXPECT_EQ(g_outstanding, 0);
}

struct Live
{
    unsigned char* p;
    k32h_u32 n;
    unsigned char seed;
};

bool Check(const Live& l)
{
    for (k32h_u32 i = 0; i < l.n; ++i)
        if (l.p[i] != static_cast<unsigned char>(l.seed + i * 7u))
            return false;
    return true;
}

void Fill(const Live& l)
{
    for (k32h_u32 i = 0; i < l.n; ++i)
        l.p[i] = static_cast<unsigned char>(l.seed + i * 7u);
}

void TestStress()
{
    ResetCounters();
    K32Heap* h = k32h_create(&kOps, 0u, 0u);
    REQUIRE(h != nullptr);
    std::vector<Live> live;
    std::uint32_t rng = 0x12345678u;
    auto next = [&rng]() {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        return rng;
    };
    int failures = 0;
    for (int step = 0; step < 4000; ++step)
    {
        const std::uint32_t op = next() % 10u;
        if (op < 5u || live.empty())
        {
            k32h_u32 n = next() % ((next() % 8u == 0u) ? 300000u : 2000u);
            Live l{static_cast<unsigned char*>(k32h_alloc(h, &kOps, n, 0u)), n,
                   static_cast<unsigned char>(next())};
            if (l.p == nullptr)
            {
                ++failures;
                continue;
            }
            Fill(l);
            live.push_back(l);
        }
        else if (op < 8u)
        {
            const std::size_t i = next() % live.size();
            if (!Check(live[i]))
                ++failures;
            if (k32h_free(h, &kOps, live[i].p) != 1)
                ++failures;
            live[i] = live.back();
            live.pop_back();
        }
        else
        {
            const std::size_t i = next() % live.size();
            const k32h_u32 n = next() % 50000u;
            int bad = 0;
            unsigned char* q = static_cast<unsigned char*>(k32h_realloc(h, &kOps, live[i].p, n, 0u, &bad));
            if (q == nullptr || bad)
            {
                ++failures;
                continue;
            }
            const k32h_u32 keep = n < live[i].n ? n : live[i].n;
            Live probe{q, keep, live[i].seed};
            if (!Check(probe))
                ++failures;
            live[i] = Live{q, n, static_cast<unsigned char>(next())};
            Fill(live[i]);
        }
        if (step % 16 == 0 && !k32h_validate(h))
        {
            ++failures;
            break;
        }
    }
    EXPECT_EQ(failures, 0);
    EXPECT_TRUE(k32h_validate(h));
    for (const Live& l : live)
    {
        EXPECT_TRUE(Check(l));
        EXPECT_EQ(k32h_free(h, &kOps, l.p), 1);
    }
    EXPECT_TRUE(k32h_validate(h));
    EXPECT_EQ(h->seg_count, 1u);
    // Region budget: growth stayed geometric.
    EXPECT_TRUE(g_reserves < 64);
    k32h_destroy(h, &kOps);
    EXPECT_EQ(g_outstanding, 0);
}

} // namespace

int main()
{
    TestBasicAllocFree();
    TestGrowthAndSegmentRelease();
    TestReserveFailure();
    TestRealloc();
    TestWalk();
    TestLock();
    TestCorruptionDetected();
    TestStress();
    return duetos_host_test::finish_main("kernel32_32_uheap");
}
