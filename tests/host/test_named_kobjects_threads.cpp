// test_named_kobjects_threads.cpp - hosted, threaded coverage for the global
// named-kobject registry in kernel/ipc/named_kobjects.cpp.
//
// test_named_kobj_isolation.cpp covers the pure table policy
// (named_kobject_policy.h). This test links the real registry TU and checks
// what the policy test cannot: the table lock, the reference Find takes UNDER
// that lock, Register's idempotent existing-entry path, the eviction release
// Register drops OUTSIDE the lock, and the fail-closed full-table path, under
// concurrent callers shaped like SYS_NAMED_KOBJ_OPEN_OR_CREATE
// (subsystems/win32/named_kobj_syscall.cpp:212-285). Build under TSan as well
// as ASan.
//
// KObject lifetime is modelled by shims: a destroyed object is poisoned and
// parked (not freed) until exit, so a use-after-destroy is a deterministic
// magic-check failure; a release past zero, an Acquire outside the table lock
// and a Release under it are counted as failures.

#include "host_test_helper.h"

#include "core/panic.h"
#include "ipc/named_kobjects.h"
#include "sync/spinlock.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <latch>
#include <mutex>
#include <thread>
#include <type_traits>
#include <vector>

namespace ipc = duetos::ipc;
using duetos::u32;
using duetos::u64;

namespace
{

std::mutex g_host_spinlock;
std::mutex g_object_lock;
std::mutex g_grave_lock;
std::atomic<u32> g_over_release{0};
std::atomic<u32> g_destroyed{0};
std::atomic<u32> g_acquire_outside_lock{0};
std::atomic<u32> g_acquire_on_dead{0};
std::atomic<u32> g_release_under_lock{0};

thread_local bool t_holding_table_lock = false;
static_assert(std::is_trivially_destructible_v<decltype(t_holding_table_lock)>,
              "host-test thread_local must be trivially destructible (mingw emutls)");

constexpr u32 kAlive = 0xA11CEu;
constexpr u32 kDead = 0xDEADu;

struct TestObj
{
    ipc::KObject base; // first member: the registry hands back &base
    std::atomic<u32> magic;
    u32 id;
};

std::vector<TestObj*> g_grave;

void DestroyTestObj(ipc::KObject* object)
{
    auto* t = reinterpret_cast<TestObj*>(object);
    t->magic.store(kDead, std::memory_order_release);
    g_destroyed.fetch_add(1, std::memory_order_relaxed);
    std::lock_guard<std::mutex> guard(g_grave_lock);
    g_grave.push_back(t);
}

} // namespace

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub, msg);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64 v)
{
    std::fprintf(stderr, "Panic(%s): %s 0x%llx\n", sub, msg, static_cast<unsigned long long>(v));
    std::abort();
}
} // namespace duetos::core

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_host_spinlock.lock();
    t_holding_table_lock = true;
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    t_holding_table_lock = false;
    g_host_spinlock.unlock();
    std::this_thread::yield(); // widen the release->acquire window races need
}
} // namespace duetos::sync

namespace duetos::ipc
{
void KObjectInit(KObject* object, KObjectType type, KObjectDestroyFn destroy)
{
    object->type = type;
    object->refcount = 1;
    object->destroy = destroy;
}

bool KObjectAcquire(KObject* object)
{
    if (object == nullptr)
        return false;
    // Only named_kobjects.cpp calls Acquire here; every Acquire (Find hit,
    // Register's registry ref) must run under the table lock so an eviction
    // can never free the object in between.
    if (!t_holding_table_lock)
        g_acquire_outside_lock.fetch_add(1, std::memory_order_relaxed);
    if (reinterpret_cast<TestObj*>(object)->magic.load(std::memory_order_acquire) != kAlive)
        g_acquire_on_dead.fetch_add(1, std::memory_order_relaxed);
    std::lock_guard<std::mutex> guard(g_object_lock);
    if (object->refcount == 0 || object->refcount == static_cast<u32>(-1))
        return false;
    ++object->refcount;
    return true;
}

void KObjectRelease(KObject* object)
{
    if (object == nullptr)
        return;
    // Register drops the evicted entry's ref after releasing the table lock:
    // a destroy callback may itself touch the registry.
    if (t_holding_table_lock)
        g_release_under_lock.fetch_add(1, std::memory_order_relaxed);
    KObjectDestroyFn destroy = nullptr;
    {
        std::lock_guard<std::mutex> guard(g_object_lock);
        if (object->refcount == 0)
        {
            g_over_release.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        --object->refcount;
        if (object->refcount == 0)
            destroy = object->destroy;
    }
    if (destroy != nullptr)
        destroy(object);
}

u32 KObjectRefcount(const KObject* object)
{
    if (object == nullptr)
        return 0;
    std::lock_guard<std::mutex> guard(g_object_lock);
    return object->refcount;
}
} // namespace duetos::ipc

namespace
{

constexpr ipc::KObjectType kType = ipc::KObjectType::Event;

TestObj* NewObj(u32 id)
{
    auto* t = new TestObj{};
    ipc::KObjectInit(&t->base, kType, &DestroyTestObj);
    t->magic.store(kAlive, std::memory_order_release);
    t->id = id;
    return t;
}

void MakeName(char (&out)[32], const char* prefix, u32 n)
{
    std::snprintf(out, sizeof(out), "%s-%u", prefix, static_cast<unsigned>(n));
}

bool IsAlive(const ipc::KObject* object)
{
    return reinterpret_cast<const TestObj*>(object)->magic.load(std::memory_order_acquire) == kAlive;
}

// Mirror of DoNamedKObjOpenOrCreate's Find -> create -> Register -> Find ->
// keep-winner / unwind-loser sequence. Returns the object this caller now
// holds one reference to (its "handle"), or nullptr on a fail-closed path.
ipc::KObject* OpenOrCreate(const ipc::NamedKObjectScope& scope, const char* name, u32 id, TestObj** fresh_out)
{
    *fresh_out = nullptr;
    ipc::KObject* hit = ipc::NamedKObjectFind(scope, kType, name);
    if (hit != nullptr)
        return hit; // Find-time reference becomes the handle
    TestObj* fresh = NewObj(id);
    *fresh_out = fresh;
    if (!ipc::NamedKObjectRegister(scope, kType, name, &fresh->base))
    {
        ipc::KObjectRelease(&fresh->base);
        return nullptr;
    }
    ipc::KObject* registered = ipc::NamedKObjectFind(scope, kType, name);
    if (registered == nullptr)
    {
        ipc::KObjectRelease(&fresh->base);
        return nullptr;
    }
    if (registered == &fresh->base)
    {
        ipc::KObjectRelease(registered); // keep the create-time ref as the handle
        return registered;
    }
    ipc::KObjectRelease(&fresh->base); // loser: unwind, keep the winner's Find ref
    return registered;
}

void TestSingleThreadRefcounts()
{
    const ipc::NamedKObjectScope scope = ipc::MakeDomainNamedScope(0x1001u, 1u);
    const ipc::NamedKObjectScope sibling = ipc::MakeDomainNamedScope(0x1001u, 2u);
    TestObj* obj = NewObj(1u);
    ipc::KObject* base = &obj->base;

    EXPECT_TRUE(ipc::NamedKObjectFind(scope, kType, "nk-basic") == nullptr);
    EXPECT_EQ(ipc::KObjectRefcount(base), 1u);

    // Register takes exactly one registry reference.
    EXPECT_TRUE(ipc::NamedKObjectRegister(scope, kType, "nk-basic", base));
    EXPECT_EQ(ipc::KObjectRefcount(base), 2u);

    // Idempotent re-register takes none.
    EXPECT_TRUE(ipc::NamedKObjectRegister(scope, kType, "nk-basic", base));
    EXPECT_EQ(ipc::KObjectRefcount(base), 2u);

    // A second object under the same name: reported registered, no ref taken,
    // the original stays the registry winner (the syscall's loser path).
    TestObj* other = NewObj(2u);
    EXPECT_TRUE(ipc::NamedKObjectRegister(scope, kType, "nk-basic", &other->base));
    EXPECT_EQ(ipc::KObjectRefcount(&other->base), 1u);

    // Find takes a reference under the table lock.
    ipc::KObject* found = ipc::NamedKObjectFind(scope, kType, "nk-basic");
    EXPECT_TRUE(found == base);
    EXPECT_EQ(ipc::KObjectRefcount(base), 3u);

    // Misses take nothing.
    EXPECT_TRUE(ipc::NamedKObjectFind(sibling, kType, "nk-basic") == nullptr);
    EXPECT_TRUE(ipc::NamedKObjectFind(ipc::MakeGlobalNamedScope(), kType, "nk-basic") == nullptr);
    EXPECT_TRUE(ipc::NamedKObjectFind(scope, ipc::KObjectType::Mutex, "nk-basic") == nullptr);
    EXPECT_FALSE(ipc::NamedKObjectRegister(scope, kType, "", base));
    EXPECT_FALSE(ipc::NamedKObjectRegister(scope, kType, "nk-null", nullptr));
    EXPECT_EQ(ipc::KObjectRefcount(base), 3u);

    ipc::KObjectRelease(found);
    ipc::KObjectRelease(base); // registry is now the sole owner
    EXPECT_EQ(ipc::KObjectRefcount(base), 1u);
    EXPECT_TRUE(IsAlive(base));

    const u32 destroyed_before = g_destroyed.load();
    ipc::KObjectRelease(&other->base);
    EXPECT_EQ(g_destroyed.load() - destroyed_before, 1u);
}

void TestQuotaEvictionReleasesRegistryRef()
{
    const ipc::NamedKObjectScope scope = ipc::MakeDomainNamedScope(0x1002u, 1u);
    constexpr u32 kCap = ipc::kNamedKObjectPerDomainCap;
    for (u32 i = 0; i < kCap; ++i)
    {
        char name[32];
        MakeName(name, "quota", i);
        TestObj* t = NewObj(i);
        EXPECT_TRUE(ipc::NamedKObjectRegister(scope, kType, name, &t->base));
        ipc::KObjectRelease(&t->base);
        EXPECT_EQ(ipc::KObjectRefcount(&t->base), 1u);
    }
    const u32 destroyed_before = g_destroyed.load();
    char extra[32];
    MakeName(extra, "quota", kCap);
    TestObj* last = NewObj(kCap);
    EXPECT_TRUE(ipc::NamedKObjectRegister(scope, kType, extra, &last->base));
    ipc::KObjectRelease(&last->base);
    EXPECT_EQ(g_destroyed.load() - destroyed_before, 1u);

    u32 live = 0;
    for (u32 i = 0; i <= kCap; ++i)
    {
        char name[32];
        MakeName(name, "quota", i);
        ipc::KObject* hit = ipc::NamedKObjectFind(scope, kType, name);
        if (hit != nullptr)
        {
            EXPECT_TRUE(IsAlive(hit));
            ++live;
            ipc::KObjectRelease(hit);
        }
    }
    EXPECT_EQ(live, kCap);
}

void TestCreatorRace()
{
    const ipc::NamedKObjectScope scope = ipc::MakeDomainNamedScope(0x1003u, 1u);
    constexpr u32 kThreads = 8;
    constexpr u32 kRounds = 64;
    for (u32 round = 0; round < kRounds; ++round)
    {
        char name[32];
        MakeName(name, "race", round);
        std::vector<ipc::KObject*> handles(kThreads, nullptr);
        std::vector<TestObj*> fresh(kThreads, nullptr);
        std::latch start(kThreads);
        std::vector<std::thread> threads;
        for (u32 i = 0; i < kThreads; ++i)
        {
            threads.emplace_back(
                [&, i]
                {
                    start.arrive_and_wait();
                    handles[i] = OpenOrCreate(scope, name, round * kThreads + i, &fresh[i]);
                });
        }
        for (auto& th : threads)
            th.join();

        ipc::KObject* winner = handles[0];
        EXPECT_TRUE(winner != nullptr);
        if (winner == nullptr)
            return;
        bool same = true;
        for (ipc::KObject* h : handles)
            same = same && (h == winner);
        EXPECT_TRUE(same);
        // Every caller holds one reference, plus the registry's.
        EXPECT_EQ(ipc::KObjectRefcount(winner), kThreads + 1u);
        EXPECT_TRUE(IsAlive(winner));
        u32 winners = 0;
        for (TestObj* f : fresh)
        {
            if (f == nullptr)
                continue;
            if (&f->base == winner)
                ++winners;
            else
                EXPECT_EQ(f->magic.load(), kDead); // loser unwound
        }
        EXPECT_EQ(winners, 1u);
        for (ipc::KObject* h : handles)
            ipc::KObjectRelease(h);
        EXPECT_EQ(ipc::KObjectRefcount(winner), 1u);
    }
}

void TestEvictWhileFind()
{
    const ipc::NamedKObjectScope scope = ipc::MakeDomainNamedScope(0x1004u, 1u);
    constexpr u32 kChurn = 4000;
    constexpr u32 kReaders = 4;
    std::atomic<bool> done{false};
    std::atomic<u32> latest{0}; // number of names published so far
    std::atomic<u32> hits{0};
    std::atomic<u32> violations{0};
    std::atomic<u32> register_failures{0};
    const u32 destroyed_before = g_destroyed.load();

    std::vector<std::thread> readers;
    for (u32 r = 0; r < kReaders; ++r)
    {
        readers.emplace_back(
            [&]
            {
                u32 iter = 0;
                do
                {
                    const u32 published = latest.load(std::memory_order_acquire);
                    const u32 back = iter % 12u;
                    if (back < published)
                    {
                        char name[32];
                        MakeName(name, "churn", published - 1u - back);
                        ipc::KObject* hit = ipc::NamedKObjectFind(scope, kType, name);
                        if (hit != nullptr)
                        {
                            if (!IsAlive(hit))
                                violations.fetch_add(1);
                            std::this_thread::yield(); // let the churn thread evict
                            if (!IsAlive(hit) || ipc::KObjectRefcount(hit) == 0u)
                                violations.fetch_add(1);
                            hits.fetch_add(1);
                            ipc::KObjectRelease(hit);
                        }
                    }
                    ++iter;
                } while (!done.load(std::memory_order_acquire));
                // The newest name is never the LRU victim once churn stops.
                char last_name[32];
                MakeName(last_name, "churn", latest.load(std::memory_order_acquire) - 1u);
                ipc::KObject* last = ipc::NamedKObjectFind(scope, kType, last_name);
                if (last == nullptr || !IsAlive(last))
                    violations.fetch_add(1);
                else
                    hits.fetch_add(1);
                ipc::KObjectRelease(last);
            });
    }

    std::thread churn(
        [&]
        {
            for (u32 k = 0; k < kChurn; ++k)
            {
                char name[32];
                MakeName(name, "churn", k);
                TestObj* t = NewObj(k);
                if (!ipc::NamedKObjectRegister(scope, kType, name, &t->base))
                    register_failures.fetch_add(1);
                ipc::KObjectRelease(&t->base); // registry is the sole owner
                latest.store(k + 1u, std::memory_order_release);
            }
            done.store(true, std::memory_order_release);
        });
    churn.join();
    for (auto& th : readers)
        th.join();

    EXPECT_EQ(violations.load(), 0u);
    EXPECT_EQ(register_failures.load(), 0u);
    EXPECT_TRUE(hits.load() > 0u);

    u32 live = 0;
    for (u32 k = 0; k < kChurn; ++k)
    {
        char name[32];
        MakeName(name, "churn", k);
        ipc::KObject* hit = ipc::NamedKObjectFind(scope, kType, name);
        if (hit != nullptr)
        {
            EXPECT_TRUE(IsAlive(hit));
            ++live;
            ipc::KObjectRelease(hit);
        }
    }
    EXPECT_EQ(live, ipc::kNamedKObjectPerDomainCap);
    EXPECT_EQ(g_destroyed.load() - destroyed_before + live, kChurn);
}

// Fills the table with LIVE pinned objects (`refcount == 2`). A refused
// Register from a fresh non-global domain must take no reference and evict
// nobody (cross-domain isolation against live handles).
void TestRegisterFailsClosedWhenFull()
{
    for (u32 s = 0x1001u; s <= 0x1004u; ++s)
        (void)ipc::NamedKObjectPurgeScope(ipc::MakeDomainNamedScope(s, 1u));

    constexpr u32 kMaxDomains = 256; // far above the registry's fixed slot count
    std::vector<TestObj*> pinned;
    u32 filled = 0;
    bool refused = false;
    for (u32 d = 0; d < kMaxDomains; ++d)
    {
        const ipc::NamedKObjectScope dom = ipc::MakeDomainNamedScope(0x2000u + d, 1u);
        TestObj* t = NewObj(0x2000u + d);
        const u32 destroyed_before = g_destroyed.load();
        if (!ipc::NamedKObjectRegister(dom, kType, "fill", &t->base))
        {
            EXPECT_EQ(ipc::KObjectRefcount(&t->base), 1u);
            EXPECT_EQ(g_destroyed.load(), destroyed_before);
            ipc::KObjectRelease(&t->base);
            EXPECT_EQ(g_destroyed.load() - destroyed_before, 1u);
            EXPECT_EQ(filled, ipc::kNamedKObjectSlots);
            refused = true;
            break;
        }
        EXPECT_EQ(g_destroyed.load(), destroyed_before); // filled a free slot, evicted nobody
        pinned.push_back(t);
        ++filled;
    }
    EXPECT_TRUE(refused);

    // Release all external handles and purge these test domains so later tests
    // start from a known state.
    for (u32 i = 0; i < pinned.size(); ++i)
    {
        const ipc::NamedKObjectScope dom = ipc::MakeDomainNamedScope(0x2000u + i, 1u);
        (void)ipc::NamedKObjectPurgeScope(dom);
        ipc::KObjectRelease(&pinned[i]->base);
    }
}

// gm:s25:00: 4 unprivileged non-global domains filling all 32 slots and
// dropping their handles (`refcount == 1`) must NOT permanently exhaust the
// table for subsequent domains, while Global\ entries stay protected even at
// `refcount == 1`.
void TestOrphanedNonGlobalDomainsReclaimed()
{
    // Clear any leftover orphaned entries from earlier tests by purging their scopes.
    for (u32 s = 0x1001u; s <= 0x1004u; ++s)
        (void)ipc::NamedKObjectPurgeScope(ipc::MakeDomainNamedScope(s, 1u));

    // 1. 4 distinct domains x 8 names = 32 slots, then all external refs close.
    for (u32 d = 0; d < 4u; ++d)
    {
        const ipc::NamedKObjectScope dom = ipc::MakeDomainNamedScope(0x3000u + d, 1u);
        for (u32 k = 0; k < ipc::kNamedKObjectPerDomainCap; ++k)
        {
            char name[32];
            MakeName(name, "exited", k);
            TestObj* t = NewObj(0x30000u + d * 16u + k);
            EXPECT_TRUE(ipc::NamedKObjectRegister(dom, kType, name, &t->base));
            ipc::KObjectRelease(&t->base); // refcount == 1 (exited domain)
        }
    }

    // 2. A 5th distinct non-global domain must be able to register a full
    //    PerDomainCap (8) of live objects by reclaiming 8 orphaned LRU slots.
    const ipc::NamedKObjectScope dom5 = ipc::MakeDomainNamedScope(0x3004u, 1u);
    std::vector<TestObj*> dom5_live;
    const u32 destroyed_before = g_destroyed.load();
    for (u32 k = 0; k < ipc::kNamedKObjectPerDomainCap; ++k)
    {
        char name[32];
        MakeName(name, "dom5", k);
        TestObj* t = NewObj(0x35000u + k);
        EXPECT_TRUE(ipc::NamedKObjectRegister(dom5, kType, name, &t->base));
        EXPECT_EQ(ipc::KObjectRefcount(&t->base), 2u);
        dom5_live.push_back(t);
    }
    EXPECT_EQ(g_destroyed.load() - destroyed_before, ipc::kNamedKObjectPerDomainCap);

    // Every dom5 object is still findable (dom5 did not evict its own live slots).
    for (u32 k = 0; k < ipc::kNamedKObjectPerDomainCap; ++k)
    {
        char name[32];
        MakeName(name, "dom5", k);
        ipc::KObject* hit = ipc::NamedKObjectFind(dom5, kType, name);
        EXPECT_TRUE(hit == &dom5_live[k]->base);
        ipc::KObjectRelease(hit);
    }

    // Cleanup dom5 + 4 exited domains.
    EXPECT_EQ(ipc::NamedKObjectPurgeScope(dom5), ipc::kNamedKObjectPerDomainCap);
    for (TestObj* t : dom5_live)
        ipc::KObjectRelease(&t->base);
    for (u32 d = 0; d < 4u; ++d)
        (void)ipc::NamedKObjectPurgeScope(ipc::MakeDomainNamedScope(0x3000u + d, 1u));

    // 3. Non-global callers MUST NOT evict Global\ entries even when Global\
    //    has refcount == 1 (solely table-owned).
    const ipc::NamedKObjectScope gscope = ipc::MakeGlobalNamedScope();
    TestObj* gobj = NewObj(0x90001u);
    EXPECT_TRUE(ipc::NamedKObjectRegister(gscope, kType, "global-keep", &gobj->base));
    ipc::KObjectRelease(&gobj->base); // Global\ refcount == 1
    EXPECT_EQ(ipc::KObjectRefcount(&gobj->base), 1u);

    std::vector<TestObj*> fillers;
    for (u32 d = 0; d < ipc::kNamedKObjectSlots - 1u; ++d)
    {
        const ipc::NamedKObjectScope dom = ipc::MakeDomainNamedScope(0x4000u + d, 1u);
        TestObj* t = NewObj(0x40000u + d);
        EXPECT_TRUE(ipc::NamedKObjectRegister(dom, kType, "live", &t->base));
        fillers.push_back(t); // refcount == 2 (live)
    }

    const ipc::NamedKObjectScope blocked = ipc::MakeDomainNamedScope(0x4FFFU, 1u);
    TestObj* extra = NewObj(0x4FFFFu);
    EXPECT_FALSE(ipc::NamedKObjectRegister(blocked, kType, "blocked", &extra->base));
    ipc::KObjectRelease(&extra->base);

    // Global\ entry is still intact and alive.
    ipc::KObject* ghit = ipc::NamedKObjectFind(gscope, kType, "global-keep");
    EXPECT_TRUE(ghit == &gobj->base);
    ipc::KObjectRelease(ghit);

    // Cleanup.
    EXPECT_TRUE(ipc::NamedKObjectUnregister(gscope, kType, "global-keep"));
    EXPECT_FALSE(ipc::NamedKObjectUnregister(gscope, kType, "global-keep"));
    for (u32 d = 0; d < fillers.size(); ++d)
    {
        (void)ipc::NamedKObjectPurgeScope(ipc::MakeDomainNamedScope(0x4000u + d, 1u));
        ipc::KObjectRelease(&fillers[d]->base);
    }
}

void TestUnregisterAndPurgeScopeConcurrency()
{
    constexpr u32 kThreads = 4u;
    constexpr u32 kIters = 200u;
    std::latch start(kThreads);
    std::vector<std::thread> workers;
    for (u32 tid = 0; tid < kThreads; ++tid)
    {
        workers.emplace_back(
            [&, tid]
            {
                const ipc::NamedKObjectScope sc = ipc::MakeDomainNamedScope(0x5000u + (tid & 1u), 1u);
                start.arrive_and_wait();
                for (u32 i = 0; i < kIters; ++i)
                {
                    char name[32];
                    MakeName(name, "conc", i & 7u);
                    TestObj* fresh = nullptr;
                    ipc::KObject* h = OpenOrCreate(sc, name, 0x50000u + tid * 1000u + i, &fresh);
                    if (h != nullptr)
                    {
                        EXPECT_TRUE(IsAlive(h));
                        ipc::KObjectRelease(h);
                    }
                    if ((i & 3u) == 0u)
                        (void)ipc::NamedKObjectUnregister(sc, kType, name);
                    if ((i & 15u) == 15u)
                        (void)ipc::NamedKObjectPurgeScope(sc);
                }
            });
    }
    for (auto& th : workers)
        th.join();
    (void)ipc::NamedKObjectPurgeScope(ipc::MakeDomainNamedScope(0x5000u, 1u));
    (void)ipc::NamedKObjectPurgeScope(ipc::MakeDomainNamedScope(0x5001u, 1u));
}

} // namespace

int main()
{
    TestSingleThreadRefcounts();
    TestQuotaEvictionReleasesRegistryRef();
    TestCreatorRace();
    TestEvictWhileFind();
    TestRegisterFailsClosedWhenFull();
    TestOrphanedNonGlobalDomainsReclaimed();
    TestUnregisterAndPurgeScopeConcurrency();
    EXPECT_EQ(g_over_release.load(), 0u);
    EXPECT_EQ(g_acquire_outside_lock.load(), 0u);
    EXPECT_EQ(g_acquire_on_dead.load(), 0u);
    EXPECT_EQ(g_release_under_lock.load(), 0u);
    {
        std::lock_guard<std::mutex> guard(g_grave_lock);
        for (TestObj* t : g_grave)
            delete t;
        g_grave.clear();
    }
    return ::duetos_host_test::finish_main("named_kobjects_threads");
}
