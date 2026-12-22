// test_named_kobjects_threads.cpp - hosted, threaded coverage for the global
// named-kobject registry in kernel/ipc/named_kobjects.cpp.
//
// test_named_kobj_isolation.cpp covers the pure table policy
// (named_kobject_policy.h). This test links the real registry TU and checks
// what the policy test cannot: the table lock, the reference and handle count
// Find takes UNDER that lock, Register handing out the object that has the
// name already, the removal on the last close (its release OUTSIDE the lock),
// and the fail-closed full-table path, under concurrent callers shaped like
// SYS_NAMED_KOBJ_OPEN_OR_CREATE (DoNamedKObjOpenOrCreate). Build under TSan as
// well as ASan. test_named_kobj_lifetime.cpp adds the real handle table.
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
    object->handle_count = 0;
    object->destroy = destroy;
}

bool KObjectAcquire(KObject* object)
{
    if (object == nullptr)
        return false;
    // Only named_kobjects.cpp calls Acquire here; every Acquire (Find hit,
    // Register's registry ref) must run under the table lock so a removal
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
    // The registry drops a removed entry's ref after releasing the table lock:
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

void Close(ipc::KObject* object)
{
    ipc::KObjectDropHandle(object);
    ipc::KObjectRelease(object);
}

// Mirror of DoNamedKObjOpenOrCreate's find / create / register / unwind steps.
// Returns the object this caller now holds a "handle" to (one reference and one
// handle count, closed with Close), or nullptr when the name is refused.
ipc::KObject* OpenOrCreate(const ipc::NamedKObjectScope& scope, const char* name, u32 id, TestObj** fresh_out)
{
    *fresh_out = nullptr;
    ipc::KObject* hit = ipc::NamedKObjectFind(scope, kType, name);
    if (hit != nullptr)
        return hit;
    TestObj* fresh = NewObj(id);
    *fresh_out = fresh;
    ipc::KObjectAcquireHandle(&fresh->base);
    ipc::KObject* registered = ipc::NamedKObjectRegister(scope, kType, name, &fresh->base);
    if (registered != &fresh->base)
        Close(&fresh->base); // loser or refused: unwind
    return registered;
}

// A new object with one handle, registered under `name`.
TestObj* Create(const ipc::NamedKObjectScope& scope, const char* name, u32 id)
{
    TestObj* t = nullptr;
    ipc::KObject* object = OpenOrCreate(scope, name, id, &t);
    EXPECT_TRUE(t != nullptr && object == &t->base);
    return t;
}

void TestSingleThreadRefcounts()
{
    const ipc::NamedKObjectScope scope = ipc::MakeDomainNamedScope(0x1001u, 1u);
    const ipc::NamedKObjectScope sibling = ipc::MakeDomainNamedScope(0x1001u, 2u);
    TestObj* obj = NewObj(1u);
    ipc::KObject* base = &obj->base;
    EXPECT_TRUE(ipc::NamedKObjectFind(scope, kType, "nk-basic") == nullptr);

    // Without an open handle nothing would ever end the name: refused.
    EXPECT_TRUE(ipc::NamedKObjectRegister(scope, kType, "nk-basic", base) == nullptr);
    EXPECT_EQ(ipc::KObjectRefcount(base), 1u);

    // Register takes exactly one registry reference; doing it again takes none.
    ipc::KObjectAcquireHandle(base);
    EXPECT_TRUE(ipc::NamedKObjectRegister(scope, kType, "nk-basic", base) == base);
    EXPECT_TRUE(ipc::NamedKObjectRegister(scope, kType, "nk-basic", base) == base);
    EXPECT_EQ(ipc::KObjectRefcount(base), 2u);
    EXPECT_EQ(ipc::KObjectHandleCount(base), 1u);

    // A second object under the same name: the caller gets the first one, with a
    // reference and a handle count, and nothing is taken on its own.
    TestObj* other = NewObj(2u);
    ipc::KObjectAcquireHandle(&other->base);
    EXPECT_TRUE(ipc::NamedKObjectRegister(scope, kType, "nk-basic", &other->base) == base);
    EXPECT_EQ(ipc::KObjectRefcount(&other->base), 1u);
    EXPECT_EQ(ipc::KObjectRefcount(base), 3u);
    EXPECT_EQ(ipc::KObjectHandleCount(base), 2u);
    Close(base);

    ipc::KObject* found = ipc::NamedKObjectFind(scope, kType, "nk-basic");
    EXPECT_TRUE(found == base);
    EXPECT_EQ(ipc::KObjectRefcount(base), 3u);
    EXPECT_EQ(ipc::KObjectHandleCount(base), 2u);

    // Misses take nothing.
    EXPECT_TRUE(ipc::NamedKObjectFind(sibling, kType, "nk-basic") == nullptr);
    EXPECT_TRUE(ipc::NamedKObjectFind(ipc::MakeGlobalNamedScope(), kType, "nk-basic") == nullptr);
    EXPECT_TRUE(ipc::NamedKObjectFind(scope, ipc::KObjectType::Mutex, "nk-basic") == nullptr);
    EXPECT_TRUE(ipc::NamedKObjectRegister(scope, kType, "", base) == nullptr);
    EXPECT_TRUE(ipc::NamedKObjectRegister(scope, kType, "nk-null", nullptr) == nullptr);
    EXPECT_EQ(ipc::KObjectRefcount(base), 3u);

    // A waiter's reference keeps the object, not the name.
    const u32 destroyed_before = g_destroyed.load();
    ipc::KObjectDropHandle(found);
    EXPECT_EQ(ipc::KObjectRefcount(base), 3u);
    Close(base);
    EXPECT_EQ(ipc::KObjectRefcount(base), 1u);
    EXPECT_TRUE(IsAlive(base));
    EXPECT_TRUE(ipc::NamedKObjectFind(scope, kType, "nk-basic") == nullptr);
    ipc::KObjectRelease(found);
    Close(&other->base);
    EXPECT_EQ(g_destroyed.load() - destroyed_before, 2u);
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
        EXPECT_EQ(ipc::KObjectHandleCount(winner), kThreads);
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
            Close(h);
        EXPECT_FALSE(IsAlive(winner));
    }
}

// Readers open names by hand while their creator closes the last other handle:
// a hit is always a live object, and it keeps its name until the reader closes.
void TestCloseWhileFind()
{
    const ipc::NamedKObjectScope scope = ipc::MakeDomainNamedScope(0x1004u, 1u);
    constexpr u32 kChurn = 4000;
    constexpr u32 kReaders = 4;
    std::atomic<bool> done{false};
    std::atomic<u32> latest{0}; // number of names published so far
    std::atomic<u32> hits{0};
    std::atomic<u32> violations{0};
    const u32 destroyed_before = g_destroyed.load();

    std::vector<std::thread> readers;
    for (u32 r = 0; r < kReaders; ++r)
    {
        readers.emplace_back(
            [&]
            {
                char name[32];
                while (!done.load(std::memory_order_acquire))
                {
                    MakeName(name, "churn", latest.load(std::memory_order_acquire));
                    ipc::KObject* hit = ipc::NamedKObjectFind(scope, kType, name);
                    if (hit == nullptr)
                        continue;
                    std::this_thread::yield(); // let the creator close
                    ipc::KObject* again = ipc::NamedKObjectFind(scope, kType, name);
                    if (!IsAlive(hit) || again != hit)
                        violations.fetch_add(1);
                    if (again != nullptr)
                        Close(again);
                    hits.fetch_add(1);
                    Close(hit);
                }
            });
    }
    for (u32 k = 0; k < kChurn; ++k)
    {
        char name[32];
        MakeName(name, "churn", k);
        latest.store(k, std::memory_order_release);
        TestObj* t = Create(scope, name, k);
        std::this_thread::yield();
        Close(&t->base);
    }
    done.store(true, std::memory_order_release);
    for (auto& th : readers)
        th.join();

    EXPECT_EQ(violations.load(), 0u);
    EXPECT_TRUE(hits.load() > 0u);
    EXPECT_EQ(g_destroyed.load() - destroyed_before, kChurn); // no name left behind
}

// Unprivileged domains fill their share with names in use. The next one is
// refused, takes no reference and costs nobody a name; Global\ still fits.
void TestRegisterFailsClosedWhenFull()
{
    constexpr u32 kShare = ipc::kNamedKObjectSlots - ipc::kNamedKObjectGlobalReserve;
    std::vector<TestObj*> live;
    for (u32 d = 0; d < kShare; ++d)
        live.push_back(Create(ipc::MakeDomainNamedScope(0x2000u + d, 1u), "fill", d));

    const u32 destroyed_before = g_destroyed.load();
    TestObj* refused = nullptr;
    EXPECT_TRUE(OpenOrCreate(ipc::MakeDomainNamedScope(0x2FFFu, 1u), "fill", 1u, &refused) == nullptr);
    EXPECT_TRUE(refused != nullptr && !IsAlive(&refused->base));
    EXPECT_EQ(g_destroyed.load() - destroyed_before, 1u);

    TestObj* service = Create(ipc::MakeGlobalNamedScope(), "service", 2u);
    Close(&service->base);
    for (TestObj* t : live)
    {
        EXPECT_EQ(ipc::KObjectRefcount(&t->base), 2u);
        Close(&t->base);
    }
    EXPECT_EQ(g_destroyed.load() - destroyed_before, kShare + 2u);

    // The places are free again.
    TestObj* after = Create(ipc::MakeDomainNamedScope(0x2FFFu, 1u), "fill", 3u);
    Close(&after->base);
}

} // namespace

int main()
{
    TestSingleThreadRefcounts();
    TestCreatorRace();
    TestCloseWhileFind();
    TestRegisterFailsClosedWhenFull();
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
