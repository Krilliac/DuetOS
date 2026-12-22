// test_named_kobj_lifetime.cpp - a named kernel object lives exactly as long
// as its open handles (kernel/ipc/named_kobjects.cpp + handle_table.cpp).
//
// Win32: the name refers to the object until the last handle is closed, and is
// free again after that. So a live name is never dropped to make room for
// another one, and a closed name never comes back with its old state. Both
// files are the real ones; only the spinlock and KObject's refcount are shims.

#include "host_test_helper.h"

#include "core/panic.h"
#include "ipc/handle_table.h"
#include "ipc/named_kobjects.h"
#include "sync/spinlock.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <latch>
#include <mutex>
#include <thread>
#include <vector>

namespace ipc = duetos::ipc;
using duetos::u32;
using duetos::u64;

namespace
{
// One mutex for every SpinLock: a table lock nested in the registry lock (or
// the other way round) deadlocks here instead of passing.
std::mutex g_host_spinlock;
std::mutex g_object_lock;
std::atomic<u32> g_live_objects{0};

void DestroyTestObject(ipc::KObject* object)
{
    delete object;
    g_live_objects.fetch_sub(1);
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
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_host_spinlock.unlock();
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
    std::lock_guard<std::mutex> guard(g_object_lock);
    if (object == nullptr || object->refcount == 0)
        return false;
    ++object->refcount;
    return true;
}

void KObjectRelease(KObject* object)
{
    if (object == nullptr)
        return;
    bool last = false;
    {
        std::lock_guard<std::mutex> guard(g_object_lock);
        if (object->refcount == 0)
        {
            std::fprintf(stderr, "KObjectRelease on a dead object\n");
            std::abort();
        }
        last = --object->refcount == 0;
    }
    if (last)
        object->destroy(object);
}

u32 KObjectRefcount(const KObject* object)
{
    std::lock_guard<std::mutex> guard(g_object_lock);
    return object == nullptr ? 0 : object->refcount;
}
} // namespace duetos::ipc

namespace
{

constexpr ipc::KObjectType kType = ipc::KObjectType::Event;
constexpr u64 kRights = ipc::kHandleRightWait | ipc::kHandleRightDestroy | ipc::kHandleRightDuplicate;

struct Opened
{
    ipc::KObject* object = nullptr; // not owned: valid while `handle` is open
    ipc::Handle handle = ipc::kHandleInvalid;
};

// The object steps of DoNamedKObjOpenOrCreate (named_kobj_syscall.cpp).
Opened OpenOrCreate(ipc::HandleTable& table, const ipc::NamedKObjectScope& scope, const char* name)
{
    ipc::KObject* object = ipc::NamedKObjectFind(scope, kType, name);
    if (object == nullptr)
    {
        ipc::KObject* fresh = new ipc::KObject{};
        g_live_objects.fetch_add(1);
        ipc::KObjectInit(fresh, kType, &DestroyTestObject);
        if (!ipc::NamedKObjectRegister(scope, kType, name, fresh))
        {
            ipc::KObjectRelease(fresh);
            return {};
        }
        object = ipc::NamedKObjectFind(scope, kType, name);
        ipc::KObjectRelease(fresh);
        if (object == nullptr)
            return {};
    }
    auto inserted = ipc::HandleTableInsert(table, object, kRights);
    if (!inserted.has_value())
    {
        ipc::KObjectRelease(object);
        return {};
    }
    return {object, inserted.value()};
}

// The object `name` refers to now, or nullptr. Only compared, never used.
const ipc::KObject* Resolve(const ipc::NamedKObjectScope& scope, const char* name)
{
    ipc::HandleTable probe{};
    ipc::KObject* hit = ipc::NamedKObjectFind(scope, kType, name);
    if (hit == nullptr)
        return nullptr;
    auto inserted = ipc::HandleTableInsert(probe, hit, kRights);
    EXPECT_TRUE(inserted.has_value());
    ipc::HandleTableDrain(probe);
    return hit;
}

void TestLiveNameIsNeverDropped()
{
    // One table per handle: a real table has room for 63.
    std::vector<ipc::HandleTable> tables(ipc::kNamedKObjectPerDomainCap + 1u);
    const ipc::NamedKObjectScope scope = ipc::MakeDomainNamedScope(1u, 1u);
    std::vector<Opened> opened;
    char name[32];
    for (u32 i = 0; i <= ipc::kNamedKObjectPerDomainCap; ++i)
    {
        std::snprintf(name, sizeof(name), "live-%u", i);
        opened.push_back(OpenOrCreate(tables[i], scope, name));
    }
    u32 lost = 0;
    for (u32 i = 0; i < opened.size(); ++i)
    {
        std::snprintf(name, sizeof(name), "live-%u", i);
        if (opened[i].object != nullptr && Resolve(scope, name) != opened[i].object)
            ++lost;
    }
    EXPECT_EQ(lost, 0u);
    // One name too many is refused, and the refusal costs nobody anything.
    EXPECT_TRUE(opened.back().object == nullptr);
    for (ipc::HandleTable& table : tables)
        ipc::HandleTableDrain(table);
}

void TestGlobalCreateNeverDropsALiveName()
{
    std::vector<ipc::HandleTable> tables(ipc::kNamedKObjectSlots + 1u);
    std::vector<Opened> locals;
    for (u32 d = 0; d < ipc::kNamedKObjectSlots; ++d)
    {
        locals.push_back(OpenOrCreate(tables[d], ipc::MakeDomainNamedScope(100u + d, 1u), "app"));
        if (locals.back().object == nullptr)
            break;
    }
    // Unprivileged names cannot use up the places kept for Global\ ones.
    const Opened global = OpenOrCreate(tables.back(), ipc::MakeGlobalNamedScope(), "service");
    EXPECT_TRUE(global.object != nullptr);
    u32 lost = 0;
    for (u32 d = 0; d < locals.size(); ++d)
    {
        if (locals[d].object != nullptr &&
            Resolve(ipc::MakeDomainNamedScope(100u + d, 1u), "app") != locals[d].object)
            ++lost;
    }
    EXPECT_EQ(lost, 0u);
    for (ipc::HandleTable& table : tables)
        ipc::HandleTableDrain(table);
}

void TestNameEndsWithItsLastHandle()
{
    ipc::HandleTable first{};
    ipc::HandleTable second{};
    const ipc::NamedKObjectScope scope = ipc::MakeDomainNamedScope(2u, 1u);
    const u32 before = g_live_objects.load();

    const Opened a = OpenOrCreate(first, scope, "ready");
    const Opened b = OpenOrCreate(second, scope, "ready");
    EXPECT_TRUE(a.object != nullptr && a.object == b.object);
    auto dup = ipc::HandleTableDuplicate(second, second, b.handle);
    EXPECT_TRUE(dup.has_value());
    if (!dup.has_value())
        return;

    // CloseHandle, then one of two handles, then process exit (drain).
    EXPECT_TRUE(ipc::HandleTableRemove(first, a.handle).has_value());
    EXPECT_TRUE(ipc::HandleTableRemove(second, dup.value()).has_value());
    EXPECT_TRUE(Resolve(scope, "ready") == b.object);
    ipc::HandleTableDrain(second);
    EXPECT_TRUE(Resolve(scope, "ready") == nullptr);
    EXPECT_EQ(g_live_objects.load(), before);

    // HandleTableAdoptReplace closes the handle it replaces.
    const Opened c = OpenOrCreate(first, scope, "swapped");
    ipc::KObject* other = new ipc::KObject{};
    g_live_objects.fetch_add(1);
    ipc::KObjectInit(other, kType, &DestroyTestObject);
    auto swapped = ipc::HandleTableAdoptReplace(first, c.handle, other, kRights, kType);
    EXPECT_TRUE(swapped.has_value());
    if (!swapped.has_value())
        return;
    ipc::KObjectRelease(swapped.value().displaced);
    EXPECT_TRUE(Resolve(scope, "swapped") == nullptr);
    ipc::HandleTableDrain(first);
    EXPECT_EQ(g_live_objects.load(), before);
}

// While a thread has a handle to "x", "x" means that object: another thread
// that opens and closes at the same time must not take the name away.
void TestNameHoldsUnderRaces()
{
    constexpr u32 kThreads = 8;
    constexpr u32 kRounds = 2000;
    const ipc::NamedKObjectScope scope = ipc::MakeDomainNamedScope(3u, 1u);
    std::vector<ipc::HandleTable> tables(kThreads);
    std::atomic<u32> split{0};
    std::atomic<u32> refused{0};
    std::latch start(kThreads);
    std::vector<std::thread> threads;
    for (u32 t = 0; t < kThreads; ++t)
    {
        threads.emplace_back(
            [&, t]
            {
                start.arrive_and_wait();
                for (u32 r = 0; r < kRounds; ++r)
                {
                    Opened mine = OpenOrCreate(tables[t], scope, "x");
                    if (mine.object == nullptr)
                    {
                        refused.fetch_add(1);
                        continue;
                    }
                    if (r % 3u == 0u)
                    {
                        // Swap the handle for a duplicate of itself.
                        auto dup = ipc::HandleTableDuplicate(tables[t], tables[t], mine.handle);
                        (void)ipc::HandleTableRemove(tables[t], mine.handle);
                        if (!dup.has_value())
                            continue;
                        mine.handle = dup.value();
                    }
                    if (Resolve(scope, "x") != mine.object)
                        split.fetch_add(1);
                    (void)ipc::HandleTableRemove(tables[t], mine.handle);
                }
            });
    }
    for (std::thread& th : threads)
        th.join();
    EXPECT_EQ(split.load(), 0u);
    EXPECT_EQ(refused.load(), 0u);
    EXPECT_TRUE(Resolve(scope, "x") == nullptr);
}

} // namespace

int main()
{
    TestNameEndsWithItsLastHandle();
    TestLiveNameIsNeverDropped();
    TestGlobalCreateNeverDropsALiveName();
    TestNameHoldsUnderRaces();
    EXPECT_EQ(g_live_objects.load(), 0u);
    return ::duetos_host_test::finish_main("named_kobj_lifetime");
}
