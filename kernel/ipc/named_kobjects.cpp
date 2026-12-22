/*
 * DuetOS — scoped cross-process named-kobject namespace, implementation.
 *
 * See named_kobjects.h and named_kobject_policy.h for the API contract
 * and namespace/quota isolation model.
 */

#include "ipc/named_kobjects.h"

#include "sync/spinlock.h"

// The concrete kobject / serial / klog headers are only needed by the boot
// self-test below. tests/host/test_named_kobjects_threads.cpp links the
// registry core alone (DUETOS_HOST_TEST), against KObject + SpinLock shims.
#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "ipc/kevent.h"
#include "ipc/kmutex.h"
#include "ipc/ksemaphore.h"
#include "log/klog.h"
#include "sync/lockdep.h"
#endif

namespace duetos::ipc
{

namespace
{

constinit NamedKObjectTable<KObject*> g_table = {};
#if defined(DUETOS_HOST_TEST)
constinit ::duetos::sync::SpinLock g_table_lock = {};
#else
constinit ::duetos::sync::SpinLock g_table_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = ::duetos::sync::kLockClassNamedKObjects};
#endif

u8 ToTypeTag(KObjectType type)
{
    return static_cast<u8>(type);
}

// Caller holds g_table_lock (which nests above kLockClassKObject). A reference
// and a handle count for a caller that opens `obj` by name, or nullptr.
KObject* HoldLocked(KObject* obj)
{
    if (!KObjectAcquire(obj))
        return nullptr;
    KObjectAcquireHandle(obj);
    return obj;
}

// KObject::last_handle_closed of every named object. Runs without locks, with
// the closing caller's reference on `obj`. An open may have come in between
// the last close and this lock; then the name stays and the close of that
// handle ends up here again.
void RemoveNameAfterLastClose(KObject* obj)
{
    u32 removed = 0;
    auto flags = ::duetos::sync::SpinLockAcquire(g_table_lock);
    if (KObjectHandleCount(obj) == 0)
    {
        for (auto& entry : g_table.entries)
        {
            if (!entry.valid || entry.obj != obj)
                continue;
            entry = NamedKObjectTable<KObject*>::Entry{};
            ++removed;
        }
    }
    ::duetos::sync::SpinLockRelease(g_table_lock, flags);
    for (; removed != 0; --removed)
        KObjectRelease(obj);
}

} // namespace

KObject* NamedKObjectFind(const NamedKObjectScope& scope, KObjectType type, const char* name)
{
    if (!NamedKObjectTable<KObject*>::IsValidName(name))
        return nullptr;

    auto flags = ::duetos::sync::SpinLockAcquire(g_table_lock);
    const u32 slot = g_table.FindSlotIndex(scope, ToTypeTag(type), name);
    KObject* hit = (slot < kNamedKObjectSlots) ? HoldLocked(g_table.entries[slot].obj) : nullptr;
    ::duetos::sync::SpinLockRelease(g_table_lock, flags);
    return hit;
}

KObject* NamedKObjectRegister(const NamedKObjectScope& scope, KObjectType type, const char* name, KObject* obj)
{
    if (!NamedKObjectTable<KObject*>::IsValidName(name) || obj == nullptr)
        return nullptr;

    auto flags = ::duetos::sync::SpinLockAcquire(g_table_lock);
    KObject* named = nullptr;
    const u32 taken = g_table.FindSlotIndex(scope, ToTypeTag(type), name);
    if (taken < kNamedKObjectSlots)
    {
        named = g_table.entries[taken].obj;
        if (named != obj)
            named = HoldLocked(named);
    }
    else
    {
        const u32 slot = g_table.PickSlotForScope(scope);
        if (slot < kNamedKObjectSlots && KObjectHandleCount(obj) != 0 && KObjectAcquire(obj))
        {
            g_table.CommitSlot(slot, scope, ToTypeTag(type), name, obj);
            KObjectSetLastHandleClosed(obj, &RemoveNameAfterLastClose);
            named = obj;
        }
    }
    ::duetos::sync::SpinLockRelease(g_table_lock, flags);
    return named;
}

#if !defined(DUETOS_HOST_TEST)
void NamedKObjectSelfTest()
{
    // Dedicated selftest scopes using reserved non-domain slots (>= 64)
    // so the selftest never collides with real ResourceDomainKey values
    // or user process fallback identities.
    constexpr NamedKObjectScope kSelfTestScopeA = MakeDomainNamedScope(0xFFFFFFFEu, 1ULL);
    constexpr NamedKObjectScope kSelfTestScopeB = MakeDomainNamedScope(0xFFFFFFFEu, 2ULL);

    auto create_r = KEventCreate(/*manual_reset=*/false, /*initial=*/false);
    if (!create_r.has_value())
    {
        ::duetos::arch::SerialWrite("[selftest:named-kobj] FAIL KEventCreate\n");
        return;
    }
    KEvent* ev = create_r.value();
    KObject* obj = &ev->base;
    KObjectAcquireHandle(obj); // the creator's handle
    const u32 ref_before = KObjectRefcount(obj);

    // 1. Empty-table Find returns nullptr.
    if (NamedKObjectFind(kSelfTestScopeA, KObjectType::Event, "selftest-named-kobj") != nullptr)
    {
        ::duetos::arch::SerialWrite("[selftest:named-kobj] FAIL pre-register Find\n");
        KObjectRelease(obj);
        return;
    }

    // 2. Register + Find in same scope returns the same object with
    //    refcount incremented by 2 (table + Find).
    if (NamedKObjectRegister(kSelfTestScopeA, KObjectType::Event, "selftest-named-kobj", obj) != obj)
    {
        ::duetos::arch::SerialWrite("[selftest:named-kobj] FAIL Register\n");
        KObjectRelease(obj);
        return;
    }
    KObject* found = NamedKObjectFind(kSelfTestScopeA, KObjectType::Event, "selftest-named-kobj");
    if (found != obj)
    {
        ::duetos::arch::SerialWrite("[selftest:named-kobj] FAIL Find returned wrong obj\n");
        if (found != nullptr)
            KObjectRelease(found);
        KObjectRelease(obj);
        return;
    }
    const u32 ref_after = KObjectRefcount(obj);
    if (ref_after != ref_before + 2)
    {
        ::duetos::arch::SerialWrite("[selftest:named-kobj] FAIL refcount drift\n");
        KObjectRelease(found);
        KObjectRelease(obj);
        return;
    }

#if defined(DUETOS_LOCK_ORDER_AUDIT)
    // Register/Find retain the object while g_table_lock is held, so the
    // named-kobjects -> kobject edge MUST be in the lockdep graph. If it is
    // missing, the namespace lock has fallen out of lockdep coverage again.
    if (!::duetos::sync::LockdepHasEdge(::duetos::sync::kLockClassNamedKObjects, ::duetos::sync::kLockClassKObject))
    {
        ::duetos::arch::SerialWrite("[selftest:named-kobj] FAIL lockdep edge named-kobjects->kobject not recorded\n");
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x4E4B4C44ULL);
        KObjectRelease(found);
        KObjectRelease(obj);
        return;
    }
#endif

    // 3. Cross-domain and global isolation: sibling scope and the Global\ namespace
    //    must not observe scope A's local registration.
    if (NamedKObjectFind(kSelfTestScopeB, KObjectType::Event, "selftest-named-kobj") != nullptr ||
        NamedKObjectFind(MakeGlobalNamedScope(), KObjectType::Event, "selftest-named-kobj") != nullptr)
    {
        ::duetos::arch::SerialWrite("[selftest:named-kobj] FAIL scope isolation\n");
        KObjectRelease(found);
        KObjectRelease(obj);
        return;
    }

    // 4. Type mismatch returns null.
    if (NamedKObjectFind(kSelfTestScopeA, KObjectType::Mutex, "selftest-named-kobj") != nullptr)
    {
        ::duetos::arch::SerialWrite("[selftest:named-kobj] FAIL type-mismatch Find\n");
        KObjectRelease(found);
        KObjectRelease(obj);
        return;
    }

    // 5. The name stays while one of the two handles is open, and goes with the
    //    last one; nothing is left in the table after boot.
    KObjectDropHandle(obj);
    KObject* still = NamedKObjectFind(kSelfTestScopeA, KObjectType::Event, "selftest-named-kobj");
    KObjectDropHandle(still);
    KObjectRelease(still);
    KObjectDropHandle(found);
    if (still != obj || NamedKObjectFind(kSelfTestScopeA, KObjectType::Event, "selftest-named-kobj") != nullptr ||
        KObjectRefcount(obj) != ref_before + 1)
    {
        ::duetos::arch::SerialWrite("[selftest:named-kobj] FAIL name lifetime\n");
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x4E4B4C43ULL);
        KObjectRelease(found);
        KObjectRelease(obj);
        return;
    }

    KObjectRelease(found);
    KObjectRelease(obj);
    KLOG_INFO_AV(::duetos::core::LogArea::Memory, "selftest:named-kobj", "ok; ref drift", ref_after - ref_before);
}
#endif // !DUETOS_HOST_TEST

} // namespace duetos::ipc
