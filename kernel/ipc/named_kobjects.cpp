/*
 * DuetOS — scoped cross-process named-kobject namespace, implementation.
 *
 * See named_kobjects.h and named_kobject_policy.h for the API contract
 * and namespace/quota isolation model.
 */

#include "ipc/named_kobjects.h"

#include "core/panic.h"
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

} // namespace

KObject* NamedKObjectFind(const NamedKObjectScope& scope, KObjectType type, const char* name)
{
    if (!NamedKObjectTable<KObject*>::IsValidName(name))
        return nullptr;

    auto flags = ::duetos::sync::SpinLockAcquire(g_table_lock);
    const u32 slot = g_table.FindSlotIndex(scope, ToTypeTag(type), name);
    KObject* hit = (slot < kNamedKObjectSlots) ? g_table.entries[slot].obj : nullptr;
    if (hit != nullptr)
    {
        // Bump refcount under the table lock so the entry can't be
        // evicted by a concurrent Register before we add our ref.
        if (!KObjectAcquire(hit))
            hit = nullptr;
    }
    ::duetos::sync::SpinLockRelease(g_table_lock, flags);
    return hit;
}

bool NamedKObjectRegister(const NamedKObjectScope& scope, KObjectType type, const char* name, KObject* obj)
{
    if (!NamedKObjectTable<KObject*>::IsValidName(name) || obj == nullptr)
        return false;

    auto flags = ::duetos::sync::SpinLockAcquire(g_table_lock);
    // Check for an existing entry first — Register is idempotent
    // for the "Create returns existing" path.
    if (g_table.FindSlotIndex(scope, ToTypeTag(type), name) < kNamedKObjectSlots)
    {
        ::duetos::sync::SpinLockRelease(g_table_lock, flags);
        return true;
    }

    // No existing entry — pick an eligible victim slot within our
    // scope's quota/isolation rules. Fail closed if no slot is
    // eligible without evicting another domain or Global\ entry.
    const u32 slot = g_table.PickSlotForScope(scope);
    if (slot >= kNamedKObjectSlots)
    {
        ::duetos::sync::SpinLockRelease(g_table_lock, flags);
        return false;
    }
    KASSERT_WITH_VALUE(slot < kNamedKObjectSlots, "ipc/named_kobjects", "victim slot oob", static_cast<u64>(slot));

    KObject* evicted = nullptr;
    const bool victim_is_same_obj = (g_table.entries[slot].valid && g_table.entries[slot].obj == obj);
    if (g_table.entries[slot].valid && !victim_is_same_obj)
        evicted = g_table.entries[slot].obj;
    if (!victim_is_same_obj && !KObjectAcquire(obj))
    {
        ::duetos::sync::SpinLockRelease(g_table_lock, flags);
        return false;
    }

    g_table.CommitSlot(slot, scope, ToTypeTag(type), name, obj);
    ::duetos::sync::SpinLockRelease(g_table_lock, flags);

    if (evicted != nullptr)
        KObjectRelease(evicted);
    return true;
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
    if (!NamedKObjectRegister(kSelfTestScopeA, KObjectType::Event, "selftest-named-kobj", obj))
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

    KObjectRelease(found);
    KObjectRelease(obj);
    KLOG_INFO_AV(::duetos::core::LogArea::Memory, "selftest:named-kobj", "ok; ref drift", ref_after - ref_before);
}
#endif // !DUETOS_HOST_TEST

} // namespace duetos::ipc
