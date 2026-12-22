#pragma once

#include "util/result.h"
#include "util/types.h"

#if defined(DUETOS_HOST_TEST)
#include <atomic>
#endif

/*
 * DuetOS — kernel object base type, v0 (plan A3).
 *
 * WHAT
 *   `KObject` is the refcounted, type-tagged base every kernel
 *   object placed in a `HandleTable` derives from. New IPC-style
 *   objects (Mutex / Event / Semaphore / Mailbox / Waitable) embed
 *   `KObject` as their first member so a `KObject*` can be
 *   reinterpret_cast'd back to the concrete type after a
 *   `KObjectType` check.
 *
 * WHY
 *   The kernel originally had ~10 separate per-type fixed-size
 *   handle arrays on `Process` (Win32EventHandle,
 *   Win32SemaphoreHandle, Win32ProcessHandle, …) plus the Linux
 *   `LinuxFd` table. Every new ABI front-end either bolted on its
 *   own table or pretended one of the existing ones fit. The
 *   plan's hard rule — "one TCP stack, one VFS, one registry, one
 *   window manager" — implicitly demands the same shape for IPC
 *   objects. KObject is that shape; SYS_MUTEX_* migrated through
 *   it (see `kmutex.h`), and SYS_EVENT_* / SYS_SEM_* follow the
 *   same pattern in subsequent slices.
 *
 * WHAT THIS COMMIT IS NOT
 *   v0 lands ONLY the base type + the per-process handle table
 *   (`handle_table.h`). The existing per-type handle arrays on
 *   `Process` keep working unchanged. Concrete `KMutex` / `KEvent`
 *   / `KSemaphore` subclasses, and migration of any existing
 *   handle surface, are tracked as follow-ups in the plan's
 *   Status table.
 *
 * REFCOUNT SEMANTICS
 *   `KObjectInit` sets refcount = 1. The first `HandleTableInsert`
 *   takes ownership of that initial reference (no extra acquire).
 *   `HandleTableDuplicate` calls checked `KObjectAcquire` to add a fresh
 *   reference for the destination handle. `HandleTableRemove`
 *   calls `KObjectRelease`; on the last release, the
 *   type-specific `destroy` callback runs and the storage is
 *   freed by whatever code owns it.
 *
 * THREADING
 *   Refcount mutations are atomic via a single global spinlock
 *   (`g_kobject_lock` in kobject.cpp). For v0 contention is
 *   negligible; a per-object atomic counter is the obvious upgrade
 *   when SMP profiling shows the global lock as a hotspot.
 */

namespace duetos::ipc
{

/// Type tag stored in every KObject. The numeric values are stable
/// — used by `inspect` / panic dumps. New types append at the end;
/// never re-use a retired tag.
enum class KObjectType : u16
{
    Invalid = 0,
    Mutex = 1,
    Event = 2,
    Semaphore = 3,
    Mailbox = 4,
    Waitable = 5,
    File = 6,            ///< KFile — open file descriptor (plan A3-followup).
    Iocp = 7,            ///< IocpPort — I/O completion port (Win32 IOCP backing).
    MessagePort = 8,     ///< Waitable validated MessageRing endpoint.
    ServiceEndpoint = 9, ///< Authenticated bidirectional ChannelCore endpoint.

    /// Used by the v0 self-test exclusively. Real kernel code must
    /// never use this — it exists so the infrastructure can be
    /// exercised without tying the test to any concrete IPC type.
    Test = 0xFFFE,
};

struct KObject;

/// Type-specific tear-down. Called when the refcount hits zero.
/// Must NOT call `KObjectRelease` on the same object (would
/// recurse). Should free any backing storage owned by the
/// concrete type. May be nullptr for types whose storage is
/// caller-owned (the test type uses this).
using KObjectDestroyFn = void (*)(KObject* obj);

struct KObject
{
    KObjectType type;
    u32 refcount;
    /// Number of live `HandleTable` slots referencing this object, tracked
    /// separately from `refcount` (which also includes transient lookup pins
    /// such as `HandleTableLookupRef` while a consumer is parked in a wait).
    u32 handle_count = 0;
    KObjectDestroyFn destroy;
    /// Called after the last live handle is closed (handle_count reached 0).
    /// The caller still holds a reference and no lock. nullptr for most
    /// objects; the named-object registry sets it to take the name out.
    void (*last_handle_closed)(KObject* obj) = nullptr;
};

/// Initialise a newly-allocated KObject. Sets `refcount = 1`. The
/// caller still owns the only reference and is expected to hand it
/// off to a `HandleTable` (or release it explicitly via
/// `KObjectRelease`).
void KObjectInit(KObject* obj, KObjectType type, KObjectDestroyFn destroy);

/// Try to add a reference. Used by every path that publishes a new
/// owner (handle duplication, named-object registration, and
/// blocking-operation pins). Returns false for nullptr, a dead
/// object (refcount 0), or a saturated refcount. Callers MUST branch
/// on the result; publishing ownership after a failed retain would
/// create an unbacked reference and eventually a use-after-free.
/// Cheap (one spinlock + checked increment).
[[nodiscard]] bool KObjectAcquire(KObject* obj);

/// Drop a reference. Calls `obj->destroy(obj)` on the last
/// release. Safe to call with `obj == nullptr` (no-op).
void KObjectRelease(KObject* obj);

/// Read the current refcount. Diagnostic use only — racy under
/// SMP. The runtime checker / shell `ipc list` (future) read this
/// for "live handle count" reporting.
u32 KObjectRefcount(const KObject* obj);

/// Increment the live handle-table count for `obj`. Called by `HandleTable`
/// when a live slot adopts `obj`; excludes transient lookup pins.
/// Decrement returns the remaining live handle count after decrementing.
/// Read returns the current live handle-table count (0 for nullptr).
#if defined(DUETOS_HOST_TEST)
inline void KObjectAcquireHandle(KObject* obj)
{
    if (obj == nullptr)
        return;
    auto ref = std::atomic_ref<u32>(obj->handle_count);
    u32 cur = ref.load(std::memory_order_acquire);
    while (cur != static_cast<u32>(-1))
    {
        if (ref.compare_exchange_weak(cur, cur + 1u, std::memory_order_acq_rel, std::memory_order_acquire))
            return;
    }
}

inline u32 KObjectReleaseHandle(KObject* obj)
{
    if (obj == nullptr)
        return 0;
    auto ref = std::atomic_ref<u32>(obj->handle_count);
    u32 cur = ref.load(std::memory_order_acquire);
    while (cur > 0)
    {
        if (ref.compare_exchange_weak(cur, cur - 1u, std::memory_order_acq_rel, std::memory_order_acquire))
            return cur - 1u;
    }
    return 0;
}

inline u32 KObjectHandleCount(const KObject* obj)
{
    if (obj == nullptr)
        return 0;
    return std::atomic_ref<u32>(const_cast<KObject*>(obj)->handle_count).load(std::memory_order_acquire);
}
#else
void KObjectAcquireHandle(KObject* obj);
u32 KObjectReleaseHandle(KObject* obj);
u32 KObjectHandleCount(const KObject* obj);
#endif

/// Set or clear `last_handle_closed`. The setter must own a handle count, so
/// the last close cannot have happened yet.
inline void KObjectSetLastHandleClosed(KObject* obj, void (*hook)(KObject*))
{
#if defined(DUETOS_HOST_TEST)
    std::atomic_ref<void (*)(KObject*)>(obj->last_handle_closed).store(hook, std::memory_order_release);
#else
    __atomic_store_n(&obj->last_handle_closed, hook, __ATOMIC_RELEASE);
#endif
}

/// Give back one handle count and run `last_handle_closed` when it was the
/// last one. Every handle close goes through here. The caller must own a
/// reference to `obj` and hold no handle-table lock.
inline void KObjectDropHandle(KObject* obj)
{
    if (obj == nullptr || KObjectReleaseHandle(obj) != 0)
        return;
#if defined(DUETOS_HOST_TEST)
    auto* hook = std::atomic_ref<void (*)(KObject*)>(obj->last_handle_closed).load(std::memory_order_acquire);
#else
    auto* hook = __atomic_load_n(&obj->last_handle_closed, __ATOMIC_ACQUIRE);
#endif
    if (hook != nullptr)
        hook(obj);
}

/// Stable human-readable type name. Returns "?" for out-of-range.
/// Used by panic dumps + the future `inspect ipc` command.
const char* KObjectTypeName(KObjectType type);

/// Boot-time self-test. Init / Acquire / Release / destroy-on-zero
/// path against a private test type. Panics on counter mismatch;
/// asserts destroy fires exactly once.
void KObjectSelfTest();

} // namespace duetos::ipc
