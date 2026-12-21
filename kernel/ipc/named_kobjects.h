#pragma once

#include "ipc/kobject.h"
#include "ipc/named_kobject_policy.h"
#include "util/types.h"

/*
 * DuetOS — scoped cross-process named-kobject namespace.
 *
 * Win32 contract: CreateMutexW(NULL, FALSE, L"Global\\Foo") in
 * process A and OpenMutexW(0, FALSE, L"Global\\Foo") in process B
 * return handles to the SAME kernel object (when authorised via
 * `kCapDebug`), while unprefixed and `Local\` names resolve strictly
 * inside the caller's `ResourceDomainKey` (or process-identity
 * fallback) with a per-domain slot quota (`kNamedKObjectPerDomainCap`).
 *
 * Storage: a fixed-size table (kNamedKObjectSlots) of
 * (scope, type, name, KObject*) entries guarded by a single
 * spinlock. Lookup is a linear scan — fine at 32 slots; swap
 * for a hash table when the slot count grows.
 *
 * Lifetime: the table holds a refcount on every registered
 * KObject. The entry's refcount is released only when the
 * slot is LRU-evicted by an eligible Register call. Callers of
 * NamedKObjectFind receive a fresh refcount that they're
 * responsible for releasing (typically by handing the
 * kobject off to a HandleTable, which takes its own ref).
 */

namespace duetos::ipc
{

/// Look up an already-registered object by (scope, type, name).
/// On hit, returns a pointer with a freshly-acquired refcount
/// that the caller owns; on miss (or refcount-saturated / dying
/// target), returns nullptr. `name` must be canonical,
/// NUL-terminated, non-empty, and < kNamedKObjectMaxNameLen.
KObject* NamedKObjectFind(const NamedKObjectScope& scope, KObjectType type, const char* name);

/// Register `obj` under (scope, type, name). Idempotent if
/// (scope, type, name) is already present (keeps existing slot's
/// object and refreshes its LRU timestamp without taking an extra
/// ref). On insert, acquires one table ref on `obj` and enforces
/// per-domain quota + cross-domain eviction isolation via
/// `NamedKObjectTable::PickSlotForScope`. When the global table has
/// no empty slots and the caller is below its own per-domain cap (or
/// Global\), orphaned non-global entries whose sole remaining ref is
/// the table itself (`refcount == 1`) are reclaimed LRU-first so
/// exited domains cannot permanently exhaust the table (gm:s25:00).
/// Returns false on invalid args, refcount failure, or table
/// saturation when every non-global slot is still actively referenced.
bool NamedKObjectRegister(const NamedKObjectScope& scope, KObjectType type, const char* name, KObject* obj);

/// Remove `(scope, type, name)` from the registry if present and drop
/// the table's reference outside the table lock. Returns true iff an
/// entry was removed.
bool NamedKObjectUnregister(const NamedKObjectScope& scope, KObjectType type, const char* name);

/// Remove every entry registered under `scope` and drop their table
/// references outside the table lock. Returns the number of entries
/// purged.
u32 NamedKObjectPurgeScope(const NamedKObjectScope& scope);

/// Boot self-test exercising scoped Find/Register/Unregister/refcount/isolation.
void NamedKObjectSelfTest();

} // namespace duetos::ipc
