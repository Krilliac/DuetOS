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
/// `NamedKObjectTable::PickSlotForScope`. Returns false on
/// invalid args, refcount failure, or table saturation when no
/// eligible slot exists without evicting another domain/global.
bool NamedKObjectRegister(const NamedKObjectScope& scope, KObjectType type, const char* name, KObject* obj);

/// Boot self-test exercising scoped Find/Register/refcount/isolation.
void NamedKObjectSelfTest();

} // namespace duetos::ipc
