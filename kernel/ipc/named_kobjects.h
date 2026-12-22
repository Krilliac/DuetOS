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
 * fallback) with a per-domain name quota (`kNamedKObjectPerDomainCap`).
 *
 * Storage: a fixed-size table (kNamedKObjectSlots) of
 * (scope, type, name, KObject*) entries guarded by a single
 * spinlock. Lookup is a linear scan.
 *
 * Lifetime: a name lives exactly as long as its object has open handles. The
 * entry holds one reference, and the registry hooks the object's
 * `last_handle_closed`, so the close that takes `handle_count` to 0 also takes
 * the name out. An open that races with that close is settled under the
 * registry lock: Find and Register hand out a handle count together with the
 * reference, and the removal looks at the count again under the same lock.
 * Names in use are never evicted; a full table or quota refuses the new name.
 *
 * GAP: a handle in flight in an object transfer holds a reference but no
 * handle count, so the name goes if the sender closes its last handle before
 * the receiver accepts - revisit when named objects are sent that way.
 */

namespace duetos::ipc
{

/// Look up an already-registered object by (scope, type, name). On a hit the
/// caller owns one reference and one handle count: pass both on with
/// HandleTableInsertHeld, or give them back with KObjectDropHandle and then
/// KObjectRelease. nullptr on a miss or a saturated refcount. `name` must be
/// canonical, NUL-terminated, non-empty, and < kNamedKObjectMaxNameLen.
[[nodiscard]] KObject* NamedKObjectFind(const NamedKObjectScope& scope, KObjectType type, const char* name);

/// Give `obj` the name (scope, type, name). The caller must hold a handle count
/// on `obj` (KObjectAcquireHandle); without one nothing would ever end the
/// name. Returns
///   - `obj`: the name is new and refers to it (the table took a reference);
///     what the caller owns is unchanged;
///   - another object: the name was taken first. The caller now also owns a
///     reference and a handle count on that one, as after NamedKObjectFind;
///   - nullptr: refused (bad arguments, no handle count, quota or table full).
[[nodiscard]] KObject* NamedKObjectRegister(const NamedKObjectScope& scope, KObjectType type, const char* name,
                                            KObject* obj);

/// Boot self-test exercising scoped Find/Register/last-close/refcount/isolation.
void NamedKObjectSelfTest();

} // namespace duetos::ipc
