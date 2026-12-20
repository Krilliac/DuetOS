#pragma once

#include "util/types.h"

/*
 * Kernel binding of the durable update anti-rollback floor (update_floor.h):
 * TPM NV counter nv::kNvIndexUpdateFloorCounter + UPDFLOOR.DAT on the bound
 * system volume + a MAC key derived from the sealed store's K_auth. Registers
 * an fs::updater::EpochFloorStore so `update apply` reads the floor before any
 * ESP access and raises it (verified epoch only) after a successful stage.
 *
 * Always registered once SealBootAttach has run, on every path (no-disk-write,
 * locked or downgraded store, no install record, key derivation failure):
 *   - with a TPM the store is FAIL CLOSED: when the seal store is not unlocked
 *     the MAC key is unavailable, and a defined (or unverifiable) NV counter,
 *     or an unreadable one, reads as an error, so `update apply` is refused
 *     (EpochFloorUnavailable) instead of trusting the ESP record alone;
 *   - without a TPM the floor is UPDFLOOR.DAT MAC'd by the sealed-store
 *     subkey, with no counter. GAP: nothing orders record versions, so an older
 *     authentic UPDFLOOR.DAT put back, or a deleted one, is not detected; and a
 *     locked store (or no passphrase) means no key: Read reports Absent (only the
 *     ESP record guards) and Raise fails, so `update apply` is refused
 *     (EpochFloorRaiseFailed) until the store is unlocked.
 * GAP: the TPM owner auth is empty, so another OS can undefine NV 0x018D0E04
 * (the update floor) or 0x018D0E02 (the baseline epoch) and delete the files;
 * the floor then reads Absent and the ESP record is the only guard.
 * Untested on a physical TPM (host fakes only). Re-provisioning the seal key
 * rotates K_auth, after which the record reads Tampered and applies are refused
 * until the admin runs `update floor-reset confirm` (local console).
 *
 * Context: boot task registers once (SealBootAttach); reads/raises run in the
 * caller's task context. Concurrent applies serialise on a bounded wait
 * (about 2 s); a call that cannot take the guard in that time fails closed.
 */

namespace duetos::security
{

/// Register the floor with the updater. Always registers (see above). Call
/// once, after SealBootAttach's unlock/provision step on every path.
void SealUpdateFloorRegister();

enum class FloorResetResult : u8
{
    Done = 0,
    NotRegistered = 1, // SealUpdateFloorRegister has not run yet
    NotNeeded = 2,     // the record reads Ok or Absent: nothing to repair
    Failed = 3,
};

/// Operator recovery for a Tampered / RolledBack record: re-establish it at
/// least `floor`; the floor actually written (never below an older authentic record's) is stored in
/// `*applied_floor` when non-null. The caller (shell `update floor-reset confirm`) has checked admin
/// authority and local-console presence.
FloorResetResult SealUpdateFloorReset(u64 floor, u64* applied_floor = nullptr);

} // namespace duetos::security
