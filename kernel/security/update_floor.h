#pragma once

#include "util/types.h"

/*
 * DuetOS - durable anti-rollback floor record for signed system updates.
 *
 * The ESP boot-slot record (/boot/duetos-slot.cfg) holds installed_epoch as
 * plain text; anyone who can write the ESP resets it, and the next apply then
 * accepts an older, still validly signed bundle. This record keeps the highest
 * epoch ever applied where an ESP writer cannot forge it:
 *
 *   UPDFLOOR.DAT (system-reserved root file), 56 bytes, little-endian:
 *     [ 0.. 3] magic "UFLR"   [ 4.. 7] version = 1
 *     [ 8..15] floor          [16..23] nv = counter value this record was written for
 *     [24..55] HMAC-SHA256(mac_key, bytes[0..24))
 *
 * mac_key is a subkey of the sealed store's K_auth (security/seal_update_floor.cpp);
 * freshness comes from a dedicated TPM NV monotonic counter (nv::kNvIndexUpdateFloorCounter).
 * The counter cannot hold the epoch itself (a TPM initialises a counter to the highest
 * value any counter reached), so it only orders record versions.
 *
 * Counterless (Ops::counterless, no TPM): the same file with nv = 0 and no counter checks.
 *
 * Read: counter undefined + no record = Absent (first use); a record while the counter
 * is undefined, or no record while it is defined, is Tampered; rec.nv < counter is
 * RolledBack (an older record put back); rec.nv == counter, or counter + 1 (a crash
 * between "write record" and "advance counter"), is Ok. Raise writes nv = counter + 1
 * FIRST and advances the counter second, so a crash leaves a record one ahead, which
 * Read accepts and the next Raise repairs.
 *
 * Pure logic over injected operations: host-testable, no kernel dependencies.
 * Context: callers serialise (the updater apply path is single-threaded by contract).
 */

namespace duetos::security::update_floor
{

inline constexpr u32 kRecordBytes = 56;
inline constexpr char kRecordFile[] = "UPDFLOOR.DAT";

enum class ReadResult : u8
{
    Ok = 0,         // `*floor` valid
    Absent = 1,     // never written (counter undefined, no record)
    Tampered = 2,   // record forged / deleted / bad MAC / counter contradicts it
    RolledBack = 3, // an older record put back
    Error = 4,      // counter or file I/O failed
};

struct Ops
{
    void* ctx;
    /// No-TPM variant: there is no counter (`read_counter` / `advance_counter` are unused and may be
    /// null). The record is the MAC'd file alone: Absent when the file is missing, Tampered when it does
    /// not authenticate, Error when it exists but the MAC key is unavailable. GAP: nothing orders record
    /// versions, so putting an older (still authentic) UPDFLOOR.DAT back, or deleting it, is undetected.
    bool counterless;
    /// 0 = read (`*out` set), 1 = counter not defined, -1 = failed.
    i32 (*read_counter)(void* ctx, u64* out);
    /// Define (if needed) and increment; `*out_new` is the new value.
    bool (*advance_counter)(void* ctx, u64* out_new);
    /// 0 = read (`*len` set), 1 = file absent, -1 = failed.
    i32 (*read_file)(void* ctx, u8* buf, u32 cap, u32* len);
    /// Replace the file with `buf[0..len)` and make it durable.
    bool (*write_file)(void* ctx, const u8* buf, u32 len);
    /// The 32-byte record MAC key; false when the seal store is not unlocked.
    bool (*mac_key)(void* ctx, u8 out[32]);
};

/// Read the durable floor.
ReadResult Read(const Ops& ops, u64* floor);

/// Raise the floor to `epoch` when it is above the current one (no-op true when not).
/// Only valid after Read is Ok or Absent; Tampered / RolledBack / Error return false.
bool Raise(const Ops& ops, u64 epoch);

/// Operator recovery (`update floor-reset confirm`): re-establish the record at `floor`
/// after Read reported Tampered or RolledBack (e.g. the seal key was re-provisioned).
/// Refuses (false) when Read is Ok / Absent: a healthy record is never overwritten.
/// The floor never goes below that of an older MAC-valid record that was put back (RolledBack):
/// the value written is max(`floor`, that record's floor), stored in `*applied_floor` when non-null.
bool Reset(const Ops& ops, u64 floor, u64* applied_floor = nullptr);

/// Seed for `update floor-reset`: max(running image's compiled-in epoch, the ESP record's epoch,
/// the operator's value). The ESP record is attacker-editable, so it can only raise the seed.
constexpr u64 ResetFloorSeed(u64 image_epoch, u64 esp_epoch, u64 operator_value)
{
    u64 v = image_epoch;
    if (esp_epoch > v)
        v = esp_epoch;
    if (operator_value > v)
        v = operator_value;
    return v;
}

} // namespace duetos::security::update_floor
