#pragma once

#include "util/compiler.h"
#include "util/types.h"

/*
 * DuetOS - freestanding install-grant state (block write guard).
 *
 * The block write guard (`BlockWriteGuardAddRule`) denies writes to the
 * protective MBR and GPT primary header of every whole disk once the
 * Production policy is live. The disk installer has to write exactly those
 * sectors on its target. Instead of lowering the policy, the installer holds
 * a kernel-owned install grant (`BlockInstallGrant`, block.h) around its GPT
 * write only; this struct is its state machine.
 *
 * Rules the state enforces:
 *   - At most one grant is active system-wide (single use per install; a
 *     second acquire fails until the first is released).
 *   - A grant is bound to ONE block handle, that slot's generation AND the
 *     task that acquired it. Acquisition names the generation the caller
 *     validated (a slot reused between validation and acquire is refused).
 *     A hot-unplug / slot reuse or `InvalidateHandle` ends it.
 *   - `Covers` is true only for that handle + generation + owner task. A
 *     write to the same disk from any other task (a concurrent `mkfs`, a
 *     RAID member write, another console's shell line) keeps the full
 *     boot-sector protection, and every other device does too.
 *   - A write that passed the guard AND succeeded under the grant records
 *     the FNV-1a hash of the exact sector written, per (handle, LBA 0/1).
 *     The health checker takes that hash (`TakeMark`) inside its locked
 *     install window (diag/runtime_checker.h BootSectorInstallWindow) and
 *     re-baselines only to it; a sector that differs from it on disk (any
 *     write out of band) is reported. All marks are cleared when the grant
 *     is released, so a mark can never outlive the install to launder a
 *     later tamper.
 *
 * Locking: none here. block.cpp serialises every call under g_slots_lock.
 * Host tests: tests/host/test_install_grant_w2u.cpp.
 */

namespace duetos::drivers::storage
{

inline constexpr u32 kInstallGrantNoHandle = 0xFFFFFFFFu;
// sched::CurrentTaskId()'s "no task yet" sentinel; never a grant owner.
inline constexpr u64 kInstallGrantNoTask = ~0ULL;
// The two LBAs the health checker baselines per whole disk (MBR, GPT header).
inline constexpr u32 kInstallGrantGuardedLbas = 2;
// Matches kBlockMaxDevices (block.h); static_assert'd in block.cpp.
inline constexpr u32 kInstallGrantMaxDevices = 64;

/// FNV-1a over `bytes` bytes of a sector buffer: shared by the disk health
/// checker (full native sector size, 512..4096 B) and the 512-byte install
/// grant marks (`InstallGrantHashSector`).
[[nodiscard]] DUETOS_NO_SANITIZE_WRAP constexpr u64 InstallGrantHashBytes(const u8* buf, u32 bytes)
{
    constexpr u64 kFnvOffset = 0xcbf29ce484222325ULL;
    constexpr u64 kFnvPrime = 0x100000001b3ULL;
    u64 h = kFnvOffset;
    for (u32 i = 0; i < bytes; ++i)
    {
        h ^= buf[i];
        h *= kFnvPrime;
    }
    return h;
}

/// FNV-1a over one 512-byte sector: the same function the disk health checker
/// baselines 512-byte boot sectors with (diag/runtime_checker.cpp HashSector).
[[nodiscard]] DUETOS_NO_SANITIZE_WRAP constexpr u64 InstallGrantHashSector(const u8* sector)
{
    return InstallGrantHashBytes(sector, 512u);
}

struct InstallGrantState
{
    bool active = false;
    u32 handle = kInstallGrantNoHandle;
    u32 generation = 0;
    u64 owner_task = kInstallGrantNoTask;
    // Hash and slot generation of the sector a grant-authorized write put at
    // (handle, LBA n), valid only while `have[handle]` bit n is set.
    u64 hash[kInstallGrantMaxDevices][kInstallGrantGuardedLbas] = {};
    u32 mark_gen[kInstallGrantMaxDevices][kInstallGrantGuardedLbas] = {};
    u8 have[kInstallGrantMaxDevices] = {};

    constexpr void ClearMarks()
    {
        for (u32 h = 0; h < kInstallGrantMaxDevices; ++h)
        {
            have[h] = 0;
            for (u32 l = 0; l < kInstallGrantGuardedLbas; ++l)
                mark_gen[h][l] = 0;
        }
    }

    /// `expected_generation` is the slot generation the caller validated the
    /// device at; `gen` is the slot's current one. They must match. `task` is
    /// the acquiring task: only its writes are ever waived or marked.
    constexpr bool Acquire(u32 h, u32 expected_generation, u32 gen, u64 task)
    {
        if (active || h >= kInstallGrantMaxDevices || gen == 0u || expected_generation != gen ||
            task == kInstallGrantNoTask)
            return false;
        active = true;
        handle = h;
        generation = gen;
        owner_task = task;
        ClearMarks();
        return true;
    }

    /// Ends the grant and drops every authorized-write mark.
    constexpr void Release()
    {
        active = false;
        handle = kInstallGrantNoHandle;
        generation = 0;
        owner_task = kInstallGrantNoTask;
        ClearMarks();
    }

    [[nodiscard]] constexpr bool Covers(u32 h, u32 gen, u64 task) const
    {
        return active && h == handle && gen == generation && task == owner_task;
    }

    /// Ends the grant if it is bound to `h` (device detached) and drops the
    /// handle's marks. Returns true when a grant was ended.
    constexpr bool InvalidateHandle(u32 h)
    {
        if (h < kInstallGrantMaxDevices)
        {
            have[h] = 0;
            for (u32 l = 0; l < kInstallGrantGuardedLbas; ++l)
                mark_gen[h][l] = 0;
        }
        if (active && handle == h)
        {
            Release();
            return true;
        }
        return false;
    }

    /// Record that a grant-authorized write SUCCEEDED and left `sector_hash`
    /// at guarded LBA `lba` (0 or 1) of `h`, written by `task`. Ignored without
    /// a grant covering (h, gen, task).
    constexpr void NoteAuthorizedHash(u32 h, u32 gen, u64 task, u32 lba, u64 sector_hash)
    {
        if (!Covers(h, gen, task) || lba >= kInstallGrantGuardedLbas)
            return;
        hash[h][lba] = sector_hash;
        mark_gen[h][lba] = gen;
        have[h] = static_cast<u8>(have[h] | (1u << lba));
    }

    /// Consume the mark for (h, lba): true and `*out_hash` = the hash the
    /// authorized write left there (plus `*out_generation` = the slot
    /// generation bound when the mark was recorded, if requested), or false
    /// when no authorized write landed at that LBA since the grant was taken.
    constexpr bool TakeMark(u32 h, u32 lba, u64* out_hash, u32* out_generation = nullptr)
    {
        if (h >= kInstallGrantMaxDevices || lba >= kInstallGrantGuardedLbas || out_hash == nullptr)
            return false;
        const u8 bit = static_cast<u8>(1u << lba);
        if ((have[h] & bit) == 0)
            return false;
        have[h] = static_cast<u8>(have[h] & ~bit);
        *out_hash = hash[h][lba];
        if (out_generation != nullptr)
            *out_generation = mark_gen[h][lba];
        mark_gen[h][lba] = 0;
        return true;
    }
};

} // namespace duetos::drivers::storage
