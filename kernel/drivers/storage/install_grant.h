#pragma once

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
 *   - A grant is bound to ONE block handle and that slot's generation, and
 *     acquisition names the generation the caller validated (a slot reused
 *     between validation and acquire is refused). A hot-unplug / slot reuse
 *     or `InvalidateHandle` ends it.
 *   - `Covers` is true only for that handle + generation. Every other
 *     device keeps its boot-sector protection.
 *   - A write that passed the guard AND succeeded under the grant records
 *     the FNV-1a hash of the exact sector written, per (handle, LBA 0/1).
 *     The health checker re-baselines a changed boot sector only when the
 *     on-disk hash equals that recorded hash (`TakeAuthorized`); a sector
 *     that differs (anything written out of band) is still reported. All
 *     marks are cleared when the grant is released, so a mark can never
 *     outlive the install to launder a later tamper.
 *
 * Locking: none here. block.cpp serialises every call under g_slots_lock.
 * Host tests: tests/host/test_install_grant_w2u.cpp.
 */

namespace duetos::drivers::storage
{

inline constexpr u32 kInstallGrantNoHandle = 0xFFFFFFFFu;
// The two LBAs the health checker baselines per whole disk (MBR, GPT header).
inline constexpr u32 kInstallGrantGuardedLbas = 2;
// Matches kBlockMaxDevices (block.h); static_assert'd in block.cpp.
inline constexpr u32 kInstallGrantMaxDevices = 64;

/// FNV-1a over one 512-byte sector: the same function the disk health checker
/// baselines boot sectors with (diag/runtime_checker.cpp HashSector).
[[nodiscard]] constexpr u64 InstallGrantHashSector(const u8* sector)
{
    constexpr u64 kFnvOffset = 0xcbf29ce484222325ULL;
    constexpr u64 kFnvPrime = 0x100000001b3ULL;
    u64 h = kFnvOffset;
    for (u64 i = 0; i < 512; ++i)
    {
        h ^= sector[i];
        h *= kFnvPrime;
    }
    return h;
}

struct InstallGrantState
{
    bool active = false;
    u32 handle = kInstallGrantNoHandle;
    u32 generation = 0;
    // Hash of the sector a grant-authorized write put at (handle, LBA n),
    // valid only while `have[handle]` bit n is set.
    u64 hash[kInstallGrantMaxDevices][kInstallGrantGuardedLbas] = {};
    u8 have[kInstallGrantMaxDevices] = {};

    constexpr void ClearMarks()
    {
        for (u32 h = 0; h < kInstallGrantMaxDevices; ++h)
            have[h] = 0;
    }

    /// `expected_generation` is the slot generation the caller validated the
    /// device at; `gen` is the slot's current one. They must match.
    constexpr bool Acquire(u32 h, u32 expected_generation, u32 gen)
    {
        if (active || h >= kInstallGrantMaxDevices || gen == 0u || expected_generation != gen)
            return false;
        active = true;
        handle = h;
        generation = gen;
        ClearMarks();
        return true;
    }

    /// Ends the grant and drops every authorized-write mark.
    constexpr void Release()
    {
        active = false;
        handle = kInstallGrantNoHandle;
        generation = 0;
        ClearMarks();
    }

    [[nodiscard]] constexpr bool Covers(u32 h, u32 gen) const { return active && h == handle && gen == generation; }

    /// Ends the grant if it is bound to `h` (device detached) and drops the
    /// handle's marks. Returns true when a grant was ended.
    constexpr bool InvalidateHandle(u32 h)
    {
        if (h < kInstallGrantMaxDevices)
            have[h] = 0;
        if (active && handle == h)
        {
            Release();
            return true;
        }
        return false;
    }

    /// Record that a grant-authorized write SUCCEEDED and left `sector_hash`
    /// at guarded LBA `lba` (0 or 1) of `h`. Ignored without a covering grant.
    constexpr void NoteAuthorizedHash(u32 h, u32 gen, u32 lba, u64 sector_hash)
    {
        if (!Covers(h, gen) || lba >= kInstallGrantGuardedLbas)
            return;
        hash[h][lba] = sector_hash;
        have[h] = static_cast<u8>(have[h] | (1u << lba));
    }

    /// True when a mark exists for (h, lba) AND `now_hash` (what is on disk)
    /// equals it. The mark is consumed either way: a mismatch means the
    /// sector changed again after the authorized write and must be reported.
    constexpr bool TakeAuthorized(u32 h, u32 lba, u64 now_hash)
    {
        if (h >= kInstallGrantMaxDevices || lba >= kInstallGrantGuardedLbas)
            return false;
        const u8 bit = static_cast<u8>(1u << lba);
        if ((have[h] & bit) == 0)
            return false;
        have[h] = static_cast<u8>(have[h] & ~bit);
        return hash[h][lba] == now_hash;
    }
};

} // namespace duetos::drivers::storage
