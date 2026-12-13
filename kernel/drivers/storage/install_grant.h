#pragma once

#include "util/types.h"

/*
 * DuetOS - freestanding install-grant state (block write guard).
 *
 * The block write guard (`BlockWriteGuardAddRule`) denies writes to the
 * protective MBR and GPT primary header of every whole disk once the
 * Production policy is live. The disk installer has to write exactly those
 * sectors on its target. Instead of lowering the policy, the installer holds
 * a kernel-owned install grant (`BlockInstallGrant`, block.h) for the
 * duration of one install; this struct is its state machine.
 *
 * Rules the state enforces:
 *   - At most one grant is active system-wide (single use per install; a
 *     second acquire fails until the first is released).
 *   - A grant is bound to ONE block handle and that slot's generation; a
 *     hot-unplug / slot reuse (generation bump) or `InvalidateHandle` ends
 *     it, so it can never be inherited by a different device.
 *   - `Covers` is true only for that handle + generation. Every other
 *     device keeps its boot-sector protection.
 *   - A write that passed the guard under the grant is remembered per
 *     (handle, LBA 0/1) so the disk-health checker can tell the installer's
 *     own boot-sector / GPT write from a bootkit write (`TakeAuthorized`).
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

struct InstallGrantState
{
    bool active = false;
    u32 handle = kInstallGrantNoHandle;
    u32 generation = 0;
    // Bit n set = a grant-authorized write touched LBA n of that handle and
    // the health checker has not consumed it yet.
    u8 authorized[kInstallGrantMaxDevices] = {};

    constexpr bool Acquire(u32 h, u32 gen)
    {
        if (active || h >= kInstallGrantMaxDevices || gen == 0u)
            return false;
        active = true;
        handle = h;
        generation = gen;
        authorized[h] = 0;
        return true;
    }

    /// Ends the grant. Authorized-write marks stay so a health scan that
    /// runs after the install still recognises the install's own writes.
    constexpr void Release()
    {
        active = false;
        handle = kInstallGrantNoHandle;
        generation = 0;
    }

    [[nodiscard]] constexpr bool Covers(u32 h, u32 gen) const { return active && h == handle && gen == generation; }

    /// Ends the grant if it is bound to `h` (device detached) and drops the
    /// handle's pending marks. Returns true when a grant was ended.
    constexpr bool InvalidateHandle(u32 h)
    {
        if (h < kInstallGrantMaxDevices)
            authorized[h] = 0;
        if (active && handle == h)
        {
            Release();
            return true;
        }
        return false;
    }

    /// Remember that a grant-authorized write covered `[lba, lba + count)`
    /// on `h`; only the guarded LBAs 0 and 1 are tracked.
    constexpr void NoteAuthorizedWrite(u32 h, u64 lba, u64 count)
    {
        if (h >= kInstallGrantMaxDevices || count == 0u)
            return;
        for (u32 g = 0; g < kInstallGrantGuardedLbas; ++g)
        {
            // Overflow-safe: lba <= g <= lba + count - 1.
            if (lba <= g && g - lba < count)
                authorized[h] = static_cast<u8>(authorized[h] | (1u << g));
        }
    }

    /// True (and cleared) when an authorized write changed LBA `lba` of `h`.
    constexpr bool TakeAuthorized(u32 h, u32 lba)
    {
        if (h >= kInstallGrantMaxDevices || lba >= kInstallGrantGuardedLbas)
            return false;
        const u8 bit = static_cast<u8>(1u << lba);
        if ((authorized[h] & bit) == 0)
            return false;
        authorized[h] = static_cast<u8>(authorized[h] & ~bit);
        return true;
    }
};

} // namespace duetos::drivers::storage
