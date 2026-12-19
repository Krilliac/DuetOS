#pragma once

/*
 * DuetOS - Win32 directory-notify subscription admission policy.
 *
 * The notify pool is small and global (8 slots), and each subscription holds
 * its slot for as long as the NtNotifyChangeDirectoryFile caller stays
 * blocked. Without a quota one process opening directory handles and
 * blocking on each takes every slot and denies directory notification to the
 * rest of the system. The policy:
 *   - an owner (process) holds at most `cap` subscriptions;
 *   - the last `reserve` free slots are only given to an owner that holds
 *     none, so every process can always have at least one subscription
 *     while a slot is free for it, however many another process hoards.
 *
 * Pure policy over (owned, free): the pool, its lock and the owner identity
 * stay in dir_syscall.cpp. Unit-tested on the host.
 */

#include "util/types.h"

namespace duetos::subsystems::win32
{

constexpr u32 kDirNotifyPoolCap = 8;
constexpr u32 kDirNotifyPerOwnerCap = 3;
constexpr u32 kDirNotifyReserveSlots = 2;
static_assert(kDirNotifyPerOwnerCap < kDirNotifyPoolCap, "one owner must not be able to hold the whole pool");
static_assert(kDirNotifyReserveSlots < kDirNotifyPoolCap, "the reserve must leave general-purpose slots");

// True when the pool of `kDirNotifyPoolCap` slots may admit another
// subscription for an owner that already holds `owned` of them while
// `free_slots` slots are unused.
constexpr bool DirNotifyAdmit(u32 owned, u32 free_slots)
{
    if (free_slots == 0)
        return false;
    if (owned == 0)
        return true;
    return owned < kDirNotifyPerOwnerCap && free_slots > kDirNotifyReserveSlots;
}

// Count the in-use rows of `pool` held by `owner` and the rows not in use.
// `Row` needs `bool in_use` and an `owner` pointer comparable to `Owner*`.
template <typename Row, typename Owner>
constexpr void DirNotifyCount(const Row* pool, u32 n, const Owner* owner, u32* owned, u32* free_slots)
{
    u32 o = 0;
    u32 f = 0;
    for (u32 i = 0; i < n; ++i)
    {
        if (!pool[i].in_use)
            ++f;
        else if (pool[i].owner == owner)
            ++o;
    }
    *owned = o;
    *free_slots = f;
}

} // namespace duetos::subsystems::win32
