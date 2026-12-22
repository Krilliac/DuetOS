#include "fs/quota.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "sync/spinlock.h"
#endif

namespace duetos::fs::quota
{

namespace
{

constexpr u64 kU64Max = ~static_cast<u64>(0ull);
constexpr u32 kSelfTestVolumeId = 0x20020001u;
constexpr u64 kSelfTestProbeCode = 0x2002ull;

constinit QuotaVolume g_volumes[kQuotaMaxVolumes] = {};
constinit QuotaEntry g_entries[kQuotaMaxEntries] = {};

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
struct QuotaTableLock
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

constinit QuotaTableLock g_quota_lock = {};

class QuotaLockGuard
{
  public:
    explicit QuotaLockGuard(QuotaTableLock& lock) : m_lock(lock)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        while (_InterlockedExchange(&m_lock.state, 1) != 0)
        {
            _mm_pause();
        }
#else
        while (__atomic_exchange_n(&m_lock.state, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
#endif
    }

    ~QuotaLockGuard()
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_lock.state, 0);
#else
        __atomic_store_n(&m_lock.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    QuotaLockGuard(const QuotaLockGuard&) = delete;
    QuotaLockGuard& operator=(const QuotaLockGuard&) = delete;
    QuotaLockGuard(QuotaLockGuard&&) = delete;
    QuotaLockGuard& operator=(QuotaLockGuard&&) = delete;

  private:
    QuotaTableLock& m_lock;
};
#else
constinit sync::SpinLock g_quota_lock = {};
using QuotaLockGuard = sync::SpinLockGuard;
#endif

constexpr bool CheckedAddU64(u64 lhs, u64 rhs, u64* out)
{
    if (rhs > kU64Max - lhs)
    {
        return false;
    }
    *out = lhs + rhs;
    return true;
}

constexpr u64 SaturatingAddU64(u64 lhs, u64 rhs)
{
    if (rhs > kU64Max - lhs)
    {
        return kU64Max;
    }
    return lhs + rhs;
}

constexpr bool ExceedsAfterAdd(u64 current, u64 add, u64 limit)
{
    u64 sum = 0ull;
    if (!CheckedAddU64(current, add, &sum))
    {
        return true;
    }
    return sum > limit;
}

void ClearVolumeLocked(QuotaVolume& vol)
{
    vol.volume_id = 0u;
    vol.total_blocks = 0ull;
    vol.total_inodes = 0ull;
    vol.used_blocks = 0ull;
    vol.used_inodes = 0ull;
    vol.block_grace_ticks = 0ull;
    vol.inode_grace_ticks = 0ull;
    vol.active = false;
}

void ClearEntryLocked(QuotaEntry& entry)
{
    entry.volume_id = 0u;
    entry.uid = 0u;
    entry.block_soft = 0ull;
    entry.block_hard = 0ull;
    entry.blocks_used = 0ull;
    entry.inode_soft = 0ull;
    entry.inode_hard = 0ull;
    entry.inodes_used = 0ull;
    entry.block_grace_deadline = 0ull;
    entry.inode_grace_deadline = 0ull;
    entry.block_grace_active = false;
    entry.inode_grace_active = false;
    entry.in_use = false;
}

QuotaVolume* FindVolumeLocked(u32 volume_id)
{
    for (u32 i = 0u; i < kQuotaMaxVolumes; ++i)
    {
        if (g_volumes[i].active && g_volumes[i].volume_id == volume_id)
        {
            return &g_volumes[i];
        }
    }
    return nullptr;
}

QuotaVolume* AllocVolumeSlotLocked()
{
    for (u32 i = 0u; i < kQuotaMaxVolumes; ++i)
    {
        if (!g_volumes[i].active)
        {
            return &g_volumes[i];
        }
    }
    return nullptr;
}

QuotaEntry* FindEntryLocked(u32 volume_id, u32 uid)
{
    for (u32 i = 0u; i < kQuotaMaxEntries; ++i)
    {
        if (g_entries[i].in_use && g_entries[i].volume_id == volume_id && g_entries[i].uid == uid)
        {
            return &g_entries[i];
        }
    }
    return nullptr;
}

QuotaEntry* AllocEntrySlotLocked()
{
    for (u32 i = 0u; i < kQuotaMaxEntries; ++i)
    {
        if (!g_entries[i].in_use)
        {
            return &g_entries[i];
        }
    }
    return nullptr;
}

bool HasFreeEntrySlotLocked()
{
    return AllocEntrySlotLocked() != nullptr;
}

void RefreshGraceAfterDropLocked(QuotaEntry& entry)
{
    if (entry.block_soft == 0ull || entry.blocks_used <= entry.block_soft)
    {
        entry.block_grace_active = false;
        entry.block_grace_deadline = 0ull;
    }
    if (entry.inode_soft == 0ull || entry.inodes_used <= entry.inode_soft)
    {
        entry.inode_grace_active = false;
        entry.inode_grace_deadline = 0ull;
    }
}

QuotaStatus CheckEntryLimitsLocked(const QuotaVolume& vol, const QuotaEntry* entry, u64 add_blocks, u64 add_inodes,
                                   u64 now_tick)
{
    if (entry == nullptr)
    {
        if ((add_blocks > 0ull || add_inodes > 0ull) && !HasFreeEntrySlotLocked())
        {
            return QuotaStatus::TableFull;
        }
        return QuotaStatus::Ok;
    }

    u64 new_blocks = entry->blocks_used;
    if (add_blocks > 0ull)
    {
        if (!CheckedAddU64(entry->blocks_used, add_blocks, &new_blocks))
        {
            return (entry->block_hard > 0ull) ? QuotaStatus::EdquotHard : QuotaStatus::Enospc;
        }
        if (entry->block_hard > 0ull && new_blocks > entry->block_hard)
        {
            return QuotaStatus::EdquotHard;
        }
    }

    u64 new_inodes = entry->inodes_used;
    if (add_inodes > 0ull)
    {
        if (!CheckedAddU64(entry->inodes_used, add_inodes, &new_inodes))
        {
            return (entry->inode_hard > 0ull) ? QuotaStatus::EdquotHard : QuotaStatus::Enospc;
        }
        if (entry->inode_hard > 0ull && new_inodes > entry->inode_hard)
        {
            return QuotaStatus::EdquotHard;
        }
    }

    if (add_blocks > 0ull && entry->block_soft > 0ull && new_blocks > entry->block_soft)
    {
        if (entry->block_grace_active)
        {
            if (now_tick >= entry->block_grace_deadline)
            {
                return QuotaStatus::EdquotGraceExpired;
            }
        }
        else if (vol.block_grace_ticks == 0ull)
        {
            return QuotaStatus::EdquotGraceExpired;
        }
    }

    if (add_inodes > 0ull && entry->inode_soft > 0ull && new_inodes > entry->inode_soft)
    {
        if (entry->inode_grace_active)
        {
            if (now_tick >= entry->inode_grace_deadline)
            {
                return QuotaStatus::EdquotGraceExpired;
            }
        }
        else if (vol.inode_grace_ticks == 0ull)
        {
            return QuotaStatus::EdquotGraceExpired;
        }
    }

    return QuotaStatus::Ok;
}

QuotaStatus PreflightAllocLocked(const QuotaVolume& vol, const QuotaEntry* entry, u64 add_blocks, u64 add_inodes,
                                 u64 now_tick)
{
    if (add_blocks == 0ull && add_inodes == 0ull)
    {
        return QuotaStatus::Ok;
    }

    if (add_blocks > 0ull && ExceedsAfterAdd(vol.used_blocks, add_blocks, vol.total_blocks))
    {
        return QuotaStatus::Enospc;
    }
    if (add_inodes > 0ull && ExceedsAfterAdd(vol.used_inodes, add_inodes, vol.total_inodes))
    {
        return QuotaStatus::Enospc;
    }

    return CheckEntryLimitsLocked(vol, entry, add_blocks, add_inodes, now_tick);
}

void ApplyEntryCreditLocked(const QuotaVolume& vol, QuotaEntry& entry, u64 add_blocks, u64 add_inodes, u64 now_tick)
{
    entry.blocks_used += add_blocks;
    entry.inodes_used += add_inodes;

    if (entry.block_soft == 0ull || entry.blocks_used <= entry.block_soft)
    {
        entry.block_grace_active = false;
        entry.block_grace_deadline = 0ull;
    }
    else if (add_blocks > 0ull && !entry.block_grace_active)
    {
        entry.block_grace_active = true;
        entry.block_grace_deadline = SaturatingAddU64(now_tick, vol.block_grace_ticks);
    }

    if (entry.inode_soft == 0ull || entry.inodes_used <= entry.inode_soft)
    {
        entry.inode_grace_active = false;
        entry.inode_grace_deadline = 0ull;
    }
    else if (add_inodes > 0ull && !entry.inode_grace_active)
    {
        entry.inode_grace_active = true;
        entry.inode_grace_deadline = SaturatingAddU64(now_tick, vol.inode_grace_ticks);
    }
}

} // namespace

const char* QuotaStatusName(QuotaStatus status)
{
    switch (status)
    {
    case QuotaStatus::Ok:
        return "Ok";
    case QuotaStatus::NotTracked:
        return "NotTracked";
    case QuotaStatus::EdquotHard:
        return "EdquotHard";
    case QuotaStatus::EdquotGraceExpired:
        return "EdquotGraceExpired";
    case QuotaStatus::Enospc:
        return "Enospc";
    case QuotaStatus::InvalidArg:
        return "InvalidArg";
    case QuotaStatus::TableFull:
        return "TableFull";
    case QuotaStatus::UnderflowBlocked:
        return "UnderflowBlocked";
    }
    return "Unknown";
}

core::ErrorCode QuotaStatusToErrorCode(QuotaStatus status)
{
    switch (status)
    {
    case QuotaStatus::Ok:
        return core::ErrorCode::Ok;
    case QuotaStatus::NotTracked:
        return core::ErrorCode::NotFound;
    case QuotaStatus::EdquotHard:
        return core::ErrorCode::OutOfMemory;
    case QuotaStatus::EdquotGraceExpired:
        return core::ErrorCode::Timeout;
    case QuotaStatus::Enospc:
        return core::ErrorCode::OutOfMemory;
    case QuotaStatus::InvalidArg:
        return core::ErrorCode::InvalidArgument;
    case QuotaStatus::TableFull:
        return core::ErrorCode::OutOfMemory;
    case QuotaStatus::UnderflowBlocked:
        return core::ErrorCode::BadState;
    }
    return core::ErrorCode::Unknown;
}

QuotaStatus QuotaInitVolume(u32 volume_id, u64 total_blocks, u64 total_inodes, u64 block_grace_ticks,
                            u64 inode_grace_ticks)
{
    if (volume_id == kQuotaInvalidVolumeId || total_blocks == 0ull || total_inodes == 0ull)
    {
        return QuotaStatus::InvalidArg;
    }

    QuotaLockGuard guard(g_quota_lock);

    if (FindVolumeLocked(volume_id) != nullptr)
    {
        return QuotaStatus::InvalidArg;
    }

    QuotaVolume* slot = AllocVolumeSlotLocked();
    if (slot == nullptr)
    {
        return QuotaStatus::TableFull;
    }

    ClearVolumeLocked(*slot);
    slot->volume_id = volume_id;
    slot->total_blocks = total_blocks;
    slot->total_inodes = total_inodes;
    slot->block_grace_ticks = block_grace_ticks;
    slot->inode_grace_ticks = inode_grace_ticks;
    slot->active = true;
    return QuotaStatus::Ok;
}

QuotaStatus QuotaRemoveVolume(u32 volume_id)
{
    QuotaLockGuard guard(g_quota_lock);

    QuotaVolume* vol = FindVolumeLocked(volume_id);
    if (vol == nullptr)
    {
        return QuotaStatus::NotTracked;
    }

    ClearVolumeLocked(*vol);
    for (u32 i = 0u; i < kQuotaMaxEntries; ++i)
    {
        if (g_entries[i].in_use && g_entries[i].volume_id == volume_id)
        {
            ClearEntryLocked(g_entries[i]);
        }
    }
    return QuotaStatus::Ok;
}

QuotaStatus QuotaSetLimit(u32 volume_id, u32 uid, u64 block_soft, u64 block_hard, u64 inode_soft, u64 inode_hard)
{
    if ((block_soft > 0ull && block_hard > 0ull && block_soft > block_hard) ||
        (inode_soft > 0ull && inode_hard > 0ull && inode_soft > inode_hard))
    {
        return QuotaStatus::InvalidArg;
    }

    QuotaLockGuard guard(g_quota_lock);

    if (FindVolumeLocked(volume_id) == nullptr)
    {
        return QuotaStatus::NotTracked;
    }

    QuotaEntry* entry = FindEntryLocked(volume_id, uid);
    if (entry == nullptr)
    {
        entry = AllocEntrySlotLocked();
        if (entry == nullptr)
        {
            return QuotaStatus::TableFull;
        }
        ClearEntryLocked(*entry);
        entry->volume_id = volume_id;
        entry->uid = uid;
        entry->in_use = true;
    }

    entry->block_soft = block_soft;
    entry->block_hard = block_hard;
    entry->inode_soft = inode_soft;
    entry->inode_hard = inode_hard;
    RefreshGraceAfterDropLocked(*entry);
    return QuotaStatus::Ok;
}

QuotaStatus QuotaRestoreGrace(u32 volume_id, u32 uid, u64 block_deadline, u64 inode_deadline)
{
    QuotaLockGuard guard(g_quota_lock);

    QuotaEntry* entry = (FindVolumeLocked(volume_id) != nullptr) ? FindEntryLocked(volume_id, uid) : nullptr;
    if (entry == nullptr)
    {
        return QuotaStatus::NotTracked;
    }
    if (block_deadline != 0ull && QuotaIsOverBlockSoft(*entry))
    {
        entry->block_grace_active = true;
        entry->block_grace_deadline = block_deadline;
    }
    if (inode_deadline != 0ull && QuotaIsOverInodeSoft(*entry))
    {
        entry->inode_grace_active = true;
        entry->inode_grace_deadline = inode_deadline;
    }
    return QuotaStatus::Ok;
}

QuotaStatus QuotaQuery(u32 volume_id, u32 uid, QuotaEntry* out)
{
    if (out == nullptr)
    {
        return QuotaStatus::InvalidArg;
    }

    QuotaLockGuard guard(g_quota_lock);

    if (FindVolumeLocked(volume_id) == nullptr)
    {
        ClearEntryLocked(*out);
        return QuotaStatus::NotTracked;
    }

    const QuotaEntry* entry = FindEntryLocked(volume_id, uid);
    if (entry == nullptr)
    {
        ClearEntryLocked(*out);
        return QuotaStatus::NotTracked;
    }

    *out = *entry;
    return QuotaStatus::Ok;
}

QuotaStatus QuotaQueryVolume(u32 volume_id, QuotaVolume* out)
{
    if (out == nullptr)
    {
        return QuotaStatus::InvalidArg;
    }

    QuotaLockGuard guard(g_quota_lock);

    const QuotaVolume* vol = FindVolumeLocked(volume_id);
    if (vol == nullptr)
    {
        ClearVolumeLocked(*out);
        return QuotaStatus::NotTracked;
    }

    *out = *vol;
    return QuotaStatus::Ok;
}

u32 QuotaVolumeCount()
{
    QuotaLockGuard guard(g_quota_lock);

    u32 count = 0u;
    for (u32 i = 0u; i < kQuotaMaxVolumes; ++i)
    {
        if (g_volumes[i].active)
        {
            ++count;
        }
    }
    return count;
}

u32 QuotaEntryCount()
{
    QuotaLockGuard guard(g_quota_lock);

    u32 count = 0u;
    for (u32 i = 0u; i < kQuotaMaxEntries; ++i)
    {
        if (g_entries[i].in_use)
        {
            ++count;
        }
    }
    return count;
}

QuotaStatus QuotaCheckAlloc(u32 volume_id, u32 uid, u64 add_blocks, u64 add_inodes, u64 now_tick)
{
    QuotaLockGuard guard(g_quota_lock);

    const QuotaVolume* vol = FindVolumeLocked(volume_id);
    if (vol == nullptr)
    {
        return QuotaStatus::NotTracked;
    }

    const QuotaEntry* entry = FindEntryLocked(volume_id, uid);
    return PreflightAllocLocked(*vol, entry, add_blocks, add_inodes, now_tick);
}

QuotaStatus QuotaCharge(u32 volume_id, u32 uid, u64 add_blocks, u64 add_inodes, u64 now_tick)
{
    QuotaLockGuard guard(g_quota_lock);

    QuotaVolume* vol = FindVolumeLocked(volume_id);
    if (vol == nullptr)
    {
        return QuotaStatus::NotTracked;
    }

    if (add_blocks == 0ull && add_inodes == 0ull)
    {
        QuotaEntry* existing = FindEntryLocked(volume_id, uid);
        if (existing != nullptr)
        {
            RefreshGraceAfterDropLocked(*existing);
        }
        return QuotaStatus::Ok;
    }

    QuotaEntry* entry = FindEntryLocked(volume_id, uid);
    const QuotaStatus st = PreflightAllocLocked(*vol, entry, add_blocks, add_inodes, now_tick);
    if (st != QuotaStatus::Ok)
    {
        return st;
    }

    if (entry == nullptr)
    {
        entry = AllocEntrySlotLocked();
        if (entry == nullptr)
        {
            return QuotaStatus::TableFull;
        }
        ClearEntryLocked(*entry);
        entry->volume_id = volume_id;
        entry->uid = uid;
        entry->in_use = true;
    }

    vol->used_blocks += add_blocks;
    vol->used_inodes += add_inodes;
    ApplyEntryCreditLocked(*vol, *entry, add_blocks, add_inodes, now_tick);
    return QuotaStatus::Ok;
}

QuotaStatus QuotaRelease(u32 volume_id, u32 uid, u64 sub_blocks, u64 sub_inodes)
{
    QuotaLockGuard guard(g_quota_lock);

    QuotaVolume* vol = FindVolumeLocked(volume_id);
    if (vol == nullptr)
    {
        return QuotaStatus::NotTracked;
    }

    QuotaEntry* entry = FindEntryLocked(volume_id, uid);
    if (sub_blocks == 0ull && sub_inodes == 0ull)
    {
        if (entry != nullptr)
        {
            RefreshGraceAfterDropLocked(*entry);
        }
        return QuotaStatus::Ok;
    }

    if (entry == nullptr || sub_blocks > vol->used_blocks || sub_inodes > vol->used_inodes ||
        sub_blocks > entry->blocks_used || sub_inodes > entry->inodes_used)
    {
        return QuotaStatus::UnderflowBlocked;
    }

    vol->used_blocks -= sub_blocks;
    vol->used_inodes -= sub_inodes;
    entry->blocks_used -= sub_blocks;
    entry->inodes_used -= sub_inodes;
    RefreshGraceAfterDropLocked(*entry);
    return QuotaStatus::Ok;
}

QuotaStatus QuotaReleaseCapped(u32 volume_id, u32 uid, u64 exact_blocks, u64 capped_blocks, u64 capped_inodes)
{
    QuotaLockGuard guard(g_quota_lock);

    QuotaVolume* vol = FindVolumeLocked(volume_id);
    if (vol == nullptr)
    {
        return QuotaStatus::NotTracked;
    }

    QuotaEntry* entry = FindEntryLocked(volume_id, uid);
    if (entry == nullptr)
    {
        return (exact_blocks == 0ull) ? QuotaStatus::Ok : QuotaStatus::UnderflowBlocked;
    }
    if (exact_blocks > entry->blocks_used || exact_blocks > vol->used_blocks)
    {
        return QuotaStatus::UnderflowBlocked;
    }

    // What is left of the uid's charge (and of the volume's total) bounds the rest.
    u64 room = entry->blocks_used - exact_blocks;
    room = (vol->used_blocks - exact_blocks < room) ? vol->used_blocks - exact_blocks : room;
    const u64 blocks = exact_blocks + ((capped_blocks < room) ? capped_blocks : room);
    u64 inodes = (capped_inodes < entry->inodes_used) ? capped_inodes : entry->inodes_used;
    inodes = (inodes < vol->used_inodes) ? inodes : vol->used_inodes;

    vol->used_blocks -= blocks;
    vol->used_inodes -= inodes;
    entry->blocks_used -= blocks;
    entry->inodes_used -= inodes;
    RefreshGraceAfterDropLocked(*entry);
    return QuotaStatus::Ok;
}

QuotaStatus QuotaTransferUid(u32 volume_id, u32 from_uid, u32 to_uid, u64 blocks, u64 inodes, u64 now_tick)
{
    QuotaLockGuard guard(g_quota_lock);

    QuotaVolume* vol = FindVolumeLocked(volume_id);
    if (vol == nullptr)
    {
        return QuotaStatus::NotTracked;
    }

    if (blocks == 0ull && inodes == 0ull)
    {
        return QuotaStatus::Ok;
    }

    QuotaEntry* from_entry = FindEntryLocked(volume_id, from_uid);
    if (from_entry == nullptr || blocks > from_entry->blocks_used || inodes > from_entry->inodes_used)
    {
        return QuotaStatus::UnderflowBlocked;
    }

    if (from_uid == to_uid)
    {
        return QuotaStatus::Ok;
    }

    QuotaEntry* to_entry = FindEntryLocked(volume_id, to_uid);
    const QuotaStatus st = CheckEntryLimitsLocked(*vol, to_entry, blocks, inodes, now_tick);
    if (st != QuotaStatus::Ok)
    {
        return st;
    }

    if (to_entry == nullptr)
    {
        to_entry = AllocEntrySlotLocked();
        if (to_entry == nullptr)
        {
            return QuotaStatus::TableFull;
        }
        ClearEntryLocked(*to_entry);
        to_entry->volume_id = volume_id;
        to_entry->uid = to_uid;
        to_entry->in_use = true;
    }

    from_entry->blocks_used -= blocks;
    from_entry->inodes_used -= inodes;
    RefreshGraceAfterDropLocked(*from_entry);

    ApplyEntryCreditLocked(*vol, *to_entry, blocks, inodes, now_tick);
    return QuotaStatus::Ok;
}

void QuotaResetAll()
{
    QuotaLockGuard guard(g_quota_lock);

    for (u32 i = 0u; i < kQuotaMaxVolumes; ++i)
    {
        ClearVolumeLocked(g_volumes[i]);
    }
    for (u32 i = 0u; i < kQuotaMaxEntries; ++i)
    {
        ClearEntryLocked(g_entries[i]);
    }
}

void QuotaSelfTest()
{
    bool vol_created = false;
    auto fail = [&](const char* msg)
    {
        if (vol_created)
        {
            (void)QuotaRemoveVolume(kSelfTestVolumeId);
        }
        arch::SerialWrite(msg);
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, kSelfTestProbeCode);
    };

    if (QuotaInitVolume(kSelfTestVolumeId, 100ull, 20ull, 50ull, 50ull) != QuotaStatus::Ok)
    {
        fail("[quota-selftest] FAIL (init_volume)\n");
        return;
    }
    vol_created = true;

    if (QuotaSetLimit(kSelfTestVolumeId, 1000u, 10ull, 20ull, 2ull, 4ull) != QuotaStatus::Ok)
    {
        fail("[quota-selftest] FAIL (set_limit)\n");
        return;
    }

    if (QuotaCharge(kSelfTestVolumeId, 1000u, 10ull, 2ull, 100ull) != QuotaStatus::Ok)
    {
        fail("[quota-selftest] FAIL (charge_at_soft)\n");
        return;
    }

    QuotaEntry entry{};
    if (QuotaQuery(kSelfTestVolumeId, 1000u, &entry) != QuotaStatus::Ok || entry.block_grace_active ||
        entry.inode_grace_active)
    {
        fail("[quota-selftest] FAIL (grace_inactive_at_soft)\n");
        return;
    }

    if (QuotaCharge(kSelfTestVolumeId, 1000u, 2ull, 0ull, 110ull) != QuotaStatus::Ok)
    {
        fail("[quota-selftest] FAIL (cross_soft)\n");
        return;
    }

    if (QuotaQuery(kSelfTestVolumeId, 1000u, &entry) != QuotaStatus::Ok || !entry.block_grace_active ||
        entry.block_grace_deadline != 160ull)
    {
        fail("[quota-selftest] FAIL (grace_deadline)\n");
        return;
    }

    if (QuotaCheckAlloc(kSelfTestVolumeId, 1000u, 1ull, 0ull, 160ull) != QuotaStatus::EdquotGraceExpired)
    {
        fail("[quota-selftest] FAIL (grace_expired)\n");
        return;
    }

    if (QuotaCheckAlloc(kSelfTestVolumeId, 1000u, 9ull, 0ull, 120ull) != QuotaStatus::EdquotHard)
    {
        fail("[quota-selftest] FAIL (hard_limit)\n");
        return;
    }

    if (QuotaCharge(kSelfTestVolumeId, 1000u, 2ull, 5ull, 120ull) != QuotaStatus::EdquotHard)
    {
        fail("[quota-selftest] FAIL (atomic_reject)\n");
        return;
    }

    if (QuotaQuery(kSelfTestVolumeId, 1000u, &entry) != QuotaStatus::Ok || entry.blocks_used != 12ull ||
        entry.inodes_used != 2ull)
    {
        fail("[quota-selftest] FAIL (atomic_rollback)\n");
        return;
    }

    if (QuotaRelease(kSelfTestVolumeId, 1000u, 4ull, 0ull) != QuotaStatus::Ok)
    {
        fail("[quota-selftest] FAIL (release_below_soft)\n");
        return;
    }

    if (QuotaQuery(kSelfTestVolumeId, 1000u, &entry) != QuotaStatus::Ok || entry.blocks_used != 8ull ||
        entry.block_grace_active || entry.block_grace_deadline != 0ull)
    {
        fail("[quota-selftest] FAIL (grace_cleared)\n");
        return;
    }

    if (QuotaCheckAlloc(kSelfTestVolumeId, 1000u, 200ull, 0ull, 200ull) != QuotaStatus::Enospc)
    {
        fail("[quota-selftest] FAIL (enospc)\n");
        return;
    }

    if (QuotaCheckAlloc(kSelfTestVolumeId, 1000u, kU64Max, 0ull, 200ull) != QuotaStatus::Enospc)
    {
        fail("[quota-selftest] FAIL (overflow_u64)\n");
        return;
    }

    if (QuotaRelease(kSelfTestVolumeId, 1000u, 99ull, 0ull) != QuotaStatus::UnderflowBlocked)
    {
        fail("[quota-selftest] FAIL (underflow)\n");
        return;
    }

    if (QuotaTransferUid(kSelfTestVolumeId, 1000u, 1001u, 3ull, 1ull, 200ull) != QuotaStatus::Ok)
    {
        fail("[quota-selftest] FAIL (transfer_uid)\n");
        return;
    }

    QuotaEntry dst{};
    if (QuotaQuery(kSelfTestVolumeId, 1000u, &entry) != QuotaStatus::Ok ||
        QuotaQuery(kSelfTestVolumeId, 1001u, &dst) != QuotaStatus::Ok || entry.blocks_used != 5ull ||
        entry.inodes_used != 1ull || dst.blocks_used != 3ull || dst.inodes_used != 1ull)
    {
        fail("[quota-selftest] FAIL (transfer_balances)\n");
        return;
    }

    if (QuotaRemoveVolume(kSelfTestVolumeId) != QuotaStatus::Ok)
    {
        vol_created = false;
        fail("[quota-selftest] FAIL (remove_volume)\n");
        return;
    }
    vol_created = false;

    arch::SerialWrite("[quota-selftest] PASS (vol+soft/grace+hard+enospc+atomic+overflow+underflow+transfer)\n");
}

} // namespace duetos::fs::quota
