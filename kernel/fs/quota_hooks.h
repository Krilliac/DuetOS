#pragma once

#include "util/types.h"

/*
 * DuetOS - disk quota hook table.
 *
 * The filesystem mutators (FAT32, RamVol, the Win32 file routes) call these
 * to charge and refund quota. Header-only on purpose: a translation unit
 * that uses the hooks links without the quota engine, and with no table
 * installed every call is a no-op that allows the operation.
 *
 * `fs/quota_policy.cpp` installs the table. Who is charged:
 *   - inodes: by the mutator that creates the name (RamAllocNode, the FAT32
 *     create / mkdir entry points);
 *   - blocks: by whoever grows the file (the Linux paths through
 *     VfsQuotaWriteGuard, the Win32 routes through QuotaHookCharge);
 *   - inodes are refunded where the name is removed and blocks where the
 *     space is freed (a file unlinked while open keeps its blocks until the
 *     last handle closes), to the recorded owner (RamVol keeps the creator)
 *     and otherwise to the deleting process;
 *   - a kernel task (no Process) is never charged, refused or refunded as a
 *     deleter, so desktop apps and the log writer neither use up nor wear
 *     down a user's limit.
 *
 * Context: any task context; the installed functions take only the quota
 * spinlocks, so a caller may hold a filesystem lock. The table pointer is
 * written once, before the first volume has a quota.
 */

namespace duetos::fs::quota
{

/// "Whoever is calling": the hook resolves the current process's fs_uid.
inline constexpr u32 kQuotaCallerUid = 0xFFFFFFFFu;
/// Nobody: a kernel task. A charge against it is a no-op that allows the
/// operation, and so is a release.
inline constexpr u32 kQuotaNoUid = 0xFFFFFFFEu;

enum class QuotaHookBackend : u8
{
    RamVol,
    Fat32,
};

struct QuotaHookTarget
{
    QuotaHookBackend backend;
    u32 handle; ///< mount-registry handle; ignored when `volume` is set
    /// A `fat32::Volume*`, only from a mutator that holds that volume's lock:
    /// it makes the call subject to the volume's "system-file write in
    /// progress" mark, which is another task's when the lock is not held.
    /// Everybody else passes nullptr and the index in `handle`.
    const void* volume;
};

struct QuotaHookTable
{
    /// True when a quota is enforced on `target`, so a caller can skip the
    /// size lookup a charge needs when it is not.
    bool (*active)(const QuotaHookTarget& target);
    /// Charge `inodes` plus the blocks a file gains going from `old_bytes`
    /// to `new_bytes`. False refuses the operation and charges nothing.
    /// `*out_uid` (optional) receives the uid charged, `kQuotaNoUid` when the
    /// caller is outside quotas.
    bool (*charge)(const QuotaHookTarget& target, u32 inodes, u64 old_bytes, u64 new_bytes, u32* out_uid);
    /// Refund `inodes` plus the blocks freed going from `old_bytes` down to
    /// `new_bytes`, never below zero.
    void (*release)(const QuotaHookTarget& target, u32 uid, u32 inodes, u64 old_bytes, u64 new_bytes);
};

inline const QuotaHookTable* g_quota_hooks = nullptr;

inline bool QuotaHookActive(const QuotaHookTarget& target)
{
    const QuotaHookTable* table = g_quota_hooks;
    return table != nullptr && table->active(target);
}

inline bool QuotaHookCharge(const QuotaHookTarget& target, u32 inodes, u64 old_bytes, u64 new_bytes,
                            u32* out_uid = nullptr)
{
    if (out_uid != nullptr)
    {
        *out_uid = kQuotaCallerUid;
    }
    const QuotaHookTable* table = g_quota_hooks;
    return table == nullptr || table->charge(target, inodes, old_bytes, new_bytes, out_uid);
}

inline void QuotaHookRelease(const QuotaHookTarget& target, u32 uid, u32 inodes, u64 old_bytes, u64 new_bytes)
{
    const QuotaHookTable* table = g_quota_hooks;
    if (table != nullptr)
    {
        table->release(target, uid, inodes, old_bytes, new_bytes);
    }
}

/// Who a refund goes to when the caller deletes a file whose blocks are freed
/// later, by whichever task that is.
inline u32 QuotaHookOwner(const QuotaHookTarget& target)
{
    u32 uid = kQuotaNoUid;
    if (const QuotaHookTable* table = g_quota_hooks)
    {
        (void)table->charge(target, 0u, 0u, 0u, &uid);
    }
    return uid;
}

/// A charge that refunds itself unless `Keep()` is called: one per create or
/// growth with several failure exits.
///
/// Ownership: holds only values. Not copyable or movable. Thread affinity:
/// construct and destroy on the calling task.
class QuotaHookReservation
{
  public:
    QuotaHookReservation(const QuotaHookTarget& target, u32 inodes, u64 old_bytes, u64 new_bytes)
        : m_target(target), m_inodes(inodes), m_old(old_bytes), m_new(new_bytes),
          // Nothing to charge (always so when no quota is enforced and the sizes
          // come from QuotaHookResize): skip the caller's credential lookup.
          m_ok((inodes == 0u && old_bytes == new_bytes) ||
               QuotaHookCharge(target, inodes, old_bytes, new_bytes, &m_uid))
    {
    }
    ~QuotaHookReservation()
    {
        if (m_ok && !m_kept)
        {
            QuotaHookRelease(m_target, m_uid, m_inodes, m_new, m_old);
        }
    }
    QuotaHookReservation(const QuotaHookReservation&) = delete;
    QuotaHookReservation& operator=(const QuotaHookReservation&) = delete;
    QuotaHookReservation(QuotaHookReservation&&) = delete;
    QuotaHookReservation& operator=(QuotaHookReservation&&) = delete;

    /// False when the volume's quota refused the charge.
    bool Ok() const { return m_ok; }
    /// The operation happened: the charge stays.
    void Keep() { m_kept = true; }
    /// The operation happened but stopped at `final_bytes`: refund the rest.
    void KeepUpTo(u64 final_bytes)
    {
        m_kept = true;
        if (m_ok && final_bytes < m_new)
        {
            QuotaHookRelease(m_target, m_uid, 0u, m_new, final_bytes > m_old ? final_bytes : m_old);
        }
    }

  private:
    QuotaHookTarget m_target;
    u32 m_inodes;
    u64 m_old;
    u64 m_new;
    u32 m_uid = kQuotaCallerUid;
    bool m_ok;
    bool m_kept = false;
};

/// The size side of one write or truncate through a file handle. The current
/// size is read (through `current_size`) only when a quota is enforced;
/// otherwise every size is 0 and the charge and refund do nothing.
///
/// GAP: the old size is read outside the write's own lock, so two handles
/// extending one file at once can both be charged for it - revisit if the
/// Win32 routes take the VfsQuota mutation lock.
///
/// Ownership: values only. Thread affinity: the calling task.
class QuotaHookResize
{
  public:
    template <typename SizeFn>
    QuotaHookResize(bool applies, const QuotaHookTarget& target, SizeFn&& current_size)
        : m_target(target), m_active(applies && QuotaHookActive(target)), m_old(m_active ? current_size() : 0u)
    {
    }

    const QuotaHookTarget& Target() const { return m_target; }
    u64 Old() const { return m_old; }
    u64 GrownTo(u64 new_end) const { return (m_active && new_end > m_old) ? new_end : m_old; }
    /// Refund what a successful truncate to `new_size` freed.
    void ShrunkTo(u64 new_size) const
    {
        if (m_active && new_size < m_old)
        {
            QuotaHookRelease(m_target, kQuotaCallerUid, 0u, m_old, new_size);
        }
    }

  private:
    QuotaHookTarget m_target;
    bool m_active;
    u64 m_old;
};

} // namespace duetos::fs::quota
