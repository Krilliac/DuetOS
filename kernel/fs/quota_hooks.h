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
 *   - both are refunded where the name is removed.
 *
 * Context: any task context; the installed functions take only the quota
 * spinlocks, so a caller may hold a filesystem lock. The table pointer is
 * written once, before the first volume has a quota.
 */

namespace duetos::fs::quota
{

/// "Whoever is calling": the hook resolves the current process's fs_uid.
inline constexpr u32 kQuotaCallerUid = 0xFFFFFFFFu;

enum class QuotaHookBackend : u8
{
    RamVol,
    Fat32,
};

struct QuotaHookTarget
{
    QuotaHookBackend backend;
    u32 handle;         ///< mount-registry handle; ignored when `volume` is set
    const void* volume; ///< a `fat32::Volume*` from a mutator that has no index, else nullptr
};

struct QuotaHookTable
{
    /// Charge `inodes` plus the blocks a file gains going from `old_bytes`
    /// to `new_bytes`. False refuses the operation and charges nothing.
    /// `*out_uid` (optional) receives the uid charged.
    bool (*charge)(const QuotaHookTarget& target, u32 inodes, u64 old_bytes, u64 new_bytes, u32* out_uid);
    /// Refund `inodes` plus the blocks freed going from `old_bytes` down to
    /// `new_bytes`, never below zero.
    void (*release)(const QuotaHookTarget& target, u32 uid, u32 inodes, u64 old_bytes, u64 new_bytes);
};

inline const QuotaHookTable* g_quota_hooks = nullptr;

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
          m_ok(QuotaHookCharge(target, inodes, old_bytes, new_bytes, &m_uid))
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

} // namespace duetos::fs::quota
