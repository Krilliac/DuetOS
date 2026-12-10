#include "fs/win32_fat32_holds.h"

#include "fs/fat32.h"
#include "fs/win32_file_access.h"
#include "sync/spinlock.h"

namespace duetos::fs
{

namespace
{

struct Hold
{
    u64 slot_pos; // meaningful only while handles != 0
    u64 slot_gen;
    u32 handles;     // published handles on this identity
    u32 deny_delete; // of which opened without FILE_SHARE_DELETE
};

// Leaf lock: held only for the table scans below, never across another lock
// acquisition, FAT32 call or allocation.
constinit sync::SpinLock g_hold_lock{};
constinit Hold g_holds[kWin32Fat32HoldCap] = {};

// Caller holds g_hold_lock.
Hold* FindLocked(u64 slot_pos, u64 slot_gen)
{
    for (Hold& h : g_holds)
    {
        if (h.handles != 0 && h.slot_pos == slot_pos && h.slot_gen == slot_gen)
            return &h;
    }
    return nullptr;
}

// Fat32IdentityInUseFn-shaped predicate: runs under the FAT32 volume lock and
// takes only the leaf hold spinlock.
bool Win32HandleDeniesDelete(u64 slot_pos, u64 slot_gen)
{
    return !Win32Fat32DeleteShared(slot_pos, slot_gen);
}

// Is the regular file `e` held by a Win32 handle without FILE_SHARE_DELETE,
// directly or through the identity it was opened under before a rename?
bool DeleteDeniedAt(const fat32::Volume* v, const fat32::DirEntry& e)
{
    return fat32::Fat32IdentityMatchesWithForwards(v, e.slot_pos, e.slot_gen, &Win32HandleDeniesDelete);
}

// Directory-entry snapshot of a regular file at `path`, or false (missing,
// directory, root).
bool LookupRegular(const fat32::Volume* v, const char* path, fat32::DirEntry* out)
{
    if (!fat32::Fat32LookupPath(v, path, out))
        return false;
    return (out->attributes & 0x10) == 0 && out->slot_pos != 0;
}

} // namespace

bool Win32Fat32HoldAcquire(u64 slot_pos, u64 slot_gen, u32 share_mode)
{
    if (slot_pos == 0)
        return true;
    const bool denies_delete = !Win32FileShareAllowsDelete(share_mode);
    sync::SpinLockGuard guard(g_hold_lock);
    Hold* h = FindLocked(slot_pos, slot_gen);
    if (h == nullptr)
    {
        for (Hold& row : g_holds)
        {
            if (row.handles == 0)
            {
                row = Hold{slot_pos, slot_gen, 0, 0};
                h = &row;
                break;
            }
        }
        if (h == nullptr)
            return false;
    }
    ++h->handles;
    if (denies_delete)
        ++h->deny_delete;
    return true;
}

void Win32Fat32HoldRelease(u64 slot_pos, u64 slot_gen, u32 share_mode)
{
    if (slot_pos == 0)
        return;
    const bool denies_delete = !Win32FileShareAllowsDelete(share_mode);
    sync::SpinLockGuard guard(g_hold_lock);
    Hold* h = FindLocked(slot_pos, slot_gen);
    if (h == nullptr)
        return;
    if (denies_delete && h->deny_delete != 0)
        --h->deny_delete;
    if (--h->handles == 0)
        *h = Hold{};
}

bool Win32Fat32HeldByHandle(u64 slot_pos, u64 slot_gen)
{
    if (slot_pos == 0)
        return false;
    sync::SpinLockGuard guard(g_hold_lock);
    return FindLocked(slot_pos, slot_gen) != nullptr;
}

bool Win32Fat32DeleteShared(u64 slot_pos, u64 slot_gen)
{
    if (slot_pos == 0)
        return true;
    sync::SpinLockGuard guard(g_hold_lock);
    const Hold* h = FindLocked(slot_pos, slot_gen);
    return h == nullptr || h->deny_delete == 0;
}

u32 Win32Fat32HoldCount()
{
    u32 n = 0;
    sync::SpinLockGuard guard(g_hold_lock);
    for (const Hold& h : g_holds)
        n += (h.handles != 0) ? 1u : 0u;
    return n;
}

Win32Fat32MutateResult Win32Fat32DeleteChecked(const fat32::Volume* v, const char* path)
{
    if (v == nullptr || path == nullptr)
        return Win32Fat32MutateResult::Failed;
    fat32::DirEntry e{};
    if (LookupRegular(v, path, &e) && DeleteDeniedAt(v, e))
        return Win32Fat32MutateResult::SharingViolation;
    return fat32::Fat32DeleteAtPath(v, path) ? Win32Fat32MutateResult::Ok : Win32Fat32MutateResult::Failed;
}

Win32Fat32MutateResult Win32Fat32RenameChecked(const fat32::Volume* v, const char* src, const char* dst)
{
    if (v == nullptr || src == nullptr || dst == nullptr)
        return Win32Fat32MutateResult::Failed;
    fat32::DirEntry s{};
    const bool src_regular = LookupRegular(v, src, &s);
    if (src_regular && DeleteDeniedAt(v, s))
        return Win32Fat32MutateResult::SharingViolation;
    // A replaced destination is unlinked by the rename; the same file under a
    // case-variant name is not.
    fat32::DirEntry d{};
    if (LookupRegular(v, dst, &d) && !(src_regular && d.slot_pos == s.slot_pos && d.slot_gen == s.slot_gen) &&
        DeleteDeniedAt(v, d))
        return Win32Fat32MutateResult::SharingViolation;
    return fat32::Fat32RenameAtPathOverwrite(v, src, dst) ? Win32Fat32MutateResult::Ok : Win32Fat32MutateResult::Failed;
}

} // namespace duetos::fs
