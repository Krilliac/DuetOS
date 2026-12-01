/*
 * DuetOS — kernel-owned directory snapshot service.
 *
 * See dir_snapshot.h for ownership, routing, and snapshot semantics.
 */

#include "fs/dir_snapshot.h"

#include "arch/x86_64/serial.h"
#include "fs/fat32.h"
#include "fs/ramfs.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "proc/process.h"
#include "sync/spinlock.h"

namespace duetos::fs
{

namespace
{

i32 AllocDirSlot(core::Process* proc)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_file_lock);
    const i32 slot = DirSnapshotSlotReserve(proc->win32_dirs, static_cast<u32>(core::Process::kWin32DirCap));
    sync::SpinLockRelease(proc->win32_file_lock, flags);
    if (slot < 0)
        KLOG_ONCE_WARN("fs/dir_snapshot", "per-process directory handle table full");
    return slot;
}

void AbortDirSlot(core::Process* proc, u32 slot)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_file_lock);
    DirSnapshotSlotAbort(proc->win32_dirs, static_cast<u32>(core::Process::kWin32DirCap), slot);
    sync::SpinLockRelease(proc->win32_file_lock, flags);
}

i64 SnapshotFat32(const fat32::Volume* v, const char* rel_path, fat32::DirEntry*& out_entries, u32& out_count)
{
    using fat32::DirEntry;
    DirEntry probe;
    if (!fat32::Fat32LookupPath(v, rel_path, &probe))
        return -1;
    // Refuse to interpret a regular file's data clusters as directory entries
    // (0x10 = FAT32 ATTR_DIRECTORY).
    if ((probe.attributes & 0x10u) == 0)
        return -1;
    constexpr u64 kCap = core::Process::kWin32DirEntryMax;
    auto* buf = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * kCap));
    if (buf == nullptr)
        return -1;
    const u32 n = fat32::Fat32ListDirByCluster(v, probe.first_cluster, buf, static_cast<u32>(kCap));
    out_entries = buf;
    out_count = n;
    return 0;
}

i64 SnapshotRamfs(const RamfsNode* dir, fat32::DirEntry*& out_entries, u32& out_count)
{
    using fat32::DirEntry;
    if (dir == nullptr || dir->type != RamfsNodeType::kDir)
        return -1;
    constexpr u64 kCap = core::Process::kWin32DirEntryMax;
    auto* buf = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * kCap));
    if (buf == nullptr)
        return -1;
    u32 n = 0;
    if (!PopulateRamfsEntries(dir, buf, static_cast<u32>(kCap), n))
    {
        mm::KFree(buf);
        return -1;
    }
    out_entries = buf;
    out_count = n;
    return 0;
}

} // namespace

i32 DirSnapshotOpen(core::Process* proc, const char* path)
{
    if (proc == nullptr || path == nullptr)
        return -1;

    const i32 slot = AllocDirSlot(proc);
    if (slot < 0)
        return -1;

    fat32::DirEntry* entries = nullptr;
    u32 count = 0;

    bool is_disk = false;
    u32 volume_idx = 0;
    const char* rest = StripDiskPrefix(path, volume_idx, is_disk);
    if (is_disk)
    {
        const auto* v = fat32::Fat32Volume(volume_idx);
        if (v == nullptr)
        {
            AbortDirSlot(proc, static_cast<u32>(slot));
            return -1;
        }
        if (rest == nullptr || *rest == '\0')
            rest = "/";
        if (SnapshotFat32(v, rest, entries, count) < 0)
        {
            AbortDirSlot(proc, static_cast<u32>(slot));
            return -1;
        }
    }
    else
    {
        const RamfsNode* node = RamfsResolvePath(proc->root, path);
        if (SnapshotRamfs(node, entries, count) < 0)
        {
            AbortDirSlot(proc, static_cast<u32>(slot));
            return -1;
        }
    }

    const char* rel = is_disk ? (rest != nullptr ? rest : "/") : path;
    const sync::IrqFlags publish_flags = sync::SpinLockAcquire(proc->win32_file_lock);
    const bool published = DirSnapshotSlotPublish(proc->win32_dirs, static_cast<u32>(core::Process::kWin32DirCap),
                                                  static_cast<u32>(slot), entries, count, rel);
    sync::SpinLockRelease(proc->win32_file_lock, publish_flags);
    if (!published)
    {
        DirSnapshotFreeEntries(entries);
        return -1;
    }

    arch::SerialWrite("[fs/dir_snapshot] open path=\"");
    arch::SerialWrite(path);
    arch::SerialWrite("\" slot=");
    arch::SerialWriteHex(static_cast<u64>(slot));
    arch::SerialWrite(" entries=");
    arch::SerialWriteHex(count);
    arch::SerialWrite("\n");

    return slot;
}

i32 DirSnapshotPeek(core::Process* proc, u32 slot, DirSnapshotEntry* out_entry, u32* out_expected_index,
                    void** out_entries_token)
{
    if (proc == nullptr || slot >= core::Process::kWin32DirCap || out_entry == nullptr)
        return -1;
    const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_file_lock);
    const i32 rc = DirSnapshotSlotPeek(proc->win32_dirs, static_cast<u32>(core::Process::kWin32DirCap), slot, out_entry,
                                       out_expected_index, out_entries_token);
    sync::SpinLockRelease(proc->win32_file_lock, flags);
    return rc;
}

bool DirSnapshotCommitAdvance(core::Process* proc, u32 slot, u32 expected_index, void* expected_entries_token)
{
    if (proc == nullptr || slot >= core::Process::kWin32DirCap)
        return false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_file_lock);
    const bool ok = DirSnapshotSlotCommitAdvance(proc->win32_dirs, static_cast<u32>(core::Process::kWin32DirCap), slot,
                                                 expected_index, expected_entries_token);
    sync::SpinLockRelease(proc->win32_file_lock, flags);
    return ok;
}

i32 DirSnapshotNext(core::Process* proc, u32 slot, DirSnapshotEntry* out_entry)
{
    if (proc == nullptr || slot >= core::Process::kWin32DirCap || out_entry == nullptr)
        return -1;
    const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_file_lock);
    const i32 rc =
        DirSnapshotSlotNext(proc->win32_dirs, static_cast<u32>(core::Process::kWin32DirCap), slot, out_entry);
    sync::SpinLockRelease(proc->win32_file_lock, flags);
    return rc;
}

i32 DirSnapshotRewind(core::Process* proc, u32 slot)
{
    if (proc == nullptr || slot >= core::Process::kWin32DirCap)
        return -1;
    const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_file_lock);
    const i32 rc = DirSnapshotSlotRewind(proc->win32_dirs, static_cast<u32>(core::Process::kWin32DirCap), slot);
    sync::SpinLockRelease(proc->win32_file_lock, flags);
    return rc;
}

void* DirSnapshotDetachLocked(core::Process* proc, u32 slot)
{
    if (proc == nullptr || slot >= core::Process::kWin32DirCap)
        return nullptr;
    return DirSnapshotSlotDetach(proc->win32_dirs, static_cast<u32>(core::Process::kWin32DirCap), slot);
}

void DirSnapshotFreeEntries(void* entries)
{
    if (entries != nullptr)
        mm::KFree(entries);
}

void DirSnapshotClose(core::Process* proc, u32 slot)
{
    if (proc == nullptr || slot >= core::Process::kWin32DirCap)
        return;
    const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_file_lock);
    void* const detached = DirSnapshotDetachLocked(proc, slot);
    sync::SpinLockRelease(proc->win32_file_lock, flags);
    DirSnapshotFreeEntries(detached);
}

} // namespace duetos::fs
