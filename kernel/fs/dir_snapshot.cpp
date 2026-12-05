/*
 * DuetOS — kernel-owned directory snapshot service.
 *
 * See dir_snapshot.h for ownership, routing, and snapshot semantics.
 */

#include "fs/dir_snapshot.h"

#include "arch/x86_64/serial.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/mount.h"
#include "fs/ntfs.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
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
    if (dir == RamfsWritableDir())
    {
        const u32 cap = (kCap < kRamfsDynamicCap) ? static_cast<u32>(kCap) : kRamfsDynamicCap;
        auto* snap = static_cast<RamfsDirEntrySnapshot*>(mm::KMalloc(sizeof(RamfsDirEntrySnapshot) * cap));
        if (snap == nullptr)
        {
            mm::KFree(buf);
            return -1;
        }
        u32 snap_count = 0;
        const bool ok = RamfsSnapshotWritableDir(snap, cap, &snap_count);
        if (!ok)
        {
            mm::KFree(snap);
            mm::KFree(buf);
            return -1;
        }
        for (u32 i = 0; i < snap_count; ++i)
        {
            DirEntry& slot = buf[i];
            for (u32 j = 0; j < sizeof(slot.name); ++j)
                slot.name[j] = 0;
            u32 ci = 0;
            while (snap[i].name[ci] != '\0' && ci + 1u < sizeof(slot.name))
            {
                slot.name[ci] = snap[i].name[ci];
                ++ci;
            }
            slot.attributes = snap[i].is_dir ? 0x10u : 0x20u;
            slot.first_cluster = 0;
            slot.size_bytes = (snap[i].file_size > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<u32>(snap[i].file_size);
            slot.mtime_date = 0;
            slot.mtime_time = 0;
        }
        mm::KFree(snap);
        n = snap_count;
    }
    else if (!PopulateRamfsEntries(dir, buf, static_cast<u32>(kCap), n))
    {
        mm::KFree(buf);
        return -1;
    }
    out_entries = buf;
    out_count = n;
    return 0;
}

i64 SnapshotRamVol(const char* abs_path, fat32::DirEntry*& out_entries, u32& out_count)
{
    using fat32::DirEntry;
    bool is_dir = false;
    if (!RamVolStat(abs_path, nullptr, &is_dir, nullptr) || !is_dir)
        return -1;
    constexpr u64 kCap = core::Process::kWin32DirEntryMax;
    auto* buf = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * kCap));
    if (buf == nullptr)
        return -1;
    struct EnumCtx
    {
        DirEntry* out;
        u32 cap;
        u32 count;
        const char* parent_path;
    } ctx{buf, static_cast<u32>(kCap), 0, abs_path};
    RamVolReaddir(
        abs_path,
        [](const char* name, u64 size, bool child_is_dir, bool /*sealed*/, void* cookie)
        {
            auto* c = static_cast<EnumCtx*>(cookie);
            if (c->count >= c->cap || name == nullptr)
                return;
            // Hide kernel-private /run/guard-allowed from directory listings.
            if (c->parent_path != nullptr && c->parent_path[0] == '/' && c->parent_path[1] == 'r' &&
                c->parent_path[2] == 'u' && c->parent_path[3] == 'n' && c->parent_path[4] == '\0')
            {
                char probe[80];
                u32 pi = 0;
                const char pfx[] = "/run/";
                while (pfx[pi] != '\0')
                {
                    probe[pi] = pfx[pi];
                    ++pi;
                }
                u32 ni = 0;
                while (name[ni] != '\0' && pi + 1 < sizeof(probe))
                    probe[pi++] = name[ni++];
                probe[pi] = '\0';
                if (routing::IsKernelPrivateRamVolPath(probe))
                    return;
            }
            DirEntry& dst = c->out[c->count];
            for (u32 i = 0; i < sizeof(dst.name); ++i)
                dst.name[i] = '\0';
            for (u32 i = 0; name[i] != '\0' && i + 1 < sizeof(dst.name); ++i)
                dst.name[i] = name[i];
            dst.attributes = child_is_dir ? 0x10u : 0x00u;
            dst.first_cluster = c->count + 1;
            dst.size_bytes = (size > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<u32>(size);
            dst.mtime_time = 0;
            dst.mtime_date = 0;
            ++c->count;
        },
        &ctx);
    out_entries = buf;
    out_count = ctx.count;
    return 0;
}

i64 SnapshotNtfs(const ntfs::Volume* v, const char* rel_path, fat32::DirEntry*& out_entries, u32& out_count)
{
    using fat32::DirEntry;
    if (v == nullptr || rel_path == nullptr)
        return -1;
    ntfs::DirEntry probe{};
    if (!ntfs::NtfsLookupPath(*v, rel_path, &probe) || !probe.is_directory)
        return -1;
    constexpr u64 kCap = core::Process::kWin32DirEntryMax;
    auto* raw = static_cast<ntfs::DirEntry*>(mm::KMalloc(sizeof(ntfs::DirEntry) * kCap));
    if (raw == nullptr)
        return -1;
    u32 raw_count = 0;
    if (!ntfs::NtfsEnumerateDir(*v, probe.mft_reference, raw, static_cast<u32>(kCap), &raw_count))
    {
        mm::KFree(raw);
        return -1;
    }
    auto* buf = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * kCap));
    if (buf == nullptr)
    {
        mm::KFree(raw);
        return -1;
    }
    u8* rec_scratch = (v->mft_record_size > 0 && v->mft_record_size <= ntfs::kMaxMftRecordSize)
                          ? static_cast<u8*>(mm::KMalloc(v->mft_record_size))
                          : nullptr;
    for (u32 i = 0; i < raw_count; ++i)
    {
        DirEntry& dst = buf[i];
        for (u32 k = 0; k < sizeof(dst.name); ++k)
            dst.name[k] = '\0';
        for (u32 k = 0; raw[i].name[k] != '\0' && k + 1 < sizeof(dst.name); ++k)
            dst.name[k] = raw[i].name[k];
        dst.attributes = raw[i].is_directory ? 0x10u : 0x00u;
        dst.first_cluster = i + 1;
        u64 child_size = 0;
        if (!raw[i].is_directory && rec_scratch != nullptr &&
            static_cast<bool>(ntfs::NtfsReadMftRecord(*v, raw[i].mft_reference, rec_scratch)))
        {
            ntfs::DataLocation dloc{};
            if (static_cast<bool>(ntfs::NtfsResolveData(*v, rec_scratch, &dloc)) && dloc.valid)
                child_size = dloc.size_bytes;
        }
        dst.size_bytes = (child_size > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<u32>(child_size);
        dst.mtime_time = 0;
        dst.mtime_date = 0;
    }
    if (rec_scratch != nullptr)
        mm::KFree(rec_scratch);
    mm::KFree(raw);
    out_entries = buf;
    out_count = raw_count;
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
    bool is_ramvol = false;
    u32 volume_idx = 0;
    const char* rest = StripDiskPrefix(path, volume_idx, is_disk);
    const char* sub = nullptr;
    const MountEntry* me = (!is_disk && path[0] == '/') ? VfsMountResolveVisible(proc->root, path, 256, &sub) : nullptr;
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
    else if (me != nullptr && me->fs_type == FsType::RamVol && sub != nullptr)
    {
        char rv_abs[256];
        u32 w = 0;
        const char* mp = me->mount_point;
        while (mp[w] != '\0' && w + 1 < sizeof(rv_abs))
        {
            rv_abs[w] = mp[w];
            ++w;
        }
        if (!(sub[0] == '/' && sub[1] == '\0'))
        {
            u32 s = 0;
            while (sub[s] != '\0' && w + 1 < sizeof(rv_abs))
                rv_abs[w++] = sub[s++];
        }
        rv_abs[w] = '\0';
        if (routing::IsKernelPrivateRamVolPath(rv_abs) || SnapshotRamVol(rv_abs, entries, count) < 0)
        {
            AbortDirSlot(proc, static_cast<u32>(slot));
            return -1;
        }
        is_ramvol = true;
    }
    else if (me != nullptr && me->fs_type == FsType::Ntfs && sub != nullptr)
    {
        const ntfs::Volume* nv = ntfs::NtfsVolumeByHandle(me->block_handle);
        if (nv == nullptr || SnapshotNtfs(nv, sub, entries, count) < 0)
        {
            AbortDirSlot(proc, static_cast<u32>(slot));
            return -1;
        }
    }
    else
    {
        const RamfsNode* node = VfsLookup(proc->root, path, 256);
        if (SnapshotRamfs(node, entries, count) < 0)
        {
            AbortDirSlot(proc, static_cast<u32>(slot));
            return -1;
        }
    }

    (void)is_ramvol;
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
