/*
 * DuetOS — kernel-owned directory snapshot service.
 *
 * See dir_snapshot.h for ownership, routing, and snapshot semantics.
 */

#include "fs/dir_snapshot.h"

#include "arch/x86_64/serial.h"
#include "fs/duetfs.h"
#include "fs/exfat.h"
#include "fs/ext4.h"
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

i64 SnapshotFat32(const fat32::Volume* v, const char* rel_path, u32 cap, fat32::DirEntry*& out_entries, u32& out_count)
{
    using fat32::DirEntry;
    DirEntry probe;
    if (!fat32::Fat32LookupPath(v, rel_path, &probe))
        return -1;
    // Refuse to interpret a regular file's data clusters as directory entries
    // (0x10 = FAT32 ATTR_DIRECTORY).
    if ((probe.attributes & 0x10u) == 0)
        return -1;
    auto* buf = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * cap));
    if (buf == nullptr)
        return -1;
    const u32 n = fat32::Fat32ListDirByCluster(v, probe.first_cluster, buf, cap);
    out_entries = buf;
    out_count = n;
    return 0;
}

i64 SnapshotRamfs(const RamfsNode* dir, u32 cap, fat32::DirEntry*& out_entries, u32& out_count)
{
    using fat32::DirEntry;
    if (dir == nullptr || dir->type != RamfsNodeType::kDir)
        return -1;
    auto* buf = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * cap));
    if (buf == nullptr)
        return -1;
    u32 n = 0;
    if (dir == RamfsWritableDir())
    {
        const u32 ram_cap = (cap < kRamfsDynamicCap) ? cap : kRamfsDynamicCap;
        auto* snap = static_cast<RamfsDirEntrySnapshot*>(mm::KMalloc(sizeof(RamfsDirEntrySnapshot) * ram_cap));
        if (snap == nullptr)
        {
            mm::KFree(buf);
            return -1;
        }
        u32 snap_count = 0;
        const bool ok = RamfsSnapshotWritableDir(snap, ram_cap, &snap_count);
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
    else if (!PopulateRamfsEntries(dir, buf, cap, n))
    {
        mm::KFree(buf);
        return -1;
    }
    out_entries = buf;
    out_count = n;
    return 0;
}

i64 SnapshotRamVol(const char* abs_path, u32 cap, fat32::DirEntry*& out_entries, u32& out_count)
{
    using fat32::DirEntry;
    bool is_dir = false;
    if (!RamVolStat(abs_path, nullptr, &is_dir, nullptr) || !is_dir)
        return -1;
    auto* buf = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * cap));
    if (buf == nullptr)
        return -1;
    struct EnumCtx
    {
        DirEntry* out;
        u32 cap;
        u32 count;
        const char* parent_path;
    } ctx{buf, cap, 0, abs_path};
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

i64 SnapshotDuetFs(u32 block_handle, u32 dir_node_id, u32 cap, fat32::DirEntry*& out_entries, u32& out_count)
{
    using fat32::DirEntry;
    const auto dev = duetfs::DeviceForMountHandle(block_handle);
    if (dev.read == nullptr)
        return -1;

    auto* buf = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * cap));
    if (buf == nullptr)
        return -1;

    constexpr usize kPageCap = 16;
    duetfs::DirEntry page[kPageCap] = {};
    u32 cursor = 0;
    u32 total = 0;
    while (total < cap)
    {
        usize got = 0;
        const usize want = (cap - total < kPageCap) ? static_cast<usize>(cap - total) : kPageCap;
        const u32 st = duetfs::duetfs_readdir(&dev, dir_node_id, cursor, page, want, &got);
        if (st != duetfs::kStatusOk)
        {
            mm::KFree(buf);
            return -1;
        }
        if (got == 0)
            break;
        for (usize i = 0; i < got && total < cap; ++i)
        {
            DirEntry& dst = buf[total++];
            for (u32 k = 0; k < sizeof(dst.name); ++k)
                dst.name[k] = '\0';
            usize nlen = static_cast<usize>(page[i].name_len);
            if (nlen >= sizeof(dst.name))
                nlen = sizeof(dst.name) - 1u;
            for (usize k = 0; k < nlen; ++k)
                dst.name[k] = static_cast<char>(page[i].name[k]);
            dst.name[nlen] = '\0';
            dst.attributes = (page[i].kind == duetfs::kKindDir) ? 0x10u : 0x00u;
            dst.first_cluster = page[i].node_id;
            dst.size_bytes = page[i].size_bytes;
            dst.mtime_time = 0;
            dst.mtime_date = 0;
        }
        cursor += static_cast<u32>(got);
    }

    out_entries = buf;
    out_count = total;
    return 0;
}

i64 SnapshotFat32ByCluster(const fat32::Volume* v, u32 start_cluster, u32 cap, fat32::DirEntry*& out_entries,
                           u32& out_count)
{
    using fat32::DirEntry;
    if (v == nullptr)
        return -1;
    auto* buf = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * cap));
    if (buf == nullptr)
        return -1;
    out_count = fat32::Fat32ListDirByCluster(v, start_cluster, buf, cap);
    out_entries = buf;
    return 0;
}

i64 SnapshotNtfsByRef(const ntfs::Volume* v, u64 mft_ref, u32 cap, fat32::DirEntry*& out_entries, u32& out_count)
{
    using fat32::DirEntry;
    if (v == nullptr)
        return -1;
    auto* raw = static_cast<ntfs::DirEntry*>(mm::KMalloc(sizeof(ntfs::DirEntry) * cap));
    if (raw == nullptr)
        return -1;
    u32 raw_count = 0;
    if (!ntfs::NtfsEnumerateDir(*v, mft_ref, raw, cap, &raw_count))
    {
        mm::KFree(raw);
        return -1;
    }
    auto* buf = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * cap));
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

// Copy a bounded C string into a snapshot entry name (always NUL-terminated).
void CopySnapshotName(fat32::DirEntry& dst, const char* name)
{
    for (u32 k = 0; k < sizeof(dst.name); ++k)
        dst.name[k] = '\0';
    for (u32 k = 0; name != nullptr && name[k] != '\0' && k + 1 < sizeof(dst.name); ++k)
        dst.name[k] = name[k];
}

u32 ClampSnapshotSize(u64 size)
{
    return (size > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<u32>(size);
}

i64 SnapshotExt4(u32 block_handle, u32 dir_inode, u32 cap, fat32::DirEntry*& out_entries, u32& out_count)
{
    using fat32::DirEntry;
    const ext4::Volume* v = ext4::Ext4VolumeByHandle(block_handle);
    ext4::InodeInfo dir{};
    if (v == nullptr || dir_inode == 0 || !ext4::Ext4ReadInode(*v, dir_inode, &dir))
        return -1;
    auto* raw = static_cast<ext4::Ext4DirEntry*>(mm::KMalloc(sizeof(ext4::Ext4DirEntry) * cap));
    if (raw == nullptr)
        return -1;
    u32 raw_count = 0;
    if (!ext4::Ext4ListDir(*v, dir, raw, cap, &raw_count))
    {
        mm::KFree(raw);
        return -1;
    }
    auto* buf = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * cap));
    if (buf == nullptr)
    {
        mm::KFree(raw);
        return -1;
    }
    for (u32 i = 0; i < raw_count; ++i)
    {
        DirEntry& dst = buf[i];
        CopySnapshotName(dst, raw[i].name);
        // The child inode is authoritative for type and size (a dirent's
        // file_type is 0 on volumes without the filetype feature).
        ext4::InodeInfo child{};
        const bool have_child = static_cast<bool>(ext4::Ext4ReadInode(*v, raw[i].inode, &child));
        const bool is_dir =
            have_child ? ((child.mode & ext4::kInodeModeMask) == ext4::kInodeModeDir) : (raw[i].file_type == 2u);
        dst.attributes = is_dir ? 0x10u : 0x00u;
        dst.first_cluster = raw[i].inode;
        dst.size_bytes = (have_child && !is_dir) ? ClampSnapshotSize(child.size_bytes) : 0u;
        dst.mtime_time = 0;
        dst.mtime_date = 0;
    }
    mm::KFree(raw);
    out_entries = buf;
    out_count = raw_count;
    return 0;
}

i64 SnapshotExfat(const VfsNode& node, u32 cap, fat32::DirEntry*& out_entries, u32& out_count)
{
    using fat32::DirEntry;
    const exfat::Volume* v = exfat::ExfatVolumeByIndex(node.exfat_volume_idx);
    if (v == nullptr)
        return -1;
    // The node's canonical volume-relative path names the directory; a
    // synthetic root node may carry none.
    const char* rel = nullptr;
    if (node.backend_path[0] == '/')
        rel = node.backend_path;
    else if (node.exfat_entry.first_cluster == v->first_cluster_of_root)
        rel = "/";
    if (rel == nullptr)
        return -1;
    auto* raw = static_cast<exfat::DirEntry*>(mm::KMalloc(sizeof(exfat::DirEntry) * cap));
    if (raw == nullptr)
        return -1;
    const i32 n = exfat::ExfatListDir(v, rel, raw, cap);
    if (n < 0)
    {
        mm::KFree(raw);
        return -1;
    }
    auto* buf = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * cap));
    if (buf == nullptr)
    {
        mm::KFree(raw);
        return -1;
    }
    const u32 count = static_cast<u32>(n);
    for (u32 i = 0; i < count; ++i)
    {
        DirEntry& dst = buf[i];
        CopySnapshotName(dst, raw[i].name);
        const bool is_dir = (raw[i].attributes & exfat::kAttrDirectory) != 0;
        dst.attributes = is_dir ? 0x10u : 0x00u;
        dst.first_cluster = raw[i].first_cluster;
        dst.size_bytes = is_dir ? 0u : ClampSnapshotSize(raw[i].size_bytes);
        dst.mtime_time = 0;
        dst.mtime_date = 0;
    }
    mm::KFree(raw);
    out_entries = buf;
    out_count = count;
    return 0;
}

// Network backends (SMB2, NFSv3) list through the backend-neutral VfsListDir.
i64 SnapshotVfsList(const VfsNode& node, u32 cap, fat32::DirEntry*& out_entries, u32& out_count)
{
    using fat32::DirEntry;
    auto* raw = static_cast<VfsDirEntry*>(mm::KMalloc(sizeof(VfsDirEntry) * cap));
    if (raw == nullptr)
        return -1;
    const i32 n = VfsListDir(node, raw, cap);
    if (n < 0)
    {
        mm::KFree(raw);
        return -1;
    }
    auto* buf = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * cap));
    if (buf == nullptr)
    {
        mm::KFree(raw);
        return -1;
    }
    const u32 count = static_cast<u32>(n);
    for (u32 i = 0; i < count; ++i)
    {
        DirEntry& dst = buf[i];
        CopySnapshotName(dst, raw[i].name);
        dst.attributes = raw[i].is_dir ? 0x10u : 0x00u;
        dst.first_cluster = i + 1;
        dst.size_bytes = raw[i].is_dir ? 0u : ClampSnapshotSize(raw[i].size_bytes);
        dst.mtime_time = 0;
        dst.mtime_date = 0;
    }
    mm::KFree(raw);
    out_entries = buf;
    out_count = count;
    return 0;
}

// One capacity-bounded fill of a resolved directory node. The switch names
// every VfsBackend with no default, so a new backend is a -Wswitch build
// error here instead of a directory that silently fails to open.
i64 FillNode(const VfsNode& dir, u32 cap, fat32::DirEntry*& out_entries, u32& out_count)
{
    switch (dir.backend)
    {
    case VfsBackend::Fat32:
    {
        const auto* v = fat32::Fat32Volume(dir.fat32_volume_idx);
        if (v == nullptr)
            return -1;
        return SnapshotFat32ByCluster(v, dir.fat32_entry.first_cluster, cap, out_entries, out_count);
    }
    case VfsBackend::RamVol:
        if (routing::IsKernelPrivateRamVolPath(dir.ramvol_path))
            return -1;
        return SnapshotRamVol(dir.ramvol_path, cap, out_entries, out_count);
    case VfsBackend::Ntfs:
    {
        const ntfs::Volume* nv = ntfs::NtfsVolumeByHandle(dir.ntfs_block_handle);
        if (nv == nullptr)
            return -1;
        return SnapshotNtfsByRef(nv, dir.ntfs_mft_reference, cap, out_entries, out_count);
    }
    case VfsBackend::DuetFs:
        return SnapshotDuetFs(dir.duetfs_block_handle, dir.duetfs_node_id, cap, out_entries, out_count);
    case VfsBackend::Ramfs:
        return SnapshotRamfs(dir.ramfs, cap, out_entries, out_count);
    case VfsBackend::Ext4:
        return SnapshotExt4(dir.ext4_block_handle, dir.ext4_inode, cap, out_entries, out_count);
    case VfsBackend::Exfat:
        return SnapshotExfat(dir, cap, out_entries, out_count);
    case VfsBackend::Smb2:
    case VfsBackend::Nfs3:
        return SnapshotVfsList(dir, cap, out_entries, out_count);
    case VfsBackend::Invalid:
        return -1;
    }
    return -1;
}

void FreeSnapshotEntries(fat32::DirEntry* entries)
{
    if (entries != nullptr)
        mm::KFree(entries);
}

void WarnIfOverflow(i64 rc, const char* path)
{
    if (rc == kDirSnapshotOverflow)
        KLOG_WARN_S("fs/dir_snapshot", "directory exceeds snapshot entry cap; open refused", "path", path);
}

} // namespace

i64 DirSnapshotCollectNode(const VfsNode& dir, fat32::DirEntry*& out_entries, u32& out_count)
{
    if (!VfsNodeIsValid(dir) || !VfsNodeIsDir(dir))
        return kDirSnapshotFailed;
    return DirSnapshotCollect([&dir](u32 cap, fat32::DirEntry*& entries, u32& count)
                              { return FillNode(dir, cap, entries, count); }, FreeSnapshotEntries, out_entries,
                              out_count);
}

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
    const bool has_custom_root = core::ProcessHasCustomVfsRoot(proc);
    const char* rest = (!has_custom_root && !VfsHasGlobalRootOverride() && !VfsPathHasTraversal(path, 256))
                           ? StripDiskPrefix(path, volume_idx, is_disk)
                           : nullptr;
    if (is_disk)
    {
        char mount_point[16] = {};
        if (!VfsFormatDiskMountPoint(volume_idx, mount_point, sizeof(mount_point)) ||
            !VfsMountVisibleFromRoot(proc->root, mount_point))
        {
            is_disk = false;
            rest = nullptr;
        }
    }
    i64 rc = kDirSnapshotFailed;
    if (is_disk)
    {
        const auto* v = fat32::Fat32Volume(volume_idx);
        if (rest == nullptr || *rest == '\0')
            rest = "/";
        const char* const disk_rel = rest;
        if (v != nullptr)
            rc = DirSnapshotCollect([v, disk_rel](u32 cap, fat32::DirEntry*& e, u32& n)
                                    { return SnapshotFat32(v, disk_rel, cap, e, n); }, FreeSnapshotEntries, entries,
                                    count);
    }
    else
    {
        const VfsNode resolved = VfsResolveForProcess(proc, path, 256);
        rc = DirSnapshotCollectNode(resolved, entries, count);
    }
    if (rc != kDirSnapshotOk)
    {
        WarnIfOverflow(rc, path);
        AbortDirSlot(proc, static_cast<u32>(slot));
        return -1;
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
