/*
 * DuetOS — kernel-owned directory snapshot service.
 *
 * See dir_snapshot.h for ownership, routing, and snapshot semantics.
 */

#include "fs/dir_snapshot.h"

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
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

i64 SnapshotDuetFs(u32 block_handle, u32 expected_block_generation, u32 dir_node_id, u32 cap,
                   fat32::DirEntry*& out_entries, u32& out_count)
{
    using fat32::DirEntry;
    const auto dev = duetfs::DeviceForMountHandleForGeneration(block_handle, expected_block_generation);
    if (dev.read == nullptr)
        return -1;

    auto* buf = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * cap));
    if (buf == nullptr)
        return -1;

    // Every duetfs_readdir call reads and checks the whole directory before it
    // returns a page, so the pages are as large as the call allows.
    const usize page_cap = (cap < duetfs::kReaddirMaxEntries) ? cap : duetfs::kReaddirMaxEntries;
    auto* page = static_cast<duetfs::DirEntry*>(mm::KMalloc(sizeof(duetfs::DirEntry) * page_cap));
    if (page == nullptr)
    {
        mm::KFree(buf);
        return -1;
    }
    u32 cursor = 0;
    u32 total = 0;
    while (total < cap)
    {
        usize got = 0;
        const usize want = (cap - total < page_cap) ? static_cast<usize>(cap - total) : page_cap;
        const u32 st = duetfs::duetfs_readdir(&dev, dir_node_id, cursor, page, want, &got);
        if (st != duetfs::kStatusOk)
        {
            mm::KFree(page);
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
    mm::KFree(page);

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
    u32 n = 0;
    if (!fat32::Fat32ListDirByClusterChecked(v, start_cluster, buf, cap, &n))
    {
        mm::KFree(buf);
        KLOG_WARN_V("fs/dir_snapshot", "FAT32 directory read failed; open refused; cluster", start_cluster);
        return -1;
    }
    out_count = n;
    out_entries = buf;
    return 0;
}

i64 SnapshotNtfsByRef(const ntfs::Volume* v, u64 mft_ref, u16 sequence, u32 cap, fat32::DirEntry*& out_entries,
                      u32& out_count)
{
    using fat32::DirEntry;
    if (v == nullptr)
        return -1;
    auto* raw = static_cast<ntfs::DirEntry*>(mm::KMalloc(sizeof(ntfs::DirEntry) * cap));
    if (raw == nullptr)
        return -1;
    u32 raw_count = 0;
    if (!ntfs::NtfsEnumerateDir(*v, mft_ref, raw, cap, &raw_count, sequence))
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
        for (u32 k = 0; k < sizeof(dst.name); ++k)
            dst.name[k] = '\0';
        for (u32 k = 0; raw[i].name[k] != '\0' && k + 1 < sizeof(dst.name); ++k)
            dst.name[k] = raw[i].name[k];
        dst.attributes = raw[i].is_directory ? 0x10u : 0x00u;
        dst.first_cluster = i + 1;
        u64 child_size = 0;
        if (!raw[i].is_directory &&
            !ntfs::NtfsReadByReference(*v, raw[i].mft_reference, raw[i].sequence, 0, nullptr, 0, nullptr, &child_size))
            child_size = 0;
        dst.size_bytes = (child_size > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<u32>(child_size);
        dst.mtime_time = 0;
        dst.mtime_date = 0;
    }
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
    const u64 epoch = node.expected_mount_incarnation;
    exfat::VolumeInfo info{};
    if (epoch == 0u || !exfat::ExfatVolumeInfo(node.exfat_volume_idx, epoch, &info))
        return -1;
    // The node's canonical volume-relative path names the directory; a
    // synthetic root node may carry none.
    const char* rel = nullptr;
    if (node.backend_path[0] == '/')
        rel = node.backend_path;
    else if (node.exfat_entry.first_cluster == info.first_cluster_of_root)
        rel = "/";
    if (rel == nullptr)
        return -1;
    auto* raw = static_cast<exfat::DirEntry*>(mm::KMalloc(sizeof(exfat::DirEntry) * cap));
    if (raw == nullptr)
        return -1;
    const i32 n = exfat::ExfatListDirPinned(node.exfat_volume_idx, epoch, rel, raw, cap);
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
        // An unpinned node still says in its entry which mount it is from.
        const u64 inc =
            (dir.expected_mount_incarnation != 0u) ? dir.expected_mount_incarnation : dir.fat32_entry.mount_incarnation;
        if (inc == 0u)
            return -1;
        fat32::Fat32PinnedVolumeGuard pin(v, drivers::storage::kBlockHandleInvalid, dir.expected_block_generation, inc);
        if (!pin.Valid())
            return -1;
        if (dir.fat32_entry.slot_pos != 0u)
        {
            fat32::DirEntry live{};
            if (!fat32::Fat32EntryAtSlot(v, dir.fat32_entry.slot_pos, dir.fat32_entry.slot_gen, &live) ||
                (live.attributes & 0x10u) == 0u || live.first_cluster != dir.fat32_entry.first_cluster)
            {
                return -1;
            }
        }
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
        return SnapshotNtfsByRef(nv, dir.ntfs_mft_reference, dir.ntfs_sequence, cap, out_entries, out_count);
    }
    case VfsBackend::DuetFs:
        return SnapshotDuetFs(dir.duetfs_block_handle, dir.expected_block_generation, dir.duetfs_node_id, cap,
                              out_entries, out_count);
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

// The generation stored in a window cursor. A directory below the root carries
// its slot generation; the root has no slot (slot_pos == 0), so it carries the
// volume's strictly monotonic mount_incarnation (preventing traversal across
// replacement media even when both volume index and block handle are reused).
u64 CursorGen(const fat32::Volume* v, const fat32::DirEntry& e)
{
    if (e.slot_pos != 0)
        return e.slot_gen;
    if (e.mount_incarnation != 0u)
        return e.mount_incarnation;
    const u64 inc = fat32::Fat32VolumeMountIncarnation(v);
    if (inc != 0u)
        return inc;
    return v != nullptr ? static_cast<u64>(v->block_handle) : 0;
}

// One window of a FAT32 directory listing: up to kDirSnapshotInitialCap
// entries from raw record ordinal `start`. The directory is re-proven on every
// window by its slot identity (the root by its volume's mount incarnation, see
// CursorGen) inside the same volume-lock hold as the walk
// (Fat32ListDirWindowAtSlot), so an rmdir'ed directory whose clusters were
// reused is never listed. False = open / refill fails (I/O error, corrupt
// chain, directory gone). The caller owns `out` on true.
bool FillFat32Window(u32 volume_idx, u32 dir_cluster, u64 dir_slot_pos, u64 dir_gen, u64 start, fat32::DirEntry*& out,
                     u32& count, u64& next, bool& more)
{
    using fat32::DirEntry;
    const auto* v = fat32::Fat32Volume(volume_idx);
    if (v == nullptr)
        return false;
    auto* buf = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * kDirSnapshotInitialCap));
    if (buf == nullptr)
        return false;
    u64 resume = start;
    bool end = false;
    const i64 n = fat32::Fat32ListDirWindowAtSlot(v, dir_cluster, dir_slot_pos, dir_gen, start, buf,
                                                  kDirSnapshotInitialCap, &resume, &end);
    if (n < 0)
    {
        mm::KFree(buf);
        KLOG_WARN_V("fs/dir_snapshot", "FAT32 directory gone or unreadable; window refused; cluster", dir_cluster);
        return false;
    }
    out = buf;
    count = static_cast<u32>(n);
    next = resume;
    more = !end;
    return true;
}

// Refill a drained windowed slot: capture the cursor under the lock, read the
// next window with no lock held (the volume lock may sleep), install it if the
// slot is unchanged. True = the caller should peek again (installed, or the
// state moved under us); false = the refill failed.
bool RefillWindow(core::Process* proc, u32 slot)
{
    const u32 cap = static_cast<u32>(core::Process::kWin32DirCap);
    sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_file_lock);
    const core::Process::Win32DirHandle& dh = proc->win32_dirs[slot];
    if (!dh.in_use || dh.entries == nullptr || !dh.cursor_more || dh.next_index < dh.entry_count)
    {
        sync::SpinLockRelease(proc->win32_file_lock, flags);
        return true;
    }
    void* const token = dh.entries;
    const u64 epoch = dh.epoch;
    const u64 start = dh.cursor_next;
    const u32 volume_idx = dh.cursor_volume;
    const u32 dir_cluster = dh.cursor_dir;
    const u64 dir_pos = dh.cursor_slot_pos;
    const u64 dir_gen = dh.cursor_slot_gen;
    sync::SpinLockRelease(proc->win32_file_lock, flags);

    fat32::DirEntry* entries = nullptr;
    u32 count = 0;
    u64 next = 0;
    bool more = false;
    if (!FillFat32Window(volume_idx, dir_cluster, dir_pos, dir_gen, start, entries, count, next, more))
        return false;

    bool installed = false;
    flags = sync::SpinLockAcquire(proc->win32_file_lock);
    void* const old = DirSnapshotSlotInstallWindow(proc->win32_dirs, cap, slot, epoch, token, start, entries, count,
                                                   next, more, &installed);
    sync::SpinLockRelease(proc->win32_file_lock, flags);
    DirSnapshotFreeEntries(old);
    if (!installed)
        DirSnapshotFreeEntries(entries); // lost the race (close / rewind / another refill)
    return true;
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

namespace
{

// Shared open. `allow_window` = FAT32 directories publish as one window with a
// resume cookie (Win32 DIR_NEXT refills); false = the whole directory is
// collected up to kDirSnapshotEntryMax (Linux dirfds: getdents reads the
// published array directly and never refills). `node` = the directory when the
// caller has resolved it; `path` then only labels the slot.
i32 OpenImpl(core::Process* proc, const char* path, const VfsNode* node, bool allow_window)
{
    if (proc == nullptr || path == nullptr)
        return -1;

    const i32 slot = AllocDirSlot(proc);
    if (slot < 0)
        return -1;

    fat32::DirEntry* entries = nullptr;
    u32 count = 0;
    // Windowed FAT32 listing (see FillFat32Window).
    bool windowed = false;
    u32 w_volume = 0;
    u32 w_dir = 0;
    u64 w_pos = 0;
    u64 w_gen = 0;
    u64 w_next = 0;
    bool w_more = false;

    bool is_disk = false;
    u32 volume_idx = 0;
    const bool has_custom_root = core::ProcessHasCustomVfsRoot(proc);
    const char* rest =
        (node == nullptr && !has_custom_root && !VfsHasGlobalRootOverride() && !VfsPathHasTraversal(path, 256))
            ? StripDiskPrefix(path, volume_idx, is_disk)
            : nullptr;
    if (is_disk)
    {
        char mount_point[16] = {};
        if (!VfsFormatDiskMountPoint(volume_idx, mount_point, sizeof(mount_point)) ||
            !VfsMountVisibleFromRoot(proc->root, mount_point) || VfsMountFind(mount_point) != nullptr)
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
        fat32::DirEntry probe{};
        // Refuse to interpret a regular file's data clusters as directory
        // entries (0x10 = FAT32 ATTR_DIRECTORY). Hold a concrete live
        // incarnation pin across lookup + initial snapshot/window read.
        if (v != nullptr)
        {
            const u64 live_inc = fat32::Fat32VolumeMountIncarnation(v);
            if (live_inc != 0u)
            {
                fat32::Fat32PinnedVolumeGuard pin(v, drivers::storage::kBlockHandleInvalid, /*expected_block_gen=*/0u,
                                                  live_inc);
                if (pin.Valid() && !allow_window)
                {
                    if (fat32::Fat32LookupPath(v, disk_rel, &probe) && (probe.attributes & 0x10u) != 0)
                    {
                        const u32 cluster = probe.first_cluster;
                        rc = DirSnapshotCollect([v, cluster](u32 cap, fat32::DirEntry*& e, u32& n)
                                                { return SnapshotFat32ByCluster(v, cluster, cap, e, n); },
                                                FreeSnapshotEntries, entries, count);
                    }
                }
                else if (pin.Valid() && fat32::Fat32LookupPath(v, disk_rel, &probe) &&
                         (probe.attributes & 0x10u) != 0 &&
                         FillFat32Window(volume_idx, probe.first_cluster, probe.slot_pos, CursorGen(v, probe), 0,
                                         entries, count, w_next, w_more))
                {
                    windowed = true;
                    w_volume = volume_idx;
                    w_dir = probe.first_cluster;
                    w_pos = probe.slot_pos;
                    w_gen = CursorGen(v, probe);
                    rc = kDirSnapshotOk;
                }
            }
        }
    }
    else
    {
        const VfsNode resolved = (node != nullptr) ? *node : VfsResolveForProcess(proc, path, 256);
        if (allow_window && VfsNodeIsValid(resolved) && VfsNodeIsDir(resolved) && resolved.backend == VfsBackend::Fat32)
        {
            const auto* v = fat32::Fat32Volume(resolved.fat32_volume_idx);
            const u64 pin_inc = (resolved.expected_mount_incarnation != 0u) ? resolved.expected_mount_incarnation
                                                                            : resolved.fat32_entry.mount_incarnation;
            if (v != nullptr && pin_inc != 0u)
            {
                fat32::Fat32PinnedVolumeGuard pin(v, drivers::storage::kBlockHandleInvalid,
                                                  resolved.expected_block_generation, pin_inc);
                if (pin.Valid() && FillFat32Window(resolved.fat32_volume_idx, resolved.fat32_entry.first_cluster,
                                                   resolved.fat32_entry.slot_pos, CursorGen(v, resolved.fat32_entry), 0,
                                                   entries, count, w_next, w_more))
                {
                    windowed = true;
                    w_volume = resolved.fat32_volume_idx;
                    w_dir = resolved.fat32_entry.first_cluster;
                    w_pos = resolved.fat32_entry.slot_pos;
                    w_gen = CursorGen(v, resolved.fat32_entry);
                    rc = kDirSnapshotOk;
                }
            }
        }
        else if (!allow_window || resolved.backend != VfsBackend::Fat32)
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
    const u32 dir_cap = static_cast<u32>(core::Process::kWin32DirCap);
    const bool published =
        windowed ? DirSnapshotSlotPublishWindow(proc->win32_dirs, dir_cap, static_cast<u32>(slot), entries, count, rel,
                                                w_volume, w_dir, w_pos, w_gen, w_next, w_more)
                 : DirSnapshotSlotPublish(proc->win32_dirs, dir_cap, static_cast<u32>(slot), entries, count, rel);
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
    arch::SerialWrite(windowed ? " paged=1\n" : "\n");

    return slot;
}

} // namespace

i32 DirSnapshotOpen(core::Process* proc, const char* path)
{
    return OpenImpl(proc, path, nullptr, true);
}

i32 DirSnapshotOpenFull(core::Process* proc, const char* path)
{
    return OpenImpl(proc, path, nullptr, false);
}

i32 DirSnapshotOpenFullNode(core::Process* proc, const VfsNode& dir)
{
    return OpenImpl(proc, dir.backend_path, &dir, false);
}

i32 DirSnapshotPeek(core::Process* proc, u32 slot, DirSnapshotEntry* out_entry, u32* out_expected_index,
                    void** out_entries_token)
{
    if (proc == nullptr || slot >= core::Process::kWin32DirCap || out_entry == nullptr)
        return -1;
    // A windowed listing whose current window is drained refills (bounded retries:
    // a concurrent close / rewind / refill on the same handle can move the slot).
    for (u32 attempt = 0; attempt < 4; ++attempt)
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_file_lock);
        const i32 rc = DirSnapshotSlotPeek(proc->win32_dirs, static_cast<u32>(core::Process::kWin32DirCap), slot,
                                           out_entry, out_expected_index, out_entries_token);
        sync::SpinLockRelease(proc->win32_file_lock, flags);
        if (rc != kDirSnapshotPeekRefill)
            return rc;
        if (!RefillWindow(proc, slot))
            return -1;
    }
    return -1;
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
    for (u32 attempt = 0; attempt < 4; ++attempt)
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_file_lock);
        const i32 rc =
            DirSnapshotSlotNext(proc->win32_dirs, static_cast<u32>(core::Process::kWin32DirCap), slot, out_entry);
        sync::SpinLockRelease(proc->win32_file_lock, flags);
        if (rc != kDirSnapshotPeekRefill)
            return rc;
        if (!RefillWindow(proc, slot))
            return -1;
    }
    return -1;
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

void DirSnapshotCloseAll(core::Process* proc)
{
    // Through the locked close, like every other path that empties a slot.
    for (u32 slot = 0; slot < core::Process::kWin32DirCap; ++slot)
        DirSnapshotClose(proc, slot);
}

} // namespace duetos::fs
