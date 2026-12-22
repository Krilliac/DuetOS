#include "fs/mount.h"

#include "core/panic.h"
#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/exfat.h"
#include "fs/ext4.h"
#include "fs/fat32.h"
#include "fs/ntfs.h"
#include "fs/quota_policy.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "net/nfs.h"
#include "net/smb2.h"
#include "sync/spinlock.h"
#include "util/string.h"

namespace duetos::fs
{

namespace
{

constinit sync::SpinLock g_mount_table_lock = {};
constinit MountEntry g_mounts[kMaxMounts] = {};
constinit u32 g_mount_count = 0;
constinit u32 g_mount_seq = 1;

using duetos::core::StrEqual;
using duetos::core::StrLen;

void StrCopyCapped(char* dst, u32 dst_max, const char* src)
{
    if (dst == nullptr || dst_max == 0)
    {
        return;
    }
    u32 i = 0;
    if (src != nullptr)
    {
        for (; src[i] && i + 1 < dst_max; ++i)
        {
            dst[i] = src[i];
        }
    }
    dst[i] = 0;
}

bool ValidMountPoint(const char* p)
{
    if (p == nullptr)
    {
        return false;
    }
    if (p[0] != '/')
    {
        return false;
    }
    const u32 n = StrLen(p);
    if (n < 2 || n >= sizeof(g_mounts[0].mount_point))
    {
        return false;
    }
    return true;
}

} // namespace

const char* FsTypeName(FsType t)
{
    switch (t)
    {
    case FsType::Ramfs:
        return "ramfs";
    case FsType::Fat32:
        return "fat32";
    case FsType::Ext4:
        return "ext4";
    case FsType::Ntfs:
        return "ntfs";
    case FsType::DuetFs:
        return "duetfs";
    case FsType::RamVol:
        return "ramvol";
    case FsType::Exfat:
        return "exfat";
    case FsType::Smb2:
        return "smb2";
    case FsType::Nfs3:
        return "nfs3";
    }
    return "unknown";
}

namespace
{

MountId MountPinnedImpl(const char* mount_point, FsType fs_type, u32 block_handle, u32 expected_block_gen,
                        u64 expected_mount_incarnation, bool force_read_only)
{
    if (!ValidMountPoint(mount_point))
    {
        return kInvalidMountId;
    }
    // The stored key is backend-specific. ramfs/ramvol use the literal 0;
    // FAT32 uses its volume-registry index (where index 0 is valid); exFAT
    // encodes volume index + 1; DuetFS reserves UINT32_MAX for its memory-backed
    // boot volume; the remaining disk backends use opaque block handles (where
    // handle 0 is also valid). Never use truthiness to validate an opaque
    // handle or registry index.
    if (fs_type == FsType::Ramfs || fs_type == FsType::RamVol)
    {
        if (block_handle != 0)
        {
            return kInvalidMountId;
        }
    }
    else if ((fs_type != FsType::DuetFs && block_handle == drivers::storage::kBlockHandleInvalid) ||
             ((fs_type == FsType::Exfat || fs_type == FsType::Smb2 || fs_type == FsType::Nfs3) && block_handle == 0))
    {
        return kInvalidMountId;
    }

    // Perform all potentially blocking backend identity & read-only queries
    // BEFORE acquiring g_mount_table_lock, then publish the completed entry
    // atomically under the lock with in_use stored last.
    bool resolved_read_only = force_read_only;
    u32 pinned_block_gen = expected_block_gen;
    u64 pinned_incarnation = expected_mount_incarnation;
    if (fs_type == FsType::Fat32)
    {
        const fat32::Volume* vol = fat32::Fat32Volume(block_handle);
        if (expected_mount_incarnation != 0u || expected_block_gen != 0u)
        {
            if (vol == nullptr)
                return kInvalidMountId;
            if (expected_mount_incarnation != 0u)
            {
                if (!fat32::Fat32VolumeMatchesIdentity(vol, drivers::storage::kBlockHandleInvalid, expected_block_gen,
                                                       expected_mount_incarnation))
                    return kInvalidMountId;
            }
            else
            {
                const u64 inc = fat32::Fat32VolumeMountIncarnation(vol);
                if (inc == 0u || !fat32::Fat32VolumeMatchesIdentity(vol, drivers::storage::kBlockHandleInvalid,
                                                                    expected_block_gen, inc))
                    return kInvalidMountId;
                pinned_incarnation = inc;
            }
            resolved_read_only = resolved_read_only || fat32::Fat32VolumeIsReadOnly(vol);
        }
        else if (vol != nullptr)
        {
            pinned_incarnation = fat32::Fat32VolumeMountIncarnation(vol);
            resolved_read_only = resolved_read_only || fat32::Fat32VolumeIsReadOnly(vol);
        }
    }
    else if (fs_type == FsType::DuetFs && block_handle != duetfs::kBootHandleSentinel)
    {
        const u32 live_gen = drivers::storage::BlockDeviceGeneration(block_handle);
        if (expected_block_gen != 0u)
        {
            if (!drivers::storage::BlockDeviceIsAlive(block_handle) || live_gen != expected_block_gen)
                return kInvalidMountId;
        }
        else if (drivers::storage::BlockDeviceIsAlive(block_handle) && live_gen != 0u)
        {
            pinned_block_gen = live_gen;
        }
    }
    else if (fs_type == FsType::Ext4)
    {
        const ext4::Volume* vol = ext4::Ext4VolumeByHandle(block_handle);
        if (vol == nullptr || !ext4::Ext4IsWritable(*vol))
        {
            resolved_read_only = true;
        }
    }
    else if (fs_type == FsType::Exfat)
    {
        exfat::VolumeInfo info{};
        if (exfat::ExfatVolumeInfo(block_handle - 1u, expected_mount_incarnation, &info))
        {
            pinned_incarnation = info.epoch;
            resolved_read_only = resolved_read_only || info.read_only;
        }
        else if (expected_mount_incarnation != 0u)
        {
            return kInvalidMountId;
        }
        else
        {
            resolved_read_only = true;
        }
    }
    else if (fs_type == FsType::Smb2)
    {
        bool smb2_ro = false;
        if (net::smb2::Smb2MountReadOnly(block_handle, &smb2_ro) && smb2_ro)
        {
            resolved_read_only = true;
        }
    }
    else if (fs_type == FsType::Nfs3)
    {
        const net::nfs::NfsMountInfo* m = net::nfs::NfsGetMount(block_handle);
        if (m != nullptr && m->read_only)
        {
            resolved_read_only = true;
        }
    }

    MountId assigned = kInvalidMountId;
    u32 seq = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_table_lock);
        // Reject duplicate mount points under the registry lock.
        bool duplicate = false;
        for (u32 i = 0; i < kMaxMounts; ++i)
        {
            if (__atomic_load_n(&g_mounts[i].in_use, __ATOMIC_ACQUIRE) &&
                StrEqual(g_mounts[i].mount_point, mount_point))
            {
                duplicate = true;
                break;
            }
        }
        if (!duplicate)
        {
            for (u32 i = 0; i < kMaxMounts; ++i)
            {
                if (!__atomic_load_n(&g_mounts[i].in_use, __ATOMIC_ACQUIRE))
                {
                    StrCopyCapped(g_mounts[i].mount_point, sizeof(g_mounts[i].mount_point), mount_point);
                    g_mounts[i].fs_type = fs_type;
                    g_mounts[i].block_handle = block_handle;
                    seq = g_mount_seq++;
                    g_mounts[i].mount_seq = seq;
                    if (g_mount_seq == 0u)
                        g_mount_seq = 1u;
                    g_mounts[i].read_only = resolved_read_only;
                    g_mounts[i].expected_block_generation = pinned_block_gen;
                    g_mounts[i].expected_mount_incarnation = pinned_incarnation;
                    __atomic_store_n(&g_mounts[i].in_use, true, __ATOMIC_RELEASE);
                    ++g_mount_count;
                    assigned = i;
                    break;
                }
            }
        }
        sync::SpinLockRelease(g_mount_table_lock, flags);
    }
    if (assigned != kInvalidMountId)
    {
        KLOG_INFO_S("fs/mount", "registered", "mount_point", mount_point);
        // Outside the table lock: the policy reads the RTC, which is slow.
        quota::QuotaPolicyOnMount(mount_point, fs_type, block_handle, seq);
        // An unmount since then may have been reported first, when the policy
        // did not know this mount yet: report it again.
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_table_lock);
        const bool still_mounted =
            __atomic_load_n(&g_mounts[assigned].in_use, __ATOMIC_ACQUIRE) && g_mounts[assigned].mount_seq == seq;
        sync::SpinLockRelease(g_mount_table_lock, flags);
        if (!still_mounted)
            quota::QuotaPolicyOnUmount(mount_point, seq);
    }
    return assigned;
}

} // namespace

MountId VfsMountPinned(const char* mount_point, FsType fs_type, u32 block_handle, u32 expected_block_gen,
                       u64 expected_mount_incarnation)
{
    return MountPinnedImpl(mount_point, fs_type, block_handle, expected_block_gen, expected_mount_incarnation,
                           /*force_read_only=*/false);
}

MountId VfsMount(const char* mount_point, FsType fs_type, u32 block_handle)
{
    return VfsMountPinned(mount_point, fs_type, block_handle, /*expected_block_gen=*/0u,
                          /*expected_mount_incarnation=*/0u);
}

MountId VfsMountReadOnly(const char* mount_point, FsType fs_type, u32 block_handle)
{
    const MountId id = VfsMount(mount_point, fs_type, block_handle);
    if (id != kInvalidMountId)
    {
        g_mounts[id].read_only = true;
    }
    return id;
}

MountId VfsMountForeignFat32ReadOnly(const char* mount_point, u32 block_handle, u32* out_volume_idx)
{
    if (!ValidMountPoint(mount_point) || block_handle == drivers::storage::kBlockHandleInvalid)
    {
        return kInvalidMountId;
    }
    if (VfsMountFind(mount_point) != nullptr)
    {
        return kInvalidMountId;
    }
    // A volume of the disk that was on this handle before does not count: the
    // mount below takes a new slot then, which a failure has to give back.
    const u32 live_generation = drivers::storage::BlockDeviceGeneration(block_handle);
    bool already_mounted_ro = false;
    for (u32 i = 1; i < fat32::kMaxVolumes; ++i)
    {
        const fat32::Volume* existing = fat32::Fat32Volume(i);
        if (existing != nullptr &&
            fat32::Fat32VolumeMatchesIdentity(existing, block_handle, live_generation,
                                              fat32::Fat32VolumeMountIncarnation(existing)) &&
            fat32::Fat32VolumeMountedReadOnly(existing)) // the slot the backend adopts
        {
            already_mounted_ro = true;
            break;
        }
    }
    u32 vol_idx = 0;
    if (!fat32::Fat32MountForeignReadOnly(block_handle, &vol_idx))
    {
        return kInvalidMountId;
    }
    // Invariant: foreign FAT mounts must NEVER occupy slot 0.
    if (vol_idx == 0)
    {
        if (!already_mounted_ro)
        {
            (void)fat32::Fat32ForgetVolumeAt(vol_idx);
        }
        return kInvalidMountId;
    }
    // A probe on another CPU may already have given the slot to another disk.
    const fat32::Volume* const mounted = fat32::Fat32Volume(vol_idx);
    const u64 incarnation = fat32::Fat32VolumeMountIncarnation(mounted);
    if (!fat32::Fat32VolumeMatchesIdentity(mounted, block_handle, /*expected_block_gen=*/0u, incarnation))
    {
        return kInvalidMountId;
    }
    const MountId id = MountPinnedImpl(mount_point, FsType::Fat32, vol_idx, /*expected_block_gen=*/0u, incarnation,
                                       /*force_read_only=*/true);
    if (id == kInvalidMountId)
    {
        if (!already_mounted_ro)
        {
            (void)fat32::Fat32ForgetVolumeAt(vol_idx);
        }
        return kInvalidMountId;
    }
    if (out_volume_idx != nullptr)
    {
        *out_volume_idx = vol_idx;
    }
    return id;
}

MountId VfsMountForeignExfatReadOnly(const char* mount_point, u32 block_handle, u32* out_volume_idx)
{
    if (!ValidMountPoint(mount_point) || block_handle == drivers::storage::kBlockHandleInvalid)
    {
        return kInvalidMountId;
    }
    if (VfsMountFind(mount_point) != nullptr)
    {
        return kInvalidMountId;
    }
    // A volume of the disk that was on this handle before does not count: the
    // mount below takes a new slot then, which a failure has to give back.
    const u32 live_generation = drivers::storage::BlockDeviceGeneration(block_handle);
    bool already_mounted_ro = false;
    for (u32 i = 1u; i < exfat::kMaxVolumes; ++i)
    {
        exfat::VolumeInfo existing{};
        if (exfat::ExfatVolumeInfo(i, 0u, &existing) && existing.block_handle == block_handle &&
            existing.block_generation == live_generation && existing.read_only)
        {
            already_mounted_ro = true;
            break;
        }
    }
    u32 vol_idx = 0;
    if (!exfat::ExfatMountForeignReadOnly(block_handle, &vol_idx))
    {
        return kInvalidMountId;
    }
    // Invariant: foreign exFAT mounts must NEVER occupy slot 0.
    if (vol_idx == 0)
    {
        if (!already_mounted_ro)
        {
            (void)exfat::ExfatForgetVolumeAt(vol_idx);
        }
        return kInvalidMountId;
    }
    // An unmount on another CPU may already have given the slot away again.
    exfat::VolumeInfo mounted{};
    if (!exfat::ExfatVolumeInfo(vol_idx, 0u, &mounted) || mounted.block_handle != block_handle)
    {
        return kInvalidMountId;
    }
    const MountId id = MountPinnedImpl(mount_point, FsType::Exfat, vol_idx + 1u, /*expected_block_gen=*/0u,
                                       mounted.epoch, /*force_read_only=*/true);
    if (id == kInvalidMountId)
    {
        if (!already_mounted_ro)
        {
            (void)exfat::ExfatForgetVolumeAt(vol_idx);
        }
        return kInvalidMountId;
    }
    if (out_volume_idx != nullptr)
    {
        *out_volume_idx = vol_idx;
    }
    return id;
}

MountId VfsMountSmb2Share(const char* mount_point, u32 smb2_handle, bool read_only)
{
    if (!ValidMountPoint(mount_point) || smb2_handle == net::smb2::kSmb2InvalidHandle)
    {
        return kInvalidMountId;
    }
    if (VfsMountFind(mount_point) != nullptr)
    {
        return kInvalidMountId;
    }
    bool smb2_ro = false;
    if (!net::smb2::Smb2MountReadOnly(smb2_handle, &smb2_ro))
    {
        return kInvalidMountId;
    }
    return MountPinnedImpl(mount_point, FsType::Smb2, smb2_handle, /*expected_block_gen=*/0u,
                           /*expected_mount_incarnation=*/0u, read_only || smb2_ro);
}

MountId VfsMountNfsExport(const char* mount_point, u32 nfs_handle, bool read_only)
{
    if (!ValidMountPoint(mount_point) || nfs_handle == net::nfs::kNfsInvalidHandle)
    {
        return kInvalidMountId;
    }
    if (VfsMountFind(mount_point) != nullptr)
    {
        return kInvalidMountId;
    }
    const net::nfs::NfsMountInfo* m = net::nfs::NfsGetMount(nfs_handle);
    if (m == nullptr)
    {
        return kInvalidMountId;
    }
    return MountPinnedImpl(mount_point, FsType::Nfs3, nfs_handle, /*expected_block_gen=*/0u,
                           /*expected_mount_incarnation=*/0u, read_only || m->read_only);
}

bool VfsUmount(MountId id)
{
    if (id >= kMaxMounts)
    {
        return false;
    }
    char mp_copy[sizeof(MountEntry::mount_point)] = {};
    u32 seq = 0;
    bool removed = false;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_table_lock);
        if (__atomic_load_n(&g_mounts[id].in_use, __ATOMIC_ACQUIRE))
        {
            StrCopyCapped(mp_copy, sizeof(mp_copy), g_mounts[id].mount_point);
            seq = g_mounts[id].mount_seq;
            __atomic_store_n(&g_mounts[id].in_use, false, __ATOMIC_RELEASE);
            g_mounts[id] = MountEntry{};
            --g_mount_count;
            removed = true;
        }
        sync::SpinLockRelease(g_mount_table_lock, flags);
    }
    if (removed)
    {
        KLOG_INFO_S("fs/mount", "unregistered", "mount_point", mp_copy);
        quota::QuotaPolicyOnUmount(mp_copy, seq);
    }
    return removed;
}

u32 VfsMountCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_table_lock);
    const u32 count = g_mount_count;
    sync::SpinLockRelease(g_mount_table_lock, flags);
    return count;
}

void VfsMountEnumerate(VfsMountEnumCb cb, void* cookie)
{
    if (cb == nullptr)
    {
        return;
    }
    MountEntry snap[kMaxMounts] = {};
    MountId ids[kMaxMounts] = {};
    u32 count = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_table_lock);
        for (u32 i = 0; i < kMaxMounts; ++i)
        {
            if (__atomic_load_n(&g_mounts[i].in_use, __ATOMIC_ACQUIRE))
            {
                snap[count] = g_mounts[i];
                ids[count] = i;
                ++count;
            }
        }
        sync::SpinLockRelease(g_mount_table_lock, flags);
    }
    for (u32 k = 0; k < count; ++k)
    {
        if (!cb(snap[k], ids[k], cookie))
        {
            break;
        }
    }
}

const MountEntry* VfsMountEntryById(MountId id, u32 expected_mount_seq)
{
    if (id >= kMaxMounts)
    {
        return nullptr;
    }
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_table_lock);
    const MountEntry* res = nullptr;
    if (__atomic_load_n(&g_mounts[id].in_use, __ATOMIC_ACQUIRE) &&
        (expected_mount_seq == 0u || g_mounts[id].mount_seq == expected_mount_seq))
    {
        res = &g_mounts[id];
    }
    sync::SpinLockRelease(g_mount_table_lock, flags);
    return res;
}

const MountEntry* VfsMountFind(const char* mount_point)
{
    if (mount_point == nullptr)
    {
        return nullptr;
    }
    const MountEntry* hit = nullptr;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_table_lock);
    for (u32 i = 0; i < kMaxMounts; ++i)
    {
        if (!__atomic_load_n(&g_mounts[i].in_use, __ATOMIC_ACQUIRE))
        {
            continue;
        }
        if (StrEqual(g_mounts[i].mount_point, mount_point))
        {
            hit = &g_mounts[i];
            break;
        }
    }
    sync::SpinLockRelease(g_mount_table_lock, flags);
    return hit;
}

const MountEntry* VfsMountResolve(const char* path, const char** out_subpath)
{
    if (path == nullptr || path[0] != '/')
    {
        if (out_subpath != nullptr)
        {
            *out_subpath = nullptr;
        }
        return nullptr;
    }
    const u32 path_len = StrLen(path);
    const MountEntry* best = nullptr;
    u32 best_len = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_table_lock);
        for (u32 i = 0; i < kMaxMounts; ++i)
        {
            if (!__atomic_load_n(&g_mounts[i].in_use, __ATOMIC_ACQUIRE))
            {
                continue;
            }
            const char* mp = g_mounts[i].mount_point;
            const u32 mp_len = StrLen(mp);
            if (mp_len == 0 || mp_len > path_len)
            {
                continue;
            }
            // Byte-for-byte prefix match on [0..mp_len).
            bool prefix_ok = true;
            for (u32 k = 0; k < mp_len; ++k)
            {
                if (path[k] != mp[k])
                {
                    prefix_ok = false;
                    break;
                }
            }
            if (!prefix_ok)
            {
                continue;
            }
            // Component boundary: either path ends here, or the next
            // byte is '/'. Otherwise "/disk/0" would falsely match
            // "/disk/01/foo".
            if (path[mp_len] != '\0' && path[mp_len] != '/')
            {
                continue;
            }
            if (mp_len > best_len)
            {
                best = &g_mounts[i];
                best_len = mp_len;
            }
        }
        sync::SpinLockRelease(g_mount_table_lock, flags);
    }
    if (best == nullptr)
    {
        if (out_subpath != nullptr)
        {
            *out_subpath = nullptr;
        }
        return nullptr;
    }
    if (out_subpath != nullptr)
    {
        // The remainder begins where the mount point ended. If the
        // path equals the mount point exactly we hand back "/" so
        // the caller doesn't have to distinguish "" from "/".
        const char* tail = path + best_len;
        *out_subpath = (tail[0] == '\0') ? "/" : tail;
    }
    return best;
}

// =====================================================
// Per-FsType lookup vtable (Stage 6 second slice).
// =====================================================

namespace
{

void ResetVfsNode(VfsNode* out)
{
    if (out == nullptr)
    {
        return;
    }
    auto* raw = reinterpret_cast<u8*>(out);
    for (usize i = 0; i < sizeof(VfsNode); ++i)
    {
        raw[i] = 0;
    }
}

void SetBackendPathCanonical(VfsNode* out, const char* subpath)
{
    if (out == nullptr)
    {
        return;
    }
    if (subpath == nullptr || !VfsJoinSubtreePath("/", subpath, 4096u, out->backend_path, sizeof(out->backend_path)))
    {
        // Fail closed on path overflow or invalid subpath: never silently
        // collapse a deep subdirectory path to volume root "/".
        out->backend_path[0] = '\0';
    }
}

bool CopyBoundedSubpath(const char* src, u64 max_len, char* dst, u64 dst_cap)
{
    if (src == nullptr || max_len == 0 || dst == nullptr || dst_cap < 2)
    {
        return false;
    }
    u64 i = 0;
    while (i < max_len && src[i] != '\0')
    {
        if (i + 1 >= dst_cap)
        {
            dst[0] = '\0';
            return false;
        }
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
    return true;
}

bool Fat32LookupPinned(u32 volume_idx, u32 expected_block_gen, u64 expected_incarnation, const char* subpath,
                       void* out_node)
{
    if (subpath == nullptr || out_node == nullptr)
        return false;
    const auto* v = fat32::Fat32Volume(volume_idx);
    if (v == nullptr)
        return false;
    fat32::DirEntry entry{};
    if (expected_incarnation != 0u || expected_block_gen != 0u)
    {
        const u64 inc = (expected_incarnation != 0u) ? expected_incarnation : fat32::Fat32VolumeMountIncarnation(v);
        fat32::Fat32PinnedVolumeGuard pin(v, drivers::storage::kBlockHandleInvalid, expected_block_gen, inc);
        if (!pin.Valid() || !fat32::Fat32LookupPath(v, subpath, &entry))
            return false;
    }
    else if (!fat32::Fat32LookupPath(v, subpath, &entry))
    {
        return false;
    }
    auto* out = static_cast<VfsNode*>(out_node);
    *out = VfsNode{};
    out->backend = VfsBackend::Fat32;
    out->ramfs = nullptr;
    out->fat32_volume_idx = volume_idx;
    out->fat32_entry = entry;
    out->expected_block_generation = expected_block_gen;
    out->expected_mount_incarnation = expected_incarnation;
    SetBackendPathCanonical(out, subpath);
    return true;
}

bool Fat32Lookup(u32 block_handle, const char* subpath, void* out_node)
{
    return Fat32LookupPinned(block_handle, /*expected_block_gen=*/0u, /*expected_incarnation=*/0u, subpath, out_node);
}

bool Fat32LookupFromNode(const void* root_node_ptr, const char* rel_path, u64 rel_path_max, void* out_node)
{
    if (root_node_ptr == nullptr || rel_path == nullptr || rel_path_max == 0 || out_node == nullptr)
    {
        return false;
    }
    const auto* root = static_cast<const VfsNode*>(root_node_ptr);
    if (root->backend != VfsBackend::Fat32 || (root->fat32_entry.attributes & 0x10) == 0)
    {
        return false;
    }
    if (VfsPathHasTraversal(rel_path, rel_path_max) || !VfsPathComponentsWithinMax(rel_path, rel_path_max))
    {
        return false;
    }
    const auto* v = fat32::Fat32Volume(root->fat32_volume_idx);
    if (v == nullptr)
    {
        return false;
    }
    auto do_lookup = [&]() -> bool
    {
        auto* out = static_cast<VfsNode*>(out_node);
        if (VfsPathIsRootOrDotOnly(rel_path, rel_path_max))
        {
            *out = *root;
            return true;
        }

        // Fast path: when root->backend_path is populated (or root is volume root),
        // strictly join within root's subtree and delegate to Fat32LookupPath.
        const char* base = nullptr;
        if (root->backend_path[0] == '/')
        {
            base = root->backend_path;
        }
        else if (root->fat32_entry.first_cluster == v->root_cluster)
        {
            base = "/";
        }
        if (base != nullptr)
        {
            char joined[sizeof(VfsNode::backend_path)];
            if (!VfsJoinSubtreePath(base, rel_path, rel_path_max, joined, sizeof(joined)))
            {
                return false;
            }
            fat32::DirEntry entry{};
            if (!fat32::Fat32LookupPath(v, joined, &entry))
            {
                return false;
            }
            *out = VfsNode{};
            out->backend = VfsBackend::Fat32;
            out->fat32_volume_idx = root->fat32_volume_idx;
            out->fat32_entry = entry;
            out->expected_block_generation = root->expected_block_generation;
            out->expected_mount_incarnation = root->expected_mount_incarnation;
            StrCopyCapped(out->backend_path, static_cast<u32>(sizeof(out->backend_path)), joined);
            return true;
        }

        // Fallback for synthetic FAT32 directory nodes without backend_path:
        // walk child directories starting strictly at root->fat32_entry.first_cluster.
        char bounded[256];
        if (!CopyBoundedSubpath(rel_path, rel_path_max, bounded, sizeof(bounded)))
        {
            return false;
        }
        fat32::DirEntry cur = root->fat32_entry;
        const char* p = bounded;
        while (*p != '\0')
        {
            char comp[kVfsNameMax + 1];
            u32 ci = 0;
            if (!VfsExtractPathComponent(&p, comp, &ci))
            {
                return false;
            }
            if (ci == 0)
            {
                break;
            }
            if (ci == 1 && comp[0] == '.')
            {
                continue;
            }
            if ((ci == 2 && comp[0] == '.' && comp[1] == '.') || (cur.attributes & 0x10) == 0)
            {
                return false;
            }
            fat32::DirEntry child{};
            if (!fat32::Fat32FindInDirByCluster(v, cur.first_cluster, comp, &child))
            {
                return false;
            }
            cur = child;
        }
        *out = VfsNode{};
        out->backend = VfsBackend::Fat32;
        out->fat32_volume_idx = root->fat32_volume_idx;
        out->fat32_entry = cur;
        out->expected_block_generation = root->expected_block_generation;
        out->expected_mount_incarnation = root->expected_mount_incarnation;
        return true;
    };
    if (root->expected_mount_incarnation != 0u || root->expected_block_generation != 0u)
    {
        const u64 inc = (root->expected_mount_incarnation != 0u) ? root->expected_mount_incarnation
                                                                 : fat32::Fat32VolumeMountIncarnation(v);
        fat32::Fat32PinnedVolumeGuard pin(v, drivers::storage::kBlockHandleInvalid, root->expected_block_generation,
                                          inc);
        if (!pin.Valid())
            return false;
        return do_lookup();
    }
    return do_lookup();
}

constinit VfsBackendOps g_fat32_ops = {&Fat32Lookup, &Fat32LookupFromNode};

// exFAT read-only backend. `block_handle` here is the exFAT VOLUME
// INDEX **plus one** (in spirit, mirrors FAT32's `Fat32Lookup`: the
// registry index, not the raw block-layer handle, drives the lookup —
// see `fat32::Fat32Volume`). The `+1` is NOT something FAT32 needs to
// do, and FAT32's own boot auto-mount loop (`boot_bringup.cpp`) has
// the exact hazard this works around: `VfsMount` rejects a literal
// `block_handle == 0` for every non-Ram backend (see `VfsMount`
// above), which collides with registry index 0 — the always-present
// first volume. Encoding the mount handle as `index + 1` gives 0 an
// unambiguous meaning ("no handle") and keeps index 0 mountable; this
// function is the one place that knows about the offset — everywhere
// else (`VfsNode::exfat_volume_idx`, `ExfatVolumeByIndex`, the
// selftest, shell_fsio.cpp) deals in the true, un-offset registry
// index. See the auto-mount loop in boot_bringup.cpp, which passes
// `i + 1`. Multi-component subdirectory paths (components up to 255
// chars, depth up to `kMaxSubdirDepth`) resolve on disk via
// `exfat::ExfatFindByPath`. The bare mount point resolves to a
// synthetic root-directory DirEntry, mirroring Fat32LookupPath's
// synthetic root (fs/fat32_lookup.cpp). `expected_epoch` is the mount's pin
// (0 = none); the node always carries the epoch it was resolved under, so a
// later read or listing fails once the slot holds another volume.
bool ExfatLookupPinned(u32 block_handle, u64 expected_epoch, const char* subpath, void* out_node)
{
    if (subpath == nullptr || out_node == nullptr || block_handle == 0)
    {
        return false;
    }
    const u32 vol_idx = block_handle - 1;
    exfat::VolumeInfo info{};
    if (!exfat::ExfatVolumeInfo(vol_idx, expected_epoch, &info))
    {
        return false;
    }
    auto* out = static_cast<VfsNode*>(out_node);

    const char* p = subpath;
    while (*p == '/')
    {
        ++p;
    }
    if (*p == '\0')
    {
        // Bare mount point — synthetic root directory (no on-disk
        // dirent backs the root itself, same as FAT32's synthetic root).
        exfat::DirEntry root{};
        root.name[0] = '\0';
        root.attributes = exfat::kAttrDirectory; // FAT-style DIR bit
        root.no_fat_chain = false;
        root.first_cluster = info.first_cluster_of_root;
        root.valid_data_len = 0;
        root.size_bytes = 0;
        *out = VfsNode{};
        out->backend = VfsBackend::Exfat;
        out->ramfs = nullptr;
        out->exfat_volume_idx = vol_idx;
        out->exfat_entry = root;
        out->expected_mount_incarnation = info.epoch;
        SetBackendPathCanonical(out, "/");
        return true;
    }

    exfat::DirEntry entry{};
    if (!exfat::ExfatFindByPathPinned(vol_idx, info.epoch, subpath, &entry))
    {
        return false;
    }
    *out = VfsNode{};
    out->backend = VfsBackend::Exfat;
    out->ramfs = nullptr;
    out->exfat_volume_idx = vol_idx;
    out->exfat_entry = entry;
    out->expected_mount_incarnation = info.epoch;
    SetBackendPathCanonical(out, subpath);
    return true;
}

bool ExfatLookup(u32 block_handle, const char* subpath, void* out_node)
{
    return ExfatLookupPinned(block_handle, 0u, subpath, out_node);
}

bool ExfatLookupFromNode(const void* root_node_ptr, const char* rel_path, u64 rel_path_max, void* out_node)
{
    if (root_node_ptr == nullptr || rel_path == nullptr || rel_path_max == 0 || out_node == nullptr)
    {
        return false;
    }
    const auto* root = static_cast<const VfsNode*>(root_node_ptr);
    if (root->backend != VfsBackend::Exfat || (root->exfat_entry.attributes & exfat::kAttrDirectory) == 0)
    {
        return false;
    }
    if (VfsPathHasTraversal(rel_path, rel_path_max) || !VfsPathComponentsWithinMax(rel_path, rel_path_max))
    {
        return false;
    }
    const u64 epoch = root->expected_mount_incarnation;
    exfat::VolumeInfo info{};
    if (epoch == 0u || !exfat::ExfatVolumeInfo(root->exfat_volume_idx, epoch, &info))
    {
        return false;
    }
    auto* out = static_cast<VfsNode*>(out_node);
    if (VfsPathIsRootOrDotOnly(rel_path, rel_path_max))
    {
        *out = *root;
        return true;
    }
    const char* base = nullptr;
    if (root->backend_path[0] == '/')
    {
        base = root->backend_path;
    }
    else if (root->exfat_entry.first_cluster == info.first_cluster_of_root)
    {
        base = "/";
    }
    if (base == nullptr)
    {
        return false;
    }
    char joined[sizeof(VfsNode::backend_path)];
    if (!VfsJoinSubtreePath(base, rel_path, rel_path_max, joined, sizeof(joined)))
    {
        return false;
    }
    exfat::DirEntry entry{};
    if (!exfat::ExfatFindByPathPinned(root->exfat_volume_idx, epoch, joined, &entry))
    {
        return false;
    }
    *out = VfsNode{};
    out->backend = VfsBackend::Exfat;
    out->exfat_volume_idx = root->exfat_volume_idx;
    out->exfat_entry = entry;
    out->expected_mount_incarnation = epoch;
    StrCopyCapped(out->backend_path, static_cast<u32>(sizeof(out->backend_path)), joined);
    return true;
}

constinit VfsBackendOps g_exfat_ops = {&ExfatLookup, &ExfatLookupFromNode};

bool DuetFsLookupPinned(u32 block_handle, u32 expected_block_gen, const char* subpath, void* out_node)
{
    if (subpath == nullptr || out_node == nullptr)
    {
        return false;
    }
    const auto dev = duetos::fs::duetfs::DeviceForMountHandleForGeneration(block_handle, expected_block_gen);
    if (dev.read == nullptr)
    {
        return false;
    }
    duetos::fs::duetfs::LookupResult res{};
    usize n = 0;
    while (subpath[n] != '\0')
    {
        ++n;
    }
    const u32 status = duetfs_lookup(&dev, reinterpret_cast<const u8*>(subpath), n + 1, &res);
    if (status != duetos::fs::duetfs::kStatusOk)
    {
        return false;
    }
    auto* out = static_cast<VfsNode*>(out_node);
    *out = VfsNode{};
    out->backend = VfsBackend::DuetFs;
    out->ramfs = nullptr;
    out->fat32_volume_idx = 0;
    out->duetfs_block_handle = block_handle;
    out->duetfs_node_id = res.node_id;
    out->duetfs_kind = res.kind;
    out->duetfs_size_bytes = res.size_bytes;
    out->duetfs_child_count = res.child_count;
    out->duetfs_mode = res.mode;
    out->duetfs_mode_known = true;
    out->expected_block_generation = expected_block_gen;
    SetBackendPathCanonical(out, subpath);
    return true;
}

bool DuetFsLookup(u32 block_handle, const char* subpath, void* out_node)
{
    return DuetFsLookupPinned(block_handle, /*expected_block_gen=*/0u, subpath, out_node);
}

bool DuetFsLookupFromNode(const void* root_node_ptr, const char* rel_path, u64 rel_path_max, void* out_node)
{
    if (root_node_ptr == nullptr || rel_path == nullptr || rel_path_max == 0 || out_node == nullptr)
    {
        return false;
    }
    const auto* root = static_cast<const VfsNode*>(root_node_ptr);
    if (root->backend != VfsBackend::DuetFs || root->duetfs_kind != duetfs::kKindDir)
    {
        return false;
    }
    if (VfsPathHasTraversal(rel_path, rel_path_max) || !VfsPathComponentsWithinMax(rel_path, rel_path_max))
    {
        return false;
    }
    const auto dev =
        duetfs::DeviceForMountHandleForGeneration(root->duetfs_block_handle, root->expected_block_generation);
    if (dev.read == nullptr)
    {
        return false;
    }
    auto* out = static_cast<VfsNode*>(out_node);
    if (VfsPathIsRootOrDotOnly(rel_path, rel_path_max))
    {
        *out = *root;
        // The root node may be a long-lived copy (a process's jail root);
        // its mode snapshot can predate a chmod, so readers re-read it.
        out->duetfs_mode_known = false;
        return true;
    }

    const char* base = nullptr;
    if (root->backend_path[0] == '/')
    {
        base = root->backend_path;
    }
    else if (root->duetfs_node_id == duetfs::kRootNodeId)
    {
        base = "/";
    }

    char joined[sizeof(VfsNode::backend_path)];
    joined[0] = '\0';
    if (base != nullptr && !VfsJoinSubtreePath(base, rel_path, rel_path_max, joined, sizeof(joined)))
    {
        return false;
    }

    // Fast path for volume root (e.g. DuetFS root-boot global pivot):
    // full duetfs_lookup directly from root inode 0.
    if (root->duetfs_node_id == duetfs::kRootNodeId && base != nullptr && base[0] == '/' && base[1] == '\0')
    {
        duetfs::LookupResult res{};
        const usize n = static_cast<usize>(StrLen(joined));
        if (duetfs_lookup(&dev, reinterpret_cast<const u8*>(joined), n + 1, &res) != duetfs::kStatusOk)
        {
            return false;
        }
        *out = VfsNode{};
        out->backend = VfsBackend::DuetFs;
        out->duetfs_block_handle = root->duetfs_block_handle;
        out->duetfs_node_id = res.node_id;
        out->duetfs_kind = res.kind;
        out->duetfs_size_bytes = res.size_bytes;
        out->duetfs_child_count = res.child_count;
        out->duetfs_mode = res.mode;
        out->duetfs_mode_known = true;
        out->expected_block_generation = root->expected_block_generation;
        StrCopyCapped(out->backend_path, static_cast<u32>(sizeof(out->backend_path)), joined);
        return true;
    }

    // Subtree-jailed walk starting strictly at root->duetfs_node_id via
    // duetfs_readdir. Walking directory-by-directory guarantees no intermediate
    // symlink can escape above root->duetfs_node_id.
    char bounded[256];
    if (!CopyBoundedSubpath(rel_path, rel_path_max, bounded, sizeof(bounded)))
    {
        return false;
    }

    u32 cur_id = root->duetfs_node_id;
    u32 cur_kind = root->duetfs_kind;
    u32 cur_size = root->duetfs_size_bytes;
    u32 cur_children = root->duetfs_child_count;
    u32 cur_mode = 0;
    bool cur_mode_known = false;
    const char* p = bounded;
    duetfs::DirEntry batch[8];
    while (*p != '\0')
    {
        char comp[kVfsNameMax + 1];
        u32 ci = 0;
        if (!VfsExtractPathComponent(&p, comp, &ci))
        {
            return false;
        }
        if (ci == 0)
        {
            break;
        }
        if (ci == 1 && comp[0] == '.')
        {
            continue;
        }
        if ((ci == 2 && comp[0] == '.' && comp[1] == '.') || cur_kind != duetfs::kKindDir)
        {
            return false;
        }

        bool found = false;
        u32 start_idx = 0;
        for (u32 iter = 0; iter < 512u && !found; ++iter)
        {
            usize got = 0;
            if (duetfs_readdir(&dev, cur_id, start_idx, batch, sizeof(batch) / sizeof(batch[0]), &got) !=
                duetfs::kStatusOk)
            {
                return false;
            }
            if (got == 0)
            {
                break;
            }
            for (usize bi = 0; bi < got; ++bi)
            {
                if (batch[bi].name_len == ci)
                {
                    bool eq = true;
                    for (u32 k = 0; k < ci; ++k)
                    {
                        if (static_cast<char>(batch[bi].name[k]) != comp[k])
                        {
                            eq = false;
                            break;
                        }
                    }
                    if (eq)
                    {
                        cur_id = batch[bi].node_id;
                        cur_kind = batch[bi].kind;
                        cur_size = batch[bi].size_bytes;
                        cur_children = 0;
                        cur_mode_known = false; // readdir carries no mode
                        found = true;
                        break;
                    }
                }
            }
            start_idx += static_cast<u32>(got);
        }
        if (!found)
        {
            return false;
        }
    }

    // Refresh child_count (and take the mode) for directory leaves when the
    // joined path is available. File leaves leave the mode unknown rather
    // than add a lookup to every open; a stat then reads it by node id.
    if (cur_kind == duetfs::kKindDir && joined[0] == '/')
    {
        duetfs::LookupResult res{};
        const usize n = static_cast<usize>(StrLen(joined));
        if (duetfs_lookup(&dev, reinterpret_cast<const u8*>(joined), n + 1, &res) == duetfs::kStatusOk &&
            res.node_id == cur_id)
        {
            cur_children = res.child_count;
            cur_mode = res.mode;
            cur_mode_known = true;
        }
    }

    *out = VfsNode{};
    out->backend = VfsBackend::DuetFs;
    out->duetfs_block_handle = root->duetfs_block_handle;
    out->duetfs_node_id = cur_id;
    out->duetfs_kind = cur_kind;
    out->duetfs_size_bytes = cur_size;
    out->duetfs_child_count = cur_children;
    out->duetfs_mode = cur_mode;
    out->duetfs_mode_known = cur_mode_known;
    out->expected_block_generation = root->expected_block_generation;
    if (joined[0] == '/')
    {
        StrCopyCapped(out->backend_path, static_cast<u32>(sizeof(out->backend_path)), joined);
    }
    return true;
}

constinit VfsBackendOps g_duetfs_ops = {&DuetFsLookup, &DuetFsLookupFromNode};

// RamVol lookup backend. `VfsResolve` handles arbitrary RamVol mount points
// (`/run`, `/tmp`, ...) directly with the matched mount prefix; this vtable
// entry provides the `/run` default lookup and subtree-rooted lookup via
// `RamVolLookupFromNode`.
bool RamVolLookup(u32 block_handle, const char* subpath, void* out_node)
{
    (void)block_handle; // synth backend — no block device
    if (subpath == nullptr || out_node == nullptr)
    {
        return false;
    }
    char abspath[sizeof(VfsNode::ramvol_path)];
    if (!VfsJoinSubtreePath("/run", subpath, 4096u, abspath, sizeof(abspath)))
    {
        return false;
    }
    if (!duetos::fs::RamVolStat(abspath, nullptr, nullptr, nullptr))
    {
        return false;
    }
    auto* out = static_cast<VfsNode*>(out_node);
    *out = VfsNode{};
    out->backend = VfsBackend::RamVol;
    out->ramfs = nullptr;
    out->fat32_volume_idx = 0;
    StrCopyCapped(out->ramvol_path, static_cast<u32>(sizeof(out->ramvol_path)), abspath);
    StrCopyCapped(out->backend_path, static_cast<u32>(sizeof(out->backend_path)), abspath);
    return true;
}

bool RamVolLookupFromNode(const void* root_node_ptr, const char* rel_path, u64 rel_path_max, void* out_node)
{
    if (root_node_ptr == nullptr || rel_path == nullptr || rel_path_max == 0 || out_node == nullptr)
    {
        return false;
    }
    const auto* root = static_cast<const VfsNode*>(root_node_ptr);
    if (root->backend != VfsBackend::RamVol || root->ramvol_path[0] != '/')
    {
        return false;
    }
    bool root_is_dir = false;
    if (!duetos::fs::RamVolStat(root->ramvol_path, nullptr, &root_is_dir, nullptr) || !root_is_dir)
    {
        return false;
    }
    char joined[sizeof(VfsNode::ramvol_path)];
    if (!VfsJoinSubtreePath(root->ramvol_path, rel_path, rel_path_max, joined, sizeof(joined)))
    {
        return false;
    }
    if (!duetos::fs::RamVolStat(joined, nullptr, nullptr, nullptr))
    {
        return false;
    }
    auto* out = static_cast<VfsNode*>(out_node);
    *out = VfsNode{};
    out->backend = VfsBackend::RamVol;
    StrCopyCapped(out->ramvol_path, static_cast<u32>(sizeof(out->ramvol_path)), joined);
    StrCopyCapped(out->backend_path, static_cast<u32>(sizeof(out->backend_path)), joined);
    return true;
}

constinit VfsBackendOps g_ramvol_ops = {&RamVolLookup, &RamVolLookupFromNode};

// ext4 VFS lookup backend. Resolves a (possibly multi-component) path
// under the ext4 root by walking one directory at a time: read the root
// inode, find the next component in it via `Ext4FindInDir` (supporting
// both linear directories and HTree `EXT4_INDEX_FL` `dx_root`/`dx_node`
// hashed directories with Legacy/Half-MD4/TEA hashes and collision
// continuation chains), descend into the child inode if it is a
// directory, and repeat. `subpath` arrives volume-relative with a
// leading '/'. A successful resolve leaves an `Ext4`-tagged VfsNode
// carrying the mount block_handle + on-disk inode number (a stable
// handle) plus a size / is-dir snapshot; reads re-derive the InodeInfo
// via Ext4ReadInode then stream through Ext4ReadFile (see
// shell_fsio.cpp). Lookups read fresh on-disk state so newly created
// files/directories on ownership-gated writable ext4 volumes are
// immediately visible.
//
// Remaining limits: path components up to `kVfsNameMax` (255) bytes are
// accepted by the VFS mount layer; symlinks are not auto-followed during
// lookup.
bool Ext4LookupFromInode(u32 block_handle, u32 start_inode, const char* base_path, const char* rel_path,
                         u64 rel_path_max, VfsNode* out)
{
    if (rel_path == nullptr || rel_path_max == 0 || out == nullptr)
    {
        return false;
    }
    if (VfsPathHasTraversal(rel_path, rel_path_max) || !VfsPathComponentsWithinMax(rel_path, rel_path_max))
    {
        return false;
    }
    const ext4::Volume* v = ext4::Ext4VolumeByHandle(block_handle);
    if (v == nullptr)
    {
        return false;
    }
    // Before the first read: when another disk comes into the slot meanwhile,
    // the node keeps the old one's generation and its reader refuses it.
    const u32 generation = v->block_generation;

    constexpr u32 kExt4RootInode = 2u;
    const char* eff_base =
        (base_path != nullptr && base_path[0] == '/') ? base_path : ((start_inode == kExt4RootInode) ? "/" : nullptr);
    if (eff_base == nullptr)
    {
        return false;
    }
    char joined[sizeof(VfsNode::backend_path)];
    if (!VfsJoinSubtreePath(eff_base, rel_path, rel_path_max, joined, sizeof(joined)))
    {
        return false;
    }

    ext4::InodeInfo dir{};
    if (!ext4::Ext4ReadInode(*v, start_inode, &dir) || (dir.mode & ext4::kInodeModeMask) != ext4::kInodeModeDir)
    {
        return false;
    }

    if (VfsPathIsRootOrDotOnly(rel_path, rel_path_max))
    {
        ResetVfsNode(out);
        out->backend = VfsBackend::Ext4;
        out->ext4_block_handle = block_handle;
        out->ext4_inode = start_inode;
        out->expected_block_generation = generation;
        out->ext4_size_bytes = 0;
        out->ext4_is_dir = true;
        StrCopyCapped(out->backend_path, static_cast<u32>(sizeof(out->backend_path)), joined);
        return true;
    }

    char bounded[256];
    if (!CopyBoundedSubpath(rel_path, rel_path_max, bounded, sizeof(bounded)))
    {
        return false;
    }

    const char* p = bounded;
    ext4::Ext4DirEntry entry{};
    bool walked = false;
    while (*p != '\0')
    {
        char comp[kVfsNameMax + 1];
        u32 ci = 0;
        if (!VfsExtractPathComponent(&p, comp, &ci))
        {
            return false;
        }
        if (ci == 0)
        {
            break;
        }
        if (ci == 1 && comp[0] == '.')
        {
            continue;
        }
        if (ci == 2 && comp[0] == '.' && comp[1] == '.')
        {
            return false;
        }
        if (!ext4::Ext4FindInDir(*v, dir, comp, &entry))
        {
            return false;
        }
        walked = true;
        if (*p != '\0')
        {
            if (entry.file_type != ext4::kFileTypeDir && entry.file_type != ext4::kFileTypeUnknown)
            {
                return false;
            }
            if (!ext4::Ext4ReadInode(*v, entry.inode, &dir))
            {
                return false;
            }
            if ((dir.mode & ext4::kInodeModeMask) != ext4::kInodeModeDir)
            {
                return false;
            }
        }
    }

    if (!walked)
    {
        ResetVfsNode(out);
        out->backend = VfsBackend::Ext4;
        out->ext4_block_handle = block_handle;
        out->ext4_inode = start_inode;
        out->expected_block_generation = generation;
        out->ext4_size_bytes = 0;
        out->ext4_is_dir = true;
        StrCopyCapped(out->backend_path, static_cast<u32>(sizeof(out->backend_path)), joined);
        return true;
    }

    bool is_dir = (entry.file_type == ext4::kFileTypeDir);
    u64 size = 0;
    ext4::InodeInfo info{};
    if (ext4::Ext4ReadInode(*v, entry.inode, &info))
    {
        is_dir = ((info.mode & ext4::kInodeModeMask) == ext4::kInodeModeDir);
        if (!is_dir)
        {
            size = info.size_bytes;
        }
    }
    ResetVfsNode(out);
    out->backend = VfsBackend::Ext4;
    out->ext4_block_handle = block_handle;
    out->ext4_inode = entry.inode;
    out->expected_block_generation = generation;
    out->ext4_size_bytes = size;
    out->ext4_is_dir = is_dir;
    StrCopyCapped(out->backend_path, static_cast<u32>(sizeof(out->backend_path)), joined);
    return true;
}

bool Ext4Lookup(u32 block_handle, const char* subpath, void* out_node)
{
    if (subpath == nullptr || out_node == nullptr)
    {
        return false;
    }
    // Preserve strict rejection of `.` and `..` components on direct mount lookups.
    const char* scan = subpath;
    while (*scan != '\0')
    {
        char comp[kVfsNameMax + 1];
        u32 ci = 0;
        if (!VfsExtractPathComponent(&scan, comp, &ci))
        {
            return false;
        }
        if (ci == 0)
        {
            break;
        }
        if (comp[0] == '.' && (comp[1] == '\0' || (comp[1] == '.' && comp[2] == '\0')))
        {
            return false;
        }
    }
    return Ext4LookupFromInode(block_handle, 2u, "/", subpath, 4096u, static_cast<VfsNode*>(out_node));
}

bool Ext4LookupFromNode(const void* root_node_ptr, const char* rel_path, u64 rel_path_max, void* out_node)
{
    if (root_node_ptr == nullptr || rel_path == nullptr || rel_path_max == 0 || out_node == nullptr)
    {
        return false;
    }
    const auto* root = static_cast<const VfsNode*>(root_node_ptr);
    if (root->backend != VfsBackend::Ext4 || !root->ext4_is_dir || root->ext4_inode == 0)
    {
        return false;
    }
    const u32 generation = root->expected_block_generation;
    auto* out = static_cast<VfsNode*>(out_node);
    if (!Ext4LookupFromInode(root->ext4_block_handle, root->ext4_inode, root->backend_path, rel_path, rel_path_max,
                             out))
    {
        return false;
    }
    // The start inode is one of the root's disk, whatever the slot holds now.
    out->expected_block_generation = generation;
    return true;
}

constinit VfsBackendOps g_ext4_ops = {&Ext4Lookup, &Ext4LookupFromNode};

// NTFS VFS lookup backend. Resolves `/` or multi-component paths via
// `ntfs::NtfsLookupPath` (fresh read through MFT records + `$I30`
// B-tree/INDX blocks) and snapshots `$DATA` size via `NtfsReadMftRecord`
// + `NtfsResolveData` so lookups stay coherent immediately after scoped
// NTFS writes (`fs/ntfs_write.cpp`) on DuetOS-owned volumes. Foreign
// NTFS partitions remain strictly read-only (`NtfsVolumeIsWritable`).
// Enforces the POSIX `kVfsNameMax` (255-byte) component cap at the VFS
// mount boundary before delegating to the NTFS path walker.
u64 ResolveNtfsNodeSize(const ntfs::Volume& v, u64 mft_reference)
{
    if (v.mft_record_size == 0 || v.mft_record_size > ntfs::kMaxMftRecordSize)
    {
        return 0;
    }
    auto* rec = static_cast<u8*>(mm::KMalloc(v.mft_record_size));
    if (rec == nullptr)
    {
        return 0;
    }
    u64 size = 0;
    if (ntfs::NtfsReadMftRecord(v, mft_reference, rec))
    {
        ntfs::DataLocation data{};
        if (ntfs::NtfsResolveData(v, rec, &data) && data.valid)
        {
            size = data.size_bytes;
        }
    }
    mm::KFree(rec);
    return size;
}

bool NtfsLookup(u32 block_handle, const char* subpath, void* out_node)
{
    if (subpath == nullptr || out_node == nullptr)
    {
        return false;
    }
    if (!VfsPathComponentsWithinMax(subpath, 4096u))
    {
        return false;
    }
    const ntfs::Volume* v = ntfs::NtfsVolumeByHandle(block_handle);
    if (v == nullptr)
    {
        return false;
    }
    auto* out = static_cast<VfsNode*>(out_node);
    const u32 generation = v->block_generation; // before the first read, as in Ext4LookupFromInode

    ntfs::DirEntry entry{};
    if (!ntfs::NtfsLookupPath(*v, subpath, &entry))
    {
        return false;
    }

    const u64 size = entry.is_directory ? 0 : ResolveNtfsNodeSize(*v, entry.mft_reference);
    *out = VfsNode{};
    out->backend = VfsBackend::Ntfs;
    out->ntfs_block_handle = block_handle;
    out->ntfs_mft_reference = entry.mft_reference;
    out->ntfs_sequence = entry.sequence;
    out->ntfs_size_bytes = size;
    out->ntfs_is_dir = entry.is_directory;
    out->expected_block_generation = generation;
    SetBackendPathCanonical(out, subpath);
    return true;
}

bool NtfsLookupFromNode(const void* root_node_ptr, const char* rel_path, u64 rel_path_max, void* out_node)
{
    if (root_node_ptr == nullptr || rel_path == nullptr || rel_path_max == 0 || out_node == nullptr)
    {
        return false;
    }
    const auto* root = static_cast<const VfsNode*>(root_node_ptr);
    if (root->backend != VfsBackend::Ntfs || !root->ntfs_is_dir)
    {
        return false;
    }
    if (VfsPathHasTraversal(rel_path, rel_path_max) || !VfsPathComponentsWithinMax(rel_path, rel_path_max))
    {
        return false;
    }
    const ntfs::Volume* v = ntfs::NtfsVolumeByHandle(root->ntfs_block_handle);
    if (v == nullptr)
    {
        return false;
    }
    const char* eff_base = (root->backend_path[0] == '/')
                               ? root->backend_path
                               : ((root->ntfs_mft_reference == ntfs::kMftRecordRoot) ? "/" : nullptr);
    if (eff_base == nullptr)
    {
        return false;
    }
    char joined[sizeof(VfsNode::backend_path)];
    if (!VfsJoinSubtreePath(eff_base, rel_path, rel_path_max, joined, sizeof(joined)))
    {
        return false;
    }
    auto* out = static_cast<VfsNode*>(out_node);
    if (VfsPathIsRootOrDotOnly(rel_path, rel_path_max))
    {
        *out = *root;
        StrCopyCapped(out->backend_path, static_cast<u32>(sizeof(out->backend_path)), joined);
        return true;
    }

    char bounded[256];
    if (!CopyBoundedSubpath(rel_path, rel_path_max, bounded, sizeof(bounded)))
    {
        return false;
    }

    u64 cur_ref = root->ntfs_mft_reference;
    u16 cur_seq = root->ntfs_sequence;
    bool cur_is_dir = true;
    const char* p = bounded;
    while (*p != '\0')
    {
        char comp[kVfsNameMax + 1];
        u32 ci = 0;
        if (!VfsExtractPathComponent(&p, comp, &ci))
        {
            return false;
        }
        if (ci == 0)
        {
            break;
        }
        if (ci == 1 && comp[0] == '.')
        {
            continue;
        }
        if ((ci == 2 && comp[0] == '.' && comp[1] == '.') || !cur_is_dir)
        {
            return false;
        }
        ntfs::DirEntry entry{};
        if (!ntfs::NtfsFindInDir(*v, cur_ref, comp, &entry))
        {
            return false;
        }
        cur_ref = entry.mft_reference;
        cur_seq = entry.sequence;
        cur_is_dir = entry.is_directory;
    }

    const u64 size = cur_is_dir ? 0 : ResolveNtfsNodeSize(*v, cur_ref);
    const u32 generation = root->expected_block_generation; // the start record is one of that disk
    *out = VfsNode{};
    out->backend = VfsBackend::Ntfs;
    out->ntfs_block_handle = root->ntfs_block_handle;
    out->ntfs_mft_reference = cur_ref;
    out->ntfs_sequence = cur_seq;
    out->ntfs_size_bytes = size;
    out->ntfs_is_dir = cur_is_dir;
    out->expected_block_generation = generation;
    StrCopyCapped(out->backend_path, static_cast<u32>(sizeof(out->backend_path)), joined);
    return true;
}

constinit VfsBackendOps g_ntfs_ops = {&NtfsLookup, &NtfsLookupFromNode};

bool Smb2Lookup(u32 block_handle, const char* subpath, void* out_node)
{
    if (subpath == nullptr || out_node == nullptr || block_handle == net::smb2::kSmb2InvalidHandle)
    {
        return false;
    }
    if (!VfsPathComponentsWithinMax(subpath, 4096u))
    {
        return false;
    }
    bool smb2_ro = false;
    if (!net::smb2::Smb2MountReadOnly(block_handle, &smb2_ro))
    {
        return false;
    }
    net::smb2::Smb2DirEntry entry{};
    if (!net::smb2::Smb2StatPath(block_handle, subpath, &entry))
    {
        return false;
    }
    auto* out = static_cast<VfsNode*>(out_node);
    ResetVfsNode(out);
    out->backend = VfsBackend::Smb2;
    out->smb2_mount_handle = block_handle;
    out->smb2_size_bytes = entry.size_bytes;
    out->smb2_is_dir = entry.is_dir;
    out->smb2_read_only = smb2_ro;
    SetBackendPathCanonical(out, subpath);
    if (out->backend_path[0] != '/')
    {
        ResetVfsNode(out);
        return false;
    }
    return true;
}

bool Smb2LookupFromNode(const void* root_node_ptr, const char* rel_path, u64 rel_path_max, void* out_node)
{
    if (root_node_ptr == nullptr || rel_path == nullptr || rel_path_max == 0 || out_node == nullptr)
    {
        return false;
    }
    const auto* root = static_cast<const VfsNode*>(root_node_ptr);
    if (root->backend != VfsBackend::Smb2 || !root->smb2_is_dir ||
        root->smb2_mount_handle == net::smb2::kSmb2InvalidHandle || root->backend_path[0] != '/')
    {
        return false;
    }
    if (VfsPathHasTraversal(rel_path, rel_path_max) || !VfsPathComponentsWithinMax(rel_path, rel_path_max))
    {
        return false;
    }
    bool smb2_ro = false;
    if (!net::smb2::Smb2MountReadOnly(root->smb2_mount_handle, &smb2_ro))
    {
        return false;
    }
    char joined[sizeof(VfsNode::backend_path)];
    if (!VfsJoinSubtreePath(root->backend_path, rel_path, rel_path_max, joined, sizeof(joined)) || joined[0] != '/')
    {
        return false;
    }
    net::smb2::Smb2DirEntry entry{};
    if (!net::smb2::Smb2StatPath(root->smb2_mount_handle, joined, &entry))
    {
        return false;
    }
    auto* out = static_cast<VfsNode*>(out_node);
    ResetVfsNode(out);
    out->backend = VfsBackend::Smb2;
    out->smb2_mount_handle = root->smb2_mount_handle;
    out->smb2_size_bytes = entry.size_bytes;
    out->smb2_is_dir = entry.is_dir;
    out->smb2_read_only = root->smb2_read_only || smb2_ro;
    StrCopyCapped(out->backend_path, static_cast<u32>(sizeof(out->backend_path)), joined);
    return true;
}

constinit VfsBackendOps g_smb2_ops = {&Smb2Lookup, &Smb2LookupFromNode};

bool Nfs3Lookup(u32 block_handle, const char* subpath, void* out_node)
{
    if (subpath == nullptr || out_node == nullptr || block_handle == net::nfs::kNfsInvalidHandle)
    {
        return false;
    }
    if (!VfsPathComponentsWithinMax(subpath, 4096u))
    {
        return false;
    }
    const net::nfs::NfsMountInfo* m = net::nfs::NfsGetMount(block_handle);
    if (m == nullptr)
    {
        return false;
    }
    net::nfs::NfsDirEntry entry{};
    if (!net::nfs::NfsStatPath(block_handle, subpath, &entry))
    {
        return false;
    }
    auto* out = static_cast<VfsNode*>(out_node);
    ResetVfsNode(out);
    out->backend = VfsBackend::Nfs3;
    out->nfs_mount_handle = block_handle;
    out->nfs_size_bytes = entry.size_bytes;
    out->nfs_is_dir = entry.is_dir;
    out->nfs_read_only = m->read_only;
    SetBackendPathCanonical(out, subpath);
    if (out->backend_path[0] != '/')
    {
        ResetVfsNode(out);
        return false;
    }
    return true;
}

bool Nfs3LookupFromNode(const void* root_node_ptr, const char* rel_path, u64 rel_path_max, void* out_node)
{
    if (root_node_ptr == nullptr || rel_path == nullptr || rel_path_max == 0 || out_node == nullptr)
    {
        return false;
    }
    const auto* root = static_cast<const VfsNode*>(root_node_ptr);
    if (root->backend != VfsBackend::Nfs3 || !root->nfs_is_dir ||
        root->nfs_mount_handle == net::nfs::kNfsInvalidHandle || root->backend_path[0] != '/')
    {
        return false;
    }
    if (VfsPathHasTraversal(rel_path, rel_path_max) || !VfsPathComponentsWithinMax(rel_path, rel_path_max))
    {
        return false;
    }
    const net::nfs::NfsMountInfo* m = net::nfs::NfsGetMount(root->nfs_mount_handle);
    if (m == nullptr)
    {
        return false;
    }
    char joined[sizeof(VfsNode::backend_path)];
    if (!VfsJoinSubtreePath(root->backend_path, rel_path, rel_path_max, joined, sizeof(joined)) || joined[0] != '/')
    {
        return false;
    }
    net::nfs::NfsDirEntry entry{};
    if (!net::nfs::NfsStatPath(root->nfs_mount_handle, joined, &entry))
    {
        return false;
    }
    auto* out = static_cast<VfsNode*>(out_node);
    ResetVfsNode(out);
    out->backend = VfsBackend::Nfs3;
    out->nfs_mount_handle = root->nfs_mount_handle;
    out->nfs_size_bytes = entry.size_bytes;
    out->nfs_is_dir = entry.is_dir;
    out->nfs_read_only = root->nfs_read_only || m->read_only;
    StrCopyCapped(out->backend_path, static_cast<u32>(sizeof(out->backend_path)), joined);
    return true;
}

constinit VfsBackendOps g_nfs3_ops = {&Nfs3Lookup, &Nfs3LookupFromNode};

} // namespace

bool VfsMountLookupEntry(const MountEntry& me, const char* subpath, void* out_node)
{
    if (subpath == nullptr || out_node == nullptr)
        return false;
    if (me.fs_type == FsType::Fat32)
    {
        return Fat32LookupPinned(me.block_handle, me.expected_block_generation, me.expected_mount_incarnation, subpath,
                                 out_node);
    }
    if (me.fs_type == FsType::DuetFs)
    {
        return DuetFsLookupPinned(me.block_handle, me.expected_block_generation, subpath, out_node);
    }
    if (me.fs_type == FsType::Exfat)
    {
        return ExfatLookupPinned(me.block_handle, me.expected_mount_incarnation, subpath, out_node);
    }
    const VfsBackendOps* ops = VfsBackendForFsType(me.fs_type);
    if (ops == nullptr || ops->lookup == nullptr)
        return false;
    return ops->lookup(me.block_handle, subpath, out_node);
}

const VfsBackendOps* VfsBackendForFsType(FsType t)
{
    switch (t)
    {
    case FsType::Fat32:
        return &g_fat32_ops;
    case FsType::DuetFs:
        return &g_duetfs_ops;
    case FsType::RamVol:
        return &g_ramvol_ops;
    case FsType::Ext4:
        // ext4 VFS backend registered; `Ext4Lookup` resolves single- and
        // multi-component paths across both linear and HTree (`EXT4_INDEX_FL`)
        // directories into `VfsBackend::Ext4` nodes, coherent with both
        // read-only foreign ext4 interop and ownership-gated writable DuetOS
        // ext4 volumes. Boot path exercises all three via `Ext4SelfTest`.
        return &g_ext4_ops;
    case FsType::Ntfs:
        // NTFS backend registered; `NtfsLookup` resolves multi-component
        // paths into `VfsBackend::Ntfs` nodes coherent with both read-only
        // foreign NTFS interop and ownership-gated writable DuetOS NTFS
        // volumes (`fs/ntfs_write.cpp`). Boot path exercises both via
        // `NtfsSelfTest`.
        return &g_ntfs_ops;
    case FsType::Exfat:
        // Read-only VFS backend with multi-component subdirectory resolution
        // (`ExfatFindByPath`). The mutation API (ExfatWriteInPlace /
        // ExfatMkdir / Exfat*AtPath / Exfat*InRoot) exists in fs/exfat.cpp
        // but is deliberately NOT reachable through this vtable —
        // VfsBackendLookupFn has no write arm.
        return &g_exfat_ops;
    case FsType::Smb2:
        // SMB2/SMB3 network share backend (`net::smb2::*`).
        return &g_smb2_ops;
    case FsType::Nfs3:
        // ONC-RPC v2 / NFSv3 network export backend (`net::nfs::*`).
        return &g_nfs3_ops;
    case FsType::Ramfs:
    default:
        return nullptr;
    }
}

void VfsMountSelfTest()
{
    const u32 baseline = g_mount_count;
    // Round-trip: register, find, enumerate, unmount.
    const MountId a = VfsMount("/mnt/selftest-a", FsType::Fat32, 7);
    if (a == kInvalidMountId)
    {
        core::Panic("fs/mount", "self-test: register a failed");
    }
    if (g_mount_count != baseline + 1)
    {
        core::Panic("fs/mount", "self-test: count didn't advance after add");
    }
    const MountEntry* hit = VfsMountFind("/mnt/selftest-a");
    if (hit == nullptr || hit->fs_type != FsType::Fat32 || hit->block_handle != 7)
    {
        core::Panic("fs/mount", "self-test: find returned wrong entry");
    }
    // Reject duplicates.
    if (VfsMount("/mnt/selftest-a", FsType::Ext4, 9) != kInvalidMountId)
    {
        core::Panic("fs/mount", "self-test: duplicate mount accepted");
    }
    // Reject ramfs with a non-zero block handle.
    if (VfsMount("/mnt/selftest-bad", FsType::Ramfs, 1) != kInvalidMountId)
    {
        core::Panic("fs/mount", "self-test: ramfs+block_handle accepted");
    }
    // FAT32's backend key is a volume index, so the first volume (index 0)
    // must be mountable. This is also the key used by the /disk/0 auto-mount.
    const MountId zero = VfsMount("/mnt/selftest-zero", FsType::Fat32, 0);
    if (zero == kInvalidMountId)
    {
        core::Panic("fs/mount", "self-test: FAT32 volume index 0 rejected");
    }
    if (!VfsUmount(zero))
    {
        core::Panic("fs/mount", "self-test: FAT32 volume index 0 unmount failed");
    }
    // The all-ones sentinel is invalid for both registry indices and opaque
    // block handles.
    if (VfsMount("/mnt/selftest-bad2", FsType::Fat32, drivers::storage::kBlockHandleInvalid) != kInvalidMountId)
    {
        core::Panic("fs/mount", "self-test: invalid backend handle accepted");
    }
    // DuetFS deliberately reserves the same all-ones value for its in-memory
    // boot volume. Pin that backend-specific exception before DuetFsBoot uses
    // it for /duetfs.
    const MountId duetfs_boot = VfsMount("/mnt/selftest-duetfs", FsType::DuetFs, drivers::storage::kBlockHandleInvalid);
    if (duetfs_boot == kInvalidMountId || !VfsUmount(duetfs_boot))
    {
        core::Panic("fs/mount", "self-test: DuetFS boot sentinel rejected");
    }
    // Reject malformed mount points.
    if (VfsMount("not-absolute", FsType::Fat32, 1) != kInvalidMountId)
    {
        core::Panic("fs/mount", "self-test: relative mount point accepted");
    }
    if (VfsMount("/", FsType::Fat32, 1) != kInvalidMountId)
    {
        core::Panic("fs/mount", "self-test: root single-slash mount point accepted");
    }
    // Longest-prefix resolution. Mount "/disk/0" + "/disk/0/SUB"
    // and verify a path under each routes to the correct one.
    const MountId rd0 = VfsMount("/disk/0", FsType::Fat32, 11);
    const MountId rd1 = VfsMount("/disk/0/SUB", FsType::Fat32, 12);
    if (rd0 == kInvalidMountId || rd1 == kInvalidMountId)
    {
        core::Panic("fs/mount", "self-test: resolver mounts failed");
    }
    const char* sub = nullptr;
    const MountEntry* r1 = VfsMountResolve("/disk/0/HELLO.TXT", &sub);
    if (r1 == nullptr || r1->block_handle != 11 || sub == nullptr || sub[0] != '/' || sub[1] != 'H')
    {
        core::Panic("fs/mount", "self-test: resolve /disk/0/HELLO.TXT");
    }
    const MountEntry* r2 = VfsMountResolve("/disk/0/SUB/INNER.TXT", &sub);
    if (r2 == nullptr || r2->block_handle != 12 || sub == nullptr || sub[0] != '/' || sub[1] != 'I')
    {
        core::Panic("fs/mount", "self-test: resolve longer-prefix /disk/0/SUB/...");
    }
    const MountEntry* vr = VfsMountResolveVisible(RamfsTrustedRoot(), "/disk/0/SUB/INNER.TXT", 64, &sub);
    if (vr == nullptr || vr->block_handle != 12 || sub == nullptr || sub[0] != '/' || sub[1] != 'I')
    {
        core::Panic("fs/mount", "self-test: visible resolver trusted longer-prefix");
    }
    if (VfsMountResolveVisible(RamfsSandboxRoot(), "/disk/0/SUB/INNER.TXT", 64, &sub) != nullptr || sub != nullptr)
    {
        core::Panic("fs/mount", "self-test: visible resolver exposed hidden mount");
    }
    // Component boundary: "/disk/01" must NOT match "/disk/0".
    if (VfsMountResolve("/disk/01/foo", &sub) != nullptr)
    {
        core::Panic("fs/mount", "self-test: resolver crossed component boundary");
    }
    // Exact-match: "/disk/0" should resolve, sub == "/".
    const MountEntry* r3 = VfsMountResolve("/disk/0", &sub);
    if (r3 == nullptr || sub == nullptr || sub[0] != '/' || sub[1] != '\0')
    {
        core::Panic("fs/mount", "self-test: exact-match resolve");
    }
    if (!VfsUmount(rd0) || !VfsUmount(rd1))
    {
        core::Panic("fs/mount", "self-test: resolver unmounts failed");
    }

    // Unmount + verify.
    if (!VfsUmount(a))
    {
        core::Panic("fs/mount", "self-test: unmount failed");
    }
    if (g_mount_count != baseline)
    {
        core::Panic("fs/mount", "self-test: count didn't decrement after umount");
    }
    if (VfsMountFind("/mnt/selftest-a") != nullptr)
    {
        core::Panic("fs/mount", "self-test: find returned stale entry post-umount");
    }
    if (VfsUmount(a))
    {
        core::Panic("fs/mount", "self-test: double unmount accepted");
    }
}

} // namespace duetos::fs
