#include "subsystems/win32/registry_hive_store.h"

#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "log/klog.h"

/*
 * DuetFS system-volume backend for the registry hive (owner decision OD-15).
 *
 * The system volume is the single mounted on-disk DuetFS volume
 * (/disks/duetfs<N>) that carries the installer sentinel /etc/installed
 * (fs/installer.cpp WriteDuetFsSystemSentinel). The in-RAM boot volume
 * (/duetfs) is never a store. Two installed DuetFS volumes are ambiguous:
 * no store is chosen (the registry stays volatile, RegFlushKey fails)
 * rather than guessing which one is this install.
 *
 * The hive files sit in the volume root: "REGISTRY.HIV" -> "/REGISTRY.HIV".
 * Durability: every mutating op is one DuetFS journal transaction; the
 * device cache is flushed (DiskMountFlush) after the staging write and by
 * HiveFileOps::sync after the rename.
 *
 * Ownership / threading: g_ctx is file-static and only touched by
 * registry_hive.cpp with its hive mutex held (one load/save at a time), so
 * it needs no lock of its own. Task context only (DuetFS calls sleep).
 */

namespace duetos::subsystems::win32::registry
{

namespace
{

namespace dfs = duetos::fs::duetfs;

struct SysVolCtx
{
    dfs::Device dev;
    u32 mount_handle;
    u32 mount_index;
    u32 mount_generation;
};

constinit SysVolCtx g_ctx = {};
constinit bool g_latched = false;
constinit u32 g_latched_handle = 0;
constinit u32 g_latched_generation = 0;

bool SysVolGenerationValid(const SysVolCtx* c)
{
    return c != nullptr && c->mount_generation != 0 &&
           drivers::storage::BlockDeviceGeneration(c->mount_handle) == c->mount_generation;
}

// Longest hive file name plus the leading '/' and the NUL.
constexpr u64 kPathCap = 32;

// "/" + `name` into `out` (NUL-terminated). Returns the byte count
// including the NUL (the DuetFS path_max convention), 0 when too long.
u64 RootPath(const char* name, char* out)
{
    u64 n = 0;
    out[n++] = '/';
    for (u64 i = 0; name[i] != '\0'; ++i)
    {
        if (n + 1 >= kPathCap)
            return 0;
        out[n++] = name[i];
    }
    out[n++] = '\0';
    return n;
}

bool IsInstalledVolume(const dfs::Device& dev)
{
    constexpr char kSentinel[] = "/etc/installed";
    dfs::LookupResult lr{};
    const u32 st = dfs::duetfs_lookup(&dev, reinterpret_cast<const u8*>(kSentinel), sizeof(kSentinel), &lr);
    return st == dfs::kStatusOk && lr.kind == dfs::kKindFile;
}

HiveFileRead SysVolRead(void* ctx, const char* name, char* buf, u64 cap, u64* out_len)
{
    const auto* c = static_cast<const SysVolCtx*>(ctx);
    if (!SysVolGenerationValid(c))
        return HiveFileRead::Unreadable;
    char path[kPathCap];
    const u64 plen = RootPath(name, path);
    if (plen == 0)
        return HiveFileRead::Missing;
    dfs::LookupResult lr{};
    const u32 st = dfs::duetfs_lookup(&c->dev, reinterpret_cast<const u8*>(path), plen, &lr);
    if (st == dfs::kStatusNotFound)
        return HiveFileRead::Missing;
    if (st != dfs::kStatusOk)
        return HiveFileRead::Unreadable;
    if (lr.kind != dfs::kKindFile)
        return HiveFileRead::Missing; // absent, or a directory of that name (FAT backend rule)
    if (lr.size_bytes > cap)
        return HiveFileRead::TooLarge;
    u64 done = 0;
    while (done < lr.size_bytes)
    {
        u64 want = lr.size_bytes - done;
        if (want > dfs::kMaxIoBytes)
            want = dfs::kMaxIoBytes;
        usize copied = 0;
        if (dfs::duetfs_read_file(&c->dev, lr.node_id, static_cast<u32>(done), buf + done, static_cast<usize>(want),
                                  &copied) != dfs::kStatusOk ||
            copied == 0)
            return HiveFileRead::Unreadable;
        done += copied;
    }
    *out_len = done;
    return HiveFileRead::Read;
}

HiveFileProbe SysVolProbe(void* ctx, const char* name)
{
    const auto* c = static_cast<const SysVolCtx*>(ctx);
    if (!SysVolGenerationValid(c))
        return HiveFileProbe::Error;
    char path[kPathCap];
    const u64 plen = RootPath(name, path);
    if (plen == 0)
        return HiveFileProbe::Absent;
    dfs::LookupResult lr{};
    const u32 st = dfs::duetfs_lookup(&c->dev, reinterpret_cast<const u8*>(path), plen, &lr);
    if (st == dfs::kStatusNotFound)
        return HiveFileProbe::Absent;
    if (st != dfs::kStatusOk)
        return HiveFileProbe::Error;
    return lr.kind == dfs::kKindFile ? HiveFileProbe::File : HiveFileProbe::Absent;
}

bool SysVolWriteWhole(void* ctx, const char* name, const char* bytes, u64 len)
{
    const auto* c = static_cast<const SysVolCtx*>(ctx);
    if (!SysVolGenerationValid(c))
        return false;
    if (len > dfs::kMaxIoBytes)
        return false;
    char path[kPathCap];
    const u64 plen = RootPath(name, path);
    if (plen == 0)
        return false;
    u32 node = 0;
    const u32 cst = dfs::duetfs_create_path(&c->dev, reinterpret_cast<const u8*>(path), plen, dfs::kKindFile, &node);
    if (cst == dfs::kStatusNameExists)
    {
        dfs::LookupResult lr{};
        if (dfs::duetfs_lookup(&c->dev, reinterpret_cast<const u8*>(path), plen, &lr) != dfs::kStatusOk ||
            lr.kind != dfs::kKindFile)
            return false;
        node = lr.node_id;
        if (dfs::duetfs_truncate(&c->dev, node, 0) != dfs::kStatusOk)
            return false;
    }
    else if (cst != dfs::kStatusOk)
    {
        return false;
    }
    usize written = 0;
    if (dfs::duetfs_write_at(&c->dev, node, 0, bytes, static_cast<usize>(len), &written) != dfs::kStatusOk ||
        written != len)
        return false;
    return dfs::DiskMountFlush(c->mount_index);
}

HiveUnlink SysVolUnlink(void* ctx, const char* name)
{
    const auto* c = static_cast<const SysVolCtx*>(ctx);
    if (!SysVolGenerationValid(c))
        return HiveUnlink::Failed;
    char path[kPathCap];
    const u64 plen = RootPath(name, path);
    if (plen == 0)
        return HiveUnlink::Absent;
    // Tracked: retires the node's page-cache / fd identity before the id
    // can be reused.
    const u32 st = dfs::DuetFsUnlinkPathTracked(&c->dev, c->mount_handle, reinterpret_cast<const u8*>(path), plen);
    if (st == dfs::kStatusOk)
        return HiveUnlink::Removed;
    if (st == dfs::kStatusNotFound)
        return HiveUnlink::Absent;
    return HiveUnlink::Failed;
}

bool SysVolRename(void* ctx, const char* from, const char* to)
{
    const auto* c = static_cast<const SysVolCtx*>(ctx);
    if (!SysVolGenerationValid(c))
        return false;
    char from_path[kPathCap];
    char to_path[kPathCap];
    const u64 flen = RootPath(from, from_path);
    const u64 tlen = RootPath(to, to_path);
    if (flen == 0 || tlen == 0)
        return false;
    return dfs::duetfs_rename_noreplace(&c->dev, reinterpret_cast<const u8*>(from_path), flen,
                                        reinterpret_cast<const u8*>(to_path), tlen) == dfs::kStatusOk;
}

bool SysVolSync(void* ctx)
{
    const auto* c = static_cast<const SysVolCtx*>(ctx);
    if (!SysVolGenerationValid(c))
        return false;
    return dfs::DiskMountFlush(c->mount_index);
}

} // namespace

bool RegistryHiveResolveDuetFsSystemStore(HiveFileOps* out)
{
    bool found = false;
    SysVolCtx pick{};
    const u32 count = dfs::DiskMountCount();
    for (u32 i = 0; i < count; ++i)
    {
        const u32 handle = dfs::DiskMountHandle(i);
        if (handle == dfs::kBootHandleSentinel)
            continue;
        const u32 gen = drivers::storage::BlockDeviceGeneration(handle);
        if (gen == 0)
            continue;
        const dfs::Device dev = dfs::DeviceForMountHandle(handle);
        if (dev.read == nullptr || dev.write == nullptr || dev.read_only != 0 || !IsInstalledVolume(dev))
            continue;
        if (drivers::storage::BlockDeviceGeneration(handle) != gen)
            continue;
        if (found)
        {
            KLOG_WARN("win32/reg-hive", "two installed DuetFS volumes; no registry system-volume store");
            return false;
        }
        found = true;
        pick.dev = dev;
        pick.mount_handle = handle;
        pick.mount_index = i;
        pick.mount_generation = gen;
    }
    if (!found)
        return false;
    if (g_latched && (pick.mount_handle != g_latched_handle || pick.mount_generation != g_latched_generation))
    {
        KLOG_WARN("win32/reg-hive", "DuetFS system volume identity changed; refusing store substitution");
        return false;
    }
    g_latched = true;
    g_latched_handle = pick.mount_handle;
    g_latched_generation = pick.mount_generation;
    g_ctx = pick;
    *out = HiveFileOps{&g_ctx, &SysVolRead, &SysVolProbe, &SysVolWriteWhole, &SysVolUnlink, &SysVolRename, &SysVolSync};
    return true;
}

} // namespace duetos::subsystems::win32::registry
