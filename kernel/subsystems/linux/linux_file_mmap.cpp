/*
 * DuetOS — Linux ABI glue between file descriptors and the mm page cache.
 * See linux_file_mmap.h.
 *
 * Ownership: each PageCacheFileOpen() call hands the cache one KMalloc'd
 * FileCtx; the cache destroys it (FileCtxDestroy) exactly once. FileCtx is
 * immutable after construction, so the callbacks may run concurrently from
 * different faulting tasks (the backends serialize their own I/O). The
 * ctx names the file; its size comes live from the cache (`file_size`) and,
 * for FAT32, from a per-call directory lookup -- the first open's snapshot
 * is reused for every later mapping of the same identity.
 */

#include "subsystems/linux/linux_file_mmap.h"

#include "subsystems/linux/syscall_internal.h"

#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/mount.h"
#include "fs/page_cache_identity.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/kheap.h"
#include "mm/page_cache.h"
#include "util/string.h"

namespace duetos::subsystems::linux::internal
{

namespace
{

constexpr u32 kOAccmodeMask = 0x3;
constexpr u32 kORdonly = 0;
constexpr u32 kOWronly = 1;
constexpr u32 kORdwr = 2;

struct FileCtx
{
    core::Process::LinuxFd snap; // backing description only (ofd/kf cleared)
};

bool BackingIsPageCached(u8 backing)
{
    return fs::PageCacheBackingIsCached(backing);
}

bool BackingIsWritable(const core::Process::LinuxFd& snap)
{
    switch (snap.vfs_backing)
    {
    case core::Process::kLinuxFdBackingFat32:
    {
        const fs::fat32::Volume* v = fs::fat32::Fat32Volume(snap.vfs_volume);
        return v != nullptr && !fs::fat32::Fat32VolumeIsReadOnly(v);
    }
    case core::Process::kLinuxFdBackingRamVol:
        return !fs::routing::IsKernelPrivateRamVolPath(snap.path);
    case core::Process::kLinuxFdBackingDuetFs:
        return true;
    default:
        return false;
    }
}

// Identity rules live in fs/page_cache_identity.h (shared with the Win32
// write / truncate paths so both keep the same cached pages coherent).
mm::PageCacheFileIdentity IdentityOf(const core::Process::LinuxFd& snap)
{
    return fs::PageCacheIdentityFor(fs::BackingIdentityOfFd(snap), snap.path);
}

bool DuetFsDevice(const core::Process::LinuxFd& snap, fs::duetfs::Device* out)
{
    if (snap.vfs_volume != fs::duetfs::kBootHandleSentinel && snap.vfs_block_gen == 0u)
        return false;
    const fs::duetfs::Device dev = fs::duetfs::DeviceForMountHandleForGeneration(snap.vfs_volume, snap.vfs_block_gen);
    if (dev.read == nullptr)
        return false;
    *out = dev;
    return true;
}

// FAT32 has no inode: the size and cluster chain live in the directory
// entry, which changes under the mapping (write(2) growth from any process,
// truncate, O_TRUNC re-create). Resolve the live entry on every call so a
// fill or writeback never trusts the mmap-time snapshot. The file is named by
// its directory slot + slot generation (fat32::DirEntry::slot_pos /
// slot_gen) and resolved by that identity (fat32::Fat32EntryAtSlot): a file
// renamed, or unlinked while mapped, still resolves (forward / orphan
// tables); a file that is gone yields false -- the caller must not touch
// clusters that may belong to another file now. A file truncated (even to 0)
// or grown since keeps its identity, so its mapping follows the live chain.
// The cache's live size bounds the result.
bool LiveFat32Entry(const FileCtx* ctx, const fs::fat32::Volume* v, u64 file_size, fs::fat32::DirEntry* out)
{
    fs::fat32::DirEntry live{};
    if (ctx->snap.vfs_object != 0)
    {
        // By identity (direct record read, no path walk): the mapping keeps
        // following the file across a rename or an unlink while mapped.
        if (!fs::fat32::Fat32EntryAtSlot(v, ctx->snap.vfs_object, ctx->snap.vfs_generation, &live))
            return false;
    }
    else
    {
        if (!fs::fat32::Fat32LookupPath(v, ctx->snap.path, &live))
            return false;
        if (ctx->snap.first_cluster != 0 && live.first_cluster != ctx->snap.first_cluster)
            return false; // legacy payload without a slot identity
    }
    if (live.size_bytes > file_size)
        live.size_bytes = (file_size > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<u32>(file_size);
    *out = live;
    return true;
}

i64 FileCtxRead(void* opaque, u64 offset, void* dst, u64 len, u64 file_size)
{
    const auto* ctx = static_cast<const FileCtx*>(opaque);
    if (ctx->snap.vfs_backing == core::Process::kLinuxFdBackingFat32)
    {
        const fs::fat32::Volume* v = fs::fat32::Fat32Volume(ctx->snap.vfs_volume);
        if (v == nullptr)
            return kEIO;
        fs::fat32::DirEntry entry{};
        if (!LiveFat32Entry(ctx, v, file_size, &entry))
            return 0; // no longer this file: zero-fill, never read foreign clusters
        const i64 got = fs::fat32::Fat32ReadAt(v, &entry, offset, dst, len);
        return (got < 0) ? kEIO : got;
    }
    if (ctx->snap.vfs_backing == core::Process::kLinuxFdBackingRamVol)
    {
        // By node id (set at mmap), so a rename keeps the mapping on its
        // file and a name reused by a new file is never read into it.
        // The mapping holds a node reference (RamVolNodeAcquire), so an
        // unlinked file is still readable here; "gone" cannot happen while
        // the reference is held and is an I/O error (SIGBUS), never zeros.
        const i64 got = fs::RamVolReadNode(ctx->snap.path, ctx->snap.vfs_object, offset, dst, len);
        return (got < 0) ? kEIO : got;
    }
    // Every other page-cached backend re-resolves its live inode / node /
    // path on each read (the snapshot names the file, not its size); the
    // cache already bounded `len` by `file_size`. The process pointer is
    // only needed by ramfs / procfs, never cached.
    return LinuxReadRegularVfsBytes(nullptr, ctx->snap, offset, dst, len);
}

// GAP: writable-mmap writeback publishes no FsWatchMask::kModify (no path-addressed
// publish site here); an IN_MODIFY watcher does not see mmap stores.
i64 FileCtxWrite(void* opaque, u64 offset, const void* src, u64 len, u64 file_size)
{
    const auto* ctx = static_cast<const FileCtx*>(opaque);
    const core::Process::LinuxFd& snap = ctx->snap;
    switch (snap.vfs_backing)
    {
    case core::Process::kLinuxFdBackingFat32:
    {
        const fs::fat32::Volume* v = fs::fat32::Fat32Volume(snap.vfs_volume);
        if (v == nullptr)
            return kEIO;
        if (fs::fat32::Fat32VolumeIsReadOnly(v))
            return kEROFS;
        // In-place only (a mapping never extends the file), bounded by the
        // file's LIVE size: write(2) may have grown it since the mmap, a
        // truncate may have shrunk it. Bytes past it report a short write.
        fs::fat32::DirEntry entry{};
        if (!LiveFat32Entry(ctx, v, file_size, &entry))
            return kEIO; // renamed / deleted / replaced: never write foreign clusters
        if (offset >= entry.size_bytes)
            return 0;
        const u64 in_bounds = (entry.size_bytes - offset < len) ? (entry.size_bytes - offset) : len;
        if (snap.vfs_object != 0)
        {
            // Identified file: resolve the live size and write under ONE volume
            // lock hold. A truncate since LiveFat32Entry above clips the write
            // (short count) instead of failing it with EIO.
            const i64 clipped =
                fs::fat32::Fat32WriteAtSlot(v, snap.vfs_object, snap.vfs_generation, offset, src, in_bounds,
                                            fs::fat32::Fat32SlotWriteMode::InPlaceClip, nullptr, nullptr);
            return (clipped < 0) ? kEIO : clipped;
        }
        const i64 wrote = fs::fat32::Fat32WriteInPlace(v, &entry, offset, src, in_bounds);
        return (wrote < 0) ? kEIO : wrote;
    }
    case core::Process::kLinuxFdBackingRamVol:
    {
        if (fs::routing::IsKernelPrivateRamVolPath(snap.path))
            return kEACCES;
        // Never extend the file past the cache's live size (a truncate since
        // the page was dirtied must not be undone by its writeback).
        if (offset >= file_size)
            return 0;
        if (len > file_size - offset)
            len = file_size - offset;
        // By node id: the id check and the write happen under the RamVol
        // lock, so the data lands in the mapped file wherever it is now
        // (renamed, or unlinked but still mapped) and never in a file
        // created later under its name. The mapping's node reference keeps
        // the node alive, so kRamVolNodeGone cannot happen here; like the
        // read path, it would be an I/O error (kEIO below).
        const i64 wrote = fs::RamVolWriteNode(snap.path, snap.vfs_object, offset, src, len);
        if (wrote == fs::kRamVolNodeSealed)
            return kEROFS;
        return (wrote < 0) ? kEIO : wrote;
    }
    case core::Process::kLinuxFdBackingDuetFs:
    {
        fs::duetfs::Device dev{};
        if (!DuetFsDevice(snap, &dev) || offset > 0xFFFFFFFFull)
            return kEIO;
        if (offset >= file_size)
            return 0;
        if (len > file_size - offset)
            len = file_size - offset;
        // A retired node id may belong to another file now: never write it.
        // GAP: DuetFsNodeGeneration checks g_node_gens_lock before
        // duetfs_write_in_place takes the DuetFS metadata lock, so an unlink
        // plus node-id reuse in between can write into the new file within its
        // live size — revisit by passing expected generation into the
        // metadata-locked FFI.
        if (fs::duetfs::DuetFsNodeGeneration(snap.vfs_volume, snap.first_cluster) != snap.vfs_generation)
            return kEIO;
        // In place against the node's LIVE size, checked under the DuetFS
        // metadata lock: `file_size` is the cache's snapshot from the start
        // of the writeback round, and a truncate since then must not be
        // undone by re-extending the file (deep-pass A-B8).
        usize written = 0;
        const u32 st = fs::duetfs::duetfs_write_in_place(&dev, snap.first_cluster, static_cast<u32>(offset), src,
                                                         static_cast<usize>(len), &written);
        return (st == fs::duetfs::kStatusOk) ? static_cast<i64>(written) : kEIO;
    }
    default:
        return kEROFS;
    }
}

// The cache calls this with no lock held, once the file object is off its
// list (teardown after the last munmap / address-space release) or when an
// open did not consume `opaque`. A FAT32 mapping is a holder of its file
// (fs/page_cache_identity.h Fat32IdentityHeldByMapping): if it was the last
// one of a file unlinked (or renamed) while mapped, free the orphan chain /
// drop the forward now.
void FileCtxDestroy(void* opaque)
{
    const auto* ctx = static_cast<const FileCtx*>(opaque);
    const bool fat32_holder =
        ctx != nullptr && ctx->snap.vfs_backing == core::Process::kLinuxFdBackingFat32 && ctx->snap.vfs_object != 0;
    const u32 volume = fat32_holder ? ctx->snap.vfs_volume : 0;
    // A RamVol context holds one node reference (taken at mmap): drop it,
    // which frees the file if it was unlinked and this was the last one.
    const u64 ram_node =
        (ctx != nullptr && ctx->snap.vfs_backing == core::Process::kLinuxFdBackingRamVol) ? ctx->snap.vfs_object : 0;
    mm::KFree(opaque);
    if (fat32_holder)
        fs::fat32::Fat32ReapUnreferenced(fs::fat32::Fat32Volume(volume));
    if (ram_node != 0)
        fs::RamVolNodeRelease(ram_node);
}

constexpr mm::PageCacheFileOps kReadOnlyOps = {&FileCtxRead, nullptr, &FileCtxDestroy};
constexpr mm::PageCacheFileOps kWritableOps = {&FileCtxRead, &FileCtxWrite, &FileCtxDestroy};

u64 LiveSize(const core::Process* p, const core::Process::LinuxFd& snap)
{
    u64 size = snap.size;
    if (snap.vfs_backing == core::Process::kLinuxFdBackingRamVol)
    {
        u64 live = size;
        bool is_dir = false;
        bool sealed = false;
        if (fs::RamVolStat(snap.path, &live, &is_dir, &sealed))
            size = live;
    }
    else if (snap.vfs_backing == core::Process::kLinuxFdBackingFat32)
    {
        const fs::fat32::Volume* v = fs::fat32::Fat32Volume(snap.vfs_volume);
        if (v != nullptr)
        {
            fs::fat32::DirEntry live{};
            if (snap.vfs_object != 0)
            {
                if (fs::fat32::Fat32EntryAtSlot(v, snap.vfs_object, snap.vfs_generation, &live))
                    size = live.size_bytes;
            }
            else if (fs::fat32::Fat32LookupPath(v, snap.path, &live) &&
                     (snap.first_cluster == 0 || live.first_cluster == snap.first_cluster))
            {
                size = live.size_bytes;
            }
        }
    }
    else if (snap.vfs_backing == core::Process::kLinuxFdBackingDuetFs)
    {
        fs::duetfs::Device dev{};
        fs::VfsBackendTarget mapped{};
        if (DuetFsDevice(snap, &dev) &&
            fs::duetfs::DuetFsNodeGeneration(snap.vfs_volume, snap.first_cluster) == snap.vfs_generation &&
            fs::VfsMapPathForProcess(p, snap.path, sizeof(snap.path), &mapped) &&
            mapped.backend == fs::VfsBackend::DuetFs && mapped.handle == snap.vfs_volume &&
            mapped.expected_block_generation == snap.vfs_block_gen)
        {
            usize path_len = 0;
            while (path_len < sizeof(mapped.backend_path) - 1 && mapped.backend_path[path_len] != '\0')
                ++path_len;
            fs::duetfs::LookupResult probe{};
            if (fs::duetfs::duetfs_lookup(&dev, reinterpret_cast<const u8*>(mapped.backend_path), path_len + 1,
                                          &probe) == fs::duetfs::kStatusOk &&
                probe.kind == fs::duetfs::kKindFile && probe.node_id == snap.first_cluster)
            {
                size = probe.size_bytes;
            }
        }
    }
    return size;
}

} // namespace

i64 LinuxMmapFilePageCached(core::Process* p, const core::Process::LinuxFd& snap, u32 status_flags, u64 base,
                            u64 aligned, u64 pte_flags, u64 off, bool is_shared)
{
    if (p == nullptr || p->as == nullptr || !BackingIsPageCached(snap.vfs_backing))
        return kFileMmapNotPageCached;
    if (snap.vfs_backing == core::Process::kLinuxFdBackingRamVol && fs::routing::IsKernelPrivateRamVolPath(snap.path))
        return kEACCES;

    // POSIX: every mapping needs a readable fd; a shared writable mapping
    // needs a read-write fd plus the filesystem write capability.
    const u32 accmode = status_flags & kOAccmodeMask;
    if (accmode == kOWronly)
        return kEACCES;
    const bool shared_write = is_shared && (pte_flags & mm::kPageWritable) != 0;
    const bool writable_backing = BackingIsWritable(snap);
    if (shared_write)
    {
        if (accmode == kORdonly || !writable_backing)
            return kEACCES;
        if (!core::ProcessHasCap(p, core::kCapFsWrite))
        {
            core::RecordSandboxDenial(core::kCapFsWrite);
            return kEACCES;
        }
    }

    auto* ctx = static_cast<FileCtx*>(mm::KMalloc(sizeof(FileCtx)));
    if (ctx == nullptr)
        return kENOMEM;
    ctx->snap = snap;
    ctx->snap.ofd = 0;
    ctx->snap.kf_handle = 0;
    ctx->snap.offset = 0;
    if (ctx->snap.vfs_backing == core::Process::kLinuxFdBackingRamVol)
    {
        // Pin the mapping to the file incarnation at this path now: its node
        // id is the page-cache identity and the address of every fill /
        // writeback (fs/page_cache_identity.h), and the reference keeps the
        // file's data alive if it is unlinked while mapped. Released by
        // FileCtxDestroy on every path from here on.
        ctx->snap.vfs_object = fs::RamVolNodeAcquire(ctx->snap.path);
        if (ctx->snap.vfs_object == 0)
        {
            mm::KFree(ctx);
            return kENOENT;
        }
    }
    else if (ctx->snap.vfs_backing == core::Process::kLinuxFdBackingDuetFs)
    {
        // Pre-validate the fd's pinned DuetFS block generation before creating
        // a page-cache entry or VMA so stale/unpinned fds fail closed at mmap.
        fs::duetfs::Device dev{};
        if (!DuetFsDevice(ctx->snap, &dev))
        {
            mm::KFree(ctx);
            return kEIO;
        }
    }
    const mm::PageCacheFileIdentity id = IdentityOf(ctx->snap);
    // The cache owns ctx from here on, on every path.
    mm::PageCacheFile* file =
        mm::PageCacheFileOpen(id, LiveSize(p, snap), writable_backing ? &kWritableOps : &kReadOnlyOps, ctx);
    if (file == nullptr)
        return kENOMEM;

    // Whether a later mprotect(PROT_WRITE) may make this shared mapping
    // writable: the same test POSIX applies at mmap (read-write fd, write
    // capability, writable backend). Probed without recording a denial --
    // the mapping itself did not ask for write.
    const bool may_write =
        is_shared && accmode == kORdwr && writable_backing && core::ProcessHasCap(p, core::kCapFsWrite);
    const bool ok =
        mm::AddressSpaceMapFileRange(p->as, base, base + aligned, file, off >> 12, pte_flags, is_shared, may_write);
    // The VMA took its own reference on success.
    mm::PageCacheFileRelease(file);
    if (!ok)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Linux, "linux/mm", "mmap file: page-cache VMA refused; base", base);
        return kENOMEM;
    }
    return static_cast<i64>(base);
}

void LinuxPageCacheNoteWrite(const core::Process::LinuxFd& snap, u64 offset, const void* buf, u64 len)
{
    fs::PageCacheNoteBackingWrite(fs::BackingIdentityOfFd(snap), snap.path, offset, buf, len);
}

void LinuxPageCacheNoteTruncate(const core::Process::LinuxFd& snap, u64 new_size)
{
    fs::PageCacheNoteBackingTruncate(fs::BackingIdentityOfFd(snap), snap.path, new_size);
}

} // namespace duetos::subsystems::linux::internal
