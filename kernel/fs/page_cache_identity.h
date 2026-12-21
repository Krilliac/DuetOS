#pragma once

#include "fs/fat32.h"
#include "fs/win32_fat32_holds.h"
#include "mm/page_cache.h"
#include "proc/process.h"
#include "util/types.h"

// Feature-test macro: identities carry a full 64-bit object id plus a
// generation (BackingFileIdentity). Host tests key on it to build against
// both this API and the earlier (backing, volume, ino, path) one.
#define DUETOS_PAGE_CACHE_IDENTITY_GENERATIONS 1

/*
 * DuetOS -- page-cache identity of a backing file, shared by every write /
 * truncate path that must keep file mmaps coherent (Linux fds in
 * subsystems/linux, Win32 handles in fs/file_route.cpp).
 *
 * BackingFileIdentity is the full, never-narrowed identity of one file
 * incarnation:
 *   backing    core::Process::kLinuxFdBacking* kind
 *   volume     FAT32 / exFAT volume index, DuetFS / ext4 / NTFS block handle,
 *              0 for RamVol
 *   object     FAT32: directory-slot position of the SFN record
 *              (fat32::DirEntry::slot_pos); NTFS: the full 64-bit MFT
 *              reference (record number | sequence number << 48); ext4:
 *              inode number; DuetFS: node id; RamVol: node id
 *              (fs::RamVolNodeIdOf, as RamVolWrite / RamVolTruncate /
 *              RamVolNodeAcquire report it); 0 = none (path-addressed; for
 *              RamVol: unknown, so a note is dropped)
 *   generation FAT32: in-memory slot generation (DirEntry::slot_gen); NTFS:
 *              MFT sequence number; ext4: i_generation; DuetFS: in-memory
 *              node generation (fs/duetfs.h DuetFsNodeGeneration)
 *
 * Page-cache key: dev = backing << 48 | volume, ino = object, gen =
 * generation. RamVol keys by its never-reused node id (ino = gen = id, no
 * name): a rename keeps the cached object (same file), an unlink or a
 * replacing rename retires it, and a file created later under the same name
 * gets a new id, so it can never revive the old object or receive its
 * writeback. Path-addressed backends (exFAT, read-only in the Linux ABI) and
 * a FAT32 identity without a slot (synthesized root / legacy payload) key by
 * path. A cache object whose generation moved on is never matched again
 * (retired, never reused): a freed-and-reused FAT32 slot or cluster chain,
 * NTFS MFT record, ext4 inode, DuetFS node or RamVol node cannot see another
 * incarnation's cached bytes.
 *
 * RamVol notes must carry the node id the write / truncate itself reached
 * (RamVolWrite / RamVolTruncate `node_out`, read under the RamVol lock):
 * resolving the path again after the call could already name a different
 * file (unlink + create in between) and would copy one file's bytes into
 * another's cached pages. A RamVol note without a node id is dropped.
 *
 * Header-only, no state. Context: task context (the Note* calls take the
 * page-cache mutex).
 */

namespace duetos::fs
{

struct BackingFileIdentity
{
    u8 backing = 0;
    u32 volume = 0;
    u64 object = 0;
    u64 generation = 0;
    u32 block_gen = 0;
};

inline bool PageCacheBackingIsCached(u8 backing)
{
    switch (backing)
    {
    case core::Process::kLinuxFdBackingFat32:
    case core::Process::kLinuxFdBackingRamVol:
    case core::Process::kLinuxFdBackingDuetFs:
    case core::Process::kLinuxFdBackingExt4:
    case core::Process::kLinuxFdBackingNtfs:
    case core::Process::kLinuxFdBackingExfat:
        return true;
    default:
        return false;
    }
}

/// NTFS: the full 64-bit MFT reference from a 48-bit record number and the
/// record's 16-bit sequence number.
inline u64 NtfsFullMftReference(u64 record, u16 sequence)
{
    return (record & 0x0000FFFFFFFFFFFFull) | (static_cast<u64>(sequence) << 48);
}

inline BackingFileIdentity BackingIdentityOf(u8 backing, u32 volume, u64 object, u64 generation, u32 block_gen = 0)
{
    BackingFileIdentity id{};
    id.backing = backing;
    id.volume = volume;
    id.object = object;
    id.generation = generation;
    id.block_gen = block_gen;
    return id;
}

/// FAT32 file identity from a decoded directory entry (slot + generation).
inline BackingFileIdentity BackingIdentityFat32(u32 volume, const fat32::DirEntry& e)
{
    return BackingIdentityOf(core::Process::kLinuxFdBackingFat32, volume, e.slot_pos, e.slot_gen);
}

/// Live directory entry of the FAT32 file an fd / handle / mapping names by
/// (`slot_pos`, `slot_gen`). True while that file incarnation exists --
/// including after a rename or an unlink while it is still referenced
/// (POSIX open-file semantics, see fat32::Fat32EntryAtSlot): `*out` then
/// holds its LIVE first cluster and size (a truncate or regrow through any
/// other description changes them, never the identity). False when it is
/// gone (the caller fails closed). Takes the volume lock.
inline bool Fat32LiveEntryFor(const fat32::Volume* v, const char* path, u64 slot_pos, u64 slot_gen,
                              fat32::DirEntry* out)
{
    // Resolved by identity, not by `path` (kept for callers' context): no
    // path walk per I/O chunk, and a file renamed or unlinked while open
    // still resolves (Fat32EntryAtSlot: forward / orphan tables).
    (void)path;
    if (v == nullptr || out == nullptr || slot_pos == 0)
        return false;
    return fat32::Fat32EntryAtSlot(v, slot_pos, slot_gen, out);
}

/// FAT32 open-file probes (fat32::Fat32RegisterIdentityProbe): a file
/// incarnation is referenced while a Linux open file description carries its
/// identity, a page-cache file object (a mapping) is keyed by it, or a
/// published Win32 file handle holds it (fs/win32_fat32_holds.h). A file
/// held only by Win32 handles therefore survives unlink as an orphan and is
/// followed across rename, like one held by a Linux descriptor.
inline bool Fat32IdentityHeldByOfd(u64 slot_pos, u64 slot_gen)
{
    return core::LinuxOfdReferencesIdentity(slot_pos, slot_gen);
}

inline bool Fat32IdentityHeldByMapping(u64 slot_pos, u64 slot_gen)
{
    return mm::PageCacheFileIdentityInUse(core::Process::kLinuxFdBackingFat32, slot_pos, slot_gen);
}

/// Register the three probes. Boot, once, after the FAT32 volumes are probed.
inline void RegisterFat32IdentityProbes()
{
    (void)fat32::Fat32RegisterIdentityProbe(&Fat32IdentityHeldByOfd);
    (void)fat32::Fat32RegisterIdentityProbe(&Fat32IdentityHeldByMapping);
    (void)fat32::Fat32RegisterIdentityProbe(&Win32Fat32HeldByHandle);
}

/// NTFS file identity: full MFT reference, sequence number as generation.
inline BackingFileIdentity BackingIdentityNtfs(u32 block_handle, u64 full_mft_reference)
{
    return BackingIdentityOf(core::Process::kLinuxFdBackingNtfs, block_handle, full_mft_reference,
                             full_mft_reference >> 48);
}

/// Identity of a Linux regular-file descriptor snapshot. DuetFS / ext4 keep
/// their (u32) node / inode number in first_cluster; every other object id
/// lives in the u64 vfs_object.
inline BackingFileIdentity BackingIdentityOfFd(const core::Process::LinuxFd& snap)
{
    BackingFileIdentity id{};
    id.backing = snap.vfs_backing;
    id.volume = snap.vfs_volume;
    switch (snap.vfs_backing)
    {
    case core::Process::kLinuxFdBackingDuetFs:
    case core::Process::kLinuxFdBackingExt4:
        id.object = snap.first_cluster;
        break;
    default:
        id.object = snap.vfs_object;
        break;
    }
    id.generation = snap.vfs_generation;
    id.block_gen = snap.vfs_block_gen;
    return id;
}

inline mm::PageCacheFileIdentity PageCacheIdentityFor(const BackingFileIdentity& file, const char* path)
{
    mm::PageCacheFileIdentity id{};
    id.dev = (static_cast<u64>(file.backing) << 48) | file.volume;
    switch (file.backing)
    {
    case core::Process::kLinuxFdBackingFat32:
        if (file.object != 0)
        {
            id.ino = file.object;
            id.gen = file.generation;
        }
        else
        {
            id.name = path;
        }
        break;
    case core::Process::kLinuxFdBackingDuetFs:
        id.ino = file.object;
        id.gen = file.generation;
        id.block_gen = file.block_gen;
        break;
    case core::Process::kLinuxFdBackingExt4:
    case core::Process::kLinuxFdBackingNtfs:
        id.ino = file.object;
        id.gen = file.generation;
        break;
    case core::Process::kLinuxFdBackingRamVol:
        // Node id only (never the path): a rename keeps the object. 0
        // matches no cached object (every mapping holds a real id).
        id.ino = file.object;
        id.gen = file.object;
        break;
    default: // exFAT: path-addressed backend
        id.name = path;
        break;
    }
    return id;
}

/// RamVol identities need the node id the operation reached (see the
/// header comment); without one there is nothing safe to note.
inline bool PageCacheNoteHasIdentity(const BackingFileIdentity& file)
{
    return file.backing != core::Process::kLinuxFdBackingRamVol || file.object != 0;
}

/// A write(2)-style store of `len` bytes at `offset` reached the file.
inline void PageCacheNoteBackingWrite(const BackingFileIdentity& file, const char* path, u64 offset, const void* buf,
                                      u64 len)
{
    if (buf == nullptr || len == 0 || !PageCacheBackingIsCached(file.backing) || !PageCacheNoteHasIdentity(file))
        return;
    mm::PageCacheNoteFileWrite(PageCacheIdentityFor(file, path), offset, buf, len);
}

/// The file was truncated (or otherwise resized) to `new_size`.
inline void PageCacheNoteBackingTruncate(const BackingFileIdentity& file, const char* path, u64 new_size)
{
    if (!PageCacheBackingIsCached(file.backing) || !PageCacheNoteHasIdentity(file))
        return;
    mm::PageCacheNoteFileTruncate(PageCacheIdentityFor(file, path), new_size);
}

} // namespace duetos::fs
