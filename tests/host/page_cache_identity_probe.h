#pragma once

// Page-cache identity derivation as the kernel call sites perform it, for
// host tests that must build against both the generation-carrying API
// (fs/page_cache_identity.h with DUETOS_PAGE_CACHE_IDENTITY_GENERATIONS)
// and the earlier one, so the same assertions show the pre-fix aliasing.
// Earlier call sites passed: FAT32 the directory entry's first cluster,
// NTFS the MFT reference truncated to 32 bits, ext4 the inode number.

#include "fs/fat32.h"
#include "fs/page_cache_identity.h"
#include "mm/page_cache.h"
#include "proc/process.h"

#include <cstring>

namespace a3probe
{
using duetos::u16;
using duetos::u32;
using duetos::u64;
using Proc = duetos::core::Process;
using duetos::mm::PageCacheFileIdentity;

// Fields that only exist after the fix (0 = not tracked).
template <typename InodeInfoT> u64 InodeGenerationOf(const InodeInfoT& info)
{
    if constexpr (requires { info.generation; })
        return info.generation;
    else
        return 0;
}

template <typename NtfsDirEntryT> u16 NtfsSequenceOf(const NtfsDirEntryT& e)
{
    if constexpr (requires { e.sequence; })
        return e.sequence;
    else
        return 0;
}

inline bool IdEq(const PageCacheFileIdentity& a, const PageCacheFileIdentity& b)
{
    if (a.dev != b.dev || a.ino != b.ino)
        return false;
#if defined(DUETOS_PAGE_CACHE_IDENTITY_GENERATIONS)
    if (a.gen != b.gen)
        return false;
#endif
    if constexpr (requires { a.block_gen; })
    {
        if (a.block_gen != b.block_gen)
            return false;
    }
    if (a.name == nullptr || b.name == nullptr)
        return a.name == b.name;
    return std::strcmp(a.name, b.name) == 0;
}

inline PageCacheFileIdentity Fat32Id(u32 volume, const duetos::fs::fat32::DirEntry& e, const char* path)
{
#if defined(DUETOS_PAGE_CACHE_IDENTITY_GENERATIONS)
    return duetos::fs::PageCacheIdentityFor(duetos::fs::BackingIdentityFat32(volume, e), path);
#else
    return duetos::fs::PageCacheIdentityFor(Proc::kLinuxFdBackingFat32, volume, e.first_cluster, path);
#endif
}

inline void Fat32NoteWrite(u32 volume, const duetos::fs::fat32::DirEntry& e, const char* path, u64 off, const void* buf,
                           u64 len)
{
#if defined(DUETOS_PAGE_CACHE_IDENTITY_GENERATIONS)
    duetos::fs::PageCacheNoteBackingWrite(duetos::fs::BackingIdentityFat32(volume, e), path, off, buf, len);
#else
    duetos::fs::PageCacheNoteBackingWrite(Proc::kLinuxFdBackingFat32, volume, e.first_cluster, path, off, buf, len);
#endif
}

inline void Fat32NoteTruncate(u32 volume, const duetos::fs::fat32::DirEntry& e, const char* path, u64 size)
{
#if defined(DUETOS_PAGE_CACHE_IDENTITY_GENERATIONS)
    duetos::fs::PageCacheNoteBackingTruncate(duetos::fs::BackingIdentityFat32(volume, e), path, size);
#else
    duetos::fs::PageCacheNoteBackingTruncate(Proc::kLinuxFdBackingFat32, volume, e.first_cluster, path, size);
#endif
}

// `sequence` is the MFT sequence number of the directory entry (ignored by
// the earlier API, which only had the 32-bit record).
inline PageCacheFileIdentity NtfsId(u32 handle, u64 record, u16 sequence)
{
#if defined(DUETOS_PAGE_CACHE_IDENTITY_GENERATIONS)
    return duetos::fs::PageCacheIdentityFor(
        duetos::fs::BackingIdentityNtfs(handle, duetos::fs::NtfsFullMftReference(record, sequence)), nullptr);
#else
    (void)sequence;
    return duetos::fs::PageCacheIdentityFor(Proc::kLinuxFdBackingNtfs, handle, record & 0xFFFFFFFFull, nullptr);
#endif
}

// `generation` is the inode's i_generation (ignored by the earlier API).
inline PageCacheFileIdentity Ext4Id(u32 handle, u32 inode, u64 generation)
{
#if defined(DUETOS_PAGE_CACHE_IDENTITY_GENERATIONS)
    return duetos::fs::PageCacheIdentityFor(
        duetos::fs::BackingIdentityOf(Proc::kLinuxFdBackingExt4, handle, inode, generation), nullptr);
#else
    (void)generation;
    return duetos::fs::PageCacheIdentityFor(Proc::kLinuxFdBackingExt4, handle, inode, nullptr);
#endif
}

} // namespace a3probe
