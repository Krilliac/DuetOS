#pragma once

#include "proc/process.h"
#include "util/types.h"

/*
 * DuetOS — Linux ABI glue between file descriptors and the mm page cache.
 *
 * mmap of a regular file on a page-cacheable backend (FAT32, RamVol, DuetFs,
 * ext4, NTFS, exFAT) installs a lazily-populated file VMA
 * (mm::AddressSpaceMapFileRange) instead of eagerly copying the file:
 *   - MAP_PRIVATE: pages map the shared cache frame read-only + COW; the
 *     first write takes a private copy. Never written back.
 *   - MAP_SHARED: pages map the cache frame itself; stores reach the file on
 *     msync, munmap and the last unmap/exit (writable backends: FAT32
 *     in-place, RamVol, DuetFs). MAP_SHARED + PROT_WRITE needs an O_RDWR fd,
 *     kCapFsWrite and a writable backend, else EACCES.
 *   - Touching a page wholly past EOF raises SIGBUS (the task is killed by
 *     the trap policy; there is no fault-signal delivery yet).
 * Virtual (/dev, /proc, cgroup) and ramfs files keep the eager private copy.
 *
 * The page-cache file context is a self-contained copy of the backing
 * description (no Process pointer, no fd reference), so a mapping survives
 * close(2) of its fd, fork and the death of the mapping process.
 *
 * Context: task context (may sleep), called under the process VM
 * transaction lock from the mm syscalls.
 */

namespace duetos::subsystems::linux::internal
{

/// Returned by LinuxMmapFilePageCached when the backing is not page-cached
/// and the caller must use its eager-copy path. Positive, so it can never
/// collide with a mapping address or a negative errno.
inline constexpr i64 kFileMmapNotPageCached = 3;

/// Map [base, base+aligned) of `snap` at file offset `off` through the page
/// cache. `status_flags` are the fd's open flags (O_ACCMODE checked here).
/// The caller has validated the range and cleared it (MAP_FIXED).
/// Returns `base`, a negative errno, or kFileMmapNotPageCached.
i64 LinuxMmapFilePageCached(core::Process* p, const core::Process::LinuxFd& snap, u32 status_flags, u64 base,
                            u64 aligned, u64 pte_flags, u64 off, bool is_shared);

/// write(2) coherence: copy a successful regular-file write into any cached
/// page of that file so later faults and existing MAP_SHARED / not-yet-COWed
/// MAP_PRIVATE mappings observe it. No-op for uncached files / backends.
void LinuxPageCacheNoteWrite(const core::Process::LinuxFd& snap, u64 offset, const void* buf, u64 len);

/// After a successful truncate / ftruncate / O_TRUNC of the file `snap`
/// names: shrink the cached size and zero cached bytes past `new_size`
/// (mm::PageCacheNoteFileTruncate). No-op for uncached backings.
void LinuxPageCacheNoteTruncate(const core::Process::LinuxFd& snap, u64 new_size);

} // namespace duetos::subsystems::linux::internal
