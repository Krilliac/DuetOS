#pragma once

#include "mm/frame_allocator.h"
#include "util/types.h"

/*
 * DuetOS — page cache for file-backed user mappings.
 *
 * WHAT
 *   A kernel-global cache of file pages keyed by (file, page index). Each
 *   cached page is one physical frame the cache holds one reference on
 *   (kernel/mm/page_ref.h). MAP_SHARED mappings map the cache frame
 *   writable; MAP_PRIVATE mappings map it read-only with the COW bit, so the
 *   first write copies it. Dirty MAP_SHARED pages reach the file through
 *   PageCacheWriteback (msync / munmap / last unmap).
 *
 * File objects
 *   A PageCacheFile is a refcounted handle describing one backing file:
 *   identity (dev, ino, name), size, and an ops table supplied by the
 *   filesystem-facing subsystem (the Linux ABI builds one from an fd
 *   snapshot). Every file VMA holds one reference. When the last reference
 *   drops, dirty pages are written back, every cached page is released and
 *   ops->destroy(ctx) runs. The cache never evicts a page whose frame is
 *   still mapped (sharers > 0), dirty, or under writeback.
 *
 * Locking (see also address_space.h "Lock order")
 *   One sleepable mutex serializes the index and every file object's
 *   refcount/size. File I/O (ops->read / ops->write) runs with NO page-cache
 *   lock and NO address-space lock held. The mutex is taken after an AS
 *   mutation_lock when both are needed, never before.
 *
 * Context: task context only (sleeps on the cache mutex and on file I/O).
 */

namespace duetos::mm
{

struct PageCacheFile;

/// Callbacks into the owning filesystem layer. `ctx` is the opaque value
/// passed to PageCacheFileOpen. All callbacks run in task context with no
/// mm lock held.
struct PageCacheFileOps
{
    /// Read up to `len` bytes at `offset` into `dst`. `file_size` is the
    /// cache's live size of the file at the time of the call (refreshed by
    /// every open, write(2) note and truncate note) -- a backend must not
    /// clamp to a size it snapshotted when the mapping was created. Returns
    /// bytes read (short reads zero-fill the rest of the page) or a negative
    /// errno.
    i64 (*read)(void* ctx, u64 offset, void* dst, u64 len, u64 file_size);
    /// Write `len` bytes at `offset` (never extends the file; `file_size` as
    /// for read). Returns bytes written or a negative errno. nullptr = the
    /// file is read-only.
    i64 (*write)(void* ctx, u64 offset, const void* src, u64 len, u64 file_size);
    /// Release `ctx`. Called exactly once.
    void (*destroy)(void* ctx);
};

inline constexpr u64 kPageCacheNameMax = 256;

/// Identity of one backing file. Two opens with equal (dev, ino, gen, name)
/// share a PageCacheFile. Callers must make the tuple unique per file
/// incarnation (e.g. dev = backend + volume, ino = inode / MFT record /
/// directory-slot position, gen = the backend's generation of that object,
/// name = canonical path when the backend has no stable object id). A file
/// object whose generation moved on is never matched again: it stays alive
/// only for the mappings that already hold it (retired, never reused).
struct PageCacheFileIdentity
{
    u64 dev = 0;
    u64 ino = 0;
    u64 gen = 0;
    const char* name = nullptr; // NUL-terminated, may be empty / nullptr
};

/// Find or create the file object for `id`. Ownership of `ctx` transfers to
/// the cache in every case: on a hit the existing object keeps its own ctx
/// and `ops->destroy(ctx)` runs on the new one; on failure it is destroyed
/// too. `size` refreshes the cached file size. Returns a new reference or
/// nullptr on OOM / bad arguments.
PageCacheFile* PageCacheFileOpen(const PageCacheFileIdentity& id, u64 size, const PageCacheFileOps* ops, void* ctx);

void PageCacheFileRetain(PageCacheFile* file);

/// Drop a reference. The last one writes back dirty pages, releases the
/// cached frames and destroys the ctx. If the writeback fails (pages stay
/// dirty), the file object is RETAINED instead -- frames, dirty data and ctx
/// kept, identity still "in use" -- and retried: a reopen of the same
/// identity resurrects it, and each later last release of any file retries
/// one retained file (as do opens, PageCacheWriteback and a once-a-second
/// retry thread, oldest first). Only transient errors retain: a permanent
/// one (ENOENT, ESTALE, EROFS, ...) or a gone backing object drops the
/// data. After a bounded number of failed retries, or when the retained
/// backlog exceeds its file / page caps (oldest dropped first), the dirty
/// pages are dropped with a KLOG_ERROR and PageCacheStats counts them.
void PageCacheFileRelease(PageCacheFile* file);

u64 PageCacheFileSize(const PageCacheFile* file);
bool PageCacheFileWritable(const PageCacheFile* file);

enum class PageCacheGetStatus : u8
{
    Ok = 0,
    BeyondEof, // page lies entirely past the end of the file (SIGBUS)
    IoError,
    NoMemory,
};

/// Return the frame holding page `index` of `file`, filling it from the
/// file on a miss. On Ok, `*out_frame` carries one NEW reference for the
/// caller (map it or PageRefRelease it). `*out_cached` reports whether the
/// frame is the shared cache frame; it is false only when the cache is full
/// of pinned pages and `require_cached` was false (the caller then owns a
/// private, already-filled copy). MAP_SHARED callers pass require_cached.
PageCacheGetStatus PageCacheGetPage(PageCacheFile* file, u64 index, bool require_cached, PhysAddr* out_frame,
                                    bool* out_cached);

/// A MAP_SHARED PTE naming `frame` was found hardware-dirty (unmap, msync,
/// teardown). Marks the cache slot dirty; no-op if `frame` is not cached.
void PageCacheNoteFrameDirty(PhysAddr frame);

/// Write every dirty page of `file` back. Returns 0, or a negative errno
/// (-5, EIO) if any page failed (those stay dirty).
i64 PageCacheWriteback(PageCacheFile* file);

/// Keep cached pages coherent with a write(2)-style store that bypassed the
/// mapping: copy `len` bytes at `offset` into any cached page of the file
/// named by `id`, and grow the cached size if the write extended it. No-op
/// when the file is not cached.
void PageCacheNoteFileWrite(const PageCacheFileIdentity& id, u64 offset, const void* src, u64 len);

/// Keep cached pages coherent with a truncate / ftruncate / O_TRUNC (or any
/// size change made outside the mappings) of the file named by `id`: set the
/// cached size to `new_size` and zero every cached byte at or past it, so
/// mapped readers never see truncated data and a later grow reads zeros.
/// Pages wholly past the new end lose their dirty state (there is nothing
/// left to write back); unmapped, idle ones leave the cache. Faults past the
/// new size report BeyondEof (SIGBUS). No-op when the file is not cached.
void PageCacheNoteFileTruncate(const PageCacheFileIdentity& id, u64 new_size);

/// The backing object named by `id` is gone (unlinked, replaced by a
/// rename, its volume unmounted). Retires the cached object's identity so a
/// later open of the same name never sees its pages, and drops its dirty
/// data (nowhere to write it; a path-keyed writeback would land in the next
/// file created under that name). Mappings that still hold the object keep
/// reading its pages; their stores are never written back. No-op when the
/// file is not cached. `subtree`: `id.name` is a DIRECTORY that was
/// removed / renamed: every name-keyed object of `id.dev` under it goes.
/// Task context, no fs spinlock held (takes the cache mutex).
void PageCacheNoteFileGone(const PageCacheFileIdentity& id, bool subtree = false);

/// True while a cached file object exists whose identity has backing class
/// `backing` (the top 16 bits of PageCacheFileIdentity::dev), `ino` and
/// `gen` -- i.e. a mapping (or dirty pages still to write back) references
/// it. Takes the cache lock briefly.
bool PageCacheFileIdentityInUse(u64 backing, u64 ino, u64 gen);

struct PageCacheStats
{
    u64 files;
    u64 pages;
    u64 dirty_pages;
    u64 hits;
    u64 misses;
    u64 evictions;
    u64 writebacks;
    u64 writeback_errors;
    u64 retained_files;      // released files kept for a writeback retry (current)
    u64 dropped_dirty_pages; // dirty pages dropped after the retry budget ran out (total)
    u64 retained_evictions;  // retained files dropped because the backlog caps were hit (total)
};
PageCacheStats PageCacheStatsRead();

} // namespace duetos::mm
