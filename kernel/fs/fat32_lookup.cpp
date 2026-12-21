/*
 * DuetOS — FAT32 filesystem driver: path lookup & per-volume seqlock path cache.
 *
 * Sibling to fat32.cpp / fat32_dir.cpp / fat32_read.cpp / fat32_write.cpp.
 * Houses the multi-component path walker and per-volume lock-free seqlock
 * path-lookup cache.
 *
 * Each volume slot [0..kMaxVolumes-1] owns a private 32-entry path cache and
 * atomic generation counter so:
 *   - Writers on Volume A and Volume B never collide on a shared seqlock slot
 *     (preserving the strict single-writer seqlock invariant per slot!).
 *   - Mutating Volume A bumps ONLY Volume A's generation counter and never
 *     evicts Volume B's cached lookups.
 *   - Lock-free `PathCacheGetSeqlock` hits bypass `Fat32VolumeGuard` entirely.
 */

#include "fs/fat32.h"

#include "diag/kdbg.h"
#include "fs/fat32_internal.h"
#include "log/klog.h"
#include "util/compiler.h"

namespace duetos::fs::fat32
{

using namespace internal;

namespace
{

constexpr u32 kPathCacheSlots = 32;
constexpr u32 kPathCacheKeyMax = 128; // matches the 127-char LFN component cap

struct PathCacheEntry
{
    u64 write_seq;
    const Volume* v;
    u64 gen;
    u64 mount_incarnation;
    u32 block_handle;
    u32 block_generation;
    bool valid;
    bool found;
    char path[kPathCacheKeyMax];
    DirEntry entry;
};

struct VolumePathCache
{
    u64 gen = 1; // 0 reserved for "never filled"
    PathCacheEntry slots[kPathCacheSlots] = {};
};

#ifdef DUETOS_HOST_TEST
VolumePathCache g_path_caches[kMaxVolumes] = {};
#else
constinit VolumePathCache g_path_caches[kMaxVolumes] = {};
#endif

DUETOS_NO_SANITIZE_WRAP u64 PathHash(const Volume* v, const char* p)
{
    // FNV-1a over the volume pointer bytes + path string.
    u64 h = 1469598103934665603ULL;
    const auto* vb = reinterpret_cast<const u8*>(&v);
    for (u32 i = 0; i < sizeof(v); ++i)
    {
        h = (h ^ vb[i]) * 1099511628211ULL;
    }
    for (const char* s = p; *s != 0; ++s)
    {
        h = (h ^ static_cast<u8>(*s)) * 1099511628211ULL;
    }
    return h;
}

bool PathStrEqual(const char* a, const char* b)
{
    for (u32 i = 0; i < kPathCacheKeyMax; ++i)
    {
        if (a[i] != b[i])
            return false;
        if (a[i] == 0)
            return true;
    }
    return false; // key longer than the cap — treat as miss
}

// Relaxed atomic word-copy helpers for seqlock-protected DirEntry slots.
// C++20/23 requires both sides of a seqlock payload to use atomic accesses so
// concurrent speculative reads by `PathCacheGetSeqlock` are formally race-free
// (and TSan-clean) while lowering to plain loads/stores on x86_64.
static_assert(alignof(DirEntry) >= sizeof(u32) && (sizeof(DirEntry) % sizeof(u32)) == 0,
              "DirEntry must be 4-byte aligned and sized for atomic seqlock copies");

void AtomicLoadDirEntry(DirEntry& dst, const DirEntry& src)
{
    constexpr u32 kWords = static_cast<u32>(sizeof(DirEntry) / sizeof(u32));
    auto* d = reinterpret_cast<u32*>(&dst);
    const auto* s = reinterpret_cast<const u32*>(&src);
    for (u32 i = 0; i < kWords; ++i)
        d[i] = AtomicLoadRelaxed(&s[i]);
}

void AtomicStoreDirEntry(DirEntry& dst, const DirEntry& src)
{
    constexpr u32 kWords = static_cast<u32>(sizeof(DirEntry) / sizeof(u32));
    auto* d = reinterpret_cast<u32*>(&dst);
    const auto* s = reinterpret_cast<const u32*>(&src);
    for (u32 i = 0; i < kWords; ++i)
        AtomicStoreRelaxed(&d[i], s[i]);
}

// Returns true and fills *out / *found_out on a live cache hit.
// CALLER MUST HOLD `Fat32VolumeGuard(v)`.
bool PathCacheGet(const Volume* v, const char* path, DirEntry* out, bool* found_out)
{
    VolumePathCache& cache = g_path_caches[VolumeSlotIndex(v)];
    const PathCacheEntry& e = cache.slots[PathHash(v, path) % kPathCacheSlots];
    const u64 cur_gen = AtomicLoadAcquire(&cache.gen);
    if (!AtomicLoadRelaxed(&e.valid) || AtomicLoadRelaxed(&e.gen) != cur_gen || AtomicLoadRelaxed(&e.v) != v ||
        AtomicLoadRelaxed(&e.mount_incarnation) != v->mount_incarnation)
    {
        return false;
    }
    char snap_path[kPathCacheKeyMax];
    for (u32 i = 0; i < kPathCacheKeyMax; ++i)
    {
        snap_path[i] = AtomicLoadRelaxed(&e.path[i]);
        if (snap_path[i] == 0)
            break;
    }
    snap_path[kPathCacheKeyMax - 1] = 0;
    if (!PathStrEqual(snap_path, path))
        return false;
    const bool found = AtomicLoadRelaxed(&e.found);
    *found_out = found;
    if (found)
        AtomicLoadDirEntry(*out, e.entry);
    return true;
}

// Lock-free per-volume cache probe. Called BEFORE acquiring `Fat32VolumeGuard(v)`.
bool PathCacheGetSeqlock(const Volume* v, const char* path, DirEntry* out, bool* found_out)
{
    VolumePathCache& cache = g_path_caches[VolumeSlotIndex(v)];
    PathCacheEntry& e = cache.slots[PathHash(v, path) % kPathCacheSlots];

    const u64 seq_before = AtomicLoadAcquire(&e.write_seq);
    if ((seq_before & 1u) != 0)
        return false;

    const Volume* snap_v = AtomicLoadRelaxed(&e.v);
    const u64 snap_gen = AtomicLoadRelaxed(&e.gen);
    const u64 snap_mount_inc = AtomicLoadRelaxed(&e.mount_incarnation);
    const u32 snap_block_handle = AtomicLoadRelaxed(&e.block_handle);
    const u32 snap_block_gen = AtomicLoadRelaxed(&e.block_generation);
    const bool snap_valid = AtomicLoadRelaxed(&e.valid);
    const bool snap_found = AtomicLoadRelaxed(&e.found);
    char snap_path[kPathCacheKeyMax];
    for (u32 i = 0; i < kPathCacheKeyMax; ++i)
    {
        snap_path[i] = AtomicLoadRelaxed(&e.path[i]);
        if (snap_path[i] == 0)
            break;
    }
    snap_path[kPathCacheKeyMax - 1] = 0;
    DirEntry snap_entry;
    if (snap_valid && snap_found)
        AtomicLoadDirEntry(snap_entry, e.entry);

    AtomicFenceAcquire();
    const u64 seq_after = AtomicLoadAcquire(&e.write_seq);
    if (seq_after != seq_before)
        return false;

    const u64 vol_gen = AtomicLoadAcquire(&cache.gen);
    if (!snap_valid || snap_gen != vol_gen || snap_v != v || !PathStrEqual(snap_path, path))
        return false;
    if (!VolumeHandleGenerationMatches(snap_block_handle, snap_block_gen))
        return false;
    if (snap_found && snap_mount_inc != 0u && snap_entry.mount_incarnation != snap_mount_inc)
        return false;

    *found_out = snap_found;
    if (snap_found)
        CopyEntry(*out, snap_entry);
    return true;
}

// CALLER MUST HOLD `Fat32VolumeGuard(v)`. Single-writer seqlock update on
// `v`'s private path cache table.
void PathCachePut(const Volume* v, const char* path, bool found, const DirEntry* entry)
{
    u32 n = 0;
    while (path[n] != 0)
    {
        if (n >= kPathCacheKeyMax - 1)
            return;
        ++n;
    }
    VolumePathCache& cache = g_path_caches[VolumeSlotIndex(v)];
    PathCacheEntry& e = cache.slots[PathHash(v, path) % kPathCacheSlots];

    const u64 prev_seq = AtomicLoadRelaxed(&e.write_seq);
    const u64 odd_seq = (prev_seq | 1u);
    AtomicStoreRelease(&e.write_seq, odd_seq);
    AtomicFenceRelease();

    const u64 cur_gen = AtomicLoadAcquire(&cache.gen);
    AtomicStoreRelaxed(&e.v, v);
    AtomicStoreRelaxed(&e.gen, cur_gen);
    AtomicStoreRelaxed(&e.mount_incarnation, v->mount_incarnation);
    AtomicStoreRelaxed(&e.block_handle, v->block_handle);
    AtomicStoreRelaxed(&e.block_generation, v->block_generation);
    AtomicStoreRelaxed(&e.valid, true);
    AtomicStoreRelaxed(&e.found, found);
    for (u32 i = 0; i <= n; ++i)
        AtomicStoreRelaxed(&e.path[i], path[i]);
    if (found && entry != nullptr)
        AtomicStoreDirEntry(e.entry, *entry);

    AtomicStoreRelease(&e.write_seq, odd_seq + 1u);
}

struct FindCtx
{
    const char* want;
    DirEntry match;
    bool found;
};

bool FindVisitor(const DirEntry& e, void* cx)
{
    auto* c = static_cast<FindCtx*>(cx);
    if (NameIEqual(e.name, c->want))
    {
        CopyEntry(c->match, e);
        c->found = true;
        return false; // stop the walk
    }
    return true;
}

} // namespace

bool Fat32LookupPath(const Volume* v, const char* path, DirEntry* out)
{
    if (v == nullptr || path == nullptr || out == nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::FS, "fs/fat32", "lookup: null volume / path / out");
        return false;
    }

    // Lock-free per-volume fast path (never reads non-atomic Volume fields;
    // Forget/Probe/Shutdown bump cache.gen and block generation is checked via
    // snapshotted entry fields).
    {
        bool cached_found = false;
        if (PathCacheGetSeqlock(v, path, out, &cached_found))
            return cached_found;
    }

    KDBG_S(Fat32Lookup, "fs/fat32", "lookup", "path", path);
    KLOG_TRACE_AS(::duetos::core::LogArea::FS, "fs/fat32", "lookup", "path", path);

    enum class LookupFail : u8
    {
        None,
        CompTooLong,
        DotDotRejected,
        NotADir,
        WalkFailed,
        NotFound,
    };
    LookupFail fail = LookupFail::None;
    char fail_comp[128] = {};
    bool resolved = false;

    {
        Fat32VolumeGuard guard(v);
        if (!VolumeIsLiveLocked(v))
            return false;

        const char* const orig_path = path;
        {
            bool cached_found = false;
            if (PathCacheGet(v, orig_path, out, &cached_found))
                return cached_found;
        }

        DirEntry cur;
        VZero(&cur, sizeof(cur));
        cur.name[0] = '/';
        cur.name[1] = 0;
        cur.attributes = kAttrDirectory;
        cur.first_cluster = v->root_cluster;
        cur.size_bytes = 0;
        cur.mount_incarnation = v->mount_incarnation;

        while (*path == '/')
            ++path;
        if (*path == 0)
        {
            CopyEntry(*out, cur);
            return true;
        }

        char comp[128];
        while (*path != 0)
        {
            u32 n = 0;
            while (*path != 0 && *path != '/')
            {
                if (n >= sizeof(comp) - 1)
                {
                    fail = LookupFail::CompTooLong;
                    break;
                }
                comp[n++] = *path++;
            }
            if (fail != LookupFail::None)
                break;
            comp[n] = 0;
            if (n == 0)
                continue;
            while (*path == '/')
                ++path;

            if (n == 1 && comp[0] == '.')
                continue;
            if (n == 2 && comp[0] == '.' && comp[1] == '.')
            {
                fail = LookupFail::DotDotRejected;
                break;
            }

            if ((cur.attributes & kAttrDirectory) == 0)
            {
                for (u32 i = 0; i <= n; ++i)
                    fail_comp[i] = comp[i];
                fail = LookupFail::NotADir;
                break;
            }

            FindCtx ctx;
            ctx.want = comp;
            ctx.found = false;
            VZero(&ctx.match, sizeof(ctx.match));
            if (!WalkDirChain(*v, cur.first_cluster, &FindVisitor, &ctx))
            {
                for (u32 i = 0; i <= n; ++i)
                    fail_comp[i] = comp[i];
                fail = LookupFail::WalkFailed;
                break;
            }
            if (!ctx.found)
            {
                for (u32 i = 0; i <= n; ++i)
                    fail_comp[i] = comp[i];
                PathCachePut(v, orig_path, /*found=*/false, nullptr);
                fail = LookupFail::NotFound;
                break;
            }
            CopyEntry(cur, ctx.match);
        }

        if (fail == LookupFail::None)
        {
            CopyEntry(*out, cur);
            PathCachePut(v, orig_path, /*found=*/true, &cur);
            resolved = true;
        }
    }

    if (resolved)
        return true;

    switch (fail)
    {
    case LookupFail::CompTooLong:
        KLOG_WARN_A(::duetos::core::LogArea::FS, "fs/fat32", "lookup: path component exceeds 127-char LFN cap");
        break;
    case LookupFail::DotDotRejected:
        KLOG_WARN_A(::duetos::core::LogArea::FS, "fs/fat32", "lookup: '..' component rejected");
        break;
    case LookupFail::NotADir:
        KLOG_WARN_AS(::duetos::core::LogArea::FS, "fs/fat32",
                     "lookup: traversing INTO a regular file (not a directory)", "comp", fail_comp);
        break;
    case LookupFail::WalkFailed:
        KLOG_WARN_AS(::duetos::core::LogArea::FS, "fs/fat32", "lookup: WalkDirChain failed mid-component", "comp",
                     fail_comp);
        break;
    case LookupFail::NotFound:
        KLOG_TRACE_AS(::duetos::core::LogArea::FS, "fs/fat32", "lookup: component not found", "comp", fail_comp);
        break;
    case LookupFail::None:
        break;
    }
    return false;
}

bool Fat32FindInDirByCluster(const Volume* v, u32 dir_cluster, const char* name, DirEntry* out)
{
    if (v == nullptr || name == nullptr || out == nullptr)
        return false;
    Fat32VolumeGuard guard(v);
    if (!VolumeIsLiveLocked(v))
        return false;
    FindCtx ctx;
    ctx.want = name;
    ctx.found = false;
    VZero(&ctx.match, sizeof(ctx.match));
    if (!WalkDirChain(*v, dir_cluster, &FindVisitor, &ctx))
    {
        KLOG_WARN_AS(::duetos::core::LogArea::FS, "fs/fat32", "find-in-dir: directory walk failed", "name", name);
        return false;
    }
    if (!ctx.found)
        return false;
    CopyEntry(*out, ctx.match);
    return true;
}

namespace internal
{

void Fat32InvalidatePathCache(const Volume* v)
{
    if (v != nullptr)
    {
        (void)AtomicBumpNonZeroGen(&g_path_caches[VolumeSlotIndex(v)].gen);
        Fat32InvalidateClusterCursorCache(v);
        return;
    }
    for (u32 i = 0; i < kMaxVolumes; ++i)
        (void)AtomicBumpNonZeroGen(&g_path_caches[i].gen);
    Fat32InvalidateClusterCursorCache(nullptr);
}

} // namespace internal

} // namespace duetos::fs::fat32
