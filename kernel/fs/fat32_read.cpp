/*
 * DuetOS — FAT32 filesystem driver: file-content read APIs.
 *
 * Sibling to fat32.cpp (probe / dir / lookup) and fat32_write.cpp
 * (mutators). Houses the three read-side public entry points that
 * pull file bytes off disk via the cluster chain:
 *
 *   Fat32ReadFile        — bulk read from byte 0, capped at file size
 *   Fat32ReadAt          — offset-aware read for syscall cursors
 *   Fat32ReadFileStream  — cluster-by-cluster callback streaming
 *
 * All three consume the cross-TU primitives (g_scratch, Fat32Guard,
 * ReadFatEntry) declared in fat32_internal.h. Public fat32.h API
 * is unchanged — split is source-only.
 */

#include "fs/fat32.h"

#include "drivers/storage/block.h"
#include "fs/fat32_geometry.h"
#include "fs/fat32_internal.h"
#include "fs/fat32_write_bounds.h"
#include "log/klog.h"

namespace duetos::fs::fat32
{

using namespace internal;

i64 Fat32ReadFile(const Volume* v, const DirEntry* e, void* out, u64 max)
{
    Fat32Guard guard;
    if (v == nullptr || e == nullptr || out == nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::FS, "fs/fat32", "ReadFile: null arg");
        return -1;
    }
    if (!ValidateGeometry(*v, static_cast<u32>(sizeof(g_scratch))))
    {
        KLOG_WARN_A(::duetos::core::LogArea::FS, "fs/fat32", "ReadFile: invalid volume geometry");
        return -1;
    }
    if (max == 0 || e->size_bytes == 0 || e->first_cluster < 2)
        return 0;

    // Cap the copy at the file's declared size — overruns would
    // bleed cluster slack (zero-padding or the next file's data)
    // into the caller's buffer, which callers never want.
    const u64 want = (e->size_bytes < max) ? u64(e->size_bytes) : max;
    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
    u8* dst = static_cast<u8*>(out);
    u64 written = 0;
    u32 cluster = e->first_cluster;

    for (u32 step = 0; step < 65536; ++step)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
            break;
        const u64 lba = u64(v->data_start_sector) + u64(cluster - 2) * u64(v->sectors_per_cluster);
        const u64 need = want - written;
        if (need == 0)
            break;

        if (need >= cluster_bytes)
        {
            // Full-cluster transfer direct into caller's buffer —
            // no staging copy. Block-layer bounds-checks lba+count
            // against the partition's sector_count before dispatch.
            if (drivers::storage::BlockDeviceRead(v->block_handle, lba, v->sectors_per_cluster, dst + written) != 0)
            {
                KLOG_ERROR_AV(::duetos::core::LogArea::FS, "fs/fat32",
                              "ReadFile: BlockDeviceRead (full-cluster) failed at lba", lba);
                return -1;
            }
            written += cluster_bytes;
        }
        else
        {
            // Partial last cluster — read into the shared scratch
            // page, then copy exactly `need` bytes out so the
            // caller's buffer is never over-filled.
            if (drivers::storage::BlockDeviceRead(v->block_handle, lba, v->sectors_per_cluster, g_scratch) != 0)
            {
                KLOG_ERROR_AV(::duetos::core::LogArea::FS, "fs/fat32",
                              "ReadFile: BlockDeviceRead (partial) failed at lba", lba);
                return -1;
            }
            for (u64 i = 0; i < need; ++i)
                dst[written + i] = g_scratch[i];
            written += need;
            break;
        }
        cluster = ReadFatEntry(*v, cluster);
    }
    return static_cast<i64>(written);
}

namespace
{

// Sequential cluster-cursor cache for Fat32ReadAt.
//
// Keyed by (block_handle, first_cluster). Keeping 8 LRU slots lets
// multiple open files — or multiple cursors reading different offsets
// of one large archive (e.g. a 150 MiB Godot .pck) — advance in O(1)
// instead of re-walking tens of thousands of FAT clusters from cluster 0
// on every read.
//
// Reads/writes to `g_cluster_cursors` run strictly under `Fat32Guard`
// (`g_fat32_mutex`). Invalidation bumps `g_cluster_cursor_gen` atomically
// so even lockless paths (`Fat32Format`) void every cached cursor in O(1).
struct ClusterCursorEntry
{
    u64 gen; // matches g_cluster_cursor_gen when valid; 0 = empty
    u32 block_handle;
    u32 first_cluster;
    u64 cluster_idx; // 0-based index along the file's cluster chain
    u32 cluster;     // physical FAT32 cluster number at cluster_idx
    u64 last_use;    // monotonic LRU sequence under Fat32Guard
};

constexpr u32 kClusterCursorSlots = 8;
constinit ClusterCursorEntry g_cluster_cursors[kClusterCursorSlots] = {};
constinit u64 g_cluster_cursor_clock = 0;
constinit u64 g_cluster_cursor_gen = 1; // 0 reserved for empty slots

bool ClusterCursorLookup(u32 block_handle, u32 first_cluster, u64 target_idx, u64 gen, u64* start_idx_out,
                         u32* start_cluster_out, i32* matched_slot_out)
{
    i32 best_slot = -1;
    u64 best_idx = 0;
    u32 best_cluster = first_cluster;

    for (u32 i = 0; i < kClusterCursorSlots; ++i)
    {
        const auto& e = g_cluster_cursors[i];
        if (e.gen != gen || e.block_handle != block_handle || e.first_cluster != first_cluster)
            continue;
        if (e.cluster < 2 || e.cluster >= 0x0FFFFFF8u)
            continue;
        if (e.cluster_idx <= target_idx && (best_slot < 0 || e.cluster_idx > best_idx))
        {
            best_slot = static_cast<i32>(i);
            best_idx = e.cluster_idx;
            best_cluster = e.cluster;
        }
    }

    *start_idx_out = best_idx;
    *start_cluster_out = best_cluster;
    *matched_slot_out = best_slot;
    return best_slot >= 0;
}

void ClusterCursorStore(i32 matched_slot, u32 block_handle, u32 first_cluster, u64 final_idx, u32 final_cluster,
                        u64 gen)
{
    if (final_idx == 0 || final_cluster < 2 || final_cluster >= 0x0FFFFFF8u)
        return;

    u32 slot = kClusterCursorSlots;
    if (matched_slot >= 0 && static_cast<u32>(matched_slot) < kClusterCursorSlots)
    {
        const auto& existing = g_cluster_cursors[matched_slot];
        if (existing.gen == gen && existing.block_handle == block_handle && existing.first_cluster == first_cluster)
            slot = static_cast<u32>(matched_slot);
    }

    if (slot == kClusterCursorSlots)
    {
        u32 lru_slot = 0;
        u64 lru_use = ~u64{0};
        for (u32 i = 0; i < kClusterCursorSlots; ++i)
        {
            if (g_cluster_cursors[i].gen != gen)
            {
                slot = i;
                break;
            }
            if (g_cluster_cursors[i].last_use < lru_use)
            {
                lru_use = g_cluster_cursors[i].last_use;
                lru_slot = i;
            }
        }
        if (slot == kClusterCursorSlots)
            slot = lru_slot;
    }

    g_cluster_cursors[slot] = ClusterCursorEntry{
        .gen = gen,
        .block_handle = block_handle,
        .first_cluster = first_cluster,
        .cluster_idx = final_idx,
        .cluster = final_cluster,
        .last_use = ++g_cluster_cursor_clock,
    };
}

} // namespace

namespace internal
{

void Fat32InvalidateClusterCursorCache()
{
    u64 cur = __atomic_load_n(&g_cluster_cursor_gen, __ATOMIC_RELAXED);
    for (;;)
    {
        u64 next = cur + 1;
        if (next == 0)
            next = 1; // skip empty-slot sentinel on wrap
        if (__atomic_compare_exchange_n(&g_cluster_cursor_gen, &cur, next, /*weak=*/false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_RELAXED))
            return;
    }
}

} // namespace internal

i64 Fat32ReadAt(const Volume* v, const DirEntry* e, u64 offset, void* out, u64 len)
{
    Fat32Guard guard;
    if (v == nullptr || e == nullptr || out == nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::FS, "fs/fat32", "ReadAt: null arg");
        return -1;
    }
    if (len == 0)
        return 0;
    if (offset >= e->size_bytes || e->first_cluster < 2)
        return 0;

    const u64 max_readable = u64(e->size_bytes) - offset;
    const u64 want = (max_readable < len) ? max_readable : len;
    if (!ValidateGeometry(*v, static_cast<u32>(sizeof(g_scratch))))
    {
        KLOG_ERROR_AV(::duetos::core::LogArea::FS, "fs/fat32", "ReadAt: invalid volume geometry, sectors_per_cluster=",
                      static_cast<u64>(v->sectors_per_cluster));
        return -1;
    }
    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);

    // Bound cluster walks to the volume's actual data-cluster count (capped at
    // 1M clusters = 4 GiB at 4 KiB clusters) so corrupt self-loops cannot spin
    // forever while 150+ MiB files work across every valid cluster size.
    constexpr u64 kHardMaxChainClusters = 1048576ULL;
    const u32 vol_clusters = VolumeDataClusterCount(v->total_sectors, v->data_start_sector, v->sectors_per_cluster);
    const u64 max_clusters =
        (vol_clusters != 0 && u64(vol_clusters) < kHardMaxChainClusters) ? u64(vol_clusters) : kHardMaxChainClusters;
    const u64 skip_clusters = offset / cluster_bytes;
    if (skip_clusters >= max_clusters)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::FS, "fs/fat32",
                     "ReadAt: skip_clusters exceeds cap; skip_clusters=", skip_clusters);
        return -1;
    }

    const u64 gen_before = __atomic_load_n(&g_cluster_cursor_gen, __ATOMIC_ACQUIRE);
    u64 cur_idx = 0;
    u32 cluster = e->first_cluster;
    i32 matched_slot = -1;
    (void)ClusterCursorLookup(v->block_handle, e->first_cluster, skip_clusters, gen_before, &cur_idx, &cluster,
                              &matched_slot);

    while (cur_idx < skip_clusters)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
        {
            KLOG_WARN_AV(::duetos::core::LogArea::FS, "fs/fat32",
                         "ReadAt: chain ended before reaching offset; bad cluster=", static_cast<u64>(cluster));
            return -1;
        }
        cluster = ReadFatEntry(*v, cluster);
        ++cur_idx;
    }

    auto* dst = static_cast<u8*>(out);
    u64 written = 0;
    u64 in_cluster_off = offset % cluster_bytes;
    u64 last_valid_idx = cur_idx;
    u32 last_valid_cluster = cluster;
    bool have_valid_cursor = (cluster >= 2 && cluster < 0x0FFFFFF8u);

    for (u64 step = 0; step < max_clusters && written < want; ++step)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
            break;
        last_valid_idx = cur_idx;
        last_valid_cluster = cluster;
        have_valid_cursor = true;

        const u64 lba = u64(v->data_start_sector) + u64(cluster - 2) * u64(v->sectors_per_cluster);
        const u64 avail_in_cluster = cluster_bytes - in_cluster_off;
        const u64 need = want - written;
        const u64 take = (avail_in_cluster < need) ? avail_in_cluster : need;

        if (in_cluster_off == 0 && take == cluster_bytes)
        {
            if (drivers::storage::BlockDeviceRead(v->block_handle, lba, v->sectors_per_cluster, dst + written) != 0)
            {
                KLOG_ERROR_AV(::duetos::core::LogArea::FS, "fs/fat32", "ReadAt: BlockDeviceRead failed at lba", lba);
                return -1;
            }
        }
        else
        {
            if (drivers::storage::BlockDeviceRead(v->block_handle, lba, v->sectors_per_cluster, g_scratch) != 0)
            {
                KLOG_ERROR_AV(::duetos::core::LogArea::FS, "fs/fat32", "ReadAt: BlockDeviceRead failed at lba", lba);
                return -1;
            }
            for (u64 i = 0; i < take; ++i)
                dst[written + i] = g_scratch[in_cluster_off + i];
        }
        written += take;
        in_cluster_off = 0;
        if (written < want)
        {
            cluster = ReadFatEntry(*v, cluster);
            ++cur_idx;
        }
    }

    if (have_valid_cursor && last_valid_idx > 0 &&
        __atomic_load_n(&g_cluster_cursor_gen, __ATOMIC_ACQUIRE) == gen_before)
    {
        ClusterCursorStore(matched_slot, v->block_handle, e->first_cluster, last_valid_idx, last_valid_cluster,
                           gen_before);
    }
    return static_cast<i64>(written);
}

bool Fat32ReadFileStream(const Volume* v, const DirEntry* e, ReadChunkCb cb, void* ctx)
{
    Fat32Guard guard;
    if (v == nullptr || e == nullptr || cb == nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::FS, "fs/fat32", "ReadFileStream: null arg");
        return false;
    }
    if (e->size_bytes == 0 || e->first_cluster < 2)
        return true;
    if (!ValidateGeometry(*v, static_cast<u32>(sizeof(g_scratch))))
    {
        KLOG_ERROR_AV(::duetos::core::LogArea::FS, "fs/fat32",
                      "ReadFileStream: invalid volume geometry; sectors=", static_cast<u64>(v->sectors_per_cluster));
        return false;
    }

    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
    u64 remaining = e->size_bytes;
    u32 cluster = e->first_cluster;

    for (u32 step = 0; step < 65536; ++step)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
            break;
        if (remaining == 0)
            break;

        const u64 lba = u64(v->data_start_sector) + u64(cluster - 2) * u64(v->sectors_per_cluster);
        if (drivers::storage::BlockDeviceRead(v->block_handle, lba, v->sectors_per_cluster, g_scratch) != 0)
        {
            KLOG_ERROR_AV(::duetos::core::LogArea::FS, "fs/fat32", "ReadFileStream: BlockDeviceRead failed at lba",
                          lba);
            return false;
        }
        const u64 chunk = (remaining < cluster_bytes) ? remaining : cluster_bytes;
        if (!cb(g_scratch, chunk, ctx))
            return true; // caller asked us to stop — not an error
        remaining -= chunk;
        if (remaining == 0)
            break;
        // ReadFatEntry clobbers g_scratch; cb returned already so
        // the just-streamed bytes are safe to overwrite.
        cluster = ReadFatEntry(*v, cluster);
    }
    return true;
}

} // namespace duetos::fs::fat32
