/*
 * DuetOS — FAT32 filesystem driver: file-content read APIs.
 *
 * Sibling to fat32.cpp / fat32_dir.cpp / fat32_lookup.cpp / fat32_write.cpp.
 * Houses the three read-side public entry points:
 *
 *   Fat32ReadFile        — bulk read from byte 0, capped at file size
 *   Fat32ReadAt          — offset-aware read for syscall cursors
 *   Fat32ReadFileStream  — callback streaming in chunks of at most 4 KiB
 *
 * Each volume owns its own `Fat32VolumeGuard`, its own 4 KiB `VolumeScratch(v)`
 * staging buffer, and its own 8-slot sequential cluster-cursor cache so reads
 * across distinct mounted volumes execute completely in parallel.
 *
 * A cluster (up to 64 KiB) can be larger than the staging buffer: every loop
 * below reads it in ReadClusterPiece steps, and only the sectors it needs.
 */

#include "fs/fat32.h"

#include "drivers/storage/block.h"
#include "fs/fat32_geometry.h"
#include "fs/fat32_internal.h"
#include "fs/fat32_write_bounds.h"
#include "fs/fat32_write_internal.h"
#include "log/klog.h"

namespace duetos::fs::fat32
{

using namespace internal;

i64 Fat32ReadFile(const Volume* v, const DirEntry* e, void* out, u64 max)
{
    if (v == nullptr || e == nullptr || out == nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::FS, "fs/fat32", "ReadFile: null arg");
        return -1;
    }
    enum class ReadFileFail : u8
    {
        None,
        StaleOrUnmounted,
        InvalidGeometry,
        StaleEntry,
        IoError,
    };
    ReadFileFail fail = ReadFileFail::None;
    u64 failed_lba = 0;
    u64 written = 0;

    {
        Fat32VolumeGuard guard(v);
        if (!VolumeIsLiveLocked(v) || !EntryMatchesVolumeMount(*v, *e))
        {
            fail = ReadFileFail::StaleOrUnmounted;
        }
        else if (!ValidateGeometry(*v))
        {
            fail = ReadFileFail::InvalidGeometry;
        }
        else if (max != 0)
        {
            // `*e` is a snapshot taken under an EARLIER guard hold. A delete
            // plus a create between then and now can hand its clusters to
            // another file. For an identified entry (slot_pos != 0) resolve
            // the file incarnation (slot_pos, slot_gen) again under THIS hold
            // and read its LIVE chain and size; an incarnation that is gone
            // fails the read (same rule as Fat32WriteInPlace). An entry
            // without a slot identity is trusted as given.
            DirEntry live{};
            if (e->slot_pos != 0)
            {
                internal_write::RecordLoc loc{0, 0, internal_write::kNoOrphan};
                if (!internal_write::Fat32TrackResolve(*v, e->slot_pos, e->slot_gen, &loc) ||
                    !internal_write::Fat32RecordLoad(*v, loc, &live))
                {
                    fail = ReadFileFail::StaleEntry;
                }
                else
                {
                    e = &live;
                }
            }
            if (fail == ReadFileFail::None && e->size_bytes != 0 && e->first_cluster >= 2)
            {
                const u32 data_clusters =
                    VolumeDataClusterCount(v->total_sectors, v->data_start_sector, v->sectors_per_cluster);
                if (data_clusters == 0)
                {
                    fail = ReadFileFail::InvalidGeometry;
                }
                else
                {
                    u8* const scratch = VolumeScratch(v);
                    const u64 want = (e->size_bytes < max) ? u64(e->size_bytes) : max;
                    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
                    u8* dst = static_cast<u8*>(out);
                    u32 cluster = e->first_cluster;

                    for (u32 step = 0; step < 65536; ++step)
                    {
                        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
                            break;
                        if (u64(cluster - 2u) >= u64(data_clusters))
                        {
                            failed_lba = 0;
                            fail = ReadFileFail::IoError;
                            break;
                        }
                        const u64 need = want - written;
                        if (need == 0)
                            break;

                        // Always stage DMA through direct-mapped per-volume `scratch`
                        // rather than passing caller `dst` directly to BlockDeviceRead.
                        const u64 take = (need < cluster_bytes) ? need : cluster_bytes;
                        for (u64 off = 0; off < take;)
                        {
                            ClusterPiece piece{};
                            if (!ReadClusterPiece(*v, cluster, off, take - off, &piece))
                            {
                                failed_lba = piece.lba;
                                fail = ReadFileFail::IoError;
                                break;
                            }
                            for (u32 i = 0; i < piece.bytes; ++i)
                                dst[written + i] = scratch[piece.skip + i];
                            written += piece.bytes;
                            off += piece.bytes;
                        }
                        if (fail != ReadFileFail::None || take < cluster_bytes)
                            break;
                        // A link read error fails the read (never a short file).
                        u32 next = 0;
                        const FatLink link = ReadFatLink(*v, cluster, &next);
                        if (link == FatLink::Error)
                        {
                            failed_lba = 0;
                            fail = ReadFileFail::IoError;
                            break;
                        }
                        cluster = (link == FatLink::Next) ? next : 0x0FFFFFFFu;
                    }
                }
            }
        }
    }

    if (fail == ReadFileFail::StaleOrUnmounted)
        return -1;
    if (fail == ReadFileFail::InvalidGeometry)
    {
        KLOG_WARN_A(::duetos::core::LogArea::FS, "fs/fat32", "ReadFile: invalid volume geometry");
        return -1;
    }
    if (fail == ReadFileFail::StaleEntry)
    {
        KLOG_WARN_A(::duetos::core::LogArea::FS, "fs/fat32", "ReadFile: stale entry identity");
        return -1;
    }
    if (fail == ReadFileFail::IoError)
    {
        KLOG_ERROR_AV(::duetos::core::LogArea::FS, "fs/fat32", "ReadFile: BlockDeviceRead failed at lba", failed_lba);
        return -1;
    }
    return static_cast<i64>(written);
}

namespace
{

// Per-volume sequential cluster-cursor cache for Fat32ReadAt.
// Each volume slot owns 8 LRU slots + monotonic clock + atomic generation
// counter, protected for mutation strictly by that volume's mutex.
struct ClusterCursorEntry
{
    u64 gen;
    u64 mount_incarnation;
    u32 block_handle;
    u32 first_cluster;
    u64 cluster_idx;
    u32 cluster;
    u64 last_use;
};

constexpr u32 kClusterCursorSlots = 8;

struct VolumeClusterCursorCache
{
    u64 gen = 1; // 0 reserved for empty slots
    u64 clock = 0;
    ClusterCursorEntry slots[kClusterCursorSlots] = {};
};

#ifdef DUETOS_HOST_TEST
VolumeClusterCursorCache g_cluster_caches[kMaxVolumes] = {};
#else
constinit VolumeClusterCursorCache g_cluster_caches[kMaxVolumes] = {};
#endif

bool ClusterCursorLookup(const VolumeClusterCursorCache& cache, u64 mount_incarnation, u32 block_handle,
                         u32 first_cluster, u64 target_idx, u64 gen, u64* start_idx_out, u32* start_cluster_out,
                         i32* matched_slot_out)
{
    i32 best_slot = -1;
    u64 best_idx = 0;
    u32 best_cluster = first_cluster;

    for (u32 i = 0; i < kClusterCursorSlots; ++i)
    {
        const auto& e = cache.slots[i];
        if (e.gen != gen || e.mount_incarnation != mount_incarnation || e.block_handle != block_handle ||
            e.first_cluster != first_cluster)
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

void ClusterCursorStore(VolumeClusterCursorCache& cache, i32 matched_slot, u64 mount_incarnation, u32 block_handle,
                        u32 first_cluster, u64 final_idx, u32 final_cluster, u64 gen)
{
    if (final_idx == 0 || final_cluster < 2 || final_cluster >= 0x0FFFFFF8u)
        return;

    u32 slot = kClusterCursorSlots;
    if (matched_slot >= 0 && static_cast<u32>(matched_slot) < kClusterCursorSlots)
    {
        const auto& existing = cache.slots[matched_slot];
        if (existing.gen == gen && existing.mount_incarnation == mount_incarnation &&
            existing.block_handle == block_handle && existing.first_cluster == first_cluster)
            slot = static_cast<u32>(matched_slot);
    }

    if (slot == kClusterCursorSlots)
    {
        u32 lru_slot = 0;
        u64 lru_use = ~u64{0};
        for (u32 i = 0; i < kClusterCursorSlots; ++i)
        {
            if (cache.slots[i].gen != gen)
            {
                slot = i;
                break;
            }
            if (cache.slots[i].last_use < lru_use)
            {
                lru_use = cache.slots[i].last_use;
                lru_slot = i;
            }
        }
        if (slot == kClusterCursorSlots)
            slot = lru_slot;
    }

    cache.slots[slot] = ClusterCursorEntry{
        .gen = gen,
        .mount_incarnation = mount_incarnation,
        .block_handle = block_handle,
        .first_cluster = first_cluster,
        .cluster_idx = final_idx,
        .cluster = final_cluster,
        .last_use = ++cache.clock,
    };
}

} // namespace

namespace internal
{

void Fat32InvalidateClusterCursorCache(const Volume* v)
{
    if (v != nullptr)
    {
        (void)AtomicBumpNonZeroGen(&g_cluster_caches[VolumeSlotIndex(v)].gen);
        return;
    }
    for (u32 i = 0; i < kMaxVolumes; ++i)
        (void)AtomicBumpNonZeroGen(&g_cluster_caches[i].gen);
}

} // namespace internal

// GAP: no slot-identity recheck here: the caller's snapshot first_cluster/size_bytes is trusted (stale after delete+reuse). Only Fat32ReadFile rechecks (triage-B S10 partial).
i64 Fat32ReadAt(const Volume* v, const DirEntry* e, u64 offset, void* out, u64 len)
{
    if (v == nullptr || e == nullptr || out == nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::FS, "fs/fat32", "ReadAt: null arg");
        return -1;
    }

    enum class ReadAtFail : u8
    {
        None,
        StaleOrUnmounted,
        InvalidGeometry,
        SkipExceedsCap,
        ChainEndedEarly,
        IoError,
    };
    ReadAtFail fail = ReadAtFail::None;
    u64 fail_val = 0;
    u64 written = 0;

    {
        Fat32VolumeGuard guard(v);
        if (!VolumeIsLiveLocked(v) || !EntryMatchesVolumeMount(*v, *e))
        {
            fail = ReadAtFail::StaleOrUnmounted;
        }
        else if (len == 0 || offset >= e->size_bytes || e->first_cluster < 2)
        {
            // Live mount, matched incarnation, nothing to read.
        }
        else if (!ValidateGeometry(*v))
        {
            fail = ReadAtFail::InvalidGeometry;
            fail_val = static_cast<u64>(v->sectors_per_cluster);
        }
        else
        {
            const u64 max_readable = u64(e->size_bytes) - offset;
            const u64 want = (max_readable < len) ? max_readable : len;
            const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);

            constexpr u64 kHardMaxChainClusters = 1048576ULL;
            const u32 vol_clusters =
                VolumeDataClusterCount(v->total_sectors, v->data_start_sector, v->sectors_per_cluster);
            const u64 max_clusters = (vol_clusters != 0 && u64(vol_clusters) < kHardMaxChainClusters)
                                         ? u64(vol_clusters)
                                         : kHardMaxChainClusters;
            const u64 skip_clusters = offset / cluster_bytes;
            if (vol_clusters == 0)
            {
                fail = ReadAtFail::InvalidGeometry;
                fail_val = static_cast<u64>(v->total_sectors);
            }
            else if (skip_clusters >= max_clusters)
            {
                fail = ReadAtFail::SkipExceedsCap;
                fail_val = skip_clusters;
            }
            else
            {
                u8* const scratch = VolumeScratch(v);
                VolumeClusterCursorCache& cache = g_cluster_caches[VolumeSlotIndex(v)];

                const u64 gen_before = AtomicLoadAcquire(&cache.gen);
                u64 cur_idx = 0;
                u32 cluster = e->first_cluster;
                i32 matched_slot = -1;
                (void)ClusterCursorLookup(cache, v->mount_incarnation, v->block_handle, e->first_cluster, skip_clusters,
                                          gen_before, &cur_idx, &cluster, &matched_slot);

                while (cur_idx < skip_clusters)
                {
                    if (cluster < 2 || cluster >= 0x0FFFFFF8u || u64(cluster - 2u) >= u64(vol_clusters))
                    {
                        fail = ReadAtFail::ChainEndedEarly;
                        fail_val = static_cast<u64>(cluster);
                        break;
                    }
                    u32 next = 0;
                    const FatLink link = ReadFatLink(*v, cluster, &next);
                    if (link == FatLink::Error)
                    {
                        fail = ReadAtFail::IoError;
                        fail_val = 0;
                        break;
                    }
                    cluster = (link == FatLink::Next) ? next : 0x0FFFFFFFu;
                    ++cur_idx;
                }

                if (fail == ReadAtFail::None)
                {
                    auto* dst = static_cast<u8*>(out);
                    u64 in_cluster_off = offset % cluster_bytes;
                    u64 last_valid_idx = cur_idx;
                    u32 last_valid_cluster = cluster;
                    bool have_valid_cursor =
                        (cluster >= 2 && cluster < 0x0FFFFFF8u && u64(cluster - 2u) < u64(vol_clusters));

                    for (u64 step = 0; step < max_clusters && written < want; ++step)
                    {
                        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
                            break;
                        if (u64(cluster - 2u) >= u64(vol_clusters))
                        {
                            fail = ReadAtFail::IoError;
                            fail_val = static_cast<u64>(cluster);
                            break;
                        }
                        last_valid_idx = cur_idx;
                        last_valid_cluster = cluster;
                        have_valid_cursor = true;

                        const u64 avail_in_cluster = cluster_bytes - in_cluster_off;
                        const u64 need = want - written;
                        const u64 take = (avail_in_cluster < need) ? avail_in_cluster : need;
                        for (u64 done = 0; done < take;)
                        {
                            ClusterPiece piece{};
                            if (!ReadClusterPiece(*v, cluster, in_cluster_off + done, take - done, &piece))
                            {
                                fail = ReadAtFail::IoError;
                                fail_val = piece.lba;
                                break;
                            }
                            for (u32 i = 0; i < piece.bytes; ++i)
                                dst[written + i] = scratch[piece.skip + i];
                            written += piece.bytes;
                            done += piece.bytes;
                        }
                        if (fail != ReadAtFail::None)
                            break;
                        in_cluster_off = 0;
                        if (written < want)
                        {
                            u32 next = 0;
                            const FatLink link = ReadFatLink(*v, cluster, &next);
                            if (link == FatLink::Error)
                            {
                                fail = ReadAtFail::IoError;
                                fail_val = 0;
                                break;
                            }
                            cluster = (link == FatLink::Next) ? next : 0x0FFFFFFFu;
                            ++cur_idx;
                        }
                    }

                    if (fail == ReadAtFail::None && have_valid_cursor && last_valid_idx > 0 &&
                        AtomicLoadAcquire(&cache.gen) == gen_before)
                    {
                        ClusterCursorStore(cache, matched_slot, v->mount_incarnation, v->block_handle, e->first_cluster,
                                           last_valid_idx, last_valid_cluster, gen_before);
                    }
                }
            }
        }
    }

    if (fail == ReadAtFail::StaleOrUnmounted)
        return -1;
    if (fail == ReadAtFail::InvalidGeometry)
    {
        KLOG_ERROR_AV(::duetos::core::LogArea::FS, "fs/fat32",
                      "ReadAt: invalid volume geometry, sectors_per_cluster=", fail_val);
        return -1;
    }
    if (fail == ReadAtFail::SkipExceedsCap)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::FS, "fs/fat32",
                     "ReadAt: skip_clusters exceeds cap; skip_clusters=", fail_val);
        return -1;
    }
    if (fail == ReadAtFail::ChainEndedEarly)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::FS, "fs/fat32",
                     "ReadAt: chain ended before reaching offset; bad cluster=", fail_val);
        return -1;
    }
    if (fail == ReadAtFail::IoError)
    {
        KLOG_ERROR_AV(::duetos::core::LogArea::FS, "fs/fat32", "ReadAt: BlockDeviceRead failed at lba", fail_val);
        return -1;
    }
    return static_cast<i64>(written);
}

// GAP: no slot-identity recheck here either (see Fat32ReadAt); stale snapshot is trusted.
bool Fat32ReadFileStream(const Volume* v, const DirEntry* e, ReadChunkCb cb, void* ctx)
{
    if (v == nullptr || e == nullptr || cb == nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::FS, "fs/fat32", "ReadFileStream: null arg");
        return false;
    }

    enum class StreamFail : u8
    {
        None,
        StaleOrUnmounted,
        InvalidGeometry,
        IoError,
    };
    StreamFail fail = StreamFail::None;
    u64 fail_val = 0;

    {
        Fat32VolumeGuard guard(v);
        if (!VolumeIsLiveLocked(v) || !EntryMatchesVolumeMount(*v, *e))
        {
            fail = StreamFail::StaleOrUnmounted;
        }
        else if (e->size_bytes == 0 || e->first_cluster < 2)
        {
            // Live mount, matched incarnation, empty file.
        }
        else if (!ValidateGeometry(*v))
        {
            fail = StreamFail::InvalidGeometry;
            fail_val = static_cast<u64>(v->sectors_per_cluster);
        }
        else
        {
            const u32 data_clusters =
                VolumeDataClusterCount(v->total_sectors, v->data_start_sector, v->sectors_per_cluster);
            if (data_clusters == 0)
            {
                fail = StreamFail::InvalidGeometry;
                fail_val = static_cast<u64>(v->total_sectors);
            }
            else
            {
                u8* const scratch = VolumeScratch(v);
                const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
                u64 remaining = e->size_bytes;
                u32 cluster = e->first_cluster;

                for (u32 step = 0; step < 65536; ++step)
                {
                    if (cluster < 2 || cluster >= 0x0FFFFFF8u)
                        break;
                    if (u64(cluster - 2u) >= u64(data_clusters))
                    {
                        fail_val = static_cast<u64>(cluster);
                        fail = StreamFail::IoError;
                        break;
                    }
                    if (remaining == 0)
                        break;

                    // The callback may re-enter FAT32 and reuse the scratch
                    // (trash.cpp copies a file this way), so nothing read
                    // before it is used after it: each piece is read afresh.
                    const u64 in_cluster = (remaining < cluster_bytes) ? remaining : cluster_bytes;
                    for (u64 off = 0; off < in_cluster;)
                    {
                        ClusterPiece piece{};
                        if (!ReadClusterPiece(*v, cluster, off, in_cluster - off, &piece))
                        {
                            fail_val = piece.lba;
                            fail = StreamFail::IoError;
                            break;
                        }
                        if (!cb(scratch + piece.skip, piece.bytes, ctx))
                            return true; // caller asked us to stop — not an error
                        off += piece.bytes;
                    }
                    if (fail != StreamFail::None)
                        break;
                    remaining -= in_cluster;
                    if (remaining == 0)
                        break;
                    u32 next = 0;
                    const FatLink link = ReadFatLink(*v, cluster, &next);
                    if (link == FatLink::Error)
                    {
                        fail_val = 0;
                        fail = StreamFail::IoError;
                        break;
                    }
                    cluster = (link == FatLink::Next) ? next : 0x0FFFFFFFu;
                }
            }
        }
    }

    if (fail == StreamFail::StaleOrUnmounted)
        return false;
    if (fail == StreamFail::InvalidGeometry)
    {
        KLOG_ERROR_AV(::duetos::core::LogArea::FS, "fs/fat32",
                      "ReadFileStream: invalid volume geometry; sectors=", fail_val);
        return false;
    }
    if (fail == StreamFail::IoError)
    {
        KLOG_ERROR_AV(::duetos::core::LogArea::FS, "fs/fat32", "ReadFileStream: BlockDeviceRead failed at lba",
                      fail_val);
        return false;
    }
    return true;
}

} // namespace duetos::fs::fat32
