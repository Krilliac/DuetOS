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
 * All three share ReadChain: clusters that are adjacent on disk are read with
 * one command of up to kRunBytes, through a StagingBuffer (never straight into
 * caller memory), and only the sectors that hold wanted bytes are transferred.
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

namespace
{

enum class ChainRead : u8
{
    Done,       // every wanted byte was handed out
    ChainEnded, // the chain (or the cluster limit) ended first
    Stopped,    // the sink asked to stop
    Error,      // read error, or a cluster number that is not a data cluster
};

// Where ReadChain is. In: the cluster to start in and its index in the file.
// Out: the bytes handed out, on Done and ChainEnded the last cluster read from
// (as given if none was), and on Error the failing LBA (0: a FAT link).
struct ChainPos
{
    u32 cluster;
    u64 index;
    u64 done;
    u64 failed_lba;
};

// Hand `want` bytes of the chain at `pos`, from byte `offset` (inside its
// first cluster) on, to `sink(const u8* data, u32 bytes)` in file order. The
// data is valid during the call only; the sink returns false to stop. At most
// `max_clusters` clusters are read, so a looping chain ends. Data passes
// through `buf` (`buf_bytes`: a power of two, at least a sector), which holds
// nothing across a sink call: the sink may use the volume itself.
// Caller holds the volume guard and has validated the geometry.
template <typename Sink>
ChainRead ReadChain(const Volume& v, u8* buf, u32 buf_bytes, u64 offset, u64 want, u64 max_clusters, ChainPos* pos,
                    Sink&& sink)
{
    const u64 cluster_bytes = u64(v.sectors_per_cluster) * u64(v.bytes_per_sector);
    const u64 clusters_per_buf = buf_bytes > cluster_bytes ? buf_bytes / cluster_bytes : 1u;
    const u32 data_clusters = VolumeDataClusterCount(v.total_sectors, v.data_start_sector, v.sectors_per_cluster);
    u32 cluster = pos->cluster;
    u64 index = pos->index;
    pos->done = 0;
    pos->failed_lba = 0;
    while (pos->done < want)
    {
        if (max_clusters == 0 || cluster < 2 || cluster >= 0x0FFFFFF8u)
            return ChainRead::ChainEnded;
        if (u64(cluster - 2u) >= u64(data_clusters))
            return ChainRead::Error;

        // As many clusters as the request needs, one buffer holds and the
        // limit allows: they are one command when the buffer is long enough.
        u64 clusters = (offset + (want - pos->done) + cluster_bytes - 1u) / cluster_bytes;
        clusters = clusters < clusters_per_buf ? clusters : clusters_per_buf;
        clusters = clusters < max_clusters ? clusters : max_clusters;
        const u32 run = ChainRunLength(v, cluster, clusters);
        max_clusters -= run;
        const u64 run_end = u64(run) * cluster_bytes;
        while (offset < run_end && pos->done < want)
        {
            ClusterPiece piece{};
            if (!RunPieceAt(v, cluster, run, offset, want - pos->done, buf_bytes, &piece) ||
                VolumeBlockRead(v, piece.lba, piece.sectors, buf) != 0)
            {
                pos->failed_lba = piece.lba;
                return ChainRead::Error;
            }
            if (!sink(static_cast<const u8*>(buf + piece.skip), piece.bytes))
                return ChainRead::Stopped;
            pos->done += piece.bytes;
            offset += piece.bytes;
        }
        pos->cluster = cluster + run - 1u;
        pos->index = index + run - 1u;
        if (pos->done == want)
            break;
        // A link read error fails the read (never a short file).
        offset = 0;
        u32 next = 0;
        const FatLink link = ReadFatLink(v, cluster + run - 1u, &next);
        if (link == FatLink::Error)
            return ChainRead::Error;
        if (link == FatLink::End)
            return ChainRead::ChainEnded;
        cluster = next;
        index += run;
    }
    return ChainRead::Done;
}

// ReadChain sink: append to caller memory.
struct CopySink
{
    u8* dst;
    bool operator()(const u8* data, u32 bytes)
    {
        CopyBytes(dst, data, bytes);
        dst += bytes;
        return true;
    }
};

// Fat32ReadFile and Fat32ReadFileStream stop after this many clusters.
constexpr u64 kMaxStreamClusters = 65536u;

} // namespace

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
                    const u64 want = (e->size_bytes < max) ? u64(e->size_bytes) : max;
                    const StagingBuffer buf(*v, want);
                    ChainPos pos{e->first_cluster, 0, 0, 0};
                    const ChainRead end = ReadChain(*v, buf.data(), buf.bytes(), 0, want, kMaxStreamClusters, &pos,
                                                    CopySink{static_cast<u8*>(out)});
                    written = pos.done;
                    if (end == ChainRead::Error)
                    {
                        failed_lba = pos.failed_lba;
                        fail = ReadFileFail::IoError;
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
                    const StagingBuffer buf(*v, want);
                    ChainPos pos{cluster, cur_idx, 0, 0};
                    const ChainRead end = ReadChain(*v, buf.data(), buf.bytes(), offset % cluster_bytes, want,
                                                    max_clusters, &pos, CopySink{static_cast<u8*>(out)});
                    written = pos.done;
                    if (end == ChainRead::Error)
                    {
                        fail = ReadAtFail::IoError;
                        fail_val = pos.failed_lba;
                    }
                    else if (pos.done != 0 && pos.index > 0 && AtomicLoadAcquire(&cache.gen) == gen_before)
                    {
                        // The next read of this file most likely starts here.
                        ClusterCursorStore(cache, matched_slot, v->mount_incarnation, v->block_handle, e->first_cluster,
                                           pos.index, pos.cluster, gen_before);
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
                // One callback gets at most a cluster and at most 4 KiB
                // (fat32.h). It may re-enter FAT32 and reuse the volume
                // scratch (trash.cpp copies a file this way), so data staged
                // in the scratch is read one chunk at a time; a buffer of our
                // own holds many.
                const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
                const u32 chunk = cluster_bytes < kScratchBytes ? static_cast<u32>(cluster_bytes) : kScratchBytes;
                const StagingBuffer buf(*v, e->size_bytes);
                const auto in_chunks = [cb, ctx, chunk](const u8* data, u32 bytes)
                {
                    for (u32 at = 0; at < bytes; at += chunk)
                    {
                        if (!cb(data + at, bytes - at < chunk ? bytes - at : chunk, ctx))
                            return false; // caller asked us to stop — not an error
                    }
                    return true;
                };
                ChainPos pos{e->first_cluster, 0, 0, 0};
                const ChainRead end = ReadChain(*v, buf.data(), buf.owned() ? buf.bytes() : chunk, 0, e->size_bytes,
                                                kMaxStreamClusters, &pos, in_chunks);
                if (end == ChainRead::Error)
                {
                    fail = StreamFail::IoError;
                    fail_val = pos.failed_lba;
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
