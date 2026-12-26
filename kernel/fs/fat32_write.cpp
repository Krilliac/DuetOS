/*
 * DuetOS — FAT32 filesystem driver: file-content mutation path.
 *
 * Sibling to fat32_create.cpp (directory-mutation path) and the
 * read-side TUs (fat32.cpp / fat32_dir.cpp / fat32_lookup.cpp /
 * fat32_read.cpp). Houses the public Fat32* entries that mutate
 * existing files in place — write/append/truncate — plus the
 * private workers behind them.
 *
 * Cross-TU helpers shared with fat32_create.cpp (FAT-table
 * mutators, on-disk dir walker, free-slot finder, path resolver)
 * live below in `namespace duetos::fs::fat32::internal_write` and
 * are declared in fat32_write_internal.h. Read-side primitives
 * (g_scratch, Fat32Guard, ReadFatLink, WalkDirChain, ...) come
 * from fat32_internal.h.
 */

#include "fs/fat32.h"

#include "diag/kdbg.h"
#include "log/klog.h"
#include "diag/log_names.h"
#include "drivers/storage/block.h"
#include "fs/fat32_geometry.h"
#include "fs/fat32_internal.h"
#include "fs/fat32_write_bounds.h"
#include "fs/fat32_write_internal.h"
#include "fs/quota_hooks.h"
#include "util/compiler.h"

#ifndef DUETOS_HOST_TEST
#include "debug/probes.h"
#endif

namespace duetos::fs::fat32
{

using namespace internal;

namespace internal_write
{

namespace
{

constexpr u32 kEndOfChain = 0x0FFFFFFFu;

// Free runs taken per FAT search. A fragmented volume needs several rounds.
constexpr u32 kExtentBatch = 32;

struct ClusterExtent
{
    u32 first;
    u32 count;
};

// What WriteFatExtents stores.
enum class FatFill : u8
{
    Chain, // each cluster links to the next one of the list, the last to `last`
    Free,  // 0
};

// Write the FAT entries of `n` extents in every FAT copy, with one read and one
// write per group of adjacent FAT sectors (up to the scratch size). Only sectors
// that hold a listed entry are written; the top 4 bits of every entry are kept.
// The caller lists each cluster once. On false some entries may be written.
bool WriteFatExtents(const Volume& v, const ClusterExtent* ext, u32 n, FatFill fill, u32 last)
{
    if (v.read_only || !ValidateGeometry(v))
        return false;
    // Before any metadata write (it reuses the scratch, so it goes first).
    if (!Fat32MarkDirty(v))
        return false;
    // Reject reserved clusters (< 2), clusters beyond the volume's data
    // region, and FAT entries past fat_size_sectors so a corrupt chain link
    // can never overwrite FAT[0]/FAT[1] or sectors outside the FAT table.
    const u32 data_clusters =
        internal::VolumeDataClusterCount(v.total_sectors, v.data_start_sector, v.sectors_per_cluster);
    const auto valid = [&](u64 cluster)
    {
        u64 sec = 0;
        u32 at = 0;
        return cluster <= kClusterNumberMask &&
               internal::CheckedFatEntryLocation(static_cast<u32>(cluster), v.bytes_per_sector, v.fat_size_sectors,
                                                 data_clusters, &sec, &at);
    };
    for (u32 i = 0; i < n; ++i)
    {
        if (ext[i].count == 0 || !valid(ext[i].first) || !valid(u64(ext[i].first) + ext[i].count - 1u))
            return false;
    }

    u8* const scratch = VolumeScratch(&v);
    const u32 per_sector = v.bytes_per_sector / 4u;
    const u32 window = kScratchBytes / v.bytes_per_sector;
    bool ok = true;
    for (u32 copy = 0; copy < v.num_fats && ok; ++copy)
    {
        const u64 fat = u64(v.reserved_sectors) + u64(copy) * u64(v.fat_size_sectors);
        for (u32 i = 0, k = 0; i < n && ok;)
        {
            // The FAT sectors [lo, hi] the next entries touch without a gap.
            const u32 lo = (ext[i].first + k) / per_sector;
            u32 hi = lo;
            for (u32 j = i; j < n; ++j)
            {
                const u32 from = (ext[j].first + (j == i ? k : 0u)) / per_sector;
                const u32 to = (ext[j].first + ext[j].count - 1u) / per_sector;
                if (from < lo || from > hi + 1u || from >= lo + window)
                    break;
                const u32 end = to < lo + window ? to : lo + window - 1u;
                hi = end > hi ? end : hi;
                if (end != to)
                    break;
            }
            ok = VolumeBlockRead(v, fat + lo, hi - lo + 1u, scratch) == 0;
            while (ok && i < n)
            {
                const u32 cluster = ext[i].first + k;
                const u32 sec = cluster / per_sector;
                if (sec < lo || sec > hi)
                    break;
                u32 value = 0;
                if (fill == FatFill::Chain)
                    value = k + 1u < ext[i].count ? cluster + 1u : (i + 1u < n ? ext[i + 1u].first : last);
                u8* const entry = scratch + u64(sec - lo) * v.bytes_per_sector + (cluster % per_sector) * 4u;
                const u32 merged = (LeU32(entry) & ~kClusterNumberMask) | (value & kClusterNumberMask);
                entry[0] = static_cast<u8>(merged & 0xFF);
                entry[1] = static_cast<u8>((merged >> 8) & 0xFF);
                entry[2] = static_cast<u8>((merged >> 16) & 0xFF);
                entry[3] = static_cast<u8>((merged >> 24) & 0xFF);
                if (++k == ext[i].count)
                {
                    k = 0;
                    ++i;
                }
            }
            ok = ok && VolumeBlockWrite(v, fat + lo, hi - lo + 1u, scratch) == 0;
        }
    }
    // The FAT on disk changed under the cache, also when a write failed: that
    // one, or an earlier one, may have reached the media.
    Fat32InvalidateFatCache(&v);
    return ok;
}

// Find up to `want` free clusters (FAT entry == 0) as at most `cap` extents,
// in the order the search meets them. Writes nothing. Returns the clusters
// found: 0 on a full disk or an I/O error, less than `want` when `cap` is
// reached or the rest cannot be found. Capped at kFat32AllocScanHardCap so a
// pathological volume can't spin forever. The search starts from this volume's
// rover hint and wraps, so it covers the whole FAT before the volume is full.
u32 FindFreeExtents(const Volume& v, u32 want, ClusterExtent* out, u32 cap, u32* out_count)
{
    *out_count = 0;
    if (v.read_only || want == 0 || !ValidateGeometry(v))
        return 0;
    const u32 hard_cap = internal::CheckedAllocClusterCap(v.bytes_per_sector, v.fat_size_sectors, v.total_sectors,
                                                          v.data_start_sector, v.sectors_per_cluster);
    if (hard_cap <= 2)
        return 0;
    u8* const scratch = VolumeScratch(&v);
    const u32 per_sector = v.bytes_per_sector / 4u;
    u32 start = *VolumeAllocRover(&v);
    if (start < 2 || start >= hard_cap)
        start = 2;

    u32 found = 0;
    for (u32 pass = 0; pass < 2u; ++pass)
    {
        const u32 stop = pass == 0u ? hard_cap : start;
        for (u32 cluster = pass == 0u ? start : 2u; cluster < stop;)
        {
            u64 first_sec = 0;
            const u32 sectors = ReadFatWindow(v, cluster / per_sector, scratch, &first_sec);
            if (sectors == 0)
                return found;
            const u64 base = first_sec * per_sector;
            const u64 base_end = base + u64(sectors) * per_sector;
            const u32 end = base_end < stop ? static_cast<u32>(base_end) : stop;
            for (; cluster < end; ++cluster)
            {
                // Some tiny fixture images leave the root directory cluster's
                // FAT entry clear even though the BPB names it as live. Never
                // hand it out as file data; doing so aliases file writes over
                // the root directory and corrupts later directory walks.
                if (cluster == v.root_cluster || (LeU32(scratch + (cluster - base) * 4u) & kClusterNumberMask) != 0)
                    continue;
                if (*out_count != 0 && out[*out_count - 1u].first + out[*out_count - 1u].count == cluster &&
                    out[*out_count - 1u].count < kMaxRunClusters)
                    ++out[*out_count - 1u].count;
                else if (*out_count == cap)
                    return found;
                else
                    out[(*out_count)++] = ClusterExtent{cluster, 1u};
                if (++found == want)
                    return found;
            }
        }
    }
    return found;
}

} // namespace

// Write a FAT32 entry, preserving the top 4 reserved bits from
// whatever was there. Mirrors the update to BOTH FAT copies so
// the on-disk mirror stays in sync. Returns true on success.
bool WriteFatEntry(const Volume& v, u32 cluster, u32 value)
{
    const ClusterExtent one{cluster, 1u};
    return WriteFatExtents(v, &one, 1u, FatFill::Chain, value);
}

// Find a free cluster, mark it as EOC in BOTH FAT copies, and return its
// number. Returns 0 on full-disk or I/O error.
u32 AllocateFreeCluster(const Volume& v)
{
    ClusterExtent one{};
    u32 n = 0;
    if (FindFreeExtents(v, 1u, &one, 1u, &n) == 0 || !Fat32MarkDirty(v))
        return 0;
    if (!WriteFatEntry(v, one.first, kEndOfChain))
    {
        // The mark may be on disk in one copy or both: take it back.
        if (!WriteFatEntry(v, one.first, 0))
            Fat32LeakUnpublished(v, one.first, "allocate: FAT mark write failed");
        return 0;
    }
    *VolumeAllocRover(&v) = one.first + 1u;
    return one.first;
}

// Overwrite a cluster's data sectors with zeros — called on newly
// allocated clusters so slack bytes beyond the caller-written
// region don't leak whatever was left on disk.
bool ZeroCluster(const Volume& v, u32 cluster)
{
    if (v.read_only || cluster < 2 || !ValidateGeometry(v))
        return false;
    u8* const scratch = VolumeScratch(&v);
    const u64 cluster_bytes = u64(v.sectors_per_cluster) * u64(v.bytes_per_sector);
    VZero(scratch, (cluster_bytes < kScratchBytes) ? cluster_bytes : kScratchBytes);
    for (u64 off = 0; off < cluster_bytes;)
    {
        ClusterPiece piece{};
        if (!ClusterPieceAt(v, cluster, off, cluster_bytes - off, &piece) ||
            VolumeBlockWrite(v, piece.lba, piece.sectors, scratch) != 0)
            return false;
        off += piece.bytes;
    }
    return true;
}

namespace
{

// Write to a run of `clusters` adjacent clusters from byte `offset` on: `len`
// bytes of `src` (zeros when null). `fresh`: the clusters hold no file data yet
// and `offset` is on a cluster border; the rest of the run is filled with zeros,
// so nothing of the old disk contents stays behind the data. Otherwise the bytes
// around the range that share its sectors are read and kept.
// `src` must not be the staging buffer. On false part may be on disk.
bool StoreRun(const Volume& v, const StagingBuffer& buf, u32 first, u32 clusters, u64 offset, const u8* src, u64 len,
              bool fresh)
{
    const u32 bps = v.bytes_per_sector;
    const u64 end = fresh ? u64(clusters) * v.sectors_per_cluster * bps : offset + len;
    u8* const data = buf.data();
    for (u64 at = offset; at < end;)
    {
        ClusterPiece piece{};
        if (!RunPieceAt(v, first, clusters, at, end - at, buf.bytes(), &piece))
            return false;
        if (!piece.whole)
        {
            // Only the first and the last sector can be partly covered.
            const u32 last = piece.sectors - 1u;
            if (u64(piece.sectors) * bps <= kScratchBytes)
            {
                if (VolumeBlockRead(v, piece.lba, piece.sectors, data) != 0)
                    return false;
            }
            else if ((piece.skip != 0 && VolumeBlockRead(v, piece.lba, 1, data) != 0) ||
                     ((piece.skip + piece.bytes) % bps != 0 &&
                      VolumeBlockRead(v, piece.lba + last, 1, data + u64(last) * bps) != 0))
            {
                return false;
            }
        }
        const u64 done = at - offset;
        u64 copy = (src != nullptr && done < len) ? len - done : 0;
        copy = copy < piece.bytes ? copy : piece.bytes;
        if (copy != 0)
            CopyBytes(data + piece.skip, src + done, copy);
        ZeroBytes(data + piece.skip + copy, piece.bytes - copy);
        if (VolumeBlockWrite(v, piece.lba, piece.sectors, data) != 0)
            return false;
        at += piece.bytes;
    }
    return true;
}

// StoreRun over `clusters` clusters of the chain from `cluster` on, one run of
// adjacent clusters at a time. `offset` is below one cluster. False also when
// the chain ends first or a link cannot be read.
bool StoreInChain(const Volume& v, const StagingBuffer& buf, u32 cluster, u64 clusters, u64 offset, const u8* src,
                  u64 len, bool fresh)
{
    const u64 cluster_bytes = u64(v.sectors_per_cluster) * v.bytes_per_sector;
    for (u64 done = 0;;)
    {
        const u32 run = ChainRunLength(v, cluster, clusters);
        const u64 room = run * cluster_bytes - offset;
        const u64 n = (len - done) < room ? len - done : room;
        if (!StoreRun(v, buf, cluster, run, offset, src != nullptr ? src + done : nullptr, n, fresh))
            return false;
        done += n;
        offset = 0;
        clusters -= run;
        if (clusters == 0)
            return done == len;
        u32 next = 0;
        if (ReadFatLink(v, cluster + run - 1u, &next) != FatLink::Next)
            return false;
        cluster = next;
    }
}

} // namespace

bool Fat32BuildChain(const Volume& v, const u8* src, u64 len, FreshChain* out)
{
    *out = FreshChain{};
    if (v.read_only || len == 0 || len > internal::kFat32MaxFileSize || !ValidateGeometry(v) || !Fat32MarkDirty(v))
        return false;
    const u64 cluster_bytes = u64(v.sectors_per_cluster) * v.bytes_per_sector;
    u32 left = static_cast<u32>((len + cluster_bytes - 1u) / cluster_bytes);
    const StagingBuffer buf(v, left * cluster_bytes);
    // ext[0] is the last cluster of the rounds before: its link is written
    // together with the marks of this round.
    ClusterExtent ext[1u + kExtentBatch];
    ClusterExtent* const found = ext + 1;
    u32 last = 0;
    u64 done = 0;
    while (left != 0)
    {
        u32 n = 0;
        const u32 got = FindFreeExtents(v, left, found, kExtentBatch, &n);
        // The data goes first: the clusters are still free, so a failure here
        // leaves nothing to take back.
        bool ok = got != 0;
        for (u32 i = 0; i < n && ok; ++i)
        {
            const u64 room = found[i].count * cluster_bytes;
            const u64 bytes = (len - done) < room ? len - done : room;
            ok = StoreRun(v, buf, found[i].first, found[i].count, 0, src != nullptr ? src + done : nullptr, bytes,
                          /*fresh=*/true);
            done += bytes;
        }
        if (!ok)
        {
            if (out->first != 0)
                (void)FreeClusterChain(v, out->first);
            return false;
        }
        ext[0] = ClusterExtent{last, 1u};
        const u32 skip = last == 0 ? 1u : 0u;
        if (!WriteFatExtents(v, ext + skip, n + 1u - skip, FatFill::Chain, kEndOfChain))
        {
            // Any part of these marks may be on disk. Nothing published leads
            // to them, so they can be cleared again.
            const bool cleared =
                WriteFatExtents(v, found, n, FatFill::Free, 0) &&
                (last == 0 || (WriteFatEntry(v, last, kEndOfChain) && FreeClusterChain(v, out->first)));
            if (!cleared)
                Fat32LeakUnpublished(v, out->first != 0 ? out->first : found[0].first,
                                     "new chain: FAT write and its undo failed");
            return false;
        }
        for (u32 i = 0; i < n; ++i)
        {
            const u32 end = found[i].first + found[i].count - 1u;
            out->lowest = found[i].first < out->lowest ? found[i].first : out->lowest;
            out->highest = end > out->highest ? end : out->highest;
        }
        if (out->first == 0)
            out->first = found[0].first;
        last = found[n - 1u].first + found[n - 1u].count - 1u;
        *VolumeAllocRover(&v) = last + 1u;
        left -= got;
    }
    return true;
}

// Walk every in-use SFN slot in the root and invoke `visit`.
// `visit` receives the absolute sector LBA, the 32-byte offset
// inside that sector, and a decoded DirEntry. Returning false
// stops the walk. LFN fragments, deleted, volume-id and dot
// entries are skipped. Used by find-by-name and find-free-slot.
// Separate from WalkDirChain because it exposes the on-disk
// address, which WalkDirChain intentionally hides.
using OnDiskSfnVisitor = bool (*)(u64 sector_lba, u32 off_in_sec, const u8* raw, const DirEntry& e, void* ctx);

// FAT32 directory size limit: 65536 32-byte entries.
constexpr u64 kFat32MaxDirBytes = 65536u * 32u;


bool WalkDirOnDisk(const Volume& v, u32 first_cluster, OnDiskSfnVisitor visit, void* ctx, u64* io_count)
{
    // LFN accumulator — mirrors WalkDirChain so visitors see the
    // long name in DirEntry.name when one is present. Without
    // this, delete/truncate that target a long-named file would
    // compare against the SFN fallback (e.g. "MIXEDC~1.MD") and
    // never match the caller's long-form name.
    //
    // ALSO mirrors WalkDirChain's LFN-checksum validation: every
    // LFN fragment carries the trailing SFN's 11-byte checksum,
    // and we must verify they all agree AND match the SFN
    // ComputeLfnChecksum before adopting the long name. Without
    // this validation an orphan LFN run (left behind by a partial
    // rename, or stale bytes preceding a freshly-seeded SFN like
    // KERNEL.LOG) silently renames the following SFN entry — so
    // a WalkDirChain lookup (which validates) finds a
    // file by its real name, but FindEntryLbaInDir (via this
    // walker) compares against the bogus LFN-overwritten name and
    // misses. Symptom: append succeeds in writing data + extending
    // the cluster chain, then "dir entry size update failed" with
    // perfectly valid on-disk state. Matches the "Sentinel
    // divergence" class-of-bug pattern in CLAUDE.md (two paths
    // that claim the same view but diverge on a corner case).
    char pending_long[260];
    // As in fat32_dir.cpp: the `pending_long[(ord-1)*13 + i]` write is
    // bounds-safe only because of the `ord <= 20` clamp below. Pin the
    // coupling so the clamp and buffer can't silently drift apart.
    static_assert((20u - 1u) * 13u + 13u <= sizeof(pending_long), "LFN ordinal clamp (<=20) must fit pending_long");
    bool pending_any = false;
    u8 pending_checksum = 0;
    bool pending_checksum_set = false;
    bool pending_checksum_consistent = true;
    VZero(pending_long, sizeof(pending_long));

    u8* const scratch = VolumeScratch(&v);
    // FAT32 caps a directory at 65536 entries (2 MiB), so a longer chain is
    // malformed (or a cycle): fail loudly instead of reporting a partial
    // walk as complete (the mount scan relies on seeing every record).
    const u64 cluster_bytes = u64(v.sectors_per_cluster) * u64(v.bytes_per_sector);
    const u64 max_steps64 = cluster_bytes == 0 ? 1u : (kFat32MaxDirBytes + cluster_bytes - 1u) / cluster_bytes;
    const u32 max_steps = static_cast<u32>(max_steps64);
    // Clusters past the BPB-declared volume may still be on the device:
    // never parse (or later write) them as directory data.
    const u64 cluster_end =
        u64(internal::VolumeDataClusterCount(v.total_sectors, v.data_start_sector, v.sectors_per_cluster)) + 2u;
    u32 cluster = first_cluster;
    for (u32 step = 0; step <= max_steps; ++step)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
            return true;
        if (cluster >= cluster_end)
        {
            KLOG_WARN_V("fs/fat32", "directory chain leaves the volume; walk refused at cluster", cluster);
            return false;
        }
        if (step == max_steps)
            break;
        for (u32 sec = 0; sec < v.sectors_per_cluster; ++sec)
        {
            const u64 lba = u64(v.data_start_sector) + u64(cluster - 2) * u64(v.sectors_per_cluster) + sec;
            if (io_count != nullptr)
                ++*io_count;
            if (VolumeBlockRead(v, lba, 1, scratch) != 0)
                return false;
            for (u32 off = 0; off + 32 <= v.bytes_per_sector; off += 32)
            {
                const u8* e = scratch + off;
                if (e[0] == 0x00)
                    return true;
                if (e[0] == 0xE5)
                {
                    pending_any = false;
                    pending_checksum_set = false;
                    pending_checksum_consistent = true;
                    continue;
                }
                const u8 attr = e[11];
                if ((attr & kAttrLongName) == kAttrLongName)
                {
                    const u8 ord = static_cast<u8>(e[0] & 0x3F);
                    if (ord == 0 || ord > 20)
                    {
                        pending_any = false;
                        pending_checksum_set = false;
                        pending_checksum_consistent = true;
                        continue;
                    }
                    const bool is_last_frag = (e[0] & 0x40) != 0;
                    const u8 frag_chk = e[13];
                    if (is_last_frag || !pending_checksum_set)
                    {
                        if (is_last_frag)
                            VZero(pending_long, sizeof(pending_long));
                        pending_checksum = frag_chk;
                        pending_checksum_set = true;
                        pending_checksum_consistent = true;
                    }
                    else if (frag_chk != pending_checksum)
                    {
                        pending_checksum_consistent = false;
                    }
                    char chars[13];
                    for (u32 i = 0; i < 13; ++i)
                        chars[i] = 0;
                    bool terminated = false;
                    DecodeLfnChars(e, chars, &terminated);
                    const u32 base = u32(ord - 1) * 13;
                    for (u32 i = 0; i < 13; ++i)
                        pending_long[base + i] = chars[i];
                    pending_any = true;
                    continue;
                }
                if (attr & kAttrVolumeId)
                {
                    pending_any = false;
                    pending_checksum_set = false;
                    pending_checksum_consistent = true;
                    continue;
                }
                DirEntry decoded;
                DecodeEntry(e, decoded);
                if (IsDotEntry(decoded.name))
                {
                    pending_any = false;
                    pending_checksum_set = false;
                    pending_checksum_consistent = true;
                    continue;
                }
                if (pending_any)
                {
                    bool lfn_ok = pending_checksum_set && pending_checksum_consistent;
                    if (lfn_ok && ComputeLfnChecksum(e) != pending_checksum)
                        lfn_ok = false;
                    if (lfn_ok)
                    {
                        u32 n = 0;
                        while (n + 1 < sizeof(decoded.name) && pending_long[n] != 0)
                        {
                            decoded.name[n] = pending_long[n];
                            ++n;
                        }
                        decoded.name[n] = 0;
                    }
                }
                pending_any = false;
                pending_checksum_set = false;
                pending_checksum_consistent = true;
                VZero(pending_long, sizeof(pending_long));
                // Slot identity, identical to WalkDirChain's for the same record.
                decoded.slot_pos = Fat32SlotPosition(v, lba, off);
                decoded.slot_gen = Fat32SlotGeneration(v, decoded.slot_pos);
                decoded.mount_incarnation = v.mount_incarnation;
                if (!visit(lba, off, e, decoded, ctx))
                    return true;
            }
        }
        if (io_count != nullptr)
            ++*io_count;
        u32 next = 0;
        const FatLink link = ReadFatLink(v, cluster, &next);
        if (link == FatLink::Error)
            return false; // never a short directory: callers decide "absent" from it
        if (link == FatLink::End)
            return true;
        cluster = next;
    }
    KLOG_WARN_V("fs/fat32", "directory chain longer than the 2 MiB FAT32 maximum (or a cycle); walk failed at cluster",
                first_cluster);
    return false;
}

// Find any slot suitable for a new SFN record. Preference:
//   (1) first 0xE5 (deleted) slot — reuses dir space.
//   (2) the 0x00 end-of-dir slot — extends the dir one entry.
// Returns true + fills sector/off when a slot is found.
bool FindFreeSlotInDir(const Volume& v, u32 first_cluster, u64* out_lba, u32* out_off)
{
    u8* const scratch = VolumeScratch(&v);
    u32 cluster = first_cluster;
    for (u32 step = 0; step < 64; ++step)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
            return false;
        for (u32 sec = 0; sec < v.sectors_per_cluster; ++sec)
        {
            const u64 lba = u64(v.data_start_sector) + u64(cluster - 2) * u64(v.sectors_per_cluster) + sec;
            if (VolumeBlockRead(v, lba, 1, scratch) != 0)
                return false;
            for (u32 off = 0; off + 32 <= v.bytes_per_sector; off += 32)
            {
                const u8* e = scratch + off;
                if (e[0] == 0x00 || e[0] == 0xE5)
                {
                    *out_lba = lba;
                    *out_off = off;
                    return true;
                }
            }
        }
        u32 next = 0;
        if (ReadFatLink(v, cluster, &next) != FatLink::Next)
            return false; // end of chain (no free slot) or I/O error
        cluster = next;
    }
    return false;
}

// Zero the FAT entries of a chain starting at `first_cluster` (in both
// mirrors), a batch of runs at a time. Bounded by the volume's data cluster
// count, so it reaches the end of every chain that can exist.
//
// No flush and no discard: this is the ROLLBACK free for clusters the
// calling operation allocated and never published (I1 kept every record and
// published chain from reaching them, so no flush ordering is owed). A
// published chain goes back to the pool only through Fat32ReleaseChain,
// which orders the release behind a flush (I2). Rollback frees therefore
// lose the trim hint; Fat32Trim recovers it.
//
// On false the clusters that may still be allocated were reported leaked.
bool FreeClusterChain(const Volume& v, u32 first_cluster)
{
    if (first_cluster < 2 || first_cluster >= 0x0FFFFFF8u)
        return true;
    ClusterExtent ext[kExtentBatch];
    u32 n = 0;
    const auto free_batch = [&]()
    {
        const bool ok = n == 0 || WriteFatExtents(v, ext, n, FatFill::Free, 0);
        if (!ok)
            Fat32LeakUnpublished(v, ext[0].first, "rollback free: FAT write failed");
        n = 0;
        return ok;
    };
    u32 left = internal::VolumeDataClusterCount(v.total_sectors, v.data_start_sector, v.sectors_per_cluster);
    for (u32 cluster = first_cluster;; --left)
    {
        u32 next = 0;
        const FatLink link = left != 0 ? ReadFatLink(v, cluster, &next) : FatLink::Error;
        if (link == FatLink::Error)
        {
            // The rest of the chain is unknown: leak it from here rather than
            // free a cluster on a link nobody could read.
            (void)free_batch();
            Fat32LeakUnpublished(v, cluster, "rollback free: FAT link read failed");
            return false;
        }
        if (n != 0 && ext[n - 1u].first + ext[n - 1u].count == cluster)
        {
            ++ext[n - 1u].count;
        }
        else
        {
            if (n == kExtentBatch && !free_batch())
            {
                Fat32LeakUnpublished(v, cluster, "rollback free: stopped after a failed FAT write");
                return false;
            }
            ext[n++] = ClusterExtent{cluster, 1u};
        }
        if (link == FatLink::End)
            return free_batch();
        cluster = next;
    }
}

// Stamp the SFN record at (lba, off) and its preceding LFN fragments (same
// sector, matching checksum) deleted (0xE5), in one sector write. FAT does
// not require the LFN trail to be cleaned - readers skip orphan fragments -
// but tidying keeps the directory compact for FindFreeRunInDir and matches
// what Windows / mkfs.fat do on delete. Bounded by 20 slots (FAT LFN max).
// GAP: LFN fragments in the previous sector are not stamped (the SFN, which
// is what lookups match, always is) - revisit if long-name runs start
// straddling sectors in practice.
bool RetireRecordOnDisk(const Volume& v, u64 lba, u32 off)
{
    if (off + 32u > v.bytes_per_sector || !Fat32MarkDirty(v))
        return false;
    u8* const scratch = VolumeScratch(&v);
    if (VolumeBlockRead(v, lba, 1, scratch) != 0)
        return false;
    const u8 sfn_chk = ComputeLfnChecksum(scratch + off);
    scratch[off] = 0xE5;
    u32 probe = off;
    for (u32 step = 0; step < 20 && probe >= 32; ++step)
    {
        probe -= 32;
        const u8* e = scratch + probe;
        if (e[0] == 0xE5 || e[11] != 0x0F || e[13] != sfn_chk)
            break;
        scratch[probe] = 0xE5;
    }
    return VolumeBlockWrite(v, lba, 1, scratch) == 0;
}

namespace
{

// ---- Durable-ordering state: one row per volume slot. Read and written
// under the volume guard (or the mount + slot guard at mount / unmount). ----
constexpr u32 kSharedChainCap = 32;
constexpr u32 kReleaseRunCap = 16;
constexpr u32 kFatCleanShutdownBit = 0x08000000u; // FAT[1] ClnShutBitMask: 1 = cleanly unmounted

struct DurabilityState
{
    bool frees_inhibited;        // a flush failed or the mount scan was incomplete: leak, never free
    bool dirty_marked;           // FAT[1] clean bit known clear on disk for this mount
    bool warned_no_flush;        // the device reported no flush support (WARNed once this mount)
    bool keep_dirty;             // found dirty at mount, or clusters leaked: leave the clean bit clear
    u32 shared_count;            // used rows of `shared`
    u32 shared[kSharedChainCap]; // first clusters of chains the mount scan found shared (never freed)
};

constinit DurabilityState g_durability[kMaxVolumes] = {};

DurabilityState& DurabilityFor(const Volume& v)
{
    return g_durability[VolumeSlotIndex(&v) % kMaxVolumes];
}

// Integrity event a later fsck must look at: WARN at the caller, probe here
// (ArmedLog, so an attached GDB can `b duetos::debug::ProbeFire`). The probe
// id is reused (kernel/debug/probes.* had no filesystem-integrity id).
void NoteNeedsFsck(u64 value)
{
#ifndef DUETOS_HOST_TEST
    KBP_PROBE_V(::duetos::debug::ProbeId::kStorageDeviceGone, value);
#else
    (void)value;
#endif
}

// FAT[1] lives at byte 4 of each FAT copy's first sector. WriteFatEntry
// refuses clusters < 2, so the clean-shutdown bit gets this dedicated RMW.
bool WriteCleanShutdownBit(const Volume& v, bool clean)
{
    if (v.read_only || !ValidateGeometry(v))
        return false;
    u8* const scratch = VolumeScratch(&v);
    for (u32 copy = 0; copy < v.num_fats; ++copy)
    {
        const u64 lba = u64(v.reserved_sectors) + u64(copy) * u64(v.fat_size_sectors);
        if (VolumeBlockRead(v, lba, 1, scratch) != 0)
            return false;
        u32 entry = LeU32(scratch + 4);
        entry = clean ? (entry | kFatCleanShutdownBit) : (entry & ~kFatCleanShutdownBit);
        scratch[4] = static_cast<u8>(entry & 0xFF);
        scratch[5] = static_cast<u8>((entry >> 8) & 0xFF);
        scratch[6] = static_cast<u8>((entry >> 16) & 0xFF);
        scratch[7] = static_cast<u8>((entry >> 24) & 0xFF);
        if (VolumeBlockWrite(v, lba, 1, scratch) != 0)
            return false;
    }
    Fat32InvalidateFatCache(&v);
    return true;
}

bool ReadCleanShutdownBit(const Volume& v, bool* clean)
{
    u8* const scratch = VolumeScratch(&v);
    if (VolumeBlockRead(v, v.reserved_sectors, 1, scratch) != 0)
        return false;
    *clean = (LeU32(scratch + 4) & kFatCleanShutdownBit) != 0;
    return true;
}

} // namespace

bool Fat32Barrier(const Volume& v)
{
    const i32 rc = VolumeBlockFlush(v);
    if (rc == 0)
        return true;
    DurabilityState& d = DurabilityFor(v);
    if (rc == drivers::storage::kBlockFlushUnsupported)
    {
        // No barrier exists on this device (e.g. virtio-blk without
        // VIRTIO_BLK_F_FLUSH may complete writes before committing them).
        // Proceed in issue order; inhibiting frees would leak every free.
        if (!d.warned_no_flush)
            KLOG_WARN("fs/fat32", "no flush support; crash ordering not guaranteed on this volume");
        d.warned_no_flush = true;
        return true;
    }
    if (!d.frees_inhibited)
        KLOG_WARN("fs/fat32", "flush failed: cluster frees inhibited until remount (released clusters leak)");
    d.frees_inhibited = true;
    return false;
}

bool Fat32MarkDirty(const Volume& v)
{
    DurabilityState& d = DurabilityFor(v);
    if (d.dirty_marked || v.read_only)
        return true;
    // The clean bit must be durably clear before any metadata write can
    // persist: a remount after a crash then knows to run the shared-chain
    // scan (a torn rename leaves two records over one chain).
    if (!WriteCleanShutdownBit(v, false) || !Fat32Barrier(v))
        return false;
    d.dirty_marked = true;
    return true;
}

bool Fat32ChainShared(const Volume& v, u32 first_cluster)
{
    if (first_cluster < 2)
        return false;
    const DurabilityState& d = DurabilityFor(v);
    for (u32 i = 0; i < d.shared_count && i < kSharedChainCap; ++i)
    {
        if (d.shared[i] == first_cluster)
            return true;
    }
    return false;
}

void Fat32ReleaseChain(const Volume& v, u32 first_cluster)
{
    if (first_cluster < 2 || first_cluster >= 0x0FFFFFF8u || v.read_only)
        return;
    DurabilityState& d = DurabilityFor(v);
    if (d.frees_inhibited || Fat32ChainShared(v, first_cluster))
    {
        KLOG_WARN_V("fs/fat32", "chain kept allocated (frees inhibited or shared chain); leaked from cluster",
                    first_cluster);
        return;
    }
    // I2: the write that removed the last reference (record 0xE5, record
    // first cluster -> 0, or the cut FAT link) must be durable before any of
    // these clusters can be handed out again.
    if (!Fat32Barrier(v))
        return; // Barrier WARNed; the chain leaks
    const bool discard = drivers::storage::BlockDeviceSupportsDiscard(v.block_handle);
    struct Run
    {
        u32 start;
        u32 len;
    };
    Run runs[kReleaseRunCap];
    u32 run_count = 0;
    // Discard is a hint, issued only once the zeroed FAT entries are durable
    // (the device may forget the data the moment it sees the discard).
    auto discard_runs = [&]()
    {
        if (run_count != 0 && Fat32Barrier(v))
        {
            for (u32 i = 0; i < run_count; ++i)
            {
                const u64 lba = u64(v.data_start_sector) + u64(runs[i].start - 2) * u64(v.sectors_per_cluster);
                (void)VolumeBlockDiscard(v, lba, runs[i].len * v.sectors_per_cluster);
            }
        }
        run_count = 0;
    };
    const u32 data_clusters = (v.sectors_per_cluster != 0 && v.total_sectors > v.data_start_sector)
                                  ? (v.total_sectors - v.data_start_sector) / v.sectors_per_cluster
                                  : 0;
    const u32 hop_bound = (data_clusters != 0 && data_clusters < 65536u) ? data_clusters : 65536u;
    u32 cluster = first_cluster;
    bool zeroed_all = false;
    for (u32 step = 0; step <= hop_bound; ++step)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
        {
            zeroed_all = true;
            break;
        }
        if (step == hop_bound)
            break;
        // A link nobody could read is not the end of the chain: stop before
        // freeing `cluster` and leak the rest (zeroed_all stays false).
        u32 next = 0x0FFFFFFFu;
        const FatLink link = ReadFatLink(v, cluster, &next);
        if (link == FatLink::Error)
            break;
        if (link == FatLink::End)
            next = 0x0FFFFFFFu;
        if (!WriteFatEntry(v, cluster, 0))
            break;
        if (discard)
        {
            if (run_count != 0 && runs[run_count - 1].start + runs[run_count - 1].len == cluster)
            {
                ++runs[run_count - 1].len;
            }
            else
            {
                if (run_count == kReleaseRunCap)
                    discard_runs();
                runs[run_count++] = Run{cluster, 1};
            }
        }
        cluster = next;
    }
    discard_runs();
    if (!zeroed_all)
    {
        d.keep_dirty = true;
        KLOG_WARN_V("fs/fat32", "chain release stopped early; clusters leaked from cluster", cluster);
    }
}

bool Fat32MarkClean(const Volume& v)
{
    DurabilityState& d = DurabilityFor(v);
    if (v.read_only)
        return false;
    // Everything this mount wrote is durable before the volume claims to be
    // clean, and also when it cannot; a failed write or flush leaves it dirty
    // (the next mount scans).
    if (!Fat32Barrier(v) || d.frees_inhibited || d.keep_dirty || d.shared_count != 0)
        return false;
    // Found clean and no metadata written since: the bit is still set. The
    // flush above was for file data overwritten in place.
    if (!d.dirty_marked)
        return true;
    // From here on the bit may be set on disk: any later mutation has to clear
    // it again first.
    d.dirty_marked = false;
    return WriteCleanShutdownBit(v, true) && Fat32Barrier(v);
}

void Fat32ResetDurability(const Volume& v)
{
    DurabilityFor(v) = DurabilityState{};
}

void Fat32LatchShared(const Volume& v, u32 first, const char* why)
{
    DurabilityState& d = DurabilityFor(v);
    d.keep_dirty = true;
    if (!Fat32ChainShared(v, first))
    {
        if (d.shared_count < kSharedChainCap)
            d.shared[d.shared_count++] = first;
        else
            d.frees_inhibited = true;
    }
    const_cast<Volume&>(v).read_only = true;
    KLOG_WARN_S("fs/fat32", "chain may have two records: volume read-only until the next mount settles it", "why", why);
    NoteNeedsFsck(first);
}

void Fat32LeakUnpublished(const Volume& v, u32 first_cluster, const char* why)
{
    // GAP: no orphan registry yet - the clusters stay allocated until an
    // fsck pass reclaims them (Fat32Trim only discards free clusters). The
    // volume therefore stays dirty: no clean unmount until an fsck.
    DurabilityFor(v).keep_dirty = true;
    KLOG_WARN_S("fs/fat32", "clusters leaked after a failed write (status unknown); volume needs fsck", "why", why);
    KLOG_DEBUG_V("fs/fat32", "leaked chain starts at cluster", first_cluster);
    NoteNeedsFsck(first_cluster);
}

namespace
{

// Load the first sector of the directory at `dir` into the volume scratch.
// False on a read error, or unless it starts with a "." record that names
// `dir` and a ".." record.
bool LoadDotRecords(const Volume& v, u32 dir, u64* lba)
{
    ClusterPiece piece{};
    if (!ReadClusterPiece(v, dir, 0, 64, &piece))
        return false;
    *lba = piece.lba;
    const u8* const dot = VolumeScratch(&v);
    const u8* const up = dot + 32;
    bool ok = dot[0] == '.' && up[0] == '.' && up[1] == '.' && (dot[11] & kAttrDirectory) != 0 &&
              (up[11] & kAttrDirectory) != 0 && dot[11] != kAttrLongName && up[11] != kAttrLongName;
    for (u32 i = 1; i < 11; ++i)
        ok = ok && dot[i] == ' ' && (i == 1 || up[i] == ' ');
    const u32 self = (u32(LeU16(dot + 20)) << 16) | LeU16(dot + 26);
    return ok && (self & 0x0FFFFFFFu) == dir;
}

} // namespace

bool ReadDirParent(const Volume& v, u32 dir, u32* parent)
{
    u64 lba = 0;
    if (!LoadDotRecords(v, dir, &lba))
        return false;
    const u8* const up = VolumeScratch(&v) + 32;
    const u32 c = ((u32(LeU16(up + 20)) << 16) | LeU16(up + 26)) & 0x0FFFFFFFu;
    *parent = (c == 0) ? v.root_cluster : c; // FAT names the root 0 here
    return true;
}

bool WriteDirParent(const Volume& v, u32 dir, u32 parent)
{
    u64 lba = 0;
    if (v.read_only || !Fat32MarkDirty(v) || !LoadDotRecords(v, dir, &lba))
        return false;
    u8* const up = VolumeScratch(&v) + 32;
    const u32 c = (parent == v.root_cluster) ? 0 : parent;
    up[20] = static_cast<u8>((c >> 16) & 0xFF);
    up[21] = static_cast<u8>((c >> 24) & 0xFF);
    up[26] = static_cast<u8>(c & 0xFF);
    up[27] = static_cast<u8>((c >> 8) & 0xFF);
    return VolumeBlockWrite(v, lba, 1, VolumeScratch(&v)) == 0;
}

namespace
{

// ---- Mount-time shared-chain scan (Fat32ReconcileSharedChains). Only ever
// runs from Fat32Probe under the FAT32 mount guard, so its working state is
// one static copy (no allocation: the scan cannot fail for lack of memory).
//
// Exact, bounded design. A counting walk first notes how many records name a
// first cluster in each 2^20-cluster window; only windows with two or more
// are scanned. Per window, pass 1 walks the tree setting one bit per first
// cluster and collects the kScanBatchCap SMALLEST repeated first clusters
// above `floor`; pass 2 resolves just that batch (distinct owners + the first
// two records). If pass 1 had to drop a repeat, the window is walked again
// with `floor` raised past the batch. Every walk is charged to one per-mount
// I/O budget (directory sector reads + FAT hops); crafted media that would
// need more (huge cross-linked directory DAGs, endless repeats) end as an
// incomplete scan instead of holding the mount guard for hours.
constexpr u32 kScanWindowBytes = 128u * 1024u;
constexpr u32 kScanWindowClusters = kScanWindowBytes * 8u; // 2^20 clusters per window
constexpr u32 kScanMaxWindows = 256;                       // 2^28 FAT32 clusters / 2^20
constexpr u32 kScanBatchCap = 64;
constexpr u32 kScanDepthCap = 128;  // > the deepest path a 260-char FAT path allows
constexpr u32 kScanChildBatch = 32; // subdirectories queued per directory walk
// ~1 GiB of directory data at 512 B sectors: a few seconds on a large
// legitimate volume (one counting walk plus one walk per populated window).
constexpr u64 kScanIoBudget = 2u * 1024u * 1024u;

struct ScanRecord
{
    u64 lba;
    u32 off;
    u32 size;
    u8 attributes;
};

struct ScanCandidate
{
    u32 first_cluster;
    u32 owners; // DISTINCT records naming it (pass 2)
    ScanRecord first_two[2];
};

struct ScanState
{
    u64 window_base; // window covers clusters [window_base, window_end)
    u64 window_end;
    u32 floor; // pass 1 collects only repeats above this cluster
    u32 batch_count;
    bool batch_more; // pass 1 dropped a repeat: walk the window again
    ScanCandidate batch[kScanBatchCap];
};

// Per-mount totals, kept apart from the per-pass ScanState.
struct ScanTotals
{
    u64 cluster_end; // first cluster number past the volume
    u64 io;          // budget consumed
    bool bad_first_cluster;
    bool window_overflow;                // a first cluster past the windows: fail closed
    u32 window_records[kScanMaxWindows]; // counting walk: first clusters per window (saturating)
};

constinit u8 g_scan_window[kScanWindowBytes] = {};
constinit ScanState g_scan_state = {};
constinit ScanTotals g_scan_totals = {};

struct ScanFrame
{
    u32 dir_cluster;
    u32 resume;      // records of this directory already visited
    bool walked_all; // the last walk reached the end of the directory
    u32 child_count;
    u32 next_child;
    u32 children[kScanChildBatch];
};
constinit ScanFrame g_scan_stack[kScanDepthCap] = {};

using ScanVisitFn = void (*)(u64 lba, u32 off, const DirEntry& e, ScanState& st);

ScanCandidate* FindBatchCandidate(ScanState& st, u32 first_cluster)
{
    for (u32 i = 0; i < st.batch_count; ++i)
    {
        if (st.batch[i].first_cluster == first_cluster)
            return &st.batch[i];
    }
    return nullptr;
}

// Visit every SFN record in the tree under the root, depth first, without
// recursion (WalkDirOnDisk shares the volume scratch, so a visitor cannot
// walk a child itself). Each directory walk queues up to kScanChildBatch
// subdirectories and stops before the next one, so a directory is re-walked
// once per batch of children, not once per child. A directory reached through
// two records is walked twice (pass 2 dedupes its records by address); one
// that is its own ancestor is a cycle. False (with `why`) on an I/O error, a
// malformed directory, a cycle, a tree deeper than kScanDepthCap, or an
// exhausted budget.
bool ScanTree(const Volume& v, ScanVisitFn visit, ScanState& st, const char** why)
{
    struct WalkCtx
    {
        u32 index;
        ScanFrame* frame;
        ScanVisitFn visit;
        ScanState* st;
        bool stopped;
        u32 stop_index;
    };
    u32 depth = 0;
    g_scan_stack[depth++] = ScanFrame{v.root_cluster, 0, false, 0, 0, {}};
    while (depth > 0)
    {
        ScanFrame& f = g_scan_stack[depth - 1];
        if (f.next_child < f.child_count)
        {
            const u32 child = f.children[f.next_child++];
            for (u32 a = 0; a < depth; ++a)
            {
                if (g_scan_stack[a].dir_cluster == child)
                {
                    *why = "directory cycle";
                    return false;
                }
            }
            if (depth == kScanDepthCap)
            {
                *why = "tree deeper than the scan's depth cap";
                return false;
            }
            g_scan_stack[depth++] = ScanFrame{child, 0, false, 0, 0, {}};
            continue;
        }
        if (f.walked_all)
        {
            --depth;
            continue;
        }
        f.child_count = 0;
        f.next_child = 0;
        WalkCtx w{0, &f, visit, &st, false, 0};
        const bool ok = WalkDirOnDisk(
            v, f.dir_cluster,
            [](u64 lba, u32 off, const u8* /*raw*/, const DirEntry& e, void* cx) -> bool
            {
                auto* c = static_cast<WalkCtx*>(cx);
                const u32 i = c->index++;
                if (i < c->frame->resume)
                    return true;
                if (g_scan_totals.io > kScanIoBudget)
                {
                    c->stopped = true;
                    c->stop_index = i;
                    return false;
                }
                const bool subdir = (e.attributes & kAttrDirectory) != 0 && e.first_cluster >= 2;
                if (subdir && c->frame->child_count == kScanChildBatch)
                {
                    c->stopped = true; // resume at this record after the queued children
                    c->stop_index = i;
                    return false;
                }
                c->visit(lba, off, e, *c->st);
                if (subdir)
                    c->frame->children[c->frame->child_count++] = e.first_cluster;
                return true;
            },
            &w, &g_scan_totals.io);
        if (!ok)
        {
            *why = "I/O error or malformed directory";
            return false;
        }
        if (g_scan_totals.io > kScanIoBudget)
        {
            *why = "I/O budget exhausted (crafted or cross-linked tree?)";
            return false;
        }
        f.walked_all = !w.stopped;
        if (w.stopped)
            f.resume = w.stop_index;
    }
    return true;
}

// Counting walk: how many records name a first cluster in each window, and
// whether any names one past the volume (corruption).
void ScanVisitCount(u64 /*lba*/, u32 /*off*/, const DirEntry& e, ScanState& /*st*/)
{
    const u32 c = e.first_cluster;
    if (c == 0)
        return;
    if (c < 2 || c >= g_scan_totals.cluster_end)
    {
        g_scan_totals.bad_first_cluster = true;
        return;
    }
    const u64 window = (u64(c) - 2u) / kScanWindowClusters;
    if (window >= kScanMaxWindows)
    {
        g_scan_totals.window_overflow = true;
        return;
    }
    u32& n = g_scan_totals.window_records[window];
    if (n != 0xFFFFFFFFu)
        ++n;
}

// Pass 1: one bit per first cluster in the window; a second sighting is a
// repeat. Keeps the kScanBatchCap smallest repeats above `floor` (evicting
// the largest when full) and notes when one had to be dropped.
void ScanVisitFindRepeats(u64 /*lba*/, u32 /*off*/, const DirEntry& e, ScanState& st)
{
    const u32 c = e.first_cluster;
    if (c < st.window_base || c >= st.window_end)
        return;
    const u32 bit = static_cast<u32>(c - st.window_base); // < kScanWindowClusters
    const u8 mask = static_cast<u8>(1u << (bit & 7u));
    if ((g_scan_window[bit >> 3] & mask) == 0)
    {
        g_scan_window[bit >> 3] = static_cast<u8>(g_scan_window[bit >> 3] | mask);
        return;
    }
    if (c <= st.floor || FindBatchCandidate(st, c) != nullptr)
        return;
    if (st.batch_count < kScanBatchCap)
    {
        st.batch[st.batch_count++] = ScanCandidate{c, 0, {}};
        return;
    }
    st.batch_more = true;
    u32 largest = 0;
    for (u32 i = 1; i < kScanBatchCap; ++i)
    {
        if (st.batch[i].first_cluster > st.batch[largest].first_cluster)
            largest = i;
    }
    if (c < st.batch[largest].first_cluster)
        st.batch[largest] = ScanCandidate{c, 0, {}};
}

// Pass 2: count the DISTINCT owners of each batch candidate, keeping the
// first two. A record seen again at the same address (its directory was
// reached through two records) is the same record, not a twin.
void ScanVisitResolve(u64 lba, u32 off, const DirEntry& e, ScanState& st)
{
    if (e.first_cluster < st.window_base || e.first_cluster >= st.window_end)
        return;
    ScanCandidate* cand = FindBatchCandidate(st, e.first_cluster);
    if (cand == nullptr)
        return;
    for (u32 k = 0; k < cand->owners && k < 2; ++k)
    {
        if (cand->first_two[k].lba == lba && cand->first_two[k].off == off)
            return;
    }
    if (cand->owners < 2)
        cand->first_two[cand->owners] = ScanRecord{lba, off, e.size_bytes, e.attributes};
    ++cand->owners;
}

// The scan could not see every record (I/O error, a malformed, cyclic or
// over-budget tree): for THIS mount, leak instead of freeing. The volume
// stays dirty (it was found dirty) with the fsck WARN; the next mount scans
// again (a transient error clears itself; a structural one needs fsck).
void ScanIncomplete(const Volume& v, const char* why)
{
    DurabilityState& d = DurabilityFor(v);
    d.frees_inhibited = true;
    d.keep_dirty = true;
    KLOG_WARN_S("fs/fat32", "shared-chain scan incomplete: frees inhibited this mount, volume needs fsck", "why", why);
    NoteNeedsFsck(0xFA7D0000u);
}

// Does the directory chain at `dir` hold sector `lba`? False when a link
// cannot be read or the chain is over-long.
bool DirChainHasSector(const Volume& v, u32 dir, u64 lba, bool* has)
{
    *has = false;
    if (lba < v.data_start_sector)
        return true;
    const u64 target = (lba - v.data_start_sector) / v.sectors_per_cluster + 2u;
    const u32 max_hops = kFat32MaxDirBytes / (v.sectors_per_cluster * v.bytes_per_sector);
    u32 c = dir;
    for (u32 hop = 0; hop < max_hops; ++hop)
    {
        if (c == target)
        {
            *has = true;
            return true;
        }
        u32 next = 0;
        const FatLink link = ReadFatLink(v, c, &next);
        if (link != FatLink::Next)
            return link == FatLink::End;
        c = next;
    }
    return false;
}

// Two directory records name one folder. If that is a folder move cut short
// (Fat32RenameDirAtPath), the folder's ".." says how far it got: it names the
// new parent only once the new record was durable. The stale record is the one
// in the other directory; for a rename within one directory either may go.
// Null when the records do not look like that: a real cross-link.
const ScanRecord* StaleHalfOfTornDirMove(const Volume& v, const ScanCandidate& cand)
{
    const ScanRecord& a = cand.first_two[0];
    const ScanRecord& b = cand.first_two[1];
    u32 parent = 0;
    bool a_home = false;
    bool b_home = false;
    if (!ReadDirParent(v, cand.first_cluster, &parent) || !DirChainHasSector(v, parent, a.lba, &a_home) ||
        !DirChainHasSector(v, parent, b.lba, &b_home))
        return nullptr;
    if (a_home)
        return &b;
    return b_home ? &a : nullptr;
}

// Settle one repeated first cluster: an exact twin (two DISTINCT
// regular-file records, same size and attributes: a torn rename) loses its
// second record, chain kept; a torn folder move loses its stale record
// (StaleHalfOfTornDirMove); anything else is a real cross-link - drop
// nothing, never free it. False once the shared table overflows (frees are
// then inhibited for the mount and further resolution is pointless).
bool ResolveSharedCandidate(const Volume& v, DurabilityState& d, const ScanCandidate& cand, bool* retired_any)
{
    if (cand.owners < 2)
        return true; // the same record seen twice through a re-walked directory
    const ScanRecord& a = cand.first_two[0];
    const ScanRecord& b = cand.first_two[1];
    const bool regular = (a.attributes & (kAttrDirectory | kAttrVolumeId)) == 0;
    const bool distinct = a.lba != b.lba || a.off != b.off;
    if (cand.owners == 2 && distinct && regular && a.attributes == b.attributes && a.size == b.size &&
        RetireRecordOnDisk(v, b.lba, b.off))
    {
        *retired_any = true;
        KLOG_WARN_V("fs/fat32", "mount: torn-rename twin record retired (chain kept) at cluster", cand.first_cluster);
        return true;
    }
    if (cand.owners == 2 && distinct && a.attributes == b.attributes && a.size == b.size &&
        (a.attributes & kAttrDirectory) != 0)
    {
        const ScanRecord* const stale = StaleHalfOfTornDirMove(v, cand);
        if (stale != nullptr && RetireRecordOnDisk(v, stale->lba, stale->off))
        {
            *retired_any = true;
            KLOG_WARN_V("fs/fat32", "mount: interrupted folder move settled (folder kept) at cluster",
                        cand.first_cluster);
            return true;
        }
    }
    KLOG_WARN_V("fs/fat32", "mount: cluster chain owned by several records, kept; volume needs fsck",
                cand.first_cluster);
    NoteNeedsFsck(cand.first_cluster);
    if (d.shared_count < kSharedChainCap)
    {
        d.shared[d.shared_count++] = cand.first_cluster;
        return true;
    }
    d.frees_inhibited = true;
    return false;
}

} // namespace

void Fat32ReconcileSharedChains(const Volume& v)
{
    if (v.read_only)
        return;
    DurabilityState& d = DurabilityFor(v);
    bool clean = true;
    if (!ReadCleanShutdownBit(v, &clean))
    {
        ScanIncomplete(v, "FAT[1] unreadable");
        return;
    }
    if (clean)
        return;
    // Not cleanly unmounted - by a crash of ours (a torn rename leaves two
    // records over one chain) or by another OS. The scan repairs torn
    // renames only (first clusters; a shared tail is invisible to it), so it
    // never certifies the volume: the bit stays clear until an fsck
    // (chkdsk / fsck.fat) clears it. It is already clear on disk, so the
    // first mutation of this mount need not rewrite it.
    d.dirty_marked = true;
    d.keep_dirty = true;
    KLOG_WARN("fs/fat32", "mount: volume not cleanly unmounted; repairing torn renames only - run chkdsk/fsck");
    VZero(&g_scan_totals, sizeof(g_scan_totals));
    g_scan_totals.cluster_end = (v.sectors_per_cluster != 0 && v.total_sectors > v.data_start_sector)
                                    ? (u64(v.total_sectors) - v.data_start_sector) / v.sectors_per_cluster + 2u
                                    : 2u;
    ScanState& st = g_scan_state;
    VZero(&st, sizeof(st));
    const char* why = "";
    if (!ScanTree(v, &ScanVisitCount, st, &why))
    {
        ScanIncomplete(v, why);
        return;
    }
    // CheckGeometry caps the volume at kMaxDataClusters, which the windows
    // cover; this is the fail-closed backstop for every window index below.
    if (g_scan_totals.window_overflow || g_scan_totals.cluster_end - 2u > u64(kScanMaxWindows) * kScanWindowClusters)
    {
        ScanIncomplete(v, "cluster numbers beyond the scan windows");
        return;
    }
    if (g_scan_totals.bad_first_cluster)
    {
        KLOG_WARN("fs/fat32", "mount: a record names a cluster outside the volume; volume needs fsck");
        NoteNeedsFsck(0xFA7D0001u);
    }
    bool retired_any = false;
    bool table_full = false;
    for (u64 base = 2; base < g_scan_totals.cluster_end && !table_full; base += kScanWindowClusters)
    {
        if (g_scan_totals.window_records[(base - 2u) / kScanWindowClusters] < 2)
            continue; // no repeat possible in this window
        const u64 end = (g_scan_totals.cluster_end - base > kScanWindowClusters) ? base + kScanWindowClusters
                                                                                 : g_scan_totals.cluster_end;
        u32 floor = 1;
        for (;;)
        {
            VZero(&st, sizeof(st));
            st.window_base = base;
            st.window_end = end;
            st.floor = floor;
            VZero(g_scan_window, static_cast<u32>((end - base + 7u) / 8u));
            if (!ScanTree(v, &ScanVisitFindRepeats, st, &why) ||
                (st.batch_count != 0 && !ScanTree(v, &ScanVisitResolve, st, &why)))
            {
                if (retired_any)
                    (void)Fat32Barrier(v);
                ScanIncomplete(v, why);
                return;
            }
            if (st.batch_count == 0)
                break;
            u32 batch_max = 0;
            for (u32 i = 0; i < st.batch_count && !table_full; ++i)
            {
                if (st.batch[i].first_cluster > batch_max)
                    batch_max = st.batch[i].first_cluster;
                table_full = !ResolveSharedCandidate(v, d, st.batch[i], &retired_any);
            }
            if (table_full || !st.batch_more)
                break;
            floor = batch_max;
        }
    }
    if (table_full)
        KLOG_WARN("fs/fat32", "mount: more shared chains than the table holds; scan stopped, frees inhibited");
    if (retired_any)
        (void)Fat32Barrier(v);
}

// Find an entry by name in `dir_cluster`, returning it by value.
// Unlike Fat32FindInRoot (which reads the cached snapshot), this
// walks fresh on-disk — subdirectories have no cache. WalkDirOnDisk
// decodes long names like WalkDirChain, walks the whole chain (2 MiB
// bound) and fails on any read error, so Absent is a real verdict.
DirFind FindInDirByName(const Volume& v, u32 dir_cluster, const char* want, DirEntry* out)
{
    struct Ctx
    {
        const char* want;
        DirEntry match;
        bool found;
    };
    Ctx ctx;
    ctx.want = want;
    ctx.found = false;
    VZero(&ctx.match, sizeof(ctx.match));

    const bool walk_ok = WalkDirOnDisk(
        v, dir_cluster,
        [](u64 /*lba*/, u32 /*off*/, const u8* /*raw*/, const DirEntry& e, void* cx) -> bool
        {
            auto* c = static_cast<Ctx*>(cx);
            if (NameIEqual(e.name, c->want))
            {
                CopyEntry(c->match, e);
                c->found = true;
                return false;
            }
            return true;
        },
        &ctx);
    if (ctx.found)
    {
        CopyEntry(*out, ctx.match);
        return DirFind::Found;
    }
    return walk_ok ? DirFind::Absent : DirFind::IoError;
}

// Resolve the parent directory for a path. On success fills
// `*out_parent_cluster` and copies the basename into `base_out`.
// Fails when any intermediate component is missing, not a
// directory, or the path is just "/" with no basename.
// Forward decl — SplitPath's body sits below but is called here.
bool SplitPath(const char* path, char* parent_out, u32 parent_cap, char* base_out, u32 base_cap);

bool ResolveParentDir(const Volume& v, const char* path, u32* out_parent_cluster, char* base_out, u32 base_cap)
{
    char parent_path[kParentPathCap];
    if (!SplitPath(path, parent_path, sizeof(parent_path), base_out, base_cap))
        return false;
    DirEntry parent;
    if (!Fat32LookupPath(&v, parent_path, &parent))
        return false;
    if ((parent.attributes & kAttrDirectory) == 0)
        return false;
    // Synthetic root returned by Fat32LookupPath("") has
    // first_cluster already set to v.root_cluster; subdirs carry
    // their on-disk first_cluster. Either way this is the cluster
    // we want for subsequent InDir ops.
    *out_parent_cluster = parent.first_cluster;
    return true;
}

// Split a volume-relative path into (parent_dir_path, basename).
// Both outputs are written into caller-supplied buffers. Examples:
//   "/FILE"          -> parent="",        base="FILE"
//   "FILE"           -> parent="",        base="FILE"
//   "/SUB/FILE"      -> parent="SUB",     base="FILE"
//   "/A/B/FILE"      -> parent="A/B",     base="FILE"
//   "/"              -> returns false (no basename)
// Trailing slashes are stripped.
DUETOS_NO_SANITIZE_WRAP bool SplitPath(const char* path, char* parent_out, u32 parent_cap, char* base_out, u32 base_cap)
{
    if (path == nullptr || parent_out == nullptr || base_out == nullptr)
        return false;
    // Skip leading slashes.
    while (*path == '/')
        ++path;
    // Length without trailing slashes.
    u32 n = 0;
    while (path[n] != 0)
        ++n;
    while (n > 0 && path[n - 1] == '/')
        --n;
    if (n == 0)
        return false;

    // Find the last slash in [0..n).
    u32 last_slash = 0xFFFFFFFFu;
    for (u32 i = n; i-- > 0;)
    {
        if (path[i] == '/')
        {
            last_slash = i;
            break;
        }
    }

    u32 parent_len = 0;
    u32 base_len = 0;
    if (last_slash == 0xFFFFFFFFu)
    {
        base_len = n;
        parent_len = 0;
    }
    else
    {
        parent_len = last_slash;
        base_len = n - last_slash - 1;
    }
    if (parent_len + 1 > parent_cap || base_len + 1 > base_cap || base_len == 0)
        return false;
    for (u32 i = 0; i < parent_len; ++i)
        parent_out[i] = path[i];
    parent_out[parent_len] = 0;
    for (u32 i = 0; i < base_len; ++i)
        base_out[i] = path[last_slash + 1 + i];
    base_out[base_len] = 0;
    return true;
}

// Find `count` consecutive unused entry slots inside a single sector of
// `dir_cluster`. Reuses contiguous runs of 0xE5 deleted slots (including an
// 0xE5 prefix that runs into the 0x00 end-of-dir tail) as well as pure 0x00
// tail space. Returns true + fills `out_first_lba` / `out_first_off`; `count`
// slots are guaranteed to fit within that single sector.
//
// Result: Found; Full (the whole chain was scanned, or it is longer than the
// 64-cluster bound, and no run fits: the caller may grow the directory; the
// tail walk re-checks the bound); IoError (a sector or FAT link read failed
// or a link is invalid: the caller must not grow the directory, since it
// cannot know where the chain really ends).
enum class FreeRun : u8
{
    Found,
    Full,
    IoError,
};

FreeRun FindFreeRunInDir(const Volume& v, u32 dir_cluster, u32 count, u64* out_first_lba, u32* out_first_off)
{
    if (count == 0u || !internal::DirRunFitsInSector(0u, count, v.bytes_per_sector))
        return FreeRun::IoError;
    u8* const scratch = VolumeScratch(&v);
    u32 cluster = dir_cluster;
    for (u32 step = 0; step < 64; ++step)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
            return FreeRun::IoError; // not a directory chain
        for (u32 sec = 0; sec < v.sectors_per_cluster; ++sec)
        {
            const u64 lba = u64(v.data_start_sector) + u64(cluster - 2) * u64(v.sectors_per_cluster) + sec;
            if (VolumeBlockRead(v, lba, 1, scratch) != 0)
                return FreeRun::IoError;
            u32 first_zero = 0xFFFFFFFFu;
            u32 run_start = 0xFFFFFFFFu;
            u32 run_slots = 0;
            for (u32 off = 0; off + 32 <= v.bytes_per_sector; off += 32)
            {
                if (scratch[off] == 0xE5)
                {
                    if (run_slots == 0)
                        run_start = off;
                    ++run_slots;
                    if (run_slots >= count && internal::DirRunFitsInSector(run_start, count, v.bytes_per_sector))
                    {
                        *out_first_lba = lba;
                        *out_first_off = run_start;
                        return FreeRun::Found;
                    }
                    continue;
                }
                if (scratch[off] == 0x00)
                {
                    if (first_zero == 0xFFFFFFFFu)
                        first_zero = off;
                    // Every slot from `off` to end-of-sector is logically free
                    // (0x00 terminates traversal); combine any immediately
                    // preceding contiguous 0xE5 slots with this tail.
                    const u32 candidate = (run_slots > 0) ? run_start : off;
                    if (internal::DirRunFitsInSector(candidate, count, v.bytes_per_sector))
                    {
                        *out_first_lba = lba;
                        *out_first_off = candidate;
                        return FreeRun::Found;
                    }
                    break;
                }
                // Live entry — breaks any contiguous deleted run.
                run_start = 0xFFFFFFFFu;
                run_slots = 0;
            }
            if (first_zero != 0xFFFFFFFFu)
            {
                bool dirtied = false;
                for (u32 off = first_zero; off + 32 <= v.bytes_per_sector; off += 32)
                {
                    if (scratch[off] != 0xE5)
                    {
                        scratch[off] = 0xE5;
                        dirtied = true;
                    }
                }
                if (dirtied)
                {
                    if (VolumeBlockWrite(v, lba, 1, scratch) != 0)
                        return FreeRun::IoError;
                }
            }
        }
        u32 next = 0;
        const FatLink link = ReadFatLink(v, cluster, &next);
        if (link == FatLink::Error)
            return FreeRun::IoError;
        if (link == FatLink::End)
            return FreeRun::Full;
        cluster = next;
    }
    return FreeRun::Full;
}

bool ReserveRunInDir(const Volume& v, u32 dir_cluster, u32 count, u64* out_first_lba, u32* out_first_off)
{
    if (v.read_only || !ValidateGeometry(v))
        return false;
    if (!Fat32MarkDirty(v))
        return false;
    // Single-sector constraint (overflow-safe): the write path RMWs one
    // sector, so a run cannot straddle two.
    if (!internal::DirRunFitsInSector(0u, count, v.bytes_per_sector))
        return false;
    const FreeRun run = FindFreeRunInDir(v, dir_cluster, count, out_first_lba, out_first_off);
    if (run == FreeRun::Found)
        return true;
    if (run == FreeRun::IoError)
        return false;

    // Walk to tail cluster, allocate + zero + chain. Require reaching a real
    // end-of-chain mark within the 64-cluster bound so a cyclic/corrupt
    // directory chain can never be clobbered mid-link. A link that cannot be
    // read (or is free / bad / out of range) is NOT the tail: linking the
    // fresh cluster there would cut the chain and orphan every entry behind.
    u32 tail = dir_cluster;
    u32 chain_clusters = 0;
    bool found_tail = false;
    for (u32 step = 0; step < 64; ++step)
    {
        if (tail < 2 || tail >= 0x0FFFFFF8u)
            return false;
        ++chain_clusters;
        u32 next = 0;
        const FatLink link = ReadFatLink(v, tail, &next);
        if (link == FatLink::Error)
            return false;
        if (link == FatLink::End)
        {
            found_tail = true;
            break;
        }
        tail = next;
    }
    if (!found_tail)
        return false;
    // A directory holds at most 65536 records (kFat32MaxDirBytes). One cluster
    // more and every walk of it fails, which would hide all of its entries:
    // report the directory full instead. With clusters of 32 KiB and more the
    // 64-cluster bound above does not stop this by itself.
    const u64 cluster_bytes = u64(v.sectors_per_cluster) * u64(v.bytes_per_sector);
    if ((u64(chain_clusters) + 1u) * cluster_bytes > kFat32MaxDirBytes)
        return false;
    const u32 fresh = AllocateFreeCluster(v);
    if (fresh == 0)
        return false;
    if (!ZeroCluster(v, fresh))
    {
        (void)FreeClusterChain(v, fresh);
        return false;
    }
    // I1: the zeroed cluster and its EOC mark are durable before the link
    // makes it part of the (published) directory chain.
    if (!Fat32Barrier(v))
    {
        (void)FreeClusterChain(v, fresh);
        return false;
    }
    if (!WriteFatEntry(v, tail, fresh))
    {
        // The failed link may still reach the media: leak, never free.
        Fat32LeakUnpublished(v, fresh, "dir growth: link write failed");
        return false;
    }
    *out_first_lba = u64(v.data_start_sector) + u64(fresh - 2) * u64(v.sectors_per_cluster);
    *out_first_off = 0;
    return true;
}


// ---------------------------------------------------------------------------
// Open-file tracking (POSIX rename / unlink semantics for open files).
//
// A file incarnation is named by its directory-slot identity (slot_pos,
// slot_gen; generations are kernel-wide unique, see fs/object_generation.h).
// Holders (Linux open file descriptions, page-cache files of mappings) keep
// that identity for their lifetime. Two per-volume tables let it outlive its
// directory record:
//   - forwards: a renamed file's record moved (chain-preserving rename), so
//     the identity a holder keeps maps to the record's new identity. Always
//     single hop: a later move retargets every forward that points at the
//     moved record.
//   - orphans: a file unlinked while referenced. Its record is gone, its
//     chain is kept, and its first cluster / size / attributes live here
//     until the last holder is gone (then the chain is freed by the reaper).
// Holders are discovered through registered probes (Fat32RegisterIdentity-
// Probe), so a forward / orphan is only created while something references
// the identity, and is dropped (orphan chain freed) once nothing does.
// Every table access happens under the volume's Fat32VolumeGuard; `live` is
// additionally read lock-free as a hint (0 = nothing tracked, skip).
// ---------------------------------------------------------------------------

namespace
{

constexpr u32 kTrackForwardCap = 16;
constexpr u32 kTrackOrphanCap = 16;
constexpr u32 kIdentityProbeCap = 4;

struct TrackForward
{
    u64 from_pos;
    u64 from_gen;
    u64 to_pos;
    u64 to_gen;
    bool used;
};

struct TrackOrphan
{
    u64 pos;
    u64 gen;
    u32 first_cluster;
    u32 size;
    u32 quota_uid; // refunded for the blocks when the chain goes
    u8 attributes;
    bool used;
};

struct TrackTable
{
    TrackForward fwd[kTrackForwardCap];
    TrackOrphan orphan[kTrackOrphanCap];
    u32 live; // used forwards + orphans; written under the guard, read as a hint
};

constinit TrackTable g_track[kMaxVolumes] = {};
constinit Fat32IdentityInUseFn g_identity_probes[kIdentityProbeCap] = {};

TrackTable& TrackFor(const Volume& v)
{
    return g_track[VolumeSlotIndex(&v) % kMaxVolumes];
}

void TrackRecount(TrackTable& t)
{
    u32 n = 0;
    for (const TrackForward& f : t.fwd)
        n += f.used ? 1u : 0u;
    for (const TrackOrphan& o : t.orphan)
        n += o.used ? 1u : 0u;
    __atomic_store_n(&t.live, n, __ATOMIC_RELAXED);
}

bool IdentityReferenced(u64 pos, u64 gen)
{
    for (u32 i = 0; i < kIdentityProbeCap; ++i)
    {
        const Fat32IdentityInUseFn fn = __atomic_load_n(&g_identity_probes[i], __ATOMIC_ACQUIRE);
        if (fn != nullptr && fn(pos, gen))
            return true;
    }
    return false;
}

// Is the live incarnation (pos, gen) referenced, directly or through a
// forward from an identity some holder still keeps?
bool LiveIncarnationReferenced(const TrackTable& t, u64 pos, u64 gen)
{
    if (IdentityReferenced(pos, gen))
        return true;
    for (const TrackForward& f : t.fwd)
    {
        if (f.used && f.to_pos == pos && f.to_gen == gen && IdentityReferenced(f.from_pos, f.from_gen))
            return true;
    }
    return false;
}

// The orphan's space is given up. By index, not by pointer: the task that reaps
// may be inside a system-file write, which has nothing to do with the owner.
void RefundOrphan(const Volume& v, const TrackOrphan& o)
{
    quota::QuotaHookRelease({quota::QuotaHookBackend::Fat32, VolumeSlotIndex(&v), nullptr}, o.quota_uid, 0u, o.size,
                            0u);
}

void DropForwardsTo(TrackTable& t, u64 pos, u64 gen)
{
    for (TrackForward& f : t.fwd)
    {
        if (f.used && f.to_pos == pos && f.to_gen == gen)
            f = TrackForward{};
    }
}

} // namespace

bool Fat32TrackDeleteKeepsChain(const Volume& v, u64 slot_pos, u64 slot_gen, u32 first_cluster, u32 size, u8 attributes)
{
    TrackTable& t = TrackFor(v);
    if (slot_pos == 0 || !LiveIncarnationReferenced(t, slot_pos, slot_gen))
    {
        DropForwardsTo(t, slot_pos, slot_gen);
        TrackRecount(t);
        return false;
    }
    for (TrackOrphan& o : t.orphan)
    {
        if (o.used)
            continue;
        o.used = true;
        o.pos = slot_pos;
        o.gen = slot_gen;
        o.first_cluster = first_cluster;
        o.size = size;
        o.quota_uid = quota::QuotaHookOwner({quota::QuotaHookBackend::Fat32, 0u, &v});
        o.attributes = attributes;
        TrackRecount(t);
        return true;
    }
    // No room: the file is deleted outright. Its holders fail closed (EIO),
    // never reading clusters that may belong to another file next.
    KLOG_WARN("fs/fat32", "orphan table full: unlinked open file freed immediately (holders get EIO)");
    DropForwardsTo(t, slot_pos, slot_gen);
    TrackRecount(t);
    return false;
}

void Fat32TrackMoved(const Volume& v, u64 old_pos, u64 old_gen, u64 new_pos, u64 new_gen)
{
    TrackTable& t = TrackFor(v);
    bool have_direct = false;
    for (TrackForward& f : t.fwd)
    {
        if (!f.used)
            continue;
        if (f.to_pos == old_pos && f.to_gen == old_gen)
        {
            f.to_pos = new_pos;
            f.to_gen = new_gen;
        }
        if (f.from_pos == old_pos && f.from_gen == old_gen)
            have_direct = true;
    }
    if (!have_direct && IdentityReferenced(old_pos, old_gen))
    {
        bool placed = false;
        for (TrackForward& f : t.fwd)
        {
            if (f.used)
                continue;
            f = TrackForward{old_pos, old_gen, new_pos, new_gen, true};
            placed = true;
            break;
        }
        if (!placed)
            KLOG_WARN("fs/fat32", "forward table full: holders of a renamed open file get EIO");
    }
    TrackRecount(t);
}

void Fat32TrackReapLocked(const Volume& v)
{
    TrackTable& t = TrackFor(v);
    for (TrackForward& f : t.fwd)
    {
        if (f.used && !IdentityReferenced(f.from_pos, f.from_gen))
            f = TrackForward{};
    }
    for (TrackOrphan& o : t.orphan)
    {
        if (!o.used || LiveIncarnationReferenced(t, o.pos, o.gen))
            continue;
        // Nothing references the unlinked file any more: its chain goes back
        // to the free pool now (its slot generation was retired at unlink).
        if (o.first_cluster >= 2 && !v.read_only)
            Fat32ReleaseChain(v, o.first_cluster);
        RefundOrphan(v, o);
        DropForwardsTo(t, o.pos, o.gen);
        o = TrackOrphan{};
    }
    TrackRecount(t);
}

bool Fat32CloseOutLocked(const Volume& v, bool free_held)
{
    TrackTable& t = TrackFor(v);
    if (!v.read_only && __atomic_load_n(&t.live, __ATOMIC_RELAXED) != 0)
    {
        // Holders that went away since the last reap point still left their
        // orphan chains allocated; free them while `v` describes the volume.
        Fat32TrackReapLocked(v);
        for (TrackOrphan& o : t.orphan)
        {
            if (!o.used)
                continue;
            // Unlinked and still held. No record names the chain, so once this
            // table is gone nobody can free it.
            if (!free_held)
            {
                DurabilityFor(v).keep_dirty = true;
                KLOG_WARN_V("fs/fat32", "unmount: unlinked file still open, clusters leaked from cluster",
                            o.first_cluster);
                continue;
            }
            if (o.first_cluster >= 2)
                Fat32ReleaseChain(v, o.first_cluster);
            RefundOrphan(v, o);
            DropForwardsTo(t, o.pos, o.gen);
            o = TrackOrphan{}; // the holder's identity resolves to nothing now (EIO)
        }
        TrackRecount(t);
    }
    return Fat32MarkClean(v);
}

void Fat32TrackResetVolume(const Volume& v, bool unmount)
{
    // A clean unmount closes the volume out while `v` still describes it; a
    // mount starts from a fresh durability state (Fat32Probe then runs the
    // shared-chain scan when the volume was not cleanly unmounted).
    if (unmount)
        (void)Fat32CloseOutLocked(v, /*free_held=*/false);
    Fat32ResetDurability(v);
    TrackTable& t = TrackFor(v);
    for (TrackForward& f : t.fwd)
        f = TrackForward{};
    for (TrackOrphan& o : t.orphan)
    {
        // Still open: the chain is lost to fsck, and nobody owns it any more.
        if (o.used)
            RefundOrphan(v, o);
        o = TrackOrphan{};
    }
    TrackRecount(t);
}

bool Fat32TrackResolve(const Volume& v, u64 slot_pos, u64 slot_gen, RecordLoc* loc)
{
    if (slot_pos == 0 || loc == nullptr || v.bytes_per_sector == 0)
        return false;
    u64 pos = slot_pos;
    u64 gen = slot_gen;
    TrackTable& t = TrackFor(v);
    if (__atomic_load_n(&t.live, __ATOMIC_RELAXED) != 0)
    {
        for (const TrackForward& f : t.fwd)
        {
            if (f.used && f.from_pos == slot_pos && f.from_gen == slot_gen)
            {
                pos = f.to_pos;
                gen = f.to_gen;
                break;
            }
        }
        for (u32 i = 0; i < kTrackOrphanCap; ++i)
        {
            const TrackOrphan& o = t.orphan[i];
            if (o.used && o.pos == pos && o.gen == gen)
            {
                *loc = RecordLoc{0, 0, i};
                return true;
            }
        }
    }
    // A live record: its slot must still carry this generation (every
    // allocation / free of the slot moves it, so a match proves the record
    // is still this file incarnation).
    if (Fat32SlotGeneration(v, pos) != gen)
        return false;
    *loc = RecordLoc{pos / v.bytes_per_sector, static_cast<u32>(pos % v.bytes_per_sector), kNoOrphan};
    return true;
}

bool Fat32RecordLoad(const Volume& v, const RecordLoc& loc, DirEntry* out)
{
    VZero(out, sizeof(*out));
    if (loc.orphan != kNoOrphan)
    {
        const TrackOrphan& o = TrackFor(v).orphan[loc.orphan % kTrackOrphanCap];
        if (!o.used)
            return false;
        out->attributes = o.attributes;
        out->first_cluster = o.first_cluster;
        out->size_bytes = o.size;
        out->mount_incarnation = v.mount_incarnation;
        return true;
    }
    u8* const scratch = VolumeScratch(&v);
    if (loc.off + 32u > v.bytes_per_sector || VolumeBlockRead(v, loc.lba, 1, scratch) != 0)
        return false;
    const u8* raw = scratch + loc.off;
    if (raw[0] == 0x00 || raw[0] == 0xE5 || raw[11] == 0x0F || (raw[11] & 0x08) != 0)
        return false;
    FormatShortName(raw, out->name);
    out->attributes = raw[11];
    out->first_cluster =
        (static_cast<u32>(LeU16(raw + 26)) | (static_cast<u32>(LeU16(raw + 20)) << 16)) & kClusterNumberMask;
    out->size_bytes = LeU32(raw + 28);
    out->mtime_time = LeU16(raw + 22);
    out->mtime_date = LeU16(raw + 24);
    out->mount_incarnation = v.mount_incarnation;
    return true;
}

bool Fat32RecordStore(const Volume& v, const RecordLoc& loc, bool set_first, u32 first_cluster, bool set_size, u32 size)
{
    if (loc.orphan != kNoOrphan)
    {
        TrackOrphan& o = TrackFor(v).orphan[loc.orphan % kTrackOrphanCap];
        if (!o.used)
            return false;
        if (set_first)
            o.first_cluster = first_cluster;
        if (set_size)
            o.size = size;
        return true;
    }
    if (!Fat32MarkDirty(v))
        return false;
    u8* const scratch = VolumeScratch(&v);
    if (loc.off + 32u > v.bytes_per_sector || VolumeBlockRead(v, loc.lba, 1, scratch) != 0)
        return false;
    u8* rec = scratch + loc.off;
    if (set_first)
    {
        rec[26] = static_cast<u8>(first_cluster & 0xFF);
        rec[27] = static_cast<u8>((first_cluster >> 8) & 0xFF);
        rec[20] = static_cast<u8>((first_cluster >> 16) & 0xFF);
        rec[21] = static_cast<u8>((first_cluster >> 24) & 0xFF);
    }
    if (set_size)
    {
        rec[28] = static_cast<u8>(size & 0xFF);
        rec[29] = static_cast<u8>((size >> 8) & 0xFF);
        rec[30] = static_cast<u8>((size >> 16) & 0xFF);
        rec[31] = static_cast<u8>((size >> 24) & 0xFF);
    }
    return VolumeBlockWrite(v, loc.lba, 1, scratch) == 0;
}

} // namespace internal_write

using namespace internal_write;

namespace
{

bool FindEntryLbaInDir(const Volume& v, u32 first_cluster, const char* want, u64* out_lba, u32* out_off);

// I1 before a FAT link `tail -> fresh.first` that extends a published chain:
// the marks of all fresh clusters must be durable first, or a power cut could
// leave the chain leading to a cluster that is free. When they and the tail's
// entry share one FAT sector the link's write carries them itself (a sector
// persists whole, as one of its written versions), so no flush is needed.
bool BarrierBeforeLink(const Volume& v, u32 tail, const FreshChain& fresh)
{
    const u32 per_sector = v.bytes_per_sector / 4u;
    const u32 sector = tail / per_sector;
    if (fresh.lowest / per_sector == sector && fresh.highest / per_sector == sector)
        return true;
    return Fat32Barrier(v);
}

// Find the sector LBA + offset of the root-dir SFN entry whose
// decoded name matches `want` (case-insensitive). Returns false
// if not found or on I/O error.
bool FindEntryLbaInDir(const Volume& v, u32 first_cluster, const char* want, u64* out_lba, u32* out_off)
{
    struct Ctx
    {
        const char* want;
        u64 lba;
        u32 off;
        bool found;
    };
    Ctx ctx{want, 0, 0, false};
    const bool walk_ok = WalkDirOnDisk(
        v, first_cluster,
        [](u64 lba, u32 off, const u8* raw, const DirEntry& e, void* cx) -> bool
        {
            (void)raw;
            auto* c = static_cast<Ctx*>(cx);
            if (NameIEqual(e.name, c->want))
            {
                c->lba = lba;
                c->off = off;
                c->found = true;
                return false;
            }
            return true;
        },
        &ctx);
    if (!ctx.found)
    {
        (void)walk_ok;
        return false;
    }
    *out_lba = ctx.lba;
    *out_off = ctx.off;
    return true;
}

// Is the directory record at sector `lba` inside the root directory's chain?
// (Its size field feeds the cached root snapshot, which must be refilled.)
// A root-chain link that cannot be read answers "maybe": true, so the caller
// refills the snapshot (a read) rather than keep a stale size.
bool RecordInRootDir(const Volume& v, u64 lba)
{
    if (lba < v.data_start_sector || v.sectors_per_cluster == 0)
        return false;
    const u64 cluster = (lba - v.data_start_sector) / v.sectors_per_cluster + 2u;
    u32 c = v.root_cluster;
    for (u32 step = 0; step < 65536 && c >= 2 && c < 0x0FFFFFF8u; ++step)
    {
        if (c == cluster)
            return true;
        u32 next = 0;
        const FatLink link = ReadFatLink(v, c, &next);
        if (link == FatLink::Error)
            return true;
        if (link == FatLink::End)
            return false;
        c = next;
    }
    return false;
}

// Most clusters a file may reach by append or truncate: what the delete walk
// (Fat32ReleaseChain) frees and the stream reader reads.
constexpr u64 kMaxAppendClusters = 65536u;

// The file at `loc` is about to change (Fat32NotifyFileChanged). An unlinked
// file has no name left that a cached copy could be found by.
void NoteFileChanging(const Volume& v, const RecordLoc& loc)
{
    if (loc.orphan == kNoOrphan)
        Fat32NotifyFileChanged(v, Fat32SlotPosition(v, loc.lba, loc.off));
}

// Append `len` bytes of `buf` (zeros when null) to the file whose record is at
// `loc` (an on-disk SFN record or an orphan row). Shared by the name-addressed
// AppendInDir, the identity-addressed Fat32AppendAtSlot, growing truncates and
// WriteInDir. Caller holds the volume guard and has validated the geometry.
//
// The bytes go behind the end of the file, then new clusters are chained up out
// of reach, linked, made durable and only then published by one store of the
// size (and of the first cluster, for an empty file). So a failure or a power
// cut anywhere leaves the old file.
i64 AppendAtLoc(const Volume* v, const RecordLoc& loc, const void* buf, u64 len, u64 max_clusters = kMaxAppendClusters)
{
    KDBG_2V(Fat32Append, "fs/fat32", "AppendAtLoc enter", "lba", loc.lba, "len", len);
    DirEntry e;
    if (!Fat32RecordLoad(*v, loc, &e))
    {
        KDBG_V(Fat32Append, "fs/fat32", "AppendAtLoc target missing", loc.lba);
        return -1;
    }
    if (e.attributes & kAttrDirectory)
        return -1; // append-to-directory is nonsensical
    // A chain the mount scan found owned by several records is frozen.
    if (Fat32ChainShared(*v, e.first_cluster))
        return -1;

    // FAT32's directory entry has a 32-bit byte size. Validate the complete
    // request first: an oversized append must be a side-effect-free failure.
    const u64 old_size = e.size_bytes;
    u64 new_size = 0;
    if (!internal::CheckedWriteEnd(old_size, len, internal::kFat32MaxFileSize, &new_size))
        return -1;
    if (new_size == old_size)
        return 0;
    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
    const u64 used = (old_size + cluster_bytes - 1u) / cluster_bytes; // clusters the size covers
    const u64 need = (new_size + cluster_bytes - 1u) / cluster_bytes;
    const u64 volume_clusters =
        internal::VolumeDataClusterCount(v->total_sectors, v->data_start_sector, v->sectors_per_cluster);
    const u64 bound = max_clusters < volume_clusters ? max_clusters : volume_clusters;
    if (need > bound)
        return -1;
    NoteFileChanging(*v, loc);

    // Walk to the real end of the chain. A link read error is not the end:
    // linking there would cut the chain behind it. The chain may be longer than
    // the size: a power cut after the link and before the size leaves clusters
    // behind the end, and they are used before new ones are taken.
    u32 have = 0;        // clusters in the chain
    u32 tail = 0;        // its last cluster
    u32 end_cluster = 0; // cluster number `used` - 1, holding the end of the file
    u32 spare = 0;       // cluster number `used`, the first one behind the size
    for (u32 cluster = e.first_cluster < 2 ? 0 : e.first_cluster; cluster != 0;)
    {
        if (have == bound)
            return -1; // over-long or cyclic
        tail = cluster;
        ++have;
        if (have == used)
            end_cluster = cluster;
        else if (have == used + 1u)
            spare = cluster;
        u32 next = 0;
        const FatLink link = ReadFatLink(*v, cluster, &next);
        if (link == FatLink::Error)
            return -1;
        cluster = link == FatLink::Next ? next : 0;
    }
    if (have < used)
        return -1; // the chain is shorter than the size: damaged

    const auto* src = static_cast<const u8*>(buf);
    const auto from = [&](u64 at) { return src != nullptr ? src + at : nullptr; };
    u64 done = 0;
    // The rest of the cluster that holds the end of the file.
    if (old_size % cluster_bytes != 0)
    {
        const u64 at = old_size % cluster_bytes;
        done = len < cluster_bytes - at ? len : cluster_bytes - at;
        const StagingBuffer staging(*v, done);
        if (!StoreInChain(*v, staging, end_cluster, 1u, at, src, done, /*fresh=*/false))
            return -1;
    }
    // Clusters left behind the end.
    if (done < len && spare != 0)
    {
        const u64 clusters = (need < have ? need : have) - used;
        const u64 room = clusters * cluster_bytes;
        const u64 n = len - done < room ? len - done : room;
        const StagingBuffer staging(*v, room);
        if (!StoreInChain(*v, staging, spare, clusters, 0, from(done), n, /*fresh=*/true))
            return -1;
        done += n;
    }
    FreshChain fresh{};
    if (done < len)
    {
        if (!Fat32BuildChain(*v, from(done), len - done, &fresh))
            return -1;
        if (tail != 0)
        {
            if (!BarrierBeforeLink(*v, tail, fresh))
            {
                (void)FreeClusterChain(*v, fresh.first);
                return -1;
            }
            if (!WriteFatEntry(*v, tail, fresh.first))
            {
                Fat32LeakUnpublished(*v, fresh.first, "append: link write failed");
                return -1;
            }
        }
    }

    // I1: the appended data and every new FAT mark / link are durable
    // before the record store makes them part of the file.
    const bool first_too = tail == 0;
    if (!Fat32Barrier(*v))
    {
        if (first_too)
            (void)FreeClusterChain(*v, fresh.first);
        return -1;
    }
    if (!Fat32RecordStore(*v, loc, first_too, fresh.first, true, static_cast<u32>(new_size)))
    {
        // The failed write may still reach the media: leak. (Linked clusters
        // stay in the file's chain, behind its size.)
        if (first_too)
            Fat32LeakUnpublished(*v, fresh.first, "append: record write failed");
        KDBG_V(Fat32Append, "fs/fat32", "AppendAtLoc record store failed", loc.lba);
        return -1;
    }
    return static_cast<i64>(len);
}

// Internal worker used by Fat32AppendInRoot and Fat32AppendAtPath.
// `dir_cluster` names the directory the entry lives in; the caller
// has already resolved it.
i64 AppendInDir(const Volume* v, u32 dir_cluster, const char* name, const void* buf, u64 len)
{
    if (v == nullptr || v->read_only || name == nullptr || buf == nullptr)
        return -1;
    if (!ValidateGeometry(*v))
        return -1;
    if (len == 0)
        return 0;

    KDBG_2V(Fat32Append, "fs/fat32", "AppendInDir enter", "dir_cluster", dir_cluster, "len", len);
    RecordLoc loc{0, 0, kNoOrphan};
    if (!FindEntryLbaInDir(*v, dir_cluster, name, &loc.lba, &loc.off))
    {
        KDBG_S(Fat32Append, "fs/fat32", "AppendInDir target missing", "name", name);
        return -1;
    }
    const i64 rc = AppendAtLoc(v, loc, buf, len);
    if (rc >= 0 && dir_cluster == v->root_cluster)
    {
        Volume* vm = const_cast<Volume*>(v);
        WalkRootIntoSnapshot(*vm, vm->root_cluster);
    }
    return rc;
}

// Resize the file whose record is at `loc` to `new_size`: growth appends
// zeros, shrink frees the tail (to 0: the whole chain, keeping the record,
// its slot and identity). Caller holds the volume guard and has validated
// the geometry.
i64 TruncateAtLoc(const Volume* v, const RecordLoc& loc, u64 new_size)
{
    if (new_size > 0xFFFFFFFFu)
        return -1;

    DirEntry e_val;
    if (!Fat32RecordLoad(*v, loc, &e_val))
        return -1;
    const DirEntry* e = &e_val;
    if (e->attributes & kAttrDirectory)
        return -1;
    const u64 old_size = e->size_bytes;
    if (new_size == old_size)
        return static_cast<i64>(new_size);
    // A chain the mount scan found owned by several records is frozen.
    if (Fat32ChainShared(*v, e->first_cluster))
        return -1;
    NoteFileChanging(*v, loc);

    if (new_size > old_size)
    {
        // Growth: one append of zeros, so the file has the old or the new
        // size, also when the disk is full or the power fails.
        const u64 grow = new_size - old_size;
        return AppendAtLoc(v, loc, nullptr, grow) == static_cast<i64>(grow) ? static_cast<i64>(new_size) : -1;
    }

    // Shrinks follow the durable release order (I2; see
    // fat32_write_internal.h): the record stops claiming the clusters, a
    // flush makes that durable, and only then can they become free. A crash
    // anywhere leaves the old file, the new file, or the new file plus
    // leaked clusters - never a record over (or a size past) freed clusters.
    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
    if (new_size == 0)
    {
        // W record (first = 0, size = 0) -> [Fat32ReleaseChain: F -> zero
        // FAT -> F -> discard]. The file keeps its directory slot and slot
        // generation: its identity is unchanged (open fds / mappings keep
        // working and see the new size), and a file that later takes these
        // clusters has another slot or another slot generation, so it can
        // never alias this one.
        const u32 first_to_free = e->first_cluster;
        if (!Fat32RecordStore(*v, loc, true, 0, true, 0))
            return -1;
        if (first_to_free >= 2)
            Fat32ReleaseChain(*v, first_to_free);
        return 0;
    }

    // Non-zero shrink.
    if (e->first_cluster < 2)
        return -1;
    const u32 data_clusters =
        internal::VolumeDataClusterCount(v->total_sectors, v->data_start_sector, v->sectors_per_cluster);
    const u64 keep_clusters = (new_size + cluster_bytes - 1) / cluster_bytes;
    if (data_clusters == 0 || keep_clusters > data_clusters)
        return -1;
    u32 cluster = e->first_cluster;
    if (cluster < 2 || cluster >= 0x0FFFFFF8u || u64(cluster - 2u) >= u64(data_clusters))
        return -1;
    for (u64 i = 1; i < keep_clusters; ++i)
    {
        u32 next = 0;
        if (ReadFatLink(*v, cluster, &next) != FatLink::Next)
            return -1; // chain shorter than the size, or a link read error
        if (next < 2 || next >= 0x0FFFFFF8u || u64(next - 2u) >= u64(data_clusters))
            return -1;
        cluster = next;
    }
    // The link after the last kept cluster is read BEFORE anything is
    // written: on a read error nothing changes (cutting the chain would leak
    // the tail without the release ever knowing where it starts).
    u32 first_to_free = 0x0FFFFFFFu;
    const FatLink cut = ReadFatLink(*v, cluster, &first_to_free);
    if (cut == FatLink::Error)
        return -1;
    // A tail that leads back into the kept part would free clusters the file
    // still has. Brent's check finds the loop within a small multiple of its
    // length: `mark` jumps to the current cluster after 1, 2, 4, ... steps.
    u32 behind = first_to_free;
    u32 mark = cluster;
    u32 lap = 1;
    u32 since_mark = 0;
    for (FatLink link = cut; link == FatLink::Next; link = ReadFatLink(*v, behind, &behind))
    {
        if (behind == mark)
            return -1;
        if (++since_mark == lap)
        {
            mark = behind;
            lap *= 2u;
            since_mark = 0;
        }
    }
    // W size -> F -> W FAT[last kept] = EOC -> [Fat32ReleaseChain: F -> zero
    // the tail -> F -> discard]. The middle flush keeps a durable cut from
    // landing without the durable size (a size past the end of the chain).
    if (!Fat32RecordStore(*v, loc, false, 0, true, static_cast<u32>(new_size)))
        return -1;
    if (!Fat32Barrier(*v))
    {
        // The record claims only the kept prefix; the uncut tail stays owned
        // by this chain (no alias). Barrier latched frees-inhibited.
        return static_cast<i64>(new_size);
    }
    if (!WriteFatEntry(*v, cluster, 0x0FFFFFFFu))
    {
        KLOG_WARN_V("fs/fat32", "truncate: chain cut failed; tail kept after cluster", cluster);
        return static_cast<i64>(new_size);
    }
    if (first_to_free >= 2 && first_to_free < 0x0FFFFFF8u)
        Fat32ReleaseChain(*v, first_to_free);
    return static_cast<i64>(new_size);
}

i64 TruncateInDir(const Volume* v, u32 dir_cluster, const char* name, u64 new_size)
{
    if (v == nullptr || v->read_only || name == nullptr)
        return -1;
    if (!ValidateGeometry(*v))
        return -1;
    if (new_size > 0xFFFFFFFFu)
        return -1;
    RecordLoc loc{0, 0, kNoOrphan};
    if (!FindEntryLbaInDir(*v, dir_cluster, name, &loc.lba, &loc.off))
        return -1;
    const i64 rc = TruncateAtLoc(v, loc, new_size);
    if (rc >= 0 && dir_cluster == v->root_cluster)
    {
        Volume* vm = const_cast<Volume*>(v);
        WalkRootIntoSnapshot(*vm, vm->root_cluster);
    }
    return rc;
}

// Overwrite `len` (> 0) bytes at `offset` of the file `e`, all inside its size.
// Touches no metadata. On false some of the bytes may be written.
bool OverwriteInFile(const Volume& v, const DirEntry& e, u64 offset, const u8* src, u64 len)
{
    // The walk is bounded by the volume's cluster count, so a cyclic chain
    // cannot spin.
    const u64 cluster_bytes = u64(v.sectors_per_cluster) * u64(v.bytes_per_sector);
    const u64 data_clusters =
        internal::VolumeDataClusterCount(v.total_sectors, v.data_start_sector, v.sectors_per_cluster);
    const u64 skip = offset / cluster_bytes;
    const u64 clusters = (offset + len - 1u) / cluster_bytes - skip + 1u;
    if (e.first_cluster < 2 || skip + clusters > data_clusters)
        return false;
    // Bytes in a chain that several records own (as the mount scan found)
    // change under all of them.
    Fat32NotifyFileChanged(v, Fat32ChainShared(v, e.first_cluster) ? 0 : e.slot_pos);
    u32 cluster = e.first_cluster;
    for (u64 i = 0; i < skip; ++i)
    {
        u32 next = 0;
        if (ReadFatLink(v, cluster, &next) != FatLink::Next)
            return false; // chain ended early (corrupt) or a link read error
        cluster = next;
    }
    const StagingBuffer staging(v, len);
    return StoreInChain(v, staging, cluster, clusters, offset % cluster_bytes, src, len, /*fresh=*/false);
}

} // namespace

i64 Fat32WriteInPlace(const Volume* v, const DirEntry* e, u64 offset, const void* buf, u64 len)
{
    if (v == nullptr || e == nullptr || buf == nullptr)
        return -1;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v) || !EntryMatchesVolumeMount(*v, *e) || !ValidateGeometry(*v))
        return -1;
    internal::Fat32InvalidatePathCache(v);
    if (len == 0)
        return 0;
    // `*e` is a snapshot taken under an EARLIER guard hold. Between then and
    // now another holder may have truncated the file (even to 0) and another
    // file may own its old clusters. For an identified entry, resolve the
    // file incarnation (slot_pos, slot_gen) again under THIS hold and write
    // its live chain, bounded by its live size; a file that is gone fails.
    // Only an entry without a slot identity (slot_pos == 0) trusts the
    // snapshot.
    //
    // A stale-snapshot caller whose file another holder truncated below
    // `offset + len` gets -1 here (this writer never extends). Callers that
    // need POSIX extend semantics across such a race use Fat32WriteAtSlot,
    // which resolves the live size and extends under one guard hold
    // (ledger FL-61).
    // GAP: Linux write(2)/pwrite(2) (syscall_io.cpp WriteRegularAcquired)
    // still calls this on a size snapshot, then Fat32AppendAtSlot in another
    // hold, so a racing truncate gives EIO there (ledger FL-65) - revisit
    // when that caller moves to Fat32WriteAtSlot.
    DirEntry live{};
    if (e->slot_pos != 0)
    {
        RecordLoc loc{0, 0, kNoOrphan};
        if (!Fat32TrackResolve(*v, e->slot_pos, e->slot_gen, &loc) || !Fat32RecordLoad(*v, loc, &live))
            return -1;
        if (Fat32ReservedSlotRefused(*v, loc))
            return -1;
        live.slot_pos = loc.orphan == kNoOrphan ? Fat32SlotPosition(*v, loc.lba, loc.off) : e->slot_pos;
        e = &live;
    }
    else if (Fat32ReservedUnidentifiedRefused(*v))
    {
        return -1;
    }
    u64 write_end = 0;
    if (!internal::CheckedWriteEnd(offset, len, e->size_bytes, &write_end))
        return -1; // write would extend the file; not supported in v0
    if (e->first_cluster < 2)
        return -1;

    return OverwriteInFile(*v, *e, offset, static_cast<const u8*>(buf), len) ? static_cast<i64>(len) : -1;
}

i64 WriteInDir(const Volume* v, u32 dir_cluster, const char* name, u64 offset, const void* buf, u64 len)
{
    if (v == nullptr || v->read_only || name == nullptr || buf == nullptr)
        return -1;
    if (!ValidateGeometry(*v) || !VolumeBlockGenerationMatches(*v))
        return -1;
    if (len == 0)
        return 0;
    DirEntry e_val;
    if (FindInDirByName(*v, dir_cluster, name, &e_val) != DirFind::Found)
        return -1;
    const DirEntry* e = &e_val;
    if (e->attributes & kAttrDirectory)
        return -1;

    const u32 old_size = e->size_bytes;
    if (offset > old_size)
        return -1;
    if (e->first_cluster < 2)
    {
        if (old_size != 0 || offset != 0)
            return -1;
        return AppendInDir(v, dir_cluster, name, buf, len);
    }

    u64 write_end = 0;
    if (!internal::CheckedWriteEnd(offset, len, internal::kFat32MaxFileSize, &write_end))
        return -1;
    // Growing a chain the mount scan found shared is refused (append rule).
    if (write_end > old_size && Fat32ChainShared(*v, e->first_cluster))
        return -1;

    const auto* src = static_cast<const u8*>(buf);
    const u64 in_file = (len < old_size - offset) ? len : old_size - offset;
    if (in_file != 0 && !OverwriteInFile(*v, *e, offset, src, in_file))
        return -1;
    if (in_file < len)
    {
        RecordLoc loc{0, 0, kNoOrphan};
        const u64 grow = len - in_file;
        if (!FindEntryLbaInDir(*v, dir_cluster, name, &loc.lba, &loc.off) ||
            AppendAtLoc(v, loc, src + in_file, grow, kMaxDataClusters) != static_cast<i64>(grow))
            return -1;
        if (dir_cluster == v->root_cluster)
        {
            Volume* vm = const_cast<Volume*>(v);
            WalkRootIntoSnapshot(*vm, vm->root_cluster);
        }
    }
    return static_cast<i64>(len);
}

i64 Fat32AppendInRoot(const Volume* v, const char* name, const void* buf, u64 len)
{
    if (v == nullptr)
        return -1;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v))
        return -1;
    if (Fat32ReservedPathRefused(*v, name))
        return -1;
    internal::Fat32InvalidatePathCache(v);
    const i64 rc = AppendInDir(v, v->root_cluster, name, buf, len);
    if (rc >= 0)
        internal::Fat32InvalidatePathCache(v);
    return rc;
}

i64 Fat32AppendAtPath(const Volume* v, const char* path, const void* buf, u64 len)
{
    if (v == nullptr || path == nullptr)
        return -1;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v))
        return -1;
    if (Fat32ReservedPathRefused(*v, path))
        return -1;
    internal::Fat32InvalidatePathCache(v);
    u32 parent_cluster = 0;
    char basename[128];
    if (!ResolveParentDir(*v, path, &parent_cluster, basename, sizeof(basename)))
        return -1;
    const i64 rc = AppendInDir(v, parent_cluster, basename, buf, len);
    if (rc >= 0)
        internal::Fat32InvalidatePathCache(v);
    return rc;
}

i64 Fat32WriteAtPath(const Volume* v, const char* path, u64 offset, const void* buf, u64 len)
{
    if (v == nullptr || path == nullptr)
        return -1;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v))
        return -1;
    if (Fat32ReservedPathRefused(*v, path))
        return -1;
    internal::Fat32InvalidatePathCache(v);
    u32 parent_cluster = 0;
    char basename[128];
    if (!ResolveParentDir(*v, path, &parent_cluster, basename, sizeof(basename)))
        return -1;
    const i64 rc = WriteInDir(v, parent_cluster, basename, offset, buf, len);
    if (rc >= 0)
        internal::Fat32InvalidatePathCache(v);
    return rc;
}

i64 Fat32TruncateInRoot(const Volume* v, const char* name, u64 new_size)
{
    if (v == nullptr)
        return -1;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v))
        return -1;
    if (Fat32ReservedPathRefused(*v, name))
        return -1;
    internal::Fat32InvalidatePathCache(v);
    const i64 rc = TruncateInDir(v, v->root_cluster, name, new_size);
    if (rc >= 0)
    {
        internal::Fat32InvalidatePathCache(v);
        (void)Fat32Barrier(*v); // trailing: a failure WARNs and blocks the clean unmount
    }
    return rc;
}

i64 Fat32TruncateAtPath(const Volume* v, const char* path, u64 new_size)
{
    if (v == nullptr || path == nullptr)
        return -1;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v))
        return -1;
    if (Fat32ReservedPathRefused(*v, path))
        return -1;
    internal::Fat32InvalidatePathCache(v);
    u32 parent_cluster = 0;
    char basename[128];
    if (!ResolveParentDir(*v, path, &parent_cluster, basename, sizeof(basename)))
        return -1;
    const i64 rc = TruncateInDir(v, parent_cluster, basename, new_size);
    if (rc >= 0)
    {
        internal::Fat32InvalidatePathCache(v);
        (void)Fat32Barrier(*v); // trailing: a failure WARNs and blocks the clean unmount
    }
    return rc;
}

Fat32CheckedStatus Fat32TruncateChecked(const Volume* v, const char* path, u64 slot_pos, u64 slot_gen, u64 new_size,
                                        DirEntry* out_before, DirEntry* out_after)
{
    if (v == nullptr || path == nullptr)
        return Fat32CheckedStatus::IoError;
    // One hold across check + truncate + read-back. Every nested Fat32* call
    // below re-enters this guard recursively (same owner), so no other task
    // can mutate the volume in between.
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v))
        return Fat32CheckedStatus::IoError;
    DirEntry before{};
    if (!Fat32LookupPath(v, path, &before) || (before.attributes & 0x10) != 0)
        return Fat32CheckedStatus::Stale;
    if (slot_pos != 0 && (before.slot_pos != slot_pos || before.slot_gen != slot_gen))
        return Fat32CheckedStatus::Stale;
    if (Fat32TruncateAtPath(v, path, new_size) < 0)
        return Fat32CheckedStatus::IoError;
    if (out_before != nullptr)
        *out_before = before;
    if (out_after != nullptr)
    {
        // Truncate keeps the slot and its generation. Re-read the live entry
        // for the (possibly newly allocated) first cluster; a failed re-read
        // (I/O) must not turn an applied truncate into an error, so fall back
        // to the deterministic post-state.
        DirEntry after{};
        if (Fat32LookupPath(v, path, &after) && after.slot_pos == before.slot_pos)
        {
            *out_after = after;
        }
        else
        {
            *out_after = before;
            out_after->size_bytes = static_cast<u32>(new_size);
            if (new_size == 0)
                out_after->first_cluster = 0;
        }
    }
    return Fat32CheckedStatus::Ok;
}

bool Fat32RegisterIdentityProbe(Fat32IdentityInUseFn fn)
{
    if (fn == nullptr)
        return false;
    for (u32 i = 0; i < kIdentityProbeCap; ++i)
    {
        Fat32IdentityInUseFn expected = nullptr;
        if (__atomic_load_n(&g_identity_probes[i], __ATOMIC_ACQUIRE) == fn)
            return true;
        if (__atomic_compare_exchange_n(&g_identity_probes[i], &expected, fn, false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
            return true;
        if (expected == fn)
            return true;
    }
    return false;
}

bool Fat32EntryAtSlot(const Volume* v, u64 slot_pos, u64 slot_gen, DirEntry* out)
{
    if (v == nullptr || out == nullptr || slot_pos == 0)
        return false;
    Fat32VolumeGuard guard(v);
    if (!VolumeIsLiveLocked(v) || !ValidateGeometry(*v))
        return false;
    RecordLoc loc{0, 0, kNoOrphan};
    DirEntry e{};
    if (!Fat32TrackResolve(*v, slot_pos, slot_gen, &loc) || !Fat32RecordLoad(*v, loc, &e))
        return false;
    e.slot_pos = slot_pos;
    e.slot_gen = slot_gen;
    e.mount_incarnation = v->mount_incarnation;
    *out = e;
    return true;
}

bool Fat32CurrentEntryAtSlot(const Volume* v, u64 slot_pos, u64 slot_gen, DirEntry* out)
{
    if (v == nullptr || out == nullptr || slot_pos == 0)
        return false;
    // One hold for the entry and its place: a rename between two would pair
    // the entry with a slot that is already another file's.
    Fat32VolumeGuard guard(v);
    RecordLoc loc{0, 0, kNoOrphan};
    DirEntry e{};
    if (!Fat32EntryAtSlot(v, slot_pos, slot_gen, &e) || !Fat32TrackResolve(*v, slot_pos, slot_gen, &loc))
        return false;
    if (loc.orphan != kNoOrphan)
    {
        const TrackOrphan& o = TrackFor(*v).orphan[loc.orphan % kTrackOrphanCap];
        e.slot_pos = o.pos;
        e.slot_gen = o.gen;
    }
    else
    {
        e.slot_pos = loc.lba * v->bytes_per_sector + loc.off;
        e.slot_gen = Fat32SlotGeneration(*v, e.slot_pos);
    }
    *out = e;
    return true;
}

bool Fat32SameFileAtSlots(const Volume* v, u64 a_pos, u64 a_gen, u64 b_pos, u64 b_gen)
{
    if (v == nullptr)
        return false;
    Fat32VolumeGuard guard(v);
    RecordLoc a{0, 0, kNoOrphan};
    RecordLoc b{0, 0, kNoOrphan};
    return VolumeIsLiveLocked(v) && Fat32TrackResolve(*v, a_pos, a_gen, &a) &&
           Fat32TrackResolve(*v, b_pos, b_gen, &b) && a.lba == b.lba && a.off == b.off && a.orphan == b.orphan;
}

i64 Fat32ListDirWindowAtSlot(const Volume* v, u32 first_cluster, u64 dir_slot_pos, u64 dir_gen, u64 start_slot,
                             DirEntry* out, u32 cap, u64* out_next_slot, bool* out_end)
{
    if (out_next_slot == nullptr || out_end == nullptr)
        return -1;
    *out_next_slot = start_slot;
    *out_end = false;
    if (v == nullptr || out == nullptr || cap == 0)
        return -1;
    // One hold for the identity check AND the walk (the nested
    // Fat32ListDirWindow re-enters the recursive guard): between two holds an
    // rmdir could free the chain and a new file could take its clusters.
    Fat32VolumeGuard guard(v);
    if (!VolumeIsLiveLocked(v) || !ValidateGeometry(*v))
        return -1;
    if (dir_slot_pos != 0)
    {
        RecordLoc loc{0, 0, kNoOrphan};
        DirEntry live{};
        if (!Fat32TrackResolve(*v, dir_slot_pos, dir_gen, &loc) || !Fat32RecordLoad(*v, loc, &live))
            return -1;
        if ((live.attributes & kAttrDirectory) == 0 || live.first_cluster != first_cluster)
            return -1;
    }
    else if (v->mount_incarnation != 0u ? (dir_gen != v->mount_incarnation)
                                        : (dir_gen != static_cast<u64>(v->block_handle)))
    {
        return -1; // root: the volume at this index is not the mount incarnation opened
    }
    return Fat32ListDirWindow(v, first_cluster, start_slot, out, cap, out_next_slot, out_end);
}

i64 Fat32AppendAtSlot(const Volume* v, u64 slot_pos, u64 slot_gen, const void* buf, u64 len)
{
    if (v == nullptr || buf == nullptr || slot_pos == 0)
        return -1;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v) || !ValidateGeometry(*v))
        return -1;
    if (len == 0)
        return 0;
    RecordLoc loc{0, 0, kNoOrphan};
    if (!Fat32TrackResolve(*v, slot_pos, slot_gen, &loc) || Fat32ReservedSlotRefused(*v, loc))
        return -1;
    internal::Fat32InvalidatePathCache(v);
    const i64 rc = AppendAtLoc(v, loc, buf, len);
    if (rc >= 0)
    {
        if (loc.orphan == kNoOrphan && RecordInRootDir(*v, loc.lba))
        {
            Volume* vm = const_cast<Volume*>(v);
            WalkRootIntoSnapshot(*vm, vm->root_cluster);
        }
        internal::Fat32InvalidatePathCache(v);
    }
    return rc;
}

i64 Fat32TruncateAtSlot(const Volume* v, u64 slot_pos, u64 slot_gen, u64 new_size)
{
    if (v == nullptr || slot_pos == 0)
        return -1;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v) || !ValidateGeometry(*v))
        return -1;
    RecordLoc loc{0, 0, kNoOrphan};
    if (!Fat32TrackResolve(*v, slot_pos, slot_gen, &loc) || Fat32ReservedSlotRefused(*v, loc))
        return -1;
    internal::Fat32InvalidatePathCache(v);
    const i64 rc = TruncateAtLoc(v, loc, new_size);
    if (rc >= 0)
    {
        if (loc.orphan == kNoOrphan && RecordInRootDir(*v, loc.lba))
        {
            Volume* vm = const_cast<Volume*>(v);
            WalkRootIntoSnapshot(*vm, vm->root_cluster);
        }
        internal::Fat32InvalidatePathCache(v);
        (void)Fat32Barrier(*v); // trailing: a failure WARNs and blocks the clean unmount
    }
    return rc;
}

i64 Fat32WriteAtSlot(const Volume* v, u64 slot_pos, u64 slot_gen, u64 offset, const void* buf, u64 len,
                     Fat32SlotWriteMode mode, u64* out_size_before, DirEntry* out_after)
{
    if (v == nullptr || buf == nullptr || slot_pos == 0)
        return -1;
    // One hold for the whole sequence: every nested *AtSlot call below
    // re-enters the recursive guard, so no truncate can interleave.
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v) || !ValidateGeometry(*v))
        return -1;
    DirEntry live{};
    if (!Fat32EntryAtSlot(v, slot_pos, slot_gen, &live) || (live.attributes & kAttrDirectory) != 0)
        return -1;
    u64 size = live.size_bytes;
    if (out_size_before != nullptr)
        *out_size_before = size;
    if (offset > size)
    {
        if (mode == Fat32SlotWriteMode::InPlaceClip)
            return 0;
        if (mode == Fat32SlotWriteMode::ExtendNoHole)
            return -1;
        if (Fat32TruncateAtSlot(v, slot_pos, slot_gen, offset) < 0)
            return -1;
        size = offset;
    }
    const u64 room = size - offset;
    const u64 in_file = (len < room) ? len : room;
    u64 done = 0;
    if (in_file != 0)
    {
        DirEntry id{};
        id.slot_pos = slot_pos;
        id.slot_gen = slot_gen;
        id.mount_incarnation = v->mount_incarnation;
        const i64 w = Fat32WriteInPlace(v, &id, offset, buf, in_file);
        if (w < 0)
            return -1;
        done = static_cast<u64>(w);
    }
    if (mode != Fat32SlotWriteMode::InPlaceClip && done == in_file && done < len)
    {
        const i64 a = Fat32AppendAtSlot(v, slot_pos, slot_gen, static_cast<const u8*>(buf) + done, len - done);
        if (a < 0 && done == 0)
        {
            // The gap fitted and the data did not. -1 means nothing changed,
            // so the caller has no longer file to account for.
            if (size != live.size_bytes)
                (void)Fat32TruncateAtSlot(v, slot_pos, slot_gen, live.size_bytes);
            return -1;
        }
        if (a > 0)
            done += static_cast<u64>(a);
    }
    if (out_after != nullptr && !Fat32EntryAtSlot(v, slot_pos, slot_gen, out_after))
    {
        // The data is already on disk and the file may have grown: report the
        // bytes written, never -1 for a write that happened. The caller gets the
        // entry as it was read at entry. An extend or append keeps a non-zero
        // chain head, so its size is clamped up to the write's end (the least
        // the live size can be). A file that was empty got its first cluster
        // from this write and that cluster is not known here: it is reported
        // as it was (no chain, size 0), never as a size without a chain; the
        // holder re-resolves by identity on its next access.
        *out_after = live;
        if (live.first_cluster != 0)
        {
            const u64 end = offset + done;
            if (end > size)
                size = end;
            out_after->size_bytes = static_cast<u32>(size);
        }
    }
    return static_cast<i64>(done);
}

void Fat32ReapUnreferenced(const Volume* v)
{
    if (v == nullptr || __atomic_load_n(&TrackFor(*v).live, __ATOMIC_RELAXED) == 0)
        return;
    Fat32VolumeGuard guard(v);
    Fat32TrackReapLocked(*v);
}

u64 Fat32OrphanBlocks(const Volume* v, u32 uid, u32 block_bytes)
{
    if (v == nullptr || block_bytes == 0 || __atomic_load_n(&TrackFor(*v).live, __ATOMIC_RELAXED) == 0)
        return 0;
    Fat32VolumeGuard guard(v);
    u64 blocks = 0;
    for (const TrackOrphan& o : TrackFor(*v).orphan)
    {
        if (o.used && o.quota_uid == uid)
            blocks += (u64(o.size) + block_bytes - 1u) / block_bytes;
    }
    return blocks;
}

bool Fat32IdentityMatchesWithForwards(const Volume* v, u64 slot_pos, u64 slot_gen, Fat32IdentityInUseFn pred)
{
    if (v == nullptr || pred == nullptr || slot_pos == 0)
        return false;
    if (pred(slot_pos, slot_gen))
        return true;
    if (__atomic_load_n(&TrackFor(*v).live, __ATOMIC_RELAXED) == 0)
        return false;
    Fat32VolumeGuard guard(v);
    for (const TrackForward& f : TrackFor(*v).fwd)
    {
        if (f.used && f.to_pos == slot_pos && f.to_gen == slot_gen && pred(f.from_pos, f.from_gen))
            return true;
    }
    return false;
}

Fat32SyncResult Fat32SyncStatus(const Volume* v)
{
    if (v == nullptr)
        return Fat32SyncResult::Failed;
    Fat32VolumeGuard guard(v);
    if (!VolumeIsLiveLocked(v))
        return Fat32SyncResult::Failed;
    const i32 rc = VolumeBlockFlush(*v);
    if (rc == 0)
        return Fat32SyncResult::Durable;
    // No flush command: nothing more can be committed (Fat32Barrier WARNs
    // about it once per mount on the mutation paths).
    if (rc == drivers::storage::kBlockFlushUnsupported)
        return Fat32SyncResult::NoBarrier;
    return Fat32SyncResult::Failed;
}

bool Fat32Sync(const Volume* v)
{
    return Fat32SyncStatus(v) != Fat32SyncResult::Failed;
}

i64 Fat32Trim(const Volume* v)
{
    if (v == nullptr)
        return -1;

    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v) || !ValidateGeometry(*v))
        return -1;
    if (!drivers::storage::BlockDeviceSupportsDiscard(v->block_handle))
        return 0;
    // Walk the FAT. Coalesce contiguous runs of free clusters
    // (entry == 0) into one BlockDeviceDiscard per run. The
    // FAT is read via ReadFatEntry (which reuses g_scratch under
    // the mutex), so this is safe under the same serialisation
    // as the rest of the write paths.
    const u32 cluster_count = ((v->total_sectors - v->data_start_sector) / v->sectors_per_cluster) + 2;
    // Sanity cap so a wildly oversized BPB doesn't park us here
    // forever — 1 M clusters is roughly a 4 GiB volume at 4 KiB
    // clusters, well past anything we'd run today.
    const u32 effective_max = (cluster_count > 1'048'576u) ? 1'048'576u : cluster_count;

    u64 hinted = 0;
    u32 run_start = 0;
    u32 run_len = 0;

    auto flush_run = [&]()
    {
        if (run_len == 0)
            return;
        const u64 first_lba =
            static_cast<u64>(v->data_start_sector) + static_cast<u64>(run_start - 2) * v->sectors_per_cluster;
        const u32 sectors = run_len * v->sectors_per_cluster;
        (void)VolumeBlockDiscard(*v, first_lba, sectors);
        hinted += run_len;
        run_len = 0;
    };

    for (u32 c = 2; c < effective_max; ++c)
    {
        // Never discard the volume's root-directory cluster even on a corrupt FAT
        // where FAT[root_cluster] == 0 (gm:s23:22).
        if (c == v->root_cluster)
        {
            flush_run();
            continue;
        }
        const u32 entry = ReadFatEntry(*v, c);
        if (entry == 0)
        {
            if (run_len == 0)
            {
                run_start = c;
                run_len = 1;
            }
            else if (c == run_start + run_len)
            {
                ++run_len;
            }
            else
            {
                flush_run();
                run_start = c;
                run_len = 1;
            }
        }
        else
        {
            flush_run();
        }
    }
    flush_run();
    return static_cast<i64>(hinted);
}

} // namespace duetos::fs::fat32
