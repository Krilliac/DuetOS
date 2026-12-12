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
 * (g_scratch, Fat32Guard, ReadFatEntry, WalkDirChain, ...) come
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
#include "util/compiler.h"

namespace duetos::fs::fat32
{

using namespace internal;

namespace internal_write
{

// Write a FAT32 entry, preserving the top 4 reserved bits from
// whatever was there. Mirrors the update to BOTH FAT copies so
// the on-disk mirror stays in sync. Returns true on success.
bool WriteFatEntry(const Volume& v, u32 cluster, u32 value)
{
    if (v.read_only || !ValidateGeometry(v, kScratchBytes))
        return false;
    u8* const scratch = VolumeScratch(&v);
    // Reject reserved clusters (< 2), clusters beyond the volume's data
    // region, and FAT entries past fat_size_sectors so a corrupt chain link
    // can never overwrite FAT[0]/FAT[1] or sectors outside the FAT table.
    const u32 data_clusters =
        internal::VolumeDataClusterCount(v.total_sectors, v.data_start_sector, v.sectors_per_cluster);
    u64 sec_off = 0;
    u32 byte_in_sec = 0;
    if (!internal::CheckedFatEntryLocation(cluster, v.bytes_per_sector, v.fat_size_sectors, data_clusters, &sec_off,
                                           &byte_in_sec))
        return false;
    for (u32 copy = 0; copy < v.num_fats; ++copy)
    {
        const u64 lba = u64(v.reserved_sectors) + u64(copy) * u64(v.fat_size_sectors) + sec_off;
        if (drivers::storage::BlockDeviceRead(v.block_handle, lba, 1, scratch) != 0)
            return false;
        const u32 existing = LeU32(scratch + byte_in_sec);
        const u32 merged = (existing & 0xF0000000u) | (value & 0x0FFFFFFFu);
        scratch[byte_in_sec + 0] = static_cast<u8>(merged & 0xFF);
        scratch[byte_in_sec + 1] = static_cast<u8>((merged >> 8) & 0xFF);
        scratch[byte_in_sec + 2] = static_cast<u8>((merged >> 16) & 0xFF);
        scratch[byte_in_sec + 3] = static_cast<u8>((merged >> 24) & 0xFF);
        if (drivers::storage::BlockDeviceWrite(v.block_handle, lba, 1, scratch) != 0)
            return false;
    }
    // The on-disk FAT sector just changed under us. Drop this volume's FAT
    // sector cache so the next ReadFatEntry refills with the new bits.
    Fat32InvalidateFatCache(&v);
    return true;
}

// Find a free cluster (FAT entry == 0), mark it as EOC in BOTH FAT
// copies, and return its number. Returns 0 on full-disk or I/O error.
// Capped at 1,000,000 clusters scanned so a pathological volume can't
// spin forever. The search starts from this volume's per-volume rover hint
// and wraps, so it still covers the whole FAT before declaring the volume full.
u32 AllocateFreeCluster(const Volume& v)
{
    if (v.read_only || !ValidateGeometry(v, kScratchBytes))
        return 0;
    u8* const scratch = VolumeScratch(&v);
    u32& alloc_rover = *VolumeAllocRover(&v);
    const u32 entries_per_sector = v.bytes_per_sector / 4;
    const u32 hard_cap = internal::CheckedAllocClusterCap(v.bytes_per_sector, v.fat_size_sectors, v.total_sectors,
                                                          v.data_start_sector, v.sectors_per_cluster);
    if (hard_cap <= 2)
        return 0;

    // Scan a FAT sector at a time from the per-volume rover hint instead of
    // restarting at cluster 2 and re-reading the same sector 128 times per sector.
    if (alloc_rover < 2 || alloc_rover >= hard_cap)
        alloc_rover = 2;
    const u32 start = alloc_rover;
    bool wrapped = false;
    u32 cluster = start;
    while (true)
    {
        if (cluster >= hard_cap)
        {
            if (wrapped)
                break;
            wrapped = true;
            cluster = 2;
            if (start <= 2)
                break;
        }
        // Once wrapped, stop where the first pass began.
        if (wrapped && cluster >= start)
            break;

        const u64 byte_off = u64(cluster) * 4;
        const u64 sec_off = byte_off / v.bytes_per_sector;
        const u64 lba = u64(v.reserved_sectors) + sec_off;
        if (drivers::storage::BlockDeviceRead(v.block_handle, lba, 1, scratch) != 0)
            return 0;

        // Walk every entry that lives in the sector just read.
        const u32 first_in_sector = static_cast<u32>(sec_off * entries_per_sector);
        const u32 sector_end = first_in_sector + entries_per_sector;
        u32 scan_end = sector_end < hard_cap ? sector_end : hard_cap;
        if (wrapped && scan_end > start)
            scan_end = start;
        for (; cluster < scan_end; ++cluster)
        {
            // Some tiny fixture images leave the root directory cluster's
            // FAT entry clear even though the BPB names it as live. Never
            // hand it out as file data; doing so aliases file writes over
            // the root directory and corrupts later directory walks.
            if (cluster == v.root_cluster)
                continue;
            // ML-06: 64-bit FAT byte-offset arithmetic (see WriteFatEntry / exfat.cpp).
            const u32 byte_in_sec = static_cast<u32>((u64(cluster) * 4) % v.bytes_per_sector);
            const u32 entry = LeU32(scratch + byte_in_sec) & 0x0FFFFFFFu;
            if (entry == 0)
            {
                // WriteFatEntry reuses this volume's scratch, so the cached
                // sector is dead after this call — returning immediately is required.
                if (!WriteFatEntry(v, cluster, 0x0FFFFFFFu))
                    return 0;
                alloc_rover = cluster + 1;
                return cluster;
            }
        }
        if (cluster >= scan_end && scan_end == start && wrapped)
            break;
    }
    return 0;
}

// Overwrite a cluster's data sectors with zeros — called on newly
// allocated clusters so slack bytes beyond the caller-written
// region don't leak whatever was left on disk.
bool ZeroCluster(const Volume& v, u32 cluster)
{
    if (v.read_only || cluster < 2 || !ValidateGeometry(v, kScratchBytes))
        return false;
    u8* const scratch = VolumeScratch(&v);
    const u64 lba = u64(v.data_start_sector) + u64(cluster - 2) * u64(v.sectors_per_cluster);
    VZero(scratch, u64(v.sectors_per_cluster) * u64(v.bytes_per_sector));
    return drivers::storage::BlockDeviceWrite(v.block_handle, lba, v.sectors_per_cluster, scratch) == 0;
}

// Walk every in-use SFN slot in the root and invoke `visit`.
// `visit` receives the absolute sector LBA, the 32-byte offset
// inside that sector, and a decoded DirEntry. Returning false
// stops the walk. LFN fragments, deleted, volume-id and dot
// entries are skipped. Used by find-by-name and find-free-slot.
// Separate from WalkDirChain because it exposes the on-disk
// address, which WalkDirChain intentionally hides.
using OnDiskSfnVisitor = bool (*)(u64 sector_lba, u32 off_in_sec, const u8* raw, const DirEntry& e, void* ctx);


bool WalkDirOnDisk(const Volume& v, u32 first_cluster, OnDiskSfnVisitor visit, void* ctx)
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
    // FindInDirByName (via WalkDirChain, which validates) finds a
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
    u32 cluster = first_cluster;
    for (u32 step = 0; step < 64; ++step)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
            return true;
        for (u32 sec = 0; sec < v.sectors_per_cluster; ++sec)
        {
            const u64 lba = u64(v.data_start_sector) + u64(cluster - 2) * u64(v.sectors_per_cluster) + sec;
            if (drivers::storage::BlockDeviceRead(v.block_handle, lba, 1, scratch) != 0)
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
                if (!visit(lba, off, e, decoded, ctx))
                    return true;
            }
        }
        cluster = ReadFatEntry(v, cluster);
    }
    return true;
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
            if (drivers::storage::BlockDeviceRead(v.block_handle, lba, 1, scratch) != 0)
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
        cluster = ReadFatEntry(v, cluster);
    }
    return false;
}

// Free an entire cluster chain starting at `first_cluster`. Each
// FAT entry is zeroed (in both mirrors). Bounded at 65536
// clusters so a corrupted self-loop can't spin forever.
//
// On backends that expose a discard hook (NVMe / AHCI / virtio-blk
// SSDs), each freed cluster's LBA range is coalesced into the
// longest run of physically-contiguous freed clusters and the
// run is handed to BlockDeviceDiscard so the controller can
// deallocate it. Spinning HDDs (no discard hook) get the no-op
// success path documented in block.h — they pay no overhead.
//
// Coalescing runs by "next == current + 1" (cluster numbers,
// which translate to contiguous LBA spans through
// data_start_sector) avoids paying per-cluster command overhead
// on the common file-with-contiguous-allocation case while
// still being correct for fragmented files (a discontinuity
// just emits the previous run and starts a new one).
bool FreeClusterChain(const Volume& v, u32 first_cluster)
{
    const bool supports_discard = drivers::storage::BlockDeviceSupportsDiscard(v.block_handle);
    u32 cluster = first_cluster;
    u32 run_start = 0;
    u32 run_len = 0;
    auto flush_run = [&]()
    {
        if (run_len == 0 || !supports_discard)
        {
            run_len = 0;
            return;
        }
        const u64 first_lba =
            static_cast<u64>(v.data_start_sector) + static_cast<u64>(run_start - 2) * v.sectors_per_cluster;
        const u32 sectors = run_len * v.sectors_per_cluster;
        // Discard is a HINT — a failure here is logged but does
        // not abort the free path; the FAT entries are still
        // zeroed, the clusters are still reclaimable, and the
        // device just loses the trim hint.
        (void)drivers::storage::BlockDeviceDiscard(v.block_handle, first_lba, sectors);
        run_len = 0;
    };

    // A legitimate chain can never have more links than the volume has
    // data clusters — a longer walk means a self-loop or cross-linked
    // FAT. Bound at the cluster population and fail loudly so corruption
    // is observable at first contact rather than silently walking 65536
    // I/O-bearing hops and returning true.
    const u32 data_clusters = (v.sectors_per_cluster != 0 && v.total_sectors > v.data_start_sector)
                                  ? (v.total_sectors - v.data_start_sector) / v.sectors_per_cluster
                                  : 0;
    const u32 hop_bound = (data_clusters != 0 && data_clusters < 65536u) ? data_clusters : 65536u;
    for (u32 step = 0; step < hop_bound; ++step)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
        {
            flush_run();
            return true;
        }
        const u32 next = ReadFatEntry(v, cluster);
        if (!WriteFatEntry(v, cluster, 0))
        {
            flush_run();
            return false;
        }
        if (run_len == 0)
        {
            run_start = cluster;
            run_len = 1;
        }
        else if (cluster == run_start + run_len)
        {
            ++run_len;
        }
        else
        {
            flush_run();
            run_start = cluster;
            run_len = 1;
        }
        cluster = next;
    }
    if (cluster < 2 || cluster >= 0x0FFFFFF8u)
    {
        flush_run();
        return true;
    }
    flush_run();
    return false;
}

// Find an entry by name in `dir_cluster`, returning it by value.
// Unlike Fat32FindInRoot (which reads the cached snapshot), this
// walks fresh on-disk — subdirectories have no cache. Uses the
// generic WalkDirChain so LFN names resolve too.
bool FindInDirByName(const Volume& v, u32 dir_cluster, const char* want, DirEntry* out)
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

    WalkDirChain(
        v, dir_cluster,
        [](const DirEntry& e, void* cx) -> bool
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
    if (!ctx.found)
        return false;
    CopyEntry(*out, ctx.match);
    return true;
}

// Resolve the parent directory for a path. On success fills
// `*out_parent_cluster` and copies the basename into `base_out`.
// Fails when any intermediate component is missing, not a
// directory, or the path is just "/" with no basename.
// Forward decl — SplitPath's body sits below but is called here.
bool SplitPath(const char* path, char* parent_out, u32 parent_cap, char* base_out, u32 base_cap);

bool ResolveParentDir(const Volume& v, const char* path, u32* out_parent_cluster, char* base_out, u32 base_cap)
{
    char parent_path[256];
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
bool FindFreeRunInDir(const Volume& v, u32 dir_cluster, u32 count, u64* out_first_lba, u32* out_first_off)
{
    if (count == 0u || !internal::DirRunFitsInSector(0u, count, v.bytes_per_sector))
        return false;
    u8* const scratch = VolumeScratch(&v);
    u32 cluster = dir_cluster;
    for (u32 step = 0; step < 64; ++step)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
            return false;
        for (u32 sec = 0; sec < v.sectors_per_cluster; ++sec)
        {
            const u64 lba = u64(v.data_start_sector) + u64(cluster - 2) * u64(v.sectors_per_cluster) + sec;
            if (drivers::storage::BlockDeviceRead(v.block_handle, lba, 1, scratch) != 0)
                return false;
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
                        return true;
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
                        return true;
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
                    if (drivers::storage::BlockDeviceWrite(v.block_handle, lba, 1, scratch) != 0)
                        return false;
                }
            }
        }
        cluster = ReadFatEntry(v, cluster);
    }
    return false;
}

bool ReserveRunInDir(const Volume& v, u32 dir_cluster, u32 count, u64* out_first_lba, u32* out_first_off)
{
    if (v.read_only || !ValidateGeometry(v, kScratchBytes))
        return false;
    // Single-sector constraint (overflow-safe): the write path RMWs one
    // sector, so a run cannot straddle two.
    if (!internal::DirRunFitsInSector(0u, count, v.bytes_per_sector))
        return false;
    if (FindFreeRunInDir(v, dir_cluster, count, out_first_lba, out_first_off))
        return true;

    // Walk to tail cluster, allocate + zero + chain. Require reaching EOC
    // within the 64-cluster bound so a cyclic/corrupt directory chain can
    // never be clobbered mid-link.
    u32 tail = dir_cluster;
    bool found_tail = false;
    for (u32 step = 0; step < 64; ++step)
    {
        if (tail < 2 || tail >= 0x0FFFFFF8u)
            return false;
        const u32 next = ReadFatEntry(v, tail);
        if (next < 2 || next >= 0x0FFFFFF8u)
        {
            found_tail = true;
            break;
        }
        tail = next;
    }
    if (!found_tail)
        return false;
    const u32 fresh = AllocateFreeCluster(v);
    if (fresh == 0)
        return false;
    if (!ZeroCluster(v, fresh))
    {
        (void)FreeClusterChain(v, fresh);
        return false;
    }
    if (!WriteFatEntry(v, tail, fresh))
    {
        // Best-effort rollback: mark the fresh cluster free again.
        FreeClusterChain(v, fresh);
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
            (void)FreeClusterChain(v, o.first_cluster);
        DropForwardsTo(t, o.pos, o.gen);
        o = TrackOrphan{};
    }
    TrackRecount(t);
}

void Fat32TrackResetVolume(const Volume& v, bool unmount)
{
    // Outgoing writable mount: holders that went away since the last reap
    // point still left their orphan chains allocated; free them now, while
    // `v` still describes the volume. (Fat32TrackReapLocked skips the free on
    // a read-only volume.)
    if (unmount && __atomic_load_n(&TrackFor(v).live, __ATOMIC_RELAXED) != 0)
        Fat32TrackReapLocked(v);
    TrackTable& t = TrackFor(v);
    for (TrackForward& f : t.fwd)
        f = TrackForward{};
    for (TrackOrphan& o : t.orphan)
        o = TrackOrphan{};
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
        return true;
    }
    u8* const scratch = VolumeScratch(&v);
    if (loc.off + 32u > v.bytes_per_sector ||
        drivers::storage::BlockDeviceRead(v.block_handle, loc.lba, 1, scratch) != 0)
        return false;
    const u8* raw = scratch + loc.off;
    if (raw[0] == 0x00 || raw[0] == 0xE5 || raw[11] == 0x0F || (raw[11] & 0x08) != 0)
        return false;
    FormatShortName(raw, out->name);
    out->attributes = raw[11];
    out->first_cluster = static_cast<u32>(LeU16(raw + 26)) | (static_cast<u32>(LeU16(raw + 20)) << 16);
    out->size_bytes = LeU32(raw + 28);
    out->mtime_time = LeU16(raw + 22);
    out->mtime_date = LeU16(raw + 24);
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
    u8* const scratch = VolumeScratch(&v);
    if (loc.off + 32u > v.bytes_per_sector ||
        drivers::storage::BlockDeviceRead(v.block_handle, loc.lba, 1, scratch) != 0)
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
    return drivers::storage::BlockDeviceWrite(v.block_handle, loc.lba, 1, scratch) == 0;
}

} // namespace internal_write

using namespace internal_write;

namespace
{

bool FindEntryLbaInDir(const Volume& v, u32 first_cluster, const char* want, u64* out_lba, u32* out_off);

// Find a root-directory entry by name and patch its 32-bit size
// field (bytes 28..31) with the new value, then write the
// containing sector back. Returns true on success, false on miss
// or I/O error. Only touches the size field — other fields
// (first_cluster, attrs, times) are preserved.
bool UpdateEntrySizeInDir(const Volume& v, u32 first_cluster, const char* want, u32 new_size)
{
    KDBG_3V(Fat32Walker, "fs/fat32", "UpdateEntrySizeInDir enter", "first_cluster", first_cluster, "want_first_byte",
            want != nullptr ? static_cast<u64>(static_cast<u8>(want[0])) : 0u, "new_size", new_size);

    u64 lba = 0;
    u32 off = 0;
    if (!FindEntryLbaInDir(v, first_cluster, want, &lba, &off))
    {
        return false;
    }

    u8* const scratch = VolumeScratch(&v);
    if (drivers::storage::BlockDeviceRead(v.block_handle, lba, 1, scratch) != 0)
    {
        return false;
    }

    scratch[off + 28] = static_cast<u8>(new_size & 0xFF);
    scratch[off + 29] = static_cast<u8>((new_size >> 8) & 0xFF);
    scratch[off + 30] = static_cast<u8>((new_size >> 16) & 0xFF);
    scratch[off + 31] = static_cast<u8>((new_size >> 24) & 0xFF);
    return drivers::storage::BlockDeviceWrite(v.block_handle, lba, 1, scratch) == 0;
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
        c = ReadFatEntry(v, c);
    }
    return false;
}

// Append `len` bytes to the file whose record is at `loc` (an on-disk SFN
// record or an orphan row). Shared by the name-addressed AppendInDir and the
// identity-addressed Fat32AppendAtSlot. Caller holds the volume guard and has
// validated the geometry.
i64 AppendAtLoc(const Volume* v, const RecordLoc& loc, const void* buf, u64 len)
{
    u8* const scratch = VolumeScratch(v);
    KDBG_2V(Fat32Append, "fs/fat32", "AppendAtLoc enter", "lba", loc.lba, "len", len);
    DirEntry e_val;
    if (!Fat32RecordLoad(*v, loc, &e_val))
    {
        KDBG_V(Fat32Append, "fs/fat32", "AppendAtLoc target missing", loc.lba);
        return -1;
    }
    DirEntry* e = &e_val;
    if (e->attributes & kAttrDirectory)
        return -1; // append-to-directory is nonsensical

    // FAT32's directory entry has a 32-bit byte size. Validate the complete
    // request before allocating or linking a first cluster: an oversized
    // append must be a side-effect-free failure, including for empty files.
    const u32 old_size = e->size_bytes;
    u64 new_size_u64 = 0;
    if (!internal::CheckedWriteEnd(old_size, len, internal::kFat32MaxFileSize, &new_size_u64))
        return -1;
    const u32 new_size = static_cast<u32>(new_size_u64);

    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
    if (v->sectors_per_cluster > kScratchBytes / 512)
        return -1;

    // Handle zero-size files: allocate a first cluster and patch the
    // record's first_cluster field before the normal append path runs.
    if (e->first_cluster < 2)
    {
        const u32 first = AllocateFreeCluster(*v);
        if (first == 0)
            return -1;
        if (!ZeroCluster(*v, first))
        {
            (void)FreeClusterChain(*v, first);
            return -1;
        }
        if (!Fat32RecordStore(*v, loc, true, first, false, 0))
        {
            FreeClusterChain(*v, first);
            return -1;
        }
        e_val.first_cluster = first;
    }

    u32 tail = e->first_cluster;
    bool found_tail = false;
    for (u32 step = 0; step < 65536; ++step)
    {
        const u32 next = ReadFatEntry(*v, tail);
        if (next < 2 || next >= 0x0FFFFFF8u)
        {
            found_tail = true;
            break;
        }
        tail = next;
    }
    if (!found_tail)
        return -1;
    u64 tail_off = old_size % cluster_bytes;
    if (tail_off == 0 && old_size > 0)
    {
        const u32 fresh = AllocateFreeCluster(*v);
        if (fresh == 0)
            return -1;
        if (!ZeroCluster(*v, fresh))
        {
            (void)FreeClusterChain(*v, fresh);
            return -1;
        }
        if (!WriteFatEntry(*v, tail, fresh))
        {
            (void)FreeClusterChain(*v, fresh);
            return -1;
        }
        tail = fresh;
        tail_off = 0;
    }

    const auto* src = static_cast<const u8*>(buf);
    u64 written = 0;
    while (written < len)
    {
        const u64 remain = len - written;
        const u64 avail = cluster_bytes - tail_off;
        const u64 chunk = (remain < avail) ? remain : avail;
        const u64 lba = u64(v->data_start_sector) + u64(tail - 2) * u64(v->sectors_per_cluster);

        if (tail_off == 0 && chunk == cluster_bytes)
        {
            for (u64 i = 0; i < chunk; ++i)
                scratch[i] = src[written + i];
            if (drivers::storage::BlockDeviceWrite(v->block_handle, lba, v->sectors_per_cluster, scratch) != 0)
                return -1;
        }
        else
        {
            if (drivers::storage::BlockDeviceRead(v->block_handle, lba, v->sectors_per_cluster, scratch) != 0)
                return -1;
            for (u64 i = 0; i < chunk; ++i)
                scratch[tail_off + i] = src[written + i];
            if (drivers::storage::BlockDeviceWrite(v->block_handle, lba, v->sectors_per_cluster, scratch) != 0)
                return -1;
        }
        written += chunk;
        tail_off += chunk;
        if (written == len)
            break;
        const u32 fresh = AllocateFreeCluster(*v);
        if (fresh == 0)
            return -1;
        if (!ZeroCluster(*v, fresh))
        {
            (void)FreeClusterChain(*v, fresh);
            return -1;
        }
        if (!WriteFatEntry(*v, tail, fresh))
        {
            (void)FreeClusterChain(*v, fresh);
            return -1;
        }
        tail = fresh;
        tail_off = 0;
    }

    if (!Fat32RecordStore(*v, loc, false, 0, true, new_size))
    {
        if (KDBG_ON(Fat32Append) && loc.orphan == kNoOrphan &&
            drivers::storage::BlockDeviceRead(v->block_handle, loc.lba, 1, scratch) == 0)
        {
            for (u32 slot = 0; slot < 16; ++slot)
            {
                KDBG_3V(Fat32Append, "fs/fat32", "dump-slot", "off", slot * 32u, "first",
                        static_cast<u64>(scratch[slot * 32]), "attr", static_cast<u64>(scratch[slot * 32 + 11]));
            }
        }
        return -1;
    }
    return static_cast<i64>(written);
}

// Internal worker used by Fat32AppendInRoot and Fat32AppendAtPath.
// `dir_cluster` names the directory the entry lives in; the caller
// has already resolved it.
i64 AppendInDir(const Volume* v, u32 dir_cluster, const char* name, const void* buf, u64 len)
{
    if (v == nullptr || v->read_only || name == nullptr || buf == nullptr)
        return -1;
    if (!ValidateGeometry(*v, kScratchBytes))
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

    if (new_size > old_size)
    {
        // Growth: append zero bytes from an immutable .rodata buffer so
        // concurrent volumes never race on a mutable static scratch array.
        const u64 grow = new_size - old_size;
        static constexpr u8 kZeros[1024] = {};
        u64 remain = grow;
        while (remain > 0)
        {
            const u64 chunk = (remain < sizeof(kZeros)) ? remain : sizeof(kZeros);
            const i64 a = AppendAtLoc(v, loc, kZeros, chunk);
            if (a != static_cast<i64>(chunk))
                return -1;
            remain -= chunk;
        }
        return static_cast<i64>(new_size);
    }

    // Shrinks commit the record BEFORE releasing clusters (as DeleteInDir
    // does): a crash or failed write in between can only leak the released
    // clusters, never leave the record pointing at (or past the end of a
    // chain into) clusters another file may be handed after a remount.
    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
    if (new_size == 0)
    {
        // The chain goes back to the free pool, but the file keeps its
        // directory slot and slot generation: its identity is unchanged
        // (open fds / mappings keep working and see the new size), and a
        // file that later takes these clusters has another slot or
        // another slot generation, so it can never alias this one.
        const u32 first_to_free = e->first_cluster;
        if (!Fat32RecordStore(*v, loc, true, 0, true, 0))
            return -1;
        if (first_to_free >= 2 && !FreeClusterChain(*v, first_to_free))
            KLOG_WARN_V("fs/fat32", "truncate: chain free failed; clusters leaked from cluster", first_to_free);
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
    for (u64 i = 1; i < keep_clusters; ++i)
    {
        const u32 next = ReadFatEntry(*v, cluster);
        if (next < 2 || next >= 0x0FFFFFF8u)
            return -1;
        cluster = next;
    }
    // Record first (size only: the kept prefix of the chain is unchanged),
    // then cut the chain at the new last cluster, then free the tail.
    const u32 first_to_free = ReadFatEntry(*v, cluster);
    if (!Fat32RecordStore(*v, loc, false, 0, true, static_cast<u32>(new_size)))
        return -1;
    if (!WriteFatEntry(*v, cluster, 0x0FFFFFFFu))
    {
        // The record already claims only the kept prefix; the uncut tail
        // stays owned by this chain (no leak, no alias), so the shrink holds.
        KLOG_WARN_V("fs/fat32", "truncate: chain cut failed; tail kept after cluster", cluster);
        return static_cast<i64>(new_size);
    }
    if (first_to_free >= 2 && first_to_free < 0x0FFFFFF8u && !FreeClusterChain(*v, first_to_free))
        KLOG_WARN_V("fs/fat32", "truncate: tail free failed; clusters leaked from cluster", first_to_free);
    return static_cast<i64>(new_size);
}

i64 TruncateInDir(const Volume* v, u32 dir_cluster, const char* name, u64 new_size)
{
    if (v == nullptr || v->read_only || name == nullptr)
        return -1;
    if (!ValidateGeometry(*v, kScratchBytes))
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

} // namespace

i64 Fat32WriteInPlace(const Volume* v, const DirEntry* e, u64 offset, const void* buf, u64 len)
{
    if (v == nullptr || v->read_only || e == nullptr || buf == nullptr)
        return -1;
    if (!ValidateGeometry(*v, kScratchBytes))
        return -1;
    Fat32VolumeGuard guard(v);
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
    // GAP (ledger FL-61): when another holder truncated the file below
    // `offset + len` since the snapshot, the bound check below fails the
    // whole write (-1; the Linux write path reports EIO). Linux would
    // instead write at `offset` and extend the file (zero-filling any hole
    // up to it), as for any write past EOF. Extending here needs the
    // append/extend path to run under this same guard hold against the
    // live entry, which this in-place writer does not do.
    DirEntry live{};
    if (e->slot_pos != 0)
    {
        RecordLoc loc{0, 0, kNoOrphan};
        if (!Fat32TrackResolve(*v, e->slot_pos, e->slot_gen, &loc) || !Fat32RecordLoad(*v, loc, &live))
            return -1;
        e = &live;
    }
    u64 write_end = 0;
    if (!internal::CheckedWriteEnd(offset, len, e->size_bytes, &write_end))
        return -1; // write would extend the file; not supported in v0
    if (e->first_cluster < 2)
        return -1;

    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
    if (v->sectors_per_cluster > kScratchBytes / 512)
        return -1; // cluster wider than scratch page
    u8* const scratch = VolumeScratch(v);
    const auto* src = static_cast<const u8*>(buf);

    // Phase 1: walk to the cluster containing `offset`, bounded by volume
    // data cluster count so a cyclic FAT chain cannot spin indefinitely.
    const u32 data_clusters =
        internal::VolumeDataClusterCount(v->total_sectors, v->data_start_sector, v->sectors_per_cluster);
    u32 cluster = e->first_cluster;
    u64 cluster_idx = offset / cluster_bytes;
    if (data_clusters == 0 || cluster_idx >= data_clusters)
        return -1;
    for (u64 i = 0; i < cluster_idx; ++i)
    {
        cluster = ReadFatEntry(*v, cluster);
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
            return -1; // chain ended early — filesystem corrupt
    }

    u64 written = 0;
    u64 in_cluster_off = offset - cluster_idx * cluster_bytes;
    u64 clusters_touched = cluster_idx;

    while (written < len)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u || clusters_touched >= data_clusters)
            return -1;
        ++clusters_touched;
        const u64 lba = u64(v->data_start_sector) + u64(cluster - 2) * u64(v->sectors_per_cluster);
        const u64 remain = len - written;
        const u64 avail = cluster_bytes - in_cluster_off;
        const u64 chunk = (remain < avail) ? remain : avail;

        if (in_cluster_off == 0 && chunk == cluster_bytes)
        {
            for (u64 i = 0; i < chunk; ++i)
                scratch[i] = src[written + i];
            if (drivers::storage::BlockDeviceWrite(v->block_handle, lba, v->sectors_per_cluster, scratch) != 0)
                return -1;
        }
        else
        {
            if (drivers::storage::BlockDeviceRead(v->block_handle, lba, v->sectors_per_cluster, scratch) != 0)
                return -1;
            for (u64 i = 0; i < chunk; ++i)
                scratch[in_cluster_off + i] = src[written + i];
            if (drivers::storage::BlockDeviceWrite(v->block_handle, lba, v->sectors_per_cluster, scratch) != 0)
                return -1;
        }

        written += chunk;
        if (written == len)
            break;
        cluster = ReadFatEntry(*v, cluster);
        in_cluster_off = 0;
    }

    return static_cast<i64>(written);
}

i64 WriteInDir(const Volume* v, u32 dir_cluster, const char* name, u64 offset, const void* buf, u64 len)
{
    if (v == nullptr || v->read_only || name == nullptr || buf == nullptr)
        return -1;
    if (!ValidateGeometry(*v, kScratchBytes))
        return -1;
    if (len == 0)
        return 0;
    u8* const scratch = VolumeScratch(v);
    DirEntry e_val;
    if (!FindInDirByName(*v, dir_cluster, name, &e_val))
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

    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
    if (v->sectors_per_cluster > kScratchBytes / 512)
        return -1;

    u64 write_end = 0;
    if (!internal::CheckedWriteEnd(offset, len, internal::kFat32MaxFileSize, &write_end))
        return -1;
    const u64 new_size_u64 = (write_end > old_size) ? write_end : old_size;
    const u32 new_size = static_cast<u32>(new_size_u64);

    const u32 data_clusters =
        internal::VolumeDataClusterCount(v->total_sectors, v->data_start_sector, v->sectors_per_cluster);
    u32 cluster = e->first_cluster;
    u32 prev = 0;
    const u64 cluster_idx = offset / cluster_bytes;
    if (data_clusters == 0 || cluster_idx >= data_clusters)
        return -1;
    for (u64 i = 0; i < cluster_idx; ++i)
    {
        prev = cluster;
        const u32 next = ReadFatEntry(*v, cluster);
        if (next < 2 || next >= 0x0FFFFFF8u)
            return -1;
        cluster = next;
    }

    const auto* src = static_cast<const u8*>(buf);
    u64 written = 0;
    u64 in_cluster_off = offset - cluster_idx * cluster_bytes;
    u64 clusters_touched = cluster_idx;

    while (written < len)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u || clusters_touched >= data_clusters)
            return -1;
        ++clusters_touched;
        const u64 lba = u64(v->data_start_sector) + u64(cluster - 2) * u64(v->sectors_per_cluster);
        const u64 remain = len - written;
        const u64 avail = cluster_bytes - in_cluster_off;
        const u64 chunk = (remain < avail) ? remain : avail;

        if (in_cluster_off == 0 && chunk == cluster_bytes)
        {
            for (u64 i = 0; i < chunk; ++i)
                scratch[i] = src[written + i];
            if (drivers::storage::BlockDeviceWrite(v->block_handle, lba, v->sectors_per_cluster, scratch) != 0)
                return -1;
        }
        else
        {
            if (drivers::storage::BlockDeviceRead(v->block_handle, lba, v->sectors_per_cluster, scratch) != 0)
                return -1;
            for (u64 i = 0; i < chunk; ++i)
                scratch[in_cluster_off + i] = src[written + i];
            if (drivers::storage::BlockDeviceWrite(v->block_handle, lba, v->sectors_per_cluster, scratch) != 0)
                return -1;
        }

        written += chunk;
        in_cluster_off += chunk;
        if (written == len)
            break;

        prev = cluster;
        const u32 next = ReadFatEntry(*v, cluster);
        if (next >= 2 && next < 0x0FFFFFF8u)
        {
            cluster = next;
        }
        else
        {
            const u32 fresh = AllocateFreeCluster(*v);
            if (fresh == 0)
                return -1;
            if (!ZeroCluster(*v, fresh))
            {
                (void)FreeClusterChain(*v, fresh);
                return -1;
            }
            if (!WriteFatEntry(*v, prev, fresh))
            {
                (void)FreeClusterChain(*v, fresh);
                return -1;
            }
            cluster = fresh;
        }
        in_cluster_off = 0;
    }

    if (new_size != old_size)
    {
        if (!UpdateEntrySizeInDir(*v, dir_cluster, name, new_size))
            return -1;
        if (dir_cluster == v->root_cluster)
        {
            Volume* vm = const_cast<Volume*>(v);
            WalkRootIntoSnapshot(*vm, vm->root_cluster);
        }
    }

    return static_cast<i64>(written);
}

i64 Fat32AppendInRoot(const Volume* v, const char* name, const void* buf, u64 len)
{
    if (v == nullptr || v->read_only)
        return -1;
    Fat32VolumeGuard guard(v);
    internal::Fat32InvalidatePathCache(v);
    const i64 rc = AppendInDir(v, v->root_cluster, name, buf, len);
    if (rc >= 0)
        internal::Fat32InvalidatePathCache(v);
    return rc;
}

i64 Fat32AppendAtPath(const Volume* v, const char* path, const void* buf, u64 len)
{
    if (v == nullptr || v->read_only || path == nullptr)
        return -1;
    Fat32VolumeGuard guard(v);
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
    if (v == nullptr || v->read_only || path == nullptr)
        return -1;
    Fat32VolumeGuard guard(v);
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
    if (v == nullptr || v->read_only)
        return -1;
    Fat32VolumeGuard guard(v);
    internal::Fat32InvalidatePathCache(v);
    const i64 rc = TruncateInDir(v, v->root_cluster, name, new_size);
    if (rc >= 0)
    {
        internal::Fat32InvalidatePathCache(v);
        (void)drivers::storage::BlockDeviceFlush(v->block_handle);
    }
    return rc;
}

i64 Fat32TruncateAtPath(const Volume* v, const char* path, u64 new_size)
{
    if (v == nullptr || v->read_only || path == nullptr)
        return -1;
    Fat32VolumeGuard guard(v);
    internal::Fat32InvalidatePathCache(v);
    u32 parent_cluster = 0;
    char basename[128];
    if (!ResolveParentDir(*v, path, &parent_cluster, basename, sizeof(basename)))
        return -1;
    const i64 rc = TruncateInDir(v, parent_cluster, basename, new_size);
    if (rc >= 0)
    {
        internal::Fat32InvalidatePathCache(v);
        (void)drivers::storage::BlockDeviceFlush(v->block_handle);
    }
    return rc;
}

Fat32CheckedStatus Fat32TruncateChecked(const Volume* v, const char* path, u64 slot_pos, u64 slot_gen, u64 new_size,
                                        DirEntry* out_before, DirEntry* out_after)
{
    if (v == nullptr || v->read_only || path == nullptr)
        return Fat32CheckedStatus::IoError;
    // One hold across check + truncate + read-back. Every nested Fat32* call
    // below re-enters this guard recursively (same owner), so no other task
    // can mutate the volume in between.
    Fat32VolumeGuard guard(v);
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
    if (v == nullptr || out == nullptr || slot_pos == 0 || !ValidateGeometry(*v, kScratchBytes))
        return false;
    Fat32VolumeGuard guard(v);
    RecordLoc loc{0, 0, kNoOrphan};
    DirEntry e{};
    if (!Fat32TrackResolve(*v, slot_pos, slot_gen, &loc) || !Fat32RecordLoad(*v, loc, &e))
        return false;
    e.slot_pos = slot_pos;
    e.slot_gen = slot_gen;
    *out = e;
    return true;
}

i64 Fat32AppendAtSlot(const Volume* v, u64 slot_pos, u64 slot_gen, const void* buf, u64 len)
{
    if (v == nullptr || v->read_only || buf == nullptr || slot_pos == 0 || !ValidateGeometry(*v, kScratchBytes))
        return -1;
    if (len == 0)
        return 0;
    Fat32VolumeGuard guard(v);
    RecordLoc loc{0, 0, kNoOrphan};
    if (!Fat32TrackResolve(*v, slot_pos, slot_gen, &loc))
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
    if (v == nullptr || v->read_only || slot_pos == 0 || !ValidateGeometry(*v, kScratchBytes))
        return -1;
    Fat32VolumeGuard guard(v);
    RecordLoc loc{0, 0, kNoOrphan};
    if (!Fat32TrackResolve(*v, slot_pos, slot_gen, &loc))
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
        (void)drivers::storage::BlockDeviceFlush(v->block_handle);
    }
    return rc;
}

void Fat32ReapUnreferenced(const Volume* v)
{
    if (v == nullptr || __atomic_load_n(&TrackFor(*v).live, __ATOMIC_RELAXED) == 0)
        return;
    Fat32VolumeGuard guard(v);
    Fat32TrackReapLocked(*v);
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

bool Fat32Sync(const Volume* v)
{
    if (v == nullptr)
        return false;
    return drivers::storage::BlockDeviceFlush(v->block_handle) == 0;
}

i64 Fat32Trim(const Volume* v)
{
    if (v == nullptr || v->read_only || !ValidateGeometry(*v, kScratchBytes))
        return -1;
    if (!drivers::storage::BlockDeviceSupportsDiscard(v->block_handle))
        return 0;

    Fat32VolumeGuard guard(v);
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
        (void)drivers::storage::BlockDeviceDiscard(v->block_handle, first_lba, sectors);
        hinted += run_len;
        run_len = 0;
    };

    for (u32 c = 2; c < effective_max; ++c)
    {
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
