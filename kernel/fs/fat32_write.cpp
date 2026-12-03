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
    if (v.read_only || !ValidateGeometry(v, static_cast<u32>(sizeof(g_scratch))))
        return false;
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
        if (drivers::storage::BlockDeviceRead(v.block_handle, lba, 1, g_scratch) != 0)
            return false;
        const u32 existing = LeU32(g_scratch + byte_in_sec);
        const u32 merged = (existing & 0xF0000000u) | (value & 0x0FFFFFFFu);
        g_scratch[byte_in_sec + 0] = static_cast<u8>(merged & 0xFF);
        g_scratch[byte_in_sec + 1] = static_cast<u8>((merged >> 8) & 0xFF);
        g_scratch[byte_in_sec + 2] = static_cast<u8>((merged >> 16) & 0xFF);
        g_scratch[byte_in_sec + 3] = static_cast<u8>((merged >> 24) & 0xFF);
        if (drivers::storage::BlockDeviceWrite(v.block_handle, lba, 1, g_scratch) != 0)
            return false;
    }
    // The on-disk FAT sector just changed under us. The reader cache
    // could be holding a pre-write snapshot of the same LBA — drop
    // it so the next ReadFatEntry refills with the new bits.
    Fat32InvalidateFatCache();
    return true;
}

// Search hint for AllocateFreeCluster — the cluster after the last
// successful allocation. Purely advisory (see the wrap logic below);
// a stale or wrong value costs at most one extra wrapped pass and
// never changes which clusters are considered free. Deliberately not
// per-volume: the hint is self-correcting on the next call.
constinit u32 g_alloc_rover = 2;

// Find a free cluster (FAT entry == 0), mark it as EOC in BOTH FAT
// copies, and return its number. Returns 0 on full-disk or I/O error.
// Capped at 1,000,000 clusters scanned so a pathological volume can't
// spin forever. The search starts from a rover hint and wraps, so it
// still covers the whole FAT before declaring the volume full.
u32 AllocateFreeCluster(const Volume& v)
{
    if (v.read_only || !ValidateGeometry(v, static_cast<u32>(sizeof(g_scratch))))
        return 0;
    const u32 entries_per_sector = v.bytes_per_sector / 4;
    const u32 hard_cap = internal::CheckedAllocClusterCap(v.bytes_per_sector, v.fat_size_sectors, v.total_sectors,
                                                          v.data_start_sector, v.sectors_per_cluster);
    if (hard_cap <= 2)
        return 0;

    // Scan a FAT sector at a time from a rover hint instead of restarting
    // at cluster 2 and re-reading the same sector 128 times per sector.
    // The rover is only a hint: the search still wraps and covers [2, hard_cap)
    // in full before declaring the volume full.
    if (g_alloc_rover < 2 || g_alloc_rover >= hard_cap)
        g_alloc_rover = 2;
    const u32 start = g_alloc_rover;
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
        if (drivers::storage::BlockDeviceRead(v.block_handle, lba, 1, g_scratch) != 0)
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
            const u32 entry = LeU32(g_scratch + byte_in_sec) & 0x0FFFFFFFu;
            if (entry == 0)
            {
                // WriteFatEntry reuses g_scratch, so the cached sector is
                // dead after this call — returning immediately is required.
                if (!WriteFatEntry(v, cluster, 0x0FFFFFFFu))
                    return 0;
                g_alloc_rover = cluster + 1;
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
    if (v.read_only || cluster < 2 || !ValidateGeometry(v, static_cast<u32>(sizeof(g_scratch))))
        return false;
    const u64 lba = u64(v.data_start_sector) + u64(cluster - 2) * u64(v.sectors_per_cluster);
    VZero(g_scratch, u64(v.sectors_per_cluster) * u64(v.bytes_per_sector));
    return drivers::storage::BlockDeviceWrite(v.block_handle, lba, v.sectors_per_cluster, g_scratch) == 0;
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

    u32 cluster = first_cluster;
    for (u32 step = 0; step < 64; ++step)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
            return true;
        for (u32 sec = 0; sec < v.sectors_per_cluster; ++sec)
        {
            const u64 lba = u64(v.data_start_sector) + u64(cluster - 2) * u64(v.sectors_per_cluster) + sec;
            if (drivers::storage::BlockDeviceRead(v.block_handle, lba, 1, g_scratch) != 0)
                return false;
            for (u32 off = 0; off + 32 <= v.bytes_per_sector; off += 32)
            {
                const u8* e = g_scratch + off;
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
    u32 cluster = first_cluster;
    for (u32 step = 0; step < 64; ++step)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
            return false;
        for (u32 sec = 0; sec < v.sectors_per_cluster; ++sec)
        {
            const u64 lba = u64(v.data_start_sector) + u64(cluster - 2) * u64(v.sectors_per_cluster) + sec;
            if (drivers::storage::BlockDeviceRead(v.block_handle, lba, 1, g_scratch) != 0)
                return false;
            for (u32 off = 0; off + 32 <= v.bytes_per_sector; off += 32)
            {
                const u8* e = g_scratch + off;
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
    core::LogWithValue(core::LogLevel::Warn, "fs/fat32",
                       "cluster-chain walk exceeded volume cluster population (corrupt chain?) first_cluster",
                       first_cluster);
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
    u32 cluster = dir_cluster;
    for (u32 step = 0; step < 64; ++step)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
            return false;
        for (u32 sec = 0; sec < v.sectors_per_cluster; ++sec)
        {
            const u64 lba = u64(v.data_start_sector) + u64(cluster - 2) * u64(v.sectors_per_cluster) + sec;
            if (drivers::storage::BlockDeviceRead(v.block_handle, lba, 1, g_scratch) != 0)
                return false;
            u32 first_zero = 0xFFFFFFFFu;
            u32 run_start = 0xFFFFFFFFu;
            u32 run_slots = 0;
            for (u32 off = 0; off + 32 <= v.bytes_per_sector; off += 32)
            {
                if (g_scratch[off] == 0xE5)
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
                if (g_scratch[off] == 0x00)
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
            // Reached end-of-sector without placing the run, but
            // there WAS a 0x00 slot in this sector. Walker treats
            // 0x00 at first-byte as "no more entries" — orphaning
            // everything we place in later sectors. Convert the
            // 0x00 tail to 0xE5 ("deleted, but valid entries may
            // follow") so the walker continues past. RMW the
            // sector in place.
            if (first_zero != 0xFFFFFFFFu)
            {
                bool dirtied = false;
                for (u32 off = first_zero; off + 32 <= v.bytes_per_sector; off += 32)
                {
                    if (g_scratch[off] != 0xE5)
                    {
                        g_scratch[off] = 0xE5;
                        dirtied = true;
                    }
                }
                if (dirtied)
                {
                    if (drivers::storage::BlockDeviceWrite(v.block_handle, lba, 1, g_scratch) != 0)
                        return false;
                }
            }
        }
        cluster = ReadFatEntry(v, cluster);
    }
    return false;
}

// Find-or-grow: if the directory has no contiguous run of
// `count` free slots, allocate a new cluster, chain it to the
// directory's FAT chain, and return a slot at byte 0 of the new
// cluster. Cap: `count` must fit in one cluster — caller checks.
// Used by PlantDirEntry for LFN-sequence reservations; pure-SFN
// path still uses FindFreeSlotInDir (single-slot find never
// overflows).
bool ReserveRunInDir(const Volume& v, u32 dir_cluster, u32 count, u64* out_first_lba, u32* out_first_off)
{
    if (v.read_only || !ValidateGeometry(v, static_cast<u32>(sizeof(g_scratch))))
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

    if (drivers::storage::BlockDeviceRead(v.block_handle, lba, 1, g_scratch) != 0)
    {
        return false;
    }

    g_scratch[off + 28] = static_cast<u8>(new_size & 0xFF);
    g_scratch[off + 29] = static_cast<u8>((new_size >> 8) & 0xFF);
    g_scratch[off + 30] = static_cast<u8>((new_size >> 16) & 0xFF);
    g_scratch[off + 31] = static_cast<u8>((new_size >> 24) & 0xFF);
    return drivers::storage::BlockDeviceWrite(v.block_handle, lba, 1, g_scratch) == 0;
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

// Internal worker used by Fat32AppendInRoot and Fat32AppendAtPath.
// `dir_cluster` names the directory the entry lives in; the caller
// has already resolved it.
i64 AppendInDir(const Volume* v, u32 dir_cluster, const char* name, const void* buf, u64 len)
{
    if (v == nullptr || v->read_only || name == nullptr || buf == nullptr)
        return -1;
    if (!ValidateGeometry(*v, static_cast<u32>(sizeof(g_scratch))))
        return -1;
    if (len == 0)
        return 0;

    KDBG_2V(Fat32Append, "fs/fat32", "AppendInDir enter", "dir_cluster", dir_cluster, "len", len);
    DirEntry e_val;
    if (!FindInDirByName(*v, dir_cluster, name, &e_val))
    {
        KDBG_S(Fat32Append, "fs/fat32", "AppendInDir target missing", "name", name);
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
    if (v->sectors_per_cluster > sizeof(g_scratch) / 512)
        return -1;

    // Handle zero-size files: allocate a first cluster and patch
    // the on-disk directory entry's first_cluster field before
    // the normal append path runs. This unlocks the streaming
    // write pattern (create empty → append chunks) that the
    // browser download path needs for multi-MB files.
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
        // Patch the on-disk dir entry's first_cluster. RMW the
        // sector containing the SFN record.
        u64 flba = 0;
        u32 foff = 0;
        if (!FindEntryLbaInDir(*v, dir_cluster, name, &flba, &foff))
        {
            // Roll back the allocation — the entry vanished between
            // the lookup above and this one. Should not happen in
            // practice (single-writer), but handle it cleanly.
            FreeClusterChain(*v, first);
            return -1;
        }
        if (drivers::storage::BlockDeviceRead(v->block_handle, flba, 1, g_scratch) != 0)
        {
            FreeClusterChain(*v, first);
            return -1;
        }
        // SFN offset 26-27: first_cluster low 16 bits
        // SFN offset 20-21: first_cluster high 16 bits
        g_scratch[foff + 26] = static_cast<u8>(first & 0xFF);
        g_scratch[foff + 27] = static_cast<u8>((first >> 8) & 0xFF);
        g_scratch[foff + 20] = static_cast<u8>((first >> 16) & 0xFF);
        g_scratch[foff + 21] = static_cast<u8>((first >> 24) & 0xFF);
        if (drivers::storage::BlockDeviceWrite(v->block_handle, flba, 1, g_scratch) != 0)
        {
            FreeClusterChain(*v, first);
            return -1;
        }
        e_val.first_cluster = first;
        KLOG_DEBUG_V("fs/fat32", "append: allocated first cluster for zero-size file", first);
    }

    // Walk the existing chain to the tail cluster so we know
    // where to append and whether the tail has slack bytes. Bound the
    // hop count like every read-path chain walk (fat32_read.cpp): a
    // corrupted/self-looping FAT chain (fat[N]=N) would otherwise spin
    // this write path forever — the read paths were capped, this one
    // had been missed.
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
        return -1; // corrupt or over-limit chain; never mutate an arbitrary node
    // Byte offset within the tail cluster where the NEXT byte of
    // file content would land. If the file ends exactly on a
    // cluster boundary, tail_off == 0 and we must allocate a new
    // cluster immediately.
    u64 tail_off = old_size % cluster_bytes;
    if (tail_off == 0 && old_size > 0)
    {
        // File ended on a cluster boundary — the "tail" cluster
        // has no slack; grab a fresh one before the write loop.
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
            // Full-cluster append, no read-modify-write.
            for (u64 i = 0; i < chunk; ++i)
                g_scratch[i] = src[written + i];
            if (drivers::storage::BlockDeviceWrite(v->block_handle, lba, v->sectors_per_cluster, g_scratch) != 0)
                return -1;
        }
        else
        {
            // Partial append: read cluster, patch tail portion,
            // write back. Covers both the first-cluster-with-slack
            // case and the final-cluster-partial case.
            if (drivers::storage::BlockDeviceRead(v->block_handle, lba, v->sectors_per_cluster, g_scratch) != 0)
                return -1;
            for (u64 i = 0; i < chunk; ++i)
                g_scratch[tail_off + i] = src[written + i];
            if (drivers::storage::BlockDeviceWrite(v->block_handle, lba, v->sectors_per_cluster, g_scratch) != 0)
                return -1;
        }
        written += chunk;
        tail_off += chunk;
        if (written == len)
            break;
        // Need another cluster. Allocate, zero, and chain.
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

    // Patch the on-disk directory entry's size field. Without this
    // the appended bytes exist on disk but readers stop at the old
    // size and never see them. Failure here is dangerous — the
    // file's on-disk cluster chain is longer than its declared
    // size. Log + fail hard; caller should treat the volume as
    // potentially inconsistent (v0 has no journal to roll back).
    if (!UpdateEntrySizeInDir(*v, dir_cluster, name, new_size))
    {
        core::Log(core::LogLevel::Error, "fs/fat32", "append: cluster chain extended but dir entry size update failed");
        // Forensic dump of the dir cluster's first sector — only
        // emitted when Fat32Append channel is on, so the normal
        // boot log isn't polluted on every flake.
        if (KDBG_ON(Fat32Append))
        {
            const u64 lba0 = u64(v->data_start_sector) + u64(dir_cluster - 2) * u64(v->sectors_per_cluster);
            if (drivers::storage::BlockDeviceRead(v->block_handle, lba0, 1, g_scratch) == 0)
            {
                for (u32 slot = 0; slot < 16; ++slot)
                {
                    core::DbgEmit3V(core::DbgChannel::Fat32Append, "fs/fat32", "dump-slot", "off", slot * 32u, "first",
                                    static_cast<u64>(g_scratch[slot * 32]), "attr",
                                    static_cast<u64>(g_scratch[slot * 32 + 11]));
                }
            }
        }
        return -1;
    }

    // Refresh the cached root snapshot when the target IS the root
    // — subdirs don't have a cache, so no-op there.
    if (dir_cluster == v->root_cluster)
    {
        Volume* vm = const_cast<Volume*>(v);
        WalkRootIntoSnapshot(*vm, vm->root_cluster);
    }

    return static_cast<i64>(written);
}

i64 TruncateInDir(const Volume* v, u32 dir_cluster, const char* name, u64 new_size)
{
    if (v == nullptr || v->read_only || name == nullptr)
        return -1;
    if (!ValidateGeometry(*v, static_cast<u32>(sizeof(g_scratch))))
        return -1;
    if (new_size > 0xFFFFFFFFu)
        return -1;

    DirEntry e_val;
    if (!FindInDirByName(*v, dir_cluster, name, &e_val))
        return -1;
    const DirEntry* e = &e_val;
    if (e->attributes & kAttrDirectory)
        return -1;
    const u64 old_size = e->size_bytes;
    if (new_size == old_size)
        return static_cast<i64>(new_size);

    if (new_size > old_size)
    {
        // Growth: append zero bytes. Simplest, matches spec (FAT32
        // has no sparse semantics, so the tail is materialised).
        const u64 grow = new_size - old_size;
        // Budget our zero buffer at 1 KiB chunks — cluster_bytes
        // is never more than 4 KiB in our test image, fits fine.
        static u8 zeros[1024];
        VZero(zeros, sizeof(zeros));
        u64 remain = grow;
        while (remain > 0)
        {
            const u64 chunk = (remain < sizeof(zeros)) ? remain : sizeof(zeros);
            const i64 a = AppendInDir(v, dir_cluster, name, zeros, chunk);
            if (a != static_cast<i64>(chunk))
                return -1;
            remain -= chunk;
        }
        return static_cast<i64>(new_size);
    }

    // Shrink: walk to the cluster containing byte (new_size - 1),
    // mark it EOC, free the rest. Special case new_size == 0:
    // release first_cluster too and zero it in the dir entry.
    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
    if (new_size == 0)
    {
        // Free the whole chain, then patch the dir entry to
        // size=0, first_cluster=0.
        if (e->first_cluster >= 2)
        {
            if (!FreeClusterChain(*v, e->first_cluster))
                return -1;
        }
        u64 flba = 0;
        u32 foff = 0;
        if (!FindEntryLbaInDir(*v, dir_cluster, name, &flba, &foff))
            return -1;
        if (drivers::storage::BlockDeviceRead(v->block_handle, flba, 1, g_scratch) != 0)
            return -1;
        g_scratch[foff + 20] = 0;
        g_scratch[foff + 21] = 0;
        g_scratch[foff + 26] = 0;
        g_scratch[foff + 27] = 0;
        g_scratch[foff + 28] = 0;
        g_scratch[foff + 29] = 0;
        g_scratch[foff + 30] = 0;
        g_scratch[foff + 31] = 0;
        if (drivers::storage::BlockDeviceWrite(v->block_handle, flba, 1, g_scratch) != 0)
            return -1;
        if (dir_cluster == v->root_cluster)
        {
            Volume* vm = const_cast<Volume*>(v);
            WalkRootIntoSnapshot(*vm, vm->root_cluster);
        }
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
    const u32 first_to_free = ReadFatEntry(*v, cluster);
    if (!WriteFatEntry(*v, cluster, 0x0FFFFFFFu))
        return -1;
    if (first_to_free >= 2 && first_to_free < 0x0FFFFFF8u)
    {
        if (!FreeClusterChain(*v, first_to_free))
            return -1;
    }
    if (!UpdateEntrySizeInDir(*v, dir_cluster, name, static_cast<u32>(new_size)))
        return -1;
    if (dir_cluster == v->root_cluster)
    {
        Volume* vm = const_cast<Volume*>(v);
        WalkRootIntoSnapshot(*vm, vm->root_cluster);
    }
    return static_cast<i64>(new_size);
}

} // namespace

i64 Fat32WriteInPlace(const Volume* v, const DirEntry* e, u64 offset, const void* buf, u64 len)
{
    Fat32Guard guard;
    internal::Fat32InvalidatePathCache();
    if (v == nullptr || v->read_only || e == nullptr || buf == nullptr)
        return -1;
    if (!ValidateGeometry(*v, static_cast<u32>(sizeof(g_scratch))))
        return -1;
    if (len == 0)
        return 0;
    u64 write_end = 0;
    if (!internal::CheckedWriteEnd(offset, len, e->size_bytes, &write_end))
        return -1; // write would extend the file; not supported in v0
    if (e->first_cluster < 2)
        return -1;

    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
    if (v->sectors_per_cluster > sizeof(g_scratch) / 512)
        return -1; // cluster wider than scratch page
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

    // Phase 2: write one cluster at a time. Three cases:
    //   (a) full cluster — write without read-modify-write
    //   (b) partial cluster head / tail — read-modify-write via g_scratch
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
            // Case (a): full-cluster overwrite. Stage through
            // scratch (the caller's buffer may not be contiguous
            // in physical memory — block layer wants a direct-map
            // alias, which g_scratch always is).
            for (u64 i = 0; i < chunk; ++i)
                g_scratch[i] = src[written + i];
            if (drivers::storage::BlockDeviceWrite(v->block_handle, lba, v->sectors_per_cluster, g_scratch) != 0)
                return -1;
        }
        else
        {
            // Case (b): read-modify-write. Read cluster, patch the
            // in-range bytes, write back. Only touches [in_cluster_off,
            // in_cluster_off+chunk) — the rest stays whatever the
            // filesystem already had.
            if (drivers::storage::BlockDeviceRead(v->block_handle, lba, v->sectors_per_cluster, g_scratch) != 0)
                return -1;
            for (u64 i = 0; i < chunk; ++i)
                g_scratch[in_cluster_off + i] = src[written + i];
            if (drivers::storage::BlockDeviceWrite(v->block_handle, lba, v->sectors_per_cluster, g_scratch) != 0)
                return -1;
        }

        written += chunk;
        if (written == len)
            break;
        // Advance to the next cluster. g_scratch gets clobbered by
        // ReadFatEntry, which is fine — we've already issued the
        // write for this cluster.
        cluster = ReadFatEntry(*v, cluster);
        in_cluster_off = 0;
    }

    return static_cast<i64>(written);
}

// Write `len` bytes of `buf` at `offset` into the named entry in
// `dir_cluster`, growing the cluster chain (and the on-disk size
// field) when the write extends past the current EOF. Mirrors
// `AppendInDir` for the chain-extension + dir-entry update, and
// mirrors `Fat32WriteInPlace` for the in-bounds write loop.
//
// Sparse writes (offset > current size) are rejected — FAT32 has
// no sparse file mode and silently zero-filling the gap would let
// callers create gigabyte-sized files by writing one byte at a
// huge offset. A caller that wants to grow a file with zeros can
// do that explicitly via `Fat32TruncateAtPath`.
i64 WriteInDir(const Volume* v, u32 dir_cluster, const char* name, u64 offset, const void* buf, u64 len)
{
    if (v == nullptr || v->read_only || name == nullptr || buf == nullptr)
        return -1;
    if (!ValidateGeometry(*v, static_cast<u32>(sizeof(g_scratch))))
        return -1;
    if (len == 0)
        return 0;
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
        // A valid empty FAT32 file has no cluster yet. At offset zero this is
        // exactly an append, whose existing path allocates/zeros the first
        // cluster and patches both the cluster and size fields under the
        // caller's serialized FAT32 write guard.
        if (old_size != 0 || offset != 0)
            return -1;
        return AppendInDir(v, dir_cluster, name, buf, len);
    }

    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
    if (v->sectors_per_cluster > sizeof(g_scratch) / 512)
        return -1;

    u64 write_end = 0;
    if (!internal::CheckedWriteEnd(offset, len, internal::kFat32MaxFileSize, &write_end))
        return -1;
    const u64 new_size_u64 = (write_end > old_size) ? write_end : old_size;
    const u32 new_size = static_cast<u32>(new_size_u64);

    // Walk the chain to the cluster containing `offset`, bounded by the
    // volume's data cluster count so cyclic chains fail fast.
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
            return -1; // chain ended early — corrupt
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
            // Full-cluster overwrite — no read-modify-write.
            for (u64 i = 0; i < chunk; ++i)
                g_scratch[i] = src[written + i];
            if (drivers::storage::BlockDeviceWrite(v->block_handle, lba, v->sectors_per_cluster, g_scratch) != 0)
                return -1;
        }
        else
        {
            // Partial cluster: read-modify-write.
            if (drivers::storage::BlockDeviceRead(v->block_handle, lba, v->sectors_per_cluster, g_scratch) != 0)
                return -1;
            for (u64 i = 0; i < chunk; ++i)
                g_scratch[in_cluster_off + i] = src[written + i];
            if (drivers::storage::BlockDeviceWrite(v->block_handle, lba, v->sectors_per_cluster, g_scratch) != 0)
                return -1;
        }

        written += chunk;
        in_cluster_off += chunk;
        if (written == len)
            break;

        // Advance to the next cluster. If we're past the end of the
        // existing chain (ReadFatEntry returns the EOC marker),
        // allocate + chain a fresh one. Mirrors the AllocateFreeCluster
        // + ZeroCluster + WriteFatEntry sequence in AppendInDir.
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

    // Patch the on-disk dir entry's size if we grew the file.
    if (new_size != old_size)
    {
        if (!UpdateEntrySizeInDir(*v, dir_cluster, name, new_size))
        {
            core::Log(core::LogLevel::Error, "fs/fat32",
                      "write: cluster chain extended but dir entry size update failed");
            return -1;
        }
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
    Fat32Guard guard;
    internal::Fat32InvalidatePathCache();
    if (v == nullptr || v->read_only)
        return -1;
    const i64 rc = AppendInDir(v, v->root_cluster, name, buf, len);
    if (rc >= 0)
        internal::Fat32InvalidatePathCache();
    return rc;
}

i64 Fat32AppendAtPath(const Volume* v, const char* path, const void* buf, u64 len)
{
    Fat32Guard guard;
    internal::Fat32InvalidatePathCache();
    if (v == nullptr || v->read_only || path == nullptr)
        return -1;
    u32 parent_cluster = 0;
    char basename[128];
    if (!ResolveParentDir(*v, path, &parent_cluster, basename, sizeof(basename)))
        return -1;
    const i64 rc = AppendInDir(v, parent_cluster, basename, buf, len);
    if (rc >= 0)
        internal::Fat32InvalidatePathCache();
    return rc;
}

// Public path-resolved write that grows the cluster chain when the
// write extends past EOF. Distinct from Fat32WriteInPlace, which
// strictly bounds writes to the existing size — this one is the
// API a shell `echo > foo` flow eventually wires through.
i64 Fat32WriteAtPath(const Volume* v, const char* path, u64 offset, const void* buf, u64 len)
{
    Fat32Guard guard;
    internal::Fat32InvalidatePathCache();
    if (v == nullptr || v->read_only || path == nullptr)
        return -1;
    u32 parent_cluster = 0;
    char basename[128];
    if (!ResolveParentDir(*v, path, &parent_cluster, basename, sizeof(basename)))
        return -1;
    const i64 rc = WriteInDir(v, parent_cluster, basename, offset, buf, len);
    if (rc >= 0)
        internal::Fat32InvalidatePathCache();
    return rc;
}

i64 Fat32TruncateInRoot(const Volume* v, const char* name, u64 new_size)
{
    Fat32Guard guard;
    internal::Fat32InvalidatePathCache();
    if (v == nullptr || v->read_only)
        return -1;
    const i64 rc = TruncateInDir(v, v->root_cluster, name, new_size);
    if (rc >= 0)
    {
        internal::Fat32InvalidatePathCache();
        (void)drivers::storage::BlockDeviceFlush(v->block_handle);
    }
    return rc;
}

i64 Fat32TruncateAtPath(const Volume* v, const char* path, u64 new_size)
{
    Fat32Guard guard;
    internal::Fat32InvalidatePathCache();
    if (v == nullptr || v->read_only || path == nullptr)
        return -1;
    u32 parent_cluster = 0;
    char basename[128];
    if (!ResolveParentDir(*v, path, &parent_cluster, basename, sizeof(basename)))
        return -1;
    const i64 rc = TruncateInDir(v, parent_cluster, basename, new_size);
    if (rc >= 0)
    {
        internal::Fat32InvalidatePathCache();
        (void)drivers::storage::BlockDeviceFlush(v->block_handle);
    }
    return rc;
}

bool Fat32Sync(const Volume* v)
{
    if (v == nullptr)
        return false;
    return drivers::storage::BlockDeviceFlush(v->block_handle) == 0;
}

i64 Fat32Trim(const Volume* v)
{
    if (v == nullptr || v->read_only || !ValidateGeometry(*v, static_cast<u32>(sizeof(g_scratch))))
        return -1;
    // Backend can't honour the hint — return 0 hinted, not an
    // error. fstrim on a spinning HDD or an AHCI HDD that doesn't
    // implement TRIM is legitimately a no-op.
    if (!drivers::storage::BlockDeviceSupportsDiscard(v->block_handle))
        return 0;

    Fat32Guard guard;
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
