/*
 * DuetOS — exFAT driver: probe, multi-cluster directory walk,
 * subdirectory recursion, and multi-sector / multi-cluster dirent-set
 * write path.
 *
 * Byte-parsing lives in Rust (`kernel/fs/exfat_rust`): boot-sector
 * probe, geometry derivation, FAT chain walker, and dirent-set
 * decoder. This C++ TU owns block I/O, scratch buffers, the
 * per-volume registry, logging, UTF-16 -> ASCII glyph filtering,
 * directory recursion, and the FAT-chained write path.
 */

#include "fs/exfat.h"

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/exfat_rust/include/exfat_rust.h"
#include "fs/object_generation.h"
#include "log/klog.h"

#include "sched/sched.h"
#include "util/string.h"
#include "util/unicode.h"

namespace duetos::fs::exfat
{

namespace
{

// exFAT FAT end-of-chain sentinel, spec EOC floor, and "bad cluster" marker.
inline constexpr u32 kExfatEoc = 0xFFFFFFFFu;
inline constexpr u32 kExfatEocMin = 0xFFFFFFF8u;
inline constexpr u32 kExfatBadCluster = 0xFFFFFFF7u;
// GeneralSecondaryFlags bits in the Stream-Extension entry (offset 1).
inline constexpr u8 kStreamFlagAllocPossible = 0x01;
inline constexpr u8 kStreamFlagNoFatChain = 0x02;
// FAT-style attribute byte for a freshly-created regular file.
inline constexpr u8 kAttrArchive = 0x20;
// Allocation-Bitmap directory entry type (primary, in the root dir).
inline constexpr u8 kDirEntryAllocBitmap = 0x81;
// Hard cap on cluster-chain length so a corrupt self-looping chain
// can't spin forever — matches the FAT32 reference's bound.
inline constexpr u32 kMaxChainClusters = 65536;

constinit Volume g_volumes[kMaxVolumes] = {};
constinit bool g_volume_used[kMaxVolumes] = {};
// ExfatMountForeignReadOnly calls that ExfatReleaseForeignVolume has not undone
// yet, under ExfatGuard. Set when the slot is taken.
constinit u32 g_volume_claims[kMaxVolumes] = {};
constinit ExfatUpcaseTable g_upcase_tables[kMaxVolumes] = {};
// Per-slot mount epoch (ExfatVolumeEpoch); written under ExfatGuard, read
// lock-free.
constinit u64 g_volume_epoch[kMaxVolumes] = {};
// Per block handle (exact: handles are < kBlockMaxDevices): the "no flush"
// WARN was logged for the volume mounted on it. Cleared at every mount, so
// each mount WARNs once and two devices never alias. Under ExfatGuard.
constinit bool g_no_flush_warned[drivers::storage::kBlockMaxDevices] = {};

// Every block transfer of a volume names the device generation it was mounted
// on. A handle is a slot number: after a hot swap it names another disk, maybe
// with another sector size, and then `count` sectors no longer fit `buf`. The
// block layer refuses such a transfer, so a stale volume only fails.
i32 VolRead(const Volume& v, u64 lba, u32 count, void* buf)
{
    return drivers::storage::BlockDeviceReadForGeneration(v.block_handle, v.block_generation, lba, count, buf);
}

i32 VolWrite(const Volume& v, u64 lba, u32 count, const void* buf)
{
    return drivers::storage::BlockDeviceWriteForGeneration(v.block_handle, v.block_generation, lba, count, buf);
}

// The device the volume was mounted on is still the one behind its handle. For
// answers from memory, which no transfer would refuse.
bool DeviceUnchanged(const Volume& v)
{
    return drivers::storage::BlockDeviceGeneration(v.block_handle) == v.block_generation;
}

// A flush that ordered the writes before it: durable (0), or the device has
// no flush at all (kBlockFlushUnsupported; e.g. virtio-blk without F_FLUSH),
// in which case there is no barrier to wait for - proceed in issue order and
// WARN once per mount. Only a real error (< 0) is a failure.
bool FlushOk(const Volume& v)
{
    const i32 rc = drivers::storage::BlockDeviceFlushForGeneration(v.block_handle, v.block_generation);
    if (rc == 0)
        return true;
    if (rc != drivers::storage::kBlockFlushUnsupported)
        return false;
    const bool known = v.block_handle < drivers::storage::kBlockMaxDevices;
    if (!known || !g_no_flush_warned[v.block_handle])
        KLOG_WARN("fs/exfat", "no flush support; crash ordering not guaranteed on this volume");
    if (known)
        g_no_flush_warned[v.block_handle] = true;
    return true;
}
u32 g_volume_count = 0;

void StoreVolumeEpoch(u32 slot, u64 epoch)
{
#ifdef DUETOS_HOST_TEST
    std::atomic_ref<u64>(g_volume_epoch[slot]).store(epoch, std::memory_order_relaxed);
#else
    __atomic_store_n(&g_volume_epoch[slot], epoch, __ATOMIC_RELAXED);
#endif
}

u64 LoadVolumeEpoch(u32 slot)
{
#ifdef DUETOS_HOST_TEST
    return std::atomic_ref<u64>(g_volume_epoch[slot]).load(std::memory_order_relaxed);
#else
    return __atomic_load_n(&g_volume_epoch[slot], __ATOMIC_RELAXED);
#endif
}

void RecomputeVolumeHighWater()
{
    u32 high = 0;
    for (u32 i = 0; i < kMaxVolumes; ++i)
    {
        if (g_volume_used[i])
            high = i + 1u;
    }
    g_volume_count = high;
}

u32 FindFreeVolumeSlot(u32 min_slot)
{
    for (u32 i = min_slot; i < kMaxVolumes; ++i)
    {
        if (!g_volume_used[i])
            return i;
    }
    return kMaxVolumes;
}

// Scratch buffers (all guarded by g_exfat_mutex):
//   g_dir_scratch   — 4 KiB single-sector cache for DirCursor streaming
//                     (kept disjoint from g_write_scratch so FAT lookups never
//                     clobber the active directory sector).
//   g_set_scratch   — 1 KiB contiguous assembly buffer for a single dirent set
//                     (up to kMaxDirentSetSlots = 32 slots across sectors/clusters).
//   g_write_scratch - 4 KiB sector buffer for VBR/checksum, bitmap, partial
//                     file sectors, and slot-granular RMW writes.
alignas(16) constinit u8 g_dir_scratch[4096] = {};
alignas(16) constinit u8 g_set_scratch[kMaxDirentSetSlots * 32] = {};
alignas(16) constinit u8 g_write_scratch[4096] = {};

// The FAT sector read or written last (write-through), and where the last
// file transfer stopped in its FAT chain, so a sequential reader does not walk
// the chain from the start on every call. Both under g_exfat_mutex; both
// dropped whenever a volume is parsed or forgotten. The position is also
// dropped by every FAT write on its device, because the chain may have changed.
// Both name the block generation they were read under: a disk pulled and put
// back keeps its handle, and may have been written elsewhere in between.
struct FatSectorCache
{
    u8 data[4096];
    u64 lba;
    u32 block_handle;
    u32 block_generation;
    bool valid;
};
struct ChainPosition
{
    u32 block_handle;
    u32 block_generation;
    u32 first_cluster;
    u32 index; // ordinal of `cluster` in the chain
    u32 cluster;
    bool valid;
};
alignas(16) constinit FatSectorCache g_fat_cache = {};
constinit ChainPosition g_chain_pos = {};

// Per block handle: the cluster AllocateRun starts its scan at (0 = from the
// start). Every cluster below it is in use, so allocation stays first-fit:
// allocating moves it past the run, freeing lowers it. Only a starting point:
// the scan wraps, so a wrong value costs time, never space. Under g_exfat_mutex.
constinit u32 g_alloc_hint[drivers::storage::kBlockMaxDevices] = {};

void DropFatCaches()
{
    g_fat_cache.valid = false;
    g_chain_pos.valid = false;
}

// Longest single file-data command. NVMe stages through a 64 KiB buffer and
// refuses more; a controller with a smaller limit is handled by the fallback
// in TransferRun.
inline constexpr u32 kMaxRunCommandBytes = 64u * 1024u;

// Driver-wide mutex protecting g_dir_scratch / g_set_scratch / g_write_scratch
// and the registry g_volumes. Mirrors fs/fat32.cpp::g_fat32_mutex / Fat32Guard:
// sleep-capable sched::Mutex (BlockDeviceRead/Write can block), recursive
// re-entry for nested calls (ExfatAppendInRoot/CreateInRoot/TruncateInRoot ->
// ExfatWriteInPlace), and a pre-scheduler bypass since ExfatScanAll/ExfatProbe
// can run before the scheduler is online.
constinit sched::Mutex g_exfat_mutex = {.owner = nullptr, .waiters = {}, .class_id = duetos::sync::kLockClassExfat};

class ExfatGuard
{
  public:
    ExfatGuard()
    {
        sched::Task* me = sched::CurrentTask();
        if (me != nullptr && __atomic_load_n(&g_exfat_mutex.owner, __ATOMIC_ACQUIRE) == me)
        {
            owns_ = false;
            return;
        }
        if (me == nullptr)
        {
            owns_ = false;
            return;
        }
        sched::MutexLock(&g_exfat_mutex);
        owns_ = true;
    }
    ~ExfatGuard()
    {
        if (owns_)
            sched::MutexUnlock(&g_exfat_mutex);
    }
    ExfatGuard(const ExfatGuard&) = delete;
    ExfatGuard& operator=(const ExfatGuard&) = delete;

  private:
    bool owns_ = false;
};

void ByteZero(void* dst, u64 n)
{
    auto* d = static_cast<volatile u8*>(dst);
    for (u64 i = 0; i < n; ++i)
        d[i] = 0;
}

void ByteCopy(u8* dst, const u8* src, u64 n)
{
    for (u64 i = 0; i < n; ++i)
        dst[i] = src[i];
}

inline u32 BytesPerSector(const Volume& v)
{
    return 1u << v.bytes_per_sector_shift;
}

inline u32 SectorsPerCluster(const Volume& v)
{
    return 1u << v.sectors_per_cluster_shift;
}

inline u64 ClusterBytes(const Volume& v)
{
    return static_cast<u64>(BytesPerSector(v)) * SectorsPerCluster(v);
}

inline bool IsValidCluster(const Volume& v, u32 cluster)
{
    return cluster >= 2u && static_cast<u64>(cluster) < static_cast<u64>(v.cluster_count) + 2u;
}

// LBA (partition-relative) of the first sector of `cluster` in the
// cluster heap. Clusters 0/1 are reserved, data starts at 2.
inline u64 ClusterToLba(const Volume& v, u32 cluster)
{
    return static_cast<u64>(v.cluster_heap_offset_sectors) + static_cast<u64>(cluster - 2u) * SectorsPerCluster(v);
}

inline u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

inline void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

inline void StoreLe64(u8* p, u64 v)
{
    for (u32 i = 0; i < 8u; ++i)
        p[i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
}

inline void StoreLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
}

// ---- FAT (4-byte LE per cluster) ----

// Bring the FAT sector holding `cluster`'s entry into g_fat_cache; *in_sec
// gets the entry's byte offset in it. False on an I/O error or an entry
// outside the FAT.
bool LoadFatSector(const Volume& v, u32 cluster, u32* in_sec)
{
    const u32 bps = BytesPerSector(v);
    if (bps < 512u || bps > sizeof(g_fat_cache.data) || v.fat_offset_sectors < 24u || v.fat_length_sectors == 0u)
        return false;
    const u64 byte_off = static_cast<u64>(cluster) * 4u;
    const u64 fat_sec = byte_off / bps;
    if (fat_sec >= v.fat_length_sectors)
        return false;
    const u64 lba = static_cast<u64>(v.fat_offset_sectors) + fat_sec;
    if (lba >= v.cluster_heap_offset_sectors || lba >= v.volume_length_sectors)
        return false;
    *in_sec = static_cast<u32>(byte_off % bps);
    if (g_fat_cache.valid && g_fat_cache.block_handle == v.block_handle &&
        g_fat_cache.block_generation == v.block_generation && g_fat_cache.lba == lba && DeviceUnchanged(v))
        return true;
    g_fat_cache.valid = false;
    if (VolRead(v, lba, 1, g_fat_cache.data) != 0)
        return false;
    g_fat_cache.block_handle = v.block_handle;
    g_fat_cache.block_generation = v.block_generation;
    g_fat_cache.lba = lba;
    g_fat_cache.valid = true;
    return true;
}

// Read FAT[cluster]. Returns false on I/O error; *out gets the raw
// 32-bit entry (caller interprets EOC / free / data).
bool ReadFatEntry(const Volume& v, u32 cluster, u32* out)
{
    u32 in_sec = 0;
    if (!LoadFatSector(v, cluster, &in_sec))
        return false;
    *out = LoadLe32(g_fat_cache.data + in_sec);
    return true;
}

// Write the FAT entries of the `count` clusters from `first`: entry i links to
// the next cluster and the last one holds `last_value` (`link`), or every entry
// holds `last_value`. One write per FAT sector; stops at the first failure.
// exFAT keeps the data-region FAT chain in FAT #1 only; FAT #2 (when
// NumberOfFats == 2) is TexFAT and is not maintained in v0 (see header GAP).
bool WriteFatRange(const Volume& v, u32 first, u32 count, bool link, u32 last_value)
{
    if (g_chain_pos.block_handle == v.block_handle)
        g_chain_pos.valid = false;
    for (u32 i = 0; i < count;)
    {
        u32 in_sec = 0;
        if (!LoadFatSector(v, first + i, &in_sec))
            return false;
        for (; i < count && in_sec < BytesPerSector(v); ++i, in_sec += 4u)
            StoreLe32(g_fat_cache.data + in_sec, (link && i + 1u < count) ? first + i + 1u : last_value);
        if (VolWrite(v, g_fat_cache.lba, 1, g_fat_cache.data) != 0)
        {
            g_fat_cache.valid = false; // the media may hold either version
            return false;
        }
    }
    return true;
}

// Write FAT[cluster] = value.
bool WriteFatEntry(const Volume& v, u32 cluster, u32 value)
{
    return WriteFatRange(v, cluster, 1u, /*link=*/false, value);
}

// ---- Multi-cluster directory streaming cursor (root + subdirectories) ----
//
// Walks any directory's cluster stream slot-by-slot across sector and cluster
// boundaries. Supports both FAT-chained directories (bounded by
// min(kMaxDirClusters, v.cluster_count) plus O(1)-space Brent cycle detection)
// and contiguous `NoFatChain=1` subdirectories bounded by their
// DataLength / ValidDataLength per Microsoft exFAT spec §7.6.1.

struct DirSlotAddr
{
    u64 lba;
    u32 offset;
};

struct DirSectorCache
{
    u64 lba = 0;
    bool valid = false;
};

struct DirSpec
{
    u32 first_cluster = 0;
    bool no_fat_chain = false;
    bool has_length_limit = false;
    u64 data_length = 0;
    u64 valid_data_length = 0;
};

DirSpec RootDirSpec(const Volume& v)
{
    DirSpec s{};
    s.first_cluster = v.first_cluster_of_root;
    s.no_fat_chain = false;
    s.has_length_limit = false;
    s.data_length = 0;
    s.valid_data_length = 0;
    return s;
}

struct DirCursor
{
    const Volume* vol = nullptr;
    u32 bps = 0;
    u32 spc = 0;
    u32 slots_per_sector = 0;
    u32 max_clusters = 0;
    u32 vol_max_clusters = 0;
    u32 cur_cluster = 0;
    u32 last_valid_cluster = 0;
    u32 clusters_visited = 0;
    u32 sec_in_cluster = 0;
    u32 slot_in_sector = 0;
    bool no_fat_chain = false;
    bool has_slot_limit = false;
    u64 max_slots = 0;
    u64 slots_visited = 0;
    bool io_error = false;
    bool hit_cycle_or_cap = false;
    i32 last_rc = 0;
    // Brent's power-of-2 cycle detector (O(1) space, zero extra I/O).
    u32 brent_saved = 0;
    u32 brent_power = 1;
    u32 brent_steps = 0;
};

bool CursorInit(DirCursor* c, const Volume& v, const DirSpec& spec)
{
    if (v.bytes_per_sector_shift < 9u || v.bytes_per_sector_shift > 12u)
        return false;
    if (v.sectors_per_cluster_shift > 25u - v.bytes_per_sector_shift)
        return false;
    const u32 bps = BytesPerSector(v);
    const u32 spc = SectorsPerCluster(v);
    const u64 cb = ClusterBytes(v);
    if (bps < 512u || bps > sizeof(g_dir_scratch) || (bps % 32u) != 0 || spc == 0 || cb == 0)
        return false;
    if (!IsValidCluster(v, spec.first_cluster))
        return false;
    if (spec.has_length_limit && spec.valid_data_length > spec.data_length)
        return false;

    // At least eight clusters: `cb` is at most 32 MiB.
    const u64 byte_cap = kMaxDirBytes / cb;
    const u32 dir_cap = byte_cap < kMaxDirClusters ? static_cast<u32>(byte_cap) : kMaxDirClusters;
    const u32 vol_cap = v.cluster_count < dir_cap ? v.cluster_count : dir_cap;
    u32 max_clusters = vol_cap;
    bool has_slot_limit = false;
    u64 max_slots = 0;

    if (spec.no_fat_chain)
    {
        if (!spec.has_length_limit || spec.data_length == 0)
            return false;
        const u64 alloc_clusters = ((spec.data_length - 1u) / cb) + 1u;
        if (alloc_clusters == 0 || alloc_clusters > static_cast<u64>(vol_cap))
            return false;
        if (static_cast<u64>(spec.first_cluster) + alloc_clusters > static_cast<u64>(v.cluster_count) + 2u)
            return false;
        max_clusters = static_cast<u32>(alloc_clusters);
        const u64 eff_bytes = spec.valid_data_length < spec.data_length ? spec.valid_data_length : spec.data_length;
        has_slot_limit = true;
        max_slots = eff_bytes / 32u;
    }

    c->vol = &v;
    c->bps = bps;
    c->spc = spc;
    c->slots_per_sector = bps / 32u;
    c->max_clusters = max_clusters;
    c->vol_max_clusters = vol_cap;
    c->cur_cluster = (has_slot_limit && max_slots == 0) ? 0u : spec.first_cluster;
    c->last_valid_cluster = spec.first_cluster;
    c->clusters_visited = 1u;
    c->sec_in_cluster = 0;
    c->slot_in_sector = 0;
    c->no_fat_chain = spec.no_fat_chain;
    c->has_slot_limit = has_slot_limit;
    c->max_slots = max_slots;
    c->slots_visited = 0;
    c->io_error = false;
    c->hit_cycle_or_cap = false;
    c->last_rc = 0;
    c->brent_saved = spec.first_cluster;
    c->brent_power = 1u;
    c->brent_steps = 0;
    return true;
}

bool CursorInitRoot(DirCursor* c, const Volume& v)
{
    return CursorInit(c, v, RootDirSpec(v));
}

bool CursorReadSlot(DirCursor* c, DirSectorCache* cache, u8 out_slot[32], DirSlotAddr* out_addr)
{
    if (c->cur_cluster == 0)
        return false;
    const u64 lba = ClusterToLba(*c->vol, c->cur_cluster) + c->sec_in_cluster;
    if (!cache->valid || cache->lba != lba)
    {
        const i32 rc = VolRead(*c->vol, lba, 1, g_dir_scratch);
        if (rc != 0)
        {
            c->io_error = true;
            c->last_rc = rc;
            c->cur_cluster = 0;
            cache->valid = false;
            return false;
        }
        cache->lba = lba;
        cache->valid = true;
    }
    const u32 off = c->slot_in_sector * 32u;
    ByteCopy(out_slot, g_dir_scratch + off, 32u);
    if (out_addr != nullptr)
    {
        out_addr->lba = lba;
        out_addr->offset = off;
    }
    return true;
}

bool CursorAdvance(DirCursor* c)
{
    if (c->cur_cluster == 0)
        return false;
    if (c->has_slot_limit)
    {
        ++c->slots_visited;
        if (c->slots_visited >= c->max_slots)
        {
            c->cur_cluster = 0;
            return false;
        }
    }
    ++c->slot_in_sector;
    if (c->slot_in_sector < c->slots_per_sector)
        return true;
    c->slot_in_sector = 0;
    ++c->sec_in_cluster;
    if (c->sec_in_cluster < c->spc)
        return true;
    c->sec_in_cluster = 0;

    if (c->no_fat_chain)
    {
        if (c->clusters_visited >= c->max_clusters)
        {
            c->cur_cluster = 0;
            return false;
        }
        const u32 next = c->cur_cluster + 1u;
        if (!IsValidCluster(*c->vol, next))
        {
            c->hit_cycle_or_cap = true;
            c->cur_cluster = 0;
            return false;
        }
        c->cur_cluster = next;
        c->last_valid_cluster = next;
        ++c->clusters_visited;
        return true;
    }

    u32 next = 0;
    if (!ReadFatEntry(*c->vol, c->cur_cluster, &next))
    {
        c->io_error = true;
        c->last_rc = -1;
        c->cur_cluster = 0;
        return false;
    }
    if (next >= kExfatEocMin)
    {
        c->cur_cluster = 0;
        return false;
    }
    if (c->clusters_visited >= c->max_clusters)
    {
        c->hit_cycle_or_cap = true;
        c->cur_cluster = 0;
        return false;
    }
    if (next == kExfatBadCluster || !IsValidCluster(*c->vol, next))
    {
        c->hit_cycle_or_cap = true;
        c->cur_cluster = 0;
        return false;
    }
    if (next == c->brent_saved)
    {
        KLOG_WARN("fs/exfat", "dir FAT cycle detected; stopping walk");
        c->hit_cycle_or_cap = true;
        c->cur_cluster = 0;
        return false;
    }
    ++c->brent_steps;
    if (c->brent_steps == c->brent_power)
    {
        c->brent_saved = next;
        c->brent_power *= 2u;
        c->brent_steps = 0;
    }
    c->cur_cluster = next;
    c->last_valid_cluster = next;
    ++c->clusters_visited;
    return true;
}

// Decode the UTF-16LE filename across one or more 0xC1 FileName entries in the
// contiguous dirent-set buffer `buf` (`buf_len` bytes). Each FileName entry
// holds a 2-byte header (type + flags) followed by 15 UTF-16LE code units
// (30 bytes), so multi-entry names (>15 chars) must step 32 bytes per FileName
// slot rather than reading linearly across entry headers.
void DecodeDirentName(const u8* buf, u64 buf_len, const DuetosExfatDirEntry& src, char* out_name, u64 out_cap)
{
    if (out_cap == 0)
        return;
    if (src.name_offset < 2u || src.name_units == 0)
    {
        out_name[0] = '\0';
        return;
    }
    u64 write_pos = 0;
    u32 decoded_units = 0;
    u64 slot_off = static_cast<u64>(src.name_offset) - 2u;
    while (decoded_units < static_cast<u32>(src.name_units) && slot_off + 32u <= buf_len)
    {
        if ((buf[slot_off] & 0x7Fu) == (kDirEntryFileName & 0x7Fu))
        {
            for (u32 u = 0; u < 15u && decoded_units < static_cast<u32>(src.name_units); ++u, ++decoded_units)
            {
                const u64 byte_off = slot_off + 2u + static_cast<u64>(u) * 2u;
                const u16 cp =
                    static_cast<u16>(static_cast<u16>(buf[byte_off]) | (static_cast<u16>(buf[byte_off + 1u]) << 8));
                const char c = duetos::util::Utf16CpToSafeAscii(static_cast<u32>(cp));
                if (c == '\0')
                {
                    out_name[write_pos] = '\0';
                    return;
                }
                if (write_pos + 1u < out_cap)
                    out_name[write_pos++] = c;
            }
        }
        slot_off += 32u;
    }
    out_name[write_pos] = '\0';
}

// Extract the raw UTF-16LE code units of the filename from `buf` (`buf_len`
// bytes) for Unicode case-folding via the volume's loaded Up-case Table.
u32 DecodeDirentNameUtf16(const u8* buf, u64 buf_len, const DuetosExfatDirEntry& src, u16* out_units, u32 out_cap)
{
    if (out_units == nullptr || out_cap == 0 || src.name_offset < 2u || src.name_units == 0)
        return 0;
    u32 decoded_units = 0;
    u64 slot_off = static_cast<u64>(src.name_offset) - 2u;
    while (decoded_units < static_cast<u32>(src.name_units) && decoded_units < out_cap && slot_off + 32u <= buf_len)
    {
        if ((buf[slot_off] & 0x7Fu) == (kDirEntryFileName & 0x7Fu))
        {
            for (u32 u = 0; u < 15u && decoded_units < static_cast<u32>(src.name_units) && decoded_units < out_cap; ++u)
            {
                const u64 byte_off = slot_off + 2u + static_cast<u64>(u) * 2u;
                const u16 cp =
                    static_cast<u16>(static_cast<u16>(buf[byte_off]) | (static_cast<u16>(buf[byte_off + 1u]) << 8));
                if (cp == 0)
                    return decoded_units;
                out_units[decoded_units++] = cp;
            }
        }
        slot_off += 32u;
    }
    return decoded_units;
}

// Decode a NUL-terminated UTF-8 filename component into BMP UTF-16 code units.
// Rejects control characters (< 0x20, 0x7F), illegal FAT/exFAT filename chars
// `"*/:<>?\\|`, malformed/overlong UTF-8, UTF-16 surrogates, non-BMP code
// points (> 0xFFFF), and names exceeding `cap` UTF-16 code units.
u32 Utf8ComponentToUtf16(const char* name, u16* out, u32 cap)
{
    if (name == nullptr || out == nullptr || cap == 0)
        return 0;
    u32 out_n = 0;
    const auto* s = reinterpret_cast<const u8*>(name);
    u32 i = 0;
    while (s[i] != 0)
    {
        if (out_n >= cap)
            return 0;
        const u8 b0 = s[i];
        u32 cp = 0;
        if (b0 < 0x80u)
        {
            if (!ExfatIsValidPathChar(b0))
                return 0;
            cp = b0;
            ++i;
        }
        else if ((b0 & 0xE0u) == 0xC0u)
        {
            const u8 b1 = s[i + 1u];
            if ((b1 & 0xC0u) != 0x80u)
                return 0;
            cp = (static_cast<u32>(b0 & 0x1Fu) << 6) | static_cast<u32>(b1 & 0x3Fu);
            if (cp < 0x80u)
                return 0; // overlong
            i += 2u;
        }
        else if ((b0 & 0xF0u) == 0xE0u)
        {
            const u8 b1 = s[i + 1u];
            if ((b1 & 0xC0u) != 0x80u)
                return 0;
            const u8 b2 = s[i + 2u];
            if ((b2 & 0xC0u) != 0x80u)
                return 0;
            cp = (static_cast<u32>(b0 & 0x0Fu) << 12) | (static_cast<u32>(b1 & 0x3Fu) << 6) |
                 static_cast<u32>(b2 & 0x3Fu);
            if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu))
                return 0; // overlong or UTF-16 surrogate
            i += 3u;
        }
        else
        {
            return 0; // invalid UTF-8 or non-BMP
        }
        out[out_n++] = static_cast<u16>(cp);
    }
    return out_n;
}

enum class DirentReadStatus : u8
{
    Entry,
    EndOfDir,
    Error,
};

// Advance `cur` to the next valid File (0x85) dirent set in the directory,
// assembling all its 32-byte slots contiguously into `g_set_scratch` (across
// sector and cluster boundaries) before handing the contiguous buffer to the
// Rust parser `duetos_exfat_parse_dirent_set`.
DirentReadStatus NextFileDirentSet(DirCursor* cur, DirSectorCache* cache, DuetosExfatDirEntry* out_entry,
                                   DirSlotAddr* out_addrs, u32* out_total_slots, bool* out_no_fat_chain)
{
    while (cur->cur_cluster != 0)
    {
        DirSlotAddr slot0_addr{};
        if (!CursorReadSlot(cur, cache, g_set_scratch, &slot0_addr))
            return cur->io_error ? DirentReadStatus::Error : DirentReadStatus::EndOfDir;

        const u8 type = g_set_scratch[0];
        if (type == kDirEntryEndOfDir)
            return DirentReadStatus::EndOfDir;
        if (type != kDirEntryFile)
        {
            (void)CursorAdvance(cur);
            continue;
        }

        const u8 secondary_count = g_set_scratch[1];
        const u32 total_slots = static_cast<u32>(secondary_count) + 1u;
        if (secondary_count < 2u || total_slots > kMaxDirentSetSlots)
        {
            (void)CursorAdvance(cur);
            continue;
        }

        DirCursor probe = *cur;
        if (out_addrs != nullptr)
            out_addrs[0] = slot0_addr;

        bool truncated = false;
        for (u32 k = 1u; k < total_slots; ++k)
        {
            if (!CursorAdvance(&probe))
            {
                truncated = true;
                break;
            }
            DirSlotAddr sk_addr{};
            if (!CursorReadSlot(&probe, cache, g_set_scratch + k * 32u, &sk_addr))
            {
                truncated = true;
                break;
            }
            if (g_set_scratch[k * 32u] == kDirEntryEndOfDir)
            {
                truncated = true;
                break;
            }
            if (out_addrs != nullptr)
                out_addrs[k] = sk_addr;
        }
        if (truncated)
        {
            if (probe.io_error)
            {
                cur->io_error = true;
                cur->last_rc = probe.last_rc;
                return DirentReadStatus::Error;
            }
            if (probe.hit_cycle_or_cap)
                cur->hit_cycle_or_cap = true;
            return DirentReadStatus::EndOfDir;
        }

        const usize set_bytes = static_cast<usize>(total_slots) * 32u;
        if (!duetos_exfat_parse_dirent_set(g_set_scratch, set_bytes, 0u, total_slots, out_entry))
            return DirentReadStatus::Error;

        const u32 consumed = out_entry->slots_consumed == 0 ? 1u : static_cast<u32>(out_entry->slots_consumed);
        if (consumed == total_slots)
        {
            *cur = probe;
            (void)CursorAdvance(cur);
        }
        else
        {
            for (u32 step = 0; step < consumed; ++step)
            {
                if (!CursorAdvance(cur))
                    break;
            }
        }

        if (out_entry->ok == 0 || g_set_scratch[32u] != kDirEntryStreamExt)
            continue;

        if (out_total_slots != nullptr)
            *out_total_slots = total_slots;
        if (out_no_fat_chain != nullptr)
            *out_no_fat_chain = (g_set_scratch[32u + 1u] & kStreamFlagNoFatChain) != 0;
        return DirentReadStatus::Entry;
    }
    return cur->io_error ? DirentReadStatus::Error : DirentReadStatus::EndOfDir;
}

void PopulateDirEntry(const DuetosExfatDirEntry& rust_entry, u32 total_slots, bool no_fat_chain, DirEntry* out)
{
    ByteZero(out, sizeof(*out));
    out->attributes = rust_entry.attributes;
    out->no_fat_chain = no_fat_chain;
    out->valid_data_len = rust_entry.valid_data_len;
    out->first_cluster = rust_entry.first_cluster;
    out->size_bytes = rust_entry.size_bytes;
    DecodeDirentName(g_set_scratch, static_cast<u64>(total_slots) * 32u, rust_entry, out->name, sizeof(out->name));
}

void WalkRootDir(Volume& v)
{
    DirCursor cur{};
    if (!CursorInitRoot(&cur, v))
        return;
    DirSectorCache cache{};

    while (v.root_entry_count < kMaxDirEntries)
    {
        DuetosExfatDirEntry rust_entry{};
        u32 total_slots = 0;
        bool no_fat_chain = false;
        const DirentReadStatus st = NextFileDirentSet(&cur, &cache, &rust_entry, nullptr, &total_slots, &no_fat_chain);
        if (st == DirentReadStatus::Error)
        {
            if (cur.io_error)
                KLOG_ERROR_V("fs/exfat", "root-dir read failed (rc)", static_cast<u64>(cur.last_rc));
            break;
        }
        if (st == DirentReadStatus::EndOfDir)
            break;

        const u32 before = v.root_entry_count;
        DirEntry* slot = &v.root_entries[before];
        PopulateDirEntry(rust_entry, total_slots, no_fat_chain, slot);
        v.root_entry_count = before + 1u;

        arch::SerialWrite("[exfat]   entry ");
        arch::SerialWrite(slot->name);
        arch::SerialWrite("  attr=");
        arch::SerialWriteHex(slot->attributes);
        arch::SerialWrite(" first_cluster=");
        arch::SerialWriteHex(slot->first_cluster);
        arch::SerialWrite(" size=");
        arch::SerialWriteHex(slot->size_bytes);
        arch::SerialWrite("\n");
    }
    arch::SerialWrite("[exfat]   parsed ");
    arch::SerialWriteHex(v.root_entry_count);
    arch::SerialWrite(" root-dir entries\n");
}

// ---- Up-case Table (dirent type 0x82, exFAT spec §7.2) ----

// Locate, stream, checksum-verify, and decode the volume's on-disk Up-case
// Table into `*out`. Falls back cleanly (leaving `out->valid == false`) if
// absent, truncated, cyclic, checksum-mismatched, or exceeding our sparse cap.
bool LoadUpcaseTable(const Volume& v, ExfatUpcaseTable* out)
{
    if (out == nullptr)
        return false;
    ExfatUpcaseDecoder dec{};
    ExfatUpcaseDecoderInit(&dec, out);

    DirCursor cur{};
    if (!CursorInitRoot(&cur, v))
        return false;
    DirSectorCache cache{};
    u8 slot[32];
    DuetosExfatUpcaseDirent dir_ent{};
    bool found = false;
    while (CursorReadSlot(&cur, &cache, slot, nullptr))
    {
        if (slot[0] == kDirEntryEndOfDir)
            break;
        if (slot[0] == kDirEntryUpcaseTable)
        {
            if (duetos_exfat_parse_upcase_dirent(slot, sizeof(slot), &dir_ent) && dir_ent.ok != 0)
            {
                found = true;
            }
            break;
        }
        (void)CursorAdvance(&cur);
    }
    if (!found || !IsValidCluster(v, dir_ent.first_cluster))
        return false;

    const u32 bps = BytesPerSector(v);
    const u32 spc = SectorsPerCluster(v);
    const u64 cb = ClusterBytes(v);
    if (bps < 512u || bps > sizeof(g_write_scratch) || spc == 0 || cb == 0)
        return false;

    u64 remaining = dir_ent.data_length;
    u32 cluster = dir_ent.first_cluster;
    u32 rust_checksum = 0;
    u32 visited = 0;
    u32 brent_saved = cluster;
    u32 brent_power = 1u;
    u32 brent_steps = 0;
    const u32 max_clusters = v.cluster_count < kMaxDirClusters ? v.cluster_count : kMaxDirClusters;

    while (remaining > 0)
    {
        if (!IsValidCluster(v, cluster) || visited >= max_clusters)
            return false;
        ++visited;
        const u64 base_lba = ClusterToLba(v, cluster);
        for (u32 sec = 0; sec < spc && remaining > 0; ++sec)
        {
            if (VolRead(v, base_lba + sec, 1, g_write_scratch) != 0)
                return false;
            const u64 take = remaining < bps ? remaining : static_cast<u64>(bps);
            rust_checksum = duetos_exfat_upcase_checksum_step(rust_checksum, g_write_scratch, static_cast<usize>(take));
            if (!ExfatUpcaseDecoderFeed(&dec, out, g_write_scratch, static_cast<usize>(take)))
                return false;
            remaining -= take;
        }
        if (remaining > 0)
        {
            u32 next = 0;
            if (!ReadFatEntry(v, cluster, &next))
                return false;
            // Up-case Table dirent (0x82) has no GeneralSecondaryFlags byte;
            // some formatters leave its FAT entries 0 for contiguous runs.
            if (next == 0)
            {
                next = cluster + 1u;
            }
            if (next >= kExfatBadCluster || !IsValidCluster(v, next) || next == brent_saved)
                return false;
            ++brent_steps;
            if (brent_steps == brent_power)
            {
                brent_saved = next;
                brent_power *= 2u;
                brent_steps = 0;
            }
            cluster = next;
        }
    }

    if (rust_checksum != dir_ent.table_checksum)
    {
        out->valid = false;
        out->entry_count = 0;
        return false;
    }
    return ExfatUpcaseDecoderFinish(&dec, out, dir_ent.table_checksum);
}

// ---- Allocation bitmap ----
//
// exFAT tracks free clusters in an Allocation-Bitmap special file,
// referenced by a type-0x81 dirent in the root directory. Bit N
// (0-based, LSB-first) covers cluster (N + 2). We must keep it in
// sync with the FAT or chkdsk / Windows will flag the volume dirty.

struct BitmapInfo
{
    u32 first_cluster; // first cluster of the bitmap file (0 == not found)
    u64 length_bytes;  // bitmap file size
};

// Scan the root directory cluster chain for the Allocation-Bitmap dirent.
bool FindAllocationBitmap(const Volume& v, BitmapInfo* out)
{
    out->first_cluster = 0;
    out->length_bytes = 0;
    DirCursor cur{};
    if (!CursorInitRoot(&cur, v))
        return false;
    DirSectorCache cache{};
    u8 slot[32];
    while (CursorReadSlot(&cur, &cache, slot, nullptr))
    {
        if (slot[0] == kDirEntryEndOfDir)
            return false;
        if (slot[0] == kDirEntryAllocBitmap)
        {
            out->first_cluster = LoadLe32(slot + 0x14);
            out->length_bytes = 0;
            for (u32 i = 0; i < 8u; ++i)
                out->length_bytes |= static_cast<u64>(slot[0x18u + i]) << (i * 8u);
            return IsValidCluster(v, out->first_cluster);
        }
        (void)CursorAdvance(&cur);
    }
    return false;
}

// Read the bitmap sector that covers `cluster` into g_write_scratch. Returns
// false on I/O error or a cluster the bitmap does not describe.
bool ReadBitmapSector(const Volume& v, const BitmapInfo& bm, u32 cluster, u64* out_lba)
{
    if (!IsValidCluster(v, cluster) || !IsValidCluster(v, bm.first_cluster))
        return false;
    const u64 bit_index = static_cast<u64>(cluster - 2u);
    if (bit_index / 8u >= bm.length_bytes)
        return false;
    const u32 bps = BytesPerSector(v);
    const u64 byte_off = bit_index / 8u;
    const u64 cluster_bytes = ClusterBytes(v);
    if (cluster_bytes == 0 || bps < 512u || bps > sizeof(g_write_scratch))
        return false;
    u64 remaining = byte_off;
    u32 cur = bm.first_cluster;
    u32 steps = 0;
    while (remaining >= cluster_bytes)
    {
        if (steps++ >= kMaxChainClusters)
            return false;
        u32 next = 0;
        if (!ReadFatEntry(v, cur, &next))
            return false;
        if (next >= kExfatBadCluster || !IsValidCluster(v, next))
            return false;
        cur = next;
        remaining -= cluster_bytes;
    }
    *out_lba = ClusterToLba(v, cur) + remaining / bps;
    return VolRead(v, *out_lba, 1, g_write_scratch) == 0;
}

// True when the bitmap has `cluster` in use. `*sector` is the bitmap sector
// g_write_scratch holds (start with ~0): neighbours cost no read. Nothing else
// may use g_write_scratch between the calls of one walk.
bool IsClusterInUse(const Volume& v, const BitmapInfo& bm, u32 cluster, u64* sector)
{
    if (!IsValidCluster(v, cluster))
        return false;
    const u32 bps = BytesPerSector(v);
    const u32 bit = cluster - 2u;
    if (bps == 0 || bit / 8u / bps != *sector)
    {
        u64 lba = 0;
        if (!ReadBitmapSector(v, bm, cluster, &lba))
            return false;
        *sector = bit / 8u / bps;
    }
    return bit / 8u < bm.length_bytes && (g_write_scratch[(bit / 8u) % bps] & (1u << (bit % 8u))) != 0;
}

// Set or clear the bitmap bit for `cluster`. Returns false on I/O error or an
// out-of-range cluster.
bool SetBitmapBit(const Volume& v, const BitmapInfo& bm, u32 cluster, bool used)
{
    u64 lba = 0;
    if (!ReadBitmapSector(v, bm, cluster, &lba))
        return false;
    const u32 bit_index = cluster - 2u;
    const u32 in_sec = (bit_index / 8u) % BytesPerSector(v);
    const u8 mask = static_cast<u8>(1u << (bit_index % 8u));
    if (used)
        g_write_scratch[in_sec] |= mask;
    else
        g_write_scratch[in_sec] = static_cast<u8>(g_write_scratch[in_sec] & ~mask);
    if (!used && v.block_handle < drivers::storage::kBlockMaxDevices && cluster < g_alloc_hint[v.block_handle])
        g_alloc_hint[v.block_handle] = cluster;
    return VolWrite(v, lba, 1, g_write_scratch) == 0;
}

// ---- Cluster allocation / free ----

// First clear bit of `bits` in [from, end), or `end`. `bits` holds at least
// `end` bits rounded up to 64.
u32 FindClearBit(const u8* bits, u32 from, u32 end)
{
    while (from < end)
    {
        u64 word = 0;
        __builtin_memcpy(&word, bits + static_cast<u64>(from / 64u) * 8u, sizeof(word));
        const u64 clear = ~word >> (from % 64u);
        if (clear != 0)
        {
            const u32 at = from + static_cast<u32>(__builtin_ctzll(clear));
            return at < end ? at : end;
        }
        from = (from / 64u + 1u) * 64u;
    }
    return end;
}

// Allocate the first free run at or after the volume's hint (wrapping once),
// at most `want` clusters long: set its bitmap bits with one write and make it
// a FAT chain ending in EOC. Returns the first cluster and its length in
// *out_count, or 0 when the volume is full or on an I/O error; then nothing
// stays allocated (best effort if the rollback write fails too).
//
// The bitmap, not the FAT, is exFAT's authority on free space: contiguous
// NoFatChain files have FAT entry 0 yet are bitmap-used. Only clusters the
// bitmap file describes are considered. The bitmap is read up to 4 KiB (32768
// clusters) at a time and scanned by word.
u32 AllocateRun(const Volume& v, const BitmapInfo& bm, u32 want, u32* out_count)
{
    const u32 bps = BytesPerSector(v);
    const u64 cb = ClusterBytes(v);
    if (want == 0 || cb == 0 || bps < 512u || bps > sizeof(g_write_scratch) || !IsValidCluster(v, bm.first_cluster))
        return 0;
    const u64 described = bm.length_bytes < v.cluster_count / 8u + 1u ? bm.length_bytes * 8u : v.cluster_count;
    const u32 limit = described < v.cluster_count ? static_cast<u32>(described) : v.cluster_count;
    // Cluster and window sizes are powers of two, so a window never crosses a
    // bitmap cluster.
    const u32 window_bytes = cb < sizeof(g_write_scratch) ? static_cast<u32>(cb) : sizeof(g_write_scratch);
    const bool hinted = v.block_handle < drivers::storage::kBlockMaxDevices;
    const u32 hint = hinted ? g_alloc_hint[v.block_handle] : 0u;
    const u32 start = (hint >= 2u && hint - 2u < limit) ? hint - 2u : 0u;

    for (u32 pass = 0; pass < 2u; ++pass)
    {
        const u32 end = pass == 0 ? limit : start;
        u32 bm_cluster = bm.first_cluster;
        u64 bm_index = 0;
        for (u32 bit = pass == 0 ? start : 0u; bit < end;)
        {
            const u64 window_byte = (bit / 8u) & ~static_cast<u64>(window_bytes - 1u);
            for (; bm_index < window_byte / cb; ++bm_index)
            {
                u32 next = 0;
                if (bm_index >= kMaxChainClusters || !ReadFatEntry(v, bm_cluster, &next) || next >= kExfatBadCluster ||
                    !IsValidCluster(v, next))
                    return 0;
                bm_cluster = next;
            }
            const u64 lba = ClusterToLba(v, bm_cluster) + (window_byte % cb) / bps;
            if (VolRead(v, lba, window_bytes / bps, g_write_scratch) != 0)
                return 0;
            const u32 base = static_cast<u32>(window_byte * 8u);
            const u32 rel_end = end - base < window_bytes * 8u ? end - base : window_bytes * 8u;
            // Never hand out the root directory or the bitmap itself, whatever
            // a corrupt bitmap says about them.
            auto free_at = [&](u32 rel)
            {
                const u32 cluster = base + rel + 2u;
                return (g_write_scratch[rel / 8u] & (1u << (rel % 8u))) == 0 && cluster != v.first_cluster_of_root &&
                       cluster != bm.first_cluster;
            };
            u32 rel = FindClearBit(g_write_scratch, bit - base, rel_end);
            while (rel < rel_end && !free_at(rel))
                rel = FindClearBit(g_write_scratch, rel + 1u, rel_end);
            if (rel == rel_end)
            {
                bit = base + rel_end;
                continue;
            }

            u32 count = 0;
            for (; count < want && rel + count < rel_end && free_at(rel + count); ++count)
                g_write_scratch[(rel + count) / 8u] |= static_cast<u8>(1u << ((rel + count) % 8u));
            const u32 first = base + rel + 2u;
            const u32 sec0 = rel / 8u / bps;
            const u32 sectors = (rel + count - 1u) / 8u / bps - sec0 + 1u;
            u8* const touched = g_write_scratch + static_cast<u64>(sec0) * bps;
            if (VolWrite(v, lba + sec0, sectors, touched) == 0)
            {
                if (WriteFatRange(v, first, count, /*link=*/true, kExfatEoc))
                {
                    if (hinted)
                        g_alloc_hint[v.block_handle] = first + count;
                    *out_count = count;
                    return first;
                }
                (void)WriteFatRange(v, first, count, /*link=*/false, 0u);
            }
            // Best-effort rollback (g_write_scratch still holds the window:
            // the FAT has a buffer of its own).
            for (u32 i = 0; i < count; ++i)
                g_write_scratch[(rel + i) / 8u] &= static_cast<u8>(~(1u << ((rel + i) % 8u)));
            (void)VolWrite(v, lba + sec0, sectors, touched);
            return 0;
        }
    }
    return 0;
}

// Zero a freshly-allocated run of clusters so slack bytes don't leak stale
// on-disk content (and newly grown directory clusters carry clean
// 0x00 end-of-dir sentinels).
bool ZeroClusters(const Volume& v, u32 first, u32 count)
{
    if (count == 0 || !IsValidCluster(v, first) || !IsValidCluster(v, first + count - 1u))
        return false;
    ByteZero(g_write_scratch, sizeof(g_write_scratch));
    const u32 per_pass = static_cast<u32>(sizeof(g_write_scratch)) / BytesPerSector(v);
    u64 lba = ClusterToLba(v, first);
    for (u64 left = static_cast<u64>(count) * SectorsPerCluster(v); left > 0;)
    {
        const u32 run = left < per_pass ? static_cast<u32>(left) : per_pass;
        if (VolWrite(v, lba, run, g_write_scratch) != 0)
            return false;
        lba += run;
        left -= run;
    }
    return true;
}

struct ChainEnd
{
    u32 last;     // the cluster whose FAT entry is EOC
    u32 clusters; // length of the chain
};

// Walk the FAT chain from `first` to its end. Returns false if it is corrupt,
// longer than `max_clusters`, shorter than `size` bytes, or has a cluster the
// bitmap calls free.
// Whoever resizes a file relies on the last two: a size read from disk may
// claim anything, and the allocator would hand a free cluster of this chain
// back to it, which makes the chain a loop.
bool FindChainEnd(const Volume& v, const BitmapInfo& bm, u32 first, u64 size, u32 max_clusters, ChainEnd* out)
{
    if (!IsValidCluster(v, first))
        return false;
    u64 bitmap_sector = ~u64(0);
    u32 cur = first;
    u32 mark = first;
    u32 lap = 1;
    u32 since_mark = 0;
    for (u32 step = 0; step < max_clusters; ++step)
    {
        u32 next = 0;
        if (!IsClusterInUse(v, bm, cur, &bitmap_sector) || !ReadFatEntry(v, cur, &next))
            return false;
        if (next >= kExfatEocMin)
        {
            *out = {cur, step + 1u};
            return size <= static_cast<u64>(out->clusters) * ClusterBytes(v);
        }
        if (next == kExfatBadCluster || !IsValidCluster(v, next))
            return false; // corrupt chain
        // Brent's cycle check: `mark` jumps to the current cluster after 1, 2,
        // 4, ... steps, so a chain that loops comes back to it within a small
        // multiple of its length instead of running to the step bound (one
        // sector read per step, under the volume lock).
        if (next == mark)
            return false;
        if (++since_mark == lap)
        {
            mark = next;
            lap *= 2u;
            since_mark = 0;
        }
        cur = next;
    }
    return false; // chain too long
}

// Free a cluster chain starting at `first`: clear each FAT entry and
// the matching bitmap bit. Bounded.
// Clusters leaked (or a write's durability is unknown): set the boot
// sector's VolumeFlags.VolumeDirty (offset 106, bit 1; excluded from the boot
// checksum) so Windows / fsck.exfat check the volume. Never cleared here -
// only an fsck clears it. Best effort: a failed write leaves only the WARN.
void MarkVolumeDirty(const Volume& v, const char* why)
{
    KLOG_WARN("fs/exfat", why);
    KLOG_WARN("fs/exfat", "volume marked dirty (needs chkdsk/fsck)");
    const u32 bps = BytesPerSector(v);
    if (bps < 512u || bps > sizeof(g_write_scratch))
        return;
    if (VolRead(v, kBootSectorLba, 1, g_write_scratch) != 0)
        return;
    if ((g_write_scratch[106] & 0x02u) != 0)
        return;
    g_write_scratch[106] = static_cast<u8>(g_write_scratch[106] | 0x02u);
    if (VolWrite(v, kBootSectorLba, 1, g_write_scratch) == 0)
        (void)FlushOk(v);
}

// The flush that ends a completed operation: its failure leaves the
// operation's durability unknown, so the volume is marked dirty.
void TrailingFlush(const Volume& v)
{
    if (!FlushOk(v))
        MarkVolumeDirty(v, "flush after a completed operation failed");
}

bool FreeChain(const Volume& v, const BitmapInfo& bm, u32 first)
{
    if (first < 2u)
        return true;
    u32 cur = first;
    // A loop ends at its first cluster, whose entry is 0 by then.
    for (u32 step = 0; step < v.cluster_count; ++step)
    {
        if (!IsValidCluster(v, cur))
            return false;
        u32 next = 0;
        if (!ReadFatEntry(v, cur, &next))
            return false;
        if (!WriteFatEntry(v, cur, 0))
            return false;
        (void)SetBitmapBit(v, bm, cur, false);
        if (next >= kExfatBadCluster)
            return true;
        if (!IsValidCluster(v, next))
            return true;
        cur = next;
    }
    return false;
}

// Grow a FAT cluster chain by `add` clusters, appending to `last` (or
// starting a fresh chain when last == 0). Newly allocated clusters
// are zeroed. A failure before the link (full disk, ZeroClusters, FAT write,
// flush) rolls back every cluster allocated in this call. A failed link is
// undone durably (EOC + flush) before the rollback, else the run leaks; a
// failed flush after the link leaks the run (the caller publishes nothing).
//
// Durable order: the new run is built detached (bitmap bits, FAT links,
// zeroed contents), flushed, and only then linked from `last`; the call
// ends with a flush either way. So the caller's publishing write (stream
// extension size / first cluster, or a new dirent set) and the link from a
// published chain both follow a flush covering the new clusters' bitmap
// bits and FAT marks: a write cache can never persist a reference to a
// cluster the bitmap still calls free (a later allocation would hand it to
// another file).
bool GrowChain(const Volume& v, const BitmapInfo& bm, u32 first, u32 last, u32 add, u32* out_first, u32* out_last,
               u32* out_first_added = nullptr)
{
    u32 prev = 0;
    u32 first_added = 0;

    // `unlinked` is a run not linked from `prev` yet: a chain of its own.
    auto rollback = [&](u32 unlinked)
    {
        if (unlinked != 0)
            (void)FreeChain(v, bm, unlinked);
        if (first_added != 0)
            (void)FreeChain(v, bm, first_added);
    };

    for (u32 left = add; left > 0;)
    {
        u32 count = 0;
        const u32 c = AllocateRun(v, bm, left, &count);
        if (c == 0)
        {
            rollback(0);
            return false;
        }
        if (!ZeroClusters(v, c, count))
        {
            rollback(c);
            return false;
        }
        if (prev != 0 && !WriteFatEntry(v, prev, c))
        {
            rollback(c);
            return false;
        }
        if (first_added == 0)
            first_added = c;
        prev = c + count - 1u;
        left -= count;
    }
    if (first_added != 0)
    {
        if (!FlushOk(v))
        {
            rollback(0);
            return false;
        }
        if (last != 0)
        {
            if (!WriteFatEntry(v, last, first_added))
            {
                // The failed link may still reach the media (a timeout):
                // undo it durably before the run is freed, else leak it.
                if (WriteFatEntry(v, last, kExfatEoc) && FlushOk(v))
                    rollback(0);
                else
                    MarkVolumeDirty(v, "grow: link write failed; new clusters leaked");
                return false;
            }
            // The caller's publishing write (size / first cluster) must
            // follow a durable link. On failure the run stays allocated and
            // possibly linked (chain longer than the size: a leak, never an
            // alias), and the caller publishes nothing.
            if (!FlushOk(v))
            {
                MarkVolumeDirty(v, "grow: flush after the link failed; new clusters leaked");
                return false;
            }
        }
    }
    *out_first = (last == 0 && first_added != 0) ? first_added : first;
    *out_last = (prev != 0) ? prev : last;
    if (out_first_added != nullptr)
        *out_first_added = first_added;
    return true;
}

// Materialize a contiguous NoFatChain=1 cluster run [first, first+num_clusters)
// into the FAT chain (with EOC on the final cluster). Rolls back on I/O error.
// Refuses a run with a cluster the bitmap calls free, as FindChainEnd does: the
// size it was computed from is wrong, and the run may cover other files' links.
bool MaterializeContiguousChain(const Volume& v, const BitmapInfo& bm, u32 first, u32 num_clusters)
{
    if (num_clusters == 0 || num_clusters > kMaxChainClusters || !IsValidCluster(v, first))
        return false;
    if (static_cast<u64>(first) + num_clusters > static_cast<u64>(v.cluster_count) + 2u)
        return false;
    u64 bitmap_sector = ~u64(0);
    for (u32 i = 0; i < num_clusters; ++i)
    {
        if (!IsClusterInUse(v, bm, first + i, &bitmap_sector))
            return false;
    }
    if (WriteFatRange(v, first, num_clusters, /*link=*/true, kExfatEoc))
        return true;
    // Nothing reads these entries while the stream says NoFatChain.
    (void)WriteFatRange(v, first, num_clusters, /*link=*/false, 0u);
    return false;
}

void ClearFatRange(const Volume& v, u32 first, u32 num_clusters)
{
    (void)WriteFatRange(v, first, num_clusters, /*link=*/false, 0u);
}

// ---- Dirent-set encoding and slot-granular multi-sector / multi-cluster I/O ----

// Convert a NUL-terminated ASCII name into UTF-16LE code units in
// `out` (each entry is a u16). Returns the unit count, or 0 if the
// name is empty or longer than `cap` units.
u32 NameToUtf16(const char* name, u16* out, u32 cap)
{
    u32 n = 0;
    while (name[n] != '\0')
    {
        const u8 ch = static_cast<u8>(name[n]);
        if (n >= cap || !ExfatIsValidPathChar(ch))
            return 0;
        out[n] = static_cast<u16>(ch);
        ++n;
    }
    return n;
}

// Case-insensitive ASCII compare of two NUL-terminated names.
bool NameEqualCI(const char* a, const char* b)
{
    u32 i = 0;
    for (;; ++i)
    {
        const char ca = a[i] >= 'a' && a[i] <= 'z' ? static_cast<char>(a[i] - 32) : a[i];
        const char cb = b[i] >= 'a' && b[i] <= 'z' ? static_cast<char>(b[i] - 32) : b[i];
        if (ca != cb)
            return false;
        if (ca == '\0')
            return true;
    }
}

// Read `count` 32-byte slots addressed by `addrs[0..count-1]` into the
// contiguous buffer `out` (`count * 32` bytes). Batches consecutive slots
// sharing the same LBA into one sector read.
bool ReadDirentSlots(const Volume& v, const DirSlotAddr* addrs, u8* out, u32 count)
{
    const u32 bps = BytesPerSector(v);
    if (bps < 512u || bps > sizeof(g_write_scratch) || count == 0 || count > kMaxDirentSetSlots)
        return false;
    u32 i = 0;
    while (i < count)
    {
        const u64 lba = addrs[i].lba;
        if (VolRead(v, lba, 1, g_write_scratch) != 0)
            return false;
        while (i < count && addrs[i].lba == lba)
        {
            if (addrs[i].offset + 32u > bps)
                return false;
            ByteCopy(out + static_cast<u64>(i) * 32u, g_write_scratch + addrs[i].offset, 32u);
            ++i;
        }
    }
    return true;
}

// Write `count` 32-byte slots from contiguous `entries` (`count * 32` bytes)
// to their exact (lba, offset) positions via sector-granular RMW. Batches
// consecutive slots sharing the same LBA into a single sector read + write.
bool WriteDirentSlots(const Volume& v, const DirSlotAddr* addrs, const u8* entries, u32 count)
{
    const u32 bps = BytesPerSector(v);
    if (bps < 512u || bps > sizeof(g_write_scratch) || count == 0 || count > kMaxDirentSetSlots)
        return false;
    u32 i = 0;
    while (i < count)
    {
        const u64 lba = addrs[i].lba;
        if (VolRead(v, lba, 1, g_write_scratch) != 0)
            return false;
        while (i < count && addrs[i].lba == lba)
        {
            if (addrs[i].offset + 32u > bps)
                return false;
            ByteCopy(g_write_scratch + addrs[i].offset, entries + static_cast<u64>(i) * 32u, 32u);
            ++i;
        }
        if (VolWrite(v, lba, 1, g_write_scratch) != 0)
            return false;
    }
    return true;
}

// Located on-disk dirent set across arbitrary sectors and directory clusters.
struct SlotLoc
{
    DirSlotAddr slots[kMaxDirentSetSlots];
    u8 total_slots;
    u8 attributes;
    bool no_fat_chain;
    u32 first_cluster;
    u64 valid_data_len;
    u64 size_bytes;
};

struct DirTarget
{
    bool is_root = false;
    bool parent_is_root = false; // true when this subdir is a direct child of root
    DirSpec spec{};
    SlotLoc parent_loc{};
};

DirTarget RootTarget(const Volume& v)
{
    DirTarget t{};
    t.is_root = true;
    t.parent_is_root = false;
    t.spec = RootDirSpec(v);
    return t;
}

DirSpec DirSpecFromLoc(const SlotLoc& loc)
{
    DirSpec s{};
    s.first_cluster = loc.first_cluster;
    s.no_fat_chain = loc.no_fat_chain;
    s.has_length_limit = true;
    s.data_length = loc.size_bytes;
    s.valid_data_length = loc.valid_data_len;
    return s;
}

// Locate the on-disk dirent set for `name` inside `dir_spec` (handling sets
// that straddle sector or cluster boundaries). Uses the volume's loaded
// Up-case Table (falling back to ASCII folding when absent) over raw UTF-16LE
// dirent code units so non-ASCII Unicode names match case-insensitively.
bool FindDirentSetInDir(const Volume& v, const DirSpec& dir_spec, const char* name, SlotLoc* out,
                        DirEntry* out_entry = nullptr)
{
    if (name == nullptr || name[0] == '\0')
        return false;
    u16 query_units[kMaxNameUnits];
    const u32 query_len = Utf8ComponentToUtf16(name, query_units, kMaxNameUnits);
    if (query_len == 0)
        return false;

    DirCursor cur{};
    if (!CursorInit(&cur, v, dir_spec))
        return false;
    DirSectorCache cache{};
    u16 disk_units[kMaxNameUnits];

    for (;;)
    {
        DuetosExfatDirEntry parsed{};
        DirSlotAddr addrs[kMaxDirentSetSlots];
        u32 total_slots = 0;
        bool no_fat_chain = false;
        const DirentReadStatus st = NextFileDirentSet(&cur, &cache, &parsed, addrs, &total_slots, &no_fat_chain);
        if (st != DirentReadStatus::Entry)
            return false;

        const u32 disk_len = DecodeDirentNameUtf16(g_set_scratch, static_cast<u64>(total_slots) * 32u, parsed,
                                                   disk_units, kMaxNameUnits);
        if (ExfatUtf16EqualWithUpcase(v.upcase_table, disk_units, disk_len, query_units, query_len))
        {
            if (out != nullptr)
            {
                for (u32 i = 0; i < total_slots; ++i)
                    out->slots[i] = addrs[i];
                out->total_slots = static_cast<u8>(total_slots);
                out->attributes = parsed.attributes;
                out->no_fat_chain = no_fat_chain;
                out->first_cluster = parsed.first_cluster;
                out->valid_data_len = parsed.valid_data_len;
                out->size_bytes = parsed.size_bytes;
            }
            if (out_entry != nullptr)
                PopulateDirEntry(parsed, total_slots, no_fat_chain, out_entry);
            return true;
        }
    }
}

// Maximum UTF-8 byte length of a single component holding up to 255 BMP
// UTF-16 code units (3 UTF-8 bytes per BMP code point = 765 bytes).
inline constexpr u32 kMaxUtf8ComponentBytes = kMaxNameUnits * 3u;

// Extract the next '/'-delimited component starting at `*cursor`. Rejects
// empty components, ".", "..", control chars (< 0x20 or 0x7F), illegal
// FAT/exFAT filename chars `"*/:<>?\\|"`, and UTF-16 lengths exceeding
// `kMaxNameUnits` (255). When `allow_utf8` is false (mutating paths), also
// rejects non-ASCII bytes (>= 0x80).
bool NextPathComponent(const char** cursor, char* out_comp, u32 out_cap, bool* out_is_last, bool allow_utf8)
{
    const char* p = *cursor;
    if (p == nullptr || out_comp == nullptr || out_cap < 2u || *p == '\0' || *p == '/')
        return false;
    u32 len = 0;
    while (p[len] != '\0' && p[len] != '/')
    {
        const u8 ch = static_cast<u8>(p[len]);
        if (!allow_utf8)
        {
            if (!ExfatIsValidPathChar(ch))
                return false;
            if (len >= kMaxNameUnits)
                return false;
        }
        else if (ch < 0x80u)
        {
            if (!ExfatIsValidPathChar(ch))
                return false;
        }
        if (len + 1u >= out_cap)
            return false;
        out_comp[len] = p[len];
        ++len;
    }
    out_comp[len] = '\0';
    if (len == 0)
        return false;
    if (out_comp[0] == '.' && (len == 1u || (len == 2u && out_comp[1] == '.')))
        return false;
    if (allow_utf8)
    {
        u16 check_units[kMaxNameUnits];
        if (Utf8ComponentToUtf16(out_comp, check_units, kMaxNameUnits) == 0)
            return false;
    }
    if (p[len] == '/')
    {
        if (p[len + 1u] == '\0' || p[len + 1u] == '/')
            return false;
        *cursor = p + len + 1u;
        *out_is_last = false;
    }
    else
    {
        *cursor = p + len;
        *out_is_last = true;
    }
    return true;
}

// Walk all interior components of `rel_path` (optional single leading '/')
// starting from root, verifying each is a valid non-cyclic directory, and
// output the resolved parent directory `out_parent` plus the validated final
// component name `out_leaf`. Rejects empty paths, `"/"`, invalid components,
// or paths exceeding `kMaxSubdirDepth` (32) components.
bool ResolveParentDir(const Volume& v, const char* rel_path, DirTarget* out_parent, char* out_leaf, u32 out_leaf_cap,
                      bool allow_utf8)
{
    if (rel_path == nullptr || out_parent == nullptr || out_leaf == nullptr || out_leaf_cap < 2u)
        return false;
    const char* p = rel_path;
    if (*p == '/')
        ++p;
    if (*p == '\0')
        return false;

    DirTarget cur = RootTarget(v);
    u32 visited_clusters[kMaxSubdirDepth];
    u32 visited_count = 0;
    visited_clusters[visited_count++] = v.first_cluster_of_root;

    u32 depth = 0;
    char comp[kMaxUtf8ComponentBytes + 1];
    for (;;)
    {
        bool is_last = false;
        if (!NextPathComponent(&p, comp, sizeof(comp), &is_last, allow_utf8))
            return false;
        ++depth;
        if (depth > kMaxSubdirDepth)
            return false;
        if (is_last)
        {
            u32 i = 0;
            for (; comp[i] != '\0'; ++i)
            {
                if (i + 1u >= out_leaf_cap)
                    return false;
                out_leaf[i] = comp[i];
            }
            out_leaf[i] = '\0';
            *out_parent = cur;
            return true;
        }

        SlotLoc child{};
        if (!FindDirentSetInDir(v, cur.spec, comp, &child))
            return false;
        if ((child.attributes & kAttrDirectory) == 0)
            return false;
        if (!IsValidCluster(v, child.first_cluster))
            return false;
        if (child.valid_data_len > child.size_bytes)
            return false;
        if (child.no_fat_chain && child.size_bytes == 0)
            return false;
        for (u32 k = 0; k < visited_count; ++k)
        {
            if (visited_clusters[k] == child.first_cluster)
                return false; // directory graph cycle
        }
        if (visited_count >= kMaxSubdirDepth)
            return false;
        visited_clusters[visited_count++] = child.first_cluster;

        const bool was_root = cur.is_root;
        cur.is_root = false;
        cur.parent_is_root = was_root;
        cur.spec = DirSpecFromLoc(child);
        cur.parent_loc = child;
    }
}

// Slot-granular multi-sector / multi-cluster RMW for a located dirent set:
// loads all `loc.total_slots` entries contiguously into `g_set_scratch`,
// patches Stream-Extension (ValidDataLength = `valid`, FirstCluster,
// DataLength = `size`, flags),
// recomputes SetChecksum over the entire contiguous set per exFAT spec §6.3.3,
// and writes back the modified File + StreamExt slots across any sector or
// cluster boundary.
// `write_issued` (optional) reports whether a failing call got as far as
// issuing the slot write: a failed write may still reach the media (a
// timeout), so the caller must then treat the new size as published.
bool PatchStreamSize(const Volume& v, const SlotLoc& loc, u32 first_cluster, u64 size, u64 valid,
                     bool* write_issued = nullptr)
{
    if (write_issued != nullptr)
        *write_issued = false;
    if (loc.total_slots < 3u || loc.total_slots > kMaxDirentSetSlots)
        return false;
    if (!ReadDirentSlots(v, loc.slots, g_set_scratch, loc.total_slots))
        return false;

    u8* file = g_set_scratch;
    u8* stream = g_set_scratch + 32u;
    if (file[0] != kDirEntryFile || stream[0] != kDirEntryStreamExt)
        return false;
    const u32 entry_count = static_cast<u32>(file[1]) + 1u;
    if (entry_count != loc.total_slots)
        return false;

    StoreLe64(stream + 0x08, valid);
    StoreLe32(stream + 0x14, size == 0 ? 0u : first_cluster);
    StoreLe64(stream + 0x18, size);
    // Keep AllocPossible set, clear NoFatChain (we always FAT-chain).
    stream[1] = static_cast<u8>((stream[1] | kStreamFlagAllocPossible) & ~kStreamFlagNoFatChain);

    const u16 checksum = ExfatComputeSetChecksum(g_set_scratch, entry_count);
    StoreLe16(file + 0x02, checksum);
    if (write_issued != nullptr)
        *write_issued = true;
    return WriteDirentSlots(v, loc.slots, g_set_scratch, 2u);
}

// Write a span inside the file's allocated clusters; `buf` == nullptr writes
// zeros. No flush and no ValidDataLength check: callers publish the length.
i64 WriteSpanLocked(const Volume* v, const DirEntry* e, u64 offset, const void* buf, u64 len);

// Refresh the cached root snapshot after a mutation so a follow-up
// read sees the new state.
void RefreshRootSnapshot(Volume& v)
{
    v.root_entry_count = 0;
    WalkRootDir(v);
}

// Find a run of `need` consecutive free 32-byte slots across `dir`'s full
// cluster stream (crossing sector and cluster boundaries freely). If no
// existing run suffices, grows `dir` via GrowChain (zero-initializing every
// new cluster so trailing 0x00 end-of-dir sentinels remain clean):
//   - For a pre-existing `NoFatChain=1` subdirectory, materializes its
//     contiguous cluster run into the FAT first, then extends the chain and
//     updates its parent Stream-Extension (DataLength, ValidDataLength,
//     NoFatChain=0, SetChecksum).
//   - For a FAT-chained subdirectory, extends the chain from EOC and updates
//     its parent Stream-Extension (DataLength, ValidDataLength, SetChecksum).
//   - For root, extends the root FAT chain from EOC.
bool FindFreeSlotsInDir(const Volume& v, const BitmapInfo& bm, DirTarget* dir, u32 need, DirSlotAddr* out_slots,
                        bool* out_grew)
{
    if (dir == nullptr || out_slots == nullptr || need < 3u || need > kMaxDirentSetSlots)
        return false;
    if (out_grew != nullptr)
        *out_grew = false;

    DirCursor cur{};
    if (!CursorInit(&cur, v, dir->spec))
        return false;
    DirSectorCache cache{};

    DirSlotAddr run_slots[kMaxDirentSetSlots];
    u32 run = 0;
    bool seen_eod = false;
    u32 owed_secondaries = 0; // secondaries still belonging to the last in-use primary
    u8 slot_buf[32];
    DirSlotAddr addr{};
    while (CursorReadSlot(&cur, &cache, slot_buf, &addr))
    {
        const u8 type = slot_buf[0];
        if (type == kDirEntryEndOfDir)
            seen_eod = true;
        if (seen_eod && (type & 0x80u) != 0)
        {
            // Corrupt active entry after an EOD (0x00) sentinel: refuse to
            // scan past EOD so we never plant a new dirent behind a 0x00
            // terminator where readers stop.
            return false;
        }
        // An in-use secondary (TypeCategory bit 0x40) is part of a set only
        // while its primary's SecondaryCount lasts; past that it is an orphan
        // (a torn create left it behind an unused primary) and its slot is
        // reclaimed. File and benign primaries carry SecondaryCount at byte
        // 1; critical non-File primaries (bitmap, up-case, label) have none.
        const bool in_use = (type & 0x80u) != 0;
        bool free_slot = !in_use;
        if (!in_use)
        {
            owed_secondaries = 0;
        }
        else if ((type & 0x40u) == 0)
        {
            owed_secondaries = (type == kDirEntryFile || (type & 0x20u) != 0) ? slot_buf[1] : 0u;
        }
        else if (owed_secondaries != 0)
        {
            --owed_secondaries;
        }
        else
        {
            free_slot = true; // orphan secondary
        }
        if (free_slot)
        {
            run_slots[run++] = addr;
            if (run == need)
            {
                for (u32 i = 0; i < need; ++i)
                    out_slots[i] = run_slots[i];
                return true;
            }
        }
        else
        {
            run = 0;
        }
        (void)CursorAdvance(&cur);
    }

    if (cur.io_error || cur.hit_cycle_or_cap)
        return false;

    const u64 slots_per_cluster = static_cast<u64>(cur.spc) * cur.slots_per_sector;
    const u64 cb = ClusterBytes(v);
    if (slots_per_cluster == 0 || cb == 0)
        return false;
    const u32 shortfall = need - run;
    const u64 grow64 = (static_cast<u64>(shortfall) + slots_per_cluster - 1u) / slots_per_cluster;
    if (grow64 == 0 || grow64 > cur.vol_max_clusters)
        return false;
    if (static_cast<u64>(cur.clusters_visited) + grow64 > cur.vol_max_clusters)
        return false;

    u32 link_tail = cur.last_valid_cluster;
    if (dir->spec.no_fat_chain)
    {
        // Only subdirectories can have NoFatChain=1; require spec-compliant
        // cluster-aligned DataLength == ValidDataLength before converting.
        if (dir->is_root || !dir->spec.has_length_limit || dir->spec.data_length == 0 ||
            (dir->spec.data_length % cb) != 0 || dir->spec.valid_data_length != dir->spec.data_length)
        {
            return false;
        }
        const u64 old_clusters64 = dir->spec.data_length / cb;
        if (old_clusters64 != static_cast<u64>(cur.clusters_visited) || old_clusters64 == 0 ||
            old_clusters64 > cur.vol_max_clusters)
        {
            return false;
        }
        const u32 old_clusters = static_cast<u32>(old_clusters64);
        link_tail = dir->spec.first_cluster + old_clusters - 1u;

        if (!MaterializeContiguousChain(v, bm, dir->spec.first_cluster, old_clusters))
            return false;

        u32 new_first = dir->spec.first_cluster;
        u32 new_last = link_tail;
        u32 first_new = 0;
        if (!GrowChain(v, bm, dir->spec.first_cluster, link_tail, static_cast<u32>(grow64), &new_first, &new_last,
                       &first_new))
        {
            ClearFatRange(v, dir->spec.first_cluster, old_clusters);
            return false;
        }
        if (first_new >= kExfatBadCluster || !IsValidCluster(v, first_new))
        {
            ClearFatRange(v, dir->spec.first_cluster, old_clusters);
            return false;
        }

        const u64 new_dir_size = (old_clusters64 + grow64) * cb;
        bool patch_issued = false;
        if (!PatchStreamSize(v, dir->parent_loc, dir->spec.first_cluster, new_dir_size, new_dir_size, &patch_issued))
        {
            // Unissued: the stream still says NoFatChain, nothing names the
            // new clusters. Issued: it may say otherwise - leak everything.
            if (patch_issued)
            {
                MarkVolumeDirty(v, "dir growth: stream entry write failed; new clusters leaked");
                return false;
            }
            (void)FreeChain(v, bm, first_new);
            ClearFatRange(v, dir->spec.first_cluster, old_clusters);
            return false;
        }

        dir->spec.no_fat_chain = false;
        dir->spec.data_length = new_dir_size;
        dir->spec.valid_data_length = new_dir_size;
    }
    else
    {
        // The chain must end cleanly where the walk above did, and own its clusters.
        ChainEnd end{};
        if (!FindChainEnd(v, bm, dir->spec.first_cluster, 0, kMaxChainClusters, &end) || end.last != link_tail)
            return false;

        u32 new_first = dir->spec.first_cluster;
        u32 new_last = link_tail;
        u32 first_new = 0;
        if (!GrowChain(v, bm, dir->spec.first_cluster, link_tail, static_cast<u32>(grow64), &new_first, &new_last,
                       &first_new))
            return false;

        if (!dir->is_root)
        {
            if (first_new >= kExfatBadCluster || !IsValidCluster(v, first_new))
            {
                return false;
            }
            const u64 new_dir_size = (static_cast<u64>(cur.clusters_visited) + grow64) * cb;
            bool patch_issued = false;
            if (!PatchStreamSize(v, dir->parent_loc, dir->spec.first_cluster, new_dir_size, new_dir_size,
                                 &patch_issued))
            {
                // The link was durable (GrowChain): cut it durably before
                // the new clusters become free again; else (or when the size
                // write was issued and may have landed) leak them.
                if (!patch_issued && WriteFatEntry(v, link_tail, kExfatEoc) && FlushOk(v))
                    (void)FreeChain(v, bm, first_new);
                else
                    MarkVolumeDirty(v, "dir growth: stream entry write failed; new clusters leaked");
                return false;
            }
            dir->spec.data_length = new_dir_size;
            dir->spec.valid_data_length = new_dir_size;
        }
    }

    if (out_grew != nullptr)
        *out_grew = true;

    // Collect the remaining `shortfall` slot addresses from the freshly
    // allocated, zero-initialized directory clusters.
    u32 walk_cluster = link_tail;
    while (run < need)
    {
        u32 next_c = 0;
        if (!ReadFatEntry(v, walk_cluster, &next_c) || next_c >= kExfatBadCluster || !IsValidCluster(v, next_c))
            return false;
        walk_cluster = next_c;
        const u64 base = ClusterToLba(v, walk_cluster);
        for (u32 sec = 0; sec < cur.spc && run < need; ++sec)
        {
            for (u32 s = 0; s < cur.slots_per_sector && run < need; ++s)
            {
                run_slots[run++] = DirSlotAddr{base + sec, s * 32u};
            }
        }
    }

    for (u32 i = 0; i < need; ++i)
        out_slots[i] = run_slots[i];
    return true;
}

// Plant a fresh File (0x85) + Stream-Extension (0xC0) + FileName (0xC1)*
// dirent set across `slots[0..total_slots-1]` (may span multiple sectors and
// non-contiguous clusters). Sets attr, first_cluster, size, NameHash, and
// SetChecksum per exFAT spec §6.3.3.
// `primary_issued` (optional) reports whether a failing call issued the
// primary (0x85) slot write, the one that makes the set live: then the set
// may be on the media and `first_cluster` must be treated as published.
bool PlantDirentSet(const Volume& v, const DirSlotAddr* slots, u32 total_slots, const u16* units, u32 name_units,
                    u8 attr, u32 first_cluster, u64 size, bool* primary_issued = nullptr)
{
    if (primary_issued != nullptr)
        *primary_issued = false;
    const u32 expected = ExfatDirentSetSlotCount(name_units);
    if (expected == 0 || expected != total_slots || total_slots > kMaxDirentSetSlots)
        return false;
    const u32 name_entries = (name_units + 14u) / 15u;
    const u32 secondary = 1u + name_entries;

    // Slots of the set that hold the end-of-directory marker (0x00) become
    // unused-but-not-EOD entries (0x05, a deleted File entry) FIRST, durably:
    // otherwise any real entry reaching the media while an earlier slot still
    // said EOD would leave an in-use entry behind the terminator, which
    // FindFreeSlotsInDir refuses (every later create in the directory would
    // fail). One sector: later writes to it carry the stamps (sector
    // atomicity orders them). Several sectors: a flush (and another before
    // the primary, below).
    if (!ReadDirentSlots(v, slots, g_set_scratch, total_slots))
        return false;
    bool stamped = false;
    bool one_sector = true;
    for (u32 i = 0; i < total_slots; ++i)
    {
        one_sector = one_sector && slots[i].lba == slots[0].lba;
        u8* e = g_set_scratch + static_cast<u64>(i) * 32u;
        if (e[0] == kDirEntryEndOfDir)
        {
            ByteZero(e, 32u);
            e[0] = kDirEntryFile & 0x7Fu;
            stamped = true;
        }
    }
    if (stamped && (!WriteDirentSlots(v, slots, g_set_scratch, total_slots) || (!one_sector && !FlushOk(v))))
        return false;

    ByteZero(g_set_scratch, static_cast<u64>(total_slots) * 32u);

    // File entry (0x85).
    g_set_scratch[0] = kDirEntryFile;
    g_set_scratch[1] = static_cast<u8>(secondary);
    g_set_scratch[4] = attr; // FileAttributes (FAT-style byte)

    // Stream-Extension entry (0xC0).
    u8* stream = g_set_scratch + 32u;
    stream[0] = kDirEntryStreamExt;
    stream[1] = kStreamFlagAllocPossible; // chained (NoFatChain clear)
    stream[3] = static_cast<u8>(name_units);
    StoreLe16(stream + 0x04, ExfatComputeNameHash(units, name_units, v.upcase_table));
    StoreLe64(stream + 0x08, size);
    StoreLe32(stream + 0x14, first_cluster);
    StoreLe64(stream + 0x18, size);
    if (size == 0)
    {
        stream[1] = 0; // no allocation for a zero-length file
        StoreLe32(stream + 0x14, 0);
    }

    // FileName entries (0xC1).
    u32 written = 0;
    for (u32 e = 0; e < name_entries; ++e)
    {
        u8* fn = g_set_scratch + (2u + e) * 32u;
        fn[0] = kDirEntryFileName;
        for (u32 u = 0; u < 15u && written < name_units; ++u, ++written)
            StoreLe16(fn + 2u + u * 2u, units[written]);
    }

    // SetChecksum last (over the finished set, skipping File[2..3]).
    StoreLe16(g_set_scratch + 0x02, ExfatComputeSetChecksum(g_set_scratch, total_slots));
    // Write secondary slots (1..total_slots-1) BEFORE committing primary slot 0
    // (0x85 File entry) so a mid-write I/O failure never leaves a live partial
    // or dangling dirent visible to readers.
    // The primary makes the set live: on several sectors, every secondary
    // must be durable before it (one sector: the primary's write carries them).
    if (!WriteDirentSlots(v, slots + 1u, g_set_scratch + 32u, total_slots - 1u) || (!one_sector && !FlushOk(v)))
        return false;
    if (primary_issued != nullptr)
        *primary_issued = true;
    return WriteDirentSlots(v, slots, g_set_scratch, 1u);
}

// Shared implementation helpers for creating, appending, and truncating regular
// files in an already-resolved directory or dirent location (caller holds
// ExfatGuard and has checked ownership + writability).
i64 CreateFileInDir(Volume* v, DirTarget* parent, const char* name, const void* buf, u64 len)
{
    u16 units[kMaxNameUnits];
    const u32 name_units = NameToUtf16(name, units, kMaxNameUnits);
    const u32 total_slots = ExfatDirentSetSlotCount(name_units);
    if (total_slots == 0)
        return -1;

    SlotLoc existing{};
    if ((parent->is_root && ExfatFindInRoot(v, name) != nullptr) ||
        FindDirentSetInDir(*v, parent->spec, name, &existing))
    {
        return -1; // duplicate
    }

    BitmapInfo bm{};
    if (!FindAllocationBitmap(*v, &bm))
        return -1;

    u32 first_cluster = 0;
    if (len > 0)
    {
        const u64 cb = ClusterBytes(*v);
        u64 checked_len = 0;
        u32 need = 0;
        if (!ExfatCheckedGrowthClusters(0, len, cb, v->cluster_count, &checked_len, &need))
            return -1;
        u32 gf = 0;
        u32 gl = 0;
        if (!GrowChain(*v, bm, 0, 0, need, &gf, &gl))
            return -1;
        first_cluster = gf;
    }

    DirSlotAddr slot_addrs[kMaxDirentSetSlots];
    bool grew = false;
    if (!FindFreeSlotsInDir(*v, bm, parent, total_slots, slot_addrs, &grew))
    {
        if (first_cluster >= 2u)
            (void)FreeChain(*v, bm, first_cluster);
        return -1;
    }

    // Write file payload clusters BEFORE planting the dirent set so a mid-write
    // I/O failure never leaves a live dangling dirent pointing at uninitialized
    // data.
    if (len > 0)
    {
        DirEntry tmp{};
        tmp.first_cluster = first_cluster;
        tmp.size_bytes = len;
        const i64 w = WriteSpanLocked(v, &tmp, 0, buf, len);
        if (w < 0 || static_cast<u64>(w) != len)
        {
            (void)FreeChain(*v, bm, first_cluster);
            if (grew && (parent->is_root || parent->parent_is_root))
                RefreshRootSnapshot(*v);
            return -1;
        }
    }

    // The payload is durable before the dirent set publishes it (the
    // clusters' bitmap bits and FAT marks already are: GrowChain flushed).
    bool primary_issued = false;
    if ((len > 0 && !FlushOk(*v)) || !PlantDirentSet(*v, slot_addrs, total_slots, units, name_units, kAttrArchive,
                                                     first_cluster, len, &primary_issued))
    {
        // A failed primary write may still reach the media: then the set may
        // name the chain - leak it rather than free it under a live record.
        if (first_cluster >= 2u && primary_issued)
            MarkVolumeDirty(*v, "create: dirent write failed; clusters leaked");
        else if (first_cluster >= 2u)
            (void)FreeChain(*v, bm, first_cluster);
        if (grew && (parent->is_root || parent->parent_is_root))
            RefreshRootSnapshot(*v);
        return -1;
    }

    TrailingFlush(*v);
    if (parent->is_root || (grew && parent->parent_is_root))
        RefreshRootSnapshot(*v);
    return static_cast<i64>(len);
}

// Undo a growth that nothing published (the stream entry write was never
// issued): cut the link from the old tail durably before the added clusters
// are freed (a failed cut leaks them), and drop a just-materialized FAT run
// (the stream still says NoFatChain, so nothing reads it).
void UndoUnpublishedGrowth(const Volume& v, const BitmapInfo& bm, u32 last, u32 first_added, u32 materialized_first,
                           u32 materialized_clusters)
{
    if (first_added >= 2u)
    {
        if (last == 0 || (WriteFatEntry(v, last, kExfatEoc) && FlushOk(v)))
            (void)FreeChain(v, bm, first_added);
        else
            MarkVolumeDirty(v, "growth undo: chain cut failed; new clusters leaked");
    }
    if (materialized_clusters != 0)
        ClearFatRange(v, materialized_first, materialized_clusters);
}

// How much of the file was ever written. The bytes from here to size_bytes
// read as zeros; the clusters under them hold old disk contents.
u64 ValidLength(const SlotLoc& loc)
{
    return loc.valid_data_len < loc.size_bytes ? loc.valid_data_len : loc.size_bytes;
}

// Publish a grown file: everything [old_size, new_size) exposes is already
// written; make it (and every chain change) durable, then patch the stream
// entry. Unpublished failures roll the growth back; a failed stream write
// that may have landed leaks instead. Returns false on any failure.
bool PublishGrowth(Volume* v, const BitmapInfo& bm, const SlotLoc& loc, bool parent_is_root, bool data_ok, u32 first,
                   u64 new_size, u64 valid, u32 last, u32 first_added, u32 materialized_clusters)
{
    bool patch_issued = false;
    if (data_ok && FlushOk(*v) && PatchStreamSize(*v, loc, first, new_size, valid, &patch_issued))
        return true;
    if (patch_issued)
        MarkVolumeDirty(*v, "growth: stream entry write failed; new clusters leaked");
    else
        UndoUnpublishedGrowth(*v, bm, last, first_added, loc.first_cluster, materialized_clusters);
    if (parent_is_root)
        RefreshRootSnapshot(*v);
    return false;
}

// Clusters of the chain that lie behind `size` (a power cut in the middle of a
// shrink leaves them), at most `wanted`: growth takes them before new ones.
u32 SpareClusters(const ChainEnd& end, u64 size, u64 cb, u32 wanted)
{
    const u64 used = size == 0 ? 0u : (size - 1u) / cb + 1u;
    const u64 spare = end.clusters > used ? end.clusters - used : 0u;
    return spare < wanted ? static_cast<u32>(spare) : wanted;
}

i64 AppendToLoc(Volume* v, const SlotLoc& loc, bool parent_is_root, const void* buf, u64 len)
{
    if ((loc.attributes & kAttrDirectory) != 0)
        return -1;
    if (len == 0)
        return 0;

    BitmapInfo bm{};
    if (!FindAllocationBitmap(*v, &bm))
        return -1;

    const u64 cb = ClusterBytes(*v);
    const u64 old_size = loc.size_bytes;
    u64 new_size = 0;
    u32 add = 0;
    if (!ExfatCheckedGrowthClusters(old_size, len, cb, v->cluster_count, &new_size, &add))
        return -1;

    u32 first = loc.first_cluster;
    ChainEnd end{};
    bool materialized = false;
    u32 materialized_clusters = 0;

    if (first >= 2u)
    {
        if (loc.no_fat_chain)
        {
            if (old_size == 0 || cb == 0)
                return -1;
            const u64 old_clusters64 = ((old_size - 1u) / cb) + 1u;
            if (old_clusters64 == 0 || old_clusters64 > kMaxChainClusters)
                return -1;
            materialized_clusters = static_cast<u32>(old_clusters64);
            if (!MaterializeContiguousChain(*v, bm, first, materialized_clusters))
                return -1;
            materialized = true;
            end = {first + materialized_clusters - 1u, materialized_clusters};
        }
        else if (!FindChainEnd(*v, bm, first, old_size, kMaxChainClusters, &end))
        {
            return -1;
        }
    }
    else if (old_size != 0)
    {
        return -1; // a size without any cluster
    }
    add -= SpareClusters(end, old_size, cb, add);

    u32 first_added = 0;
    if (add > 0)
    {
        u32 new_first = first;
        u32 new_last = end.last;
        if (!GrowChain(*v, bm, first, end.last, add, &new_first, &new_last, &first_added))
        {
            if (materialized)
                ClearFatRange(*v, first, materialized_clusters);
            return -1;
        }
        first = new_first;
    }

    // Durable order: write the appended bytes through the chain (the span
    // writer is bounded by this local entry's new size, not the on-disk
    // one), flush, and only then publish the new size - a crash
    // shows the old file or the whole new one, never stale bytes in
    // [old_size, new_size). A materialized chain is covered by that flush
    // too, before the stream entry drops NoFatChain. The new valid length
    // covers an old unwritten tail as well, so that is zeroed on disk first.
    DirEntry tmp{};
    tmp.first_cluster = first;
    tmp.size_bytes = new_size;
    const u64 gap = old_size - ValidLength(loc);
    const bool data_ok = WriteSpanLocked(v, &tmp, old_size - gap, nullptr, gap) == static_cast<i64>(gap) &&
                         WriteSpanLocked(v, &tmp, old_size, buf, len) == static_cast<i64>(len);
    if (!PublishGrowth(v, bm, loc, parent_is_root, data_ok, first, new_size, new_size, end.last, first_added,
                       materialized ? materialized_clusters : 0u))
        return -1;
    TrailingFlush(*v);
    if (parent_is_root)
        RefreshRootSnapshot(*v);
    return static_cast<i64>(len);
}

i64 TruncateLoc(Volume* v, const SlotLoc& loc, bool parent_is_root, u64 new_size)
{
    if ((loc.attributes & kAttrDirectory) != 0)
        return -1;
    const u64 cur = loc.size_bytes;
    if (new_size == cur)
        return static_cast<i64>(cur);

    BitmapInfo bm{};
    if (!FindAllocationBitmap(*v, &bm))
        return -1;
    const u64 cb = ClusterBytes(*v);
    if (cb == 0)
        return -1;

    bool materialized = false;
    u32 materialized_clusters = 0;
    if (loc.no_fat_chain && cur > 0 && loc.first_cluster >= 2u)
    {
        const u64 old_clusters64 = ((cur - 1u) / cb) + 1u;
        if (old_clusters64 == 0 || old_clusters64 > kMaxChainClusters)
            return -1;
        materialized_clusters = static_cast<u32>(old_clusters64);
        if (!MaterializeContiguousChain(*v, bm, loc.first_cluster, materialized_clusters))
            return -1;
        materialized = true;
    }

    if (new_size > cur)
    {
        u64 checked_new_size = 0;
        u32 add = 0;
        if (!ExfatCheckedGrowthClusters(cur, new_size - cur, cb, v->cluster_count, &checked_new_size, &add))
        {
            if (materialized)
                ClearFatRange(*v, loc.first_cluster, materialized_clusters);
            return -1;
        }
        u32 first = loc.first_cluster;
        ChainEnd end{};
        if (first >= 2u ? !FindChainEnd(*v, bm, first, cur, kMaxChainClusters, &end) : cur != 0)
        {
            if (materialized)
                ClearFatRange(*v, loc.first_cluster, materialized_clusters);
            return -1;
        }
        add -= SpareClusters(end, cur, cb, add);
        u32 first_added = 0;
        if (add > 0)
        {
            u32 nf = first;
            u32 nl = end.last;
            if (!GrowChain(*v, bm, first, end.last, add, &nf, &nl, &first_added))
            {
                if (materialized)
                    ClearFatRange(*v, loc.first_cluster, materialized_clusters);
                return -1;
            }
            first = nf;
        }
        // Zero what the new size exposes of the old chain: the slack of the
        // last cluster and any clusters behind the size (GrowChain zeroed the
        // added ones), BEFORE publishing the
        // size, so a crash never shows stale bytes past the old end. A file
        // with an unwritten tail keeps its valid length instead: everything
        // past it already reads as zeros.
        const bool fully_written = ValidLength(loc) == cur;
        bool zero_ok = true;
        if (fully_written && end.clusters != 0)
        {
            DirEntry tmp{};
            tmp.first_cluster = first;
            tmp.size_bytes = new_size;
            const u64 tail_slack = static_cast<u64>(end.clusters) * cb - cur;
            const u64 growth = new_size - cur;
            const u64 gap = tail_slack < growth ? tail_slack : growth;
            zero_ok = WriteSpanLocked(v, &tmp, cur, nullptr, gap) == static_cast<i64>(gap);
        }
        if (!PublishGrowth(v, bm, loc, parent_is_root, zero_ok, first, new_size,
                           fully_written ? new_size : ValidLength(loc), end.last, first_added,
                           materialized ? materialized_clusters : 0u))
            return -1;
        TrailingFlush(*v);
        if (parent_is_root)
            RefreshRootSnapshot(*v);
        return static_cast<i64>(new_size);
    }

    // Shrink, in durable order (a write cache may persist any subset of the
    // writes between two flushes): (F if the chain was just materialized) ->
    // W stream extension (new size / first cluster) -> F -> W FAT[last kept]
    // = EOC -> F -> free the tail (FAT + bitmap) -> F. new_size == 0 has no
    // cut. Each flush orders a release behind the removal of the last
    // reference to the released clusters, so a crash anywhere leaves the old
    // file, the new file, or the new file plus leaked clusters - never a
    // stream entry over (or a size past) clusters the bitmap calls free,
    // which a later allocation hands to another file (a cross-link).
    const u64 keep_clusters = (new_size == 0) ? 0ULL : (((new_size - 1ULL) / cb) + 1ULL);
    if (keep_clusters > kMaxChainClusters)
    {
        if (materialized)
            ClearFatRange(*v, loc.first_cluster, materialized_clusters);
        return -1;
    }
    u32 new_first = loc.first_cluster;
    u32 last_kept = 0;
    if (keep_clusters == 0)
    {
        new_first = 0;
    }
    else
    {
        // Also the part to be cut off: a tail that leads back into the kept
        // part would free clusters the file still has.
        ChainEnd end{};
        if (!FindChainEnd(*v, bm, loc.first_cluster, new_size, v->cluster_count, &end))
        {
            if (materialized)
                ClearFatRange(*v, loc.first_cluster, materialized_clusters);
            return -1;
        }
        u32 cluster = loc.first_cluster;
        for (u64 i = 1u; i < keep_clusters; ++i)
        {
            u32 next = 0;
            if (!ReadFatEntry(*v, cluster, &next) || next >= kExfatBadCluster || !IsValidCluster(*v, next))
                return -1;
            cluster = next;
        }
        last_kept = cluster;
    }
    // A materialized chain becomes the file's only chain description once
    // the stream entry drops NoFatChain: it must be durable first.
    const bool flushed_chain = !materialized || FlushOk(*v);
    bool patch_issued = false;
    const u64 new_valid = ValidLength(loc) < new_size ? ValidLength(loc) : new_size;
    if (!flushed_chain || !PatchStreamSize(*v, loc, new_first, new_size, new_valid, &patch_issued))
    {
        // Nothing released yet. Unissued: a materialized chain is
        // unreferenced again (the stream still says NoFatChain), so drop it.
        // Issued: the stream may now rely on that chain - keep it.
        if (materialized && !patch_issued)
            ClearFatRange(*v, loc.first_cluster, materialized_clusters);
        if (parent_is_root)
            RefreshRootSnapshot(*v);
        return -1;
    }
    // From here on a failed flush only leaks: stop before any release.
    if (!FlushOk(*v))
    {
        MarkVolumeDirty(*v, "truncate: flush failed after the size update; tail clusters leaked");
    }
    else if (keep_clusters == 0)
    {
        if (loc.first_cluster >= 2u)
            (void)FreeChain(*v, bm, loc.first_cluster); // failure = leak only
    }
    else
    {
        u32 tail = 0;
        if (ReadFatEntry(*v, last_kept, &tail) && tail < kExfatBadCluster && IsValidCluster(*v, tail) &&
            WriteFatEntry(*v, last_kept, kExfatEoc))
        {
            if (FlushOk(*v))
                (void)FreeChain(*v, bm, tail); // failure = leak only
            else
                MarkVolumeDirty(*v, "truncate: flush failed after the chain cut; tail clusters leaked");
        }
    }
    TrailingFlush(*v);
    if (parent_is_root)
        RefreshRootSnapshot(*v);
    return static_cast<i64>(new_size);
}

// Shared VBR read + Rust parse + geometry cross-check for both ExfatProbe
// and ExfatMountForeignReadOnly. Caller holds ExfatGuard.
::duetos::core::Result<void> ParseAndValidateVbr(u32 block_handle, Volume& v)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (block_handle >= drivers::storage::BlockDeviceCount())
        return Err{ErrorCode::InvalidArgument};
    // Sampled before the sector size: if the device is swapped in between, the
    // reads below fail instead of mixing two disks.
    const u32 generation = drivers::storage::BlockDeviceGeneration(block_handle);
    if (generation == 0u)
        return Err{ErrorCode::NotFound};
    const u32 sector_size = drivers::storage::BlockDeviceSectorSize(block_handle);
    const u64 device_sectors = drivers::storage::BlockDeviceSectorCount(block_handle);
    if (sector_size < 512u || sector_size > sizeof(g_write_scratch) || (sector_size & 3u) != 0u || device_sectors < 24u)
        return Err{ErrorCode::NotFound};
    const i32 rc =
        drivers::storage::BlockDeviceReadForGeneration(block_handle, generation, kBootSectorLba, 1, g_write_scratch);
    if (rc < 0)
        return Err{ErrorCode::IoError};

    DuetosExfatBootSector bs{};
    if (!duetos_exfat_parse_boot_sector(g_write_scratch, sector_size, &bs))
        return Err{ErrorCode::NotFound};
    if (bs.ok == 0)
        return Err{ErrorCode::NotFound};

    DuetosExfatGeometry geom{};
    if (!duetos_exfat_derive_geometry(&bs, &geom) || geom.ok == 0)
        return Err{ErrorCode::Corrupt};

    if (bs.bytes_per_sector_shift < 9 || bs.bytes_per_sector_shift > 12 ||
        !ExfatValidateProbeSectorSize(1u << bs.bytes_per_sector_shift, sector_size, 4096u))
        return Err{ErrorCode::Corrupt};

    if (bs.volume_length > device_sectors || bs.volume_length < 24u)
        return Err{ErrorCode::Corrupt};

    // Verify Main Boot Region checksum across sectors 0..=10 against sector 11
    // (Microsoft exFAT spec sec. 3.4).
    u32 boot_sum = duetos_exfat_boot_checksum_step(0u, 0u, g_write_scratch, sector_size);
    for (u32 sec = 1u; sec < 11u; ++sec)
    {
        if (drivers::storage::BlockDeviceReadForGeneration(block_handle, generation, kBootSectorLba + sec, 1,
                                                           g_write_scratch) < 0)
            return Err{ErrorCode::IoError};
        boot_sum = duetos_exfat_boot_checksum_step(boot_sum, sec, g_write_scratch, sector_size);
    }
    if (drivers::storage::BlockDeviceReadForGeneration(block_handle, generation, kBootSectorLba + 11u, 1,
                                                       g_write_scratch) < 0)
        return Err{ErrorCode::IoError};
    for (u32 off = 0; off < sector_size; off += 4u)
    {
        if (LoadLe32(g_write_scratch + off) != boot_sum)
            return Err{ErrorCode::Corrupt};
    }

    DropFatCaches();
    if (block_handle < drivers::storage::kBlockMaxDevices)
        g_alloc_hint[block_handle] = 0;
    ByteZero(&v, sizeof(v));
    v.block_handle = block_handle;
    v.block_generation = generation;
    v.partition_offset_bytes = bs.partition_offset;
    v.volume_length_sectors = bs.volume_length;
    v.fat_offset_sectors = bs.fat_offset;
    v.fat_length_sectors = bs.fat_length;
    v.cluster_heap_offset_sectors = bs.cluster_heap_offset;
    v.cluster_count = bs.cluster_count;
    v.first_cluster_of_root = bs.root_dir_first_cluster;
    v.volume_serial = bs.volume_serial;
    v.bytes_per_sector_shift = bs.bytes_per_sector_shift;
    v.sectors_per_cluster_shift = bs.sectors_per_cluster_shift;
    v.number_of_fats = bs.number_of_fats;
    v.read_only = false;
    v.upcase_table = nullptr;
    return {};
}

} // namespace

// =====================================================================
// Public probe + registry API.
// =====================================================================

bool ExfatVolumeIsDuetOsOwned(const Volume* v)
{
    if (v == nullptr)
        return false;
    return v->volume_serial == kDuetOsVolumeSerial;
}

bool ExfatVolumeIsReadOnly(const Volume* v)
{
    if (v == nullptr)
        return true;
    return v->read_only;
}

::duetos::core::Result<u32> ExfatProbe(u32 block_handle)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    ExfatGuard guard;
    const u32 slot = FindFreeVolumeSlot(/*min_slot=*/0);
    if (slot >= kMaxVolumes)
        return Err{ErrorCode::BadState};

    Volume& v = g_volumes[slot];
    auto vbr_ok = ParseAndValidateVbr(block_handle, v);
    if (!vbr_ok)
    {
        ByteZero(&v, sizeof(v));
        return Err{vbr_ok.error()};
    }

    // Adoption gate: DuetOS only auto-adopts exFAT volumes it owns. A
    // foreign exFAT volume (Windows/macOS SD card, USB stick) is logged
    // and NOT auto-adopted at boot — callers that want read-only interop
    // opt in explicitly via ExfatMountForeignReadOnly /
    // VfsMountForeignExfatReadOnly.
    if (!ExfatVolumeIsDuetOsOwned(&v))
    {
        arch::SerialWrite("[exfat] foreign exFAT volume (no DuetOS marker) — not adopting; handle=");
        arch::SerialWriteHex(block_handle);
        arch::SerialWrite(" volume_serial=");
        arch::SerialWriteHex(v.volume_serial);
        arch::SerialWrite("\n");
        ByteZero(&v, sizeof(v));
        return Err{ErrorCode::NotFound};
    }

    arch::SerialWrite("[exfat] probe OK handle=");
    arch::SerialWriteHex(block_handle);
    arch::SerialWrite(" bps_shift=");
    arch::SerialWriteHex(v.bytes_per_sector_shift);
    arch::SerialWrite(" spc_shift=");
    arch::SerialWriteHex(v.sectors_per_cluster_shift);
    arch::SerialWrite(" cluster_count=");
    arch::SerialWriteHex(v.cluster_count);
    arch::SerialWrite(" root_cluster=");
    arch::SerialWriteHex(v.first_cluster_of_root);
    arch::SerialWrite("\n");

    if (LoadUpcaseTable(v, &g_upcase_tables[slot]))
    {
        v.upcase_table = &g_upcase_tables[slot];
    }
    else
    {
        v.upcase_table = nullptr;
    }

    WalkRootDir(v);
    StoreVolumeEpoch(slot, NextObjectGeneration());
    if (v.block_handle < drivers::storage::kBlockMaxDevices)
        g_no_flush_warned[v.block_handle] = false;
    g_volume_used[slot] = true;
    RecomputeVolumeHighWater();

    // Register the adopted (DuetOS-owned) exFAT volume's partition with
    // the block-layer write chokepoint so its bounded writes are allowed
    // under ownedwrite=advisory|deny. Only volumes that passed the
    // ExfatVolumeIsDuetOsOwned gate above reach here.
    (void)drivers::storage::BlockOwnedRegionAddForGeneration(block_handle, v.block_generation, 0,
                                                             v.volume_length_sectors, "exfat-owned");

    return slot;
}

bool ExfatMountForeignReadOnly(u32 block_handle, u32* out_index, u64* out_epoch)
{
    KLOG_TRACE_SCOPE("fs/exfat", "ExfatMountForeignReadOnly");
    ExfatGuard guard;

    // Idempotent reuse if this device is already mounted read-only at an
    // interop slot (>= 1). A volume of the disk that was on the handle before
    // is not reused; it keeps its slot until it is unmounted.
    const u32 live_generation = drivers::storage::BlockDeviceGeneration(block_handle);
    for (u32 i = 1u; i < kMaxVolumes; ++i)
    {
        if (g_volume_used[i] && g_volumes[i].block_handle == block_handle &&
            g_volumes[i].block_generation == live_generation && g_volumes[i].read_only)
        {
            if (out_index != nullptr)
                *out_index = i;
            if (out_epoch != nullptr)
                *out_epoch = LoadVolumeEpoch(i);
            ++g_volume_claims[i];
            return true;
        }
    }

    // Foreign interop mounts ALWAYS land at slot >= 1 (NEVER slot 0),
    // mirroring fat32::Fat32MountForeignReadOnly.
    const u32 slot = FindFreeVolumeSlot(/*min_slot=*/1);
    if (slot >= kMaxVolumes)
    {
        return false;
    }

    Volume& v = g_volumes[slot];
    auto vbr_ok = ParseAndValidateVbr(block_handle, v);
    if (!vbr_ok)
    {
        ByteZero(&v, sizeof(v));
        return false;
    }
    v.read_only = true;

    if (LoadUpcaseTable(v, &g_upcase_tables[slot]))
    {
        v.upcase_table = &g_upcase_tables[slot];
    }
    else
    {
        v.upcase_table = nullptr;
    }

    WalkRootDir(v);
    StoreVolumeEpoch(slot, NextObjectGeneration());
    if (v.block_handle < drivers::storage::kBlockMaxDevices)
        g_no_flush_warned[v.block_handle] = false;
    g_volume_used[slot] = true;
    RecomputeVolumeHighWater();
    g_volume_claims[slot] = 1u;
    if (out_index != nullptr)
        *out_index = slot;
    if (out_epoch != nullptr)
        *out_epoch = LoadVolumeEpoch(slot);

    // Deliberately NEVER call BlockOwnedRegionAdd: the volume is foreign and
    // strictly read-only, so both Volume::read_only and the block-layer
    // owned-write chokepoint refuse any mutation.
    arch::SerialWrite("[exfat] foreign exFAT volume mounted READ-ONLY: handle=");
    arch::SerialWriteHex(block_handle);
    arch::SerialWrite(" slot=");
    arch::SerialWriteHex(slot);
    arch::SerialWrite(" volume_serial=");
    arch::SerialWriteHex(v.volume_serial);
    arch::SerialWrite("\n");
    return true;
}

namespace
{

// Caller holds ExfatGuard and has checked that slot `i` is used.
void ForgetUsedSlotLocked(u32 i)
{
    DropFatCaches();
    g_volume_used[i] = false;
    StoreVolumeEpoch(i, 0);
    ByteZero(&g_volumes[i], sizeof(g_volumes[i]));
    ByteZero(&g_upcase_tables[i], sizeof(g_upcase_tables[i]));
    RecomputeVolumeHighWater();
}

} // namespace

bool ExfatForgetVolume(u32 block_handle)
{
    ExfatGuard guard;
    for (u32 i = 0; i < kMaxVolumes; ++i)
    {
        if (g_volume_used[i] && g_volumes[i].block_handle == block_handle)
        {
            ForgetUsedSlotLocked(i);
            return true;
        }
    }
    return false;
}

bool ExfatReleaseForeignVolume(u32 index, u64 epoch)
{
    // Foreign mounts are read-only and never in slot 0 (see Fat32ReleaseForeignVolume).
    if (index == 0 || index >= kMaxVolumes || epoch == 0)
        return false;
    ExfatGuard guard;
    if (!g_volume_used[index] || !g_volumes[index].read_only || LoadVolumeEpoch(index) != epoch ||
        g_volume_claims[index] == 0u)
        return false;
    if (--g_volume_claims[index] == 0u)
        ForgetUsedSlotLocked(index);
    return true;
}

u32 ExfatVolumeCount()
{
    ExfatGuard guard;
    return g_volume_count;
}

const Volume* ExfatVolumeByIndex(u32 index)
{
    ExfatGuard guard;
    if (index >= kMaxVolumes || !g_volume_used[index])
        return nullptr;
    return &g_volumes[index];
}

bool ExfatVolumeInfo(u32 index, u64 expected_epoch, VolumeInfo* out)
{
    if (index >= kMaxVolumes || out == nullptr)
        return false;
    ExfatGuard guard;
    const u64 epoch = LoadVolumeEpoch(index);
    if (!g_volume_used[index] || epoch == 0u || (expected_epoch != 0u && epoch != expected_epoch))
        return false;
    const Volume& v = g_volumes[index];
    *out = VolumeInfo{epoch, v.block_handle, v.block_generation, v.first_cluster_of_root, v.read_only};
    return true;
}

u64 ExfatVolumeEpoch(u32 index)
{
    if (index >= kMaxVolumes)
        return 0;
    return LoadVolumeEpoch(index);
}

void ExfatScanAll()
{
    KLOG_TRACE_SCOPE("fs/exfat", "ExfatScanAll");
    const u32 n = drivers::storage::BlockDeviceCount();
    for (u32 i = 0; i < n; ++i)
    {
        auto r = ExfatProbe(i);
        if (!r && r.error() != ::duetos::core::ErrorCode::NotFound)
        {
            arch::SerialWrite("[exfat] handle=");
            arch::SerialWriteHex(i);
            arch::SerialWrite(" probe error=");
            arch::SerialWrite(::duetos::core::ErrorCodeName(r.error()));
            arch::SerialWrite("\n");
        }
    }
    core::LogWithValue(core::LogLevel::Info, "fs/exfat", "exFAT volumes found", ExfatVolumeCount());
}

#if defined(DUETOS_HOST_TEST)
void ExfatResetRegistry()
{
    ExfatGuard guard;
    DropFatCaches();
    ByteZero(g_volumes, sizeof(g_volumes));
    ByteZero(g_volume_used, sizeof(g_volume_used));
    ByteZero(g_upcase_tables, sizeof(g_upcase_tables));
    for (u32 i = 0; i < kMaxVolumes; ++i)
        StoreVolumeEpoch(i, 0);
    g_volume_count = 0;
}
#endif

// =====================================================================
// Public read / write API.
// =====================================================================

const DirEntry* ExfatFindInRoot(const Volume* v, const char* name)
{
    if (v == nullptr || name == nullptr)
        return nullptr;
    for (u32 i = 0; i < v->root_entry_count; ++i)
    {
        if (NameEqualCI(v->root_entries[i].name, name))
            return &v->root_entries[i];
    }
    return nullptr;
}

bool ExfatLookupRootEntry(u32 index, const char* name, DirEntry* out)
{
    if (name == nullptr || out == nullptr)
        return false;
    ExfatGuard guard;
    if (index >= kMaxVolumes || !g_volume_used[index])
        return false;
    const DirEntry* entry = ExfatFindInRoot(&g_volumes[index], name);
    if (entry == nullptr)
        return false;
    *out = *entry;
    return true;
}

bool ExfatFindByPath(const Volume* v, const char* rel_path, DirEntry* out_entry)
{
    if (v == nullptr || rel_path == nullptr || out_entry == nullptr)
        return false;
    ExfatGuard guard;
    DirTarget parent{};
    char leaf[kMaxUtf8ComponentBytes + 1];
    if (!ResolveParentDir(*v, rel_path, &parent, leaf, sizeof(leaf), /*allow_utf8=*/true))
        return false;
    return FindDirentSetInDir(*v, parent.spec, leaf, nullptr, out_entry);
}

namespace
{

// Caller holds ExfatGuard and has checked the arguments.
i32 ListDirLocked(const Volume& v, const char* rel_path, DirEntry* out_entries, u32 max_entries)
{
    DirSpec target_spec{};
    const char* p = rel_path;
    if (*p == '/')
        ++p;
    if (*p == '\0')
    {
        target_spec = RootDirSpec(v);
    }
    else
    {
        DirTarget parent{};
        char leaf[kMaxUtf8ComponentBytes + 1];
        if (!ResolveParentDir(v, rel_path, &parent, leaf, sizeof(leaf), /*allow_utf8=*/true))
            return -1;
        SlotLoc loc{};
        if (!FindDirentSetInDir(v, parent.spec, leaf, &loc))
            return -1;
        if ((loc.attributes & kAttrDirectory) == 0)
            return -1;
        if (!IsValidCluster(v, loc.first_cluster) || loc.valid_data_len > loc.size_bytes)
            return -1;
        if (loc.no_fat_chain && loc.size_bytes == 0)
            return -1;
        target_spec = DirSpecFromLoc(loc);
    }

    DirCursor cur{};
    if (!CursorInit(&cur, v, target_spec))
        return -1;
    DirSectorCache cache{};
    u32 count = 0;

    for (;;)
    {
        DuetosExfatDirEntry rust_entry{};
        u32 total_slots = 0;
        bool no_fat_chain = false;
        const DirentReadStatus st = NextFileDirentSet(&cur, &cache, &rust_entry, nullptr, &total_slots, &no_fat_chain);
        if (st == DirentReadStatus::Error)
            return -1;
        if (st == DirentReadStatus::EndOfDir)
            break;
        if (count < max_entries)
        {
            PopulateDirEntry(rust_entry, total_slots, no_fat_chain, &out_entries[count]);
            ++count;
        }
    }
    if (cur.io_error || cur.hit_cycle_or_cap)
        return -1;
    return static_cast<i32>(count);
}

} // namespace

i32 ExfatListDir(const Volume* v, const char* rel_path, DirEntry* out_entries, u32 max_entries)
{
    if (v == nullptr || rel_path == nullptr || (max_entries > 0 && out_entries == nullptr))
        return -1;
    ExfatGuard guard;
    return ListDirLocked(*v, rel_path, out_entries, max_entries);
}

i32 ExfatListDirPinned(u32 index, u64 expected_epoch, const char* rel_path, DirEntry* out_entries, u32 max_entries)
{
    if (index >= kMaxVolumes || expected_epoch == 0u || rel_path == nullptr ||
        (max_entries > 0 && out_entries == nullptr))
        return -1;
    ExfatGuard guard;
    if (!g_volume_used[index] || LoadVolumeEpoch(index) != expected_epoch)
        return -1;
    return ListDirLocked(g_volumes[index], rel_path, out_entries, max_entries);
}

void ExfatRefreshVolume(u32 index)
{
    ExfatGuard guard;
    if (index >= kMaxVolumes || !g_volume_used[index])
        return;
    DropFatCaches(); // the caller may have changed the media behind the driver
    RefreshRootSnapshot(g_volumes[index]);
}

namespace
{

// The cluster after `cluster` in the stream of `e`. False at the end of the
// chain, on a corrupt link or on an I/O error.
bool NextDataCluster(const Volume& v, const DirEntry& e, u32 cluster, u32* out)
{
    u32 next = cluster + 1u;
    if (!e.no_fat_chain && (!ReadFatEntry(v, cluster, &next) || next >= kExfatBadCluster))
        return false;
    if (!IsValidCluster(v, next))
        return false;
    *out = next;
    return true;
}

// The cluster `skip` links into the stream of `e` (bounded by
// kMaxChainClusters so a self-looping chain cannot hold g_exfat_mutex
// indefinitely). A chained stream starts from g_chain_pos when that is at or
// before the target.
bool SeekDataCluster(const Volume& v, const DirEntry& e, u64 skip, u32* out)
{
    if (skip >= kMaxChainClusters)
        return false;
    u32 cluster = e.first_cluster;
    if (e.no_fat_chain)
    {
        if (static_cast<u64>(cluster) + skip >= static_cast<u64>(v.cluster_count) + 2u)
            return false;
        *out = cluster + static_cast<u32>(skip);
        return true;
    }
    u64 at = 0;
    if (g_chain_pos.valid && g_chain_pos.block_handle == v.block_handle &&
        g_chain_pos.block_generation == v.block_generation && g_chain_pos.first_cluster == e.first_cluster &&
        g_chain_pos.index <= skip && DeviceUnchanged(v))
    {
        at = g_chain_pos.index;
        cluster = g_chain_pos.cluster;
    }
    for (; at < skip; ++at)
    {
        if (!NextDataCluster(v, e, cluster, &cluster))
            return false;
    }
    *out = cluster;
    return true;
}

// Move `bytes` bytes between one contiguous run of sectors, starting `in_sec`
// bytes into sector `lba`, and the caller's buffer: into `rd`, or from `wr`
// (at most one is non-null; with neither, write zeros). Whole sectors go
// straight to or from that buffer (the block layer bounces what a backend
// cannot DMA); a partial first or last sector goes through g_write_scratch,
// read-modify-write for a write. So does everything when there is no buffer or
// it is not 4-byte aligned, which AHCI cannot address.
//
// Sectors move in ascending order. A failed command is retried in smaller
// steps (4 KiB, then one sector) and the first single sector that fails ends
// the transfer: a controller with a short transfer limit still works, and a
// failed write leaves everything before the bad sector written and everything
// after it untouched. A dead device costs at most three failed commands.
bool TransferRun(const Volume& v, u64 lba, u32 in_sec, u8* rd, const u8* wr, u64 bytes)
{
    const u32 bps = BytesPerSector(v);
    const u32 small_step = static_cast<u32>(sizeof(g_write_scratch)) / bps;
    u32 step = kMaxRunCommandBytes / bps;
    u64 done = 0;
    while (done < bytes)
    {
        const u64 left = bytes - done;
        if (in_sec != 0 || left < bps)
        {
            const u64 chunk = (bps - in_sec) < left ? (bps - in_sec) : left;
            if (VolRead(v, lba, 1, g_write_scratch) != 0)
                return false;
            if (rd == nullptr)
            {
                if (wr != nullptr)
                    __builtin_memcpy(g_write_scratch + in_sec, wr + done, chunk);
                else
                    memset(g_write_scratch + in_sec, 0, chunk);
                if (VolWrite(v, lba, 1, g_write_scratch) != 0)
                    return false;
            }
            else
            {
                __builtin_memcpy(rd + done, g_write_scratch + in_sec, chunk);
            }
            in_sec = 0;
            ++lba;
            done += chunk;
            continue;
        }

        const u8* const user = rd != nullptr ? rd : wr;
        const bool direct = user != nullptr && (reinterpret_cast<uptr>(user + done) & 3u) == 0;
        const u32 cap = (direct || step < small_step) ? step : small_step;
        const u32 count = (left / bps) < cap ? static_cast<u32>(left / bps) : cap;
        const u64 chunk = static_cast<u64>(count) * bps;
        i32 rc = 0;
        if (rd == nullptr)
        {
            if (wr == nullptr)
                memset(g_write_scratch, 0, chunk);
            else if (!direct)
                __builtin_memcpy(g_write_scratch, wr + done, chunk);
            rc = VolWrite(v, lba, count, direct ? wr + done : g_write_scratch);
        }
        else
        {
            rc = VolRead(v, lba, count, direct ? rd + done : g_write_scratch);
            if (rc == 0 && !direct)
                __builtin_memcpy(rd + done, g_write_scratch, chunk);
        }
        if (rc != 0)
        {
            if (count == 1u)
                return false;
            step = count > small_step ? small_step : 1u;
            continue;
        }
        lba += count;
        done += chunk;
    }
    return true;
}

// Move `len` bytes at `offset` of the stream of `e`, one contiguous cluster
// run at a time (see TransferRun). The caller holds ExfatGuard, has clamped
// the span to the file size and checked the geometry and the first cluster.
bool TransferSpan(const Volume& v, const DirEntry& e, u64 offset, u8* rd, const u8* wr, u64 len)
{
    const u32 bps = BytesPerSector(v);
    const u64 cb = ClusterBytes(v);
    u32 cluster = 0;
    if (!SeekDataCluster(v, e, offset / cb, &cluster))
        return false;
    u64 index = offset / cb;
    u64 done = 0;
    while (done < len)
    {
        const u64 in_cluster = (offset + done) % cb;
        const u64 left = len - done;
        u64 run_bytes = cb - in_cluster;
        u32 last = cluster;
        u32 next = 0;
        bool have_next = false;
        while (run_bytes < left)
        {
            have_next = NextDataCluster(v, e, last, &next);
            if (!have_next || next != last + 1u)
                break;
            last = next;
            run_bytes += cb;
        }
        const u64 take = run_bytes < left ? run_bytes : left;
        if (!TransferRun(v, ClusterToLba(v, cluster) + in_cluster / bps, static_cast<u32>(in_cluster % bps),
                         rd != nullptr ? rd + done : nullptr, wr != nullptr ? wr + done : nullptr, take))
            return false;
        index += last - cluster;
        done += take;
        if (done < len)
        {
            // The chain ends (or is corrupt) before the span does: what
            // precedes the break has moved, the call still fails.
            if (!have_next)
                return false;
            last = next;
            ++index;
        }
        cluster = last;
    }
    if (!e.no_fat_chain && index < kMaxChainClusters)
        g_chain_pos =
            ChainPosition{v.block_handle, v.block_generation, e.first_cluster, static_cast<u32>(index), cluster, true};
    return true;
}

// Caller holds ExfatGuard. Disk is read only up to ValidDataLength; the rest
// of the file was never written and is returned as zeros.
i64 ExfatReadAtLocked(const Volume& v, const DirEntry* e, u64 offset, void* out, u64 len)
{
    if ((e->attributes & kAttrDirectory) != 0)
        return -1;
    if (offset >= e->size_bytes || len == 0)
        return 0;
    const u64 avail = e->size_bytes - offset;
    if (len > avail)
        len = avail;
    if (!IsValidCluster(v, e->first_cluster))
        return -1;
    const u64 total = len;
    const u64 written = (offset < e->valid_data_len) ? e->valid_data_len - offset : 0;
    if (len > written)
    {
        len = written;
        memset(static_cast<u8*>(out) + written, 0, total - written);
        if (len == 0) // no transfer below that would refuse a swapped device
            return DeviceUnchanged(v) ? static_cast<i64>(total) : -1;
    }

    const u32 bps = BytesPerSector(v);
    if (bps == 0 || bps > sizeof(g_write_scratch) || ClusterBytes(v) == 0)
        return -1;
    return TransferSpan(v, *e, offset, static_cast<u8*>(out), nullptr, len) ? static_cast<i64>(total) : -1;
}

} // namespace

bool ExfatFindByPathPinned(u32 index, u64 expected_epoch, const char* rel_path, DirEntry* out_entry)
{
    if (index >= kMaxVolumes || expected_epoch == 0u || rel_path == nullptr || out_entry == nullptr)
        return false;
    ExfatGuard guard;
    if (!g_volume_used[index] || LoadVolumeEpoch(index) != expected_epoch)
        return false;
    const Volume& v = g_volumes[index];
    DirTarget parent{};
    char leaf[kMaxUtf8ComponentBytes + 1];
    if (!ResolveParentDir(v, rel_path, &parent, leaf, sizeof(leaf), /*allow_utf8=*/true))
        return false;
    return FindDirentSetInDir(v, parent.spec, leaf, nullptr, out_entry);
}

i64 ExfatReadAtPinned(u32 index, u64 expected_epoch, const DirEntry* e, u64 offset, void* out, u64 len)
{
    if (index >= kMaxVolumes || expected_epoch == 0u || e == nullptr || out == nullptr)
        return -1;
    ExfatGuard guard;
    if (!g_volume_used[index] || LoadVolumeEpoch(index) != expected_epoch)
        return -1;
    return ExfatReadAtLocked(g_volumes[index], e, offset, out, len);
}

i64 ExfatReadPathPinned(u32 index, u64 expected_epoch, const char* rel_path, u64 offset, void* out, u64 len)
{
    if (index >= kMaxVolumes || expected_epoch == 0u || rel_path == nullptr || out == nullptr)
        return -1;
    ExfatGuard guard;
    if (!g_volume_used[index] || LoadVolumeEpoch(index) != expected_epoch)
        return -1;
    const Volume& v = g_volumes[index];
    DirTarget parent{};
    char leaf[kMaxUtf8ComponentBytes + 1];
    if (!ResolveParentDir(v, rel_path, &parent, leaf, sizeof(leaf), /*allow_utf8=*/true))
        return -1;
    DirEntry entry{};
    if (!FindDirentSetInDir(v, parent.spec, leaf, nullptr, &entry))
        return -1;
    return ExfatReadAtLocked(v, &entry, offset, out, len);
}

i64 ExfatReadAt(const Volume* v, const DirEntry* e, u64 offset, void* out, u64 len)
{
    if (v == nullptr || e == nullptr || out == nullptr)
        return -1;
    ExfatGuard guard;
    return ExfatReadAtLocked(*v, e, offset, out, len);
}

i64 ExfatWriteInPlace(const Volume* v, const DirEntry* e, u64 offset, const void* buf, u64 len)
{
    if (v == nullptr || e == nullptr || buf == nullptr)
        return -1;
    ExfatGuard guard;
    // Past ValidDataLength the bytes would read back as zeros, and this call
    // has no dirent to move that length with.
    if (!ExfatCheckedInPlaceSpan(offset, len, e->valid_data_len))
        return -1;
    const i64 written = WriteSpanLocked(v, e, offset, buf, len);
    if (written > 0)
        TrailingFlush(*v);
    return written;
}

namespace
{

i64 WriteSpanLocked(const Volume* v, const DirEntry* e, u64 offset, const void* buf, u64 len)
{
    if ((e->attributes & kAttrDirectory) != 0)
        return -1;
    if (ExfatVolumeIsReadOnly(v) || !ExfatVolumeIsDuetOsOwned(v))
        return -1;
    if (len == 0)
        return 0;
    if (!drivers::storage::BlockDeviceIsWritable(v->block_handle))
        return -1;
    if (!ExfatCheckedInPlaceSpan(offset, len, e->size_bytes))
        return -1; // in-place only — no growth or wraparound
    if (!IsValidCluster(*v, e->first_cluster))
        return -1;

    const u32 bps = BytesPerSector(*v);
    if (bps == 0 || bps > sizeof(g_write_scratch) || ClusterBytes(*v) == 0)
        return -1;
    if (!TransferSpan(*v, *e, offset, nullptr, static_cast<const u8*>(buf), len))
        return -1;
    return static_cast<i64>(len);
}

} // namespace

i64 ExfatAppendInRoot(Volume* v, const char* name, const void* buf, u64 len)
{
    if (v == nullptr || name == nullptr || buf == nullptr)
        return -1;
    ExfatGuard guard;
    if (ExfatVolumeIsReadOnly(v) || !ExfatVolumeIsDuetOsOwned(v))
        return -1;
    if (!drivers::storage::BlockDeviceIsWritable(v->block_handle))
        return -1;
    if (len == 0)
        return 0;

    SlotLoc loc{};
    if (!FindDirentSetInDir(*v, RootDirSpec(*v), name, &loc))
        return -1;
    return AppendToLoc(v, loc, true, buf, len);
}

i64 ExfatCreateInRoot(Volume* v, const char* name, const void* buf, u64 len)
{
    if (v == nullptr || name == nullptr)
        return -1;
    if (len > 0 && buf == nullptr)
        return -1;
    ExfatGuard guard;
    if (ExfatVolumeIsReadOnly(v) || !ExfatVolumeIsDuetOsOwned(v))
        return -1;
    if (!drivers::storage::BlockDeviceIsWritable(v->block_handle))
        return -1;
    DirTarget root = RootTarget(*v);
    return CreateFileInDir(v, &root, name, buf, len);
}

i64 ExfatTruncateInRoot(Volume* v, const char* name, u64 new_size)
{
    if (v == nullptr || name == nullptr)
        return -1;
    ExfatGuard guard;
    if (ExfatVolumeIsReadOnly(v) || !ExfatVolumeIsDuetOsOwned(v))
        return -1;
    if (!drivers::storage::BlockDeviceIsWritable(v->block_handle))
        return -1;

    SlotLoc loc{};
    if (!FindDirentSetInDir(*v, RootDirSpec(*v), name, &loc))
        return -1;
    return TruncateLoc(v, loc, true, new_size);
}

bool ExfatMkdir(Volume* v, const char* rel_path)
{
    if (v == nullptr || rel_path == nullptr)
        return false;
    ExfatGuard guard;
    if (ExfatVolumeIsReadOnly(v) || !ExfatVolumeIsDuetOsOwned(v))
        return false;
    if (!drivers::storage::BlockDeviceIsWritable(v->block_handle))
        return false;

    DirTarget parent{};
    char leaf[kMaxNameUnits + 1];
    if (!ResolveParentDir(*v, rel_path, &parent, leaf, sizeof(leaf), /*allow_utf8=*/false))
        return false;

    u16 units[kMaxNameUnits];
    const u32 name_units = NameToUtf16(leaf, units, kMaxNameUnits);
    const u32 total_slots = ExfatDirentSetSlotCount(name_units);
    if (total_slots == 0)
        return false;

    SlotLoc existing{};
    if ((parent.is_root && ExfatFindInRoot(v, leaf) != nullptr) || FindDirentSetInDir(*v, parent.spec, leaf, &existing))
    {
        return false; // duplicate
    }

    BitmapInfo bm{};
    if (!FindAllocationBitmap(*v, &bm))
        return false;

    const u64 cb = ClusterBytes(*v);
    if (cb == 0)
        return false;

    // Allocate + zero 1 cluster for the new subdirectory.
    u32 dir_cluster = 0;
    u32 dir_last = 0;
    if (!GrowChain(*v, bm, 0, 0, 1u, &dir_cluster, &dir_last))
        return false;

    DirSlotAddr slot_addrs[kMaxDirentSetSlots];
    bool grew = false;
    if (!FindFreeSlotsInDir(*v, bm, &parent, total_slots, slot_addrs, &grew))
    {
        (void)FreeChain(*v, bm, dir_cluster);
        return false;
    }

    bool primary_issued = false;
    if (!PlantDirentSet(*v, slot_addrs, total_slots, units, name_units, kAttrDirectory, dir_cluster, cb,
                        &primary_issued))
    {
        if (primary_issued)
            MarkVolumeDirty(*v, "mkdir: dirent write failed; cluster leaked");
        else
            (void)FreeChain(*v, bm, dir_cluster);
        if (grew && (parent.is_root || parent.parent_is_root))
            RefreshRootSnapshot(*v);
        return false;
    }

    TrailingFlush(*v);
    if (parent.is_root || (grew && parent.parent_is_root))
        RefreshRootSnapshot(*v);
    return true;
}

i64 ExfatCreateAtPath(Volume* v, const char* rel_path, const void* buf, u64 len)
{
    if (v == nullptr || rel_path == nullptr)
        return -1;
    if (len > 0 && buf == nullptr)
        return -1;
    ExfatGuard guard;
    if (ExfatVolumeIsReadOnly(v) || !ExfatVolumeIsDuetOsOwned(v))
        return -1;
    if (!drivers::storage::BlockDeviceIsWritable(v->block_handle))
        return -1;
    DirTarget parent{};
    char leaf[kMaxNameUnits + 1];
    if (!ResolveParentDir(*v, rel_path, &parent, leaf, sizeof(leaf), /*allow_utf8=*/false))
        return -1;
    return CreateFileInDir(v, &parent, leaf, buf, len);
}

i64 ExfatAppendAtPath(Volume* v, const char* rel_path, const void* buf, u64 len)
{
    if (v == nullptr || rel_path == nullptr)
        return -1;
    if (len > 0 && buf == nullptr)
        return -1;
    ExfatGuard guard;
    if (ExfatVolumeIsReadOnly(v) || !ExfatVolumeIsDuetOsOwned(v))
        return -1;
    if (!drivers::storage::BlockDeviceIsWritable(v->block_handle))
        return -1;
    DirTarget parent{};
    char leaf[kMaxNameUnits + 1];
    if (!ResolveParentDir(*v, rel_path, &parent, leaf, sizeof(leaf), /*allow_utf8=*/false))
        return -1;
    SlotLoc loc{};
    if (!FindDirentSetInDir(*v, parent.spec, leaf, &loc))
        return -1;
    return AppendToLoc(v, loc, parent.is_root, buf, len);
}

i64 ExfatTruncateAtPath(Volume* v, const char* rel_path, u64 new_size)
{
    if (v == nullptr || rel_path == nullptr)
        return -1;
    ExfatGuard guard;
    if (ExfatVolumeIsReadOnly(v) || !ExfatVolumeIsDuetOsOwned(v))
        return -1;
    if (!drivers::storage::BlockDeviceIsWritable(v->block_handle))
        return -1;
    DirTarget parent{};
    char leaf[kMaxNameUnits + 1];
    if (!ResolveParentDir(*v, rel_path, &parent, leaf, sizeof(leaf), /*allow_utf8=*/false))
        return -1;
    SlotLoc loc{};
    if (!FindDirentSetInDir(*v, parent.spec, leaf, &loc))
        return -1;
    return TruncateLoc(v, loc, parent.is_root, new_size);
}

} // namespace duetos::fs::exfat
