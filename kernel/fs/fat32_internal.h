#pragma once

// Private cross-TU surface for the FAT32 driver. Splits the
// implementation across companion translation units that share the
// primitives below:
//
//   fat32.cpp        — volume registry, per-volume lock & scratch
//                      storage, mount-table lock, FAT window cache,
//                      and BPB/probe primitives.
//   fat32_dir.cpp    — directory entry decoding & cluster-chain walk.
//   fat32_lookup.cpp — per-volume seqlock path cache & path resolver.
//   fat32_read.cpp   — file-content reads & per-volume cluster cursor cache.
//   fat32_write.cpp  — file-content mutators & FAT allocation helpers.
//   fat32_create.cpp — directory mutators (create, delete, mkdir, rmdir, rename).
//   fat32_format.cpp — FAT32 on-disk formatter.
//
// Anything in `namespace duetos::fs::fat32::internal` is intended
// for the driver's own TUs only — never include this header from
// outside kernel/fs/. The public API lives in fat32.h.

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/fat32_geometry.h"
#include "mm/kheap.h"
#include "util/types.h"

#ifdef DUETOS_HOST_TEST
#include <atomic>
#include <cstring>
#include <new>
#endif

namespace duetos::fs::fat32::internal
{

// FAT attribute byte bits (spec §6.1). Only the ones the driver
// consults are exposed here.
inline constexpr u8 kAttrVolumeId = 0x08;
inline constexpr u8 kAttrDirectory = 0x10;
inline constexpr u8 kAttrLongName = 0x0F; // read_only | hidden | system | volume_id

// Size of each per-volume (and mount-table) direct-mapped I/O scratch buffer.
// Fits one sector (512 B..4 KiB), NOT one cluster: clusters go up to
// kMaxClusterBytes (64 KiB), so their contents are moved with
// ClusterPieceAt / ReadClusterPiece below, never by sectors_per_cluster.
inline constexpr u32 kScratchBytes = 4096u;
static_assert(kMaxSectorBytes <= kScratchBytes, "one sector must fit the I/O scratch");
// Longest single data command (StagingBuffer below). 64 KiB is what the block
// layer bounces in one piece and what the NVMe driver takes in one command.
inline constexpr u32 kRunBytes = 65536u;
// FAT spec: at most 65536 x 32-byte records per directory.
inline constexpr u32 kMaxDirBytes = 2u * 1024u * 1024u;
inline constexpr u32 kInvalidVolumeSlot = kMaxVolumes;

// Portable relaxed / acquire / release atomic primitives.
// Freestanding kernel & fuzz builds use GCC/Clang atomic builtins directly;
// hosted test builds (Clang-18 AND MSVC /W4 /WX) use C++20 std::atomic_ref so
// the same seqlock and generation-counter code compiles cleanly on both.
template <typename T> inline T AtomicLoadRelaxed(const T* p)
{
#ifdef DUETOS_HOST_TEST
    return std::atomic_ref<T>(*const_cast<T*>(p)).load(std::memory_order_relaxed);
#else
    return __atomic_load_n(p, __ATOMIC_RELAXED);
#endif
}

template <typename T> inline T AtomicLoadAcquire(const T* p)
{
#ifdef DUETOS_HOST_TEST
    return std::atomic_ref<T>(*const_cast<T*>(p)).load(std::memory_order_acquire);
#else
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
#endif
}

template <typename T> inline T AtomicExchangeAcqRel(T* p, T val)
{
#ifdef DUETOS_HOST_TEST
    return std::atomic_ref<T>(*p).exchange(val, std::memory_order_acq_rel);
#else
    return __atomic_exchange_n(p, val, __ATOMIC_ACQ_REL);
#endif
}

template <typename T> inline void AtomicStoreRelaxed(T* p, T val)
{
#ifdef DUETOS_HOST_TEST
    std::atomic_ref<T>(*p).store(val, std::memory_order_relaxed);
#else
    __atomic_store_n(p, val, __ATOMIC_RELAXED);
#endif
}

template <typename T> inline void AtomicStoreRelease(T* p, T val)
{
#ifdef DUETOS_HOST_TEST
    std::atomic_ref<T>(*p).store(val, std::memory_order_release);
#else
    __atomic_store_n(p, val, __ATOMIC_RELEASE);
#endif
}

inline void AtomicFenceAcquire()
{
#ifdef DUETOS_HOST_TEST
    std::atomic_thread_fence(std::memory_order_acquire);
#else
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
#endif
}

inline void AtomicFenceRelease()
{
#ifdef DUETOS_HOST_TEST
    std::atomic_thread_fence(std::memory_order_release);
#else
    __atomic_thread_fence(__ATOMIC_RELEASE);
#endif
}

inline u64 AtomicBumpNonZeroGen(u64* gen)
{
#ifdef DUETOS_HOST_TEST
    std::atomic_ref<u64> ref(*gen);
    u64 cur = ref.load(std::memory_order_relaxed);
    for (;;)
    {
        u64 next = cur + 1;
        if (next == 0)
            next = 1;
        if (ref.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_relaxed))
            return next;
    }
#else
    u64 cur = __atomic_load_n(gen, __ATOMIC_RELAXED);
    for (;;)
    {
        u64 next = cur + 1;
        if (next == 0)
            next = 1;
        if (__atomic_compare_exchange_n(gen, &cur, next, /*weak=*/false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return next;
    }
#endif
}

#ifdef DUETOS_HOST_TEST

// Legacy single-lock / single-scratch declarations preserved ONLY under
// DUETOS_HOST_TEST so standalone host tests that link fat32_{dir,lookup,read,
// write,create}.cpp without fat32.cpp (such as test_fat32_lfn_mkdir.cpp)
// continue to compile, link, and assert their DMA-buffer contract unchanged.
// When fat32.cpp IS linked (e.g. test_fat32_concurrency_wave14.cpp), its static
// registrar populates `g_host_volume_ops` so every call uses true per-volume
// mutexes and per-volume scratch buffers with zero cross-volume serialization.
extern u8 g_scratch[kScratchBytes];

class Fat32Guard
{
  public:
    Fat32Guard();
    ~Fat32Guard();
    Fat32Guard(const Fat32Guard&) = delete;
    Fat32Guard& operator=(const Fat32Guard&) = delete;

  private:
    bool owns_ = false;
};

struct HostVolumeOps
{
    bool (*lock)(const Volume* v) = nullptr;
    void (*unlock)(const Volume* v) = nullptr;
    u8* (*scratch)(const Volume* v) = nullptr;
    u32 (*slot_index)(const Volume* v) = nullptr;
    u32* (*alloc_rover)(const Volume* v) = nullptr;
    void (*invalidate_fat_cache)(const Volume* v) = nullptr;
    bool (*gen_matches)(const Volume* v) = nullptr;
    bool (*vol_is_live)(const Volume* v) = nullptr;
    bool (*handle_gen_matches)(u32 handle, u32 gen) = nullptr;
};

inline HostVolumeOps g_host_volume_ops{};
inline u32 g_host_fallback_rovers[kMaxVolumes] = {2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2};

class Fat32VolumeGuard
{
  public:
    explicit Fat32VolumeGuard(const Volume* v) : vol_(v)
    {
        if (g_host_volume_ops.lock != nullptr)
        {
            if (vol_ != nullptr)
                owns_ = g_host_volume_ops.lock(vol_);
        }
        else
        {
            ::new (static_cast<void*>(legacy_storage_)) Fat32Guard();
            used_legacy_ = true;
        }
    }

    ~Fat32VolumeGuard()
    {
        if (used_legacy_)
        {
            std::launder(reinterpret_cast<Fat32Guard*>(legacy_storage_))->~Fat32Guard();
        }
        else if (owns_)
        {
            g_host_volume_ops.unlock(vol_);
        }
    }

    Fat32VolumeGuard(const Fat32VolumeGuard&) = delete;
    Fat32VolumeGuard& operator=(const Fat32VolumeGuard&) = delete;

  private:
    const Volume* vol_ = nullptr;
    bool owns_ = false;
    bool used_legacy_ = false;
    alignas(Fat32Guard) u8 legacy_storage_[sizeof(Fat32Guard)] = {};
};

inline u32 VolumeSlotIndex(const Volume* v)
{
    if (g_host_volume_ops.slot_index != nullptr)
        return g_host_volume_ops.slot_index(v);
    return (v != nullptr) ? (v->block_handle % kMaxVolumes) : 0u;
}

inline u8* VolumeScratch(const Volume* v)
{
    if (g_host_volume_ops.scratch != nullptr)
        return g_host_volume_ops.scratch(v);
    return g_scratch;
}

inline u32* VolumeAllocRover(const Volume* v)
{
    if (g_host_volume_ops.alloc_rover != nullptr)
        return g_host_volume_ops.alloc_rover(v);
    return &g_host_fallback_rovers[VolumeSlotIndex(v)];
}

bool ReadSector(u32 handle, u64 lba);
void Fat32InvalidateFatCache();

inline void Fat32InvalidateFatCache(const Volume* v)
{
    if (g_host_volume_ops.invalidate_fat_cache != nullptr)
        g_host_volume_ops.invalidate_fat_cache(v);
    else
        Fat32InvalidateFatCache();
}

#else

// RAII recursive per-volume lock. Acquires ONLY `v`'s per-volume mutex
// (`VolumeLockState::mutex`, tagged `kLockClassFat32`) so operations on two
// distinct mounted FAT32 volumes execute completely in parallel without
// blocking each other. Recursive for re-entrant calls on the SAME volume
// (`mutex.owner == CurrentTask()`).
class Fat32VolumeGuard
{
  public:
    explicit Fat32VolumeGuard(const Volume* v);
    ~Fat32VolumeGuard();
    Fat32VolumeGuard(const Fat32VolumeGuard&) = delete;
    Fat32VolumeGuard& operator=(const Fat32VolumeGuard&) = delete;

  private:
    u32 slot_ = kInvalidVolumeSlot;
    bool owns_ = false;
};

// Map `v` to its 1:1 per-volume slot index [0, kMaxVolumes).
// O(1), lock-free: registry volumes map to their exact slot in `g_volumes[]`;
// unregistered/stack-allocated test volumes hash deterministically by
// `block_handle % kMaxVolumes`.
u32 VolumeSlotIndex(const Volume* v);

// Direct-mapped 4 KiB I/O scratch buffer private to `v`'s volume slot.
// Caller must hold `Fat32VolumeGuard(v)` (or own an unpublished slot during
// `Fat32Probe` / `Fat32MountForeignReadOnly`).
u8* VolumeScratch(const Volume* v);

// Per-volume free-cluster allocation rover hint (protected by `v`'s mutex).
u32* VolumeAllocRover(const Volume* v);

// Invalidate the FAT sector cache (and the Fat32ReadAt cluster-cursor cache).
// When `v != nullptr`, invalidates ONLY `v`'s per-volume caches via atomic
// generation bumps; when `v == nullptr`, invalidates all volume slots.
void Fat32InvalidateFatCache(const Volume* v = nullptr);

// True iff `v` is non-null, still represents a live mount (for registry slots,
// `v->mount_incarnation != 0`), and its backing block device is still live at
// `v->block_generation` (or `v->block_generation == 0` for unbound test volumes).
// Caller holds `Fat32VolumeGuard(v)`.
bool VolumeIsLiveLocked(const Volume* v);

#endif

// Tiny mount-table lock (`g_mount_table_mutex`, tagged `kLockClassFat32`)
// held ONLY during volume slot allocation / BPB probe / unmount / shutdown /
// format. NEVER held during read, write, create, delete, or lookup on mounted
// volumes.
class Fat32MountGuard
{
  public:
    Fat32MountGuard();
    ~Fat32MountGuard();
    Fat32MountGuard(const Fat32MountGuard&) = delete;
    Fat32MountGuard& operator=(const Fat32MountGuard&) = delete;

  private:
    bool owns_ = false;
};

// Direct-mapped 4 KiB staging buffer guarded by `Fat32MountGuard` (used for
// BPB reads in Fat32Probe / Fat32MountForeignReadOnly and sector writes in
// Fat32Format). Disjoint from every mounted volume's `VolumeScratch(v)`.
u8* MountScratch();

// Volatile byte zeroer / DirEntry copier. Routes around clang's
// memset/memcpy lowering that the freestanding kernel can't link.
void VZero(void* p, u64 n);
void CopyEntry(DirEntry& dst, const DirEntry& src);

// Little-endian readers off a raw byte buffer.
u16 LeU16(const u8* p);
u32 LeU32(const u8* p);

// Render an 11-byte FAT 8.3 record into "NAME.EXT\0" form.
void FormatShortName(const u8* name, char* out);

// Generation-pinned block I/O for a mounted Volume. Kernel builds dispatch
// through BlockDevice*ForGeneration so device liveness and generation are
// verified atomically under the block registry's lock; standalone host tests
// that omit block.cpp check generation through HostVolumeOps::gen_matches
// (populated by fat32.cpp) before calling the mock block layer.
inline bool VolumeHandleGenerationMatches(u32 block_handle, u32 block_generation)
{
    if (block_generation == 0u)
        return true;
#ifdef DUETOS_HOST_TEST
    if (g_host_volume_ops.handle_gen_matches != nullptr)
        return g_host_volume_ops.handle_gen_matches(block_handle, block_generation);
    return true;
#else
    return drivers::storage::BlockDeviceIsAlive(block_handle) &&
           drivers::storage::BlockDeviceGeneration(block_handle) == block_generation;
#endif
}

inline bool VolumeBlockGenerationMatches(const Volume& v)
{
    if (v.block_generation == 0u)
        return true;
#ifdef DUETOS_HOST_TEST
    if (g_host_volume_ops.gen_matches != nullptr)
        return g_host_volume_ops.gen_matches(&v);
    return true;
#else
    return drivers::storage::BlockDeviceIsAlive(v.block_handle) &&
           drivers::storage::BlockDeviceGeneration(v.block_handle) == v.block_generation;
#endif
}

#ifdef DUETOS_HOST_TEST
inline bool VolumeIsLiveLocked(const Volume* v)
{
    if (v == nullptr)
        return false;
    if (g_host_volume_ops.vol_is_live != nullptr)
        return g_host_volume_ops.vol_is_live(v);
    return VolumeBlockGenerationMatches(*v);
}
#endif

// Verify that `e` belongs to `v`'s current mount incarnation. Caller holds
// `Fat32VolumeGuard(&v)`. Unbound / stack-allocated test volumes have
// `v.mount_incarnation == 0`. Every entry resolved from a mounted registry
// volume carries that mount's non-zero incarnation, so reusing the registry
// slot for replacement media causes any stale entry to fail closed.
inline bool EntryMatchesVolumeMount(const Volume& v, const DirEntry& e)
{
    if (v.mount_incarnation == 0u)
        return true;
    if (e.mount_incarnation != 0u)
        return e.mount_incarnation == v.mount_incarnation;
    return e.slot_pos == 0u;
}

inline i32 VolumeBlockRead(const Volume& v, u64 lba, u32 count, void* buf)
{
#ifdef DUETOS_HOST_TEST
    if (!VolumeBlockGenerationMatches(v))
        return -1;
    return drivers::storage::BlockDeviceRead(v.block_handle, lba, count, buf);
#else
    if (v.block_generation != 0u)
        return drivers::storage::BlockDeviceReadForGeneration(v.block_handle, v.block_generation, lba, count, buf);
    return drivers::storage::BlockDeviceRead(v.block_handle, lba, count, buf);
#endif
}

inline i32 VolumeBlockWrite(const Volume& v, u64 lba, u32 count, const void* buf)
{
    // Every mutator refuses a read-only volume up front; this also stops one
    // that passed that check and then waited while Fat32FreezeForShutdown
    // marked the volume clean.
    if (v.read_only)
        return -1;
#ifdef DUETOS_HOST_TEST
    if (!VolumeBlockGenerationMatches(v))
        return -1;
    return drivers::storage::BlockDeviceWrite(v.block_handle, lba, count, buf);
#else
    if (v.block_generation != 0u)
        return drivers::storage::BlockDeviceWriteForGeneration(v.block_handle, v.block_generation, lba, count, buf);
    return drivers::storage::BlockDeviceWrite(v.block_handle, lba, count, buf);
#endif
}

inline i32 VolumeBlockFlush(const Volume& v)
{
#ifdef DUETOS_HOST_TEST
    if (!VolumeBlockGenerationMatches(v))
        return -1;
    return drivers::storage::BlockDeviceFlush(v.block_handle);
#else
    if (v.block_generation != 0u)
        return drivers::storage::BlockDeviceFlushForGeneration(v.block_handle, v.block_generation);
    return drivers::storage::BlockDeviceFlush(v.block_handle);
#endif
}

inline i32 VolumeBlockDiscard(const Volume& v, u64 lba, u32 count)
{
    if (v.read_only)
        return -1;
#ifdef DUETOS_HOST_TEST
    if (!VolumeBlockGenerationMatches(v))
        return -1;
    return drivers::storage::BlockDeviceDiscard(v.block_handle, lba, count);
#else
    if (v.block_generation != 0u)
        return drivers::storage::BlockDeviceDiscardForGeneration(v.block_handle, v.block_generation, lba, count);
    return drivers::storage::BlockDeviceDiscard(v.block_handle, lba, count);
#endif
}

// One-sector read into an explicit caller-provided direct-mapped buffer.
bool ReadSectorInto(u32 handle, u64 lba, u8* dst);

// memcpy (non-overlapping) and memset. The kernel branch takes the compiler
// builtins, not util/string.h: a host test that includes this header without
// DUETOS_HOST_TEST also has the C library's declarations.
inline void CopyBytes(void* dst, const void* src, u64 n)
{
#ifdef DUETOS_HOST_TEST
    std::memcpy(dst, src, static_cast<std::size_t>(n));
#else
    __builtin_memcpy(dst, src, n);
#endif
}

inline void ZeroBytes(void* dst, u64 n)
{
#ifdef DUETOS_HOST_TEST
    std::memset(dst, 0, static_cast<std::size_t>(n));
#else
    __builtin_memset(dst, 0, n);
#endif
}

// The buffer file data passes through on its way to or from the disk. Caller
// memory is never handed to a block driver: it may be outside the direct map,
// and an odd address is not a valid DMA address everywhere (AHCI).
// Up to kScratchBytes this is the volume scratch; more takes one KMalloc block
// (direct map) of at most kRunBytes, freed with the object. When the heap is
// full it is the scratch again: more commands, same result.
// `bytes()` is a power of two. While `owned()` is false every other user of
// the scratch (FAT reads and writes too) overwrites the contents.
// Stack-only; caller holds `v`'s volume guard for the object's lifetime.
class StagingBuffer
{
  public:
    StagingBuffer(const Volume& v, u64 want)
    {
        if (want > kScratchBytes)
        {
            u32 size = kScratchBytes * 2u;
            while (size < kRunBytes && size < want)
                size *= 2u;
            heap_ = static_cast<u8*>(mm::KMalloc(size));
            if (heap_ != nullptr)
            {
                data_ = heap_;
                bytes_ = size;
                return;
            }
        }
        data_ = VolumeScratch(&v);
    }
    ~StagingBuffer()
    {
        if (heap_ != nullptr)
            mm::KFree(heap_);
    }
    StagingBuffer(const StagingBuffer&) = delete;
    StagingBuffer& operator=(const StagingBuffer&) = delete;

    u8* data() const { return data_; }
    u32 bytes() const { return bytes_; }
    bool owned() const { return heap_ != nullptr; }

  private:
    u8* heap_ = nullptr;
    u8* data_ = nullptr;
    u32 bytes_ = kScratchBytes;
};

// The longest run of adjacent clusters that is moved as one. RunPieceAt
// counts a run's bytes in 32 bits, so a run stays well below 4 GiB with the
// largest cluster.
inline constexpr u32 kMaxRunClusters = 16384u;
static_assert(u64(kMaxRunClusters) * kMaxClusterBytes <= 0x40000000ull, "a run must stay far below 4 GiB");

// The transfer for the bytes from `offset` on of a run: `clusters` data
// clusters, adjacent on disk, the first being `first`. At most `want` bytes
// and at most one buffer of `staging_bytes` (see NextClusterPiece).
// False when the geometry is bad or the run leaves the volume: a chain link
// past the BPB-declared volume may still be on the device, and it must never
// be read (and so never written back).
inline bool RunPieceAt(const Volume& v, u32 first, u32 clusters, u64 offset, u64 want, u32 staging_bytes,
                       ClusterPiece* out)
{
    if (first < 2 || clusters == 0 || !ValidateGeometry(v))
        return false;
    const u64 cluster_end = (u64(v.total_sectors) - v.data_start_sector) / v.sectors_per_cluster + 2u;
    const u64 run_bytes = u64(clusters) * v.sectors_per_cluster * v.bytes_per_sector;
    if (u64(first) + clusters > cluster_end || run_bytes > 0xFFFFFFFFull)
        return false;
    const u64 lba = u64(v.data_start_sector) + u64(first - 2) * v.sectors_per_cluster;
    return NextClusterPiece(lba, v.bytes_per_sector, static_cast<u32>(run_bytes), offset, want, staging_bytes, out);
}

// RunPieceAt for one cluster and the volume scratch.
inline bool ClusterPieceAt(const Volume& v, u32 cluster, u64 offset, u64 want, ClusterPiece* out)
{
    return RunPieceAt(v, cluster, 1u, offset, want, kScratchBytes, out);
}

// ClusterPieceAt, then read it into `VolumeScratch(&v)`: the wanted bytes are
// at scratch[out->skip .. out->skip + out->bytes). Caller holds `v`'s guard.
inline bool ReadClusterPiece(const Volume& v, u32 cluster, u64 offset, u64 want, ClusterPiece* out)
{
    return ClusterPieceAt(v, cluster, offset, want, out) &&
           VolumeBlockRead(v, out->lba, out->sectors, VolumeScratch(&v)) == 0;
}

// Read the aligned window of up to kScratchBytes of the first FAT copy that
// holds FAT sector `sec_off` (< fat_size_sectors) into `buf`. Returns the
// sectors read, with the first one's offset in *first; 0 on an I/O error.
// If the window cannot be read, `sec_off` alone is tried, so a bad sector
// only fails the entries it holds.
inline u32 ReadFatWindow(const Volume& v, u64 sec_off, u8* buf, u64* first)
{
    const u32 per_window = kScratchBytes / v.bytes_per_sector;
    const u64 base = sec_off - sec_off % per_window;
    const u64 left = v.fat_size_sectors - base;
    const u32 count = left < per_window ? static_cast<u32>(left) : per_window;
    *first = base;
    if (VolumeBlockRead(v, v.reserved_sectors + base, count, buf) == 0)
        return count;
    *first = sec_off;
    return count > 1u && VolumeBlockRead(v, v.reserved_sectors + sec_off, 1, buf) == 0 ? 1u : 0u;
}

// Read the raw FAT entry for `cluster` (low 28 bits). Returns 0x0FFFFFFF on
// an I/O error or an entry outside the first FAT copy, i.e. an error reads
// as end-of-chain. ONLY for scans that treat "not free" as the safe answer
// (Fat32Trim, which discards free clusters only). Never follow a chain with
// it: use ReadFatLink, which tells an error from the end of the chain.
//
// Backed by a per-volume FAT cache of one window (ReadFatWindow) guarded by
// `v`'s volume mutex.
u32 ReadFatEntry(const Volume& v, u32 cluster);

// Outcome of reading one chain link (ReadFatLink).
enum class FatLink : u8
{
    Next,  // *out_next = the next data cluster, in [2, data clusters + 2)
    End,   // end-of-chain mark (0x0FFFFFF8..0x0FFFFFFF); *out_next untouched
    Error, // read failed, `cluster` is not a data cluster, or the link is
           // free (0), reserved (1, 0x0FFFFFF0..6), bad (0x0FFFFFF7) or past
           // the volume. *out_next untouched.
};

// Read the FAT link that follows data cluster `cluster` (same cache as
// ReadFatEntry, caller holds `v`'s volume guard). A chain walker that may
// write anything derived from the walk (a link, data, a record, a freed
// entry, a "name absent" or "directory empty" verdict) MUST stop with an
// I/O error on Error: it is never the tail of the chain.
FatLink ReadFatLink(const Volume& v, u32 cluster, u32* out_next);

// Clusters of the chain from `cluster` on that are adjacent on disk, at least
// 1 and at most `limit` and kMaxRunClusters. Every link inside the run was read and checked by
// ReadFatLink; an unreadable or invalid one ends the run, and the caller meets
// it again when it follows the link of the run's last cluster.
inline u32 ChainRunLength(const Volume& v, u32 cluster, u64 limit)
{
    u32 n = 1;
    u32 next = 0;
    while (n < limit && n < kMaxRunClusters && ReadFatLink(v, cluster + n - 1u, &next) == FatLink::Next &&
           next == cluster + n)
        ++n;
    return n;
}

// Invalidate the Fat32ReadAt sequential cluster-cursor cache. O(1)
// atomic generation bump per volume — safe even from paths that don't
// hold Fat32VolumeGuard (such as Fat32Format). When `v == nullptr`,
// invalidates every volume slot.
void Fat32InvalidateClusterCursorCache(const Volume* v = nullptr);

// Per-volume path-lookup result cache invalidation. Every public Fat32 API
// that mutates on-disk state on volume `v` MUST call
// `Fat32InvalidatePathCache(v)` before returning. When `v == nullptr`,
// invalidates every volume slot.
void Fat32InvalidatePathCache(const Volume* v = nullptr);

// The device behind `block_handle` is about to be formatted: end its writable
// mount without touching the disk (a foreign read-only mount stays). That mount
// believes the clean-shutdown bit is already cleared, while the new file system
// starts out marked clean. Caller holds Fat32MountGuard.
void Fat32RetireForFormatLocked(u32 block_handle);

// System-volume selection (fs/system_volume.cpp decides; fat32.cpp holds
// the state). States, per registry generation (Fat32Shutdown resets):
//   Unresolved  nothing selected yet (no owned volume, ambiguous, no match,
//               legacy adoption deferred); any later adoption re-decides;
//   Selected    chosen from install records;
//   Provisional chosen by legacy adoption (trust on first use);
//   Revoked     a selection was contradicted or its volume vanished:
//               nothing is selected for the rest of the generation.
// A selected volume is never re-pointed to another one.
// Fat32SetSelectedVolumes: publish the system volume / ESP (registry
// pointers or nullptr) and the state; the block device generation is
// recorded with each, so a device that is unplugged and replaced behind the
// same handle no longer resolves. Fat32IsSelectedHandle: `block_handle`
// backs the selected system volume or ESP (the gate keys on the handle, so
// a Volume copy with altered marker fields is still gated).
// Fat32SetSelectionHook: `fn(full_pass)` runs after Fat32ProbeAllBlockDevices
// (full_pass = true) and after a single Fat32Probe adopts a new owned volume
// (false), whenever the registry changed since the last run and the state is
// not Revoked. Fat32SelectionRequestPass: the next full pass must run `fn`
// even with no registry change (a deferred legacy adoption).
enum class Fat32SelectionState : u8
{
    Unresolved = 0,
    Selected = 1,
    Provisional = 2,
    Revoked = 3,
};
using Fat32SelectionHook = void (*)(bool full_pass);
enum class Fat32EspAttachStatus : u8
{
    Attached = 0,          // Both system and late ESP validated and published atomically
    EspUnavailable = 1,    // System still live, late ESP vanished/changed; existing selection preserved
    SystemUnavailable = 2, // System itself vanished/changed; caller must revoke
};

void Fat32SetSelectedVolumes(const Volume* system, const Volume* esp, Fat32SelectionState state);
void Fat32SetSelectedVolumesPinned(const Volume* system, u64 sys_incarnation, u32 sys_gen, const Volume* esp,
                                   u64 esp_incarnation, u32 esp_gen, Fat32SelectionState state);
Fat32EspAttachStatus Fat32TryAttachSelectedEspPinned(const Volume* system, u64 sys_incarnation, u32 sys_gen,
                                                     const Volume* esp, u64 esp_incarnation, u32 esp_gen,
                                                     Fat32SelectionState state);
bool Fat32SelectedSystemIdentity(const Volume** out_vol, u64* out_incarnation, u32* out_gen);
bool Fat32SelectedEspIdentity(const Volume** out_vol, u64* out_incarnation, u32* out_gen);
Fat32SelectionState Fat32SelectionStateNow();
// An ESP was published with the current selection (it may no longer resolve).
bool Fat32SelectionHasEsp();
// Verdict of the latest selection run (a SystemVolumeSelectResult value,
// opaque here), kept with the selection state so it is forgotten when the
// registry empties (Fat32Shutdown, or the last volume forgotten): then it
// reads kFat32NoSelectionVerdict.
inline constexpr u8 kFat32NoSelectionVerdict = 0xFFu;
void Fat32SelectionSetVerdict(u8 verdict);
u8 Fat32SelectionVerdict();
void Fat32SelectionRequestPass();
// A probe-all pass (Fat32ProbeAllBlockDevices / Fat32ProbeNewBlockDevices)
// already visited `block_handle` at its current device generation.
bool Fat32ProbeAllSaw(u32 block_handle);
bool Fat32IsSelectedHandle(u32 block_handle);
void Fat32SetSelectionHook(Fat32SelectionHook fn);
// Fat32ReservedSetSelectedHandles: fat32.cpp publishes the selected volumes'
// block handles to the gate (fat32_reserved.cpp, which also defines
// Fat32IsSelectedHandle and Fat32VolumeIsDuetOsOwned so the mutator TU set
// needs nothing from fat32.cpp).
inline constexpr u32 kNoSelectedHandle = 0xFFFFFFFFu;
void Fat32ReservedSetSelectedHandles(u32 system_handle, u32 esp_handle);

// System-reserved write protection (fs/system_reserved.h).
//
// The gate applies to every volume that carries the DuetOS ownership marker
// plus the selected system volume and ESP (by block handle); a foreign
// writable volume (a user's boot stick) is not gated.
// Fat32ReservedRegistryChanged: fat32.cpp calls it on every registry change
// (probe, foreign mount, forget, shutdown) so a reused slot never answers
// from another volume's cached identity verdicts. Defined in
// fat32_reserved.cpp so every TU set that links the mutators links the state.
// Fat32SystemWriteEnter / Leave: SystemFileWriteScope marks / unmarks volume
// slot `slot` (caller holds that slot's volume lock). Fat32SystemWriteActive:
// true iff a scope is open on `v`'s slot (caller holds `v`'s volume lock).
// Fat32ScopeLockVolume / Fat32ScopeUnlockVolume (fat32.cpp): take / drop
// `v`'s volume lock for a scope; the lock is recursive, `*owns_out` is false
// when the caller already held it. Returns the slot index.
void Fat32ReservedRegistryChanged();
void Fat32SystemWriteEnter(u32 slot);
void Fat32SystemWriteLeave(u32 slot);
bool Fat32SystemWriteActive(const Volume& v);
u32 Fat32ScopeLockVolume(const Volume* v, bool* owns_out);
void Fat32ScopeUnlockVolume(u32 slot);

// Name predicates used by every walker.
bool IsDotEntry(const char* n);
bool NameIEqual(const char* a, const char* b);

// Decode one 32-byte on-disk record into a DirEntry.
void DecodeEntry(const u8* e, DirEntry& out);

// Pull the 13 UTF-16 codepoints out of an LFN fragment.
void DecodeLfnChars(const u8* e, char* out_chars, bool* did_terminate);

// FAT32 short-name checksum (spec §7.2). Both the LFN-validation
// and LFN-emission paths need it.
u8 ComputeLfnChecksum(const u8* sfn11);

// Visitor callback for the cluster-chain walker. Returning false
// stops the walk; the walker still reports success.
using DirVisitor = bool (*)(const DirEntry& e, void* ctx);

// Walk a directory's cluster chain, decode each in-use entry
// (stitching LFN fragments into DirEntry.name when present), and
// feed it to `visit`. Returns true on clean completion (end-of-dir,
// EOC, or visitor stop) and false on I/O error, including a failed or
// invalid FAT link (ReadFatLink Error), and on a chain that continues past
// kMaxDirBytes (the FAT 2 MiB / 65536-record directory limit: a corrupt or
// cyclic chain), the same bound WalkDirOnDisk applies. Never reports a
// truncated walk as complete. Write paths that decide from a walk (name
// absent, directory empty, the system-reserved gate's tree walk in
// fat32_reserved.cpp) use WalkDirOnDisk.
bool WalkDirChain(const Volume& v, u32 first_cluster, DirVisitor visit, void* ctx);

// WalkDirChain starting at raw 32-byte record ordinal `start_slot` (a resume
// point just past an SFN record). `*out_resume_slot` receives the ordinal past
// the last record handed to `visit`; `*out_at_end` is set when the walk
// reached the end of the directory (0x00 record or end of chain). Both
// out-pointers may be null. Same failure contract as WalkDirChain.
bool WalkDirChainFrom(const Volume& v, u32 first_cluster, u64 start_slot, DirVisitor visit, void* ctx,
                      u64* out_resume_slot, bool* out_at_end);

// Directory-slot generations (DirEntry::slot_pos / slot_gen).
//
// One table per volume slot (VolumeSlotIndex), holding the generation of
// every directory slot touched since mount; an untouched slot reads the
// volume's per-mount base. Every value comes from NextObjectGeneration()
// (fs/object_generation.h: kernel-wide, never repeats, never 0), so a
// generation handed out once -- on any volume, in any mount -- is never
// handed out again. Hence a cached
// identity whose slot was freed or reallocated can never match the live slot
// again (retired, never reused). Freeing a file's chain (truncate to 0) does
// NOT bump: the file keeps its slot, so its identity -- and every open fd /
// mapping of it -- stays valid; a file reusing the clusters has another
// slot or slot generation. Entries are never
// removed: the table grows (KMalloc) with the number of distinct slots
// mutated since mount. If growth fails, the whole volume is retired instead
// (new base past every issued generation, table cleared) -- coherence of old
// identities is lost, aliasing is still impossible.
//
// Caller holds `Fat32VolumeGuard(&v)` (or owns the slot during probe /
// forget). `slot_pos == 0` (synthesized root) always reads / bumps to 0.
u64 Fat32SlotGeneration(const Volume& v, u64 slot_pos);
// Record that slot `slot_pos` was allocated or freed (create, delete, the
// delete half of rename). Returns the slot's new generation.
u64 Fat32SlotGenerationBump(const Volume& v, u64 slot_pos);
// Tell the file-changed hook (Fat32RegisterFileChangedHook) that the file at
// `slot_pos` changes in this guard hold; 0 = any file of the volume may.
// Fat32SlotGenerationBump does it for creates, deletes and renames.
void Fat32NotifyFileChanged(const Volume& v, u64 slot_pos);
// Absolute byte position of a directory record (`DirEntry::slot_pos`).
inline u64 Fat32SlotPosition(const Volume& v, u64 sector_lba, u32 off_in_sec)
{
    return sector_lba * u64(v.bytes_per_sector) + u64(off_in_sec);
}
// Drop `v`'s slot table (mount / unmount / format): the next use reseeds the
// base from the global counter, so the new mount's identities can never
// equal the old mount's. `unmount` = `v` is the outgoing mount (still fully
// described): on a writable volume the chains of files unlinked while open
// that nobody references any more are freed first. False for a fresh mount
// (its tracking rows, if any, describe another volume's clusters). Caller
// holds the mount guard + slot guard.
void Fat32SlotGenerationReset(const Volume* v, bool unmount);

// Refill a Volume's cached root snapshot. Both the read side
// (Fat32Probe) and the write side (every mutator that touches the
// root directory) call this to keep Fat32FindInRoot's snapshot
// consistent with on-disk state.
bool WalkRootIntoSnapshot(Volume& v, u32 first_cluster);

} // namespace duetos::fs::fat32::internal
