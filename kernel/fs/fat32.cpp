/*
 * DuetOS — FAT32 filesystem driver: volume registry, per-volume locking &
 * per-volume scratch/FAT-cache primitives.
 *
 * Companion to fat32.h — see there for the public mount/read/write/lookup API
 * and the in-memory Volume struct.
 *
 * CONCURRENCY MODEL (Wave 14)
 *   Each registered FAT32 volume slot [0..kMaxVolumes-1] owns a dedicated
 *   `VolumeLockState` containing:
 *     - its own recursive `sched::Mutex` (tagged `kLockClassFat32`),
 *     - its own tear-free seqlock lock-owner breadcrumb `(tid, acquire_rip)`,
 *     - its own direct-mapped 4 KiB I/O staging buffer `io_scratch[4096]`,
 *     - its own single-sector FAT cache with atomic generation invalidation,
 *     - its own free-cluster allocation rover hint.
 *   A separate tiny `g_mount_table_mutex` (`Fat32MountGuard`,
 *   `kLockClassFat32Mount`) and `g_mount_lock.io_scratch[4096]` protect ONLY
 *   volume slot allocation / BPB probe / unmount / shutdown / format — NEVER
 *   held during reads, writes, creates, deletes, or lookups on mounted
 *   volumes. Lock ordering is strictly `kLockClassFat32Mount -> kLockClassFat32`
 *   (mount/retract paths acquire the target slot's volume lock to drain
 *   in-flight holders before mutating or zeroing slot state; never reverse). Two threads operating on
 *   distinct FAT32 volumes execute completely in parallel with zero cross-volume
 *   serialization and zero shared scratch buffers.
 *   All diagnostic logging (`KLOG_*` / `core::Log` / `SerialWrite`) is emitted
 *   strictly OUTSIDE every FAT32 mutex scope.
 */

#include "fs/fat32.h"

#include "diag/kdbg.h"
#include "drivers/storage/block.h"
#include "fs/fat32_geometry.h"
#include "fs/fat32_internal.h"
#include "fs/fat32_write_internal.h"
#include "log/klog.h"

#ifdef DUETOS_HOST_TEST
#include <atomic>
#include <chrono>
#include <cstring>
#include <mutex>
#include <thread>
#ifdef _MSC_VER
#include <intrin.h>
#endif
#else
#include "arch/x86_64/serial.h"
#include "core/init.h"
#include "diag/log_names.h"
#include "sched/sched.h"
#include "security/driver_domain.h"
#include "util/string.h"
#endif

namespace duetos::fs::fat32
{

namespace
{

#ifdef DUETOS_HOST_TEST
inline void HostSerialWrite(const char*) {}
inline void HostSerialWriteHex(u64) {}
inline void HostSerialWriteFatAttr(u64) {}

inline u64 HostThreadId()
{
    static std::atomic<u64> next_tid{1};
    thread_local u64 my_tid = next_tid.fetch_add(1, std::memory_order_relaxed);
    return my_tid;
}

inline u64 CurrentReturnAddress()
{
#ifdef _MSC_VER
    return reinterpret_cast<u64>(_ReturnAddress());
#else
    return reinterpret_cast<u64>(__builtin_return_address(0));
#endif
}
#else
inline u64 CurrentReturnAddress()
{
    return reinterpret_cast<u64>(__builtin_return_address(0));
}
#endif

// Volume registry. Flat array, handed out by Fat32Probe (slots 0..N-1)
// and Fat32MountForeignReadOnly (slots 1..N-1, NEVER slot 0).
// kMaxVolumes == 16 matches the block layer's cap.
#ifdef DUETOS_HOST_TEST
Volume g_volumes[kMaxVolumes] = {};
bool g_volume_used[kMaxVolumes] = {};
u32 g_volume_count = 0;
#else
constinit Volume g_volumes[kMaxVolumes] = {};
constinit bool g_volume_used[kMaxVolumes] = {};
constinit u32 g_volume_count = 0;
#endif

// Per-volume single-entry FAT sector cache. Protected for writes by that
// volume's mutex; invalidated in O(1) via an atomic generation counter so
// mount/format/shutdown paths can drop stale entries without taking the
// volume mutex.
struct FatSectorCache
{
    u64 gen = 1; // atomic invalidation counter; 0 reserved for invalid
    u64 cached_gen = 0;
    u32 block_handle = 0;
    u64 lba = 0;
    u32 sector_bytes = 0;
    u8 data[internal::kScratchBytes] = {};
};

struct LockOwnerBreadcrumb
{
    u64 seq = 0; // odd while updating, even when consistent
    u64 tid = ~u64{0};
    u64 acquire_rip = 0;
};

struct VolumeLockState
{
#ifdef DUETOS_HOST_TEST
    std::mutex mutex;
    std::atomic<u64> owner_host_tid{0};
#else
    sched::Mutex mutex = {.owner = nullptr, .waiters = {}, .class_id = duetos::sync::kLockClassFat32};
#endif
    LockOwnerBreadcrumb owner = {};
    alignas(16) u8 io_scratch[internal::kScratchBytes] = {};
    FatSectorCache fat_cache = {};
    u32 alloc_rover = 2;
};

struct MountLockState
{
#ifdef DUETOS_HOST_TEST
    std::mutex mutex;
    std::atomic<u64> owner_host_tid{0};
#else
    sched::Mutex mutex = {.owner = nullptr, .waiters = {}, .class_id = duetos::sync::kLockClassFat32Mount};
#endif
    LockOwnerBreadcrumb owner = {};
    alignas(16) u8 io_scratch[internal::kScratchBytes] = {};
};

#ifdef DUETOS_HOST_TEST
VolumeLockState g_volume_locks[kMaxVolumes] = {};
MountLockState g_mount_lock = {};
#else
constinit VolumeLockState g_volume_locks[kMaxVolumes] = {};
constinit MountLockState g_mount_lock = {};
#endif

void PublishLockOwner(LockOwnerBreadcrumb& b, u64 tid, u64 acquire_rip)
{
    const u64 seq = internal::AtomicLoadRelaxed(&b.seq);
    internal::AtomicStoreRelaxed(&b.seq, seq + 1);
    internal::AtomicFenceRelease();
    internal::AtomicStoreRelaxed(&b.tid, tid);
    internal::AtomicStoreRelaxed(&b.acquire_rip, acquire_rip);
    internal::AtomicStoreRelease(&b.seq, seq + 2);
}

void ClearLockOwner(LockOwnerBreadcrumb& b)
{
    PublishLockOwner(b, ~u64{0}, 0);
}

bool ReadLockOwnerSeqlock(const LockOwnerBreadcrumb& b, u64* tid_out, u64* rip_out)
{
    for (u32 attempt = 0; attempt < 64; ++attempt)
    {
        const u64 seq_before = internal::AtomicLoadAcquire(&b.seq);
        if ((seq_before & 1u) != 0)
            continue;
        const u64 cand_tid = internal::AtomicLoadRelaxed(&b.tid);
        const u64 cand_rip = internal::AtomicLoadRelaxed(&b.acquire_rip);
        internal::AtomicFenceAcquire();
        const u64 seq_after = internal::AtomicLoadAcquire(&b.seq);
        if (seq_before == seq_after)
        {
            if (cand_tid != ~u64{0})
            {
                *tid_out = cand_tid;
                *rip_out = cand_rip;
                return true;
            }
            return false;
        }
    }
    return false;
}

u32 ResolveVolumeSlot(const Volume* v)
{
    if (v == nullptr)
        return 0u;
    const usize addr = reinterpret_cast<usize>(v);
    const usize base = reinterpret_cast<usize>(&g_volumes[0]);
    const usize end = reinterpret_cast<usize>(&g_volumes[kMaxVolumes]);
    if (addr >= base && addr < end && ((addr - base) % sizeof(Volume)) == 0)
    {
        return static_cast<u32>((addr - base) / sizeof(Volume));
    }
    return v->block_handle % kMaxVolumes;
}

bool LockVolumeSlot(u32 slot, u64 acquire_rip)
{
    if (slot >= kMaxVolumes)
        return false;
    VolumeLockState& state = g_volume_locks[slot];
#ifdef DUETOS_HOST_TEST
    const u64 me = HostThreadId();
    if (state.owner_host_tid.load(std::memory_order_acquire) == me)
        return false;
    state.mutex.lock();
    state.owner_host_tid.store(me, std::memory_order_release);
    PublishLockOwner(state.owner, me, acquire_rip);
    return true;
#else
    sched::Task* me = sched::CurrentTask();
    if (me == nullptr)
        return false;
    if (internal::AtomicLoadAcquire(&state.mutex.owner) == me)
        return false;
    sched::MutexLock(&state.mutex);
    PublishLockOwner(state.owner, sched::CurrentTaskId(), acquire_rip);
    return true;
#endif
}

void UnlockVolumeSlot(u32 slot)
{
    if (slot >= kMaxVolumes)
        return;
    VolumeLockState& state = g_volume_locks[slot];
    ClearLockOwner(state.owner);
#ifdef DUETOS_HOST_TEST
    state.owner_host_tid.store(0, std::memory_order_release);
    state.mutex.unlock();
#else
    sched::MutexUnlock(&state.mutex);
#endif
}

// RAII recursive guard for an explicit volume slot index [0..kMaxVolumes).
// Safe to nest inside `Fat32MountGuard` (`kLockClassFat32Mount -> kLockClassFat32`)
// so mount/unmount/shutdown paths can drain any in-flight `Fat32VolumeGuard`
// holder on slot `slot` before initializing or zeroing `g_volumes[slot]`.
class VolumeSlotGuard
{
  public:
    explicit VolumeSlotGuard(u32 slot) : slot_(slot), owns_(LockVolumeSlot(slot, CurrentReturnAddress())) {}
    ~VolumeSlotGuard()
    {
        if (owns_)
            UnlockVolumeSlot(slot_);
    }
    VolumeSlotGuard(const VolumeSlotGuard&) = delete;
    VolumeSlotGuard& operator=(const VolumeSlotGuard&) = delete;

  private:
    u32 slot_ = kMaxVolumes;
    bool owns_ = false;
};

bool BeginBestEffortSlot(u32 slot, u64 timeout_ticks, u64 acquire_rip)
{
    if (slot >= kMaxVolumes)
        return false;
    VolumeLockState& state = g_volume_locks[slot];
#ifdef DUETOS_HOST_TEST
    const u64 me = HostThreadId();
    if (state.owner_host_tid.load(std::memory_order_acquire) == me)
        return false;
    if (state.mutex.try_lock())
    {
        state.owner_host_tid.store(me, std::memory_order_release);
        PublishLockOwner(state.owner, me, acquire_rip);
        return true;
    }
    const u64 max_ms = (timeout_ticks > 50u) ? 50u : timeout_ticks;
    for (u64 ms = 0; ms < max_ms; ++ms)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        if (state.mutex.try_lock())
        {
            state.owner_host_tid.store(me, std::memory_order_release);
            PublishLockOwner(state.owner, me, acquire_rip);
            return true;
        }
    }
    return false;
#else
    sched::Task* me = sched::CurrentTask();
    if (me == nullptr)
        return true;
    if (internal::AtomicLoadAcquire(&state.mutex.owner) == me)
        return false;
    if (!sched::MutexLockTimed(&state.mutex, timeout_ticks))
        return false;
    PublishLockOwner(state.owner, sched::CurrentTaskId(), acquire_rip);
    return true;
#endif
}

void EndBestEffortSlot(u32 slot)
{
    if (slot >= kMaxVolumes)
        return;
    VolumeLockState& state = g_volume_locks[slot];
#ifdef DUETOS_HOST_TEST
    const u64 me = HostThreadId();
    if (state.owner_host_tid.load(std::memory_order_acquire) != me)
        return;
    ClearLockOwner(state.owner);
    state.owner_host_tid.store(0, std::memory_order_release);
    state.mutex.unlock();
#else
    sched::Task* me = sched::CurrentTask();
    if (me == nullptr || internal::AtomicLoadAcquire(&state.mutex.owner) != me)
        return;
    ClearLockOwner(state.owner);
    sched::MutexUnlock(&state.mutex);
#endif
}

void InvalidateFatCacheImpl(const Volume* v)
{
    if (v != nullptr)
    {
        const u32 slot = ResolveVolumeSlot(v);
        (void)internal::AtomicBumpNonZeroGen(&g_volume_locks[slot].fat_cache.gen);
        internal::Fat32InvalidateClusterCursorCache(v);
        return;
    }
    for (u32 i = 0; i < kMaxVolumes; ++i)
        (void)internal::AtomicBumpNonZeroGen(&g_volume_locks[i].fat_cache.gen);
    internal::Fat32InvalidateClusterCursorCache(nullptr);
}

#ifdef DUETOS_HOST_TEST
bool HostLockVolume(const Volume* v)
{
    return LockVolumeSlot(ResolveVolumeSlot(v), CurrentReturnAddress());
}

void HostUnlockVolume(const Volume* v)
{
    UnlockVolumeSlot(ResolveVolumeSlot(v));
}

u8* HostVolumeScratch(const Volume* v)
{
    return g_volume_locks[ResolveVolumeSlot(v)].io_scratch;
}

u32 HostVolumeSlotIndex(const Volume* v)
{
    return ResolveVolumeSlot(v);
}

u32* HostVolumeAllocRover(const Volume* v)
{
    return &g_volume_locks[ResolveVolumeSlot(v)].alloc_rover;
}

void HostInvalidateFatCache(const Volume* v)
{
    InvalidateFatCacheImpl(v);
}

struct HostVolumeOpsRegistrar
{
    HostVolumeOpsRegistrar()
    {
        internal::g_host_volume_ops.lock = &HostLockVolume;
        internal::g_host_volume_ops.unlock = &HostUnlockVolume;
        internal::g_host_volume_ops.scratch = &HostVolumeScratch;
        internal::g_host_volume_ops.slot_index = &HostVolumeSlotIndex;
        internal::g_host_volume_ops.alloc_rover = &HostVolumeAllocRover;
        internal::g_host_volume_ops.invalidate_fat_cache = &HostInvalidateFatCache;
    }
};

const HostVolumeOpsRegistrar g_host_volume_ops_registrar{};
#endif

} // namespace

namespace internal
{

#ifdef DUETOS_HOST_TEST
// Unused fallback definitions to satisfy linker references from the legacy
// branch in fat32_internal.h when fat32.cpp IS linked. At runtime
// `g_host_volume_ops` is always populated before main(), so per-volume
// `VolumeLockState` buffers and mutexes are always used instead.
alignas(16) u8 g_scratch[4096] = {};

Fat32Guard::Fat32Guard() : owns_(LockVolumeSlot(0u, CurrentReturnAddress())) {}

Fat32Guard::~Fat32Guard()
{
    if (owns_)
        UnlockVolumeSlot(0u);
}

bool ReadSector(u32 handle, u64 lba)
{
    return ReadSectorInto(handle, lba, g_mount_lock.io_scratch);
}

void Fat32InvalidateFatCache()
{
    InvalidateFatCacheImpl(nullptr);
}
#else
Fat32VolumeGuard::Fat32VolumeGuard(const Volume* v)
{
    if (v == nullptr)
        return;
    slot_ = ResolveVolumeSlot(v);
    owns_ = LockVolumeSlot(slot_, CurrentReturnAddress());
}

Fat32VolumeGuard::~Fat32VolumeGuard()
{
    if (owns_)
        UnlockVolumeSlot(slot_);
}

u32 VolumeSlotIndex(const Volume* v)
{
    return ResolveVolumeSlot(v);
}

u8* VolumeScratch(const Volume* v)
{
    return g_volume_locks[ResolveVolumeSlot(v)].io_scratch;
}

u32* VolumeAllocRover(const Volume* v)
{
    return &g_volume_locks[ResolveVolumeSlot(v)].alloc_rover;
}

void Fat32InvalidateFatCache(const Volume* v)
{
    InvalidateFatCacheImpl(v);
}
#endif

Fat32MountGuard::Fat32MountGuard()
{
#ifdef DUETOS_HOST_TEST
    const u64 me = HostThreadId();
    if (g_mount_lock.owner_host_tid.load(std::memory_order_acquire) == me)
    {
        owns_ = false;
        return;
    }
    g_mount_lock.mutex.lock();
    g_mount_lock.owner_host_tid.store(me, std::memory_order_release);
    owns_ = true;
    PublishLockOwner(g_mount_lock.owner, me, CurrentReturnAddress());
#else
    sched::Task* me = sched::CurrentTask();
    if (me == nullptr || AtomicLoadAcquire(&g_mount_lock.mutex.owner) == me)
    {
        owns_ = false;
        return;
    }
    sched::MutexLock(&g_mount_lock.mutex);
    owns_ = true;
    PublishLockOwner(g_mount_lock.owner, sched::CurrentTaskId(), CurrentReturnAddress());
#endif
}

Fat32MountGuard::~Fat32MountGuard()
{
    if (!owns_)
        return;
    ClearLockOwner(g_mount_lock.owner);
#ifdef DUETOS_HOST_TEST
    g_mount_lock.owner_host_tid.store(0, std::memory_order_release);
    g_mount_lock.mutex.unlock();
#else
    sched::MutexUnlock(&g_mount_lock.mutex);
#endif
}

u8* MountScratch()
{
    return g_mount_lock.io_scratch;
}

// Volatile-zero / volatile-copy — prevent clang from lowering a byte loop
// into libc memset/memcpy, which the freestanding kernel does not link.
void VZero(void* p, u64 n)
{
    auto* b = reinterpret_cast<volatile u8*>(p);
    for (u64 i = 0; i < n; ++i)
        b[i] = 0;
}

void CopyEntry(DirEntry& dst, const DirEntry& src)
{
    constexpr u64 kWords = sizeof(DirEntry) / 8;
    constexpr u64 kTailBytes = sizeof(DirEntry) % 8;
    auto* dw = reinterpret_cast<volatile u64*>(&dst);
    const auto* sw = reinterpret_cast<const volatile u64*>(&src);
    for (u64 i = 0; i < kWords; ++i)
        dw[i] = sw[i];
    if constexpr (kTailBytes != 0)
    {
        auto* db = reinterpret_cast<volatile u8*>(&dst) + kWords * 8;
        const auto* sb = reinterpret_cast<const volatile u8*>(&src) + kWords * 8;
        for (u64 i = 0; i < kTailBytes; ++i)
            db[i] = sb[i];
    }
}

u16 LeU16(const u8* p)
{
    return static_cast<u16>(p[0] | (u16(p[1]) << 8));
}

u32 LeU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}

bool ReadSectorInto(u32 handle, u64 lba, u8* dst)
{
    return drivers::storage::BlockDeviceRead(handle, lba, 1, dst) == 0;
}

bool ReadCluster(const Volume& v, u32 cluster)
{
    if (cluster < 2 || !ValidateGeometry(v, kScratchBytes))
        return false;
    // A chain link past the BPB-declared volume may still be on the device:
    // never read (and so never write back) a cluster outside the volume.
    if ((u64(v.total_sectors) - v.data_start_sector) / v.sectors_per_cluster + 2u <= cluster)
        return false;
    u8* const scratch = g_volume_locks[ResolveVolumeSlot(&v)].io_scratch;
    const u64 lba = v.data_start_sector + u64(cluster - 2) * v.sectors_per_cluster;
    return drivers::storage::BlockDeviceRead(v.block_handle, lba, v.sectors_per_cluster, scratch) == 0;
}

namespace
{

// Read the raw 28-bit FAT entry for `cluster` through the volume's FAT
// sector cache. False on an I/O error or an entry outside the first FAT
// copy (*out untouched). Caller holds `v`'s volume guard.
bool ReadFatRaw(const Volume& v, u32 cluster, u32* out)
{
    if (!ValidateGeometry(v, kScratchBytes))
        return false;
    // ML-06: compute the FAT byte offset in 64-bit so a hostile/unmasked
    // cluster (>= 0x40000000) can't wrap the multiply. Mirrors exfat.cpp:346.
    const u64 byte_off = u64(cluster) * 4;
    const u64 sec_off = byte_off / v.bytes_per_sector;
    const u32 byte_in_sec = static_cast<u32>(byte_off % v.bytes_per_sector);
    if (byte_in_sec + 4 > v.bytes_per_sector)
        return false;
    // An entry past the first FAT copy would be read from the next copy or
    // from data sectors: refuse it instead (mirrors WriteFatEntry).
    if (sec_off >= v.fat_size_sectors)
        return false;
    const u64 lba = v.reserved_sectors + sec_off;

    VolumeLockState& state = g_volume_locks[ResolveVolumeSlot(&v)];
    FatSectorCache& cache = state.fat_cache;
    const u64 cur_gen = AtomicLoadAcquire(&cache.gen);

    if (cache.cached_gen == cur_gen && cache.block_handle == v.block_handle && cache.lba == lba &&
        cache.sector_bytes == v.bytes_per_sector)
    {
        *out = LeU32(cache.data + byte_in_sec) & 0x0FFFFFFFu;
        return true;
    }

    if (!ReadSectorInto(v.block_handle, lba, state.io_scratch))
        return false;

    const u32 cache_bytes = (v.bytes_per_sector <= kScratchBytes) ? v.bytes_per_sector : kScratchBytes;
#ifdef DUETOS_HOST_TEST
    std::memcpy(cache.data, state.io_scratch, cache_bytes);
#else
    memcpy(cache.data, state.io_scratch, cache_bytes);
#endif
    cache.block_handle = v.block_handle;
    cache.lba = lba;
    cache.sector_bytes = v.bytes_per_sector;
    cache.cached_gen = (cache_bytes == v.bytes_per_sector && AtomicLoadAcquire(&cache.gen) == cur_gen) ? cur_gen : 0u;

    *out = LeU32(state.io_scratch + byte_in_sec) & 0x0FFFFFFFu;
    return true;
}

} // namespace

u32 ReadFatEntry(const Volume& v, u32 cluster)
{
    u32 entry = 0;
    return ReadFatRaw(v, cluster, &entry) ? entry : 0x0FFFFFFFu;
}

FatLink ReadFatLink(const Volume& v, u32 cluster, u32* out_next)
{
    if (!ValidateGeometry(v, kScratchBytes))
        return FatLink::Error;
    // Data clusters are [2, cluster_end); ValidateGeometry bounds the count
    // to 28 bits, so cluster_end never reaches the 0x0FFFFFF7 bad mark.
    const u64 cluster_end = (u64(v.total_sectors) - v.data_start_sector) / v.sectors_per_cluster + 2u;
    if (cluster < 2 || u64(cluster) >= cluster_end)
        return FatLink::Error;
    u32 entry = 0;
    if (!ReadFatRaw(v, cluster, &entry))
    {
        KLOG_WARN_V("fs/fat32", "FAT link read failed; chain walk aborted at cluster", cluster);
        return FatLink::Error;
    }
    if (entry >= 0x0FFFFFF8u)
        return FatLink::End;
    // 0 (free), 1 (reserved), 0x0FFFFFF0..0x0FFFFFF7 (reserved / bad) and any
    // link past the volume are corruption, never a tail.
    if (entry < 2 || u64(entry) >= cluster_end)
    {
        KLOG_WARN_V("fs/fat32", "FAT link invalid (free, reserved, bad or past the volume) at cluster", cluster);
        return FatLink::Error;
    }
    *out_next = entry;
    return FatLink::Next;
}

} // namespace internal

bool Fat32BeginBestEffort(u64 timeout_ticks)
{
    return BeginBestEffortSlot(0u, timeout_ticks, CurrentReturnAddress());
}

void Fat32EndBestEffort()
{
    EndBestEffortSlot(0u);
}

bool Fat32BeginBestEffortForVolume(const Volume* v, u64 timeout_ticks)
{
    if (v == nullptr)
        return false;
    return BeginBestEffortSlot(ResolveVolumeSlot(v), timeout_ticks, CurrentReturnAddress());
}

void Fat32EndBestEffortForVolume(const Volume* v)
{
    if (v == nullptr)
        return;
    EndBestEffortSlot(ResolveVolumeSlot(v));
}

using namespace internal;

void Fat32DriverLockOwner(u64* tid_out, u64* acquire_rip_out)
{
    u64 tid = ~u64{0};
    u64 rip = 0;

    bool found = false;
    for (u32 i = 0; i < kMaxVolumes; ++i)
    {
        if (ReadLockOwnerSeqlock(g_volume_locks[i].owner, &tid, &rip))
        {
            found = true;
            break;
        }
    }
    if (!found)
    {
        (void)ReadLockOwnerSeqlock(g_mount_lock.owner, &tid, &rip);
    }

    if (tid_out != nullptr)
        *tid_out = tid;
    if (acquire_rip_out != nullptr)
        *acquire_rip_out = rip;
}

namespace
{

// Every registry change (probe, foreign mount, forget) ends here, so it is
// also where the reserved-path gate retires its cached identity verdicts
// (fs/system_reserved.h). The selected volumes are published separately by
// internal::Fat32SetSelectedVolumes.
void RecomputeVolumeHighWater()
{
    u32 high = 0;
    for (u32 i = 0; i < kMaxVolumes; ++i)
    {
        if (AtomicLoadRelaxed(&g_volume_used[i]))
            high = i + 1;
    }
    AtomicStoreRelease(&g_volume_count, high);
    Fat32ReservedRegistryChanged();
}

// Find the lowest free registry slot in [min_slot, kMaxVolumes).
// Owned volumes pass min_slot = 0; foreign read-only mounts pass
// min_slot = 1 so slot 0 can never hold a foreign partition.
u32 FindFreeVolumeSlot(u32 min_slot)
{
    for (u32 i = min_slot; i < kMaxVolumes; ++i)
    {
        if (!AtomicLoadRelaxed(&g_volume_used[i]))
            return i;
    }
    return kMaxVolumes;
}

// Parse LBA 0 of `block_handle` into `v` using caller-supplied direct-mapped
// `scratch` (`kScratchBytes`), validating all BPB geometry invariants through
// `ValidateGeometry`. Never emits logs while the mount mutex is held; returns
// failure details via `fail_msg_out` / `geom_out` for post-unlock logging.
bool ParseAndValidateBpb(u32 block_handle, Volume& v, u8* scratch, const char** fail_msg_out, GeometryStatus* geom_out)
{
    VZero(&v, sizeof(v));
    if (fail_msg_out != nullptr)
        *fail_msg_out = nullptr;
    if (geom_out != nullptr)
        *geom_out = GeometryStatus::Ok;

    const u32 dev_sector_size = drivers::storage::BlockDeviceSectorSize(block_handle);
    if (dev_sector_size < kMinSectorBytes || dev_sector_size > kScratchBytes || !IsPowerOfTwo(dev_sector_size))
    {
        if (fail_msg_out != nullptr)
            *fail_msg_out = "probe: unsupported block-device sector size";
        return false;
    }

    if (!ReadSectorInto(block_handle, 0, scratch))
    {
        if (fail_msg_out != nullptr)
            *fail_msg_out = "probe: LBA 0 read failed";
        return false;
    }

    if (scratch[510] != 0x55 || scratch[511] != 0xAA)
        return false;

    const u8* ft = scratch + 82;
    if (ft[0] != 'F' || ft[1] != 'A' || ft[2] != 'T' || ft[3] != '3' || ft[4] != '2')
        return false;

    v.block_handle = block_handle;
    v.bytes_per_sector = LeU16(scratch + 11);
    v.sectors_per_cluster = scratch[13];
    v.reserved_sectors = LeU16(scratch + 14);
    v.num_fats = scratch[16];
    v.fat_size_sectors = LeU32(scratch + 36);
    v.total_sectors = LeU32(scratch + 32);
    v.root_cluster = LeU32(scratch + 44);

    if (!ComputeDataStartSector(v.reserved_sectors, v.num_fats, v.fat_size_sectors, &v.data_start_sector))
    {
        if (fail_msg_out != nullptr)
            *fail_msg_out = "BPB data_start_sector overflows u32 — refusing volume";
        return false;
    }

    const GeometryStatus geom = CheckGeometry(v, kScratchBytes);
    if (geom != GeometryStatus::Ok)
    {
        if (fail_msg_out != nullptr)
            *fail_msg_out = "BPB failed ValidateGeometry — refusing volume";
        if (geom_out != nullptr)
            *geom_out = geom;
        return false;
    }

    if (v.bytes_per_sector != dev_sector_size)
    {
        if (fail_msg_out != nullptr)
            *fail_msg_out = "BPB bytes_per_sector mismatches block device — refusing volume";
        return false;
    }

    v.volume_id = LeU32(scratch + 67);
    for (u32 i = 0; i < 11; ++i)
        v.volume_label[i] = static_cast<char>(scratch[71 + i]);
    v.volume_label[11] = '\0';
    return true;
}

void LogEntry(const DirEntry& e)
{
#ifdef DUETOS_HOST_TEST
    HostSerialWrite(e.name);
    HostSerialWriteHex(static_cast<u64>(e.attributes));
    HostSerialWriteFatAttr(static_cast<u64>(e.attributes));
#else
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    SerialWrite("[fs/fat32]   - ");
    SerialWrite(e.name);
    SerialWrite("  attr=");
    SerialWriteHex(static_cast<u64>(e.attributes));
    ::duetos::core::SerialWriteFatAttr(static_cast<u64>(e.attributes));
    SerialWrite("  first_cluster=");
    SerialWriteHex(static_cast<u64>(e.first_cluster));
    SerialWrite("  size=");
    SerialWriteHex(static_cast<u64>(e.size_bytes));
    SerialWrite("\n");
#endif
}

} // namespace


bool Fat32VolumeIsReadOnly(const Volume* v)
{
    return v == nullptr || v->read_only;
}

namespace
{

void RunSelectionHook(bool full_pass);
void NoteRegistryChangedForSelection();

// Fat32Probe body. `run_selection`: a single probe re-runs system-volume
// selection after adopting a new owned volume; the probe-all pass runs it
// once at the end instead (fs/system_volume.h).
bool ProbeImpl(u32 block_handle, u32* out_index, bool run_selection)
{
    KLOG_TRACE_SCOPE("fs/fat32", "Fat32Probe");

    enum class Outcome : u8
    {
        Adopted,
        AlreadyMounted,
        RegistryFull,
        BpbFailed,
        Foreign,
        RootWalkFailed,
    };

    Outcome outcome = Outcome::BpbFailed;
    const char* bpb_fail_msg = nullptr;
    GeometryStatus bpb_geom = GeometryStatus::Ok;
    u32 adopted_slot = kMaxVolumes;
    u32 foreign_vol_id = 0;
    u32 log_bps = 0;
    u32 log_spc = 0;
    u32 log_res = 0;
    u32 log_fat_size = 0;
    u32 log_root_cluster = 0;
    u32 log_data_start = 0;

    const bool want_read_only = !drivers::storage::BlockDeviceIsWritable(block_handle);

    {
        Fat32MountGuard guard;
        for (u32 i = 0; i < kMaxVolumes; ++i)
        {
            if (AtomicLoadRelaxed(&g_volume_used[i]) && g_volumes[i].block_handle == block_handle &&
                g_volumes[i].read_only == want_read_only)
            {
                adopted_slot = i;
                outcome = Outcome::AlreadyMounted;
                break;
            }
        }

        if (outcome != Outcome::AlreadyMounted)
        {
            const u32 slot = FindFreeVolumeSlot(/*min_slot=*/0);
            if (slot >= kMaxVolumes)
            {
                outcome = Outcome::RegistryFull;
            }
            else
            {
                VolumeSlotGuard slot_guard(slot);
                Volume& v = g_volumes[slot];
                if (!ParseAndValidateBpb(block_handle, v, MountScratch(), &bpb_fail_msg, &bpb_geom))
                {
                    VZero(&v, sizeof(v));
                    outcome = Outcome::BpbFailed;
                }
                else if (!Fat32VolumeIsDuetOsOwned(&v))
                {
                    foreign_vol_id = v.volume_id;
                    VZero(&v, sizeof(v));
                    outcome = Outcome::Foreign;
                }
                else
                {
                    v.read_only = want_read_only;
                    g_volume_locks[slot].alloc_rover = 2;
                    Fat32InvalidateFatCache(&v);
                    // Fresh mount: fresh slot-generation base (no identity
                    // from an earlier mount in this slot can match).
                    Fat32SlotGenerationReset(&v, /*unmount=*/false);
                    // Not cleanly unmounted: settle torn-rename twins and
                    // freeze any other shared chain before first use (and
                    // before the root snapshot is taken).
                    internal_write::Fat32ReconcileSharedChains(v);
                    if (!WalkRootIntoSnapshot(v, v.root_cluster))
                    {
                        VZero(&v, sizeof(v));
                        outcome = Outcome::RootWalkFailed;
                    }
                    else
                    {
                        log_bps = v.bytes_per_sector;
                        log_spc = v.sectors_per_cluster;
                        log_res = v.reserved_sectors;
                        log_fat_size = v.fat_size_sectors;
                        log_root_cluster = v.root_cluster;
                        log_data_start = v.data_start_sector;
                        AtomicStoreRelease(&g_volume_used[slot], true);
                        RecomputeVolumeHighWater();
                        Fat32InvalidateFatCache(&v);
                        Fat32InvalidatePathCache(&v);
                        adopted_slot = slot;
                        outcome = Outcome::Adopted;
                    }
                }
            }
        }
    }

    if (outcome == Outcome::AlreadyMounted)
    {
        if (out_index != nullptr)
            *out_index = adopted_slot;
        return true;
    }
    if (outcome == Outcome::RegistryFull)
    {
        core::Log(core::LogLevel::Error, "fs/fat32", "volume registry full");
        return false;
    }
    if (outcome == Outcome::BpbFailed)
    {
        if (bpb_fail_msg != nullptr)
            core::Log(core::LogLevel::Warn, "fs/fat32", bpb_fail_msg);
        if (bpb_geom != GeometryStatus::Ok)
            KLOG_DEBUG_S("fs/fat32", "ValidateGeometry failure", "status", GeometryStatusName(bpb_geom));
        return false;
    }
    if (outcome == Outcome::Foreign)
    {
#ifdef DUETOS_HOST_TEST
        HostSerialWrite("[fs/fat32] foreign FAT volume");
        HostSerialWriteHex(static_cast<u64>(block_handle));
        HostSerialWriteHex(static_cast<u64>(foreign_vol_id));
#else
        using arch::SerialWrite;
        SerialWrite("[fs/fat32] foreign FAT volume (no DuetOS marker) — not adopting; handle=");
        arch::SerialWriteHex(static_cast<u64>(block_handle));
        SerialWrite(" volume_id=");
        arch::SerialWriteHex(static_cast<u64>(foreign_vol_id));
        SerialWrite("\n");
#endif
        return false;
    }
    if (outcome == Outcome::RootWalkFailed)
    {
        core::Log(core::LogLevel::Error, "fs/fat32", "root directory walk failed");
        return false;
    }

#ifdef DUETOS_HOST_TEST
    (void)log_bps;
    (void)log_spc;
    (void)log_res;
    (void)log_fat_size;
    (void)log_root_cluster;
    (void)log_data_start;
#else
    {
        using arch::SerialWrite;
        SerialWrite("[fs/fat32] volume:");
        SerialWrite(" handle=");
        arch::SerialWriteHex(static_cast<u64>(block_handle));
        SerialWrite(" bps=");
        arch::SerialWriteHex(static_cast<u64>(log_bps));
        SerialWrite(" spc=");
        arch::SerialWriteHex(static_cast<u64>(log_spc));
        SerialWrite(" res=");
        arch::SerialWriteHex(static_cast<u64>(log_res));
        SerialWrite(" fat_size=");
        arch::SerialWriteHex(static_cast<u64>(log_fat_size));
        SerialWrite(" root_cluster=");
        arch::SerialWriteHex(static_cast<u64>(log_root_cluster));
        SerialWrite(" data_start=");
        arch::SerialWriteHex(static_cast<u64>(log_data_start));
        SerialWrite("\n");
    }
#endif

    // Log root snapshot entries outside any held mutex by copying one entry
    // at a time (~144 B stack) under the volume's own lock.
    const Volume* vol = Fat32Volume(adopted_slot);
    if (vol != nullptr)
    {
        for (u32 i = 0; i < kMaxDirEntries; ++i)
        {
            DirEntry entry_copy{};
            bool has_entry = false;
            {
                Fat32VolumeGuard vguard(vol);
                if (i < vol->root_entry_count)
                {
                    CopyEntry(entry_copy, vol->root_entries[i]);
                    has_entry = true;
                }
            }
            if (!has_entry)
                break;
            LogEntry(entry_copy);
        }
    }

    if (out_index != nullptr)
        *out_index = adopted_slot;
    drivers::storage::BlockOwnedRegionAdd(block_handle, 0, drivers::storage::BlockDeviceSectorCount(block_handle),
                                          "fat32-system");
    NoteRegistryChangedForSelection();
    if (run_selection)
        RunSelectionHook(/*full_pass=*/false);
    return true;
}

} // namespace

bool Fat32Probe(u32 block_handle, u32* out_index)
{
    return ProbeImpl(block_handle, out_index, /*run_selection=*/true);
}

namespace
{

// System-volume selection state (fs/system_volume.cpp decides; see
// fat32_internal.h Fat32SelectionState). Each selected volume is held as
// (block generation << 32) | (registry slot << 16) | block handle in one
// word: a forget / re-probe that reuses the slot for another device, or a
// device unplugged and replaced behind the same handle (BlockDeviceUnregister
// / Reattach bump the generation, and the FAT32 volume is not forgotten on
// unregister), can never make the old selection resolve. Written by the
// selection pass (serialised by g_selection_running); read lock-free by the
// guard / tpm / boot-slot writers and by the reserved-path gate.
constexpr u64 kNoSelection = ~u64{0};
static_assert(kMaxVolumes <= 0xFFFFu && drivers::storage::kBlockMaxDevices <= 0xFFFFu);
constinit u64 g_selected_system = kNoSelection;
constinit u64 g_selected_esp = kNoSelection;
constinit u8 g_selection_state = static_cast<u8>(internal::Fat32SelectionState::Unresolved);
constinit bool g_selection_pending = true;      // registry changed since the last selection run
constinit bool g_selection_full_wanted = false; // a deferred legacy adoption waits for a full pass
constinit u8 g_selection_verdict = internal::kFat32NoSelectionVerdict;
constinit bool g_selection_running = false;
constinit internal::Fat32SelectionHook g_selection_hook = nullptr;
// Block device generation each handle had when a probe-all pass last
// visited it (0 = never): the late storage pass probes only what changed.
constinit u32 g_probe_all_seen_gen[drivers::storage::kBlockMaxDevices] = {};

void NoteRegistryChangedForSelection()
{
    AtomicStoreRelease(&g_selection_pending, true);
}

void RunSelectionHook(bool full_pass)
{
    const internal::Fat32SelectionHook hook = AtomicLoadAcquire(&g_selection_hook);
    if (hook == nullptr)
        return; // host tests without the hook keep no selection
    for (;;)
    {
        if (AtomicLoadAcquire(&g_selection_state) == static_cast<u8>(internal::Fat32SelectionState::Revoked))
            return;
        bool due = AtomicExchangeAcqRel(&g_selection_pending, false);
        if (full_pass && AtomicExchangeAcqRel(&g_selection_full_wanted, false))
            due = true;
        if (!due)
            return;
        if (AtomicExchangeAcqRel(&g_selection_running, true))
        {
            // Another task is deciding; it re-checks `pending` when done.
            AtomicStoreRelease(&g_selection_pending, true);
            return;
        }
        hook(full_pass);
        AtomicStoreRelease(&g_selection_running, false);
    }
}

} // namespace

void Fat32ProbeAllBlockDevices()
{
    KLOG_TRACE_SCOPE("fs/fat32", "Fat32ProbeAllBlockDevices");
    const u32 block_count = drivers::storage::BlockDeviceCount();
    for (u32 h = 0; h < block_count; ++h)
    {
        (void)ProbeImpl(h, nullptr, /*run_selection=*/false);
        if (h < drivers::storage::kBlockMaxDevices)
            AtomicStoreRelease(&g_probe_all_seen_gen[h], drivers::storage::BlockDeviceGeneration(h));
    }
    // One selection run over every registered device (fs/system_volume.cpp
    // registers the hook): the only place a selection may be made.
    RunSelectionHook(/*full_pass=*/true);
}

void Fat32ProbeNewBlockDevices()
{
    KLOG_TRACE_SCOPE("fs/fat32", "Fat32ProbeNewBlockDevices");
    const u32 block_count = drivers::storage::BlockDeviceCount();
    for (u32 h = 0; h < block_count && h < drivers::storage::kBlockMaxDevices; ++h)
    {
        const u32 gen = drivers::storage::BlockDeviceGeneration(h);
        if (gen == 0u || AtomicLoadAcquire(&g_probe_all_seen_gen[h]) == gen ||
            !drivers::storage::BlockDeviceIsAlive(h) || drivers::storage::BlockDeviceIsRamBacked(h))
            continue;
        (void)ProbeImpl(h, nullptr, /*run_selection=*/false);
        AtomicStoreRelease(&g_probe_all_seen_gen[h], gen);
    }
    // A selected volume whose device vanished (unregistered, replaced: the
    // device generation is part of the selection) adopts nothing, and the
    // block layer tells the FS nothing, so nothing would set `pending`:
    // notice it here so the run below revokes (and runs the revoke hooks).
    const auto state = static_cast<internal::Fat32SelectionState>(AtomicLoadAcquire(&g_selection_state));
    if ((state == internal::Fat32SelectionState::Selected || state == internal::Fat32SelectionState::Provisional) &&
        (Fat32SystemVolume() == nullptr || (internal::Fat32SelectionHasEsp() && Fat32EspVolume() == nullptr)))
        NoteRegistryChangedForSelection();
    // Every device not visited here was visited at its current generation
    // by an earlier pass, so this is a full pass too. No-op when nothing
    // was adopted, vanished or requested (RunSelectionHook checks).
    RunSelectionHook(/*full_pass=*/true);
}

bool Fat32MountForeignReadOnly(u32 block_handle, u32* out_index)
{
    KLOG_TRACE_SCOPE("fs/fat32", "Fat32MountForeignReadOnly");

    enum class Outcome : u8
    {
        Mounted,
        AlreadyMounted,
        RegistryFull,
        BpbFailed,
        RootWalkFailed,
    };

    Outcome outcome = Outcome::BpbFailed;
    const char* bpb_fail_msg = nullptr;
    GeometryStatus bpb_geom = GeometryStatus::Ok;
    u32 mounted_slot = kMaxVolumes;
    u32 log_vol_id = 0;

    {
        Fat32MountGuard guard;
        for (u32 i = 1; i < kMaxVolumes; ++i)
        {
            if (AtomicLoadRelaxed(&g_volume_used[i]) && g_volumes[i].block_handle == block_handle &&
                g_volumes[i].read_only)
            {
                mounted_slot = i;
                outcome = Outcome::AlreadyMounted;
                break;
            }
        }

        if (outcome != Outcome::AlreadyMounted)
        {
            // Foreign interop mounts ALWAYS land at slot >= 1 (NEVER slot 0).
            const u32 slot = FindFreeVolumeSlot(/*min_slot=*/1);
            if (slot >= kMaxVolumes)
            {
                outcome = Outcome::RegistryFull;
            }
            else
            {
                VolumeSlotGuard slot_guard(slot);
                Volume& v = g_volumes[slot];
                if (!ParseAndValidateBpb(block_handle, v, MountScratch(), &bpb_fail_msg, &bpb_geom))
                {
                    VZero(&v, sizeof(v));
                    outcome = Outcome::BpbFailed;
                }
                else
                {
                    v.read_only = true;
                    g_volume_locks[slot].alloc_rover = 2;
                    Fat32InvalidateFatCache(&v);
                    // Fresh mount: fresh slot-generation base (no identity
                    // from an earlier mount in this slot can match).
                    Fat32SlotGenerationReset(&v, /*unmount=*/false);
                    if (!WalkRootIntoSnapshot(v, v.root_cluster))
                    {
                        VZero(&v, sizeof(v));
                        outcome = Outcome::RootWalkFailed;
                    }
                    else
                    {
                        log_vol_id = v.volume_id;
                        AtomicStoreRelease(&g_volume_used[slot], true);
                        RecomputeVolumeHighWater();
                        Fat32InvalidateFatCache(&v);
                        Fat32InvalidatePathCache(&v);
                        mounted_slot = slot;
                        outcome = Outcome::Mounted;
                    }
                }
            }
        }
    }

    if (outcome == Outcome::AlreadyMounted)
    {
        if (out_index != nullptr)
            *out_index = mounted_slot;
        return true;
    }
    if (outcome == Outcome::RegistryFull)
    {
        core::Log(core::LogLevel::Error, "fs/fat32", "foreign RO mount: volume registry full");
        return false;
    }
    if (outcome == Outcome::BpbFailed)
    {
        if (bpb_fail_msg != nullptr)
            core::Log(core::LogLevel::Warn, "fs/fat32", bpb_fail_msg);
        if (bpb_geom != GeometryStatus::Ok)
            KLOG_DEBUG_S("fs/fat32", "ValidateGeometry failure", "status", GeometryStatusName(bpb_geom));
        return false;
    }
    if (outcome == Outcome::RootWalkFailed)
    {
        core::Log(core::LogLevel::Error, "fs/fat32", "foreign RO mount: root directory walk failed");
        return false;
    }

    if (out_index != nullptr)
        *out_index = mounted_slot;

#ifdef DUETOS_HOST_TEST
    (void)log_vol_id;
#else
    {
        using arch::SerialWrite;
        SerialWrite("[fs/fat32] foreign FAT volume mounted READ-ONLY: handle=");
        arch::SerialWriteHex(static_cast<u64>(block_handle));
        SerialWrite(" slot=");
        arch::SerialWriteHex(static_cast<u64>(mounted_slot));
        SerialWrite(" volume_id=");
        arch::SerialWriteHex(static_cast<u64>(log_vol_id));
        SerialWrite("\n");
    }
#endif
    return true;
}

u32 Fat32VolumeCount()
{
    return AtomicLoadAcquire(&g_volume_count);
}

const Volume* Fat32Volume(u32 index)
{
    if (index >= kMaxVolumes || !AtomicLoadAcquire(&g_volume_used[index]))
        return nullptr;
    return &g_volumes[index];
}

namespace
{

u64 PackSelection(const Volume* v)
{
    if (v == nullptr)
        return kNoSelection;
    const usize addr = reinterpret_cast<usize>(v);
    const usize base = reinterpret_cast<usize>(&g_volumes[0]);
    const usize end = reinterpret_cast<usize>(&g_volumes[kMaxVolumes]);
    if (addr < base || addr >= end || ((addr - base) % sizeof(Volume)) != 0)
        return kNoSelection; // only a registry volume can be selected
    if (v->block_handle > 0xFFFFu)
        return kNoSelection;
    const u64 slot = (addr - base) / sizeof(Volume);
    const u64 gen = drivers::storage::BlockDeviceGeneration(v->block_handle);
    return (gen << 32) | (slot << 16) | v->block_handle;
}

u32 SelectionHandle(u64 packed)
{
    return static_cast<u32>(packed & 0xFFFFu);
}

const Volume* ResolveSelection(u64 packed)
{
    if (packed == kNoSelection)
        return nullptr;
    const u64 slot = (packed >> 16) & 0xFFFFu;
    if (slot >= kMaxVolumes || !AtomicLoadAcquire(&g_volume_used[slot]))
        return nullptr;
    const Volume* v = &g_volumes[slot];
    if (v->block_handle != SelectionHandle(packed) || v->read_only)
        return nullptr;
    // The same device generation as at selection: an unplug / replace
    // behind the same handle no longer resolves.
    if (drivers::storage::BlockDeviceGeneration(v->block_handle) != static_cast<u32>(packed >> 32))
        return nullptr;
    return v;
}

} // namespace

const Volume* Fat32SystemVolume()
{
    return ResolveSelection(AtomicLoadAcquire(&g_selected_system));
}

const Volume* Fat32EspVolume()
{
    return ResolveSelection(AtomicLoadAcquire(&g_selected_esp));
}

namespace internal
{

void Fat32SetSelectedVolumes(const Volume* system, const Volume* esp, Fat32SelectionState state)
{
    const bool keeps = (state == Fat32SelectionState::Selected || state == Fat32SelectionState::Provisional);
    const u64 sys_packed = keeps ? PackSelection(system) : kNoSelection;
    const u64 esp_packed = (keeps && sys_packed != kNoSelection) ? PackSelection(esp) : kNoSelection;
    if (keeps && sys_packed == kNoSelection)
        state = Fat32SelectionState::Unresolved; // not a registry volume: nothing to keep
    AtomicStoreRelease(&g_selected_system, sys_packed);
    AtomicStoreRelease(&g_selected_esp, esp_packed);
    Fat32ReservedSetSelectedHandles(sys_packed == kNoSelection ? kNoSelectedHandle : SelectionHandle(sys_packed),
                                    esp_packed == kNoSelection ? kNoSelectedHandle : SelectionHandle(esp_packed));
    AtomicStoreRelease(&g_selection_state, static_cast<u8>(state));
    Fat32ReservedRegistryChanged();
}

Fat32SelectionState Fat32SelectionStateNow()
{
    return static_cast<Fat32SelectionState>(AtomicLoadAcquire(&g_selection_state));
}

bool Fat32ProbeAllSaw(u32 block_handle)
{
    if (block_handle >= drivers::storage::kBlockMaxDevices)
        return false;
    const u32 gen = drivers::storage::BlockDeviceGeneration(block_handle);
    return gen != 0u && AtomicLoadAcquire(&g_probe_all_seen_gen[block_handle]) == gen;
}

void Fat32SelectionSetVerdict(u8 verdict)
{
    AtomicStoreRelease(&g_selection_verdict, verdict);
}

u8 Fat32SelectionVerdict()
{
    return AtomicLoadAcquire(&g_selection_verdict);
}

bool Fat32SelectionHasEsp()
{
    return AtomicLoadAcquire(&g_selected_esp) != kNoSelection;
}

void Fat32SelectionRequestPass()
{
    AtomicStoreRelease(&g_selection_full_wanted, true);
}

void Fat32SetSelectionHook(Fat32SelectionHook fn)
{
    AtomicStoreRelease(&g_selection_hook, fn);
}

} // namespace internal

namespace internal
{

u32 Fat32ScopeLockVolume(const Volume* v, bool* owns_out)
{
    const u32 slot = ResolveVolumeSlot(v);
    const bool owns = LockVolumeSlot(slot, CurrentReturnAddress());
    if (owns_out != nullptr)
        *owns_out = owns;
    return slot;
}

void Fat32ScopeUnlockVolume(u32 slot)
{
    UnlockVolumeSlot(slot);
}

} // namespace internal

namespace
{

// Teardown body shared by the by-handle and by-slot forget entry points.
// Caller holds Fat32MountGuard and has checked that slot `i` is used.
void ForgetUsedSlotLocked(u32 i)
{
    // Clear in place without shifting higher slots down: shifting
    // would invalidate active mount-table indices AND could slide a
    // foreign read-only volume from slot >= 1 down into slot 0.
    //
    // Unpublish the slot first so new Fat32Volume(i) lookups immediately
    // return nullptr, then acquire slot i's per-volume lock
    // (`kLockClassFat32Mount -> kLockClassFat32`) to drain any in-flight
    // Fat32VolumeGuard holder before invalidating caches and zeroing
    // g_volumes[i].
    //
    // Reap before invalidating: freeing unreferenced orphan chains
    // (Fat32SlotGenerationReset with unmount) reads and writes FAT
    // entries through the FAT cache, so invalidating first would let
    // the reap refill the cache for a slot about to be zeroed and
    // reused by the next mount.
    AtomicStoreRelease(&g_volume_used[i], false);
    {
        VolumeSlotGuard slot_guard(i);
        Fat32SlotGenerationReset(&g_volumes[i], /*unmount=*/true);
        Fat32InvalidateFatCache(&g_volumes[i]);
        Fat32InvalidatePathCache(&g_volumes[i]);
        g_volume_locks[i].alloc_rover = 2;
        VZero(&g_volumes[i], sizeof(g_volumes[i]));
        RecomputeVolumeHighWater();
    }
    // A forgotten claimant may resolve an ambiguity on the next run; a
    // forgotten selected volume revokes the selection there.
    NoteRegistryChangedForSelection();
    bool any_left = false;
    for (u32 j = 0; j < kMaxVolumes && !any_left; ++j)
        any_left = AtomicLoadRelaxed(&g_volume_used[j]);
    if (!any_left)
        AtomicStoreRelease(&g_selection_verdict, internal::kFat32NoSelectionVerdict); // registry empty
}

} // namespace

bool Fat32ForgetVolume(u32 block_handle)
{
    Fat32MountGuard guard;
    for (u32 i = 0; i < kMaxVolumes; ++i)
    {
        if (!AtomicLoadRelaxed(&g_volume_used[i]) || g_volumes[i].block_handle != block_handle)
            continue;
        ForgetUsedSlotLocked(i);
        return true;
    }
    return false;
}

bool Fat32ForgetVolumeAt(u32 index)
{
    // Foreign mounts are read-only and never in slot 0: refuse anything else
    // so a stale or wrong index can never retract the RW system volume.
    if (index == 0 || index >= kMaxVolumes)
        return false;
    Fat32MountGuard guard;
    if (!AtomicLoadRelaxed(&g_volume_used[index]) || !g_volumes[index].read_only)
        return false;
    ForgetUsedSlotLocked(index);
    return true;
}

::duetos::core::Result<void> Fat32Shutdown()
{
    KLOG_TRACE_SCOPE("fs/fat32", "Fat32Shutdown");
    u32 dropped = 0;
    {
        Fat32MountGuard guard;
        for (u32 i = 0; i < kMaxVolumes; ++i)
        {
            if (AtomicLoadRelaxed(&g_volume_used[i]))
                ++dropped;
            AtomicStoreRelease(&g_volume_used[i], false);
            VolumeSlotGuard slot_guard(i);
            Fat32InvalidateFatCache(&g_volumes[i]);
            Fat32InvalidatePathCache(&g_volumes[i]);
            Fat32SlotGenerationReset(&g_volumes[i], /*unmount=*/true);
            g_volume_locks[i].alloc_rover = 2;
            VZero(&g_volumes[i], sizeof(g_volumes[i]));
        }
        AtomicStoreRelease(&g_volume_count, 0u);
        // A new registry generation selects afresh.
        AtomicStoreRelease(&g_selected_system, kNoSelection);
        AtomicStoreRelease(&g_selected_esp, kNoSelection);
        AtomicStoreRelease(&g_selection_state, static_cast<u8>(internal::Fat32SelectionState::Unresolved));
        AtomicStoreRelease(&g_selection_pending, true);
        AtomicStoreRelease(&g_selection_full_wanted, false);
        AtomicStoreRelease(&g_selection_verdict, internal::kFat32NoSelectionVerdict);
        // The empty registry has seen no device: the next late pass probes all.
        for (u32 h = 0; h < drivers::storage::kBlockMaxDevices; ++h)
            AtomicStoreRelease(&g_probe_all_seen_gen[h], 0u);
        Fat32ReservedSetSelectedHandles(kNoSelectedHandle, kNoSelectedHandle);
        Fat32ReservedRegistryChanged();
        Fat32InvalidateFatCache(nullptr);
        Fat32InvalidatePathCache(nullptr);
    }
#ifdef DUETOS_HOST_TEST
    (void)dropped;
#else
    arch::SerialWrite("[fs/fat32] shutdown: dropped ");
    arch::SerialWriteHex(static_cast<u64>(dropped));
    arch::SerialWrite(" volume snapshot(s)\n");
#endif
    return {};
}

#ifndef DUETOS_HOST_TEST
namespace
{

::duetos::core::Result<void> RegisterFat32Module()
{
    ::duetos::security::RegisterDriverDomain(
        "fs/fat32",
        []() -> ::duetos::core::Result<void>
        {
            ::duetos::fs::fat32::Fat32ProbeAllBlockDevices();
            return {};
        },
        []() -> ::duetos::core::Result<void> { return ::duetos::fs::fat32::Fat32Shutdown(); });
    return {};
}

} // namespace

KERNEL_INITCALL(Drivers, "fs/fat32.module", RegisterFat32Module)
#endif

} // namespace duetos::fs::fat32
