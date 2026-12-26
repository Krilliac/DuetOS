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
 *     - its own one-window (4 KiB) FAT cache with atomic generation invalidation,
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
u64 g_next_mount_incarnation = 0;
#else
constinit Volume g_volumes[kMaxVolumes] = {};
constinit bool g_volume_used[kMaxVolumes] = {};
constinit u32 g_volume_count = 0;
constinit u64 g_next_mount_incarnation = 0;
#endif

// Who still needs the volume in a slot, under Fat32MountGuard: the number of
// Fat32MountForeignReadOnly calls not yet undone by Fat32ReleaseForeignVolume,
// and kProbeClaim once Fat32Probe handed the volume out (a probed volume stays
// until it is forgotten by handle). Set when the slot is taken; meaningless
// while it is free.
constexpr u32 kProbeClaim = 0x80000000u;
constinit u32 g_volume_claims[kMaxVolumes] = {};

// Per-volume cache of one FAT window (ReadFatWindow). Protected for writes by that
// volume's mutex; invalidated in O(1) via an atomic generation counter so
// mount/format/shutdown paths can drop stale entries without taking the
// volume mutex.
struct FatSectorCache
{
    u64 gen = 1; // atomic invalidation counter; 0 reserved for invalid
    u64 cached_gen = 0;
    u64 mount_incarnation = 0;
    u32 block_handle = 0;
    u32 block_generation = 0;
    u64 first = 0;   // offset in the FAT of the first cached sector
    u32 sectors = 0; // cached sectors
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

bool VolumeIsLiveImpl(const Volume* v)
{
    if (v == nullptr)
        return false;
    const usize addr = reinterpret_cast<usize>(v);
    const usize base = reinterpret_cast<usize>(&g_volumes[0]);
    const usize end = reinterpret_cast<usize>(&g_volumes[kMaxVolumes]);
    if (addr >= base && addr < end && ((addr - base) % sizeof(Volume)) == 0)
    {
        if (v->mount_incarnation == 0u)
            return false;
    }
    if (v->block_generation == 0u)
        return true;
    return drivers::storage::BlockDeviceIsAlive(v->block_handle) &&
           drivers::storage::BlockDeviceGeneration(v->block_handle) == v->block_generation;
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

bool HostVolumeGenMatches(const Volume* v)
{
    if (v == nullptr || v->block_generation == 0u)
        return true;
    return drivers::storage::BlockDeviceIsAlive(v->block_handle) &&
           drivers::storage::BlockDeviceGeneration(v->block_handle) == v->block_generation;
}

bool HostVolumeIsLive(const Volume* v)
{
    return VolumeIsLiveImpl(v);
}

bool HostHandleGenMatches(u32 block_handle, u32 block_generation)
{
    if (block_generation == 0u)
        return true;
    return drivers::storage::BlockDeviceIsAlive(block_handle) &&
           drivers::storage::BlockDeviceGeneration(block_handle) == block_generation;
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
        internal::g_host_volume_ops.gen_matches = &HostVolumeGenMatches;
        internal::g_host_volume_ops.vol_is_live = &HostVolumeIsLive;
        internal::g_host_volume_ops.handle_gen_matches = &HostHandleGenMatches;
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

bool VolumeIsLiveLocked(const Volume* v)
{
    return VolumeIsLiveImpl(v);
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

namespace
{

// Read the raw 28-bit FAT entry for `cluster` through the volume's FAT
// sector cache. False on an I/O error or an entry outside the first FAT
// copy (*out untouched). Caller holds `v`'s volume guard.
bool ReadFatRaw(const Volume& v, u32 cluster, u32* out)
{
    if (!ValidateGeometry(v))
        return false;
    if (!VolumeBlockGenerationMatches(v))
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

    VolumeLockState& state = g_volume_locks[ResolveVolumeSlot(&v)];
    FatSectorCache& cache = state.fat_cache;
    const u64 cur_gen = AtomicLoadAcquire(&cache.gen);

    if (cache.cached_gen == cur_gen && cache.mount_incarnation == v.mount_incarnation &&
        cache.block_handle == v.block_handle && cache.block_generation == v.block_generation &&
        cache.sector_bytes == v.bytes_per_sector && sec_off >= cache.first && sec_off - cache.first < cache.sectors)
    {
        *out = LeU32(cache.data + (sec_off - cache.first) * v.bytes_per_sector + byte_in_sec) & 0x0FFFFFFFu;
        return true;
    }

    u64 first = 0;
    const u32 sectors = ReadFatWindow(v, sec_off, state.io_scratch, &first);
    if (sectors == 0)
        return false;

    CopyBytes(cache.data, state.io_scratch, u64(sectors) * v.bytes_per_sector);
    cache.mount_incarnation = v.mount_incarnation;
    cache.block_handle = v.block_handle;
    cache.block_generation = v.block_generation;
    cache.first = first;
    cache.sectors = sectors;
    cache.sector_bytes = v.bytes_per_sector;
    cache.cached_gen = AtomicLoadAcquire(&cache.gen) == cur_gen ? cur_gen : 0u;

    *out = LeU32(cache.data + (sec_off - first) * v.bytes_per_sector + byte_in_sec) & 0x0FFFFFFFu;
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
    if (!ValidateGeometry(v))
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

// Parse LBA 0 of `block_handle` (pinned to `expected_gen`) into `v` using
// caller-supplied direct-mapped `scratch` (`kScratchBytes`), validating all
// BPB geometry invariants through `ValidateGeometry`. Never emits logs while
// the mount mutex is held; returns failure details via `fail_msg_out` /
// `geom_out` for post-unlock logging.
bool ParseAndValidateBpb(u32 block_handle, u32 expected_gen, Volume& v, u8* scratch, const char** fail_msg_out,
                         GeometryStatus* geom_out, u64* dev_sector_count_out = nullptr)
{
    VZero(&v, sizeof(v));
    if (fail_msg_out != nullptr)
        *fail_msg_out = nullptr;
    if (geom_out != nullptr)
        *geom_out = GeometryStatus::Ok;
    if (dev_sector_count_out != nullptr)
        *dev_sector_count_out = 0u;

    if (expected_gen == 0u || !drivers::storage::BlockDeviceIsAlive(block_handle) ||
        drivers::storage::BlockDeviceGeneration(block_handle) != expected_gen)
    {
        if (fail_msg_out != nullptr)
            *fail_msg_out = "probe: block device not live at expected generation";
        return false;
    }

    const u32 dev_sector_size = drivers::storage::BlockDeviceSectorSize(block_handle);
    const u64 dev_sector_count = drivers::storage::BlockDeviceSectorCount(block_handle);
    if (dev_sector_size < kMinSectorBytes || dev_sector_size > kMaxSectorBytes || !IsPowerOfTwo(dev_sector_size))
    {
        if (fail_msg_out != nullptr)
            *fail_msg_out = "probe: unsupported block-device sector size";
        return false;
    }

#ifdef DUETOS_HOST_TEST
    if (!ReadSectorInto(block_handle, 0, scratch) || !drivers::storage::BlockDeviceIsAlive(block_handle) ||
        drivers::storage::BlockDeviceGeneration(block_handle) != expected_gen)
#else
    if (drivers::storage::BlockDeviceReadForGeneration(block_handle, expected_gen, 0, 1, scratch) != 0)
#endif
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
    v.block_generation = expected_gen;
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

    const GeometryStatus geom = CheckGeometry(v);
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
    if (dev_sector_count_out != nullptr)
        *dev_sector_count_out = dev_sector_count;
    return true;
}

void LogEntry(const DirEntry& e)
{
#ifdef DUETOS_HOST_TEST
    HostSerialWrite(e.name);
    HostSerialWriteHex(static_cast<u64>(e.attributes));
    HostSerialWriteFatAttr(static_cast<u64>(e.attributes));
#else
    // A directory listing of the user's files: trace only.
    if (!::duetos::core::SerialTraceEnabled())
        return;
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    SerialWrite("[fs/fat32]   - ");
    arch::SerialWriteUntrusted(e.name);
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
    if (v == nullptr)
        return true;
    Fat32VolumeGuard guard(v);
    if (!VolumeIsLiveLocked(v))
        return true;
    return v->read_only;
}

bool Fat32VolumeMountedReadOnly(const Volume* v)
{
    if (v == nullptr)
        return false;
    Fat32VolumeGuard guard(v);
    return VolumeIsLiveLocked(v) && v->mounted_read_only;
}

u64 Fat32VolumeMountIncarnation(const Volume* v)
{
    if (v == nullptr)
        return 0u;
    Fat32VolumeGuard guard(v);
    if (!VolumeIsLiveLocked(v))
        return 0u;
    return v->mount_incarnation;
}

bool Fat32VolumeMatchesIdentity(const Volume* v, u32 expected_block_handle, u32 expected_block_gen,
                                u64 expected_incarnation)
{
    if (v == nullptr || expected_incarnation == 0u)
        return false;
    Fat32VolumeGuard guard(v);
    if (!VolumeIsLiveLocked(v) || v->mount_incarnation != expected_incarnation)
        return false;
    if (expected_block_handle != drivers::storage::kBlockHandleInvalid && v->block_handle != expected_block_handle)
        return false;
    if (expected_block_gen != 0u && v->block_generation != expected_block_gen)
        return false;
    return true;
}

bool Fat32EntryMatchesLiveVolume(const Volume* v, const DirEntry& e)
{
    if (v == nullptr)
        return false;
    Fat32VolumeGuard guard(v);
    if (!VolumeIsLiveLocked(v))
        return false;
    if (v->mount_incarnation != 0u)
        return e.mount_incarnation != 0u && e.mount_incarnation == v->mount_incarnation;
    return e.mount_incarnation == 0u;
}

Fat32PinnedVolumeGuard::Fat32PinnedVolumeGuard(const Volume* v, u32 expected_block_handle, u32 expected_block_gen,
                                               u64 expected_incarnation)
    : m_slot(kMaxVolumes), m_owns(false), m_valid(false)
{
    if (v == nullptr || expected_incarnation == 0u)
        return;
    m_slot = ResolveVolumeSlot(v);
    m_owns = LockVolumeSlot(m_slot, CurrentReturnAddress());
    const bool handle_ok =
        (expected_block_handle == drivers::storage::kBlockHandleInvalid || v->block_handle == expected_block_handle);
    const bool gen_ok = (expected_block_gen == 0u || v->block_generation == expected_block_gen);
    m_valid = VolumeIsLiveLocked(v) && v->mount_incarnation == expected_incarnation && handle_ok && gen_ok;
}

Fat32PinnedVolumeGuard::~Fat32PinnedVolumeGuard()
{
    if (m_owns && m_slot < kMaxVolumes)
        UnlockVolumeSlot(m_slot);
}

namespace
{

void RunSelectionHook(bool full_pass);
void NoteRegistryChangedForSelection();
void ForgetUsedSlotLocked(u32 i, bool allow_disk_reap = true);

// Retire every mounted slot whose block handle detached or moved to a newer
// generation, without issuing orphan-reap writes to stale/replacement media.
// Caller holds Fat32MountGuard.
void SweepStaleVolumesLocked()
{
    for (u32 i = 0; i < kMaxVolumes; ++i)
    {
        if (!AtomicLoadRelaxed(&g_volume_used[i]))
            continue;
        const u32 h = g_volumes[i].block_handle;
        const u32 mounted_gen = g_volumes[i].block_generation;
        const u32 live_gen = drivers::storage::BlockDeviceGeneration(h);
        const bool same_live = drivers::storage::BlockDeviceIsAlive(h) &&
                               (mounted_gen == 0u || (live_gen != 0u && live_gen == mounted_gen));
        if (!same_live)
            ForgetUsedSlotLocked(i, /*allow_disk_reap=*/false);
    }
}

void SweepStaleVolumes()
{
    Fat32MountGuard guard;
    SweepStaleVolumesLocked();
}

// Fat32Probe body. `run_selection`: a single probe re-runs system-volume
// selection after adopting a new owned volume; the probe-all pass runs it
// once at the end instead (fs/system_volume.h).
bool ProbeImpl(u32 block_handle, u32* out_index, bool run_selection, bool require_gen = false,
               u32 expected_generation = 0u, u64* out_mount_incarnation = nullptr)
{
    KLOG_TRACE_SCOPE("fs/fat32", "Fat32Probe");

    // Validate caller-supplied expected_generation BEFORE touching any registry
    // slot: a stale or zero Fat32ProbeForGeneration call must never evict a
    // healthy replacement mount backing the same block handle.
    if (require_gen && expected_generation == 0u)
        return false;

    enum class Outcome : u8
    {
        Adopted,
        AlreadyMounted,
        RegistryFull,
        BpbFailed,
        Foreign,
        RootWalkFailed,
        GenerationMismatch,
    };

    Outcome outcome = Outcome::BpbFailed;
    const char* bpb_fail_msg = nullptr;
    GeometryStatus bpb_geom = GeometryStatus::Ok;
    u32 adopted_slot = kMaxVolumes;
    u64 adopted_incarnation = 0u;
    u32 foreign_vol_id = 0;
    u32 log_bps = 0;
    u32 log_spc = 0;
    u32 log_res = 0;
    u32 log_fat_size = 0;
    u32 log_root_cluster = 0;
    u32 log_data_start = 0;
    u32 probe_gen = 0;
    u64 adopted_bpb_sectors = 0;

    {
        Fat32MountGuard guard;
        const u32 cur_gen = drivers::storage::BlockDeviceGeneration(block_handle);
        const bool dev_live = cur_gen != 0u && drivers::storage::BlockDeviceIsAlive(block_handle);
        if (require_gen && (!dev_live || cur_gen != expected_generation))
        {
            outcome = Outcome::GenerationMismatch;
        }
        else
        {
            // Reap any removed or replaced mounts across all slots first so dead
            // handles from repeated hotplug cycles can never exhaust kMaxVolumes.
            SweepStaleVolumesLocked();

            const bool want_read_only = !drivers::storage::BlockDeviceIsWritable(block_handle);
            probe_gen = cur_gen;

            for (u32 i = 0; i < kMaxVolumes; ++i)
            {
                if (!AtomicLoadRelaxed(&g_volume_used[i]) || g_volumes[i].block_handle != block_handle)
                    continue;
                if (!dev_live || g_volumes[i].block_generation != cur_gen)
                {
                    // Same handle now backs a removed or replacement device: retire
                    // the stale slot cleanly without writing orphan cleanup to the
                    // replacement disk.
                    ForgetUsedSlotLocked(i, /*allow_disk_reap=*/false);
                    continue;
                }
                // Compare the mode it was mounted in: a writable volume that
                // was stopped later (Fat32LatchShared, the shutdown freeze) is
                // still this device's mount, never to be doubled.
                if (g_volumes[i].mounted_read_only == want_read_only)
                {
                    adopted_slot = i;
                    adopted_incarnation = g_volumes[i].mount_incarnation;
                    g_volume_claims[i] |= kProbeClaim;
                    outcome = Outcome::AlreadyMounted;
                    break;
                }
            }

            if (outcome != Outcome::AlreadyMounted && !dev_live)
            {
                outcome = Outcome::BpbFailed;
            }
            else if (outcome != Outcome::AlreadyMounted)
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
                    if (!ParseAndValidateBpb(block_handle, cur_gen, v, MountScratch(), &bpb_fail_msg, &bpb_geom))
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
                        v.mounted_read_only = want_read_only;
                        v.mount_incarnation = AtomicBumpNonZeroGen(&g_next_mount_incarnation);
                        g_volume_locks[slot].alloc_rover = 2;
                        Fat32InvalidateFatCache(&v);
                        // Fresh mount: fresh slot-generation base (no identity
                        // from an earlier mount in this slot can match).
                        Fat32SlotGenerationReset(&v, /*unmount=*/false);
                        // Not cleanly unmounted: settle torn-rename twins and
                        // freeze any other shared chain before first use (and
                        // before the root snapshot is taken).
                        internal_write::Fat32ReconcileSharedChains(v);
                        if (!WalkRootIntoSnapshot(v, v.root_cluster) ||
                            !drivers::storage::BlockDeviceIsAlive(block_handle) ||
                            drivers::storage::BlockDeviceGeneration(block_handle) != cur_gen)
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
                            adopted_bpb_sectors = static_cast<u64>(v.total_sectors);
                            adopted_incarnation = v.mount_incarnation;
                            g_volume_claims[slot] = kProbeClaim;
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
    }

    if (outcome == Outcome::GenerationMismatch)
        return false;
    if (outcome == Outcome::AlreadyMounted)
    {
        if (out_index != nullptr)
            *out_index = adopted_slot;
        if (out_mount_incarnation != nullptr)
            *out_mount_incarnation = adopted_incarnation;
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
    if (out_mount_incarnation != nullptr)
        *out_mount_incarnation = adopted_incarnation;
#ifdef DUETOS_HOST_TEST
    if (drivers::storage::BlockDeviceIsAlive(block_handle) &&
        drivers::storage::BlockDeviceGeneration(block_handle) == probe_gen)
    {
        drivers::storage::BlockOwnedRegionAdd(block_handle, 0, adopted_bpb_sectors, "fat32-system");
    }
#else
    (void)drivers::storage::BlockOwnedRegionAddForGeneration(block_handle, probe_gen, 0, adopted_bpb_sectors,
                                                             "fat32-system");
#endif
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

bool Fat32ProbeForGeneration(u32 block_handle, u32 expected_generation, u32* out_index, u64* out_mount_incarnation)
{
    return ProbeImpl(block_handle, out_index, /*run_selection=*/true, /*require_gen=*/true, expected_generation,
                     out_mount_incarnation);
}

namespace
{

// System-volume selection state (fs/system_volume.cpp decides; see
// fat32_internal.h Fat32SelectionState). Each selected volume binds its
// registry slot, block handle, captured block generation, and strictly
// monotonic mount_incarnation into one seqlock-coherent snapshot so
// readers never observe a torn (system, esp, state) triple. PackSelection
// enforces all four identity fields (including mount_incarnation) under
// VolumeSlotGuard to close candidate-to-publication ABA; ResolveSelection
// validates (slot, block_handle, block_generation) plus live
// mount_incarnation != 0 under VolumeSlotGuard so forgetting and remounting
// the exact same physical device preserves the selection contract.
struct PackedVolId
{
    u32 slot = kMaxVolumes;
    u32 block_handle = 0;
    u32 block_generation = 0;
    u64 mount_incarnation = 0;
    bool Valid() const { return slot < kMaxVolumes && block_generation != 0u && mount_incarnation != 0u; }
};

struct SelectionSnapshot
{
    PackedVolId sys = {};
    PackedVolId esp = {};
    u8 state = static_cast<u8>(internal::Fat32SelectionState::Unresolved);
};

static_assert(kMaxVolumes <= 0xFFFFu && drivers::storage::kBlockMaxDevices <= 0xFFFFu);
constinit u64 g_selection_seq = 0;
constinit bool g_selection_write_lock = false;
constinit SelectionSnapshot g_selection_snap = {};
constinit bool g_selection_pending = true;      // registry changed since the last selection run
constinit bool g_selection_full_wanted = false; // a deferred legacy adoption waits for a full pass
constinit u8 g_selection_verdict = internal::kFat32NoSelectionVerdict;
constinit bool g_selection_running = false;
constinit internal::Fat32SelectionHook g_selection_hook = nullptr;
// Block device generation each handle had when a probe-all pass last
// visited it (0 = never): the late storage pass probes only what changed.
constinit u32 g_probe_all_seen_gen[drivers::storage::kBlockMaxDevices] = {};

void PublishSelectionSnapshot(const SelectionSnapshot& next)
{
    while (AtomicExchangeAcqRel(&g_selection_write_lock, true))
    {
    }
    const u64 s = AtomicLoadRelaxed(&g_selection_seq);
    AtomicStoreRelaxed(&g_selection_seq, s + 1u);
    AtomicFenceRelease();
    AtomicStoreRelaxed(&g_selection_snap.sys.slot, next.sys.slot);
    AtomicStoreRelaxed(&g_selection_snap.sys.block_handle, next.sys.block_handle);
    AtomicStoreRelaxed(&g_selection_snap.sys.block_generation, next.sys.block_generation);
    AtomicStoreRelaxed(&g_selection_snap.sys.mount_incarnation, next.sys.mount_incarnation);
    AtomicStoreRelaxed(&g_selection_snap.esp.slot, next.esp.slot);
    AtomicStoreRelaxed(&g_selection_snap.esp.block_handle, next.esp.block_handle);
    AtomicStoreRelaxed(&g_selection_snap.esp.block_generation, next.esp.block_generation);
    AtomicStoreRelaxed(&g_selection_snap.esp.mount_incarnation, next.esp.mount_incarnation);
    AtomicStoreRelaxed(&g_selection_snap.state, next.state);
    AtomicStoreRelease(&g_selection_seq, s + 2u);
    AtomicStoreRelease(&g_selection_write_lock, false);
}

bool ReadSelectionSnapshot(SelectionSnapshot* out)
{
    if (out == nullptr)
        return false;
    for (u32 attempt = 0; attempt < 64u; ++attempt)
    {
        const u64 s1 = AtomicLoadAcquire(&g_selection_seq);
        if ((s1 & 1u) != 0u)
            continue;
        SelectionSnapshot tmp{};
        tmp.sys.slot = AtomicLoadRelaxed(&g_selection_snap.sys.slot);
        tmp.sys.block_handle = AtomicLoadRelaxed(&g_selection_snap.sys.block_handle);
        tmp.sys.block_generation = AtomicLoadRelaxed(&g_selection_snap.sys.block_generation);
        tmp.sys.mount_incarnation = AtomicLoadRelaxed(&g_selection_snap.sys.mount_incarnation);
        tmp.esp.slot = AtomicLoadRelaxed(&g_selection_snap.esp.slot);
        tmp.esp.block_handle = AtomicLoadRelaxed(&g_selection_snap.esp.block_handle);
        tmp.esp.block_generation = AtomicLoadRelaxed(&g_selection_snap.esp.block_generation);
        tmp.esp.mount_incarnation = AtomicLoadRelaxed(&g_selection_snap.esp.mount_incarnation);
        tmp.state = AtomicLoadRelaxed(&g_selection_snap.state);
        AtomicFenceAcquire();
        const u64 s2 = AtomicLoadAcquire(&g_selection_seq);
        if (s1 == s2)
        {
            *out = tmp;
            return true;
        }
    }
    *out = SelectionSnapshot{};
    return false;
}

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
        SelectionSnapshot snap{};
        if (ReadSelectionSnapshot(&snap) && snap.state == static_cast<u8>(internal::Fat32SelectionState::Revoked))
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

#ifndef DUETOS_HOST_TEST
constinit bool g_owned_boot_seed_armed = false;
constinit bool g_owned_boot_seeded = false;

bool AsciiStartsWithCI(const char* s, const char* prefix)
{
    if (s == nullptr || prefix == nullptr)
        return false;
    for (u32 i = 0; prefix[i] != '\0'; ++i)
    {
        char a = s[i];
        char b = prefix[i];
        if (a == '\0')
            return false;
        if (a >= 'A' && a <= 'Z')
            a = static_cast<char>(a + 32);
        if (b >= 'A' && b <= 'Z')
            b = static_cast<char>(b + 32);
        if (a != b)
            return false;
    }
    return true;
}

bool BlockDeviceEligibleForOwnedBootSeed(u32 block_handle)
{
    if (!drivers::storage::BlockDeviceIsAlive(block_handle) || drivers::storage::BlockDeviceIsRamBacked(block_handle))
        return false;
    // Walk partition views to the underlying root disk and exclude removable
    // USB mass-storage devices (usbmsc* / usb*) from automatic boot seeding so
    // a boot-present USB stick with forged DuetOS BPB markers is never adopted.
    u32 root = block_handle;
    for (u32 depth = 0; depth < 8u; ++depth)
    {
        u32 parent = 0;
        u64 first_lba = 0;
        if (!drivers::storage::BlockDevicePartitionOf(root, &parent, &first_lba))
            break;
        if (parent == root)
            break;
        root = parent;
    }
    const char* name = drivers::storage::BlockDeviceName(root);
    if (name == nullptr || AsciiStartsWithCI(name, "usbmsc") || AsciiStartsWithCI(name, "usb"))
        return false;
    return true;
}
#endif

} // namespace

void Fat32AllowBootOwnedSeed()
{
#ifndef DUETOS_HOST_TEST
    AtomicStoreRelease(&g_owned_boot_seed_armed, true);
#endif
}

void Fat32ProbeAllBlockDevices()
{
    KLOG_TRACE_SCOPE("fs/fat32", "Fat32ProbeAllBlockDevices");
    SweepStaleVolumes();
#ifndef DUETOS_HOST_TEST
    Fat32OwnedRegistrySetGenerationSource(&drivers::storage::BlockDeviceGeneration);
    if (!AtomicLoadAcquire(&g_owned_boot_seed_armed))
        return;
    const bool seed_pass = !AtomicExchangeAcqRel(&g_owned_boot_seeded, true);
#endif
    const u32 block_count = drivers::storage::BlockDeviceCount();
    for (u32 h = 0; h < block_count; ++h)
    {
#ifndef DUETOS_HOST_TEST
        if (seed_pass)
        {
            if (BlockDeviceEligibleForOwnedBootSeed(h) && ProbeImpl(h, nullptr, /*run_selection=*/false))
                (void)Fat32OwnedRegistryAdd(h);
        }
        else
        {
            (void)ProbeImpl(h, nullptr, /*run_selection=*/false);
        }
#else
        (void)ProbeImpl(h, nullptr, /*run_selection=*/false);
#endif
        if (h < drivers::storage::kBlockMaxDevices)
            AtomicStoreRelease(&g_probe_all_seen_gen[h], drivers::storage::BlockDeviceGeneration(h));
    }
#ifndef DUETOS_HOST_TEST
    if (seed_pass)
        Fat32OwnedRegistrySetEnforced(true);
#endif
    // One selection run over every registered device (fs/system_volume.cpp
    // registers the hook): the only place a selection may be made.
    RunSelectionHook(/*full_pass=*/true);
}

void Fat32ProbeNewBlockDevices()
{
    KLOG_TRACE_SCOPE("fs/fat32", "Fat32ProbeNewBlockDevices");
    SweepStaleVolumes();
#ifndef DUETOS_HOST_TEST
    if (!Fat32OwnedRegistryEnforced())
        return;
#endif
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
    const auto state = internal::Fat32SelectionStateNow();
    if ((state == internal::Fat32SelectionState::Selected || state == internal::Fat32SelectionState::Provisional) &&
        (Fat32SystemVolume() == nullptr || (internal::Fat32SelectionHasEsp() && Fat32EspVolume() == nullptr)))
        NoteRegistryChangedForSelection();
    // Every device not visited here was visited at its current generation
    // by an earlier pass, so this is a full pass too. No-op when nothing
    // was adopted, vanished or requested (RunSelectionHook checks).
    RunSelectionHook(/*full_pass=*/true);
}

bool Fat32MountForeignReadOnly(u32 block_handle, u32* out_index, u64* out_incarnation)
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
    u64 mounted_incarnation = 0;
    u32 log_vol_id = 0;

    {
        Fat32MountGuard guard;
        SweepStaleVolumesLocked();
        const u32 cur_gen = drivers::storage::BlockDeviceGeneration(block_handle);
        const bool live = cur_gen != 0u && drivers::storage::BlockDeviceIsAlive(block_handle);

        for (u32 i = 0; i < kMaxVolumes; ++i)
        {
            if (!AtomicLoadRelaxed(&g_volume_used[i]) || g_volumes[i].block_handle != block_handle)
                continue;
            if (!live || g_volumes[i].block_generation != cur_gen)
            {
                ForgetUsedSlotLocked(i, /*allow_disk_reap=*/false);
                continue;
            }
            if (i >= 1u && g_volumes[i].mounted_read_only)
            {
                ++g_volume_claims[i];
                mounted_slot = i;
                mounted_incarnation = g_volumes[i].mount_incarnation;
                outcome = Outcome::AlreadyMounted;
                break;
            }
        }

        if (outcome != Outcome::AlreadyMounted && !live)
        {
            outcome = Outcome::BpbFailed;
        }
        else if (outcome != Outcome::AlreadyMounted)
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
                if (!ParseAndValidateBpb(block_handle, cur_gen, v, MountScratch(), &bpb_fail_msg, &bpb_geom))
                {
                    VZero(&v, sizeof(v));
                    outcome = Outcome::BpbFailed;
                }
                else
                {
                    v.read_only = true;
                    v.mounted_read_only = true;
                    v.mount_incarnation = AtomicBumpNonZeroGen(&g_next_mount_incarnation);
                    g_volume_locks[slot].alloc_rover = 2;
                    Fat32InvalidateFatCache(&v);
                    // Fresh mount: fresh slot-generation base (no identity
                    // from an earlier mount in this slot can match).
                    Fat32SlotGenerationReset(&v, /*unmount=*/false);
                    if (!WalkRootIntoSnapshot(v, v.root_cluster) ||
                        !drivers::storage::BlockDeviceIsAlive(block_handle) ||
                        drivers::storage::BlockDeviceGeneration(block_handle) != cur_gen)
                    {
                        VZero(&v, sizeof(v));
                        outcome = Outcome::RootWalkFailed;
                    }
                    else
                    {
                        log_vol_id = v.volume_id;
                        mounted_incarnation = v.mount_incarnation;
                        g_volume_claims[slot] = 1u;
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

    if (out_incarnation != nullptr)
        *out_incarnation = mounted_incarnation;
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

bool PackSelection(const Volume* v, u64 expected_incarnation, u32 expected_gen, PackedVolId* out)
{
    if (out != nullptr)
        *out = PackedVolId{};
    if (v == nullptr || out == nullptr)
        return false;
    const usize addr = reinterpret_cast<usize>(v);
    const usize base = reinterpret_cast<usize>(&g_volumes[0]);
    const usize end = reinterpret_cast<usize>(&g_volumes[kMaxVolumes]);
    if (addr < base || addr >= end || ((addr - base) % sizeof(Volume)) != 0)
        return false; // only a registry volume can be selected
    const u32 slot = static_cast<u32>((addr - base) / sizeof(Volume));
    // Lock the slot so we observe a coherent mounted descriptor and bind the
    // selection to the volume's own captured incarnation and generation (never
    // a newer recycled slot or replacement media).
    VolumeSlotGuard slot_guard(slot);
    if (!AtomicLoadAcquire(&g_volume_used[slot]) || v->mount_incarnation == 0u || v->read_only)
        return false;
    if (expected_incarnation != 0u && v->mount_incarnation != expected_incarnation)
        return false;
    if (v->block_handle > 0xFFFFu || v->block_generation == 0u)
        return false;
    if (expected_gen != 0u && v->block_generation != expected_gen)
        return false;
    const u32 mounted_gen = v->block_generation;
    if (!drivers::storage::BlockDeviceIsAlive(v->block_handle) ||
        drivers::storage::BlockDeviceGeneration(v->block_handle) != mounted_gen)
        return false;
    out->slot = slot;
    out->block_handle = v->block_handle;
    out->block_generation = mounted_gen;
    out->mount_incarnation = v->mount_incarnation;
    return true;
}

const Volume* ResolveSelection(const PackedVolId& id, u64* out_incarnation = nullptr, u32* out_gen = nullptr)
{
    if (!id.Valid())
        return nullptr;
    // Acquire the volume slot guard so teardown cannot zero g_volumes[slot]
    // concurrently while we verify its handle, generation, and live status.
    // Re-mounting the exact same physical device (same slot, handle, and
    // block_generation) after Fat32ForgetVolume + Fat32ProbeAllBlockDevices
    // bumps mount_incarnation while keeping the same physical device identity,
    // so ResolveSelection matches (slot, block_handle, block_generation) while
    // PackSelection enforces mount_incarnation to close candidate-to-publication ABA.
    VolumeSlotGuard slot_guard(id.slot);
    if (!AtomicLoadAcquire(&g_volume_used[id.slot]))
        return nullptr;
    const Volume* v = &g_volumes[id.slot];
    if (v->mount_incarnation == 0u || v->block_handle != id.block_handle ||
        v->block_generation != id.block_generation || v->read_only)
        return nullptr;
    if (!drivers::storage::BlockDeviceIsAlive(v->block_handle) ||
        drivers::storage::BlockDeviceGeneration(v->block_handle) != id.block_generation)
        return nullptr;
    if (out_incarnation != nullptr)
        *out_incarnation = v->mount_incarnation;
    if (out_gen != nullptr)
        *out_gen = id.block_generation;
    return v;
}

} // namespace

const Volume* Fat32SystemVolume()
{
    SelectionSnapshot snap{};
    if (!ReadSelectionSnapshot(&snap))
        return nullptr;
    return ResolveSelection(snap.sys);
}

const Volume* Fat32EspVolume()
{
    SelectionSnapshot snap{};
    if (!ReadSelectionSnapshot(&snap))
        return nullptr;
    return ResolveSelection(snap.esp);
}

Fat32TryStatus Fat32TryAcquireEspVolume(u64 timeout_ticks, const Volume** out_vol)
{
    if (out_vol == nullptr)
        return Fat32TryStatus::None;
    *out_vol = nullptr;
    SelectionSnapshot snap{};
    if (!ReadSelectionSnapshot(&snap) || !snap.esp.Valid())
        return Fat32TryStatus::None;
    const u32 slot = snap.esp.slot;
    if (!BeginBestEffortSlot(slot, timeout_ticks, CurrentReturnAddress()))
        return Fat32TryStatus::Busy;
    if (!AtomicLoadAcquire(&g_volume_used[slot]))
    {
        EndBestEffortSlot(slot);
        return Fat32TryStatus::None;
    }
    const Volume* v = &g_volumes[slot];
    if (v->mount_incarnation == 0u || v->block_handle != snap.esp.block_handle ||
        v->block_generation != snap.esp.block_generation || !drivers::storage::BlockDeviceIsAlive(v->block_handle) ||
        drivers::storage::BlockDeviceGeneration(v->block_handle) != snap.esp.block_generation)
    {
        EndBestEffortSlot(slot);
        return Fat32TryStatus::None;
    }
    if (v->read_only)
    {
        EndBestEffortSlot(slot);
        return Fat32TryStatus::ReadOnly;
    }
    *out_vol = v;
    return Fat32TryStatus::Ok;
}

namespace internal
{

void Fat32SetSelectedVolumesPinned(const Volume* system, u64 sys_incarnation, u32 sys_gen, const Volume* esp,
                                   u64 esp_incarnation, u32 esp_gen, Fat32SelectionState state)
{
    const bool keeps = (state == Fat32SelectionState::Selected || state == Fat32SelectionState::Provisional);
    SelectionSnapshot next{};
    bool sys_ok = false;
    bool esp_ok = false;
    if (keeps)
    {
        sys_ok = PackSelection(system, sys_incarnation, sys_gen, &next.sys);
        if (sys_ok && esp != nullptr)
            esp_ok = PackSelection(esp, esp_incarnation, esp_gen, &next.esp);
    }
    if (keeps && (!sys_ok || (esp != nullptr && !esp_ok)))
    {
        next = SelectionSnapshot{};
        state = Fat32SelectionState::Unresolved; // not a live matching registry volume: nothing to keep
    }
    next.state = static_cast<u8>(state);
    PublishSelectionSnapshot(next);
    Fat32ReservedSetSelectedHandles(next.sys.Valid() ? next.sys.block_handle : kNoSelectedHandle,
                                    next.esp.Valid() ? next.esp.block_handle : kNoSelectedHandle);
    Fat32ReservedRegistryChanged();
}

void Fat32SetSelectedVolumes(const Volume* system, const Volume* esp, Fat32SelectionState state)
{
    Fat32SetSelectedVolumesPinned(system, /*sys_incarnation=*/0u, /*sys_gen=*/0u, esp, /*esp_incarnation=*/0u,
                                  /*esp_gen=*/0u, state);
}

Fat32EspAttachStatus Fat32TryAttachSelectedEspPinned(const Volume* system, u64 sys_incarnation, u32 sys_gen,
                                                     const Volume* esp, u64 esp_incarnation, u32 esp_gen,
                                                     Fat32SelectionState state)
{
    const bool keeps = (state == Fat32SelectionState::Selected || state == Fat32SelectionState::Provisional);
    if (!keeps || system == nullptr)
        return Fat32EspAttachStatus::SystemUnavailable;
    SelectionSnapshot next{};
    if (!PackSelection(system, sys_incarnation, sys_gen, &next.sys))
        return Fat32EspAttachStatus::SystemUnavailable;
    if (esp == nullptr || !PackSelection(esp, esp_incarnation, esp_gen, &next.esp))
    {
        // Revalidate the system volume before returning EspUnavailable so a
        // concurrent system disappearance during ESP validation never allows
        // Recheck() to keep reporting Selected/Migrated for a gone system.
        PackedVolId recheck_sys{};
        if (!PackSelection(system, sys_incarnation, sys_gen, &recheck_sys) || recheck_sys.slot != next.sys.slot ||
            recheck_sys.block_handle != next.sys.block_handle ||
            recheck_sys.block_generation != next.sys.block_generation)
            return Fat32EspAttachStatus::SystemUnavailable;
        // Optional late ESP vanished or changed incarnation before publication:
        // preserve the existing valid system selection untouched instead of
        // overwriting it with Unresolved.
        return Fat32EspAttachStatus::EspUnavailable;
    }
    {
        PackedVolId recheck_sys{};
        if (!PackSelection(system, sys_incarnation, sys_gen, &recheck_sys) || recheck_sys.slot != next.sys.slot ||
            recheck_sys.block_handle != next.sys.block_handle ||
            recheck_sys.block_generation != next.sys.block_generation)
            return Fat32EspAttachStatus::SystemUnavailable;
    }
    next.state = static_cast<u8>(state);
    PublishSelectionSnapshot(next);
    Fat32ReservedSetSelectedHandles(next.sys.block_handle, next.esp.block_handle);
    Fat32ReservedRegistryChanged();
    return Fat32EspAttachStatus::Attached;
}

bool Fat32SelectedSystemIdentity(const Volume** out_vol, u64* out_incarnation, u32* out_gen)
{
    SelectionSnapshot snap{};
    if (!ReadSelectionSnapshot(&snap))
        return false;
    u64 inc = 0;
    u32 gen = 0;
    const Volume* v = ResolveSelection(snap.sys, &inc, &gen);
    if (v == nullptr)
        return false;
    if (out_vol != nullptr)
        *out_vol = v;
    if (out_incarnation != nullptr)
        *out_incarnation = inc;
    if (out_gen != nullptr)
        *out_gen = gen;
    return true;
}

bool Fat32SelectedEspIdentity(const Volume** out_vol, u64* out_incarnation, u32* out_gen)
{
    SelectionSnapshot snap{};
    if (!ReadSelectionSnapshot(&snap))
        return false;
    u64 inc = 0;
    u32 gen = 0;
    const Volume* v = ResolveSelection(snap.esp, &inc, &gen);
    if (v == nullptr)
        return false;
    if (out_vol != nullptr)
        *out_vol = v;
    if (out_incarnation != nullptr)
        *out_incarnation = inc;
    if (out_gen != nullptr)
        *out_gen = gen;
    return true;
}

Fat32SelectionState Fat32SelectionStateNow()
{
    SelectionSnapshot snap{};
    if (!ReadSelectionSnapshot(&snap))
        return Fat32SelectionState::Unresolved;
    return static_cast<Fat32SelectionState>(snap.state);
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
    SelectionSnapshot snap{};
    return ReadSelectionSnapshot(&snap) && snap.esp.Valid();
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
void ForgetUsedSlotLocked(u32 i, bool allow_disk_reap)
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
    // reused by the next mount. Never reap against a device whose handle
    // has detached or moved to a newer generation.
    AtomicStoreRelease(&g_volume_used[i], false);
    {
        VolumeSlotGuard slot_guard(i);
        const Volume& v = g_volumes[i];
        const bool same_live_dev =
            allow_disk_reap && (v.block_generation == 0u ||
                                (drivers::storage::BlockDeviceIsAlive(v.block_handle) &&
                                 drivers::storage::BlockDeviceGeneration(v.block_handle) == v.block_generation));
        Fat32SlotGenerationReset(&g_volumes[i], /*unmount=*/same_live_dev);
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

void internal::Fat32RetireForFormatLocked(u32 block_handle)
{
    for (u32 i = 0; i < kMaxVolumes; ++i)
    {
        if (AtomicLoadRelaxed(&g_volume_used[i]) && g_volumes[i].block_handle == block_handle &&
            !g_volumes[i].mounted_read_only)
            ForgetUsedSlotLocked(i, /*allow_disk_reap=*/false);
    }
}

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

bool Fat32ForgetVolumeForGeneration(u32 block_handle, u32 expected_generation)
{
    if (expected_generation == 0u)
        return false;
    Fat32MountGuard guard;
    for (u32 i = 0; i < kMaxVolumes; ++i)
    {
        if (!AtomicLoadRelaxed(&g_volume_used[i]) || g_volumes[i].block_handle != block_handle ||
            g_volumes[i].block_generation != expected_generation)
            continue;
        ForgetUsedSlotLocked(i);
        return true;
    }
    return false;
}

bool Fat32ReleaseForeignVolume(u32 index, u64 incarnation)
{
    // Foreign mounts are read-only and never in slot 0: refuse anything else
    // so a stale or wrong index can never retract the RW system volume.
    if (index == 0 || index >= kMaxVolumes || incarnation == 0)
        return false;
    Fat32MountGuard guard;
    if (!AtomicLoadRelaxed(&g_volume_used[index]) || !g_volumes[index].mounted_read_only ||
        g_volumes[index].mount_incarnation != incarnation || (g_volume_claims[index] & ~kProbeClaim) == 0u)
        return false;
    if (--g_volume_claims[index] == 0u)
        ForgetUsedSlotLocked(index);
    return true;
}

Fat32FreezeResult Fat32FreezeForShutdown()
{
    // Bounded: a task stuck inside a device call must not hang the reboot.
    constexpr u64 kLockTicks = 200; // 2 s at 100 Hz
    Fat32FreezeResult out{};
    for (u32 i = 0; i < kMaxVolumes; ++i)
    {
        if (!AtomicLoadAcquire(&g_volume_used[i]))
            continue;
        // The slot lock alone keeps the slot mounted: unmount zeroes it, and
        // mount fills it, with this lock held.
        if (!BeginBestEffortSlot(i, kLockTicks, CurrentReturnAddress()))
        {
            ++out.busy;
            KLOG_WARN_V("fs/fat32", "shutdown: volume busy, left marked dirty; slot", i);
            continue;
        }
        Volume& v = g_volumes[i];
        if (AtomicLoadAcquire(&g_volume_used[i]) && v.mount_incarnation != 0u && !v.read_only && VolumeIsLiveImpl(&v))
        {
            if (internal_write::Fat32CloseOutLocked(v, /*free_held=*/true))
                ++out.clean;
            else
                ++out.dirty;
            v.read_only = true;
        }
        EndBestEffortSlot(i);
    }
    return out;
}

::duetos::core::Result<void> Fat32Shutdown()
{
    KLOG_TRACE_SCOPE("fs/fat32", "Fat32Shutdown");
    u32 dropped = 0;
    {
        Fat32MountGuard guard;
        for (u32 i = 0; i < kMaxVolumes; ++i)
        {
            const bool used = AtomicLoadRelaxed(&g_volume_used[i]);
            if (used)
                ++dropped;
            AtomicStoreRelease(&g_volume_used[i], false);
            VolumeSlotGuard slot_guard(i);
            const Volume& v = g_volumes[i];
            const bool same_live_dev =
                used && (v.block_generation == 0u ||
                         (drivers::storage::BlockDeviceIsAlive(v.block_handle) &&
                          drivers::storage::BlockDeviceGeneration(v.block_handle) == v.block_generation));
            Fat32SlotGenerationReset(&g_volumes[i], /*unmount=*/same_live_dev);
            Fat32InvalidateFatCache(&g_volumes[i]);
            Fat32InvalidatePathCache(&g_volumes[i]);
            g_volume_locks[i].alloc_rover = 2;
            VZero(&g_volumes[i], sizeof(g_volumes[i]));
        }
        AtomicStoreRelease(&g_volume_count, 0u);
        // A new registry generation selects afresh.
        PublishSelectionSnapshot(SelectionSnapshot{});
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
    ::duetos::fs::fat32::Fat32OwnedRegistrySetGenerationSource(&::duetos::drivers::storage::BlockDeviceGeneration);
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
