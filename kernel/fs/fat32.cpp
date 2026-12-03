/*
 * DuetOS — FAT32 filesystem driver: implementation.
 *
 * Companion to fat32.h — see there for the public mount/read/
 * write/lookup API and the in-memory mount struct.
 *
 * WHAT
 *   Mounts a FAT32 partition discovered by the GPT parser
 *   (kernel/fs/gpt.cpp), parses the BPB, and exposes
 *   directory walks + file read/write through the VFS
 *   adapter. Supports long file names (LFN, UTF-16) including
 *   the LFN-checksum sidechannel; short-name fallback when LFN
 *   is missing.
 *
 * HOW
 *   FAT itself is a chained-cluster index; lookups walk the
 *   chain by `next = fat[curr]`. We cache the FAT in
 *   per-mount RAM at v0 — small enough on typical FAT32
 *   volumes (<128 MiB FAT for a 32 GiB volume), big enough
 *   that on-demand FAT-block reads will be needed when we
 *   support larger partitions.
 *
 *   Directory entries are 32-byte structs; LFN entries
 *   precede the 8.3 entry and are stitched together by the
 *   walker. Write paths gate through the security guard
 *   (security/guard.cpp) so a sandboxed Win32 PE can't
 *   silently scribble over the boot partition.
 *
 * WHY THIS FILE IS LARGE
 *   FAT32 has a lot of wire-format ceremony (BPB, FAT, LFN
 *   stitching, 8.3 generation, free-cluster scan, cluster-
 *   chain walk). Each is short but they accumulate. Plus the
 *   shell `fat32` command's pretty-printer.
 */

#include "fs/fat32.h"

#include "arch/x86_64/serial.h"
#include "core/init.h"
#include "diag/kdbg.h"
#include "diag/log_names.h"
#include "drivers/storage/block.h"
#include "fs/fat32_geometry.h"
#include "fs/fat32_internal.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/driver_domain.h"
#include "util/string.h"

namespace duetos::fs::fat32
{

namespace internal
{

// Driver-wide mutex protecting the public-API surface. Both fat32.cpp
// and fat32_write.cpp construct Fat32Guard at every entry point;
// concurrent ring-3 tasks that both reach for FAT32 (e.g. the
// windows-side openat smoke + the linux-side write-past-EOF smoke
// racing during boot) would otherwise stomp on the shared g_scratch
// buffer. Recursive: a public entry that calls back into another
// public entry (Fat32CreateAtPath -> Fat32LookupPath, etc.) skips
// re-locking via the owning-task check.
// Tagged with `kLockClassFat32` so lockdep records every edge
// `(some other class) -> fat32` that fires during boot. Helps
// surface any path that holds a higher-class lock (e.g. sched,
// kobject) across a FAT32 call — that would invert the
// canonical "filesystem locks below subsystem locks" order.
constinit sched::Mutex g_fat32_mutex = {.owner = nullptr, .waiters = {}, .class_id = duetos::sync::kLockClassFat32};

// Acquire breadcrumb for the driver mutex. Published with a seqlock
// counter (odd while mutating, even when consistent) so lock-free
// diagnostic readers (hung-task reports, panic dumps) observe a
// tear-free (tid, acquire_rip) pair without a C++ data race.
constinit u64 g_fat32_owner_seq = 0;
constinit u64 g_fat32_owner_tid = ~u64{0};
constinit u64 g_fat32_acquire_rip = 0;

void PublishLockOwner(u64 tid, u64 acquire_rip)
{
    const u64 seq = __atomic_load_n(&g_fat32_owner_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_fat32_owner_seq, seq + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&g_fat32_owner_tid, tid, __ATOMIC_RELAXED);
    __atomic_store_n(&g_fat32_acquire_rip, acquire_rip, __ATOMIC_RELAXED);
    __atomic_store_n(&g_fat32_owner_seq, seq + 2, __ATOMIC_RELEASE);
}

void ClearLockOwner()
{
    PublishLockOwner(~u64{0}, 0);
}

// Scratch buffer for the BPB sector + any single cluster read.
// v0 assumes 512 B sectors and ≤ 4 KiB clusters — fits in one
// page. A future multi-sector read path (larger clusters, 4 KiB
// native sectors) will need a bigger buffer or a streamed API.
alignas(16) constinit u8 g_scratch[4096] = {};

Fat32Guard::Fat32Guard()
{
    sched::Task* me = sched::CurrentTask();
    if (me != nullptr && g_fat32_mutex.owner == me)
    {
        // Recursive re-entry: the owning task already holds the
        // mutex. Skip re-locking; ~Fat32Guard must NOT unlock
        // (owns_ stays false) so the outermost guard owns the
        // unlock.
        owns_ = false;
        return;
    }
    // CurrentTask() can be nullptr during early boot before the
    // scheduler is online — Fat32Probe runs then. Skip the lock in
    // that case; preemption isn't possible yet, so the race we're
    // guarding against can't fire.
    if (me == nullptr)
    {
        owns_ = false;
        return;
    }
    sched::MutexLock(&g_fat32_mutex);
    owns_ = true;
    PublishLockOwner(sched::CurrentTaskId(), reinterpret_cast<u64>(__builtin_return_address(0)));
}

Fat32Guard::~Fat32Guard()
{
    // Only the guard that actually took the lock unlocks it.
    // Recursive-entry and early-boot (pre-scheduler) guards set
    // owns_ = false and have nothing to release.
    if (owns_)
    {
        ClearLockOwner();
        sched::MutexUnlock(&g_fat32_mutex);
    }
}

// Volatile-zero / volatile-copy — same rationale as the guard
// and AHCI drivers: prevent clang from lowering a byte loop into
// libc memset/memcpy, which the freestanding kernel does not link.
void VZero(void* p, u64 n)
{
    auto* b = reinterpret_cast<volatile u8*>(p);
    for (u64 i = 0; i < n; ++i)
        b[i] = 0;
}

// sizeof(DirEntry) is 144 bytes today; the compiler will lower a
// plain struct-assignment at this size to a memcpy call against a
// freestanding kernel with no libc. Route every DirEntry copy
// through this volatile helper to keep link-time honest.
void CopyEntry(DirEntry& dst, const DirEntry& src)
{
    // 8-byte chunked copy with volatile semantics preserved. The
    // bulk word loop covers all-but-the-last-7 bytes; the byte
    // tail picks up the rest. volatile u64 / u8 read/store keeps
    // the compiler from coalescing or reordering even with LTO.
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

// Little-endian readers straight off a byte buffer.
u16 LeU16(const u8* p)
{
    return static_cast<u16>(p[0] | (u16(p[1]) << 8));
}
u32 LeU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}

// Read one 512 B sector from the volume's partition block device
// into g_scratch. Returns false on I/O error.
bool ReadSector(u32 handle, u64 lba)
{
    return drivers::storage::BlockDeviceRead(handle, lba, 1, g_scratch) == 0;
}

// Read `sectors_per_cluster` contiguous sectors for a cluster into
// g_scratch. Bounded by sizeof(g_scratch) / 512 = 8, which matches
// our v0 test image's 4 KiB cluster. Larger clusters will need a
// bigger buffer.
bool ReadCluster(const Volume& v, u32 cluster)
{
    if (cluster < 2 || !ValidateGeometry(v, static_cast<u32>(sizeof(g_scratch))))
        return false;
    const u64 lba = v.data_start_sector + u64(cluster - 2) * v.sectors_per_cluster;
    return drivers::storage::BlockDeviceRead(v.block_handle, lba, v.sectors_per_cluster, g_scratch) == 0;
}

// Single-entry FAT sector cache. A FAT32 sector at 512 B holds
// 128 4-byte entries; at 4096 B it holds 1024 — and a sequential
// cluster-chain walk hits the same sector ~N consecutive times
// before crossing a sector boundary. Caching one sector at a time
// turns the per-entry block-layer round-trip into a per-sector one
// for the dominant case (file reads, directory walks).
//
// The cache is a single slot, not a hash table — adding more
// associativity only pays off for workloads that interleave reads
// against multiple FAT regions. The chain walker is naturally
// sector-local; one slot is enough.
struct FatSectorCache
{
    bool valid;
    u32 block_handle;
    u64 lba;
    u32 sector_bytes;
    u8 data[4096];
};

constinit FatSectorCache g_fat_cache = {};

void Fat32InvalidateFatCache()
{
    g_fat_cache.valid = false;
    Fat32InvalidateClusterCursorCache();
}

// Read the FAT entry for `cluster`. Returns 0x0FFFFFFF on I/O error
// — caller treats it as EOC and the walk terminates cleanly. The
// I/O failure is surfaced via a WARN log so an operator can tell
// transient disk failures from a normal end-of-chain (the latter
// is silent and frequent). FAT32 uses 4 bytes per entry, top 4
// bits reserved.
u32 ReadFatEntry(const Volume& v, u32 cluster)
{
    if (!ValidateGeometry(v, static_cast<u32>(sizeof(g_scratch))))
    {
        KLOG_WARN("fs/fat32", "ReadFatEntry rejected invalid volume geometry");
        return 0x0FFFFFFFu;
    }
    // ML-06: compute the FAT byte offset in 64-bit so a hostile/unmasked
    // cluster (>= 0x40000000) can't wrap the multiply. Mirrors exfat.cpp:346.
    const u64 byte_off = u64(cluster) * 4;
    const u64 sec_off = byte_off / v.bytes_per_sector;
    const u32 byte_in_sec = static_cast<u32>(byte_off % v.bytes_per_sector);
    if (byte_in_sec + 4 > v.bytes_per_sector)
        return 0x0FFFFFFFu;
    const u64 lba = v.reserved_sectors + sec_off;

    // Cache hit — same volume's block handle, same FAT sector LBA,
    // sector size matches what we cached. Returning out of the
    // cached buffer skips the block-layer call entirely.
    if (g_fat_cache.valid && g_fat_cache.block_handle == v.block_handle && g_fat_cache.lba == lba &&
        g_fat_cache.sector_bytes == v.bytes_per_sector)
    {
        return LeU32(g_fat_cache.data + byte_in_sec) & 0x0FFFFFFFu;
    }

    // Cache miss — read the sector and refill. ReadSector lands
    // bytes in g_scratch; copy into g_fat_cache.data so subsequent
    // cluster reads (or unrelated sector consumers) don't clobber
    // the cached bytes.
    if (!ReadSector(v.block_handle, lba))
    {
        KLOG_WARN_V("fs/fat32", "ReadFatEntry sector read failed; treating chain as EOC", static_cast<u64>(lba));
        return 0x0FFFFFFFu;
    }
    const u32 cache_bytes = v.bytes_per_sector <= sizeof(g_fat_cache.data) ? v.bytes_per_sector
                                                                           : static_cast<u32>(sizeof(g_fat_cache.data));
    memcpy(g_fat_cache.data, g_scratch, cache_bytes);
    g_fat_cache.block_handle = v.block_handle;
    g_fat_cache.lba = lba;
    g_fat_cache.sector_bytes = v.bytes_per_sector;
    g_fat_cache.valid = (cache_bytes == v.bytes_per_sector);

    return LeU32(g_scratch + byte_in_sec) & 0x0FFFFFFFu;
}
} // namespace internal

bool Fat32BeginBestEffort(u64 timeout_ticks)
{
    sched::Task* me = sched::CurrentTask();
    if (me == nullptr)
    {
        // Pre-scheduler: no preemption, so there is nothing to contend
        // with and nothing to bound. Report success; EndBestEffort is a
        // no-op for the same reason.
        return true;
    }
    if (internal::g_fat32_mutex.owner == me)
    {
        // Already inside a FAT32 scope on this task. Re-entering would
        // make the paired End release a lock the outer scope still owns.
        return false;
    }
    if (!sched::MutexLockTimed(&internal::g_fat32_mutex, timeout_ticks))
    {
        return false;
    }
    internal::PublishLockOwner(sched::CurrentTaskId(), reinterpret_cast<u64>(__builtin_return_address(0)));
    return true;
}

void Fat32EndBestEffort()
{
    sched::Task* me = sched::CurrentTask();
    if (me == nullptr || internal::g_fat32_mutex.owner != me)
    {
        return;
    }
    internal::ClearLockOwner();
    sched::MutexUnlock(&internal::g_fat32_mutex);
}

// Hoist the cross-TU primitives into the driver's outer namespace so
// the public Fat32* function bodies (and the anonymous-namespace
// helpers below) can call them unqualified. Internal-only consumers
// outside this TU pick the names up by including fat32_internal.h.
using namespace internal;

void Fat32DriverLockOwner(u64* tid_out, u64* acquire_rip_out)
{
    u64 tid = ~u64{0};
    u64 rip = 0;
    // Bounded seqlock read: never spin indefinitely during a panic if a
    // dying CPU stopped mid-update.
    for (u32 attempt = 0; attempt < 64; ++attempt)
    {
        const u64 seq_before = __atomic_load_n(&internal::g_fat32_owner_seq, __ATOMIC_ACQUIRE);
        if ((seq_before & 1u) != 0)
            continue;
        const u64 cand_tid = __atomic_load_n(&internal::g_fat32_owner_tid, __ATOMIC_RELAXED);
        const u64 cand_rip = __atomic_load_n(&internal::g_fat32_acquire_rip, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        const u64 seq_after = __atomic_load_n(&internal::g_fat32_owner_seq, __ATOMIC_ACQUIRE);
        if (seq_before == seq_after)
        {
            tid = cand_tid;
            rip = (cand_tid != ~u64{0}) ? cand_rip : 0;
            break;
        }
    }
    if (tid_out != nullptr)
        *tid_out = tid;
    if (acquire_rip_out != nullptr)
        *acquire_rip_out = rip;
}

namespace
{

// Volume registry. Flat array, handed-out by Fat32Probe (slots 0..N-1)
// and Fat32MountForeignReadOnly (slots 1..N-1, NEVER slot 0).
// kMaxVolumes == 16 matches the block layer's cap. TU-private to
// fat32.cpp — other TUs reach volumes through Fat32Volume /
// Fat32VolumeCount.
constinit Volume g_volumes[kMaxVolumes] = {};
constinit bool g_volume_used[kMaxVolumes] = {};
constinit u32 g_volume_count = 0;

void RecomputeVolumeHighWater()
{
    u32 high = 0;
    for (u32 i = 0; i < kMaxVolumes; ++i)
    {
        if (g_volume_used[i])
            high = i + 1;
    }
    g_volume_count = high;
}

// Find the lowest free registry slot in [min_slot, kMaxVolumes).
// Owned volumes pass min_slot = 0; foreign read-only mounts pass
// min_slot = 1 so slot 0 can never hold a foreign partition.
u32 FindFreeVolumeSlot(u32 min_slot)
{
    for (u32 i = min_slot; i < kMaxVolumes; ++i)
    {
        if (!g_volume_used[i])
            return i;
    }
    return kMaxVolumes;
}

// Parse LBA 0 of `block_handle` into `v` and validate all BPB geometry
// invariants through the single `ValidateGeometry` chokepoint. Shared
// by EVERY Volume-building path (`Fat32Probe` and
// `Fat32MountForeignReadOnly`) so no volume with zero/non-power-of-two/
// overflowing geometry can ever reach FAT walkers or writers.
bool ParseAndValidateBpb(u32 block_handle, Volume& v)
{
    VZero(&v, sizeof(v));
    const u32 dev_sector_size = drivers::storage::BlockDeviceSectorSize(block_handle);
    if (dev_sector_size < kMinSectorBytes || dev_sector_size > sizeof(g_scratch) || !IsPowerOfTwo(dev_sector_size))
    {
        core::Log(core::LogLevel::Warn, "fs/fat32", "probe: unsupported block-device sector size");
        return false;
    }

    // Read LBA 0 of the partition = candidate BPB sector.
    if (!ReadSector(block_handle, 0))
    {
        core::Log(core::LogLevel::Warn, "fs/fat32", "probe: LBA 0 read failed");
        return false;
    }

    // Signature at 510/511.
    if (g_scratch[510] != 0x55 || g_scratch[511] != 0xAA)
    {
        return false;
    }
    // FAT32-class marker: "FAT32   " at bytes 82..89. Accept the
    // substring, not the full 8 bytes, so mkfs.fat variants that
    // pad differently still pass.
    const u8* ft = g_scratch + 82;
    if (ft[0] != 'F' || ft[1] != 'A' || ft[2] != 'T' || ft[3] != '3' || ft[4] != '2')
    {
        return false;
    }

    v.block_handle = block_handle;
    v.bytes_per_sector = LeU16(g_scratch + 11);
    v.sectors_per_cluster = g_scratch[13];
    v.reserved_sectors = LeU16(g_scratch + 14);
    v.num_fats = g_scratch[16];
    v.fat_size_sectors = LeU32(g_scratch + 36);
    v.total_sectors = LeU32(g_scratch + 32);
    v.root_cluster = LeU32(g_scratch + 44);

    if (!ComputeDataStartSector(v.reserved_sectors, v.num_fats, v.fat_size_sectors, &v.data_start_sector))
    {
        core::Log(core::LogLevel::Warn, "fs/fat32", "BPB data_start_sector overflows u32 — refusing volume");
        return false;
    }

    const GeometryStatus geom = CheckGeometry(v, static_cast<u32>(sizeof(g_scratch)));
    if (geom != GeometryStatus::Ok)
    {
        core::Log(core::LogLevel::Warn, "fs/fat32", "BPB failed ValidateGeometry — refusing volume");
        KLOG_DEBUG_S("fs/fat32", "ValidateGeometry failure", "status", GeometryStatusName(geom));
        return false;
    }

    // Sector-addressing math in ReadSector/ReadCluster issues counts in
    // units of the underlying block device's native sector size.
    if (v.bytes_per_sector != dev_sector_size)
    {
        core::Log(core::LogLevel::Warn, "fs/fat32", "BPB bytes_per_sector mismatches block device — refusing volume");
        return false;
    }

    // Capture the DuetOS-ownership markers from the BPB (BS_VolID at
    // offset 67, BS_VolLab at offset 71).
    v.volume_id = LeU32(g_scratch + 67);
    for (u32 i = 0; i < 11; ++i)
        v.volume_label[i] = static_cast<char>(g_scratch[71 + i]);
    v.volume_label[11] = '\0';
    return true;
}

void LogEntry(const DirEntry& e)
{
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
}

} // namespace

bool Fat32VolumeIsDuetOsOwned(const Volume* v)
{
    if (v == nullptr)
        return false;
    if (v->volume_id != kDuetOsVolumeId)
        return false;
    // The BPB label is space-padded to 11 bytes; match the
    // kDuetOsVolumeLabel prefix ("DUETOS") exactly, then require the
    // remaining characters to be spaces or NUL so a foreign label like
    // "DUETOSX" can't pass on the prefix alone.
    u32 i = 0;
    for (; kDuetOsVolumeLabel[i] != '\0'; ++i)
    {
        if (v->volume_label[i] != kDuetOsVolumeLabel[i])
            return false;
    }
    for (; i < 11; ++i)
    {
        const char c = v->volume_label[i];
        if (c != ' ' && c != '\0')
            return false;
    }
    return true;
}

bool Fat32VolumeIsReadOnly(const Volume* v)
{
    return v == nullptr || v->read_only;
}

bool Fat32Probe(u32 block_handle, u32* out_index)
{
    KLOG_TRACE_SCOPE("fs/fat32", "Fat32Probe");
    using arch::SerialWrite;

    Fat32Guard guard;
    for (u32 i = 0; i < kMaxVolumes; ++i)
    {
        if (g_volume_used[i] && g_volumes[i].block_handle == block_handle && !g_volumes[i].read_only)
        {
            if (out_index != nullptr)
                *out_index = i;
            return true;
        }
    }

    const u32 slot = FindFreeVolumeSlot(/*min_slot=*/0);
    if (slot >= kMaxVolumes)
    {
        core::Log(core::LogLevel::Error, "fs/fat32", "volume registry full");
        return false;
    }

    Volume& v = g_volumes[slot];
    if (!ParseAndValidateBpb(block_handle, v))
    {
        VZero(&v, sizeof(v));
        return false;
    }

    // Adoption gate: DuetOS only registers volumes it owns as writable
    // system volumes. A foreign FAT volume is recognised and logged but
    // NOT added to the registry — otherwise it could become
    // Fat32Volume(0), which the boot-time persistence sinks
    // (KERNEL.LOG / KERNEL.FIX / KERNEL.KPATH) and ~all of the kernel's
    // FAT-backed storage treat as "the system data volume". Adopting a
    // Windows EFI System Partition there would write DuetOS files into
    // the user's Windows install. Inert-by-default: no DuetOS marker →
    // not adopted (explicit read-only interop mount lives in
    // `Fat32MountForeignReadOnly` / `VfsMountForeignFat32ReadOnly`).
    if (!Fat32VolumeIsDuetOsOwned(&v))
    {
        SerialWrite("[fs/fat32] foreign FAT volume (no DuetOS marker) — not adopting; handle=");
        arch::SerialWriteHex(static_cast<u64>(block_handle));
        SerialWrite(" volume_id=");
        arch::SerialWriteHex(static_cast<u64>(v.volume_id));
        SerialWrite("\n");
        VZero(&v, sizeof(v));
        return false;
    }
    v.read_only = false;

    SerialWrite("[fs/fat32] volume:");
    SerialWrite(" handle=");
    arch::SerialWriteHex(static_cast<u64>(block_handle));
    SerialWrite(" bps=");
    arch::SerialWriteHex(static_cast<u64>(v.bytes_per_sector));
    SerialWrite(" spc=");
    arch::SerialWriteHex(static_cast<u64>(v.sectors_per_cluster));
    SerialWrite(" res=");
    arch::SerialWriteHex(static_cast<u64>(v.reserved_sectors));
    SerialWrite(" fat_size=");
    arch::SerialWriteHex(static_cast<u64>(v.fat_size_sectors));
    SerialWrite(" root_cluster=");
    arch::SerialWriteHex(static_cast<u64>(v.root_cluster));
    SerialWrite(" data_start=");
    arch::SerialWriteHex(static_cast<u64>(v.data_start_sector));
    SerialWrite("\n");

    if (!WalkRootIntoSnapshot(v, v.root_cluster))
    {
        core::Log(core::LogLevel::Error, "fs/fat32", "root directory walk failed");
        VZero(&v, sizeof(v));
        return false;
    }
    for (u32 i = 0; i < v.root_entry_count; ++i)
    {
        LogEntry(v.root_entries[i]);
    }

    g_volume_used[slot] = true;
    RecomputeVolumeHighWater();
    Fat32InvalidateFatCache();
    if (out_index != nullptr)
        *out_index = slot;
    // Register the adopted (DuetOS-owned) volume's whole partition with
    // the block-layer write chokepoint, so its writes are permitted when
    // owned-write enforcement is on. Only volumes that passed the
    // ownership gate above reach here.
    drivers::storage::BlockOwnedRegionAdd(block_handle, 0, drivers::storage::BlockDeviceSectorCount(block_handle),
                                          "fat32-system");
    return true;
}

void Fat32ProbeAllBlockDevices()
{
    KLOG_TRACE_SCOPE("fs/fat32", "Fat32ProbeAllBlockDevices");
    const u32 block_count = drivers::storage::BlockDeviceCount();
    for (u32 h = 0; h < block_count; ++h)
    {
        (void)Fat32Probe(h, nullptr);
    }
}

bool Fat32MountForeignReadOnly(u32 block_handle, u32* out_index)
{
    KLOG_TRACE_SCOPE("fs/fat32", "Fat32MountForeignReadOnly");
    using arch::SerialWrite;
    Fat32Guard guard;

    // Idempotent reuse if this block handle is already mounted read-only
    // at an interop slot (>= 1).
    for (u32 i = 1; i < kMaxVolumes; ++i)
    {
        if (g_volume_used[i] && g_volumes[i].block_handle == block_handle && g_volumes[i].read_only)
        {
            if (out_index != nullptr)
                *out_index = i;
            return true;
        }
    }

    // Foreign interop mounts ALWAYS land at slot >= 1 (NEVER slot 0),
    // even when no DuetOS-owned volume is registered at slot 0.
    const u32 slot = FindFreeVolumeSlot(/*min_slot=*/1);
    if (slot >= kMaxVolumes)
    {
        core::Log(core::LogLevel::Error, "fs/fat32", "foreign RO mount: volume registry full");
        return false;
    }

    Volume& v = g_volumes[slot];
    if (!ParseAndValidateBpb(block_handle, v))
    {
        VZero(&v, sizeof(v));
        return false;
    }
    v.read_only = true;

    if (!WalkRootIntoSnapshot(v, v.root_cluster))
    {
        core::Log(core::LogLevel::Error, "fs/fat32", "foreign RO mount: root directory walk failed");
        VZero(&v, sizeof(v));
        return false;
    }

    g_volume_used[slot] = true;
    RecomputeVolumeHighWater();
    Fat32InvalidateFatCache();
    if (out_index != nullptr)
        *out_index = slot;

    // Deliberately do NOT call BlockOwnedRegionAdd: the volume is
    // foreign and read-only, so both the FAT32 read_only flag and the
    // block-layer owned-write chokepoint refuse any mutation.
    SerialWrite("[fs/fat32] foreign FAT volume mounted READ-ONLY: handle=");
    arch::SerialWriteHex(static_cast<u64>(block_handle));
    SerialWrite(" slot=");
    arch::SerialWriteHex(static_cast<u64>(slot));
    SerialWrite(" volume_id=");
    arch::SerialWriteHex(static_cast<u64>(v.volume_id));
    SerialWrite("\n");
    return true;
}

u32 Fat32VolumeCount()
{
    return g_volume_count;
}

const Volume* Fat32Volume(u32 index)
{
    if (index >= kMaxVolumes || !g_volume_used[index])
        return nullptr;
    return &g_volumes[index];
}

bool Fat32ForgetVolume(u32 block_handle)
{
    Fat32Guard guard;
    for (u32 i = 0; i < kMaxVolumes; ++i)
    {
        if (!g_volume_used[i] || g_volumes[i].block_handle != block_handle)
        {
            continue;
        }
        // Clear in place without shifting higher slots down: shifting
        // would invalidate active mount-table indices AND could slide a
        // foreign read-only volume from slot >= 1 down into slot 0.
        g_volume_used[i] = false;
        VZero(&g_volumes[i], sizeof(g_volumes[i]));
        RecomputeVolumeHighWater();
        Fat32InvalidateFatCache();
        Fat32InvalidatePathCache();
        return true;
    }
    return false;
}

::duetos::core::Result<void> Fat32Shutdown()
{
    KLOG_TRACE_SCOPE("fs/fat32", "Fat32Shutdown");
    Fat32Guard guard;
    u32 dropped = 0;
    for (u32 i = 0; i < kMaxVolumes; ++i)
    {
        if (g_volume_used[i])
            ++dropped;
        g_volume_used[i] = false;
        VZero(&g_volumes[i], sizeof(g_volumes[i]));
    }
    g_volume_count = 0;
    Fat32InvalidateFatCache();
    Fat32InvalidatePathCache();
    arch::SerialWrite("[fs/fat32] shutdown: dropped ");
    arch::SerialWriteHex(static_cast<u64>(dropped));
    arch::SerialWrite(" volume snapshot(s)\n");
    return {};
}

namespace
{

// Self-register fs/fat32 as a fault domain via KERNEL_INITCALL
// (Phase::Drivers). Init re-probes every block handle (matching
// the boot path's probe step but without a CRUD payload);
// teardown drops the in-memory volume registry so the re-probe
// lands cleanly.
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

} // namespace duetos::fs::fat32
