// DuetFS — Device builder helpers (memory + block-handle backed).
//
// The Rust crate's FFI takes a `Device` descriptor with read/write
// callbacks. This file provides the two backends the kernel uses:
//
//   1. MakeMemoryDevice  — points at a kernel-owned u8 buffer.
//      Used by the boot self-test scratch image.
//
//   2. MakeBlockHandleDevice — wraps a kernel block-device handle
//      (kernel/drivers/storage/block.h). Sector translation is
//      done here; Rust always sees 4 KiB blocks.
//
// Cookie storage: per-device. The memory backend's cookie is a
// pointer to a small struct kept in .bss; the block-handle backend
// stores the handle in the cookie pointer itself (cast through
// uptr to avoid a heap alloc).

#include "cpu/critical.h"
#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#include "util/types.h"

namespace duetos::fs::duetfs
{

namespace
{

// ---- Memory backend -------------------------------------------------

struct MemCookie
{
    u8* buf;
    u32 block_count;
    bool read_only;
};

// One static cookie slot per distinct memory device; identical
// (buf, block_count, read_only) registrations reuse their existing slot
// so repeated VFS lookups on `/duetfs` never exhaust the cookie table.
constexpr u32 kMaxMemDevices = 8;
constinit sync::SpinLock g_mem_cookie_lock = {};
constinit MemCookie g_mem_cookies[kMaxMemDevices] = {};
constinit u32 g_mem_cookie_next = 0;

i32 MemRead(void* cookie, u32 lba, u8* dst)
{
    auto* c = static_cast<MemCookie*>(cookie);
    if (c == nullptr || lba >= c->block_count)
    {
        return -1;
    }
    const u8* src = c->buf + static_cast<usize>(lba) * kBlockSize;
    for (u32 i = 0; i < kBlockSize; ++i)
    {
        dst[i] = src[i];
    }
    return 0;
}

i32 MemWrite(void* cookie, u32 lba, const u8* src)
{
    auto* c = static_cast<MemCookie*>(cookie);
    if (c == nullptr || c->read_only || lba >= c->block_count)
    {
        return -1;
    }
    u8* dst = c->buf + static_cast<usize>(lba) * kBlockSize;
    for (u32 i = 0; i < kBlockSize; ++i)
    {
        dst[i] = src[i];
    }
    return 0;
}

i32 MemFlush(void* cookie)
{
    auto* c = static_cast<MemCookie*>(cookie);
    if (c == nullptr || c->read_only)
    {
        return -1;
    }
    return 0;
}

// ---- Block-handle backend -------------------------------------------
//
// All block-device transfers from Rust pass through a page-aligned static
// `.bss` DMA bounce buffer (`g_block_io_bounce`) serialized by a sleeping
// mutex (`g_block_io_mutex`). Rust's block helpers allocate `[u8; 4096]` on
// the stack (1-byte aligned, potentially straddling two physical pages);
// handing that stack pointer directly to single-PRDT AHCI DMA caused
// out-of-frame physical writes and return-address corruption (`RIP=-1`) on
// emulator/KVM boots. Bouncing through a single 4 KiB-aligned `.bss` frame
// guarantees VirtToPhys is valid, word/page-aligned, and never crosses a
// physical page boundary.

alignas(kBlockSize) constinit u8 g_block_io_bounce[kBlockSize] = {};

constinit sched::Mutex g_block_io_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = duetos::sync::kLockClassUnclassified};

class DuetFsIoGuard
{
  public:
    DuetFsIoGuard()
    {
        sched::Task* me = sched::CurrentTask();
        if (me == nullptr)
        {
            owns_ = false;
            ok_ = true;
            return;
        }
        // Disallow silent re-entrancy over the shared `g_block_io_bounce`
        // buffer; atomic acquire load avoids unsynchronized owner reads.
        if (__atomic_load_n(&g_block_io_mutex.owner, __ATOMIC_ACQUIRE) == me)
        {
            owns_ = false;
            ok_ = false;
            return;
        }
        sched::MutexLock(&g_block_io_mutex);
        owns_ = true;
        ok_ = true;
    }
    ~DuetFsIoGuard()
    {
        if (owns_)
        {
            sched::MutexUnlock(&g_block_io_mutex);
        }
    }
    bool acquired() const { return ok_; }
    DuetFsIoGuard(const DuetFsIoGuard&) = delete;
    DuetFsIoGuard& operator=(const DuetFsIoGuard&) = delete;

  private:
    bool owns_ = false;
    bool ok_ = false;
};

i32 BlockHandleRead(void* cookie, u32 lba, u8* dst)
{
    if (dst == nullptr)
    {
        return -1;
    }
    const u64 raw = static_cast<u64>(reinterpret_cast<uptr>(cookie));
    const u32 handle = static_cast<u32>(raw & 0xFFFFFFFFull);
    const u32 expected_gen = static_cast<u32>(raw >> 32);
    if (expected_gen != 0u && (!drivers::storage::BlockDeviceIsAlive(handle) ||
                               drivers::storage::BlockDeviceGeneration(handle) != expected_gen))
    {
        return -1;
    }
    const u32 ssz = drivers::storage::BlockDeviceSectorSize(handle);
    if (ssz == 0 || (kBlockSize % ssz) != 0)
    {
        return -1;
    }
    const u32 sectors_per_block = kBlockSize / ssz;
    const u64 sector_count = drivers::storage::BlockDeviceSectorCount(handle);
    const u64 sector_lba = static_cast<u64>(lba) * sectors_per_block;
    if (sector_lba >= sector_count || sectors_per_block > sector_count - sector_lba)
    {
        return -1;
    }
    DuetFsIoGuard guard;
    if (!guard.acquired())
    {
        return -1;
    }
    const i32 rc = (expected_gen != 0u)
                       ? drivers::storage::BlockDeviceReadForGeneration(handle, expected_gen, sector_lba,
                                                                        sectors_per_block, g_block_io_bounce)
                       : drivers::storage::BlockDeviceRead(handle, sector_lba, sectors_per_block, g_block_io_bounce);
    if (rc != 0)
    {
        return rc;
    }
    for (u32 i = 0; i < kBlockSize; ++i)
    {
        dst[i] = g_block_io_bounce[i];
    }
    return 0;
}

i32 BlockHandleWrite(void* cookie, u32 lba, const u8* src)
{
    if (src == nullptr)
    {
        return -1;
    }
    const u64 raw = static_cast<u64>(reinterpret_cast<uptr>(cookie));
    const u32 handle = static_cast<u32>(raw & 0xFFFFFFFFull);
    const u32 expected_gen = static_cast<u32>(raw >> 32);
    if (expected_gen != 0u && (!drivers::storage::BlockDeviceIsAlive(handle) ||
                               drivers::storage::BlockDeviceGeneration(handle) != expected_gen))
    {
        return -1;
    }
    const u32 ssz = drivers::storage::BlockDeviceSectorSize(handle);
    if (ssz == 0 || (kBlockSize % ssz) != 0)
    {
        return -1;
    }
    const u32 sectors_per_block = kBlockSize / ssz;
    const u64 sector_count = drivers::storage::BlockDeviceSectorCount(handle);
    const u64 sector_lba = static_cast<u64>(lba) * sectors_per_block;
    if (sector_lba >= sector_count || sectors_per_block > sector_count - sector_lba)
    {
        return -1;
    }
    DuetFsIoGuard guard;
    if (!guard.acquired())
    {
        return -1;
    }
    for (u32 i = 0; i < kBlockSize; ++i)
    {
        g_block_io_bounce[i] = src[i];
    }
    return (expected_gen != 0u)
               ? drivers::storage::BlockDeviceWriteForGeneration(handle, expected_gen, sector_lba, sectors_per_block,
                                                                 g_block_io_bounce)
               : drivers::storage::BlockDeviceWrite(handle, sector_lba, sectors_per_block, g_block_io_bounce);
}

i32 BlockHandleFlush(void* cookie)
{
    const u64 raw = static_cast<u64>(reinterpret_cast<uptr>(cookie));
    const u32 handle = static_cast<u32>(raw & 0xFFFFFFFFull);
    const u32 expected_gen = static_cast<u32>(raw >> 32);
    if (expected_gen != 0u && (!drivers::storage::BlockDeviceIsAlive(handle) ||
                               drivers::storage::BlockDeviceGeneration(handle) != expected_gen))
    {
        return -1;
    }
    DuetFsIoGuard guard;
    if (!guard.acquired())
    {
        return -1;
    }
    const i32 rc = (expected_gen != 0u) ? drivers::storage::BlockDeviceFlushForGeneration(handle, expected_gen)
                                        : drivers::storage::BlockDeviceFlush(handle);
    // kBlockFlushUnsupported (> 0) indicates no cache-flush command (e.g.
    // virtio-blk without F_FLUSH); per block.h only negative values are errors.
    return (rc < 0) ? rc : 0;
}

// ---- Metadata lock ----------------------------------------------------
//
// Held by the Rust crate (src/meta_lock.rs) across every FFI call that
// takes a Device, so one call's Fs::open / node + block allocation /
// directory update / journal commit never interleaves with another's (two
// creates used to scan the node table concurrently and publish the same
// inode). Global across volumes: block transfers already share one bounce
// buffer, so per-volume locks would add no parallelism. Lock order: this
// mutex, then g_block_io_mutex (taken per transfer inside the call).
constinit sched::Mutex g_meta_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = duetos::sync::kLockClassUnclassified};

// duetos_duetfs_meta_lock results; mirrored as LOCK_* in src/meta_lock.rs.
constexpr u32 kMetaLockNotNeeded = 0;
constexpr u32 kMetaLockTaken = 1;
constexpr u32 kMetaLockRefused = 2;

} // namespace

// kMetaLockTaken when this call took g_meta_mutex (the caller passes it back
// to duetos_duetfs_meta_unlock). kMetaLockNotNeeded when no scheduler task
// exists yet (single-threaded early boot) or the calling task already owns
// it (a nested call). kMetaLockRefused inside a critical section, where the
// mutex cannot be slept on: the Rust side then FAILS the FFI call (fail
// closed) rather than run it unlocked and race another task's allocation.
// Such a caller is a bug to fix at its site; the WARN names it once.
extern "C" u32 duetos_duetfs_meta_lock()
{
    sched::Task* me = sched::CurrentTask();
    if (me == nullptr)
    {
        return kMetaLockNotNeeded;
    }
    if (__atomic_load_n(&g_meta_mutex.owner, __ATOMIC_ACQUIRE) == me)
    {
        return kMetaLockNotNeeded;
    }
    if (cpu::CriticalNesting() != 0)
    {
        KLOG_ONCE_WARN("duetfs", "FFI call inside a critical section refused (metadata lock cannot sleep)");
        return kMetaLockRefused;
    }
    sched::MutexLock(&g_meta_mutex);
    return kMetaLockTaken;
}

extern "C" void duetos_duetfs_meta_unlock(u32 taken)
{
    if (taken == kMetaLockTaken)
    {
        sched::MutexUnlock(&g_meta_mutex);
    }
}

Device MakeMemoryDevice(u8* buf, usize len, bool read_only)
{
    const usize blocks64 = len / kBlockSize;
    if (buf == nullptr || blocks64 == 0 || blocks64 > 0xFFFFFFFFull)
    {
        return Device{nullptr, 0, 1, nullptr, nullptr, nullptr};
    }
    const u32 block_count = static_cast<u32>(blocks64);

    MemCookie* slot = nullptr;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_mem_cookie_lock);
    for (u32 i = 0; i < g_mem_cookie_next; ++i)
    {
        if (g_mem_cookies[i].buf == buf && g_mem_cookies[i].block_count == block_count &&
            g_mem_cookies[i].read_only == read_only)
        {
            slot = &g_mem_cookies[i];
            break;
        }
    }
    if (slot == nullptr && g_mem_cookie_next < kMaxMemDevices)
    {
        slot = &g_mem_cookies[g_mem_cookie_next++];
        slot->buf = buf;
        slot->block_count = block_count;
        slot->read_only = read_only;
    }
    sync::SpinLockRelease(g_mem_cookie_lock, flags);

    if (slot == nullptr)
    {
        // Out of cookie slots — return a Device the crate will reject.
        return Device{nullptr, 0, 1, nullptr, nullptr, nullptr};
    }
    return Device{
        .cookie = slot,
        .block_count = block_count,
        .read_only = read_only ? 1u : 0u,
        .read = &MemRead,
        .write = &MemWrite,
        .flush = &MemFlush,
    };
}

Device MakeBlockHandleDeviceImpl(u32 block_handle, bool check_gen, u32 expected_generation)
{
    static_assert(sizeof(uptr) >= sizeof(u64), "block-handle cookie encodes (generation<<32)|handle");
    if (check_gen && (expected_generation == 0u || !drivers::storage::BlockDeviceIsAlive(block_handle) ||
                      drivers::storage::BlockDeviceGeneration(block_handle) != expected_generation))
    {
        return Device{nullptr, 0, 1, nullptr, nullptr, nullptr};
    }
    // Sampled before the geometry: if the slot is re-registered in between,
    // every transfer below fails its generation check.
    const u32 generation = check_gen ? expected_generation : drivers::storage::BlockDeviceGeneration(block_handle);
    const u32 ssz = drivers::storage::BlockDeviceSectorSize(block_handle);
    const u64 sector_count = drivers::storage::BlockDeviceSectorCount(block_handle);
    if (ssz == 0 || (kBlockSize % ssz) != 0 || sector_count == 0)
    {
        return Device{nullptr, 0, 1, nullptr, nullptr, nullptr};
    }
    const u32 sectors_per_block = kBlockSize / ssz;
    const u64 blocks64 = sector_count / sectors_per_block;
    if (blocks64 == 0)
    {
        return Device{nullptr, 0, 1, nullptr, nullptr, nullptr};
    }
    // Clamp to u32::MAX rather than silently truncating >16 TiB devices.
    const u32 block_count = (blocks64 > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<u32>(blocks64);
    const bool read_only = !drivers::storage::BlockDeviceIsWritable(block_handle);
    const u64 cookie_val = (static_cast<u64>(generation) << 32) | block_handle;
    return Device{
        .cookie = reinterpret_cast<void*>(static_cast<uptr>(cookie_val)),
        .block_count = block_count,
        .read_only = read_only ? 1u : 0u,
        .read = &BlockHandleRead,
        .write = &BlockHandleWrite,
        .flush = &BlockHandleFlush,
        // DuetFS keeps mount state under this identity, so the transfers must
        // be pinned to the same generation (a slot without one is not cached).
        .cache_id = (generation != 0u) ? cookie_val : 0u,
    };
}

Device MakeBlockHandleDevice(u32 block_handle)
{
    return MakeBlockHandleDeviceImpl(block_handle, /*check_gen=*/false, 0u);
}

Device MakeBlockHandleDeviceForGeneration(u32 block_handle, u32 expected_generation)
{
    return MakeBlockHandleDeviceImpl(block_handle, /*check_gen=*/true, expected_generation);
}

bool ProbeBlockHandle(u32 block_handle)
{
    const u32 ssz = drivers::storage::BlockDeviceSectorSize(block_handle);
    const u64 sector_count = drivers::storage::BlockDeviceSectorCount(block_handle);
    if (ssz == 0 || (kBlockSize % ssz) != 0)
    {
        return false;
    }
    const u32 sectors_per_block = kBlockSize / ssz;
    if (sector_count / sectors_per_block < kMinDiskBlocks)
    {
        return false;
    }
    // Fast-check DuetFS superblock magic + version on block 0 using the
    // page-aligned DMA bounce buffer before entering Rust. Blank and
    // non-DuetFS disks return false in a single bounded read.
    {
        DuetFsIoGuard guard;
        if (!guard.acquired())
        {
            return false;
        }
        if (drivers::storage::BlockDeviceRead(block_handle, 0, sectors_per_block, g_block_io_bounce) != 0)
        {
            return false;
        }
        if (!DuetFsSuperblockMagicCheck(g_block_io_bounce, kBlockSize))
        {
            return false;
        }
    }
    const Device dev = MakeBlockHandleDevice(block_handle);
    return duetfs_probe(&dev) == 1; // kProbeRefused is "could not look", not a volume
}

} // namespace duetos::fs::duetfs
