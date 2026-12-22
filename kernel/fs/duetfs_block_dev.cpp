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

// What a builder returns when it has no device to offer: no blocks and no
// callbacks, so the crate refuses every call on it.
constexpr Device kNoDevice = {.cookie = nullptr,
                              .block_count = 0u,
                              .read_only = 1u,
                              .read = nullptr,
                              .write = nullptr,
                              .flush = nullptr,
                              .cache_id = 0u,
                              .read_many = nullptr,
                              .write_many = nullptr};

// Writes done through any Device built here (DeviceWriteCount). Counted after
// the transfer, failed ones too: a reader that sampled the count before it
// looked at the volume then always sees the count move for what it missed.
constinit u64 g_write_count = 0;

i32 CountWrite(i32 rc)
{
    __atomic_add_fetch(&g_write_count, 1u, __ATOMIC_RELEASE);
    return rc;
}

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
    __builtin_memcpy(dst, c->buf + static_cast<usize>(lba) * kBlockSize, kBlockSize);
    return 0;
}

i32 MemWrite(void* cookie, u32 lba, const u8* src)
{
    auto* c = static_cast<MemCookie*>(cookie);
    if (c == nullptr || c->read_only || lba >= c->block_count)
    {
        return -1;
    }
    __builtin_memcpy(c->buf + static_cast<usize>(lba) * kBlockSize, src, kBlockSize);
    return CountWrite(0);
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
// Transfers go straight between the device and the crate's buffer when that is
// 4-byte aligned (heap blocks and nearly every caller buffer are); the block
// layer itself bounces an aligned buffer a backend cannot DMA (block.h,
// BlockBufferIsDmaDirect). Unaligned buffers, which AHCI cannot address, go
// one block at a time through a page-aligned static buffer
// (`g_block_io_bounce`) serialized by a sleeping mutex (`g_block_io_mutex`).
// One such buffer is enough: the metadata lock already runs one DuetFS call
// at a time, so a pool would never have a second user.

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

// The block-handle cookie: `(generation << 32) | handle`, generation 0 = the
// handle had none and is not checked.
struct HandleCookie
{
    u32 handle;
    u32 generation;
};

HandleCookie UnpackCookie(void* cookie)
{
    const u64 raw = static_cast<u64>(reinterpret_cast<uptr>(cookie));
    return HandleCookie{static_cast<u32>(raw & 0xFFFFFFFFull), static_cast<u32>(raw >> 32)};
}

bool HandleIsCurrent(HandleCookie c)
{
    return c.generation == 0u || (drivers::storage::BlockDeviceIsAlive(c.handle) &&
                                  drivers::storage::BlockDeviceGeneration(c.handle) == c.generation);
}

i32 ReadSectors(HandleCookie c, u64 sector, u32 count, u8* dst)
{
    return (c.generation != 0u)
               ? drivers::storage::BlockDeviceReadForGeneration(c.handle, c.generation, sector, count, dst)
               : drivers::storage::BlockDeviceRead(c.handle, sector, count, dst);
}

i32 WriteSectors(HandleCookie c, u64 sector, u32 count, const u8* src)
{
    return (c.generation != 0u)
               ? drivers::storage::BlockDeviceWriteForGeneration(c.handle, c.generation, sector, count, src)
               : drivers::storage::BlockDeviceWrite(c.handle, sector, count, src);
}

// Move `count` (1..=kMaxRunBlocks) consecutive blocks in one command: into
// `rd`, or from `wr` (exactly one is non-null). A run at an unaligned buffer is
// refused, and the crate then asks for its blocks one by one. Process context:
// may sleep in the backend.
i32 MoveBlocks(void* cookie, u32 lba, u32 count, u8* rd, const u8* wr)
{
    if ((rd == nullptr) == (wr == nullptr) || count == 0u || count > kMaxRunBlocks)
    {
        return -1;
    }
    const HandleCookie c = UnpackCookie(cookie);
    if (!HandleIsCurrent(c))
    {
        return -1;
    }
    const u32 ssz = drivers::storage::BlockDeviceSectorSize(c.handle);
    if (ssz == 0 || (kBlockSize % ssz) != 0)
    {
        return -1;
    }
    const u32 sectors_per_block = kBlockSize / ssz;
    const u32 sectors = count * sectors_per_block;
    const u64 sector_count = drivers::storage::BlockDeviceSectorCount(c.handle);
    const u64 sector = static_cast<u64>(lba) * sectors_per_block;
    if (sector >= sector_count || sectors > sector_count - sector)
    {
        return -1;
    }
    if ((reinterpret_cast<uptr>(rd != nullptr ? rd : wr) & 3u) == 0)
    {
        return (rd != nullptr) ? ReadSectors(c, sector, sectors, rd) : WriteSectors(c, sector, sectors, wr);
    }
    if (count != 1u)
    {
        return -1;
    }
    DuetFsIoGuard guard;
    if (!guard.acquired())
    {
        return -1;
    }
    if (wr != nullptr)
    {
        __builtin_memcpy(g_block_io_bounce, wr, kBlockSize);
        return WriteSectors(c, sector, sectors, g_block_io_bounce);
    }
    const i32 rc = ReadSectors(c, sector, sectors, g_block_io_bounce);
    if (rc == 0)
    {
        __builtin_memcpy(rd, g_block_io_bounce, kBlockSize);
    }
    return rc;
}

i32 BlockHandleRead(void* cookie, u32 lba, u8* dst)
{
    return MoveBlocks(cookie, lba, 1u, dst, nullptr);
}

i32 BlockHandleWrite(void* cookie, u32 lba, const u8* src)
{
    return CountWrite(MoveBlocks(cookie, lba, 1u, nullptr, src));
}

i32 BlockHandleReadMany(void* cookie, u32 lba, u32 count, u8* dst)
{
    return MoveBlocks(cookie, lba, count, dst, nullptr);
}

i32 BlockHandleWriteMany(void* cookie, u32 lba, u32 count, const u8* src)
{
    return CountWrite(MoveBlocks(cookie, lba, count, nullptr, src));
}

i32 BlockHandleFlush(void* cookie)
{
    const HandleCookie c = UnpackCookie(cookie);
    if (!HandleIsCurrent(c))
    {
        return -1;
    }
    const i32 rc = (c.generation != 0u) ? drivers::storage::BlockDeviceFlushForGeneration(c.handle, c.generation)
                                        : drivers::storage::BlockDeviceFlush(c.handle);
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
// inode). Global across volumes: the crate keeps mount state in one slot for
// all of them (src/mount_cache.rs), which this lock guards. Lock order: this
// mutex, then g_block_io_mutex (taken per unaligned block inside the call).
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

u64 DeviceWriteCount()
{
    return __atomic_load_n(&g_write_count, __ATOMIC_ACQUIRE);
}

Device MakeMemoryDevice(u8* buf, usize len, bool read_only)
{
    const usize blocks64 = len / kBlockSize;
    if (buf == nullptr || blocks64 == 0 || blocks64 > 0xFFFFFFFFull)
    {
        return kNoDevice;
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
        return kNoDevice;
    }
    return Device{
        .cookie = slot,
        .block_count = block_count,
        .read_only = read_only ? 1u : 0u,
        .read = &MemRead,
        .write = &MemWrite,
        .flush = &MemFlush,
        .cache_id = 0u,
        .read_many = nullptr,
        .write_many = nullptr,
    };
}

Device MakeBlockHandleDeviceImpl(u32 block_handle, bool check_gen, u32 expected_generation)
{
    static_assert(sizeof(uptr) >= sizeof(u64), "block-handle cookie encodes (generation<<32)|handle");
    if (check_gen && (expected_generation == 0u || !drivers::storage::BlockDeviceIsAlive(block_handle) ||
                      drivers::storage::BlockDeviceGeneration(block_handle) != expected_generation))
    {
        return kNoDevice;
    }
    // Sampled before the geometry: if the slot is re-registered in between,
    // every transfer below fails its generation check.
    const u32 generation = check_gen ? expected_generation : drivers::storage::BlockDeviceGeneration(block_handle);
    const u32 ssz = drivers::storage::BlockDeviceSectorSize(block_handle);
    const u64 sector_count = drivers::storage::BlockDeviceSectorCount(block_handle);
    if (ssz == 0 || (kBlockSize % ssz) != 0 || sector_count == 0)
    {
        return kNoDevice;
    }
    const u32 sectors_per_block = kBlockSize / ssz;
    const u64 blocks64 = sector_count / sectors_per_block;
    if (blocks64 == 0)
    {
        return kNoDevice;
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
        .read_many = &BlockHandleReadMany,
        .write_many = &BlockHandleWriteMany,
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
