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

#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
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

// ---- Block-handle backend -------------------------------------------

i32 BlockHandleRead(void* cookie, u32 lba, u8* dst)
{
    const u32 handle = static_cast<u32>(reinterpret_cast<uptr>(cookie));
    const u32 ssz = drivers::storage::BlockDeviceSectorSize(handle);
    if (ssz == 0 || (kBlockSize % ssz) != 0)
    {
        return -1;
    }
    const u32 sectors_per_block = kBlockSize / ssz;
    const u64 sector_lba = static_cast<u64>(lba) * sectors_per_block;
    return drivers::storage::BlockDeviceRead(handle, sector_lba, sectors_per_block, dst);
}

i32 BlockHandleWrite(void* cookie, u32 lba, const u8* src)
{
    const u32 handle = static_cast<u32>(reinterpret_cast<uptr>(cookie));
    const u32 ssz = drivers::storage::BlockDeviceSectorSize(handle);
    if (ssz == 0 || (kBlockSize % ssz) != 0)
    {
        return -1;
    }
    const u32 sectors_per_block = kBlockSize / ssz;
    const u64 sector_lba = static_cast<u64>(lba) * sectors_per_block;
    return drivers::storage::BlockDeviceWrite(handle, sector_lba, sectors_per_block, src);
}

} // namespace

Device MakeMemoryDevice(u8* buf, usize len, bool read_only)
{
    const usize blocks64 = len / kBlockSize;
    if (buf == nullptr || blocks64 == 0 || blocks64 > 0xFFFFFFFFull)
    {
        return Device{nullptr, 0, 1, nullptr, nullptr};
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
        return Device{nullptr, 0, 1, nullptr, nullptr};
    }
    return Device{
        .cookie = slot,
        .block_count = block_count,
        .read_only = read_only ? 1u : 0u,
        .read = &MemRead,
        .write = &MemWrite,
    };
}

Device MakeBlockHandleDevice(u32 block_handle)
{
    const u32 ssz = drivers::storage::BlockDeviceSectorSize(block_handle);
    const u64 sector_count = drivers::storage::BlockDeviceSectorCount(block_handle);
    if (ssz == 0 || (kBlockSize % ssz) != 0 || sector_count == 0)
    {
        return Device{nullptr, 0, 1, nullptr, nullptr};
    }
    const u32 sectors_per_block = kBlockSize / ssz;
    const u64 blocks64 = sector_count / sectors_per_block;
    if (blocks64 == 0)
    {
        return Device{nullptr, 0, 1, nullptr, nullptr};
    }
    // Clamp to u32::MAX rather than silently truncating >16 TiB devices.
    const u32 block_count = (blocks64 > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<u32>(blocks64);
    const bool read_only = !drivers::storage::BlockDeviceIsWritable(block_handle);
    return Device{
        .cookie = reinterpret_cast<void*>(static_cast<uptr>(block_handle)),
        .block_count = block_count,
        .read_only = read_only ? 1u : 0u,
        .read = &BlockHandleRead,
        .write = &BlockHandleWrite,
    };
}

bool ProbeBlockHandle(u32 block_handle)
{
    const Device dev = MakeBlockHandleDevice(block_handle);
    return duetfs_probe(&dev) != 0;
}

} // namespace duetos::fs::duetfs
