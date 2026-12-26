// Hosted ASan + UBSan regression test (PR #3 merge audit B1, L15 x L11):
// Linux DuetFS fds, page-cache identities, MAP_SHARED writeback, and sibling
// DuetFS I/O / metadata paths MUST pin `expected_block_generation` end-to-end.
//
// Compiles verbatim:
//   - kernel/mm/page_cache.cpp (real page-cache identity matching + writeback)
//   - kernel/fs/page_cache_identity.h (real BackingIdentityOfFd / PageCacheIdentityFor)
//   - kernel/fs/duetfs_block_dev.cpp (real generation-checked block-handle Device)
//   - kernel/fs/duetfs.cpp (DeviceForMountHandle / DeviceForMountHandleForGeneration)
//   - kernel/subsystems/linux/linux_file_mmap.cpp (IdentityOf, DuetFsDevice,
//       FileCtxRead, FileCtxWrite, FileCtxDestroy, LiveSize)
//   - kernel/subsystems/linux/syscall_io.cpp (LinuxDuetFsLiveSize,
//       LinuxFlushDuetFsVolume)
//   - kernel/subsystems/linux/syscall_fs_mut.cpp (DuetFsChmodErrno, DuetFsChmodFd)
//   - kernel/subsystems/linux/fs_modify_notify.h (PublishLinuxFdModify)
//
// Scenarios proved:
//   1. Retained dirty MAP_SHARED mapping on DuetFS block slot (handle=2, gen=1)
//      after unregister + replacement disk (handle=2, gen=2) with same node_id=7
//      and same DuetFsNodeGeneration==0:
//        - Opening gen-2 creates a DISTINCT PageCacheFile (no page aliasing).
//        - PageCacheWriteback on retained gen-1 fails with -EIO and writes
//          0 bytes to replacement Disk B.
//        - PageCacheNoteBackingWrite / Truncate on gen-2 never touches gen-1's
//          cached pages (and vice versa).
//   2. Stale gen-1 fd never falls back to VfsMountResolve(snap.path) even when
//      the mount table now serves replacement Disk B at the same mount path.
//   3. LiveSize, LinuxDuetFsLiveSize, LinuxFlushDuetFsVolume, DuetFsChmodFd,
//      and PublishLinuxFdModify all fail closed on stale gen-1 while succeeding
//      on live gen-2.
//   4. Non-boot DuetFS fd with vfs_block_gen == 0 fails closed everywhere;
//      boot RAM volume (kBootHandleSentinel, vfs_block_gen == 0) still works.
//   5. Mid-I/O TOCTOU: a Device built at gen=1 fails closed inside real
//      duetfs_block_dev.cpp BlockHandleWrite / BlockHandleRead if slot 2 rolls
//      to gen=2 before the transfer executes.
//   6. Source pins: zero unpinned DeviceForMountHandle( calls remain across
//      linux_file_mmap.cpp / syscall_file.cpp / syscall_io.cpp / syscall_fs_mut.cpp,
//      and open/create propagate expected_block_generation into LinuxFd.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "core/panic.h"
#include "cpu/critical.h"
#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/fs_watch.h"
#include "fs/mount.h"
#include "fs/page_cache_identity.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/page_cache.h"
#include "mm/page_ref.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/linux_file_mmap.h"
#include "sync/spinlock.h"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

using namespace duetos;

namespace
{

// ---- Fake physical frames + locks for real page_cache.cpp -----------------

std::mutex g_frames_mu;
std::map<u64, std::unique_ptr<u8[]>> g_frames;
std::map<u64, u32> g_sharers;
u64 g_next_frame = 0x200000;

struct FakeLock
{
    std::mutex m;
};
std::mutex g_lock_table_mu;
std::map<const void*, std::unique_ptr<FakeLock>> g_lock_table;

FakeLock& LockOf(const void* key)
{
    std::lock_guard<std::mutex> g(g_lock_table_mu);
    auto& slot = g_lock_table[key];
    if (!slot)
        slot = std::make_unique<FakeLock>();
    return *slot;
}

// ---- Simulated multi-generation block-device registry ---------------------

constexpr u32 kSectorSize = 512;
constexpr u32 kBlocksPerDisk = 8;
constexpr u32 kSectorsPerBlock = fs::duetfs::kBlockSize / kSectorSize;
constexpr u64 kSectorsPerDisk = static_cast<u64>(kBlocksPerDisk) * kSectorsPerBlock;

struct FakeDisk
{
    std::array<u8, kBlocksPerDisk * fs::duetfs::kBlockSize> bytes{};
    u32 writes = 0;
    u32 reads = 0;
    u32 flushes = 0;
    u32 chmods = 0;
    u32 file_size = 4096;
    u32 node_id = 7;
};

struct BlockSlot
{
    bool alive = false;
    bool writable = true;
    u32 generation = 0;
    FakeDisk* disk = nullptr;
};

constexpr u32 kMaxSlots = 8;
BlockSlot g_slots[kMaxSlots] = {};
FakeDisk g_disk_a{};
FakeDisk g_disk_b{};

// Counters for mount/VFS/watch/unpinned probes.
u32 g_mount_resolve_calls = 0;
u32 g_unpinned_block_writes = 0;
u32 g_unpinned_block_reads = 0;
u32 g_unpinned_block_flushes = 0;
u32 g_duet_lookup_calls = 0;
u32 g_watch_events = 0;
u32 g_map_range_calls = 0;

// Current VFS mount state for "/disks/duetfs0/data.bin".
bool g_vfs_mount_active = false;
u32 g_vfs_mount_handle = 2;
u32 g_vfs_mount_gen = 1;
bool g_vfs_mount_ro = false;
fs::MountEntry g_fake_mount_entry{};

void InitDisk(FakeDisk* d, const char* tag, u32 file_size)
{
    d->bytes.fill(0);
    d->writes = 0;
    d->reads = 0;
    d->flushes = 0;
    d->chmods = 0;
    d->file_size = file_size;
    d->node_id = 7;
    const std::size_t n = std::strlen(tag);
    std::memcpy(d->bytes.data(), tag, n);
}

void MountDiskInSlot(u32 handle, u32 generation, FakeDisk* disk, bool writable = true)
{
    g_slots[handle].alive = true;
    g_slots[handle].writable = writable;
    g_slots[handle].generation = generation;
    g_slots[handle].disk = disk;

    g_vfs_mount_active = true;
    g_vfs_mount_handle = handle;
    g_vfs_mount_gen = generation;
    g_vfs_mount_ro = !writable;

    g_fake_mount_entry = fs::MountEntry{};
    std::strncpy(g_fake_mount_entry.mount_point, "/disks/duetfs0", sizeof(g_fake_mount_entry.mount_point) - 1);
    g_fake_mount_entry.fs_type = fs::FsType::DuetFs;
    g_fake_mount_entry.block_handle = handle;
    g_fake_mount_entry.expected_block_generation = generation;
    g_fake_mount_entry.read_only = !writable;
    g_fake_mount_entry.in_use = true;
}

void UnregisterSlot(u32 handle)
{
    g_slots[handle].alive = false;
    g_slots[handle].disk = nullptr;
    g_vfs_mount_active = false;
    g_fake_mount_entry.in_use = false;
}

void ResetWorld()
{
    for (auto& s : g_slots)
        s = BlockSlot{};
    InitDisk(&g_disk_a, "DISK-A-ORIGINAL-PAYLOAD", 4096);
    InitDisk(&g_disk_b, "DISK-B-SENSITIVE-SECRET", 2048);
    g_mount_resolve_calls = 0;
    g_unpinned_block_writes = 0;
    g_unpinned_block_reads = 0;
    g_unpinned_block_flushes = 0;
    g_duet_lookup_calls = 0;
    g_watch_events = 0;
    g_map_range_calls = 0;
    g_vfs_mount_active = false;
    g_fake_mount_entry = fs::MountEntry{};
}

} // namespace

// ---- Kernel service stubs for real page_cache.cpp & duetfs_block_dev.cpp --

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    LockOf(&lock).m.lock();
    return IrqFlags{0};
}
core::Result<IrqFlags> SpinLockTryAcquire(SpinLock& lock)
{
    if (!LockOf(&lock).m.try_lock())
        return core::Err{core::ErrorCode::Busy};
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    LockOf(&lock).m.unlock();
}
} // namespace duetos::sync

namespace duetos::sched
{
Task* CurrentTask()
{
    return nullptr;
}
void MutexLock(Mutex* m)
{
    LockOf(m).m.lock();
}
void MutexUnlock(Mutex* m)
{
    LockOf(m).m.unlock();
}
} // namespace duetos::sched

namespace duetos::cpu
{
u32 CriticalNesting()
{
    return 0;
}
} // namespace duetos::cpu

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "PANIC %s: %s\n", sub, msg);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64)
{
    std::fprintf(stderr, "PANIC %s: %s\n", sub, msg);
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
bool ProcessHasCap(const Process*, Cap)
{
    return true;
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
} // namespace duetos::core

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::calloc(1, static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
}
void KFree(void* p)
{
    std::free(p);
}
core::Result<PhysAddr> AllocateFrame()
{
    std::lock_guard<std::mutex> g(g_frames_mu);
    const u64 pa = g_next_frame;
    g_next_frame += kPageSize;
    g_frames[pa] = std::make_unique<u8[]>(kPageSize);
    g_sharers[pa] = 0;
    return PhysAddr{pa};
}
core::Result<PhysAddr> AllocateUserFrame()
{
    return AllocateFrame();
}
void FreeFrame(PhysAddr frame)
{
    std::lock_guard<std::mutex> g(g_frames_mu);
    g_frames.erase(frame);
    g_sharers.erase(frame);
}
u64 FreeFramesCount()
{
    return 1u << 20;
}
void* PhysToVirt(PhysAddr phys)
{
    std::lock_guard<std::mutex> g(g_frames_mu);
    auto it = g_frames.find(phys & ~(kPageSize - 1));
    return it == g_frames.end() ? nullptr : it->second.get() + (phys & (kPageSize - 1));
}
bool PageRefShare(PhysAddr frame)
{
    std::lock_guard<std::mutex> g(g_frames_mu);
    ++g_sharers[frame];
    return true;
}
void PageRefRelease(PhysAddr frame)
{
    bool free_it = false;
    {
        std::lock_guard<std::mutex> g(g_frames_mu);
        auto it = g_sharers.find(frame);
        if (it == g_sharers.end())
            return;
        if (it->second == 0)
            free_it = true;
        else
            --it->second;
    }
    if (free_it)
        FreeFrame(frame);
}
u32 PageRefSharers(PhysAddr frame)
{
    std::lock_guard<std::mutex> g(g_frames_mu);
    auto it = g_sharers.find(frame);
    return it == g_sharers.end() ? 0u : it->second;
}
bool AddressSpaceMapFileRange(AddressSpace*, u64, u64, PageCacheFile*, u64, u64, bool, bool)
{
    ++g_map_range_calls;
    return true;
}
} // namespace duetos::mm

namespace duetos::drivers::storage
{
bool BlockDeviceIsAlive(u32 handle)
{
    return handle < kMaxSlots && g_slots[handle].alive && g_slots[handle].disk != nullptr;
}
u32 BlockDeviceGeneration(u32 handle)
{
    return (handle < kMaxSlots) ? g_slots[handle].generation : 0u;
}
u32 BlockDeviceSectorSize(u32 handle)
{
    return BlockDeviceIsAlive(handle) ? kSectorSize : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return BlockDeviceIsAlive(handle) ? kSectorsPerDisk : 0u;
}
bool BlockDeviceIsWritable(u32 handle)
{
    return BlockDeviceIsAlive(handle) && g_slots[handle].writable;
}
i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* dst)
{
    ++g_unpinned_block_reads;
    if (!BlockDeviceIsAlive(handle) || dst == nullptr || lba + count > kSectorsPerDisk)
        return -1;
    FakeDisk* d = g_slots[handle].disk;
    ++d->reads;
    std::memcpy(dst, d->bytes.data() + lba * kSectorSize, static_cast<std::size_t>(count) * kSectorSize);
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* src)
{
    ++g_unpinned_block_writes;
    if (!BlockDeviceIsAlive(handle) || !g_slots[handle].writable || src == nullptr || lba + count > kSectorsPerDisk)
        return -1;
    FakeDisk* d = g_slots[handle].disk;
    ++d->writes;
    std::memcpy(d->bytes.data() + lba * kSectorSize, src, static_cast<std::size_t>(count) * kSectorSize);
    return 0;
}
i32 BlockDeviceReadForGeneration(u32 handle, u32 expected_gen, u64 lba, u32 count, void* dst)
{
    if (expected_gen == 0u || !BlockDeviceIsAlive(handle) || g_slots[handle].generation != expected_gen)
        return -1;
    if (dst == nullptr || lba + count > kSectorsPerDisk)
        return -1;
    FakeDisk* d = g_slots[handle].disk;
    ++d->reads;
    std::memcpy(dst, d->bytes.data() + lba * kSectorSize, static_cast<std::size_t>(count) * kSectorSize);
    return 0;
}
i32 BlockDeviceWriteForGeneration(u32 handle, u32 expected_gen, u64 lba, u32 count, const void* src)
{
    if (expected_gen == 0u || !BlockDeviceIsAlive(handle) || !g_slots[handle].writable ||
        g_slots[handle].generation != expected_gen)
        return -1;
    if (src == nullptr || lba + count > kSectorsPerDisk)
        return -1;
    FakeDisk* d = g_slots[handle].disk;
    ++d->writes;
    std::memcpy(d->bytes.data() + lba * kSectorSize, src, static_cast<std::size_t>(count) * kSectorSize);
    return 0;
}
i32 BlockDeviceFlush(u32 handle)
{
    ++g_unpinned_block_flushes;
    if (!BlockDeviceIsAlive(handle))
        return -1;
    ++g_slots[handle].disk->flushes;
    return 0;
}
i32 BlockDeviceFlushForGeneration(u32 handle, u32 expected_generation)
{
    if (expected_generation == 0u || !BlockDeviceIsAlive(handle) || g_slots[handle].generation != expected_generation)
        return -1;
    ++g_slots[handle].disk->flushes;
    return 0;
}
} // namespace duetos::drivers::storage

namespace duetos::fs::duetfs
{
extern "C" u32 duetfs_probe(const Device*)
{
    return kStatusOk;
}
} // namespace duetos::fs::duetfs

// Real page cache + real DuetFS block-handle adapter, verbatim.
#include "../../kernel/mm/page_cache.cpp"
#include "../../kernel/fs/duetfs_block_dev.cpp"

// Real DeviceForMountHandle / DeviceForMountHandleForGeneration from duetfs.cpp.
namespace duetos::fs::duetfs
{
namespace
{
u8 g_boot_image[kBootImageBytes] = {};
} // namespace

#include "w6bg_device_for_mount_handle.inc"
#include "w6bg_device_for_mount_handle_for_gen.inc"

// Simulated DuetFS FFI that exercises dev->read / dev->write through the REAL
// BlockHandleRead / BlockHandleWrite / MemRead / MemWrite callbacks above.
u64 DuetFsNodeGeneration(u32, u32)
{
    // Both Disk A and replacement Disk B start at node generation 0 for node 7
    // (the exact aliasing shape described in B1).
    return 0u;
}

extern "C" u32 duetfs_lookup(const Device* dev, const u8*, usize, LookupResult* out)
{
    if (dev == nullptr || dev->read == nullptr || out == nullptr)
        return kStatusIo;
    ++g_duet_lookup_calls;
    u8 blk[kBlockSize] = {};
    if (dev->read(dev->cookie, 0, blk) != 0)
        return kStatusIo;
    out->kind = kKindFile;
    out->node_id = 7;
    if (std::memcmp(blk, "DISK-B", 6) == 0)
        out->size_bytes = g_disk_b.file_size;
    else if (std::memcmp(blk, "BOOT-RAM", 8) == 0)
        out->size_bytes = 512;
    else
        out->size_bytes = g_disk_a.file_size;
    out->child_count = 0;
    out->mode = kModeDefaultFile;
    return kStatusOk;
}

extern "C" u32 duetfs_read_file(const Device* dev, u32, u32 offset, void* dst, usize dst_max, usize* out_read)
{
    if (out_read != nullptr)
        *out_read = 0;
    if (dev == nullptr || dev->read == nullptr || dst == nullptr)
        return kStatusIo;
    u8 blk[kBlockSize] = {};
    if (dev->read(dev->cookie, 0, blk) != 0)
        return kStatusIo;
    if (offset >= kBlockSize)
        return kStatusOk;
    const usize avail = kBlockSize - offset;
    const usize n = (dst_max < avail) ? dst_max : avail;
    std::memcpy(dst, blk + offset, n);
    if (out_read != nullptr)
        *out_read = n;
    return kStatusOk;
}

extern "C" u32 duetfs_write_in_place(const Device* dev, u32, u32 offset, const void* src, usize src_max,
                                     usize* out_written)
{
    if (out_written != nullptr)
        *out_written = 0;
    if (dev == nullptr || dev->read == nullptr || dev->write == nullptr || src == nullptr)
        return kStatusIo;
    if (dev->read_only != 0)
        return kStatusReadOnly;
    u8 blk[kBlockSize] = {};
    if (dev->read(dev->cookie, 0, blk) != 0)
        return kStatusIo;
    if (offset >= kBlockSize)
        return kStatusOk;
    const usize avail = kBlockSize - offset;
    const usize n = (src_max < avail) ? src_max : avail;
    std::memcpy(blk + offset, src, n);
    if (dev->write(dev->cookie, 0, blk) != 0)
        return kStatusIo;
    if (out_written != nullptr)
        *out_written = n;
    return kStatusOk;
}

u32 DuetFsWriteInPlaceTracked(const Device* dev, u32 mount_handle, u32 node_id, u64 generation, u32 offset,
                              const void* src, usize src_max, usize* out_written)
{
    if (out_written != nullptr)
        *out_written = 0;
    if (DuetFsNodeGeneration(mount_handle, node_id) != generation)
        return kStatusIo;
    return duetfs_write_in_place(dev, node_id, offset, src, src_max, out_written);
}

u32 DuetFsSetModeTracked(const Device* dev, u32, u32, u64, u32)
{
    if (dev == nullptr || dev->read == nullptr || dev->write == nullptr)
        return kStatusIo;
    u8 blk[kBlockSize] = {};
    if (dev->read(dev->cookie, 0, blk) != 0)
        return kStatusIo;
    if (dev->write(dev->cookie, 0, blk) != 0)
        return kStatusIo;
    const u32 h = static_cast<u32>(reinterpret_cast<uptr>(dev->cookie) & 0xFFFFFFFFull);
    if (h < kMaxSlots && g_slots[h].disk != nullptr)
        ++g_slots[h].disk->chmods;
    return kStatusOk;
}

} // namespace duetos::fs::duetfs

// Stubs for unrelated backends referenced by extracted linux_file_mmap.cpp /
// syscall_fs_mut.cpp functions.
namespace duetos::fs
{
const MountEntry* VfsMountResolve(const char* path, const char** out_sub)
{
    ++g_mount_resolve_calls;
    if (!g_vfs_mount_active || path == nullptr || std::strncmp(path, "/disks/duetfs0/", 15) != 0)
        return nullptr;
    if (out_sub != nullptr)
        *out_sub = path + 14;
    return &g_fake_mount_entry;
}
bool VfsMapPathForProcess(const core::Process*, const char* path, u64, VfsBackendTarget* out)
{
    if (out == nullptr || path == nullptr)
        return false;
    if (std::strncmp(path, "/duetfs/", 8) == 0)
    {
        *out = VfsBackendTarget{};
        out->backend = VfsBackend::DuetFs;
        out->handle = duetfs::kBootHandleSentinel;
        out->expected_block_generation = 0;
        out->read_only = false;
        std::strncpy(out->backend_path, path + 7, sizeof(out->backend_path) - 1);
        return true;
    }
    if (!g_vfs_mount_active || std::strncmp(path, "/disks/duetfs0/", 15) != 0)
        return false;
    *out = VfsBackendTarget{};
    out->backend = VfsBackend::DuetFs;
    out->handle = g_vfs_mount_handle;
    out->expected_block_generation = g_vfs_mount_gen;
    out->read_only = g_vfs_mount_ro;
    std::strncpy(out->backend_path, path + 14, sizeof(out->backend_path) - 1);
    return true;
}
void FsWatchPublishOnVolume(FsWatchVolume, const char*, u32)
{
    ++g_watch_events;
}
bool RamVolStat(const char*, u64*, bool*, bool*)
{
    return false;
}
i64 RamVolReadNode(const char*, u64, u64, void*, u64)
{
    return -1;
}
i64 RamVolWriteNode(const char*, u64, u64, const void*, u64)
{
    return -1;
}
bool RamVolNodeAcquireById(u64)
{
    return false;
}
bool RamVolStatNode(u64, u64*, bool*, bool*, u32*)
{
    return false;
}
void RamVolNodeRelease(u64) {}

namespace fat32
{
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
bool Fat32VolumeIsReadOnly(const Volume*)
{
    return false;
}
bool Fat32EntryAtSlot(const Volume*, u64, u64, DirEntry*)
{
    return false;
}
bool Fat32LookupPath(const Volume*, const char*, DirEntry*)
{
    return false;
}
i64 Fat32ReadAt(const Volume*, const DirEntry*, u64, void*, u64)
{
    return -1;
}
i64 Fat32WriteAtSlot(const Volume*, u64, u64, u64, const void*, u64, Fat32SlotWriteMode, u64*, DirEntry*)
{
    return -1;
}
i64 Fat32WriteInPlace(const Volume*, const DirEntry*, u64, const void*, u64)
{
    return -1;
}
void Fat32ReapUnreferenced(const Volume*) {}
} // namespace fat32

namespace routing
{
bool IsKernelPrivateRamVolPathFake(const char*)
{
    return false;
}
} // namespace routing
} // namespace duetos::fs

namespace duetos::security
{
bool CanaryCheck(const char*, const char*)
{
    return false;
}
bool PersistenceCheck(const char*, const char*)
{
    return false;
}
} // namespace duetos::security

// Extracted verbatim kernel functions from linux_file_mmap.cpp, syscall_io.cpp,
// and syscall_fs_mut.cpp.
namespace duetos::subsystems::linux::internal
{

[[maybe_unused]] constexpr i64 kENOENT = -2;
[[maybe_unused]] constexpr i64 kEIO = -5;
[[maybe_unused]] constexpr i64 kENOMEM = -12;
[[maybe_unused]] constexpr i64 kEACCES = -13;
[[maybe_unused]] constexpr i64 kENOTDIR = -20;
[[maybe_unused]] constexpr i64 kEROFS = -30;
[[maybe_unused]] constexpr i64 kELOOP = -40;

namespace
{
constexpr u32 kOAccmodeMask = 0x3;
constexpr u32 kORdonly = 0;
constexpr u32 kOWronly = 1;
constexpr u32 kORdwr = 2;

namespace fs
{
using namespace ::duetos::fs;
namespace routing
{
inline bool IsKernelPrivateRamVolPath(const char* p)
{
    return ::duetos::fs::routing::IsKernelPrivateRamVolPathFake(p);
}
} // namespace routing
namespace fat32 = ::duetos::fs::fat32;
namespace duetfs = ::duetos::fs::duetfs;
} // namespace fs

struct FileCtx
{
    core::Process::LinuxFd snap;
};

bool BackingIsPageCached(u8 backing)
{
    return fs::PageCacheBackingIsCached(backing);
}

bool BackingIsWritable(const core::Process::LinuxFd& snap)
{
    return snap.vfs_backing == core::Process::kLinuxFdBackingDuetFs;
}

#include "w6bg_identity_of.inc"
#include "w6bg_duetfs_device.inc"

i64 LinuxReadRegularVfsBytes(core::Process*, const core::Process::LinuxFd& snap, u64 offset, void* kernel_dst, u64 len)
{
    if (snap.vfs_backing != core::Process::kLinuxFdBackingDuetFs)
        return kEIO;
    fs::duetfs::Device dev{};
    if (!DuetFsDevice(snap, &dev))
        return kEIO;
    if (fs::duetfs::DuetFsNodeGeneration(snap.vfs_volume, snap.first_cluster) != snap.vfs_generation)
        return kEIO;
    usize copied = 0;
    const u32 st = fs::duetfs::duetfs_read_file(&dev, snap.first_cluster, static_cast<u32>(offset), kernel_dst,
                                                static_cast<usize>(len), &copied);
    return (st == fs::duetfs::kStatusOk) ? static_cast<i64>(copied) : kEIO;
}

#include "w6bg_live_fat32_entry.inc"
#include "w6bg_file_ctx_read.inc"
#include "w6bg_file_ctx_write.inc"
#include "w6bg_file_ctx_destroy.inc"
#include "w6bg_live_size.inc"

const mm::PageCacheFileOps kWritableOps = {&FileCtxRead, &FileCtxWrite, &FileCtxDestroy};
const mm::PageCacheFileOps kReadOnlyOps = {&FileCtxRead, nullptr, &FileCtxDestroy};

} // namespace
#include "w6bg_linux_mmap_file_page_cached.inc"
namespace
{
#include "w6bg_linux_duetfs_live_size.inc"
#include "w6bg_linux_flush_duetfs_volume.inc"

void PublishDuetFsEvent(u32 handle, const char* path, u32 mask)
{
    fs::FsWatchPublishOnVolume(fs::FsWatchVolume{static_cast<u32>(fs::VfsBackend::DuetFs), handle}, path, mask);
}

#include "w6bg_duetfs_chmod_errno.inc"
#include "w6bg_duetfs_chmod_fd.inc"

} // namespace
} // namespace duetos::subsystems::linux::internal

// Real PublishLinuxFdModify header.
#include "subsystems/linux/fs_modify_notify.h"

namespace
{

using duetos::subsystems::linux::internal::DuetFsChmodFd;
using duetos::subsystems::linux::internal::DuetFsDevice;
using duetos::subsystems::linux::internal::FileCtx;
using duetos::subsystems::linux::internal::FileCtxDestroy;
using duetos::subsystems::linux::internal::FileCtxRead;
using duetos::subsystems::linux::internal::FileCtxWrite;
using duetos::subsystems::linux::internal::IdentityOf;
using duetos::subsystems::linux::internal::kEIO;
using duetos::subsystems::linux::internal::LinuxDuetFsLiveSize;
using duetos::subsystems::linux::internal::LinuxFlushDuetFsVolume;
using duetos::subsystems::linux::internal::LinuxMmapFilePageCached;
using duetos::subsystems::linux::internal::LiveSize;
using duetos::subsystems::linux::internal::PublishLinuxFdModify;

core::Process::LinuxFd MakeDuetSnap(u32 handle, u32 block_gen, u32 node_id, u32 size, const char* path)
{
    core::Process::LinuxFd snap{};
    snap.state = 2;
    snap.vfs_backing = core::Process::kLinuxFdBackingDuetFs;
    snap.vfs_volume = handle;
    snap.vfs_block_gen = block_gen;
    snap.first_cluster = node_id;
    snap.vfs_generation = 0;
    snap.size = size;
    std::strncpy(snap.path, path, sizeof(snap.path) - 1);
    return snap;
}

FileCtx* AllocCtx(const core::Process::LinuxFd& snap)
{
    auto* c = static_cast<FileCtx*>(mm::KMalloc(sizeof(FileCtx)));
    c->snap = snap;
    return c;
}

const mm::PageCacheFileOps kOps = {
    &FileCtxRead,
    &FileCtxWrite,
    &FileCtxDestroy,
};

std::string ReadRepoFile(const char* rel_path)
{
    const std::string full = std::string(DUETOS_REPO_ROOT) + "/" + rel_path;
    std::ifstream f(full, std::ios::in | std::ios::binary);
    if (!f)
        return {};
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// Scenario 1 + 2: Retained dirty MAP_SHARED DuetFS mapping across block-slot
// replacement must neither alias replacement disk pages nor write dirty data
// onto the replacement disk (and must never fall back to VfsMountResolve).
void TestRetainedDirtyMappingAcrossBlockReplacement()
{
    ResetWorld();
    MountDiskInSlot(/*handle=*/2, /*generation=*/1, &g_disk_a);

    const auto snap_a = MakeDuetSnap(2, 1, 7, 4096, "/disks/duetfs0/data.bin");
    mm::PageCacheFile* pf_a = mm::PageCacheFileOpen(IdentityOf(snap_a), 4096, &kOps, AllocCtx(snap_a));
    EXPECT_TRUE(pf_a != nullptr);

    // Fault page 0 from Disk A and dirty it in the page cache.
    mm::PhysAddr frame_a = 0;
    bool cached_a = false;
    EXPECT_EQ(mm::PageCacheGetPage(pf_a, 0, true, &frame_a, &cached_a), mm::PageCacheGetStatus::Ok);
    EXPECT_TRUE(cached_a);
    u8* page_a = static_cast<u8*>(mm::PhysToVirt(frame_a));
    EXPECT_TRUE(page_a != nullptr);
    EXPECT_EQ(std::memcmp(page_a, "DISK-A-ORIGINAL-PAYLOAD", 23), 0);

    const char kDirtyMarker[] = "DIRTY-FROM-DISK-A-MUST-NOT-LEAK";
    std::memcpy(page_a, kDirtyMarker, sizeof(kDirtyMarker));
    mm::PageCacheNoteFrameDirty(frame_a);

    // Unregister Disk A and mount replacement Disk B in the exact same slot 2
    // with generation 2 and the same node_id=7 (DuetFsNodeGeneration == 0).
    UnregisterSlot(2);
    MountDiskInSlot(/*handle=*/2, /*generation=*/2, &g_disk_b);

    // 1a. Opening Disk B's node 7 MUST NOT alias Disk A's cached PageCacheFile!
    const auto snap_b = MakeDuetSnap(2, 2, 7, 2048, "/disks/duetfs0/data.bin");
    mm::PageCacheFile* pf_b = mm::PageCacheFileOpen(IdentityOf(snap_b), 2048, &kOps, AllocCtx(snap_b));
    EXPECT_TRUE(pf_b != nullptr);
    EXPECT_TRUE(pf_b != pf_a);

    mm::PhysAddr frame_b = 0;
    bool cached_b = false;
    EXPECT_EQ(mm::PageCacheGetPage(pf_b, 0, true, &frame_b, &cached_b), mm::PageCacheGetStatus::Ok);
    EXPECT_TRUE(cached_b);
    EXPECT_TRUE(frame_b != frame_a);
    const u8* page_b = static_cast<const u8*>(mm::PhysToVirt(frame_b));
    EXPECT_TRUE(page_b != nullptr);
    EXPECT_EQ(std::memcmp(page_b, "DISK-B-SENSITIVE-SECRET", 23), 0);

    // 1b. Flushing retained dirty pf_a MUST fail closed with -EIO and write
    // ZERO bytes to replacement Disk B (and never use VfsMountResolve).
    const u32 b_writes_before = g_disk_b.writes;
    const u32 mount_resolves_before = g_mount_resolve_calls;
    const i64 wb_rc = mm::PageCacheWriteback(pf_a);
    EXPECT_EQ(wb_rc, kEIO);
    EXPECT_EQ(g_disk_b.writes, b_writes_before);
    EXPECT_EQ(g_unpinned_block_writes, 0u);
    EXPECT_EQ(g_mount_resolve_calls, mount_resolves_before);
    EXPECT_EQ(std::memcmp(g_disk_b.bytes.data(), "DISK-B-SENSITIVE-SECRET", 23), 0);

    // 1c. PageCacheNoteBackingWrite / Truncate on Disk B (block_gen=2) MUST NOT
    // overwrite or shrink Disk A's retained page-cache object (block_gen=1).
    const char kNoteB[] = "NOTE-ON-DISK-B-ONLY";
    fs::PageCacheNoteBackingWrite(fs::BackingIdentityOfFd(snap_b), snap_b.path, 0, kNoteB, sizeof(kNoteB));
    EXPECT_EQ(std::memcmp(page_b, kNoteB, sizeof(kNoteB)), 0);
    EXPECT_EQ(std::memcmp(page_a, kDirtyMarker, sizeof(kDirtyMarker)), 0);

    fs::PageCacheNoteBackingTruncate(fs::BackingIdentityOfFd(snap_b), snap_b.path, 16);
    EXPECT_EQ(mm::PageCacheFileSize(pf_b), 16u);
    EXPECT_EQ(mm::PageCacheFileSize(pf_a), 4096u);

    // Clean up cache refs cleanly.
    mm::PageRefRelease(frame_b);
    mm::PageRefRelease(frame_a);
    mm::PageCacheFileRelease(pf_b);
    mm::PageCacheFileRelease(pf_a);
}

// Scenario 3 + 4: Stale gen-1 fd & unpinned non-boot gen-0 fd fail closed
// across DuetFsDevice, LiveSize, LinuxDuetFsLiveSize, LinuxFlushDuetFsVolume,
// DuetFsChmodFd, and PublishLinuxFdModify; live gen-2 and boot sentinel work.
void TestStaleAndUnpinnedSiblingPathsFailClosed()
{
    ResetWorld();
    MountDiskInSlot(/*handle=*/2, /*generation=*/2, &g_disk_b);

    core::Process proc{};
    const auto stale_a = MakeDuetSnap(2, 1, 7, 4096, "/disks/duetfs0/data.bin");
    const auto unpinned = MakeDuetSnap(2, 0, 7, 4096, "/disks/duetfs0/data.bin");
    const auto live_b = MakeDuetSnap(2, 2, 7, 123, "/disks/duetfs0/data.bin");

    // Stale gen-1 fd: fail closed everywhere without touching Disk B.
    fs::duetfs::Device dev{};
    EXPECT_FALSE(DuetFsDevice(stale_a, &dev));
    EXPECT_EQ(g_mount_resolve_calls, 0u);
    EXPECT_EQ(LiveSize(&proc, stale_a), 4096u); // keeps snap.size, does not read Disk B (2048)
    u64 live_sz = 9999;
    EXPECT_FALSE(LinuxDuetFsLiveSize(&proc, stale_a, &live_sz));
    EXPECT_EQ(g_duet_lookup_calls, 0u);
    EXPECT_EQ(LinuxFlushDuetFsVolume(stale_a.vfs_volume, stale_a.vfs_block_gen), kEIO);
    EXPECT_EQ(g_disk_b.flushes, 0u);
    EXPECT_EQ(DuetFsChmodFd(&proc, stale_a, 0600), kEIO);
    EXPECT_EQ(g_disk_b.chmods, 0u);
    EXPECT_EQ(g_disk_b.writes, 0u);
    PublishLinuxFdModify(&proc, stale_a);
    EXPECT_EQ(g_watch_events, 0u);

    // Unpinned non-boot fd (vfs_block_gen == 0): fail closed everywhere.
    EXPECT_FALSE(DuetFsDevice(unpinned, &dev));
    EXPECT_FALSE(LinuxDuetFsLiveSize(&proc, unpinned, &live_sz));
    EXPECT_EQ(LinuxFlushDuetFsVolume(unpinned.vfs_volume, unpinned.vfs_block_gen), kEIO);
    EXPECT_EQ(DuetFsChmodFd(&proc, unpinned, 0600), kEIO);
    PublishLinuxFdModify(&proc, unpinned);
    EXPECT_EQ(g_disk_b.writes, 0u);
    EXPECT_EQ(g_disk_b.flushes, 0u);
    EXPECT_EQ(g_disk_b.chmods, 0u);
    EXPECT_EQ(g_watch_events, 0u);

    // Live gen-2 fd: every path succeeds against Disk B (never unpinned flush).
    EXPECT_TRUE(DuetFsDevice(live_b, &dev));
    EXPECT_EQ(LiveSize(&proc, live_b), 2048u);
    EXPECT_TRUE(LinuxDuetFsLiveSize(&proc, live_b, &live_sz));
    EXPECT_EQ(live_sz, 2048u);
    EXPECT_EQ(LinuxFlushDuetFsVolume(live_b.vfs_volume, live_b.vfs_block_gen), 0);
    EXPECT_EQ(g_disk_b.flushes, 1u);
    EXPECT_EQ(g_unpinned_block_flushes, 0u);
    EXPECT_EQ(DuetFsChmodFd(&proc, live_b, 0600), 0);
    EXPECT_EQ(g_disk_b.chmods, 1u);
    PublishLinuxFdModify(&proc, live_b);
    EXPECT_EQ(g_watch_events, 2u); // 1 from DuetFsChmodFd + 1 from PublishLinuxFdModify

    // I1: LinuxMmapFilePageCached rejects stale gen-1 and unpinned non-boot
    // DuetFS fds with kEIO before creating any VMA, while admitting live gen-2.
    mm::AddressSpace fake_as{};
    proc.as = &fake_as;
    g_map_range_calls = 0;
    EXPECT_EQ(LinuxMmapFilePageCached(&proc, stale_a, 2 /*O_RDWR*/, 0x100000, 4096, mm::kPageWritable, 0, true), kEIO);
    EXPECT_EQ(LinuxMmapFilePageCached(&proc, unpinned, 2 /*O_RDWR*/, 0x100000, 4096, mm::kPageWritable, 0, true), kEIO);
    EXPECT_EQ(g_map_range_calls, 0u);
    EXPECT_EQ(LinuxMmapFilePageCached(&proc, live_b, 2 /*O_RDWR*/, 0x100000, 4096, mm::kPageWritable, 0, true),
              static_cast<i64>(0x100000));
    EXPECT_EQ(g_map_range_calls, 1u);

    // Boot RAM volume (kBootHandleSentinel, vfs_block_gen == 0) still succeeds
    // for write, read, live size, flush, and mmap.
    const auto boot_snap = MakeDuetSnap(fs::duetfs::kBootHandleSentinel, 0, 7, 4096, "/duetfs/boot.txt");
    EXPECT_TRUE(DuetFsDevice(boot_snap, &dev));
    EXPECT_TRUE(dev.read != nullptr && dev.write != nullptr);
    EXPECT_EQ(LinuxFlushDuetFsVolume(fs::duetfs::kBootHandleSentinel, 0), 0);
    EXPECT_EQ(g_unpinned_block_flushes, 0u);
    FileCtx boot_ctx{boot_snap};
    const char kBootMsg[] = "BOOT-RAM-OK";
    EXPECT_EQ(FileCtxWrite(&boot_ctx, 0, kBootMsg, sizeof(kBootMsg), 4096), static_cast<i64>(sizeof(kBootMsg)));
    EXPECT_EQ(std::memcmp(fs::duetfs::g_boot_image, kBootMsg, sizeof(kBootMsg)), 0);
    char boot_read[32] = {};
    EXPECT_EQ(FileCtxRead(&boot_ctx, 0, boot_read, sizeof(kBootMsg), 4096), static_cast<i64>(sizeof(kBootMsg)));
    EXPECT_EQ(std::memcmp(boot_read, kBootMsg, sizeof(kBootMsg)), 0);
    EXPECT_EQ(LiveSize(&proc, boot_snap), 512u);
    EXPECT_TRUE(LinuxDuetFsLiveSize(&proc, boot_snap, &live_sz));
    EXPECT_EQ(live_sz, 512u);
    EXPECT_EQ(LinuxMmapFilePageCached(&proc, boot_snap, 2 /*O_RDWR*/, 0x200000, 4096, mm::kPageWritable, 0, true),
              static_cast<i64>(0x200000));
    EXPECT_EQ(g_map_range_calls, 2u);
}

// Scenario 5: Mid-I/O TOCTOU — Device built while gen==1 is live must fail
// closed inside real BlockHandleWrite / BlockHandleRead if slot 2 rolls to
// gen==2 before the block transfer executes.
void TestMidIoBlockGenRolloverFailsClosed()
{
    ResetWorld();
    MountDiskInSlot(/*handle=*/2, /*generation=*/1, &g_disk_a);

    const auto snap_a = MakeDuetSnap(2, 1, 7, 4096, "/disks/duetfs0/data.bin");
    fs::duetfs::Device dev_a{};
    EXPECT_TRUE(DuetFsDevice(snap_a, &dev_a));
    EXPECT_TRUE(dev_a.read != nullptr && dev_a.write != nullptr);

    // Swap slot 2 to Disk B (gen=2) AFTER Device was obtained!
    UnregisterSlot(2);
    MountDiskInSlot(/*handle=*/2, /*generation=*/2, &g_disk_b);

    u8 buf[fs::duetfs::kBlockSize] = {};
    std::memcpy(buf, "TOCTOU-STALE-WRITE", 18);
    EXPECT_NE(dev_a.write(dev_a.cookie, 0, buf), 0);
    EXPECT_NE(dev_a.read(dev_a.cookie, 0, buf), 0);
    EXPECT_EQ(g_disk_b.writes, 0u);
    EXPECT_EQ(g_disk_b.reads, 0u);
    EXPECT_EQ(g_unpinned_block_writes, 0u);
    EXPECT_EQ(std::memcmp(g_disk_b.bytes.data(), "DISK-B-SENSITIVE-SECRET", 23), 0);
}

// Scenario 6: Source pins across all Linux DuetFS translation units touched by B1.
void TestLinuxDuetFsSourcePins()
{
    const char* const kPinnedFiles[] = {
        "kernel/subsystems/linux/linux_file_mmap.cpp",
        "kernel/subsystems/linux/syscall_file.cpp",
        "kernel/subsystems/linux/syscall_io.cpp",
        "kernel/subsystems/linux/syscall_fs_mut.cpp",
    };
    for (const char* rel : kPinnedFiles)
    {
        const std::string src = ReadRepoFile(rel);
        EXPECT_TRUE(!src.empty());
        EXPECT_TRUE(src.find("DeviceForMountHandle(") == std::string::npos);
        EXPECT_TRUE(src.find("DeviceForMountHandleForGeneration(") != std::string::npos);
    }

    const std::string sf = ReadRepoFile("kernel/subsystems/linux/syscall_file.cpp");
    EXPECT_TRUE(sf.find("payload.vfs_block_gen = vnode.expected_block_generation;") != std::string::npos);
    EXPECT_TRUE(sf.find("vnode->expected_block_generation = mapped.expected_block_generation;") != std::string::npos);
    // B2: open() verifies resolved vnode handle + block generation match mapped
    // BEFORE applying O_TRUNC or binding the LinuxFd.
    const std::size_t open_fn = sf.find("i64 OpenCanonicalPath(");
    const std::size_t open_duet = sf.find("if (mapped.backend == fs::VfsBackend::DuetFs)", open_fn);
    const std::size_t pin_chk = sf.find("vnode.duetfs_block_handle != mapped.handle ||", open_duet);
    const std::size_t pin_gen = sf.find("vnode.expected_block_generation != mapped.expected_block_generation", pin_chk);
    const std::size_t open_trunc = sf.find("if ((flags & kO_TRUNC) != 0)", open_duet);
    EXPECT_TRUE(open_fn != std::string::npos && open_duet != std::string::npos && pin_chk != std::string::npos &&
                pin_gen != std::string::npos && open_trunc != std::string::npos && pin_gen < open_trunc);
    const std::size_t read_arm = sf.find("case core::Process::kLinuxFdBackingDuetFs:");
    const std::size_t ext4_arm = sf.find("case core::Process::kLinuxFdBackingExt4:", read_arm);
    EXPECT_TRUE(read_arm != std::string::npos && ext4_arm != std::string::npos);
    EXPECT_TRUE(sf.substr(read_arm, ext4_arm - read_arm).find("VfsMountResolve(") == std::string::npos);

    const std::string sio = ReadRepoFile("kernel/subsystems/linux/syscall_io.cpp");
    const std::size_t write_arm = sio.find("if (snapshot.vfs_backing == core::Process::kLinuxFdBackingDuetFs)");
    const std::size_t write_end = sio.find("duetfs_write_at(", write_arm);
    EXPECT_TRUE(write_arm != std::string::npos && write_end != std::string::npos);
    EXPECT_TRUE(sio.substr(write_arm, write_end - write_arm).find("VfsMountResolve(") == std::string::npos);
    // B1: LinuxFlushDuetFsVolume routes through BlockDeviceFlushForGeneration
    // (never unpinned BlockDeviceFlush).
    const std::size_t flush_fn = sio.find("i64 LinuxFlushDuetFsVolume(");
    const std::size_t flush_end = sio.find("i64 LinuxFsyncDirectory(", flush_fn);
    EXPECT_TRUE(flush_fn != std::string::npos && flush_end != std::string::npos);
    const std::string flush_body = sio.substr(flush_fn, flush_end - flush_fn);
    EXPECT_TRUE(flush_body.find("BlockDeviceFlushForGeneration(block_handle, expected_block_gen)") !=
                std::string::npos);
    EXPECT_TRUE(flush_body.find("BlockDeviceFlush(") == std::string::npos);

    const std::string lfm = ReadRepoFile("kernel/subsystems/linux/linux_file_mmap.cpp");
    const std::size_t mmap_fn = lfm.find("i64 LinuxMmapFilePageCached(");
    const std::size_t mmap_pre = lfm.find("if (!DuetFsDevice(ctx->snap, &dev))", mmap_fn);
    const std::size_t mmap_open = lfm.find("mm::PageCacheFileOpen(", mmap_fn);
    EXPECT_TRUE(mmap_fn != std::string::npos && mmap_pre != std::string::npos && mmap_open != std::string::npos &&
                mmap_pre < mmap_open);

    const std::string fr = ReadRepoFile("kernel/fs/file_route.cpp");
    EXPECT_TRUE(fr.find("h.duetfs_generation, h.expected_block_gen") != std::string::npos);
}

} // namespace

int main()
{
    TestRetainedDirtyMappingAcrossBlockReplacement();
    TestStaleAndUnpinnedSiblingPathsFailClosed();
    TestMidIoBlockGenRolloverFailsClosed();
    TestLinuxDuetFsSourcePins();
    return duetos_host_test::finish_main("duetfs_block_gen_pinning_w6");
}
