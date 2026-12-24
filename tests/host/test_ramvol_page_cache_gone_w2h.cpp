// Hosted ASan / TSan test (w2h, w2h2): a RamVol file's page-cache object
// belongs to ONE file incarnation. It must never be revived for, or written
// back into, a file created later under the same name; and since a rename
// keeps the file, it must follow the rename with its dirty data intact.
// Compiles the real RamVol (kernel/fs/tmpfs.cpp) and the real page cache
// (kernel/mm/page_cache.cpp) verbatim against a fake frame / lock world and
// drives them through the ops shape subsystems/linux/linux_file_mmap.cpp
// uses (node-addressed RamVolReadNode / RamVolWriteNode after the w2h2 fix;
// path-addressed RamVolRead / RamVolWrite before it, so the same assertions
// show the pre-fix behaviour: build against the older sources to see RED).
//
// The two race windows of the earlier "gone note" design are reached
// deterministically: a hook runs the competing operation right after the
// RamVol lock is released inside RamVolUnlink (window 1: create + mmap of
// the same path before the note retired the old object), and inside the
// writeback's backend write (window 2: unlink + create between the cache's
// "gone?" check and the path-addressed write). The fake locks are real
// mutexes, so TestConcurrentUnlinkRecreateMap runs the same operations on
// two threads under TSan.
//
// w2h2 fix cycle (DUETOS_RAMVOL_NODE_REFS): write(2) / truncate notes carry
// the node id the RamVol operation itself reached -- the same hook runs an
// unlink + create + mmap right after RamVolWrite / RamVolTruncate drop the
// lock, where a path re-resolution would pick the new file -- and a mapping
// holds a node reference, so an unlinked file's unfaulted pages still read
// its data (POSIX), never zeros.

#include "host_test_helper.h"

#include "core/panic.h"
#include "fs/page_cache_identity.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "mm/address_space.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "subsystems/linux/linux_file_mmap.h"
#include "subsystems/linux/syscall_internal.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/page_cache.h"
#include "mm/page_ref.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <type_traits>

using namespace duetos;

namespace
{
std::mutex g_frames_mu; // guards the two maps below (not frame contents)
std::map<u64, std::unique_ptr<u8[]>> g_frames;
std::map<u64, u32> g_sharers;
u64 g_next_frame = 0x100000;

// Fake locks: one real mutex per lock object, with an owner so the
// recursive guard's "already held by me" probe works.
struct FakeLock
{
    std::mutex m;
    std::atomic<std::thread::id> owner{};
};
std::mutex g_lock_table_mu;
std::map<const void*, std::unique_ptr<FakeLock>> g_lock_table;

FakeLock& LockOf(const void* key)
{
    std::lock_guard<std::mutex> g(g_lock_table_mu);
    std::unique_ptr<FakeLock>& slot = g_lock_table[key];
    if (!slot)
        slot = std::make_unique<FakeLock>();
    return *slot;
}

// Interleaving hook: runs once, on the arming thread, right after it
// releases a spinlock (the RamVol lock: the only spinlock these TUs take).
// The thread_local is a plain pointer to a hook owned by the arming test's
// frame: a host-test thread_local must be trivially destructible (a
// std::function here registers a thread-exit destructor, the mingw-w64
// emutls heap-corruption shape; see Design-Decisions).
thread_local std::function<void()>* t_after_spin_release = nullptr;
static_assert(std::is_trivially_destructible_v<decltype(t_after_spin_release)>,
              "host-test thread_local must be trivially destructible (mingw emutls)");

void RunAfterReleaseHook()
{
    std::function<void()>* hook = t_after_spin_release;
    if (hook == nullptr)
        return;
    t_after_spin_release = nullptr;
    (*hook)();
}
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    FakeLock& l = LockOf(&lock);
    l.m.lock();
    l.owner.store(std::this_thread::get_id());
    return IrqFlags{0};
}
core::Result<IrqFlags> SpinLockTryAcquire(SpinLock& lock)
{
    FakeLock& l = LockOf(&lock);
    if (l.owner.load() == std::this_thread::get_id())
        return core::Err{core::ErrorCode::Deadlock};
    if (!l.m.try_lock())
        return core::Err{core::ErrorCode::Busy};
    l.owner.store(std::this_thread::get_id());
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    FakeLock& l = LockOf(&lock);
    l.owner.store(std::thread::id{});
    l.m.unlock();
    RunAfterReleaseHook();
}
} // namespace duetos::sync

namespace duetos::sched
{
void MutexLock(Mutex* m)
{
    LockOf(m).m.lock();
}
void MutexUnlock(Mutex* m)
{
    LockOf(m).m.unlock();
}
} // namespace duetos::sched

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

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
const char* FindBootCmdline(uptr)
{
    return nullptr;
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::calloc(1, static_cast<std::size_t>(bytes));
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
} // namespace duetos::mm

// The RamVol and the page cache under test, verbatim.
#include "../../kernel/fs/tmpfs.cpp"
#include "../../kernel/mm/page_cache.cpp"

// FileCtxDestroy's FAT32 reap leg (never taken here: RamVol contexts only).
namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
void Fat32ReapUnreferenced(const Volume*) {}
} // namespace duetos::fs::fat32

// The page-cache context and its REAL destroy callback from
// subsystems/linux/linux_file_mmap.cpp (extracted verbatim at configure
// time): the last release of a mapping goes through FileCtxDestroy, which
// drops the mapping's RamVol node reference.
namespace duetos::subsystems::linux::internal
{
struct FileCtx
{
    core::Process::LinuxFd snap;
};
#include "w2h_file_ctx_destroy.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{

using namespace duetos::mm;
using duetos::subsystems::linux::internal::FileCtx;
using duetos::subsystems::linux::internal::FileCtxDestroy;

// Window-2 hook: runs once, inside the next backend write, before it
// touches the RamVol. Points at a hook owned by the arming test's frame
// (trivially destructible thread_local, as t_after_spin_release).
thread_local std::function<void()>* t_before_backend_write = nullptr;
static_assert(std::is_trivially_destructible_v<decltype(t_before_backend_write)>,
              "host-test thread_local must be trivially destructible (mingw emutls)");

i64 RamRead(void* ctx, u64 off, void* dst, u64 len, u64)
{
    const auto& c = static_cast<const FileCtx*>(ctx)->snap;
#if defined(DUETOS_RAMVOL_NODE_REFS)
    const i64 got = fs::RamVolReadNode(c.path, c.vfs_object, off, dst, len); // gone: an error, never zeros
#elif defined(DUETOS_RAMVOL_NODE_IDS)
    const i64 got = fs::RamVolReadNode(c.path, c.vfs_object, off, dst, len);
    if (got == fs::kRamVolNodeGone)
        return 0; // unlinked: zero-fill
#else
    const i64 got = fs::RamVolRead(c.path, off, dst, len);
#endif
    return got < 0 ? -5 : got;
}

i64 RamWrite(void* ctx, u64 off, const void* src, u64 len, u64 file_size)
{
    if (std::function<void()>* hook = t_before_backend_write; hook != nullptr)
    {
        t_before_backend_write = nullptr;
        (*hook)();
    }
    const auto& c = static_cast<const FileCtx*>(ctx)->snap;
    if (off >= file_size)
        return 0;
    if (len > file_size - off)
        len = file_size - off;
#if defined(DUETOS_RAMVOL_NODE_REFS)
    // As FileCtxWrite: the mapping's node reference makes "gone"
    // unreachable; it would be an I/O error.
    const i64 wrote = fs::RamVolWriteNode(c.path, c.vfs_object, off, src, len);
    if (wrote == fs::kRamVolNodeSealed)
        return -30; // EROFS
#elif defined(DUETOS_RAMVOL_NODE_IDS)
    const i64 wrote = fs::RamVolWriteNode(c.path, c.vfs_object, off, src, len);
    if (wrote == fs::kRamVolNodeGone)
        return -2; // ENOENT
    if (wrote == fs::kRamVolNodeSealed)
        return -30; // EROFS
#else
    const i64 wrote = fs::RamVolWrite(c.path, off, src, len);
#endif
    return wrote < 0 ? -5 : wrote;
}

constexpr PageCacheFileOps kRamOps = {&RamRead, &RamWrite, &FileCtxDestroy};

// The context LinuxMmapFilePageCached builds (KMalloc'd: FileCtxDestroy
// frees it with KFree).
FileCtx* NewRamCtx(const char* path, u64 node)
{
    auto* ctx = static_cast<FileCtx*>(mm::KMalloc(sizeof(FileCtx)));
    ctx->snap.vfs_backing = core::Process::kLinuxFdBackingRamVol;
    ctx->snap.vfs_object = node;
    std::strncpy(ctx->snap.path, path, sizeof(ctx->snap.path) - 1);
    return ctx;
}

void CreateFilled(const char* path, u8 value)
{
    EXPECT_TRUE(fs::RamVolCreate(path));
    u8 buf[kPageSize];
    std::memset(buf, value, sizeof(buf));
    EXPECT_EQ(fs::RamVolWrite(path, 0, buf, sizeof(buf)), static_cast<i64>(sizeof(buf)));
}

} // namespace

// The REAL mmap entry point. The address space records the first byte of the
// file it is asked to map; only the RamVol arms are ever taken.
namespace
{
u8 g_mapped_first_byte = 0;
} // namespace
namespace duetos::core
{
bool ProcessHasCap(const Process*, Cap)
{
    return true;
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core
namespace duetos::mm
{
bool AddressSpaceMapFileRange(AddressSpace*, u64, u64, PageCacheFile* file, u64, u64, bool, bool)
{
    bool cached = false;
    PhysAddr frame = kNullFrame;
    if (PageCacheGetPage(file, 0, true, &frame, &cached) != PageCacheGetStatus::Ok)
        return false;
    g_mapped_first_byte = *static_cast<u8*>(PhysToVirt(frame));
    PageRefRelease(frame);
    return true;
}
} // namespace duetos::mm
namespace duetos::fs
{
bool VfsMapPathForProcess(const core::Process*, const char*, u64, VfsBackendTarget*)
{
    return false;
}
} // namespace duetos::fs
namespace duetos::fs::fat32
{
bool Fat32VolumeIsReadOnly(const Volume*)
{
    return true;
}
bool Fat32EntryAtSlot(const Volume*, u64, u64, DirEntry*)
{
    return false;
}
bool Fat32LookupPath(const Volume*, const char*, DirEntry*)
{
    return false;
}
} // namespace duetos::fs::fat32
namespace duetos::fs::duetfs
{
u64 DuetFsNodeGeneration(u32, u32)
{
    return 0;
}
} // namespace duetos::fs::duetfs
extern "C" duetos::u32 duetfs_lookup(const duetos::fs::duetfs::Device*, const duetos::u8*, duetos::usize,
                                     duetos::fs::duetfs::LookupResult*)
{
    return 1;
}
namespace duetos::subsystems::linux::internal
{
namespace
{
constexpr u32 kOAccmodeMask = 0x3;
constexpr u32 kORdonly = 0;
constexpr u32 kOWronly = 1;
constexpr u32 kORdwr = 2;
constexpr mm::PageCacheFileOps kReadOnlyOps = ::kRamOps;
constexpr mm::PageCacheFileOps kWritableOps = ::kRamOps;
bool DuetFsDevice(const core::Process::LinuxFd&, fs::duetfs::Device*)
{
    return false;
}
#include "w2h_backing_is_cached.inc"
#include "w2h_backing_is_writable.inc"
#include "w2h_identity_of.inc"
#include "w2h_live_size.inc"
} // namespace
#include "w2h_linux_mmap_file.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{
// mmap(MAP_SHARED) of `path` as LinuxMmapFilePageCached does it. nullptr
// when the file does not exist (the mmap fails with ENOENT).
PageCacheFile* OpenMapped(const char* path)
{
    u64 size = 0;
    bool is_dir = false;
    bool sealed = false;
    if (!fs::RamVolStat(path, &size, &is_dir, &sealed) || is_dir)
        return nullptr;
#if defined(DUETOS_RAMVOL_NODE_REFS)
    const u64 node = fs::RamVolNodeIdOf(path);
    if (!fs::RamVolNodeAcquireById(node))
        return nullptr;
    const PageCacheFileIdentity id =
        fs::PageCacheIdentityFor(fs::BackingIdentityOf(core::Process::kLinuxFdBackingRamVol, 0, node, 0), path);
#elif defined(DUETOS_RAMVOL_NODE_IDS)
    const u64 node = fs::RamVolNodeIdOf(path);
    if (node == 0)
        return nullptr;
    const PageCacheFileIdentity id =
        fs::PageCacheIdentityFor(fs::BackingIdentityOf(core::Process::kLinuxFdBackingRamVol, 0, node, 0), path);
#else
    const u64 node = 0;
    const PageCacheFileIdentity id =
        fs::PageCacheIdentityFor(fs::BackingIdentityOf(core::Process::kLinuxFdBackingRamVol, 0, 0, 0), path);
#endif
    return PageCacheFileOpen(id, size, &kRamOps, NewRamCtx(path, node));
}

// write(2) / truncate of `path` plus the page-cache note, as the callers
// (fs/file_route.cpp, subsystems/linux/syscall_io.cpp, ...) do them.
i64 WriteAndNote(const char* path, u64 off, const void* buf, u64 len)
{
#if defined(DUETOS_RAMVOL_NODE_REFS)
    u64 node = 0;
    const i64 wrote = fs::RamVolWrite(path, off, buf, len, &node);
#else
    const u64 node = 0; // path-only note: resolved again after the write
    const i64 wrote = fs::RamVolWrite(path, off, buf, len);
#endif
    if (wrote > 0)
        fs::PageCacheNoteBackingWrite(fs::BackingIdentityOf(core::Process::kLinuxFdBackingRamVol, 0, node, 0), path,
                                      off, buf, static_cast<u64>(wrote));
    return wrote;
}

bool TruncateAndNote(const char* path, u64 new_size)
{
#if defined(DUETOS_RAMVOL_NODE_REFS)
    u64 node = 0;
    const bool ok = fs::RamVolTruncate(path, new_size, &node);
#else
    const u64 node = 0;
    const bool ok = fs::RamVolTruncate(path, new_size);
#endif
    if (ok)
        fs::PageCacheNoteBackingTruncate(fs::BackingIdentityOf(core::Process::kLinuxFdBackingRamVol, 0, node, 0), path,
                                         new_size);
    return ok;
}

// Store `value` over page `index` through the mapping, then unmap the PTE
// (the VMA reference on the file object stays until PageCacheFileRelease).
void DirtyPage(PageCacheFile* f, u64 index, u8 value)
{
    bool cached = false;
    PhysAddr frame = kNullFrame;
    EXPECT_TRUE(PageCacheGetPage(f, index, true, &frame, &cached) == PageCacheGetStatus::Ok);
    if (frame == kNullFrame)
        return;
    std::memset(PhysToVirt(frame), value, kPageSize);
    PageCacheNoteFrameDirty(frame);
    PageRefRelease(frame);
}

u8 MappedByte(PageCacheFile* f, u64 off)
{
    bool cached = false;
    PhysAddr frame = kNullFrame;
    EXPECT_TRUE(PageCacheGetPage(f, off / kPageSize, true, &frame, &cached) == PageCacheGetStatus::Ok);
    if (frame == kNullFrame)
        return 0;
    const u8 b = static_cast<u8*>(PhysToVirt(frame))[off % kPageSize];
    PageRefRelease(frame);
    return b;
}

u8 DiskByte(const char* path, u64 off)
{
    u8 b = 0;
    EXPECT_EQ(fs::RamVolRead(path, off, &b, 1), 1);
    return b;
}

bool Exists(const char* path)
{
    u64 size = 0;
    bool is_dir = false;
    bool sealed = false;
    return fs::RamVolStat(path, &size, &is_dir, &sealed);
}

// Open + release an unrelated clean file: both run the retained-file retry.
void RetryTrigger()
{
    static u32 n = 0;
    char path[32];
    std::snprintf(path, sizeof(path), "/tmp/other%u", n++);
    CreateFilled(path, 0x00);
    PageCacheFileRelease(OpenMapped(path));
    EXPECT_TRUE(fs::RamVolUnlink(path));
}

// Window 1 of the deferred-note design: unlink, then create + mmap of the
// same path BEFORE the gone note ran. The new mapping must see the new
// file, not the old object's dirty page.
void TestWindow1MapBetweenUnlinkAndNote()
{
    CreateFilled("/tmp/w1", 0x11);
    PageCacheFile* old_file = OpenMapped("/tmp/w1");
    EXPECT_TRUE(old_file != nullptr);
    if (old_file == nullptr)
        return;
    DirtyPage(old_file, 0, 0xAA);
    PageCacheFile* fresh = nullptr;
    u8 fresh_byte = 0;
    bool hook_ran = false;
    std::function<void()> after_release_hook = [&]()
    {
        hook_ran = true;
        CreateFilled("/tmp/w1", 0x22);
        fresh = OpenMapped("/tmp/w1");
        if (fresh != nullptr)
            fresh_byte = MappedByte(fresh, 0);
    };
    t_after_spin_release = &after_release_hook;
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/w1"));
    t_after_spin_release = nullptr;
    EXPECT_TRUE(hook_ran);
    EXPECT_TRUE(fresh != nullptr && fresh != old_file);
    EXPECT_EQ(fresh_byte, 0x22u); // never the deleted file's page
    if (fresh != nullptr)
        PageCacheFileRelease(fresh);
    PageCacheFileRelease(old_file);
    RetryTrigger();
    EXPECT_EQ(DiskByte("/tmp/w1", 0), 0x22u);
    EXPECT_EQ(DiskByte("/tmp/w1", kPageSize - 1), 0x22u);
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
}

// Window 2: the writeback decided to write (old design: checked `gone`),
// then an unlink + create of the same path ran before the backend write.
// The dead file's bytes must not land in the new file.
void TestWindow2WritebackRacesUnlinkRecreate()
{
    CreateFilled("/tmp/w2", 0x11);
    PageCacheFile* f = OpenMapped("/tmp/w2");
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    DirtyPage(f, 0, 0xBB);
    bool hook_ran = false;
    std::function<void()> backend_write_hook = [&]()
    {
        hook_ran = true;
        EXPECT_TRUE(fs::RamVolUnlink("/tmp/w2"));
        CreateFilled("/tmp/w2", 0x33);
    };
    t_before_backend_write = &backend_write_hook;
    // Unlinked while mapped is not an error (msync succeeds, as on Linux).
    EXPECT_EQ(PageCacheWriteback(f), 0);
    t_before_backend_write = nullptr;
    EXPECT_TRUE(hook_ran);
    EXPECT_EQ(DiskByte("/tmp/w2", 0), 0x33u);
    // The mapping still holds the dead file's data.
    EXPECT_EQ(MappedByte(f, 0), 0xBBu);
    PageCacheFileRelease(f);
    RetryTrigger();
    EXPECT_EQ(DiskByte("/tmp/w2", 0), 0x33u);
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
}

// A rename keeps the file: its mapping, its dirty data and write(2)
// coherence through the new name all follow it.
void TestRenameKeepsDirtyData()
{
    CreateFilled("/tmp/r", 0x11);
    PageCacheFile* f = OpenMapped("/tmp/r");
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    DirtyPage(f, 0, 0xCD);
    EXPECT_TRUE(fs::RamVolRename("/tmp/r", "/tmp/r2"));
    // A mapping made through the new name shares the object.
    PageCacheFile* again = OpenMapped("/tmp/r2");
    EXPECT_TRUE(again == f);
    if (again != nullptr)
        PageCacheFileRelease(again);
    // write(2) through the new name reaches the mapping.
    const u8 x = 0x5A;
    EXPECT_EQ(WriteAndNote("/tmp/r2", kPageSize - 1, &x, 1), 1);
    EXPECT_EQ(MappedByte(f, kPageSize - 1), 0x5Au);
    PageCacheFileRelease(f); // last release: writeback through the node id
    EXPECT_EQ(DiskByte("/tmp/r2", 0), 0xCDu);
    EXPECT_EQ(DiskByte("/tmp/r2", kPageSize - 1), 0x5Au);
    EXPECT_FALSE(Exists("/tmp/r")); // the writeback never recreates the old name
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
}

void TestExchangeKeepsDirtyData()
{
    CreateFilled("/tmp/x", 0x11);
    CreateFilled("/tmp/y", 0x66);
    PageCacheFile* f = OpenMapped("/tmp/x");
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    DirtyPage(f, 0, 0xE1);
    EXPECT_EQ(static_cast<u32>(fs::RamVolRenameEx("/tmp/x", "/tmp/y", fs::RamVolRenameMode::Exchange)),
              static_cast<u32>(fs::RamVolRenameStatus::Ok));
    PageCacheFileRelease(f);
    EXPECT_EQ(DiskByte("/tmp/y", 0), 0xE1u); // the mapped file, now named y
    EXPECT_EQ(DiskByte("/tmp/x", 0), 0x66u); // the other file is untouched
}

void TestDirectoryRenameKeepsDirtyData()
{
    EXPECT_TRUE(fs::RamVolMkdir("/tmp/d"));
    CreateFilled("/tmp/d/f", 0x11);
    PageCacheFile* f = OpenMapped("/tmp/d/f");
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    DirtyPage(f, 0, 0xDD);
    EXPECT_TRUE(fs::RamVolRename("/tmp/d", "/tmp/e"));
    EXPECT_TRUE(fs::RamVolMkdir("/tmp/d"));
    CreateFilled("/tmp/d/f", 0x55); // a new file under the old name
    PageCacheFile* fresh = OpenMapped("/tmp/d/f");
    EXPECT_TRUE(fresh != nullptr && fresh != f);
    if (fresh != nullptr)
    {
        EXPECT_EQ(MappedByte(fresh, 0), 0x55u);
        PageCacheFileRelease(fresh);
    }
    PageCacheFileRelease(f);
    EXPECT_EQ(DiskByte("/tmp/e/f", 0), 0xDDu);
    EXPECT_EQ(DiskByte("/tmp/d/f", 0), 0x55u);
}

// Unlinked while mapped: the data stays reachable through the mapping;
// nothing is written anywhere (the name is not recreated) and the last
// release frees it without retaining.
void TestUnlinkedMappingKeepsData()
{
    CreateFilled("/tmp/u", 0x11);
    PageCacheFile* f = OpenMapped("/tmp/u");
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    DirtyPage(f, 0, 0xEE);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/u"));
    EXPECT_EQ(PageCacheWriteback(f), 0);
    EXPECT_FALSE(Exists("/tmp/u"));
    EXPECT_EQ(MappedByte(f, 0), 0xEEu);
    EXPECT_EQ(PageCacheWriteback(f), 0); // repeated msync: still no target, still fine
    EXPECT_EQ(MappedByte(f, 0), 0xEEu);
    PageCacheFileRelease(f);
    EXPECT_FALSE(Exists("/tmp/u"));
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
    EXPECT_EQ(PageCacheStatsRead().dirty_pages, 0u);
}

// BLOCKING 1 (w2h2 fix cycle): write(2) reached file A; between the RamVol
// lock drop and the page-cache note, A is unlinked and B created + mapped
// at the same path. The note must land in A's mapping (the node the write
// reached), never copy A's bytes into B's cached page or re-dirty it.
void TestWriteNoteAfterUnlinkRecreate()
{
    CreateFilled("/tmp/wn", 0x11);
    PageCacheFile* a = OpenMapped("/tmp/wn");
    EXPECT_TRUE(a != nullptr);
    if (a == nullptr)
        return;
    EXPECT_EQ(MappedByte(a, 0), 0x11u); // A's page is cached
    PageCacheFile* b = nullptr;
    std::function<void()> after_release_hook = [&]()
    {
        EXPECT_TRUE(fs::RamVolUnlink("/tmp/wn"));
        CreateFilled("/tmp/wn", 0x22);
        b = OpenMapped("/tmp/wn");
        if (b != nullptr)
            EXPECT_EQ(MappedByte(b, 0), 0x22u); // B's page is cached, clean
    };
    t_after_spin_release = &after_release_hook;
    const u8 x = 0x5A;
    EXPECT_EQ(WriteAndNote("/tmp/wn", 0, &x, 1), 1);
    t_after_spin_release = nullptr;
    EXPECT_TRUE(b != nullptr && b != a);
    if (b == nullptr)
    {
        PageCacheFileRelease(a);
        return;
    }
    EXPECT_EQ(MappedByte(b, 0), 0x22u);  // never A's byte
    EXPECT_EQ(MappedByte(a, 0), 0x5Au);  // A's mapping saw its write
    EXPECT_EQ(PageCacheWriteback(b), 0); // B's page was not re-dirtied with A's byte
    EXPECT_EQ(DiskByte("/tmp/wn", 0), 0x22u);
    PageCacheFileRelease(b);
    PageCacheFileRelease(a);
    EXPECT_EQ(DiskByte("/tmp/wn", 0), 0x22u);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/wn"));
}

// Same window for truncate: shrinking A must not shrink B's object.
void TestTruncateNoteAfterUnlinkRecreate()
{
    CreateFilled("/tmp/tn", 0x11);
    PageCacheFile* a = OpenMapped("/tmp/tn");
    EXPECT_TRUE(a != nullptr);
    if (a == nullptr)
        return;
    PageCacheFile* b = nullptr;
    std::function<void()> after_release_hook = [&]()
    {
        EXPECT_TRUE(fs::RamVolUnlink("/tmp/tn"));
        CreateFilled("/tmp/tn", 0x33);
        b = OpenMapped("/tmp/tn");
    };
    t_after_spin_release = &after_release_hook;
    EXPECT_TRUE(TruncateAndNote("/tmp/tn", 0));
    t_after_spin_release = nullptr;
    EXPECT_TRUE(b != nullptr && b != a);
    if (b != nullptr)
    {
        bool cached = false;
        PhysAddr frame = kNullFrame;
        // B is still one page long: its page faults in with B's data.
        EXPECT_TRUE(PageCacheGetPage(b, 0, false, &frame, &cached) == PageCacheGetStatus::Ok);
        if (frame != kNullFrame)
        {
            EXPECT_EQ(static_cast<u8*>(PhysToVirt(frame))[0], 0x33u);
            PageRefRelease(frame);
        }
        PageCacheFileRelease(b);
    }
    PageCacheFileRelease(a);
    EXPECT_EQ(DiskByte("/tmp/tn", 0), 0x33u);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/tn"));
}

// IMPORTANT 2 (w2h2 fix cycle): a page of an unlinked file that was never
// faulted (or was evicted) still reads the file's data through the mapping
// (POSIX: the file lives while mapped), never zeros. The last release frees
// the file's frames.
void TestUnlinkedUnfaultedPageReadsData()
{
    u64 used_before = 0;
    fs::RamVolStats(&used_before, nullptr);
    EXPECT_TRUE(fs::RamVolCreate("/tmp/uf"));
    u8 buf[2 * kPageSize];
    std::memset(buf, 0x77, sizeof(buf));
    EXPECT_EQ(fs::RamVolWrite("/tmp/uf", 0, buf, sizeof(buf)), static_cast<i64>(sizeof(buf)));
    PageCacheFile* f = OpenMapped("/tmp/uf");
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/uf"));
    EXPECT_FALSE(Exists("/tmp/uf"));
    EXPECT_EQ(MappedByte(f, kPageSize + 7), 0x77u); // page 1 was never faulted
    DirtyPage(f, 1, 0x78);
    EXPECT_EQ(PageCacheWriteback(f), 0); // lands in the orphan
    PageCacheFileRelease(f);
    u64 used_after = 0;
    fs::RamVolStats(&used_after, nullptr);
    EXPECT_EQ(used_after, used_before); // the last release freed the orphan
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
}

void TestUnlinkRecreateRetryWithoutReopen()
{
    CreateFilled("/tmp/n", 0x11);
    PageCacheFile* old_file = OpenMapped("/tmp/n");
    EXPECT_TRUE(old_file != nullptr);
    if (old_file == nullptr)
        return;
    DirtyPage(old_file, 0, 0xBB);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/n"));
    PageCacheFileRelease(old_file);
    // The writeback of a deleted file must not recreate it.
    EXPECT_FALSE(Exists("/tmp/n"));
    CreateFilled("/tmp/n", 0x33);
    RetryTrigger();
    RetryTrigger();
    EXPECT_EQ(DiskByte("/tmp/n", 0), 0x33u);
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
}

void TestRenameOverDoesNotLeak()
{
    CreateFilled("/tmp/a", 0x11);
    CreateFilled("/tmp/b", 0x44);
    PageCacheFile* a = OpenMapped("/tmp/a");
    EXPECT_TRUE(a != nullptr);
    if (a == nullptr)
        return;
    DirtyPage(a, 0, 0xCC);
    EXPECT_TRUE(fs::RamVolRename("/tmp/b", "/tmp/a")); // b replaces a
    PageCacheFile* now_a = OpenMapped("/tmp/a");
    EXPECT_TRUE(now_a != nullptr && now_a != a);
    if (now_a != nullptr)
    {
        EXPECT_EQ(MappedByte(now_a, 0), 0x44u);
        PageCacheFileRelease(now_a);
    }
    PageCacheFileRelease(a);
    RetryTrigger();
    EXPECT_EQ(DiskByte("/tmp/a", 0), 0x44u);
}

// Two threads, real locks: one keeps replacing /tmp/s (unlink + create,
// each incarnation filled with its own tag), the other keeps mapping it,
// re-storing the tag it read through the mapping and writing the mapping
// back -- while still holding the PREVIOUS incarnation's mapping, which it
// dirties and writes back too. Every incarnation must only ever contain
// its own tag. Run under TSan for the locking; the deterministic tests
// above are the RED/GREEN proof.
void TestConcurrentUnlinkRecreateMap()
{
    constexpr u32 kIncarnations = 2000;
    std::atomic<bool> stop{false};
    std::atomic<u32> mismatches{0};
    std::atomic<u32> mapped{0};

    auto fill = [](const char* path, u8 tag) -> bool
    {
        u8 buf[kPageSize];
        std::memset(buf, tag, sizeof(buf));
        return fs::RamVolCreate(path) && fs::RamVolWrite(path, 0, buf, sizeof(buf)) == static_cast<i64>(sizeof(buf));
    };
    if (!fill("/tmp/s", 1))
    {
        EXPECT_TRUE(false);
        return;
    }

    std::thread mapper(
        [&]()
        {
            PageCacheFile* prev = nullptr;
            u8 prev_tag = 0;
            while (!stop.load())
            {
                PageCacheFile* f = OpenMapped("/tmp/s");
                if (f == nullptr)
                    continue;
                bool cached = false;
                PhysAddr frame = kNullFrame;
                u8 tag = 0;
                if (PageCacheGetPage(f, 0, true, &frame, &cached) == PageCacheGetStatus::Ok && frame != kNullFrame)
                {
                    auto* page = static_cast<u8*>(PhysToVirt(frame));
                    tag = page[0];
                    if (tag != 0)
                    {
                        std::memset(page, tag, kPageSize);
                        PageCacheNoteFrameDirty(frame);
                    }
                    PageRefRelease(frame);
                }
                (void)PageCacheWriteback(f);
                mapped.fetch_add(1);
                if (prev != nullptr)
                {
                    // The previous incarnation may be gone by now: its data
                    // must never reach the file that holds the name.
                    if (prev_tag != 0)
                        DirtyPage(prev, 0, prev_tag);
                    (void)PageCacheWriteback(prev);
                    PageCacheFileRelease(prev);
                }
                prev = f;
                prev_tag = tag;
            }
            if (prev != nullptr)
                PageCacheFileRelease(prev);
        });

    u8 current = 1;
    for (u32 i = 1; i <= kIncarnations; ++i)
    {
        u8 head = 0;
        u8 tail = 0;
        if (fs::RamVolRead("/tmp/s", 0, &head, 1) != 1 || fs::RamVolRead("/tmp/s", kPageSize - 1, &tail, 1) != 1 ||
            head != current || tail != current)
        {
            mismatches.fetch_add(1);
        }
        (void)fs::RamVolUnlink("/tmp/s");
        current = static_cast<u8>(1 + (i % 250));
        if (!fill("/tmp/s", current))
            mismatches.fetch_add(1);
    }
    stop.store(true);
    mapper.join();
    EXPECT_EQ(mismatches.load(), 0u);
    EXPECT_TRUE(mapped.load() > 0);
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
}

// d-linux-files: mmap(fd) maps the file the descriptor was opened on. It
// looked the fd's path up again, so after a rename over that path stores
// through the mapping changed a file nobody opened.
void TestMmapMapsTheOpenFileNotItsPath()
{
    CreateFilled("/tmp/ma", 'A');
    CreateFilled("/tmp/mb", 'B');
    core::Process::LinuxFd snap{};
    snap.state = 2;
    snap.vfs_backing = core::Process::kLinuxFdBackingRamVol;
    snap.vfs_object = fs::RamVolNodeIdOf("/tmp/ma");
    std::strncpy(snap.path, "/tmp/ma", sizeof(snap.path) - 1);
    // The descriptor's own reference on its file.
    EXPECT_TRUE(fs::RamVolNodeAcquireById(snap.vfs_object));
    EXPECT_TRUE(fs::RamVolRenameEx("/tmp/mb", "/tmp/ma", fs::RamVolRenameMode::Replace) == fs::RamVolRenameStatus::Ok);

    core::Process proc{};
    proc.as = reinterpret_cast<mm::AddressSpace*>(0x1000);
    constexpr u64 kBase = 0x100000;
    EXPECT_EQ(subsystems::linux::internal::LinuxMmapFilePageCached(&proc, snap, 2, kBase, kPageSize, mm::kPageWritable,
                                                                   0, true),
              static_cast<i64>(kBase));
    EXPECT_EQ(g_mapped_first_byte, static_cast<u8>('A'));

    // Also once the path is gone; and ENOENT when the file itself is.
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/ma"));
    g_mapped_first_byte = 0;
    EXPECT_EQ(subsystems::linux::internal::LinuxMmapFilePageCached(&proc, snap, 2, kBase, kPageSize, mm::kPageWritable,
                                                                   0, true),
              static_cast<i64>(kBase));
    EXPECT_EQ(g_mapped_first_byte, static_cast<u8>('A'));
    fs::RamVolNodeRelease(snap.vfs_object);
    EXPECT_EQ(subsystems::linux::internal::LinuxMmapFilePageCached(&proc, snap, 2, kBase, kPageSize, mm::kPageWritable,
                                                                   0, true),
              -2);
}

} // namespace

int main()
{
    fs::RamVolInit(0);
    (void)fs::RamVolMkdir("/tmp"); // may already exist after RamVolInit
    TestWindow1MapBetweenUnlinkAndNote();
    TestWindow2WritebackRacesUnlinkRecreate();
    TestRenameKeepsDirtyData();
    TestMmapMapsTheOpenFileNotItsPath();
    TestExchangeKeepsDirtyData();
    TestDirectoryRenameKeepsDirtyData();
    TestUnlinkedMappingKeepsData();
    TestWriteNoteAfterUnlinkRecreate();
    TestTruncateNoteAfterUnlinkRecreate();
    TestUnlinkedUnfaultedPageReadsData();
    TestUnlinkRecreateRetryWithoutReopen();
    TestRenameOverDoesNotLeak();
    TestConcurrentUnlinkRecreateMap();
    return duetos_host_test::finish_main("ramvol_page_cache_gone_w2h");
}
