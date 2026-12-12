// Hosted ASan + UBSan test (w2h, review of 3c8c4006 BLOCKING 1): the page
// cache keys RamVol files by PATH, so a deleted file's cached object must
// never be revived for, or written back into, a new file created under the
// same name. Compiles the real RamVol (kernel/fs/tmpfs.cpp) and the real
// page cache (kernel/mm/page_cache.cpp) verbatim against a fake frame /
// spinlock / mutex world, and drives the RamVol through the same ops shape
// subsystems/linux/linux_file_mmap.cpp uses (RamVolRead / RamVolWrite, any
// write failure -> -EIO).
//
// Every scenario: create, map, dirty, unlink (or rename over / rename the
// directory), recreate the same path, then reopen and/or trigger the
// retained-file retry. The new file must never see the old bytes.

#include "host_test_helper.h"

#include "core/panic.h"
#include "fs/page_cache_identity.h"
#include "fs/tmpfs.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/page_cache.h"
#include "mm/page_ref.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <string>

using namespace duetos;

namespace
{
std::map<u64, std::unique_ptr<u8[]>> g_frames;
std::map<u64, u32> g_sharers;
u64 g_next_frame = 0x100000;
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
core::Result<IrqFlags> SpinLockTryAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::sched
{
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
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
    const u64 pa = g_next_frame;
    g_next_frame += kPageSize;
    g_frames[pa] = std::make_unique<u8[]>(kPageSize);
    g_sharers[pa] = 0;
    return PhysAddr{pa};
}
void FreeFrame(PhysAddr frame)
{
    g_frames.erase(frame);
    g_sharers.erase(frame);
}
u64 FreeFramesCount()
{
    return 1u << 20;
}
void* PhysToVirt(PhysAddr phys)
{
    auto it = g_frames.find(phys & ~(kPageSize - 1));
    return it == g_frames.end() ? nullptr : it->second.get() + (phys & (kPageSize - 1));
}
bool PageRefShare(PhysAddr frame)
{
    ++g_sharers[frame];
    return true;
}
void PageRefRelease(PhysAddr frame)
{
    auto it = g_sharers.find(frame);
    if (it == g_sharers.end())
        return;
    if (it->second == 0)
    {
        FreeFrame(frame);
        return;
    }
    --it->second;
}
u32 PageRefSharers(PhysAddr frame)
{
    auto it = g_sharers.find(frame);
    return it == g_sharers.end() ? 0u : it->second;
}
} // namespace duetos::mm

// The RamVol and the page cache under test, verbatim.
#include "../../kernel/fs/tmpfs.cpp"
#include "../../kernel/mm/page_cache.cpp"

namespace
{

using namespace duetos::mm;

// linux_file_mmap.cpp's RamVol backend shape: the ctx names the path.
struct RamCtx
{
    std::string path;
};

i64 RamRead(void* ctx, u64 off, void* dst, u64 len, u64)
{
    const i64 got = fs::RamVolRead(static_cast<RamCtx*>(ctx)->path.c_str(), off, dst, len);
    return got < 0 ? -5 : got;
}
i64 RamWrite(void* ctx, u64 off, const void* src, u64 len, u64 file_size)
{
    if (off >= file_size)
        return 0;
    if (len > file_size - off)
        len = file_size - off;
    const i64 wrote = fs::RamVolWrite(static_cast<RamCtx*>(ctx)->path.c_str(), off, src, len);
    return wrote < 0 ? -5 : wrote; // every failure is -EIO, like the real backend
}
void RamDestroy(void* ctx)
{
    delete static_cast<RamCtx*>(ctx);
}
constexpr PageCacheFileOps kRamOps = {&RamRead, &RamWrite, &RamDestroy};

PageCacheFileIdentity RamId(const char* path)
{
    return fs::PageCacheIdentityFor(fs::BackingIdentityOf(core::Process::kLinuxFdBackingRamVol, 0, 0, 0), path);
}

void CreateFilled(const char* path, u8 value)
{
    EXPECT_TRUE(fs::RamVolCreate(path));
    u8 buf[kPageSize];
    std::memset(buf, value, sizeof(buf));
    EXPECT_EQ(fs::RamVolWrite(path, 0, buf, sizeof(buf)), static_cast<i64>(sizeof(buf)));
}

PageCacheFile* OpenMapped(const char* path)
{
    return PageCacheFileOpen(RamId(path), kPageSize, &kRamOps, new RamCtx{path});
}

// mmap(MAP_SHARED) + store `value` over page 0 + munmap of the PTE (the VMA
// reference on the file object stays until PageCacheFileRelease).
void DirtyPage0(PageCacheFile* f, u8 value)
{
    bool cached = false;
    PhysAddr frame = kNullFrame;
    EXPECT_TRUE(PageCacheGetPage(f, 0, true, &frame, &cached) == PageCacheGetStatus::Ok);
    if (frame == kNullFrame)
        return;
    std::memset(PhysToVirt(frame), value, kPageSize);
    PageCacheNoteFrameDirty(frame);
    PageRefRelease(frame);
}

u8 MappedByte0(PageCacheFile* f)
{
    bool cached = false;
    PhysAddr frame = kNullFrame;
    EXPECT_TRUE(PageCacheGetPage(f, 0, true, &frame, &cached) == PageCacheGetStatus::Ok);
    if (frame == kNullFrame)
        return 0;
    const u8 b = *static_cast<u8*>(PhysToVirt(frame));
    PageRefRelease(frame);
    return b;
}

u8 DiskByte(const char* path, u64 off)
{
    u8 b = 0;
    EXPECT_EQ(fs::RamVolRead(path, off, &b, 1), 1);
    return b;
}

// Open + release an unrelated clean file: both run the retained-file retry.
void RetryTrigger()
{
    static u32 n = 0;
    char path[32];
    std::snprintf(path, sizeof(path), "/tmp/other%u", n++);
    CreateFilled(path, 0x00);
    PageCacheFileRelease(OpenMapped(path));
}

void TestUnlinkRecreateReopen()
{
    CreateFilled("/tmp/m", 0x11);
    PageCacheFile* old_file = OpenMapped("/tmp/m");
    DirtyPage0(old_file, 0xAA);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/m"));
    CreateFilled("/tmp/m", 0x22);   // a new file under the same name...
    PageCacheFileRelease(old_file); // ...BEFORE the old mapping goes away

    PageCacheFile* fresh = OpenMapped("/tmp/m");
    EXPECT_TRUE(fresh != nullptr);
    EXPECT_EQ(MappedByte0(fresh), 0x22u); // never the deleted file's page
    PageCacheFileRelease(fresh);          // last release: retry + writeback
    RetryTrigger();
    EXPECT_EQ(DiskByte("/tmp/m", 0), 0x22u);
    EXPECT_EQ(DiskByte("/tmp/m", kPageSize - 1), 0x22u);
}

void TestUnlinkRecreateRetryWithoutReopen()
{
    CreateFilled("/tmp/n", 0x11);
    PageCacheFile* old_file = OpenMapped("/tmp/n");
    DirtyPage0(old_file, 0xBB);
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/n"));
    PageCacheFileRelease(old_file);
    // The writeback of a deleted file must not recreate it (RamVolWrite
    // creates a missing leaf) with the dead file's bytes.
    u64 size = 0;
    bool is_dir = false;
    bool sealed = false;
    EXPECT_FALSE(fs::RamVolStat("/tmp/n", &size, &is_dir, &sealed));
    CreateFilled("/tmp/n", 0x33);
    // Nobody reopens /tmp/n; unrelated activity drives the retry.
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
    DirtyPage0(a, 0xCC);
    EXPECT_TRUE(fs::RamVolRename("/tmp/b", "/tmp/a")); // b replaces a
    PageCacheFileRelease(a);
    RetryTrigger();
    PageCacheFile* now_a = OpenMapped("/tmp/a");
    EXPECT_EQ(MappedByte0(now_a), 0x44u);
    PageCacheFileRelease(now_a);
    RetryTrigger();
    EXPECT_EQ(DiskByte("/tmp/a", 0), 0x44u);
}

void TestDirectoryRenameDoesNotLeak()
{
    EXPECT_TRUE(fs::RamVolMkdir("/tmp/d"));
    CreateFilled("/tmp/d/f", 0x11);
    PageCacheFile* f = OpenMapped("/tmp/d/f");
    DirtyPage0(f, 0xDD);
    EXPECT_TRUE(fs::RamVolRename("/tmp/d", "/tmp/e"));
    EXPECT_TRUE(fs::RamVolMkdir("/tmp/d"));
    CreateFilled("/tmp/d/f", 0x55);
    PageCacheFileRelease(f);
    RetryTrigger();
    PageCacheFile* fresh = OpenMapped("/tmp/d/f");
    EXPECT_EQ(MappedByte0(fresh), 0x55u);
    PageCacheFileRelease(fresh);
    RetryTrigger();
    EXPECT_EQ(DiskByte("/tmp/d/f", 0), 0x55u);
}

} // namespace

int main()
{
    fs::RamVolInit(0);
    (void)fs::RamVolMkdir("/tmp"); // may already exist after RamVolInit
    TestUnlinkRecreateReopen();
    TestUnlinkRecreateRetryWithoutReopen();
    TestRenameOverDoesNotLeak();
    TestDirectoryRenameDoesNotLeak();
    return duetos_host_test::finish_main("ramvol_page_cache_gone_w2h");
}
