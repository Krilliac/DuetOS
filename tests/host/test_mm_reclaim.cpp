// Memory reclaim (MEM-07): when frames or the kernel heap run out, unused cache
// memory is given back and the request succeeds. Real frame allocator, heap,
// slab, sharer counts and page cache, plus the DLL cache functions taken
// verbatim from loader/sxs_dll.cpp. __has_include lets the same test build
// against a tree without mm/reclaim.h, where both scenarios must fail.

#include "mm_host_world.h"

#include "fs/fat32.h"
#include "loader/sxs_dll.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/page_cache.h"
#include "mm/page_ref.h"

#include <cstring>
#include <string>

#if __has_include("mm/reclaim.h")
#include "mm/reclaim.h"
#define HAVE_RECLAIM 1
#endif

using namespace duetos;
using namespace mm_world;

// ---- the FAT32 volume behind the DLL cache: file "/D<n>" is <n> MiB of 'n' ----
namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32)
{
    static int volume = 0;
    return reinterpret_cast<const Volume*>(&volume); // only its address is used
}
DirEntry g_looked_up;
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    *out = DirEntry{};
    out->attributes = 0x20;
    out->mount_incarnation = 1;
    out->first_cluster = static_cast<u32>(path[1]);
    out->slot_pos = out->first_cluster;
    out->size_bytes = static_cast<u32>(path[2] - '0') * static_cast<u32>(kMiB);
    g_looked_up = *out;
    return true;
}
bool Fat32EntryAtSlot(const Volume*, u64, u64, DirEntry* out)
{
    *out = g_looked_up; // the files here do not change
    return true;
}
i64 Fat32ReadFile(const Volume*, const DirEntry* e, void* out, u64 max)
{
    std::memset(out, static_cast<int>(e->first_cluster), max);
    return static_cast<i64>(max);
}
bool Fat32RegisterFileChangedHook(Fat32FileChangedFn)
{
    return true; // the files here do not change
}
} // namespace duetos::fs::fat32

namespace duetos::loader
{
namespace
{
namespace fat = duetos::fs::fat32;

#include "mm_reclaim_cache.inc"
} // namespace
#include "mm_reclaim_release.inc"
#ifdef HAVE_RECLAIM
#include "mm_reclaim_unused_bytes.inc"
#include "mm_reclaim_evict_unused.inc"
#endif
} // namespace duetos::loader

namespace
{
constexpr u64 kFilePages = 256;

void Boot(u64 mib)
{
    UseQ35Map(mib);
    mm::FrameAllocatorInit(InfoPhys());
    mm::KernelHeapInit();
#ifdef HAVE_RECLAIM
    mm::ReclaimRegister({"dll-cache", &loader::SxsCacheUnusedBytes, &loader::SxsCacheEvictUnused});
    mm::ReclaimRegister({"page-cache", &mm::PageCacheReclaimableBytes, &mm::PageCacheShrink});
    mm::ReclaimStart();
#endif
}

const u8* Load(const char* path)
{
    const u8* bytes = nullptr;
    u64 len = 0;
    loader::SxsSource src{};
    src.mount_incarnation = 1;
    u64 count = 0;
    return loader::ReadCached(src, path, {nullptr, &count, 0}, &bytes, &len) ? bytes : nullptr;
}

void ExhaustHeap()
{
    for (u64 size = kMiB; size >= 64; size /= 2)
    {
        while (mm::KMalloc(size) != nullptr)
        {
        }
    }
}

// The kernel heap is used up while the DLL cache holds copies nobody uses.
void TestDllLoadSurvivesExhaustedHeap()
{
    Boot(512);
    const u8* in_use = Load("/a4");
    EXPECT_TRUE(in_use != nullptr);
    for (const char* path : {"/b8", "/c8", "/d8", "/e8", "/f8"})
    {
        const u8* bytes = Load(path);
        EXPECT_TRUE(bytes != nullptr);
        loader::SxsCacheRelease(bytes);
    }
    ExhaustHeap();
    EXPECT_TRUE(mm::KMalloc(6 * kMiB) == nullptr);

    const u8* fresh = Load("/g6");
    EXPECT_TRUE(fresh != nullptr);
    if (fresh != nullptr)
    {
        EXPECT_EQ(fresh[0], u8{'g'});
        EXPECT_EQ(fresh[6 * kMiB - 1], u8{'g'});
    }
    // The DLL a process has mapped is still there, at the same address.
    EXPECT_TRUE(Load("/a4") == in_use);
    EXPECT_EQ(in_use[0], u8{'a'});
    EXPECT_EQ(in_use[4 * kMiB - 1], u8{'a'});
}

// ---- a file behind the page cache; page n is filled with n + 1 ----
struct File
{
    std::vector<u8> bytes = std::vector<u8>(kFilePages * kPage);
    u64 writes = 0;
};
i64 FileRead(void* ctx, u64 offset, void* dst, u64 len, u64)
{
    std::memcpy(dst, static_cast<File*>(ctx)->bytes.data() + offset, len);
    return static_cast<i64>(len);
}
i64 FileWrite(void* ctx, u64 offset, const void* src, u64 len, u64)
{
    ++static_cast<File*>(ctx)->writes;
    std::memcpy(static_cast<File*>(ctx)->bytes.data() + offset, src, len);
    return static_cast<i64>(len);
}
void FileDestroy(void*) {}
constexpr mm::PageCacheFileOps kFileOps = {&FileRead, &FileWrite, &FileDestroy};

mm::PageCacheFile* OpenFile(File* file)
{
    for (u64 i = 0; i < file->bytes.size(); ++i)
    {
        file->bytes[i] = static_cast<u8>(i / kPage + 1);
    }
    mm::PageCacheFileIdentity id{};
    id.dev = 7;
    id.ino = 1;
    return mm::PageCacheFileOpen(id, file->bytes.size(), &kFileOps, file);
}

u64 GetPage(mm::PageCacheFile* f, u64 index)
{
    mm::PhysAddr frame = mm::kNullFrame;
    bool cached = false;
    const auto status = mm::PageCacheGetPage(f, index, true, &frame, &cached);
    return status == mm::PageCacheGetStatus::Ok ? frame : mm::kNullFrame;
}

u8* Bytes(u64 frame)
{
    return static_cast<u8*>(mm::PhysToVirt(frame));
}

// Every frame is taken while the page cache holds pages nobody maps.
void TestPageFillSurvivesExhaustedFrames()
{
    Boot(64);
    File file;
    mm::PageCacheFile* f = OpenFile(&file);
    EXPECT_TRUE(f != nullptr);
    constexpr u64 kPages = kFilePages - 1; // the last page stays uncached
    constexpr u64 kDirty = 40;             // pages 0..39 are written to
    constexpr u64 kMapped = 80;            // pages 40..79 stay mapped
    std::vector<u64> mapped;
    for (u64 i = 0; i < kPages; ++i)
    {
        const u64 frame = GetPage(f, i);
        EXPECT_TRUE(frame != mm::kNullFrame);
        if (i < kDirty)
        {
            std::memset(Bytes(frame), 0xD0, kPage);
            mm::PageCacheNoteFrameDirty(frame);
        }
        if (i >= kDirty && i < kMapped)
        {
            mapped.push_back(frame);
        }
        else
        {
            mm::PageRefRelease(frame);
        }
    }
    while (mm::AllocateFrame().has_value())
    {
    }

    const u64 fresh = GetPage(f, kPages);
    EXPECT_TRUE(fresh != mm::kNullFrame);
    if (fresh != mm::kNullFrame)
    {
        EXPECT_EQ(Bytes(fresh)[0], static_cast<u8>(kPages + 1));
        mm::PageRefRelease(fresh);
    }
#ifdef HAVE_RECLAIM
    // Ask for everything there is: dirty and mapped pages must still stay.
    (void)mm::ReclaimRun({kGiB, false});
    const mm::PageCacheStats s = mm::PageCacheStatsRead();
    EXPECT_EQ(s.pages, kMapped);
    EXPECT_EQ(s.dirty_pages, kDirty);
    EXPECT_EQ(s.dropped_dirty_pages, u64{0});
#endif
    for (u64 i = 0; i < mapped.size(); ++i)
    {
        EXPECT_EQ(Bytes(mapped[i])[0], static_cast<u8>(kDirty + i + 1));
        EXPECT_EQ(GetPage(f, kDirty + i), mapped[i]);
    }
    EXPECT_EQ(mm::PageCacheWriteback(f), 0);
    for (u64 i = 0; i < kDirty; ++i)
    {
        EXPECT_EQ(file.bytes[i * kPage], u8{0xD0});
    }
}

#ifdef HAVE_RECLAIM
// ---- both caches filled when memory runs out ----
// Heap bytes are not frames: what matters is whether the caller can go on.

// Put `pages` clean pages nobody maps into the page cache.
void FillPageCache(File* file, u64 pages)
{
    mm::PageCacheFile* f = OpenFile(file);
    EXPECT_TRUE(f != nullptr);
    for (u64 i = 0; i < pages; ++i)
    {
        const u64 frame = GetPage(f, i);
        EXPECT_TRUE(frame != mm::kNullFrame);
        mm::PageRefRelease(frame);
    }
}

void LoadUnused(const char* path)
{
    const u8* bytes = Load(path);
    EXPECT_TRUE(bytes != nullptr);
    loader::SxsCacheRelease(bytes);
}

// The DLL copies lie in the heap's first segment, which it never gives back, so
// dropping them yields no frame. The page cache does.
void DllCopiesYieldNoFrame()
{
    Boot(512);
    File file;
    LoadUnused("/a2");
    LoadUnused("/b2");
    FillPageCache(&file, kFilePages);
    while (mm::AllocateFrame().has_value())
    {
    }
    EXPECT_EQ(mm::FreeFramesCount(), u64{0});
    EXPECT_EQ(mm::PageCacheReclaimableBytes(), kFilePages * kPage);
}

void TestUserFrameWhenDllCopiesYieldNone()
{
    DllCopiesYieldNoFrame();
    EXPECT_TRUE(mm::AllocateUserFrame().has_value());
    // One shortage pays for a batch, and no more is dropped than that takes.
    EXPECT_TRUE(mm::FreeFramesCount() >= kFilePages / 2);
    EXPECT_EQ(loader::SxsCacheUnusedBytes(), 2 * kMiB);
}

void TestLowFrameWhenDllCopiesYieldNone()
{
    DllCopiesYieldNoFrame();
    mm::ReclaimIfNoLowFrame();
    EXPECT_TRUE(mm::AllocateFrame().has_value());
}

// High memory is used up and low memory is under the kernel's reserve. Dropping
// a DLL copy raises the low count, but not above the reserve.
void TestUserFrameBelowTheLowReserve()
{
    constexpr u64 kHighBytes = 8 * kMiB;
    MemoryMap().clear();
    AddRam(0, 0x9FC00);
    AddRam(kMiB, 1023 * kMiB);
    AddRam(4 * kGiB, kHighBytes);
    mm::FrameAllocatorInit(InfoPhys());
    mm::KernelHeapInit();
    mm::FrameAllocatorEnableHighMemory();
    mm::ReclaimRegister({"dll-cache", &loader::SxsCacheUnusedBytes, &loader::SxsCacheEvictUnused});
    mm::ReclaimRegister({"page-cache", &mm::PageCacheReclaimableBytes, &mm::PageCacheShrink});
    mm::ReclaimStart();
    File file;
    FillPageCache(&file, kFilePages);
    LoadUnused("/a8");
    LoadUnused("/b8");
    while (mm::FreeFramesCount() > mm::LowFreeFramesCount())
    {
        EXPECT_TRUE(mm::AllocateUserFrame().has_value());
    }
    const u64 reserve = mm::LowTotalFrames() / 16;
    while (mm::LowFreeFramesCount() > reserve / 2)
    {
        EXPECT_TRUE(mm::AllocateFrame().has_value());
    }
    EXPECT_EQ(mm::PageCacheReclaimableBytes(), kFilePages * kPage);
    EXPECT_TRUE(mm::AllocateUserFrame().has_value());
}

// Two unused copies free as many bytes as the new DLL needs, but with one in
// use between them. The third is needed too.
void TestDllLoadWhenFreedHeapIsInPieces()
{
    Boot(512);
    LoadUnused("/a3");
    const u8* in_use = Load("/b3");
    EXPECT_TRUE(in_use != nullptr);
    LoadUnused("/c3");
    const u8* wall = Load("/d1");
    EXPECT_TRUE(wall != nullptr);
    LoadUnused("/e5");
    ExhaustHeap();
    EXPECT_TRUE(Load("/f5") != nullptr);
    EXPECT_TRUE(Load("/b3") == in_use);
    EXPECT_TRUE(Load("/d1") == wall);
}

// ---- policy, with caches that hold a pile of frames ----
struct FakeCache
{
    std::vector<u64> frames;
    u64 per_scan = ~u64{0}; // most frames one scan gives back
    u64 scans = 0;
    bool low_only = false;

    void Fill(u64 count)
    {
        while (frames.size() < count)
        {
            frames.push_back(mm::AllocateFrame().value());
        }
    }
    u64 Scan(const mm::ReclaimRequest& r)
    {
        ++scans;
        low_only = r.low_only;
        u64 freed = 0;
        while (!frames.empty() && freed * kPage < r.bytes && freed < per_scan)
        {
            mm::FreeFrame(frames.back());
            frames.pop_back();
            ++freed;
        }
        return freed * kPage;
    }
};
FakeCache g_first;
FakeCache g_second;
u64 CountFirst()
{
    return g_first.frames.size() * kPage;
}
u64 ScanFirst(const mm::ReclaimRequest& r)
{
    return g_first.Scan(r);
}
u64 CountSecond()
{
    return g_second.frames.size() * kPage;
}
u64 ScanSecond(const mm::ReclaimRequest& r)
{
    return g_second.Scan(r);
}

void BootWithFakes()
{
    UseQ35Map(128);
    mm::FrameAllocatorInit(InfoPhys());
    mm::KernelHeapInit();
    mm::ReclaimRegister({"first", &CountFirst, &ScanFirst});
    mm::ReclaimRegister({"second", &CountSecond, &ScanSecond});
}

void TestOrderAndAmount()
{
    BootWithFakes();
    g_first.Fill(100);
    g_second.Fill(100);
    EXPECT_EQ(mm::ReclaimRun({0, false}), u64{0});
    EXPECT_EQ(g_first.scans, u64{0});
    EXPECT_TRUE(mm::ReclaimRun({40 * kPage, true}) >= 40 * kPage);
    EXPECT_TRUE(g_first.low_only);
    EXPECT_EQ(g_first.frames.size(), size_t{60});
    EXPECT_EQ(g_second.scans, u64{0}); // enough came from the first
    EXPECT_TRUE(mm::ReclaimRun({90 * kPage, false}) >= 90 * kPage);
    EXPECT_EQ(g_first.frames.size(), size_t{0});
    EXPECT_EQ(g_second.frames.size(), size_t{70});
    // An empty cache is not scanned again.
    const u64 scans = g_first.scans;
    (void)mm::ReclaimRun({kPage, false});
    EXPECT_EQ(g_first.scans, scans);
}

// Repeats until the high watermark, not once per dip.
void TestWatermarks()
{
    BootWithFakes();
    const u64 total = mm::LowTotalFrames();
    const u64 low = total / 12;
    const u64 high = total / 8;
    g_first.per_scan = 100;
    g_first.Fill(mm::FreeFramesCount() - low - 32);
    EXPECT_TRUE(mm::ReclaimToHighWatermark());
    EXPECT_EQ(g_first.scans, u64{0});                   // above the low watermark
    EXPECT_EQ(mm::ReclaimNextLookTicks(true), u64{25}); // but close to it
    g_first.Fill(g_first.frames.size() + 64);
    EXPECT_TRUE(mm::FreeFramesCount() < low);
    EXPECT_TRUE(mm::ReclaimToHighWatermark());
    EXPECT_TRUE(g_first.scans > 5);
    EXPECT_TRUE(mm::FreeFramesCount() >= high);
    EXPECT_TRUE(mm::FreeFramesCount() < high + 256);
    EXPECT_EQ(mm::ReclaimNextLookTicks(true), u64{100});
    EXPECT_EQ(mm::ReclaimNextLookTicks(false), u64{1000});

    // Memory in real use: says so and returns instead of spinning.
    while (mm::FreeFramesCount() > low / 2)
    {
        (void)mm::AllocateFrame();
    }
    g_first.frames.clear();
    EXPECT_FALSE(mm::ReclaimToHighWatermark());
}
#endif
} // namespace

int main()
{
    RunIsolated("a DLL loads when the heap is used up", TestDllLoadSurvivesExhaustedHeap);
    RunIsolated("a file page loads when frames are used up", TestPageFillSurvivesExhaustedFrames);
#ifdef HAVE_RECLAIM
    RunIsolated("a user frame, though DLL copies yield none", TestUserFrameWhenDllCopiesYieldNone);
    RunIsolated("a low frame, though DLL copies yield none", TestLowFrameWhenDllCopiesYieldNone);
    RunIsolated("a user frame, with low memory under its reserve", TestUserFrameBelowTheLowReserve);
    RunIsolated("a DLL loads when the freed heap is in pieces", TestDllLoadWhenFreedHeapIsInPieces);
    RunIsolated("caches are asked in order and only for what is needed", TestOrderAndAmount);
    RunIsolated("reclaim runs from the low to the high watermark", TestWatermarks);
#endif
    return ::duetos_host_test::finish_main("mm_reclaim");
}
