// Hosted ASan + UBSan tests for kernel/mm/page_cache.cpp compiled verbatim
// against a fake frame / page-ref / mutex world:
//   - the backend ops receive the cache's LIVE file size on every fill and
//     writeback (review K2: no backend may clamp to the size it saw at mmap);
//   - a write(2)-style store landing while its page is under writeback
//     leaves the page dirty so the stored bytes reach the file (review K9);
//   - truncate updates the cached size and zeroes cached bytes past the new
//     end of file (review K9);
//   - eviction picks an eligible victim with a bounded scan (review K10).

#include "host_test_helper.h"

#include "core/panic.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/page_cache.h"
#include "mm/page_cache_core.h"
#include "mm/page_ref.h"
#include "sched/sched.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <vector>

using namespace duetos;

namespace
{
struct FrameWorld
{
    std::map<u64, std::unique_ptr<u8[]>> frames;
    std::map<u64, u32> sharers;
    u64 next = 0x100000;
};
FrameWorld g_frames;
} // namespace

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "PANIC %s: %s\n", sub, msg);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64 val)
{
    std::fprintf(stderr, "PANIC %s: %s %llx\n", sub, msg, static_cast<unsigned long long>(val));
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sched
{
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::calloc(1, static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
core::Result<PhysAddr> AllocateFrame()
{
    const u64 pa = g_frames.next;
    g_frames.next += kPageSize;
    g_frames.frames[pa] = std::make_unique<u8[]>(kPageSize);
    g_frames.sharers[pa] = 0;
    return pa;
}
core::Result<PhysAddr> AllocateUserFrame()
{
    return AllocateFrame();
}
void FreeFrame(PhysAddr frame)
{
    g_frames.frames.erase(frame);
    g_frames.sharers.erase(frame);
}
void* PhysToVirt(PhysAddr phys)
{
    auto it = g_frames.frames.find(phys & ~(kPageSize - 1));
    return it == g_frames.frames.end() ? nullptr : it->second.get() + (phys & (kPageSize - 1));
}
bool PageRefShare(PhysAddr frame)
{
    ++g_frames.sharers[frame];
    return true;
}
void PageRefRelease(PhysAddr frame)
{
    auto it = g_frames.sharers.find(frame);
    if (it == g_frames.sharers.end())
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
    auto it = g_frames.sharers.find(frame);
    return it == g_frames.sharers.end() ? 0u : it->second;
}
} // namespace duetos::mm

#include "../../kernel/mm/page_cache.cpp"

namespace
{

using namespace duetos::mm;

// A fake backing file: `bytes` is the on-disk content.
struct FakeBacking
{
    std::vector<u8> bytes;
    u64 last_read_size = ~u64{0};  // live size the cache passed, ~0 = none
    u64 last_write_size = ~u64{0}; // idem for writeback
    u32 writes = 0;
    // Hook run from inside the write callback (writeback in flight).
    void (*during_write)(FakeBacking*) = nullptr;
};

// The ops signature gained the live file size (post-fix); deduce the pack
// from the target function-pointer type so this compiles either way.
template <typename... Extra> i64 FakeRead(void* ctx, u64 off, void* dst, u64 len, Extra... extra)
{
    auto* b = static_cast<FakeBacking*>(ctx);
    if constexpr (sizeof...(Extra) == 1)
        b->last_read_size = static_cast<u64>((extra, ...));
    u64 n = 0;
    for (; n < len && off + n < b->bytes.size(); ++n)
        static_cast<u8*>(dst)[n] = b->bytes[off + n];
    return static_cast<i64>(n);
}

template <typename... Extra> i64 FakeWrite(void* ctx, u64 off, const void* src, u64 len, Extra... extra)
{
    auto* b = static_cast<FakeBacking*>(ctx);
    if constexpr (sizeof...(Extra) == 1)
        b->last_write_size = static_cast<u64>((extra, ...));
    ++b->writes;
    // The device DMA reads the frame when the I/O starts: snapshot first,
    // then let a concurrent store land while the write is in flight.
    std::vector<u8> snapshot(static_cast<const u8*>(src), static_cast<const u8*>(src) + len);
    if (b->during_write != nullptr)
    {
        auto hook = b->during_write;
        b->during_write = nullptr;
        hook(b);
    }
    if (b->bytes.size() < off + len)
        b->bytes.resize(off + len);
    std::memcpy(b->bytes.data() + off, snapshot.data(), len);
    return static_cast<i64>(len);
}

u32 g_destroy_calls = 0; // destroys of g_destroy_watch only
const void* g_destroy_watch = nullptr;
void FakeDestroy(void* ctx)
{
    if (ctx != nullptr && ctx == g_destroy_watch)
        ++g_destroy_calls;
}

constexpr PageCacheFileOps kOps = {&FakeRead, &FakeWrite, &FakeDestroy};

PageCacheFileIdentity MakeId(u64 ino)
{
    PageCacheFileIdentity id{};
    id.dev = 0x77;
    id.ino = ino;
    return id;
}

u8* MapPage(PageCacheFile* f, u64 index, PhysAddr* frame_out)
{
    bool cached = false;
    PhysAddr frame = kNullFrame;
    const PageCacheGetStatus st = PageCacheGetPage(f, index, true, &frame, &cached);
    EXPECT_TRUE(st == PageCacheGetStatus::Ok);
    if (st != PageCacheGetStatus::Ok)
        return nullptr;
    *frame_out = frame;
    return static_cast<u8*>(PhysToVirt(frame));
}

void TestBackendSeesLiveSize()
{
    static FakeBacking b{};
    b.bytes.assign(8192, 0x11);
    const PageCacheFileIdentity id = MakeId(1);
    // mmap-time size: one page. The file then grows by write(2).
    PageCacheFile* f = PageCacheFileOpen(id, 4096, &kOps, &b);
    EXPECT_TRUE(f != nullptr);
    PhysAddr fr0 = kNullFrame;
    (void)MapPage(f, 0, &fr0);
    EXPECT_EQ(b.last_read_size, 4096u);
    const u8 grow[4] = {0x22, 0x22, 0x22, 0x22};
    PageCacheNoteFileWrite(id, 8188, grow, sizeof(grow));
    EXPECT_EQ(PageCacheFileSize(f), 8192u);
    PhysAddr fr1 = kNullFrame;
    (void)MapPage(f, 1, &fr1);
    // The fill of the grown page names the live size, not the mmap one.
    EXPECT_EQ(b.last_read_size, 8192u);
    PageCacheNoteFrameDirty(fr1);
    EXPECT_EQ(PageCacheWriteback(f), 0);
    EXPECT_EQ(b.last_write_size, 8192u);
    PageRefRelease(fr0);
    PageRefRelease(fr1);
    PageCacheFileRelease(f);
}

FakeBacking* g_race_backing = nullptr;

void ConcurrentWriteDuringWriteback(FakeBacking* b)
{
    // write(2) reached the disk first, then keeps the cached page coherent.
    const u8 x = 0x5A;
    b->bytes[10] = x;
    PageCacheNoteFileWrite(MakeId(2), 10, &x, 1);
}

void TestWriteDuringWritebackKeepsPageDirty()
{
    static FakeBacking b{};
    g_race_backing = &b;
    b.bytes.assign(4096, 0x00);
    PageCacheFile* f = PageCacheFileOpen(MakeId(2), 4096, &kOps, &b);
    PhysAddr fr = kNullFrame;
    u8* page = MapPage(f, 0, &fr);
    EXPECT_TRUE(page != nullptr);
    if (page == nullptr)
        return;
    page[0] = 0x41; // a MAP_SHARED store
    PageCacheNoteFrameDirty(fr);
    // The writeback snapshot of the page predates the write(2): the in-flight
    // I/O carries the stale byte 10 over the disk's new value.
    b.during_write = &ConcurrentWriteDuringWriteback;
    EXPECT_EQ(PageCacheWriteback(f), 0);
    // The in-flight I/O carried the pre-store snapshot, so disk[10] is stale
    // (0x00) now: the page must still be dirty so the next writeback
    // rewrites it.
    EXPECT_EQ(b.bytes[10], 0x00u);
    EXPECT_EQ(PageCacheStatsRead().dirty_pages, 1u);
    const u32 writes_before = b.writes;
    EXPECT_EQ(PageCacheWriteback(f), 0);
    EXPECT_EQ(b.writes, writes_before + 1u);
    EXPECT_EQ(b.bytes[10], 0x5Au);
    EXPECT_EQ(b.bytes[0], 0x41u);
    EXPECT_EQ(PageCacheStatsRead().dirty_pages, 0u);
    PageRefRelease(fr);
    PageCacheFileRelease(f);
}

template <typename Id> bool TryTruncate(const Id& id, u64 new_size)
{
    if constexpr (requires { PageCacheNoteFileTruncate(id, new_size); })
    {
        PageCacheNoteFileTruncate(id, new_size);
        return true;
    }
    else
    {
        return false;
    }
}

void TestTruncateZeroesAndShrinks()
{
    static FakeBacking b{};
    b.bytes.assign(8192, 0x33);
    const PageCacheFileIdentity id = MakeId(3);
    PageCacheFile* f = PageCacheFileOpen(id, 8192, &kOps, &b);
    PhysAddr fr0 = kNullFrame;
    PhysAddr fr1 = kNullFrame;
    u8* p0 = MapPage(f, 0, &fr0);
    u8* p1 = MapPage(f, 1, &fr1);
    EXPECT_TRUE(p0 != nullptr && p1 != nullptr);
    if (p0 == nullptr || p1 == nullptr)
        return;
    // ftruncate(fd, 100) on the backing file.
    b.bytes.resize(100);
    EXPECT_TRUE(TryTruncate(id, 100));
    EXPECT_EQ(PageCacheFileSize(f), 100u);
    EXPECT_EQ(p0[99], 0x33u);
    EXPECT_EQ(p0[100], 0x00u);
    EXPECT_EQ(p0[4095], 0x00u);
    EXPECT_EQ(p1[0], 0x00u); // still mapped: zeroed, not freed
    bool cached = false;
    PhysAddr fr = kNullFrame;
    EXPECT_TRUE(PageCacheGetPage(f, 1, true, &fr, &cached) == PageCacheGetStatus::BeyondEof);
    PageRefRelease(fr0);
    PageRefRelease(fr1);
    PageCacheFileRelease(f);
}

template <typename C> u32 TryWindowedVictim(C& c, u32 window, u32* scanned)
{
    const auto none_mapped = [](u64) { return false; };
    // Unqualified on purpose: found by ADL (pagecache::Core) at instantiation.
    if constexpr (requires { CorePickVictimWindowed(c, none_mapped, window, scanned); })
        return CorePickVictimWindowed(c, none_mapped, window, scanned);
    else
        return pagecache::kNone;
}

void TestWindowedVictimIsBounded()
{
    constexpr u32 kCap = 64;
    static pagecache::Slot slots[kCap];
    static u32 keys[kCap * 2];
    static u32 frames[kCap * 2];
    pagecache::Core c{};
    EXPECT_TRUE(pagecache::CoreInit(c, slots, kCap, keys, frames, kCap * 2));
    for (u32 i = 0; i < kCap; ++i)
    {
        const u32 s = pagecache::CoreInsert(c, 9, i, 0x1000ull * (i + 1));
        pagecache::CoreMarkDirty(c, s); // ineligible
    }
    // Only slot 50 is clean: a full sweep is needed the first time.
    const u32 clean = pagecache::CoreLookup(c, 9, 50);
    c.slots[clean].dirty = 0;
    u32 scanned = 0;
    EXPECT_EQ(TryWindowedVictim(c, 8, &scanned), clean);
    EXPECT_TRUE(scanned <= kCap);
    // With many eligible slots the scan stops after one window.
    for (u32 i = 0; i < kCap; ++i)
        c.slots[i].dirty = 0;
    scanned = 0;
    const u32 v = TryWindowedVictim(c, 8, &scanned);
    EXPECT_TRUE(v != pagecache::kNone);
    EXPECT_TRUE(scanned <= 8u);
}

// Cycle-2 K2: a second open of the same file carrying a STALE (smaller)
// description size must not shrink the shared entry: the first opener's
// dirty page past that size would otherwise be "written back" as 0 bytes,
// reported ok, and lost.
void TestStaleOpenDoesNotShrink()
{
    static FakeBacking b{};
    b.bytes.assign(8192, 0x00);
    const PageCacheFileIdentity id = MakeId(5);
    PageCacheFile* f1 = PageCacheFileOpen(id, 8192, &kOps, &b);
    PhysAddr fr = kNullFrame;
    u8* page = MapPage(f1, 1, &fr);
    EXPECT_TRUE(page != nullptr);
    if (page == nullptr)
        return;
    page[7] = 0xC3; // P1's MAP_SHARED store past 4096
    PageCacheNoteFrameDirty(fr);
    // P2 opens through a description whose size snapshot is one page.
    PageCacheFile* f2 = PageCacheFileOpen(id, 4096, &kOps, &b);
    EXPECT_TRUE(f2 == f1);
    EXPECT_EQ(PageCacheFileSize(f1), 8192u);
    const u32 writes_before = b.writes;
    EXPECT_EQ(PageCacheWriteback(f1), 0);
    EXPECT_EQ(b.writes, writes_before + 1u);
    EXPECT_EQ(b.bytes[4096 + 7], 0xC3u);
    EXPECT_EQ(PageCacheStatsRead().dirty_pages, 0u);
    // A larger size from a later open still grows the entry.
    PageCacheFile* f3 = PageCacheFileOpen(id, 12288, &kOps, &b);
    EXPECT_EQ(PageCacheFileSize(f1), 12288u);
    PageRefRelease(fr);
    PageCacheFileRelease(f3);
    PageCacheFileRelease(f2);
    PageCacheFileRelease(f1);
}

// Cycle-2 K9: write(2) stores to the backend BEFORE it notes the cache. If a
// complete writeback of the (dirty, old) page lands in between, disk gets the
// old bytes back; the note then refreshes the cache, and the page must be
// dirty again so the new bytes are written once more.
void TestWritebackBetweenBackendWriteAndNote()
{
    static FakeBacking b{};
    b.bytes.assign(4096, 0x00);
    const PageCacheFileIdentity id = MakeId(6);
    PageCacheFile* f = PageCacheFileOpen(id, 4096, &kOps, &b);
    PhysAddr fr = kNullFrame;
    u8* page = MapPage(f, 0, &fr);
    EXPECT_TRUE(page != nullptr);
    if (page == nullptr)
        return;
    page[0] = 0x41; // dirty with X
    PageCacheNoteFrameDirty(fr);
    const u8 y = 0x77;
    b.bytes[10] = y;                     // write(2): backend first...
    EXPECT_EQ(PageCacheWriteback(f), 0); // ...msync writes X (byte 10 = 0) back
    EXPECT_EQ(b.bytes[10], 0x00u);
    PageCacheNoteFileWrite(id, 10, &y, 1); // ...then the cache note
    EXPECT_EQ(page[10], 0x77u);
    EXPECT_EQ(PageCacheStatsRead().dirty_pages, 1u);
    EXPECT_EQ(PageCacheWriteback(f), 0);
    EXPECT_EQ(b.bytes[10], 0x77u); // disk == cache again
    EXPECT_EQ(b.bytes[0], 0x41u);
    EXPECT_EQ(PageCacheStatsRead().dirty_pages, 0u);
    PageRefRelease(fr);
    PageCacheFileRelease(f);
}

// Security scan: the last release runs its writeback with the cache lock
// dropped. A reopen + second release inside that window used to let the
// LATER releaser tear down and free the file (and its in-flight slot) while
// the earlier releaser was still inside its writeback -> use-after-free.
// Teardown pins: only the last pin holder frees.
PageCacheFile* g_uaf_file = nullptr;

void ReopenReleaseHook(FakeBacking* b)
{
    // The reopen's own ctx is not adopted (destroyed at once, not watched).
    static FakeBacking spare{};
    (void)b;
    PageCacheFile* again = PageCacheFileOpen(MakeId(7), 4096, &kOps, &spare);
    EXPECT_TRUE(again == g_uaf_file);
    PageCacheFileRelease(again); // second, later-epoch release
    // The earlier releaser is still in its writeback: nothing may be gone.
    EXPECT_EQ(g_destroy_calls, 0u);
}

void TestConcurrentReleaseDoesNotFreeUnderWriteback()
{
    static FakeBacking b{};
    b.bytes.assign(4096, 0x00);
    g_destroy_calls = 0;
    g_destroy_watch = &b; // the file's adopted ctx: destroyed exactly at teardown
    PageCacheFile* f = PageCacheFileOpen(MakeId(7), 4096, &kOps, &b);
    g_uaf_file = f;
    PhysAddr fr = kNullFrame;
    u8* page = MapPage(f, 0, &fr);
    EXPECT_TRUE(page != nullptr);
    if (page == nullptr)
        return;
    page[3] = 0x99;
    PageCacheNoteFrameDirty(fr);
    PageRefRelease(fr); // the mapping goes away
    b.during_write = &ReopenReleaseHook;
    PageCacheFileRelease(f); // last release: writeback -> hook -> teardown
    EXPECT_EQ(g_destroy_calls, 1u);
    EXPECT_EQ(b.bytes[3], 0x99u);
    EXPECT_EQ(PageCacheStatsRead().dirty_pages, 0u);
    g_uaf_file = nullptr;
}

} // namespace

int main()
{
    TestBackendSeesLiveSize();
    TestWriteDuringWritebackKeepsPageDirty();
    TestTruncateZeroesAndShrinks();
    TestWindowedVictimIsBounded();
    TestStaleOpenDoesNotShrink();
    TestWritebackBetweenBackendWriteAndNote();
    TestConcurrentReleaseDoesNotFreeUnderWriteback();
    return duetos_host_test::finish_main("mm_page_cache_coherence_wave26");
}
