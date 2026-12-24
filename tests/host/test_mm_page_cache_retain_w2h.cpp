// Hosted ASan + UBSan test for kernel/mm/page_cache.cpp (deep-pass B9),
// compiled verbatim against a fake frame / page-ref / mutex world:
//   - the last release of a file whose writeback FAILS keeps the dirty data
//     (frames + ctx retained, ops->destroy not called) instead of tearing
//     the file down and losing the only modified copy;
//   - a reopen of the same identity resurrects the retained file and its
//     last release writes the data back;
//   - a later last release of ANOTHER file retries one retained file;
//   - a backend that never recovers is bounded: after the retry budget the
//     dirty pages are dropped loudly (counted in dropped_dirty_pages).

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

// Mirrors kMaxRetainRounds in page_cache.cpp (not referenced directly so the
// RED build against the pre-fix source still compiles and fails at runtime).
constexpr u32 kExpectedRetainRounds = 8;

// A fake backing file. One object per backing file; the cache ctx points at
// a Ctx that names it, so a reopen with a fresh ctx can be told apart.
struct FakeBacking
{
    std::vector<u8> bytes;
    bool fail_writes = false;
    i64 fail_errno = -5; // what a failing write returns (-EIO: transient)
    u32 write_calls = 0;
};

struct Ctx
{
    FakeBacking* backing;
    u32 destroys;
};

i64 FakeRead(void* ctx, u64 off, void* dst, u64 len, u64)
{
    auto* b = static_cast<Ctx*>(ctx)->backing;
    u64 n = 0;
    for (; n < len && off + n < b->bytes.size(); ++n)
        static_cast<u8*>(dst)[n] = b->bytes[off + n];
    return static_cast<i64>(n);
}

i64 FakeWrite(void* ctx, u64 off, const void* src, u64 len, u64)
{
    auto* b = static_cast<Ctx*>(ctx)->backing;
    ++b->write_calls;
    if (b->fail_writes)
        return b->fail_errno; // -EIO: device error; -ENOENT: backing gone
    if (b->bytes.size() < off + len)
        b->bytes.resize(off + len);
    std::memcpy(b->bytes.data() + off, src, len);
    return static_cast<i64>(len);
}

void FakeDestroy(void* ctx)
{
    ++static_cast<Ctx*>(ctx)->destroys;
}

constexpr PageCacheFileOps kOps = {&FakeRead, &FakeWrite, &FakeDestroy};

PageCacheFileIdentity MakeId(u64 ino)
{
    PageCacheFileIdentity id{};
    id.dev = 0x5B9;
    id.ino = ino;
    return id;
}

// Map page `index` MAP_SHARED, store `value` over it, note it dirty, unmap.
void DirtyPage(PageCacheFile* f, u64 index, u8 value)
{
    bool cached = false;
    PhysAddr frame = kNullFrame;
    const PageCacheGetStatus st = PageCacheGetPage(f, index, true, &frame, &cached);
    EXPECT_TRUE(st == PageCacheGetStatus::Ok);
    if (st != PageCacheGetStatus::Ok)
        return;
    std::memset(PhysToVirt(frame), value, kPageSize);
    PageCacheNoteFrameDirty(frame);
    PageRefRelease(frame);
}

// Open, touch nothing, release: a clean file whose last release runs the
// retained-file retry.
void ReleaseUnrelatedCleanFile(u64 ino)
{
    static FakeBacking clean{};
    static Ctx ctxs[64]{};
    static u32 next = 0;
    Ctx* c = &ctxs[next++ % 64];
    *c = Ctx{&clean, 0};
    PageCacheFile* g = PageCacheFileOpen(MakeId(ino), 0, &kOps, c);
    EXPECT_TRUE(g != nullptr);
    PageCacheFileRelease(g);
}

void TestFailedFinalWritebackRetainsAndReopenFlushes()
{
    static FakeBacking b{};
    b.bytes.assign(4096, 0x00);
    b.fail_writes = true;
    static Ctx ctx{&b, 0};
    PageCacheFile* f = PageCacheFileOpen(MakeId(1), 4096, &kOps, &ctx);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    DirtyPage(f, 0, 0xAB);
    EXPECT_EQ(PageCacheStatsRead().dirty_pages, 1u);

    // munmap / exit: the last reference goes, the flush fails.
    PageCacheFileRelease(f);
    EXPECT_TRUE(b.write_calls >= 1u);
    // The only copy of the data must survive: no destroy, page still dirty.
    EXPECT_EQ(ctx.destroys, 0u);
    EXPECT_EQ(PageCacheStatsRead().dirty_pages, 1u);
    EXPECT_EQ(PageCacheStatsRead().retained_files, 1u);
    EXPECT_EQ(PageCacheStatsRead().dropped_dirty_pages, 0u);
    EXPECT_TRUE(PageCacheFileIdentityInUse(0, 1, 0));

    // The device recovers; the file is opened again. The retained object
    // (and its dirty page) is resurrected, the fresh ctx is dropped.
    b.fail_writes = false;
    static Ctx reopen_ctx{&b, 0};
    PageCacheFile* again = PageCacheFileOpen(MakeId(1), 4096, &kOps, &reopen_ctx);
    EXPECT_TRUE(again == f);
    EXPECT_EQ(reopen_ctx.destroys, 1u);
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
    PageCacheFileRelease(again);
    EXPECT_EQ(b.bytes[0], 0xABu);
    EXPECT_EQ(b.bytes[4095], 0xABu);
    EXPECT_EQ(ctx.destroys, 1u);
    EXPECT_EQ(PageCacheStatsRead().dirty_pages, 0u);
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
    EXPECT_FALSE(PageCacheFileIdentityInUse(0, 1, 0));
}

void TestRetainedFileRetriedByLaterRelease()
{
    static FakeBacking b{};
    b.bytes.assign(8192, 0x00);
    b.fail_writes = true;
    static Ctx ctx{&b, 0};
    PageCacheFile* f = PageCacheFileOpen(MakeId(2), 8192, &kOps, &ctx);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    DirtyPage(f, 1, 0xCD);
    PageCacheFileRelease(f);
    EXPECT_EQ(ctx.destroys, 0u);
    EXPECT_EQ(PageCacheStatsRead().retained_files, 1u);

    // Nobody reopens it. The device recovers and some other mapping goes
    // away: that last release retries the retained file.
    b.fail_writes = false;
    ReleaseUnrelatedCleanFile(100);
    EXPECT_EQ(b.bytes[4096], 0xCDu);
    EXPECT_EQ(b.bytes[8191], 0xCDu);
    EXPECT_EQ(ctx.destroys, 1u);
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
    EXPECT_EQ(PageCacheStatsRead().dirty_pages, 0u);
}

void TestPermanentFailureIsBoundedAndCounted()
{
    static FakeBacking b{};
    b.bytes.assign(4096, 0x00);
    b.fail_writes = true; // e.g. the file was unlinked and its backend refuses
    static Ctx ctx{&b, 0};
    PageCacheFile* f = PageCacheFileOpen(MakeId(3), 4096, &kOps, &ctx);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    DirtyPage(f, 0, 0xEF);
    const u64 dropped_before = PageCacheStatsRead().dropped_dirty_pages;
    PageCacheFileRelease(f);
    EXPECT_EQ(ctx.destroys, 0u);
    // Each later release retries once; the budget ends the retention.
    for (u64 i = 0; i < 4 * kExpectedRetainRounds && ctx.destroys == 0; ++i)
    {
        ReleaseUnrelatedCleanFile(200 + i);
    }
    EXPECT_EQ(ctx.destroys, 1u);
    EXPECT_EQ(PageCacheStatsRead().dropped_dirty_pages, dropped_before + 1u);
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
    EXPECT_EQ(PageCacheStatsRead().dirty_pages, 0u);
    // The bound is the retry budget, not "first try": the backend saw
    // the final flush plus kMaxRetainRounds retries.
    EXPECT_EQ(b.write_calls, 1u + kExpectedRetainRounds);
}

void TestCleanReleaseStillTearsDown()
{
    static FakeBacking b{};
    b.bytes.assign(4096, 0x44);
    static Ctx ctx{&b, 0};
    PageCacheFile* f = PageCacheFileOpen(MakeId(4), 4096, &kOps, &ctx);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    DirtyPage(f, 0, 0x45);
    PageCacheFileRelease(f);
    EXPECT_EQ(b.bytes[0], 0x45u);
    EXPECT_EQ(ctx.destroys, 1u);
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
    EXPECT_FALSE(PageCacheFileIdentityInUse(0, 4, 0));
}

void TestPermanentErrorIsNotRetained()
{
    static FakeBacking b{};
    b.bytes.assign(4096, 0x00);
    b.fail_writes = true;
    b.fail_errno = -30; // EROFS: no retry can ever deliver it
    static Ctx ctx{&b, 0};
    PageCacheFile* f = PageCacheFileOpen(MakeId(5), 4096, &kOps, &ctx);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    DirtyPage(f, 0, 0x51);
    const u64 dropped_before = PageCacheStatsRead().dropped_dirty_pages;
    PageCacheFileRelease(f);
    EXPECT_EQ(ctx.destroys, 1u);
    EXPECT_EQ(b.write_calls, 1u);
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
    EXPECT_EQ(PageCacheStatsRead().dropped_dirty_pages, dropped_before + 1u);
}

// The backing file is gone (ENOENT: unlinked / retired): its pages drop
// quietly at the last release -- an expected outcome, not data loss, so it
// is not counted in dropped_dirty_pages (w2h2 fix-cycle NIT).
void TestGoneDropIsNotCounted()
{
    static FakeBacking b{};
    b.bytes.assign(4096, 0x00);
    b.fail_writes = true;
    b.fail_errno = -2; // ENOENT
    static Ctx ctx{&b, 0};
    PageCacheFile* f = PageCacheFileOpen(MakeId(6), 4096, &kOps, &ctx);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    DirtyPage(f, 0, 0x52);
    const u64 dropped_before = PageCacheStatsRead().dropped_dirty_pages;
    PageCacheFileRelease(f);
    EXPECT_EQ(ctx.destroys, 1u);
    EXPECT_EQ(b.write_calls, 1u);
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
    EXPECT_EQ(PageCacheStatsRead().dropped_dirty_pages, dropped_before);
}

void TestSeveralRetainedFilesAllRetried()
{
    // Three failing files are retained; once the device recovers, the
    // oldest-first retry reaches every one of them (no starvation behind
    // the newest): two retries per unrelated open + release.
    static FakeBacking b[3]{};
    static Ctx ctx[3]{};
    for (u32 i = 0; i < 3; ++i)
    {
        b[i].bytes.assign(4096, 0x00);
        b[i].fail_writes = true;
        ctx[i] = Ctx{&b[i], 0};
        PageCacheFile* f = PageCacheFileOpen(MakeId(10 + i), 4096, &kOps, &ctx[i]);
        EXPECT_TRUE(f != nullptr);
        if (f == nullptr)
            return;
        DirtyPage(f, 0, static_cast<u8>(0x60 + i));
        PageCacheFileRelease(f);
    }
    EXPECT_EQ(PageCacheStatsRead().retained_files, 3u);
    for (u32 i = 0; i < 3; ++i)
        b[i].fail_writes = false;
    ReleaseUnrelatedCleanFile(300);
    ReleaseUnrelatedCleanFile(301);
    for (u32 i = 0; i < 3; ++i)
    {
        EXPECT_EQ(ctx[i].destroys, 1u);
        EXPECT_EQ(b[i].bytes[0], static_cast<u8>(0x60 + i));
    }
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
}

void TestRetainedBacklogIsCapped()
{
    // More failing files than the backlog cap: retention never exceeds it,
    // the overflow is dropped loudly (counted), and nothing leaks.
    constexpr u32 kFiles = 24;
    constexpr u64 kCapFiles = 16; // mirrors kMaxRetainedFiles
    static FakeBacking b[kFiles]{};
    static Ctx ctx[kFiles]{};
    const u64 evictions_before = PageCacheStatsRead().retained_evictions;
    for (u32 i = 0; i < kFiles; ++i)
    {
        b[i].bytes.assign(4096, 0x00);
        b[i].fail_writes = true;
        ctx[i] = Ctx{&b[i], 0};
        PageCacheFile* f = PageCacheFileOpen(MakeId(400 + i), 4096, &kOps, &ctx[i]);
        EXPECT_TRUE(f != nullptr);
        if (f == nullptr)
            return;
        DirtyPage(f, 0, 0x70);
        PageCacheFileRelease(f);
        EXPECT_TRUE(PageCacheStatsRead().retained_files <= kCapFiles);
    }
    u64 destroyed = 0;
    for (u32 i = 0; i < kFiles; ++i)
        destroyed += ctx[i].destroys;
    EXPECT_EQ(destroyed + PageCacheStatsRead().retained_files, static_cast<u64>(kFiles));
    // The overflow left through the cap (eviction) or, for files retried
    // most often while the backlog grew, through their retry budget.
    EXPECT_TRUE(PageCacheStatsRead().retained_evictions > evictions_before);
    // Recovery drains the rest.
    for (u32 i = 0; i < kFiles; ++i)
        b[i].fail_writes = false;
    for (u32 i = 0; i < kCapFiles; ++i)
        ReleaseUnrelatedCleanFile(500 + i);
    EXPECT_EQ(PageCacheStatsRead().retained_files, 0u);
    destroyed = 0;
    for (u32 i = 0; i < kFiles; ++i)
        destroyed += ctx[i].destroys;
    EXPECT_EQ(destroyed, static_cast<u64>(kFiles));
}

} // namespace

int main()
{
    TestFailedFinalWritebackRetainsAndReopenFlushes();
    TestRetainedFileRetriedByLaterRelease();
    TestPermanentFailureIsBoundedAndCounted();
    TestCleanReleaseStillTearsDown();
    TestPermanentErrorIsNotRetained();
    TestGoneDropIsNotCounted();
    TestSeveralRetainedFilesAllRetried();
    TestRetainedBacklogIsCapped();
    return duetos_host_test::finish_main("mm_page_cache_retain_w2h");
}
