// Hosted ASan + UBSan test for kernel/mm/page_cache.cpp (deep-pass A-B7,
// A-B22, A-B23), compiled verbatim against a fake frame / page-ref world and
// a real mutex (one std::mutex stands in for the cache's sched::Mutex):
//   - B7: a write (or truncate) that reaches the backend while a miss reads
//     the same page with no lock held is never lost: the fill drops its
//     possibly-old copy and reads again; writes to OTHER pages do not force
//     a re-read; a fill that keeps losing is never published to the cache;
//   - B22: a store a still-mapped page receives after a truncate put it
//     wholly past EOF is discarded at writeback, not reported as a permanent
//     I/O error (msync EIO, file marked unwritable, dirty data "dropped");
//   - B23: a flush that meets another writeback of the same file in flight
//     waits for it and reports a result it can vouch for -- it never returns
//     success while that other write is still running (and then fails).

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

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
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
std::mutex g_frames_mutex; // the frame world is touched from two threads in B23
std::mutex g_cache_mutex;  // every sched::Mutex (the cache has one)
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
void MutexLock(Mutex*)
{
    g_cache_mutex.lock();
}
void MutexUnlock(Mutex*)
{
    g_cache_mutex.unlock();
}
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
    std::lock_guard<std::mutex> g(g_frames_mutex);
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
void FreeFrameLocked(PhysAddr frame)
{
    g_frames.frames.erase(frame);
    g_frames.sharers.erase(frame);
}
void FreeFrame(PhysAddr frame)
{
    std::lock_guard<std::mutex> g(g_frames_mutex);
    FreeFrameLocked(frame);
}
void* PhysToVirt(PhysAddr phys)
{
    std::lock_guard<std::mutex> g(g_frames_mutex);
    auto it = g_frames.frames.find(phys & ~(kPageSize - 1));
    return it == g_frames.frames.end() ? nullptr : it->second.get() + (phys & (kPageSize - 1));
}
bool PageRefShare(PhysAddr frame)
{
    std::lock_guard<std::mutex> g(g_frames_mutex);
    ++g_frames.sharers[frame];
    return true;
}
void PageRefRelease(PhysAddr frame)
{
    std::lock_guard<std::mutex> g(g_frames_mutex);
    auto it = g_frames.sharers.find(frame);
    if (it == g_frames.sharers.end())
        return;
    if (it->second == 0)
    {
        FreeFrameLocked(frame);
        return;
    }
    --it->second;
}
u32 PageRefSharers(PhysAddr frame)
{
    std::lock_guard<std::mutex> g(g_frames_mutex);
    auto it = g_frames.sharers.find(frame);
    return it == g_frames.sharers.end() ? 0u : it->second;
}
} // namespace duetos::mm

// Fallback for the RED build against the pre-fix source, which has no wait
// hook: unqualified lookup from duetos::mm finds the cache's own hook (in
// its unnamed namespace) when it exists, and this dummy otherwise.
namespace duetos
{
constinit void (*g_host_writeback_wait)() = nullptr;
} // namespace duetos

#include "../../kernel/mm/page_cache.cpp"

namespace duetos::mm
{
void InstallHostWritebackWait(void (*wait)())
{
    g_host_writeback_wait = wait;
}
} // namespace duetos::mm

namespace
{

using namespace duetos::mm;

// A fake backing file. The read hook runs AFTER the read copied the bytes and
// before the cache decides whether to publish them: exactly the B7 window.
struct FakeBacking
{
    std::vector<u8> bytes;
    u32 read_calls = 0;
    std::atomic<u32> write_calls{0};
    void (*after_read)(FakeBacking*, u64 offset) = nullptr;
    u32 after_read_budget = 0; // how many reads run the hook
    // B23: the first write blocks until released, then fails with -EIO.
    std::atomic<bool> block_first_write{false};
    std::atomic<bool> first_write_in_flight{false};
    std::atomic<bool> release_first_write{false};
    std::atomic<bool> first_write_done{false};
};

struct Ctx
{
    FakeBacking* backing;
    u32 destroys;
};

PageCacheFileIdentity MakeId(u64 ino)
{
    PageCacheFileIdentity id{};
    id.dev = 0xA2;
    id.ino = ino;
    return id;
}

i64 FakeRead(void* ctx, u64 off, void* dst, u64 len, u64)
{
    auto* b = static_cast<Ctx*>(ctx)->backing;
    ++b->read_calls;
    u64 n = 0;
    for (; n < len && off + n < b->bytes.size(); ++n)
        static_cast<u8*>(dst)[n] = b->bytes[off + n];
    if (b->after_read != nullptr && b->after_read_budget != 0)
    {
        --b->after_read_budget;
        b->after_read(b, off);
    }
    return static_cast<i64>(n);
}

i64 FakeWrite(void* ctx, u64 off, const void* src, u64 len, u64)
{
    auto* b = static_cast<Ctx*>(ctx)->backing;
    ++b->write_calls;
    if (b->block_first_write.exchange(false))
    {
        b->first_write_in_flight = true;
        while (!b->release_first_write)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        b->first_write_done = true;
        return -5; // -EIO: transient, the page goes dirty again
    }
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

// write(2) of `value` over page `index` of the backing file, then the note
// every write path issues after the backend write (PageCacheNoteFileWrite).
u64 g_note_ino = 0;
void WritePage(FakeBacking* b, u64 index, u8 value)
{
    std::vector<u8> page(kPageSize, value);
    if (b->bytes.size() < (index + 1) * kPageSize)
        b->bytes.resize((index + 1) * kPageSize);
    std::memcpy(b->bytes.data() + index * kPageSize, page.data(), kPageSize);
    PageCacheNoteFileWrite(MakeId(g_note_ino), index * kPageSize, page.data(), kPageSize);
}

void WriteSamePage(FakeBacking* b, u64 offset)
{
    WritePage(b, offset / kPageSize, 0xBB);
}

void WriteOtherPage(FakeBacking* b, u64)
{
    WritePage(b, 1, 0xCC);
}

void TruncateToZero(FakeBacking* b, u64)
{
    b->bytes.clear();
    PageCacheNoteFileTruncate(MakeId(g_note_ino), 0);
}

u8 FirstByteOf(PhysAddr frame)
{
    return *static_cast<const u8*>(PhysToVirt(frame));
}

// B7: the write lands between the fill's read and its insert.
void TestWriteDuringFillIsNotLost()
{
    static FakeBacking b{};
    b.bytes.assign(2 * kPageSize, 0xAA);
    b.after_read = &WriteSamePage;
    b.after_read_budget = 1;
    static Ctx ctx{&b, 0};
    g_note_ino = 1;
    PageCacheFile* f = PageCacheFileOpen(MakeId(1), 2 * kPageSize, &kOps, &ctx);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    PhysAddr frame = kNullFrame;
    bool cached = false;
    EXPECT_TRUE(PageCacheGetPage(f, 0, true, &frame, &cached) == PageCacheGetStatus::Ok);
    EXPECT_TRUE(cached);
    EXPECT_EQ(FirstByteOf(frame), 0xBBu); // the write, not the pre-write read
    EXPECT_EQ(b.read_calls, 2u);          // one stale read dropped, one re-read
    PageRefRelease(frame);
    // A later fault hits the cached page: still the written bytes.
    EXPECT_TRUE(PageCacheGetPage(f, 0, true, &frame, &cached) == PageCacheGetStatus::Ok);
    EXPECT_EQ(FirstByteOf(frame), 0xBBu);
    EXPECT_EQ(b.read_calls, 2u);
    PageRefRelease(frame);
    PageCacheFileRelease(f);
    EXPECT_EQ(ctx.destroys, 1u);
}

// B7: a write to ANOTHER page of the file does not force a re-read.
void TestWriteToOtherPageDoesNotRetry()
{
    static FakeBacking b{};
    b.bytes.assign(2 * kPageSize, 0xAA);
    b.after_read = &WriteOtherPage;
    b.after_read_budget = 1;
    static Ctx ctx{&b, 0};
    g_note_ino = 2;
    PageCacheFile* f = PageCacheFileOpen(MakeId(2), 2 * kPageSize, &kOps, &ctx);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    PhysAddr frame = kNullFrame;
    bool cached = false;
    EXPECT_TRUE(PageCacheGetPage(f, 0, true, &frame, &cached) == PageCacheGetStatus::Ok);
    EXPECT_EQ(FirstByteOf(frame), 0xAAu);
    EXPECT_EQ(b.read_calls, 1u);
    PageRefRelease(frame);
    PageCacheFileRelease(f);
}

// B7: a truncate during the fill: the page is past EOF now.
void TestTruncateDuringFillIsBeyondEof()
{
    static FakeBacking b{};
    b.bytes.assign(kPageSize, 0xAA);
    b.after_read = &TruncateToZero;
    b.after_read_budget = 1;
    static Ctx ctx{&b, 0};
    g_note_ino = 3;
    PageCacheFile* f = PageCacheFileOpen(MakeId(3), kPageSize, &kOps, &ctx);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    const u64 pages_before = PageCacheStatsRead().pages;
    PhysAddr frame = kNullFrame;
    bool cached = false;
    EXPECT_TRUE(PageCacheGetPage(f, 0, true, &frame, &cached) == PageCacheGetStatus::BeyondEof);
    EXPECT_EQ(PageCacheStatsRead().pages, pages_before); // nothing published
    PageCacheFileRelease(f);
}

// B7: a fill that loses every race is never published; a MAP_SHARED fault
// fails, a MAP_PRIVATE one gets its own copy.
void TestFillThatKeepsLosingIsNeverCached()
{
    static FakeBacking b{};
    b.bytes.assign(kPageSize, 0xAA);
    b.after_read = &WriteSamePage;
    b.after_read_budget = 1000;
    static Ctx ctx{&b, 0};
    g_note_ino = 4;
    PageCacheFile* f = PageCacheFileOpen(MakeId(4), kPageSize, &kOps, &ctx);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    const u64 pages_before = PageCacheStatsRead().pages;
    PhysAddr frame = kNullFrame;
    bool cached = false;
    EXPECT_TRUE(PageCacheGetPage(f, 0, true, &frame, &cached) == PageCacheGetStatus::IoError);
    EXPECT_EQ(b.read_calls, 8u); // kFillAttempts
    EXPECT_EQ(PageCacheStatsRead().pages, pages_before);
    EXPECT_TRUE(PageCacheGetPage(f, 0, false, &frame, &cached) == PageCacheGetStatus::Ok);
    EXPECT_FALSE(cached);
    EXPECT_EQ(PageCacheStatsRead().pages, pages_before);
    if (frame != kNullFrame)
        FreeFrame(frame); // a private copy belongs to the caller
    PageCacheFileRelease(f);
}

// B22: a mapped page left wholly past EOF by a truncate takes a store; the
// writeback discards it instead of failing the flush and the file.
void TestStorePastEofAfterTruncateIsDiscarded()
{
    static FakeBacking b{};
    b.bytes.assign(2 * kPageSize, 0x11);
    static Ctx ctx{&b, 0};
    PageCacheFile* f = PageCacheFileOpen(MakeId(5), 2 * kPageSize, &kOps, &ctx);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    PhysAddr frame = kNullFrame; // page 1 stays mapped throughout
    bool cached = false;
    EXPECT_TRUE(PageCacheGetPage(f, 1, true, &frame, &cached) == PageCacheGetStatus::Ok);
    EXPECT_TRUE(cached);
    // ftruncate(fd, 4096): page 1 is zeroed and clean but stays mapped.
    b.bytes.resize(kPageSize);
    PageCacheNoteFileTruncate(MakeId(5), kPageSize);
    EXPECT_EQ(FirstByteOf(frame), 0x00u);
    // The mapping stores past EOF; msync sees a dirty page past the end.
    std::memset(PhysToVirt(frame), 0x77, kPageSize);
    PageCacheNoteFrameDirty(frame);
    const u64 dropped_before = PageCacheStatsRead().dropped_dirty_pages;
    EXPECT_EQ(PageCacheWriteback(f), 0);
    EXPECT_EQ(b.bytes.size(), static_cast<u64>(kPageSize)); // never re-extended
    EXPECT_EQ(b.write_calls.load(), 0u);
    PageRefRelease(frame);
    PageCacheFileRelease(f);
    EXPECT_EQ(ctx.destroys, 1u); // torn down normally, not refused as unwritable
    EXPECT_EQ(PageCacheStatsRead().dropped_dirty_pages, dropped_before);
}

// B23: a second flush while the first one's write is still running.
std::atomic<i64> g_second_result{1};
std::atomic<bool> g_second_done{false};
std::atomic<bool> g_backing_had_data_at_second_return{false};

void Sleep1ms()
{
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
}

void TestSecondFlushWaitsForInFlightWriteback()
{
    InstallHostWritebackWait(&Sleep1ms);
    static FakeBacking b{};
    b.bytes.assign(kPageSize, 0x00);
    static Ctx ctx{&b, 0};
    PageCacheFile* f = PageCacheFileOpen(MakeId(6), kPageSize, &kOps, &ctx);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    PhysAddr frame = kNullFrame;
    bool cached = false;
    EXPECT_TRUE(PageCacheGetPage(f, 0, true, &frame, &cached) == PageCacheGetStatus::Ok);
    std::memset(PhysToVirt(frame), 0x5A, kPageSize);
    PageCacheNoteFrameDirty(frame);
    PageRefRelease(frame);

    b.block_first_write = true;
    std::atomic<i64> first_result{1};
    std::thread first([&] { first_result = PageCacheWriteback(f); });
    while (!b.first_write_in_flight)
        Sleep1ms();
    std::thread second(
        [&]
        {
            const i64 r = PageCacheWriteback(f);
            g_backing_had_data_at_second_return = (b.bytes[0] == 0x5A && b.bytes[kPageSize - 1] == 0x5A);
            g_second_result = r;
            g_second_done = true;
        });
    // The first write is still running: the second flush must not be done.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    const bool second_done_early = g_second_done.load();
    b.release_first_write = true;
    first.join();
    second.join();
    EXPECT_FALSE(second_done_early);
    EXPECT_EQ(first_result.load(), -5);   // its write failed
    EXPECT_EQ(g_second_result.load(), 0); // ...so the second wrote the page itself
    EXPECT_TRUE(g_backing_had_data_at_second_return.load());
    EXPECT_EQ(b.write_calls.load(), 2u);
    EXPECT_EQ(PageCacheStatsRead().dirty_pages, 0u);
    PageCacheFileRelease(f);
    EXPECT_EQ(ctx.destroys, 1u);
    InstallHostWritebackWait(nullptr);
}

// Without a wait (host build, no hook) the flush reports EIO rather than a
// success it cannot vouch for.
void TestNoWaitPossibleReportsEio()
{
    static FakeBacking b{};
    b.bytes.assign(kPageSize, 0x00);
    static Ctx ctx{&b, 0};
    PageCacheFile* f = PageCacheFileOpen(MakeId(7), kPageSize, &kOps, &ctx);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;
    PhysAddr frame = kNullFrame;
    bool cached = false;
    EXPECT_TRUE(PageCacheGetPage(f, 0, true, &frame, &cached) == PageCacheGetStatus::Ok);
    PageCacheNoteFrameDirty(frame);
    PageRefRelease(frame);
    b.block_first_write = true;
    std::thread first([&] { (void)PageCacheWriteback(f); });
    while (!b.first_write_in_flight)
        Sleep1ms();
    const i64 second = PageCacheWriteback(f);
    b.release_first_write = true;
    first.join();
    EXPECT_EQ(second, -5);
    EXPECT_EQ(PageCacheWriteback(f), 0); // the page the first left dirty
    PageCacheFileRelease(f);
}

} // namespace

int main()
{
    TestWriteDuringFillIsNotLost();
    TestWriteToOtherPageDoesNotRetry();
    TestTruncateDuringFillIsBeyondEof();
    TestFillThatKeepsLosingIsNeverCached();
    TestStorePastEofAfterTruncateIsDiscarded();
    TestSecondFlushWaitsForInFlightWriteback();
    TestNoWaitPossibleReportsEio();
    return duetos_host_test::finish_main("mm_page_cache_w3ua2");
}
