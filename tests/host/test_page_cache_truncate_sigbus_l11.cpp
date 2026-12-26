// Hosted ASan + UBSan test for L11 Commit 7 (B22: truncate -> SIGBUS past-EOF
// page revocation, strict lock order, truncate_seq TOCTOU guard, dying-AS
// TryRetain skip, multi-owner fork/unsubscribe, and >kWritebackBatch idle drop).

#include "host_test_helper.h"

#include "core/panic.h"
#include "log/klog.h"
#include "mm/cow.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/page_cache.h"
#include "mm/page_cache_core.h"
#include "mm/page_ref.h"
#include "sched/sched.h"

#include <algorithm>
#include <atomic>
#include <condition_variable>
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
    u64 next = 0x200000;
};
FrameWorld g_frames;
std::mutex g_frames_mutex;
std::mutex g_cache_mutex;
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

#include "../../kernel/mm/page_cache.cpp"

namespace
{

struct MockBackend
{
    std::vector<u8> data;
    std::mutex mu;
    std::condition_variable cv;
    bool pause_read = false;
    bool read_entered = false;
    bool resume_read = false;
};

i64 MockRead(void* ctx, u64 offset, void* dst, u64 len, u64 file_size)
{
    auto* b = static_cast<MockBackend*>(ctx);
    {
        std::unique_lock<std::mutex> lk(b->mu);
        if (b->pause_read)
        {
            b->read_entered = true;
            b->cv.notify_all();
            b->cv.wait(lk, [&] { return b->resume_read; });
        }
    }
    const u64 avail = (offset < file_size && offset < b->data.size())
                          ? (std::min(file_size, static_cast<u64>(b->data.size())) - offset)
                          : 0;
    const u64 n = (len < avail) ? len : avail;
    if (n != 0)
    {
        std::memcpy(dst, b->data.data() + offset, static_cast<std::size_t>(n));
    }
    return static_cast<i64>(n);
}

i64 MockWrite(void* ctx, u64 offset, const void* src, u64 len, u64)
{
    auto* b = static_cast<MockBackend*>(ctx);
    if (offset + len > b->data.size())
        b->data.resize(static_cast<std::size_t>(offset + len), 0);
    std::memcpy(b->data.data() + offset, src, static_cast<std::size_t>(len));
    return static_cast<i64>(len);
}

void MockDestroy(void* ctx)
{
    delete static_cast<MockBackend*>(ctx);
}

const mm::PageCacheFileOps kMockOps = {&MockRead, &MockWrite, &MockDestroy};

struct FakeAddressSpace
{
    std::atomic<u64> refcount{1};
    std::map<u64, mm::PhysAddr> mapped_pages; // page index -> frame
    u64 revoke_calls = 0;
    u64 last_first_past_eof = ~u64{0};
    bool observed_cache_lock_held = false;
};

bool FakeTryRetain(void* owner)
{
    auto* as = static_cast<FakeAddressSpace*>(owner);
    u64 cur = as->refcount.load(std::memory_order_acquire);
    while (cur != 0)
    {
        if (as->refcount.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel, std::memory_order_acquire))
            return true;
    }
    return false;
}

void FakeRelease(void* owner)
{
    auto* as = static_cast<FakeAddressSpace*>(owner);
    as->refcount.fetch_sub(1, std::memory_order_acq_rel);
}

void FakeRevokePastEof(void* owner, mm::PageCacheFile*, u64 first_past_eof_page)
{
    auto* as = static_cast<FakeAddressSpace*>(owner);
    // Lock-order proof: page-cache mutex MUST NOT be held during revocation!
    if (g_cache_mutex.try_lock())
    {
        g_cache_mutex.unlock();
    }
    else
    {
        as->observed_cache_lock_held = true;
    }
    ++as->revoke_calls;
    as->last_first_past_eof = first_past_eof_page;
    for (auto it = as->mapped_pages.begin(); it != as->mapped_pages.end();)
    {
        if (it->first >= first_past_eof_page)
        {
            mm::PageRefRelease(it->second);
            it = as->mapped_pages.erase(it);
        }
        else
        {
            ++it;
        }
    }
}

void InstallFakeCallbacks()
{
    const mm::PageCacheMappingCallbacks cb{&FakeTryRetain, &FakeRelease, &FakeRevokePastEof};
    mm::PageCacheSetMappingCallbacks(&cb);
}

mm::PageCacheFileIdentity MakeId(u64 ino)
{
    return mm::PageCacheFileIdentity{0x0003000000000001ULL, ino, 1u, "/tmp/trunc"};
}

void TestShrinkRevokesPastEofAndDropsSlots()
{
    InstallFakeCallbacks();
    const auto id = MakeId(101);
    auto* backend = new MockBackend();
    backend->data.assign(3 * mm::kPageSize, 0x5Au);

    mm::PageCacheFile* f = mm::PageCacheFileOpen(id, 3 * mm::kPageSize, &kMockOps, backend);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;

    FakeAddressSpace as{};
    EXPECT_TRUE(mm::PageCacheSubscribeMapping(f, &as));

    for (u64 idx = 0; idx < 3; ++idx)
    {
        mm::PhysAddr fr = mm::kNullFrame;
        bool cached = false;
        u64 seq = 99;
        EXPECT_TRUE(mm::PageCacheGetPageWithSeq(f, idx, true, &fr, &cached, &seq) == mm::PageCacheGetStatus::Ok);
        EXPECT_TRUE(cached);
        EXPECT_EQ(seq, 0u);
        as.mapped_pages[idx] = fr;
    }
    EXPECT_EQ(mm::PageCacheStatsRead().pages, 3u);

    // Shrink 3 pages -> 1 page: pages 1 and 2 must be revoked (with cache lock
    // NOT held), dropped from the cache, and subsequent faults must return BeyondEof.
    const u64 rev_before = mm::PageCacheStatsRead().truncate_revocations;
    mm::PageCacheNoteFileTruncate(id, mm::kPageSize);
    EXPECT_EQ(as.revoke_calls, 1u);
    EXPECT_EQ(as.last_first_past_eof, 1u);
    EXPECT_FALSE(as.observed_cache_lock_held);
    EXPECT_EQ(as.mapped_pages.size(), 1u);
    EXPECT_TRUE(as.mapped_pages.count(0) == 1u);
    EXPECT_EQ(mm::PageCacheFileTruncateSeq(f), 1u);
    EXPECT_EQ(mm::PageCacheStatsRead().truncate_revocations, rev_before + 1u);
    EXPECT_EQ(mm::PageCacheStatsRead().pages, 1u);

    mm::PhysAddr probe = mm::kNullFrame;
    bool cached = false;
    EXPECT_TRUE(mm::PageCacheGetPage(f, 1, true, &probe, &cached) == mm::PageCacheGetStatus::BeyondEof);
    EXPECT_TRUE(mm::PageCacheGetPage(f, 2, true, &probe, &cached) == mm::PageCacheGetStatus::BeyondEof);

    // Partial-page shrink (100 bytes) keeps page 0 mapped (first_past_eof == 1) and zeroes bytes 100..4095.
    mm::PageCacheNoteFileTruncate(id, 100);
    EXPECT_EQ(as.revoke_calls, 2u);
    EXPECT_EQ(as.last_first_past_eof, 1u);
    EXPECT_EQ(as.mapped_pages.size(), 1u);
    const auto* p0 = static_cast<const u8*>(mm::PhysToVirt(as.mapped_pages[0]));
    EXPECT_EQ(p0[99], 0x5Au);
    EXPECT_EQ(p0[100], 0x00u);

    // Grow 100 -> 2 pages must NOT bump truncate_seq or invoke revoke callback.
    const u64 seq_before_grow = mm::PageCacheFileTruncateSeq(f);
    mm::PageCacheNoteFileTruncate(id, 2 * mm::kPageSize);
    EXPECT_EQ(mm::PageCacheFileTruncateSeq(f), seq_before_grow);
    EXPECT_EQ(as.revoke_calls, 2u);

    // Shrink to 0 must revoke page 0 too (first_past_eof_page == 0) and drop all slots.
    mm::PageCacheNoteFileTruncate(id, 0);
    EXPECT_EQ(as.revoke_calls, 3u);
    EXPECT_EQ(as.last_first_past_eof, 0u);
    EXPECT_EQ(as.mapped_pages.size(), 0u);
    EXPECT_EQ(mm::PageCacheStatsRead().pages, 0u);
    EXPECT_TRUE(mm::PageCacheGetPage(f, 0, true, &probe, &cached) == mm::PageCacheGetStatus::BeyondEof);

    mm::PageCacheUnsubscribeMapping(f, &as);
    mm::PageCacheFileRelease(f);
}

void TestTruncateSeqAndDeadSubscriberAndMultiOwner()
{
    InstallFakeCallbacks();
    const auto id = MakeId(102);
    auto* backend = new MockBackend();
    backend->data.assign(2 * mm::kPageSize, 0x33u);

    mm::PageCacheFile* f = mm::PageCacheFileOpen(id, 2 * mm::kPageSize, &kMockOps, backend);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;

    FakeAddressSpace parent{};
    FakeAddressSpace child{};
    FakeAddressSpace dying{};
    dying.refcount.store(0, std::memory_order_release);

    // Parent has 2 VMAs to the same file (nested subscription count == 2).
    EXPECT_TRUE(mm::PageCacheSubscribeMapping(f, &parent));
    EXPECT_TRUE(mm::PageCacheSubscribeMapping(f, &parent));
    EXPECT_TRUE(mm::PageCacheSubscribeMapping(f, &child));
    EXPECT_TRUE(mm::PageCacheSubscribeMapping(f, &dying));

    mm::PhysAddr fr_p = mm::kNullFrame;
    mm::PhysAddr fr_c = mm::kNullFrame;
    bool cached = false;
    u64 seq_fetched = 0;
    EXPECT_TRUE(mm::PageCacheGetPageWithSeq(f, 1, true, &fr_p, &cached, &seq_fetched) == mm::PageCacheGetStatus::Ok);
    EXPECT_TRUE(mm::PageCacheGetPageWithSeq(f, 1, true, &fr_c, &cached, &seq_fetched) == mm::PageCacheGetStatus::Ok);
    parent.mapped_pages[1] = fr_p;
    child.mapped_pages[1] = fr_c;

    // Truncate to 1 page: both parent and child revoked; dying (refcount==0) skipped safely.
    mm::PageCacheNoteFileTruncate(id, mm::kPageSize);
    EXPECT_NE(mm::PageCacheFileTruncateSeq(f), seq_fetched);
    EXPECT_EQ(parent.revoke_calls, 1u);
    EXPECT_EQ(child.revoke_calls, 1u);
    EXPECT_EQ(dying.revoke_calls, 0u);
    EXPECT_EQ(parent.mapped_pages.size(), 0u);
    EXPECT_EQ(child.mapped_pages.size(), 0u);
    EXPECT_EQ(mm::PageCacheStatsRead().pages, 0u);

    // Unsubscribe 1 of parent's 2 VMAs -> parent is STILL subscribed.
    mm::PageCacheUnsubscribeMapping(f, &parent);
    mm::PageCacheNoteFileTruncate(id, 512);
    EXPECT_EQ(parent.revoke_calls, 2u);
    EXPECT_EQ(child.revoke_calls, 2u);

    // Unsubscribe parent's 2nd VMA -> parent no longer called; child still called.
    mm::PageCacheUnsubscribeMapping(f, &parent);
    mm::PageCacheNoteFileTruncate(id, 0);
    EXPECT_EQ(parent.revoke_calls, 2u);
    EXPECT_EQ(child.revoke_calls, 3u);

    mm::PageCacheUnsubscribeMapping(f, &child);
    mm::PageCacheUnsubscribeMapping(f, &dying);
    mm::PageCacheFileRelease(f);
}

void TestLargeTruncateDropsAllIdleSlotsPastBatch()
{
    InstallFakeCallbacks();
    const auto id = MakeId(103);
    constexpr u64 kPages = 40; // > kWritebackBatch (32)
    auto* backend = new MockBackend();
    backend->data.assign(kPages * mm::kPageSize, 0x77u);

    mm::PageCacheFile* f = mm::PageCacheFileOpen(id, kPages * mm::kPageSize, &kMockOps, backend);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;

    FakeAddressSpace as{};
    EXPECT_TRUE(mm::PageCacheSubscribeMapping(f, &as));
    for (u64 i = 0; i < kPages; ++i)
    {
        mm::PhysAddr fr = mm::kNullFrame;
        bool cached = false;
        EXPECT_TRUE(mm::PageCacheGetPage(f, i, true, &fr, &cached) == mm::PageCacheGetStatus::Ok);
        as.mapped_pages[i] = fr;
    }
    EXPECT_EQ(mm::PageCacheStatsRead().pages, kPages);

    mm::PageCacheNoteFileTruncate(id, 0);
    EXPECT_EQ(as.mapped_pages.size(), 0u);
    EXPECT_EQ(mm::PageCacheStatsRead().pages, 0u);

    mm::PageCacheUnsubscribeMapping(f, &as);
    mm::PageCacheFileRelease(f);
}

void TestConcurrentFillVsShrinkingTruncate()
{
    InstallFakeCallbacks();
    const auto id = MakeId(104);
    auto* backend = new MockBackend();
    backend->data.assign(2 * mm::kPageSize, 0xABu);
    backend->pause_read = true;

    mm::PageCacheFile* f = mm::PageCacheFileOpen(id, 2 * mm::kPageSize, &kMockOps, backend);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;

    mm::PageCacheGetStatus fill_status = mm::PageCacheGetStatus::Ok;
    mm::PhysAddr fill_frame = mm::kNullFrame;
    bool fill_cached = false;

    std::thread reader([&] { fill_status = mm::PageCacheGetPage(f, 1, true, &fill_frame, &fill_cached); });

    {
        std::unique_lock<std::mutex> lk(backend->mu);
        backend->cv.wait(lk, [&] { return backend->read_entered; });
    }
    // Truncate page 1 away while reader is blocked in ops->read.
    mm::PageCacheNoteFileTruncate(id, mm::kPageSize);
    {
        std::lock_guard<std::mutex> lk(backend->mu);
        backend->resume_read = true;
    }
    backend->cv.notify_all();
    reader.join();

    EXPECT_TRUE(fill_status == mm::PageCacheGetStatus::BeyondEof);
    EXPECT_EQ(fill_frame, mm::kNullFrame);
    EXPECT_EQ(mm::PageCacheStatsRead().pages, 0u);

    mm::PageCacheFileRelease(f);
}

void TestFileBackedPteProvenanceAcrossMprotectAndFork()
{
    using namespace duetos::mm;
    const u64 frame_cache = 0x4000ULL;
    const u64 frame_priv = 0x9000ULL;

    // 1. Unbroken MAP_PRIVATE|PROT_WRITE file page faulted read-only with Cow + FileBacked.
    const u64 pte_unbroken = frame_cache | kCowPtePresent | kCowPteUser | kCowPteNoExecute | kCowPteEverWritable |
                             kPageUserCow | kPageUserFileBacked;

    // B1(a): mprotect(PROT_READ) clears Cow while keeping sticky EverWritable;
    // kPageUserFileBacked MUST survive so truncate still revokes this cache page.
    const u64 merged_ro = kCowPtePresent | kCowPteUser | kCowPteNoExecute | kCowPteEverWritable;
    const u64 after_ro = frame_cache | CowApplyProtect(merged_ro, pte_unbroken, /*sharers=*/1u);
    EXPECT_EQ(after_ro & kPageUserCow, 0ULL);
    EXPECT_NE(after_ro & kCowPteEverWritable, 0ULL);
    EXPECT_NE(after_ro & kPageUserFileBacked, 0ULL);

    // mprotect back to PROT_WRITE on a file-backed page (even if sharers==0)
    // must keep Cow + FileBacked rather than granting raw W on the cache frame.
    const u64 merged_rw = merged_ro | kCowPteWritable;
    const u64 after_rw = frame_cache | CowApplyProtect(merged_rw, after_ro, /*sharers=*/0u);
    EXPECT_EQ(after_rw & kCowPteWritable, 0ULL);
    EXPECT_NE(after_rw & kPageUserCow, 0ULL);
    EXPECT_NE(after_rw & kPageUserFileBacked, 0ULL);

    // 2. Write fault breaks COW (Copy or ReuseInPlace): kPageUserFileBacked MUST clear.
    const u64 after_copy = CowCopiedPte(pte_unbroken, frame_priv);
    EXPECT_EQ(after_copy & kPageUserFileBacked, 0ULL);
    EXPECT_EQ(after_copy & kPageUserCow, 0ULL);
    EXPECT_NE(after_copy & kCowPteWritable, 0ULL);

    const u64 after_reuse = CowReusePte(pte_unbroken);
    EXPECT_EQ(after_reuse & kPageUserFileBacked, 0ULL);
    EXPECT_EQ(after_reuse & kPageUserCow, 0ULL);

    // B1(b): fork() AFTER COW break re-sets kPageUserCow on parent and child,
    // but kPageUserFileBacked MUST stay 0 on both so truncate preserves private data.
    const CowForkKind fork_kind = CowClassifyForFork(after_copy, /*deep_copy_required=*/false);
    EXPECT_TRUE(fork_kind == CowForkKind::ShareCow);
    const u64 parent_after_fork = CowParentPteAfterFork(after_copy, fork_kind);
    const u64 child_flags_after_fork = CowChildFlagsForFork(parent_after_fork, fork_kind);
    EXPECT_NE(parent_after_fork & kPageUserCow, 0ULL);
    EXPECT_EQ(parent_after_fork & kPageUserFileBacked, 0ULL);
    EXPECT_NE(child_flags_after_fork & kPageUserCow, 0ULL);
    EXPECT_EQ(child_flags_after_fork & kPageUserFileBacked, 0ULL);

    // 3. fork() of an UNBROKEN file page preserves kPageUserFileBacked on both sides;
    //    DeepCopy (leased) and WipeZero clear kPageUserFileBacked in child.
    const u64 unbroken_parent_fork = CowParentPteAfterFork(pte_unbroken, CowForkKind::ShareCow);
    const u64 unbroken_child_fork = CowChildFlagsForFork(unbroken_parent_fork, CowForkKind::ShareCow);
    EXPECT_NE(unbroken_parent_fork & kPageUserFileBacked, 0ULL);
    EXPECT_NE(unbroken_child_fork & kPageUserFileBacked, 0ULL);
    EXPECT_EQ(CowChildFlagsForFork(pte_unbroken, CowForkKind::DeepCopy) & kPageUserFileBacked, 0ULL);
    EXPECT_EQ(CowChildFlagsForFork(pte_unbroken | kPageUserWipeOnFork, CowForkKind::WipeZero) & kPageUserFileBacked,
              0ULL);
}

void TestManySubscribersAllocationFreeRevoke()
{
    // B2: > 16 subscribers (kStackOwnersCap == 16) must ALL be revoked across
    // fixed stack batches with zero truncation at index 15.
    InstallFakeCallbacks();
    const auto id = MakeId(105);
    auto* backend = new MockBackend();
    backend->data.assign(2 * mm::kPageSize, 0x33u);

    mm::PageCacheFile* f = mm::PageCacheFileOpen(id, 2 * mm::kPageSize, &kMockOps, backend);
    EXPECT_TRUE(f != nullptr);
    if (f == nullptr)
        return;

    constexpr u32 kSubCount = 24;
    std::vector<FakeAddressSpace> subs(kSubCount);
    for (u32 i = 0; i < kSubCount; ++i)
    {
        EXPECT_TRUE(mm::PageCacheSubscribeMapping(f, &subs[i]));
        mm::PhysAddr fr = mm::kNullFrame;
        bool cached = false;
        EXPECT_TRUE(mm::PageCacheGetPage(f, 1, true, &fr, &cached) == mm::PageCacheGetStatus::Ok);
        subs[i].mapped_pages[1] = fr;
    }

    mm::PageCacheNoteFileTruncate(id, mm::kPageSize);
    for (u32 i = 0; i < kSubCount; ++i)
    {
        EXPECT_EQ(subs[i].revoke_calls, 1u);
        EXPECT_EQ(subs[i].last_first_past_eof, 1u);
        EXPECT_EQ(subs[i].mapped_pages.size(), 0u);
        EXPECT_EQ(subs[i].refcount.load(), 1u);
    }
    EXPECT_EQ(mm::PageCacheStatsRead().pages, 0u);

    // Second shrinking truncate to 0 must revisit all 24 subscribers cleanly.
    mm::PageCacheNoteFileTruncate(id, 0);
    for (u32 i = 0; i < kSubCount; ++i)
    {
        EXPECT_EQ(subs[i].revoke_calls, 2u);
        EXPECT_EQ(subs[i].last_first_past_eof, 0u);
        mm::PageCacheUnsubscribeMapping(f, &subs[i]);
    }
    mm::PageCacheFileRelease(f);
}

void TestStaleOpenAfterTruncateDoesNotRaiseEof()
{
    // I11(b): once a shrinking truncate bumped truncate_seq, a stale opener
    // snapshot with an older larger size must not raise cached EOF back up.
    InstallFakeCallbacks();
    const auto id = MakeId(106);
    auto* backend = new MockBackend();
    backend->data.assign(2 * mm::kPageSize, 0x5Au);

    mm::PageCacheFile* f1 = mm::PageCacheFileOpen(id, 2 * mm::kPageSize, &kMockOps, backend);
    EXPECT_TRUE(f1 != nullptr);
    if (f1 == nullptr)
        return;

    mm::PageCacheNoteFileTruncate(id, mm::kPageSize);
    EXPECT_EQ(mm::PageCacheFileSize(f1), mm::kPageSize);
    EXPECT_TRUE(mm::PageCacheFileTruncateSeq(f1) >= 1u);

    // Stale open with pre-truncate 2-page size snapshot.
    auto* stale_backend = new MockBackend();
    mm::PageCacheFile* f2 = mm::PageCacheFileOpen(id, 2 * mm::kPageSize, &kMockOps, stale_backend);
    EXPECT_EQ(f2, f1);
    EXPECT_EQ(mm::PageCacheFileSize(f1), mm::kPageSize);

    mm::PhysAddr fr = mm::kNullFrame;
    bool cached = false;
    EXPECT_TRUE(mm::PageCacheGetPage(f1, 1, true, &fr, &cached) == mm::PageCacheGetStatus::BeyondEof);

    mm::PageCacheFileRelease(f2);
    mm::PageCacheFileRelease(f1);
}

} // namespace

int main()
{
    TestShrinkRevokesPastEofAndDropsSlots();
    TestTruncateSeqAndDeadSubscriberAndMultiOwner();
    TestLargeTruncateDropsAllIdleSlotsPastBatch();
    TestConcurrentFillVsShrinkingTruncate();
    TestFileBackedPteProvenanceAcrossMprotectAndFork();
    TestManySubscribersAllocationFreeRevoke();
    TestStaleOpenAfterTruncateDoesNotRaiseEof();
    return duetos_host_test::finish_main("page_cache_truncate_sigbus_l11");
}
