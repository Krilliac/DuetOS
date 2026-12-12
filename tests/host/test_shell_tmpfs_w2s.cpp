/*
 * Hosted test for the flat tmpfs API's lock (kernel/fs/tmpfs.cpp compiled
 * verbatim), wave-2 lane w2s.
 *
 * The flat /tmp tier (16 slots) had no synchronisation, but several tasks
 * use it at once: shells on the console input tasks, drsh and scripts
 * (each Dispatch chain now has its own pipe file __pipeNN__), plus the klog
 * line sink appending /tmp/boot.log. Two tasks could claim the same free
 * slot in AllocSlot and overwrite each other's name and content. Threads
 * here create, write, read back and unlink their own files concurrently;
 * each must always read its own bytes. Build under TSan as well as ASan.
 */

#include "host_test_helper.h"

#include "fs/tmpfs.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sync/spinlock.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace duetos;

namespace
{
// Fake spinlocks: one real mutex per lock object, with an owner so the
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

std::mutex g_frames_mu;
std::map<u64, std::unique_ptr<u8[]>> g_frames;
u64 g_next_frame = 0x100000;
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
}
} // namespace duetos::sync

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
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
    return PhysAddr{pa};
}
void FreeFrame(PhysAddr frame)
{
    std::lock_guard<std::mutex> g(g_frames_mu);
    g_frames.erase(frame);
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
} // namespace duetos::mm

// The flat tmpfs (and the RamVol sharing its TU), verbatim.
#include "../../kernel/fs/tmpfs.cpp"

namespace
{

// Each thread owns a few names and cycles write / read-back / append /
// unlink on them while the others do the same: never more live files than
// slots (4 threads x 3 names = 12 of 16), so every create must succeed.
void TestConcurrentOwnFilesStayIntact()
{
    constexpr int kThreads = 4;
    constexpr int kNames = 3;
    constexpr int kIters = 1500;
    std::atomic<int> bad{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
    {
        threads.emplace_back(
            [&, t]
            {
                for (int i = 0; i < kIters; ++i)
                {
                    char name[32];
                    std::snprintf(name, sizeof(name), "w2s_t%d_n%d", t, i % kNames);
                    char body[64];
                    const int n = std::snprintf(body, sizeof(body), "thread-%d-iter-%d", t, i);
                    if (!fs::TmpFsWrite(name, body, static_cast<u32>(n)))
                    {
                        bad.fetch_add(1);
                        continue;
                    }
                    if (!fs::TmpFsAppend(name, "!", 1))
                        bad.fetch_add(1);
                    const char* bytes = nullptr;
                    u32 len = 0;
                    // Only this thread touches `name`, so its content is
                    // stable after the locked lookup returns.
                    std::string got;
                    if (fs::TmpFsRead(name, &bytes, &len))
                        got.assign(bytes, len);
                    if (got != std::string(body) + "!")
                        bad.fetch_add(1);
                    if (i % kNames == kNames - 1)
                    {
                        for (int k = 0; k < kNames; ++k)
                        {
                            std::snprintf(name, sizeof(name), "w2s_t%d_n%d", t, k);
                            if (!fs::TmpFsUnlink(name))
                                bad.fetch_add(1);
                        }
                    }
                }
            });
    }
    // A reader enumerating meanwhile (the `ls /tmp` path).
    std::atomic<bool> stop{false};
    std::thread lister(
        [&]
        {
            while (!stop.load())
            {
                fs::TmpFsEnumerate(
                    [](const char* nm, u32, void* cookie)
                    {
                        if (std::strlen(nm) >= fs::kTmpFsNameMax)
                            static_cast<std::atomic<int>*>(cookie)->fetch_add(1);
                    },
                    &bad);
            }
        });
    for (auto& th : threads)
        th.join();
    stop.store(true);
    lister.join();
    EXPECT_EQ(bad.load(), 0);
    u32 live = 0;
    fs::TmpFsEnumerate([](const char*, u32, void* c) { ++*static_cast<u32*>(c); }, &live);
    EXPECT_EQ(live, 0u);
}

void TestReadCopySnapshot()
{
    EXPECT_TRUE(fs::TmpFsWrite("w2s_copy", "hello", 5));
    char out[fs::kTmpFsContentMax] = {};
    u32 n = 0;
    EXPECT_TRUE(fs::TmpFsReadCopy("w2s_copy", out, sizeof(out), &n));
    EXPECT_EQ(n, 5u);
    EXPECT_TRUE(std::memcmp(out, "hello", 5) == 0);
    char small[3] = {};
    EXPECT_TRUE(fs::TmpFsReadCopy("w2s_copy", small, sizeof(small), &n));
    EXPECT_EQ(n, 3u);
    EXPECT_FALSE(fs::TmpFsReadCopy("w2s_none", out, sizeof(out), &n));
    EXPECT_TRUE(fs::TmpFsUnlink("w2s_copy"));
}

} // namespace

int main()
{
    TestConcurrentOwnFilesStayIntact();
    TestReadCopySnapshot();
    return duetos_host_test::finish_main("shell_tmpfs_w2s");
}
