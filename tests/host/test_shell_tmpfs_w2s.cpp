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

thread_local u64 t_caller_key = 0;
u64 TestCallerKey()
{
    return t_caller_key;
}

u32 CountListed()
{
    u32 live = 0;
    fs::TmpFsEnumerate([](const char*, u32, void* c) { ++*static_cast<u32*>(c); }, &live);
    return live;
}

// A pipe handoff file is private to the caller key that wrote it: no
// other key (another shell chain) can read, list, overwrite, unlink,
// rename or squat it, and nobody can make a public file in the prefix.
void TestPrivateFilesInvisibleToOthers()
{
    fs::TmpFsSetCallerKeyFn(nullptr);
    EXPECT_FALSE(fs::TmpFsWritePrivate("__pipe01__", "x", 1)); // no identity

    fs::TmpFsSetCallerKeyFn(&TestCallerKey);
    t_caller_key = 1;
    EXPECT_TRUE(fs::TmpFsWritePrivate("__pipe01__", "secret", 6));
    EXPECT_FALSE(fs::TmpFsWritePrivate("w2s_public", "x", 1)); // not in the prefix
    char out[16] = {};
    u32 n = 0;
    EXPECT_TRUE(fs::TmpFsReadCopy("__pipe01__", out, sizeof(out), &n));
    EXPECT_EQ(n, 6u);
    EXPECT_EQ(CountListed(), 1u);

    t_caller_key = 2;
    EXPECT_FALSE(fs::TmpFsReadCopy("__pipe01__", out, sizeof(out), &n));
    EXPECT_FALSE(fs::TmpFsRead("__pipe01__", nullptr, &n));
    EXPECT_EQ(CountListed(), 0u);
    EXPECT_FALSE(fs::TmpFsWrite("__pipe01__", "evil", 4));
    EXPECT_FALSE(fs::TmpFsAppend("__pipe01__", "evil", 4));
    EXPECT_FALSE(fs::TmpFsTouch("__pipe01__"));
    EXPECT_FALSE(fs::TmpFsUnlink("__pipe01__"));
    EXPECT_FALSE(fs::TmpFsRename("__pipe01__", "w2s_stolen"));
    EXPECT_FALSE(fs::TmpFsWritePrivate("__pipe01__", "evil", 4)); // name taken
    EXPECT_TRUE(fs::TmpFsWrite("w2s_pub", "p", 1));
    EXPECT_FALSE(fs::TmpFsRename("w2s_pub", "__pipe02__"));
    EXPECT_FALSE(fs::TmpFsTouch("__pipe02__"));
    EXPECT_TRUE(fs::TmpFsUnlink("w2s_pub"));

    t_caller_key = 1;
    EXPECT_TRUE(fs::TmpFsReadCopy("__pipe01__", out, sizeof(out), &n));
    EXPECT_TRUE(std::memcmp(out, "secret", 6) == 0);
    EXPECT_TRUE(fs::TmpFsUnlink("__pipe01__"));
    t_caller_key = 0;
    fs::TmpFsSetCallerKeyFn(nullptr);
}

// Unlink clears the slot, so the next file there cannot see old bytes.
void TestUnlinkZeroesSlot()
{
    EXPECT_TRUE(fs::TmpFsWrite("w2s_zero", "hunter2hunter2", 14));
    EXPECT_TRUE(fs::TmpFsUnlink("w2s_zero"));
    bool clean = true;
    for (u32 i = 0; i < fs::kTmpFsSlotCount; ++i)
    {
        for (u32 j = 0; j < fs::kTmpFsContentMax; ++j)
        {
            clean = clean && fs::g_slots[i].content[j] == '\0';
        }
    }
    EXPECT_TRUE(clean);
}

// An NMI that logs while its CPU holds the lock re-enters through the
// boot.log sink: the operation must fail, not deadlock or panic.
void TestSelfHeldLockFailsInsteadOfDeadlock()
{
    const sync::IrqFlags f = sync::SpinLockAcquire(fs::g_flat_lock);
    EXPECT_FALSE(fs::TmpFsAppend("w2s_nmi", "line", 4));
    EXPECT_FALSE(fs::TmpFsReadCopy("w2s_nmi", nullptr, 0, nullptr));
    sync::SpinLockRelease(fs::g_flat_lock, f);
    EXPECT_TRUE(fs::TmpFsAppend("w2s_nmi", "line", 4));
    EXPECT_TRUE(fs::TmpFsUnlink("w2s_nmi"));
}

} // namespace

int main()
{
    TestConcurrentOwnFilesStayIntact();
    TestReadCopySnapshot();
    TestPrivateFilesInvisibleToOthers();
    TestUnlinkZeroesSlot();
    TestSelfHeldLockFailsInsteadOfDeadlock();
    return duetos_host_test::finish_main("shell_tmpfs_w2s");
}
