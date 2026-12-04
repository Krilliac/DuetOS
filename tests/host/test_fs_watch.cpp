// Hosted unit tests for kernel/fs/fs_watch.{h,cpp}:
//   - null / duplicate / capacity registration rules
//   - multi-sink fan-out and exact path/mask forwarding
//   - null, empty-path, and zero-mask filtering
//   - lock-free sink invocation and re-entrant register + publish safety

#include "host_test_helper.h"

#include "fs/fs_watch.h"
#include "sync/spinlock.h"

#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace
{

std::mutex g_host_watch_mutex;
thread_local int g_host_lock_depth = 0;

} // namespace

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock&)
{
    // Non-recursive ticket-spinlock semantics: re-entering on the same thread
    // would self-deadlock in the kernel, so fail loudly here if it ever occurs.
    if (g_host_lock_depth != 0)
    {
        std::fprintf(stderr, "FATAL: SpinLockAcquire re-entered while already held\n");
        std::abort();
    }
    g_host_watch_mutex.lock();
    ++g_host_lock_depth;
    return IrqFlags{0};
}

void SpinLockRelease(SpinLock&, IrqFlags)
{
    if (g_host_lock_depth <= 0)
    {
        std::fprintf(stderr, "FATAL: SpinLockRelease called when lock not held\n");
        std::abort();
    }
    --g_host_lock_depth;
    g_host_watch_mutex.unlock();
}

} // namespace duetos::sync

namespace
{

using duetos::u32;
using namespace duetos::fs;

struct EventRecord
{
    int sink_id;
    std::string path;
    u32 mask;
};

std::vector<EventRecord> g_events;
bool g_lock_observed_held_in_sink = false;
int g_reentrant_publish_count = 0;

void ResetHarness()
{
    FsWatchResetForTest();
    g_events.clear();
    g_lock_observed_held_in_sink = false;
    g_reentrant_publish_count = 0;
}

void RecordEvent(int sink_id, const char* path, u32 mask)
{
    if (g_host_lock_depth != 0)
        g_lock_observed_held_in_sink = true;
    g_events.push_back(EventRecord{sink_id, path ? path : "", mask});
}

void Sink0(const char* path, u32 mask)
{
    RecordEvent(0, path, mask);
}
void Sink1(const char* path, u32 mask)
{
    RecordEvent(1, path, mask);
}
void Sink2(const char* path, u32 mask)
{
    RecordEvent(2, path, mask);
}
void Sink3(const char* path, u32 mask)
{
    RecordEvent(3, path, mask);
}
void Sink4(const char* path, u32 mask)
{
    RecordEvent(4, path, mask);
}
void Sink5(const char* path, u32 mask)
{
    RecordEvent(5, path, mask);
}
void Sink6(const char* path, u32 mask)
{
    RecordEvent(6, path, mask);
}
void Sink7(const char* path, u32 mask)
{
    RecordEvent(7, path, mask);
}
void SinkOverflow(const char* path, u32 mask)
{
    RecordEvent(8, path, mask);
}

void LateRegisteredSink(const char* path, u32 mask)
{
    RecordEvent(99, path, mask);
}

void ReentrantSink(const char* path, u32 mask)
{
    RecordEvent(50, path, mask);
    if (g_reentrant_publish_count == 0)
    {
        ++g_reentrant_publish_count;
        // Both operations acquire g_fs_watch_lock; they must not deadlock.
        EXPECT_TRUE(FsWatchRegisterSink(&LateRegisteredSink));
        FsWatchPublish("/tmp/nested", FsWatchMask::kModify | FsWatchMask::kAttrib);
    }
}

void TestNullAndIdempotentRegistration()
{
    ResetHarness();
    EXPECT_EQ(FsWatchSinkCount(), 0u);
    EXPECT_FALSE(FsWatchRegisterSink(nullptr));
    EXPECT_EQ(FsWatchSinkCount(), 0u);

    EXPECT_TRUE(FsWatchRegisterSink(&Sink0));
    EXPECT_EQ(FsWatchSinkCount(), 1u);
    // Re-registering the same callback is idempotent.
    EXPECT_TRUE(FsWatchRegisterSink(&Sink0));
    EXPECT_EQ(FsWatchSinkCount(), 1u);

    FsWatchPublish("/tmp/alpha", FsWatchMask::kCreate);
    EXPECT_EQ(g_events.size(), 1u);
    if (g_events.size() != 1u)
        return;
    EXPECT_EQ(g_events[0].sink_id, 0);
    EXPECT_STREQ(g_events[0].path.c_str(), "/tmp/alpha");
    EXPECT_EQ(g_events[0].mask, FsWatchMask::kCreate);
    EXPECT_FALSE(g_lock_observed_held_in_sink);
}

void TestMultiSinkFanoutAndFiltering()
{
    ResetHarness();
    EXPECT_TRUE(FsWatchRegisterSink(&Sink0));
    EXPECT_TRUE(FsWatchRegisterSink(&Sink1));
    EXPECT_TRUE(FsWatchRegisterSink(&Sink2));
    EXPECT_EQ(FsWatchSinkCount(), 3u);

    // Null path, empty path, and zero mask must be ignored.
    FsWatchPublish(nullptr, FsWatchMask::kCreate);
    FsWatchPublish("", FsWatchMask::kDelete);
    FsWatchPublish("/tmp/ignored", 0u);
    EXPECT_EQ(g_events.size(), 0u);

    const u32 dir_create = FsWatchMask::kCreate | FsWatchMask::kIsDir;
    FsWatchPublish("/tmp/sub", dir_create);
    EXPECT_EQ(g_events.size(), 3u);
    if (g_events.size() != 3u)
        return;
    for (int i = 0; i < 3; ++i)
    {
        EXPECT_EQ(g_events[static_cast<std::size_t>(i)].sink_id, i);
        EXPECT_STREQ(g_events[static_cast<std::size_t>(i)].path.c_str(), "/tmp/sub");
        EXPECT_EQ(g_events[static_cast<std::size_t>(i)].mask, dir_create);
    }

    g_events.clear();
    FsWatchPublish("/tmp/a", FsWatchMask::kMovedFrom);
    FsWatchPublish("/tmp/b", FsWatchMask::kMovedTo);
    EXPECT_EQ(g_events.size(), 6u);
    if (g_events.size() != 6u)
        return;
    EXPECT_EQ(g_events[0].mask, FsWatchMask::kMovedFrom);
    EXPECT_EQ(g_events[3].mask, FsWatchMask::kMovedTo);
    EXPECT_FALSE(g_lock_observed_held_in_sink);
}

void TestCapacityLimit()
{
    ResetHarness();
    static_assert(kFsWatchMaxSinks == 8);
    const FsWatchSinkFn kSinks[kFsWatchMaxSinks] = {
        &Sink0, &Sink1, &Sink2, &Sink3, &Sink4, &Sink5, &Sink6, &Sink7,
    };
    for (u32 i = 0; i < kFsWatchMaxSinks; ++i)
    {
        EXPECT_TRUE(FsWatchRegisterSink(kSinks[i]));
        EXPECT_EQ(FsWatchSinkCount(), i + 1);
    }
    // Distinct sink past capacity must be rejected cleanly.
    EXPECT_FALSE(FsWatchRegisterSink(&SinkOverflow));
    EXPECT_EQ(FsWatchSinkCount(), kFsWatchMaxSinks);
    // Re-registering an existing sink while full remains idempotent.
    EXPECT_TRUE(FsWatchRegisterSink(&Sink3));
    EXPECT_EQ(FsWatchSinkCount(), kFsWatchMaxSinks);

    FsWatchPublish("/disk/0/file.txt", FsWatchMask::kDelete);
    EXPECT_EQ(g_events.size(), static_cast<std::size_t>(kFsWatchMaxSinks));
    for (u32 i = 0; i < kFsWatchMaxSinks; ++i)
    {
        EXPECT_EQ(g_events[i].sink_id, static_cast<int>(i));
        EXPECT_EQ(g_events[i].mask, FsWatchMask::kDelete);
    }
}

void TestLockFreeAndReentrantCallbackSafety()
{
    ResetHarness();
    EXPECT_TRUE(FsWatchRegisterSink(&ReentrantSink));
    EXPECT_TRUE(FsWatchRegisterSink(&Sink1));

    // ReentrantSink registers LateRegisteredSink and publishes "/tmp/nested"
    // during the outer publish. Because the outer publish snaps its sink list
    // and releases g_fs_watch_lock before fan-out:
    //   1. Neither call deadlocks.
    //   2. The nested publish observes LateRegisteredSink (3 sinks total).
    //   3. The outer publish finishes with its original snapshot (Sink1 only,
    //      not LateRegisteredSink).
    FsWatchPublish("/tmp/outer", FsWatchMask::kCreate);

    EXPECT_FALSE(g_lock_observed_held_in_sink);
    EXPECT_EQ(FsWatchSinkCount(), 3u);
    EXPECT_EQ(g_events.size(), 5u);
    if (g_events.size() != 5u)
        return;
    // Event 0: outer -> ReentrantSink
    EXPECT_EQ(g_events[0].sink_id, 50);
    EXPECT_STREQ(g_events[0].path.c_str(), "/tmp/outer");
    // Events 1..3: nested -> ReentrantSink, Sink1, LateRegisteredSink
    EXPECT_EQ(g_events[1].sink_id, 50);
    EXPECT_STREQ(g_events[1].path.c_str(), "/tmp/nested");
    EXPECT_EQ(g_events[2].sink_id, 1);
    EXPECT_STREQ(g_events[2].path.c_str(), "/tmp/nested");
    EXPECT_EQ(g_events[3].sink_id, 99);
    EXPECT_STREQ(g_events[3].path.c_str(), "/tmp/nested");
    EXPECT_EQ(g_events[3].mask, FsWatchMask::kModify | FsWatchMask::kAttrib);
    // Event 4: outer resumes -> Sink1 (LateRegisteredSink was not in outer snapshot)
    EXPECT_EQ(g_events[4].sink_id, 1);
    EXPECT_STREQ(g_events[4].path.c_str(), "/tmp/outer");

    // Reset clears all sinks.
    FsWatchResetForTest();
    EXPECT_EQ(FsWatchSinkCount(), 0u);
    g_events.clear();
    FsWatchPublish("/tmp/after_reset", FsWatchMask::kCreate);
    EXPECT_EQ(g_events.size(), 0u);
}

} // namespace

int main()
{
    TestNullAndIdempotentRegistration();
    TestMultiSinkFanoutAndFiltering();
    TestCapacityLimit();
    TestLockFreeAndReentrantCallbackSafety();
    return ::duetos_host_test::finish_main("test_fs_watch");
}
