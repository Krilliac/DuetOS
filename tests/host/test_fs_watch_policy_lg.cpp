// LG-fs-watch host test: the pure policy and cookie pieces of the file-change
// notification lane.
//   - kernel/fs/fs_watch.cpp: FsWatchNewCookie (non-zero, unique) and
//     FsWatchPublishRename (one cookie shared by the MovedFrom/MovedTo pair,
//     every other event carries cookie 0). deep-pass B50.
//   - kernel/subsystems/win32/dir_notify_quota.h: per-owner quota plus the
//     reserve for owners with no subscription (deep-pass B-S23).
//   - kernel/subsystems/linux/fanotify_validate.h: permission classes and
//     permission masks are refused instead of accepted and never enforced
//     (deep-pass B-U13).

#include "host_test_helper.h"

#include "fs/fs_watch.h"
#include "subsystems/linux/fanotify_validate.h"
#include "subsystems/win32/dir_notify_quota.h"
#include "sync/spinlock.h"

#include <set>
#include <string>
#include <vector>

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace
{
using namespace duetos;
using namespace duetos::fs;
using namespace duetos::subsystems;

struct Seen
{
    std::string path;
    u32 mask;
    u32 cookie;
};
std::vector<Seen> g_seen;

void VolumeSink(FsWatchVolume volume, const char* path, u32 mask)
{
    g_seen.push_back(Seen{path, mask, volume.cookie});
}

void TestCookie()
{
    std::set<u32> cookies;
    for (int i = 0; i < 1000; ++i)
    {
        const u32 c = FsWatchNewCookie();
        EXPECT_TRUE(c != 0u);
        EXPECT_TRUE(cookies.insert(c).second);
    }

    FsWatchResetForTest();
    g_seen.clear();
    EXPECT_TRUE(FsWatchRegisterVolumeSink(&VolumeSink));
    FsWatchPublishRename(FsWatchVolume{1, 0}, "/a", "/b");
    FsWatchPublishRename(FsWatchVolume{1, 0}, "/c", "/d");
    FsWatchPublishOnVolume(FsWatchVolume{1, 0}, "/e", FsWatchMask::kCreate);
    EXPECT_EQ(g_seen.size(), 5u);
    EXPECT_EQ(g_seen[0].mask, FsWatchMask::kMovedFrom);
    EXPECT_EQ(g_seen[1].mask, FsWatchMask::kMovedTo);
    EXPECT_STREQ(g_seen[0].path.c_str(), "/a");
    EXPECT_STREQ(g_seen[1].path.c_str(), "/b");
    EXPECT_TRUE(g_seen[0].cookie != 0u);
    EXPECT_EQ(g_seen[0].cookie, g_seen[1].cookie);
    EXPECT_TRUE(g_seen[2].cookie != 0u);
    EXPECT_EQ(g_seen[2].cookie, g_seen[3].cookie);
    EXPECT_TRUE(g_seen[0].cookie != g_seen[2].cookie);
    EXPECT_EQ(g_seen[4].cookie, 0u);
    FsWatchResetForTest();
}

struct Row
{
    bool in_use;
    const int* owner;
};

void TestDirNotifyQuota()
{
    using namespace duetos::subsystems::win32;
    int a = 0;
    int b = 0;
    int c = 0;
    Row pool[kDirNotifyPoolCap] = {};
    auto admit = [&](const int* who)
    {
        u32 owned = 0;
        u32 freed = 0;
        DirNotifyCount(pool, kDirNotifyPoolCap, who, &owned, &freed);
        return DirNotifyAdmit(owned, freed);
    };
    auto take = [&](const int* who)
    {
        for (auto& r : pool)
            if (!r.in_use)
            {
                r = Row{true, who};
                return true;
            }
        return false;
    };

    // One owner is capped well below the pool.
    u32 got = 0;
    while (admit(&a) && take(&a))
        ++got;
    EXPECT_EQ(got, kDirNotifyPerOwnerCap);
    // Other owners still get slots: a second owner reaches its cap too.
    u32 got_b = 0;
    while (admit(&b) && take(&b))
        ++got_b;
    EXPECT_TRUE(got_b >= 1u);
    // A third owner with nothing yet is never starved while a slot is free.
    u32 freed = 0;
    for (auto& r : pool)
        if (!r.in_use)
            ++freed;
    EXPECT_TRUE(freed > 0u);
    EXPECT_TRUE(admit(&c));
    EXPECT_TRUE(take(&c));
    // The reserve is not available to an owner that already holds a slot.
    Row small[kDirNotifyPoolCap] = {};
    small[0] = Row{true, &a};
    for (u32 i = 1; i < kDirNotifyPoolCap - kDirNotifyReserveSlots; ++i)
        small[i] = Row{true, &b};
    u32 owned = 0;
    DirNotifyCount(small, kDirNotifyPoolCap, &a, &owned, &freed);
    EXPECT_EQ(owned, 1u);
    EXPECT_EQ(freed, kDirNotifyReserveSlots);
    EXPECT_TRUE(!DirNotifyAdmit(owned, freed));
    DirNotifyCount(small, kDirNotifyPoolCap, &c, &owned, &freed);
    EXPECT_TRUE(DirNotifyAdmit(owned, freed));
    EXPECT_TRUE(!DirNotifyAdmit(0, 0));
}

void TestFanotifyValidation()
{
    using namespace duetos::subsystems::linux::internal;
    EXPECT_TRUE(FanotifyInitClassSupported(0));
    EXPECT_TRUE(FanotifyInitClassSupported(0x1 | 0x2)); // CLOEXEC | NONBLOCK
    EXPECT_TRUE(!FanotifyInitClassSupported(0x4));      // FAN_CLASS_CONTENT
    EXPECT_TRUE(!FanotifyInitClassSupported(0x8));      // FAN_CLASS_PRE_CONTENT
    EXPECT_TRUE(!FanotifyInitClassSupported(0xC));
    EXPECT_TRUE(FanotifyMarkMaskSupported(0x2 | 0x100 | 0x200 | 0x40000000));
    EXPECT_TRUE(!FanotifyMarkMaskSupported(0x10000)); // FAN_OPEN_PERM
    EXPECT_TRUE(!FanotifyMarkMaskSupported(0x20000)); // FAN_ACCESS_PERM
    EXPECT_TRUE(!FanotifyMarkMaskSupported(0x40000)); // FAN_OPEN_EXEC_PERM
    EXPECT_TRUE(!FanotifyMarkMaskSupported(0x2 | 0x10000));
}

} // namespace

int main()
{
    TestCookie();
    TestDirNotifyQuota();
    TestFanotifyValidation();
    return duetos_host_test::finish_main("fs_watch_policy_lg");
}
