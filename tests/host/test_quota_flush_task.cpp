// tests/host/test_quota_flush_task.cpp
//
// The task that keeps /QUOTA.DAT up to date (fs/quota_policy_kernel.cpp): when
// the file cannot be written it backs off and warns once per failure streak,
// and with no quota left to keep it goes idle without reading the clock.
//
// quota_policy_kernel.cpp and the quota TUs are the real ones. The scheduler is
// a stub on simulated time: a wait advances it, and the task's endless loop is
// left by an exception once the simulated time is over or the task goes idle.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "fs/quota.h"
#include "fs/quota_bridge.h"
#include "fs/quota_policy.h"
#include "fs/system_reserved.h"
#include "log/klog.h"
#include "proc/credentials.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "time/tick.h"
#include "time/timekeeper.h"

#include <cstring>
#include <string>

using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::fs::quota;
namespace dfs = duetos::fs;

namespace
{

constexpr u64 kTicksPerSecond = 100u;

struct TimeUp
{
};
struct WentIdle
{
};

u64 g_ticks = 1000u;     // simulated time
u64 g_stop_at = 0u;      // a wait past this ends the run
u64 g_event_at = 0u;     // when g_event runs, on another task
u32 g_sleeps = 0u;       // times the task slept
u32 g_clock_reads = 0u;  // CMOS clock samples
u32 g_warnings = 0u;     // WARN lines
u32 g_write_tries = 0u;  // creates of the staging file
u32 g_wakeups = 0u;      // times the idle task was woken
bool g_exempt = false;   // the hung-task detector was told about the idle wait
bool g_disk_ok = true;   // the volume takes writes
std::string g_quota_dat; // what is on disk
std::string g_staging;
duetos::sched::TaskEntry g_task = nullptr;
void (*g_event)() = nullptr;
dfs::fat32::Volume g_volume{};

// The task waits `ticks`, or until a save signals it when it is `wakeable`.
// True when it was signalled.
bool PassTime(u64 ticks, bool wakeable)
{
    ++g_sleeps;
    const u64 until = g_ticks + ticks;
    bool woken = false;
    if (g_event != nullptr && g_event_at < until)
    {
        void (*event)() = g_event;
        g_event = nullptr;
        g_ticks = g_event_at;
        const u32 wakeups = g_wakeups;
        event();
        woken = wakeable && g_wakeups != wakeups;
    }
    g_ticks = woken ? g_ticks : until;
    if (g_ticks >= g_stop_at)
    {
        throw TimeUp{};
    }
    return woken;
}

} // namespace

// ----- kernel services --------------------------------------------------------

namespace duetos::sched
{
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
void SchedSleepTicks(u64 ticks)
{
    (void)PassTime(ticks, false);
}
bool CondvarWaitTimeout(Condvar*, Mutex*, u64 ticks)
{
    return PassTime(ticks, true);
}
void CondvarWait(Condvar*, Mutex*)
{
    throw WentIdle{};
}
void SchedExemptCurrentFromHungTask()
{
    g_exempt = true;
}
u64 CondvarBroadcast(Condvar*)
{
    ++g_wakeups;
    return 0u;
}
TaskCreateResult SchedCreate(TaskEntry entry, void*, const char*, TaskPriority)
{
    g_task = entry;
    return TaskCreateResult{};
}
} // namespace duetos::sched

namespace duetos::time
{
u64 TickCount()
{
    return g_ticks;
}
u64 RealtimeUnixFloored()
{
    ++g_clock_reads;
    return 1800000000u + g_ticks / kTicksPerSecond;
}
} // namespace duetos::time

namespace duetos::core
{
Process* CurrentProcess()
{
    static Process program{};
    return &program;
}
bool CredentialInspectExact(CredentialKey, CredentialSnapshot* out)
{
    *out = CredentialSnapshot{};
    return true;
}
void Log(LogLevel level, const char*, const char*, const char*, u32)
{
    g_warnings += (level == LogLevel::Warn) ? 1u : 0u;
}
} // namespace duetos::core

namespace duetos::fs
{
SystemFileWriteScope::SystemFileWriteScope(const fat32::Volume* volume) : m_volume(volume) {}
SystemFileWriteScope::~SystemFileWriteScope()
{
    (void)m_volume;
    (void)m_slot;
    (void)m_ownsLock;
}

namespace fat32
{
const Volume* Fat32SystemVolume()
{
    return &g_volume;
}
u32 Fat32VolumeCount()
{
    return 1u;
}
const Volume* Fat32Volume(u32 index)
{
    return index == 0u ? &g_volume : nullptr;
}
bool Fat32DeleteAtPath(const Volume*, const char*)
{
    return true;
}
i64 Fat32CreateAtPath(const Volume*, const char*, const void* buf, u64 len)
{
    ++g_write_tries;
    if (!g_disk_ok)
    {
        return -1;
    }
    g_staging.assign(static_cast<const char*>(buf), len);
    return static_cast<i64>(len);
}
bool Fat32RenameAtPathOverwrite(const Volume*, const char*, const char*)
{
    g_quota_dat = g_staging;
    return true;
}
bool Fat32LookupPath(const Volume*, const char*, DirEntry*)
{
    return false;
}
i64 Fat32ReadFile(const Volume*, const DirEntry*, void*, u64)
{
    return -1;
}
u64 Fat32OrphanBlocks(const Volume*, u32, u32)
{
    return 0u;
}
namespace internal
{
bool Fat32SystemWriteActive(const Volume&)
{
    return false;
}
} // namespace internal
} // namespace fat32
} // namespace duetos::fs

namespace
{

const QuotaHookTarget kVolume{QuotaHookBackend::Fat32, 0u, nullptr};

// Run the flush task for `seconds` of simulated time. True when it went idle.
bool RunTask(u64 seconds)
{
    g_sleeps = 0u;
    g_clock_reads = 0u;
    g_write_tries = 0u;
    g_stop_at = g_ticks + seconds * kTicksPerSecond;
    if (g_task == nullptr)
    {
        return false;
    }
    try
    {
        g_task(nullptr);
    }
    catch (const TimeUp&)
    {
        return false;
    }
    catch (const WentIdle&)
    {
        return true;
    }
    return false;
}

void TestBackOffAndOneWarning()
{
    EXPECT_EQ(QuotaPolicyEnable("/disk/0"), QuotaPolicyStatus::Ok);
    QuotaPolicyOnMount("/disk/0", dfs::FsType::Fat32, 0u, 1u);
    EXPECT_EQ(QuotaPolicySetLimit("/disk/0", 0u, 0u, 1u << 20, 0u, 0u), QuotaPolicyStatus::Ok);
    EXPECT_TRUE(QuotaPolicySave());
    EXPECT_TRUE(g_task != nullptr);
    EXPECT_STREQ(g_quota_dat.c_str(), "DQ1\nv /disk/0\nu 0 0 256 0 0 0 0 0 0\n");

    // The volume is full for an hour.
    g_disk_ok = false;
    EXPECT_TRUE(QuotaHookCharge(kVolume, 0u, 0u, 4096u));
    EXPECT_FALSE(RunTask(3600u));
    EXPECT_EQ(g_warnings, 1u);
    EXPECT_TRUE(g_write_tries >= 5u);  // it keeps trying,
    EXPECT_TRUE(g_write_tries <= 20u); // but not every five seconds
    // An orderly shutdown tries again whatever the back-off says.
    const u32 tries = g_write_tries;
    EXPECT_FALSE(QuotaPolicyFlush());
    EXPECT_EQ(g_write_tries, tries + 1u);
    EXPECT_EQ(g_warnings, 1u);

    // It recovers within the longest pause, and is prompt again after that.
    g_disk_ok = true;
    EXPECT_FALSE(RunTask(600u));
    EXPECT_STREQ(g_quota_dat.c_str(), "DQ1\nv /disk/0\nu 0 0 256 0 0 1 0 0 0\n");
    EXPECT_TRUE(QuotaHookCharge(kVolume, 0u, 0u, 4096u));
    EXPECT_FALSE(RunTask(11u));
    EXPECT_STREQ(g_quota_dat.c_str(), "DQ1\nv /disk/0\nu 0 0 256 0 0 2 0 0 0\n");
    EXPECT_EQ(g_warnings, 1u);

    // A new failure after a success is news.
    g_disk_ok = false;
    EXPECT_TRUE(QuotaHookCharge(kVolume, 0u, 0u, 4096u));
    EXPECT_FALSE(RunTask(3600u));
    EXPECT_EQ(g_warnings, 2u);
    g_disk_ok = true;
    EXPECT_TRUE(QuotaPolicyFlush());
}

void FailingAdminSave()
{
    EXPECT_FALSE(QuotaPolicySave());
}
void DiskRecoversAndAdminSaves()
{
    g_disk_ok = true;
    EXPECT_EQ(QuotaPolicySetLimit("/disk/0", 0u, 0u, 2u << 20, 0u, 0u), QuotaPolicyStatus::Ok);
    EXPECT_TRUE(QuotaPolicySave());
    // Charged after that save, so only the task can write it.
    EXPECT_TRUE(QuotaHookCharge(kVolume, 0u, 0u, 4096u));
}

// Any save that works ends the back-off, not only the task's own.
void TestAdminSaveEndsBackOff()
{
    g_disk_ok = false;
    EXPECT_TRUE(QuotaHookCharge(kVolume, 0u, 0u, 4096u));
    g_event_at = g_ticks + 2800u * kTicksPerSecond;
    g_event = &DiskRecoversAndAdminSaves;
    EXPECT_FALSE(RunTask(2811u));
    EXPECT_TRUE(g_event == nullptr);
    EXPECT_STREQ(g_quota_dat.c_str(), "DQ1\nv /disk/0\nu 0 0 512 0 0 5 0 0 0\n");

    // One that fails does not make the task hurry.
    g_disk_ok = false;
    EXPECT_TRUE(QuotaHookCharge(kVolume, 0u, 0u, 4096u));
    g_event_at = g_ticks + 2800u * kTicksPerSecond;
    g_event = &FailingAdminSave;
    EXPECT_FALSE(RunTask(3600u));
    EXPECT_TRUE(g_event == nullptr);
    EXPECT_TRUE(g_write_tries >= 5u);
    EXPECT_TRUE(g_write_tries <= 21u);
    g_disk_ok = true;
    EXPECT_TRUE(QuotaPolicyFlush());
}

void TestIdleWhenNothingIsLeft()
{
    // `quota off` could not be saved: the task still has to write that.
    g_disk_ok = false;
    EXPECT_EQ(QuotaPolicyDisable("/disk/0"), QuotaPolicyStatus::Ok);
    EXPECT_FALSE(QuotaPolicySave());
    EXPECT_FALSE(RunTask(3600u));
    EXPECT_TRUE(g_write_tries >= 5u);

    // Saved: nothing left to do, and no reason to read the CMOS clock.
    g_disk_ok = true;
    EXPECT_TRUE(QuotaPolicySave());
    EXPECT_STREQ(g_quota_dat.c_str(), "DQ1\n");
    EXPECT_TRUE(RunTask(3600u));
    EXPECT_TRUE(g_exempt); // idle for hours is not hung
    EXPECT_TRUE(g_sleeps <= 1u);
    EXPECT_EQ(g_clock_reads, 0u);
    EXPECT_EQ(g_write_tries, 0u);
    QuotaPolicyMount m{};
    EXPECT_FALSE(QuotaPolicyGet(0u, &m));
    EXPECT_TRUE(QuotaPolicyFlush());
    EXPECT_EQ(g_clock_reads, 0u);

    // The next `quota on` wakes it, and it does not go idle again.
    const u32 wakeups = g_wakeups;
    EXPECT_EQ(QuotaPolicyEnable("/disk/0"), QuotaPolicyStatus::Ok);
    EXPECT_TRUE(QuotaPolicySave());
    EXPECT_TRUE(g_wakeups > wakeups);
    EXPECT_FALSE(RunTask(60u));
}

} // namespace

int main()
{
    TestBackOffAndOneWarning();
    TestAdminSaveEndsBackOff();
    TestIdleWhenNothingIsLeft();
    return duetos_host_test::finish_main("quota_flush_task");
}
