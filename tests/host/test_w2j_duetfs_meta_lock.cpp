// Hosted ASan + UBSan test, wave-2 lane w2j: the kernel half of the DuetFS
// metadata lock (kernel/fs/duetfs_block_dev.cpp duetos_duetfs_meta_lock /
// duetos_duetfs_meta_unlock, compiled verbatim). Inside a critical section
// the sleeping mutex cannot be taken; the lock must then REFUSE (the Rust
// side fails the FFI call) rather than report "no lock needed" and let the
// call race another task's inode / block allocation unlocked.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "cpu/critical.h"
#include "log/klog.h"
#include "sched/sched.h"

using namespace duetos;

namespace
{
// sched::Task is opaque here; the lock only compares owner pointers, so two
// distinct never-dereferenced addresses stand in for two tasks.
alignas(16) unsigned char g_task_storage[2][16];
sched::Task* const g_task_a = reinterpret_cast<sched::Task*>(&g_task_storage[0][0]);
sched::Task* const g_task_b = reinterpret_cast<sched::Task*>(&g_task_storage[1][0]);
sched::Task* g_current = nullptr;
u32 g_nesting = 0;
u32 g_locks = 0;
u32 g_unlocks = 0;
u32 g_warns = 0;
} // namespace

namespace duetos::sched
{
Task* CurrentTask()
{
    return g_current;
}
void MutexLock(Mutex* m)
{
    ++g_locks;
    m->owner = g_current;
}
void MutexUnlock(Mutex* m)
{
    ++g_unlocks;
    m->owner = nullptr;
}
} // namespace duetos::sched

namespace duetos::cpu
{
u32 CriticalNesting()
{
    return g_nesting;
}
} // namespace duetos::cpu

namespace duetos::core
{
void Log(LogLevel level, const char*, const char*, const char*, u32)
{
    if (level == LogLevel::Warn)
        ++g_warns;
}
} // namespace duetos::core

namespace duetos::fs::duetfs
{
namespace
{
sched::Mutex g_meta_mutex{};
// duetfs_block_dev.cpp's file-local result codes.
constexpr u32 kMetaLockNotNeeded = 0;
constexpr u32 kMetaLockTaken = 1;
constexpr u32 kMetaLockRefused = 2;
} // namespace
#include "w2j_meta_lock.inc"
#include "w2j_meta_unlock.inc"
} // namespace duetos::fs::duetfs

int main()
{
    using duetos::fs::duetfs::duetos_duetfs_meta_lock;
    using duetos::fs::duetfs::duetos_duetfs_meta_unlock;

    // Early boot: no task, nothing to take.
    g_current = nullptr;
    EXPECT_EQ(duetos_duetfs_meta_lock(), 0u);
    EXPECT_EQ(g_locks, 0u);

    // Normal task: takes the mutex; a nested call by the owner does not.
    g_current = g_task_a;
    const u32 outer = duetos_duetfs_meta_lock();
    EXPECT_EQ(outer, 1u);
    EXPECT_EQ(duetos_duetfs_meta_lock(), 0u);
    duetos_duetfs_meta_unlock(0);
    EXPECT_EQ(g_unlocks, 0u);
    duetos_duetfs_meta_unlock(outer);
    EXPECT_EQ(g_unlocks, 1u);

    // Inside a critical section: refused (fail closed), never "not needed",
    // never a mutex acquire; warned once.
    g_current = g_task_b;
    g_nesting = 1;
    const u32 locks_before = g_locks;
    EXPECT_EQ(duetos_duetfs_meta_lock(), 2u);
    EXPECT_EQ(duetos_duetfs_meta_lock(), 2u);
    EXPECT_EQ(g_locks, locks_before);
    EXPECT_EQ(g_warns, 1u);
    duetos_duetfs_meta_unlock(2); // a refused token never unlocks
    EXPECT_EQ(g_unlocks, 1u);
    g_nesting = 0;
    return duetos_host_test::finish_main("w2j_duetfs_meta_lock");
}
