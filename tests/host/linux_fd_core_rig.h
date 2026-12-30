#pragma once
// The real Linux descriptor core for linux_async_io_rig.h: the fd section of
// proc/process.cpp (descriptions, receipts, bind, dup, transfer, close), the
// real KFile / KObject / handle table, and spinlocks that really exclude and
// that ThreadSanitizer checks for lock-order inversions.
//
// Included by linux_async_io_rig.h when LINUX_ASYNC_RIG_REAL_FDS is defined.
// With LINUX_ASYNC_RIG_REAL_WAITS as well, a wait queue really parks the thread
// and WaitQueueWakeOne wakes exactly one, the longest waiting.

#include "ipc/handle_table.cpp"
#include "ipc/kfile.cpp"
#include "ipc/kobject.cpp"
#include "proc/linux_ofd_pool.h"

#include "fs/fs_watch.h"
#include "fs/locks.h"
#include "fs/vfs.h"
#include "subsystems/linux/fs_modify_notify.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <list>
#include <mutex>
#include <string>
#include <thread>

#if defined(__SANITIZE_THREAD__) || (defined(__has_feature) && __has_feature(thread_sanitizer))
#include <sanitizer/tsan_interface.h>
#define LFC_TSAN(call) call
#else
#define LFC_TSAN(call) ((void)0)
#endif

// The span of process.cpp that the target extracted. Each target has its own.
#ifndef LFC_FD_CORE_INC
#define LFC_FD_CORE_INC "lfc_fd_core.inc"
#endif

namespace linux_async_rig
{
// The spinlocks this thread holds.
inline thread_local const void* t_held[8] = {};
inline thread_local u32 t_held_count = 0;
inline u32 g_flock_releases = 0;
// The deepest stack address at which this thread took a spinlock, while armed.
inline thread_local const char* t_stack_low = nullptr;
inline void StackProbe(const void* frame)
{
    const char* here = static_cast<const char*>(frame);
    if (t_stack_low != nullptr && here < t_stack_low)
        t_stack_low = here;
}
// File events: how many, and the last one.
inline std::atomic<u32> g_watch_events{0};
inline fs::FsWatchVolume g_watch_volume{};
inline std::string g_watch_path;
inline u32 g_watch_mask = 0;
} // namespace linux_async_rig

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    using namespace linux_async_rig;
    StackProbe(__builtin_frame_address(0));
    for (u32 i = 0; i < t_held_count; ++i)
    {
        if (t_held[i] == &lock)
        {
            std::fprintf(stderr, "spinlock taken twice\n");
            std::abort();
        }
    }
    LFC_TSAN(__tsan_mutex_pre_lock(&lock, 0));
    const u32 ticket = __atomic_fetch_add(&lock.next_ticket, 1, __ATOMIC_RELAXED);
    while (__atomic_load_n(&lock.now_serving, __ATOMIC_ACQUIRE) != ticket)
        std::this_thread::yield();
    LFC_TSAN(__tsan_mutex_post_lock(&lock, 0, 0));
    t_held[t_held_count++] = &lock;
    return IrqFlags{};
}
void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    using namespace linux_async_rig;
    u32 i = 0;
    while (i < t_held_count && t_held[i] != &lock)
        ++i;
    if (i == t_held_count)
        std::abort();
    t_held[i] = t_held[--t_held_count];
    LFC_TSAN(__tsan_mutex_pre_unlock(&lock, 0));
    __atomic_fetch_add(&lock.now_serving, 1, __ATOMIC_RELEASE);
    LFC_TSAN(__tsan_mutex_post_unlock(&lock, 0));
}
void SpinLockAssertHeld(const SpinLock&) {}
} // namespace duetos::sync

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::calloc(1, bytes);
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::sched
{
Task* CurrentTask()
{
    return nullptr;
}
#ifdef LINUX_ASYNC_RIG_REAL_WAITS
} // namespace duetos::sched
namespace linux_async_rig
{
struct Parked
{
    const void* queue;
    bool woken = false;
};
inline std::mutex g_park_mutex;
inline std::condition_variable g_park_changed;
inline std::list<Parked*> g_parked;
inline bool g_park_cancel = false; // every wait ends as if by a signal

inline u32 ParkedCount()
{
    std::lock_guard guard(g_park_mutex);
    return static_cast<u32>(g_parked.size());
}
inline void CancelParked(bool on)
{
    std::lock_guard guard(g_park_mutex);
    g_park_cancel = on;
    g_park_changed.notify_all();
}
inline u32 Unpark(const void* queue, u32 most)
{
    std::lock_guard guard(g_park_mutex);
    u32 woken = 0;
    for (auto it = g_parked.begin(); it != g_parked.end() && woken < most;)
    {
        if ((*it)->queue != queue)
        {
            ++it;
            continue;
        }
        (*it)->woken = true;
        it = g_parked.erase(it);
        ++woken;
    }
    g_park_changed.notify_all();
    return woken;
}
} // namespace linux_async_rig
namespace duetos::sched
{
Task* WaitQueueWakeOne(WaitQueue* queue)
{
    linux_async_rig::Unpark(queue, 1);
    return nullptr;
}
u64 WaitQueueWakeAll(WaitQueue* queue)
{
    return linux_async_rig::Unpark(queue, ~0u);
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedCancellable(WaitQueue* queue, const u64* sequence, u64 observed)
{
    using namespace linux_async_rig;
    if (t_held_count != 0)
        std::abort(); // asleep with a spinlock held
    std::unique_lock guard(g_park_mutex);
    if (g_park_cancel)
        return WaitQueueBlockResult::Cancelled;
    if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed)
        return WaitQueueBlockResult::SequenceChanged;
    Parked self{queue};
    g_parked.push_back(&self);
    g_park_changed.wait(guard, [&] { return self.woken || g_park_cancel; });
    if (self.woken)
        return WaitQueueBlockResult::Woken;
    g_parked.remove(&self);
    return WaitQueueBlockResult::Cancelled;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64*, u64, u64)
{
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
    return WaitQueueBlockResult::TimedOut;
}
WaitQueueBlockResult WaitQueueBlockTimeoutCancellable(WaitQueue*, u64)
{
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
    return WaitQueueBlockResult::TimedOut;
}
#endif
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

namespace duetos::fs
{
bool RamVolNodeAcquireById(u64)
{
    return true;
}
void RamVolNodeRelease(u64) {}
void FsWatchPublishOnVolume(FsWatchVolume volume, const char* path, u32 mask)
{
    if (linux_async_rig::t_held_count != 0)
        std::abort(); // sinks take locks of their own
    linux_async_rig::g_watch_volume = volume;
    linux_async_rig::g_watch_path = path;
    linux_async_rig::g_watch_mask = mask;
    ++linux_async_rig::g_watch_events;
}
#ifndef LINUX_ASYNC_RIG_REAL_QUEUES // that test has its own
// The namespace of g_proc: "/disk/<path>" is <path> on DuetFS volume 5.
bool VfsMapPathForProcess(const core::Process* process, const char* path, u64, VfsBackendTarget* out)
{
    if (process != &linux_async_rig::g_proc || std::strncmp(path, "/disk/", 6) != 0)
        return false;
    out->backend = VfsBackend::DuetFs;
    out->handle = 5;
    out->expected_block_generation = 1;
    std::snprintf(out->backend_path, sizeof(out->backend_path), "%s", path + 5);
    return true;
}
#endif
namespace fat32
{
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
void Fat32ReapUnreferenced(const Volume*) {}
} // namespace fat32
namespace locks
{
void ReleaseFlockOwner(u64)
{
    __atomic_add_fetch(&linux_async_rig::g_flock_releases, 1, __ATOMIC_RELAXED);
}
} // namespace locks
} // namespace duetos::fs

namespace duetos::subsystems::linux
{
bool LinuxDevPtsOnFdDup(const core::Process::LinuxFd&)
{
    return true;
}
void LinuxDevPtsOnFdClose(const core::Process::LinuxFd&) {}
namespace internal
{
#ifndef LINUX_ASYNC_RIG_REAL_QUEUES // msg_queues.cpp and fanotify.cpp are linked in
void PosixMqClearNotifyForFd(u64, u32, u32) {}
#endif
void SocketFdHolderDropped(u32) {}
} // namespace internal
} // namespace duetos::subsystems::linux

namespace duetos::core
{
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void ProcessRetain(Process*) {}
void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "panic: %s: %s\n", subsystem, message);
    std::abort();
}
void PanicWithValue(const char* subsystem, const char* message, u64)
{
    Panic(subsystem, message);
}
void DebugPanicOrWarn(const char* subsystem, const char* message)
{
    Panic(subsystem, message);
}
namespace
{
#include LFC_FD_CORE_INC
} // namespace duetos::core

namespace linux_async_rig
{
inline void CloseAll(core::Process& process)
{
    core::LinuxFdDetached detached[16]{};
    const u32 count = core::LinuxFdDetachAll(&process, detached, 16);
    for (u32 i = 0; i < count; ++i)
        core::LinuxFdDetachedRelease(&detached[i]);
}

inline u32 LiveDescriptions()
{
    u32 live = 0;
    for (const auto& description : core::g_ofd_pool)
        live += description.refcount != 0 ? 1u : 0u;
    return live;
}
} // namespace linux_async_rig
