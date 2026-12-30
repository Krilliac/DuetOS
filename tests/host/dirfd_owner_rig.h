#pragma once
// Rig for the tests about directory descriptors and the process that owns
// their snapshot. ipc/kfile.cpp and ipc/kobject.cpp are the real ones; the fd
// table and the Process reference count are models.
//
// A Process whose last reference goes is marked ended but stays allocated, so
// a release callback that runs on it fails an expectation instead of reading
// freed memory.
//
// Include exactly once, from the test's own .cpp.

#include "host_test_helper.h"

#include "fs/dir_snapshot_core.h"
#include "ipc/kfile.h"
#include "ipc/kobject.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sync/spinlock.h"

#include <cstdlib>
#include <cstring>
#include <memory>

namespace dirfd_rig
{
using namespace duetos;

inline constexpr u8 kStateEventfd = 5;
inline constexpr u8 kStateDirfd = static_cast<u8>(ipc::KFileKind::DirSnapshot);

struct TestProcess
{
    std::unique_ptr<core::Process> process = std::make_unique<core::Process>();
    ipc::KObject* files[16] = {};

    TestProcess() { process->refcount = 1; }
    core::Process* Get() { return process.get(); }
};

inline TestProcess* g_processes[4] = {};
inline core::Process* g_current = nullptr;
inline u32 g_snapshot_closes = 0;         // the callback ran
inline u32 g_snapshot_closes_on_dead = 0; // ... on a Process that had ended
inline u32 g_pool_releases = 0;
inline bool (*g_free_hook)(void*) = nullptr; // sees each KFree; false: do not free

inline TestProcess* Find(const core::Process* p)
{
    for (TestProcess* t : g_processes)
        if (t != nullptr && t->Get() == p)
            return t;
    return nullptr;
}

inline bool Ended(TestProcess& t)
{
    return t.process->refcount == 0;
}

// What DirSnapshotClose does with the owner it is given.
inline void CloseSnapshot(core::Process* owner, u32 slot)
{
    ++g_snapshot_closes;
    if (owner->refcount == 0)
    {
        ++g_snapshot_closes_on_dead;
        return;
    }
    void* entries = nullptr;
    {
        sync::SpinLockGuard guard(owner->win32_file_lock);
        entries = fs::DirSnapshotSlotDetach(owner->win32_dirs, static_cast<u32>(core::Process::kWin32DirCap), slot);
    }
    mm::KFree(entries);
}

inline void ReleasePoolSlot(u32)
{
    ++g_pool_releases;
}

inline void Install(TestProcess& t, u32 fd, u8 state, u32 index, ipc::KObject* file)
{
    core::Process::LinuxFd& slot = t.process->linux_fds[fd];
    slot = {};
    slot.state = state;
    slot.first_cluster = index;
    slot.generation = 1;
    t.files[fd] = file;
}

inline ipc::KObject* OpenDirectory(TestProcess& t, u32 fd)
{
    constexpr u32 kSlot = 2;
    auto& dir = t.process->win32_dirs[kSlot];
    dir.in_use = true;
    dir.entries = mm::KMalloc(64);
    auto file = ipc::KFileCreateWithOwner(ipc::KFileKind::DirSnapshot, kSlot, &CloseSnapshot, t.Get(), nullptr, 0);
    if (!file.has_value())
        std::abort();
    Install(t, fd, kStateDirfd, kSlot, &file.value()->base);
    return &file.value()->base;
}

inline ipc::KObject* OpenEventfd(TestProcess& t, u32 fd)
{
    auto file = ipc::KFileCreate(ipc::KFileKind::Eventfd, 1, &ReleasePoolSlot, nullptr, 0);
    if (!file.has_value())
        std::abort();
    Install(t, fd, kStateEventfd, 1, &file.value()->base);
    return &file.value()->base;
}

inline void CloseFd(TestProcess& t, u32 fd)
{
    ipc::KObject* file = t.files[fd];
    t.files[fd] = nullptr;
    t.process->linux_fds[fd] = {};
    ipc::KObjectRelease(file);
}

// The last task exits: the fd table is drained while the reaper still holds
// its reference, then that reference goes.
inline void Exit(TestProcess& t)
{
    for (u32 fd = 0; fd < 16; ++fd)
        CloseFd(t, fd);
    core::ProcessRelease(t.Get());
}

inline void Reset()
{
    g_current = nullptr;
    g_snapshot_closes = 0;
    g_snapshot_closes_on_dead = 0;
    g_pool_releases = 0;
    g_free_hook = nullptr;
}
} // namespace dirfd_rig

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::sync
{
// One thread: a lock taken twice is a self-deadlock in the kernel.
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    if (lock.next_ticket != lock.now_serving)
    {
        std::fprintf(stderr, "spinlock taken twice\n");
        std::abort();
    }
    lock.next_ticket = lock.next_ticket + 1;
    return IrqFlags{};
}
void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    lock.now_serving = lock.now_serving + 1;
}
} // namespace duetos::sync

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::calloc(1, bytes);
}
void KFree(void* ptr)
{
    if (dirfd_rig::g_free_hook == nullptr || dirfd_rig::g_free_hook(ptr))
        std::free(ptr);
}
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    if (src == nullptr)
        return false;
    std::memcpy(dst, src, len);
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    if (dst == nullptr)
        return false;
    std::memcpy(dst, src, len);
    return true;
}
} // namespace duetos::mm

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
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
Process* CurrentProcess()
{
    return dirfd_rig::g_current;
}
void ProcessRetain(Process* p)
{
    if (p == nullptr)
        return;
    if (p->refcount == 0)
        Panic("rig", "ProcessRetain on an ended Process");
    ++p->refcount;
}
void ProcessRelease(Process* p)
{
    if (p == nullptr)
        return;
    if (p->refcount == 0)
        Panic("rig", "ProcessRelease on an ended Process");
    --p->refcount;
}
bool LinuxFdAcquire(Process* p, u32 fd, u8 expected_state, LinuxFdAcquired* acquired)
{
    *acquired = LinuxFdAcquired{};
    dirfd_rig::TestProcess* t = dirfd_rig::Find(p);
    if (t == nullptr || fd >= 16)
        return false;
    const Process::LinuxFd& slot = t->process->linux_fds[fd];
    if (slot.state == 0 || (expected_state != 0 && slot.state != expected_state))
        return false;
    if (t->files[fd] != nullptr && !ipc::KObjectAcquire(t->files[fd]))
        return false;
    acquired->snapshot = slot;
    acquired->kfile_ref = t->files[fd];
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired* acquired)
{
    ipc::KObject* file = acquired->kfile_ref;
    *acquired = LinuxFdAcquired{};
    ipc::KObjectRelease(file);
}
bool LinuxFdWatchAcquire(const LinuxFdAcquired* source, LinuxFdAcquired* watch, u64* description_out)
{
    if (source->kfile_ref != nullptr && !ipc::KObjectAcquire(source->kfile_ref))
        return false;
    *watch = *source;
    *description_out = 0;
    return true;
}
void LinuxFdWatchRelease(LinuxFdAcquired* watch)
{
    LinuxFdAcquiredRelease(watch);
}
} // namespace duetos::core
