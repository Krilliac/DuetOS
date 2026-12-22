/*
 * Hosted handler-level test: real DoFlock (syscall_misc.cpp), DoFcntl
 * (syscall_fd.cpp), and linux_file_locks.cpp over kernel/fs/locks.cpp.
 *
 * Covers:
 *   - two-OFD flock exclusion, dup sharing, LOCK_UN release
 *   - anonymous objects (ino=0, empty path) do not alias
 *   - Ramfs files (constant ino=0x400) do not alias
 *   - F_GETLK writes F_UNLCK or conflicting holder; reaps multiple dead owners
 *   - F_SETLK conflict -> -EAGAIN, F_RDLCK/F_WRLCK access-mode EBADF
 *   - blocking flock / F_SETLKW returns -EINTR on handled signal
 *   - close() drops POSIX locks on that file only
 *   - locks on a directory descriptor (real OpenDirSnapshotFd) survive a
 *     rename of the directory: LOCK_UN and close() still find them
 *   - F_OFD_* explicitly returns -EINVAL without WARN log
 */

#include "host_test_helper.h"

#include "fs/dir_snapshot.h"
#include "fs/locks.h"
#include "fs/vfs.h"
#include "ipc/kfile.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/linux_file_locks.h"
#include "subsystems/linux/syscall_internal.h"
#include "util/nospec.h"

#include <cstring>
#include <map>
#include <string>
#include <thread>

using duetos::i16;
using duetos::i32;
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

constexpr u64 kLockSh = 1;
constexpr u64 kLockEx = 2;
constexpr u64 kLockNb = 4;
constexpr u64 kLockUn = 8;

constexpr u64 kFGetlk = 5;
constexpr u64 kFSetlk = 6;
constexpr u64 kFSetlkw = 7;
constexpr u64 kFOfdGetlk = 36;
constexpr u64 kFOfdSetlk = 37;
constexpr u64 kFOfdSetlkw = 38;

constexpr i16 kFRdlck = 0;
constexpr i16 kFWrlck = 1;
constexpr i16 kFUnlck = 2;

struct UserFlock
{
    i16 l_type;
    i16 l_whence;
    u32 _pad0;
    i64 l_start;
    i64 l_len;
    i32 l_pid;
    u32 _pad1;
};
static_assert(sizeof(UserFlock) == 32);

duetos::core::Process g_proc{};
duetos::core::Process g_dummy_procs[64]{};
duetos::core::Process::LinuxFd g_fds[16]{};
u32 g_ofd_status[16]{};
u64 g_ofd_lock_key[16]{};
bool g_pid_alive[64]{};
duetos::core::ProcessLifecycleState g_pid_lifecycle[64]{};
u64 g_fd_ino[16]{};
u64 g_fd_size[16]{};
u64 g_fd_dev[16]{};
u64 g_warn_logs = 0;
u64 g_fake_ticks = 1;
bool g_interrupt_wait = false;

// The directories that exist, by path.
struct DirNumber
{
    u64 dev;
    u64 ino;
    u32 volume;
};
std::map<std::string, DirNumber> g_dirs;
duetos::ipc::KFile g_kfile{};
u32 g_dir_slots = 0;
u32 g_bind_fd = 12;

void PutU64(u8* dst, u64 off, u64 v)
{
    for (u64 i = 0; i < 8; ++i)
        dst[off + i] = static_cast<u8>((v >> (i * 8)) & 0xFFu);
}

void ResetWorld()
{
    std::memset(&g_proc, 0, sizeof(g_proc));
    std::memset(g_fds, 0, sizeof(g_fds));
    std::memset(g_ofd_status, 0, sizeof(g_ofd_status));
    std::memset(g_ofd_lock_key, 0, sizeof(g_ofd_lock_key));
    std::memset(g_pid_alive, 0, sizeof(g_pid_alive));
    for (auto& s : g_pid_lifecycle)
        s = duetos::core::ProcessLifecycleState::Published;
    std::memset(g_fd_ino, 0, sizeof(g_fd_ino));
    std::memset(g_fd_size, 0, sizeof(g_fd_size));
    std::memset(g_fd_dev, 0, sizeof(g_fd_dev));
    g_warn_logs = 0;
    g_fake_ticks = 1;
    g_interrupt_wait = false;
    g_proc.pid = 10;
    g_pid_alive[10] = true;
    g_pid_alive[11] = true;

    // fd 3 and fd 4: two independent OFDs pointing at the same file (ino=42).
    g_fds[3].state = 2;
    g_fds[3].ofd = 1;
    g_fds[3].vfs_backing = duetos::core::Process::kLinuxFdBackingDuetFs;
    g_fds[3].vfs_volume = 1;
    g_fds[3].first_cluster = 42;
    g_fds[3].size = 100;
    std::strcpy(g_fds[3].path, "/shared.txt");
    g_ofd_status[1] = 2; // O_RDWR
    g_ofd_lock_key[1] = 0x101;
    g_fd_dev[1] = 5;
    g_fd_ino[1] = 42;
    g_fd_size[1] = 100;

    g_fds[4] = g_fds[3];
    g_fds[4].ofd = 2;
    g_ofd_status[2] = 2; // O_RDWR
    g_ofd_lock_key[2] = 0x202;
    g_fd_dev[2] = 5;
    g_fd_ino[2] = 42;
    g_fd_size[2] = 100;

    // fd 5: dup of fd 3 (shares OFD 1).
    g_fds[5] = g_fds[3];

    // fd 6 and fd 7: two distinct anonymous fds with ino=0, empty path.
    g_fds[6].state = 6;
    g_fds[6].ofd = 3;
    g_ofd_status[3] = 2;
    g_ofd_lock_key[3] = 0x303;
    g_fd_dev[3] = 0;
    g_fd_ino[3] = 0;

    g_fds[7].state = 6;
    g_fds[7].ofd = 4;
    g_ofd_status[4] = 2;
    g_ofd_lock_key[4] = 0x404;
    g_fd_dev[4] = 0;
    g_fd_ino[4] = 0;

    // fd 8 and fd 9: two distinct Ramfs files reporting constant ino=0x400.
    g_fds[8].state = 2;
    g_fds[8].ofd = 5;
    g_fds[8].vfs_backing = duetos::core::Process::kLinuxFdBackingRamfs;
    std::strcpy(g_fds[8].path, "/ram/a");
    g_ofd_status[5] = 2;
    g_ofd_lock_key[5] = 0x505;
    g_fd_dev[5] = 4;
    g_fd_ino[5] = 0x400;

    g_fds[9].state = 2;
    g_fds[9].ofd = 6;
    g_fds[9].vfs_backing = duetos::core::Process::kLinuxFdBackingRamfs;
    std::strcpy(g_fds[9].path, "/ram/b");
    g_ofd_status[6] = 2;
    g_ofd_lock_key[6] = 0x606;
    g_fd_dev[6] = 4;
    g_fd_ino[6] = 0x400;
}

} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& l)
{
    const u32 ticket = __atomic_fetch_add(&l.next_ticket, 1u, __ATOMIC_RELAXED);
    while (__atomic_load_n(&l.now_serving, __ATOMIC_ACQUIRE) != ticket)
        std::this_thread::yield();
    return IrqFlags{};
}
void SpinLockRelease(SpinLock& l, IrqFlags)
{
    __atomic_fetch_add(&l.now_serving, 1u, __ATOMIC_RELEASE);
}
} // namespace duetos::sync

namespace duetos::core
{

Process* CurrentProcess()
{
    return &g_proc;
}

void ProcessRetain(Process*) {}
void ProcessRelease(Process*) {}
ProcessLifecycleState ProcessLifecycleLoad(const Process* p)
{
    if (p == nullptr || p->pid >= 64)
        return ProcessLifecycleState::Exited;
    return g_pid_lifecycle[p->pid];
}

bool LinuxFdAcquire(Process*, u32 fd, u8, LinuxFdAcquired* out)
{
    if (out == nullptr || fd >= 16 || g_fds[fd].state == 0)
        return false;
    *out = {};
    out->snapshot = g_fds[fd];
    out->owns_ofd_ref = g_fds[fd].ofd != 0;
    return true;
}

void LinuxFdAcquiredRelease(LinuxFdAcquired* acq)
{
    if (acq != nullptr)
        *acq = {};
}

u64 LinuxFdOfdLockKey(const LinuxFdAcquired* acq)
{
    if (acq == nullptr || !acq->owns_ofd_ref || acq->snapshot.ofd >= 16)
        return 0;
    return g_ofd_lock_key[acq->snapshot.ofd];
}

bool LinuxFdIoGuardEnter(const LinuxFdAcquired* acq, LinuxFdIoGuard* guard)
{
    if (acq == nullptr || guard == nullptr || acq->snapshot.ofd == 0)
        return false;
    guard->ofd = acq->snapshot.ofd;
    guard->held = true;
    return true;
}

void LinuxFdIoGuardExit(LinuxFdIoGuard* guard)
{
    if (guard != nullptr)
        guard->held = false;
}

bool LinuxFdIoGuardGetStatusFlags(const LinuxFdIoGuard* guard, u32* out)
{
    if (guard == nullptr || out == nullptr || guard->ofd >= 16)
        return false;
    *out = g_ofd_status[guard->ofd];
    return true;
}

bool LinuxFdIoGuardSetStatusFlags(LinuxFdIoGuard*, u32)
{
    return true;
}

i32 LinuxFdDuplicateLowest(Process*, u32, u32, bool)
{
    return -1;
}

bool LinuxFdDuplicateExact(Process*, u32, u32, bool)
{
    return false;
}

bool LinuxFdSetCloexecAcquired(Process*, u32, const LinuxFdAcquired*, bool)
{
    return true;
}

bool LinuxFdPrepare(LinuxFdPrepared* prepared, const Process::LinuxFd& payload, ipc::KObject*, u32)
{
    prepared->snapshot = payload;
    return true;
}
void LinuxFdPreparedRelease(LinuxFdPrepared*) {}
// Binds at g_bind_fd, with a description of its own.
i32 LinuxFdBindLowest(Process*, u32, LinuxFdPrepared* prepared, bool, LinuxFdAcquired*)
{
    const u32 fd = g_bind_fd++;
    g_fds[fd] = prepared->snapshot;
    g_fds[fd].ofd = static_cast<duetos::u16>(fd);
    g_ofd_status[fd] = 0; // O_RDONLY, as every directory descriptor
    g_ofd_lock_key[fd] = 0x1000 + fd;
    return static_cast<i32>(fd);
}

void LogWithValue(LogLevel lvl, const char*, const char*, u64, const char*, u32)
{
    if (lvl == LogLevel::Warn)
        ++g_warn_logs;
}

} // namespace duetos::core

namespace duetos::mm
{
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    if (dst == nullptr || src == nullptr)
        return false;
    std::memcpy(dst, src, static_cast<size_t>(len));
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    if (dst == nullptr || src == nullptr)
        return false;
    std::memcpy(dst, src, static_cast<size_t>(len));
    return true;
}
} // namespace duetos::mm

namespace duetos::sched
{
u64 SchedNowTicks()
{
    return g_fake_ticks;
}
core::Process* SchedFindProcessByPidRetained(u64 pid)
{
    if (pid < 64 && g_pid_alive[pid])
    {
        g_dummy_procs[pid].pid = pid;
        return &g_dummy_procs[pid];
    }
    return nullptr;
}
} // namespace duetos::sched

namespace duetos::fs
{
i32 DirSnapshotOpenFullNode(core::Process*, const VfsNode&)
{
    return -1; // the tests open directories by path
}
i32 DirSnapshotOpenFull(core::Process*, const char*)
{
    return static_cast<i32>(g_dir_slots++);
}
void DirSnapshotClose(core::Process*, u32) {}
bool VfsMapPathForProcess(const core::Process*, const char* path, u64, VfsBackendTarget* out)
{
    const auto it = g_dirs.find(path);
    if (it == g_dirs.end())
        return false;
    out->handle = it->second.volume;
    return true;
}
} // namespace duetos::fs

namespace duetos::ipc
{
::duetos::core::Result<KFile*> KFileCreateWithOwner(KFileKind, u32, KFileProcessRelease, core::Process*, void*, u32)
{
    return &g_kfile;
}
void KObjectRelease(KObject*) {}
} // namespace duetos::ipc

namespace duetos::subsystems::linux::internal
{

namespace
{
constexpr u64 kO_CLOEXEC = 0x80000;
void DirfdReleaseOwnerAware(core::Process*, u32) {}
u32 LinuxOpenStatusFlags(u64 flags)
{
    return static_cast<u32>(flags);
}
void CopyCStringBounded(char* dst, u64 cap, const char* src)
{
    std::strncpy(dst, src, static_cast<size_t>(cap) - 1);
    dst[cap - 1] = '\0';
}
// By path, as the kernel's: a renamed directory is not found any more.
bool LinuxDirFdStat(core::Process*, const char* dir_path, u8* out_stat_144)
{
    const auto it = g_dirs.find(dir_path);
    if (it == g_dirs.end())
        return false;
    std::memset(out_stat_144, 0, 144);
    PutU64(out_stat_144, 0, it->second.dev);
    PutU64(out_stat_144, 8, it->second.ino);
    return true;
}
#include "lfl_open_dir_fd.inc"
} // namespace

bool LinuxFillStatFromSnapshot(core::Process* p, const core::Process::LinuxFd& snap, u8* out_stat_144)
{
    if (snap.ofd >= 16)
        return false;
    if (snap.state == 11)
    {
        if (!LinuxDirFdStat(p, snap.path, out_stat_144))
        {
            std::memset(out_stat_144, 0, 144);
            PutU64(out_stat_144, 8, 0xB000ull + snap.first_cluster);
        }
        return true;
    }
    std::memset(out_stat_144, 0, 144);
    PutU64(out_stat_144, 0, g_fd_dev[snap.ofd]);
    PutU64(out_stat_144, 8, g_fd_ino[snap.ofd]);
    PutU64(out_stat_144, 48, g_fd_size[snap.ofd]);
    return true;
}

i64 DoLseek(u64, i64, u64)
{
    return 0;
}

LinuxWaitResult LinuxInterruptibleWait(core::Process*, u64)
{
    return g_interrupt_wait ? LinuxWaitResult::Interrupted : LinuxWaitResult::Deadline;
}

i64 MemfdAddSeals(u32, u64, bool)
{
    return kEINVAL;
}

i64 MemfdGetSeals(u32)
{
    return kEINVAL;
}

namespace
{
constexpr u64 kFdCloexec = 1;
constexpr u32 kFSetFlMutableMask = 0x400 | 0x800 | 0x2000 | 0x4000 | 0x40000;
} // namespace

#include "lfl_fcntl_seals.inc"
#include "lfl_do_fcntl.inc"
#include "lfl_do_flock.inc"

} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos::subsystems::linux::internal;

u64 OpenDir(const char* path)
{
    const i64 fd = OpenDirSnapshotFd(&g_proc, nullptr, path, 0);
    EXPECT_TRUE(fd >= 12 && fd < 16);
    return static_cast<u64>(fd);
}

void RenameDir(const char* from, const char* to)
{
    g_dirs[to] = g_dirs[from];
    g_dirs.erase(from);
}

void CloseFd(u64 fd)
{
    duetos::core::LinuxFdAcquired closing{};
    EXPECT_TRUE(duetos::core::LinuxFdAcquire(&g_proc, static_cast<u32>(fd), 0, &closing));
    LinuxFileLocksOnClose(&g_proc, closing);
    duetos::fs::locks::ReleaseFlockOwner(g_ofd_lock_key[closing.snapshot.ofd]);
    duetos::core::LinuxFdAcquiredRelease(&closing);
    g_fds[fd] = {};
}

// A lock belongs to the directory, not to the name it was opened by.
void TestDirectoryLocksOutliveARename()
{
    g_dirs = {{"/tmp/d", {3, 0x51, 0}}, {"/tmp/other", {3, 0x52, 0}}};
    g_bind_fd = 12;
    g_proc.pid = 10;
    const u64 first = OpenDir("/tmp/d");
    const u64 early = OpenDir("/tmp/d");
    const u64 other = OpenDir("/tmp/other");
    EXPECT_EQ(DoFlock(first, kLockEx | kLockNb), 0);
    EXPECT_EQ(DoFlock(early, kLockEx | kLockNb), kEAGAIN);
    EXPECT_EQ(DoFlock(other, kLockEx | kLockNb), 0);

    RenameDir("/tmp/d", "/tmp/e");
    // Still held, whichever name the other descriptor came by.
    const u64 late = OpenDir("/tmp/e");
    EXPECT_EQ(DoFlock(early, kLockEx | kLockNb), kEAGAIN);
    EXPECT_EQ(DoFlock(late, kLockEx | kLockNb), kEAGAIN);
    // Converted and released through the first descriptor.
    EXPECT_EQ(DoFlock(first, kLockSh | kLockNb), 0);
    EXPECT_EQ(DoFlock(late, kLockSh | kLockNb), 0);
    EXPECT_EQ(DoFlock(late, kLockUn), 0);
    EXPECT_EQ(DoFlock(first, kLockUn), 0);
    EXPECT_EQ(DoFlock(late, kLockEx | kLockNb), 0);
    CloseFd(late);
    CloseFd(early);
    CloseFd(other);
    CloseFd(first);

    // A record lock goes with close(), also after a rename.
    g_bind_fd = 12;
    const u64 holder = OpenDir("/tmp/e");
    UserFlock fl{kFRdlck, 0, 0, 0, 8, 0, 0};
    EXPECT_EQ(DoFcntl(holder, kFSetlk, reinterpret_cast<u64>(&fl)), 0);
    RenameDir("/tmp/e", "/tmp/f");
    EXPECT_TRUE(duetos::fs::locks::PosixOwnerHoldsAnyGlobal(10));
    CloseFd(holder);
    EXPECT_FALSE(duetos::fs::locks::PosixOwnerHoldsAnyGlobal(10));
}

// What the directory's number does not say on its own.
void TestDirectoryLocksOfDifferentDirectories()
{
    // Two volumes of one kind: st_dev and the node number are the same.
    g_dirs = {{"/a", {5, 1, 7}}, {"/b", {5, 1, 8}}};
    g_bind_fd = 12;
    g_proc.pid = 10;
    const u64 a = OpenDir("/a");
    const u64 b = OpenDir("/b");
    EXPECT_EQ(DoFlock(a, kLockEx | kLockNb), 0);
    EXPECT_EQ(DoFlock(b, kLockEx | kLockNb), 0);
    CloseFd(a);
    CloseFd(b);

    // No number at open (a process that may not stat): each open its own, also
    // when two processes' snapshots sit in the same slot.
    g_dirs.clear();
    g_bind_fd = 12;
    g_dir_slots = 0;
    const u64 c = OpenDir("/c");
    g_dir_slots = 0;
    const u64 d = OpenDir("/d");
    EXPECT_EQ(DoFlock(c, kLockEx | kLockNb), 0);
    EXPECT_EQ(DoFlock(d, kLockEx | kLockNb), 0);
    // It keeps that key when the path can be asked later.
    g_dirs = {{"/c", {3, 0x61, 0}}};
    EXPECT_EQ(DoFlock(c, kLockUn), 0);
    const u64 again = OpenDir("/c");
    EXPECT_EQ(DoFlock(again, kLockEx | kLockNb), 0);
    CloseFd(c);
    CloseFd(d);
    CloseFd(again);
}
} // namespace

int main()
{
    using namespace duetos::subsystems::linux::internal;
    ResetWorld();

    // 1. flock(2): two distinct OFDs on the same file must mutually exclude.
    EXPECT_EQ(DoFlock(3, kLockEx), 0);
    EXPECT_EQ(DoFlock(4, kLockEx | kLockNb), kEAGAIN);
    EXPECT_EQ(DoFlock(4, kLockSh | kLockNb), kEAGAIN);
    // dup shares OFD 1 -> re-locking through fd 5 succeeds.
    EXPECT_EQ(DoFlock(5, kLockEx | kLockNb), 0);
    // Blocking flock returns -EINTR on handled signal.
    g_interrupt_wait = true;
    EXPECT_EQ(DoFlock(4, kLockEx), kEINTR);
    g_interrupt_wait = false;
    EXPECT_EQ(DoFlock(3, kLockUn), 0);
    EXPECT_EQ(DoFlock(4, kLockEx | kLockNb), 0);
    EXPECT_EQ(DoFlock(4, kLockUn), 0);

    // 2. Two distinct anonymous objects (ino=0, path="") must NOT alias.
    EXPECT_EQ(DoFlock(6, kLockEx | kLockNb), 0);
    EXPECT_EQ(DoFlock(7, kLockEx | kLockNb), 0);
    EXPECT_EQ(DoFlock(6, kLockUn), 0);
    EXPECT_EQ(DoFlock(7, kLockUn), 0);

    // 3. Two distinct Ramfs files (constant ino=0x400) must NOT alias.
    EXPECT_EQ(DoFlock(8, kLockEx | kLockNb), 0);
    EXPECT_EQ(DoFlock(9, kLockEx | kLockNb), 0);
    EXPECT_EQ(DoFlock(8, kLockUn), 0);
    EXPECT_EQ(DoFlock(9, kLockUn), 0);

    // 4. fcntl F_GETLK / F_SETLK / F_SETLKW.
    UserFlock fl{};
    fl.l_type = kFWrlck;
    fl.l_whence = 0;
    fl.l_start = 0;
    fl.l_len = 10;
    EXPECT_EQ(DoFcntl(4, kFGetlk, reinterpret_cast<u64>(&fl)), 0);
    EXPECT_EQ(fl.l_type, kFUnlck);

    fl.l_type = kFWrlck;
    EXPECT_EQ(DoFcntl(3, kFSetlk, reinterpret_cast<u64>(&fl)), 0);

    g_proc.pid = 11;
    UserFlock probe{};
    probe.l_type = kFRdlck;
    probe.l_whence = 0;
    probe.l_start = 5;
    probe.l_len = 4;
    EXPECT_EQ(DoFcntl(4, kFGetlk, reinterpret_cast<u64>(&probe)), 0);
    EXPECT_EQ(probe.l_type, kFWrlck);
    EXPECT_EQ(probe.l_start, 0);
    EXPECT_EQ(probe.l_len, 10);
    EXPECT_EQ(probe.l_pid, 10);

    EXPECT_EQ(DoFcntl(4, kFSetlk, reinterpret_cast<u64>(&fl)), kEAGAIN);

    // Blocking F_SETLKW returns -EINTR on handled signal.
    g_interrupt_wait = true;
    EXPECT_EQ(DoFcntl(4, kFSetlkw, reinterpret_cast<u64>(&fl)), kEINTR);
    g_interrupt_wait = false;

    // Access-mode check: F_WRLCK on O_RDONLY -> -EBADF.
    g_ofd_status[2] = 0; // O_RDONLY
    EXPECT_EQ(DoFcntl(4, kFSetlk, reinterpret_cast<u64>(&fl)), kEBADF);
    g_ofd_status[2] = 2; // restore O_RDWR

    // 5. F_GETLK reaps MULTIPLE dead conflicting owners (not just one).
    g_pid_alive[20] = true;
    g_pid_alive[21] = true;
    g_proc.pid = 20;
    fl = UserFlock{kFWrlck, 0, 0, 20, 5, 0, 0};
    EXPECT_EQ(DoFcntl(3, kFSetlk, reinterpret_cast<u64>(&fl)), 0);
    g_proc.pid = 21;
    fl = UserFlock{kFWrlck, 0, 0, 26, 5, 0, 0};
    EXPECT_EQ(DoFcntl(3, kFSetlk, reinterpret_cast<u64>(&fl)), 0);
    g_pid_alive[20] = false;
    g_pid_alive[21] = false;
    g_proc.pid = 11;
    probe = UserFlock{kFWrlck, 0, 0, 20, 11, 0, 0};
    EXPECT_EQ(DoFcntl(4, kFGetlk, reinterpret_cast<u64>(&probe)), 0);
    EXPECT_EQ(probe.l_type, kFUnlck);

    // 6. close() drops pid 10's POSIX locks on fd 3's file.
    g_proc.pid = 10;
    duetos::core::LinuxFdAcquired closing{};
    EXPECT_TRUE(duetos::core::LinuxFdAcquire(&g_proc, 3, 0, &closing));
    LinuxFileLocksOnClose(&g_proc, closing);
    duetos::core::LinuxFdAcquiredRelease(&closing);
    g_proc.pid = 11;
    EXPECT_EQ(DoFcntl(4, kFSetlk, reinterpret_cast<u64>(&fl)), 0);

    // 7. F_OFD_* explicitly returns -EINVAL without WARN.
    g_warn_logs = 0;
    EXPECT_EQ(DoFcntl(3, kFOfdGetlk, reinterpret_cast<u64>(&fl)), kEINVAL);
    EXPECT_EQ(DoFcntl(3, kFOfdSetlk, reinterpret_cast<u64>(&fl)), kEINVAL);
    EXPECT_EQ(DoFcntl(3, kFOfdSetlkw, reinterpret_cast<u64>(&fl)), kEINVAL);
    EXPECT_EQ(g_warn_logs, 0u);

    // 8. Exited-but-unreaped zombie (still in g_all_tasks_head / findable by
    // SchedFindProcessByPidRetained) must not retain POSIX record locks.
    g_pid_alive[30] = true;
    g_pid_lifecycle[30] = duetos::core::ProcessLifecycleState::Published;
    g_proc.pid = 30;
    UserFlock zl{kFWrlck, 0, 0, 40, 10, 0, 0};
    EXPECT_EQ(DoFcntl(3, kFSetlk, reinterpret_cast<u64>(&zl)), 0);
    g_pid_lifecycle[30] = duetos::core::ProcessLifecycleState::Exited; // zombie still in task list
    g_proc.pid = 11;
    probe = UserFlock{kFWrlck, 0, 0, 40, 10, 0, 0};
    EXPECT_EQ(DoFcntl(4, kFGetlk, reinterpret_cast<u64>(&probe)), 0);
    EXPECT_EQ(probe.l_type, kFUnlck);
    EXPECT_EQ(DoFcntl(4, kFSetlk, reinterpret_cast<u64>(&zl)), 0);
    // Exiting state behaves the same way before reaper unlink completes.
    g_pid_alive[31] = true;
    g_pid_lifecycle[31] = duetos::core::ProcessLifecycleState::Published;
    g_proc.pid = 31;
    UserFlock zl2{kFWrlck, 0, 0, 60, 10, 0, 0};
    EXPECT_EQ(DoFcntl(3, kFSetlk, reinterpret_cast<u64>(&zl2)), 0);
    g_pid_lifecycle[31] = duetos::core::ProcessLifecycleState::Exiting;
    g_proc.pid = 11;
    EXPECT_EQ(DoFcntl(4, kFSetlk, reinterpret_cast<u64>(&zl2)), 0);

    // 9. A lock on an empty FAT32 file stays on it when its first write gives
    // it a cluster: the key is the slot identity.
    constexpr u64 kFat32Vol0Dev = 1ull;
    constexpr u64 kSlotPos = 0x55ull;
    constexpr u64 kSlotGen = 0x77ull;
    g_fds[10] = {};
    g_fds[10].state = 2;
    g_fds[10].ofd = 7;
    g_fds[10].vfs_backing = duetos::core::Process::kLinuxFdBackingFat32;
    g_fds[10].vfs_volume = 0;
    g_fds[10].vfs_object = kSlotPos;
    g_fds[10].vfs_generation = kSlotGen;
    std::strcpy(g_fds[10].path, "PEND.LCK");
    g_ofd_status[7] = 2;
    g_ofd_lock_key[7] = 0x707;
    g_fd_dev[7] = kFat32Vol0Dev;
    g_fd_ino[7] = 0;
    g_fd_size[7] = 0;

    g_fds[11] = g_fds[10];
    g_fds[11].ofd = 8;
    g_ofd_status[8] = 2;
    g_ofd_lock_key[8] = 0x808;
    g_fd_dev[8] = kFat32Vol0Dev;
    g_fd_ino[8] = 2;
    g_fd_size[8] = 1;

    g_proc.pid = 10;
    EXPECT_EQ(DoFlock(10, kLockEx | kLockNb), 0);
    fl = UserFlock{kFWrlck, 0, 0, 0, 8, 0, 0};
    EXPECT_EQ(DoFcntl(10, kFSetlk, reinterpret_cast<u64>(&fl)), 0);

    // The first write.
    g_fd_ino[7] = 2;
    g_fd_size[7] = 1;

    // Another opener of the file hits both locks.
    EXPECT_EQ(DoFlock(11, kLockEx | kLockNb), kEAGAIN);
    g_proc.pid = 11;
    EXPECT_EQ(DoFcntl(11, kFSetlk, reinterpret_cast<u64>(&fl)), kEAGAIN);

    // Unlocking through the original fd releases both.
    g_proc.pid = 10;
    EXPECT_EQ(DoFlock(10, kLockUn), 0);
    UserFlock ul{kFUnlck, 0, 0, 0, 8, 0, 0};
    EXPECT_EQ(DoFcntl(10, kFSetlk, reinterpret_cast<u64>(&ul)), 0);
    EXPECT_EQ(DoFlock(11, kLockEx | kLockNb), 0);
    g_proc.pid = 11;
    EXPECT_EQ(DoFcntl(11, kFSetlk, reinterpret_cast<u64>(&fl)), 0);

    // Drop what the cases above still hold.
    for (const u64 pid : {10ull, 11ull, 20ull, 21ull, 30ull, 31ull})
        duetos::fs::locks::ReleasePosixOwner(pid);
    TestDirectoryLocksOutliveARename();
    TestDirectoryLocksOfDifferentDirectories();

    return duetos_host_test::finish_main("linux_file_locks_handlers");
}
