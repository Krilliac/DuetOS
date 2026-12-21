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
 *   - F_OFD_* explicitly returns -EINVAL without WARN log
 */

#include "host_test_helper.h"

#include "fs/locks.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/linux_file_locks.h"
#include "subsystems/linux/syscall_internal.h"
#include "util/nospec.h"

#include <cstring>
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

namespace duetos::subsystems::linux::internal
{

bool LinuxFillStatFromSnapshot(core::Process*, const core::Process::LinuxFd& snap, u8* out_stat_144)
{
    if (snap.ofd >= 16)
        return false;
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

    // 9. FAT32 PendingCreate lock rekeys cleanly when slot identity commits.
    constexpr u64 kFat32Vol0Dev = 1ull;
    constexpr u64 kSlotPos = 0x55ull;
    constexpr u64 kSlotGen = 0x77ull;
    g_fds[10] = {};
    g_fds[10].state = 2;
    g_fds[10].ofd = 7;
    g_fds[10].vfs_backing = duetos::core::Process::kLinuxFdBackingFat32;
    g_fds[10].vfs_volume = 0;
    g_fds[10].flags = duetos::core::Process::kLinuxFdFlagPendingCreate;
    std::strcpy(g_fds[10].path, "PEND.LCK");
    g_ofd_status[7] = 2;
    g_ofd_lock_key[7] = 0x707;
    g_fd_dev[7] = kFat32Vol0Dev;
    g_fd_ino[7] = 0;
    g_fd_size[7] = 0;

    g_fds[11] = g_fds[10];
    g_fds[11].ofd = 8;
    g_fds[11].flags = 0;
    g_fds[11].vfs_object = kSlotPos;
    g_fds[11].vfs_generation = kSlotGen;
    g_ofd_status[8] = 2;
    g_ofd_lock_key[8] = 0x808;
    g_fd_dev[8] = kFat32Vol0Dev;
    g_fd_ino[8] = 2;
    g_fd_size[8] = 1;

    g_proc.pid = 10;
    EXPECT_EQ(DoFlock(10, kLockEx | kLockNb), 0);
    fl = UserFlock{kFWrlck, 0, 0, 0, 8, 0, 0};
    EXPECT_EQ(DoFcntl(10, kFSetlk, reinterpret_cast<u64>(&fl)), 0);

    // Commit PendingCreate: rekey, then update fd 10 to the materialized slot.
    LinuxFileLocksRekeyFat32(0u, "PEND.LCK", kSlotPos, kSlotGen);
    g_fds[10].flags = 0;
    g_fds[10].vfs_object = kSlotPos;
    g_fds[10].vfs_generation = kSlotGen;
    g_fd_ino[7] = 2;
    g_fd_size[7] = 1;

    // Opener on committed slot must hit both migrated locks.
    EXPECT_EQ(DoFlock(11, kLockEx | kLockNb), kEAGAIN);
    g_proc.pid = 11;
    EXPECT_EQ(DoFcntl(11, kFSetlk, reinterpret_cast<u64>(&fl)), kEAGAIN);

    // Unlocking through the original fd releases the migrated rows.
    g_proc.pid = 10;
    EXPECT_EQ(DoFlock(10, kLockUn), 0);
    UserFlock ul{kFUnlck, 0, 0, 0, 8, 0, 0};
    EXPECT_EQ(DoFcntl(10, kFSetlk, reinterpret_cast<u64>(&ul)), 0);
    EXPECT_EQ(DoFlock(11, kLockEx | kLockNb), 0);
    g_proc.pid = 11;
    EXPECT_EQ(DoFcntl(11, kFSetlk, reinterpret_cast<u64>(&fl)), 0);

    // Old path-hash key has no stranded lock row.
    g_fds[12] = g_fds[10];
    g_fds[12].ofd = 9;
    g_fds[12].flags = duetos::core::Process::kLinuxFdFlagPendingCreate;
    g_fds[12].vfs_object = 0;
    g_fds[12].vfs_generation = 0;
    g_ofd_status[9] = 2;
    g_ofd_lock_key[9] = 0x909;
    g_fd_dev[9] = kFat32Vol0Dev;
    g_fd_ino[9] = 0;
    g_fd_size[9] = 0;
    g_proc.pid = 10;
    EXPECT_EQ(DoFlock(12, kLockEx | kLockNb), 0);
    EXPECT_EQ(DoFcntl(12, kFSetlk, reinterpret_cast<u64>(&fl)), 0);

    return duetos_host_test::finish_main("linux_file_locks_handlers");
}
