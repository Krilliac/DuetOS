/*
 * DuetOS -- Linux ABI glue for kernel/fs/locks.{h,cpp}.
 *
 * Maps Linux fds to (dev, ino) file keys, OFD incarnation keys
 * (core::LinuxFdOfdLockKey), struct flock copy-in/out, interruptible
 * tick-polling waits, and lazy dead-owner reaping for POSIX record locks.
 *
 * Receipt invariant: LinuxFdAcquired holds a strong OFD reference and does
 * NOT block concurrent LinuxFdUnbind (process.cpp:6449-6512, 6675-6699).
 * Therefore a waiter never stalls a sibling close(), and the OFD final-release
 * hook (OfdReleaseAndReap -> fs::locks::ReleaseFlockOwner) cannot fire until
 * after LinuxFlockAcquired releases its receipt (strictly after any insert).
 *
 * GAP: waiters poll once per scheduler tick (no per-lock wait queue) and
 * F_SETLKW has no EDEADLK detection -- revisit if lock-heavy workloads need
 * lower latency or deadlock detection.
 */

#include "subsystems/linux/linux_file_locks.h"
#include "subsystems/linux/linux_exit_work.h"

#include "mm/address_space.h"
#include "proc/process.h"
#include "sched/sched.h"

namespace duetos::subsystems::linux::internal
{

namespace
{

constexpr u64 kFGetlk = 5;
constexpr u64 kFSetlk = 6;
constexpr u32 kOAccmode = 0x3u;
constexpr u32 kORdonly = 0x0u;
constexpr u32 kOWronly = 0x1u;

// Linux x86_64 struct flock.
struct LinuxUserFlock
{
    i16 l_type;
    i16 l_whence;
    u32 _pad0;
    i64 l_start;
    i64 l_len;
    i32 l_pid;
    u32 _pad1;
};
static_assert(sizeof(LinuxUserFlock) == 32, "struct flock is 32 bytes on x86_64");

u64 StatU64(const u8* s, u64 off)
{
    u64 v = 0;
    for (u64 i = 0; i < 8; ++i)
        v |= static_cast<u64>(s[off + i]) << (i * 8);
    return v;
}

u64 FnvHashPath(const char* path, u64 cap)
{
    u64 h = 0xcbf29ce484222325ull;
    for (u64 i = 0; i < cap && path[i] != '\0'; ++i)
        h = (h ^ static_cast<u8>(path[i])) * 0x100000001b3ull;
    return h | (1ull << 63);
}

// Key a descriptor by (st_dev, st_ino) from its own stat. The key must not
// change while the descriptor is open, or unlock and close miss its rows.
// - FAT32 files by the slot and generation the descriptor was opened with: its
//   st_ino follows a rename, this pair does not.
//   GAP: a descriptor opened after a rename has another pair, so its locks and
//   those of one opened before do not exclude each other -- revisit when the
//   FAT32 driver can name a file by one identity across renames.
// - Directories by the number they had at open (FAT32 and DuetFS may give the
//   number of a removed directory to a new one); without one (the opener could
//   not stat it) by their own OFD incarnation key, so they exclude nobody.
// - Built-in files, and any file that reports st_ino 0, by a hash of snap.path
//   (with vfs_volume mixed into dev).
// - Anonymous objects (pipe/socket/memfd...) with st_ino 0 and empty path key
//   by their own OFD incarnation key so unrelated objects never alias.
bool LockKeyOf(core::Process* p, const core::Process::LinuxFd& snap, u64 ofd_key, fs::locks::FileLockKey* out,
               u64* out_size)
{
    u8 sbuf[144];
    if (!LinuxFillStatFromSnapshot(p, snap, sbuf))
        return false;
    u64 dev = StatU64(sbuf, 0);
    u64 ino = StatU64(sbuf, 8);
    if (snap.state == 11)
    {
        const bool known = snap.vfs_object != 0;
        dev = known ? ((snap.vfs_generation << 32) | snap.vfs_volume) : ~0ull;
        ino = known ? snap.vfs_object : ofd_key;
    }
    else if (snap.state == 2)
    {
        // Include volume index for regular backends so multi-volume mounts of
        // the same filesystem type never collide on (dev, ino).
        dev = (dev << 32) | static_cast<u64>(snap.vfs_volume);
        if (snap.vfs_backing == core::Process::kLinuxFdBackingFat32 && snap.vfs_object != 0)
        {
            ino = snap.vfs_object ^ (snap.vfs_generation << 32);
        }
        else if (snap.vfs_backing == core::Process::kLinuxFdBackingRamfs && snap.path[0] != '\0')
        {
            ino = FnvHashPath(snap.path, sizeof(snap.path));
        }
    }
    if (ino == 0)
    {
        if (snap.path[0] == '\0')
        {
            dev = ~0ull;
            ino = ofd_key;
        }
        else
        {
            ino = FnvHashPath(snap.path, sizeof(snap.path));
        }
    }
    out->dev = dev;
    out->ino = ino;
    if (out_size != nullptr)
        *out_size = StatU64(sbuf, 48);
    return true;
}

i64 WaitOneTick(core::Process* p)
{
    return LinuxInterruptibleWait(p, sched::SchedNowTicks() + 1) == LinuxWaitResult::Deadline ? 0 : kEINTR;
}

bool PosixOwnerAlive(u64 pid)
{
    core::ScopedProcessRef ref(sched::SchedFindProcessByPidRetained(pid));
    return ref && core::ProcessLifecycleLoad(ref.Get()) == core::ProcessLifecycleState::Published;
}

void ReapDeadPosixOwners()
{
    u64 owners[fs::locks::kFileLockCap];
    const u32 count = fs::locks::PosixCollectOwnersGlobal(owners, fs::locks::kFileLockCap);
    for (u32 i = 0; i < count; ++i)
    {
        if (!PosixOwnerAlive(owners[i]))
            fs::locks::ReleasePosixOwner(owners[i]);
    }
}

// F_RDLCK needs a readable fd, F_WRLCK a writable one (Linux: EBADF).
bool FdAllowsLockType(const core::LinuxFdAcquired& acquired, u8 type)
{
    if (acquired.snapshot.ofd == 0)
        return true; // boot tty fds: O_RDWR
    core::LinuxFdIoGuard guard{};
    if (!core::LinuxFdIoGuardEnter(&acquired, &guard))
        return false;
    u32 flags = 0;
    const bool ok = core::LinuxFdIoGuardGetStatusFlags(&guard, &flags);
    core::LinuxFdIoGuardExit(&guard);
    if (!ok)
        return false;
    const u32 acc = flags & kOAccmode;
    return type == fs::locks::kLockRead ? acc != kOWronly : acc != kORdonly;
}

i64 PosixGetlk(const fs::locks::FileLockKey& key, u64 owner, u8 type, u64 start, u64 end, LinuxUserFlock* fl,
               u64 user_flock)
{
    fs::locks::FileLock found{};
    // Loop bounded by table capacity so multiple dead conflicting owners are
    // all reaped rather than reporting the second dead pid as live.
    for (u32 attempt = 0; attempt <= fs::locks::kFileLockCap; ++attempt)
    {
        found = fs::locks::FileLock{};
        const bool conflict = fs::locks::PosixFindConflictGlobal(key, owner, type, start, end, &found);
        if (!conflict || PosixOwnerAlive(found.owner))
            break;
        fs::locks::ReleasePosixOwner(found.owner);
    }
    if (found.flavor == fs::locks::LockFlavor::Free)
    {
        fl->l_type = fs::locks::kLockUnlock; // Linux leaves other fields intact
    }
    else
    {
        fl->l_type = found.type;
        fl->l_whence = 0; // SEEK_SET
        fl->l_start = static_cast<i64>(found.start);
        fl->l_len = found.end == fs::locks::kLockOffsetMax ? 0 : static_cast<i64>(found.end - found.start + 1);
        fl->l_pid = static_cast<i32>(found.owner);
    }
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_flock), fl, sizeof(*fl)))
        return kEFAULT;
    return 0;
}

i64 PosixSetlk(core::Process* p, const fs::locks::FileLockKey& key, u8 type, u64 start, u64 end, bool nonblock)
{
    bool reaped = false;
    for (;;)
    {
        u64 holder = 0;
        const fs::locks::LockResult r = fs::locks::PosixSetGlobal(key, p->pid, type, start, end, &holder);
        if (r == fs::locks::LockResult::Ok)
            return 0;
        if (r == fs::locks::LockResult::NoSpace)
        {
            if (reaped)
                return kENOLCK;
            ReapDeadPosixOwners();
            reaped = true;
            continue;
        }
        if (!PosixOwnerAlive(holder))
        {
            fs::locks::ReleasePosixOwner(holder);
            continue;
        }
        if (nonblock)
            return kEAGAIN;
        if (const i64 rc = WaitOneTick(p); rc != 0)
            return rc;
    }
}

} // namespace

i64 LinuxFlockAcquired(core::Process* p, const core::LinuxFdAcquired& acquired, u8 type, bool nonblock)
{
    const u64 ofd_key = core::LinuxFdOfdLockKey(&acquired);
    // GAP: boot-time tty fds carry no OFD, so flock on them succeeds without
    // recording a lock -- revisit if a guest locks its controlling tty.
    if (ofd_key == 0)
        return 0;
    fs::locks::FileLockKey key{};
    if (!LockKeyOf(p, acquired.snapshot, ofd_key, &key, nullptr))
        return kEBADF;
    for (;;)
    {
        const fs::locks::LockResult r = fs::locks::FlockApplyGlobal(key, ofd_key, type);
        if (r == fs::locks::LockResult::Ok)
            return 0;
        if (r == fs::locks::LockResult::NoSpace)
            return kENOLCK;
        if (nonblock)
            return kEAGAIN; // EWOULDBLOCK
        if (const i64 rc = WaitOneTick(p); rc != 0)
            return rc;
    }
}

i64 LinuxFcntlLock(core::Process* p, u64 fd, const core::LinuxFdAcquired& acquired, u64 cmd, u64 user_flock)
{
    LinuxUserFlock fl{};
    if (!mm::CopyFromUser(&fl, reinterpret_cast<const void*>(user_flock), sizeof(fl)))
        return kEFAULT;
    if (fl.l_type != fs::locks::kLockRead && fl.l_type != fs::locks::kLockWrite && fl.l_type != fs::locks::kLockUnlock)
        return kEINVAL;
    const u8 type = static_cast<u8>(fl.l_type);
    if (cmd == kFGetlk && type == fs::locks::kLockUnlock)
        return kEINVAL;
    const u64 ofd_key = core::LinuxFdOfdLockKey(&acquired);
    fs::locks::FileLockKey key{};
    u64 size = 0;
    if (!LockKeyOf(p, acquired.snapshot, ofd_key, &key, &size))
        return kEBADF;
    i64 base = 0;
    if (fl.l_whence == 1) // SEEK_CUR
    {
        base = DoLseek(fd, 0, 1);
        if (base < 0)
            return base;
    }
    else if (fl.l_whence == 2) // SEEK_END
    {
        base = static_cast<i64>(size);
    }
    else if (fl.l_whence != 0)
    {
        return kEINVAL;
    }
    u64 start = 0;
    u64 end = 0;
    if (const i64 rc = LinuxPosixLockRange(base, fl.l_start, fl.l_len, &start, &end); rc != 0)
        return rc;
    if (cmd == kFGetlk)
        return PosixGetlk(key, p->pid, type, start, end, &fl, user_flock);
    if (type != fs::locks::kLockUnlock && !FdAllowsLockType(acquired, type))
        return kEBADF;
    return PosixSetlk(p, key, type, start, end, cmd == kFSetlk);
}

void LinuxFileLocksOnClose(core::Process* p, const core::LinuxFdAcquired& acquired)
{
    if (p == nullptr)
        return;
    if (!fs::locks::PosixOwnerHoldsAnyGlobal(p->pid))
        return; // common case: avoid stat on close
    const u64 ofd_key = core::LinuxFdOfdLockKey(&acquired);
    fs::locks::FileLockKey key{};
    if (!LockKeyOf(p, acquired.snapshot, ofd_key, &key, nullptr))
        return;
    fs::locks::ReleasePosixOwnerFile(key, p->pid);
}

} // namespace duetos::subsystems::linux::internal
