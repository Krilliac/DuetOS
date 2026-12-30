#pragma once

// Private cross-TU surface for the Linux ABI subsystem. Splits
// the implementation across multiple translation units that share
// the constants + handler declarations below:
//
//   syscall.cpp      — dispatcher, public wrappers, handlers not
//                      yet extracted into per-domain TUs.
//   syscall_cred.cpp — uid/gid/groups/capabilities handlers.
//
// Anything in `namespace duetos::subsystems::linux::internal` is
// intended for the subsystem's own TUs only — never include this
// header from outside kernel/subsystems/linux/. The public API
// lives in syscall.h.

#include "arch/x86_64/traps.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "util/types.h"

namespace duetos::subsystems::linux::internal
{

// Canonical Linux errno values used by handlers we implement.
// Linux returns errno via a negative rax — these constants are
// the negated values so handlers can `return kEXXX` directly.
inline constexpr i64 kEPERM = -1;
inline constexpr i64 kENOENT = -2;
inline constexpr i64 kESRCH = -3;
inline constexpr i64 kEINTR = -4;
inline constexpr i64 kEIO = -5;
inline constexpr i64 kEBADF = -9;
inline constexpr i64 kECHILD = -10;
inline constexpr i64 kENOMEM = -12;
inline constexpr i64 kEACCES = -13;
inline constexpr i64 kEFAULT = -14;
inline constexpr i64 kENODEV = -19;
inline constexpr i64 kENOTDIR = -20;
inline constexpr i64 kEISDIR = -21;
inline constexpr i64 kEINVAL = -22;
inline constexpr i64 kENFILE = -23;
inline constexpr i64 kEMFILE = -24;
inline constexpr i64 kEAGAIN = -11;
inline constexpr i64 kEEXIST = -17;
inline constexpr i64 kEXDEV = -18;
inline constexpr i64 kEFBIG = -27;
inline constexpr i64 kENOSPC = -28;
inline constexpr i64 kENOTEMPTY = -39;
inline constexpr i64 kEOVERFLOW = -75;
inline constexpr i64 kEOPNOTSUPP = -95;
inline constexpr i64 kESTALE = -116;
inline constexpr i64 kENOTTY = -25;
inline constexpr i64 kESPIPE = -29;
inline constexpr i64 kEROFS = -30;
inline constexpr i64 kEPIPE = -32;
inline constexpr i64 kERANGE = -34;
inline constexpr i64 kENAMETOOLONG = -36;
inline constexpr i64 kENOLCK = -37;
inline constexpr i64 kENOSYS = -38;
inline constexpr i64 kELOOP = -40;
inline constexpr i64 kEIDRM = -43;
inline constexpr i64 kENOTSOCK = -88;
inline constexpr i64 kECONNREFUSED = -111;
inline constexpr i64 kEINPROGRESS = -115;

// The most one read / write style call moves: Linux MAX_RW_COUNT, INT_MAX
// rounded down to a page.
inline constexpr u64 kLinuxMaxRwCount = 0x7FFFF000;

// File-mode creation mask (umask(2)). Every Linux process starts with 022;
// umask(2) exchanges the per-process value (Process::linux_umask_raw), fork
// copies it, execve keeps it (in-place image replacement of the same
// Process). Linux stores mask & S_IRWXUGO (0777).
// GAP: a CLONE_VM | CLONE_THREAD thread created without CLONE_FS shares the
// process umask (Linux gives it a private fs_struct copy) — revisit with
// per-thread fs state (cwd has the same limit).
inline constexpr u32 kLinuxDefaultUmask = 022;
inline constexpr u32 kLinuxUmaskStoredBit = 0x80000000u;
inline constexpr u32 kLinuxUmaskMask = 0777u;

inline constexpr u32 LinuxDecodeUmask(u32 raw)
{
    return (raw & kLinuxUmaskStoredBit) != 0 ? (raw & kLinuxUmaskMask) : kLinuxDefaultUmask;
}
static_assert(LinuxDecodeUmask(0) == 022);
static_assert(LinuxDecodeUmask(kLinuxUmaskStoredBit | 0) == 0);
static_assert(LinuxDecodeUmask(kLinuxUmaskStoredBit | 077) == 077);

// Current umask of `p` (022 for nullptr). Lock-free; any task context.
inline u32 LinuxProcessUmask(const core::Process* p)
{
    if (p == nullptr)
        return kLinuxDefaultUmask;
    return LinuxDecodeUmask(__atomic_load_n(&p->linux_umask_raw, __ATOMIC_RELAXED));
}

// Store `new_mask & 0777`, return the previous mask (never fails).
inline u32 LinuxUmaskExchange(core::Process* p, u64 new_mask)
{
    if (p == nullptr)
        return kLinuxDefaultUmask;
    const u32 stored = kLinuxUmaskStoredBit | (static_cast<u32>(new_mask) & kLinuxUmaskMask);
    return LinuxDecodeUmask(__atomic_exchange_n(&p->linux_umask_raw, stored, __ATOMIC_RELAXED));
}

// fork / vfork / non-thread clone: the child starts with the parent's mask.
inline void LinuxUmaskInheritForFork(const core::Process* parent, core::Process* child)
{
    if (parent == nullptr || child == nullptr)
        return;
    __atomic_store_n(&child->linux_umask_raw, __atomic_load_n(&parent->linux_umask_raw, __ATOMIC_RELAXED),
                     __ATOMIC_RELAXED);
}

// Permission bits a mode-storing filesystem gives a node the Linux ABI
// creates: S_IALLUGO (07777) for open(O_CREAT) / mknod, S_IRWXUGO|S_ISVTX
// (01777) for mkdir, masked by the creating process's umask.
inline constexpr u32 LinuxCreateModeBits(u64 requested_mode, bool is_dir, u32 umask)
{
    const u32 allowed = is_dir ? 01777u : 07777u;
    return static_cast<u32>(requested_mode) & allowed & ~umask;
}
static_assert(LinuxCreateModeBits(0100666, false, kLinuxDefaultUmask) == 0644);
static_assert(LinuxCreateModeBits(07777, true, kLinuxDefaultUmask) == 01755);
static_assert(LinuxCreateModeBits(0666, false, 077) == 0600);
static_assert(LinuxCreateModeBits(0777, true, 077) == 0700);

// SysV IPC identifiers retain Linux's positive signed-int ABI while binding a
// public id to one exact static-pool incarnation. All three v0 pools have eight
// slots, so bits [2:0] hold the index, [4:3] hold a nonzero family tag, and
// [30:5] hold a nonzero generation. Bit 31 is always clear. A slot whose
// generation reaches the 26-bit maximum remains usable for that incarnation,
// then retires permanently on removal instead of wrapping and aliasing a stale
// id.
enum class SysvIpcIdFamily : u32
{
    SharedMemory = 1,
    Semaphore = 2,
    MessageQueue = 3,
};

struct SysvIpcDecodedId
{
    u32 index;
    u32 generation;
};

inline constexpr u32 kSysvIpcIdIndexBits = 3;
inline constexpr u32 kSysvIpcIdFamilyBits = 2;
inline constexpr u32 kSysvIpcIdGenerationShift = kSysvIpcIdIndexBits + kSysvIpcIdFamilyBits;
inline constexpr u32 kSysvIpcIdPoolCapacity = 1u << kSysvIpcIdIndexBits;
inline constexpr u32 kSysvIpcIdIndexMask = kSysvIpcIdPoolCapacity - 1;
inline constexpr u32 kSysvIpcIdFamilyMask = (1u << kSysvIpcIdFamilyBits) - 1;
inline constexpr u32 kSysvIpcIdGenerationMax = (1u << (31 - kSysvIpcIdGenerationShift)) - 1;
inline constexpr u32 kSysvIpcIdMax = 0x7FFFFFFFu;

inline constexpr u32 SysvIpcEncodeId(SysvIpcIdFamily family, u32 index, u64 generation)
{
    const u32 family_value = static_cast<u32>(family);
    if (index >= kSysvIpcIdPoolCapacity || family_value == 0 || family_value > kSysvIpcIdFamilyMask ||
        generation == 0 || generation > kSysvIpcIdGenerationMax)
    {
        return 0;
    }
    return (static_cast<u32>(generation) << kSysvIpcIdGenerationShift) | (family_value << kSysvIpcIdIndexBits) | index;
}

inline constexpr bool SysvIpcDecodeId(u64 raw_id, SysvIpcIdFamily expected_family, SysvIpcDecodedId* decoded)
{
    if (decoded == nullptr || raw_id == 0 || raw_id > kSysvIpcIdMax)
        return false;
    const u32 id = static_cast<u32>(raw_id);
    const u32 family = (id >> kSysvIpcIdIndexBits) & kSysvIpcIdFamilyMask;
    const u32 generation = id >> kSysvIpcIdGenerationShift;
    if (family != static_cast<u32>(expected_family) || generation == 0)
        return false;
    decoded->index = id & kSysvIpcIdIndexMask;
    decoded->generation = generation;
    return true;
}

static_assert(SysvIpcEncodeId(SysvIpcIdFamily::MessageQueue, kSysvIpcIdPoolCapacity - 1, kSysvIpcIdGenerationMax) ==
              kSysvIpcIdMax);

// Resource limit handlers (syscall_rlimit.cpp). v0 reports the
// real ceilings where it has them (NOFILE 16, NPROC 64, STACK
// 64 KiB, NICE 20) and RLIM_INFINITY for everything else.
i64 DoGetrlimit(u64 resource, u64 user_old);
i64 DoSetrlimit(u64 resource, u64 user_new);
i64 DoPrlimit64(u64 pid, u64 resource, u64 user_new, u64 user_old);

// Stub handlers (syscall_stub.cpp). Calls for subsystems v0 has
// no machinery for: pipes, fork/wait, eventfd / timerfd /
// signalfd, epoll, inotify, plus the page-cache hint pai
// (fadvise64 / readahead). Plus the "tracing / mount / link /
// rename" compat group: ptrace / syslog / vhangup / acct /
// mount / umount2 / sync / syncfs / rename / link / symlink /
// set_thread_area / get_thread_area / ioprio_get / ioprio_set.
// Each returns the canonical Linux errno (-ENFILE / -ECHILD /
// -ENOSYS / -EPERM) for "we don't have that subsystem" so
// callers fall through to a polyfill instead of the
// unhandled-syscall panic line.
i64 DoPtrace(u64 request, u64 pid, u64 addr, u64 data);
i64 DoSyslog(u64 type, u64 bufp, u64 len);
i64 DoVhangup();
i64 DoAcct(u64 filename);
i64 DoMount(u64 source, u64 target, u64 fstype, u64 flags, u64 data);
i64 DoUmount2(u64 target, u64 flags);
i64 DoSync();
i64 DoSyncfs(u64 fd);
i64 DoRename(u64 old_path, u64 new_path);
i64 DoLink(u64 old_path, u64 new_path);
i64 DoSymlink(u64 target, u64 linkpath);
i64 DoSetThreadArea(u64 u_info);
i64 DoGetThreadArea(u64 u_info);
i64 DoIoprioGet(u64 which, u64 who);
i64 DoIoprioSet(u64 which, u64 who, u64 ioprio);
// Linux pipe(2) / pipe2(2) — defined in syscall_pipe.cpp. v0
// blocking-only (O_NONBLOCK accepted but ignored). Each call
// allocates two LinuxFd slots (read + write ends, state 3/4)
// pointing at a shared kernel pipe pool entry.
i64 DoPipe(u64 user_fds);
i64 DoPipe2(u64 user_fds, u64 flags);

// Linux eventfd(2) / eventfd2(2) — defined in syscall_pipe.cpp.
// Allocates one LinuxFd slot (state 5) pointing at an eventfd
// pool entry holding a u64 counter.
i64 DoEventfd(u64 initval);
i64 DoEventfd2(u64 initval, u64 flags);
i64 DoWait4(u64 pid, u64 user_status, u64 options, u64 user_rusage);
i64 DoWaitid(u64 idtype, u64 id, u64 user_info, u64 options, u64 user_rusage);
i64 DoTimerfdCreate(u64 clockid, u64 flags);
i64 DoTimerfdSettime(u64 fd, u64 flags, u64 user_new, u64 user_old);
i64 DoTimerfdGettime(u64 fd, u64 user_curr);
i64 DoSignalfd(u64 fd, u64 user_mask, u64 sigsetsize, u64 flags);
i64 DoFadvise64(u64 fd, u64 offset, u64 len, u64 advice);
i64 DoReadahead(u64 fd, u64 offset, u64 count);
i64 DoEpollCreate(u64 size);
i64 DoEpollCreate1(u64 flags);
i64 DoEpollCtl(u64 epfd, u64 op, u64 fd, u64 event);
i64 DoEpollWait(u64 epfd, u64 events, u64 maxevents, u64 timeout_ms);
i64 DoEpollPwait(u64 epfd, u64 events, u64 maxevents, u64 timeout_ms, u64 sigmask, u64 sigsetsize);
// Inotify family (inotify.cpp). Real ring + watch table; FS
// mutations publish events via InotifyPublish() called from
// fs::routing.
i64 InotifyInit();
i64 InotifyInit1(u64 flags);
i64 DoInotifyAddWatch(u64 fd, u64 user_path, u64 mask);
i64 DoInotifyRmWatch(u64 fd, u64 wd);

// Memory-management handlers (syscall_mm.cpp). brk grows the
// per-process Linux heap; mmap supports MAP_PRIVATE +
// MAP_ANONYMOUS or MAP_PRIVATE + file-backed (no page-cache, so
// MAP_SHARED is rejected). mprotect / madvise / mremap / msync /
// mincore validate inputs the way Linux does but mostly accept
// as no-op since v0 has no swap and no page reclaim.
i64 DoBrk(u64 new_brk);
i64 DoMmap(u64 addr, u64 len, u64 prot, u64 flags, u64 fd, u64 off);
i64 DoMunmap(u64 addr, u64 len);
i64 DoMprotect(u64 addr, u64 len, u64 prot);
i64 DoMadvise(u64 addr, u64 len, u64 advice);
i64 DoMremap(u64 old_addr, u64 old_len, u64 new_len, u64 flags, u64 new_addr);
i64 DoMsync(u64 addr, u64 len, u64 flags);
i64 DoMincore(u64 addr, u64 len, u64 user_vec);
i64 DoMlock(u64 addr, u64 len);
i64 DoMunlock(u64 addr, u64 len);
i64 DoMlockall(u64 flags);
i64 DoMunlockall();

// Process-control handlers (syscall_proc.cpp). exit / exit_group publish a
// cooperative termination request and return through the dispatcher so live
// C++ frames unwind before the outer cancellation boundary calls SchedExit;
// getpid / gettid
// both return the current task id (one task per process in v0);
// kill / tgkill targeting self exits, anything else returns
// -ESRCH because we don't deliver signals yet. setpgid / getpgrp
// / getpgid / getsid / setsid are accepted as no-ops returning
// 0 / 1 (init-like ppid).
i64 DoExit(u64 status);
i64 DoExitGroup(u64 status);
i64 DoGetPid();
i64 DoGetTid();

// Linux clone(flags, stack, ptid, ctid, tls) (syscall_clone.cpp).
// CLONE_THREAD|CLONE_VM creates a same-AS thread (pthread_create). Without
// CLONE_THREAD the call is a COW fork (DoFork) honouring ptid / ctid / tls /
// stack. CLONE_VFORK additionally suspends the calling thread until the child
// execs or exits. CLONE_VM without CLONE_VFORK, or CLONE_THREAD without
// CLONE_VM, is -EINVAL.
i64 DoClone(u64 flags, u64 child_stack, u64 ptid_user, u64 ctid_user, u64 tls);

// Linux fork(2): copy-on-write address space, fd / signal / mseal / memfd
// inheritance (syscall_clone.cpp). kCapSpawnThread-gated.
i64 DoFork();

// Linux vfork(2): DoFork with CLONE_VM | CLONE_VFORK | SIGCHLD -- COW child,
// parent thread suspended until the child execs or exits.
i64 DoVfork();

// vfork completion (syscall_clone.cpp): call once child `pid` has committed an
// execve (dispatcher) or has exited (process exit path, after Exited is
// published). Releases a parent thread sleeping in DoFork(CLONE_VFORK).
// Idempotent; safe from any context.
void LinuxVforkRelease(u64 pid);

i64 DoGetpgrp();
i64 DoGetPpid();
i64 DoGetPgid(u64 pid);
i64 DoGetSid(u64 pid);
i64 DoSetPgid(u64 pid, u64 pgid);
i64 DoSetsid();
i64 DoSchedYield();
i64 DoTgkill(u64 tgid, u64 tid, u64 sig);
i64 DoKill(u64 pid, u64 sig);

// POSIX *at-family: AT_FDCWD = -100 means "resolve the path
// relative to the caller's CWD". v0 has no per-process CWD
// pointer threaded into the FAT32 lookup path yet, so AT_FDCWD
// always resolves against the sandbox root; any other dirfd is
// -EBADF until per-fd CWDs land. AT_REMOVEDIR is the unlinkat
// flag bit that turns the call into rmdir.
inline constexpr i64 kAtFdCwd = -100;
inline constexpr u64 kAtRemoveDir = 0x200;

// Path-strip helpers shared across the file / fs_mut / utime /
// utimensat handlers. Definitions live in syscall.cpp for now;
// a future slice may move them to a dedicated syscall_pathutil.cpp.
//
// StripFatPrefix: skip a leading "/fat/" mount prefix (or any run
//   of '/'). The FAT32 driver wants volume-relative paths.
// CopyAndStripFatPath: copy a u64 user pointer into a 64-byte
//   kernel buffer, NUL-terminate, then point `out_leaf` at the
//   stripped suffix. Returns false on copy failure or unterminated
//   string.
// AtFdCwdOnly: the *at-family guard — returns 0 for AT_FDCWD,
//   -EBADF (with a serial log line) otherwise.
bool HasDotDotSegment(const char* p);
const char* StripFatPrefix(const char* p);
bool CopyAndStripFatPath(u64 user_path, char (&kbuf)[64], const char*& out_leaf);
bool CopyAndStripFatPath(u64 user_path, char (&kbuf)[256], const char*& out_leaf);
i64 CopyAndCanonicalizeLinuxPath(core::Process* p, u64 user_path, char (&out)[256], bool follow_final_symlink = true);
i64 CopyAndCanonicalizeLinuxPathAt(core::Process* p, i64 dirfd, u64 user_path, char (&out)[256],
                                   bool follow_final_symlink = true);
i64 AtFdCwdOnly(i64 dirfd);

// Linux VFS + virtual (/dev/*, /proc/*) cross-TU helpers (defined in
// syscall_file.cpp, consumed by syscall_io.cpp, syscall_mm.cpp,
// extra_syscalls.cpp, syscall_fs_mut.cpp, and syscall_misc.cpp).
i64 LinuxResolveReadlink(core::Process* p, const char* path, char* out, u64 cap);
i64 LinuxReadRegularVfsBytes(core::Process* p, const core::Process::LinuxFd& snap, u64 offset, void* kernel_dst,
                             u64 len);
i64 LinuxWriteVirtualFile(core::Process* p, const core::Process::LinuxFd& snap, const void* kernel_src, u64 len);
bool LinuxFillStatFromSnapshot(core::Process* p, const core::Process::LinuxFd& snap, u8* out_stat_144);
bool LinuxIsVirtualPath(const core::Process* p, const char* canon_path);
i64 LinuxStatCanonicalPath(core::Process* p, const char* canon_path, bool follow_final_symlink, u8* out_stat_144);

// Create gate for DuetFS (defined in syscall_fs_mut.cpp, consumed by mkdir /
// mknod there and open(O_CREAT) in syscall_file.cpp): 0 when the mapping
// and the device of mount `duet_handle` are writable, else the errno a
// create of volume-relative `sub` fails with, in Linux's order -- the parent
// walk's ENOENT / ENOTDIR / ELOOP, then EEXIST for an existing name when
// `existing_is_eexist` (mkdir / mknod; open(O_CREAT) already knows the name
// is absent), then EROFS.
i64 LinuxDuetFsReadOnlyCreateError(u32 duet_handle, const char* sub, bool mapping_read_only, bool existing_is_eexist,
                                   u32 expected_block_gen = 0u);

// Memfd backing helpers (defined in extra_syscalls.cpp, consumed by
// syscall_mm.cpp for MAP_SHARED/MAP_PRIVATE, syscall_io.cpp for read/write,
// and syscall_fs_mut.cpp for ftruncate).
bool MemfdSnapshotFrames(u32 idx, u64* out_frames, u32 max_pages, u32* out_page_count, u64* out_size);
// `out_sealed` (optional) is set when F_SEAL_SHRINK / F_SEAL_GROW refused the
// resize, so the caller reports -EPERM instead of its generic errno.
bool MemfdResize(u32 idx, u64 new_size, bool* out_sealed = nullptr);
// File seals (fcntl F_ADD_SEALS / F_GET_SEALS) and their mm hooks. See
// memfd_seal_rules.h for the pure rules.
struct MemfdMapReservation
{
    bool active;
    bool deny_write;
    i32 map_slot;
    i32 split_slot;
    u32 memfd_idx;
    u32 page_offset;
    u32 page_count;
    u64 base_va;
    u64 pte_flags;
    core::Process* owner;
    const u64* frames_slice;
};

void MemfdAllowSealing(u32 idx);
i64 MemfdAddSeals(u32 idx, u64 raw_seals, bool fd_writable);
i64 MemfdGetSeals(u32 idx);
bool MemfdRangeDeniesWrite(core::Process* p, u64 addr, u64 len);
bool MemfdRangeOverlaps(core::Process* p, u64 addr, u64 len);
bool MemfdHasBorrowedUserMappings(const core::Process* p);
bool MemfdHasBusyMappings(core::Process* p);
bool MemfdTeardownProcessMappings(core::Process* p);
void MemfdDropProcessClaimsAfterAsDestroy(core::Process* p);
bool MemfdInheritClaimsForFork(core::Process* parent, core::Process* child);
i64 MemfdReserveMapShared(core::Process* p, u32 idx, u64 base, u64 aligned_len, u64 file_off, u64 pte_flags,
                          bool is_fixed_replace, MemfdMapReservation* out_res);
i64 MemfdCommitMapShared(MemfdMapReservation* res);
void MemfdAbortMapShared(MemfdMapReservation* res);
i64 MemfdProtectPage(core::Process* p, u64 va, u64 new_flags);
i64 MemfdRead(u32 idx, u64 offset, void* dst, u64 len);
i64 MemfdWrite(u32 idx, u64 offset, const void* src, u64 len);
u64 MemfdSize(u32 idx);
i64 MemfdMapShared(core::Process* p, u32 idx, u64 base, u64 aligned_len, u64 file_off, u64 pte_flags);
i64 MemfdUnmapRangeWithSplitReserve(core::Process* p, u64 addr, u64 aligned_len, i32* reserved_split_slot);
i64 MemfdUnmapRange(core::Process* p, u64 addr, u64 aligned_len);

// Global Linux poll/epoll/select wake hub (defined in pidfd_splice.cpp).
void LinuxPollEventWake();

// FS-mutating handlers (syscall_fs_mut.cpp). truncate / ftruncate
// / unlink / mkdir / rmdir route through the FAT32 *AtPath
// primitives. chmod stores bits on RamVol / DuetFS and is a quiet no-op
// on FAT32 / exFAT; chown keeps no owner; utime / utimes / utimensat /
// futimesat store timestamps in fs::file_times (linux_stat_times.h).
// Creates apply the process umask (LinuxProcessUmask).
// The *at-family delegates to the non-*at handler when dirfd == AT_FDCWD.
i64 DoUmask(u64 mask);
i64 DoChmod(u64 user_path, u64 mode);
i64 DoFchmod(u64 fd, u64 mode);
i64 DoChown(u64 user_path, u64 uid, u64 gid);
i64 DoFchown(u64 fd, u64 uid, u64 gid);
i64 DoLchown(u64 user_path, u64 uid, u64 gid);
i64 DoUtime(u64 user_path, u64 user_buf);
i64 DoMknod(u64 user_path, u64 mode, u64 dev);
i64 DoTruncate(u64 user_path, u64 length);
i64 DoFtruncate(u64 fd, u64 length);
i64 DoUnlink(u64 user_path);
i64 DoMkdir(u64 user_path, u64 mode);
i64 DoRmdir(u64 user_path);
i64 DoMkdirat(i64 dirfd, u64 user_path, u64 mode);
i64 DoUnlinkat(i64 dirfd, u64 user_path, u64 flags);
i64 DoLinkat(i64 olddirfd, u64 oldpath, i64 newdirfd, u64 newpath, u64 flags);
i64 DoSymlinkat(u64 target, i64 newdirfd, u64 linkpath);
i64 DoRenameat(i64 olddirfd, u64 oldpath, i64 newdirfd, u64 newpath);
i64 DoRenameat2(i64 olddirfd, u64 oldpath, i64 newdirfd, u64 newpath, u64 flags);
i64 DoFchownat(i64 dirfd, u64 user_path, u64 uid, u64 gid, u64 flags);
i64 DoFutimesat(i64 dirfd, u64 user_path, u64 user_times);
i64 DoFchmodat(i64 dirfd, u64 user_path, u64 mode, u64 flags);
i64 DoFaccessat(i64 dirfd, u64 user_path, u64 mode, u64 flags);
i64 DoFaccessat2(i64 dirfd, u64 user_path, u64 mode, u64 flags);
i64 DoUtimensat(i64 dirfd, u64 user_path, u64 user_times, u64 flags);

// Miscellaneous handlers (syscall_misc.cpp). The handlers that
// don't fit any of the other domain slices: arch_prctl, uname,
// set_tid_address, sysinfo, getrandom, futex, personality,
// pause, flock, get/setpriority, getcpu, prctl, getrusage,
// poll/ppoll/select/pselect6, getdents64, set/get_robust_list,
// readlink (with the /proc/self/exe special case).
i64 DoSetTidAddress(u64 user_tid_ptr);
i64 DoReadlink(u64 user_path, u64 user_buf, u64 bufsiz);
i64 DoFutex(u64 uaddr, u64 op, u64 val, u64 timeout, u64 uaddr2, u64 val3);
i64 DoGetRandom(u64 user_buf, u64 count, u64 flags);
i64 DoSysinfo(u64 user_info);
i64 DoGetrusage(u64 who, u64 user_buf);
i64 DoPoll(u64 user_fds, u64 nfds, i64 timeout_ms);
i64 DoSelect(u64 nfds, u64 rfds, u64 wfds, u64 efds, u64 timeout);
i64 DoGetdents64(u64 fd, u64 user_buf, u64 count);
i64 DoSetRobustList(u64 head, u64 len);
i64 DoGetRobustList(u64 pid, u64 user_head_ptr, u64 user_len_ptr);
i64 DoArchPrctl(u64 code, u64 addr);
i64 DoUname(u64 user_buf);
i64 DoPause();
i64 DoFlock(u64 fd, u64 op);
i64 DoPersonality(u64 persona);
i64 DoGetpriority(u64 which, u64 who);
i64 DoSetpriority(u64 which, u64 who, u64 prio);
i64 DoGetcpu(u64 user_cpu, u64 user_node, u64 user_tcache);
i64 DoPpoll(u64 user_fds, u64 nfds, u64 user_ts, u64 user_sigmask, u64 sigsetsize);
i64 DoPselect6(u64 nfds, u64 r, u64 w, u64 e, u64 user_ts, u64 user_sigmask);
i64 DoPrctl(u64 option, u64 arg2, u64 arg3, u64 arg4, u64 arg5);

// I/O handlers (syscall_io.cpp). read / write route through the
// FAT32 driver (or COM1 for stdin/stdout/stderr fds). lseek
// adjusts the per-fd cursor; ioctl handles the three TTY ioctls
// musl's stdio actually probes (TCGETS / TCSETS / TIOCGWINSZ).
// pread64 / pwrite64 save+restore the cursor around DoRead /
// DoWrite. fsync / fdatasync are no-ops (writes are synchronous).
// readv / writev iterate the iovec calling DoRead / DoWrite.
i64 DoRead(u64 fd, u64 user_buf, u64 len);
i64 DoWrite(u64 fd, u64 user_buf, u64 len);
i64 DoReadv(u64 fd, u64 user_iov, u64 iovcnt);
i64 DoWritev(u64 fd, u64 user_iov, u64 iovcnt);
i64 DoLseek(u64 fd, i64 offset, u64 whence);
i64 DoIoctl(u64 fd, u64 cmd, u64 arg);
i64 DoFsync(u64 fd);
i64 DoFdatasync(u64 fd);
i64 DoPread64(u64 fd, u64 user_buf, u64 len, i64 offset);
i64 DoPwrite64(u64 fd, u64 user_buf, u64 len, i64 offset);

// File handlers (syscall_file.cpp). open / close / stat / fstat
// / lstat / access / openat / newfstatat. open snapshots the
// FAT32 entry into the per-process linux_fds[16] table; stat
// fills a 144-byte Linux struct stat from the entry; lstat is
// identical (no symlinks); openat / newfstatat enforce the
// AT_FDCWD-only constraint via AtFdCwdOnly.
// Effective per-Process fd ceiling: min(16, p->linux_rlimit_nofile_cur).
// Used by primary fd-alloc paths (DoOpen, DoDup) so a setrlimit
// that lowers RLIMIT_NOFILE actually limits subsequent open()s.
// Auxiliary allocators (signalfd / timerfd / eventfd / inotify /
// fanotify / pidfd / pipe / msgq / memfd) currently still allow
// up to 16 — sub-GAP, separate slice. Any caller that uses the
// 0xFFFFFFFFFFFFFFFF sentinel falls through to 16.
inline u32 LinuxFdEffectiveMax(const core::Process* p)
{
    if (p == nullptr)
        return 16;
    const u64 cap = p->linux_rlimit_nofile_cur;
    if (cap == 0xFFFFFFFFFFFFFFFFull || cap > 16)
        return 16;
    return static_cast<u32>(cap);
}

i64 DoOpen(u64 user_path, u64 flags, u64 mode);
i64 DoClose(u64 fd);
i64 DoStat(u64 user_path, u64 user_buf);
i64 DoFstat(u64 fd, u64 user_buf);
i64 DoLstat(u64 user_path, u64 user_buf);
i64 DoAccess(u64 user_path, u64 mode);
i64 DoOpenat(i64 dirfd, u64 user_path, u64 flags, u64 mode);
i64 DoNewFstatat(i64 dirfd, u64 user_path, u64 user_buf, u64 flags);

// CWD / path handlers (syscall_path.cpp). chdir / fchdir replace and getcwd
// snapshots the process-owned CWD through core's coherent leaf-lock API; no
// syscall caller accesses the backing buffer directly. The string is
// volume-relative — every FAT32 / ramfs lookup site already strips the mount
// prefix at the use point.
i64 DoChdir(u64 user_path);
i64 DoFchdir(u64 fd);
i64 DoGetcwd(u64 user_buf, u64 size);

// File-descriptor handlers (syscall_fd.cpp). Per-fd state lives in
// core::Process::linux_fds[16]; dup / dup2 / dup3 / F_DUPFD share the source's
// open file description (offset, status flags, flock locks). fcntl record
// locks route through linux_file_locks.cpp to kernel/fs/locks.cpp.
i64 DoDup(u64 fd);
i64 DoDup2(u64 oldfd, u64 newfd);
i64 DoDup3(u64 oldfd, u64 newfd, u64 flags);
i64 DoFcntl(u64 fd, u64 cmd, u64 arg);

// Signal handlers (syscall_sig.cpp). v0 has no actual signal
// delivery — every entry persists state where the caller probes
// it (sigaction slots, signal mask) or returns 0 / -EINTR so
// libc paths make forward progress instead of -ENOSYS-crashing.
// SysV IPC (sysv_ipc.cpp).
//   shmget / shmat / shmdt / shmctl — named shared memory backed
//     by an 8-segment global pool of physical frames; attach
//     installs borrowed PTEs into the caller's AS.
//   semget / semop / semctl / semtimedop — 8-set / 16-sem-per-set
//     pool with sequence-linearized cancellable decrement/wait-on-zero.
//     semtimedop honors its relative timeout; removal and cancellation return
//     -EIDRM and -EINTR without abandoning live dispatcher frames.
i64 DoShmget(u64 key, u64 size, u64 shmflg);

/// Boot self-tests for the per-ResourceDomain SysV/POSIX IPC namespaces
/// (linux_ipc_scope.h). They drive the real pools with synthetic scopes and
/// retire every object they create. Each prints `[linux-ipc-scope-selftest]
/// <family> PASS` (or an explicit SKIP when the pool has no room).
void LinuxIpcScopeSelfTestSysv();
void LinuxIpcScopeSelfTestMq();
i64 DoShmat(u64 shmid, u64 shmaddr, u64 shmflg);
i64 DoShmdt(u64 shmaddr);
i64 DoShmctl(u64 shmid, u64 cmd, u64 user_buf);
i64 DoSemget(u64 key, u64 nsems, u64 semflg);
i64 DoSemop(u64 semid, u64 user_ops, u64 nops);
i64 DoSemtimedop(u64 semid, u64 user_ops, u64 nops, u64 user_timeout);
i64 DoSemctl(u64 semid, u64 semnum, u64 cmd, u64 arg);

// SysV msg queues (msg_queues.cpp). Same shape as SysV sem: 8-queue
// global pool keyed by IPC key. Each msg has an mtype prefix; recv
// can filter by mtype (== / <= |mtype|). Blocking uses stable per-slot
// sequences with cancellable read_wq / write_wq bridges.
i64 DoMsgget(u64 key, u64 msgflg);
i64 DoMsgsnd(u64 msqid, u64 user_msg, u64 msgsz, u64 msgflg);
i64 DoMsgrcv(u64 msqid, u64 user_msg, u64 msgsz, u64 mtype_filter, u64 msgflg);
i64 DoMsgctl(u64 msqid, u64 cmd, u64 user_buf);

// POSIX msg queues (msg_queues.cpp). 8-queue pool keyed by string
// name ("/foo"). LinuxFd state 13 = mqdes. Receivers see the
// highest-priority pending message. Refcounted: mq_unlink + close
// of last fd frees the ring.
i64 DoMqOpen(u64 user_name, u64 oflag, u64 mode, u64 user_attr);
i64 DoMqUnlink(u64 user_name);
i64 DoMqTimedsend(u64 mqdes, u64 user_msg, u64 msg_len, u64 prio, u64 user_timeout);
i64 DoMqTimedreceive(u64 mqdes, u64 user_msg, u64 msg_cap, u64 user_prio, u64 user_timeout);
i64 DoMqNotify(u64 mqdes, u64 user_notification);
i64 DoMqGetsetattr(u64 mqdes, u64 user_new, u64 user_old);
void PosixMqRetain(u32 idx);
void PosixMqRelease(u32 idx);
// What poll() may report for a message queue. `*token` changes with every
// message queued or taken.
void PosixMqPollState(u32 idx, bool* readable, bool* writable, u64* token);

// Extra modern fs / mm / fd / numa / namespacing surface
// (extra_syscalls.cpp). Real implementations: statx,
// copy_file_range, memfd_create, close_range, statfs / fstatfs.
// No-op success: NUMA family (set/get_mempolicy / mbind /
// migrate_pages / move_pages), mseal, process_madvise,
// process_mrelease. Honest -ENOSYS / -EINVAL: userfaultfd,
// io_uring_*, pkey_*, name_to_handle_at / open_by_handle_at,
// fsopen / fsconfig / fsmount / fspick / open_tree /
// move_mount / mount_setattr, landlock_*.
i64 DoStatx(u64 dirfd, u64 user_path, u64 flags, u64 mask, u64 user_buf);
i64 DoCopyFileRange(u64 fd_in, u64 user_off_in, u64 fd_out, u64 user_off_out, u64 len, u64 flags);
i64 DoMemfdCreate(u64 user_name, u64 flags);
void MemfdRetain(u32 idx);
void MemfdRelease(u32 idx);
i64 DoCloseRange(u64 first, u64 last, u64 flags);
i64 DoStatfs(u64 user_path, u64 user_buf);
i64 DoFstatfs(u64 fd, u64 user_buf);
i64 DoSetMempolicy(u64 mode, u64 user_nodemask, u64 maxnode);
i64 DoGetMempolicy(u64 user_mode, u64 user_nodemask, u64 maxnode, u64 addr, u64 flags);
i64 DoMbind(u64 addr, u64 len, u64 mode, u64 user_nodemask, u64 maxnode, u64 flags);
i64 DoMigratePages(u64 pid, u64 maxnode, u64 user_old, u64 user_new);
i64 DoMovePages(u64 pid, u64 nr_pages, u64 user_pages, u64 user_nodes, u64 user_status, u64 flags);
i64 DoMseal(u64 start, u64 len, u64 flags);
i64 DoProcessMadvise(u64 pidfd, u64 user_iovec, u64 vlen, u64 advice, u64 flags);
i64 DoProcessMrelease(u64 pidfd, u64 flags);
i64 DoUserfaultfd(u64 flags);
i64 DoIoUringSetup(u64 entries, u64 user_params);
i64 DoIoUringEnter(u64 fd, u64 to_submit, u64 min_complete, u64 flags, u64 user_sig, u64 sigsz);
i64 DoIoUringRegister(u64 fd, u64 op, u64 user_arg, u64 nr_args);
i64 DoPkeyAlloc(u64 flags, u64 init_val);
i64 DoPkeyFree(u64 pkey);
i64 DoPkeyMprotect(u64 addr, u64 len, u64 prot, u64 pkey);
i64 DoNameToHandleAt(u64 dirfd, u64 user_path, u64 user_handle, u64 user_mount_id, u64 flags);
i64 DoOpenByHandleAt(u64 mount_fd, u64 user_handle, u64 flags);
i64 DoFsopen(u64 user_fsname, u64 flags);
i64 DoFsconfig(u64 fd, u64 cmd, u64 user_key, u64 user_value, u64 aux);
i64 DoFsmount(u64 fs_fd, u64 flags, u64 attr_flags);
i64 DoFspick(u64 dirfd, u64 user_path, u64 flags);
i64 DoOpenTree(u64 dirfd, u64 user_path, u64 flags);
i64 DoMoveMount(u64 from_dfd, u64 user_from, u64 to_dfd, u64 user_to, u64 flags);
i64 DoMountSetattr(u64 dirfd, u64 user_path, u64 flags, u64 user_uattr, u64 size);
i64 DoLandlockCreateRuleset(u64 user_attr, u64 size, u64 flags);
i64 DoLandlockAddRule(u64 ruleset_fd, u64 rule_type, u64 user_rule_attr, u64 flags);
i64 DoLandlockRestrictSelf(u64 ruleset_fd, u64 flags);

// Keyrings (keyrings.cpp). Per-process 16-slot keyring. add_key /
// request_key + multiplexed keyctl ops (READ / DESCRIBE / UPDATE /
// SETPERM / SEARCH / INVALIDATE / CLEAR / etc.). "user" + "logon"
// types only; "asymmetric" / "encrypted" return -EOPNOTSUPP.
i64 DoAddKey(u64 user_type, u64 user_desc, u64 user_payload, u64 plen, u64 keyring);
i64 DoRequestKey(u64 user_type, u64 user_desc, u64 user_callout, u64 dest_keyring);
i64 DoKeyctl(u64 op, u64 a2, u64 a3, u64 a4, u64 a5);
void LinuxKeyringReleaseProcess(u64 pid);

// Modern pidfd signaling. pidfd_open allocates a LinuxFd state-12 slot
// backed by a generation-checked KFile. The shared KFile owns exactly one
// strong immutable target Process reference; close of the last duplicate
// drops it. Operations acquire that exact target through the KFile rathe
// than re-resolving a numeric PID.
i64 DoPidfdOpen(u64 pid, u64 flags);
i64 DoPidfdSendSignal(u64 pidfd, u64 sig, u64 user_info, u64 flags);
i64 DoPidfdGetfd(u64 pidfd, u64 target_fd, u64 flags);

// Acquire a fresh retained reference to the exact Process target stored in a
// retained pidfd receipt. Missing/wrong-kind identities return nullptr; callers
// must balance non-null results with ProcessRelease (prefer ScopedProcessRef).
core::Process* LinuxPidfdAcquireTarget(const core::LinuxFdAcquired& acquired);

// Global pidfd-exit waitqueue. Wakes every poller blocked
// on a pidfd whenever ANY Linux process exits. Sub-GAP: a
// per-pid waitqueue would scope the wake — the global form
// causes spurious wakes when an unrelated process exits, but
// the KFile target's lifecycle is re-evaluated on wake so correctness
// holds. The exit syscall may issue an advisory early wake; the Process
// reaper issues the authoritative wake only after publishing Exited. Used by:
//   - DoExitGroup     — may call LinuxPidfdExitWake() on the way out.
//   - DoEpollWait     — when at least one watched fd is a
//                       state-12 pidfd, sleeps on the queue
//                       instead of via SchedSleepTicks, so
//                       wake-on-exit latency is bounded by
//                       process-exit ordering instead of the
//                       100 ms timer cadence.
void LinuxPidfdExitWake();
sched::WaitQueue* LinuxPidfdExitWq();

// Kernel-level zero-copy fd-to-fd I/O. v0 implementations bounce
// through a 1 KiB on-stack buffer (no actual zero-copy yet, but
// the syscall surface works so callers don't need to roll thei
// own pipe-pumping loops). splice/tee share a 1 KiB chunk; vmsplice
// handles only the iovec→pipe direction.
i64 DoSplice(u64 fd_in, u64 user_off_in, u64 fd_out, u64 user_off_out, u64 len, u64 flags);
i64 DoTee(u64 fd_in, u64 fd_out, u64 len, u64 flags);
i64 DoVmsplice(u64 fd, u64 user_iov, u64 nr_segs, u64 flags);

i64 DoRtSigaction(u64 signum, u64 new_act, u64 old_act, u64 sigsetsize);

// Deliver a Linux signal to `target`. Looks up the target's
// sigaction[sig]; for SIG_DFL with a fatal default action, kills
// every task in target via SchedKillByProcess and publishes the
// signal as the process's write-once group exit status
// (ProcessLinuxPublishGroupExit) so the parent's wait4 surfaces the
// right wstatus. SIG_IGN drops the
// signal. User handlers are pushed onto linux_pending_signals;
// LinuxSignalCheckAndDeliver (signal_deliver.cpp) later builds the
// rt_sigframe and runs the handler on the syscall return path, and
// signalfd / rt_sigpending observe the same bit. Returns 0 on success;
// signum out of range returns -EINVAL.
//
// Safe to call from any kernel context — IRQ-off bracketed
// internally for the bitmap mutation.
i64 LinuxSignalDeliver(core::Process* target, u32 signum);

// Same chokepoint with explicit siginfo (sigqueue / tgkill / timers /
// SIGCHLD). `target_tid` != 0 queues on that thread's private pending set;
// `override_rlimit` is Linux's si_code >= 0 rule. Returns 0, -EPERM,
// -EINVAL, or -EAGAIN (rt signal over RLIMIT_SIGPENDING). Must be called
// with no spinlock held (wakes signalfd readers). `queued_out` (optional)
// reports whether the info was queued (false when SIG_IGN dropped it, a
// standard signal coalesced, or the queue was full).
i64 LinuxSignalDeliverInfo(core::Process* target, const core::LinuxSigInfo& info, u64 target_tid, bool override_rlimit,
                           bool* queued_out = nullptr);

// True iff signum (1..64) has a fatal default action: every signal
// except the ignore set (SIGCHLD / SIGURG / SIGWINCH), SIGCONT and the
// stop set (SIGSTOP / SIGTSTP / SIGTTIN / SIGTTOU), as on Linux --
// including SIGALRM / SIGVTALRM / SIGPROF and the real-time signals.
// Non-fatal signals just sit in the pending bitmap; stop / continue
// semantics are not modelled (v0 treats them as non-fatal queues).
bool LinuxSignalIsFatalDefault(u32 signum);
i64 DoRtSigprocmask(u64 how, u64 user_set, u64 user_oldset, u64 sigsetsize);
i64 DoSigaltstack(u64 ss, u64 old_ss, u64 current_rsp = 0);
i64 DoRtSigreturn(arch::TrapFrame* frame);
i64 DoRtSigpending(u64 user_set, u64 sigsetsize);
i64 DoRtSigsuspend(u64 user_mask, u64 sigsetsize);
i64 DoRtSigtimedwait(u64 user_mask, u64 user_info, u64 user_ts, u64 sigsetsize);

// Time / clock handlers (syscall_time.cpp). NowNs is the
// HPET-derived "nanoseconds since boot" reading every Linux
// clock currently bottoms out in (CLOCK_REALTIME ≈ boot in v0).
// LinuxNowNs in the public wrapper layer forwards to it.
u64 NowNs();
// NowNs() + the S3 sleep total (CLOCK_BOOTTIME); sysinfo uptime and /proc/uptime.
u64 BoottimeNowNs();
i64 DoClockGetTime(u64 clk_id, u64 user_ts);
i64 DoGettimeofday(u64 user_tv, u64 user_tz);
i64 DoTime(u64 user_tloc);
i64 DoNanosleep(u64 user_req, u64 user_rem);
i64 DoTimes(u64 user_buf);
i64 DoClockGetres(u64 clk_id, u64 user_res);
i64 DoClockNanosleep(u64 clk_id, u64 flags, u64 user_req, u64 user_rem);

// Real clock-mutator handlers. v0 maintains a single signed
// `g_realtime_offset_ns` added to NowNs() on CLOCK_REALTIME reads;
// CLOCK_MONOTONIC / boot-relative clocks ignore the offset.
// Cap-gated by kCapDebug — Linux's CAP_SYS_TIME analog in v0 (no
// dedicated time-set cap yet). Untrusted callers see -EPERM.
// clock_adjtime / adjtimex are real (DoClockAdjtime, syscall_time.cpp): the
// 200-byte struct timex (LinuxTimex) reads back for a modes == 0 call; mutating
// mode bits need the cap and CLOCK_REALTIME, and the call always reports
// TIME_ERROR (no NTP discipline).
i64 DoClockSettime(u64 clk_id, u64 user_ts);
i64 DoSettimeofday(u64 user_tv, u64 user_tz);
i64 DoClockAdjtime(u64 clk_id, u64 user_buf);
i64 DoAdjtimex(u64 user_buf);

// Read the live realtime offset (signed ns). Exposed for any othe
// TU that needs to format a wall-clock time (e.g. uname-style date
// printing, log timestamping). Monotonic readers should keep using
// NowNs() directly.
i64 LinuxRealtimeOffsetNs();

// CLOCK_REALTIME ns through the same vDSO-coherent source clock_gettime uses.
// The source of every file timestamp the Linux ABI stamps (linux_stat_times.h).
u64 LinuxRealtimeVdsoNowNs();

// What clock_gettime reports now for a wall, TAI, monotonic or boot clock.
// Compare an absolute time from a program with this, never with
// time::MonotonicNs: the vDSO page has a rate of its own and the two drift
// apart. Without a TSC it reads the RTC (milliseconds): hold no spinlock.
enum class LinuxClockAxis : u8; // linux_time_rules.h
u64 LinuxClockAxisNowNs(LinuxClockAxis axis);

// Scheduler-policy handlers (syscall_sched.cpp). v0 has one real
// scheduler (round-robin kernel threads) and BSP-only SMP, so
// every handler reports SCHED_OTHER on CPU 0 and rejects
// real-time class transitions with -EPERM.
i64 DoSchedSetaffinity(u64 pid, u64 cpusetsize, u64 user_mask);
i64 DoSchedGetaffinity(u64 pid, u64 cpusetsize, u64 user_mask);
i64 DoSchedGetscheduler(u64 pid);
i64 DoSchedSetscheduler(u64 pid, u64 policy, u64 user_param);
i64 DoSchedGetparam(u64 pid, u64 user_param);
i64 DoSchedSetparam(u64 pid, u64 user_param);
i64 DoSchedGetPriorityMax(u64 policy);
i64 DoSchedGetPriorityMin(u64 policy);
i64 DoSchedRrGetInterval(u64 pid, u64 user_ts);

// Credential handlers (syscall_cred.cpp). All are uid-0/gid-0
// no-ops in v0 — DuetOS has no Linux-style user account model.
i64 DoGetUid();
i64 DoGetGid();
i64 DoGetEuid();
i64 DoGetEgid();
i64 DoSetuid(u64 uid);
i64 DoSetgid(u64 gid);
i64 DoSetreuid(u64 ruid, u64 euid);
i64 DoSetregid(u64 rgid, u64 egid);
i64 DoSetresuid(u64 ruid, u64 euid, u64 suid);
i64 DoSetresgid(u64 rgid, u64 egid, u64 sgid);
i64 DoGetresuid(u64 user_r, u64 user_e, u64 user_s);
i64 DoGetresgid(u64 user_r, u64 user_e, u64 user_s);
i64 DoSetfsuid(u64 uid);
i64 DoSetfsgid(u64 gid);
i64 DoGetgroups(u64 size, u64 user_list);
i64 DoSetgroups(u64 size, u64 user_list);
i64 DoCapget(u64 user_hdr, u64 user_data);
i64 DoCapset(u64 user_hdr, u64 user_data);

// =============================================================
// Auxiliary handlers (syscall_aux.cpp) — route-throughs and
// trivial-but-correct stubs for spec syscalls that don't need
// a full implementation in v0. See file header for rationale.
// =============================================================
i64 DoTkill(u64 tid, u64 sig);
i64 DoMknodat(i64 dirfd, u64 user_path, u64 mode, u64 dev);
i64 DoReadlinkat(i64 dirfd, u64 user_path, u64 user_buf, u64 bufsiz);
i64 DoUtimes(u64 user_path, u64 user_times);
i64 DoRtTgsigqueueinfo(u64 tgid, u64 tid, u64 sig, u64 user_info);
i64 DoCreat(u64 user_path, u64 mode);

i64 DoPreadv(u64 fd, u64 user_iov, u64 iovcnt, i64 offset);
i64 DoPwritev(u64 fd, u64 user_iov, u64 iovcnt, i64 offset);
i64 DoPreadv2(u64 fd, u64 user_iov, u64 iovcnt, i64 offset, u64 flags);
i64 DoPwritev2(u64 fd, u64 user_iov, u64 iovcnt, i64 offset, u64 flags);

i64 DoAlarm(u64 seconds);
i64 DoGetitimer(u64 which, u64 user_value);
i64 DoSetitimer(u64 which, u64 user_new, u64 user_old);
i64 DoMembarrier(u64 cmd, u64 flags);
i64 DoMlock2(u64 addr, u64 len, u64 flags);
i64 DoFallocate(u64 fd, u64 mode, u64 offset, u64 len);
i64 DoSyncFileRange(u64 fd, u64 offset, u64 nbytes, u64 flags);
i64 DoFchmodat2(i64 dirfd, u64 user_path, u64 mode, u64 flags);
i64 DoOpenat2(i64 dirfd, u64 user_path, u64 user_how, u64 how_size);
i64 DoEpollPwait2(u64 epfd, u64 events, u64 maxevents, u64 user_ts, u64 sigmask, u64 sigsetsize);
i64 DoSendfile(u64 out_fd, u64 in_fd, u64 user_offset, u64 count);

// Auxiliary batch 2 — spec-correct errnos for unsupported
// surfaces (better than -ENOSYS where the API is recognised).
i64 DoSetxattr(u64 path, u64 name, u64 value, u64 size, u64 flags);
i64 DoLsetxattr(u64 path, u64 name, u64 value, u64 size, u64 flags);
i64 DoFsetxattr(u64 fd, u64 name, u64 value, u64 size, u64 flags);
i64 DoGetxattr(u64 path, u64 name, u64 value, u64 size);
i64 DoLgetxattr(u64 path, u64 name, u64 value, u64 size);
i64 DoFgetxattr(u64 fd, u64 name, u64 value, u64 size);
i64 DoListxattr(u64 path, u64 list, u64 size);
i64 DoLlistxattr(u64 path, u64 list, u64 size);
i64 DoFlistxattr(u64 fd, u64 list, u64 size);
i64 DoRemovexattr(u64 path, u64 name);
i64 DoLremovexattr(u64 path, u64 name);
i64 DoFremovexattr(u64 fd, u64 name);
i64 DoRtSigqueueinfo(u64 tgid, u64 sig, u64 user_info);
i64 DoUnshare(u64 flags);
i64 DoSetns(u64 fd, u64 nstype);
i64 DoModifyLdt(u64 func, u64 ptr, u64 bytecount);
i64 DoProcessVmReadv(u64 pid, u64 lvec, u64 lcnt, u64 rvec, u64 rcnt, u64 flags);
i64 DoProcessVmWritev(u64 pid, u64 lvec, u64 lcnt, u64 rvec, u64 rcnt, u64 flags);
i64 DoKcmp(u64 pid1, u64 pid2, u64 type, u64 idx1, u64 idx2);
i64 DoSeccomp(u64 op, u64 flags, u64 args);
i64 DoRestartSyscall();
i64 DoSchedSetattr(u64 pid, u64 attr, u64 flags);
i64 DoSchedGetattr(u64 pid, u64 attr, u64 size, u64 flags);

// Auxiliary batch 3 — POSIX timers, legacy / newer-Linux entries.
i64 DoTimerCreate(u64 clockid, u64 sevp, u64 user_timerid);
i64 DoTimerSettime(u64 timerid, u64 flags, u64 user_new, u64 user_old);
i64 DoTimerGettime(u64 timerid, u64 user_curr);
i64 DoTimerGetoverrun(u64 timerid);
i64 DoTimerDelete(u64 timerid);
i64 DoGetdents(u64 fd, u64 user_buf, u64 count);
i64 DoUselib(u64 library);
i64 DoRemapFilePages(u64 addr, u64 size, u64 prot, u64 pgoff, u64 flags);
i64 DoEpollCtlOld(u64 a1, u64 a2, u64 a3, u64 a4);
i64 DoEpollWaitOld(u64 a1, u64 a2, u64 a3, u64 a4);
i64 DoFutexWaitv(u64 waiters, u64 nr_futexes, u64 flags, u64 timeout, u64 clockid);
i64 DoFutexWake(u64 uaddr, u64 mask, u64 nr, u64 flags);
i64 DoFutexWait(u64 uaddr, u64 val, u64 mask, u64 flags, u64 timeout, u64 clockid);
i64 DoFutexRequeue(u64 waiters, u64 flags, u64 nr_wake, u64 nr_requeue);
i64 DoSetMempolicyHomeNode(u64 start, u64 len, u64 home_node, u64 flags);
i64 DoCachestat(u64 fd, u64 user_range, u64 user_cstat, u64 flags);
i64 DoMemfdSecret(u64 flags);
i64 DoMapShadowStack(u64 addr, u64 size, u64 flags);
i64 DoStatmount(u64 req, u64 buf, u64 bufsize, u64 flags);
i64 DoListmount(u64 req, u64 buf, u64 bufsize, u64 flags);
i64 DoLsmGetSelfAttr(u64 attr, u64 ctx, u64 size, u64 flags);
i64 DoLsmSetSelfAttr(u64 attr, u64 ctx, u64 size, u64 flags);
i64 DoLsmListModules(u64 ids, u64 size, u64 flags);
i64 DoQuotactlFd(u64 fd, u64 cmd, u64 id, u64 addr);
i64 DoIoPgetevents(u64 ctx, u64 min_nr, u64 nr, u64 events, u64 timeout, u64 sig);
i64 DoRseq(u64 rseq, u64 rseq_len, u64 flags, u64 sig);

// Alarm / itimer hook — called from LinuxSyscallDispatch right
// before LinuxSignalCheckAndDeliver. If a process's
// ITIMER_REAL deadline has elapsed, raises SIGALRM so the
// signal-deliver pass picks it up on this same syscall return.
void LinuxAlarmCheckAndRaise(::duetos::core::Process* p);

// Thread exit (syscall_timer.cpp): unlatch POSIX timers whose
// SIGEV_THREAD_ID instance died with `tid` and stop thread-CPU timers on it.
void LinuxTimerOnThreadExit(::duetos::core::Process* p, u64 tid);

// clock_settime / settimeofday / adjtimex wall-clock step (syscall_timer.cpp):
// re-map every armed TIMER_ABSTIME CLOCK_REALTIME POSIX timer (Linux
// clock_was_set). Call with no lock held.
void LinuxTimerClockWasSet();
// Its timerfd half (syscall_async_io.cpp), called by LinuxTimerClockWasSet.
void LinuxTimerfdClockWasSet();
// Call before the step, while the old time can still be read, with no lock held.
void LinuxTimerfdClockWillBeSet();

// SysV SHM exit-time drain (sysv_ipc.cpp) — called from ProcessRelease.
// Drops the refcount DoShmat took for every attachment the process still
// holds, so exiting without shmdt(2) cannot strand a segment and its pool
// slot forever. Does not touch p->as, so it is safe anywhere in teardown.
void LinuxShmDrainProcess(::duetos::core::Process* p);

// Vector forms of socket recv/send (syscall_socket.cpp).
i64 DoRecvmmsg(u64 fd, u64 user_mmsgvec, u64 vlen, u64 flags, u64 user_timeout);
i64 DoSendmmsg(u64 fd, u64 user_mmsgvec, u64 vlen, u64 flags);

// Extended clone with struct-bundled args (syscall_clone.cpp).
i64 DoClone3(u64 user_args, u64 size);

} // namespace duetos::subsystems::linux::internal
