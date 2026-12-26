/*
 * DuetOS — Linux ABI syscall surface: implementation.
 *
 * Companion to syscall.h (the Linux-subsystem header next to
 * this file) — see there for the SYS_* enum mirroring Linux
 * x86_64 syscall numbers and the dispatch contract.
 *
 * WHAT
 *   Implements (or stubs) every Linux syscall a Linux-flavour
 *   userland might call via the `syscall` instruction. Numbers
 *   match upstream Linux x86_64 — they're ABI in the same way
 *   DuetOS native SYS_* numbers are ABI: never reused, never
 *   renumbered.
 *
 * HOW
 *   `syscall_entry.S` (in this directory) is the asm stub
 *   MSR_LSTAR points at. It builds a TrapFrame and calls
 *   `LinuxSyscallDispatch` here, which is one big switch on
 *   the syscall number. Each handler either:
 *     - reuses an existing DuetOS native syscall (most cases:
 *       Linux read/write/openat translate to SYS_READ etc.),
 *     - implements Linux semantics directly (mmap flag fan-out,
 *       futex, signal-set bookkeeping),
 *     - returns -ENOSYS for genuinely-unsupported entries.
 *
 *   The auto-generated header `linux_syscall_table_generated.h`
 *   provides the full {number, name, supported?} table for the
 *   coverage scoreboard the boot log emits — same model as
 *   the Win32 NT-coverage logger.
 *
 * FILE LAYOUT
 *   The handler implementations themselves live in per-domain
 *   sibling translation units (syscall_<area>.cpp), each defining
 *   its handlers in the duetos::subsystems::linux::internal
 *   namespace. The list (cred, fd, file, fs_mut, io, misc, mm,
 *   path, pathutil, proc, rlimit, sched, sig, stub, time) +
 *   their decls live in syscall_internal.h.
 *
 *   This TU keeps:
 *     - the syscall-number enum (kSys*) — the ABI-stable inputs
 *       to the dispatch switch;
 *     - the LinuxSyscallDispatch switch itself;
 *     - SyscallInit + the MSR / SFMASK / KERNEL_GS_BASE wiring;
 *     - LinuxLogAbiCoverage (boot-time coverage scoreboard);
 *     - thin Linux* public wrappers exposed to the NT→Linux
 *       translator and to other kernel callers.
 *
 *   `using namespace internal;` at the top hoists every Do*
 *   handler back into this TU's outer namespace so the dispatch
 *   switch keeps reading like the in-TU layout the file used
 *   to have.
 */

#include "subsystems/linux/syscall.h"

#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/fanotify.h"
#include "subsystems/linux/linux_syscall_table_generated.h"
#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/syscall_socket.h"
#include "syscall/syscall.h"

#include "arch/x86_64/hpet.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/syscall_msr.h"
#include "arch/x86_64/timer.h"
#include "arch/x86_64/traps.h"
#include "diag/kdbg.h"
#include "log/klog.h"
#include "diag/cleanroom_trace.h"
#include "diag/log_names.h"
#include "proc/process.h"
#include "util/random.h"
#include "cpu/percpu.h"
#include "fs/fat32.h"
#include "fs/io_uring.h"
#include "fs/vfs.h"
#include "loader/elf_loader.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/spawn.h"
#include "sched/sched.h"
#include "subsystems/linux/signal_deliver.h"
#include "util/nospec.h"
// translate.h removed — LinuxGapFill is dead now that primary
// dispatch is dense across the Linux x86_64 spec surface. The
// native + NT translation paths still use translate.h from
// kernel/syscall/syscall.cpp, so the TU itself stays.

extern "C" void linux_syscall_entry();
extern "C" void cstar_compat_syscall_entry();

namespace duetos::subsystems::linux
{

namespace internal
{
void LinuxSignalResetForExec(core::Process* p);
void PosixMqClearNotifyForProcess(u64 owner_pid);
} // namespace internal

// Hoist cross-TU primitives (errno constants, sibling-TU handler
// declarations) into the subsystem's outer namespace so the
// dispatcher and the anonymous-namespace helpers below can call
// them unqualified, matching the in-TU layout this file used to
// have. Internal-only consumers outside this TU pick the names
// up by including syscall_internal.h.
using namespace internal;

namespace
{
// Hot-path tracing gate for LinuxSyscallDispatch. Debug keeps
// full trace scopes; release compiles them fully out so each
// syscall pays no trace RAII construction/destruction overhead.
#if defined(NDEBUG)
inline constexpr bool kTraceLinuxSyscallDispatch = false;
#else
inline constexpr bool kTraceLinuxSyscallDispatch = true;
#endif

// Linux x86_64 MSR numbers.
constexpr u32 kMsrStar = 0xC0000081;  // CS selectors for syscall/sysret
constexpr u32 kMsrLstar = 0xC0000082; // entry RIP for 64-bit syscall
constexpr u32 kMsrCstar = 0xC0000083; // entry RIP for compat-mode syscall (AMD)
// kMsrFsBase moved with DoArchPrctl into syscall_misc.cpp.
constexpr u32 kMsrSfmask = 0xC0000084;       // RFLAGS mask applied at entry
constexpr u32 kMsrKernelGsBase = 0xC0000102; // swapgs source for kernel GS

// Linux errno constants live in syscall_internal.h so sibling
// translation units (syscall_cred.cpp, etc.) can return them
// without redeclaring. The `using namespace internal;` directive
// above makes them visible here without qualification.

// Linux mmap flag bits (kMapPrivate / kMapAnonymous) moved with
// DoMmap into syscall_mm.cpp.

// kLinuxIoMax (per-call read/write byte cap) moved with DoRead /
// DoWrite into syscall_io.cpp.

void WriteMsr(u32 msr, u64 value)
{
    const u32 lo = static_cast<u32>(value & 0xFFFFFFFFu);
    const u32 hi = static_cast<u32>(value >> 32);
    asm volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));
}

// Linux x86_64 syscall numbers we recognise. Spec-stable — the
// RAX number IS the ABI, so these cannot be reassigned. We
// intentionally enumerate only the ones implemented today;
// others fall through to the default -ENOSYS arm.
enum : u64
{
    kSysRead = 0,
    kSysWrite = 1,
    kSysOpen = 2,
    kSysClose = 3,
    kSysStat = 4,
    kSysFstat = 5,
    kSysLstat = 6,
    kSysLseek = 8,
    kSysMmap = 9,
    kSysMunmap = 11,
    kSysBrk = 12,
    kSysRtSigaction = 13,
    kSysRtSigprocmask = 14,
    kSysReadv = 19,
    kSysIoctl = 16,
    kSysWritev = 20,
    kSysMadvise = 28,
    kSysGetPid = 39,
    kSysExit = 60,
    kSysUname = 63,
    kSysGetUid = 102,
    kSysGetGid = 104,
    kSysGetEuid = 107,
    kSysGetEgid = 108,
    kSysArchPrctl = 158,
    kSysExitGroup = 231,
    kSysSetTidAddress = 218,
    kSysAccess = 21,
    kSysGetcwd = 79,
    kSysReadlink = 89,
    kSysFutex = 202,
    kSysGetRandom = 318,
    kSysClockGetTime = 228,
    kSysTime = 201,
    kSysNanosleep = 35,
    kSysMprotect = 10,
    kSysRtSigreturn = 15,
    kSysSigaltstack = 131,
    kSysSchedYield = 24,
    kSysGetTid = 186,
    kSysTgkill = 234,
    kSysKill = 62,
    kSysPread = 17,
    kSysPwrite = 18,
    kSysDup = 32,
    kSysDup2 = 33,
    kSysFsync = 74,
    kSysFdatasync = 75,
    kSysFcntl = 72,
    kSysGettimeofday = 96,
    kSysGetrlimit = 97,
    kSysSysinfo = 99,
    kSysChdir = 80,
    kSysFchdir = 81,
    kSysSetPgid = 109,
    kSysGetPpid = 110,
    kSysGetpgrp = 111,
    kSysGetPgid = 121,
    kSysGetSid = 124,
    kSysSetrlimit = 160,
    kSysPrlimit64 = 302,
    // Batch 54 — modern *at-family + directory + poll/select + rusage.
    // Everything here routes through an existing primary handler
    // (openat → DoOpen with AT_FDCWD treatment, newfstatat → DoStat
    // / DoFstat, dup3 → DoDup2) or is a structural stub (poll /
    // select / getdents64 / getrusage returning valid-shaped
    // results so callers can progress instead of -ENOSYS-crashing).
    kSysPoll = 7,
    kSysSelect = 23,
    kSysGetrusage = 98,
    kSysGetdents64 = 217,
    kSysOpenat = 257,
    kSysNewFstatat = 262,
    kSysDup3 = 292,
    // set_robust_list / get_robust_list — musl calls set_robust_list
    // at thread init. Accepting + no-op is the usual glibc-compat
    // move (we have no robust-futex machinery).
    kSysSetRobustList = 273,
    kSysGetRobustList = 274,

    // Batch 55 — fill out the most commonly-probed unimplemented
    // syscalls. Two flavours:
    //
    //   * No-op compat stubs — calls whose v0 semantics are
    //     "we don't model that subsystem (permissions, uids,
    //     priorities, mlock, etc.); return success / sane
    //     default so static-musl + simple POSIX programs make
    //     forward progress instead of bailing on -ENOSYS."
    //
    //   * Real-ish FS ops — `truncate` / `ftruncate` / `unlink` /
    //     `mkdir` / `rmdir` route through the existing FAT32
    //     primitives (Fat32TruncateAtPath / Fat32DeleteAtPath /
    //     Fat32MkdirAtPath / Fat32RmdirAtPath). lstat aliases stat
    //     since we have no symlinks — see DoLstat below.
    kSysMremap = 25,
    kSysMsync = 26,
    kSysMincore = 27,
    kSysPause = 34,
    kSysFlock = 73,
    kSysTruncate = 76,
    kSysFtruncate = 77,
    kSysMkdir = 83,
    kSysRmdir = 84,
    kSysUnlink = 87,
    kSysChmod = 90,
    kSysFchmod = 91,
    kSysChown = 92,
    kSysFchown = 93,
    kSysLchown = 94,
    kSysTimes = 100,
    kSysSetuid = 105,
    kSysSetgid = 106,
    kSysSetreuid = 113,
    kSysSetregid = 114,
    kSysGetgroups = 115,
    kSysSetgroups = 116,
    kSysSetresuid = 117,
    kSysGetresuid = 118,
    kSysSetresgid = 119,
    kSysGetresgid = 120,
    kSysSetfsuid = 122,
    kSysSetfsgid = 123,
    kSysCapget = 125,
    kSysCapset = 126,
    kSysUtime = 132,
    kSysMknod = 133,
    kSysPersonality = 135,
    kSysGetpriority = 140,
    kSysSetpriority = 141,
    kSysMlock = 149,
    kSysMunlock = 150,
    kSysMlockall = 151,
    kSysMunlockall = 152,

    // Batch 56 — additional compat stubs + *at-family delegations.
    // Brings overall primary coverage further + gives common
    // POSIX/glibc idioms a landing spot so they don't `-ENOSYS`.
    //
    // *at-family notes: we have no per-process CWD, so AT_FDCWD
    // (the common case) resolves against the sandbox root exactly
    // like the non-*at variants. Other dirfd values — -EBADF.
    //
    // FS-mutation surface: rename wires through to Fat32RenameAtPath
    // (DoRename in syscall_fs_mut.cpp). link / symlink return
    // -EOPNOTSUPP because FAT32 has no hardlink concept and v0 has
    // no symlink storage — spec-correct so glibc falls back to its
    // copy-then-rename path rather than treating it as permissions.
    kSysPtrace = 101,
    kSysSyslog = 103,
    kSysSetsid = 112,
    kSysVhangup = 153,
    kSysAcct = 163,
    kSysMount = 165,
    kSysUmount2 = 166,
    kSysSync = 162,
    kSysSyncfs = 306,
    kSysRename = 82,
    kSysLink = 86,
    kSysSymlink = 88,
    kSysSetThreadArea = 205,
    kSysGetThreadArea = 211,
    kSysIoprioGet = 252,
    kSysIoprioSet = 251,
    kSysSchedSetaffinity = 203,
    kSysSchedGetaffinity = 204,
    kSysSchedSetparam = 142,
    kSysSchedGetparam = 143,
    kSysSchedSetscheduler = 144,
    kSysSchedGetscheduler = 145,
    kSysSchedGetPriorityMax = 146,
    kSysSchedGetPriorityMin = 147,
    kSysSchedRrGetInterval = 148,
    kSysClockGetres = 229,
    kSysClockNanosleep = 230,
    kSysGetcpu = 309,
    kSysMkdirat = 258,
    kSysUnlinkat = 263,
    kSysLinkat = 265,
    kSysSymlinkat = 266,
    kSysRenameat = 264,
    kSysRenameat2 = 316,
    kSysFchownat = 260,
    kSysFutimesat = 261,
    kSysFchmodat = 268,
    kSysFaccessat = 269,
    kSysFaccessat2 = 439,
    kSysUtimensat = 280,

    // Batch 67 — common syscalls that previously fell through to
    // the "unhandled" path. Each gets a Linux-shaped no-op so
    // a caller probing for "is this kernel a Linux v4+?" doesn't
    // immediately bail. Real semantics wait for the underlying
    // subsystem to land:
    //   pipe / pipe2          : -ENFILE (no pipe machinery)
    //   wait4 / waitid        : -ECHILD (no fork, no children)
    //   rt_sigpending         : 0 mask (no signal delivery)
    //   rt_sigsuspend / sigtimedwait / pselect6 / ppoll : -EINTR
    //   eventfd / eventfd2    : -ENOSYS
    //   timerfd_*             : -ENOSYS
    //   signalfd / signalfd4  : -ENOSYS
    //   fadvise64             : 0 (no readahead — accept)
    //   readahead             : 0
    //   epoll_create*         : -ENOSYS
    //   inotify_init*         : -ENOSYS
    //   prctl                 : minimal — PR_GET/SET_NAME accepted
    kSysPipe = 22,
    kSysPipe2 = 293,
    kSysWait4 = 61,
    kSysWaitid = 247,
    kSysRtSigpending = 127,
    kSysRtSigsuspend = 130,
    kSysRtSigtimedwait = 128,
    kSysPpoll = 271,
    kSysPselect6 = 270,
    kSysEventfd = 284,
    kSysEventfd2 = 290,
    kSysTimerfdCreate = 283,
    kSysTimerfdSettime = 286,
    kSysTimerfdGettime = 287,
    kSysSignalfd = 282,
    kSysSignalfd4 = 289,
    kSysFadvise64 = 221,
    kSysReadahead = 187,
    kSysEpollCreate = 213,
    kSysEpollCreate1 = 291,
    kSysEpollCtl = 233,
    kSysEpollWait = 232,
    kSysEpollPwait = 281,
    kSysInotifyInit = 253,
    kSysInotifyInit1 = 294,
    kSysPrctl = 157,

    // Batch 68 — Linux BSD-socket syscalls. v0 has no userland
    // socket layer; each handler returns -ENETDOWN or -ENOSYS so
    // a libc fallback to "no network" runs cleanly instead of
    // panicking on the unhandled-syscall path.
    kSysSocket = 41,
    kSysConnect = 42,
    kSysAccept = 43,
    kSysSendto = 44,
    kSysRecvfrom = 45,
    kSysSendmsg = 46,
    kSysRecvmsg = 47,
    kSysShutdown = 48,
    kSysBind = 49,
    kSysListen = 50,
    kSysGetsockname = 51,
    kSysGetpeername = 52,
    kSysSocketpair = 53,
    kSysSetsockopt = 54,
    kSysGetsockopt = 55,
    kSysAccept4 = 288,
    kSysSendmmsg = 307,
    kSysRecvmmsg = 299,

    // Batch 69 — process-control + IPC. Each returns a Linux-
    // shaped error so probing libc paths bail cleanly.
    kSysClone = 56,
    kSysFork = 57,
    kSysVfork = 58,
    kSysClone3 = 435,
    kSysExecve = 59,
    kSysExecveat = 322,
    kSysChroot = 161,
    kSysPivotRoot = 155,
    kSysUmask = 95,
    // SysV IPC.
    kSysShmget = 29,
    kSysShmat = 30,
    kSysShmctl = 31,
    kSysShmdt = 67,
    kSysSemget = 64,
    kSysSemop = 65,
    kSysSemctl = 66,
    kSysSemtimedop = 220,
    kSysMsgget = 68,
    kSysMsgsnd = 69,
    kSysMsgrcv = 70,
    kSysMsgctl = 71,
    // POSIX message queues.
    kSysMqOpen = 240,
    kSysMqUnlink = 241,
    kSysMqTimedsend = 242,
    kSysMqTimedreceive = 243,
    kSysMqNotify = 244,
    kSysMqGetsetattr = 245,
    // inotify mutators.
    kSysInotifyAddWatch = 254,
    kSysInotifyRmWatch = 255,
    // misc.
    kSysIoSetup = 206,
    kSysIoDestroy = 207,
    kSysIoGetevents = 208,
    kSysIoSubmit = 209,
    kSysIoCancel = 210,
    kSysSwapon = 167,
    kSysSwapoff = 168,
    kSysReboot = 169,
    kSysSethostname = 170,
    kSysSetdomainname = 171,
    kSysIopl = 172,
    kSysIoperm = 173,
    kSysQuotactl = 179,

    // Modern signaling: pidfd holds a refcount on a Process. v0
    // pidfds use LinuxFd state 12 with first_cluster = pid (we
    // ProcessRetain at open and Release at close).
    kSysPidfdOpen = 434,
    kSysPidfdSendSignal = 424,
    kSysPidfdGetfd = 438,

    // Kernel-level zero-copy fd-to-fd I/O.
    kSysSplice = 275,
    kSysTee = 276,
    kSysVmsplice = 278,

    // Modern fs / mm / fd / numa surface (extra_syscalls.cpp).
    kSysStatfs = 137,
    kSysFstatfs = 138,
    kSysStatx = 332,
    kSysCopyFileRange = 326,
    kSysMemfdCreate = 319,
    kSysCloseRange = 436,
    kSysMseal = 462,
    kSysProcessMadvise = 440,
    kSysProcessMrelease = 448,
    kSysSetMempolicy = 238,
    kSysGetMempolicy = 239,
    kSysMbind = 237,
    kSysMigratePages = 256,
    kSysMovePages = 279,
    kSysUserfaultfd = 323,
    kSysIoUringSetup = 425,
    kSysIoUringEnter = 426,
    kSysIoUringRegister = 427,
    kSysPkeyAlloc = 330,
    kSysPkeyFree = 331,
    kSysPkeyMprotect = 329,
    kSysNameToHandleAt = 303,
    kSysOpenByHandleAt = 304,
    kSysFsopen = 430,
    kSysFsconfig = 431,
    kSysFsmount = 432,
    kSysFspick = 433,
    kSysOpenTree = 428,
    kSysMoveMount = 429,
    kSysMountSetattr = 442,
    kSysLandlockCreateRuleset = 444,
    kSysLandlockAddRule = 445,
    kSysLandlockRestrictSelf = 446,

    // Privileged tracing / observability — refuse to ring-3
    // cleanly. Real impl needs CAP_SYS_ADMIN-style gating which
    // we'd land alongside an actual engine.
    kSysBpf = 321,
    kSysPerfEventOpen = 298,
    kSysFinitModule = 313,
    kSysInitModule = 175,
    kSysDeleteModule = 176,
    kSysKexecLoad = 246,
    kSysKexecFileLoad = 320,

    // fanotify (kernel/subsystems/linux/fanotify.cpp).
    kSysFanotifyInit = 300,
    kSysFanotifyMark = 301,

    // Real-time clock + adjustments. We have no RTC writeback so
    // clock_settime / clock_adjtime / settimeofday return -EPERM.
    kSysClockSettime = 227,
    kSysClockAdjtime = 305,
    kSysSettimeofday = 164,
    kSysAdjtimex = 159,

    // Keyrings (kernel/subsystems/linux/keyrings.cpp).
    kSysAddKey = 248,
    kSysRequestKey = 249,
    kSysKeyctl = 250,

    // ============================================================
    // ABI completeness — every Linux x86_64 syscall number we
    // recognise but deliberately do not implement. These cases
    // exist so the dispatch is dense from 0..462 (no number falls
    // through to the translation-TU gap fill unless it's truly
    // outside the spec). All return -ENOSYS. If a real
    // implementation lands later, the dispatch case for that
    // number moves OUT of this block and gets a real handler;
    // the kSys constant is renamed back to its canonical form.
    //
    // Auto-derived from tools/linux-compat/linux-syscalls-x86_64.csv
    // — see tools/linux-compat/README.md for the regen workflow.
    // ============================================================
    kSysGetitimer = 36,
    kSysAlarm = 37,
    kSysSetitimer = 38,
    kSysSendfile = 40,
    kSysGetdents = 78,
    kSysCreat = 85,
    kSysRtSigqueueinfo = 129,
    kSysUselib = 134,
    kSysEnosys_Ustat = 136,
    kSysEnosys_Sysfs = 139,
    kSysModifyLdt = 154,
    kSysEnosys_Sysctl = 156,
    kSysEnosys_CreateModule = 174,
    kSysEnosys_GetKernelSyms = 177,
    kSysEnosys_QueryModule = 178,
    kSysEnosys_Nfsservctl = 180,
    kSysEnosys_Getpmsg = 181,
    kSysEnosys_Putpmsg = 182,
    kSysEnosys_AfsSyscall = 183,
    kSysEnosys_Tuxcall = 184,
    kSysEnosys_Security = 185,
    kSysSetxattr = 188,
    kSysLsetxattr = 189,
    kSysFsetxattr = 190,
    kSysGetxattr = 191,
    kSysLgetxattr = 192,
    kSysFgetxattr = 193,
    kSysListxattr = 194,
    kSysLlistxattr = 195,
    kSysFlistxattr = 196,
    kSysRemovexattr = 197,
    kSysLremovexattr = 198,
    kSysFremovexattr = 199,
    kSysTkill = 200,
    kSysEnosys_LookupDcookie = 212,
    kSysEpollCtlOld = 214,
    kSysEpollWaitOld = 215,
    kSysRemapFilePages = 216,
    kSysRestartSyscall = 219,
    kSysTimerCreate = 222,
    kSysTimerSettime = 223,
    kSysTimerGettime = 224,
    kSysTimerGetoverrun = 225,
    kSysTimerDelete = 226,
    kSysUtimes = 235,
    kSysEnosys_Vserver = 236,
    kSysMknodat = 259,
    kSysReadlinkat = 267,
    kSysUnshare = 272,
    kSysSyncFileRange = 277,
    kSysFallocate = 285,
    kSysPreadv = 295,
    kSysPwritev = 296,
    kSysRtTgsigqueueinfo = 297,
    kSysSetns = 308,
    kSysProcessVmReadv = 310,
    kSysProcessVmWritev = 311,
    kSysKcmp = 312,
    kSysSchedSetattr = 314,
    kSysSchedGetattr = 315,
    kSysSeccomp = 317,
    kSysMembarrier = 324,
    kSysMlock2 = 325,
    kSysPreadv2 = 327,
    kSysPwritev2 = 328,
    kSysIoPgetevents = 333,
    kSysRseq = 334,
    kSysOpenat2 = 437,
    kSysEpollPwait2 = 441,
    kSysQuotactlFd = 443,
    kSysMemfdSecret = 447,
    kSysFutexWaitv = 449,
    kSysSetMempolicyHomeNode = 450,
    kSysCachestat = 451,
    kSysFchmodat2 = 452,
    kSysMapShadowStack = 453,
    kSysFutexWake = 454,
    kSysFutexWait = 455,
    kSysFutexRequeue = 456,
    kSysStatmount = 457,
    kSysListmount = 458,
    kSysLsmGetSelfAttr = 459,
    kSysLsmSetSelfAttr = 460,
    kSysLsmListModules = 461,
};

// kAtFdCwd / kAtRemoveDir constants moved to syscall_internal.h
// alongside the StripFatPrefix / CopyAndStripFatPath / AtFdCwdOnly
// declarations they pair with.

// All Do* handler bodies live in per-domain sibling TUs; see
// syscall_internal.h for the full duetos::subsystems::linux::internal
// roster. The dispatch switch below calls them unqualified via the
// `using namespace internal;` directive at the top of this TU.

constexpr i64 kExecE2Big = -7;
constexpr i64 kExecEnoexec = -8;
constexpr i64 kExecEbusy = -16;
constexpr u32 kExecMsrFsBase = 0xC0000100;
constexpr u64 kExecAtEmptyPath = 0x1000;
constexpr u64 kExecMaxImageBytes = 32ULL << 20; // 32 MiB

struct ExecVecStorage
{
    static constexpr u64 kMaxEntries = 128;
    static constexpr u64 kArenaBytes = 32768;

    char* arena = nullptr;
    u64 used = 0;
    const char* argv[kMaxEntries]{};
    u64 argc = 0;
    const char* envp[kMaxEntries]{};
    u64 envc = 0;

    bool Init()
    {
        arena = static_cast<char*>(mm::KMalloc(kArenaBytes));
        return arena != nullptr;
    }

    ~ExecVecStorage()
    {
        if (arena != nullptr)
            mm::KFree(arena);
    }

    const char* PushString(const char* src, u64 len)
    {
        if (arena == nullptr || src == nullptr || len + 1 > kArenaBytes - used)
            return nullptr;
        char* dst = arena + used;
        for (u64 i = 0; i < len; ++i)
            dst[i] = src[i];
        dst[len] = '\0';
        used += len + 1;
        return dst;
    }

    i64 CopyUserVector(u64 user_vec, const char** out_ptrs, u64* out_count)
    {
        *out_count = 0;
        if (user_vec == 0)
            return 0;
        u64 count = 0;
        while (true)
        {
            u64 str_va = 0;
            if (!mm::CopyFromUser(&str_va, reinterpret_cast<const void*>(user_vec + count * sizeof(u64)),
                                  sizeof(str_va)))
            {
                return kEFAULT;
            }
            if (str_va == 0)
                break;
            if (count >= kMaxEntries)
                return kExecE2Big;
            const u64 rem = kArenaBytes - used;
            if (rem < 2)
                return kExecE2Big;
            const auto copy = mm::CopyUserCString(arena + used, rem, reinterpret_cast<const void*>(str_va));
            if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
                return kEFAULT;
            if (copy.status == mm::UserStringCopyStatus::NoTerminator)
                return kExecE2Big;
            out_ptrs[count++] = arena + used;
            used += copy.length + 1;
        }
        *out_count = count;
        return 0;
    }
};

u64 ExecStrLen(const char* s)
{
    u64 n = 0;
    while (s != nullptr && s[n] != '\0')
        ++n;
    return n;
}

// Linux x86_64 `*at` syscalls pass `int dirfd` (32-bit signed, e.g. AT_FDCWD
// == -100 == 0xFFFFFF9C zero-extended by `mov edi, -100` to 0x00000000FFFFFF9C).
// Sign-extend from i32 at the dispatch boundary so every `*at` handler sees -100.
inline i64 SignExtendDirFd(u64 raw)
{
    return static_cast<i64>(static_cast<i32>(raw));
}

// Linux x86_64 passes 32-bit signed `pid_t` in 64-bit registers, which GCC/glibc
// emits via 32-bit `mov edi, -1` (zero-extended to 0x00000000FFFFFFFF).
// Sign-extend from i32 so `wait4(-1, ...)`, `kill(-1, ...)`, etc. match -1.
inline u64 SignExtendPid(u64 raw)
{
    return static_cast<u64>(static_cast<i64>(static_cast<i32>(raw)));
}

// Parse a `#!` shebang first line from `img[0..img_len)`. Extracts the
// interpreter path and at most one optional argument (Linux binfmt_script
// semantics). Returns true iff the file starts with `#!` and has a non-empty
// interpreter path.
bool ParseShebangLine(const u8* img, u64 img_len, char* interp_out, u64 interp_cap, char* arg_out, u64 arg_cap,
                      bool* has_arg_out)
{
    *has_arg_out = false;
    if (img == nullptr || img_len < 2 || img[0] != '#' || img[1] != '!')
        return false;
    const u64 limit = (img_len < 256) ? img_len : 256;
    u64 i = 2;
    while (i < limit && (img[i] == ' ' || img[i] == '\t'))
        ++i;
    const u64 prog_start = i;
    while (i < limit && img[i] != ' ' && img[i] != '\t' && img[i] != '\n' && img[i] != '\r' && img[i] != '\0')
        ++i;
    const u64 prog_len = i - prog_start;
    if (prog_len == 0 || prog_len >= interp_cap)
        return false;
    for (u64 k = 0; k < prog_len; ++k)
        interp_out[k] = static_cast<char>(img[prog_start + k]);
    interp_out[prog_len] = '\0';

    while (i < limit && (img[i] == ' ' || img[i] == '\t'))
        ++i;
    const u64 arg_start = i;
    while (i < limit && img[i] != '\n' && img[i] != '\r' && img[i] != '\0')
        ++i;
    u64 arg_end = i;
    while (arg_end > arg_start && (img[arg_end - 1] == ' ' || img[arg_end - 1] == '\t'))
        --arg_end;
    if (arg_end > arg_start)
    {
        const u64 arg_len = arg_end - arg_start;
        if (arg_len >= arg_cap)
            return false;
        for (u64 k = 0; k < arg_len; ++k)
            arg_out[k] = static_cast<char>(img[arg_start + k]);
        arg_out[arg_len] = '\0';
        *has_arg_out = true;
    }
    return true;
}

i64 DoLinuxExecve(arch::TrapFrame* frame, i64 dirfd, u64 user_path, u64 user_argv, u64 user_envp, u64 flags,
                  bool* committed_out)
{
    *committed_out = false;
    core::Process* caller = core::CurrentProcess();
    if (caller == nullptr)
        return kEPERM;

    if (!core::ProcessHasCap(caller, core::kCapFsRead))
    {
        core::RecordSandboxDenial(core::kCapFsRead);
        return kEACCES;
    }
    if (!core::ProcessHasCap(caller, core::kCapSpawnThread))
    {
        core::RecordSandboxDenial(core::kCapSpawnThread);
        return kEACCES;
    }

    char raw_path[256]{};
    if (user_path == 0)
        return kEFAULT;
    const auto pcopy = mm::CopyUserCString(raw_path, sizeof(raw_path), reinterpret_cast<const void*>(user_path));
    if (pcopy.status == mm::UserStringCopyStatus::Fault || pcopy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (pcopy.status == mm::UserStringCopyStatus::NoTerminator)
        return kENAMETOOLONG;

    char base_dir[256]{};
    if (dirfd != kAtFdCwd)
    {
        constexpr u64 kFdCap = sizeof(core::Process::linux_fds) / sizeof(core::Process::LinuxFd);
        if (dirfd < 0 || static_cast<u64>(dirfd) >= kFdCap)
            return kEBADF;
        const u64 masked_fd = util::MaskedIndex(static_cast<u64>(dirfd), kFdCap);
        core::LinuxFdAcquired acquired{};
        if (!core::LinuxFdAcquire(caller, static_cast<u32>(masked_fd), 0, &acquired))
            return kEBADF;
        u64 plen = 0;
        while (plen + 1 < sizeof(base_dir) && plen < sizeof(acquired.snapshot.path) &&
               acquired.snapshot.path[plen] != '\0')
        {
            base_dir[plen] = acquired.snapshot.path[plen];
            ++plen;
        }
        base_dir[plen] = '\0';
        core::LinuxFdAcquiredRelease(&acquired);
        if (plen == 0)
            return kENOENT;
    }
    else
    {
        core::LinuxCwdSnapshot cwd{};
        if (core::ProcessSnapshotLinuxCwd(caller, &cwd) && cwd.length > 0)
        {
            for (u64 i = 0; i <= cwd.length && i < sizeof(base_dir); ++i)
                base_dir[i] = cwd.path[i];
        }
        else
        {
            base_dir[0] = '/';
            base_dir[1] = '\0';
        }
    }

    char cur_path[256]{};
    if (pcopy.length == 0)
    {
        if (dirfd == kAtFdCwd || (flags & kExecAtEmptyPath) == 0)
            return kENOENT;
        if (!fs::VfsCanonicalizePath("/", base_dir, cur_path, sizeof(cur_path)))
            return kENOENT;
    }
    else
    {
        if (!fs::VfsCanonicalizePath(base_dir, raw_path, cur_path, sizeof(cur_path)))
            return kENOENT;
    }

    ExecVecStorage vec{};
    if (!vec.Init())
        return kENOMEM;
    i64 vrc = vec.CopyUserVector(user_argv, vec.argv, &vec.argc);
    if (vrc < 0)
        return vrc;
    vrc = vec.CopyUserVector(user_envp, vec.envp, &vec.envc);
    if (vrc < 0)
        return vrc;
    if (vec.argc == 0)
    {
        const char* saved_path = vec.PushString(cur_path, ExecStrLen(cur_path));
        if (saved_path == nullptr)
            return kExecE2Big;
        vec.argv[0] = saved_path;
        vec.argc = 1;
    }

    // Load executable bytes (with up to 4 levels of `#!` shebang expansion).
    u8* img_buf = nullptr;
    u64 img_len = 0;
    constexpr u32 kMaxShebangDepth = 4;
    for (u32 depth = 0; depth <= kMaxShebangDepth; ++depth)
    {
        if (!core::ReadLinuxElfFile(caller->root, cur_path, &img_buf, &img_len, kExecMaxImageBytes))
            return kENOENT;

        if (img_len >= 2 && img_buf[0] == '#' && img_buf[1] == '!')
        {
            if (depth == kMaxShebangDepth)
            {
                mm::KFree(img_buf);
                return kELOOP;
            }
            char shebang_prog[256]{};
            char shebang_arg[256]{};
            bool has_arg = false;
            const bool parsed = ParseShebangLine(img_buf, img_len, shebang_prog, sizeof(shebang_prog), shebang_arg,
                                                 sizeof(shebang_arg), &has_arg);
            mm::KFree(img_buf);
            img_buf = nullptr;
            img_len = 0;
            if (!parsed)
                return kExecEnoexec;

            const char* prog_s = vec.PushString(shebang_prog, ExecStrLen(shebang_prog));
            const char* arg_s = has_arg ? vec.PushString(shebang_arg, ExecStrLen(shebang_arg)) : nullptr;
            const char* script_s = vec.PushString(cur_path, ExecStrLen(cur_path));
            if (prog_s == nullptr || (has_arg && arg_s == nullptr) || script_s == nullptr)
                return kExecE2Big;

            const u64 tail_count = (vec.argc > 0) ? (vec.argc - 1) : 0;
            const u64 new_argc = 1 + (has_arg ? 1ULL : 0ULL) + 1 + tail_count;
            if (new_argc > ExecVecStorage::kMaxEntries)
                return kExecE2Big;
            const char* next_argv[ExecVecStorage::kMaxEntries]{};
            u64 out_i = 0;
            next_argv[out_i++] = prog_s;
            if (has_arg)
                next_argv[out_i++] = arg_s;
            next_argv[out_i++] = script_s;
            for (u64 k = 1; k < vec.argc; ++k)
                next_argv[out_i++] = vec.argv[k];
            for (u64 k = 0; k < new_argc; ++k)
                vec.argv[k] = next_argv[k];
            vec.argc = new_argc;

            if (!fs::VfsCanonicalizePath("/", shebang_prog, cur_path, sizeof(cur_path)))
                return kENOENT;
            continue;
        }
        break;
    }

    if (img_buf == nullptr || core::ElfValidate(img_buf, img_len) != core::ElfStatus::Ok)
    {
        if (img_buf != nullptr)
            mm::KFree(img_buf);
        return kExecEnoexec;
    }

    // Load optional PT_INTERP dynamic linker BEFORE the point of no return.
    char interp_path[core::kElfInterpPathMax]{};
    u8* interp_buf = nullptr;
    u64 interp_len = 0;
    if (core::ElfReadInterp(img_buf, img_len, interp_path, sizeof(interp_path)))
    {
        if (!core::LoadLinuxInterpElf(caller->root, interp_path, &interp_buf, &interp_len))
        {
            KLOG_WARN_S("linux/execve", "PT_INTERP dynamic linker not found", "interp", interp_path);
            mm::KFree(img_buf);
            return kENOENT;
        }
    }

    // Everything that can refuse the image for its content is asked now,
    // while the caller still has its old image and no lock is held: a W+X
    // segment or an image that does not fit around the stack is ENOEXEC, one
    // larger than the frame budget ENOMEM and a guard refusal EACCES, returned
    // to a caller that goes on running. The guard may prompt for seconds here.
    // Running out of memory while the new image is mapped still ends the
    // caller, as on Linux.
    core::ElfLoadOptions opts{};
    opts.stack_pages = core::ComputeLinuxStackPagesForBudget(caller->as->frame_budget);
    opts.pie_base = core::kElfPieDefaultBase;
    opts.interp_base = core::kElfInterpDefaultBase;
    opts.interp_bytes = interp_buf;
    opts.interp_len = interp_len;
    opts.image_name = cur_path;
    opts.interp_name = interp_path;
    opts.frame_budget = mm::AddressSpaceNewImageBudget(caller->as);
    const core::ElfAdmitStatus admission = core::ElfAdmit(img_buf, img_len, opts);
    if (admission != core::ElfAdmitStatus::Ok)
    {
        if (interp_buf != nullptr)
            mm::KFree(interp_buf);
        mm::KFree(img_buf);
        if (admission == core::ElfAdmitStatus::TooLarge)
            return kENOMEM;
        return admission == core::ElfAdmitStatus::GuardRefused ? kEACCES : kExecEnoexec;
    }
    opts.admitted = true;

    // Serialize against foreign VM/Section transactions and enforce
    // single-task + no-borrowed-mapping invariants before commit.
    core::ScopedProcessVmTransaction vm_transaction(caller);
    if (!sched::SchedProcessReadyForExec(caller))
    {
        if (interp_buf != nullptr)
            mm::KFree(interp_buf);
        mm::KFree(img_buf);
        return kEAGAIN;
    }
    if (core::ProcessHasNonMemfdBorrowedUserMappings(caller) || MemfdHasBusyMappings(caller))
    {
        if (interp_buf != nullptr)
            mm::KFree(interp_buf);
        mm::KFree(img_buf);
        return kExecEbusy;
    }

    // Point of no return — close FD_CLOEXEC descriptors, clear any POSIX
    // mq_notify registrations (including on non-O_CLOEXEC mqdes per POSIX),
    // reset caught signal dispositions and clear_child_tid, tear down io_uring
    // and memfd borrowed mappings with confirmed PTE removal, then clear owned
    // AS pages.
    core::LinuxFdCloseOnExec(caller);
    PosixMqClearNotifyForProcess(caller->pid);
    LinuxMsealReleaseProcess(caller->pid);
    sched::SchedLinuxClearChildTidStore(sched::CurrentTask(), 0);
    LinuxSignalResetForExec(caller);
    sched::SchedDropCurrentOwnedUserStack();
    caller->stack = {};
    if (fs::IoUringUnmapRange(caller, 0, mm::kUserVaTopExclusive) < 0 || !MemfdTeardownProcessMappings(caller))
    {
        KLOG_ERROR_V("linux/execve",
                     "io_uring / memfd mapping teardown failed past point of no return — terminating pid", caller->pid);
        if (interp_buf != nullptr)
            mm::KFree(interp_buf);
        mm::KFree(img_buf);
        vm_transaction.Unlock();
        *committed_out = true;
        sched::SchedRequestCurrentExit(sched::KillReason::ProtocolViolation);
        return 0;
    }
    const u64 old_exec_pages = mm::AddressSpaceUserPageCount(caller->as);
    mm::AddressSpaceClearUserMappings(caller->as);
    if (caller->pid > 0 && caller->pid <= 0xFFFFFFFFULL && old_exec_pages > 0)
        LinuxCgroupUnchargePidMemoryClamped(static_cast<u32>(caller->pid), old_exec_pages * mm::kPageSize);

    const core::ElfLoadResult r = core::ElfLoadEx(img_buf, img_len, caller->as, opts);
    if (interp_buf != nullptr)
        mm::KFree(interp_buf);
    mm::KFree(img_buf);
    if (!r.ok)
    {
        KLOG_ERROR_V("linux/execve", "ElfLoadEx failed past point of no return — terminating pid", caller->pid);
        vm_transaction.Unlock();
        *committed_out = true;
        sched::SchedRequestCurrentExit(sched::KillReason::ProtocolViolation);
        return 0;
    }

    caller->linux_vdso_base = 0;
    caller->linux_vdso_rt_sigreturn_va = 0;
    caller->linux_vdso_clock_gettime_va = 0;
    caller->linux_vdso_gettimeofday_va = 0;
    caller->linux_vdso_time_va = 0;
    caller->linux_vdso_getcpu_va = 0;
    (void)core::MapLinuxVdso(caller->as, caller, core::kLinuxVdsoBaseVa);

    u64 rsp_init = 0;
    if (!core::PopulateLinuxInitialStack(caller->as, r, cur_path, vec.argv, vec.argc, vec.envp, vec.envc, &rsp_init))
    {
        KLOG_ERROR_V("linux/execve", "PopulateLinuxInitialStack failed past point of no return — terminating pid",
                     caller->pid);
        vm_transaction.Unlock();
        *committed_out = true;
        sched::SchedRequestCurrentExit(sched::KillReason::ProtocolViolation);
        return 0;
    }

    // Charge the replacement ELF + stack + vDSO pages against the process's
    // cgroup memory.max (the old image was uncharged above). A rejection past
    // the point of no return terminates cleanly like an OOM stack failure.
    if (caller->pid > 0 && caller->pid <= 0xFFFFFFFFULL)
    {
        const u64 new_exec_pages = mm::AddressSpaceUserPageCount(caller->as);
        if (new_exec_pages > 0 &&
            LinuxCgroupChargePidMemoryChecked(static_cast<u32>(caller->pid), new_exec_pages * mm::kPageSize) < 0)
        {
            KLOG_ERROR_V("linux/execve", "cgroup memory.max rejected new image past point of no return — pid",
                         caller->pid);
            vm_transaction.Unlock();
            *committed_out = true;
            sched::SchedRequestCurrentExit(sched::KillReason::ProtocolViolation);
            return 0;
        }
    }

    caller->abi_flavor = core::kAbiLinux;
    caller->user_code_va = r.entry_va;
    caller->user_stack_va = r.stack_va;
    caller->user_rsp_init = rsp_init;
    caller->user_gs_base = 0;
    caller->linux_brk_base = core::ComputeLinuxBrkBase(r);
    caller->linux_brk_current = caller->linux_brk_base;
    caller->linux_mmap_cursor = 0x0000'7000'0000'0000ULL;

    // Update task name from basename of executed path.
    const char* base = cur_path;
    for (const char* q = cur_path; *q != '\0'; ++q)
    {
        if (*q == '/' && q[1] != '\0')
            base = q + 1;
    }
    u64 w = 0;
    while (w + 1 < core::Process::kLinuxTaskNameCap && base[w] != '\0')
    {
        caller->linux_task_name[w] = base[w];
        ++w;
    }
    caller->linux_task_name[w] = '\0';

    // Clear MSR_FS_BASE so the new executable starts with clean TLS.
    WriteMsr(kExecMsrFsBase, 0);

    // Reset trap frame for clean SysV AMD64 ring-3 entry into new image.
    frame->rip = r.entry_va;
    frame->rsp = rsp_init;
    frame->rax = 0;
    frame->rbx = 0;
    frame->rcx = 0;
    frame->rdx = 0;
    frame->rsi = 0;
    frame->rdi = 0;
    frame->rbp = 0;
    frame->r8 = 0;
    frame->r9 = 0;
    frame->r10 = 0;
    frame->r11 = 0;
    frame->r12 = 0;
    frame->r13 = 0;
    frame->r14 = 0;
    frame->r15 = 0;
    frame->cs = 0x2B;
    frame->ss = 0x33;
    frame->rflags = 0x202;

    arch::SerialWrite("[linux/execve] pid=");
    arch::SerialWriteHex(caller->pid);
    arch::SerialWrite(" path=");
    arch::SerialWrite(cur_path);
    arch::SerialWrite(" entry=");
    arch::SerialWriteHex(r.entry_va);
    arch::SerialWrite(" rsp=");
    arch::SerialWriteHex(rsp_init);
    arch::SerialWrite("\n");

    *committed_out = true;
    return 0;
}

} // namespace

// ---------------------------------------------------------------
// Public wrappers exposed to the translation unit. The anonymous-
// namespace Do* helpers have internal linkage; these forward to
// them so another TU can compose larger syscalls from the
// primitives (e.g. readv = iterate iovecs calling LinuxRead).
// ---------------------------------------------------------------
i64 LinuxRead(u64 fd, u64 user_buf, u64 len)
{
    return DoRead(fd, user_buf, len);
}
i64 LinuxWrite(u64 fd, u64 user_buf, u64 len)
{
    return DoWrite(fd, user_buf, len);
}
i64 LinuxClockGetTime(u64 clk_id, u64 user_ts)
{
    return DoClockGetTime(clk_id, user_ts);
}
u64 LinuxNowNs()
{
    return NowNs();
}

// Additional wrappers exposed for the NT→Linux translator. The
// Do* primitives they call through are in the anonymous namespace
// above, so cross-TU access has to go through these. Keep them
// thin — arg marshalling (NTSTATUS → errno, FILE_HANDLE → fd,
// LARGE_INTEGER → timespec) stays in the translator.
i64 LinuxClose(u64 fd)
{
    return DoClose(fd);
}
i64 LinuxOpen(u64 user_path, u64 flags, u64 mode)
{
    return DoOpen(user_path, flags, mode);
}
i64 LinuxLseek(u64 fd, i64 offset, u64 whence)
{
    return DoLseek(fd, offset, whence);
}
i64 LinuxFstat(u64 fd, u64 user_buf)
{
    return DoFstat(fd, user_buf);
}
i64 LinuxFsync(u64 fd)
{
    return DoFsync(fd);
}
i64 LinuxNanosleep(u64 user_req, u64 user_rem)
{
    return DoNanosleep(user_req, user_rem);
}
i64 LinuxSchedYield()
{
    sched::SchedYield();
    return 0;
}
// Current-task exit (see syscall.h): the NT translator's NtTerminateThread
// lands here, so this must not take the whole thread group down.
i64 LinuxExit(u64 status)
{
    return DoExit(status);
}
i64 LinuxGetPid()
{
    return DoGetPid();
}
i64 LinuxMmap(u64 addr, u64 len, u64 prot, u64 flags, u64 fd, u64 off)
{
    return DoMmap(addr, len, prot, flags, fd, off);
}
i64 LinuxMunmap(u64 addr, u64 len)
{
    return DoMunmap(addr, len);
}
i64 LinuxMprotect(u64 addr, u64 len, u64 prot)
{
    return DoMprotect(addr, len, prot);
}

namespace
{
// How a call that returned -EINTR restarts, from signal(7). Only calls that did
// nothing before they gave up and whose arguments still mean the same are here:
// a relative timeout would start again.
// GAP: a timed FUTEX_WAIT, semtimedop or SO_RCVTIMEO receive also returns -EINTR when another thread ran the handler - keep the time left to restart them.
// GAP: connect, send, write, flock, poll and other interrupted calls return -EINTR although Linux restarts them - revisit when a program without its own retry loop needs one.
LinuxRestart SyscallRestartRule(core::Process* p, u64 nr, const arch::TrapFrame* frame)
{
    switch (nr)
    {
    case kSysRead:
    case kSysReadv:
    case kSysRecvfrom:
    case kSysRecvmsg:
    case kSysAccept:
    case kSysAccept4:
        return SocketFdHasReceiveTimeout(p, frame->rdi) ? LinuxRestart::Never : LinuxRestart::WithSaRestart;
    case kSysWait4:
    case kSysWaitid:
    case kSysMqTimedsend: // the mq timeouts are absolute
    case kSysMqTimedreceive:
        return LinuxRestart::WithSaRestart;
    case kSysFutex:
        if (frame->r10 == 0)
            return LinuxRestart::WithSaRestart;
        // FUTEX_WAIT_BITSET (9) is the wait whose timeout is a point in time.
        return (frame->rsi & 0x7F) == 9 ? LinuxRestart::IfNoHandler : LinuxRestart::Never;
    case kSysSemop:
    case kSysMsgsnd:
    case kSysMsgrcv:
        return LinuxRestart::IfNoHandler;
    default:
        return LinuxRestart::Never;
    }
}
} // namespace

extern "C" void LinuxSyscallDispatch(arch::TrapFrame* frame)
{
    // Linux exec may nest the native dispatcher. The scheduler guard is a
    // depth, not a boolean, so only the outermost dispatcher return can
    // finalize cancellation after every handler-local reference unwinds.
    sched::ScopedTaskCancellationDeferral cancellation_guard;
    // Charge this syscall's CPU time as system time (utime/stime split).
    sched::ScopedSyscallServiceAccounting syscall_accounting;
    if constexpr (kTraceLinuxSyscallDispatch)
    {
        KLOG_TRACE_SCOPE("linux/syscall", "LinuxSyscallDispatch");
    }

    const u64 nr = frame->rax;
    const core::Process* proc = core::CurrentProcess();
    const u64 pid = (proc != nullptr) ? proc->pid : 0;
    // SYSCALL is a Linux-ABI-only gate (LSTAR is never retargeted; native
    // and Win32 code use int 0x80). Refuse every other caller before any
    // handler runs, so foreign syscall numbers never alias Linux ones.
    if (!arch::SyscallInstrAbiPermitted(proc))
    {
        KLOG_ONCE_WARN_V("linux/syscall", "SYSCALL from a non-Linux-ABI process refused (-ENOSYS), pid", pid);
        frame->rax = static_cast<u64>(kENOSYS);
        return;
    }
    core::CleanroomTraceRecord("syscall", "linux-dispatch", nr, pid, frame->rip);
    i64 rv = kENOSYS;
    switch (nr)
    {
    case kSysWrite:
        rv = DoWrite(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysRead:
        rv = DoRead(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysOpen:
        rv = DoOpen(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysClose:
        rv = DoClose(frame->rdi);
        break;
    case kSysStat:
        rv = DoStat(frame->rdi, frame->rsi);
        break;
    case kSysLstat:
        rv = DoLstat(frame->rdi, frame->rsi);
        break;
    case kSysFstat:
        rv = DoFstat(frame->rdi, frame->rsi);
        break;
    case kSysLseek:
        rv = DoLseek(frame->rdi, static_cast<i64>(frame->rsi), frame->rdx);
        break;
    case kSysRtSigaction:
        rv = DoRtSigaction(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysRtSigprocmask:
        rv = DoRtSigprocmask(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysIoctl:
        rv = DoIoctl(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysReadv:
        rv = DoReadv(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysWritev:
        rv = DoWritev(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysGetUid:
        rv = DoGetUid();
        break;
    case kSysGetGid:
        rv = DoGetGid();
        break;
    case kSysGetEuid:
        rv = DoGetEuid();
        break;
    case kSysGetEgid:
        rv = DoGetEgid();
        break;
    case kSysSetTidAddress:
        rv = DoSetTidAddress(frame->rdi);
        break;
    case kSysAccess:
        rv = DoAccess(frame->rdi, frame->rsi);
        break;
    case kSysReadlink:
        rv = DoReadlink(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysGetcwd:
        rv = DoGetcwd(frame->rdi, frame->rsi);
        break;
    case kSysFutex:
        rv = DoFutex(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
        break;
    case kSysGetRandom:
        rv = DoGetRandom(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysClockGetTime:
        rv = DoClockGetTime(frame->rdi, frame->rsi);
        break;
    case kSysGettimeofday:
        rv = DoGettimeofday(frame->rdi, frame->rsi);
        break;
    case kSysSysinfo:
        rv = DoSysinfo(frame->rdi);
        break;
    case kSysTime:
        rv = DoTime(frame->rdi);
        break;
    case kSysNanosleep:
        rv = DoNanosleep(frame->rdi, frame->rsi);
        break;
    case kSysMprotect:
        // mseal(2) is enforced inside DoMprotect, under the VM transaction
        // DoMseal records seals under (after the EINVAL argument checks).
        rv = DoMprotect(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysPread:
        rv = DoPread64(frame->rdi, frame->rsi, frame->rdx, static_cast<i64>(frame->r10));
        break;
    case kSysPwrite:
        rv = DoPwrite64(frame->rdi, frame->rsi, frame->rdx, static_cast<i64>(frame->r10));
        break;
    case kSysDup:
        rv = DoDup(frame->rdi);
        break;
    case kSysDup2:
        rv = DoDup2(frame->rdi, frame->rsi);
        break;
    case kSysFcntl:
        rv = DoFcntl(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysFsync:
        rv = DoFsync(frame->rdi);
        break;
    case kSysFdatasync:
        rv = DoFdatasync(frame->rdi);
        break;
    case kSysMadvise:
        rv = DoMadvise(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysGetrlimit:
        rv = DoGetrlimit(frame->rdi, frame->rsi);
        break;
    case kSysSetrlimit:
        rv = DoSetrlimit(frame->rdi, frame->rsi);
        break;
    case kSysPrlimit64:
        rv = DoPrlimit64(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysChdir:
        rv = DoChdir(frame->rdi);
        break;
    case kSysFchdir:
        rv = DoFchdir(frame->rdi);
        break;
    case kSysRtSigreturn:
        rv = DoRtSigreturn(frame);
        break;
    case kSysSigaltstack:
        rv = DoSigaltstack(frame->rdi, frame->rsi, frame->rsp);
        break;
    case kSysSchedYield:
        rv = DoSchedYield();
        break;
    case kSysGetTid:
        rv = DoGetTid();
        break;
    case kSysTgkill:
        rv = DoTgkill(SignExtendPid(frame->rdi), SignExtendPid(frame->rsi), frame->rdx);
        break;
    case kSysKill:
        rv = DoKill(SignExtendPid(frame->rdi), frame->rsi);
        break;
    case kSysGetPpid:
        rv = DoGetPpid();
        break;
    case kSysGetpgrp:
        rv = DoGetpgrp();
        break;
    case kSysGetPgid:
        rv = DoGetPgid(SignExtendPid(frame->rdi));
        break;
    case kSysGetSid:
        rv = DoGetSid(SignExtendPid(frame->rdi));
        break;
    case kSysSetPgid:
        rv = DoSetPgid(SignExtendPid(frame->rdi), SignExtendPid(frame->rsi));
        break;
    case kSysOpenat:
        rv = DoOpenat(SignExtendDirFd(frame->rdi), frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysNewFstatat:
        rv = DoNewFstatat(SignExtendDirFd(frame->rdi), frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysDup3:
        rv = DoDup3(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysGetrusage:
        rv = DoGetrusage(frame->rdi, frame->rsi);
        break;
    case kSysPoll:
        rv = DoPoll(frame->rdi, frame->rsi, static_cast<i64>(frame->rdx));
        break;
    case kSysSelect:
        rv = DoSelect(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysGetdents64:
        rv = DoGetdents64(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysSetRobustList:
        rv = DoSetRobustList(frame->rdi, frame->rsi);
        break;
    case kSysGetRobustList:
        rv = DoGetRobustList(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysBrk:
        rv = DoBrk(frame->rdi);
        break;
    case kSysMmap:
    {
        // Linux: addr, len, prot, flags, fd, offset — rdi..r9.
        const i64 uring_rv = fs::IoUringTryMmap(core::CurrentProcess(), frame->rdi, frame->rsi, frame->rdx, frame->r10,
                                                frame->r8, frame->r9);
        rv = (uring_rv != fs::kIoUringMmapNotMine)
                 ? uring_rv
                 : DoMmap(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
        break;
    }
    case kSysMunmap:
        // DoMunmap does the mseal check, the io_uring ring teardown and the
        // page release inside one VM transaction. Do not hoist any of them
        // out here: a check outside the transaction is a TOCTOU against a
        // sibling thread's mseal(2).
        rv = DoMunmap(frame->rdi, frame->rsi);
        break;
    case kSysArchPrctl:
        rv = DoArchPrctl(frame->rdi, frame->rsi);
        break;
    case kSysUname:
        rv = DoUname(frame->rdi);
        break;
    case kSysExit:
        rv = DoExit(frame->rdi);
        break;
    case kSysExitGroup:
        rv = DoExitGroup(frame->rdi);
        break;
    case kSysGetPid:
        rv = DoGetPid();
        break;

    // Batch 55 dispatch — compat stubs + FAT32-backed FS ops.
    case kSysPause:
        rv = DoPause();
        break;
    case kSysMremap:
        // mseal(2) for the source range and an MREMAP_FIXED target is
        // enforced inside DoMremap's VM transaction.
        rv = DoMremap(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysMsync:
        rv = DoMsync(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysMincore:
        rv = DoMincore(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysFlock:
        rv = DoFlock(frame->rdi, frame->rsi);
        break;
    case kSysTruncate:
        rv = DoTruncate(frame->rdi, frame->rsi);
        break;
    case kSysFtruncate:
        rv = DoFtruncate(frame->rdi, frame->rsi);
        break;
    case kSysMkdir:
        rv = DoMkdir(frame->rdi, frame->rsi);
        break;
    case kSysRmdir:
        rv = DoRmdir(frame->rdi);
        break;
    case kSysUnlink:
        rv = DoUnlink(frame->rdi);
        break;
    case kSysChmod:
        rv = DoChmod(frame->rdi, frame->rsi);
        break;
    case kSysFchmod:
        rv = DoFchmod(frame->rdi, frame->rsi);
        break;
    case kSysChown:
        rv = DoChown(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysFchown:
        rv = DoFchown(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysLchown:
        rv = DoLchown(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysTimes:
        rv = DoTimes(frame->rdi);
        break;
    case kSysSetuid:
        rv = DoSetuid(frame->rdi);
        break;
    case kSysSetgid:
        rv = DoSetgid(frame->rdi);
        break;
    case kSysSetreuid:
        rv = DoSetreuid(frame->rdi, frame->rsi);
        break;
    case kSysSetregid:
        rv = DoSetregid(frame->rdi, frame->rsi);
        break;
    case kSysGetgroups:
        rv = DoGetgroups(frame->rdi, frame->rsi);
        break;
    case kSysSetgroups:
        rv = DoSetgroups(frame->rdi, frame->rsi);
        break;
    case kSysSetresuid:
        rv = DoSetresuid(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysGetresuid:
        rv = DoGetresuid(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysSetresgid:
        rv = DoSetresgid(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysGetresgid:
        rv = DoGetresgid(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysSetfsuid:
        rv = DoSetfsuid(frame->rdi);
        break;
    case kSysSetfsgid:
        rv = DoSetfsgid(frame->rdi);
        break;
    case kSysCapget:
        rv = DoCapget(frame->rdi, frame->rsi);
        break;
    case kSysCapset:
        rv = DoCapset(frame->rdi, frame->rsi);
        break;
    case kSysUtime:
        rv = DoUtime(frame->rdi, frame->rsi);
        break;
    case kSysMknod:
        rv = DoMknod(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysPersonality:
        rv = DoPersonality(frame->rdi);
        break;
    case kSysGetpriority:
        rv = DoGetpriority(frame->rdi, frame->rsi);
        break;
    case kSysSetpriority:
        rv = DoSetpriority(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysMlock:
        rv = DoMlock(frame->rdi, frame->rsi);
        break;
    case kSysMunlock:
        rv = DoMunlock(frame->rdi, frame->rsi);
        break;
    case kSysMlockall:
        rv = DoMlockall(frame->rdi);
        break;
    case kSysMunlockall:
        rv = DoMunlockall();
        break;

    // Batch 56 dispatch.
    case kSysPtrace:
        rv = DoPtrace(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysSyslog:
        rv = DoSyslog(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysSetsid:
        rv = DoSetsid();
        break;
    case kSysVhangup:
        rv = DoVhangup();
        break;
    case kSysAcct:
        rv = DoAcct(frame->rdi);
        break;
    case kSysMount:
        rv = DoMount(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysUmount2:
        rv = DoUmount2(frame->rdi, frame->rsi);
        break;
    case kSysSync:
        rv = DoSync();
        break;
    case kSysSyncfs:
        rv = DoSyncfs(frame->rdi);
        break;
    case kSysRename:
        rv = DoRename(frame->rdi, frame->rsi);
        break;
    case kSysLink:
        rv = DoLink(frame->rdi, frame->rsi);
        break;
    case kSysSymlink:
        rv = DoSymlinkat(frame->rdi, kAtFdCwd, frame->rsi);
        break;
    case kSysSetThreadArea:
        rv = DoSetThreadArea(frame->rdi);
        break;
    case kSysGetThreadArea:
        rv = DoGetThreadArea(frame->rdi);
        break;
    case kSysIoprioGet:
        rv = DoIoprioGet(frame->rdi, frame->rsi);
        break;
    case kSysIoprioSet:
        rv = DoIoprioSet(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysSchedSetaffinity:
        rv = DoSchedSetaffinity(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysSchedGetaffinity:
        rv = DoSchedGetaffinity(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysSchedGetscheduler:
        rv = DoSchedGetscheduler(frame->rdi);
        break;
    case kSysSchedSetscheduler:
        rv = DoSchedSetscheduler(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysSchedGetparam:
        rv = DoSchedGetparam(frame->rdi, frame->rsi);
        break;
    case kSysSchedSetparam:
        rv = DoSchedSetparam(frame->rdi, frame->rsi);
        break;
    case kSysSchedGetPriorityMax:
        rv = DoSchedGetPriorityMax(frame->rdi);
        break;
    case kSysSchedGetPriorityMin:
        rv = DoSchedGetPriorityMin(frame->rdi);
        break;
    case kSysSchedRrGetInterval:
        rv = DoSchedRrGetInterval(frame->rdi, frame->rsi);
        break;
    case kSysClockGetres:
        rv = DoClockGetres(frame->rdi, frame->rsi);
        break;
    case kSysClockNanosleep:
        rv = DoClockNanosleep(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysGetcpu:
        rv = DoGetcpu(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysMkdirat:
        rv = DoMkdirat(SignExtendDirFd(frame->rdi), frame->rsi, frame->rdx);
        break;
    case kSysUnlinkat:
        rv = DoUnlinkat(SignExtendDirFd(frame->rdi), frame->rsi, frame->rdx);
        break;
    case kSysLinkat:
        rv = DoLinkat(SignExtendDirFd(frame->rdi), frame->rsi, SignExtendDirFd(frame->rdx), frame->r10, frame->r8);
        break;
    case kSysSymlinkat:
        rv = DoSymlinkat(frame->rdi, SignExtendDirFd(frame->rsi), frame->rdx);
        break;
    case kSysRenameat:
        rv = DoRenameat(SignExtendDirFd(frame->rdi), frame->rsi, SignExtendDirFd(frame->rdx), frame->r10);
        break;
    case kSysRenameat2:
        rv = DoRenameat2(SignExtendDirFd(frame->rdi), frame->rsi, SignExtendDirFd(frame->rdx), frame->r10, frame->r8);
        break;
    case kSysFchownat:
        rv = DoFchownat(SignExtendDirFd(frame->rdi), frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysFutimesat:
        rv = DoFutimesat(SignExtendDirFd(frame->rdi), frame->rsi, frame->rdx);
        break;
    case kSysFchmodat:
        rv = DoFchmodat(SignExtendDirFd(frame->rdi), frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysFaccessat:
        rv = DoFaccessat(SignExtendDirFd(frame->rdi), frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysFaccessat2:
        rv = DoFaccessat2(SignExtendDirFd(frame->rdi), frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysUtimensat:
        rv = DoUtimensat(SignExtendDirFd(frame->rdi), frame->rsi, frame->rdx, frame->r10);
        break;

    // Batch 67 — common stubs.
    case kSysPipe:
        rv = DoPipe(frame->rdi);
        break;
    case kSysPipe2:
        rv = DoPipe2(frame->rdi, frame->rsi);
        break;
    case kSysWait4:
        rv = DoWait4(SignExtendPid(frame->rdi), frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysWaitid:
        rv = DoWaitid(frame->rdi, SignExtendPid(frame->rsi), frame->rdx, frame->r10, frame->r8);
        break;
    case kSysRtSigpending:
        rv = DoRtSigpending(frame->rdi, frame->rsi);
        break;
    case kSysRtSigsuspend:
        rv = DoRtSigsuspend(frame->rdi, frame->rsi);
        break;
    case kSysRtSigtimedwait:
        rv = DoRtSigtimedwait(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysPpoll:
        rv = DoPpoll(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysPselect6:
        rv = DoPselect6(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
        break;
    case kSysEventfd:
        rv = DoEventfd(frame->rdi);
        break;
    case kSysEventfd2:
        rv = DoEventfd2(frame->rdi, frame->rsi);
        break;
    case kSysTimerfdCreate:
        rv = DoTimerfdCreate(frame->rdi, frame->rsi);
        break;
    case kSysTimerfdSettime:
        rv = DoTimerfdSettime(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysTimerfdGettime:
        rv = DoTimerfdGettime(frame->rdi, frame->rsi);
        break;
    case kSysSignalfd:
    case kSysSignalfd4:
        rv = DoSignalfd(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysFadvise64:
        rv = DoFadvise64(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysReadahead:
        rv = DoReadahead(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysEpollCreate:
        rv = DoEpollCreate(frame->rdi);
        break;
    case kSysEpollCreate1:
        rv = DoEpollCreate1(frame->rdi);
        break;
    case kSysEpollCtl:
        rv = DoEpollCtl(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysEpollWait:
        rv = DoEpollWait(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysEpollPwait:
        rv = DoEpollPwait(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
        break;
    case kSysInotifyInit:
        rv = InotifyInit();
        break;
    case kSysInotifyInit1:
        rv = InotifyInit1(frame->rdi);
        break;
    case kSysInotifyAddWatch:
        rv = DoInotifyAddWatch(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysInotifyRmWatch:
        rv = DoInotifyRmWatch(frame->rdi, frame->rsi);
        break;
    case kSysPrctl:
        rv = DoPrctl(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;

    // Batch 68 — BSD-socket family. Two-stage gate:
    //
    //   1. kCapNet check first. A sandboxed process WITHOUT the
    //      cap gets -EACCES — the same shape Linux returns when
    //      a SECCOMP filter or LSM denies the call. Distinguishable
    //      from the "no socket layer" code below, which the call
    //      WITH the cap would see, so test code can tell "denied
    //      by sandbox" from "stack offline".
    //   2. With the cap, fall through to the "no userland socket
    //      layer yet" path: socket()/socketpair() report -ENETDOWN
    //      so callers fall back gracefully; the rest of the family
    //      reports -EBADF (the fd they were handed never existed).
    case kSysSocket:
    case kSysSocketpair:
    case kSysAccept:
    case kSysAccept4:
    case kSysConnect:
    case kSysBind:
    case kSysListen:
    case kSysShutdown:
    case kSysGetsockname:
    case kSysGetpeername:
    case kSysSetsockopt:
    case kSysGetsockopt:
    case kSysSendto:
    case kSysRecvfrom:
    case kSysSendmsg:
    case kSysRecvmsg:
    case kSysSendmmsg:
    case kSysRecvmmsg:
    {
        // Reuse the outer-dispatch `proc`; the cap check needs no
        // mutation, just CapSetHas. Avoids shadowing the const
        // proc declared at the top of LinuxSyscallDispatch.
        if (proc == nullptr || !duetos::core::ProcessHasCap(proc, duetos::core::kCapNet))
        {
            const u64 denial_index = duetos::core::RecordSandboxDenial(duetos::core::kCapNet);
            if (proc != nullptr && duetos::core::ShouldLogDenial(denial_index))
            {
                arch::SerialWrite("[linux] denied socket-family pid=");
                arch::SerialWriteHex(pid);
                arch::SerialWrite(" syscall=");
                arch::SerialWriteHex(nr);
                arch::SerialWrite(" cap=Net denial_idx=");
                arch::SerialWriteHex(denial_index);
                arch::SerialWrite("\n");
            }
            rv = kEACCES;
            break;
        }
        switch (nr)
        {
        case kSysSocket:
            rv = DoSocket(frame->rdi, frame->rsi, frame->rdx);
            break;
        case kSysBind:
            rv = DoBind(frame->rdi, frame->rsi, frame->rdx);
            break;
        case kSysListen:
            rv = DoListen(frame->rdi, frame->rsi);
            break;
        case kSysAccept:
            rv = DoAccept(frame->rdi, frame->rsi, frame->rdx);
            break;
        case kSysAccept4:
            rv = DoAccept4(frame->rdi, frame->rsi, frame->rdx, frame->r10);
            break;
        case kSysConnect:
            rv = DoConnect(frame->rdi, frame->rsi, frame->rdx);
            break;
        case kSysShutdown:
            rv = DoShutdown(frame->rdi, frame->rsi);
            break;
        case kSysGetsockname:
            rv = DoGetsockname(frame->rdi, frame->rsi, frame->rdx);
            break;
        case kSysGetpeername:
            rv = DoGetpeername(frame->rdi, frame->rsi, frame->rdx);
            break;
        case kSysSetsockopt:
            rv = DoSetsockopt(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
            break;
        case kSysGetsockopt:
            rv = DoGetsockopt(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
            break;
        case kSysSendto:
            rv = DoSendto(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
            break;
        case kSysRecvfrom:
            rv = DoRecvfrom(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
            break;
        case kSysSendmsg:
            rv = DoSendmsg(frame->rdi, frame->rsi, frame->rdx);
            break;
        case kSysRecvmsg:
            rv = DoRecvmsg(frame->rdi, frame->rsi, frame->rdx);
            break;
        case kSysSendmmsg:
            rv = DoSendmmsg(frame->rdi, frame->rsi, frame->rdx, frame->r10);
            break;
        case kSysRecvmmsg:
            // sendmmsg has 4 args; recvmmsg has 5 (extra timeout).
            rv = DoRecvmmsg(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
            break;
        case kSysSocketpair:
            rv = DoSocketpair(frame->rdi, frame->rsi, frame->rdx, frame->r10);
            break;
        }
        break;
    }

    // Process control (syscall_clone.cpp): CLONE_THREAD threads, COW fork,
    // vfork with parent suspension; execve below.
    case kSysClone:
        rv = DoClone(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysFork:
        rv = DoFork();
        break;
    case kSysVfork:
        rv = DoVfork();
        break;
    case kSysClone3:
        rv = DoClone3(frame->rdi, frame->rsi);
        break;
    case kSysExecve:
    case kSysExecveat:
    {
        bool exec_committed = false;
        if (nr == kSysExecve)
        {
            rv = DoLinuxExecve(frame, kAtFdCwd, frame->rdi, frame->rsi, frame->rdx, 0, &exec_committed);
        }
        else
        {
            // Linux x86_64 execveat(dirfd=rdi, pathname=rsi, argv=rdx, envp=r10, flags=r8).
            rv = DoLinuxExecve(frame, SignExtendDirFd(frame->rdi), frame->rsi, frame->rdx, frame->r10, frame->r8,
                               &exec_committed);
        }
        if (exec_committed)
        {
            if (core::Process* self = core::CurrentProcess(); self != nullptr)
            {
                __atomic_store_n(&self->linux_membarrier_registered, 0u, __ATOMIC_RELEASE);
                LinuxVforkRelease(self->pid);
            }
            sched::SchedCgroupCpuThrottleCheckpoint();
            return;
        }
        break;
    }
    case kSysChroot:
    case kSysPivotRoot:
        rv = kEPERM;
        break;
    case kSysUmask:
        // umask(2): stores mask & 0777 per process and returns the previous
        // one, never an error (DoUmask). Creates apply it (LinuxProcessUmask).
        rv = DoUmask(frame->rdi);
        break;
    // SysV shared memory + semaphores — real implementations in
    // sysv_ipc.cpp.
    case kSysShmget:
        rv = DoShmget(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysShmat:
        rv = DoShmat(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysShmdt:
        rv = DoShmdt(frame->rdi);
        break;
    case kSysShmctl:
        rv = DoShmctl(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysSemget:
        rv = DoSemget(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysSemop:
        rv = DoSemop(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysSemtimedop:
        rv = DoSemtimedop(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysSemctl:
        rv = DoSemctl(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;

    // SysV msg queues — real implementations in msg_queues.cpp.
    case kSysMsgget:
        rv = DoMsgget(frame->rdi, frame->rsi);
        break;
    case kSysMsgsnd:
        rv = DoMsgsnd(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysMsgrcv:
        rv = DoMsgrcv(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysMsgctl:
        rv = DoMsgctl(frame->rdi, frame->rsi, frame->rdx);
        break;

    // POSIX msg queues — real implementations in msg_queues.cpp.
    case kSysMqOpen:
        rv = DoMqOpen(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysMqUnlink:
        rv = DoMqUnlink(frame->rdi);
        break;
    case kSysMqTimedsend:
        rv = DoMqTimedsend(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysMqTimedreceive:
        rv = DoMqTimedreceive(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysMqNotify:
        rv = DoMqNotify(frame->rdi, frame->rsi);
        break;
    case kSysMqGetsetattr:
        rv = DoMqGetsetattr(frame->rdi, frame->rsi, frame->rdx);
        break;

    // Modern fs / mm / fd / numa / namespacing — extra_syscalls.cpp.
    case kSysStatx:
        rv = DoStatx(static_cast<u64>(SignExtendDirFd(frame->rdi)), frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysCopyFileRange:
        rv = DoCopyFileRange(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
        break;
    case kSysMemfdCreate:
        rv = DoMemfdCreate(frame->rdi, frame->rsi);
        break;
    case kSysCloseRange:
        rv = DoCloseRange(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysStatfs:
        rv = DoStatfs(frame->rdi, frame->rsi);
        break;
    case kSysFstatfs:
        rv = DoFstatfs(frame->rdi, frame->rsi);
        break;
    case kSysSetMempolicy:
        rv = DoSetMempolicy(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysGetMempolicy:
        rv = DoGetMempolicy(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysMbind:
        rv = DoMbind(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
        break;
    case kSysMigratePages:
        rv = DoMigratePages(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysMovePages:
        rv = DoMovePages(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
        break;
    case kSysMseal:
        rv = DoMseal(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysProcessMadvise:
        rv = DoProcessMadvise(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysProcessMrelease:
        rv = DoProcessMrelease(frame->rdi, frame->rsi);
        break;
    case kSysUserfaultfd:
        rv = DoUserfaultfd(frame->rdi);
        break;
    case kSysIoUringSetup:
        rv = DoIoUringSetup(frame->rdi, frame->rsi);
        break;
    case kSysIoUringEnter:
        rv = DoIoUringEnter(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
        break;
    case kSysIoUringRegister:
        rv = DoIoUringRegister(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysPkeyAlloc:
        rv = DoPkeyAlloc(frame->rdi, frame->rsi);
        break;
    case kSysPkeyFree:
        rv = DoPkeyFree(frame->rdi);
        break;
    case kSysPkeyMprotect:
        rv = DoPkeyMprotect(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysNameToHandleAt:
        rv = DoNameToHandleAt(static_cast<u64>(SignExtendDirFd(frame->rdi)), frame->rsi, frame->rdx, frame->r10,
                              frame->r8);
        break;
    case kSysOpenByHandleAt:
        rv = DoOpenByHandleAt(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysFsopen:
        rv = DoFsopen(frame->rdi, frame->rsi);
        break;
    case kSysFsconfig:
        rv = DoFsconfig(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysFsmount:
        rv = DoFsmount(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysFspick:
        rv = DoFspick(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysOpenTree:
        rv = DoOpenTree(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysMoveMount:
        rv = DoMoveMount(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysMountSetattr:
        rv = DoMountSetattr(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysLandlockCreateRuleset:
        rv = DoLandlockCreateRuleset(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysLandlockAddRule:
        rv = DoLandlockAddRule(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysLandlockRestrictSelf:
        rv = DoLandlockRestrictSelf(frame->rdi, frame->rsi);
        break;

    // fanotify(7) — real engine; fan-out from InotifyPublish.
    case kSysFanotifyInit:
        rv = DoFanotifyInit(frame->rdi, frame->rsi);
        break;
    case kSysFanotifyMark:
        rv = DoFanotifyMark(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;

    // clock writeback / system-time mutators — cap-gated by
    // kCapDebug (CAP_SYS_TIME analog in v0). Untrusted callers
    // see -EPERM exactly as before; cap-holders get a real
    // wall-clock offset via clock_settime / settimeofday and
    // -EOPNOTSUPP from clock_adjtime / adjtimex (struct timex
    // not yet wired). See syscall_time.cpp.
    case kSysClockSettime:
        rv = DoClockSettime(frame->rdi, frame->rsi);
        break;
    case kSysClockAdjtime:
        rv = DoClockAdjtime(frame->rdi, frame->rsi);
        break;
    case kSysSettimeofday:
        rv = DoSettimeofday(frame->rdi, frame->rsi);
        break;
    case kSysAdjtimex:
        rv = DoAdjtimex(frame->rdi);
        break;

    // Keyrings — minimal real engine in keyrings.cpp.
    case kSysAddKey:
        rv = DoAddKey(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysRequestKey:
        rv = DoRequestKey(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysKeyctl:
        rv = DoKeyctl(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    // inotify_add_watch / inotify_rm_watch handled at the real
    // dispatcher arms above.
    // libaio — no async-I/O engine.
    case kSysIoSetup:
    case kSysIoDestroy:
    case kSysIoGetevents:
    case kSysIoSubmit:
    case kSysIoCancel:
        rv = kENOSYS;
        break;
    // Privileged kernel-introspection / module-load — refuse cleanly.
    // BPF / perf_event_open / kernel-module load all want
    // CAP_SYS_ADMIN on real Linux; v0 has no equivalent so -EPERM
    // is the honest answer.
    case kSysBpf:
    case kSysPerfEventOpen:
    case kSysFinitModule:
    case kSysInitModule:
    case kSysDeleteModule:
    case kSysKexecLoad:
    case kSysKexecFileLoad:
        rv = kEPERM;
        break;

    // System-mutation calls — refuse so a misbehaving program
    // can't reboot the box or twiddle privileged knobs from
    // ring-3 Linux ABI. Reboot has its own native path.
    case kSysSwapon:
    case kSysSwapoff:
    case kSysReboot:
    case kSysSethostname:
    case kSysSetdomainname:
    case kSysIopl:
    case kSysIoperm:
    case kSysQuotactl:
        rv = kEPERM;
        break;

    case kSysPidfdOpen:
        rv = DoPidfdOpen(frame->rdi, frame->rsi);
        break;
    case kSysPidfdSendSignal:
        rv = DoPidfdSendSignal(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysPidfdGetfd:
        rv = DoPidfdGetfd(frame->rdi, frame->rsi, frame->rdx);
        break;

    case kSysSplice:
        rv = DoSplice(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
        break;
    case kSysTee:
        rv = DoTee(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysVmsplice:
        rv = DoVmsplice(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;

    // ============================================================
    // Auxiliary handlers (syscall_aux.cpp) — route-through and
    // trivial-but-correct stubs that fill out the spec surface.
    // ============================================================
    case kSysTkill:
        rv = DoTkill(SignExtendPid(frame->rdi), frame->rsi);
        break;
    case kSysMknodat:
        rv = DoMknodat(SignExtendDirFd(frame->rdi), frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysReadlinkat:
        rv = DoReadlinkat(SignExtendDirFd(frame->rdi), frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysUtimes:
        rv = DoUtimes(frame->rdi, frame->rsi);
        break;
    case kSysRtTgsigqueueinfo:
        rv = DoRtTgsigqueueinfo(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysCreat:
        rv = DoCreat(frame->rdi, frame->rsi);
        break;
    case kSysPreadv:
        rv = DoPreadv(frame->rdi, frame->rsi, frame->rdx, static_cast<i64>(frame->r10));
        break;
    case kSysPwritev:
        rv = DoPwritev(frame->rdi, frame->rsi, frame->rdx, static_cast<i64>(frame->r10));
        break;
    case kSysPreadv2:
        rv = DoPreadv2(frame->rdi, frame->rsi, frame->rdx, static_cast<i64>(frame->r10), frame->r9);
        break;
    case kSysPwritev2:
        rv = DoPwritev2(frame->rdi, frame->rsi, frame->rdx, static_cast<i64>(frame->r10), frame->r9);
        break;
    case kSysAlarm:
        rv = DoAlarm(frame->rdi);
        break;
    case kSysGetitimer:
        rv = DoGetitimer(frame->rdi, frame->rsi);
        break;
    case kSysSetitimer:
        rv = DoSetitimer(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysMembarrier:
        rv = DoMembarrier(frame->rdi, frame->rsi);
        break;
    case kSysMlock2:
        rv = DoMlock2(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysFallocate:
        rv = DoFallocate(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysSyncFileRange:
        rv = DoSyncFileRange(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysFchmodat2:
        rv = DoFchmodat2(SignExtendDirFd(frame->rdi), frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysOpenat2:
        rv = DoOpenat2(SignExtendDirFd(frame->rdi), frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysEpollPwait2:
        rv = DoEpollPwait2(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
        break;
    case kSysSendfile:
        rv = DoSendfile(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;

    case kSysSetxattr:
        rv = DoSetxattr(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysLsetxattr:
        rv = DoLsetxattr(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysFsetxattr:
        rv = DoFsetxattr(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysGetxattr:
        rv = DoGetxattr(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysLgetxattr:
        rv = DoLgetxattr(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysFgetxattr:
        rv = DoFgetxattr(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysListxattr:
        rv = DoListxattr(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysLlistxattr:
        rv = DoLlistxattr(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysFlistxattr:
        rv = DoFlistxattr(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysRemovexattr:
        rv = DoRemovexattr(frame->rdi, frame->rsi);
        break;
    case kSysLremovexattr:
        rv = DoLremovexattr(frame->rdi, frame->rsi);
        break;
    case kSysFremovexattr:
        rv = DoFremovexattr(frame->rdi, frame->rsi);
        break;
    case kSysRtSigqueueinfo:
        rv = DoRtSigqueueinfo(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysUnshare:
        rv = DoUnshare(frame->rdi);
        break;
    case kSysSetns:
        rv = DoSetns(frame->rdi, frame->rsi);
        break;
    case kSysModifyLdt:
        rv = DoModifyLdt(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysProcessVmReadv:
        rv = DoProcessVmReadv(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
        break;
    case kSysProcessVmWritev:
        rv = DoProcessVmWritev(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
        break;
    case kSysKcmp:
        rv = DoKcmp(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysSeccomp:
        rv = DoSeccomp(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysRestartSyscall:
        rv = DoRestartSyscall();
        break;
    case kSysSchedSetattr:
        rv = DoSchedSetattr(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysSchedGetattr:
        rv = DoSchedGetattr(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;

    case kSysTimerCreate:
        rv = DoTimerCreate(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysTimerSettime:
        rv = DoTimerSettime(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysTimerGettime:
        rv = DoTimerGettime(frame->rdi, frame->rsi);
        break;
    case kSysTimerGetoverrun:
        rv = DoTimerGetoverrun(frame->rdi);
        break;
    case kSysTimerDelete:
        rv = DoTimerDelete(frame->rdi);
        break;
    case kSysGetdents:
        rv = DoGetdents(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysUselib:
        rv = DoUselib(frame->rdi);
        break;
    case kSysRemapFilePages:
        rv = DoRemapFilePages(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysEpollCtlOld:
        rv = DoEpollCtlOld(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysEpollWaitOld:
        rv = DoEpollWaitOld(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysFutexWaitv:
        rv = DoFutexWaitv(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        break;
    case kSysFutexWake:
        rv = DoFutexWake(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysFutexWait:
        rv = DoFutexWait(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
        break;
    case kSysFutexRequeue:
        rv = DoFutexRequeue(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysSetMempolicyHomeNode:
        rv = DoSetMempolicyHomeNode(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysCachestat:
        rv = DoCachestat(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysMemfdSecret:
        rv = DoMemfdSecret(frame->rdi);
        break;
    case kSysMapShadowStack:
        rv = DoMapShadowStack(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysStatmount:
        rv = DoStatmount(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysListmount:
        rv = DoListmount(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysLsmGetSelfAttr:
        rv = DoLsmGetSelfAttr(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysLsmSetSelfAttr:
        rv = DoLsmSetSelfAttr(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysLsmListModules:
        rv = DoLsmListModules(frame->rdi, frame->rsi, frame->rdx);
        break;
    case kSysQuotactlFd:
        rv = DoQuotactlFd(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;
    case kSysIoPgetevents:
        rv = DoIoPgetevents(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8, frame->r9);
        break;
    case kSysRseq:
        rv = DoRseq(frame->rdi, frame->rsi, frame->rdx, frame->r10);
        break;

    // ============================================================
    // Linux ABI completeness — explicit -ENOSYS for every spec
    // syscall we don't implement. Keeps the dispatch dense so
    // the gap-fill TU only fires for truly unknown numbers.
    // ============================================================
    case kSysEnosys_Ustat:
    case kSysEnosys_Sysfs:
    case kSysEnosys_Sysctl:
    case kSysEnosys_CreateModule:
    case kSysEnosys_GetKernelSyms:
    case kSysEnosys_QueryModule:
    case kSysEnosys_Nfsservctl:
    case kSysEnosys_Getpmsg:
    case kSysEnosys_Putpmsg:
    case kSysEnosys_AfsSyscall:
    case kSysEnosys_Tuxcall:
    case kSysEnosys_Security:
    case kSysEnosys_LookupDcookie:
    case kSysEnosys_Vserver:
        rv = kENOSYS;
        break;

    default:
    {
        // Primary dispatch is dense across the full Linux x86_64
        // spec surface (374 numbers, 0..462). Reaching this arm
        // means the caller used a syscall number outside the
        // spec — `rv` is already kENOSYS, which is exactly what
        // a real Linux kernel returns for an unknown number.
        // Log a one-line miss for telemetry; no separate gap-
        // fill TU is needed (the translation TU's old
        // LinuxGapFill was made dead by the dense-table slice
        // and has been removed).
        if (proc != nullptr)
        {
            arch::SerialWrite("[linux-miss] unknown syscall nr=");
            arch::SerialWriteHex(nr);
            arch::SerialWrite(" pid=");
            arch::SerialWriteHex(pid);
            arch::SerialWrite("\n");
        }
        break;
    }
    }
    frame->rax = static_cast<u64>(rv);

    // Thread/process exit hooks placed post-switch so `case kSysExit` /
    // `case kSysExitGroup` keep their exact cooperative-unwind shape. The sole
    // remaining task detaches io_uring early. *clear_child_tid is zeroed at the cancellation boundary (sched.cpp
    // FinalizeCurrentCancellation), which a killed thread passes too.
    // SIGCHLD is not raised here: the kernel's final reap
    // (core::ProcessCompleteExitFromReaper) raises it once every thread of
    // the group is gone, for voluntary exits and signal kills alike.
    if (nr == kSysExit || nr == kSysExitGroup)
    {
        LinuxSchedOnTaskExit(sched::CurrentTaskId());
        // Only the sole remaining task may tear down process-wide state
        // early. exit_group's siblings are flagged but may still be running
        // (or inside io_uring_enter); the kernel's last-task process destroy
        // detaches io_uring for them.
        if (proc != nullptr && sched::SchedProcessReadyForExec(proc))
            fs::IoUringDetachProcess(proc->pid);
    }

    // POSIX SIGPIPE (13): deliver to self whenever a pipe/socket write or
    // send returns -EPIPE (unless the caller passed MSG_NOSIGNAL).
    if (rv == kEPIPE && proc != nullptr)
    {
        constexpr u64 kMsgNoSignal = 0x4000ULL;
        constexpr u32 kSigPipe = 13;
        const bool is_pipe_write = (nr == kSysWrite || nr == kSysWritev || nr == kSysPwrite || nr == kSysPwritev ||
                                    nr == kSysPwritev2 || nr == kSysSplice || nr == kSysSendfile);
        const bool is_sock_send = (nr == kSysSendto && (frame->r10 & kMsgNoSignal) == 0) ||
                                  (nr == kSysSendmsg && (frame->rdx & kMsgNoSignal) == 0) ||
                                  (nr == kSysSendmmsg && (frame->r10 & kMsgNoSignal) == 0);
        if (is_pipe_write || is_sock_send)
        {
            (void)LinuxSignalDeliver(const_cast<core::Process*>(proc), kSigPipe);
        }
    }

    // Per-task syscall trail — captures (nr, args[4], ret, ts)
    // for the panic dump. Reads args from the current frame; the
    // dispatcher's own translations to/from u64 keep these stable
    // across the switch (the handlers receive the typed copies,
    // not the live frame). One push per dispatch — cheap.
    ::duetos::sched::SyscallTrailRecord(::duetos::sched::kSyscallAbiLinux, static_cast<u32>(nr), frame->rdi, frame->rsi,
                                        frame->rdx, frame->r10, frame->rax);

    // cgroup cpu.max checkpoint: park before timer/signal delivery so any
    // signal raised while parked is observed on this same return to ring 3.
    sched::SchedCgroupCpuThrottleCheckpoint();

    // Interval / POSIX timer check -- raise every timer whose deadline has
    // passed so the signal-deliver pass below picks it up on this same
    // syscall return. This also covers (and consumes) any timer work the
    // scheduler tick flagged while the task was in the kernel; IRQ returns
    // to ring 3 run the same pair (LinuxExitToUserMode, linux_exit_work.h).
    (void)sched::SchedCurrentTaskTakeUserWork();
    LinuxAlarmCheckAndRaise(const_cast<core::Process*>(proc));

    // Pending-signal check — if a user-installed handler is due,
    // mutate the trap frame so iretq lands at the handler instead
    // of the original syscall caller. The handler eventually
    // returns through sa_restorer -> rt_sigreturn which restores
    // the saved frame (including the rax we just wrote, so the
    // post-signal world sees the original syscall's return value).
    // A call that a signal ended may run again: see LinuxRestart.
    const LinuxRestart restart = (rv == kEINTR && proc != nullptr)
                                     ? SyscallRestartRule(const_cast<core::Process*>(proc), nr, frame)
                                     : LinuxRestart::Never;
    LinuxSignalCheckAndDeliver(frame, restart, nr);

    // rt_sigsuspend: when no handler frame took the original mask over, put
    // it back now (no-op unless this thread is returning from sigsuspend).
    LinuxSigsuspendRestoreIfPending(const_cast<core::Process*>(proc), sched::CurrentTaskId());
}

void SyscallInit()
{
    using arch::SerialWrite;
    KLOG_TRACE_SCOPE("linux/syscall", "SyscallInit");

    // MSR_STAR: high 32 bits control CS/SS selectors.
    //   bits 47..32: SYSCALL target — kernel CS = 0x08 (GDT entry 1).
    //                The CPU also auto-loads SS = CS+8 = 0x10.
    //   bits 63..48: SYSRET target — user CS = 0x1B (GDT entry 3
    //                with RPL=3). The CPU loads SS = CS+8 = 0x23.
    //                NB: per spec, sysret adds 16 to the high-16
    //                selector value to get the 64-bit CS. We write
    //                0x10 here so the CPU derives 0x10+16=0x1B with
    //                RPL=3 for ring-3 return; SS = 0x10+8=0x18 with
    //                RPL=3 → 0x1B|0x3... actually the spec wants
    //                the base value (user CS - 16) which is 0x10.
    // Concrete layout: STAR[63:48]=0x10 (user base), STAR[47:32]=0x08.
    const u64 star = (u64(0x10) << 48) | (u64(0x08) << 32);
    WriteMsr(kMsrStar, star);

    // LSTAR: the RIP the CPU jumps to on `syscall` from 64-bit mode.
    const u64 lstar = reinterpret_cast<u64>(&linux_syscall_entry);
    WriteMsr(kMsrLstar, lstar);

    // CSTAR: compat-mode `syscall` entry (AMD; Intel raises #UD). Routes to
    // the KPTI-safe ENDBR64 stub that returns -ENOSYS via iretq to 0x3B/0x43.
    const u64 cstar = reinterpret_cast<u64>(&cstar_compat_syscall_entry);
    WriteMsr(kMsrCstar, cstar);

    // SFMASK: RFLAGS bits cleared at syscall entry. Clear IF (bit 9)
    // so the entry stub runs with interrupts disabled, DF (bit 10)
    // for SysV ABI "direction flag = 0", TF (bit 8) so a stray trace
    // flag doesn't single-step the kernel, NT (bit 14) so CPL0 iretq
    // cannot #GP(0) in 64-bit mode, and AC (bit 18) so user mode
    // cannot leave SMAP bypassed across SYSCALL entry.
    const u64 sfmask = (1u << 9) | (1u << 10) | (1u << 8) | (1u << 14) | (1u << 18);
    WriteMsr(kMsrSfmask, sfmask);

    // KERNEL_GS_BASE: what `swapgs` will install into GS_BASE on
    // entry. Point it at this CPU's PerCpu struct so the entry
    // stub's `gs:[kPerCpuKernelRsp]` reads the right thing.
    //
    // On SMP, every AP will write its own PerCpu address at bring-
    // up. v0 is BSP-only.
    const u64 percpu_addr = reinterpret_cast<u64>(cpu::CurrentCpu());
    WriteMsr(kMsrKernelGsBase, percpu_addr);

    SerialWrite("[linux] syscall MSRs programmed (entry@");
    arch::SerialWriteHex(lstar);
    SerialWrite(", kernel_gs@");
    arch::SerialWriteHex(percpu_addr);
    SerialWrite(")\n");
}

void LinuxLogAbiCoverage()
{
    // Re-walk the generated table at boot so a future refactor that
    // renames a Do* handler out of classifier reach is visible in the
    // boot log (count drops). The generated header also bakes compile-
    // time primary/effective counts so drift is obvious at boot.
    u32 primary = 0;
    u32 effective = 0;
    for (u32 i = 0; i < kLinuxSyscallCount; ++i)
    {
        if (kLinuxSyscalls[i].state == HandlerState::Implemented)
        {
            ++primary;
        }
    }
    effective = kLinuxSyscallHandlersImplementedEffective;

    arch::SerialWrite("[linux] ABI coverage: ");
    arch::SerialWrite("primary=");
    arch::SerialWriteHex(primary);
    arch::SerialWrite(" / ");
    arch::SerialWriteHex(kLinuxSyscallCount);
    arch::SerialWrite(", effective=");
    arch::SerialWriteHex(effective);
    arch::SerialWrite(" / ");
    arch::SerialWriteHex(kLinuxSyscallCount);
    arch::SerialWrite(" (generated primary=");
    arch::SerialWriteHex(kLinuxSyscallHandlersImplementedPrimary);
    arch::SerialWrite(", generated effective=");
    arch::SerialWriteHex(kLinuxSyscallHandlersImplementedEffective);
    arch::SerialWrite(")\n");
}

} // namespace duetos::subsystems::linux
