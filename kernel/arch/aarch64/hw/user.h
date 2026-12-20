#pragma once

#include "arch/aarch64/exc_dispatch.h"
#include "util/types.h"

/*
 * DuetOS - AArch64 EL0 processes.
 *
 * Address space: one TTBR0 4-level 4 KiB tree per process built from PMM
 * frames. Every user page is nG and PXN (the kernel never executes user
 * memory); W^X: text EL0 RO+X, rodata EL0 RO XN, data/bss/heap/stack/mmap
 * EL0 RW XN. The kernel half (TTBR1) is EL1-only.
 *
 * ASIDs (8-bit, TCR_EL1.AS = 0) with a generation counter (Linux-style
 * rollover): AddressSpace::asid_ctx = generation << 8 | asid, assigned on
 * the first switch-in (UserSwitchTtbr0, called by the scheduler with IRQs
 * masked). Fast path: the context's generation is current and this CPU's
 * active-ASID slot is swapped with a CAS - no lock. Slow path (stale
 * generation, or a rollover reset the slot) takes the ASID lock and
 * allocates; when the 255 numbers of a generation are used up, the
 * generation advances, the ASID that each CPU is running is carried over
 * (reserved) so live processes keep their number, and every CPU flushes
 * its local TLB (TLBI VMALLE1) before it next installs a user TTBR0.
 * ASIDs are not recycled within a generation; exit only TLBI ASIDE1IS's
 * the dead address space so its frames can be reused at once.
 *
 * Teardown: once every thread of the process is dead (switched out for
 * the last time, so no CPU still runs with its TTBR0), TLBI ASIDE1IS drops
 * its translations on every CPU, then the frames are released.
 *
 * Threads: up to 8 EL0 threads per process, each a kernel Thread with its
 * own guarded kernel stack whose top slot holds that thread's trap frame
 * (user_entry.S); all share the TTBR0 tree. Threads made by thread_create
 * and fork children are migratable and spread over the CPUs; the timer
 * preempts them like any kernel thread. exit ends the calling thread; the
 * last thread out makes the process a zombie (exit status = that
 * thread's code). exit_group and a fatal fault set a group-exit flag and
 * wake every sibling; each leaves at its next return towards EL0 (syscall
 * exit, IRQ exit, first entry), so one spinning at EL0 leaves at the next
 * timer tick. Locks: Process::lock (thread table, exit state, children,
 * waiters, fd table) -> scheduler rq_lock (Wake) and -> the VFS lock;
 * Process::mm_lock (page tables, brk/mmap cursors) -> PMM lock.
 *
 * Processes: fork copies the address space eagerly (every EL0 page into a
 * fresh frame, same descriptor bits), shares every open file description
 * (one more reference each) and copies the FP/SIMD state; the child's one
 * thread resumes from the parent's trap frame with x0 = 0. execve loads an
 * embedded ELF (/init, /bin/proctest, /bin/child) into a fresh tree, then
 * swaps it in: new TTBR0 first, then TLBI ASIDE1IS of the process's ASID,
 * then the old frames are freed; descriptors stay open. wait4 reaps a
 * zombie child; reaping a process also reaps its children (waiting for
 * them), so every process is freed at the latest with its parent.
 *
 * Syscalls (SVC #0 from EL0, AArch64UserSyncException): x8 = number,
 * x0..x5 = arguments, result in x0 (negative errno on error):
 *   0 write(fd, buf, len)            -> bytes written (console fds print
 *                                       one "[el0 pid N]" line; ramfs files
 *                                       write at the shared offset)
 *   1 yield()                        -> 0
 *   2 exit(code)                     -> does not return
 *   3 getpid()                       -> pid
 *   4 open(path, flags)              -> lowest free fd; ramfs (vfs.h):
 *                                       O_RDONLY/O_WRONLY/O_RDWR, O_CREAT,
 *                                       O_TRUNC, O_APPEND; /etc/motd is
 *                                       read-only
 *   5 read(fd, buf, len)             -> bytes read (0 at EOF; console: 0)
 *   6 close(fd)                      -> 0
 *   7 mmap(addr, len, prot, flags)   -> VA; MAP_PRIVATE|MAP_ANONYMOUS only,
 *                                       zero-filled, PROT_WRITE|PROT_EXEC
 *                                       and PROT_EXEC refused (W^X); `addr`
 *                                       is a hint and ignored
 *   8 brk(addr)                      -> current break (addr 0 or below
 *                                       the start: query); grows by mapping
 *                                       zeroed RW pages, at most 1 MiB
 *   9 nanosleep(const timespec* req) -> 0 (sleeps whole 10 ms ticks,
 *                                       rounded up)
 *  10 exit_group(code)               -> does not return; ends every thread
 *  11 clock_gettime(clk, timespec*)  -> 0; CLOCK_REALTIME (0) and
 *                                       CLOCK_MONOTONIC (1) both read the
 *                                       generic timer since boot
 *  12 dup(fd)                        -> lowest free fd, same description
 *  13 fork()                         -> child pid; 0 in the child
 *  14 execve(path, argv, envp)       -> no return on success; envp ignored;
 *                                       -EBUSY with more than one thread
 *  15 wait4(pid | -1, int* status)   -> reaped pid; status = code << 8, or
 *                                       9 for a killed child; -ECHILD
 *  16 thread_create(entry, sp, arg)  -> tid; enters `entry` with x0 = arg
 *  17 thread_join(tid)               -> the thread's exit code
 *  18 gettid()   19 getcpu()   20 getppid()
 * Every user pointer is validated page by page against the EL0 mapping
 * (software walk), so a bad pointer returns -EFAULT instead of faulting
 * in the kernel.
 * An FP/SIMD access trap is the lazy-FP first use (fpsimd.h) and resumes
 * the thread. Any other synchronous exception from EL0 (abort, alignment,
 * BRK, undefined instruction, ...) kills the process with exit code
 * kExitKilled; the kernel keeps running.
 *
 * File descriptors: 16 per process over vfs.h open file descriptions;
 * 0-2 start as one shared console description. Inherited by fork (shared
 * offsets), kept across execve.
 *
 * Ownership: ProcessCreate* return a Process owned by the caller until
 * ProcessWait, which waits for every thread, reaps the children and frees
 * everything. Children made by fork are owned by their parent process.
 * Threads of a process are kernel threads with Thread::proc set and
 * Thread::arg pointing at their per-thread record.
 */

namespace duetos::arch::aarch64::hw
{

inline constexpr u64 kUserTextVa = 0x400000ULL;
inline constexpr u64 kUserStackTop = 0x80000000ULL;
inline constexpr u64 kUserStackPages = 4;
inline constexpr i64 kExitKilled = -9;

struct Process;

/// Copy `image` (position-independent code, at most one page) into a
/// fresh address space and create its thread on `cpu`, entering EL0 at
/// kUserTextVa with x0 = arg0, x1 = the new pid. Not started until
/// ProcessStart. nullptr on OOM.
Process* ProcessCreate(const u8* image, u64 image_bytes, u64 arg0, u32 cpu);

/// Load a static ELF64 AArch64 ET_EXEC image: every PT_LOAD segment gets
/// its own pages with its own permissions (a W+X segment, a segment
/// outside the user window, overlapping segments or an entry point outside
/// an X segment are refused), .bss is zeroed, then a user stack is built
/// with argc / argv[] / envp = {NULL} / auxv = {AT_NULL} (SysV layout:
/// SP -> argc). Enters at e_entry with x0 = argc, x1 = argv, SP as above.
/// nullptr on a malformed image or OOM.
Process* ProcessCreateElf(const u8* elf, u64 elf_bytes, const char* const* argv, u32 argc, u32 cpu);

void ProcessStart(Process* p);
/// ProcessStart for two processes at once (ThreadStartPair): when both have
/// the same home CPU neither runs before both are queued.
void ProcessStartPair(Process* a, Process* b);

struct ProcessResult
{
    u32 pid;
    u16 asid;
    u64 asid_ctx; // generation << 8 | asid at exit
    u32 cpu;
    i64 exit_code;
    bool killed;
    u32 syscalls;
    u32 yields;
    u64 bytes_written;
    u32 rollovers_while_alive; // ASID generations that started while the process existed
    char output[160];          // first bytes the process wrote (NUL-terminated)
    char kill_reason[48];
    u64 fault_far;
    u32 threads;     // EL0 threads ever created (the main one included)
    u32 cpu_mask;    // CPUs that ran any of its threads
    u64 preemptions; // timer preemptions of its threads
    u32 execs;       // successful execve calls
};

/// Wait until every thread of the process has exited, reap its children,
/// tear the address space down and free the process. Fills `out`.
void ProcessWait(Process* p, ProcessResult* out);

/// TTBR0_EL1 value to install when a thread of `p` is switched in on
/// `cpu` (scheduler switch path, IRQs masked). Allocates / revalidates
/// the ASID and performs a pending post-rollover local TLB flush.
u64 UserSwitchTtbr0(Process* p, u32 cpu);

/// The current EL0 thread is being killed by the kernel for `reason`
/// (e.g. a kernel-stack overflow while serving it): the whole process
/// exits as killed with kExitKilled. IRQs masked. Does not return.
[[noreturn]] void UserKillCurrentThread(const char* reason, u64 far);

/// IRQ exit towards EL0 (IRQs masked): a thread whose process is in group
/// exit (exit_group, fatal fault) leaves here instead of returning to EL0.
void UserReturnToEl0Check();

/// EL0 synchronous exception (called by traps.cpp with IRQs masked).
void UserSyncException(Arm64TrapFrame* frame);

/// Runs the embedded EL0 program twice (well-behaved on CPU 1, faulting
/// on CPU 2 when present) and prints the [el0] lines. Requires the
/// scheduler and MmuEnableTtbr0Walks on every CPU.
bool UserSelfTest();

/// Loads and runs the embedded /init ELF (hw/user/init) with argv
/// {"/init", "hello"}; it exercises the whole syscall table and prints a
/// summary. Prints the [el0] ELF line.
bool UserElfSelfTest();

/// Drives the ASID allocator through a generation rollover while a
/// long-lived process keeps running and checking its own stack. Prints the
/// [el0] ASID rollover line.
bool UserAsidRolloverSelfTest();

/// Runs the embedded /bin/proctest ELF: 5 CPU-bound threads on every
/// online CPU (thread_create / thread_join, a shared atomic counter),
/// dup + a ramfs file shared across fork and execve of /bin/child, an
/// exit_group of a multithreaded child, a killed child, wait4 statuses.
/// Checks the kernel-side counters (threads, CPUs, preemptions, forks,
/// execs, reaped processes) and that frames, kernel stacks and open file
/// descriptions return to their baseline. Prints the [el0] multithreaded,
/// fork/exec/wait and process teardown lines.
bool UserProcSelfTest();

/// Runs /bin/proctest in exec-race mode: 24 forked children each start 2
/// threads that exit at once and retry execve until the siblings are out,
/// so the execve races their final switch-out. Checks that every execve
/// saw both siblings exited, that none published its exit with the old
/// root still in its CPU's TTBR0 (ExitThread's retirement ordering), the
/// fork/exec/reap counts, and that frames, kernel stacks and open file
/// descriptions return to their baseline. Prints the [el0] exec vs
/// exiting sibling line.
bool UserExecRaceSelfTest();

} // namespace duetos::arch::aarch64::hw
