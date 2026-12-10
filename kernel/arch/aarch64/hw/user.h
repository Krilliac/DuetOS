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
 * Teardown: once the process's thread is dead (switched out for the last
 * time, so no CPU still runs with its TTBR0), TLBI ASIDE1IS drops its
 * translations on every CPU, then the frames are released.
 *
 * Syscalls (SVC #0 from EL0, AArch64UserSyncException): x8 = number,
 * x0..x5 = arguments, result in x0 (negative errno on error):
 *   0 write(fd 1|2, buf, len)        -> bytes written
 *   1 yield()                        -> 0
 *   2 exit(code)                     -> does not return
 *   3 getpid()                       -> pid
 *   4 open(path, flags)              -> fd; only "/etc/motd" (built-in,
 *                                       read-only, O_RDONLY = 0)
 *   5 read(fd, buf, len)             -> bytes read (0 at EOF)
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
 *  10 exit_group(code)               -> does not return (one thread)
 *  11 clock_gettime(clk, timespec*)  -> 0; CLOCK_REALTIME (0) and
 *                                       CLOCK_MONOTONIC (1) both read the
 *                                       generic timer since boot
 * Every user pointer is validated page by page against the EL0 mapping
 * (software walk), so a bad pointer returns -EFAULT instead of faulting
 * in the kernel.
 * An FP/SIMD access trap is the lazy-FP first use (fpsimd.h) and resumes
 * the thread. Any other synchronous exception from EL0 (abort, alignment,
 * BRK, undefined instruction, ...) kills the process with exit code
 * kExitKilled; the kernel keeps running.
 *
 * Ownership: ProcessCreate* return a Process owned by the caller until
 * ProcessWait, which joins the thread and frees everything. Threads of a
 * process are kernel threads with Thread::proc set (one thread per
 * process in this tier).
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
};

/// Join the process's thread, tear the address space down and free the
/// process. Fills `out`.
void ProcessWait(Process* p, ProcessResult* out);

/// TTBR0_EL1 value to install when a thread of `p` is switched in on
/// `cpu` (scheduler switch path, IRQs masked). Allocates / revalidates
/// the ASID and performs a pending post-rollover local TLB flush.
u64 UserSwitchTtbr0(Process* p, u32 cpu);

/// Record that `p`'s thread is being killed by the kernel for `reason`
/// (e.g. a kernel-stack overflow while serving it); ProcessWait then
/// reports it as killed with kExitKilled.
void UserMarkKilled(Process* p, const char* reason, u64 far);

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

} // namespace duetos::arch::aarch64::hw
