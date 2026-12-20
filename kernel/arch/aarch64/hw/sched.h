#pragma once

#include "arch/aarch64/hw/percpu.h"
#include "util/types.h"

/*
 * DuetOS - AArch64 preemptive kernel-thread scheduler.
 *
 * Model: per-CPU FIFO run queues (CpuLocal::rq_*, guarded by
 * CpuLocal::rq_lock), round-robin with a fixed time slice of
 * kSchedSliceTicks timer ticks, one idle thread per CPU. Thread::cpu is
 * the thread's home CPU (the queue it is on / the lock that guards its
 * state); cross-CPU wakeups enqueue on the home CPU and kick it with a
 * reschedule SGI.
 *
 * Load balancing: idle-time work stealing. An idle CPU (empty run queue)
 * takes the first *migratable* Ready thread from the queue of a CPU that
 * has more work than it can run right now (>= 2 queued, or 1 queued while
 * a non-idle thread runs), re-homes it (Thread::cpu changes under the
 * victim's rq_lock) and enqueues it locally. Threads are pinned unless
 * ThreadSetMigratable() was called before ThreadStart. A thread moved
 * between "victim queue" and "thief queue" is Ready and on no queue for a
 * moment; Wake/Join look the home CPU up, lock it and re-check that it is
 * still the home (LockHome), so they never act under a stale lock.
 *
 * Context switch (kernel/arch/aarch64/context_switch.S,
 * AArch64ContextSwitch): saves/loads the AAPCS64 callee-saved set x19-x30
 * plus SP in ThreadContext. Caller-saved registers are dead across the
 * call by the ABI; the interrupted EL0/EL1 register file of a preempted
 * thread is already in its trap frame on its own kernel stack.
 *
 * FP/SIMD policy: lazy (fpsimd.h). Every switch-in runs with
 * CPACR_EL1.FPEN = 0b00; an EL0 thread's first FP/SIMD instruction traps,
 * restores its Thread::fp state and keeps FP on until it is switched out,
 * when (only then, and only for that owning thread) V0-V31 + FPCR + FPSR
 * are saved. The kernel is compiled with -mgeneral-regs-only.
 *
 * Locking protocol: the switching CPU holds its rq_lock (IRQs masked)
 * from picking `next` until `next` runs FinishSwitch, which releases it -
 * so a waker on another CPU that takes the same lock always sees a fully
 * switched-out thread. Lock order: rq_lock -> heap/PMM locks (never the
 * reverse); a CPU never holds two rq_locks.
 *
 * Preemption points: the tail of every IRQ handler (SchedIrqExit) and the
 * blocking calls below. Code holding an IrqSpinLock runs with IRQs masked
 * and is therefore never preempted.
 *
 * Stacks: kSchedStackBytes per thread in the guarded kernel-stack window
 * (kstack.h): an unmapped 16 KiB guard below every stack. Running into it
 * is caught on EL1 exception entry (exceptions.S) and kills the thread
 * (SchedKillOnStackOverflow), not the kernel. The canary word at the
 * lowest address is still checked on every switch-out.
 */

namespace duetos::arch::aarch64::hw
{

inline constexpr u64 kSchedStackBytes = 16 * 1024;
inline constexpr u32 kSchedSliceTicks = 2;

enum class ThreadState : u8
{
    kReady = 0,
    kRunning,
    kBlocked,
    kSleeping,
    kExiting, // switched out for the last time; becomes kDead in FinishSwitch
    kDead,
};

/// Layout fixed by context_switch.S (112 bytes).
struct ThreadContext
{
    u64 x19_x28[10];
    u64 fp; // x29
    u64 lr; // x30
    u64 sp;
    u64 reserved;
};
static_assert(sizeof(ThreadContext) == 112, "ThreadContext must match context_switch.S");

struct Process;
struct FpState;

struct Thread
{
    ThreadContext ctx{};
    u32 id = 0;
    ThreadState state = ThreadState::kReady; // guarded by the home CPU's rq_lock
    u8 cpu = 0;
    bool wake_pending = false;
    bool detached = false;
    bool owns_stack = true;
    Thread* next = nullptr; // run queue / sleeper link
    u64 wake_tick = 0;
    u64 stack_base = 0; // lowest VA (canary word)
    u64 stack_bytes = 0;
    void (*entry)(void*) = nullptr;
    void* arg = nullptr;
    const char* name = "";
    Thread* join_waiter = nullptr;
    Process* proc = nullptr;       // EL0 owner (user.cpp); nullptr for kernel threads
    u64 ttbr0 = 0;                 // TTBR0_EL1 for kernel threads (0: leave as is); EL0: UserSwitchTtbr0
    u64 runs = 0;                  // times switched in
    u64 preempted = 0;             // involuntary switch-outs
    u32 kstack_slot = ~0u;         // guarded stack slot (kstack.h); ~0u: not ours
    FpState* fp = nullptr;         // lazy FP/SIMD save area (fpsimd.cpp), first EL0 use
    bool fp_live = false;          // this thread's FP state is in the CPU registers
    bool timed_block = false;      // kBlocked and also on the sleepers list (BlockTimeout)
    bool timed_out = false;        // the last BlockTimeout ended by its deadline
    bool migratable = false;       // may be stolen by an idle CPU (work stealing)
    u32 migrations = 0;            // times re-homed by work stealing
    bool stack_overflowed = false; // killed by the guard page: skip the canary
};

/// Adopt the running boot context as thread "main" of CPU 0 and create
/// CPU 0's idle thread. Call once, after the heap and the timer are up.
void SchedInitBoot();

/// On a secondary CPU (its CpuLocal installed): adopt the boot stack as
/// that CPU's idle thread and start scheduling. Never returns.
[[noreturn]] void SchedRunSecondary();

/// New kernel thread pinned to `cpu` (any configured index). The thread
/// is created Ready-to-start but not enqueued until ThreadStart. Returns
/// nullptr on allocation failure.
Thread* ThreadCreate(const char* name, void (*entry)(void*), void* arg, u32 cpu);
void ThreadStart(Thread* t);
/// Enqueue two created threads of one CPU under one run-queue lock hold, so
/// the CPU cannot dispatch the first before the second is queued (a lone
/// first thread would run its yields without a partner). Threads on different
/// CPUs are started one after the other.
void ThreadStartPair(Thread* a, Thread* b);
/// Free a thread that was created but never started (creation rollback).
void ThreadDiscard(Thread* t);
/// Allow idle CPUs to steal `t` (call before ThreadStart).
void ThreadSetMigratable(Thread* t, bool migratable);

Thread* CurrentThread();

void Yield();
void SleepTicks(u64 ticks);
/// Block until Wake(); returns at once if a Wake() arrived since the last
/// Block (binary wake token, no lost wakeups).
void Block();
/// Block() with a deadline: returns true if woken by Wake() (or a pending
/// wake token), false once `ticks` timer ticks passed without one.
bool BlockTimeout(u64 ticks);
void Wake(Thread* t);
[[noreturn]] void ThreadExit();

/// Wait for a non-detached thread to exit, then free it. Returns false if
/// `t` is detached or already joined.
bool Join(Thread* t);

/// Block until the non-detached thread `t` is kDead (switched out for the
/// last time: its CPU has installed the next thread's TTBR0 and left its
/// stack) without freeing it; a later Join frees it. Returns how many
/// times the caller blocked (0: already dead, detached, or `t` is the
/// caller). The caller must keep `t` alive (no concurrent Join).
u32 ThreadWaitDead(Thread* t);

/// Kernel-stack overflow (exceptions.S -> traps.cpp, on the CPU's overflow
/// stack, IRQs masked): `frame_sp` is the SP the trap frame would have
/// used. Kills the current thread if the SP is in the guard of its own
/// stack; panics otherwise (idle/main, or not a guarded stack).
[[noreturn]] void SchedKillOnStackOverflow(u64 frame_sp, u64 far, u64 elr);

/// Guard-page self-test: a sacrificial thread recurses until it hits its
/// guard page; it must be killed and reported while the kernel keeps
/// running, and its slot/frames must come back. Prints the [kstack] line.
bool KstackSelfTest();

/// Timer-tick hook (IRQ context, every CPU).
void SchedTick();
/// Called at the end of every IRQ handler (IRQ context, IRQs masked).
void SchedIrqExit();
/// Mark `cpu` for rescheduling (from the reschedule SGI handler).
void SchedRequestResched();

struct SchedStats
{
    u64 threads_created;
    u64 threads_exited;
    u64 switches;
    u64 preemptions;
    u64 sleeps;
    u64 yields;
    u64 wakeups;
    u64 migrations;
};

SchedStats SchedGetStats();

/// Hook used to kick a remote CPU (smp.cpp installs the SGI sender).
void SchedSetKick(void (*kick)(u32 cpu_index));

/// Scheduler self-test across every online CPU: CPU-bound threads (time
/// slice preemption), sleepers, yielders and a Block/Wake ping-pong.
/// Prints the [sched] line; returns false on a mismatch.
bool SchedSelfTest();

/// Work-stealing self-test: CPU-bound migratable threads all created on
/// CPU 0 must end up running on several CPUs. Prints the [sched] balance
/// line; returns false if nothing migrated (with > 1 CPU online).
bool SchedBalanceSelfTest();

} // namespace duetos::arch::aarch64::hw
