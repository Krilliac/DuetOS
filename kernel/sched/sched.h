#pragma once

#include "sched/exited_task_cpu_table.h"
#include "sync/lockdep.h"
#include "util/result.h"
#include "util/types.h"

namespace duetos::mm
{
struct AddressSpace; // forward decl; defined in kernel/mm/address_space.h
class AddressSpaceReservationToken;
} // namespace duetos::mm

namespace duetos::arch
{
struct TrapFrame; // forward decl; defined in kernel/arch/x86_64/traps.h
}

namespace duetos::cpu
{
struct SchedCpuCounters; // forward decl; defined in kernel/cpu/percpu.h
}

namespace duetos::core
{
struct Process;        // forward decl; defined in kernel/proc/process.h
struct ProcessKey;     // forward decl; immutable {identity, pid} incarnation
struct UserStackRange; // forward decl; defined in kernel/proc/user_stack.h
struct JobKey;
enum class JobAssignResult : u8;
enum class JobTerminateResult : u8;
} // namespace duetos::core

/*
 * DuetOS kernel scheduler — v0.
 *
 * Round-robin, single CPU, kernel-mode threads only. Drives context
 * switches off the 100 Hz LAPIC timer tick plus explicit SchedYield()
 * calls. Userland processes, per-CPU runqueues, priorities, and
 * work-stealing all come later.
 *
 * Scope limits that will be fixed in later commits:
 *   - No userland. Every task runs in ring 0 on its own kernel stack.
 *   - No priorities. FIFO runqueue, picked head on every reschedule.
 *   - Sleep is tick-based (`SchedSleepTicks`, woken by the timer IRQ).
 *     Event-driven blocking goes through `WaitQueue` / `Mutex`.
 *   - Not SMP. g_current_task is global; spinlocks come with APs.
 *   - Preemption only at IRQ boundaries (the timer). Kernel code cannot
 *     be preempted in the middle of a non-IRQ critical section.
 *
 * Context: kernel. Init runs once, after TimerInit. After Init, any
 * kernel subsystem can SchedCreate a worker thread.
 */

namespace duetos::sched
{

using TaskEntry = void (*)(void* arg);

enum class TaskState : u8
{
    Ready,    // on the runqueue, waiting for a slot
    Running,  // currently on a CPU
    Sleeping, // on the sleep queue, woken by the timer tick
    Blocked,  // on a WaitQueue, woken by explicit WaitQueueWake*
    Dead,     // SchedExit called; stack + task struct reclaimable
};

enum class TaskPriority : u8
{
    Normal = 0, // default for everything that does real work
    Idle = 1,   // picked only when no Normal task is Ready — dedicated
                // per-CPU idle tasks live here so they don't round-robin
                // CPU time with actual workloads
};

struct Task;

// Intrusive ownership receipt for kernel objects whose public ABI defines
// abandonment when a user task exits while holding them.  The scheduler owns
// the Task* lifetime and serializes every link mutation under g_sched_lock;
// the embedding object supplies a callback that is invoked only after the
// dead Task has been unlinked and the scheduler lock has been released.
struct AbandonableOwnershipNode
{
    using AbandonCallback = void (*)(AbandonableOwnershipNode* node);

    AbandonableOwnershipNode* prev;
    AbandonableOwnershipNode* next;
    Task* owner;
    AbandonCallback abandon;
};

// Immutable creation receipt.  A Task may run to completion and be reaped as
// soon as publication releases the scheduler lock, so returning Task* from a
// public creation API gives callers a pointer they cannot safely dereference.
struct TaskCreateResult
{
    bool created;
    u64 tid;

    constexpr bool operator==(decltype(nullptr)) const { return !created; }

    constexpr bool operator!=(decltype(nullptr)) const { return created; }
};

/// Bootstrap the scheduler. Wraps the currently-running code (kernel_main)
/// as task 0 — the idle/boot task. Safe to call SchedCreate afterwards.
void SchedInit();

/// Spawn a new kernel thread. Allocates a Task struct and a dedicated
/// kernel stack, primes the stack so the first context switch lands on
/// `entry(arg)`, and enqueues the task at the given priority. The
/// returned receipt contains only the immutable TID captured before
/// publication. Default priority
/// is Normal — real workloads, drivers, reapers, workers. Pass
/// TaskPriority::Idle for per-CPU idle tasks (ones that should only
/// run when no Normal task is Ready).
TaskCreateResult SchedCreate(TaskEntry entry, void* arg, const char* name,
                             TaskPriority priority = TaskPriority::Normal);

/// Spawn a new task bound to a `core::Process`. The process owns the
/// address space; the task holds one reference on the process. The
/// scheduler caches `process->as` on the task so the CR3 flip on
/// context-switch remains a single pointer load — per-task AS
/// lookup never indirects through the Process on the hot path.
///
/// The AS must already have any required user mappings (code, stack)
/// installed via `mm::AddressSpaceMapUserPage` BEFORE calling
/// SchedCreateUser — the task's entry function sees them installed
/// when it calls `arch::EnterUserMode`.
///
/// `entry` runs in ring 0 on a fresh kernel stack (same as
/// SchedCreate); it's expected to set TSS.RSP0 and call
/// arch::EnterUserMode to drop to ring 3.
///
/// On task death, the reaper calls `core::ProcessRelease` on the
/// task's process pointer — the process's destructor then drops
/// the AS reference (tearing it down if the process was the last
/// holder).
TaskCreateResult SchedCreateUser(TaskEntry entry, void* arg, const char* name, core::Process* process);

/// Pre-publication initializer for metadata that must be attached after
/// Task allocation but before the task can become runnable. The callback
/// runs synchronously while the Task is scheduler-private; it must not
/// retain or publish the Task pointer.
using TaskPrepareFn = void (*)(Task* task, void* context);

/// Create a kernel task, invoke `prepare(task, context)` before any
/// registry/runqueue publication, then atomically publish it. Use this
/// for setup that otherwise would race an immediate task exit/reap, such
/// as initial affinity. Ownership and failure semantics match SchedCreate.
TaskCreateResult SchedCreatePrepared(TaskEntry entry, void* arg, const char* name, TaskPrepareFn prepare, void* context,
                                     TaskPriority priority = TaskPriority::Normal);

/// Create a process-bound user task, invoke `prepare(task, context)`
/// while the task is still scheduler-private, then atomically publish
/// it to enumeration and a runqueue. No deferred/untracked Task
/// escapes this call. Ownership and failure semantics match
/// SchedCreateUser.
TaskCreateResult SchedCreateUserPrepared(TaskEntry entry, void* arg, const char* name, core::Process* process,
                                         TaskPrepareFn prepare, void* context);

/// Attach a disjoint, scheduler-owned user-stack reservation while `task`
/// is still private to SchedCreateUserPrepared. `token` must be the live,
/// exact AS reservation for the descriptor's [guard_lo, top) window. The
/// scheduler releases that capability and only its tagged pages when the
/// Task is reaped. Calling this after publication is an invariant violation.
void SchedPrepareOwnedUserStack(Task* task, const core::UserStackRange& stack,
                                const mm::AddressSpaceReservationToken& token);

/// Mark a private (pre-publication) Task to start suspended (`suspend_count = 1`)
/// so PublishCreatedTask parks it on the suspended list until SchedResumeByTid
/// decrements the count to 0. Backs Win32 CreateProcess(CREATE_SUSPENDED).
void SchedPrepareInitialSuspend(Task* task);

/// Return the current Task's mutable stack descriptor and its address
/// space as one coherent snapshot. Returns nullptr (and writes nullptr to
/// `out_as`, when provided) for kernel Tasks and Tasks using borrowed or
/// fixed user stacks. `out_token`, when provided, receives the immutable
/// capability required for exact stack commits. Only the current Task may
/// mutate the returned range.
core::UserStackRange* SchedCurrentUserStack(mm::AddressSpace** out_as, mm::AddressSpaceReservationToken* out_token);

/// Drop and exactly release the current Task's owned stack reservation.
/// Used by guaranteed-single-task exec before replacing every user mapping.
/// No-op for a fixed/borrowed stack. Task context only; may wait for TLB
/// shootdown and must not run under a scheduler or subsystem spinlock.
void SchedDropCurrentOwnedUserStack();

/// Return the current Task's active user TEB virtual address (per-task
/// `user_gs_base_override` if set, else its owning Process's `user_gs_base`),
/// or 0 when the task has no Win32 TEB. If non-null, `out_is_pe32` receives
/// whether the owning process is 32-bit PE32 (FS-based TEB) vs PE32+ (GS-based).
u64 SchedCurrentUserTebVa(bool* out_is_pe32 = nullptr);

/// Accessor for the Task's owning process pointer. nullptr for
/// kernel-only tasks (workers, reaper, idle). Used by syscall
/// handlers via `core::CurrentProcess()` to cap-check.
core::Process* TaskProcess(Task* t);

/// Pin a per-task user GSBASE (T6-01 per-thread TLS). 0 restores
/// the default "use Process::user_gs_base" behaviour. The
/// scheduler writes the resolved value into KERNEL_GS_BASE after
/// every ContextSwitch so the task's return-to-user swapgs loads
/// the correct (per-thread) TEB. Returns false (and stores nothing)
/// for a null task or a GS base at or above 2^47
/// (arch/x86_64/user_gs_base.h).
[[nodiscard]] bool SchedSetUserGsOverride(Task* t, u64 gs_base);

/// User GS base for an EnterUserMode* stub: `gs_base` when below 2^47,
/// else 0 with a once-per-boot WARN and a kUserGsBaseRefused probe.
u64 SchedSanitizeEntryGsBase(u64 gs_base);

/// T6-02 kernel→user SEH delivery recursion guard. Returns true
/// if the kernel may build an EXCEPTION_RECORD/CONTEXT and resume
/// the faulting ring-3 thread at ntdll!KiUserExceptionDispatcher
/// for a fault at `fault_rip`; false once the same instruction has
/// faulted into the dispatcher too many times in a row (caller
/// must fall back to task-kill — the unhandled SEH path has to
/// terminate, never loop). A distinct `fault_rip` resets the
/// counter, so a program that handles faults and continues is
/// never throttled. No-op-false on a null task.
bool SchedSehDeliveryAllowed(Task* t, u64 fault_rip);

/// Return whether a process-backed task with `pid == target_pid` is
/// still registered. This intentionally exposes no borrowed pointer:
/// callers that dereference Process state must use the retained lookup
/// below, while liveness/pidfd probes need only this moment-in-time bool.
bool SchedProcessExists(u64 target_pid);

/// Find a process and take a Process reference while holding the
/// scheduler lock. Use when the caller will access the process after
/// the lookup. Scheduler Process-pointer lookups always return retained
/// references; caller must ProcessRelease the result (prefer ScopedProcessRef).
core::Process* SchedFindProcessByPidRetained(u64 target_pid);

/// Resolve an exact immutable Process incarnation and retain it while holding
/// the scheduler lifetime lock. Both PID and identity must match one
/// scheduler-visible Task's Process. Invalid or missing keys return nullptr;
/// caller must ProcessRelease a non-null result (prefer ScopedProcessRef).
core::Process* SchedFindProcessByKeyRetained(core::ProcessKey target);

/// True iff a task with `target_pid` is currently on the
/// zombies list (TaskState::Dead, awaiting reap). Used by the
/// pidfd EPOLLIN-on-exit path to flip a poll without claiming
/// the process is still scheduling. Walks g_zombies under
/// g_sched_lock.
bool SchedIsPidZombie(u64 target_pid);

/// True iff the process `target_pid` has at least one non-Dead task
/// in ANY state — Running, Ready, Sleeping, OR Blocked. This walks
/// the global all-tasks registry under g_sched_lock, so a
/// daemon blocked in a syscall (e.g. a server in accept()) correctly
/// reads as alive. This is the liveness predicate a supervisor must
/// use to decide whether a service has actually exited — see
/// core/service.cpp.
bool SchedProcessAlive(u64 target_pid);

/// Resolve a live task TID to its owning Process and retain that
/// Process while holding the scheduler lifetime lock. Caller must
/// ProcessRelease the returned pointer. Returns nullptr for missing,
/// dead, or kernel-only tasks.
core::Process* SchedFindProcessByTidRetained(u64 target_tid);

/// Validate an immutable TID for SYS_THREAD_OPEN while holding the
/// scheduler lifetime lock. Finds Blocked tasks through the global
/// all-tasks registry and rejects Dead/kernel-only tasks. No Task*
/// or Process ownership escapes the call.
bool SchedThreadExistsByTid(u64 target_tid);

/// Authorize a TID-scoped operation against an owning process without
/// letting a scheduler-owned Task* escape the lifetime lock. Returns
/// false for missing, dead, or foreign-process tasks.
bool SchedTaskBelongsToProcessByTid(u64 target_tid, const core::Process* process);

/// Apply a Linux scheduling policy (`SCHED_OTHER=0`, `SCHED_FIFO=1`,
/// `SCHED_RR=2`, `SCHED_BATCH=3`, `SCHED_IDLE=5`) onto a live task's real
/// MLFQ scheduler dispatch band under `g_sched_lock`. Returns false if `tid`
/// does not match a live non-Dead task.
bool SchedSetTaskLinuxRtPolicy(u64 tid, u32 linux_policy, i32 rt_priority);

/// cgroup cpu.max enforcement point. Call on the return-to-ring-3 path (task
/// context, may block). If the current process was latched throttled by the
/// tick, sleeps in bounded slices until its cgroup period(s) end. One atomic
/// load for kernel tasks and unthrottled processes.
void SchedCgroupCpuThrottleCheckpoint();

/// True iff the current task has a pending kill/cancellation ticket.
/// Lock-free (single atomic acquire load); safe from any task context.
bool SchedCurrentTaskKillPending();

/// Per-thread Linux blocked signal mask accessors (atomic acquire/release).
u64 SchedLinuxSigBlocked(const Task* task);
void SchedLinuxSigBlockedStore(Task* task, u64 mask);
/// Per-thread clear_child_tid user pointer (set_tid_address,
/// CLONE_CHILD_CLEARTID; 0 = none). Only the owning thread touches it.
u64 SchedLinuxClearChildTid(const Task* task);
void SchedLinuxClearChildTidStore(Task* task, u64 user_ptr);
/// Per-thread saved blocked mask for rt_sigsuspend / ppoll / pselect6 / epoll_pwait.
u64 SchedLinuxSigSavedBlocked(const Task* task);
void SchedLinuxSigSavedBlockedStore(Task* task, u64 mask);
bool SchedLinuxSigSavedActive(const Task* task);
void SchedLinuxSigSavedActiveStore(Task* task, bool active);
/// Linux wants_signal(): `thread_tid != 0` -> that tid if it is a live Task of
/// `process` not blocking `sig_bit`, else 0; `thread_tid == 0` -> any live Task
/// of `process` not blocking `sig_bit`, else 0. Takes `g_sched_lock`: never
/// call while holding `g_sched_lock`, a runqueue lock, or a signal leaf lock.
u64 SchedLinuxSignalTarget(const core::Process* process, u64 sig_bit, u64 thread_tid);

/// True only when the current Task is the sole scheduler-visible member of
/// `process`. Dead-but-not-reaped Tasks deliberately block exec: their owned
/// user-stack reservation may still be awaiting reaper teardown. The reaper
/// takes Process::vm_transaction_lock before unlinking such a Task, so an exec
/// holding that lock cannot observe a false quiescent gap between unlink and
/// exact reservation release.
bool SchedProcessReadyForExec(const core::Process* process);

/// Bounded set of sibling TIDs temporarily suspended during a coherent
/// multi-threaded `fork()` snapshot. Owned on the `DoFork` kernel stack and
/// always paired with `SchedResumeForkSiblings`.
struct ForkSiblingQuiesceSet
{
    static constexpr u32 kMaxSiblings = 32;
    u64 tids[kMaxSiblings]{};
    u32 count = 0;
    bool active = false;
};

enum class ForkQuiesceStatus : u8
{
    Ok = 0,
    InvalidArgument,
    TimedOut,
    TooManySiblings,
    SuspendOverflow,
};

/// [task context] Quiesce every live sibling Task of `process` (all non-Dead
/// tasks belonging to `process` other than `CurrentTask()`) for a coherent
/// point-in-time `fork()` snapshot.
///
/// Preconditions (lock order: `vm_transaction_lock -> as->mutation_lock -> g_sched_lock`):
///   - Caller MUST hold `process->vm_transaction_lock` so `SchedCreateUser`
///     cannot publish a new sibling during quiescence.
///   - Caller MUST hold `process->as->mutation_lock` before suspending siblings
///     so no suspended sibling can remain parked while holding `mutation_lock`.
///
/// Single-threaded processes take the zero-yield fast path (`count == 0`).
/// Multi-threaded processes suspend every live sibling, send resched IPIs to
/// peer CPUs running them, and wait in a bounded yield loop until all recorded
/// siblings are off-CPU (`on_cpu == 0`) or Dead. On timeout or capacity
/// refusal, every suspended sibling is resumed automatically before returning
/// a non-Ok status so callers can fail closed with `-EAGAIN`.
ForkQuiesceStatus SchedQuiesceForkSiblings(const core::Process* process, ForkSiblingQuiesceSet* out_set);

/// Resume every sibling recorded by `SchedQuiesceForkSiblings` and clear `set`.
/// Safe to call on an empty or already-resumed set.
void SchedResumeForkSiblings(ForkSiblingQuiesceSet* set);

/// True iff the task's state is Dead. Used by syscalls that track
/// thread-handle signaling (WaitForSingleObject on a CreateThread
/// handle, WaitForMultipleObjects, GetExitCodeThread) — the
/// scheduler's zombie list is the single source of truth for
/// "this thread has exited." Safe against a null pointer.
bool TaskIsDead(const Task* t);

/// True iff `t` is currently the running task on SOME CPU. Reads
/// the per-task `on_cpu` flag with __ATOMIC_ACQUIRE so a caller
/// reading from a foreign CPU pairs cleanly with the RELEASE-store
/// the context-switch path performs when the flag flips. This is a
/// diagnostic snapshot only; it does not pin the Task lifetime and
/// must not be used as a synchronization or ownership predicate. A
/// null `t` reads false — there is no task to be on-CPU.
bool TaskIsOnCpu(const Task* t);

/// Canonical reasons a kernel subsystem can request task
/// termination via `FlagCurrentForKill(reason)`. The cooperative
/// cancellation boundary logs the stable first reason immediately before
/// SchedExit; Schedule never culls a foreign task or abandons its frames.
/// Extend at the tail — the
/// integer value is a stable handle for logs / future ABI.
enum class KillReason : u8
{
    TickBudget = 1,             // CPU-tick budget exhausted
    SandboxDenialThreshold = 2, // too many cap-denials
    UserKill = 3,               // shell `kill <pid>` / operator-initiated
    FsWriteRateExceeded = 4,    // ransomware-style mass file-write flood
    CanaryFileTouched = 5,      // attempted access to a canary / honey path
    PersistenceDrop = 6,        // wrote to autostart-equivalent path under Deny mode
    ExplicitExit = 7,           // task/process requested its own normal exit
    UserFault = 8,              // unhandled ring-3 CPU exception
    ProtocolViolation = 9,      // malformed ABI state (for example sigreturn)
    JobTermination = 10,        // TerminateJobObject process-wide closure
    // Add new reasons at the end.
};

const char* KillReasonName(KillReason r);

/// Publish termination intent for the current process-backed task. Intent is
/// one atomic none/reason word: the first reason wins, and no scheduler path
/// may turn another task Dead while its kernel stack still owns live frames.
/// Finalization occurs only at an explicit cancellation boundary after every
/// nested deferral guard has unwound. No-op if there is no current
/// process-backed task; every process-null kernel Task is protected.
void FlagCurrentForKill(KillReason reason, u32 exit_code = 1);

/// Request that the current process-backed task exit, then return to the
/// caller. Syscall and trap handlers use this instead of calling SchedExit
/// from beneath live RAII/reference scopes. The outermost cancellation guard
/// performs the non-returning transition after those scopes unwind.
void SchedRequestCurrentExit(KillReason reason, u32 exit_code = 1);

/// Nested task-context cancellation deferral. Construct this before every
/// other dispatcher-local RAII object so its destructor runs last. Kernel-only
/// tasks and disabled guards are inert. A Linux dispatcher nesting the native
/// dispatcher therefore increments the depth twice and only the outer return
/// can finalize a pending request.
class ScopedTaskCancellationDeferral
{
  public:
    explicit ScopedTaskCancellationDeferral(bool enabled = true);
    ~ScopedTaskCancellationDeferral();

    ScopedTaskCancellationDeferral(const ScopedTaskCancellationDeferral&) = delete;
    ScopedTaskCancellationDeferral& operator=(const ScopedTaskCancellationDeferral&) = delete;

  private:
    bool active_;
};

/// Scheduler tick length in nanoseconds (kTickHz = 100). CPU-time
/// accounting (utime/stime, CPU-time clocks and ITIMER_VIRTUAL/PROF) has
/// this granularity.
inline constexpr u64 kSchedTickNs = 10'000'000ULL;

/// RAII scope placed by a syscall dispatcher around its handler switch:
/// while any scope is open on the current process-backed task, timer ticks
/// are charged as system time (Linux stime) instead of user time. Owning
/// task only (never crosses tasks); nests; inert for kernel-only tasks.
/// Without a scope every process tick is user time.
class ScopedSyscallServiceAccounting
{
  public:
    ScopedSyscallServiceAccounting();
    ~ScopedSyscallServiceAccounting();

    ScopedSyscallServiceAccounting(const ScopedSyscallServiceAccounting&) = delete;
    ScopedSyscallServiceAccounting& operator=(const ScopedSyscallServiceAccounting&) = delete;

  private:
    Task* task_;
};

/// RAII scope around a kernel prompt that a task shows for the user and waits
/// on without blocking (security/guard.cpp, PromptUser): the time is the
/// user's, so timer ticks are charged neither to the process's CPU budget nor
/// to its utime / stime or cgroup. The task's own `ticks_run` and time slice go
/// on. Owning task only; nests; inert for kernel-only tasks. Nothing the
/// program chose may run inside it.
class ScopedPromptWait
{
  public:
    ScopedPromptWait();
    ~ScopedPromptWait();

    ScopedPromptWait(const ScopedPromptWait&) = delete;
    ScopedPromptWait& operator=(const ScopedPromptWait&) = delete;

  private:
    Task* task_;
};

/// User / system CPU ticks of the current task (0 for kernel-only tasks).
void SchedCurrentTaskCpuTicks(u64* utime_out, u64* stime_out);

/// Exit-to-user work bits a task's timer tick can set for it (Linux
/// TIF_NOTIFY_RESUME shape). kTaskUserWorkTimers: an interval / POSIX timer
/// of the task's process is due (subsystems/linux/linux_exit_work.h).
inline constexpr u32 kTaskUserWorkTimers = 1u << 0;

/// Atomically take (read and clear) the current task's exit-to-user work
/// bits. 0 before SchedInit or for no current task. Owning task only.
u32 SchedCurrentTaskTakeUserWork();

/// Send a reschedule IPI to every OTHER CPU whose current task belongs to
/// `process`, so a thread running there in ring 3 takes an IRQ and passes
/// its exit-to-user work check now (cross-CPU signal publication). Takes
/// g_sched_lock briefly; call with it NOT held. Any context where
/// WaitQueueWakeAll is legal. No-op before the BSP scheduler is installed.
void SchedKickCpusRunningProcess(const core::Process* process);

/// User / system CPU ticks of live process-backed task `tid`. False when no
/// such live task exists. Takes g_sched_lock.
bool SchedTaskCpuTicksById(u64 target_tid, u64* utime_out, u64* stime_out);

/// Register / unregister a stack-owned intrusive waiter node for an active
/// sibling-thread CPU-clock sleeper so its target's terminal CPU ticks are
/// pinned across exited-task ring wrap without any fixed waiter-count cap.
/// The caller must unregister `waiter` before its storage goes out of scope.
/// Takes g_sched_lock.
void SchedCpuClockWaiterRegister(ExitedTaskCpuWaiter* waiter, u64 target_tid, const core::Process* owner);
void SchedCpuClockWaiterUnregister(ExitedTaskCpuWaiter* waiter);

/// User / system CPU ticks of task `tid` owned by `owner`, preserving final
/// terminal ticks across TaskState::Dead and reaper teardown (via an optional
/// registered `waiter` node or the bounded recent-exit ring recorded under
/// g_sched_lock on exit). Sets `*alive_out` to true iff the task is still
/// live (synchronized via cpu_clock_exited acquire/release). Returns false
/// only if `tid` is unknown / foreign or evicted from the exited ring.
bool SchedTaskCpuTicksForOwner(u64 target_tid, const core::Process* owner, u64* utime_out, u64* stime_out,
                               bool* alive_out, const ExitedTaskCpuWaiter* waiter = nullptr);

/// Consume the one initial cancellation deferral owned by every user Task.
/// All ring-0 -> ring-3 entry stubs call this before disabling interrupts or
/// changing segment/GS state. If termination arrived before first entry, the
/// task exits here only after its bootstrap function copied/freed its argument.
void SchedUserBootstrapComplete();

/// Voluntary yield. Pushes current task to the tail of the runqueue and
/// switches to the head (if any other task is ready).
void SchedYield();

/// Block the current task for at least `ticks` timer ticks (100 Hz clock
/// today). A value of 0 behaves like SchedYield(). Relative durations larger
/// than INT64_MAX are clamped to that signed modular-deadline horizon. A
/// process-backed task with pending cancellation returns without publishing a
/// timer wait so its caller can unwind to the cooperative boundary.
void SchedSleepTicks(u64 ticks);

/// Block the current task until the timer's tick counter reaches
/// `deadline_tick`. If the counter has already passed `deadline_tick`
/// by the time the call runs, behaves like SchedYield(). Useful for
/// periodic tasks that want to fire on a fixed cadence without drift
/// (increment deadline by `period` each iteration instead of
/// sleeping `period` at the end of each loop body). The supplied deadline
/// must be no more than INT64_MAX ticks ahead of the current counter; farther
/// values are indistinguishable from an already-passed deadline.
/// Pending process-backed cancellation likewise returns before sleep
/// publication so the caller can unwind to the cooperative boundary.
void SchedSleepUntil(u64 deadline_tick);

/// Current value of the scheduler's tick counter (also exposed by
/// `arch::TimerTicks()`; this is the scheduler-visible copy, updated
/// inside `OnTimerTick`). Use as the base for building a deadline
/// to pass to `SchedSleepUntil`.
u64 SchedNowTicks();

/// Low-level terminal boundary for a process-null kernel Task or an initial
/// process bootstrap failure after its private arguments have been released.
/// Process-backed syscall, trap, and translated-runtime paths must instead
/// call SchedRequestCurrentExit and return through their cooperative
/// cancellation boundary. Marks the current Task Dead and never returns.
[[noreturn]] void SchedExit();

/// Called from the IRQ dispatcher after EOI if `g_need_resched` is set.
/// Picks the next runnable task; does nothing if there's only one. Safe
/// to call from any kernel context with interrupts disabled.
void Schedule();

/// Flag set by the timer IRQ (or any preemption source) to request that
/// the IRQ dispatcher call Schedule() before iretq.
void SetNeedResched();

/// Last step of every CPU's timer tick: request a scheduler pass if one could
/// change what the CPU runs (sched_load_policy.h, TickWantsPass). Timer IRQ
/// context, no locks; reads peers' queue lengths without one, so an answer can
/// be one tick late.
void SchedTickRequestPass();
bool TakeNeedResched(); // read-and-clear

/// Timer IRQ hook. Called exactly once per timer tick from interrupt
/// context after the global tick counter is incremented.
void OnTimerTick(u64 now_ticks);

/// Per-CPU slice of the scheduler tick, invoked on an AP from the
/// AP-timer IPI handler when the BSP is on the PIT-tick fallback
/// (VirtualBox), where APs receive no timer tick of their own. Charges
/// per-CPU CPU-time accounting (what sysmon reads), enforces the
/// per-process tick budget, and requests preemption. Does NOT touch the
/// BSP-owned once-per-tick work (global timekeeping, sleep-list drain,
/// cyclic timers, RCU, heartbeat, NMI watchdog).
void OnApTimerTick();

/// Pointer to the currently-executing task. Never null after SchedInit.
Task* CurrentTask();

/// True while the current task owns at least one internal (kernel) Mutex.
/// Only the task itself acquires or releases its own mutexes (a hand-off
/// installs ownership on a blocked waiter), so the answer is stable for
/// the caller. False before SchedInit. Any context; no lock taken.
bool CurrentTaskOwnsInternalMutex();

/// Opaque identity of the currently-executing task. Monotonically
/// assigned at SchedCreate and never reused — the boot task is 0, then
/// 1, 2, 3, … in creation order. Used by SYS_GETPID and any future
/// diagnostic that wants to name a task without exposing the Task*
/// itself. Returns ~0 if called before SchedInit.
u64 CurrentTaskId();

/// Attach/detach an abandonable user waitable to the current Task.  Both
/// operations are scheduler transactions; callers never retain or inspect the
/// opaque Task pointer stored in the node.  Track returns false if the node is
/// already owned or there is no current Task.  Untrack returns false unless
/// the current Task is the exact recorded owner.
bool SchedTrackCurrentAbandonableOwnership(AbandonableOwnershipNode* node);
bool SchedUntrackCurrentAbandonableOwnership(AbandonableOwnershipNode* node);

/// Force-abandon every abandonable object currently owned by `task`, detaching
/// the ledger under `g_sched_lock` and running each abandonment callback
/// outside the lock. Returns the number of abandoned objects.
u32 SchedAbandonOwnedByTask(Task* task);

/// Win32 last-error slot for the currently-running task. Windows stores
/// LastError in the TEB, making it thread-local; DuetOS keeps the slot
/// on Task until the full per-thread TEB/TLS model lands. Kernel-only
/// or pre-scheduler callers read as ERROR_SUCCESS and ignore writes.
u32 CurrentTaskWin32LastError();
u32 SetCurrentTaskWin32LastError(u32 err);

/// Per-thread Win32 TLS slot cap. The TEB-equivalent storage is a
/// fixed-size array on each Task; idx must be `< kWin32TlsCap`.
/// The constant has lived only as a magic literal `64` until now
/// — promoting it to a named constant lets the bounds checks AND
/// the storage declaration share one source of truth, so a future
/// resize ripples through both without leaving an OOB hole.
inline constexpr u32 kWin32TlsCap = 64;

/// Win32 TLS slot value (per-thread). The slot ALLOCATION bitmap
/// stays on Process — TlsAlloc returns one shared index. The
/// VALUE per slot is per-thread: TlsSetValue / TlsGetValue read
/// and write the calling Task's `win32_tls_slot_value[idx]`. idx
/// must be < `kWin32TlsCap`; syscall handlers validate public
/// indices before calling these helpers. A defensive OOB helper
/// call reads 0 / drops the write and logs the first occurrence.
/// Kernel-only callers read 0 and ignore writes.
u64 CurrentTaskTlsSlotValue(u32 idx, u64 generation);
void SetCurrentTaskTlsSlotValue(u32 idx, u64 generation, u64 value);

// ---------------------------------------------------------------------------
// Per-task Win32 fiber accessors
// ---------------------------------------------------------------------------

/// Fiber capacity per task (mirrors Task::kFiberCap).
inline constexpr u32 kFiberCap = 8;
/// FLS capacity per fiber (mirrors Process::kWin32FlsCap).
inline constexpr u32 kFlsCap = 32;
/// Sentinel: thread is not a fiber.
inline constexpr u32 kFiberNone = 0xFF;

/// True if the current task has been converted to a fiber.
bool CurrentTaskIsFiber();

/// Active fiber index, or kFiberNone.
u32 CurrentTaskActiveFiber();

/// How many fiber slots are in use on the current task.
u32 CurrentTaskFiberCount();

/// Pointer to the active fiber's FLS value array (32 u64s). nullptr
/// if the current task is not a fiber. Used by FLS syscall handlers.
u64* CurrentTaskActiveFiberFlsValues();
u64* CurrentTaskActiveFiberFlsGenerations();

/// Pointer to the current task's plain-thread FLS fallback arrays (32 u64s),
/// used when the task is not converted to a fiber. Separate from Win32 TLS so
/// FLS callbacks never alias or clobber TlsAlloc/TlsSetValue slots.
u64* CurrentTaskFlsFallbackValues();
u64* CurrentTaskFlsFallbackGenerations();

/// Read/write the current task's active FLS slot (active fiber when converted,
/// else plain-thread fallback) under `g_sched_lock` so concurrent cross-thread
/// `SchedDrainFlsSlotForProcess` cannot race slot reads or writes. Never logs
/// or touches user memory while the lock is held.
u64 CurrentTaskFlsSlotGet(u32 slot, u64 generation);
void CurrentTaskFlsSlotSet(u32 slot, u64 generation, u64 value);

/// Pair returned by scheduler FLS drain helpers for ring-3 callback dispatch.
struct FlsDrainEntry
{
    u64 callback_va;
    u64 value;
};

/// Selectors for `SchedDrainCurrentTaskFls` beyond concrete fiber indices
/// `0 .. kFiberCap-1`.
inline constexpr u32 kFiberDrainActive = 0xFE;
inline constexpr u32 kFiberDrainThread = 0xFF;

/// Atomically drain and zero all non-zero values for FLS `slot` (matching
/// `generation`) across every live Task belonging to `process` (all in-use
/// fibers plus each task's plain-thread fallback slot). Records up to `max_out`
/// `(callback_va, value)` entries when `callback_va != 0 && out != nullptr`.
u32 SchedDrainFlsSlotForProcess(const core::Process* process, u32 slot, u64 generation, u64 callback_va,
                                FlsDrainEntry* out, u32 max_out);

/// Atomically drain and zero all non-zero FLS slots (0..kFlsCap-1) on the
/// selected fiber(s) of the current task (`0..kFiberCap-1`, `kFiberDrainActive`,
/// or `kFiberDrainThread`). Serialized under `g_sched_lock` against concurrent
/// `SchedDrainFlsSlotForProcess` so every non-null value invokes its callback
/// at most once.
u32 SchedDrainCurrentTaskFls(u32 fiber_selector, u32 in_use_mask, const u64 generations[kFlsCap],
                             const u64 callbacks[kFlsCap], FlsDrainEntry* out, u32 max_out);

/// Per-task Win32 alert state (NtAlertThread / NtTestAlert).
/// `SchedTaskSetAlerted` marks the live task identified by `tid` as alerted
/// (returns false if missing or dead). `SchedTaskTestAndClearAlert` consumes
/// and clears the calling task's alert flag, returning its prior value.
bool SchedTaskSetAlerted(u64 tid);
bool SchedTaskTestAndClearAlert();

/// Read/write the FiberData (TEB+0x20) of the active fiber.
u64 CurrentTaskFiberData();

/// Direct access to the fiber context array for the fiber syscall
/// handlers. Returns nullptr if the task has no fiber table (kernel
/// task, pre-convert). The caller must bounds-check index < kFiberCap
/// and verify in_use before touching the returned pointer.
struct FiberContextView
{
    u64 rax, rbx, rcx, rdx, rsi, rdi, rbp;
    u64 r8, r9, r10, r11, r12, r13, r14, r15;
    u64 rip, rsp, rflags;
    u64 fiber_data;
    u64 fls_values[32];
    u64 fls_generation[32];
    u64 stack_base_va;
    u64 stack_pages;
    bool in_use;
};

/// Initialise fiber slot 0 from the current trap frame (ConvertThreadToFiber).
/// Returns the fiber "address" (slot+1) or 0 on failure.
u64 CurrentTaskFiberConvert(u64 fiber_data);

/// Allocate a new fiber slot with a fresh stack. Returns fiber "address"
/// (slot+1) or 0 on failure.
u64 CurrentTaskFiberCreate(u64 start_address, u64 fiber_data, u64 stack_pages, u64 stack_base_va);

/// Save the current fiber's registers from `frame`, load the target
/// fiber's registers into `frame`. Returns true on success.
bool CurrentTaskFiberSwitch(u32 target_slot, arch::TrapFrame* frame);

/// Delete a fiber slot, returning its stack info for unmapping.
/// Returns true on success.
bool CurrentTaskFiberDelete(u32 slot, u64* out_stack_base, u64* out_stack_pages);

/// True if `slot` is the currently active fiber.
bool CurrentTaskFiberIsActive(u32 slot);

/// Revert the current task from a fiber to a plain thread
/// (ConvertFiberToThread). Frees ONLY the active fiber's slot — other
/// CreateFiber'd slots stay valid until DeleteFiber — and sets the task
/// back to kFiberNone so CurrentTaskIsFiber() is false and a later
/// ConvertThreadToFiber succeeds. Returns false if not a fiber.
bool CurrentTaskFiberRevert();

/// Read the task ID of an arbitrary `Task*`. Returns 0 for nullptr.
/// Used by Win32 custom-diagnostics deadlock-detection to record a
/// mutex's owner edge in the wait graph without exposing Task's
/// layout.
u64 TaskId(const Task* t);

/// Read the human-readable name of an arbitrary `Task*`. Returns
/// `"<null>"` for nullptr and `"<noname>"` for a task whose name
/// pointer was never set. The returned C-string is owned by the
/// task and remains valid for the task's lifetime — it points
/// into the same `name` field the scheduler logs print. Used by
/// the crash-dump path to label the current task on a panic.
const char* TaskName(const Task* t);

/// Hard CPU affinity: `mask` bit (1u << cpu_id) set => the task
/// may run on that CPU. The mask is intersected with the online
/// CPU set; if the result selects no online CPU the call fails
/// (returns false) and the task's affinity is unchanged. Returns
/// false on a null task. An all-online mask is stored as the
/// "unrestricted" sentinel so the scheduler's fast paths stay
/// byte-for-byte identical to the pre-affinity behavior.
///
/// This is a HARD pin, enforced at every placement decision:
/// wake-side routing, work-stealing, the periodic balancer, and a
/// backstop in the dispatch path all refuse to run the task on a
/// CPU outside the mask. A task that is already running when its
/// mask narrows finishes its current slice and migrates at its
/// next reschedule (no cross-CPU preemption kick in v0).
///
/// Threading: takes the scheduler's main spinlock for the mask
/// store + routing-hint fixup, identical to how `Schedule()` /
/// wake-side code mutates task fields. The caller must already own
/// the Task lifetime (current task or a newly created task that
/// cannot exit); by-ID callers must use SchedSetAffinityMaskByTid.
bool SchedSetAffinityMask(Task* t, u32 mask);

/// Back-compat single-CPU pin — equivalent to
/// `SchedSetAffinityMask(t, 1u << cpu_id)`. Returns false if `t`
/// is null or `cpu_id` is out of range / not online.
bool SchedSetAffinity(Task* t, u32 cpu_id);

/// Current effective affinity mask for `t`. The internal
/// "unrestricted" sentinel is expanded to the concrete online-CPU
/// set so callers see real CPU bits. Returns 0 for a null task.
u32 SchedGetAffinityMask(Task* t);

/// Result for scheduler-owned affinity operations that resolve an
/// immutable TID and consume the Task entirely under g_sched_lock.
/// No borrowed Task pointer escapes to a caller that can race reaping.
enum class AffinityResult : u8
{
    Success,
    NotFound,
    AlreadyDead,
    InvalidMask,
};

/// CPU the task was last placed on or ran on, ~0 if there is no such live task.
/// A snapshot: the task may move as soon as this returns.
u32 SchedLastCpuByTid(u64 target_tid);

/// Set/get affinity by immutable TID while holding the scheduler lifetime
/// lock across lookup and Task access. The setter intersects `mask` with
/// online CPUs and returns InvalidMask if the effective set is empty. The
/// getter requires a non-null output pointer. Missing/unlinked tasks return
/// NotFound; a task observed in its pre-reap Dead state returns AlreadyDead.
AffinityResult SchedSetAffinityMaskByTid(u64 target_tid, u32 mask);
AffinityResult SchedSetAffinityByTid(u64 target_tid, u32 cpu_id);
AffinityResult SchedGetAffinityMaskByTid(u64 target_tid, u32* mask_out);

// ---------------------------------------------------------------------------
// Per-task syscall trail
// ---------------------------------------------------------------------------
//
// A small ring of the most recent SYS_*/Linux/Win32-NT syscalls
// the calling task issued, captured at dispatcher entry/exit.
// Used by the panic dump to answer "what was this task doing
// just before it crashed?" — frame backtraces only tell you the
// kernel call chain at the moment of the fault, not the syscall
// trajectory that led there.
//
// One ring per task. Storage is inline in the Task struct (no
// extra allocation, no per-task pointer chase). Kernel-only
// tasks never push entries because they don't issue syscalls;
// their ring stays all-zeros and the dumper skips them.

enum SyscallAbi : duetos::u8
{
    kSyscallAbiNative = 0, // int 0x80 — kernel/syscall/syscall.cpp
    kSyscallAbiLinux = 1,  // syscall — kernel/subsystems/linux/syscall.cpp
    kSyscallAbiWin32 = 2,  // NT thunks — kernel/subsystems/win32/...
};

inline constexpr duetos::u32 kSyscallTrailSize = 8;

/// Record one syscall event into the calling task's trail ring.
/// Called from each dispatcher just before returning. Cheap (one
/// store per field, one ring index update). Safe from any context
/// the dispatcher itself can run in. No-op when CurrentTask is
/// null (pre-SchedInit) — the dispatch tables are wired through
/// SchedInit so this is a defensive belt.
void SyscallTrailRecord(duetos::u8 abi, duetos::u32 nr, duetos::u64 arg0, duetos::u64 arg1, duetos::u64 arg2,
                        duetos::u64 arg3, duetos::u64 ret);

/// Emit the calling task's syscall trail to serial (newest first).
/// Called from the panic dump path. Skips tasks with empty rings
/// silently — kernel threads have nothing to report and their
/// section header would just be noise.
void DumpCurrentTaskSyscallTrail();

/// Boot-time check: stamp the calling task's trail with a known
/// pattern, verify the ring head + count + ordering, then reset
/// the trail to empty so subsequent crash dumps don't carry
/// synthetic noise. Panics on mismatch. Cheap (a few stores +
/// reads). Called from kernel_main alongside the other diag
/// self-tests when DUETOS_BOOT_SELFTESTS is on.
void SyscallTrailSelfTest();

/// Read the final CPU topology into the sets wake placement works with (threads
/// of one core, clusters, E-cores). Call once, on the boot CPU, right after
/// cpu::TopologyAssignClusters. Takes g_sched_lock. Until then every CPU is
/// treated as a core of its own.
void SchedPlacementInit();

/// Boot-time check: verify the periodic-balance decision function
/// against synthetic per-CPU queue lengths. Saves and restores
/// every CPU's `runq_normal_len` under `g_sched_lock` so concurrent
/// timer-tick balancing on peer CPUs can't observe the synthetic
/// state. On a single-CPU boot the test only covers the limit<=1
/// short-circuit (no peer to migrate from); on SMP boots it
/// exercises the margin threshold and the same-cluster filter.
/// Panics on mismatch; emits one `[sched-loadbalance-selftest] PASS`
/// line on success so CI can grep for it.
void LoadBalanceSelfTest();

/// Boot-time check for the autonomic one-shot rebalance poke
/// (`SchedRequestActiveBalance`). Asserts the force flag is clear
/// initially, that a request arms it, and that the tick-side
/// check-and-clear consumes it exactly once (true one-shot, flag
/// clear again afterwards). Pure flag logic — no lock, no PerCpu
/// state — so it's deterministic on a 1-CPU TCG guest. Panics on
/// mismatch; emits one `[sched-activebalance-selftest] PASS` line on
/// success so CI can grep for it.
void SchedActiveBalanceSelfTest();

/// Decision-function self-test for SMT-aware placement. Verifies
/// the EffectiveLoad sibling penalty, that PickClusterPlacement
/// prefers a fully-idle physical core over an SMT sibling of a
/// busy core, the non-SMT byte-for-byte identity, and the
/// one-primary-per-core_group invariant. Takes g_sched_lock and
/// snapshots/restores every runq length, so peer CPUs never
/// observe the synthetic state. SKIPs on non-SMT guests. Panics
/// on mismatch; emits one `[smt-placement-selftest] PASS` (or
/// `SKIP`) line so CI can grep for it.
void SmtPlacementSelfTest();

/// Self-test for hard CPU affinity. Verifies the mask API
/// (reject-empty / reject-null / single-pin / all-mask collapse /
/// getaffinity round-trip / routing-hint retarget) and that
/// placement honors a narrowed mask (TargetPerCpuFor and
/// PickClusterPlacement never select a forbidden CPU) while an
/// unrestricted task routes byte-for-byte identically to the
/// pre-affinity path. SKIPs on <2-CPU guests. Panics on mismatch;
/// emits one `[affinity-mask-selftest] PASS`/`SKIP` line.
void AffinityMaskSelfTest();

/// Self-test for hybrid (P/E-core) placement bias. Verifies an
/// E-core carries kHybridEcorePenalty while an idle P-core exists
/// and that the penalty lifts once every P-core is busy (no E-core
/// starvation). SKIPs on non-hybrid guests (every guest under
/// QEMU). Panics on mismatch; emits one
/// `[hybrid-placement-selftest] PASS`/`SKIP` line.
void HybridPlacementSelfTest();

/// MLFQ band-ordering + escape-valve acceptance test (T8-01-followon).
/// Structural (not timing-based): exercises the exact pop-path band
/// selector + escape valve Schedule() relies on, on a scratch per-CPU
/// runqueue, so it's deterministic on a 1-CPU TCG guest and free of
/// scheduling races. Proves pops drain bands high->low and that every
/// kLowBandEscapeValve-th pop services the lowest non-empty band.
/// Non-panicking; emits one `[mlfq-preempt-selftest] PASS`/`FAIL` line
/// (+ a kBootSelftestFail probe on failure) so CI can grep for it.
/// Also invokes `MlfqAgingSelfTest()` and `SchedRtOrderSelfTest()` to validate
/// behavioral decay/aging and SCHED_FIFO/SCHED_RR in-band priority ordering.
void MlfqPreemptSelfTest();

/// SCHED_FIFO/SCHED_RR in-band priority ordering, kernel-task precedence (100),
/// PI RT-key inheritance, and per-CPU RT runtime budget acceptance test.
/// Runs on a scratch per-CPU runqueue (deterministic on 1-CPU TCG guests);
/// emits `[sched-rt-order-selftest] PASS (90>50>10 + pi + kernel100 + budget)`
/// or `FAIL` (+ a `kBootSelftestFail` probe on failure).
void SchedRtOrderSelfTest();

/// MLFQ behavioral aging & decay acceptance test (T8-01-followon).
/// Structural (not timing-based): proves both pure `mlfq::MlfqState`
/// transitions (CPU-bound demotion, yield non-boost, interactive block/sleep
/// wake boost, starvation wait-time aging, runtime SetPriorityClass snap)
/// AND scratch-runqueue ordering + aging sweep (`RunqSelectPopBand`,
/// `RunqUnlinkBandHead`, `AgeRunqueueBandsOn`) so a demoted band-2 CPU hog
/// lands in band 3 below a freshly-ready band-2 interactive task and later
/// ages back to band 2 without violating priority-class ceilings.
/// Non-panicking; emits one `[mlfq-aging-selftest] PASS`/`FAIL` line
/// (+ a kBootSelftestFail probe on failure).
void MlfqAgingSelfTest();

/// Bounded Priority Inheritance (PI) acceptance test for `sched::Mutex`.
/// Proves direct low->high owner boosting + Ready runqueue promotion,
/// transitive multi-hop chain propagation (bounded by `pi::kPiMaxChainDepth`
/// with cycle termination), multi-mutex partial/full boost restoration on
/// unlock, timed-out / cancelled waiter boost cleanup, and (when idle/timer
/// are online) live multi-task PI contention hand-off. Non-panicking; emits
/// `[sched-pi-selftest] PASS (boost + runq-promote + chain + release-restore)`
/// or `FAIL` (+ a `kBootSelftestFail` probe on failure).
void SchedPiSelfTest();

/// B2-followup Step 4 per-CPU fastpath and try-steal/balance telemetry.
struct PercpuFastpathStats
{
    bool enabled;
    u8 _pad[7];
    u64 fastpath_switches;           // switches taking 2-deep [g_sched_lock, g_runq_locks[cpu]] handoff
    u64 global_handoff_switches;     // switches taking 1-deep [g_sched_lock] handoff
    u64 two_lock_handoffs;           // total 2-deep ctxsw lock-pass handoffs completed
    u64 try_steal_attempts;          // cross-CPU StealNormalFromPeer try-lock attempts
    u64 try_steal_successes;         // cross-CPU steals that lifted a victim task
    u64 try_steal_contended_skips;   // cross-CPU steals skipped on contended/self-held peer lock
    u64 try_balance_attempts;        // cross-CPU BalancePullOnce try-lock attempts
    u64 try_balance_successes;       // cross-CPU balances that migrated a victim task
    u64 try_balance_contended_skips; // cross-CPU balances skipped on contended/self-held peer lock
};

/// Enable or disable the B2 Step 4 per-CPU 2-deep local fastpath gate.
/// Blocking WaitQueue/Sleep/Exit paths and S3 AP parking always retain the
/// global `g_sched_lock` handoff regardless of this setting.
void SchedSetPercpuFastpath(bool enabled);

/// Read a lock-free snapshot of B2 Step 4 fastpath and try-steal/balance metrics.
PercpuFastpathStats SchedPercpuFastpathStats();

/// Boot self-test for B2-followup Steps 3b & 4 (SMP lock-splitting policy,
/// 2-deep ctxsw lock-pass LIFO stack, dynamic fresh-task lockdep seeding,
/// `SpinLockTryGuard` peer steal/balance discipline, and per-CPU fastpath gate).
/// Non-panicking; emits `[sched-b2-steps3b4-selftest] PASS` or `FAIL`
/// (+ a `kBootSelftestFail` probe on failure).
void SchedB2Steps3b4SelfTest();

/// Boot self-test for Wave 22 deferred-zombie reaper race hardening.
/// Validates `b2::EvaluateDyingSlotPublish` / `EvaluateDyingSlotDrain` /
/// `CtxswZombieHandoffCheck` invariants and spawns concurrent churn tasks
/// (`SchedCreate` + wake/yield/sleep/exit across both trampoline return and
/// direct `SchedExit`) to stress `SchedExitTerminal` ->
/// `SchedFinishTaskSwitch` -> `ReaperMain` under SMP. Requires idle + reaper
/// online (`Phase::Sched`). Non-panicking; emits a single-line
/// `[sched-reaper-race-selftest] PASS (...)` or `FAIL` (+ a
/// `kBootSelftestFail` probe with value `0x2201u`).
void SchedReaperRaceSelfTest();

/// Boot self-test for OnApTimerTick. Runs the per-CPU tick with
/// interrupts off and asserts the per-CPU + global tick counters
/// advanced by one and that a reschedule was requested. Non-panicking;
/// emits one `[sched-aptick-selftest] PASS`/`FAIL`/`SKIP` line so CI can
/// grep for it. The cross-CPU IPI delivery path is confirmed on a live
/// VirtualBox boot.
void SchedApTickSelfTest();

/// Boot self-test: active balancing on the application processors, with real
/// tasks. Passes when every online CPU ran a periodic pass within 40 ticks, a
/// forced request was consumed by every CPU, and a busy AP pulled a task from a
/// busier peer. Sleeps; needs SMP online (Phase::Userland). Non-panicking;
/// emits one `[sched-apbalance-selftest] PASS`/`FAIL`/`SKIP` line.
void SchedApBalanceSelfTest();

/// Which CPUs could take a wake right now, bit N = CPU N, read in one step under
/// g_sched_lock. `*marked` is the set wake placement uses. `*halted` is worked
/// out afresh from what each CPU runs and has queued, to check the first
/// against. A CPU whose queued task was just stolen is halted but not marked
/// until its next scheduler pass. Diagnostic; both pointers must be non-null.
void SchedIdleCpuSnapshot(u32* marked, u32* halted);

/// Boot self-test: a task woken by a busy CPU goes to an idle one instead of
/// waiting behind the waker. Same context and verdict rules as above;
/// `[sched-wakeidle-selftest]`, SKIPs below 3 CPUs.
void SchedWakeIdleSelfTest();

/// Boot self-test: the timer tick does not enter the scheduler while one task
/// has a CPU to itself, and still shares the CPU evenly between two.
/// Same context and verdict rules; `[sched-tickpass-selftest]`.
void SchedTickPassSelfTest();

/// Boot self-test: a task that polls with SchedYield on an idle machine rests
/// between two looks instead of hopping to another idle CPU and running on.
/// Same context and verdict rules; `[sched-yieldrest-selftest]`, SKIPs below
/// 3 CPUs.
void SchedYieldRestSelfTest();

/// Verifies the MWAIT-idle feature gate: the cached MONITOR
/// feature bit must agree with a fresh CPUID.1:ECX[3], and
/// CpuInfo must be initialised. Emits one
/// `[idle-power-selftest] PASS (mwait|hlt-fallback)` line
/// reporting the idle path actually selected. PASSes on every
/// guest (no SKIP); panics on a feature-gate mismatch.
void IdlePowerSelfTest();

/// Top (high address) of the current task's kernel stack. Returns 0 for
/// the boot task (it never had a scheduler-managed kernel stack — it
/// runs on the boot.S stack, which is irrelevant for ring-3 RSP0
/// purposes). Migration-safe read of the caller's own value. Ring-3 entry
/// paths publish it with SchedPublishCurrentKernelStackTop instead.
u64 SchedCurrentKernelStackTop();

/// NMI-safe snapshot of the task this CPU is running, for the PMU
/// sampler (arch/x86_64/nmi_watchdog.cpp). Writes the task's kernel
/// stack [*stack_lo, *stack_hi) (both 0 for a task with no
/// scheduler-managed stack, e.g. the boot task) and its owning
/// process's pid (*pid = 0 for a kernel-only task). Plain loads only:
/// no lock, no CurrentCpuPinned bookkeeping, no logging, so it may run
/// from an NMI that interrupted any kernel code. The fields it reads are
/// fixed at task creation, and a running task's stack and Process stay
/// alive until the reaper runs after the task stops running. Returns
/// false (outputs zeroed) before PerCpuInitBsp or with no current task.
bool SchedNmiCurrentTaskSample(u64* stack_lo, u64* stack_hi, u64* pid);

/// Ring-3 entry preamble: write the current task's kernel-stack top into
/// THIS CPU's TSS.RSP0 and PerCpu::kernel_rsp, with IRQs masked from the
/// task read through both stores, and return it (0 = no scheduler stack,
/// nothing written). Unpinned, a preempt + steal inside the sequence
/// stored the top into the CPU the task had left, while another task ran
/// there, and that task's next syscall or user trap landed on a foreign
/// kernel stack. After the pin is dropped a migration is harmless: every
/// switch-in republishes both slots for the incoming task.
u64 SchedPublishCurrentKernelStackTop();

/*
 * Per-task user-VM bookkeeping has moved into `mm::AddressSpace`.
 *
 * Rationale: with per-process page tables, the unit that owns user
 * pages is the address space, not the task. Multiple tasks of the
 * same process (future thread support) share an AS and therefore
 * share its mappings; freeing user pages only when the LAST task
 * dies is the only correct semantics. The reaper now releases the
 * AS reference on task death; the AS itself is responsible for
 * walking its region table and returning frames at refcount-zero.
 *
 * Code that used to call `sched::RegisterUserVmRegion(virt, frame)`
 * after a `mm::MapPage` should now call
 * `mm::AddressSpaceMapUserPage(as, virt, frame, flags)` — one call
 * that both installs the mapping AND records ownership.
 */

/// Diagnostics — cheap snapshots.
struct SchedStats
{
    u64 context_switches; // lifetime
    u64 tasks_live;       // current length of the runqueue + running task
    u64 tasks_sleeping;   // current number of sleeping tasks
    u64 tasks_blocked;    // current number of tasks on wait queues
    u64 tasks_created;    // lifetime
    u64 tasks_exited;     // lifetime (Dead count)
    u64 tasks_reaped;     // lifetime (Task structs + stacks KFree'd by reaper)
    u64 total_ticks;      // lifetime — number of timer ticks since boot
    u64 idle_ticks;       // lifetime — ticks spent in the idle task (both BSP and AP)
};
SchedStats SchedStatsRead();

/// Per-second scheduler/UI sample ring. Owned by the scheduler so every
/// visual surface renders the same CPU/load answer instead of inventing
/// local deltas from lifetime counters. Samples are oldest -> newest in
/// the snapshot; `count` can be smaller than the ring size early in boot.
inline constexpr u32 kSchedStatsSampleRingSize = 52;

struct SchedStatsSample
{
    u64 tick;             // scheduler tick when the sample was recorded
    u64 context_switches; // lifetime, for the kernel gadget row
    u16 tasks_live;
    u16 tasks_sleeping;
    u16 tasks_blocked;
    u16 native_processes;
    u16 win32_processes;
    u16 linux_processes;
    u8 cpu_busy_pct; // 0..99, one-second delta where possible
    bool valid;
};

struct SchedStatsSampleSnapshot
{
    SchedStatsSample samples[kSchedStatsSampleRingSize];
    u32 count;
};

/// Copy the scheduler's shared sample ring into `out`. Null-safe.
/// The read may append one fresh sample if at least one second elapsed
/// since the previous sample. It does not acquire `g_sched_lock` or
/// walk the task registry, so compositor paint can consume it without
/// creating a compositor -> scheduler lock-order edge.
void SchedStatsSampleSnapshotRead(SchedStatsSampleSnapshot* out);

/// Copy the newest sample into `out`. Returns false before the first
/// sample exists or when `out` is null.
bool SchedStatsLatestSample(SchedStatsSample* out);

/// Per-CPU tick accounting for `cpu_id`. Writes the CPU's lifetime
/// timer-tick count into `*total_ticks` and the subset spent in the
/// idle task into `*idle_ticks`. Returns true on success.
///
/// Returns false (and leaves the out-pointers unchanged) when:
///   - cpu_id >= arch::SmpCpuIdLimit() (out of range)
///   - the PerCpu slot for that cpu_id is null (AP slot never bound)
///
/// The counters are incremented by `OnTimerTick` on the owning CPU
/// with no locking (each CPU only ever writes its own slot). Readers
/// on other CPUs may see a one-tick-stale value — acceptable for a
/// monitor that samples at 1 Hz. There is no cross-CPU fence; callers
/// that need a stricter consistency model must arrange their own
/// synchronisation (none of DuetOS's current callers need this).
///
/// Reuse the online CPU count from `arch::SmpCpuIdLimit()` — iterate
/// cpu_id from 0 to SmpCpuIdLimit()-1, skipping entries where this
/// returns false, to build a per-core display.
bool SchedStatsReadCpu(u32 cpu_id, u64* total_ticks, u64* idle_ticks);

/// Copy CPU `cpu_id`'s lifetime scheduler event counts into `*out`. Same
/// return value and staleness rules as SchedStatsReadCpu: false (and `*out`
/// untouched) for an unknown CPU, no lock, a peer's count may be one behind.
bool SchedCpuCountersRead(u32 cpu_id, cpu::SchedCpuCounters* out);

/// Runtime power/performance bias for the scheduler. A hint, not a
/// correctness input: it only scales how often the *active* load
/// balancer fires (PowerSave balances less aggressively → fewer
/// cross-CPU spinlock walks, task migrations, and wakeup IPIs on a
/// lightly-loaded box). The core schedule path is unaffected;
/// under-balancing only costs some load-distribution optimality,
/// never correctness. Set from task context (the env autonomic
/// engine on a power-policy transition); read on every timer tick.
enum class PowerBias : u8
{
    Performance = 0, // balance every kBalancePeriodTicks (default)
    Balanced,        // same cadence as Performance for now
    PowerSave,       // balance kPowerSaveBalanceFactor× less often
};

/// Apply a new bias. Idempotent; logs only on an actual change.
void SchedSetPowerBias(PowerBias b);

/// Current bias (cheap byte read; no lock).
PowerBias SchedPowerBias();

/// Effective active-balancer period in ticks for the current bias.
/// Exposed for the scheduler self-test and the `sched` shell line.
u64 SchedBalancePeriodTicks();

const char* SchedPowerBiasName(PowerBias b);

/// Autonomic one-shot rebalance poke (slice-4 actuator). Forces the
/// periodic active load-balancer to run ONE balance pass on the next
/// timer tick, regardless of the normal per-bias period counter —
/// instead of waiting up to `SchedBalancePeriodTicks()` ticks for the
/// next scheduled pass. The env autonomic engine calls this from task
/// context when it decides the box needs an immediate cross-CPU
/// rebalance (e.g. on CPU saturation). Idempotent: calling it twice
/// before the tick consumes it still yields exactly one forced pass.
/// Only changes WHEN a pass runs — the placement/affinity logic is
/// unchanged, and the normal periodic cadence is unaffected (a forced
/// pass is purely additive). Cheap and lock-free (one relaxed atomic
/// store); safe from any task context.
void SchedRequestActiveBalance();

/// CPUs that still owe the pass asked for by SchedRequestActiveBalance (bit N =
/// CPU N). Diagnostics only.
u32 SchedActiveBalancePending();

// `SchedTaskInfo::abi` values. A u8 rather than an enum class so the
// struct's layout stays a plain POD snapshot (it is memcpy'd into
// display rows by every consumer).
inline constexpr u8 kTaskAbiNone = 0;    // kernel-only task — no user image
inline constexpr u8 kTaskAbiNative = 1;  // native DuetOS ELF
inline constexpr u8 kTaskAbiWin32Pe = 2; // Win32 PE loaded by SpawnPeFile
inline constexpr u8 kTaskAbiLinux = 3;   // Linux ELF on the Linux syscall path

// Read-only view of one task for ps-style enumeration. Fields
// are snapshots copied at the moment SchedEnumerate visits the
// task; no pointer-chasing across the boundary so callbacks can
// safely write to the console / framebuffer.
struct SchedTaskInfo
{
    u64 id;
    const char* name; // borrowed; points into the task's stable name field
    u64 wake_tick;    // valid for Sleeping / timed-Blocked, else 0
    u64 stack_size;
    // Cumulative tick-count this task has consumed on-CPU since
    // creation. Divide by `SchedTotalTicks()` for a since-boot
    // CPU-%; a `top`-style periodic delta is built by the shell.
    u64 ticks_run;
    // Times this task was woken from a sleep or a wait since creation
    // (timer expiry, explicit wake or cancellation). The heartbeat turns
    // two snapshots into the per-task idle wake-up rate.
    u64 wakeups;
    // Owning process's pid, or 0 if this is a kernel-only task
    // (the boot task, idle, workers, the keyboard reader, etc.).
    // Lets `dbg ps` walk SchedEnumerate + dedupe by pid instead of
    // sweeping PID space — much cheaper, and finds processes whose
    // pids fall outside any pre-baked iteration bound.
    u64 owner_pid;
    u8 state;         // TaskState cast to u8 (Ready/Running/Sleeping/Blocked/Dead)
    u8 priority;      // TaskPriority cast to u8
    bool is_running;  // true if this is the currently-scheduled task
    bool has_process; // true if owner_pid is meaningful (vs. kernel-only)
    // Which user ABI the owning process's image was loaded under —
    // one of the kTaskAbi* constants below. Read straight off the
    // Process (`pe_image_base` for the Win32 PE loader's recorded
    // main-image base, `abi_flavor` for the Linux dispatcher), never
    // inferred from the task name. Kernel-only tasks report
    // kTaskAbiNone so a UI can render nothing rather than guess.
    u8 abi;
    u8 _pad[3];
    // Number of 4 KiB user pages currently mapped in the owning
    // process's address space, snapshotted at enumerate time.
    // 0 for kernel-only tasks (no user AS). Multiply by 4 for KiB.
    u32 mapped_pages;
    // Process::desktop_turn of the owner, 0 for kernel-only tasks.
    u64 desktop_turn;
};

/// Enumerate every task in the registry, the currently-running one
/// first. `cb` is invoked once per task with a snapshot. It runs
/// under g_sched_lock, so it must copy and return: no blocking, no
/// re-entry into the scheduler. The shell's `ps`, `top` and `inspect
/// threads` still print from the callback; do not add another.
using SchedEnumCb = void (*)(const SchedTaskInfo& info, void* cookie);
void SchedEnumerate(SchedEnumCb cb, void* cookie);

/// Stop-loop-only, single-attempt task snapshot. Unlike SchedEnumerate this
/// never waits for g_sched_lock and never nests an AddressSpace lock while the
/// scheduler lock is held. The caller must already have completed an SMP GDB
/// rendezvous and must consume borrowed name pointers before releasing it.
/// `total_out` receives the number of rows present even when `capacity` clips
/// the caller-owned output buffer. Busy/Deadlock mean a stopped CPU owns the
/// scheduler lock and the debugger must render "unavailable", not retry.
core::ErrorCode SchedSnapshotTasksStopped(SchedTaskInfo* out, u32 capacity, u32* total_out);

/// Resolve a live process under one non-blocking scheduler-lock attempt for a
/// completed stop session. The returned Process pointer is BORROWED and valid
/// only until the matching SMP stop release. `vm_quiescent_out` says whether
/// the process VM transaction mutex was unowned at the snapshot point; callers
/// must refuse module/custom/VM reads when false rather than trying to lock it.
core::ErrorCode SchedFindProcessByPidStopped(u64 pid, core::Process** process_out, bool* vm_quiescent_out);

/// One row out of `SchedSnapshotBlockedTasks`. Fields are
/// snapshotted under the sched lock at the moment of the walk;
/// no pointers survive into the post-walk window (the name
/// pointer is borrowed and points into the task's `name` field,
/// which lives for the task's lifetime — same contract as
/// `TaskName`).
struct SchedBlockedTaskInfo
{
    u64 id;
    const char* name;
    // Tick at which the task entered TaskState::Blocked. The
    // hung-task detector subtracts this from the current tick
    // to compute "stuck for this long".
    u64 block_start_tick;
};

/// Snapshot every currently-Blocked task into the caller-owned
/// buffer. Returns the count actually written, capped at `cap`.
/// Walks every CPU's runqueue plus the sleep queue under the
/// sched lock (so the wait-queue / timer paths can't splice a
/// list mid-walk) and selects entries with `state == Blocked`
/// and `block_start_tick != 0`. The non-zero `block_start_tick`
/// gate skips tasks that the suspend path forces into
/// `TaskState::Blocked` without putting them on a wait queue
/// — those aren't hung, they're explicitly suspended.
///
/// Designed for the hung-task detector: the caller (the
/// heartbeat thread) walks Blocked tasks under the sched lock,
/// then releases the lock before emitting warnings — warning
/// emission can take klog locks and must not nest under sched.
///
/// `out` must be non-null and `cap` must be > 0 (otherwise
/// returns 0 with no work done).
u64 SchedSnapshotBlockedTasks(SchedBlockedTaskInfo* out, u64 cap);

/// SELFTEST ONLY: rewind the most recently observed `block_start_tick`
/// of every task whose `name` matches `match_name` (exact match, not
/// prefix) so the hung-task detector sees the task as "stuck since
/// `delta_ticks` ago". Returns the number of tasks tweaked. Returns 0
/// (with no side effect) for null `match_name`. Walks every CPU's
/// runqueue plus the sleep queue under the sched lock. Used ONLY by
/// `diag::HungTaskSelfTest` — production code MUST NOT call this.
u64 SchedSelftestRewindBlockStart(const char* match_name, u64 delta_ticks);

/// Opt the currently-running task out of the hung-task detector.
/// Some kernel tasks legitimately sit in `TaskState::Blocked` forever
/// waiting for a wake-up that may never come on this boot:
///
///   - Input pollers (kbd-reader, mouse-reader, xhci-hid-poll) parked
///     on a `KEvent` that only fires on a real keypress / mouse move.
///   - The reaper, parked on a `WaitQueue` that only wakes when a
///     task transitions to `Dead`.
///   - Future device-event listeners (link-up, hotplug, audio jack).
///
/// Without this opt-out, the hung-task detector correctly identifies
/// each as "blocked beyond the 30s threshold" and emits one WARN per
/// minute per task — true but unactionable noise. Tasks set this flag
/// once at entry; the detector's snapshot pass skips them.
///
/// Set-once / clear-never in v0. Safe to call from the task's own
/// entry function under any context (just sets a bool on the Task).
/// No-op if `Current()` is null (pre-Schedule path).
void SchedExemptCurrentFromHungTask();

struct StackHealth
{
    u64 canary_broken;    // # tasks whose stack-bottom sentinel scribbled
    u64 rsp_out_of_range; // # tasks whose saved rsp is outside their stack
};

/// Walk every live task and verify both the 8-byte stack-overflow
/// canary at `stack_base[0..7]` AND the saved rsp against the
/// task's [stack_base, stack_base + stack_size) bounds. Returns
/// a breakdown of findings — a non-zero canary_broken means at
/// least one kernel stack overflowed; a non-zero rsp_out_of_range
/// means a wild store or uninitialized save corrupted a task's
/// control block. The runtime checker calls this every scan so
/// overflow / rsp drift is caught long before the reaper would
/// notice at task exit.
StackHealth SchedCheckTaskStacks();

/// Result of a cross-task kill request.
enum class KillResult : u8
{
    Signaled = 0,    // Task found and flagged for termination
    NotFound = 1,    // No task with that TID
    Protected = 2,   // Task is kernel-owned (process == nullptr)
    AlreadyDead = 3, // Task is in the zombie list
    Blocked = 4,     // Request set; a non-cancellable or malformed blocked wait must unwind later
};
const char* KillResultName(KillResult r);

/// Flag one non-current Task by TID for termination. Process PIDs and
/// Task TIDs are independent monotonic namespaces and are not required
/// to match; use `SchedKillByProcess` to terminate a whole Process. For Running
/// / Ready targets, the kill activates the next time Schedule()
/// runs. For Sleeping targets, the task is lifted off the sleep
/// queue and re-queued Ready so it can observe the request. Suspended
/// targets and result-bearing cancellable waits are detached under the
/// scheduler lock and made runnable. A task parked in an ordinary
/// non-cancellable wait keeps its live kernel call frame queued and returns
/// Blocked; it observes the request after a natural wake and caller unwind.
/// Blocked also covers the defensive malformed state with no owner queue.
KillResult SchedKillByTid(u64 tid, u32 exit_code = 1);

/// Resolve `process_pid` to one scheduler-owned Process identity and signal
/// every published live Task belonging to it, all under g_sched_lock. No
/// Task* or Process* escapes the lock. Returns the count that accepted a new
/// request (including blocked tasks whose cancellation must be deferred until
/// their ordinary wait wakes), or 0 when the process has no eligible live
/// tasks.
u64 SchedKillProcessByPid(u64 process_pid, u32 exit_code = 1);

/// Walk every live task and signal each one whose owning Process
/// matches `target` for termination. Used by NtTerminateProcess
/// on a foreign target to bring the entire process down (every
/// thread in the task group). Returns the count of tasks that
/// accepted a new request — 0 if `target` has no eligible live
/// tasks. The registry is scanned once under g_sched_lock, so there
/// is no thread-count batch cap and no repeat-until-empty livelock.
/// AlreadyDead, already-signalled, and Protected tasks are skipped.
u64 SchedKillByProcess(core::Process* target, u32 exit_code = 1);

/// Linearize exact Job assignment with the scheduler registry. The target
/// must still be Published with at least one non-Dead Task in this lock hold;
/// retained but exited Process headers are rejected and cannot consume slots.
core::JobAssignResult SchedAssignProcessToJob(core::JobKey key, core::ProcessKey owner, core::Process* target);

/// Transition a Job to Terminating and dispatch its exact member set in one
/// all-Task registry pass under g_sched_lock. Process-wide closure and every
/// Task ticket preserve their respective first writers and supplied DWORDs.
core::JobTerminateResult SchedTerminateJob(core::JobKey key, core::ProcessKey owner, u32 exit_code);

/// Count the tasks owned by `process` that have not yet reached
/// TaskState::Dead. Walks the global all-tasks registry under the
/// scheduler lock, so Blocked tasks (absent from run/sleep queues)
/// are included. No Task* escapes.
///
/// The reaper uses this to recognise a process's LAST task exit,
/// which is a strictly earlier event than its last reference drop:
/// a Win32 process handle held on the process keeps its refcount
/// above 0, so ProcessRelease's destroy body can be unreachable
/// while every task is already gone.
u64 SchedCountLiveTasksForProcess(const core::Process* process);

/// Locate the outermost user→kernel TrapFrame on a target task's
/// kernel stack. Returns nullptr when the task has no kernel
/// stack (boot / idle), never entered user mode (cs.rpl != 3),
/// or has a corrupted stack_size. Used by NtGetContextThread /
/// NtSetContextThread to read or rewrite the user RIP / RSP /
/// GP regs that an iretq from this frame will restore.
///
/// Direct callers must own the Task lifetime; the current task is
/// safe. Cross-task callers must use SchedSuspendByTid followed by
/// SchedRead/WriteUserTrapFrameByTid, which keeps lookup, off-CPU
/// validation, and frame access under the scheduler lifetime lock.
arch::TrapFrame* SchedFindUserTrapFrame(Task* t);

/// Result of a cross-task suspend / resume request. NotFound is
/// reserved for caller-side handle resolution failures (the
/// scheduler itself never sees a null target on the success
/// path); the kernel APIs return Signaled for the typical
/// "found, count adjusted" case and AlreadyDead when the target
/// is in the zombie list.
enum class SuspendResult : u8
{
    Signaled = 0,
    NotFound = 1,
    AlreadyDead = 2,
};

/// Increment/decrement a target's NT-style suspend count and return
/// the previous count through `prev_count_out`. Suspend is lazy: a
/// Ready task is parked the next time the scheduler pops it, while a
/// Sleeping/WaitQueue-blocked task is parked by its normal wake path.
/// Resume moves a suspended-list task back to a runqueue when the
/// count reaches zero; a prior count of zero is a successful no-op.
///
/// Both APIs resolve the immutable, non-reused TID and perform the
/// whole operation under g_sched_lock, so a reaped Task* cannot
/// escape the scheduler lifetime boundary.
SuspendResult SchedSuspendByTid(u64 target_tid, u32* prev_count_out);
SuspendResult SchedResumeByTid(u64 target_tid, u32* prev_count_out);

enum class ThreadContextResult : u8
{
    Success = 0,
    NotFound = 1,
    AlreadyDead = 2,
    NotSuspended = 3,
    Running = 4,
    NoUserFrame = 5,
};

/// Snapshot or replace the outermost user TrapFrame of a suspended,
/// off-CPU task. Resolution, quiescence checks, and the copy happen
/// in one scheduler-lock hold; no stack pointer escapes.
ThreadContextResult SchedReadUserTrapFrameByTid(u64 target_tid, arch::TrapFrame* frame_out);
ThreadContextResult SchedWriteUserTrapFrameByTid(u64 target_tid, const arch::TrapFrame* frame);

/// Start the dead-task reaper kernel thread. Run once after SchedInit +
/// the keyboard/driver init pass. The reaper sleeps on a WaitQueue;
/// SchedExit enqueues dead tasks to a zombie list and wakes it. This
/// closes the "Dead tasks leak" note in sched-blocking-primitives-v0.
void SchedStartReaper();

/// Spawn the per-CPU idle task. On the BSP, call once after SchedInit
/// so the runqueue is never empty when the boot task (or any other
/// task) blocks. The idle task loops on IdleEnter() (sched/idle.h),
/// which waits in HLT or MWAIT; its presence on the runqueue means
/// Schedule() always has a fallback to pick. On SMP, each AP's
/// bring-up will call this again with a distinct `name` per CPU.
void SchedStartIdle(const char* name);

/// Bring an Application Processor into the scheduler. Called from
/// `arch::ApEntryFromTrampoline` after the AP has installed GSBASE,
/// loaded its per-AP GDT/TSS/IST, and enabled its LAPIC. Spawns a
/// per-CPU idle task ("idle-apN"), mints a non-runnable boot
/// sentinel as `current_task`, arms this CPU's LAPIC timer, then
/// drops into a sti+hlt idle loop. The first timer IRQ on this CPU
/// triggers Schedule(), which picks a runnable task off this CPU's
/// runqueue (or the idle if no work is queued) and never returns
/// to the caller.
[[noreturn]] void SchedEnterOnAp(u32 cpu_id);

/*
 * Wait queues — event-driven blocking.
 *
 * A task can block on a WaitQueue until another task (or IRQ handler)
 * wakes it. Unlike Sleeping, the wake is not tied to the timer: the
 * waker decides when. Callers of WaitQueueBlock MUST hold interrupts
 * disabled (arch::Cli) to ensure the "check condition, then block"
 * race is closed. The wake side must also run with interrupts off;
 * callers from task context should arch::Cli/Sti themselves.
 *
 * Zero-initialize a WaitQueue to the empty state — no explicit Init
 * function is required.
 */
struct WaitQueue
{
    Task* head;
    Task* tail;
    /// Set by a waiter whose wait is as long as what it waits for (a process
    /// to exit, nothing at all): the hung-task detector skips it.
    bool idle_wait = false;
};

/// Result from a result-bearing cancellable wait-queue operation. The shared
/// enum keeps event, timeout, cancellation, and sequence-race outcomes
/// distinct even though each individual API exposes only its reachable subset.
enum class WaitQueueBlockResult : u8
{
    Woken,
    TimedOut,
    Cancelled,
    SequenceChanged,
};

/// Block the current task on `wq` and schedule. Returns once another task
/// (or IRQ handler) calls WaitQueueWakeOne / WaitQueueWakeAll. Caller
/// must hold interrupts disabled across the enqueue → Schedule pair.
void WaitQueueBlock(WaitQueue* wq);

/// Atomically bridge an external monotonic event predicate to scheduler
/// enqueue. The caller first snapshots `*sequence` while holding the lock that
/// protects its predicate, drops that external lock, then calls this function.
/// We acquire g_sched_lock, re-read the sequence with acquire semantics, and
/// either return false without blocking if it changed or enqueue + hand off
/// under the same uninterrupted scheduler-lock hold. Every producer that
/// changes the sequence must wake this queue after releasing its own lock.
///
/// This API owns interrupt save/restore; callers must not hold a critical
/// section, g_sched_lock, or the external predicate lock. Returns true only
/// after the task actually blocked and was explicitly woken.
bool WaitQueueBlockIfSequenceUnchanged(WaitQueue* wq, const u64* sequence, u64 observed_sequence);

/// Block the current task on `wq` with a tick-based timeout. Returns
/// when either (a) another task or IRQ handler calls
/// WaitQueueWake{One,All}, or (b) `ticks` timer ticks have elapsed.
/// Same interrupt contract as WaitQueueBlock. A `ticks == 0` value
/// behaves like SchedYield — no actual block.
///
/// Return value: true if woken by an explicit wake, false if woken
/// by the timer. Callers that can resynthesise the answer from their
/// guarded condition can ignore it; callers that need to distinguish
/// "I got the event I was waiting for" from "I gave up" (I/O retry
/// paths, driver command-completion waits) use it to branch.
/// Relative durations above INT64_MAX are clamped so signed modular
/// comparison cannot reinterpret them as already expired.
bool WaitQueueBlockTimeout(WaitQueue* wq, u64 ticks);

/// Timed form of WaitQueueBlockIfSequenceUnchanged, for kernel waits that keep
/// a timeout as a backstop (driver command completions). Same contract: the
/// caller snapshots `*sequence` BEFORE its last look at the predicate, and
/// every producer publishes the new sequence before it wakes `wq`, so a wake
/// sent between that look and the enqueue is seen here as SequenceChanged
/// instead of being lost until the timeout. Returns SequenceChanged (never
/// blocked), Woken, or TimedOut (`ticks` elapsed; `ticks == 0` yields once).
/// Not cancellable. Owns interrupt save/restore; callable from task context
/// outside a critical section. Durations above INT64_MAX are clamped.
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeout(WaitQueue* wq, const u64* sequence, u64 observed_sequence,
                                                              u64 ticks);

/// Result-bearing counterparts for user-visible operations that can unwind
/// retained references after cancellation. These APIs own interrupt
/// save/restore and may be called only from ordinary task context outside a
/// critical section. They never finalize the task: Cancelled means the caller
/// must unwind to its outer cancellation boundary.
WaitQueueBlockResult WaitQueueBlockCancellable(WaitQueue* wq);
WaitQueueBlockResult WaitQueueBlockTimeoutCancellable(WaitQueue* wq, u64 ticks);

/// Atomically check cancellation, compare `*sequence` with acquire semantics,
/// and enqueue under one g_sched_lock hold. SequenceChanged means the caller
/// never blocked; Woken means it did enqueue and was later explicitly woken.
/// Every producer must publish the monotonic sequence before waking `wq`.
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedCancellable(WaitQueue* wq, const u64* sequence,
                                                                  u64 observed_sequence);

/// Timed form of the sequence-aware cancellable bridge. Cancellation, the
/// acquire sequence check, zero-timeout decision, and timed wait publication
/// are serialized by one g_sched_lock transaction. Cancelled has priority;
/// SequenceChanged and a zero-tick TimedOut never enqueue. Once enqueued, the
/// result is Woken, TimedOut, or Cancelled. Relative durations above INT64_MAX
/// retain the same clamping semantics as WaitQueueBlockTimeoutCancellable.
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue* wq, const u64* sequence,
                                                                         u64 observed_sequence, u64 ticks);

/// Wake the single longest-waiting task on `wq` (FIFO). No-op on empty
/// queue. Callable from IRQ context; caller holds interrupts disabled.
/// Returns the Task* that was woken, or nullptr if the queue was empty.
Task* WaitQueueWakeOne(WaitQueue* wq);

/// Wake every task on `wq` in FIFO order. Same interrupt contract as
/// WaitQueueWakeOne. Returns the number of tasks woken.
u64 WaitQueueWakeAll(WaitQueue* wq);

/*
 * Mutex — sleeping lock with FIFO fairness.
 *
 * Holds `owner == nullptr` when free. Callers of Lock either claim the
 * lock (fast path) or block on `waiters` until Unlock hands the lock
 * off. There is no spin-then-block hybrid; the expectation is that
 * critical sections are small enough that blocking is cheap compared
 * to contention on a real spinlock.
 *
 * `sync::AdaptiveMutex` is a compatibility facade over this exact primitive;
 * it does not add an adaptive-spin path. Its pre-SchedInit BSP no-op contract
 * belongs to that facade only and is not permission to call sched::Mutex
 * without a current Task.
 *
 * The default Internal ownership class is non-cancellable and cannot be
 * abandoned: task cancellation must unwind normally and release every owned
 * internal mutex before finalization. Only AbandonableUserWaitable instances
 * may use the result-bearing cancellable acquire and MutexAbandon APIs; KMutex
 * is the layer that opts into that user-visible contract.
 *
 * Recursion is NOT supported — the same task locking a mutex it
 * already owns will deadlock. Add an owning-re-entry check if a caller
 * needs that (or, better, refactor so it doesn't).
 */
struct Mutex
{
    Task* owner;
    WaitQueue waiters;
    /// Lockdep class (plan D1-followup). Default 0 = unclassified
    /// (no overhead). Tag with one of the canonical `kLockClass*`
    /// IDs from `sync/lockdep.h` to opt into locking-order
    /// validation against any tagged SpinLock / Mutex this task
    /// already holds.
    ::duetos::sync::LockClass class_id;
    /// Internal mutex ownership must drain naturally before Task teardown.
    /// Abandonable user waitables use a separate per-Task ownership ledger;
    /// that class is initialized explicitly by the KMutex layer.
    enum class OwnershipClass : u8
    {
        Internal = 0,
        AbandonableUserWaitable = 1,
    } ownership_class{OwnershipClass::Internal};
    /// Intrusive singly-linked list of Mutexes currently held by `owner`
    /// (`Task::pi_owned_head`), serialized under `g_sched_lock` so releasing one
    /// mutex recomputes the owner's `pi_boost_band` from any remaining contended
    /// mutexes. Zero-init (`nullptr`) preserves `memset`-zero compatibility.
    Mutex* pi_owned_next{nullptr};
};

enum class MutexAcquireResult : u8
{
    Acquired,
    TimedOut,
    Cancelled,
};

/// Requires an installed, non-Dead current Task; there is no synthetic null
/// owner before SchedInit. Invalid use fails stop before lockdep mutation.
void MutexLock(Mutex* m);
void MutexUnlock(Mutex* m);
/// Non-blocking acquire. Returns true on success, false if already held.
bool MutexTryLock(Mutex* m);
/// Take all `count` mutexes in one scheduler-lock transaction, or none.
/// Never blocks and never leaves a partial set behind, so two callers that
/// want overlapping sets cannot livelock. The entries must be distinct and
/// none may be owned by the caller. O(count) under g_sched_lock.
bool MutexTryLockAll(Mutex* const* mutexes, u32 count);
/// Timed acquire. Identical to MutexLock on the uncontended fast
/// path; on contention, blocks at most `ticks` timer ticks via
/// `WaitQueueBlockTimeout`. Returns true if the lock is held on
/// return (either via the fast path or via MutexUnlock's hand-off
/// wake), false on timeout. `ticks == 0` is "test then drop" — same
/// observable as MutexTryLock plus a yield. Lockdep edges are
/// recorded eagerly (matching MutexLock), but the held-stack push
/// fires only on success — a timed-out acquire never held the lock.
/// Relative durations above INT64_MAX are clamped to the representable
/// signed modular-deadline horizon.
bool MutexLockTimed(Mutex* m, u64 ticks);

/// Result-bearing acquisition used by user-visible abandonable waitables.
/// Cancellation may detach only waits made through these entry points; the
/// ordinary kernel Mutex APIs retain their non-cancellable stack contract.
MutexAcquireResult MutexLockCancellable(Mutex* m);
MutexAcquireResult MutexLockTimedCancellable(Mutex* m, u64 ticks);

/// Relinquish an abandonable mutex whose owner Task is dead and off-CPU.
/// Performs the same FIFO hand-off as MutexUnlock without dereferencing the
/// departed owner or attributing lockdep state to the reaper.  Returns false
/// if the mutex is not an owned abandonable user waitable.
bool MutexAbandon(Mutex* m);

/*
 * Condition variable — drop-mutex-and-block with safe re-acquire.
 *
 * Standard producer/consumer pattern:
 *
 *     MutexLock(&m);
 *     while (!ready) CondvarWait(&cv, &m);
 *     // m is held here; `ready` was true.
 *
 *     // producer:
 *     MutexLock(&m);
 *     ready = true;
 *     CondvarSignal(&cv);
 *     MutexUnlock(&m);
 *
 * `CondvarWait` atomically hands off the mutex (with FIFO fairness
 * identical to MutexUnlock — the longest-waiting lock contender
 * becomes the new owner) AND enqueues the caller on `cv->waiters`.
 * No signal-between-release-and-block race window.
 *
 * Zero-initialise a Condvar to the empty state — no explicit Init
 * is required.
 */
struct Condvar
{
    WaitQueue waiters;
};

/// Drop `m` (with MutexUnlock hand-off semantics), block on `cv`,
/// re-acquire `m` on wake. Caller MUST hold `m` at entry; panics
/// otherwise.  Spurious wakeups are possible under the current
/// wait-queue primitives — always re-check your condition in a
/// `while (!condition) CondvarWait(...)` loop, never a plain `if`.
void CondvarWait(Condvar* cv, Mutex* m);

/// Timed variant — blocks at most `ticks` timer ticks before
/// resuming. Same atomicity contract as CondvarWait (mutex hand-off
/// + self-enqueue under a single sched_lock hold), plus also goes
/// onto the sleep queue. Returns true if woken by an explicit
/// CondvarSignal / CondvarBroadcast, false if woken by timeout.
/// `ticks == 0` is a test-and-drop: same as calling Unlock +
/// Yield + Lock. Re-check your guarded condition after return —
/// a true return doesn't prove the condition still holds by the
/// time you re-acquire `m`.
/// Relative durations above INT64_MAX are clamped to the scheduler's
/// representable deadline horizon.
bool CondvarWaitTimeout(Condvar* cv, Mutex* m, u64 ticks);

/// Result-bearing condvar waits for user-visible operations.
/// The companion mutex `m` is held on every return path.
/// That includes Cancelled and TimedOut, so the caller can unwind guarded
/// state and retained references safely. Woken still requires
/// a guarded-predicate loop/recheck. The untimed variant returns only Woken or
/// Cancelled; the timed variant may also return TimedOut.
WaitQueueBlockResult CondvarWaitCancellable(Condvar* cv, Mutex* m);
WaitQueueBlockResult CondvarWaitTimeoutCancellable(Condvar* cv, Mutex* m, u64 ticks);

/// Wake the single longest-waiting task on `cv`. No-op on empty
/// queue. Typical pattern is to call this WITH the companion mutex
/// held — guarantees the signalled waiter sees whatever state
/// change the signaller made before signalling.
void CondvarSignal(Condvar* cv);

/// Wake every task on `cv`. Returns the number of tasks woken.
u64 CondvarBroadcast(Condvar* cv);

} // namespace duetos::sched
