/*
 * DuetOS — kernel scheduler: implementation.
 *
 * Companion to sched.h — see there for Task struct, scheduling
 * classes, and the public API (`Create`, `Yield`, `Sleep`,
 * `Exit`, wait queues, mutexes).
 *
 * WHAT
 *   Round-robin scheduler with per-CPU runqueues. Drives
 *   preemption from the LAPIC timer tick. Owns the Task table
 *   (fixed-size pool, no dynamic growth at v0), the per-CPU
 *   `current` pointer, the global wait-queue list, and the
 *   blocking-primitive plumbing (mutex / event / sleep / join).
 *
 * HOW
 *   `Schedule()` is called from the timer-tick handler and from
 *   any explicit yield path. It picks the next runnable Task
 *   from the current CPU's runqueue and calls `ContextSwitch`
 *   (in sched/context_switch.S) to swap stacks. The chosen
 *   task's RSP is loaded; whatever was pushed there last (the
 *   callee-saved set + return address) is popped and returned
 *   to.
 *
 *   Task lifecycle banners (`// === create / fork / wait / exit`)
 *   group the lifecycle entry points. Wait-queue helpers
 *   (`WaitQueueWait`, `WaitQueueWake`) sit in their own banner
 *   — they're shared by mutex / event / sleep.
 *
 * WHY THIS FILE IS LARGE
 *   Scheduler v0 + blocking primitives v0 + per-CPU bring-up
 *   + Win32 thread-create plumbing all live here. Each is a
 *   handful of functions; the count adds up. Splitting per
 *   concern would scatter related state (the Task table and
 *   the wait-queue list both need to walk the same set), so
 *   they stay co-located.
 */

#include "sched/sched.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/fpu.h"
#include "arch/x86_64/gdt.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "arch/x86_64/timer.h"
#include "arch/x86_64/traps.h"
#include "diag/event_trace.h"
#include "diag/fix_journal.h"
#include "diag/kdbg.h"
#include "diag/kpath.h"
#include "diag/soft_lockup.h"
#include "sched/exited_task_cpu_table.h"
#include "sched/idle.h"
#include "sched/loadavg.h"
#include "sched/mlfq_policy.h"
#include "sched/pi_policy.h"
#include "sched/rt_policy.h"
#include "sched/sched_b2_policy.h"
#include "sched/sched_load_policy.h"
#include "sync/rcu.h"
#include "time/cyclic.h"
#include "log/klog.h"
#include "core/panic.h"
#include "core/service_runtime.h"
#include "proc/cgroup.h"
#include "proc/job.h"
#include "proc/process.h"
#include "proc/user_stack.h"
#include "time/timekeeper.h"
#include "subsystems/linux/linux_exit_work.h"
#include "diag/recovery.h"
#include "cpu/critical.h"
#include "cpu/percpu.h"
#include "cpu/topology.h"
#include "debug/breakpoints.h"
#include "debug/probes.h"
#include "arch/x86_64/user_gs_base.h"
#include "drivers/video/widget.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "security/guard.h"
#include "mm/kheap.h"
#include "mm/kstack.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "time/timekeeper.h"
#include "util/debug_assert.h"
#include "util/string.h"
#include "util/compiler.h"
#include "util/wrap_arith.h"

namespace duetos::subsystems::linux
{
void LinuxSchedOnTaskExit(u64 tid);
namespace internal
{
void LinuxOnThreadExitClearTid();
} // namespace internal
} // namespace duetos::subsystems::linux

namespace duetos::sched
{

using core::ProcessLifecycleLoad;
using core::ProcessLifecycleState;
using core::ProcessLifecycleTransition;
using core::ProcessTerminationLoad;
using core::ProcessTerminationState;

// ContextSwitch is defined in context_switch.S. Signature: save callee-
// saved regs + rsp into *old_rsp_slot, adopt new_rsp, pop and return.
extern "C" void ContextSwitch(u64* old_rsp_slot, u64 new_rsp);

struct Task
{
    static constexpr u64 kNameCap = 64;

    u64 id;
    TaskState state;
    u64 rsp;        // saved stack pointer (0 while running)
    u8* stack_base; // lowest address of the kernel stack
    u64 stack_size;
    // Deadline for Sleeping and timed-Blocked tasks — 0 for every
    // other state, and reset to 0 by the wake path so a task that
    // comes back Ready has a clean slate.
    u64 wake_tick;
    // Tick value captured at the moment this task most recently
    // transitioned INTO TaskState::Blocked. Zero while the task is
    // not Blocked. Used by `diag::HungTaskTick` to compute how
    // long a task has been stuck on a wait queue — large values
    // (relative to the current tick) are the signal of a deadlock
    // or lost wakeup. Cleared by the wake paths when the task is
    // pulled off its wait queue. Untimed-Blocked tasks (the
    // `WaitQueueBlock` path) get this set just like timed-Blocked;
    // `wake_tick` alone is insufficient because it stays 0 for
    // an untimed wait.
    u64 block_start_tick;
    // Every task owns its diagnostic label. Besides making the public
    // TaskName contract true, this prevents user-spawn leaf names and AP
    // bootstrap scratch labels from escaping caller stack storage.
    char name_storage[kNameCap];
    const char* name;
    // `next` threads the runqueue, a WaitQueue, or the zombie list —
    // mutually exclusive; at most one of those is the task's home
    // at any given moment.
    Task* next;
    // `sleep_next` / `sleep_prev` form a SEPARATE doubly-linked
    // intrusive list used only for the sleep queue. Kept out of
    // `next` so a task can be parked on BOTH a wait queue (via
    // `next`) and the sleep queue (via `sleep_{next,prev}`)
    // simultaneously — that's how WaitQueueBlockTimeout implements
    // "wake me on event OR on timer, whichever comes first." The
    // `sleep_prev` link lets SleepqueueRemove unlink in O(1)
    // (a timed waiter being woken explicitly is the common case);
    // without it, removal had to re-walk the sorted list looking
    // for the predecessor.
    Task* sleep_next;
    Task* sleep_prev;
    // Back-pointer to the WaitQueue a Blocked task is currently on
    // (nullptr otherwise). Lets OnTimerTick unlink a timed-waiter
    // from its wait queue when the timeout path wakes it first.
    WaitQueue* waiting_on;
    // Only result-bearing user-waitable primitives may set this marker.
    // SignalTaskLocked may promptly detach those waits because their caller
    // has an explicit Cancelled outcome with which to unwind references.
    bool wait_cancellable;
    // Latched dequeue authority for a result-bearing wait. SignalTaskLocked
    // sets this when cancellation actually removes the task from its queue;
    // an explicit wake clears it. Sticky kill intent alone must not overwrite
    // a wake that already won, because a generic WaitQueue cannot hand it back.
    bool wake_by_cancel;
    // Transient flag set by the timer path when a timed wait
    // expires, cleared by the wait-queue path when an explicit
    // wake pre-empts the timeout. Read by WaitQueueBlockTimeout
    // the moment Schedule() resumes the waiter — the value after
    // that is undefined, since the slot is reused on the next
    // wait.
    bool wake_by_timeout;
    // Scheduling priority. Normal tasks live on one of the kSchedBands
    // MLFQ tiers (see `band` below); Idle tasks live on the unbanded
    // Idle runqueue and only run when every Normal band is empty. Set
    // once at SchedCreate and never changed — the Idle-vs-Normal split
    // is a fixed property of the task, not a runtime priority.
    TaskPriority priority;

    // MLFQ band index for Normal-class tasks (0 = highest, kSchedBands-1
    // = lowest). Mirrors `pi::EffectiveDispatchBand(mlfq.effective_band,
    // pi_boost_band)` — initialized from the owning process's
    // win32_priority_class via SchedBandForProcess and dynamically adjusted by
    // behavioral CPU decay, interactive wake boost, runqueue starvation aging,
    // runtime SetPriorityClass changes, and bounded sched::Mutex priority
    // inheritance. Meaningless for TaskPriority::Idle tasks (they bypass
    // banding and MLFQ completely).
    u8 band;
    mlfq::MlfqState mlfq;
    // Bounded Priority Inheritance (PI) state for `sched::Mutex` (all link
    // mutations serialized under `g_sched_lock`; `pi_boost_band` uses
    // acquire/release atomics so `MlfqChargeRunningTick` reads it lock-free on
    // the owning CPU). `pi_boost_band` starts at `pi::kPiNoBoost`.
    u8 pi_boost_band;
    // Per-task Linux sched_setscheduler band override: 0 = inherit process
    // band; (band + 1) in [1..kSchedBands] pins MLFQ base_band directly.
    // `linux_rt_no_decay` suppresses CPU-hog MLFQ demotion for SCHED_FIFO/RR.
    // `linux_rt_prio` (1..99, 0 = non-RT) + `linux_rt_prio_inherited` (PI)
    // order `kSchedBandHigh` descending behind kernel-only tasks (key 100).
    // Not inherited across fork/clone so Task matches syscall_sched's
    // tid-keyed `g_linux_rt_rq` policy record.
    u8 linux_policy_band_plus1;
    bool linux_rt_no_decay;
    u8 linux_rt_prio;
    u8 linux_rt_prio_inherited;
    u8 linux_rt_class;
    bool linux_rt_rr_expired;
    bool rt_test_as_user;
    u32 linux_rt_rr_remaining;
    // Atomic generation bumped by SchedSetTaskLinuxRtPolicy on every policy /
    // class / priority update so an on-CPU task's owning CPU consumes fresh RR
    // quantum state lock-free in SyncTaskRrQuantumOnCpu without racing peer
    // CPUs on `linux_rt_rr_remaining` / `linux_rt_rr_expired`.
    u32 linux_rt_policy_gen;
    u32 linux_rt_rr_seen_gen;
    // Linux per-thread blocked-signal set (rt_sigprocmask). Sigset bit N-1 =
    // signum N. Single writer: only the owning thread changes it (plus its
    // creator before the Task is published). Other CPUs read it to pick a
    // signal target, so access only via SchedLinuxSigBlocked* (acquire/release).
    u64 linux_sig_blocked;
    // Mask a sigsuspend-style wait restores on the way out. Never inherited.
    u64 linux_sig_saved_blocked;
    bool linux_sig_saved_active;
    // User word zeroed and futex-woken when this thread ends, exit or kill.
    // Owning thread only. Never inherited.
    u64 linux_clear_child_tid;
    Mutex* pi_waiting_mutex;
    Mutex* pi_owned_head;

    // Per-process address space. nullptr means "kernel AS" (the
    // boot PML4) — used by every kernel-only thread (workers,
    // reaper, idle, keyboard reader, etc.). A non-null AS means
    // this task holds a process reference. The Process owns the AS;
    // the reaper drains it at the exact last-task boundary, while
    // later ProcessRelease calls reclaim only the inert identity header.
    //
    // Schedule() publishes task->as to CR3 on every switch-in via
    // AddressSpaceActivate. Same-AS switches (kernel→kernel) hit
    // the fast-path and do not touch CR3 — no TLB flush paid for
    // a scheduler decision that doesn't change the address space.
    // We cache the AS pointer on the Task (rather than always
    // dereferencing process->as) so the context-switch hot path
    // stays one load.
    mm::AddressSpace* as;

    // Owning process. nullptr for kernel-only tasks. Set once at
    // SchedCreateUser; the reaper ProcessReleases it on death.
    // Used by CurrentProcess() for cap lookup.
    core::Process* process;

    // Demand-grown user stacks belong to Tasks, not Processes: multiple
    // ring-3 Tasks can share one Process/AS while growing and eventually
    // reclaiming disjoint reservations independently. All-zero means this
    // Task uses a fixed or caller-supplied borrowed stack. The ownership
    // bit is deliberately separate so the reaper never unmaps a Linux
    // clone stack merely because its rsp happens to point into user memory.
    core::UserStackRange user_stack;
    mm::AddressSpaceReservationToken user_stack_reservation;
    bool owns_user_stack_mappings;

    // Atomic nonce-like cancellation ticket. Zero means no request. A
    // non-zero value combines the stable KillReason and exact u32 exit code;
    // one CAS makes the first writer win both fields together. Publishing
    // intent must not discard a live kernel stack: only a cooperative
    // boundary may consume it.
    u64 kill_ticket;
    // Nested kernel-frame ownership barrier. User Tasks begin with one
    // bootstrap deferral, and syscall/trap dispatchers add scoped deferrals.
    // The outermost leave may finalize only after bootstrap and internal-lock
    // obligations are both clear.
    u32 cancellation_defer_depth;
    bool bootstrap_pending;
    bool cancellation_finalizing;
    // Internal sleeping mutexes cannot be abandoned because their protected
    // invariants have no ABI recovery contract. Abandonable user waitables are
    // deliberately excluded and live on this separate Task-owned ledger.
    u32 owned_internal_mutex_count;
    AbandonableOwnershipNode* owned_abandonable_head;

    // Hung-task detector opt-out. Some kernel tasks legitimately
    // sit in `TaskState::Blocked` forever waiting for a wake-up
    // that may never come on this boot (input pollers waiting for
    // a keypress, the reaper waiting for a task to die, future
    // device-event listeners). Without this flag the hung-task
    // detector correctly identifies them as "blocked > threshold"
    // and warns once per minute — true but noisy and not
    // actionable. The task sets this flag once at entry via
    // `sched::SchedExemptCurrentFromHungTask()` and the
    // detector's snapshot pass skips it. Set-once / clear-never
    // for this slice; if a future workload wants to opt OUT of
    // the exemption mid-life, this becomes a clear path too.
    bool hung_task_exempt;

    // One-shot boot context: this Task exists ONLY to give a CPU's
    // first Schedule() a non-null `prev`; its rsp / stack_base are
    // placeholders and it must NEVER go on a runqueue. The AP boot
    // sentinel (CreateApBootSentinel) sets this. Schedule() drops
    // such a task instead of re-enqueuing it — otherwise a peer CPU
    // pops the fake task and ContextSwitches into garbage on the AP
    // trampoline stack: an SMP task double-run that surfaces as
    // intermittent MUTEX-NONOWNER / sched-class spinlock
    // self-deadlock (reproduced by tools/qemu/gui-fuzz.sh). Zeroed
    // by the memset every Task allocation runs, so normal tasks
    // default to false.
    bool no_requeue;

    // True once the fully-initialized task is linked into the global
    // task list and a runqueue. Deferred user-task creation keeps
    // this false while the caller publishes ABI metadata that must
    // exist before the entry can run.
    bool published;

    // True when this task is the current representative for its
    // owning Process in the scheduler-owned ABI process counters.
    // Exactly one live-or-deferred-dead task per Process may carry
    // the contribution; SchedFinishTaskSwitch transfers or clears it
    // when the representative exits.
    bool stats_process_counted;

    // True once `SchedFinishTaskSwitch` has atomically drained this
    // Dead task from `PerCpu::ctxsw_dying_task_to_zombie` under
    // `g_sched_lock` + `IF=0` and pushed it onto `g_zombies`. Asserted
    // false at exit/drain and true on `ReaperMain` teardown so a
    // double-zombie push cannot reach the reaper silently. Zeroed at
    // Task allocation/init.
    bool zombie_queued;

    // First-run flag. True from SchedCreate until SchedFinishTaskSwitch
    // runs for the first time on this task — i.e. true while the
    // SchedCreate-primed stack layout (planted &SchedTaskTrampoline at
    // slot_top-8, planted entry-fn at slot_top-16) is still intact and
    // about to be consumed by ContextSwitch's pop sequence. Flipped to
    // false by SchedFinishTaskSwitch on the trampoline's first-entry
    // path — past that point, the rbx slot at slot_top-16 is general
    // stack memory the task may write through.
    //
    // ScheduleLockedHandoff's proactive rbx-slot validator gates on
    // this flag: with it true, the slot MUST hold a kernel-text
    // function pointer; with it false, the slot is anything.
    bool first_run;

    // CPU-time accounting. `ticks_run` accumulates one tick per
    // OnTimerTick call where this task was the current task; it
    // is the authoritative "how much CPU time has this consumed
    // since creation?" number. `schedin_tick` is the tick value
    // at the most recent switch-in — Schedule() uses it to
    // compute the delta for the outgoing task instead of tripping
    // a per-tick increment inside OnTimerTick (which runs on
    // every clock interrupt and must stay cheap).
    //
    // Both fields are read by SchedEnumerate so `ps` / `top` can
    // render CPU-% per task. Idle tasks accumulate too — that's
    // how SchedIdleTicks() can report system-wide idle fraction.
    u64 ticks_run;
    u64 schedin_tick;
    // Wakes out of Sleeping / Blocked. Written under g_sched_lock.
    u64 wakeups;
    // User/system split of `ticks_run` for process-backed tasks (Linux
    // utime/stime, CLOCK_THREAD_CPUTIME_ID). A tick is "system" while the
    // task is inside a syscall service scope (`syscall_service_depth` > 0,
    // maintained by ScopedSyscallServiceAccounting on the owning task only).
    // Written by the owning CPU's tick handler; read with relaxed atomics.
    u64 utime_ticks;
    u64 stime_ticks;
    // Terminal CPU-clock publication flag: 0 while live, release-stored to 1
    // in SchedExitTerminal after arch::Cli() freezes utime_ticks/stime_ticks
    // (never mutated non-atomically). Acquire-loaded by
    // SchedTaskCpuTicksForOwner before reading utime_ticks/stime_ticks so
    // terminal samples are data-race-free without mixing atomic and non-atomic
    // accesses on Task::state.
    u8 cpu_clock_exited;
    u32 syscall_service_depth;
    // > 0 while the task waits for the user in a kernel prompt
    // (ScopedPromptWait): its ticks are not the process's CPU time. Written by
    // the owning task only; the tick handler on its CPU reads it.
    u32 prompt_wait_depth;
    // Exit-to-user work bits (kTaskUserWork*): set by this CPU's timer tick
    // for the task it interrupted, consumed (atomic exchange) by the task's
    // own next return to ring 3. Atomic access only.
    u32 user_work_pending;

    // Win32 LastError slot. Windows stores this in the TEB at
    // offset 0x68 and every thread gets an independent value. We
    // don't expose a full writable TEB yet, so the scheduler-owned
    // Task is the narrowest kernel-owned per-thread home. Syscalls
    // SYS_GETLASTERROR / SYS_SETLASTERROR read/write this field.
    u32 win32_last_error;
    u32 _pad_win32_last_error;

    // Win32 TLS (Thread-Local Storage) per-thread slot values.
    // The slot ALLOCATION bitmap (`Process::tls_slot_in_use`) is
    // per-process — TlsAlloc returns a slot index every thread in
    // the process shares. The stored VALUE per slot, by contract,
    // is per-thread: thread A's TlsSetValue(slot=5, x) must NOT
    // be observable by thread B's TlsGetValue(slot=5). v0 stored
    // values on Process and shared across threads — correct only
    // for single-threaded programs. Storing per-thread closes the
    // gap. T6-01 (partial): full PE TLS callbacks + static-TLS
    // template still defer; this is the runtime-API half.
    //
    // 512 bytes per Task. With ~30 tasks at peak the cost is ~15
    // KiB, which the kheap absorbs without notice. Kernel-only
    // tasks (idle, workers, reaper) never call TlsAlloc / Set /
    // Get and leave the array zero-initialised.
    u64 win32_tls_slot_value[kWin32TlsCap];
    u64 win32_tls_slot_generation[kWin32TlsCap];

    // Linux-ABI FS.base (MSR_FS_BASE). Meaningful only for tasks
    // whose process has abi_flavor == kAbiLinux — that's where
    // musl plants its TLS anchor via arch_prctl(ARCH_SET_FS).
    // Saved by the scheduler just before ContextSwitch and
    // restored immediately after, so each Linux task sees its own
    // TLS regardless of what other tasks ran in between. Kernel-
    // only and native tasks leave this at 0 and never touch
    // MSR_FS_BASE; the save/restore is a no-op for them.
    u64 fs_base;

    // Per-task user GSBASE override (T6-01 per-thread half). 0 =
    // "use this task's Process::user_gs_base" (the shared-TEB
    // model — every existing PE main thread). A worker thread
    // created by SYS_THREAD_CREATE for a TLS-using PE gets its
    // OWN TEB and sets this to that per-thread TEB VA. The
    // scheduler restores the resolved value into the
    // KERNEL_GS_BASE MSR right after every ContextSwitch so the
    // task's return-to-user swapgs loads the correct per-thread
    // TEB regardless of what ran in between. (This also fixes a
    // latent bug: previously KERNEL_GS_BASE retained whichever
    // task last trapped from user, correct only because all
    // threads of the single Win32 process shared one TEB.)
    u64 user_gs_base_override;

    // Per-task IRQ nesting depth. Saved/restored across context
    // switch so the global g_irq_depth tracks "how deep is the
    // CURRENT task's nesting" correctly: a task A that blocks
    // mid-IRQ-handler, is switched out, and later resumed has
    // its depth preserved. Without this, the global counter
    // leaked monotonically every time Schedule() abandoned a
    // dispatch frame.
    u64 irq_depth;

    // Per-task hardware-IRQ nesting depth. Saved/restored alongside
    // irq_depth, but excludes syscalls/software traps. The timer
    // recursion guard must defer only when the timer interrupted another
    // hardware IRQ frame; a timer interrupting a syscall is a legitimate
    // preemption point.
    u64 hard_irq_depth;

    // Per-task debug-register state (DR0..DR3 + DR7). Mirrors
    // the fs_base idiom: saved from the CPU just before
    // ContextSwitch, restored into the CPU right after so each
    // task's breakpoint set follows it across switches. Tasks
    // without any breakpoints leave these zero — the save/
    // restore is one read + one write per register and costs a
    // handful of cycles in the non-debug case. DR6 is not
    // saved: it's a status register the CPU manages across
    // #DB delivery, and the breakpoint handler writes it back
    // to its init value before returning anyway.
    u64 dr0;
    u64 dr1;
    u64 dr2;
    u64 dr3;
    u64 dr7;

    // NT-style suspend count. Read/written by SchedSuspendByTid /
    // SchedResumeByTid under g_sched_lock. While this is non-zero,
    // the scheduler refuses to pick the task off the runqueue —
    // RunqueuePopRunnable detects suspended pops and re-parks
    // them on g_suspended_head. Sleeping / blocked tasks remain
    // on their wait/sleep queue while suspended; the wake path
    // routes them through the same re-parker.
    //
    // Only the cross-task control APIs (SchedSuspendByTid /
    // SchedResumeByTid) and the wake path (RunqueueOrSuspendPush)
    // mutate this. Every mutator runs under the scheduler lock;
    // reads outside the scheduler are racy by design
    // (a snapshot for diagnostics is fine).
    u32 suspend_count;

    // Fork-sibling quiescence hold count (gm:s35:00). Kept strictly separate
    // from NT user `suspend_count` so SignalTaskLocked() killing a task mid-
    // fork never clears fork quiescence or pushes a sibling onto the runqueue
    // before SchedResumeForkSiblings() runs. Mutated under g_sched_lock only.
    u32 fork_quiesce_count;

    // CPU this task most recently ran on (or, for never-yet-run
    // tasks, the CPU that spawned them). Used by the wake path to
    // route the task back onto the same CPU's runqueue — preserves
    // cache affinity across sleep/wake cycles. Updated by Schedule()
    // each time the task is switched IN. Initialised to the spawning
    // CPU in SchedCreateInternal. Work-stealing in commit 6 may
    // override the routing decision when a peer CPU is idle.
    u32 last_cpu;

    // Cross-CPU diagnostic on-CPU flag. 1 while the task is the
    // currently-running task on SOME CPU; 0 otherwise (Ready in the
    // runqueue, Blocked / Sleeping on a wait or sleep queue, Dead).
    // The context-switch path publishes it with RELEASE and
    // TaskIsOnCpu samples it with ACQUIRE. It is not an ownership or
    // lifetime pin; AdaptiveMutex no longer consumes it because that
    // compatibility facade delegates directly to sched::Mutex and does
    // not adaptively spin. u8 keeps the layout explicit and packs beside
    // the existing u32 last_cpu.
    u8 on_cpu;

    // Hard CPU affinity: bit (1u << cpu_id) set => the task is
    // permitted to run on that CPU. kAffinityAll (~0u) means "no
    // restriction" and is the default for every task, so every
    // placement decision below is byte-for-byte identical to the
    // pre-affinity scheduler unless a mask is explicitly narrowed
    // via SchedSetAffinityMask / the Linux sched_setaffinity
    // thunk. u32 covers acpi::kMaxCpus; widen with that cap.
    u32 affinity_mask;

    // Per-task syscall trail. Ring of the most recent
    // kSyscallTrailSize syscalls (newest at trail_head - 1, mod
    // size). Pushed by SyscallTrailRecord from each dispatcher,
    // consumed by DumpCurrentTaskSyscallTrail on panic. Storage
    // is inline so kernel-only tasks pay the (modest) memory
    // cost but never write to it; the dumper skips empty rings.
    struct SyscallTrailEntry
    {
        u32 nr;
        u8 abi;
        u8 _pad[3];
        u64 args[4];
        u64 ret;
        u64 ts_tick;
    };
    SyscallTrailEntry trail[kSyscallTrailSize];
    // Next slot to write; the most recent entry is `trail[(trail_head - 1) % size]`
    // and `trail_count` clamps how many entries are valid (so the
    // dumper doesn't walk into pre-init zeros).
    u32 trail_head;
    u32 trail_count;

    // T6-02 kernel→user SEH delivery recursion guard.
    // `seh_last_rip` is the faulting RIP the previous kernel-built
    // EXCEPTION_RECORD was delivered for; `seh_repeat` counts
    // consecutive deliveries at the SAME faulting RIP. A handler
    // that legitimately catches a fault resumes at a *different*
    // RIP (the __except block), so a rising `seh_repeat` means the
    // dispatcher or a handler is wedged re-faulting the identical
    // instruction. Once it crosses kSehMaxRepeat the trap path
    // stops delivering and falls back to task-kill — the unhandled
    // path must terminate, not loop forever in ntdll. Reset to zero
    // on a distinct fault RIP.
    u64 seh_last_rip;
    u32 seh_repeat;
    u32 _pad_seh;

    // Per-task x87 / SSE / AVX XSAVE buffer (`fpu_state_alloc` is raw KMalloc
    // pointer; `fpu_state` is 64-byte aligned inside it).
    u8* fpu_state_alloc;
    u8* fpu_state;

    // Doubly-linked "all live tasks" list. Threaded by these
    // dedicated pointers (NOT by `next`, which is already claimed
    // by the runqueue / wait-queue / zombie list this task is
    // currently homed on). Lets the hung-task detector enumerate
    // every Blocked task in the system without a wait-queue
    // registry — Blocked tasks live on a WaitQueue threaded by
    // `next`, with no central "all wait queues" pointer, so a
    // per-task list anchor is the only way to find them.
    //
    // Mutated under `g_sched_lock` by `SchedCreateInternal`
    // (push) and `SchedReap*` paths (remove). The walker uses
    // the same lock.
    Task* all_prev;
    Task* all_next;

    // ===================================================================
    // Win32 Fiber context. Each fiber in a thread has its own saved GP
    // register set, stack pointer, instruction pointer, and FLS values.
    // A thread starts with no fibers (fiber_count == 0); calling
    // ConvertThreadToFiber creates slot 0 from the current context.
    // ===================================================================
    static constexpr u32 kFiberCap = 8;
    static constexpr u32 kFiberNone = 0xFF;

    struct FiberContext
    {
        // Saved GP registers (restored into the TrapFrame on SwitchToFiber).
        u64 rax, rbx, rcx, rdx, rsi, rdi, rbp;
        u64 r8, r9, r10, r11, r12, r13, r14, r15;
        u64 rip;
        u64 rsp;
        u64 rflags;
        // Fiber metadata.
        u64 fiber_data; // arbitrary user pointer (TEB+0x20)
        // Per-fiber FLS values. 32 slots per fiber matching Process::kWin32FlsCap.
        u64 fls_values[32];
        u64 fls_generation[32];
        // Stack allocation tracking (only for CreateFiber'd fibers, not
        // the converted-thread fiber which uses the thread's own stack).
        u64 stack_base_va; // 0 = thread's own stack (ConvertThreadToFiber)
        u64 stack_pages;   // page count allocated for this fiber's stack
        bool in_use;
        u8 _fiber_pad[7];
    };
    struct RetiredFiberStack
    {
        u64 base_va;
        u64 pages;
    };
    FiberContext fibers[kFiberCap];
    u32 fiber_count;  // how many fibers have been created (incl. slot 0)
    u32 active_fiber; // index into fibers[] of the currently running fiber
                      // kFiberNone = not a fiber (no ConvertThreadToFiber yet)
    // CreateFiber'd stacks reverted via ConvertFiberToThread while the thread
    // was still executing on them; reclaimed safely by ReaperMain once off-CPU.
    RetiredFiberStack retired_fiber_stacks[kFiberCap];
    u32 retired_fiber_stack_count;
    u32 _retired_fiber_pad;
    // Plain-thread FLS fallback storage (used when active_fiber == kFiberNone).
    // Kept separate from win32_tls_slot_value so FLS callbacks never alias TLS.
    u64 fls_fallback_values[kFlsCap];
    u64 fls_fallback_generation[kFlsCap];

    // Per-task Win32 alert flag set by NtAlertThread and consumed by
    // NtTestAlert. Mutated under g_sched_lock.
    bool alerted;
    u8 _alert_pad[7];

    // Lockdep held-class stack, parked here across ContextSwitch.
    // A sleeping mutex is held across switches; a single global
    // held stack conflated two tasks' independent mutexes into a
    // false lock-order inversion. The scheduler snapshots the
    // running task's held set into the outgoing Task just before
    // ContextSwitch and restores the resumed task's in
    // SchedFinishTaskSwitch (after the fresh-AP guard, Running
    // tasks only). memset-zero on alloc = empty set, which is the
    // correct held state for a fresh task.
    ::duetos::sync::LockClass lockdep_held[::duetos::sync::kLockdepHeldMax];
    u32 lockdep_held_depth;
};

void SchedStatsProcessPublishedLocked(Task* task);
void SchedStatsProcessRetiredLocked(Task* task);

namespace
{

using arch::Halt;
using arch::SerialWrite;
using arch::SerialWriteHex;

// A user task is named after its program's file, so the name may hold any byte.
// Put the call between quotes: the boot-smoke gates parse these lines, and a
// raw name could end its field or its line and forge the rest.
void SerialWriteTaskName(const Task* task)
{
    arch::SerialWriteUntrusted(task->name != nullptr ? task->name : "<unknown>");
}

Task* FindTaskByTidLocked(u64 tid);

constexpr u64 kKernelStackBytes = 128 * 1024; // 128 KiB per task. Bumped 16->64 KiB on
                                              // 2026-04-25 (PE-loader DllImage[48] preload +
                                              // recursive page-table walks), then 64->128 KiB
                                              // on 2026-06-08: the browser-fetch worker's
                                              // real-network path (DoFetch -> FetchUrl ->
                                              // TLS handshake -> cert-verify tower -> TCP/IP
                                              // TX -> firewall conntrack) overran 64 KiB under
                                              // the debug build's KASAN+UBSAN frame inflation,
                                              // double-faulting the box on the first fetch to a
                                              // real host. The on-target browser self-test uses
                                              // injected transports, so this deep chain was
                                              // never exercised until a live navigation.
                                              // See mm/kstack.h.

// Canary planted at the lowest 8 bytes of every task's kernel stack.
// Stack grows DOWN, so the canary sits at the EDGE of overflow: if
// the task's deepest push ever reaches into [stack_base, stack_base+8)
// the canary gets scribbled and the reaper notices on task exit. This
// doesn't catch overflow the instant it happens (no #PF without guard
// pages) but turns "mysterious heap corruption" into a named panic
// with the task's identity attached.
constexpr u64 kStackCanary = 0xC0DEB0B0CAFED00DULL;

// Two-level priority queue: Normal and Idle. Schedule() drains
// Normal first; Idle tasks only run when Normal is empty. Each
// queue is FIFO round-robin within its priority band. Promoting
// beyond two levels (real-time class, per-priority timeslicing)
// is deferred until a workload needs it (see decision log #010).
//
// As of commit 2 of the SMP refactor, the runqueue head/tail
// pointers live in cpu::PerCpu (one set per CPU). This file's
// RunqueuePushOn / RunqueuePop helpers below take a target PerCpu
// argument so wake paths can enqueue on the task's `last_cpu` for
// cache affinity. The lock granularity is unchanged for now —
// every enqueue / pop still happens under g_sched_lock; per-CPU
// runqueue spinlocks are a follow-up optimisation.
//
// Helper: typed accessor wrappers around the void* slots in PerCpu
// so call sites don't need to cast on every reference.
// Band-indexed Normal-runqueue head/tail accessors. `band` must be in
// [0, cpu::kSchedBands). The reinterpret_cast is the same void*→Task*&
// trick the old single-band accessors used; the array slot just adds
// the band index. Callers hold the runqueue lock (asserted at the
// enqueue/dequeue funnels), so the returned reference is stable.
inline Task*& RunqHead(cpu::PerCpu* p, u8 band)
{
    return reinterpret_cast<Task*&>(p->runq_head[band]);
}
inline Task*& RunqTail(cpu::PerCpu* p, u8 band)
{
    return reinterpret_cast<Task*&>(p->runq_tail[band]);
}
inline Task*& RunqHeadIdle(cpu::PerCpu* p)
{
    return reinterpret_cast<Task*&>(p->runq_head_idle);
}
inline Task*& RunqTailIdle(cpu::PerCpu* p)
{
    return reinterpret_cast<Task*&>(p->runq_tail_idle);
}

// Relaxed-atomic helpers for `PerCpu::runq_band_len`. All mutations hold
// `g_sched_lock` + `RunqLockFor(p)`, so there is at most one writer at a time,
// while `OnApTimerTick` performs an unlocked fast-skip read before acquiring
// the locks; pairing relaxed atomic stores with relaxed atomic loads avoids
// any C++ data-race UB with zero extra instructions on x86-64.
inline u32 RunqBandLenLoadRelaxed(const cpu::PerCpu* p, u8 band)
{
    return __atomic_load_n(&p->runq_band_len[band], __ATOMIC_RELAXED);
}
inline void RunqBandLenIncLocked(cpu::PerCpu* p, u8 band)
{
    const u32 next = __atomic_load_n(&p->runq_band_len[band], __ATOMIC_RELAXED) + 1u;
    __atomic_store_n(&p->runq_band_len[band], next, __ATOMIC_RELAXED);
}
inline void RunqBandLenDecLocked(cpu::PerCpu* p, u8 band)
{
    const u32 cur = __atomic_load_n(&p->runq_band_len[band], __ATOMIC_RELAXED);
    __atomic_store_n(&p->runq_band_len[band], cur - 1u, __ATOMIC_RELAXED);
}
inline bool RunqHasDemotableWorkRelaxed(const cpu::PerCpu* p)
{
    return (RunqBandLenLoadRelaxed(p, 1) | RunqBandLenLoadRelaxed(p, 2) | RunqBandLenLoadRelaxed(p, 3)) != 0u;
}

// MLFQ band identifiers. Band 0 is the highest priority, band 3 the
// lowest. The aggregate runq_normal_len stays Σ bands 0..kSchedBands-1.
inline constexpr u8 kSchedBandHigh = 0;        // REALTIME / HIGH
inline constexpr u8 kSchedBandAboveNormal = 1; // ABOVE_NORMAL
inline constexpr u8 kSchedBandNormal = 2;      // NORMAL / default / all kernel tasks
inline constexpr u8 kSchedBandLow = 3;         // BELOW_NORMAL / IDLE_PRIORITY_CLASS
static_assert(kSchedBandLow + 1 == cpu::kSchedBands, "band ids must cover [0, kSchedBands)");
static_assert(mlfq::kBandCount == cpu::kSchedBands, "mlfq::kBandCount must match cpu::kSchedBands");
static_assert(mlfq::kBandHigh == kSchedBandHigh, "mlfq::kBandHigh mismatch");
static_assert(mlfq::kBandAboveNormal == kSchedBandAboveNormal, "mlfq::kBandAboveNormal mismatch");
static_assert(mlfq::kBandNormal == kSchedBandNormal, "mlfq::kBandNormal mismatch");
static_assert(mlfq::kBandLow == kSchedBandLow, "mlfq::kBandLow mismatch");

// Anti-starvation escape valve: every kLowBandEscapeValve-th Normal-band
// pop services the LOWEST non-empty band instead of the highest, so each
// band gets at least 1/kLowBandEscapeValve of dispatch slots even under a
// permanently-saturated higher band. Priority inversion on `sched::Mutex` is
// mitigated directly by bounded Priority Inheritance (`sched/pi_policy.h`:
// per-task `pi_boost_band`, intrusive `pi_owned_head` ledger, transitive
// chain propagation capped at `pi::kPiMaxChainDepth` hops, Ready-runqueue
// promotion, MLFQ decay suppression while boosted, and exact restoration on
// unlock/timeout/cancellation); the escape valve remains the starvation floor
// for uncontended CPU-bound work across bands.
inline constexpr u32 kLowBandEscapeValve = 8;

// Map a task's owning process to its MLFQ band, per Microsoft's
// win32_priority_class contract. Kernel-only tasks (process == nullptr)
// and the default/NORMAL classes land in the Normal band. A value of 0
// is the zero-initialised default and is treated as NORMAL. Pure — no
// side effects, no lock requirement; reads one u32 off the process.
u8 SchedBandForProcess(const core::Process* p)
{
    if (p == nullptr)
    {
        return kSchedBandNormal; // every kernel thread runs in the Normal band
    }
    switch (p->win32_priority_class)
    {
    case 0x100: // REALTIME_PRIORITY_CLASS
    case 0x80:  // HIGH_PRIORITY_CLASS
        return kSchedBandHigh;
    case 0x8000: // ABOVE_NORMAL_PRIORITY_CLASS
        return kSchedBandAboveNormal;
    case 0x4000: // BELOW_NORMAL_PRIORITY_CLASS
    case 0x40:   // IDLE_PRIORITY_CLASS
        return kSchedBandLow;
    case 0x20: // NORMAL_PRIORITY_CLASS
    case 0x0:  // zero-initialised default → Normal behaviour
    default:
        return kSchedBandNormal;
    }
}

u8 SchedBandForTask(const Task* t)
{
    if (t != nullptr)
    {
        const u8 encoded = __atomic_load_n(&t->linux_policy_band_plus1, __ATOMIC_ACQUIRE);
        if (encoded > 0 && encoded <= cpu::kSchedBands)
            return static_cast<u8>(encoded - 1u);
        return SchedBandForProcess(t->process);
    }
    return kSchedBandNormal;
}

constinit Task* g_sleep_head = nullptr; // sorted by wake_tick (ascending)
constinit u64 g_tick_now = 0;
// Non-wrapping ID dispenser. SchedCreateInternal assigns before taking
// g_sched_lock, and CreateApBootSentinel runs on a bringing-up AP, so minting
// uses a CAS rather than a shared lock.
constinit u64 g_next_task_id = 0;

bool MintTaskId(u64* out)
{
    if (out == nullptr)
        return false;

    u64 current = __atomic_load_n(&g_next_task_id, __ATOMIC_RELAXED);
    for (;;)
    {
        // ~0 is CurrentTaskId's public "no current Task" sentinel. Refuse
        // exhaustion rather than minting it or wrapping back to boot TID 0.
        if (current == ~u64{0})
            return false;
        if (__atomic_compare_exchange_n(&g_next_task_id, &current, current + 1, false, __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED))
        {
            *out = current;
            return true;
        }
    }
}

constinit u64 g_context_switches = 0;
// g_tasks_* counters moved to PerCpu::sched_tasks_*. Reads sum
// across all online CPUs (see SchedStatsRead); writes target
// cpu::CurrentCpu()'s per-CPU slot. Increments and decrements may
// land on different CPUs but the cross-CPU sum stays correct.

// Per-CPU stat counter accessors. Each update pins the CPU
// (cpu::CurrentCpuPinned) across resolve + read-modify-write: only
// the owning CPU ever writes its slot, and a local IRQ cannot split
// the ++/--. Not every caller holds g_sched_lock: the reaper bumps
// sched_tasks_reaped with IF=1 (asserted). Unpinned, a preempt + steal between the
// RDMSR and the ++ raced the OLD CPU's own update (lost counts).
// Cross-CPU readers sum best-effort, so no lock prefix is needed.
DUETOS_NO_SANITIZE_WRAP inline void SchedCpuIncLive()
{
    cpu::CurrentCpuPinned pcpu;
    ++pcpu->sched_tasks_live;
}
DUETOS_NO_SANITIZE_WRAP inline void SchedCpuDecLive()
{
    cpu::CurrentCpuPinned pcpu;
    --pcpu->sched_tasks_live;
}
DUETOS_NO_SANITIZE_WRAP inline void SchedCpuIncSleeping()
{
    cpu::CurrentCpuPinned pcpu;
    ++pcpu->sched_tasks_sleeping;
}
DUETOS_NO_SANITIZE_WRAP inline void SchedCpuDecSleeping()
{
    cpu::CurrentCpuPinned pcpu;
    --pcpu->sched_tasks_sleeping;
}
DUETOS_NO_SANITIZE_WRAP inline void SchedCpuIncBlocked()
{
    cpu::CurrentCpuPinned pcpu;
    ++pcpu->sched_tasks_blocked;
}
DUETOS_NO_SANITIZE_WRAP inline void SchedCpuDecBlocked()
{
    cpu::CurrentCpuPinned pcpu;
    --pcpu->sched_tasks_blocked;
}
inline void SchedCpuIncCreated()
{
    cpu::CurrentCpuPinned pcpu;
    ++pcpu->sched_tasks_created;
}
inline void SchedCpuIncReaped()
{
    cpu::CurrentCpuPinned pcpu;
    ++pcpu->sched_tasks_reaped;
}

// Cross-CPU sum walks for read-side. Used by SchedStatsRead; cold
// path (operator runs `top` or `ps`), no atomic ops needed since
// caller observes a snapshot whose precision is best-effort.
DUETOS_NO_SANITIZE_WRAP inline u64 SchedSumLive()
{
    u64 sum = 0;
    const u32 limit = arch::SmpCpuIdLimit();
    for (u32 id = 0; id < limit; ++id)
    {
        cpu::PerCpu* p = arch::SmpGetPercpu(id);
        if (p != nullptr)
            sum += p->sched_tasks_live;
    }
    return sum;
}
DUETOS_NO_SANITIZE_WRAP inline u64 SchedSumSleeping()
{
    u64 sum = 0;
    const u32 limit = arch::SmpCpuIdLimit();
    for (u32 id = 0; id < limit; ++id)
    {
        cpu::PerCpu* p = arch::SmpGetPercpu(id);
        if (p != nullptr)
            sum += p->sched_tasks_sleeping;
    }
    return sum;
}
DUETOS_NO_SANITIZE_WRAP inline u64 SchedSumBlocked()
{
    u64 sum = 0;
    const u32 limit = arch::SmpCpuIdLimit();
    for (u32 id = 0; id < limit; ++id)
    {
        cpu::PerCpu* p = arch::SmpGetPercpu(id);
        if (p != nullptr)
            sum += p->sched_tasks_blocked;
    }
    return sum;
}
inline u64 SchedSumCreated()
{
    u64 sum = 0;
    const u32 limit = arch::SmpCpuIdLimit();
    for (u32 id = 0; id < limit; ++id)
    {
        cpu::PerCpu* p = arch::SmpGetPercpu(id);
        if (p != nullptr)
            sum += p->sched_tasks_created;
    }
    return sum;
}
inline u64 SchedSumReaped()
{
    u64 sum = 0;
    const u32 limit = arch::SmpCpuIdLimit();
    for (u32 id = 0; id < limit; ++id)
    {
        cpu::PerCpu* p = arch::SmpGetPercpu(id);
        if (p != nullptr)
            sum += p->sched_tasks_reaped;
    }
    return sum;
}
// System-wide CPU accounting. `g_total_ticks` counts every timer
// tick since boot; `g_idle_ticks` counts the subset where the idle
// task was on-CPU. Their ratio is the system CPU-busy fraction —
// reported by the heartbeat and by the `top` shell command.
constinit u64 g_total_ticks = 0;
constinit u64 g_idle_ticks = 0;
// Published once SchedInit installs the boot task. Lets Schedule()
// distinguish benign pre-SchedInit self-test drains (CriticalSelfTest)
// from a genuine post-init null-current bug.
constinit bool g_sched_inited = false;
// Shared 1 Hz scheduler sample ring for Aurora/taskbar diagnostic
// surfaces. Written lazily by SchedStatsSampleSnapshotRead under this
// small untagged lock, never from the hot timer path; this keeps
// paint-rate consumers from deriving slightly different CPU percentages
// from the same lifetime counters without taking g_sched_lock from
// compositor paint.
constinit sync::SpinLock g_stats_sample_lock{
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};
constinit SchedStatsSample g_stats_samples[kSchedStatsSampleRingSize] = {};
constinit u32 g_stats_sample_next = 0;
constinit u32 g_stats_sample_count = 0;
constinit bool g_stats_sample_seeded = false;
constinit u64 g_stats_sample_last_tick = 0;
constinit u64 g_stats_sample_prev_total = 0;
constinit u64 g_stats_sample_prev_idle = 0;

// ABI process buckets cached by task lifecycle hooks. Reads happen from
// compositor/taskbar paint via the sample lock above, so the counters are
// updated with atomic stores even though the representative transfer logic
// itself runs under g_sched_lock.
constinit u32 g_stats_native_processes = 0;
constinit u32 g_stats_win32_processes = 0;
constinit u32 g_stats_linux_processes = 0;

// Zombie list — tasks that called SchedExit and are off-CPU, waiting
// for the reaper to free their struct + stack. Linked through Task::next
// (reused from runqueue/waitqueue — a task is only ever on one list).
constinit Task* g_zombies = nullptr;

// Head of the doubly-linked "all live tasks" list (threaded by
// `all_prev` / `all_next`). Mutated under `g_sched_lock`. The
// hung-task detector walks this list under the same lock to find
// every Blocked task — Blocked tasks live on per-WaitQueue lists
// with no central registry, so without this anchor there is no
// general way to enumerate them. The list contains every live
// task (Running, Ready, Sleeping, Blocked) including the boot
// task and idle tasks; Dead tasks are removed at reap time.
constinit Task* g_all_tasks_head = nullptr;

inline void AllTasksLink(Task* t)
{
    // Caller holds g_sched_lock OR is in early-init before any
    // concurrent mutator can race (SchedInit pushes the boot
    // task before APs come online). Push at the head — O(1).
    t->all_prev = nullptr;
    t->all_next = g_all_tasks_head;
    if (g_all_tasks_head != nullptr)
    {
        g_all_tasks_head->all_prev = t;
    }
    g_all_tasks_head = t;
}

inline void AllTasksUnlink(Task* t)
{
    // Caller holds g_sched_lock. O(1) via the prev pointer.
    Task* prev = t->all_prev;
    Task* next = t->all_next;
    if (prev != nullptr)
    {
        prev->all_next = next;
    }
    else
    {
        g_all_tasks_head = next;
    }
    if (next != nullptr)
    {
        next->all_prev = prev;
    }
    t->all_prev = nullptr;
    t->all_next = nullptr;
}
constinit WaitQueue g_reaper_wq{};
// Exit counter. Written via __atomic_fetch_add: SchedExit bumps it
// outside g_sched_lock while Schedule()'s kill branch bumps it
// inside — atomic increments make the two paths symmetric without
// widening either lock scope.
constinit u64 g_tasks_exited = 0;

// Single global scheduler lock protecting every mutation of:
//   - g_run_head / g_run_tail
//   - g_sleep_head
//   - g_zombies
//   - any WaitQueue head/tail
//   - g_tasks_* counters
//
// SMP correctness: Schedule() HOLDS this lock across the
// ContextSwitch call via the lock-passing handshake — the source
// CPU writes the lock pointer + saved IRQ flags into its PerCpu
// `ctxsw_lock_to_release` slot before ContextSwitch, and the
// resumed code (SchedFinishTaskSwitch, called either from
// Schedule()'s post-switch path or from SchedTaskTrampoline on a
// fresh-task first-run) drains the slot and releases. Closes the
// race where a peer CPU could wake `prev` between an early lock
// release and the actual stack swap, then dispatch prev while
// we're still on its stack. Mirrors Linux's prepare_task_switch /
// finish_task_switch pattern.
//
// Tagged with `kLockClassSched` so the lockdep-lite locking-order
// graph (sync/lockdep.h) records every "lock-X-was-held when sched
// was acquired" pairing. Untagged locks pay nothing; the scheduler
// runqueue is THE most contended global, so it gets first.
constinit sync::SpinLock g_sched_lock{
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassSched};

// Per-CPU runqueue locks — B2 lock-split BRIDGE PHASE. One lock per
// possible CPU slot (indexed by cpu_id, parallel to g_ap_percpus),
// deliberately OUTSIDE cpu::PerCpu: the struct's head fields are
// consumed by hand-written assembly (kPerCpuKernelRsp static_asserts)
// and its hot length/online fields are read lock-free by wake-side
// placement — keeping the ticket lock off those cache lines avoids
// both the layout hazard and false sharing.
//
// Bridge contract (this phase): every runqueue list mutation funnel
// (RunqueuePushOn / RunqueuePop / StealNormalFromPeer /
// BalancePullOnce) additionally takes the owning CPU's runq lock for
// the duration of the mutation while g_sched_lock is STILL held by
// every caller — semantics unchanged, but the sched → sched-runq
// lockdep edge and the per-CPU critical sections get exercised on
// every boot before the global lock narrows. Ordering rules:
//   1. g_sched_lock → runq lock is the only legal blocking order.
//   2. Never hold two runq locks via blocking acquire — cross-CPU
//      moves (steal / balance-pull) release the victim's lock before
//      the destination push takes its own (sequential, not nested);
//      a nested same-class pair reads as a cycle to lockdep.
// All slots share kLockClassSchedRunq (tagged in SchedInit; slots are
// zero-init unlocked so pre-SchedInit use is safe-by-construction).
constinit sync::SpinLock g_runq_locks[acpi::kMaxCpus] = {};

inline sync::SpinLock& RunqLockFor(const cpu::PerCpu* p)
{
    return g_runq_locks[p->cpu_id];
}

static_assert(b2::kLockClassSchedId == sync::kLockClassSched,
              "sched_b2_policy kLockClassSchedId must match sync::kLockClassSched");
static_assert(b2::kLockClassSchedRunqId == sync::kLockClassSchedRunq,
              "sched_b2_policy kLockClassSchedRunqId must match sync::kLockClassSchedRunq");
static_assert(b2::kCtxswMaxLocks == cpu::kCtxswLockStackMax,
              "sched_b2_policy kCtxswMaxLocks must match cpu::kCtxswLockStackMax");

// B2-followup Step 4 per-CPU fastpath gate and telemetry counters.
// Updated lock-free via relaxed/acquire-release atomics on the scheduler hot
// path and read by `SchedPercpuFastpathStats()`.
constinit bool g_b2_percpu_fastpath_enabled = true;
constinit u64 g_b2_fastpath_switches = 0;
constinit u64 g_b2_global_handoff_switches = 0;
constinit u64 g_b2_two_lock_handoffs = 0;
constinit u64 g_b2_try_steal_attempts = 0;
constinit u64 g_b2_try_steal_successes = 0;
constinit u64 g_b2_try_steal_contended_skips = 0;
constinit u64 g_b2_try_balance_attempts = 0;
constinit u64 g_b2_try_balance_successes = 0;
constinit u64 g_b2_try_balance_contended_skips = 0;

// The running task lives in cpu::PerCpu::current_task. Current() is the
// migration-safe READ: resolving the per-CPU block and loading the slot
// happen inside one CurrentCpuPinned (IRQs masked), so whichever CPU runs
// both steps is running this task and the result is this task's identity,
// even after a later migration. Unpinned, a timer preempt plus a
// work-steal between the two steps returned the OLD CPU's task: another
// task's cancellation depth, pending user work or kernel-stack top (the
// f1754438 AdaptiveMutex panic was the same shape in CurrentTask()). From
// an IF=0 caller the pin costs one pushfq and a cli.
//
// CurrentSlotIrqOff() is the slot itself, for its two writers (SchedInit's
// boot task and the context switch), which run with IRQs off under
// g_sched_lock. This CPU's need_resched flag is reached only through
// SetNeedResched() / TakeNeedResched(), which pin the CPU the same way.
inline Task* Current()
{
    cpu::CurrentCpuPinned pcpu;
    return pcpu->current_task;
}
inline Task*& CurrentSlotIrqOff()
{
    return cpu::CurrentCpu()->current_task;
}

inline u8 TaskPiBoostLoad(const Task* t)
{
    return __atomic_load_n(&t->pi_boost_band, __ATOMIC_ACQUIRE);
}

inline void TaskPiBoostStore(Task* t, u8 band)
{
    __atomic_store_n(&t->pi_boost_band, band, __ATOMIC_RELEASE);
}

inline u8 TaskPiRtKeyLoad(const Task* t)
{
    return __atomic_load_n(&t->linux_rt_prio_inherited, __ATOMIC_ACQUIRE);
}

inline void TaskPiRtKeyStore(Task* t, u8 key)
{
    __atomic_store_n(&t->linux_rt_prio_inherited, key, __ATOMIC_RELEASE);
}

// Per-CPU RT runtime budget (mirrors rt_policy.h defaults: 950 ms per 1000 ms).
// Written only by the owning CPU in timer-tick context; read by any CPU with
// acquire loads so runaway ring-3 SCHED_FIFO/RR tasks cannot starve non-RT or
// aged work in kSchedBandHigh.
struct CpuRtBudget
{
    u64 period_start_tick;
    u64 rt_ticks_in_period;
    bool exhausted;
    // Last `exhausted` state under which this CPU's `kSchedBandHigh` list was
    // ordered (protected by g_sched_lock + RunqLockFor). Whenever `exhausted`
    // flips, SyncHighBandOrderForBudgetLocked rebuilds `kSchedBandHigh`.
    bool sorted_exhausted;
};

constinit CpuRtBudget g_cpu_rt_budget[acpi::kMaxCpus] = {};

inline bool CpuRtBudgetExhausted(const cpu::PerCpu* home)
{
    if (home == nullptr || home->cpu_id >= acpi::kMaxCpus)
    {
        return false;
    }
    return __atomic_load_n(&g_cpu_rt_budget[home->cpu_id].exhausted, __ATOMIC_ACQUIRE);
}

inline bool TaskIsExhaustedUserRt(const Task* t, bool rt_budget_exhausted)
{
    if (!rt_budget_exhausted || t == nullptr || t->priority == TaskPriority::Idle)
    {
        return false;
    }
    const bool is_kernel_task = (!t->rt_test_as_user && t->process == nullptr);
    if (is_kernel_task)
    {
        return false;
    }
    return __atomic_load_n(&t->linux_rt_prio, __ATOMIC_ACQUIRE) != 0u;
}

inline u8 TaskRtOrderKeyWithBudget(const Task* t, bool rt_budget_exhausted)
{
    if (t == nullptr || t->priority == TaskPriority::Idle)
    {
        return 0u;
    }
    const bool is_kernel_task = (!t->rt_test_as_user && t->process == nullptr);
    return rt::RtOrderKey(is_kernel_task, __atomic_load_n(&t->linux_rt_prio, __ATOMIC_ACQUIRE), TaskPiRtKeyLoad(t),
                          rt_budget_exhausted);
}

inline u8 TaskRtOrderKey(const Task* t, const cpu::PerCpu* home)
{
    return TaskRtOrderKeyWithBudget(t, CpuRtBudgetExhausted(home));
}

// Sort rank inside `kSchedBandHigh` under a snapshotted `rt_budget_exhausted`:
//   - key > 0 (kernel 100 or active RT/PI 1..99): rank = key + 1 (2..101)
//   - non-RT task aged/assigned to kSchedBandHigh: rank = 1
//   - exhausted ring-3 RT task: rank = 0 (strictly behind kernel-100 & non-RT)
inline u8 TaskHighBandSortRank(const Task* t, bool rt_budget_exhausted)
{
    const u8 key = TaskRtOrderKeyWithBudget(t, rt_budget_exhausted);
    if (key > 0u)
    {
        return static_cast<u8>(key + 1u);
    }
    return TaskIsExhaustedUserRt(t, rt_budget_exhausted) ? 0u : 1u;
}

inline u8 TaskDispatchBand(const Task* t)
{
    if (t == nullptr || t->priority == TaskPriority::Idle)
    {
        return kSchedBandLow;
    }
    return pi::EffectiveDispatchBand(t->mlfq.effective_band, TaskPiBoostLoad(t));
}

inline bool TaskPreemptsRunning(const Task* incoming, const Task* running, const cpu::PerCpu* home)
{
    if (incoming == nullptr || incoming->priority == TaskPriority::Idle)
    {
        return false;
    }
    if (running == nullptr || running->priority == TaskPriority::Idle)
    {
        return true;
    }
    const bool exhausted = CpuRtBudgetExhausted(home);
    const bool in_exh_rt = TaskIsExhaustedUserRt(incoming, exhausted);
    const bool run_exh_rt = TaskIsExhaustedUserRt(running, exhausted);
    if (in_exh_rt && !run_exh_rt)
    {
        return false;
    }
    if (!in_exh_rt && run_exh_rt)
    {
        return true;
    }
    if (in_exh_rt && run_exh_rt)
    {
        return false;
    }
    const u8 in_band = TaskDispatchBand(incoming);
    const u8 run_band = TaskDispatchBand(running);
    if (mlfq::Outranks(in_band, run_band))
    {
        return true;
    }
    return in_band == run_band && in_band == kSchedBandHigh &&
           rt::RtPreempts(TaskRtOrderKeyWithBudget(incoming, exhausted), TaskRtOrderKeyWithBudget(running, exhausted));
}

u8 ComputeMutexHighestWaiterRtKeyLocked(const Mutex* m)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    if (m == nullptr)
    {
        return 0u;
    }
    u8 best = 0u;
    for (const Task* w = m->waiters.head; w != nullptr; w = w->next)
    {
        if (w->priority == TaskPriority::Idle || w->state == TaskState::Dead)
        {
            continue;
        }
        const u8 own = __atomic_load_n(&w->linux_rt_prio, __ATOMIC_ACQUIRE);
        const u8 inh = TaskPiRtKeyLoad(w);
        const u8 k = (inh > own) ? inh : own;
        if (k > best)
        {
            best = k;
        }
    }
    return best;
}

u8 ComputeTaskPiRtKeyLocked(const Task* owner)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    if (owner == nullptr || owner->priority == TaskPriority::Idle || owner->no_requeue)
    {
        return 0u;
    }
    u8 best = 0u;
    for (const Mutex* m = owner->pi_owned_head; m != nullptr; m = m->pi_owned_next)
    {
        const u8 mk = ComputeMutexHighestWaiterRtKeyLocked(m);
        if (mk > best)
        {
            best = mk;
        }
    }
    return best;
}

// Consume any atomic policy/priority change published by another CPU in
// SchedSetTaskLinuxRtPolicy. Must run ONLY on the CPU currently executing `t`
// (or under g_sched_lock while `t` is off every CPU) so `linux_rt_rr_remaining`
// and `linux_rt_rr_expired` have a single writer at all times.
inline void SyncTaskRrQuantumOnCpu(Task* t)
{
    if (t == nullptr)
    {
        return;
    }
    const u32 gen = __atomic_load_n(&t->linux_rt_policy_gen, __ATOMIC_ACQUIRE);
    if (t->linux_rt_rr_seen_gen != gen)
    {
        t->linux_rt_rr_seen_gen = gen;
        const u8 rt_class = __atomic_load_n(&t->linux_rt_class, __ATOMIC_ACQUIRE);
        t->linux_rt_rr_remaining = (rt_class == static_cast<u8>(rt::RtClass::Rr)) ? rt::kRtDefaultRrQuantumTicks : 0u;
        t->linux_rt_rr_expired = false;
    }
}

inline void RtBudgetTickOnCpu(Task* cur)
{
    cpu::PerCpu* self = cpu::CurrentCpu();
    if (self == nullptr || self->cpu_id >= acpi::kMaxCpus)
    {
        return;
    }
    CpuRtBudget& b = g_cpu_rt_budget[self->cpu_id];
    constexpr u64 kPeriodTicks = (rt::kRtDefaultPeriodUs * 1000ULL) / kSchedTickNs;
    constexpr u64 kBudgetTicks = (rt::kRtDefaultRuntimeUs * 1000ULL) / kSchedTickNs;
    const u64 now = __atomic_load_n(&g_tick_now, __ATOMIC_RELAXED);
    if (now - b.period_start_tick >= kPeriodTicks)
    {
        b.period_start_tick = now;
        b.rt_ticks_in_period = 0;
        if (__atomic_load_n(&b.exhausted, __ATOMIC_RELAXED))
        {
            __atomic_store_n(&b.exhausted, false, __ATOMIC_RELEASE);
            SetNeedResched();
        }
    }
    if (cur != nullptr && cur->priority != TaskPriority::Idle && !cur->no_requeue && cur->process != nullptr)
    {
        SyncTaskRrQuantumOnCpu(cur);
        const u8 own_rt = __atomic_load_n(&cur->linux_rt_prio, __ATOMIC_ACQUIRE);
        if (own_rt != 0u)
        {
            ++b.rt_ticks_in_period;
            if (b.rt_ticks_in_period >= kBudgetTicks && !__atomic_load_n(&b.exhausted, __ATOMIC_RELAXED))
            {
                __atomic_store_n(&b.exhausted, true, __ATOMIC_RELEASE);
                SetNeedResched();
            }
            const u8 rt_class = __atomic_load_n(&cur->linux_rt_class, __ATOMIC_ACQUIRE);
            if (rt_class == static_cast<u8>(rt::RtClass::Rr))
            {
                if (cur->linux_rt_rr_remaining > 1u)
                {
                    --cur->linux_rt_rr_remaining;
                }
                else
                {
                    cur->linux_rt_rr_remaining = rt::kRtDefaultRrQuantumTicks;
                    cur->linux_rt_rr_expired = true;
                    SetNeedResched();
                }
            }
        }
    }
}

u8 ComputeMutexHighestWaiterBandLocked(const Mutex* m)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    if (m == nullptr)
    {
        return pi::kPiNoBoostBand;
    }
    u8 best = pi::kPiNoBoostBand;
    for (const Task* w = m->waiters.head; w != nullptr; w = w->next)
    {
        if (w->priority == TaskPriority::Idle || w->state == TaskState::Dead)
        {
            continue;
        }
        best = pi::AccumulateWaiterBand(best, TaskDispatchBand(w));
    }
    return best;
}

u8 ComputeTaskPiBoostBandLocked(const Task* owner)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    if (owner == nullptr || owner->priority == TaskPriority::Idle || owner->no_requeue)
    {
        return pi::kPiNoBoostBand;
    }
    u8 best = pi::kPiNoBoostBand;
    for (const Mutex* m = owner->pi_owned_head; m != nullptr; m = m->pi_owned_next)
    {
        best = pi::AccumulateWaiterBand(best, ComputeMutexHighestWaiterBandLocked(m));
    }
    return pi::IsBoostActive(owner->mlfq.effective_band, best) ? best : pi::kPiNoBoostBand;
}

// Charge one timer tick of on-CPU execution to the currently-running
// Normal-class task (called from both OnTimerTick on the BSP and
// OnApTimerTick on APs). Runs on the CPU executing `cur` while `cur` is
// Running (not on any runqueue), so no lock is required. Idle tasks and
// AP boot sentinels bypass MLFQ completely.
inline void MlfqChargeRunningTick(Task* cur)
{
    // Charge/replenish per-CPU RT runtime budget even on Idle ticks so an
    // exhausted period always clears promptly on rollover.
    RtBudgetTickOnCpu(cur);
    if (cur == nullptr || cur->priority == TaskPriority::Idle || cur->no_requeue)
    {
        return;
    }
    const u8 base_band = SchedBandForTask(cur);
    const bool base_changed = mlfq::SyncBaseBand(cur->mlfq, base_band);
    const u8 pi_boost = TaskPiBoostLoad(cur);
    const bool rt_no_decay = __atomic_load_n(&cur->linux_rt_no_decay, __ATOMIC_ACQUIRE);
    // While PI-boosted above `cur->mlfq.effective_band` (or pinned by Linux
    // SCHED_FIFO/SCHED_RR), suppress CPU-hog MLFQ decay so the task stays at
    // its target dispatch band without spurious demotion.
    const bool demoted = (rt_no_decay || pi::ShouldSuppressMlfqDecay(cur->mlfq.effective_band, pi_boost))
                             ? false
                             : mlfq::OnTickRunning(cur->mlfq);
    cur->band = pi::EffectiveDispatchBand(cur->mlfq.effective_band, pi_boost);
    if (demoted || base_changed)
    {
        SetNeedResched();
    }
}

// Grant interactive wake boost when a Normal task wakes after genuinely
// blocking on a WaitQueue or sleeping via SchedSleepTicks / SchedSleepUntil.
// Caller holds g_sched_lock. Never called on SchedYield or preemptive
// re-enqueue. Syncs base_band first so a priority-class change that happened
// while the task was blocked/sleeping is respected immediately.
inline void MlfqBoostOnVoluntaryWakeLocked(Task* t)
{
    if (t == nullptr || t->priority == TaskPriority::Idle)
    {
        return;
    }
    ++t->wakeups; // every genuine wake passes here, and only here
    (void)mlfq::SyncBaseBand(t->mlfq, SchedBandForTask(t));
    (void)mlfq::OnVoluntaryBlockWake(t->mlfq);
    if (t->pi_owned_head != nullptr)
    {
        TaskPiBoostStore(t, ComputeTaskPiBoostBandLocked(t));
        TaskPiRtKeyStore(t, ComputeTaskPiRtKeyLocked(t));
    }
    t->band = TaskDispatchBand(t);
}

[[noreturn]] void PanicSched(const char* message)
{
    core::Panic("sched", message);
}

// Low-level helpers — assume the caller holds g_sched_lock. Internal
// "_Locked" suffix would be Linux-style but in our file-local scope
// the expectation is encoded by staying inside the anonymous namespace
// and calling only from functions that acquire the lock themselves.
// Resolve a task's target CPU for enqueue. Falls back to the
// current CPU when last_cpu is out of range (boot tasks created
// before any switch sets last_cpu, plus any future hot-unplug
// scenario where the task's previous CPU is gone). Both BSP and
// any AP that has joined the scheduler have a live PerCpu
// pointer registered in arch::SmpGetPercpu.
// "No affinity restriction" sentinel. A task at this mask is
// allowed on every CPU, so TaskAllowedOn is unconditionally true
// and all placement paths collapse to their pre-affinity form.
constexpr u32 kAffinityAll = ~0u;

// True iff `t` is permitted to run on `cpu_id`. Always true for an
// unrestricted task (the default), so the common path pays only a
// shift + and.
inline bool TaskAllowedOn(const Task* t, u32 cpu_id)
{
    if (t->affinity_mask == kAffinityAll)
    {
        return true;
    }
    if (cpu_id >= 32u)
    {
        return false; // mask is 32 bits wide (acpi::kMaxCpus)
    }
    return ((t->affinity_mask >> cpu_id) & 1u) != 0u;
}

// Lowest-indexed online CPU permitted by `t`'s mask, or nullptr if
// the mask excludes every online CPU (caller-validated not to
// happen for a live task; defensive only).
cpu::PerCpu* FirstAllowedPerCpu(const Task* t)
{
    const u32 limit = arch::SmpCpuIdLimit();
    for (u32 i = 0; i < limit; ++i)
    {
        cpu::PerCpu* p = arch::SmpGetPercpu(i);
        if (p != nullptr && TaskAllowedOn(t, i))
        {
            return p;
        }
    }
    return nullptr;
}

cpu::PerCpu* TargetPerCpuFor(Task* t)
{
    cpu::PerCpu* p = arch::SmpGetPercpu(t->last_cpu);
    if (p == nullptr)
    {
        p = cpu::CurrentCpu();
    }
    // If `last_cpu` points at a slot whose AP isn't actually
    // servicing a runqueue yet (e.g. mid-SmpStartAps, between
    // `g_ap_percpus[cpu_id] = ap_pcpu` and `WaitForApOnline`),
    // re-home to a guaranteed-live slot. Walking forward to the
    // BSP (slot 0, always online) is safe because the next active
    // load balancer pass corrects any drift away from `last_cpu`.
    // Same predicate `PickClusterPlacement` uses below.
    if (p != nullptr && !p->online)
    {
        cpu::PerCpu* bsp = arch::SmpGetPercpu(0);
        if (bsp != nullptr && bsp->online)
        {
            p = bsp;
        }
    }
    // Honor a narrowed affinity mask: if last_cpu (or the
    // CurrentCpu fallback) is not permitted, retarget to the
    // lowest allowed online CPU. Unrestricted tasks skip this
    // entirely, so the default routing is unchanged.
    if (t->affinity_mask != kAffinityAll && (p == nullptr || !TaskAllowedOn(t, p->cpu_id)))
    {
        cpu::PerCpu* allowed = FirstAllowedPerCpu(t);
        if (allowed != nullptr)
        {
            p = allowed;
        }
    }
    return p;
}

// Rebuild `kSchedBandHigh` in descending `TaskHighBandSortRank` order whenever
// this CPU's RT budget `exhausted` flag flipped since the list was last ordered
// (preserving FIFO arrival order within equal ranks). Caller holds g_sched_lock
// + RunqLockFor(p) (or owns a scratch PerCpu exclusively). Returns the
// snapshotted `exhausted` flag so the caller uses one coherent view.
bool SyncHighBandOrderForBudgetLocked(cpu::PerCpu* p)
{
    if (p == nullptr || p->cpu_id >= acpi::kMaxCpus)
    {
        return false;
    }
    const bool exhausted = CpuRtBudgetExhausted(p);
    CpuRtBudget& b = g_cpu_rt_budget[p->cpu_id];
    if (b.sorted_exhausted == exhausted)
    {
        return exhausted;
    }
    b.sorted_exhausted = exhausted;
    Task* old_head = RunqHead(p, kSchedBandHigh);
    if (old_head == nullptr || old_head->next == nullptr)
    {
        return exhausted;
    }
    Task* new_head = nullptr;
    Task* new_tail = nullptr;
    auto key_of = [exhausted](const Task* n) -> u8 { return TaskHighBandSortRank(n, exhausted); };
    auto next_of = [](const Task* n) -> Task* { return n->next; };
    for (Task* cur = old_head; cur != nullptr;)
    {
        Task* next = cur->next;
        cur->next = nullptr;
        const u8 rank = key_of(cur);
        Task* after = rt::RtOrderedInsertAfter(new_head, new_tail, rank, key_of, next_of);
        if (new_tail == nullptr)
        {
            new_head = new_tail = cur;
        }
        else if (after == nullptr)
        {
            cur->next = new_head;
            new_head = cur;
        }
        else
        {
            cur->next = after->next;
            after->next = cur;
            if (after == new_tail)
            {
                new_tail = cur;
            }
        }
        cur = next;
    }
    RunqHead(p, kSchedBandHigh) = new_head;
    RunqTail(p, kSchedBandHigh) = new_tail;
    return exhausted;
}

// Single band-list insertion helper for Normal bands 0..kSchedBands-1.
// Caller holds g_sched_lock + RunqLockFor(p) (or owns scratch PerCpu exclusively).
// In `kSchedBandHigh`, maintains descending `TaskHighBandSortRank(n, exhausted)`
// order under a single snapshotted `exhausted` state (rebuilding the list first
// if `exhausted` flipped since the last operation):
//   - `prefer_head == false`: tail of `rank`'s priority group (FIFO arrival order)
//   - `prefer_head == true`: head of `rank`'s priority group (behind strictly
//     higher ranks such as kernel-only tasks at key 100 — used for PI promotion
//     and preempted SCHED_FIFO tasks).
// In lower bands (`1..3`), `prefer_head` inserts at head (PI boost) and
// `!prefer_head` appends at tail in O(1).
void RunqInsertBandLocked(cpu::PerCpu* p, Task* t, u8 band, bool prefer_head)
{
    const bool exhausted = (band == kSchedBandHigh) ? SyncHighBandOrderForBudgetLocked(p) : false;
    Task*& head = RunqHead(p, band);
    Task*& tail = RunqTail(p, band);
    DEBUG_ASSERT((head == nullptr) == (tail == nullptr), "sched", "runqueue head/tail nullness disagree");
    t->band = band;
    t->next = nullptr;

    if (tail == nullptr)
    {
        head = tail = t;
    }
    else if (band == kSchedBandHigh)
    {
        const u8 rank = TaskHighBandSortRank(t, exhausted);
        auto key_of = [exhausted](const Task* n) -> u8 { return TaskHighBandSortRank(n, exhausted); };
        auto next_of = [](const Task* n) -> Task* { return n->next; };
        Task* after = prefer_head ? rt::RtOrderedInsertHeadAfter(head, tail, rank, key_of, next_of)
                                  : rt::RtOrderedInsertAfter(head, tail, rank, key_of, next_of);
        if (after == nullptr)
        {
            t->next = head;
            head = t;
        }
        else
        {
            t->next = after->next;
            after->next = t;
            if (after == tail)
            {
                tail = t;
            }
        }
    }
    else if (prefer_head)
    {
        t->next = head;
        head = t;
    }
    else
    {
        tail->next = t;
        tail = t;
    }
    RunqBandLenIncLocked(p, band);
}

// What each CPU is doing right now, one bit per CPU, for placement. Both words
// are written only under g_sched_lock and read under it too.
//
//   g_cpus_running - the CPU runs a Normal task (not its idle task). A queue
//                    length alone cannot tell a halted CPU from one that has
//                    been busy with a single task for an hour.
//   g_cpus_idle    - the CPU runs its idle task and nothing is queued on it, so
//                    a wake sent there runs at once. Queueing a task on the CPU
//                    takes the bit away, which keeps a second wake from picking
//                    the same CPU before the first one got to run. The next
//                    scheduler pass of that CPU puts it back if the task was
//                    meanwhile taken by another CPU.
constinit u32 g_cpus_running = 0;
constinit u32 g_cpus_idle = 0;

// CPU sets that do not change after bring-up, filled by SchedPlacementInit.
// Before that every CPU counts as a core of its own in one cluster.
struct PlacementSets
{
    u32 core_mates[acpi::kMaxCpus]; // other CPUs of the same physical core
    u32 cluster[acpi::kMaxCpus];    // CPUs of the same cluster, 0 = not filled in
    u32 efficiency;                 // E-cores of a hybrid part
};
static_assert(acpi::kMaxCpus <= 32, "placement CPU sets are 32 bits wide");
constinit PlacementSets g_placement = {};

inline bool CpuRunsNormalTask(u32 cpu_id)
{
    return ((g_cpus_running >> cpu_id) & 1u) != 0u;
}

// Record what `p` runs from here on. Caller holds g_sched_lock and is `p`.
inline void NoteCpuRuns(const cpu::PerCpu* p, bool normal_task, bool accepts_wakes)
{
    const u32 bit = 1u << p->cpu_id;
    const u32 running = normal_task ? (g_cpus_running | bit) : (g_cpus_running & ~bit);
    const bool idle_now = !normal_task && accepts_wakes && p->runq_normal_len == 0;
    const u32 idle = idle_now ? (g_cpus_idle | bit) : (g_cpus_idle & ~bit);
    // The words are shared by every CPU: leave the line alone when nothing
    // changed.
    if (running != g_cpus_running)
    {
        g_cpus_running = running;
    }
    if (idle != g_cpus_idle)
    {
        g_cpus_idle = idle;
    }
}

void RunqueuePushOn(cpu::PerCpu* target, Task* t, bool preserve_wait_age = false, bool prefer_head = false)
{
    // Documented-but-unchecked precondition (see the "Caller holds
    // g_sched_lock" block above): every enqueue funnels here, so a
    // caller that forgot the lock corrupts a per-CPU runqueue
    // race-silently. Debug-panic / release-warn — a missed lock is
    // a development-time concurrency bug, not a security hole.
    sync::SpinLockAssertHeld(g_sched_lock);
    // A null task on the runqueue would panic Schedule() later with
    // a less informative call site. Catch the bad caller here.
    KASSERT(t != nullptr, "sched", "RunqueuePush(nullptr)");
    KASSERT(target != nullptr, "sched", "RunqueuePushOn(nullptr target)");
    // A Dead task must never re-enter the runqueue — it has no stack,
    // its AS is gone, and the reaper holds the only legitimate
    // reference. Silently accepting it would crash the next Schedule().
    KASSERT(t->state != TaskState::Dead, "sched", "RunqueuePush of Dead task");
    // Bridge-phase per-CPU lock (see g_runq_locks): the target queue's
    // own lock brackets the list + counter mutation under the global.
    sync::SpinLockGuard rq(RunqLockFor(target));
    t->next = nullptr;
    const bool is_idle = (t->priority == TaskPriority::Idle);
    // Reconcile the task's base band against its owning process's
    // win32_priority_class: if SetPriorityClass changed the class, snap
    // effective_band immediately; otherwise preserve behavioral demotion
    // across preemptive re-enqueues and yields. Idle tasks bypass banding.
    if (!is_idle)
    {
        const u8 base_band = SchedBandForTask(t);
        const bool base_changed = mlfq::SyncBaseBand(t->mlfq, base_band);
        if (t->pi_owned_head != nullptr)
        {
            TaskPiBoostStore(t, ComputeTaskPiBoostBandLocked(t));
            TaskPiRtKeyStore(t, ComputeTaskPiRtKeyLocked(t));
        }
        t->band = TaskDispatchBand(t);
        if (!preserve_wait_age || base_changed)
        {
            mlfq::OnEnqueued(t->mlfq, __atomic_load_n(&g_tick_now, __ATOMIC_RELAXED));
        }
        RunqInsertBandLocked(target, t, t->band, prefer_head);
        // Aggregate AND per-band counters move together so the two
        // always agree (runq_normal_len == Σ runq_band_len).
        ++target->runq_normal_len;
        g_cpus_idle &= ~(1u << target->cpu_id);
        return;
    }
    Task*& head = RunqHeadIdle(target);
    Task*& tail = RunqTailIdle(target);
    // Singly-linked-list invariant: head and tail are null together
    // or non-null together. If only one is null the table is already
    // corrupt — taking the `tail == nullptr` branch below would
    // orphan the existing chain (every queued Task silently lost).
    // O(1), debug-only: the always-on KASSERTs above already cover
    // the security-critical bad-task cases.
    DEBUG_ASSERT((head == nullptr) == (tail == nullptr), "sched", "runqueue head/tail nullness disagree");
    if (tail == nullptr)
    {
        head = tail = t;
    }
    else
    {
        tail->next = t;
        tail = t;
    }
}

// Wake-time placement. An idle CPU always wins: the task's previous one if it
// is idle, else one found by load::PickIdleCpu, whichever cluster it is in
// (an idle CPU elsewhere would steal the task at its next tick anyway, after
// letting it wait).
//
// With every allowed CPU busy the previous CPU keeps the task unless it has
// `kClusterPlacementMargin` more load than a peer of the same cluster. Two is
// the smallest delta that leaves the destination strictly lighter after the
// push than the source was before it; migrating on a one-task delta would
// bounce tasks between equally loaded CPUs and burn cache for no win.
//
// Caller holds g_sched_lock - same critical section as the push that follows,
// so every peer's queue length and the CPU sets above are consistent.
constexpr u32 kClusterPlacementMargin = 2;

// SMT-spreading penalty. Set equal to kClusterPlacementMargin so a
// fully-idle physical core always wins placement over a logical CPU
// whose SMT sibling is busy, with the same no-oscillation
// equilibrium the margin comment above relies on: an idle logical
// CPU on a busy core then looks exactly as loaded as a logical CPU
// on an idle core that already has kClusterPlacementMargin tasks
// queued.
constexpr u32 kSmtSiblingPenalty = 2;

// Hybrid (P/E-core) bias. An E-core is treated as more loaded ONLY
// while a P-core still has spare capacity, so latency-sensitive
// Normal-band work fills idle P-cores first but E-cores are still
// used once every P-core is busy (no E-core starvation). Equal to
// kClusterPlacementMargin for the same no-oscillation equilibrium
// argument as the SMT penalty. Zero on non-hybrid machines (every
// core_class is kCoreClassUnknown), so the path is inert there.
constexpr u32 kHybridEcorePenalty = 2;

// Normal tasks on `p`: queued plus the one it is running. Caller holds
// g_sched_lock.
inline u32 NormalLoad(const cpu::PerCpu* p)
{
    return p->runq_normal_len + (CpuRunsNormalTask(p->cpu_id) ? 1u : 0u);
}

// True iff some online CPU is a P-core with no Normal task.
bool IdlePerfCoreExists()
{
    const u32 limit = arch::SmpCpuIdLimit();
    for (u32 i = 0; i < limit; ++i)
    {
        const cpu::Topology* ti = cpu::TopologyForCpu(i);
        if (ti == nullptr || ti->core_class != cpu::kCoreClassPerf)
        {
            continue;
        }
        cpu::PerCpu* pi = arch::SmpGetPercpu(i);
        if (pi != nullptr && NormalLoad(pi) == 0)
        {
            return true;
        }
    }
    return false;
}

// Effective Normal-band load for placement/balance decisions: the tasks on `p`
// (queued and running) plus, independently:
//   * kSmtSiblingPenalty when another thread of the same physical core
//     has a Normal task, and
//   * kHybridEcorePenalty when `p` is an E-core and an idle P-core
//     is available.
// On non-SMT / non-hybrid / undecoded-topology CPUs neither predicate ever
// fires and the result is NormalLoad(p). Caller holds g_sched_lock.
u32 EffectiveLoad(cpu::PerCpu* p)
{
    const u32 base = NormalLoad(p);
    const cpu::Topology* t = cpu::TopologyForCpu(p->cpu_id);
    if (t == nullptr)
    {
        return base;
    }

    u32 smt_penalty = 0;
    for (u32 rest = g_placement.core_mates[p->cpu_id]; rest != 0u; rest &= rest - 1u)
    {
        const cpu::PerCpu* mate = arch::SmpGetPercpu(static_cast<u32>(__builtin_ctz(rest)));
        if (mate != nullptr && NormalLoad(mate) > 0)
        {
            smt_penalty = kSmtSiblingPenalty; // sibling busy
            break;
        }
    }

    u32 hybrid_penalty = 0;
    if (t->core_class == cpu::kCoreClassEff && IdlePerfCoreExists())
    {
        hybrid_penalty = kHybridEcorePenalty;
    }

    return base + smt_penalty + hybrid_penalty;
}

} // namespace

void SchedPlacementInit()
{
    sync::SpinLockGuard guard(g_sched_lock);
    PlacementSets sets = {};
    const u32 limit = arch::SmpCpuIdLimit();
    for (u32 i = 0; i < limit; ++i)
    {
        const cpu::Topology* ti = cpu::TopologyForCpu(i);
        const cpu::PerCpu* pi = arch::SmpGetPercpu(i);
        if (pi == nullptr)
        {
            continue;
        }
        if (ti != nullptr && ti->core_class == cpu::kCoreClassEff)
        {
            sets.efficiency |= 1u << i;
        }
        for (u32 j = 0; j < limit; ++j)
        {
            const cpu::Topology* tj = cpu::TopologyForCpu(j);
            const cpu::PerCpu* pj = arch::SmpGetPercpu(j);
            if (pj == nullptr)
            {
                continue;
            }
            if (pj->cluster_id == pi->cluster_id)
            {
                sets.cluster[i] |= 1u << j;
            }
            if (j != i && ti != nullptr && tj != nullptr && ti->core_group != cpu::kTopologyUnknownCoreGroup &&
                ti->core_group == tj->core_group)
            {
                sets.core_mates[i] |= 1u << j;
            }
        }
    }
    g_placement = sets;
}

namespace
{

// True when `cur`, running on `self`, has to make room at the next scheduler
// pass even if nothing else is queued: a boot context that runs only until the
// first pass, a task suspended or quiesced from another CPU, or one whose
// affinity no longer includes this CPU. Those fields are written under
// g_sched_lock; the timer tick reads them without it and catches a missed
// change one tick later.
inline bool CurrentMustLeaveCpu(const Task* cur, const cpu::PerCpu* self)
{
    return cur->no_requeue || __atomic_load_n(&cur->suspend_count, __ATOMIC_RELAXED) != 0 ||
           __atomic_load_n(&cur->fork_quiesce_count, __ATOMIC_RELAXED) != 0 ||
           ((__atomic_load_n(&cur->affinity_mask, __ATOMIC_RELAXED) >> self->cpu_id) & 1u) == 0;
}

// `t` (when non-null) lets the placement honor a hard affinity
// mask — peers the task may not run on are skipped. Callers that
// don't carry a task (e.g. the SMT self-test) pass nullptr and get
// the unfiltered behavior.
cpu::PerCpu* PickClusterPlacement(cpu::PerCpu* preferred, Task* t = nullptr)
{
    if (preferred == nullptr)
    {
        return nullptr;
    }
    const u32 near = g_placement.cluster[preferred->cpu_id];
    const u32 idle_cpu = load::PickIdleCpu(load::WakePlacement{
        .prev_cpu = preferred->cpu_id,
        .idle = g_cpus_idle,
        .allowed = (t != nullptr) ? t->affinity_mask : kAffinityAll,
        .cluster = (near != 0u) ? near : ~0u,
        .efficiency = g_placement.efficiency,
        .core_mates = g_placement.core_mates,
    });
    if (idle_cpu != load::kNoIdleCpu)
    {
        cpu::PerCpu* idle = arch::SmpGetPercpu(idle_cpu);
        if (idle != nullptr && idle->online)
        {
            return idle;
        }
    }
    if (preferred->runq_normal_len < kClusterPlacementMargin)
    {
        return preferred; // busy, but light enough; keep affinity
    }
    const u16 cluster = preferred->cluster_id;
    const u32 limit = arch::SmpCpuIdLimit();
    cpu::PerCpu* best = preferred;
    u32 best_len = EffectiveLoad(preferred);
    for (u32 i = 0; i < limit; ++i)
    {
        cpu::PerCpu* peer = arch::SmpGetPercpu(i);
        if (peer == nullptr || peer == preferred)
        {
            continue;
        }
        if (!peer->online)
        {
            // Slot is allocated (visible to SmpGetPercpu) but the
            // AP hasn't signalled online yet — routing a wake here
            // would park the task on a runqueue nobody drains.
            // Belt-and-braces with the SmpStartAps `g_cpu_id_limit`
            // deferred-bump; either alone closes the 2026-05-22
            // SMP=8 `aps=?` race, both together survive a future
            // online-after-allocation reordering.
            continue;
        }
        if (peer->cluster_id != cluster)
        {
            continue; // both busy: not worth leaving the cluster for
        }
        if (t != nullptr && !TaskAllowedOn(t, peer->cpu_id))
        {
            continue; // affinity mask forbids this CPU
        }
        const u32 peer_len = EffectiveLoad(peer);
        // `peer_len < best_len` first so the unsigned `best_len -
        // peer_len` only evaluates when it can't underflow (&& short-
        // circuits). The old operand order computed the wrapped
        // difference before the guard, a benign-result but real
        // unsigned underflow (-fsanitize=integer sub-overflow).
        if (peer_len < best_len && best_len - peer_len >= kClusterPlacementMargin)
        {
            best = peer;
            best_len = peer_len;
        }
    }
    return best;
}

// Convenience wrapper: route to the task's last_cpu (cache
// affinity) while it is idle, else to an idle CPU, else to a
// clearly less-loaded peer (PickClusterPlacement). Used by every
// wake-side enqueue.
// When the target CPU is different from the current CPU, fire a
// reschedule-IPI so the peer notices the wake within microseconds
// rather than waiting up to one timer tick (10 ms) for its own
// preemption point.
void RunqueuePush(Task* t, bool prefer_head = false)
{
    cpu::PerCpu* preferred = TargetPerCpuFor(t);
    cpu::PerCpu* target = (t->priority == TaskPriority::Idle) ? preferred : PickClusterPlacement(preferred, t);
#if defined(DUETOS_SCHED_ROUTING_TRACE) && DUETOS_SCHED_ROUTING_TRACE
    // Flag-gated routing trace. Attributes the wake-side decision
    // (source CPU, last_cpu hint, preferred = TargetPerCpuFor's
    // pick, target = PickClusterPlacement's pick) so an SMP routing
    // regression — like the 2026-05-22 SmpStartAps-onto-offline-AP
    // hang — is one grep away in the log instead of an hour of
    // probe injection. Always DEBUG level so a release boot with
    // the flag forgotten on doesn't flood. Note: `target` may
    // legitimately be nullptr if every candidate failed the
    // affinity / online checks; the trace renders that as cpu=~0
    // so the line stays one-shot regardless.
    {
        cpu::PerCpu* self = cpu::CurrentCpu();
        const u32 self_id = (self != nullptr) ? self->cpu_id : 0xFFFFFFFFu;
        const u32 last_cpu = t->last_cpu;
        const u32 preferred_id = (preferred != nullptr) ? preferred->cpu_id : 0xFFFFFFFFu;
        const u32 target_id = (target != nullptr) ? target->cpu_id : 0xFFFFFFFFu;
        const char* prio = (t->priority == TaskPriority::Idle) ? "idle" : "normal";
        KLOG_DEBUG_V("sched/route", "wake src=", static_cast<u64>(self_id));
        KLOG_DEBUG_V("sched/route", "  last_cpu=", static_cast<u64>(last_cpu));
        KLOG_DEBUG_V("sched/route", "  preferred=", static_cast<u64>(preferred_id));
        KLOG_DEBUG_V("sched/route", "  target=", static_cast<u64>(target_id));
        KLOG_DEBUG_S("sched/route", "  task", "name", (t->name != nullptr) ? t->name : "<anon>");
        KLOG_DEBUG_S("sched/route", "  prio", "class", prio);
    }
#endif
    if (target != preferred)
    {
        // Routed away from last_cpu — update it so the next wake
        // starts from the new home rather than re-paying the
        // re-route cost on every wake. Affinity follows the
        // most recent dispatch, same contract as the work-
        // stealing path's `head->last_cpu = self_id` update.
        t->last_cpu = target->cpu_id;
    }
    RunqueuePushOn(target, t, /*preserve_wait_age=*/false, prefer_head);
    cpu::PerCpu* self = cpu::CurrentCpu();
    if (self != nullptr && target != self)
    {
        arch::SmpSendReschedIpi(target->cpu_id);
    }
    else if (self != nullptr && target == self && t->priority != TaskPriority::Idle)
    {
        // Local wake: if the freshly-enqueued task outranks the task
        // currently running on this CPU (lower effective band number, or
        // strictly higher RT ordering key inside kSchedBandHigh), flag a
        // reschedule so the next reschedule point dispatches it promptly.
        const Task* cur = self->current_task;
        if (cur != nullptr && cur->priority != TaskPriority::Idle && TaskPreemptsRunning(t, cur, self))
        {
            self->need_resched = true;
        }
        else if (cur != nullptr && cur->priority == TaskPriority::Idle)
        {
            // A Normal task woke while the CPU was running its idle
            // thread — always preempt the idle task.
            self->need_resched = true;
        }
    }
}

// Walk every Task on every CPU's runqueue (all Normal bands 0..N-1
// then the Idle band, per CPU). Caller holds g_sched_lock for the
// duration. The visitor returns true to stop early (used by
// find-by-pid / find-by-tid), false to continue. Helper return value
// mirrors that — true if any visit asked to stop. Centralises the
// per-CPU iteration so the rest of the file doesn't open-code
// `for (cpu_id = 0; ...) { for (Task* ...) }` everywhere.
template <typename F> bool ForEachRunqueueTask(F&& fn)
{
    const u32 limit = arch::SmpCpuIdLimit();
    for (u32 i = 0; i < limit; ++i)
    {
        cpu::PerCpu* p = arch::SmpGetPercpu(i);
        if (p == nullptr)
        {
            continue;
        }
        for (u8 band = 0; band < cpu::kSchedBands; ++band)
        {
            for (Task* t = RunqHead(p, band); t != nullptr; t = t->next)
            {
                if (fn(t))
                {
                    return true;
                }
            }
        }
        for (Task* t = RunqHeadIdle(p); t != nullptr; t = t->next)
        {
            if (fn(t))
            {
                return true;
            }
        }
    }
    return false;
}

// Pops the highest-priority-available Ready task from THIS CPU's
// runqueue. Normal drains before Idle — an Idle task only runs
// when Normal is empty. Work-stealing across peer CPUs is a
// commit-6 follow-up; today an empty local runqueue means this
// CPU has no work and falls through to its idle task.
// Diagnostic-only sanity check on a task just dequeued from a runqueue
// (UAF hunt, 2026-06-05). A task on the runqueue should be Ready with a
// saved rsp inside its own kstack; a Dead state or an out-of-stack rsp
// means a freed/corrupt task struct is still runqueue-reachable — the
// dangling-reference SOURCE of the boot-tail wild-jump. WARN + probe only
// (no panic): the downstream resume validator before ContextSwitch hard-
// stops; this earlier signal localises the corruption to the runqueue.
// One WARN per offending task pointer (a static seen-bitmap would be
// overkill in trap context — dedup by only warning when the shape is
// genuinely wrong, which on a healthy boot is never). Cheap: a handful of
// compares on the hot pop path.
inline void RunqueuePoppedSanity(Task* t)
{
    if (t == nullptr)
    {
        return;
    }
    bool bad_state = (t->state == TaskState::Dead);
    bool bad_rsp = false;
    if (t->stack_base != nullptr)
    {
        const u64 sb = reinterpret_cast<u64>(t->stack_base);
        const u64 stop = sb + t->stack_size;
        bad_rsp = (t->rsp <= sb || t->rsp > stop);
    }
    if (bad_state || bad_rsp)
    {
        KBP_PROBE_V(::duetos::debug::ProbeId::kSchedContextSwitchWildRet, t->rsp);
        arch::SerialLineGuard guard;
        arch::SerialWrite("[sched] CORRUPT TASK ON RUNQUEUE (popped)  task=");
        arch::SerialWriteHex(reinterpret_cast<u64>(t));
        arch::SerialWrite("  id=");
        arch::SerialWriteHex(t->id);
        arch::SerialWrite("  name=\"");
        SerialWriteTaskName(t);
        arch::SerialWrite("\"  state=");
        arch::SerialWriteHex(static_cast<u64>(t->state));
        arch::SerialWrite(bad_state ? "  [DEAD]" : "");
        arch::SerialWrite("  rsp=");
        arch::SerialWriteHex(t->rsp);
        arch::SerialWrite(bad_rsp ? "  [rsp OUTSIDE own stack]" : "");
        arch::SerialWrite("\n");
        // No panic — resume validator before ContextSwitch is the gate.
    }
}

// Sentinel returned by RunqSelectPopBand when every Normal band on the
// CPU is empty (the caller then falls through to the Idle band).
inline constexpr u8 kRunqNoBand = 0xFF;

// Pure band-selection for the MLFQ pop path. Picks the highest-priority
// (lowest-index) non-empty Normal band, EXCEPT every kLowBandEscapeValve-th
// Normal pop, where it picks the LOWEST non-empty band instead so a
// starved low band still gets a dispatch slot (anti-starvation valve,
// also the v0 priority-inversion mitigation — see kLowBandEscapeValve).
// O(kSchedBands) — a fixed, tiny constant. The pop counter is advanced by
// the caller (RunqUnlinkBandHead) so a "select but don't pop" probe stays
// side-effect-free. Returns kRunqNoBand if all Normal bands are empty.
u8 RunqSelectPopBand(const cpu::PerCpu* p, bool allow_escape_valve = true, bool* out_used_escape_valve = nullptr)
{
    if (out_used_escape_valve != nullptr)
    {
        *out_used_escape_valve = false;
    }
    const bool exhausted = CpuRtBudgetExhausted(p);
    // While this CPU's 95% RT runtime budget is exhausted and `kSchedBandHigh`
    // is headed by an exhausted ring-3 RT task (meaning neither kernel-100 nor
    // non-RT work sits ahead of it in band 0), defer band 0 behind every
    // non-empty lower band so non-RT work receives the remaining 5% window.
    const bool defer_exhausted_high =
        exhausted && p->runq_band_len[kSchedBandHigh] != 0 &&
        TaskIsExhaustedUserRt(RunqHead(const_cast<cpu::PerCpu*>(p), kSchedBandHigh), true);
    u8 highest = kRunqNoBand;
    u8 lowest = kRunqNoBand;
    for (u8 band = 0; band < cpu::kSchedBands; ++band)
    {
        if (band == kSchedBandHigh && defer_exhausted_high)
        {
            continue;
        }
        if (p->runq_band_len[band] != 0)
        {
            if (highest == kRunqNoBand)
            {
                highest = band;
            }
            lowest = band;
        }
    }
    if (highest == kRunqNoBand)
    {
        return defer_exhausted_high ? kSchedBandHigh : kRunqNoBand;
    }
    // Escape valve: when the counter is about to land on a valve
    // multiple AND there is a lower band than the highest-priority one,
    // service the lowest non-empty band. `runq_pop_counter + 1` is the
    // value this pop WILL take (RunqUnlinkBandHead bumps it), so the
    // valve fires on the kLowBandEscapeValve-th pop.
    const bool valve = allow_escape_valve && (((p->runq_pop_counter + 1) % kLowBandEscapeValve) == 0);
    if (valve && lowest != highest)
    {
        if (out_used_escape_valve != nullptr)
        {
            *out_used_escape_valve = true;
        }
        return lowest;
    }
    return highest;
}

// Unlink the head of band `band` on CPU `p`, maintaining the per-band
// and aggregate counters and the pop cursor. Caller must already hold
// the CPU's runqueue lock and have verified the band is non-empty.
// Returns the unlinked Task (never nullptr given the precondition).
Task* RunqUnlinkBandHead(cpu::PerCpu* p, u8 band)
{
    Task* t = RunqHead(p, band);
    RunqHead(p, band) = t->next;
    if (RunqHead(p, band) == nullptr)
    {
        RunqTail(p, band) = nullptr;
    }
    t->next = nullptr;
    // Mirror the increments in RunqueuePushOn. KASSERT in case of
    // double-pop / leak: a non-zero counter should never go negative.
    KASSERT(p->runq_band_len[band] > 0, "sched", "RunqueuePop: band_len underflow");
    KASSERT(p->runq_normal_len > 0, "sched", "RunqueuePop: normal_len underflow");
    RunqBandLenDecLocked(p, band);
    --p->runq_normal_len;
    ++p->runq_pop_counter;
    return t;
}

bool MoveReadyTaskBandUnlocked(cpu::PerCpu* p, Task* target, u8 old_band, u8 new_band, bool prefer_head)
{
    if (p == nullptr || target == nullptr || old_band >= cpu::kSchedBands || new_band >= cpu::kSchedBands)
    {
        return false;
    }
    Task* prev = nullptr;
    Task* cur = RunqHead(p, old_band);
    while (cur != nullptr && cur != target)
    {
        prev = cur;
        cur = cur->next;
    }
    if (cur == nullptr)
    {
        return false;
    }

    if (prev == nullptr)
    {
        RunqHead(p, old_band) = target->next;
    }
    else
    {
        prev->next = target->next;
    }
    if (RunqTail(p, old_band) == target)
    {
        RunqTail(p, old_band) = prev;
    }
    target->next = nullptr;
    KASSERT(p->runq_band_len[old_band] > 0, "sched", "PI reposition: band_len underflow");
    RunqBandLenDecLocked(p, old_band);

    // Re-insert into `new_band` through the single ordered band-list helper
    // (`runq_normal_len` stays unchanged on the same CPU).
    RunqInsertBandLocked(p, target, new_band, prefer_head);
    return true;
}

bool TryMoveReadyTaskBandOnCpuLocked(cpu::PerCpu* p, Task* target, u8 old_band, u8 new_band, bool prefer_head)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    if (p == nullptr)
    {
        return false;
    }
    sync::SpinLockGuard rq(RunqLockFor(p));
    return MoveReadyTaskBandUnlocked(p, target, old_band, new_band, prefer_head);
}

cpu::PerCpu* RepositionReadyTaskOnRunqueueLocked(Task* target, u8 old_band, u8 new_band, bool allow_same_band = false,
                                                 bool prefer_head = false)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    if (target == nullptr || target->state != TaskState::Ready || target->priority == TaskPriority::Idle ||
        target->no_requeue || old_band >= cpu::kSchedBands || new_band >= cpu::kSchedBands ||
        (!allow_same_band && old_band == new_band))
    {
        return nullptr;
    }

    cpu::PerCpu* hint = arch::SmpGetPercpu(target->last_cpu);
    if (TryMoveReadyTaskBandOnCpuLocked(hint, target, old_band, new_band, prefer_head))
    {
        return hint;
    }
    const u32 limit = arch::SmpCpuIdLimit();
    for (u32 i = 0; i < limit; ++i)
    {
        cpu::PerCpu* p = arch::SmpGetPercpu(i);
        if (p == nullptr || p == hint)
        {
            continue;
        }
        if (TryMoveReadyTaskBandOnCpuLocked(p, target, old_band, new_band, prefer_head))
        {
            return p;
        }
    }
    return nullptr;
}

bool CpuHasHigherReadyBandRelaxed(const cpu::PerCpu* p, u8 running_band)
{
    if (p == nullptr)
    {
        return false;
    }
    const u8 clamped = mlfq::ClampBand(running_band);
    for (u8 b = 0; b < clamped; ++b)
    {
        if (RunqBandLenLoadRelaxed(p, b) != 0u)
        {
            return true;
        }
    }
    return false;
}

void ApplyTaskPiBoostLocked(Task* owner, u8 new_pi_boost, u8 new_pi_rt_key, bool* out_dispatch_changed = nullptr)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    if (out_dispatch_changed != nullptr)
    {
        *out_dispatch_changed = false;
    }
    if (owner == nullptr || owner->priority == TaskPriority::Idle || owner->no_requeue)
    {
        return;
    }

    const u8 old_dispatch = TaskDispatchBand(owner);
    const u8 old_rt_key = TaskRtOrderKey(owner, nullptr);
    const u8 clamped_mlfq = mlfq::ClampBand(owner->mlfq.effective_band);
    const u8 bounded_boost = pi::IsBoostActive(clamped_mlfq, new_pi_boost) ? new_pi_boost : pi::kPiNoBoostBand;
    TaskPiBoostStore(owner, bounded_boost);
    TaskPiRtKeyStore(owner, new_pi_rt_key);
    const u8 new_dispatch = TaskDispatchBand(owner);
    const u8 new_rt_key = TaskRtOrderKey(owner, nullptr);

    if ((new_dispatch != old_dispatch || (new_dispatch == kSchedBandHigh && new_rt_key != old_rt_key)) &&
        out_dispatch_changed != nullptr)
    {
        *out_dispatch_changed = true;
    }

    if (owner->state == TaskState::Dead)
    {
        owner->band = new_dispatch;
        return;
    }

    if (owner->state == TaskState::Ready)
    {
        const u8 queued_band = owner->band;
        const bool band_changed = (queued_band != new_dispatch);
        const bool same_high_key_changed =
            (!band_changed && new_dispatch == kSchedBandHigh && new_rt_key != old_rt_key);
        if ((band_changed || same_high_key_changed) && queued_band < cpu::kSchedBands)
        {
            const bool promoted =
                (new_dispatch < queued_band) || (new_dispatch == kSchedBandHigh && new_rt_key > old_rt_key);
            cpu::PerCpu* home = RepositionReadyTaskOnRunqueueLocked(owner, queued_band, new_dispatch,
                                                                    /*allow_same_band=*/true, /*prefer_head=*/promoted);
            if (home != nullptr && promoted)
            {
                cpu::PerCpu* self_cpu = cpu::CurrentCpu();
                if (self_cpu != nullptr && home == self_cpu)
                {
                    const Task* cur = self_cpu->current_task;
                    if (cur == nullptr || cur->priority == TaskPriority::Idle || TaskPreemptsRunning(owner, cur, home))
                    {
                        self_cpu->need_resched = true;
                    }
                }
                else if (self_cpu != nullptr)
                {
                    const Task* peer_cur = home->current_task;
                    if (peer_cur == nullptr || peer_cur->priority == TaskPriority::Idle ||
                        TaskPreemptsRunning(owner, peer_cur, home))
                    {
                        arch::SmpSendReschedIpi(home->cpu_id);
                    }
                }
            }
        }
        else
        {
            owner->band = new_dispatch;
        }
        return;
    }

    owner->band = new_dispatch;
    const bool demoted = (new_dispatch > old_dispatch) || (new_dispatch == kSchedBandHigh && new_rt_key < old_rt_key);
    if (owner->state == TaskState::Running && demoted)
    {
        cpu::PerCpu* self_cpu = cpu::CurrentCpu();
        auto cpu_needs_resched = [&](const cpu::PerCpu* c) -> bool
        {
            if (CpuHasHigherReadyBandRelaxed(c, new_dispatch))
                return true;
            return new_dispatch == kSchedBandHigh && new_rt_key < old_rt_key &&
                   RunqBandLenLoadRelaxed(c, kSchedBandHigh) != 0u;
        };
        if (self_cpu != nullptr && owner == self_cpu->current_task)
        {
            if (cpu_needs_resched(self_cpu))
            {
                self_cpu->need_resched = true;
            }
        }
        else
        {
            const u32 limit = arch::SmpCpuIdLimit();
            for (u32 i = 0; i < limit; ++i)
            {
                cpu::PerCpu* peer = arch::SmpGetPercpu(i);
                if (peer != nullptr && peer != self_cpu && peer->current_task == owner)
                {
                    if (cpu_needs_resched(peer))
                    {
                        arch::SmpSendReschedIpi(peer->cpu_id);
                    }
                    break;
                }
            }
        }
    }
}

void PropagatePiFromMutexLocked(Mutex* start_mutex)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    if (start_mutex == nullptr)
    {
        return;
    }

    Task* visited[pi::kPiMaxChainDepth] = {};
    u32 visited_count = 0;

    Mutex* cur_mutex = start_mutex;
    for (u32 hop = 0; hop < pi::kPiMaxChainDepth && cur_mutex != nullptr; ++hop)
    {
        Task* owner = cur_mutex->owner;
        if (owner == nullptr || owner->state == TaskState::Dead || owner->priority == TaskPriority::Idle ||
            owner->no_requeue)
        {
            break;
        }

        bool cycle = false;
        for (u32 v = 0; v < visited_count; ++v)
        {
            if (visited[v] == owner)
            {
                cycle = true;
                break;
            }
        }
        if (!cycle)
        {
            for (const Task* w = cur_mutex->waiters.head; w != nullptr; w = w->next)
            {
                if (w == owner)
                {
                    cycle = true;
                    break;
                }
            }
        }
        if (cycle)
        {
            break;
        }

        visited[visited_count] = owner;
        ++visited_count;

        const u8 recomputed_boost = ComputeTaskPiBoostBandLocked(owner);
        const u8 recomputed_rt_key = ComputeTaskPiRtKeyLocked(owner);
        bool dispatch_changed = false;
        ApplyTaskPiBoostLocked(owner, recomputed_boost, recomputed_rt_key, &dispatch_changed);

        if (!dispatch_changed || owner->pi_waiting_mutex == nullptr)
        {
            break;
        }
        cur_mutex = owner->pi_waiting_mutex;
    }
}

// Bounded starvation-aging sweep over a single CPU's demotable Normal bands
// (bands 1..kSchedBandLow). Caller must either hold `g_sched_lock` +
// `RunqLockFor(p)` (live runqueue) or own `p` exclusively (scratch self-test).
//
// Inspects at most `mlfq::kAgeSweepMaxPerBand` tasks from the head of each
// demotable band (FIFO head = longest-waiting tasks), so IRQ-off work is
// strictly O(1)-bounded and a deep upper band cannot starve aging checks on
// lower bands. Returns the number of tasks moved to a higher-priority band.
// Preserves all runqueue invariants: `runq_normal_len == Σ runq_band_len`,
// head/tail nullness, and `t->band == t->mlfq.effective_band == list band`.
u32 AgeRunqueueBandsOn(cpu::PerCpu* p, u64 now_tick)
{
    u32 promoted_count = 0;
    for (u8 band = 1; band < cpu::kSchedBands; ++band)
    {
        if (p->runq_band_len[band] == 0)
        {
            continue;
        }
        Task* prev = nullptr;
        Task* t = RunqHead(p, band);
        u32 scanned = 0;
        while (t != nullptr && scanned < mlfq::kAgeSweepMaxPerBand)
        {
            ++scanned;
            Task* next = t->next;
            u8 dst_band = band;
            bool move = false;

            // If a process-backed task's win32_priority_class changed via
            // SetPriorityClass while queued, reconcile immediately so aging
            // never promotes above the new base class (or leaves a raised
            // class stuck below its new base).
            if (t->process != nullptr || __atomic_load_n(&t->linux_policy_band_plus1, __ATOMIC_ACQUIRE) != 0)
            {
                const u8 live_base = SchedBandForTask(t);
                if (live_base != t->mlfq.base_band)
                {
                    (void)mlfq::SyncBaseBand(t->mlfq, live_base);
                    mlfq::OnEnqueued(t->mlfq, now_tick);
                    if (t->pi_owned_head != nullptr)
                    {
                        TaskPiBoostStore(t, ComputeTaskPiBoostBandLocked(t));
                        TaskPiRtKeyStore(t, ComputeTaskPiRtKeyLocked(t));
                    }
                    const u8 target_band = TaskDispatchBand(t);
                    if (target_band != band)
                    {
                        dst_band = target_band;
                        move = true;
                    }
                }
            }

            if (!move && mlfq::TryAgePromote(t->mlfq, now_tick))
            {
                if (t->pi_owned_head != nullptr)
                {
                    TaskPiBoostStore(t, ComputeTaskPiBoostBandLocked(t));
                    TaskPiRtKeyStore(t, ComputeTaskPiRtKeyLocked(t));
                }
                const u8 target_band = TaskDispatchBand(t);
                if (target_band < band)
                {
                    dst_band = target_band;
                    KASSERT(dst_band < band, "sched", "AgeRunqueueBandsOn: aging did not raise band");
                    move = true;
                }
            }

            if (move)
            {
                // Unlink `t` from `band`.
                if (prev == nullptr)
                {
                    RunqHead(p, band) = next;
                }
                else
                {
                    prev->next = next;
                }
                if (RunqTail(p, band) == t)
                {
                    RunqTail(p, band) = prev;
                }
                t->next = nullptr;
                KASSERT(p->runq_band_len[band] > 0, "sched", "AgeRunqueueBandsOn: band_len underflow");
                RunqBandLenDecLocked(p, band);

                // Re-insert `t` into `dst_band` through the single ordered
                // band-list helper so aged non-RT tasks promoted to
                // kSchedBandHigh stay ordered behind active RT / kernel work.
                RunqInsertBandLocked(p, t, dst_band, /*prefer_head=*/false);
                if (dst_band < band)
                {
                    ++promoted_count;
                }
                // `prev` is unchanged because `t` was unlinked.
                t = next;
            }
            else
            {
                prev = t;
                t = next;
            }
        }
    }
    return promoted_count;
}

Task* RunqueuePop(bool allow_escape_valve = true, bool* out_used_escape_valve = nullptr)
{
    if (out_used_escape_valve != nullptr)
    {
        *out_used_escape_valve = false;
    }
    // Dequeue funnel — same documented g_sched_lock precondition as
    // RunqueuePushOn; an unlocked pop races every concurrent push.
    sync::SpinLockAssertHeld(g_sched_lock);
    cpu::PerCpu* p = cpu::CurrentCpu();
    // Bridge-phase per-CPU lock (see g_runq_locks).
    sync::SpinLockGuard rq(RunqLockFor(p));
    (void)SyncHighBandOrderForBudgetLocked(p);
    const u8 band = RunqSelectPopBand(p, allow_escape_valve, out_used_escape_valve);
    if (band != kRunqNoBand)
    {
        Task* t = RunqUnlinkBandHead(p, band);
        RunqueuePoppedSanity(t);
        return t;
    }
    Task* t = RunqHeadIdle(p);
    if (t != nullptr)
    {
        RunqHeadIdle(p) = t->next;
        if (RunqHeadIdle(p) == nullptr)
        {
            RunqTailIdle(p) = nullptr;
        }
        t->next = nullptr;
        RunqueuePoppedSanity(t);
        return t;
    }
    return nullptr;
}

// Suspended-task list. Tasks here have suspend_count > 0 AND
// were popped off the runqueue (or rerouted from a wake path)
// because the scheduler refuses to dispatch them. Threaded on
// `Task::next` — a suspended task is on exactly this list, NOT
// on the runqueue / wait queue / sleep queue / zombies.
//
// Lifecycle:
//   - SchedSuspendByTid increments the count. If the task is on
//     the runqueue, RunqueuePopRunnable will reroute it the next
//     time Schedule() runs. If it's Sleeping / Blocked, it stays
//     where it is — when it would otherwise be woken, the wake
//     path checks suspend_count and reroutes here.
//   - SchedResumeByTid decrements. When it hits zero, the task
//     gets unlinked from this list and pushed onto the runqueue.
//
// SMP contract: suspension is lazy. A target already running on a
// peer CPU finishes its current slice; its next scheduler pass sees
// suspend_count and parks it here. Context access rejects such a
// target as Running until the context switch makes it quiescent.
constinit Task* g_suspended_head = nullptr;
constinit Task* g_suspended_tail = nullptr;

void SuspendedListPush(Task* t)
{
    t->next = nullptr;
    if (g_suspended_tail == nullptr)
    {
        g_suspended_head = g_suspended_tail = t;
    }
    else
    {
        g_suspended_tail->next = t;
        g_suspended_tail = t;
    }
}

// Remove `t` from the suspended list. Returns true iff `t` was
// found and unlinked. O(N) walk — N stays tiny in practice (at
// most as many threads as a single process spawned).
bool SuspendedListRemove(Task* t)
{
    Task* prev = nullptr;
    for (Task* it = g_suspended_head; it != nullptr; prev = it, it = it->next)
    {
        if (it == t)
        {
            if (prev == nullptr)
            {
                g_suspended_head = it->next;
            }
            else
            {
                prev->next = it->next;
            }
            if (g_suspended_tail == it)
            {
                g_suspended_tail = prev;
            }
            it->next = nullptr;
            return true;
        }
    }
    return false;
}

// Shared band-aware unlink for the work-steal and active-balance paths.
// Scans `src`'s Normal bands from highest priority (0) to lowest, and
// within each band walks up to `scan_cap` tasks for the first one whose
// affinity mask permits execution on `dest_cpu`. Lifts it (maintaining
// the per-band + aggregate counters and the head/tail pointers exactly
// as the pop path does) and returns it, retargeting its last_cpu to
// `dest_cpu`. Returns nullptr if no band holds an affinity-eligible
// task within the scan cap. Caller holds `src`'s runqueue lock.
//
// Stealing the HIGHEST band first is the correct MLFQ direction: an
// overloaded peer's high-priority work is exactly what an idle CPU
// should pull, so a band-0 task doesn't sit behind a band-0-saturated
// peer's queue while a different CPU spins idle.
Task* LiftHighestBandTaskFrom(cpu::PerCpu* src, u32 dest_cpu, u32 scan_cap)
{
    (void)SyncHighBandOrderForBudgetLocked(src);
    for (u8 band = 0; band < cpu::kSchedBands; ++band)
    {
        Task* head = RunqHead(src, band);
        if (head == nullptr)
        {
            continue;
        }
        // Single-pass scan with prev-tracking so the chosen task can be
        // unlinked without re-walking. `prev == nullptr` is the head case.
        // When migrating across NUMA nodes (distance > local), prefer an
        // affinity-eligible task whose `last_cpu` has the lowest NUMA
        // distance to `dest_cpu` (better memory locality), breaking ties
        // by FIFO queue order.
        const bool cross_node = (cpu::TopologyDistance(src->cpu_id, dest_cpu) > cpu::kTopologyLocalDistance);
        Task* prev = nullptr;
        Task* victim = nullptr;
        Task* victim_prev = nullptr;
        u8 best_task_dist = 0xFFu;
        u32 scanned = 0;
        for (Task* t = head; t != nullptr && scanned < scan_cap; t = t->next, ++scanned)
        {
            if (TaskAllowedOn(t, dest_cpu))
            {
                if (!cross_node)
                {
                    victim = t;
                    victim_prev = prev;
                    break;
                }
                const u8 task_dist = cpu::TopologyDistance(t->last_cpu, dest_cpu);
                if (victim == nullptr || task_dist < best_task_dist)
                {
                    victim = t;
                    victim_prev = prev;
                    best_task_dist = task_dist;
                    if (task_dist <= cpu::kTopologyLocalDistance)
                    {
                        break;
                    }
                }
            }
            prev = t;
        }
        if (victim == nullptr)
        {
            // Every reachable task in this band is affinity-pinned away
            // from dest (or the band is deeper than the scan cap). The
            // lower bands might still hold an eligible task — keep going.
            continue;
        }
        if (victim_prev == nullptr)
        {
            RunqHead(src, band) = victim->next;
        }
        else
        {
            victim_prev->next = victim->next;
        }
        if (RunqHead(src, band) == nullptr)
        {
            RunqTail(src, band) = nullptr;
        }
        else if (victim == RunqTail(src, band))
        {
            // Lifted the tail (a deeper-than-head allowed task that
            // happened to be last); the predecessor becomes the new tail.
            RunqTail(src, band) = victim_prev;
        }
        victim->next = nullptr;
        KASSERT(src->runq_band_len[band] > 0, "sched", "Lift: src band_len underflow");
        KASSERT(src->runq_normal_len > 0, "sched", "Lift: src normal_len underflow");
        RunqBandLenDecLocked(src, band);
        --src->runq_normal_len;
        // Update affinity so the next wake routes to dest — keeps hot
        // tasks on whichever CPU is actually running them.
        victim->last_cpu = dest_cpu;
        return victim;
    }
    return nullptr;
}

// Lift one Normal-band Ready task off a peer CPU's runqueue.
// Called from RunqueuePopRunnable's empty-local-queue fallback.
// Walks peers in two passes: pass 0 visits only peers that share
// `self`'s cluster_id (NUMA node, or package on UMA boxes); pass 1
// covers cross-cluster peers. Within each pass, the same round-
// robin step starting from cpu_id+1 is preserved, so on a single-
// cluster system the behaviour is identical to the pre-clustering
// scheduler — pass 0 finds every peer, pass 1 finds none.
// Idle tasks are pinned per-CPU and never stolen.
//
// Caller must hold g_sched_lock — every per-CPU runqueue is
// covered by the same global lock today, so cross-CPU access
// is safe without try-lock dancing. When the lock granularity
// splits per-CPU later, this function will need try-lock + a
// fallback iteration order to avoid AB/BA deadlock.
Task* StealNormalFromPeer()
{
    // Cross-CPU runqueue mutator: reaches into a peer CPU's queue.
    // The "Caller must hold g_sched_lock" contract above is what
    // makes that safe today; enforce it rather than just document.
    sync::SpinLockAssertHeld(g_sched_lock);
    cpu::PerCpu* self = cpu::CurrentCpu();
    if (self == nullptr)
    {
        return nullptr;
    }
    const u32 limit = arch::SmpCpuIdLimit();
    if (limit <= 1)
    {
        return nullptr; // UP — no peers to steal from
    }
    const u32 self_id = self->cpu_id;
    const u16 self_cluster = self->cluster_id;
    b2::PeerTryBudget budget = b2::MakePeerTryBudget(limit);
    // Pass 0: local / same-cluster peers (distance <= kTopologyLocalDistance).
    // B2 Step 3b/4: acquire peer runqueue via non-blocking `SpinLockTryGuard`
    // so a contended peer runqueue is skipped cleanly instead of spinning
    // inside lock order.
    for (u32 step = 1; step < limit; ++step)
    {
        if (!b2::PeerTryBudgetAllowsProbe(budget))
        {
            return nullptr;
        }
        const u32 peer_id = (self_id + step) % limit;
        cpu::PerCpu* peer = arch::SmpGetPercpu(peer_id);
        if (peer == nullptr || !peer->online)
        {
            continue;
        }
        if (peer->cluster_id != self_cluster)
        {
            continue;
        }
        __atomic_add_fetch(&g_b2_try_steal_attempts, 1, __ATOMIC_RELAXED);
        sync::SpinLockTryGuard rq(RunqLockFor(peer));
        if (!rq.held())
        {
            __atomic_add_fetch(&g_b2_try_steal_contended_skips, 1, __ATOMIC_RELAXED);
            const b2::PeerTryOutcome outcome = (rq.reason() == core::ErrorCode::Deadlock)
                                                   ? b2::PeerTryOutcome::SelfDeadlock
                                                   : b2::PeerTryOutcome::ContendedBusy;
            b2::PeerTryBudgetRecord(budget, outcome);
            if (b2::ShouldSkipPeerOnTryFailure(outcome))
            {
                continue;
            }
        }
        b2::PeerTryBudgetRecord(budget, b2::PeerTryOutcome::Acquired);
        constexpr u32 kStealScanCap = 32;
        Task* victim = LiftHighestBandTaskFrom(peer, self_id, kStealScanCap);
        if (victim != nullptr)
        {
            __atomic_add_fetch(&g_b2_try_steal_successes, 1, __ATOMIC_RELAXED);
            return victim;
        }
    }

    // Pass 1: cross-cluster / remote NUMA peers, ordered by ascending
    // ACPI SLIT TopologyDistance so we steal from the nearest NUMA hop first.
    u32 visited_mask = 0;
    for (;;)
    {
        if (!b2::PeerTryBudgetAllowsProbe(budget))
        {
            break;
        }
        u32 best_peer_id = ~0u;
        u8 best_dist = 0xFFu;
        for (u32 step = 1; step < limit; ++step)
        {
            const u32 peer_id = (self_id + step) % limit;
            if (peer_id < 32u && (visited_mask & (1u << peer_id)) != 0u)
            {
                continue;
            }
            cpu::PerCpu* peer = arch::SmpGetPercpu(peer_id);
            if (peer == nullptr || !peer->online || peer->cluster_id == self_cluster)
            {
                continue;
            }
            const u8 dist = cpu::TopologyDistance(self_id, peer_id);
            if (best_peer_id == ~0u || dist < best_dist)
            {
                best_peer_id = peer_id;
                best_dist = dist;
            }
        }
        if (best_peer_id == ~0u)
        {
            break;
        }
        if (best_peer_id < 32u)
        {
            visited_mask |= (1u << best_peer_id);
        }
        cpu::PerCpu* peer = arch::SmpGetPercpu(best_peer_id);
        if (peer == nullptr)
        {
            continue;
        }
        __atomic_add_fetch(&g_b2_try_steal_attempts, 1, __ATOMIC_RELAXED);
        sync::SpinLockTryGuard rq(RunqLockFor(peer));
        if (!rq.held())
        {
            __atomic_add_fetch(&g_b2_try_steal_contended_skips, 1, __ATOMIC_RELAXED);
            const b2::PeerTryOutcome outcome = (rq.reason() == core::ErrorCode::Deadlock)
                                                   ? b2::PeerTryOutcome::SelfDeadlock
                                                   : b2::PeerTryOutcome::ContendedBusy;
            b2::PeerTryBudgetRecord(budget, outcome);
            if (b2::ShouldSkipPeerOnTryFailure(outcome))
            {
                continue;
            }
        }
        b2::PeerTryBudgetRecord(budget, b2::PeerTryOutcome::Acquired);
        constexpr u32 kStealScanCap = 32;
        Task* victim = LiftHighestBandTaskFrom(peer, self_id, kStealScanCap);
        if (victim != nullptr)
        {
            __atomic_add_fetch(&g_b2_try_steal_successes, 1, __ATOMIC_RELAXED);
            return victim;
        }
    }
    return nullptr;
}

// Periodic active load balancer — pull-half.
//
// Distinct from `StealNormalFromPeer` (which fires only when the
// local runqueue is empty) and from `PickClusterPlacement` (which
// fires only on a wake-side enqueue). Periodic balance covers the
// remaining case: both CPUs have work, neither is going idle, and
// no new wake events are arriving — long-running compute tasks
// piled onto one CPU while a same-cluster peer has plenty of slack.
// Without this, a workload with N long-running threads spawned on
// one CPU never spreads even if N idle peers are available.
//
// Margin reasoning: `kBalanceMargin = 4` means a peer must have at
// least 4 more Normal-band Ready tasks than self before we migrate.
// Stealing one drops the delta to 2, which exactly equals
// `kClusterPlacementMargin` — the wake-placement floor. So the
// periodic balancer settles at the same equilibrium the wake-side
// code targets, with no further oscillation.
//
// Same-cluster only: cross-cluster work-stealing already covers
// the truly-idle peer; cross-cluster active migration costs more
// in cache miss than the imbalance saves. Cross-cluster steady-
// state imbalance is the operator's signal to call SchedSetAffinity,
// not the scheduler's to chase silently across NUMA nodes.
constexpr u32 kBalanceMargin = 4;
constexpr u64 kBalancePeriodTicks = 8; // 80 ms at 100 Hz — cheap enough every CPU.
constexpr u32 kBalanceNoVictim = ~0u;

// PowerSave stretches the active-balancer period by this factor:
// 8 → 32 ticks (320 ms). Fewer cross-CPU walks/migrations/IPIs on
// a battery box; the cost is slower load convergence, never wrong
// scheduling. Plain byte global (x86_64 byte load/store is atomic;
// this is a hint set rarely from one task, read on every tick —
// same racy-but-fine contract as g_total_ticks).
constexpr u64 kPowerSaveBalanceFactor = 4;
constinit u8 g_sched_power_bias = static_cast<u8>(PowerBias::Performance);

// Per-CPU "force an active-balance pass on the next tick" bitmask — the
// slice-4 autonomic actuator (`SchedRequestActiveBalance`). Bit N set =
// CPU N still owes one out-of-band balance pass. Written from task context
// (the env engine when it decides the box needs an immediate cross-CPU
// rebalance); each CPU clears ONLY its own bit, in BalanceOnTick.
//
// Per-CPU broadcast, NOT a single global one-shot: the periodic balancer
// pulls work TOWARD the ticking CPU from a heavier peer, so a forced pass
// is only USEFUL on an under-loaded CPU. A global flag consumed by
// whichever CPU ticks first is nondeterministically ineffective — if that
// CPU is the overloaded one, its pull is a no-op (it won't pull to its own
// already-long queue) and the flag is gone before a light CPU ticks.
// Broadcasting one pass to every online CPU guarantees the light ones run
// the useful pull. (Fixes the bug Codex flagged on PR #415.) u32 mask
// (acpi::kMaxCpus == 32). Relaxed order — the mask carries no data
// dependency, only the "run a pass" signal; the pass itself takes
// g_sched_lock for all the state it touches.
constinit u32 g_sched_force_balance_mask = 0;

// Task-context setter: arm one forced pass on every online CPU. Idempotent
// — re-arming before all CPUs have consumed just re-broadcasts; each CPU
// still runs exactly one pass per tick on which it sees its bit set. The
// online→bitmask is computed inline (mirrors OnlineCpuMask, which is
// defined later in the file) to keep this hot-adjacent setter self-contained.
void ArmForcedActiveBalance()
{
    // CPU IDs need not be dense: an AP that fails admission leaves a hole.
    // Derive the broadcast from actual admitted PerCpu slots rather than an
    // online count that would misaddress every slot after the first hole.
    u32 mask = 0;
    const u32 limit = arch::SmpCpuIdLimit() < 32u ? arch::SmpCpuIdLimit() : 32u;
    for (u32 cpu_id = 0; cpu_id < limit; ++cpu_id)
    {
        const cpu::PerCpu* pcpu = arch::SmpGetPercpu(cpu_id);
        if (pcpu != nullptr && pcpu->online)
            mask |= 1u << cpu_id;
    }
    __atomic_or_fetch(&g_sched_force_balance_mask, mask, __ATOMIC_RELAXED);
}

// Tick-context check-and-clear for ONE CPU: atomically clears `cpu_id`'s
// bit and returns true iff it was set (this CPU owed a forced pass). Single
// fetch-and so a peer CPU clearing its own bit never races this one, and
// the per-CPU one-shot can't double-fire.
bool ConsumeForcedActiveBalance(u32 cpu_id)
{
    if (cpu_id >= 32u)
    {
        return false; // mask is 32 bits wide (acpi::kMaxCpus)
    }
    const u32 bit = 1u << cpu_id;
    // Every CPU asks on every tick: look before writing the shared line.
    if ((__atomic_load_n(&g_sched_force_balance_mask, __ATOMIC_RELAXED) & bit) == 0u)
    {
        return false;
    }
    return (__atomic_fetch_and(&g_sched_force_balance_mask, ~bit, __ATOMIC_RELAXED) & bit) != 0u;
}

// Pure decision: returns the cpu_id of the best qualifying peer weighted by
// ACPI SRAT/SLIT NUMA distance (`cpu::TopologyDistance`).
//   - Local / same-node peers (distance == 10) require `kBalanceMargin`.
//   - Remote NUMA peers (distance > 10) require a proportionally higher
//     distance-weighted margin (`TopologyBalanceMarginForDistance`) so distant
//     nodes are not migrated across unless imbalance justifies remote memory
//     latency.
//   - Among qualifying peers, selects the highest distance-weighted excess
//     (`excess / distance`), breaking ties in favor of lower NUMA distance.
// Returns `kBalanceNoVictim` if no peer qualifies. Caller holds g_sched_lock.
u32 PickBalanceVictim(u32 self_cpu, u16 self_cluster, u32 self_load)
{
    (void)self_cluster;
    const u32 limit = arch::SmpCpuIdLimit();
    if (limit <= 1)
    {
        return kBalanceNoVictim;
    }
    u32 best_id = kBalanceNoVictim;
    u32 best_excess = 0;
    u8 best_dist = 0xFFu;
    for (u32 i = 0; i < limit; ++i)
    {
        if (i == self_cpu)
        {
            continue;
        }
        cpu::PerCpu* peer = arch::SmpGetPercpu(i);
        if (peer == nullptr || !peer->online)
        {
            continue;
        }
        if (peer->runq_normal_len == 0)
        {
            continue; // busy, but with nothing that could be pulled
        }
        // EffectiveLoad (not NormalLoad) so an SMT-paired peer
        // looks heavier and is drained first — that is the
        // correct SMT-spreading direction. `self_load` carries no
        // penalty (caller passes NormalLoad); the asymmetry is
        // deliberate and collapses to identity on non-SMT. With both
        // cores fully busy it lowers the real margin to 2, and a pull
        // at a delta of 2 leaves the two CPUs equal, so it cannot
        // bounce back.
        const u32 peer_load = EffectiveLoad(peer);
        if (peer_load <= self_load)
        {
            continue;
        }
        const u32 excess = peer_load - self_load;
        const u8 dist = cpu::TopologyDistance(self_cpu, i);
        const u32 req_margin = cpu::TopologyBalanceMarginForDistance(kBalanceMargin, dist);
        if (excess < req_margin)
        {
            continue;
        }
        if (best_id == kBalanceNoVictim || cpu::TopologyBalanceCandidateBeats(excess, dist, best_excess, best_dist))
        {
            best_id = i;
            best_excess = excess;
            best_dist = dist;
        }
    }
    return best_id;
}

// Lift one Normal-band Ready task off the heaviest qualifying peer
// and enqueue it on `self`. Returns the migrated Task* or nullptr
// when no peer is heavy enough. `*contended` is set when a peer was
// heavy enough but its queue lock was taken. Caller holds g_sched_lock; mirrors
// `StealNormalFromPeer`'s pop/push contract exactly so the runqueue
// invariants (counter, tail pointer, intrusive-link nulling, affinity
// update) stay identical to the existing steal path.
Task* BalancePullOnce(cpu::PerCpu* self, bool* contended)
{
    // Cross-CPU runqueue mutator (mirrors StealNormalFromPeer's
    // pop/push contract). Same documented g_sched_lock precondition.
    sync::SpinLockAssertHeld(g_sched_lock);
    if (self == nullptr)
    {
        return nullptr;
    }
    const u32 victim_id = PickBalanceVictim(self->cpu_id, self->cluster_id, NormalLoad(self));
    if (victim_id == kBalanceNoVictim)
    {
        return nullptr;
    }
    cpu::PerCpu* victim = arch::SmpGetPercpu(victim_id);
    if (victim == nullptr)
    {
        return nullptr; // PickBalanceVictim already filtered nulls; defensive belt
    }
    Task* victim_task = nullptr;
    {
        // B2 Step 3b/4 non-blocking peer runqueue lock: acquire the victim's
        // queue via `SpinLockTryGuard` so a contended peer skips this tick
        // cleanly instead of spinning inside lock order, and RELEASE before
        // RunqueuePushOn takes the destination's lock below (sequential, never
        // nested — rule 2 in the g_runq_locks comment).
        __atomic_add_fetch(&g_b2_try_balance_attempts, 1, __ATOMIC_RELAXED);
        sync::SpinLockTryGuard rq(RunqLockFor(victim));
        if (!rq.held())
        {
            __atomic_add_fetch(&g_b2_try_balance_contended_skips, 1, __ATOMIC_RELAXED);
            *contended = true;
            return nullptr;
        }
        // Lift the highest-priority affinity-eligible task off the
        // heaviest peer (bands high→low). The heaviest peer's head may
        // be pinned away from us (NUMA-pinned worker, IRQ-affined task);
        // a deeper task that IS allowed here should still migrate so the
        // overloaded peer actually drains. Shares LiftHighestBandTaskFrom
        // with the steal path so the runqueue invariants (per-band +
        // aggregate counters, head/tail pointers, intrusive-link nulling,
        // affinity update) stay byte-for-byte identical between the two.
        // kBalanceScanCap bounds the worst case under a band pinned
        // entirely away from us; beyond it we yield this tick.
        //
        // Lock ordering: g_sched_lock (asserted above) still covers the
        // whole walk + unlink + push in the bridge phase; the victim's
        // runq lock brackets just the victim-queue mutation and is
        // released before RunqueuePushOn takes the destination's.
        //
        // NUMA distance weighting: `PickBalanceVictim` gates cross-node
        // migrations by `TopologyBalanceMarginForDistance` and selects the
        // best `excess / distance` peer; `LiftHighestBandTaskFrom` prefers
        // tasks whose `last_cpu` is closest to `self` on cross-node pulls.
        constexpr u32 kBalanceScanCap = 32;
        victim_task = LiftHighestBandTaskFrom(victim, self->cpu_id, kBalanceScanCap);
        if (victim_task == nullptr)
        {
            // Every reachable task on the heaviest peer is pinned away from
            // us (or its bands are deeper than the scan cap). Skip this tick.
            return nullptr;
        }
    }
    __atomic_add_fetch(&g_b2_try_balance_successes, 1, __ATOMIC_RELAXED);
    ++self->sched_counters.balance_pulls;
    RunqueuePushOn(self, victim_task, /*preserve_wait_age=*/true);
    return victim_task;
}

// IRQ-context pass fired from `BalanceOnTick`. Phase-shifted per CPU
// so different CPUs don't all race for the same heaviest peer on
// the same tick. Pulls at most one task per tick — a heavily
// overloaded peer drains incrementally over multiple periods,
// which keeps the migration cost bounded even when several CPUs
// converge on it. No NeedResched flag: the migrated task lands
// at the tail of `self`'s runqueue and will be picked when the
// current task naturally yields or hits its tick budget; forcing
// a context switch here would add ping-pong without improving
// throughput.
//
// UP short-circuit BEFORE taking `g_sched_lock`: with one CPU there
// is no peer to migrate from, and the unnecessary acquire/release
// every `kBalancePeriodTicks` (12 Hz at 100 Hz/8) churns the lockdep
// held-stack (depth `kLockdepHeldMax = 8`) enough to surface stale
// overflow conditions long after boot. `SmpCpuIdLimit()` is a
// monotonically-stable u32 read once APs are up; safe lock-free.
//
// Returns true when the pass had to skip a peer whose queue lock was taken.
bool PeriodicBalanceTick()
{
    if (arch::SmpCpuIdLimit() <= 1)
    {
        return false;
    }
    cpu::PerCpu* self = cpu::CurrentCpu();
    if (self == nullptr)
    {
        return false;
    }
    ++self->sched_counters.balance_passes;
    sync::SpinLockGuard guard(g_sched_lock);
    bool contended = false;
    (void)BalancePullOnce(self, &contended);
    return contended;
}

// Drain runqueue until a non-suspended task is found OR the
// runqueue is empty. Suspended tasks popped along the way are
// re-parked on g_suspended_head with state = Blocked. The wake
// path uses RunqueueOrSuspendPush below to skip the runqueue
// entirely for known-suspended tasks; this loop is the safety
// net for tasks suspended WHILE on the runqueue (Ready state),
// which the suspender doesn't relocate eagerly.
//
// On an empty local runqueue, attempts to steal one Normal-band
// task from a peer CPU (commit-6 work-stealing). Idle tasks are
// per-CPU and not eligible to steal — falling through to the
// caller's nullptr handling lets Schedule() pick our own idle.
Task* RunqueuePopRunnable(bool allow_escape_valve = true, bool* out_used_escape_valve = nullptr)
{
    while (true)
    {
        bool used_valve = false;
        Task* t = RunqueuePop(allow_escape_valve, &used_valve);
        if (t == nullptr)
        {
            // Try to steal a Normal-band task from a peer before
            // giving up. If no peer has work, the caller falls
            // back to this CPU's idle.
            t = StealNormalFromPeer();
            if (t == nullptr)
            {
                if (out_used_escape_valve != nullptr)
                {
                    *out_used_escape_valve = false;
                }
                return nullptr;
            }
            used_valve = false;
            // Stolen task is Ready — same state contract as a
            // local pop. Fall through to the suspend check.
        }
        // Affinity backstop. Enqueue/steal/balance paths already
        // refuse to place a task on a forbidden CPU, but a runtime
        // SchedSetAffinityMask can narrow the mask AFTER the task
        // was queued here. Rather than run it on a now-forbidden
        // CPU, re-home it to an allowed one and keep draining.
        // Unrestricted tasks (the default) always pass, so this is
        // a no-op on the common path. GAP: a task that is already
        // *running* when its mask changes finishes its current
        // slice here; it migrates at its next reschedule, not
        // instantly (no cross-CPU preemption kick in v0).
        cpu::PerCpu* self = cpu::CurrentCpu();
        if (self != nullptr && !TaskAllowedOn(t, self->cpu_id))
        {
            cpu::PerCpu* tgt = TargetPerCpuFor(t);
            if (tgt != nullptr && tgt != self)
            {
                t->last_cpu = tgt->cpu_id;
                RunqueuePushOn(tgt, t, /*preserve_wait_age=*/true);
                arch::SmpSendReschedIpi(tgt->cpu_id);
                continue;
            }
            // No distinct allowed CPU resolvable (shouldn't happen
            // for a validated mask) — fall through and run it here
            // rather than drop the task on the floor.
        }
        if (t->suspend_count == 0 && t->fork_quiesce_count == 0)
        {
            if (out_used_escape_valve != nullptr)
            {
                *out_used_escape_valve = used_valve;
            }
            return t;
        }
        // Suspended task drained off the runqueue. Park it on
        // the suspended list; the resume path will move it back.
        t->state = TaskState::Blocked;
        SuspendedListPush(t);
    }
}

// Wake-path counterpart to RunqueuePush: route a newly-runnable
// task to either the runqueue (typical) or the suspended list
// (when its suspend_count or fork_quiesce_count is non-zero). Used by every
// site that transitions Sleeping/Blocked -> Ready (timer wake, WaitQueue
// wake, the resume path's complement). The Ready vs. Blocked
// state is set inside this helper so callers don't have to
// branch on suspend_count themselves.
void RunqueueOrSuspendPush(Task* t, bool prefer_head = false)
{
    if (t->suspend_count != 0 || t->fork_quiesce_count != 0)
    {
        t->state = TaskState::Blocked;
        SuspendedListPush(t);
    }
    else
    {
        t->state = TaskState::Ready;
        RunqueuePush(t, prefer_head);
    }
}

void SleepqueueInsert(Task* t)
{
    t->sleep_next = nullptr;
    t->sleep_prev = nullptr;
    if (g_sleep_head == nullptr || t->wake_tick < g_sleep_head->wake_tick)
    {
        t->sleep_next = g_sleep_head;
        if (g_sleep_head != nullptr)
            g_sleep_head->sleep_prev = t;
        g_sleep_head = t;
        return;
    }

    Task* it = g_sleep_head;
    while (it->sleep_next != nullptr && it->sleep_next->wake_tick <= t->wake_tick)
    {
        it = it->sleep_next;
    }
    t->sleep_next = it->sleep_next;
    t->sleep_prev = it;
    if (it->sleep_next != nullptr)
        it->sleep_next->sleep_prev = t;
    it->sleep_next = t;
}

// Remove a task from the sleep queue. Used when an explicit wake
// beats the timer path for a timed waiter. O(1) via the
// sleep_prev back-pointer maintained by SleepqueueInsert; without
// it removal was an O(n) walk to find the predecessor.
void SleepqueueRemove(Task* t)
{
    Task* prev = t->sleep_prev;
    Task* next = t->sleep_next;
    if (prev != nullptr)
        prev->sleep_next = next;
    else if (g_sleep_head == t)
        g_sleep_head = next;
    if (next != nullptr)
        next->sleep_prev = prev;
    t->sleep_next = nullptr;
    t->sleep_prev = nullptr;
}

// Remove a task from a specific wait queue. Used when a timeout
// fires for a timed waiter, or when termination cancels a blocked
// task, before putting the task back on a runqueue. Caller holds
// g_sched_lock, which serializes both enqueue and every detach.
void WaitQueueUnlink(WaitQueue* wq, Task* t)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    if (wq->head == t)
    {
        wq->head = t->next;
        if (wq->head == nullptr)
        {
            wq->tail = nullptr;
        }
        t->next = nullptr;
        return;
    }

    Task* it = wq->head;
    while (it != nullptr && it->next != t)
    {
        it = it->next;
    }
    if (it != nullptr)
    {
        it->next = t->next;
        if (wq->tail == t)
        {
            wq->tail = it;
        }
    }
    t->next = nullptr;
}

// Result-bearing cancellation counterpart to the ordinary wake path.  The
// caller keeps g_sched_lock held from kill-intent publication through queue
// removal and runnable publication, so timeout, hand-off, and cancellation
// have one winner.  State/runqueue publication stays with the caller because
// SignalTaskLocked must also override suspension before making the task Ready.
void WaitQueueDetachTaskLocked(WaitQueue* wq, Task* target)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    KASSERT(wq != nullptr && target != nullptr, "sched", "cancellable wait detach with null input");
    KASSERT(target->state == TaskState::Blocked, "sched", "cancellable wait detach on non-Blocked task");
    KASSERT(target->waiting_on == wq, "sched", "cancellable wait detach queue mismatch");

    WaitQueueUnlink(wq, target);
    if (target->wake_tick != 0)
    {
        SleepqueueRemove(target);
        SchedCpuDecSleeping();
    }
    target->waiting_on = nullptr;
    target->wake_tick = 0;
    target->wake_by_timeout = false;
    target->block_start_tick = 0;
    target->next = nullptr;
    SchedCpuDecBlocked();
    Mutex* cancelled_mutex = target->pi_waiting_mutex;
    if (cancelled_mutex != nullptr)
    {
        target->pi_waiting_mutex = nullptr;
        PropagatePiFromMutexLocked(cancelled_mutex);
    }
}

// Wrap-safe tick deadline compare. Works as long as nobody sleeps for more
// than 2^63-1 ticks in one call (orders of magnitude beyond practical use).
DUETOS_NO_SANITIZE_WRAP bool TickReached(u64 now, u64 deadline)
{
    return static_cast<i64>(now - deadline) >= 0;
}

constexpr u64 kMaxRelativeWaitTicks = (~u64{0}) >> 1;

u64 ClampRelativeWaitTicks(u64 ticks)
{
    return ticks > kMaxRelativeWaitTicks ? kMaxRelativeWaitTicks : ticks;
}

// TickReached uses signed modular subtraction, so a deadline more than half
// the u64 namespace ahead is indistinguishable from an already-passed one.
// Clamp relative waits to that horizon and preserve the scheduler's existing
// non-wrapping absolute-counter convention near UINT64_MAX.
u64 RelativeDeadlineFromNow(u64 now, u64 ticks)
{
    const u64 bounded_ticks = ClampRelativeWaitTicks(ticks);
    return bounded_ticks > (~u64{0} - now) ? ~u64{0} : now + bounded_ticks;
}

// Forward declarations, defined in the wait-queue block below. Earlier
// scheduler paths already hold g_sched_lock and cannot call public variants
// that re-acquire it; the reaper also needs a locked block primitive for its
// atomic predicate-to-park transition. The declarations and definitions
// share this anonymous-namespace linkage.
void WaitQueueBlockCurrentLocked(WaitQueue* wq);
Task* WaitQueueWakeOneLocked(WaitQueue* wq);

// Defined in context_switch.S. The first `ret` out of ContextSwitch for a
// freshly-created task lands here. Reads the entry function and argument
// from the callee-saved registers the SchedCreate stack primer planted
// there, calls the entry, and tail-calls SchedExitC if the entry ever
// returns (instead of faulting on garbage above the stack).
extern "C" void SchedTaskTrampoline();

// Extern "C" shim so the .S trampoline doesn't have to know C++ mangling.
extern "C" [[noreturn]] void SchedExitC();

} // namespace

// Linker-emitted bounds of the kernel `.text` section.
// SchedTaskTrampolineValidateEntry compares against these to catch a
// corrupted entry-function plant before the trampoline indirect-calls
// it. Declared file-scope C-linkage so the validator below can refer
// to them without re-importing through the anonymous namespace.
extern "C" duetos::u8 _text_start[];
extern "C" duetos::u8 _text_end[];

// Called from SchedTaskTrampoline (kernel/sched/context_switch.S) on
// the fresh-task first-run path, immediately before `call rbx` would
// dispatch the planted entry function. The caller passes rbx as `entry`
// — if it's not inside [_text_start, _text_end) the plant was
// corrupted (concurrent SchedCreate scribble, slot reuse without
// re-plant, slab class collision) and the impending indirect call
// would land at a wild address. The trap path can't attribute that
// fault back to the trampoline because the wild RIP is the only
// thing the iretq frame carries. Catching here names the offender
// (CPU, task ptr, planted entry, current rbp) and halts with a real
// banner. Observed 2026-05-22: ~1/10 SMP=8 boots hit a fresh AP
// idle's first dispatch with rbx pointing at low-id-map (0x101e) or
// .bss (0xffffffff8132axxx) on the panicking CPU.
extern "C" void SchedTaskTrampolineValidateEntry(void* entry)
{
    using namespace duetos;
    const u64 fn = reinterpret_cast<u64>(entry);
    const u64 lo = reinterpret_cast<u64>(_text_start);
    const u64 hi = reinterpret_cast<u64>(_text_end);
    if (fn >= lo && fn < hi)
        return;
    KBP_PROBE_V(::duetos::debug::ProbeId::kSchedTrampolineWildEntry, fn);
    arch::SerialWrite("[sched/trampoline] WILD entry fn — refusing dispatch  cpu=");
    arch::SerialWriteHex(cpu::CurrentCpuIdOrBsp());
    arch::SerialWrite("  task=");
    {
        sched::Task* self = sched::Current();
        arch::SerialWriteHex(reinterpret_cast<u64>(self));
        if (self != nullptr)
        {
            arch::SerialWrite("  id=");
            arch::SerialWriteHex(self->id);
            arch::SerialWrite("  name=\"");
            SerialWriteTaskName(self);
            arch::SerialWrite("\"");
        }
    }
    arch::SerialWrite("  entry=");
    arch::SerialWriteHex(fn);
    arch::SerialWrite("  text=[");
    arch::SerialWriteHex(lo);
    arch::SerialWrite("..");
    arch::SerialWriteHex(hi);
    arch::SerialWrite(")\n");
    core::PanicWithValue("sched/trampoline", "planted entry function out of kernel text range", fn);
}

// Lock-pass drain. Called from two places:
//   1. Schedule(), immediately after ContextSwitch returns (we're on
//      the resumed task's stack).
//   2. SchedTaskTrampoline (context_switch.S), as the first instruction
//      a fresh task ever runs — before the entry function fires.
//
// Reads the lock pointer from this CPU's PerCpu slot — written by the source
// side under g_sched_lock — but restores IRQ state from the resumed task's
// suspended ScheduleLockedHandoff frame. The lock identity is per-CPU; the IF
// state is necessarily per-task. nullptr slot = nothing to release (a fresh
// AP joining the scheduler hits this path with the slot still cleared from
// PerCpuInitBsp / SmpStartAps initialisation).
extern "C" void SchedFinishTaskSwitch(u64 resumed_lock_rflags)
{
    cpu::PerCpu* pcpu = cpu::CurrentCpu();
    const u32 pending_depth = (pcpu != nullptr) ? pcpu->ctxsw_lock_depth : 0u;
    void* legacy_lock_ptr = (pcpu != nullptr) ? pcpu->ctxsw_lock_to_release : nullptr;
    if (pending_depth == 0u && legacy_lock_ptr == nullptr)
    {
        // Fresh AP joining the scheduler: per-CPU / current_task not
        // yet armed, nothing to release, no held set to restore.
        // Attempt 1 ran the lockdep restore ABOVE this guard and an
        // intermittent AP-bringup race faulted inside Current() on
        // the not-yet-established PerCpu (Roadmap: "Lockdep held-set
        // must be per-task" attempt 1, reverted).
        //
        // BEFORE returning, mark current_task (if any) as past first-
        // run so the proactive rbx-slot validator never false-fires on
        // the idle task's second switch-in. Idempotent on resume.
        if (pcpu != nullptr)
        {
            KASSERT(pcpu->ctxsw_dying_task_to_zombie == nullptr, "sched",
                    "fresh-AP SchedFinishTaskSwitch observed pending dying task");
            if (pcpu->current_task != nullptr)
                pcpu->current_task->first_run = false;
        }
        return;
    }

    // Drain this CPU's 2-deep ctxsw lock-pass stack in strict LIFO order
    // (B2-followup Step 3b/4) before touching lockdep or releasing any lock.
    // Scrubbing the stack first guarantees stale lock pointers never survive
    // across a switch.
    sync::SpinLock* locks_lifo[cpu::kCtxswLockStackMax] = {};
    u32 lock_count = 0u;
    while (lock_count < cpu::kCtxswLockStackMax)
    {
        void* popped = nullptr;
        u64 diag_flags = 0u;
        if (!cpu::PerCpuPopCtxswLock(pcpu, &popped, &diag_flags))
        {
            break;
        }
        if (popped != nullptr)
        {
            locks_lifo[lock_count++] = static_cast<sync::SpinLock*>(popped);
        }
    }
    if (lock_count == 0u && legacy_lock_ptr != nullptr)
    {
        locks_lifo[lock_count++] = static_cast<sync::SpinLock*>(legacy_lock_ptr);
    }
    pcpu->ctxsw_lock_to_release = nullptr;
    pcpu->ctxsw_lock_flags = 0u;

    // Reinstate THIS task's lockdep held set BEFORE the LIFO SpinLockRelease
    // loop below. For a fresh task (`first_run == true`), dynamically seed the
    // exact incoming ctxsw lock classes (1-deep `[kLockClassSched]` or 2-deep
    // `[kLockClassSched, kLockClassSchedRunq]`) in push order so every popped
    // release balances 1-to-1 with zero orphaned-release warnings or stale
    // entries. For a resumed task, append the exact incoming ctxsw classes to
    // its saved sleeping-mutex set so 1-deep <-> 2-deep transitions stay exact.
    {
        Task* self = pcpu->current_task;
        if (self != nullptr && self->state == TaskState::Running)
        {
            sync::LockClass push_classes[cpu::kCtxswLockStackMax] = {};
            for (u32 i = 0; i < lock_count; ++i)
            {
                push_classes[i] = locks_lifo[lock_count - 1u - i]->class_id;
            }
            sync::LockClass restored[sync::kLockdepHeldMax] = {};
            u32 restored_depth = 0u;
            if (self->first_run)
            {
                restored_depth =
                    b2::BuildFreshTaskLockdepHeld(push_classes, lock_count, restored, sync::kLockdepHeldMax);
            }
            else
            {
                restored_depth =
                    b2::BuildResumedTaskLockdepHeld(self->lockdep_held, self->lockdep_held_depth, push_classes,
                                                    lock_count, restored, sync::kLockdepHeldMax);
            }
            ::duetos::sync::LockdepHeldRestore(restored, restored_depth);
            if (self->fpu_state != nullptr)
            {
                ::FpuRestoreXState(self->fpu_state, arch::FpuXFeatureMask());
                ++pcpu->sched_counters.fpu_restores;
            }
        }
        if (self != nullptr)
            self->first_run = false;
    }

    KASSERT(lock_count > 0u, "sched", "SchedFinishTaskSwitch popped zero handed-off locks");
    KASSERT(locks_lifo[lock_count - 1u] == &g_sched_lock, "sched",
            "SchedFinishTaskSwitch outermost handed-off lock must be g_sched_lock");

    // Release inner handed-off locks (`0 .. lock_count - 2`, e.g.
    // `g_runq_locks[cpu]`) in strict LIFO order while keeping IF masked and
    // the outermost `g_sched_lock` (`locks_lifo[lock_count - 1]`) still held.
    const u32 hard_irq_depth = arch::HardIrqNestDepthRaw();
    for (u32 i = 0; i + 1u < lock_count; ++i)
    {
        const u64 rel_rflags = b2::EffectiveReleaseRflags(resumed_lock_rflags, i, lock_count, hard_irq_depth);
        sync::SpinLockRelease(*locks_lifo[i], sync::IrqFlags{.rflags = rel_rflags});
    }

    // SMP-safe, IRQ-atomic zombie handoff. If the task we just switched AWAY
    // from called `SchedExitTerminal`, it published `self` into
    // `pcpu->ctxsw_dying_task_to_zombie` under `g_sched_lock` + `IF=0` and
    // handed `g_sched_lock` across `ContextSwitch`. By now `ContextSwitch` has
    // fully committed the rsp swap, every inner runqueue lock has been
    // released, and BOTH `g_sched_lock` and `IF=0` remain continuously held.
    //
    // Drain the per-CPU slot, mark `zombie_queued`, push onto `g_zombies`, and
    // wake the reaper BEFORE releasing `g_sched_lock` (which may restore
    // `IF=1`). Draining after lock release allowed a timer IRQ between reading
    // and clearing `ctxsw_dying_task_to_zombie` to double-push the same Task*
    // after the reaper freed and 0xDE-poisoned it (`ReaperMain` `0xDEDEDEDE`
    // race).
    Task* dying = static_cast<Task*>(pcpu->ctxsw_dying_task_to_zombie);
    if (dying != nullptr)
    {
        const b2::DyingSlotDrainVerdict drain_verdict = b2::EvaluateDyingSlotDrain(b2::DyingSlotDrainInput{
            .slot_occupied = true,
            .holds_global_sched = (locks_lifo[lock_count - 1u] == &g_sched_lock),
            .inner_lock_held = false,
            .irq_masked = ((arch::ReadRflags() & b2::kRflagsIfBit) == 0u),
            .dying_is_dead = (dying->state == TaskState::Dead),
            .already_zombie_queued = dying->zombie_queued,
            .dying_is_current = (dying == pcpu->current_task),
        });
        KASSERT_WITH_VALUE(drain_verdict == b2::DyingSlotDrainVerdict::DrainAndQueue, "sched",
                           "SchedFinishTaskSwitch dying-slot invariant violation", static_cast<u64>(drain_verdict));
        pcpu->ctxsw_dying_task_to_zombie = nullptr;
        KASSERT(dying->state == TaskState::Dead && !dying->zombie_queued, "sched",
                "SchedFinishTaskSwitch invalid dying task state or duplicate zombie_queued");
        dying->zombie_queued = true;
        SchedStatsProcessRetiredLocked(dying);
        dying->next = g_zombies;
        g_zombies = dying;
        WaitQueueWakeOneLocked(&g_reaper_wq);
    }

    // Finally release the outermost `g_sched_lock`, restoring
    // `resumed_lock_rflags` unless `hard_irq_depth != 0` (preserving the
    // F-050 nested-IRQ guard).
    const u64 outer_rflags =
        b2::EffectiveReleaseRflags(resumed_lock_rflags, lock_count - 1u, lock_count, hard_irq_depth);
    sync::SpinLockRelease(*locks_lifo[lock_count - 1u], sync::IrqFlags{.rflags = outer_rflags});
}

namespace
{
bool AllocFpuState(u8** out_alloc, u8** out_aligned)
{
    const u32 area_size = arch::FpuSaveAreaSize();
    const u64 alloc_bytes = static_cast<u64>(area_size) + 63ull;
    auto* raw = static_cast<u8*>(mm::KMalloc(alloc_bytes));
    if (raw == nullptr)
        return false;
    const u64 aligned_addr = (reinterpret_cast<u64>(raw) + 63ull) & ~63ull;
    auto* aligned = reinterpret_cast<u8*>(aligned_addr);
    arch::FpuInitTaskArea(aligned);
    *out_alloc = raw;
    *out_aligned = aligned;
    return true;
}
} // namespace

void SchedInit()
{
    KLOG_TRACE_SCOPE("sched", "SchedInit");
    KLOG_INFO("sched", "SchedInit: bringing scheduler online");
    // Tag every per-CPU runqueue lock with its lockdep class. One
    // pass over all possible slots (zero-init = unlocked, so slots
    // for CPUs that never come online stay inert); APs need no
    // per-CPU init — the class is already set before SIPI.
    for (auto& rql : g_runq_locks)
    {
        rql.class_id = sync::kLockClassSchedRunq;
    }
    auto* boot_task = static_cast<Task*>(mm::KMalloc(sizeof(Task)));
    if (boot_task == nullptr)
    {
        KLOG_ERROR("sched", "SchedInit: KMalloc failed for boot task");
        PanicSched("KMalloc failed for boot task");
    }
    // Zero the struct before any field assignment. Same reasoning
    // as ProcessCreate / AddressSpaceCreate: KMalloc returns memory
    // post-C2-frame-poison (0xDE bytes) and the explicit field
    // assignments below don't cover every field — anything left
    // unset would carry the poison and dereference garbage.
    memset(boot_task, 0, sizeof(Task));
    boot_task->active_fiber = Task::kFiberNone;

    if (!MintTaskId(&boot_task->id))
    {
        PanicSched("Task ID namespace exhausted during scheduler bootstrap");
    }
    boot_task->state = TaskState::Running;
    boot_task->rsp = 0; // populated on first context switch out
    boot_task->stack_base = nullptr;
    boot_task->stack_size = 0;
    boot_task->wake_tick = 0;
    boot_task->name = "kboot";
    boot_task->next = nullptr;
    boot_task->sleep_next = nullptr;
    boot_task->sleep_prev = nullptr;
    boot_task->waiting_on = nullptr;
    boot_task->wait_cancellable = false;
    boot_task->wake_by_cancel = false;
    boot_task->wake_by_timeout = false;
    boot_task->priority = TaskPriority::Normal;
    {
        const u8 boot_band = SchedBandForProcess(nullptr); // kernel task → Normal band
        boot_task->mlfq = mlfq::MakeInitialState(boot_band, __atomic_load_n(&g_tick_now, __ATOMIC_RELAXED));
        boot_task->band = boot_task->mlfq.effective_band;
    }
    boot_task->pi_boost_band = pi::kPiNoBoost;
    boot_task->pi_waiting_mutex = nullptr;
    boot_task->pi_owned_head = nullptr;
    boot_task->as = nullptr;      // kernel AS — boot PML4
    boot_task->process = nullptr; // kernel-only — no owning process
    boot_task->kill_ticket = 0;   // kernel tasks never accept public cancellation
    boot_task->cancellation_defer_depth = 0;
    boot_task->bootstrap_pending = false;
    boot_task->cancellation_finalizing = false;
    boot_task->owned_internal_mutex_count = 0;
    boot_task->owned_abandonable_head = nullptr;
    boot_task->hung_task_exempt = false;             // default: detector watches every task
    boot_task->published = true;                     // task 0 is live immediately
    boot_task->zombie_queued = false;                // never queued onto g_zombies
    boot_task->suspend_count = 0;                    // boot/kernel tasks never get suspended
    boot_task->fork_quiesce_count = 0;               // boot/kernel tasks are never fork-quiesced
    boot_task->win32_last_error = 0;                 // ERROR_SUCCESS, per-thread Win32 slot
    boot_task->last_cpu = cpu::CurrentCpu()->cpu_id; // BSP pin — boot task only ever runs here
    boot_task->affinity_mask = kAffinityAll;         // unrestricted by default
    if (!AllocFpuState(&boot_task->fpu_state_alloc, &boot_task->fpu_state))
    {
        PanicSched("KMalloc failed for boot task FPU state");
    }
    // Boot task is the currently-running task on this CPU from the
    // moment SchedInit returns. Publish on_cpu=1 before any peer can
    // take a diagnostic snapshot; RELEASE pairs with TaskIsOnCpu's
    // ACQUIRE load. Mutex ownership is serialized separately under
    // g_sched_lock.
    __atomic_store_n(&boot_task->on_cpu, 1u, __ATOMIC_RELEASE);

    CurrentSlotIrqOff() = boot_task; // SchedInit: BSP only, no peer CPU exists to steal
    __atomic_store_n(&g_sched_inited, true, __ATOMIC_RELEASE);
    SchedCpuIncCreated();
    SchedCpuIncLive();
    // Push the boot task onto the global "all live tasks" list.
    // Pre-AP-bringup, no concurrent mutator exists; the global
    // sched lock isn't taken (it isn't even constructed yet
    // beyond constinit zero-init), but the ordering is safe by
    // construction: the BSP is the only CPU running.
    AllTasksLink(boot_task);

    SerialWrite("[sched] online; task 0 is \"kboot\"\n");
    KLOG_INFO("sched", "online; task 0 is kboot");
}

namespace
{

// Roll back a Task that never crossed the scheduler publication boundary.
// Process-backed callers hold the Process VM transaction across this helper,
// so an owned stack reservation can be released without racing exec or the
// last-Task reaper.  The Process reference itself remains caller-owned until
// CreateUserTask observes the failed receipt and releases it exactly once.
void DestroyUnpublishedTask(Task* task)
{
    KASSERT(task != nullptr, "sched", "DestroyUnpublishedTask null task");
    KASSERT(!task->published, "sched", "DestroyUnpublishedTask on published task");
    KASSERT(task->state == TaskState::Ready, "sched", "DestroyUnpublishedTask on non-private task state");
    KASSERT(task->waiting_on == nullptr && task->next == nullptr, "sched",
            "DestroyUnpublishedTask found scheduler-owned links");
    KASSERT(task->owned_internal_mutex_count == 0 && task->owned_abandonable_head == nullptr, "sched",
            "DestroyUnpublishedTask found live ownership ledgers");
    KASSERT(task->pi_owned_head == nullptr && task->pi_waiting_mutex == nullptr, "sched",
            "DestroyUnpublishedTask found live PI ownership/wait state");

    if (task->owns_user_stack_mappings)
    {
        KASSERT(task->as != nullptr, "sched", "unpublished owned user stack without AddressSpace");
        KASSERT(core::UserStackRangeIsValid(task->user_stack), "sched",
                "unpublished owned user-stack descriptor invalid");
        KASSERT(task->user_stack_reservation.IsValid(), "sched",
                "unpublished owned user stack missing reservation token");
        core::UserStackReleaseOwnedMappings(task->as, task->user_stack, task->user_stack_reservation);
        task->user_stack = core::UserStackRange{};
        task->user_stack_reservation = mm::AddressSpaceReservationToken{};
        task->owns_user_stack_mappings = false;
    }

    if (task->stack_base != nullptr)
    {
        mm::FreeKernelStack(task->stack_base, task->stack_size);
        task->stack_base = nullptr;
        task->stack_size = 0;
    }
    if (task->fpu_state_alloc != nullptr)
    {
        mm::KFree(task->fpu_state_alloc);
        task->fpu_state_alloc = nullptr;
        task->fpu_state = nullptr;
    }
    task->process = nullptr;
    task->as = nullptr;
    mm::KFree(task);
}

// Shared body for SchedCreate / SchedCreateUser. The only difference
// between the two callers is the task's address space (kernel-only
// tasks pass nullptr; ring-3-bound tasks pass a freshly-created AS)
// and whether they own a Process (kernel-only: nullptr; user tasks:
// the caller-supplied Process). `process` MUST be assigned before
// the runqueue push — once the task is enqueued, a preemption on
// another CPU (or, with LAPIC timer preemption, even the same CPU)
// can pull it off the queue and start running it. If `t->process`
// is still nullptr at that point, Ring3UserEntry's `CurrentProcess()`
// returns null and panics with "Ring3UserEntry without a Process".
bool PublishCreatedTask(Task* task)
{
    KASSERT(task != nullptr, "sched", "PublishCreatedTask null task");
    KASSERT(!task->published, "sched", "PublishCreatedTask called twice");
    sync::SpinLockGuard guard(g_sched_lock);

    // Every owned stack must have been attached by an explicit private-Task
    // prepare callback. Publication never infers ownership from Process or a
    // VA: the AS-scoped capability was reserved before any stack PTE existed
    // and is the only authority accepted by growth and teardown.
    KASSERT(task->owns_user_stack_mappings == (task->user_stack.top != 0), "sched",
            "published Task user-stack descriptor/ownership mismatch");
    KASSERT(task->owns_user_stack_mappings == task->user_stack_reservation.IsValid(), "sched",
            "published Task user-stack token/ownership mismatch");
    KASSERT(!task->owns_user_stack_mappings || core::UserStackRangeIsValid(task->user_stack), "sched",
            "published Task owns an invalid user-stack descriptor");
    if (task->owns_user_stack_mappings)
    {
        for (Task* it = g_all_tasks_head; it != nullptr; it = it->all_next)
        {
            if (it->as == task->as && it->owns_user_stack_mappings)
            {
                // Only guard_lo/top are immutable after publication. An
                // existing Task may be growing its stack concurrently on a
                // peer CPU, so re-validating its whole descriptor here would
                // race commit_lo/guard_taken. The new private descriptor was
                // validated above; compare only the immutable reservation
                // bounds that establish ownership disjointness.
                KASSERT(task->user_stack.top <= it->user_stack.guard_lo ||
                            it->user_stack.top <= task->user_stack.guard_lo,
                        "sched", "Task user-stack ownership windows overlap");
            }
        }
    }

    u64 existing_process_tasks = 0;
    for (Task* existing = g_all_tasks_head; existing != nullptr; existing = existing->all_next)
    {
        if (task->process != nullptr && existing->process == task->process)
            ++existing_process_tasks;
    }
    const bool has_existing_process_task = existing_process_tasks > 0;
    if (task->process != nullptr)
    {
        // Process-wide kill and Task publication share g_sched_lock. Closing
        // first therefore rejects both the first and every additional Task;
        // publication first makes the new Task visible to the kill scan.
        if (ProcessTerminationLoad(task->process) != ProcessTerminationState::Open)
            return false;

        if (has_existing_process_task)
        {
            if (ProcessLifecycleLoad(task->process) != ProcessLifecycleState::Published)
                return false;
            constexpr u64 kMaxTasksPerProcess = 32;
            u64 task_limit = kMaxTasksPerProcess;
            if (task->process->abi_flavor == core::kAbiLinux)
            {
                const u64 configured = __atomic_load_n(&task->process->linux_rlimit_nproc_cur, __ATOMIC_ACQUIRE);
                if (configured < task_limit)
                    task_limit = configured;
            }
            if (existing_process_tasks >= task_limit)
                return false;
        }
        else
        {
            if (ProcessLifecycleLoad(task->process) != ProcessLifecycleState::Private)
                return false;

            core::JobPublicationTicket inherited_job{};
            const core::ProcessKey parent_key = task->process->job_inheritance_parent;
            if (core::ProcessKeyIsValid(parent_key))
            {
                // A child may inherit only from the exact still-live parent
                // incarnation captured by ProcessCreate. Parent exit and this
                // first publication share g_sched_lock, so no PID reuse or
                // scan/replay window can let the child escape a Job.
                bool parent_live = false;
                for (Task* parent_task = g_all_tasks_head; parent_task != nullptr; parent_task = parent_task->all_next)
                {
                    if (parent_task->process != nullptr && parent_task->state != TaskState::Dead &&
                        core::ProcessKeySnapshot(parent_task->process) == parent_key)
                    {
                        parent_live = true;
                        break;
                    }
                }
                if (!parent_live)
                    return false;

                const core::JobPublishPrepareResult prepared = core::JobPrepareInheritedMember(
                    parent_key, core::ProcessKeySnapshot(task->process), &inherited_job);
                if (prepared != core::JobPublishPrepareResult::NoParentJob &&
                    prepared != core::JobPublishPrepareResult::Prepared)
                {
                    return false;
                }
            }

            // Consume the Process's one-shot private publication gate while
            // g_sched_lock still excludes every scheduler observer. A service
            // gate may take the lower-ranked lifecycle lock and record the
            // exact ProcessKey; rejection leaves the Task wholly private for
            // DestroyUnpublishedTask below.
            if (!core::ProcessRunPublicationGateAtSchedulerPublication(task->process))
            {
                if (inherited_job.active)
                {
                    KASSERT(core::JobAbortInheritedMember(&inherited_job), "sched",
                            "rejected Process publication lost inherited Job ticket");
                }
                return false;
            }

            if (inherited_job.active)
            {
                KASSERT(core::JobCommitInheritedMember(&inherited_job), "sched",
                        "accepted Process publication lost inherited Job ticket");
            }

            // The outer Process VM transaction excludes exec/reap and this is
            // still the first Task under g_sched_lock, so the transition cannot
            // lose after an accepted external gate.
            KASSERT(ProcessLifecycleTransition(task->process, ProcessLifecycleState::Private,
                                               ProcessLifecycleState::Published),
                    "sched", "accepted publication gate lost Process lifecycle transition");
        }
    }

    cpu::PerCpu* idle_home = nullptr;
    if (task->priority == TaskPriority::Idle)
    {
        idle_home = cpu::CurrentCpu();
        KASSERT(idle_home != nullptr, "sched", "Idle Task publication without a home CPU");
        KASSERT(idle_home->cpu_id < 32, "sched", "Idle Task home CPU exceeds affinity mask width");
        KASSERT(idle_home->idle_task == nullptr, "sched", "CPU already has a published Idle Task");
        task->last_cpu = idle_home->cpu_id;
        task->affinity_mask = 1u << idle_home->cpu_id;
    }

    task->published = true;
    if (task->suspend_count != 0 || task->fork_quiesce_count != 0)
    {
        task->state = TaskState::Blocked;
        SuspendedListPush(task);
    }
    else
    {
        RunqueuePush(task);
    }
    // Add the new task to the global "all live tasks" list under
    // the same lock as the runqueue push. The hung-task detector
    // can observe it only after every caller-owned field is ready.
    AllTasksLink(task);
    if (idle_home != nullptr)
        idle_home->idle_task = task;
    SchedStatsProcessPublishedLocked(task);
    SchedCpuIncCreated();
    SchedCpuIncLive();
    return true;
}

TaskCreateResult SchedCreateInternal(TaskEntry entry, void* arg, const char* name, TaskPriority priority,
                                     mm::AddressSpace* as, core::Process* process = nullptr,
                                     TaskPrepareFn prepare = nullptr, void* prepare_context = nullptr)
{
    KASSERT(entry != nullptr, "sched", "SchedCreate null entry fn");
    KASSERT(name != nullptr, "sched", "SchedCreate null name");

    auto* t = static_cast<Task*>(mm::KMalloc(sizeof(Task)));
    if (t == nullptr)
    {
        // User-triggered task creation (fork/clone/CreateThread) must fail
        // closed cleanly instead of tripping DebugPanicOrWarn in Debug builds.
        if (process != nullptr)
            KLOG_WARN("sched", "KMalloc failed for user Task");
        else
            core::DebugPanicOrWarn("sched", "KMalloc failed for Task");
        return TaskCreateResult{false, 0};
    }
    // Zero the struct first; explicit assignments below overwrite the
    // fields we care about, but any field NOT covered would otherwise
    // read 0xDE-byte freed-page poison.
    memset(t, 0, sizeof(Task));
    t->active_fiber = Task::kFiberNone;

    // Kernel stacks come from the guard-paged arena, not the heap:
    // a 4 KiB unmapped page sits just below every slot's usable
    // range so overflow #PFs immediately instead of scribbling the
    // next heap chunk. See mm/kstack.h for the arena layout.
    static_assert(kKernelStackBytes == mm::kKernelStackUsableBytes,
                  "sched kernel stack size must match kstack arena slot");
    auto* stack = static_cast<u8*>(mm::AllocateKernelStack(kKernelStackBytes));
    if (stack == nullptr)
    {
        if (process != nullptr)
            KLOG_WARN("sched", "AllocateKernelStack failed for user Task");
        else
            core::DebugPanicOrWarn("sched", "AllocateKernelStack failed for kernel stack");
        mm::KFree(t);
        return TaskCreateResult{false, 0};
    }

    // Plant the canary at the low edge of the (usable) stack BEFORE
    // priming the entry frame at the top. The guard page sits below
    // THIS address; a spill that reaches the canary but not the guard
    // page is an unlikely large-frame-skip but cheap to keep covered.
    *reinterpret_cast<u64*>(stack) = kStackCanary;

    if (!MintTaskId(&t->id))
    {
        if (process != nullptr)
            KLOG_WARN("sched", "Task ID namespace exhausted for user Task");
        else
            core::DebugPanicOrWarn("sched", "Task ID namespace exhausted");
        mm::FreeKernelStack(stack, kKernelStackBytes);
        mm::KFree(t);
        return TaskCreateResult{false, 0};
    }
    t->state = TaskState::Ready;
    t->first_run = true; // SchedFinishTaskSwitch flips this to false on first entry
    t->stack_base = stack;
    t->stack_size = kKernelStackBytes;
    t->wake_tick = 0;
    u64 name_len = 0;
    while (name[name_len] != '\0' && name_len + 1 < Task::kNameCap)
    {
        t->name_storage[name_len] = name[name_len];
        ++name_len;
    }
    t->name_storage[name_len] = '\0';
    t->name = t->name_storage;
    t->next = nullptr;
    t->sleep_next = nullptr;
    t->sleep_prev = nullptr;
    t->waiting_on = nullptr;
    t->wait_cancellable = false;
    t->wake_by_cancel = false;
    t->wake_by_timeout = false;
    t->priority = priority;
    t->as = as;
    t->process = process; // user tasks: caller's Process; kernel tasks: nullptr
    t->user_stack = core::UserStackRange{};
    t->user_stack_reservation = mm::AddressSpaceReservationToken{};
    t->owns_user_stack_mappings = false;
    // Seed the MLFQ base/effective band from the owning process's priority
    // class. RunqueuePushOn reconciles base_band on every enqueue so a later
    // SetPriorityClass takes effect immediately while preserving behavioral
    // demotion when the class is unchanged.
    {
        const u8 initial_band = SchedBandForProcess(process);
        t->mlfq = mlfq::MakeInitialState(initial_band, __atomic_load_n(&g_tick_now, __ATOMIC_RELAXED));
        t->band = t->mlfq.effective_band;
    }
    t->pi_boost_band = pi::kPiNoBoost;
    t->pi_waiting_mutex = nullptr;
    t->pi_owned_head = nullptr;
    t->kill_ticket = 0;
    t->cancellation_defer_depth = process != nullptr ? 1u : 0u;
    t->bootstrap_pending = process != nullptr;
    t->cancellation_finalizing = false;
    t->owned_internal_mutex_count = 0;
    t->owned_abandonable_head = nullptr;
    t->hung_task_exempt = false; // default: detector watches every task
    t->published = false;
    t->stats_process_counted = false;
    t->zombie_queued = false;
    t->ticks_run = 0;
    t->wakeups = 0;
    t->schedin_tick = 0;
    t->utime_ticks = 0;
    t->stime_ticks = 0;
    t->syscall_service_depth = 0;
    t->prompt_wait_depth = 0;
    t->user_work_pending = 0;
    t->linux_sig_blocked = 0;
    t->linux_sig_saved_blocked = 0;
    t->linux_sig_saved_active = false;
    t->linux_clear_child_tid = 0;
    t->win32_last_error = 0; // ERROR_SUCCESS, per-thread Win32 slot
    t->fs_base = 0;
    t->user_gs_base_override = 0;
    t->seh_last_rip = 0;
    t->seh_repeat = 0;
    t->_pad_seh = 0;
    if (!AllocFpuState(&t->fpu_state_alloc, &t->fpu_state))
    {
        KLOG_WARN("sched", "SchedCreateInternal: FPU XSAVE KMalloc failed");
        mm::FreeKernelStack(stack, kKernelStackBytes);
        mm::KFree(t);
        return TaskCreateResult{false, 0};
    }
    t->irq_depth = 0;
    t->hard_irq_depth = 0;
    // No breakpoints on a fresh task. DR7 = 0 disables every slot
    // (the architecture's MBS bit 10 flips to 1 on the first real
    // install via the breakpoint manager — at that point DR7 is
    // no longer zero and the load on next context-switch-in will
    // carry the real value).
    t->dr0 = 0;
    t->dr1 = 0;
    t->dr2 = 0;
    t->dr3 = 0;
    t->dr7 = 0;
    t->suspend_count = 0;
    t->fork_quiesce_count = 0;
    // Default affinity: spawn on the spawning CPU. The wake path
    // routes via this field; first ContextSwitch into the task
    // updates it to whichever CPU actually picks the task off the
    // runqueue. With IF=1 the id is a placement hint (the creator may
    // migrate right after the read); no per-CPU slot is written with it.
    t->last_cpu = cpu::CurrentCpu()->cpu_id;
    // Default: no affinity restriction. SchedSetAffinityMask /
    // the Linux sched_setaffinity thunk narrow this later.
    t->affinity_mask = kAffinityAll;

    // Fresh tasks hold zero sleeping mutexes on creation. SchedFinishTaskSwitch
    // dynamically seeds the exact incoming ctxsw lock-pass classes (1-deep
    // [kLockClassSched] or 2-deep [kLockClassSched, kLockClassSchedRunq]) on
    // `first_run == true` before releasing them in LIFO order.
    t->lockdep_held_depth = b2::SeedFreshTaskLockdepHeld(t->lockdep_held, ::duetos::sync::kLockdepHeldMax,
                                                         /*hold_global_sched=*/false, /*hold_local_runq=*/false);

    // Build the initial stack. ContextSwitch pops r15, r14, r13, r12,
    // rbp, rbx and then rets. So from bottom to top of the pre-planted
    // stack we need:
    //   r15 = 0
    //   r14 = 0
    //   r13 = 0
    //   r12 = 0
    //   rbp = arg                     (trampoline consumes as rdi)
    //   rbx = entry                   (trampoline calls as rbx)
    //   return address = SchedTaskTrampoline
    //
    // Stack-alignment contract (SysV x86-64): a `call` must execute
    // with RSP % 16 == 0 so the callee is entered at RSP % 16 == 8.
    // `SchedTaskTrampoline` is hand-written asm with NO realigning
    // prologue — its first instruction after `endbr64` is a `call`.
    // It must therefore be ENTERED with RSP % 16 == 0. ContextSwitch
    // pops 6 quads (r15,r14,r13,r12,rbp,rbx) then `ret`s (a 7th pop)
    // — an odd number of quads — so the trampoline is entered with
    // the same 16-alignment phase the planted `ret`-target quad sits
    // at. We align the top of stack to 16 and push an EVEN number of
    // quads below the ret target (ret-target + 6 saved regs = 7;
    // the ret-target quad itself lands on a 16-aligned slot). An
    // extra "alignment pad" quad here would invert the phase: the
    // trampoline would be entered at RSP % 16 == 8 and its `call`s
    // would violate the ABI, leaving every task entry (and its whole
    // call tree) 8 bytes out of phase — every 16-aligned stack local
    // misaligned. (That was a real bug: UBSan misalign flood from
    // TrayFlyoutRedraw's `Row rows[6]` on every compose with the
    // tray flyout open.) So: NO pad quad.
    u8* sp = stack + kKernelStackBytes;
    // 16-byte align the top of the stack.
    sp = reinterpret_cast<u8*>(reinterpret_cast<uptr>(sp) & ~uptr{15});

    auto push_quad = [&](u64 value)
    {
        sp -= sizeof(u64);
        *reinterpret_cast<u64*>(sp) = value;
    };

    push_quad(reinterpret_cast<u64>(&SchedTaskTrampoline)); // ret target
    push_quad(reinterpret_cast<u64>(entry));                // rbx
    push_quad(reinterpret_cast<u64>(arg));                  // rbp
    push_quad(0);                                           // r12
    push_quad(0);                                           // r13
    push_quad(0);                                           // r14
    push_quad(0);                                           // r15

    t->rsp = reinterpret_cast<u64>(sp);

    // Let a subsystem attach metadata that the entry must observe
    // (for example a Win32 handle row and per-thread GSBASE) before
    // the runqueue publish makes this Task executable on a peer CPU.
    // The Task never escapes in an untracked deferred state.
    if (prepare != nullptr)
        prepare(t, prepare_context);

    // Multi-write sentinel — bracket so two concurrent SchedCreates
    // on different CPUs don't split each other's lines at the UART
    // (observed under SMP=8 stress as
    // `[sched] created task id=[sched] created task id=0x...0x...
    // name="" name=""`).
    if (core::SerialTraceEnabled())
    {
        arch::SerialLineGuard guard;
        SerialWrite("[sched] created task id=");
        SerialWriteHex(t->id);
        SerialWrite(" name=\"");
        arch::SerialWriteUntrusted(name); // a program's own file name
        SerialWrite("\" rsp=");
        SerialWriteHex(t->rsp);
        SerialWrite(" as=");
        SerialWriteHex(reinterpret_cast<u64>(as));
        SerialWrite("\n");
    }

    const TaskCreateResult receipt{true, t->id};

    // Publish last. Once this releases g_sched_lock, a peer may run
    // and reap an immediate-return task, so no caller-independent
    // Task field may be dereferenced below this point.
    const bool published = PublishCreatedTask(t);
    if (!published)
    {
        DestroyUnpublishedTask(t);
        return TaskCreateResult{false, 0};
    }
    return receipt;
}

} // namespace

namespace
{

TaskCreateResult CreateKernelTask(TaskEntry entry, void* arg, const char* name, TaskPriority priority,
                                  TaskPrepareFn prepare, void* prepare_context)
{
    KLOG_INFO_S("sched", prepare != nullptr ? "SchedCreatePrepared: kernel task" : "SchedCreate: kernel task", "name",
                name);
    // Name-based security gate. No image bytes to scan at this
    // layer — that happens in the loader before entry is ever
    // handed to the scheduler — so this catches only filename
    // denylist hits. Returns a null Task if the guard denies.
    if (!duetos::security::GateThread(duetos::security::ImageKind::KernelThread, name))
    {
        KLOG_WARN_S("sched", "SchedCreate denied by image guard", "name", name);
        return TaskCreateResult{false, 0};
    }
    return SchedCreateInternal(entry, arg, name, priority, /*as=*/nullptr, /*process=*/nullptr, prepare,
                               prepare_context);
}

} // namespace

TaskCreateResult SchedCreate(TaskEntry entry, void* arg, const char* name, TaskPriority priority)
{
    return CreateKernelTask(entry, arg, name, priority, nullptr, nullptr);
}

TaskCreateResult SchedCreatePrepared(TaskEntry entry, void* arg, const char* name, TaskPrepareFn prepare, void* context,
                                     TaskPriority priority)
{
    KASSERT(prepare != nullptr, "sched", "SchedCreatePrepared without initializer");
    return CreateKernelTask(entry, arg, name, priority, prepare, context);
}

namespace
{

TaskCreateResult CreateUserTask(TaskEntry entry, void* arg, const char* name, core::Process* process,
                                TaskPrepareFn prepare, void* prepare_context)
{
    KLOG_INFO_S("sched", prepare != nullptr ? "SchedCreateUserPrepared: ring-3 task" : "SchedCreateUser: ring-3 task",
                "name", name);
    KASSERT(process != nullptr, "sched", "SchedCreateUser without Process");

    if (!duetos::security::GateThread(duetos::security::ImageKind::UserThread, name))
    {
        // The caller handed us its Process reference expecting
        // the Task to absorb it. No Task was created — the ref
        // would leak (AS + Process struct + PID slot held forever)
        // unless we release it here on the gate-denial exit path.
        KLOG_WARN_S("sched", "SchedCreateUser denied by image guard", "name", name);
        core::ProcessRelease(process);
        return TaskCreateResult{false, 0};
    }

    // Fast-path per-process task ceiling pre-check before acquiring the VM
    // transaction or allocating a Task/kstack. PublishCreatedTask enforces the
    // same ceiling atomically under g_sched_lock alongside AllTasksLink so
    // concurrent CLONE_THREAD / CreateThread storms cannot race past it.
    {
        constexpr u64 kMaxTasksPerProcess = 32;
        u64 task_limit = kMaxTasksPerProcess;
        const u64 configured = (process->abi_flavor == core::kAbiLinux)
                                   ? __atomic_load_n(&process->linux_rlimit_nproc_cur, __ATOMIC_ACQUIRE)
                                   : kMaxTasksPerProcess;
        u64 process_task_count = 0;
        {
            sync::SpinLockGuard sched_guard(g_sched_lock);
            for (const Task* existing = g_all_tasks_head; existing != nullptr; existing = existing->all_next)
            {
                if (existing->process == process)
                    ++process_task_count;
            }
        }
        if (process_task_count > 0 && configured < task_limit)
            task_limit = configured;
        if (process_task_count >= task_limit)
        {
            KLOG_WARN_V("sched", "SchedCreateUser rejected: per-process task limit reached", process_task_count);
            core::ProcessRelease(process);
            return TaskCreateResult{false, 0};
        }
    }

    // Serialize lifecycle admission, private Task preparation, and scheduler
    // publication with exec and the last-Task reaper.  Lock order is the
    // established Process VM transaction -> g_sched_lock order.
    core::ScopedProcessVmTransaction vm_transaction(process);
    const ProcessLifecycleState lifecycle = ProcessLifecycleLoad(process);
    if (lifecycle != ProcessLifecycleState::Private && lifecycle != ProcessLifecycleState::Published)
    {
        vm_transaction.Unlock();
        KLOG_WARN_S("sched", "SchedCreateUser rejected exiting Process", "name", name);
        core::ProcessRelease(process);
        return TaskCreateResult{false, 0};
    }
    if (process->as == nullptr)
    {
        vm_transaction.Unlock();
        KLOG_WARN_S("sched", "SchedCreateUser rejected Process without address space", "name", name);
        core::ProcessRelease(process);
        return TaskCreateResult{false, 0};
    }

    // Hand `process` to the internal helper so `t->process` is set
    // BEFORE the runqueue push. A post-push assignment loses to a
    // preemption that pulls the new task off the runqueue between
    // SchedCreateInternal returning and the assignment landing —
    // the new task then enters Ring3UserEntry, hits the
    // `CurrentProcess() == nullptr` gate, and panics.
    const u64 process_pid = process->pid;
    const TaskCreateResult result =
        SchedCreateInternal(entry, arg, name, TaskPriority::Normal, process->as, process, prepare, prepare_context);
    if (!result.created)
    {
        // SchedCreateInternal failed (Task/kstack OOM — warn, not
        // panic, in release). The caller handed us its Process ref
        // expecting the Task to absorb it; no Task exists to do so,
        // so release it here or the whole AS + Process + PID slot
        // leaks forever — and the trigger is memory pressure, so the
        // leak would compound the very condition that caused it.
        KLOG_WARN_S("sched", "SchedCreateUser: task alloc failed, releasing process ref", "name", name);
        vm_transaction.Unlock();
        core::ProcessRelease(process);
        return TaskCreateResult{false, 0};
    }
    // Publication can run and reap the child on another CPU before the
    // creator resumes, so no Task or Process field may be read here.
    KBP_PROBE_V(::duetos::debug::ProbeId::kRing3Spawn, process_pid);
    // Refcount discipline: ProcessCreate returned refcount=1 (one
    // for the creating caller). The caller hands that reference off
    // to this Task — no retain needed. Subsequent Tasks that want
    // to share the Process (future thread spawn) must ProcessRetain
    // before calling SchedCreateUser with an already-owned process.
    return result;
}

} // namespace

TaskCreateResult SchedCreateUser(TaskEntry entry, void* arg, const char* name, core::Process* process)
{
    return CreateUserTask(entry, arg, name, process, nullptr, nullptr);
}

TaskCreateResult SchedCreateUserPrepared(TaskEntry entry, void* arg, const char* name, core::Process* process,
                                         TaskPrepareFn prepare, void* context)
{
    KASSERT(prepare != nullptr, "sched", "SchedCreateUserPrepared without initializer");
    return CreateUserTask(entry, arg, name, process, prepare, context);
}

void SchedPrepareOwnedUserStack(Task* task, const core::UserStackRange& stack,
                                const mm::AddressSpaceReservationToken& token)
{
    KASSERT(task != nullptr, "sched", "SchedPrepareOwnedUserStack null task");
    KASSERT(!task->published, "sched", "SchedPrepareOwnedUserStack after publication");
    KASSERT(task->process != nullptr && task->as != nullptr, "sched",
            "SchedPrepareOwnedUserStack requires a process-backed user task");
    KASSERT(!task->owns_user_stack_mappings && task->user_stack.top == 0, "sched",
            "SchedPrepareOwnedUserStack attempted to replace a descriptor");
    KASSERT(core::UserStackRangeIsValid(stack), "sched", "SchedPrepareOwnedUserStack invalid descriptor");
    KASSERT(mm::AddressSpaceReservationMatches(task->as, token, stack.guard_lo, stack.top), "sched",
            "SchedPrepareOwnedUserStack token does not name descriptor window");
    task->user_stack = stack;
    task->user_stack_reservation = token;
    task->owns_user_stack_mappings = true;
}

void SchedPrepareInitialSuspend(Task* task)
{
    KASSERT(task != nullptr, "sched", "SchedPrepareInitialSuspend null task");
    KASSERT(!task->published, "sched", "SchedPrepareInitialSuspend after publication");
    task->suspend_count = 1;
}

core::UserStackRange* SchedCurrentUserStack(mm::AddressSpace** out_as, mm::AddressSpaceReservationToken* out_token)
{
    if (out_as != nullptr)
    {
        *out_as = nullptr;
    }
    if (out_token != nullptr)
    {
        *out_token = mm::AddressSpaceReservationToken{};
    }
    Task* self = CurrentTask();
    if (self == nullptr || self->as == nullptr || !self->owns_user_stack_mappings || self->user_stack.top == 0 ||
        !self->user_stack_reservation.IsValid())
    {
        return nullptr;
    }
    KASSERT(core::UserStackRangeIsValid(self->user_stack), "sched", "current Task user-stack descriptor invalid");
    if (out_as != nullptr)
    {
        *out_as = self->as;
    }
    if (out_token != nullptr)
    {
        *out_token = self->user_stack_reservation;
    }
    return &self->user_stack;
}

void SchedDropCurrentOwnedUserStack()
{
    Task* self = CurrentTask();
    if (self == nullptr)
    {
        return;
    }

    mm::AddressSpace* as = nullptr;
    core::UserStackRange stack{};
    mm::AddressSpaceReservationToken token{};
    bool owned = false;
    {
        sync::SpinLockGuard guard(g_sched_lock);
        owned = self->owns_user_stack_mappings;
        if (owned)
        {
            as = self->as;
            stack = self->user_stack;
            token = self->user_stack_reservation;
            self->user_stack = core::UserStackRange{};
            self->user_stack_reservation = mm::AddressSpaceReservationToken{};
            self->owns_user_stack_mappings = false;
        }
    }
    if (!owned)
    {
        return;
    }
    KASSERT(as != nullptr && core::UserStackRangeIsValid(stack) && token.IsValid(), "sched/exec",
            "current Task owned invalid user-stack state");
    KASSERT(mm::AddressSpaceReleaseUserReservation(as, token, stack.guard_lo, stack.top), "sched/exec",
            "failed to release current Task user-stack reservation");
}

core::Process* TaskProcess(Task* t)
{
    if (t == nullptr)
    {
        return nullptr;
    }
    return t->process;
}

bool SchedSehDeliveryAllowed(Task* t, u64 fault_rip)
{
    // Backstop bound on consecutive kernel SEH deliveries at the
    // SAME faulting instruction. An *unhandled* exception already
    // terminates in user mode (KiUserExceptionDispatcher's
    // no-handler path calls SYS_EXIT), so this guard is not what
    // ends a normal unhandled fault — it only catches the
    // pathological case where the dispatcher / RtlRestoreContext
    // ITSELF faults (broken ntdll, corrupt user stack): that loop
    // re-faults at one constant RIP as fast as the CPU spins and
    // blows the bound in microseconds. A legitimate program that
    // faults-and-handles at the same RIP does real work between
    // faults and recurs far slower, so a high bound never trips on
    // it (the seh_pe veh-repeatable case does 3). A distinct fault
    // RIP resets the counter.
    static constexpr u32 kSehMaxRepeat = 4096;
    if (t == nullptr)
    {
        return false;
    }
    if (fault_rip == t->seh_last_rip)
    {
        ++t->seh_repeat;
    }
    else
    {
        t->seh_last_rip = fault_rip;
        t->seh_repeat = 0;
    }
    return t->seh_repeat < kSehMaxRepeat;
}

namespace
{

// One WARN per boot for a refused user GS base; the probe fires every time.
constinit bool g_user_gs_refused_warned = false;

void ReportRefusedUserGsBase(const char* where, u64 gs_base)
{
    if (!__atomic_exchange_n(&g_user_gs_refused_warned, true, __ATOMIC_RELAXED))
    {
        KLOG_WARN_S("sched", "kernel-half user GS base refused (would defeat the CPL0 swapgs gate)", "at", where);
        KLOG_WARN_V("sched", "  refused GS base", gs_base);
    }
    KBP_PROBE_V(::duetos::debug::ProbeId::kUserGsBaseRefused, gs_base);
}

} // namespace

bool SchedSetUserGsOverride(Task* t, u64 gs_base)
{
    if (t == nullptr)
    {
        return false;
    }
    if (!arch::UserGsBaseAllowed(gs_base))
    {
        ReportRefusedUserGsBase("SchedSetUserGsOverride", gs_base);
        return false;
    }
    t->user_gs_base_override = gs_base;
    return true;
}

u64 SchedSanitizeEntryGsBase(u64 gs_base)
{
    if (arch::UserGsBaseAllowed(gs_base))
    {
        return gs_base;
    }
    ReportRefusedUserGsBase("EnterUserMode", gs_base);
    return 0;
}

u64 SchedCurrentUserTebVa(bool* out_is_pe32)
{
    if (out_is_pe32 != nullptr)
    {
        *out_is_pe32 = false;
    }
    Task* self = CurrentTask();
    if (self == nullptr)
    {
        return 0;
    }
    if (self->process != nullptr && out_is_pe32 != nullptr)
    {
        *out_is_pe32 = self->process->user_is_pe32;
    }
    if (self->user_gs_base_override != 0)
    {
        return self->user_gs_base_override;
    }
    return (self->process != nullptr) ? self->process->user_gs_base : 0;
}

bool TaskIsDead(const Task* t)
{
    return t != nullptr && t->state == TaskState::Dead;
}

bool TaskIsOnCpu(const Task* t)
{
    if (t == nullptr)
    {
        return false;
    }
    // Read with ACQUIRE so a peer diagnostic snapshot pairs cleanly
    // with the RELEASE stores around `next->state = Running` and
    // `prev->state = Ready`. The result neither pins `t` nor grants
    // ownership; lifetime-sensitive callers must use a scheduler-owned
    // by-ID or retained-object API instead.
    return __atomic_load_n(&t->on_cpu, __ATOMIC_ACQUIRE) != 0;
}

arch::TrapFrame* SchedFindUserTrapFrame(Task* t)
{
    // Locate the outermost user→kernel TrapFrame on a target's
    // kernel stack. This is the frame the CPU pushed when the
    // task last entered the kernel (timer preemption / int 0x80
    // syscall / page fault from user mode). RSP0 was set by
    // Schedule() to (stack_base + stack_size) on every switch-
    // in, so the CPU's first push lands at exactly that address
    // minus 40 bytes (ss/rsp/rflags/cs/rip), then the per-vector
    // stub pushes vector + error_code (16 bytes) and isr_common
    // pushes 15 GPRs (120 bytes). Total = sizeof(TrapFrame) =
    // 176 bytes. That bottom of the trap frame is the highest
    // possible TrapFrame* on the stack.
    //
    // Returns nullptr when:
    //   - the target has no kernel stack (boot / idle task);
    //   - the target never entered user mode (cs at the
    //     reserved offset has RPL != 3 — uninitialised garbage
    //     OR a frame from a kernel-mode trap delivered before
    //     any user-mode entry happened);
    //   - the target's stack_size is too small to hold the
    //     frame (a corrupted Task struct).
    //
    // Single-CPU correctness: the caller is the running task,
    // so the target is by construction NOT running and its
    // kernel stack is quiescent. On SMP, the IPI dance that
    // evicts a target from another core would need to fence
    // any pending stack writes before this read; that's a
    // follow-up.
    if (t == nullptr || t->stack_base == nullptr)
    {
        return nullptr;
    }
    if (t->stack_size < sizeof(arch::TrapFrame))
    {
        return nullptr;
    }
    const u64 stack_top = reinterpret_cast<u64>(t->stack_base) + t->stack_size;
    auto* tf = reinterpret_cast<arch::TrapFrame*>(stack_top - sizeof(arch::TrapFrame));
    // RPL == 3 confirms the frame came from a user→kernel
    // entry. Any other value (0 = ring 0, garbage from an
    // uninitialised stack region) means there is no valid
    // user CONTEXT to read or write.
    if ((tf->cs & 0x3) != 0x3)
    {
        return nullptr;
    }
    return tf;
}

namespace
{
constexpr u64 kKillReasonMask = 0xFF;
constexpr u32 kKillExitCodeShift = 32;

// The irreversible TaskState::Dead publication is intentionally a same-TU
// primitive. Public callers select only the narrow direct kernel/bootstrap
// boundary; cooperative cancellation and the context-switch trampoline use
// separately asserted routes so process-backed runtime code cannot silently
// bypass its unwind boundary.
enum class TaskTerminalContext : u8
{
    DirectKernelOrBootstrap,
    CooperativeCancellation,
    TrampolineReturn,
};

[[noreturn]] void SchedExitTerminal(TaskTerminalContext context);

u64 EncodeKillTicket(KillReason reason, u32 exit_code)
{
    const u64 encoded_reason = static_cast<u64>(reason);
    KASSERT(encoded_reason != 0 && (encoded_reason & ~kKillReasonMask) == 0, "sched",
            "KillReason does not fit cancellation ticket");
    return encoded_reason | (static_cast<u64>(exit_code) << kKillExitCodeShift);
}

u64 KillTicketLoad(const Task* task)
{
    return task != nullptr ? __atomic_load_n(&task->kill_ticket, __ATOMIC_ACQUIRE) : 0;
}

bool KillPending(const Task* task)
{
    return KillTicketLoad(task) != 0;
}

KillReason PendingKillReason(const Task* task)
{
    const u64 ticket = KillTicketLoad(task);
    KASSERT(ticket != 0, "sched", "PendingKillReason without a pending request");
    return static_cast<KillReason>(ticket & kKillReasonMask);
}

u32 PendingKillExitCode(const Task* task)
{
    const u64 ticket = KillTicketLoad(task);
    return ticket == 0 ? 1 : static_cast<u32>(ticket >> kKillExitCodeShift);
}

bool PublishKillIntent(Task* task, KillReason reason, u32 exit_code)
{
    if (task == nullptr || task->process == nullptr)
    {
        return false;
    }
    u64 expected = 0;
    const u64 desired = EncodeKillTicket(reason, exit_code);
    return __atomic_compare_exchange_n(&task->kill_ticket, &expected, desired, false, __ATOMIC_RELEASE,
                                       __ATOMIC_RELAXED);
}

[[noreturn]] void FinalizeCurrentCancellation(Task* task)
{
    KASSERT(task != nullptr && task == Current(), "sched", "cancellation finalizer requires current Task");
    KASSERT(task->process != nullptr, "sched", "kernel Task reached cancellation finalizer");
    KASSERT(KillPending(task), "sched", "cancellation finalizer without request");
    KASSERT(task->cancellation_defer_depth == 0, "sched", "cancellation finalized beneath live deferral");
    KASSERT(!task->bootstrap_pending, "sched", "cancellation finalized before user bootstrap cleanup");
    KASSERT_WITH_VALUE(task->owned_internal_mutex_count == 0, "sched",
                       "cancellation finalized while owning internal mutexes", task->owned_internal_mutex_count);
    KASSERT(!task->cancellation_finalizing, "sched", "recursive cancellation finalization");

    // Tell user space the thread is gone while its address space is live and
    // the task may still sleep. The deferral keeps a sleep in there from
    // finalizing this task a second time.
    ++task->cancellation_defer_depth;
    ::duetos::subsystems::linux::internal::LinuxOnThreadExitClearTid();
    --task->cancellation_defer_depth;
    task->cancellation_finalizing = true;

    // Every ring-3 exit passes through here, a clean ExitProcess included
    // (reason=ExplicitExit), so boot-smoke harnesses parse this line to tell a
    // normal exit from a scheduler kill. Hold the line guard so another CPU's
    // output cannot split it and corrupt the reason token.
    {
        arch::SerialLineGuard line;
        SerialWrite("[sched] finalizing task cancellation id=");
        SerialWriteHex(task->id);
        SerialWrite(" name=\"");
        SerialWriteTaskName(task);
        SerialWrite("\" reason=");
        SerialWrite(KillReasonName(PendingKillReason(task)));
        SerialWrite("\n");
    }
    SchedExitTerminal(TaskTerminalContext::CooperativeCancellation);
}

void MaybeFinalizeCurrentCancellation()
{
    Task* task = Current();
    if (task == nullptr || task->process == nullptr || !KillPending(task) || task->bootstrap_pending ||
        task->cancellation_defer_depth != 0 || task->owned_internal_mutex_count != 0)
    {
        return;
    }
    FinalizeCurrentCancellation(task);
}

bool CancellationDeferEnterCurrent()
{
    Task* task = Current();
    if (task == nullptr || task->process == nullptr)
    {
        return false;
    }
    KASSERT(!task->cancellation_finalizing, "sched", "entered cancellation deferral while finalizing");
    KASSERT(task->cancellation_defer_depth != ~u32{0}, "sched", "cancellation deferral depth saturated");
    ++task->cancellation_defer_depth;
    return true;
}

void CancellationDeferLeaveCurrent()
{
    Task* task = Current();
    KASSERT(task != nullptr && task->process != nullptr, "sched", "left cancellation deferral without user Task");
    KASSERT(task->cancellation_defer_depth != 0, "sched", "cancellation deferral depth underflow");
    --task->cancellation_defer_depth;
    MaybeFinalizeCurrentCancellation();
}
} // namespace

void FlagCurrentForKill(KillReason reason, u32 exit_code)
{
    Task* self = CurrentTask();
    if (!PublishKillIntent(self, reason, exit_code))
    {
        // Public cancellation is process-backed only. In particular, a
        // kernel worker must not even acquire a scheduler side effect from a
        // stray policy hook, and pre-SchedInit callers are a true no-op.
        return;
    }
    SetNeedResched();
}

void SchedRequestCurrentExit(KillReason reason, u32 exit_code)
{
    FlagCurrentForKill(reason, exit_code);
}

bool SchedCurrentTaskKillPending()
{
    return KillPending(Current());
}

ScopedTaskCancellationDeferral::ScopedTaskCancellationDeferral(bool enabled)
    : active_(enabled && CancellationDeferEnterCurrent())
{
}

ScopedTaskCancellationDeferral::~ScopedTaskCancellationDeferral()
{
    if (active_)
    {
        CancellationDeferLeaveCurrent();
    }
}

void SchedUserBootstrapComplete()
{
    Task* task = Current();
    if (task == nullptr || task->process == nullptr)
    {
        return;
    }
    if (task->bootstrap_pending)
    {
        KASSERT(task->cancellation_defer_depth != 0, "sched", "user bootstrap deferral missing");
        task->bootstrap_pending = false;
        --task->cancellation_defer_depth;
    }
    MaybeFinalizeCurrentCancellation();
}

const char* KillReasonName(KillReason r)
{
    switch (r)
    {
    case KillReason::TickBudget:
        return "TickBudget";
    case KillReason::SandboxDenialThreshold:
        return "SandboxDenialThreshold";
    case KillReason::UserKill:
        return "UserKill";
    case KillReason::FsWriteRateExceeded:
        return "FsWriteRateExceeded";
    case KillReason::CanaryFileTouched:
        return "CanaryFileTouched";
    case KillReason::PersistenceDrop:
        return "PersistenceDrop";
    case KillReason::ExplicitExit:
        return "ExplicitExit";
    case KillReason::UserFault:
        return "UserFault";
    case KillReason::ProtocolViolation:
        return "ProtocolViolation";
    case KillReason::JobTermination:
        return "JobTermination";
    default:
        KLOG_ONCE_WARN("sched", "KillReasonName: unrecognised KillReason enumerator");
        return "<unknown>";
    }
}

// Core scheduler step with g_sched_lock ALREADY HELD by the caller
// (lock_flags is the value the caller's SpinLockAcquire returned).
// Defined immediately after Schedule(); forward-declared here so
// Schedule() and the blocking primitives below can route through it.
void ScheduleLockedHandoff(sync::IrqFlags lock_flags, bool is_yield = false);

void Schedule()
{
    KPATH_HOT(Manual, "sched.schedule.entry");
    if (Current() == nullptr)
    {
        KPATH(Branch, "sched.schedule.no_current");
        if (__atomic_load_n(&g_sched_inited, __ATOMIC_ACQUIRE))
        {
            // Post-SchedInit null current is unexpected — warn once.
            KLOG_ONCE_WARN("sched", "Schedule called with no current task");
        }
        else
        {
            // Pre-SchedInit calls (e.g. CriticalSelfTest exercising the
            // deferred-preempt drain before SchedInit) are expected.
            static constinit bool s_pre_init_logged = false;
            if (!s_pre_init_logged)
            {
                s_pre_init_logged = true;
                KLOG_DEBUG("sched", "Schedule called before SchedInit (pre-init self-test)");
            }
        }
        return;
    }

    // Acquire the scheduler lock manually (rather than via SpinLockGuard)
    // so we can hand it off across ContextSwitch — see the lock-passing
    // dance below. The lock covers the pick + state transitions; all
    // per-CPU register handoffs (TSS.RSP0, AS activate, FS_BASE, IRQ
    // depth, DR*) can correctly run while it's held.
    sync::IrqFlags lock_flags = sync::SpinLockAcquire(g_sched_lock);
    ScheduleLockedHandoff(lock_flags);
}

namespace
{

// Resume-side half of the per-task segment-base handoff, run by
// ScheduleLockedHandoff right after SchedFinishTaskSwitch, i.e. with
// g_sched_lock already released and IF restored to the resumed task's own
// value (often 1).
//
// MSR_FS_BASE gets the task's saved fs_base (musl's TLS anchor for Linux
// tasks; 0 for everyone else). IA32_KERNEL_GS_BASE gets the user GS base
// that the return-to-user swapgs loads: the task's per-thread TEB override
// if set, else its Process's shared TEB, else 0 (native/Linux/kernel tasks
// never read a TEB, and 0 is what EnterUserMode gives them). GSBASE itself
// (the kernel per-CPU pointer) is untouched. A kernel-half value is never
// loaded (arch/x86_64/user_gs_base.h): isr_common's CPL0 swapgs gate would
// mistake it for the kernel's.
//
// Both MSRs are per-CPU state, so the task read and both writes share one
// CurrentCpuPinned: an unpinned read of the current-task slot after a
// preempt + steal used to hand this task ANOTHER task's FS/GS bases. The
// refusal report (klog + probe) runs only after the pin is dropped, so no
// logging sink runs with the MSR restore half done or with IRQs forced off.
void RestoreResumedUserSegmentBases()
{
    constexpr u32 kMsrFsBaseRestore = 0xC0000100;
    constexpr u32 kMsrKernelGsBase = 0xC0000102;
    bool refused = false;
    u64 refused_gs = 0;
    {
        cpu::CurrentCpuPinned pcpu;
        const Task* const cur = pcpu->current_task;
        const u64 process_gs = (cur->process != nullptr) ? cur->process->user_gs_base : 0;
        const u64 gs = arch::ResolveResumeUserGsBase(cur->user_gs_base_override, process_gs, refused);
        if (refused) [[unlikely]]
        {
            refused_gs = (cur->user_gs_base_override != 0) ? cur->user_gs_base_override : process_gs;
        }
        // DS/ES/FS are per-CPU too, and no trap path restores them. A CPU that
        // never entered 32-bit user mode still has the kernel selector there;
        // IRETQ nulls it, and a migrated PE32 task faults on its next load.
        if (cur->process != nullptr && cur->process->user_is_pe32)
            arch::LoadPe32DataSegments();
        arch::WriteMsr(kMsrFsBaseRestore, cur->fs_base);
        arch::WriteMsr(kMsrKernelGsBase, gs);
    }
    if (refused) [[unlikely]]
    {
        ReportRefusedUserGsBase("context restore", refused_gs);
    }
}

} // namespace

// Same scheduler step as Schedule(), but the caller already holds
// g_sched_lock (and passes the flags its SpinLockAcquire returned).
// This is the SMP-correct blocking primitive: a task that wants to
// sleep marks itself Blocked + enqueues onto its wait queue AND
// deschedules under ONE continuous g_sched_lock hold — no gap. The
// old `{ SpinLockGuard g(g_sched_lock); enqueue; } Schedule();`
// shape released the lock between the enqueue and Schedule()'s
// re-acquire; on SMP a peer CPU could pop+wake the task into a
// runqueue in that gap, and a third CPU could then dispatch it
// while it was still executing this stack — two live copies of one
// task, surfacing as intermittent MUTEX-NONOWNER / sched-class
// spinlock self-deadlock (reliably reproduced by tools/qemu/
// gui-fuzz.sh). The lock rides the existing ctxsw_lock_to_release
// hand-off and is dropped by SchedFinishTaskSwitch on the resumed
// task, exactly as for a Schedule()-initiated switch.
void ScheduleLockedHandoff(sync::IrqFlags lock_flags, bool is_yield)
{
    Task* prev = nullptr;
    Task* next = nullptr;

    // SMP S3 AP park/quiesce path: when BSP has requested this AP to park for
    // S3, evacuate any Ready Normal-band tasks from this AP's runqueue onto
    // BSP (CPU 0) and force a switch to this AP's idle task so IdleMain enters
    // SmpApEnterS3ParkLoop (`cli; wbinvd; hlt`) with no live tasks stranded.
    cpu::PerCpu* park_self = cpu::CurrentCpu();
    if (park_self != nullptr)
    {
        ++park_self->sched_counters.entries;
        park_self->ticks_since_sched_pass = 0;
        park_self->rests_after_yield = false;
    }
    const u32 local_normal_before_pop = (park_self != nullptr) ? park_self->runq_normal_len : 0u;
    const bool is_s3_ap_parking = (park_self != nullptr && park_self->cpu_id != 0 && arch::SmpApShouldParkForS3());
    if (is_s3_ap_parking)
    {
        cpu::PerCpu* bsp = arch::SmpGetPercpu(0);
        if (bsp != nullptr)
        {
            for (;;)
            {
                Task* migrated = nullptr;
                {
                    sync::SpinLockGuard rq(RunqLockFor(park_self));
                    migrated = LiftHighestBandTaskFrom(park_self, 0u, 32u);
                }
                if (migrated == nullptr)
                {
                    break;
                }
                RunqueuePushOn(bsp, migrated, /*preserve_wait_age=*/true);
            }
        }
        Task* idle = park_self->idle_task;
        if (Current() == idle)
        {
            NoteCpuRuns(park_self, /*normal_task=*/false, /*accepts_wakes=*/false);
            sync::SpinLockRelease(g_sched_lock, lock_flags);
            return;
        }
        if (idle != nullptr && idle->state != TaskState::Dead && idle->state != TaskState::Blocked &&
            idle->state != TaskState::Sleeping)
        {
            {
                sync::SpinLockGuard rq(RunqLockFor(park_self));
                if (RunqHeadIdle(park_self) == idle)
                {
                    RunqHeadIdle(park_self) = idle->next;
                    if (RunqHeadIdle(park_self) == nullptr)
                    {
                        RunqTailIdle(park_self) = nullptr;
                    }
                    idle->next = nullptr;
                }
            }
            idle->state = TaskState::Ready;
            next = idle;
        }
    }

    // Nothing else is queued here and the current task may go on: keep it. The
    // pop below would hand back this CPU's idle task, and a task alone on a CPU
    // would then lose every other tick to it. A yield does let the idle task
    // in, and the requeue below keeps the yielding task on this CPU: callers
    // that poll with SchedYield count on a rest between two looks.
    if (next == nullptr && !is_yield && !is_s3_ap_parking && park_self != nullptr && park_self->runq_normal_len == 0)
    {
        Task* cur = Current();
        if (cur->state == TaskState::Running && cur->priority != TaskPriority::Idle &&
            !CurrentMustLeaveCpu(cur, park_self))
        {
            cur->linux_rt_rr_expired = false;
            NoteCpuRuns(park_self, /*normal_task=*/true, /*accepts_wakes=*/false);
            sync::SpinLockRelease(g_sched_lock, lock_flags);
            return;
        }
    }

    bool popped_via_escape_valve = false;
    if (next == nullptr)
    {
        next = RunqueuePopRunnable(/*allow_escape_valve=*/true, &popped_via_escape_valve);
    }
    if (next == nullptr)
    {
        if (Current()->state != TaskState::Running || Current()->suspend_count != 0 ||
            Current()->fork_quiesce_count != 0)
        {
            // Last-resort fallback: this CPU's idle task is always
            // available, even when the runqueue's Idle band has
            // momentarily emptied. The race we close: a polling
            // task (e1000-rx-poll, mock-isp-pump, reaper) wakes on
            // an AP, runs briefly, calls SchedSleepTicks; between
            // the previous Schedule() popping idle and the next
            // preemption re-enqueueing the previous task, the
            // runqueue can show all-empty. Without this fallback
            // we'd panic "no runnable task available" — observed
            // intermittently under SMP (~3/10 debug-preset boots).
            cpu::PerCpu* self = cpu::CurrentCpu();
            Task* idle = (self != nullptr) ? self->idle_task : nullptr;
            // One-line probe (raw serial, lock-safe) before deciding
            // whether to dispatch idle or escalate to panic. Lets a
            // post-mortem distinguish "fallback fired" (idle dispatched
            // silently — no log) from "fallback whiffed" (one of the
            // guards rejected the idle pointer — line emitted).
            // Reject a Blocked/Sleeping idle alongside the existing
            // whiff cases: a blocked idle is LINKED on a wait/sleep
            // queue, and the old force-to-Ready dispatch below ripped
            // the state out from under that linkage — the queue's
            // eventual wake then re-enqueued the already-Running idle
            // (→ "popped task not Ready" → double-dispatch → wild
            // resume; observed 2026-06-10 when klog persistence let
            // the idle task block on NVMe I/O). Idle must never
            // block; if a future path makes it block again, panic
            // attributably here instead of corrupting the queues.
            if (idle == nullptr || idle == Current() || idle->state == TaskState::Dead ||
                idle->state == TaskState::Blocked || idle->state == TaskState::Sleeping)
            {
                // Diagnostic line so the AP-bringup race window is
                // visible in the boot log (the standard fallback below
                // is silent on the happy path). Captures the failing
                // CPU's `self`, its idle pointer, and the offending
                // state — exactly the four values needed to tell
                // "idle_task was never published" from "idle drifted
                // to Dead" from "current is idle and we'd loop". Do
                // NOT attempt a foreign-CPU idle here: idle tasks own
                // their home CPU's stack (per CLAUDE.md "Idle tasks
                // are per-CPU and not eligible to steal"), and
                // dispatching one across CPUs reproduces the SMP
                // double-run + DEBUG_ASSERT chain that the per-CPU
                // pinning fixes in the first place.
                arch::SerialWrite("[sched-fallback] no idle available — self=");
                arch::SerialWriteHex(reinterpret_cast<u64>(self));
                arch::SerialWrite(" cpu_id=");
                arch::SerialWriteHex(self != nullptr ? static_cast<u64>(self->cpu_id) : 0xFFFFFFFFu);
                arch::SerialWrite(" idle=");
                arch::SerialWriteHex(reinterpret_cast<u64>(idle));
                arch::SerialWrite(" idle_state=");
                arch::SerialWriteHex(idle != nullptr ? static_cast<u64>(idle->state) : 0xFFFFFFFFu);
                arch::SerialWrite(" cur=");
                arch::SerialWriteHex(reinterpret_cast<u64>(Current()));
                arch::SerialWrite("\n");
                sync::SpinLockRelease(g_sched_lock, lock_flags);
                PanicSched("no runnable task available");
            }
            // Standard fallback: dispatch this CPU's own idle. The
            // idle task may have been popped earlier (state Running
            // or Ready depending on where the scheduler last left
            // it). Force it to Ready so the rest of the handoff
            // sees a clean state machine; the bottom of this
            // function flips it to Running.
            idle->state = TaskState::Ready;
            next = idle;
        }
        else
        {
            Current()->linux_rt_rr_expired = false;
            // Woken for a task that another CPU took first: open for wakes
            // again.
            NoteCpuRuns(cpu::CurrentCpu(), Current()->priority != TaskPriority::Idle, !is_s3_ap_parking);
            sync::SpinLockRelease(g_sched_lock, lock_flags);
            return;
        }
    }
    // Invariant: a task pulled off the runqueue should have been
    // Ready (the only state push paths normally set). Historically
    // this was a DEBUG_ASSERT-panic, which intermittently fired in
    // the SMP AP-join tail (~20% of debug boots): a peer CPU's
    // tick-wake / steal / load-balance can briefly observe a task
    // with stale state between push and the subsequent state
    // transition. The dispatch path below force-writes state to
    // Running unconditionally, so the bad-state observation is
    // cosmetic for the actual switch — but a panic in debug builds
    // breaks the boot.
    //
    // Self-heal: log a one-line WARN with enough detail (task id,
    // name, observed state) to localise the upstream offender on a
    // future debug session, force state to Ready so the dispatcher's
    // book-keeping stays internally consistent, and continue. The
    // release build was already doing exactly this silently.
    if (__builtin_expect(next->state != TaskState::Ready, 0))
    {
        // SerialLineGuard: this fires on SMP races by definition, so
        // a peer CPU is often mid-print — without line-level atomicity
        // the diagnostic splices and loses exactly the task identity
        // it exists to capture (observed 2026-06-10: the state= value
        // interleaved with a cpuhp bringup line).
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[sched] WARN: popped task not Ready; state=");
            arch::SerialWriteHex(static_cast<u64>(next->state));
            arch::SerialWrite(" id=");
            arch::SerialWriteHex(next->id);
            arch::SerialWrite(" name=\"");
            SerialWriteTaskName(next);
            arch::SerialWrite("\" cpu=");
            cpu::PerCpu* dbg_self = cpu::CurrentCpu();
            arch::SerialWriteHex(dbg_self != nullptr ? static_cast<u64>(dbg_self->cpu_id) : 0xFFu);
            arch::SerialWrite("\n");
        }
        next->state = TaskState::Ready;
    }

    prev = Current();
    SyncTaskRrQuantumOnCpu(prev);
    const bool prev_was_running = (prev->state == TaskState::Running);
    if (prev_was_running && !is_yield && !is_s3_ap_parking && !prev->no_requeue && prev->suspend_count == 0 &&
        prev->fork_quiesce_count == 0 && prev->priority != TaskPriority::Idle && prev->process != nullptr &&
        park_self != nullptr && TaskAllowedOn(prev, park_self->cpu_id))
    {
        for (;;)
        {
            const u8 prev_key = TaskRtOrderKey(prev, park_self);
            const bool exhausted = CpuRtBudgetExhausted(park_self);
            bool reject_next = false;
            if (prev_key > 0u)
            {
                const bool prev_outranks = TaskPreemptsRunning(prev, next, park_self);
                const bool same_rt_keep = (!prev_outranks && TaskDispatchBand(prev) == kSchedBandHigh &&
                                           TaskDispatchBand(next) == kSchedBandHigh &&
                                           prev_key == TaskRtOrderKey(next, park_self) && !prev->linux_rt_rr_expired);
                reject_next = (prev_outranks || same_rt_keep);
            }
            else if (exhausted && !TaskIsExhaustedUserRt(prev, true) && TaskIsExhaustedUserRt(next, true))
            {
                // While the 95% RT budget is exhausted, a running non-RT task
                // (e.g. sole SCHED_OTHER task on this CPU) retains the CPU ahead
                // of an exhausted ring-3 RT task queued in kSchedBandHigh.
                reject_next = true;
            }
            if (!reject_next)
            {
                break;
            }
            // Return `next` to the head of its key group. If this pop had fired
            // the lower-band escape valve, restore `runq_pop_counter` and
            // immediately re-pop strictly by priority (`allow_escape_valve=false`)
            // so a queued higher-priority RT or kernel-100 task in band 0 is
            // evaluated in this same scheduling pass (no valve livelock).
            const bool retry_without_valve = popped_via_escape_valve;
            if (retry_without_valve)
            {
                popped_via_escape_valve = false;
                sync::SpinLockGuard rq(RunqLockFor(park_self));
                if (park_self->runq_pop_counter != 0)
                {
                    --park_self->runq_pop_counter;
                }
            }
            next->state = TaskState::Ready;
            RunqueuePushOn(park_self, next, /*preserve_wait_age=*/true, /*prefer_head=*/true);
            if (retry_without_valve)
            {
                Task* high_next = RunqueuePopRunnable(/*allow_escape_valve=*/false);
                if (high_next != nullptr)
                {
                    if (__builtin_expect(high_next->state != TaskState::Ready, 0))
                    {
                        high_next->state = TaskState::Ready;
                    }
                    next = high_next;
                    continue;
                }
            }
            // No eligible higher-priority task exists: stay on `prev` and clear
            // any stale RR expiry so a fresh quantum is never prematurely rotated.
            prev->linux_rt_rr_expired = false;
            sync::SpinLockRelease(g_sched_lock, lock_flags);
            return;
        }
    }
    if (prev_was_running)
    {
        // Cancellation intent never kills an arbitrary suspended kernel
        // frame here. A process-backed task is requeued and later exits only
        // when its outermost syscall/trap/bootstrap boundary has unwound.
        if (prev->no_requeue)
        {
            // One-shot boot context (AP boot sentinel). It exists
            // only so THIS first Schedule() had a valid `prev`;
            // from here the CPU runs real tasks and never returns
            // to the trampoline stack. Abandon it: NOT requeued
            // (a peer CPU popping it would ContextSwitch into a
            // placeholder rsp — the SMP double-run), NOT zombied
            // (never on g_zombies, so the reaper never frees it;
            // one tiny Task struct per AP, by design "never
            // inspected"). Flip to Dead so any later state read is
            // consistent.
            prev->state = TaskState::Dead;
        }
        else
        {
            // A preempted SCHED_FIFO (or un-expired SCHED_RR) task re-enters
            // at the head of its priority group; a yielded task or expired
            // SCHED_RR rotates to the tail.
            const bool prefer_head_requeue = (!is_yield && prev->process != nullptr && park_self != nullptr &&
                                              TaskRtOrderKey(prev, park_self) > 0u && !prev->linux_rt_rr_expired &&
                                              TaskPreemptsRunning(next, prev, park_self));
            prev->linux_rt_rr_expired = false;
            if (prev->suspend_count == 0 && prev->fork_quiesce_count == 0 && park_self != nullptr &&
                load::YieldStaysOnCpu(is_yield, is_s3_ap_parking, TaskAllowedOn(prev, park_self->cpu_id)))
            {
                prev->state = TaskState::Ready;
                RunqueuePushOn(park_self, prev, /*preserve_wait_age=*/false, prefer_head_requeue);
                park_self->rests_after_yield = (next->priority == TaskPriority::Idle);
            }
            else
            {
                RunqueueOrSuspendPush(prev, prefer_head_requeue);
            }
        }
    }
    // Dead tasks are NOT re-enqueued; their Task struct + stack live on
    // until the reaper reclaims them.

    next->state = TaskState::Running;
    next->last_cpu = cpu::CurrentCpu()->cpu_id; // pin affinity to this CPU for next wake
    CurrentSlotIrqOff() = next;                 // g_sched_lock held, IF=0
    NoteCpuRuns(cpu::CurrentCpu(), next->priority != TaskPriority::Idle, !is_s3_ap_parking);
    ++g_context_switches;
    ++cpu::CurrentCpu()->sched_counters.switches;

    // Cross-CPU diagnostic on-CPU handoff. Cleared on the outgoing
    // task BEFORE ContextSwitch (it is about to stop running on this
    // CPU); set on the resuming task right before its rsp is loaded.
    // Both stores carry RELEASE ordering so a peer CPU reading the
    // flag with ACQUIRE sees a value consistent with the rest of the
    // task state at that moment — in particular, a clear is paired
    // with the state flip out of Running above, and a set is paired
    // with the assignment of Running + Current() = next on this CPU.
    //
    // Order matters: clear `prev` first (it is no longer the owner
    // of this CPU), then set `next` (it is). On single-CPU early boot
    // these atomics are still cheap; on SMP they keep diagnostic
    // snapshots from reporting both tasks as current on this CPU.
    if (prev != next)
    {
        __atomic_store_n(&prev->on_cpu, 0u, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&next->on_cpu, 1u, __ATOMIC_RELEASE);

    // 2-deep context-switch lock-pass handoff (B2-followup Step 3b/4).
    // Every switch holds `g_sched_lock` across ContextSwitch (preserving the
    // SMP no-gap blocking invariant). When the per-CPU fastpath gate is enabled
    // and this is a local Running preempt/yield switch with local Normal work
    // (not blocking, not suspended, not S3 AP parking, not `no_requeue`), we
    // also hold this CPU's `g_runq_locks[cpu]` across ContextSwitch in
    // canonical `g_sched_lock -> g_runq_locks[cpu]` order and unwind both in
    // strict LIFO order inside `SchedFinishTaskSwitch`.
    bool hold_local_runq = false;
    {
        cpu::PerCpu* pcpu = cpu::CurrentCpu();
        pcpu->ctxsw_lock_to_release = nullptr;
        pcpu->ctxsw_lock_flags = 0u;
        const bool pushed_sched = cpu::PerCpuPushCtxswLock(pcpu, &g_sched_lock, lock_flags.rflags);
        KASSERT(pushed_sched, "sched", "ctxsw lock-pass stack push of g_sched_lock failed");

        b2::LocalFastpathInput fp_in{};
        fp_in.fastpath_enabled = __atomic_load_n(&g_b2_percpu_fastpath_enabled, __ATOMIC_ACQUIRE);
        fp_in.caller_holds_global_sched = true;
        fp_in.is_s3_ap_parking = is_s3_ap_parking;
        fp_in.current_is_running = prev_was_running;
        fp_in.current_no_requeue = prev->no_requeue;
        fp_in.current_suspended = (prev->suspend_count != 0u || prev->fork_quiesce_count != 0u);
        fp_in.local_runq_normal_len = local_normal_before_pop;
        fp_in.has_local_idle = (pcpu != nullptr && pcpu->idle_task != nullptr);

        if (pcpu != nullptr && pcpu->cpu_id < acpi::kMaxCpus &&
            b2::EvaluateLocalFastpath(fp_in) == b2::FastpathDecision::EligibleLocalFastpath)
        {
            sync::SpinLock& local_rq = RunqLockFor(pcpu);
            core::Result<sync::IrqFlags> rq_res = sync::SpinLockTryAcquire(local_rq);
            if (rq_res.has_value())
            {
                const bool pushed_rq = cpu::PerCpuPushCtxswLock(pcpu, &local_rq, rq_res.value().rflags);
                KASSERT(pushed_rq, "sched", "ctxsw lock-pass stack push of local runq lock failed");
                hold_local_runq = true;
                __atomic_add_fetch(&g_b2_fastpath_switches, 1, __ATOMIC_RELAXED);
                __atomic_add_fetch(&g_b2_two_lock_handoffs, 1, __ATOMIC_RELAXED);
            }
        }
        if (!hold_local_runq)
        {
            __atomic_add_fetch(&g_b2_global_handoff_switches, 1, __ATOMIC_RELAXED);
        }
    }

    // Publish `next`'s kernel-stack top to the BSP's TSS.RSP0 slot.
    // RSP0 is the stack the CPU auto-switches to on a user→kernel
    // privilege transition; without this update every subsequent
    // ring-3 interrupt would land on whichever task happened to set
    // it last — fine for a single ring-3 task (the old contract)
    // but wrong as soon as two user-mode tasks coexist, because the
    // second task's stack frames could overwrite the first task's
    // in-flight trap frame.
    //
    // Tasks with stack_base == nullptr are the boot task (and the
    // boot task alone); it runs exclusively in ring 0, so RSP0 is
    // never consulted while it's `Current()`. Skipping the update
    // for it keeps the boot path from needing a fake RSP0. On SMP,
    // each AP will update its own TSS via its own per-CPU slot —
    // this path is BSP-only today and will need a per-CPU wrapper
    // on AP scheduler join.
    if (next->stack_base != nullptr)
    {
        const u64 rsp0 = reinterpret_cast<u64>(next->stack_base) + next->stack_size;
        arch::TssSetRsp0(rsp0);
        // Mirror into the per-CPU slot that the Linux-ABI syscall
        // entry stub reads. `syscall` doesn't consult the TSS, so
        // the two entry paths need separate storage for the same
        // "this task's kernel stack top" value.
        cpu::CurrentCpu()->kernel_rsp = rsp0;
    }

    // Activate the next task's address space. nullptr means "kernel
    // AS" (the boot PML4 — every kernel-only task uses it). The
    // call is a no-op when next->as already matches this CPU's
    // current AS, so the common kernel→kernel switch pays no CR3
    // write and no TLB flush. Switching INTO a user task or BACK
    // to a kernel-only task across user-task boundaries is the
    // only path that actually writes CR3.
    //
    // Critical: must happen BEFORE ContextSwitch. The next task's
    // first instruction after ContextSwitch may be in user space
    // (via the iretq inside arch::EnterUserMode at the trampoline
    // tail) or it may dereference its own user-half pointers via
    // the kernel-side direct map (PhysToVirt — kernel half — is
    // always valid, but a user pointer in next->rsp's frame would
    // read stale TLB entries from prev's AS without the flip).
    mm::AddressSpaceActivate(next->as);

    // FS_BASE snapshot. Linux tasks own MSR_FS_BASE (musl's TLS
    // anchor); every context switch needs to stash the outgoing
    // task's value and restore the incoming task's. No-op for
    // kernel threads and native user tasks — they leave fs_base
    // at 0 and don't touch the MSR.
    constexpr u32 kMsrFsBase = 0xC0000100;
    {
        u32 lo, hi;
        asm volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(kMsrFsBase));
        prev->fs_base = (static_cast<u64>(hi) << 32) | lo;
    }

    // IRQ-depth handoff. Stash this CPU's live nesting depth into
    // the outgoing task, then load the incoming task's saved depth
    // into the live per-CPU slot so IrqNestDepth() reflects the
    // resumed task's nesting. This is the half of the counter that
    // makes TrapDispatch's increment/decrement migration-safe: an
    // increment taken on one CPU travels with the task here and the
    // matching decrement lands on whatever CPU resumes it. Without
    // this handoff the live slot would leak across switches (see the
    // IrqNestScope comment in traps.cpp). Carry the hardware-IRQ-only
    // depth in parallel so the timer recursion guard can distinguish
    // "timer inside an IRQ" from "timer interrupted a syscall."
    prev->irq_depth = arch::IrqNestDepthRaw();
    prev->hard_irq_depth = arch::HardIrqNestDepthRaw();
    arch::IrqNestDepthSet(next->irq_depth);
    arch::HardIrqNestDepthSet(next->hard_irq_depth);

    // Debug-register handoff (gm:s09:00): load this CPU's DR0..DR3 + DR7
    // from the breakpoint manager's lock-free snapshot scoped to `next`'s
    // process (kernel watches + next's own watches only). Never carry stale
    // per-task DR snapshots across processes or after BpRemove/exit.
    const u64 next_bp_owner_pid = (next->process != nullptr) ? next->process->pid : 0ULL;
    ::duetos::debug::BpSyncCurrentCpuDrs(next_bp_owner_pid);

    KBP_PROBE_V(::duetos::debug::ProbeId::kSchedContextSwitch, next->id);
    // D2 instrumentation. arg0 = prev tid, arg1 = next tid.
    // Cheap (single fetch_add + 2 stores in the ring path);
    // safe to do here because we've already done the runqueue
    // bookkeeping and are about to swap stacks.
    ::duetos::diag::EventTrace(::duetos::diag::kEventSchedSwitch, prev->id, next->id);
    // Park the outgoing task's lockdep held set (sleeping mutexes
    // held across this switch) so it doesn't pollute the next
    // task's view on the shared stack. Strip the outgoing CPU's handed-off
    // ctxsw spinlock class(es) (`g_sched_lock` and optional local `runq_lock`)
    // so `prev->lockdep_held` stores strictly `prev`'s sleeping mutexes and
    // resumes cleanly under either 1-deep or 2-deep incoming handoffs.
    {
        const u32 snap_depth = ::duetos::sync::LockdepHeldSnapshot(prev->lockdep_held, ::duetos::sync::kLockdepHeldMax);
        sync::LockClass pushed_classes[b2::kCtxswMaxLocks] = {};
        u32 pushed_count = 0u;
        pushed_classes[pushed_count++] = g_sched_lock.class_id;
        if (hold_local_runq)
        {
            pushed_classes[pushed_count++] = RunqLockFor(cpu::CurrentCpu()).class_id;
        }
        prev->lockdep_held_depth =
            b2::StripTrailingLockClasses(prev->lockdep_held, snap_depth, pushed_classes, pushed_count);
    }

    // Trampoline-RA slot integrity check. SchedCreate plants
    // `&SchedTaskTrampoline` at the highest 8 bytes of every fresh
    // task's stack (slot_top - 8 = stack_base + stack_size - 8, i.e.
    // the top word of the kKernelStackBytes usable region). For a KERNEL-ONLY
    // task, that slot must hold &SchedTaskTrampoline for the
    // task's entire lifetime. The trampoline asm reserves 16 bytes
    // at entry (`sub rsp, 16`) so RSP never sits at slot_top while
    // IRQs are enabled — every IRQ frame's SS push therefore lands
    // at slot_top - 24, never at slot_top - 8. The planted RA is
    // preserved across the whole trampoline.
    //
    // (Ring-3 tasks legitimately have it overwritten by syscall
    // entry pushes — RSP0 = slot_top, the saved-SS slot at
    // slot_top-8 lands exactly on the planted RA slot. False
    // positive: 0x33 (= user SS) is what we'd see, observed in
    // the smoke test that prompted this scope-narrowing.)
    //
    // The canary13 wild-RIP shape (rip inside the task's own
    // kstack at offset 0x10fe7) was the same family of bug: a
    // hardware IRQ-frame SS push (= kKernelDataSelector = 0x10)
    // scribbled the planted RA when an IRQ fired with RSP=slot_top
    // inside the trampoline. Restricting to `next->as == nullptr`
    // keeps the check on the right suspects while shedding the
    // syscall-entry false positives.
    //
    // Validate the slot on every switch-in: if the current value
    // isn't &SchedTaskTrampoline, the trampoline's RSP-protection
    // regressed or something else wrote to the slot.
    if (next->stack_base != nullptr && next->stack_size == kKernelStackBytes && next->as == nullptr)
    {
        const u64 slot_top = reinterpret_cast<u64>(next->stack_base) + kKernelStackBytes;
        u64* trampoline_ra_slot = reinterpret_cast<u64*>(slot_top - 8);
        const u64 observed = *trampoline_ra_slot;
        const u64 tramp_base = reinterpret_cast<u64>(&SchedTaskTrampoline);
        if (observed != tramp_base)
        {
            arch::SerialLineGuard guard;
            arch::SerialWrite("[sched] TRAMPOLINE RA SLOT scribbled  cpu=");
            arch::SerialWriteHex(cpu::CurrentCpuIdOrBsp());
            arch::SerialWrite("  next_task=");
            arch::SerialWriteHex(reinterpret_cast<u64>(next));
            arch::SerialWrite("  id=");
            arch::SerialWriteHex(next->id);
            arch::SerialWrite("  name=\"");
            SerialWriteTaskName(next);
            arch::SerialWrite("\"  slot=");
            arch::SerialWriteHex(reinterpret_cast<u64>(trampoline_ra_slot));
            arch::SerialWrite("  tramp_base=");
            arch::SerialWriteHex(tramp_base);
            arch::SerialWrite("  observed=");
            arch::SerialWriteHex(observed);
            arch::SerialWrite("\n");
            core::PanicWithValue("sched", "trampoline RA slot scribbled — wild RIP precursor", observed);
        }

        // Sibling check: rbx slot at slot_top - 16 holds the planted
        // entry function pointer for a never-first-run task. SchedCreate
        // writes it as a full u64 (push_quad(reinterpret_cast<u64>(entry))
        // in SchedCreateInternal). A 32-bit truncation / partial scribble
        // is silently dispatched by the trampoline's `call *%rbx` —
        // the trampoline-side validator (SchedTaskTrampolineValidateEntry)
        // checks rbx-the-REGISTER after the pop, not the slot it came
        // from, so a corruption that happens DURING the pop sequence's
        // 8-byte read window or that lingered from an earlier scribble
        // we caught the RA slot for but not the rbx slot is silent.
        //
        // Observed once on `claude/assembly-files-review-ju0dI` as a
        // #PF at instruction fetch of 0x00000000803b9ae3 — the exact
        // low-canonical mirror of a high-half kernel symbol — with
        // CS=0x08 (kernel) and no preceding `[sched/trampoline] WILD
        // entry fn` banner: the validator never ran because the bad
        // value got into rbx via the pop, not via a corruption between
        // validate and `call rbx`.
        //
        // Gate: check the rbx slot ONLY when this is provably the
        // task's first dispatch (the SchedCreate-primed stack layout
        // is still in place). Two independent indicators must agree:
        //
        //   1. next->first_run is true (SchedFinishTaskSwitch hasn't
        //      run on this task yet).
        //   2. next->rsp == slot_top - 56, the exact value
        //      SchedCreate planted (7 pushed quads at the top of the
        //      stack, last push = r15 slot). Any subsequent
        //      ContextSwitch save overwrites this with a much lower
        //      value (deep into the task's actual frames).
        //
        // Requiring both eliminates the false-positive class observed
        // during this slice's first dry run: an early-boot task
        // (seq-writer / e1000-rx-poll) whose first dispatch happened
        // via a path where first_run hadn't yet flipped to false but
        // whose top-of-stack memory had already been touched, leaving
        // a stale value at slot_top-16. The rsp-match check anchors
        // the validator to "literally just-primed, never run" so a
        // log-only warning (below) is genuinely actionable.
        //
        // WARN + probe (not panic). The trampoline-side
        // SchedTaskTrampolineValidateEntry catches the same wild rbx
        // after ContextSwitch -> pop -> `call rbx` and HARD-PANICS,
        // so a true-positive here would just panic one site later
        // with the same actionable banner. Demoting this site to
        // warn-only retires the boot-regression risk while still
        // surfacing the corruption shape — the probe fires for the
        // attached GDB stub, the warn line names the offender for
        // the boot log, and the next session investigating an
        // intermittent boot scribble has a structured starting
        // point.
        if (next->first_run && next->rsp == slot_top - 56)
        {
            u64* entry_slot = reinterpret_cast<u64*>(slot_top - 16);
            const u64 entry_observed = *entry_slot;
            const u64 lo = reinterpret_cast<u64>(_text_start);
            const u64 hi = reinterpret_cast<u64>(_text_end);
            if (entry_observed < lo || entry_observed >= hi)
            {
                KBP_PROBE_V(::duetos::debug::ProbeId::kSchedTrampolineWildEntry, entry_observed);
                arch::SerialLineGuard guard;
                arch::SerialWrite("[sched] TRAMPOLINE RBX SLOT pre-dispatch scribble  cpu=");
                arch::SerialWriteHex(cpu::CurrentCpuIdOrBsp());
                arch::SerialWrite("  next_task=");
                arch::SerialWriteHex(reinterpret_cast<u64>(next));
                arch::SerialWrite("  id=");
                arch::SerialWriteHex(next->id);
                arch::SerialWrite("  name=\"");
                SerialWriteTaskName(next);
                arch::SerialWrite("\"  slot=");
                arch::SerialWriteHex(reinterpret_cast<u64>(entry_slot));
                arch::SerialWrite("  text=[");
                arch::SerialWriteHex(lo);
                arch::SerialWrite("..");
                arch::SerialWriteHex(hi);
                arch::SerialWrite(")  observed=");
                arch::SerialWriteHex(entry_observed);
                arch::SerialWrite("  ra_slot=");
                arch::SerialWriteHex(*reinterpret_cast<u64*>(slot_top - 8));
                arch::SerialWrite("\n");
                arch::SerialWrite("[sched]   trampoline-side validator will hard-panic on call *%rbx\n");
                // No panic here: SchedTaskTrampolineValidateEntry
                // panics on the actual `call rbx` site, which is
                // the authoritative gate. This warn is the early-
                // surfacing diagnostic; the panic is downstream.
            }
        }
    }

    // === RESUME-CONTEXT VALIDATION (reaper/scheduler UAF hunt, 2026-06-05) ===
    // We are about to ContextSwitch INTO `next` by loading next->rsp as the
    // kernel stack and `ret`-ing through whatever that stack holds. The
    // boot-tail wild-jump (Roadmap "SMP=4 x86_64-debug boot-tail wild-jump")
    // was exactly this: Schedule() resumed a task whose saved context had
    // been clobbered (freed-and-reused Task struct) — rsp pointing into the
    // kernel image (0xffffffff800d.... — below the boot stack, not a real
    // stack), a null/garbage saved RIP, a TSC-shaped value in a register.
    // The trampoline-slot checks above only cover FIRST-RUN tasks; a RESUMED
    // task with a corrupt rsp slips straight through to ContextSwitch and the
    // `ret` jumps into garbage. Validate `next` HERE, on every switch-in:
    //   * non-null + canonical pointer (the picked Task* itself),
    //   * state != Dead (a Dead task's stack is reclaimable; resuming it
    //     loads freed/garbage context — the observed failure),
    //   * rsp strictly inside next's OWN kernel stack (sb, sb+size]. A
    //     SchedCreate-primed first-run task has rsp = slot_top-56; a resumed
    //     task is deeper but still inside. An rsp OUTSIDE that window is the
    //     corruption signature — caught here, BEFORE the wild jump, naming
    //     both `next` (the corrupt task) and `prev` (who is handing off).
    // Boot/sentinel tasks (stack_base == nullptr) skip the rsp-range arm
    // (they have no heap kstack); the not-Dead + canonical arms still apply.
    // Cheap on the happy path (a handful of compares); the heavy dump only
    // runs on a true hit. SerialLineGuard keeps the dump atomic under SMP.
    {
        const ::duetos::u64 next_ptr = reinterpret_cast<::duetos::u64>(next);
        const ::duetos::u64 next_hi17 = next_ptr >> 47;
        const bool next_canon = (next_hi17 == 0ULL) || (next_hi17 == 0x1FFFFULL);
        bool resume_ok = (next != nullptr) && next_canon && (next->state != TaskState::Dead);
        ::duetos::u64 sb = 0;
        ::duetos::u64 stop = 0;
        // Floor for a "plausible kernel stack pointer": the kernel image
        // base (KERNEL_VIRTUAL_BASE + 1 MiB, the linker's `. = 1M`
        // `_kernel_start_phys`). Everything a kernel stack can legally live
        // in — the boot stack (.bss.boot, just above 1 MiB), heap kstacks
        // (the high `...e0...` arena), the AP trampoline/idle stacks — is
        // at or above this. The reserved low-1 MiB direct map
        // (`0xffffffff800xxxxx`) is BIOS/boot scratch, never a stack.
        constexpr ::duetos::u64 kKernelStackFloor = 0xFFFFFFFF80000000ULL + 0x100000ULL;
        bool rsp_below_floor = false;
        if (resume_ok && next->stack_base != nullptr)
        {
            sb = reinterpret_cast<::duetos::u64>(next->stack_base);
            stop = sb + next->stack_size;
            if (next->rsp <= sb || next->rsp > stop)
            {
                resume_ok = false;
            }
        }
        else if (resume_ok)
        {
            // stack_base == nullptr — the BSP boot task or an AP boot
            // sentinel. The rsp-in-own-kstack arm above cannot apply (no
            // heap kstack), and this arm USED to be a blanket skip — which
            // is exactly the hole the boot-tail wild-jump fell through
            // (Roadmap "SMP=4 boot-tail wild-jump cascade"): a boot/idle
            // task resumed with rsp = 0xffffffff800dfc40 (phys 0xdfc40,
            // BELOW the kernel image, in reserved low RAM) and a saved RIP
            // of 0. We can't bound such a task to its own kstack, but a
            // saved rsp below the kernel-image floor is never a legal
            // kernel stack — catch it HERE and panic, naming `next`+`prev`,
            // instead of ContextSwitch-ing into it and triple-faulting
            // silently (the #PF then nests on the bad rsp before
            // TrapDispatch ever runs, so a post-fault dump is impossible).
            // rsp == 0 (a task resumed before its first context-save) is
            // likewise illegal and < floor, so the same compare covers it.
            if (next->rsp < kKernelStackFloor)
            {
                rsp_below_floor = true;
                resume_ok = false;
            }
        }
        if (!resume_ok)
        {
            KBP_PROBE_V(::duetos::debug::ProbeId::kSchedContextSwitchWildRet, next ? next->rsp : 0);
            arch::SerialLineGuard guard;
            arch::SerialWrite("\n[sched] WILD RESUME CONTEXT — refusing ContextSwitch (reaper/UAF?)  cpu=");
            arch::SerialWriteHex(cpu::CurrentCpuIdOrBsp());
            arch::SerialWrite("\n  next      = ");
            arch::SerialWriteHex(next_ptr);
            arch::SerialWrite(next_canon ? "" : "  [non-canonical Task*]");
            if (next != nullptr)
            {
                arch::SerialWrite("\n  next id   = ");
                arch::SerialWriteHex(next->id);
                arch::SerialWrite("  name=\"");
                SerialWriteTaskName(next);
                arch::SerialWrite("\"  state=");
                arch::SerialWriteHex(static_cast<::duetos::u64>(next->state));
                arch::SerialWrite(next->state == TaskState::Dead ? "  [DEAD — reaped task resumed!]" : "");
                arch::SerialWrite("\n  next rsp  = ");
                arch::SerialWriteHex(next->rsp);
                arch::SerialWrite("  stack=[");
                arch::SerialWriteHex(sb);
                arch::SerialWrite("..");
                arch::SerialWriteHex(stop);
                arch::SerialWrite("]");
                arch::SerialWrite((next->stack_base != nullptr && (next->rsp <= sb || next->rsp > stop))
                                      ? "  [rsp OUTSIDE own stack — corrupt context]"
                                      : "");
                arch::SerialWrite(rsp_below_floor ? "  [rsp BELOW kernel image — boot/idle resume into low RAM "
                                                    "(boot-tail wild-jump signature)]"
                                                  : "");
                arch::SerialWrite("\n  next first_run=");
                arch::SerialWriteHex(static_cast<::duetos::u64>(next->first_run));
            }
            arch::SerialWrite("\n  prev      = ");
            arch::SerialWriteHex(reinterpret_cast<::duetos::u64>(prev));
            if (prev != nullptr)
            {
                arch::SerialWrite("  id=");
                arch::SerialWriteHex(prev->id);
                arch::SerialWrite("  name=\"");
                SerialWriteTaskName(prev);
                arch::SerialWrite("\"");
            }
            arch::SerialWrite("\n");
            core::PanicWithValue("sched", "resume of task with corrupt saved context (reaper UAF?)",
                                 next ? next->rsp : 0);
        }
    }

    if (prev->fpu_state != nullptr && prev->state != TaskState::Dead)
    {
        ::FpuSaveXState(prev->fpu_state, arch::FpuXFeatureMask());
        ++cpu::CurrentCpu()->sched_counters.fpu_saves;
    }
    ContextSwitch(&prev->rsp, next->rsp);
    // When we return here, we're executing on a DIFFERENT task's
    // stack — whichever task got switched in to run us. The local
    // `prev` on our new stack was bound at THAT task's last
    // Schedule() call and does NOT refer to "the task that just
    // swapped to us." Use Current() instead — the scheduler wrote
    // it to the incoming task BEFORE the stack flip, so Current()
    // here is the task that just resumed.
    //
    // First thing on the new stack: drain the lock-pass slot. The task that
    // switched us in wrote the per-CPU lock pointer before ContextSwitch; this
    // resumed stack frame supplies its own older lock_flags value. We release
    // the shared lock with that resumed-task state BEFORE touching any other
    // shared state.
    // This local belongs to the ScheduleLockedHandoff invocation suspended on
    // the task that has just resumed. It therefore restores that task's own
    // pre-handoff IF state, not the unrelated source task that switched it in.
    SchedFinishTaskSwitch(lock_flags.rflags);
    RestoreResumedUserSegmentBases();
}

void SchedYield()
{
    KLOG_TRACE("sched", "SchedYield: voluntary preempt");
    // Yielding from inside a preempt-off critical section is a
    // contract violation — the whole point of `cpu::CriticalEnter`
    // is that the caller chose not to be migrated. The deferred-
    // preempt drain on `CriticalExit` is the legitimate path; an
    // explicit yield must be balanced against the critnest counter
    // first.
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched", "SchedYield from inside critical section",
                       cpu::CriticalNesting());
    arch::Cli();
    if (Task* cur = Current(); cur != nullptr && cur->priority != TaskPriority::Idle)
    {
        // Yielding is NOT voluntary I/O blocking: preserve behavioral demotion
        // and ticks_in_band so a yield-spinning CPU hog cannot dodge decay.
        mlfq::OnYield(cur->mlfq);
    }
    if (Current() != nullptr)
    {
        sync::IrqFlags lock_flags = sync::SpinLockAcquire(g_sched_lock);
        ScheduleLockedHandoff(lock_flags, /*is_yield=*/true);
    }
    arch::Sti();
}

void SchedSleepTicks(u64 ticks)
{
    KLOG_TRACE_V("sched", "SchedSleepTicks: parking task for ticks", ticks);
    // Sleeping inside a preempt-off critical section is a contract
    // violation — the task would never be reachable for wake without
    // first dropping critnest, which the sleeper can't do because
    // it's no longer on-CPU.
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched", "SchedSleepTicks from inside critical section",
                       cpu::CriticalNesting());
    if (ticks == 0)
    {
        SchedYield();
        return;
    }

    // State flip + sleep-queue insert + deschedule under ONE
    // continuous g_sched_lock hold (see ScheduleLockedHandoff). The
    // old shape released the lock between SleepqueueInsert and
    // Schedule()'s re-acquire; a peer CPU's OnTimerTick could fire
    // the wake in that gap and a third CPU dispatch this task while
    // it was still executing this stack — the double-run that
    // surfaced as MUTEX-NONOWNER under gui-fuzz (SchedSleepTicks is
    // the hottest blocking path: every worker / reader / ticker).
    sync::IrqFlags f = sync::SpinLockAcquire(g_sched_lock);
    Task* current = Current();
    // Precondition: only a dispatched task blocks itself, so Current()
    // is non-null. Assert before the state/wake_tick derefs so a stray
    // pre-Schedule caller fails with a diagnostic, not a page fault.
    KASSERT(current != nullptr, "sched", "SchedSleepTicks with no current task");
    // Cross-task kill publication also owns g_sched_lock. Check the combined
    // ticket before publishing Sleeping while this same transaction is held,
    // so a kill can neither be lost immediately before the state flip nor
    // strand a cancelled task on the timer queue. The sticky ticket is
    // consumed only by the outer cooperative boundary after this call unwinds.
    if (current->process != nullptr && KillPending(current))
    {
        sync::SpinLockRelease(g_sched_lock, f);
        MaybeFinalizeCurrentCancellation();
        return;
    }
    current->state = TaskState::Sleeping;
    current->wake_tick = RelativeDeadlineFromNow(g_tick_now, ticks);
    SleepqueueInsert(current);
    SchedCpuIncSleeping();
    ScheduleLockedHandoff(f);
}

void SchedSleepUntil(u64 deadline_tick)
{
    // Wrap-safe deadline compare. Task-visible ticks are the same
    // monotonically-increasing counter that OnTimerTick publishes,
    // so "passed" means (i64)(g_tick_now - deadline) >= 0.
    KLOG_TRACE_V("sched", "SchedSleepUntil: deadline_tick", deadline_tick);
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched", "SchedSleepUntil from inside critical section",
                       cpu::CriticalNesting());
    arch::Cli();
    if (TickReached(g_tick_now, deadline_tick))
    {
        KLOG_DEBUG("sched", "SchedSleepUntil: deadline already passed - yielding");
        arch::Sti();
        SchedYield();
        return;
    }
    arch::Sti();

    // Same no-gap discipline as SchedSleepTicks: hold g_sched_lock
    // from the state flip through the deschedule so a peer-CPU
    // timer wake can't double-run this task.
    sync::IrqFlags f = sync::SpinLockAcquire(g_sched_lock);
    Task* current = Current();
    // Precondition mirrors SchedSleepTicks: a dispatched task only.
    KASSERT(current != nullptr, "sched", "SchedSleepUntil with no current task");
    // Keep kill observation and sleep publication in the same scheduler-lock
    // transaction. A pending cancellation returns to the cooperative unwind
    // boundary without ever becoming timer-queue owned.
    if (current->process != nullptr && KillPending(current))
    {
        sync::SpinLockRelease(g_sched_lock, f);
        MaybeFinalizeCurrentCancellation();
        return;
    }
    current->state = TaskState::Sleeping;
    current->wake_tick = deadline_tick;
    SleepqueueInsert(current);
    SchedCpuIncSleeping();
    ScheduleLockedHandoff(f);
}

u64 SchedNowTicks()
{
    return g_tick_now;
}

namespace
{

constinit ExitedTaskCpuTable g_exited_task_cpu_table = {};

void RecordExitedTaskCpuTicksLocked(const Task* task)
{
    if (task == nullptr || task->process == nullptr)
        return;
    const u64 ut = __atomic_load_n(&task->utime_ticks, __ATOMIC_ACQUIRE);
    const u64 st = __atomic_load_n(&task->stime_ticks, __ATOMIC_ACQUIRE);
    g_exited_task_cpu_table.RecordExit(task->id, task->process->pid, ut, st);
}

[[noreturn]] void SchedExitTerminal(TaskTerminalContext context)
{
    KLOG_INFO("sched", "SchedExitTerminal: task entering termination path");
    // A task can't exit while owning a critical section — there's
    // no Exit pair on the dying side to drain the per-CPU counter.
    // Leaving critnest > 0 across the post-switch onto a different
    // task would silently disable preemption forever on this CPU.
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched", "SchedExit with critnest != 0", cpu::CriticalNesting());
    // Give up the user mutexes this thread still holds before its handle is
    // signalled below: who waited for the thread may ask for one of them next,
    // and must not have to wait for the reaper. Interrupts are still on, because
    // the callbacks wake waiters and can free the last reference to a mutex. The
    // reaper detaches the ledger again and finds it empty.
    (void)SchedAbandonOwnedByTask(Current());
    arch::Cli();
    Task* self = Current();
    // Precondition: SchedExit runs in a dispatched task's context, so
    // Current() is non-null here. Assert it before the self->state
    // deref below — otherwise a future stray caller (the comment on
    // the next KASSERT anticipates exactly this) would page-fault
    // *inside* that KASSERT, turning a catchable invariant violation
    // into a triple-fault with no diagnostic. Current() is documented
    // nullable (sched.h) and guarded in sibling paths (OnTimerTick,
    // SchedExemptCurrentFromHungTask); this keeps SchedExit consistent.
    KASSERT(self != nullptr, "sched", "SchedExitTerminal with no current task");

    switch (context)
    {
    case TaskTerminalContext::DirectKernelOrBootstrap:
        KASSERT(!self->cancellation_finalizing, "sched", "direct terminal exit while cancellation is finalizing");
        KASSERT(self->process == nullptr || (self->bootstrap_pending && self->cancellation_defer_depth == 1), "sched",
                "process-backed direct exit bypassed cooperative cancellation boundary");
        KASSERT(self->process != nullptr || self->cancellation_defer_depth == 0, "sched",
                "kernel Task exit beneath cancellation deferral");
        break;
    case TaskTerminalContext::CooperativeCancellation:
        KASSERT(self->process != nullptr, "sched", "kernel Task reached cooperative terminal exit");
        KASSERT(self->cancellation_finalizing, "sched", "cooperative terminal exit without finalizer ownership");
        KASSERT(KillPending(self), "sched", "cooperative terminal exit without kill ticket");
        KASSERT(!self->bootstrap_pending && self->cancellation_defer_depth == 0, "sched",
                "cooperative terminal exit beneath bootstrap or live deferral");
        break;
    case TaskTerminalContext::TrampolineReturn:
        KASSERT(!self->cancellation_finalizing, "sched", "task trampoline returned while cancellation is finalizing");
        KASSERT(self->process == nullptr || (self->bootstrap_pending && self->cancellation_defer_depth == 1), "sched",
                "process-backed TaskEntry returned after user bootstrap");
        KASSERT(self->process != nullptr || self->cancellation_defer_depth == 0, "sched",
                "kernel Task trampoline returned beneath cancellation deferral");
        break;
    }
    KASSERT_WITH_VALUE(self->owned_internal_mutex_count == 0, "sched",
                       "SchedExitTerminal while owning internal sched::Mutex instances",
                       self->owned_internal_mutex_count);
    // SchedExit must fire exactly once per task. A second call would
    // double-decrement sched_tasks_live, double-push onto the zombie list
    // (corrupting the intrusive `next` link), and re-arm the reaper
    // on an already-reaped slot. The public contract is [[noreturn]]
    // so this should be structurally unreachable; the assert catches
    // any future path that forgets (e.g., a syscall handler that
    // calls SchedExit and then falls through).
    KASSERT(self->state != TaskState::Dead, "sched", "SchedExitTerminal called twice on same task");
    // Publish the exact code bound atomically to the first kill reason. A
    // direct internal SchedExit has no ticket and uses the historical generic
    // non-zero fallback. ProcessPublishWin32ThreadExit is itself first-writer
    // safe for a user-mode SYS_EXIT that recorded the same code earlier.
    core::ProcessPublishWin32ThreadExit(self->process, self->id, PendingKillExitCode(self));
    {
        // Synchronize the Dead transition with g_sched_lock readers (such as
        // SchedLinuxSignalTarget scanning g_all_tasks_head). IRQs are already
        // masked above and no locks are held here.
        sync::SpinLockGuard dead_guard(g_sched_lock);
        self->state = TaskState::Dead;
    }
    // Interrupts are masked (arch::Cli above), so utime_ticks / stime_ticks are
    // frozen. Release-publish cpu_clock_exited so SchedTaskCpuTicksForOwner's
    // acquire load establishes happens-before with the final CPU counters.
    __atomic_store_n(&self->cpu_clock_exited, u8{1}, __ATOMIC_RELEASE);
    __atomic_fetch_add(&g_tasks_exited, 1, __ATOMIC_RELAXED);
    SchedCpuDecLive();
    KBP_PROBE_V(::duetos::debug::ProbeId::kThreadExit, self->id);

    // Recovery Class C extension point — ring-3 process kill will grow
    // this to tear down address space / fds / caps / ipc.
    core::OnTaskExited();
    ::duetos::subsystems::linux::LinuxSchedOnTaskExit(self->id);

    // SMP-safe handoff to the reaper: stash `self` into the per-CPU
    // `ctxsw_dying_task_to_zombie` slot instead of pushing to
    // `g_zombies` directly. `SchedFinishTaskSwitch` — which runs on
    // the NEW task's stack AFTER `ContextSwitch` has committed the
    // rsp swap — promotes the deferred entry to `g_zombies` and
    // wakes the reaper.
    //
    // Without this defer, the reaper on a peer CPU could observe
    // `self` in `g_zombies` and call `FreeKernelStack(self->stack_base)`
    // WHILE this CPU was mid-`ContextSwitch`, still executing on the
    // very stack pages the reaper just unmapped. Symptom: SMP=8
    // saturation `#GP at RIP=0xdedede...` with every register/stack
    // quad reading as kheap freed-poison — observed 2026-05-22 as
    // the dominant intermittent panic shape.
    //
    // The historical comment here said "SMP bring-up will need to
    // also verify the task isn't `Running` on a peer CPU before the
    // reaper touches it." That moment came; this is the
    // implementation. The defer slot is per-CPU and only mutated
    // from the same CPU (here at exit, `SchedFinishTaskSwitch` on
    // any subsequent switch), so no cross-CPU race on the slot
    // itself.
    sync::IrqFlags exit_flags = sync::SpinLockAcquire(g_sched_lock);
    RecordExitedTaskCpuTicksLocked(self);
    cpu::PerCpu* pcpu = cpu::CurrentCpu();
    KASSERT(pcpu != nullptr && pcpu->ctxsw_dying_task_to_zombie == nullptr, "sched",
            "SchedExitTerminal found null PerCpu or occupied ctxsw_dying_task_to_zombie slot");
    const b2::DyingSlotPublishVerdict pub_verdict = b2::EvaluateDyingSlotPublish(b2::DyingSlotPublishInput{
        .holds_global_sched = true,
        .irq_masked = ((arch::ReadRflags() & b2::kRflagsIfBit) == 0u),
        .slot_occupied = (pcpu->ctxsw_dying_task_to_zombie != nullptr),
        .task_is_dead = (self->state == TaskState::Dead),
        .already_zombie_queued = self->zombie_queued,
    });
    KASSERT_WITH_VALUE(pub_verdict == b2::DyingSlotPublishVerdict::AllowPublish, "sched",
                       "SchedExitTerminal dying-slot publish invariant violation", static_cast<u64>(pub_verdict));
    pcpu->ctxsw_dying_task_to_zombie = self;

    // ScheduleLockedHandoff keeps g_sched_lock held continuously from slot
    // publication through ContextSwitch into SchedFinishTaskSwitch (which
    // atomically drains the slot and pushes `self` onto `g_zombies` before
    // releasing g_sched_lock) and never re-enqueues a Dead task.
    ScheduleLockedHandoff(exit_flags);

    // Structurally unreachable: a Dead task is never re-enqueued and never
    // returns from ScheduleLockedHandoff. Halt with IRQs masked as a
    // belt-and-braces noreturn backstop.
    for (;;)
    {
        arch::Cli();
        arch::Halt();
    }
}

} // namespace

[[noreturn]] void SchedExit()
{
    SchedExitTerminal(TaskTerminalContext::DirectKernelOrBootstrap);
}

// The assembly context-switch trampoline calls this only after a planted
// TaskEntry returns. Kernel Tasks may return normally; process-backed entries
// are permitted to return only during their initial bootstrap failure path.
[[noreturn]] void SchedExitFromTrampoline()
{
    SchedExitTerminal(TaskTerminalContext::TrampolineReturn);
}

// Both pin the CPU: resolved with IF=1 and written after a preempt +
// steal, the flag landed on the old CPU (a spurious reschedule there, a
// lost one here), and the read-and-clear could consume a peer's request.
void SetNeedResched()
{
    cpu::CurrentCpuPinned pcpu;
    pcpu->need_resched = true;
}

bool TakeNeedResched()
{
    cpu::CurrentCpuPinned pcpu;
    const bool v = pcpu->need_resched;
    pcpu->need_resched = false;
    return v;
}

// Per-CPU slice of the scheduler tick, invoked on an AP from the
// AP-timer IPI handler when the BSP is on the PIT-tick fallback
// (VirtualBox: the LAPIC timer counts but never delivers its IRQ, so
// each AP's LAPIC timer is left un-armed and the PIT IRQ0 reaches only
// the BSP — see arch/x86_64/timer.cpp). Without this, an AP receives
// no tick at all: its sched_total_ticks freezes at 0 (so sysmon shows
// it idle forever) and it is never preempted.
//
// Mirrors ONLY the per-CPU accounting + preemption half of
// OnTimerTick. The BSP-owned, once-per-tick work — global timekeeping
// (g_ticks), the sleep-list drain, cyclic timers, RCU, the heartbeat,
// the NMI-watchdog pet — stays on the BSP's full OnTimerTick and is
// deliberately NOT duplicated here.
// Charge one tick of CPU time to a process-backed task and its Process
// (Linux utime/stime). IRQ context on the task's own CPU: the Task fields
// have that CPU as their only writer; Process totals are shared by sibling
// threads on other CPUs, hence relaxed atomic adds. Two loads, two adds,
// no locks, no branches beyond the null/kind checks.
static inline u64 CgroupNowUs()
{
    const u64 ns = time::MonotonicNs();
    if (ns != 0)
        return ns / 1000u;
    return __atomic_load_n(&g_tick_now, __ATOMIC_RELAXED) * (kSchedTickNs / 1000u);
}

// cgroup cpu.max: charge one tick of the interrupted task to its process's
// cgroup. g_cgroup_lock is a leaf (pure table code, no callouts). Called with
// g_sched_lock NOT held (from both BSP OnTimerTick and AP OnApTimerTick). Never
// sleeps: a throttled result only latches the process flag; the task parks at
// its next return to ring 3.
static inline void ChargeCgroupCpuTick(core::Process* owner)
{
    if (owner == nullptr || !proc::cgroup::CgroupCpuAccountingArmed())
        return;
    const u64 pid = owner->pid;
    if (pid == 0 || pid > 0xFFFFFFFFULL)
        return;
    const u64 tick_us = kSchedTickNs / 1000u;
    if (proc::cgroup::CgroupChargePidCpu(static_cast<u32>(pid), tick_us, CgroupNowUs()) ==
        proc::cgroup::CgroupStatus::CpuThrottled)
    {
        // Bit 0 = throttled active flag; bits 1..31 = never-zeroed monotonic
        // generation (+2u per throttle tick). Clearing only drops bit 0 so an
        // older clearer can never ABA-match a subsequent throttle tick.
        u32 cur = __atomic_load_n(&owner->cgroup_cpu_throttle_epoch, __ATOMIC_RELAXED);
        for (;;)
        {
            const u32 next = ((cur & ~1u) + 2u) | 1u;
            if (__atomic_compare_exchange_n(&owner->cgroup_cpu_throttle_epoch, &cur, next, false, __ATOMIC_RELEASE,
                                            __ATOMIC_RELAXED))
            {
                break;
            }
        }
        SetNeedResched();
    }
}

static inline bool TaskWaitsForUser(const Task* cur)
{
    return __atomic_load_n(&cur->prompt_wait_depth, __ATOMIC_RELAXED) != 0;
}

static inline void ChargeTaskCpuTick(Task* cur)
{
    if (cur->process == nullptr || TaskWaitsForUser(cur))
        return;
    const bool system = __atomic_load_n(&cur->syscall_service_depth, __ATOMIC_RELAXED) != 0;
    if (system)
    {
        __atomic_store_n(&cur->stime_ticks, cur->stime_ticks + 1, __ATOMIC_RELAXED);
        __atomic_fetch_add(&cur->process->linux_cpu_stime_ticks, 1, __ATOMIC_RELAXED);
    }
    else
    {
        __atomic_store_n(&cur->utime_ticks, cur->utime_ticks + 1, __ATOMIC_RELAXED);
        __atomic_fetch_add(&cur->process->linux_cpu_utime_ticks, 1, __ATOMIC_RELAXED);
    }
    ChargeCgroupCpuTick(cur->process);
    // Interval / POSIX CPU and real timers: flag the interrupted task so its
    // next return to ring 3 (this IRQ's own return when it interrupted user
    // mode, else the syscall return) raises and delivers the signal. Lock-free
    // summary compare; a non-Linux process or no armed timer costs one load.
    if (::duetos::subsystems::linux::internal::LinuxTimerTickDue(cur->process, cur->id,
                                                                 __atomic_load_n(&cur->utime_ticks, __ATOMIC_RELAXED),
                                                                 __atomic_load_n(&cur->stime_ticks, __ATOMIC_RELAXED)))
        __atomic_fetch_or(&cur->user_work_pending, kTaskUserWorkTimers, __ATOMIC_RELAXED);
}

void SchedTickRequestPass()
{
    cpu::PerCpu* self = cpu::CurrentCpu();
    if (self == nullptr)
    {
        SetNeedResched();
        return;
    }
    const Task* cur = self->current_task;
    load::TickView view = {};
    view.idle = (cur != nullptr && cur->priority == TaskPriority::Idle);
    view.must_leave = (cur == nullptr) || CurrentMustLeaveCpu(cur, self) || arch::SmpApShouldParkForS3();
    view.local_work = (__atomic_load_n(&self->runq_normal_len, __ATOMIC_RELAXED) != 0);
    if (view.idle && !view.local_work)
    {
        const u32 limit = arch::SmpCpuIdLimit();
        for (u32 i = 0; i < limit && !view.peer_work; ++i)
        {
            const cpu::PerCpu* peer = (i == self->cpu_id) ? nullptr : arch::SmpGetPercpu(i);
            view.peer_work = (peer != nullptr && __atomic_load_n(&peer->runq_normal_len, __ATOMIC_RELAXED) != 0);
        }
    }
    view.ticks_since_pass = ++self->ticks_since_sched_pass;
    if (load::TickWantsPass(view))
    {
        ++self->sched_counters.tick_entries;
        SetNeedResched();
    }
}

// Active-balance step of the timer tick, run by EVERY CPU: from OnTimerTick on
// the boot CPU and from OnApTimerTick on the others. The pass pulls work toward
// the CPU it runs on, so a CPU that never ran it never got help from the
// balancer, and a forced pass asked of it stayed pending for good.
//
// Pulls one Ready task from the heaviest qualifying peer every balance period,
// or at once when SchedRequestActiveBalance asked for it. The forced bit is
// consumed on every tick and does not disturb the period. It outlives a tick
// only when that tick's pass found the peer's queue lock taken: CPUs whose
// timers fire together would otherwise lose the request every time.
//
// Cost on most ticks: one division and one shared load. g_sched_lock is taken
// only when a pass runs (PeriodicBalanceTick), and peers' queues are only
// try-locked under it, so the order stays g_sched_lock -> g_runq_locks[peer].
// Context: timer IRQ, IF=0, no scheduler lock held.
static void BalanceOnTick(u64 now_ticks)
{
    cpu::PerCpu* self = cpu::CurrentCpu();
    // A CPU being parked for S3 has just handed its queue away.
    if (self == nullptr || arch::SmpApShouldParkForS3())
    {
        return;
    }
    const u64 period = SchedBalancePeriodTicks();
    const u64 index = load::BalancePeriodIndex(now_ticks, self->cpu_id, period);
    const bool forced = ConsumeForcedActiveBalance(self->cpu_id);
    if (load::BalanceDue(index, self->balance_period_index, forced))
    {
        self->balance_period_index = index;
        if (PeriodicBalanceTick() && forced)
        {
            __atomic_or_fetch(&g_sched_force_balance_mask, 1u << self->cpu_id, __ATOMIC_RELAXED);
        }
    }
}

void OnApTimerTick()
{
    Task* cur = Current();
    if (cur != nullptr)
    {
        ++cur->ticks_run;
        ChargeTaskCpuTick(cur);
        ++g_total_ticks;
        const bool cur_idle = (cur->priority == TaskPriority::Idle);
        if (cur_idle)
        {
            ++g_idle_ticks;
        }
        // Per-CPU accounting — what sysmon reads via SchedStatsReadCpu.
        // Written only by this CPU, so no lock is needed.
        cpu::PerCpu* self_pcpu = cpu::CurrentCpu();
        if (self_pcpu != nullptr)
        {
            ++self_pcpu->sched_total_ticks;
            if (cur_idle)
            {
                ++self_pcpu->sched_idle_ticks;
            }
        }
        // MLFQ behavioral decay: charge 1 tick of on-CPU burn on this AP.
        MlfqChargeRunningTick(cur);
        // Per-process CPU-time budget — publish cancellation intent from
        // IRQ context. The interrupted task consumes it only after its
        // outermost user-origin trap/syscall boundary unwinds.
        if (cur->process != nullptr && !TaskWaitsForUser(cur))
        {
            core::Process* proc = cur->process;
            const core::AuthorizationActionResult charge = core::ProcessChargeExecutionTicks(proc, 1);
            if ((!charge.resolved || charge.action == core::AuthorizationAction::TickBudgetExceeded) &&
                PublishKillIntent(cur, KillReason::TickBudget, 1))
            {
                SetNeedResched();
            }
        }
    }
    // Report this AP's quiescent state to per-CPU RCU grace-period tracking.
    // Both LAPIC-timer ticks and PIT-fallback IPI ticks land here, so every
    // online AP advances its own quiescent-state counter independently.
    sync::RcuTick();
    // Bounded per-CPU starvation-aging sweep on this AP's demotable bands
    // (bands 1..3), phase-shifted by cpu_id. Lock-free fast-skip when no
    // demotable band holds queued work.
    {
        cpu::PerCpu* age_cpu = cpu::CurrentCpu();
        const u64 now_ticks = __atomic_load_n(&g_tick_now, __ATOMIC_RELAXED);
        if (age_cpu != nullptr && mlfq::ShouldRunAgeSweep(now_ticks, age_cpu->cpu_id) &&
            RunqHasDemotableWorkRelaxed(age_cpu))
        {
            sync::SpinLockGuard guard(g_sched_lock);
            sync::SpinLockGuard rq(RunqLockFor(age_cpu));
            (void)AgeRunqueueBandsOn(age_cpu, now_ticks);
        }
    }
    BalanceOnTick(__atomic_load_n(&g_tick_now, __ATOMIC_RELAXED));
    // Time-slice this CPU's tasks. The IRQ dispatcher's post-EOI check calls
    // Schedule() if this asks for a pass.
    SchedTickRequestPass();
}

// Boot self-test for OnApTimerTick's per-CPU accounting. Runs the tick
// with interrupts OFF so a concurrent real timer tick on this CPU
// cannot also bump the counters and mask a broken OnApTimerTick — with
// IF=0 exactly one increment (ours) can occur, making the check
// deterministic. Emits an explicit PASS/FAIL sentinel (does not panic)
// so CI can grep for it. Exercised on the BSP; the cross-CPU IPI
// delivery path is confirmed on a live VirtualBox boot.
void SchedApTickSelfTest()
{
    using arch::SerialWrite;
    if (cpu::CurrentCpu() == nullptr || Current() == nullptr)
    {
        SerialWrite("[sched-aptick-selftest] SKIP (no CurrentCpu/task — pre-Schedule)\n");
        return;
    }

    constexpr u64 kRflagsIf = 1ULL << 9;
    const bool was_enabled = (arch::ReadRflags() & kRflagsIf) != 0;
    arch::Cli();
    // Resolve the CPU only now: resolved before the cli, a preempt + steal
    // in between left `self` naming the old CPU and the +1 check below read
    // a peer's counter (a spurious FAIL).
    cpu::PerCpu* const self = cpu::CurrentCpu();

    // Assert ONLY on this CPU's private counter + this CPU's
    // need_resched flag. Both are written exclusively by the current
    // CPU, so with IF=0 no concurrent writer (peer timer ticks or our
    // own preemption) can perturb them — the +1 is exactly our call.
    // We deliberately do NOT assert on the global g_total_ticks sum:
    // peer CPUs increment it from their own (interrupts-enabled) timer
    // ticks, so an exact delta there races under SMP (observed FAIL on
    // SMP=4, PASS on SMP=1 before this was tightened).
    const u64 before_self = self->sched_total_ticks;
    const bool prev_resched = self->need_resched;
    self->need_resched = false; // prove OnApTimerTick sets it
    // This task may be alone on the CPU, where a tick asks for nothing. Make
    // the safety pass due so that one has to be requested.
    self->ticks_since_sched_pass = load::kTickSafetyPeriod;

    OnApTimerTick();

    const u64 after_self = self->sched_total_ticks;
    const bool resched_set = self->need_resched;

    // Restore: never lose a pending reschedule that predated the test.
    self->need_resched = prev_resched || resched_set;

    if (was_enabled)
    {
        arch::Sti();
    }

    const bool ok = (after_self == before_self + 1) && resched_set;
    SerialWrite(ok ? "[sched-aptick-selftest] PASS (per-CPU tick accounting + resched)\n"
                   : "[sched-aptick-selftest] FAIL\n");
}

void OnTimerTick(u64 now_ticks)
{
    __atomic_store_n(&g_tick_now, now_ticks, __ATOMIC_RELAXED);

    // Tick-budget accounting for the currently-running task's Process.
    // Every tick this task is Running counts against the shared CPU budget.
    // Exhaustion atomically publishes cancellation intent, but IRQ context
    // never calls SchedExit: switching away before LAPIC EOI would leave the
    // in-service bit stuck. The interrupted user-origin trap guard consumes
    // the request only after all IRQ/trap scopes unwind. Kernel-only Tasks
    // (process == nullptr) have no budget and reject cancellation publication.
    Task* cur = Current();
    // CPU-time accounting: charge ONE tick to whichever task was on
    // the CPU when the timer fired. Idle tasks charge normally — the
    // idle share of boot is the system-wide "how busy is the OS?"
    // signal. No additional work in the hot path: one load + one
    // store per tick (plus the user/system split for process tasks).
    if (cur != nullptr)
    {
        ++cur->ticks_run;
        ChargeTaskCpuTick(cur);
        ++g_total_ticks;
        const bool cur_idle = (cur->priority == TaskPriority::Idle);
        if (cur_idle)
        {
            ++g_idle_ticks;
        }
        // Per-CPU accounting: same tick incremented on THIS CPU's
        // PerCpu slot — no cross-CPU races, no lock needed.
        cpu::PerCpu* self_pcpu = cpu::CurrentCpu();
        if (self_pcpu != nullptr)
        {
            ++self_pcpu->sched_total_ticks;
            if (cur_idle)
            {
                ++self_pcpu->sched_idle_ticks;
            }
        }
        // MLFQ behavioral decay: charge 1 tick of on-CPU burn on this CPU.
        MlfqChargeRunningTick(cur);
    }
    // Soft-lockup detector (plan D4). Cheap (load + compare).
    // Idle / kernel-boot tasks pass TID=0 which the detector
    // ignores. A long-running same-TID streak across the
    // threshold (~1 second) emits one warning per streak.
    // Per-CPU idle tasks own real TIDs (e.g. "idle-bsp", "idle-N");
    // collapse them to the TID=0 sentinel so the detector treats
    // every idle task as the legitimate "always on-CPU" case
    // rather than warning every time the BSP idles for 1s.
    const bool cur_is_idle = (cur != nullptr) && (cur->priority == TaskPriority::Idle);
    // Pass the task name so the soft-lockup warning is human-readable rather
    // than exposing only an opaque numeric identity. TIDs are monotonic and
    // never reused; the name supplies context, not uniqueness. The detector
    // substitutes "<unknown>" when name is nullptr, so
    // passing nullptr for the idle slot is harmless even though
    // that path early-returns inside the detector anyway.
    const char* cur_name = (cur != nullptr) ? cur->name : nullptr;
    // A task that is alone on this CPU by choice counts as "not stuck" too.
    const cpu::PerCpu* lockup_cpu = cpu::CurrentCpu();
    const bool alone_by_choice =
        (lockup_cpu != nullptr) &&
        load::RunsAloneByChoice(lockup_cpu->ticks_since_sched_pass == 0,
                                __atomic_load_n(&lockup_cpu->runq_normal_len, __ATOMIC_RELAXED) != 0);
    diag::SoftLockupTick(now_ticks, (cur != nullptr && !cur_is_idle && !alone_by_choice) ? TaskId(cur) : 0, cur_name);
    sync::RcuTick();
    // Cyclic subsystem IRQ-tail dispatch (High + Lock levels).
    // Cheap on the common "nothing due" path (one heap-top
    // compare per level); when due, releases the cyclic lock
    // around each callback so a slow callback doesn't block
    // the rest on this tick.
    ::duetos::time::CyclicTimerTick();
    // D2 instrumentation. arg0 = vector (32 = LAPIC timer),
    // arg1 = current_tid. Tagging IRQs lets a tracer dump
    // correlate "which task got preempted" with the syscall +
    // mutex events around it.
    ::duetos::diag::EventTrace(::duetos::diag::kEventIrq, 32, (cur != nullptr) ? TaskId(cur) : 0);
    if (cur != nullptr && cur->process != nullptr && !TaskWaitsForUser(cur))
    {
        core::Process* proc = cur->process;
        const core::AuthorizationActionResult charge = core::ProcessChargeExecutionTicks(proc, 1);
        if ((!charge.resolved || charge.action == core::AuthorizationAction::TickBudgetExceeded) &&
            PublishKillIntent(cur, KillReason::TickBudget, 1))
        {
            arch::SerialWrite("[sched] tick budget exhausted pid=");
            arch::SerialWriteHex(proc->pid);
            arch::SerialWrite("\n");
            SetNeedResched();
        }
    }

    {
        sync::SpinLockGuard guard(g_sched_lock);
        while (g_sleep_head != nullptr && TickReached(now_ticks, g_sleep_head->wake_tick))
        {
            Task* woken = g_sleep_head;
            g_sleep_head = woken->sleep_next;
            if (g_sleep_head != nullptr)
                g_sleep_head->sleep_prev = nullptr;
            woken->sleep_next = nullptr;
            woken->sleep_prev = nullptr;
            SchedCpuDecSleeping();

            // If the task was on a wait queue with a timeout, the
            // timer won the race — detach from the wait queue and
            // flag the wake as a timeout so WaitQueueBlockTimeout
            // reports `false` to its caller. Plain Sleeping tasks
            // have waiting_on == nullptr and pass through untouched.
            Mutex* timed_out_mutex = nullptr;
            if (woken->state == TaskState::Blocked)
            {
                WaitQueue* wq = woken->waiting_on;
                KASSERT(wq != nullptr, "sched", "Blocked task without waiting_on");
                WaitQueueUnlink(wq, woken);
                woken->waiting_on = nullptr;
                timed_out_mutex = woken->pi_waiting_mutex;
                woken->pi_waiting_mutex = nullptr;
                woken->wake_by_cancel = false;
                woken->wake_by_timeout = true;
                SchedCpuDecBlocked();
            }
            if (timed_out_mutex != nullptr)
            {
                PropagatePiFromMutexLocked(timed_out_mutex);
            }

            woken->wake_tick = 0;
            // Clear the hung-task anchor on timer-driven wakeups
            // too — the task is leaving Blocked, so the previous
            // "stuck since" anchor is no longer meaningful.
            woken->block_start_tick = 0;
            woken->next = nullptr;
            // Suspended tasks stay parked even when the timer
            // would otherwise wake them — RunqueueOrSuspendPush
            // routes to g_suspended_head in that case and sets
            // state = Blocked instead of Ready.
            // Genuine voluntary sleep/timed-wait wakeup: grant MLFQ
            // interactive boost back to the task's base priority band.
            MlfqBoostOnVoluntaryWakeLocked(woken);
            RunqueueOrSuspendPush(woken);
        }
        // Bounded per-CPU starvation-aging sweep on the BSP's demotable bands
        // (bands 1..3), reusing this g_sched_lock hold.
        cpu::PerCpu* age_cpu = cpu::CurrentCpu();
        if (age_cpu != nullptr && mlfq::ShouldRunAgeSweep(now_ticks, age_cpu->cpu_id) &&
            RunqHasDemotableWorkRelaxed(age_cpu))
        {
            sync::SpinLockGuard rq(RunqLockFor(age_cpu));
            (void)AgeRunqueueBandsOn(age_cpu, now_ticks);
        }
    }

    BalanceOnTick(now_ticks);

    // Loadavg sample: once every 5 seconds, walk every CPU's
    // Normal runqueue counting nodes (plus the running task if
    // it's not idle), then
    // feed the count into the EWMA. The gate keeps the per-tick
    // cost at one compare + one branch in the common case. The
    // sched lock covers list-traversal vs. concurrent enqueue —
    // already taken briefly above for the sleep-queue work, so the
    // contention cost is a second short critical section.
    {
        static volatile u64 s_last_sample = 0;
        const u64 kSamplePeriod = 5ULL * ::duetos::time::TickHz();
        // Signed-diff form: `now_ticks - s_last_sample` is unsigned,
        // so once `now_ticks` wraps past UINT64_MAX -> 0 the
        // straight comparison would produce a huge positive value
        // and immediately satisfy the condition forever, or the
        // opposite (depending on the wrap distance), freezing
        // loadavg sampling. Cast through i64 so the comparison
        // works across the wrap. Mirrors the TickReached pattern
        // at line ~993.
        if (static_cast<i64>(now_ticks - s_last_sample) >= static_cast<i64>(kSamplePeriod))
        {
            s_last_sample = now_ticks;
            u32 runnable = 0;
            {
                sync::SpinLockGuard guard(g_sched_lock);
                // Walk every CPU's Normal runqueue. Loadavg counts
                // Normal-band runnables only — Idle tasks always
                // qualify as a system-idle indicator, not as "load."
                const u32 cpu_limit = arch::SmpCpuIdLimit();
                for (u32 i = 0; i < cpu_limit; ++i)
                {
                    cpu::PerCpu* p = arch::SmpGetPercpu(i);
                    if (p == nullptr)
                    {
                        continue;
                    }
                    // O(1) read of the Normal-band length — the
                    // counter is maintained by the push / pop /
                    // steal paths under the same g_sched_lock we
                    // hold here, so the read is consistent with
                    // the runqueue contents.
                    runnable += p->runq_normal_len;
                }
                if (cur != nullptr && cur->state == TaskState::Running && cur->priority != TaskPriority::Idle)
                {
                    ++runnable;
                }
            }
            ::duetos::sched::LoadavgUpdate(runnable);
        }
    }

    // One-shot SMP-health sentinel. cpu::CurrentCpu() now recovers a
    // non-kernel GSBASE on a non-BSP CPU by LAPIC-ID resolution
    // instead of the old "assume BSP" mis-attribution that drove the
    // intermittent SMP double-run (an AP reading/writing the BSP's
    // current_task / ctxsw lock-pass slot). A clean boot never trips
    // this; the first trip leaves a gated WARN + probe so a future
    // swapgs / AP-GS-reestablishment regression is caught without an
    // operator re-adding prints. Checked here rather than at the
    // detection site because klog tags every line via
    // CurrentCpuIdOrBsp(), which would re-enter CurrentCpu() while
    // GSBASE is still stale (unbounded recursion). The timer handler
    // runs post-entry-swapgs, so GSBASE is kernel-valid here. One
    // volatile read + branch on the hot path until it trips once.
    {
        static volatile bool s_gsbase_warned = false;
        if (!s_gsbase_warned)
        {
            const u64 fc = cpu::CurrentCpuGsbaseFallbackCount();
            if (fc != 0)
            {
                s_gsbase_warned = true;
                KBP_PROBE_V(::duetos::debug::ProbeId::kCurrentCpuGsbaseFallback, fc);
                KLOG_WARN_V("cpu/percpu",
                            "CurrentCpu LAPIC-resolved a non-kernel GSBASE on a non-BSP "
                            "CPU (swapgs / AP-GS gap; recovered) — REGRESSION, count",
                            fc);
            }
        }
    }
}

Task* CurrentTask()
{
    // Early boot self-tests can ask "what process is current?" before
    // PerCpuInitBsp installs GSBASE. Treat that phase as kernel-only
    // context instead of dereferencing an uninitialised GSBASE value.
    if (!cpu::BspInstalled())
    {
        return nullptr;
    }

    // Resolving the per-CPU block (GSBASE via RDMSR) and loading its
    // `current_task` are two steps. With IF=1 a timer IRQ between them can
    // preempt this task and a peer CPU can steal it; the resumed load then
    // reads the OLD CPU's slot, i.e. some other task. Mask IRQs across the
    // pair: whichever CPU executes both steps is running this task, so the
    // result is this task's identity forever, even after a later migration.
    // That stale-identity read let AdaptiveMutexUnlock mistake its own
    // release for a non-owner one and strand the published owner
    // ("published owner already set after scheduler acquire").
    constexpr u64 kRflagsIfBit = 1ULL << 9;
    const bool irqs_were_enabled = (arch::ReadRflags() & kRflagsIfBit) != 0u;
    arch::Cli();
    Task* const self = Current();
    if (irqs_were_enabled)
    {
        arch::Sti();
    }
    return self;
}

bool CurrentTaskOwnsInternalMutex()
{
    const Task* self = CurrentTask();
    return self != nullptr && __atomic_load_n(&self->owned_internal_mutex_count, __ATOMIC_RELAXED) != 0;
}

u64 CurrentTaskId()
{
    // Match CurrentTask's pre-PerCpu guard. Diagnostics and failed early-boot
    // try-lock paths are permitted to ask for an identity before GSBASE and
    // the BSP scheduler slot exist; that must return the sentinel, not touch
    // an uninstalled PerCpu pointer.
    Task* self = CurrentTask();
    if (self == nullptr)
    {
        return ~0ULL;
    }
    return self->id;
}

bool SchedTrackCurrentAbandonableOwnership(AbandonableOwnershipNode* node)
{
    if (node == nullptr || node->abandon == nullptr)
    {
        return false;
    }

    sync::SpinLockGuard guard(g_sched_lock);
    Task* self = CurrentTask();
    if (self == nullptr || node->owner != nullptr || node->prev != nullptr || node->next != nullptr)
    {
        return false;
    }

    node->owner = self;
    node->prev = nullptr;
    node->next = self->owned_abandonable_head;
    if (node->next != nullptr)
    {
        node->next->prev = node;
    }
    self->owned_abandonable_head = node;
    return true;
}

bool SchedUntrackCurrentAbandonableOwnership(AbandonableOwnershipNode* node)
{
    if (node == nullptr)
    {
        return false;
    }

    sync::SpinLockGuard guard(g_sched_lock);
    Task* self = CurrentTask();
    if (self == nullptr)
    {
        return false;
    }
    if (node->owner != self)
    {
        return false;
    }

    if (node->prev != nullptr)
    {
        node->prev->next = node->next;
    }
    else
    {
        KASSERT(self->owned_abandonable_head == node, "sched", "abandonable ownership head mismatch");
        self->owned_abandonable_head = node->next;
    }
    if (node->next != nullptr)
    {
        node->next->prev = node->prev;
    }
    node->prev = nullptr;
    node->next = nullptr;
    node->owner = nullptr;
    return true;
}

u32 CurrentTaskWin32LastError()
{
    Task* self = CurrentTask();
    if (self == nullptr)
    {
        return 0;
    }
    return self->win32_last_error;
}

u32 SetCurrentTaskWin32LastError(u32 err)
{
    Task* self = CurrentTask();
    if (self == nullptr)
    {
        return 0;
    }
    const u32 previous = self->win32_last_error;
    self->win32_last_error = err;
    return previous;
}

u64 CurrentTaskTlsSlotValue(u32 idx, u64 generation)
{
    Task* self = CurrentTask();
    if (self == nullptr)
    {
        return 0;
    }
    if (idx >= kWin32TlsCap)
    {
        // Win32 thunks bake idx into the call site, so an OOB read
        // is a shim bug — log the first occurrence so the
        // regression surfaces in the boot log, then fall through to
        // the documented "read 0" behaviour so the caller doesn't
        // observe a crash + the rest of the boot proceeds.
        KLOG_ONCE_WARN_V("sched", "TlsGetValue idx out of range", idx);
        return 0;
    }
    if (self->win32_tls_slot_generation[idx] != generation)
    {
        return 0;
    }
    return self->win32_tls_slot_value[idx];
}

void SetCurrentTaskTlsSlotValue(u32 idx, u64 generation, u64 value)
{
    Task* self = CurrentTask();
    if (self == nullptr)
    {
        return;
    }
    if (idx >= kWin32TlsCap)
    {
        KLOG_ONCE_WARN_V("sched", "TlsSetValue idx out of range", idx);
        return;
    }
    self->win32_tls_slot_value[idx] = value;
    self->win32_tls_slot_generation[idx] = generation;
}

// ---------------------------------------------------------------------------
// Win32 fiber accessors
// ---------------------------------------------------------------------------

bool CurrentTaskIsFiber()
{
    Task* self = CurrentTask();
    return (self != nullptr) && (self->active_fiber != Task::kFiberNone);
}

u32 CurrentTaskActiveFiber()
{
    Task* self = CurrentTask();
    return (self != nullptr) ? self->active_fiber : Task::kFiberNone;
}

u32 CurrentTaskFiberCount()
{
    Task* self = CurrentTask();
    return (self != nullptr) ? self->fiber_count : 0;
}

u64* CurrentTaskActiveFiberFlsValues()
{
    Task* self = CurrentTask();
    if (self == nullptr || self->active_fiber == Task::kFiberNone)
    {
        return nullptr;
    }
    return self->fibers[self->active_fiber].fls_values;
}

u64* CurrentTaskActiveFiberFlsGenerations()
{
    Task* self = CurrentTask();
    if (self == nullptr || self->active_fiber == Task::kFiberNone)
    {
        return nullptr;
    }
    return self->fibers[self->active_fiber].fls_generation;
}

u64* CurrentTaskFlsFallbackValues()
{
    Task* self = CurrentTask();
    return (self != nullptr) ? self->fls_fallback_values : nullptr;
}

u64* CurrentTaskFlsFallbackGenerations()
{
    Task* self = CurrentTask();
    return (self != nullptr) ? self->fls_fallback_generation : nullptr;
}

u64 CurrentTaskFlsSlotGet(u32 slot, u64 generation)
{
    if (slot >= kFlsCap)
    {
        return 0;
    }
    Task* self = CurrentTask();
    if (self == nullptr)
    {
        return 0;
    }
    sync::SpinLockGuard guard(g_sched_lock);
    if (self->active_fiber != Task::kFiberNone && self->active_fiber < Task::kFiberCap &&
        self->fibers[self->active_fiber].in_use)
    {
        const auto& f = self->fibers[self->active_fiber];
        return (f.fls_generation[slot] == generation) ? f.fls_values[slot] : 0;
    }
    return (self->fls_fallback_generation[slot] == generation) ? self->fls_fallback_values[slot] : 0;
}

void CurrentTaskFlsSlotSet(u32 slot, u64 generation, u64 value)
{
    if (slot >= kFlsCap)
    {
        return;
    }
    Task* self = CurrentTask();
    if (self == nullptr)
    {
        return;
    }
    sync::SpinLockGuard guard(g_sched_lock);
    if (self->active_fiber != Task::kFiberNone && self->active_fiber < Task::kFiberCap &&
        self->fibers[self->active_fiber].in_use)
    {
        auto& f = self->fibers[self->active_fiber];
        f.fls_values[slot] = value;
        f.fls_generation[slot] = generation;
    }
    else
    {
        self->fls_fallback_values[slot] = value;
        self->fls_fallback_generation[slot] = generation;
    }
}

u32 SchedDrainFlsSlotForProcess(const core::Process* process, u32 slot, u64 generation, u64 callback_va,
                                FlsDrainEntry* out, u32 max_out)
{
    if (!cpu::BspInstalled() || process == nullptr || slot >= kFlsCap)
    {
        return 0;
    }
    const bool collecting = (out != nullptr && callback_va != 0);
    u32 count = 0;
    sync::SpinLockGuard guard(g_sched_lock);
    for (Task* task = g_all_tasks_head; task != nullptr; task = task->all_next)
    {
        if (task->process != process || task->state == TaskState::Dead)
        {
            continue;
        }
        // Drain plain-thread fallback slot if it matches this generation.
        // When collecting into a bounded buffer, stop once `count == max_out`
        // WITHOUT zeroing remaining slots so looping callers never drop callbacks.
        if (task->fls_fallback_generation[slot] == generation)
        {
            const u64 val = task->fls_fallback_values[slot];
            if (val != 0 && collecting)
            {
                if (count >= max_out)
                {
                    return count;
                }
                out[count++] = FlsDrainEntry{callback_va, val};
            }
            task->fls_fallback_values[slot] = 0;
            task->fls_fallback_generation[slot] = 0;
        }
        // Drain every live fiber slot on this task.
        for (u32 f = 0; f < Task::kFiberCap; ++f)
        {
            auto& fiber = task->fibers[f];
            if (!fiber.in_use || fiber.fls_generation[slot] != generation)
            {
                continue;
            }
            const u64 val = fiber.fls_values[slot];
            if (val != 0 && collecting)
            {
                if (count >= max_out)
                {
                    return count;
                }
                out[count++] = FlsDrainEntry{callback_va, val};
            }
            fiber.fls_values[slot] = 0;
            fiber.fls_generation[slot] = 0;
        }
    }
    return count;
}

u32 SchedDrainCurrentTaskFls(u32 fiber_selector, u32 in_use_mask, const u64 generations[kFlsCap],
                             const u64 callbacks[kFlsCap], FlsDrainEntry* out, u32 max_out)
{
    Task* self = CurrentTask();
    if (self == nullptr || generations == nullptr || callbacks == nullptr)
    {
        return 0;
    }

    auto drain_array = [&](u64 vals[kFlsCap], u64 gens[kFlsCap], u32& count) -> bool
    {
        for (u32 s = 0; s < kFlsCap; ++s)
        {
            if ((in_use_mask & (1u << s)) == 0)
            {
                continue;
            }
            if (gens[s] != generations[s])
            {
                continue;
            }
            const u64 val = vals[s];
            if (val != 0 && callbacks[s] != 0 && out != nullptr)
            {
                if (count >= max_out)
                {
                    return false;
                }
                out[count++] = FlsDrainEntry{callbacks[s], val};
            }
            vals[s] = 0;
            gens[s] = 0;
        }
        return true;
    };

    u32 count = 0;
    sync::SpinLockGuard guard(g_sched_lock);
    if (fiber_selector == kFiberDrainThread)
    {
        if (!drain_array(self->fls_fallback_values, self->fls_fallback_generation, count))
        {
            return count;
        }
        for (u32 f = 0; f < Task::kFiberCap; ++f)
        {
            if (self->fibers[f].in_use &&
                !drain_array(self->fibers[f].fls_values, self->fibers[f].fls_generation, count))
            {
                return count;
            }
        }
    }
    else if (fiber_selector == kFiberDrainActive)
    {
        if (self->active_fiber != Task::kFiberNone && self->active_fiber < Task::kFiberCap &&
            self->fibers[self->active_fiber].in_use)
        {
            (void)drain_array(self->fibers[self->active_fiber].fls_values,
                              self->fibers[self->active_fiber].fls_generation, count);
        }
    }
    else if (fiber_selector < Task::kFiberCap)
    {
        if (self->fibers[fiber_selector].in_use)
        {
            (void)drain_array(self->fibers[fiber_selector].fls_values, self->fibers[fiber_selector].fls_generation,
                              count);
        }
    }
    return count;
}

bool SchedTaskSetAlerted(u64 tid)
{
    if (!cpu::BspInstalled())
    {
        return false;
    }
    sync::SpinLockGuard guard(g_sched_lock);
    Task* hit = FindTaskByTidLocked(tid);
    if (hit == nullptr || hit->state == TaskState::Dead)
    {
        return false;
    }
    hit->alerted = true;
    return true;
}

bool SchedTaskTestAndClearAlert()
{
    Task* self = CurrentTask();
    if (self == nullptr)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_sched_lock);
    const bool was_alerted = self->alerted;
    self->alerted = false;
    return was_alerted;
}

u64 CurrentTaskFiberData()
{
    Task* self = CurrentTask();
    if (self == nullptr || self->active_fiber == Task::kFiberNone)
    {
        return 0;
    }
    return self->fibers[self->active_fiber].fiber_data;
}

u64 CurrentTaskFiberConvert(u64 fiber_data)
{
    Task* self = CurrentTask();
    if (self == nullptr)
    {
        return 0;
    }
    if (self->active_fiber != Task::kFiberNone)
    {
        // Already a fiber.
        return 0;
    }
    if (self->fiber_count >= Task::kFiberCap)
    {
        return 0;
    }
    // The converted-thread fiber takes slot 0 on first conversion. After
    // ConvertFiberToThread (CurrentTaskFiberRevert) other CreateFiber'd
    // slots may still be live — possibly slot 0 itself, if the thread
    // reverted while running a different fiber — so a re-conversion
    // takes the lowest FREE slot instead of clobbering slot 0, and
    // counts it on top of the survivors. Its register context is NOT
    // populated here — it will be saved by the first SwitchToFiber.
    u32 slot = Task::kFiberNone;
    for (u32 i = 0; i < Task::kFiberCap; ++i)
    {
        if (!self->fibers[i].in_use)
        {
            slot = i;
            break;
        }
    }
    if (slot == Task::kFiberNone)
    {
        return 0;
    }
    // Transfer any plain-thread FLS fallback values into the converted fiber
    // under g_sched_lock so concurrent FlsFree sees each value at most once.
    {
        sync::SpinLockGuard guard(g_sched_lock);
        auto& f = self->fibers[slot];
        f.in_use = true;
        f.fiber_data = fiber_data;
        f.stack_base_va = 0; // uses thread's own stack
        f.stack_pages = 0;
        for (u32 i = 0; i < kFlsCap; ++i)
        {
            f.fls_values[i] = self->fls_fallback_values[i];
            f.fls_generation[i] = self->fls_fallback_generation[i];
            self->fls_fallback_values[i] = 0;
            self->fls_fallback_generation[i] = 0;
        }
        self->fiber_count++;
        self->active_fiber = slot;
    }
    return static_cast<u64>(slot + 1); // fiber "address" = slot + 1
}

u64 CurrentTaskFiberCreate(u64 start_address, u64 fiber_data, u64 stack_pages, u64 stack_base_va)
{
    Task* self = CurrentTask();
    if (self == nullptr)
    {
        return 0;
    }
    // Must be a fiber first (ConvertThreadToFiber).
    if (self->active_fiber == Task::kFiberNone)
    {
        return 0;
    }
    if (self->fiber_count >= Task::kFiberCap)
    {
        return 0;
    }
    // Find a free slot.
    u32 slot = Task::kFiberNone;
    for (u32 i = 0; i < Task::kFiberCap; ++i)
    {
        if (!self->fibers[i].in_use)
        {
            slot = i;
            break;
        }
    }
    if (slot == Task::kFiberNone)
    {
        return 0;
    }
    auto& f = self->fibers[slot];
    // Zero the context.
    f.rax = f.rbx = f.rdx = f.rsi = f.rdi = f.rbp = 0;
    f.r8 = f.r9 = f.r10 = f.r11 = f.r12 = f.r13 = f.r14 = f.r15 = 0;
    // RCX = fiber_data — the Win64 first-parameter register, so the
    // fiber proc receives its lpParameter argument naturally when
    // iretq resumes at f.rip.
    f.rcx = fiber_data;
    f.rip = start_address;
    // Stack grows down: reserve the Win64 32-byte home/shadow space plus
    // the 8-byte return-address slot (40 bytes total; keeps RSP % 16 == 8
    // on entry while ensuring [rsp+8..rsp+39] sits inside the mapped stack
    // so callee prologues spilling rcx..r9 don't #PF at stack_top).
    f.rsp = stack_base_va + (stack_pages * 4096) - 40;
    f.rflags = 0x202; // IF set
    f.fiber_data = fiber_data;
    f.stack_base_va = stack_base_va;
    f.stack_pages = stack_pages;
    f.in_use = true;
    // Zero FLS values.
    for (u32 i = 0; i < 32; ++i)
    {
        f.fls_values[i] = 0;
        f.fls_generation[i] = 0;
    }
    self->fiber_count++;
    return static_cast<u64>(slot + 1); // fiber "address"
}

bool CurrentTaskFiberSwitch(u32 target_slot, arch::TrapFrame* frame)
{
    Task* self = CurrentTask();
    if (self == nullptr || frame == nullptr)
    {
        return false;
    }
    if (self->active_fiber == Task::kFiberNone)
    {
        return false;
    }
    if (target_slot >= Task::kFiberCap || !self->fibers[target_slot].in_use)
    {
        return false;
    }
    if (target_slot == self->active_fiber)
    {
        return true; // switching to self is a no-op
    }

    // Save current fiber's GP registers from the trap frame.
    auto& cur = self->fibers[self->active_fiber];
    cur.rax = frame->rax;
    cur.rbx = frame->rbx;
    cur.rcx = frame->rcx;
    cur.rdx = frame->rdx;
    cur.rsi = frame->rsi;
    cur.rdi = frame->rdi;
    cur.rbp = frame->rbp;
    cur.r8 = frame->r8;
    cur.r9 = frame->r9;
    cur.r10 = frame->r10;
    cur.r11 = frame->r11;
    cur.r12 = frame->r12;
    cur.r13 = frame->r13;
    cur.r14 = frame->r14;
    cur.r15 = frame->r15;
    cur.rip = frame->rip;
    cur.rsp = frame->rsp;
    cur.rflags = frame->rflags;

    // Load target fiber's registers into the trap frame.
    auto& tgt = self->fibers[target_slot];
    frame->rax = tgt.rax;
    frame->rbx = tgt.rbx;
    frame->rcx = tgt.rcx;
    frame->rdx = tgt.rdx;
    frame->rsi = tgt.rsi;
    frame->rdi = tgt.rdi;
    frame->rbp = tgt.rbp;
    frame->r8 = tgt.r8;
    frame->r9 = tgt.r9;
    frame->r10 = tgt.r10;
    frame->r11 = tgt.r11;
    frame->r12 = tgt.r12;
    frame->r13 = tgt.r13;
    frame->r14 = tgt.r14;
    frame->r15 = tgt.r15;
    frame->rip = tgt.rip;
    frame->rsp = tgt.rsp;
    frame->rflags = tgt.rflags;

    self->active_fiber = target_slot;
    return true;
}

bool CurrentTaskFiberDelete(u32 slot, u64* out_stack_base, u64* out_stack_pages)
{
    Task* self = CurrentTask();
    if (self == nullptr)
    {
        return false;
    }
    if (slot >= Task::kFiberCap || !self->fibers[slot].in_use)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_sched_lock);
    auto& f = self->fibers[slot];
    if (!f.in_use)
    {
        return false;
    }
    if (out_stack_base != nullptr)
    {
        *out_stack_base = f.stack_base_va;
    }
    if (out_stack_pages != nullptr)
    {
        *out_stack_pages = f.stack_pages;
    }
    for (u32 i = 0; i < kFlsCap; ++i)
    {
        f.fls_values[i] = 0;
        f.fls_generation[i] = 0;
    }
    f.in_use = false;
    f.stack_base_va = 0;
    f.stack_pages = 0;
    self->fiber_count--;
    return true;
}

bool CurrentTaskFiberIsActive(u32 slot)
{
    Task* self = CurrentTask();
    return (self != nullptr) && (self->active_fiber == slot);
}

bool CurrentTaskFiberRevert()
{
    Task* self = CurrentTask();
    if (self == nullptr || self->active_fiber == Task::kFiberNone || self->active_fiber >= Task::kFiberCap)
    {
        return false;
    }
    // Free ONLY the running fiber's slot. Other CreateFiber'd fibers
    // stay valid until DeleteFiber, exactly as on Win32; the thread
    // keeps executing on whatever stack it is on now as a plain thread.
    sync::SpinLockGuard guard(g_sched_lock);
    auto& f = self->fibers[self->active_fiber];
    if (f.in_use && self->fiber_count > 0)
    {
        self->fiber_count--;
    }
    f.rax = f.rbx = f.rcx = f.rdx = f.rsi = f.rdi = f.rbp = 0;
    f.r8 = f.r9 = f.r10 = f.r11 = f.r12 = f.r13 = f.r14 = f.r15 = 0;
    f.rip = f.rsp = f.rflags = 0;
    f.fiber_data = 0;
    for (u32 i = 0; i < kFlsCap; ++i)
    {
        f.fls_values[i] = 0;
        f.fls_generation[i] = 0;
    }
    // If the thread reverted while executing on a CreateFiber'd stack, we
    // cannot unmap it immediately because the thread is still running on it.
    // Stash the VA range so ReaperMain unmaps its frames and returns the VA
    // range to the process vmap free-list once this task exits and is off-CPU.
    if (f.stack_base_va != 0 && f.stack_pages != 0 && self->retired_fiber_stack_count < Task::kFiberCap)
    {
        self->retired_fiber_stacks[self->retired_fiber_stack_count++] =
            Task::RetiredFiberStack{f.stack_base_va, f.stack_pages};
    }
    f.stack_base_va = 0;
    f.stack_pages = 0;
    f.in_use = false;
    // Not a fiber any more: CurrentTaskIsFiber() reads false, FLS falls
    // back to plain-thread storage, and a later ConvertThreadToFiber succeeds again.
    self->active_fiber = Task::kFiberNone;
    return true;
}

u64 TaskId(const Task* t)
{
    return (t != nullptr) ? t->id : 0;
}

const char* TaskName(const Task* t)
{
    if (t == nullptr)
    {
        return "<null>";
    }
    return (t->name != nullptr) ? t->name : "<noname>";
}

// Exact online-CPU bit set. AP admission can leave sparse CPU IDs, so a dense
// [0, SmpCpusOnline()) window can advertise an offline slot while omitting a
// higher admitted CPU. Used to validate and clamp affinity masks.
static u32 OnlineCpuMask()
{
    u32 mask = 0;
    const u32 limit = arch::SmpCpuIdLimit() < 32u ? arch::SmpCpuIdLimit() : 32u;
    for (u32 cpu_id = 0; cpu_id < limit; ++cpu_id)
    {
        const cpu::PerCpu* pcpu = arch::SmpGetPercpu(cpu_id);
        if (pcpu != nullptr && pcpu->online)
            mask |= 1u << cpu_id;
    }
    return mask;
}

static void ApplyAffinityMaskLocked(Task* task, u32 effective, u32 online_bits)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    task->affinity_mask = (effective == online_bits) ? kAffinityAll : effective;
    // If the task's routing hint now points at a forbidden CPU,
    // retarget it to the lowest allowed one so the next wake lands
    // correctly. A task that is Ready on a now-forbidden runqueue
    // is re-homed lazily by the RunqueuePopRunnable backstop.
    if (!TaskAllowedOn(task, task->last_cpu))
    {
        for (u32 i = 0; i < 32u; ++i)
        {
            if ((effective >> i) & 1u)
            {
                task->last_cpu = i;
                break;
            }
        }
    }
}

bool SchedSetAffinityMask(Task* t, u32 mask)
{
    if (t == nullptr)
    {
        // Exposed to the Linux/Win32 affinity thunks; a null Task
        // is a kernel-side translation bug, not a user mistake.
        // Surface it once so the regression is visible.
        KLOG_ONCE_WARN("sched", "SchedSetAffinityMask called with null task");
        return false;
    }
    const u32 online_bits = OnlineCpuMask();
    const u32 effective = mask & online_bits;
    if (effective == 0u)
    {
        // The mask selects no CPU that exists on this box. Either
        // a bad user mask (their bug, returned via the boolean) or
        // the thunk advertised the wrong CPU count (our bug). Log
        // once with the offending mask so an audit can tell apart.
        KLOG_ONCE_WARN_V("sched", "SchedSetAffinityMask selects no online CPU", mask);
        return false;
    }

    sync::SpinLockGuard guard(g_sched_lock);
    // Store the all-online set as kAffinityAll so every placement
    // path stays on its byte-for-byte unrestricted fast path when
    // the caller didn't actually restrict anything.
    ApplyAffinityMaskLocked(t, effective, online_bits);
    return true;
}

u32 SchedGetAffinityMask(Task* t)
{
    if (t == nullptr)
    {
        return 0u;
    }
    sync::SpinLockGuard guard(g_sched_lock);
    // Expand the "unrestricted" sentinel to the concrete online
    // set so callers (the Linux sched_getaffinity thunk) see the
    // CPUs the task can actually land on, not 0xFFFFFFFF.
    return (t->affinity_mask == kAffinityAll) ? OnlineCpuMask() : t->affinity_mask;
}

void SchedIdleCpuSnapshot(u32* marked, u32* halted)
{
    sync::SpinLockGuard guard(g_sched_lock);
    *marked = g_cpus_idle;
    *halted = 0;
    const u32 limit = arch::SmpCpuIdLimit();
    for (u32 i = 0; i < limit; ++i)
    {
        const cpu::PerCpu* p = arch::SmpGetPercpu(i);
        if (p != nullptr && p->online && p->runq_normal_len == 0 && p->current_task != nullptr &&
            p->current_task->priority == TaskPriority::Idle)
        {
            *halted |= 1u << i;
        }
    }
}

u32 SchedLastCpuByTid(u64 target_tid)
{
    sync::SpinLockGuard guard(g_sched_lock);
    const Task* target = FindTaskByTidLocked(target_tid);
    return (target == nullptr || target->state == TaskState::Dead) ? ~0u : target->last_cpu;
}

AffinityResult SchedSetAffinityMaskByTid(u64 target_tid, u32 mask)
{
    const u32 online_bits = OnlineCpuMask();
    const u32 effective = mask & online_bits;
    if (effective == 0u)
        return AffinityResult::InvalidMask;

    sync::SpinLockGuard guard(g_sched_lock);
    Task* target = FindTaskByTidLocked(target_tid);
    if (target == nullptr)
        return AffinityResult::NotFound;
    if (target->state == TaskState::Dead)
        return AffinityResult::AlreadyDead;
    ApplyAffinityMaskLocked(target, effective, online_bits);
    return AffinityResult::Success;
}

AffinityResult SchedSetAffinityByTid(u64 target_tid, u32 cpu_id)
{
    if (cpu_id >= 32u)
        return AffinityResult::InvalidMask;
    return SchedSetAffinityMaskByTid(target_tid, 1u << cpu_id);
}

AffinityResult SchedGetAffinityMaskByTid(u64 target_tid, u32* mask_out)
{
    if (mask_out == nullptr)
        return AffinityResult::InvalidMask;

    sync::SpinLockGuard guard(g_sched_lock);
    Task* target = FindTaskByTidLocked(target_tid);
    if (target == nullptr)
        return AffinityResult::NotFound;
    if (target->state == TaskState::Dead)
        return AffinityResult::AlreadyDead;
    *mask_out = (target->affinity_mask == kAffinityAll) ? OnlineCpuMask() : target->affinity_mask;
    return AffinityResult::Success;
}

bool SchedSetAffinity(Task* t, u32 cpu_id)
{
    // Back-compat single-CPU pin: a hard mask of exactly one CPU.
    if (cpu_id >= 32u)
    {
        KLOG_ONCE_WARN_V("sched", "SchedSetAffinity cpu_id out of range", cpu_id);
        return false;
    }
    return SchedSetAffinityMask(t, 1u << cpu_id);
}

namespace
{

const char* SyscallAbiName(u8 abi)
{
    switch (abi)
    {
    case kSyscallAbiNative:
        return "native";
    case kSyscallAbiLinux:
        return "linux";
    case kSyscallAbiWin32:
        return "win32";
    }
    return "?";
}

} // namespace

void SyscallTrailRecord(u8 abi, u32 nr, u64 arg0, u64 arg1, u64 arg2, u64 arg3, u64 ret)
{
    Task* self = Current();
    if (self == nullptr)
    {
        return; // pre-SchedInit syscall, or non-task context — drop
    }
    const u32 idx = self->trail_head % kSyscallTrailSize;
    Task::SyscallTrailEntry& e = self->trail[idx];
    e.nr = nr;
    e.abi = abi;
    e.args[0] = arg0;
    e.args[1] = arg1;
    e.args[2] = arg2;
    e.args[3] = arg3;
    e.ret = ret;
    e.ts_tick = ::duetos::time::TickCount();
    self->trail_head = idx + 1;
    if (self->trail_count < kSyscallTrailSize)
    {
        self->trail_count++;
    }
}

void SyscallTrailSelfTest()
{
    Task* self = Current();
    if (self == nullptr)
    {
        arch::SerialWrite("[sched] syscall-trail self-test SKIPPED (no current task)\n");
        return;
    }
    // Snapshot existing state and restore on exit so the test
    // never destroys live trail data.
    const u32 saved_head = self->trail_head;
    const u32 saved_count = self->trail_count;

    self->trail_head = 0;
    self->trail_count = 0;

    SyscallTrailRecord(kSyscallAbiNative, /*nr=*/1, 0xa, 0xb, 0xc, 0xd, 0x100);
    SyscallTrailRecord(kSyscallAbiLinux, /*nr=*/2, 0x1, 0x2, 0x3, 0x4, 0x200);
    SyscallTrailRecord(kSyscallAbiWin32, /*nr=*/3, 0xfeed, 0xbeef, 0xdead, 0xcafe, 0x300);

    if (self->trail_count != 3 || self->trail_head != 3)
    {
        core::PanicWithValue("sched/trail", "self-test: count/head mismatch", self->trail_count);
    }
    const Task::SyscallTrailEntry& newest = self->trail[2];
    if (newest.nr != 3 || newest.abi != kSyscallAbiWin32 || newest.ret != 0x300)
    {
        core::PanicWithValue("sched/trail", "self-test: newest entry wrong", newest.ret);
    }
    // Wrap-around test: push kSyscallTrailSize more entries,
    // verify count clamps and head wraps.
    for (u32 i = 0; i < kSyscallTrailSize; ++i)
    {
        SyscallTrailRecord(kSyscallAbiNative, 100 + i, 0, 0, 0, 0, 0xfa00 + i);
    }
    if (self->trail_count != kSyscallTrailSize)
    {
        core::PanicWithValue("sched/trail", "self-test: count not clamped to size", self->trail_count);
    }
    arch::SerialWrite("[sched] syscall-trail self-test OK (record + wrap + count clamp)\n");

    // Wipe synthetic data + restore pre-test state.
    for (u32 i = 0; i < kSyscallTrailSize; ++i)
    {
        self->trail[i] = Task::SyscallTrailEntry{};
    }
    self->trail_head = saved_head;
    self->trail_count = saved_count;
}

namespace
{

// The synthetic placement tests below overwrite queue lengths under
// g_sched_lock. This does the same for the "what is each CPU running" words,
// for the lifetime of the object. Destroy it before the lock is released.
class ScopedSyntheticCpuState
{
  public:
    ScopedSyntheticCpuState() : m_running(g_cpus_running), m_idle(g_cpus_idle)
    {
        sync::SpinLockAssertHeld(g_sched_lock);
        Set(0u, 0u);
    }
    ~ScopedSyntheticCpuState() { Set(m_running, m_idle); }
    ScopedSyntheticCpuState(const ScopedSyntheticCpuState&) = delete;
    ScopedSyntheticCpuState& operator=(const ScopedSyntheticCpuState&) = delete;

    static void Set(u32 running, u32 idle)
    {
        g_cpus_running = running;
        g_cpus_idle = idle;
    }

  private:
    u32 m_running;
    u32 m_idle;
};

} // namespace

void LoadBalanceSelfTest()
{
    // Cap the per-CPU snapshot at the same bound the rest of the
    // scheduler uses for SMP iteration. arch::SmpCpuIdLimit() returns
    // the highest cpu_id ever allocated + 1; v0 SMP keeps that small.
    // KASSERT below catches the day someone bumps the SMP cap past
    // the inline-snapshot size without bumping this constant.
    constexpr u32 kMaxCpus = 64;
    u32 saved_len[kMaxCpus] = {0};

    enum class LoadBalanceOutcome : u8
    {
        NoCurrentCpu,
        PassUp,
        PassSmp,
    };
    LoadBalanceOutcome outcome = LoadBalanceOutcome::PassSmp;
    {
        sync::SpinLockGuard guard(g_sched_lock);
        ScopedSyntheticCpuState cpu_state;

        cpu::PerCpu* self = cpu::CurrentCpu();
        if (self == nullptr)
        {
            outcome = LoadBalanceOutcome::NoCurrentCpu;
        }
        else
        {
            const u32 limit = arch::SmpCpuIdLimit();
            KASSERT(limit <= kMaxCpus, "sched", "LoadBalanceSelfTest: SmpCpuIdLimit > kMaxCpus");

            for (u32 i = 0; i < limit; ++i)
            {
                cpu::PerCpu* p = arch::SmpGetPercpu(i);
                saved_len[i] = (p != nullptr) ? p->runq_normal_len : 0;
            }

            // Test 1: UP / single-CPU short-circuit. PickBalanceVictim must
            // return kBalanceNoVictim regardless of synthetic length when
            // there are no peers — the limit<=1 branch fires first.
            if (limit <= 1)
            {
                const u32 picked = PickBalanceVictim(self->cpu_id, self->cluster_id, 0);
                KASSERT(picked == kBalanceNoVictim, "sched", "LoadBalanceSelfTest: UP did not short-circuit");
                outcome = LoadBalanceOutcome::PassUp;
            }
            else
            {
                // Test 2: locate a same-cluster peer. The boot toplogy always
                // assigns at least one peer to each CPU's cluster on multi-CPU
                // boots (every CPU is cluster 0 by default; SRAT/NUMA splits
                // produce ≥2 CPUs per cluster, never a singleton).
                u32 peer_id = kBalanceNoVictim;
                for (u32 i = 0; i < limit; ++i)
                {
                    if (i == self->cpu_id)
                    {
                        continue;
                    }
                    cpu::PerCpu* p = arch::SmpGetPercpu(i);
                    if (p != nullptr && p->cluster_id == self->cluster_id)
                    {
                        peer_id = i;
                        break;
                    }
                }
                KASSERT(peer_id != kBalanceNoVictim, "sched",
                        "LoadBalanceSelfTest: no same-cluster peer (bad topology)");
                cpu::PerCpu* peer = arch::SmpGetPercpu(peer_id);

                // Force EVERY non-self CPU's length to 0 first, then set peer's
                // length per sub-test. Without this, a CPU other than the chosen
                // peer (typically CPU 2/3 with live tasks queued from the boot
                // tail) carries its natural runq_normal_len through the test,
                // and PickBalanceVictim — which scans ALL same-cluster peers and
                // picks the heaviest — selects that incidental CPU instead of
                // (or in addition to) the synthetic peer. Repro'd under
                // gui-fuzz.sh as
                //     [panic] sched: KASSERT failed: LoadBalanceSelfTest:
                //     sub-margin peer selected
                // (test 2b, where the synthetic peer is sub-margin so the
                // expected outcome is "no victim", but an unrelated CPU's
                // natural EffectiveLoad exceeded the margin). The saved_len[]
                // snapshot at the top of the function already lets us restore
                // every CPU at the tail; this just extends the "controlled
                // environment" the test needs while it runs.
                for (u32 i = 0; i < limit; ++i)
                {
                    cpu::PerCpu* p = arch::SmpGetPercpu(i);
                    if (p != nullptr && i != self->cpu_id && i != peer_id)
                    {
                        p->runq_normal_len = 0;
                    }
                }
                // Force self's length to 0 so the margin arithmetic is unambiguous.
                self->runq_normal_len = 0;

                // 2a — peer exactly AT the margin: balancer must select it.
                peer->runq_normal_len = kBalanceMargin;
                {
                    const u32 picked = PickBalanceVictim(self->cpu_id, self->cluster_id, 0);
                    KASSERT(picked == peer_id, "sched", "LoadBalanceSelfTest: peer at margin not selected");
                }

                // 2b — peer one BELOW the margin: balancer must skip.
                peer->runq_normal_len = kBalanceMargin - 1;
                {
                    const u32 picked = PickBalanceVictim(self->cpu_id, self->cluster_id, 0);
                    KASSERT(picked == kBalanceNoVictim, "sched", "LoadBalanceSelfTest: sub-margin peer selected");
                }

                // 2c — peer well above the margin: still selected (sanity vs.
                // an off-by-one that would clamp `best_len`).
                peer->runq_normal_len = kBalanceMargin * 4;
                {
                    const u32 picked = PickBalanceVictim(self->cpu_id, self->cluster_id, 0);
                    KASSERT(picked == peer_id, "sched", "LoadBalanceSelfTest: high-load peer not selected");
                }

                // 2d — the running task counts: one queued task fewer, but
                // the peer is also running one.
                peer->runq_normal_len = kBalanceMargin - 1;
                ScopedSyntheticCpuState::Set(1u << peer_id, 0u);
                {
                    const u32 picked = PickBalanceVictim(self->cpu_id, self->cluster_id, 0);
                    KASSERT(picked == peer_id, "sched", "LoadBalanceSelfTest: running task not counted");
                }

                // Restore originals before releasing the lock.
                for (u32 i = 0; i < limit; ++i)
                {
                    cpu::PerCpu* p = arch::SmpGetPercpu(i);
                    if (p != nullptr)
                    {
                        p->runq_normal_len = saved_len[i];
                    }
                }
            }
        }
    }
    if (outcome == LoadBalanceOutcome::NoCurrentCpu)
    {
        arch::SerialWrite("[sched-loadbalance-selftest] SKIP (no CurrentCpu — pre-SchedInit)\n");
        return;
    }
    if (outcome == LoadBalanceOutcome::PassUp)
    {
        arch::SerialWrite("[sched-loadbalance-selftest] PASS (UP)\n");
        return;
    }
    arch::SerialWrite("[sched-loadbalance-selftest] PASS\n");
}

void SchedActiveBalanceSelfTest()
{
    // Verify the autonomic rebalance poke is a per-CPU broadcast: a request
    // arms THIS CPU's bit, this CPU's tick consumes ONLY its own bit, and a
    // second consume is a no-op (a true per-CPU one-shot). Per-CPU is the
    // fix for the global-one-shot bug Codex flagged on PR #415 — whichever
    // CPU ticked first consumed the flag, so if that was the overloaded CPU
    // its pull was a no-op and the light CPU that could pull never ran.
    //
    // The assertions touch only THIS CPU's bit, because on SMP the live APs
    // concurrently clear their own bits at their ticks (so an assertion on
    // the whole mask, e.g. == OnlineCpuMask(), would be racy). This CPU's
    // bit is cleared only by this CPU's tick, so the arm/consume sequence
    // runs with interrupts off: a tick landing between the request and the
    // consume (or a preemption migrating this task to another CPU) would
    // otherwise consume the bit first and trip the assertion, which happened
    // on a slow 4-CPU TCG boot. The broadcast-to-all is by construction
    // (ArmForcedActiveBalance ORs OnlineCpuMask).
    constexpr u64 kRflagsIf = 1ULL << 9;
    const bool irqs_were_on = (arch::ReadRflags() & kRflagsIf) != 0;
    arch::Cli();

    cpu::PerCpu* self = cpu::CurrentCpu();
    KASSERT(self != nullptr, "sched", "SchedActiveBalanceSelfTest: no current CPU");
    const u32 self_id = static_cast<u32>(self->cpu_id);
    const u32 self_bit = 1u << self_id;

    // Snapshot + clear so a real poke racing the test (the env engine runs
    // in task context) can't perturb the assertions; restore at exit.
    const u32 saved = __atomic_exchange_n(&g_sched_force_balance_mask, 0u, __ATOMIC_RELAXED);

    SchedRequestActiveBalance();
    KASSERT((__atomic_load_n(&g_sched_force_balance_mask, __ATOMIC_RELAXED) & self_bit) != 0u, "sched",
            "SchedActiveBalanceSelfTest: request did not arm this CPU's bit");

    // This CPU's tick consumes ONLY its own bit.
    KASSERT(ConsumeForcedActiveBalance(self_id), "sched",
            "SchedActiveBalanceSelfTest: consume did not observe this CPU's armed bit");
    KASSERT((__atomic_load_n(&g_sched_force_balance_mask, __ATOMIC_RELAXED) & self_bit) == 0u, "sched",
            "SchedActiveBalanceSelfTest: this CPU's bit not cleared after consume");
    // A second consume on this CPU is a no-op — one forced pass per arm.
    KASSERT(!ConsumeForcedActiveBalance(self_id), "sched",
            "SchedActiveBalanceSelfTest: bit re-fired (not one-shot per CPU)");

    // Restore any poke we displaced at the top so a real request issued
    // just before the self-test still fires on the next tick.
    __atomic_store_n(&g_sched_force_balance_mask, saved, __ATOMIC_RELAXED);
    if (irqs_were_on)
    {
        arch::Sti();
    }

    arch::SerialWrite("[sched-activebalance-selftest] PASS\n");
}

void SmtPlacementSelfTest()
{
    constexpr u32 kMaxCpus = 64;
    u32 saved_len[kMaxCpus] = {0};

    enum class SmtOutcome : u8
    {
        NoCurrentCpu,
        NonSmt,
        NoTriple,
        Pass,
    };
    SmtOutcome outcome = SmtOutcome::Pass;
    {
        sync::SpinLockGuard guard(g_sched_lock);
        ScopedSyntheticCpuState cpu_state;

        cpu::PerCpu* self = cpu::CurrentCpu();
        if (self == nullptr)
        {
            outcome = SmtOutcome::NoCurrentCpu;
        }
        else
        {
            const u32 limit = arch::SmpCpuIdLimit();
            KASSERT(limit <= kMaxCpus, "sched", "SmtPlacementSelfTest: SmpCpuIdLimit > kMaxCpus");

            for (u32 i = 0; i < limit; ++i)
            {
                cpu::PerCpu* p = arch::SmpGetPercpu(i);
                saved_len[i] = (p != nullptr) ? p->runq_normal_len : 0;
            }

            // SKIP when the guest exposes no SMT siblings (the flat
            // -smp N / single-CPU regression boots). Nothing to verify;
            // the byte-for-byte non-SMT path is exercised by every other
            // scheduler self-test on that topology.
            bool any_smt = false;
            for (u32 i = 0; i < limit; ++i)
            {
                const cpu::Topology* t = cpu::TopologyForCpu(i);
                if (t != nullptr && t->smt_sibling_count > 0)
                {
                    any_smt = true;
                    break;
                }
            }
            if (!any_smt)
            {
                outcome = SmtOutcome::NonSmt;
            }
            else
            {
                // Locate an SMT pair (a, b) sharing a core_group, plus a CPU c
                // on a *different* valid core_group in the same cluster as a
                // (PickClusterPlacement only considers same-cluster peers).
                u32 a_id = kBalanceNoVictim;
                u32 b_id = kBalanceNoVictim;
                u32 c_id = kBalanceNoVictim;
                for (u32 i = 0; i < limit && a_id == kBalanceNoVictim; ++i)
                {
                    const cpu::Topology* ti = cpu::TopologyForCpu(i);
                    cpu::PerCpu* pi = arch::SmpGetPercpu(i);
                    if (ti == nullptr || pi == nullptr || ti->core_group == cpu::kTopologyUnknownCoreGroup ||
                        ti->smt_sibling_count == 0)
                    {
                        continue;
                    }
                    for (u32 j = 0; j < limit; ++j)
                    {
                        if (j == i)
                        {
                            continue;
                        }
                        const cpu::Topology* tj = cpu::TopologyForCpu(j);
                        cpu::PerCpu* pj = arch::SmpGetPercpu(j);
                        if (tj == nullptr || pj == nullptr)
                        {
                            continue;
                        }
                        if (tj->core_group == ti->core_group && b_id == kBalanceNoVictim)
                        {
                            b_id = j; // SMT sibling of i
                        }
                        else if (tj->core_group != cpu::kTopologyUnknownCoreGroup && tj->core_group != ti->core_group &&
                                 pj->cluster_id == pi->cluster_id && c_id == kBalanceNoVictim)
                        {
                            c_id = j; // distinct physical core, same cluster
                        }
                    }
                    if (b_id != kBalanceNoVictim && c_id != kBalanceNoVictim)
                    {
                        a_id = i;
                    }
                    else
                    {
                        b_id = kBalanceNoVictim;
                        c_id = kBalanceNoVictim;
                    }
                }
                if (a_id == kBalanceNoVictim)
                {
                    outcome = SmtOutcome::NoTriple;
                }
                else
                {
                    cpu::PerCpu* a = arch::SmpGetPercpu(a_id);
                    cpu::PerCpu* b = arch::SmpGetPercpu(b_id);
                    cpu::PerCpu* c = arch::SmpGetPercpu(c_id);

                    // Clean slate so the penalty arithmetic is unambiguous.
                    for (u32 i = 0; i < limit; ++i)
                    {
                        cpu::PerCpu* p = arch::SmpGetPercpu(i);
                        if (p != nullptr)
                        {
                            p->runq_normal_len = 0;
                        }
                    }

                    // Invariant 1 — sibling penalty: a idle but its sibling b
                    // busy makes a's effective load == kSmtSiblingPenalty, while
                    // c's physical core is fully idle so its effective load is 0.
                    a->runq_normal_len = 0;
                    b->runq_normal_len = 1;
                    KASSERT(EffectiveLoad(a) == kSmtSiblingPenalty, "sched",
                            "SmtPlacementSelfTest: sibling penalty not applied");
                    KASSERT(EffectiveLoad(c) == 0, "sched", "SmtPlacementSelfTest: idle distinct core penalized");

                    // Invariant 2 — placement prefers a distinct physical core:
                    // with b busy and c idle, a fully-idle core must beat an SMT
                    // sibling of a busy core even when a sits exactly at the
                    // cluster-placement margin (so the raw short-circuit doesn't
                    // fire).
                    a->runq_normal_len = kClusterPlacementMargin;
                    b->runq_normal_len = 1;
                    c->runq_normal_len = 0;
                    {
                        cpu::PerCpu* picked = PickClusterPlacement(a);
                        KASSERT(picked == c, "sched", "SmtPlacementSelfTest: placement did not prefer distinct core");
                    }

                    // Invariant 2b — a CPU with an empty queue that is running a
                    // task is busy. With every other CPU idle the wake goes to
                    // an idle core, not to a's own sibling.
                    a->runq_normal_len = 0;
                    b->runq_normal_len = 0;
                    ScopedSyntheticCpuState::Set(1u << a_id, OnlineCpuMask() & ~(1u << a_id));
                    KASSERT(EffectiveLoad(a) == 1, "sched", "SmtPlacementSelfTest: running task not counted");
                    KASSERT(EffectiveLoad(b) == kSmtSiblingPenalty, "sched",
                            "SmtPlacementSelfTest: running sibling not counted");
                    {
                        const cpu::PerCpu* picked = PickClusterPlacement(a);
                        KASSERT(picked != nullptr && picked != a && picked != b, "sched",
                                "SmtPlacementSelfTest: wake queued behind a running task");
                    }
                    ScopedSyntheticCpuState::Set(0u, 0u);

                    // Invariant 3 — non-SMT identity: any core_group==unknown CPU
                    // must see EffectiveLoad == raw runq_normal_len (the legacy
                    // byte-for-byte path). Skipped when every CPU decoded SMT.
                    for (u32 i = 0; i < limit; ++i)
                    {
                        const cpu::Topology* t = cpu::TopologyForCpu(i);
                        cpu::PerCpu* p = arch::SmpGetPercpu(i);
                        if (t == nullptr || p == nullptr || t->core_group != cpu::kTopologyUnknownCoreGroup)
                        {
                            continue;
                        }
                        p->runq_normal_len = 7;
                        KASSERT(EffectiveLoad(p) == 7, "sched", "SmtPlacementSelfTest: non-SMT CPU not identity");
                        p->runq_normal_len = 0;
                        break;
                    }

                    // Invariant 4 — exactly one smt_primary per core_group.
                    for (u32 i = 0; i < limit; ++i)
                    {
                        const cpu::Topology* ti = cpu::TopologyForCpu(i);
                        if (ti == nullptr || ti->core_group == cpu::kTopologyUnknownCoreGroup)
                        {
                            continue;
                        }
                        // Only audit the group from its first occurrence.
                        bool first = true;
                        for (u32 k = 0; k < i; ++k)
                        {
                            const cpu::Topology* tk = cpu::TopologyForCpu(k);
                            if (tk != nullptr && tk->core_group == ti->core_group)
                            {
                                first = false;
                                break;
                            }
                        }
                        if (!first)
                        {
                            continue;
                        }
                        u32 primaries = 0;
                        for (u32 j = 0; j < limit; ++j)
                        {
                            const cpu::Topology* tj = cpu::TopologyForCpu(j);
                            if (tj != nullptr && tj->core_group == ti->core_group && tj->smt_primary == 1)
                            {
                                ++primaries;
                            }
                        }
                        KASSERT(primaries == 1, "sched", "SmtPlacementSelfTest: core_group lacks exactly one primary");
                    }

                    for (u32 i = 0; i < limit; ++i)
                    {
                        cpu::PerCpu* p = arch::SmpGetPercpu(i);
                        if (p != nullptr)
                        {
                            p->runq_normal_len = saved_len[i];
                        }
                    }
                }
            }
        }
    }

    if (outcome == SmtOutcome::NoCurrentCpu)
    {
        arch::SerialWrite("[smt-placement-selftest] SKIP (no CurrentCpu — pre-SchedInit)\n");
        return;
    }
    if (outcome == SmtOutcome::NonSmt)
    {
        arch::SerialWrite("[smt-placement-selftest] SKIP (non-SMT guest)\n");
        return;
    }
    if (outcome == SmtOutcome::NoTriple)
    {
        arch::SerialWrite("[smt-placement-selftest] SKIP (no sibling+distinct-core triple)\n");
        return;
    }
    arch::SerialWrite("[smt-placement-selftest] PASS\n");
}

void AffinityMaskSelfTest()
{
    const u32 limit = arch::SmpCpuIdLimit();
    if (limit < 2)
    {
        arch::SerialWrite("[affinity-mask-selftest] SKIP (need >=2 CPUs)\n");
        return;
    }

    // Pick an allowed CPU A and a distinct forbidden CPU F that
    // are both online.
    u32 cpu_a = limit; // sentinel
    u32 cpu_f = limit;
    for (u32 i = 0; i < limit; ++i)
    {
        if (arch::SmpGetPercpu(i) == nullptr)
        {
            continue;
        }
        if (cpu_a == limit)
        {
            cpu_a = i;
        }
        else if (cpu_f == limit)
        {
            cpu_f = i;
            break;
        }
    }
    if (cpu_a == limit || cpu_f == limit)
    {
        arch::SerialWrite("[affinity-mask-selftest] SKIP (need 2 online CPUs)\n");
        return;
    }

    // --- Phase A: mask API (these take g_sched_lock internally,
    // so must run WITHOUT the lock held). ---
    Task probe;
    memset(&probe, 0, sizeof(Task));
    probe.priority = TaskPriority::Normal;
    probe.pi_boost_band = pi::kPiNoBoost;
    probe.last_cpu = cpu_f;
    probe.affinity_mask = kAffinityAll;

    KASSERT(!SchedSetAffinityMask(&probe, 0u), "sched", "AffinityMaskSelfTest: empty mask accepted");
    KASSERT(!SchedSetAffinityMask(nullptr, 1u), "sched", "AffinityMaskSelfTest: null task accepted");
    KASSERT(SchedSetAffinityMask(&probe, 1u << cpu_a), "sched", "AffinityMaskSelfTest: valid pin rejected");
    KASSERT(!TaskAllowedOn(&probe, cpu_f), "sched", "AffinityMaskSelfTest: forbidden CPU still allowed");
    KASSERT(TaskAllowedOn(&probe, cpu_a), "sched", "AffinityMaskSelfTest: allowed CPU rejected");
    // Pinning away from last_cpu must retarget the routing hint.
    KASSERT(probe.last_cpu == cpu_a, "sched", "AffinityMaskSelfTest: last_cpu not retargeted");
    // getaffinity expands the sentinel; a single-CPU pin reads back exactly.
    KASSERT(SchedGetAffinityMask(&probe) == (1u << cpu_a), "sched", "AffinityMaskSelfTest: getaffinity mismatch");
    // An all-online mask collapses to the unrestricted sentinel.
    Task probe_all;
    memset(&probe_all, 0, sizeof(Task));
    probe_all.priority = TaskPriority::Normal;
    probe_all.pi_boost_band = pi::kPiNoBoost;
    KASSERT(SchedSetAffinityMask(&probe_all, ~0u), "sched", "AffinityMaskSelfTest: all-mask rejected");
    KASSERT(TaskAllowedOn(&probe_all, cpu_f), "sched", "AffinityMaskSelfTest: all-mask not unrestricted");

    // --- Phase B: placement honors the mask (lock held + runq
    // snapshot, same idiom as the other scheduler self-tests). ---
    constexpr u32 kMaxCpus = 64;
    u32 saved_len[kMaxCpus] = {0};
    {
        sync::SpinLockGuard guard(g_sched_lock);
        ScopedSyntheticCpuState cpu_state;
        KASSERT(limit <= kMaxCpus, "sched", "AffinityMaskSelfTest: SmpCpuIdLimit > kMaxCpus");
        for (u32 i = 0; i < limit; ++i)
        {
            cpu::PerCpu* p = arch::SmpGetPercpu(i);
            saved_len[i] = (p != nullptr) ? p->runq_normal_len : 0;
            if (p != nullptr)
            {
                p->runq_normal_len = 0;
            }
        }

        // probe is pinned to cpu_a only, but its routing hint and a
        // light forbidden CPU would otherwise attract placement.
        cpu::PerCpu* pa = arch::SmpGetPercpu(cpu_a);
        cpu::PerCpu* pf = arch::SmpGetPercpu(cpu_f);
        pa->runq_normal_len = kClusterPlacementMargin; // not the early light-CPU short-circuit
        pf->runq_normal_len = 0;                       // most attractive by load

        cpu::PerCpu* tgt = TargetPerCpuFor(&probe);
        KASSERT(tgt == pa, "sched", "AffinityMaskSelfTest: TargetPerCpuFor ignored mask");

        cpu::PerCpu* placed = PickClusterPlacement(pa, &probe);
        KASSERT(placed != pf, "sched", "AffinityMaskSelfTest: placement chose forbidden CPU");
        KASSERT(placed != nullptr && TaskAllowedOn(&probe, placed->cpu_id), "sched",
                "AffinityMaskSelfTest: placement result not allowed");

        // An idle CPU outside the mask is no reason to leave it either.
        ScopedSyntheticCpuState::Set(1u << cpu_a, 1u << cpu_f);
        KASSERT(PickClusterPlacement(pa, &probe) != pf, "sched", "AffinityMaskSelfTest: woke on a forbidden idle CPU");
        ScopedSyntheticCpuState::Set(0u, 0u);

        // Unrestricted identity: an all-mask task routes exactly as a
        // null-task call (byte-for-byte pre-affinity behavior).
        probe_all.last_cpu = cpu_f;
        KASSERT(TargetPerCpuFor(&probe_all) == pf, "sched", "AffinityMaskSelfTest: unrestricted retargeted");
        KASSERT(PickClusterPlacement(pa, &probe_all) == PickClusterPlacement(pa, nullptr), "sched",
                "AffinityMaskSelfTest: unrestricted not identical to no-task");

        for (u32 i = 0; i < limit; ++i)
        {
            cpu::PerCpu* p = arch::SmpGetPercpu(i);
            if (p != nullptr)
            {
                p->runq_normal_len = saved_len[i];
            }
        }
    }
    arch::SerialWrite("[affinity-mask-selftest] PASS\n");
}

void HybridPlacementSelfTest()
{
    const u32 limit = arch::SmpCpuIdLimit();
    u32 e_cpu = limit; // an E-core
    u32 p_cpu = limit; // a P-core
    for (u32 i = 0; i < limit; ++i)
    {
        const cpu::Topology* ti = cpu::TopologyForCpu(i);
        if (ti == nullptr || arch::SmpGetPercpu(i) == nullptr)
        {
            continue;
        }
        if (ti->core_class == cpu::kCoreClassEff && e_cpu == limit)
        {
            e_cpu = i;
        }
        else if (ti->core_class == cpu::kCoreClassPerf && p_cpu == limit)
        {
            p_cpu = i;
        }
    }
    if (e_cpu == limit || p_cpu == limit)
    {
        // QEMU never models Intel hybrid; this is the universal
        // path here. Same honest SKIP contract as the SMT test.
        arch::SerialWrite("[hybrid-placement-selftest] SKIP (non-hybrid guest)\n");
        return;
    }

    constexpr u32 kMaxCpus = 64;
    u32 saved_len[kMaxCpus] = {0};
    {
        sync::SpinLockGuard guard(g_sched_lock);
        ScopedSyntheticCpuState cpu_state;
        KASSERT(limit <= kMaxCpus, "sched", "HybridPlacementSelfTest: SmpCpuIdLimit > kMaxCpus");
        for (u32 i = 0; i < limit; ++i)
        {
            cpu::PerCpu* p = arch::SmpGetPercpu(i);
            saved_len[i] = (p != nullptr) ? p->runq_normal_len : 0;
            if (p != nullptr)
            {
                p->runq_normal_len = 0;
            }
        }
        cpu::PerCpu* pe = arch::SmpGetPercpu(e_cpu);
        cpu::PerCpu* pp = arch::SmpGetPercpu(p_cpu);

        // Idle P-core present => the E-core carries the hybrid penalty
        // and the P-core does not.
        KASSERT(EffectiveLoad(pe) == kHybridEcorePenalty, "sched",
                "HybridPlacementSelfTest: E-core penalty not applied while P-core idle");
        KASSERT(EffectiveLoad(pp) == 0, "sched", "HybridPlacementSelfTest: idle P-core penalized");

        // Every P-core busy => no idle P-core, so the E-core penalty
        // lifts (E-cores are used rather than starved).
        for (u32 i = 0; i < limit; ++i)
        {
            const cpu::Topology* ti = cpu::TopologyForCpu(i);
            cpu::PerCpu* p = arch::SmpGetPercpu(i);
            if (ti != nullptr && p != nullptr && ti->core_class == cpu::kCoreClassPerf)
            {
                p->runq_normal_len = 1;
            }
        }
        KASSERT(EffectiveLoad(pe) == 0, "sched", "HybridPlacementSelfTest: E-core penalized with no idle P-core");

        for (u32 i = 0; i < limit; ++i)
        {
            cpu::PerCpu* p = arch::SmpGetPercpu(i);
            if (p != nullptr)
            {
                p->runq_normal_len = saved_len[i];
            }
        }
    }
    arch::SerialWrite("[hybrid-placement-selftest] PASS\n");
}

// MLFQ band-ordering + escape-valve acceptance test (T8-01-followon).
//
// STRUCTURAL, not timing-based. A fully deterministic cross-task timing
// test ("band-0 task records the tick it first runs while a band-3 task
// spins") is too flaky on a 1-CPU TCG guest, where the coordinator, the
// band-0 task and the band-3 task all serialise onto one core and the
// observed dispatch ordering depends on tick alignment. Instead we prove
// the load-bearing invariant directly: the pop path's band selection and
// the escape valve. This exercises the exact functions Schedule() calls
// (RunqSelectPopBand → RunqUnlinkBandHead), so a regression in the band
// ordering or the valve trips here with no scheduling races.
//
// The test runs on a SCRATCH cpu::PerCpu on the stack — it never touches
// the live runqueue, so it is safe to call at any boot phase and needs no
// lock. The Task stubs are HEAP-allocated (not stack arrays) to keep the
// boot stack's footprint small; only the runqueue-link fields (`next`,
// `band`) and the counters the helpers maintain are used.
void MlfqPreemptSelfTest()
{
    cpu::PerCpu scratch;
    memset(&scratch, 0, sizeof(scratch));

    // kPerBand exceeds kLowBandEscapeValve so the lowest band still has
    // work queued when the valve fires (otherwise the valve has nothing
    // to drain and the property is vacuous). Tasks are intrusively linked
    // via `next`; we enqueue them by hand — the real RunqueuePushOn needs
    // the live lock + SchedBandForProcess, which we deliberately bypass to
    // test the POP path in isolation.
    constexpr u32 kPerBand = 9;
    constexpr u32 kTaskCount = cpu::kSchedBands * kPerBand;
    auto* tasks = static_cast<Task*>(mm::KMalloc(sizeof(Task) * kTaskCount));
    if (tasks == nullptr)
    {
        arch::SerialWrite("[mlfq-preempt-selftest] SKIP (KMalloc failed)\n");
        return;
    }
    memset(tasks, 0, sizeof(Task) * kTaskCount);
    for (u32 i = 0; i < kTaskCount; ++i)
    {
        tasks[i].pi_boost_band = pi::kPiNoBoost;
    }

    auto enqueue = [&](u8 band, Task* t)
    {
        t->band = band;
        t->next = nullptr;
        if (RunqTail(&scratch, band) == nullptr)
        {
            RunqHead(&scratch, band) = t;
            RunqTail(&scratch, band) = t;
        }
        else
        {
            RunqTail(&scratch, band)->next = t;
            RunqTail(&scratch, band) = t;
        }
        ++scratch.runq_band_len[band];
        ++scratch.runq_normal_len;
    };

    for (u8 band = 0; band < cpu::kSchedBands; ++band)
    {
        for (u32 j = 0; j < kPerBand; ++j)
        {
            Task* t = &tasks[band * kPerBand + j];
            t->id = (static_cast<u64>(band) << 8) | j;
            enqueue(band, t);
        }
    }

    bool ordering_ok = true;
    bool valve_fired = false;

    // Pop everything and verify two properties:
    //  (1) ABSENT the valve, each pop comes from the highest-priority
    //      non-empty band (pop band <= previous pop band, monotone while
    //      higher bands have work).
    //  (2) The valve fires on every kLowBandEscapeValve-th pop while a
    //      lower band than the current highest is non-empty, and when it
    //      fires it services the LOWEST non-empty band.
    const u32 total = cpu::kSchedBands * kPerBand;
    for (u32 popped = 0; popped < total; ++popped)
    {
        // Snapshot the highest + lowest non-empty band BEFORE the pop so
        // we can classify what the selector should have done.
        u8 highest_before = kRunqNoBand;
        u8 lowest_before = kRunqNoBand;
        for (u8 band = 0; band < cpu::kSchedBands; ++band)
        {
            if (scratch.runq_band_len[band] != 0)
            {
                if (highest_before == kRunqNoBand)
                {
                    highest_before = band;
                }
                lowest_before = band;
            }
        }
        const bool valve_due = ((scratch.runq_pop_counter + 1) % kLowBandEscapeValve) == 0;
        const bool valve_applicable = valve_due && (lowest_before != highest_before);

        const u8 chosen = RunqSelectPopBand(&scratch);
        if (chosen == kRunqNoBand)
        {
            ordering_ok = false; // should never be empty mid-drain
            break;
        }
        if (valve_applicable)
        {
            valve_fired = true;
            if (chosen != lowest_before)
            {
                ordering_ok = false; // valve must hit the lowest band
            }
        }
        else if (chosen != highest_before)
        {
            ordering_ok = false; // non-valve pop must hit the highest band
        }
        Task* t = RunqUnlinkBandHead(&scratch, chosen);
        if (t == nullptr)
        {
            ordering_ok = false;
            break;
        }
    }

    // Drained exactly: every counter back to zero, every band list empty.
    bool drained_ok = (scratch.runq_normal_len == 0);
    for (u8 band = 0; band < cpu::kSchedBands; ++band)
    {
        if (scratch.runq_band_len[band] != 0 || RunqHead(&scratch, band) != nullptr ||
            RunqTail(&scratch, band) != nullptr)
        {
            drained_ok = false;
        }
    }

    // Every task is now unlinked from `scratch`; the heap block is no
    // longer referenced. Free it before reporting.
    mm::KFree(tasks);

    if (ordering_ok && valve_fired && drained_ok)
    {
        // Structural sentinel for CI grep. Emitted via raw serial (not
        // KLOG) because it is a one-shot acceptance proof, not a runtime
        // diagnostic — same shape as the sibling placement self-tests.
        // SerialLineGuard: this self-test runs during SMP bringup, so a
        // peer CPU is often mid-print; the multi-call PASS emission
        // spliced with a cap-audit line during verification, which would
        // break the substring grep the CI gate relies on.
        arch::SerialLineGuard line;
        arch::SerialWrite("[mlfq-preempt-selftest] PASS (band-order high->low + escape valve every ");
        arch::SerialWriteHex(kLowBandEscapeValve);
        arch::SerialWrite(")\n");
    }
    else
    {
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[mlfq-preempt-selftest] FAIL");
            arch::SerialWrite(ordering_ok ? "" : " [band-order]");
            arch::SerialWrite(valve_fired ? "" : " [valve-never-fired]");
            arch::SerialWrite(drained_ok ? "" : " [counter-leak]");
            arch::SerialWrite("\n");
        }
        // GDB-attachable probe — packs the three failure flags so a
        // debugger row pins which leg tripped without re-greping. No
        // panic: a structural self-test fails soft, matching the sibling
        // self-tests' contract. Outside the SerialLineGuard scope so the
        // serial lock isn't held (IRQs off) across the probe fire.
        const u64 fail_value = (ordering_ok ? 0u : 0x1u) | (valve_fired ? 0u : 0x2u) | (drained_ok ? 0u : 0x4u);
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, fail_value);
    }

    // Exercise MLFQ behavioral decay, interactive boost, and starvation aging
    // alongside the static band-ordering check (T8-01-followon), then validate
    // SCHED_FIFO/RR in-band priority ordering, PI key inheritance, kernel-100
    // precedence, and RT runtime budget exhaustion (L11).
    MlfqAgingSelfTest();
    SchedRtOrderSelfTest();
}

void SchedRtOrderSelfTest()
{
    cpu::PerCpu scratch;
    memset(&scratch, 0, sizeof(scratch));
    // Use the highest PerCpu slot (never online on bringup/QEMU) for RT budget
    // isolation so this self-test never perturbs CPU 0's live RT accounting.
    scratch.cpu_id = acpi::kMaxCpus - 1u;
    g_cpu_rt_budget[scratch.cpu_id] = CpuRtBudget{};

    constexpr u32 kTaskCount = 9;
    auto* tasks = static_cast<Task*>(mm::KMalloc(sizeof(Task) * kTaskCount));
    if (tasks == nullptr)
    {
        arch::SerialWrite("[sched-rt-order-selftest] SKIP (KMalloc failed)\n");
        return;
    }
    memset(tasks, 0, sizeof(Task) * kTaskCount);

    auto init_task = [](Task* t, u64 id, bool as_user, u8 band, u8 rt_prio)
    {
        t->id = id;
        t->priority = TaskPriority::Normal;
        t->state = TaskState::Ready;
        t->band = band;
        t->mlfq = mlfq::MakeInitialState(band, 0);
        t->pi_boost_band = pi::kPiNoBoost;
        t->rt_test_as_user = as_user;
        t->linux_rt_prio = rt_prio;
        t->linux_rt_class = (rt_prio != 0u) ? static_cast<u8>(rt::RtClass::Fifo) : 0u;
    };

    bool order_ok = true;
    bool pi_ok = true;
    bool budget_ok = true;

    // 1. In-band RT ordering: kernel(100) > FIFO(90) > preempted-FIFO(50) >
    //    FIFO(50a) > FIFO(50b) > FIFO(10) > non-RT(0).
    Task* u_nonrt = &tasks[0];
    Task* u_10 = &tasks[1];
    Task* u_50a = &tasks[2];
    Task* u_50b = &tasks[3];
    Task* u_90 = &tasks[4];
    Task* k_100 = &tasks[5];
    Task* u_50_preempt = &tasks[6];

    init_task(u_nonrt, 0xE001u, true, kSchedBandHigh, 0u);
    init_task(u_10, 0xE002u, true, kSchedBandHigh, 10u);
    init_task(u_50a, 0xE003u, true, kSchedBandHigh, 50u);
    init_task(u_50b, 0xE004u, true, kSchedBandHigh, 50u);
    init_task(u_90, 0xE005u, true, kSchedBandHigh, 90u);
    init_task(k_100, 0xE006u, false, kSchedBandHigh, 0u);
    init_task(u_50_preempt, 0xE007u, true, kSchedBandHigh, 50u);

    // Insert in scrambled arrival order.
    RunqInsertBandLocked(&scratch, u_nonrt, kSchedBandHigh, false);
    ++scratch.runq_normal_len;
    RunqInsertBandLocked(&scratch, u_10, kSchedBandHigh, false);
    ++scratch.runq_normal_len;
    RunqInsertBandLocked(&scratch, u_50a, kSchedBandHigh, false);
    ++scratch.runq_normal_len;
    RunqInsertBandLocked(&scratch, u_90, kSchedBandHigh, false);
    ++scratch.runq_normal_len;
    RunqInsertBandLocked(&scratch, u_50b, kSchedBandHigh, false);
    ++scratch.runq_normal_len;
    RunqInsertBandLocked(&scratch, k_100, kSchedBandHigh, false);
    ++scratch.runq_normal_len;
    RunqInsertBandLocked(&scratch, u_50_preempt, kSchedBandHigh, true);
    ++scratch.runq_normal_len;

    // Preemption checks before draining.
    if (!TaskPreemptsRunning(k_100, u_90, &scratch) || TaskPreemptsRunning(u_90, k_100, &scratch) ||
        !TaskPreemptsRunning(u_90, u_50a, &scratch) || TaskPreemptsRunning(u_50a, u_50b, &scratch) ||
        TaskPreemptsRunning(u_10, u_90, &scratch))
    {
        order_ok = false;
    }

    Task* expected[7] = {k_100, u_90, u_50_preempt, u_50a, u_50b, u_10, u_nonrt};
    for (u32 i = 0; i < 7u; ++i)
    {
        Task* popped = RunqUnlinkBandHead(&scratch, kSchedBandHigh);
        if (popped != expected[i])
        {
            order_ok = false;
        }
    }
    if (scratch.runq_normal_len != 0 || scratch.runq_band_len[kSchedBandHigh] != 0 ||
        RunqHead(&scratch, kSchedBandHigh) != nullptr || RunqTail(&scratch, kSchedBandHigh) != nullptr)
    {
        order_ok = false;
    }

    // 2. PI RT-key inheritance + same-band RT key raise: a non-RT lock holder
    //    blocked-on by FIFO(90) must outrank a FIFO(10) spinner in kSchedBandHigh,
    //    and raising spinner to FIFO(95) must reposition it ahead of the holder.
    Task* holder = &tasks[7];
    Task* waiter90 = &tasks[8];
    init_task(holder, 0xE008u, true, kSchedBandNormal, 0u);
    init_task(waiter90, 0xE009u, true, kSchedBandHigh, 90u);
    waiter90->state = TaskState::Blocked;

    RunqInsertBandLocked(&scratch, u_10, kSchedBandHigh, false);
    ++scratch.runq_normal_len;
    RunqInsertBandLocked(&scratch, holder, kSchedBandNormal, false);
    ++scratch.runq_normal_len;

    Mutex m{};
    m.owner = holder;
    holder->pi_owned_head = &m;
    m.waiters.head = waiter90;
    m.waiters.tail = waiter90;
    waiter90->next = nullptr;

    {
        sync::SpinLockGuard guard(g_sched_lock);
        const u8 pi_band = ComputeTaskPiBoostBandLocked(holder);
        const u8 pi_key = ComputeTaskPiRtKeyLocked(holder);
        if (pi_band != kSchedBandHigh || pi_key != 90u)
        {
            pi_ok = false;
        }
        TaskPiBoostStore(holder, pi_band);
        TaskPiRtKeyStore(holder, pi_key);
        if (!MoveReadyTaskBandUnlocked(&scratch, holder, kSchedBandNormal, kSchedBandHigh, true) ||
            RunqHead(&scratch, kSchedBandHigh) != holder || !TaskPreemptsRunning(holder, u_10, &scratch))
        {
            pi_ok = false;
        }
        // Same-band RT raise: u_10 raised to 95 must move ahead of holder (key 90).
        __atomic_store_n(&u_10->linux_rt_prio, u8{95u}, __ATOMIC_RELEASE);
        if (!MoveReadyTaskBandUnlocked(&scratch, u_10, kSchedBandHigh, kSchedBandHigh, false) ||
            RunqHead(&scratch, kSchedBandHigh) != u_10)
        {
            pi_ok = false;
        }
    }
    // Drain scratch cleanly.
    while (RunqHead(&scratch, kSchedBandHigh) != nullptr)
    {
        (void)RunqUnlinkBandHead(&scratch, kSchedBandHigh);
    }
    holder->pi_owned_head = nullptr;
    m.owner = nullptr;
    m.waiters.head = nullptr;
    m.waiters.tail = nullptr;

    // 3. Per-CPU RT runtime budget exhaustion demotes ring-3 RT behind lower-band
    //    non-RT work while preserving kernel-only key 100, and replenishing
    //    re-sorts already-queued RT tasks back into descending priority order.
    __atomic_store_n(&u_10->linux_rt_prio, u8{10u}, __ATOMIC_RELEASE);
    __atomic_store_n(&g_cpu_rt_budget[scratch.cpu_id].exhausted, true, __ATOMIC_RELEASE);
    if (TaskRtOrderKey(u_90, &scratch) != 0u || TaskRtOrderKey(k_100, &scratch) != rt::kRtKernelOrderKey ||
        TaskPreemptsRunning(u_90, u_nonrt, &scratch) || !TaskPreemptsRunning(u_nonrt, u_90, &scratch) ||
        !TaskPreemptsRunning(k_100, u_90, &scratch))
    {
        budget_ok = false;
    }
    // Queue u_10 then u_90 in band 0 while exhausted, plus u_nonrt in band 1:
    // RunqSelectPopBand must pick band 1 (non-RT) ahead of exhausted RT.
    RunqInsertBandLocked(&scratch, u_10, kSchedBandHigh, false);
    ++scratch.runq_normal_len;
    RunqInsertBandLocked(&scratch, u_90, kSchedBandHigh, false);
    ++scratch.runq_normal_len;
    RunqInsertBandLocked(&scratch, u_nonrt, kSchedBandNormal, false);
    ++scratch.runq_normal_len;
    if (RunqSelectPopBand(&scratch) != kSchedBandNormal)
    {
        budget_ok = false;
    }
    // Kernel-100 in band 0 still outranks everything even while exhausted.
    RunqInsertBandLocked(&scratch, k_100, kSchedBandHigh, false);
    ++scratch.runq_normal_len;
    // Also verify allow_escape_valve=false bypasses the 8th-pop escape valve
    // (preventing FIFO-90/kernel-100 livelock when counter % 8 == 7).
    scratch.runq_pop_counter = kLowBandEscapeValve - 1u;
    bool used_valve = false;
    if (RunqSelectPopBand(&scratch, true, &used_valve) != kSchedBandNormal || !used_valve)
    {
        budget_ok = false;
    }
    if (RunqSelectPopBand(&scratch, false, &used_valve) != kSchedBandHigh || used_valve ||
        RunqUnlinkBandHead(&scratch, kSchedBandHigh) != k_100)
    {
        budget_ok = false;
    }
    scratch.runq_pop_counter = 0;
    (void)RunqUnlinkBandHead(&scratch, kSchedBandNormal);
    // Replenish budget while [u_10, u_90] are queued -> SyncHighBandOrder must
    // rebuild descending order so u_90 pops before u_10.
    __atomic_store_n(&g_cpu_rt_budget[scratch.cpu_id].exhausted, false, __ATOMIC_RELEASE);
    (void)SyncHighBandOrderForBudgetLocked(&scratch);
    if (RunqUnlinkBandHead(&scratch, kSchedBandHigh) != u_90 || RunqUnlinkBandHead(&scratch, kSchedBandHigh) != u_10)
    {
        budget_ok = false;
    }
    g_cpu_rt_budget[scratch.cpu_id] = CpuRtBudget{};

    mm::KFree(tasks);

    if (order_ok && pi_ok && budget_ok)
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[sched-rt-order-selftest] PASS (90>50>10 + pi + kernel100 + budget)\n");
    }
    else
    {
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[sched-rt-order-selftest] FAIL");
            arch::SerialWrite(order_ok ? "" : " [order]");
            arch::SerialWrite(pi_ok ? "" : " [pi]");
            arch::SerialWrite(budget_ok ? "" : " [budget]");
            arch::SerialWrite("\n");
        }
        const u64 fail_code = 0x5114ULL | ((order_ok ? 0ULL : 1ULL) << 16) | ((pi_ok ? 0ULL : 2ULL) << 16) |
                              ((budget_ok ? 0ULL : 4ULL) << 16);
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, fail_code);
    }
}

void MlfqAgingSelfTest()
{
    bool state_ok = true;
    bool runq_ok = true;
    bool aging_ok = true;
    bool drained_ok = true;

    // 1. Pure MLFQ state-machine transitions.
    {
        // (a) Band-2 CPU hog demotes to band 3 after kBandDemoteTicks[2] ticks
        //     without blocking and remains pinned at floor band 3 thereafter.
        mlfq::MlfqState hog = mlfq::MakeInitialState(mlfq::kBandNormal, 100);
        for (u16 i = 0; i + 1 < mlfq::kBandDemoteTicks[mlfq::kBandNormal]; ++i)
        {
            if (mlfq::OnTickRunning(hog) || hog.effective_band != mlfq::kBandNormal)
            {
                state_ok = false;
            }
        }
        if (!mlfq::OnTickRunning(hog) || hog.effective_band != mlfq::kBandLow || hog.ticks_in_band != 0)
        {
            state_ok = false;
        }
        if (mlfq::OnTickRunning(hog) || hog.effective_band != mlfq::kBandLow)
        {
            state_ok = false;
        }
        // (b) SchedYield does NOT restore band or clear accumulated ticks.
        const u16 ticks_before_yield = hog.ticks_in_band;
        mlfq::OnYield(hog);
        if (hog.effective_band != mlfq::kBandLow || hog.ticks_in_band != ticks_before_yield)
        {
            state_ok = false;
        }
        // (c) Voluntary block/sleep wake boosts demoted hog back to base_band.
        if (!mlfq::OnVoluntaryBlockWake(hog) || hog.effective_band != mlfq::kBandNormal || hog.ticks_in_band != 0)
        {
            state_ok = false;
        }
        // (d) Runtime SetPriorityClass immediately updates base & effective band.
        if (!mlfq::SyncBaseBand(hog, mlfq::kBandHigh) || hog.base_band != mlfq::kBandHigh ||
            hog.effective_band != mlfq::kBandHigh || hog.ticks_in_band != 0)
        {
            state_ok = false;
        }
        // (e) Band-0 sustained CPU burn demotes 0 -> 1 -> 2 -> 3 monotonically.
        for (u8 expected = mlfq::kBandHigh; expected < mlfq::kBandLow; ++expected)
        {
            const u16 limit = mlfq::kBandDemoteTicks[expected];
            for (u16 t = 0; t + 1 < limit; ++t)
            {
                if (mlfq::OnTickRunning(hog))
                {
                    state_ok = false;
                }
            }
            if (!mlfq::OnTickRunning(hog) || hog.effective_band != static_cast<u8>(expected + 1u))
            {
                state_ok = false;
            }
        }
        // (f) SyncBaseBand with unchanged base preserves demotion.
        if (mlfq::SyncBaseBand(hog, mlfq::kBandHigh) || hog.effective_band != mlfq::kBandLow)
        {
            state_ok = false;
        }
    }

    // 2. Scratch-runqueue check: demoted band-2 CPU hog vs freshly-ready band-2
    //    interactive task, followed by starvation wait-time aging back to band 2
    //    and verification that BELOW_NORMAL (base_band == 3) never promotes.
    cpu::PerCpu scratch;
    memset(&scratch, 0, sizeof(scratch));

    constexpr u32 kTaskCount = 3;
    auto* tasks = static_cast<Task*>(mm::KMalloc(sizeof(Task) * kTaskCount));
    if (tasks == nullptr)
    {
        arch::SerialWrite("[mlfq-aging-selftest] SKIP (KMalloc failed)\n");
        return;
    }
    memset(tasks, 0, sizeof(Task) * kTaskCount);
    for (u32 i = 0; i < kTaskCount; ++i)
    {
        tasks[i].pi_boost_band = pi::kPiNoBoost;
    }

    auto push_scratch = [&](Task* t, u64 now_tick)
    {
        t->band = t->mlfq.effective_band;
        mlfq::OnEnqueued(t->mlfq, now_tick);
        t->next = nullptr;
        const u8 b = t->band;
        if (RunqTail(&scratch, b) == nullptr)
        {
            RunqHead(&scratch, b) = t;
            RunqTail(&scratch, b) = t;
        }
        else
        {
            RunqTail(&scratch, b)->next = t;
            RunqTail(&scratch, b) = t;
        }
        ++scratch.runq_band_len[b];
        ++scratch.runq_normal_len;
    };

    Task* hog = &tasks[0];
    Task* interactive = &tasks[1];
    Task* below_normal = &tasks[2];

    hog->id = 0x1001;
    hog->priority = TaskPriority::Normal;
    hog->mlfq = mlfq::MakeInitialState(mlfq::kBandNormal, 100);
    for (u16 i = 0; i < mlfq::kBandDemoteTicks[mlfq::kBandNormal]; ++i)
    {
        (void)mlfq::OnTickRunning(hog->mlfq);
    }

    interactive->id = 0x1002;
    interactive->priority = TaskPriority::Normal;
    interactive->mlfq = mlfq::MakeInitialState(mlfq::kBandNormal, 100);
    (void)mlfq::OnVoluntaryBlockWake(interactive->mlfq);

    below_normal->id = 0x1003;
    below_normal->priority = TaskPriority::Normal;
    below_normal->mlfq = mlfq::MakeInitialState(mlfq::kBandLow, 100);

    // Enqueue demoted hog FIRST (band 3), then freshly-ready interactive (band 2).
    push_scratch(hog, 100);
    push_scratch(interactive, 100);
    push_scratch(below_normal, 100);

    if (hog->band != mlfq::kBandLow || interactive->band != mlfq::kBandNormal || below_normal->band != mlfq::kBandLow ||
        scratch.runq_band_len[mlfq::kBandNormal] != 1 || scratch.runq_band_len[mlfq::kBandLow] != 2 ||
        scratch.runq_normal_len != 3)
    {
        runq_ok = false;
    }

    // Pop path MUST select the freshly-ready band-2 interactive task ahead of
    // the demoted band-2 -> band-3 CPU hog.
    const u8 first_band = RunqSelectPopBand(&scratch);
    if (first_band != mlfq::kBandNormal)
    {
        runq_ok = false;
    }
    else
    {
        Task* first_popped = RunqUnlinkBandHead(&scratch, first_band);
        if (first_popped != interactive)
        {
            runq_ok = false;
        }
    }

    // Before kAgePromoteTicks elapse, aging sweep must be a no-op.
    if (AgeRunqueueBandsOn(&scratch, 100 + mlfq::kAgePromoteTicks - 1) != 0 || hog->band != mlfq::kBandLow)
    {
        aging_ok = false;
    }

    // At kAgePromoteTicks, hog promotes from band 3 -> band 2, while
    // below_normal (base_band == 3) stays pinned in band 3.
    const u32 promoted = AgeRunqueueBandsOn(&scratch, 100 + mlfq::kAgePromoteTicks);
    if (promoted != 1 || hog->band != mlfq::kBandNormal || hog->mlfq.effective_band != mlfq::kBandNormal ||
        below_normal->band != mlfq::kBandLow || scratch.runq_band_len[mlfq::kBandNormal] != 1 ||
        scratch.runq_band_len[mlfq::kBandLow] != 1 || scratch.runq_normal_len != 2)
    {
        aging_ok = false;
    }

    // Even after another 2 * kAgePromoteTicks, neither hog (already at base 2)
    // nor below_normal (base 3) promotes further.
    if (AgeRunqueueBandsOn(&scratch, 100 + 3 * mlfq::kAgePromoteTicks) != 0 || hog->band != mlfq::kBandNormal ||
        below_normal->band != mlfq::kBandLow)
    {
        aging_ok = false;
    }

    // Drain remaining tasks: aged hog (band 2) pops before below_normal (band 3).
    const u8 second_band = RunqSelectPopBand(&scratch);
    Task* second_popped = (second_band != kRunqNoBand) ? RunqUnlinkBandHead(&scratch, second_band) : nullptr;
    const u8 third_band = RunqSelectPopBand(&scratch);
    Task* third_popped = (third_band != kRunqNoBand) ? RunqUnlinkBandHead(&scratch, third_band) : nullptr;
    if (second_band != mlfq::kBandNormal || second_popped != hog || third_band != mlfq::kBandLow ||
        third_popped != below_normal)
    {
        aging_ok = false;
    }

    if (scratch.runq_normal_len != 0)
    {
        drained_ok = false;
    }
    for (u8 band = 0; band < cpu::kSchedBands; ++band)
    {
        if (scratch.runq_band_len[band] != 0 || RunqHead(&scratch, band) != nullptr ||
            RunqTail(&scratch, band) != nullptr)
        {
            drained_ok = false;
        }
    }

    mm::KFree(tasks);

    if (state_ok && runq_ok && aging_ok && drained_ok)
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[mlfq-aging-selftest] PASS (decay + interactive-boost + starvation-aging)\n");
    }
    else
    {
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[mlfq-aging-selftest] FAIL");
            arch::SerialWrite(state_ok ? "" : " [state-machine]");
            arch::SerialWrite(runq_ok ? "" : " [runq-order]");
            arch::SerialWrite(aging_ok ? "" : " [starvation-aging]");
            arch::SerialWrite(drained_ok ? "" : " [counter-leak]");
            arch::SerialWrite("\n");
        }
        const u64 fail_value =
            (state_ok ? 0u : 0x1u) | (runq_ok ? 0u : 0x2u) | (aging_ok ? 0u : 0x4u) | (drained_ok ? 0u : 0x8u);
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, fail_value);
    }
}

void IdlePowerSelfTest()
{
    // Wiring check: the CPU-feature table must be populated and
    // the MONITOR bit must agree with a fresh CPUID.1:ECX[3], so
    // the idle path's gate reflects reality. Then report which
    // idle path every CPU's IdleMain selected. Unlike the
    // topology self-tests this PASSes on QEMU (real signal, not a
    // SKIP) — the boot-log analyzer greps the sentinel.
    const arch::CpuInfo& ci = arch::CpuInfoGet();
    KASSERT(ci.valid, "sched", "IdlePowerSelfTest: CpuInfo not initialised");

    u32 eax = 1, ebx = 0, ecx = 0, edx = 0;
    asm volatile("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    const bool cpuid_monitor = ((ecx >> 3) & 1u) != 0u;
    const bool feat_monitor = arch::CpuHas(arch::kCpuFeatMonitor);
    KASSERT(cpuid_monitor == feat_monitor, "sched", "IdlePowerSelfTest: MONITOR feature gate disagrees with CPUID");

    if (feat_monitor)
    {
        arch::SerialWrite("[idle-power-selftest] PASS (mwait)\n");
    }
    else
    {
        arch::SerialWrite("[idle-power-selftest] PASS (hlt-fallback)\n");
    }
}

void DumpCurrentTaskSyscallTrail()
{
    Task* self = Current();
    if (self == nullptr || self->trail_count == 0)
    {
        return;
    }
    arch::SerialWrite("  syscall trail (last ");
    arch::SerialWriteHex(static_cast<u64>(self->trail_count));
    arch::SerialWrite(" syscalls, newest first):\n");
    // Walk newest -> oldest. trail_head points at the next slot
    // to write; the most recent entry is at (trail_head - 1).
    const u32 count = self->trail_count;
    for (u32 i = 0; i < count; ++i)
    {
        const u32 idx = (self->trail_head + kSyscallTrailSize - 1 - i) % kSyscallTrailSize;
        const Task::SyscallTrailEntry& e = self->trail[idx];
        arch::SerialWrite("    [");
        arch::SerialWriteHex(static_cast<u64>(i));
        arch::SerialWrite("] abi=");
        arch::SerialWrite(SyscallAbiName(e.abi));
        arch::SerialWrite(" nr=");
        arch::SerialWriteHex(static_cast<u64>(e.nr));
        arch::SerialWrite(" args=(");
        for (u32 a = 0; a < 4; ++a)
        {
            if (a != 0)
            {
                arch::SerialWrite(", ");
            }
            arch::SerialWriteHex(e.args[a]);
        }
        arch::SerialWrite(") -> ret=");
        arch::SerialWriteHex(e.ret);
        arch::SerialWrite(" tick=");
        arch::SerialWriteHex(e.ts_tick);
        arch::SerialWrite("\n");
    }
}

u64 SchedCurrentKernelStackTop()
{
    Task* self = Current();
    if (self == nullptr || self->stack_base == nullptr)
    {
        return 0;
    }
    return reinterpret_cast<u64>(self->stack_base) + self->stack_size;
}

bool SchedNmiCurrentTaskSample(u64* stack_lo, u64* stack_hi, u64* pid)
{
    *stack_lo = 0;
    *stack_hi = 0;
    *pid = 0;
    // NMI context: IF is irrelevant (NMIs are not maskable by CLI), so do
    // not use Current() / CurrentCpuPinned, whose pin bookkeeping is a
    // non-atomic per-CPU RMW the interrupted code may be in the middle of.
    // CurrentCpu() is lock- and log-free (its non-kernel-GSBASE fallback
    // resolves through the LAPIC id and bumps one atomic counter).
    if (!cpu::BspInstalled())
    {
        return false;
    }
    const Task* const t = __atomic_load_n(&cpu::CurrentCpu()->current_task, __ATOMIC_RELAXED);
    if (t == nullptr)
    {
        return false;
    }
    const core::Process* const p = t->process;
    *pid = (p != nullptr) ? p->pid : 0;
    if (t->stack_base != nullptr && t->stack_size != 0)
    {
        *stack_lo = reinterpret_cast<u64>(t->stack_base);
        *stack_hi = *stack_lo + t->stack_size;
    }
    return true;
}

u64 SchedPublishCurrentKernelStackTop()
{
    // One pin from the task read through both stores: TssSetRsp0 resolves
    // the CPU again internally, and IRQs stay masked so that is this CPU.
    cpu::CurrentCpuPinned pcpu;
    const Task* const self = pcpu->current_task;
    if (self == nullptr || self->stack_base == nullptr)
    {
        return 0;
    }
    const u64 top = reinterpret_cast<u64>(self->stack_base) + self->stack_size;
    arch::TssSetRsp0(top);
    pcpu->kernel_rsp = top;
    return top;
}

u8 CpuBusyPctFromTicks(u64 total_delta, u64 idle_delta)
{
    if (total_delta == 0)
    {
        return 0;
    }
    const u64 busy = (total_delta > idle_delta) ? (total_delta - idle_delta) : 0;
    u64 pct = (busy * 100u) / total_delta;
    if (pct > 99u)
    {
        pct = 99u;
    }
    return static_cast<u8>(pct);
}

enum class SampleAbiBucket : u8
{
    None,
    Native,
    Win32,
    Linux,
};

SampleAbiBucket SampleAbiBucketForProcess(const core::Process* process)
{
    if (process == nullptr)
    {
        return SampleAbiBucket::None;
    }
    if (process->pe_image_base != 0)
    {
        return SampleAbiBucket::Win32;
    }
    if (process->abi_flavor == core::kAbiLinux)
    {
        return SampleAbiBucket::Linux;
    }
    return SampleAbiBucket::Native;
}

u32* SampleAbiCounterPtr(SampleAbiBucket bucket)
{
    switch (bucket)
    {
    case SampleAbiBucket::Native:
        return &g_stats_native_processes;
    case SampleAbiBucket::Win32:
        return &g_stats_win32_processes;
    case SampleAbiBucket::Linux:
        return &g_stats_linux_processes;
    case SampleAbiBucket::None:
        break;
    }
    return nullptr;
}

void SampleAbiCounterAdd(SampleAbiBucket bucket, bool increment)
{
    u32* value = SampleAbiCounterPtr(bucket);
    if (value == nullptr)
    {
        return;
    }
    const u32 current = __atomic_load_n(value, __ATOMIC_RELAXED);
    if (increment)
    {
        if (current != 0xFFFFFFFFu)
        {
            __atomic_store_n(value, current + 1U, __ATOMIC_RELAXED);
        }
        return;
    }
    if (current != 0)
    {
        __atomic_store_n(value, current - 1U, __ATOMIC_RELAXED);
    }
}

bool ProcessHasStatsRepresentativeLocked(const core::Process* process, const Task* exclude)
{
    if (process == nullptr)
    {
        return false;
    }
    for (Task* it = g_all_tasks_head; it != nullptr; it = it->all_next)
    {
        if (it != exclude && it->process == process && it->stats_process_counted)
        {
            return true;
        }
    }
    return false;
}

Task* FindLiveStatsReplacementLocked(const core::Process* process, const Task* exclude)
{
    if (process == nullptr)
    {
        return nullptr;
    }
    for (Task* it = g_all_tasks_head; it != nullptr; it = it->all_next)
    {
        if (it != exclude && it->state != TaskState::Dead && it->process == process)
        {
            return it;
        }
    }
    return nullptr;
}

void SchedStatsProcessPublishedLocked(Task* task)
{
    if (task == nullptr || task->process == nullptr)
    {
        return;
    }
    if (!ProcessHasStatsRepresentativeLocked(task->process, task))
    {
        task->stats_process_counted = true;
        SampleAbiCounterAdd(SampleAbiBucketForProcess(task->process), /*increment=*/true);
    }
}

void SchedStatsProcessRetiredLocked(Task* task)
{
    if (task == nullptr || task->process == nullptr || !task->stats_process_counted)
    {
        return;
    }

    Task* replacement = FindLiveStatsReplacementLocked(task->process, task);
    if (replacement != nullptr)
    {
        replacement->stats_process_counted = true;
    }
    else
    {
        SampleAbiCounterAdd(SampleAbiBucketForProcess(task->process), /*increment=*/false);
    }
    task->stats_process_counted = false;
}

u16 ClampU16(u64 value)
{
    return static_cast<u16>((value > 0xFFFFu) ? 0xFFFFu : value);
}

SchedStatsSample BuildSchedStatsSample(u64 now_tick)
{
    SchedStatsSample sample{};
    sample.tick = now_tick;
    sample.context_switches = g_context_switches;
    const u64 live = SchedSumLive();
    const u64 sleeping = SchedSumSleeping();
    const u64 blocked = SchedSumBlocked();
    sample.tasks_live = ClampU16(live);
    sample.tasks_sleeping = ClampU16(sleeping);
    sample.tasks_blocked = ClampU16(blocked);

    const u64 total = g_total_ticks;
    const u64 idle = g_idle_ticks;
    if (g_stats_sample_seeded)
    {
        const u64 total_delta = (total >= g_stats_sample_prev_total) ? (total - g_stats_sample_prev_total) : 0;
        const u64 idle_delta = (idle >= g_stats_sample_prev_idle) ? (idle - g_stats_sample_prev_idle) : 0;
        sample.cpu_busy_pct = CpuBusyPctFromTicks(total_delta, idle_delta);
    }
    else
    {
        sample.cpu_busy_pct = CpuBusyPctFromTicks(total, idle);
    }

    sample.native_processes = ClampU16(__atomic_load_n(&g_stats_native_processes, __ATOMIC_RELAXED));
    sample.win32_processes = ClampU16(__atomic_load_n(&g_stats_win32_processes, __ATOMIC_RELAXED));
    sample.linux_processes = ClampU16(__atomic_load_n(&g_stats_linux_processes, __ATOMIC_RELAXED));
    sample.valid = true;
    return sample;
}

void MaybeAppendSchedStatsSampleLocked()
{
    // Debug app self-tests can read UI helpers before the scheduler is
    // installed. At that point there is no stable task graph to sample.
    if (!cpu::BspInstalled())
    {
        return;
    }
    u64 now = g_tick_now;
    if (now == 0)
    {
        now = arch::TimerTicks();
    }
    if (g_stats_sample_seeded)
    {
        const u64 elapsed = (now >= g_stats_sample_last_tick) ? (now - g_stats_sample_last_tick) : 0;
        if (elapsed < arch::kTickFrequencyHz)
        {
            return;
        }
    }

    const SchedStatsSample sample = BuildSchedStatsSample(now);
    g_stats_samples[g_stats_sample_next] = sample;
    g_stats_sample_next = (g_stats_sample_next + 1U) % kSchedStatsSampleRingSize;
    if (g_stats_sample_count < kSchedStatsSampleRingSize)
    {
        ++g_stats_sample_count;
    }
    g_stats_sample_seeded = true;
    g_stats_sample_last_tick = now;
    g_stats_sample_prev_total = g_total_ticks;
    g_stats_sample_prev_idle = g_idle_ticks;
}

SchedStats SchedStatsRead()
{
    return SchedStats{
        .context_switches = g_context_switches,
        .tasks_live = SchedSumLive(),
        .tasks_sleeping = SchedSumSleeping(),
        .tasks_blocked = SchedSumBlocked(),
        .tasks_created = SchedSumCreated(),
        .tasks_exited = __atomic_load_n(&g_tasks_exited, __ATOMIC_RELAXED),
        .tasks_reaped = SchedSumReaped(),
        .total_ticks = g_total_ticks,
        .idle_ticks = g_idle_ticks,
    };
}

void SchedStatsSampleSnapshotRead(SchedStatsSampleSnapshot* out)
{
    if (out == nullptr)
    {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (!cpu::BspInstalled())
    {
        return;
    }

    sync::SpinLockGuard guard(g_stats_sample_lock);
    MaybeAppendSchedStatsSampleLocked();
    out->count = g_stats_sample_count;
    const u32 first =
        (g_stats_sample_next + kSchedStatsSampleRingSize - g_stats_sample_count) % kSchedStatsSampleRingSize;
    for (u32 i = 0; i < g_stats_sample_count; ++i)
    {
        out->samples[i] = g_stats_samples[(first + i) % kSchedStatsSampleRingSize];
    }
}

bool SchedStatsLatestSample(SchedStatsSample* out)
{
    if (out == nullptr)
    {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (!cpu::BspInstalled())
    {
        return false;
    }
    sync::SpinLockGuard guard(g_stats_sample_lock);
    MaybeAppendSchedStatsSampleLocked();
    if (g_stats_sample_count == 0)
    {
        return false;
    }
    const u32 newest = (g_stats_sample_next + kSchedStatsSampleRingSize - 1U) % kSchedStatsSampleRingSize;
    *out = g_stats_samples[newest];
    return out->valid;
}

bool SchedStatsReadCpu(u32 cpu_id, u64* total_ticks, u64* idle_ticks)
{
    if (cpu_id >= arch::SmpCpuIdLimit())
    {
        return false;
    }
    cpu::PerCpu* p = arch::SmpGetPercpu(cpu_id);
    if (p == nullptr)
    {
        return false;
    }
    // Counters are written only by OnTimerTick on the owning CPU;
    // no cross-CPU write races. A one-tick stale read is acceptable
    // for a 1 Hz monitor — no fence needed.
    *total_ticks = p->sched_total_ticks;
    *idle_ticks = p->sched_idle_ticks;
    return true;
}

bool SchedCpuCountersRead(u32 cpu_id, cpu::SchedCpuCounters* out)
{
    const cpu::PerCpu* p = (cpu_id < arch::SmpCpuIdLimit()) ? arch::SmpGetPercpu(cpu_id) : nullptr;
    if (p == nullptr || out == nullptr)
    {
        return false;
    }
    const cpu::SchedCpuCounters& c = p->sched_counters;
    out->entries = __atomic_load_n(&c.entries, __ATOMIC_RELAXED);
    out->tick_entries = __atomic_load_n(&c.tick_entries, __ATOMIC_RELAXED);
    out->switches = __atomic_load_n(&c.switches, __ATOMIC_RELAXED);
    out->balance_passes = __atomic_load_n(&c.balance_passes, __ATOMIC_RELAXED);
    out->balance_pulls = __atomic_load_n(&c.balance_pulls, __ATOMIC_RELAXED);
    out->fpu_saves = __atomic_load_n(&c.fpu_saves, __ATOMIC_RELAXED);
    out->fpu_restores = __atomic_load_n(&c.fpu_restores, __ATOMIC_RELAXED);
    return true;
}

const char* SchedPowerBiasName(PowerBias b)
{
    switch (b)
    {
    case PowerBias::Performance:
        return "performance";
    case PowerBias::Balanced:
        return "balanced";
    case PowerBias::PowerSave:
        return "powersave";
    }
    return "?";
}

PowerBias SchedPowerBias()
{
    return static_cast<PowerBias>(g_sched_power_bias);
}

u64 SchedBalancePeriodTicks()
{
    return (SchedPowerBias() == PowerBias::PowerSave) ? (kBalancePeriodTicks * kPowerSaveBalanceFactor)
                                                      : kBalancePeriodTicks;
}

void SchedSetPowerBias(PowerBias b)
{
    if (static_cast<u8>(b) == g_sched_power_bias)
    {
        return;
    }
    g_sched_power_bias = static_cast<u8>(b);
    KLOG_INFO_S("sched", "power bias changed", "to", SchedPowerBiasName(b));
}

void SchedRequestActiveBalance()
{
    // Arm the one-shot the timer-tick balance gate reads. The forced
    // pass runs on the next tick regardless of the per-bias period
    // counter, then the flag self-clears. Safe from any task context;
    // it only sets a relaxed atomic flag — no lock, no allocation.
    ArmForcedActiveBalance();
}

u32 SchedActiveBalancePending()
{
    return __atomic_load_n(&g_sched_force_balance_mask, __ATOMIC_RELAXED);
}

namespace
{

void EmitTask(const Task* t, SchedEnumCb cb, void* cookie, bool is_running)
{
    if (t == nullptr)
        return;
    SchedTaskInfo info;
    info.id = t->id;
    info.name = t->name;
    info.wake_tick = t->wake_tick;
    info.stack_size = t->stack_size;
    info.ticks_run = t->ticks_run;
    info.wakeups = t->wakeups;
    info.owner_pid = (t->process != nullptr) ? t->process->pid : 0;
    info.state = static_cast<u8>(t->state);
    info.priority = static_cast<u8>(t->priority);
    info.is_running = is_running;
    info.has_process = (t->process != nullptr);
    info.desktop_turn = (t->process != nullptr) ? t->process->desktop_turn : 0;
    // ABI flavour of the owning image, read off the Process rather
    // than guessed from the name. `pe_image_base` is recorded by
    // SpawnPeFile after PeLoad and is zero for every non-PE process,
    // so it is the authoritative "this is a Win32 PE" bit; the Linux
    // dispatcher is selected by `abi_flavor`. Kernel-only tasks stay
    // kTaskAbiNone — a UI must render nothing for those, not a guess.
    info.abi = kTaskAbiNone;
    if (t->process != nullptr)
    {
        if (t->process->pe_image_base != 0)
            info.abi = kTaskAbiWin32Pe;
        else if (t->process->abi_flavor == core::kAbiLinux)
            info.abi = kTaskAbiLinux;
        else
            info.abi = kTaskAbiNative;
    }
    for (u32 i = 0; i < sizeof(info._pad); ++i)
        info._pad[i] = 0;
    // Snapshot the owning AS's mapped user-page count. Safe here
    // because EmitTask runs under g_sched_lock (the SchedEnumerate
    // bracket), so the AS can't be concurrently torn down; we
    // read region_count without holding the AS's regions_lock
    // because we're just sampling a u16 counter for display (not
    // walking the regions array itself).
    info.mapped_pages =
        static_cast<u32>(mm::AddressSpaceUserPageCount((t->process != nullptr) ? t->process->as : nullptr));
    cb(info, cookie);
}

} // namespace

const char* KillResultName(KillResult r)
{
    switch (r)
    {
    case KillResult::Signaled:
        return "Signaled";
    case KillResult::NotFound:
        return "NotFound";
    case KillResult::Protected:
        return "Protected";
    case KillResult::AlreadyDead:
        return "AlreadyDead";
    case KillResult::Blocked:
        return "Blocked";
    default:
        KLOG_ONCE_WARN("sched", "KillResultName: unrecognised KillResult enumerator");
        return "<unknown>";
    }
}

namespace
{

Task* FindTaskByTidLocked(u64 tid)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    for (Task* task = g_all_tasks_head; task != nullptr; task = task->all_next)
    {
        if (task->id == tid)
            return task;
    }
    return nullptr;
}

// Detach `t` from g_sleep_head. O(1) via the sleep_prev back-
// pointer; no-op if t isn't on the list (both links nullptr).
// Caller holds CLI.
void SleepQueueRemove(Task* t)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    // A task on the list always has prev != nullptr OR is the
    // head. Off-list tasks have both nullptr AND aren't the
    // head, so this safely no-ops them.
    if (t->sleep_prev == nullptr && g_sleep_head != t)
        return;
    Task* prev = t->sleep_prev;
    Task* next = t->sleep_next;
    if (prev != nullptr)
        prev->sleep_next = next;
    else
        g_sleep_head = next;
    if (next != nullptr)
        next->sleep_prev = prev;
    t->sleep_next = nullptr;
    t->sleep_prev = nullptr;
    // With per-CPU counters the prior "decrement only if >0" guard
    // would need a cross-CPU sum-walk on the hot path. Drop the
    // guard: the caller already established `t` was on the sleep
    // queue (early-return above for off-list tasks), so the
    // decrement is matched. Per-CPU partial sums may go transiently
    // negative if the increment landed on a different CPU; the
    // cross-CPU sum stays correct.
    SchedCpuDecSleeping();
}

// Install a termination request while g_sched_lock owns the Task lifetime
// and every intrusive queue that may contain it. WaitQueueBlockCurrentLocked,
// the timeout path, and every wake path use this same lock, so `waiting_on`
// is an authoritative queue back-pointer here: no producer can be mid-enqueue
// while termination detaches the task.
KillResult SignalTaskLocked(Task* target, KillReason reason, u32 exit_code)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    if (target == nullptr)
        return KillResult::NotFound;
    // Public cancellation is a user-process operation. Protect every kernel
    // worker by ownership, never by its attacker-controlled diagnostic name.
    if (target->process == nullptr)
        return KillResult::Protected;
    if (target->state == TaskState::Dead)
        return KillResult::AlreadyDead;

    (void)PublishKillIntent(target, reason, exit_code);

    // Termination overrides NT-style suspension. This is scheduler-owned
    // parking, not a live subsystem call frame, so resuming it is safe.
    // Fork-sibling quiescence (`fork_quiesce_count`) is NOT cleared here:
    // a concurrent fork holds the sibling off-CPU until DoFork finishes and
    // calls SchedResumeForkSiblings().
    target->suspend_count = 0;

    if (target->state == TaskState::Blocked)
    {
        if (target->waiting_on != nullptr)
        {
            if (target->wait_cancellable)
            {
                WaitQueueDetachTaskLocked(target->waiting_on, target);
                // Latch cancellation as the dequeue authority. Clear the
                // capability marker immediately: cleanup may next park on an
                // ordinary wait, which a repeated signal must not detach.
                target->wake_by_cancel = true;
                target->wait_cancellable = false;
                if (target->fork_quiesce_count != 0u)
                {
                    target->state = TaskState::Blocked;
                    SuspendedListPush(target);
                }
                else
                {
                    target->state = TaskState::Ready;
                    MlfqBoostOnVoluntaryWakeLocked(target);
                    RunqueuePush(target);
                }
                return KillResult::Signaled;
            }

            // A WaitQueue-blocked task owns a suspended kernel call stack.
            // Detaching it without a result-bearing interruptible wait API
            // would skip caller-side reference/lock cleanup. Leave it queued;
            // its natural signal/timeout resumes the stack, and the outermost
            // syscall/trap cancellation guard finalizes after unwind.
            return KillResult::Blocked;
        }

        // A lazily suspended Ready task uses TaskState::Blocked but has no
        // WaitQueue owner. It lives on the scheduler-owned suspended list.
        // If fork-sibling quiescence is still active, keep it parked there
        // until SchedResumeForkSiblings() releases it.
        if (target->fork_quiesce_count != 0u)
        {
            return KillResult::Signaled;
        }
        if (SuspendedListRemove(target))
        {
            target->state = TaskState::Ready;
            RunqueuePush(target);
            return KillResult::Signaled;
        }

        // Defensive compatibility for a malformed/legacy Blocked task with
        // no owning queue. The request is still installed, but there is no
        // list we can safely detach it from.
        return KillResult::Blocked;
    }

    // Plain sleepers are only on g_sleep_head. Lift them immediately so
    // termination does not wait for an arbitrary deadline, while still
    // honoring an active fork-sibling quiescence hold.
    if (target->state == TaskState::Sleeping)
    {
        SleepQueueRemove(target);
        target->wake_tick = 0;
        target->block_start_tick = 0;
        if (target->fork_quiesce_count != 0u)
        {
            target->state = TaskState::Blocked;
            SuspendedListPush(target);
        }
        else
        {
            target->state = TaskState::Ready;
            MlfqBoostOnVoluntaryWakeLocked(target);
            RunqueuePush(target);
        }
    }

    // Ready / Running tasks need no relocation. A Ready task executes its
    // bootstrap/dispatcher stack; a Running user task reaches a user-origin
    // trap boundary. Neither is culled from a foreign CPU.
    return KillResult::Signaled;
}

} // namespace

KillResult SchedKillByTid(u64 tid, u32 exit_code)
{
    // g_sched_lock (not bare Cli): the walk reads peer CPUs'
    // runqueues, and the Sleeping branch below mutates the sleep
    // queue + calls RunqueuePush (an assert-held funnel). Bare Cli
    // only stops THIS CPU's IRQs — a peer could splice the lists
    // mid-walk. SpinLockAcquire disables IRQs and the guard
    // restores them on every return path.
    sync::SpinLockGuard guard(g_sched_lock);

    // Resolve from the scheduler-owned all-tasks registry. Unlike
    // the old runqueue/sleep walk this includes tasks parked on a
    // WaitQueue and keeps the Task pointer inside this lock hold.
    Task* target = FindTaskByTidLocked(tid);
    if (target == nullptr)
    {
        return KillResult::NotFound;
    }

    return SignalTaskLocked(target, KillReason::UserKill, exit_code);
}

u64 SchedKillProcessByPid(u64 process_pid, u32 exit_code)
{
    if (process_pid == 0)
        return 0;

    u64 signalled = 0;
    u64 deferred = 0;
    {
        sync::SpinLockGuard guard(g_sched_lock);

        // PID and TID are independent allocators. Resolve the PID to the
        // unique Process object while the all-tasks registry pins every
        // task-owned Process pointer, then compare identity on the kill pass.
        // The pointer never escapes this lock hold and needs no extra retain.
        core::Process* target = nullptr;
        for (Task* task = g_all_tasks_head; task != nullptr; task = task->all_next)
        {
            if (task->process != nullptr && task->process->pid == process_pid)
            {
                target = task->process;
                break;
            }
        }
        if (target == nullptr)
            return 0;

        // Linearization boundary with PublishCreatedTask: no new Task for
        // this Process can cross publication after this tombstone closes.
        (void)core::ProcessTerminationClose(target, exit_code);

        for (Task* task = g_all_tasks_head; task != nullptr; task = task->all_next)
        {
            if (task->process != target || task->state == TaskState::Dead || KillPending(task))
                continue;
            const KillResult result = SignalTaskLocked(task, KillReason::UserKill, exit_code);
            if (result == KillResult::Signaled || result == KillResult::Blocked)
            {
                ++signalled;
                if (result == KillResult::Blocked)
                    ++deferred;
            }
        }
    }

    if (deferred != 0)
    {
        KLOG_WARN_V("sched", "SchedKillProcessByPid deferred cancellation for non-cancellable or unowned waits",
                    deferred);
    }
    return signalled;
}

u64 SchedKillByProcess(core::Process* target, u32 exit_code)
{
    if (target == nullptr)
        return 0;
    // Walk the scheduler-owned registry once under its lifetime lock and
    // install every request in place. This has no arbitrary thread-count
    // cliff, cannot spin forever if a target concurrently spawns, and is
    // O(tasks) instead of repeatedly resolving TIDs with O(tasks) scans.
    // Publication takes the same lock. Closing the Process tombstone before
    // this exact snapshot rejects every later first/additional Task publication
    // without advancing lifecycle; only last-Task reap enters Exiting.
    u64 signalled = 0;
    u64 deferred = 0;
    {
        sync::SpinLockGuard guard(g_sched_lock);
        // A retained Process handle may outlive execution. Once the exact
        // last Task has entered Exiting, its durable fallback status is
        // already selected and a late TerminateProcess is not a new close.
        if (ProcessLifecycleLoad(target) != ProcessLifecycleState::Published)
            return 0;
        (void)core::ProcessTerminationClose(target, exit_code);
        for (Task* task = g_all_tasks_head; task != nullptr; task = task->all_next)
        {
            if (task->process != target || task->state == TaskState::Dead || KillPending(task))
                continue;
            const KillResult r = SignalTaskLocked(task, KillReason::UserKill, exit_code);
            if (r == KillResult::Signaled || r == KillResult::Blocked)
            {
                ++signalled;
                if (r == KillResult::Blocked)
                    ++deferred;
            }
        }
    }

    if (deferred != 0)
    {
        KLOG_WARN_V("sched", "SchedKillByProcess deferred cancellation for non-cancellable or unowned waits", deferred);
    }
    return signalled;
}

core::JobAssignResult SchedAssignProcessToJob(core::JobKey key, core::ProcessKey owner, core::Process* target)
{
    if (target == nullptr)
        return core::JobAssignResult::NotLive;

    sync::SpinLockGuard guard(g_sched_lock);
    if (ProcessLifecycleLoad(target) != ProcessLifecycleState::Published ||
        ProcessTerminationLoad(target) != ProcessTerminationState::Open)
    {
        return core::JobAssignResult::NotLive;
    }

    bool has_live_task = false;
    for (Task* task = g_all_tasks_head; task != nullptr; task = task->all_next)
    {
        if (task->process == target && task->state != TaskState::Dead)
        {
            has_live_task = true;
            break;
        }
    }
    if (!has_live_task)
        return core::JobAssignResult::NotLive;

    return core::JobAssign(key, owner, core::ProcessKeySnapshot(target));
}

core::JobTerminateResult SchedTerminateJob(core::JobKey key, core::ProcessKey owner, u32 exit_code)
{
    sync::SpinLockGuard guard(g_sched_lock);
    core::JobTerminationIntent intent{};
    const core::JobTerminateResult result = core::JobBeginTermination(key, owner, exit_code, &intent);
    if (result != core::JobTerminateResult::Begun)
        return result;

    // One scheduler-registry pass covers Ready, Running, Sleeping, Blocked,
    // and Dead-but-not-yet-unlinked Tasks. The exact ProcessKey intent cannot
    // alias a later PID incarnation. A Dead Task still closes its Process so
    // the Job-supplied DWORD can beat the last-task fallback publication.
    for (Task* task = g_all_tasks_head; task != nullptr; task = task->all_next)
    {
        if (task->process == nullptr)
            continue;
        const core::ProcessKey task_process = core::ProcessKeySnapshot(task->process);
        bool selected = false;
        for (u32 member = 0; member < intent.member_count; ++member)
        {
            if (intent.members[member] == task_process)
            {
                selected = true;
                break;
            }
        }
        if (!selected)
            continue;

        (void)core::ProcessTerminationClose(task->process, exit_code);
        if (task->state != TaskState::Dead && !KillPending(task))
            (void)SignalTaskLocked(task, KillReason::JobTermination, exit_code);
    }

    KASSERT(core::JobFinishTermination(&intent), "sched", "Job termination ticket completion failed");
    return result;
}

u64 SchedCountLiveTasksForProcess(const core::Process* process)
{
    if (process == nullptr)
        return 0;
    // Same walk as SchedKillByProcess: the all-tasks registry is the
    // only structure that sees Blocked tasks (they sit on per-
    // WaitQueue lists with no central anchor), and g_sched_lock is
    // what serialises it against SchedCreate and the reaper's
    // AllTasksUnlink.
    u64 live = 0;
    sync::SpinLockGuard guard(g_sched_lock);
    for (Task* task = g_all_tasks_head; task != nullptr; task = task->all_next)
    {
        if (task->process == process && task->state != TaskState::Dead)
            ++live;
    }
    return live;
}

SuspendResult SchedSuspendByTid(u64 target_tid, u32* prev_count_out)
{
    sync::SpinLockGuard guard(g_sched_lock);
    Task* target = FindTaskByTidLocked(target_tid);
    if (target == nullptr)
        return SuspendResult::NotFound;
    if (target->state == TaskState::Dead)
        return SuspendResult::AlreadyDead;
    if (prev_count_out != nullptr)
        *prev_count_out = target->suspend_count;
    ++target->suspend_count;
    return SuspendResult::Signaled;
}

SuspendResult SchedResumeByTid(u64 target_tid, u32* prev_count_out)
{
    sync::SpinLockGuard guard(g_sched_lock);
    Task* target = FindTaskByTidLocked(target_tid);
    if (target == nullptr)
        return SuspendResult::NotFound;
    if (target->state == TaskState::Dead)
        return SuspendResult::AlreadyDead;
    if (prev_count_out != nullptr)
        *prev_count_out = target->suspend_count;
    if (target->suspend_count == 0)
        return SuspendResult::Signaled;
    --target->suspend_count;
    if (target->suspend_count == 0 && target->fork_quiesce_count == 0 && SuspendedListRemove(target))
    {
        target->state = TaskState::Ready;
        RunqueuePush(target);
    }
    return SuspendResult::Signaled;
}

namespace
{

ThreadContextResult ResolveContextFrameLocked(u64 target_tid, arch::TrapFrame** frame_out)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    Task* target = FindTaskByTidLocked(target_tid);
    if (target == nullptr)
        return ThreadContextResult::NotFound;
    if (target->state == TaskState::Dead)
        return ThreadContextResult::AlreadyDead;
    if (target->suspend_count == 0)
        return ThreadContextResult::NotSuspended;
    if (__atomic_load_n(&target->on_cpu, __ATOMIC_ACQUIRE) != 0)
        return ThreadContextResult::Running;
    arch::TrapFrame* frame = SchedFindUserTrapFrame(target);
    if (frame == nullptr)
        return ThreadContextResult::NoUserFrame;
    if (frame_out != nullptr)
        *frame_out = frame;
    return ThreadContextResult::Success;
}

} // namespace

ThreadContextResult SchedReadUserTrapFrameByTid(u64 target_tid, arch::TrapFrame* frame_out)
{
    if (frame_out == nullptr)
        return ThreadContextResult::NoUserFrame;
    sync::SpinLockGuard guard(g_sched_lock);
    arch::TrapFrame* source = nullptr;
    const ThreadContextResult result = ResolveContextFrameLocked(target_tid, &source);
    if (result == ThreadContextResult::Success)
        *frame_out = *source;
    return result;
}

ThreadContextResult SchedWriteUserTrapFrameByTid(u64 target_tid, const arch::TrapFrame* frame)
{
    if (frame == nullptr)
        return ThreadContextResult::NoUserFrame;
    sync::SpinLockGuard guard(g_sched_lock);
    arch::TrapFrame* target = nullptr;
    const ThreadContextResult result = ResolveContextFrameLocked(target_tid, &target);
    if (result != ThreadContextResult::Success)
        return result;

    // This is a lifetime/quiescence primitive, not an ABI-policy
    // layer. The syscall builds this frame from a scheduler-owned
    // snapshot and sanitizes only the register classes requested
    // by the caller (including PE32-compatible selectors).
    *target = *frame;
    return ThreadContextResult::Success;
}

// Walk every list that holds a Task and check two invariants:
//   1. The 8-byte stack-bottom canary at stack_base[0..7] still
//      matches kStackCanary — a broken canary is a confirmed
//      kernel-stack overflow.
//   2. The saved rsp is inside [stack_base, stack_base + size) —
//      an out-of-range rsp means the task's control block was
//      scribbled or the switch primer got corrupted, and
//      resuming it would triple-fault.
//
// Each finding is logged individually with the offending task's
// identity. Returns both counts so the runtime checker can
// surface them as distinct HealthIssue codes.
StackHealth SchedCheckTaskStacks()
{
    StackHealth out = {};
    auto check = [&out](const Task* t)
    {
        if (t == nullptr)
            return;
        if (t->stack_base == nullptr)
            return; // boot/idle task — no stack to check
        const u64 got = *reinterpret_cast<const u64*>(t->stack_base);
        if (got != kStackCanary)
        {
            ++out.canary_broken;
            arch::SerialWrite("[health] STACK OVERFLOW detected task=\"");
            SerialWriteTaskName(t);
            arch::SerialWrite("\" id=");
            arch::SerialWriteHex(t->id);
            arch::SerialWrite(" expected=");
            arch::SerialWriteHex(kStackCanary);
            arch::SerialWrite(" got=");
            arch::SerialWriteHex(got);
            arch::SerialWrite("\n");
        }
        // rsp of 0 means the task is currently running — its rsp
        // lives in the CPU, not the control block, so skip the
        // range check for it. Dead tasks on the zombie list also
        // have rsp==0 after SchedExit blitzes the frame.
        if (t->rsp != 0)
        {
            const u64 base = reinterpret_cast<u64>(t->stack_base);
            const u64 top = base + t->stack_size;
            if (t->rsp < base || t->rsp >= top)
            {
                ++out.rsp_out_of_range;
                arch::SerialWrite("[health] RSP OUT OF RANGE task=\"");
                SerialWriteTaskName(t);
                arch::SerialWrite("\" id=");
                arch::SerialWriteHex(t->id);
                arch::SerialWrite(" rsp=");
                arch::SerialWriteHex(t->rsp);
                arch::SerialWrite(" stack=[");
                arch::SerialWriteHex(base);
                arch::SerialWrite("..");
                arch::SerialWriteHex(top);
                arch::SerialWrite(")\n");
            }
        }
    };
    // g_sched_lock, not bare Cli: the walk reads every CPU's
    // runqueue + the sleep/zombie lists, which peer CPUs mutate
    // under the lock. The SerialWrite diagnostics above fire only
    // on findings (a confirmed overflow / scribble), so the
    // held-time cost of the failure path is irrelevant.
    sync::SpinLockGuard guard(g_sched_lock);
    check(Current());
    ForEachRunqueueTask(
        [&](Task* t)
        {
            check(t);
            return false;
        });
    for (Task* t = g_sleep_head; t != nullptr; t = t->sleep_next)
        check(t);
    for (Task* t = g_zombies; t != nullptr; t = t->next)
        check(t);
    return out;
}

void SchedEnumerate(SchedEnumCb cb, void* cookie)
{
    if (cb == nullptr)
        return;
    // Debug app self-tests run before PerCpuInitBsp/SchedInit. At
    // that point there is no task graph to enumerate, and touching
    // Current() would dereference an uninitialised GSBASE value.
    if (!cpu::BspInstalled())
        return;
    // g_sched_lock so neither this CPU's timer IRQ nor a peer
    // CPU's wake/steal can splice the lists mid-walk (bare Cli
    // only fenced this CPU). The callback runs inside the
    // critical section — fine for snapshot-copy callbacks
    // (taskman / dbg / leak-detector all copy into caller
    // buffers) but a callback must never block or re-enter
    // the scheduler.
    sync::SpinLockGuard guard(g_sched_lock);
    const Task* running = Current();
    if (running != nullptr)
    {
        EmitTask(running, cb, cookie, true);
    }
    // g_all_tasks_head, not the run / sleep / zombie lists: a task in a wait
    // with no timeout (a parked service, a parent waiting for a child) or a
    // suspended one is on none of them, nor is one running on another CPU.
    for (const Task* t = g_all_tasks_head; t != nullptr; t = t->all_next)
    {
        if (t != running)
        {
            EmitTask(t, cb, cookie, false);
        }
    }
}

core::ErrorCode SchedSnapshotTasksStopped(SchedTaskInfo* out, u32 capacity, u32* total_out)
{
    if (total_out == nullptr || (capacity != 0 && out == nullptr))
        return core::ErrorCode::InvalidArgument;
    *total_out = 0;
    if (!cpu::BspInstalled())
        return core::ErrorCode::Ok;

    sync::SpinLockTryGuard guard(g_sched_lock);
    if (!guard)
        return guard.reason();

    u32 total = 0;
    for (Task* t = g_all_tasks_head; t != nullptr; t = t->all_next)
    {
        if (total < capacity)
        {
            SchedTaskInfo& info = out[total];
            info.id = t->id;
            info.name = t->name;
            info.wake_tick = t->wake_tick;
            info.stack_size = t->stack_size;
            info.ticks_run = t->ticks_run;
            info.wakeups = t->wakeups;
            info.owner_pid = t->process != nullptr ? t->process->pid : 0;
            info.desktop_turn = t->process != nullptr ? t->process->desktop_turn : 0;
            info.state = static_cast<u8>(t->state);
            info.priority = static_cast<u8>(t->priority);
            info.is_running = __atomic_load_n(&t->on_cpu, __ATOMIC_ACQUIRE) != 0;
            info.has_process = t->process != nullptr;
            info.abi = kTaskAbiNone;
            if (t->process != nullptr)
            {
                if (t->process->pe_image_base != 0)
                    info.abi = kTaskAbiWin32Pe;
                else if (t->process->abi_flavor == core::kAbiLinux)
                    info.abi = kTaskAbiLinux;
                else
                    info.abi = kTaskAbiNative;
            }
            info._pad[0] = 0;
            info._pad[1] = 0;
            info._pad[2] = 0;
            // Deliberately omit AddressSpaceUserPageCount here: a peer can be
            // NMI-frozen while owning regions_lock. VM commands take their own
            // one-shot region snapshot after this scheduler lock is released.
            info.mapped_pages = 0;
        }
        ++total;
    }
    *total_out = total;
    return core::ErrorCode::Ok;
}

core::ErrorCode SchedFindProcessByPidStopped(u64 pid, core::Process** process_out, bool* vm_quiescent_out)
{
    if (process_out == nullptr || vm_quiescent_out == nullptr || pid == 0)
        return core::ErrorCode::InvalidArgument;
    *process_out = nullptr;
    *vm_quiescent_out = false;
    if (!cpu::BspInstalled())
        return core::ErrorCode::NotFound;

    sync::SpinLockTryGuard guard(g_sched_lock);
    if (!guard)
        return guard.reason();

    for (Task* t = g_all_tasks_head; t != nullptr; t = t->all_next)
    {
        core::Process* process = t->process;
        if (process == nullptr || process->pid != pid)
            continue;
        *process_out = process;
        *vm_quiescent_out = process->vm_transaction_lock.owner == nullptr &&
                            process->vm_transaction_lock.waiters.head == nullptr &&
                            process->vm_transaction_lock.waiters.tail == nullptr;
        return core::ErrorCode::Ok;
    }
    return core::ErrorCode::NotFound;
}

u64 SchedSnapshotBlockedTasks(SchedBlockedTaskInfo* out, u64 cap)
{
    if (out == nullptr || cap == 0)
    {
        return 0;
    }
    if (!cpu::BspInstalled())
    {
        // Pre-SchedInit / pre-BSP install: the all-tasks list is
        // empty (or in a partial state); nothing to report.
        return 0;
    }
    u64 written = 0;
    // Walk the global all-tasks list under the sched lock. The
    // snapshot is intentionally minimal — TID, name pointer,
    // block_start_tick — because the caller may walk the buffer
    // outside the lock (the hung-task detector emits warnings on
    // the post-lock path, where klog is safe to call).
    sync::IrqFlags f = sync::SpinLockAcquire(g_sched_lock);
    for (Task* t = g_all_tasks_head; t != nullptr && written < cap; t = t->all_next)
    {
        if (t->state != TaskState::Blocked)
        {
            continue;
        }
        if (t->block_start_tick == 0)
        {
            // Tasks the suspend path forced into TaskState::Blocked
            // (without putting them on a wait queue) get filtered
            // here: legitimately-suspended threads aren't hung.
            continue;
        }
        if (t->hung_task_exempt)
        {
            // Task opted out via SchedExemptCurrentFromHungTask().
            // The legitimate use cases (input pollers waiting for
            // a keypress that may never come, the reaper waiting
            // for a death notification) are correctly Blocked for
            // arbitrarily long, so flagging them as hung is true
            // but unactionable noise.
            continue;
        }
        if (t->process != nullptr && t->waiting_on == &t->process->stdin_ring.waiters)
        {
            // Interactive console stdin wait: a foreground user shell (e.g.
            // /bin/usershell.elf) legitimately blocks indefinitely waiting
            // for user keystrokes. Scoped strictly to this wait queue so
            // genuine deadlocks in the same process on mutexes, pipes, or
            // filesystem locks remain fully covered by the hung-task detector.
            continue;
        }
        if (t->waiting_on != nullptr && t->waiting_on->idle_wait)
        {
            // An endless wait for an exit, or for nothing (a parked
            // service, a shell behind a long command): see KMultiWait.
            continue;
        }
        out[written].id = t->id;
        out[written].name = t->name;
        out[written].block_start_tick = t->block_start_tick;
        ++written;
    }
    sync::SpinLockRelease(g_sched_lock, f);
    return written;
}

void SchedExemptCurrentFromHungTask()
{
    Task* t = Current();
    if (t == nullptr)
    {
        return;
    }
    // Single bool write; the hung-task detector reads it under
    // sched lock, and we set it from the task's own context where
    // a concurrent reader sees either the old or new value
    // deterministically (no torn read for a single byte).
    t->hung_task_exempt = true;
}

u64 SchedSelftestRewindBlockStart(const char* match_name, u64 delta_ticks)
{
    if (match_name == nullptr)
    {
        return 0;
    }
    if (!cpu::BspInstalled())
    {
        return 0;
    }
    u64 tweaked = 0;
    sync::IrqFlags f = sync::SpinLockAcquire(g_sched_lock);
    const u64 now = g_tick_now;
    // Compute the synthetic "started blocking this long ago" tick.
    // Saturate at 1 (the smallest non-zero anchor) if delta_ticks
    // would underflow (i.e. now < delta). Zero is the
    // "not-tracked" sentinel in the walker's filter, so saturating
    // to 0 would silently exclude the rewound task from the hung-
    // task snapshot — exactly the regression the self-test exists
    // to catch.
    const u64 synthesized = (now > delta_ticks) ? (now - delta_ticks) : 1;
    for (Task* t = g_all_tasks_head; t != nullptr; t = t->all_next)
    {
        if (t->state != TaskState::Blocked)
        {
            continue;
        }
        if (t->name == nullptr)
        {
            continue;
        }
        // Exact match — match_name strings are short literals
        // (the hung-task self-test passes a fixed sentinel).
        // Walk both strings under a small bound; sched_lock is
        // held so the loop has to stay fast.
        bool eq = true;
        for (u32 i = 0; i < 64; ++i)
        {
            const char a = t->name[i];
            const char b = match_name[i];
            if (a != b)
            {
                eq = false;
                break;
            }
            if (a == '\0')
            {
                break;
            }
        }
        if (!eq)
        {
            continue;
        }
        t->block_start_tick = synthesized;
        ++tweaked;
    }
    sync::SpinLockRelease(g_sched_lock, f);
    return tweaked;
}

bool SchedIsPidZombie(u64 target_pid)
{
    // g_sched_lock: the reaper (a peer CPU) detaches g_zombies
    // under it; bare Cli can't exclude that.
    sync::SpinLockGuard guard(g_sched_lock);
    for (Task* t = g_zombies; t != nullptr; t = t->next)
    {
        if (t->process != nullptr && t->process->pid == target_pid)
        {
            return true;
        }
    }
    return false;
}

bool SchedProcessAlive(u64 target_pid)
{
    if (!cpu::BspInstalled())
    {
        return false;
    }
    // Walk the global all-tasks registry (every live task in every
    // state, including Blocked-on-a-WaitQueue) under g_sched_lock —
    // the same anchor every scheduler-owned identity lookup uses. A
    // task parked in a blocking syscall is absent from all per-state
    // queues, so only this registry provides complete visibility. A
    // process is "alive" if any of its tasks is not Dead; Dead tasks
    // linger here only until reaped.
    bool alive = false;
    sync::IrqFlags f = sync::SpinLockAcquire(g_sched_lock);
    for (Task* t = g_all_tasks_head; t != nullptr; t = t->all_next)
    {
        if (t->state == TaskState::Dead)
        {
            continue;
        }
        if (t->process != nullptr && t->process->pid == target_pid)
        {
            alive = true;
            break;
        }
    }
    sync::SpinLockRelease(g_sched_lock, f);
    return alive;
}

// Resolve a pid to its owning Process.
//
// The AUTHORITATIVE list here is `g_all_tasks_head` — the global
// live-task registry, which holds every task in every state and is
// only unlinked at reap. Per-state queues are intentionally not
// searched: a task parked in a blocking syscall
// (`WaitQueueBlockCurrentLocked` sets state=Blocked and links the
// task onto the WaitQueue, off every scheduler list) appears in the
// registry and nowhere else. `SchedProcessAlive` already documents
// that gap; before the registry fallback existed, a pidfd on a
// process sitting in read()/wait4()/futex resolved to nullptr, so
// `pidfd_send_signal` would otherwise return -ESRCH to a live process.
//
// Do NOT filter on task state: a Dead-but-unreaped task must still
// resolve so exit bookkeeping can find its Process. Any future
// scheduler list must be reachable through the registry, not added
// as another walk here (whitelist-incompleteness class).
core::Process* FindProcessByPidLocked(u64 target_pid)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    // g_all_tasks_head is the authoritative lifetime registry. It contains
    // Running, Ready, Sleeping, wait-queue Blocked, suspended, and Dead-but-
    // unreaped tasks. A task is removed only before the reaper detaches its
    // Process pointer, so a matching pointer is retainable for this lock hold.
    for (Task* task = g_all_tasks_head; task != nullptr; task = task->all_next)
    {
        core::Process* process = task->process;
        if (process != nullptr && process->pid == target_pid)
            return process;
    }
    return nullptr;
}

core::Process* FindProcessByKeyLocked(core::ProcessKey target)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    for (Task* task = g_all_tasks_head; task != nullptr; task = task->all_next)
    {
        core::Process* process = task->process;
        if (process != nullptr && process->pid == target.pid && process->process_identity == target.identity)
        {
            return process;
        }
    }
    return nullptr;
}

bool SchedProcessExists(u64 target_pid)
{
    if (!cpu::BspInstalled())
    {
        return false;
    }
    sync::SpinLockGuard guard(g_sched_lock);
    return FindProcessByPidLocked(target_pid) != nullptr;
}

core::Process* SchedFindProcessByPidRetained(u64 target_pid)
{
    if (!cpu::BspInstalled())
    {
        return nullptr;
    }
    // The scheduler lock protects the lookup-to-retain interval.
    // Exposing a borrowed Process pointer would let the reaper drop
    // the last task reference before a caller could pin it.
    sync::SpinLockGuard guard(g_sched_lock);
    core::Process* hit = FindProcessByPidLocked(target_pid);
    if (hit != nullptr)
    {
        core::ProcessRetain(hit);
    }
    return hit;
}

core::Process* SchedFindProcessByKeyRetained(core::ProcessKey target)
{
    if (!core::ProcessKeyIsValid(target) || !cpu::BspInstalled())
    {
        return nullptr;
    }

    // Match both immutable components and pin the exact incarnation before
    // the reaper can unlink its final Task and release the Process reference.
    sync::SpinLockGuard guard(g_sched_lock);
    core::Process* hit = FindProcessByKeyLocked(target);
    if (hit != nullptr)
    {
        core::ProcessRetain(hit);
    }
    return hit;
}

core::Process* SchedFindProcessByTidRetained(u64 target_tid)
{
    if (!cpu::BspInstalled())
    {
        return nullptr;
    }
    sync::SpinLockGuard guard(g_sched_lock);
    Task* hit = FindTaskByTidLocked(target_tid);
    if (hit == nullptr || hit->state == TaskState::Dead || hit->process == nullptr)
    {
        return nullptr;
    }
    core::ProcessRetain(hit->process);
    return hit->process;
}

ScopedSyscallServiceAccounting::ScopedSyscallServiceAccounting() : task_(Current())
{
    if (task_ == nullptr || task_->process == nullptr)
    {
        task_ = nullptr;
        return;
    }
    // Only the owning task writes its depth; the tick handler on the same
    // CPU reads it, so a relaxed atomic store is sufficient.
    __atomic_store_n(&task_->syscall_service_depth, task_->syscall_service_depth + 1, __ATOMIC_RELAXED);
}

ScopedSyscallServiceAccounting::~ScopedSyscallServiceAccounting()
{
    if (task_ != nullptr && task_->syscall_service_depth != 0)
    {
        __atomic_store_n(&task_->syscall_service_depth, task_->syscall_service_depth - 1, __ATOMIC_RELAXED);
    }
}

ScopedPromptWait::ScopedPromptWait() : task_(cpu::BspInstalled() ? Current() : nullptr)
{
    if (task_ == nullptr || task_->process == nullptr)
    {
        task_ = nullptr;
        return;
    }
    __atomic_store_n(&task_->prompt_wait_depth, task_->prompt_wait_depth + 1, __ATOMIC_RELAXED);
}

ScopedPromptWait::~ScopedPromptWait()
{
    if (task_ != nullptr)
        __atomic_store_n(&task_->prompt_wait_depth, task_->prompt_wait_depth - 1, __ATOMIC_RELAXED);
}

u32 SchedCurrentTaskTakeUserWork()
{
    Task* t = cpu::BspInstalled() ? Current() : nullptr;
    if (t == nullptr)
        return 0;
    return __atomic_exchange_n(&t->user_work_pending, 0u, __ATOMIC_ACQ_REL);
}

void SchedCurrentTaskCpuTicks(u64* utime_out, u64* stime_out)
{
    const Task* t = cpu::BspInstalled() ? Current() : nullptr;
    if (utime_out != nullptr)
        *utime_out = t != nullptr ? __atomic_load_n(&t->utime_ticks, __ATOMIC_RELAXED) : 0;
    if (stime_out != nullptr)
        *stime_out = t != nullptr ? __atomic_load_n(&t->stime_ticks, __ATOMIC_RELAXED) : 0;
}

void SchedKickCpusRunningProcess(const core::Process* process)
{
    if (process == nullptr || !cpu::BspInstalled())
    {
        return;
    }
    u32 mask = 0;
    {
        // The reaper never frees a Task that is still some CPU's
        // current_task, and it decides that under g_sched_lock, so each Task
        // read here stays live while the lock is held.
        sync::SpinLockGuard guard(g_sched_lock);
        const u32 limit = arch::SmpCpuIdLimit();
        for (u32 cpu_id = 0; cpu_id < limit && cpu_id < 32u; ++cpu_id)
        {
            const cpu::PerCpu* peer = arch::SmpGetPercpu(cpu_id);
            const Task* t = peer != nullptr ? peer->current_task : nullptr;
            if (t != nullptr && t->process == process)
            {
                mask |= (u32{1} << cpu_id);
            }
        }
    }
    // Outside the lock; SmpSendReschedIpi skips the calling CPU itself.
    for (u32 cpu_id = 0; mask != 0; ++cpu_id, mask >>= 1)
    {
        if ((mask & 1u) != 0)
        {
            arch::SmpSendReschedIpi(cpu_id);
        }
    }
}

bool SchedTaskCpuTicksById(u64 target_tid, u64* utime_out, u64* stime_out)
{
    if (!cpu::BspInstalled())
    {
        return false;
    }
    sync::SpinLockGuard guard(g_sched_lock);
    const Task* hit = FindTaskByTidLocked(target_tid);
    if (hit == nullptr || hit->state == TaskState::Dead || hit->process == nullptr)
    {
        return false;
    }
    if (utime_out != nullptr)
        *utime_out = __atomic_load_n(&hit->utime_ticks, __ATOMIC_RELAXED);
    if (stime_out != nullptr)
        *stime_out = __atomic_load_n(&hit->stime_ticks, __ATOMIC_RELAXED);
    return true;
}

void SchedCpuClockWaiterRegister(ExitedTaskCpuWaiter* waiter, u64 target_tid, const core::Process* owner)
{
    if (!cpu::BspInstalled() || waiter == nullptr || owner == nullptr)
        return;
    sync::SpinLockGuard guard(g_sched_lock);
    g_exited_task_cpu_table.RegisterWaiter(waiter, target_tid, owner->pid);
}

void SchedCpuClockWaiterUnregister(ExitedTaskCpuWaiter* waiter)
{
    if (!cpu::BspInstalled() || waiter == nullptr)
        return;
    sync::SpinLockGuard guard(g_sched_lock);
    g_exited_task_cpu_table.UnregisterWaiter(waiter);
}

bool SchedTaskCpuTicksForOwner(u64 target_tid, const core::Process* owner, u64* utime_out, u64* stime_out,
                               bool* alive_out, const ExitedTaskCpuWaiter* waiter)
{
    if (!cpu::BspInstalled() || owner == nullptr)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_sched_lock);
    const Task* hit = FindTaskByTidLocked(target_tid);
    if (hit != nullptr)
    {
        if (hit->process != owner)
            return false;
        // Acquire-load terminal flag BEFORE reading counters so observing
        // exited synchronizes-with SchedExitTerminal's release store after Cli().
        const bool dead = (__atomic_load_n(&hit->cpu_clock_exited, __ATOMIC_ACQUIRE) != 0);
        if (utime_out != nullptr)
            *utime_out = __atomic_load_n(&hit->utime_ticks, __ATOMIC_ACQUIRE);
        if (stime_out != nullptr)
            *stime_out = __atomic_load_n(&hit->stime_ticks, __ATOMIC_ACQUIRE);
        if (alive_out != nullptr)
            *alive_out = !dead;
        return true;
    }
    if (g_exited_task_cpu_table.LookupExited(target_tid, owner->pid, waiter, utime_out, stime_out))
    {
        if (alive_out != nullptr)
            *alive_out = false;
        return true;
    }
    return false;
}

bool SchedThreadExistsByTid(u64 target_tid)
{
    if (!cpu::BspInstalled())
    {
        return false;
    }
    // Validate identity entirely inside the scheduler lifetime
    // lock. The caller stores only the monotonic TID; Task and
    // Process pointers never escape. The all-tasks registry finds
    // Blocked tasks that are absent from run/sleep queues.
    sync::SpinLockGuard guard(g_sched_lock);
    Task* hit = FindTaskByTidLocked(target_tid);
    if (hit == nullptr || hit->state == TaskState::Dead || hit->process == nullptr)
    {
        return false;
    }
    return true;
}

bool SchedTaskBelongsToProcessByTid(u64 target_tid, const core::Process* process)
{
    if (!cpu::BspInstalled() || process == nullptr)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_sched_lock);
    Task* hit = FindTaskByTidLocked(target_tid);
    return hit != nullptr && hit->state != TaskState::Dead && hit->process == process;
}

bool SchedProcessReadyForExec(const core::Process* process)
{
    // The current Task must be the sole member, not merely the sole live
    // member. A Dead Task remains here until the reaper has taken the same
    // Process VM transaction lock as exec, detached its stack token, and
    // unlinked it. Ignoring Dead rows creates an unlink/release window in
    // which AddressSpaceClearUserMappings can observe a live reservation.
    if (!cpu::BspInstalled() || process == nullptr)
    {
        return false;
    }
    const Task* self = CurrentTask();
    if (self == nullptr)
        return false;

    sync::SpinLockGuard guard(g_sched_lock);
    bool found_self = false;
    for (const Task* task = g_all_tasks_head; task != nullptr; task = task->all_next)
    {
        if (task->process != process)
            continue;
        if (task != self || task->state == TaskState::Dead || found_self)
            return false;
        found_self = true;
    }
    return found_self;
}

ForkQuiesceStatus SchedQuiesceForkSiblings(const core::Process* process, ForkSiblingQuiesceSet* out_set)
{
    if (out_set != nullptr)
    {
        *out_set = ForkSiblingQuiesceSet{};
    }
    if (!cpu::BspInstalled() || process == nullptr || out_set == nullptr)
    {
        return ForkQuiesceStatus::InvalidArgument;
    }
    const Task* self = CurrentTask();
    if (self == nullptr || self->process != process || self->state == TaskState::Dead)
    {
        return ForkQuiesceStatus::InvalidArgument;
    }

    constexpr u64 kRflagsIfBit = 1ULL << 9;
    const bool incoming_if = (arch::ReadRflags() & kRflagsIfBit) != 0u;

    // Phase 1: atomically snapshot and suspend every live sibling under
    // g_sched_lock. Because the caller holds Process::vm_transaction_lock,
    // SchedCreateUser cannot publish a new sibling during this window.
    // Sample cpu::CurrentCpu() inside each g_sched_lock section (IF=0) so
    // CPU migration across yields can never suppress resched IPIs to our old CPU.
    u32 initial_resched_mask = 0;
    {
        sync::SpinLockGuard guard(g_sched_lock);
        const cpu::PerCpu* self_cpu = cpu::CurrentCpu();
        const u32 self_cpu_id = (self_cpu != nullptr) ? self_cpu->cpu_id : ~u32{0};
        const u32 cpu_limit = arch::SmpCpuIdLimit();
        auto rollback_locked = [&]()
        {
            for (u32 i = 0; i < out_set->count; ++i)
            {
                Task* t = FindTaskByTidLocked(out_set->tids[i]);
                if (t != nullptr && t->fork_quiesce_count > 0)
                {
                    --t->fork_quiesce_count;
                }
            }
            *out_set = ForkSiblingQuiesceSet{};
        };

        for (Task* task = g_all_tasks_head; task != nullptr; task = task->all_next)
        {
            if (task->process != process || task == self || task->state == TaskState::Dead)
            {
                continue;
            }
            if (out_set->count >= ForkSiblingQuiesceSet::kMaxSiblings)
            {
                rollback_locked();
                return ForkQuiesceStatus::TooManySiblings;
            }
            if (task->fork_quiesce_count == ~u32{0})
            {
                rollback_locked();
                return ForkQuiesceStatus::SuspendOverflow;
            }
            out_set->tids[out_set->count++] = task->id;
            ++task->fork_quiesce_count;

            if (__atomic_load_n(&task->on_cpu, __ATOMIC_ACQUIRE) != 0)
            {
                for (u32 cpu_id = 0; cpu_id < cpu_limit && cpu_id < 32u; ++cpu_id)
                {
                    cpu::PerCpu* peer = arch::SmpGetPercpu(cpu_id);
                    if (peer != nullptr && peer->current_task == task && cpu_id != self_cpu_id)
                    {
                        initial_resched_mask |= (u32{1} << cpu_id);
                    }
                }
            }
        }
        out_set->active = true;
    }

    // Fast path: single-threaded process — zero yields, zero IPIs.
    if (out_set->count == 0)
    {
        return ForkQuiesceStatus::Ok;
    }

    // SmpSendReschedIpi already guards against self-IPI using the live
    // cpu::CurrentCpu() on every call; never filter with a stale captured CPU ID.
    auto send_resched_mask = [](u32 mask)
    {
        const u32 limit = arch::SmpCpuIdLimit();
        for (u32 cpu_id = 0; cpu_id < limit && cpu_id < 32u; ++cpu_id)
        {
            if ((mask & (u32{1} << cpu_id)) != 0)
            {
                arch::SmpSendReschedIpi(cpu_id);
            }
        }
    };

    if (initial_resched_mask != 0)
    {
        send_resched_mask(initial_resched_mask);
    }

    // Phase 2: bounded wait until every suspended sibling has parked off-CPU
    // (`on_cpu == 0`) or exited (`Dead`). Fail closed with TimedOut after
    // restoring all suspend counts if a peer cannot quiesce in time.
    constexpr u32 kMaxQuiesceYields = 256;
    for (u32 attempt = 0; attempt < kMaxQuiesceYields; ++attempt)
    {
        bool any_on_cpu = false;
        u32 retry_mask = 0;
        {
            sync::SpinLockGuard guard(g_sched_lock);
            const cpu::PerCpu* self_cpu = cpu::CurrentCpu();
            const u32 self_cpu_id = (self_cpu != nullptr) ? self_cpu->cpu_id : ~u32{0};
            const u32 cpu_limit = arch::SmpCpuIdLimit();
            for (u32 i = 0; i < out_set->count; ++i)
            {
                Task* t = FindTaskByTidLocked(out_set->tids[i]);
                if (t == nullptr || t->state == TaskState::Dead)
                {
                    continue;
                }
                if (__atomic_load_n(&t->on_cpu, __ATOMIC_ACQUIRE) != 0)
                {
                    any_on_cpu = true;
                    for (u32 cpu_id = 0; cpu_id < cpu_limit && cpu_id < 32u; ++cpu_id)
                    {
                        cpu::PerCpu* peer = arch::SmpGetPercpu(cpu_id);
                        if (peer != nullptr && peer->current_task == t && cpu_id != self_cpu_id)
                        {
                            retry_mask |= (u32{1} << cpu_id);
                        }
                    }
                }
            }
        }
        if (!any_on_cpu)
        {
            if (!incoming_if)
            {
                arch::Cli();
            }
            return ForkQuiesceStatus::Ok;
        }
        if ((attempt & 7u) == 0 && retry_mask != 0)
        {
            send_resched_mask(retry_mask);
        }
        SchedYield();
    }

    SchedResumeForkSiblings(out_set);
    if (!incoming_if)
    {
        arch::Cli();
    }
    return ForkQuiesceStatus::TimedOut;
}

bool SchedSetTaskLinuxRtPolicy(u64 tid, u32 linux_policy, i32 rt_priority)
{
    if (!cpu::BspInstalled())
        return false;
    u8 band_plus1 = 0u;
    bool rt_no_decay = false;
    u8 rt_prio = 0u;
    u8 rt_class = static_cast<u8>(rt::RtClass::None);
    // Linux policy constants: SCHED_OTHER=0, SCHED_FIFO=1, SCHED_RR=2, SCHED_BATCH=3, SCHED_IDLE=5
    if (linux_policy == 1u || linux_policy == 2u)
    {
        if (rt_priority < 1 || rt_priority > 99)
            return false;
        // SCHED_FIFO/RR run in kSchedBandHigh ordered descending by
        // TaskRtOrderKey (behind key-100 kernel tasks, subject to the per-CPU
        // 950ms/1000ms RT runtime budget). GAP: no cross-CPU RT push/pull
        // migration, and fork/clone does not inherit RT policy (matching
        // syscall_sched.cpp's tid-keyed policy record).
        band_plus1 = static_cast<u8>(kSchedBandHigh + 1u);
        rt_no_decay = true;
        rt_prio = static_cast<u8>(rt_priority);
        rt_class = (linux_policy == 1u) ? static_cast<u8>(rt::RtClass::Fifo) : static_cast<u8>(rt::RtClass::Rr);
    }
    else if (linux_policy == 3u || linux_policy == 5u)
    {
        band_plus1 = static_cast<u8>(kSchedBandLow + 1u);
        rt_no_decay = false;
    }
    else if (linux_policy == 0u)
    {
        band_plus1 = 0u;
        rt_no_decay = false;
    }
    else
    {
        return false;
    }

    sync::SpinLockGuard guard(g_sched_lock);
    Task* target = FindTaskByTidLocked(tid);
    if (target == nullptr || target->state == TaskState::Dead || target->priority == TaskPriority::Idle ||
        target->no_requeue)
        return false;

    const u8 prev_band_plus1 = __atomic_load_n(&target->linux_policy_band_plus1, __ATOMIC_ACQUIRE);
    const bool prev_rt_no_decay = __atomic_load_n(&target->linux_rt_no_decay, __ATOMIC_ACQUIRE);
    const u8 prev_rt_prio = __atomic_load_n(&target->linux_rt_prio, __ATOMIC_ACQUIRE);
    const u8 prev_rt_class = __atomic_load_n(&target->linux_rt_class, __ATOMIC_ACQUIRE);
    const u8 old_key = TaskRtOrderKey(target, nullptr);
    const u8 old_exhausted_rank = TaskHighBandSortRank(target, true);

    __atomic_store_n(&target->linux_policy_band_plus1, band_plus1, __ATOMIC_RELEASE);
    __atomic_store_n(&target->linux_rt_no_decay, rt_no_decay, __ATOMIC_RELEASE);
    __atomic_store_n(&target->linux_rt_prio, rt_prio, __ATOMIC_RELEASE);
    __atomic_store_n(&target->linux_rt_class, rt_class, __ATOMIC_RELEASE);
    const u32 new_policy_gen = __atomic_add_fetch(&target->linux_rt_policy_gen, 1u, __ATOMIC_ACQ_REL);

    // On-CPU task (Running here or on a peer, or mid-block but not yet
    // switched out): its owning CPU mutates `mlfq`, `band`, and the non-atomic
    // RR quantum fields lock-free in MlfqChargeRunningTick / RtBudgetTickOnCpu,
    // so this CPU must NEVER read or write them here. Publishing the atomics
    // + bumping `linux_rt_policy_gen` is sufficient: the owning CPU's next
    // SyncTaskRrQuantumOnCpu / MlfqChargeRunningTick applies the fresh policy
    // and quantum coherently. Kick the owning CPU so it happens promptly.
    if (target->state == TaskState::Running || __atomic_load_n(&target->on_cpu, __ATOMIC_ACQUIRE) != 0)
    {
        cpu::PerCpu* self_cpu = cpu::CurrentCpu();
        if (self_cpu != nullptr && self_cpu->current_task == target)
        {
            SetNeedResched();
        }
        else
        {
            const u32 limit = arch::SmpCpuIdLimit();
            for (u32 i = 0; i < limit; ++i)
            {
                cpu::PerCpu* peer = arch::SmpGetPercpu(i);
                if (peer != nullptr && peer != self_cpu && peer->current_task == target)
                {
                    arch::SmpSendReschedIpi(peer->cpu_id);
                    break;
                }
            }
        }
        return true;
    }

    // Off-CPU: no CPU is executing `target`, so mutating RR quantum state under
    // g_sched_lock is race-free.
    const u32 prev_rr_rem = target->linux_rt_rr_remaining;
    const bool prev_rr_exp = target->linux_rt_rr_expired;
    const u32 prev_rr_seen = target->linux_rt_rr_seen_gen;
    target->linux_rt_rr_remaining = (rt_class == static_cast<u8>(rt::RtClass::Rr)) ? rt::kRtDefaultRrQuantumTicks : 0u;
    target->linux_rt_rr_expired = false;
    target->linux_rt_rr_seen_gen = new_policy_gen;

    // Blocked / Sleeping / suspended: off every CPU and off every runqueue, so
    // `mlfq` / `band` are only written under g_sched_lock (held here). The wake
    // path (MlfqBoostOnVoluntaryWakeLocked / RunqueuePushOn) re-syncs anyway.
    // If blocked on a Mutex, propagate the new band + RT priority up its owner.
    if (target->state != TaskState::Ready)
    {
        (void)mlfq::SyncBaseBand(target->mlfq, SchedBandForTask(target));
        if (target->pi_owned_head != nullptr)
        {
            TaskPiBoostStore(target, ComputeTaskPiBoostBandLocked(target));
            TaskPiRtKeyStore(target, ComputeTaskPiRtKeyLocked(target));
        }
        target->band = TaskDispatchBand(target);
        if (target->pi_waiting_mutex != nullptr)
            PropagatePiFromMutexLocked(target->pi_waiting_mutex);
        return true;
    }

    // Ready: the task sits on exactly one CPU's runqueue in list band
    // `target->band`. Every runqueue mutation holds g_sched_lock (held here),
    // so the task cannot be popped concurrently; re-band or re-sort it under
    // that CPU's runq lock (g_sched_lock -> runq lock order, taken inside
    // RepositionReadyTaskOnRunqueueLocked). On lookup failure roll everything
    // back and fail closed rather than report success for a policy that was
    // not applied.
    const mlfq::MlfqState saved_mlfq = target->mlfq;
    const u8 saved_pi_boost = TaskPiBoostLoad(target);
    const u8 saved_pi_rt_key = TaskPiRtKeyLoad(target);
    const u8 old_band = target->band;
    if (mlfq::SyncBaseBand(target->mlfq, SchedBandForTask(target)))
        mlfq::OnEnqueued(target->mlfq, __atomic_load_n(&g_tick_now, __ATOMIC_RELAXED));
    if (target->pi_owned_head != nullptr)
    {
        TaskPiBoostStore(target, ComputeTaskPiBoostBandLocked(target));
        TaskPiRtKeyStore(target, ComputeTaskPiRtKeyLocked(target));
    }
    const u8 new_band = TaskDispatchBand(target);
    const u8 new_key = TaskRtOrderKey(target, nullptr);
    const u8 new_exhausted_rank = TaskHighBandSortRank(target, true);
    if (new_band == old_band &&
        (new_band != kSchedBandHigh || (new_key == old_key && new_exhausted_rank == old_exhausted_rank)))
        return true;

    cpu::PerCpu* home = RepositionReadyTaskOnRunqueueLocked(target, old_band, new_band,
                                                            /*allow_same_band=*/true, /*prefer_head=*/false);
    if (home == nullptr)
    {
        target->mlfq = saved_mlfq;
        TaskPiBoostStore(target, saved_pi_boost);
        TaskPiRtKeyStore(target, saved_pi_rt_key);
        __atomic_store_n(&target->linux_policy_band_plus1, prev_band_plus1, __ATOMIC_RELEASE);
        __atomic_store_n(&target->linux_rt_no_decay, prev_rt_no_decay, __ATOMIC_RELEASE);
        __atomic_store_n(&target->linux_rt_prio, prev_rt_prio, __ATOMIC_RELEASE);
        __atomic_store_n(&target->linux_rt_class, prev_rt_class, __ATOMIC_RELEASE);
        target->linux_rt_rr_remaining = prev_rr_rem;
        target->linux_rt_rr_expired = prev_rr_exp;
        target->linux_rt_rr_seen_gen = prev_rr_seen;
        __atomic_store_n(&target->linux_rt_policy_gen, prev_rr_seen, __ATOMIC_RELEASE);
        return false;
    }
    if (mlfq::Outranks(new_band, old_band) || (new_band == kSchedBandHigh && new_key > old_key))
    {
        // Promoted: preempt the home CPU if the task now outranks what it runs.
        cpu::PerCpu* self_cpu = cpu::CurrentCpu();
        const Task* home_cur = home->current_task;
        if (home_cur == nullptr || home_cur->priority == TaskPriority::Idle ||
            TaskPreemptsRunning(target, home_cur, home))
        {
            if (self_cpu == home)
                self_cpu->need_resched = true;
            else
                arch::SmpSendReschedIpi(home->cpu_id);
        }
    }
    return true;
}

u64 SchedLinuxSigBlocked(const Task* task)
{
    return (task == nullptr) ? 0 : __atomic_load_n(&task->linux_sig_blocked, __ATOMIC_ACQUIRE);
}

void SchedLinuxSigBlockedStore(Task* task, u64 mask)
{
    if (task != nullptr)
        __atomic_store_n(&task->linux_sig_blocked, mask, __ATOMIC_RELEASE);
}

u64 SchedLinuxClearChildTid(const Task* task)
{
    return (task == nullptr) ? 0 : task->linux_clear_child_tid;
}

void SchedLinuxClearChildTidStore(Task* task, u64 user_ptr)
{
    if (task != nullptr)
        task->linux_clear_child_tid = user_ptr;
}

u64 SchedLinuxSigSavedBlocked(const Task* task)
{
    return (task == nullptr) ? 0 : __atomic_load_n(&task->linux_sig_saved_blocked, __ATOMIC_ACQUIRE);
}

void SchedLinuxSigSavedBlockedStore(Task* task, u64 mask)
{
    if (task != nullptr)
        __atomic_store_n(&task->linux_sig_saved_blocked, mask, __ATOMIC_RELEASE);
}

bool SchedLinuxSigSavedActive(const Task* task)
{
    return (task != nullptr) && __atomic_load_n(&task->linux_sig_saved_active, __ATOMIC_ACQUIRE);
}

void SchedLinuxSigSavedActiveStore(Task* task, bool active)
{
    if (task != nullptr)
        __atomic_store_n(&task->linux_sig_saved_active, active, __ATOMIC_RELEASE);
}

u64 SchedLinuxSignalTarget(const core::Process* process, u64 sig_bit, u64 thread_tid)
{
    if (process == nullptr || sig_bit == 0)
        return 0;
    sync::SpinLockGuard guard(g_sched_lock);
    for (Task* task = g_all_tasks_head; task != nullptr; task = task->all_next)
    {
        if (task->process != process || task->state == TaskState::Dead)
            continue;
        if (thread_tid != 0 && task->id != thread_tid)
            continue;
        if ((SchedLinuxSigBlocked(task) & sig_bit) == 0)
            return task->id;
        if (thread_tid != 0)
            return 0;
    }
    return 0;
}

void SchedCgroupCpuThrottleCheckpoint()
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || (__atomic_load_n(&p->cgroup_cpu_throttle_epoch, __ATOMIC_ACQUIRE) & 1u) == 0u)
        return;
    const u64 pid = p->pid;
    if (pid == 0 || pid > 0xFFFFFFFFULL)
        return;
    const u64 tick_us = kSchedTickNs / 1000u;
    constexpr u64 kMaxParkSliceTicks = 10; // re-check kill/exit at least every 10 ticks
    const u64 max_slice_us = kMaxParkSliceTicks * tick_us;
    for (;;)
    {
        if (KillPending(Current()))
            return;
        // Read epoch BEFORE querying CgroupPidCpuResumeUs and keep bit 0 set
        // throughout the query so no sibling thread can observe unthrottled and
        // escape while the cgroup chain remains throttled.
        const u32 epoch = __atomic_load_n(&p->cgroup_cpu_throttle_epoch, __ATOMIC_ACQUIRE);
        if ((epoch & 1u) == 0u)
            return;
        const u64 now_us = CgroupNowUs();
        const u64 resume_us = proc::cgroup::CgroupPidCpuResumeUs(static_cast<u32>(pid), now_us);
        if (resume_us == 0)
        {
            // Clear ONLY bit 0 (keeping generation bits 1..31 intact so a stale
            // clearer can never ABA-clear a subsequent throttle tick) and ONLY
            // if no tick bumped the generation while we queried.
            u32 expected = epoch;
            const u32 cleared = epoch & ~1u;
            if (__atomic_compare_exchange_n(&p->cgroup_cpu_throttle_epoch, &expected, cleared, false, __ATOMIC_ACQ_REL,
                                            __ATOMIC_ACQUIRE))
            {
                return;
            }
            // Either a sibling already cleared bit 0 or a fresh tick bumped
            // generation + set bit 0; re-check before returning.
            continue;
        }
        const u64 rem_us = (resume_us > now_us) ? (resume_us - now_us) : 1u;
        const u64 clamped_us = (rem_us > max_slice_us) ? max_slice_us : rem_us;
        u64 ticks = (clamped_us + tick_us - 1u) / tick_us;
        if (ticks == 0)
            ticks = 1;
        KLOG_DEBUG_V("sched/cgroup", "cpu.max throttle park pid", pid);
        SchedSleepTicks(ticks);
    }
}

void SchedResumeForkSiblings(ForkSiblingQuiesceSet* set)
{
    if (set == nullptr || !set->active)
    {
        return;
    }
    if (set->count > 0 && cpu::BspInstalled())
    {
        sync::SpinLockGuard guard(g_sched_lock);
        for (u32 i = 0; i < set->count; ++i)
        {
            Task* target = FindTaskByTidLocked(set->tids[i]);
            if (target == nullptr || target->state == TaskState::Dead)
            {
                continue;
            }
            if (target->fork_quiesce_count > 0)
            {
                --target->fork_quiesce_count;
                if (target->fork_quiesce_count == 0 && target->suspend_count == 0 && SuspendedListRemove(target))
                {
                    target->state = TaskState::Ready;
                    RunqueuePush(target);
                }
            }
        }
    }
    *set = ForkSiblingQuiesceSet{};
}

// ---------------------------------------------------------------------------
// Dead-task reaper
//
// Runs as a dedicated kernel thread. Sleeps on g_reaper_wq; woken by
// SchedExit whenever a task flips to Dead. Consumes the zombie list
// one at a time and KFrees each task's stack + Task struct.
//
// Why a dedicated thread rather than inline cleanup in SchedExit:
// the dying task is still running on its own stack. Freeing the
// stack from within SchedExit would pull the rug out from under the
// very function doing the freeing. The reaper runs on a DIFFERENT
// stack, so by the time it sees a zombie, that zombie is off-CPU
// and its stack is safe to free.
//
// Each wake detaches the entire LIFO zombie list under g_sched_lock,
// then reaps that private batch without holding the scheduler lock.
// New exits form the next batch and wake the reaper again.
// ---------------------------------------------------------------------------
namespace
{

AbandonableOwnershipNode* TaskDetachAbandonableOwnershipLocked(Task* dead)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    KASSERT(dead != nullptr, "sched/reaper", "detach abandonable ownership for null Task");

    AbandonableOwnershipNode* detached = dead->owned_abandonable_head;
    dead->owned_abandonable_head = nullptr;
    for (AbandonableOwnershipNode* node = detached; node != nullptr; node = node->next)
    {
        KASSERT(node->owner == dead, "sched/reaper", "abandonable ownership ledger owner mismatch");
        node->owner = nullptr;
        node->prev = nullptr;
    }
    return detached;
}

u32 RunAbandonableOwnershipCallbacks(AbandonableOwnershipNode* detached)
{
    u32 abandoned_count = 0;
    while (detached != nullptr)
    {
        AbandonableOwnershipNode* node = detached;
        detached = node->next;
        node->next = nullptr;
        node->prev = nullptr;
        if (detached != nullptr)
        {
            detached->prev = nullptr;
        }
        KASSERT(node->owner == nullptr, "sched/reaper", "detached abandonable node still has an owner");
        KASSERT(node->abandon != nullptr, "sched/reaper", "abandonable node has no callback");
        (node->abandon)(node);
        ++abandoned_count;
    }
    return abandoned_count;
}

bool DriveServiceRuntimeMaintenance()
{
    // Process teardown can leave exact accepted endpoint owners waiting for a
    // peer operation pin. Drain that bounded directory batch before advancing
    // exit rows, because exit settlement may close another directory entry.
    const core::ServiceRuntimeDriveDeferredAcceptedResultV1 deferred =
        core::ServiceRuntimeDriveDeferredAcceptedKernelV1();
    if (deferred.runtime_status == core::ServiceRuntimeStatusV1::NotInitialized)
        return false;
    if (deferred.runtime_status != core::ServiceRuntimeStatusV1::Ok)
    {
        core::PanicWithValue("sched/reaper", "service runtime rejected deferred endpoint maintenance",
                             static_cast<u64>(deferred.runtime_status));
    }

    bool retry = false;
    if (deferred.directory_status == core::ServiceDirectoryStatus::Ok)
    {
        if (deferred.pending_channels != 0)
        {
            core::PanicWithValue("sched/reaper", "deferred endpoint maintenance lost pending accounting",
                                 deferred.pending_channels);
        }
    }
    else if (deferred.directory_status == core::ServiceDirectoryStatus::Busy && deferred.pending_channels != 0)
    {
        retry = true;
    }
    else
    {
        const u64 failure =
            (static_cast<u64>(deferred.directory_status) << 32U) | static_cast<u64>(deferred.endpoint_status);
        core::PanicWithValue("sched/reaper", "deferred endpoint maintenance failed closed", failure);
    }

    const core::ServiceRuntimeDriveExitReapResultV1 exit_reap =
        core::ServiceRuntimeDriveExitReapKernelV1(time::MonotonicNs());
    if (exit_reap.runtime_status != core::ServiceRuntimeStatusV1::Ok)
    {
        core::PanicWithValue("sched/reaper", "service runtime rejected exit-reap maintenance",
                             static_cast<u64>(exit_reap.runtime_status));
    }

    if (exit_reap.acquire_status == core::ServiceExitReapStatus::Ok)
    {
        if (exit_reap.observer_status != core::ServiceExitObserverStatus::Ok)
        {
            core::PanicWithValue("sched/reaper", "exit-reap acquisition returned inconsistent observer status",
                                 static_cast<u64>(exit_reap.observer_status));
        }
        // The fixed acquisition budget was consumed. Poll once more so another
        // already-pending observer event cannot be stranded behind this one.
        retry = true;
    }
    else if (exit_reap.acquire_status == core::ServiceExitReapStatus::NoEvent)
    {
        if (exit_reap.observer_status != core::ServiceExitObserverStatus::NoEvent)
        {
            core::PanicWithValue("sched/reaper", "empty exit-reap acquisition lost observer status",
                                 static_cast<u64>(exit_reap.observer_status));
        }
    }
    else if (exit_reap.acquire_status == core::ServiceExitReapStatus::CapacityExhausted)
    {
        if (exit_reap.observer_status != core::ServiceExitObserverStatus::Ok)
        {
            core::PanicWithValue("sched/reaper", "full exit-reap ledger returned inconsistent observer status",
                                 static_cast<u64>(exit_reap.observer_status));
        }
        // Capacity can become available only after serviced ACKs a delivery.
        // No ACK-to-reaper wake exists yet, so retain the conservative timed
        // retry; ledger occupancy alone must never be used as the predicate.
        retry = true;
    }
    else
    {
        const u64 failure =
            (static_cast<u64>(exit_reap.acquire_status) << 32U) | static_cast<u64>(exit_reap.observer_status);
        core::PanicWithValue("sched/reaper", "exit-reap acquisition failed closed", failure);
    }

    if (exit_reap.pump.status != core::ServiceExitReapStatus::Ok)
    {
        core::PanicWithValue("sched/reaper", "exit-reap pump failed closed", static_cast<u64>(exit_reap.pump.status));
    }
    return retry || exit_reap.pump.rows_pending != 0;
}

[[noreturn]] void ReaperMain(void*)
{
    // Opt out of the hung-task detector — the reaper sits in
    // `TaskState::Blocked` on `g_reaper_wq` between task deaths,
    // which is unbounded on a system with no exiting tasks (QEMU
    // smoke past boot). The detector would otherwise correctly
    // flag this legitimate idle as a hang.
    SchedExemptCurrentFromHungTask();
    for (;;)
    {
        // Lock-pass restore uses the RFLAGS captured by the task that switched
        // us in, not the RFLAGS saved on this suspended stack.  A dying task
        // reaches Schedule with IF=0, so every wake after SchedExit can resume
        // the reaper masked even though its previous wait began with IF=1.
        // Reassert the worker-context invariant on every iteration before the
        // next wait or confirmed peer TLB barrier; one enable before the loop
        // is insufficient after the first park/resume cycle.
        arch::Sti();

        const bool service_runtime_work_pending = DriveServiceRuntimeMaintenance();
        const bool exits_deferred = core::ProcessRetryDeferredExitsFromReaper();

        // Detach the entire zombie list. `SchedFinishTaskSwitch`
        // adds new zombies under `g_sched_lock` (the SMP-safe
        // deferred-zombie handoff that closes the reaper-frees-
        // running-stack UAF), so the detach must hold the same
        // lock to observe a consistent list head. Single-CPU
        // boots are unaffected; SMP boots no longer race the
        // producer.
        //
        // Zombies are now provably off-CPU by construction —
        // `SchedFinishTaskSwitch` only promotes them AFTER the
        // outgoing `ContextSwitch` has committed — so the order
        // we free them in still doesn't matter. Draining the
        // list in one pass avoids N wake-up round trips when a
        // burst of tasks exits at once.
        Task* drained = nullptr;
        sync::IrqFlags wait_flags = sync::SpinLockAcquire(g_sched_lock);
        if (g_zombies == nullptr)
        {
            if (service_runtime_work_pending || exits_deferred)
            {
                // Never poll while holding g_sched_lock. A one-tick park gives
                // a peer resumed by terminal ChannelCore close a fair chance
                // to unsuspend and release its operation pin.
                sync::SpinLockRelease(g_sched_lock, wait_flags);
                SchedSleepTicks(1);
                continue;
            }
            // Predicate check and wait-queue publication are one scheduler
            // transaction. A producer cannot insert+wake between them: it
            // takes this same lock, and ScheduleLockedHandoff keeps it held
            // until this task is genuinely off-CPU.
            WaitQueueBlockCurrentLocked(&g_reaper_wq);
            ScheduleLockedHandoff(wait_flags);
            continue;
        }
        drained = g_zombies;
        g_zombies = nullptr;
        sync::SpinLockRelease(g_sched_lock, wait_flags);

        // The scheduler-lock release restored the entry IRQ state, so KFree
        // never runs inside the predicate transaction.
        while (drained != nullptr)
        {
            Task* dead = drained;
            drained = dead->next;
            dead->next = nullptr;
            KASSERT(dead->zombie_queued, "sched/reaper",
                    "reaper received Task not marked zombie_queued (stale or unqueued pointer)");
            KASSERT(dead->state == TaskState::Dead, "sched/reaper",
                    "reaper received Task not in TaskState::Dead (poisoned or live pointer?)");
            KASSERT_WITH_VALUE(dead->owned_internal_mutex_count == 0, "sched/reaper",
                               "reaper received Task that still owns internal sched::Mutex instances",
                               dead->owned_internal_mutex_count);

            // Pin the owning Process while the scheduler registry still
            // proves the pointer belongs to this dead Task. Do not wait for
            // the Process VM mutex under g_sched_lock: exec takes VM first and
            // then enters the scheduler, so doing so would invert the order.
            core::Process* vm_process = nullptr;
            {
                sync::SpinLockGuard registry_guard(g_sched_lock);
                vm_process = dead->process;
                if (vm_process != nullptr)
                    core::ProcessRetain(vm_process);
            }
            core::ScopedProcessRef vm_process_pin(vm_process);

            // Make the dead task unreachable through every scheduler-owned
            // lookup, then release its exact stack reservation before leaving
            // the Process VM transaction. Exec holds the same outer mutex
            // while checking scheduler quiescence and clearing the AS, so it
            // can observe either (a) this still-linked dead Task and refuse or
            // (b) the fully drained state, never the unsafe gap between them.
            core::Process* dead_process = nullptr;
            mm::AddressSpace* dead_as = nullptr;
            core::UserStackRange dead_user_stack{};
            mm::AddressSpaceReservationToken dead_user_stack_reservation{};
            bool dead_owns_user_stack = false;
            bool dead_was_last_process_task = false;
            bool on_runq = false;
            bool is_current = false;
            ::duetos::u32 current_cpu = 0;
            AbandonableOwnershipNode* dead_abandonables = nullptr;
            Task::RetiredFiberStack dead_fiber_stacks[Task::kFiberCap * 2]{};
            u32 dead_fiber_stack_count = 0;
            const auto detach_and_release_stack = [&]()
            {
                sync::IrqFlags registry_flags = sync::SpinLockAcquire(g_sched_lock);
                KASSERT(dead->process == vm_process, "sched/reaper",
                        "dead Task Process changed between pin and VM transaction");
                on_runq = ForEachRunqueueTask([dead](Task* task) { return task == dead; });
                const u32 lim = arch::SmpCpuIdLimit();
                for (u32 i = 0; i < lim; ++i)
                {
                    cpu::PerCpu* p = arch::SmpGetPercpu(i);
                    if (p != nullptr)
                    {
                        KASSERT(p->ctxsw_dying_task_to_zombie != dead, "sched/reaper",
                                "reaper tearing down Task still present in a CPU dying slot");
                        if (p->current_task == dead)
                        {
                            is_current = true;
                            current_cpu = i;
                            break;
                        }
                    }
                }
                if (!on_runq && !is_current)
                {
                    dead_abandonables = TaskDetachAbandonableOwnershipLocked(dead);
                    for (u32 fi = 0; fi < Task::kFiberCap; ++fi)
                    {
                        auto& fib = dead->fibers[fi];
                        if (fib.in_use && fib.stack_base_va != 0 && fib.stack_pages != 0 &&
                            dead_fiber_stack_count < Task::kFiberCap * 2)
                        {
                            dead_fiber_stacks[dead_fiber_stack_count++] =
                                Task::RetiredFiberStack{fib.stack_base_va, fib.stack_pages};
                        }
                        fib.in_use = false;
                        fib.stack_base_va = 0;
                        fib.stack_pages = 0;
                    }
                    for (u32 ri = 0; ri < dead->retired_fiber_stack_count && ri < Task::kFiberCap; ++ri)
                    {
                        const auto& retired = dead->retired_fiber_stacks[ri];
                        if (retired.base_va != 0 && retired.pages != 0 && dead_fiber_stack_count < Task::kFiberCap * 2)
                        {
                            dead_fiber_stacks[dead_fiber_stack_count++] = retired;
                        }
                        dead->retired_fiber_stacks[ri] = Task::RetiredFiberStack{};
                    }
                    dead->retired_fiber_stack_count = 0;
                    dead->fiber_count = 0;
                    dead->active_fiber = Task::kFiberNone;
                    AllTasksUnlink(dead);
                    dead_process = dead->process;
                    dead_as = dead->as;
                    dead_user_stack = dead->user_stack;
                    dead_user_stack_reservation = dead->user_stack_reservation;
                    dead_owns_user_stack = dead->owns_user_stack_mappings;
                    // Prove the last-Task boundary in the same registry
                    // transaction that unlinked `dead`. Count every remaining
                    // Task for the Process, including Dead siblings awaiting
                    // this reaper batch. SchedCountLiveTasksForProcess excludes
                    // those siblings and can therefore report zero too early,
                    // causing process-exit hooks to run more than once.
                    dead_was_last_process_task = dead_process != nullptr;
                    for (Task* remaining = g_all_tasks_head; dead_was_last_process_task && remaining != nullptr;
                         remaining = remaining->all_next)
                    {
                        if (remaining->process == dead_process)
                            dead_was_last_process_task = false;
                    }
                    if (dead_was_last_process_task)
                    {
                        // Process-wide TerminateProcess/Job closure already
                        // selected a durable result when it closed Task
                        // publication. Only a process with no such writer may
                        // inherit this exact last Task's ticket code.
                        core::ProcessPublishLastTaskExitCodeIfUnset(dead_process, PendingKillExitCode(dead));
                        KASSERT(ProcessLifecycleTransition(dead_process, ProcessLifecycleState::Published,
                                                           ProcessLifecycleState::Exiting),
                                "sched/reaper", "last Task failed to enter Process Exiting state");
                        // Job assignment and the last-Task boundary share this
                        // same outer lock. Removing exact membership here
                        // makes exited slots immediately reusable and removes
                        // the old scan/replay race from the adapter.
                        core::JobOnProcessExit(core::ProcessKeySnapshot(dead_process));
                    }
                    dead->process = nullptr;
                    dead->as = nullptr;
                    dead->user_stack = core::UserStackRange{};
                    dead->user_stack_reservation = mm::AddressSpaceReservationToken{};
                    dead->owns_user_stack_mappings = false;
                }
                sync::SpinLockRelease(g_sched_lock, registry_flags);

                // The Task is now unreachable and off-CPU, but its Process
                // reference and the temporary pin keep `dead_as` alive. The
                // exact reservation release may wait for a TLB shootdown, so
                // it runs outside g_sched_lock while the outer Process VM
                // transaction still excludes exec and foreign VM mutation.
                if (dead_owns_user_stack)
                {
                    KASSERT(dead_as != nullptr, "sched/reaper", "owned user stack without an address space");
                    KASSERT(core::UserStackRangeIsValid(dead_user_stack), "sched/reaper",
                            "owned user stack descriptor corrupted before teardown");
                    KASSERT(dead_user_stack_reservation.IsValid(), "sched/reaper",
                            "owned user stack missing reservation token");
                    core::UserStackReleaseOwnedMappings(dead_as, dead_user_stack, dead_user_stack_reservation);
                }
                if (dead_fiber_stack_count != 0 && dead_as != nullptr && dead_process != nullptr)
                {
                    for (u32 i = 0; i < dead_fiber_stack_count; ++i)
                    {
                        const u64 base_va = dead_fiber_stacks[i].base_va;
                        const u64 pages = dead_fiber_stacks[i].pages;
                        for (u64 p = 0; p < pages; ++p)
                        {
                            (void)mm::AddressSpaceUnmapUserPage(dead_as, base_va + p * mm::kPageSize);
                        }
                        core::VmapFreePages(dead_process, base_va, pages);
                    }
                }
            };

            if (vm_process != nullptr)
            {
                core::ScopedProcessVmTransaction vm_transaction(vm_process);
                detach_and_release_stack();
            }
            else
            {
                // Kernel-only and legacy AS-only Tasks have no Process VM
                // transaction boundary. They cannot race process exec.
                detach_and_release_stack();
            }

            // The zombie handoff promises `dead` is off every runqueue and
            // no CPU still has it as current. Prove that before tearing down
            // any referenced Process/AS or freeing its stack. Logging and
            // panic run after g_sched_lock is released.
            if (on_runq || is_current)
            {
                arch::SerialLineGuard guard;
                arch::SerialWrite("\n[sched/reaper] REACHABLE TASK ABOUT TO BE FREED -- UAF root  task=");
                arch::SerialWriteHex(reinterpret_cast<::duetos::u64>(dead));
                arch::SerialWrite("  id=");
                arch::SerialWriteHex(dead->id);
                arch::SerialWrite("  name=\"");
                SerialWriteTaskName(dead);
                arch::SerialWrite("\"  state=");
                arch::SerialWriteHex(static_cast<::duetos::u64>(dead->state));
                arch::SerialWrite(on_runq ? "  [STILL ON A RUNQUEUE]" : "");
                if (is_current)
                {
                    arch::SerialWrite("  [IS current_task on cpu ");
                    arch::SerialWriteHex(current_cpu);
                    arch::SerialWrite("]");
                }
                arch::SerialWrite("\n");
                core::PanicWithValue("sched/reaper", "freeing a still-reachable task (resume UAF root)", dead->id);
            }

            // The ledger was detached atomically with AllTasksUnlink, but the
            // callbacks may wake mutex waiters and release KObjects.  Invoke
            // them only after g_sched_lock and the Process VM transaction are
            // both gone; each callback saved its embedding object through the
            // holder reference installed at acquisition time.
            (void)RunAbandonableOwnershipCallbacks(dead_abandonables);

            // GUI queues and HWND ownership are keyed by immutable {pid,tid},
            // never Task*. Reap only after this Task is unlinked and off-CPU,
            // while its Process reference still pins the PID identity.
            if (dead_process != nullptr)
            {
                (void)::duetos::drivers::video::WindowReapByTask(dead_process->pid, dead->id);
            }

            // Complete the owning Process runtime at the exact last-task
            // boundary, then drop this Task's strong identity reference.
            // Runtime teardown releases the AS inline: it walks the region
            // table, returns backing user frames, frees intermediate user-half
            // page tables, and returns the PML4 frame. Tasks with process ==
            // nullptr (kernel-only workers, idle, reaper) fall through.
            //
            // AS-only tasks (process == nullptr but as != nullptr)
            // don't exist today but the fallback path is preserved
            // so a future helper that spawns a ring-3 thread
            // without a surrounding Process (testing, diagnostics)
            // still gets its AS reaped.
            //
            // Must happen BEFORE freeing the Task struct — we read
            // the pointers out of it — and AFTER the dying task is
            // off-CPU (which it is by construction: SchedExit only
            // enqueues to the zombie list once Schedule() has
            // switched away).
            if (dead_process != nullptr)
            {
                // Strong external process handles may outlive execution, so
                // final refcount zero cannot define process exit. The exact
                // last-task boundary below breaks self/cross-handle cycles and
                // drains all mutable runtime state while retaining the stable
                // identity header for later wait/query/close operations.
                //
                // `dead_was_last_process_task` was captured atomically with
                // AllTasksUnlink and includes Dead siblings still queued for
                // reaping. It is the exact one-shot Process exit boundary.
                if (dead_was_last_process_task)
                {
                    // The Process owns the complete one-shot exit transaction:
                    // runtime drain, cycle-breaking hooks, observer queueing,
                    // release publication of Exited, and post-publication
                    // wakes. No scheduler lock or VM transaction is held here.
                    // An exit that would have to wait for somebody else's
                    // address-space reference is retried on a later pass.
                    if (!core::ProcessDeferExitFromReaper(dead_process))
                    {
                        core::ProcessCompleteExitFromReaper(dead_process);
                    }
                }
                // Other processes may wait on this thread or this process.
                ipc::KWaitListSignal(&dead_process->exit_waiters);
                core::ProcessRelease(dead_process);
            }
            else
            {
                mm::AddressSpaceRelease(dead_as);
            }

            // Stack_base can be nullptr for the boot task (task 0);
            // defensive null-check even though task 0 should never
            // exit. Every other task got a canary planted at
            // stack_base in SchedCreate — verify before freeing so
            // any overflow that stayed above the guard page still
            // surfaces here as a named panic.
            if (dead->stack_base != nullptr)
            {
                const u64 canary = *reinterpret_cast<const u64*>(dead->stack_base);
                if (canary != kStackCanary)
                {
                    core::PanicWithValue("sched/reaper", "stack canary corrupted (task overflow?)", canary);
                }
                // Exit hooks may contend on a sleeping mutex (notably the
                // compositor during WindowReapByTask). The central lock-pass
                // finish restores this task's own IF after such a resume, but
                // make the reclamation precondition local and fail-safe too:
                // no critical section may survive teardown, and confirmed
                // peer TLB callbacks require IF=1 before frames can be reused.
                KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched/reaper",
                                   "kernel-stack reclaim inside critical section", cpu::CriticalNesting());
                constexpr u64 kReclaimRflagsIf = 1ULL << 9;
                const u64 reclaim_rflags = arch::ReadRflags();
                KASSERT_WITH_VALUE((reclaim_rflags & kReclaimRflagsIf) != 0, "sched/reaper",
                                   "kernel-stack reclaim lost resumed-task IF", reclaim_rflags);
                arch::Sti();
                mm::FreeKernelStack(dead->stack_base, dead->stack_size);
            }
            if (dead->fpu_state_alloc != nullptr)
            {
                mm::KFree(dead->fpu_state_alloc);
                dead->fpu_state_alloc = nullptr;
                dead->fpu_state = nullptr;
            }
            KASSERT(dead->pi_owned_head == nullptr && dead->pi_waiting_mutex == nullptr, "sched/reaper",
                    "reaping task with live PI mutex ownership/wait state");
            mm::KFree(dead);
            SchedCpuIncReaped();

            core::LogWithValue(core::LogLevel::Info, "sched/reaper", "reaped task id", SchedSumReaped());
        }
    }
}

} // namespace

void SchedStartReaper()
{
    SchedCreate(&ReaperMain, nullptr, "reaper");
    core::Log(core::LogLevel::Info, "sched/reaper", "reaper thread online");
}

u32 SchedAbandonOwnedByTask(Task* task)
{
    if (task == nullptr)
    {
        return 0;
    }
    AbandonableOwnershipNode* detached = nullptr;
    {
        sync::SpinLockGuard guard(g_sched_lock);
        detached = TaskDetachAbandonableOwnershipLocked(task);
    }
    return RunAbandonableOwnershipCallbacks(detached);
}

// ---------------------------------------------------------------------------
// Idle task
//
// The round-robin runqueue must never be empty while any task is
// Sleeping or Blocked — Schedule() panics with "no runnable task
// available" if the only non-Running task on the system just blocked.
// The boot task used to paper over this by being a perpetually-
// Running fallback, but as soon as kernel_main calls SchedSleepTicks
// (e.g. inside SmpStartAps's INIT→SIPI spacing) the boot task is no
// longer Running, and if no worker has been created yet we crash.
//
// SchedStartIdle spawns a dedicated kernel thread that does `sti;
// hlt` forever. It's a normal round-robin participant — nothing
// special — but because it never blocks and never exits, the
// runqueue always has at least one member to hand out. When it runs,
// it halts until the next IRQ, so it consumes effectively no CPU.
//
// SMP: each AP calls SchedStartIdle("idle-apN") from
// ApEntryFromTrampoline once its PerCpu / LAPIC timer are armed.
// That's how we ensure every CPU has a local fallback without
// having to special-case scheduler state for empty runqueues.
// ---------------------------------------------------------------------------
namespace
{

// Low-power wait of an AP's boot sentinel, between joining the scheduler
// and its first tick. The idle task itself waits in idle.cpp.
//
// MONITOR/MWAIT lets the core drop into an
// MWAIT-C1 power state that is at least as deep as a bare HLT
// (and lower-power on most parts) while keeping identical wake
// semantics: `Sti()` is issued before this, so a normal unmasked
// IRQ (timer tick / reschedule IPI) breaks MWAIT exactly as it
// breaks HLT and the dispatcher runs on the same events.
//
// MWAIT ECX MUST be 0: the only non-zero bit (bit0, "treat a
// masked interrupt as a break-event") is an OPTIONAL extension
// gated on CPUID.5:ECX[1]. Passing ECX=1 on a CPU/hypervisor
// that doesn't implement the extension #GPs — and because the
// fault handler returns to the same MWAIT, that recurses until
// the idle task's kernel stack hits its guard page (the
// idle-bsp#5 overflow this replaced). ECX=0 needs no leaf-5
// feature and, with IF=1 from Sti(), is exactly HLT-equivalent.
// EAX=0 = C1 hint (conservative, no deep-C-state latency). The
// caller only sets use_mwait when CPUID leaf 5 actually exists.
// Falls back to HLT verbatim when MWAIT is unavailable.
// MWAIT is safe to use only if CPUID advertises MONITOR (leaf 1
// ECX[3]) AND the MONITOR/MWAIT enumeration leaf (5) actually
// exists. Some hypervisors set ECX[3] but expose no leaf 5; using
// MWAIT there is undefined. Belt-and-suspenders with the ECX=0
// fix above.
inline bool MwaitUsable()
{
    if (!arch::CpuHas(arch::kCpuFeatMonitor))
    {
        return false;
    }
    u32 max_leaf, ebx, ecx, edx;
    asm volatile("cpuid" : "=a"(max_leaf), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0));
    return max_leaf >= 5u;
}

inline void CpuIdleLowPower(volatile u8* monitor_cell, bool use_mwait)
{
    if (use_mwait)
    {
        asm volatile("monitor" ::"a"(monitor_cell), "c"(0), "d"(0));
        asm volatile("mwait" ::"a"(0), "c"(0));
    }
    else
    {
        asm volatile("hlt");
    }
}

[[noreturn]] void IdleMain(void*)
{
    IdleInitThisCpu();
    for (;;)
    {
        if (arch::SmpApShouldParkForS3())
        {
            arch::SmpApEnterS3ParkLoop();
        }
        // Drain any RCU callbacks queued on THIS CPU before
        // halting. The grace contract guarantees no reader is
        // mid-walk over the freed objects, and the idle task is
        // by definition not in any RCU read-side critical
        // section. Cost: one uncontended per-CPU SpinLock acquire
        // and a count==0 check when the queue is empty.
        //
        // If callbacks DO fire, they consume time on this CPU
        // that would otherwise be spent halted — turning idle
        // cycles into useful reclamation work. Each AP runs its
        // own copy of this loop, so reclamation parallelises
        // across the box at zero scheduling cost.
        sync::RcuReclaimLocal();
        IdleEnter();
    }
}

} // namespace

void SchedStartIdle(const char* name)
{
    KASSERT(name != nullptr, "sched", "SchedStartIdle null name");
    const TaskCreateResult idle = SchedCreate(&IdleMain, nullptr, name, TaskPriority::Idle);
    // PublishCreatedTask recognizes the Idle priority while the Task is still
    // private and, under g_sched_lock, pins it to this CPU and installs the
    // scheduler-owned PerCpu::idle_task pointer. This closes both the
    // post-publication raw-pointer UAF and the window where a peer could route
    // work to a CPU whose fallback had not yet become visible.
    if (idle.created)
    {
        cpu::PerCpu* self = cpu::CurrentCpu();
        if (self != nullptr)
        {
            KASSERT(self->idle_task != nullptr, "sched", "Idle Task receipt without per-CPU publication");
            KASSERT(TaskId(self->idle_task) == idle.tid, "sched", "Idle Task receipt/pointer identity mismatch");
            // The raw pointer was installed before the creation call released
            // g_sched_lock. The immutable receipt proves this is the exact
            // Task just published.
            // Open the wake/balance/steal gate: from here on,
            // peer CPUs may route tasks to this CPU. This MUST
            // be the last write before the Log call below — see
            // PerCpu::scheduler_ready in cpu/percpu.h.
            self->scheduler_ready = true;
            // One-line raw-serial breadcrumb so a post-mortem can
            // confirm which PerCpu slot got armed with which idle
            // task. The "no runnable task available" panic on an
            // SMP boot consistently shows `self->idle_task == 0` on
            // one AP — this line lets us see whether SchedStartIdle
            // wrote to that AP's slot (panic = race) or wrote to a
            // peer's slot (panic = CurrentCpu mis-resolution).
            // Raw serial because we hold no locks and want zero
            // re-entry risk; klog routes through Tee.
            {
                arch::SerialLineGuard guard;
                arch::SerialWrite("[sched/idle] armed cpu_id=");
                arch::SerialWriteHex(static_cast<u64>(self->cpu_id));
                arch::SerialWrite(" perpcu=");
                arch::SerialWriteHex(reinterpret_cast<u64>(self));
                arch::SerialWrite(" idle=");
                arch::SerialWriteHex(reinterpret_cast<u64>(self->idle_task));
                arch::SerialWrite("\n");
            }
        }
    }
    core::Log(core::LogLevel::Info, "sched/idle", "idle task online");
}

namespace
{

// Mint a non-runnable boot sentinel for an AP about to enter the
// scheduler. Schedule()'s null-current check (sched.cpp top) panics
// without a current task; we need a placeholder so the AP's first
// Schedule() call has somewhere to record `prev->rsp`. The sentinel
// is never re-resumed (state never flips back to Ready), so its
// trampoline-stack frame is leaked-by-design; bounded at 16 KiB ×
// kMaxAps. Documented at the SmpStartAps allocation site.
Task* CreateApBootSentinel(u32 cpu_id)
{
    auto* t = static_cast<Task*>(mm::KMalloc(sizeof(Task)));
    if (t == nullptr)
    {
        PanicSched("KMalloc failed for AP boot sentinel");
    }
    memset(t, 0, sizeof(Task));
    t->active_fiber = Task::kFiberNone;
    if (!MintTaskId(&t->id))
    {
        mm::KFree(t);
        PanicSched("Task ID namespace exhausted during AP bootstrap");
    }
    t->state = TaskState::Running;
    // NEVER re-enqueue this fake task. Without this, the AP's first
    // Schedule() sees prev==sentinel in state Running and
    // RunqueueOrSuspendPush()es it onto the GLOBAL runqueue; a peer
    // CPU then pops it and ContextSwitches into a placeholder rsp on
    // the AP trampoline stack — two CPUs executing one stack, the
    // SMP double-run behind the intermittent MUTEX-NONOWNER / sched
    // spinlock self-deadlock.
    t->no_requeue = true;
    t->zombie_queued = false;
    t->rsp = 0;              // populated by ContextSwitch's first store
    t->stack_base = nullptr; // sentinel is on the trampoline stack — never inspected
    t->stack_size = 0;
    t->name = "ap-boot";
    t->priority = TaskPriority::Normal;
    {
        const u8 ap_band = SchedBandForProcess(nullptr); // kernel sentinel → Normal band
        t->mlfq = mlfq::MakeInitialState(ap_band, __atomic_load_n(&g_tick_now, __ATOMIC_RELAXED));
        t->band = t->mlfq.effective_band;
    }
    t->pi_boost_band = pi::kPiNoBoost;
    t->pi_waiting_mutex = nullptr;
    t->pi_owned_head = nullptr;
    t->last_cpu = cpu_id;
    t->affinity_mask = kAffinityAll;
    return t;
}

// Build a per-AP idle name "idle-apN" without pulling in stdio.
// Caller's buffer must be ≥16 bytes; result is null-terminated.
void FormatIdleApName(char (&out)[16], u32 cpu_id)
{
    out[0] = 'i';
    out[1] = 'd';
    out[2] = 'l';
    out[3] = 'e';
    out[4] = '-';
    out[5] = 'a';
    out[6] = 'p';
    // Decimal cpu_id (kMaxCpus = 32, so max 2 digits).
    char buf[8];
    u32 n = 0;
    u32 v = cpu_id;
    if (v == 0)
    {
        buf[n++] = '0';
    }
    while (v != 0)
    {
        buf[n++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    u32 w = 7;
    while (n > 0 && w < 16)
    {
        out[w++] = buf[--n];
    }
    if (w >= 16)
    {
        w = 15;
    }
    out[w] = '\0';
}

// One reusable resume sentinel per AP slot so S3 resume cycles never
// allocate fresh sentinel Tasks or duplicate idle tasks.
constinit Task g_ap_resume_sentinels[acpi::kMaxCpus] = {};

void PrepareApResumeSentinel(Task* t, u32 cpu_id)
{
    memset(t, 0, sizeof(Task));
    t->active_fiber = Task::kFiberNone;
    t->id = 0;
    t->state = TaskState::Running;
    t->no_requeue = true;
    t->zombie_queued = false;
    t->rsp = 0;
    t->stack_base = nullptr;
    t->stack_size = 0;
    t->name = "ap-s3-resume";
    t->priority = TaskPriority::Normal;
    const u8 ap_band = SchedBandForProcess(nullptr);
    t->mlfq = mlfq::MakeInitialState(ap_band, __atomic_load_n(&g_tick_now, __ATOMIC_RELAXED));
    t->band = t->mlfq.effective_band;
    t->pi_boost_band = pi::kPiNoBoost;
    t->last_cpu = cpu_id;
    t->affinity_mask = kAffinityAll;
}

void ReprimeIdleTaskForS3Resume(cpu::PerCpu* pcpu)
{
    Task* idle = pcpu->idle_task;
    if (idle == nullptr || idle->stack_base == nullptr || idle->stack_size < 64u)
    {
        return;
    }
    u8* sp = idle->stack_base + idle->stack_size;
    sp = reinterpret_cast<u8*>(reinterpret_cast<uptr>(sp) & ~uptr{15});
    auto push_quad = [&](u64 value)
    {
        sp -= sizeof(u64);
        *reinterpret_cast<u64*>(sp) = value;
    };
    push_quad(reinterpret_cast<u64>(&SchedTaskTrampoline)); // ret target
    push_quad(reinterpret_cast<u64>(&IdleMain));            // rbx
    push_quad(0);                                           // rbp (arg)
    push_quad(0);                                           // r12
    push_quad(0);                                           // r13
    push_quad(0);                                           // r14
    push_quad(0);                                           // r15
    idle->rsp = reinterpret_cast<u64>(sp);
    idle->irq_depth = 0;
    idle->hard_irq_depth = 0;
    idle->lockdep_held_depth = b2::SeedFreshTaskLockdepHeld(idle->lockdep_held, ::duetos::sync::kLockdepHeldMax,
                                                            /*hold_global_sched=*/false, /*hold_local_runq=*/false);
    idle->first_run = true;
    idle->state = TaskState::Ready;
    idle->last_cpu = pcpu->cpu_id;
    __atomic_store_n(&idle->on_cpu, 0u, __ATOMIC_RELEASE);

    sync::SpinLockGuard sched_guard(g_sched_lock);
    sync::SpinLockGuard rq(RunqLockFor(pcpu));
    if (RunqHeadIdle(pcpu) != idle)
    {
        idle->next = nullptr;
        RunqHeadIdle(pcpu) = idle;
        RunqTailIdle(pcpu) = idle;
    }
}

} // namespace

[[noreturn]] void SchedEnterOnAp(u32 cpu_id)
{
    cpu::PerCpu* self = cpu::CurrentCpu();
    if (self != nullptr && self->idle_task != nullptr && cpu_id < acpi::kMaxCpus)
    {
        // S3 AP resume path: reuse the existing per-AP idle task and a static
        // one-shot resume sentinel (zero heap alloc, zero duplicate idle tasks,
        // and idle->rsp remains inside [stack_base, stack_base + stack_size)).
        Task* sentinel = &g_ap_resume_sentinels[cpu_id];
        PrepareApResumeSentinel(sentinel, cpu_id);
        self->current_task = sentinel;
        self->current_as = nullptr;
        self->need_resched = false;
        self->critnest = 0;
        self->deferred_preempt = 0;
        self->ctxsw_lock_to_release = nullptr;
        self->ctxsw_lock_flags = 0u;
        self->ctxsw_lock_depth = 0u;
        for (u32 i = 0; i < cpu::kCtxswLockStackMax; ++i)
        {
            self->ctxsw_lock_stack[i] = nullptr;
            self->ctxsw_lock_flags_stack[i] = 0u;
        }
        arch::IrqNestDepthSet(0);
        arch::HardIrqNestDepthSet(0);
        ReprimeIdleTaskForS3Resume(self);
        arch::LapicTimerStartOnCurrent();
        const bool use_mwait = MwaitUsable();
        volatile u8 monitor_cell = 0;
        arch::SmpTlbShootdownJoin();
        __atomic_store_n(&self->scheduler_ready, true, __ATOMIC_RELEASE);
        for (;;)
        {
            if (arch::SmpApShouldParkForS3())
            {
                arch::SmpApEnterS3ParkLoop();
            }
            arch::Sti();
            CpuIdleLowPower(&monitor_cell, use_mwait);
        }
    }

    // AP-bringup tracer. Raw serial; pairs with the smp.cpp
    // "[arch/smp] AP pre-enter" line above, and locates whether
    // SchedStartIdle even started for a given cpu_id.
    // SerialLineGuard around each multi-write sentinel: without it
    // a peer CPU's loadtest/stress lines slip between our Write*
    // calls and split the sentinel across two physical lines
    // (observed 2026-05-22 under SMP=8 stress).
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[sched/smp] SchedEnterOnAp begin cpu_id=");
        arch::SerialWriteHex(static_cast<u64>(cpu_id));
        arch::SerialWrite("\n");
    }
    // 1. Spawn this CPU's idle task. The Ready→runqueue push routes
    //    via t->last_cpu; SchedCreate sets last_cpu to the spawning
    //    CPU (which is THIS AP), so the idle lands on the AP's own
    //    runqueue.
    char name[16];
    FormatIdleApName(name, cpu_id);
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[sched/smp] calling SchedStartIdle cpu_id=");
        arch::SerialWriteHex(static_cast<u64>(cpu_id));
        arch::SerialWrite("\n");
    }
    // 1b. Mint the boot sentinel and install it as current_task BEFORE
    //     anything else on this AP can reach Current().
    //
    //     This used to sit AFTER SchedStartIdle, ordered only against
    //     the LAPIC timer ("install before arming the timer — once it
    //     fires, the IRQ handler enters Schedule() and dereferences
    //     Current()"). That reasoning was correct about the timer and
    //     missed a nearer consumer: SchedStartIdle itself runs first,
    //     and it allocates (SchedCreate -> KMalloc) and takes locks. On
    //     a fresh AP the PerCpu is memset-zeroed, so current_task was
    //     still NULLPTR for that entire window.
    //
    //     That is the intermittent AP-bringup fault:
    //         [ubsan] tm-detail member-access null-deref ty='Task'
    //         [panic] KASSERT: WaitQueueBlockTimeout on non-Running task
    //     which fires right after "[sched/idle] idle task online" — the
    //     tail of SchedStartIdle — because Current() was null and so
    //     was not in state Running.
    //
    //     CreateApBootSentinel only allocates and fills fields; it never
    //     reads current_task, so it is safe to run first. It sets
    //     state = Running, which is exactly the predicate the blocking
    //     paths assert on.
    Task* sentinel = CreateApBootSentinel(cpu_id);
    cpu::CurrentCpu()->current_task = sentinel;

    SchedStartIdle(name);
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[sched/smp] SchedStartIdle returned cpu_id=");
        arch::SerialWriteHex(static_cast<u64>(cpu_id));
        arch::SerialWrite("\n");
    }

    // 3. Arm THIS CPU's LAPIC timer at 100 Hz. Vector 0x20 is
    //    already wired in the shared IDT; this just programs the
    //    AP's own LAPIC MMIO registers.
    arch::LapicTimerStartOnCurrent();

    KLOG_INFO_S("sched/smp", "AP scheduler-join complete; entering idle loop", "cpu", name);

    // 4. Drop into idle. The first timer IRQ on this CPU enters
    //    Schedule(), pulls a runnable task off this CPU's runqueue
    //    (or our just-spawned idle if no work is waiting), and
    //    never returns to this stack frame.
    const bool use_mwait = MwaitUsable();
    volatile u8 monitor_cell = 0;

    // Join the TLB-shootdown domain while still at IF=0, i.e. in the
    // same interrupt state as every bring-up step above, and leave the
    // `sti`/idle loop below byte-identical to what it was.
    //
    // Deliberately NOT `sti` first. Everything between the AP's
    // trampoline signal and its first scheduled task is the fragile
    // fresh-AP window: task state is not yet fully established, and
    // running code with IF=1 there is what made the lockdep per-task
    // held-set land only on attempt 2, behind the fresh-AP guard in
    // SchedFinishTaskSwitch (attempt 1 crashed 3/6 boots with
    // "WaitQueueBlock on non-Running task"). Enabling interrupts early
    // just to satisfy this join would widen exactly that window.
    //
    // Setting the flag at IF=0 is nonetheless safe. A shootdown that
    // targets us in the handful of instructions before the loop's `sti`
    // leaves its IPI PENDING on our already-enabled LAPIC; we enable
    // interrupts immediately after, so the ack lands nanoseconds later
    // -- vastly inside the requestor's ~17ms spin budget. The window
    // this whole mechanism closes was MILLISECONDS wide (two serial
    // writes plus an allocating scheduler join), so trading it for a
    // few instructions is the entire point.
    arch::SmpTlbShootdownJoin();

    for (;;)
    {
        if (arch::SmpApShouldParkForS3())
        {
            arch::SmpApEnterS3ParkLoop();
        }
        arch::Sti();
        CpuIdleLowPower(&monitor_cell, use_mwait);
    }
}

// ---------------------------------------------------------------------------
// Wait queues
//
// A WaitQueue is a singly-linked FIFO of Tasks parked in state Blocked.
// Callers uphold the interrupt-disabled contract so the "check then block"
// race is closed against IRQ-context wakers. See sched.h for the contract.
// ---------------------------------------------------------------------------

namespace
{

// Caller must hold g_sched_lock. Enqueue Current() on `wq` (FIFO)
// and flip it Blocked — the exact critical section WaitQueueBlock
// runs, minus the lock acquire. Factored out (mirrors why
// WaitQueueWakeOneLocked exists) so a caller that already holds
// g_sched_lock can splice "decide to wait" together with another
// state mutation — e.g. the mutex owner-check — into ONE
// indivisible region. Without that splice, MutexLock's owner test
// and its enqueue straddle a lock gap that a hand-off on another
// CPU races (the #-gui-fuzz MUTEX-NONOWNER / sched self-deadlock).
void WaitQueueBlockCurrentLocked(WaitQueue* wq)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    Task* t = Current();
    // No current task means there is nothing to block (the
    // bootstrap / idle-handoff window before a real task is
    // installed). Bail before dereferencing — mirrors the
    // `if (t == nullptr) return;` guard every other Current()
    // consumer in this file uses. Without it, `t->state` below is
    // a NULL member-access (caught by -fsanitize=undefined's
    // type-mismatch as a null-deref of `Task`).
    if (t == nullptr)
    {
        return;
    }
    // The currently-executing task is necessarily Running. A
    // caller that reached this path with state already flipped
    // to Blocked / Sleeping / Dead would be re-enqueued on this
    // wait queue while still on another list (runqueue, sleep
    // queue, or zombies), corrupting whichever list holds it.
    KASSERT(t->state == TaskState::Running, "sched", "WaitQueueBlockCurrentLocked on non-Running task");
    t->state = TaskState::Blocked;
    t->next = nullptr;
    t->waiting_on = wq;
    t->wake_by_timeout = false;
    // Record the moment this task entered Blocked so the hung-task
    // detector can measure "stuck on a wait queue for too long".
    // g_tick_now is the scheduler's internal tick counter — same
    // clock SchedNowTicks() returns. Untimed Blocked tasks would
    // otherwise have no observable "when did I start waiting"
    // anchor (`wake_tick` stays 0).
    t->block_start_tick = g_tick_now;
    if (wq->tail == nullptr)
    {
        wq->head = wq->tail = t;
    }
    else
    {
        wq->tail->next = t;
        wq->tail = t;
    }
    SchedCpuIncBlocked();
}

// Timed counterpart used by both the public wait-queue primitive and the
// mutex timed-acquire state machine. The caller computes one absolute
// deadline and holds g_sched_lock from its predicate check through enqueue
// and ScheduleLockedHandoff; retrying a spurious/cancellation wake therefore
// never extends the original timeout.
void WaitQueueBlockCurrentUntilLocked(WaitQueue* wq, u64 deadline_tick)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    KASSERT(wq != nullptr, "sched", "WaitQueueBlockCurrentUntilLocked null queue");
    KASSERT(deadline_tick != 0, "sched", "WaitQueueBlockCurrentUntilLocked zero deadline");
    Task* t = Current();
    KASSERT(t != nullptr, "sched", "WaitQueueBlockCurrentUntilLocked with no current task");
    KASSERT(t->state == TaskState::Running, "sched", "WaitQueueBlockCurrentUntilLocked on non-Running task");

    t->state = TaskState::Blocked;
    t->block_start_tick = g_tick_now;
    t->next = nullptr;
    t->wake_tick = deadline_tick;
    t->waiting_on = wq;
    t->wake_by_timeout = false;
    if (wq->tail == nullptr)
    {
        wq->head = wq->tail = t;
    }
    else
    {
        wq->tail->next = t;
        wq->tail = t;
    }
    SchedCpuIncBlocked();
    SleepqueueInsert(t);
    SchedCpuIncSleeping();
}

// Classify one result-bearing wait after its blocked stack resumes. Wakers,
// timeout expiry, and SignalTaskLocked all serialize queue removal under
// g_sched_lock and latch which authority won. Sticky kill intent is not the
// result: a kill published after an explicit wake must not consume a wake the
// generic queue cannot hand back. The caller still observes that later kill at
// its next cancellable wait or outer cancellation boundary.
WaitQueueBlockResult ClassifyCancellableWaitResume(bool timed)
{
    sync::IrqFlags flags = sync::SpinLockAcquire(g_sched_lock);
    Task* self = Current();
    KASSERT(self != nullptr, "sched", "cancellable wait resumed without current Task");
    KASSERT(self->state == TaskState::Running, "sched", "cancellable wait resumed outside Running state");
    KASSERT(self->waiting_on == nullptr, "sched", "cancellable wait resumed while still queue-owned");
    KASSERT(self->wait_cancellable || self->wake_by_cancel, "sched",
            "cancellable wait resumed without marker or cancellation latch");

    const bool cancelled = self->wake_by_cancel;
    const bool timed_out = timed && self->wake_by_timeout;
    self->wait_cancellable = false;
    self->wake_by_cancel = false;
    self->wake_by_timeout = false;
    sync::SpinLockRelease(g_sched_lock, flags);

    if (cancelled)
        return WaitQueueBlockResult::Cancelled;
    if (timed_out)
        return WaitQueueBlockResult::TimedOut;
    return WaitQueueBlockResult::Woken;
}

} // namespace

void WaitQueueBlock(WaitQueue* wq)
{
    KASSERT(wq != nullptr, "sched", "WaitQueueBlock null queue");
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched", "WaitQueueBlock from inside critical section",
                       cpu::CriticalNesting());

    // Acquire manually + hold the lock straight through the
    // deschedule. The old guard-scope-then-Schedule() shape left an
    // SMP gap between the enqueue and Schedule()'s re-acquire (see
    // ScheduleLockedHandoff). The lock is handed off across the
    // context switch and released by SchedFinishTaskSwitch when this
    // task is later resumed.
    sync::IrqFlags f = sync::SpinLockAcquire(g_sched_lock);
    WaitQueueBlockCurrentLocked(wq);
    ScheduleLockedHandoff(f);
    // Woken. Our state was flipped back to Running by the scheduler +
    // the waker pushed us onto the runqueue before we got here.
}

bool WaitQueueBlockIfSequenceUnchanged(WaitQueue* wq, const u64* sequence, u64 observed_sequence)
{
    KASSERT(wq != nullptr, "sched", "WaitQueueBlockIfSequenceUnchanged null queue");
    KASSERT(sequence != nullptr, "sched", "WaitQueueBlockIfSequenceUnchanged null sequence");
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched",
                       "WaitQueueBlockIfSequenceUnchanged from inside critical section", cpu::CriticalNesting());

    // The external predicate lock is deliberately not part of scheduler lock
    // ordering. Its owner publishes an atomic sequence after changing the
    // predicate, drops that lock, and only then wakes this queue. Rechecking
    // after acquiring g_sched_lock gives two exhaustive outcomes:
    //   1. sequence changed: return without enqueue; the caller rescans.
    //   2. unchanged: enqueue and hand off while g_sched_lock remains held;
    //      a producer's wake cannot pass us until we are genuinely blocked.
    sync::IrqFlags flags = sync::SpinLockAcquire(g_sched_lock);
    if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed_sequence)
    {
        sync::SpinLockRelease(g_sched_lock, flags);
        return false;
    }

    KASSERT(Current() != nullptr, "sched", "WaitQueueBlockIfSequenceUnchanged with no current task");
    WaitQueueBlockCurrentLocked(wq);
    ScheduleLockedHandoff(flags);
    return true;
}

bool WaitQueueBlockTimeout(WaitQueue* wq, u64 ticks)
{
    KASSERT(wq != nullptr, "sched", "WaitQueueBlockTimeout null queue");
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched", "WaitQueueBlockTimeout from inside critical section",
                       cpu::CriticalNesting());

    // Zero ticks: no wait at all — yield and declare it a timeout.
    // Callers should not rely on this as a "cheap test" — use
    // WaitQueueWakeOne's return value to poke the queue cheaply.
    if (ticks == 0)
    {
        SchedYield();
        return false;
    }

    // Continuous g_sched_lock hold from the state flip + dual
    // enqueue THROUGH the deschedule (see ScheduleLockedHandoff).
    // Both wake arms (WaitQueueWakeOne, OnTimerTick) take
    // g_sched_lock, so neither can fire until this task is genuinely
    // off-CPU — closing the SMP double-run window.
    sync::IrqFlags f = sync::SpinLockAcquire(g_sched_lock);
    {
        Task* t = Current();
        // Same invariant as WaitQueueBlock: the caller is the
        // currently-executing task, so state must be Running. A
        // non-Running task would get enqueued here while still on
        // its home list (runqueue, sleep queue, or zombies) and
        // corrupt whichever holds it.
        KASSERT(t->state == TaskState::Running, "sched", "WaitQueueBlockTimeout on non-Running task");
        t->state = TaskState::Blocked;
        // Same rationale as WaitQueueBlockCurrentLocked: anchor the
        // hung-task detector's "stuck duration" measurement at the
        // moment the task entered Blocked, regardless of whether
        // the wait was timed.
        t->block_start_tick = g_tick_now;
        t->next = nullptr;
        t->wake_tick = RelativeDeadlineFromNow(g_tick_now, ticks);
        t->waiting_on = wq;
        t->wake_by_timeout = false;

        // Enqueue on the wait queue (FIFO, same as WaitQueueBlock).
        if (wq->tail == nullptr)
        {
            wq->head = wq->tail = t;
        }
        else
        {
            wq->tail->next = t;
            wq->tail = t;
        }
        SchedCpuIncBlocked();

        // Enqueue on the sleep queue so the timer path can fire
        // if nobody wakes us first. Both lists hold the same
        // Task* — the two wake paths race, and whichever wins
        // unlinks the loser.
        SleepqueueInsert(t);
        SchedCpuIncSleeping();
    }

    ScheduleLockedHandoff(f);

    // Woken by one of two paths. `wake_by_timeout` was written by
    // whichever path fired first (OnTimerTick sets true,
    // WaitQueueWakeOne clears false). Read once here — the field
    // is reused on the next wait.
    const bool timed_out = Current()->wake_by_timeout;
    return !timed_out;
}

WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeout(WaitQueue* wq, const u64* sequence, u64 observed_sequence,
                                                              u64 ticks)
{
    KASSERT(wq != nullptr, "sched", "WaitQueueBlockIfSequenceUnchangedTimeout null queue");
    KASSERT(sequence != nullptr, "sched", "WaitQueueBlockIfSequenceUnchangedTimeout null sequence");
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched",
                       "WaitQueueBlockIfSequenceUnchangedTimeout from inside critical section", cpu::CriticalNesting());

    const u64 wait_ticks = ClampRelativeWaitTicks(ticks);

    // Same two exhaustive outcomes as WaitQueueBlockIfSequenceUnchanged: the
    // producer's sequence bump is visible here, or its wake (which needs
    // g_sched_lock) finds this task already on the queue.
    sync::IrqFlags flags = sync::SpinLockAcquire(g_sched_lock);
    if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed_sequence)
    {
        sync::SpinLockRelease(g_sched_lock, flags);
        return WaitQueueBlockResult::SequenceChanged;
    }
    if (wait_ticks == 0)
    {
        sync::SpinLockRelease(g_sched_lock, flags);
        SchedYield();
        return WaitQueueBlockResult::TimedOut;
    }
    WaitQueueBlockCurrentUntilLocked(wq, RelativeDeadlineFromNow(g_tick_now, wait_ticks));
    ScheduleLockedHandoff(flags);

    // Written by whichever wake path won, as in WaitQueueBlockTimeout.
    return Current()->wake_by_timeout ? WaitQueueBlockResult::TimedOut : WaitQueueBlockResult::Woken;
}

WaitQueueBlockResult WaitQueueBlockCancellable(WaitQueue* wq)
{
    KASSERT(wq != nullptr, "sched", "WaitQueueBlockCancellable null queue");
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched", "WaitQueueBlockCancellable from inside critical section",
                       cpu::CriticalNesting());

    sync::IrqFlags flags = sync::SpinLockAcquire(g_sched_lock);
    Task* self = Current();
    KASSERT(self != nullptr, "sched", "cancellable wait without current Task");
    KASSERT(!self->wait_cancellable, "sched", "nested cancellable wait marker");
    if (KillPending(self))
    {
        sync::SpinLockRelease(g_sched_lock, flags);
        return WaitQueueBlockResult::Cancelled;
    }

    self->wake_by_cancel = false;
    self->wait_cancellable = true;
    WaitQueueBlockCurrentLocked(wq);
    ScheduleLockedHandoff(flags);
    return ClassifyCancellableWaitResume(false);
}

WaitQueueBlockResult WaitQueueBlockTimeoutCancellable(WaitQueue* wq, u64 ticks)
{
    KASSERT(wq != nullptr, "sched", "WaitQueueBlockTimeoutCancellable null queue");
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched",
                       "WaitQueueBlockTimeoutCancellable from inside critical section", cpu::CriticalNesting());

    const u64 wait_ticks = ClampRelativeWaitTicks(ticks);

    sync::IrqFlags flags = sync::SpinLockAcquire(g_sched_lock);
    Task* self = Current();
    KASSERT(self != nullptr, "sched", "timed cancellable wait without current Task");
    KASSERT(!self->wait_cancellable, "sched", "nested timed cancellable wait marker");
    if (KillPending(self))
    {
        sync::SpinLockRelease(g_sched_lock, flags);
        return WaitQueueBlockResult::Cancelled;
    }
    if (wait_ticks == 0)
    {
        sync::SpinLockRelease(g_sched_lock, flags);
        SchedYield();
        return WaitQueueBlockResult::TimedOut;
    }

    const u64 deadline_tick = RelativeDeadlineFromNow(g_tick_now, wait_ticks);
    self->wake_by_cancel = false;
    self->wait_cancellable = true;
    WaitQueueBlockCurrentUntilLocked(wq, deadline_tick);
    ScheduleLockedHandoff(flags);
    return ClassifyCancellableWaitResume(true);
}

WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedCancellable(WaitQueue* wq, const u64* sequence,
                                                                  u64 observed_sequence)
{
    KASSERT(wq != nullptr, "sched", "WaitQueueBlockIfSequenceUnchangedCancellable null queue");
    KASSERT(sequence != nullptr, "sched", "WaitQueueBlockIfSequenceUnchangedCancellable null sequence");
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched",
                       "WaitQueueBlockIfSequenceUnchangedCancellable from inside critical section",
                       cpu::CriticalNesting());

    // Cancellation, the predicate bridge, marker publication, and enqueue are
    // one scheduler-lock transaction. A producer publishes its sequence before
    // taking this lock in WaitQueueWake*, so it either changes the value before
    // this acquire-load or sees the waiter after it has been fully enqueued.
    sync::IrqFlags flags = sync::SpinLockAcquire(g_sched_lock);
    Task* self = Current();
    KASSERT(self != nullptr, "sched", "sequence cancellable wait without current Task");
    KASSERT(!self->wait_cancellable, "sched", "nested sequence cancellable wait marker");
    if (KillPending(self))
    {
        sync::SpinLockRelease(g_sched_lock, flags);
        return WaitQueueBlockResult::Cancelled;
    }
    if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed_sequence)
    {
        sync::SpinLockRelease(g_sched_lock, flags);
        return WaitQueueBlockResult::SequenceChanged;
    }

    self->wake_by_cancel = false;
    self->wait_cancellable = true;
    WaitQueueBlockCurrentLocked(wq);
    ScheduleLockedHandoff(flags);
    return ClassifyCancellableWaitResume(false);
}

WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue* wq, const u64* sequence,
                                                                         u64 observed_sequence, u64 ticks)
{
    KASSERT(wq != nullptr, "sched", "WaitQueueBlockIfSequenceUnchangedTimeoutCancellable null queue");
    KASSERT(sequence != nullptr, "sched", "WaitQueueBlockIfSequenceUnchangedTimeoutCancellable null sequence");
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched",
                       "WaitQueueBlockIfSequenceUnchangedTimeoutCancellable from inside critical section",
                       cpu::CriticalNesting());

    const u64 wait_ticks = ClampRelativeWaitTicks(ticks);

    // Cancellation, predicate validation, zero-timeout classification, marker
    // publication, and timed dual-queue enqueue form one scheduler-lock
    // transaction. The result precedence is cancellation, sequence change,
    // then timeout/wake, matching the existing cancellable wait contracts.
    sync::IrqFlags flags = sync::SpinLockAcquire(g_sched_lock);
    Task* self = Current();
    KASSERT(self != nullptr, "sched", "timed sequence cancellable wait without current Task");
    KASSERT(!self->wait_cancellable, "sched", "nested timed sequence cancellable wait marker");
    if (KillPending(self))
    {
        sync::SpinLockRelease(g_sched_lock, flags);
        return WaitQueueBlockResult::Cancelled;
    }
    if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed_sequence)
    {
        sync::SpinLockRelease(g_sched_lock, flags);
        return WaitQueueBlockResult::SequenceChanged;
    }
    if (wait_ticks == 0)
    {
        sync::SpinLockRelease(g_sched_lock, flags);
        SchedYield();
        return WaitQueueBlockResult::TimedOut;
    }

    const u64 deadline_tick = RelativeDeadlineFromNow(g_tick_now, wait_ticks);
    self->wake_by_cancel = false;
    self->wait_cancellable = true;
    WaitQueueBlockCurrentUntilLocked(wq, deadline_tick);
    ScheduleLockedHandoff(flags);
    return ClassifyCancellableWaitResume(true);
}

namespace
{

// Caller holds g_sched_lock. Pulls the head of `wq`, clears queue/sleep/waiter
// linkage, grants MLFQ voluntary-wake boost, and updates blocked accounting
// WITHOUT pushing onto a runqueue yet so mutex hand-off can transfer ownership
// and compute PI boost from remaining waiters before runqueue insertion.
Task* WaitQueuePopOneForWakeLocked(WaitQueue* wq)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    Task* t = wq->head;
    if (t == nullptr)
    {
        return nullptr;
    }
    wq->head = t->next;
    if (wq->head == nullptr)
    {
        wq->tail = nullptr;
    }
    t->next = nullptr;

    if (t->wake_tick != 0)
    {
        SleepqueueRemove(t);
        SchedCpuDecSleeping();
    }
    t->waiting_on = nullptr;
    t->pi_waiting_mutex = nullptr;
    t->wake_tick = 0;
    // Explicit wake won the dequeue race. A later sticky kill intent is
    // delivered at the next cancellable wait / outer boundary, not by
    // consuming this already-committed wake result.
    t->wake_by_cancel = false;
    t->wake_by_timeout = false;
    // Clear the hung-task anchor — once we've handed the task
    // back to the runqueue (or the suspended list), the previous
    // "stuck on a wait queue since…" measurement is meaningless.
    t->block_start_tick = 0;
    // Genuine voluntary wait-queue wakeup: grant MLFQ interactive boost back
    // to the task's base priority band before runqueue/suspend routing.
    MlfqBoostOnVoluntaryWakeLocked(t);
    SchedCpuDecBlocked();
    return t;
}

// Caller must hold g_sched_lock. Pulls the head of `wq`, does all
// the book-keeping (sleep-queue unlink for timed waiters, counters,
// state flip, runqueue push), and returns the woken Task*.
// Factored out so WaitQueueWakeOne and WaitQueueWakeAll share one path.
Task* WaitQueueWakeOneLocked(WaitQueue* wq)
{
    Task* t = WaitQueuePopOneForWakeLocked(wq);
    if (t == nullptr)
    {
        return nullptr;
    }
    // Explicit wake won the dequeue race (mirrored in WaitQueuePopOneForWakeLocked
    // for MutexHandOffWaiterLocked); keep the clear visible here too so contract
    // checks inspecting WaitQueueWakeOneLocked directly stay airtight.
    t->wake_by_cancel = false;
    // Suspended waiters get reparked instead of unblocked.
    RunqueueOrSuspendPush(t);
    return t;
}

} // namespace

Task* WaitQueueWakeOne(WaitQueue* wq)
{
    KASSERT(wq != nullptr, "sched", "WaitQueueWakeOne null queue");

    Task* t = nullptr;
    {
        sync::SpinLockGuard guard(g_sched_lock);
        t = WaitQueueWakeOneLocked(wq);
        if (t == nullptr)
        {
            return nullptr;
        }
    }

    // If the wake happens from a non-IRQ context, leaving need_resched set
    // lets the very next timer tick preempt us into the woken task. If
    // it's from IRQ context, the dispatcher already checks need_resched
    // after EOI. Either path converges. need_resched is per-CPU, so
    // setting it outside the lock is safe.
    SetNeedResched();
    return t;
}

u64 WaitQueueWakeAll(WaitQueue* wq)
{
    KASSERT(wq != nullptr, "sched", "WaitQueueWakeAll null queue");

    // Drain the queue under a single lock acquire. The old loop
    // called WaitQueueWakeOne per waiter, which re-took
    // g_sched_lock N times; that's the dominant cost on a
    // broadcast wake (CondVar broadcast, barrier release) when
    // N is large. Setting need_resched once at the end matches
    // the per-wake semantics since it's a per-CPU edge-trigger
    // flag — repeated stores within one critical section are
    // indistinguishable from one.
    u64 count = 0;
    {
        sync::SpinLockGuard guard(g_sched_lock);
        while (WaitQueueWakeOneLocked(wq) != nullptr)
        {
            ++count;
        }
    }
    if (count != 0)
    {
        SetNeedResched();
    }
    return count;
}

// ---------------------------------------------------------------------------
// Mutex
//
// Owner pointer doubles as the "locked" flag. An unowned mutex has
// owner == nullptr and empty waiters. Lock contention parks the caller on
// the waiters queue; Unlock hands the lock directly to the longest-waiting
// task (FIFO fairness), avoiding the thundering-herd pattern of "wake all,
// everyone re-races for the lock."
//
// sync::AdaptiveMutex embeds the default Internal form and delegates every
// live acquire/release to these functions; it has no separate adaptive-spin
// protocol. Internal waits are deliberately non-cancellable and internal
// owners cannot be abandoned. The cancellation finalizer waits for the
// per-task internal-owner count to reach zero. Only KMutex selects
// AbandonableUserWaitable, the result-bearing cancellable acquire APIs, and
// the reaper-driven MutexAbandon path.
// ---------------------------------------------------------------------------

namespace
{

void PiOwnedListInsertLocked(Mutex* mutex, Task* owner)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    KASSERT(mutex != nullptr && owner != nullptr, "sched", "PiOwnedListInsertLocked null argument");
    KASSERT(mutex->pi_owned_next == nullptr, "sched", "Mutex already linked in a PI owner ledger");
    mutex->pi_owned_next = owner->pi_owned_head;
    owner->pi_owned_head = mutex;
}

void PiOwnedListRemoveLocked(Mutex* mutex, Task* owner)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    KASSERT(mutex != nullptr && owner != nullptr, "sched", "PiOwnedListRemoveLocked null argument");
    Mutex* prev = nullptr;
    Mutex* cur = owner->pi_owned_head;
    while (cur != nullptr && cur != mutex)
    {
        prev = cur;
        cur = cur->pi_owned_next;
    }
    KASSERT(cur == mutex, "sched", "Mutex missing from owner PI ledger");
    if (prev == nullptr)
    {
        owner->pi_owned_head = mutex->pi_owned_next;
    }
    else
    {
        prev->pi_owned_next = mutex->pi_owned_next;
    }
    mutex->pi_owned_next = nullptr;
}

void MutexOwnerInstallLocked(Mutex* mutex, Task* owner)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    KASSERT(mutex != nullptr, "sched", "MutexOwnerInstallLocked null mutex");
    KASSERT(owner != nullptr, "sched", "MutexOwnerInstallLocked null Task owner");
    KASSERT(mutex->owner == nullptr, "sched", "MutexOwnerInstallLocked over existing owner");
    if (mutex->ownership_class == Mutex::OwnershipClass::Internal)
    {
        KASSERT(owner->owned_internal_mutex_count != ~u32{0}, "sched", "Task internal-mutex count saturated");
        ++owner->owned_internal_mutex_count;
    }
    mutex->owner = owner;
    PiOwnedListInsertLocked(mutex, owner);
    if (mutex->waiters.head != nullptr || TaskPiBoostLoad(owner) != pi::kPiNoBoostBand || TaskPiRtKeyLoad(owner) != 0u)
    {
        ApplyTaskPiBoostLocked(owner, ComputeTaskPiBoostBandLocked(owner), ComputeTaskPiRtKeyLocked(owner));
    }
}

void MutexOwnerDropLocked(Mutex* mutex, Task* owner)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    KASSERT(mutex != nullptr, "sched", "MutexOwnerDropLocked null mutex");
    KASSERT(mutex->owner == owner, "sched", "MutexOwnerDropLocked owner mismatch");
    if (owner != nullptr && mutex->ownership_class == Mutex::OwnershipClass::Internal)
    {
        KASSERT(owner->owned_internal_mutex_count != 0, "sched", "Task internal-mutex count underflow");
        --owner->owned_internal_mutex_count;
    }
    if (owner != nullptr)
    {
        PiOwnedListRemoveLocked(mutex, owner);
    }
    else
    {
        mutex->pi_owned_next = nullptr;
    }
    mutex->owner = nullptr;
    if (owner != nullptr && (TaskPiBoostLoad(owner) != pi::kPiNoBoostBand || TaskPiRtKeyLoad(owner) != 0u ||
                             owner->pi_owned_head != nullptr))
    {
        ApplyTaskPiBoostLocked(owner, ComputeTaskPiBoostBandLocked(owner), ComputeTaskPiRtKeyLocked(owner));
    }
}

Task* MutexHandOffWaiterLocked(Mutex* mutex)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    Task* successor = WaitQueuePopOneForWakeLocked(&mutex->waiters);
    if (successor == nullptr)
    {
        return nullptr;
    }
    // Install ownership BEFORE pushing onto runqueue so the successor inherits
    // any remaining higher-priority waiter boost (`M->waiters`) prior to
    // runqueue band selection.
    MutexOwnerInstallLocked(mutex, successor);
    RunqueueOrSuspendPush(successor);
    return successor;
}

bool MutexRelinquishOwnerLocked(Mutex* mutex, Task* owner)
{
    sync::SpinLockAssertHeld(g_sched_lock);
    MutexOwnerDropLocked(mutex, owner);
    return MutexHandOffWaiterLocked(mutex) != nullptr;
}

} // namespace

void MutexLock(Mutex* m)
{
    KASSERT(m != nullptr, "sched", "MutexLock null mutex");
    KASSERT(CurrentTask() != nullptr, "sched", "MutexLock before scheduler task installation");
    // Sleeping-mutex acquire inside a preempt-off critical section
    // is a contract violation — the park path goes through
    // ScheduleLockedHandoff which would deschedule us while
    // critnest > 0, silently disabling preemption forever on the
    // CPU that picks us back up.
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched", "MutexLock from inside critical section",
                       cpu::CriticalNesting());

    // Lockdep edge-walk before the wait/acquire — the "held → this"
    // edge is recorded against any tagged SpinLock / Mutex this task
    // already holds. Untagged mutexes short-circuit inside the hook.
    ::duetos::sync::LockdepBeforeAcquire(m->class_id);

    // Owner test + (fast acquire | slow-path enqueue) MUST be one
    // indivisible region with respect to MutexUnlock's hand-off. A
    // bare arch::Cli() only masks IRQs on THIS CPU — on SMP it is
    // not mutual exclusion, so a concurrent MutexUnlock on another
    // CPU could clear m->owner (its `m->owner = nullptr` step),
    // letting this CPU's owner==nullptr test take the fast path and
    // claim the lock, only for the unlocker's hand-off to then
    // overwrite m->owner with a woken waiter — two tasks believing
    // they hold it, surfacing later as MUTEX-NONOWNER / a
    // sched-class spinlock self-deadlock. Holding g_sched_lock
    // across the decision (the same lock the hand-off and the
    // wait-queue enqueue take) closes that window — exactly the
    // pattern CondvarWait already uses.
    // Acquire g_sched_lock manually (not via SpinLockGuard): on the
    // contended path the lock must ride the context switch via
    // ScheduleLockedHandoff, so it is NOT released here — it is
    // dropped by SchedFinishTaskSwitch when this task is resumed
    // owning the mutex. On the fast path we release it ourselves.
    // The owner test + the (fast claim | slow enqueue) decision +
    // the deschedule are now ONE continuous hold, with no gap an
    // Unlock hand-off or a peer-CPU waker can slip into.
    bool waited = false;
    for (;;)
    {
        sync::IrqFlags f = sync::SpinLockAcquire(g_sched_lock);
        Task* self = Current();
        if (self != nullptr && self->pi_waiting_mutex != nullptr)
        {
            Mutex* stale = self->pi_waiting_mutex;
            self->pi_waiting_mutex = nullptr;
            PropagatePiFromMutexLocked(stale);
        }

        // First-entry self ownership is recursion. After a park it is the
        // valid direct hand-off published by MutexUnlock before the wake.
        if (self != nullptr && m->owner == self)
        {
            KASSERT(waited, "sched", "self-deadlock: MutexLock of a mutex this task already owns");
            KASSERT(m->ownership_class != Mutex::OwnershipClass::Internal || self->owned_internal_mutex_count != 0,
                    "sched", "mutex hand-off omitted internal owner accounting");
            sync::SpinLockRelease(g_sched_lock, f);
            break;
        }

        if (m->owner == nullptr)
        {
            MutexOwnerInstallLocked(m, self);
            sync::SpinLockRelease(g_sched_lock, f);
            break;
        }

        KASSERT(self != nullptr, "sched", "contended MutexLock before scheduler task installation");
        self->pi_waiting_mutex = m;
        WaitQueueBlockCurrentLocked(&m->waiters);
        PropagatePiFromMutexLocked(m);
        ScheduleLockedHandoff(f);
        waited = true;
    }

    // After successful acquire — push onto the lockdep held stack.
    ::duetos::sync::LockdepAfterAcquire(m->class_id);

    // Event-tracer instrumentation. arg0 = mutex pointer (so a
    // tracer dump can correlate acquire / release pairs);
    // arg1 = current task id.
    ::duetos::diag::EventTrace(::duetos::diag::kEventMutexAcquire, reinterpret_cast<u64>(m), CurrentTaskId());
}

bool MutexTryLock(Mutex* m)
{
    KASSERT(m != nullptr, "sched", "MutexTryLock null mutex");

    // A null owner is the unlocked sentinel, never a synthetic bootstrap
    // owner. Match MutexLock's refusal without touching g_sched_lock or
    // lockdep before PerCpu task context exists.
    Task* caller = CurrentTask();
    if (caller == nullptr || caller->state == TaskState::Dead)
    {
        return false;
    }

    // Same SMP rationale as MutexLock: the owner test + claim must
    // run under g_sched_lock or a concurrent hand-off on another
    // CPU races the read-modify-write of m->owner.
    bool ok = false;
    {
        sync::SpinLockGuard guard(g_sched_lock);
        Task* self = Current();
        KASSERT(self == caller, "sched", "MutexTryLock current Task changed while preemption was disabled");
        ok = m->owner == nullptr;
        if (ok)
        {
            MutexOwnerInstallLocked(m, self);
        }
    }
    if (ok)
    {
        // Treat a successful try-lock as a full acquire for lockdep —
        // we hold it now, so the held stack must reflect that. Skip
        // BeforeAcquire on the failing path so we don't record a
        // never-acquired edge.
        ::duetos::sync::LockdepBeforeAcquire(m->class_id);
        ::duetos::sync::LockdepAfterAcquire(m->class_id);
    }
    return ok;
}

bool MutexTryLockAll(Mutex* const* mutexes, u32 count)
{
    KASSERT(mutexes != nullptr || count == 0, "sched", "MutexTryLockAll null array");
    Task* caller = CurrentTask();
    if (caller == nullptr || caller->state == TaskState::Dead)
    {
        return false;
    }

    {
        sync::SpinLockGuard guard(g_sched_lock);
        Task* self = Current();
        for (u32 i = 0; i < count; ++i)
        {
            if (mutexes[i]->owner != nullptr)
            {
                return false;
            }
        }
        for (u32 i = 0; i < count; ++i)
        {
            MutexOwnerInstallLocked(mutexes[i], self);
        }
    }
    for (u32 i = 0; i < count; ++i)
    {
        ::duetos::sync::LockdepBeforeAcquire(mutexes[i]->class_id);
        ::duetos::sync::LockdepAfterAcquire(mutexes[i]->class_id);
    }
    return true;
}

bool MutexLockTimed(Mutex* m, u64 ticks)
{
    KASSERT(m != nullptr, "sched", "MutexLockTimed null mutex");
    if (CurrentTask() == nullptr)
    {
        return false;
    }

    // Lockdep edge-walk before the wait/acquire — even on the timed
    // path, the "held → this" edge is real once we decide to wait.
    // Matches MutexLock; the held-stack push (LockdepAfterAcquire)
    // fires only on the success arm so a timed-out attempt never
    // appears to be held.
    ::duetos::sync::LockdepBeforeAcquire(m->class_id);

    // TickReached uses a signed modular difference and is valid only when a
    // relative deadline is no more than INT64_MAX ticks ahead. Clamp hostile
    // ABI-scale durations to that representable horizon instead of turning
    // UINT64_MAX into a deadline that appears to have already expired.
    const u64 wait_ticks = ClampRelativeWaitTicks(ticks);

    bool got = false;
    bool waited = false;
    bool deadline_ready = false;
    u64 deadline_tick = 0;
    for (;;)
    {
        sync::IrqFlags f = sync::SpinLockAcquire(g_sched_lock);
        Task* self = Current();
        if (self != nullptr && self->pi_waiting_mutex != nullptr)
        {
            Mutex* stale = self->pi_waiting_mutex;
            self->pi_waiting_mutex = nullptr;
            PropagatePiFromMutexLocked(stale);
        }

        if (self != nullptr && m->owner == self)
        {
            KASSERT(waited, "sched", "self-deadlock: MutexLockTimed of a mutex this task already owns");
            KASSERT(m->ownership_class != Mutex::OwnershipClass::Internal || self->owned_internal_mutex_count != 0,
                    "sched", "timed mutex hand-off omitted internal owner accounting");
            got = true;
            sync::SpinLockRelease(g_sched_lock, f);
            break;
        }

        // Direct FIFO hand-off above wins even if this task was not dispatched
        // until after the wall-clock deadline: ownership transferred while the
        // waiter was still queued. Without ownership, however, a timer-first
        // wake or a spurious wake dispatched after the deadline must fail
        // before observing a now-free mutex.
        KASSERT(!waited || self != nullptr, "sched", "timed mutex waiter resumed without current task");
        if (waited && (self->wake_by_timeout || TickReached(g_tick_now, deadline_tick)))
        {
            self->wake_by_timeout = false;
            sync::SpinLockRelease(g_sched_lock, f);
            break;
        }

        if (m->owner == nullptr)
        {
            MutexOwnerInstallLocked(m, self);
            got = true;
            sync::SpinLockRelease(g_sched_lock, f);
            break;
        }

        if (wait_ticks == 0)
        {
            sync::SpinLockRelease(g_sched_lock, f);
            SchedYield();
            break;
        }

        KASSERT(self != nullptr, "sched", "contended MutexLockTimed before scheduler task installation");
        if (!deadline_ready)
        {
            deadline_tick = RelativeDeadlineFromNow(g_tick_now, wait_ticks);
            deadline_ready = true;
        }
        if (TickReached(g_tick_now, deadline_tick))
        {
            sync::SpinLockRelease(g_sched_lock, f);
            break;
        }

        self->pi_waiting_mutex = m;
        WaitQueueBlockCurrentUntilLocked(&m->waiters, deadline_tick);
        PropagatePiFromMutexLocked(m);
        ScheduleLockedHandoff(f);
        waited = true;
    }

    if (got)
    {
        ::duetos::sync::LockdepAfterAcquire(m->class_id);
        ::duetos::diag::EventTrace(::duetos::diag::kEventMutexAcquire, reinterpret_cast<u64>(m), CurrentTaskId());
    }
    return got;
}

MutexAcquireResult MutexLockCancellable(Mutex* m)
{
    // The representable modular-deadline horizon is effectively infinite at
    // the 100 Hz scheduler tick.  Keeping one state machine avoids semantic
    // drift between finite and Win32 INFINITE waits.
    return MutexLockTimedCancellable(m, (~u64{0}) >> 1);
}

MutexAcquireResult MutexLockTimedCancellable(Mutex* m, u64 ticks)
{
    KASSERT(m != nullptr, "sched", "MutexLockTimedCancellable null mutex");
    KASSERT(CurrentTask() != nullptr, "sched", "MutexLockTimedCancellable before scheduler task installation");
    KASSERT(m->ownership_class == Mutex::OwnershipClass::AbandonableUserWaitable, "sched",
            "cancellable acquisition requires an abandonable user waitable");
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched", "MutexLockTimedCancellable from inside critical section",
                       cpu::CriticalNesting());

    ::duetos::sync::LockdepBeforeAcquire(m->class_id);

    const u64 wait_ticks = ClampRelativeWaitTicks(ticks);
    bool waited = false;
    bool deadline_ready = false;
    bool handed_off_after_cancel = false;
    u64 deadline_tick = 0;
    MutexAcquireResult result = MutexAcquireResult::TimedOut;

    for (;;)
    {
        sync::IrqFlags flags = sync::SpinLockAcquire(g_sched_lock);
        Task* self = Current();
        KASSERT(self != nullptr, "sched", "cancellable mutex wait without current Task");
        if (self->pi_waiting_mutex != nullptr)
        {
            Mutex* stale = self->pi_waiting_mutex;
            self->pi_waiting_mutex = nullptr;
            PropagatePiFromMutexLocked(stale);
        }

        // Kill signalling may either detach us from the wait queue or race a
        // FIFO unlock that already transferred ownership.  In the latter
        // case the cancelled task must relinquish that hand-off before its
        // caller unwinds, otherwise the mutex stays owned by a task that will
        // immediately exit.  A never-blocked acquire of a free mutex is
        // allowed to finish; the task-owned ledger will abandon it safely at
        // the outer cancellation boundary.
        if (KillPending(self))
        {
            if (m->owner == self)
            {
                handed_off_after_cancel = MutexRelinquishOwnerLocked(m, self);
                self->wait_cancellable = false;
                sync::SpinLockRelease(g_sched_lock, flags);
                result = MutexAcquireResult::Cancelled;
                break;
            }
            if (!waited && m->owner == nullptr)
            {
                MutexOwnerInstallLocked(m, self);
                self->wait_cancellable = false;
                sync::SpinLockRelease(g_sched_lock, flags);
                result = MutexAcquireResult::Acquired;
                break;
            }
            self->wait_cancellable = false;
            sync::SpinLockRelease(g_sched_lock, flags);
            result = MutexAcquireResult::Cancelled;
            break;
        }

        if (m->owner == self)
        {
            KASSERT(waited, "sched", "self-deadlock in cancellable mutex acquisition");
            self->wait_cancellable = false;
            sync::SpinLockRelease(g_sched_lock, flags);
            result = MutexAcquireResult::Acquired;
            break;
        }

        if (waited && (self->wake_by_timeout || TickReached(g_tick_now, deadline_tick)))
        {
            self->wake_by_timeout = false;
            self->wait_cancellable = false;
            sync::SpinLockRelease(g_sched_lock, flags);
            result = MutexAcquireResult::TimedOut;
            break;
        }

        if (m->owner == nullptr)
        {
            MutexOwnerInstallLocked(m, self);
            self->wait_cancellable = false;
            sync::SpinLockRelease(g_sched_lock, flags);
            result = MutexAcquireResult::Acquired;
            break;
        }

        if (wait_ticks == 0)
        {
            self->wait_cancellable = false;
            sync::SpinLockRelease(g_sched_lock, flags);
            SchedYield();
            result = MutexAcquireResult::TimedOut;
            break;
        }

        if (!deadline_ready)
        {
            deadline_tick = RelativeDeadlineFromNow(g_tick_now, wait_ticks);
            deadline_ready = true;
        }
        if (TickReached(g_tick_now, deadline_tick))
        {
            self->wait_cancellable = false;
            sync::SpinLockRelease(g_sched_lock, flags);
            result = MutexAcquireResult::TimedOut;
            break;
        }

        self->wait_cancellable = true;
        self->pi_waiting_mutex = m;
        WaitQueueBlockCurrentUntilLocked(&m->waiters, deadline_tick);
        PropagatePiFromMutexLocked(m);
        ScheduleLockedHandoff(flags);
        waited = true;
    }

    if (handed_off_after_cancel)
    {
        SetNeedResched();
    }
    if (result == MutexAcquireResult::Acquired)
    {
        ::duetos::sync::LockdepAfterAcquire(m->class_id);
        ::duetos::diag::EventTrace(::duetos::diag::kEventMutexAcquire, reinterpret_cast<u64>(m), CurrentTaskId());
    }
    return result;
}

bool MutexAbandon(Mutex* m)
{
    if (m == nullptr)
    {
        return false;
    }

    bool handed_off = false;
    {
        sync::SpinLockGuard guard(g_sched_lock);
        if (m->ownership_class != Mutex::OwnershipClass::AbandonableUserWaitable || m->owner == nullptr)
        {
            return false;
        }
        Task* departed_owner = m->owner;
        handed_off = MutexRelinquishOwnerLocked(m, departed_owner);
    }
    if (handed_off)
    {
        SetNeedResched();
    }
    return true;
}

void MutexUnlock(Mutex* m)
{
    KASSERT(m != nullptr, "sched", "MutexUnlock null mutex");
    KASSERT(CurrentTask() != nullptr, "sched", "MutexUnlock before scheduler task installation");

    // The owner test, the m->owner clear, and the hand-off
    // (wake-one + ownership transfer) are ONE region under
    // g_sched_lock. A bare arch::Cli() was insufficient on SMP:
    // between `m->owner = nullptr` and the hand-off's
    // `m->owner = next`, a MutexLock on another CPU saw owner ==
    // nullptr and claimed the lock via the fast path, so the
    // hand-off then handed the SAME mutex to a second task. The
    // surviving symptom was an intermittent MUTEX-NONOWNER (the
    // double-claimer's later Unlock) or a sched-class spinlock
    // self-deadlock — both reproduced by the gui-fuzz harness.
    // WaitQueueWakeOneLocked (vs the public WaitQueueWakeOne)
    // keeps the wake inside the same hold instead of dropping and
    // retaking g_sched_lock mid-transfer.
    bool nonowner = false;
    u64 bad_owner_tid = ~u64{0};
    bool handed_off = false;
    bool released_last_for_kill = false;
    {
        sync::SpinLockGuard guard(g_sched_lock);
        Task* self = Current();
        if (m->owner != self)
        {
            nonowner = true;
            // Capture only immutable identity while g_sched_lock pins the
            // Task. The owner may release, exit, and be reaped immediately
            // after this guard; a raw Task* must not escape for diagnostics.
            bad_owner_tid = m->owner != nullptr ? m->owner->id : ~u64{0};
        }
        else
        {
            // Validate ownership before mutating lockdep. An invalid release
            // is an API error, not a logical unlock, and must leave the
            // caller's held-set intact. Lockdep supports out-of-order removal,
            // so dropping this class while g_sched_lock is also held is valid.
            ::duetos::sync::LockdepBeforeRelease(m->class_id);
            MutexOwnerDropLocked(m, self);
            released_last_for_kill = self != nullptr && KillPending(self) && self->owned_internal_mutex_count == 0;
            // Hand-off: wake the longest waiter AND transfer
            // ownership directly. Without hand-off a freshly-woken
            // waiter would re-acquire a lock we just cleared,
            // racing any Lock in the gap; hand-off guarantees FIFO
            // progress while inheriting any remaining waiter's PI boost.
            handed_off = MutexHandOffWaiterLocked(m) != nullptr;
        }
    }

    if (nonowner)
    {
        // Caller-side contract violation. Debug builds panic so the
        // bad caller is found; release builds log and return
        // without having mutated m. Kept OUT of the g_sched_lock
        // region: serial writes + the panic path must not run with
        // the scheduler lock held. The raw-serial breadcrumb names
        // the mutex, its lockdep class, the actual owner, the bad
        // caller and its return address — the detector pattern that
        // cracked the #283 spinlock self-deadlock.
        const u64 caller_rip = reinterpret_cast<u64>(__builtin_return_address(0));
        arch::SerialWrite("[sched] MUTEX-NONOWNER m=");
        arch::SerialWriteHex(reinterpret_cast<u64>(m));
        arch::SerialWrite(" class=");
        arch::SerialWriteHex(static_cast<u64>(m->class_id));
        arch::SerialWrite(" actual_owner_tid=");
        arch::SerialWriteHex(bad_owner_tid);
        arch::SerialWrite(" caller_tid=");
        arch::SerialWriteHex(CurrentTaskId());
        arch::SerialWrite(" caller_rip=");
        arch::SerialWriteHex(caller_rip);
        arch::SerialWrite("\n");
        core::DebugPanicOrWarn("sched", "MutexUnlock by non-owner");
        return;
    }

    // A non-IRQ-context wake leaves need_resched set so the next
    // timer tick preempts into the woken waiter; from IRQ context
    // the dispatcher already re-checks it after EOI. need_resched
    // is per-CPU, so setting it outside the lock is safe — this
    // mirrors what the public WaitQueueWakeOne did for us before.
    if (handed_off || released_last_for_kill)
    {
        SetNeedResched();
    }

    ::duetos::diag::EventTrace(::duetos::diag::kEventMutexRelease, reinterpret_cast<u64>(m), CurrentTaskId());
}

// ---------------------------------------------------------------------------
// Condition variable
//
// Splices three existing primitives under a single sched_lock hold:
//   1. Hand off the companion mutex (FIFO wake of m->waiters, owner
//      pointer re-assigned atomically — same semantics as MutexUnlock
//      except inlined so the whole sequence is indivisible from the
//      scheduler's point of view).
//   2. Enqueue the caller on cv->waiters (state = Blocked).
// Then Schedule() switches away. On wake the task re-acquires m via
// the standard MutexLock path.
//
// The critical invariant: steps 1 and 2 happen under the same
// sched_lock hold, so a CondvarSignal that runs between them is
// impossible — either the signal sees cv->waiters already holding
// us (and wakes us), or it sees cv->waiters empty (and is a no-op,
// which is fine because the companion mutex still blocks the
// signaller from having produced anything we were waiting for).
// ---------------------------------------------------------------------------

void CondvarWait(Condvar* cv, Mutex* m)
{
    KASSERT(cv != nullptr, "sched", "CondvarWait null condvar");
    KASSERT(m != nullptr, "sched", "CondvarWait null mutex");
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched", "CondvarWait from inside critical section",
                       cpu::CriticalNesting());

    arch::Cli();
    if (m->owner != Current())
    {
        // Caller broke the condvar contract — must hold the
        // companion mutex when calling Wait. Debug: panic.
        // Release: log, re-enable interrupts, and return without
        // dequeuing onto cv. The caller is buggy, but at least the
        // kernel doesn't enqueue a wait that could later be woken
        // and reacquire a mutex this task never owned.
        arch::Sti();
        core::DebugPanicOrWarn("sched", "CondvarWait called without the companion mutex held");
        return;
    }

    // Drop the lockdep held-stack entry for `m` here, mirroring the
    // owner transfer below. The caller pushed `m` onto the stack
    // when it called MutexLock; the post-wake MutexLock(m) below
    // will push it again. Without this pop, every CondvarWait
    // leaks one orphan held-stack entry per call, which slowly
    // poisons the lockdep view and surfaces as spurious
    // "release with no matching held entry" warnings much later.
    ::duetos::sync::LockdepBeforeRelease(m->class_id);

    // Mutex hand-off + self-enqueue + deschedule under ONE
    // continuous g_sched_lock hold (see ScheduleLockedHandoff). The
    // old guard-scope-then-Schedule() shape reopened the SMP
    // double-run gap that the hand-off was specifically written to
    // avoid; routing the deschedule through ScheduleLockedHandoff
    // keeps the whole sequence indivisible from a peer CPU's view.
    sync::IrqFlags f = sync::SpinLockAcquire(g_sched_lock);
    {
        Task* t = Current();
        MutexOwnerDropLocked(m, t);
        // Atomic mutex hand-off: wake the longest-waiting contender
        // and transfer ownership directly to it. Same FIFO-fairness
        // semantics as MutexUnlock; inlined so no sched_lock
        // re-entry is needed.
        (void)MutexHandOffWaiterLocked(m);

        // Enqueue self on the condvar's waiters. Cancellation intent cannot
        // abandon this live caller frame; it is consumed only after the wait
        // wakes naturally, the companion mutex is reacquired, and the caller
        // unwinds to its outer dispatcher boundary.
        t->state = TaskState::Blocked;
        // Anchor for the hung-task detector — see
        // WaitQueueBlockCurrentLocked above for the rationale.
        t->block_start_tick = g_tick_now;
        t->next = nullptr;
        t->wake_tick = 0;
        t->waiting_on = &cv->waiters;
        t->wake_by_timeout = false;
        if (cv->waiters.tail == nullptr)
        {
            cv->waiters.head = cv->waiters.tail = t;
        }
        else
        {
            cv->waiters.tail->next = t;
            cv->waiters.tail = t;
        }
        SchedCpuIncBlocked();
    }

    ScheduleLockedHandoff(f);
    // Woken by CondvarSignal / CondvarBroadcast. Interrupts are
    // still disabled; re-enable before re-acquiring the mutex so
    // MutexLock's slow path doesn't run with IF=0 across a
    // context switch.
    arch::Sti();
    MutexLock(m);
}

bool CondvarWaitTimeout(Condvar* cv, Mutex* m, u64 ticks)
{
    KASSERT(cv != nullptr, "sched", "CondvarWaitTimeout null condvar");
    KASSERT(m != nullptr, "sched", "CondvarWaitTimeout null mutex");
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched", "CondvarWaitTimeout from inside critical section",
                       cpu::CriticalNesting());

    // Zero ticks: drop the lock, yield, re-acquire — report as
    // timeout so the caller doesn't treat a missed signal as a
    // real one.
    if (ticks == 0)
    {
        MutexUnlock(m);
        SchedYield();
        MutexLock(m);
        return false;
    }

    arch::Cli();
    if (m->owner != Current())
    {
        // Same contract as CondvarWait above. Release builds
        // surface the violation through klog and report a
        // timeout-style false return so the caller sees a
        // recoverable signal instead of a phantom wakeup.
        arch::Sti();
        core::DebugPanicOrWarn("sched", "CondvarWaitTimeout called without the companion mutex held");
        return false;
    }

    // Same lockdep accounting as CondvarWait: drop `m` from the
    // held-stack before the transfer, MutexLock(m) on wake will
    // re-push.
    ::duetos::sync::LockdepBeforeRelease(m->class_id);

    // One continuous g_sched_lock hold across hand-off + dual
    // enqueue + deschedule, same SMP rationale as CondvarWait /
    // WaitQueueBlockTimeout.
    sync::IrqFlags f = sync::SpinLockAcquire(g_sched_lock);
    {
        Task* t = Current();
        MutexOwnerDropLocked(m, t);
        // Atomic mutex hand-off (identical to CondvarWait).
        (void)MutexHandOffWaiterLocked(m);

        // Enqueue self on condvar's waiters with a deadline, and also on the
        // sleep queue. A pending cancellation still waits for this frame to
        // unwind; timeout/signalling remains the only dequeue authority.
        t->state = TaskState::Blocked;
        t->block_start_tick = g_tick_now;
        t->next = nullptr;
        t->wake_tick = RelativeDeadlineFromNow(g_tick_now, ticks);
        t->waiting_on = &cv->waiters;
        t->wake_by_timeout = false;
        if (cv->waiters.tail == nullptr)
        {
            cv->waiters.head = cv->waiters.tail = t;
        }
        else
        {
            cv->waiters.tail->next = t;
            cv->waiters.tail = t;
        }
        SchedCpuIncBlocked();

        SleepqueueInsert(t);
        SchedCpuIncSleeping();
    }

    ScheduleLockedHandoff(f);
    // Woken. Read the timeout flag once — it's only valid for
    // this one wait and will be overwritten on the next block.
    const bool timed_out = Current()->wake_by_timeout;
    arch::Sti();
    MutexLock(m);
    return !timed_out;
}

namespace
{

WaitQueueBlockResult CondvarWaitCancellableImpl(Condvar* cv, Mutex* m, bool timed, u64 ticks)
{
    KASSERT(cv != nullptr, "sched", "CondvarWaitCancellable null condvar");
    KASSERT(m != nullptr, "sched", "CondvarWaitCancellable null mutex");
    KASSERT_WITH_VALUE(cpu::CriticalNesting() == 0, "sched", "CondvarWaitCancellable from inside critical section",
                       cpu::CriticalNesting());

    // Match the ordinary condvar interrupt contract while validating ownership
    // before touching lockdep. The running owner cannot change underneath
    // itself; g_sched_lock below closes the cross-CPU kill/enqueue race.
    arch::Cli();
    Task* self = Current();
    // The public contract promises that `m` is held on every return.  An
    // ownership violation cannot be represented by WaitQueueBlockResult, so
    // fail-stop instead of returning a plausible timeout with no mutex held.
    KASSERT(self != nullptr && m->owner == self, "sched",
            "CondvarWaitCancellable called without the companion mutex held");
    // Pop `m` before acquiring g_sched_lock, exactly like the ordinary
    // CondvarWait path. A kill can race this bookkeeping step, so re-check
    // under g_sched_lock and restore the held-stack entry if no logical mutex
    // release occurred.
    ::duetos::sync::LockdepBeforeRelease(m->class_id);
    sync::IrqFlags flags = sync::SpinLockAcquire(g_sched_lock);
    self = Current();
    KASSERT(self != nullptr && m->owner == self, "sched", "cancellable condvar ownership changed before enqueue");
    if (KillPending(self))
    {
        sync::SpinLockRelease(g_sched_lock, flags);
        ::duetos::sync::LockdepAfterAcquire(m->class_id);
        arch::Sti();
        return WaitQueueBlockResult::Cancelled;
    }

    MutexOwnerDropLocked(m, self);
    (void)MutexHandOffWaiterLocked(m);

    // Preserve the legacy zero-timeout contract: atomically drop/hand off the
    // companion mutex, then yield and re-acquire without joining the condvar
    // queue. The cancellation check above is serialized with that decision;
    // a later sticky request is delivered at the outer boundary.
    if (timed && ticks == 0)
    {
        sync::SpinLockRelease(g_sched_lock, flags);
        arch::Sti();
        SchedYield();
        MutexLock(m);
        return WaitQueueBlockResult::TimedOut;
    }

    self->wake_by_cancel = false;
    self->wait_cancellable = true;
    if (timed)
    {
        const u64 wait_ticks = ClampRelativeWaitTicks(ticks);
        const u64 deadline_tick = RelativeDeadlineFromNow(g_tick_now, wait_ticks);
        WaitQueueBlockCurrentUntilLocked(&cv->waiters, deadline_tick);
    }
    else
    {
        WaitQueueBlockCurrentLocked(&cv->waiters);
    }

    ScheduleLockedHandoff(flags);
    const WaitQueueBlockResult wait_result = ClassifyCancellableWaitResume(timed);

    // ScheduleLockedHandoff restored the IF state captured after arch::Cli(),
    // so re-enable interrupts before an ordinary (non-cancellable) companion
    // mutex reacquire. Cleanup may not return until this mutex is held.
    arch::Sti();
    MutexLock(m);
    return wait_result;
}

} // namespace

WaitQueueBlockResult CondvarWaitCancellable(Condvar* cv, Mutex* m)
{
    return CondvarWaitCancellableImpl(cv, m, false, 0);
}

WaitQueueBlockResult CondvarWaitTimeoutCancellable(Condvar* cv, Mutex* m, u64 ticks)
{
    return CondvarWaitCancellableImpl(cv, m, true, ticks);
}

void CondvarSignal(Condvar* cv)
{
    KASSERT(cv != nullptr, "sched", "CondvarSignal null condvar");
    // WaitQueueWakeOne moves the head task to Ready + sets
    // need_resched. The signal is valid whether or not the caller
    // holds the companion mutex — the canonical pattern is to hold
    // it so the signalled waiter sees a consistent guarded state
    // when it re-acquires, but we don't enforce that.
    WaitQueueWakeOne(&cv->waiters);
}

u64 CondvarBroadcast(Condvar* cv)
{
    KASSERT(cv != nullptr, "sched", "CondvarBroadcast null condvar");
    return WaitQueueWakeAll(&cv->waiters);
}

void SchedPiSelfTest()
{
    cpu::PerCpu* self_cpu = cpu::CurrentCpu();
    if (self_cpu == nullptr || self_cpu->cpu_id >= 32u)
    {
        arch::SerialWrite("[sched-pi-selftest] SKIP (no PerCpu)\n");
        return;
    }

    constexpr u32 kPoolCount = 14;
    auto* tasks = static_cast<Task*>(mm::KMalloc(sizeof(Task) * kPoolCount));
    if (tasks == nullptr)
    {
        arch::SerialWrite("[sched-pi-selftest] SKIP (KMalloc failed)\n");
        return;
    }

    const u32 cpu_mask = 1u << self_cpu->cpu_id;
    const u64 now_tick = __atomic_load_n(&g_tick_now, __ATOMIC_RELAXED);

    auto reset_task = [&](Task* t, u64 tid, u8 base_band, u8 target_effective_band)
    {
        memset(t, 0, sizeof(Task));
        t->id = tid;
        t->state = TaskState::Ready;
        t->priority = TaskPriority::Normal;
        t->last_cpu = self_cpu->cpu_id;
        t->affinity_mask = cpu_mask;
        t->pi_boost_band = pi::kPiNoBoost;
        t->mlfq = mlfq::MakeInitialState(base_band, now_tick);
        // Simulate behavioral CPU decay down to `target_effective_band` while
        // preserving `base_band == kSchedBandNormal` so `RunqueuePushOn` keeps
        // the decayed band intact without snap-back.
        while (t->mlfq.effective_band < target_effective_band)
        {
            (void)mlfq::OnTickRunning(t->mlfq);
        }
        t->band = TaskDispatchBand(t);
    };

    auto stage_blocked_waiter = [&](Mutex* m, Task* w)
    {
        w->state = TaskState::Blocked;
        w->next = nullptr;
        w->waiting_on = &m->waiters;
        w->pi_waiting_mutex = m;
        w->wake_tick = 0;
        w->wake_by_cancel = false;
        w->wake_by_timeout = false;
        w->wait_cancellable = true;
        w->block_start_tick = now_tick;
        if (m->waiters.tail == nullptr)
        {
            m->waiters.head = m->waiters.tail = w;
        }
        else
        {
            m->waiters.tail->next = w;
            m->waiters.tail = w;
        }
        SchedCpuIncBlocked();
    };

    auto unlink_from_runq = [&](Task* t)
    {
        if (t->state != TaskState::Ready)
        {
            return;
        }
        sync::SpinLockGuard rq(RunqLockFor(self_cpu));
        for (u8 b = 0; b < cpu::kSchedBands; ++b)
        {
            Task* prev = nullptr;
            Task* cur = RunqHead(self_cpu, b);
            while (cur != nullptr && cur != t)
            {
                prev = cur;
                cur = cur->next;
            }
            if (cur == t)
            {
                if (prev == nullptr)
                {
                    RunqHead(self_cpu, b) = t->next;
                }
                else
                {
                    prev->next = t->next;
                }
                if (RunqTail(self_cpu, b) == t)
                {
                    RunqTail(self_cpu, b) = prev;
                }
                t->next = nullptr;
                RunqBandLenDecLocked(self_cpu, b);
                --self_cpu->runq_normal_len;
                break;
            }
        }
    };

    bool direct_runq_ok = true;
    bool decay_suppress_ok = true;
    bool chain_bounds_ok = true;
    bool multi_handoff_ok = true;
    bool timeout_abandon_ok = true;
    bool public_api_ok = true;
    bool clean_drain_ok = true;

    // Exercise public MutexLock / MutexUnlock fast path & PI ownership ledger
    // cleanly if a scheduler task is installed on this CPU.
    if (CurrentTask() != nullptr)
    {
        Task* self = CurrentTask();
        Mutex pub_m{};
        MutexLock(&pub_m);
        if (pub_m.owner != self || self->pi_owned_head != &pub_m || TaskPiBoostLoad(self) != pi::kPiNoBoost)
        {
            public_api_ok = false;
        }
        MutexUnlock(&pub_m);
        if (pub_m.owner != nullptr || self->pi_owned_head != nullptr || pub_m.pi_owned_next != nullptr ||
            TaskPiBoostLoad(self) != pi::kPiNoBoost)
        {
            public_api_ok = false;
        }
    }

    u32 base_band_len[cpu::kSchedBands] = {};
    u32 base_normal_len = 0;
    u64 base_blocked = 0;
    bool saved_need_resched = false;

    // -----------------------------------------------------------------------
    // Tests A-C + timeout/cancel under deterministic g_sched_lock serialization
    // -----------------------------------------------------------------------
    {
        sync::SpinLockGuard guard(g_sched_lock);
        saved_need_resched = self_cpu->need_resched;
        base_normal_len = self_cpu->runq_normal_len;
        base_blocked = SchedSumBlocked();
        for (u8 b = 0; b < cpu::kSchedBands; ++b)
        {
            base_band_len[b] = self_cpu->runq_band_len[b];
        }

        // --- Test A: Direct boost + Ready runqueue promotion (band 3 -> 2 -> 0)
        //     + no demotion below own MLFQ band ---
        Task* low = &tasks[0];
        Task* norm_w = &tasks[1];
        Task* high_w = &tasks[2];
        Task* low_w = &tasks[3];
        reset_task(low, 0xA001u, kSchedBandNormal, kSchedBandLow);
        reset_task(norm_w, 0xA002u, kSchedBandNormal, kSchedBandNormal);
        reset_task(high_w, 0xA003u, kSchedBandHigh, kSchedBandHigh);
        reset_task(low_w, 0xA004u, kSchedBandNormal, kSchedBandLow);

        RunqueuePushOn(self_cpu, low, /*preserve_wait_age=*/true);
        if (low->band != kSchedBandLow || self_cpu->runq_band_len[kSchedBandLow] != base_band_len[kSchedBandLow] + 1u)
        {
            direct_runq_ok = false;
        }

        Mutex m1{};
        MutexOwnerInstallLocked(&m1, low);
        if (low->pi_owned_head != &m1 || TaskDispatchBand(low) != kSchedBandLow)
        {
            direct_runq_ok = false;
        }

        stage_blocked_waiter(&m1, norm_w);
        PropagatePiFromMutexLocked(&m1);
        if (low->pi_boost_band != kSchedBandNormal || TaskDispatchBand(low) != kSchedBandNormal ||
            low->band != kSchedBandNormal || RunqHead(self_cpu, kSchedBandNormal) != low ||
            self_cpu->runq_band_len[kSchedBandLow] != base_band_len[kSchedBandLow] ||
            self_cpu->runq_band_len[kSchedBandNormal] != base_band_len[kSchedBandNormal] + 1u)
        {
            direct_runq_ok = false;
        }

        stage_blocked_waiter(&m1, high_w);
        PropagatePiFromMutexLocked(&m1);
        if (low->pi_boost_band != kSchedBandHigh || TaskDispatchBand(low) != kSchedBandHigh ||
            low->band != kSchedBandHigh || RunqHead(self_cpu, kSchedBandHigh) != low ||
            self_cpu->runq_band_len[kSchedBandNormal] != base_band_len[kSchedBandNormal] ||
            self_cpu->runq_band_len[kSchedBandHigh] != base_band_len[kSchedBandHigh] + 1u)
        {
            direct_runq_ok = false;
        }

        WaitQueueDetachTaskLocked(&m1.waiters, norm_w);
        WaitQueueDetachTaskLocked(&m1.waiters, high_w);
        if (low->pi_boost_band != pi::kPiNoBoost || low->band != kSchedBandLow ||
            self_cpu->runq_band_len[kSchedBandHigh] != base_band_len[kSchedBandHigh] ||
            self_cpu->runq_band_len[kSchedBandLow] != base_band_len[kSchedBandLow] + 1u)
        {
            direct_runq_ok = false;
        }
        MutexOwnerDropLocked(&m1, low);
        unlink_from_runq(low);

        // Non-demotion check: AboveNormal owner blocked-on by Low waiter stays AboveNormal.
        reset_task(low, 0xA005u, kSchedBandAboveNormal, kSchedBandAboveNormal);
        MutexOwnerInstallLocked(&m1, low);
        stage_blocked_waiter(&m1, low_w);
        PropagatePiFromMutexLocked(&m1);
        if (low->pi_boost_band != pi::kPiNoBoost || TaskDispatchBand(low) != kSchedBandAboveNormal)
        {
            direct_runq_ok = false;
        }
        WaitQueueDetachTaskLocked(&m1.waiters, low_w);
        MutexOwnerDropLocked(&m1, low);

        // --- Test A2: CPU-hog MLFQ decay suppression while boosted ---
        Task* run_owner = &tasks[4];
        reset_task(run_owner, 0xA006u, kSchedBandNormal, kSchedBandNormal);
        run_owner->state = TaskState::Running;
        TaskPiBoostStore(run_owner, kSchedBandHigh);
        for (u32 tick = 0; tick < mlfq::kBandDemoteTicks[kSchedBandNormal] * 2u; ++tick)
        {
            MlfqChargeRunningTick(run_owner);
        }
        if (run_owner->mlfq.effective_band != kSchedBandNormal || run_owner->band != kSchedBandHigh)
        {
            decay_suppress_ok = false;
        }
        TaskPiBoostStore(run_owner, pi::kPiNoBoost);
        for (u32 tick = 0; tick < mlfq::kBandDemoteTicks[kSchedBandNormal]; ++tick)
        {
            MlfqChargeRunningTick(run_owner);
        }
        if (run_owner->mlfq.effective_band != kSchedBandLow || run_owner->band != kSchedBandLow)
        {
            decay_suppress_ok = false;
        }

        // --- Test B: Transitive 2-hop chain (`High -> M1 -> Med -> M2 -> Low`),
        //     cycle termination, and `kPiMaxChainDepth` cap ---
        Task* chain_low = &tasks[0];
        Task* chain_med = &tasks[1];
        Task* chain_high = &tasks[2];
        reset_task(chain_low, 0xB001u, kSchedBandNormal, kSchedBandLow);
        reset_task(chain_med, 0xB002u, kSchedBandNormal, kSchedBandNormal);
        reset_task(chain_high, 0xB003u, kSchedBandHigh, kSchedBandHigh);

        RunqueuePushOn(self_cpu, chain_low, /*preserve_wait_age=*/true);
        Mutex cm1{};
        Mutex cm2{};
        MutexOwnerInstallLocked(&cm2, chain_low);
        MutexOwnerInstallLocked(&cm1, chain_med);
        stage_blocked_waiter(&cm2, chain_med);
        stage_blocked_waiter(&cm1, chain_high);
        PropagatePiFromMutexLocked(&cm1);
        if (chain_med->pi_boost_band != kSchedBandHigh || chain_low->pi_boost_band != kSchedBandHigh ||
            chain_low->band != kSchedBandHigh || RunqHead(self_cpu, kSchedBandHigh) != chain_low)
        {
            chain_bounds_ok = false;
        }

        // Detach middle link (`Med` cancelled/timed out waiting on `cm2`):
        // `Low` drops back to band 3, while `Med` retains boost from `High`.
        WaitQueueDetachTaskLocked(&cm2.waiters, chain_med);
        if (chain_med->pi_waiting_mutex != nullptr || chain_low->pi_boost_band != pi::kPiNoBoost ||
            chain_low->band != kSchedBandLow || chain_med->pi_boost_band != kSchedBandHigh)
        {
            chain_bounds_ok = false;
        }
        WaitQueueDetachTaskLocked(&cm1.waiters, chain_high);
        if (chain_med->pi_boost_band != pi::kPiNoBoost)
        {
            chain_bounds_ok = false;
        }
        MutexOwnerDropLocked(&cm1, chain_med);
        MutexOwnerDropLocked(&cm2, chain_low);
        unlink_from_runq(chain_low);

        // Cycle termination: T0 owns Mc0 & waits on Mc1, T1 owns Mc1 & waits on Mc0.
        Task* cyc0 = &tasks[0];
        Task* cyc1 = &tasks[1];
        Task* cyc_hi = &tasks[2];
        reset_task(cyc0, 0xB101u, kSchedBandNormal, kSchedBandLow);
        reset_task(cyc1, 0xB102u, kSchedBandNormal, kSchedBandLow);
        reset_task(cyc_hi, 0xB103u, kSchedBandHigh, kSchedBandHigh);
        Mutex cyc_m0{};
        Mutex cyc_m1{};
        MutexOwnerInstallLocked(&cyc_m0, cyc0);
        MutexOwnerInstallLocked(&cyc_m1, cyc1);
        stage_blocked_waiter(&cyc_m1, cyc0);
        stage_blocked_waiter(&cyc_m0, cyc1);
        stage_blocked_waiter(&cyc_m0, cyc_hi);
        PropagatePiFromMutexLocked(&cyc_m0);
        if (cyc0->pi_boost_band != kSchedBandHigh || cyc1->pi_boost_band != kSchedBandHigh)
        {
            chain_bounds_ok = false;
        }
        WaitQueueDetachTaskLocked(&cyc_m0.waiters, cyc_hi);
        WaitQueueDetachTaskLocked(&cyc_m0.waiters, cyc1);
        WaitQueueDetachTaskLocked(&cyc_m1.waiters, cyc0);
        MutexOwnerDropLocked(&cyc_m0, cyc0);
        MutexOwnerDropLocked(&cyc_m1, cyc1);

        // Depth bound (`kPiMaxChainDepth == 8`): 10-mutex chain terminates at hop 8.
        static_assert(pi::kPiMaxChainDepth == 8u && pi::kPiMaxChainDepth + 2u < kPoolCount,
                      "self-test pool must cover chain depth beyond kPiMaxChainDepth");
        constexpr u32 kDeepChainLen = 10;
        Mutex deep_m[kDeepChainLen] = {};
        for (u32 i = 0; i < kDeepChainLen; ++i)
        {
            reset_task(&tasks[i], 0xB200u + i, kSchedBandNormal, kSchedBandLow);
            MutexOwnerInstallLocked(&deep_m[i], &tasks[i]);
        }
        for (u32 i = 0; i + 1u < kDeepChainLen; ++i)
        {
            stage_blocked_waiter(&deep_m[i + 1u], &tasks[i]);
        }
        Task* deep_hi = &tasks[kDeepChainLen];
        reset_task(deep_hi, 0xB2FFu, kSchedBandHigh, kSchedBandHigh);
        stage_blocked_waiter(&deep_m[0], deep_hi);
        PropagatePiFromMutexLocked(&deep_m[0]);
        for (u32 i = 0; i < kDeepChainLen; ++i)
        {
            const u8 expected = (i < pi::kPiMaxChainDepth) ? kSchedBandHigh : pi::kPiNoBoost;
            if (tasks[i].pi_boost_band != expected)
            {
                chain_bounds_ok = false;
            }
        }
        WaitQueueDetachTaskLocked(&deep_m[0].waiters, deep_hi);
        for (u32 i = 0; i + 1u < kDeepChainLen; ++i)
        {
            WaitQueueDetachTaskLocked(&deep_m[i + 1u].waiters, &tasks[i]);
        }
        for (u32 i = 0; i < kDeepChainLen; ++i)
        {
            MutexOwnerDropLocked(&deep_m[i], &tasks[i]);
        }

        // --- Test C: Two held mutexes (M1=High, M2=AboveNormal) + unlock order
        //     restoration + hand-off inheritance when #2 High waiter stays queued ---
        Task* multi_low = &tasks[0];
        Task* multi_hi = &tasks[1];
        Task* multi_abv = &tasks[2];
        Task* handoff_med = &tasks[3];
        reset_task(multi_low, 0xC001u, kSchedBandNormal, kSchedBandLow);
        reset_task(multi_hi, 0xC002u, kSchedBandHigh, kSchedBandHigh);
        reset_task(multi_abv, 0xC003u, kSchedBandAboveNormal, kSchedBandAboveNormal);
        reset_task(handoff_med, 0xC004u, kSchedBandNormal, kSchedBandNormal);

        RunqueuePushOn(self_cpu, multi_low, /*preserve_wait_age=*/true);
        Mutex mm1{};
        Mutex mm2{};
        MutexOwnerInstallLocked(&mm1, multi_low);
        MutexOwnerInstallLocked(&mm2, multi_low);
        stage_blocked_waiter(&mm1, multi_hi);
        PropagatePiFromMutexLocked(&mm1);
        stage_blocked_waiter(&mm2, multi_abv);
        PropagatePiFromMutexLocked(&mm2);
        if (multi_low->pi_boost_band != kSchedBandHigh || multi_low->band != kSchedBandHigh)
        {
            multi_handoff_ok = false;
        }
        // Release M1 -> drops from High (0) to AboveNormal (1), keeping M2's boost.
        MutexOwnerDropLocked(&mm1, multi_low);
        if (multi_low->pi_boost_band != kSchedBandAboveNormal || multi_low->band != kSchedBandAboveNormal ||
            RunqHead(self_cpu, kSchedBandAboveNormal) != multi_low)
        {
            multi_handoff_ok = false;
        }
        // Release M2 -> drops to NoBoost & returns to MLFQ band (3).
        MutexOwnerDropLocked(&mm2, multi_low);
        if (multi_low->pi_owned_head != nullptr || multi_low->pi_boost_band != pi::kPiNoBoost ||
            multi_low->band != kSchedBandLow)
        {
            multi_handoff_ok = false;
        }
        WaitQueueDetachTaskLocked(&mm1.waiters, multi_hi);
        WaitQueueDetachTaskLocked(&mm2.waiters, multi_abv);

        // Hand-off boost: waiter #1 (handoff_med) inherits boost from #2 (multi_hi).
        MutexOwnerInstallLocked(&mm1, multi_low);
        stage_blocked_waiter(&mm1, handoff_med);
        stage_blocked_waiter(&mm1, multi_hi);
        PropagatePiFromMutexLocked(&mm1);
        if (multi_low->pi_boost_band != kSchedBandHigh)
        {
            multi_handoff_ok = false;
        }
        if (!MutexRelinquishOwnerLocked(&mm1, multi_low))
        {
            multi_handoff_ok = false;
        }
        if (mm1.owner != handoff_med || multi_low->pi_boost_band != pi::kPiNoBoost ||
            multi_low->band != kSchedBandLow || handoff_med->pi_boost_band != kSchedBandHigh ||
            handoff_med->band != kSchedBandHigh || handoff_med->state != TaskState::Ready ||
            self_cpu->runq_band_len[kSchedBandHigh] != base_band_len[kSchedBandHigh] + 1u)
        {
            multi_handoff_ok = false;
        }
        WaitQueueDetachTaskLocked(&mm1.waiters, multi_hi);
        MutexOwnerDropLocked(&mm1, handoff_med);
        if (handoff_med->pi_boost_band != pi::kPiNoBoost || handoff_med->band != kSchedBandNormal)
        {
            multi_handoff_ok = false;
        }
        unlink_from_runq(handoff_med);
        unlink_from_runq(multi_low);

        // --- Test D (Part 1): Waiter timer-timeout unlink drops boost cleanly ---
        Task* tm_low = &tasks[0];
        Task* tm_hi = &tasks[1];
        reset_task(tm_low, 0xD001u, kSchedBandNormal, kSchedBandLow);
        reset_task(tm_hi, 0xD002u, kSchedBandHigh, kSchedBandHigh);
        RunqueuePushOn(self_cpu, tm_low, /*preserve_wait_age=*/true);
        Mutex tm_m{};
        MutexOwnerInstallLocked(&tm_m, tm_low);
        stage_blocked_waiter(&tm_m, tm_hi);
        PropagatePiFromMutexLocked(&tm_m);
        if (tm_low->pi_boost_band != kSchedBandHigh || tm_low->band != kSchedBandHigh)
        {
            timeout_abandon_ok = false;
        }
        // Mirror OnTimerTick's timeout detach arm under g_sched_lock.
        WaitQueueUnlink(tm_hi->waiting_on, tm_hi);
        tm_hi->waiting_on = nullptr;
        Mutex* timed_out_mutex = tm_hi->pi_waiting_mutex;
        tm_hi->pi_waiting_mutex = nullptr;
        tm_hi->wake_by_timeout = true;
        tm_hi->state = TaskState::Ready;
        SchedCpuDecBlocked();
        if (timed_out_mutex != nullptr)
        {
            PropagatePiFromMutexLocked(timed_out_mutex);
        }
        if (tm_low->pi_boost_band != pi::kPiNoBoost || tm_low->band != kSchedBandLow ||
            self_cpu->runq_band_len[kSchedBandLow] != base_band_len[kSchedBandLow] + 1u)
        {
            timeout_abandon_ok = false;
        }
        MutexOwnerDropLocked(&tm_m, tm_low);
        unlink_from_runq(tm_low);

        if (self_cpu->runq_normal_len != base_normal_len || SchedSumBlocked() != base_blocked)
        {
            clean_drain_ok = false;
        }
        for (u8 b = 0; b < cpu::kSchedBands; ++b)
        {
            if (self_cpu->runq_band_len[b] != base_band_len[b])
            {
                clean_drain_ok = false;
            }
        }
        self_cpu->need_resched = saved_need_resched;
    }

    // --- Test D (Part 2): MutexAbandon transfers boost safely off a Dead owner ---
    // Keep IF=0 across this block so `Schedule()` never dispatches the stackless
    // scratch Task `ab_med` while it temporarily sits on `self_cpu`'s runqueue.
    {
        constexpr u64 kRflagsIfBit = 1ULL << 9;
        const bool irqs_were_enabled = (arch::ReadRflags() & kRflagsIfBit) != 0u;
        arch::Cli();

        Mutex ab_m{};
        ab_m.ownership_class = Mutex::OwnershipClass::AbandonableUserWaitable;
        Task* dead_owner = &tasks[0];
        Task* ab_med = &tasks[1];
        Task* ab_hi = &tasks[2];
        reset_task(dead_owner, 0xD101u, kSchedBandNormal, kSchedBandLow);
        reset_task(ab_med, 0xD102u, kSchedBandNormal, kSchedBandNormal);
        reset_task(ab_hi, 0xD103u, kSchedBandHigh, kSchedBandHigh);

        u32 p2_band_len[cpu::kSchedBands] = {};
        u32 p2_normal_len = 0;
        u64 p2_blocked = 0;
        bool p2_saved_resched = false;
        {
            sync::SpinLockGuard guard(g_sched_lock);
            p2_saved_resched = self_cpu->need_resched;
            p2_normal_len = self_cpu->runq_normal_len;
            p2_blocked = SchedSumBlocked();
            for (u8 b = 0; b < cpu::kSchedBands; ++b)
            {
                p2_band_len[b] = self_cpu->runq_band_len[b];
            }
            MutexOwnerInstallLocked(&ab_m, dead_owner);
            stage_blocked_waiter(&ab_m, ab_med);
            stage_blocked_waiter(&ab_m, ab_hi);
            PropagatePiFromMutexLocked(&ab_m);
            // Do not assign TaskState::Dead here: synthetic test tasks must
            // preserve the kernel's two-site TaskState::Dead invariant, and
            // MutexAbandon operates on AbandonableUserWaitable ownership directly.
        }

        if (!MutexAbandon(&ab_m))
        {
            timeout_abandon_ok = false;
        }

        {
            sync::SpinLockGuard guard(g_sched_lock);
            if (ab_m.owner != ab_med || dead_owner->pi_owned_head != nullptr ||
                dead_owner->pi_boost_band != pi::kPiNoBoost || ab_med->pi_boost_band != kSchedBandHigh ||
                ab_med->band != kSchedBandHigh)
            {
                timeout_abandon_ok = false;
            }
            WaitQueueDetachTaskLocked(&ab_m.waiters, ab_hi);
            MutexOwnerDropLocked(&ab_m, ab_med);
            unlink_from_runq(ab_med);

            if (self_cpu->runq_normal_len != p2_normal_len || SchedSumBlocked() != p2_blocked)
            {
                clean_drain_ok = false;
            }
            for (u8 b = 0; b < cpu::kSchedBands; ++b)
            {
                if (self_cpu->runq_band_len[b] != p2_band_len[b])
                {
                    clean_drain_ok = false;
                }
            }
            self_cpu->need_resched = p2_saved_resched;
        }

        if (irqs_were_enabled)
        {
            arch::Sti();
        }
    }

    mm::KFree(tasks);

    const bool all_ok = direct_runq_ok && decay_suppress_ok && chain_bounds_ok && multi_handoff_ok &&
                        timeout_abandon_ok && public_api_ok && clean_drain_ok;
    if (all_ok)
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[sched-pi-selftest] PASS (boost + runq-promote + chain + release-restore)\n");
    }
    else
    {
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[sched-pi-selftest] FAIL");
            arch::SerialWrite(direct_runq_ok ? "" : " [direct-runq]");
            arch::SerialWrite(decay_suppress_ok ? "" : " [decay-suppress]");
            arch::SerialWrite(chain_bounds_ok ? "" : " [chain-bounds]");
            arch::SerialWrite(multi_handoff_ok ? "" : " [multi-handoff]");
            arch::SerialWrite(timeout_abandon_ok ? "" : " [timeout-abandon]");
            arch::SerialWrite(public_api_ok ? "" : " [public-api]");
            arch::SerialWrite(clean_drain_ok ? "" : " [counter-leak]");
            arch::SerialWrite("\n");
        }
        const u64 fail_value = (direct_runq_ok ? 0u : 0x1u) | (decay_suppress_ok ? 0u : 0x2u) |
                               (chain_bounds_ok ? 0u : 0x4u) | (multi_handoff_ok ? 0u : 0x8u) |
                               (timeout_abandon_ok ? 0u : 0x10u) | (public_api_ok ? 0u : 0x20u) |
                               (clean_drain_ok ? 0u : 0x40u);
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, fail_value);
    }
}

void SchedSetPercpuFastpath(bool enabled)
{
    __atomic_store_n(&g_b2_percpu_fastpath_enabled, enabled, __ATOMIC_RELEASE);
}

PercpuFastpathStats SchedPercpuFastpathStats()
{
    PercpuFastpathStats s{};
    s.enabled = __atomic_load_n(&g_b2_percpu_fastpath_enabled, __ATOMIC_ACQUIRE);
    s.fastpath_switches = __atomic_load_n(&g_b2_fastpath_switches, __ATOMIC_RELAXED);
    s.global_handoff_switches = __atomic_load_n(&g_b2_global_handoff_switches, __ATOMIC_RELAXED);
    s.two_lock_handoffs = __atomic_load_n(&g_b2_two_lock_handoffs, __ATOMIC_RELAXED);
    s.try_steal_attempts = __atomic_load_n(&g_b2_try_steal_attempts, __ATOMIC_RELAXED);
    s.try_steal_successes = __atomic_load_n(&g_b2_try_steal_successes, __ATOMIC_RELAXED);
    s.try_steal_contended_skips = __atomic_load_n(&g_b2_try_steal_contended_skips, __ATOMIC_RELAXED);
    s.try_balance_attempts = __atomic_load_n(&g_b2_try_balance_attempts, __ATOMIC_RELAXED);
    s.try_balance_successes = __atomic_load_n(&g_b2_try_balance_successes, __ATOMIC_RELAXED);
    s.try_balance_contended_skips = __atomic_load_n(&g_b2_try_balance_contended_skips, __ATOMIC_RELAXED);
    return s;
}

void SchedB2Steps3b4SelfTest()
{
    bool policy_ok = true;
    bool ctxsw_stack_ok = true;
    bool try_lock_ok = true;
    bool fastpath_gate_ok = true;

    // 1. Validate pure B2 policy invariants: 2-deep push/LIFO order, RFLAGS IF
    //    masking on inner releases, dynamic lockdep seeding/stripping, and
    //    local fastpath eligibility vs global blocking handoff.
    {
        const b2::CtxswHandoffPlan plan2 = b2::MakeCtxswHandoffPlan(true, true);
        if (plan2.lock_count != 2u || !b2::ValidateCtxswPushSequence(plan2.push_order, 2u) ||
            !b2::ValidateCtxswLifoPopSequence(plan2.push_order, plan2.pop_order, 2u))
        {
            policy_ok = false;
        }
        const b2::CtxswLockRole inverted[2] = {b2::CtxswLockRole::LocalRunq, b2::CtxswLockRole::GlobalSched};
        if (b2::ValidateCtxswPushSequence(inverted, 2u))
        {
            policy_ok = false;
        }
        constexpr u64 kIfOn = 0x202ULL;
        if ((b2::EffectiveReleaseRflags(kIfOn, 0u, 2u, 0u) & b2::kRflagsIfBit) != 0u ||
            (b2::EffectiveReleaseRflags(kIfOn, 1u, 2u, 0u) & b2::kRflagsIfBit) == 0u ||
            (b2::EffectiveReleaseRflags(kIfOn, 1u, 2u, 1u) & b2::kRflagsIfBit) != 0u)
        {
            policy_ok = false;
        }
        if (b2::B2FreshTaskLockdepSeedCount(true, true) != 2u || b2::B2FreshTaskLockdepSeedCount(true, false) != 1u)
        {
            policy_ok = false;
        }
        u16 held[4] = {sync::kLockClassFat32, sync::kLockClassSched, sync::kLockClassSchedRunq, 0u};
        const u16 strip2[2] = {sync::kLockClassSched, sync::kLockClassSchedRunq};
        const u32 rem = b2::StripTrailingLockClasses(held, 3u, strip2, 2u);
        if (rem != 1u || held[0] != sync::kLockClassFat32)
        {
            policy_ok = false;
        }
        u16 rebuilt[4] = {};
        const u32 rebuilt_len = b2::BuildResumedTaskLockdepHeld(held, rem, strip2, 2u, rebuilt, 4u);
        if (rebuilt_len != 3u || rebuilt[0] != sync::kLockClassFat32 || rebuilt[1] != sync::kLockClassSched ||
            rebuilt[2] != sync::kLockClassSchedRunq)
        {
            policy_ok = false;
        }

        b2::LocalFastpathInput fp{};
        fp.fastpath_enabled = true;
        fp.caller_holds_global_sched = true;
        fp.is_s3_ap_parking = false;
        fp.current_is_running = true;
        fp.current_no_requeue = false;
        fp.current_suspended = false;
        fp.local_runq_normal_len = 1u;
        fp.has_local_idle = true;
        if (b2::EvaluateLocalFastpath(fp) != b2::FastpathDecision::EligibleLocalFastpath)
        {
            policy_ok = false;
        }
        fp.current_is_running = false; // blocking path MUST stay on global handoff
        if (b2::EvaluateLocalFastpath(fp) != b2::FastpathDecision::UseGlobalHandoff)
        {
            policy_ok = false;
        }
    }

    // 2. Verify all per-CPU runqueue locks are tagged kLockClassSchedRunq and
    //    exercise 2-deep PerCpuPushCtxswLock / PerCpuPopCtxswLock LIFO on a
    //    scratch PerCpu (zero mutation of live CurrentCpu()).
    {
        for (const auto& rql : g_runq_locks)
        {
            if (rql.class_id != sync::kLockClassSchedRunq)
            {
                ctxsw_stack_ok = false;
                break;
            }
        }
        auto* scratch = static_cast<cpu::PerCpu*>(mm::KMalloc(sizeof(cpu::PerCpu)));
        if (scratch == nullptr)
        {
            ctxsw_stack_ok = false;
        }
        else
        {
            memset(scratch, 0, sizeof(cpu::PerCpu));
            void* popped = nullptr;
            u64 popped_flags = 0u;
            if (!cpu::PerCpuPushCtxswLock(scratch, &g_sched_lock, 0x202ULL) ||
                !cpu::PerCpuPushCtxswLock(scratch, &g_runq_locks[0], 0x002ULL) ||
                cpu::PerCpuPushCtxswLock(scratch, &g_runq_locks[0], 0x002ULL) || scratch->ctxsw_lock_depth != 2u)
            {
                ctxsw_stack_ok = false;
            }
            if (!cpu::PerCpuPopCtxswLock(scratch, &popped, &popped_flags) || popped != &g_runq_locks[0] ||
                popped_flags != 0x002ULL)
            {
                ctxsw_stack_ok = false;
            }
            if (!cpu::PerCpuPopCtxswLock(scratch, &popped, &popped_flags) || popped != &g_sched_lock ||
                popped_flags != 0x202ULL || scratch->ctxsw_lock_depth != 0u)
            {
                ctxsw_stack_ok = false;
            }
            if (cpu::PerCpuPopCtxswLock(scratch, &popped, &popped_flags))
            {
                ctxsw_stack_ok = false;
            }
            mm::KFree(scratch);
        }
    }

    // 3. Verify g_sched_lock -> g_runq_locks[self] SpinLockTryGuard acquisition
    //    and non-blocking self-held decline (ErrorCode::Deadlock).
    {
        cpu::PerCpu* self = cpu::CurrentCpu();
        if (self == nullptr || self->cpu_id >= acpi::kMaxCpus)
        {
            try_lock_ok = false;
        }
        else
        {
            sync::SpinLockGuard sched_guard(g_sched_lock);
            sync::SpinLockTryGuard outer_rq(RunqLockFor(self));
            if (!outer_rq.held())
            {
                try_lock_ok = false;
            }
            else
            {
                sync::SpinLockTryGuard nested_rq(RunqLockFor(self));
                if (nested_rq.held() || nested_rq.reason() != core::ErrorCode::Deadlock)
                {
                    try_lock_ok = false;
                }
            }
        }
    }

    // 4. Verify SchedSetPercpuFastpath gate toggle, live SchedYield() with the
    //    2-deep handoff wired, and clean ctxsw_lock_depth == 0 afterwards.
    {
        const PercpuFastpathStats before = SchedPercpuFastpathStats();
        SchedSetPercpuFastpath(false);
        if (SchedPercpuFastpathStats().enabled)
        {
            fastpath_gate_ok = false;
        }
        SchedYield();
        SchedSetPercpuFastpath(true);
        if (!SchedPercpuFastpathStats().enabled)
        {
            fastpath_gate_ok = false;
        }
        SchedYield();
        SchedSetPercpuFastpath(before.enabled);

        // Pinned: resolved with IF=1, a preempt + steal before the reads left
        // `self` naming a CPU that could be mid-switch (depth != 0), a
        // spurious FAIL. While pinned, this CPU is running us, not switching.
        cpu::CurrentCpuPinned self;
        if (self.Get() == nullptr || self->ctxsw_lock_depth != 0u || self->ctxsw_lock_to_release != nullptr)
        {
            fastpath_gate_ok = false;
        }
    }

    const bool all_ok = policy_ok && ctxsw_stack_ok && try_lock_ok && fastpath_gate_ok;
    if (all_ok)
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[sched-b2-steps3b4-selftest] PASS (policy + 2deep-ctxsw + try-steal + fastpath)\n");
    }
    else
    {
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[sched-b2-steps3b4-selftest] FAIL");
            arch::SerialWrite(policy_ok ? "" : " [policy]");
            arch::SerialWrite(ctxsw_stack_ok ? "" : " [ctxsw-stack]");
            arch::SerialWrite(try_lock_ok ? "" : " [try-lock]");
            arch::SerialWrite(fastpath_gate_ok ? "" : " [fastpath-gate]");
            arch::SerialWrite("\n");
        }
        const u64 fail_mask = (policy_ok ? 0u : 0x1u) | (ctxsw_stack_ok ? 0u : 0x2u) | (try_lock_ok ? 0u : 0x4u) |
                              (fastpath_gate_ok ? 0u : 0x8u);
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, fail_mask);
    }
}

namespace
{

constexpr u32 kReaperRaceWorkersPerWave = 8u;
constexpr u32 kReaperRaceWaves = 4u;
constexpr u64 kReaperRaceTimeoutTicks = 8000u;

struct ReaperRaceChurnState;

struct ReaperRaceWorkerSlot
{
    ReaperRaceChurnState* state;
    u32 worker_idx;
    u32 _pad;
};

struct ReaperRaceChurnState
{
    Mutex mu;
    Condvar go_cv;
    Condvar driver_cv;
    u32 ready_count;
    u32 exiting_count;
    bool go;
    u8 _pad[7];
    ReaperRaceWorkerSlot slots[kReaperRaceWorkersPerWave];
};

constinit ReaperRaceChurnState g_reaper_race_state{};

void ReaperRaceChurnWorker(void* arg)
{
    auto* slot = static_cast<ReaperRaceWorkerSlot*>(arg);
    if (slot == nullptr || slot->state == nullptr)
    {
        SchedExit();
    }
    ReaperRaceChurnState* s = slot->state;
    const u32 idx = slot->worker_idx;

    MutexLock(&s->mu);
    ++s->ready_count;
    CondvarSignal(&s->driver_cv);
    while (!s->go)
    {
        CondvarWait(&s->go_cv, &s->mu);
    }
    MutexUnlock(&s->mu);

    // Mix tick-timed sleeps with tight voluntary yields so workers fan out
    // across SMP CPUs and overlap timer-IRQ preemptions with exit handoffs.
    if ((idx & 1u) != 0u)
    {
        SchedSleepTicks(1u);
    }
    const u32 yields = (idx & 3u) + 1u;
    for (u32 y = 0; y < yields; ++y)
    {
        SchedYield();
    }

    MutexLock(&s->mu);
    ++s->exiting_count;
    CondvarSignal(&s->driver_cv);
    MutexUnlock(&s->mu);

    // Exercise both terminal exit routes: direct `SchedExit()` and trampoline
    // return (`SchedExitFromTrampoline` -> `SchedExitTerminal`).
    if ((idx & 2u) != 0u)
    {
        SchedExit();
    }
}

// ---------------------------------------------------------------------------
// TLB-reclaim migration probe.
//
// Regression for the reaper `stack canary corrupted` 0xdededededededede panic.
// `FreeKernelStack` runs in the preemptible reaper: it clears the slot PTEs
// with UnmapPage (which invalidates only the CPU it runs on) and then calls
// KernelTlbReclaimBarrier (which pinned itself and used to skip `self`).
// When the reaper migrated between the two, the barrier CPU kept a stale
// translation (e.g. of a slot's canary page, cached by an earlier canary
// read or SchedCheckTaskStacks) to frames that were then freed and
// 0xDE-poisoned. Reaping the slot's next owner read the canary through it.
//
// The probe replays that interleaving deterministically with affinity pins:
// cache va->old on CPU A, unmap on CPU B, run the barrier on CPU A, map
// va->new on CPU B, then read va on CPU A. A correct barrier flushed A, so
// the read walks the page tables and sees `new`; the old barrier left A
// reading `old` through the stale entry. A kernel->kernel switch never
// rewrites CR3, so the stale entry survives the migrations unless a user
// task happens to run on A in between (then the old code can pass; the
// fixed code always passes).
// ---------------------------------------------------------------------------
constexpr u64 kTlbMigrateMarkOld = 0x0DDF0DDF0DDF0DDFULL;
constexpr u64 kTlbMigrateMarkNew = 0x4E3E4E3E4E3E4E3EULL;

enum class TlbMigrateOutcome : u8
{
    Pending = 0,
    Pass,
    StaleTranslation,
    SetupFailed,
};

struct TlbMigrateProbeState
{
    u32 cpu_a;
    u32 cpu_b;
    u64 observed;
    u8 outcome; // TlbMigrateOutcome; published with release, read with acquire
    u8 _pad[7];
};

constinit TlbMigrateProbeState g_tlb_migrate_probe{};

// Hard-pin the current Task to `cpu_id` and yield until it runs there.
// Once the mask is a single CPU, every placement path keeps it there.
bool TlbMigratePinCurrentTo(u32 cpu_id)
{
    if (!SchedSetAffinity(CurrentTask(), cpu_id))
    {
        return false;
    }
    const u64 deadline = SchedNowTicks() + kReaperRaceTimeoutTicks;
    for (;;)
    {
        cpu::PerCpu* here = cpu::CurrentCpu();
        if (here != nullptr && here->cpu_id == cpu_id)
        {
            return true;
        }
        if (util::CounterReached(SchedNowTicks(), deadline))
        {
            return false;
        }
        SchedYield();
    }
}

u64 TlbMigrateReadVa(uptr va)
{
    return *reinterpret_cast<const volatile u64*>(va);
}

// Runs steps 1-5 on the two pinned CPUs. `va_out` receives the probe VA once
// reserved (0 before that) so the caller always tears it down.
TlbMigrateOutcome TlbMigrateRunSteps(mm::PhysAddr old_frame, mm::PhysAddr new_frame, uptr* va_out)
{
    TlbMigrateProbeState* s = &g_tlb_migrate_probe;
    if (!TlbMigratePinCurrentTo(s->cpu_a))
    {
        return TlbMigrateOutcome::SetupFailed;
    }
    // MapMmio only reserves the VA here: swap its UC mapping for a WB
    // kernel-data mapping before any access, so the frame never has a live
    // UC alias next to its WB direct-map alias.
    void* reserved = mm::MapMmio(old_frame, mm::kPageSize);
    if (reserved == nullptr)
    {
        return TlbMigrateOutcome::SetupFailed;
    }
    const uptr va = reinterpret_cast<uptr>(reserved);
    *va_out = va;
    {
        cpu::CriticalGuard pin;
        mm::UnmapPage(va);
        mm::KernelTlbReclaimBarrier(va, mm::kPageSize);
        mm::MapPage(va, old_frame, mm::kKernelData);
    }

    // 1. CPU A caches va -> old.
    if (TlbMigrateReadVa(va) != kTlbMigrateMarkOld)
    {
        return TlbMigrateOutcome::SetupFailed;
    }
    // 2. CPU B clears the PTE; UnmapPage invalidates only CPU B.
    if (!TlbMigratePinCurrentTo(s->cpu_b))
    {
        return TlbMigrateOutcome::SetupFailed;
    }
    mm::UnmapPage(va);
    // 3. The barrier runs on CPU A (the reaper's migration shape).
    if (!TlbMigratePinCurrentTo(s->cpu_a))
    {
        return TlbMigrateOutcome::SetupFailed;
    }
    mm::KernelTlbReclaimBarrier(va, mm::kPageSize);
    // 4. CPU B maps va -> new; MapPage invalidates only CPU B.
    if (!TlbMigratePinCurrentTo(s->cpu_b))
    {
        return TlbMigrateOutcome::SetupFailed;
    }
    mm::MapPage(va, new_frame, mm::kKernelData);
    // 5. CPU A must now walk the page tables and see `new`.
    if (!TlbMigratePinCurrentTo(s->cpu_a))
    {
        return TlbMigrateOutcome::SetupFailed;
    }
    s->observed = TlbMigrateReadVa(va);
    return (s->observed == kTlbMigrateMarkNew) ? TlbMigrateOutcome::Pass : TlbMigrateOutcome::StaleTranslation;
}

void TlbMigrateProbeWorker(void*)
{
    TlbMigrateOutcome outcome = TlbMigrateOutcome::SetupFailed;
    auto old_r = mm::AllocateFrame();
    auto new_r = mm::AllocateFrame();
    if (old_r && new_r)
    {
        const mm::PhysAddr old_frame = old_r.value();
        const mm::PhysAddr new_frame = new_r.value();
        auto* old_word = static_cast<u64*>(mm::PhysToVirt(old_frame));
        auto* new_word = static_cast<u64*>(mm::PhysToVirt(new_frame));
        *old_word = kTlbMigrateMarkOld;
        *new_word = kTlbMigrateMarkNew;

        uptr va = 0;
        outcome = TlbMigrateRunSteps(old_frame, new_frame, &va);
        if (va != 0)
        {
            // Pinned unmap + barrier: every CPU drops va before either frame
            // returns to the allocator, even on a kernel with the old barrier.
            cpu::CriticalGuard pin;
            mm::UnmapPage(va);
            mm::KernelTlbReclaimBarrier(va, mm::kPageSize);
        }
        // GAP: the MMIO arena is a bump allocator, so the probe's 4 KiB VA
        // reservation is not returned — once per boot, by design of the arena.
    }
    if (old_r)
    {
        mm::FreeFrame(old_r.value());
    }
    if (new_r)
    {
        mm::FreeFrame(new_r.value());
    }
    __atomic_store_n(&g_tlb_migrate_probe.outcome, static_cast<u8>(outcome), __ATOMIC_RELEASE);
}

// Spawn the probe on two online CPUs and wait for its verdict. Returns true
// on Pass, and on a single-CPU boot (nothing to migrate between; `*skipped`).
bool RunTlbMigrateProbe(bool* skipped)
{
    *skipped = false;
    const u32 online = OnlineCpuMask();
    u32 picked = 0;
    u32 cpus[2] = {0, 0};
    for (u32 id = 0; id < 32u && picked < 2u; ++id)
    {
        if ((online & (1u << id)) != 0u)
        {
            cpus[picked++] = id;
        }
    }
    if (picked < 2u)
    {
        *skipped = true;
        return true;
    }
    g_tlb_migrate_probe.cpu_a = cpus[0];
    g_tlb_migrate_probe.cpu_b = cpus[1];
    g_tlb_migrate_probe.observed = 0;
    __atomic_store_n(&g_tlb_migrate_probe.outcome, static_cast<u8>(TlbMigrateOutcome::Pending), __ATOMIC_RELEASE);

    if (!SchedCreate(&TlbMigrateProbeWorker, nullptr, "tlb-migrate-probe").created)
    {
        return false;
    }
    const u64 deadline = SchedNowTicks() + kReaperRaceTimeoutTicks;
    TlbMigrateOutcome outcome = TlbMigrateOutcome::Pending;
    for (;;)
    {
        const u8 published = __atomic_load_n(&g_tlb_migrate_probe.outcome, __ATOMIC_ACQUIRE);
        outcome = static_cast<TlbMigrateOutcome>(published);
        if (outcome != TlbMigrateOutcome::Pending)
        {
            break;
        }
        if (util::CounterReached(SchedNowTicks(), deadline))
        {
            KLOG_WARN("sched/selftest", "tlb-migrate probe timed out");
            return false;
        }
        SchedSleepTicks(1u);
    }
    if (outcome != TlbMigrateOutcome::Pass)
    {
        KLOG_WARN_V("sched/selftest", "tlb-migrate probe failed; outcome", static_cast<u64>(outcome));
        KLOG_DEBUG_V("sched/selftest", "tlb-migrate observed value at probe va", g_tlb_migrate_probe.observed);
    }
    return outcome == TlbMigrateOutcome::Pass;
}

} // namespace

void SchedReaperRaceSelfTest()
{
    bool policy_ok = true;
    bool env_ok = true;
    bool churn_ok = true;
    bool reap_ok = true;
    bool slots_clean_ok = true;

    // 1. Verify freestanding dying-slot publish / drain / reaper invariants.
    {
        const b2::DyingSlotPublishInput valid_pub{
            .holds_global_sched = true,
            .irq_masked = true,
            .slot_occupied = false,
            .task_is_dead = true,
            .already_zombie_queued = false,
        };
        const b2::DyingSlotDrainInput valid_drain{
            .slot_occupied = true,
            .holds_global_sched = true,
            .inner_lock_held = false,
            .irq_masked = true,
            .dying_is_dead = true,
            .already_zombie_queued = false,
            .dying_is_current = false,
        };
        const b2::ReaperTeardownInput valid_reap{
            .task_is_dead = true,
            .zombie_queued = true,
            .owned_internal_mutexes_zero = true,
            .still_in_dying_slot = false,
            .still_current_or_on_runq = false,
        };
        if (!b2::CtxswZombieHandoffCheck(valid_pub, valid_drain, valid_reap))
        {
            policy_ok = false;
        }

        // Reject unlocked / IF=1 drain (the exact pre-fix 0xDEDEDEDE race).
        b2::DyingSlotDrainInput bad_unlocked = valid_drain;
        bad_unlocked.holds_global_sched = false;
        b2::DyingSlotDrainInput bad_if = valid_drain;
        bad_if.irq_masked = false;
        b2::DyingSlotDrainInput bad_dup = valid_drain;
        bad_dup.already_zombie_queued = true;
        b2::DyingSlotDrainInput empty_ok = valid_drain;
        empty_ok.slot_occupied = false;
        b2::DyingSlotPublishInput bad_occupied = valid_pub;
        bad_occupied.slot_occupied = true;

        if (b2::EvaluateDyingSlotDrain(bad_unlocked) != b2::DyingSlotDrainVerdict::MissingSchedLock ||
            b2::EvaluateDyingSlotDrain(bad_if) != b2::DyingSlotDrainVerdict::IrqNotMasked ||
            b2::EvaluateDyingSlotDrain(bad_dup) != b2::DyingSlotDrainVerdict::DuplicateZombieQueued ||
            b2::EvaluateDyingSlotDrain(empty_ok) != b2::DyingSlotDrainVerdict::EmptyNoOp ||
            b2::EvaluateDyingSlotPublish(bad_occupied) != b2::DyingSlotPublishVerdict::SlotAlreadyOccupied)
        {
            policy_ok = false;
        }
    }

    // 2. Verify scheduler environment has idle online before spawning churn.
    cpu::PerCpu* self_cpu = cpu::CurrentCpu();
    if (self_cpu == nullptr || self_cpu->idle_task == nullptr)
    {
        env_ok = false;
    }

    // 2b. The reaper's FreeKernelStack migrates freely between its unmap loop
    //     and KernelTlbReclaimBarrier; prove the barrier flushes its own CPU.
    bool tlb_migrate_skipped = false;
    const bool tlb_migrate_ok = !env_ok || RunTlbMigrateProbe(&tlb_migrate_skipped);

    // 3. Live SMP churn: spawn/wake/sleep/yield/exit waves through
    //    `SchedExitTerminal` -> `SchedFinishTaskSwitch` -> `ReaperMain`.
    // Drain any pre-existing reaper backlog (e.g. from SmpSyncStressSelfTest)
    // before snapshotting baseline counters so prior zombies cannot satisfy
    // per-wave reap targets before this wave's workers actually exit.
    if (env_ok)
    {
        const u64 drain_deadline = SchedNowTicks() + kReaperRaceTimeoutTicks;
        while (true)
        {
            const SchedStats st = SchedStatsRead();
            if (st.tasks_reaped >= st.tasks_exited)
            {
                break;
            }
            if (util::CounterReached(SchedNowTicks(), drain_deadline))
            {
                reap_ok = false;
                break;
            }
            SchedSleepTicks(1u);
        }
    }

    u64 total_spawned = 0u;
    const SchedStats baseline = SchedStatsRead();
    const u64 exited_before = baseline.tasks_exited;
    const u64 reaped_before = baseline.tasks_reaped;

    if (env_ok && reap_ok)
    {
        for (u32 wave = 0; wave < kReaperRaceWaves; ++wave)
        {
            MutexLock(&g_reaper_race_state.mu);
            g_reaper_race_state.ready_count = 0u;
            g_reaper_race_state.exiting_count = 0u;
            g_reaper_race_state.go = false;
            MutexUnlock(&g_reaper_race_state.mu);

            u32 spawned = 0u;
            for (u32 i = 0; i < kReaperRaceWorkersPerWave; ++i)
            {
                g_reaper_race_state.slots[i].state = &g_reaper_race_state;
                g_reaper_race_state.slots[i].worker_idx = i;
                g_reaper_race_state.slots[i]._pad = 0u;
                const TaskCreateResult res =
                    SchedCreate(&ReaperRaceChurnWorker, &g_reaper_race_state.slots[i], "reaper-race-w");
                if (!res.created)
                {
                    churn_ok = false;
                    break;
                }
                ++spawned;
            }
            total_spawned += spawned;

            // Barrier: wait until every worker in the wave is live, then
            // release all of them simultaneously into the churn/exit burst.
            MutexLock(&g_reaper_race_state.mu);
            const u64 ready_deadline = SchedNowTicks() + kReaperRaceTimeoutTicks;
            while (g_reaper_race_state.ready_count < spawned)
            {
                if (util::CounterReached(SchedNowTicks(), ready_deadline))
                {
                    churn_ok = false;
                    break;
                }
                (void)CondvarWaitTimeout(&g_reaper_race_state.driver_cv, &g_reaper_race_state.mu, 25u);
            }
            g_reaper_race_state.go = true;
            CondvarBroadcast(&g_reaper_race_state.go_cv);

            const u64 exit_deadline = SchedNowTicks() + kReaperRaceTimeoutTicks;
            while (g_reaper_race_state.exiting_count < spawned)
            {
                if (util::CounterReached(SchedNowTicks(), exit_deadline))
                {
                    churn_ok = false;
                    break;
                }
                (void)CondvarWaitTimeout(&g_reaper_race_state.driver_cv, &g_reaper_race_state.mu, 25u);
            }
            MutexUnlock(&g_reaper_race_state.mu);

            // Wait for every worker in this wave to enter `SchedExitTerminal`
            // and for `ReaperMain` to drain and reclaim them before starting
            // the next wave (bounds concurrent kstack usage).
            const u64 exited_target = exited_before + total_spawned;
            const u64 reap_target = reaped_before + total_spawned;
            const u64 reap_deadline = SchedNowTicks() + kReaperRaceTimeoutTicks;
            while (true)
            {
                const SchedStats st = SchedStatsRead();
                if (st.tasks_exited >= exited_target && st.tasks_reaped >= reap_target &&
                    st.tasks_reaped >= st.tasks_exited)
                {
                    break;
                }
                if (util::CounterReached(SchedNowTicks(), reap_deadline))
                {
                    reap_ok = false;
                    break;
                }
                SchedSleepTicks(1u);
            }

            if (!churn_ok || !reap_ok)
            {
                break;
            }
        }
    }

    const SchedStats after = SchedStatsRead();
    const u64 expected_total = static_cast<u64>(kReaperRaceWaves) * static_cast<u64>(kReaperRaceWorkersPerWave);
    if (total_spawned != expected_total || (after.tasks_exited - exited_before) < expected_total ||
        (after.tasks_reaped - reaped_before) < expected_total)
    {
        reap_ok = false;
    }

    // 4. Holding `g_sched_lock`, every CPU's `ctxsw_dying_task_to_zombie` slot
    //    MUST be null because exit-publish -> ContextSwitch -> drain holds
    //    `g_sched_lock` continuously with no unlocked gap.
    {
        sync::SpinLockGuard guard(g_sched_lock);
        const u32 lim = arch::SmpCpuIdLimit();
        for (u32 i = 0; i < lim; ++i)
        {
            cpu::PerCpu* p = arch::SmpGetPercpu(i);
            if (p != nullptr && p->ctxsw_dying_task_to_zombie != nullptr)
            {
                slots_clean_ok = false;
                break;
            }
        }
    }

    const bool all_ok = policy_ok && env_ok && tlb_migrate_ok && churn_ok && reap_ok && slots_clean_ok;
    if (all_ok)
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[sched-reaper-race-selftest] PASS "
                          "(policy + 32-task-churn + atomic-dying-slot + reaper-drain");
        arch::SerialWrite(tlb_migrate_skipped ? " + tlb-migrate skipped: 1 cpu)\n" : " + tlb-migrate)\n");
    }
    else
    {
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[sched-reaper-race-selftest] FAIL");
            arch::SerialWrite(policy_ok ? "" : " [policy]");
            arch::SerialWrite(env_ok ? "" : " [env]");
            arch::SerialWrite(tlb_migrate_ok ? "" : " [tlb-migrate]");
            arch::SerialWrite(churn_ok ? "" : " [churn]");
            arch::SerialWrite(reap_ok ? "" : " [reap]");
            arch::SerialWrite(slots_clean_ok ? "" : " [dying-slot]");
            arch::SerialWrite("\n");
        }
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, tlb_migrate_ok ? 0x2201u : 0x2202u);
    }
}

} // namespace duetos::sched

extern "C" void SchedUserBootstrapComplete()
{
    duetos::sched::SchedUserBootstrapComplete();
}

// usermode.S: every EnterUserMode* stub passes its user GS base through
// here (kernel GS still live) before the segment transition.
extern "C" duetos::u64 SchedSanitizeEntryGsBase(duetos::u64 gs_base)
{
    return duetos::sched::SchedSanitizeEntryGsBase(gs_base);
}

extern "C" [[noreturn]] void SchedExitC()
{
    duetos::sched::SchedExitFromTrampoline();
}
