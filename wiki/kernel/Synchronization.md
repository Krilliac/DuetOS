# Kernel Synchronization Primitives

> **Audience:** Kernel hackers, driver authors
>
> **Execution context:** Kernel — sleeping vs. non-sleeping primitives are
> distinct; see the table below
>
> **Maturity:** Spinlock + Seqlock active; RCU built with no production user; rwlock + lockdep functional

## Overview

DuetOS keeps the synchronization toolbox in one place
([`kernel/sync/`](../../kernel/sync/)) so every other subsystem picks from a
known menu of primitives instead of inventing its own. The menu is deliberately
small — every name on it is described here, and code that grows a new
primitive (lock-free queue, hazard pointer, etc.) should land in this
directory first so callers can find it.

The kernel is preemptive and SMP-aware. All CPUs are online after
`SmpStartAps`, so every primitive must be correct across CPUs.

## Primitive Selection Table

| Primitive | File | Sleeps? | IRQ-safe? | Use when |
|-----------|------|---------|-----------|----------|
| `SpinLock` | [`spinlock.h`](../../kernel/sync/spinlock.h) | no | yes (saves IFLAGS) | Short critical sections, IRQ + process contexts mix |
| `sched::Mutex` | [`sched.h`](../../kernel/sched/sched.h) | yes | no | Kernel-internal FIFO sleeping lock; cancellation must unwind and release it |
| `KMutex` | [`ipc/kmutex.h`](../../kernel/ipc/kmutex.h) | yes | no | Recursive user-visible waitable with explicit cancellation and abandonment results |
| `AdaptiveMutex` | [`adaptive_mutex.h`](../../kernel/sync/adaptive_mutex.h) | yes (scheduler park) | no | Compatibility surface for existing callers; use `sched::Mutex` directly for new code |
| `RwLock` | [`rwlock.h`](../../kernel/sync/rwlock.h) | yes | no | Read-mostly data structures, process context only |
| `Seqlock` | [`seqlock.h`](../../kernel/sync/seqlock.h) | reader: no, writer: no | yes (writer disables IRQ) | Read-side wants no atomics; writer rare |
| `RCU` | [`rcu.h`](../../kernel/sync/rcu.h) | reader: no | yes | Read-mostly, no reader blocking, deferred reclaim |
| `Lockdep` | [`lockdep.h`](../../kernel/sync/lockdep.h) | n/a | n/a | Verification only — register every lock class on first use |

The choice rule is: pick the leftmost row in the table that satisfies the
context constraint. If the call site can run from IRQ, drop to `SpinLock` or
`Seqlock`; if you need a multi-CPU reader that never blocks, use `RCU`.

## Spinlock

[`SpinLock`](../../kernel/sync/spinlock.h) is a FIFO ticket lock. Two
operations matter:

```cpp
SpinLockGuard guard{lock};  // disables IRQs, takes ticket, spins
// ...critical section...
// guard destructor releases the ticket + restores IFLAGS
```

Properties:

- **IRQ-safe**: `Acquire()` saves `IFLAGS`, masks interrupts, takes the ticket;
  `Release()` releases the ticket then restores `IFLAGS` only if it was set on
  entry. Safe to take from any context including timer IRQ.
- **FIFO**: tickets prevent starvation on the unfair backoff path GCC would
  otherwise pick under contention.
- **Assertion API**: `SpinLockAssertHeld(lock)` for "this code path must run
  under `lock`" — paired with lockdep this catches subsystem invariants at the
  call site that wrote the bug, not the one that tripped over it.
- **A zeroed lock is unowned**: `owner_cpu` is stored as CPU number + 1
  (`SpinLockOwner`), so `SpinLock x{}`, a memset object and `.bss` all read
  `kSpinLockNoOwner`, the same as `.owner_cpu = 0xFFFFFFFFu`. The owner decides
  `Deadlock`/panic, and a ticket is taken before the owner is written: with a
  plain number, CPU 0 took another CPU's first acquisition of a fresh lock for
  its own (`tests/host/test_spinlock_unowned_init.cpp`).

`SpinLock` is the workhorse — every allocator, runqueue, handle table, and
driver IRQ tail uses it.

### Deadlock-aware try-acquire

The blocking `SpinLockAcquire` has exactly two outcomes on a lock it can't
take: it spins (contended) or it **panics** (the calling CPU already holds
it — an otherwise-silent self-deadlock). Callers that can recover instead of
hanging use the try API:

```cpp
core::Result<IrqFlags> r = SpinLockTryAcquire(lock);   // never spins, never panics
if (r.has_value())
{
    // hold it — pass r.value() back to SpinLockRelease as usual
}
else if (r.error() == core::ErrorCode::Deadlock)
{
    // THIS CPU already holds `lock`; retry is futile — restructure / back off
}
// else core::ErrorCode::Busy — another CPU holds it; a later retry may win
```

Return-code contract:

- **`Deadlock`** — this CPU already holds the lock. The shared `HeldBySelf`
  predicate is the same one the blocking path panics on; the try path returns
  it as a typed error instead (the "self-unlock" escape — control returns to
  the caller, no hang, no panic banner).
- **`Busy`** — held by another ticket/CPU right now (`SpinLockTryAcquire`,
  fail-fast).
- **`Timeout`** — `SpinLockTryAcquireFor(lock, max_spins)` exhausted its
  `pause`-spaced spin budget (default `kSpinTryDefaultSpins`). A self-held
  lock still returns `Deadlock` immediately — spinning can never clear a lock
  this CPU holds.

`SpinLockTryGuard` is the RAII form: it attempts the (optionally bounded)
acquire on construction, releases on scope exit **only if** it succeeded
(`held()` / `bool(guard)`), and exposes the failure code via `reason()`. A
declined guard makes scope exit a clean no-op. Lockdep edges are recorded
only on the success path, so a declined attempt never pollutes the
locking-order graph. This is the AB/BA-safe primitive the per-CPU
work-stealing path is specified to use.

## Scheduler Mutex and KMutex

[`sched::Mutex`](../../kernel/sched/sched.h) is the scheduler-owned,
non-recursive FIFO sleeping lock used by kernel code. Its default `Internal`
ownership class participates in each task's internal-mutex count. Ordinary
`MutexLock`/`MutexLockTimed` waits are not cancellation detach points, and an
internal owner cannot be abandoned: a pending cancellation may finalize only
after normal control flow releases every internal mutex. Live acquisition
requires an installed current Task; a null pre-scheduler context is never
installed as an owner. Non-owner unlock is rejected before lockdep changes,
and diagnostics snapshot only the immutable owner TID while the scheduler
lifetime lock is held.

[`KMutex`](../../kernel/ipc/kmutex.h) embeds `sched::Mutex` with the explicit
`AbandonableUserWaitable` class and adds the handle-visible recursive contract.
Only that class may use the result-bearing cancellable acquire APIs and
`MutexAbandon`; from its task ownership ledger an exiting thread publishes the
abandoned result and transfers the FIFO hand-off before its thread handle is
signalled, so that who joined the thread gets `WAIT_ABANDONED` at once (the
reaper asks again as a safety net and finds nothing). These are not generic escape
hatches for kernel-internal locks. See [IPC](IPC.md) for the kernel-object
reference contract. Register a lockdep class on first use for either primitive.
The boot self-test holds a real KMutex in a process-null worker, proves public
kill returns `Protected`, lets that worker exit without release, and requires
the successor to observe the one-shot abandoned result.

## Adaptive Mutex

[`AdaptiveMutex`](../../kernel/sync/adaptive_mutex.h) is a compatibility
facade backed by `sched::Mutex`. It deliberately does **not** adaptively spin.
The retired implementation kept a raw `Task*` owner and performed its owner
recheck separately from wait-queue enrollment; a killed owner could be reaped
while a contender still inspected it, and a peer CPU could unlock in the
check-to-park window. Delegation gives the wrapper the scheduler mutex's exact
contract:

- owner tests, waiter enrollment, and direct FIFO hand-off are serialized
  under the scheduler lock;
- ownership participates in the task's mutex-lifetime accounting, so a task
  cannot be reaped while this mutex still refers to it;
- the embedded mutex remains `Internal`, so its wait is non-cancellable and
  it cannot be abandoned; pending cancellation finalizes only after normal
  control flow releases it. The user-visible `KMutex` is the separate
  cancellable/abandonable layer;
- `kAdaptiveSpinLimit` remains only for source compatibility and is not used
  to spin.

```cpp
void AdaptiveMutexLock(AdaptiveMutex& m);            // sched::Mutex acquire
void AdaptiveMutexUnlock(AdaptiveMutex& m);          // direct FIFO hand-off
bool AdaptiveMutexTryLock(AdaptiveMutex& m);         // non-blocking
bool AdaptiveMutexIsHeld(const AdaptiveMutex& m);    // diagnostic snapshot only
```

The wrapper's publication spinlock mirrors only whether a public lock call has
returned and the diagnostic TID that published it. This mirror is never read
by the scheduler, cancellation finalizer, or reaper. `AdaptiveMutexIsHeld`
reads that race-free snapshot; it is not an ownership test and must never
guard protected data. The embedded `sched::Mutex` remains the sole owner and
wait-queue authority.

**Hand-off invariant.** `AdaptiveMutexUnlock` holds the publication spinlock
across `sched::MutexUnlock` and clears the published owner before dropping it,
so a successor woken by the direct hand-off on another CPU cannot publish until
the releaser's publication is gone; `PublishOwner` therefore panics with
`published owner already set after scheduler acquire` only if some release
skipped the clear. The one release path that skips it is the non-owner branch,
taken when the caller's `sched::CurrentTaskId()` differs from the published id.
That identity must be the caller's own: `sched::CurrentTask()` masks IRQs
across its two-step per-CPU read (GSBASE, then `current_task`), because a timer
preemption plus a work-steal migration between the steps returned the old
CPU's current task. That stale identity sent the real owner down the
non-owner branch, `sched::MutexUnlock`'s own IRQ-off owner test released the
lock anyway, and the stranded publication panicked the next acquirer (seen
once as `kcyclic-low` on `pe-winapi:4`). Both legs now leave a
`sync/adaptive-mutex` WARN naming the published (stale) id, with the caller's
id at DEBUG; the panic itself fires `kPanicEnter`. The host test
`sched_current_task_migration_w2o` compiles the production `CurrentTask`,
`CurrentTaskId`, `PublishOwner`, `AdaptiveMutexLock` and `AdaptiveMutexUnlock`
against a two-CPU model and fires the migration at every interrupt window of a
Lock/Unlock pair.

**Long work in a syscall (`sched::TaskIrqWindow`).** Both syscall entry paths
mask IF, and `SpinLockRelease` restores the caller's IF, so a handler runs with
interrupts off until it returns or sleeps, whatever locks it drops. Work whose
length a program chooses goes inside a `TaskIrqWindow`
(`kernel/sched/task_irq_window.h`): it turns interrupts on when a task is
current and the CPU holds no spinlock, critical section, hardware-IRQ or IST
frame, and off again at scope exit. Otherwise it does nothing. Users: the TLB
shootdown barriers in `address_space.cpp`, `arch::SerialWriteFromTask` (console
bytes a program prints) and `/tmp` frame work (`RamFramePool`). Never open one
inside a bare `arch::Cli()` region: it looks the same as a syscall. Host test:
`test_irq_off_windows`.

**Per-CPU access rule (`cpu::CurrentCpuPinned`).** The same two-step shape
(resolve the per-CPU block, then load or store one of its fields) is unsafe
anywhere it runs with IF=1. `cpu::CurrentCpuPinned` (`kernel/cpu/percpu.h`) is
the one primitive for it: it saves RFLAGS, clears IF, resolves `CurrentCpu()`,
and restores IF on scope exit only if it was set. Inside the scope the task
cannot be preempted, so the pointer is the executing CPU. A value read inside
stays correct afterwards only if it travels with the task: its identity, its
own AddressSpace (every switch-in activates it), its kernel-stack top. Users:
`sched::Current()` (a pinned value read; the context switch and `SchedInit`
write the slot through `CurrentSlotIrqOff()` under `g_sched_lock`),
`mm::AddressSpaceCurrent()`, `mm::AddressSpaceActivate()` (CR3, `current_as`
and the `active_cpu_mask` bit, plus `AddressSpaceRelease`'s preceding
"loaded here?" check), `SetNeedResched` / `TakeNeedResched`, the per-CPU
task counters (the reaper bumps them with IF=1), and
`sched::SchedPublishCurrentKernelStackTop()`. That last one is the ring-3 entry
preamble used by `Ring3UserEntry`, `LinuxCloneEntry` and `Ring3ThreadEntry`,
which run with IF=1 after the trampoline's `sti`: the task read, `TssSetRsp0`
and the `kernel_rsp` store share one pin. Unpinned, the stack top went into the
TSS of the CPU the task had left, and the next user trap of whatever task ran
there landed on a foreign kernel stack. After the pin drops, a migration is
harmless because every switch-in republishes both slots. The resume half of the
context switch writes `MSR_FS_BASE` and `IA32_KERNEL_GS_BASE` under one pin
(`RestoreResumedUserSegmentBases`), and a refused user GS base is reported only
after the pin drops. A bare `CurrentCpu()->cpu_id` read is still fine as a
hint (logging, placement). Code that indexes a per-CPU slot and then writes it
reads the id with IRQs off, as lockdep's `CriticalSection` and the soft-lockup
tick do. The host test `sched_percpu_pinned_w2p` compiles the production
functions and fires a preempt-and-migrate at every interrupt window they
expose; `user_gs_base_sched_w2p` covers the GS-base setter and the resume
restore.

Normal use requires task context after `SchedInit`: lock may sleep, so it is
not IRQ-safe and must not run with preemption disabled. The single-threaded
BSP may use a complete `Lock`/`Unlock` pair before `SchedInit`; those calls are
explicit no-ops, `TryLock` reports success, and `IsHeld` reports false because
there is no schedulable task owner. A pair must never straddle `SchedInit`.
The mutex is not recursive and exposes no timed acquire directly (`sched::Mutex`
supports Bounded Priority Inheritance via `kernel/sched/pi_policy.h`, capped at
chain depth 8 with decay suppression; use `sched::MutexLockTimed` directly when
a deadline is required). Zero-initialization is complete initialization.

`AdaptiveMutexSelfTest` runs in `Phase::Sched` on every boot. It covers
uncontended acquire/release and diagnostic publication, `TryLock`, lockdep
accounting, and deterministic two-task contention: the coordinator observes
the contender blocked before permitting the owner to release, then verifies
direct FIFO hand-off and final release. Its terminal success sentinel is
`[adaptive-mutex] self-test OK (scheduler mutex ownership + FIFO hand-off)`.

## RwLock

[`RwLock`](../../kernel/sync/rwlock.h) is a sleeping reader-writer lock on top
of a `Mutex` + condition variable. It is **not IRQ-safe** by design: the read
path can block waiting for a writer to release. Use it for trees or tables
where readers vastly outnumber writers and where readers are running in
process context (filesystem caches, module registry).

If you need a read-side that never blocks, use [Seqlock](#seqlock) or
[RCU](#rcu) instead.

## Seqlock

[`Seqlock`](../../kernel/sync/seqlock.h) gives a lock-free reader against a
locked writer:

```cpp
u32 seq;
do {
    seq = SeqLockBeginRead(lock);
    snap = data; // copy the fields
} while (!SeqLockEndRead(lock, seq)); // true = consistent copy
```

- Writer takes a spinlock, increments seq to odd, writes, increments seq to
  even — the reader retries any read that observed an odd seq or a mismatched
  seq across copy.
- Excellent for "timekeeper snapshot" / "topology table" / per-CPU stat
  shapes — the reader does no atomics, no IRQ-mask, and never blocks.
- Bad fit when the read-side copies a large struct: every byte must be
  consistent on retry, so big payloads multiply work under contention.

## RCU

[`RCU`](../../kernel/sync/rcu.h) is a lite read-copy-update with deferred
reclaim. Two halves:

- **Read path**: `RcuReadLock()` / `RcuReadUnlock()` bracket a critical
  section. Nothing in the bracket blocks, and no writer-managed pointer is
  used past the unlock.
- **Reclaim**: `RcuCall(cb, arg)` queues a callback to fire after every
  currently-executing read-side critical section has finished.
  `RcuTick()` tracks that on every CPU's timer tick; the idle task of the
  CPU that queued the callback then runs it (`RcuReclaimLocal()`).

RCU has no production user yet. Quiescent states are recorded per CPU in
`RcuTick()` (called by the scheduler), and callbacks run from
`RcuReclaimLocal()` in the idle loop.

## Lockdep

[`Lockdep`](../../kernel/sync/lockdep.h) records the lock acquisition order
the first time it sees a pair `(A, B)` and emits a single-write serial WARN
if a subsequent path tries `(B, A)` (or acquires a `Sleep` class while
holding a `Spin`/`Irq` class, or registers two distinct names on one ID).
The runtime detector stays advisory so one boot collects every violation;
[`tools/test/lockdep-pairs.sh`](../../tools/test/lockdep-pairs.sh) turns
any inversion pair, torn inversion line, kind-cross violation, or class-id
collision outside
[`tools/test/lockdep-allowlist.txt`](../../tools/test/lockdep-allowlist.txt)
into a CI failure across `profile-boot-smoke.sh`, `ctest-boot-smoke.sh`,
`boot-log-analyze.sh`, `boot-determinism-sweep.sh`, and
`fat32-concurrent.sh`. The contract:

- **Register** each lock class on first use with
  `LockdepRegisterClass(id, name, kind)` (canonical IDs `0x01..0x3F`;
  `0x40..0xFF` are reserved for self-test scratch classes).
- **Classify IPC, process, service-ingress, and workpool locks**: IDs
  `0x1E..0x31` cover `handle-table`, `object-transfer`, `channel-core`,
  `channel-epoch`, `message-ring`, `service-directory`,
  `service-endpoint-owner`, `service-endpoint-ingress`,
  `service-control-ingress`, `job`, `thread-group`, `resource-domain`,
  `named-kobjects`, `proc-dll-load`, `proc-win32-heap`,
  `proc-linux-sigqueue`, `proc-linux-cwd`, `proc-security-state`,
  `workpool-lane`, and `workpool-inner` (`cgroup` is `0x1C`). Enforced by
  [`tools/test/lockdep-class-contract.sh`](../../tools/test/lockdep-class-contract.sh)
  and [`tools/test/lockdep-gate-test.sh`](../../tools/test/lockdep-gate-test.sh)
  in `ci-guards` and `tests/host/CMakeLists.txt`. Per-instance locks share
  one class per type (same-class nesting is skipped by lockdep, so
  cross-instance ordering stays enforced by subsystem contract).
- **Edge queries**: `LockdepHasEdge(from, to)` lets self-tests verify
  required edges (`named-kobjects -> kobject`,
  `workpool-lane -> workpool-inner`) and forbidden one-direction edges
  (`!handle-table -> kobject`, `!workpool-inner -> workpool-lane`).
- **Bracket** real acquisitions with `LockdepBeforeAcquire()` /
  `LockdepAfterAcquire()` / `LockdepBeforeRelease()`. The spinlock and mutex
  primitives do this automatically; raw locks need manual brackets.
- Lockdep is "lite" — it catches AB-BA at the moment it happens, but does not
  yet implement the full graph cycle detector that Linux's lockdep ships.
  Adequate for kernel-of-DuetOS scale; revisit if the lock graph crosses 30+
  nodes.

- **Per-task held-set.** The held-class stack is logically per-task, not
  global. A sleeping `sched::Mutex` is held across context switches; with a
  single shared stack, two tasks independently and correctly holding two
  different mutexes were reported as a false AB-BA inversion (the
  compositor↔fat32 case, ~40×/boot). The scheduler snapshots the running
  task's held set into the outgoing `Task` immediately before
  `ContextSwitch` (`LockdepHeldSnapshot`) and restores the resumed task's
  in `SchedFinishTaskSwitch` (`LockdepHeldRestore`) — placed *after* the
  fresh-AP guard and gated on `state == Running`, because restoring at the
  top of that function raced an unarmed AP's `current_task` and crashed
  intermittently during AP bring-up. Fresh tasks are seeded
  `[kLockClassSched]` so the trampoline's first `g_sched_lock` release is
  balanced. Verified false-positive-free across an 8-boot determinism
  sweep; this is the precondition for the fail-stop `g_promote_to_panic`
  gate.

`LockdepReset()` is called only from the lockdep fault-domain restart
registered in `boot_bringup.cpp`.

## Common Pitfalls

- **Spinlock + sleep**: never call a function that can sleep (e.g. `KMalloc`
  if you grow past one slab, `KFile` I/O, condition wait) while holding a
  spinlock. Lockdep warns when a sleeping lock is taken under a spinlock.
  A plain sleep or wait under a spinlock is not detected.
- **IRQ context restrictions**: anything reachable from a timer or device
  IRQ must use IRQ-safe primitives only (`SpinLock`, `Seqlock` reader,
  `RCU` reader). Touching a `KMutex` from IRQ is a triple-fault waiting
  to happen.
- **Zero-init**: every embedded primitive expects zero-initialised storage to
  be "unlocked / empty". `KMalloc` returns dirty memory — wrap the
  primitive in a struct that's `memset(0)`'d at construction. See
  [Coding Standards](../tooling/Coding-Standards.md#zero-init-pattern).
- **Lock ordering inversions**: when adding a new lock class, register it
  before any caller takes it, and exercise the realistic
  acquire-order in a smoke test so lockdep catches the regression.

## Known Limits / GAPs

- **MCS spinlock**: ticket spinlock under high contention degrades to
  cache-line-bounce. Per-CPU MCS queueing is a tracked optimisation; revisit
  once a profile shows it.
- **Full lockdep graph**: cycle detection is one-step; deep cycles
  (`A → B → C → A`) are not yet caught. Add when the kernel's lock graph
  grows past ~30 named classes.
- **RCU grace-period detection**: per-CPU quiescent states recorded in
  `RcuTick()`, not a tree-RCU. A tree-RCU is overkill for the current core
  count; revisit when SMP scales past 8 CPUs.
- **RCU reclaim needs an idle moment**: only the idle task drains a CPU's
  callback queue (`RcuReclaimLocal` in `IdleMain`). A task that keeps a CPU
  to itself never lets the idle task in, so callbacks queued there wait, and
  once 64 are queued `RcuCall` returns false. Nothing outside the RCU
  self-test calls `RcuCall` today; before something does, drain the queues
  from a kernel worker too (`RcuReclaim`).

## Related Pages

- [Memory Management](Memory-Management.md) — allocators that wrap their own
  IRQ-save brackets on top of these primitives
- [Scheduler](Scheduler.md) — runqueue locking
- [IPC](IPC.md) — `KMutex`, `KEvent`, `KSemaphore` kernel objects layered on
  top of `SpinLock` + wait queues
- [SMP AP Bring-up Scope](../advanced/SMP-AP-Bringup-Scope.md) — when SMP
  scaling enters the lock fan-out picture
- [Coding Standards](../tooling/Coding-Standards.md) — zero-init pattern,
  member naming conventions
