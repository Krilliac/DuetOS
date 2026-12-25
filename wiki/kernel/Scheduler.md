# Scheduler

> **Audience:** Kernel hackers
>
> **Execution context:** Kernel — `Schedule()` runs after IRQ EOI or in `cli` cooperative paths
>
> **Maturity:** SMP-online — per-CPU runqueues, work-stealing, reschedule-IPI, cluster-aware wake placement, periodic active load balancer, SMT-aware placement, hybrid P/E-core bias, hard CPU affinity, MWAIT low-power idle; per-CPU runqueue locks with a per-CPU switch fast path, both nested under the global `g_sched_lock`, which every switch still takes

## Overview

The DuetOS scheduler is preemptive, kernel-thread first, and SMP. Each
CPU has its own runqueue (Normal + Idle bands) stored in `cpu::PerCpu`.
`SchedInit` wraps `kernel_main` as task 0 (the boot task) on the BSP;
`SchedStartIdle` spawns a per-CPU idle task (`idle-bsp` on the BSP,
`idle-apN` on each AP) that loops on a low-power idle so each CPU's
runqueue is never empty. How it waits (`HLT`, or `MWAIT` in C1, C1E or
C6) and what wakes it (an interrupt, or a store to the CPU's wake line)
is under [Idle Wait](#idle-wait). `SchedCreate(entry, arg, name)` spawns
a regular kernel thread with its own 128 KiB stack on the spawning CPU's
runqueue. Sleep / wait queues / mutexes layer on top.

Cross-CPU work routing: every Task carries a `last_cpu` field updated
on every `Schedule()` switch-in. `RunqueuePush(t)` picks a CPU for a
woken task (see **Wake placement** below), enqueues it there and fires a
reschedule-IPI (vector `0xF8`, see `arch::SmpSendReschedIpi`) at the
target CPU when it's not the current one — wake-to-run latency drops
from ~10 ms (next tick) to microseconds.

Idle CPUs steal: when `RunqueuePopRunnable` finds the local runqueue
empty, `StealNormalFromPeer` walks peer CPUs (same cluster first) and
lifts one Normal-band task. Stolen tasks have their `last_cpu` updated to the
stealer so the next wake routes here.

## Task Struct

```cpp
struct Task {
    u64         id;
    TaskState   state;       // Ready | Running | Sleeping | Blocked | Dead
    u64         rsp;         // saved SP (valid only when NOT running)
    u8*         stack_base;
    u64         stack_size;  // 128 KiB, guard-paged kernel stack arena
    const char* name;
    Task*       next;        // intrusive runqueue link
};
```

## Context Switch ABI

```
ContextSwitch(u64* old_rsp_slot, u64 new_rsp)
```

Pushes the six SysV callee-saved GPRs (rbx, rbp, r12..r15), stashes the
SP into `*old_rsp_slot`, adopts `new_rsp`, pops, `ret`s. The return
target is whatever quad is on top of the new stack — either the
previous `Schedule()` return address (for a resumed task) or
`SchedTaskTrampoline` (for a fresh task).

## Kernel Vector Sections

Each task's x87 / SSE / AVX state is saved and restored eagerly around
`ContextSwitch`, so the registers always hold the current task's values,
also while the kernel runs. The kernel is compiled with
`-mgeneral-regs-only` and never touches them, with one exception:
`KernelSimdSection` (`kernel/arch/x86_64/fpu.h`).

- `KernelSimdBegin` turns preemption off, saves the live state into a
  buffer of this CPU and returns the level the caller may use: `Sse2`,
  `Avx2`, or `None`. `KernelSimdEnd` restores the state, which also
  removes the kernel's values, and turns preemption back on. Interrupts
  stay enabled.
- `None` means: use the scalar code. That happens in interrupt, NMI and
  machine-check context, inside another section, before the per-CPU areas exist,
  and on a CPU without a usable vector unit. Every caller needs a scalar
  path that gives the same result.
- The level is the lowest of all online CPUs, from CPUID, XCR0 and the
  size of the XSAVE area.
- A section costs about 0.6 us (KVM guest), so small jobs stay scalar.
- Keep a section short (at most 32768 blended pixels): it delays the
  scheduler on this CPU. Do not sleep or take a mutex inside.
- Vector instructions live only in `.S` files
  (`kernel/arch/x86_64/kernel_simd.S`). Do not change compiler flags to
  get them from C++.

Tests: the boot self-test `[kernel-simd-selftest]` compares the whole
register image across a section, and `tools/test/kernel-simd-smoke.sh`
runs ring-3 tasks and kernel sections against each other on every CPU.

## EOI-then-Schedule Ordering (critical)

The IRQ dispatcher's order is fixed:

```cpp
handler();                                  // may set need_resched
if (vector != 0xFF) LapicEoi();             // ack THIS IRQ first
if (sched::TakeNeedResched()) Schedule();   // may context-switch
```

EOI **must** come before `Schedule()`. Otherwise the LAPIC's in-service
bit for vector 0x20 stays set across the switch, the next timer tick
on this CPU is suppressed, and the kernel hangs after a single tick.

## When a Tick Enters the Scheduler

Every CPU ticks at 100 Hz, but a tick asks for a scheduler pass only if
the pass could change what the CPU runs (`SchedTickRequestPass`, rule in
`load::TickWantsPass`, `kernel/sched/sched_load_policy.h`):

- a task is queued on this CPU, so tasks that share a CPU still take
  turns every tick;
- this CPU is idle and a task is queued on another one, which it may
  steal;
- the current task may not go on here: suspended, quiesced for a fork,
  moved off this CPU by its affinity, or this CPU is parking for S3;
- `kTickSafetyPeriod` (10) ticks went by without a pass. This bounds the
  delay if a wake is ever queued without a reschedule request.

MLFQ demotion, SCHED_RR expiry, the RT budget and the CPU-time budget
request their own pass. A pass that finds nothing queued keeps the
current task instead of switching to the idle task and back. `SchedYield`
still lets the idle task in, because kernel code that polls with it
relies on the CPU resting between two looks. A yielding task is queued on
the CPU it runs on (`load::YieldStaysOnCpu`), without the idle-CPU search
of a wake. It goes on when that CPU next enters the scheduler or when
another idle CPU steals it, mostly at a tick. A lone polling task on four
CPUs so gets 300 to 500 looks per second, and often changes CPU by such a
steal.

`IdleMain` is also what drains a CPU's RCU callbacks, so a CPU that one
task keeps for itself does not drain them. See the limits in
[Synchronization](Synchronization.md#known-limits--gaps).

The soft-lockup detector counts ticks on which it sees the same task. A
task alone on a CPU is seen on every tick without being stuck, so the
count restarts whenever the scheduler ran since the last tick and left
nothing queued (`load::RunsAloneByChoice`). A task that keeps the
scheduler out, or keeps the CPU while others wait, is still reported.

## First-run IF=0 Trap

A fresh task's first instruction must be `sti` (in `SchedTaskTrampoline`).
A previously-run task is resumed via the IRQ path, which `iretq`s with
`RFLAGS.IF` restored from the saved frame. A fresh task arrives via
plain `ContextSwitch`, which does not touch `RFLAGS`, so it would run
with interrupts disabled forever.

## Trampoline RSP Reservation (sub rsp, 16)

The very first instruction of `SchedTaskTrampoline` after `endbr64` is
`sub $0x10, %rsp` — a 16-byte stack reservation that keeps RSP below
`slot_top` for the entire trampoline lifetime. Without it, a kernel-mode
IRQ landing in the trampoline's narrow `RSP == slot_top` windows pushes a
40-byte iretq frame whose top quad (SS = `kKernelDataSelector` = `0x10`)
lands at `slot_top - 8`, overwriting the planted `&SchedTaskTrampoline`
return address. The proactive RA-slot validator in `Schedule()` then
panics the task on its next switch-in with `observed=0x10`; the pre-
validator shape was a wild `ret` jumping to `0xffffffffe014Nfe7`
(NX_VIOLATION inside the kstack arena). Pre-fix rate: ~60% on SMP=8
release boots. Post-fix rate: 0/30. See
[`Design-Decisions.md`](../reference/Design-Decisions.md) entry
"2026-05-23 — SchedTaskTrampoline reserves 16 bytes so RSP never sits at
slot_top" for the full rationale and rejected alternatives.

`16` (not `8`) keeps RSP 16-aligned per SysV. The 8 dead bytes between
RSP and the planted RA are never read or written by trampoline code.

## Runqueue

Per-CPU singly-linked FIFO, head + tail. The Normal workload is split
across **four MLFQ priority bands** (band 0 High … band 3 Low) plus a
separate **Idle band** for the per-CPU idle tasks. The band heads/tails
live in `cpu::PerCpu` as `runq_head[kSchedBands]` / `runq_tail[kSchedBands]`
(`kSchedBands = 4`) alongside `runq_head_idle` / `runq_tail_idle`;
`runq_band_len[]` holds the per-band counts and `runq_normal_len` is the
aggregate (Σ bands 0–3) that every placement/load consumer reads. The
running task is **not** on the queue. `Schedule()` re-enqueues the
previous task (if still `Ready`) on its `last_cpu` runqueue before
popping the local head. Dead tasks are reaped by a reaper thread
(`g_reaper_wq`) that frees the stack + Task struct.

**MLFQ band mapping & behavioural aging (`mlfq_policy.h`, `SchedBandForProcess`).**
Each Normal task carries an `mlfq::MlfqState` with a `base_band` derived from
its owning process's `win32_priority_class` (REALTIME/HIGH → band 0,
ABOVE_NORMAL → band 1, NORMAL/default + **every kernel task** → band 2,
BELOW_NORMAL/IDLE_PRIORITY_CLASS → band 3) and a dynamic `effective_band` in
`[base_band, 3]`. Runtime `SetPriorityClass` updates `base_band` and snaps
`effective_band = base_band` on the next enqueue/sweep. **CPU-bound decay:**
sustained running ticks without voluntary blocking demote a task across bands
(`kBandDemoteTicks = {2, 4, 6, 0}` — a band-2 hog drops to band 3 after 6
ticks); `SchedYield` preserves `effective_band` and `ticks_in_band` so yield-
spinning hogs cannot game the queue. **Interactive boost:** waking from a
voluntary sleep or wait queue restores `effective_band = base_band` and resets
`ticks_in_band`, preempting demoted hogs immediately. **Starvation aging:** a
bounded per-CPU sweep every `kAgeSweepIntervalTicks = 5` ticks inspects up to
6 head tasks per demotable band (`<= 18` total, O(1)) and promotes tasks
waiting `>= kAgePromoteTicks = 25` ticks one band toward `base_band` (never
above `base_band`). `TaskPriority::Idle` tasks bypass banding entirely (Idle
band, pinned per-CPU, never stolen, never counted in load). **Anti-starvation
valve:** every `kLowBandEscapeValve = 8`th pop on a CPU with a lower non-empty
band dispatches from the lowest non-empty band instead — preserving cross-class
progress and priority-inversion mitigation. Verified at boot by
`MlfqAgingSelfTest()` (`[mlfq-aging-selftest] PASS`) and on host by
`tests/host/test_mlfq_aging.cpp`.

**Deferred-zombie handoff (the reaper UAF invariant).** A dying task is
**never** published to the global zombie list while a CPU is still
executing on its kernel stack — doing so lets a peer-CPU reaper
`FreeKernelStack` those pages out from under the in-flight
`ContextSwitch`, whose `rsp`/`rip` save/restore then reads freed, reused
memory and resumes wild (the "boot-tail wild-jump" cascade). Instead the
terminating task is stashed into the per-CPU
`ctxsw_dying_task_to_zombie` slot, and **`SchedFinishTaskSwitch`** —
which runs on the *next* task's stack, after `ContextSwitch` has
committed the rsp swap and the dying task is provably off-CPU on every
peer — promotes it to `g_zombies` and wakes the reaper.
`SchedFinishTaskSwitch` is the **single** zombie-publish site. Every
termination path first reaches **`SchedExit`**, the only cooperative,
`[[noreturn]]` transition to `Dead`, and then funnels through the per-CPU
slot. Policy cancellation never makes a foreign task dead inside `Schedule`
or a kill syscall: it atomically publishes one stable reason, detaches only a
result-bearing cancellable wait, and lets the target unwind its own C++ frames
at a syscall/trap/bootstrap boundary. Ordinary kernel waits stay queued until
their natural wake, and every `process == nullptr` kernel task is protected
from the public cancellation surface.

User tasks begin with a bootstrap deferral. Their entry function must consume
and free any heap descriptor before the ring-3 entry stub calls
`SchedUserBootstrapComplete`; only that hook may remove the initial deferral.
Nested native/Linux dispatch guards add a depth, so retained references and
RAII scopes unwind before pending cancellation reaches `SchedExit`. Internal
`sched::Mutex` ownership also defers finalization until normal release;
user-visible `KMutex` ownership instead carries a reaper ledger and publishes
one `WAIT_ABANDONED` hand-off after the dead owner is off-CPU.

Process lookups use the all-tasks registry as their lifetime anchor, including
Blocked and Dead-but-unreaped tasks. `SchedFindProcessByKeyRetained` validates
the immutable `{identity, pid}` key, matches both components under
`g_sched_lock`, and takes the caller-owned Process reference before releasing
that lock. It never falls back to PID-only matching; invalid, stale, and
already-unlinked incarnations return `nullptr`.

Job membership and process exit share one publication order. The scheduler
lifetime lock is always the outer lock and the Job lock is lower: assignment,
inherited first-Task publication, and termination enter Job state only while
`g_sched_lock` keeps the exact `ProcessKey` incarnation stable. A child is
prepared as a pending Job member before it becomes externally visible and is
committed only after the external publication gate succeeds; that gate runs
with no Job lock held. `TerminateJobObject` copies exact member keys into a
pinned intent, then requests each process-wide kill with one atomic ticket
that contains both `JobTermination` and the caller's exact `DWORD` exit code.

The first process-wide close wins `Open -> Closed` under `g_sched_lock` and
publishes its exit code once. At the exact last-Task unlink, the scheduler uses
the last Task's ticket only as a fallback, transitions `Published -> Exiting`,
and calls `JobOnProcessExit` before releasing the scheduler lock. Unlocked
runtime teardown publishes lifecycle `Exited` afterward. Consequently class-0
`NtQueryInformationProcess` reports `STILL_ACTIVE` until `Exited`, then the
durable code, while a Job remains `Terminating` until every exact member exit
has been observed. Closing the last Job handle marks retirement pending but
does not remove live membership.

Three permanent guards stand on the resume/reap path: a resume-context
validator before every `ContextSwitch` (rejects a `next` that is `Dead`
or whose `rsp` is outside its own kstack), a reaper reachability scan
(panics if a to-be-freed task is still on any runqueue or any CPU's
`current_task`), and a `RunqueuePop` sanity WARN+probe.

Preemption (timer IRQ -> `need_resched`, per-CPU) and cooperative
yield (`SchedYield()` -> `cli + Schedule + sti`) coexist; both push
the current task to the tail and pop the head.

**Lock granularity**: each per-CPU runqueue has its own lock
(`g_runq_locks`), and stealing and balancing try-lock the peer. The
per-CPU fast path of lock-split step 4 is in place
(`SchedSetPercpuFastpath`, counters in `SchedPercpuFastpathStats`), but
it holds the local runqueue lock in addition to `g_sched_lock`: every
switch still takes the global lock.

**Lock-passing across `ContextSwitch`**: `Schedule()` holds
`g_sched_lock` across the stack swap. The source CPU writes the
lock pointer + saved IRQ flags into its `cpu::PerCpu`'s
`ctxsw_lock_to_release` slot; the resumed code (`SchedFinishTaskSwitch`
in `Schedule()` post-switch, or `SchedTaskTrampoline` for fresh tasks)
drains the slot and releases. Mirrors Linux's `prepare_task_switch`
/ `finish_task_switch`. Closes the SMP race where a peer CPU could
wake `prev` between an early lock release and the actual stack swap.

**`ScheduleLockedHandoff(flags)`**: the same scheduler step, entered
with `g_sched_lock` *already held* by the caller. Every blocking
primitive (`WaitQueueBlock`, `WaitQueueBlockTimeout`,
`SchedSleepTicks`, `SchedSleepUntil`, `CondvarWait`,
`CondvarWaitTimeout`, and `MutexLock`'s contended path) acquires the
lock, marks the caller Blocked/Sleeping + enqueues it, then calls
this — so "decide to wait" and "actually leave the CPU" are one
indivisible region. The previous `{ SpinLockGuard g(g_sched_lock);
enqueue; } Schedule();` shape reopened a gap (lock dropped before
`Schedule()` re-acquired) that a peer-CPU waker could exploit to
dispatch a not-yet-descheduled task on a second CPU. The AP boot
sentinel is created `no_requeue` (never `RunqueueOrSuspendPush`-ed —
its `rsp`/`stack_base` are placeholders) and per-CPU idle tasks are
affinity-pinned to their owning CPU.

**Wake placement** (`PickClusterPlacement`): a woken task goes to an
idle CPU if its affinity allows one. `load::PickIdleCpu`
(`kernel/sched/sched_load_policy.h`) tries, in this order:

1. the CPU it last ran on, whose caches are warm;
2. a CPU in the same cluster whose whole physical core is idle;
3. any idle CPU in the same cluster;
4. the same two steps outside the cluster.

Within a step P-cores come before E-cores, and the search starts behind
the last CPU so wakes spread. "Idle" is `g_cpus_idle`: the CPU runs its
idle task and nothing is queued on it. Queueing a task takes the CPU out
of the set, so two wakes in a row do not pick the same one. Queue length
alone is not enough, because a CPU busy with one task has an empty queue.
When no allowed CPU is idle, the last CPU keeps the task unless a peer in
its cluster has `kClusterPlacementMargin` (2) less load.

**Work-stealing**: when `RunqueuePopRunnable` finds the local
runqueue empty, `StealNormalFromPeer` walks peer CPUs. It scans up to 32
tasks per band, highest band first, and takes the first task allowed to
run here. Stolen tasks have their `last_cpu` updated so the next wake
routes to the stealer.

The walk is **two-pass cluster-aware**: pass 0 visits only peers
that share `self`'s `cluster_id` (NUMA node, or package on UMA
boxes); pass 1 covers cross-cluster peers, nearest first (ACPI SLIT
distance). On a single-cluster
machine pass 0 finds every peer (every `cluster_id == 0`) so the
behaviour is identical to the pre-clustering scheduler — no
regression. See [CPU Topology](CPU-Topology.md) for how cluster
IDs are assigned at boot.

**Periodic active balancing**: covers the case neither wake
placement nor work-stealing can — two CPUs both busy with
long-running tasks, neither going idle, no new wake events. Every CPU
runs the pass from its own timer tick (`BalanceOnTick`, called by
`OnTimerTick` on the boot CPU and by `OnApTimerTick` on the others),
once per `kBalancePeriodTicks` (8 ticks ≈ 80 ms at 100 Hz), with the
period shifted by `cpu_id` so CPUs balance on different ticks. The
pass pulls toward the CPU that runs it, so a CPU without a tick pass
gets no help from the balancer. `sched_load_policy.h` compares period
numbers instead of testing for one exact tick, because an AP samples
the boot CPU's tick count and may see a value twice or miss one. A
pass asked for by `SchedRequestActiveBalance` runs at the CPU's next
tick and leaves the period alone; if the peer's queue lock is taken at
that moment, the request stays for the following tick.

The pass migrates one Ready task from the peer with the highest
distance-weighted excess load, if that excess reaches
`TopologyBalanceMarginForDistance(kBalanceMargin, distance)`: 4 within
a NUMA node, more for a remote node, so work crosses nodes only when
the imbalance pays for remote memory. After one migration the delta
drops to 2, which equals `kClusterPlacementMargin` — the wake-side
floor — so the system settles without oscillation.

**Hard CPU affinity**: each `Task` carries a `u32 affinity_mask`
(bit `1u << cpu_id` = allowed). The default is the `kAffinityAll`
(`~0u`) sentinel — `TaskAllowedOn` is then unconditionally true and
every placement path is byte-for-byte identical to the pre-affinity
scheduler. A narrowed mask (via `SchedSetAffinityMask`, or the Linux
`sched_setaffinity` thunk which feeds it the low 32 bits of the user
`cpu_set_t`) is a *hard* pin enforced at every decision point:
`TargetPerCpuFor` retargets a forbidden routing hint to the lowest
allowed CPU; `PickClusterPlacement` skips forbidden peers;
`StealNormalFromPeer` and `BalancePullOnce` refuse to pull a task
onto a CPU it may not run on; and `RunqueuePopRunnable` has a
backstop that re-homes a task found on a now-forbidden runqueue
(covers a runtime mask change). An all-online mask collapses back to
`kAffinityAll` so "pin to every CPU" keeps the fast path.
Steal and balance scan past a pinned head (up to 32 tasks per band).
GAP: a task already *running* when its
mask narrows migrates at its next reschedule, not instantly (no
cross-CPU preemption kick in v0). `SchedSetAffinity(t, cpu)` remains
as a one-CPU convenience wrapper over `SchedSetAffinityMask`.

**SMT-aware placement**: `EffectiveLoad(p)` returns the Normal tasks on
`p`, queued and running, plus `kSmtSiblingPenalty` (2) when an SMT
sibling of `p` (a CPU with the same `cpu::Topology::core_group`) already
has Normal-band work, queued or running.
`PickClusterPlacement` and `PickBalanceVictim` compare effective load
instead of raw length. A waking task stays on its preferred CPU until
that CPU has 2 or more queued Normal tasks; only then does placement
prefer idle physical cores and P-cores. The penalty equals
`kClusterPlacementMargin`, so an idle
logical CPU on a busy core looks exactly as loaded as a logical CPU on
an idle core that already has 2 queued tasks — the same equilibrium
that keeps wake placement from oscillating. `StealNormalFromPeer` is
**intentionally not SMT-weighted**: it is the idle-pull path (`self`
is going idle), so giving it work can never produce a two-on-one-core
result, and weighting it would only risk the byte-for-byte non-SMT
ordering invariant. On non-SMT / undecoded CPUs the penalty is always
0 (`core_group == kTopologyUnknownCoreGroup` or `smt_sibling_count ==
0`). The default QEMU smoke topology exposes SMT
(`-smp 4,sockets=1,cores=2,threads=2`); `DUETOS_SMP=4` reproduces the
flat non-SMT boot.

**Hybrid P/E-core bias**: `EffectiveLoad` adds a second,
independent penalty (`kHybridEcorePenalty`, also 2) when the CPU is
an E-core (`cpu::Topology::core_class == kCoreClassEff`) *and* an
idle P-core still exists. So when placement moves work off its
preferred CPU it picks idle P-cores first, but once every P-core is busy the penalty
lifts and E-cores are used normally — no E-core starvation. The two
penalties stack (an E-core whose SMT sibling is also busy is the
least preferred). On non-hybrid parts every `core_class` is
`kCoreClassUnknown`, the predicate never fires, and the result is
byte-for-byte identical to the pre-hybrid scheduler. QEMU does not
model Intel hybrid, so the path is dormant in CI (the self-test
SKIPs); the contract is locked by the decision-function test for
real hardware.

Boot self-tests (Phase::Userland): `sched-loadbalance-selftest`
verifies the balancer decision function — margin threshold (on a
same-cluster peer), UP short-circuit. `sched-apbalance-selftest` runs real tasks
on two APs: every CPU must run a periodic pass and consume a forced one,
and a busy AP must pull a task from a busier peer.
`sched-wakeidle-selftest` wakes a task from a busy CPU up to 60 times; of the
wakes that had an idle CPU to go to, all but one in ten (at least one)
must take it. A wake that misses the idle CPU is not judged when that CPU
got other work in the meantime (`raced=`). It SKIPs below 3 CPUs, or when
fewer than 5 wakes had an idle CPU.
`sched-tickpass-selftest` pins one hog to a CPU and expects almost no
tick passes, then adds a second and expects an even split.
`sched-yieldrest-selftest` lets one unpinned task poll with `SchedYield`
on an idle machine and bounds how often it runs. The pure decisions
are tabled in `tests/host/test_sched_load_policy.cpp`. `smt-placement-selftest` verifies the
`EffectiveLoad` sibling penalty, that `PickClusterPlacement` prefers a
fully-idle physical core over an SMT sibling of a busy core, the
non-SMT identity, and the one-`smt_primary`-per-`core_group`
invariant; it SKIPs on non-SMT guests. `affinity-mask-selftest`
verifies the mask API (reject-empty/null, single-pin,
all-mask→sentinel collapse, getaffinity round-trip, routing-hint
retarget) and that `TargetPerCpuFor`/`PickClusterPlacement` never
select a forbidden CPU while an unrestricted task routes identically
to a no-task call; it SKIPs on <2-CPU guests.
`hybrid-placement-selftest` verifies the E-core penalty applies
only while an idle P-core exists and lifts when every P-core is
busy; it SKIPs on non-hybrid guests (every QEMU guest).
`idle-power-selftest` checks the MWAIT feature gate (cached MONITOR
bit vs a fresh CPUID, CpuInfo initialised) and reports the selected
idle path; it PASSes on every guest (no SKIP). Each emits one
`[<name>] PASS` (or `SKIP`) line so CI can grep for it.

## Idle Wait

The idle task waits in `kernel/sched/idle.cpp`; the decisions are the pure
functions of `kernel/sched/idle_policy.h`.

- **Wake by store.** On bare metal whose MWAIT can end on a masked interrupt
  (`CPUID.05H:ECX[1:0]`), an idle CPU waits with IF=0 on a cache line of its
  own. `SmpSendReschedIpi` stores to that line instead of sending an
  interrupt when it finds the CPU waiting. The line is open only between
  publish and retire, both with IF=0, so no interrupt can switch tasks while
  a waker still sees "waiting". Other interrupts (tick, TLB shootdown,
  function calls) end the wait as before.
- **Depth.** The hint follows the shorter of the last idle and the running
  average: C1 below 20 us, C1E below 800 us, C6 from there. C1E and C6 need an
  Intel part with ARAT and an invariant TSC; C6 also a named model from
  Skylake on. AMD's MWAIT reaches C1 only.
- **Everything else keeps the plain wait** (`sti; mwait` hint 0, or `sti;
  hlt`, woken by interrupts): every hypervisor, parts whose MONITOR misses
  stores (Goldmont, Lunar Lake) or needs a CLFLUSH first, and `idle=c1` on the
  boot command line.
- **A queued task comes first, except after a yield.** Before it waits, the
  idle task asks for one pass if anything is queued on its CPU, so that no
  task sits there until the next tick. A task that has just called
  `SchedYield` is queued on purpose, and the CPU rests
  (`PerCpu::rests_after_yield`, `IdleAsksForPass`). The plain wait does not
  check and leaves this to the tick.
- The 100 Hz tick still runs on every idle CPU, so no idle lasts longer than
  10 ms.

`idle-wake-selftest` plays 10,000 rounds of ping-pong between two pinned
tasks. It passes when:

- every round finished and every stored wake was consumed (`unconsumed=no`);
- wakes by store ended the wait under test at least once in ten rounds;
- with MWAIT, at most `2 + 4 * late_polls` wakes were `late`.

A guest without MWAIT polls the line and cannot miss a store, so when a busy
host lets it finish only part of the rounds in 20 s, the test judges the rounds
that ran (300 at least) and its line ends with `out-of-time`. With MWAIT every
round is still asked for, because there a missed store costs a tick.

A wake is late when the wait ended more than 0.5 ms after the store: the MWAIT
missed it and the next interrupt ended the wait. The waker leaves the time of
its store in the wake line for this, and each side holds the ball for 20 us so
that the other really is in its MWAIT (`mwait_wakes`). A guest CPU that had
lost its host CPU looks the same. So every other block of 50 rounds polls the
line, which cannot miss a store: `late_polls` is that noise, 0 on a quiet
machine. `slow` (rounds over half a tick) and `stranded` (waits skipped for a
queued task) are only printed.

Under a hypervisor all rounds poll. That says nothing about MWAIT, so the line
reads `wait=poll late=unmeasured`. An immediate answer can arrive before the
other CPU has gone idle, more often on a busy host, so every fifth block of 50
rounds holds the ball for 20 us there too (`IdleWakeTestHolds`).

To run the real MWAIT path in a guest, boot
under KVM with `-overcommit cpu-pm=on` and
`DUETOS_CPU=host,-hypervisor,+monitor`; the log then says `[idle] wait=mwait
wake=store`. Such a guest is less strict than bare metal: every host interrupt
ends the MWAIT too and can hide a missed store, and a busy host raises
`late_polls`.

`cpufreq` prints the policy, the entries per state and the stored wakes. Host
test: `tests/host/test_cpu_idle_policy.cpp`.

## Blocking Primitives (sister doc)

`SchedSleepTicks`, `WaitQueue`, and `Mutex` were added on top of the
core scheduler. They share the task state machine but have their own
invariants:

- `SchedSleepTicks(n)` enqueues the current task on a sleep timer
  list, blocks, and is woken by the timer IRQ when its deadline
  expires.
- `WaitQueue::Block` enqueues the current task on a queue and yields;
  `WaitQueue::WakeOne` / `WakeAll` move tasks back to the runqueue.
- `Mutex` serializes ownership and waiter handoff under the scheduler lock;
  contended callers block on its wait queue. User-visible `KMutex` ownership
  is a separate abandonable object contract.
- `WaitQueueBlockTimeout(deadline_ticks)` couples the two: woken
  whichever fires first (signal vs timeout). Used by driver
  command-completion paths.
- Every relative sleep/wait duration is clamped to `INT64_MAX` ticks. The
  scheduler's wrap-safe `TickReached` comparison uses a signed modular
  difference, so a farther deadline would otherwise look already expired.
  Absolute `SchedSleepUntil` callers must keep the same half-range contract.
- **A wait queue woken by a device ISR must be blocked on with a
  timeout — never `WaitQueueBlock`.** The "re-check the condition
  under `arch::Cli`, then block" idiom closes the lost-wakeup race
  only on a uniprocessor: the ISR runs on whichever CPU its
  MSI-X / IOAPIC vector is routed to, so `Cli` on the submitting CPU
  excludes nothing, and a wake landing between the re-check and the
  enqueue inside the block finds an empty queue. The driver then
  sleeps forever on a live, healthy device — and because an untimed
  block never returns, the driver's own timeout and device-gone
  checks never get to run again either. `WaitQueueBlockTimeout(wq,
  /*ticks=*/1)` restores both: a real wake is still immediate, and a
  timeout wake is a free retry through the loop the driver already
  has. The Cli re-check stays, demoted to what it actually is — a
  fast path that skips the deschedule. A lost wake then still costs
  the whole tick, so a latency-sensitive driver uses
  `WaitQueueBlockIfSequenceUnchangedTimeout`: the ISR bumps a
  sequence before it wakes, the waiter samples it before its last
  look, and the enqueue re-checks it under `g_sched_lock`. NVMe, AHCI
  and virtio-blk block that way. A queue woken by a peer
  *task* is out of scope: that waker takes `g_sched_lock`, and
  blocking untimed there is the ordinary condition-variable
  contract. `tools/test/untimed-waitqueue-audit.py` is the static
  gate (exit 1 on a violation, so it doubles as a CI check).
- `WorkPool` (`kernel/sched/workpool.h`) is the consolidating
  primitive on top of `Mutex` + `Condvar`: N worker tasks pulling
  `(fn, arg)` items from a shared bounded FIFO. Subsystems that
  would otherwise hand-roll a one-shot `SchedCreate` per request
  use `WorkPoolSubmit` instead — items run concurrently across
  CPUs, back-pressure on a full queue is automatic, and the
  pool's `Drain` / `Shutdown` give a clean quiescence point.
  `TryPushToLane` / `TryPopFromLane` hold `lane.lock -> inner`
  (lockdep classes `workpool-lane -> workpool-inner`) across
  `count_total` updates (PR #503 fix), dead per-lane `not_full`
  was removed. `SystemWorkPool()` is the shared instance, started by
  `SystemWorkPoolInit()` once every CPU is up, with one worker per CPU
  beyond the first (at most 8). `ParallelRows` splits a row range over it
  and the calling task, and returns when every row is done; without a
  pool or a free lane slot the caller does all rows itself. The Aurora
  wallpaper builder is its first consumer. A `RowsFn` must not take a
  lock its caller holds. Worker i is pinned to CPU i, so at least one CPU has no
  worker; a task that hands out much `ParallelRows` work calls
  `SystemWorkPoolLeaveWorkerCpus()` once and then runs there instead of
  sharing a core with a worker. Idle workers are exempt from the hung-task
  detector. Boot self-test (`workpool-selftest`,
  Phase::Sched) emits `[workpool-selftest] PASS` and verifies the
  `workpool-lane -> workpool-inner` lockdep edge; host coverage runs
  in `tests/host/test_workpool_ubsan.cpp`.

The contract: every block-yields-to-scheduler primitive must clear
`Running` before pushing onto a wait list, and the corresponding wake
must transition `Ready` and re-enqueue.

## Known Limits / GAPs

- **`g_sched_lock` is still taken on every switch.** Per-CPU
  runqueue locks (`g_runq_locks`, class `kLockClassSchedRunq`) bracket
  every list mutation, and the step-4 per-CPU fast path is in place, but
  both nest under the global lock; the blocking and exit paths hand off
  under the global lock alone.
  Wave 22 hardened the exit/reap handoff by
  draining `PerCpu::ctxsw_dying_task_to_zombie`, setting
  `Task::zombie_queued`, pushing onto `g_zombies`, and waking
  `g_reaper_wq` atomically inside `SchedFinishTaskSwitch` before
  releasing `g_sched_lock` (`kernel/sched/sched_b2_policy.h`,
  `[sched-reaper-race-selftest] PASS`, `test_sched_reaper_race_wave22`),
  and by masking local IRQs across xAPIC MMIO `ICR_HIGH`/`ICR_LOW`
  writes in `LapicSendIcr` (`kernel/arch/x86_64/lapic.cpp`) plus
  `SpinForCompletion` re-nudge (`kernel/cpu/ipi_call.cpp`).
  The reaper is preemptible and migrates freely, so `FreeKernelStack`
  can run its `UnmapPage` loop (which flushes only the CPU it runs on)
  on one CPU and `mm::KernelTlbReclaimBarrier` on another. The barrier
  used to skip its own CPU on the assumption that the unmap had already
  flushed it, which left that CPU with stale translations to freed,
  `0xDE`-poisoned stack frames. A reused slot's canary was later read
  through one of them, which showed up as the intermittent
  `sched/reaper: stack canary corrupted` panic with value
  `0xdededededededede`. The barrier now also flushes the range on its
  own CPU while pinned (`kernel/mm/paging.cpp`). The reaper-race
  self-test includes a `tlb-migrate` probe that replays the migration
  with affinity pins (cache on CPU A, unmap on B, barrier on A, remap on
  B, read on A) and fails with `[tlb-migrate]` if the old barrier comes
  back.
- **MLFQ bands with behavioral aging, Bounded Priority Inheritance, Linux RT
  ordering, and cgroup `cpu.max` enforcement.** Four bands derived from
  `win32_priority_class` (`kernel/sched/mlfq_policy.h`) plus Wave 6 CPU-burn
  decay / interactive wake boost / starvation aging sweeps, and Wave 7 Bounded
  Priority Inheritance on `sched::Mutex` (`kernel/sched/pi_policy.h`,
  transitive lock chains capped at `kPiMaxChainDepth = 8`, cycle termination,
  multi-mutex max-waiter tracking, decay suppression while PI-boosted,
  `[sched-pi-selftest] PASS`, `tests/host/test_sched_pi.cpp`). Inside band 0
  (`kSchedBandHigh`), Linux `SCHED_FIFO`/`SCHED_RR` tasks (`1..99`) sort
  descending by effective `rt::RtOrderKey` (`kernel/sched/rt_policy.h`,
  `RunqInsertBandLocked`) behind kernel-only tasks (key `100`), with PI
  RT-key inheritance (`ComputeTaskPiRtKeyLocked`), a per-CPU 950 ms / 1000 ms
  RT runtime budget (`g_cpu_rt_budget`), `SCHED_RR` quantum rotation, and
  preempted-`SCHED_FIFO` head re-queue (`[sched-rt-order-selftest] PASS`,
  `tests/host/test_sched_rt_order_l11.cpp`). Cgroup `cpu.max` charges running
  processes per tick (`ChargeCgroupCpuTick`, gated by
  `CgroupCpuAccountingArmed`) and parks throttled processes at return-to-ring-3
  checkpoints (`SchedCgroupCpuThrottleCheckpoint`). Placement still uses
  aggregate runqueue length (no cross-CPU RT push/pull migration), and
  `kLowBandEscapeValve = 8` prevents global starvation across non-RT runnable
  tasks.
- **No userland scheduling specifics in the core yet.** Ring 3 entry
  added TSS + IST stacks and CR3 swap on context switch where the
  target task's `AddressSpace` differs.

## Runtime power bias

`SchedSetPowerBias(PowerBias)` / `SchedPowerBias()` (sched.h) is a
runtime hint, **not** a correctness input. It scales only how often
the *active* load balancer fires: `PowerSave` stretches the period
from `kBalancePeriodTicks` (8) to `8 × kPowerSaveBalanceFactor` (32
ticks ≈ 320 ms), so a lightly-loaded battery box does far fewer
cross-CPU spinlock walks, task migrations, and wakeup IPIs. The core
`Schedule()` path is untouched — under-balancing costs some
load-distribution optimality, never correctness. The per-tick cost
is one byte read + one branch (no function call on the hot path);
the bias byte is set rarely from one task (the env [autonomic
engine](Environment.md#autonomic-rule-engine) on a power-policy
transition) and read on every timer tick — the same racy-but-fine
contract as `g_total_ticks`.

This is deliberately a *balancer-cadence* lever, not a fake
tick-rate or quantum knob: the 100 Hz tick and the round-robin
quantum are compile constants with no safe runtime knob, so faking
one would be a facade. Balancer cadence is a real, observable,
reversible effect (boot log: `sched : power bias changed to=...`;
shell: `autonomic`). See Design-Decisions 2026-05-18.

## Related Pages

- [Memory Management](Memory-Management.md) — `Task` structs come from
  `KMalloc`; stacks come from the guard-paged kernel stack arena
- [Boot Path](Boot.md) — when scheduler comes online
- [Process Model](Process-Model.md)
- [SMP AP Bringup Scope](../advanced/SMP-AP-Bringup-Scope.md)
