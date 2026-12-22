#pragma once

#include "util/types.h"

/*
 * DuetOS — per-CPU data (v0).
 *
 * Each CPU gets its own `PerCpu` struct. The struct pointer lives in
 * the `IA32_GS_BASE` MSR (0xC0000101), so any CPU can read its own
 * per-CPU data via `mov rax, gs:[offset]` with zero synchronization.
 *
 * Today (pre-SMP) only the BSP's struct exists; `PerCpuInitBsp` is
 * called from `kernel_main` before `SchedInit`. When SMP AP bring-up
 * lands, each AP trampoline will allocate its own PerCpu and write
 * GSBASE with its address before jumping into kernel code.
 *
 * Context: kernel. Safe at any interrupt level — accessing GSBASE is
 * a straight MSR read on every CPU that supports long mode.
 */

namespace duetos::sched
{
struct Task; // forward decl; defined in kernel/sched/sched.cpp
}

namespace duetos::mm
{
struct AddressSpace; // forward decl; defined in kernel/mm/address_space.h
}

namespace duetos::arch
{
struct TrapFrame; // forward decl; defined in kernel/arch/x86_64/traps.h
}

namespace duetos::cpu
{

// Maximum spinlocks we track per CPU at once. Real kernel paths
// rarely nest more than ~3 (heap → freelist → page-table); 8 gives
// generous headroom. Exceeding the cap drops tracking for the
// excess locks (logged once) rather than panicking — a deep nest
// is itself a signal worth surfacing, but not at the cost of
// taking the box down on lock-debug overflow.
inline constexpr u32 kPerCpuMaxHeldLocks = 8;

// Number of Normal-band MLFQ priority tiers in each per-CPU runqueue
// (the separate Idle band is NOT one of these — it stays pinned in
// runq_head_idle/tail_idle). Band 0 is the highest priority, band 3
// the lowest; the mapping from a process's win32_priority_class to a
// band lives in sched.cpp::SchedBandForProcess. Declared here (rather
// than in sched.h) so the per-CPU runqueue arrays below can be sized
// without pulling sched/sched.h's Task definition into percpu.h.
inline constexpr u32 kSchedBands = 4;

// B2-followup Step 3a: depth of the per-CPU context-switch lock-pass stack.
// Step 4 migrates sched.cpp from the single `ctxsw_lock_to_release` slot to
// pushing up to two locks (e.g. `g_sched_lock` + a per-CPU runqueue lock)
// across ContextSwitch and releasing them in LIFO order inside
// `SchedFinishTaskSwitch`.
inline constexpr u32 kCtxswLockStackMax = 2;

// Lifetime scheduler event counts for one CPU. Written only by the owning
// CPU with IRQs off (plain increments); read by peers with relaxed loads, so
// a reader may be one event behind but never sees a torn value. They exist so
// a scheduler change can be measured in the guest (`bench sched`,
// `stress=sched`), not for any scheduling decision.
struct SchedCpuCounters
{
    u64 entries;        // passes through the scheduler core (each one holds g_sched_lock)
    u64 tick_entries;   // timer ticks that asked for one of those passes
    u64 switches;       // passes that changed the running task
    u64 balance_passes; // active-balance passes, periodic and forced
    u64 balance_pulls;  // tasks this CPU pulled from a busier peer while balancing
    u64 fpu_saves;      // XSAVE / FXSAVE of an outgoing task
    u64 fpu_restores;   // XRSTOR / FXRSTOR of an incoming task
};

struct PerCpu
{
    u32 cpu_id;                   // 0 = BSP; APs number 1..N in bring-up order
    u32 lapic_id;                 // APIC ID as read from LAPIC ID register
    sched::Task* current_task;    // currently-running Task (was g_current)
    mm::AddressSpace* current_as; // AS currently loaded in CR3 (nullptr = kernel AS / boot PML4)
    bool need_resched;            // set by TimerHandler / wake paths
    u8 _pad[7];                   // keep 8-byte alignment after bool

    // Linux-ABI syscall entry support. The `syscall` instruction
    // doesn't consult the TSS — it jumps to MSR_LSTAR with the user
    // RSP unchanged. The entry stub reads kernel_rsp from here to
    // switch stacks and stashes the caller's RSP into
    // user_rsp_scratch across the dispatcher call. `kernel_rsp`
    // is updated by the scheduler in lockstep with TssSetRsp0 so
    // the two entry paths (int 0x80 and syscall) resolve to the
    // same kernel stack for a given task. See
    // kernel/subsystems/linux/syscall_entry.S.
    u64 kernel_rsp;
    u64 user_rsp_scratch;

    // Cross-CPU panic snapshot. The panicking CPU broadcasts an NMI
    // (`arch::PanicBroadcastNmi`); each peer's vector-2 handler
    // captures its own state into these fields BEFORE halting, so
    // the panicking CPU can include peer RIP/RSP/task in the dump.
    // `panic_snapshot_valid` flips from 0 → 1 once captured, so the
    // dumper can distinguish "peer hung before NMI hit" (valid=0)
    // from a clean snapshot. Layout intentionally placed AFTER the
    // syscall-entry fields so kPerCpuKernelRsp / kPerCpuUserRspScratch
    // stay at +32 / +40 — adding fields here doesn't disturb the
    // hand-written assembly stub.
    u8 panic_snapshot_valid;
    u8 _pad2[7];
    u64 panic_snapshot_rip;
    u64 panic_snapshot_rsp;
    sched::Task* panic_snapshot_task;
    // Extended state captured at the same instant as RIP/RSP/task.
    // The trap dispatcher's NMI handler reads from existing per-CPU
    // counters, so this costs only a few extra MOVs.
    u64 panic_snapshot_cr2;             // last-faulting VA (#PF context)
    u64 panic_snapshot_rflags;          // captures IF/IOPL/AC/etc.
    u32 panic_snapshot_irq_depth;       // IrqNestDepthRaw at NMI entry
    u32 panic_snapshot_held_lock_count; // value of held_locks_count
    // For the topmost held lock (if any), capture the acquirer's
    // RIP so the dump shows WHICH lock-acquiring function the peer
    // was stuck inside. The full held-locks stack is per-CPU local
    // and is already dumped by the peer itself; this gives the
    // CROSS-CPU view a one-line summary.
    u64 panic_snapshot_topmost_lock_acq_rip;
    void* panic_snapshot_topmost_lock_addr;

    // Spinlock holder tracking for the panic dump's `held locks`
    // section. Push on SpinLockAcquire (with the acquirer's RIP),
    // pop on SpinLockRelease. Same scoping rule as the snapshot
    // fields: lives behind PerCpuInit, so SpinLock acquires before
    // BSP install simply skip the bookkeeping. `void*` for the lock
    // pointer keeps cpu/percpu.h free of a sync/spinlock.h include.
    u32 held_locks_count;
    u32 _pad3;
    void* held_locks[kPerCpuMaxHeldLocks];
    u64 held_lock_rips[kPerCpuMaxHeldLocks];

    // GDB stop-rendezvous snapshot. Distinct from panic_snapshot_*
    // because the panic path halts peers forever — the GDB stop
    // path freezes them on a release generation and resumes them when
    // the stop-loop CPU exits. The vector-2 handler captures
    // arch::SmpGdbStopGeneration() and, when nonzero, writes rip/rsp
    // here BEFORE release-publishing `gdb_frozen_generation`.
    // The stop-loop CPU accepts a peer only when this field equals
    // the current nonzero stop generation; an acknowledgement left
    // over from an earlier stop can therefore never satisfy a new
    // rendezvous.
    //
    // `gdb_frozen_frame` points at the peer's live trap frame
    // (on its kernel stack) for the duration of the freeze spin.
    // The CPU running the GDB stop loop reads it through
    // arch::SmpGetPercpu(peer_id)->gdb_frozen_frame to populate
    // a per-CPU register snapshot when the operator switches
    // threads via `Hg <tid>` — that's the multi-thread GDB
    // surface peers show up in. Cleared back to nullptr when the
    // peer exits the freeze spin.
    u64 gdb_frozen_generation;
    u64 gdb_snapshot_rip;
    u64 gdb_snapshot_rsp;
    u64 gdb_snapshot_rflags;
    arch::TrapFrame* gdb_frozen_frame;

    // Lock to release after the next ContextSwitch on this CPU. The
    // scheduler holds g_sched_lock across ContextSwitch and stashes
    // the lock pointer plus a source-side IRQ-state breadcrumb here while
    // still on prev's
    // stack. Once ContextSwitch returns — on whatever task we just
    // resumed — SchedFinishTaskSwitch reads this slot, clears it,
    // and calls SpinLockRelease. The slot is per-CPU (not per-task)
    // because it identifies "the lock THIS CPU just acquired"; the
    // resumed task is irrelevant to which lock needs releasing.
    //
    // ctxsw_lock_to_release is void* to keep cpu/percpu.h free of a
    // sync/spinlock.h include; sched.cpp casts it back to SpinLock*.
    // nullptr = no pending release (e.g., not currently inside
    // Schedule). ctxsw_lock_flags records the source acquire for diagnostics;
    // it must not restore IF on the resumed task. The resumed
    // ScheduleLockedHandoff frame passes its own saved IrqFlags directly to
    // SchedFinishTaskSwitch and therefore preserves each caller's contract.
    void* ctxsw_lock_to_release;
    u64 ctxsw_lock_flags;

    // Deferred-zombie slot: a dying task pushed here by SchedExit
    // BEFORE the context switch, then promoted to the global zombie
    // list by SchedFinishTaskSwitch AFTER the switch has committed.
    // Closes the SMP use-after-free race where the reaper on a peer
    // CPU could pop the dying task off `g_zombies` and call
    // `FreeKernelStack` on its stack pages WHILE the dying CPU was
    // still mid-ContextSwitch, executing on those very pages. (See
    // the comment in `sched::SchedExit` for the historical
    // "SMP bring-up will need to ..." note that pre-dated this.)
    //
    // void* to keep cpu/percpu.h free of the sched::Task definition;
    // sched.cpp casts back to Task*. nullptr = the previous task did
    // not exit during the just-completed switch.
    void* ctxsw_dying_task_to_zombie;

    // Per-CPU runqueues. The MLFQ design splits the Normal class into
    // kSchedBands priority tiers (band 0 = highest, band 3 = lowest),
    // each a FIFO with its own head + tail; the separate Idle band
    // (runq_head_idle/tail_idle) is unbanded and only dispatched when
    // every Normal band is empty. A task enqueued on this CPU's
    // runqueue is owned by THIS CPU until popped or work-stolen. All
    // slots are still protected by the global g_sched_lock plus the
    // bridge-phase per-CPU g_runq_locks; the per-CPU structure here is
    // the data-layout half of the per-CPU runqueue refactor — lock-
    // granularity decomposition is deferred until contention shows up
    // in profiles. Pointers are typed as void* to avoid pulling
    // sched/sched.h's Task forward decl into every includer of
    // percpu.h; sched.cpp casts back to Task* via the band-indexed
    // RunqHead/RunqTail accessors.
    void* runq_head[kSchedBands];
    void* runq_tail[kSchedBands];
    void* runq_head_idle;
    void* runq_tail_idle;

    // Pointer to this CPU's TSS struct (arch::Tss*). BSP's slot
    // points at the static g_bsp_tss; each AP's slot points at a
    // heap-allocated AP TSS (allocated by arch::AllocateApGdt
    // alongside the per-AP GDT clone + IST stacks). TssSetRsp0
    // dereferences this on every user→kernel transition prep so
    // the right CPU's TSS RSP0 slot gets updated. void* to avoid
    // pulling arch/x86_64/gdt.h into every includer of percpu.h;
    // gdt.cpp casts back to arch::Tss*.
    void* tss;

    // Scheduler-locality cluster index. Read by the work-stealing
    // hot path (`StealNormalFromPeer`) to bias steals to peers in
    // the same cluster as `self`. Populated once at boot by
    // `cpu::TopologyAssignClusters` after every AP has decoded its
    // own CPUID/SRAT topology — until then, every CPU's slot is 0
    // (the steal path's two-pass scan still works: pass 0 visits
    // every peer with cluster_id==0, pass 1 finds nothing). 0 is
    // also the canonical single-cluster value, so a UMA single-
    // package box never needs to write this field after init.
    //
    // Placed AFTER `tss` to keep the syscall-stub offsets at +32
    // and +40 stable; appending past line 159 doesn't disturb
    // kPerCpuKernelRsp / kPerCpuUserRspScratch.
    u16 cluster_id;

    // Liveness flag. The BSP's slot is true from boot (PerCpuInitBsp);
    // each AP's slot stays false from KMalloc(PerCpu) all the way
    // through INIT/SIPI bring-up, then flips to true at the end of
    // `SmpStartAps`'s per-AP loop after `WaitForApOnline` succeeds
    // (kernel/arch/x86_64/smp.cpp). Read by the wake-side routing
    // (`PickClusterPlacement`, `TargetPerCpuFor`) to skip slots
    // whose AP isn't actually servicing a runqueue yet — closes the
    // 2026-05-22 SMP=8 boot-determinism `aps=?` hang at the
    // predicate level (the matching fix at the iteration-key level
    // is the `g_cpu_id_limit` deferred bump). Defence-in-depth: a
    // future feature that brings a CPU offline at runtime (hot-plug,
    // power-management quiesce, watchdog kill) can flip this flag
    // false to immediately stop the scheduler routing wakes to it
    // without having to coordinate the iteration limit.
    //
    // `bool` is fine; reads are unsynchronised — a stale `false`
    // just costs one wake routed to a fresh-but-running AP, which
    // the active load balancer corrects on the next periodic pass.
    // Stale `true` only fires when the AP has already serviced one
    // schedule (the flag flip races a one-tick gap), which means
    // the runqueue is being drained — no deadlock risk.
    bool online;

    // "This CPU will actually SERVICE a fixed-vector IPI."
    //
    // Distinct from `online`, and the distinction is the whole point:
    // `online` is set by the BSP as soon as the AP signals through the
    // trampoline flag, but at that instant the AP is still running with
    // IF=0 and does not reach its first `sti` until SchedEnterOnAp's
    // idle loop — several serial writes and an allocating scheduler
    // join later. Its LAPIC is already enabled by then, so an IPI is
    // ACCEPTED and left PENDING but never serviced.
    //
    // A TLB shootdown that counts such a CPU as an ack target therefore
    // waits for an ack that cannot arrive until the AP runs `sti`. The
    // bounded spin (kSpinLimit, ~17ms at 3GHz) is the same order of
    // magnitude as that window, which is exactly why the resulting
    // "tlb shootdown timeout" is intermittent rather than deterministic.
    //
    // Set by the CPU ITSELF in SmpTlbShootdownJoin() once it is running
    // with interrupts enabled — never by the BSP on the AP's behalf.
    // Read with acquire ordering when building a shootdown target mask.
    bool tlb_ipi_ready;
    u8 _pad_topo[4];

    // AGGREGATE length of this CPU's Normal-band runqueue (Σ of all
    // kSchedBands tiers; does NOT count the currently-running task or
    // the Idle band). Maintained by the scheduler under `g_sched_lock`
    // + the per-CPU g_runq_lock alongside the head/tail pointers and
    // the per-band counters below; readable without the lock for
    // placement decisions (a stale read just costs a slightly
    // suboptimal routing — the next wake corrects). Exists so wake
    // placement (`RunqueuePush`) and the active balancer can pick the
    // least-loaded peer in the parent's cluster instead of always
    // routing to `last_cpu`. Placement stays band-blind: it reads this
    // aggregate, not the per-band split, which is sufficient for v0.
    // Idle-band tasks are pinned per-CPU and never load-balanced, so
    // they get no counter — counting them would bias placement toward
    // CPUs whose only "load" is their own idle thread.
    u32 runq_normal_len;
    // Anti-starvation escape-valve cursor. Bumped on every Normal-band
    // pop; when (runq_pop_counter % kLowBandEscapeValve) == 0 the pop
    // path services the LOWEST non-empty band instead of the highest,
    // guaranteeing each band ≥1/kLowBandEscapeValve of dispatch slots
    // under saturation. Maintained under the same lock as the runqueue.
    u32 runq_pop_counter;
    // Per-band Normal-runqueue lengths. runq_normal_len == Σ runq_band_len.
    // Needed by the pop-path escape valve (find the lowest non-empty
    // band) and by the steal/balance band scan (lift from the highest
    // non-empty band first). Same lock discipline as runq_normal_len.
    u32 runq_band_len[kSchedBands];

    // Per-CPU scheduler stat counters. Maintained under
    // g_sched_lock on the CPU that does the state transition,
    // read by SchedStats via a cross-CPU sum-walk. Splitting these
    // off the global g_tasks_* counters removes the cache-line
    // ping-pong that was happening every time any CPU touched the
    // global counter line while the sched lock was held.
    //
    // Increments and decrements may land on different CPUs (a task
    // created on CPU 0 might be reaped on CPU 3); per-CPU partial
    // sums can therefore go transiently negative. The cross-CPU
    // SUM is always non-negative and correct.
    u64 sched_tasks_live;
    u64 sched_tasks_sleeping;
    u64 sched_tasks_blocked;
    u64 sched_tasks_created;
    u64 sched_tasks_reaped;

    // Per-CPU CPU-time accounting. Incremented by OnTimerTick on THIS
    // CPU — no cross-CPU races, no lock required (each CPU only writes
    // its own slot). `sched_total_ticks` counts every timer tick that
    // fired on this CPU; `sched_idle_ticks` counts the subset where
    // the running task had TaskPriority::Idle. Exposed to userland-
    // visible tools (e.g. sysmon) via `sched::SchedStatsReadCpu` so
    // the per-core display can difference consecutive reads without
    // reaching into private per-CPU scheduler structures.
    u64 sched_total_ticks;
    u64 sched_idle_ticks;

    // This CPU's idle task. Set by `SchedStartIdle` (BSP via
    // `SchedInit`, each AP via `SchedEnterOnAp`). Read by
    // `ScheduleLockedHandoff` as a last-resort fallback when the
    // runqueue's Normal AND Idle bands are both empty AND the
    // current task is no longer Running — without this safety net
    // the schedule path panics ("no runnable task available").
    // The intermittent symptom: an SMP race where the idle band
    // briefly shows empty between the previous Schedule() pop and
    // the next preemption re-enqueueing prev. Treating this slot
    // as the per-CPU safety net is the smallest correct fix; the
    // proper long-term shape (per-CPU runqueue + atomic idle
    // dispatch) lives behind the global g_sched_lock split (see
    // wiki Roadmap "B2-followup — split g_sched_lock per-CPU").
    sched::Task* idle_task;

    // Per-CPU "scheduler ready" gate. False after PerCpu alloc /
    // memset, flipped to true at the end of `SchedStartIdle` once
    // `idle_task` is published. Wake-side routing
    // (`PickClusterPlacement`), periodic balance
    // (`PickBalanceVictim`), and work-steal (`StealNormalFromPeer`)
    // all skip a CPU whose flag is false — this closes the AP-
    // bringup race where the BSP would otherwise push tasks onto
    // an AP that hasn't yet published `idle_task` and finished
    // `SchedEnterOnAp`. Without this gate the AP could dispatch a
    // routed task on its first timer IRQ, the task could sleep
    // before its own `idle_task` was visible, and
    // `ScheduleLockedHandoff` would panic "no runnable task
    // available" (observed: 3/10 debug-preset boots).
    bool scheduler_ready;
    u8 _pad_sched_ready[7];

    // Single-instruction per-CPU access self-test slot. Bumped by
    // `arch::ThisCpuOpsSelfTest` (kernel/arch/x86_64/percpu_ops.h)
    // 1000 times via the `incq %gs:offset` macro, then read back
    // and KASSERT'd against the expected value. Placed at the
    // tail so its offset isn't ABI-frozen against any hand-written
    // assembly stub — the offset is computed at compile time via
    // `DUETOS_THIS_CPU_OFFSET(PerCpu, this_cpu_selftest_counter)`.
    u64 this_cpu_selftest_counter;

    // Preempt-off-but-IRQs-on critical section state (FreeBSD
    // critical_enter style). See kernel/cpu/critical.h.
    //
    // Invariants:
    //   - critnest == 0 AND deferred_preempt == 0 is the steady state.
    //   - critnest > 0 means we are inside one (or more nested)
    //     critical sections; the scheduler must NOT preempt this CPU
    //     until critnest returns to zero.
    //   - deferred_preempt == 1 is set by a scheduler reschedule
    //     decision that fired while critnest > 0; CriticalExit picks
    //     it up when critnest returns to zero, clears the flag, and
    //     invokes Schedule() synchronously.
    //
    // Written only by the owning CPU (CriticalEnter/Exit and the
    // tick-time DeferPreemptIfCritical path). Those paths update the
    // `PerCpu*` returned by CurrentCpu() so its LAPIC-based stale-GS
    // recovery remains authoritative, while retaining a single
    // pointer-relative increment instruction for nested-IRQ safety.
    // Cross-CPU reads (for the stats sum-walk) are READ_ONCE-style:
    // a stale value is fine — these are diagnostic counters, not
    // synchronisation primitives.
    u32 critnest;
    u32 deferred_preempt;

    // Per-CPU stats for the critical-section subsystem. Bumped by
    // the owning CPU on each Enter/Exit; cross-CPU summed by
    // CriticalStatsRead.
    u64 critical_enter_count;
    u64 critical_exit_count;
    u64 critical_deferred_count;
    u32 critical_max_nesting;
    u32 _pad_critical[1];

    // B2-followup Step 3a: 2-deep context-switch lock-pass stack.
    // Appended at the tail of PerCpu so every existing field offset (and the
    // asm-offset static_asserts below) remains bit-for-bit identical and
    // sched.cpp continues using `ctxsw_lock_to_release` untouched until Step 4.
    // Default member initializers keep `constinit PerCpu g_bsp_percpu = {...};`
    // in percpu.cpp warning-free under -Wmissing-field-initializers.
    void* ctxsw_lock_stack[kCtxswLockStackMax] = {};
    u64 ctxsw_lock_flags_stack[kCtxswLockStackMax] = {};
    u32 ctxsw_lock_depth = 0;
    u32 _pad_ctxsw_stack = 0;

    // Balance period this CPU last ran an active-balance pass in
    // (sched_load_policy.h). Owner CPU only, from its timer tick.
    u64 balance_period_index = 0;

    // Timer ticks since this CPU last entered the scheduler. Owner CPU only.
    u32 ticks_since_sched_pass = 0;

    // The idle task runs because a task yielded, and that task is queued here:
    // the CPU is meant to rest although there is work (sched/idle.cpp). Set and
    // cleared by this CPU's scheduler pass, read by its idle task with IF=0.
    bool rests_after_yield = false;

    // Event counts for measurements. See SchedCpuCounters above.
    SchedCpuCounters sched_counters = {};

    // Everything below this line will grow as SMP matures:
    //   - per-CPU runqueue spinlock (today: shared g_sched_lock)
    //   - per-CPU heap magazine (when the heap grows per-CPU caching)
    //   - idle stack pointer
    //   - stats (ticks, context switches, irqs served)
};

// Byte offsets into PerCpu — consumed by hand-written assembly in
// subsystems/linux/syscall_entry.S. Any change to PerCpu's layout
// MUST update these constants OR the entry stub will dereference
// wrong fields.
// cpu_id(4) + lapic_id(4) + current_task(8) + current_as(8)
// + need_resched(1) + _pad(7) = 32 → kernel_rsp at +32.
inline constexpr u32 kPerCpuKernelRsp = 32;
inline constexpr u32 kPerCpuUserRspScratch = 40;

// Belt-and-braces for the syscall-entry stub: trip the build the
// instant a future PerCpu reshuffle drifts these offsets, rather
// than corrupting kernel_rsp at runtime.
static_assert(__builtin_offsetof(PerCpu, kernel_rsp) == kPerCpuKernelRsp,
              "PerCpu.kernel_rsp offset must match kPerCpuKernelRsp (subsystems/linux/syscall_entry.S)");
static_assert(__builtin_offsetof(PerCpu, user_rsp_scratch) == kPerCpuUserRspScratch,
              "PerCpu.user_rsp_scratch offset must match kPerCpuUserRspScratch (subsystems/linux/syscall_entry.S)");
static_assert(kCtxswLockStackMax == 2, "B2-followup Step 3a requires a 2-deep ctxsw lock-pass stack");

/// Push a lock pointer + diagnostic IRQ-flags breadcrumb onto `pcpu`'s 2-deep
/// context-switch lock-pass stack (B2-followup Step 3a). Returns false if
/// `pcpu` or `lock` is null or the stack is already full (`depth >= 2`).
inline bool PerCpuPushCtxswLock(PerCpu* pcpu, void* lock, u64 flags)
{
    if (pcpu == nullptr || lock == nullptr || pcpu->ctxsw_lock_depth >= kCtxswLockStackMax)
    {
        return false;
    }
    const u32 idx = pcpu->ctxsw_lock_depth;
    pcpu->ctxsw_lock_stack[idx] = lock;
    pcpu->ctxsw_lock_flags_stack[idx] = flags;
    pcpu->ctxsw_lock_depth = idx + 1u;
    return true;
}

/// Pop the topmost lock pointer + diagnostic IRQ-flags breadcrumb (LIFO) from
/// `pcpu`'s 2-deep context-switch lock-pass stack. Returns false if `pcpu` is
/// null, the stack is empty, or `ctxsw_lock_depth` is out of bounds. Always
/// scrubs the popped slot so stale lock pointers cannot survive across switches.
inline bool PerCpuPopCtxswLock(PerCpu* pcpu, void** out_lock, u64* out_flags = nullptr)
{
    if (pcpu == nullptr || pcpu->ctxsw_lock_depth == 0 || pcpu->ctxsw_lock_depth > kCtxswLockStackMax)
    {
        if (out_lock != nullptr)
        {
            *out_lock = nullptr;
        }
        if (out_flags != nullptr)
        {
            *out_flags = 0;
        }
        return false;
    }
    const u32 idx = pcpu->ctxsw_lock_depth - 1u;
    if (out_lock != nullptr)
    {
        *out_lock = pcpu->ctxsw_lock_stack[idx];
    }
    if (out_flags != nullptr)
    {
        *out_flags = pcpu->ctxsw_lock_flags_stack[idx];
    }
    pcpu->ctxsw_lock_stack[idx] = nullptr;
    pcpu->ctxsw_lock_flags_stack[idx] = 0;
    pcpu->ctxsw_lock_depth = idx;
    return true;
}

/// Install the BSP's PerCpu struct and write its address to GSBASE.
/// Called once from kernel_main before SchedInit so that CurrentCpu()
/// is valid when the scheduler comes up. Also records the BSP's APIC
/// ID (read from the LAPIC register — LapicInit must have run).
void PerCpuInitBsp();

/// Return a pointer to the currently-executing CPU's PerCpu struct.
/// Reads GSBASE — constant-time, no locks. Safe from IRQ context.
PerCpu* CurrentCpu();

/// RAII pin of the executing CPU for a short per-CPU access.
///
/// `CurrentCpu()` (an RDMSR of GSBASE) and a later load or store through
/// the returned pointer are separate instructions. With IF=1 a timer IRQ
/// between them can preempt the task and a peer CPU can steal it, so the
/// access lands on the CPU the task USED to run on: another task's
/// `current_task`, `current_as`, `kernel_rsp` or counter. While a
/// `CurrentCpuPinned` is alive local IRQs are masked, the task cannot be
/// preempted, and `Get()` is the executing CPU for the whole scope. IF is
/// restored only if it was set, so an IF=0 caller never has IRQs enabled.
///
/// Context: kernel, any IRQ level. Keep the scope to a few loads/stores: no
/// blocking, no sleeping lock. A value read inside the scope stays correct
/// after it only if it travels with the task (its identity, its own
/// AddressSpace, its kernel-stack top), never "this CPU's" state.
/// Non-copyable, non-movable; the pointer means nothing on another CPU.
class CurrentCpuPinned
{
  public:
    CurrentCpuPinned() : m_restore_if(SaveFlagsAndMaskIrqs()), m_cpu(CurrentCpu()) {}
    ~CurrentCpuPinned()
    {
        if (m_restore_if)
        {
            asm volatile("sti" ::: "memory");
        }
    }

    CurrentCpuPinned(const CurrentCpuPinned&) = delete;
    CurrentCpuPinned& operator=(const CurrentCpuPinned&) = delete;
    CurrentCpuPinned(CurrentCpuPinned&&) = delete;
    CurrentCpuPinned& operator=(CurrentCpuPinned&&) = delete;

    PerCpu* Get() const { return m_cpu; }
    PerCpu* operator->() const { return m_cpu; }

  private:
    // pushfq + cli in one asm block; the "memory" clobber keeps the
    // compiler from hoisting the guarded per-CPU access above the cli.
    static bool SaveFlagsAndMaskIrqs()
    {
        u64 rflags = 0;
        asm volatile("pushfq\n\tpop %0\n\tcli" : "=r"(rflags) : : "memory");
        constexpr u64 kRflagsIf = 1ULL << 9;
        return (rflags & kRflagsIf) != 0;
    }

    bool m_restore_if;
    PerCpu* m_cpu;
};

/// Convenience wrapper. Returns `CurrentCpu()->cpu_id` if GSBASE is
/// set, or 0 (BSP) if it isn't. Used by very-early code (e.g. the
/// spinlock primitive during BSP bring-up, before PerCpuInitBsp has
/// run) so that lock-owner tracking still produces a meaningful value.
/// With IF=1 the id is a HINT (the CPU this task ran on at some instant
/// during the call): fine for logging and placement, never for indexing a
/// per-CPU slot that is then written. Such writers read it with IRQs off
/// (lockdep's CriticalSection, the soft-lockup tick) or use
/// CurrentCpuPinned.
u32 CurrentCpuIdOrBsp();

/// True iff `PerCpuInitBsp` has run. Subsystems that touch per-CPU
/// state from a path that may run before BSP install (early spinlock
/// acquires from frame-allocator init, NMI from the watchdog
/// pre-percpu) gate on this.
bool BspInstalled();

/// Pointer to the BSP's static PerCpu. Always non-null. Used by
/// the SMP enumerator so the panic dump path can iterate every
/// CPU's snapshot buffer (BSP at index 0, APs from arch/smp.cpp's
/// table). Reading PerCpu fields off this pointer from a CPU OTHER
/// than the BSP is fine — they're plain memory; the only caller
/// today (panic dump) is the panicking CPU and it accesses its own
/// fields via CurrentCpu(), peer fields via this enumerator.
PerCpu* BspPercpu();

/// Number of times CurrentCpu() recovered from a non-kernel GSBASE
/// on a NON-BSP CPU by resolving the real PerCpu via the LAPIC ID
/// (instead of the old, incorrect, "assume BSP" fallback). Zero on
/// a clean SMP boot; non-zero marks a swapgs / AP-GS-reestablishment
/// gap. Read from a kernel-GSBASE-safe context only (SmpStartAps).
u64 CurrentCpuGsbaseFallbackCount();

} // namespace duetos::cpu
