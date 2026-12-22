#include "security/fault_domain.h"

#include "arch/x86_64/serial.h"
#include "sched/sched.h"
#include "log/klog.h"
#include "core/panic.h"
#include "util/string.h"

namespace duetos::core
{

namespace
{

constinit FaultDomain g_domains[kMaxFaultDomains] = {};
constinit u32 g_domain_count = 0;

struct DependencyEdge
{
    FaultDomainId parent;
    FaultDomainId dependent;
    bool used;
};
constinit DependencyEdge g_deps[kMaxFaultDomainDeps] = {};
constinit u32 g_dep_count = 0;
constinit u64 g_throttle_count = 0;

// Rate-throttle decision. A domain that has restarted
// `kRestartHistoryDepth` times within `kRestartThrottleWindowTicks`
// is flapping; the supervisor refuses the next restart and parks
// the domain in `Stopped` so an operator can intervene.
//
// "Fullness" is keyed on the lifetime restart counter so a fresh
// domain that hasn't restarted enough times to fill the ring
// can't accidentally trip the throttle on a zero-valued slot
// (relevant during early boot before SchedNowTicks() advances).
ModuleState LoadStateAtomic(const FaultDomain& d)
{
    ModuleState s = ModuleState::Stopped;
    __atomic_load(&d.state, &s, __ATOMIC_ACQUIRE);
    return s;
}

bool LoadAliveAtomic(const FaultDomain& d)
{
    return __atomic_load_n(&d.alive, __ATOMIC_ACQUIRE);
}

u32 LoadRestartCountAtomic(const FaultDomain& d)
{
    return __atomic_load_n(&d.restart_count.value, __ATOMIC_ACQUIRE);
}

void BeginStatusPublish(FaultDomain& d)
{
    const u32 seq = __atomic_load_n(&d.status_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&d.status_seq, seq + 1u, __ATOMIC_RELEASE);
    // Prevent subsequent relaxed payload stores from hoisting ahead of the
    // odd-sequence publication under C++11 memory ordering.
    __atomic_thread_fence(__ATOMIC_RELEASE);
}

void EndStatusPublish(FaultDomain& d)
{
    const u32 seq = __atomic_load_n(&d.status_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&d.status_seq, seq + 1u, __ATOMIC_RELEASE);
}

void PublishStateAndAliveLocked(FaultDomain& d, bool alive, ModuleState state)
{
    BeginStatusPublish(d);
    __atomic_store_n(&d.alive, alive, __ATOMIC_RELAXED);
    __atomic_store(&d.state, &state, __ATOMIC_RELAXED);
    EndStatusPublish(d);
}

bool RestartTooFast(const FaultDomain& d, u64 now_ticks)
{
    if (LoadRestartCountAtomic(d) < kRestartHistoryDepth)
        return false;
    u64 oldest = d.restart_history[0];
    for (u32 i = 1; i < kRestartHistoryDepth; ++i)
    {
        if (d.restart_history[i] < oldest)
            oldest = d.restart_history[i];
    }
    return (now_ticks - oldest) < kRestartThrottleWindowTicks;
}

void RecordRestartTimestamp(FaultDomain& d, u64 now_ticks)
{
    d.restart_history[d.restart_history_next % kRestartHistoryDepth] = now_ticks;
    d.restart_history_next = (d.restart_history_next + 1) % kRestartHistoryDepth;
}

void CascadeDependents(FaultDomainId parent)
{
    // O(n) over a bounded table (kMaxFaultDomainDeps = 64). One
    // level deep — `MarkRestart` is idempotent, so a dependent
    // that is itself a parent will, when its own restart runs,
    // cascade to its children on the same heartbeat tick.
    for (u32 i = 0; i < kMaxFaultDomainDeps; ++i)
    {
        if (!g_deps[i].used)
            continue;
        if (g_deps[i].parent != parent)
            continue;
        FaultDomainMarkRestart(g_deps[i].dependent);
    }
}

} // namespace

FaultDomainId FaultDomainRegister(const char* name, Result<void> (*init)(), Result<void> (*teardown)())
{
    if (name == nullptr || init == nullptr || teardown == nullptr)
        return kFaultDomainInvalid;
    const u32 cur_count = __atomic_load_n(&g_domain_count, __ATOMIC_ACQUIRE);
    if (cur_count >= kMaxFaultDomains)
    {
        arch::SerialWrite("[fault-domain] registry full; refused name=");
        arch::SerialWrite(name);
        arch::SerialWrite("\n");
        return kFaultDomainInvalid;
    }
    const FaultDomainId id = cur_count;
    FaultDomain& d = g_domains[id];
    d.name = name;
    d.init = init;
    d.teardown = teardown;
    d.restart_count = 0;
    d.last_restart_ticks = 0;
    d.alive = true; // assume the subsystem's own Init ran already
    d.restart_pending = false;
    d.state = ModuleState::Running;
    d.restart_history_next = 0;
    d.restart_throttle_count = 0;
    d.restarting = 0;
    d.status_seq = 0;
    __atomic_store_n(&g_domain_count, cur_count + 1u, __ATOMIC_RELEASE);
    if (core::SerialTraceEnabled())
    {
        arch::SerialWrite("[fault-domain] register id=");
        arch::SerialWriteHex(id);
        arch::SerialWrite(" name=");
        arch::SerialWrite(name);
        arch::SerialWrite("\n");
    }
    return id;
}

u32 FaultDomainCount()
{
    return __atomic_load_n(&g_domain_count, __ATOMIC_ACQUIRE);
}

const FaultDomain* FaultDomainGet(FaultDomainId id)
{
    const u32 count = FaultDomainCount();
    if (id >= count)
        return nullptr;
    // `g_domain_count` is monotonic-up via FaultDomainRegister, which
    // refuses past kMaxFaultDomains. A wild store to either counter
    // would make this load index past g_domains[]. Pin the table-
    // bound invariant once at every getter (instead of every site
    // that walks `g_domains` afterwards) — Get is the gate.
    KASSERT_WITH_VALUE(count <= kMaxFaultDomains, "security/fault_domain", "domain_count exceeds table cap",
                       static_cast<u64>(count));
    return &g_domains[id];
}

FaultDomain* FaultDomainGetMutable(FaultDomainId id)
{
    const u32 count = FaultDomainCount();
    if (id >= count)
        return nullptr;
    KASSERT_WITH_VALUE(count <= kMaxFaultDomains, "security/fault_domain", "domain_count exceeds table cap",
                       static_cast<u64>(count));
    return &g_domains[id];
}

FaultDomainId FaultDomainFind(const char* name)
{
    const u32 count = FaultDomainCount();
    for (u32 i = 0; i < count; ++i)
    {
        if (StrEqual(g_domains[i].name, name))
            return i;
    }
    return kFaultDomainInvalid;
}

bool FaultDomainTryBeginTransition(FaultDomainId id)
{
    if (id >= FaultDomainCount())
        return false;
    u32 expected = 0u;
    return __atomic_compare_exchange_n(&g_domains[id].restarting, &expected, 1u, /*weak=*/false, __ATOMIC_ACQ_REL,
                                       __ATOMIC_ACQUIRE);
}

void FaultDomainEndTransition(FaultDomainId id)
{
    if (id >= FaultDomainCount())
        return;
    __atomic_store_n(&g_domains[id].restarting, 0u, __ATOMIC_RELEASE);
}

void FaultDomainPublishLifecycleState(FaultDomainId id, bool alive, ModuleState state)
{
    if (id >= FaultDomainCount())
        return;
    PublishStateAndAliveLocked(g_domains[id], alive, state);
}

bool FaultDomainReadStatus(FaultDomainId id, FaultDomainStatusSnapshot* out)
{
    if (out == nullptr || id >= FaultDomainCount())
        return false;
    const FaultDomain& d = g_domains[id];
    for (u32 attempt = 0u; attempt < 64u; ++attempt)
    {
        const u32 seq0 = __atomic_load_n(&d.status_seq, __ATOMIC_ACQUIRE);
        if ((seq0 & 1u) != 0u)
            continue;
        FaultDomainStatusSnapshot snap{};
        snap.name = d.name;
        __atomic_load(&d.state, &snap.state, __ATOMIC_RELAXED);
        snap.alive = __atomic_load_n(&d.alive, __ATOMIC_RELAXED);
        snap.restart_count = __atomic_load_n(&d.restart_count.value, __ATOMIC_RELAXED);
        snap.restart_throttle_count = __atomic_load_n(&d.restart_throttle_count, __ATOMIC_RELAXED);
        snap.last_restart_ticks = __atomic_load_n(&d.last_restart_ticks, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        const u32 seq1 = __atomic_load_n(&d.status_seq, __ATOMIC_ACQUIRE);
        if (seq0 == seq1)
        {
            // Sample trap-set / CAS flags independently outside the seqlock bracket.
            snap.restart_pending = __atomic_load_n(&d.restart_pending, __ATOMIC_ACQUIRE);
            snap.restarting = __atomic_load_n(&d.restarting, __ATOMIC_ACQUIRE) != 0u;
            *out = snap;
            return true;
        }
    }
    // Bounded retries exhausted while a writer held an odd sequence or kept
    // mutating: fail closed instead of returning an unvalidated torn snapshot.
    return false;
}

namespace
{

struct TransitionGuard
{
    FaultDomainId id;
    ~TransitionGuard() { FaultDomainEndTransition(id); }
};

Result<void> FaultDomainRestartLocked(FaultDomainId id, bool restore_pending_on_busy, ModuleState restore_state_on_busy)
{
    FaultDomain& d = g_domains[id];
    const u32 prev_count = LoadRestartCountAtomic(d);
    arch::SerialWrite("[fault-domain] restart begin name=");
    arch::SerialWrite(d.name);
    arch::SerialWrite(" prev_count=");
    arch::SerialWriteHex(prev_count);
    arch::SerialWrite("\n");

    const bool prev_alive = LoadAliveAtomic(d);
    const ModuleState cur_state = LoadStateAtomic(d);

    // Teardown phase — subsystem is considered dead while tearing down,
    // except when teardown explicitly refuses with ErrorCode::Busy before
    // modifying hardware (in which case prior alive/pre-tick state and any
    // consumed restart_pending mark are preserved).
    PublishStateAndAliveLocked(d, /*alive=*/false, cur_state);
    const auto td = d.teardown();
    if (!td)
    {
        if (td.error() == ErrorCode::Busy)
        {
            PublishStateAndAliveLocked(d, prev_alive, restore_state_on_busy);
            if (restore_pending_on_busy)
                __atomic_store_n(&d.restart_pending, true, __ATOMIC_RELEASE);
            arch::SerialWrite("[fault-domain] teardown busy name=");
            arch::SerialWrite(d.name);
            arch::SerialWrite(" (prior state preserved)\n");
            return Err{td.error()};
        }
        // Teardown failure leaves the domain in `Stopped`: the
        // subsystem will not be live again until a successful
        // restart pairs a teardown + init. The shell's
        // `module status` will reflect this.
        PublishStateAndAliveLocked(d, /*alive=*/false, ModuleState::Stopped);
        arch::SerialWrite("[fault-domain] teardown failed name=");
        arch::SerialWrite(d.name);
        arch::SerialWrite(" err=");
        arch::SerialWrite(ErrorCodeName(td.error()));
        arch::SerialWrite("\n");
        return Err{td.error()};
    }

    // Init phase — brings the subsystem back to a live state.
    const auto in = d.init();
    if (!in)
    {
        // Teardown already succeeded, so hardware is stopped (`alive=false`,
        // `Stopped`). If init failed with retryable `ErrorCode::Busy` after we
        // consumed a pending restart, re-arm `restart_pending` so the watchdog
        // retries on the next beat instead of silently dropping recovery.
        PublishStateAndAliveLocked(d, /*alive=*/false, ModuleState::Stopped);
        if (in.error() == ErrorCode::Busy && restore_pending_on_busy)
            __atomic_store_n(&d.restart_pending, true, __ATOMIC_RELEASE);
        arch::SerialWrite("[fault-domain] init failed name=");
        arch::SerialWrite(d.name);
        arch::SerialWrite(" err=");
        arch::SerialWrite(ErrorCodeName(in.error()));
        arch::SerialWrite("\n");
        return Err{in.error()};
    }

    // Do NOT clear d.restart_pending here: pending work was consumed atomically
    // at restart entry so a new trap arriving during teardown/init survives
    // for the next FaultDomainTick beat.
    const u64 now_ticks = sched::SchedNowTicks();
    const u32 next_count = util::SatAdd<u32>(prev_count, 1u);
    ModuleState running = ModuleState::Running;
    BeginStatusPublish(d);
    __atomic_store_n(&d.alive, true, __ATOMIC_RELAXED);
    __atomic_store(&d.state, &running, __ATOMIC_RELAXED);
    __atomic_store_n(&d.restart_count.value, next_count, __ATOMIC_RELAXED);
    __atomic_store_n(&d.last_restart_ticks, now_ticks, __ATOMIC_RELAXED);
    EndStatusPublish(d);
    RecordRestartTimestamp(d, now_ticks);
    arch::SerialWrite("[fault-domain] restart ok name=");
    arch::SerialWrite(d.name);
    arch::SerialWrite(" count=");
    arch::SerialWriteHex(next_count);
    arch::SerialWrite("\n");

    // Cascade — propagate the restart to every registered
    // dependent. Off the synchronous path: we mark, the watchdog
    // drains on the next beat. A dependent that is itself a
    // parent will cascade further when its own restart fires.
    CascadeDependents(id);
    return {};
}

} // namespace

Result<void> FaultDomainRestartWithStates(FaultDomainId id, ModuleState* before_out, ModuleState* after_out,
                                          bool* transition_ran_out)
{
    if (transition_ran_out != nullptr)
        *transition_ran_out = false;
    if (id >= FaultDomainCount())
        return Err{ErrorCode::NotFound};
    // Serialize concurrent lifecycle transitions for the same domain.
    if (!FaultDomainTryBeginTransition(id))
        return Err{ErrorCode::Busy};
    TransitionGuard guard{id};
    if (transition_ran_out != nullptr)
        *transition_ran_out = true;
    const ModuleState before = LoadStateAtomic(g_domains[id]);
    const bool was_pending = __atomic_exchange_n(&g_domains[id].restart_pending, false, __ATOMIC_ACQ_REL);
    const Result<void> r = FaultDomainRestartLocked(id, was_pending, before);
    const ModuleState after = LoadStateAtomic(g_domains[id]);
    if (before_out != nullptr)
        *before_out = before;
    if (after_out != nullptr)
        *after_out = after;
    return r;
}

Result<void> FaultDomainRestart(FaultDomainId id)
{
    return FaultDomainRestartWithStates(id, nullptr, nullptr, nullptr);
}

bool FaultDomainIsRestarting(const char* name)
{
    const FaultDomainId id = FaultDomainFind(name);
    if (id == kFaultDomainInvalid)
        return false;
    return __atomic_load_n(&g_domains[id].restarting, __ATOMIC_ACQUIRE) != 0u;
}

void FaultDomainMarkRestart(FaultDomainId id)
{
    if (id >= FaultDomainCount())
        return;
    // One atomic release store — explicitly NOT taking a lock or logging
    // here. Trap-handler context only allows the cheapest possible
    // bookkeeping; the watchdog drains this from a sane process context.
    __atomic_store_n(&g_domains[id].restart_pending, true, __ATOMIC_RELEASE);
}

bool FaultDomainAddDependency(FaultDomainId parent, FaultDomainId dependent)
{
    if (parent >= g_domain_count || dependent >= g_domain_count)
    {
        // OOB domain id — caller's bug. Route through klog so a
        // regression in subsystem-registration ordering (depending
        // on a domain that doesn't exist yet) surfaces with the
        // offending ids pinned, instead of returning false silently
        // and breaking restart-cascade behaviour.
        KLOG_ONCE_WARN_V("security/fault-domain", "AddDependency: parent or dependent id out of range",
                         static_cast<u64>(parent) << 16 | dependent);
        return false;
    }
    if (parent == dependent)
    {
        KLOG_ONCE_WARN_V("security/fault-domain", "AddDependency: self-dependency rejected", parent);
        return false;
    }
    if (g_dep_count >= kMaxFaultDomainDeps)
    {
        // Dependency table saturated. Route through klog so the
        // table-full condition lands in dmesg + panic dump replay;
        // the existing serial dump kept rich context (parent +
        // dependent names) but bypassed the ring buffer.
        KLOG_ONCE_WARN_V("security/fault-domain", "dependency table full — refused (cap)", kMaxFaultDomainDeps);
        arch::SerialWrite("[fault-domain] dep table full — refused parent=");
        arch::SerialWrite(g_domains[parent].name);
        arch::SerialWrite(" dependent=");
        arch::SerialWrite(g_domains[dependent].name);
        arch::SerialWrite("\n");
        return false;
    }
    g_deps[g_dep_count] = {parent, dependent, true};
    ++g_dep_count;
    arch::SerialWrite("[fault-domain] dep parent=");
    arch::SerialWrite(g_domains[parent].name);
    arch::SerialWrite(" -> dependent=");
    arch::SerialWrite(g_domains[dependent].name);
    arch::SerialWrite("\n");
    return true;
}

u32 FaultDomainDependencyCount()
{
    return g_dep_count;
}

u64 FaultDomainThrottleCount()
{
    return __atomic_load_n(&g_throttle_count, __ATOMIC_ACQUIRE);
}

void FaultDomainTick()
{
    // Linear scan; the registry is bounded at kMaxFaultDomains.
    // The common-case cost is one branch per domain, so the
    // beat-rate cost is negligible. We only emit a log line when
    // something actually fires.
    const u64 now = sched::SchedNowTicks();
    const u32 count = FaultDomainCount();
    for (u32 i = 0; i < count; ++i)
    {
        if (!__atomic_load_n(&g_domains[i].restart_pending, __ATOMIC_ACQUIRE))
            continue;
        // Acquire the domain's lifecycle transition guard BEFORE mutating
        // `state` or consuming `restart_pending`: if a manual restart /
        // start / stop is already running, leave pending work untouched for
        // the next beat instead of racing or dropping it.
        if (!FaultDomainTryBeginTransition(i))
            continue;
        TransitionGuard guard{i};
        if (!__atomic_exchange_n(&g_domains[i].restart_pending, false, __ATOMIC_ACQ_REL))
            continue;
        const ModuleState pre_tick_state = LoadStateAtomic(g_domains[i]);
        // Project the trap-set bool onto the operator-visible state field.
        PublishStateAndAliveLocked(g_domains[i], LoadAliveAtomic(g_domains[i]), ModuleState::Crashed);
        // Rate-throttle gate: if this domain has restarted too
        // often inside the rolling window, refuse the restart
        // and park the domain in `Stopped`. An operator must
        // explicitly `module start` it once they've decided the
        // underlying fault is fixed. This is the supervisor
        // escalation rule a buggy driver can never demote.
        if (RestartTooFast(g_domains[i], now))
        {
            ModuleState stopped = ModuleState::Stopped;
            const u32 next_throttle = __atomic_load_n(&g_domains[i].restart_throttle_count, __ATOMIC_RELAXED) + 1u;
            BeginStatusPublish(g_domains[i]);
            __atomic_store_n(&g_domains[i].alive, false, __ATOMIC_RELAXED);
            __atomic_store(&g_domains[i].state, &stopped, __ATOMIC_RELAXED);
            __atomic_store_n(&g_domains[i].restart_throttle_count, next_throttle, __ATOMIC_RELAXED);
            EndStatusPublish(g_domains[i]);
            __atomic_fetch_add(&g_throttle_count, 1u, __ATOMIC_RELEASE);
            arch::SerialWrite("[fault-domain-tick] THROTTLED name=");
            arch::SerialWrite(g_domains[i].name);
            arch::SerialWrite(" — too many restarts; parked in Stopped\n");
            continue;
        }
        arch::SerialWrite("[fault-domain-tick] draining pending restart name=");
        arch::SerialWrite(g_domains[i].name);
        arch::SerialWrite("\n");
        const auto r = FaultDomainRestartLocked(i, /*restore_pending_on_busy=*/true, pre_tick_state);
        if (!r)
        {
            arch::SerialWrite("[fault-domain-tick] restart FAILED name=");
            arch::SerialWrite(g_domains[i].name);
            arch::SerialWrite(" err=");
            arch::SerialWrite(ErrorCodeName(r.error()));
            arch::SerialWrite("\n");
        }
    }
}

// ----------------------------------------------------------------
// Self-test: register a toy domain with counters, restart it, and
// verify the bookkeeping.
// ----------------------------------------------------------------

namespace
{

constinit u32 g_selftest_init_calls = 0;
constinit u32 g_selftest_teardown_calls = 0;
constinit u32 g_selftest_throttle_init_calls = 0;
constinit u32 g_selftest_throttle_teardown_calls = 0;
constinit u32 g_selftest_cascade_a_init_calls = 0;
constinit u32 g_selftest_cascade_a_teardown_calls = 0;
constinit u32 g_selftest_cascade_b_init_calls = 0;
constinit u32 g_selftest_cascade_b_teardown_calls = 0;

Result<void> SelfTestInit()
{
    ++g_selftest_init_calls;
    return {};
}

Result<void> SelfTestTeardown()
{
    ++g_selftest_teardown_calls;
    return {};
}

Result<void> SelfTestThrottleInit()
{
    ++g_selftest_throttle_init_calls;
    return {};
}
Result<void> SelfTestThrottleTeardown()
{
    ++g_selftest_throttle_teardown_calls;
    return {};
}
Result<void> SelfTestCascadeAInit()
{
    ++g_selftest_cascade_a_init_calls;
    return {};
}
Result<void> SelfTestCascadeATeardown()
{
    ++g_selftest_cascade_a_teardown_calls;
    return {};
}
Result<void> SelfTestCascadeBInit()
{
    ++g_selftest_cascade_b_init_calls;
    return {};
}
Result<void> SelfTestCascadeBTeardown()
{
    ++g_selftest_cascade_b_teardown_calls;
    return {};
}

void Expect(bool cond, const char* what)
{
    if (cond)
        return;
    arch::SerialWrite("[fault-domain-selftest] FAIL ");
    arch::SerialWrite(what);
    arch::SerialWrite("\n");
    PanicWithValue("core/fault-domain", "self-test mismatch", 0);
}

} // namespace

void FaultDomainSelfTest()
{
    KLOG_TRACE_SCOPE("core/fault-domain", "SelfTest");

    g_selftest_init_calls = 0;
    g_selftest_teardown_calls = 0;
    const FaultDomainId id = FaultDomainRegister("selftest.synth", SelfTestInit, SelfTestTeardown);
    Expect(id != kFaultDomainInvalid, "register returns valid id");

    // First restart: teardown = 1, init = 1.
    const auto r1 = FaultDomainRestart(id);
    Expect(bool(r1), "first restart ok");
    Expect(g_selftest_teardown_calls == 1, "teardown count after r1");
    Expect(g_selftest_init_calls == 1, "init count after r1");

    // Second restart: teardown = 2, init = 2; count on the domain = 2.
    const auto r2 = FaultDomainRestart(id);
    Expect(bool(r2), "second restart ok");
    Expect(g_selftest_teardown_calls == 2, "teardown count after r2");
    Expect(g_selftest_init_calls == 2, "init count after r2");
    Expect(FaultDomainGet(id)->restart_count == 2, "domain.restart_count == 2");

    // Lookup by name round-trips.
    Expect(FaultDomainFind("selftest.synth") == id, "find by name round-trip");
    Expect(FaultDomainFind("nonexistent") == kFaultDomainInvalid, "missing name -> invalid");

    // Mark + Tick path: simulate a trap-handler MarkRestart, then
    // verify the watchdog drains it and bumps the counter.
    FaultDomainMarkRestart(id);
    Expect(FaultDomainGet(id)->restart_pending, "mark sets pending");
    FaultDomainTick();
    Expect(!FaultDomainGet(id)->restart_pending, "tick clears pending");
    Expect(FaultDomainGet(id)->restart_count == 3, "domain.restart_count == 3 after tick");
    Expect(g_selftest_teardown_calls == 3, "teardown count after tick");
    Expect(g_selftest_init_calls == 3, "init count after tick");

    // Tick with no pending flags is a no-op.
    FaultDomainTick();
    Expect(FaultDomainGet(id)->restart_count == 3, "second tick is no-op");

    // Out-of-range MarkRestart is silently ignored (trap-handler
    // contract: never panic from inside the handler).
    FaultDomainMarkRestart(kFaultDomainInvalid);

    // ---- Cross-domain dependency cascade ---------------------
    // Register A and B; A->B; restart A; verify B was cascaded.
    g_selftest_cascade_a_init_calls = 0;
    g_selftest_cascade_a_teardown_calls = 0;
    g_selftest_cascade_b_init_calls = 0;
    g_selftest_cascade_b_teardown_calls = 0;
    const FaultDomainId idA = FaultDomainRegister("selftest.cascade.A", SelfTestCascadeAInit, SelfTestCascadeATeardown);
    const FaultDomainId idB = FaultDomainRegister("selftest.cascade.B", SelfTestCascadeBInit, SelfTestCascadeBTeardown);
    Expect(idA != kFaultDomainInvalid && idB != kFaultDomainInvalid, "cascade domains registered");
    Expect(FaultDomainAddDependency(idA, idB), "add dep A->B");
    Expect(!FaultDomainAddDependency(idA, idA), "self-dep refused");
    Expect(FaultDomainDependencyCount() == 1, "one dependency edge");
    const auto rA = FaultDomainRestart(idA);
    Expect(bool(rA), "restart A");
    // Restart A cascaded MarkRestart(B); the next Tick drains.
    Expect(FaultDomainGet(idB)->restart_pending, "B marked by cascade");
    FaultDomainTick();
    Expect(g_selftest_cascade_b_init_calls >= 1, "B cascaded restart ran init");
    Expect(g_selftest_cascade_b_teardown_calls >= 1, "B cascaded restart ran teardown");

    // ---- Restart-rate throttle -------------------------------
    // Push N successful restarts in a tight loop (all in the
    // same scheduler tick); the (N+1)th MarkRestart+Tick should
    // hit the throttle and park the domain in Stopped.
    g_selftest_throttle_init_calls = 0;
    g_selftest_throttle_teardown_calls = 0;
    const FaultDomainId idT = FaultDomainRegister("selftest.throttle", SelfTestThrottleInit, SelfTestThrottleTeardown);
    Expect(idT != kFaultDomainInvalid, "throttle domain registered");
    for (u32 i = 0; i < kRestartHistoryDepth; ++i)
    {
        const auto r = FaultDomainRestart(idT);
        Expect(bool(r), "throttle test pre-fill restart");
    }
    const u32 throttle_before = FaultDomainGet(idT)->restart_throttle_count;
    const u64 global_before = FaultDomainThrottleCount();
    FaultDomainMarkRestart(idT);
    FaultDomainTick();
    Expect(FaultDomainGet(idT)->restart_throttle_count == throttle_before + 1, "throttle counted on domain");
    Expect(FaultDomainThrottleCount() == global_before + 1, "throttle counted globally");
    Expect(FaultDomainGet(idT)->state == ModuleState::Stopped, "throttled domain parked Stopped");
    Expect(!FaultDomainGet(idT)->alive, "throttled domain marked not-alive");

    arch::SerialWrite("[fault-domain-selftest] PASS (");
    arch::SerialWriteHex(g_domain_count);
    arch::SerialWrite(" domains; restart + tick + cascade + throttle verified)\n");
}

} // namespace duetos::core
