#include "arch/aarch64/hw/sched.h"

#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/fpsimd.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/hw_pure.h"
#include "arch/aarch64/hw/kheap.h"
#include "arch/aarch64/hw/kstack.h"
#include "arch/aarch64/hw/timer.h"
#include "arch/aarch64/hw/user.h"
#include "arch/arch_serial.h"
#include "core/panic.h"
#include "mm/frame_allocator.h"

/*
 * DuetOS - AArch64 preemptive kernel-thread scheduler (see sched.h).
 */

extern "C"
{
    // kernel/arch/aarch64/context_switch.S
    void AArch64ContextSwitch(duetos::arch::aarch64::hw::ThreadContext* save,
                              duetos::arch::aarch64::hw::ThreadContext* load);
    // hw/sched_entry.S
    void Aarch64ThreadTrampoline();
    // Called from sched_entry.S.
    void SchedFinishSwitchC();
    void SchedThreadIrqsOnC();
    [[noreturn]] void SchedThreadReturnedC();

    extern char __boot_stack_bottom[];
}

namespace duetos::arch::aarch64::hw
{

// Serializes Thread::join_waiter publication, kDead transition, Wake(waiter),
// and FreeThread so a join waiter returning early from Block() cannot observe
// kDead and be freed before SchedFinishSwitchC finishes hw::Wake(waiter).
// Lock order: g_join_lock -> rq_lock (never the reverse; IRQs are masked while
// held so SchedIrqExit cannot re-enter SchedFinishSwitchC on the same CPU).
IrqSpinLock g_join_lock{};

namespace
{

constexpr u64 kStackCanary = 0x5AFE57AC4B1D5EEDULL;
static_assert(kSchedStackBytes == kKstackBytes, "thread stacks are the guarded kstack slots");

u32 g_next_id = 1;
u64 g_kernel_ttbr0 = 0; // TTBR0_EL1 for threads without an EL0 address space
SchedStats g_stats{};
void (*g_kick)(u32) = nullptr;

void StatAdd(u64* field, u64 n = 1)
{
    __atomic_fetch_add(field, n, __ATOMIC_RELAXED);
}

void Enqueue(CpuLocal* c, Thread* t)
{
    t->next = nullptr;
    if (c->rq_tail != nullptr)
    {
        c->rq_tail->next = t;
    }
    else
    {
        c->rq_head = t;
    }
    c->rq_tail = t;
    __atomic_store_n(&c->rq_len, c->rq_len + 1, __ATOMIC_RELAXED);
}

Thread* Dequeue(CpuLocal* c)
{
    Thread* t = c->rq_head;
    if (t == nullptr)
    {
        return nullptr;
    }
    c->rq_head = t->next;
    if (c->rq_head == nullptr)
    {
        c->rq_tail = nullptr;
    }
    t->next = nullptr;
    __atomic_store_n(&c->rq_len, c->rq_len - 1, __ATOMIC_RELAXED);
    return t;
}

void CheckCanary(const Thread* t)
{
    if (t->stack_base != 0 && !t->stack_overflowed &&
        *reinterpret_cast<const volatile u64*>(t->stack_base) != kStackCanary)
    {
        ConsoleWrite("[sched] stack overflow in thread ");
        ConsoleWrite(t->name);
        ConsoleWrite("\n");
        core::PanicWithValue("sched/aarch64", "kernel stack canary clobbered (thread id)", t->id);
    }
}

void FreeThread(Thread* t)
{
    // Wait out any in-flight SchedFinishSwitchC wake of a join_waiter before
    // returning this Thread struct to the heap.
    const u64 jdaif = g_join_lock.LockIrqSave();
    g_join_lock.UnlockIrqRestore(jdaif);
    if (t->owns_stack && t->kstack_slot != ~0u)
    {
        KstackFree(t->kstack_slot);
    }
    FpRelease(t);
    HeapFree(t);
}

void Kick(CpuLocal* target)
{
    if (target == ThisCpu())
    {
        target->need_resched = true;
    }
    else if (g_kick != nullptr)
    {
        g_kick(target->index);
    }
}

// Precondition: IRQs masked, c->rq_lock held, c == ThisCpu(). The current
// thread's state says what happens to it (kRunning: requeue; anything
// else: it is parked by the caller). On return the lock is released and
// the caller is running again.
void SwitchFromLocked(CpuLocal* c, bool involuntary)
{
    Thread* prev = c->current;
    if (prev->state == ThreadState::kRunning && prev != c->idle)
    {
        prev->state = ThreadState::kReady;
        Enqueue(c, prev);
    }
    Thread* next = Dequeue(c);
    if (next == nullptr)
    {
        next = c->idle;
    }
    c->need_resched = false;
    c->slice_left = kSchedSliceTicks;
    if (next == prev)
    {
        prev->state = ThreadState::kRunning;
        c->rq_lock.UnlockNoIrq();
        return;
    }
    if (prev == c->idle && prev->state == ThreadState::kRunning)
    {
        prev->state = ThreadState::kReady;
    }
    CheckCanary(prev);
    if (involuntary && prev->state == ThreadState::kReady && prev != c->idle)
    {
        ++c->preemptions;
        ++prev->preempted;
        StatAdd(&g_stats.preemptions);
    }
    FpSwitchOut(c, prev, prev->state == ThreadState::kExiting);
    ++c->switches;
    StatAdd(&g_stats.switches);
    ++next->runs;
    next->state = ThreadState::kRunning;
    c->current = next;
    c->switch_prev = prev;
    // EL0 threads: root | ASID, revalidated per switch-in (ASID generations).
    const u64 ttbr0 = (next->proc != nullptr) ? UserSwitchTtbr0(next->proc, c->index) : next->ttbr0;
    if (ttbr0 != 0 && ttbr0 != DUETOS_A64_READ_SYSREG(ttbr0_el1))
    {
        DUETOS_A64_WRITE_SYSREG(ttbr0_el1, ttbr0);
        Isb();
    }
    AArch64ContextSwitch(&prev->ctx, &next->ctx);
    SchedFinishSwitchC();
}

// Lock `t`'s home CPU and return it; re-checks after the acquire that the
// thread was not re-homed by a stealer meanwhile.
CpuLocal* LockHome(Thread* t, u64* daif)
{
    for (;;)
    {
        const u32 cpu = __atomic_load_n(&t->cpu, __ATOMIC_ACQUIRE);
        CpuLocal* c = CpuByIndex(cpu);
        *daif = c->rq_lock.LockIrqSave();
        if (__atomic_load_n(&t->cpu, __ATOMIC_RELAXED) == cpu)
        {
            return c;
        }
        c->rq_lock.UnlockIrqRestore(*daif);
    }
}

// Idle-time work stealing (IRQs masked, no rq_lock held). Takes the first
// migratable thread from a CPU that has queued work it cannot run now.
// One rq_lock at a time: the victim's, then (after release) our own.
bool TrySteal(CpuLocal* self)
{
    const u32 n = CpuCountConfigured();
    for (u32 k = 1; k < n; ++k)
    {
        CpuLocal* v = CpuByIndex((self->index + k) % n);
        if (v == nullptr || __atomic_load_n(&v->online, __ATOMIC_ACQUIRE) == 0 ||
            __atomic_load_n(&v->rq_len, __ATOMIC_RELAXED) == 0)
        {
            continue;
        }
        v->rq_lock.LockNoIrq();
        Thread* t = nullptr;
        if (v->rq_len >= 2 || (v->rq_len == 1 && v->current != v->idle))
        {
            Thread* prev = nullptr;
            t = v->rq_head;
            while (t != nullptr && !t->migratable)
            {
                prev = t;
                t = t->next;
            }
            if (t != nullptr)
            {
                if (prev != nullptr)
                {
                    prev->next = t->next;
                }
                else
                {
                    v->rq_head = t->next;
                }
                if (v->rq_tail == t)
                {
                    v->rq_tail = prev;
                }
                t->next = nullptr;
                __atomic_store_n(&v->rq_len, v->rq_len - 1, __ATOMIC_RELAXED);
                __atomic_store_n(&t->cpu, static_cast<u8>(self->index), __ATOMIC_RELEASE);
                ++t->migrations;
            }
        }
        v->rq_lock.UnlockNoIrq();
        if (t != nullptr)
        {
            self->rq_lock.LockNoIrq();
            Enqueue(self, t);
            self->rq_lock.UnlockNoIrq();
            StatAdd(&g_stats.migrations);
            return true;
        }
    }
    return false;
}

[[noreturn]] void IdleLoop()
{
    for (;;)
    {
        (void)IrqSaveDisable();
        CpuLocal* c = ThisCpu();
        if (__atomic_load_n(&c->rq_len, __ATOMIC_RELAXED) == 0 && !c->need_resched)
        {
            (void)TrySteal(c);
        }
        if (__atomic_load_n(&c->rq_len, __ATOMIC_RELAXED) != 0 || c->need_resched)
        {
            c->rq_lock.LockNoIrq();
            SwitchFromLocked(c, false);
        }
        else
        {
            // WFI with IRQs masked still wakes on a pending IRQ; it is taken
            // as soon as the mask drops below.
            WfiMasked();
        }
        IrqEnable();
    }
}

void IdleEntry(void* /*arg*/)
{
    IdleLoop();
}

Thread* NewThreadStruct(const char* name, u32 cpu)
{
    auto* t = static_cast<Thread*>(HeapAlloc(sizeof(Thread)));
    if (t == nullptr)
    {
        return nullptr;
    }
    *t = Thread{};
    t->id = __atomic_fetch_add(&g_next_id, 1u, __ATOMIC_RELAXED);
    t->name = name;
    t->cpu = static_cast<u8>(cpu);
    return t;
}

// Adopt the running context as a thread on this CPU (state kRunning).
Thread* AdoptCurrent(const char* name, u64 stack_base)
{
    CpuLocal* c = ThisCpu();
    Thread* t = NewThreadStruct(name, c->index);
    if (t == nullptr)
    {
        core::Panic("sched/aarch64", "cannot allocate the boot thread");
    }
    t->owns_stack = false;
    t->detached = true;
    t->stack_base = stack_base;
    *reinterpret_cast<volatile u64*>(stack_base) = kStackCanary;
    t->state = ThreadState::kRunning;
    t->runs = 1;
    t->ttbr0 = DUETOS_A64_READ_SYSREG(ttbr0_el1);
    return t;
}

// ---- self-test workers -------------------------------------------------

struct TestShared
{
    u64 spin_counter_ticks; // CNTVCT span each spinner burns
    u32 spinners_done;
    u32 sleepers_done;
    u32 yielders_done;
    u32 pinned_violations;
    u32 ran_on[kMaxCpus];
    u64 sleep_min_ticks;
    Thread* ping;
    Thread* pong;
    u32 token; // 1: pong's turn, 0: ping's turn
    u32 round_trips;
    u32 longsleep_done; // LongSleeperMain returned from SleepTicks
};

TestShared g_t{};

void NotePinned()
{
    const u32 idx = ThisCpu()->index;
    if (idx != CurrentThread()->cpu)
    {
        __atomic_fetch_add(&g_t.pinned_violations, 1u, __ATOMIC_RELAXED);
    }
    __atomic_fetch_add(&g_t.ran_on[idx], 1u, __ATOMIC_RELAXED);
}

void SpinnerMain(void* /*arg*/)
{
    NotePinned();
    const u64 end = DUETOS_A64_READ_SYSREG(cntvct_el0) + g_t.spin_counter_ticks;
    while (DUETOS_A64_READ_SYSREG(cntvct_el0) < end)
    {
        asm volatile("" ::: "memory"); // CPU-bound: only the timer can take the CPU away
    }
    NotePinned();
    __atomic_fetch_add(&g_t.spinners_done, 1u, __ATOMIC_RELAXED);
}

void SleeperMain(void* /*arg*/)
{
    NotePinned();
    const u64 t0 = TimerTicks();
    for (u32 i = 0; i < 5; ++i)
    {
        SleepTicks(3);
    }
    const u64 slept = TimerTicks() - t0;
    u64 cur = __atomic_load_n(&g_t.sleep_min_ticks, __ATOMIC_RELAXED);
    while (slept < cur &&
           !__atomic_compare_exchange_n(&g_t.sleep_min_ticks, &cur, slept, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
    {
    }
    __atomic_fetch_add(&g_t.sleepers_done, 1u, __ATOMIC_RELAXED);
}

// Sleeps ~10 s; the self-test must cut that short with Wake() (B11).
void LongSleeperMain(void* /*arg*/)
{
    SleepTicks(1000);
    __atomic_fetch_add(&g_t.longsleep_done, 1u, __ATOMIC_RELAXED);
}

void YielderMain(void* /*arg*/)
{
    NotePinned();
    for (u32 i = 0; i < 50; ++i)
    {
        Yield();
    }
    __atomic_fetch_add(&g_t.yielders_done, 1u, __ATOMIC_RELAXED);
}

constexpr u32 kPingPongRounds = 100;

void PingMain(void* /*arg*/)
{
    NotePinned();
    for (u32 i = 0; i < kPingPongRounds; ++i)
    {
        __atomic_store_n(&g_t.token, 1u, __ATOMIC_RELEASE);
        Wake(g_t.pong);
        while (__atomic_load_n(&g_t.token, __ATOMIC_ACQUIRE) != 0)
        {
            Block();
        }
        __atomic_fetch_add(&g_t.round_trips, 1u, __ATOMIC_RELAXED);
    }
}

void PongMain(void* /*arg*/)
{
    NotePinned();
    for (u32 i = 0; i < kPingPongRounds; ++i)
    {
        while (__atomic_load_n(&g_t.token, __ATOMIC_ACQUIRE) != 1)
        {
            Block();
        }
        __atomic_store_n(&g_t.token, 0u, __ATOMIC_RELEASE);
        Wake(g_t.ping);
    }
}

// ---- guard-page self-test ----------------------------------------------

struct OverflowRecord
{
    u32 kills;
    u32 last_tid;
    u64 last_far;
    u64 last_sp;
    u32 last_slot;
};

OverflowRecord g_overflow{};
volatile u64 g_recurse_limit = ~0ULL; // never reached: keeps the recursion finite on paper

__attribute__((noinline)) u64 RecurseDeep(u64 depth)
{
    volatile u8 pad[256];
    pad[0] = static_cast<u8>(depth);
    pad[255] = static_cast<u8>(depth >> 8);
    if (depth >= g_recurse_limit)
    {
        return depth;
    }
    const u64 r = RecurseDeep(depth + 1);
    return r + pad[0] + pad[255];
}

void OverflowMain(void* /*arg*/)
{
    (void)RecurseDeep(0);
}

// ---- work-stealing self-test --------------------------------------------

constexpr u32 kBalanceThreads = 8;
constexpr u64 kBalanceWork = 16000000; // loop iterations per thread (CPU-bound)

struct BalanceShared
{
    u32 cpu_mask[kBalanceThreads]; // CPUs each worker was seen running on
    u32 moved[kBalanceThreads];    // Thread::migrations, read by the worker itself
    u32 done;
};

BalanceShared g_bal{};

void BalanceMain(void* arg)
{
    const u64 slot = reinterpret_cast<u64>(arg);
    volatile u64 sink = 0;
    for (u64 i = 0; i < kBalanceWork; ++i)
    {
        sink = sink + i;
        if ((i & 0xFFFFu) == 0)
        {
            // Sample where we run with IRQs masked (no switch in between).
            const u64 daif = IrqSaveDisable();
            __atomic_fetch_or(&g_bal.cpu_mask[slot], 1u << ThisCpu()->index, __ATOMIC_RELAXED);
            IrqRestore(daif);
        }
    }
    // Running, so on no queue: nobody can re-home us while we read it.
    const u64 daif = IrqSaveDisable();
    g_bal.moved[slot] = CurrentThread()->migrations;
    IrqRestore(daif);
    __atomic_fetch_add(&g_bal.done, 1u, __ATOMIC_RELEASE);
}

} // namespace

Thread* CurrentThread()
{
    return ThisCpu()->current;
}

void SchedSetKick(void (*kick)(u32 cpu_index))
{
    g_kick = kick;
}

Thread* ThreadCreate(const char* name, void (*entry)(void*), void* arg, u32 cpu)
{
    const u32 ncpu = CpuCountConfigured();
    if (entry == nullptr || ncpu == 0)
    {
        return nullptr;
    }
    Thread* t = NewThreadStruct(name, cpu % ncpu);
    if (t == nullptr)
    {
        return nullptr;
    }
    KernelStack ks{};
    if (!KstackAlloc(&ks))
    {
        HeapFree(t);
        return nullptr;
    }
    t->kstack_slot = ks.slot;
    t->stack_base = ks.base;
    t->stack_bytes = kSchedStackBytes;
    *reinterpret_cast<volatile u64*>(t->stack_base) = kStackCanary;
    t->entry = entry;
    t->arg = arg;
    t->ctx.x19_x28[0] = reinterpret_cast<u64>(entry);
    t->ctx.x19_x28[1] = reinterpret_cast<u64>(arg);
    t->ctx.lr = reinterpret_cast<u64>(&Aarch64ThreadTrampoline);
    t->ctx.fp = 0;
    t->ctx.sp = t->stack_base + kSchedStackBytes;
    t->ttbr0 = g_kernel_ttbr0;
    t->state = ThreadState::kReady;
    StatAdd(&g_stats.threads_created);
    return t;
}

void ThreadDiscard(Thread* t)
{
    if (t != nullptr)
    {
        FreeThread(t);
    }
}

void ThreadSetMigratable(Thread* t, bool migratable)
{
    t->migratable = migratable;
}

void ThreadStart(Thread* t)
{
    CpuLocal* c = CpuByIndex(t->cpu);
    const u64 daif = c->rq_lock.LockIrqSave();
    t->state = ThreadState::kReady;
    Enqueue(c, t);
    c->rq_lock.UnlockIrqRestore(daif);
    Kick(c);
}

void ThreadStartPair(Thread* a, Thread* b)
{
    if (a->cpu != b->cpu)
    {
        ThreadStart(a);
        ThreadStart(b);
        return;
    }
    CpuLocal* c = CpuByIndex(a->cpu);
    const u64 daif = c->rq_lock.LockIrqSave();
    a->state = ThreadState::kReady;
    b->state = ThreadState::kReady;
    Enqueue(c, a);
    Enqueue(c, b);
    c->rq_lock.UnlockIrqRestore(daif);
    Kick(c);
}

void Yield()
{
    const u64 daif = IrqSaveDisable();
    CpuLocal* c = ThisCpu();
    c->rq_lock.LockNoIrq();
    StatAdd(&g_stats.yields);
    SwitchFromLocked(c, false);
    IrqRestore(daif);
}

void SleepTicks(u64 ticks)
{
    if (ticks == 0)
    {
        Yield();
        return;
    }
    const u64 daif = IrqSaveDisable();
    CpuLocal* c = ThisCpu();
    c->rq_lock.LockNoIrq();
    Thread* me = c->current;
    if (me->wake_pending)
    {
        // A Wake() (e.g. BeginGroupExit) landed while we were still kRunning
        // on the way here: consume it and return early instead of sleeping
        // to the full deadline, exactly as Block()/BlockTimeout() do.
        me->wake_pending = false;
        c->rq_lock.UnlockNoIrq();
        IrqRestore(daif);
        return;
    }
    me->wake_tick = TimerTicks() + ticks;
    me->state = ThreadState::kSleeping;
    Thread** link = &c->sleepers;
    while (*link != nullptr && (*link)->wake_tick <= me->wake_tick)
    {
        link = &(*link)->next;
    }
    me->next = *link;
    *link = me;
    StatAdd(&g_stats.sleeps);
    SwitchFromLocked(c, false);
    IrqRestore(daif);
}

void Block()
{
    const u64 daif = IrqSaveDisable();
    CpuLocal* c = ThisCpu();
    c->rq_lock.LockNoIrq();
    Thread* me = c->current;
    if (me->wake_pending)
    {
        me->wake_pending = false;
        c->rq_lock.UnlockNoIrq();
        IrqRestore(daif);
        return;
    }
    me->state = ThreadState::kBlocked;
    SwitchFromLocked(c, false);
    IrqRestore(daif);
}

bool BlockTimeout(u64 ticks)
{
    const u64 daif = IrqSaveDisable();
    CpuLocal* c = ThisCpu();
    c->rq_lock.LockNoIrq();
    Thread* me = c->current;
    if (me->wake_pending)
    {
        me->wake_pending = false;
        c->rq_lock.UnlockNoIrq();
        IrqRestore(daif);
        return true;
    }
    me->state = ThreadState::kBlocked;
    me->timed_block = true;
    me->timed_out = false;
    me->wake_tick = TimerTicks() + (ticks == 0 ? 1 : ticks);
    Thread** link = &c->sleepers;
    while (*link != nullptr && (*link)->wake_tick <= me->wake_tick)
    {
        link = &(*link)->next;
    }
    me->next = *link;
    *link = me;
    SwitchFromLocked(c, false);
    IrqRestore(daif);
    // timed_out was written under the home rq_lock before we were enqueued.
    return !me->timed_out;
}

void Wake(Thread* t)
{
    if (t == nullptr)
    {
        return;
    }
    u64 daif = 0;
    CpuLocal* tc = LockHome(t, &daif);
    bool kick = false;
    if (t->state == ThreadState::kBlocked || t->state == ThreadState::kSleeping)
    {
        // A blocked-with-timeout or sleeping thread is also on the home CPU's
        // sleepers list: unlink it there. (A kSleeping thread used to fall
        // into the wake_pending branch: the wake was deferred to the sleep
        // deadline and left a stale pending flag that made the next Block()
        // return without blocking.)
        if (t->state == ThreadState::kSleeping || t->timed_block)
        {
            (void)SleeperUnlink(&tc->sleepers, t);
            t->timed_block = false;
            t->timed_out = false;
        }
        t->state = ThreadState::kReady;
        Enqueue(tc, t);
        kick = true;
        StatAdd(&g_stats.wakeups);
    }
    else if (t->state != ThreadState::kDead && t->state != ThreadState::kExiting)
    {
        t->wake_pending = true;
    }
    tc->rq_lock.UnlockIrqRestore(daif);
    if (kick)
    {
        Kick(tc);
    }
}

[[noreturn]] void ThreadExit()
{
    (void)IrqSaveDisable();
    CpuLocal* c = ThisCpu();
    c->rq_lock.LockNoIrq();
    c->current->state = ThreadState::kExiting;
    SwitchFromLocked(c, false);
    core::Panic("sched/aarch64", "an exited thread was scheduled again");
}

u32 ThreadWaitDead(Thread* t)
{
    if (t == nullptr || t->detached || t == CurrentThread())
    {
        return 0;
    }
    u32 blocks = 0;
    for (;;)
    {
        const u64 jdaif = g_join_lock.LockIrqSave();
        u64 daif = 0;
        CpuLocal* tc = LockHome(t, &daif);
        if (t->state == ThreadState::kDead)
        {
            t->join_waiter = nullptr;
            tc->rq_lock.UnlockIrqRestore(daif);
            g_join_lock.UnlockIrqRestore(jdaif);
            return blocks;
        }
        t->join_waiter = CurrentThread();
        tc->rq_lock.UnlockIrqRestore(daif);
        g_join_lock.UnlockIrqRestore(jdaif);
        ++blocks;
        Block();
    }
}

bool Join(Thread* t)
{
    if (t == nullptr || t->detached || t == CurrentThread())
    {
        return false;
    }
    (void)ThreadWaitDead(t);
    FreeThread(t);
    return true;
}

void SchedInitBoot()
{
    CpuLocal* c = ThisCpu();
    if (c == nullptr || c->index != 0 || c->current != nullptr)
    {
        core::Panic("sched/aarch64", "SchedInitBoot must run once on the boot CPU after PerCpuInitBoot");
    }
    g_kernel_ttbr0 = DUETOS_A64_READ_SYSREG(ttbr0_el1);
    Thread* main_thread = AdoptCurrent("main", reinterpret_cast<u64>(__boot_stack_bottom));
    Thread* idle = ThreadCreate("idle0", &IdleEntry, nullptr, 0);
    if (idle == nullptr)
    {
        core::Panic("sched/aarch64", "cannot create the idle thread for CPU 0");
    }
    idle->detached = true;
    const u64 daif = c->rq_lock.LockIrqSave();
    c->current = main_thread;
    c->idle = idle;
    c->slice_left = kSchedSliceTicks;
    c->rq_lock.UnlockIrqRestore(daif);
    __atomic_store_n(&c->online, 1u, __ATOMIC_RELEASE);
}

[[noreturn]] void SchedRunSecondary()
{
    CpuLocal* c = ThisCpu();
    Thread* idle = AdoptCurrent("idle", c->boot_stack_base);
    (void)IrqSaveDisable();
    c->rq_lock.LockNoIrq();
    c->current = idle;
    c->idle = idle;
    c->slice_left = kSchedSliceTicks;
    c->rq_lock.UnlockNoIrq();
    __atomic_store_n(&c->online, 1u, __ATOMIC_RELEASE);
    IdleLoop();
}

bool SchedBalanceSelfTest()
{
    const u32 ncpu = CpuCountOnline();
    g_bal = BalanceShared{};
    Thread* threads[kBalanceThreads] = {};
    const SchedStats s0 = SchedGetStats();
    for (u32 i = 0; i < kBalanceThreads; ++i)
    {
        threads[i] = ThreadCreate("balance", &BalanceMain, reinterpret_cast<void*>(static_cast<u64>(i)), 0);
        if (threads[i] == nullptr)
        {
            ConsoleWrite("[sched] balance FAIL: thread creation\n");
            return false;
        }
        ThreadSetMigratable(threads[i], true);
    }
    const u64 t0 = TimerTicks();
    for (u32 i = 0; i < kBalanceThreads; ++i)
    {
        ThreadStart(threads[i]);
    }
    u32 migrated_threads = 0;
    u32 union_mask = 0;
    for (u32 i = 0; i < kBalanceThreads; ++i)
    {
        (void)Join(threads[i]);
        migrated_threads += (g_bal.moved[i] != 0) ? 1u : 0u;
        union_mask |= g_bal.cpu_mask[i];
    }
    const u64 elapsed = TimerTicks() - t0;
    const u64 migrations = SchedGetStats().migrations - s0.migrations;
    const u32 cpus_used = static_cast<u32>(__builtin_popcount(union_mask));
    const bool ok = g_bal.done == kBalanceThreads && (ncpu == 1 || (migrations > 0 && cpus_used >= 2));
    {
        arch::SerialLineGuard line;
        ConsoleWrite(ok ? "[sched] balance PASS: " : "[sched] balance FAIL: ");
        ConsoleWriteDec(kBalanceThreads);
        ConsoleWrite(" CPU-bound threads created on CPU 0 ran on ");
        ConsoleWriteDec(cpus_used);
        ConsoleWrite(" CPU(s) after ");
        ConsoleWriteDec(migrations);
        ConsoleWrite(" work-stealing migrations (");
        ConsoleWriteDec(migrated_threads);
        ConsoleWrite(" threads re-homed) in ");
        ConsoleWriteDec(elapsed);
        ConsoleWrite(" ticks\n");
    }
    return ok;
}

[[noreturn]] void SchedKillOnStackOverflow(u64 frame_sp, u64 far, u64 elr)
{
    CpuLocal* c = ThisCpu();
    Thread* t = (c != nullptr) ? c->current : nullptr;
    u32 slot = 0;
    const bool guarded = KstackGuardHit(frame_sp, &slot);
    if (t == nullptr || t == c->idle || !guarded || slot != t->kstack_slot)
    {
        ConsoleWrite("[kstack] overflow outside a killable thread: SP=");
        ConsoleWriteHex(frame_sp);
        ConsoleWrite(" FAR=");
        ConsoleWriteHex(far);
        ConsoleWrite(" ELR=");
        ConsoleWriteHex(elr);
        ConsoleWrite("\n");
        core::PanicWithValue("sched/aarch64", "kernel stack overflow (SP in a guard page)", frame_sp);
    }
    t->stack_overflowed = true;
    g_overflow.last_tid = t->id;
    g_overflow.last_far = far;
    g_overflow.last_sp = frame_sp;
    g_overflow.last_slot = slot;
    __atomic_fetch_add(&g_overflow.kills, 1u, __ATOMIC_RELEASE);
    ConsoleWrite("[kstack] guard page hit: thread '");
    ConsoleWrite(t->name);
    ConsoleWrite("' id ");
    ConsoleWriteDec(t->id);
    ConsoleWrite(" on CPU ");
    ConsoleWriteDec(c->index);
    ConsoleWrite(" SP=");
    ConsoleWriteHex(frame_sp);
    ConsoleWrite(" FAR=");
    ConsoleWriteHex(far);
    ConsoleWrite(" ELR=");
    ConsoleWriteHex(elr);
    ConsoleWrite(" stack=[");
    ConsoleWriteHex(t->stack_base);
    ConsoleWrite("..+16K); thread killed\n");
    if (t->proc != nullptr)
    {
        UserKillCurrentThread("kernel stack overflow", far); // the whole process goes
    }
    ThreadExit();
}

bool KstackSelfTest()
{
    const u64 frames0 = mm::FreeFramesCount();
    const u32 slots0 = KstackInUse();
    const u32 kills0 = __atomic_load_n(&g_overflow.kills, __ATOMIC_ACQUIRE);
    const u32 ncpu = CpuCountOnline();
    Thread* t = ThreadCreate("overflow", &OverflowMain, nullptr, (ncpu > 3) ? 3 : 0);
    if (t == nullptr)
    {
        ConsoleWrite("[kstack] selftest FAIL: thread creation\n");
        return false;
    }
    const u64 base = t->stack_base;
    const u32 tid = t->id;
    const u32 slot = t->kstack_slot;
    ThreadStart(t);
    const bool joined = Join(t);
    const u32 kills = __atomic_load_n(&g_overflow.kills, __ATOMIC_ACQUIRE) - kills0;
    const bool in_guard = g_overflow.last_far < base && g_overflow.last_far >= base - kKstackBytes;
    const bool ok = joined && kills == 1 && g_overflow.last_tid == tid && g_overflow.last_slot == slot && in_guard &&
                    KstackInUse() == slots0 && mm::FreeFramesCount() == frames0;
    {
        arch::SerialLineGuard line;
        ConsoleWrite(ok ? "[kstack] selftest PASS: " : "[kstack] selftest FAIL: ");
        ConsoleWrite("guard page below thread 'overflow' (id ");
        ConsoleWriteDec(tid);
        ConsoleWrite(") caught its runaway recursion at FAR=");
        ConsoleWriteHex(g_overflow.last_far);
        ConsoleWrite(" (stack base ");
        ConsoleWriteHex(base);
        ConsoleWrite("); thread killed, kernel survived, slot + frames reclaimed (");
        ConsoleWriteDec(KstackInUse());
        ConsoleWrite(" stacks live)\n");
    }
    return ok;
}

void SchedTick()
{
    CpuLocal* c = ThisCpu();
    if (c == nullptr || c->current == nullptr)
    {
        return;
    }
    ++c->ticks;
    c->rq_lock.LockNoIrq();
    const u64 now = TimerTicks();
    while (c->sleepers != nullptr && c->sleepers->wake_tick <= now)
    {
        Thread* t = c->sleepers;
        c->sleepers = t->next;
        if (t->timed_block)
        {
            t->timed_block = false;
            t->timed_out = true; // BlockTimeout deadline, no Wake
        }
        t->state = ThreadState::kReady;
        Enqueue(c, t);
    }
    if (c->rq_len > 0)
    {
        if (c->current == c->idle || c->slice_left <= 1)
        {
            c->need_resched = true;
        }
        else
        {
            --c->slice_left;
        }
    }
    c->rq_lock.UnlockNoIrq();
}

void SchedIrqExit()
{
    CpuLocal* c = ThisCpu();
    if (c == nullptr || c->current == nullptr || !c->need_resched)
    {
        return;
    }
    c->rq_lock.LockNoIrq();
    SwitchFromLocked(c, true);
}

void SchedRequestResched()
{
    CpuLocal* c = ThisCpu();
    if (c != nullptr)
    {
        ++c->ipis;
        c->need_resched = true;
    }
}

SchedStats SchedGetStats()
{
    SchedStats s{};
    s.threads_created = __atomic_load_n(&g_stats.threads_created, __ATOMIC_RELAXED);
    s.threads_exited = __atomic_load_n(&g_stats.threads_exited, __ATOMIC_RELAXED);
    s.switches = __atomic_load_n(&g_stats.switches, __ATOMIC_RELAXED);
    s.preemptions = __atomic_load_n(&g_stats.preemptions, __ATOMIC_RELAXED);
    s.sleeps = __atomic_load_n(&g_stats.sleeps, __ATOMIC_RELAXED);
    s.yields = __atomic_load_n(&g_stats.yields, __ATOMIC_RELAXED);
    s.wakeups = __atomic_load_n(&g_stats.wakeups, __ATOMIC_RELAXED);
    s.migrations = __atomic_load_n(&g_stats.migrations, __ATOMIC_RELAXED);
    return s;
}

bool SchedSelfTest()
{
    const u32 ncpu = CpuCountOnline();
    constexpr u32 kMaxThreads = 4 * kMaxCpus + 2;
    Thread* threads[kMaxThreads] = {};
    u32 n = 0;
    g_t = TestShared{};
    g_t.spin_counter_ticks = TimerFrequencyHz() * 6 / 100; // 60 ms = 6 ticks at 100 Hz
    g_t.sleep_min_ticks = ~0ULL;
    const SchedStats s0 = SchedGetStats();
    const u64 frames0 = mm::FreeFramesCount();

    bool ok = true;
    for (u32 cpu = 0; cpu < ncpu && ok; ++cpu)
    {
        // Two CPU-bound spinners per CPU: they can only interleave through
        // time-slice preemption.
        threads[n++] = ThreadCreate("spin-a", &SpinnerMain, nullptr, cpu);
        threads[n++] = ThreadCreate("spin-b", &SpinnerMain, nullptr, cpu);
        threads[n++] = ThreadCreate("sleeper", &SleeperMain, nullptr, cpu);
        threads[n++] = ThreadCreate("yielder", &YielderMain, nullptr, cpu);
        for (u32 i = n - 4; i < n; ++i)
        {
            ok = ok && threads[i] != nullptr;
        }
    }
    g_t.ping = ok ? ThreadCreate("ping", &PingMain, nullptr, 0) : nullptr;
    g_t.pong = ok ? ThreadCreate("pong", &PongMain, nullptr, (ncpu > 1) ? 1 : 0) : nullptr;
    threads[n++] = g_t.ping;
    threads[n++] = g_t.pong;
    ok = ok && g_t.ping != nullptr && g_t.pong != nullptr;
    if (!ok)
    {
        ConsoleWrite("[sched] selftest FAIL: thread creation\n");
        return false;
    }
    // Wake() on a kSleeping thread must end the sleep now (not at its
    // ~1000-tick deadline) and must not leave a stale wake_pending behind.
    bool early_wake_ok = false;
    bool early_wake_reached_sleep = false;
    u64 early_wake_ticks = 0;
    {
        Thread* ls = ThreadCreate("longsleep", &LongSleeperMain, nullptr, 0);
        if (ls != nullptr)
        {
            ThreadStart(ls);
            const u64 give_up = TimerTicks() + 200;
            while (__atomic_load_n(reinterpret_cast<volatile u8*>(&ls->state), __ATOMIC_ACQUIRE) !=
                       static_cast<u8>(ThreadState::kSleeping) &&
                   TimerTicks() < give_up)
            {
                Yield();
            }
            // Give-up hit: Wake() would land on a kReady/kRunning thread and
            // this block would not exercise the kSleeping branch at all.
            early_wake_reached_sleep = __atomic_load_n(reinterpret_cast<volatile u8*>(&ls->state), __ATOMIC_ACQUIRE) ==
                                       static_cast<u8>(ThreadState::kSleeping);
            const u64 w0 = TimerTicks();
            Wake(ls);
            // Read wake_pending once the thread is dead but before Join frees it.
            (void)ThreadWaitDead(ls);
            const bool stale_wake = ls->wake_pending;
            const bool joined_ls = Join(ls);
            early_wake_ticks = TimerTicks() - w0;
            early_wake_ok = early_wake_reached_sleep && joined_ls && g_t.longsleep_done == 1 &&
                            early_wake_ticks < 100 && !stale_wake;
        }
    }
    // A Wake() that lands while the thread is still kRunning (the window
    // before SleepTicks takes rq_lock, e.g. BeginGroupExit) sets wake_pending;
    // SleepTicks must consume it and return at once, not sleep to the deadline.
    u64 pending_wake_ticks = 0;
    bool pending_wake_ok = false;
    {
        Thread* self = CurrentThread();
        Wake(self); // running: only sets wake_pending
        const u64 p0 = TimerTicks();
        SleepTicks(1000);
        pending_wake_ticks = TimerTicks() - p0;
        pending_wake_ok = pending_wake_ticks < 100 && !self->wake_pending;
    }
    // nanosleep's deadline loop (SysNanosleep uses SleepUntilDeadline): a
    // stale wake_pending must not end the sleep early; only stop() may.
    u64 deadline_sleep_ticks = 0;
    bool deadline_sleep_ok = false;
    {
        constexpr u64 kDeadlineTicks = 20;
        Thread* self = CurrentThread();
        Wake(self); // stale pending wake, as a second child exit leaves on a wait4 waiter
        const u64 d0 = TimerTicks();
        const bool reached = SleepUntilDeadline(
            d0 + kDeadlineTicks, [] { return TimerTicks(); }, [](u64 n) { SleepTicks(n); }, [] { return false; });
        deadline_sleep_ticks = TimerTicks() - d0;
        // stop() already true: no sleep at all.
        const u64 st0 = TimerTicks();
        const bool stopped = !SleepUntilDeadline(
            st0 + 1000, [] { return TimerTicks(); }, [](u64 n) { SleepTicks(n); }, [] { return true; });
        const u64 stop_ticks = TimerTicks() - st0;
        deadline_sleep_ok =
            reached && deadline_sleep_ticks >= kDeadlineTicks && stopped && stop_ticks < 100 && !self->wake_pending;
    }
    const u64 t0 = TimerTicks();
    for (u32 i = 0; i < n; ++i)
    {
        ThreadStart(threads[i]);
    }
    u32 joined = 0;
    for (u32 i = 0; i < n; ++i)
    {
        joined += Join(threads[i]) ? 1u : 0u;
    }
    const u64 elapsed = TimerTicks() - t0;
    const SchedStats s1 = SchedGetStats();
    const u64 preempt = s1.preemptions - s0.preemptions;
    u32 cpus_used = 0;
    for (u32 i = 0; i < kMaxCpus; ++i)
    {
        cpus_used += (g_t.ran_on[i] != 0) ? 1u : 0u;
    }
    ok = joined == n && g_t.spinners_done == 2 * ncpu && g_t.sleepers_done == ncpu && g_t.yielders_done == ncpu &&
         g_t.round_trips == kPingPongRounds && g_t.pinned_violations == 0 && preempt > 0 && g_t.sleep_min_ticks >= 15 &&
         cpus_used == ncpu && early_wake_ok && pending_wake_ok && deadline_sleep_ok && mm::FreeFramesCount() == frames0;
    {
        arch::SerialLineGuard line;
        ConsoleWrite(ok ? "[sched] " : "[sched] FAIL: ");
        ConsoleWriteDec(joined);
        ConsoleWrite(" threads ran, ");
        ConsoleWriteDec(preempt);
        ConsoleWrite(" preemptions, ");
        ConsoleWriteDec(s1.switches - s0.switches);
        ConsoleWrite(" switches on ");
        ConsoleWriteDec(cpus_used);
        ConsoleWrite(" CPU(s) in ");
        ConsoleWriteDec(elapsed);
        ConsoleWrite(" ticks; sleep(5x3 ticks) took >= ");
        ConsoleWriteDec(g_t.sleep_min_ticks);
        ConsoleWrite(", ");
        ConsoleWriteDec(s1.yields - s0.yields);
        ConsoleWrite(" yields, Block/Wake ping-pong ");
        ConsoleWriteDec(g_t.round_trips);
        ConsoleWrite(" round trips, ");
        ConsoleWriteDec(s1.wakeups - s0.wakeups);
        ConsoleWrite(" wakeups; Wake() ended a 1000-tick sleep in ");
        ConsoleWriteDec(early_wake_ticks);
        ConsoleWrite(" ticks, a pending wake cut a 1000-tick sleep to ");
        ConsoleWriteDec(pending_wake_ticks);
        ConsoleWrite(" ticks, a stale wake left a 20-tick deadline sleep at ");
        ConsoleWriteDec(deadline_sleep_ticks);
        ConsoleWrite(" ticks; stacks freed\n");
    }
    return ok;
}

} // namespace duetos::arch::aarch64::hw

// ---------------------------------------------------------------------------
// C entry points used by sched_entry.S.
// ---------------------------------------------------------------------------
namespace hw = ::duetos::arch::aarch64::hw;

extern "C" void SchedThreadIrqsOnC()
{
    hw::IrqEnable(); // DAIF.I, and the PMR in pseudo-NMI mode
}

extern "C" void SchedFinishSwitchC()
{
    hw::CpuLocal* c = hw::ThisCpu();
    hw::Thread* prev = c->switch_prev;
    c->switch_prev = nullptr;
    // Sample prev's state while the lock still orders it against wakers.
    const bool exiting = prev != nullptr && prev->state == hw::ThreadState::kExiting;
    c->rq_lock.UnlockNoIrq();
    if (!exiting)
    {
        return;
    }
    // prev's context is saved and we run on another stack: it is safe to
    // retire it now.
    hw::StatAdd(&hw::g_stats.threads_exited);
    if (prev->detached)
    {
        hw::FreeThread(prev);
        return;
    }
    // Hold g_join_lock (outer to rq_lock, IRQs already masked) across kDead
    // publication, clearing join_waiter, and Wake(waiter) so waiter cannot
    // observe kDead, exit, and be freed before Wake(waiter) completes.
    hw::g_join_lock.LockNoIrq();
    hw::CpuLocal* pc = hw::CpuByIndex(prev->cpu);
    pc->rq_lock.LockNoIrq();
    prev->state = hw::ThreadState::kDead;
    hw::Thread* waiter = prev->join_waiter;
    prev->join_waiter = nullptr;
    pc->rq_lock.UnlockNoIrq();
    hw::Wake(waiter);
    hw::g_join_lock.UnlockNoIrq();
}

extern "C" [[noreturn]] void SchedThreadReturnedC()
{
    hw::ThreadExit();
}
