#include "cpu/ipi_call.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "cpu/critical.h"
#include "cpu/percpu.h"
#include "log/klog.h"
#include "util/types.h"

/*
 * DuetOS — cross-CPU function call primitive (v0) implementation.
 *
 * Per-CPU MPSC mailbox: each CPU owns a small ring of "call slots".
 * Producers (any CPU) reserve a slot via an atomic head bump, fill
 * the function pointer / arg / optional completion word, then
 * release-store an ARMED tag. The owning CPU (single consumer) is
 * the only reader: its IPI handler walks slots in order, consuming
 * each ARMED entry, executing the function, posting completion.
 *
 * The ring size is fixed at boot (kRingSlots, 16). A full ring is
 * treated as caller error — the producer will busy-spin briefly to
 * give the consumer a chance to drain before retrying. In practice
 * the only workloads exercising this primitive (TLB shootdown,
 * runtime-checker rebaseline) issue one call per CPU per epoch, so
 * a ring of 16 has 16x slack against actual demand.
 *
 * Owned by kernel/cpu (per-CPU primitive). Lives next to percpu.h
 * rather than under kernel/arch/x86_64 because the public surface
 * is portable — the LAPIC wiring is the only x86-specific bit and
 * we contain it to `SendIpiToCpu` below.
 */

namespace duetos::cpu
{

namespace
{

// 16 slots is a comfortable headroom over the v0 workload (one or
// two simultaneous calls per CPU). A power of two keeps the
// modulo-index step a single AND.
inline constexpr u32 kRingSlots = 16;
inline constexpr u32 kRingMask = kRingSlots - 1;
static_assert((kRingSlots & kRingMask) == 0, "kRingSlots must be a power of two");

// Slot state, the low kSlotStateBits of `Slot::kind`. The rest of the
// word is the producer's ticket (its claimed head index, truncated), so
// a waiter's cancel CAS can only ever hit ITS OWN arming of the slot,
// never a later producer's reuse of the same ring index.
//
//   Free      -> Armed      producer publish (release store)
//   Armed     -> Free       consumer claim (CAS); the consumer now owns
//                           fn/arg/completion and WILL post completion
//   Armed     -> Cancelled  waiter cancel (CAS); the consumer will skip
//                           the slot and never touch the completion word
//   Cancelled -> Free       consumer drain (release store)
enum class SlotState : u32
{
    Free = 0,
    Armed = 1,
    Cancelled = 2,
};
inline constexpr u32 kSlotStateBits = 2;
inline constexpr u32 kSlotStateMask = (1u << kSlotStateBits) - 1u;

constexpr u32 SlotWord(u32 ticket, SlotState state)
{
    return (ticket << kSlotStateBits) | static_cast<u32>(state);
}

constexpr SlotState SlotStateOf(u32 word)
{
    return static_cast<SlotState>(word & kSlotStateMask);
}

struct Slot
{
    // Producers fill these THEN release-store `kind = Armed`.
    // Consumers acquire-load `kind`; if Armed, the other fields
    // are guaranteed visible.
    IpiCallFn fn;
    void* arg;
    volatile u32* completion_word; // nullptr ⇒ fire-and-forget
    volatile u32 kind;             // SlotWord(ticket, SlotState)
};

struct Mailbox
{
    // Producer head — atomically bumped, modulo kRingSlots.
    volatile u32 head;
    // Consumer tail — only ever touched by the owning CPU's IPI
    // handler. Bumped past each drained Armed slot.
    volatile u32 tail;
    Slot slots[kRingSlots];
};

// One mailbox per CPU. Indexed by cpu_id; bound by acpi::kMaxCpus.
// Plain BSS — zeroed at boot, which puts every slot in Free state
// and head=tail=0.
constinit Mailbox g_mailboxes[acpi::kMaxCpus] = {};

// Per-CPU re-entrancy guard for DrainMailbox. Accessed only on the
// owning CPU with IF=0 so a nested callback that re-enters IpiCall*
// cannot corrupt the single-consumer tail cursor.
constinit bool g_in_drain[acpi::kMaxCpus] = {};

void DrainMailbox(Mailbox& self);

// Service this CPU's own IPI mailbox inside a cli window. Two CPUs
// that cross-call each other while either has IF=0 otherwise deadlock:
// neither can take the other's IPI vector, so both completion words
// stay 0 and both spin forever. Draining with IF=0 is exclusive with
// this CPU's own vector handler, and an empty ring is a cheap no-op.
void ServiceOwnMailboxIfSafe()
{
    u64 saved_rflags = 0;
    asm volatile("pushfq; pop %0" : "=r"(saved_rflags)::"memory");
#if !defined(DUETOS_HOST_TEST)
    arch::Cli();
#endif
    PerCpu* self = CurrentCpu();
    if (self != nullptr && self->cpu_id < acpi::kMaxCpus && !g_in_drain[self->cpu_id])
    {
        const u32 cpu_id = self->cpu_id;
        g_in_drain[cpu_id] = true;
        DrainMailbox(g_mailboxes[cpu_id]);
        g_in_drain[cpu_id] = false;
    }
#if !defined(DUETOS_HOST_TEST)
    if ((saved_rflags & 0x200u) != 0)
    {
        arch::Sti();
    }
#else
    (void)saved_rflags;
#endif
}

// IPI vector. Lives in the 240..254 range reserved by traps.cpp
// for kernel-internal IPIs alongside 0xF8 (resched) and 0xF9 (TLB
// shootdown). The dispatcher's IsDispatchedVector whitelist must
// include this vector — see traps.cpp for the update site.
constexpr u8 kIpiCallVector = 0xFA;

// ICR encoding bits (mirrors smp.cpp's local constexpr set). Keep
// them local — the LAPIC ICR is the one place these constants
// belong; copying them avoids depending on smp.cpp's anon-ns view.
constexpr u32 kIcrDeliveryFixed = 0u << 8;
constexpr u32 kIcrLevelAssert = 1u << 14;

// Soft cap on the wait-completion spin loop. Healthy hardware
// services an IPI in microseconds; 1M pause iterations is a wide
// safety margin. Beyond it we bump wait_timeout_count, KLOG_WARN and
// re-kick the peer but DO NOT panic — a stuck peer is recoverable; an
// unconditional panic on a transient LAPIC slowdown would be worse.
// A cancellable wait (IpiCallEach) additionally abandons a call that a
// peer observed OFFLINE has still not started after one unanswered
// kick (see SpinForCompletion).
inline constexpr u64 kWaitSpinSoftCap = 1'000'000;

// Diagnostic stats. Updated with relaxed atomics — they're
// strictly monotonic counters and a torn read is harmless. Sized
// to u64 so a year-long uptime can't wrap them in practice.
constinit u64 g_calls_one_total = 0;
constinit u64 g_calls_each_total = 0;
constinit u64 g_invocations_received = 0;
constinit u64 g_wait_spin_max_loops = 0;
constinit u64 g_wait_timeout_count = 0;
constinit u64 g_wait_cancelled_count = 0;

// "This peer is admitted as a live IPI target." `online` is published
// by SMP bring-up / S3 resume only once the AP will service fixed
// IPIs (resume: after `scheduler_ready`), and cleared by the S3 park
// path and by a failed resume, which leaves the PerCpu allocated.
bool PeerOnline(u32 cpu_id)
{
    PerCpu* peer = arch::SmpGetPercpu(cpu_id);
    return peer != nullptr && __atomic_load_n(&peer->online, __ATOMIC_ACQUIRE);
}

// Send the IPI at the given target's LAPIC. Wraps `SmpSendIpi`
// with the fixed-delivery encoding the call mailbox expects. No
// shorthand — we target a specific LAPIC ID so the consumer set
// is exactly the one CPU whose mailbox we just posted to.
void SendIpiToCpu(u32 cpu_id)
{
    PerCpu* peer = arch::SmpGetPercpu(cpu_id);
    if (peer == nullptr)
    {
        return;
    }
    const u32 icr_low = kIcrDeliveryFixed | kIcrLevelAssert | static_cast<u32>(kIpiCallVector);
    arch::SmpSendIpi(peer->lapic_id, icr_low);
}

// Push one call onto `target`'s mailbox. Producer-side path —
// runs on the requesting CPU, can be any CPU.
//
// Returns true on success, false if the producer side observed a
// full ring after exhausting a short retry budget. A full ring is
// astonishingly unlikely under normal load; if it ever fires we'd
// want to learn about it, hence the KLOG_WARN.
//
// `*out_ticket` (optional) receives the claimed head index; together
// with the slot `target.slots[ticket & kRingMask]` it is what
// TryCancelSlot needs to withdraw this exact posting.
bool MailboxPost(Mailbox& target, IpiCallFn fn, void* arg, volatile u32* completion_word, u32* out_ticket)
{
    // Bounded retry on full mailbox. The producer doesn't wait
    // forever — that would risk a deadlock if the target CPU is
    // itself blocked posting to us. 256 iterations is enough for
    // any healthy peer to drain at least one slot.
    for (u32 attempt = 0; attempt < 256; ++attempt)
    {
        const u32 head = __atomic_load_n(&target.head, __ATOMIC_RELAXED);
        const u32 tail = __atomic_load_n(&target.tail, __ATOMIC_ACQUIRE);
        // Distance between head and tail in slots used. >= kRingSlots
        // means the ring is full and we must wait for the consumer to
        // bump tail. Unsigned subtraction handles wraparound.
        if ((head - tail) >= kRingSlots)
        {
            asm volatile("pause" ::: "memory");
            ServiceOwnMailboxIfSafe();
            continue;
        }
        // Try to claim this head slot. CAS guards against another
        // producer racing us for the same index.
        u32 expected = head;
        if (!__atomic_compare_exchange_n(&target.head, &expected, head + 1, /*weak=*/false, __ATOMIC_ACQ_REL,
                                         __ATOMIC_RELAXED))
        {
            continue;
        }
        // Slot is ours. The consumer guarantees that by the time
        // tail has advanced past index `head - kRingSlots`, that
        // slot's kind is back to Free — so once we won the CAS,
        // we own this slot and can publish into it.
        Slot& slot = target.slots[head & kRingMask];
        // Spin briefly waiting for the consumer to free the slot
        // we just claimed, on the off chance head wraparound beat
        // consumer drain. In practice we already checked the
        // head-tail distance, so this should be one read.
        u32 k = __atomic_load_n(&slot.kind, __ATOMIC_ACQUIRE);
        while (SlotStateOf(k) != SlotState::Free)
        {
            asm volatile("pause" ::: "memory");
            k = __atomic_load_n(&slot.kind, __ATOMIC_ACQUIRE);
        }
        slot.fn = fn;
        slot.arg = arg;
        slot.completion_word = completion_word;
        // Release-store the arm tag. Pairs with the acquire load
        // in DrainMailbox so the consumer sees fn/arg/completion
        // populated.
        __atomic_store_n(&slot.kind, SlotWord(head, SlotState::Armed), __ATOMIC_RELEASE);
        if (out_ticket != nullptr)
        {
            *out_ticket = head;
        }
        return true;
    }
    KLOG_WARN("cpu/ipi-call", "mailbox full — caller will see no-op");
    return false;
}

// Consumer side. Runs on the target CPU in IPI context with IF=0.
// Drains every Armed slot at or after `tail` up to the head as
// observed at entry. A producer that arms a slot AFTER our entry
// snapshot is left for the next IPI; that producer's IPI is the
// edge that re-fires this handler.
void DrainMailbox(Mailbox& self)
{
    // Snapshot the head at entry — see comment above for why we
    // don't loop forever against new producers.
    const u32 head_at_entry = __atomic_load_n(&self.head, __ATOMIC_ACQUIRE);
    u32 t = __atomic_load_n(&self.tail, __ATOMIC_RELAXED);
    while (t != head_at_entry)
    {
        Slot& slot = self.slots[t & kRingMask];
        // Acquire-load kind. Pairs with the producer's release
        // store. If we observe Armed, fn/arg/completion_word are
        // guaranteed visible. A producer that won the head CAS
        // but hasn't released yet leaves the state Free here — we
        // just spin briefly waiting for them; we already saw
        // their head bump.
        u32 k = __atomic_load_n(&slot.kind, __ATOMIC_ACQUIRE);
        while (SlotStateOf(k) == SlotState::Free)
        {
            asm volatile("pause" ::: "memory");
            k = __atomic_load_n(&slot.kind, __ATOMIC_ACQUIRE);
        }
        IpiCallFn fn = slot.fn;
        void* arg = slot.arg;
        volatile u32* completion = slot.completion_word;
        // Claim the slot against a waiter's cancel: exactly one of
        // our Armed->Free CAS and its Armed->Cancelled CAS wins. A
        // cancelled slot is consumed WITHOUT running fn or touching
        // the completion word, whose stack frame may already be gone.
        // Either way the slot goes Free BEFORE tail moves, so a future
        // producer sees an in-bounds slot in Free state.
        bool claimed = false;
        if (SlotStateOf(k) == SlotState::Armed)
        {
            claimed = __atomic_compare_exchange_n(&slot.kind, &k, SlotWord(0, SlotState::Free), /*weak=*/false,
                                                  __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
        }
        if (!claimed)
        {
            // Cancelled (observed directly, or the cancel won the CAS).
            __atomic_store_n(&slot.kind, SlotWord(0, SlotState::Free), __ATOMIC_RELEASE);
        }
        ++t;
        __atomic_store_n(&self.tail, t, __ATOMIC_RELEASE);
        if (!claimed)
        {
            continue;
        }
        // Run the callable. Any panic / fault inside fn will trap
        // through the IPI vector's normal exception path — same
        // recovery shape as a faulty timer handler.
        if (fn != nullptr)
        {
            fn(arg);
            __atomic_fetch_add(&g_invocations_received, 1, __ATOMIC_RELAXED);
        }
        // Post completion AFTER fn has returned. Release so the
        // waiter observes any side effects fn made.
        if (completion != nullptr)
        {
            __atomic_store_n(completion, 1u, __ATOMIC_RELEASE);
        }
    }
}

// Vector handler. The IRQ dispatcher (traps.cpp) issues the LAPIC
// EOI on return for vectors in the dispatched-IPI whitelist, so
// the handler itself does NOT call LapicEoi. It also doesn't sti
// — IF=0 is the natural state through the handler and we want it
// to stay that way (the mailbox consumer is single-threaded on
// this CPU; allowing another vector to fire mid-drain would break
// that).
void IpiCallVectorHandler()
{
    PerCpu* self = CurrentCpu();
    const u32 cpu_id = (self != nullptr) ? self->cpu_id : 0u;
    if (cpu_id >= acpi::kMaxCpus || g_in_drain[cpu_id])
    {
        return;
    }
    g_in_drain[cpu_id] = true;
    DrainMailbox(g_mailboxes[cpu_id]);
    g_in_drain[cpu_id] = false;
}

// Withdraw the posting `ticket` from `slot` if the consumer has not
// claimed it yet. True means the target CPU will never run that call
// nor write its completion word, so the waiter may return. False means
// the consumer won: fn is running (or ran) and completion WILL be
// posted. A ticket repeats on the same slot only after 2^30 / kRingSlots
// further postings to that CPU, which cannot happen while this waiter
// still has an unclaimed posting there.
bool TryCancelSlot(Slot& slot, u32 ticket)
{
    u32 expected = SlotWord(ticket, SlotState::Armed);
    return __atomic_compare_exchange_n(&slot.kind, &expected, SlotWord(ticket, SlotState::Cancelled),
                                       /*weak=*/false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

void NoteWaitSpins(u64 spins)
{
    // Track the deepest observed wait, monotonic.
    u64 prev = __atomic_load_n(&g_wait_spin_max_loops, __ATOMIC_RELAXED);
    while (spins > prev)
    {
        if (__atomic_compare_exchange_n(&g_wait_spin_max_loops, &prev, spins, /*weak=*/true, __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED))
        {
            break;
        }
    }
}

// Wait for `done` to flip to 1. At the soft cap we bump the timeout
// counter, emit a one-shot WARN and re-kick the peer; every further
// soft-cap period re-kicks again. (Hard-panicking on a slow peer is
// more harmful than continuing.)
//
// `cancel_slot == nullptr` waits forever: IpiCallOne's TLB-shootdown
// callers must not proceed until the peer has really run fn. With a
// cancel slot (IpiCallEach) the wait is bounded for a peer that went
// OFFLINE after admission (S3 park, failed resume): once a full period
// after an unanswered kick passes with the peer not `online`, the
// still-unclaimed posting is cancelled and false is returned. A posting
// the peer already claimed is never abandoned — fn is running there.
//
// While waiting, service our own mailbox (ServiceOwnMailboxIfSafe) so
// two CPUs cross-calling with IF=0 cannot deadlock waiting on each
// other's vector handler.
bool SpinForCompletion(u32 target_cpu_id, volatile u32* done, Slot* cancel_slot, u32 ticket)
{
    u64 spins = 0;
    while (__atomic_load_n(done, __ATOMIC_ACQUIRE) == 0u)
    {
        asm volatile("pause" ::: "memory");
        ServiceOwnMailboxIfSafe();
        ++spins;
        if ((spins % kWaitSpinSoftCap) != 0u)
        {
            continue;
        }
        if (spins == kWaitSpinSoftCap)
        {
            __atomic_fetch_add(&g_wait_timeout_count, 1, __ATOMIC_RELAXED);
            KLOG_WARN("cpu/ipi-call", "wait-completion spin exceeded soft cap");
        }
        else if (cancel_slot != nullptr && !PeerOnline(target_cpu_id) && TryCancelSlot(*cancel_slot, ticket))
        {
            __atomic_fetch_add(&g_wait_cancelled_count, 1, __ATOMIC_RELAXED);
            KLOG_WARN_V("cpu/ipi-call", "peer went offline before running a broadcast call; cancelled", target_cpu_id);
            NoteWaitSpins(spins);
            return false;
        }
        SendIpiToCpu(target_cpu_id);
    }
    NoteWaitSpins(spins);
    return true;
}

// Pin execution to the current CPU across a non-atomic local-vs-peer
// decision when running preemptibly in task context (IF=1 and not inside
// a hardware IRQ handler). With IF=0 or HardIrqNestDepth() != 0, timer
// preemption cannot migrate this CPU anyway and CriticalExit() must not
// reschedule.
class ScopedPreemptPin
{
  public:
    ScopedPreemptPin()
        : entered_(BspInstalled() && (arch::ReadRflags() & (1ULL << 9)) != 0u && arch::HardIrqNestDepth() == 0u)
    {
        if (entered_)
        {
            CriticalEnter();
        }
    }
    ~ScopedPreemptPin()
    {
        if (entered_)
        {
            CriticalExit();
        }
    }
    ScopedPreemptPin(const ScopedPreemptPin&) = delete;
    ScopedPreemptPin& operator=(const ScopedPreemptPin&) = delete;

  private:
    bool entered_;
};

} // namespace

bool IpiCallOne(u32 cpu_id, IpiCallFn fn, void* arg, bool wait)
{
    if (fn == nullptr)
    {
        return false;
    }
    __atomic_fetch_add(&g_calls_one_total, 1, __ATOMIC_RELAXED);

    ScopedPreemptPin pin;
    PerCpu* self = CurrentCpu();
    const u32 self_id = (self != nullptr) ? self->cpu_id : 0u;

    // Local short-circuit: no IPI needed. Avoids the self-wait
    // deadlock and is the common case for "broadcast to N CPUs"
    // when N==1 and that one is us.
    if (cpu_id == self_id)
    {
        fn(arg);
        __atomic_fetch_add(&g_invocations_received, 1, __ATOMIC_RELAXED);
        return true;
    }

    if (cpu_id >= acpi::kMaxCpus)
    {
        return false;
    }
    PerCpu* peer = arch::SmpGetPercpu(cpu_id);
    if (peer == nullptr)
    {
        return false;
    }

    Mailbox& target = g_mailboxes[cpu_id];

    if (wait)
    {
        // Stack-allocated completion word. The mailbox slot
        // captures &done; the target's handler posts a release
        // store; we spin acquire-load until it flips.
        volatile u32 done = 0;
        if (!MailboxPost(target, fn, arg, &done, nullptr))
        {
            return false;
        }
        SendIpiToCpu(cpu_id);
        (void)SpinForCompletion(cpu_id, &done, /*cancel_slot=*/nullptr, 0u);
        return true;
    }

    // Fire-and-forget. Caller is responsible for `arg` outliving
    // the target's drain; documented on the API.
    if (!MailboxPost(target, fn, arg, nullptr, nullptr))
    {
        return false;
    }
    SendIpiToCpu(cpu_id);
    return true;
}

u32 IpiCallEach(IpiCallFn fn, void* arg, bool wait)
{
    if (fn == nullptr)
    {
        return 0;
    }
    __atomic_fetch_add(&g_calls_each_total, 1, __ATOMIC_RELAXED);

    ScopedPreemptPin pin;
    PerCpu* self = CurrentCpu();
    const u32 self_id = (self != nullptr) ? self->cpu_id : 0u;
    const u32 limit = arch::SmpCpuIdLimit();

    // Local leg first — fn runs synchronously on the caller before
    // any peer IPI is fired. Means a `wait == false` broadcast has
    // the local effect committed by return.
    fn(arg);
    __atomic_fetch_add(&g_invocations_received, 1, __ATOMIC_RELAXED);
    u32 dispatched = 1;

    // One completion word per peer. kMaxCpus is 32 today; the
    // array is small enough to live comfortably on the kernel
    // stack. Each slot starts at 0; each target's handler sets
    // its own slot to 1; the caller spins until every slot is 1.
    volatile u32 completions[acpi::kMaxCpus] = {};
    u32 tickets[acpi::kMaxCpus] = {};
    bool posted[acpi::kMaxCpus] = {};

    for (u32 id = 0; id < limit && id < acpi::kMaxCpus; ++id)
    {
        if (id == self_id)
        {
            continue;
        }
        // Admit only peers that will service the vector. A failed S3
        // resume (or a park in progress) leaves the PerCpu allocated
        // with `online == false`; posting there would never drain.
        if (!PeerOnline(id))
        {
            continue;
        }
        Mailbox& target = g_mailboxes[id];
        volatile u32* slot = wait ? &completions[id] : nullptr;
        if (!MailboxPost(target, fn, arg, slot, &tickets[id]))
        {
            continue;
        }
        posted[id] = true;
        SendIpiToCpu(id);
        ++dispatched;
    }

    if (wait)
    {
        for (u32 id = 0; id < limit && id < acpi::kMaxCpus; ++id)
        {
            if (id == self_id || !posted[id])
            {
                continue;
            }
            // A peer that went offline after admission (S3 park race)
            // gets its unclaimed posting cancelled instead of an endless
            // spin; it then did not run fn, so it is not counted.
            Slot& posted_slot = g_mailboxes[id].slots[tickets[id] & kRingMask];
            if (!SpinForCompletion(id, &completions[id], &posted_slot, tickets[id]))
            {
                --dispatched;
            }
        }
    }

    return dispatched;
}

IpiCallStats IpiCallStatsRead()
{
    IpiCallStats out{};
    out.calls_one_total = __atomic_load_n(&g_calls_one_total, __ATOMIC_RELAXED);
    out.calls_each_total = __atomic_load_n(&g_calls_each_total, __ATOMIC_RELAXED);
    out.invocations_received = __atomic_load_n(&g_invocations_received, __ATOMIC_RELAXED);
    out.wait_spin_max_loops = __atomic_load_n(&g_wait_spin_max_loops, __ATOMIC_RELAXED);
    out.wait_timeout_count = __atomic_load_n(&g_wait_timeout_count, __ATOMIC_RELAXED);
    out.wait_cancelled_count = __atomic_load_n(&g_wait_cancelled_count, __ATOMIC_RELAXED);
    return out;
}

void IpiCallInstall()
{
    arch::IrqInstall(kIpiCallVector, &IpiCallVectorHandler);
}

namespace
{

// Self-test callback. Bumps a per-CPU counter so the harness can
// verify it actually ran on the expected CPUs.
struct SelfTestCtx
{
    volatile u32 hits[acpi::kMaxCpus];
};

void SelfTestBump(void* arg)
{
    SelfTestCtx* ctx = static_cast<SelfTestCtx*>(arg);
    PerCpu* self = CurrentCpu();
    const u32 cpu_id = (self != nullptr) ? self->cpu_id : 0u;
    if (cpu_id < acpi::kMaxCpus)
    {
        __atomic_fetch_add(&ctx->hits[cpu_id], 1, __ATOMIC_RELAXED);
    }
}

void WriteHexDecimal(u64 value)
{
    // Tiny decimal emitter — we don't pull a printf into this TU.
    char buf[24];
    int n = 0;
    if (value == 0)
    {
        buf[n++] = '0';
    }
    else
    {
        char tmp[24];
        int t = 0;
        while (value != 0)
        {
            tmp[t++] = '0' + static_cast<char>(value % 10);
            value /= 10;
        }
        while (t > 0)
        {
            buf[n++] = tmp[--t];
        }
    }
    buf[n] = '\0';
    arch::SerialWrite(buf);
}

} // namespace

void IpiCallSelfTest()
{
    SelfTestCtx ctx{};

    const u32 limit = arch::SmpCpuIdLimit();
    const IpiCallStats before = IpiCallStatsRead();

    u32 self_id = 0;
    {
        // Hold a preemption guard across reading `self_id`, both self legs,
        // and the peer leg so a timer tick cannot migrate kboot#0 onto
        // another CPU (or onto `peer_id`) mid-test.
        ScopedPreemptPin self_pin;
        PerCpu* self = CurrentCpu();
        self_id = (self != nullptr) ? self->cpu_id : 0u;

        // (1) Self IpiCallOne, wait=true. fn must have run; hits[self] == 1.
        if (!IpiCallOne(self_id, &SelfTestBump, &ctx, /*wait=*/true))
        {
            ::duetos::core::Panic("cpu/ipi-call", "self IpiCallOne wait=true returned false");
        }
        if (__atomic_load_n(&ctx.hits[self_id], __ATOMIC_RELAXED) != 1u)
        {
            ::duetos::core::Panic("cpu/ipi-call", "self IpiCallOne wait=true did not run fn");
        }

        // (2) Self IpiCallOne, wait=false. Still synchronous because self.
        if (!IpiCallOne(self_id, &SelfTestBump, &ctx, /*wait=*/false))
        {
            ::duetos::core::Panic("cpu/ipi-call", "self IpiCallOne wait=false returned false");
        }
        if (__atomic_load_n(&ctx.hits[self_id], __ATOMIC_RELAXED) != 2u)
        {
            ::duetos::core::Panic("cpu/ipi-call", "self IpiCallOne wait=false did not run fn");
        }

        // (3) Peer IpiCallOne, wait=true. Pick the first peer CPU we find.
        u32 peer_id = 0;
        bool have_peer = false;
        for (u32 id = 0; id < limit; ++id)
        {
            if (id == self_id)
            {
                continue;
            }
            // Only an online peer services the vector; a burned AP slot
            // (failed bring-up / resume) keeps its PerCpu allocated.
            if (PeerOnline(id))
            {
                peer_id = id;
                have_peer = true;
                break;
            }
        }
        if (have_peer)
        {
            if (!IpiCallOne(peer_id, &SelfTestBump, &ctx, /*wait=*/true))
            {
                ::duetos::core::Panic("cpu/ipi-call", "peer IpiCallOne wait=true returned false");
            }
            // After wait=true returns, the peer has incremented hits[peer_id].
            if (__atomic_load_n(&ctx.hits[peer_id], __ATOMIC_RELAXED) != 1u)
            {
                ::duetos::core::Panic("cpu/ipi-call", "peer IpiCallOne wait=true did not run fn on peer");
            }
        }
    }

    bool have_peer = false;
    for (u32 id = 0; id < limit; ++id)
    {
        if (id != self_id && PeerOnline(id))
        {
            have_peer = true;
            break;
        }
    }

    // (4) IpiCallEach wait=true. Every online CPU bumps its own
    // slot — verify the count.
    const u32 dispatched = IpiCallEach(&SelfTestBump, &ctx, /*wait=*/true);
    if (dispatched == 0)
    {
        ::duetos::core::Panic("cpu/ipi-call", "IpiCallEach dispatched zero CPUs");
    }
    u32 hit_cpus = 0;
    for (u32 id = 0; id < limit; ++id)
    {
        const u32 hits = __atomic_load_n(&ctx.hits[id], __ATOMIC_RELAXED);
        if (hits == 0)
        {
            continue;
        }
        ++hit_cpus;
    }
    // hit_cpus must include at least every dispatched CPU (some
    // CPUs may have additional hits from earlier legs — that's
    // fine; we only check coverage). The exact count of CPUs
    // that received the broadcast must match `dispatched`.
    if (hit_cpus < dispatched)
    {
        KLOG_WARN("cpu/ipi-call", "IpiCallEach coverage shortfall: hit_cpus < dispatched");
    }
    u32 each_hit_cpus = 0;
    for (u32 id = 0; id < limit; ++id)
    {
        // CPU `id` was part of the broadcast iff it is the caller or an
        // online peer (IpiCallEach's admission rule).
        if (id != self_id && !PeerOnline(id))
        {
            continue;
        }
        ++each_hit_cpus;
    }
    if (dispatched != each_hit_cpus)
    {
        KLOG_WARN("cpu/ipi-call", "IpiCallEach dispatched count != online CPU count");
    }

    // Stats — invocation count must have advanced by at least:
    //   2 (self legs) + (have_peer ? 1 : 0) + dispatched (each)
    const IpiCallStats after = IpiCallStatsRead();
    const u64 invs_delta = after.invocations_received - before.invocations_received;
    const u64 expected_min = 2 + (have_peer ? 1ULL : 0ULL) + static_cast<u64>(dispatched);
    if (invs_delta < expected_min)
    {
        KLOG_WARN_V("cpu/ipi-call", "invocations counter advanced by less than expected", invs_delta);
    }

    arch::SerialLineGuard line;
    arch::SerialWrite("[ipi-call] self-test OK (cpus=");
    WriteHexDecimal(static_cast<u64>(each_hit_cpus));
    arch::SerialWrite(", invocations=");
    WriteHexDecimal(invs_delta);
    arch::SerialWrite(")\n");
}

} // namespace duetos::cpu
