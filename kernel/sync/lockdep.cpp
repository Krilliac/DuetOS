/*
 * DuetOS — lockdep-lite implementation, v0 (plan D1 infra).
 *
 * See `lockdep.h` for the public contract. This TU owns the graph
 * (256×256 bitset = 8 KiB BSS), the held-class stack, edge-recording,
 * cycle detection, and the boot self-test.
 *
 * Why interrupts-off + a private serialising design instead of a
 * `sync::SpinLock`: the eventual integration target IS SpinLock,
 * so any internal use of it would recurse infinitely through the
 * lockdep hooks. Lockdep maintains its own minimal critical
 * section — `arch::Cli` + a u32 `g_busy` flag — which is safe
 * because lockdep operations are short and never block.
 */

#include "sync/lockdep.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "cpu/percpu.h"
#include "debug/probes.h"
#include "log/klog.h"
#include "util/saturating.h"
#include "util/symbols.h"
#include "util/types.h"

namespace duetos::sync
{

namespace
{

// 256 classes × 256 outbound bits = 256 × 32 bytes = 8 KiB. Bit
// (from, to) is set when "from was held while to was acquired".
constinit u8 g_edges[kLockClassMax][kLockClassMax / 8] = {};

// Optional human-readable names per class. Stable string-literal
// pointers; nullptr means "not registered".
constinit const char* g_class_names[kLockClassMax] = {};

// Per-class lock kind - parallel array to `g_class_names`.
// Value-initialised to 0 == `LockKind::Spin` for every slot;
// `LockdepRegisterClass` stores the real kind. Every canonical class
// is registered with an explicit kind (enforced by
// `tools/test/lockdep-class-contract.sh`), so the default only
// applies to unregistered classes, which print as '?' and are
// rejected by the CI gate. Stored as the underlying u8 of the enum
// class so loads are intrinsically atomic on x86_64 - the read path
// on every acquire is unsynchronised.
constinit u8 g_class_kinds[kLockClassMax] = {};

// Held-class stack — per-CPU storage indexed by current-CPU id.
// 2026-05-22 follow-on to the SMP=8 audit: the prior shape kept
// `kLockdepCpuMax = 1` and aliased `g_held_stack` / `g_held_depth`
// to `g_per_cpu[0]`, which was correct for one CPU but RACED on
// SMP — two CPUs concurrently calling LockdepBeforeAcquire each
// took their own `Cli/Sti` critical section and then mutated the
// shared stack and `g_in_lockdep` flag, producing
// false-inversion lines and held-stack overflows that the
// 2026-05-19 GSBASE/lidt fix masked but didn't repair (per-task
// snapshot/restore moves the SLEEPING-mutex half across CPUs;
// the SPINLOCK half is still per-CPU). Now sized to acpi::kMaxCpus
// so every online CPU indexes its own slot — `Cli` keeps IRQ
// preemption out of one CPU's mutation, and a single per-CPU
// reentrancy flag (formerly `g_in_lockdep`) keeps nested hooks
// out. Cross-CPU writers no longer touch each other's storage.
//
// The shared edge graph + counters DO still need cross-CPU
// safety; `SetEdge` and the saturating counters below now use
// atomic RMW.
struct alignas(64) PerCpuHeld
{
    LockClass stack[kLockdepHeldMax];
    u32 depth;
    u32 in_lockdep; // re-entry guard, per CPU not global
    u8 _pad[56];    // pad 256 + 8 + 56 = 320 B (5×64 B cache lines)
};
static_assert(sizeof(PerCpuHeld) % 64 == 0, "PerCpuHeld must occupy whole cache lines to prevent false sharing");

constexpr u32 kLockdepCpuMax = ::duetos::acpi::kMaxCpus;
constinit PerCpuHeld g_per_cpu[kLockdepCpuMax] = {};

// Current-CPU slot accessor. Reads CurrentCpu()->cpu_id via
// CurrentCpuIdOrBsp() (falling back to slot 0 pre-BSP-install) and clamps
// strictly `< acpi::kMaxCpus` so every online CPU indexes its own slot.
inline u32 CurrentLockdepSlot()
{
    return LockdepClampCpuSlot(::duetos::cpu::CurrentCpuIdOrBsp(), kLockdepCpuMax);
}
// Earlier slices had a CurrentHeld() inline helper. Every caller
// now goes through CriticalSection::slot() + g_per_cpu[slot]
// directly (so the busy-flag race is held across the whole
// critical section), making the helper dead code — removed.

// Counters — saturating per class BB. A noisy workload that keeps
// finding fresh inversion candidates cannot wrap g_inversions to
// zero and fool the post-boot audit into reporting a clean graph.
//
// SMP-safety: `util::SatU64`'s `operator++` is NOT atomic (load,
// inc, store). Updated below via `SatAtomicAdd` (CAS loop) so two
// CPUs setting a fresh edge concurrently both contribute, and the
// inversion counter doesn't lose increments under a contention
// storm. Plain u64 storage is fine — the wrapper only adds the
// clamp-at-max semantics.
constinit u64 g_inversions = 0;
constinit u64 g_edges_recorded = 0;

// WITNESS-style kind-cross counter — increments once per
// LockdepBeforeAcquire that observed the new class's kind
// requirement is unsafe given the current held set. Saturating;
// updated via `SatAtomicAdd` for the same SMP reason as the other
// counters in this TU.
constinit u64 g_kind_violations = 0;

// LOCKDEP_ASSERT_HELD counter — increments once per call whose
// asserted class wasn't on the current CPU's held-stack and
// wasn't on the per-task sleep snapshot. Saturating.
constinit u64 g_assert_held_failures = 0;

// Inversion-warnings-promote-to-panic knob (plan D1-followup).
// Default false: a kernel boot under instrumentation can complete
// with a noisy graph so an operator can collect evidence. After
// the graph stabilises the operator (or a future CI gate) flips
// this to true via the shell so any new inversion is fail-stop.
constinit bool g_promote_to_panic = false;

// Re-entry guard moved into `PerCpuHeld::in_lockdep` (see the
// comment on the structure above). Kept as a comment marker so
// `git blame` keeps a hand on the lifecycle.

inline bool ValidClass(LockClass id)
{
    return id != kLockClassUnclassified && id < kLockClassMax;
}

inline bool HasEdge(LockClass from, LockClass to)
{
    // Atomic load on the byte that holds the bit so a concurrent
    // SetEdge from another CPU is fully observed (not torn).
    const u8 byte = __atomic_load_n(&g_edges[from][to / 8], __ATOMIC_ACQUIRE);
    return (byte & (1u << (to & 7))) != 0;
}

inline void SetEdge(LockClass from, LockClass to)
{
    // Atomic OR — two CPUs each calling SetEdge with bits in the
    // SAME byte must both win. A plain `|=` does load, OR, store,
    // and one of the writes could clobber the other under SMP.
    // Use the `__atomic_fetch_or` builtin so the byte's other bits
    // survive. Then check the post-OR value to decide whether to
    // bump the recorded-edge counter (counter is "edges set this
    // boot", not "edges set per call").
    const u8 mask = u8(1u << (to & 7));
    const u8 prev = __atomic_fetch_or(&g_edges[from][to / 8], mask, __ATOMIC_ACQ_REL);
    if ((prev & mask) == 0)
    {
        (void)util::SatAtomicAdd<u64>(&g_edges_recorded, 1);
    }
}

// Symbolized one-shot backtrace for a detected inversion, bounded
// to one dump per ordered (held,id) class pair. The class names in
// the WARN above say WHICH locks crossed; the stack says WHERE.
// Kept (not stripped after the compositor/fat32 investigation):
// the next lock-order regression in any subsystem gets a free
// first-occurrence stack with zero operator setup. Raw SerialWrite
// is deliberate — an inversion is serious and the bound makes it
// flood-proof, so it must not be lost to log-level demotion.
constexpr u32 kInversionSeenMax = 32;
constinit u16 g_inv_seen_held[kInversionSeenMax] = {};
constinit u16 g_inv_seen_id[kInversionSeenMax] = {};
constinit u32 g_inv_seen_count = 0;
constinit u32 g_inv_seen_lock = 0;

void MaybeDumpInversionStack(LockClass held, LockClass id)
{
    // Lightweight try-acquire on the seen-set so two CPUs hitting an
    // inversion concurrently never corrupt `g_inv_seen_count` and never spin
    // indefinitely inside an IRQs-off lockdep hook.
    if (__atomic_exchange_n(&g_inv_seen_lock, 1u, __ATOMIC_ACQUIRE) != 0)
    {
        return;
    }
    bool already_seen = false;
    const u32 count = g_inv_seen_count;
    for (u32 i = 0; i < count; ++i)
    {
        if (g_inv_seen_held[i] == held && g_inv_seen_id[i] == id)
        {
            already_seen = true;
            break;
        }
    }
    if (!already_seen && count < kInversionSeenMax)
    {
        g_inv_seen_held[count] = held;
        g_inv_seen_id[count] = id;
        g_inv_seen_count = count + 1u;
    }
    __atomic_store_n(&g_inv_seen_lock, 0u, __ATOMIC_RELEASE);
    if (already_seen)
    {
        return; // already dumped this ordered pair
    }
    arch::SerialWrite("[lockdep] inversion backtrace (held=");
    arch::SerialWrite(LockdepClassName(held));
    arch::SerialWrite(" id=");
    arch::SerialWrite(LockdepClassName(id));
    arch::SerialWrite("):\n");
    u64 rbp = reinterpret_cast<u64>(__builtin_frame_address(0));
    for (u32 f = 0; f < 16; ++f)
    {
        if (rbp < 0xffff800000000000ULL || (rbp & 0x7) != 0)
            break;
        const u64 ret = *reinterpret_cast<const u64*>(rbp + 8);
        const u64 next = *reinterpret_cast<const u64*>(rbp);
        if (ret < 0xffff800000000000ULL)
            break;
        arch::SerialWrite("  ");
        duetos::core::WriteAddressWithSymbol(ret);
        arch::SerialWrite("\n");
        if (next <= rbp)
            break;
        rbp = next;
    }
}

// Lockdep serial records are parsed by the CI lock-order gate
// (tools/test/lockdep-pairs.sh). Each record MUST reach serial in ONE
// SerialWrite so a peer CPU's output cannot land mid-line (same contract
// as the `[smp] online=` sentinel). Truncation only drops the tail; the
// gate then sees a malformed line and fails closed. noinline+cold keeps
// the 192-byte buffer out of the LockdepBeforeAcquire hot frame.
constexpr const char kInversionPrefix[] = "[W] lockdep : inversion detected newly-acquired=";
constexpr const char kInversionMid[] = " vs already-held=";

__attribute__((noinline, cold)) void WriteLockdepLine(const char* a, const char* b, const char* c = nullptr,
                                                      const char* d = nullptr, const char* e = nullptr,
                                                      const char* f = nullptr)
{
    constexpr u32 kCap = 192;
    char line[kCap];
    u32 len = 0;
    const char* const parts[] = {a, b, c, d, e, f};
    for (const char* s : parts)
    {
        while (s != nullptr && *s != '\0' && len + 2 < kCap)
        {
            line[len] = *s;
            ++len;
            ++s;
        }
    }
    line[len] = '\n';
    ++len;
    line[len] = '\0';
    arch::SerialWrite(line);
}

// Bounded compare for lock-class names (short string literals).
bool NamesEqual(const char* a, const char* b)
{
    for (u32 i = 0; i < 64; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
        if (a[i] == '\0')
        {
            return true;
        }
    }
    return true;
}

// IF bit in RFLAGS; if set on entry, restore-on-exit re-enables.
inline constexpr u64 kRflagsIf = 0x200ULL;

// Tiny RAII for cli/sti + per-CPU re-entry flag. NOT a SpinLock —
// see header rationale (the eventual integration target IS SpinLock,
// so reentering through it would recurse). Each CPU has its OWN
// `in_lockdep` flag in its `PerCpuHeld` slot; cli keeps an IRQ on
// the same CPU from preempting mid-mutation, and slot-per-CPU keeps
// peer CPUs out of each other's stack.
//
// IMPORTANT: read `CurrentLockdepSlot()` AFTER `Cli` so the cpu-id
// can't change mid-construction (a thread migration between the
// flag check and the flag set would corrupt a peer's slot). The
// matching destructor uses the saved slot so an interrupt that
// snuck in just before the cli (and migrated us — impossible with
// IF=1 but defensive) still releases the correct slot.
class LockdepCriticalSection
{
  public:
    LockdepCriticalSection()
    {
        u64 f;
        asm volatile("pushfq; pop %0" : "=r"(f)::"memory");
        m_rflags = f;
        arch::Cli();
        m_slot = CurrentLockdepSlot();
        PerCpuHeld& slot = g_per_cpu[m_slot];
        m_was_busy = (slot.in_lockdep != 0);
        slot.in_lockdep = 1;
    }

    ~LockdepCriticalSection()
    {
        g_per_cpu[m_slot].in_lockdep = m_was_busy ? 1u : 0u;
        if ((m_rflags & kRflagsIf) != 0)
        {
            arch::Sti();
        }
    }

    bool already_inside() const { return m_was_busy; }
    u32 slot() const { return m_slot; }

    LockdepCriticalSection(const LockdepCriticalSection&) = delete;
    LockdepCriticalSection& operator=(const LockdepCriticalSection&) = delete;

  private:
    u64 m_rflags = 0;
    u32 m_slot = 0;
    bool m_was_busy = false;
};

} // namespace

void LockdepRegisterClass(LockClass id, const char* name, LockKind kind)
{
    if (!ValidClass(id))
    {
        return;
    }
    LockdepCriticalSection cs;
    const char* prev = __atomic_load_n(&g_class_names[id], __ATOMIC_ACQUIRE);
    if (prev != nullptr && name != nullptr && !NamesEqual(prev, name))
    {
        // Two LockClass constants share one id: their edges would silently
        // merge (lost-slot collision). The CI gate fails on this line.
        WriteLockdepLine("[W] lockdep : class id collision old=", prev, " new=", name);
    }
    __atomic_store_n(&g_class_names[id], name, __ATOMIC_RELEASE);
    __atomic_store_n(&g_class_kinds[id], static_cast<u8>(kind), __ATOMIC_RELEASE);
}

const char* LockdepClassName(LockClass id)
{
    if (!ValidClass(id))
    {
        return "?";
    }
    const char* name = __atomic_load_n(&g_class_names[id], __ATOMIC_ACQUIRE);
    return (name != nullptr) ? name : "?";
}

LockKind LockdepClassKind(LockClass id)
{
    if (!ValidClass(id))
    {
        return LockKind::Sleep;
    }
    return static_cast<LockKind>(__atomic_load_n(&g_class_kinds[id], __ATOMIC_ACQUIRE));
}

bool LockdepHasEdge(LockClass from, LockClass to)
{
    if (!ValidClass(from) || !ValidClass(to))
    {
        return false;
    }
    return HasEdge(from, to);
}

void LockdepBeforeAcquire(LockClass id)
{
    if (!ValidClass(id))
    {
        return;
    }
    LockdepCriticalSection cs;
    if (cs.already_inside())
    {
        return; // Recursive entry — ignore.
    }
    PerCpuHeld& slot = g_per_cpu[cs.slot()];

    // Cross-kind walk: a Sleep acquire is unsafe if any held lock
    // is Spin / Irq (the Spin acquire path keeps interrupts off and
    // the Sleep acquire may yield). Same fix-stays-quiet contract
    // as the inversion warning above: raw serial to avoid routing
    // through klog → Fat32 → sched while a held spinlock is still
    // on the per-CPU stack on this CPU. One WARN per occurrence,
    // counter is saturating.
    const LockKind new_kind = static_cast<LockKind>(__atomic_load_n(&g_class_kinds[id], __ATOMIC_ACQUIRE));
    if (new_kind == LockKind::Sleep)
    {
        for (u32 i = 0; i < slot.depth; ++i)
        {
            const LockClass held = slot.stack[i];
            if (held == kLockClassUnclassified || held == id)
            {
                continue;
            }
            const LockKind held_kind = static_cast<LockKind>(__atomic_load_n(&g_class_kinds[held], __ATOMIC_ACQUIRE));
            if (held_kind == LockKind::Spin || held_kind == LockKind::Irq)
            {
                (void)util::SatAtomicAdd<u64>(&g_kind_violations, 1);
                WriteLockdepLine("[W] lockdep : kind-cross violation acquiring sleep-class=", LockdepClassName(id),
                                 " while holding spin-class=", LockdepClassName(held));
                break; // one report per acquire; the held set may
                       // hold several spin locks but the offence
                       // and the fix are the same.
            }
        }
    }

    for (u32 i = 0; i < slot.depth; ++i)
    {
        const LockClass held = slot.stack[i];
        if (held == id)
        {
            // Same class re-acquired. Either recursive (which the
            // primitives forbid by contract) or a same-class
            // false-positive across two distinct instances. Skip;
            // don't record a self-edge.
            continue;
        }

        // Record forward edge "held -> id".
        SetEdge(held, id);

        // Cycle check: if `id -> held` was previously recorded,
        // that's an inversion.
        if (HasEdge(id, held))
        {
            (void)util::SatAtomicAdd<u64>(&g_inversions, 1);
            // Raw serial (not KLOG_*) for the same reason as
            // LockdepBeforeRelease's warning: LockdepBeforeAcquire is
            // called from inside SpinLockAcquire / MutexLock with the
            // held-set already populated, and a KLOG warn here would
            // route through Tee -> klog_persist -> Fat32 ->
            // sched::MutexLock and self-deadlock on whichever held
            // lock the inversion is being reported against. The diag
            // stays visible without re-entering any lock-taking
            // subsystem.
            WriteLockdepLine(kInversionPrefix, LockdepClassName(id), kInversionMid, LockdepClassName(held));
            // One-shot-per-class-pair symbolized backtrace. An
            // inversion's class names alone rarely identify the
            // offending path (many call sites take the same lock);
            // the stack at first occurrence does. Bounded to one
            // dump per ordered (held,id) pair via a small seen-set
            // so a hot inversion can't flood the console — the
            // first dump carries all the diagnostic value.
            MaybeDumpInversionStack(held, id);
            if (__atomic_load_n(&g_promote_to_panic, __ATOMIC_RELAXED))
            {
                // Re-entry guard above keeps this Panic from
                // recursing through the lockdep hooks; the panic
                // path itself disables further classification.
                core::Panic("lockdep", "inversion (promote-to-panic enabled)");
            }
        }
    }
}

void LockdepAfterAcquire(LockClass id)
{
    if (!ValidClass(id))
    {
        return;
    }
    LockdepCriticalSection cs;
    if (cs.already_inside())
    {
        return;
    }
    PerCpuHeld& slot = g_per_cpu[cs.slot()];

    if (slot.depth >= kLockdepHeldMax)
    {
        // Raw serial + one-shot via an atomic flag — same rationale as
        // the other lockdep warnings: KLOG_ONCE_WARN would cycle
        // through klog persistence + FAT32 + sched::MutexLock while
        // the just-attempted spinlock acquire is still claiming the
        // ticket on this CPU, deadlocking on g_sched_lock.
        static constinit bool s_warned = false;
        if (!__atomic_exchange_n(&s_warned, true, __ATOMIC_RELAXED))
        {
            arch::SerialWrite("[W] lockdep : held-stack overflow; dropping deepest lock\n");
        }
        return;
    }
    slot.stack[slot.depth++] = id;
}

void LockdepBeforeRelease(LockClass id)
{
    if (!ValidClass(id))
    {
        return;
    }
    LockdepCriticalSection cs;
    if (cs.already_inside())
    {
        return;
    }
    PerCpuHeld& slot = g_per_cpu[cs.slot()];

    // Find topmost match and remove. Allows out-of-order release
    // (lock A held longer than lock B but A released first).
    for (i32 i = static_cast<i32>(slot.depth) - 1; i >= 0; --i)
    {
        if (slot.stack[i] == id)
        {
            for (u32 j = static_cast<u32>(i); j + 1 < slot.depth; ++j)
            {
                slot.stack[j] = slot.stack[j + 1];
            }
            --slot.depth;
            return;
        }
    }
    // Release without prior acquire — likely a missed BeforeAcquire
    // hook on the matching path, OR the held-stack lost the entry to
    // the documented per-task vs global-storage hazard (see Roadmap
    // "Lockdep held-set must be per-task"). MUST use raw serial here:
    // we are called from inside SpinLockRelease BEFORE the ticket
    // advances, with g_sched_lock still held by THIS CPU on the
    // hot path (release of the lock-pass g_sched_lock by
    // SchedFinishTaskSwitch is the loudest example). A KLOG_WARN_S
    // would route through Tee -> klog_persist -> Fat32CreateAtPath
    // -> Fat32Guard -> sched::MutexLock -> SpinLockAcquire(g_sched_lock)
    // and self-deadlock on the still-held sched lock — repro'd by
    // gui-fuzz.sh ~10% of debug-preset runs as
    //     [spinlock] SELF-DEADLOCK lock=... class="sched"
    //     recursive_acquire_rip=MutexLock+...
    //     original_acquire_rip=SchedSleepTicks+...
    // The raw-serial form keeps the diagnostic visible without
    // re-entering any lock-taking subsystem.
    arch::SerialWrite("[W] lockdep : release with no matching held entry class=");
    const char* name = LockdepClassName(id);
    arch::SerialWrite(name != nullptr ? name : "<unnamed>");
    arch::SerialWrite("\n");
}

u32 LockdepHeldSnapshot(LockClass* out, u32 cap)
{
    if (out == nullptr)
        return 0;
    LockdepCriticalSection cs;
    if (cs.already_inside())
        return 0;
    PerCpuHeld& slot = g_per_cpu[cs.slot()];
    u32 d = slot.depth;
    if (d > cap)
        d = cap;
    for (u32 i = 0; i < d; ++i)
        out[i] = slot.stack[i];
    return d;
}

void LockdepHeldRestore(const LockClass* in, u32 depth)
{
    LockdepCriticalSection cs;
    if (cs.already_inside())
        return;
    PerCpuHeld& slot = g_per_cpu[cs.slot()];
    if (depth > kLockdepHeldMax)
        depth = kLockdepHeldMax;
    for (u32 i = 0; i < depth; ++i)
        slot.stack[i] = (in != nullptr) ? in[i] : kLockClassUnclassified;
    slot.depth = depth;
}

u32 LockdepHeldDepthForCpu(u32 cpu_id)
{
    const u32 slot = LockdepClampCpuSlot(cpu_id, kLockdepCpuMax);
    return __atomic_load_n(&g_per_cpu[slot].depth, __ATOMIC_RELAXED);
}

u32 LockdepHeldSnapshotForCpu(u32 cpu_id, LockClass* out, u32 cap)
{
    if (out == nullptr || cap == 0)
    {
        return 0;
    }
    const u32 slot_idx = LockdepClampCpuSlot(cpu_id, kLockdepCpuMax);
    LockdepCriticalSection cs;
    if (cs.already_inside())
    {
        return 0;
    }
    const PerCpuHeld& slot = g_per_cpu[slot_idx];
    u32 d = __atomic_load_n(&slot.depth, __ATOMIC_RELAXED);
    if (d > kLockdepHeldMax)
    {
        d = kLockdepHeldMax;
    }
    if (d > cap)
    {
        d = cap;
    }
    for (u32 i = 0; i < d; ++i)
    {
        out[i] = slot.stack[i];
    }
    return d;
}

u64 LockdepInversionsDetected()
{
    return __atomic_load_n(&g_inversions, __ATOMIC_RELAXED);
}

u64 LockdepKindViolations()
{
    return __atomic_load_n(&g_kind_violations, __ATOMIC_RELAXED);
}

u64 LockdepAssertHeldFailures()
{
    return __atomic_load_n(&g_assert_held_failures, __ATOMIC_RELAXED);
}

void LockdepAssertHeld(LockClass class_id, const char* file, int line)
{
    if (!ValidClass(class_id))
    {
        return;
    }
    bool present = false;
    {
        LockdepCriticalSection cs;
        if (cs.already_inside())
        {
            // Re-entry through a hook (the calling acquire's own
            // path) — the held stack is in flux. The contract of
            // LOCKDEP_ASSERT_HELD is "at function entry, the
            // caller's static held set covers class_id"; the
            // recursive-entry case is not the entry, so skip
            // silently rather than emit a false negative.
            return;
        }
        const PerCpuHeld& slot = g_per_cpu[cs.slot()];
        for (u32 i = 0; i < slot.depth; ++i)
        {
            if (slot.stack[i] == class_id)
            {
                present = true;
                break;
            }
        }
    }
    if (present)
    {
        return;
    }
    (void)util::SatAtomicAdd<u64>(&g_assert_held_failures, 1);
    // Raw serial — same routing-deadlock rationale as the other
    // lockdep hooks. The assert may fire deep inside a critical
    // section; KLOG_WARN would re-enter sched / Fat32 and
    // self-deadlock against a still-held spinlock.
    arch::SerialWrite("[W] lockdep : LOCKDEP_ASSERT_HELD failed class=");
    const char* name = LockdepClassName(class_id);
    arch::SerialWrite(name != nullptr ? name : "<unnamed>");
    arch::SerialWrite(" at ");
    arch::SerialWrite(file != nullptr ? file : "<no-file>");
    arch::SerialWrite(":");
    arch::SerialWriteHex(static_cast<u64>(line));
    arch::SerialWrite("\n");
    KBP_PROBE_V(::duetos::debug::ProbeId::kLockdepAssertHeldFailed, static_cast<u64>(class_id));
}

void LockdepDumpHeldSets()
{
    // Panic-safe: take the lockdep critical section so we observe a
    // consistent snapshot, but degrade gracefully if a peer CPU is
    // already inside the hook (we still emit the header so the
    // banner is grep-able). Use raw serial throughout — klog locks
    // are off-limits in panic context.
    LockdepCriticalSection cs;
    arch::SerialWrite("[panic] --- lockdep held sets ---\n");
    if (cs.already_inside())
    {
        arch::SerialWrite("  (lockdep critical section busy — skipping snapshot)\n");
        return;
    }
    const PerCpuHeld& slot = g_per_cpu[cs.slot()];
    if (slot.depth == 0)
    {
        arch::SerialWrite("  (none held on this CPU / task)\n");
        return;
    }
    arch::SerialWrite("  depth=");
    arch::SerialWriteHex(static_cast<u64>(slot.depth));
    arch::SerialWrite(" (deepest first):\n");
    // Walk top-down (most recently acquired first) — that's the
    // lock whose critical section the panicking code was inside,
    // usually the one that points at the bug.
    for (i32 i = static_cast<i32>(slot.depth) - 1; i >= 0; --i)
    {
        const LockClass cid = slot.stack[i];
        const LockKind kind = static_cast<LockKind>(g_class_kinds[cid]);
        const char* kind_str = (kind == LockKind::Sleep)  ? "sleep"
                               : (kind == LockKind::Irq)  ? "irq"
                               : (kind == LockKind::Spin) ? "spin"
                                                          : "?";
        arch::SerialWrite("    [");
        arch::SerialWriteHex(static_cast<u64>(i));
        arch::SerialWrite("] class=");
        arch::SerialWrite(LockdepClassName(cid));
        arch::SerialWrite(" kind=");
        arch::SerialWrite(kind_str);
        arch::SerialWrite(" id=");
        arch::SerialWriteHex(static_cast<u64>(cid));
        arch::SerialWrite("\n");
    }
}

void LockdepSetPromoteToPanic(bool enabled)
{
    __atomic_store_n(&g_promote_to_panic, enabled, __ATOMIC_RELAXED);
}

bool LockdepPromoteToPanic()
{
    return __atomic_load_n(&g_promote_to_panic, __ATOMIC_RELAXED);
}

u64 LockdepEdgesRecorded()
{
    return __atomic_load_n(&g_edges_recorded, __ATOMIC_RELAXED);
}

void LockdepRegisterCanonicalClasses()
{
    // SpinLock-backed classes (`sync::SpinLock`). These are held
    // with IRQs off and must not yield. The wifi mutex docstring
    // in the header is stale (says "WiFi driver mutex") — its
    // implementation in `kernel/net/wifi.cpp` uses `sync::SpinLock`,
    // hence `LockKind::Spin` here.
    LockdepRegisterClass(kLockClassSched, "sched", LockKind::Spin);
    LockdepRegisterClass(kLockClassKObject, "kobject", LockKind::Spin);
    LockdepRegisterClass(kLockClassKStack, "kstack", LockKind::Spin);
    LockdepRegisterClass(kLockClassPciConfig, "pci-config", LockKind::Spin);
    LockdepRegisterClass(kLockClassBreakpoints, "breakpoints", LockKind::Spin);
    LockdepRegisterClass(kLockClassCleanroomTrace, "cleanroom-trace", LockKind::Spin);
    LockdepRegisterClass(kLockClassWifi, "wifi", LockKind::Spin);
    LockdepRegisterClass(kLockClassSchedRunq, "sched-runq", LockKind::Spin);
    LockdepRegisterClass(kLockClassSmn, "smn", LockKind::Spin);
    LockdepRegisterClass(kLockClassServiceLifecycle, "service-lifecycle", LockKind::Spin);
    LockdepRegisterClass(kLockClassGuiSendService, "gui-send-service", LockKind::Spin);
    LockdepRegisterClass(kLockClassGuiSendTransaction, "gui-send-transaction", LockKind::Spin);
    LockdepRegisterClass(kLockClassPipePool, "pipe-pool", LockKind::Spin);
    LockdepRegisterClass(kLockClassNetSocket, "net-socket", LockKind::Spin);
    LockdepRegisterClass(kLockClassNetTcb, "net-tcb", LockKind::Spin);
    LockdepRegisterClass(kLockClassNetInterface, "net-interface", LockKind::Spin);
    LockdepRegisterClass(kLockClassNetArp, "net-arp", LockKind::Spin);
    LockdepRegisterClass(kLockClassPaging, "paging", LockKind::Spin);
    LockdepRegisterClass(kLockClassIoUring, "io-uring", LockKind::Spin);
    LockdepRegisterClass(kLockClassShellHistory, "shell-history", LockKind::Spin);
    LockdepRegisterClass(kLockClassNetHttpPool, "net-http-pool", LockKind::Spin);
    LockdepRegisterClass(kLockClassNetHttpCache, "net-http-cache", LockKind::Spin);
    LockdepRegisterClass(kLockClassBrowserHttpGen, "browser-http-gen", LockKind::Spin);
    LockdepRegisterClass(kLockClassCgroup, "cgroup", LockKind::Spin);
    LockdepRegisterClass(kLockClassCgroupSidecar, "cgroup-sidecar", LockKind::Spin);
    // sched::Mutex-backed classes — may yield, may be held across
    // context switches; tagged as Sleep so the cross-kind rule
    // permits acquiring a Spin lock while one is held but not the
    // reverse.
    LockdepRegisterClass(kLockClassFat32Mount, "fat32-mount", LockKind::Sleep);
    LockdepRegisterClass(kLockClassFat32, "fat32", LockKind::Sleep);
    LockdepRegisterClass(kLockClassExfat, "exfat", LockKind::Sleep);
    LockdepRegisterClass(kLockClassCompositor, "compositor", LockKind::Sleep);
    // IPC / process / service-ingress / workpool classes.
    LockdepRegisterClass(kLockClassHandleTable, "handle-table", LockKind::Spin);
    LockdepRegisterClass(kLockClassObjectTransfer, "object-transfer", LockKind::Spin);
    LockdepRegisterClass(kLockClassChannelCore, "channel-core", LockKind::Spin);
    LockdepRegisterClass(kLockClassChannelEpoch, "channel-epoch", LockKind::Spin);
    LockdepRegisterClass(kLockClassMessageRing, "message-ring", LockKind::Spin);
    LockdepRegisterClass(kLockClassServiceDirectory, "service-directory", LockKind::Spin);
    LockdepRegisterClass(kLockClassServiceEndpointOwner, "service-endpoint-owner", LockKind::Spin);
    LockdepRegisterClass(kLockClassServiceEndpointIngress, "service-endpoint-ingress", LockKind::Spin);
    LockdepRegisterClass(kLockClassServiceControlIngress, "service-control-ingress", LockKind::Spin);
    LockdepRegisterClass(kLockClassJob, "job", LockKind::Spin);
    LockdepRegisterClass(kLockClassThreadGroup, "thread-group", LockKind::Spin);
    LockdepRegisterClass(kLockClassResourceDomain, "resource-domain", LockKind::Spin);
    LockdepRegisterClass(kLockClassNamedKObjects, "named-kobjects", LockKind::Spin);
    LockdepRegisterClass(kLockClassProcLinuxSigqueue, "proc-linux-sigqueue", LockKind::Spin);
    LockdepRegisterClass(kLockClassProcLinuxCwd, "proc-linux-cwd", LockKind::Spin);
    LockdepRegisterClass(kLockClassProcSecurityState, "proc-security-state", LockKind::Spin);
    LockdepRegisterClass(kLockClassProcDllLoad, "proc-dll-load", LockKind::Sleep);
    LockdepRegisterClass(kLockClassProcWin32Heap, "proc-win32-heap", LockKind::Sleep);
    LockdepRegisterClass(kLockClassWorkPoolLane, "workpool-lane", LockKind::Sleep);
    LockdepRegisterClass(kLockClassWorkPoolInner, "workpool-inner", LockKind::Sleep);
    LockdepRegisterClass(kLockClassVfsQuota, "vfs-quota", LockKind::Sleep);
    LockdepRegisterClass(kLockClassFileLocks, "file-locks", LockKind::Spin);
    LockdepRegisterClass(kLockClassLinuxVfork, "linux-vfork", LockKind::Spin);
}

void LockdepReset()
{
    // Wipe the per-CPU held-class stacks first so an in-flight
    // acquire doesn't try to release into a half-cleared state.
    // Also clear the re-entry flag in case a previous panic left
    // it stuck (the destructor would have restored it, but a
    // hard-halt path can skip the destructor).
    for (u32 cpu = 0; cpu < kLockdepCpuMax; ++cpu)
    {
        for (u32 i = 0; i < kLockdepHeldMax; ++i)
        {
            g_per_cpu[cpu].stack[i] = kLockClassUnclassified;
        }
        g_per_cpu[cpu].depth = 0;
        g_per_cpu[cpu].in_lockdep = 0;
    }
    // Clear the edge matrix and counters.
    for (u32 i = 0; i < kLockClassMax; ++i)
    {
        for (u32 j = 0; j < kLockClassMax / 8; ++j)
        {
            g_edges[i][j] = 0;
        }
    }
    // Wipe per-class kind tags so a fresh registration cycle picks
    // up its kind explicitly rather than inheriting a stale one.
    for (u32 i = 0; i < kLockClassMax; ++i)
    {
        g_class_kinds[i] = static_cast<u8>(LockKind::Sleep);
    }
    g_inversions = 0;
    g_edges_recorded = 0;
    g_kind_violations = 0;
    g_assert_held_failures = 0;
    g_promote_to_panic = false;
}

namespace
{

[[noreturn]] void PanicLd(const char* what)
{
    core::Panic("sync/lockdep self-test", what);
}

constexpr LockClass kStA = 0xFE;
constexpr LockClass kStB = 0xFD;

} // namespace

// Reads CurrentLockdepSlot() between calls with IRQs on. Safe: the only
// caller is the boot self-test, which runs before TimerInit / SchedInit,
// so nothing can preempt or migrate it between those reads.
void LockdepSelfTest()
{
    arch::SerialWrite("[sync] lockdep self-test: register / acquire / inversion detection\n");

    LockdepRegisterClass(kStA, "selftest-A");
    LockdepRegisterClass(kStB, "selftest-B");

    if (LockdepClassName(kStA) == nullptr)
    {
        PanicLd("Class name not registered");
    }

    const u64 baseline_inversions = LockdepInversionsDetected();

    // (1) Good order: acquire A, then B, while held.
    LockdepBeforeAcquire(kStA);
    LockdepAfterAcquire(kStA);
    LockdepBeforeAcquire(kStB);
    LockdepAfterAcquire(kStB);
    if (LockdepInversionsDetected() != baseline_inversions)
    {
        PanicLd("Inversion fired on first acquire pair");
    }
    LockdepBeforeRelease(kStB);
    LockdepBeforeRelease(kStA);
    if (g_per_cpu[CurrentLockdepSlot()].depth != 0)
    {
        PanicLd("Held depth not zero after balanced release");
    }

    // (2) Inverted order: acquire B, then A. Inversion MUST fire
    // because edge A->B was recorded in step 1 and now B->A would
    // create the cycle.
    LockdepBeforeAcquire(kStB);
    LockdepAfterAcquire(kStB);
    LockdepBeforeAcquire(kStA); // <-- inversion expected here
    LockdepAfterAcquire(kStA);
    if (LockdepInversionsDetected() != baseline_inversions + 1)
    {
        PanicLd("Inversion not detected on B-then-A");
    }
    LockdepBeforeRelease(kStA);
    LockdepBeforeRelease(kStB);

    // (3) Unclassified path is a no-op (must not push, must not
    // walk graph).
    const u64 inv_before_unclassified = LockdepInversionsDetected();
    const u64 edges_before_unclassified = LockdepEdgesRecorded();
    LockdepBeforeAcquire(kLockClassUnclassified);
    LockdepAfterAcquire(kLockClassUnclassified);
    LockdepBeforeRelease(kLockClassUnclassified);
    if (LockdepInversionsDetected() != inv_before_unclassified)
    {
        PanicLd("Unclassified acquire mutated inversion counter");
    }
    if (LockdepEdgesRecorded() != edges_before_unclassified)
    {
        PanicLd("Unclassified acquire recorded edges");
    }
    if (g_per_cpu[CurrentLockdepSlot()].depth != 0)
    {
        PanicLd("Unclassified acquire pushed onto held stack");
    }

    // (4) Held-stack overflow guard: push kLockdepHeldMax distinct
    // classes, then push one more — should warn-once and skip,
    // not corrupt memory.
    static_assert(kLockdepHeldMax + 2 < kLockClassMax, "test scratch range exhausted");
    for (u32 i = 0; i < kLockdepHeldMax; ++i)
    {
        const auto cid = static_cast<LockClass>(0x40 + i);
        LockdepBeforeAcquire(cid);
        LockdepAfterAcquire(cid);
    }
    if (g_per_cpu[CurrentLockdepSlot()].depth != kLockdepHeldMax)
    {
        PanicLd("Held stack did not fill to kLockdepHeldMax");
    }
    const auto overflow_cid = static_cast<LockClass>(0x40 + kLockdepHeldMax);
    LockdepBeforeAcquire(overflow_cid);
    LockdepAfterAcquire(overflow_cid); // Should warn + skip.
    if (g_per_cpu[CurrentLockdepSlot()].depth != kLockdepHeldMax)
    {
        PanicLd("Overflow push silently exceeded held-stack cap");
    }
    // Drain.
    for (i32 i = static_cast<i32>(kLockdepHeldMax) - 1; i >= 0; --i)
    {
        const auto cid = static_cast<LockClass>(0x40 + i);
        LockdepBeforeRelease(cid);
    }
    if (g_per_cpu[CurrentLockdepSlot()].depth != 0)
    {
        PanicLd("Held stack not empty after drain");
    }

    // (5) Per-CPU isolation check (B2-followup Step 3a): pushing onto the
    // current CPU's slot must leave every peer slot untouched.
    const u32 self_slot = CurrentLockdepSlot();
    LockdepBeforeAcquire(kStA);
    LockdepAfterAcquire(kStA);
    if (LockdepHeldDepthForCpu(self_slot) != 1)
    {
        PanicLd("Current CPU held depth != 1 after acquire");
    }
    for (u32 cpu = 0; cpu < kLockdepCpuMax; ++cpu)
    {
        if (cpu == self_slot)
        {
            continue;
        }
        if (LockdepHeldDepthForCpu(cpu) != 0)
        {
            PanicLd("Peer CPU lockdep slot contaminated by current CPU acquire");
        }
    }
    LockdepBeforeRelease(kStA);

    arch::SerialWrite("[sync] lockdep self-test OK (inversion detected, overflow safe, per-CPU isolated).\n");
}

namespace
{

// Scratch class IDs for the kind-class self-test. Chosen well
// above the canonical 0x01..0x0F range and the regular self-test's
// 0xFE / 0xFD scratch pair so a partially-run self-test can't have
// left stale state behind on these slots.
constexpr LockClass kStKindSpinA = 0xF0;
constexpr LockClass kStKindSleepB = 0xF1;
constexpr LockClass kStKindSpinC = 0xF2;
constexpr LockClass kStKindSleepD = 0xF3;
constexpr LockClass kStKindAssertE = 0xF4;

} // namespace

void LockdepKindClassSelfTest()
{
    arch::SerialWrite("[sync] lockdep kind-class self-test: cross-kind + assert-held\n");

    LockdepRegisterClass(kStKindSpinA, "selftest-spin-A", LockKind::Spin);
    LockdepRegisterClass(kStKindSleepB, "selftest-sleep-B", LockKind::Sleep);
    LockdepRegisterClass(kStKindSpinC, "selftest-spin-C", LockKind::Spin);
    LockdepRegisterClass(kStKindSleepD, "selftest-sleep-D", LockKind::Sleep);
    LockdepRegisterClass(kStKindAssertE, "selftest-assert-E", LockKind::Sleep);

    if (LockdepClassKind(kStKindSpinA) != LockKind::Spin)
    {
        PanicLd("Spin kind not recorded for A");
    }
    if (LockdepClassKind(kStKindSleepB) != LockKind::Sleep)
    {
        PanicLd("Sleep kind not recorded for B");
    }

    const u64 baseline_kind = LockdepKindViolations();
    const u64 baseline_assert = LockdepAssertHeldFailures();

    // (1) Legal: acquire Sleep B then Spin A. Spin-while-holding-
    // Sleep is fine (the Spin acquire does not yield); no
    // violation expected.
    LockdepBeforeAcquire(kStKindSleepB);
    LockdepAfterAcquire(kStKindSleepB);
    LockdepBeforeAcquire(kStKindSpinA);
    LockdepAfterAcquire(kStKindSpinA);
    if (LockdepKindViolations() != baseline_kind)
    {
        PanicLd("Sleep-then-Spin acquire reported a kind-cross violation");
    }
    LockdepBeforeRelease(kStKindSpinA);
    LockdepBeforeRelease(kStKindSleepB);

    // (2) Illegal: acquire Spin C then Sleep D. Sleep-while-holding-
    // Spin can yield with IRQs off — violation must fire exactly
    // once. Note this also records a forward inversion-test edge
    // (Spin C -> Sleep D); we don't care about inversions here,
    // only the kind counter.
    LockdepBeforeAcquire(kStKindSpinC);
    LockdepAfterAcquire(kStKindSpinC);
    LockdepBeforeAcquire(kStKindSleepD); // <-- violation expected
    LockdepAfterAcquire(kStKindSleepD);
    if (LockdepKindViolations() != baseline_kind + 1)
    {
        PanicLd("Spin-then-Sleep acquire did not report a kind-cross violation");
    }
    LockdepBeforeRelease(kStKindSleepD);
    LockdepBeforeRelease(kStKindSpinC);

    // (3a) LOCKDEP_ASSERT_HELD against a held class: no warn,
    // counter unchanged.
    LockdepBeforeAcquire(kStKindAssertE);
    LockdepAfterAcquire(kStKindAssertE);
    LOCKDEP_ASSERT_HELD(kStKindAssertE);
    if (LockdepAssertHeldFailures() != baseline_assert)
    {
        PanicLd("LOCKDEP_ASSERT_HELD fired for a held class");
    }
    LockdepBeforeRelease(kStKindAssertE);

    // (3b) LOCKDEP_ASSERT_HELD against a NOT-held class: warn
    // fires, counter advances by 1.
    LOCKDEP_ASSERT_HELD(kStKindAssertE);
    if (LockdepAssertHeldFailures() != baseline_assert + 1)
    {
        PanicLd("LOCKDEP_ASSERT_HELD did not fire for a not-held class");
    }

    if (g_per_cpu[CurrentLockdepSlot()].depth != 0)
    {
        PanicLd("Held depth not zero after kind-class self-test cleanup");
    }

    // Structural sentinel — emit a single grep-able PASS line.
    // The two new counters are at their baseline values from the
    // operator's perspective (the +1 each above is from the test
    // exercising the failure path), so a steady boot's lockdep
    // inspect remains clean for actual code; CI greps this exact
    // string to confirm the test ran.
    arch::SerialWrite("[lockdep] kind-class self-test OK\n");
}

} // namespace duetos::sync
