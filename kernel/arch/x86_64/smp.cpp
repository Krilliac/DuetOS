#include "arch/x86_64/smp.h"
#include "arch/x86_64/kpti.h"

#include "arch/x86_64/acpi_wakeup.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/delay.h"
#include "arch/x86_64/fpu.h"
#include "arch/x86_64/gdt.h"
#include "arch/x86_64/idt.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/pat.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "arch/x86_64/traps.h"

#include "acpi/acpi.h"
#include "cpu/cpuhp.h"
#include "cpu/ipi_call.h"
#include "cpu/percpu.h"
#include "debug/probes.h"
#include "diag/tlb_history.h"
#include "drivers/watchdog/watchdog.h"
#include "log/klog.h"
#include "core/panic.h"
#include "cpu/percpu.h"
#include "cpu/topology.h"
#include "debug/breakpoints.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/kstack.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "sched/idle.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/string.h"
#include "diag/fix_journal.h"

// Linker-emitted symbols for the trampoline image (see ap_trampoline.S).
// Declared at file scope (outside any namespace) so the linker matches
// the unmangled .S labels; qualified types because `u8` lives inside
// duetos::.
extern "C" const duetos::u8 ap_trampoline_start[];
extern "C" const duetos::u8 ap_trampoline_end[];

namespace duetos::arch
{

namespace
{

// Parameter-block offsets — MUST match the `.set OFF_*` values in
// ap_trampoline.S. Changing one without the other wedges the AP into
// reading zero / random parameters.
constexpr u64 kOffCapturedToken = 0xFCC;
constexpr u64 kOffParkedToken = 0xFD0;
constexpr u64 kOffReadyToken = 0xFD4;
constexpr u64 kOffCpuId = 0xFD8;
constexpr u64 kOffAttemptToken = 0xFDC;
constexpr u64 kOffEntry = 0xFE0;
constexpr u64 kOffStack = 0xFE8;
constexpr u64 kOffPml4 = 0xFF0;

constexpr duetos::mm::PhysAddr kTrampolinePhys = 0x8000;
constexpr u32 kMaxAps = acpi::kMaxCpus - 1;

// Per-AP persistent state, indexed by cpu_id (1..N). BSP is slot 0
// and uses the static g_bsp_percpu in cpu/percpu.cpp; APs each get a
// heap-allocated PerCpu whose pointer is cached here so the AP's C++
// entry can find its own struct by cpu_id.
constinit cpu::PerCpu* g_ap_percpus[acpi::kMaxCpus] = {};

// Per-AP GDT bundle (GDT clone + Tss + 3 IST stacks). Allocated by
// AllocateApGdt during SmpStartAps; consumed by ApEntryFromTrampoline
// via LoadGdtForCurrent. Indexed by cpu_id like g_ap_percpus.
constinit ApGdtBundle* g_ap_gdt_bundles[acpi::kMaxCpus] = {};
// Persistent per-AP bootstrap stack top (kernel VA), saved at initial
// SmpStartAps so SmpResumeApsAfterS3 reuses the existing guard-paged
// stack across S3 cycles instead of leaking 128 KiB per AP per suspend.
constinit u64 g_ap_bootstrap_stack_tops[acpi::kMaxCpus] = {};
// Physical address of the isolated low-memory PT created by
// LockDownBootLowIdentityMap (0 if OOM kept the early identity map).
// SmpResumeApsAfterS3 temporarily maps 0x8000 here during INIT-SIPI-SIPI
// and clears it immediately after APs rejoin.
constinit mm::PhysAddr g_low_identity_pt_phys = 0;

// SMP S3 park/resume coordination state.
constinit SmpS3State g_s3_state = {};
constinit u64 g_ap_s3_park_requested[acpi::kMaxCpus] = {};
constinit u64 g_ap_s3_parked[acpi::kMaxCpus] = {};

constinit u64 g_cpus_online = 1;  // BSP always counted
constinit u32 g_cpu_id_limit = 1; // 1 + max cpu_id ever bound (so iteration covers BSP + every AP slot used)

// Per-slot admission is persistent kernel memory, unlike the shared
// trampoline parameter block. An AP first publishes that it has captured
// the mutable stack/id/token parameters, then waits here for permission to
// initialize. After CPUHP succeeds it publishes ready and waits for the BSP
// to make the slot schedulable. A timed-out AP therefore cannot enter the
// scheduler merely because it woke after SmpStartAps stopped waiting.
constinit u32 g_ap_admission[acpi::kMaxCpus] = {};
constinit u32 g_ap_attempt_generation = 1;

constexpr u32 kApTokenCpuBits = 8;
constexpr u32 kApTokenCpuMask = (1u << kApTokenCpuBits) - 1u;
constexpr u32 kApGatePhaseMask = 0xC0000000u;
constexpr u32 kApGateInitialize = 0x40000000u;
constexpr u32 kApGateRun = 0x80000000u;
constexpr u32 kApGateReject = 0xC0000000u;
constexpr u32 kApReadyFailure = 0x80000000u;

static_assert(acpi::kMaxCpus <= (1u << kApTokenCpuBits), "AP token must retain the complete cpu_id");

constexpr u32 MakeApAttemptToken(u32 generation, u32 cpu_id)
{
    return (generation << kApTokenCpuBits) | cpu_id;
}

constexpr bool ApAttemptTokenMatchesCpu(u32 token, u32 cpu_id)
{
    return token != 0 && (token & kApGatePhaseMask) == 0 && (token & kApTokenCpuMask) == cpu_id;
}

constexpr u32 ApGateValue(u32 token, u32 phase)
{
    return token | phase;
}

// Compile-time hostile cases for the generation/slot encoding. A stale
// generation for the same slot and the same generation for a different slot
// must both be distinct, and none may alias an admission phase.
static_assert(MakeApAttemptToken(1, 3) != MakeApAttemptToken(2, 3));
static_assert(MakeApAttemptToken(1, 2) != MakeApAttemptToken(1, 3));
static_assert(ApAttemptTokenMatchesCpu(MakeApAttemptToken(1, 3), 3));
static_assert(!ApAttemptTokenMatchesCpu(MakeApAttemptToken(1, 3), 2));
static_assert(ApGateValue(MakeApAttemptToken(1, 3), kApGateInitialize) !=
              ApGateValue(MakeApAttemptToken(1, 3), kApGateRun));

// LAPIC ICR low-half fields. The ICR register layout itself
// (offsets / the x2APIC MSR / delivery-status polling) is owned by
// lapic.cpp's LapicSendIcr; smp.cpp only composes the command bits.
constexpr u32 kIcrDeliveryInit = 5U << 8;
constexpr u32 kIcrDeliveryStartup = 6U << 8;
constexpr u32 kIcrLevelAssert = 1U << 14;

inline void WriteMsrGsBase(u64 value)
{
    const u32 lo = static_cast<u32>(value & 0xFFFFFFFF);
    const u32 hi = static_cast<u32>(value >> 32);
    asm volatile("wrmsr" : : "c"(0xC0000101u), "a"(lo), "d"(hi));
}

// IA32_KERNEL_GS_BASE (MSR 0xC0000102) is the swapgs target: when ring-3
// runs SYSCALL into the kernel, `swapgs` atomically swaps GS_BASE with
// IA32_KERNEL_GS_BASE so the kernel sees its per-CPU pointer in GS while
// userland sees its own (typically TLS) value. The BSP programs this in
// linux::SyscallInit; the APs need the equivalent set HERE before any
// syscall path can fire. Without it, the first `swapgs` on an AP loads
// zero into GS_BASE and the next gs-relative load triple-faults.
inline void WriteMsrKernelGsBase(u64 value)
{
    const u32 lo = static_cast<u32>(value & 0xFFFFFFFF);
    const u32 hi = static_cast<u32>(value >> 32);
    asm volatile("wrmsr" : : "c"(0xC0000102u), "a"(lo), "d"(hi));
}

// Forward decl from subsystems/linux/syscall_entry.S. The SYSCALL
// instruction's MSR_LSTAR (0xC0000082) must point at this stub on
// every CPU that can issue a SYSCALL. LSTAR is never retargeted:
// SYSCALL is a Linux-ABI-only gate (`arch::SyscallInstrAbiPermitted`
// refuses every other process), and the value matches the BSP-side
// `linux::SyscallInit` so the runtime checker's LSTAR baseline holds.
extern "C" void linux_syscall_entry();
extern "C" void cstar_compat_syscall_entry();

// Mirror of `linux::SyscallInit`'s per-CPU SYSCALL/SYSRET MSR setup
// for an AP that's just come online. Must be byte-for-byte identical
// to the BSP-side constants in subsystems/linux/syscall.cpp — if
// either side drifts, `diag::CheckSyscallMsrs` will fire
// `SyscallMsrHijacked` on the heartbeat scan that lands on this AP.
//
// MSRs programmed:
//   IA32_STAR    (0xC0000081) — SYSCALL/SYSRET selector base.
//                                kernel CS=0x08 (slot 1), user base=0x10
//                                so SYSRET derives user CS = 0x10+16 = 0x1B
//                                with RPL=3 and SS = 0x10+8  = 0x18 with RPL=3.
//   IA32_LSTAR   (0xC0000082) — 64-bit SYSCALL entry RIP. Linux
//                                stub on every CPU; never retargeted.
//   IA32_CSTAR   (0xC0000083) — compat-mode SYSCALL entry RIP (AMD;
//                                Intel raises #UD). Points at the
//                                KPTI-safe ENDBR64 -ENOSYS refuse stub.
//   IA32_SFMASK  (0xC0000084) — RFLAGS bits cleared on SYSCALL entry:
//                                IF (bit 9) so the entry runs with
//                                interrupts off, DF (bit 10) for SysV
//                                ABI, TF (bit 8) so a stray ring-3
//                                single-step doesn't trace the kernel.
//   IA32_EFER    (0xC0000080) — set SCE (bit 0). Without this the
//                                SYSCALL instruction #UDs on the AP.
//                                Earlier AP setup (long-mode bringup
//                                via the trampoline) sets LME+NXE but
//                                NOT SCE, so the AP can't issue SYSCALL
//                                until this runs. RMW so we don't
//                                clobber LME/NXE.
//
// History: the AP entry path historically only programmed GS_BASE +
// KERNEL_GS_BASE, leaving STAR/LSTAR/SFMASK at trampoline-cleared
// zero and EFER without SCE. Any heartbeat scan that landed on an
// AP fired `[health] syscall MSR hijacked: IA32_LSTAR baseline=...
// now=0` and escalated `blockguard -> Deny (rootkit indicator)`; the
// runtime checker's HEAL path then back-filled LSTAR/STAR per
// heartbeat. Programming the MSRs at bring-up retires the false-
// positive alarm AND closes the actual "SYSCALL on an AP #UDs"
// hole. See `wiki/security/Runtime-Recovery.md` Class B vs the
// "fix the source, not the symptom" principle.
inline void ProgramSyscallMsrsForCurrentCpu()
{
    constexpr u32 kMsrStar = 0xC0000081;
    constexpr u32 kMsrLstar = 0xC0000082;
    constexpr u32 kMsrCstar = 0xC0000083;
    constexpr u32 kMsrSfmask = 0xC0000084;
    constexpr u32 kMsrEfer = 0xC0000080;
    constexpr u64 kEferSce = 1ULL << 0;

    // STAR layout exactly matches linux::SyscallInit.
    const u64 star = (u64(0x10) << 48) | (u64(0x08) << 32);
    const u32 star_lo = static_cast<u32>(star & 0xFFFFFFFF);
    const u32 star_hi = static_cast<u32>(star >> 32);
    asm volatile("wrmsr" : : "c"(kMsrStar), "a"(star_lo), "d"(star_hi));

    const u64 lstar = reinterpret_cast<u64>(&linux_syscall_entry);
    const u32 lstar_lo = static_cast<u32>(lstar & 0xFFFFFFFF);
    const u32 lstar_hi = static_cast<u32>(lstar >> 32);
    asm volatile("wrmsr" : : "c"(kMsrLstar), "a"(lstar_lo), "d"(lstar_hi));

    // CSTAR layout matches linux::SyscallInit (compat-mode SYSCALL -> -ENOSYS).
    const u64 cstar = reinterpret_cast<u64>(&cstar_compat_syscall_entry);
    const u32 cstar_lo = static_cast<u32>(cstar & 0xFFFFFFFF);
    const u32 cstar_hi = static_cast<u32>(cstar >> 32);
    asm volatile("wrmsr" : : "c"(kMsrCstar), "a"(cstar_lo), "d"(cstar_hi));

    // Clear IF (9), DF (10), TF (8), NT (14, prevents CPL0 iretq #GP(0)), and AC (18, SMAP).
    constexpr u64 sfmask = (1u << 9) | (1u << 10) | (1u << 8) | (1u << 14) | (1u << 18);
    const u32 sfmask_lo = static_cast<u32>(sfmask & 0xFFFFFFFF);
    const u32 sfmask_hi = static_cast<u32>(sfmask >> 32);
    asm volatile("wrmsr" : : "c"(kMsrSfmask), "a"(sfmask_lo), "d"(sfmask_hi));

    // EFER read-modify-write — preserve LME/NXE the long-mode
    // bringup set, OR in SCE so SYSCALL is enabled.
    u32 efer_lo, efer_hi;
    asm volatile("rdmsr" : "=a"(efer_lo), "=d"(efer_hi) : "c"(kMsrEfer));
    u64 efer = (static_cast<u64>(efer_hi) << 32) | efer_lo;
    efer |= kEferSce;
    asm volatile("wrmsr"
                 :
                 : "c"(kMsrEfer), "a"(static_cast<u32>(efer & 0xFFFFFFFF)), "d"(static_cast<u32>(efer >> 32)));
}

inline void* TrampVirt()
{
    return mm::PhysToVirt(kTrampolinePhys);
}

inline u64& TrampU64At(u64 offset)
{
    auto* base = static_cast<u8*>(TrampVirt());
    return *reinterpret_cast<u64*>(base + offset);
}

inline u32& TrampU32At(u64 offset)
{
    auto* base = static_cast<u8*>(TrampVirt());
    return *reinterpret_cast<u32*>(base + offset);
}

// Wait for one exact attempt token. A late AP from an older generation may
// still publish into the shared trampoline page, but cannot satisfy this
// comparison and therefore cannot acknowledge a newer AP's attempt.
bool WaitForApToken(u64 offset, u32 expected_token, u64 timeout_ticks)
{
    const u64 start = TimerTicks();
    while (TimerTicks() - start < timeout_ticks)
    {
        if (__atomic_load_n(&TrampU32At(offset), __ATOMIC_ACQUIRE) == expected_token)
        {
            return true;
        }
        asm volatile("pause" ::: "memory");
    }
    return false;
}

enum class ApReadyResult : u8
{
    Ready,
    Failed,
    TimedOut,
};

ApReadyResult WaitForApReady(u32 expected_token, u64 timeout_ticks)
{
    const u64 start = TimerTicks();
    while (TimerTicks() - start < timeout_ticks)
    {
        const u32 observed = __atomic_load_n(&TrampU32At(kOffReadyToken), __ATOMIC_ACQUIRE);
        if (observed == expected_token)
        {
            return ApReadyResult::Ready;
        }
        if (observed == (expected_token | kApReadyFailure))
        {
            return ApReadyResult::Failed;
        }
        asm volatile("pause" ::: "memory");
    }
    return ApReadyResult::TimedOut;
}

[[noreturn]] void ParkUnadmittedAp(u32 attempt_token)
{
    // Tell a rejecting BSP that this AP no longer touches CPUHP/topology or
    // the shared trampoline parameters. Keep the private bootstrap stack and
    // GDT live: NMIs may still arrive even though maskable interrupts remain
    // disabled and the CPU never joins the scheduler.
    __atomic_store_n(&TrampU32At(kOffParkedToken), attempt_token, __ATOMIC_RELEASE);
    asm volatile("cli" ::: "memory");
    for (;;)
    {
        asm volatile("hlt" ::: "memory");
    }
}

} // namespace

void SmpSendIpi(u32 target_apic_id, u32 icr_low)
{
    // Mode-aware (xAPIC ICR-hi/lo + poll, or one x2APIC MSR write).
    // target_apic_id is the full 32-bit ID — no <<24 / u8 truncation.
    LapicSendIcr(target_apic_id, icr_low);
}

void PanicBroadcastNmi()
{
    // No LAPIC means we panicked before LapicInit (early frame
    // allocator / paging failure). Nothing to broadcast to.
    if (!LapicIsReady())
    {
        return;
    }

    // ICR low:
    //   bits 0..7:   vector (ignored for NMI delivery mode)
    //   bits 8..10:  delivery mode = 0b100 (NMI)
    //   bit 14:      level = 1 (assert)
    //   bits 18..19: destination shorthand = 0b11 (all-excluding-self)
    //
    // Final value: (0b100 << 8) | (1 << 14) | (0b11 << 18) = 0xC4400.
    constexpr u32 kIcrDeliveryNmi = 4U << 8;
    constexpr u32 kIcrDstShorthandAllExSelf = 3U << 18;
    constexpr u32 icr_low = kIcrDeliveryNmi | kIcrLevelAssert | kIcrDstShorthandAllExSelf;

    // Shorthand => destination ignored. LapicSendIcr is bounded and
    // klog-free, so it is safe from the panic path (no Panic-in-
    // Panic recursion, no klog re-entrancy).
    LapicSendIcr(0, icr_low);
}

// Bounded busy-wait for peer NMI ack after PanicBroadcastNmi.
// LAPIC delivery is asynchronous and the receiving CPU takes a few
// hundred-to-thousand cycles to enter the NMI handler, capture its
// snapshot, and `cli; hlt`. Without this wait, the panicking CPU
// starts writing the panic dump to serial IMMEDIATELY after the
// ICR write — and peers still in flight to the NMI handler can
// have legitimate SerialWrite traffic mid-call (under the lock,
// not in panic-mode bypass). The bytes interleave at the UART. The
// captured `g_serial_panic_mode` bypass on the panicking CPU then
// writes raw bytes that race the peer's lock-protected bytes,
// corrupting the dump (observed 2026-05-22 as the SMP=8 debug
// recursive-fault: vec=/rip= rendered as a mix of hex digits and
// spaces — toaruos's `arch_fatal_prepare` pattern, ported).
//
// Returns the count of peers that acked (`panic_snapshot_valid == 1`
// or recognisably-halted via the lock-held-set heuristic) within
// the budget. Best-effort — exits early on the budget so a wedged
// peer can never trap the panicking CPU forever. `spin_budget` is
// in pause iterations; ~10k = a few ms of wall time on TCG, plenty
// for LAPIC NMI delivery + handler entry but bounded enough that a
// non-LAPIC / dropped-IPI case still completes the dump.
static u32 WaitPeersHalt(u64 spin_budget)
{
    if (!LapicIsReady() || g_cpus_online <= 1)
    {
        return 0;
    }
    const u32 limit = g_cpu_id_limit;
    cpu::PerCpu* self = cpu::CurrentCpu();
    const u32 self_id = (self != nullptr) ? self->cpu_id : 0xFFFFFFFFu;

    u32 acked = 0;
    for (u32 id = 0; id < limit; ++id)
    {
        if (id == self_id)
            continue;
        cpu::PerCpu* peer = SmpGetPercpu(id);
        if (peer == nullptr)
            continue;
        // Spin until peer's NMI handler flipped the snapshot flag
        // (or the budget runs out). The NMI handler stores to
        // `panic_snapshot_valid` with a compiler memory barrier
        // before the `cli; hlt` loop, so this single-byte read is
        // a sufficient happens-before for ack.
        for (u64 spin = 0; spin < spin_budget; ++spin)
        {
            if (__atomic_load_n(&peer->panic_snapshot_valid, __ATOMIC_ACQUIRE) != 0)
            {
                ++acked;
                break;
            }
            asm volatile("pause" ::: "memory");
        }
    }
    return acked;
}

u32 PanicWaitPeersHalt(u64 spin_budget)
{
    const u32 acked = WaitPeersHalt(spin_budget);
    // Every panic path comes through here. Nobody pets the chipset watchdog
    // from now on, and it must not reset the machine during the dump.
    drivers::watchdog::WatchdogPause();
    return acked;
}

// GDB stop rendezvous generations. The counter never returns zero; the active
// slot is zero only between stop sessions. Release uses compare-exchange so a
// delayed/stale owner cannot accidentally thaw a newer generation.
static_assert(acpi::kMaxCpus <= 64, "GDB stop masks must cover every CPU slot");
constinit u64 g_gdb_stop_generation_counter = 0;
constinit u64 g_gdb_stop_active_generation = 0;

namespace
{

u64 NextGdbStopGeneration()
{
    u64 observed = __atomic_load_n(&g_gdb_stop_generation_counter, __ATOMIC_RELAXED);
    for (;;)
    {
        if (observed == ~u64{0})
            core::Panic("arch/smp", "GDB stop generation exhausted");
        const u64 next = observed + 1;
        if (__atomic_compare_exchange_n(&g_gdb_stop_generation_counter, &observed, next, false, __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED))
        {
            return next;
        }
    }
}

u64 GdbExpectedPeerMask()
{
    const cpu::PerCpu* const self = cpu::CurrentCpu();
    const u32 self_id = self != nullptr ? self->cpu_id : 0;
    const u32 limit = SmpCpuIdLimit();
    u64 expected = 0;
    for (u32 id = 0; id < limit && id < acpi::kMaxCpus; ++id)
    {
        if (id == self_id)
            continue;
        cpu::PerCpu* const peer = SmpGetPercpu(id);
        if (peer != nullptr && __atomic_load_n(&peer->online, __ATOMIC_ACQUIRE))
            expected |= u64{1} << id;
    }
    return expected;
}

u64 GdbAcknowledgedPeerMask(u64 expected_mask, u64 generation)
{
    u64 acknowledged = 0;
    const u32 limit = SmpCpuIdLimit();
    for (u32 id = 0; id < limit && id < acpi::kMaxCpus; ++id)
    {
        const u64 bit = u64{1} << id;
        if ((expected_mask & bit) == 0)
            continue;
        cpu::PerCpu* const peer = SmpGetPercpu(id);
        if (peer != nullptr && __atomic_load_n(&peer->gdb_frozen_generation, __ATOMIC_ACQUIRE) == generation)
        {
            acknowledged |= bit;
        }
    }
    return acknowledged;
}

} // namespace

GdbStopRendezvous SmpStopBroadcastNmiAndWait(u64 spin_budget)
{
    GdbStopRendezvous result{};
    result.generation = NextGdbStopGeneration();
    result.expected_mask = GdbExpectedPeerMask();

    // Refuse to overwrite an active generation. This path is only reachable
    // on a recursively entered stop loop; reporting an incomplete rendezvous
    // leaves the original owner's peers frozen and, importantly, gives this
    // caller no generation it can successfully release.
    u64 inactive = 0;
    if (!__atomic_compare_exchange_n(&g_gdb_stop_active_generation, &inactive, result.generation, false,
                                     __ATOMIC_RELEASE, __ATOMIC_ACQUIRE))
    {
        result.missing_mask = result.expected_mask;
        result.complete = false;
        return result;
    }

    if (LapicIsReady())
    {
        // The release publication above must be globally visible before the
        // NMI can enter a peer. LAPIC ICR delivery is serializing, but retain
        // an explicit hardware fence at this trap-path boundary.
        asm volatile("mfence" ::: "memory");
        constexpr u32 kIcrDeliveryNmi = 4U << 8;
        constexpr u32 kIcrDstShorthandAllExSelf = 3U << 18;
        constexpr u32 icr_low = kIcrDeliveryNmi | kIcrLevelAssert | kIcrDstShorthandAllExSelf;
        LapicSendIcr(0, icr_low);
    }

    // One collective sample is always taken, even with a zero budget. Each
    // additional iteration is a bounded polite spin; no lock or timer IRQ is
    // required while the stop-loop CPU has interrupts disabled.
    for (u64 spin = 0;; ++spin)
    {
        result.acknowledged_mask = GdbAcknowledgedPeerMask(result.expected_mask, result.generation);
        if (result.acknowledged_mask == result.expected_mask || spin == spin_budget)
            break;
        asm volatile("pause" ::: "memory");
    }

    result.missing_mask = result.expected_mask & ~result.acknowledged_mask;
    result.complete = result.missing_mask == 0;
    return result;
}

bool SmpStopReleaseNmi(u64 generation)
{
    if (generation == 0)
        return false;
    u64 expected = generation;
    return __atomic_compare_exchange_n(&g_gdb_stop_active_generation, &expected, 0u, false, __ATOMIC_RELEASE,
                                       __ATOMIC_ACQUIRE);
}

u64 SmpGdbStopGeneration()
{
    return __atomic_load_n(&g_gdb_stop_active_generation, __ATOMIC_ACQUIRE);
}

bool SmpGdbStopActive()
{
    return SmpGdbStopGeneration() != 0;
}

u64 SmpCpusOnline()
{
    return g_cpus_online;
}

cpu::PerCpu* SmpGetPercpu(u32 cpu_id)
{
    if (cpu_id == 0)
    {
        return cpu::BspPercpu();
    }
    if (cpu_id >= acpi::kMaxCpus)
    {
        return nullptr;
    }
    return g_ap_percpus[cpu_id];
}

u32 SmpCpuIdLimit()
{
    return g_cpu_id_limit;
}

namespace
{
// Reschedule-IPI handler. Runs in the IRQ dispatcher context with
// IF=0; sets the per-CPU need_resched flag and returns. The
// dispatcher post-handler check (TakeNeedResched + Schedule) then
// runs the scheduler before iretq, exactly mirroring the timer-IRQ
// preemption path.
void ReschedIpiHandler()
{
    sched::SetNeedResched();
}

// AP-timer-tick IPI handler. Runs on an AP when the BSP (on the
// PIT-tick fallback path) broadcasts a tick. Runs the per-CPU slice of
// the scheduler tick locally — accounting + preemption. EOI is issued
// by the generic IRQ dispatcher that wraps every IrqInstall'd handler,
// same as ReschedIpiHandler.
void ApTimerIpiHandler()
{
    sched::OnApTimerTick();
}

// TLB-shootdown IPI request. Filled by SmpTlbShootdown{Addr,Range} on
// the requesting CPU, read by every target CPU's IPI handler. A simple
// "current request" model is fine for v0 (shootdown is rare), but it
// is a SINGLE global slot, so concurrent requestors must be serialised
// explicitly — g_tlb_shootdown_lock below does that. (The earlier
// assumption that the caller's page-table lock serialises them was
// wrong: that lock is per-AS, so cross-AS shootdowns race.) If
// contention shows up, swap to a per-CPU mailbox.
struct TlbShootdownRequest
{
    mm::AddressSpace* as;
    u64 virt_start;
    u64 virt_end;      // half-open; equal to virt_start + 0x1000 for single-page
    volatile u64 acks; // bumped by each target CPU when done
};
volatile TlbShootdownRequest* g_tlb_request = nullptr;

// Serialises the whole publish/IPI/wait/clear window in
// SmpTlbShootdownBroadcast. The original "current request" model
// assumed concurrent shootdowns are serialised by the caller's
// page-table lock — but that lock is PER-ADDRESS-SPACE
// (as->regions_lock), so two CPUs unmapping pages in DIFFERENT
// address spaces concurrently both overwrite the single global
// g_tlb_request. Targets servicing the first requestor's IPI then
// ack the second request, the first requestor's ack count never
// completes, it times out and proceeds with a STALE WRITABLE TLB
// entry on a peer — pointing at a frame that may already be
// recycled into another process. A dedicated global lock (not the
// per-AS one) is the correct serialisation scope.
constinit duetos::sync::SpinLock g_tlb_shootdown_lock{};

// The shootdown target mask (and AddressSpace::active_cpu_mask it
// is built from) is a u32 indexed by `1u << (cpu_id & 31u)`. At
// the current cap there is no aliasing, but the day kMaxCpus is
// bumped past 32, CPU N and CPU N+32 would alias the same bit —
// silently reintroducing the stale-TLB hole with no other signal.
// Fail the build instead.
static_assert(acpi::kMaxCpus <= 32, "TLB-shootdown CPU mask is u32; widen the mask if kMaxCpus > 32");

// TLB-shootdown IPI handler. Runs with IF=0 on the target CPU. Flushes
// the requested range if the target's current AS matches, then acks.
void TlbShootdownIpiHandler()
{
    // Take a local snapshot so we can ack before re-checking; the
    // request struct is owned by the requesting CPU's stack and is
    // safe to read until the requestor sees ack count reach the
    // target count.
    volatile TlbShootdownRequest* req = g_tlb_request;
    if (req == nullptr)
    {
        return;
    }
    // Only flush if our CR3 holds the target AS — peer CPUs in a
    // different AS have no cached entry for these VAs.
    mm::AddressSpace* current = mm::AddressSpaceCurrent();
    if (current == req->as)
    {
        const u64 page = 0x1000;
        for (u64 v = req->virt_start; v < req->virt_end; v += page)
        {
            asm volatile("invlpg (%0)" : : "r"(v) : "memory");
        }
        // invlpg reaches only the kernel PCID; the user PCID is dropped on
        // this CPU's next return to ring 3.
        KptiNoteUserTlbFlush();
    }
    // Ack — atomic increment via x86 LOCK XADD; the requestor spins
    // on this counter reaching the target count.
    asm volatile("lock incq %0" : "+m"(req->acks) : : "memory");
}

void FlushLocalCr3Callback(void*)
{
    arch::WriteCr3(arch::ReadCr3());
    KptiNoteUserTlbFlush(); // the reload only flushed the kernel PCID
}

// Replace the shared boot identity mapping in BootPml4Virt()[0] with an
// isolated S3-wake-only page-table chain mapping solely [0x9000, 0xA000) RO+X,
// then mark higher-half direct-map aliases for 0x8000 and 0x9000 RW+NX.
void LockDownBootLowIdentityMap()
{
    const mm::PhysAddr pdpt_phys = mm::AllocateFrame().value_or(mm::kNullFrame);
    const mm::PhysAddr pd_phys = mm::AllocateFrame().value_or(mm::kNullFrame);
    const mm::PhysAddr pt_phys = mm::AllocateFrame().value_or(mm::kNullFrame);
    if (pdpt_phys == mm::kNullFrame || pd_phys == mm::kNullFrame || pt_phys == mm::kNullFrame)
    {
        if (pdpt_phys != mm::kNullFrame)
            mm::FreeFrame(pdpt_phys);
        if (pd_phys != mm::kNullFrame)
            mm::FreeFrame(pd_phys);
        if (pt_phys != mm::kNullFrame)
            mm::FreeFrame(pt_phys);
        KLOG_WARN("arch/smp", "OOM narrowing boot_pml4[0]; keeping early identity map");
        return;
    }

    auto* pdpt = static_cast<u64*>(mm::PhysToVirt(pdpt_phys));
    auto* pd = static_cast<u64*>(mm::PhysToVirt(pd_phys));
    auto* pt = static_cast<u64*>(mm::PhysToVirt(pt_phys));
    memset(pdpt, 0, mm::kPageSize);
    memset(pd, 0, mm::kPageSize);
    memset(pt, 0, mm::kPageSize);

    constexpr u64 kS3PtIdx = kAcpiWakePhys >> 12;
    pt[kS3PtIdx] = kAcpiWakePhys | mm::kPagePresent;
    pd[0] = pt_phys | mm::kPagePresent;
    pdpt[0] = pd_phys | mm::kPagePresent;
    g_low_identity_pt_phys = pt_phys;

    {
        duetos::sync::SpinLockGuard guard(g_tlb_shootdown_lock);
        __atomic_store_n(&mm::BootPml4Virt()[0], pdpt_phys | mm::kPagePresent, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        arch::WriteCr3(arch::ReadCr3());
        KptiNoteUserTlbFlush(); // the reload only flushed the kernel PCID
    }

    cpu::PerCpu* self = cpu::CurrentCpu();
    const u32 self_id = (self != nullptr) ? self->cpu_id : 0u;
    const u32 limit = SmpCpuIdLimit();
    for (u32 id = 0; id < limit; ++id)
    {
        if (id == self_id)
            continue;
        cpu::PerCpu* peer = SmpGetPercpu(id);
        if (peer == nullptr || !__atomic_load_n(&peer->tlb_ipi_ready, __ATOMIC_ACQUIRE))
            continue;
        while (!cpu::IpiCallOne(id, &FlushLocalCr3Callback, nullptr, /*wait=*/true))
            asm volatile("pause" ::: "memory");
    }

    const uptr hh_tramp = reinterpret_cast<uptr>(mm::PhysToVirt(kTrampolinePhys));
    const uptr hh_s3 = reinterpret_cast<uptr>(mm::PhysToVirt(kAcpiWakePhys));
    mm::SetPteFlags4K(hh_tramp, mm::kKernelData);
    mm::SetPteFlags4K(hh_s3, mm::kKernelData);
    mm::KernelTlbReclaimBarrier(hh_tramp, 2 * mm::kPageSize);
}
} // namespace

void SmpInstallReschedIpiHandler()
{
    IrqInstall(kReschedIpiVector, ReschedIpiHandler);
}

void SmpInstallApTimerIpiHandler()
{
    IrqInstall(kApTimerIpiVector, ApTimerIpiHandler);
}

void SmpInstallTlbShootdownIpiHandler()
{
    IrqInstall(kTlbShootdownIpiVector, TlbShootdownIpiHandler);
}

namespace
{
// Fixed-delivery IPI to every CPU except the sender in a SINGLE ICR
// write, via the all-excluding-self destination shorthand. Same
// mechanism PanicBroadcastNmi/SmpStopBroadcastNmi use, but with a
// normal fixed vector instead of NMI delivery. Only correct when
// the intended target set is provably "every online peer" — the
// shorthand cannot be narrowed to a subset, so per-AS / per-cluster
// scoped sends must still enumerate targets and use SmpSendIpi.
void SmpSendBroadcastIpiAllExSelf(u8 vector)
{
    constexpr u32 kIcrDeliveryFixed = 0U << 8;
    constexpr u32 kIcrDstShorthandAllExSelf = 3U << 18;
    // Shorthand => destination ignored; pass 0. One ICR write
    // (xAPIC) or one MSR write (x2APIC) reaches every peer.
    LapicSendIcr(0, kIcrDeliveryFixed | kIcrLevelAssert | kIcrDstShorthandAllExSelf | static_cast<u32>(vector));
}

// Helper: broadcast a TLB-shootdown IPI to every online CPU other than
// the requestor whose current AS matches `as`. Sets up the request
// struct, sends the IPI, and busy-waits for every target to ack.
// No-op when peer count is 0 (uniprocessor or all peers in other AS).
void SmpTlbShootdownBroadcast(mm::AddressSpace* as, u64 virt_start, u64 virt_end)
{
    const u32 limit = SmpCpuIdLimit();
    if (limit <= 1)
    {
        return; // single CPU: no peers
    }

    bool timed_out = false;
    {
        // Serialise the entire publish→IPI→wait→clear window against
        // any other CPU running a shootdown for a different AS. RAII so
        // every early return below (mask == 0, etc.) releases it; IRQs
        // are saved/disabled for the duration, which is required anyway
        // (the requestor must not be preempted between publishing the
        // request and clearing it). The wait is bounded by kSpinLimit.
        duetos::sync::SpinLockGuard tlb_guard(g_tlb_shootdown_lock);

        // Build the request struct on this stack. Targets read it via the
        // global pointer; the requesting CPU owns the lifetime.
        TlbShootdownRequest req{};
        req.as = as;
        req.virt_start = virt_start;
        req.virt_end = virt_end;
        req.acks = 0;

        cpu::PerCpu* self = cpu::CurrentCpu();
        const u32 self_id = (self != nullptr) ? self->cpu_id : 0u;

        // Targeted broadcast: only IPI peers whose CR3 currently holds
        // this AS. The AS's `active_cpu_mask` is maintained by
        // AddressSpaceActivate. A peer that left the AS between our
        // snapshot and the IPI is safe — switching CR3 invalidates the
        // outgoing AS's TLB on x86 (non-global pages), so re-entry
        // re-walks the up-to-date page tables. A peer that entered the
        // AS after our snapshot is also safe for the same reason: its
        // TLB started empty under the new CR3.
        //
        // `as == nullptr` (kernel-AS shootdown) falls back to a full
        // broadcast since the boot PML4 has no per-AS tracking.
        u32 mask = 0;
        // Kernel-AS shootdowns (as == nullptr) target every peer that can
        // service an IPI. Per-AS shootdowns stay targeted: the shorthand
        // can't be narrowed to the subset that holds this AS.
        if (as != nullptr)
        {
            mask = __atomic_load_n(&as->active_cpu_mask, __ATOMIC_ACQUIRE);
        }

        // Peers that will actually SERVICE a fixed IPI, and can therefore
        // ack. A CPU inside its bring-up window has its LAPIC enabled — so
        // the IPI is accepted and left PENDING — but runs with IF=0 until
        // SchedEnterOnAp reaches its first `sti`. Counting such a CPU as an
        // ack target guarantees the bounded spin below expires, which is
        // the "tlb shootdown timeout" this mask fixes.
        //
        // Excluding it is safe, not merely expedient: SmpTlbShootdownJoin()
        // flushes that CPU's ENTIRE TLB before it sets tlb_ipi_ready, under
        // this same g_tlb_shootdown_lock — so every shootdown it was
        // excluded from is subsumed by that flush.
        u32 ready = 0;
        u32 present = 0;
        for (u32 id = 0; id < limit; ++id)
        {
            cpu::PerCpu* peer = SmpGetPercpu(id);
            if (peer == nullptr)
                continue;
            present |= (1u << (id & 31u));
            if (__atomic_load_n(&peer->tlb_ipi_ready, __ATOMIC_ACQUIRE))
                ready |= (1u << (id & 31u));
        }
        if (as == nullptr)
        {
            mask = ready;
        }
        else
        {
            mask &= ready;
        }
        // Don't IPI ourselves.
        const u32 self_bit = (1u << (self_id & 31u));
        mask &= ~self_bit;

        // The all-excluding-self shorthand reaches EVERY LAPIC in the
        // system — including APs still parked in the trampoline, which are
        // not in `limit` at all. Such a CPU leaves the IPI pending and
        // services it much later, at which point it would `lock inc`
        // whatever g_tlb_request points at THEN — falsely acking an
        // unrelated later request and letting that requestor proceed on a
        // genuinely stale TLB. So the shorthand is only sound once every
        // CPU the firmware reported is both started and ready; otherwise
        // enumerate exact LAPIC IDs. That steady state is the common case,
        // so the optimisation survives where it actually pays.
        const bool all_cpus_started = (static_cast<u64>(limit) == acpi::CpuCount());
        const bool full_broadcast =
            (as == nullptr) && all_cpus_started && (ready == present) && (mask == (present & ~self_bit));
        if (mask == 0)
        {
            return;
        }
        const u64 target_count = static_cast<u64>(__builtin_popcount(mask));

        g_tlb_request = &req;

        // Kernel-AS: one ICR write to all peers. Per-AS: one fixed
        // IPI per peer in the mask (no shorthand — exact LAPIC IDs so
        // the ack count matches exactly the CPUs we asked).
        if (full_broadcast)
        {
            SmpSendBroadcastIpiAllExSelf(kTlbShootdownIpiVector);
        }
        else
        {
            constexpr u32 kIcrDeliveryFixed = 0U << 8;
            constexpr u32 icr_low_base = kIcrDeliveryFixed | kIcrLevelAssert;
            for (u32 id = 0; id < limit && mask != 0; ++id)
            {
                const u32 bit = 1u << (id & 31u);
                if ((mask & bit) == 0)
                    continue;
                mask &= ~bit;
                cpu::PerCpu* peer = SmpGetPercpu(id);
                if (peer == nullptr)
                    continue;
                SmpSendIpi(peer->lapic_id, icr_low_base | kTlbShootdownIpiVector);
            }
        }

        // Spin until every target has acked. The handler runs with IF=0
        // and just hits a `lock inc` + iretq, so the worst-case wait is
        // the round-trip IPI latency — microseconds on healthy hardware.
        // A bounded spin keeps us from hanging forever if a peer's LAPIC
        // mis-fires; on timeout we clear g_tlb_request, drop the lock,
        // then log + proceed (better to risk a stale TLB on one CPU than
        // to hang the requesting CPU or invert against the serial lock).
        constexpr u64 kSpinLimit = 1'000'000;
        u64 spins = 0;
        while (req.acks < target_count && spins < kSpinLimit)
        {
            asm volatile("pause" ::: "memory");
            ++spins;
        }
        timed_out = (req.acks < target_count);
        g_tlb_request = nullptr;
    }
    if (timed_out)
    {
        KLOG_WARN("arch/smp", "tlb shootdown timeout — some peer did not ack");
    }
}
} // namespace

void SmpTlbShootdownJoin()
{
    cpu::PerCpu* self = cpu::CurrentCpu();
    if (self == nullptr)
    {
        return;
    }
    // The flag is monotonic — never cleared — so a second call is a
    // cheap no-op rather than a redundant full TLB flush.
    if (__atomic_load_n(&self->tlb_ipi_ready, __ATOMIC_ACQUIRE))
    {
        return;
    }

    // Serialise against every in-flight shootdown: while we hold this
    // lock no requestor is between publishing g_tlb_request and
    // clearing it, so the transition below cannot straddle one. The
    // caller is at IF=0 (see the header for why); the guard saves and
    // restores that state, so this neither enables nor requires
    // interrupts.
    duetos::sync::SpinLockGuard guard(g_tlb_shootdown_lock);

    // Discard every entry cached during bring-up. This is what makes
    // excluding a not-yet-ready CPU from the target mask SOUND rather
    // than merely convenient: any shootdown that completed while we
    // were excluded is subsumed by this flush.
    //
    // A CR3 reload suffices because this kernel creates no global
    // pages — CR4.PGE is never enabled, and kPageGlobal is only ever
    // rejected, never set (mm/address_space.cpp). If either changes
    // this MUST become a CR4.PGE toggle: a CR3 reload does not evict
    // global entries, and kernel mappings are exactly what the
    // as == nullptr shootdown path targets.
    u64 cr3 = 0;
    asm volatile("mov %%cr3, %0" : "=r"(cr3) : : "memory");
    asm volatile("mov %0, %%cr3" : : "r"(cr3) : "memory");
    KptiNoteUserTlbFlush(); // the reload only flushed the kernel PCID

    // Only now may peers count us as an ack target. Release-ordered so
    // the flush is globally visible before the flag flips.
    __atomic_store_n(&self->tlb_ipi_ready, true, __ATOMIC_RELEASE);
}

void SmpTlbShootdownAddr(mm::AddressSpace* as, u64 virt)
{
    const u64 va_start = virt & ~static_cast<u64>(0xFFF);
    const u64 va_end = va_start + 0x1000;
    {
        cpu::PerCpu* self = cpu::CurrentCpu();
        const u32 cpu_id = (self != nullptr) ? self->cpu_id : 0xFFFFFFFFu;
        ::duetos::diag::TlbHistoryRecord(reinterpret_cast<u64>(__builtin_return_address(0)), cpu_id,
                                         reinterpret_cast<u64>(as), va_start, va_end);
    }
    SmpTlbShootdownBroadcast(as, virt, virt + 0x1000);
}

void SmpTlbShootdownRange(mm::AddressSpace* as, u64 virt, u64 len)
{
    const u64 page = 0x1000;
    const u64 start = virt & ~(page - 1);
    const u64 end = (virt + len + page - 1) & ~(page - 1);
    {
        cpu::PerCpu* self = cpu::CurrentCpu();
        const u32 cpu_id = (self != nullptr) ? self->cpu_id : 0xFFFFFFFFu;
        ::duetos::diag::TlbHistoryRecord(reinterpret_cast<u64>(__builtin_return_address(0)), cpu_id,
                                         reinterpret_cast<u64>(as), start, end);
    }
    SmpTlbShootdownBroadcast(as, start, end);
}

void SmpBroadcastApTimerTick()
{
    // Single ICR write to every online peer. The target set is
    // provably "every online AP" (the BSP is the sole CPU on PIT IRQ0
    // in fallback mode, so peers == APs); APs not yet online are
    // halted with IF=0 and never take a fixed IPI, so the shorthand is
    // correct here. See SmpSendBroadcastIpiAllExSelf's contract note.
    SmpSendBroadcastIpiAllExSelf(kApTimerIpiVector);
}

void SmpSendReschedIpi(u32 cpu_id)
{
    cpu::PerCpu* self = cpu::CurrentCpu();
    if (self != nullptr && self->cpu_id == cpu_id)
    {
        return; // self-IPI is pointless — caller already SetNeedResched
    }
    cpu::PerCpu* target = SmpGetPercpu(cpu_id);
    if (target == nullptr)
    {
        return;
    }
    // A CPU waiting on its wake line needs a store, not an interrupt.
    if (sched::IdleWakeByStore(cpu_id))
    {
        return;
    }
    // Fixed delivery, edge-triggered (level=assert), vector encoded
    // in the low 8 bits. No destination-shorthand — we want exactly
    // this CPU's LAPIC ID.
    constexpr u32 kIcrDeliveryFixed = 0U << 8;
    constexpr u32 icr_low_base = kIcrDeliveryFixed | kIcrLevelAssert;
    SmpSendIpi(target->lapic_id, icr_low_base | kReschedIpiVector);
}

// ---------------------------------------------------------------------------
// AP kernel entry — called from ap_trampoline.S once long mode is live.
// Signature: void ApEntryFromTrampoline(u32 cpu_id, u32 attempt_token)
//
// The AP enters here on its own guard-paged 128 KiB bootstrap stack (top
// loaded by the trampoline from the parameter block). Interrupts are
// disabled, no scheduler runs on this CPU yet, and there is no LAPIC timer.
//
// v0 scope:
//   1) install per-CPU struct via GSBASE
//   2) bring up the AP's LAPIC (enable MSR + SVR)
//   3) publish the exact attempt token after CPUHP initialization
//   4) wait for slot-specific BSP admission before joining the scheduler
// ---------------------------------------------------------------------------
namespace
{

// CPUHP startup callbacks for the AP bring-up sequence. The bodies
// are the original inline steps from `ApEntryFromTrampoline`, now
// each gated by the state-machine framework so a future failure has
// a named bring-up state to attribute it to. Ordering is preserved
// exactly — the state-machine walks forward in numeric order and the
// state-number assignments below match what the inline sequence
// did. Behaviour unchanged.

::duetos::core::Result<void> CpuhpStartGdt(u32 cpu_id)
{
    ApGdtBundle* bundle = g_ap_gdt_bundles[cpu_id];
    // SmpStartAps only fires SIPI for an AP whose bundle was
    // allocated, so by construction we should never reach here with
    // a null bundle. Continuing without a loaded GDT would crash the
    // AP at the first NMI/#DF on a stale or missing IST stack — far
    // worse than failing the bring-up cleanly here.
    KASSERT(bundle != nullptr, "arch/smp", "AP entered CpuhpStartGdt without an allocated GDT bundle");
    // Clear the TSS BUSY bit (bit 1 of the access byte = bit 41 of slot 3,
    // type 0xB -> 0x9) before LTR. No-op on first boot; required on S3 AP
    // resume because the previous boot's LTR left the descriptor busy in RAM
    // and LTR on a busy TSS raises #GP.
    if (bundle->gdt != nullptr)
    {
        bundle->gdt[3] &= ~(1ULL << 41);
    }
    LoadGdtForCurrent(bundle);

    // Re-establish GSBASE in the SAME step that loaded the GDT.
    //
    // LoadGdtForCurrent's `mov %ax, %gs` reloads GS's hidden base from the
    // kernel-data descriptor (base 0), so it ZEROES IA32_GS_BASE as a side
    // effect. These two operations are therefore inseparable: between them
    // this CPU has no valid per-CPU pointer.
    //
    // Splitting them across two CPUHP states opened a window, because
    // CpuhpBringUp logs `startup OK state` after EVERY state (cpuhp.cpp) and
    // klog tags each line via CurrentCpuIdOrBsp() -> CurrentCpu(). That log
    // ran with GSBASE == 0, so CurrentCpu() took its LAPIC-ID recovery path
    // and bumped the non-BSP fallback counter — the counter whose own
    // comment says "a clean boot must stay at zero ... a non-zero value is a
    // regression". Every boot reported a regression that was really just
    // this gap.
    //
    // Closing it here makes that invariant true again rather than weakening
    // the claim. CpuhpStartGsBase still runs next and re-asserts the same
    // values; the write is idempotent, and keeping the state preserves the
    // CPUHP state numbering that the AP handshake contract pins.
    cpu::PerCpu* pcpu = g_ap_percpus[cpu_id];
    WriteMsrGsBase(reinterpret_cast<u64>(pcpu));
    WriteMsrKernelGsBase(reinterpret_cast<u64>(pcpu));
    return {};
}

::duetos::core::Result<void> CpuhpStartGsBase(u32 cpu_id)
{
    // Establish this CPU's GSBASE *after* LoadGdtForCurrent — not
    // before. LoadGdtForCurrent reloads the segment registers, and
    // its `mov %ax, %gs` reloads GS's hidden base from the kernel-
    // data descriptor (whose base is 0): the instruction ZEROES
    // IA32_GS_BASE as a side effect. Programming the per-CPU pointer
    // before the GDT load (as an earlier revision did) is therefore
    // dead — it is clobbered before any gs-relative read — and every
    // cpu::CurrentCpu() on this AP then saw GSBASE=0. The pre-fix
    // CurrentCpu() silently returned the BSP slot for a non-kernel
    // GSBASE, so the AP read/wrote the BSP's current_task /
    // ctxsw_lock_to_release / per-CPU runqueue selection: the
    // per-CPU-state corruption behind the intermittent SMP double-run
    // (MUTEX-NONOWNER / sync-spinlock release-out-of-order under
    // tools/qemu/gui-fuzz.sh). The BSP is correct for the mirror-
    // image reason: PerCpuInitBsp programs GSBASE *after* GdtInit.
    // Orders match now.
    cpu::PerCpu* pcpu = g_ap_percpus[cpu_id];
    WriteMsrGsBase(reinterpret_cast<u64>(pcpu));
    // IA32_KERNEL_GS_BASE is the swapgs shadow — `mov %gs` does NOT
    // touch it — but program it here too (co-located with the GSBASE
    // write) so the first ring-3 -> ring-0 swapgs on this AP loads
    // the per-CPU pointer, not 0, into GS_BASE. Mirrors the BSP path
    // in linux::SyscallInit which programs this same MSR.
    WriteMsrKernelGsBase(reinterpret_cast<u64>(pcpu));
    return {};
}

::duetos::core::Result<void> CpuhpStartIdt(u32 /*cpu_id*/)
{
    // Point THIS CPU's IDTR at the shared IDT. IDTR is per-CPU; the
    // SMP trampoline only loads a transition GDT (no lidt), and the
    // BSP's IdtInit lidt'd only the BSP. Without this an AP has no
    // valid IDT, so the first interrupt it takes — the LAPIC timer
    // tick after SchedEnterOnAp's idle loop runs `sti` — #GPs reading
    // a bogus gate, escalates #GP -> #DF -> triple fault, and the AP
    // resets silently (no serial PANIC; the run just looks "hung").
    // qemu.log showed exactly this: v=0d e=0102 (IDT, vector 0x20)
    // -> v=08 -> Triple fault at the MWAIT idle loop. Must follow
    // LoadGdtForCurrent (gate CS = kKernelCodeSelector must resolve
    // in the now-active GDT) and precede the LAPIC enable below.
    IdtLoadForCurrent();
    return {};
}

::duetos::core::Result<void> CpuhpStartCr4(u32 /*cpu_id*/)
{
    // Per-AP kernel-protection bit setup. CR0.WP, CR4.SMEP, CR4.SMAP,
    // and CET/IBT are PER-CPU state — programming them on the BSP
    // inside PagingInit does NOT propagate to APs, which would
    // otherwise run with whatever CR4 the SMP trampoline left
    // (typically just PAE | OSFXSR | OSXMMEXCPT — neither SMEP nor
    // SMAP). Closes a hardening gap observed on
    // `claude/assembly-files-review-ju0dI`: cpu#2 dumped CR4=0x620
    // at #PF time, confirming the AP never raised SMEP. A kernel-
    // mode instruction fetch from a user-canonical address therefore
    // walked straight to the page-table miss instead of being caught
    // by SMEP's "kernel-mode execute from user page" gate. Must
    // happen AFTER IdtLoadForCurrent (so a spurious #PF from a
    // miscompiled CR4 write lands in our IDT, not a stale BSP gate)
    // and BEFORE we let the AP touch any user memory. emit_log=false
    // suppresses the per-AP `[mm] CR4 protection bits:` summary;
    // BSP's PagingInit already emitted it once.
    mm::EnableKernelProtectionBitsForThisCpu(/*emit_log=*/false);
    KptiApCr4(); // CR4.PCIDE when KPTI runs with PCID (CR3 = boot PML4 here)
    FpuInitAp();
    return {};
}

::duetos::core::Result<void> CpuhpStartPat(u32 /*cpu_id*/)
{
    // IA32_PAT is per-CPU: without this the AP maps the write-combining
    // framebuffer uncached.
    PatApplyToThisCpu();
    return {};
}

::duetos::core::Result<void> CpuhpStartSyscallMsrs(u32 /*cpu_id*/)
{
    // SYSCALL/SYSRET MSRs (STAR, LSTAR, CSTAR, SFMASK) + EFER.SCE. The BSP
    // programs these in linux::SyscallInit; the AP needs the same
    // setup before any ring-3 code on this CPU issues SYSCALL — and
    // before the runtime checker's heartbeat scan can land on this
    // AP and (correctly!) report LSTAR=0 vs the BSP-side baseline.
    // See `ProgramSyscallMsrsForCurrentCpu` for the per-MSR
    // rationale and the cross-reference back to subsystems/linux.
    ProgramSyscallMsrsForCurrentCpu();
    return {};
}

::duetos::core::Result<void> CpuhpStartLapic(u32 /*cpu_id*/)
{
    // Enable the AP's LAPIC. IA32_APIC_BASE MSR bit 11 (EN) is the
    // global enable; bit 10 (EXTD) selects x2APIC mode. The BSP
    // already programmed EN|EXTD when it ran LapicInit and set
    // g_x2apic = true — every AP must match, or LapicWrite() (which
    // routes through the x2APIC MSR range 0x800.. when g_x2apic is
    // true) will #GP on the first TPR/SVR write below.
    //
    // The historic intermittency: QEMU's SIPI hand-off left the AP's
    // IA32_APIC_BASE in different states across runs — sometimes bit
    // 10 stayed set from the BSP-side configuration, sometimes it
    // didn't. The old "only set bit 11" path worked when EXTD happened
    // to be preserved and #GPd on the wrmsr 0x808 (TPR) when it
    // didn't. Now we unconditionally OR in the bits g_x2apic says
    // this kernel needs — idempotent if firmware already set them,
    // corrective if not. The LAPIC MMIO window is mapped in the
    // shared PML4 for the legacy xAPIC fallback.
    u32 lo, hi;
    asm volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(0x1Bu));
    const u64 apic_base = (static_cast<u64>(hi) << 32) | lo;
    const u64 want_bits = LapicIsX2apic() ? ((1ULL << 11) | (1ULL << 10)) : (1ULL << 11);
    if ((apic_base & want_bits) != want_bits)
    {
        const u64 enabled = apic_base | want_bits;
        const u32 elo = static_cast<u32>(enabled & 0xFFFFFFFF);
        const u32 ehi = static_cast<u32>(enabled >> 32);
        asm volatile("wrmsr" : : "c"(0x1Bu), "a"(elo), "d"(ehi));
    }
    LapicWrite(kLapicRegTpr, 0);
    LapicWrite(kLapicRegSvr, (1U << 8) | 0xFF);
    return {};
}

::duetos::core::Result<void> CpuhpStartTopology(u32 cpu_id)
{
    // Decode this AP's CPUID/SRAT topology BEFORE flipping the
    // ready token, so the BSP's WaitForApReady poll inside
    // SmpStartAps doubles as the rendezvous on AP topology init.
    // After SmpStartAps returns, the BSP runs TopologyAssignClusters
    // and every AP's row is already populated — no separate done flag.
    cpu::TopologyInitAp(cpu_id);
    return {};
}

} // namespace

void SmpCpuhpRegister()
{
    // Register the AP bring-up steps in their existing ordering.
    // The state-machine framework walks these in ascending numeric
    // order from the AP's current state (Offline) up to Online. The
    // step bodies are byte-identical to what `ApEntryFromTrampoline`
    // ran inline before — see each CpuhpStart* for the rationale and
    // history of the underlying step.
    using cpu::CpuhpInstall;
    using cpu::CpuhpState;
    CpuhpInstall(CpuhpState::StartingGdt, "gdt-load", &CpuhpStartGdt, nullptr);
    CpuhpInstall(CpuhpState::StartingGsBase, "gs-base", &CpuhpStartGsBase, nullptr);
    CpuhpInstall(CpuhpState::StartingIdt, "idt-load", &CpuhpStartIdt, nullptr);
    CpuhpInstall(CpuhpState::StartingCr4, "cr4-protect", &CpuhpStartCr4, nullptr);
    CpuhpInstall(CpuhpState::StartingPat, "pat", &CpuhpStartPat, nullptr);
    CpuhpInstall(CpuhpState::StartingSyscallMsrs, "syscall-msrs", &CpuhpStartSyscallMsrs, nullptr);
    CpuhpInstall(CpuhpState::StartingLapic, "lapic-enable", &CpuhpStartLapic, nullptr);
    CpuhpInstall(CpuhpState::StartingTopology, "topology", &CpuhpStartTopology, nullptr);
}

extern "C" [[noreturn]] void ApEntryFromTrampoline(u32 cpu_id, u32 attempt_token)
{
    if (cpu_id == 0 || cpu_id >= acpi::kMaxCpus || !ApAttemptTokenMatchesCpu(attempt_token, cpu_id))
    {
        __atomic_store_n(&TrampU32At(kOffReadyToken), attempt_token | kApReadyFailure, __ATOMIC_RELEASE);
        ParkUnadmittedAp(attempt_token);
    }

    // Capturing parameters is not permission to mutate CPUHP/topology state.
    // A late AP whose BSP wait expired sees Reject and parks here, before any
    // shared subsystem initialization.
    for (;;)
    {
        const u32 gate = __atomic_load_n(&g_ap_admission[cpu_id], __ATOMIC_ACQUIRE);
        if (gate == ApGateValue(attempt_token, kApGateInitialize))
        {
            break;
        }
        if (gate == ApGateValue(attempt_token, kApGateReject))
        {
            ParkUnadmittedAp(attempt_token);
        }
        asm volatile("pause" ::: "memory");
    }

    // FIRST — before ANY call that can reach cpu::CurrentCpu(): bring
    // this AP's IA32_APIC_BASE into the kernel's chosen APIC mode (EN,
    // plus EXTD when the BSP selected x2APIC). IA32_APIC_BASE is a
    // per-CPU MSR; the BSP's LapicInit set EXTD only on itself and
    // flipped the GLOBAL g_x2apic. Everything below may call
    // cpu::CurrentCpu(), whose GSBASE==0 fallback reads the LAPIC ID —
    // with g_x2apic set that is `rdmsr 0x802`, which architecturally
    // #GPs on a CPU whose own EXTD bit is still 0 (SDM Vol 3
    // §10.12.1.2). This AP has no IDT yet, so the #GP escalates
    // IDT@0 → #DF → triple fault. The very first such call site is
    // the SpinLockAcquire(g_state_lock) inside CpuhpBringUp (lockdep
    // HeldLocksPush → CurrentCpu). Nested KVM models the #GP
    // faithfully and exposed this as the "SMP wedge" (the triple
    // fault lands as KVM_EXIT_SHUTDOWN, which -no-reboot turns into a
    // silently paused VM); QEMU TCG and VirtualBox are lenient about
    // the read and masked it — but real x2APIC silicon would
    // triple-fault every AP exactly like nested KVM. The same
    // programming inside CpuhpStartLapic (step 6) stays as the
    // idempotent belt-and-braces it always was; step 6 is
    // structurally too late to be the ONLY site.
    {
        u32 lo, hi;
        asm volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(0x1Bu));
        const u64 apic_base = (static_cast<u64>(hi) << 32) | lo;
        const u64 want_bits = LapicIsX2apic() ? ((1ULL << 11) | (1ULL << 10)) : (1ULL << 11);
        if ((apic_base & want_bits) != want_bits)
        {
            const u64 enabled = apic_base | want_bits;
            const u32 elo = static_cast<u32>(enabled & 0xFFFFFFFF);
            const u32 ehi = static_cast<u32>(enabled >> 32);
            asm volatile("wrmsr" : : "c"(0x1Bu), "a"(elo), "d"(ehi));
        }
    }

    cpu::PerCpu* const pcpu = g_ap_percpus[cpu_id];
    if (pcpu == nullptr || pcpu->lapic_id != LapicCurrentId())
    {
        __atomic_store_n(&TrampU32At(kOffReadyToken), attempt_token | kApReadyFailure, __ATOMIC_RELEASE);
        ParkUnadmittedAp(attempt_token);
    }

    // CPUHP's first operation acquires g_state_lock, whose lockdep/owner
    // bookkeeping calls CurrentCpu(). Install the already-validated PerCpu
    // pointer before entering that shared machinery so the AP never needs
    // LAPIC-based stale-GS recovery during normal bring-up. CpuhpStartGdt
    // repeats both writes immediately after LoadGdtForCurrent because that
    // descriptor load clears the hidden GS base; the duplication closes two
    // distinct windows and is intentionally idempotent.
    WriteMsrGsBase(reinterpret_cast<u64>(pcpu));
    WriteMsrKernelGsBase(reinterpret_cast<u64>(pcpu));

    // Walk the bring-up chain through every registered startup. The
    // chain runs the historic AP init steps (GDT/GS-base/IDT/CR4/
    // syscall-MSRs/LAPIC/topology) in their original numeric order;
    // each step is now a named state so a future failure has an
    // attributable bring-up point. Behaviour-identical to the
    // pre-migration inline sequence — see CpuhpStart* in this TU for
    // each step's body and rationale.
    //
    // CPUHP owns rollback on failure. Preserve its result so a partial AP
    // cannot be reported ready or admitted into the scheduler.
    const ::duetos::core::Result<void> bringup = ::duetos::cpu::CpuhpBringUp(cpu_id);
    if (!bringup.has_value())
    {
        // CpuhpBringUp has already rolled successful states back. Report the
        // exact failed attempt and park so the BSP can fail closed without
        // admitting a partially initialized CPU.
        __atomic_store_n(&TrampU32At(kOffReadyToken), attempt_token | kApReadyFailure, __ATOMIC_RELEASE);
        ParkUnadmittedAp(attempt_token);
    }

    // Signal full initialization BEFORE logging: the log path races with
    // BSP serial writes and can delay arbitrarily on contention.
    __atomic_store_n(&TrampU32At(kOffReadyToken), attempt_token, __ATOMIC_RELEASE);

    for (;;)
    {
        const u32 gate = __atomic_load_n(&g_ap_admission[cpu_id], __ATOMIC_ACQUIRE);
        if (gate == ApGateValue(attempt_token, kApGateRun))
        {
            break;
        }
        if (gate == ApGateValue(attempt_token, kApGateReject))
        {
            // CPUHP reached Online, but the BSP withdrew admission after its
            // bounded wait. Roll the CPUHP count/state back before parking.
            (void)::duetos::cpu::CpuhpTakeDown(cpu_id);
            ParkUnadmittedAp(attempt_token);
        }
        asm volatile("pause" ::: "memory");
    }

    core::LogWithValue(core::LogLevel::Info, "arch/smp", "AP online cpu_id", static_cast<u64>(cpu_id));
    KBP_PROBE_V(::duetos::debug::ProbeId::kSmpApOnline, cpu_id);

    // AP-bringup tracer. Raw SerialWrite so it's safe at the point
    // where the AP has its scheduler context but might still be
    // racing the BSP's klog rotation. Each step is a structural
    // boot-log sentinel — a missing line localises which step
    // wedged. Pairs with "[sched/idle] armed cpu_id=..." emitted
    // by SchedStartIdle on success. SerialLineGuard makes the
    // three Write*s atomic at the line level: without it, a peer
    // CPU's `LOADTEST:` / `[stress] pre  heap_used_KiB=` line could
    // grab `g_serial_lock` between our `[arch/smp] AP pre-enter
    // cpu_id=` and its hex/newline, splitting the line — observed
    // 2026-05-22 on `smp-stress-sweep.sh 8 8 5` SMP=8 repeat 1
    // as `LOADTEST:[arch/smp] AP pre-enter cpu_id= 0x...w[sched]`.
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[arch/smp] AP pre-enter cpu_id=");
        arch::SerialWriteHex(static_cast<u64>(cpu_id));
        arch::SerialWrite("\n");
    }

    // Hand off to the scheduler. SchedEnterOnAp spawns this CPU's
    // idle task, mints a boot sentinel as current_task, arms this
    // CPU's LAPIC timer, and never returns. The first timer IRQ on
    // this CPU dispatches Schedule(); from then on the AP runs
    // tasks routed to it via t->last_cpu (commit-2 affinity) plus
    // any work stolen by the idle path (commit-6 work-stealing).
    sched::SchedEnterOnAp(cpu_id);
}

u64 SmpStartAps()
{
    KASSERT(acpi::CpuCount() > 0, "arch/smp", "MADT reported zero CPUs");

    // Copy the trampoline image into physical 0x8000. Frame allocator
    // has the low 1 MiB permanently reserved, so nobody else owns this
    // memory.
    const u64 tramp_start = reinterpret_cast<u64>(ap_trampoline_start);
    const u64 tramp_end = reinterpret_cast<u64>(ap_trampoline_end);
    const u64 tramp_len = tramp_end >= tramp_start ? tramp_end - tramp_start : 0;
    if (tramp_len > 0x1000)
    {
        // Build-time invariant violated. Debug: panic so the
        // bloat is caught at boot. Release: log it and return 0 —
        // the BSP keeps running uniprocessor instead of halting
        // the whole machine over an SMP-only feature.
        core::DebugPanicOrWarnWithValue("arch/smp", "trampoline image larger than 4 KiB", tramp_len);
        // Always emit the structural sentinel — the determinism /
        // boot-log rigs grep this for the authoritative SMP count
        // and report `aps=?` (with the noise that entails) if it
        // never fires. Even on the trampoline-bloat early return,
        // BSP is online and that's a count.
        SerialWrite("\n[smp] online=1/?\n");
        return 0;
    }
    auto* dst = static_cast<u8*>(TrampVirt());
    for (u64 i = 0; i < tramp_len; ++i)
    {
        dst[i] = ap_trampoline_start[i];
    }

    // Shared parameters: the PML4 phys + the C++ entry point VA.
    // BSP's CR3 points at the kernel's single PML4; APs share it so
    // every kernel VA maps the same bytes everywhere.
    TrampU64At(kOffPml4) = ReadCr3() & ~0xFFFULL;
    TrampU64At(kOffEntry) = reinterpret_cast<u64>(&ApEntryFromTrampoline);

    // AP matching is full-width u32: `LapicRecord::apic_id` widened
    // to u32 when the ACPI MADT parser learned to read type-9
    // (Local x2APIC) records alongside type-0 (Local APIC) — see
    // acpi/acpi.h:60. `LapicCurrentId()` returns the matching
    // full-width value (`(raw >> 24)` for xAPIC, the unshifted
    // x2APIC MSR for x2APIC). xAPIC and x2APIC processors compare
    // cleanly in the same MADT enumeration loop.
    const u32 bsp_apic_id = LapicCurrentId();
    // Count of APs that actually came online — the return value, and
    // what the boot banner reports.
    u64 aps_started = 0;
    // Next per-AP slot index to hand out. Tracked SEPARATELY from
    // `aps_started` so a failed bring-up burns its slot instead of
    // letting the next AP reuse it — see the rationale at the point of
    // use below. cpu_id 0 is the BSP, so APs start at 1.
    u32 next_cpu_id = 1;
    for (u64 i = 0; i < acpi::CpuCount(); ++i)
    {
        const acpi::LapicRecord& rec = acpi::Lapic(i);
        if (rec.apic_id == bsp_apic_id)
        {
            continue;
        }
        if (!rec.enabled)
        {
            core::LogWithValue(core::LogLevel::Warn, "arch/smp", "skipping disabled AP apic_id",
                               static_cast<u64>(rec.apic_id));
            continue;
        }
        if (next_cpu_id > kMaxAps)
        {
            core::Log(core::LogLevel::Warn, "arch/smp", "AP slot limit reached; skipping remainder");
            break;
        }

        // Slot index for the AP we are ABOUT TO START. This must be
        // monotonic across ATTEMPTS, which is why it is no longer
        // derived from `aps_started` (a count of SUCCESSES).
        //
        // With the old `aps_started + 1`, an AP that failed to signal
        // within the bounded parameter-capture window left `aps_started`
        // unchanged, so the NEXT MADT entry was handed the very same
        // cpu_id -- overwriting g_ap_percpus[id] and g_ap_gdt_bundles[id]
        // and reusing the same guarded AP bootstrap stack.
        //
        // That is not merely a leak. The reason the retry path exists at
        // all is that a first SIPI can be slow to take (Intel recommends
        // the second SIPI precisely for this), so the timed-out AP may
        // still wake up afterwards -- and when it does it reads the
        // trampoline parameters, which now describe the NEXT AP. Two
        // physical CPUs would then run as the same cpu_id, sharing one
        // PerCpu, one GDT/TSS/IST set, and ONE KERNEL STACK. That is
        // immediate, unrecoverable memory corruption.
        //
        // Burning the slot instead is cheap (kMaxAps is 31 and real
        // machines use far fewer). The handshake below additionally stops
        // launching later APs if one never confirms that it captured these
        // mutable parameters; only then is it safe not to overwrite its
        // exclusively-owned stack/id/token while it may still wake late.
        const u32 cpu_id = next_cpu_id++;

        // Allocate per-AP PerCpu struct.
        // KPTI on: page-aligned frames with the entry area directly below
        // the struct (reached via negative GS offsets). KPTI off: KMalloc.
        auto* ap_pcpu = KptiAllocApPercpu();
        if (ap_pcpu == nullptr)
        {
            // Per-AP allocation failed. Debug: panic. Release:
            // log and skip this AP — the BSP and any APs that
            // already came up keep running.
            core::DebugPanicOrWarn("arch/smp", "KMalloc failed for AP PerCpu");
            continue;
        }
        // KMalloc does not zero. Zero the whole struct up front so
        // every PerCpu field has a defined (0/nullptr/false) initial
        // value — the explicit field assignments below then set the
        // ones that need a non-zero value. This makes the init a
        // property ("all of PerCpu starts zeroed") rather than a
        // hand-maintained whitelist: a newly-added PerCpu field can
        // no longer be silently left as KMalloc garbage (this is
        // exactly how sched_tasks_reaped was being read uninitialised
        // by SchedSumReaped).
        memset(ap_pcpu, 0, sizeof(cpu::PerCpu));
        ap_pcpu->cpu_id = cpu_id;
        ap_pcpu->lapic_id = rec.apic_id;
        ap_pcpu->current_task = nullptr;
        ap_pcpu->current_as = nullptr; // boot PML4 — APs come up on the kernel AS
        ap_pcpu->need_resched = false;
        ap_pcpu->kernel_rsp = 0;
        ap_pcpu->user_rsp_scratch = 0;
        // Snapshot + held-lock bookkeeping. Already zeroed by the
        // memset above; kept explicit because a stale
        // `panic_snapshot_valid` making a peer CPU look snapshotted
        // when it hasn't been NMI'd is the highest-consequence field
        // here and is worth documenting at the init site.
        ap_pcpu->panic_snapshot_valid = 0;
        ap_pcpu->panic_snapshot_rip = 0;
        ap_pcpu->panic_snapshot_rsp = 0;
        ap_pcpu->panic_snapshot_task = nullptr;
        ap_pcpu->held_locks_count = 0;
        for (u32 hl = 0; hl < cpu::kPerCpuMaxHeldLocks; ++hl)
        {
            ap_pcpu->held_locks[hl] = nullptr;
            ap_pcpu->held_lock_rips[hl] = 0;
        }
        // GDB stop-rendezvous fields. Zero — peer hasn't been
        // NMI-frozen yet on this AP.
        ap_pcpu->gdb_frozen_generation = 0;
        ap_pcpu->gdb_snapshot_rip = 0;
        ap_pcpu->gdb_snapshot_rsp = 0;
        ap_pcpu->gdb_snapshot_rflags = 0;
        ap_pcpu->gdb_frozen_frame = nullptr;
        // Lock-pass slot — empty until this AP enters Schedule().
        ap_pcpu->ctxsw_lock_to_release = nullptr;
        ap_pcpu->ctxsw_lock_flags = 0;
        // Deferred-zombie slot — empty until a task on this AP exits.
        ap_pcpu->ctxsw_dying_task_to_zombie = nullptr;
        // Per-CPU runqueue heads — empty until SchedEnterOnAp spawns
        // this AP's idle task and tasks migrate here via wake routing.
        // One head/tail pair per MLFQ Normal band, plus the unbanded
        // Idle band. The memset above already zeroed all of these;
        // the explicit loop documents the contract.
        for (u32 band = 0; band < cpu::kSchedBands; ++band)
        {
            ap_pcpu->runq_head[band] = nullptr;
            ap_pcpu->runq_tail[band] = nullptr;
            ap_pcpu->runq_band_len[band] = 0;
        }
        ap_pcpu->runq_head_idle = nullptr;
        ap_pcpu->runq_tail_idle = nullptr;
        ap_pcpu->runq_normal_len = 0;
        ap_pcpu->runq_pop_counter = 0;
        // TSS slot wired by AllocateApGdt below, before the AP runs.
        ap_pcpu->tss = nullptr;
        // Liveness flag — flipped to true at the END of this loop
        // iteration, AFTER the exact ready token confirms CPUHP has
        // completed. Until then `PickClusterPlacement` skips this
        // slot, so a wakeable task on the BSP can't be routed to
        // an AP that isn't running yet. The memset above already
        // zeroed it; explicit assignment documents the contract.
        ap_pcpu->online = false;

        // Allocate this AP's GDT clone + TSS body + 3 IST stacks.
        // ApEntryFromTrampoline picks them up via g_ap_gdt_bundles
        // and loads them via LoadGdtForCurrent before enabling LAPIC.
        ApGdtBundle* bundle = AllocateApGdt(ap_pcpu);
        if (bundle == nullptr)
        {
            // Out of memory, or KPTI refused this CPU (full trampoline
            // range table / entry area not mappable). A legitimate degraded
            // mode in every build: WARN + probe, the AP stays offline and
            // the boot continues on the CPUs already up.
            KLOG_WARN_V("arch/smp", "AP refused: GDT/TSS bundle unavailable (OOM or KPTI); AP stays offline",
                        static_cast<u64>(cpu_id));
            KBP_PROBE_V(::duetos::debug::ProbeId::kSmpApRefused, cpu_id);
            KptiFreeApPercpu(ap_pcpu);
            g_ap_percpus[cpu_id] = nullptr;
            continue;
        }
        g_ap_gdt_bundles[cpu_id] = bundle;
        g_ap_percpus[cpu_id] = ap_pcpu;
        // NOTE: g_cpu_id_limit is NOT bumped here — the scheduler's
        // wake-side routing (`PickClusterPlacement`, `TargetPerCpuFor`)
        // iterates up to `SmpCpuIdLimit()`, and exposing this AP's
        // slot before it has actually flipped online would route
        // wakeable tasks (like THIS task, the BSP boot task, after
        // SchedSleepTicks below) to a runqueue with no AP to run
        // them. Set the limit AFTER the AP signals online via
        // `g_cpus_online` below.

        // Persistent per-AP bootstrap stack. AP startup now performs the full
        // CPUHP chain and scheduler admission before its first context switch;
        // a heap allocation would let an overflow corrupt adjacent kernel
        // objects. Use the same guard-paged arena as scheduler-owned stacks.
        //
        // The stack remains mapped for the CPU lifetime: a rejected AP parks
        // on it forever, while an admitted AP abandons it only after the first
        // scheduler switch. Reclaiming the admitted case needs a post-switch
        // ownership handoff and is deliberately separate from this safety fix.
        auto* stack = static_cast<u8*>(mm::AllocateKernelStack(mm::kKernelStackUsableBytes));
        if (stack == nullptr)
        {
            // Per-AP guarded-stack allocation failed. Debug: panic.
            // Release: undo the PerCpu we just allocated and skip
            // this AP. Slightly-higher g_cpu_id_limit is harmless
            // — bounded loops just iterate over an empty slot.
            core::DebugPanicOrWarn("arch/smp", "AllocateKernelStack failed for AP bootstrap stack");
            g_ap_percpus[cpu_id] = nullptr;
            KptiFreeApPercpu(ap_pcpu);
            continue;
        }
        const u32 attempt_token = MakeApAttemptToken(g_ap_attempt_generation++, cpu_id);
        KASSERT(ApAttemptTokenMatchesCpu(attempt_token, cpu_id), "arch/smp", "AP attempt token overflowed");

        const u64 stack_top = reinterpret_cast<u64>(stack + mm::kKernelStackUsableBytes);
        g_ap_bootstrap_stack_tops[cpu_id] = stack_top;
        TrampU64At(kOffStack) = stack_top;
        TrampU32At(kOffCpuId) = cpu_id;
        TrampU32At(kOffAttemptToken) = attempt_token;
        __atomic_store_n(&g_ap_admission[cpu_id], 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&TrampU32At(kOffCapturedToken), 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&TrampU32At(kOffParkedToken), 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&TrampU32At(kOffReadyToken), 0u, __ATOMIC_RELEASE);

        // Compose the "starting AP" log as one atomic SerialWrite
        // instead of going through klog's multi-fragment path. The
        // klog form (timestamp/level/tag/msg/val) is structurally
        // splittable under the same race as the existing
        // `[smp] online=` sentinel — see the post-loop builder
        // below for the same rationale. Composing one buffer also
        // lets the next post-mortem grep for `[arch/smp] starting`
        // as a single line.
        {
            char buf[64];
            u32 n = 0;
            const char* p = "[arch/smp] starting AP apic_id=0x";
            while (*p)
                buf[n++] = *p++;
            // Render rec.apic_id zero-padded. 2 digits for the legacy
            // xAPIC table entry (8-bit MADT type-0 field), 8 digits
            // for x2APIC (32-bit MADT type-9 field) so IDs above the
            // 8-bit range render unambiguously.
            const u32 aid = rec.apic_id;
            const char hex[] = "0123456789abcdef";
            const u32 digits = rec.is_x2apic ? 8u : 2u;
            for (u32 remaining = digits; remaining > 0; --remaining)
                buf[n++] = hex[(aid >> ((remaining - 1u) * 4u)) & 0xFu];
            buf[n++] = '\n';
            buf[n] = '\0';
            SerialWrite(buf);
        }

        // Software breakpoints patch kernel .text with a local-only TLB
        // flush: retire them while no peer can be executing that page.
        // Idempotent; a lock-free no-op after the first AP.
        ::duetos::debug::BpRetireSoftwareForSmp();

        // INIT IPI (assert). Per Intel SDM Vol. 3A §8.4.4.
        SmpSendIpi(rec.apic_id, kIcrDeliveryInit | kIcrLevelAssert);

        // 10 ms wait between INIT and SIPI per Intel SDM. Routed
        // through the single-source-of-truth `Delay10msApproximate`
        // helper instead of `SchedSleepTicks(1)` (yielding) or a
        // bare `pause` loop (wedges under QEMU TCG with LTO — the
        // emulator never advances the guest clock without a yield-
        // virtual-time side effect like `hlt`). The
        // routing-to-offline-AP race the original yielding shape
        // surfaced under SMP=8 release (2026-05-22) is closed at the
        // scheduler layer by `PerCpu::online` and the deferred
        // `g_cpu_id_limit` bump below — but routing through
        // `Delay10msApproximate` also keeps this caller off the
        // scheduler entirely, so a future change to wake-side
        // routing can't re-open the same trap.
        Delay10msApproximate();

        // SIPI with vector = trampoline_phys >> 12 = 0x08.
        const u32 sipi = kIcrDeliveryStartup | (kTrampolinePhys >> 12);
        SmpSendIpi(rec.apic_id, sipi);

        // Phase 1 waits only for the assembly-loaded parameters to be
        // captured. A retry is safe while no AP has published this token;
        // once captured, a second SIPI would target an already-running CPU.
        constexpr u64 kCaptureTimeoutTicks = 20; // * 10 ms = 200 ms
        bool captured = WaitForApToken(kOffCapturedToken, attempt_token, kCaptureTimeoutTicks);
        if (!captured)
        {
            // Intel recommends a second SIPI if the first doesn't take.
            SmpSendIpi(rec.apic_id, sipi);
            captured = WaitForApToken(kOffCapturedToken, attempt_token, kCaptureTimeoutTicks);
            if (!captured)
            {
                // This AP might still wake and read the current parameter
                // block. Reject it before CPUHP and stop the enumeration so
                // no later attempt can overwrite its stack/id/token.
                __atomic_store_n(&g_ap_admission[cpu_id], ApGateValue(attempt_token, kApGateReject), __ATOMIC_RELEASE);
                core::LogWithValue(core::LogLevel::Error, "arch/smp",
                                   "AP never captured startup parameters; aborting AP bring-up",
                                   static_cast<u64>(rec.apic_id));
                break;
            }
        }

        // Phase 2 authorizes this exact slot/generation to initialize. CPUHP
        // emits several serialized debug lines and legitimately exceeded the
        // former 400 ms all-in-one timeout under a contended 4-vCPU boot, so
        // give initialized work a separate five-second bound.
        __atomic_store_n(&g_ap_admission[cpu_id], ApGateValue(attempt_token, kApGateInitialize), __ATOMIC_RELEASE);
        constexpr u64 kInitializeTimeoutTicks = 500; // * 10 ms = 5 s
        const ApReadyResult ready = WaitForApReady(attempt_token, kInitializeTimeoutTicks);
        if (ready != ApReadyResult::Ready)
        {
            __atomic_store_n(&g_ap_admission[cpu_id], ApGateValue(attempt_token, kApGateReject), __ATOMIC_RELEASE);
            core::LogWithValue(core::LogLevel::Error, "arch/smp",
                               ready == ApReadyResult::Failed ? "AP CPUHP initialization failed; aborting AP bring-up"
                                                              : "AP initialization timed out; aborting AP bring-up",
                               static_cast<u64>(rec.apic_id));

            // The AP captured its private stack/id before initialization was
            // authorized. Do not let the BSP finalize topology until that AP
            // confirms CPUHP has rolled back and it is parked.
            constexpr u64 kParkTimeoutTicks = 500; // * 10 ms = 5 s
            if (!WaitForApToken(kOffParkedToken, attempt_token, kParkTimeoutTicks))
            {
                core::PanicWithValue("arch/smp", "rejected AP did not quiesce", static_cast<u64>(rec.apic_id));
            }
            break;
        }

        ++aps_started;
        // Mask local IRQs across online + kApGateRun publication so a timer
        // preemption on BSP cannot migrate this task onto the AP before the
        // AP is released past its admission spin-loop.
        {
            u64 irq_flags = 0;
            asm volatile("pushfq; pop %0; cli" : "=r"(irq_flags) : : "memory");
            ++g_cpus_online;
            if (cpu_id + 1 > g_cpu_id_limit)
            {
                g_cpu_id_limit = cpu_id + 1;
            }
            __atomic_store_n(&ap_pcpu->online, true, __ATOMIC_RELEASE);
            __atomic_store_n(&g_ap_admission[cpu_id], ApGateValue(attempt_token, kApGateRun), __ATOMIC_RELEASE);
            asm volatile("push %0; popfq" : : "r"(irq_flags) : "memory", "cc");
        }
    }

    const u64 gsbase_fallbacks = cpu::CurrentCpuGsbaseFallbackCount();
    KASSERT_WITH_VALUE(gsbase_fallbacks == 0, "arch/smp", "AP bring-up required stale GSBASE fallback",
                       gsbase_fallbacks);

    // Structural sentinel — ONE atomic SerialWrite so it stays a
    // clean, greppable line. The klog tally below renders as
    // several SerialWrite fragments (timestamp/level/tag/msg/val)
    // and the just-onlined APs print their own online/probe lines
    // concurrently in this window, so the klog form reliably
    // interleaves and is NOT reliably parseable. A single
    // SerialWrite of a pre-built buffer takes g_serial_lock once
    // for the whole line and cannot be split. CI + the boot-log /
    // determinism rigs grep this for the authoritative SMP count.
    {
        const u64 online = g_cpus_online;
        const u64 total = acpi::CpuCount();
        char buf[40];
        u32 n = 0;
        // Lead with '\n' so a partial klog fragment another CPU
        // left dangling (no newline yet) is terminated and this
        // sentinel always starts at column 0 — whole-line greps,
        // not just substring, then find it.
        buf[n++] = '\n';
        const char* p = "[smp] online=";
        while (*p)
            buf[n++] = *p++;
        auto put = [&](u64 v)
        {
            char t[20];
            u32 k = 0;
            do
            {
                t[k++] = static_cast<char>('0' + (v % 10));
                v /= 10;
            } while (v != 0);
            while (k > 0)
                buf[n++] = t[--k];
        };
        put(online);
        buf[n++] = '/';
        put(total);
        buf[n++] = '\n';
        buf[n] = '\0';
        SerialWrite(buf);
    }

    LockDownBootLowIdentityMap();

    core::LogWithValue(core::LogLevel::Info, "arch/smp", "SMP bring-up complete, cpus_online", g_cpus_online);
    return aps_started;
}

namespace
{

// IPI-call callback delivered to each online AP during SmpPrepareApsForSuspend.
// Returns immediately so ipi_call's `g_in_drain[cpu_id]` resets cleanly and
// TrapDispatch sends LAPIC EOI + invokes Schedule(), which evacuates any
// running task onto BSP and transitions the AP into IdleMain -> SmpApEnterS3ParkLoop.
void ApS3ParkRequestCallback(void*)
{
    sched::SetNeedResched();
}

void SetApTrampolineLowMapping(bool mapped)
{
    if (g_low_identity_pt_phys == 0)
    {
        return;
    }
    constexpr u64 kApTrampPtIdx = kTrampolinePhys >> 12;
    auto* pt = static_cast<u64*>(mm::PhysToVirt(g_low_identity_pt_phys));
    if (pt == nullptr)
    {
        return;
    }
    const u64 pte = mapped ? (kTrampolinePhys | mm::kPagePresent | mm::kPageWritable) : 0ULL;
    {
        duetos::sync::SpinLockGuard guard(g_tlb_shootdown_lock);
        __atomic_store_n(&pt[kApTrampPtIdx], pte, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        arch::WriteCr3(arch::ReadCr3());
        KptiNoteUserTlbFlush(); // the reload only flushed the kernel PCID
    }
    if (!mapped)
    {
        cpu::PerCpu* self = cpu::CurrentCpu();
        const u32 self_id = (self != nullptr) ? self->cpu_id : 0u;
        const u32 limit = SmpCpuIdLimit();
        for (u32 id = 0; id < limit; ++id)
        {
            if (id == self_id)
            {
                continue;
            }
            cpu::PerCpu* peer = SmpGetPercpu(id);
            if (peer == nullptr || !__atomic_load_n(&peer->tlb_ipi_ready, __ATOMIC_ACQUIRE))
            {
                continue;
            }
            constexpr u32 kFlushRetryLimit = 100000u;
            for (u32 attempt = 0; attempt < kFlushRetryLimit; ++attempt)
            {
                if (cpu::IpiCallOne(id, &FlushLocalCr3Callback, nullptr, /*wait=*/true))
                {
                    break;
                }
                asm volatile("pause" ::: "memory");
            }
        }
    }
}

void WaitOneTickOrPause()
{
    const u64 t0 = TimerTicks();
    for (u32 spin = 0; spin < 1024u; ++spin)
    {
        if (TimerTicks() != t0)
        {
            return;
        }
        asm volatile("pause" ::: "memory");
    }
    if (TimerTicks() == t0)
    {
        asm volatile("sti; hlt" ::: "memory");
    }
}

} // namespace

bool SmpApShouldParkForS3()
{
    cpu::PerCpu* self = cpu::CurrentCpu();
    if (self == nullptr || self->cpu_id == 0 || self->cpu_id >= acpi::kMaxCpus)
    {
        return false;
    }
    const u64 req = __atomic_load_n(&g_ap_s3_park_requested[self->cpu_id], __ATOMIC_ACQUIRE);
    return req != 0ULL && !SmpS3ParkIsCommitted(req);
}

void SmpApEnterS3ParkLoop()
{
    cpu::PerCpu* self = cpu::CurrentCpu();
    if (self == nullptr || self->cpu_id == 0 || self->cpu_id >= acpi::kMaxCpus)
    {
        return;
    }
    const u32 cpu_id = self->cpu_id;

    // Mask interrupts across the commit CAS so nothing can preempt between
    // committing `kApParkCommitBit` and executing `wbinvd; hlt`. If BSP has
    // already timed out and cancelled the request (`slot == 0`), restore
    // RFLAGS and return cleanly to the idle loop without halting.
    u64 saved_rflags = 0;
    asm volatile("pushfq; pop %0; cli" : "=r"(saved_rflags)::"memory");

    u64 expected = __atomic_load_n(&g_ap_s3_park_requested[cpu_id], __ATOMIC_ACQUIRE);
    while (expected != 0ULL && !SmpS3ParkIsCommitted(expected))
    {
        const u64 committed = SmpS3ParkCommittedValue(expected);
        if (__atomic_compare_exchange_n(&g_ap_s3_park_requested[cpu_id], &expected, committed, /*weak=*/false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        {
            const u64 gen = SmpS3ParkRequestValue(expected);
            __atomic_store_n(&self->tlb_ipi_ready, false, __ATOMIC_RELEASE);
            // Flush all dirty cache lines to DRAM before entering S3 power-off.
            asm volatile("wbinvd" ::: "memory");
            __atomic_store_n(&g_ap_s3_parked[cpu_id], gen, __ATOMIC_RELEASE);
            for (;;)
            {
                asm volatile("hlt" ::: "memory");
            }
        }
    }

    asm volatile("push %0; popfq" ::"r"(saved_rflags) : "memory", "cc");
}

u32 SmpS3ParkedApCount()
{
    return g_s3_state.saved_parked_count;
}

bool SmpPrepareApsForSuspend()
{
    // Fail closed if invoked on a non-BSP CPU (or before BSP PerCpu exists):
    // an AP must never issue a park request against itself.
    cpu::PerCpu* self = cpu::CurrentCpu();
    if (self == nullptr || !SmpS3CallerIsBsp(self->cpu_id))
    {
        core::LogWithValue(core::LogLevel::Error, "arch/smp", "SmpPrepareApsForSuspend requires BSP caller; refusing",
                           self != nullptr ? static_cast<u64>(self->cpu_id) : ~0ULL);
        return false;
    }

    u32 online_ap_mask = 0;
    const u32 limit = g_cpu_id_limit < acpi::kMaxCpus ? g_cpu_id_limit : static_cast<u32>(acpi::kMaxCpus);
    for (u32 id = 1; id < limit; ++id)
    {
        cpu::PerCpu* ap = g_ap_percpus[id];
        if (ap != nullptr && __atomic_load_n(&ap->online, __ATOMIC_ACQUIRE))
        {
            online_ap_mask |= (1u << id);
        }
    }

    SmpS3BeginPrepare(g_s3_state, online_ap_mask);
    if (online_ap_mask == 0)
    {
        return true;
    }

    const u64 gen = g_s3_state.park_generation;
    for (u32 id = 1; id < limit; ++id)
    {
        if ((online_ap_mask & (1u << id)) == 0)
        {
            continue;
        }
        cpu::PerCpu* ap = g_ap_percpus[id];
        __atomic_store_n(&g_ap_s3_parked[id], 0ULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_ap_s3_park_requested[id], gen, __ATOMIC_RELEASE);
        // Stop scheduler wake/steal routing to this AP immediately.
        __atomic_store_n(&ap->online, false, __ATOMIC_RELEASE);
        __atomic_store_n(&ap->scheduler_ready, false, __ATOMIC_RELEASE);
        (void)cpu::IpiCallOne(id, &ApS3ParkRequestCallback, nullptr, /*wait=*/false);
    }

    constexpr u64 kApParkTimeoutTicks = 200; // 2 s at 100 Hz
    const u64 start = TimerTicks();
    u64 last_kick_tick = start;
    while (!SmpS3AllParked(g_s3_state))
    {
        for (u32 id = 1; id < limit; ++id)
        {
            const u32 bit = 1u << id;
            if ((g_s3_state.target_mask & bit) == 0 || (g_s3_state.parked_mask & bit) != 0)
            {
                continue;
            }
            if (__atomic_load_n(&g_ap_s3_parked[id], __ATOMIC_ACQUIRE) == gen)
            {
                (void)SmpS3RecordApParked(g_s3_state, id, gen);
            }
        }
        if (SmpS3AllParked(g_s3_state))
        {
            break;
        }
        const u64 now = TimerTicks();
        if (now - start >= kApParkTimeoutTicks)
        {
            break;
        }
        if (now - last_kick_tick >= 10)
        {
            last_kick_tick = now;
            const u32 missing = SmpS3UnparkedMask(g_s3_state);
            for (u32 id = 1; id < limit; ++id)
            {
                if ((missing & (1u << id)) != 0)
                {
                    SmpSendReschedIpi(id);
                }
            }
        }
        WaitOneTickOrPause();
    }

    if (SmpS3AllParked(g_s3_state))
    {
        for (u32 id = 1; id < limit; ++id)
        {
            if ((g_s3_state.parked_mask & (1u << id)) == 0)
            {
                continue;
            }
            (void)cpu::CpuhpTakeDown(id);
            if (g_cpus_online > 1)
            {
                --g_cpus_online;
            }
        }
        {
            arch::SerialLineGuard guard;
            SerialWrite("[smp/s3] parked APs=");
            SerialWriteHex(g_s3_state.saved_parked_count);
            SerialWrite("\n");
        }
        return true;
    }

    // Fail-closed rollback: an AP did not park in time. Atomically cancel every
    // target AP's request slot with exchange(..., 0). Any AP that won the commit
    // CAS before our exchange is already entering/in `cli; wbinvd; hlt` — wait
    // briefly for its wbinvd completion and fold it into `parked_mask` so
    // SmpResumeApsAfterS3() revives it via INIT-SIPI-SIPI instead of marking a
    // halted CPU `online = true`.
    for (u32 id = 1; id < limit; ++id)
    {
        const u32 bit = 1u << id;
        if ((g_s3_state.target_mask & bit) == 0u)
        {
            continue;
        }
        const u64 prev = __atomic_exchange_n(&g_ap_s3_park_requested[id], 0ULL, __ATOMIC_ACQ_REL);
        if ((g_s3_state.parked_mask & bit) != 0u)
        {
            continue;
        }
        if (SmpS3ParkIsCommitted(prev) && SmpS3ParkRequestValue(prev) == gen)
        {
            constexpr u64 kCommitDrainTimeoutTicks = 50;
            const u64 drain_start = TimerTicks();
            while (__atomic_load_n(&g_ap_s3_parked[id], __ATOMIC_ACQUIRE) != gen &&
                   TimerTicks() - drain_start < kCommitDrainTimeoutTicks)
            {
                asm volatile("pause" ::: "memory");
            }
            (void)SmpS3RecordApParked(g_s3_state, id, gen);
        }
        else if (__atomic_load_n(&g_ap_s3_parked[id], __ATOMIC_ACQUIRE) == gen)
        {
            (void)SmpS3RecordApParked(g_s3_state, id, gen);
        }
    }
    const u32 unparked = SmpS3UnparkedMask(g_s3_state);
    for (u32 id = 1; id < limit; ++id)
    {
        if ((unparked & (1u << id)) != 0)
        {
            cpu::PerCpu* ap = g_ap_percpus[id];
            if (ap != nullptr)
            {
                __atomic_store_n(&ap->scheduler_ready, true, __ATOMIC_RELEASE);
                __atomic_store_n(&ap->online, true, __ATOMIC_RELEASE);
            }
        }
        else if ((g_s3_state.parked_mask & (1u << id)) != 0)
        {
            (void)cpu::CpuhpTakeDown(id);
            if (g_cpus_online > 1)
            {
                --g_cpus_online;
            }
        }
    }
    {
        arch::SerialLineGuard guard;
        SerialWrite("[smp/s3] AP park timeout — rolling back parked=");
        SerialWriteHex(g_s3_state.saved_parked_count);
        SerialWrite(" missing_mask=");
        SerialWriteHex(unparked);
        SerialWrite("\n");
    }
    if (g_s3_state.parked_mask != 0)
    {
        (void)SmpResumeApsAfterS3();
    }
    else
    {
        SmpS3FinishResume(g_s3_state);
    }
    return false;
}

u32 SmpResumeApsAfterS3()
{
    const u32 parked_mask = g_s3_state.parked_mask;
    if (parked_mask == 0)
    {
        SmpS3FinishResume(g_s3_state);
        return 0;
    }

    const u64 tramp_start = reinterpret_cast<u64>(ap_trampoline_start);
    const u64 tramp_end = reinterpret_cast<u64>(ap_trampoline_end);
    const u64 tramp_len = tramp_end >= tramp_start ? tramp_end - tramp_start : 0;
    if (tramp_len == 0 || tramp_len > 0x1000)
    {
        SmpS3FinishResume(g_s3_state);
        return 0;
    }

    // Re-expose physical 0x8000 in the isolated boot_pml4[0] identity table
    // for the duration of INIT-SIPI-SIPI so waking APs can enable paging and
    // publish OFF_CAPTURED_TOKEN.
    SetApTrampolineLowMapping(true);

    auto* dst = static_cast<u8*>(TrampVirt());
    for (u64 i = 0; i < tramp_len; ++i)
    {
        dst[i] = ap_trampoline_start[i];
    }
    TrampU64At(kOffPml4) = mm::BootPml4Phys() & ~0xFFFULL;
    TrampU64At(kOffEntry) = reinterpret_cast<u64>(&ApEntryFromTrampoline);

    u32 resumed = 0;
    const u32 limit = g_cpu_id_limit < acpi::kMaxCpus ? g_cpu_id_limit : static_cast<u32>(acpi::kMaxCpus);
    for (u32 cpu_id = 1; cpu_id < limit; ++cpu_id)
    {
        if ((parked_mask & (1u << cpu_id)) == 0)
        {
            continue;
        }
        cpu::PerCpu* ap_pcpu = g_ap_percpus[cpu_id];
        const u64 stack_top = g_ap_bootstrap_stack_tops[cpu_id];
        if (ap_pcpu == nullptr || stack_top == 0)
        {
            continue;
        }

        __atomic_store_n(&g_ap_s3_park_requested[cpu_id], 0ULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_ap_s3_parked[cpu_id], 0ULL, __ATOMIC_RELEASE);
        __atomic_store_n(&ap_pcpu->tlb_ipi_ready, false, __ATOMIC_RELEASE);
        __atomic_store_n(&ap_pcpu->online, false, __ATOMIC_RELEASE);
        __atomic_store_n(&ap_pcpu->scheduler_ready, false, __ATOMIC_RELEASE);
        if (g_ap_gdt_bundles[cpu_id] != nullptr && g_ap_gdt_bundles[cpu_id]->gdt != nullptr)
        {
            g_ap_gdt_bundles[cpu_id]->gdt[3] &= ~(1ULL << 41);
        }

        const u32 attempt_token = MakeApAttemptToken(g_ap_attempt_generation++, cpu_id);
        TrampU64At(kOffStack) = stack_top;
        TrampU32At(kOffCpuId) = cpu_id;
        TrampU32At(kOffAttemptToken) = attempt_token;
        __atomic_store_n(&g_ap_admission[cpu_id], 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&TrampU32At(kOffCapturedToken), 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&TrampU32At(kOffParkedToken), 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&TrampU32At(kOffReadyToken), 0u, __ATOMIC_RELEASE);

        // Same single-CPU text-patch invariant as SmpStartAps; already
        // latched by boot bring-up, so this is a lock-free no-op here.
        ::duetos::debug::BpRetireSoftwareForSmp();
        SmpSendIpi(ap_pcpu->lapic_id, kIcrDeliveryInit | kIcrLevelAssert);
        Delay10msApproximate();

        const u32 sipi = kIcrDeliveryStartup | (kTrampolinePhys >> 12);
        SmpSendIpi(ap_pcpu->lapic_id, sipi);

        constexpr u64 kCaptureTimeoutTicks = 20; // 200 ms
        bool captured = WaitForApToken(kOffCapturedToken, attempt_token, kCaptureTimeoutTicks);
        if (!captured)
        {
            SmpSendIpi(ap_pcpu->lapic_id, sipi);
            captured = WaitForApToken(kOffCapturedToken, attempt_token, kCaptureTimeoutTicks);
            if (!captured)
            {
                __atomic_store_n(&g_ap_admission[cpu_id], ApGateValue(attempt_token, kApGateReject), __ATOMIC_RELEASE);
                core::LogWithValue(core::LogLevel::Error, "arch/smp",
                                   "S3 AP resume failed capture; aborting remaining APs",
                                   static_cast<u64>(ap_pcpu->lapic_id));
                break;
            }
        }

        __atomic_store_n(&g_ap_admission[cpu_id], ApGateValue(attempt_token, kApGateInitialize), __ATOMIC_RELEASE);
        constexpr u64 kInitializeTimeoutTicks = 500; // 5 s
        const ApReadyResult ready = WaitForApReady(attempt_token, kInitializeTimeoutTicks);
        if (ready != ApReadyResult::Ready)
        {
            __atomic_store_n(&g_ap_admission[cpu_id], ApGateValue(attempt_token, kApGateReject), __ATOMIC_RELEASE);
            core::LogWithValue(core::LogLevel::Error, "arch/smp", "S3 AP resume CPUHP init failed/timed out",
                               static_cast<u64>(ap_pcpu->lapic_id));
            constexpr u64 kParkTimeoutTicks = 500;
            (void)WaitForApToken(kOffParkedToken, attempt_token, kParkTimeoutTicks);
            break;
        }

        // Release AP into SchedEnterOnAp FIRST and wait until its idle task,
        // LAPIC timer, and TLB shootdown domain are armed (`scheduler_ready`)
        // before flipping `online = true`. Flipping `online` beforehand opens
        // a circular deadlock where a timer IRQ migrates the BSP boot task
        // onto an AP still spinning for `kApGateRun`.
        __atomic_store_n(&g_ap_admission[cpu_id], ApGateValue(attempt_token, kApGateRun), __ATOMIC_RELEASE);
        constexpr u64 kSchedReadyTimeoutTicks = 500;
        const u64 ready_start = TimerTicks();
        while (!__atomic_load_n(&ap_pcpu->scheduler_ready, __ATOMIC_ACQUIRE) &&
               TimerTicks() - ready_start < kSchedReadyTimeoutTicks)
        {
            asm volatile("pause" ::: "memory");
        }
        const bool sched_ready = __atomic_load_n(&ap_pcpu->scheduler_ready, __ATOMIC_ACQUIRE);
        if (!SmpS3FinalizeApResume(g_s3_state, cpu_id, sched_ready))
        {
            core::LogWithValue(core::LogLevel::Error, "arch/smp",
                               "S3 AP resume timed out waiting for scheduler_ready; leaving AP offline",
                               static_cast<u64>(ap_pcpu->lapic_id));
            continue;
        }
        ++g_cpus_online;
        ++resumed;
        __atomic_store_n(&ap_pcpu->online, true, __ATOMIC_RELEASE);
    }

    // Re-lock the low identity map to S3-wake-only (0x9000 RO+X).
    SetApTrampolineLowMapping(false);

    const u32 expected = g_s3_state.saved_parked_count;
    SmpS3FinishResume(g_s3_state);
    {
        arch::SerialLineGuard guard;
        SerialWrite("[smp/s3] resumed APs=");
        SerialWriteHex(resumed);
        SerialWrite("/");
        SerialWriteHex(expected);
        SerialWrite(" online=");
        SerialWriteHex(g_cpus_online);
        SerialWrite("\n");
    }
    return resumed;
}

} // namespace duetos::arch
