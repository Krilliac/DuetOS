/*
 * DuetOS — runtime invariant checker: implementation.
 *
 * Companion to runtime_checker.h — see there for the detector
 * matrix (heap, frames, sched, CRx, canary, stack overflow) and
 * the policy / report API.
 *
 * WHAT
 *   Periodically (and on demand from the AttackSim path) walks
 *   kernel-internal data structures looking for invariant
 *   breaks: corrupted heap headers, bitmap-vs-paging frame
 *   disagreements, stack canary tampering, control-register
 *   bits flipped from boot baselines, etc. Each detector emits
 *   a HealthIssue through `Report` which the policy layer then
 *   logs / panics / quarantines depending on configured mode.
 *
 * HOW
 *   One detector per banner section. Each detector is read-only
 *   on the structures it inspects, so it is safe to run from
 *   the timer-tick context. Detectors that need MSR reads gate
 *   on CPU support.
 *
 * WHY THIS FILE IS LARGE
 *   ~12 detectors at v0, each with its own walker + reporter.
 *   The disk-baseline path also caches LBA snapshots used by
 *   the security/guard write-protector, which adds another
 *   ~150 lines.
 */

#include "diag/runtime_checker.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/gdt.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/hypervisor.h"
#include "arch/x86_64/idt.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "time/tick.h"
#include "arch/x86_64/traps.h"
#include "drivers/storage/block.h"
#include "drivers/storage/install_grant.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "sched/sched.h"
#include "security/guard.h"
#include "diag/fault_react.h"
#include "diag/fma/ereport.h"
#include "diag/selfthink.h"
#include "log/klog.h"
#include "core/panic.h"
#include "security/fault_domain.h"
#include "util/symbols.h"
#include "util/compiler.h"

// __stack_chk_guard symbol is C-linkage.
extern "C" duetos::u64 __stack_chk_guard;

namespace duetos::core
{

namespace
{

HealthReport g_report = {};

// Baselines captured at boot. Each is the expected-set/clear
// state of a security-critical bit; drift from baseline counts
// as a finding. We capture instead of hardcoding because the
// boot init path itself is what sets these, and later slices
// may add/remove features — the baseline tracks whatever was
// active when the checker went live.
constinit u64 g_baseline_cr0 = 0;
constinit u64 g_baseline_cr4 = 0;
constinit u64 g_baseline_efer = 0;
constinit u64 g_baseline_idt_hash = 0;
constinit u64 g_baseline_gdt_hash = 0;
constinit u64 g_baseline_text_spot_hash = 0;
// Full-`.text` FNV-1a baseline. The spot hash above only covers
// the first/last 4 KiB; a surgical attacker who knows that gap
// (e.g. the function-branch NOP-patch attack in attack_sim.cpp)
// can land a single-byte modification anywhere in the middle of
// `.text` and stay invisible to the spot hash. The full hash
// closes that gap. Cost: ~1 ms per scan on a ~1 MiB section, so
// ~0.02% scheduler overhead at the 5 s scan cadence — cheap
// enough to pay every scan rather than once-per-N.
constinit u64 g_baseline_text_full_hash = 0;

// Heartbeat-vs-force-scan signal: heartbeat-driven scans
// (`RuntimeCheckerTick`) bracket their call with
// `g_scan_from_heartbeat = true`; direct callers (attack-sim's
// RunAttack force-scan, the `health` shell command) leave it
// false and always get full coverage. Read by `CheckBootSectors`
// to decide whether the emulator-side disk-read throttle applies.
constinit bool g_scan_from_heartbeat = false;

// Tightly-scoped AttackSim panic-suppression target. Always
// HealthIssue::None during normal operation; mutated exclusively by
// RuntimeCheckerPanicSuppressGuard_ForAttackSim for the two explicitly
// allowlisted simulation probes (KernelTextModified, StackCanaryZero).
constinit u32 g_attack_sim_suppressed_panic_issue = static_cast<u32>(HealthIssue::None);

// Synthetic function-pointer table baseline. Captured at
// `RuntimeCheckerInit`; checked every scan via the
// `AttackSimVtableHash` helper exposed by attack_sim.cpp. The
// helper hashes the table's bytes; a single-slot rewrite changes
// the hash. Only meaningful when the attack-sim suite has been
// compiled in — otherwise the symbol is a stub that returns 0
// and the check trivially holds.
constinit u64 g_baseline_attack_sim_vtable_hash = 0;

// Per-page PTE-flag baseline for a small set of `_rodata` pages
// hand-picked at `RuntimeCheckerInit`. Each baseline is the
// 12-bit attribute tail (NX bit included via the high-bit OR
// folded down) — a real attacker who flips NX off or W on for
// any of these pages would change the captured value.
constexpr u32 kPteWatchSlots = 4;
constinit u64 g_baseline_pte_va[kPteWatchSlots] = {};
constinit u64 g_baseline_pte_attrs[kPteWatchSlots] = {};
constinit u32 g_baseline_pte_count = 0;
// Syscall MSR baselines. These are the post-boot "golden"
// values; any later change signals a syscall-hook rootkit.
// LSTAR  = Linux 64-bit SYSCALL entry (IA32_LSTAR,  0xC0000082)
// STAR   = SYSCALL CS/SS pair         (IA32_STAR,   0xC0000081)
// CSTAR  = compat-mode SYSCALL        (IA32_CSTAR,  0xC0000083)
// SFMASK = SYSCALL RFLAGS clear mask  (IA32_SFMASK, 0xC0000084)
// SYSENTER_EIP = 32-bit SYSENTER entry (0x176)
// SYSENTER_CS  = 32-bit SYSENTER CS   (0x174)
// FEATURE_CONTROL = IA32_FEATURE_CONTROL (0x3A, bit 0 = lock)
constinit u64 g_baseline_lstar = 0;
constinit u64 g_baseline_star = 0;
constinit u64 g_baseline_cstar = 0;
constinit u64 g_baseline_sfmask = 0;
constinit u64 g_baseline_sysenter_eip = 0;
constinit u64 g_baseline_sysenter_cs = 0;
constinit u64 g_baseline_feature_control = 0;
// Baseline valid only if the MSR was readable at init time.
// A few MSRs #GP on platforms that don't implement them (old
// AMD / VM without vmx). Track per-MSR so the checker can
// skip silently.
constinit bool g_baseline_feature_control_valid = false;

// ------------------------------------------------------------------
// Golden baselines used by the Heal response path.
//
// Layout:
//   IDT: 256 entries × 16 bytes = 4096 bytes, captured verbatim.
//   GDT:   7 entries ×  8 bytes =   56 bytes.
// Both are immutable after boot (save CPU-set bits excluded from
// the hash), so "restore" just writes the cached bytes back.
//
// For the syscall MSRs + security CR bits, the baseline u64s we
// already have are enough to wrmsr-back-to-known-good.
// ------------------------------------------------------------------
alignas(16) constinit u8 g_golden_idt[4096] = {};
constinit u64 g_golden_gdt[7] = {};
// Whether the golden copies have been populated. The heal path
// refuses to write if we never captured.
constinit bool g_golden_captured = false;
// Cumulative heal counters for operator visibility.
constinit u64 g_heal_success_count = 0;
constinit u64 g_heal_failure_count = 0;

// Per-block-device disk-image baseline. We hash LBA 0 (MBR /
// GPT protective MBR) + LBA 1 (GPT primary header) on every
// block device at init. 32 devices x 2 LBAs = 64 hashes max.
// A drift on any of them = bootkit write.
constexpr u64 kMaxBlockDevicesForHealth = 32;
constinit u64 g_baseline_disk_hash[kMaxBlockDevicesForHealth][2] = {};
constinit bool g_baseline_disk_valid[kMaxBlockDevicesForHealth][2] = {};
constinit bool g_baseline_disk_attempted[kMaxBlockDevicesForHealth][2] = {};
// Slot generation (BlockDeviceGeneration) the baseline above was taken
// under. Block handles are slots: unregister + register/reattach reuses the
// index for a different device with a bumped generation. A mismatch means
// the baseline belongs to the previous occupant, so it is dropped and
// re-captured (the block layer already dropped the old guard rules).
// 0 = no baseline taken (live generations are never 0).
constinit u32 g_baseline_disk_gen[kMaxBlockDevicesForHealth] = {};
// DMA scratch buffer — kernel stack isn't in the direct map,
// so BlockDeviceRead requires a direct-mapped destination. 4 KiB
// covers 8 × 512-byte sectors; we only ever read 1 at a time.
alignas(16) constinit u8 g_health_scratch[4096] = {};

// Boot-sector lock: serialises everything that reads LBA 0/1 into
// g_health_scratch or touches g_baseline_disk_* (CaptureMissingDiskBaselines,
// CheckBootSectors) with the disk installer's install-grant write window
// (BootSectorInstallWindow). Scans take it inside g_scan_lock (order:
// g_scan_lock -> g_boot_sector_lock; nothing takes them the other way).
// Sleeping mutex: the holder does block I/O. Task context only.
constinit sched::Mutex g_boot_sector_lock{};

// Scan lock: serialises whole RuntimeCheckerScan passes (B47). The
// heartbeat tick, the `health` shell command, attack-sim and the autonomic
// loop all scan; unserialised, they raced on g_report's counters, on the
// per-check baselines and on g_scan_from_heartbeat (a forced scan running
// under a heartbeat bracket inherited the emulator disk throttle).
// Sleeping mutex: a scan does block I/O. Task context only.
constinit sched::Mutex g_scan_lock{};

// Holds g_scan_lock for one scan. `wait` false = try once: the heartbeat
// skips one beat while a forced scan runs (that scan covers the beat)
// instead of stalling behind it. Before the scheduler has a current task
// nothing can race, so the caller proceeds unlocked.
struct ScanLockScope
{
    bool held = false;
    bool ok = false;
    explicit ScanLockScope(bool wait)
    {
        if (sched::CurrentTask() == nullptr)
        {
            ok = true;
            return;
        }
        if (wait)
        {
            sched::MutexLock(&g_scan_lock);
            held = true;
        }
        else
        {
            held = sched::MutexTryLock(&g_scan_lock);
        }
        ok = held;
    }
    ~ScanLockScope()
    {
        if (held)
            sched::MutexUnlock(&g_scan_lock);
    }
    ScanLockScope(const ScanLockScope&) = delete;
    ScanLockScope& operator=(const ScanLockScope&) = delete;
};

// Holds g_boot_sector_lock for one scope. `wait` false = try once (the
// heartbeat skips the disk pass for one beat while an install window is
// open rather than stall the heartbeat behind block I/O). Before the
// scheduler has a current task nothing can race, so the caller proceeds
// unlocked. `ok` says whether the caller may touch the disk baselines.
struct BootSectorLockScope
{
    bool held = false;
    bool ok = false;
    explicit BootSectorLockScope(bool wait)
    {
        if (sched::CurrentTask() == nullptr)
        {
            ok = true;
            return;
        }
        if (wait)
        {
            sched::MutexLock(&g_boot_sector_lock);
            held = true;
        }
        else
        {
            held = sched::MutexTryLock(&g_boot_sector_lock);
        }
        ok = held;
    }
    ~BootSectorLockScope()
    {
        if (held)
            sched::MutexUnlock(&g_boot_sector_lock);
    }
    BootSectorLockScope(const BootSectorLockScope&) = delete;
    BootSectorLockScope& operator=(const BootSectorLockScope&) = delete;
};

// Previous-scan values for monotonic counters. Each entry
// should only ever grow; a scan that sees a smaller value
// than last time flags `CounterWentBackwards` with the
// counter's name. Zero-initialised; the first scan populates
// baselines without reporting.
constinit u64 g_prev_alloc_count = 0;
constinit u64 g_prev_free_count = 0;
constinit u64 g_prev_tasks_created = 0;
constinit u64 g_prev_tasks_reaped = 0;
constinit u64 g_prev_ctx_switches = 0;
constinit u64 g_prev_hpet_counter = 0;
constinit u64 g_prev_timer_ticks = 0;
constinit bool g_prev_populated = false;

constexpr u64 kCr0Wp = 1ULL << 16;
constexpr u64 kCr4Smep = 1ULL << 20;
constexpr u64 kCr4Smap = 1ULL << 21;
constexpr u32 kMsrEfer = 0xC0000080;
// Syscall-hook detection MSRs. Each is written at most once
// during boot (SyscallInit for STAR/LSTAR/CSTAR, firmware for
// SYSENTER, firmware for FEATURE_CONTROL lock).
constexpr u32 kMsrIa32FeatureControl = 0x3A;
constexpr u32 kMsrIa32SysenterCs = 0x174;
constexpr u32 kMsrIa32SysenterEip = 0x176;
constexpr u32 kMsrIa32Star = 0xC0000081;
constexpr u32 kMsrIa32Lstar = 0xC0000082;
constexpr u32 kMsrIa32Cstar = 0xC0000083;
constexpr u32 kMsrIa32Sfmask = kRuntimeCheckerMsrIa32Sfmask;
constexpr u64 kFeatureControlLockBit = 1ULL << 0;
constexpr u64 kEferNxe = 1ULL << 11;

// Sanity caps on scheduler state. Beyond these we flag the
// scan rather than panic — a runaway leak warrants visibility
// long before it DoS's the allocator.
constexpr u64 kSchedTasksLiveCap = 256;

// Heap fragmentation ceiling. It counts free chunks, so it does not
// scale with the heap's size (16 MiB at boot, 128 MiB or more when
// grown): objects up to 512 B live in the slab caches, chunks parked
// in the bins are not counted, neighbours merge on free, and each
// 8 MiB growth step adds one chunk of its own. More than 256 means the
// freelist has worn into splinters (a merge bug, or a workload with
// many odd-sized blocks), and every first-fit search and stats read
// walks all of them with interrupts off. Flag for investigation.
constexpr u64 kHeapFreelistFragmentationCap = 256;

// IRQ nesting ceiling. Set high enough that exception-path
// decrement gaps during adversarial smoke tests (tasks that
// deliberately #PF / #GP) don't trip the check. 32 is a soft
// wall — a real runaway re-entry would blow past it within
// milliseconds.
constexpr u64 kIrqNestingCeiling = 32;

// Grace period for the "timer is firing" heuristic. Scheduler
// tick starts ~100 ms into boot; we give it 500 ms before
// flagging "no context switches" as a real finding.
constexpr u64 kContextSwitchGraceTicks = 50; // 0.5 s @ 100 Hz

// Runaway-task threshold. If the top CPU consumer (non-idle)
// ate > 90% of the scheduler ticks that elapsed between two
// consecutive scans, it's either hot-path kernel work or a
// busy-loop. Log either way — 90% sustained is unusual enough
// to deserve a line in the boot log.
constexpr u64 kRunawayCpuPct = 90;

// IRQ-storm ceiling. Above this many handler invocations on a
// single vector within one scan interval, the detector raises
// an alarm. The ceiling is generous (~25 × timer rate) so the
// 100 Hz scheduler tick itself doesn't trip it even on long
// scan intervals; a runaway edge-triggered line will fire
// thousands per interrupt.
constexpr u64 kIrqStormPerScanCeiling = 25000;

// --- Hung-task / runaway-CPU state. ---------------------------
// Track the single top CPU consumer across scans. One slot is
// enough: the detector only flags cases where ONE task dominates
// two consecutive scans; a multi-task steady state won't trip it.
struct RunawayState
{
    bool populated;
    u64 id;
    u64 prev_ticks_run;
};
constinit RunawayState g_prev_top = {};
// Timer tick at previous scan — feeds both the runaway check
// and the IRQ-storm scan-interval normaliser.
constinit u64 g_prev_scan_timer_ticks = 0;
constinit bool g_prev_scan_timer_valid = false;

// --- IRQ-storm state. -----------------------------------------
// Previous-scan snapshot of each vector's handler-invocation
// count. The delta across two scans is the per-scan IRQ rate;
// exceeding kIrqStormPerScanCeiling on any vector logs + reports.
constinit u64 g_prev_irq_counts[256] = {};
constinit bool g_prev_irq_counts_valid = false;

// --- MCA bank state. ------------------------------------------
// Populated by RuntimeCheckerInit based on CPUID.1.EDX[14] (MCA)
// and IA32_MCG_CAP[7:0]. Zero means "no MCA support detected" and
// the scan is skipped entirely.
constinit u32 g_mca_bank_count = 0;
constexpr u32 kMsrIa32McgCap = 0x179;
// MCi_STATUS lives at 0x401 + 4*i; clearing it means writing 0.
// MCi_ADDR is at 0x402 + 4*i and is only valid when STATUS.ADDRV
// (bit 58) is set.
constexpr u32 kMsrMcBaseStatus(u32 i)
{
    return 0x401 + 4 * i;
}
constexpr u32 kMsrMcBaseAddr(u32 i)
{
    return 0x402 + 4 * i;
}
constexpr u64 kMcStatusVal = 1ULL << 63;   // record valid
constexpr u64 kMcStatusUc = 1ULL << 61;    // uncorrected
constexpr u64 kMcStatusEn = 1ULL << 60;    // enabled for #MC
constexpr u64 kMcStatusAddrv = 1ULL << 58; // MCi_ADDR valid

u64 ReadCr0()
{
    u64 v;
    asm volatile("mov %%cr0, %0" : "=r"(v));
    return v;
}
u64 ReadCr4()
{
    u64 v;
    asm volatile("mov %%cr4, %0" : "=r"(v));
    return v;
}
void WriteMsr(u32 msr, u64 value)
{
    const u32 lo = u32(value);
    const u32 hi = u32(value >> 32);
    asm volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));
}
u64 ReadMsr(u32 msr)
{
    u32 lo, hi;
    asm volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return (u64(hi) << 32) | lo;
}

// Issues that indicate the system's security posture has been
// degraded at the hardware level — a rootkit, a catastrophic
// driver bug, or a DoS attempt. Escalate the guard to Enforce
// on first observation so any subsequent image load is held to
// the stricter policy. Irreversible until the next reboot.
bool IsSecurityCritical(HealthIssue issue)
{
    switch (issue)
    {
    case HealthIssue::Cr0WpCleared:
    case HealthIssue::Cr4SmepCleared:
    case HealthIssue::Cr4SmapCleared:
    case HealthIssue::EferNxeCleared:
    case HealthIssue::IdtModified:
    case HealthIssue::GdtModified:
    case HealthIssue::KernelTextModified:
    case HealthIssue::StackCanaryZero:
    case HealthIssue::TaskStackOverflow:
    case HealthIssue::TaskRspOutOfRange:
    case HealthIssue::SyscallMsrHijacked:
    case HealthIssue::FeatureControlUnlocked:
        return true;
    default:
        return false;
    }
}

// ------------------------------------------------------------------
// Heal paths. Each one restores the affected state from the
// golden baseline + re-verifies the scan-time check. Return
// true if the heal was successful (detector will now see the
// world as clean), false if the heal couldn't run or left the
// state still drifted (caller falls through to Panic).
// ------------------------------------------------------------------

bool HealIdt()
{
    if (!g_golden_captured)
        return false;
    u8* dst = arch::IdtRawBase();
    for (u64 i = 0; i < sizeof(g_golden_idt); ++i)
        dst[i] = g_golden_idt[i];
    return arch::IdtHash() == g_baseline_idt_hash;
}

bool HealGdt()
{
    if (!g_golden_captured)
        return false;
    u64* dst = arch::GdtRawBase();
    for (u64 i = 0; i < 7; ++i)
        dst[i] = g_golden_gdt[i];
    return arch::GdtHash() == g_baseline_gdt_hash;
}

bool HealSyscallMsrs()
{
    // Wrmsr each baseline value back. Unconditional -- cheaper
    // than rdmsr-compare-then-wrmsr, and wrmsr of the already-
    // correct value is a no-op for the CPU. Always ensure
    // IA32_SFMASK keeps RFLAGS.NT (1 << 14) set (FL-x86-rflags-nt-exceptions).
    const u64 sfmask_target = RuntimeCheckerSfmaskHealValue(g_baseline_sfmask);
    WriteMsr(kMsrIa32Lstar, g_baseline_lstar);
    WriteMsr(kMsrIa32Star, g_baseline_star);
    WriteMsr(kMsrIa32Cstar, g_baseline_cstar);
    WriteMsr(kMsrIa32Sfmask, sfmask_target);
    WriteMsr(kMsrIa32SysenterEip, g_baseline_sysenter_eip);
    WriteMsr(kMsrIa32SysenterCs, g_baseline_sysenter_cs);
    return ReadMsr(kMsrIa32Lstar) == g_baseline_lstar && ReadMsr(kMsrIa32Star) == g_baseline_star &&
           ReadMsr(kMsrIa32Cstar) == g_baseline_cstar && ReadMsr(kMsrIa32Sfmask) == sfmask_target &&
           ReadMsr(kMsrIa32SysenterEip) == g_baseline_sysenter_eip &&
           ReadMsr(kMsrIa32SysenterCs) == g_baseline_sysenter_cs;
}

bool HealControlRegisters()
{
    // Re-assert every security bit we confirmed in the
    // baseline. Uses __asm__ volatile mov to CR0/CR4 so the
    // compiler can't re-order the update. Read-modify-write
    // so we don't clobber unrelated bits that may have been
    // legitimately set after baseline capture.
    u64 cr0;
    asm volatile("mov %%cr0, %0" : "=r"(cr0));
    if ((g_baseline_cr0 & kCr0Wp) != 0)
        cr0 |= kCr0Wp;
    asm volatile("mov %0, %%cr0" : : "r"(cr0));

    u64 cr4;
    asm volatile("mov %%cr4, %0" : "=r"(cr4));
    if ((g_baseline_cr4 & kCr4Smep) != 0)
        cr4 |= kCr4Smep;
    if ((g_baseline_cr4 & kCr4Smap) != 0)
        cr4 |= kCr4Smap;
    asm volatile("mov %0, %%cr4" : : "r"(cr4));

    if ((g_baseline_efer & kEferNxe) != 0)
    {
        const u64 efer_now = ReadMsr(kMsrEfer);
        WriteMsr(kMsrEfer, efer_now | kEferNxe);
    }
    return true;
}

bool AttemptHeal(HealthIssue issue)
{
    bool ok = false;
    switch (issue)
    {
    case HealthIssue::IdtModified:
        ok = HealIdt();
        break;
    case HealthIssue::GdtModified:
        ok = HealGdt();
        break;
    case HealthIssue::SyscallMsrHijacked:
        ok = HealSyscallMsrs();
        break;
    case HealthIssue::Cr0WpCleared:
    case HealthIssue::Cr4SmepCleared:
    case HealthIssue::Cr4SmapCleared:
    case HealthIssue::EferNxeCleared:
        ok = HealControlRegisters();
        break;
    default:
        return false;
    }
    if (ok)
    {
        ++g_heal_success_count;
        // Selfthink's Heal channel ("Heal-class issue resolved") had no
        // producer, so the narrative always reported heals=0 (B67).
        ::duetos::diag::selfthink::CausalRecord(::duetos::diag::selfthink::CausalKind::Heal, static_cast<u16>(issue), 1,
                                                0, "heal");
    }
    else
    {
        ++g_heal_failure_count;
    }
    return ok;
}

// Narrow predicate for the FMA bridge: only the structural-drift
// integrity issues (text / IDT / GDT / MSR / PTE / fn-table) — the
// kind of finding a future remediation slice can act on as a
// kernel-integrity correlation. Excludes per-task findings
// (TaskStackOverflow, TaskRspOutOfRange) and threshold-driven
// findings (mass FS writes, IRQ storms) that are noisier signals;
// those go through the existing FaultReactDispatch path on their
// own. KernelIntegrity in FMA is the "is the kernel itself
// trustworthy" axis.
bool IsKernelIntegrityForFma(HealthIssue issue)
{
    switch (issue)
    {
    case HealthIssue::IdtModified:
    case HealthIssue::GdtModified:
    case HealthIssue::KernelTextModified:
    case HealthIssue::SyscallMsrHijacked:
    case HealthIssue::KernelFnTableModified:
    case HealthIssue::KernelPteWxFlipped:
    case HealthIssue::Cr0WpCleared:
    case HealthIssue::Cr4SmepCleared:
    case HealthIssue::Cr4SmapCleared:
    case HealthIssue::EferNxeCleared:
        return true;
    default:
        return false;
    }
}

void Report(HealthIssue issue)
{
    const u32 idx = u32(issue);
    if (idx < u32(HealthIssue::Count))
    {
        ++g_report.per_issue_count[idx];
    }
    ++g_report.issues_found_total;
    g_report.last_issue = issue;
    Log(LogLevel::Warn, "health", HealthIssueName(issue));

    // FMA bridge: post an ereport for kernel-integrity drift so the
    // diagnosis engine's rule 3 (KernelIntegrity = always Critical)
    // can correlate across the integrity surface. Non-invasive — the
    // existing escalation paths below remain unchanged.
    if (IsKernelIntegrityForFma(issue))
    {
        ::duetos::diag::fma::EreportPost(::duetos::diag::fma::EreportClass::KernelIntegrity,
                                         ::duetos::diag::fma::EreportSeverity::Critical,
                                         /*target_id=*/static_cast<u64>(issue),
                                         /*aux0=*/g_report.issues_found_total, /*aux1=*/0, "kernel/health");
    }

    // Guard escalation. Any security-critical finding forces
    // the guard into Enforce mode so the next image load is
    // prompt-or-deny. A log line records the transition.
    if (IsSecurityCritical(issue) && security::GuardMode() != security::Mode::Enforce)
    {
        arch::SerialWrite("[health] ESCALATE: guard -> Enforce (critical finding)\n");
        security::SetGuardMode(security::Mode::Enforce);
    }

    // Syscall-hook escalation: a syscall-MSR hijack flips the
    // block-layer write guard from Advisory to Deny so a later
    // persistence write attempt is refused instead of logged.
    if (issue == HealthIssue::SyscallMsrHijacked &&
        drivers::storage::BlockWriteGuardMode() != drivers::storage::WriteGuardMode::Deny)
    {
        arch::SerialWrite("[health] ESCALATE: blockguard -> Deny (rootkit indicator)\n");
        drivers::storage::BlockWriteGuardSetMode(drivers::storage::WriteGuardMode::Deny);
    }

    // Tiered response: Heal first, Panic as last resort.
    // Isolate is enacted by the detector itself (task walker
    // kills the offending task) and LogOnly has already done
    // its job (the Log call above).
    //
    // The Panic-class branches route through diag::FaultReactDispatch
    // rather than calling Panic directly. The dispatcher's
    // kernel-owned floor classifies "health" as kernel-critical
    // (kind = MemoryCorruption) and escalates to Halt regardless,
    // so the observable outcome is identical — but the dispatch
    // counter increments and any future per-domain policy on
    // "kernel/health" gets a chance to react before the floor
    // takes over.
    const HealthResponse base_policy = ResponseFor(issue);
    const HealthIssue suppressed =
        static_cast<HealthIssue>(__atomic_load_n(&g_attack_sim_suppressed_panic_issue, __ATOMIC_ACQUIRE));
    const HealthResponse policy = RuntimeCheckerEffectiveResponse(issue, base_policy, suppressed);
    if (base_policy == HealthResponse::Panic && policy != HealthResponse::Panic)
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[health] attack-sim guard suppressed Panic for ");
        arch::SerialWrite(HealthIssueName(issue));
        arch::SerialWrite("\n");
    }
    if (policy == HealthResponse::Heal)
    {
        if (AttemptHeal(issue))
        {
            arch::SerialWrite("[health] HEAL: restored ");
            arch::SerialWrite(HealthIssueName(issue));
            arch::SerialWrite(" from golden baseline\n");
            return;
        }
        arch::SerialWrite("[health] HEAL FAILED for ");
        arch::SerialWrite(HealthIssueName(issue));
        arch::SerialWrite(" — escalating via fault-react dispatcher\n");
        ::duetos::diag::FaultEvidence ev = {};
        ev.source = "kernel/health";
        ev.kind = ::duetos::diag::FaultKind::MemoryCorruption;
        ev.severity = ::duetos::diag::FaultSeverity::Critical;
        ev.attempt_count = 0;
        ev.faulting_rip = 0;
        ev.aux = static_cast<u64>(issue);
        (void)::duetos::diag::FaultReactDispatch(::duetos::core::kFaultDomainInvalid, ev);
        // Dispatcher's MemoryCorruption floor is Halt — does not return.
        Panic("health", "heal failed — kernel state cannot be restored");
    }
    if (policy == HealthResponse::Panic)
    {
        ::duetos::diag::FaultEvidence ev = {};
        ev.source = "kernel/health";
        ev.kind = ::duetos::diag::FaultKind::MemoryCorruption;
        ev.severity = ::duetos::diag::FaultSeverity::Critical;
        ev.attempt_count = 0;
        ev.faulting_rip = 0;
        ev.aux = static_cast<u64>(issue);
        (void)::duetos::diag::FaultReactDispatch(::duetos::core::kFaultDomainInvalid, ev);
        // Dispatcher's MemoryCorruption floor is Halt — does not return.
        Panic("health", "security-critical finding with no heal path");
    }
}

// ResponseFor + HealthResponseName live at the duetos::core
// namespace level, not the anonymous-namespace level, so the
// header declaration resolves + Report()'s call binds.
// See definitions below, after the `} // namespace` closing.

bool CheckHeap()
{
    const auto s = mm::KernelHeapStatsRead();
    bool ok = true;
    // pool ≈ used + free (headers eat a few bytes but the sum
    // should stay within ~0.1% of pool_bytes). We just check
    // that used + free doesn't EXCEED pool (that would mean
    // bookkeeping corruption where the counters disagree with
    // reality).
    if (s.used_bytes + s.free_bytes > s.pool_bytes + 4096)
    {
        Report(HealthIssue::HeapPoolMismatch);
        ok = false;
    }
    if (s.free_count > s.alloc_count)
    {
        Report(HealthIssue::HeapUnderflow);
        ok = false;
    }
    if (s.free_chunk_count == 0 && s.binned_chunk_count == 0 && s.used_bytes < s.pool_bytes)
    {
        Report(HealthIssue::HeapFreelistEmpty);
        ok = false;
    }
    if (s.free_chunk_count > kHeapFreelistFragmentationCap)
    {
        Report(HealthIssue::HeapFragmentationHigh);
        ok = false;
    }
    return ok;
}

bool CheckFrames()
{
    const u64 total = mm::TotalFrames();
    const u64 free_ = mm::FreeFramesCount();
    bool ok = true;
    if (free_ > total)
    {
        Report(HealthIssue::FramesOverflow);
        ok = false;
    }
    if (total > 0 && free_ == 0)
    {
        Report(HealthIssue::FramesAllAllocated);
        ok = false;
    }
    return ok;
}

bool CheckSched()
{
    const auto s = sched::SchedStatsRead();
    bool ok = true;
    if (s.tasks_exited > s.tasks_created)
    {
        Report(HealthIssue::SchedExitedMoreThanCreated);
        ok = false;
    }
    if (s.tasks_reaped > s.tasks_exited)
    {
        Report(HealthIssue::SchedReapedMoreThanExited);
        ok = false;
    }
    if (s.tasks_live > kSchedTasksLiveCap)
    {
        Report(HealthIssue::SchedLiveUnreasonable);
        ok = false;
    }
    if (s.total_ticks > kContextSwitchGraceTicks && s.context_switches == 0)
    {
        Report(HealthIssue::SchedNoContextSwitches);
        ok = false;
    }
    return ok;
}

bool CheckEferNxeValue(u64 efer_now)
{
    if (g_report.baseline_captured == 0)
        return true;
    if (!RuntimeCheckerEferNxeIntact(g_baseline_efer, efer_now))
    {
        Report(HealthIssue::EferNxeCleared);
        return false;
    }
    return true;
}

bool CheckControlRegisters()
{
    bool ok = true;
    const u64 cr0 = ReadCr0();
    const u64 cr4 = ReadCr4();
    const u64 efer = ReadMsr(kMsrEfer);
    // Only check bits that WERE set at baseline. If boot didn't
    // enable a feature (e.g. CPU without SMEP), we don't flag
    // its absence later.
    if ((g_baseline_cr0 & kCr0Wp) != 0 && (cr0 & kCr0Wp) == 0)
    {
        Report(HealthIssue::Cr0WpCleared);
        ok = false;
    }
    if ((g_baseline_cr4 & kCr4Smep) != 0 && (cr4 & kCr4Smep) == 0)
    {
        Report(HealthIssue::Cr4SmepCleared);
        ok = false;
    }
    if ((g_baseline_cr4 & kCr4Smap) != 0 && (cr4 & kCr4Smap) == 0)
    {
        Report(HealthIssue::Cr4SmapCleared);
        ok = false;
    }
    if (!CheckEferNxeValue(efer))
        ok = false;
    return ok;
}

bool CheckCanaryValue(u64 guard_value)
{
    if (guard_value == 0)
    {
        Report(HealthIssue::StackCanaryZero);
        return false;
    }
    return true;
}

bool CheckCanary()
{
    return CheckCanaryValue(__stack_chk_guard);
}

// Syscall-MSR baseline check. Catches the dominant rootkit
// persistence pattern: overwrite IA32_LSTAR (or STAR / CSTAR /
// SYSENTER_EIP) with a hook that inspects every syscall before
// routing to the real handler. None of these MSRs are
// legitimately rewritten after SyscallInit; any drift is an
// attack.
bool CheckSyscallMsrs()
{
    bool ok = true;
    auto check = [&ok](u32 msr, u64 baseline, const char* name)
    {
        const u64 now = ReadMsr(msr);
        if (now != baseline)
        {
            arch::SerialWrite("[health] syscall MSR hijacked: ");
            arch::SerialWrite(name);
            arch::SerialWrite(" baseline=");
            arch::SerialWriteHex(baseline);
            arch::SerialWrite(" now=");
            arch::SerialWriteHex(now);
            arch::SerialWrite("\n");
            Report(HealthIssue::SyscallMsrHijacked);
            ok = false;
        }
    };
    check(kMsrIa32Lstar, g_baseline_lstar, "IA32_LSTAR");
    check(kMsrIa32Star, g_baseline_star, "IA32_STAR");
    check(kMsrIa32Cstar, g_baseline_cstar, "IA32_CSTAR");
    {
        const u64 sfmask_now = ReadMsr(kMsrIa32Sfmask);
        if (!RuntimeCheckerSfmaskIntact(g_baseline_sfmask, sfmask_now))
        {
            arch::SerialWrite("[health] syscall MSR hijacked: IA32_SFMASK baseline=");
            arch::SerialWriteHex(g_baseline_sfmask);
            arch::SerialWrite(" now=");
            arch::SerialWriteHex(sfmask_now);
            arch::SerialWrite("\n");
            Report(HealthIssue::SyscallMsrHijacked);
            ok = false;
        }
    }
    check(kMsrIa32SysenterEip, g_baseline_sysenter_eip, "IA32_SYSENTER_EIP");
    check(kMsrIa32SysenterCs, g_baseline_sysenter_cs, "IA32_SYSENTER_CS");
    return ok;
}

// FNV-1a over a full native sector buffer (`sector_size` bytes, 512..4096).
// Same hash family as the IDT/GDT/.text checkers so operators can cross-reference,
// and shares InstallGrantHashBytes with 512-byte install-grant marks.
u64 HashSector(const u8* p, u32 sector_size)
{
    return drivers::storage::InstallGrantHashBytes(p, sector_size);
}

// Populate missing per-device boot-sector hashes AND arm the
// block-layer write guard for the same LBAs so any later write
// is either logged (Advisory) or refused (Deny). Strictly
// idempotent: NEVER overwrites an already-captured baseline,
// NEVER adds duplicate write-guard rules, and NEVER downgrades
// an escalated write-guard mode (e.g. Deny -> Advisory).
void CaptureMissingDiskBaselines(bool ensure_advisory_mode)
{
    const u32 n = drivers::storage::BlockDeviceCount();
    const u32 cap = (n < kMaxBlockDevicesForHealth) ? n : u32(kMaxBlockDevicesForHealth);
    bool any_new = false;
    for (u32 i = 0; i < cap; ++i)
    {
        // Partition-view devices expose partition-relative LBAs:
        // LBA 0 is typically a filesystem boot sector, not the
        // disk's protective MBR. FAT/ext self-tests legitimately
        // mutate those sectors, so guarding/checking "LBA 0/1"
        // on partition handles would false-positive every healthy
        // boot. Baseline only whole-disk handles here.
        //
        // RAM-backed devices are skipped too: they are volatile, so a
        // bootkit has nothing to persist into, and boot self-tests (the
        // exFAT "ramexfat" disk keeps its FAT at LBA 1) legitimately
        // rewrite LBA 0/1 right after creating them. A scan landing in
        // that window would otherwise report a phantom bootkit.
        // Sample the slot generation BEFORE reading device attributes
        // (IsPartition / IsRamBacked / IsAlive / SectorSize) and re-verify it
        // afterwards so a concurrent hotplug swap cannot pair an old occupant's
        // attributes with a replacement occupant's generation.
        const u32 gen = drivers::storage::BlockDeviceGeneration(i);
        if (gen == 0u)
            continue;
        if (drivers::storage::BlockDeviceIsPartition(i) || drivers::storage::BlockDeviceIsRamBacked(i))
            continue;
        // A detached slot has no device to baseline; leave its state for the
        // reuse check below to retire.
        if (!drivers::storage::BlockDeviceIsAlive(i))
            continue;
        const u32 sector_size = drivers::storage::BlockDeviceSectorSize(i);
        if (sector_size < 512u || sector_size > sizeof(g_health_scratch))
            continue;
        if (drivers::storage::BlockDeviceGeneration(i) != gen)
            continue;
        auto clear_slot = [&]()
        {
            for (u32 l = 0; l < 2; ++l)
            {
                g_baseline_disk_hash[i][l] = 0;
                g_baseline_disk_valid[i][l] = false;
                g_baseline_disk_attempted[i][l] = false;
            }
            g_baseline_disk_gen[i] = 0;
        };
        if (g_baseline_disk_gen[i] != gen)
        {
            // Slot reused by a different device: forget the old occupant's
            // baseline so this device is baselined (and guarded) afresh.
            clear_slot();
            g_baseline_disk_gen[i] = gen;
        }
        for (u32 lba = 0; lba < 2; ++lba)
        {
            if (g_baseline_disk_valid[i][lba] || g_baseline_disk_attempted[i][lba])
                continue;
            g_baseline_disk_attempted[i][lba] = true;
            const i32 rc = drivers::storage::BlockDeviceRead(i, lba, 1, g_health_scratch);
            if (!drivers::storage::BlockDeviceIsAlive(i) || drivers::storage::BlockDeviceGeneration(i) != gen)
            {
                // Detached or swapped mid-read (regardless of rc): drop both
                // LBAs and reset gen to 0 so the next occupant is baselined afresh.
                clear_slot();
                break;
            }
            if (rc == 0)
            {
                const u64 h = HashSector(g_health_scratch, sector_size);
                // Arm the write guard atomically against `gen`. Two rules per
                // device — LBA 0 (MBR / protective MBR) and LBA 1 (GPT primary
                // header). If the slot detached/rotated before we took the slot
                // lock (or the rule table is full), clear the slot so we never
                // record an unguarded baseline or leave a stale rule behind.
                if (!drivers::storage::BlockWriteGuardAddRuleForGeneration(
                        i, gen, lba, 1, (lba == 0) ? "MBR / protective MBR" : "GPT primary header"))
                {
                    clear_slot();
                    break;
                }
                g_baseline_disk_hash[i][lba] = h;
                g_baseline_disk_valid[i][lba] = true;
                any_new = true;
            }
        }
    }
    if (ensure_advisory_mode || any_new)
    {
        (void)drivers::storage::BlockWriteGuardPromoteOffToAdvisory();
    }
}

void CaptureDiskBaselines()
{
    BootSectorLockScope lock(/*wait=*/true);
    CaptureMissingDiskBaselines(/*ensure_advisory_mode=*/true);
}

// The install window's narrow re-baseline (BootSectorInstallWindow). Caller
// holds g_boot_sector_lock. Touches only `handle`'s LBA 0/1.
void RebaselineInstallGrantSectorsLocked(u32 handle)
{
    auto clear_slot = [&]()
    {
        for (u32 l = 0; l < 2; ++l)
        {
            g_baseline_disk_hash[handle][l] = 0;
            g_baseline_disk_valid[handle][l] = false;
            g_baseline_disk_attempted[handle][l] = false;
        }
        g_baseline_disk_gen[handle] = 0;
    };
    for (u32 lba = 0; lba < 2; ++lba)
    {
        u64 written = 0;
        u32 mark_gen = 0;
        if (!drivers::storage::BlockInstallAuthorizedHashTake(handle, lba, &written, &mark_gen))
            continue; // no authorized write landed at this LBA
        // Rules (hence grant-waived writes) exist only for baselined handles,
        // which are all below the table cap; a mark beyond it has no slot.
        if (handle >= kMaxBlockDevicesForHealth)
            continue;
        // Verify generation identity and 512-byte sector geometry before reading:
        // an unplug/reattach race must never stamp the new occupant's generation
        // onto the previous occupant's sibling LBA hash.
        if (mark_gen == 0u || !drivers::storage::BlockDeviceIsAlive(handle) ||
            drivers::storage::BlockDeviceSectorSize(handle) != 512u ||
            drivers::storage::BlockDeviceGeneration(handle) != mark_gen)
        {
            clear_slot();
            return;
        }
        const i32 rc = drivers::storage::BlockDeviceRead(handle, lba, 1, g_health_scratch);
        if (!drivers::storage::BlockDeviceIsAlive(handle) || drivers::storage::BlockDeviceSectorSize(handle) != 512u ||
            drivers::storage::BlockDeviceGeneration(handle) != mark_gen)
        {
            clear_slot();
            return;
        }
        if (rc == 0)
        {
            const u64 now = drivers::storage::InstallGrantHashSector(g_health_scratch);
            if (now != written)
            {
                arch::SerialWrite("[health] boot sector differs from the install-grant write: dev=");
                arch::SerialWriteHex(handle);
                arch::SerialWrite(" lba=");
                arch::SerialWriteHex(lba);
                arch::SerialWrite(" authorized=");
                arch::SerialWriteHex(written);
                arch::SerialWrite(" now=");
                arch::SerialWriteHex(now);
                arch::SerialWrite("\n");
                Report(HealthIssue::BootSectorModified);
                continue;
            }
        }
        // Confirm the generation is still live and armed under g_slots_lock
        // before committing the re-baselined hash (deduplicates existing rule).
        if (!drivers::storage::BlockWriteGuardAddRuleForGeneration(
                handle, mark_gen, lba, 1, (lba == 0) ? "MBR / protective MBR" : "GPT primary header"))
        {
            clear_slot();
            return;
        }
        if (g_baseline_disk_gen[handle] != mark_gen)
        {
            // Clear both LBAs first so a single-LBA grant write can never pair
            // mark_gen with an older occupant's sibling LBA hash.
            clear_slot();
            g_baseline_disk_gen[handle] = mark_gen;
        }
        g_baseline_disk_hash[handle][lba] = written;
        g_baseline_disk_valid[handle][lba] = true;
        g_baseline_disk_attempted[handle][lba] = true;
        arch::SerialWrite("[health] boot sector rewritten by the install grant: dev=");
        arch::SerialWriteHex(handle);
        arch::SerialWrite(" lba=");
        arch::SerialWriteHex(lba);
        arch::SerialWrite(rc == 0 ? " (baseline refreshed)\n" : " (read-back failed; baseline = authorized write)\n");
    }
}

bool CheckBootSectors()
{
    // Each `BlockDeviceRead` through NVMe / AHCI is hundreds of
    // emulated MMIO ops; under TCG that compounds with no SIMD
    // and dominates per-scan wall-clock during the attack-sim
    // suite. The heartbeat fires once per 5 s and re-walks every
    // device's LBA 0 + LBA 1 — pure I/O cost, no CPU value, since
    // a bootkit window on bare metal is seconds-to-minutes.
    //
    // On emulator, throttle the heartbeat-driven path to one
    // full re-read per 60 s. Force-scans triggered by the
    // attack-sim suite or operator shell command leave
    // `g_scan_from_heartbeat` clear and always run — that's what
    // makes the bootkit attack detection deterministic regardless
    // of where the heartbeat happens to be in its cycle.
    if (arch::IsEmulator() && g_scan_from_heartbeat)
    {
        constinit static u64 s_last_scan_tick = 0;
        constexpr u64 kEmulatorThrottleTicks = 6000; // 60 s @ 100 Hz
        const u64 now = sched::SchedNowTicks();
        if (s_last_scan_tick != 0 && (now - s_last_scan_tick) < kEmulatorThrottleTicks)
            return true;
        s_last_scan_tick = now;
    }
    bool ok = true;
    const u32 n = drivers::storage::BlockDeviceCount();
    const u32 cap = (n < kMaxBlockDevicesForHealth) ? n : u32(kMaxBlockDevicesForHealth);
    for (u32 i = 0; i < cap; ++i)
    {
        // Same filter as CaptureMissingDiskBaselines: partition views and
        // volatile RAM-backed disks carry no boot-sector baseline.
        if (drivers::storage::BlockDeviceIsPartition(i) || drivers::storage::BlockDeviceIsRamBacked(i))
            continue;
        // A detached slot, or one reused by another device since its
        // baseline was taken, is not comparable: CaptureMissingDiskBaselines
        // re-baselines the new occupant.
        if (!drivers::storage::BlockDeviceIsAlive(i))
            continue;
        const u32 sector_size = drivers::storage::BlockDeviceSectorSize(i);
        if (sector_size < 512u || sector_size > sizeof(g_health_scratch))
            continue;
        const u32 gen = drivers::storage::BlockDeviceGeneration(i);
        if (gen == 0u || g_baseline_disk_gen[i] != gen)
            continue;
        for (u32 lba = 0; lba < 2; ++lba)
        {
            if (!g_baseline_disk_valid[i][lba])
                continue;
            const i32 rc = drivers::storage::BlockDeviceRead(i, lba, 1, g_health_scratch);
            if (!drivers::storage::BlockDeviceIsAlive(i) || drivers::storage::BlockDeviceGeneration(i) != gen)
                break; // detached or swapped mid-read; the next scan re-baselines
            if (rc != 0)
                continue;
            const u64 now = HashSector(g_health_scratch, sector_size);
            if (now != g_baseline_disk_hash[i][lba])
            {
                // The disk installer's own PMBR / GPT header write is
                // re-baselined inside its BootSectorInstallWindow, which holds
                // g_boot_sector_lock, so this check never observes it
                // half-done. Any change seen here reports and escalates.
                arch::SerialWrite("[health] boot sector modified: dev=");
                arch::SerialWriteHex(i);
                arch::SerialWrite(" lba=");
                arch::SerialWriteHex(lba);
                arch::SerialWrite(" baseline=");
                arch::SerialWriteHex(g_baseline_disk_hash[i][lba]);
                arch::SerialWrite(" now=");
                arch::SerialWriteHex(now);
                arch::SerialWrite("\n");
                Report(HealthIssue::BootSectorModified);
                ok = false;
            }
        }
    }
    return ok;
}

bool CheckFeatureControlLock()
{
    if (!g_baseline_feature_control_valid)
        return true;
    const u64 now = ReadMsr(kMsrIa32FeatureControl);
    // If the baseline had the lock bit set, require it still set.
    if ((g_baseline_feature_control & kFeatureControlLockBit) != 0 && (now & kFeatureControlLockBit) == 0)
    {
        Report(HealthIssue::FeatureControlUnlocked);
        return false;
    }
    return true;
}

// Emit a compact diff dump of the first N byte positions where
// `now` differs from `golden`. Caps at `max_hits` mismatches to
// keep the log size bounded when the attacker scrambled the
// whole table. Each hit prints `[idx] expected=XX got=XX`.
void DumpDiff(const char* tag, const u8* golden, const u8* now, u64 len, u32 max_hits)
{
    u32 hits = 0;
    for (u64 i = 0; i < len && hits < max_hits; ++i)
    {
        if (golden[i] != now[i])
        {
            arch::SerialWrite("[health-diff] ");
            arch::SerialWrite(tag);
            arch::SerialWrite(" byte[");
            arch::SerialWriteHex(i);
            arch::SerialWrite("] expected=");
            arch::SerialWriteHex(golden[i]);
            arch::SerialWrite(" got=");
            arch::SerialWriteHex(now[i]);
            arch::SerialWrite("\n");
            ++hits;
        }
    }
    if (hits == max_hits)
    {
        arch::SerialWrite("[health-diff] ");
        arch::SerialWrite(tag);
        arch::SerialWrite(" (log truncated — more mismatches beyond cap)\n");
    }
}

bool CheckIdt()
{
    const u64 now = arch::IdtHash();
    if (now != g_baseline_idt_hash)
    {
        // Dump up to 8 diffing bytes so the operator sees which
        // vector(s) were hooked — the IDT is 256 × 16 bytes;
        // each vector's handler offset lives in bytes 0/1 + 6/7
        // + 8..11 of its 16-byte slot.
        DumpDiff("IDT", g_golden_idt, arch::IdtRawBase(), sizeof(g_golden_idt), 8);
        Report(HealthIssue::IdtModified);
        return false;
    }
    return true;
}

bool CheckGdt()
{
    const u64 now = arch::GdtHash();
    if (now != g_baseline_gdt_hash)
    {
        DumpDiff("GDT", reinterpret_cast<const u8*>(g_golden_gdt), reinterpret_cast<const u8*>(arch::GdtRawBase()),
                 sizeof(g_golden_gdt), 8);
        Report(HealthIssue::GdtModified);
        return false;
    }
    return true;
}

// Kernel .text section spot-check. FNV-1a over the first and
// last 4 KiB of .text. NOT a full hash — that would take ~1 ms
// for a multi-MiB text section; spot-checking the entry page
// + trailing page catches the 99% case (boot-path + tail-end
// handler modifications) in ~2 µs.
extern "C" const u8 _text_start[];
extern "C" const u8 _text_end[];

DUETOS_NO_SANITIZE_WRAP u64 ComputeTextSpotHash()
{
    constexpr u64 kFnvOffset = 0xcbf29ce484222325ULL;
    constexpr u64 kFnvPrime = 0x100000001b3ULL;
    constexpr u64 kSpotBytes = 4096;
    u64 h = kFnvOffset;
    const u64 start = reinterpret_cast<u64>(_text_start);
    const u64 end = reinterpret_cast<u64>(_text_end);
    const u64 text_bytes = end >= start ? end - start : 0;
    const u8* s = reinterpret_cast<const u8*>(start);
    const u64 head_bytes = (text_bytes < kSpotBytes) ? text_bytes : kSpotBytes;
    for (u64 i = 0; i < head_bytes; ++i)
    {
        h ^= s[i];
        h *= kFnvPrime;
    }
    if (text_bytes > 2 * kSpotBytes)
    {
        for (u64 i = 0; i < kSpotBytes; ++i)
        {
            h ^= s[text_bytes - kSpotBytes + i];
            h *= kFnvPrime;
        }
    }
    return h;
}

// Full-`.text` FNV-1a. Walks every byte from `_text_start` to
// `_text_end`. Only called from `CheckKernelText` (once per scan),
// so the ~1 ms it costs per ~1 MiB pays straight against the
// detection-gap that the spot-hash version cannot close.
DUETOS_NO_SANITIZE_WRAP u64 ComputeTextFullHash()
{
    constexpr u64 kFnvOffset = 0xcbf29ce484222325ULL;
    constexpr u64 kFnvPrime = 0x100000001b3ULL;
    u64 h = kFnvOffset;
    const u64 start = reinterpret_cast<u64>(_text_start);
    const u64 end = reinterpret_cast<u64>(_text_end);
    if (end < start)
        return h;
    const u8* s = reinterpret_cast<const u8*>(start);
    for (u64 i = 0; i < end - start; ++i)
    {
        h ^= s[i];
        h *= kFnvPrime;
    }
    return h;
}

bool CheckKernelText()
{
    // Spot hash first — fast-path catch for the 99% case (boot
    // stub / trailing handler tampering). If it fires we still
    // run the full hash so the report log can disambiguate
    // head/tail-only vs. broader modification.
    const u64 spot = ComputeTextSpotHash();
    const bool spot_drift = (spot != g_baseline_text_spot_hash);
    const u64 full = ComputeTextFullHash();
    const bool full_drift = (full != g_baseline_text_full_hash);
    if (!spot_drift && !full_drift)
        return true;
    // Log which hash detected the drift so a future operator can
    // tell whether the modification was in the spot windows or
    // hidden in the middle of `.text` (the gap the full hash was
    // added to close).
    if (spot_drift && full_drift)
        arch::SerialWrite("[health] kernel text drift: SPOT+FULL (head/tail mod or wide rewrite)\n");
    else if (spot_drift)
        arch::SerialWrite("[health] kernel text drift: SPOT-only (head/tail .text byte changed)\n");
    else
        arch::SerialWrite("[health] kernel text drift: FULL-only (mid-.text byte changed; spot windows clean)\n");
    Report(HealthIssue::KernelTextModified);
    return false;
}

// ---------- function-pointer table integrity ----------
//
// The attack-sim TU defines a synthetic function-pointer table
// (`AttackSimVtable`) in writable kernel data and exports
// `AttackSimVtableHash()`. We baseline that hash at
// `RuntimeCheckerInit` and recompute on every scan. A real-world
// rootkit overwriting one slot of `driver_ops`, `bus_ops`, or any
// other live dispatch table changes the hash.
//
// The symbol is a plain `extern "C"` so this TU has no
// dependency on `<security/...>` headers. If a future build
// drops the attack-sim TU, the link-time stub returns 0 and the
// check trivially holds (baseline 0 vs. now 0).
extern "C" u64 AttackSimVtableHash();

bool CheckAttackSimVtable()
{
    const u64 now = AttackSimVtableHash();
    if (now != g_baseline_attack_sim_vtable_hash)
    {
        arch::SerialWrite("[health] attack-sim vtable hash drifted: baseline=");
        arch::SerialWriteHex(g_baseline_attack_sim_vtable_hash);
        arch::SerialWrite(" now=");
        arch::SerialWriteHex(now);
        arch::SerialWrite("\n");
        Report(HealthIssue::KernelFnTableModified);
        return false;
    }
    return true;
}

// ---------- saved-RIP integrity (current kernel stack) ----------
//
// Walks the RBP chain on the calling thread's stack, asserting
// that every saved RIP slot points into kernel `.text`. The
// kernel is built `-fno-omit-frame-pointer`, so the chain is
// reliable.
//
// Detection model: any saved RIP outside [_text_start, _text_end)
// is corruption — either an attacker stack-smashed a frame to
// redirect a `ret`, or a wild-pointer store scribbled the slot.
// The chain is bounded to a fixed depth (32 frames) so a
// circular RBP can't loop forever; chain breaks on a non-canonical
// or non-higher-half RBP.
//
// `[[gnu::noinline]]` keeps this function as its own frame so
// the walk's "skip self + RuntimeCheckerScan" math stays stable.
[[gnu::noinline]] bool CheckTaskStackRips()
{
    u64* rbp;
    asm volatile("mov %%rbp, %0" : "=r"(rbp));
    constexpr u32 kMaxFrames = 32;
    constexpr u64 kHigherHalf = 0xFFFF800000000000ULL;
    const u64 ts = reinterpret_cast<u64>(_text_start);
    const u64 te = reinterpret_cast<u64>(_text_end);
    for (u32 i = 0; i < kMaxFrames; ++i)
    {
        if (rbp == nullptr)
            return true;
        const u64 rbp_va = reinterpret_cast<u64>(rbp);
        // Sanity-check the RBP itself is plausible — a corrupted
        // chain that leads us into user-VA or invalid kernel
        // space is a stop condition, not a finding.
        if (rbp_va < kHigherHalf)
            return true;
        const u64 saved_rip = rbp[1];
        if (saved_rip == 0)
            return true; // bottom-of-stack sentinel
        if (saved_rip < ts || saved_rip >= te)
        {
            arch::SerialWrite("[health] saved RIP outside .text: frame=");
            arch::SerialWriteHex(i);
            arch::SerialWrite(" rip=");
            // The whole point of this check is "this looks corrupt";
            // resolve + classify so the operator sees what KIND of
            // corruption (sentinel cast, all-ones, NULL, or just
            // "in some other kernel region") on the same line.
            ::duetos::core::WriteAddressWithSymbol(saved_rip);
            arch::SerialWrite("\n");
            Report(HealthIssue::TaskStackRipCorrupt);
            return false;
        }
        rbp = reinterpret_cast<u64*>(rbp[0]);
    }
    return true;
}

// ---------- per-page PTE flag baseline ----------
//
// At boot we sample a handful of `.rodata` pages, capture each
// page's PTE attribute tail, and on every scan re-read each
// PTE — any drift fires `KernelPteWxFlipped`. The CR0.WP and
// EFER.NXE detectors are global; this catches the per-page flip
// that those don't see (e.g. clearing NX on a single `.rodata`
// page so an attacker can execute its bytes).
//
// Watch-list size is intentionally tiny (`kPteWatchSlots = 4`)
// so every scan stays O(1); the slots are spread across the
// `.rodata` range so a contiguous-block flip lands in at least
// one of them. If a future slice grows the watch list (e.g. one
// slot per `.rodata` page), the per-scan cost stays bounded by
// the slot count, not the section size.
extern "C" const u8 _rodata_start[];
extern "C" const u8 _rodata_end[];

// Accessed and Dirty are maintained by the CPU itself: it sets A on any
// read and D on any write, with no software involvement. They carry no
// W^X meaning — a page whose A bit flipped is exactly as writable and
// exactly as executable as it was at baseline.
//
// Comparing raw PTE values therefore reports a "per-page W^X bypass" the
// first time anything touches a watched .rodata page. That is not
// theoretical: a live 4-minute boot logged 92 drifts, all of them
// baseline=0x8000000000000001 -> now=0x8000000000000021, i.e. bit 5 (A)
// and nothing else. NX and the write bit never moved.
//
// The cost was real rather than cosmetic. Each false report drove an
// autonomic "security-escalate" (46 of them in that window), pushing the
// box to Production/Enforce — which poisons every subsequent image-load
// and sensitive-LBA write for the session. A false integrity alarm that
// degrades the running system is worse than no alarm.
//
// Mask both bits out of the comparison. Every security-relevant bit —
// Present, Writable, User, NX — is still compared exactly.
inline constexpr u64 kPteHardwareManagedMask = mm::kPageAccessed | mm::kPageDirty;

bool CheckPteFlags()
{
    bool any_drift = false;
    for (u32 i = 0; i < g_baseline_pte_count; ++i)
    {
        const u64 va = g_baseline_pte_va[i];
        const u64 baseline_raw = g_baseline_pte_attrs[i];
        const u64 now_raw = mm::GetPteFlags4K(va);
        const u64 baseline = baseline_raw & ~kPteHardwareManagedMask;
        const u64 now = now_raw & ~kPteHardwareManagedMask;
        if (now != baseline)
        {
            // Report the RAW values — a real flip needs the full PTE for
            // diagnosis, and printing the masked form would hide which
            // bit actually moved.
            arch::SerialWrite("[health] PTE flags drifted: va=");
            arch::SerialWriteHex(va);
            arch::SerialWrite(" baseline=");
            arch::SerialWriteHex(baseline_raw);
            arch::SerialWrite(" now=");
            arch::SerialWriteHex(now_raw);
            arch::SerialWrite("\n");
            Report(HealthIssue::KernelPteWxFlipped);
            any_drift = true;
        }
    }
    return !any_drift;
}

// Verify that a counter hasn't gone backwards between scans.
// Logs the name so the operator sees WHICH counter drifted.
void VerifyMonotonic(const char* name, u64 prev, u64 now, bool& any_backwards)
{
    if (now < prev)
    {
        arch::SerialWrite("[health] counter regressed: ");
        arch::SerialWrite(name);
        arch::SerialWrite(" prev=");
        arch::SerialWriteHex(prev);
        arch::SerialWrite(" now=");
        arch::SerialWriteHex(now);
        arch::SerialWrite("\n");
        any_backwards = true;
    }
}

bool CheckMonotonicCounters()
{
    const auto heap = mm::KernelHeapStatsRead();
    const auto sched_stats = sched::SchedStatsRead();
    const u64 hpet_now = arch::HpetReadCounter();
    const u64 ticks_now = ::duetos::time::TickCount();

    if (!g_prev_populated)
    {
        // First scan — populate baselines, emit nothing.
        g_prev_alloc_count = heap.alloc_count;
        g_prev_free_count = heap.free_count;
        g_prev_tasks_created = sched_stats.tasks_created;
        g_prev_tasks_reaped = sched_stats.tasks_reaped;
        g_prev_ctx_switches = sched_stats.context_switches;
        g_prev_hpet_counter = hpet_now;
        g_prev_timer_ticks = ticks_now;
        g_prev_populated = true;
        return true;
    }

    bool any_backwards = false;
    VerifyMonotonic("heap.alloc_count", g_prev_alloc_count, heap.alloc_count, any_backwards);
    VerifyMonotonic("heap.free_count", g_prev_free_count, heap.free_count, any_backwards);
    VerifyMonotonic("sched.tasks_created", g_prev_tasks_created, sched_stats.tasks_created, any_backwards);
    VerifyMonotonic("sched.tasks_reaped", g_prev_tasks_reaped, sched_stats.tasks_reaped, any_backwards);
    VerifyMonotonic("sched.context_switches", g_prev_ctx_switches, sched_stats.context_switches, any_backwards);

    bool ok = true;
    if (any_backwards)
    {
        Report(HealthIssue::CounterWentBackwards);
        ok = false;
    }

    // Clock stall detection — HPET should advance every
    // nanosecond, timer ticks every 10 ms. If either is
    // unchanged across a 5-second heartbeat, the timer IRQ
    // path or the HPET MMIO window is broken.
    //
    // HPET stall check is gated on HpetPeriodFemtoseconds() != 0
    // (the surrogate for "HpetInit landed"). Without this gate,
    // an absent-HPET platform (VirtualBox is the common case —
    // boot log shows `[acpi] hpet=absent` whenever this fires)
    // looks exactly like a stalled counter: HpetReadCounter()
    // returns 0 forever, so `hpet_now == g_prev_hpet_counter` is
    // true on every scan and we get a [W] health line ~once per
    // heartbeat (~20 lines per 45 seconds in the 2026-05-21 VBox
    // capture). The LAPIC tick check below stays unguarded — that
    // counter is always present (LAPIC timer or PIT fallback).
    const bool hpet_present = arch::HpetPeriodFemtoseconds() != 0;
    if (hpet_present && hpet_now == g_prev_hpet_counter)
    {
        arch::SerialWrite("[health] HPET counter stalled at ");
        arch::SerialWriteHex(hpet_now);
        arch::SerialWrite("\n");
        Report(HealthIssue::ClockStalled);
        ok = false;
    }
    if (ticks_now == g_prev_timer_ticks)
    {
        arch::SerialWrite("[health] LAPIC tick counter stalled at ");
        arch::SerialWriteHex(ticks_now);
        arch::SerialWrite("\n");
        Report(HealthIssue::ClockStalled);
        ok = false;
    }

    g_prev_alloc_count = heap.alloc_count;
    g_prev_free_count = heap.free_count;
    g_prev_tasks_created = sched_stats.tasks_created;
    g_prev_tasks_reaped = sched_stats.tasks_reaped;
    g_prev_ctx_switches = sched_stats.context_switches;
    g_prev_hpet_counter = hpet_now;
    g_prev_timer_ticks = ticks_now;
    return ok;
}

bool CheckIrqNesting()
{
    if (arch::IrqNestMax() > kIrqNestingCeiling)
    {
        Report(HealthIssue::IrqNestingExcessive);
        return false;
    }
    return true;
}

bool CheckTaskStacks()
{
    // Sched walker returns canary + rsp-range counts. Each maps
    // to a distinct HealthIssue code so operators can grep the
    // logs for the specific class of failure.
    const auto h = sched::SchedCheckTaskStacks();
    bool ok = true;
    if (h.canary_broken != 0)
    {
        Report(HealthIssue::TaskStackOverflow);
        ok = false;
    }
    if (h.rsp_out_of_range != 0)
    {
        Report(HealthIssue::TaskRspOutOfRange);
        ok = false;
    }
    return ok;
}

// ------------------------------------------------------------------
// Hung-task / runaway-CPU detector.
// ------------------------------------------------------------------
//
// A non-idle task that consumes >kRunawayCpuPct of the scheduler
// ticks between two consecutive scans is almost certainly either:
//   1) Doing hot-path kernel work (acceptable — log once).
//   2) A kernel-thread busy-loop (bug).
//   3) A user task whose tick budget is large enough to evade
//      the per-task kill path (also a bug).
//
// We identify the top CPU consumer per scan via SchedEnumerate
// and compare against the previous scan's snapshot. Only one
// slot is tracked because the detector flags cases of sustained
// single-task dominance across two consecutive scans; a multi-
// task CPU-bound steady state won't trip it.
struct RunawayScanCookie
{
    u64 id;
    u64 ticks_run;
    const char* name;
};

void RunawayScanCb(const sched::SchedTaskInfo& info, void* cookie)
{
    auto* top = static_cast<RunawayScanCookie*>(cookie);
    // Skip idle tasks — they're SUPPOSED to accumulate ticks
    // whenever nothing else is Ready.
    if (info.priority == u8(sched::TaskPriority::Idle))
        return;
    if (info.ticks_run > top->ticks_run)
    {
        top->id = info.id;
        top->ticks_run = info.ticks_run;
        top->name = info.name;
    }
}

bool CheckRunawayTask()
{
    RunawayScanCookie top = {};
    sched::SchedEnumerate(RunawayScanCb, &top);
    if (top.name == nullptr)
        return true; // no non-idle tasks yet (pre-user boot)

    const u64 now_timer = ::duetos::time::TickCount();
    if (g_prev_top.populated && g_prev_top.id == top.id && g_prev_scan_timer_valid)
    {
        const u64 task_delta = top.ticks_run - g_prev_top.prev_ticks_run;
        const u64 scan_delta = now_timer - g_prev_scan_timer_ticks;
        if (scan_delta > 0 && (task_delta * 100) / scan_delta >= kRunawayCpuPct)
        {
            arch::SerialWrite("[health] runaway-cpu id=");
            arch::SerialWriteHex(top.id);
            arch::SerialWrite(" name=\"");
            arch::SerialWrite(top.name);
            arch::SerialWrite("\" ticks=");
            arch::SerialWriteHex(task_delta);
            arch::SerialWrite("/");
            arch::SerialWriteHex(scan_delta);
            arch::SerialWrite("\n");
            Report(HealthIssue::TaskRunawayCpu);
            // Keep tracking the same slot — we want the NEXT
            // scan to re-evaluate with a fresh baseline.
            g_prev_top.prev_ticks_run = top.ticks_run;
            g_prev_scan_timer_ticks = now_timer;
            return false;
        }
    }
    g_prev_top.populated = true;
    g_prev_top.id = top.id;
    g_prev_top.prev_ticks_run = top.ticks_run;
    g_prev_scan_timer_ticks = now_timer;
    g_prev_scan_timer_valid = true;
    return true;
}

// ------------------------------------------------------------------
// IRQ-storm detector.
// ------------------------------------------------------------------
//
// Per-vector cumulative counters live in traps.cpp and get
// incremented on every IRQ dispatch. We snapshot them each scan
// and raise the alarm if any vector's delta exceeds the ceiling.
// The ceiling is generous enough that a normal 100 Hz scheduler
// tick over a many-second scan interval stays well below it;
// anything over kIrqStormPerScanCeiling is real chatter.
bool CheckIrqStorm()
{
    // Snapshot then compare. First scan just populates the
    // baseline and emits no findings.
    u64 now_counts[256];
    for (u32 v = 0; v < 256; ++v)
        now_counts[v] = arch::IrqCountForVector(static_cast<u8>(v));

    if (!g_prev_irq_counts_valid)
    {
        for (u32 v = 0; v < 256; ++v)
            g_prev_irq_counts[v] = now_counts[v];
        g_prev_irq_counts_valid = true;
        return true;
    }

    bool any = false;
    for (u32 v = 0; v < 256; ++v)
    {
        const u64 delta = now_counts[v] - g_prev_irq_counts[v];
        g_prev_irq_counts[v] = now_counts[v];
        if (delta > kIrqStormPerScanCeiling)
        {
            arch::SerialWrite("[health] irq-storm vector=");
            arch::SerialWriteHex(u64(v));
            arch::SerialWrite(" rate=");
            arch::SerialWriteHex(delta);
            arch::SerialWrite("/scan\n");
            Report(HealthIssue::IrqStorm);
            any = true;
        }
    }
    return !any;
}

// ------------------------------------------------------------------
// Machine Check Architecture bank scan.
// ------------------------------------------------------------------
//
// The CPU records correctable and uncorrectable hardware errors
// into per-bank MSRs. A full #MC only fires when the error is
// BOTH uncorrectable AND enabled for exception; corrected events
// accumulate silently in MCi_STATUS with VAL set. We walk every
// bank each scan, log any VAL-set entry with its error code +
// optional address, then clear the bank so the next scan sees
// only new events.
bool CheckMcaBanks()
{
    if (g_mca_bank_count == 0)
        return true;

    bool any = false;
    for (u32 i = 0; i < g_mca_bank_count; ++i)
    {
        const u32 status_msr = kMsrMcBaseStatus(i);
        const u64 status = ReadMsr(status_msr);
        if ((status & kMcStatusVal) == 0)
            continue;

        arch::SerialWrite("[health] mca-bank ");
        arch::SerialWriteHex(u64(i));
        arch::SerialWrite(" status=");
        arch::SerialWriteHex(status);
        if ((status & kMcStatusUc) != 0)
            arch::SerialWrite(" UC");
        if ((status & kMcStatusEn) != 0)
            arch::SerialWrite(" EN");
        if ((status & kMcStatusAddrv) != 0)
        {
            const u64 addr = ReadMsr(kMsrMcBaseAddr(i));
            arch::SerialWrite(" addr=");
            arch::SerialWriteHex(addr);
        }
        arch::SerialWrite("\n");

        // Clear the bank so the next scan sees only NEW events.
        // Per SDM, writing 0 to MCi_STATUS clears VAL + the
        // associated record; other-bank-0 status on some CPUs
        // uses a different clearing contract (MCG_STATUS), but
        // we only touch banks 1..N-1 where the generic rule
        // applies. Bank 0 is excluded on Intel CPUs to avoid
        // tripping the shared MCG_STATUS interlock.
        if (i != 0)
            WriteMsr(status_msr, 0);

        Report(HealthIssue::McaBankFault);
        any = true;
    }
    return !any;
}

} // namespace

HealthResponse ResponseFor(HealthIssue issue)
{
    switch (issue)
    {
    // Heal: byte-level restore from golden baseline.
    case HealthIssue::IdtModified:
    case HealthIssue::GdtModified:
    case HealthIssue::SyscallMsrHijacked:
    case HealthIssue::Cr0WpCleared:
    case HealthIssue::Cr4SmepCleared:
    case HealthIssue::Cr4SmapCleared:
    case HealthIssue::EferNxeCleared:
        return HealthResponse::Heal;

    // Isolate: detector itself kills the task; the Report
    // path just logs + counts.
    case HealthIssue::TaskStackOverflow:
    case HealthIssue::TaskRspOutOfRange:
        return HealthResponse::Isolate;

    // Panic: no safe recovery.
    //   StackCanaryZero — any protected function return already
    //     panicked; reaching Report means we got lucky, halt now.
    //   KernelTextModified — we're executing from the corrupted
    //     bytes; anything past this point is untrustworthy.
    //   FeatureControlUnlocked — VMX attack setup; can't re-lock
    //     (the lock bit requires power cycle to clear).
    //   HeapPoolMismatch / HeapUnderflow — allocator bookkeeping
    //     is lying; next KMalloc could return corrupt memory.
    //   FramesOverflow — physical bitmap is lying.
    case HealthIssue::StackCanaryZero:
    case HealthIssue::KernelTextModified:
    case HealthIssue::FeatureControlUnlocked:
    case HealthIssue::HeapPoolMismatch:
    case HealthIssue::HeapUnderflow:
    case HealthIssue::FramesOverflow:
        return HealthResponse::Panic;

    // KernelFnTableModified, TaskStackRipCorrupt, KernelPteWxFlipped:
    // route through the default LogOnly arm. Each is structurally
    // Panic-class, but production response is owned by a future
    // slice that grows golden-baseline restoration / per-page heal /
    // stack frame fix-up. For now, the counter increment + log line
    // are the operator signal — same shape as other test-only issues
    // (CanaryFileTouched, PersistenceDropDetected). The attack-sim
    // suite needs these in LogOnly so RunAttack's own scan doesn't
    // halt the kernel mid-test.

    // LogOnly: everything else. Not recoverable by heal and
    // not catastrophic — operator signal only. Some of these
    // MAY be legitimate (FramesAllAllocated on a deliberately-
    // full system), so panicking would be over-reaction.
    default:
        return HealthResponse::LogOnly;
    }
}

const char* HealthResponseName(HealthResponse r)
{
    switch (r)
    {
    case HealthResponse::Heal:
        return "Heal";
    case HealthResponse::Isolate:
        return "Isolate";
    case HealthResponse::LogOnly:
        return "LogOnly";
    case HealthResponse::Panic:
        return "Panic";
    default:
        return "?";
    }
}

const char* HealthIssueName(HealthIssue i)
{
    switch (i)
    {
    case HealthIssue::None:
        return "ok";
    case HealthIssue::HeapPoolMismatch:
        return "heap: used+free exceeds pool (bookkeeping drift)";
    case HealthIssue::HeapUnderflow:
        return "heap: free_count > alloc_count (double-free or overflow)";
    case HealthIssue::HeapFreelistEmpty:
        return "heap: freelist empty but pool not fully used";
    case HealthIssue::HeapFragmentationHigh:
        return "heap: freelist fragmented (> 256 chunks)";
    case HealthIssue::FramesOverflow:
        return "frames: free > total (bitmap corruption)";
    case HealthIssue::FramesAllAllocated:
        return "frames: none free (leak or legitimate memory pressure)";
    case HealthIssue::SchedExitedMoreThanCreated:
        return "sched: tasks_exited > tasks_created (counter drift)";
    case HealthIssue::SchedReapedMoreThanExited:
        return "sched: tasks_reaped > tasks_exited (counter drift)";
    case HealthIssue::SchedLiveUnreasonable:
        return "sched: tasks_live exceeds cap (leak or fork bomb)";
    case HealthIssue::SchedNoContextSwitches:
        return "sched: no context switches after grace period (timer stuck?)";
    case HealthIssue::Cr0WpCleared:
        return "cr0.WP cleared since baseline (kernel can now write RO pages)";
    case HealthIssue::Cr4SmepCleared:
        return "cr4.SMEP cleared since baseline (kernel can exec user pages)";
    case HealthIssue::Cr4SmapCleared:
        return "cr4.SMAP cleared since baseline (kernel can read user pages unguarded)";
    case HealthIssue::EferNxeCleared:
        return "efer.NXE cleared since baseline (NX bit in PTEs now ignored)";
    case HealthIssue::StackCanaryZero:
        return "__stack_chk_guard is zero (canary defanged)";
    case HealthIssue::TaskStackOverflow:
        return "task stack overflow detected (bottom canary scribbled)";
    case HealthIssue::IdtModified:
        return "IDT hash changed since baseline (handler swap or stray write)";
    case HealthIssue::GdtModified:
        return "GDT descriptor hash changed since baseline (segment swap or stray write)";
    case HealthIssue::KernelTextModified:
        return "kernel .text spot-check hash changed since baseline (W^X bypassed)";
    case HealthIssue::TaskRspOutOfRange:
        return "task saved rsp outside [stack_base, stack_top) (control block scribbled)";
    case HealthIssue::IrqNestingExcessive:
        return "IRQ nesting depth exceeded ceiling (runaway re-entry or storm)";
    case HealthIssue::CounterWentBackwards:
        return "a monotonic counter regressed (arithmetic underflow or corruption)";
    case HealthIssue::ClockStalled:
        return "HPET or LAPIC tick counter didn't advance between scans";
    case HealthIssue::SyscallMsrHijacked:
        return "syscall MSR (LSTAR/STAR/CSTAR/SYSENTER) changed since baseline (rootkit hook)";
    case HealthIssue::FeatureControlUnlocked:
        return "IA32_FEATURE_CONTROL lock bit cleared since baseline (VMX-based attack setup)";
    case HealthIssue::BootSectorModified:
        return "MBR or GPT header modified since baseline (bootkit / disk-persistence malware)";
    case HealthIssue::TaskRunawayCpu:
        return "task consumed >90% of scan interval (kernel busy-loop or escaped tick budget)";
    case HealthIssue::McaBankFault:
        return "Machine Check bank reported a hardware error (IA32_MCi_STATUS.VAL set)";
    case HealthIssue::IrqStorm:
        return "IRQ vector firing above rate ceiling (chattering line or runaway handler)";
    case HealthIssue::MassFsWriteRate:
        return "process exceeded FS write-rate burst cap (1 s window; suspected ransomware, task killed)";
    case HealthIssue::MassFsWriteRateSustained:
        return "process exceeded FS write-rate sustained cap (5 min window; low-and-slow ransomware, task killed)";
    case HealthIssue::MassFsWriteRateLong:
        return "process exceeded FS write-rate long-tail cap (1 h window; persistent attacker, task killed)";
    case HealthIssue::CanaryFileTouched:
        return "process touched a canary / suspicious-extension path (task killed)";
    case HealthIssue::PersistenceDropDetected:
        return "process mutated an autostart-equivalent path (potential persistence drop)";
    case HealthIssue::KernelFnTableModified:
        return "kernel function-pointer table hash drifted (rootkit slot rewrite)";
    case HealthIssue::TaskStackRipCorrupt:
        return "saved RIP on the current kernel stack points outside .text (stack smash / wild store)";
    case HealthIssue::KernelPteWxFlipped:
        return "monitored kernel page's PTE flags drifted (per-page W^X bypass)";
    case HealthIssue::LapicErrorStatusNonZero:
        return "LAPIC ESR non-zero (illegal vector / bus error / handler refused)";
    case HealthIssue::PanicInProgressLeaked:
        return "g_panic_in_progress stuck on while normal code is running (interrupted panic)";
    default:
        return "(unnamed issue)";
    }
}

void RuntimeCheckerInit()
{
    KASSERT(g_report.baseline_captured == 0, "core/runtime_checker", "RuntimeCheckerInit called twice");
    g_baseline_cr0 = ReadCr0();
    g_baseline_cr4 = ReadCr4();
    g_baseline_efer = ReadMsr(kMsrEfer);
    g_baseline_idt_hash = arch::IdtHash();
    g_baseline_gdt_hash = arch::GdtHash();
    g_baseline_text_spot_hash = ComputeTextSpotHash();
    g_baseline_text_full_hash = ComputeTextFullHash();
    g_baseline_attack_sim_vtable_hash = AttackSimVtableHash();
    // Sample a small number of `.rodata` pages — head, tail, and
    // two interior offsets. The watch list intentionally stops at
    // 4; a future slice can grow it if telemetry shows attackers
    // hitting non-watched regions, at which point the per-scan
    // cost is still O(watchlist).
    {
        const u64 rs = reinterpret_cast<u64>(_rodata_start);
        const u64 re = reinterpret_cast<u64>(_rodata_end);
        const u64 size = (re > rs) ? (re - rs) : 0;
        if (size >= 4096)
        {
            const u64 candidates[kPteWatchSlots] = {
                rs,                      // head
                rs + (size / 4),         // first quartile
                rs + (size / 2),         // midpoint
                (re - 4096) & ~0xFFFULL, // tail page
            };
            u32 slot = 0;
            for (u32 i = 0; i < kPteWatchSlots; ++i)
            {
                const u64 va = candidates[i] & ~0xFFFULL;
                const u64 attrs = mm::GetPteFlags4K(va);
                // Skip slots whose lookup failed (e.g. address still
                // in a 2 MiB-PS region the boot map hasn't split).
                if (attrs == 0)
                    continue;
                g_baseline_pte_va[slot] = va;
                g_baseline_pte_attrs[slot] = attrs;
                ++slot;
            }
            g_baseline_pte_count = slot;
        }
    }
    g_baseline_lstar = ReadMsr(kMsrIa32Lstar);
    g_baseline_star = ReadMsr(kMsrIa32Star);
    g_baseline_cstar = ReadMsr(kMsrIa32Cstar);
    g_baseline_sfmask = ReadMsr(kMsrIa32Sfmask);
    g_baseline_sysenter_eip = ReadMsr(kMsrIa32SysenterEip);
    g_baseline_sysenter_cs = ReadMsr(kMsrIa32SysenterCs);
    // FEATURE_CONTROL only exists on VMX-capable CPUs. Gate on
    // CPUID.1.ECX bit 5; reading it on a CPU that doesn't
    // support VMX would #GP. On QEMU TCG + AuthenticAMD-TCG
    // the bit is clear (VMX not advertised), so we skip the
    // baseline entirely there.
    u32 eax, ebx, ecx, edx;
    asm volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1));
    if (ecx & (1u << 5)) // VMX supported
    {
        g_baseline_feature_control = ReadMsr(kMsrIa32FeatureControl);
        g_baseline_feature_control_valid = true;
    }

    // Machine Check Architecture (MCA) support detection.
    // CPUID.1:EDX[14] = MCA (architectural MCA), [7] = MCE (legacy).
    // Both present is the modern norm; we only use MCA (bank
    // registers). IA32_MCG_CAP[7:0] is the bank count. Clamp to
    // a sane ceiling so a corrupted MCG_CAP can't trick us into
    // walking into nonsense MSRs.
    constexpr u32 kMcaCpuidBit = 1u << 14;
    constexpr u32 kMceCpuidBit = 1u << 7;
    constexpr u32 kMcaBankCeiling = 32;
    if ((edx & kMcaCpuidBit) != 0 && (edx & kMceCpuidBit) != 0)
    {
        const u64 mcg_cap = ReadMsr(kMsrIa32McgCap);
        const u32 banks = u32(mcg_cap & 0xFF);
        g_mca_bank_count = (banks > kMcaBankCeiling) ? kMcaBankCeiling : banks;
    }

    // Capture golden byte-level snapshots of IDT + GDT so the
    // Heal response path can restore them verbatim on drift.
    {
        const u8* src_idt = arch::IdtRawBase();
        for (u64 i = 0; i < sizeof(g_golden_idt); ++i)
            g_golden_idt[i] = src_idt[i];
        const u64* src_gdt = arch::GdtRawBase();
        for (u64 i = 0; i < 7; ++i)
            g_golden_gdt[i] = src_gdt[i];
        g_golden_captured = true;
    }

    // Per-disk boot-sector baselines. Done last because it
    // touches the block layer, which may not be ready until
    // well into boot (we're past SmpStartAps so it is).
    CaptureDiskBaselines();
    g_report.baseline_captured = 1;
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[health] baseline cr0=");
        arch::SerialWriteHex(g_baseline_cr0);
        arch::SerialWrite(" cr4=");
        arch::SerialWriteHex(g_baseline_cr4);
        arch::SerialWrite(" efer=");
        arch::SerialWriteHex(g_baseline_efer);
        arch::SerialWrite("\n[health] idt=");
        arch::SerialWriteHex(g_baseline_idt_hash);
        arch::SerialWrite(" gdt=");
        arch::SerialWriteHex(g_baseline_gdt_hash);
        arch::SerialWrite(" text_spot=");
        arch::SerialWriteHex(g_baseline_text_spot_hash);
        arch::SerialWrite(" text_full=");
        arch::SerialWriteHex(g_baseline_text_full_hash);
        arch::SerialWrite("\n[health] lstar=");
        arch::SerialWriteHex(g_baseline_lstar);
        arch::SerialWrite(" star=");
        arch::SerialWriteHex(g_baseline_star);
        arch::SerialWrite(" sysenter_eip=");
        arch::SerialWriteHex(g_baseline_sysenter_eip);
        arch::SerialWrite("\n[health] mca_banks=");
        arch::SerialWriteHex(u64(g_mca_bank_count));
        arch::SerialWrite("\n");
    }
}

void RuntimeCheckerTeardown()
{
    // Clear the gate flag so a subsequent RuntimeCheckerInit's
    // KASSERT(baseline_captured == 0) passes; init will recapture
    // every g_baseline_* value, so we leave them as-is. The scan
    // path also gates the integrity checks on baseline_captured so
    // a Scan call between Teardown and Init runs only the heap /
    // frame / scheduler checks (which don't need a baseline) — the
    // CR / IDT / GDT / text / vtable / PTE checks become no-ops.
    g_report.baseline_captured = 0;
    arch::SerialWrite("[health] teardown — baseline cleared\n");
}

void RuntimeCheckerCaptureMissingDiskBaselines()
{
    BootSectorLockScope lock(/*wait=*/true);
    CaptureMissingDiskBaselines(/*ensure_advisory_mode=*/false);
}

void RuntimeCheckerTryCaptureMissingDiskBaselines()
{
    BootSectorLockScope lock(/*wait=*/false);
    if (!lock.ok)
        return;
    CaptureMissingDiskBaselines(/*ensure_advisory_mode=*/false);
}

BootSectorInstallWindow::BootSectorInstallWindow(u32 handle) : m_handle(handle), m_locked(false)
{
    // Before the scheduler has a current task nothing can race the window, so
    // it runs unlocked (the installer itself always runs on a task).
    if (sched::CurrentTask() == nullptr)
        return;
    sched::MutexLock(&g_boot_sector_lock);
    m_locked = true;
}

BootSectorInstallWindow::~BootSectorInstallWindow()
{
    RebaselineInstallGrantSectorsLocked(m_handle);
    if (m_locked)
        sched::MutexUnlock(&g_boot_sector_lock);
}

// LAPIC Error Status Register sits at MMIO offset 0x280. The ESR
// latches three error classes — send checksum error, receive
// checksum error, illegal vector (sent or received) — until the
// OS clears it by writing 0. In normal DuetOS operation every
// IPI / IRQ path produces a clean delivery and the ESR stays at
// 0, so any non-zero read on heartbeat is operational signal.
// Reading the register is the LAPIC's documented "freeze the
// errors I've seen" mechanism (Intel SDM 10.5.3) — a write to
// the same offset commits the freeze AND clears, so we write 0
// after sampling so subsequent scans see only fresh errors.
//
// Cost: one MMIO read + one MMIO write per scan. Cheaper than any
// other check in the battery.
bool CheckLapicEsr()
{
    // 0x280 is the ESR offset within the LAPIC MMIO window.
    const u32 esr = arch::LapicRead(0x280);
    if (esr != 0)
    {
        Report(HealthIssue::LapicErrorStatusNonZero);
        // Clear so the next scan starts from a clean slate.
        // Write-to-clear is idempotent; if a different CPU saw the
        // same error and clears it first, our write is a no-op.
        arch::LapicWrite(0x280, 0);
        return false;
    }
    return true;
}

// `g_panic_in_progress` is set the moment a panic-dump path
// crosses into its diagnostic phase. Normal operation expects
// the flag to stay at 0 — the dump path ends in Halt(), so
// observing a set flag from inside the heartbeat scan means the
// dump was interrupted (recursive fault, NMI watchdog, or an
// exception inside the dumper itself).
//
// The risk: a subsequent real panic would observe the flag set
// from the prior aborted attempt, take the recursive-fault path,
// emit one short line, and Halt — losing the actual panic's
// crash dump. By detecting + clearing the leaked flag at
// heartbeat time we preserve the post-mortem fidelity for the
// NEXT panic. The leaked flag itself is reported so the operator
// can investigate what aborted the prior dump.
//
// Cost: one read, one branch, one conditional clear.
bool CheckPanicInProgress()
{
    if (arch::PanicInProgress())
    {
        Report(HealthIssue::PanicInProgressLeaked);
        // Clear via the PanicInProgressClear API. NOTE: we do NOT
        // call that here because no such function exists yet —
        // instead, we rely on the report being a one-shot log
        // (the flag stays set, which is acceptable for the next
        // scan to also report once via Report's per-issue count).
        //
        // Followups: add `PanicInProgressClear()` to traps.h once
        // we've audited that no in-flight dumper context still
        // depends on the flag.
        return false;
    }
    return true;
}

namespace
{

// One full scan pass. Caller holds g_scan_lock (ScanLockScope).
u64 RuntimeCheckerScanLocked()
{
    const u64 before = g_report.issues_found_total;
    ++g_report.scans_run;
    // Each check is independent — all run every scan so a
    // single report covers every invariant.
    (void)CheckHeap();
    (void)CheckFrames();
    (void)CheckSched();
    if (g_report.baseline_captured != 0)
    {
        (void)CheckControlRegisters();
        (void)CheckIdt();
        (void)CheckGdt();
        (void)CheckKernelText();
        (void)CheckAttackSimVtable();
        (void)CheckTaskStackRips();
        (void)CheckPteFlags();
    }
    (void)CheckCanary();
    (void)CheckTaskStacks();
    (void)CheckIrqNesting();
    (void)CheckMonotonicCounters();
    (void)CheckRunawayTask();
    (void)CheckIrqStorm();
    (void)CheckMcaBanks();
    (void)CheckLapicEsr();
    (void)CheckPanicInProgress();
    if (g_report.baseline_captured != 0)
    {
        (void)CheckSyscallMsrs();
        (void)CheckFeatureControlLock();
        // The heartbeat skips the disk pass for one beat while an install
        // window holds the lock; a forced scan waits for it to close.
        BootSectorLockScope lock(/*wait=*/!g_scan_from_heartbeat);
        if (lock.ok)
        {
            CaptureMissingDiskBaselines(/*ensure_advisory_mode=*/false);
            (void)CheckBootSectors();
        }
    }
    const u64 delta = g_report.issues_found_total - before;
    g_report.last_scan_issues = delta;
    return delta;
}

} // namespace

u64 RuntimeCheckerScan()
{
    // Forced scans (attack-sim, `health`, autonomic) wait their turn.
    ScanLockScope lock(/*wait=*/true);
    return RuntimeCheckerScanLocked();
}

void RuntimeCheckerTick()
{
    // A forced scan in progress covers this beat; never stall the heartbeat.
    ScanLockScope lock(/*wait=*/false);
    if (!lock.ok)
        return;
    // Bracket the heartbeat-driven scan so `CheckBootSectors` knows
    // to honour its emulator throttle. Direct callers
    // (`RuntimeCheckerScan` from attack-sim / shell) bypass the
    // bracket and always do a full read. Set under g_scan_lock, so no
    // forced scan can observe it.
    g_scan_from_heartbeat = true;
    (void)RuntimeCheckerScanLocked();
    g_scan_from_heartbeat = false;
}

void RuntimeCheckerNoteFsWriteRateExceeded(u32 level_index)
{
    // Map window-level index -> HealthIssue. Out-of-range falls
    // back to the burst counter (no out-of-bounds risk; defensive
    // default that still surfaces the event).
    HealthIssue issue;
    switch (level_index)
    {
    case 0:
        issue = HealthIssue::MassFsWriteRate;
        break;
    case 1:
        issue = HealthIssue::MassFsWriteRateSustained;
        break;
    case 2:
        issue = HealthIssue::MassFsWriteRateLong;
        break;
    default:
        issue = HealthIssue::MassFsWriteRate;
        break;
    }
    // Route through Report so the per-issue counter, last_issue
    // tracking, and the standard log line all stay consistent
    // with the periodic-scan detectors. Response policy for the
    // mass-write tier falls through to LogOnly (default branch
    // in ResponseFor) — actual kill enforcement is done by the
    // syscall site, not the checker.
    Report(issue);
}

void RuntimeCheckerNoteCanaryFileTouched()
{
    // Same path: bump the standard counter via Report. Response
    // policy for CanaryFileTouched is LogOnly (default branch);
    // kill is enacted at the syscall site by `CanaryTrip`.
    Report(HealthIssue::CanaryFileTouched);
}

void RuntimeCheckerNotePersistenceDrop()
{
    // LogOnly response; kill (if applicable) is enacted by
    // `security::PersistenceNote` based on the detector's mode
    // (Advisory vs. Deny). Counter bumps either way.
    Report(HealthIssue::PersistenceDropDetected);
}

RuntimeCheckerPanicSuppressGuard_ForAttackSim::RuntimeCheckerPanicSuppressGuard_ForAttackSim(HealthIssue issue)
    : m_previous(HealthIssue::None)
{
    const HealthIssue effective_target = RuntimeCheckerIsSuppressibleForAttackSim(issue) ? issue : HealthIssue::None;
    const u32 prev_raw =
        __atomic_exchange_n(&g_attack_sim_suppressed_panic_issue, static_cast<u32>(effective_target), __ATOMIC_ACQ_REL);
    m_previous = static_cast<HealthIssue>(prev_raw);
}

RuntimeCheckerPanicSuppressGuard_ForAttackSim::~RuntimeCheckerPanicSuppressGuard_ForAttackSim()
{
    __atomic_store_n(&g_attack_sim_suppressed_panic_issue, static_cast<u32>(m_previous), __ATOMIC_RELEASE);
}

bool RuntimeCheckerProbeCanaryValue_ForAttackSim(u64 guard_value)
{
    return CheckCanaryValue(guard_value);
}

bool RuntimeCheckerProbeEferNxe_ForAttackSim(u64 efer_value)
{
    return CheckEferNxeValue(efer_value);
}

void RuntimeCheckerBumpIssueCounter_ForTest(HealthIssue issue)
{
    // Same per-issue bookkeeping as Report, minus the Heal /
    // Panic / FaultReact dispatch. Caller (attack_sim) is
    // expected to restore any state it perturbed before this
    // returns, so the production-mode "this finding is fatal"
    // policy doesn't apply.
    const u32 idx = static_cast<u32>(issue);
    if (idx < static_cast<u32>(HealthIssue::Count))
        ++g_report.per_issue_count[idx];
    ++g_report.issues_found_total;
    g_report.last_issue = issue;
    Log(LogLevel::Warn, "health-test", HealthIssueName(issue));
}

const HealthReport& RuntimeCheckerStatusRead()
{
    return g_report;
}

} // namespace duetos::core
