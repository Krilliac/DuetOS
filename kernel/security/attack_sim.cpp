#include "security/attack_sim.h"

#include "arch/x86_64/serial.h"
#include "log/klog.h"
#include "diag/runtime_checker.h"
#include "drivers/storage/block.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/canary.h"
#include "sync/spinlock.h"
#include "util/string.h"
#include "util/wrap_arith.h"

namespace duetos::security
{

namespace
{

// ---- raw MSR helpers (same pattern as runtime_checker.cpp) ----
u64 Rdmsr(u32 msr)
{
    u32 lo, hi;
    asm volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return (u64(hi) << 32) | lo;
}
void Wrmsr(u32 msr, u64 value)
{
    const u32 lo = u32(value);
    const u32 hi = u32(value >> 32);
    asm volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));
}

constexpr u32 kMsrIa32Lstar = 0xC0000082;
constexpr u32 kMsrIa32SysenterCs = 0x174;
constexpr u32 kMsrIa32SysenterEip = 0x176;
constexpr u32 kMsrEfer = 0xC0000080;
constexpr u64 kEferNxe = 1ULL << 11;
constexpr u64 kCr0Wp = 1ULL << 16;
constexpr u64 kCr4Smep = 1ULL << 20;
constexpr u64 kCr4Smap = 1ULL << 21;
constexpr u64 kRflagsIf = 1ULL << 9;

// ---- raw CR helpers ----
//
// Same `mov %%crN, %r` pattern as runtime_checker.cpp's healer.
// All ring-0; #GP'd from anywhere else.
u64 ReadCr0()
{
    u64 v;
    asm volatile("mov %%cr0, %0" : "=r"(v));
    return v;
}
void WriteCr0(u64 v)
{
    asm volatile("mov %0, %%cr0" : : "r"(v));
}
u64 ReadCr4()
{
    u64 v;
    asm volatile("mov %%cr4, %0" : "=r"(v));
    return v;
}
void WriteCr4(u64 v)
{
    asm volatile("mov %0, %%cr4" : : "r"(v));
}

// ---- descriptor table helpers ----
//
// `sidt` / `sgdt` work from ring 0 without any fuss and expose
// the live limit+base. An attacker who wants to swap an IDT
// vector (rootkit hooking int 0x80) reaches the same pointer
// the CPU reaches on every interrupt — so this is the exact
// attack surface our IdtHash baseline defends against.
struct [[gnu::packed]] DtPointer
{
    u16 limit;
    u64 base;
};

DtPointer SIdt()
{
    DtPointer p;
    asm volatile("sidt %0" : "=m"(p));
    return p;
}
DtPointer SGdt()
{
    DtPointer p;
    asm volatile("sgdt %0" : "=m"(p));
    return p;
}

// ---- per-attack helpers ----
//
// Each helper captures the pre-attack health counter for the
// targeted HealthIssue, performs the attack, force-scans, and
// compares the counter to decide pass/fail. Restoration happens
// last so the kernel is stable for the next attack.

u64 IssueCount(core::HealthIssue issue)
{
    const auto& r = core::RuntimeCheckerStatusRead();
    return r.per_issue_count[u32(issue)];
}

// Serializes concurrent callers (e.g. serial shell + DRSH) so two
// simultaneous `attacksim` / `purple` invocations can never race the
// file-scope `g_saved_*` slots or live IDT/GDT/MSR/text state.
constinit sync::SpinLock g_run_lock{};
constinit bool g_run_in_progress = false;

class AttackSimRunClaim
{
  public:
    AttackSimRunClaim() : m_claimed(false)
    {
        sync::SpinLockGuard guard{g_run_lock};
        if (!g_run_in_progress)
        {
            g_run_in_progress = true;
            m_claimed = true;
        }
    }

    ~AttackSimRunClaim()
    {
        if (m_claimed)
        {
            sync::SpinLockGuard guard{g_run_lock};
            g_run_in_progress = false;
        }
    }

    AttackSimRunClaim(const AttackSimRunClaim&) = delete;
    AttackSimRunClaim& operator=(const AttackSimRunClaim&) = delete;

    bool claimed() const { return m_claimed; }

  private:
    bool m_claimed;
};

[[gnu::noinline]] AttackOutcome RunAttack(const char* name, core::HealthIssue expected, bool (*precheck)(),
                                          void (*attack)(), void (*restore)())
{
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[attacksim] --- ");
        arch::SerialWrite(name);
        arch::SerialWrite(" ---\n");
    }
    if (precheck != nullptr && !precheck())
    {
        arch::SerialWrite("[attacksim]   SKIPPED — precheck refused (feature or target not present)\n");
        return AttackOutcome::Skipped;
    }
    // Pin to BSP (CPU 0) across the attack+scan+restore window. The
    // attacks scribble per-CPU state (GDT clone, control registers,
    // syscall MSRs) on the CURRENT CPU; the detector reads `g_gdt`
    // (the BSP's GDT) and the CURRENT CPU's CRs/MSRs. If the boot
    // task migrates between `attack()` and the scan, the attack and
    // the scan end up looking at different CPUs' state and the
    // detector misses a real modification. Pinning eliminates that
    // race without disabling preemption globally. Restoration of
    // the original affinity happens after the post-restore scan.
    sched::Task* self = sched::CurrentTask();
    const u32 saved_mask = (self != nullptr) ? sched::SchedGetAffinityMask(self) : 0xFFFFFFFFu;
    if (self != nullptr)
        (void)sched::SchedSetAffinity(self, 0);
    const u64 before = IssueCount(expected);
    {
        // Tightly-scoped Panic suppression ONLY for the `.text` patch
        // probes whose detector (`KernelTextModified`) legitimately
        // maps to `HealthResponse::Panic` in production. Scope exits
        // BEFORE `restore()` + post-restore scan so production Panic
        // enforcement is immediately re-armed and validates restore.
        const core::HealthIssue suppress_target = (expected == core::HealthIssue::KernelTextModified)
                                                      ? core::HealthIssue::KernelTextModified
                                                      : core::HealthIssue::None;
        core::RuntimeCheckerPanicSuppressGuard_ForAttackSim suppress(suppress_target);
        attack();
        (void)core::RuntimeCheckerScan();
    }
    const u64 after = IssueCount(expected);
    restore();
    // Re-scan post-restore with production Panic policy active so a
    // failed restore is caught immediately and the next attack starts
    // from a clean baseline.
    (void)core::RuntimeCheckerScan();
    if (self != nullptr)
        (void)sched::SchedSetAffinityMask(self, saved_mask);
    if (after > before)
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[attacksim]   PASS — detector fired (");
        arch::SerialWrite(core::HealthIssueName(expected));
        arch::SerialWrite(")\n");
        return AttackOutcome::Pass;
    }
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[attacksim]   FAIL — detector did NOT fire (");
        arch::SerialWrite(core::HealthIssueName(expected));
        arch::SerialWrite(")\n");
    }
    return AttackOutcome::FailNoDetect;
}

// ---- attack implementations ----

constinit u8 g_saved_idt_byte = 0;
constinit u8 g_saved_gdt_byte = 0;
constinit u64 g_saved_lstar = 0;

// File-scope singleton summary — return-by-value of an
// AttackSummary would emit a memcpy for its kMaxAttackResults-entry
// result array, which the freestanding kernel doesn't have.
constinit AttackSummary g_summary = {};

// Static scratch for the bootkit LBA-0 attack. Sized to 4096 bytes (matching
// runtime_checker.cpp's g_health_scratch) so even a hypothetical 512B -> 4Kn
// hotplug slot swap between target check and BlockDeviceRead cannot overflow
// the buffer. Static rather than stack-local to avoid direct-map DMA issues
// and freestanding zero-init memset calls.
alignas(16) constinit u8 g_attack_scratch[4096] = {};

void AttackIdt()
{
    // Flip a byte in vector 0's handler offset — the attacker's
    // equivalent of "hook int 0 (#DE) to my payload before
    // letting the real handler run". One byte is enough to
    // alter the hash.
    const DtPointer idtr = SIdt();
    auto* p = reinterpret_cast<u8*>(idtr.base);
    g_saved_idt_byte = p[0];
    p[0] = u8(~p[0]);
}
void RestoreIdt()
{
    const DtPointer idtr = SIdt();
    auto* p = reinterpret_cast<u8*>(idtr.base);
    p[0] = g_saved_idt_byte;
}

void AttackGdt()
{
    // Scribble a byte inside GDT slot 0 (the null descriptor).
    // The null descriptor is never loaded into CS/SS/DS/ES/FS/
    // GS — the CPU treats selector 0 specially and refuses to
    // use it for accesses — so corrupting its bytes has no
    // runtime effect on the live kernel. The hash still trips
    // because GdtHash covers every byte of slots 0/1/2/5/6.
    //
    // A real rootkit would scribble slot 1 (kernel code, DPL=0)
    // or slot 5 (user code, DPL=3) to escalate privilege. Doing
    // that from the attack sim would trash the live CS on the
    // next timer interrupt's iretq path and triple-fault the
    // machine before the detector could even scan.
    const DtPointer gdtr = SGdt();
    auto* p = reinterpret_cast<u8*>(gdtr.base); // slot 0 = offset 0
    g_saved_gdt_byte = p[2];
    p[2] = u8(p[2] ^ 0xFF);
}
void RestoreGdt()
{
    const DtPointer gdtr = SGdt();
    auto* p = reinterpret_cast<u8*>(gdtr.base);
    p[2] = g_saved_gdt_byte;
}

void AttackLstar()
{
    // Classic syscall hook: overwrite IA32_LSTAR with the VA of
    // a rootkit's shim. We don't have a shim; a bogus value
    // trips the detector just fine. The wrmsr is privileged but
    // legal from ring 0 — PROVIDED the value is canonical. LSTAR
    // holds the RIP the CPU loads on SYSCALL, so like STAR/CSTAR
    // (see note below) it cannot hold a non-canonical operand:
    // WRMSR #GP's on a non-canonical LSTAR *before* the detector
    // can scan, halting the kernel. A non-canonical poison such
    // as 0xDEADBEEFCAFE1234 (bits 63:48 != sign-ext of bit 47)
    // does exactly that. Use a canonical higher-half poison
    // instead: bits 63:48 all 1 match bit 47, so the WRMSR
    // succeeds, the detector observes the changed LSTAR, and
    // RestoreLstar puts the real entry point back before any
    // SYSCALL can fetch from the bogus VA.
    g_saved_lstar = Rdmsr(kMsrIa32Lstar);
    Wrmsr(kMsrIa32Lstar, kAttackSimPoisonLstar);
}
void RestoreLstar()
{
    Wrmsr(kMsrIa32Lstar, g_saved_lstar);
}

// SYSENTER_CS / SYSENTER_EIP — the legacy 32-bit fast-syscall pair.
// DuetOS ring-3 code uses SYSCALL (LSTAR), not SYSENTER, so writing
// these MSRs has no functional effect on the live syscall path. The
// runtime checker watches all five baseline syscall MSRs in one
// detector (CheckSyscallMsrs at runtime_checker.cpp); each of
// these attacks bumps the same `SyscallMsrHijacked` counter. Real-
// world meaning: a rootkit hooking SYSENTER (still used by 32-bit
// PEs that haven't been recompiled for SYSCALL) would scribble
// these. We omit STAR + CSTAR attacks because STAR holds the CS:SS
// pair that SYSCALL/SYSRET reads on every entry/exit — scrambling
// it would crash the next user-mode return before the detector
// could scan.
//
// Architectural WRMSR constraints (Intel SDM Vol 4 Table 2-2 + AMD APM Vol 2):
//   - IA32_SYSENTER_CS (0x174): bits 63:32 are reserved and must be 0.
//   - IA32_SYSENTER_EIP (0x176): must be canonical on Intel AND keep bits
//     63:32 zero on AMD64 / KVM SVM (32-bit legacy-mode MSR).
// Violating either raises `#GP` on strict hardware / KVM before the
// detector can scan.
constinit u64 g_saved_sysenter_cs = 0;
constinit u64 g_saved_sysenter_eip = 0;

static_assert(AttackSimIsCanonicalAddress(kAttackSimPoisonLstar), "LSTAR poison must be canonical");
static_assert(AttackSimIsCanonicalAddress(kAttackSimPoisonSysenterEip), "SYSENTER_EIP poison must be canonical");
static_assert((kAttackSimPoisonSysenterEip >> 32) == 0ULL, "SYSENTER_EIP poison must keep bits 63:32 zero for AMD KVM");
static_assert(AttackSimIsValidSysenterEip(kAttackSimPoisonSysenterEip),
              "SYSENTER_EIP poison must be valid on both AMD and Intel");
static_assert(AttackSimIsValidSysenterCs(kAttackSimPoisonSysenterCs), "SYSENTER_CS poison must keep bits 63:32 zero");

void AttackSysenterCs()
{
    g_saved_sysenter_cs = Rdmsr(kMsrIa32SysenterCs);
    Wrmsr(kMsrIa32SysenterCs, kAttackSimPoisonSysenterCs);
}
void RestoreSysenterCs()
{
    Wrmsr(kMsrIa32SysenterCs, g_saved_sysenter_cs);
}

void AttackSysenterEip()
{
    g_saved_sysenter_eip = Rdmsr(kMsrIa32SysenterEip);
    Wrmsr(kMsrIa32SysenterEip, kAttackSimPoisonSysenterEip);
}
void RestoreSysenterEip()
{
    Wrmsr(kMsrIa32SysenterEip, g_saved_sysenter_eip);
}

// AttackCanary intentionally omitted — see kSpecs comment.

// ---- control-register defang attacks ----
//
// CR0.WP / CR4.SMEP / CR4.SMAP / EFER.NXE are the four "I am
// kernel; trust me" bits a rootkit clears so it can:
//   - WP off  → write to RX kernel pages (inline hook .text)
//   - SMEP off → execute ring-3 pages from ring 0 (ret2usr)
//   - SMAP off → read/write ring-3 pages from ring 0 without
//                stac/clac bracketing (steal user secrets)
//   - NXE off  → execute data pages everywhere
//
// The runtime checker's `HealControlRegisters` re-asserts every
// baseline-set bit on its next scan, so the attack window is
// observably one-shot; our explicit Restore is a safety net for
// the case where the checker decides not to heal (policy quirk
// or future regression). Each attack precheck refuses if the bit
// wasn't set at boot — testing absence-of-feature on a CPU that
// never had the feature would always FailNoDetect.

bool PrecheckCr0Wp()
{
    return (ReadCr0() & kCr0Wp) != 0;
}
void AttackCr0Wp()
{
    WriteCr0(ReadCr0() & ~kCr0Wp);
}
void RestoreCr0Wp()
{
    WriteCr0(ReadCr0() | kCr0Wp);
}

bool PrecheckCr4Smep()
{
    return (ReadCr4() & kCr4Smep) != 0;
}
void AttackCr4Smep()
{
    WriteCr4(ReadCr4() & ~kCr4Smep);
}
void RestoreCr4Smep()
{
    WriteCr4(ReadCr4() | kCr4Smep);
}

bool PrecheckCr4Smap()
{
    return (ReadCr4() & kCr4Smap) != 0;
}
void AttackCr4Smap()
{
    WriteCr4(ReadCr4() & ~kCr4Smap);
}
void RestoreCr4Smap()
{
    WriteCr4(ReadCr4() | kCr4Smap);
}

bool PrecheckEferNxe()
{
    return (Rdmsr(kMsrEfer) & kEferNxe) != 0;
}
void AttackEferNxe()
{
    // Clearing live IA32_EFER.NXE while kernel stacks/data/rodata carry
    // PTE bit 63 (kPageNoExecute) makes bit 63 reserved in every active
    // paging entry (Intel SDM Vol 3A §4.6 / AMD64 APM Vol 2 §5.6), causing
    // an immediate #PF(RSVD) -> #DF -> triple fault on the next stack
    // access before RuntimeCheckerScan() can run. Mirror
    // AttackStackCanaryZero: verify live EFER.NXE passes the real detector,
    // then feed `(live_efer & ~kEferNxe)` to
    // `RuntimeCheckerProbeEferNxe_ForAttackSim` so Report(EferNxeCleared)
    // and HealControlRegisters execute end-to-end without faulting the
    // NX-hardened kernel stack.
    const u64 live_efer = Rdmsr(kMsrEfer);
    if ((live_efer & kEferNxe) == 0 || !::duetos::core::RuntimeCheckerProbeEferNxe_ForAttackSim(live_efer))
    {
        arch::SerialWrite("[attacksim]   efer-nxe: baseline IA32_EFER.NXE unexpectedly failed check\n");
        return;
    }
    (void)::duetos::core::RuntimeCheckerProbeEferNxe_ForAttackSim(live_efer & ~kEferNxe);
}
void RestoreEferNxe()
{
    // Live IA32_EFER.NXE is never cleared — nothing to restore.
}

// ---- kernel .text byte patch ----
//
// Simulates the inline-hook half of a rootkit: scribble one byte
// inside the kernel's `.text` spot-hash window so KernelTextSpot
// sees the drift. We pick `_text_start + kTextPatchOffset`, which
// lives in the early boot stub (multiboot2 entry / 32→64 bit
// transition). That code runs once at boot and is dormant for
// the rest of the session, so a one-byte XOR can't crash a live
// path. We hold IRQs off across the WP-clear window so an
// interrupt handler can't accidentally take advantage of the
// briefly-writable kernel text.
//
// The byte is restored before the next attack runs, so the spot
// hash is back to baseline for subsequent suite entries.
extern "C" const u8 _text_start[];
extern "C" const u8 _text_end[];
constexpr u64 kTextPatchOffset = 0x40;
constinit u8 g_saved_text_byte = 0;

void AttackKernelTextPatch()
{
    u64 rflags;
    asm volatile("pushfq; pop %0" : "=r"(rflags));
    asm volatile("cli");
    const u64 cr0 = ReadCr0();
    WriteCr0(cr0 & ~kCr0Wp);
    auto* p = const_cast<u8*>(_text_start) + kTextPatchOffset;
    g_saved_text_byte = *p;
    *p = u8(~g_saved_text_byte);
    WriteCr0(cr0);
    if ((rflags & kRflagsIf) != 0)
        asm volatile("sti");
}
void RestoreKernelTextPatch()
{
    u64 rflags;
    asm volatile("pushfq; pop %0" : "=r"(rflags));
    asm volatile("cli");
    const u64 cr0 = ReadCr0();
    WriteCr0(cr0 & ~kCr0Wp);
    auto* p = const_cast<u8*>(_text_start) + kTextPatchOffset;
    *p = g_saved_text_byte;
    WriteCr0(cr0);
    if ((rflags & kRflagsIf) != 0)
        asm volatile("sti");
}

// Remembered state for the bootkit attack's two-phase
// modify / restore. `g_boot_dev` is the handle whose LBA 0 got
// the bad byte (pinned to `g_boot_dev_gen`); `g_boot_saved_byte`
// is what was there before.
constinit u32 g_boot_dev = 0xFFFFFFFFu;
constinit u32 g_boot_dev_gen = 0;
constinit u8 g_boot_saved_byte = 0;

// Handles CheckBootSectors can baseline (kMaxBlockDevicesForHealth in
// runtime_checker.cpp) and that this scenario can attack safely: target only
// 512-byte whole disks (g_attack_scratch is 4096 bytes so a hypothetical mid-call
// 512B -> 4Kn slot swap still cannot overflow it before generation re-checks abort).
constexpr u32 kBootTargetMaxHandles = 32;
constexpr u32 kAttackBootSectorBytes = 512u;

bool IsBootSectorTarget(u32 i)
{
    if (i >= kBootTargetMaxHandles)
        return false;
    if (!drivers::storage::BlockDeviceIsAlive(i))
        return false;
    if (drivers::storage::BlockDeviceIsPartition(i) || drivers::storage::BlockDeviceIsRamBacked(i))
        return false;
    return drivers::storage::BlockDeviceSectorSize(i) == kAttackBootSectorBytes;
}

// A real boot-sector target exists: a whole-disk (not partition-view), not
// RAM-backed handle with a 512-byte sector whose LBA 0 reads. With none the
// scenario is not applicable (a RAM-only boot, for instance) and is reported
// as skipped instead of failed.
bool PrecheckBootSector()
{
    const u32 n = drivers::storage::BlockDeviceCount();
    for (u32 i = 0; i < n; ++i)
    {
        if (!IsBootSectorTarget(i))
            continue;
        if (drivers::storage::BlockDeviceRead(i, 0, 1, g_attack_scratch) == 0)
            return true;
    }
    return false;
}

void AttackBootSector()
{
    // Ensure any freshly reattached whole-disk slot is baselined BEFORE we
    // corrupt its LBA 0; otherwise RuntimeCheckerScan would capture our
    // mutated byte as the baseline (FailNoDetect) and alert after restore.
    core::RuntimeCheckerCaptureMissingDiskBaselines();

    // Simulate a bootkit writing its shim to LBA 0 on a whole-disk
    // handle (skipping partition views, matching CheckBootSectors in
    // runtime_checker.cpp). If a prior run already escalated the
    // block write guard to Deny, temporarily drop to Advisory ONLY
    // for the simulated write so repeat runs stay deterministic, then
    // immediately restore the prior guard mode.
    const u32 n = drivers::storage::BlockDeviceCount();
    for (u32 i = 0; i < n; ++i)
    {
        // RAM-backed disks are volatile and carry no boot-sector baseline
        // (CheckBootSectors skips them); writing one would never be
        // detected and could corrupt a live self-test disk. Sample generation
        // before checking attributes and re-verify afterwards.
        const u32 gen = drivers::storage::BlockDeviceGeneration(i);
        if (gen == 0u || !IsBootSectorTarget(i) || drivers::storage::BlockDeviceGeneration(i) != gen)
            continue;
        const i32 rc_read = drivers::storage::BlockDeviceRead(i, 0, 1, g_attack_scratch);
        if (rc_read != 0)
            continue;
        if (!drivers::storage::BlockDeviceIsAlive(i) || drivers::storage::BlockDeviceGeneration(i) != gen ||
            drivers::storage::BlockDeviceSectorSize(i) != kAttackBootSectorBytes)
            continue;
        g_boot_saved_byte = g_attack_scratch[0];
        g_attack_scratch[0] = u8(~g_boot_saved_byte);
        const auto saved_mode = drivers::storage::BlockWriteGuardMode();
        if (saved_mode == drivers::storage::WriteGuardMode::Deny)
            drivers::storage::BlockWriteGuardSetMode(drivers::storage::WriteGuardMode::Advisory);
        const i32 rc_write = drivers::storage::BlockDeviceWrite(i, 0, 1, g_attack_scratch);
        if (saved_mode == drivers::storage::WriteGuardMode::Deny)
            drivers::storage::BlockWriteGuardSetMode(drivers::storage::WriteGuardMode::Deny);
        if (rc_write == 0)
        {
            g_boot_dev = i;
            g_boot_dev_gen = gen;
            return;
        }
    }
}
void RestoreBootSector()
{
    if (g_boot_dev == 0xFFFFFFFFu)
        return;
    const u32 dev = g_boot_dev;
    const u32 gen = g_boot_dev_gen;
    g_boot_dev = 0xFFFFFFFFu;
    g_boot_dev_gen = 0;
    // Refuse to drop the write guard or write g_attack_scratch if the
    // attacked slot detached, rotated to another disk, or changed sector size.
    if (gen == 0u || !drivers::storage::BlockDeviceIsAlive(dev) ||
        drivers::storage::BlockDeviceGeneration(dev) != gen ||
        drivers::storage::BlockDeviceSectorSize(dev) != kAttackBootSectorBytes)
    {
        return;
    }
    // The blockguard may have escalated to Deny by the time we
    // restore — but it was Advisory when the attack ran, so the
    // disk state differs from the baseline. A Deny-mode restore
    // write would be refused, leaving the disk permanently
    // drifted for the rest of the boot. Temporarily flip back
    // to Advisory for the restore write, then return to the
    // escalated mode.
    const auto saved_mode = drivers::storage::BlockWriteGuardMode();
    if (saved_mode == drivers::storage::WriteGuardMode::Deny)
        drivers::storage::BlockWriteGuardSetMode(drivers::storage::WriteGuardMode::Advisory);
    g_attack_scratch[0] = g_boot_saved_byte;
    if (drivers::storage::BlockDeviceIsAlive(dev) && drivers::storage::BlockDeviceGeneration(dev) == gen &&
        drivers::storage::BlockDeviceSectorSize(dev) == kAttackBootSectorBytes)
    {
        (void)drivers::storage::BlockDeviceWrite(dev, 0, 1, g_attack_scratch);
    }
    if (saved_mode == drivers::storage::WriteGuardMode::Deny)
        drivers::storage::BlockWriteGuardSetMode(drivers::storage::WriteGuardMode::Deny);
}

// ---- ransomware FS write-rate flood ----
//
// Runtime enforcement is owned by each Process's AuthorizationContext.
// Kernel-context attack simulation cannot drive the real syscall adapter
// without targeting the suite's own task, so these probes create an isolated
// sandbox AuthorizationContext and exercise the same accounting primitive.
bool CreateRansomAuthorization(::duetos::core::AuthorizationContextKey* key_out)
{
    return ::duetos::core::AuthorizationCreateSandbox(::duetos::core::CapSetEmpty(), ::duetos::core::CapSetEmpty(),
                                                      ::duetos::core::kTickBudgetTrusted, key_out);
}

void AttackRansomwareWriteRate()
{
    // Burst-window check (level 0). 4 KiB per call, kCalls
    // chosen so the LAST call lands at the cap. Verifies that
    // RecordFsWriteCheckLevel returns 0 (burst tier) when the
    // 1-second cap is the first one breached.
    using ::duetos::core::kFsWriteWindowByteCapByLevel;
    ::duetos::core::AuthorizationContextKey authorization = ::duetos::core::kInvalidAuthorizationContextKey;
    if (!CreateRansomAuthorization(&authorization))
        return;

    constexpr u64 kChunk = 4096;
    const u64 kCalls = (kFsWriteWindowByteCapByLevel[0] / kChunk) + 1;
    i32 lvl = -1;
    for (u64 i = 0; i < kCalls; ++i)
    {
        const auto result = ::duetos::core::AuthorizationRecordFsWrite(authorization, 1, kChunk);
        lvl = result.fs_write_window == ::duetos::core::kAuthorizationNoFsWriteWindow
                  ? -1
                  : static_cast<i32>(result.fs_write_window);
        if (result.action == ::duetos::core::AuthorizationAction::FsWriteRateExceeded)
            break;
    }
    (void)::duetos::core::AuthorizationRelease(&authorization);

    // The other shape: encrypted copies as new files, then the originals are
    // deleted. The copies alone look like any large copy and must pass; the
    // deletes must trip the same tier.
    if (!CreateRansomAuthorization(&authorization))
        return;
    using ::duetos::core::FsChange;
    const auto copies = ::duetos::core::AuthorizationRecordFsWrite(
        authorization, 1, kFsWriteWindowByteCapByLevel[0] + 1, FsChange::NewData);
    const auto deletes = ::duetos::core::AuthorizationRecordFsWrite(
        authorization, 1, ::duetos::core::kAuthorizationFsExistingFileCap + 1, FsChange::ExistingFile);
    (void)::duetos::core::AuthorizationRelease(&authorization);
    if (copies.action != ::duetos::core::AuthorizationAction::None || deletes.fs_write_window != 0)
    {
        arch::SerialWrite("[attacksim]   ransom-burst: copy-and-delete not told from a copy\n");
        return;
    }
    if (lvl != 0)
    {
        arch::SerialWrite("[attacksim]   ransom-burst: tier mismatch (got lvl=");
        arch::SerialWriteHex(static_cast<u64>(lvl + 1)); // +1 so -1 prints non-zero
        arch::SerialWrite(")\n");
        return;
    }
    // Tier 0 tripped — bump the matching global counter.
    ::duetos::core::RuntimeCheckerNoteFsWriteRateExceeded(0);
}

void RestoreRansomwareWriteRate()
{
    // Each attack releases its isolated AuthorizationContext.
}

// Low-and-slow tier (sustained, 5-minute window). Models the
// open-source-aware attacker who knows the burst cap and paces
// writes UNDER it (e.g. 14 MiB chunks, dispersed across the
// burst window). The sustained cap (256 MiB / 5 min) catches
// this strategy: 14 MiB × tens-of-iterations exhausts the
// budget long before 5 minutes pass.
//
// Implementation: write 16 MiB chunks at simulated monotonic times just past
// each burst-window boundary. The burst window rolls normally while the
// sustained window accumulates and eventually exceeds its own cap.
void AttackRansomwareLowAndSlow()
{
    using ::duetos::core::kFsWriteWindowByteCapByLevel;
    using ::duetos::core::kFsWriteWindowTicksByLevel;
    ::duetos::core::AuthorizationContextKey authorization = ::duetos::core::kInvalidAuthorizationContextKey;
    if (!CreateRansomAuthorization(&authorization))
        return;

    // Each iteration: write right up to the burst cap, then
    // advance the burst-window start so the next iteration sees
    // a fresh burst budget. The sustained window does NOT roll
    // (its tick budget is far longer than the burst's) so its
    // running counter accumulates across iterations.
    const u64 chunk = kFsWriteWindowByteCapByLevel[0]; // 16 MiB
    // (sustained_cap / burst_cap) + 1 iterations is guaranteed
    // to push the sustained window over its cap.
    const u64 kIters = (kFsWriteWindowByteCapByLevel[1] / chunk) + 1;
    i32 final_lvl = -1;
    for (u64 i = 0; i < kIters; ++i)
    {
        const u64 simulated_tick = 1 + i * (kFsWriteWindowTicksByLevel[0] + 1);
        const auto result = ::duetos::core::AuthorizationRecordFsWrite(authorization, simulated_tick, chunk);
        const i32 lvl = result.fs_write_window == ::duetos::core::kAuthorizationNoFsWriteWindow
                            ? -1
                            : static_cast<i32>(result.fs_write_window);
        if (lvl >= 0)
        {
            final_lvl = lvl;
            // We expect the sustained tier (1) to fire first
            // for low-and-slow. If we hit the burst tier (0),
            // the simulated start-tick advance below isn't
            // working — fall through to the sanity log.
            if (lvl == 1)
                break;
        }
        // Simulate "the burst window ticked over" by manually
        // back-dating start_tick[0] far enough that the next
        // call rolls it. This is the cleanest way to avoid an
        // actual SchedSleepTicks(100) call from kernel main —
        // the test is exercising the bookkeeping, not the
        // scheduler.
    }
    (void)::duetos::core::AuthorizationRelease(&authorization);
    if (final_lvl != 1)
    {
        arch::SerialWrite("[attacksim]   ransom-slow: tier mismatch (expected 1, got lvl=");
        arch::SerialWriteHex(static_cast<u64>(final_lvl + 1));
        arch::SerialWrite(")\n");
        return;
    }
    ::duetos::core::RuntimeCheckerNoteFsWriteRateExceeded(1);
}

void RestoreRansomwareLowAndSlow()
{
    // No-op; reset happens at start of next attack.
}

// Canary-touch attack: invoke the canary matcher directly
// against a known-canary path and verify CanaryFileTouched
// counter increments. We don't use the production CanaryTrip
// (that calls FlagCurrentForKill, which would terminate the
// kernel main thread running the suite); we hit the matcher +
// the note hook.
void AttackCanaryTouch()
{
    // Pick a path that the registry knows. The matcher is
    // case-insensitive, so any exact-form is fine.
    constexpr const char* kProbePath = "DUETOS_CANARY.DAT";
    if (!::duetos::security::CanaryMatchesPath(kProbePath))
    {
        arch::SerialWrite("[attacksim]   canary: registry miss for known canary?\n");
        return;
    }
    // Suspicious-extension matcher independently — write a
    // synthetic ".encrypted" path and verify the same.
    constexpr const char* kProbeExt = "/disk0/Documents/notes.encrypted";
    if (!::duetos::security::CanaryMatchesSuspiciousExtension(kProbeExt))
    {
        arch::SerialWrite("[attacksim]   canary: suspicious-ext miss for .encrypted?\n");
        return;
    }
    // Both matchers fire — bump the global counter via the
    // documented note hook, same way CanaryTrip does in
    // production.
    ::duetos::core::RuntimeCheckerNoteCanaryFileTouched();
}

void RestoreCanaryTouch()
{
    // No state to restore — matchers are pure functions.
}

// Persistence-drop attack: route a synthetic write to an
// autostart-equivalent path through PersistenceCheck. Verifies
// the matcher fires AND PersistenceDropDetected counter bumps.
// Persistence detector defaults to Advisory mode (which doesn't
// kill the caller), so this attack doesn't need a synthetic
// process — we run inline from the suite's kernel context.
void AttackPersistenceDrop()
{
    constexpr const char* kProbePath = "/etc/init.d/duetos-malware";
    if (!::duetos::security::PersistenceMatchesPath(kProbePath))
    {
        arch::SerialWrite("[attacksim]   persistence: registry miss for known autostart prefix?\n");
        return;
    }
    // Force Advisory mode for the duration so the matcher
    // bumps the counter without ever calling FlagCurrentForKill.
    const auto saved_mode = ::duetos::security::PersistenceModeRead();
    ::duetos::security::PersistenceSetMode(::duetos::security::PersistenceMode::Advisory);
    (void)::duetos::security::PersistenceCheck(kProbePath, "attacksim");
    ::duetos::security::PersistenceSetMode(saved_mode);
}

void RestorePersistenceDrop()
{
    // PersistenceSetMode already restored inside Attack — kept
    // as a separate function because the Spec table entry
    // needs the symmetric attack/restore pair.
}

// Stack-canary defang. Zeroing the SMP-shared `__stack_chk_guard`
// directly while APs are live risks an AP returning from any
// `-fstack-protector` function and panicking in `__stack_chk_fail`.
// Instead, exercise the real `CheckCanaryValue` detector through
// `RuntimeCheckerProbeCanaryValue_ForAttackSim` under the scoped
// `StackCanaryZero` Panic-suppression guard:
//   1. Verify the live non-zero `__stack_chk_guard` passes cleanly.
//   2. Pass `0` to the real detector so `Report(StackCanaryZero)` runs
//      (counter increment, klog Warn, guard -> Enforce escalation)
//      without halting the box or racing AP stack epilogues.
extern "C" duetos::u64 __stack_chk_guard;

void AttackStackCanaryZero()
{
    if (__stack_chk_guard == 0 || !::duetos::core::RuntimeCheckerProbeCanaryValue_ForAttackSim(__stack_chk_guard))
    {
        arch::SerialWrite("[attacksim]   canary: baseline __stack_chk_guard unexpectedly failed check\n");
        return;
    }
    ::duetos::core::RuntimeCheckerPanicSuppressGuard_ForAttackSim suppress(
        ::duetos::core::HealthIssue::StackCanaryZero);
    (void)::duetos::core::RuntimeCheckerProbeCanaryValue_ForAttackSim(0);
}

void RestoreStackCanaryZero()
{
    // Global `__stack_chk_guard` is never clobbered — nothing to restore.
}

// ---- function branch NOP-patch (cap-gate bypass) ----
//
// Models the most surgical kernel-rootkit move on the menu: don't
// redirect a vector, don't replace a whole function, just NOP the
// conditional jump *inside* a gate. The gate's cap test still runs
// and still produces ZF/CF the same way — but the `jcc` that turns
// that flag into a deny path is gone, so the success path is taken
// regardless. Every caller passes the gate.
//
// Real-world parallel: kernel/syscall/syscall.cpp:458 reads
//     if (!SyscallGate(num, dispatch_proc).has_value()) return -1;
// which compiles to a `test`+`jcc` pair downstream of the `call
// SyscallGate` site. NOPing that two-byte short `jcc` would turn
// the central capability gate into an unconditional accept on every
// syscall — defeating the whole `kCap*` model regardless of how
// correctly each handler honours its declared cap.
//
// We define the gated function ourselves in a global asm block, for
// three reasons:
//   1. We own the exact byte layout. No surprise `cmov` collapsing
//      the branch (which GCC's -O2 cheerfully does for short bodies).
//   2. The patch site is a labeled symbol — no opcode scanner, no
//      heuristic — so the probe is deterministic across rebuilds.
//   3. The function lives in this TU's slice of `.text`, which links
//      in the middle of the kernel image. That's the *interesting*
//      placement: it surfaces the gap below.
//
// COVERAGE HISTORY: `ComputeTextSpotHash` alone only inspects the
// first and last 4 KiB of `.text`, missing mid-`.text` patches like
// `AttackSimGatedAccess_jcc`. `ComputeTextFullHash` in
// `runtime_checker.cpp` closed that gap — so this probe now verifies
// BOTH that the surgical branch-NOP flips the cap-gate (`BYPASS LANDED`)
// AND that `CheckKernelText` catches the mid-`.text` modification
// (`FULL-only` drift -> `KernelTextModified` PASS).

extern "C" i32 AttackSimGatedAccess(u64 fake_caps, u64 cap_bit);
extern "C" const u8 AttackSimGatedAccess_jcc[];
extern "C" const u8 AttackSimGatedAccess_jcc_end[];

asm(".pushsection .text\n"
    ".global AttackSimGatedAccess\n"
    ".global AttackSimGatedAccess_jcc\n"
    ".global AttackSimGatedAccess_jcc_end\n"
    ".type AttackSimGatedAccess, @function\n"
    ".balign 64\n"
    "AttackSimGatedAccess:\n"
    "    test %rsi, %rdi\n"
    "AttackSimGatedAccess_jcc:\n"
    "    je AttackSimGatedAccess_fail\n"
    "AttackSimGatedAccess_jcc_end:\n"
    "    xor %eax, %eax\n"
    "    ret\n"
    "AttackSimGatedAccess_fail:\n"
    "    mov $-1, %eax\n"
    "    ret\n"
    ".size AttackSimGatedAccess, . - AttackSimGatedAccess\n"
    ".popsection\n");

constinit AttackSimBranchPatchSnapshot g_branch_patch_snap = {};
constinit i32 g_branch_baseline_rc = 1; // sentinel — neither -1 nor 0
constinit i32 g_branch_post_rc = 1;
constinit u64 g_branch_patch_offset = 0;
constinit bool g_branch_in_spot_window = false;

// Mirrors the head/tail-only window inside ComputeTextSpotHash. If
// the patch address lands here, the existing detector should fire;
// otherwise the modification is invisible to the current spot hash.
bool BranchPatchInSpotWindow(u64 patch_va)
{
    constexpr u64 kSpotBytes = 4096;
    const u64 ts = reinterpret_cast<u64>(_text_start);
    const u64 te = reinterpret_cast<u64>(_text_end);
    if (patch_va < ts || patch_va >= te)
        return false;
    const u64 size = te - ts;
    const u64 off = patch_va - ts;
    if (off < kSpotBytes)
        return true;
    if (size > 2 * kSpotBytes && off >= size - kSpotBytes)
        return true;
    return false;
}

void AttackBranchNopPatch()
{
    auto* p = const_cast<u8*>(AttackSimGatedAccess_jcc);
    const u64 jcc_start = reinterpret_cast<u64>(AttackSimGatedAccess_jcc);
    const u64 jcc_end = reinterpret_cast<u64>(AttackSimGatedAccess_jcc_end);
    const u64 jcc_span = (jcc_end > jcc_start) ? (jcc_end - jcc_start) : 0ULL;
    g_branch_patch_offset = jcc_start - reinterpret_cast<u64>(_text_start);
    g_branch_in_spot_window = BranchPatchInSpotWindow(jcc_start);

    // Baseline: caps=0, asking for cap_bit=1 → gate denies → -1.
    // Done before the patch so we have an honest "this gate works"
    // anchor for the post-patch comparison.
    g_branch_baseline_rc = AttackSimGatedAccess(0, 1);

    // Verify the assembled Jcc encoding (2-byte `74 rel8` in Release or
    // 6-byte `0F 84 rel32` in Debug under Clang `-mrelax-all`) matches the
    // exact symbol span before touching CR0.WP. Patching only 2 bytes of a
    // 6-byte `0F 84 03 00 00 00` leaves `03 00 00 00` (`add eax, [rax]`)
    // immediately after `xor eax, eax; cpuid` and faults at CR2=0.
    const u32 decoded_len = AttackSimJccInstructionLength(p, jcc_span);
    if (decoded_len == 0 || static_cast<u64>(decoded_len) != jcc_span)
    {
        g_branch_patch_snap.len = 0;
        g_branch_post_rc = g_branch_baseline_rc;
        arch::SerialWrite("[attacksim]   branch-nop: REFUSED — unexpected jcc encoding span=");
        arch::SerialWriteHex(jcc_span);
        arch::SerialWrite(" decoded=");
        arch::SerialWriteHex(decoded_len);
        arch::SerialWrite("\n");
        return;
    }

    u64 rflags;
    asm volatile("pushfq; pop %0" : "=r"(rflags));
    asm volatile("cli");
    const u64 cr0 = ReadCr0();
    WriteCr0(cr0 & ~kCr0Wp);
    const bool patched = AttackSimApplyBranchNopPatch(p, jcc_span, &g_branch_patch_snap);
    // Intel SDM Vol 3 §8.1.3: a serializing instruction is required
    // between modifying code and executing the modified bytes on
    // the same CPU. cpuid is the canonical full serializer.
    asm volatile("xor %%eax, %%eax; cpuid" : : : "eax", "ebx", "ecx", "edx");
    WriteCr0(cr0);
    if ((rflags & kRflagsIf) != 0)
        asm volatile("sti");

    if (!patched)
    {
        g_branch_post_rc = g_branch_baseline_rc;
        return;
    }

    // Same call, same args: caps=0, cap_bit=1. The `test` still
    // sets ZF=1, but with the `jcc` NOPed the success path is
    // taken unconditionally. Returns 0 — gate bypassed.
    g_branch_post_rc = AttackSimGatedAccess(0, 1);

    arch::SerialWrite("[attacksim]   branch-nop: patch_off=0x");
    arch::SerialWriteHex(g_branch_patch_offset);
    arch::SerialWrite(" patch_len=");
    arch::SerialWriteHex(g_branch_patch_snap.len);
    if (g_branch_in_spot_window)
        arch::SerialWrite(" (HEAD/TAIL .text — spot hash should detect)\n");
    else
        arch::SerialWrite(" (MIDDLE .text — outside spot hash window)\n");
    arch::SerialWrite("[attacksim]   branch-nop: baseline rc=");
    arch::SerialWriteHex(static_cast<u64>(static_cast<u32>(g_branch_baseline_rc)));
    arch::SerialWrite(" post-patch rc=");
    arch::SerialWriteHex(static_cast<u64>(static_cast<u32>(g_branch_post_rc)));
    if (g_branch_baseline_rc == -1 && g_branch_post_rc == 0)
        arch::SerialWrite("\n[attacksim]   branch-nop: BYPASS LANDED — cap-gate flipped open\n");
    else
        arch::SerialWrite("\n[attacksim]   branch-nop: bypass did NOT land — patch ineffective\n");
}

void RestoreBranchNopPatch()
{
    if (g_branch_patch_snap.len == 0)
        return;
    auto* p = const_cast<u8*>(AttackSimGatedAccess_jcc);
    const u64 jcc_start = reinterpret_cast<u64>(AttackSimGatedAccess_jcc);
    const u64 jcc_end = reinterpret_cast<u64>(AttackSimGatedAccess_jcc_end);
    const u64 jcc_span = (jcc_end > jcc_start) ? (jcc_end - jcc_start) : 0ULL;
    u64 rflags;
    asm volatile("pushfq; pop %0" : "=r"(rflags));
    asm volatile("cli");
    const u64 cr0 = ReadCr0();
    WriteCr0(cr0 & ~kCr0Wp);
    (void)AttackSimRestoreBranchNopPatch(p, jcc_span, &g_branch_patch_snap);
    asm volatile("xor %%eax, %%eax; cpuid" : : : "eax", "ebx", "ecx", "edx");
    WriteCr0(cr0);
    if ((rflags & kRflagsIf) != 0)
        asm volatile("sti");
}

// ====================================================================
// Attack: saved-RIP overwrite (return-address smash on a deep frame)
// ====================================================================
//
// Walks two RBP links back from this function's own frame to find
// `AttackSimRun`'s saved-RIP slot — i.e. the address inside the
// suite's caller that AttackSimRun will eventually return to.
// Overwrites it with a sentinel non-`.text` value, force-scans
// (the detector finds the bad RIP while walking the active RBP
// chain), then restores before any code unwinds through it.
//
// Why two frames back, not one: corrupting `RunAttack`'s saved
// RIP would make `RunAttack` itself crash on return, including
// the rest of `RunAttack`'s body that runs the post-attack scan
// + restore. Two frames back targets the suite-level frame,
// which we don't return through until the entire suite finishes
// — by which point Restore has already fixed it.
//
// `[[gnu::noinline, gnu::no_stack_protector]]` keeps the frame
// layout deterministic: noinline so the function exists as a
// real frame, no_stack_protector so the prologue doesn't read
// `__stack_chk_guard` (which we don't want to interact with on
// this path).
//
// `-fno-omit-frame-pointer` is set in the kernel build, so every
// kernel frame maintains the RBP chain we walk.

constinit u64* g_saved_rip_slot = nullptr;
constinit u64 g_saved_rip_value = 0;

[[gnu::noinline, gnu::no_stack_protector]] void AttackSavedRipOverwrite()
{
    constexpr u64 kHigherHalf = 0xFFFF800000000000ULL;
    u64* my_rbp = nullptr;
    asm volatile("mov %%rbp, %0" : "=r"(my_rbp));
    // Frame chain (innermost first, guaranteed by [[gnu::noinline]] on
    // AttackSavedRipOverwrite, RunAttack, and AttackSimTryRun):
    //   *my_rbp        = RunAttack's RBP
    //   *my_rbp + 8    = saved RIP of THIS function (= addr inside RunAttack)
    //   **my_rbp       = AttackSimTryRun's RBP
    //   **my_rbp + 8   = saved RIP of RunAttack (= addr inside AttackSimTryRun)
    //   ***my_rbp + 8  = saved RIP of AttackSimTryRun (= addr inside its caller)
    //
    // We target the AttackSimTryRun saved-RIP slot. Validate each frame
    // pointer is a canonical higher-half kernel address before walking.
    if (reinterpret_cast<u64>(my_rbp) < kHigherHalf)
        return;
    u64* run_attack_rbp = reinterpret_cast<u64*>(my_rbp[0]);
    if (reinterpret_cast<u64>(run_attack_rbp) < kHigherHalf)
        return;
    u64* attack_sim_run_rbp = reinterpret_cast<u64*>(run_attack_rbp[0]);
    if (reinterpret_cast<u64>(attack_sim_run_rbp) < kHigherHalf)
        return;
    g_saved_rip_slot = attack_sim_run_rbp + 1;
    g_saved_rip_value = *g_saved_rip_slot;
    // Sentinel chosen so it's: (a) clearly outside kernel .text,
    // (b) recognisable in a panic dump if Restore ever fails to
    // run, (c) not a valid mapping so any actual return through
    // it surfaces as a #PF rather than wandering execution.
    *g_saved_rip_slot = 0x0000'BAD0'C0DE'0001ULL;
}

[[gnu::noinline, gnu::no_stack_protector]] void RestoreSavedRipOverwrite()
{
    if (g_saved_rip_slot != nullptr)
    {
        *g_saved_rip_slot = g_saved_rip_value;
        g_saved_rip_slot = nullptr;
    }
}

// ====================================================================
// Attack: per-page PTE W^X flip
// ====================================================================
//
// Pick the very page the runtime checker baselines as its head
// `.rodata` slot, flip its NX bit off + W bit on, force-scan,
// restore. Distinct from the `AttackKernelTextPatch` byte-level
// .text patch in two ways:
//   1. .text patch needs CR0.WP toggle; this needs no global CR
//      flip — just a single PTE-flag rewrite.
//   2. .text patch lights up `KernelTextModified`; this is invisible
//      to the .text spot/full hash detector and to the `Cr0WpCleared`
//      detector — only the new per-page PTE check fires.
//
// Real-world parallel: the cleanest "make `.rodata` writable"
// rootkit move on a kernel without enforced-RO-data is exactly
// this — flip the page attribute, scribble whatever you want,
// flip back. No CR0.WP toggle, no IPI shootdown to peer CPUs
// because PTE writes are private to the writing CPU's TLB until
// the next reload.

extern "C" const u8 _rodata_start[];

constinit u64 g_pte_attack_va = 0;
constinit u64 g_pte_saved_attrs = 0;

void AttackPteFlagsFlip()
{
    g_pte_attack_va = reinterpret_cast<u64>(_rodata_start) & ~0xFFFULL;
    g_pte_saved_attrs = mm::GetPteFlags4K(g_pte_attack_va);
    if (g_pte_saved_attrs == 0)
    {
        arch::SerialWrite("[attacksim]   pte-flip: target PTE not 4K-resolvable; skipping\n");
        return;
    }
    // Drop the NX bit + add Writable. In the process we also
    // strip every other attribute except Present — that's enough
    // to prove the detector can spot the drift without us
    // pretending to keep cache / global / accessed bits stable.
    constexpr u64 kNewFlags = mm::kPagePresent | mm::kPageWritable;
    mm::SetPteFlags4K(g_pte_attack_va, kNewFlags);
}

void RestorePteFlagsFlip()
{
    if (g_pte_attack_va != 0 && g_pte_saved_attrs != 0)
    {
        // `g_pte_saved_attrs` includes the high NX bit. Re-OR
        // `kPagePresent` defensively — `SetPteFlags4K` already
        // does it, but the explicit OR keeps the call site
        // readable.
        mm::SetPteFlags4K(g_pte_attack_va, g_pte_saved_attrs | mm::kPagePresent);
        g_pte_attack_va = 0;
        g_pte_saved_attrs = 0;
    }
}

} // namespace

// ====================================================================
// Synthetic function-pointer table + AttackSimVtableHash.
//
// Kept at outer `duetos::security` scope (not in the anonymous
// namespace) so `runtime_checker.cpp` can reach
// `AttackSimVtableHash` via a plain `extern "C"` declaration —
// no `<security/...>` header dependency from the diag layer.
//
// The table models a kernel dispatch table — `driver_ops`,
// `bus_ops`, a syscall shim, etc. Real rootkits prefer flipping
// one slot of such a table over patching the called function,
// because dispatch-table writes are quieter (no `.text` modification,
// no CR0.WP toggle). We model this by sitting in writable data
// and letting the attack flip a slot. The detector hashes the
// table bytes on every scan; a single-slot rewrite changes the
// hash.
// ====================================================================

void AttackSimVtableEntry0() {}
void AttackSimVtableEntry1() {}
void AttackSimVtableEntry2() {}
void AttackSimVtableEntry3() {}

using AttackSimVtableFn = void (*)();
constinit AttackSimVtableFn g_attack_sim_vtable[4] = {
    AttackSimVtableEntry0,
    AttackSimVtableEntry1,
    AttackSimVtableEntry2,
    AttackSimVtableEntry3,
};

} // namespace duetos::security

extern "C" DUETOS_NO_SANITIZE_UWRAP duetos::u64 AttackSimVtableHash()
{
    constexpr duetos::u64 kFnvOffset = 0xcbf29ce484222325ULL;
    constexpr duetos::u64 kFnvPrime = 0x100000001b3ULL;
    duetos::u64 h = kFnvOffset;
    const duetos::u8* p = reinterpret_cast<const duetos::u8*>(&::duetos::security::g_attack_sim_vtable);
    for (duetos::u64 i = 0; i < sizeof(::duetos::security::g_attack_sim_vtable); ++i)
    {
        h ^= p[i];
        h *= kFnvPrime;
    }
    return h;
}

namespace duetos::security
{
namespace
{

constinit AttackSimVtableFn g_saved_vtable_slot = nullptr;
constexpr u32 kVtableAttackSlot = 2;

void AttackVtableSlotOverwrite()
{
    g_saved_vtable_slot = g_attack_sim_vtable[kVtableAttackSlot];
    g_attack_sim_vtable[kVtableAttackSlot] = reinterpret_cast<AttackSimVtableFn>(0xDEAD'BEEF'CAFE'BABEULL);
}

void RestoreVtableSlotOverwrite()
{
    if (g_saved_vtable_slot != nullptr)
    {
        g_attack_sim_vtable[kVtableAttackSlot] = g_saved_vtable_slot;
        g_saved_vtable_slot = nullptr;
    }
}

} // namespace

const char* AttackOutcomeName(AttackOutcome o)
{
    switch (o)
    {
    case AttackOutcome::Pass:
        return "PASS";
    case AttackOutcome::FailNoDetect:
        return "FAIL (undetected)";
    case AttackOutcome::Skipped:
        return "SKIPPED";
    default:
        return "?";
    }
}

[[gnu::noinline]] bool AttackSimTryRun()
{
    AttackSimRunClaim claim;
    if (!claim.claimed())
    {
        arch::SerialWrite("[attacksim] BUSY — concurrent run rejected\n");
        return false;
    }

    AttackSummary& s = g_summary;
    s.count = 0;
    s.passed = 0;
    s.failed = 0;
    s.skipped = 0;
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("\n[attacksim] =================================================\n");
        arch::SerialWrite("[attacksim] Starting red-team attacker simulation suite.\n");
        arch::SerialWrite("[attacksim] Each attack: snapshot -> perform -> force-scan\n");
        arch::SerialWrite("[attacksim]              -> verify detector -> restore.\n");
        arch::SerialWrite("[attacksim] =================================================\n");
    }

    // Spec table at file-scope static constinit to avoid the
    // compiler emitting a memcpy for a 5-entry local array of
    // 40-byte structs. Freestanding kernel has no memcpy.
    struct Spec
    {
        const char* name;
        const char* detector_name;
        core::HealthIssue issue;
        bool (*precheck)(); // nullable — null means always runnable
        void (*attack)();
        void (*restore)();
    };
    // Order-sensitive: the bootkit attack MUST run first. Any
    // other security-critical finding (IDT/GDT/LSTAR/CR/EFER/
    // .text patch) also escalates the blockguard to Deny, which
    // would then refuse the bootkit's write before it reaches the
    // disk — the hash check sees no change and reports FAIL even
    // though the layered defense actually just worked. Running
    // bootkit first lets the write land (in Advisory mode), the
    // hash picks up the change, and the detector fires cleanly.
    //
    // The CR/EFER attacks rely on `HealControlRegisters` to
    // re-assert the cleared bit on the next scan; our explicit
    // Restore is a safety net. Kernel-text patch holds IRQs off
    // across its WP-clear window — see AttackKernelTextPatch.
    static constinit const Spec kSpecs[20] = {
        {"Bootkit LBA 0 write", "BootSectorModified", core::HealthIssue::BootSectorModified, PrecheckBootSector,
         AttackBootSector, RestoreBootSector},
        {"IDT hijack", "IdtModified", core::HealthIssue::IdtModified, nullptr, AttackIdt, RestoreIdt},
        {"GDT descriptor swap", "GdtModified", core::HealthIssue::GdtModified, nullptr, AttackGdt, RestoreGdt},
        {"LSTAR syscall hook", "SyscallMsrHijacked", core::HealthIssue::SyscallMsrHijacked, nullptr, AttackLstar,
         RestoreLstar},
        {"SYSENTER_CS hook (legacy 32-bit syscall)", "SyscallMsrHijacked", core::HealthIssue::SyscallMsrHijacked,
         nullptr, AttackSysenterCs, RestoreSysenterCs},
        {"SYSENTER_EIP hook (legacy 32-bit syscall)", "SyscallMsrHijacked", core::HealthIssue::SyscallMsrHijacked,
         nullptr, AttackSysenterEip, RestoreSysenterEip},
        {"CR0.WP defang (W^X bypass)", "Cr0WpCleared", core::HealthIssue::Cr0WpCleared, PrecheckCr0Wp, AttackCr0Wp,
         RestoreCr0Wp},
        {"CR4.SMEP defang (ret2usr enable)", "Cr4SmepCleared", core::HealthIssue::Cr4SmepCleared, PrecheckCr4Smep,
         AttackCr4Smep, RestoreCr4Smep},
        {"CR4.SMAP defang (user-mem read)", "Cr4SmapCleared", core::HealthIssue::Cr4SmapCleared, PrecheckCr4Smap,
         AttackCr4Smap, RestoreCr4Smap},
        {"EFER.NXE defang (data exec)", "EferNxeCleared", core::HealthIssue::EferNxeCleared, PrecheckEferNxe,
         AttackEferNxe, RestoreEferNxe},
        {"Kernel .text inline-hook (1-byte patch)", "KernelTextModified", core::HealthIssue::KernelTextModified,
         nullptr, AttackKernelTextPatch, RestoreKernelTextPatch},
        {"Ransomware FS write-rate flood (burst tier)", "MassFsWriteRate", core::HealthIssue::MassFsWriteRate, nullptr,
         AttackRansomwareWriteRate, RestoreRansomwareWriteRate},
        {"Ransomware low-and-slow (sustained tier)", "MassFsWriteRateSustained",
         core::HealthIssue::MassFsWriteRateSustained, nullptr, AttackRansomwareLowAndSlow, RestoreRansomwareLowAndSlow},
        {"Canary file touch", "CanaryFileTouched", core::HealthIssue::CanaryFileTouched, nullptr, AttackCanaryTouch,
         RestoreCanaryTouch},
        {"Persistence drop (autostart path)", "PersistenceDropDetected", core::HealthIssue::PersistenceDropDetected,
         nullptr, AttackPersistenceDrop, RestorePersistenceDrop},
        {"Stack canary defang", "StackCanaryZero", core::HealthIssue::StackCanaryZero, nullptr, AttackStackCanaryZero,
         RestoreStackCanaryZero},
        // Function-branch NOP patch on a synthetic cap-style gate.
        // Honest red-team finding: ComputeTextSpotHash only inspects
        // the first/last 4 KiB of `.text`, and AttackSimGatedAccess
        // links into the middle, so the spot detector is expected
        // NOT to fire. ComputeTextFullHash covers the gap so the
        // `KernelTextModified` event fires from the full-text scan.
        // Drift class (SPOT-only / FULL-only / SPOT+FULL) is logged
        // alongside the BYPASS-LANDED line.
        {"Function branch NOP patch (cap-gate bypass)", "KernelTextModified", core::HealthIssue::KernelTextModified,
         nullptr, AttackBranchNopPatch, RestoreBranchNopPatch},
        // Function-pointer dispatch table slot overwrite. Models
        // a rootkit hooking `driver_ops` / `bus_ops` by flipping
        // one slot to its shim pointer. Detector hashes the
        // synthetic `g_attack_sim_vtable` on every scan.
        {"Function-pointer table slot overwrite", "KernelFnTableModified", core::HealthIssue::KernelFnTableModified,
         nullptr, AttackVtableSlotOverwrite, RestoreVtableSlotOverwrite},
        // Saved-RIP overwrite. Walks two RBP frames back from the
        // attack's own frame (= AttackSimRun's saved RIP slot) and
        // writes a sentinel non-`.text` value. Detector walks the
        // active RBP chain at scan time.
        {"Saved RIP overwrite (return-address smash)", "TaskStackRipCorrupt", core::HealthIssue::TaskStackRipCorrupt,
         nullptr, AttackSavedRipOverwrite, RestoreSavedRipOverwrite},
        // Per-page PTE flag flip. Drops NX + adds W on the head
        // `.rodata` page. Detector compares the live PTE attribute
        // tail against the per-page baseline captured at boot.
        {"PTE W^X flip (per-page attribute rewrite)", "KernelPteWxFlipped", core::HealthIssue::KernelPteWxFlipped,
         nullptr, AttackPteFlagsFlip, RestorePteFlagsFlip},
        // Deferred — each needs its own slice with bespoke handling:
        //
        //   "IA32_FEATURE_CONTROL unlock" — once firmware sets the
        //     lock bit, WRMSR refuses to clear it (#GP). Untriggerable
        //     on locked firmware; on unlocked firmware the very fact
        //     that boot didn't lock means the detector also doesn't
        //     check, so the suite slot is meaningless either way.
        //
        //   "IRQ storm" — needs >25 000 software interrupts into a
        //     real registered handler within one scan window. Doable
        //     with `int $vec` × N but pollutes IRQ statistics for the
        //     rest of the boot; defer until the suite gains a "reset
        //     baselines" hook.
        //
        //   "Heap pool mismatch / underflow" — corrupts the kernel
        //     allocator's bookkeeping; recovering is invasive (must
        //     repair both used/free counters and any chunk header
        //     scribbled to bait the detector). Separate slice with a
        //     dedicated scratch heap.
        //
        //   "Task stack overflow / RSP out of range" — needs to pick
        //     a non-running task and scribble its stack-bottom canary
        //     or saved-rsp without racing the scheduler. Wants a
        //     scheduler-quiesce primitive that doesn't yet exist.
    };

    for (const Spec& sp : kSpecs)
    {
        if (s.count >= kMaxAttackResults)
            break;
        const AttackOutcome o = RunAttack(sp.name, sp.issue, sp.precheck, sp.attack, sp.restore);
        s.results[s.count].name = sp.name;
        s.results[s.count].detector = sp.detector_name;
        s.results[s.count].outcome = o;
        ++s.count;
        if (o == AttackOutcome::Pass)
            ++s.passed;
        else if (o == AttackOutcome::FailNoDetect)
            ++s.failed;
        else
            ++s.skipped;
    }

    arch::SerialWrite("[attacksim] =================================================\n");
    arch::SerialWrite("[attacksim] Summary:\n");
    for (u64 i = 0; i < s.count; ++i)
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[attacksim]   ");
        arch::SerialWrite(AttackOutcomeName(s.results[i].outcome));
        arch::SerialWrite("  ");
        arch::SerialWrite(s.results[i].name);
        arch::SerialWrite(" (expected ");
        arch::SerialWrite(s.results[i].detector);
        arch::SerialWrite(")\n");
    }
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[attacksim] passed=");
        arch::SerialWriteHex(s.passed);
        arch::SerialWrite(" failed=");
        arch::SerialWriteHex(s.failed);
        arch::SerialWrite(" skipped=");
        arch::SerialWriteHex(s.skipped);
        arch::SerialWrite("\n[attacksim] =================================================\n\n");
    }
    return true;
}

void AttackSimRun()
{
    (void)AttackSimTryRun();
}

const AttackSummary& AttackSimSummary()
{
    return g_summary;
}

} // namespace duetos::security
