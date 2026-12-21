/*
 * DuetOS — Intel CET probe, v0 (plan E1).
 *
 * Reads CPUID(7,0) for the SS / IBT support bits and stashes
 * them in a global. `CetEnable` exists but has no caller yet (see
 * cet.h NOT IN SCOPE); it gates the `IA32_S_CET` writes on that
 * probe, on the build flag, and on `CetAuditKernelEntryLandingPads`.
 */

#include "arch/x86_64/cet.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/kpti.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "util/string.h"

// Ring-0 entry stubs (assembly). Declared exactly as their other C++
// users declare them (idt.cpp, lapic.cpp, smp.cpp, asm_entry_table.cpp).
extern "C"
{
    extern duetos::u64 isr_stub_table[256]; // arch/x86_64/exceptions.S
    void isr_spurious();                    // arch/x86_64/exceptions.S
    void linux_syscall_entry();             // subsystems/linux/syscall_entry.S
    void cstar_compat_syscall_entry();      // arch/x86_64/cstar_entry.S
    void nt_syscall_entry();                // subsystems/win32/nt_syscall_entry.S
} // extern "C"

namespace duetos::arch
{

namespace
{

CetStatus g_cet = {};
bool g_done = false;

struct Cpuid
{
    u32 eax, ebx, ecx, edx;
};

Cpuid DoCpuid(u32 leaf, u32 subleaf = 0)
{
    Cpuid r;
    asm volatile("cpuid" : "=a"(r.eax), "=b"(r.ebx), "=c"(r.ecx), "=d"(r.edx) : "a"(leaf), "c"(subleaf));
    return r;
}

} // namespace

void CetProbe()
{
    if (__atomic_load_n(&g_done, __ATOMIC_ACQUIRE))
    {
        return;
    }

    CetStatus probed{};

    // Highest standard CPUID leaf must include 7 to read the
    // CET bits. Older silicon (~Skylake-X and below) doesn't
    // expose them at all; the probe leaves both `supported`
    // booleans false in that case.
    Cpuid r0 = DoCpuid(0, 0);
    if (r0.eax < 7)
    {
        g_cet = probed;
        __atomic_store_n(&g_done, true, __ATOMIC_RELEASE);
        SerialWrite("[cpu] cet: no leaf 7; CET not detectable on this CPU\n");
        return;
    }

    // Leaf 7, sub-leaf 0:
    //   ECX[7]  = CET-SS
    //   EDX[20] = CET-IBT
    Cpuid r7 = DoCpuid(7, 0);
    probed.ss_supported = (r7.ecx & (1U << 7)) != 0;
    probed.ibt_supported = (r7.edx & (1U << 20)) != 0;

    // CR4.CET live state (bit 23). Firmware / hypervisor MAY
    // enable CR4.CET before the kernel starts; we surface that
    // here so the boot log reflects actual hardware posture.
    probed.cr4_cet_set = (ReadCr4() & kCetCr4CetBit) != 0;

    // IA32_S_CET MSR value. Read only when CPUID advertises at least
    // one CET capability AND CR4.CET is already set.
    constexpr u32 kIa32SCet = 0x6A2;
    if (probed.cr4_cet_set && (probed.ss_supported || probed.ibt_supported))
    {
        probed.s_cet_value = ReadMsr(kIa32SCet);
        probed.ss_enabled = (probed.s_cet_value & kCetMsrShStkEnBit) != 0;
        probed.ibt_enabled = (probed.s_cet_value & kCetMsrEndbrEnBit) != 0;
    }

    g_cet = probed;
    __atomic_store_n(&g_done, true, __ATOMIC_RELEASE);

    SerialWrite("[cpu] cet: ss=");
    SerialWrite(probed.ss_supported ? "supported" : "absent");
    SerialWrite(" ibt=");
    SerialWrite(probed.ibt_supported ? "supported" : "absent");
    SerialWrite(" cr4=");
    SerialWrite(probed.cr4_cet_set ? "on" : "off");
    SerialWrite("\n");
}

const CetStatus& CetGet()
{
    (void)__atomic_load_n(&g_done, __ATOMIC_ACQUIRE);
    return g_cet;
}

namespace
{

const u8* CodeBytes(void (*fn)())
{
    return reinterpret_cast<const u8*>(fn);
}

void NoteLandingPad(CetLandingPadReport& report, const u8* code, const char* name, u32 vector)
{
    ++report.checked;
    if (CetIsEndbr64(code))
    {
        return;
    }
    if (report.missing == 0)
    {
        report.first_missing = name;
        report.first_missing_vector = vector;
    }
    ++report.missing;
}

} // namespace

CetLandingPadReport CetAuditKernelEntryLandingPads()
{
    CetLandingPadReport report{};
    report.first_missing_vector = kCetNotAnIdtVector;
    for (u32 vector = 0; vector < 256; ++vector)
    {
        NoteLandingPad(report, reinterpret_cast<const u8*>(isr_stub_table[vector]), "isr_stub_table", vector);
    }
    NoteLandingPad(report, CodeBytes(&isr_spurious), "isr_spurious", kCetNotAnIdtVector);
    NoteLandingPad(report, CodeBytes(&linux_syscall_entry), "linux_syscall_entry", kCetNotAnIdtVector);
    NoteLandingPad(report, CodeBytes(&cstar_compat_syscall_entry), "cstar_compat_syscall_entry", kCetNotAnIdtVector);
    NoteLandingPad(report, CodeBytes(&nt_syscall_entry), "nt_syscall_entry", kCetNotAnIdtVector);
    return report;
}

namespace
{

// Use the kernel-wide ReadCr4/ReadCr0 from arch/cpu.h — local copies
// here would shadow the namespace versions. WriteCr4 isn't in cpu.h yet
// so we keep it local with an explicit memory clobber.
using ::duetos::arch::ReadCr0;
using ::duetos::arch::ReadCr4;

void WriteCr4(u64 v)
{
    asm volatile("mov %0, %%cr4" : : "r"(v) : "memory");
}

// Why IBT stays off on a CPU that has it. Two causes: the C++ build has
// no ENDBR64 (no -fcf-protection=branch), or the build has it and
// CetAuditKernelEntryLandingPads found an asm ring-0 entry without one
// (CetEnable already logged the first such entry).
void WriteIbtSkipReason(bool build_has_endbr)
{
    if (build_has_endbr)
    {
        SerialWrite("[cpu] cet: skipping IBT enable - ring-0 entry landing-pad audit failed\n");
    }
    else
    {
        SerialWrite("[cpu] cet: skipping IBT enable - kernel not built with "
                    "-fcf-protection=branch (DUETOS_KERNEL_HAS_ENDBR undef)\n");
    }
}

} // namespace

void CetEnable(u64 kernel_ssp_top)
{
    if (!__atomic_load_n(&g_done, __ATOMIC_ACQUIRE))
    {
        CetProbe();
    }

    CetStatus probed = g_cet;
    // KPTI and supervisor shadow stacks are mutually exclusive (the PL0 SSP
    // and interrupt-SSP pages are not in the KPTI entry set). KptiInitBsp
    // stays off when SS is already enabled; this is the other order: KPTI
    // already live, so SS is refused. Together the exclusion holds whichever
    // of CetEnable / PerCpuInitBsp runs first.
    // GAP: no CET-SS under KPTI - revisit when kernel CET-SS ships.
    if (probed.ss_supported && KptiActive())
    {
        SerialWrite("[cpu] cet: supervisor shadow stacks refused - KPTI is active\n");
        probed.ss_supported = false;
    }
#if defined(DUETOS_KERNEL_HAS_ENDBR)
    constexpr bool kBuildHasEndbr = true;
#else
    constexpr bool kBuildHasEndbr = false;
#endif
    // The compiler flag covers C++ only. Every ring-0 entry the CPU reaches
    // by a far transfer (IDT stubs, LSTAR, the NT gate) is hand-written asm,
    // so IBT also needs each of those to open with ENDBR64. Fail closed.
    bool kernel_has_endbr = kBuildHasEndbr;
    if (kBuildHasEndbr && probed.ibt_supported)
    {
        const CetLandingPadReport pads = CetAuditKernelEntryLandingPads();
        if (pads.missing != 0)
        {
            SerialWrite("[cpu] cet: IBT refused - ring-0 entry without ENDBR64: ");
            SerialWrite(pads.first_missing);
            SerialWrite("\n");
            kernel_has_endbr = false;
        }
    }

    const CetEnablePlan plan = CetComputeEnablePlan(probed, kernel_ssp_top, ReadCr0(), kernel_has_endbr);
    if (!plan.should_enable)
    {
        if (plan.reason == CetPlanReason::kCr0WpDisabled)
        {
            SerialWrite("[cpu] cet: skipping enable — CR0.WP must be set before CR4.CET\n");
        }
        else if (plan.reason == CetPlanReason::kNothingToEnable)
        {
            if (probed.ibt_supported && !kernel_has_endbr)
            {
                WriteIbtSkipReason(kBuildHasEndbr);
            }
            if (probed.ss_supported && !CetIsValidKernelSsp(kernel_ssp_top))
            {
                SerialWrite("[cpu] cet: deferring SS enable — valid aligned higher-half kernel SSP required\n");
            }
        }
        return;
    }

    if (probed.ibt_supported && !kernel_has_endbr)
    {
        WriteIbtSkipReason(kBuildHasEndbr);
    }

    // Program IA32_PL0_SSP before IA32_S_CET, and write CET MSRs while
    // CR4.CET is still 0 so CetEnableMsrs's `ret` cannot fire #CP against
    // an unprimed SSP. (Live kernel CET-SS rollout also requires seeding an
    // active shadow-stack token before returning with SH_STK_EN + CR4.CET.)
    if (plan.set_pl0_ssp)
    {
        CetSetPl0Ssp(kernel_ssp_top);
    }
    CetEnableMsrs(plan.s_cet, plan.u_cet);
    WriteCr4(ReadCr4() | kCetCr4CetBit);

    g_cet.cr4_cet_set = true;
    g_cet.s_cet_value = plan.s_cet;
    g_cet.ss_enabled = plan.enable_ss;
    g_cet.ibt_enabled = plan.enable_ibt;
    __atomic_thread_fence(__ATOMIC_RELEASE);

    SerialWrite("[cpu] cet: enabled (ss=");
    SerialWrite(g_cet.ss_enabled ? "y" : "n");
    SerialWrite(" ibt=");
    SerialWrite(g_cet.ibt_enabled ? "y" : "n");
    SerialWrite(")\n");
}

void CetSelfTest()
{
    // 1. Supervisor token construction: higher-half 8-byte-aligned SSP produces
    //    self-referential unbusy token (bit 0 = 0, bits 2:1 = 0); lower-half and
    //    unaligned inputs fail closed to 0.
    constexpr u64 kHigherHalfBase = 0xFFFF800001000000ULL;
    constexpr u64 kValidTop = kHigherHalfBase + 4096ULL - 8ULL;
    const u64 tok = CetBuildSupervisorToken(kValidTop);
    KASSERT(tok == kValidTop && (tok & 0x7ULL) == 0ULL, "arch/cet", "valid supervisor token mismatch");
    KASSERT(CetIsValidSupervisorToken(tok, kValidTop, false), "arch/cet", "unbusy supervisor token rejected");
    KASSERT(CetIsValidSupervisorToken(tok | kCetSupervisorTokenBusyBit, kValidTop, true), "arch/cet",
            "busy supervisor token rejected");
    KASSERT(CetBuildSupervisorToken(0x00007FFFFFFFEFF8ULL) == 0ULL, "arch/cet", "lower-half SSP accepted");
    KASSERT(CetBuildSupervisorToken(kHigherHalfBase + 4ULL) == 0ULL, "arch/cet", "unaligned SSP accepted");

    // 2. Stack priming: zeroes body slots and writes self-referential top token.
    alignas(16) static u64 fake_ssp_stack[64];
    for (u64 i = 0; i < 64u; ++i)
        fake_ssp_stack[i] = 0xAAAAAAAAAAAAAAAAULL;

    const u64 seeded_top = CetSeedSupervisorTokenStack(fake_ssp_stack, sizeof(fake_ssp_stack));
    // Kernel static BSS lives in the higher half so 2-arg seeding succeeds directly.
    const u64 expected_top =
        static_cast<u64>(reinterpret_cast<uptr>(fake_ssp_stack)) + sizeof(fake_ssp_stack) - sizeof(u64);
    KASSERT(seeded_top == expected_top, "arch/cet", "seeded supervisor token top mismatch");
    KASSERT(fake_ssp_stack[0] == 0ULL && fake_ssp_stack[62] == 0ULL, "arch/cet", "shadow stack body not zeroed");
    KASSERT(fake_ssp_stack[63] == expected_top && (fake_ssp_stack[63] & 0x7ULL) == 0ULL, "arch/cet",
            "shadow stack top token invalid");
    KASSERT(CetSeedSupervisorTokenStack(fake_ssp_stack, 8ULL) == 0ULL, "arch/cet", "undersized shadow stack accepted");

    // 3. #CP error-code diagnostic decoder (Intel SDM Vol. 3A §6.15).
    KASSERT(core::StrEqual(CetDecodeControlProtectionFault(1ULL), "NEAR_RET"), "arch/cet", "#CP 1 decode mismatch");
    KASSERT(core::StrEqual(CetDecodeControlProtectionFault(2ULL), "FAR_RET_IRET"), "arch/cet", "#CP 2 decode mismatch");
    KASSERT(core::StrEqual(CetDecodeControlProtectionFault(3ULL), "ENDBRANCH"), "arch/cet", "#CP 3 decode mismatch");
    KASSERT(core::StrEqual(CetDecodeControlProtectionFault(4ULL), "RSTORSSP"), "arch/cet", "#CP 4 decode mismatch");
    KASSERT(core::StrEqual(CetDecodeControlProtectionFault(5ULL), "SETSSBSY"), "arch/cet", "#CP 5 decode mismatch");
    KASSERT(core::StrEqual(CetDecodeControlProtectionFault(0ULL), "UNKNOWN"), "arch/cet", "#CP 0 decode mismatch");
    KASSERT(core::StrEqual(CetDecodeControlProtectionFault(6ULL), "UNKNOWN"), "arch/cet", "#CP 6 decode mismatch");
    KASSERT(core::StrEqual(CetDecodeControlProtectionFault(3ULL | kCetCpEnclaveBit), "ENDBRANCH"), "arch/cet",
            "#CP ENCL-flagged ENDBRANCH decode mismatch");

    // 4. Enable planner sanity check (pure, touches no live MSR/CR4).
    CetStatus sim{};
    sim.ss_supported = true;
    sim.ibt_supported = true;
    const CetEnablePlan plan = CetComputeEnablePlan(sim, seeded_top, kCetCr0WpBit, true);
    KASSERT(plan.should_enable && plan.enable_ss && plan.enable_ibt && plan.set_pl0_ssp, "arch/cet",
            "CetComputeEnablePlan failed on valid primed SSP");

    // 5. ENDBR64 landing pads on every ring-0 entry. Pure read of kernel
    //    text: IDT stubs, isr_spurious, LSTAR/CSTAR SYSCALL entries and NT gate.
    KASSERT(CetIsEndbr64(kCetEndbr64Bytes), "arch/cet", "ENDBR64 matcher rejects F3 0F 1E FA");
    constexpr u8 kEndbr32[4] = {0xF3, 0x0F, 0x1E, 0xFB};
    KASSERT(!CetIsEndbr64(kEndbr32) && !CetIsEndbr64(nullptr), "arch/cet", "ENDBR64 matcher accepts non-ENDBR64");
    const CetLandingPadReport pads = CetAuditKernelEntryLandingPads();
    {
        SerialLineGuard guard;
        SerialWrite("[cet] entry landing pads: checked=");
        SerialWriteHex(pads.checked);
        SerialWrite(" missing=");
        SerialWriteHex(pads.missing);
        if (pads.missing != 0)
        {
            SerialWrite(" first=");
            SerialWrite(pads.first_missing);
            if (pads.first_missing_vector != kCetNotAnIdtVector)
            {
                SerialWrite(" vector=");
                SerialWriteHex(pads.first_missing_vector);
            }
        }
        SerialWrite("\n");
    }
    KASSERT(pads.checked == 260u, "arch/cet", "entry landing-pad audit skipped a target");
    KASSERT_WITH_VALUE(pads.missing == 0, "arch/cet", "ring-0 entry without ENDBR64 landing pad", pads.missing);

    SerialWrite("[cet-selftest] PASS\n");
}

} // namespace duetos::arch
