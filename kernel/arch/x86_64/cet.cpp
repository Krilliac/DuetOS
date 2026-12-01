/*
 * DuetOS — Intel CET probe, v0 (plan E1).
 *
 * Reads CPUID(7,0) for the SS / IBT support bits and stashes
 * them in a global. v0 ENABLE path is deliberately absent —
 * landing the probe first lets a future slice gate the
 * `IA32_S_CET` writes + shadow-stack allocations on a real
 * signal rather than a static config knob.
 */

#include "arch/x86_64/cet.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"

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

// Use the kernel-wide ReadCr4/ReadCr0 from arch/cpu.h — local copies
// here would shadow the namespace versions. WriteCr4 isn't in cpu.h yet
// so we keep it local with an explicit memory clobber.
using ::duetos::arch::ReadCr0;
using ::duetos::arch::ReadCr4;

void WriteCr4(u64 v)
{
    asm volatile("mov %0, %%cr4" : : "r"(v) : "memory");
}

} // namespace

void CetEnable(u64 kernel_ssp_top)
{
    if (!__atomic_load_n(&g_done, __ATOMIC_ACQUIRE))
    {
        CetProbe();
    }

    const CetStatus probed = g_cet;
#if defined(DUETOS_KERNEL_HAS_ENDBR)
    constexpr bool kKernelHasEndbr = true;
#else
    constexpr bool kKernelHasEndbr = false;
#endif

    const CetEnablePlan plan = CetComputeEnablePlan(probed, kernel_ssp_top, ReadCr0(), kKernelHasEndbr);
    if (!plan.should_enable)
    {
        if (plan.reason == CetPlanReason::kCr0WpDisabled)
        {
            SerialWrite("[cpu] cet: skipping enable — CR0.WP must be set before CR4.CET\n");
        }
        else if (plan.reason == CetPlanReason::kNothingToEnable)
        {
            if (probed.ibt_supported && !kKernelHasEndbr)
            {
                SerialWrite("[cpu] cet: skipping IBT enable — kernel not built with "
                            "-fcf-protection=branch (DUETOS_KERNEL_HAS_ENDBR undef)\n");
            }
            if (probed.ss_supported && !CetIsValidKernelSsp(kernel_ssp_top))
            {
                SerialWrite("[cpu] cet: deferring SS enable — valid aligned higher-half kernel SSP required\n");
            }
        }
        return;
    }

    if (probed.ibt_supported && !kKernelHasEndbr)
    {
        SerialWrite("[cpu] cet: skipping IBT enable — kernel not built with "
                    "-fcf-protection=branch (DUETOS_KERNEL_HAS_ENDBR undef)\n");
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

} // namespace duetos::arch
