#pragma once

#include "util/types.h"

/*
 * DuetOS — Intel CET (Control-flow Enforcement Technology), v0
 * (plan E1).
 *
 * WHAT
 *   Detects whether the running CPU advertises CET-SS (Shadow
 *   Stack) and CET-IBT (Indirect Branch Tracking), records the
 *   answer in a global, and logs a one-line boot summary.
 *
 *   CET-SS:  CPU maintains a kernel-protected shadow stack
 *            paralleling the regular call stack; mismatch on
 *            RET fires #CP. Shadow-stack pages need a special
 *            page-table flag (`PAGE_SS`).
 *   CET-IBT: indirect branches must land on an `ENDBR64`
 *            instruction; otherwise #CP. Compiler emits ENDBR64
 *            at every indirect-branch target with `-fcf-protection`.
 *
 * WHY
 *   The recommendations plan E1 calls for landing CET. v0 is
 *   the probe + status surface; the actual mitigation enable
 *   (writing `IA32_S_CET` / `IA32_PL0_SSP`, allocating shadow
 *   stacks, recompiling with `-fcf-protection=branch`) is a
 *   separate larger slice that depends on this signal.
 *
 * NOT IN SCOPE
 *   - Enabling CET. Requires shadow-stack page allocation,
 *     IDT-handler ENDBR64 prologues, kernel-image rebuild with
 *     `-fcf-protection=branch`. Tracked as E1-followup.
 *   - User-mode CET (PE / ELF binaries opting in).
 */

namespace duetos::arch
{

struct CetStatus
{
    bool ss_supported;  ///< CPUID(7,0).ECX[7] = CET-SS in silicon.
    bool ibt_supported; ///< CPUID(7,0).EDX[20] = CET-IBT in silicon.
    bool ss_enabled;    ///< IA32_S_CET.SH_STK_EN observed (v0 always false).
    bool ibt_enabled;   ///< IA32_S_CET.ENDBR_EN observed (v0 always false).
    /// CR4.CET (bit 23) live state. True if the bit is set on
    /// the boot CPU — surfaces the case where firmware or a
    /// hypervisor enabled CR4.CET before kernel entry (rare but
    /// possible on configured-secure platforms). Independent of
    /// `ss_enabled` / `ibt_enabled` — CR4.CET gates whether the
    /// IA32_S_CET / IA32_U_CET writes are honoured at all.
    bool cr4_cet_set;
    /// Live IA32_S_CET MSR value at probe time. Zero in v0 since
    /// no boot path writes it. Captured so a future fault-domain
    /// drift check can KASSERT it matches the value `CetEnable`
    /// thinks it wrote.
    duetos::u64 s_cet_value;
};

inline constexpr duetos::u64 kCetCr0WpBit = 1ULL << 16;
inline constexpr duetos::u64 kCetCr4CetBit = 1ULL << 23;
inline constexpr duetos::u64 kCetMsrShStkEnBit = 1ULL << 0;
inline constexpr duetos::u64 kCetMsrWrShStkBit = 1ULL << 1;
inline constexpr duetos::u64 kCetMsrEndbrEnBit = 1ULL << 2;
inline constexpr duetos::u64 kCetMsrNoTrackEnBit = 1ULL << 4;
inline constexpr duetos::u64 kCetKernelHigherHalfBase = 0xFFFF800000000000ULL;

enum class CetPlanReason : duetos::u8
{
    kReady = 0,
    kUnsupportedSilicon = 1,
    kCr0WpDisabled = 2,
    kNothingToEnable = 3,
};

struct CetEnablePlan
{
    bool should_enable;
    bool enable_ss;
    bool enable_ibt;
    bool set_pl0_ssp;
    CetPlanReason reason;
    duetos::u64 s_cet;
    duetos::u64 u_cet;
};

[[nodiscard]] inline constexpr bool CetIsValidKernelSsp(duetos::u64 kernel_ssp_top) noexcept
{
    return kernel_ssp_top >= kCetKernelHigherHalfBase && (kernel_ssp_top & 0x7ULL) == 0ULL;
}

/// Pure decision helper validating CPUID support, CR0.WP prerequisite,
/// higher-half 8-byte-aligned SSP requirement for CET-SS, and compiler
/// ENDBR instrumentation requirement for CET-IBT before touching CR4/MSRs.
[[nodiscard]] inline constexpr CetEnablePlan CetComputeEnablePlan(const CetStatus& status, duetos::u64 kernel_ssp_top,
                                                                  duetos::u64 cr0, bool kernel_has_endbr) noexcept
{
    CetEnablePlan plan{};
    if (!status.ss_supported && !status.ibt_supported)
    {
        plan.reason = CetPlanReason::kUnsupportedSilicon;
        return plan;
    }
    if ((cr0 & kCetCr0WpBit) == 0ULL)
    {
        plan.reason = CetPlanReason::kCr0WpDisabled;
        return plan;
    }

    if (status.ss_supported && CetIsValidKernelSsp(kernel_ssp_top))
    {
        plan.enable_ss = true;
        plan.set_pl0_ssp = true;
        plan.s_cet |= kCetMsrShStkEnBit | kCetMsrWrShStkBit;
    }
    if (status.ibt_supported && kernel_has_endbr)
    {
        plan.enable_ibt = true;
        plan.s_cet |= kCetMsrEndbrEnBit | kCetMsrNoTrackEnBit;
    }

    if ((plan.s_cet | plan.u_cet) == 0ULL)
    {
        plan.reason = CetPlanReason::kNothingToEnable;
        return plan;
    }

    plan.should_enable = true;
    plan.reason = CetPlanReason::kReady;
    return plan;
}

/// Probe CET support once. Idempotent. Logs a boot-console
/// summary `[cpu] cet: ss=<sup/no> ibt=<sup/no>`.
void CetProbe();

/// Read the cached status. Zero-initialised before `CetProbe`.
const CetStatus& CetGet();

/// Enable CET on the current CPU if `CetProbe` reported support and
/// the global build flag has not opted out. Sets CR4.CET, primes
/// IA32_S_CET and IA32_U_CET via `CetEnableMsrs`, and (when an SSP
/// argument is non-zero) installs the kernel shadow-stack top via
/// `CetSetPl0Ssp`. Idempotent. The status struct's `*_enabled`
/// fields flip to true on success.
///
/// Pass `kernel_ssp_top = 0` to defer SSP installation to a later
/// per-CPU bring-up step (the AP path does this — each AP allocates
/// its own shadow stack and calls CetEnable with that SSP).
void CetEnable(u64 kernel_ssp_top);

} // namespace duetos::arch

extern "C"
{

    /// Write IA32_S_CET / IA32_U_CET. Implemented in cet_asm.S.
    void CetEnableMsrs(duetos::u64 s_cet, duetos::u64 u_cet);

    /// Write IA32_PL0_SSP. Implemented in cet_asm.S.
    void CetSetPl0Ssp(duetos::u64 ssp_top);

    /// Read the current shadow-stack pointer (RDSSPQ). Implemented in cet_asm.S.
    duetos::u64 CetGetSsp(void);

    /// Alias of CetSetPl0Ssp used at task switch. Implemented in cet_asm.S.
    void CetSwitchSsp(duetos::u64 new_ssp);

} // extern "C"
