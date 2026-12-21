#pragma once

#include "util/types.h"

/*
 * DuetOS — Intel CET (Control-flow Enforcement Technology), v0
 * (plan E1).
 *
 * WHAT
 *   Detects whether the running CPU advertises CET-SS (Shadow
 *   Stack) and CET-IBT (Indirect Branch Tracking), records the
 *   answer in a global, logs a one-line boot summary, and audits
 *   the ENDBR64 landing pads IBT would require.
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
 *   The recommendations plan E1 calls for landing CET. In tree:
 *   the probe + status surface, the pure enable planner, the
 *   supervisor-token helpers, and an audit that every ring-0 entry
 *   (all IDT stubs, SYSCALL, the NT int gate) starts with ENDBR64.
 *   CetEnable refuses IBT unless that audit is clean.
 *
 * NOT IN SCOPE (GAP, see wiki/reference/Roadmap.md "Intel CET enable")
 *   - Turning CET on. `CetEnable` has no caller: kernel shadow
 *     stacks need per-task SSP pages + context-switch tokens, an
 *     IA32_INTERRUPT_SSP_TABLE for the IST vectors and extable
 *     fixups that keep the shadow stack in step with a rewritten
 *     RIP; IBT needs `-fcf-protection=branch` on C++ AND Rust. No
 *     CET-capable test machine exists to prove either.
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
inline constexpr duetos::u64 kCetSupervisorTokenBusyBit = 1ULL << 0;
inline constexpr duetos::u64 kCetSupervisorTokenReservedMask = 0x6ULL; // bits 2:1 must be 0
inline constexpr duetos::u64 kCetCpErrorCodeMask = 0x7FFFULL;          // Intel SDM Vol. 3A §6.15 bits 14:0
inline constexpr duetos::u64 kCetCpEnclaveBit = 1ULL << 15;            // Intel SDM Vol. 3A §6.15 bit 15 (ENCL)

enum class CetCpFaultKind : duetos::u16
{
    kUnknown = 0,
    kNearRet = 1,
    kFarRetIret = 2,
    kEndbranch = 3,
    kRstorssp = 4,
    kSetssbsy = 5,
};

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

/// Build a CET Supervisor Shadow-Stack Token (Intel SDM Vol. 1 §17.2.3) for
/// `ssp_top`: bit 0 (Busy) = 0, bits 2:1 (Reserved) = 0, bits 63:3 = self-
/// referential higher-half linear address `ssp_top`. Returns 0 if `ssp_top` is
/// not a valid 8-byte-aligned higher-half kernel address.
[[nodiscard]] inline constexpr duetos::u64 CetBuildSupervisorToken(duetos::u64 ssp_top) noexcept
{
    if (!CetIsValidKernelSsp(ssp_top))
    {
        return 0ULL;
    }
    return ssp_top & ~(kCetSupervisorTokenBusyBit | kCetSupervisorTokenReservedMask);
}

/// Validate a Supervisor Shadow-Stack Token against its expected location and
/// busy state.
[[nodiscard]] inline constexpr bool CetIsValidSupervisorToken(duetos::u64 token, duetos::u64 expected_ssp_top,
                                                              bool expect_busy = false) noexcept
{
    if (!CetIsValidKernelSsp(expected_ssp_top))
    {
        return false;
    }
    if ((token & kCetSupervisorTokenReservedMask) != 0ULL)
    {
        return false;
    }
    const bool is_busy = (token & kCetSupervisorTokenBusyBit) != 0ULL;
    if (is_busy != expect_busy)
    {
        return false;
    }
    return (token & ~0x7ULL) == expected_ssp_top;
}

/// Zero a kernel shadow-stack buffer and prime its top 8-byte slot with an
/// unbusy self-referential CET supervisor shadow-stack token.
///
/// `mapped_base_va` is optional: pass 0 in kernel context to use `stack_base`
/// directly; pass a synthetic higher-half VA in host unit tests when testing
/// against a host-allocated buffer.
///
/// Returns the primed `ssp_top` token address (ready for `IA32_PL0_SSP`), or
/// `0` on invalid alignment, undersized buffer (<16 bytes), overflow, or
/// non-higher-half address (fail-closed).
[[nodiscard]] inline duetos::u64 CetSeedSupervisorTokenStack(duetos::u64* stack_base, duetos::u64 bytes,
                                                             duetos::u64 mapped_base_va = 0ULL) noexcept
{
    if (stack_base == nullptr || bytes < (2ULL * sizeof(duetos::u64)) || (bytes & 0x7ULL) != 0ULL)
    {
        return 0ULL;
    }
    const duetos::u64 host_base = static_cast<duetos::u64>(reinterpret_cast<duetos::uptr>(stack_base));
    if ((host_base & 0x7ULL) != 0ULL)
    {
        return 0ULL;
    }
    const duetos::u64 base_va = (mapped_base_va != 0ULL) ? mapped_base_va : host_base;
    if ((base_va & 0x7ULL) != 0ULL || base_va > (~0ULL - bytes))
    {
        return 0ULL;
    }
    const duetos::u64 ssp_top = base_va + bytes - sizeof(duetos::u64);
    const duetos::u64 token = CetBuildSupervisorToken(ssp_top);
    if (token == 0ULL)
    {
        return 0ULL;
    }

    const duetos::u64 slots = bytes / sizeof(duetos::u64);
    for (duetos::u64 i = 0; i + 1ULL < slots; ++i)
    {
        stack_base[i] = 0ULL;
    }
    stack_base[slots - 1ULL] = token;
    return ssp_top;
}

/// Classify a `#CP` (Control Protection Exception, vector 21) error code
/// per Intel SDM Vol. 3A §6.15. Preserves bit 15 (`ENCL`) masking while
/// rejecting reserved upper bits [63:16].
[[nodiscard]] inline constexpr CetCpFaultKind CetClassifyControlProtectionFault(duetos::u64 err) noexcept
{
    if ((err & ~0xFFFFULL) != 0ULL)
    {
        return CetCpFaultKind::kUnknown;
    }
    switch (err & kCetCpErrorCodeMask)
    {
    case 1ULL:
        return CetCpFaultKind::kNearRet;
    case 2ULL:
        return CetCpFaultKind::kFarRetIret;
    case 3ULL:
        return CetCpFaultKind::kEndbranch;
    case 4ULL:
        return CetCpFaultKind::kRstorssp;
    case 5ULL:
        return CetCpFaultKind::kSetssbsy;
    default:
        return CetCpFaultKind::kUnknown;
    }
}

/// Decode a `#CP` (vector 21) hardware error code into its architectural
/// diagnostic mnemonic.
[[nodiscard]] inline constexpr const char* CetDecodeControlProtectionFault(duetos::u64 err) noexcept
{
    switch (CetClassifyControlProtectionFault(err))
    {
    case CetCpFaultKind::kNearRet:
        return "NEAR_RET";
    case CetCpFaultKind::kFarRetIret:
        return "FAR_RET_IRET";
    case CetCpFaultKind::kEndbranch:
        return "ENDBRANCH";
    case CetCpFaultKind::kRstorssp:
        return "RSTORSSP";
    case CetCpFaultKind::kSetssbsy:
        return "SETSSBSY";
    case CetCpFaultKind::kUnknown:
    default:
        return "UNKNOWN";
    }
}

/// ENDBR64 encoding (Intel SDM Vol. 2A "ENDBR64": F3 0F 1E FA).
inline constexpr duetos::u8 kCetEndbr64Bytes[4] = {0xF3, 0x0F, 0x1E, 0xFA};

/// True when the 4 bytes at `code` are ENDBR64. Null-safe; reads exactly
/// 4 bytes and nothing else.
[[nodiscard]] inline constexpr bool CetIsEndbr64(const duetos::u8* code) noexcept
{
    return code != nullptr && code[0] == kCetEndbr64Bytes[0] && code[1] == kCetEndbr64Bytes[1] &&
           code[2] == kCetEndbr64Bytes[2] && code[3] == kCetEndbr64Bytes[3];
}

/// Outcome of `CetAuditKernelEntryLandingPads`.
struct CetLandingPadReport
{
    duetos::u32 checked;              ///< ring-0 entry targets inspected
    duetos::u32 missing;              ///< targets that do not start with ENDBR64
    const char* first_missing;        ///< name of the first miss, nullptr when none
    duetos::u32 first_missing_vector; ///< its IDT vector, or kCetNotAnIdtVector
};

inline constexpr duetos::u32 kCetNotAnIdtVector = 0xFFFFFFFFu;

/// Audit every ring-0 entry the CPU reaches by a far transfer, where
/// IA32_S_CET.ENDBR_EN demands an ENDBR64 landing pad: all 256
/// `isr_stub_table` targets, `isr_spurious` (LAPIC SVR vector), the
/// SYSCALL entry `linux_syscall_entry` (MSR_LSTAR), the compat-mode SYSCALL
/// refuse stub `cstar_compat_syscall_entry` (MSR_CSTAR) and the NT entry
/// `nt_syscall_entry`. Reads kernel text only; touches no MSR, CR or
/// global state, so any CPU may call it at any time after the image is
/// mapped. CetEnable refuses IBT unless `missing == 0`.
[[nodiscard]] CetLandingPadReport CetAuditKernelEntryLandingPads();

/// Boot-time self-test for CET enable planning, supervisor shadow-stack token
/// priming, `#CP` error-code decoding and the ENDBR64 landing pads on every
/// ring-0 entry. Does not mutate live CR4/MSRs or `g_cet`. Emits
/// `[cet] entry landing pads: ...` then `[cet-selftest] PASS`.
void CetSelfTest();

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
/// NOTE: `CetEnable` has no caller yet (see header GAP and Roadmap
/// "Intel CET enable"). When wired, passing `kernel_ssp_top = 0` defers
/// SSP installation to a later per-CPU bring-up step (each AP would
/// allocate its own shadow stack and call `CetEnable` with that SSP).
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
