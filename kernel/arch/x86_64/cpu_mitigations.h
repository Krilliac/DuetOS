#pragma once

#include "util/types.h"

/*
 * DuetOS — CPU silicon-level mitigation status, v0.
 *
 * Sister TU to `cpu_info.h`. Where `cpu_info` answers "what
 * features can we use", this TU answers "which speculative-
 * execution mitigations does this CPU still need from software".
 * The two are intentionally split: feature detection runs early
 * during boot for the rest of the kernel to query; mitigation
 * detection is consulted by a much narrower set of paging /
 * trap-frame paths and benefits from staying out of the
 * common-case query surface.
 *
 * Read sequence:
 *   1. CPUID leaf 7, sub-leaf 0, EDX bit 29 — does the CPU expose
 *      `IA32_ARCH_CAPABILITIES` (MSR 0x10A)? If not, we can't
 *      query silicon-level guarantees and must conservatively
 *      assume software mitigation is required.
 *   2. RDMSR 0x10A — read the bits documented in Intel SDM
 *      Vol. 4, "Architectural MSRs". Bits we currently care
 *      about:
 *        bit 0  RDCL_NO       — Meltdown is not possible (no KPTI).
 *        bit 1  IBRS_ALL      — IBRS provides RSB-protection in addition.
 *        bit 3  SKIP_L1DFL_VMENTRY — VMM doesn't need to flush L1D.
 *        bit 4  SSB_NO        — SSB attacks not possible.
 *        bit 5  MDS_NO        — MDS attacks not possible.
 *        bit 6  IF_PSCHANGE_MC_NO — no MC on PS-change errata.
 *        bit 8  TAA_NO        — TSX async abort not possible.
 *        bit 13 PBRSB_NO      — post-barrier RSB attacks not possible.
 *      All bits beyond what's read are simply ignored — the MSR
 *      reserves them as zero on older silicon, so the absence of
 *      a bit is the conservative answer.
 *
 * Modern targets (Cascade Lake / Ice Lake / Tiger Lake / Alder Lake
 * / Sapphire Rapids; AMD Zen+) set RDCL_NO and most of the others
 * — they're inherently safe in silicon. Pre-2019 Intel client
 * parts and some Skylake-era server SKUs do not, so the kernel
 * needs to know which it's running on before deciding to land
 * software mitigations like KPTI / SSBD / TAA-flush.
 *
 * See wiki/security/WX-Enforcement.md for the project's recorded
 * position on KPTI itself: the mitigation is not implemented; this
 * probe surfaces the question so the follow-up implementation can
 * branch on a real signal rather than a hard-coded assumption.
 */

namespace duetos::arch
{

struct CpuMitigations
{
    /// True if RDMSR 0x10A actually executed. False on CPUs that
    /// don't expose IA32_ARCH_CAPABILITIES — the rest of the
    /// fields stay at their conservative defaults.
    bool arch_capabilities_msr_present;

    /// Raw MSR value (or 0 if !msr_present).
    u64 arch_capabilities;

    /// Software mitigation requirement booleans, derived from the
    /// MSR. The naming convention is "needs_X" — true iff the
    /// kernel still has to do something. A CPU with RDCL_NO=1
    /// reports needs_kpti=false.
    bool needs_kpti;      ///< True iff Meltdown is in-scope: `CpuMeltdownAffected` (vendor + RDCL_NO).
    bool needs_mds_buf;   ///< True iff MDS-class attacks are in-scope. Read from `MDS_NO==0`.
    bool needs_ssbd;      ///< True iff SSB is in-scope. Read from `SSB_NO==0`.
    bool needs_taa_flush; ///< True iff TSX async abort is in-scope. Read from `TAA_NO==0`.

    /// Spectre v2 (Branch Target Injection) hardware-mitigation
    /// status, decoded from CPUID 7:0 EDX bits 26/27 + ARCH_CAPS
    /// bit 1.
    ///
    ///   has_ibrs        — IA32_SPEC_CTRL.IBRS is recognised
    ///                     (CPUID.7.0:EDX[26]). On this generation
    ///                     IBRS is "set on every kernel entry";
    ///                     non-zero perf cost.
    ///   has_stibp       — Single-Thread Indirect Branch Predictor
    ///                     (CPUID.7.0:EDX[27]) — needed for SMT.
    ///   has_eibrs       — Enhanced IBRS (ARCH_CAPS.IBRS_ALL=1).
    ///                     "Always-on" hardware mitigation; the
    ///                     CPU itself prevents BTI on indirect
    ///                     branches without per-entry MSR writes.
    ///                     This is the critical bit — when set,
    ///                     retpolines become pure indirect-call
    ///                     tax.
    bool has_ibrs;
    bool has_stibp;
    bool has_eibrs;

    /// True iff the kernel's compiled-in retpoline thunks are
    /// providing protection that the silicon does NOT.
    /// false ⇒ the CPU mitigates BTI in hardware (eIBRS or no-
    /// vulnerability silicon); the SW retpoline tax on every
    /// indirect call is dead weight.
    /// true  ⇒ retpolines are doing real work.
    ///
    /// Today the kernel ships with `-mretpoline` unconditionally;
    /// flipping retpolines off at runtime needs an alternative-
    /// patching framework (Linux's `.altinstructions` analogue) so
    /// every `call __x86_indirect_thunk_rax` callsite can be
    /// rewritten to a direct `jmp *%rax` at boot. Until that
    /// framework lands this field is diagnostic only — the boot
    /// log surfaces the perf opportunity so the operator (or a
    /// future build profile) can act on it.
    bool needs_retpolines;
};

/// IA32_ARCH_CAPABILITIES (MSR 0x10A) bit 0: the CPU is not susceptible
/// to Rogue Data Cache Load (Meltdown, CVE-2017-5754).
inline constexpr u64 kArchCapRdclNo = 1ULL << 0;

/// Meltdown verdict from the CPUID vendor string (12 chars, need not be
/// NUL-terminated) and the ARCH_CAPABILITIES read. AMD and Hygon parts
/// do not speculate past a supervisor-page permission check, so they are
/// never affected, whether or not they expose the MSR (most AMD parts do
/// not). Any other vendor is affected unless the MSR is present and
/// reports RDCL_NO; a missing MSR is the conservative "affected" answer.
/// Pure and constexpr so the host test can pin the table.
inline constexpr bool CpuMeltdownAffected(const char* vendor, bool arch_caps_present, u64 arch_caps)
{
    const auto vendor_is = [vendor](const char(&expected)[13])
    {
        if (vendor == nullptr)
        {
            return false;
        }
        for (u32 i = 0; i < 12; ++i)
        {
            if (vendor[i] != expected[i])
            {
                return false;
            }
        }
        return true;
    };
    if (vendor_is("AuthenticAMD") || vendor_is("HygonGenuine"))
    {
        return false;
    }
    return !arch_caps_present || (arch_caps & kArchCapRdclNo) == 0;
}

/// Probe `IA32_ARCH_CAPABILITIES` once. Idempotent — second call
/// is a no-op. Safe to call before / after `CpuInfoProbe`. Logs a
/// one-line summary on the boot console (`[cpu] mitigations:
/// kpti=needed mds=safe ssbd=safe taa=safe`).
void CpuMitigationsProbe();

/// Accessor for the cached struct. All fields are zero-initialised
/// before the probe runs, which is the conservative answer
/// (every "needs_X" reads true). Callers MUST NOT branch on this
/// before `CpuMitigationsProbe()` has run; the boot log line is
/// the canonical "probe is done" signal.
const CpuMitigations& CpuMitigationsGet();

} // namespace duetos::arch
