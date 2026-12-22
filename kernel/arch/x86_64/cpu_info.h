#pragma once

#include "util/types.h"

/*
 * DuetOS — CPU-info probe, v0.
 *
 * Runs CPUID at boot, decodes the vendor string, brand string,
 * family/model/stepping, and a curated set of feature bits. The
 * result is cached in a global so later code can query
 * `CpuHas(feature)` without re-running CPUID.
 *
 * Minimal by design — we only pick the bits that drive
 * kernel-level decisions today (SMEP/SMAP/NX were already
 * gated in PagingInit; this is the out-of-band dump). A future
 * slice will grow the list as more subsystems come online
 * (AVX/AVX-512 for SSE-fallback paths, AES-NI for crypto,
 * RDRAND/RDSEED for entropy).
 */

namespace duetos::arch
{

enum CpuFeature : u32
{
    // CPUID leaf 1, ECX bits
    kCpuFeatSse3 = 0,
    kCpuFeatSsse3,
    kCpuFeatSse4_1,
    kCpuFeatSse4_2,
    kCpuFeatAesNi,
    kCpuFeatAvx,
    kCpuFeatF16c,
    kCpuFeatRdrand,
    // CPUID leaf 1, EDX bits
    kCpuFeatFpu,
    kCpuFeatTsc,
    kCpuFeatMsr,
    kCpuFeatPae,
    kCpuFeatApic,
    kCpuFeatSep,
    kCpuFeatMmx,
    kCpuFeatSse,
    kCpuFeatSse2,
    // CPUID leaf 7, EBX bits
    kCpuFeatSmep,
    kCpuFeatSmap,
    kCpuFeatBmi1,
    kCpuFeatBmi2,
    kCpuFeatAvx2,
    kCpuFeatAvx512f,
    kCpuFeatRdseed,
    // CPUID leaf 0x80000001, EDX bits
    kCpuFeatNx,       // bit 20 — NX/XD; required for EFER.NXE
    kCpuFeatPdpe1Gb,  // bit 26 — 1 GiB superpages
    kCpuFeatLongMode, // bit 29 — IA-32e (we always run with this set)
    // CPUID leaf 1, ECX bit 21 — x2APIC. We currently bring up only
    // MMIO-based xAPIC; this bit is probed so LapicInit can detect
    // when firmware left the CPU in x2APIC mode and refuse / recover.
    kCpuFeatX2Apic,
    // CPUID leaf 1, ECX bit 24 — TSC-Deadline mode. Lets the LAPIC
    // timer fire at an absolute TSC value instead of a periodic
    // reload; future tickless slice will gate on this.
    kCpuFeatTscDeadline,
    // CPUID leaf 1, ECX bit 31 — hypervisor present (synthetic; set
    // by every popular hypervisor). Drives hypervisor-quirk paths
    // and toggles a few "is this a VM?" diagnostics.
    kCpuFeatHypervisor,
    // CPUID leaf 1, ECX bit 3 — MONITOR/MWAIT. Gates the
    // low-power MWAIT idle path; falls back to HLT when absent.
    kCpuFeatMonitor,
    // CPUID leaf 0x80000007, EDX bit 8 — Invariant TSC. Guarantees
    // the Time-Stamp Counter runs at a constant rate across P/C/T-states.
    kCpuFeatInvariantTsc,
    // Sentinel
    kCpuFeatCount,
};
static_assert(static_cast<u32>(kCpuFeatCount) <= 32, "feature_bits is u32 — extend if more features are added");

/// Intel CPUID leaf 0x1A EAX[31:24] hybrid core-type encodings.
inline constexpr u8 kCpuHybridTypeNone = 0x00u;
inline constexpr u8 kCpuHybridTypeAtom = 0x20u; // Efficiency core (E-core)
inline constexpr u8 kCpuHybridTypeCore = 0x40u; // Performance core (P-core)

/// Broad 2016-2026 x86_64 microarchitecture classification decoded from
/// CPUID vendor + display family/model. Used for clock-crystal fallback,
/// telemetry labelling, and platform quirk gating.
enum class CpuMicroarch : u16
{
    Unknown = 0,
    IntelSkylake,          // 6th Gen Skylake / Xeon SP (0x4E, 0x5E, 0x55)
    IntelKabyCoffeeComet,  // 7th-10th Gen Skylake-derived (0x8E, 0x9E, 0xA5, 0xA6)
    IntelIceLake,          // 10th Gen Ice Lake (0x6A, 0x6C, 0x7D, 0x7E)
    IntelTigerRocketLake,  // 11th Gen Tiger/Rocket Lake (0x8C, 0x8D, 0xA7)
    IntelAlderLake,        // 12th Gen Alder Lake (0x97, 0x9A, 0xBE)
    IntelRaptorLake,       // 13th-14th Gen Raptor Lake / Refresh (0xB7, 0xBA, 0xBF)
    IntelMeteorLake,       // Core Ultra Series 1 Meteor Lake (0xAA, 0xAC)
    IntelArrowLake,        // Core Ultra Series 2 Arrow Lake (0xB5, 0xC5, 0xC6)
    IntelLunarLake,        // Core Ultra Series 2 Lunar Lake (0xBD)
    IntelXeonScalableNext, // Sapphire/Emerald/Granite Rapids (0x8F, 0xCF, 0xAD, 0xAE)
    IntelOther,
    AmdZen1,    // Family 0x17 Zen 1 (Summit Ridge, Naples, Raven Ridge, Dali)
    AmdZenPlus, // Family 0x17 Zen+ (Pinnacle Ridge, Picasso)
    AmdZen2,    // Family 0x17 Zen 2 (Matisse, Rome, Renoir, Lucienne, Van Gogh)
    AmdZen3,    // Family 0x19 Zen 3 / 3+ (Vermeer, Milan, Cezanne, Rembrandt)
    AmdZen4,    // Family 0x19 Zen 4 / 4c (Raphael, Genoa, Phoenix, Hawk Point / Ryzen 7 255)
    AmdZen5,    // Family 0x1A Zen 5 / 5c (Granite Ridge / Ryzen 9 9900X3D, Turin, Strix)
    AmdOther,
};

namespace detail
{

inline constexpr bool CpuVendorMatches12(const char* vendor, const char (&expected)[13])
{
    if (vendor == nullptr)
    {
        return false;
    }
    for (u32 i = 0; i < 12u; ++i)
    {
        if (vendor[i] != expected[i])
        {
            return false;
        }
    }
    return true;
}

} // namespace detail

/// Human-readable short name for a classified `CpuMicroarch`.
inline constexpr const char* CpuMicroarchName(CpuMicroarch arch)
{
    switch (arch)
    {
    case CpuMicroarch::IntelSkylake:
        return "Intel Skylake";
    case CpuMicroarch::IntelKabyCoffeeComet:
        return "Intel Kaby/Coffee/Comet Lake";
    case CpuMicroarch::IntelIceLake:
        return "Intel Ice Lake";
    case CpuMicroarch::IntelTigerRocketLake:
        return "Intel Tiger/Rocket Lake";
    case CpuMicroarch::IntelAlderLake:
        return "Intel Alder Lake";
    case CpuMicroarch::IntelRaptorLake:
        return "Intel Raptor Lake";
    case CpuMicroarch::IntelMeteorLake:
        return "Intel Meteor Lake";
    case CpuMicroarch::IntelArrowLake:
        return "Intel Arrow Lake";
    case CpuMicroarch::IntelLunarLake:
        return "Intel Lunar Lake";
    case CpuMicroarch::IntelXeonScalableNext:
        return "Intel Xeon Scalable Next";
    case CpuMicroarch::IntelOther:
        return "Intel Other";
    case CpuMicroarch::AmdZen1:
        return "AMD Zen 1";
    case CpuMicroarch::AmdZenPlus:
        return "AMD Zen+";
    case CpuMicroarch::AmdZen2:
        return "AMD Zen 2";
    case CpuMicroarch::AmdZen3:
        return "AMD Zen 3";
    case CpuMicroarch::AmdZen4:
        return "AMD Zen 4";
    case CpuMicroarch::AmdZen5:
        return "AMD Zen 5";
    case CpuMicroarch::AmdOther:
        return "AMD Other";
    case CpuMicroarch::Unknown:
    default:
        return "Unknown";
    }
}

/// Pure classifier for 2016-2026 Intel (6th-15th Gen / Core Ultra) and AMD
/// (Zen 1 through Zen 5, including Hawk Point Zen 4 and Granite Ridge X3D Zen 5)
/// processors from CPUID vendor string + display family + display model.
inline constexpr CpuMicroarch CpuDecodeMicroarch(const char* vendor, u32 family, u32 model)
{
    if (detail::CpuVendorMatches12(vendor, "GenuineIntel"))
    {
        if (family == 0x06u)
        {
            switch (model)
            {
            case 0x4Eu:
            case 0x55u:
            case 0x5Eu:
                return CpuMicroarch::IntelSkylake;
            case 0x8Eu:
            case 0x9Eu:
            case 0xA5u:
            case 0xA6u:
                return CpuMicroarch::IntelKabyCoffeeComet;
            case 0x6Au:
            case 0x6Cu:
            case 0x7Du:
            case 0x7Eu:
                return CpuMicroarch::IntelIceLake;
            case 0x8Cu:
            case 0x8Du:
            case 0xA7u:
                return CpuMicroarch::IntelTigerRocketLake;
            case 0x97u:
            case 0x9Au:
            case 0xBEu:
                return CpuMicroarch::IntelAlderLake;
            case 0xB7u:
            case 0xBAu:
            case 0xBFu:
                return CpuMicroarch::IntelRaptorLake;
            case 0xAAu:
            case 0xACu:
                return CpuMicroarch::IntelMeteorLake;
            case 0xB5u:
            case 0xC5u:
            case 0xC6u:
                return CpuMicroarch::IntelArrowLake;
            case 0xBDu:
                return CpuMicroarch::IntelLunarLake;
            case 0x8Fu:
            case 0xADu:
            case 0xAEu:
            case 0xCFu:
                return CpuMicroarch::IntelXeonScalableNext;
            default:
                break;
            }
        }
        return CpuMicroarch::IntelOther;
    }

    if (detail::CpuVendorMatches12(vendor, "AuthenticAMD"))
    {
        if (family == 0x17u)
        {
            if (model == 0x08u || model == 0x18u)
            {
                return CpuMicroarch::AmdZenPlus;
            }
            if (model >= 0x30u)
            {
                return CpuMicroarch::AmdZen2;
            }
            return CpuMicroarch::AmdZen1;
        }
        if (family == 0x19u)
        {
            if ((model >= 0x10u && model <= 0x1Fu) || (model >= 0x60u && model <= 0x7Fu) ||
                (model >= 0xA0u && model <= 0xAFu))
            {
                return CpuMicroarch::AmdZen4;
            }
            return CpuMicroarch::AmdZen3;
        }
        if (family == 0x1Au)
        {
            return CpuMicroarch::AmdZen5;
        }
        return CpuMicroarch::AmdOther;
    }

    return CpuMicroarch::Unknown;
}

/// Intel SDM Vol. 3B Table 19-85 nominal core crystal frequency fallback (Hz)
/// for Intel models that report `CPUID.15h:ECX == 0` while still providing a
/// valid TSC/crystal ratio in `EAX`/`EBX`. Returns 0 when no fixed architectural
/// crystal clock is guaranteed.
inline constexpr u32 CpuIntelDefaultCrystalHz(CpuMicroarch arch, u32 model)
{
    switch (arch)
    {
    case CpuMicroarch::IntelSkylake:
        return (model == 0x55u) ? 25'000'000u : 24'000'000u;
    case CpuMicroarch::IntelKabyCoffeeComet:
        return 24'000'000u;
    case CpuMicroarch::IntelIceLake:
    case CpuMicroarch::IntelTigerRocketLake:
    case CpuMicroarch::IntelAlderLake:
    case CpuMicroarch::IntelRaptorLake:
    case CpuMicroarch::IntelMeteorLake:
    case CpuMicroarch::IntelArrowLake:
    case CpuMicroarch::IntelLunarLake:
        return 38'400'000u;
    case CpuMicroarch::IntelXeonScalableNext:
        return 25'000'000u;
    default:
        return 0u;
    }
}

/// Compute exact TSC frequency in Hz from CPUID leaf 0x15:
///   TSC_Hz = (crystal_hz * ebx_numer) / eax_denom.
/// When `ecx_crystal_hz == 0` (common on 6th-10th Gen Intel client SKUs),
/// `fallback_crystal_hz` is used if non-zero. Returns 0 when any required
/// operand is zero. Overflow-safe in u64 because both multiplicands are u32.
inline constexpr u64 CpuComputeTscHzFromCpuid15(u32 eax_denom, u32 ebx_numer, u32 ecx_crystal_hz,
                                                u32 fallback_crystal_hz = 0u)
{
    const u32 crystal_hz = (ecx_crystal_hz != 0u) ? ecx_crystal_hz : fallback_crystal_hz;
    if (eax_denom == 0u || ebx_numer == 0u || crystal_hz == 0u)
    {
        return 0ULL;
    }
    return (static_cast<u64>(crystal_hz) * static_cast<u64>(ebx_numer)) / static_cast<u64>(eax_denom);
}

/// Pure decoder for CPUID 0x80000007 EDX bit 8 (Invariant TSC).
inline constexpr bool CpuHasInvariantTsc(u32 max_ext_leaf, u32 leaf_80000007_edx)
{
    return max_ext_leaf >= 0x80000007u && ((leaf_80000007_edx >> 8u) & 1u) != 0u;
}

/// Pure decoder for CPUID 0x80000008 EAX[7:0] (MAXPHYADDR).
/// Returns the architectural x86_64 default of 36 bits when leaf 0x80000008
/// is unavailable or reports a sub-32-bit value, and clamps at 52 bits.
inline constexpr u8 CpuMaxPhysAddrBits(u32 max_ext_leaf, u32 leaf_80000008_eax)
{
    if (max_ext_leaf < 0x80000008u)
    {
        return 36u;
    }
    const u32 bits = leaf_80000008_eax & 0xFFu;
    if (bits < 32u)
    {
        return 36u;
    }
    if (bits > 52u)
    {
        return 52u;
    }
    return static_cast<u8>(bits);
}

/// Pure decoder for CPUID 0x80000008 EAX[15:8] (MAXLINEADDR / virtual bits).
/// Defaults to 48 bits when unavailable or out of architectural bounds [48..57].
inline constexpr u8 CpuMaxVirtAddrBits(u32 max_ext_leaf, u32 leaf_80000008_eax)
{
    if (max_ext_leaf < 0x80000008u)
    {
        return 48u;
    }
    const u32 bits = (leaf_80000008_eax >> 8u) & 0xFFu;
    if (bits < 48u || bits > 57u)
    {
        return 48u;
    }
    return static_cast<u8>(bits);
}

/// Pure decoder for AMD CPUID 0x80000008 ECX[7:0] (`NC` = package threads - 1).
/// Returns 0 if leaf 0x80000008 is unavailable.
inline constexpr u32 CpuAmdCoreThreadCount(u32 max_ext_leaf, u32 leaf_80000008_ecx)
{
    if (max_ext_leaf < 0x80000008u)
    {
        return 0u;
    }
    return (leaf_80000008_ecx & 0xFFu) + 1u;
}

/// Pure decoder for Intel CPUID 0x1A EAX[31:24] hybrid core type, gated on
/// leaf 7 subleaf 0 EDX bit 15 (`Hybrid`).
inline constexpr u8 CpuHybridCoreType(u32 max_basic_leaf, u32 leaf_7_edx, u32 leaf_1a_eax)
{
    if (max_basic_leaf < 0x1Au || ((leaf_7_edx >> 15u) & 1u) == 0u)
    {
        return kCpuHybridTypeNone;
    }
    return static_cast<u8>((leaf_1a_eax >> 24u) & 0xFFu);
}

struct CpuInfo
{
    char vendor[13]; // "GenuineIntel", "AuthenticAMD", ...
    char brand[49];  // e.g. "Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz"
    u32 family;
    u32 model;
    u32 stepping;
    u32 feature_bits; // packed bit per CpuFeature slot
    u32 logical_cpus; // CPUID leaf 1, EBX[23:16]
    bool valid;
    // Extended 2016-2026 CPUID telemetry (populated by CpuInfoProbe).
    u32 max_basic_leaf;
    u32 max_ext_leaf;
    CpuMicroarch microarch;
    u8 max_phys_addr_bits; // CPUID 0x80000008 EAX[7:0]
    u8 max_virt_addr_bits; // CPUID 0x80000008 EAX[15:8]
    u8 hybrid_core_type;   // CPUID 0x1A EAX[31:24] (kCpuHybridType*)
    bool is_hybrid;        // CPUID 7.0 EDX[15]
    bool invariant_tsc;    // CPUID 0x80000007 EDX[8]
    u32 cpuid15_denom;     // CPUID 0x15 EAX
    u32 cpuid15_numer;     // CPUID 0x15 EBX
    u32 cpuid15_crystal_hz;
    u64 tsc_hz_cpuid; // CPUID 0x15 (or 0x16 base MHz fallback when InvariantTsc), 0 if unknown
    u16 base_mhz;     // CPUID 0x16 EAX[15:0]
    u16 max_mhz;      // CPUID 0x16 EBX[15:0]
    u16 bus_mhz;      // CPUID 0x16 ECX[15:0]
    u16 amd_pkg_threads;
    u8 amd_apic_id_bits;
    // MONITOR / MWAIT enumeration and ARAT, raw (sched/idle_policy.h decodes
    // them). 0 when the leaf does not exist.
    u32 cpuid5_ebx; // [15:0] largest monitor line, bytes
    u32 cpuid5_ecx; // [0] extensions enumerated, [1] masked interrupt breaks MWAIT
    u32 cpuid5_edx; // sub-state counts per MWAIT C-state, 4 bits each
    u32 cpuid6_eax; // [2] ARAT, [7] HWP, [10] HWP energy preference
};

/// Run CPUID leaves 0, 1, 7, and 0x80000002-4. Populate the
/// global CpuInfo. Safe to call exactly once at boot; double-init
/// is a KASSERT.
void CpuInfoProbe();

/// Accessor for the cached CpuInfo. `valid=false` until
/// CpuInfoProbe has run.
const CpuInfo& CpuInfoGet();

/// Query a single feature bit. Returns false if CpuInfoProbe
/// hasn't run or the bit is out of range.
bool CpuHas(CpuFeature feat);

/// Vendor-string predicates. One home each — thermal.cpp, rapl.cpp
/// and cpufreq.cpp each carried their own byte-by-byte copy of these
/// twelve-character comparisons, which is three chances to typo a
/// letter and silently take the wrong vendor's decode path.
bool CpuVendorIsIntel();
bool CpuVendorIsAmd();

/// Cached runtime accessors backed by `CpuInfoGet()`.
bool CpuHasInvariantTsc();
u8 CpuMaxPhysAddrBits();
u8 CpuMaxVirtAddrBits();
CpuMicroarch CpuMicroarchGet();

/// Verify every CPU feature this kernel depends on at runtime is
/// actually advertised by CPUID. Anything missing is a hard-stop —
/// the kernel cannot run safely on the box. Panics with a clear
/// list of missing features so an operator on real hardware knows
/// exactly which CPU baseline is unmet, instead of triple-faulting
/// later when the first dependent code path runs.
///
/// Today's baseline (matches what the rest of the kernel actually
/// uses):
///   FPU MMX SSE SSE2  — part of x86_64; needed by the FPU init +
///                       any SSE codegen the compiler emits
///   TSC               — used by every deadline / calibration loop
///   MSR               — every MSR read in the codebase
///   APIC              — the entire interrupt path
///   PAE               — required for long mode anyway
///   NX                — paging.cpp sets EFER.NXE; without NX, that
///                       write #GPs the kernel before main() returns
///   LongMode          — always set on the CPU we run on; the gate
///                       is here for symmetry + future cross-arch
///                       work
///
/// Optional-but-recommended features (SMEP, SMAP, RDRAND/RDSEED,
/// AES-NI, x2APIC handling) are NOT gated here — the kernel adapts
/// at the call sites. Anything that is "we assume it" lives here.
[[noreturn]] void CpuMinimumFeatureGateFail(const char* missing);
void CpuMinimumFeatureGate();

} // namespace duetos::arch
