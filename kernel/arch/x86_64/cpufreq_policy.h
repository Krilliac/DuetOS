#pragma once

#include "util/types.h"

/*
 * DuetOS -- autonomous performance policy (`cpufreq=auto`).
 *
 * Hands frequency selection to the hardware (Intel HWP, AMD CPPC) and tells
 * it one thing: how to weigh energy against performance. No ratio, P-state
 * index or voltage is ever chosen here.
 *
 * The logic is a template over the MSR accessor so that
 * tests/host/test_cpufreq_policy.cpp runs it against recorded register
 * tables and sees every write. The kernel instance, the boot flag and the
 * broadcast live in cpufreq_ctl.cpp.
 *
 * Sources: Intel SDM Vol. 3B "Hardware-Controlled Performance States";
 * Linux drivers/cpufreq/{intel_pstate,amd-pstate}.c and asm/msr-index.h.
 */

namespace duetos::arch::cpufreq_policy
{

enum class EnergyPolicy : u8
{
    Performance = 0,
    Balanced,
    PowerSave,
};

enum class Mechanism : u8
{
    None = 0,
    IntelHwp,
    AmdCppc,
};

enum class Outcome : u8
{
    Applied = 0,
    FlagOff,     // booted without `cpufreq=auto`
    Unsupported, // the part has neither HWP with a preference field nor CPPC
    ReadFailed,  // advertised, but a register did not read
    WriteFailed, // the write faulted and was recovered
    NotVerified, // read-back disagreed
};

/// CPUID facts the choice is made from.
struct PolicyCpuid
{
    bool intel;
    bool amd;
    u32 leaf6_eax;        // [7] HWP, [10] HWP energy preference
    u32 leaf80000008_ebx; // [27] CPPC in MSRs
};

/// Live state of one CPU, reads only.
struct PolicyState
{
    Mechanism mechanism;
    bool enabled;  // the hardware is choosing the frequency
    bool readable; // `epp` / `lowest` / `highest` are real
    u8 epp;        // 0 = performance .. 255 = energy
    u8 lowest;
    u8 highest;
};

inline constexpr u32 kMsrPmEnable = 0x770;
inline constexpr u32 kMsrHwpCapabilities = 0x771;
inline constexpr u32 kMsrHwpRequest = 0x774;
inline constexpr u32 kMsrAmdCppcCap1 = 0xC00102B0;
inline constexpr u32 kMsrAmdCppcEnable = 0xC00102B1;
inline constexpr u32 kMsrAmdCppcRequest = 0xC00102B3;

constexpr Mechanism PolicyMechanism(const PolicyCpuid& c)
{
    (void)c;
    return Mechanism::None;
}

constexpr u8 PolicyEpp(EnergyPolicy policy)
{
    (void)policy;
    return 0x80;
}

/// Read one CPU's state. Never writes.
template <typename Msr> PolicyState PolicyRead(Msr& msr, const PolicyCpuid& cpuid)
{
    (void)msr;
    PolicyState s{};
    s.mechanism = PolicyMechanism(cpuid);
    return s;
}

/// Bring the calling CPU to `policy`. Touches no register unless `flag_on`.
template <typename Msr> Outcome PolicyApply(Msr& msr, const PolicyCpuid& cpuid, EnergyPolicy policy, bool flag_on)
{
    (void)msr;
    (void)cpuid;
    (void)policy;
    return flag_on ? Outcome::Unsupported : Outcome::FlagOff;
}

} // namespace duetos::arch::cpufreq_policy
