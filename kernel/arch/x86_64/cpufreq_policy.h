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
    bool window_unset; // AMD: the request still has its reset maximum of 0
};

inline constexpr u32 kMsrPmEnable = 0x770;
inline constexpr u32 kMsrHwpCapabilities = 0x771;
inline constexpr u32 kMsrHwpRequest = 0x774;
inline constexpr u32 kMsrAmdCppcCap1 = 0xC00102B0;
inline constexpr u32 kMsrAmdCppcEnable = 0xC00102B1;
inline constexpr u32 kMsrAmdCppcRequest = 0xC00102B3;

/// The bits mean something only on their own vendor's parts. HWP without the
/// preference field is left alone: writing bits 31:24 would fault there.
constexpr Mechanism PolicyMechanism(const PolicyCpuid& c)
{
    constexpr u32 kHwpWithPreference = (1u << 7) | (1u << 10);
    if (c.intel && (c.leaf6_eax & kHwpWithPreference) == kHwpWithPreference)
        return Mechanism::IntelHwp;
    if (c.amd && (c.leaf80000008_ebx & (1u << 27)) != 0u)
        return Mechanism::AmdCppc;
    return Mechanism::None;
}

/// The preference byte, same scale on both vendors. Linux calls these
/// `performance`, `balance_performance` and `balance_power`; its lowest step
/// (255) costs too much responsiveness for something the system picks itself.
constexpr u8 PolicyEpp(EnergyPolicy policy)
{
    switch (policy)
    {
    case EnergyPolicy::Performance:
        return 0x00;
    case EnergyPolicy::PowerSave:
        return 0xC0;
    case EnergyPolicy::Balanced:
        break;
    }
    return 0x80;
}

constexpr u8 RequestEpp(u64 request)
{
    return static_cast<u8>((request >> 24) & 0xFFu); // bits 31:24 on both vendors
}

/// AMD: 7:0 maximum, 15:8 minimum. After reset both are 0.
constexpr bool AmdRequestWindowUnset(u64 request)
{
    return (request & 0xFFu) == 0u;
}

/// Whether a CPU in this state still holds what PolicyApply set. The
/// preference byte alone does not say so: Performance is 0, and so is an AMD
/// request after reset, which holds the core at its slowest.
constexpr bool PolicyHolds(const PolicyState& s, EnergyPolicy policy)
{
    return s.enabled && s.readable && s.epp == PolicyEpp(policy) && !s.window_unset;
}

/// Read one CPU's state. Never writes.
template <typename Msr> PolicyState PolicyRead(Msr& msr, const PolicyCpuid& cpuid)
{
    PolicyState s{};
    s.mechanism = PolicyMechanism(cpuid);
    if (s.mechanism == Mechanism::None)
        return s;

    const bool intel = s.mechanism == Mechanism::IntelHwp;
    u64 enable = 0;
    if (!msr.Read(intel ? kMsrPmEnable : kMsrAmdCppcEnable, &enable))
        return s;
    s.enabled = (enable & 1u) != 0u;
    // Intel's other HWP registers fault until HWP is on.
    if (intel && !s.enabled)
        return s;
    u64 caps = 0;
    u64 request = 0;
    if (!msr.Read(intel ? kMsrHwpCapabilities : kMsrAmdCppcCap1, &caps) ||
        !msr.Read(intel ? kMsrHwpRequest : kMsrAmdCppcRequest, &request))
        return s;
    // Intel: highest 7:0, lowest 31:24. AMD: the other way round.
    const u8 low_byte = static_cast<u8>(caps & 0xFFu);
    const u8 high_byte = static_cast<u8>((caps >> 24) & 0xFFu);
    s.lowest = intel ? high_byte : low_byte;
    s.highest = intel ? low_byte : high_byte;
    s.epp = RequestEpp(request);
    s.window_unset = !intel && AmdRequestWindowUnset(request);
    s.readable = true;
    return s;
}

namespace detail
{

/// Write and read back. An unchanged register is left alone.
template <typename Msr> Outcome WriteChecked(Msr& msr, u32 reg, u64 current, u64 want)
{
    if (current == want)
        return Outcome::Applied;
    if (!msr.Write(reg, want))
        return Outcome::WriteFailed;
    u64 now = 0;
    if (!msr.Read(reg, &now) || now != want)
        return Outcome::NotVerified;
    return Outcome::Applied;
}

} // namespace detail

/// Bring the calling CPU to `policy`: switch the mechanism on if firmware left
/// it off, then set the preference byte. The only registers written are the
/// two enables and the two requests, and none without `flag_on`. The enables
/// stay set until reset, so everything that can be checked first is.
template <typename Msr> Outcome PolicyApply(Msr& msr, const PolicyCpuid& cpuid, EnergyPolicy policy, bool flag_on)
{
    if (!flag_on)
        return Outcome::FlagOff;
    const Mechanism mechanism = PolicyMechanism(cpuid);
    if (mechanism == Mechanism::None)
        return Outcome::Unsupported;

    const bool intel = mechanism == Mechanism::IntelHwp;
    const u32 enable_reg = intel ? kMsrPmEnable : kMsrAmdCppcEnable;
    const u32 request_reg = intel ? kMsrHwpRequest : kMsrAmdCppcRequest;

    u64 enable = 0;
    if (!msr.Read(enable_reg, &enable))
        return Outcome::ReadFailed;

    u8 lowest = 0;
    u8 highest = 0;
    if (!intel)
    {
        // Readable with CPPC off, so a part that reports no usable window is
        // refused before the enable.
        u64 caps = 0;
        if (!msr.Read(kMsrAmdCppcCap1, &caps))
            return Outcome::ReadFailed;
        lowest = static_cast<u8>(caps & 0xFFu);
        highest = static_cast<u8>((caps >> 24) & 0xFFu);
        if (lowest == 0u || highest <= lowest)
            return Outcome::ReadFailed;
    }

    const Outcome enabled = detail::WriteChecked(msr, enable_reg, enable, enable | 1u);
    if (enabled != Outcome::Applied)
        return enabled;

    u64 request = 0;
    if (!msr.Read(request_reg, &request))
        return Outcome::ReadFailed;
    u64 want = (request & ~(0xFFull << 24)) | (static_cast<u64>(PolicyEpp(policy)) << 24);
    // A maximum of 0 would hold the core at its slowest; open the part's own
    // full window, desired 0.
    if (!intel && AmdRequestWindowUnset(request))
        want = (want & ~0xFFFFFFull) | highest | (static_cast<u64>(lowest) << 8);
    return detail::WriteChecked(msr, request_reg, request, want);
}

} // namespace duetos::arch::cpufreq_policy
