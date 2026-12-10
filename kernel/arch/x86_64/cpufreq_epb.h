#pragma once

#include "util/types.h"

/*
 * DuetOS -- IA32_ENERGY_PERF_BIAS (EPB) pure math.
 *
 * EPB (MSR 0x1B0) is the architectural, non-HWP energy-vs-performance
 * hint: bits 3:0 carry 0 (maximum performance) .. 15 (maximum energy
 * saving); bits 63:4 are reserved and preserved by every write here.
 * Presence is CPUID.06H:ECX[3] (Intel SDM Vol. 3B §15.3.4, "Energy/
 * Performance Bias"). It works whether or not firmware enabled HWP, which
 * is what makes it the preference knob for parts left on the legacy
 * PERF_CTL path.
 *
 * Named levels follow Linux arch/x86/kernel/cpu/intel_epb.c (the sysfs
 * `energy_perf_bias` attribute): performance=0, balance-performance=4,
 * normal=6, balance-power=8, power=15. The setter accepts those names or a
 * decimal 0..15, like the sysfs file.
 *
 * Freestanding (no kernel globals) so tests/host/test_cpufreq_epb.cpp runs
 * the exact kernel logic under ASan + UBSan. The MSR access itself lives in
 * cpufreq_ctl.cpp.
 */

namespace duetos::arch::cpufreq_epb
{

inline constexpr u32 kCpuid6EcxEpb = 1u << 3;
inline constexpr u8 kEpbMax = 15u;
inline constexpr u64 kEpbFieldMask = 0xFull;

inline constexpr u8 kEpbPerformance = 0u;
inline constexpr u8 kEpbBalancePerformance = 4u;
inline constexpr u8 kEpbNormal = 6u;
inline constexpr u8 kEpbBalancePower = 8u;
inline constexpr u8 kEpbPower = 15u;

constexpr bool EpbSupported(u32 cpuid6_ecx)
{
    return (cpuid6_ecx & kCpuid6EcxEpb) != 0u;
}

constexpr u8 EpbFromMsr(u64 msr_value)
{
    return static_cast<u8>(msr_value & kEpbFieldMask);
}

/// Splice `epb` (must be <= 15; callers refuse larger values instead of
/// masking them) into the current MSR value, preserving reserved 63:4.
constexpr u64 EpbWithValue(u64 current, u8 epb)
{
    return (current & ~kEpbFieldMask) | (static_cast<u64>(epb) & kEpbFieldMask);
}

namespace detail
{
constexpr bool StrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    u32 i = 0;
    while (a[i] != '\0' && a[i] == b[i])
        ++i;
    return a[i] == b[i];
}
} // namespace detail

/// Parse a sysfs-style value: a named level or decimal 0..15 (no sign, no
/// leading '+', at most two digits). False on anything else, leaving
/// `*out` untouched.
constexpr bool EpbParse(const char* s, u8* out)
{
    if (s == nullptr || out == nullptr || s[0] == '\0')
        return false;
    struct Named
    {
        const char* name;
        u8 value;
    };
    constexpr Named kNames[] = {
        {"performance", kEpbPerformance},
        {"balance-performance", kEpbBalancePerformance},
        {"normal", kEpbNormal},
        {"balance-power", kEpbBalancePower},
        {"power", kEpbPower},
    };
    for (const Named& n : kNames)
    {
        if (detail::StrEq(s, n.name))
        {
            *out = n.value;
            return true;
        }
    }
    u32 v = 0;
    u32 i = 0;
    for (; s[i] != '\0'; ++i)
    {
        if (i >= 2u || s[i] < '0' || s[i] > '9')
            return false;
        v = v * 10u + static_cast<u32>(s[i] - '0');
    }
    if (v > kEpbMax)
        return false;
    *out = static_cast<u8>(v);
    return true;
}

/// Name of an exact named level, or nullptr for an in-between value.
constexpr const char* EpbName(u8 epb)
{
    switch (epb)
    {
    case kEpbPerformance:
        return "performance";
    case kEpbBalancePerformance:
        return "balance-performance";
    case kEpbNormal:
        return "normal";
    case kEpbBalancePower:
        return "balance-power";
    case kEpbPower:
        return "power";
    default:
        return nullptr;
    }
}

} // namespace duetos::arch::cpufreq_epb
