// dp21 (DP-21 KPTI groundwork): the Meltdown verdict that gates KPTI.
// AMD / Hygon are never affected (with or without IA32_ARCH_CAPABILITIES);
// every other vendor is affected unless ARCH_CAPABILITIES reports RDCL_NO.

#include "arch/x86_64/cpu_mitigations.h"

#include <cstdio>

using duetos::arch::CpuMeltdownAffected;
using duetos::arch::kArchCapRdclNo;

namespace
{

int g_failures = 0;

void Expect(bool cond, const char* what)
{
    if (!cond)
    {
        std::printf("FAIL: %s\n", what);
        ++g_failures;
    }
}

} // namespace

int main()
{
    // AMD parts mostly lack the MSR; the old probe called them vulnerable.
    Expect(!CpuMeltdownAffected("AuthenticAMD", false, 0), "AMD without ARCH_CAPS is not affected");
    Expect(!CpuMeltdownAffected("AuthenticAMD", true, 0), "AMD with ARCH_CAPS (RDCL_NO=0) is not affected");
    Expect(!CpuMeltdownAffected("HygonGenuine", false, 0), "Hygon is not affected");

    Expect(CpuMeltdownAffected("GenuineIntel", false, 0), "Intel without ARCH_CAPS is affected");
    Expect(CpuMeltdownAffected("GenuineIntel", true, 0), "Intel with RDCL_NO=0 is affected");
    Expect(CpuMeltdownAffected("GenuineIntel", true, ~kArchCapRdclNo), "other ARCH_CAPS bits do not clear it");
    Expect(!CpuMeltdownAffected("GenuineIntel", true, kArchCapRdclNo), "Intel with RDCL_NO=1 is not affected");
    Expect(CpuMeltdownAffected("GenuineIntel", false, kArchCapRdclNo), "RDCL_NO only counts when the MSR exists");

    // Unknown / null vendor stays conservative.
    Expect(CpuMeltdownAffected("TCGTCGTCGTCG", false, 0), "unknown vendor is affected");
    Expect(CpuMeltdownAffected(nullptr, false, 0), "null vendor is affected");
    Expect(CpuMeltdownAffected("AuthenticAMX", false, 0), "near-miss vendor string is affected");

    // The kernel builds the vendor from CPUID registers without a NUL.
    const char raw_amd[12] = {'A', 'u', 't', 'h', 'e', 'n', 't', 'i', 'c', 'A', 'M', 'D'};
    Expect(!CpuMeltdownAffected(raw_amd, false, 0), "unterminated 12-byte AMD vendor matches");

    static_assert(!CpuMeltdownAffected("AuthenticAMD", false, 0), "constexpr-evaluable");

    if (g_failures != 0)
    {
        std::printf("dp21_meltdown_detect: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("dp21_meltdown_detect: PASS\n");
    return 0;
}
