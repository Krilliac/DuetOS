// Hosted behavioral test for FL-x86-rflags-nt-exceptions against
// kernel/diag/runtime_checker.h predicates and verbatim CheckSyscallMsrs() /
// HealSyscallMsrs() extracted from kernel/diag/runtime_checker.cpp.

#include "host_test_helper.h"

#include "diag/runtime_checker.h"

#include <map>
#include <vector>

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{

namespace
{

constexpr u32 kMsrIa32SysenterCs = 0x174;
constexpr u32 kMsrIa32SysenterEip = 0x176;
constexpr u32 kMsrIa32Star = 0xC0000081;
constexpr u32 kMsrIa32Lstar = 0xC0000082;
constexpr u32 kMsrIa32Cstar = 0xC0000083;
constexpr u32 kMsrIa32Sfmask = kRuntimeCheckerMsrIa32Sfmask;

u64 g_baseline_lstar = 0;
u64 g_baseline_star = 0;
u64 g_baseline_cstar = 0;
u64 g_baseline_sfmask = 0;
u64 g_baseline_sysenter_eip = 0;
u64 g_baseline_sysenter_cs = 0;

std::map<u32, u64> g_msrs;
u32 g_sticky_msr = 0u;
std::vector<HealthIssue> g_reported;

u64 ReadMsr(u32 msr)
{
    auto it = g_msrs.find(msr);
    return (it == g_msrs.end()) ? 0ULL : it->second;
}

void WriteMsr(u32 msr, u64 val)
{
    if (msr == g_sticky_msr)
        return; // simulate read-only / hijacked hardware latch refusing heal
    g_msrs[msr] = val;
}

void Report(HealthIssue issue)
{
    g_reported.push_back(issue);
}

#include "w8_rc_heal_syscall_msrs.inc"
#include "w8_rc_check_syscall_msrs.inc"

void ResetMsrs(u64 sfmask_base)
{
    g_sticky_msr = 0u;
    g_reported.clear();
    g_baseline_lstar = 0xFFFFFFFF80100000ULL;
    g_baseline_star = 0x001B000800000000ULL;
    g_baseline_cstar = 0xFFFFFFFF80100200ULL;
    g_baseline_sfmask = sfmask_base;
    g_baseline_sysenter_eip = 0xFFFFFFFF80100400ULL;
    g_baseline_sysenter_cs = 0x0008ULL;
    g_msrs[kMsrIa32Lstar] = g_baseline_lstar;
    g_msrs[kMsrIa32Star] = g_baseline_star;
    g_msrs[kMsrIa32Cstar] = g_baseline_cstar;
    g_msrs[kMsrIa32Sfmask] = g_baseline_sfmask;
    g_msrs[kMsrIa32SysenterEip] = g_baseline_sysenter_eip;
    g_msrs[kMsrIa32SysenterCs] = g_baseline_sysenter_cs;
}

} // namespace

} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::core;

constexpr u64 kNormalSfmask = (1ULL << 9) | (1ULL << 10) | (1ULL << 8) | (1ULL << 14) | (1ULL << 18);

void TestPureSfmaskPredicates()
{
    EXPECT_EQ(kRuntimeCheckerMsrIa32Sfmask, 0xC0000084u);
    EXPECT_EQ(kRuntimeCheckerRflagsNtBit, 1ULL << 14);
    EXPECT_TRUE(RuntimeCheckerSfmaskIntact(kNormalSfmask, kNormalSfmask));
    // Clearing NT bit (1 << 14) must be detected.
    EXPECT_FALSE(RuntimeCheckerSfmaskIntact(kNormalSfmask, kNormalSfmask & ~kRuntimeCheckerRflagsNtBit));
    // Clearing AC or setting an unexpected bit must be detected.
    EXPECT_FALSE(RuntimeCheckerSfmaskIntact(kNormalSfmask, kNormalSfmask & ~(1ULL << 18)));
    EXPECT_FALSE(RuntimeCheckerSfmaskIntact(kNormalSfmask, kNormalSfmask | 1ULL));
    // Compromised early-boot baseline missing NT must fail until healed to baseline | NT.
    const u64 no_nt = kNormalSfmask & ~kRuntimeCheckerRflagsNtBit;
    EXPECT_FALSE(RuntimeCheckerSfmaskIntact(no_nt, no_nt));
    EXPECT_EQ(RuntimeCheckerSfmaskHealValue(no_nt), kNormalSfmask);
    EXPECT_TRUE(RuntimeCheckerSfmaskIntact(no_nt, RuntimeCheckerSfmaskHealValue(no_nt)));
}

void TestCheckAndHealSfmaskDrift()
{
    ResetMsrs(kNormalSfmask);
    EXPECT_TRUE(CheckSyscallMsrs());
    EXPECT_EQ(g_reported.size(), 0u);

    // Tamper IA32_SFMASK by clearing RFLAGS.NT (bit 14).
    g_msrs[kMsrIa32Sfmask] = kNormalSfmask & ~kRuntimeCheckerRflagsNtBit;
    EXPECT_FALSE(CheckSyscallMsrs());
    EXPECT_EQ(g_reported.size(), 1u);
    if (!g_reported.empty())
        EXPECT_TRUE(g_reported[0] == HealthIssue::SyscallMsrHijacked);

    // Heal restores IA32_SFMASK with NT set, and the next scan passes cleanly.
    EXPECT_TRUE(HealSyscallMsrs());
    EXPECT_EQ(g_msrs[kMsrIa32Sfmask], kNormalSfmask);
    g_reported.clear();
    EXPECT_TRUE(CheckSyscallMsrs());
    EXPECT_EQ(g_reported.size(), 0u);

    // Compromised baseline lacking NT: scan detects, heal enforces NT=1, next scan passes.
    const u64 no_nt = kNormalSfmask & ~kRuntimeCheckerRflagsNtBit;
    ResetMsrs(no_nt);
    EXPECT_FALSE(CheckSyscallMsrs());
    EXPECT_EQ(g_reported.size(), 1u);
    EXPECT_TRUE(HealSyscallMsrs());
    EXPECT_EQ(g_msrs[kMsrIa32Sfmask], kNormalSfmask);
    g_reported.clear();
    EXPECT_TRUE(CheckSyscallMsrs());
    EXPECT_EQ(g_reported.size(), 0u);
}

void TestHealSyscallMsrsVerifiesAllReadbacks()
{
    const u32 all_msrs[] = {
        kMsrIa32Lstar, kMsrIa32Star, kMsrIa32Cstar, kMsrIa32Sfmask, kMsrIa32SysenterEip, kMsrIa32SysenterCs,
    };
    for (u32 msr : all_msrs)
    {
        ResetMsrs(kNormalSfmask);
        g_msrs[msr] ^= 0x1000ULL;
        g_sticky_msr = msr;
        EXPECT_FALSE(HealSyscallMsrs());
    }
}

} // namespace

int main()
{
    TestPureSfmaskPredicates();
    TestCheckAndHealSfmaskDrift();
    TestHealSyscallMsrsVerifiesAllReadbacks();
    return ::duetos_host_test::finish_main("w8_runtime_checker_sfmask");
}
