// SPDX-License-Identifier: MIT
//
// Host tests for `[boot-report]` accounting so void `DUETOS_BOOT_SELFTEST`
// failures firing `ProbeId::kBootSelftestFail` can never produce a false-green
// `fail=0` / `result=pass`.

#include "host_test_helper.h"

#include "diag/boot_report_verdict.h"

namespace
{

using duetos::u32;
using duetos::u64;
using duetos::diag::BootReportResultString;
using duetos::diag::BootReportSummary;
using duetos::diag::SummarizeBootReport;

void TestCleanBootPasses()
{
    const BootReportSummary s = SummarizeBootReport(/*initcall_pass=*/69u, /*initcall_fail=*/0u,
                                                    /*selftest_probe_fails=*/0u);
    EXPECT_EQ(s.selftest_pass, 69u);
    EXPECT_EQ(s.selftest_fail, 0u);
    EXPECT_TRUE(s.passed);
    EXPECT_STREQ(BootReportResultString(s), "pass");
}

void TestProbeFailFlipsBootReportRed()
{
    // Exact regression shape: every Initcall returned Ok (69 pass, 0 fail),
    // but an out-of-band void DUETOS_BOOT_SELFTEST failed and fired
    // ProbeId::kBootSelftestFail once.
    const BootReportSummary s = SummarizeBootReport(/*initcall_pass=*/69u, /*initcall_fail=*/0u,
                                                    /*selftest_probe_fails=*/1u);
    EXPECT_EQ(s.selftest_pass, 69u);
    EXPECT_EQ(s.selftest_fail, 1u);
    EXPECT_FALSE(s.passed);
    EXPECT_STREQ(BootReportResultString(s), "fail");
}

void TestCombinesInitcallAndProbeFailures()
{
    const BootReportSummary s = SummarizeBootReport(/*initcall_pass=*/67u, /*initcall_fail=*/2u,
                                                    /*selftest_probe_fails=*/3u);
    EXPECT_EQ(s.selftest_pass, 67u);
    EXPECT_EQ(s.selftest_fail, 5u);
    EXPECT_FALSE(s.passed);
    EXPECT_STREQ(BootReportResultString(s), "fail");
}

void TestSaturatesWithoutWraparound()
{
    const BootReportSummary wrap = SummarizeBootReport(0u, 0u, 0x100000000ULL);
    EXPECT_EQ(wrap.selftest_fail, 0xFFFFFFFFu);
    EXPECT_FALSE(wrap.passed);
    EXPECT_STREQ(BootReportResultString(wrap), "fail");

    const BootReportSummary max64 = SummarizeBootReport(10u, 5u, ~0ULL);
    EXPECT_EQ(max64.selftest_fail, 0xFFFFFFFFu);
    EXPECT_FALSE(max64.passed);
    EXPECT_STREQ(BootReportResultString(max64), "fail");
}

} // namespace

int main()
{
    TestCleanBootPasses();
    TestProbeFailFlipsBootReportRed();
    TestCombinesInitcallAndProbeFailures();
    TestSaturatesWithoutWraparound();
    return duetos_host_test::finish_main("test_boot_report_verdict");
}
