#pragma once

#include "util/types.h"

namespace duetos::diag
{

struct BootReportSummary
{
    u32 selftest_pass;
    u32 selftest_fail;
    bool passed;
};

/// Combine initcall registry failures with out-of-band `kBootSelftestFail` probe
/// fires so void `DUETOS_BOOT_SELFTEST(...)` checks can never leave `[boot-report]`
/// showing `fail=0` / `result=pass` after a failure.
[[nodiscard]] constexpr BootReportSummary SummarizeBootReport(u32 initcall_pass, u32 initcall_fail,
                                                              u64 selftest_probe_fails)
{
    const u64 initcall_fail_64 = static_cast<u64>(initcall_fail);
    const u64 total_fail_64 =
        (selftest_probe_fails > (~0ULL - initcall_fail_64)) ? ~0ULL : (initcall_fail_64 + selftest_probe_fails);
    const u32 total_fail = (total_fail_64 > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : static_cast<u32>(total_fail_64);
    return BootReportSummary{
        .selftest_pass = initcall_pass,
        .selftest_fail = total_fail,
        .passed = (total_fail == 0),
    };
}

[[nodiscard]] constexpr const char* BootReportResultString(const BootReportSummary& summary)
{
    return summary.passed ? "pass" : "fail";
}

} // namespace duetos::diag
