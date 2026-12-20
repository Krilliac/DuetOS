// Hosted test (L21a, arch-x86-platform:boottime-alias): after S3 the TSC
// restarts near zero, but the vDSO data page keeps its pre-sleep tsc_base.
// NsAt() clamps `tsc - tsc_base` at 0, so without a re-anchor both vDSO clocks
// freeze at their bases until the TSC overtakes the old base (hours to
// years). vvar_detail::RebaseAfterResume is the pure re-anchor
// mm::VvarResumeRebase publishes after the timekeeper rebase.

#include "host_test_helper.h"

#include "mm/vdso_vvar.h"

using namespace duetos;
using namespace duetos::mm;

namespace
{

constexpr u64 kHz = 2'000'000'000ULL;
constexpr u64 kNsPerSec = 1'000'000'000ULL;

VvarData MakeVvar(u64 tsc_base, u64 mono, u64 real)
{
    VvarData v{};
    v.mode = kVvarModeTsc;
    v.tsc_base = tsc_base;
    v.mono_ns_base = mono;
    v.real_ns_base = real;
    EXPECT_TRUE(vvar_detail::ComputeMultShift(kHz, &v.mult, &v.shift));
    return v;
}

void TestFrozenWithoutRebase()
{
    // Pre-sleep page: TSC base 1e12 (500 s of uptime at 2 GHz).
    const VvarData v = MakeVvar(1'000'000'000'000ULL, 500 * kNsPerSec, 9'000 * kNsPerSec);
    // After S3 the TSC restarted: every reading is below tsc_base. The clamp
    // freezes both clocks at their bases (the defect the rebase fixes).
    EXPECT_EQ(vvar_detail::NsAt(v, 100, false), 500 * kNsPerSec);
    EXPECT_EQ(vvar_detail::NsAt(v, 100 + 5 * kHz, false), 500 * kNsPerSec);
}

void TestRebaseContinues()
{
    const VvarData v = MakeVvar(1'000'000'000'000ULL, 500 * kNsPerSec, 9'000 * kNsPerSec);
    constexpr u64 kSlept = 330 * kNsPerSec;
    constexpr u64 kMonoNow = 501 * kNsPerSec; // the rebased kernel clock at resume
    const VvarData n =
        vvar_detail::RebaseAfterResume(v, /*new_tsc_base=*/100, kMonoNow, /*vvar_mono_at_suspend_ns=*/0, kSlept);

    EXPECT_EQ(n.tsc_base, 100ULL);
    EXPECT_EQ(n.mono_ns_base, kMonoNow);
    EXPECT_EQ(n.mult, v.mult); // rate unchanged
    EXPECT_EQ(n.shift, v.shift);
    EXPECT_EQ(n.mode, kVvarModeTsc);

    // At the re-anchor instant the clocks read the new bases; the realtime
    // pairing (9000 - 500 = 8500 s) is kept and the sleep is added.
    EXPECT_EQ(vvar_detail::NsAt(n, 100, false), kMonoNow);
    EXPECT_EQ(vvar_detail::NsAt(n, 100, true), kMonoNow + 8'500 * kNsPerSec + kSlept);

    // One second of TSC later both advance by exactly one second: the clocks
    // keep running at the rate instead of staying frozen.
    EXPECT_EQ(vvar_detail::NsAt(n, 100 + kHz, false) - kMonoNow, kNsPerSec);
    EXPECT_EQ(vvar_detail::NsAt(n, 100 + kHz, true) - vvar_detail::NsAt(n, 100, true), kNsPerSec);
}

// The vvar rate (arch::TimerTscFrequencyHz) and the kernel clock are
// calibrated separately, so after hours of uptime the vvar MONOTONIC axis can
// be ahead of MonotonicNs by ms to s. Re-anchoring at the kernel clock alone
// stepped vDSO CLOCK_MONOTONIC back by that drift across S3; the rebase
// continues from the larger of the two readings.
void TestRebaseNeverStepsBack()
{
    const VvarData v = MakeVvar(1'000'000'000'000ULL, 500 * kNsPerSec, 9'000 * kNsPerSec);
    // Last vvar reading before the sleep: 2 s of TSC after the base.
    const u64 vvar_at_suspend = vvar_detail::NsAt(v, 1'000'000'000'000ULL + 2 * kHz, false);
    EXPECT_EQ(vvar_at_suspend, 502 * kNsPerSec);
    constexpr u64 kSlept = 60 * kNsPerSec;
    // The kernel clock is 1.5 s behind the vvar axis (accumulated drift).
    const u64 kernel_mono = vvar_at_suspend - 1'500'000'000ULL;
    const VvarData n = vvar_detail::RebaseAfterResume(v, 7, kernel_mono, vvar_at_suspend, kSlept);
    EXPECT_EQ(n.mono_ns_base, vvar_at_suspend);
    EXPECT_TRUE(vvar_detail::NsAt(n, 7, false) >= vvar_at_suspend); // never back
    // The wall pairing (8500 s) and the sleep ride on the chosen base.
    EXPECT_EQ(n.real_ns_base, vvar_at_suspend + 8'500 * kNsPerSec + kSlept);

    // Kernel clock ahead of the vvar axis: continue from the kernel clock.
    const VvarData k = vvar_detail::RebaseAfterResume(v, 7, vvar_at_suspend + 3, vvar_at_suspend, kSlept);
    EXPECT_EQ(k.mono_ns_base, vvar_at_suspend + 3);
}

void TestRebaseSaturatesAndClampsOffset()
{
    // A real base below the mono base (impossible in practice) counts as a
    // zero pairing offset instead of wrapping.
    const VvarData odd = MakeVvar(10, 1'000, 500);
    const VvarData n = vvar_detail::RebaseAfterResume(odd, 0, 2'000, 0, 0);
    EXPECT_EQ(n.real_ns_base, 2'000ULL);

    const VvarData big = MakeVvar(10, 1, ~u64{0} - 5);
    const VvarData s = vvar_detail::RebaseAfterResume(big, 0, 1'000, 0, 1'000);
    EXPECT_EQ(s.real_ns_base, ~u64{0});
}

} // namespace

int main()
{
    TestFrozenWithoutRebase();
    TestRebaseContinues();
    TestRebaseNeverStepsBack();
    TestRebaseSaturatesAndClampsOffset();
    return duetos_host_test::finish_main("vvar_resume_l21a");
}
