// dp21 (DP-21 KPTI, review cycle 3): the user GS-base ceiling
// (arch/x86_64/user_gs_base.h) used by sched::SchedSetUserGsOverride, the
// scheduler's IA32_KERNEL_GS_BASE restore, and the EnterUserMode* stubs.
// isr_common's CPL0 swapgs gate treats a GS base with bit 63 set as the
// kernel's, so no user GS base may ever reach the kernel half.

#include "arch/x86_64/user_gs_base.h"

#include <cstdio>

using namespace duetos;
using namespace duetos::arch;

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

constexpr u64 kTeb = 0x000000007FFDE000ULL;
constexpr u64 kKernelPerCpu = 0xFFFFFFFF8697D590ULL; // shape of a real PerCpu*
constexpr u64 kNonCanonical = 0x0000800000000000ULL;

void TestAllowed()
{
    Expect(UserGsBaseAllowed(0), "0 (no TEB) is allowed");
    Expect(UserGsBaseAllowed(kTeb), "a user TEB VA is allowed");
    Expect(UserGsBaseAllowed(kUserGsBaseCeiling - 1), "the last user-half byte is allowed");
    Expect(!UserGsBaseAllowed(kNonCanonical), "2^47 (non-canonical) is refused");
    Expect(!UserGsBaseAllowed(kKernelPerCpu), "a kernel PerCpu-shaped address is refused");
    Expect(!UserGsBaseAllowed(~u64{0}), "all-ones is refused");
}

void TestResolveResume()
{
    bool refused = true;
    Expect(ResolveResumeUserGsBase(0, 0, refused) == 0 && !refused, "native task: 0, not refused");
    Expect(ResolveResumeUserGsBase(0, kTeb, refused) == kTeb && !refused, "process TEB used without an override");
    Expect(ResolveResumeUserGsBase(kTeb + 0x2000, kTeb, refused) == kTeb + 0x2000 && !refused,
           "per-thread override wins");

    Expect(ResolveResumeUserGsBase(kKernelPerCpu, kTeb, refused) == 0 && refused,
           "kernel-half override is never loaded into KERNEL_GS_BASE");
    Expect(ResolveResumeUserGsBase(0, kKernelPerCpu, refused) == 0 && refused,
           "kernel-half process GS base is never loaded into KERNEL_GS_BASE");
    Expect(ResolveResumeUserGsBase(kNonCanonical, 0, refused) == 0 && refused, "non-canonical override refused");
}

} // namespace

int main()
{
    TestAllowed();
    TestResolveResume();
    if (g_failures != 0)
    {
        std::printf("dp21_user_gs_base: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("dp21_user_gs_base: PASS\n");
    return 0;
}
