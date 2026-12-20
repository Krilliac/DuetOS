// Hosted test: PE-compat battery row gating (kernel/proc/pe_compat_gate.h,
// used by kernel/proc/ring3_smoke.cpp StartRing3SmokeTask). opus-sec-authz:2.
#include "proc/pe_compat_gate.h"

#include <cstdio>

using duetos::core::PeCompatGate;
using duetos::core::PeCompatRowEnabled;
using duetos::core::PeCompatRunContext;

namespace
{
constexpr PeCompatRunContext kBareMetalDefault{false, true, false}; // normal boot, no smoke=
constexpr PeCompatRunContext kEmuDefault{true, true, false};
constexpr PeCompatRunContext kBareMetalRing3{false, false, true};
constexpr PeCompatRunContext kEmuRing3{true, false, true};

// The reported hole: a normal bare-metal boot must never run a volume image.
static_assert(!PeCompatRowEnabled(PeCompatGate::Always, true, kBareMetalDefault));
static_assert(!PeCompatRowEnabled(PeCompatGate::Always, true, kEmuDefault));
static_assert(!PeCompatRowEnabled(PeCompatGate::Always, true, kBareMetalRing3));
static_assert(PeCompatRowEnabled(PeCompatGate::Always, true, kEmuRing3));
static_assert(!PeCompatRowEnabled(PeCompatGate::BareMetal, true, kBareMetalDefault));
static_assert(!PeCompatRowEnabled(PeCompatGate::ProfileNone, true, kBareMetalDefault));

// Embedded rows keep their existing semantics.
static_assert(PeCompatRowEnabled(PeCompatGate::Always, false, kBareMetalDefault));
static_assert(PeCompatRowEnabled(PeCompatGate::Always, false, kEmuRing3));
static_assert(PeCompatRowEnabled(PeCompatGate::BareMetal, false, kBareMetalDefault));
static_assert(!PeCompatRowEnabled(PeCompatGate::BareMetal, false, kEmuRing3));
static_assert(PeCompatRowEnabled(PeCompatGate::ProfileNone, false, kEmuDefault));
static_assert(!PeCompatRowEnabled(PeCompatGate::ProfileNone, false, kEmuRing3));
} // namespace

int main()
{
    int failures = 0;
    int checks = 0;
    const PeCompatRunContext contexts[] = {kBareMetalDefault, kEmuDefault, kBareMetalRing3, kEmuRing3};
    const PeCompatGate gates[] = {PeCompatGate::Always, PeCompatGate::BareMetal, PeCompatGate::ProfileNone};
    for (const auto& ctx : contexts)
    {
        for (const auto gate : gates)
        {
            const bool want = ctx.emulator && ctx.explicit_ring3_profile;
            ++checks;
            if (PeCompatRowEnabled(gate, true, ctx) != want)
            {
                std::printf("FAIL: disk row gate=%d emu=%d none=%d ring3=%d\n", static_cast<int>(gate), ctx.emulator,
                            ctx.profile_none, ctx.explicit_ring3_profile);
                ++failures;
            }
        }
    }
    if (failures == 0)
        std::printf("test_pe_compat_gate: PASS (%d checks)\n", checks);
    return failures == 0 ? 0 : 1;
}
