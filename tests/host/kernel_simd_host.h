// tests/host/kernel_simd_host.h
//
// Host side of KernelSimdBegin / KernelSimdEnd (kernel/arch/x86_64/fpu.h):
// the compositor's row loops run unchanged in the hosted tests, and a test
// chooses the vector level they get. The host saves its own vector state, so
// a section here only counts and checks its nesting.

#pragma once

#include "util/types.h"

namespace duetos_host_test
{

enum class SimdHostLevel : duetos::u8
{
    None = 0,
    Sse2 = 1,
    Avx2 = 2,
};

struct SimdHostStats
{
    duetos::u64 begins;
    duetos::u64 refusals;
    duetos::u64 ends;
};

/// The best level this CPU can run.
SimdHostLevel SimdHostBest();

/// Level the next sections get. `None` makes Begin refuse, as it does in an
/// interrupt. After `granted_sections` sections every Begin refuses.
void SimdHostSetLevel(SimdHostLevel level, duetos::u64 granted_sections = ~0ULL);

SimdHostStats SimdHostStatsRead();
void SimdHostStatsReset();

} // namespace duetos_host_test
