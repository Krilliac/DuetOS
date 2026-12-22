// tests/host/kernel_simd_host.cpp - see kernel_simd_host.h.

#include "kernel_simd_host.h"

#include "arch/x86_64/fpu.h"

#include <cstdio>
#include <cstdlib>

namespace
{

duetos_host_test::SimdHostLevel g_level = duetos_host_test::SimdHostLevel::None;
duetos::u64 g_granted = ~0ULL;
duetos_host_test::SimdHostStats g_stats{};
bool g_active = false;

} // namespace

namespace duetos_host_test
{

SimdHostLevel SimdHostBest()
{
    return __builtin_cpu_supports("avx2") ? SimdHostLevel::Avx2 : SimdHostLevel::Sse2;
}

void SimdHostSetLevel(SimdHostLevel level, duetos::u64 granted_sections)
{
    g_level = level;
    g_granted = granted_sections;
}

SimdHostStats SimdHostStatsRead()
{
    return g_stats;
}

void SimdHostStatsReset()
{
    g_stats = SimdHostStats{};
}

} // namespace duetos_host_test

namespace duetos::arch
{

KernelSimdLevel KernelSimdBegin()
{
    if (g_active)
    {
        std::fprintf(stderr, "FAIL nested KernelSimdBegin\n");
        std::abort();
    }
    if (g_level == duetos_host_test::SimdHostLevel::None || g_granted == 0)
    {
        ++g_stats.refusals;
        return KernelSimdLevel::None;
    }
    --g_granted;
    ++g_stats.begins;
    g_active = true;
    return static_cast<KernelSimdLevel>(g_level);
}

void KernelSimdEnd()
{
    if (!g_active)
    {
        std::fprintf(stderr, "FAIL KernelSimdEnd without Begin\n");
        std::abort();
    }
    ++g_stats.ends;
    g_active = false;
}

} // namespace duetos::arch
