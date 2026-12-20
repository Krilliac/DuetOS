#include "proc/spawn_budget.h"

#include <cstdio>

using duetos::u64;
using duetos::core::DeriveSpawnChildBudgets;

static int g_failures = 0;
#define CHECK(cond)                                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                                \
            ++g_failures;                                                                                              \
        }                                                                                                              \
    } while (0)

int main()
{
    constexpr u64 kTrustedFrames = 65534;
    constexpr u64 kTrustedTicks = 1ULL << 40;
    constexpr u64 kSandboxTicks = 1000;

    auto b = DeriveSpawnChildBudgets(kTrustedFrames, 64, kSandboxTicks, 0);
    CHECK(b.ok && b.frames == 64 && b.ticks == kSandboxTicks);

    // Relay: parent used 990 of 1000 ticks -> child gets 10, not a fresh 1000.
    b = DeriveSpawnChildBudgets(kTrustedFrames, 16384, kSandboxTicks, 990);
    CHECK(b.ok && b.frames == 16384 && b.ticks == 10);

    b = DeriveSpawnChildBudgets(32768, 16384, kTrustedTicks, 0);
    CHECK(b.ok && b.frames == 16384 && b.ticks == kTrustedTicks);
    b = DeriveSpawnChildBudgets(32768, kTrustedFrames, kTrustedTicks, 0);
    CHECK(b.ok && b.frames == 32768);

    CHECK(!DeriveSpawnChildBudgets(kTrustedFrames, 64, kSandboxTicks, kSandboxTicks).ok);
    CHECK(!DeriveSpawnChildBudgets(kTrustedFrames, 64, 0, 0).ok);
    CHECK(!DeriveSpawnChildBudgets(kTrustedFrames, 0, kSandboxTicks, 0).ok);
    CHECK(!DeriveSpawnChildBudgets(0, 64, kSandboxTicks, 0).ok);

    static_assert(DeriveSpawnChildBudgets(65534, 64, 1000, 0).frames == 64);
    static_assert(DeriveSpawnChildBudgets(65534, 64, 1000, 400).ticks == 600);

    if (g_failures == 0)
        std::printf("test_spawn_budget_inherit: PASS\n");
    return g_failures == 0 ? 0 : 1;
}
