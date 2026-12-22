// tests/host/test_shadow_atlas.cpp
//
// Hosted unit tests for the soft-shadow falloff curve in
// kernel/drivers/video/shadow_falloff.h.
//
// The falloff math is pure (one integer-only constexpr function on
// (x, y) → alpha), so the curve's invariants — origin == 255, edge ==
// 0, monotonic along an axis, rotationally symmetric within ±1 LSB —
// can be exercised in milliseconds without booting QEMU. This test
// fails until Task 5 lands the shadow_falloff.h header.

#include "host_test_helper.h"

#include <cstdlib> // std::abs(int)

#include "drivers/video/backdrop_blur.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/shadow_falloff.h"

using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::drivers::video::AaCircleFillCoverage;
using duetos::drivers::video::AaCircleStrokeCoverage;
using duetos::drivers::video::AaIsqrtU64;
using duetos::drivers::video::AaRoundFillCoverage;
using duetos::drivers::video::AaRoundStrokeCoverage;
using duetos::drivers::video::RoundedCornerRowInset;
using duetos::drivers::video::ShadowFalloffAlpha;

int main()
{
    // Keep these coordinates runtime-observable so MSVC's /W4 does not
    // diagnose the assertion macro's branch as a constant condition.
    volatile int zero = 0;
    volatile int edge = 32;

    // ----- alpha at origin (corner of the 32×32 atlas) is full -----
    EXPECT_EQ(ShadowFalloffAlpha(zero, zero), 255);

    // ----- alpha at the atlas edge (32, 0) has decayed to 0 -----
    EXPECT_EQ(ShadowFalloffAlpha(edge, zero), 0);

    // ----- alpha at the diagonal corner (32, 32) is 0 -----
    // (32, 32) is sqrt(2048) ≈ 45 px from origin — well beyond the
    // 32-px radius where the curve clamps to 0.
    EXPECT_EQ(ShadowFalloffAlpha(edge, edge), 0);

    // ----- alpha is monotonically non-increasing along x -----
    {
        int prev = 256; // start above max so 255 at x=0 still passes
        for (int x = 0; x <= 32; ++x)
        {
            const int a = ShadowFalloffAlpha(x, 0);
            EXPECT_TRUE(a <= prev);
            prev = a;
        }
    }

    // ----- alpha is monotonically non-increasing along y too -----
    {
        int prev = 256;
        for (int y = 0; y <= 32; ++y)
        {
            const int a = ShadowFalloffAlpha(0, y);
            EXPECT_TRUE(a <= prev);
            prev = a;
        }
    }

    // ----- rotationally symmetric: f(x, y) == f(y, x) within ±1 -----
    // ±1 tolerance is the irreducible cost of an integer-only isqrt
    // — different rounding at the same Euclidean distance.
    EXPECT_TRUE(std::abs(ShadowFalloffAlpha(8, 0) - ShadowFalloffAlpha(0, 8)) <= 1);
    EXPECT_TRUE(std::abs(ShadowFalloffAlpha(20, 5) - ShadowFalloffAlpha(5, 20)) <= 1);
    EXPECT_TRUE(std::abs(ShadowFalloffAlpha(12, 16) - ShadowFalloffAlpha(16, 12)) <= 1);

    // ----- Integer Q8 AA helpers in framebuffer.h -----
    EXPECT_EQ(AaIsqrtU64(0ULL), 0U);
    EXPECT_EQ(AaIsqrtU64(1ULL), 1U);
    EXPECT_EQ(AaIsqrtU64(256ULL * 256ULL), 256U);
    EXPECT_EQ(AaIsqrtU64(65536ULL * 100ULL), 2560U); // sqrt(100) in Q8 == 10.0

    // Rounded-rect fill coverage: `(col, row)` is the outer-corner offset
    // (`0 <= col, row <= r1`, `r1 = radius - 1`). Exact opaque interior matches
    // `RoundedCornerRowInset`, smooth partial AA fringe lives in `(r1, r1 + 1)`,
    // and outer corner `(0, 0)` is strictly 0 once `2 * r1^2 >= (r1 + 1)^2`
    // (`radius >= 4`).
    for (u32 radius = 2U; radius <= 16U; ++radius)
    {
        const u32 r1 = radius - 1U;
        for (u32 row = 0U; row < radius; ++row)
        {
            const u32 inset = RoundedCornerRowInset(radius, row);
            for (u32 col = 0U; col < radius; ++col)
            {
                const u8 cov = AaRoundFillCoverage(col, row, r1);
                if (col >= inset)
                {
                    EXPECT_EQ(cov, static_cast<u8>(255U));
                }
                else
                {
                    EXPECT_TRUE(cov < 255U);
                }
            }
        }
        // Symmetry: cov(dx, dy) == cov(dy, dx).
        EXPECT_EQ(AaRoundFillCoverage(0U, 1U, r1), AaRoundFillCoverage(1U, 0U, r1));
        if (radius >= 4U)
        {
            EXPECT_EQ(AaRoundFillCoverage(0U, 0U, r1), static_cast<u8>(0U));
        }
        else
        {
            const u8 c00 = AaRoundFillCoverage(0U, 0U, r1);
            EXPECT_TRUE(c00 > 0U && c00 < 255U);
        }
    }

    // Rounded-rect stroke coverage: full 255 at straight-edge join points
    // (0, r1) and (r1, 0), symmetric, and 0 beyond 1 px outside the arc.
    for (u32 radius = 2U; radius <= 16U; ++radius)
    {
        const u32 r1 = radius - 1U;
        EXPECT_EQ(AaRoundStrokeCoverage(0U, r1, r1), static_cast<u8>(255U));
        EXPECT_EQ(AaRoundStrokeCoverage(r1, 0U, r1), static_cast<u8>(255U));
        EXPECT_EQ(AaRoundStrokeCoverage(r1 + 1U, 0U, r1), static_cast<u8>(0U));
        EXPECT_EQ(AaRoundStrokeCoverage(0U, 1U, r1), AaRoundStrokeCoverage(1U, 0U, r1));
        if (radius >= 4U)
        {
            EXPECT_EQ(AaRoundStrokeCoverage(0U, 0U, r1), static_cast<u8>(0U));
        }
    }

    // Circle stroke & fill coverage: crisp center, smooth 1px AA edge, 0 outside.
    EXPECT_EQ(AaCircleStrokeCoverage(0U, 10U, 10U), static_cast<u8>(255U));
    EXPECT_EQ(AaCircleStrokeCoverage(10U, 0U, 10U), static_cast<u8>(255U));
    EXPECT_EQ(AaCircleStrokeCoverage(12U, 0U, 10U), static_cast<u8>(0U));
    EXPECT_EQ(AaCircleFillCoverage(0U, 0U, 10U), static_cast<u8>(255U));
    EXPECT_EQ(AaCircleFillCoverage(9U, 0U, 10U), static_cast<u8>(255U));
    EXPECT_TRUE(AaCircleFillCoverage(10U, 0U, 10U) > 0U && AaCircleFillCoverage(10U, 0U, 10U) < 255U);
    EXPECT_EQ(AaCircleFillCoverage(11U, 0U, 10U), static_cast<u8>(0U));

    return ::duetos_host_test::finish_main(__FILE__);
}
