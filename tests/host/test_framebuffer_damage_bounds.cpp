// tests/host/test_framebuffer_damage_bounds.cpp
//
// FramebufferEndCompose copies the rows of the damage rectangle between
// buffers that end exactly at the last pixel. A rectangle that reaches past
// the surface must be cut to it, not followed. The primitives clip what they
// add, so only a torn update makes such a rectangle; the test sets one.
#include "framebuffer_surface_fixture.h"

using namespace fbtest;
using namespace duetos::drivers::video;

namespace
{
DamageRect g_told{};

void EndWith(u32 x, u32 y, u32 w, u32 h, bool keep_snapshot)
{
    Surface s(256, 128, 0, {32, false, true});
    FramebufferSetPresentHook(
        [](const DamageRect& d)
        {
            if (d.valid)
                g_told = d;
        });
    FramebufferBeginCompose();
    FramebufferClear(0x00111111);
    FramebufferEndCompose();
    FramebufferPresent();
    if (!keep_snapshot)
        FramebufferDropSnapshot();
    FramebufferBeginCompose();
    FramebufferClear(0x00222222);
    g_damage = DamageRect{x, y, w, h, true};
    g_told = DamageRect{};
    FramebufferEndCompose();
    FramebufferPresent();
    EXPECT_TRUE(g_told.x <= 256u && g_told.w <= 256u - g_told.x);
    EXPECT_TRUE(g_told.y <= 128u && g_told.h <= 128u - g_told.y);
    if (x < 256 && y < 128)
        EXPECT_EQ(s.At(255, 127), 0x00222222u);
    FramebufferSetPresentHook(nullptr);
}
} // namespace

int main()
{
    duetos_host_test::SimdHostSetLevel(duetos_host_test::SimdHostLevel::Sse2, ~0ULL);
    for (const bool keep : {true, false})
    {
        EndWith(0, 0, 256, 128, keep);
        EndWith(0, 0, 257, 128, keep);
        EndWith(0, 0, 256, 129, keep);
        EndWith(0, 0, 285, 197, keep);
        EndWith(200, 100, 0xFFFFFFFFu, 0xFFFFFFFFu, keep);
        EndWith(256, 128, 1, 1, keep);
        EndWith(0xFFFFFFFFu, 0xFFFFFFFFu, 2, 2, keep);
    }
    return ::duetos_host_test::finish_main("framebuffer_damage_bounds");
}
