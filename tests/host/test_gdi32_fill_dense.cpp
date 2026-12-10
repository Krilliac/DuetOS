// test_gdi32_fill_dense.cpp - a scanline crossed by far more edges than
// the old 64-crossing cap now fills correctly
// (userland/libs/gdi32/gdi32_fill.h, GDI_FILL_MAX_CROSSINGS).

#include "host_test_helper.h"

#include "../../userland/libs/gdi32/gdi32_fill.h"

using namespace duetos_host_test;

namespace
{
struct Counter
{
    int spans;
    int pixels;
};

void CountSpan(void* ctx, int y, int x0, int x1)
{
    (void)y;
    Counter* c = static_cast<Counter*>(ctx);
    ++c->spans;
    c->pixels += x1 - x0;
}
} // namespace

int main()
{
    // A comb: 100 teeth, each tooth is two edges crossing the scanlines
    // 0..19, so every scanline has 200 crossings (> the old cap of 64).
    constexpr int kTeeth = 100;
    constexpr int kPts = kTeeth * 2;
    int xs[kPts];
    int ys[kPts];
    for (int i = 0; i < kTeeth; ++i)
    {
        xs[i * 2] = i * 3;
        ys[i * 2] = 0;
        xs[i * 2 + 1] = i * 3 + 1;
        ys[i * 2 + 1] = 20;
    }
    static GdiFillEdge work[512];
    const int sub_start[1] = {0};
    Counter c{0, 0};
    const int spans = GdiFillPathSpans(xs, ys, kPts, sub_start, 1, GDI_FILL_ALTERNATE, work, 512, CountSpan, &c);
    EXPECT_TRUE(spans > 0);
    EXPECT_EQ(spans, c.spans);
    EXPECT_TRUE(c.pixels > 0);

    // The cap still equals the recorder's point bound, so the edge list
    // of a 512-point path always fits.
    EXPECT_TRUE(GDI_FILL_MAX_CROSSINGS >= 512);

    // More crossings than the cap on one scanline is still reported.
    static int bx[1200];
    static int by[1200];
    for (int i = 0; i < 1200; ++i)
    {
        bx[i] = i;
        by[i] = (i & 1) ? 20 : 0;
    }
    static GdiFillEdge big_work[1300];
    EXPECT_EQ(GdiFillPathSpans(bx, by, 1200, sub_start, 1, GDI_FILL_ALTERNATE, big_work, 1300, CountSpan, &c), -1);

    return finish_main("gdi32_fill_dense");
}
