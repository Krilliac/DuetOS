// test_gdi32_region_equal_set.cpp - EqualRgn set semantics
// (userland/libs/gdi32/gdi32_region.h, GdiRgnEqual): two rect lists
// that cover the same pixels compare equal regardless of order or how
// the area is split into rects; lists covering different pixels do not.

#include "host_test_helper.h"

#include "../../userland/libs/gdi32/gdi32_region.h"

using namespace duetos_host_test;

int main()
{
    // Same area, different order.
    {
        GdiRgnRect a[2] = {{0, 0, 10, 10}, {20, 0, 30, 10}};
        GdiRgnRect b[2] = {{20, 0, 30, 10}, {0, 0, 10, 10}};
        EXPECT_TRUE(GdiRgnEqual(a, 2, b, 2));
    }
    // Same area, split differently (one rect vs two stacked halves).
    {
        GdiRgnRect whole[1] = {{0, 0, 10, 10}};
        GdiRgnRect halves[2] = {{0, 0, 10, 4}, {0, 4, 10, 10}};
        EXPECT_TRUE(GdiRgnEqual(whole, 1, halves, 2));
        EXPECT_TRUE(GdiRgnEqual(halves, 2, whole, 1));
    }
    // L-shape built two ways (horizontal vs vertical decomposition).
    {
        GdiRgnRect h[2] = {{0, 0, 10, 5}, {0, 5, 5, 10}};
        GdiRgnRect v[2] = {{0, 0, 5, 10}, {5, 0, 10, 5}};
        EXPECT_TRUE(GdiRgnEqual(h, 2, v, 2));
    }
    // Different area: strictly bigger, strictly smaller, same count.
    {
        GdiRgnRect a[1] = {{0, 0, 10, 10}};
        GdiRgnRect bigger[1] = {{0, 0, 10, 11}};
        GdiRgnRect shifted[1] = {{1, 0, 11, 10}};
        GdiRgnRect part[2] = {{0, 0, 10, 4}, {0, 4, 9, 10}};
        EXPECT_FALSE(GdiRgnEqual(a, 1, bigger, 1));
        EXPECT_FALSE(GdiRgnEqual(bigger, 1, a, 1));
        EXPECT_FALSE(GdiRgnEqual(a, 1, shifted, 1));
        EXPECT_FALSE(GdiRgnEqual(a, 1, part, 2));
        EXPECT_FALSE(GdiRgnEqual(part, 2, a, 1));
    }
    // Empty lists.
    {
        GdiRgnRect a[1] = {{0, 0, 1, 1}};
        EXPECT_TRUE(GdiRgnEqual(nullptr, 0, nullptr, 0));
        EXPECT_FALSE(GdiRgnEqual(a, 1, nullptr, 0));
        EXPECT_FALSE(GdiRgnEqual(nullptr, 0, a, 1));
    }
    return duetos_host_test::finish_main("gdi32_region_equal_set");
}
