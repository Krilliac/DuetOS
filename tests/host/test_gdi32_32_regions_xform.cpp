// tests/host/test_gdi32_32_regions_xform.cpp
//
// Host unit tests for the pure helpers behind the i386 gdi32.dll's
// multi-rect regions, window / viewport transform and brush tiles:
//   - duet_gdi32_rgnset_* (userland/libs/common/duet_gdi32_32_helpers.h):
//     exact YX-banded region algebra, checked against a per-pixel
//     reference for every CombineRgn mode
//   - Duet32RgnStore: the shared rect arena (set / replace / clear /
//     compaction / overflow)
//   - gdi32_32_muldiv_wide and Gdi32_32Axis: the 64-bit-free scaled
//     mapping, checked against 64-bit arithmetic and against the
//     fixed-scale gdi32_32_lp_to_dp forms
//   - gdi32_32_isotropic_fix
//   - gdi32_32_hatch_tile / gdi32_32_dib_tile
//
// The DLL body is compiled out by DUETOS_WAVE25_HOST_TEST.

#include "host_test_helper.h"

#include <atomic>
#include <climits>
#include <cstdint>
#include <cstring>
#include <thread>
#include <vector>

namespace g32
{
#define DUETOS_WAVE25_HOST_TEST 1
#include "../../userland/libs/gdi32_32/gdi32_32.c"
#undef DUETOS_WAVE25_HOST_TEST
} // namespace g32

// EXPECT_TRUE that also leaves the (void) test function on failure, so
// later checks never index a result that is not there.
#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        const bool require_ok = static_cast<bool>(cond);                                                               \
        EXPECT_TRUE(require_ok);                                                                                       \
        if (!require_ok)                                                                                               \
            return;                                                                                                    \
    } while (0)

namespace
{

using g32::Duet32Rect;

constexpr int kGrid = 40;

struct Lcg
{
    std::uint32_t s;
    int next(int n)
    {
        s = s * 1664525u + 1013904223u;
        return static_cast<int>((s >> 8) % static_cast<std::uint32_t>(n));
    }
};

Duet32Rect make_rect(int l, int t, int r, int b)
{
    Duet32Rect rc;
    rc.left = l;
    rc.top = t;
    rc.right = r;
    rc.bottom = b;
    return rc;
}

using Mask = std::vector<unsigned char>;

Mask mask_of(const Duet32Rect* r, int n)
{
    Mask m(kGrid * kGrid, 0);
    for (int i = 0; i < n; ++i)
        for (int y = r[i].top; y < r[i].bottom; ++y)
            for (int x = r[i].left; x < r[i].right; ++x)
                if (x >= 0 && y >= 0 && x < kGrid && y < kGrid)
                    m[static_cast<size_t>(y * kGrid + x)] = 1;
    return m;
}

// The canonical-form invariants documented in the header.
bool is_canonical(const Duet32Rect* r, int n)
{
    for (int i = 0; i < n; ++i)
    {
        if (r[i].left >= r[i].right || r[i].top >= r[i].bottom)
            return false;
        if (i == 0)
            continue;
        const Duet32Rect& p = r[i - 1];
        if (r[i].top == p.top)
        {
            if (r[i].bottom != p.bottom || r[i].left <= p.right)
                return false; // same band: same height, ascending, not touching
        }
        else if (r[i].top < p.bottom)
        {
            return false; // bands overlap or are out of order
        }
    }
    // Two vertically adjacent bands must differ in their x spans.
    int i = 0;
    while (i < n)
    {
        int j = i;
        while (j < n && r[j].top == r[i].top)
            ++j;
        int k = j;
        while (k < n && r[k].top == r[j].top)
            ++k;
        if (j < n && r[j].top == r[i].bottom && (k - j) == (j - i))
        {
            bool same = true;
            for (int q = 0; q < j - i; ++q)
                if (r[i + q].left != r[j + q].left || r[i + q].right != r[j + q].right)
                    same = false;
            if (same)
                return false;
        }
        i = j;
    }
    return true;
}

// A random banded region: the union of a few random rects.
int random_region(Lcg& rng, Duet32Rect* out, int cap)
{
    static Duet32Rect tmp[256];
    int n = 0;
    const int rects = rng.next(5);
    for (int i = 0; i < rects; ++i)
    {
        const int l = rng.next(kGrid - 2);
        const int t = rng.next(kGrid - 2);
        const Duet32Rect one = make_rect(l, t, l + 1 + rng.next(kGrid - l - 1), t + 1 + rng.next(kGrid - t - 1));
        const int m = g32::duet_gdi32_rgnset_combine(DUET_GDI32_RGNOP_OR, out, n, &one, 1, tmp, 256);
        if (m < 0)
            break;
        std::memcpy(out, tmp, sizeof(Duet32Rect) * static_cast<std::size_t>(m));
        n = m;
        if (n > cap)
            return cap;
    }
    return n;
}

void test_rgnset_matches_pixel_reference()
{
    static Duet32Rect a[256];
    static Duet32Rect b[256];
    static Duet32Rect out[512];
    Lcg rng{12345u};
    int complex_results = 0;
    for (int iter = 0; iter < 400; ++iter)
    {
        const int na = random_region(rng, a, 256);
        const int nb = random_region(rng, b, 256);
        EXPECT_TRUE(is_canonical(a, na));
        const Mask ma = mask_of(a, na);
        const Mask mb = mask_of(b, nb);
        for (int mode = DUET_GDI32_RGNOP_AND; mode <= DUET_GDI32_RGNOP_COPY; ++mode)
        {
            const int n = g32::duet_gdi32_rgnset_combine(mode, a, na, b, nb, out, 512);
            REQUIRE(n >= 0);
            EXPECT_TRUE(is_canonical(out, n));
            if (n > 1)
                ++complex_results;
            const Mask mo = mask_of(out, n);
            bool same = true;
            for (int i = 0; i < kGrid * kGrid && same; ++i)
            {
                const int ia = ma[static_cast<size_t>(i)];
                const int ib = mb[static_cast<size_t>(i)];
                int want = 0;
                switch (mode)
                {
                case DUET_GDI32_RGNOP_AND:
                    want = ia & ib;
                    break;
                case DUET_GDI32_RGNOP_OR:
                    want = ia | ib;
                    break;
                case DUET_GDI32_RGNOP_XOR:
                    want = ia ^ ib;
                    break;
                case DUET_GDI32_RGNOP_DIFF:
                    want = ia & (ib ^ 1);
                    break;
                default:
                    want = ia;
                    break;
                }
                same = (mo[static_cast<size_t>(i)] == want);
            }
            EXPECT_TRUE(same);

            // contains / box / misses_rect agree with the mask.
            Duet32Rect box;
            g32::duet_gdi32_rgnset_box(out, n, &box);
            int minx = kGrid, miny = kGrid, maxx = -1, maxy = -1;
            bool agree = true;
            for (int y = 0; y < kGrid; ++y)
                for (int x = 0; x < kGrid; ++x)
                {
                    const int in = mo[static_cast<size_t>(y * kGrid + x)];
                    if (g32::duet_gdi32_rgnset_contains(out, n, x, y) != in)
                        agree = false;
                    if (in)
                    {
                        minx = x < minx ? x : minx;
                        miny = y < miny ? y : miny;
                        maxx = x > maxx ? x : maxx;
                        maxy = y > maxy ? y : maxy;
                    }
                }
            EXPECT_TRUE(agree);
            if (n == 0)
            {
                EXPECT_EQ(box.left, 0);
                EXPECT_EQ(box.right, 0);
                EXPECT_EQ(box.top, 0);
                EXPECT_EQ(box.bottom, 0);
            }
            else
            {
                EXPECT_EQ(box.left, minx);
                EXPECT_EQ(box.top, miny);
                EXPECT_EQ(box.right, maxx + 1);
                EXPECT_EQ(box.bottom, maxy + 1);
            }
            const int px = rng.next(kGrid - 4);
            const int py = rng.next(kGrid - 4);
            const Duet32Rect probe = make_rect(px, py, px + 4, py + 4);
            int any = 0;
            for (int y = py; y < py + 4; ++y)
                for (int x = px; x < px + 4; ++x)
                    any |= mo[static_cast<size_t>(y * kGrid + x)];
            EXPECT_EQ(g32::duet_gdi32_rgnset_misses_rect(out, n, &probe), any ? 0 : 1);
        }
    }
    // The point of the rect lists: results that are not rectangles.
    EXPECT_TRUE(complex_results > 100);
}

void test_rgnset_known_shapes_and_overflow()
{
    Duet32Rect out[8];
    const Duet32Rect a = make_rect(0, 0, 10, 10);
    const Duet32Rect b = make_rect(5, 5, 15, 15);

    // OR of two overlapping squares: three bands, not the bounding box.
    int n = g32::duet_gdi32_rgnset_combine(DUET_GDI32_RGNOP_OR, &a, 1, &b, 1, out, 8);
    REQUIRE(n == 3);
    EXPECT_EQ(out[0].left, 0);
    EXPECT_EQ(out[0].right, 10);
    EXPECT_EQ(out[0].top, 0);
    EXPECT_EQ(out[0].bottom, 5);
    EXPECT_EQ(out[1].left, 0);
    EXPECT_EQ(out[1].right, 15);
    EXPECT_EQ(out[1].top, 5);
    EXPECT_EQ(out[1].bottom, 10);
    EXPECT_EQ(out[2].left, 5);
    EXPECT_EQ(out[2].right, 15);
    EXPECT_EQ(out[2].top, 10);
    EXPECT_EQ(out[2].bottom, 15);

    // DIFF with a hole in the middle: a frame of four rects.
    const Duet32Rect hole = make_rect(3, 3, 7, 7);
    n = g32::duet_gdi32_rgnset_combine(DUET_GDI32_RGNOP_DIFF, &a, 1, &hole, 1, out, 8);
    REQUIRE(n == 4);
    EXPECT_FALSE(g32::duet_gdi32_rgnset_contains(out, n, 5, 5));
    EXPECT_TRUE(g32::duet_gdi32_rgnset_contains(out, n, 2, 5));
    EXPECT_TRUE(g32::duet_gdi32_rgnset_contains(out, n, 7, 5));

    // Two rects that tile a rectangle merge back into one.
    const Duet32Rect left = make_rect(0, 0, 5, 10);
    const Duet32Rect right = make_rect(5, 0, 10, 10);
    n = g32::duet_gdi32_rgnset_combine(DUET_GDI32_RGNOP_OR, &left, 1, &right, 1, out, 8);
    REQUIRE(n == 1);
    EXPECT_EQ(out[0].left, 0);
    EXPECT_EQ(out[0].right, 10);
    const Duet32Rect top = make_rect(0, 0, 10, 4);
    const Duet32Rect bot = make_rect(0, 4, 10, 10);
    n = g32::duet_gdi32_rgnset_combine(DUET_GDI32_RGNOP_OR, &top, 1, &bot, 1, out, 8);
    REQUIRE(n == 1);
    EXPECT_EQ(out[0].bottom, 10);

    // Overflow is reported, never written past the cap.
    Duet32Rect small[3];
    small[2] = make_rect(77, 77, 78, 78);
    EXPECT_EQ(g32::duet_gdi32_rgnset_combine(DUET_GDI32_RGNOP_DIFF, &a, 1, &hole, 1, small, 2), -1);
    EXPECT_EQ(small[2].left, 77);

    // Empty operands.
    EXPECT_EQ(g32::duet_gdi32_rgnset_combine(DUET_GDI32_RGNOP_AND, &a, 1, nullptr, 0, out, 8), 0);
    EXPECT_EQ(g32::duet_gdi32_rgnset_combine(DUET_GDI32_RGNOP_OR, nullptr, 0, &b, 1, out, 8), 1);
    EXPECT_EQ(g32::duet_gdi32_rgnset_combine(DUET_GDI32_RGNOP_COPY, &a, 1, nullptr, 0, out, 8), 1);
    EXPECT_EQ(g32::duet_gdi32_rgnset_combine(DUET_GDI32_RGNOP_XOR, &a, 1, &a, 1, out, 8), 0);
}

void test_rgnstore()
{
    static g32::Duet32RgnStore st;
    std::memset(&st, 0, sizeof(st));
    int n = -1;
    EXPECT_EQ(g32::duet_gdi32_rgnstore_get(&st, 0, &n) == nullptr || n == 0, true);

    Duet32Rect three[3] = {make_rect(0, 0, 4, 1), make_rect(0, 1, 2, 2), make_rect(0, 2, 6, 3)};
    Duet32Rect one[1] = {make_rect(9, 9, 10, 10)};
    EXPECT_EQ(g32::duet_gdi32_rgnstore_set(&st, 2, three, 3), 1);
    EXPECT_EQ(g32::duet_gdi32_rgnstore_set(&st, 5, one, 1), 1);
    const Duet32Rect* r = g32::duet_gdi32_rgnstore_get(&st, 2, &n);
    REQUIRE(r != nullptr && n == 3);
    EXPECT_EQ(r[2].right, 6);

    // Replacing slot 2 with a shorter list keeps slot 5 intact.
    EXPECT_EQ(g32::duet_gdi32_rgnstore_set(&st, 2, one, 1), 1);
    r = g32::duet_gdi32_rgnstore_get(&st, 5, &n);
    REQUIRE(r != nullptr && n == 1);
    EXPECT_EQ(r[0].left, 9);
    r = g32::duet_gdi32_rgnstore_get(&st, 2, &n);
    REQUIRE(r != nullptr && n == 1);

    // Fill the arena, fail the next set (slot left empty), then
    // recover the space by clearing.
    static Duet32Rect big[DUET_GDI32_RGN_ARENA_RECTS];
    for (int i = 0; i < DUET_GDI32_RGN_ARENA_RECTS; ++i)
        big[i] = make_rect(0, i, 1 + (i & 1), i + 1);
    EXPECT_EQ(g32::duet_gdi32_rgnstore_set(&st, 7, big, DUET_GDI32_RGN_ARENA_RECTS - 2), 1);
    EXPECT_EQ(g32::duet_gdi32_rgnstore_set(&st, 8, three, 3), 0);
    (void)g32::duet_gdi32_rgnstore_get(&st, 8, &n);
    EXPECT_EQ(n, 0);
    r = g32::duet_gdi32_rgnstore_get(&st, 7, &n);
    REQUIRE(r != nullptr && n == DUET_GDI32_RGN_ARENA_RECTS - 2);
    EXPECT_EQ(r[n - 1].top, n - 1);
    g32::duet_gdi32_rgnstore_clear(&st, 7);
    EXPECT_EQ(g32::duet_gdi32_rgnstore_set(&st, 8, three, 3), 1);
    r = g32::duet_gdi32_rgnstore_get(&st, 5, &n);
    REQUIRE(r != nullptr && n == 1);
    EXPECT_EQ(r[0].left, 9);
    // The whole arena fits once the rest is gone.
    g32::duet_gdi32_rgnstore_clear(&st, 2);
    g32::duet_gdi32_rgnstore_clear(&st, 5);
    g32::duet_gdi32_rgnstore_clear(&st, 8);
    EXPECT_EQ(g32::duet_gdi32_rgnstore_set(&st, 0, big, DUET_GDI32_RGN_ARENA_RECTS), 1);
    EXPECT_EQ(g32::duet_gdi32_rgnstore_set(&st, 1, one, 1), 0);
}

int ref_muldiv(int v, int mul, int div)
{
    const long long p = static_cast<long long>(v) * mul;
    const long long d = div;
    const bool neg = (p < 0) != (d < 0);
    const unsigned long long up = static_cast<unsigned long long>(p < 0 ? -p : p);
    const unsigned long long ud = static_cast<unsigned long long>(d < 0 ? -d : d);
    unsigned long long q = up / ud;
    if ((up % ud) * 2ull >= ud)
        ++q;
    if (q > 0x7FFFFFFFull)
        q = 0x7FFFFFFFull;
    return neg ? -static_cast<int>(q) : static_cast<int>(q);
}

void test_muldiv_wide()
{
    Lcg rng{777u};
    const int edge[] = {0, 1, -1, 2, 3, 7, 254, 1000, 1440, 65535, 65536, 0x7FFFFFFF, -0x7FFFFFFF, INT_MIN};
    for (int v : edge)
        for (int m : edge)
            for (int d : edge)
            {
                if (d == 0)
                    continue;
                EXPECT_EQ(g32::gdi32_32_muldiv_wide(v, m, d), ref_muldiv(v, m, d));
            }
    for (int i = 0; i < 20000; ++i)
    {
        const int v = static_cast<int>(rng.s = rng.s * 1664525u + 1013904223u) >> rng.next(24);
        const int m = static_cast<int>(rng.s = rng.s * 1664525u + 1013904223u) >> rng.next(24);
        int d = static_cast<int>(rng.s = rng.s * 1664525u + 1013904223u) >> rng.next(24);
        if (d == 0)
            d = 1;
        EXPECT_EQ(g32::gdi32_32_muldiv_wide(v, m, d), ref_muldiv(v, m, d));
    }
    EXPECT_EQ(g32::gdi32_32_muldiv_wide(5, 3, 0), 0);
}

void test_axis_mapping()
{
    // Identity.
    g32::Gdi32_32Axis id = {0, 1, 0, 1};
    EXPECT_EQ(g32::gdi32_32_axis_lp_to_dp(&id, 123), 123);
    EXPECT_EQ(g32::gdi32_32_axis_dp_to_lp(&id, -45), -45);

    // Window 0..1000 onto viewport 0..250 at (40), window origin 100.
    g32::Gdi32_32Axis ax = {100, 1000, 40, 250};
    EXPECT_EQ(g32::gdi32_32_axis_lp_to_dp(&ax, 100), 40);
    EXPECT_EQ(g32::gdi32_32_axis_lp_to_dp(&ax, 1100), 290);
    EXPECT_EQ(g32::gdi32_32_axis_lp_to_dp(&ax, 102), 41); // 0.5 rounds away from zero
    EXPECT_EQ(g32::gdi32_32_axis_dp_to_lp(&ax, 290), 1100);
    EXPECT_EQ(g32::gdi32_32_axis_dp_to_lp(&ax, 40), 100);

    // A negative viewport extent flips the axis.
    g32::Gdi32_32Axis flip = {0, 100, 300, -50};
    EXPECT_EQ(g32::gdi32_32_axis_lp_to_dp(&flip, 100), 250);
    EXPECT_EQ(g32::gdi32_32_axis_dp_to_lp(&flip, 250), 100);

    // The fixed-scale modes expressed as extents agree with the
    // reference forms, both ways, on both axes.
    for (int mode = DUET_GDI32_MM_TEXT; mode <= DUET_GDI32_MM_TWIPS; ++mode)
    {
        int num = 1;
        int den = 1;
        const int flip_y = g32::gdi32_32_map_scale(mode, &num, &den);
        for (int is_y = 0; is_y < 2; ++is_y)
        {
            g32::Gdi32_32Axis m = {0, den, 17, (is_y && flip_y) ? -num : num};
            for (int v = -3000; v <= 3000; v += 7)
            {
                EXPECT_EQ(g32::gdi32_32_axis_lp_to_dp(&m, v), g32::gdi32_32_lp_to_dp(mode, v, 17, is_y));
                EXPECT_EQ(g32::gdi32_32_axis_dp_to_lp(&m, v), g32::gdi32_32_dp_to_lp(mode, v, 17, is_y));
            }
        }
    }

    // Saturation instead of wrap-around.
    g32::Gdi32_32Axis huge = {INT_MIN, 1, INT_MAX, 1000};
    EXPECT_EQ(g32::gdi32_32_axis_lp_to_dp(&huge, INT_MAX), INT_MAX);
}

void test_isotropic_fix()
{
    // x scale 2.0, y scale 0.5: x shrinks to 0.5.
    int vx = 200;
    int vy = 50;
    g32::gdi32_32_isotropic_fix(100, 100, &vx, &vy);
    EXPECT_EQ(vx, 50);
    EXPECT_EQ(vy, 50);

    // y scale larger, and negative (y up): sign is kept.
    vx = 100;
    vy = -400;
    g32::gdi32_32_isotropic_fix(1000, 1000, &vx, &vy);
    EXPECT_EQ(vx, 100);
    EXPECT_EQ(vy, -100);

    // Unequal window extents: scales compared, not extents.
    vx = 300;
    vy = 300;
    g32::gdi32_32_isotropic_fix(100, 300, &vx, &vy); // x scale 3, y scale 1
    EXPECT_EQ(vx, 100);
    EXPECT_EQ(vy, 300);

    // Already isotropic: untouched. Never collapses to 0.
    vx = 64;
    vy = -64;
    g32::gdi32_32_isotropic_fix(8, -8, &vx, &vy);
    EXPECT_EQ(vx, 64);
    EXPECT_EQ(vy, -64);
    vx = 1000;
    vy = 1;
    g32::gdi32_32_isotropic_fix(1, 1000, &vx, &vy);
    EXPECT_EQ(vx, 1);
    EXPECT_EQ(vy, 1);
}

void test_hatch_tile()
{
    unsigned tile[64];
    const unsigned fg = 0x00112233u;
    const int want_on[6] = {8, 8, 8, 8, 15, 14};
    for (unsigned h = 0; h < 6; ++h)
    {
        REQUIRE(g32::gdi32_32_hatch_tile(h, fg, GDI32_32_PAT_SKIP, tile) == 1);
        int on = 0;
        for (unsigned px : tile)
        {
            EXPECT_TRUE(px == fg || px == GDI32_32_PAT_SKIP);
            on += (px == fg) ? 1 : 0;
        }
        EXPECT_EQ(on, want_on[h]);
    }
    // The tile is the same pixel set the line-based hatch draws.
    for (unsigned h = 0; h < 6; ++h)
    {
        g32::Gdi32_32Seg segs[32];
        const int nseg = g32::gdi32_32_hatch_lines(h, 0, 0, 8, 8, segs, 32);
        REQUIRE(nseg > 0);
        unsigned char grid[64] = {0};
        for (int i = 0; i < nseg; ++i)
        {
            // Segments are axis-aligned or 45 degrees, end points inclusive.
            int x = segs[i].x0;
            int y = segs[i].y0;
            const int sx = (segs[i].x1 > x) - (segs[i].x1 < x);
            const int sy = (segs[i].y1 > y) - (segs[i].y1 < y);
            for (;;)
            {
                if (x >= 0 && y >= 0 && x < 8 && y < 8)
                    grid[y * 8 + x] = 1;
                if (x == segs[i].x1 && y == segs[i].y1)
                    break;
                x += sx;
                y += sy;
            }
        }
        g32::gdi32_32_hatch_tile(h, 1u, 0u, tile);
        bool same = true;
        for (int i = 0; i < 64; ++i)
            same = same && (tile[i] == grid[i]);
        EXPECT_TRUE(same);
    }
    EXPECT_EQ(g32::gdi32_32_hatch_tile(6u, fg, 0u, tile), 0);
    EXPECT_EQ(g32::gdi32_32_hatch_tile(0u, fg, 0u, nullptr), 0);
    EXPECT_EQ(g32::gdi32_32_colorref_to_rgb(0x00AABBCCu), 0x00CCBBAAu);
}

void put32(unsigned char* p, unsigned v)
{
    p[0] = static_cast<unsigned char>(v);
    p[1] = static_cast<unsigned char>(v >> 8);
    p[2] = static_cast<unsigned char>(v >> 16);
    p[3] = static_cast<unsigned char>(v >> 24);
}

void test_dib_tile()
{
    unsigned out[64 * 64];
    int w = 0;
    int h = 0;

    // 3x2 bottom-up 24 bpp: rows are padded to 12 bytes.
    unsigned char dib24[40 + 24] = {0};
    put32(dib24 + 0, 40);
    put32(dib24 + 4, 3);
    put32(dib24 + 8, 2);
    dib24[12] = 1;
    dib24[14] = 24;
    unsigned char* bits = dib24 + 40;
    // file row 0 = bottom image row: blue, green, red
    bits[0] = 0xFF;
    bits[4] = 0xFF;
    bits[8] = 0xFF;
    // file row 1 = top image row: white, black, grey
    bits[12] = bits[13] = bits[14] = 0xFF;
    bits[18] = bits[19] = bits[20] = 0x80;
    REQUIRE(g32::gdi32_32_dib_tile(dib24, 32, out, &w, &h) == 1);
    EXPECT_EQ(w, 3);
    EXPECT_EQ(h, 2);
    EXPECT_EQ(out[0], 0x00FFFFFFu);
    EXPECT_EQ(out[1], 0x00000000u);
    EXPECT_EQ(out[2], 0x00808080u);
    EXPECT_EQ(out[3], 0x000000FFu);
    EXPECT_EQ(out[4], 0x0000FF00u);
    EXPECT_EQ(out[5], 0x00FF0000u);

    // 8x8 top-down 1 bpp checkerboard with a two-colour table.
    unsigned char dib1[40 + 8 + 32] = {0};
    put32(dib1 + 0, 40);
    put32(dib1 + 4, 8);
    put32(dib1 + 8, static_cast<unsigned>(-8));
    dib1[12] = 1;
    dib1[14] = 1;
    put32(dib1 + 40, 0x00102030u); // index 0
    put32(dib1 + 44, 0x00FFEEDDu); // index 1
    for (int y = 0; y < 8; ++y)
        dib1[48 + y * 4] = (y & 1) ? 0x55 : 0xAA;
    REQUIRE(g32::gdi32_32_dib_tile(dib1, 8, out, &w, &h) == 1);
    EXPECT_EQ(w, 8);
    EXPECT_EQ(h, 8);
    EXPECT_EQ(out[0], 0x00FFEEDDu);
    EXPECT_EQ(out[1], 0x00102030u);
    EXPECT_EQ(out[8], 0x00102030u);
    EXPECT_EQ(out[9], 0x00FFEEDDu);

    // A tile smaller than the DIB takes its top-left corner.
    REQUIRE(g32::gdi32_32_dib_tile(dib1, 2, out, &w, &h) == 1);
    EXPECT_EQ(w, 2);
    EXPECT_EQ(h, 2);
    EXPECT_EQ(out[2], 0x00102030u);
    EXPECT_EQ(out[3], 0x00FFEEDDu);

    // Rejected forms: compressed, 16 bpp, bad header, bad side.
    dib1[16] = 1;
    EXPECT_EQ(g32::gdi32_32_dib_tile(dib1, 8, out, &w, &h), 0);
    dib1[16] = 0;
    dib1[14] = 16;
    EXPECT_EQ(g32::gdi32_32_dib_tile(dib1, 8, out, &w, &h), 0);
    dib1[14] = 1;
    put32(dib1 + 0, 12);
    EXPECT_EQ(g32::gdi32_32_dib_tile(dib1, 8, out, &w, &h), 0);
    put32(dib1 + 0, 40);
    EXPECT_EQ(g32::gdi32_32_dib_tile(dib1, 65, out, &w, &h), 0);
    EXPECT_EQ(g32::gdi32_32_dib_tile(nullptr, 8, out, &w, &h), 0);
}


// Review G2: window / viewport origin + extents and the polygon fill
// mode are per-DC state (Gdi32_32DcXform), not process globals. Two
// DCs map independently, a reset (ReleaseDC / EndPaint) restores the
// Win32 defaults, and per-DC slots are claimed atomically so threads
// creating state for different DCs never share one.
void test_per_dc_xform()
{
    g32::Gdi32_32DcXform a;
    g32::Gdi32_32DcXform b;
    g32::gdi32_32_dc_xform_reset(&a);
    g32::gdi32_32_dc_xform_reset(&b);
    EXPECT_EQ(a.win_ext_x, 1);
    EXPECT_EQ(a.vp_ext_y, 1);
    EXPECT_EQ(a.poly_fill_mode, GDI32_32_ALTERNATE);

    // DC a: window origin (100, 50), viewport origin (10, 20), 2:1 anisotropic x scale, WINDING.
    a.win_org_x = 100;
    a.win_org_y = 50;
    a.vp_org_x = 10;
    a.vp_org_y = 20;
    a.win_ext_x = 1;
    a.vp_ext_x = 2;
    a.poly_fill_mode = GDI32_32_WINDING;
    g32::Gdi32_32Axis ax;
    g32::gdi32_32_dc_xform_axis(&a, DUET_GDI32_MM_ANISOTROPIC, 0, &ax);
    EXPECT_EQ(g32::gdi32_32_axis_lp_to_dp(&ax, 105), 20); // (105 - 100) * 2 + 10
    g32::gdi32_32_dc_xform_axis(&a, DUET_GDI32_MM_ANISOTROPIC, 1, &ax);
    EXPECT_EQ(g32::gdi32_32_axis_lp_to_dp(&ax, 55), 25);
    // DC b is untouched by a's settings: identity in MM_TEXT and MM_ANISOTROPIC.
    g32::gdi32_32_dc_xform_axis(&b, DUET_GDI32_MM_ANISOTROPIC, 0, &ax);
    EXPECT_EQ(g32::gdi32_32_axis_lp_to_dp(&ax, 105), 105);
    g32::gdi32_32_dc_xform_axis(&b, DUET_GDI32_MM_TEXT, 1, &ax);
    EXPECT_EQ(g32::gdi32_32_axis_lp_to_dp(&ax, 55), 55);
    EXPECT_EQ(b.poly_fill_mode, GDI32_32_ALTERNATE);
    // MM_TEXT ignores the extents but keeps the DC's origins.
    g32::gdi32_32_dc_xform_axis(&a, DUET_GDI32_MM_TEXT, 0, &ax);
    EXPECT_EQ(g32::gdi32_32_axis_lp_to_dp(&ax, 105), 15);
    // A fixed-scale mode uses its own extents (MM_LOMETRIC y flips).
    g32::gdi32_32_dc_xform_axis(&b, DUET_GDI32_MM_LOMETRIC, 1, &ax);
    EXPECT_EQ(ax.win_ext, 127);
    EXPECT_EQ(ax.vp_ext, -48);
    // ReleaseDC / EndPaint: back to the defaults.
    g32::gdi32_32_dc_xform_reset(&a);
    g32::gdi32_32_dc_xform_axis(&a, DUET_GDI32_MM_ANISOTROPIC, 0, &ax);
    EXPECT_EQ(g32::gdi32_32_axis_lp_to_dp(&ax, 105), 105);
    EXPECT_EQ(a.poly_fill_mode, GDI32_32_ALTERNATE);
    // Zero extents never reach the axis.
    a.win_ext_x = 0;
    a.vp_ext_x = 0;
    g32::gdi32_32_dc_xform_axis(&a, DUET_GDI32_MM_ISOTROPIC, 0, &ax);
    EXPECT_EQ(ax.win_ext, 1);
    EXPECT_EQ(ax.vp_ext, 1);

    // Slot claim: 0 -> key once; an owned slot cannot be claimed again.
    volatile unsigned owner = 0u;
    EXPECT_EQ(g32::gdi32_32_slot_claim(&owner, 0x1234u), 1);
    EXPECT_EQ(g32::gdi32_32_slot_claim(&owner, 0x5678u), 0);
    EXPECT_EQ(owner, 0x1234u);

    // Concurrent claims for distinct keys: every slot ends with exactly
    // one owner and every key with exactly one slot.
    constexpr int kSlots = 64;
    constexpr int kThreads = 8;
    constexpr int kPerThread = kSlots / kThreads;
    for (int round = 0; round < 50; ++round)
    {
        static volatile unsigned slots[kSlots];
        for (int i = 0; i < kSlots; ++i)
            g32::gdi32_32_slot_free(&slots[i]);
        std::atomic<int> go{0};
        std::vector<int> got(static_cast<size_t>(kSlots * 2), -1);
        std::vector<std::thread> th;
        for (int t = 0; t < kThreads; ++t)
        {
            th.emplace_back(
                [&, t]
                {
                    while (go.load() == 0)
                    {
                    }
                    for (int k = 0; k < kPerThread; ++k)
                    {
                        const unsigned key = static_cast<unsigned>(t * kPerThread + k + 1);
                        for (int i = 0; i < kSlots; ++i)
                        {
                            if (g32::gdi32_32_slot_owner(&slots[i]) == 0u && g32::gdi32_32_slot_claim(&slots[i], key))
                            {
                                got[key] = i;
                                break;
                            }
                        }
                    }
                });
        }
        go.store(1);
        for (auto& x : th)
            x.join();
        int bad = 0;
        for (int key = 1; key <= kSlots; ++key)
        {
            const int i = got[static_cast<size_t>(key)];
            if (i < 0 || slots[i] != static_cast<unsigned>(key))
                ++bad;
        }
        EXPECT_EQ(bad, 0);
    }
}

} // namespace

int main()
{
    test_rgnset_matches_pixel_reference();
    test_rgnset_known_shapes_and_overflow();
    test_rgnstore();
    test_muldiv_wide();
    test_axis_mapping();
    test_isotropic_fix();
    test_hatch_tile();
    test_dib_tile();
    test_per_dc_xform();
    return duetos_host_test::finish_main("gdi32_32_regions_xform");
}
