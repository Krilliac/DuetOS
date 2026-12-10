// test_gdi32_clip_engine.cpp -- hosted unit test for the pure clip /
// region helpers at the top of userland/libs/gdi32/gdi32.c:
//
//   - GdiRectList growable storage (inline -> heap, assign / move,
//     allocation-failure behaviour, no leaks),
//   - gdi32_rl_combine: the exact band-sweep set algebra behind
//     CombineRgn / ExtSelectClipRgn / IntersectClipRect /
//     ExcludeClipRect, including results far past the old 8-rect
//     storage cap and 32-rect work cap that used to collapse to a
//     bounding box,
//   - gdi32_clip_segment (LineTo / Polyline / StrokePath / partially
//     clipped Ellipse), gdi32_text_next_run (per-glyph text clip),
//     gdi32_outline_edges + gdi32_rl_covers (FrameRect / Rectangle).
//
// The dllexport wrappers and pools only run in a bare-metal PE; this
// test is the gate for the math they delegate to. Every set-algebra
// result is checked pixel-for-pixel against a brute-force bitmap.

#include "host_test_helper.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <utility>
#include <vector>

// Failure injection for the module heap (the documented test seam).
static int g_alloc_calls = 0; // module-heap allocations that were allowed to proceed
static int g_fail_at = -1;    // fail the Nth allocation from now (0-based); -1 = never
static int test_heap_fault()
{
    if (g_fail_at == 0)
    {
        g_fail_at = -1;
        return 1;
    }
    if (g_fail_at > 0)
        --g_fail_at;
    ++g_alloc_calls;
    return 0;
}
#define GDI32_HEAP_FAULT() test_heap_fault()

#define DUETOS_WAVE25_HOST_TEST 1
#define DUETOS_GDI32_CLIP_HOST_TEST 1
#include "../../userland/libs/gdi32/gdi32.c"
#undef DUETOS_GDI32_CLIP_HOST_TEST
#undef DUETOS_WAVE25_HOST_TEST

using namespace duetos_host_test;

// Hard precondition inside a void test: report and stop (the helper's
// ASSERT_TRUE returns from main and cannot be used here).
#define REQUIRE_EQ(a, b)                                                                                               \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!((a) == (b)))                                                                                             \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FATAL: REQUIRE_EQ(%s, %s)\n", __FILE__, __LINE__, #a, #b);                    \
            std::exit(1);                                                                                              \
        }                                                                                                              \
    } while (0)

// --- page source for the module heap: malloc, counted, with failure injection ---

static int g_os_live = 0;        // arenas currently held by the module heap
static int g_os_allocs = 0;      // arenas ever requested successfully
static bool g_os_refuse = false; // simulate the kernel refusing memory

static void* gdi32_os_pages_alloc(unsigned long long bytes)
{
    if (g_os_refuse)
        return nullptr;
    void* p = std::malloc(static_cast<std::size_t>(bytes));
    if (p != nullptr)
    {
        ++g_os_live;
        ++g_os_allocs;
    }
    return p;
}

static void gdi32_os_pages_free(void* p)
{
    --g_os_live;
    std::free(p);
}

// Blocks the module heap currently has handed out.
static int live_blocks()
{
    return static_cast<int>(g_gdi_heap_live);
}

// --- brute-force model -------------------------------------------------------

namespace
{

constexpr int kGrid = 48;

struct Bitmap
{
    std::vector<unsigned char> px = std::vector<unsigned char>(static_cast<std::size_t>(kGrid * kGrid), 0);

    unsigned char& at(int x, int y) { return px[static_cast<std::size_t>(y * kGrid + x)]; }
    unsigned char at(int x, int y) const { return px[static_cast<std::size_t>(y * kGrid + x)]; }
};

Bitmap rasterise(const GdiRgnRect* r, int n)
{
    Bitmap bm;
    for (int i = 0; i < n; ++i)
        for (int y = r[i].top; y < r[i].bottom; ++y)
            for (int x = r[i].left; x < r[i].right; ++x)
                if (x >= 0 && x < kGrid && y >= 0 && y < kGrid)
                    bm.at(x, y) = 1;
    return bm;
}

bool model_op(int op, bool a, bool b)
{
    switch (op)
    {
    case GDI_RL_OP_AND:
        return a && b;
    case GDI_RL_OP_OR:
        return a || b;
    case GDI_RL_OP_XOR:
        return a != b;
    default:
        return a && !b;
    }
}

// Canonical form: non-empty rects, bands in ascending y, ascending x
// within a band with a gap between neighbours, every rect of a band
// sharing top/bottom, and no two vertically adjacent bands identical.
bool is_canonical(const GdiRgnRect* r, int n)
{
    int band_start = 0;
    int prev_band_start = -1;
    int prev_band_n = 0;
    for (int i = 0; i < n; ++i)
    {
        if (r[i].right <= r[i].left || r[i].bottom <= r[i].top)
            return false;
        const bool new_band = (i == 0) || r[i].top != r[i - 1].top;
        if (new_band && i != 0)
        {
            if (r[i].top < r[i - 1].bottom)
                return false; // bands overlap / out of order
            prev_band_start = band_start;
            prev_band_n = i - band_start;
            band_start = i;
        }
        if (!new_band)
        {
            if (r[i].bottom != r[i - 1].bottom)
                return false;
            if (r[i].left <= r[i - 1].right)
                return false; // touching or overlapping: not maximal
        }
        // At the last rect of a band, compare with the previous band.
        const bool band_end = (i + 1 == n) || r[i + 1].top != r[i].top;
        if (band_end && prev_band_start >= 0)
        {
            const int cur_n = i + 1 - band_start;
            if (cur_n == prev_band_n && r[prev_band_start].bottom == r[band_start].top)
            {
                bool same = true;
                for (int k = 0; k < cur_n; ++k)
                    if (r[prev_band_start + k].left != r[band_start + k].left ||
                        r[prev_band_start + k].right != r[band_start + k].right)
                        same = false;
                if (same)
                    return false; // should have merged vertically
            }
        }
    }
    return true;
}

std::uint32_t g_rng = 0x1234ABCDu;
int rnd(int lo, int hi) // inclusive
{
    g_rng = g_rng * 1664525u + 1013904223u;
    const std::uint32_t span = static_cast<std::uint32_t>(hi - lo + 1);
    return lo + static_cast<int>((g_rng >> 8) % span);
}

std::vector<GdiRgnRect> random_rects(int count)
{
    std::vector<GdiRgnRect> v;
    for (int i = 0; i < count; ++i)
    {
        GdiRgnRect r;
        r.left = rnd(0, kGrid - 2);
        r.top = rnd(0, kGrid - 2);
        r.right = r.left + rnd(1, kGrid - r.left);
        r.bottom = r.top + rnd(1, kGrid - r.top);
        if (r.right > kGrid)
            r.right = kGrid;
        if (r.bottom > kGrid)
            r.bottom = kGrid;
        v.push_back(r);
    }
    return v;
}

long long area_of(const GdiRgnRect* r, int n)
{
    long long a = 0;
    for (int i = 0; i < n; ++i)
        a += static_cast<long long>(r[i].right - r[i].left) * static_cast<long long>(r[i].bottom - r[i].top);
    return a;
}

// Reference Bresenham identical to the compositor's line replay.
std::vector<std::pair<int, int>> bresenham(int x0, int y0, int x1, int y1)
{
    std::vector<std::pair<int, int>> out;
    const int dx = (x1 >= x0) ? (x1 - x0) : (x0 - x1);
    const int sx = (x1 >= x0) ? 1 : -1;
    const int dy = -((y1 >= y0) ? (y1 - y0) : (y0 - y1));
    const int sy = (y1 >= y0) ? 1 : -1;
    int err = dx + dy;
    for (;;)
    {
        out.emplace_back(x0, y0);
        if (x0 == x1 && y0 == y1)
            break;
        const int e2 = 2 * err;
        if (e2 >= dy)
        {
            err += dy;
            x0 += sx;
        }
        if (e2 <= dx)
        {
            err += dx;
            y0 += sy;
        }
    }
    return out;
}

bool inside(const GdiRgnRect& r, int x, int y)
{
    return x >= r.left && x < r.right && y >= r.top && y < r.bottom;
}

// --- tests -------------------------------------------------------------------

void test_module_heap()
{
    REQUIRE_EQ(live_blocks(), 0);
    const int arenas_at_start = g_os_live;

    // Many small blocks come out of ONE arena (the point of the heap:
    // the kernel's per-process VirtualAlloc table is small), are
    // 16-byte aligned, and do not overlap.
    std::vector<unsigned char*> blocks;
    for (int i = 0; i < 100; ++i)
    {
        const unsigned long long bytes = static_cast<unsigned long long>(16 + i * 8);
        auto* p = static_cast<unsigned char*>(gdi32_rl_mem_alloc(bytes));
        REQUIRE_EQ(p != nullptr, true);
        EXPECT_EQ(reinterpret_cast<std::uintptr_t>(p) % 16u, static_cast<std::uintptr_t>(0));
        for (unsigned long long k = 0; k < bytes; ++k)
            p[k] = static_cast<unsigned char>(i);
        blocks.push_back(p);
    }
    EXPECT_EQ(g_os_live, arenas_at_start + 1);
    EXPECT_EQ(live_blocks(), 100);
    bool intact = true;
    for (int i = 0; i < 100; ++i)
        for (int k = 0; k < 16 + i * 8; ++k)
            intact = intact && blocks[static_cast<std::size_t>(i)][k] == static_cast<unsigned char>(i);
    EXPECT_TRUE(intact);

    // Free every other block, then the rest: neighbours coalesce, so a
    // request for most of the arena fits without a second arena.
    for (std::size_t i = 0; i < blocks.size(); i += 2)
        gdi32_rl_mem_free(blocks[i]);
    for (std::size_t i = 1; i < blocks.size(); i += 2)
        gdi32_rl_mem_free(blocks[i]);
    EXPECT_EQ(live_blocks(), 0);
    void* most = gdi32_rl_mem_alloc(GDI_HEAP_ARENA_BYTES - 256ULL);
    EXPECT_TRUE(most != nullptr);
    EXPECT_EQ(g_os_live, arenas_at_start + 1);
    gdi32_rl_mem_free(most);

    // Churn does not grow the heap.
    for (int round = 0; round < 2000; ++round)
    {
        void* a = gdi32_rl_mem_alloc(static_cast<unsigned long long>(rnd(1, 3000)));
        void* b = gdi32_rl_mem_alloc(static_cast<unsigned long long>(rnd(1, 3000)));
        void* c = gdi32_rl_mem_alloc(static_cast<unsigned long long>(rnd(1, 3000)));
        gdi32_rl_mem_free(b);
        gdi32_rl_mem_free(a);
        gdi32_rl_mem_free(c);
    }
    EXPECT_EQ(g_os_live, arenas_at_start + 1);
    EXPECT_EQ(live_blocks(), 0);

    // An oversize request gets a dedicated arena, returned on free.
    void* big = gdi32_rl_mem_alloc(GDI_HEAP_ARENA_BYTES * 4ULL);
    EXPECT_TRUE(big != nullptr);
    EXPECT_EQ(g_os_live, arenas_at_start + 2);
    gdi32_rl_mem_free(big);
    EXPECT_EQ(g_os_live, arenas_at_start + 1);

    // Rejected requests: zero, over the ceiling, page source refusing.
    EXPECT_TRUE(gdi32_rl_mem_alloc(0ULL) == nullptr);
    EXPECT_TRUE(gdi32_rl_mem_alloc(GDI_HEAP_MAX_BYTES + 1ULL) == nullptr);
    g_os_refuse = true;
    EXPECT_TRUE(gdi32_rl_mem_alloc(GDI_HEAP_ARENA_BYTES * 2ULL) == nullptr);
    void* fits = gdi32_rl_mem_alloc(64ULL); // existing arena still serves small requests
    EXPECT_TRUE(fits != nullptr);
    g_os_refuse = false;
    gdi32_rl_mem_free(fits);
    gdi32_rl_mem_free(nullptr); // ignored
    EXPECT_EQ(live_blocks(), 0);
}

void test_rect_list_storage()
{
    GdiRectList l{};
    EXPECT_EQ(l.count, 0);
    EXPECT_TRUE(l.heap == nullptr);

    // Inline up to GDI_RL_INLINE: no allocation.
    const int allocs_before = g_alloc_calls;
    for (int i = 0; i < GDI_RL_INLINE; ++i)
        EXPECT_EQ(gdi32_rl_push(&l, i, 0, i + 1, 1), 1);
    EXPECT_EQ(g_alloc_calls, allocs_before);
    EXPECT_TRUE(l.heap == nullptr);

    // The 9th rect spills to the heap and keeps the first eight.
    EXPECT_EQ(gdi32_rl_push(&l, 8, 0, 9, 1), 1);
    EXPECT_TRUE(l.heap != nullptr);
    EXPECT_EQ(l.count, 9);
    EXPECT_TRUE(l.cap >= 9);
    for (int i = 0; i < 9; ++i)
        EXPECT_EQ(gdi32_rl_cdata(&l)[i].left, i);

    // Grow far past one step; contents preserved.
    for (int i = 9; i < 1000; ++i)
        EXPECT_EQ(gdi32_rl_push(&l, i, 0, i + 1, 1), 1);
    EXPECT_EQ(l.count, 1000);
    bool ok = true;
    for (int i = 0; i < 1000; ++i)
        ok = ok && gdi32_rl_cdata(&l)[i].left == i && gdi32_rl_cdata(&l)[i].right == i + 1;
    EXPECT_TRUE(ok);

    // A failed growth leaves the list exactly as it was.
    {
        GdiRectList small{};
        for (int i = 0; i < GDI_RL_INLINE; ++i)
            (void)gdi32_rl_push(&small, i, 0, i + 1, 1);
        g_fail_at = 0;
        EXPECT_EQ(gdi32_rl_push(&small, 99, 0, 100, 1), 0);
        EXPECT_EQ(small.count, GDI_RL_INLINE);
        EXPECT_TRUE(small.heap == nullptr);
        EXPECT_EQ(gdi32_rl_cdata(&small)[7].left, 7);
        gdi32_rl_clear(&small);
    }

    // assign: failure leaves dst untouched; success copies; a small
    // copy drops the heap block.
    {
        GdiRectList dst{};
        (void)gdi32_rl_push(&dst, 5, 5, 6, 6);
        g_fail_at = 0;
        EXPECT_EQ(gdi32_rl_assign(&dst, gdi32_rl_cdata(&l), l.count), 0);
        EXPECT_EQ(dst.count, 1);
        EXPECT_EQ(gdi32_rl_cdata(&dst)[0].left, 5);

        EXPECT_EQ(gdi32_rl_assign(&dst, gdi32_rl_cdata(&l), l.count), 1);
        EXPECT_EQ(dst.count, 1000);
        EXPECT_EQ(gdi32_rl_cdata(&dst)[999].left, 999);

        GdiRgnRect one = {1, 2, 3, 4};
        EXPECT_EQ(gdi32_rl_assign(&dst, &one, 1), 1);
        EXPECT_EQ(dst.count, 1);
        EXPECT_TRUE(dst.heap == nullptr);
        EXPECT_EQ(gdi32_rl_cdata(&dst)[0].bottom, 4);
        gdi32_rl_clear(&dst);
    }

    // move: heap block is stolen, source left empty; inline copies.
    {
        GdiRectList dst{};
        (void)gdi32_rl_push(&dst, 7, 7, 8, 8);
        const GdiRgnRect* stolen = l.heap;
        gdi32_rl_move(&dst, &l);
        EXPECT_TRUE(dst.heap == stolen);
        EXPECT_EQ(dst.count, 1000);
        EXPECT_EQ(l.count, 0);
        EXPECT_TRUE(l.heap == nullptr);

        GdiRectList inl{};
        (void)gdi32_rl_push(&inl, 1, 1, 2, 2);
        (void)gdi32_rl_push(&inl, 3, 1, 4, 2);
        gdi32_rl_move(&dst, &inl);
        EXPECT_TRUE(dst.heap == nullptr);
        EXPECT_EQ(dst.count, 2);
        EXPECT_EQ(gdi32_rl_cdata(&dst)[1].left, 3);
        gdi32_rl_clear(&dst);
    }

    // Past the hard ceiling: refused without allocating.
    {
        GdiRectList big{};
        EXPECT_EQ(gdi32_rl_reserve(&big, GDI_RL_MAX_RECTS + 1), 0);
        EXPECT_TRUE(big.heap == nullptr);
    }
    gdi32_rl_clear(&l);
}

void test_combine_matches_bitmap_model()
{
    const int ops[4] = {GDI_RL_OP_AND, GDI_RL_OP_OR, GDI_RL_OP_XOR, GDI_RL_OP_DIFF};
    int checked = 0;
    for (int round = 0; round < 300; ++round)
    {
        // Operands are arbitrary (overlapping, unordered) lists.
        const std::vector<GdiRgnRect> a = random_rects(rnd(0, 7));
        const std::vector<GdiRgnRect> b = random_rects(rnd(0, 7));
        const Bitmap ba = rasterise(a.data(), static_cast<int>(a.size()));
        const Bitmap bb = rasterise(b.data(), static_cast<int>(b.size()));
        for (int op : ops)
        {
            GdiRectList out{};
            REQUIRE_EQ(
                gdi32_rl_combine(&out, a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), op),
                1);
            const GdiRgnRect* r = gdi32_rl_cdata(&out);
            const Bitmap got = rasterise(r, out.count);
            bool same = true;
            long long model_area = 0;
            for (int y = 0; y < kGrid; ++y)
                for (int x = 0; x < kGrid; ++x)
                {
                    const bool want = model_op(op, ba.at(x, y) != 0, bb.at(x, y) != 0);
                    model_area += want ? 1 : 0;
                    if (want != (got.at(x, y) != 0))
                        same = false;
                }
            EXPECT_TRUE(same);
            // Area equality on top of pixel equality proves the
            // output rects are pairwise disjoint.
            EXPECT_EQ(area_of(r, out.count), model_area);
            EXPECT_TRUE(is_canonical(r, out.count));
            gdi32_rl_clear(&out);
            ++checked;
        }
    }
    EXPECT_EQ(checked, 1200);
}

void test_combine_is_canonical_across_decompositions()
{
    // The same L shape built two different ways must produce the
    // identical rect list (EqualRgn is a rect-for-rect compare).
    const GdiRgnRect v1[2] = {{0, 0, 10, 30}, {10, 20, 30, 30}};                 // tall bar + foot
    const GdiRgnRect v2[2] = {{0, 0, 10, 20}, {0, 20, 30, 30}};                  // short bar + full-width base
    const GdiRgnRect v3[3] = {{0, 20, 30, 30}, {0, 0, 10, 25}, {5, 22, 12, 28}}; // overlapping, unordered
    GdiRectList a{};
    GdiRectList b{};
    GdiRectList c{};
    REQUIRE_EQ(gdi32_rl_combine(&a, v1, 2, nullptr, 0, GDI_RL_OP_OR), 1);
    REQUIRE_EQ(gdi32_rl_combine(&b, v2, 2, nullptr, 0, GDI_RL_OP_OR), 1);
    REQUIRE_EQ(gdi32_rl_combine(&c, v3, 3, nullptr, 0, GDI_RL_OP_OR), 1);
    EXPECT_EQ(a.count, 2);
    EXPECT_EQ(GdiRgnEqual(gdi32_rl_cdata(&a), a.count, gdi32_rl_cdata(&b), b.count), 1);
    EXPECT_EQ(GdiRgnEqual(gdi32_rl_cdata(&a), a.count, gdi32_rl_cdata(&c), c.count), 1);
    EXPECT_EQ(gdi32_rl_cdata(&a)[0].left, 0);
    EXPECT_EQ(gdi32_rl_cdata(&a)[0].bottom, 20);
    EXPECT_EQ(gdi32_rl_cdata(&a)[1].right, 30);

    // Two abutting rects union to ONE rect (SIMPLEREGION), as GDI reports.
    const GdiRgnRect left = {0, 0, 10, 10};
    const GdiRgnRect right = {10, 0, 20, 10};
    GdiRectList u{};
    REQUIRE_EQ(gdi32_rl_combine(&u, &left, 1, &right, 1, GDI_RL_OP_OR), 1);
    EXPECT_EQ(u.count, 1);
    EXPECT_EQ(gdi32_rl_cdata(&u)[0].right, 20);

    // x XOR x and x DIFF x are empty; x AND x is x.
    GdiRectList e{};
    REQUIRE_EQ(gdi32_rl_combine(&e, gdi32_rl_cdata(&a), a.count, gdi32_rl_cdata(&b), b.count, GDI_RL_OP_XOR), 1);
    EXPECT_EQ(e.count, 0);
    REQUIRE_EQ(gdi32_rl_combine(&e, gdi32_rl_cdata(&a), a.count, gdi32_rl_cdata(&b), b.count, GDI_RL_OP_DIFF), 1);
    EXPECT_EQ(e.count, 0);
    REQUIRE_EQ(gdi32_rl_combine(&e, gdi32_rl_cdata(&a), a.count, gdi32_rl_cdata(&b), b.count, GDI_RL_OP_AND), 1);
    EXPECT_EQ(GdiRgnEqual(gdi32_rl_cdata(&e), e.count, gdi32_rl_cdata(&a), a.count), 1);

    // Both operands empty.
    REQUIRE_EQ(gdi32_rl_combine(&e, nullptr, 0, nullptr, 0, GDI_RL_OP_OR), 1);
    EXPECT_EQ(e.count, 0);

    gdi32_rl_clear(&a);
    gdi32_rl_clear(&b);
    gdi32_rl_clear(&c);
    gdi32_rl_clear(&u);
    gdi32_rl_clear(&e);
}

// The cases that used to collapse to a bounding box.
void test_combine_beyond_old_caps_is_exact()
{
    // (1) CombineRgn RGN_XOR of 6 vertical with 6 horizontal stripes:
    // a 6x6 lattice whose exact result needs far more than the old
    // 8-rect storage and 32-rect work list.
    {
        GdiRgnRect vs[6];
        GdiRgnRect hs[6];
        for (int i = 0; i < 6; ++i)
        {
            vs[i] = {4 + i * 7, 0, 4 + i * 7 + 3, 46};
            hs[i] = {0, 4 + i * 7, 46, 4 + i * 7 + 3};
        }
        GdiRectList x{};
        REQUIRE_EQ(gdi32_rl_combine(&x, vs, 6, hs, 6, GDI_RL_OP_XOR), 1);
        // Stripe area 6*3*46 each; the 36 crossings (3x3) cancel twice.
        EXPECT_EQ(area_of(gdi32_rl_cdata(&x), x.count), 2LL * 6 * 3 * 46 - 2LL * 36 * 9);
        EXPECT_TRUE(x.count > 32);
        EXPECT_TRUE(x.heap != nullptr);
        EXPECT_TRUE(is_canonical(gdi32_rl_cdata(&x), x.count));
        // No crossing pixel survives; a stripe pixel between crossings does.
        EXPECT_EQ(GdiRgnPtIn(gdi32_rl_cdata(&x), x.count, 5, 5), 0);
        EXPECT_EQ(GdiRgnPtIn(gdi32_rl_cdata(&x), x.count, 5, 1), 1);
        EXPECT_EQ(GdiRgnPtIn(gdi32_rl_cdata(&x), x.count, 1, 5), 1);
        EXPECT_EQ(GdiRgnPtIn(gdi32_rl_cdata(&x), x.count, 1, 1), 0);
        gdi32_rl_clear(&x);
    }

    // (2) ExcludeClipRect repeated: the device rect with a 5x5 grid of
    // holes punched one at a time. The old engine fell back to the
    // survivors' bounding box (== the whole surface) after the third.
    {
        GdiRectList clip{};
        REQUIRE_EQ(gdi32_rl_push(&clip, 0, 0, 1024, 768), 1);
        for (int gy = 0; gy < 5; ++gy)
            for (int gx = 0; gx < 5; ++gx)
            {
                const GdiRgnRect hole = {50 + gx * 100, 40 + gy * 100, 50 + gx * 100 + 30, 40 + gy * 100 + 20};
                GdiRectList next{};
                REQUIRE_EQ(gdi32_rl_combine(&next, gdi32_rl_cdata(&clip), clip.count, &hole, 1, GDI_RL_OP_DIFF), 1);
                gdi32_rl_move(&clip, &next);
            }
        const GdiRgnRect* r = gdi32_rl_cdata(&clip);
        EXPECT_EQ(area_of(r, clip.count), 1024LL * 768 - 25LL * 30 * 20);
        EXPECT_TRUE(is_canonical(r, clip.count));
        // 5 hole rows -> 11 bands; a hole band holds 6 rects, a solid band 1.
        EXPECT_EQ(clip.count, 5 * 6 + 6);
        // Every hole really is excluded -- the thing the bbox collapse lost.
        for (int gy = 0; gy < 5; ++gy)
            for (int gx = 0; gx < 5; ++gx)
            {
                EXPECT_EQ(GdiRgnPtIn(r, clip.count, 50 + gx * 100, 40 + gy * 100), 0);
                EXPECT_EQ(GdiRgnPtIn(r, clip.count, 50 + gx * 100 + 29, 40 + gy * 100 + 19), 0);
                EXPECT_EQ(GdiRgnPtIn(r, clip.count, 50 + gx * 100 + 30, 40 + gy * 100), 1);
                EXPECT_EQ(GdiRgnPtIn(r, clip.count, 50 + gx * 100 - 1, 40 + gy * 100), 1);
            }
        // Its bounding box is still the whole surface.
        GdiRgnRect box;
        EXPECT_EQ(GdiRgnBBox(r, clip.count, &box), 1);
        EXPECT_EQ(box.right, 1024);
        EXPECT_EQ(box.bottom, 768);
        gdi32_rl_clear(&clip);
    }

    // (3) Large operands (heap scratch path): 200 disjoint 1-px-tall
    // rows OR'd with a column crossing all of them.
    {
        std::vector<GdiRgnRect> rows;
        for (int i = 0; i < 200; ++i)
            rows.push_back({i % 2 == 0 ? 0 : 10, i * 2, i % 2 == 0 ? 20 : 30, i * 2 + 1});
        const GdiRgnRect col = {15, 0, 17, 400};
        GdiRectList o{};
        REQUIRE_EQ(gdi32_rl_combine(&o, rows.data(), 200, &col, 1, GDI_RL_OP_OR), 1);
        long long want = 0;
        for (int i = 0; i < 200; ++i)
            want += 20;    // each row is 20 wide and already covers x 15..16
        want += 200LL * 2; // the column alone on the 200 odd scanlines (y up to 399)
        EXPECT_EQ(area_of(gdi32_rl_cdata(&o), o.count), want);
        EXPECT_TRUE(is_canonical(gdi32_rl_cdata(&o), o.count));
        EXPECT_EQ(o.count, 400);
        gdi32_rl_clear(&o);
    }
}

void test_combine_allocation_failure_is_reported()
{
    GdiRgnRect vs[6];
    GdiRgnRect hs[6];
    for (int i = 0; i < 6; ++i)
    {
        vs[i] = {4 + i * 7, 0, 4 + i * 7 + 3, 46};
        hs[i] = {0, 4 + i * 7, 46, 4 + i * 7 + 3};
    }
    // Count the allocations a successful run makes, then fail each in turn.
    const int before = g_alloc_calls;
    GdiRectList ok{};
    REQUIRE_EQ(gdi32_rl_combine(&ok, vs, 6, hs, 6, GDI_RL_OP_XOR), 1);
    const int allocs = g_alloc_calls - before;
    EXPECT_TRUE(allocs >= 1);
    gdi32_rl_clear(&ok);

    const int live_before = live_blocks();
    for (int k = 0; k < allocs; ++k)
    {
        GdiRectList out{};
        (void)gdi32_rl_push(&out, 1, 1, 2, 2); // stale content must not survive as a "result"
        g_fail_at = k;
        EXPECT_EQ(gdi32_rl_combine(&out, vs, 6, hs, 6, GDI_RL_OP_XOR), 0);
        EXPECT_EQ(out.count, 0);
        EXPECT_TRUE(out.heap == nullptr);
        EXPECT_EQ(live_blocks(), live_before); // nothing leaked on the failure path
    }
    g_fail_at = -1;

    // Over the hard operand ceiling: refused up front.
    GdiRectList out{};
    const GdiRgnRect one = {0, 0, 1, 1};
    EXPECT_EQ(gdi32_rl_combine(&out, &one, GDI_RL_MAX_RECTS + 1, nullptr, 0, GDI_RL_OP_OR), 0);
}

void test_covers()
{
    // An L-shaped clip in canonical form.
    const GdiRgnRect clip[2] = {{0, 0, 10, 20}, {0, 20, 30, 30}};
    const GdiRgnRect in_bar = {2, 2, 8, 18};
    const GdiRgnRect spans_bands = {2, 15, 8, 28}; // crosses the band seam, still inside
    const GdiRgnRect pokes_out = {5, 15, 15, 28};  // its top-right corner is outside
    const GdiRgnRect outside = {20, 0, 25, 10};
    const GdiRgnRect empty = {5, 5, 5, 9};
    EXPECT_EQ(gdi32_rl_covers(clip, 2, &in_bar), 1);
    EXPECT_EQ(gdi32_rl_covers(clip, 2, &spans_bands), 1);
    EXPECT_EQ(gdi32_rl_covers(clip, 2, &pokes_out), 0);
    EXPECT_EQ(gdi32_rl_covers(clip, 2, &outside), 0);
    EXPECT_EQ(gdi32_rl_covers(clip, 2, &empty), 0);
    EXPECT_EQ(gdi32_rl_covers(clip, 0, &in_bar), 0);
    // Full-range rect: the area product must not overflow.
    const GdiRgnRect all = {INT32_MIN, INT32_MIN, INT32_MAX, INT32_MAX};
    EXPECT_EQ(gdi32_rl_covers(&all, 1, &all), 1);
    EXPECT_EQ(gdi32_rl_covers(clip, 2, &all), 0);
}

void test_muldiv_round()
{
    EXPECT_EQ(gdi32_muldiv_round(10, 1, 2), 5LL);
    EXPECT_EQ(gdi32_muldiv_round(7, 1, 2), 4LL); // 3.5 rounds away from zero
    EXPECT_EQ(gdi32_muldiv_round(-7, 1, 2), -4LL);
    EXPECT_EQ(gdi32_muldiv_round(7, -1, 2), -4LL);
    EXPECT_EQ(gdi32_muldiv_round(7, -1, -2), 4LL);
    EXPECT_EQ(gdi32_muldiv_round(1, 1, 3), 0LL);
    EXPECT_EQ(gdi32_muldiv_round(2, 1, 3), 1LL);
    EXPECT_EQ(gdi32_muldiv_round(0, 5, 9), 0LL);
    // Extremes of 32-bit coordinate differences: no 64-bit overflow.
    const long long big = 4294967295LL; // INT32_MAX - INT32_MIN
    EXPECT_EQ(gdi32_muldiv_round(big, big, big), big);
    EXPECT_EQ(gdi32_muldiv_round(-big, big, big), -big);
    EXPECT_EQ(gdi32_muldiv_round(big, big - 1, big), big - 1);
    EXPECT_EQ(gdi32_muldiv_round(big, 1, big), 1LL);
    EXPECT_EQ(gdi32_muldiv_round(big - 1, big - 1, big), big - 2); // (b-1)^2/b = b - 2 + 1/b
}

void test_clip_segment()
{
    const GdiRgnRect r = {10, 10, 20, 20}; // pixels 10..19
    int a = 0, b = 0, c = 0, d = 0;

    // Wholly inside: unchanged.
    EXPECT_EQ(gdi32_clip_segment(11, 12, 18, 17, &r, &a, &b, &c, &d), 1);
    EXPECT_TRUE(a == 11 && b == 12 && c == 18 && d == 17);

    // Horizontal through: exact pixel span of the clip row.
    EXPECT_EQ(gdi32_clip_segment(0, 15, 100, 15, &r, &a, &b, &c, &d), 1);
    EXPECT_TRUE(a == 10 && b == 15 && c == 19 && d == 15);
    // Direction is preserved.
    EXPECT_EQ(gdi32_clip_segment(100, 15, 0, 15, &r, &a, &b, &c, &d), 1);
    EXPECT_TRUE(a == 19 && b == 15 && c == 10 && d == 15);

    // Vertical through.
    EXPECT_EQ(gdi32_clip_segment(12, -50, 12, 50, &r, &a, &b, &c, &d), 1);
    EXPECT_TRUE(a == 12 && b == 10 && c == 12 && d == 19);

    // One end inside.
    EXPECT_EQ(gdi32_clip_segment(15, 15, 15, 400, &r, &a, &b, &c, &d), 1);
    EXPECT_TRUE(a == 15 && b == 15 && c == 15 && d == 19);

    // Misses: beside, and the row / column just past the half-open edge.
    EXPECT_EQ(gdi32_clip_segment(0, 0, 5, 30, &r, &a, &b, &c, &d), 0);
    EXPECT_EQ(gdi32_clip_segment(0, 20, 100, 20, &r, &a, &b, &c, &d), 0);
    EXPECT_EQ(gdi32_clip_segment(20, 0, 20, 100, &r, &a, &b, &c, &d), 0);
    EXPECT_EQ(gdi32_clip_segment(0, 9, 100, 9, &r, &a, &b, &c, &d), 0);

    // Single point.
    EXPECT_EQ(gdi32_clip_segment(10, 10, 10, 10, &r, &a, &b, &c, &d), 1);
    EXPECT_EQ(gdi32_clip_segment(9, 10, 9, 10, &r, &a, &b, &c, &d), 0);

    // Empty rect.
    const GdiRgnRect empty = {5, 5, 5, 9};
    EXPECT_EQ(gdi32_clip_segment(0, 0, 10, 10, &empty, &a, &b, &c, &d), 0);

    // Extreme coordinates: no overflow, result inside the rect.
    EXPECT_EQ(gdi32_clip_segment(INT32_MIN, INT32_MIN, INT32_MAX, INT32_MAX, &r, &a, &b, &c, &d), 1);
    EXPECT_TRUE(inside(r, a, b) && inside(r, c, d));
    EXPECT_EQ(gdi32_clip_segment(INT32_MIN, 15, INT32_MAX, 15, &r, &a, &b, &c, &d), 1);
    EXPECT_TRUE(a == 10 && c == 19 && b == 15 && d == 15);
    EXPECT_EQ(gdi32_clip_segment(INT32_MAX, INT32_MIN, INT32_MIN, INT32_MAX, &r, &a, &b, &c, &d), 0);

    // Property check against the compositor's Bresenham.
    int accepted = 0;
    int rejected = 0;
    int worst_rejected_inside = 0;
    for (int round = 0; round < 4000; ++round)
    {
        GdiRgnRect cr;
        cr.left = rnd(0, 40);
        cr.top = rnd(0, 40);
        cr.right = cr.left + rnd(1, 20);
        cr.bottom = cr.top + rnd(1, 20);
        const int x0 = rnd(-20, 80), y0 = rnd(-20, 80), x1 = rnd(-20, 80), y1 = rnd(-20, 80);
        const std::vector<std::pair<int, int>> px = bresenham(x0, y0, x1, y1);
        int raster_inside = 0;
        for (const auto& p : px)
            raster_inside += inside(cr, p.first, p.second) ? 1 : 0;

        if (gdi32_clip_segment(x0, y0, x1, y1, &cr, &a, &b, &c, &d))
        {
            ++accepted;
            // Both endpoints inside the clip, hence (the rect being
            // convex) so is every pixel a line between them paints.
            EXPECT_TRUE(inside(cr, a, b) && inside(cr, c, d));
            // Each endpoint is within one pixel of the unclipped raster.
            int best_a = 1000, best_c = 1000;
            for (const auto& p : px)
            {
                const int da = std::max(std::abs(p.first - a), std::abs(p.second - b));
                const int dc = std::max(std::abs(p.first - c), std::abs(p.second - d));
                best_a = std::min(best_a, da);
                best_c = std::min(best_c, dc);
            }
            EXPECT_TRUE(best_a <= 1);
            EXPECT_TRUE(best_c <= 1);
            // Axis-aligned segments are reproduced exactly.
            if (x0 == x1 || y0 == y1)
            {
                const std::vector<std::pair<int, int>> sub = bresenham(a, b, c, d);
                EXPECT_EQ(static_cast<int>(sub.size()), raster_inside);
            }
        }
        else
        {
            ++rejected;
            worst_rejected_inside = std::max(worst_rejected_inside, raster_inside);
            // An axis-aligned segment is never wrongly rejected.
            if (x0 == x1 || y0 == y1)
                EXPECT_EQ(raster_inside, 0);
        }
    }
    EXPECT_TRUE(accepted > 500);
    EXPECT_TRUE(rejected > 500);
    // Accept / reject is decided exactly: a rejected segment has no
    // raster pixel inside the clip at all.
    EXPECT_EQ(worst_rejected_inside, 0);

    // Regressions: a near-vertical line that only ROUNDS into the clip's
    // last column, and a diagonal through the exact corner of the clip's
    // half-pixel boundary (both were dropped by a centre-line clip).
    const GdiRgnRect edge_col = {40, 1, 46, 16};
    EXPECT_EQ(gdi32_clip_segment(46, 46, 45, -1, &edge_col, &a, &b, &c, &d), 1);
    EXPECT_TRUE(inside(edge_col, a, b) && inside(edge_col, c, d));
    EXPECT_TRUE(a == 45 && c == 45 && b == 15 && d == 1);
    const GdiRgnRect corner = {27, 30, 44, 47};
    EXPECT_EQ(gdi32_clip_segment(56, 25, -3, 68, &corner, &a, &b, &c, &d), 1);
    EXPECT_TRUE(inside(corner, a, b) && inside(corner, c, d));
    EXPECT_TRUE(a == 43 && c == 27);
}

void test_text_runs()
{
    // Cell = 8 px. Clip = two columns: x in [20, 44) and [100, 108), y in [0, 100).
    const GdiRgnRect clip[2] = {{20, 0, 44, 100}, {100, 0, 108, 100}};
    int pos = 0, start = -1, len = -1;

    // Text at x = 0: cells 0..19 cover x 0..159.
    //   cell 2 = [16,24) straddles the left edge (visible), cells 3,4
    //   are inside, cell 5 = [40,48) straddles the right edge.
    REQUIRE_EQ(gdi32_text_next_run(clip, 2, 0, 10, 20, 8, &pos, &start, &len), 1);
    EXPECT_EQ(start, 2);
    EXPECT_EQ(len, 4);
    //   cell 12 = [96,104) and cell 13 = [104,112) touch the 2nd column.
    REQUIRE_EQ(gdi32_text_next_run(clip, 2, 0, 10, 20, 8, &pos, &start, &len), 1);
    EXPECT_EQ(start, 12);
    EXPECT_EQ(len, 2);
    EXPECT_EQ(gdi32_text_next_run(clip, 2, 0, 10, 20, 8, &pos, &start, &len), 0);
    EXPECT_EQ(pos, 20);

    // Cells exactly abutting the clip edge are NOT visible: text at
    // x = 4 puts cell 1 at [12,20) (ends where the clip begins) and
    // cell 5 at [44,52) (begins where it ends).
    pos = 0;
    REQUIRE_EQ(gdi32_text_next_run(clip, 2, 4, 10, 6, 8, &pos, &start, &len), 1);
    EXPECT_EQ(start, 2);
    EXPECT_EQ(len, 3);
    EXPECT_EQ(gdi32_text_next_run(clip, 2, 4, 10, 6, 8, &pos, &start, &len), 0);

    // A whole run inside one clip rect comes back as a single run.
    pos = 0;
    REQUIRE_EQ(gdi32_text_next_run(clip, 2, 20, 50, 3, 8, &pos, &start, &len), 1);
    EXPECT_EQ(start, 0);
    EXPECT_EQ(len, 3);
    EXPECT_EQ(gdi32_text_next_run(clip, 2, 20, 50, 3, 8, &pos, &start, &len), 0);

    // Vertically outside (line ends exactly at the clip top / starts at its bottom).
    pos = 0;
    EXPECT_EQ(gdi32_text_next_run(clip, 2, 20, -8, 3, 8, &pos, &start, &len), 0);
    pos = 0;
    EXPECT_EQ(gdi32_text_next_run(clip, 2, 20, 100, 3, 8, &pos, &start, &len), 0);
    // One pixel row of overlap is enough to count as visible.
    pos = 0;
    EXPECT_EQ(gdi32_text_next_run(clip, 2, 20, -7, 3, 8, &pos, &start, &len), 1);

    // Empty clip / empty text.
    pos = 0;
    EXPECT_EQ(gdi32_text_next_run(clip, 0, 20, 50, 3, 8, &pos, &start, &len), 0);
    pos = 0;
    EXPECT_EQ(gdi32_text_next_run(clip, 2, 20, 50, 0, 8, &pos, &start, &len), 0);

    // Cells running off the 32-bit coordinate range are simply invisible.
    const GdiRgnRect wide = {INT32_MIN, INT32_MIN, INT32_MAX, INT32_MAX};
    pos = 0;
    REQUIRE_EQ(gdi32_text_next_run(&wide, 1, INT32_MAX - 20, 0, 10, 8, &pos, &start, &len), 1);
    EXPECT_EQ(start, 0);
    EXPECT_EQ(len, 2); // cells [MAX-20, MAX-12) and [MAX-12, MAX-4); the third would overflow
    EXPECT_EQ(gdi32_text_next_run(&wide, 1, INT32_MAX - 20, 0, 10, 8, &pos, &start, &len), 0);
    pos = 0;
    EXPECT_EQ(gdi32_text_next_run(&wide, 1, 0, INT32_MAX - 3, 4, 8, &pos, &start, &len), 0);
}

void test_outline_edges()
{
    // For every small rect the edges must be pairwise disjoint and
    // cover exactly the border pixels of [l,t,l+w,t+h).
    for (int w = 1; w <= 6; ++w)
        for (int h = 1; h <= 6; ++h)
        {
            const int l = 3, t = 4;
            GdiRgnRect e[4];
            const int n = gdi32_outline_edges(l, t, w, h, e);
            EXPECT_TRUE(n >= 1 && n <= 4);
            const Bitmap got = rasterise(e, n);
            long long border = 0;
            bool same = true;
            for (int y = 0; y < kGrid; ++y)
                for (int x = 0; x < kGrid; ++x)
                {
                    const bool in = x >= l && x < l + w && y >= t && y < t + h;
                    const bool on_border = in && (x == l || x == l + w - 1 || y == t || y == t + h - 1);
                    border += on_border ? 1 : 0;
                    if (on_border != (got.at(x, y) != 0))
                        same = false;
                }
            EXPECT_TRUE(same);
            EXPECT_EQ(area_of(e, n), border); // disjoint
        }
    GdiRgnRect e[4];
    EXPECT_EQ(gdi32_outline_edges(0, 0, 0, 5, e), 0);
    EXPECT_EQ(gdi32_outline_edges(0, 0, 5, -1, e), 0);
    EXPECT_EQ(gdi32_outline_edges(INT32_MAX - 2, 0, 5, 5, e), 0); // right edge not representable

    // A frame half inside a clip: clipping its edges leaves exactly
    // the border pixels that are inside the clip.
    const GdiRgnRect clip = {0, 0, 10, 48};
    const int n = gdi32_outline_edges(5, 5, 20, 10, e); // x 5..24, y 5..14
    REQUIRE_EQ(n, 4);
    GdiRectList edges{};
    GdiRectList vis{};
    REQUIRE_EQ(gdi32_rl_assign(&edges, e, n), 1);
    REQUIRE_EQ(gdi32_rl_combine(&vis, gdi32_rl_cdata(&edges), edges.count, &clip, 1, GDI_RL_OP_AND), 1);
    // Top + bottom runs x 5..9 (5 px each) and the left edge rows 6..13 (8 px).
    EXPECT_EQ(area_of(gdi32_rl_cdata(&vis), vis.count), 5 + 5 + 8);
    EXPECT_EQ(GdiRgnPtIn(gdi32_rl_cdata(&vis), vis.count, 9, 5), 1);
    EXPECT_EQ(GdiRgnPtIn(gdi32_rl_cdata(&vis), vis.count, 10, 5), 0); // clipped
    EXPECT_EQ(GdiRgnPtIn(gdi32_rl_cdata(&vis), vis.count, 24, 9), 0); // right edge is outside
    EXPECT_EQ(GdiRgnPtIn(gdi32_rl_cdata(&vis), vis.count, 7, 9), 0);  // interior is not outline
    const GdiRgnRect whole = {5, 5, 25, 15};
    EXPECT_EQ(gdi32_rl_covers(&clip, 1, &whole), 0); // -> the clipped-edges path, not the kernel primitive
    gdi32_rl_clear(&edges);
    gdi32_rl_clear(&vis);
}

} // namespace

int main()
{
    test_module_heap();
    test_rect_list_storage();
    test_combine_matches_bitmap_model();
    test_combine_is_canonical_across_decompositions();
    test_combine_beyond_old_caps_is_exact();
    test_combine_allocation_failure_is_reported();
    test_covers();
    test_muldiv_round();
    test_clip_segment();
    test_text_runs();
    test_outline_edges();

    // Every list was released: no module-heap block outlives the test.
    EXPECT_EQ(live_blocks(), 0);
    return finish_main("gdi32_clip_engine");
}
