// tests/host/test_blend.cpp
//
// Hosted unit tests for the Porter-Duff "over" blend math used by
// FramebufferBlendRgba / FramebufferBlendFill in kernel/drivers/video/blend_math.h.
//
// The math is pure (no kernel deps, no MMIO) so we test it in isolation —
// fast iteration without a kernel boot.
//
// Also the vector row kernels of kernel/arch/x86_64/kernel_simd.S: the test
// links the kernel's own object code and holds every row against BlendOver
// (or a plain box blur), bit for bit, with guard pixels on both sides. ASan
// does not see into assembly, so the guards are what catches a stray store.

#include "host_test_helper.h"
#include "drivers/video/blend_math.h"

#ifdef DUETOS_HOST_SIMD_ROWS
#include "arch/x86_64/fpu.h"
#include "arch/x86_64/kernel_simd.h"
#include "drivers/video/backdrop_blur.h"
#include "drivers/video/blend_rows.h"
#include "kernel_simd_host.h"

#include <algorithm>
#include <cstdio>
#include <vector>
#endif

using duetos::u32;
using duetos::drivers::video::BlendOver;

#ifdef DUETOS_HOST_SIMD_ROWS

// Which copy row blend_rows.cpp picked: test_blend links with --wrap for both,
// so every call from another object lands here first. Without AVX2 on this CPU
// the SSE2 row does the AVX2 row's work, and the choice is still checked.
namespace
{
duetos::u64 g_copy_rows_sse2 = 0;
duetos::u64 g_copy_rows_avx2 = 0;
} // namespace

extern "C"
{
    void __real_KernelSimdCopySse2(u32* dst, const u32* src, duetos::u64 count);
    void __real_KernelSimdCopyAvx2(u32* dst, const u32* src, duetos::u64 count);

    void __wrap_KernelSimdCopySse2(u32* dst, const u32* src, duetos::u64 count)
    {
        ++g_copy_rows_sse2;
        __real_KernelSimdCopySse2(dst, src, count);
    }

    void __wrap_KernelSimdCopyAvx2(u32* dst, const u32* src, duetos::u64 count)
    {
        ++g_copy_rows_avx2;
        auto* const row = __builtin_cpu_supports("avx2") ? &__real_KernelSimdCopyAvx2 : &__real_KernelSimdCopySse2;
        row(dst, src, count);
    }
}

namespace
{

using duetos::u64;
using duetos::u8;
using duetos::arch::KernelSimdLevel;
using duetos::arch::KernelSimdPickLevel;

constexpr u32 kGuard = 0xDEADBEEFU;
constexpr u32 kGuardPixels = 16; // two AVX2 vectors on each side
constexpr u32 kMaxWidth = 67;    // vector blocks, a half block and a tail

u32 g_random = 0x1234567U;
u32 Random()
{
    g_random ^= g_random << 13;
    g_random ^= g_random >> 17;
    g_random ^= g_random << 5;
    return g_random;
}

struct RowKernels
{
    const char* name;
    void (*fill)(u32*, u64, u32, u32);
    u64 (*rgba)(u32*, const u32*, u64);
    void (*copy)(u32*, const u32*, u64);
    void (*columns)(u32*, u64, u64, u64, u32, void*);
    u32 column_block;
};

constexpr RowKernels kSse2 = {
    "sse2", KernelSimdBlendFillSse2, KernelSimdBlendRgbaSse2, KernelSimdCopySse2, KernelSimdBlurColumnsSse2, 4};
constexpr RowKernels kAvx2 = {
    "avx2", KernelSimdBlendFillAvx2, KernelSimdBlendRgbaAvx2, KernelSimdCopyAvx2, KernelSimdBlurColumnsAvx2, 8};

// A row of `width` pixels at any 4-byte alignment between guard pixels.
struct GuardedRow
{
    std::vector<u32> cells;
    u32 offset;
    u32 width;

    GuardedRow(u32 w, u32 misalign) : cells(w + 2 * kGuardPixels + 8, kGuard), offset(kGuardPixels + misalign), width(w)
    {
    }
    u32* Data() { return cells.data() + offset; }
    bool GuardsIntact() const
    {
        for (u32 i = 0; i < cells.size(); ++i)
        {
            if ((i < offset || i >= offset + width) && cells[i] != kGuard)
            {
                return false;
            }
        }
        return true;
    }
};

// Every (src, dst, alpha) triple of one channel, all three channels at once.
void TestFillExhaustive(const RowKernels& k)
{
    u64 wrong = 0;
    std::vector<u32> row(256);
    for (u32 a = 0; a < 256; ++a)
    {
        for (u32 s = 0; s < 256; ++s)
        {
            const u32 src = (s << 16) | ((255U - s) << 8) | ((s * 7U) & 0xFFU);
            for (u32 d = 0; d < 256; ++d)
            {
                row[d] = (d << 16) | (d << 8) | d;
            }
            k.fill(row.data(), row.size(), src, a);
            for (u32 d = 0; d < 256; ++d)
            {
                wrong += (row[d] != BlendOver((d << 16) | (d << 8) | d, src, static_cast<u8>(a))) ? 1U : 0U;
            }
        }
    }
    EXPECT_EQ(wrong, 0ULL);
}

void TestRowsAllWidths(const RowKernels& k)
{
    u64 wrong = 0;
    u64 guards_hit = 0;
    u64 wrong_counts = 0;
    for (u32 width = 0; width <= kMaxWidth; ++width)
    {
        for (u32 alpha = 0; alpha < 256; ++alpha)
        {
            GuardedRow dst(width, alpha % 8U);
            GuardedRow src(width, (alpha / 8U) % 8U);
            std::vector<u32> before(width);
            for (u32 i = 0; i < width; ++i)
            {
                before[i] = Random() & 0x00FFFFFFU;
                dst.Data()[i] = before[i];
            }
            const u32 rgb = Random() & 0x00FFFFFFU;
            k.fill(dst.Data(), width, rgb, alpha);
            for (u32 i = 0; i < width; ++i)
            {
                wrong += (dst.Data()[i] != BlendOver(before[i], rgb, static_cast<u8>(alpha))) ? 1U : 0U;
            }
            guards_hit += dst.GuardsIntact() ? 0U : 1U;

            // Per-pixel alpha: this alpha mixed with random, clear and opaque
            // pixels. dst carries a top byte here; alpha 0 must keep it.
            u64 want_dirty = 0;
            for (u32 i = 0; i < width; ++i)
            {
                const u32 pick = Random() % 6U;
                const u32 a = (pick < 3U) ? alpha : (pick == 3U) ? 0U : (pick == 4U) ? 255U : (Random() & 0xFFU);
                src.Data()[i] = (a << 24) | (Random() & 0x00FFFFFFU);
                before[i] = Random();
                dst.Data()[i] = before[i];
                want_dirty += (a != 0U) ? 1U : 0U;
            }
            const std::vector<u32> src_before = src.cells;
            const u64 dirty = k.rgba(dst.Data(), src.Data(), width);
            for (u32 i = 0; i < width; ++i)
            {
                const u32 s = src.Data()[i];
                const u32 want = BlendOver(before[i], s & 0x00FFFFFFU, static_cast<u8>(s >> 24));
                wrong += (dst.Data()[i] != want) ? 1U : 0U;
            }
            wrong_counts += (dirty != want_dirty) ? 1U : 0U;
            guards_hit += (dst.GuardsIntact() && src.cells == src_before) ? 0U : 1U;

            k.copy(dst.Data(), src.Data(), width);
            wrong += std::equal(src.Data(), src.Data() + width, dst.Data()) ? 0U : 1U;
            guards_hit += (dst.GuardsIntact() && src.cells == src_before) ? 0U : 1U;
        }
    }
    EXPECT_EQ(wrong, 0ULL);
    EXPECT_EQ(wrong_counts, 0ULL);
    EXPECT_EQ(guards_hit, 0ULL);

    // Whole vectors without a visible pixel are skipped, not stored.
    std::vector<u32> clear_src(64, 0x00ABCDEFU);
    std::vector<u32> keep(64, 0x55123456U);
    EXPECT_EQ(k.rgba(keep.data(), clear_src.data(), keep.size()), 0ULL);
    EXPECT_TRUE(std::all_of(keep.begin(), keep.end(), [](u32 p) { return p == 0x55123456U; }));
}

u32 Channel(u32 pixel, u32 c)
{
    return (pixel >> (8U * c)) & 0xFFU;
}

// Box blur of `line`, written from its definition.
std::vector<u32> BlurReference(const std::vector<u32>& line, u32 radius)
{
    const int last = static_cast<int>(line.size()) - 1;
    std::vector<u32> out(line.size());
    for (int x = 0; x <= last; ++x)
    {
        u32 pixel = 0;
        for (u32 c = 0; c < 3; ++c)
        {
            u32 sum = 0;
            for (int k = x - static_cast<int>(radius); k <= x + static_cast<int>(radius); ++k)
            {
                sum += Channel(line[static_cast<u32>(std::clamp(k, 0, last))], c);
            }
            pixel |= ((sum + radius) / (2U * radius + 1U)) << (8U * c);
        }
        out[static_cast<u32>(x)] = pixel;
    }
    return out;
}

void TestBlurDivisor()
{
    u64 wrong = 0;
    for (u32 radius = 1; radius <= duetos::arch::kKernelSimdBlurMaxRadius; ++radius)
    {
        const u32 d = 2U * radius + 1U;
        const auto div = duetos::arch::KernelSimdBlurDivisor(radius);
        EXPECT_TRUE(div.recip <= 0xFFFFU);
        for (u32 n = 0; n <= 255U * d + radius; ++n)
        {
            wrong += (((n * div.recip) >> 16) >> div.shift) != n / d ? 1U : 0U;
        }
    }
    EXPECT_EQ(wrong, 0ULL);
}

void TestBlurRow()
{
    u64 wrong = 0;
    u64 guards_hit = 0;
    for (u32 radius = 1; radius <= duetos::arch::kKernelSimdBlurMaxRadius; ++radius)
    {
        const auto div = duetos::arch::KernelSimdBlurDivisor(radius);
        for (u32 width = 1; width <= kMaxWidth; ++width)
        {
            GuardedRow in(width, width % 4U);
            GuardedRow out(width, radius % 4U);
            std::vector<u32> line(width);
            for (u32 i = 0; i < width; ++i)
            {
                line[i] = (width % 3U == 0U) ? 0xFFFFFFFFU : Random(); // top byte must not matter
                in.Data()[i] = line[i];
            }
            KernelSimdBlurRowSse2(out.Data(), in.Data(), width, radius, div.recip, div.shift);
            const std::vector<u32> want = BlurReference(line, radius);
            wrong += std::equal(want.begin(), want.end(), out.Data()) ? 0U : 1U;
            guards_hit += (in.GuardsIntact() && out.GuardsIntact()) ? 0U : 1U;
        }
    }
    EXPECT_EQ(wrong, 0ULL);
    EXPECT_EQ(guards_hit, 0ULL);
}

void TestBlurColumns(const RowKernels& k)
{
    u64 wrong = 0;
    u64 guards_hit = 0;
    const u32 stride = k.column_block + 5U;
    for (u32 radius = 1; radius <= duetos::arch::kKernelSimdBlurMaxRadius; ++radius)
    {
        const auto div = duetos::arch::KernelSimdBlurDivisor(radius);
        for (u32 rows = 1; rows <= 40; ++rows)
        {
            std::vector<u32> area(static_cast<std::size_t>(stride) * (rows + 2U), kGuard);
            u32* top = area.data() + stride + 2U;
            std::vector<std::vector<u32>> columns(k.column_block, std::vector<u32>(rows));
            for (u32 y = 0; y < rows; ++y)
            {
                for (u32 x = 0; x < k.column_block; ++x)
                {
                    columns[x][y] = (rows % 5U == 0U) ? 0x00FFFFFFU : Random();
                    top[y * stride + x] = columns[x][y];
                }
            }
            const u32 ring_pixels = (radius + 1U) * k.column_block;
            GuardedRow ring(ring_pixels, rows % 4U);
            k.columns(top, stride * 4ULL, rows, radius, div.recip | (div.shift << 16), ring.Data());
            u64 guard_cells = 0;
            for (u32 x = 0; x < k.column_block; ++x)
            {
                const std::vector<u32> want = BlurReference(columns[x], radius);
                for (u32 y = 0; y < rows; ++y)
                {
                    wrong += (top[y * stride + x] != want[y]) ? 1U : 0U;
                    top[y * stride + x] = kGuard;
                }
            }
            for (const u32 cell : area)
            {
                guard_cells += (cell != kGuard) ? 1U : 0U;
            }
            guards_hit += (guard_cells == 0 && ring.GuardsIntact()) ? 0U : 1U;
        }
    }
    EXPECT_EQ(wrong, 0ULL);
    EXPECT_EQ(guards_hit, 0ULL);
}

void TestPickLevel()
{
    constexpr u32 kSse2Cpu = (1U << 24) | (1U << 25) | (1U << 26);
    constexpr u32 kAvx2Bit = 1U << 5;
    EXPECT_TRUE(KernelSimdPickLevel(kSse2Cpu, kAvx2Bit, 0x7, 832) == KernelSimdLevel::Avx2);
    EXPECT_TRUE(KernelSimdPickLevel(kSse2Cpu, 0, 0x7, 832) == KernelSimdLevel::Sse2);
    // AVX2 in CPUID but no YMM state in XCR0: neither usable nor saved.
    EXPECT_TRUE(KernelSimdPickLevel(kSse2Cpu, kAvx2Bit, 0x3, 576) == KernelSimdLevel::Sse2);
    EXPECT_TRUE(KernelSimdPickLevel(kSse2Cpu, kAvx2Bit, 0, 512) == KernelSimdLevel::Sse2);
    // State the per-CPU buffer cannot hold, or no SSE state at all.
    EXPECT_TRUE(KernelSimdPickLevel(kSse2Cpu, kAvx2Bit, 0xE7, 2696) == KernelSimdLevel::None);
    EXPECT_TRUE(KernelSimdPickLevel(kSse2Cpu, kAvx2Bit, 0x1, 576) == KernelSimdLevel::None);
    EXPECT_TRUE(KernelSimdPickLevel(1U << 24, kAvx2Bit, 0x7, 832) == KernelSimdLevel::None);
}

// The compositor's own entry points. Shapes: too small for a section, one
// band, several bands, one row longer than a band. Copies start later.
struct Shape
{
    u32 w;
    u32 h;
    u64 blend_sections; // 0: scalar
    u64 copy_sections;
};

constexpr Shape kShapes[] = {{7, 700, 0, 0}, {255, 1, 0, 0},  {256, 1, 1, 0},  {67, 5, 1, 0},     {63, 65, 1, 0},
                             {64, 64, 1, 1}, {333, 98, 1, 1}, {333, 99, 2, 2}, {1000, 131, 5, 5}, {40000, 2, 2, 2}};

void TestSurfaceRows(duetos_host_test::SimdHostLevel level, u64 granted)
{
    using namespace duetos::drivers::video;
    using namespace duetos_host_test;
    for (const Shape& shape : kShapes)
    {
        const u64 pitch_px = shape.w + 3U;
        const u64 cells = pitch_px * shape.h;
        std::vector<u32> start(cells);
        std::vector<u32> src(cells);
        for (u64 i = 0; i < cells; ++i)
        {
            start[i] = Random() & 0x00FFFFFFU;
            src[i] = (i % 5U == 0U) ? (Random() & 0x00FFFFFFU) : Random();
        }
        std::vector<u32> want = start;
        std::vector<u32> got = start;
        const u64 available = (level == SimdHostLevel::None) ? 0 : granted;
        const u64 expect_sections = std::min(shape.blend_sections, available);
        const u64 expect_copy_sections = std::min(shape.copy_sections, available);

        SimdHostStatsReset();
        SimdHostSetLevel(level, granted);
        SurfaceBlendFill(got.data(), pitch_px * 4, shape.w, shape.h, 0x00C08040U, 0x61);
        SurfaceBlendFillScalar(want.data(), pitch_px * 4, shape.w, shape.h, 0x00C08040U, 0x61);
        EXPECT_TRUE(got == want);
        EXPECT_EQ(SimdHostStatsRead().begins, expect_sections);
        EXPECT_EQ(SimdHostStatsRead().ends, expect_sections);

        SimdHostStatsReset();
        SimdHostSetLevel(level, granted);
        const u64 dirty = SurfaceBlendRgba(got.data(), pitch_px * 4, src.data(), pitch_px, shape.w, shape.h);
        const u64 want_dirty =
            SurfaceBlendRgbaScalar(want.data(), pitch_px * 4, src.data(), pitch_px, shape.w, shape.h);
        EXPECT_EQ(dirty, want_dirty);
        EXPECT_TRUE(got == want);
        EXPECT_EQ(SimdHostStatsRead().begins, expect_sections);

        for (const auto copy : {&SurfaceCopy, &SurfaceCopyToLive})
        {
            SimdHostStatsReset();
            SimdHostSetLevel(level, granted);
            got = start;
            want = start;
            copy(got.data(), pitch_px * 4, src.data(), pitch_px * 4, shape.w, shape.h);
            SurfaceCopyScalar(want.data(), pitch_px * 4, src.data(), pitch_px * 4, shape.w, shape.h);
            EXPECT_TRUE(got == want);
            EXPECT_EQ(SimdHostStatsRead().begins, expect_copy_sections);
        }
    }

    // alpha 0 leaves even the unused top byte alone, as BlendOver does.
    std::vector<u32> keep(256, 0x77123456U);
    SimdHostSetLevel(level, granted);
    SurfaceBlendFill(keep.data(), 256 * 4, 256, 1, 0x00FFFFFFU, 0);
    EXPECT_TRUE(std::all_of(keep.begin(), keep.end(), [](u32 p) { return p == 0x77123456U; }));
}

void TestSurfaceBlur(duetos_host_test::SimdHostLevel level, u64 granted)
{
    using namespace duetos::drivers::video;
    using namespace duetos_host_test;
    constexpr u32 kW = 320;
    constexpr u32 kH = 200;
    std::vector<u32> scratch(kBackdropBlurMaxLine);
    RoundedCornerUnderlay corners{};
    struct Rect
    {
        u32 x, y, w, h;
    };
    for (const Rect& rect : {Rect{3, 5, 301, 180}, Rect{0, 0, kW, kH}, Rect{310, 190, 64, 64}, Rect{9, 9, 3, 50},
                             Rect{17, 2, 6, 1}, Rect{40, 40, 75, 33}})
    {
        for (const u32 radius : {1U, 4U, 5U, 6U, 16U})
        {
            std::vector<u32> want(static_cast<std::size_t>(kW) * kH);
            for (u32& p : want)
            {
                p = Random() & 0x00FFFFFFU;
            }
            std::vector<u32> got = want;
            const u32 passes = 1U + radius % 3U;
            const u32 tint = (radius == 6U) ? 0U : (radius == 5U) ? 0xFF102030U : 0x90203050U;
            SimdHostStatsReset();
            SimdHostSetLevel(level, granted);
            const auto a = BackdropBlurAndTintRect<SurfaceBlurEngine>(got.data(), kW, kH, kW, rect.x, rect.y, rect.w,
                                                                      rect.h, radius, passes, tint, scratch.data(),
                                                                      scratch.size(), 8, &corners);
            const auto b = BackdropBlurAndTintRect(want.data(), kW, kH, kW, rect.x, rect.y, rect.w, rect.h, radius,
                                                   passes, tint, scratch.data(), scratch.size(), 8, &corners);
            EXPECT_TRUE(a.applied && b.applied);
            EXPECT_TRUE(got == want);
            EXPECT_EQ(SimdHostStatsRead().begins, SimdHostStatsRead().ends);
            EXPECT_TRUE(level == SimdHostLevel::None || SimdHostStatsRead().begins > 0);
        }
    }
}

void TestSurfaces()
{
    using duetos_host_test::SimdHostLevel;
    for (const SimdHostLevel level : {SimdHostLevel::None, SimdHostLevel::Sse2, SimdHostLevel::Avx2})
    {
        if (level > duetos_host_test::SimdHostBest())
        {
            continue;
        }
        // Also with a section refused half way, as after a panic.
        for (const u64 granted : {~0ULL, 0ULL, 1ULL})
        {
            TestSurfaceRows(level, granted);
        }
        TestSurfaceBlur(level, ~0ULL);
        if (level != SimdHostLevel::None)
        {
            TestSurfaceBlur(level, 1ULL);
        }
    }
}

// A hypervisor that traps a framebuffer access has to emulate the instruction,
// so the live copy stays on SSE2 rows even where the CPU would take AVX2.
void TestLiveCopyNeverUsesAvx2()
{
    using namespace duetos::drivers::video;
    using duetos_host_test::SimdHostLevel;
    constexpr u32 kW = 512;
    constexpr u32 kH = 128; // two vector sections
    static_assert(kW * kH > kSurfaceBandPixels);
    struct Case
    {
        void (*copy)(u32*, u64, const u32*, u64, u32, u32);
        SimdHostLevel level;
        u64 sse2_rows;
        u64 avx2_rows;
    };
    for (const Case& c : {Case{&SurfaceCopy, SimdHostLevel::Avx2, 0, kH},
                          Case{&SurfaceCopyToLive, SimdHostLevel::Avx2, kH, 0},
                          Case{&SurfaceCopy, SimdHostLevel::Sse2, kH, 0},
                          Case{&SurfaceCopyToLive, SimdHostLevel::Sse2, kH, 0}})
    {
        std::vector<u32> src(static_cast<std::size_t>(kW) * kH);
        for (u32& p : src)
        {
            p = Random();
        }
        std::vector<u32> dst(src.size(), kGuard);
        g_copy_rows_sse2 = 0;
        g_copy_rows_avx2 = 0;
        duetos_host_test::SimdHostSetLevel(c.level, ~0ULL);
        c.copy(dst.data(), kW * 4, src.data(), kW * 4, kW, kH);
        EXPECT_TRUE(dst == src);
        EXPECT_EQ(g_copy_rows_sse2, c.sse2_rows);
        EXPECT_EQ(g_copy_rows_avx2, c.avx2_rows);
    }
}

void TestVectorRows()
{
    TestPickLevel();
    TestBlurDivisor();
    TestBlurRow();
    const bool has_avx2 = duetos_host_test::SimdHostBest() == duetos_host_test::SimdHostLevel::Avx2;
    std::printf("vector rows: sse2%s\n", has_avx2 ? " avx2" : " (no AVX2 on this CPU: NOT TESTED)");
    for (const RowKernels* k : {&kSse2, &kAvx2})
    {
        if (k == &kAvx2 && !has_avx2)
        {
            continue;
        }
        TestFillExhaustive(*k);
        TestRowsAllWidths(*k);
        TestBlurColumns(*k);
    }
}

} // namespace

#endif // DUETOS_HOST_SIMD_ROWS

int main()
{
#ifdef DUETOS_HOST_SIMD_ROWS
    TestVectorRows();
    TestSurfaces();
    TestLiveCopyNeverUsesAvx2();
#endif

    // ----- blend alpha=0 keeps dst -----
    {
        const u32 result = BlendOver(/*dst*/ 0x123456, /*src*/ 0xABCDEF, /*src_a*/ 0);
        EXPECT_EQ(result, 0x123456u);
    }

    // ----- blend alpha=255 replaces dst -----
    {
        const u32 result = BlendOver(0x123456, 0xABCDEF, 255);
        EXPECT_EQ(result, 0xABCDEFu);
    }

    // ----- blend alpha=128 is roughly halfway -----
    {
        const u32 mid = BlendOver(0x000000, 0xFFFFFF, 128);
        // Each channel should be ~128 — accept rounding within ±2
        const u32 r_chan = (mid >> 16) & 0xFF;
        const u32 g_chan = (mid >> 8) & 0xFF;
        const u32 b_chan = (mid >> 0) & 0xFF;

        EXPECT_TRUE(r_chan >= 126 && r_chan <= 130);
        EXPECT_TRUE(g_chan >= 126 && g_chan <= 130);
        EXPECT_TRUE(b_chan >= 126 && b_chan <= 130);
    }

    // ----- blend per-channel correctness -----
    {
        // Blue full over red full at alpha=128 → midpoint of each channel
        const u32 result = BlendOver(/*dst*/ 0xFF0000, /*src*/ 0x0000FF, 128);

        const u32 r_chan = (result >> 16) & 0xFF;
        const u32 g_chan = (result >> 8) & 0xFF;
        const u32 b_chan = (result >> 0) & 0xFF;

        // Red channel: full (0xFF) blended toward nothing (0x00) at alpha=128
        EXPECT_TRUE(r_chan >= 126 && r_chan <= 130);
        // Green channel: no contribution from either
        EXPECT_EQ(g_chan, 0u);
        // Blue channel: nothing (0x00) blended toward full (0xFF) at alpha=128
        EXPECT_TRUE(b_chan >= 126 && b_chan <= 130);
    }

    return ::duetos_host_test::finish_main(__FILE__);
}
