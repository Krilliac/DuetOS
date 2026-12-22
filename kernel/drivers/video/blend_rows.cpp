/*
 * DuetOS - row loops of the compositor over RAM surfaces. See blend_rows.h.
 */

#include "drivers/video/blend_rows.h"

#include "arch/x86_64/fpu.h"
#include "arch/x86_64/kernel_simd.h"
#include "drivers/video/backdrop_blur.h"
#include "drivers/video/blend_math.h"

namespace duetos::drivers::video
{

namespace
{

inline u32* RowAt(u32* base, u64 pitch, u32 y)
{
    return reinterpret_cast<u32*>(reinterpret_cast<u8*>(base) + static_cast<u64>(y) * pitch);
}

inline const u32* RowAt(const u32* base, u64 pitch, u32 y)
{
    return reinterpret_cast<const u32*>(reinterpret_cast<const u8*>(base) + static_cast<u64>(y) * pitch);
}

constexpr u32 kBlurBandPixels = kSurfaceBandPixels / 4;

// BackdropBlurAndTintRect clamps the radius to the first; the vector rows and
// the ring in BlurColumns hold for radii up to the second.
static_assert(kBackdropBlurMaxRadius <= arch::kKernelSimdBlurMaxRadius);

constexpr bool WorthVectorSection(u32 w, u32 h, u32 min_pixels)
{
    return w >= kSurfaceVectorMinWidth && static_cast<u64>(w) * h >= min_pixels;
}

constexpr u32 BandRows(u32 w, u32 band_pixels)
{
    return (w >= band_pixels) ? 1u : band_pixels / w;
}

// Calls `band(first_row, rows, level)` until `h` rows are done, with one
// vector section around each call. `level` is None when it was refused.
template <typename BandFn> void ForEachBand(u32 w, u32 h, u32 band_pixels, BandFn band)
{
    const u32 band_rows = BandRows(w, band_pixels);
    for (u32 y = 0; y < h;)
    {
        const u32 rows = (h - y < band_rows) ? (h - y) : band_rows;
        const arch::KernelSimdSection simd;
        band(y, rows, simd.Level());
        y += rows;
    }
}

void CopyBands(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch, u32 w, u32 h, arch::KernelSimdLevel max_level)
{
    ForEachBand(w, h, kSurfaceBandPixels,
                [&](u32 first, u32 rows, arch::KernelSimdLevel level)
                {
                    u32* d = RowAt(dst, dst_pitch, first);
                    const u32* s = RowAt(src, src_pitch, first);
                    if (level == arch::KernelSimdLevel::None)
                    {
                        SurfaceCopyScalar(d, dst_pitch, s, src_pitch, w, rows);
                        return;
                    }
                    const bool wide = level == arch::KernelSimdLevel::Avx2 && max_level == arch::KernelSimdLevel::Avx2;
                    auto* const copy_row = wide ? &::KernelSimdCopyAvx2 : &::KernelSimdCopySse2;
                    for (u32 y = 0; y < rows; ++y)
                    {
                        copy_row(RowAt(d, dst_pitch, y), RowAt(s, src_pitch, y), w);
                    }
                });
}

void BlurRows(u32* roi, u64 stride, u32 w, u32 h, u32 r, u32* line_scratch)
{
    const arch::KernelSimdBlurDivide div = arch::KernelSimdBlurDivisor(r);
    ForEachBand(w, h, kBlurBandPixels,
                [&](u32 first, u32 rows, arch::KernelSimdLevel level)
                {
                    for (u32 y = 0; y < rows; ++y)
                    {
                        u32* row = roi + static_cast<u64>(first + y) * stride;
                        if (level == arch::KernelSimdLevel::None)
                        {
                            BackdropBlurLineScalar(row, 1, w, r, line_scratch);
                            continue;
                        }
                        ::KernelSimdBlurRowSse2(line_scratch, row, w, r, div.recip, div.shift);
                        ::KernelSimdCopySse2(row, line_scratch, w);
                    }
                });
}

void BlurColumns(u32* roi, u64 stride, u32 w, u32 h, u32 r, u32* line_scratch)
{
    const arch::KernelSimdBlurDivide div = arch::KernelSimdBlurDivisor(r);
    const u32 recip_shift = div.recip | (div.shift << 16);
    u32 ring[(arch::kKernelSimdBlurMaxRadius + 1) * 8];
    for (u32 x = 0; x < w;)
    {
        const arch::KernelSimdSection simd;
        u64 done = 0;
        while (x < w && done < kBlurBandPixels)
        {
            u32 columns = 1;
            if (simd.Level() == arch::KernelSimdLevel::Avx2 && w - x >= 8)
            {
                ::KernelSimdBlurColumnsAvx2(roi + x, stride * 4, h, r, recip_shift, ring);
                columns = 8;
            }
            else if (simd.Level() != arch::KernelSimdLevel::None && w - x >= 4)
            {
                ::KernelSimdBlurColumnsSse2(roi + x, stride * 4, h, r, recip_shift, ring);
                columns = 4;
            }
            else
            {
                BackdropBlurLineScalar(roi + x, stride, h, r, line_scratch);
            }
            x += columns;
            done += static_cast<u64>(columns) * h;
        }
    }
}

} // namespace

void SurfaceBlendFillScalar(u32* dst, u64 dst_pitch, u32 w, u32 h, u32 src_rgb, u8 src_a)
{
    for (u32 y = 0; y < h; ++y)
    {
        u32* row = RowAt(dst, dst_pitch, y);
        for (u32 x = 0; x < w; ++x)
        {
            row[x] = BlendOver(row[x], src_rgb, src_a);
        }
    }
}

u64 SurfaceBlendRgbaScalar(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch_px, u32 w, u32 h)
{
    u64 dirty = 0;
    for (u32 y = 0; y < h; ++y)
    {
        u32* row = RowAt(dst, dst_pitch, y);
        const u32* src_row = src + static_cast<u64>(y) * src_pitch_px;
        for (u32 x = 0; x < w; ++x)
        {
            const u32 s = src_row[x];
            const u8 a = static_cast<u8>(s >> 24);
            if (a == 0)
            {
                continue; // sparse-atlas fast path
            }
            row[x] = BlendOver(row[x], s & 0x00FFFFFFU, a);
            ++dirty;
        }
    }
    return dirty;
}

void SurfaceCopyScalar(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch, u32 w, u32 h)
{
    for (u32 y = 0; y < h; ++y)
    {
        u32* row = RowAt(dst, dst_pitch, y);
        const u32* src_row = RowAt(src, src_pitch, y);
        for (u32 x = 0; x < w; ++x)
        {
            row[x] = src_row[x];
        }
    }
}

void SurfaceBlendFill(u32* dst, u64 dst_pitch, u32 w, u32 h, u32 src_rgb, u8 src_a)
{
    if (src_a == 0)
    {
        return; // the rows would clear the unused top byte
    }
    if (!WorthVectorSection(w, h, kSurfaceBlendMinPixels))
    {
        SurfaceBlendFillScalar(dst, dst_pitch, w, h, src_rgb, src_a);
        return;
    }
    ForEachBand(w, h, kSurfaceBandPixels,
                [&](u32 first, u32 rows, arch::KernelSimdLevel level)
                {
                    u32* d = RowAt(dst, dst_pitch, first);
                    if (level == arch::KernelSimdLevel::None)
                    {
                        SurfaceBlendFillScalar(d, dst_pitch, w, rows, src_rgb, src_a);
                        return;
                    }
                    auto* const fill_row = (level == arch::KernelSimdLevel::Avx2) ? &::KernelSimdBlendFillAvx2
                                                                                  : &::KernelSimdBlendFillSse2;
                    for (u32 y = 0; y < rows; ++y)
                    {
                        fill_row(RowAt(d, dst_pitch, y), w, src_rgb, src_a);
                    }
                });
}

u64 SurfaceBlendRgba(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch_px, u32 w, u32 h)
{
    if (!WorthVectorSection(w, h, kSurfaceBlendMinPixels))
    {
        return SurfaceBlendRgbaScalar(dst, dst_pitch, src, src_pitch_px, w, h);
    }
    u64 dirty = 0;
    ForEachBand(w, h, kSurfaceBandPixels,
                [&](u32 first, u32 rows, arch::KernelSimdLevel level)
                {
                    u32* d = RowAt(dst, dst_pitch, first);
                    const u32* s = src + static_cast<u64>(first) * src_pitch_px;
                    if (level == arch::KernelSimdLevel::None)
                    {
                        dirty += SurfaceBlendRgbaScalar(d, dst_pitch, s, src_pitch_px, w, rows);
                        return;
                    }
                    auto* const blend_row = (level == arch::KernelSimdLevel::Avx2) ? &::KernelSimdBlendRgbaAvx2
                                                                                   : &::KernelSimdBlendRgbaSse2;
                    for (u32 y = 0; y < rows; ++y)
                    {
                        dirty += blend_row(RowAt(d, dst_pitch, y), s + static_cast<u64>(y) * src_pitch_px, w);
                    }
                });
    return dirty;
}

void SurfaceCopy(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch, u32 w, u32 h)
{
    if (!WorthVectorSection(w, h, kSurfaceCopyMinPixels))
    {
        SurfaceCopyScalar(dst, dst_pitch, src, src_pitch, w, h);
        return;
    }
    CopyBands(dst, dst_pitch, src, src_pitch, w, h, arch::KernelSimdLevel::Avx2);
}

void SurfaceCopyToLive(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch, u32 w, u32 h)
{
    if (!WorthVectorSection(w, h, kSurfaceCopyMinPixels))
    {
        SurfaceCopyScalar(dst, dst_pitch, src, src_pitch, w, h);
        return;
    }
    CopyBands(dst, dst_pitch, src, src_pitch, w, h, arch::KernelSimdLevel::Sse2);
}

void SurfaceBlurEngine::Blur(u32* roi, u64 stride, u32 w, u32 h, u32 r, u32 passes, u32* line_scratch)
{
    for (u32 pass = 0; pass < passes; ++pass)
    {
        BlurRows(roi, stride, w, h, r, line_scratch);
        BlurColumns(roi, stride, w, h, r, line_scratch);
    }
}

void SurfaceBlurEngine::Tint(u32* roi, u64 stride, u32 w, u32 h, u32 tint_rgb, u8 tint_a)
{
    SurfaceBlendFill(roi, stride * 4, w, h, tint_rgb, tint_a);
}

} // namespace duetos::drivers::video
