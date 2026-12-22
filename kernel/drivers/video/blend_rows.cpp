/*
 * DuetOS - row loops of the compositor over RAM surfaces. See blend_rows.h.
 */

#include "drivers/video/blend_rows.h"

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
    SurfaceBlendFillScalar(dst, dst_pitch, w, h, src_rgb, src_a);
}

u64 SurfaceBlendRgba(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch_px, u32 w, u32 h)
{
    return SurfaceBlendRgbaScalar(dst, dst_pitch, src, src_pitch_px, w, h);
}

void SurfaceCopy(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch, u32 w, u32 h)
{
    SurfaceCopyScalar(dst, dst_pitch, src, src_pitch, w, h);
}

void SurfaceCopyToLive(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch, u32 w, u32 h)
{
    SurfaceCopyScalar(dst, dst_pitch, src, src_pitch, w, h);
}

void SurfaceBlurEngine::Blur(u32* roi, u64 stride, u32 w, u32 h, u32 r, u32 passes, u32* line_scratch)
{
    BackdropBlurScalarEngine::Blur(roi, stride, w, h, r, passes, line_scratch);
}

void SurfaceBlurEngine::Tint(u32* roi, u64 stride, u32 w, u32 h, u32 tint_rgb, u8 tint_a)
{
    BackdropBlurScalarEngine::Tint(roi, stride, w, h, tint_rgb, tint_a);
}

} // namespace duetos::drivers::video
