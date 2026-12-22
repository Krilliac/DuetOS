#include "subsystems/graphics/graphics.h"
#include "subsystems/graphics/graphics_vk_internal.h"

#include "drivers/video/display_info.h"
#include "drivers/video/framebuffer.h"

/*
 * DuetOS — Vulkan ICD software rasterizer.
 *
 * What this paints (v1.3):
 *   - Triangles, lines, and points emitted by `vkCmdDraw` and
 *     `vkCmdDrawIndexed` against either a scanout-backed render
 *     target (pixels land in the live framebuffer) or an
 *     image-backed render target (a non-scanout VkImage bound to
 *     host-visible memory in any recognised format — BGRA8,
 *     RGBA8, R8, R8G8, R16, RGBA32F, RGB8, BGR8, RGBA8_SRGB,
 *     R5G6B5_UNORM_PACK16).
 *   - Topologies: PointList (0), LineList (1), LineStrip (2),
 *     TriangleList (3), TriangleStrip (4), TriangleFan (5).
 *   - Per-vertex colour interpolation (Gouraud shading) for
 *     triangles via integer barycentric weights. Lines and
 *     points are flat-shaded with the first vertex's colour.
 *   - Per-pixel alpha when the interpolated alpha is < 0xFF —
 *     blended through `FramebufferBlendPixel` (src-over) or
 *     format-aware read-modify-write on off-screen images.
 *   - Scissor enforcement when the most-recent
 *     `vkCmdSetScissor` recorded a non-empty rect.
 *   - Front-face culling: `vkCmdSetCullMode` +
 *     `vkCmdSetFrontFace` drop triangles whose screen-space
 *     orientation matches the cull selection before bbox walk.
 *   - Per-render-target 16-bit software depth buffer when the
 *     vertex format is v1 and `vkCmdSetDepthTestEnable` is on
 *     (for both scanout and off-screen image targets); Z is
 *     interpolated barycentrically and compared per
 *     `vkCmdSetDepthCompareOp`.
 *
 * Vertex formats (selected by `vkCmdSetVertexFormatDuet`):
 *   v0 (default, 8 bytes): `{i16 x_px; i16 y_px; u32 argb;}`
 *   v1 (12 bytes):         `{i16 x_px; i16 y_px; i16 z;
 *                            u16 _reserved; u32 argb;}`
 *   `argb` is 0xAARRGGBB; the high byte drives alpha blending.
 *
 * Indexed draws read indices from the buffer bound by
 * `vkCmdBindIndexBuffer` (UINT16 or UINT32) and offset each by
 * the draw's `vertex_offset` before vertex-buffer lookup.
 *
 * `vk_triangles_drawn` ticks per dispatched triangle regardless
 * of whether pixels reach the framebuffer (counter bumps before
 * resource resolution / scanout gate). Points and lines do not
 * tick the triangle counter.
 *
 * Out of scope today:
 *   - Texture sampling (no descriptor set fetch path).
 *   - Multi-binding vertex buffers (only binding 0 is read).
 *   - Perspective-correct interpolation (rasterizer is affine).
 *   - Wide / textured lines.
 */

namespace duetos::subsystems::graphics::internal
{

namespace
{

struct VertexV0
{
    i16 x_px;
    i16 y_px;
    i32 z_raw; // [-32768, 32767]; 0 for v0 (no depth)
    u32 argb;
};

// Resolved render-target descriptor. `scanout` targets paint
// through the framebuffer driver (FramebufferPutPixel /
// FramebufferBlendPixel + damage tracking); memory targets paint
// directly into the image's host-visible backing in `format`.
struct RasterTarget
{
    bool scanout;
    u8* base; // non-null iff !scanout — first byte of the backing
    u32 w;    // image extent (texels)
    u32 h;
    u32 format;
    u32 bytes_per_texel;
};

// Drawable surface extent. Scanout targets are additionally
// clipped by the live framebuffer extent (the image may be
// declared larger than the mode); memory targets own their full
// extent.
inline i32 SurfaceW(const RasterTarget& t, const RasterState& st)
{
    if (!t.scanout)
        return static_cast<i32>(t.w);
    return static_cast<i32>(t.w < st.fb_w ? t.w : st.fb_w);
}

inline i32 SurfaceH(const RasterTarget& t, const RasterState& st)
{
    if (!t.scanout)
        return static_cast<i32>(t.h);
    return static_cast<i32>(t.h < st.fb_h ? t.h : st.fb_h);
}

// True when the target can't accept any pixel at all (zero extent,
// or a scanout target without a live framebuffer extent snapshot).
inline bool TargetUnusable(const RasterTarget& t, const RasterState& st)
{
    if (t.w == 0 || t.h == 0)
        return true;
    return t.scanout && (st.fb_w == 0 || st.fb_h == 0);
}

// Format-aware readback into 0xAARRGGBB for off-screen targets.
inline u32 TargetReadPixel(const RasterTarget& t, u32 x, u32 y)
{
    if (t.scanout || t.base == nullptr || x >= t.w || y >= t.h)
        return 0xFF000000u;
    const u64 off = (static_cast<u64>(y) * t.w + x) * t.bytes_per_texel;
    return UnpackPixelFormatToArgb(t.format, t.base + off);
}

// Opaque store. `rgb` is 0x00RRGGBB; memory targets keep an opaque
// alpha byte so a later readback compares equal to the packed
// 0xFFRRGGBB the caller fed in.
inline void TargetPutPixel(const RasterTarget& t, u32 x, u32 y, u32 rgb)
{
    if (t.scanout)
    {
        drivers::video::FramebufferPutPixel(x, y, rgb);
        return;
    }
    if (t.base != nullptr && x < t.w && y < t.h)
    {
        const u64 off = (static_cast<u64>(y) * t.w + x) * t.bytes_per_texel;
        PackPixelArgbToFormat(t.format, 0xFF000000u | rgb, t.base + off);
    }
}

// Src-over blend. Mirrors FramebufferBlendPixel's integer
// arithmetic so the two target kinds shade identically across all
// recognised image formats.
inline void TargetBlendPixel(const RasterTarget& t, u32 x, u32 y, u32 argb)
{
    if (t.scanout)
    {
        drivers::video::FramebufferBlendPixel(x, y, argb);
        return;
    }
    if (t.base == nullptr || x >= t.w || y >= t.h)
        return;
    const u32 a = (argb >> 24) & 0xFFu;
    const u64 off = (static_cast<u64>(y) * t.w + x) * t.bytes_per_texel;
    if (a == 0xFFu)
    {
        PackPixelArgbToFormat(t.format, argb, t.base + off);
        return;
    }
    if (a == 0u)
        return;
    const u32 inv = 255u - a;
    const u32 d = TargetReadPixel(t, x, y);
    const u32 r = (((argb >> 16) & 0xFFu) * a + ((d >> 16) & 0xFFu) * inv + 127u) / 255u;
    const u32 g = (((argb >> 8) & 0xFFu) * a + ((d >> 8) & 0xFFu) * inv + 127u) / 255u;
    const u32 b = ((argb & 0xFFu) * a + (d & 0xFFu) * inv + 127u) / 255u;
    PackPixelArgbToFormat(t.format, 0xFF000000u | (r << 16) | (g << 8) | b, t.base + off);
}

// Configurable color-blend write path. When `st.blend_enable` or
// `st.color_blend.enable` is active on an off-screen render target, blends
// using the full Vulkan VkBlendOp / VkBlendFactor state in pure integer math;
// otherwise preserves the legacy opaque / src-over fast path.
inline void TargetWriteColor(const RasterTarget& t, const RasterState& st, u32 x, u32 y, u32 argb)
{
    if (!t.scanout && (st.blend_enable || st.color_blend.enable))
    {
        if (t.base == nullptr || x >= t.w || y >= t.h)
            return;
        vk_depth::ColorBlendState eff = st.color_blend;
        eff.enable = true;
        const u32 dst = TargetReadPixel(t, x, y);
        const u32 blended = vk_depth::BlendArgbPixel(argb, dst, eff);
        const u64 off = (static_cast<u64>(y) * t.w + x) * t.bytes_per_texel;
        PackPixelArgbToFormat(t.format, blended, t.base + off);
        return;
    }
    if (!t.scanout && st.color_blend.color_write_mask != 0x0Fu)
    {
        if (t.base == nullptr || x >= t.w || y >= t.h)
            return;
        vk_depth::ColorBlendState mask_only = st.color_blend;
        mask_only.enable = false;
        const u32 dst = TargetReadPixel(t, x, y);
        const u32 masked = vk_depth::BlendArgbPixel(argb, dst, mask_only);
        const u64 off = (static_cast<u64>(y) * t.w + x) * t.bytes_per_texel;
        PackPixelArgbToFormat(t.format, masked, t.base + off);
        return;
    }
    const u32 a = (argb >> 24) & 0xFFu;
    if (a == 0xFFu)
        TargetPutPixel(t, x, y, argb & 0x00FFFFFFu);
    else if (a > 0u)
        TargetBlendPixel(t, x, y, argb);
}

// Damage is a compositor concept — only scanout targets track it.
inline void TargetAddDamage(const RasterTarget& t, u32 x, u32 y, u32 w, u32 h)
{
    if (t.scanout)
        drivers::video::FramebufferAddDamage(x, y, w, h);
}

// Vulkan spec values for VkPrimitiveTopology.
inline constexpr u32 kTopologyPointList = 0;
inline constexpr u32 kTopologyLineList = 1;
inline constexpr u32 kTopologyLineStrip = 2;
inline constexpr u32 kTopologyTriangleList = 3;
inline constexpr u32 kTopologyTriangleStrip = 4;
inline constexpr u32 kTopologyTriangleFan = 5;

// Vulkan spec values for VkCullModeFlagBits / VkFrontFace.
inline constexpr u32 kCullNone = 0;
inline constexpr u32 kCullFront = 1;
inline constexpr u32 kCullBack = 2;
inline constexpr u32 kCullBoth = 3;
inline constexpr u32 kFrontFaceCounterClockwise = 0;

inline constexpr u32 kCompareAlways = 7;

inline constexpr u64 kStrideV0 = 8;
inline constexpr u64 kStrideV1 = 12;

inline i64 EdgeFn(i32 ax, i32 ay, i32 bx, i32 by, i32 cx, i32 cy)
{
    const i64 dx1 = static_cast<i64>(bx) - ax;
    const i64 dy1 = static_cast<i64>(by) - ay;
    const i64 dx2 = static_cast<i64>(cx) - ax;
    const i64 dy2 = static_cast<i64>(cy) - ay;
    return dx1 * dy2 - dy1 * dx2;
}

inline i32 Min3(i32 a, i32 b, i32 c)
{
    i32 m = a < b ? a : b;
    return m < c ? m : c;
}
inline i32 Max3(i32 a, i32 b, i32 c)
{
    i32 m = a > b ? a : b;
    return m > c ? m : c;
}

inline u32 LerpChannel(u32 c0, u32 c1, u32 c2, u64 w0, u64 w1, u64 w2, u64 sum)
{
    // Integer barycentric interp: the three weights are the
    // unsigned edge magnitudes opposite each vertex; their sum
    // equals the unsigned triangle area * 2. /(sum) yields the
    // correctly-rounded channel value.
    if (sum == 0)
        return c0;
    const u64 acc = w0 * c0 + w1 * c1 + w2 * c2 + (sum / 2u);
    const u64 v = acc / sum;
    return static_cast<u32>(v > 0xFFu ? 0xFFu : v);
}

// Read a v0 or v1 vertex from a host-visible vertex buffer at the
// given vertex slot. Returns false when the slot is out of range;
// the caller drops the triangle in that case. v1 layout adds an
// i16 Z and 2 bytes of reserved padding between x/y and argb.
bool FetchVertex(const u8* vb_base, u64 vb_size, u64 vertex_index, u32 vertex_format, VertexV0& out)
{
    const u64 stride = (vertex_format == 1) ? kStrideV1 : kStrideV0;
    const u64 byte_off = vertex_index * stride;
    if (byte_off + stride > vb_size)
        return false;
    const u8* vp = vb_base + byte_off;
    out.x_px = static_cast<i16>(static_cast<u16>(vp[0]) | (static_cast<u16>(vp[1]) << 8));
    out.y_px = static_cast<i16>(static_cast<u16>(vp[2]) | (static_cast<u16>(vp[3]) << 8));
    if (vertex_format == 1)
    {
        out.z_raw = static_cast<i16>(static_cast<u16>(vp[4]) | (static_cast<u16>(vp[5]) << 8));
        // bytes 6..7 reserved, ignored
        out.argb = static_cast<u32>(vp[8]) | (static_cast<u32>(vp[9]) << 8) | (static_cast<u32>(vp[10]) << 16) |
                   (static_cast<u32>(vp[11]) << 24);
    }
    else
    {
        out.z_raw = 0;
        out.argb = static_cast<u32>(vp[4]) | (static_cast<u32>(vp[5]) << 8) | (static_cast<u32>(vp[6]) << 16) |
                   (static_cast<u32>(vp[7]) << 24);
    }
    return true;
}

// Map signed i16 depth (z_raw in [-32768, 32767]) to a u16 unorm
// depth value where 0 = nearest and 65535 = farthest. The map is
// `unorm = z_raw + 32768`, which preserves ordering (smaller
// z_raw = smaller unorm = closer).
inline u32 EncodeDepthU16(i32 z_raw)
{
    const i32 v = z_raw + 32768;
    return static_cast<u32>(v < 0 ? 0 : (v > 0xFFFF ? 0xFFFF : v));
}

struct ClippedBBox
{
    i32 min_x;
    i32 min_y;
    i32 max_x;
    i32 max_y;
    bool empty;
};

ClippedBBox ComputeClippedBBox(i32 x0, i32 y0, i32 x1, i32 y1, i32 x2, i32 y2, const RasterState& st, i32 surface_w,
                               i32 surface_h)
{
    i32 min_x = Min3(x0, x1, x2);
    i32 min_y = Min3(y0, y1, y2);
    i32 max_x = Max3(x0, x1, x2);
    i32 max_y = Max3(y0, y1, y2);
    if (min_x < 0)
        min_x = 0;
    if (min_y < 0)
        min_y = 0;
    if (max_x >= surface_w)
        max_x = surface_w - 1;
    if (max_y >= surface_h)
        max_y = surface_h - 1;
    if (st.has_scissor)
    {
        const i32 sx0 = st.scissor.offset.x;
        const i32 sy0 = st.scissor.offset.y;
        const i32 sx1 = sx0 + static_cast<i32>(st.scissor.extent.width);
        const i32 sy1 = sy0 + static_cast<i32>(st.scissor.extent.height);
        if (sx0 > min_x)
            min_x = sx0;
        if (sy0 > min_y)
            min_y = sy0;
        if (sx1 - 1 < max_x)
            max_x = sx1 - 1;
        if (sy1 - 1 < max_y)
            max_y = sy1 - 1;
    }
    return ClippedBBox{min_x, min_y, max_x, max_y, (min_x > max_x || min_y > max_y)};
}

// Paint a single Vulkan-Point at the vertex's pixel using the
// vertex colour. Honours scissor and the rasterizer's per-pixel
// alpha path. Bumps the damage rect.
void RasterizePoint(const VertexV0& v, const RasterState& st, const RasterTarget& tgt)
{
    if (TargetUnusable(tgt, st))
        return;
    const i32 surface_w = SurfaceW(tgt, st);
    const i32 surface_h = SurfaceH(tgt, st);
    const i32 px = v.x_px;
    const i32 py = v.y_px;
    if (px < 0 || py < 0 || px >= surface_w || py >= surface_h)
        return;
    if (st.has_scissor)
    {
        const i32 sx0 = st.scissor.offset.x;
        const i32 sy0 = st.scissor.offset.y;
        const i32 sx1 = sx0 + static_cast<i32>(st.scissor.extent.width);
        const i32 sy1 = sy0 + static_cast<i32>(st.scissor.extent.height);
        if (px < sx0 || py < sy0 || px >= sx1 || py >= sy1)
            return;
    }
    TargetWriteColor(tgt, st, static_cast<u32>(px), static_cast<u32>(py), v.argb);
    TargetAddDamage(tgt, static_cast<u32>(px), static_cast<u32>(py), 1, 1);
}

// Paint a line from v0 to v1 using DDA / Bresenham at 1-pixel
// thickness. Honours scissor; flat-shaded with v0's colou
// (line endpoint interpolation isn't needed for v0). Each plotted
// pixel goes through the alpha-aware writer like points do.
void RasterizeLine(const VertexV0& v0, const VertexV0& v1, const RasterState& st, const RasterTarget& tgt)
{
    if (TargetUnusable(tgt, st))
        return;
    const i32 surface_w = SurfaceW(tgt, st);
    const i32 surface_h = SurfaceH(tgt, st);
    i32 sx0 = 0, sy0 = 0, sx1 = surface_w, sy1 = surface_h;
    if (st.has_scissor)
    {
        sx0 = st.scissor.offset.x;
        sy0 = st.scissor.offset.y;
        sx1 = sx0 + static_cast<i32>(st.scissor.extent.width);
        sy1 = sy0 + static_cast<i32>(st.scissor.extent.height);
        if (sx0 < 0)
            sx0 = 0;
        if (sy0 < 0)
            sy0 = 0;
        if (sx1 > surface_w)
            sx1 = surface_w;
        if (sy1 > surface_h)
            sy1 = surface_h;
    }
    i32 x0 = v0.x_px, y0 = v0.y_px;
    i32 x1 = v1.x_px, y1 = v1.y_px;
    i32 dx = x1 - x0;
    if (dx < 0)
        dx = -dx;
    i32 dy = y1 - y0;
    if (dy < 0)
        dy = -dy;
    const i32 step_x = (x0 < x1) ? 1 : -1;
    const i32 step_y = (y0 < y1) ? 1 : -1;
    i32 err = dx - dy;
    const i32 max_steps = dx + dy + 4; // safety bound — bounded by surface extent in the worst case
    if (!ReplayWorkCharge(st.work, static_cast<u64>(max_steps)))
        return;
    for (i32 step = 0; step < max_steps; ++step)
    {
        if (x0 >= sx0 && y0 >= sy0 && x0 < sx1 && y0 < sy1)
        {
            TargetWriteColor(tgt, st, static_cast<u32>(x0), static_cast<u32>(y0), v0.argb);
        }
        if (x0 == x1 && y0 == y1)
            break;
        const i32 e2 = err * 2;
        if (e2 > -dy)
        {
            err -= dy;
            x0 += step_x;
        }
        if (e2 < dx)
        {
            err += dx;
            y0 += step_y;
        }
    }
    // Crude damage rect — bounding box of endpoints clipped to scissor.
    i32 min_x = v0.x_px < v1.x_px ? v0.x_px : v1.x_px;
    i32 max_x = v0.x_px < v1.x_px ? v1.x_px : v0.x_px;
    i32 min_y = v0.y_px < v1.y_px ? v0.y_px : v1.y_px;
    i32 max_y = v0.y_px < v1.y_px ? v1.y_px : v0.y_px;
    if (min_x < sx0)
        min_x = sx0;
    if (min_y < sy0)
        min_y = sy0;
    if (max_x >= sx1)
        max_x = sx1 - 1;
    if (max_y >= sy1)
        max_y = sy1 - 1;
    if (min_x <= max_x && min_y <= max_y)
        TargetAddDamage(tgt, static_cast<u32>(min_x), static_cast<u32>(min_y), static_cast<u32>(max_x - min_x + 1),
                        static_cast<u32>(max_y - min_y + 1));
}

// Decide whether a triangle is culled by the current CullMode +
// FrontFace state. Returns true when the triangle should be
// dropped.
bool TriangleCulled(i64 area2, const RasterState& st)
{
    if (st.cull_mode == kCullNone)
        return false;
    if (st.cull_mode == kCullBoth)
        return true;
    // Sign of `area2` decides screen-space orientation:
    //   area2 > 0  -> the (v0, v1, v2) order is CCW in framebuffe
    //                 coordinates (Y-down).
    //   area2 < 0  -> CW.
    // VkFrontFace::CounterClockwise (0): CCW is front.
    // VkFrontFace::Clockwise (1): CW is front.
    const bool ccw = area2 > 0;
    const bool front_is_ccw = (st.front_face == kFrontFaceCounterClockwise);
    const bool is_front = (ccw == front_is_ccw);
    if (st.cull_mode == kCullFront)
        return is_front;
    if (st.cull_mode == kCullBack)
        return !is_front;
    return false;
}

void RasterizeOne(const VertexV0& v0, const VertexV0& v1, const VertexV0& v2, const RasterState& st,
                  const RasterTarget& tgt)
{
    if (TargetUnusable(tgt, st))
        return;

    const i32 x0 = v0.x_px, y0 = v0.y_px;
    const i32 x1 = v1.x_px, y1 = v1.y_px;
    const i32 x2 = v2.x_px, y2 = v2.y_px;

    const ClippedBBox bb = ComputeClippedBBox(x0, y0, x1, y1, x2, y2, st, SurfaceW(tgt, st), SurfaceH(tgt, st));
    if (bb.empty)
        return;

    const i64 area2 = EdgeFn(x0, y0, x1, y1, x2, y2);
    if (area2 == 0)
        return;
    if (TriangleCulled(area2, st))
        return;
    const bool ccw = area2 > 0;
    const u64 area_abs = static_cast<u64>(ccw ? area2 : -area2);

    // Per-vertex channels — extracted once outside the inner loop.
    const u32 v0_r = (v0.argb >> 16) & 0xFFu;
    const u32 v0_g = (v0.argb >> 8) & 0xFFu;
    const u32 v0_b = v0.argb & 0xFFu;
    const u32 v0_a = (v0.argb >> 24) & 0xFFu;
    const u32 v1_r = (v1.argb >> 16) & 0xFFu;
    const u32 v1_g = (v1.argb >> 8) & 0xFFu;
    const u32 v1_b = v1.argb & 0xFFu;
    const u32 v1_a = (v1.argb >> 24) & 0xFFu;
    const u32 v2_r = (v2.argb >> 16) & 0xFFu;
    const u32 v2_g = (v2.argb >> 8) & 0xFFu;
    const u32 v2_b = v2.argb & 0xFFu;
    const u32 v2_a = (v2.argb >> 24) & 0xFFu;

    // Depth & stencil test setup. Depth is honoured whenever the vertex format
    // carries Z (v1) AND depth-test is enabled; stencil is honoured whenever
    // `st.stencil_test` is enabled. Both use per-render-target keyed surfaces
    // (scanout or off-screen VkImage).
    const bool depth_active = st.depth_test && st.vertex_format == 1;
    const VkImage depth_key = tgt.scanout ? kScanoutDepthKey : st.rt_image;
    const i32 surf_w = SurfaceW(tgt, st);
    const i32 surf_h = SurfaceH(tgt, st);
    const u64 owner_pid = CurrentOwnerPid();
    const DepthSurfaceLease depth_lease =
        (depth_active && surf_w > 0 && surf_h > 0)
            ? DepthSurfaceAcquireForTarget(depth_key, owner_pid, static_cast<u32>(surf_w), static_cast<u32>(surf_h))
            : DepthSurfaceLease{};
    DepthSurface* dsurf = depth_lease.Get();
    const bool depth_enabled = (dsurf != nullptr && dsurf->data != nullptr);
    const u32 v0_z = depth_enabled ? EncodeDepthU16(v0.z_raw) : 0;
    const u32 v1_z = depth_enabled ? EncodeDepthU16(v1.z_raw) : 0;
    const u32 v2_z = depth_enabled ? EncodeDepthU16(v2.z_raw) : 0;
    const u32 depth_op = (st.depth_compare == 0u && !depth_enabled) ? kCompareAlways : st.depth_compare;
    const bool depth_write = st.depth_write;

    const bool is_front_face = (ccw == (st.front_face == kFrontFaceCounterClockwise));
    const vk_depth::StencilOpState& stencil_st = is_front_face ? st.stencil_front : st.stencil_back;
    if (st.stencil_test && (static_cast<u32>(stencil_st.compare_op) > 7u ||
                            !vk_depth::IsValidStencilOp(static_cast<u32>(stencil_st.fail_op)) ||
                            !vk_depth::IsValidStencilOp(static_cast<u32>(stencil_st.pass_op)) ||
                            !vk_depth::IsValidStencilOp(static_cast<u32>(stencil_st.depth_fail_op))))
        return;
    const StencilSurfaceLease stencil_lease =
        (st.stencil_test && surf_w > 0 && surf_h > 0)
            ? StencilSurfaceAcquireForTarget(depth_key, owner_pid, static_cast<u32>(surf_w), static_cast<u32>(surf_h))
            : StencilSurfaceLease{};
    StencilSurface* ssurf = stencil_lease.Get();
    const bool stencil_enabled = st.stencil_test && (ssurf != nullptr && ssurf->data != nullptr);
    if (st.stencil_test && !stencil_enabled)
        return;

    // Flat-shade fast path: all three vertex colours identical.
    // Skip the barycentric divide in the inner loop.
    const bool flat = (v0.argb == v1.argb) && (v1.argb == v2.argb);
    const u32 flat_argb = v0.argb;

    const u64 row_work = static_cast<u64>(bb.max_x - bb.min_x) + 1u;
    for (i32 py = bb.min_y; py <= bb.max_y; ++py)
    {
        if (!ReplayWorkCharge(st.work, row_work))
            break;
        for (i32 px = bb.min_x; px <= bb.max_x; ++px)
        {
            // Edge functions at this pixel — barycentric weights
            // are |e0| (opposite v0), |e1| (opposite v1), |e2|
            // (opposite v2).
            const i64 e0 = EdgeFn(x1, y1, x2, y2, px, py);
            const i64 e1 = EdgeFn(x2, y2, x0, y0, px, py);
            const i64 e2 = EdgeFn(x0, y0, x1, y1, px, py);
            const bool inside = ccw ? (e0 >= 0 && e1 >= 0 && e2 >= 0) : (e0 <= 0 && e1 <= 0 && e2 <= 0);
            if (!inside)
                continue;
            const u64 w0 = static_cast<u64>(ccw ? e0 : -e0);
            const u64 w1 = static_cast<u64>(ccw ? e1 : -e1);
            const u64 w2 = static_cast<u64>(ccw ? e2 : -e2);
            const u32 upx = static_cast<u32>(px);
            const u32 upy = static_cast<u32>(py);

            // Stencil test (runs before depth test per Vulkan spec).
            u8 stored_s = 0u;
            u64 sidx = 0u;
            if (stencil_enabled)
            {
                if (upx >= ssurf->w || upy >= ssurf->h)
                    continue;
                sidx = static_cast<u64>(upy) * ssurf->w + upx;
                stored_s = ssurf->data[sidx];
                if (!vk_depth::EvaluateStencilCompare(stored_s, stencil_st))
                {
                    ssurf->data[sidx] = vk_depth::UpdateStencilByte(stored_s, stencil_st.fail_op, stencil_st.reference,
                                                                    stencil_st.write_mask);
                    continue;
                }
            }

            // Depth test (when active): interpolate Z, compare,
            // optionally write back. On depth failure, apply stencil
            // `depth_fail_op` if stencil testing is enabled.
            if (depth_enabled)
            {
                if (upx < dsurf->w && upy < dsurf->h)
                {
                    const u64 z_acc = w0 * v0_z + w1 * v1_z + w2 * v2_z + (area_abs / 2u);
                    const u32 z_pix = static_cast<u32>(z_acc / area_abs);
                    const u64 idx = static_cast<u64>(upy) * dsurf->w + upx;
                    const u32 dst_z = dsurf->data[idx];
                    if (!DepthCompareOp(z_pix, dst_z, depth_op))
                    {
                        if (stencil_enabled)
                        {
                            ssurf->data[sidx] = vk_depth::UpdateStencilByte(
                                stored_s, stencil_st.depth_fail_op, stencil_st.reference, stencil_st.write_mask);
                        }
                        continue;
                    }
                    if (depth_write)
                        dsurf->data[idx] = static_cast<u16>(z_pix);
                }
            }

            if (stencil_enabled)
            {
                ssurf->data[sidx] = vk_depth::UpdateStencilByte(stored_s, stencil_st.pass_op, stencil_st.reference,
                                                                stencil_st.write_mask);
            }

            if (flat)
            {
                TargetWriteColor(tgt, st, upx, upy, flat_argb);
                continue;
            }
            const u32 r = LerpChannel(v0_r, v1_r, v2_r, w0, w1, w2, area_abs);
            const u32 g = LerpChannel(v0_g, v1_g, v2_g, w0, w1, w2, area_abs);
            const u32 b = LerpChannel(v0_b, v1_b, v2_b, w0, w1, w2, area_abs);
            const u32 a = LerpChannel(v0_a, v1_a, v2_a, w0, w1, w2, area_abs);
            TargetWriteColor(tgt, st, upx, upy, (a << 24) | (r << 16) | (g << 8) | b);
        }
    }
    TargetAddDamage(tgt, static_cast<u32>(bb.min_x), static_cast<u32>(bb.min_y),
                    static_cast<u32>(bb.max_x - bb.min_x + 1), static_cast<u32>(bb.max_y - bb.min_y + 1));
}

// The bound index buffer, resolved once per draw. `base` points into memory the
// submit has pinned, as the vertex buffer's does; not owned.
struct IndexSource
{
    const u8* base = nullptr;
    u64 count = 0; // whole indices from the bound offset to the buffer's end
    bool wide = false;
};

bool ResolveIndexBuffer(const RasterState& st, IndexSource& out)
{
    if (!st.has_index_buffer)
        return false;
    BufferRecord ib{};
    if (!SnapshotBufferRecord(st.index_buffer, CurrentOwnerPid(), &ib) || ib.backing == nullptr)
        return false;
    if (st.index_offset > ib.size)
        return false;
    out.wide = (st.index_type == VkIndexType::Uint32);
    out.base = static_cast<const u8*>(ib.backing) + st.index_offset;
    out.count = (ib.size - st.index_offset) / (out.wide ? 4u : 2u);
    return true;
}

// Fetch one index, UINT16 zero-extended. False past the end of the buffer.
bool FetchIndex(const IndexSource& src, u64 index_pos, u32& out)
{
    if (index_pos >= src.count)
        return false;
    const u8* p = src.base + index_pos * (src.wide ? 4u : 2u);
    out = static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8);
    if (src.wide)
        out |= (static_cast<u32>(p[2]) << 16) | (static_cast<u32>(p[3]) << 24);
    return true;
}

// `count` elements from `first`, cut to the `available` ones a buffer holds: a
// primitive that needs a missing element is not drawn, so the rest is no work.
// The count is the program's number; without the cut a draw of 0xFFFFFFFF
// vertices would step through all of them.
u32 ClampDrawCount(u32 first, u32 count, u64 available)
{
    const u64 rest = (available > first) ? available - first : 0u;
    return (count < rest) ? count : static_cast<u32>(rest);
}

// Resolve the bound render-target image into a RasterTarget.
// Scanout-backed images paint the live framebuffer and are refused
// unless the owner is the kernel (pid 0). Non-scanout
// images paint their host-visible backing in any recognised
// format (`0..kVkFormatMaxRecognised`) via the canonical
// pack/unpack helpers.
bool ResolveRenderTarget(const RasterState& st, RasterTarget& out)
{
    const u64 caller = CurrentOwnerPid();
    ImageRecord img{};
    if (!SnapshotImageRecord(st.rt_image, caller, &img))
        return false;
    if ((img.flags & kImageScanoutBacked) != 0u)
    {
        if (caller != 0)
            return false;
        out.scanout = true;
        out.base = nullptr;
        out.w = img.extent.width;
        out.h = img.extent.height;
        out.format = kVkFormatB8G8R8A8Unorm;
        out.bytes_per_texel = 4u;
        return true;
    }
    if (img.backing == nullptr || !IsRecognisedImageFormat(img.format))
        return false;
    out.scanout = false;
    out.base = static_cast<u8*>(img.backing);
    out.w = img.extent.width;
    out.h = img.extent.height;
    out.format = img.format;
    out.bytes_per_texel = BytesPerTexelForFormat(img.format);
    return true;
}

bool ResolveVertexBuffer(const RasterState& st, const u8*& base_out, u64& size_out)
{
    BufferRecord vb{};
    if (!SnapshotBufferRecord(st.vertex_buffer, CurrentOwnerPid(), &vb) || vb.backing == nullptr)
        return false;
    if (st.vertex_offset > vb.size)
        return false;
    const u8* base = static_cast<const u8*>(vb.backing) + st.vertex_offset;
    // 4-byte alignment for the u32 argb field. Refuse rather than
    // emit an unaligned load.
    if ((reinterpret_cast<uptr>(base) & 3u) != 0u)
        return false;
    base_out = base;
    size_out = vb.size - st.vertex_offset;
    return true;
}

} // namespace

void RasterizeDuetDraw(const RasterState& st, u32 first_vertex, u32 vertex_count)
{
    const u8* vb_base = nullptr;
    u64 vb_size = 0;
    const bool have_vb = ResolveVertexBuffer(st, vb_base, vb_size);
    if (have_vb)
        vertex_count =
            ClampDrawCount(first_vertex, vertex_count, vb_size / ((st.vertex_format == 1) ? kStrideV1 : kStrideV0));
    if (vertex_count == 0)
        return;

    // Triangle / line / point count from topology.
    u32 tri_count = 0;
    switch (st.topology)
    {
    case kTopologyPointList:
        tri_count = 0;
        break;
    case kTopologyLineList:
        if (vertex_count < 2)
            return;
        tri_count = 0;
        break;
    case kTopologyLineStrip:
        if (vertex_count < 2)
            return;
        tri_count = 0;
        break;
    case kTopologyTriangleList:
        if (vertex_count < 3)
            return;
        tri_count = vertex_count / 3u;
        break;
    case kTopologyTriangleStrip:
    case kTopologyTriangleFan:
        if (vertex_count < 3)
            return;
        tri_count = vertex_count - 2u;
        break;
    default:
        // Unsupported topology — record the dispatch but paint no
        // pixels. Counter stays at zero for this draw so a
        // wrong-topology slice is observable.
        return;
    }
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        g_triangles_drawn += tri_count;
        sync::SpinLockRelease(g_vk_lock, flags);
    }

    RasterTarget tgt{};
    if (!ResolveRenderTarget(st, tgt))
        return;
    if (!have_vb)
        return;
    if (tgt.scanout)
    {
        // Scanout paint needs a live display; an image-backed
        // target owns its memory and needs no display at all.
        const auto di = drivers::video::Query();
        if (!di.available)
            return;
    }

    auto fetch = [&](u32 logical_vertex_index, VertexV0& out)
    { return FetchVertex(vb_base, vb_size, logical_vertex_index, st.vertex_format, out); };

    // Point / line topologies bypass the triangle bbox walk and
    // paint one pixel / one Bresenham segment per primitive.
    if (st.topology == kTopologyPointList)
    {
        for (u32 i = 0; i < vertex_count; ++i)
        {
            if (!ReplayWorkCharge(st.work, kReplayPrimitiveWork))
                return;
            VertexV0 v;
            if (!fetch(first_vertex + i, v))
                continue;
            RasterizePoint(v, st, tgt);
        }
        return;
    }
    if (st.topology == kTopologyLineList)
    {
        const u32 line_count = vertex_count / 2u;
        for (u32 i = 0; i < line_count; ++i)
        {
            if (!ReplayWorkCharge(st.work, kReplayPrimitiveWork))
                return;
            VertexV0 a, b;
            if (!fetch(first_vertex + i * 2u, a) || !fetch(first_vertex + i * 2u + 1u, b))
                continue;
            RasterizeLine(a, b, st, tgt);
        }
        return;
    }
    if (st.topology == kTopologyLineStrip)
    {
        for (u32 i = 0; i + 1u < vertex_count; ++i)
        {
            if (!ReplayWorkCharge(st.work, kReplayPrimitiveWork))
                return;
            VertexV0 a, b;
            if (!fetch(first_vertex + i, a) || !fetch(first_vertex + i + 1u, b))
                continue;
            RasterizeLine(a, b, st, tgt);
        }
        return;
    }

    for (u32 t = 0; t < tri_count; ++t)
    {
        if (!ReplayWorkCharge(st.work, kReplayPrimitiveWork))
            return;
        VertexV0 verts[3] = {};
        switch (st.topology)
        {
        case kTopologyTriangleList:
        {
            const u32 base = first_vertex + t * 3u;
            if (!fetch(base + 0u, verts[0]) || !fetch(base + 1u, verts[1]) || !fetch(base + 2u, verts[2]))
                continue;
            break;
        }
        case kTopologyTriangleStrip:
        {
            // Every triangle shares two vertices with the previous;
            // odd-indexed triangles flip winding via index swap so
            // the visible winding stays consistent. v0's rasterize
            // doesn't enforce winding (it paints both sides), so
            // the swap is here for spec accuracy and to keep the
            // gouraud weights consistent.
            const u32 base = first_vertex + t;
            if (!fetch(base + 0u, verts[0]) || !fetch(base + 1u, verts[1]) || !fetch(base + 2u, verts[2]))
                continue;
            if ((t & 1u) != 0u)
            {
                VertexV0 tmp = verts[1];
                verts[1] = verts[2];
                verts[2] = tmp;
            }
            break;
        }
        case kTopologyTriangleFan:
        {
            // Every triangle shares vertex 0 (the fan centre).
            if (!fetch(first_vertex + 0u, verts[0]) || !fetch(first_vertex + t + 1u, verts[1]) ||
                !fetch(first_vertex + t + 2u, verts[2]))
                continue;
            break;
        }
        default:
            continue;
        }
        RasterizeOne(verts[0], verts[1], verts[2], st, tgt);
    }
}

void RasterizeDuetDrawIndexed(const RasterState& st, u32 first_index, u32 index_count, i32 vertex_offset)
{
    IndexSource indices{};
    const bool have_indices = ResolveIndexBuffer(st, indices);
    // Without readable indices the draw only counts its triangles and ends below.
    if (have_indices)
        index_count = ClampDrawCount(first_index, index_count, indices.count);
    if (index_count == 0)
        return;

    u32 tri_count = 0;
    switch (st.topology)
    {
    case kTopologyPointList:
    case kTopologyLineList:
    case kTopologyLineStrip:
        if (index_count < ((st.topology == kTopologyPointList) ? 1u : 2u))
            return;
        tri_count = 0;
        break;
    case kTopologyTriangleList:
        if (index_count < 3)
            return;
        tri_count = index_count / 3u;
        break;
    case kTopologyTriangleStrip:
    case kTopologyTriangleFan:
        if (index_count < 3)
            return;
        tri_count = index_count - 2u;
        break;
    default:
        return;
    }
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        g_triangles_drawn += tri_count;
        sync::SpinLockRelease(g_vk_lock, flags);
    }

    RasterTarget tgt{};
    if (!ResolveRenderTarget(st, tgt))
        return;
    const u8* vb_base = nullptr;
    u64 vb_size = 0;
    if (!ResolveVertexBuffer(st, vb_base, vb_size))
        return;
    if (tgt.scanout)
    {
        // Scanout paint needs a live display; an image-backed
        // target owns its memory and needs no display at all.
        const auto di = drivers::video::Query();
        if (!di.available)
            return;
    }

    if (!have_indices)
        return;

    auto fetch_vert_at_index = [&](u32 index_pos, VertexV0& out)
    {
        u32 idx = 0;
        if (!FetchIndex(indices, index_pos, idx))
            return false;
        const i64 logical = static_cast<i64>(idx) + vertex_offset;
        if (logical < 0)
            return false;
        return FetchVertex(vb_base, vb_size, static_cast<u64>(logical), st.vertex_format, out);
    };

    if (st.topology == kTopologyPointList)
    {
        for (u32 i = 0; i < index_count; ++i)
        {
            if (!ReplayWorkCharge(st.work, kReplayPrimitiveWork))
                return;
            VertexV0 v;
            if (!fetch_vert_at_index(first_index + i, v))
                continue;
            RasterizePoint(v, st, tgt);
        }
        return;
    }
    if (st.topology == kTopologyLineList)
    {
        const u32 line_count = index_count / 2u;
        for (u32 i = 0; i < line_count; ++i)
        {
            if (!ReplayWorkCharge(st.work, kReplayPrimitiveWork))
                return;
            VertexV0 a, b;
            if (!fetch_vert_at_index(first_index + i * 2u, a) || !fetch_vert_at_index(first_index + i * 2u + 1u, b))
                continue;
            RasterizeLine(a, b, st, tgt);
        }
        return;
    }
    if (st.topology == kTopologyLineStrip)
    {
        for (u32 i = 0; i + 1u < index_count; ++i)
        {
            if (!ReplayWorkCharge(st.work, kReplayPrimitiveWork))
                return;
            VertexV0 a, b;
            if (!fetch_vert_at_index(first_index + i, a) || !fetch_vert_at_index(first_index + i + 1u, b))
                continue;
            RasterizeLine(a, b, st, tgt);
        }
        return;
    }

    for (u32 t = 0; t < tri_count; ++t)
    {
        if (!ReplayWorkCharge(st.work, kReplayPrimitiveWork))
            return;
        VertexV0 verts[3] = {};
        switch (st.topology)
        {
        case kTopologyTriangleList:
        {
            const u32 base = first_index + t * 3u;
            if (!fetch_vert_at_index(base + 0u, verts[0]) || !fetch_vert_at_index(base + 1u, verts[1]) ||
                !fetch_vert_at_index(base + 2u, verts[2]))
                continue;
            break;
        }
        case kTopologyTriangleStrip:
        {
            const u32 base = first_index + t;
            if (!fetch_vert_at_index(base + 0u, verts[0]) || !fetch_vert_at_index(base + 1u, verts[1]) ||
                !fetch_vert_at_index(base + 2u, verts[2]))
                continue;
            if ((t & 1u) != 0u)
            {
                VertexV0 tmp = verts[1];
                verts[1] = verts[2];
                verts[2] = tmp;
            }
            break;
        }
        case kTopologyTriangleFan:
        {
            if (!fetch_vert_at_index(first_index + 0u, verts[0]) ||
                !fetch_vert_at_index(first_index + t + 1u, verts[1]) ||
                !fetch_vert_at_index(first_index + t + 2u, verts[2]))
                continue;
            break;
        }
        default:
            continue;
        }
        RasterizeOne(verts[0], verts[1], verts[2], st, tgt);
    }
}

// Legacy entry point — keeps `graphics_vk.cpp`'s `Draw` op-dispatch
// from needing to know about RasterState directly. The replay
// walker fills `st` from its current bound state and calls into
// the new entry point.
void RasterizeDuetTriangles(VkImage rt_image, VkBuffer vertex_buffer, u64 vb_offset, u32 first_vertex, u32 vertex_count)
{
    RasterState st{};
    st.rt_image = rt_image;
    st.vertex_buffer = vertex_buffer;
    st.vertex_offset = vb_offset;
    st.topology = kTopologyTriangleList;
    const auto di = drivers::video::Query();
    if (di.available)
    {
        st.fb_w = di.width;
        st.fb_h = di.height;
    }
    RasterizeDuetDraw(st, first_vertex, vertex_count);
}

} // namespace duetos::subsystems::graphics::internal
