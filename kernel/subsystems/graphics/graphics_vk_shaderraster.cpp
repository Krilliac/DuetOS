#include "subsystems/graphics/graphics_vk_internal.h"
#include "subsystems/graphics/graphics_vk_spirv.h"

#include "drivers/video/framebuffer.h"
#include "mm/kheap.h"
#include "util/soft_float.h"

/*
 * DuetOS — SPIR-V shader-based rasterizer hook.
 *
 * Bridge between the command-buffer replay and the
 * `graphics_vk_spirv` interpreter. When `BindPipeline` records a
 * pipeline whose VS + FS modules both have a parseable Program,
 * `ShaderRasterizeDraw` runs the interpreter for each vertex
 * (producing gl_Position) and each pixel (producing the fragment
 * colour). Returns true on success so the caller skips the
 * fixed-function fallback.
 *
 * What this v1 hook supports:
 *   - Graphics pipeline with one vertex shader + one fragment
 *     shader, both parsed into a Program by the v1 SPIR-V parser.
 *   - Vertex shader's Input layout: Location 0 carrying the
 *     position attribute (vec2 / vec3 — the first 2 components
 *     consumed; vec3.z fed to gl_Position via the shader's own
 *     mapping if the shader writes one). Subsequent Locations
 *     carry attribute data the shader picks up via OpLoad.
 *   - Vertex shader's Output layout: a Block (gl_PerVertex)
 *     whose member 0 is BuiltIn Position (vec4) — i.e. the
 *     standard glslang output — OR a bare vec4 Output decorated
 *     BuiltIn Position. Output is read from byte offset 0 of the
 *     Output variable backing.
 *   - Fragment shader's Output layout: a single Location 0 vec4
 *     RGBA written via OpStore. The components are clamped to
 *     [0, 1] and packed BGRA8 for the framebuffer.
 *
 * Shape NOT supported (falls back to fixed-function):
 *   - Vertex strides other than the canonical layout
 *     `{vec2/vec3 pos; padding}` aligned to 8 bytes — UNLESS the
 *     caller attaches an explicit VkSetVertexInputDuet
 *     description, in which case multi-binding lookups + the
 *     declared (binding, offset, format) tuple drive each fetch.
 *   - Topologies other than TriangleList (the fixed-function
 *     path handles Strip / Fan / Lines / Points).
 *   - Anything that needs OpKill-as-write — discards are honoured
 *     by skipping the pixel; the pixel-painted counter advances
 *     only on actual writes.
 *
 * The hook is a true opt-in: the existing fixed-function path is
 * unchanged and remains the default for any pipeline that
 * doesn't satisfy the criteria above. Visible behaviour for the
 * gfxdemo + boot self-test is identical until a caller actually
 * binds a parseable SPIR-V pipeline.
 */

namespace duetos::subsystems::graphics::internal
{

using ::duetos::core::Sf32;
using ::duetos::core::Sf32FromBits;
using ::duetos::core::Sf32ToBits;

namespace
{

// IEEE 754 bit patterns for 0.0 and 1.0 to clamp without
// pulling in float math at the call site.
constexpr u32 kBit0 = 0u;
constexpr u32 kBit1 = 0x3F800000u;

// Clamp an Sf32 to [0, 1] and convert to a u8 in [0, 255]. NaN
// snaps to 0; +inf to 255.
u8 ToUnorm8(Sf32 x)
{
    if (::duetos::core::Sf32IsNaN(x))
        return 0;
    Sf32 clamped = ::duetos::core::Sf32Clamp(x, Sf32FromBits(kBit0), Sf32FromBits(kBit1));
    // Multiply by 255 then truncate.
    const Sf32 scaled = ::duetos::core::Sf32Mul(clamped, ::duetos::core::Sf32FromI32(255));
    const i32 v = ::duetos::core::Sf32ToI32(scaled);
    if (v < 0)
        return 0;
    if (v > 255)
        return 255;
    return static_cast<u8>(v);
}

u32 PackArgb(Sf32 r, Sf32 g, Sf32 b, Sf32 a)
{
    const u8 R = ToUnorm8(r);
    const u8 G = ToUnorm8(g);
    const u8 B = ToUnorm8(b);
    const u8 A = ToUnorm8(a);
    return (static_cast<u32>(A) << 24) | (static_cast<u32>(R) << 16) | (static_cast<u32>(G) << 8) | static_cast<u32>(B);
}

// Per-varying snapshot taken once per vertex after the VS runs.
// `data[]` holds the Sf32 bit pattern for each scalar component of
// the VS Output at this Location, packed in natural order. The
// fragment-side interpolation pass reads the same Location off
// each of the 3 vertices' snapshots and writes the interpolated
// value into the matching FS Input.
constexpr u32 kMaxVaryingComponents = 16; // up to vec4 + a few extras
constexpr u32 kMaxVaryings = 8;
struct VaryingSnapshot
{
    u32 location;
    u32 component_count;
    u32 data[kMaxVaryingComponents];
};

struct VaryingDerivs
{
    u32 ddx[4];
    u32 ddy[4];
};

// Run a vertex shader for one vertex. Reads the vertex's
// per-attribute data from `vertex_buffer + vertex_index * stride`
// according to the shader's Input Locations, then executes the
// "main" entry point. Writes the gl_Position output components
// into `pos_out[0..3]` (vec4). If `varying_out` is non-null,
// also snapshots every Location-decorated Output the VS wrote
// (up to `varying_cap` entries) so the rasterizer can interpolate
// them per-pixel. When `pipe` carries an explicit vertex-input
// description (via VkSetVertexInputDuet), each Input is fetched
// at the (binding, offset) declared by the caller; otherwise the
// canonical 16-byte-per-Location fallback layout applies.
// Returns false if the shader can't be run.
bool RunVertexShader(spirv::Program* vs, const u8* vb, u64 vb_size, u64 stride, u32 vertex_index, u32* pos_out,
                     VaryingSnapshot* varying_out, u32 varying_cap, u32* varying_n_out, const PipelineRecord* pipe_rec,
                     const RasterState& st_ref_for_attrs)
{
    if (vs == nullptr || pos_out == nullptr)
        return false;
    const bool explicit_attrs = (pipe_rec != nullptr && pipe_rec->vertex_attribute_count > 0);
    spirv::LocationVar vs_in_locs[kMaxVaryings]{};
    const u32 vs_in_loc_count = spirv::EnumerateLocationVars(vs, spirv::StorageClass::Input, vs_in_locs, kMaxVaryings);
    const u64 base = static_cast<u64>(vertex_index) * stride;
    if (!explicit_attrs && vs_in_loc_count > 0)
    {
        if (vb == nullptr || stride > vb_size || base > vb_size - stride)
            return false;
    }
    spirv::ResetIO(vs);

    if (explicit_attrs)
    {
        // Explicit description path: walk the attribute table and
        // fetch each entry from its declared (binding, offset).
        // Now honours multi-binding: each attribute can reference
        // a different VkBuffer via its `binding` field; the
        // per-binding slots in RasterState provide the buffe
        // pointers.
        (void)vb;
        (void)vb_size;
        for (u32 i = 0; i < pipe_rec->vertex_attribute_count; ++i)
        {
            const VkVertexAttributeDuet& a = pipe_rec->vertex_attributes[i];
            u32 b_stride = static_cast<u32>(stride);
            for (u32 b = 0; b < pipe_rec->vertex_binding_count; ++b)
            {
                if (pipe_rec->vertex_bindings[b].binding == a.binding)
                {
                    b_stride = pipe_rec->vertex_bindings[b].stride_bytes;
                    break;
                }
            }
            // Resolve the per-binding vertex buffer. Falls back to
            // the legacy single-buffer path when the binding slot
            // is unbound — that keeps single-binding callers
            // working unchanged.
            VkBuffer vb_handle = 0;
            u64 vb_off = 0;
            if (a.binding < RasterState::kMaxVbBindings)
            {
                vb_handle = st_ref_for_attrs.vb_per_binding[a.binding];
                vb_off = st_ref_for_attrs.vb_offset_per_binding[a.binding];
            }
            if (vb_handle == 0)
            {
                vb_handle = st_ref_for_attrs.vertex_buffer;
                vb_off = st_ref_for_attrs.vertex_offset;
            }
            if (vb_handle == 0 || !HandleInRange(vb_handle, kBufferBase))
                continue;
            BufferRecord brec{};
            if (!SnapshotBufferRecord(vb_handle, CurrentOwnerPid(), &brec) || brec.backing == nullptr)
                continue;
            if (vb_off > brec.size)
                continue;
            const u8* buf_base = static_cast<const u8*>(brec.backing) + vb_off;
            const u64 buf_size = brec.size - vb_off;
            const u64 vbase = static_cast<u64>(vertex_index) * b_stride;
            if (a.byte_size > buf_size || a.offset_bytes > buf_size - a.byte_size ||
                vbase > buf_size - a.byte_size - a.offset_bytes)
                continue;
            const u64 off = vbase + a.offset_bytes;
            (void)spirv::WriteInputLocation(vs, a.location, buf_base + off, a.byte_size);
        }
    }
    else if (vb != nullptr && vs_in_loc_count > 0)
    {
        // Fallback canonical layout: Location N at offset N * 16.
        for (u32 loc = 0; loc < 4; ++loc)
        {
            const u64 attr_off = static_cast<u64>(loc) * 16u;
            if (16u > vb_size || base > vb_size - 16u || attr_off > vb_size - 16u - base)
                break;
            (void)spirv::WriteInputLocation(vs, loc, vb + base + attr_off, 16u);
        }
    }
    // BuiltIn VertexIndex.
    (void)spirv::WriteInputBuiltin(vs, spirv::builtins::kVertexIndex, &vertex_index, sizeof(vertex_index));
    if (!spirv::ExecuteEntryPoint(vs, "main"))
        return false;
    if (!spirv::ReadOutputBuiltin(vs, spirv::builtins::kPosition, pos_out, 16u))
    {
        // Fallback: read Location 0 in case the shader writes
        // position to a non-BuiltIn Output.
        if (!spirv::ReadOutputLocation(vs, 0, pos_out, 16u))
            return false;
    }
    if (varying_out != nullptr && varying_n_out != nullptr)
    {
        spirv::LocationVar locs[kMaxVaryings]{};
        const u32 n = spirv::EnumerateLocationVars(vs, spirv::StorageClass::Output, locs, kMaxVaryings);
        const u32 nb = (n < varying_cap) ? n : varying_cap;
        for (u32 i = 0; i < nb; ++i)
        {
            varying_out[i].location = locs[i].location;
            varying_out[i].component_count =
                (locs[i].component_count < kMaxVaryingComponents) ? locs[i].component_count : kMaxVaryingComponents;
            const u32 byte_size = varying_out[i].component_count * 4u;
            (void)spirv::ReadOutputLocation(vs, locs[i].location, varying_out[i].data, byte_size);
        }
        *varying_n_out = nb;
    }
    return true;
}

// Run a fragment shader for one pixel. Sets gl_FragCoord then
// executes the entry point; reads the Location 0 vec4 colour into
// `color_bits_out[4]` (Sf32 RGBA). If `varyings` is non-null, writes
// the interpolated values to each matching FS Input Location before
// executing. `*killed_out` reports whether this invocation hit OpKill
// (the colour is then zeroed and must not be written).
bool RunFragmentShader(spirv::Program* fs, const u32 pixel_xy[2], const VaryingSnapshot* varyings, u32 varying_n,
                       const VaryingDerivs* derivs, u32 color_bits_out[4], bool* killed_out)
{
    if (killed_out != nullptr)
        *killed_out = false;
    if (fs == nullptr || color_bits_out == nullptr)
        return false;
    spirv::ResetIO(fs);
    Sf32 fc[4] = {::duetos::core::Sf32FromU32(pixel_xy[0]), ::duetos::core::Sf32FromU32(pixel_xy[1]),
                  ::duetos::core::Sf32Zero(), ::duetos::core::Sf32One()};
    u32 fc_bits[4] = {Sf32ToBits(fc[0]), Sf32ToBits(fc[1]), Sf32ToBits(fc[2]), Sf32ToBits(fc[3])};
    (void)spirv::WriteInputBuiltin(fs, spirv::builtins::kFragCoord, fc_bits, sizeof(fc_bits));
    // Plumb interpolated varyings + finite-difference screen derivatives.
    for (u32 i = 0; i < varying_n; ++i)
    {
        const u32 bytes = varyings[i].component_count * 4u;
        (void)spirv::WriteInputLocation(fs, varyings[i].location, varyings[i].data, bytes);
        if (derivs != nullptr)
            spirv::WriteInputLocationDerivatives(fs, varyings[i].location, derivs[i].ddx, derivs[i].ddy);
    }
    bool killed = false;
    if (!spirv::ExecuteEntryPointReportKill(fs, "main", &killed))
        return false;
    if (killed_out != nullptr)
        *killed_out = killed;
    if (killed)
    {
        color_bits_out[0] = 0u;
        color_bits_out[1] = 0u;
        color_bits_out[2] = 0u;
        color_bits_out[3] = 0u;
        return true;
    }
    color_bits_out[0] = 0u;
    color_bits_out[1] = 0u;
    color_bits_out[2] = 0u;
    color_bits_out[3] = Sf32ToBits(::duetos::core::Sf32One());
    return spirv::ReadOutputLocation(fs, 0, color_bits_out, 16u);
}

inline void StoreFragmentPixel(const RasterState& st, bool rt_scanout, u8* rt_backing, u32 rt_format, u32 rt_bpt,
                               u32 fb_w, u32 px, u32 py, const u32 color_bits[4])
{
    if (!rt_scanout && rt_backing != nullptr)
    {
        const u64 off = (static_cast<u64>(py) * fb_w + px) * rt_bpt;
        if (st.blend_enable || st.color_blend.enable || st.color_blend.color_write_mask != 0x0Fu)
        {
            u32 dst_bits[4]{};
            UnpackPixelFormatToSf32(rt_format, rt_backing + off, dst_bits);
            vk_depth::ColorBlendState eff = st.color_blend;
            if (st.blend_enable)
                eff.enable = true;
            u32 out_bits[4]{};
            BlendSf32Color(color_bits, dst_bits, eff, out_bits);
            PackPixelSf32ToFormat(rt_format, out_bits, rt_backing + off);
        }
        else
        {
            PackPixelSf32ToFormat(rt_format, color_bits, rt_backing + off);
        }
    }
    else if (rt_scanout)
    {
        const u32 argb = PackArgb(Sf32FromBits(color_bits[0]), Sf32FromBits(color_bits[1]), Sf32FromBits(color_bits[2]),
                                  Sf32FromBits(color_bits[3]));
        drivers::video::FramebufferPutPixel(px, py, argb);
    }
}

inline u16 EncodeNdcDepthU16(Sf32 z_ndc)
{
    const Sf32 z_clamped = ::duetos::core::Sf32Clamp(z_ndc, ::duetos::core::Sf32NegOne(), ::duetos::core::Sf32One());
    const Sf32 half = ::duetos::core::Sf32FromBits(0x3F000000u); // 0.5
    const Sf32 mapped = ::duetos::core::Sf32Mul(::duetos::core::Sf32Add(z_clamped, ::duetos::core::Sf32One()),
                                                ::duetos::core::Sf32Mul(::duetos::core::Sf32FromU32(0xFFFFu), half));
    const i32 z_int = ::duetos::core::Sf32ToI32(mapped);
    if (z_int < 0)
        return 0u;
    if (z_int > 0xFFFF)
        return static_cast<u16>(0xFFFFu);
    return static_cast<u16>(z_int);
}

inline Sf32 SafeReciprocalSf32(Sf32 v)
{
    if (::duetos::core::Sf32IsZero(v) || ::duetos::core::Sf32IsNaN(v) || ::duetos::core::Sf32IsInf(v))
        return ::duetos::core::Sf32One();
    return ::duetos::core::Sf32Div(::duetos::core::Sf32One(), v);
}

// Convert a signed i64 edge-function value to Sf32 without truncation for
// large triangle areas.
inline Sf32 EdgeToSf32(i64 v)
{
    if (v >= -2147483647LL && v <= 2147483647LL)
        return ::duetos::core::Sf32FromI32(static_cast<i32>(v));
    const bool neg = (v < 0);
    const u64 mag = neg ? (static_cast<u64>(0) - static_cast<u64>(v)) : static_cast<u64>(v);
    Sf32 scaled{0};
    if ((mag >> 48) != 0u)
    {
        const Sf32 hi = ::duetos::core::Sf32FromU32(static_cast<u32>(mag >> 32));
        scaled = ::duetos::core::Sf32Mul(hi, ::duetos::core::Sf32FromBits(0x4F800000u));
    }
    else
    {
        const Sf32 hi = ::duetos::core::Sf32FromU32(static_cast<u32>(mag >> 16));
        scaled = ::duetos::core::Sf32Mul(hi, ::duetos::core::Sf32FromBits(0x47800000u));
    }
    return neg ? ::duetos::core::Sf32Neg(scaled) : scaled;
}

// Sf32 helper: a*w0 + b*w1 + c*w2 where w0+w1+w2 = 1. Used by
// the per-pixel varying interpolation. No clamping — varyings
// can legitimately be negative or > 1.
Sf32 BaryLerp(Sf32 a, Sf32 b, Sf32 c, Sf32 w0, Sf32 w1, Sf32 w2)
{
    const Sf32 t0 = ::duetos::core::Sf32Mul(a, w0);
    const Sf32 t1 = ::duetos::core::Sf32Mul(b, w1);
    const Sf32 t2 = ::duetos::core::Sf32Mul(c, w2);
    return ::duetos::core::Sf32Add(::duetos::core::Sf32Add(t0, t1), t2);
}

#if defined(__GNUC__) || defined(__clang__)
#define DUET_VK_NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
#define DUET_VK_NOINLINE __declspec(noinline)
#else
#define DUET_VK_NOINLINE
#endif

DUET_VK_NOINLINE void PaintTriangleQuad(i32 ax, i32 ay, i32 bx, i32 by, i32 cx, i32 cy, i32 minx, i32 miny, i32 maxx,
                                        i32 maxy, i64 area2, bool ccw, spirv::Program* fs, const RasterState& st,
                                        u32 fb_w, u32 fb_h, bool rt_scanout, u8* rt_backing, u32 rt_format, u32 rt_bpt,
                                        DepthSurface* dsurf, StencilSurface* ssurf, bool stencil_enabled,
                                        const vk_depth::StencilOpState& stencil_st,
                                        const VaryingSnapshot* varyings_per_vertex, u32 varying_n,
                                        const VaryingSnapshot* vdivw, bool persp, Sf32 inv_w0, Sf32 inv_w1, Sf32 inv_w2,
                                        bool depth_test, Sf32 z0, Sf32 z1, Sf32 z2)
{
    auto edge = [](i32 x0, i32 y0, i32 x1, i32 y1, i32 px, i32 py) -> i64
    { return static_cast<i64>(x1 - x0) * (py - y0) - static_cast<i64>(y1 - y0) * (px - x0); };

    const Sf32 s_inv_area2 = ::duetos::core::Sf32Div(::duetos::core::Sf32One(), EdgeToSf32(area2));
    constexpr u64 kMaxPaintedPixels = 2097152;
    u64 painted = 0;

    const i32 q_minx = minx & ~1;
    const i32 q_miny = miny & ~1;
    const u64 row_work = (static_cast<u64>(maxx - q_minx) + 1u) * 2u;
    for (i32 qy = q_miny; qy <= maxy; qy += 2)
    {
        if (!ReplayWorkCharge(st.work, row_work))
            return;
        for (i32 qx = q_minx; qx <= maxx; qx += 2)
        {
            const i32 lpx[4] = {qx, qx + 1, qx, qx + 1};
            const i32 lpy[4] = {qy, qy, qy + 1, qy + 1};
            bool covered[4] = {false, false, false, false};
            i64 lw0[4]{}, lw1[4]{}, lw2[4]{};
            bool any_covered = false;

            for (u32 l = 0; l < 4u; ++l)
            {
                lw0[l] = edge(bx, by, cx, cy, lpx[l], lpy[l]);
                lw1[l] = edge(cx, cy, ax, ay, lpx[l], lpy[l]);
                lw2[l] = edge(ax, ay, bx, by, lpx[l], lpy[l]);
                if (lpx[l] < minx || lpx[l] > maxx || lpy[l] < miny || lpy[l] > maxy)
                    continue;
                const bool in_ccw = (lw0[l] >= 0 && lw1[l] >= 0 && lw2[l] >= 0);
                const bool in_cw = (lw0[l] <= 0 && lw1[l] <= 0 && lw2[l] <= 0);
                if (ccw ? in_ccw : in_cw)
                {
                    covered[l] = true;
                    any_covered = true;
                }
            }
            if (!any_covered)
                continue;

            spirv::QuadFragmentInputs quad_in[4]{};
            u16 lane_z[4]{};
            u8 lane_stored_s[4]{};
            bool lane_pass[4] = {true, true, true, true};
            bool any_pass = false;

            for (u32 l = 0; l < 4u; ++l)
            {
                // Signed barycentric weights: sum == 1.0 both inside the
                // triangle and on helper lanes outside edges so finite
                // differences extrapolate the varying plane cleanly.
                const Sf32 bw0 = ::duetos::core::Sf32Mul(EdgeToSf32(lw0[l]), s_inv_area2);
                const Sf32 bw1 = ::duetos::core::Sf32Mul(EdgeToSf32(lw1[l]), s_inv_area2);
                const Sf32 bw2 = ::duetos::core::Sf32Mul(EdgeToSf32(lw2[l]), s_inv_area2);

                const Sf32 fcx = ::duetos::core::Sf32FromI32(lpx[l]);
                const Sf32 fcy = ::duetos::core::Sf32FromI32(lpy[l]);
                const Sf32 fcz = depth_test ? BaryLerp(z0, z1, z2, bw0, bw1, bw2) : ::duetos::core::Sf32Zero();
                quad_in[l].frag_coord[0] = Sf32ToBits(fcx);
                quad_in[l].frag_coord[1] = Sf32ToBits(fcy);
                quad_in[l].frag_coord[2] = Sf32ToBits(fcz);
                quad_in[l].frag_coord[3] = Sf32ToBits(::duetos::core::Sf32One());

                if (covered[l])
                {
                    const u32 ux = static_cast<u32>(lpx[l]);
                    const u32 uy = static_cast<u32>(lpy[l]);
                    if (stencil_enabled)
                    {
                        if (ssurf == nullptr || ux >= ssurf->w || uy >= ssurf->h)
                        {
                            lane_pass[l] = false;
                        }
                        else
                        {
                            const u64 si = static_cast<u64>(uy) * ssurf->w + ux;
                            lane_stored_s[l] = ssurf->data[si];
                            if (!vk_depth::EvaluateStencilCompare(lane_stored_s[l], stencil_st))
                            {
                                ssurf->data[si] = vk_depth::UpdateStencilByte(
                                    lane_stored_s[l], stencil_st.fail_op, stencil_st.reference, stencil_st.write_mask);
                                lane_pass[l] = false;
                            }
                        }
                    }
                    if (lane_pass[l] && depth_test && dsurf != nullptr)
                    {
                        if (ux >= dsurf->w || uy >= dsurf->h)
                        {
                            lane_pass[l] = false;
                        }
                        else
                        {
                            lane_z[l] = EncodeNdcDepthU16(fcz);
                            const u64 zi = static_cast<u64>(uy) * dsurf->w + ux;
                            if (!DepthCompareOp(lane_z[l], dsurf->data[zi], st.depth_compare))
                            {
                                if (stencil_enabled && ssurf != nullptr && ux < ssurf->w && uy < ssurf->h)
                                {
                                    const u64 si = static_cast<u64>(uy) * ssurf->w + ux;
                                    ssurf->data[si] =
                                        vk_depth::UpdateStencilByte(lane_stored_s[l], stencil_st.depth_fail_op,
                                                                    stencil_st.reference, stencil_st.write_mask);
                                }
                                lane_pass[l] = false;
                            }
                        }
                    }
                }
                if (covered[l] && lane_pass[l])
                    any_pass = true;

                const u32 vcap = (varying_n < spirv::kMaxQuadVaryings) ? varying_n : spirv::kMaxQuadVaryings;
                quad_in[l].varying_count = vcap;
                if (persp)
                {
                    const Sf32 invw_pix = BaryLerp(inv_w0, inv_w1, inv_w2, bw0, bw1, bw2);
                    const Sf32 w_pix = SafeReciprocalSf32(invw_pix);
                    for (u32 vi = 0; vi < vcap; ++vi)
                    {
                        const VaryingSnapshot& a_ss = vdivw[0 * varying_n + vi];
                        const VaryingSnapshot& b_ss = vdivw[1 * varying_n + vi];
                        const VaryingSnapshot& c_ss = vdivw[2 * varying_n + vi];
                        quad_in[l].varying_locations[vi] = a_ss.location;
                        const u32 cc_n = (a_ss.component_count < spirv::kMaxQuadVaryingComponents)
                                             ? a_ss.component_count
                                             : spirv::kMaxQuadVaryingComponents;
                        quad_in[l].varying_components[vi] = cc_n;
                        for (u32 cc = 0; cc < cc_n; ++cc)
                        {
                            const Sf32 lerped_over_w =
                                BaryLerp(Sf32FromBits(a_ss.data[cc]), Sf32FromBits(b_ss.data[cc]),
                                         Sf32FromBits(c_ss.data[cc]), bw0, bw1, bw2);
                            quad_in[l].varying_data[vi][cc] = Sf32ToBits(::duetos::core::Sf32Mul(lerped_over_w, w_pix));
                        }
                    }
                }
                else
                {
                    for (u32 vi = 0; vi < vcap; ++vi)
                    {
                        const VaryingSnapshot& a_ss = varyings_per_vertex[0 * varying_n + vi];
                        const VaryingSnapshot& b_ss = varyings_per_vertex[1 * varying_n + vi];
                        const VaryingSnapshot& c_ss = varyings_per_vertex[2 * varying_n + vi];
                        quad_in[l].varying_locations[vi] = a_ss.location;
                        const u32 cc_n = (a_ss.component_count < spirv::kMaxQuadVaryingComponents)
                                             ? a_ss.component_count
                                             : spirv::kMaxQuadVaryingComponents;
                        quad_in[l].varying_components[vi] = cc_n;
                        for (u32 cc = 0; cc < cc_n; ++cc)
                        {
                            const Sf32 lerped = BaryLerp(Sf32FromBits(a_ss.data[cc]), Sf32FromBits(b_ss.data[cc]),
                                                         Sf32FromBits(c_ss.data[cc]), bw0, bw1, bw2);
                            quad_in[l].varying_data[vi][cc] = Sf32ToBits(lerped);
                        }
                    }
                }
            }

            if (!any_pass)
                continue;

            spirv::QuadFragmentOutputs quad_out[4]{};
            const bool ran = spirv::ExecuteFragmentQuad(fs, "main", quad_in, quad_out);
            if (!ReplayWorkCharge(st.work, kReplayShaderRunWork + fs->last_run_work))
                return;
            if (!ran)
                continue;

            for (u32 l = 0; l < 4u; ++l)
            {
                if (!covered[l] || !lane_pass[l] || !quad_out[l].ok || quad_out[l].killed)
                    continue;
                const u32 ux = static_cast<u32>(lpx[l]);
                const u32 uy = static_cast<u32>(lpy[l]);
                if (ux >= fb_w || uy >= fb_h)
                    continue;
                if (depth_test && dsurf != nullptr && st.depth_write && ux < dsurf->w && uy < dsurf->h)
                    dsurf->data[static_cast<u64>(uy) * dsurf->w + ux] = lane_z[l];
                if (stencil_enabled && ssurf != nullptr && ux < ssurf->w && uy < ssurf->h)
                {
                    const u64 si = static_cast<u64>(uy) * ssurf->w + ux;
                    ssurf->data[si] = vk_depth::UpdateStencilByte(lane_stored_s[l], stencil_st.pass_op,
                                                                  stencil_st.reference, stencil_st.write_mask);
                }
                StoreFragmentPixel(st, rt_scanout, rt_backing, rt_format, rt_bpt, fb_w, ux, uy, quad_out[l].color_bits);
                ++painted;
                if (painted >= kMaxPaintedPixels)
                    return;
            }
        }
    }
}

// Convert a vec4 clip-space position into pixel coordinates by
// applying the standard NDC -> viewport mapping. Returns false if
// the position is degenerate (w == 0) or behind the eye. v1 uses
// the full framebuffer as the viewport — no glViewport / scisso
// shrinking yet on this path.
bool ClipToPixel(const u32 pos_bits[4], u32 fb_w, u32 fb_h, i32* px_out, i32* py_out)
{
    const Sf32 x = Sf32FromBits(pos_bits[0]);
    const Sf32 y = Sf32FromBits(pos_bits[1]);
    const Sf32 w = Sf32FromBits(pos_bits[3]);
    if (::duetos::core::Sf32IsZero(w) || ::duetos::core::Sf32IsNaN(w) || ::duetos::core::Sf32IsInf(w) ||
        ::duetos::core::Sf32IsNaN(x) || ::duetos::core::Sf32IsInf(x) || ::duetos::core::Sf32IsNaN(y) ||
        ::duetos::core::Sf32IsInf(y))
        return false;
    // NDC = clip / w.
    const Sf32 ndc_x = ::duetos::core::Sf32Div(x, w);
    const Sf32 ndc_y = ::duetos::core::Sf32Div(y, w);
    // Vulkan viewport convention: ndc_x in [-1, 1] -> [0, fb_w],
    // ndc_y in [-1, 1] (y-down) -> [0, fb_h].
    const Sf32 half = ::duetos::core::Sf32FromBits(0x3F000000u); // 0.5
    const Sf32 vx = ::duetos::core::Sf32Mul(::duetos::core::Sf32Add(ndc_x, ::duetos::core::Sf32One()),
                                            ::duetos::core::Sf32Mul(::duetos::core::Sf32FromU32(fb_w), half));
    const Sf32 vy = ::duetos::core::Sf32Mul(::duetos::core::Sf32Add(ndc_y, ::duetos::core::Sf32One()),
                                            ::duetos::core::Sf32Mul(::duetos::core::Sf32FromU32(fb_h), half));
    *px_out = ::duetos::core::Sf32ToI32(vx);
    *py_out = ::duetos::core::Sf32ToI32(vy);
    return true;
}

// Paint one triangle by walking its bounding box and invoking
// the fragment shader at every interior pixel. Reuses the
// integer edge-function test from `graphics_vk_raster.cpp` —
// inlined here so the shader path doesn't depend on the v0
// raster's internal helpers (which take a different signature).
//
// `varyings_per_vertex` is an array of length `3 * varying_n`:
// vertex 0's varyings at [0..varying_n), vertex 1's at
// [varying_n..2*varying_n), vertex 2's at [2*varying_n..3*varying_n).
// Each entry's `data[]` holds the Sf32 components for that VS
// Output at that vertex. The per-pixel loop interpolates them
// linearly via barycentric weights and hands the result to the
// fragment shader as Input Location N.
DUET_VK_NOINLINE void PaintTriangle(i32 ax, i32 ay, i32 bx, i32 by, i32 cx, i32 cy, spirv::Program* fs,
                                    const RasterState& st, u32 fb_w, u32 fb_h, bool rt_scanout, u8* rt_backing,
                                    u32 rt_format, const VaryingSnapshot* varyings_per_vertex, u32 varying_n,
                                    const u32* inv_w_per_vertex_bits, const u32* z_per_vertex_bits)
{
    // Bounding box clipped to framebuffer extent and optional scissor.
    i32 minx = ax;
    if (bx < minx)
        minx = bx;
    if (cx < minx)
        minx = cx;
    i32 maxx = ax;
    if (bx > maxx)
        maxx = bx;
    if (cx > maxx)
        maxx = cx;
    i32 miny = ay;
    if (by < miny)
        miny = by;
    if (cy < miny)
        miny = cy;
    i32 maxy = ay;
    if (by > maxy)
        maxy = by;
    if (cy > maxy)
        maxy = cy;
    if (minx < 0)
        minx = 0;
    if (miny < 0)
        miny = 0;
    if (maxx >= static_cast<i32>(fb_w))
        maxx = static_cast<i32>(fb_w) - 1;
    if (maxy >= static_cast<i32>(fb_h))
        maxy = static_cast<i32>(fb_h) - 1;
    if (st.has_scissor)
    {
        const i32 sx0 = st.scissor.offset.x;
        const i32 sy0 = st.scissor.offset.y;
        const i32 sx1 = sx0 + static_cast<i32>(st.scissor.extent.width) - 1;
        const i32 sy1 = sy0 + static_cast<i32>(st.scissor.extent.height) - 1;
        if (sx0 > minx)
            minx = sx0;
        if (sy0 > miny)
            miny = sy0;
        if (sx1 < maxx)
            maxx = sx1;
        if (sy1 < maxy)
            maxy = sy1;
    }
    if (maxx < minx || maxy < miny)
        return;

    auto edge = [](i32 x0, i32 y0, i32 x1, i32 y1, i32 px, i32 py) -> i64
    { return static_cast<i64>(x1 - x0) * (py - y0) - static_cast<i64>(y1 - y0) * (px - x0); };
    const i64 area2 = edge(ax, ay, bx, by, cx, cy);
    if (area2 == 0)
        return;
    const bool ccw = area2 > 0;

    // Hard cap: bound per-triangle CPU fragment shader work so a
    // pathological draw cannot wedge the kernel, while covering full
    // 1920x1080 (2,073,600 px) fullscreen triangles for 3D engines.
    constexpr u64 kMaxPaintedPixels = 2097152;
    u64 painted = 0;
    u32 pixel_xy[2];
    const u32 rt_bpt = BytesPerTexelForFormat(rt_format);

    // Precompute the signed inverse of area2 as Sf32 plus signed barycentric
    // screen slopes db_dx / db_dy for OpDPdx / OpDPdy evaluation.
    const Sf32 s_inv_area2 = ::duetos::core::Sf32Div(::duetos::core::Sf32One(), EdgeToSf32(area2));
    const Sf32 db0_dx = ::duetos::core::Sf32Mul(::duetos::core::Sf32FromI32(by - cy), s_inv_area2);
    const Sf32 db1_dx = ::duetos::core::Sf32Mul(::duetos::core::Sf32FromI32(cy - ay), s_inv_area2);
    const Sf32 db2_dx = ::duetos::core::Sf32Mul(::duetos::core::Sf32FromI32(ay - by), s_inv_area2);
    const Sf32 db0_dy = ::duetos::core::Sf32Mul(::duetos::core::Sf32FromI32(cx - bx), s_inv_area2);
    const Sf32 db1_dy = ::duetos::core::Sf32Mul(::duetos::core::Sf32FromI32(ax - cx), s_inv_area2);
    const Sf32 db2_dy = ::duetos::core::Sf32Mul(::duetos::core::Sf32FromI32(bx - ax), s_inv_area2);

    // Per-pixel scratch for the interpolated varyings the FS reads.
    VaryingSnapshot interp[kMaxVaryings]{};
    for (u32 i = 0; i < varying_n; ++i)
    {
        interp[i].location = varyings_per_vertex[i].location;
        interp[i].component_count = varyings_per_vertex[i].component_count;
    }

    const bool persp = (inv_w_per_vertex_bits != nullptr);

    // Per-render-target depth & stencil setup: obeys st.depth_test,
    // st.depth_write, st.depth_compare, and st.stencil_test on both scanout
    // and off-screen image targets. When disabled, no surface is allocated
    // (zero allocation overhead).
    const VkImage depth_key = rt_scanout ? kScanoutDepthKey : st.rt_image;
    const u64 owner_pid = CurrentOwnerPid();
    const DepthSurfaceLease depth_lease = (st.depth_test && z_per_vertex_bits != nullptr)
                                              ? DepthSurfaceAcquireForTarget(depth_key, owner_pid, fb_w, fb_h)
                                              : DepthSurfaceLease{};
    DepthSurface* dsurf = depth_lease.Get();
    const bool depth_test = (dsurf != nullptr && dsurf->data != nullptr);
    const bool is_front_face = (ccw == (st.front_face == 0u));
    const vk_depth::StencilOpState& stencil_st = is_front_face ? st.stencil_front : st.stencil_back;
    if (st.stencil_test && (static_cast<u32>(stencil_st.compare_op) > 7u ||
                            !vk_depth::IsValidStencilOp(static_cast<u32>(stencil_st.fail_op)) ||
                            !vk_depth::IsValidStencilOp(static_cast<u32>(stencil_st.pass_op)) ||
                            !vk_depth::IsValidStencilOp(static_cast<u32>(stencil_st.depth_fail_op))))
        return;
    const StencilSurfaceLease stencil_lease =
        st.stencil_test ? StencilSurfaceAcquireForTarget(depth_key, owner_pid, fb_w, fb_h) : StencilSurfaceLease{};
    StencilSurface* ssurf = stencil_lease.Get();
    const bool stencil_enabled = st.stencil_test && (ssurf != nullptr && ssurf->data != nullptr);
    if (st.stencil_test && !stencil_enabled)
        return;
    Sf32 z0{0}, z1{0}, z2{0};
    if (depth_test)
    {
        z0 = Sf32FromBits(z_per_vertex_bits[0]);
        z1 = Sf32FromBits(z_per_vertex_bits[1]);
        z2 = Sf32FromBits(z_per_vertex_bits[2]);
    }
    Sf32 inv_w0{0}, inv_w1{0}, inv_w2{0};
    VaryingSnapshot vdivw[3 * kMaxVaryings]{};
    if (persp)
    {
        inv_w0 = Sf32FromBits(inv_w_per_vertex_bits[0]);
        inv_w1 = Sf32FromBits(inv_w_per_vertex_bits[1]);
        inv_w2 = Sf32FromBits(inv_w_per_vertex_bits[2]);
        const Sf32 invw_per_vert[3] = {inv_w0, inv_w1, inv_w2};
        for (u32 v = 0; v < 3; ++v)
        {
            for (u32 vi = 0; vi < varying_n; ++vi)
            {
                vdivw[v * varying_n + vi].location = varyings_per_vertex[v * varying_n + vi].location;
                vdivw[v * varying_n + vi].component_count = varyings_per_vertex[v * varying_n + vi].component_count;
                for (u32 cc = 0;
                     cc < varyings_per_vertex[v * varying_n + vi].component_count && cc < kMaxVaryingComponents; ++cc)
                {
                    vdivw[v * varying_n + vi].data[cc] = Sf32ToBits(::duetos::core::Sf32Mul(
                        Sf32FromBits(varyings_per_vertex[v * varying_n + vi].data[cc]), invw_per_vert[v]));
                }
            }
        }
    }

    // Fragment shaders using screen-space derivatives (OpDPdx/OpDPdy/OpFwidth)
    // run in 2x2-quad mode so intermediate computed expressions yield true
    // finite differences across neighbor pixels.
    if (fs->has_derivatives)
    {
        PaintTriangleQuad(ax, ay, bx, by, cx, cy, minx, miny, maxx, maxy, area2, ccw, fs, st, fb_w, fb_h, rt_scanout,
                          rt_backing, rt_format, rt_bpt, dsurf, ssurf, stencil_enabled, stencil_st, varyings_per_vertex,
                          varying_n, vdivw, persp, inv_w0, inv_w1, inv_w2, depth_test, z0, z1, z2);
        if (rt_scanout)
        {
            drivers::video::FramebufferAddDamage(static_cast<u32>(minx), static_cast<u32>(miny),
                                                 static_cast<u32>(maxx - minx + 1), static_cast<u32>(maxy - miny + 1));
        }
        return;
    }

    // After a refused charge the budget stays closed, so leaving the inner loop
    // ends the outer one at its next row.
    const u64 row_work = static_cast<u64>(maxx - minx) + 1u;
    for (i32 py = miny; py <= maxy; ++py)
    {
        if (!ReplayWorkCharge(st.work, row_work))
            break;
        for (i32 px = minx; px <= maxx; ++px)
        {
            const i64 w0 = edge(bx, by, cx, cy, px, py);
            const i64 w1 = edge(cx, cy, ax, ay, px, py);
            const i64 w2 = edge(ax, ay, bx, by, px, py);
            const bool inside_ccw = (w0 >= 0 && w1 >= 0 && w2 >= 0);
            const bool inside_cw = (w0 <= 0 && w1 <= 0 && w2 <= 0);
            if (ccw ? !inside_ccw : !inside_cw)
                continue;
            pixel_xy[0] = static_cast<u32>(px);
            pixel_xy[1] = static_cast<u32>(py);

            const Sf32 bw0 = ::duetos::core::Sf32Mul(EdgeToSf32(w0), s_inv_area2);
            const Sf32 bw1 = ::duetos::core::Sf32Mul(EdgeToSf32(w1), s_inv_area2);
            const Sf32 bw2 = ::duetos::core::Sf32Mul(EdgeToSf32(w2), s_inv_area2);

            // Stencil test (runs before depth test per Vulkan spec).
            u8 stored_s = 0u;
            u64 si = 0u;
            if (stencil_enabled)
            {
                if (static_cast<u32>(px) >= ssurf->w || static_cast<u32>(py) >= ssurf->h)
                    continue;
                si = static_cast<u64>(py) * ssurf->w + static_cast<u64>(px);
                stored_s = ssurf->data[si];
                if (!vk_depth::EvaluateStencilCompare(stored_s, stencil_st))
                {
                    ssurf->data[si] = vk_depth::UpdateStencilByte(stored_s, stencil_st.fail_op, stencil_st.reference,
                                                                  stencil_st.write_mask);
                    continue;
                }
            }

            // Early-Z test before running the fragment shader; depth & stencil
            // pass writes are deferred until after the FS completes without OpKill.
            u16 z_new = 0u;
            u64 zi = 0u;
            if (depth_test)
            {
                if (static_cast<u32>(px) >= dsurf->w || static_cast<u32>(py) >= dsurf->h)
                    continue;
                const Sf32 z_pix = BaryLerp(z0, z1, z2, bw0, bw1, bw2);
                z_new = EncodeNdcDepthU16(z_pix);
                zi = static_cast<u64>(py) * dsurf->w + static_cast<u64>(px);
                if (!DepthCompareOp(z_new, dsurf->data[zi], st.depth_compare))
                {
                    if (stencil_enabled)
                    {
                        ssurf->data[si] = vk_depth::UpdateStencilByte(stored_s, stencil_st.depth_fail_op,
                                                                      stencil_st.reference, stencil_st.write_mask);
                    }
                    continue;
                }
            }

            VaryingDerivs derivs[kMaxVaryings]{};
            if (persp)
            {
                const Sf32 invw_pix = BaryLerp(inv_w0, inv_w1, inv_w2, bw0, bw1, bw2);
                const Sf32 dinvw_dx = BaryLerp(inv_w0, inv_w1, inv_w2, db0_dx, db1_dx, db2_dx);
                const Sf32 dinvw_dy = BaryLerp(inv_w0, inv_w1, inv_w2, db0_dy, db1_dy, db2_dy);
                const Sf32 invw_px = ::duetos::core::Sf32Add(invw_pix, dinvw_dx);
                const Sf32 invw_py = ::duetos::core::Sf32Add(invw_pix, dinvw_dy);
                const Sf32 w_pix = SafeReciprocalSf32(invw_pix);
                const Sf32 w_px = SafeReciprocalSf32(invw_px);
                const Sf32 w_py = SafeReciprocalSf32(invw_py);
                for (u32 vi = 0; vi < varying_n; ++vi)
                {
                    const VaryingSnapshot& a_ss = vdivw[0 * varying_n + vi];
                    const VaryingSnapshot& b_ss = vdivw[1 * varying_n + vi];
                    const VaryingSnapshot& c_ss = vdivw[2 * varying_n + vi];
                    for (u32 cc = 0; cc < interp[vi].component_count && cc < kMaxVaryingComponents; ++cc)
                    {
                        const Sf32 a_vw = Sf32FromBits(a_ss.data[cc]);
                        const Sf32 b_vw = Sf32FromBits(b_ss.data[cc]);
                        const Sf32 c_vw = Sf32FromBits(c_ss.data[cc]);
                        const Sf32 lerped_over_w = BaryLerp(a_vw, b_vw, c_vw, bw0, bw1, bw2);
                        const Sf32 pix_val = ::duetos::core::Sf32Mul(lerped_over_w, w_pix);
                        interp[vi].data[cc] = Sf32ToBits(pix_val);
                        if (cc < 4)
                        {
                            const Sf32 dvw_dx = BaryLerp(a_vw, b_vw, c_vw, db0_dx, db1_dx, db2_dx);
                            const Sf32 dvw_dy = BaryLerp(a_vw, b_vw, c_vw, db0_dy, db1_dy, db2_dy);
                            const Sf32 val_px =
                                ::duetos::core::Sf32Mul(::duetos::core::Sf32Add(lerped_over_w, dvw_dx), w_px);
                            const Sf32 val_py =
                                ::duetos::core::Sf32Mul(::duetos::core::Sf32Add(lerped_over_w, dvw_dy), w_py);
                            derivs[vi].ddx[cc] = Sf32ToBits(::duetos::core::Sf32Sub(val_px, pix_val));
                            derivs[vi].ddy[cc] = Sf32ToBits(::duetos::core::Sf32Sub(val_py, pix_val));
                        }
                    }
                }
            }
            else
            {
                for (u32 vi = 0; vi < varying_n; ++vi)
                {
                    const VaryingSnapshot& a_ss = varyings_per_vertex[0 * varying_n + vi];
                    const VaryingSnapshot& b_ss = varyings_per_vertex[1 * varying_n + vi];
                    const VaryingSnapshot& c_ss = varyings_per_vertex[2 * varying_n + vi];
                    for (u32 cc = 0; cc < interp[vi].component_count && cc < kMaxVaryingComponents; ++cc)
                    {
                        const Sf32 av = Sf32FromBits(a_ss.data[cc]);
                        const Sf32 bv = Sf32FromBits(b_ss.data[cc]);
                        const Sf32 cv = Sf32FromBits(c_ss.data[cc]);
                        const Sf32 lerped = BaryLerp(av, bv, cv, bw0, bw1, bw2);
                        interp[vi].data[cc] = Sf32ToBits(lerped);
                        if (cc < 4)
                        {
                            derivs[vi].ddx[cc] = Sf32ToBits(BaryLerp(av, bv, cv, db0_dx, db1_dx, db2_dx));
                            derivs[vi].ddy[cc] = Sf32ToBits(BaryLerp(av, bv, cv, db0_dy, db1_dy, db2_dy));
                        }
                    }
                }
            }
            u32 color_bits[4]{};
            bool killed = false;
            const bool ran = RunFragmentShader(fs, pixel_xy, interp, varying_n, derivs, color_bits, &killed);
            if (!ReplayWorkCharge(st.work, kReplayShaderRunWork + fs->last_run_work))
                break;
            if (!ran)
                continue;
            if (killed)
                continue;
            if (depth_test && st.depth_write)
                dsurf->data[zi] = z_new;
            if (stencil_enabled)
            {
                ssurf->data[si] = vk_depth::UpdateStencilByte(stored_s, stencil_st.pass_op, stencil_st.reference,
                                                              stencil_st.write_mask);
            }
            StoreFragmentPixel(st, rt_scanout, rt_backing, rt_format, rt_bpt, fb_w, static_cast<u32>(px),
                               static_cast<u32>(py), color_bits);
            ++painted;
            if (painted >= kMaxPaintedPixels)
            {
                if (rt_scanout)
                {
                    drivers::video::FramebufferAddDamage(static_cast<u32>(minx), static_cast<u32>(miny),
                                                         static_cast<u32>(maxx - minx + 1),
                                                         static_cast<u32>(maxy - miny + 1));
                }
                return;
            }
        }
    }
    if (rt_scanout)
    {
        drivers::video::FramebufferAddDamage(static_cast<u32>(minx), static_cast<u32>(miny),
                                             static_cast<u32>(maxx - minx + 1), static_cast<u32>(maxy - miny + 1));
    }
}

// The live screen is a target for in-kernel owners only: a program's pixels
// reach it through its windows, never past the compositor.
bool ResolveShaderRasterTarget(const RasterState& st, u32* w, u32* h, u8** backing_out, u32* format_out,
                               bool* scanout_out)
{
    const u64 caller = CurrentOwnerPid();
    if (st.rt_image != 0)
    {
        ImageRecord img{};
        if (!SnapshotImageRecord(st.rt_image, caller, &img))
            return false;
        if ((img.flags & kImageScanoutBacked) != 0u)
        {
            if (caller != 0)
                return false;
            *w = img.extent.width;
            *h = img.extent.height;
            *backing_out = nullptr;
            *format_out = kVkFormatB8G8R8A8Unorm;
            *scanout_out = true;
            return *w > 0 && *h > 0;
        }
        if (img.backing == nullptr || !IsRecognisedImageFormat(img.format))
            return false;
        *w = img.extent.width;
        *h = img.extent.height;
        *backing_out = static_cast<u8*>(img.backing);
        *format_out = img.format;
        *scanout_out = false;
        return *w > 0 && *h > 0;
    }
    if (caller == 0 && st.fb_w > 0 && st.fb_h > 0)
    {
        *w = st.fb_w;
        *h = st.fb_h;
        *backing_out = nullptr;
        *format_out = kVkFormatB8G8R8A8Unorm;
        *scanout_out = true;
        return true;
    }
    return false;
}

bool ResolveVertexBuffer(const RasterState& st, const u8** base, u64* size)
{
    BufferRecord vb{};
    if (!SnapshotBufferRecord(st.vertex_buffer, CurrentOwnerPid(), &vb) || vb.backing == nullptr)
        return false;
    if (st.vertex_offset >= vb.size)
        return false;
    const auto* p = static_cast<const u8*>(vb.backing) + st.vertex_offset;
    *base = p;
    *size = vb.size - st.vertex_offset;
    return true;
}

} // namespace

// --------------------------------------------------------------
// Public surface used by the executor + the cmd-buffer replay.
// --------------------------------------------------------------

namespace
{
bool ResolveImageRecordSnapshot(u64 resource_handle, ImageRecord* out)
{
    if (out == nullptr || resource_handle == 0)
        return false;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    VkImage img = 0;
    if (HandleInRange(resource_handle, kImageViewBase))
    {
        const u32 slot = SlotOf(resource_handle, kImageViewBase);
        if (!PoolIsLiveForCaller(g_imageview_pool, slot, caller))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return false;
        }
        img = g_imageview_data[slot].image;
    }
    else if (HandleInRange(resource_handle, kImageBase))
    {
        img = resource_handle;
    }
    else
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return false;
    }
    if (!HandleInRange(img, kImageBase))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return false;
    }
    const u32 islot = SlotOf(img, kImageBase);
    if (!PoolIsLiveForCaller(g_image_pool, islot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return false;
    }
    *out = g_image_data[islot];
    sync::SpinLockRelease(g_vk_lock, flags);
    return true;
}
} // namespace

bool QueryImageSize(u64 resource_handle, u32* out_w, u32* out_h, u32* out_d)
{
    ImageRecord rec{};
    if (!ResolveImageRecordSnapshot(resource_handle, &rec))
        return false;
    if (out_w)
        *out_w = rec.extent.width;
    if (out_h)
        *out_h = rec.extent.height;
    if (out_d)
        *out_d = rec.extent.depth;
    return true;
}

// -------------------------------------------------------------------
// Per-render-target 8-bit software stencil surfaces & Sf32 color blend.
// -------------------------------------------------------------------
//
// Keyed identically to `DepthSurface` (`kScanoutDepthKey` == 0 for the
// live scanout framebuffer, or the off-screen `VkImage` handle). All
// `KMalloc`/`KFree` calls run strictly outside `g_vk_lock`.

namespace
{

struct StencilSurfaceEntry
{
    bool active;
    bool retiring;
    u32 pins;
    VkImage key;
    StencilSurface surface;
};

StencilSurfaceEntry g_stencil_surfaces[kMaxDepthSurfaces]{};

void FillStencilU8(u8* data, u64 count, u8 value)
{
    for (u64 i = 0; i < count; ++i)
        data[i] = value;
}

bool StencilTargetOwnedLocked(VkImage key, u64 owner_pid)
{
    if (key == kScanoutDepthKey)
        return owner_pid == 0;
    if (!HandleInRange(key, kImageBase))
        return false;
    return PoolIsLiveForCaller(g_image_pool, SlotOf(key, kImageBase), owner_pid);
}

::duetos::core::Sf32 EvalBlendFactorSf32(vk_depth::VkBlendFactor factor, const ::duetos::core::Sf32 src[4],
                                         const ::duetos::core::Sf32 dst[4], u32 ch)
{
    using ::duetos::core::Sf32One;
    using ::duetos::core::Sf32Sub;
    using ::duetos::core::Sf32Zero;
    switch (factor)
    {
    case vk_depth::VkBlendFactor::Zero:
        return Sf32Zero();
    case vk_depth::VkBlendFactor::One:
        return Sf32One();
    case vk_depth::VkBlendFactor::SrcColor:
        return src[ch];
    case vk_depth::VkBlendFactor::OneMinusSrcColor:
        return Sf32Sub(Sf32One(), src[ch]);
    case vk_depth::VkBlendFactor::DstColor:
        return dst[ch];
    case vk_depth::VkBlendFactor::OneMinusDstColor:
        return Sf32Sub(Sf32One(), dst[ch]);
    case vk_depth::VkBlendFactor::SrcAlpha:
        return src[3];
    case vk_depth::VkBlendFactor::OneMinusSrcAlpha:
        return Sf32Sub(Sf32One(), src[3]);
    case vk_depth::VkBlendFactor::DstAlpha:
        return dst[3];
    case vk_depth::VkBlendFactor::OneMinusDstAlpha:
        return Sf32Sub(Sf32One(), dst[3]);
    default:
        return Sf32Zero();
    }
}

::duetos::core::Sf32 EvalBlendOpSf32(vk_depth::VkBlendOp op, ::duetos::core::Sf32 s, ::duetos::core::Sf32 sf,
                                     ::duetos::core::Sf32 d, ::duetos::core::Sf32 df)
{
    using ::duetos::core::Sf32Add;
    using ::duetos::core::Sf32Max;
    using ::duetos::core::Sf32Min;
    using ::duetos::core::Sf32Mul;
    using ::duetos::core::Sf32Sub;
    switch (op)
    {
    case vk_depth::VkBlendOp::Add:
        return Sf32Add(Sf32Mul(s, sf), Sf32Mul(d, df));
    case vk_depth::VkBlendOp::Subtract:
        return Sf32Sub(Sf32Mul(s, sf), Sf32Mul(d, df));
    case vk_depth::VkBlendOp::ReverseSubtract:
        return Sf32Sub(Sf32Mul(d, df), Sf32Mul(s, sf));
    case vk_depth::VkBlendOp::Min:
        return Sf32Min(s, d);
    case vk_depth::VkBlendOp::Max:
        return Sf32Max(s, d);
    default:
        return s;
    }
}

} // namespace

void BlendSf32Color(const u32 src_bits[4], const u32 dst_bits[4], const vk_depth::ColorBlendState& blend,
                    u32 out_bits[4])
{
    if (src_bits == nullptr || dst_bits == nullptr || out_bits == nullptr)
        return;
    Sf32 src[4] = {Sf32FromBits(src_bits[0]), Sf32FromBits(src_bits[1]), Sf32FromBits(src_bits[2]),
                   Sf32FromBits(src_bits[3])};
    Sf32 dst[4] = {Sf32FromBits(dst_bits[0]), Sf32FromBits(dst_bits[1]), Sf32FromBits(dst_bits[2]),
                   Sf32FromBits(dst_bits[3])};
    Sf32 res[4] = {src[0], src[1], src[2], src[3]};
    if (blend.enable)
    {
        for (u32 c = 0u; c < 3u; ++c)
        {
            const Sf32 sf = EvalBlendFactorSf32(blend.src_color_factor, src, dst, c);
            const Sf32 df = EvalBlendFactorSf32(blend.dst_color_factor, src, dst, c);
            res[c] = EvalBlendOpSf32(blend.color_blend_op, src[c], sf, dst[c], df);
        }
        const Sf32 sfa = EvalBlendFactorSf32(blend.src_alpha_factor, src, dst, 3u);
        const Sf32 dfa = EvalBlendFactorSf32(blend.dst_alpha_factor, src, dst, 3u);
        res[3] = EvalBlendOpSf32(blend.alpha_blend_op, src[3], sfa, dst[3], dfa);
    }
    for (u32 c = 0u; c < 4u; ++c)
    {
        const bool write_ch = ((blend.color_write_mask & (1u << c)) != 0u);
        out_bits[c] = write_ch ? Sf32ToBits(res[c]) : dst_bits[c];
    }
}

void StencilSurfaceReleaseSlot(u32 slot)
{
    if (slot >= kMaxDepthSurfaces)
        return;
    u8* to_free = nullptr;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        auto& e = g_stencil_surfaces[slot];
        if (e.active && e.pins > 0u)
        {
            --e.pins;
            if (e.retiring && e.pins == 0u)
            {
                to_free = e.surface.data;
                e = StencilSurfaceEntry{};
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    if (to_free != nullptr)
        mm::KFree(to_free);
}

StencilSurfaceLease StencilSurfaceAcquireForTarget(VkImage key, u64 owner_pid, u32 w, u32 h)
{
    if (w == 0u || h == 0u || w > 16384u || h > 16384u)
        return StencilSurfaceLease{};
    const u64 count = static_cast<u64>(w) * static_cast<u64>(h);
    if (count == 0u || count > 64ull * 1024ull * 1024ull)
        return StencilSurfaceLease{};

    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        if (!StencilTargetOwnedLocked(key, owner_pid))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return StencilSurfaceLease{};
        }
        for (u32 i = 0u; i < kMaxDepthSurfaces; ++i)
        {
            auto& e = g_stencil_surfaces[i];
            if (e.active && !e.retiring && e.key == key && e.surface.data != nullptr && e.surface.w == w &&
                e.surface.h == h)
            {
                ++e.pins;
                StencilSurface* out = &e.surface;
                sync::SpinLockRelease(g_vk_lock, flags);
                return StencilSurfaceLease{out, i};
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }

    auto* fresh = static_cast<u8*>(mm::KMalloc(count));
    if (fresh == nullptr)
        return StencilSurfaceLease{};
    FillStencilU8(fresh, count, 0u);

    StencilSurface* out_surf = nullptr;
    u32 out_slot = kMaxDepthSurfaces;
    u8* to_free = nullptr;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        if (!StencilTargetOwnedLocked(key, owner_pid))
        {
            to_free = fresh;
        }
        else
        {
            u32 existing = kMaxDepthSurfaces;
            u32 free_slot = kMaxDepthSurfaces;
            for (u32 i = 0u; i < kMaxDepthSurfaces; ++i)
            {
                auto& e = g_stencil_surfaces[i];
                if (e.active && !e.retiring && e.key == key)
                {
                    existing = i;
                    break;
                }
                if (!e.active && free_slot == kMaxDepthSurfaces)
                    free_slot = i;
            }
            if (existing != kMaxDepthSurfaces)
            {
                auto& e = g_stencil_surfaces[existing];
                if (e.surface.data != nullptr && e.surface.w == w && e.surface.h == h)
                {
                    ++e.pins;
                    out_surf = &e.surface;
                    out_slot = existing;
                    to_free = fresh;
                }
                else if (e.pins == 0u)
                {
                    to_free = e.surface.data;
                    e.surface.data = fresh;
                    e.surface.w = w;
                    e.surface.h = h;
                    e.pins = 1u;
                    out_surf = &e.surface;
                    out_slot = existing;
                }
                else if (free_slot != kMaxDepthSurfaces)
                {
                    e.retiring = true;
                    auto& ne = g_stencil_surfaces[free_slot];
                    ne.active = true;
                    ne.retiring = false;
                    ne.pins = 1u;
                    ne.key = key;
                    ne.surface = StencilSurface{fresh, w, h};
                    out_surf = &ne.surface;
                    out_slot = free_slot;
                }
                else
                {
                    to_free = fresh;
                }
            }
            else if (free_slot != kMaxDepthSurfaces)
            {
                auto& ne = g_stencil_surfaces[free_slot];
                ne.active = true;
                ne.retiring = false;
                ne.pins = 1u;
                ne.key = key;
                ne.surface = StencilSurface{fresh, w, h};
                out_surf = &ne.surface;
                out_slot = free_slot;
            }
            else
            {
                to_free = fresh;
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    if (to_free != nullptr)
        mm::KFree(to_free);
    return StencilSurfaceLease{out_surf, out_slot};
}

void StencilSurfaceClearForTarget(VkImage key, u64 owner_pid, u8 value)
{
    StencilSurface* surf = nullptr;
    u32 slot = kMaxDepthSurfaces;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        if (StencilTargetOwnedLocked(key, owner_pid))
        {
            for (u32 i = 0u; i < kMaxDepthSurfaces; ++i)
            {
                auto& e = g_stencil_surfaces[i];
                if (e.active && !e.retiring && e.key == key && e.surface.data != nullptr)
                {
                    ++e.pins;
                    surf = &e.surface;
                    slot = i;
                    break;
                }
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    if (surf == nullptr)
        return;
    const StencilSurfaceLease lease{surf, slot};
    FillStencilU8(surf->data, static_cast<u64>(surf->w) * static_cast<u64>(surf->h), value);
}

u8* StencilSurfaceDetachLocked(VkImage key)
{
    for (u32 i = 0u; i < kMaxDepthSurfaces; ++i)
    {
        auto& e = g_stencil_surfaces[i];
        if (e.active && !e.retiring && e.key == key)
        {
            if (e.pins == 0u)
            {
                u8* data = e.surface.data;
                e = StencilSurfaceEntry{};
                return data;
            }
            e.retiring = true;
            return nullptr;
        }
    }
    return nullptr;
}

void StencilSurfaceFreeForTarget(VkImage key)
{
    u8* to_free = nullptr;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        to_free = StencilSurfaceDetachLocked(key);
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    if (to_free != nullptr)
        mm::KFree(to_free);
}

void StencilSurfaceFreeAll()
{
    u8* to_free[kMaxDepthSurfaces]{};
    u32 count = 0u;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        for (u32 i = 0u; i < kMaxDepthSurfaces; ++i)
        {
            auto& e = g_stencil_surfaces[i];
            if (!e.active)
                continue;
            if (e.pins == 0u)
            {
                if (e.surface.data != nullptr && count < kMaxDepthSurfaces)
                    to_free[count++] = e.surface.data;
                e = StencilSurfaceEntry{};
            }
            else
            {
                e.retiring = true;
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    for (u32 i = 0u; i < count; ++i)
        mm::KFree(to_free[i]);
}

u32 StencilSurfaceLiveCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 n = 0u;
    for (u32 i = 0u; i < kMaxDepthSurfaces; ++i)
    {
        if (g_stencil_surfaces[i].active)
            ++n;
    }
    sync::SpinLockRelease(g_vk_lock, flags);
    return n;
}

u32 BytesPerTexelForFormat(u32 format)
{
    switch (format)
    {
    case kVkFormatB8G8R8A8Unorm:
    case kVkFormatR8G8B8A8Unorm:
    case kVkFormatR8G8B8A8Srgb:
        return 4u; // BGRA8 / RGBA8 / RGBA8_SRGB
    case kVkFormatR8Unorm:
        return 1u; // R8
    case kVkFormatR8G8Unorm:
    case kVkFormatR16Unorm:
    case kVkFormatR5G6B5UnormPack16:
        return 2u; // R8G8 / R16 / RGB565
    case kVkFormatR32G32B32A32Sfloat:
        return 16u; // R32G32B32A32_SFLOAT
    case kVkFormatR8G8B8Unorm:
    case kVkFormatB8G8R8Unorm:
        return 3u; // RGB8 / BGR8
    case kVkFormatR16G16B16A16Sfloat:
        return 8u; // R16G16B16A16_SFLOAT
    default:
        return 4u; // unknown — caller's bounds check still applies
    }
}

namespace
{
// Exact IEC 61966-2-1 sRGB [0..255] -> linear IEEE-754 binary32 LUT.
constexpr u32 kSrgbToLinearBits[256] = {
    0x00000000u, 0x399F22B4u, 0x3A1F22B4u, 0x3A6EB40Eu, 0x3A9F22B4u, 0x3AC6EB61u, 0x3AEEB40Eu, 0x3B0B3E5Du, 0x3B1F22B4u,
    0x3B33070Au, 0x3B46EB61u, 0x3B5B518Eu, 0x3B70F18Fu, 0x3B83E1C6u, 0x3B8FE616u, 0x3B9C87FDu, 0x3BA9C9B6u, 0x3BB7AD6Fu,
    0x3BC6354Au, 0x3BD56360u, 0x3BE539C1u, 0x3BF5BA71u, 0x3C0373B6u, 0x3C0C6153u, 0x3C15A705u, 0x3C1F45BEu, 0x3C293E6Bu,
    0x3C3391F7u, 0x3C3E4149u, 0x3C494D44u, 0x3C54B6C9u, 0x3C607EB4u, 0x3C6CA5DFu, 0x3C792D22u, 0x3C830AA9u, 0x3C89AF9Fu,
    0x3C9085DCu, 0x3C978DC6u, 0x3C9EC7C2u, 0x3CA63433u, 0x3CADD37Du, 0x3CB5A602u, 0x3CBDAC21u, 0x3CC5E63Au, 0x3CCE54ACu,
    0x3CD6F7D5u, 0x3CDFD010u, 0x3CE8DDBAu, 0x3CF2212Du, 0x3CFB9AC3u, 0x3D02A56Au, 0x3D0798DDu, 0x3D0CA7E6u, 0x3D11D2AFu,
    0x3D171964u, 0x3D1C7C30u, 0x3D21FB3Cu, 0x3D2796B2u, 0x3D2D4EBBu, 0x3D332381u, 0x3D39152Bu, 0x3D3F23E4u, 0x3D454FD2u,
    0x3D4B991Du, 0x3D51FFECu, 0x3D588468u, 0x3D5F26B6u, 0x3D65E6FDu, 0x3D6CC563u, 0x3D73C20Eu, 0x3D7ADD24u, 0x3D810B65u,
    0x3D84B793u, 0x3D88732Eu, 0x3D8C3E48u, 0x3D9018F4u, 0x3D940344u, 0x3D97FD49u, 0x3D9C0715u, 0x3DA020BAu, 0x3DA44A4Au,
    0x3DA883D6u, 0x3DACCD6Fu, 0x3DB12727u, 0x3DB5910Fu, 0x3DBA0B38u, 0x3DBE95B3u, 0x3DC33090u, 0x3DC7DBE0u, 0x3DCC97B4u,
    0x3DD1641Du, 0x3DD6412Bu, 0x3DDB2EEEu, 0x3DE02D76u, 0x3DE53CD4u, 0x3DEA5D18u, 0x3DEF8E51u, 0x3DF4D090u, 0x3DFA23E5u,
    0x3DFF885Eu, 0x3E027F06u, 0x3E05427Fu, 0x3E080EA2u, 0x3E0AE377u, 0x3E0DC104u, 0x3E10A753u, 0x3E13966Au, 0x3E168E51u,
    0x3E198F0Fu, 0x3E1C98ACu, 0x3E1FAB30u, 0x3E22C6A1u, 0x3E25EB07u, 0x3E29186Au, 0x3E2C4ED0u, 0x3E2F8E42u, 0x3E32D6C5u,
    0x3E362862u, 0x3E39831Fu, 0x3E3CE703u, 0x3E405417u, 0x3E43CA60u, 0x3E4749E6u, 0x3E4AD2AFu, 0x3E4E64C3u, 0x3E520029u,
    0x3E55A4E7u, 0x3E595305u, 0x3E5D0A89u, 0x3E60CB7Au, 0x3E6495DFu, 0x3E6869BEu, 0x3E6C471Fu, 0x3E702E07u, 0x3E741E7Eu,
    0x3E78188Bu, 0x3E7C1C33u, 0x3E8014BFu, 0x3E822039u, 0x3E84308Bu, 0x3E8645B8u, 0x3E885FC3u, 0x3E8A7EB0u, 0x3E8CA281u,
    0x3E8ECB3Bu, 0x3E90F8DFu, 0x3E932B72u, 0x3E9562F6u, 0x3E979F6Fu, 0x3E99E0E0u, 0x3E9C274Cu, 0x3E9E72B6u, 0x3EA0C321u,
    0x3EA31890u, 0x3EA57307u, 0x3EA7D288u, 0x3EAA3716u, 0x3EACA0B6u, 0x3EAF0F68u, 0x3EB18332u, 0x3EB3FC15u, 0x3EB67A14u,
    0x3EB8FD34u, 0x3EBB8576u, 0x3EBE12DEu, 0x3EC0A56Eu, 0x3EC33D2Au, 0x3EC5DA14u, 0x3EC87C30u, 0x3ECB2380u, 0x3ECDD008u,
    0x3ED081CAu, 0x3ED338C9u, 0x3ED5F508u, 0x3ED8B68Au, 0x3EDB7D52u, 0x3EDE4963u, 0x3EE11ABFu, 0x3EE3F169u, 0x3EE6CD65u,
    0x3EE9AEB5u, 0x3EEC955Bu, 0x3EEF815Cu, 0x3EF272B8u, 0x3EF56974u, 0x3EF86593u, 0x3EFB6716u, 0x3EFE6E00u, 0x3F00BD2Bu,
    0x3F02460Cu, 0x3F03D1A5u, 0x3F055FF7u, 0x3F06F104u, 0x3F0884CDu, 0x3F0A1B54u, 0x3F0BB499u, 0x3F0D509Fu, 0x3F0EEF65u,
    0x3F1090EFu, 0x3F12353Du, 0x3F13DC50u, 0x3F15862Au, 0x3F1732CCu, 0x3F18E237u, 0x3F1A946Eu, 0x3F1C4970u, 0x3F1E0140u,
    0x3F1FBBDEu, 0x3F21794Du, 0x3F23398Cu, 0x3F24FC9Fu, 0x3F26C285u, 0x3F288B41u, 0x3F2A56D2u, 0x3F2C253Cu, 0x3F2DF67Fu,
    0x3F2FCA9Cu, 0x3F31A194u, 0x3F337B6Au, 0x3F35581Du, 0x3F3737B0u, 0x3F391A24u, 0x3F3AFF7Au, 0x3F3CE7B2u, 0x3F3ED2CFu,
    0x3F40C0D2u, 0x3F42B1BCu, 0x3F44A58Eu, 0x3F469C49u, 0x3F4895EFu, 0x3F4A9280u, 0x3F4C91FFu, 0x3F4E946Cu, 0x3F5099C9u,
    0x3F52A216u, 0x3F54AD56u, 0x3F56BB88u, 0x3F58CCAFu, 0x3F5AE0CCu, 0x3F5CF7DFu, 0x3F5F11EAu, 0x3F612EEFu, 0x3F634EEEu,
    0x3F6571E9u, 0x3F6797E0u, 0x3F69C0D5u, 0x3F6BECCAu, 0x3F6E1BBFu, 0x3F704DB5u, 0x3F7282AEu, 0x3F74BAABu, 0x3F76F5AEu,
    0x3F7933B6u, 0x3F7B74C6u, 0x3F7DB8DEu, 0x3F800000u,
};

// Sf32 helpers shared with the format unpack/pack table.
::duetos::core::Sf32 U8ToSf32Unorm(u8 v)
{
    // v / 255.0
    return ::duetos::core::Sf32Div(::duetos::core::Sf32FromU32(v), ::duetos::core::Sf32FromU32(255u));
}
::duetos::core::Sf32 U16ToSf32Unorm(u16 v)
{
    // v / 65535.0
    return ::duetos::core::Sf32Div(::duetos::core::Sf32FromU32(v), ::duetos::core::Sf32FromU32(65535u));
}
::duetos::core::Sf32 SrgbU8ToLinearSf32(u8 v)
{
    return ::duetos::core::Sf32FromBits(kSrgbToLinearBits[v]);
}
u8 LinearSf32ToSrgbU8(u32 sf_bits)
{
    using ::duetos::core::Sf32;
    using ::duetos::core::Sf32Abs;
    using ::duetos::core::Sf32GreaterOrEqual;
    using ::duetos::core::Sf32IsNaN;
    using ::duetos::core::Sf32LessOrEqual;
    using ::duetos::core::Sf32LessThan;
    using ::duetos::core::Sf32One;
    using ::duetos::core::Sf32Sub;
    using ::duetos::core::Sf32Zero;
    const Sf32 x{sf_bits};
    if (Sf32IsNaN(x) || Sf32LessOrEqual(x, Sf32Zero()))
        return 0u;
    if (Sf32GreaterOrEqual(x, Sf32One()))
        return 255u;
    u32 lo = 0u;
    u32 hi = 255u;
    while (lo + 1u < hi)
    {
        const u32 mid = lo + ((hi - lo) >> 1);
        if (kSrgbToLinearBits[mid] <= sf_bits)
            lo = mid;
        else
            hi = mid;
    }
    const Sf32 d_lo = Sf32Abs(Sf32Sub(x, Sf32{kSrgbToLinearBits[lo]}));
    const Sf32 d_hi = Sf32Abs(Sf32Sub(Sf32{kSrgbToLinearBits[hi]}, x));
    return Sf32LessThan(d_hi, d_lo) ? static_cast<u8>(hi) : static_cast<u8>(lo);
}
u32 Sf32ToUnormBitsRounded(u32 sf_bits, u32 max_val)
{
    using ::duetos::core::Sf32;
    using ::duetos::core::Sf32Add;
    using ::duetos::core::Sf32Clamp;
    using ::duetos::core::Sf32FromBits;
    using ::duetos::core::Sf32FromU32;
    using ::duetos::core::Sf32IsNaN;
    using ::duetos::core::Sf32Mul;
    using ::duetos::core::Sf32One;
    using ::duetos::core::Sf32ToI32;
    using ::duetos::core::Sf32Zero;
    const Sf32 s{sf_bits};
    if (Sf32IsNaN(s))
        return 0u;
    const Sf32 clamped = Sf32Clamp(s, Sf32Zero(), Sf32One());
    const Sf32 scaled = Sf32Add(Sf32Mul(clamped, Sf32FromU32(max_val)), Sf32FromBits(0x3F000000u));
    const i32 v = Sf32ToI32(scaled);
    if (v < 0)
        return 0u;
    if (static_cast<u32>(v) > max_val)
        return max_val;
    return static_cast<u32>(v);
}
void PackRgb565Le(u32 r5, u32 g6, u32 b5, u8* dst)
{
    const u16 packed = static_cast<u16>(((r5 & 0x1Fu) << 11) | ((g6 & 0x3Fu) << 5) | (b5 & 0x1Fu));
    dst[0] = static_cast<u8>(packed & 0xFFu);
    dst[1] = static_cast<u8>((packed >> 8) & 0xFFu);
}
u8 Sf32ToU8Unorm(u32 sf_bits)
{
    using ::duetos::core::Sf32;
    using ::duetos::core::Sf32Clamp;
    using ::duetos::core::Sf32FromU32;
    using ::duetos::core::Sf32IsNaN;
    using ::duetos::core::Sf32Mul;
    using ::duetos::core::Sf32One;
    using ::duetos::core::Sf32ToI32;
    using ::duetos::core::Sf32Zero;
    Sf32 s{sf_bits};
    if (Sf32IsNaN(s))
        return 0;
    const i32 v = Sf32ToI32(Sf32Mul(Sf32Clamp(s, Sf32Zero(), Sf32One()), Sf32FromU32(255u)));
    if (v < 0)
        return 0;
    if (v > 255)
        return 255;
    return static_cast<u8>(v);
}
u16 Sf32ToU16Unorm(u32 sf_bits)
{
    using ::duetos::core::Sf32;
    using ::duetos::core::Sf32Clamp;
    using ::duetos::core::Sf32FromU32;
    using ::duetos::core::Sf32IsNaN;
    using ::duetos::core::Sf32Mul;
    using ::duetos::core::Sf32One;
    using ::duetos::core::Sf32ToI32;
    using ::duetos::core::Sf32Zero;
    Sf32 s{sf_bits};
    if (Sf32IsNaN(s))
        return 0;
    const i32 v = Sf32ToI32(Sf32Mul(Sf32Clamp(s, Sf32Zero(), Sf32One()), Sf32FromU32(65535u)));
    if (v < 0)
        return 0;
    if (v > 65535)
        return 65535;
    return static_cast<u16>(v);
}
u32 LeU32FromBytes(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}
void PutU32Le(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}
} // namespace

void PackPixelArgbToFormat(u32 format, u32 argb, u8* dst)
{
    if (dst == nullptr)
        return;
    const u8 a = static_cast<u8>((argb >> 24) & 0xFFu);
    const u8 r = static_cast<u8>((argb >> 16) & 0xFFu);
    const u8 g = static_cast<u8>((argb >> 8) & 0xFFu);
    const u8 b = static_cast<u8>(argb & 0xFFu);
    switch (format)
    {
    case kVkFormatB8G8R8A8Unorm:
        dst[0] = b;
        dst[1] = g;
        dst[2] = r;
        dst[3] = a;
        break;
    case kVkFormatR8G8B8A8Unorm:
    case kVkFormatR8G8B8A8Srgb:
        dst[0] = r;
        dst[1] = g;
        dst[2] = b;
        dst[3] = a;
        break;
    case kVkFormatR5G6B5UnormPack16:
    {
        const u32 r5 = (static_cast<u32>(r) * 31u + 127u) / 255u;
        const u32 g6 = (static_cast<u32>(g) * 63u + 127u) / 255u;
        const u32 b5 = (static_cast<u32>(b) * 31u + 127u) / 255u;
        PackRgb565Le(r5, g6, b5, dst);
        break;
    }
    case kVkFormatR8Unorm:
        dst[0] = r;
        break;
    case kVkFormatR8G8Unorm:
        dst[0] = r;
        dst[1] = g;
        break;
    case kVkFormatR16Unorm:
    {
        // Expand 8-bit unorm cleanly to 16-bit unorm: r * 257 == (r << 8) | r.
        const u16 r16 = static_cast<u16>((static_cast<u16>(r) << 8) | r);
        dst[0] = static_cast<u8>(r16 & 0xFFu);
        dst[1] = static_cast<u8>((r16 >> 8) & 0xFFu);
        break;
    }
    case kVkFormatR32G32B32A32Sfloat:
        PutU32Le(dst + 0, Sf32ToBits(U8ToSf32Unorm(r)));
        PutU32Le(dst + 4, Sf32ToBits(U8ToSf32Unorm(g)));
        PutU32Le(dst + 8, Sf32ToBits(U8ToSf32Unorm(b)));
        PutU32Le(dst + 12, Sf32ToBits(U8ToSf32Unorm(a)));
        break;
    case kVkFormatR8G8B8Unorm:
        dst[0] = r;
        dst[1] = g;
        dst[2] = b;
        break;
    case kVkFormatB8G8R8Unorm:
        dst[0] = b;
        dst[1] = g;
        dst[2] = r;
        break;
    case kVkFormatR16G16B16A16Sfloat:
    {
        const u32 f32[4] = {
            Sf32ToBits(U8ToSf32Unorm(r)),
            Sf32ToBits(U8ToSf32Unorm(g)),
            Sf32ToBits(U8ToSf32Unorm(b)),
            Sf32ToBits(U8ToSf32Unorm(a)),
        };
        (void)vk_depth::PackRgba16fPixel(f32, dst);
        break;
    }
    default:
        break;
    }
}

u32 UnpackPixelFormatToArgb(u32 format, const u8* src)
{
    if (src == nullptr)
        return 0xFF000000u;
    switch (format)
    {
    case kVkFormatB8G8R8A8Unorm:
        return (static_cast<u32>(src[3]) << 24) | (static_cast<u32>(src[2]) << 16) | (static_cast<u32>(src[1]) << 8) |
               static_cast<u32>(src[0]);
    case kVkFormatR8G8B8A8Unorm:
    case kVkFormatR8G8B8A8Srgb:
        return (static_cast<u32>(src[3]) << 24) | (static_cast<u32>(src[0]) << 16) | (static_cast<u32>(src[1]) << 8) |
               static_cast<u32>(src[2]);
    case kVkFormatR5G6B5UnormPack16:
    {
        const u16 p16 = static_cast<u16>(static_cast<u32>(src[0]) | (static_cast<u32>(src[1]) << 8));
        const u32 r5 = (static_cast<u32>(p16) >> 11) & 0x1Fu;
        const u32 g6 = (static_cast<u32>(p16) >> 5) & 0x3Fu;
        const u32 b5 = static_cast<u32>(p16) & 0x1Fu;
        const u32 r8 = (r5 * 255u + 15u) / 31u;
        const u32 g8 = (g6 * 255u + 31u) / 63u;
        const u32 b8 = (b5 * 255u + 15u) / 31u;
        return 0xFF000000u | (r8 << 16) | (g8 << 8) | b8;
    }
    case kVkFormatR8Unorm:
        return 0xFF000000u | (static_cast<u32>(src[0]) << 16);
    case kVkFormatR8G8Unorm:
        return 0xFF000000u | (static_cast<u32>(src[0]) << 16) | (static_cast<u32>(src[1]) << 8);
    case kVkFormatR16Unorm:
    {
        const u16 r16 = static_cast<u16>(static_cast<u32>(src[0]) | (static_cast<u32>(src[1]) << 8));
        const u32 r8 = (static_cast<u32>(r16) * 255u + 32767u) / 65535u;
        return 0xFF000000u | (r8 << 16);
    }
    case kVkFormatR32G32B32A32Sfloat:
    {
        const u32 r = Sf32ToU8Unorm(LeU32FromBytes(src + 0));
        const u32 g = Sf32ToU8Unorm(LeU32FromBytes(src + 4));
        const u32 b = Sf32ToU8Unorm(LeU32FromBytes(src + 8));
        const u32 a = Sf32ToU8Unorm(LeU32FromBytes(src + 12));
        return (a << 24) | (r << 16) | (g << 8) | b;
    }
    case kVkFormatR8G8B8Unorm:
        return 0xFF000000u | (static_cast<u32>(src[0]) << 16) | (static_cast<u32>(src[1]) << 8) |
               static_cast<u32>(src[2]);
    case kVkFormatB8G8R8Unorm:
        return 0xFF000000u | (static_cast<u32>(src[2]) << 16) | (static_cast<u32>(src[1]) << 8) |
               static_cast<u32>(src[0]);
    case kVkFormatR16G16B16A16Sfloat:
    {
        u32 f32[4]{};
        (void)vk_depth::UnpackRgba16fPixel(src, f32);
        const u32 r = Sf32ToUnormBitsRounded(f32[0], 255u);
        const u32 g = Sf32ToUnormBitsRounded(f32[1], 255u);
        const u32 b = Sf32ToUnormBitsRounded(f32[2], 255u);
        const u32 a = Sf32ToUnormBitsRounded(f32[3], 255u);
        return (a << 24) | (r << 16) | (g << 8) | b;
    }
    default:
        return 0xFF000000u;
    }
}

void PackPixelSf32ToFormat(u32 format, const u32 rgba_sf32[4], u8* dst)
{
    if (dst == nullptr || rgba_sf32 == nullptr)
        return;
    switch (format)
    {
    case kVkFormatB8G8R8A8Unorm:
        dst[0] = Sf32ToU8Unorm(rgba_sf32[2]);
        dst[1] = Sf32ToU8Unorm(rgba_sf32[1]);
        dst[2] = Sf32ToU8Unorm(rgba_sf32[0]);
        dst[3] = Sf32ToU8Unorm(rgba_sf32[3]);
        break;
    case kVkFormatR8G8B8A8Unorm:
        dst[0] = Sf32ToU8Unorm(rgba_sf32[0]);
        dst[1] = Sf32ToU8Unorm(rgba_sf32[1]);
        dst[2] = Sf32ToU8Unorm(rgba_sf32[2]);
        dst[3] = Sf32ToU8Unorm(rgba_sf32[3]);
        break;
    case kVkFormatR8G8B8A8Srgb:
        dst[0] = LinearSf32ToSrgbU8(rgba_sf32[0]);
        dst[1] = LinearSf32ToSrgbU8(rgba_sf32[1]);
        dst[2] = LinearSf32ToSrgbU8(rgba_sf32[2]);
        dst[3] = Sf32ToU8Unorm(rgba_sf32[3]);
        break;
    case kVkFormatR5G6B5UnormPack16:
        PackRgb565Le(Sf32ToUnormBitsRounded(rgba_sf32[0], 31u), Sf32ToUnormBitsRounded(rgba_sf32[1], 63u),
                     Sf32ToUnormBitsRounded(rgba_sf32[2], 31u), dst);
        break;
    case kVkFormatR8Unorm:
        dst[0] = Sf32ToU8Unorm(rgba_sf32[0]);
        break;
    case kVkFormatR8G8Unorm:
        dst[0] = Sf32ToU8Unorm(rgba_sf32[0]);
        dst[1] = Sf32ToU8Unorm(rgba_sf32[1]);
        break;
    case kVkFormatR16Unorm:
    {
        const u16 r = Sf32ToU16Unorm(rgba_sf32[0]);
        dst[0] = static_cast<u8>(r & 0xFFu);
        dst[1] = static_cast<u8>((r >> 8) & 0xFFu);
        break;
    }
    case kVkFormatR32G32B32A32Sfloat:
        PutU32Le(dst + 0, rgba_sf32[0]);
        PutU32Le(dst + 4, rgba_sf32[1]);
        PutU32Le(dst + 8, rgba_sf32[2]);
        PutU32Le(dst + 12, rgba_sf32[3]);
        break;
    case kVkFormatR8G8B8Unorm:
        dst[0] = Sf32ToU8Unorm(rgba_sf32[0]);
        dst[1] = Sf32ToU8Unorm(rgba_sf32[1]);
        dst[2] = Sf32ToU8Unorm(rgba_sf32[2]);
        break;
    case kVkFormatB8G8R8Unorm:
        dst[0] = Sf32ToU8Unorm(rgba_sf32[2]);
        dst[1] = Sf32ToU8Unorm(rgba_sf32[1]);
        dst[2] = Sf32ToU8Unorm(rgba_sf32[0]);
        break;
    case kVkFormatR16G16B16A16Sfloat:
        (void)vk_depth::PackRgba16fPixel(rgba_sf32, dst);
        break;
    default:
        break;
    }
}

void UnpackPixelFormatToSf32(u32 format, const u8* src, u32 out_rgba_sf32[4])
{
    if (out_rgba_sf32 == nullptr)
        return;
    out_rgba_sf32[0] = Sf32ToBits(::duetos::core::Sf32Zero());
    out_rgba_sf32[1] = Sf32ToBits(::duetos::core::Sf32Zero());
    out_rgba_sf32[2] = Sf32ToBits(::duetos::core::Sf32Zero());
    out_rgba_sf32[3] = Sf32ToBits(::duetos::core::Sf32One());
    if (src == nullptr)
        return;
    switch (format)
    {
    case kVkFormatB8G8R8A8Unorm:
        out_rgba_sf32[0] = Sf32ToBits(U8ToSf32Unorm(src[2]));
        out_rgba_sf32[1] = Sf32ToBits(U8ToSf32Unorm(src[1]));
        out_rgba_sf32[2] = Sf32ToBits(U8ToSf32Unorm(src[0]));
        out_rgba_sf32[3] = Sf32ToBits(U8ToSf32Unorm(src[3]));
        break;
    case kVkFormatR8G8B8A8Unorm:
        out_rgba_sf32[0] = Sf32ToBits(U8ToSf32Unorm(src[0]));
        out_rgba_sf32[1] = Sf32ToBits(U8ToSf32Unorm(src[1]));
        out_rgba_sf32[2] = Sf32ToBits(U8ToSf32Unorm(src[2]));
        out_rgba_sf32[3] = Sf32ToBits(U8ToSf32Unorm(src[3]));
        break;
    case kVkFormatR8G8B8A8Srgb:
        out_rgba_sf32[0] = Sf32ToBits(SrgbU8ToLinearSf32(src[0]));
        out_rgba_sf32[1] = Sf32ToBits(SrgbU8ToLinearSf32(src[1]));
        out_rgba_sf32[2] = Sf32ToBits(SrgbU8ToLinearSf32(src[2]));
        out_rgba_sf32[3] = Sf32ToBits(U8ToSf32Unorm(src[3]));
        break;
    case kVkFormatR5G6B5UnormPack16:
    {
        const u16 p16 = static_cast<u16>(static_cast<u32>(src[0]) | (static_cast<u32>(src[1]) << 8));
        const u32 r5 = (static_cast<u32>(p16) >> 11) & 0x1Fu;
        const u32 g6 = (static_cast<u32>(p16) >> 5) & 0x3Fu;
        const u32 b5 = static_cast<u32>(p16) & 0x1Fu;
        out_rgba_sf32[0] =
            Sf32ToBits(::duetos::core::Sf32Div(::duetos::core::Sf32FromU32(r5), ::duetos::core::Sf32FromU32(31u)));
        out_rgba_sf32[1] =
            Sf32ToBits(::duetos::core::Sf32Div(::duetos::core::Sf32FromU32(g6), ::duetos::core::Sf32FromU32(63u)));
        out_rgba_sf32[2] =
            Sf32ToBits(::duetos::core::Sf32Div(::duetos::core::Sf32FromU32(b5), ::duetos::core::Sf32FromU32(31u)));
        break;
    }
    case kVkFormatR8Unorm:
        out_rgba_sf32[0] = Sf32ToBits(U8ToSf32Unorm(src[0]));
        break;
    case kVkFormatR8G8Unorm:
        out_rgba_sf32[0] = Sf32ToBits(U8ToSf32Unorm(src[0]));
        out_rgba_sf32[1] = Sf32ToBits(U8ToSf32Unorm(src[1]));
        break;
    case kVkFormatR16Unorm:
    {
        const u16 r = static_cast<u16>(static_cast<u32>(src[0]) | (static_cast<u32>(src[1]) << 8));
        out_rgba_sf32[0] = Sf32ToBits(U16ToSf32Unorm(r));
        break;
    }
    case kVkFormatR32G32B32A32Sfloat:
        out_rgba_sf32[0] = LeU32FromBytes(src + 0);
        out_rgba_sf32[1] = LeU32FromBytes(src + 4);
        out_rgba_sf32[2] = LeU32FromBytes(src + 8);
        out_rgba_sf32[3] = LeU32FromBytes(src + 12);
        break;
    case kVkFormatR8G8B8Unorm:
        out_rgba_sf32[0] = Sf32ToBits(U8ToSf32Unorm(src[0]));
        out_rgba_sf32[1] = Sf32ToBits(U8ToSf32Unorm(src[1]));
        out_rgba_sf32[2] = Sf32ToBits(U8ToSf32Unorm(src[2]));
        break;
    case kVkFormatB8G8R8Unorm:
        out_rgba_sf32[0] = Sf32ToBits(U8ToSf32Unorm(src[2]));
        out_rgba_sf32[1] = Sf32ToBits(U8ToSf32Unorm(src[1]));
        out_rgba_sf32[2] = Sf32ToBits(U8ToSf32Unorm(src[0]));
        break;
    case kVkFormatR16G16B16A16Sfloat:
        (void)vk_depth::UnpackRgba16fPixel(src, out_rgba_sf32);
        break;
    default:
        break;
    }
}

void FetchTexel(u64 resource_handle, u32 x, u32 y, u32 out[4])
{
    out[0] = Sf32ToBits(::duetos::core::Sf32Zero());
    out[1] = Sf32ToBits(::duetos::core::Sf32Zero());
    out[2] = Sf32ToBits(::duetos::core::Sf32Zero());
    out[3] = Sf32ToBits(::duetos::core::Sf32One());
    ImageRecord rec{};
    if (!ResolveImageRecordSnapshot(resource_handle, &rec) || rec.backing == nullptr || rec.extent.width == 0 ||
        rec.extent.height == 0 || !IsRecognisedImageFormat(rec.format))
        return;
    if (x >= rec.extent.width || y >= rec.extent.height)
        return;
    const u32 bpt = BytesPerTexelForFormat(rec.format);
    const u64 off = (static_cast<u64>(y) * rec.extent.width + x) * bpt;
    const u8* p = static_cast<const u8*>(rec.backing) + off;
    UnpackPixelFormatToSf32(rec.format, p, out);
}

void WriteTexel(u64 resource_handle, u32 x, u32 y, const u32 in[4])
{
    ImageRecord rec{};
    if (!ResolveImageRecordSnapshot(resource_handle, &rec) || rec.backing == nullptr || rec.extent.width == 0 ||
        rec.extent.height == 0 || !IsRecognisedImageFormat(rec.format))
        return;
    if (x >= rec.extent.width || y >= rec.extent.height)
        return;
    const u32 bpt = BytesPerTexelForFormat(rec.format);
    const u64 off = (static_cast<u64>(y) * rec.extent.width + x) * bpt;
    u8* p = static_cast<u8*>(rec.backing) + off;
    PackPixelSf32ToFormat(rec.format, in, p);
}

u32 FetchTexelBgra8(u64 resource_handle, u32 x, u32 y)
{
    ImageRecord rec{};
    if (!ResolveImageRecordSnapshot(resource_handle, &rec) || rec.backing == nullptr || rec.extent.width == 0 ||
        rec.extent.height == 0 || !IsRecognisedImageFormat(rec.format))
        return 0x00000000u;
    if (x >= rec.extent.width || y >= rec.extent.height)
        return 0x00000000u;
    const u32 bpt = BytesPerTexelForFormat(rec.format);
    const u64 off = (static_cast<u64>(y) * rec.extent.width + x) * bpt;
    return UnpackPixelFormatToArgb(rec.format, static_cast<const u8*>(rec.backing) + off);
}

void WriteTexelBgra8(u64 resource_handle, u32 x, u32 y, u32 argb)
{
    ImageRecord rec{};
    if (!ResolveImageRecordSnapshot(resource_handle, &rec) || rec.backing == nullptr || rec.extent.width == 0 ||
        rec.extent.height == 0 || !IsRecognisedImageFormat(rec.format))
        return;
    if (x >= rec.extent.width || y >= rec.extent.height)
        return;
    const u32 bpt = BytesPerTexelForFormat(rec.format);
    const u64 off = (static_cast<u64>(y) * rec.extent.width + x) * bpt;
    PackPixelArgbToFormat(rec.format, argb, static_cast<u8*>(rec.backing) + off);
}

namespace
{
::duetos::core::Sf32 FoldSamplerUv(::duetos::core::Sf32 v, SamplerAddressMode mode)
{
    using ::duetos::core::Sf32;
    using ::duetos::core::Sf32Abs;
    using ::duetos::core::Sf32Clamp;
    using ::duetos::core::Sf32Fract;
    using ::duetos::core::Sf32FromU32;
    using ::duetos::core::Sf32Mul;
    using ::duetos::core::Sf32One;
    using ::duetos::core::Sf32Sub;
    using ::duetos::core::Sf32Zero;
    switch (mode)
    {
    case SamplerAddressMode::Repeat:
        return Sf32Fract(v);
    case SamplerAddressMode::MirroredRepeat:
    {
        // Vulkan mirrored repeat: 1 - |fract(v * 0.5) * 2 - 1| produces a
        // 0 -> 1 -> 0 triangle wave (0 maps to 0, 1 maps to 1, 1.25 maps to 0.75).
        const Sf32 half{0x3F000000u};
        const Sf32 two = Sf32FromU32(2u);
        const Sf32 f = Sf32Fract(Sf32Mul(v, half));
        const Sf32 saw = Sf32Abs(Sf32Sub(Sf32Mul(f, two), Sf32One()));
        return Sf32Sub(Sf32One(), saw);
    }
    case SamplerAddressMode::ClampToBorder:
        return v;
    case SamplerAddressMode::ClampToEdge:
    default:
        return Sf32Clamp(v, Sf32Zero(), Sf32One());
    }
}

u32 WrapSamplerTexel(i32 c, u32 dim, SamplerAddressMode mode, bool* is_border)
{
    switch (mode)
    {
    case SamplerAddressMode::Repeat:
    {
        const i64 d = static_cast<i64>(dim);
        i64 r = static_cast<i64>(c) % d;
        if (r < 0)
            r += d;
        return static_cast<u32>(r);
    }
    case SamplerAddressMode::MirroredRepeat:
    {
        const i64 d = static_cast<i64>(dim);
        const i64 period = d * 2;
        i64 r = static_cast<i64>(c) % period;
        if (r < 0)
            r += period;
        if (r >= d)
            r = (period - 1) - r;
        return static_cast<u32>(r);
    }
    case SamplerAddressMode::ClampToBorder:
        if (c < 0 || static_cast<u32>(c) >= dim)
        {
            *is_border = true;
            return 0u;
        }
        return static_cast<u32>(c);
    case SamplerAddressMode::ClampToEdge:
    default:
        if (c < 0)
            return 0u;
        if (static_cast<u32>(c) >= dim)
            return dim - 1u;
        return static_cast<u32>(c);
    }
}
} // namespace

bool SampleImageSf32(u64 resource_handle, u32 u_bits, u32 v_bits, u32 out_rgba_sf32[4], SamplerAddressMode mode_u,
                     SamplerAddressMode mode_v, u8 filter)
{
    if (out_rgba_sf32 == nullptr)
        return false;
    out_rgba_sf32[0] = Sf32ToBits(::duetos::core::Sf32Zero());
    out_rgba_sf32[1] = Sf32ToBits(::duetos::core::Sf32Zero());
    out_rgba_sf32[2] = Sf32ToBits(::duetos::core::Sf32Zero());
    out_rgba_sf32[3] = Sf32ToBits(::duetos::core::Sf32One());

    ImageRecord rec{};
    if (!ResolveImageRecordSnapshot(resource_handle, &rec))
        return false;
    if (rec.backing == nullptr || rec.extent.width == 0 || rec.extent.height == 0 ||
        !IsRecognisedImageFormat(rec.format))
        return false;

    using ::duetos::core::Sf32;
    using ::duetos::core::Sf32Floor;
    using ::duetos::core::Sf32FromU32;
    using ::duetos::core::Sf32GreaterThan;
    using ::duetos::core::Sf32IsInf;
    using ::duetos::core::Sf32IsNaN;
    using ::duetos::core::Sf32LessThan;
    using ::duetos::core::Sf32Mix;
    using ::duetos::core::Sf32Mul;
    using ::duetos::core::Sf32NegOne;
    using ::duetos::core::Sf32One;
    using ::duetos::core::Sf32Sub;
    using ::duetos::core::Sf32ToI32;
    using ::duetos::core::Sf32Zero;

    Sf32 u_raw{u_bits};
    Sf32 v_raw{v_bits};
    if (Sf32IsNaN(u_raw) || Sf32IsInf(u_raw))
        u_raw = Sf32Zero();
    if (Sf32IsNaN(v_raw) || Sf32IsInf(v_raw))
        v_raw = Sf32Zero();

    const u32 w = rec.extent.width;
    const u32 h = rec.extent.height;
    const u32 bpt = BytesPerTexelForFormat(rec.format);
    const auto* backing = static_cast<const u8*>(rec.backing);

    auto fetch_tap = [&](i32 cx, i32 cy, u32 tap_rgba[4])
    {
        bool border = false;
        const u32 tx = WrapSamplerTexel(cx, w, mode_u, &border);
        const u32 ty = WrapSamplerTexel(cy, h, mode_v, &border);
        if (border)
        {
            tap_rgba[0] = 0u;
            tap_rgba[1] = 0u;
            tap_rgba[2] = 0u;
            tap_rgba[3] = 0u;
            return;
        }
        const u64 off = (static_cast<u64>(ty) * w + tx) * bpt;
        UnpackPixelFormatToSf32(rec.format, backing + off, tap_rgba);
    };

    if (filter == 0u)
    {
        // VK_FILTER_NEAREST: fold UV per axis, then floor(u * w).
        const bool u_out = Sf32LessThan(u_raw, Sf32Zero()) || Sf32GreaterThan(u_raw, Sf32One());
        const bool v_out = Sf32LessThan(v_raw, Sf32Zero()) || Sf32GreaterThan(v_raw, Sf32One());
        if ((mode_u == SamplerAddressMode::ClampToBorder && u_out) ||
            (mode_v == SamplerAddressMode::ClampToBorder && v_out))
        {
            out_rgba_sf32[0] = 0u;
            out_rgba_sf32[1] = 0u;
            out_rgba_sf32[2] = 0u;
            out_rgba_sf32[3] = 0u;
            return true;
        }
        const Sf32 u = FoldSamplerUv(u_raw, mode_u);
        const Sf32 v = FoldSamplerUv(v_raw, mode_v);
        i32 ix = Sf32ToI32(Sf32Floor(Sf32Mul(u, Sf32FromU32(w))));
        i32 iy = Sf32ToI32(Sf32Floor(Sf32Mul(v, Sf32FromU32(h))));
        if (ix < 0)
            ix = 0;
        else if (static_cast<u32>(ix) >= w)
            ix = static_cast<i32>(w - 1u);
        if (iy < 0)
            iy = 0;
        else if (static_cast<u32>(iy) >= h)
            iy = static_cast<i32>(h - 1u);
        const u64 off = (static_cast<u64>(static_cast<u32>(iy)) * w + static_cast<u32>(ix)) * bpt;
        UnpackPixelFormatToSf32(rec.format, backing + off, out_rgba_sf32);
        return true;
    }

    // VK_FILTER_LINEAR: texel-center convention u_tex = u * w - 0.5 with
    // per-axis tap wrap and linear-space Sf32Mix across the 2x2 footprint.
    const Sf32 two = Sf32FromU32(2u);
    if ((mode_u == SamplerAddressMode::ClampToBorder &&
         (Sf32LessThan(u_raw, Sf32NegOne()) || Sf32GreaterThan(u_raw, two))) ||
        (mode_v == SamplerAddressMode::ClampToBorder &&
         (Sf32LessThan(v_raw, Sf32NegOne()) || Sf32GreaterThan(v_raw, two))))
    {
        out_rgba_sf32[0] = 0u;
        out_rgba_sf32[1] = 0u;
        out_rgba_sf32[2] = 0u;
        out_rgba_sf32[3] = 0u;
        return true;
    }

    const Sf32 half{0x3F000000u};
    const Sf32 u = FoldSamplerUv(u_raw, mode_u);
    const Sf32 v = FoldSamplerUv(v_raw, mode_v);
    const Sf32 u_tex = Sf32Sub(Sf32Mul(u, Sf32FromU32(w)), half);
    const Sf32 v_tex = Sf32Sub(Sf32Mul(v, Sf32FromU32(h)), half);
    const Sf32 fu = Sf32Floor(u_tex);
    const Sf32 fv = Sf32Floor(v_tex);
    const Sf32 alpha_u = Sf32Sub(u_tex, fu);
    const Sf32 alpha_v = Sf32Sub(v_tex, fv);
    const i32 i0 = Sf32ToI32(fu);
    const i32 j0 = Sf32ToI32(fv);
    const i32 i1 = i0 + 1;
    const i32 j1 = j0 + 1;

    u32 t00[4]{};
    u32 t10[4]{};
    u32 t01[4]{};
    u32 t11[4]{};
    fetch_tap(i0, j0, t00);
    fetch_tap(i1, j0, t10);
    fetch_tap(i0, j1, t01);
    fetch_tap(i1, j1, t11);

    for (u32 c = 0; c < 4u; ++c)
    {
        const Sf32 top = Sf32Mix(Sf32FromBits(t00[c]), Sf32FromBits(t10[c]), alpha_u);
        const Sf32 bot = Sf32Mix(Sf32FromBits(t01[c]), Sf32FromBits(t11[c]), alpha_u);
        out_rgba_sf32[c] = Sf32ToBits(Sf32Mix(top, bot, alpha_v));
    }
    return true;
}

u32 SampleImageRgba8(u64 resource_handle, u32 u_bits, u32 v_bits, SamplerAddressMode mode_u, SamplerAddressMode mode_v,
                     u8 filter)
{
    u32 rgba[4]{};
    if (!SampleImageSf32(resource_handle, u_bits, v_bits, rgba, mode_u, mode_v, filter))
        return 0xFF000000u;
    const u32 r = Sf32ToUnormBitsRounded(rgba[0], 255u);
    const u32 g = Sf32ToUnormBitsRounded(rgba[1], 255u);
    const u32 b = Sf32ToUnormBitsRounded(rgba[2], 255u);
    const u32 a = Sf32ToUnormBitsRounded(rgba[3], 255u);
    return (a << 24) | (r << 16) | (g << 8) | b;
}

spirv::Program* ShaderProgram(VkShaderModule shader)
{
    if (shader == 0 || !ShaderHandleDecode(shader, nullptr, nullptr))
        return nullptr;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 slot = 0;
    spirv::Program* prog = nullptr;
    if (ShaderSlotLiveForCallerLocked(shader, caller, &slot, /*allow_pending_pinned=*/true))
        prog = g_shader_data[slot].spirv_program;
    sync::SpinLockRelease(g_vk_lock, flags);
    return prog;
}

PipelineShaders PipelineShaderHandles(VkPipeline pipe)
{
    PipelineShaders out{};
    if (pipe == 0 || !PipelineHandleDecode(pipe, nullptr, nullptr))
        return out;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 slot = 0;
    if (PipelineSlotLiveForCallerLocked(pipe, caller, &slot))
    {
        out.vs = g_pipeline_data[slot].vertex_shader;
        out.fs = g_pipeline_data[slot].fragment_shader;
    }
    sync::SpinLockRelease(g_vk_lock, flags);
    return out;
}

namespace
{
// RAII guard holding replay pins + canonical ascending per-shader execution
// locks for 1 (compute) or 2 (VS+FS) shader modules strictly outside `g_vk_lock`.
class ShaderExecLease
{
  public:
    ShaderExecLease() = default;
    ShaderExecLease(const ShaderExecLease&) = delete;
    ShaderExecLease& operator=(const ShaderExecLease&) = delete;

    ~ShaderExecLease() { Release(); }

    void AdoptSingle(u32 slot)
    {
        pin_slots_[0] = slot;
        pin_count_ = 1u;
        lock_slots_[0] = slot;
        locked_[0] = ShaderExecLockSlot(slot);
        lock_count_ = 1u;
    }

    void AdoptPair(u32 vs_slot, u32 fs_slot)
    {
        pin_slots_[0] = vs_slot;
        pin_slots_[1] = fs_slot;
        pin_count_ = 2u;
        if (vs_slot == fs_slot)
        {
            lock_slots_[0] = vs_slot;
            locked_[0] = ShaderExecLockSlot(vs_slot);
            lock_count_ = 1u;
            return;
        }
        const u32 lo = (vs_slot < fs_slot) ? vs_slot : fs_slot;
        const u32 hi = (vs_slot < fs_slot) ? fs_slot : vs_slot;
        lock_slots_[0] = lo;
        lock_slots_[1] = hi;
        locked_[0] = ShaderExecLockSlot(lo);
        locked_[1] = ShaderExecLockSlot(hi);
        lock_count_ = 2u;
    }

    void Release()
    {
        for (u32 i = lock_count_; i > 0u; --i)
        {
            const u32 idx = i - 1u;
            ShaderExecUnlockSlot(lock_slots_[idx], locked_[idx]);
            locked_[idx] = false;
        }
        lock_count_ = 0u;
        for (u32 i = 0u; i < pin_count_; ++i)
            ShaderPinRelease(pin_slots_[i]);
        pin_count_ = 0u;
    }

  private:
    u32 pin_slots_[2] = {kPoolCapacity, kPoolCapacity};
    u32 pin_count_ = 0u;
    u32 lock_slots_[2] = {kPoolCapacity, kPoolCapacity};
    bool locked_[2] = {false, false};
    u32 lock_count_ = 0u;
};
void BindDescriptorSetsToProgram(spirv::Program* prog, const DescriptorSetRecord* sets, const bool* has_set, u64 caller)
{
    for (u32 s = 0; s < spirv::Program::kMaxDescriptorSets; ++s)
    {
        for (u32 b = 0; b < spirv::Program::kMaxBindingsPerSet; ++b)
        {
            if (!has_set[s] || b >= kMaxDescriptorBindings)
            {
                spirv::BindDescriptor(prog, s, b, 0u);
                spirv::BindSampler(prog, s, b, 0u);
                spirv::BindDescriptorBufferRW(prog, s, b, nullptr, 0u);
                continue;
            }
            const DescriptorBinding& db = sets[s].bindings[b];
            const u64 handle = db.handle;
            spirv::BindDescriptor(prog, s, b, handle);
            spirv::BindSampler(prog, s, b, db.sampler_handle);
            BufferRecord brec{};
            if (handle != 0 && HandleInRange(handle, kBufferBase) && SnapshotBufferRecord(handle, caller, &brec) &&
                brec.backing != nullptr)
            {
                const u32 clamped_size = (brec.size > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<u32>(brec.size);
                const bool is_ubo = (db.type == static_cast<u32>(VkDescriptorType::UniformBuffer)) ||
                                    (db.type == static_cast<u32>(VkDescriptorType::UniformBufferDynamic));
                if (is_ubo)
                    spirv::BindDescriptorBuffer(prog, s, b, brec.backing, clamped_size);
                else
                    spirv::BindDescriptorBufferRW(prog, s, b, brec.backing, clamped_size);
            }
            else
            {
                spirv::BindDescriptorBufferRW(prog, s, b, nullptr, 0u);
            }
        }
    }
}

void ClearDescriptorSetsOnProgram(spirv::Program* prog)
{
    for (u32 s = 0; s < spirv::Program::kMaxDescriptorSets; ++s)
    {
        for (u32 b = 0; b < spirv::Program::kMaxBindingsPerSet; ++b)
        {
            spirv::BindDescriptor(prog, s, b, 0u);
            spirv::BindSampler(prog, s, b, 0u);
            spirv::BindDescriptorBufferRW(prog, s, b, nullptr, 0u);
        }
    }
}
} // namespace

bool ShaderRasterizeDraw(const RasterState& st, u32 first_vertex, u32 vertex_count)
{
    if (st.bound_pipeline == 0 || !PipelineHandleDecode(st.bound_pipeline, nullptr, nullptr))
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        ++g_shader_raster_draws_skipped;
        sync::SpinLockRelease(g_vk_lock, flags);
        return false;
    }
    const u64 caller = CurrentOwnerPid();
    PipelineRecord pipe_copy{};
    DescriptorSetRecord dsr_copy[spirv::Program::kMaxDescriptorSets]{};
    bool has_ds[spirv::Program::kMaxDescriptorSets]{};
    u32 vs_slot = kPoolCapacity;
    u32 fs_slot = kPoolCapacity;
    spirv::Program* vs = nullptr;
    spirv::Program* fs = nullptr;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        u32 pslot = 0u;
        if (PipelineSlotLiveForCallerLocked(st.bound_pipeline, caller, &pslot))
        {
            pipe_copy = g_pipeline_data[pslot];
            u32 vs_s = 0u;
            u32 fs_s = 0u;
            if (ShaderSlotLiveForCallerLocked(pipe_copy.vertex_shader, caller, &vs_s, /*allow_pending_pinned=*/true) &&
                ShaderSlotLiveForCallerLocked(pipe_copy.fragment_shader, caller, &fs_s,
                                              /*allow_pending_pinned=*/true) &&
                g_shader_data[vs_s].spirv_program != nullptr && g_shader_data[fs_s].spirv_program != nullptr)
            {
                ++g_shader_data[vs_s].replay_pins;
                ++g_shader_data[fs_s].replay_pins;
                vs_slot = vs_s;
                fs_slot = fs_s;
                vs = g_shader_data[vs_s].spirv_program;
                fs = g_shader_data[fs_s].spirv_program;
            }
        }
        if (vs == nullptr || fs == nullptr)
        {
            ++g_shader_raster_draws_skipped;
            sync::SpinLockRelease(g_vk_lock, flags);
            return false;
        }
        for (u32 s = 0; s < spirv::Program::kMaxDescriptorSets; ++s)
        {
            VkDescriptorSet dsh = st.bound_descriptor_sets[s];
            if (s == 0u && dsh == 0u)
                dsh = st.bound_descriptor_set;
            if (dsh != 0u && HandleInRange(dsh, kDescSetBase))
            {
                const u32 dsslot = SlotOf(dsh, kDescSetBase);
                if (PoolIsLiveForCaller(g_desc_set_pool, dsslot, caller))
                {
                    dsr_copy[s] = g_desc_set_data[dsslot];
                    has_ds[s] = true;
                }
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }

    // Hold per-shader execution locks strictly outside g_vk_lock across the
    // full descriptor-bind -> execute -> descriptor-clear lifecycle.
    ShaderExecLease shader_lease;
    shader_lease.AdoptPair(vs_slot, fs_slot);
    const PipelineRecord* pipe_rec = &pipe_copy;

    BindDescriptorSetsToProgram(vs, dsr_copy, has_ds, caller);
    if (fs != vs)
        BindDescriptorSetsToProgram(fs, dsr_copy, has_ds, caller);
    auto clear_desc_buffers = [&]()
    {
        ClearDescriptorSetsOnProgram(vs);
        if (fs != vs)
            ClearDescriptorSetsOnProgram(fs);
    };
    u32 fb_w = 0, fb_h = 0;
    u8* rt_backing = nullptr;
    u32 rt_format = kVkFormatB8G8R8A8Unorm;
    bool rt_scanout = false;
    if (!ResolveShaderRasterTarget(st, &fb_w, &fb_h, &rt_backing, &rt_format, &rt_scanout))
    {
        clear_desc_buffers();
        return false;
    }
    const u8* vb_base = nullptr;
    u64 vb_size = 0;
    (void)ResolveVertexBuffer(st, &vb_base, &vb_size);

    // v1 vertex stride: 16 bytes per Location, one Location per
    // vertex (caller's vertex buffer carries `position` only).
    const u64 stride = 16;

    // Triangle-list only for v1.
    if (st.topology != 3 || vertex_count < 3)
    {
        clear_desc_buffers();
        return false;
    }
    const u32 tri_count = vertex_count / 3u;

    // Per-vertex varying snapshots: kMaxVaryings entries per
    // vertex, 3 vertices per triangle.
    VaryingSnapshot vary[3 * kMaxVaryings]{};
    u32 vary_n[3] = {0, 0, 0};

    for (u32 t = 0; t < tri_count; ++t)
    {
        // vertex_count is the program's number and a shader need not read a
        // buffer: only the charge for each run ends this loop early.
        u32 pos[3][4]{};
        for (u32 v = 0; v < 3; ++v)
        {
            const bool ran = RunVertexShader(vs, vb_base, vb_size, stride, first_vertex + t * 3u + v, pos[v],
                                             &vary[v * kMaxVaryings], kMaxVaryings, &vary_n[v], pipe_rec, st);
            if (!ReplayWorkCharge(st.work, kReplayShaderRunWork + vs->last_run_work))
            {
                // The replay ends here; the fixed-function path must not take over.
                clear_desc_buffers();
                return true;
            }
            if (!ran)
            {
                clear_desc_buffers();
                return false;
            }
        }
        i32 px[3], py[3];
        bool ok = true;
        for (u32 v = 0; v < 3; ++v)
            ok = ok && ClipToPixel(pos[v], fb_w, fb_h, &px[v], &py[v]);
        if (!ok)
            continue;
        // The three vertices' VS Output sets ought to share the
        // same Location layout (they came from the same VS). Use
        // vertex 0's count as the authority — if vertex 1 or 2
        // produced more, the extras get ignored; fewer is
        // impossible because the VS is deterministic on the same
        // shader.
        const u32 vary_n_use = vary_n[0];

        // Compact per-vertex varyings in place to stride `vary_n_use` so
        // `PaintTriangle` indexes `vary[vert * vary_n_use + var]` without
        // allocating a second stack array.
        if (vary_n_use < kMaxVaryings)
        {
            for (u32 v = 1; v < 3; ++v)
                for (u32 i = 0; i < vary_n_use; ++i)
                    vary[v * vary_n_use + i] = vary[v * kMaxVaryings + i];
        }
        // Compute 1/w per vertex for perspective-correct
        // interpolation. pos[v][3] is gl_Position.w from the VS.
        // If any w is non-positive (orthographic projection o
        // a degenerate output), skip the perspective path —
        // affine interpolation handles those cases without
        // introducing artefacts.
        u32 inv_w_bits[3]{};
        u32 z_bits[3]{};
        bool ortho = false;
        for (u32 v = 0; v < 3; ++v)
        {
            const Sf32 w = Sf32FromBits(pos[v][3]);
            if (::duetos::core::Sf32IsZero(w) || ::duetos::core::Sf32IsNaN(w) || ::duetos::core::Sf32IsInf(w) ||
                ::duetos::core::Sf32IsNegative(w))
            {
                ortho = true;
                break;
            }
            inv_w_bits[v] = Sf32ToBits(::duetos::core::Sf32Div(::duetos::core::Sf32One(), w));
            // Z/W gives the perspective-divided depth in NDC space.
            // The depth-test path maps NDC [-1, 1] -> the software
            // depth surface's [0, 0xFFFF] range.
            z_bits[v] = Sf32ToBits(::duetos::core::Sf32Div(Sf32FromBits(pos[v][2]), w));
        }
        // Pass z only when perspective is valid — orthographic
        // projections can layer Z later via the v0 raster's depth
        // path when needed.
        PaintTriangle(px[0], py[0], px[1], py[1], px[2], py[2], fs, st, fb_w, fb_h, rt_scanout, rt_backing, rt_format,
                      vary, vary_n_use, ortho ? nullptr : inv_w_bits, ortho ? nullptr : z_bits);
    }
    clear_desc_buffers();
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        ++g_shader_raster_draws_painted;
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    return true;
}

bool ShaderDispatchCompute(const RasterState& st, u32 group_count_x, u32 group_count_y, u32 group_count_z)
{
    if (st.bound_pipeline == 0)
        return false;
    if (group_count_x == 0 || group_count_y == 0 || group_count_z == 0)
        return false;
    if (!PipelineHandleDecode(st.bound_pipeline, nullptr, nullptr))
        return false;
    const u64 caller = CurrentOwnerPid();
    u32 cs_slot = kPoolCapacity;
    spirv::Program* cs = nullptr;
    DescriptorSetRecord dsr_copy[spirv::Program::kMaxDescriptorSets]{};
    bool has_ds[spirv::Program::kMaxDescriptorSets]{};
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        u32 pslot = 0u;
        if (PipelineSlotLiveForCallerLocked(st.bound_pipeline, caller, &pslot))
        {
            const VkShaderModule cs_handle = g_pipeline_data[pslot].compute_shader;
            u32 cs_s = 0u;
            if (cs_handle != 0u &&
                ShaderSlotLiveForCallerLocked(cs_handle, caller, &cs_s, /*allow_pending_pinned=*/true) &&
                g_shader_data[cs_s].spirv_program != nullptr)
            {
                ++g_shader_data[cs_s].replay_pins;
                cs_slot = cs_s;
                cs = g_shader_data[cs_s].spirv_program;
            }
        }
        if (cs == nullptr)
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return false;
        }
        for (u32 s = 0; s < spirv::Program::kMaxDescriptorSets; ++s)
        {
            VkDescriptorSet dsh = st.bound_descriptor_sets[s];
            if (s == 0u && dsh == 0u)
                dsh = st.bound_descriptor_set;
            if (dsh != 0u && HandleInRange(dsh, kDescSetBase))
            {
                const u32 dsslot = SlotOf(dsh, kDescSetBase);
                if (PoolIsLiveForCaller(g_desc_set_pool, dsslot, caller))
                {
                    dsr_copy[s] = g_desc_set_data[dsslot];
                    has_ds[s] = true;
                }
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }

    ShaderExecLease shader_lease;
    shader_lease.AdoptSingle(cs_slot);

    if (cs->entry_point_count == 0)
        return false;
    const spirv::EntryPointRecord ep = cs->entry_points[0];

    const u32 ep_local[3] = {ep.local_size_x, ep.local_size_y, ep.local_size_z};
    u32 local_size[3] = {};
    const u64 wg_invocations = spirv::ResolveWorkgroupSize(ep_local, local_size);
    if (wg_invocations == 0u)
        return false;

    // Saturate before the u64 product can wrap: three u32 group counts
    // overflow it, and a wrapped total would mis-size `cap`. gx * gy fits u64;
    // after clamping it to the cap, * gz (< 2^32) * wg (<= 64) stays < 2^55.
    constexpr u64 kMaxInvocationsPerDispatch = 65536;
    u64 total_invocations = static_cast<u64>(group_count_x) * group_count_y;
    if (total_invocations > kMaxInvocationsPerDispatch)
        total_invocations = kMaxInvocationsPerDispatch;
    total_invocations = total_invocations * group_count_z * wg_invocations;
    const u64 cap = (total_invocations < kMaxInvocationsPerDispatch) ? total_invocations : kMaxInvocationsPerDispatch;
    if (cap == 0)
        return false;

    BindDescriptorSetsToProgram(cs, dsr_copy, has_ds, caller);
    auto clear_cs_buffers = [&]() { ClearDescriptorSetsOnProgram(cs); };

    const u32 num_wg[3] = {group_count_x, group_count_y, group_count_z};
    const char* entry_name = (ep.name[0] != '\0') ? ep.name : "main";

    u64 executed = 0;
    for (u32 gz = 0; gz < group_count_z; ++gz)
    {
        for (u32 gy = 0; gy < group_count_y; ++gy)
        {
            for (u32 gx = 0; gx < group_count_x; ++gx)
            {
                if (executed + wg_invocations > cap || ReplayCancelled(st.work))
                {
                    clear_cs_buffers();
                    return executed > 0;
                }
                const u32 wg[3] = {gx, gy, gz};
                const bool ran = spirv::ExecuteComputeWorkgroup(cs, entry_name, num_wg, wg, local_size);
                if (!ReplayWorkCharge(st.work, kReplayShaderRunWork + cs->last_run_work) || !ran)
                {
                    clear_cs_buffers();
                    return executed > 0;
                }
                executed += wg_invocations;
            }
        }
    }
    clear_cs_buffers();
    return executed > 0;
}

bool ShaderRasterizeDrawIndexed(const RasterState& st, u32 first_index, u32 index_count, i32 vertex_offset)
{
    // v1 indexed-draw shader path: fall back to the fixed-function
    // raster. The non-indexed path is what most hello-world
    // shaders trigger; indexed adds vertex-cache management and
    // re-fetch logic that's not worth landing without a real
    // caller. Returning false here is the documented "no-op"
    // signal — the replay walks back through the fixed-function
    // rasterizer.
    (void)st;
    (void)first_index;
    (void)index_count;
    (void)vertex_offset;
    return false;
}

} // namespace duetos::subsystems::graphics::internal
