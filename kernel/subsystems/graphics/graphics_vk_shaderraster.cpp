#include "subsystems/graphics/graphics_vk_internal.h"
#include "subsystems/graphics/graphics_vk_spirv.h"

#include "drivers/video/framebuffer.h"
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
// executing.
bool RunFragmentShader(spirv::Program* fs, const u32 pixel_xy[2], const VaryingSnapshot* varyings, u32 varying_n,
                       const VaryingDerivs* derivs, u32 color_bits_out[4])
{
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
    if (!spirv::ExecuteEntryPoint(fs, "main"))
        return false;
    if (spirv::ExecuteEntryPointWasKilled())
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

inline void StoreFragmentPixel(bool rt_scanout, u8* rt_backing, u32 rt_format, u32 rt_bpt, u32 fb_w, u32 px, u32 py,
                               const u32 color_bits[4])
{
    if (!rt_scanout && rt_backing != nullptr)
    {
        const u64 off = (static_cast<u64>(py) * fb_w + px) * rt_bpt;
        PackPixelSf32ToFormat(rt_format, color_bits, rt_backing + off);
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
    return (z_int < 0) ? 0u : (z_int > 0xFFFF ? 0xFFFFu : static_cast<u16>(z_int));
}

// Convert a signed i64 edge-function value to Sf32 without truncation for
// large triangle areas.
inline Sf32 EdgeToSf32(i64 v)
{
    if (v >= -2147483647LL && v <= 2147483647LL)
        return ::duetos::core::Sf32FromI32(static_cast<i32>(v));
    const bool neg = (v < 0);
    const u64 mag = neg ? static_cast<u64>(-v) : static_cast<u64>(v);
    // Shift down by 16 bits and multiply by 65536.0f.
    const Sf32 hi = ::duetos::core::Sf32FromU32(static_cast<u32>(mag >> 16));
    const Sf32 scaled = ::duetos::core::Sf32Mul(hi, ::duetos::core::Sf32FromBits(0x47800000u));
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
#else
#define DUET_VK_NOINLINE
#endif

DUET_VK_NOINLINE void PaintTriangleQuad(i32 ax, i32 ay, i32 bx, i32 by, i32 cx, i32 cy, i32 minx, i32 miny, i32 maxx,
                                        i32 maxy, i64 area2, bool ccw, spirv::Program* fs, const RasterState& st,
                                        u32 fb_w, u32 fb_h, bool rt_scanout, u8* rt_backing, u32 rt_format, u32 rt_bpt,
                                        DepthSurface* dsurf, const VaryingSnapshot* varyings_per_vertex, u32 varying_n,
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
    for (i32 qy = q_miny; qy <= maxy; qy += 2)
    {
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
            bool lane_depth_pass[4] = {true, true, true, true};
            bool any_depth_pass = false;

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

                if (covered[l] && depth_test && dsurf != nullptr)
                {
                    const u32 ux = static_cast<u32>(lpx[l]);
                    const u32 uy = static_cast<u32>(lpy[l]);
                    if (ux >= dsurf->w || uy >= dsurf->h)
                    {
                        lane_depth_pass[l] = false;
                    }
                    else
                    {
                        lane_z[l] = EncodeNdcDepthU16(fcz);
                        const u64 zi = static_cast<u64>(uy) * dsurf->w + ux;
                        if (!DepthCompareOp(lane_z[l], dsurf->data[zi], st.depth_compare))
                            lane_depth_pass[l] = false;
                    }
                }
                if (covered[l] && lane_depth_pass[l])
                    any_depth_pass = true;

                const u32 vcap = (varying_n < spirv::kMaxQuadVaryings) ? varying_n : spirv::kMaxQuadVaryings;
                quad_in[l].varying_count = vcap;
                if (persp)
                {
                    const Sf32 invw_pix = BaryLerp(inv_w0, inv_w1, inv_w2, bw0, bw1, bw2);
                    const Sf32 w_pix = ::duetos::core::Sf32IsZero(invw_pix)
                                           ? ::duetos::core::Sf32One()
                                           : ::duetos::core::Sf32Div(::duetos::core::Sf32One(), invw_pix);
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

            if (!any_depth_pass)
                continue;

            spirv::QuadFragmentOutputs quad_out[4]{};
            if (!spirv::ExecuteFragmentQuad(fs, "main", quad_in, quad_out))
                continue;

            for (u32 l = 0; l < 4u; ++l)
            {
                if (!covered[l] || !lane_depth_pass[l] || !quad_out[l].ok || quad_out[l].killed)
                    continue;
                const u32 ux = static_cast<u32>(lpx[l]);
                const u32 uy = static_cast<u32>(lpy[l]);
                if (ux >= fb_w || uy >= fb_h)
                    continue;
                if (depth_test && dsurf != nullptr && st.depth_write && ux < dsurf->w && uy < dsurf->h)
                    dsurf->data[static_cast<u64>(uy) * dsurf->w + ux] = lane_z[l];
                StoreFragmentPixel(rt_scanout, rt_backing, rt_format, rt_bpt, fb_w, ux, uy, quad_out[l].color_bits);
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
    if (::duetos::core::Sf32IsZero(w) || ::duetos::core::Sf32IsNaN(w))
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

    // Precompute the inverse of |area2| as Sf32 plus signed barycentric
    // screen slopes db_dx / db_dy for OpDPdx / OpDPdy evaluation.
    const u64 abs_area = (area2 < 0) ? static_cast<u64>(-area2) : static_cast<u64>(area2);
    const Sf32 inv_area =
        ::duetos::core::Sf32Div(::duetos::core::Sf32One(), ::duetos::core::Sf32FromU32(static_cast<u32>(abs_area)));
    const Sf32 s_inv_area2 = (area2 < 0) ? ::duetos::core::Sf32Neg(inv_area) : inv_area;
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

    // Per-render-target depth-test setup: obeys st.depth_test,
    // st.depth_write, and st.depth_compare on both scanout and
    // off-screen image targets. When depth_test is disabled, no depth
    // surface is allocated (zero allocation overhead).
    const VkImage depth_key = rt_scanout ? kScanoutDepthKey : st.rt_image;
    const DepthSurfaceLease depth_lease = (st.depth_test && z_per_vertex_bits != nullptr)
                                              ? DepthSurfaceAcquireForTarget(depth_key, CurrentOwnerPid(), fb_w, fb_h)
                                              : DepthSurfaceLease{};
    DepthSurface* dsurf = depth_lease.Get();
    const bool depth_test = (dsurf != nullptr && dsurf->data != nullptr);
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
                          rt_backing, rt_format, rt_bpt, dsurf, varyings_per_vertex, varying_n, vdivw, persp, inv_w0,
                          inv_w1, inv_w2, depth_test, z0, z1, z2);
        if (rt_scanout)
        {
            drivers::video::FramebufferAddDamage(static_cast<u32>(minx), static_cast<u32>(miny),
                                                 static_cast<u32>(maxx - minx + 1), static_cast<u32>(maxy - miny + 1));
        }
        return;
    }

    for (i32 py = miny; py <= maxy; ++py)
    {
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

            const u64 aw0 = (w0 < 0) ? static_cast<u64>(-w0) : static_cast<u64>(w0);
            const u64 aw1 = (w1 < 0) ? static_cast<u64>(-w1) : static_cast<u64>(w1);
            const u64 aw2 = (w2 < 0) ? static_cast<u64>(-w2) : static_cast<u64>(w2);
            const Sf32 bw0 = ::duetos::core::Sf32Mul(::duetos::core::Sf32FromU32(static_cast<u32>(aw0)), inv_area);
            const Sf32 bw1 = ::duetos::core::Sf32Mul(::duetos::core::Sf32FromU32(static_cast<u32>(aw1)), inv_area);
            const Sf32 bw2 = ::duetos::core::Sf32Mul(::duetos::core::Sf32FromU32(static_cast<u32>(aw2)), inv_area);

            // Early-Z test before running the fragment shader; depth write
            // is deferred until after the FS completes without OpKill.
            u16 z_new = 0u;
            u64 zi = 0u;
            if (depth_test)
            {
                if (abs_area == 0 || static_cast<u32>(px) >= dsurf->w || static_cast<u32>(py) >= dsurf->h)
                    continue;
                const Sf32 z_pix = BaryLerp(z0, z1, z2, bw0, bw1, bw2);
                z_new = EncodeNdcDepthU16(z_pix);
                zi = static_cast<u64>(py) * dsurf->w + static_cast<u64>(px);
                if (!DepthCompareOp(z_new, dsurf->data[zi], st.depth_compare))
                    continue;
            }

            VaryingDerivs derivs[kMaxVaryings]{};
            if (persp)
            {
                const Sf32 invw_pix = BaryLerp(inv_w0, inv_w1, inv_w2, bw0, bw1, bw2);
                const Sf32 dinvw_dx = BaryLerp(inv_w0, inv_w1, inv_w2, db0_dx, db1_dx, db2_dx);
                const Sf32 dinvw_dy = BaryLerp(inv_w0, inv_w1, inv_w2, db0_dy, db1_dy, db2_dy);
                const Sf32 invw_px = ::duetos::core::Sf32Add(invw_pix, dinvw_dx);
                const Sf32 invw_py = ::duetos::core::Sf32Add(invw_pix, dinvw_dy);
                const Sf32 w_pix = ::duetos::core::Sf32IsZero(invw_pix)
                                       ? ::duetos::core::Sf32One()
                                       : ::duetos::core::Sf32Div(::duetos::core::Sf32One(), invw_pix);
                const Sf32 w_px = ::duetos::core::Sf32IsZero(invw_px)
                                      ? ::duetos::core::Sf32One()
                                      : ::duetos::core::Sf32Div(::duetos::core::Sf32One(), invw_px);
                const Sf32 w_py = ::duetos::core::Sf32IsZero(invw_py)
                                      ? ::duetos::core::Sf32One()
                                      : ::duetos::core::Sf32Div(::duetos::core::Sf32One(), invw_py);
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
            if (!RunFragmentShader(fs, pixel_xy, interp, varying_n, derivs, color_bits))
                continue;
            if (spirv::ExecuteEntryPointWasKilled())
                continue;
            if (depth_test && st.depth_write)
                dsurf->data[zi] = z_new;
            StoreFragmentPixel(rt_scanout, rt_backing, rt_format, rt_bpt, fb_w, static_cast<u32>(px),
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

bool ResolveShaderRasterTarget(const RasterState& st, u32* w, u32* h, u8** backing_out, u32* format_out,
                               bool* scanout_out)
{
    if (st.rt_image != 0)
    {
        ImageRecord img{};
        if (!SnapshotImageRecord(st.rt_image, CurrentOwnerPid(), &img))
            return false;
        if ((img.flags & kImageScanoutBacked) != 0u)
        {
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
    if (st.fb_w > 0 && st.fb_h > 0)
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

u32 BytesPerTexelForFormat(u32 format)
{
    switch (format)
    {
    case kVkFormatB8G8R8A8Unorm:
    case kVkFormatR8G8B8A8Unorm:
        return 4u; // BGRA8 / RGBA8
    case kVkFormatR8Unorm:
        return 1u; // R8
    case kVkFormatR8G8Unorm:
    case kVkFormatR16Unorm:
        return 2u; // R8G8 / R16
    case kVkFormatR32G32B32A32Sfloat:
        return 16u; // R32G32B32A32_SFLOAT
    case kVkFormatR8G8B8Unorm:
    case kVkFormatB8G8R8Unorm:
        return 3u; // RGB8 / BGR8
    default:
        return 4u; // unknown — caller's bounds check still applies
    }
}

namespace
{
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
        dst[0] = r;
        dst[1] = g;
        dst[2] = b;
        dst[3] = a;
        break;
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
        return (static_cast<u32>(src[3]) << 24) | (static_cast<u32>(src[0]) << 16) | (static_cast<u32>(src[1]) << 8) |
               static_cast<u32>(src[2]);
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

u32 SampleImageRgba8(u64 resource_handle, u32 u_bits, u32 v_bits, SamplerAddressMode mode_u, SamplerAddressMode mode_v,
                     u8 filter)
{
    ImageRecord rec{};
    if (!ResolveImageRecordSnapshot(resource_handle, &rec))
        return 0xFF000000u;
    if (rec.backing == nullptr || rec.extent.width == 0 || rec.extent.height == 0 ||
        !IsRecognisedImageFormat(rec.format))
        return 0xFF000000u;
    const u32 bpt = BytesPerTexelForFormat(rec.format);
    using ::duetos::core::Sf32;
    using ::duetos::core::Sf32Clamp;
    using ::duetos::core::Sf32FromU32;
    using ::duetos::core::Sf32Mul;
    using ::duetos::core::Sf32One;
    using ::duetos::core::Sf32Sub;
    using ::duetos::core::Sf32ToI32;
    using ::duetos::core::Sf32Zero;

    // ClampToBorder is checked per-axis: only the axes whose
    // mode is ClampToBorder return the border colour when thei
    // UV component falls outside [0, 1]. A mixed sampler such as
    // (REPEAT_U, BORDER_V) correctly produces tiled-X /
    // border-stamped-Y output instead of border-everywhere. v0's
    // border colour is always transparent black (0x00000000); the
    // spec's per-sampler borderColor variants (opaque black,
    // opaque white, ints, custom) land when VkSamplerCreateInfo
    // grows the field.
    {
        const Sf32 zero = Sf32Zero();
        const Sf32 one = Sf32One();
        const Sf32 uval{u_bits};
        const Sf32 vval{v_bits};
        const bool u_out = ::duetos::core::Sf32LessThan(uval, zero) || ::duetos::core::Sf32GreaterThan(uval, one);
        const bool v_out = ::duetos::core::Sf32LessThan(vval, zero) || ::duetos::core::Sf32GreaterThan(vval, one);
        if ((mode_u == SamplerAddressMode::ClampToBorder && u_out) ||
            (mode_v == SamplerAddressMode::ClampToBorder && v_out))
            return 0x00000000u;
    }

    // Apply each axis's addressing mode independently to fold raw
    // UV into [0, 1]. The two folds operate on different scalars
    // and don't share state — the lambda just routes through the
    // per-axis mode.
    auto fold = [](u32 bits, SamplerAddressMode mode) -> Sf32
    {
        Sf32 v{bits};
        switch (mode)
        {
        case SamplerAddressMode::Repeat:
            // fract(uv) wraps mod 1.0.
            return ::duetos::core::Sf32Fract(v);
        case SamplerAddressMode::MirroredRepeat:
        {
            // |fract(uv * 0.5) - 0.5| * 2 — produces a 0..1..0 sawtooth.
            const Sf32 half = Sf32{0x3F000000u};
            const Sf32 two = ::duetos::core::Sf32FromU32(2u);
            const Sf32 f = ::duetos::core::Sf32Fract(::duetos::core::Sf32Mul(v, half));
            return ::duetos::core::Sf32Mul(::duetos::core::Sf32Abs(::duetos::core::Sf32Sub(f, half)), two);
        }
        case SamplerAddressMode::ClampToBorder:
        case SamplerAddressMode::ClampToEdge:
        default:
            return Sf32Clamp(v, Sf32Zero(), Sf32One());
        }
    };
    // Bilinear filtering: sample the 4 texels around (u*w, v*h),
    // blend by the sub-texel weights. Nearest filter (filter == 0)
    // short-circuits the bilerp and returns the single texel at
    // the rounded coordinate — VK_FILTER_NEAREST semantics.
    const Sf32 u = fold(u_bits, mode_u);
    const Sf32 v = fold(v_bits, mode_v);
    const Sf32 fx = Sf32Mul(u, Sf32FromU32(rec.extent.width - 1));
    const Sf32 fy = Sf32Mul(v, Sf32FromU32(rec.extent.height - 1));
    const i32 ix = Sf32ToI32(fx);
    const i32 iy = Sf32ToI32(fy);

    auto clamp_to_extent = [&](i32 x, u32 max_w) -> u32
    {
        if (x < 0)
            return 0;
        if (static_cast<u32>(x) >= max_w)
            return max_w - 1u;
        return static_cast<u32>(x);
    };

    if (filter == 0u)
    {
        // VK_FILTER_NEAREST: single texel, no blend. Read the
        // already-clamped (ix, iy) coordinate.
        const u32 nx = clamp_to_extent(ix, rec.extent.width);
        const u32 ny = clamp_to_extent(iy, rec.extent.height);
        const u64 noff = (static_cast<u64>(ny) * rec.extent.width + nx) * bpt;
        return UnpackPixelFormatToArgb(rec.format, static_cast<const u8*>(rec.backing) + noff);
    }

    // Sub-pixel offsets (the fractional parts) become the blend weights.
    const Sf32 fxf = Sf32Sub(fx, Sf32FromU32(static_cast<u32>(ix)));
    const Sf32 fyf = Sf32Sub(fy, Sf32FromU32(static_cast<u32>(iy)));

    const u32 x0 = clamp_to_extent(ix, rec.extent.width);
    const u32 y0 = clamp_to_extent(iy, rec.extent.height);
    const u32 x1 = clamp_to_extent(ix + 1, rec.extent.width);
    const u32 y1 = clamp_to_extent(iy + 1, rec.extent.height);

    auto fetch_texel = [&](u32 x, u32 y) -> u32
    {
        const u64 off = (static_cast<u64>(y) * rec.extent.width + x) * bpt;
        return UnpackPixelFormatToArgb(rec.format, static_cast<const u8*>(rec.backing) + off);
    };
    const u32 t00 = fetch_texel(x0, y0);
    const u32 t10 = fetch_texel(x1, y0);
    const u32 t01 = fetch_texel(x0, y1);
    const u32 t11 = fetch_texel(x1, y1);

    // Per-channel bilinear blend in fixed point (channels are
    // already u8 0..255; Sf32 weights mix fine).
    auto lerp_chan = [](u8 a, u8 b, Sf32 t) -> u8
    {
        const Sf32 inv_t = Sf32Sub(Sf32One(), t);
        const Sf32 fa = Sf32Mul(Sf32FromU32(a), inv_t);
        const Sf32 fb = Sf32Mul(Sf32FromU32(b), t);
        const i32 r = Sf32ToI32(::duetos::core::Sf32Add(fa, fb));
        if (r < 0)
            return 0;
        if (r > 255)
            return 255;
        return static_cast<u8>(r);
    };
    auto blend = [&](u32 c00, u32 c10, u32 c01, u32 c11, u32 ch_shift) -> u8
    {
        const u8 a = static_cast<u8>((c00 >> ch_shift) & 0xFFu);
        const u8 b = static_cast<u8>((c10 >> ch_shift) & 0xFFu);
        const u8 c = static_cast<u8>((c01 >> ch_shift) & 0xFFu);
        const u8 d = static_cast<u8>((c11 >> ch_shift) & 0xFFu);
        const u8 top = lerp_chan(a, b, fxf);
        const u8 bot = lerp_chan(c, d, fxf);
        return lerp_chan(top, bot, fyf);
    };
    const u8 R = blend(t00, t10, t01, t11, 16);
    const u8 G = blend(t00, t10, t01, t11, 8);
    const u8 B = blend(t00, t10, t01, t11, 0);
    const u8 A = blend(t00, t10, t01, t11, 24);
    return (static_cast<u32>(A) << 24) | (static_cast<u32>(R) << 16) | (static_cast<u32>(G) << 8) | B;
}

spirv::Program* ShaderProgram(VkShaderModule shader)
{
    if (shader == 0 || !HandleInRange(shader, kShaderBase))
        return nullptr;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(shader, kShaderBase);
    spirv::Program* prog = nullptr;
    if (PoolIsLiveForCaller(g_shader_pool, slot, caller) &&
        (!g_shader_data[slot].pending_destroy || g_shader_data[slot].pipeline_pins > 0))
        prog = g_shader_data[slot].spirv_program;
    sync::SpinLockRelease(g_vk_lock, flags);
    return prog;
}

PipelineShaders PipelineShaderHandles(VkPipeline pipe)
{
    PipelineShaders out{};
    if (pipe == 0 || !HandleInRange(pipe, kPipelineBase))
        return out;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(pipe, kPipelineBase);
    if (PoolIsLiveForCaller(g_pipeline_pool, slot, caller))
    {
        out.vs = g_pipeline_data[slot].vertex_shader;
        out.fs = g_pipeline_data[slot].fragment_shader;
    }
    sync::SpinLockRelease(g_vk_lock, flags);
    return out;
}

bool ShaderRasterizeDraw(const RasterState& st, u32 first_vertex, u32 vertex_count)
{
    if (st.bound_pipeline == 0 || !HandleInRange(st.bound_pipeline, kPipelineBase))
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        ++g_shader_raster_draws_skipped;
        sync::SpinLockRelease(g_vk_lock, flags);
        return false;
    }
    const PipelineShaders ps = PipelineShaderHandles(st.bound_pipeline);
    spirv::Program* vs = ShaderProgram(ps.vs);
    spirv::Program* fs = ShaderProgram(ps.fs);
    if (vs == nullptr || fs == nullptr)
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        ++g_shader_raster_draws_skipped;
        sync::SpinLockRelease(g_vk_lock, flags);
        return false;
    }
    const u64 caller = CurrentOwnerPid();
    PipelineRecord pipe_copy{};
    bool has_pipe = false;
    DescriptorSetRecord dsr_copy{};
    bool has_ds = false;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        const u32 pslot = SlotOf(st.bound_pipeline, kPipelineBase);
        if (PoolIsLiveForCaller(g_pipeline_pool, pslot, caller))
        {
            pipe_copy = g_pipeline_data[pslot];
            has_pipe = true;
        }
        if (st.bound_descriptor_set != 0 && HandleInRange(st.bound_descriptor_set, kDescSetBase))
        {
            const u32 dsslot = SlotOf(st.bound_descriptor_set, kDescSetBase);
            if (PoolIsLiveForCaller(g_desc_set_pool, dsslot, caller))
            {
                dsr_copy = g_desc_set_data[dsslot];
                has_ds = true;
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    const PipelineRecord* pipe_rec = has_pipe ? &pipe_copy : nullptr;

    if (has_ds)
    {
        for (u32 b = 0; b < kMaxDescriptorBindings && b < spirv::Program::kMaxBindingsPerSet; ++b)
        {
            const u64 handle = dsr_copy.bindings[b].handle;
            spirv::BindDescriptor(vs, 0, b, handle);
            spirv::BindDescriptor(fs, 0, b, handle);
            spirv::BindSampler(vs, 0, b, dsr_copy.bindings[b].sampler_handle);
            spirv::BindSampler(fs, 0, b, dsr_copy.bindings[b].sampler_handle);
            BufferRecord brec{};
            if (handle != 0 && HandleInRange(handle, kBufferBase) && SnapshotBufferRecord(handle, caller, &brec) &&
                brec.backing != nullptr)
            {
                spirv::BindDescriptorBufferRW(vs, 0, b, brec.backing, static_cast<u32>(brec.size));
                spirv::BindDescriptorBufferRW(fs, 0, b, brec.backing, static_cast<u32>(brec.size));
            }
            else
            {
                spirv::BindDescriptorBufferRW(vs, 0, b, nullptr, 0u);
                spirv::BindDescriptorBufferRW(fs, 0, b, nullptr, 0u);
            }
        }
    }
    auto clear_desc_buffers = [&]()
    {
        for (u32 b = 0; b < spirv::Program::kMaxBindingsPerSet; ++b)
        {
            spirv::BindDescriptorBufferRW(vs, 0, b, nullptr, 0u);
            spirv::BindDescriptorBufferRW(fs, 0, b, nullptr, 0u);
        }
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
        u32 pos[3][4]{};
        for (u32 v = 0; v < 3; ++v)
        {
            if (!RunVertexShader(vs, vb_base, vb_size, stride, first_vertex + t * 3u + v, pos[v],
                                 &vary[v * kMaxVaryings], kMaxVaryings, &vary_n[v], pipe_rec, st))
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
            if (::duetos::core::Sf32IsZero(w) || ::duetos::core::Sf32IsNaN(w) || ::duetos::core::Sf32IsNegative(w))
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
    if (!HandleInRange(st.bound_pipeline, kPipelineBase))
        return false;
    const u64 caller = CurrentOwnerPid();
    VkShaderModule cs_handle = 0;
    DescriptorSetRecord dsr_copy{};
    bool has_ds = false;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        const u32 pslot = SlotOf(st.bound_pipeline, kPipelineBase);
        if (PoolIsLiveForCaller(g_pipeline_pool, pslot, caller))
            cs_handle = g_pipeline_data[pslot].compute_shader;
        if (st.bound_descriptor_set != 0 && HandleInRange(st.bound_descriptor_set, kDescSetBase))
        {
            const u32 dsslot = SlotOf(st.bound_descriptor_set, kDescSetBase);
            if (PoolIsLiveForCaller(g_desc_set_pool, dsslot, caller))
            {
                dsr_copy = g_desc_set_data[dsslot];
                has_ds = true;
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    if (cs_handle == 0)
        return false;
    spirv::Program* cs = ShaderProgram(cs_handle);
    if (cs == nullptr)
        return false;
    if (cs->entry_point_count == 0)
        return false;
    const spirv::EntryPointRecord ep = cs->entry_points[0];

    const u32 local_x = (ep.local_size_x > 0u) ? ep.local_size_x : 1u;
    const u32 local_y = (ep.local_size_y > 0u) ? ep.local_size_y : 1u;
    const u32 local_z = (ep.local_size_z > 0u) ? ep.local_size_z : 1u;
    const u64 wg_invocations = static_cast<u64>(local_x) * local_y * local_z;
    if (wg_invocations == 0u || wg_invocations > spirv::kMaxWorkgroupInvocations)
        return false;

    const u64 total_invocations = static_cast<u64>(group_count_x) * group_count_y * group_count_z * wg_invocations;
    constexpr u64 kMaxInvocationsPerDispatch = 65536;
    const u64 cap = (total_invocations < kMaxInvocationsPerDispatch) ? total_invocations : kMaxInvocationsPerDispatch;
    if (cap == 0)
        return false;

    if (has_ds)
    {
        for (u32 b = 0; b < kMaxDescriptorBindings && b < spirv::Program::kMaxBindingsPerSet; ++b)
        {
            const u64 handle = dsr_copy.bindings[b].handle;
            spirv::BindDescriptor(cs, 0, b, handle);
            spirv::BindSampler(cs, 0, b, dsr_copy.bindings[b].sampler_handle);
            BufferRecord brec{};
            if (handle != 0 && HandleInRange(handle, kBufferBase) && SnapshotBufferRecord(handle, caller, &brec) &&
                brec.backing != nullptr)
            {
                spirv::BindDescriptorBufferRW(cs, 0, b, brec.backing, static_cast<u32>(brec.size));
            }
            else
            {
                spirv::BindDescriptorBufferRW(cs, 0, b, nullptr, 0u);
            }
        }
    }
    auto clear_cs_buffers = [&]()
    {
        for (u32 b = 0; b < spirv::Program::kMaxBindingsPerSet; ++b)
            spirv::BindDescriptorBufferRW(cs, 0, b, nullptr, 0u);
    };

    const u32 num_wg[3] = {group_count_x, group_count_y, group_count_z};
    const u32 local_size[3] = {local_x, local_y, local_z};
    const char* entry_name = (ep.name[0] != '\0') ? ep.name : "main";

    u64 executed = 0;
    for (u32 gz = 0; gz < group_count_z; ++gz)
    {
        for (u32 gy = 0; gy < group_count_y; ++gy)
        {
            for (u32 gx = 0; gx < group_count_x; ++gx)
            {
                if (executed + wg_invocations > cap)
                {
                    clear_cs_buffers();
                    return executed > 0;
                }
                const u32 wg[3] = {gx, gy, gz};
                if (!spirv::ExecuteComputeWorkgroup(cs, entry_name, num_wg, wg, local_size))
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
