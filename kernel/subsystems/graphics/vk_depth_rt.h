#pragma once

#include "util/types.h"

/*
 * DuetOS — Per-Render-Target Depth/Stencil Attachment Pool, Color Blending,
 * & Multi-Format Image Conversion (freestanding).
 *
 * Addresses the scanout-only depth limitation by managing up to
 * `kMaxDepthTargets` (16) independent 16-bit or 24-bit Z-buffers with an
 * 8-bit stencil plane keyed by `framebuffer_handle`. Targets up to 256x256
 * can be backed from the pool's fixed inline pixel slab (zero dynamic
 * allocation); targets of arbitrary dimensions can attach a caller-owned
 * `ExternalDepthBuffer`.
 *
 * Also provides canonical integer-only depth/stencil evaluation (all 8
 * VkCompareOp modes and all 8 VkStencilOp modes with compare/write masks and
 * reference), configurable Vulkan color-blend ops/factors, freestanding
 * IEEE-754 binary16 (R16G16B16A16_SFLOAT) encode/decode, and overflow-checked
 * surface conversion helpers across BGRA8, RGBA8, RGBA8_SRGB, R8, R8G8, R16,
 * RGB8, BGR8, RGB565, and RGBA16F.
 *
 * Memory model: zero heap allocation, zero STL, zero floating-point. Large
 * `VkDepthTargetPool` instances belong in static BSS or caller-owned storage
 * (never on a kernel stack frame).
 */

namespace duetos::subsystems::graphics::vk_depth
{

// ---------------------------------------------------------------------------
// Overflow-Checked Unsigned Arithmetic Helpers
// ---------------------------------------------------------------------------

constexpr bool CheckedMulU64(u64 a, u64 b, u64* out) noexcept
{
    if (out == nullptr)
    {
        return false;
    }
    if (a == 0u || b == 0u)
    {
        *out = 0u;
        return true;
    }
    if (a > (0xFFFFFFFFFFFFFFFFULL / b))
    {
        return false;
    }
    *out = a * b;
    return true;
}

constexpr bool CheckedAddU64(u64 a, u64 b, u64* out) noexcept
{
    if (out == nullptr)
    {
        return false;
    }
    if (a > (0xFFFFFFFFFFFFFFFFULL - b))
    {
        return false;
    }
    *out = a + b;
    return true;
}

// ---------------------------------------------------------------------------
// Per-Render-Target Depth Attachment Pool
// ---------------------------------------------------------------------------

inline constexpr u32 kMaxDepthTargets = 16u;
inline constexpr u32 kMaxInlineDepthWidth = 256u;
inline constexpr u32 kMaxInlineDepthHeight = 256u;
inline constexpr u32 kMaxInlineDepthPixels = kMaxInlineDepthWidth * kMaxInlineDepthHeight;
inline constexpr u32 kInlineDepthSlabPixels = 2u * kMaxInlineDepthPixels;

inline constexpr u32 kDepth16Max = 0x0000FFFFu;
inline constexpr u32 kDepth24Max = 0x00FFFFFFu;

/// Maximum single contiguous surface or depth-buffer span (2 GiB - 1).
/// Rejects hostile/impossible strides well before pointer arithmetic can wrap
/// or cross non-canonical / unmapped address ranges.
inline constexpr u64 kMaxSurfaceSpanBytes = 0x7FFFFFFFULL;

enum class DepthFormat : u8
{
    D16Unorm = 0,
    D24Unorm = 1,
    D24S8 = 2,
};

/// Vulkan VkCompareOp values (0..7).
enum class VkCompareOp : u32
{
    Never = 0u,
    Less = 1u,
    Equal = 2u,
    LessOrEqual = 3u,
    Greater = 4u,
    NotEqual = 5u,
    GreaterOrEqual = 6u,
    Always = 7u,
};

/// Vulkan VkStencilOp values (0..7).
enum class VkStencilOp : u32
{
    Keep = 0u,
    Zero = 1u,
    Replace = 2u,
    IncrementAndClamp = 3u,
    DecrementAndClamp = 4u,
    Invert = 5u,
    IncrementAndWrap = 6u,
    DecrementAndWrap = 7u,
};

struct StencilOpState
{
    VkStencilOp fail_op = VkStencilOp::Keep;
    VkStencilOp pass_op = VkStencilOp::Keep;
    VkStencilOp depth_fail_op = VkStencilOp::Keep;
    VkCompareOp compare_op = VkCompareOp::Always;
    u32 compare_mask = 0xFFu;
    u32 write_mask = 0xFFu;
    u32 reference = 0u;
};

/// Vulkan VkBlendOp values (0..4).
enum class VkBlendOp : u32
{
    Add = 0u,
    Subtract = 1u,
    ReverseSubtract = 2u,
    Min = 3u,
    Max = 4u,
};

/// Vulkan VkBlendFactor values (matching spec numbering 0..9).
enum class VkBlendFactor : u32
{
    Zero = 0u,
    One = 1u,
    SrcColor = 2u,
    OneMinusSrcColor = 3u,
    DstColor = 4u,
    OneMinusDstColor = 5u,
    SrcAlpha = 6u,
    OneMinusSrcAlpha = 7u,
    DstAlpha = 8u,
    OneMinusDstAlpha = 9u,
};

struct ColorBlendState
{
    bool enable = false;
    VkBlendFactor src_color_factor = VkBlendFactor::SrcAlpha;
    VkBlendFactor dst_color_factor = VkBlendFactor::OneMinusSrcAlpha;
    VkBlendOp color_blend_op = VkBlendOp::Add;
    VkBlendFactor src_alpha_factor = VkBlendFactor::One;
    VkBlendFactor dst_alpha_factor = VkBlendFactor::Zero;
    VkBlendOp alpha_blend_op = VkBlendOp::Add;
    u8 color_write_mask = 0x0Fu; // bit0=R, bit1=G, bit2=B, bit3=A
};

constexpr bool IsValidDepthFormat(DepthFormat fmt) noexcept
{
    return fmt == DepthFormat::D16Unorm || fmt == DepthFormat::D24Unorm || fmt == DepthFormat::D24S8;
}

constexpr bool IsValidStencilOp(u32 op) noexcept
{
    return op <= 7u;
}

constexpr bool IsValidBlendOp(u32 op) noexcept
{
    return op <= 4u;
}

constexpr bool IsValidBlendFactor(u32 factor) noexcept
{
    return factor <= 9u;
}

constexpr u32 MaxDepthValue(DepthFormat fmt) noexcept
{
    return (fmt == DepthFormat::D24Unorm || fmt == DepthFormat::D24S8) ? kDepth24Max : kDepth16Max;
}

/// Evaluate Vulkan VkCompareOp (`0..7`) comparing `incoming_z` against
/// `stored_z`. Invalid compare_op values (> 7) fail closed (`false`).
constexpr bool EvaluateDepthCompare(u32 incoming_z, u32 stored_z, u32 compare_op) noexcept
{
    switch (compare_op)
    {
    case 0u: // Never
        return false;
    case 1u: // Less
        return incoming_z < stored_z;
    case 2u: // Equal
        return incoming_z == stored_z;
    case 3u: // LessOrEqual
        return incoming_z <= stored_z;
    case 4u: // Greater
        return incoming_z > stored_z;
    case 5u: // NotEqual
        return incoming_z != stored_z;
    case 6u: // GreaterOrEqual
        return incoming_z >= stored_z;
    case 7u: // Always
        return true;
    default:
        return false;
    }
}

/// Evaluate Vulkan stencil compare: `(reference & compare_mask) <op> (stored_s & compare_mask)`.
constexpr bool EvaluateStencilCompare(u8 stored_s, const StencilOpState& st) noexcept
{
    const u32 mask = st.compare_mask & 0xFFu;
    const u32 ref_masked = (st.reference & 0xFFu) & mask;
    const u32 stored_masked = static_cast<u32>(stored_s) & mask;
    return EvaluateDepthCompare(ref_masked, stored_masked, static_cast<u32>(st.compare_op));
}

/// Apply one of the 8 Vulkan VkStencilOp transitions to an 8-bit stencil value.
constexpr u8 ApplyStencilOpValue(u8 stored_s, VkStencilOp op, u8 reference) noexcept
{
    switch (op)
    {
    case VkStencilOp::Keep:
        return stored_s;
    case VkStencilOp::Zero:
        return 0u;
    case VkStencilOp::Replace:
        return reference;
    case VkStencilOp::IncrementAndClamp:
        return (stored_s >= 0xFFu) ? 0xFFu : static_cast<u8>(stored_s + 1u);
    case VkStencilOp::DecrementAndClamp:
        return (stored_s == 0u) ? 0u : static_cast<u8>(stored_s - 1u);
    case VkStencilOp::Invert:
        return static_cast<u8>(~static_cast<u32>(stored_s) & 0xFFu);
    case VkStencilOp::IncrementAndWrap:
        return static_cast<u8>((static_cast<u32>(stored_s) + 1u) & 0xFFu);
    case VkStencilOp::DecrementAndWrap:
        return static_cast<u8>((static_cast<u32>(stored_s) - 1u) & 0xFFu);
    default:
        return stored_s;
    }
}

/// Apply `op` with `reference` and merge into `stored_s` under `write_mask`.
constexpr u8 UpdateStencilByte(u8 stored_s, VkStencilOp op, u32 reference, u32 write_mask) noexcept
{
    const u32 computed = static_cast<u32>(ApplyStencilOpValue(stored_s, op, static_cast<u8>(reference & 0xFFu)));
    const u32 wmask = write_mask & 0xFFu;
    const u32 keep = static_cast<u32>(stored_s) & (~wmask & 0xFFu);
    return static_cast<u8>(keep | (computed & wmask));
}

/// Evaluate a single UNORM8 blend factor in [0..255] for channel `ch` (0=R,1=G,2=B,3=A).
constexpr u32 EvalBlendFactorU8(VkBlendFactor factor, const u32 src[4], const u32 dst[4], u32 ch) noexcept
{
    switch (factor)
    {
    case VkBlendFactor::Zero:
        return 0u;
    case VkBlendFactor::One:
        return 255u;
    case VkBlendFactor::SrcColor:
        return src[ch];
    case VkBlendFactor::OneMinusSrcColor:
        return 255u - src[ch];
    case VkBlendFactor::DstColor:
        return dst[ch];
    case VkBlendFactor::OneMinusDstColor:
        return 255u - dst[ch];
    case VkBlendFactor::SrcAlpha:
        return src[3];
    case VkBlendFactor::OneMinusSrcAlpha:
        return 255u - src[3];
    case VkBlendFactor::DstAlpha:
        return dst[3];
    case VkBlendFactor::OneMinusDstAlpha:
        return 255u - dst[3];
    default:
        return 0u;
    }
}

/// Combine one UNORM8 channel under a Vulkan VkBlendOp (integer fixed-point, zero float).
constexpr u32 EvalBlendOpU8(VkBlendOp op, u32 s_ch, u32 sf, u32 d_ch, u32 df) noexcept
{
    switch (op)
    {
    case VkBlendOp::Add:
    {
        const u32 acc = (s_ch * sf + d_ch * df + 127u) / 255u;
        return (acc > 255u) ? 255u : acc;
    }
    case VkBlendOp::Subtract:
    {
        const i32 diff = static_cast<i32>(s_ch * sf) - static_cast<i32>(d_ch * df);
        if (diff <= 0)
            return 0u;
        const u32 v = static_cast<u32>(diff + 127) / 255u;
        return (v > 255u) ? 255u : v;
    }
    case VkBlendOp::ReverseSubtract:
    {
        const i32 diff = static_cast<i32>(d_ch * df) - static_cast<i32>(s_ch * sf);
        if (diff <= 0)
            return 0u;
        const u32 v = static_cast<u32>(diff + 127) / 255u;
        return (v > 255u) ? 255u : v;
    }
    case VkBlendOp::Min:
        return (s_ch < d_ch) ? s_ch : d_ch;
    case VkBlendOp::Max:
        return (s_ch > d_ch) ? s_ch : d_ch;
    default:
        return s_ch;
    }
}

/// Blend `src_argb` over `dst_argb` (0xAARRGGBB) using pure integer Vulkan blend state.
constexpr u32 BlendArgbPixel(u32 src_argb, u32 dst_argb, const ColorBlendState& blend) noexcept
{
    const u32 src[4] = {
        (src_argb >> 16u) & 0xFFu,
        (src_argb >> 8u) & 0xFFu,
        src_argb & 0xFFu,
        (src_argb >> 24u) & 0xFFu,
    };
    const u32 dst[4] = {
        (dst_argb >> 16u) & 0xFFu,
        (dst_argb >> 8u) & 0xFFu,
        dst_argb & 0xFFu,
        (dst_argb >> 24u) & 0xFFu,
    };

    u32 out[4] = {src[0], src[1], src[2], src[3]};
    if (blend.enable)
    {
        for (u32 c = 0u; c < 3u; ++c)
        {
            const u32 sf = EvalBlendFactorU8(blend.src_color_factor, src, dst, c);
            const u32 df = EvalBlendFactorU8(blend.dst_color_factor, src, dst, c);
            out[c] = EvalBlendOpU8(blend.color_blend_op, src[c], sf, dst[c], df);
        }
        const u32 sfa = EvalBlendFactorU8(blend.src_alpha_factor, src, dst, 3u);
        const u32 dfa = EvalBlendFactorU8(blend.dst_alpha_factor, src, dst, 3u);
        out[3] = EvalBlendOpU8(blend.alpha_blend_op, src[3], sfa, dst[3], dfa);
    }

    const u32 r = ((blend.color_write_mask & 0x01u) != 0u) ? out[0] : dst[0];
    const u32 g = ((blend.color_write_mask & 0x02u) != 0u) ? out[1] : dst[1];
    const u32 b = ((blend.color_write_mask & 0x04u) != 0u) ? out[2] : dst[2];
    const u32 a = ((blend.color_write_mask & 0x08u) != 0u) ? out[3] : dst[3];
    return (a << 24u) | (r << 16u) | (g << 8u) | b;
}

// ---------------------------------------------------------------------------
// Freestanding IEEE-754 Half-Float (binary16) <-> binary32 Bit Conversion
// ---------------------------------------------------------------------------

/// Decode an IEEE-754 binary16 half-float into an IEEE-754 binary32 bit pattern.
/// Pure integer bit manipulation (handles +/-0, subnormals, normals, +/-Inf, NaN).
constexpr u32 Float16ToFloat32Bits(u16 h) noexcept
{
    const u32 sign = (static_cast<u32>(h) & 0x8000u) << 16u;
    const u32 exp = (static_cast<u32>(h) >> 10u) & 0x1Fu;
    const u32 frac = static_cast<u32>(h) & 0x03FFu;

    if (exp == 0u)
    {
        if (frac == 0u)
        {
            return sign;
        }
        u32 m = frac;
        u32 e = 113u; // 127 - 14
        while ((m & 0x0400u) == 0u)
        {
            m <<= 1u;
            --e;
        }
        m &= 0x03FFu;
        return sign | (e << 23u) | (m << 13u);
    }
    if (exp == 0x1Fu)
    {
        if (frac == 0u)
        {
            return sign | 0x7F800000u;
        }
        return sign | 0x7FC00000u | (frac << 13u);
    }
    const u32 exp32 = exp + 112u; // exp - 15 + 127
    return sign | (exp32 << 23u) | (frac << 13u);
}

/// Encode an IEEE-754 binary32 bit pattern into binary16 half-float using
/// round-to-nearest-even (handles +/-0, subnormals, normals, overflow->Inf, NaN).
constexpr u16 Float32BitsToFloat16(u32 fbits) noexcept
{
    const u16 sign = static_cast<u16>((fbits >> 16u) & 0x8000u);
    const u32 exp = (fbits >> 23u) & 0xFFu;
    const u32 frac = fbits & 0x007FFFFFu;

    if (exp == 0xFFu)
    {
        if (frac == 0u)
        {
            return static_cast<u16>(sign | 0x7C00u);
        }
        const u16 payload = static_cast<u16>(frac >> 13u);
        return static_cast<u16>(sign | 0x7E00u | payload);
    }

    const i32 h_exp = static_cast<i32>(exp) - 112;
    if (h_exp >= 31)
    {
        return static_cast<u16>(sign | 0x7C00u);
    }
    if (h_exp <= 0)
    {
        if (h_exp < -10)
        {
            return sign;
        }
        const u32 sig = 0x00800000u | frac;
        const u32 shift = static_cast<u32>(14 - h_exp);
        const u32 half_lsb = 1u << (shift - 1u);
        const u32 mask = (1u << shift) - 1u;
        const u32 rem = sig & mask;
        u32 mant = sig >> shift;
        if (rem > half_lsb || (rem == half_lsb && (mant & 1u) != 0u))
        {
            ++mant;
        }
        return static_cast<u16>(sign | static_cast<u16>(mant));
    }

    u32 mant = frac >> 13u;
    const u32 rem = frac & 0x1FFFu;
    u32 out_exp = static_cast<u32>(h_exp);
    if (rem > 0x1000u || (rem == 0x1000u && (mant & 1u) != 0u))
    {
        ++mant;
        if (mant == 0x0400u)
        {
            mant = 0u;
            ++out_exp;
            if (out_exp >= 31u)
            {
                return static_cast<u16>(sign | 0x7C00u);
            }
        }
    }
    return static_cast<u16>(sign | static_cast<u16>(out_exp << 10u) | static_cast<u16>(mant));
}

/// Convert UNORM8 [0..255] into IEEE-754 binary16 [0.0..1.0] without float runtime.
constexpr u16 U8UnormToFloat16(u8 v) noexcept
{
    if (v == 0u)
    {
        return 0x0000u;
    }
    if (v == 255u)
    {
        return 0x3C00u;
    }
    // Fixed-point ratio q = round((v / 255.0) * 2^31), guaranteed in [2^23, 2^31).
    u32 q = static_cast<u32>(((static_cast<u64>(v) << 31u) + 127u) / 255u);
    u32 exp = 126u; // 2^-1
    while ((q & 0x40000000u) == 0u)
    {
        q <<= 1u;
        --exp;
    }
    const u32 mant = ((q + 0x40u) >> 7u) & 0x007FFFFFu;
    const u32 f32_bits = (exp << 23u) | mant;
    return Float32BitsToFloat16(f32_bits);
}

/// Convert IEEE-754 binary16 into clamped UNORM8 [0..255] without float runtime.
constexpr u8 Float16ToU8Unorm(u16 h) noexcept
{
    const u32 f32 = Float16ToFloat32Bits(h);
    if ((f32 & 0x80000000u) != 0u)
    {
        return 0u; // negative or -0
    }
    const u32 exp = (f32 >> 23u) & 0xFFu;
    const u32 frac = f32 & 0x007FFFFFu;
    if (exp == 0xFFu)
    {
        return (frac == 0u) ? 255u : 0u; // +Inf -> 255, NaN -> 0
    }
    if (exp == 0u)
    {
        return 0u;
    }
    if (exp >= 127u)
    {
        return 255u; // >= 1.0
    }
    const u32 shift = 150u - exp; // in [24..149]
    if (shift >= 64u)
    {
        return 0u;
    }
    const u64 sig = static_cast<u64>(0x00800000u | frac);
    const u64 prod = sig * 255u;
    const u64 rounded = (prod + (1ULL << (shift - 1u))) >> shift;
    return (rounded > 255u) ? 255u : static_cast<u8>(rounded);
}

/// Pack four IEEE-754 binary32 bit patterns (R, G, B, A) into 8-byte R16G16B16A16_SFLOAT.
inline bool PackRgba16fPixel(const u32 rgba_f32_bits[4], u8* dst) noexcept
{
    if (rgba_f32_bits == nullptr || dst == nullptr)
    {
        return false;
    }
    for (u32 c = 0u; c < 4u; ++c)
    {
        const u16 h = Float32BitsToFloat16(rgba_f32_bits[c]);
        dst[c * 2u + 0u] = static_cast<u8>(h & 0xFFu);
        dst[c * 2u + 1u] = static_cast<u8>((h >> 8u) & 0xFFu);
    }
    return true;
}

/// Unpack an 8-byte R16G16B16A16_SFLOAT pixel into four IEEE-754 binary32 bit patterns.
inline bool UnpackRgba16fPixel(const u8* src, u32 out_rgba_f32_bits[4]) noexcept
{
    if (src == nullptr || out_rgba_f32_bits == nullptr)
    {
        return false;
    }
    for (u32 c = 0u; c < 4u; ++c)
    {
        const u16 h = static_cast<u16>(static_cast<u32>(src[c * 2u + 0u]) | (static_cast<u32>(src[c * 2u + 1u]) << 8u));
        out_rgba_f32_bits[c] = Float16ToFloat32Bits(h);
    }
    return true;
}

/// Caller-owned depth backing slice for targets of arbitrary dimensions.
/// Exactly one of `data_16` or `data_32` must be non-null. `D24Unorm`
/// requires `data_32`; `D16Unorm` accepts either `data_16` or `data_32`.
/// `stride_px == 0` means tightly packed (`stride_px == width`).
struct ExternalDepthBuffer
{
    u16* data_16 = nullptr;
    u32* data_32 = nullptr;
    usize element_count = 0u;
    u32 stride_px = 0u;
    u8* stencil_data = nullptr;
    usize stencil_count = 0u;
    u32 stencil_stride_px = 0u;

    static constexpr ExternalDepthBuffer FromU16(u16* ptr, usize count, u32 row_stride_px = 0u) noexcept
    {
        return ExternalDepthBuffer{ptr, nullptr, count, row_stride_px, nullptr, 0u, 0u};
    }

    static constexpr ExternalDepthBuffer FromU32(u32* ptr, usize count, u32 row_stride_px = 0u) noexcept
    {
        return ExternalDepthBuffer{nullptr, ptr, count, row_stride_px, nullptr, 0u, 0u};
    }

    static constexpr ExternalDepthBuffer FromD24S8(u32* ptr, usize count, u32 row_stride_px = 0u) noexcept
    {
        return ExternalDepthBuffer{nullptr, ptr, count, row_stride_px, nullptr, 0u, 0u};
    }

    constexpr ExternalDepthBuffer WithStencil(u8* s_ptr, usize s_count, u32 s_stride_px = 0u) const noexcept
    {
        return ExternalDepthBuffer{data_16, data_32, element_count, stride_px, s_ptr, s_count, s_stride_px};
    }
};

struct DepthTargetDesc
{
    u64 framebuffer_handle = 0u;
    u32 width = 0u;
    u32 height = 0u;
    u32 stride_px = 0u;
    DepthFormat format = DepthFormat::D16Unorm;
    bool external_backed = false;
};

struct DepthTargetSlot
{
    u64 framebuffer_handle = 0u;
    u32 width = 0u;
    u32 height = 0u;
    u32 stride_px = 0u;
    DepthFormat format = DepthFormat::D16Unorm;
    bool active = false;
    bool external_backed = false;
    u32 inline_offset = 0u;
    u32 inline_count = 0u;
    ExternalDepthBuffer external = {};
};

struct VkDepthTargetPool
{
    DepthTargetSlot slots[kMaxDepthTargets];
    u32 inline_storage[kInlineDepthSlabPixels];

    void Reset() noexcept;

    /// Bind (or rebind) an independent depth buffer for `framebuffer_handle`.
    /// When `external == nullptr`, allocates from the inline slab (width and
    /// height must be in `1..256`). When `external != nullptr`, binds the
    /// caller-backed slice for arbitrary dimensions after overflow-checked
    /// bounds validation. Clears the bound target to the far plane (`0xFFFF`
    /// for D16, `0xFFFFFF` for D24).
    bool BindTargetDepth(u64 framebuffer_handle, u32 width, u32 height, DepthFormat format = DepthFormat::D16Unorm,
                         const ExternalDepthBuffer* external = nullptr) noexcept;

    /// Release the depth attachment associated with `framebuffer_handle`.
    bool ReleaseTargetDepth(u64 framebuffer_handle) noexcept;

    /// Fill the entire depth buffer of `framebuffer_handle` with `clear_z`
    /// (clamped to the target format's maximum depth value). Preserves the
    /// stencil plane for inline and D24S8 targets.
    bool ClearDepth(u64 framebuffer_handle, u32 clear_z) noexcept;

    /// Fill the entire 8-bit stencil plane of `framebuffer_handle` with `clear_s`.
    bool ClearStencil(u64 framebuffer_handle, u8 clear_s) noexcept;

    /// Fill both depth (`clear_z`) and stencil (`clear_s`) of `framebuffer_handle`.
    bool ClearDepthStencil(u64 framebuffer_handle, u32 clear_z, u8 clear_s) noexcept;

    /// Compare `z_val` against the stored depth at `(x, y)` for
    /// `framebuffer_handle` using Vulkan `compare_op` (`0..7`). If the test
    /// passes and `depth_write_enable` is true, writes the clamped `z_val`.
    /// Returns true iff the target exists, `(x, y)` is in bounds, `compare_op`
    /// is valid, and the comparison passes.
    bool TestAndWriteDepth(u64 framebuffer_handle, u32 x, u32 y, u32 z_val, u32 compare_op,
                           bool depth_write_enable) noexcept;

    /// Combined Vulkan stencil + depth test and write at `(x, y)` for
    /// `framebuffer_handle`. Evaluates stencil test first (updating stencil
    /// via `fail_op` on failure), then depth test (updating stencil via
    /// `depth_fail_op` on depth failure, or writing depth + `pass_op` on pass).
    /// Returns true iff both enabled tests pass.
    bool TestAndWriteDepthStencil(u64 framebuffer_handle, u32 x, u32 y, u32 z_val, bool depth_test_enable,
                                  u32 depth_compare_op, bool depth_write_enable, bool stencil_test_enable,
                                  const StencilOpState& stencil_state) noexcept;

    /// Read back the stored depth at `(x, y)` for `framebuffer_handle`.
    bool ReadDepth(u64 framebuffer_handle, u32 x, u32 y, u32* out_z) const noexcept;

    /// Read back the stored 8-bit stencil value at `(x, y)` for `framebuffer_handle`.
    bool ReadStencil(u64 framebuffer_handle, u32 x, u32 y, u8* out_s) const noexcept;

    /// Query metadata for an active `framebuffer_handle`.
    bool QueryTarget(u64 framebuffer_handle, DepthTargetDesc* out_desc) const noexcept;

    /// Number of currently active depth targets in the pool.
    u32 ActiveTargetCount() const noexcept;
};

// ---------------------------------------------------------------------------
// Multi-Format Image Pack / Unpack / Conversion
// ---------------------------------------------------------------------------

enum class PixelFormat : u8
{
    BGRA8 = 0,      // 4 Bpp: [B, G, R, A] (0xAARRGGBB on little-endian)
    RGBA8 = 1,      // 4 Bpp: [R, G, B, A]
    R8 = 2,         // 1 Bpp: [R]
    R8G8 = 3,       // 2 Bpp: [R, G]
    R16 = 4,        // 2 Bpp: little-endian u16 unorm R
    RGB8 = 5,       // 3 Bpp: [R, G, B]
    BGR8 = 6,       // 3 Bpp: [B, G, R]
    RGB565 = 7,     // 2 Bpp: little-endian u16 ((R5 << 11) | (G6 << 5) | B5)
    RGBA8_SRGB = 8, // 4 Bpp: [R, G, B, A] sRGB color + linear alpha
    RGBA16F = 9,    // 8 Bpp: 4 x little-endian IEEE-754 binary16 (R, G, B, A)
};

constexpr u32 BytesPerPixel(PixelFormat fmt) noexcept
{
    switch (fmt)
    {
    case PixelFormat::BGRA8:
    case PixelFormat::RGBA8:
    case PixelFormat::RGBA8_SRGB:
        return 4u;
    case PixelFormat::R8:
        return 1u;
    case PixelFormat::R8G8:
    case PixelFormat::R16:
    case PixelFormat::RGB565:
        return 2u;
    case PixelFormat::RGB8:
    case PixelFormat::BGR8:
        return 3u;
    case PixelFormat::RGBA16F:
        return 8u;
    default:
        return 0u;
    }
}

constexpr bool IsValidPixelFormat(PixelFormat fmt) noexcept
{
    return BytesPerPixel(fmt) != 0u;
}

/// Pack a canonical 0xAARRGGBB pixel into `dst` using `fmt`.
/// Returns false if `dst == nullptr` or `fmt` is invalid.
bool PackArgbPixel(PixelFormat fmt, u32 argb, u8* dst) noexcept;

/// Unpack a pixel from `src` in `fmt` to canonical 0xAARRGGBB.
/// Missing alpha defaults to 0xFF; missing green/blue default to 0x00.
/// Returns 0xFF000000 if `src == nullptr` or `fmt` is invalid.
u32 UnpackPixelToArgb(PixelFormat fmt, const u8* src) noexcept;

/// Convert a 2D image surface between any two `PixelFormat` values with
/// overflow-checked stride and address-span arithmetic. Rejects null buffers,
/// zero dimensions, invalid formats, undersized strides, stride arithmetic
/// overflow, and overlapping non-identical source/destination ranges.
bool ConvertImageSurface(PixelFormat src_fmt, const u8* src, PixelFormat dst_fmt, u8* dst, u32 width, u32 height,
                         usize src_stride, usize dst_stride) noexcept;

/// Bounds-checked variant of `ConvertImageSurface` that additionally verifies
/// the computed byte spans fit within `src_size` and `dst_size`.
bool ConvertImageSurfaceChecked(PixelFormat src_fmt, const u8* src, usize src_size, PixelFormat dst_fmt, u8* dst,
                                usize dst_size, u32 width, u32 height, usize src_stride, usize dst_stride) noexcept;

} // namespace duetos::subsystems::graphics::vk_depth
