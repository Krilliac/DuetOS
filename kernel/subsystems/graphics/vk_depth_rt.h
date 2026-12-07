#pragma once

#include "util/types.h"

/*
 * DuetOS — Per-Render-Target Depth Attachment Pool & Multi-Format Image
 * Conversion (freestanding).
 *
 * Addresses the scanout-only depth limitation by managing up to
 * `kMaxDepthTargets` (16) independent 16-bit or 24-bit Z-buffers keyed by
 * `framebuffer_handle`. Targets up to 256x256 can be backed from the pool's
 * fixed inline pixel slab (zero dynamic allocation); targets of arbitrary
 * dimensions can attach a caller-owned `ExternalDepthBuffer`.
 *
 * Also provides canonical integer-only pack/unpack and overflow-checked
 * surface conversion helpers across BGRA8, RGBA8, R8, R8G8, R16, RGB8,
 * BGR8, and RGB565.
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

constexpr bool IsValidDepthFormat(DepthFormat fmt) noexcept
{
    return fmt == DepthFormat::D16Unorm || fmt == DepthFormat::D24Unorm;
}

constexpr u32 MaxDepthValue(DepthFormat fmt) noexcept
{
    return (fmt == DepthFormat::D24Unorm) ? kDepth24Max : kDepth16Max;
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

    static constexpr ExternalDepthBuffer FromU16(u16* ptr, usize count, u32 row_stride_px = 0u) noexcept
    {
        return ExternalDepthBuffer{ptr, nullptr, count, row_stride_px};
    }

    static constexpr ExternalDepthBuffer FromU32(u32* ptr, usize count, u32 row_stride_px = 0u) noexcept
    {
        return ExternalDepthBuffer{nullptr, ptr, count, row_stride_px};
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
    /// (clamped to the target format's maximum depth value).
    bool ClearDepth(u64 framebuffer_handle, u32 clear_z) noexcept;

    /// Compare `z_val` against the stored depth at `(x, y)` for
    /// `framebuffer_handle` using Vulkan `compare_op` (`0..7`). If the test
    /// passes and `depth_write_enable` is true, writes the clamped `z_val`.
    /// Returns true iff the target exists, `(x, y)` is in bounds, `compare_op`
    /// is valid, and the comparison passes.
    bool TestAndWriteDepth(u64 framebuffer_handle, u32 x, u32 y, u32 z_val, u32 compare_op,
                           bool depth_write_enable) noexcept;

    /// Read back the stored depth at `(x, y)` for `framebuffer_handle`.
    bool ReadDepth(u64 framebuffer_handle, u32 x, u32 y, u32* out_z) const noexcept;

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
    BGRA8 = 0,  // 4 Bpp: [B, G, R, A] (0xAARRGGBB on little-endian)
    RGBA8 = 1,  // 4 Bpp: [R, G, B, A]
    R8 = 2,     // 1 Bpp: [R]
    R8G8 = 3,   // 2 Bpp: [R, G]
    R16 = 4,    // 2 Bpp: little-endian u16 unorm R
    RGB8 = 5,   // 3 Bpp: [R, G, B]
    BGR8 = 6,   // 3 Bpp: [B, G, R]
    RGB565 = 7, // 2 Bpp: little-endian u16 ((R5 << 11) | (G6 << 5) | B5)
};

constexpr u32 BytesPerPixel(PixelFormat fmt) noexcept
{
    switch (fmt)
    {
    case PixelFormat::BGRA8:
    case PixelFormat::RGBA8:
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
