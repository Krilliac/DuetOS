#pragma once

/*
 * DuetOS - vector row kernels (kernel_simd.S).
 *
 * The only kernel code besides fpu_context.S that names vector registers.
 * Call them between KernelSimdBegin and KernelSimdEnd (arch/x86_64/fpu.h)
 * and only up to the level Begin returned; tests/host links the same file.
 *
 * Every function clobbers xmm0-15 (ymm0-15 for *Avx2, which leaves the
 * upper halves clean) and caller-saved GPRs, reads and writes only the
 * pixels it is given, accepts any 4-byte alignment and count == 0 where a
 * count is taken, never touches MXCSR, x87 or MMX, and uses no stack.
 *
 * Pixels are 0x00RRGGBB in memory; a blend writes 0 to the top byte.
 */

#include "util/types.h"

extern "C"
{

    // dst = BlendOver(dst, src_rgb, src_a) for `count` pixels.
    void KernelSimdBlendFillSse2(duetos::u32* dst, duetos::u64 count, duetos::u32 src_rgb, duetos::u32 src_a);
    void KernelSimdBlendFillAvx2(duetos::u32* dst, duetos::u64 count, duetos::u32 src_rgb, duetos::u32 src_a);

    // dst = BlendOver(dst, src & 0xFFFFFF, src >> 24); a pixel with alpha 0
    // keeps its value, top byte included. Returns the pixels with alpha != 0.
    duetos::u64 KernelSimdBlendRgbaSse2(duetos::u32* dst, const duetos::u32* src, duetos::u64 count);
    duetos::u64 KernelSimdBlendRgbaAvx2(duetos::u32* dst, const duetos::u32* src, duetos::u64 count);

    // Forward copy. An overlap is allowed only when dst is below src.
    void KernelSimdCopySse2(duetos::u32* dst, const duetos::u32* src, duetos::u64 count);
    void KernelSimdCopyAvx2(duetos::u32* dst, const duetos::u32* src, duetos::u64 count);

    // Box blur of one line, window 2 * radius + 1, edge pixels repeated.
    // `out` must not overlap `row`; count >= 1, radius 1..16. `recip` and
    // `shift` come from KernelSimdBlurDivisor(radius).
    void KernelSimdBlurRowSse2(duetos::u32* out, const duetos::u32* row, duetos::u64 count, duetos::u64 radius,
                               duetos::u32 recip, duetos::u32 shift);

    // The same blur down 4 (SSE2) or 8 (AVX2) adjacent columns, in place.
    // `recip_shift` is recip | shift << 16. `ring` holds radius + 1 rows of
    // 16 (SSE2) or 32 (AVX2) bytes and must not overlap the columns.
    void KernelSimdBlurColumnsSse2(duetos::u32* top, duetos::u64 stride_bytes, duetos::u64 rows, duetos::u64 radius,
                                   duetos::u32 recip_shift, void* ring);
    void KernelSimdBlurColumnsAvx2(duetos::u32* top, duetos::u64 stride_bytes, duetos::u64 rows, duetos::u64 radius,
                                   duetos::u32 recip_shift, void* ring);

} // extern "C"

namespace duetos::arch
{

inline constexpr duetos::u32 kKernelSimdBlurMaxRadius = 16;

struct KernelSimdBlurDivide
{
    duetos::u32 recip;
    duetos::u32 shift;
};

/// Multiplier and shift for floor(n / d), d = 2 * radius + 1, on 16-bit
/// lanes: (n * recip >> 16) >> shift. With shift = floor(log2 d) and
/// recip = ceil(2^(16 + shift) / d) the error is below n / 2^(16 + shift),
/// which stays under 1 / d for every sum the blur can produce
/// (n <= 255 * d + radius, d <= 33), so the result is exact.
constexpr KernelSimdBlurDivide KernelSimdBlurDivisor(duetos::u32 radius)
{
    const duetos::u32 d = 2u * radius + 1u;
    duetos::u32 shift = 0;
    while ((d >> (shift + 1u)) != 0u)
    {
        ++shift;
    }
    return {((1u << (16u + shift)) + d - 1u) / d, shift};
}

} // namespace duetos::arch
