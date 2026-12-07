// tests/host/test_d2d_vk_depth_wave21.cpp
//
// Wave 21 Track 8 host regression test suite covering:
//   - kernel/subsystems/graphics/vk_depth_rt.h
//   - kernel/subsystems/graphics/vk_depth_rt.cpp
//   - kernel/subsystems/graphics/d2d_bridge.h
//   - kernel/subsystems/graphics/d2d_bridge.cpp
//   - kernel/subsystems/graphics/d2d_dwrite.cpp
//
// Tests per-RT independent depth isolation (inline D16/D24 up to 256x256 +
// arbitrary-dimension ExternalDepthBuffer), all 8 Vulkan VkCompareOp modes,
// depth_write_enable=false preservation, BGRA8 <-> RGBA8 <-> RGB565 <-> R8
// (and R8G8/R16/RGB8/BGR8) pixel & surface conversion + overflow/bounds
// rejection, D2D command-list execution + unbalanced-clip / out-of-session /
// degenerate-rect rejection + format blit, and `D2dVkDepthSelfTest()` PASS in
// `g_crypto_serial`.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "subsystems/graphics/d2d_bridge.h"
#include "subsystems/graphics/vk_depth_rt.h"

#include <memory>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::subsystems::graphics::d2d;
using namespace duetos::subsystems::graphics::vk_depth;

constexpr u32 kGuardSentinel = 0xDEADBEEFu;
constexpr u8 kByteGuard = 0xA5u;

struct GuardedSurface
{
    u32 width = 0u;
    u32 height = 0u;
    u32 stride = 0u;
    std::vector<u32> backing;

    void Init(u32 w, u32 h, u32 pad_cols = 8u)
    {
        width = w;
        height = h;
        stride = w + pad_cols;
        backing.assign(static_cast<usize>(stride) * static_cast<usize>(h + 2u), kGuardSentinel);
    }

    D2dSurfaceView View() { return D2dSurfaceView{backing.data() + stride, width, height, stride}; }

    u32 At(u32 x, u32 y) const
    {
        return backing[static_cast<usize>(y + 1u) * static_cast<usize>(stride) + static_cast<usize>(x)];
    }

    u32 CountNotEqual(u32 bg) const
    {
        u32 n = 0u;
        for (u32 y = 0u; y < height; ++y)
        {
            for (u32 x = 0u; x < width; ++x)
            {
                if (At(x, y) != bg)
                {
                    ++n;
                }
            }
        }
        return n;
    }

    bool GuardsIntact() const
    {
        for (u32 i = 0u; i < stride; ++i)
        {
            if (backing[i] != kGuardSentinel)
            {
                return false;
            }
            const usize bot_idx = static_cast<usize>(height + 1u) * static_cast<usize>(stride) + i;
            if (backing[bot_idx] != kGuardSentinel)
            {
                return false;
            }
        }
        for (u32 y = 0u; y < height; ++y)
        {
            for (u32 x = width; x < stride; ++x)
            {
                const usize idx = static_cast<usize>(y + 1u) * static_cast<usize>(stride) + x;
                if (backing[idx] != kGuardSentinel)
                {
                    return false;
                }
            }
        }
        return true;
    }
};

u32 AbsDiffU32(u32 a, u32 b)
{
    return (a >= b) ? (a - b) : (b - a);
}

// ===========================================================================
// 1. Per-RT Independent Depth Isolation, External Buffers & Pool Limits
// ===========================================================================
void TestPerRtDepthIsolationAndExternalBuffers()
{
    auto pool = std::make_unique<VkDepthTargetPool>();
    pool->Reset();
    EXPECT_EQ(pool->ActiveTargetCount(), 0u);

    constexpr u64 kFb1 = 0xB0001ULL;
    constexpr u64 kFb2 = 0xB0002ULL;
    constexpr u64 kFb3 = 0xB0003ULL;
    constexpr u64 kFb4 = 0xB0004ULL;

    // Bind two inline targets: 256x256 D16 and 64x64 D24.
    EXPECT_TRUE(pool->BindTargetDepth(kFb1, 256u, 256u, DepthFormat::D16Unorm));
    EXPECT_TRUE(pool->BindTargetDepth(kFb2, 64u, 64u, DepthFormat::D24Unorm));
    EXPECT_EQ(pool->ActiveTargetCount(), 2u);

    // Bind arbitrary-dimension external buffers (> 256) with padded strides and guard values.
    constexpr u32 kExtW1 = 300u;
    constexpr u32 kExtH1 = 40u;
    constexpr u32 kExtStride1 = 308u;
    std::vector<u16> ext16_buf(static_cast<usize>(kExtStride1) * static_cast<usize>(kExtH1 + 2u), 0xBEEFu);
    const ExternalDepthBuffer ext16 = ExternalDepthBuffer::FromU16(
        ext16_buf.data() + kExtStride1, static_cast<usize>(kExtStride1) * static_cast<usize>(kExtH1), kExtStride1);
    EXPECT_TRUE(pool->BindTargetDepth(kFb3, kExtW1, kExtH1, DepthFormat::D16Unorm, &ext16));

    constexpr u32 kExtW2 = 320u;
    constexpr u32 kExtH2 = 200u;
    constexpr u32 kExtStride2 = 324u;
    std::vector<u32> ext32_buf(static_cast<usize>(kExtStride2) * static_cast<usize>(kExtH2 + 2u), kGuardSentinel);
    const ExternalDepthBuffer ext32 = ExternalDepthBuffer::FromU32(
        ext32_buf.data() + kExtStride2, static_cast<usize>(kExtStride2) * static_cast<usize>(kExtH2), kExtStride2);
    EXPECT_TRUE(pool->BindTargetDepth(kFb4, kExtW2, kExtH2, DepthFormat::D24Unorm, &ext32));
    EXPECT_EQ(pool->ActiveTargetCount(), 4u);

    // QueryTarget metadata check.
    DepthTargetDesc desc{};
    EXPECT_TRUE(pool->QueryTarget(kFb4, &desc));
    EXPECT_EQ(desc.framebuffer_handle, kFb4);
    EXPECT_EQ(desc.width, kExtW2);
    EXPECT_EQ(desc.height, kExtH2);
    EXPECT_EQ(desc.stride_px, kExtStride2);
    EXPECT_EQ(desc.format, DepthFormat::D24Unorm);
    EXPECT_TRUE(desc.external_backed);

    // Initial clear values: far plane per format.
    u32 z = 0u;
    EXPECT_TRUE(pool->ReadDepth(kFb1, 10u, 10u, &z));
    EXPECT_EQ(z, kDepth16Max);
    EXPECT_TRUE(pool->ReadDepth(kFb2, 10u, 10u, &z));
    EXPECT_EQ(z, kDepth24Max);
    EXPECT_TRUE(pool->ReadDepth(kFb3, 299u, 39u, &z));
    EXPECT_EQ(z, kDepth16Max);
    EXPECT_TRUE(pool->ReadDepth(kFb4, 319u, 199u, &z));
    EXPECT_EQ(z, kDepth24Max);

    // Write distinct Z values at the exact same coordinates across all 4 framebuffers.
    EXPECT_TRUE(pool->TestAndWriteDepth(kFb1, 10u, 10u, 1234u, static_cast<u32>(VkCompareOp::Less), true));
    EXPECT_TRUE(pool->TestAndWriteDepth(kFb2, 10u, 10u, 0x00456789u, static_cast<u32>(VkCompareOp::Less), true));
    EXPECT_TRUE(pool->TestAndWriteDepth(kFb3, 10u, 10u, 5555u, static_cast<u32>(VkCompareOp::Less), true));
    EXPECT_TRUE(pool->TestAndWriteDepth(kFb4, 10u, 10u, 0x00ABCDEFu, static_cast<u32>(VkCompareOp::Less), true));

    // Verify full isolation across all 4 render targets.
    EXPECT_TRUE(pool->ReadDepth(kFb1, 10u, 10u, &z));
    EXPECT_EQ(z, 1234u);
    EXPECT_TRUE(pool->ReadDepth(kFb2, 10u, 10u, &z));
    EXPECT_EQ(z, 0x00456789u);
    EXPECT_TRUE(pool->ReadDepth(kFb3, 10u, 10u, &z));
    EXPECT_EQ(z, 5555u);
    EXPECT_TRUE(pool->ReadDepth(kFb4, 10u, 10u, &z));
    EXPECT_EQ(z, 0x00ABCDEFu);

    // Clear only kFb1; kFb2/kFb3/kFb4 must be completely unaffected.
    EXPECT_TRUE(pool->ClearDepth(kFb1, 9999u));
    EXPECT_TRUE(pool->ReadDepth(kFb1, 10u, 10u, &z));
    EXPECT_EQ(z, 9999u);
    EXPECT_TRUE(pool->ReadDepth(kFb2, 10u, 10u, &z));
    EXPECT_EQ(z, 0x00456789u);
    EXPECT_TRUE(pool->ReadDepth(kFb3, 10u, 10u, &z));
    EXPECT_EQ(z, 5555u);
    EXPECT_TRUE(pool->ReadDepth(kFb4, 10u, 10u, &z));
    EXPECT_EQ(z, 0x00ABCDEFu);

    // Verify external buffer guard rows & trailing padding columns were untouched.
    for (u32 i = 0u; i < kExtStride1; ++i)
    {
        EXPECT_EQ(ext16_buf[i], static_cast<u16>(0xBEEFu));
        EXPECT_EQ(ext16_buf[static_cast<usize>(kExtH1 + 1u) * kExtStride1 + i], static_cast<u16>(0xBEEFu));
    }
    for (u32 y = 0u; y < kExtH1; ++y)
    {
        for (u32 x = kExtW1; x < kExtStride1; ++x)
        {
            EXPECT_EQ(ext16_buf[static_cast<usize>(y + 1u) * kExtStride1 + x], static_cast<u16>(0xBEEFu));
        }
    }
    for (u32 i = 0u; i < kExtStride2; ++i)
    {
        EXPECT_EQ(ext32_buf[i], kGuardSentinel);
        EXPECT_EQ(ext32_buf[static_cast<usize>(kExtH2 + 1u) * kExtStride2 + i], kGuardSentinel);
    }

    // Invalid inputs must fail closed cleanly.
    EXPECT_FALSE(pool->BindTargetDepth(0u, 16u, 16u, DepthFormat::D16Unorm));
    EXPECT_FALSE(pool->BindTargetDepth(0xB0099ULL, 0u, 16u, DepthFormat::D16Unorm));
    EXPECT_FALSE(pool->BindTargetDepth(0xB0099ULL, 16u, 0u, DepthFormat::D16Unorm));
    EXPECT_FALSE(pool->BindTargetDepth(0xB0099ULL, 257u, 16u, DepthFormat::D16Unorm)); // > 256 inline
    EXPECT_FALSE(pool->BindTargetDepth(0xB0099ULL, 16u, 257u, DepthFormat::D16Unorm));
    EXPECT_FALSE(pool->BindTargetDepth(0xB0099ULL, kExtW1, kExtH1, DepthFormat::D24Unorm, &ext16)); // D24 on u16*
    const ExternalDepthBuffer tiny_ext = ExternalDepthBuffer::FromU16(ext16_buf.data(), 10u, 16u);
    EXPECT_FALSE(pool->BindTargetDepth(0xB0099ULL, 16u, 16u, DepthFormat::D16Unorm, &tiny_ext));
    const ExternalDepthBuffer bad_stride_ext = ExternalDepthBuffer::FromU16(ext16_buf.data(), 1024u, 8u);
    EXPECT_FALSE(pool->BindTargetDepth(0xB0099ULL, 16u, 16u, DepthFormat::D16Unorm, &bad_stride_ext));
    EXPECT_FALSE(pool->TestAndWriteDepth(kFb1, 256u, 0u, 100u, 1u, true));     // x out of bounds
    EXPECT_FALSE(pool->TestAndWriteDepth(kFb1, 0u, 256u, 100u, 1u, true));     // y out of bounds
    EXPECT_FALSE(pool->TestAndWriteDepth(kFb1, 0u, 0u, 100u, 8u, true));       // invalid compare_op
    EXPECT_FALSE(pool->TestAndWriteDepth(0xB9999ULL, 0u, 0u, 100u, 7u, true)); // unbound handle

    // Release kFb1 and confirm it can no longer be accessed.
    EXPECT_TRUE(pool->ReleaseTargetDepth(kFb1));
    EXPECT_FALSE(pool->ReleaseTargetDepth(kFb1));
    EXPECT_FALSE(pool->ReadDepth(kFb1, 0u, 0u, &z));
    EXPECT_FALSE(pool->ClearDepth(kFb1, 0u));

    // Capacity test: fill all kMaxDepthTargets (16) slots, verify 17th fails, then release and re-bind.
    pool->Reset();
    for (u32 i = 0u; i < kMaxDepthTargets; ++i)
    {
        EXPECT_TRUE(pool->BindTargetDepth(0xC0000ULL + i, 32u, 32u, DepthFormat::D16Unorm));
    }
    EXPECT_EQ(pool->ActiveTargetCount(), kMaxDepthTargets);
    EXPECT_FALSE(pool->BindTargetDepth(0xC00FFULL, 32u, 32u, DepthFormat::D16Unorm));
    EXPECT_TRUE(pool->ReleaseTargetDepth(0xC0005ULL));
    EXPECT_EQ(pool->ActiveTargetCount(), kMaxDepthTargets - 1u);
    EXPECT_TRUE(pool->BindTargetDepth(0xC00FFULL, 32u, 32u, DepthFormat::D24Unorm));
    EXPECT_EQ(pool->ActiveTargetCount(), kMaxDepthTargets);
}

// ===========================================================================
// 2. All 8 Vulkan VkCompareOp Modes & depth_write_enable=false Preservation
// ===========================================================================
void TestAllEightCompareOpsAndWriteMask()
{
    auto pool = std::make_unique<VkDepthTargetPool>();
    pool->Reset();
    constexpr u64 kFb = 0xB1001ULL;
    EXPECT_TRUE(pool->BindTargetDepth(kFb, 16u, 16u, DepthFormat::D24Unorm));

    constexpr u32 kStored = 50000u;
    constexpr u32 kLess = 40000u;
    constexpr u32 kEqual = 50000u;
    constexpr u32 kGreater = 60000u;

    struct OpTruth
    {
        u32 op;
        bool expect_less;
        bool expect_equal;
        bool expect_greater;
    };
    const OpTruth table[8] = {
        {0u, false, false, false}, // Never
        {1u, true, false, false},  // Less
        {2u, false, true, false},  // Equal
        {3u, true, true, false},   // LessOrEqual
        {4u, false, false, true},  // Greater
        {5u, true, false, true},   // NotEqual
        {6u, false, true, true},   // GreaterOrEqual
        {7u, true, true, true},    // Always
    };

    for (u32 idx = 0u; idx < 8u; ++idx)
    {
        const OpTruth& t = table[idx];
        // Direct EvaluateDepthCompare check.
        EXPECT_EQ(EvaluateDepthCompare(kLess, kStored, t.op), t.expect_less);
        EXPECT_EQ(EvaluateDepthCompare(kEqual, kStored, t.op), t.expect_equal);
        EXPECT_EQ(EvaluateDepthCompare(kGreater, kStored, t.op), t.expect_greater);

        // Pool check with depth_write_enable == false: stored value MUST stay kStored!
        EXPECT_TRUE(pool->ClearDepth(kFb, kStored));
        EXPECT_EQ(pool->TestAndWriteDepth(kFb, idx, 0u, kLess, t.op, false), t.expect_less);
        u32 readback = 0u;
        EXPECT_TRUE(pool->ReadDepth(kFb, idx, 0u, &readback));
        EXPECT_EQ(readback, kStored);

        EXPECT_EQ(pool->TestAndWriteDepth(kFb, idx, 0u, kEqual, t.op, false), t.expect_equal);
        EXPECT_TRUE(pool->ReadDepth(kFb, idx, 0u, &readback));
        EXPECT_EQ(readback, kStored);

        EXPECT_EQ(pool->TestAndWriteDepth(kFb, idx, 0u, kGreater, t.op, false), t.expect_greater);
        EXPECT_TRUE(pool->ReadDepth(kFb, idx, 0u, &readback));
        EXPECT_EQ(readback, kStored);

        // Pool check with depth_write_enable == true: writes iff compare passes!
        EXPECT_TRUE(pool->ClearDepth(kFb, kStored));
        const bool pass_less = pool->TestAndWriteDepth(kFb, idx, 1u, kLess, t.op, true);
        EXPECT_EQ(pass_less, t.expect_less);
        EXPECT_TRUE(pool->ReadDepth(kFb, idx, 1u, &readback));
        EXPECT_EQ(readback, t.expect_less ? kLess : kStored);

        EXPECT_TRUE(pool->ClearDepth(kFb, kStored));
        const bool pass_greater = pool->TestAndWriteDepth(kFb, idx, 2u, kGreater, t.op, true);
        EXPECT_EQ(pass_greater, t.expect_greater);
        EXPECT_TRUE(pool->ReadDepth(kFb, idx, 2u, &readback));
        EXPECT_EQ(readback, t.expect_greater ? kGreater : kStored);
    }

    // Invalid compare_op > 7 must fail closed.
    EXPECT_FALSE(EvaluateDepthCompare(0u, 1u, 8u));
    EXPECT_FALSE(EvaluateDepthCompare(0u, 1u, 0xFFFFFFFFu));
}

// ===========================================================================
// 3. Multi-Format Image Conversion & Overflow / Bounds Rejection
// ===========================================================================
void TestMultiFormatPackUnpackAndSurfaceConvert()
{
    // Verify BytesPerPixel for all 8 formats + invalid format.
    EXPECT_EQ(BytesPerPixel(PixelFormat::BGRA8), 4u);
    EXPECT_EQ(BytesPerPixel(PixelFormat::RGBA8), 4u);
    EXPECT_EQ(BytesPerPixel(PixelFormat::R8), 1u);
    EXPECT_EQ(BytesPerPixel(PixelFormat::R8G8), 2u);
    EXPECT_EQ(BytesPerPixel(PixelFormat::R16), 2u);
    EXPECT_EQ(BytesPerPixel(PixelFormat::RGB8), 3u);
    EXPECT_EQ(BytesPerPixel(PixelFormat::BGR8), 3u);
    EXPECT_EQ(BytesPerPixel(PixelFormat::RGB565), 2u);
    EXPECT_EQ(BytesPerPixel(static_cast<PixelFormat>(99u)), 0u);

    // Exhaustive 0..255 R16 pack/unpack round-trip must be exact.
    for (u32 r = 0u; r < 256u; ++r)
    {
        u8 tmp[2] = {0u, 0u};
        const u32 argb = MakeArgb(255u, static_cast<u8>(r), 0u, 0u);
        EXPECT_TRUE(PackArgbPixel(PixelFormat::R16, argb, tmp));
        EXPECT_EQ(UnpackPixelToArgb(PixelFormat::R16, tmp), argb);
    }

    // Surface round-trip across BGRA8 <-> RGBA8 <-> RGB565 <-> R8 (+ RGB8/BGR8/R8G8/R16)
    // with padded strides and byte-guard canaries.
    constexpr u32 kW = 8u;
    constexpr u32 kH = 4u;
    constexpr usize kBgraStride = kW * 4u + 8u;
    constexpr usize kRgbaStride = kW * 4u + 12u;
    constexpr usize k565Stride = kW * 2u + 6u;
    constexpr usize kR8Stride = kW * 1u + 5u;
    constexpr usize kRgb8Stride = kW * 3u + 7u;

    std::vector<u8> bgra(kBgraStride * kH, kByteGuard);
    std::vector<u8> rgba(kRgbaStride * kH, kByteGuard);
    std::vector<u8> bgra_rt(kBgraStride * kH, kByteGuard);
    std::vector<u8> rgb565(k565Stride * kH, kByteGuard);
    std::vector<u8> rgb565_2(k565Stride * kH, kByteGuard);
    std::vector<u8> bgra_from_565(kBgraStride * kH, kByteGuard);
    std::vector<u8> r8(kR8Stride * kH, kByteGuard);
    std::vector<u8> bgra_from_r8(kBgraStride * kH, kByteGuard);
    std::vector<u8> rgb8(kRgb8Stride * kH, kByteGuard);
    std::vector<u8> bgr8(kRgb8Stride * kH, kByteGuard);

    std::vector<u32> expected(static_cast<usize>(kW) * static_cast<usize>(kH), 0u);
    for (u32 y = 0u; y < kH; ++y)
    {
        for (u32 x = 0u; x < kW; ++x)
        {
            const u8 r = static_cast<u8>((x * 36u) & 0xFFu);
            const u8 g = static_cast<u8>((y * 85u) & 0xFFu);
            const u8 b = static_cast<u8>(((x + y) * 23u) & 0xFFu);
            const u8 a = static_cast<u8>((x == 0u) ? 255u : ((x * 31u + 40u) & 0xFFu));
            const u32 argb = MakeArgb(a, r, g, b);
            expected[static_cast<usize>(y) * kW + x] = argb;
            EXPECT_TRUE(PackArgbPixel(PixelFormat::BGRA8, argb, bgra.data() + y * kBgraStride + x * 4u));
        }
    }

    // 1) BGRA8 -> RGBA8 -> BGRA8 (exact bit-for-bit round-trip + byte order verification).
    EXPECT_TRUE(ConvertImageSurfaceChecked(PixelFormat::BGRA8, bgra.data(), bgra.size(), PixelFormat::RGBA8,
                                           rgba.data(), rgba.size(), kW, kH, kBgraStride, kRgbaStride));
    EXPECT_TRUE(ConvertImageSurfaceChecked(PixelFormat::RGBA8, rgba.data(), rgba.size(), PixelFormat::BGRA8,
                                           bgra_rt.data(), bgra_rt.size(), kW, kH, kRgbaStride, kBgraStride));
    for (u32 y = 0u; y < kH; ++y)
    {
        for (u32 x = 0u; x < kW; ++x)
        {
            const u32 exp_c = expected[static_cast<usize>(y) * kW + x];
            const u8* rp = rgba.data() + y * kRgbaStride + x * 4u;
            EXPECT_EQ(rp[0], ArgbRed(exp_c));
            EXPECT_EQ(rp[1], ArgbGreen(exp_c));
            EXPECT_EQ(rp[2], ArgbBlue(exp_c));
            EXPECT_EQ(rp[3], ArgbAlpha(exp_c));
            EXPECT_EQ(UnpackPixelToArgb(PixelFormat::BGRA8, bgra_rt.data() + y * kBgraStride + x * 4u), exp_c);
        }
        // Padding bytes at end of row must remain untouched.
        for (usize pad = kW * 4u; pad < kRgbaStride; ++pad)
        {
            EXPECT_EQ(rgba[y * kRgbaStride + pad], kByteGuard);
        }
    }

    // 2) RGBA8 -> RGB565 -> BGRA8 -> RGB565 (5/6/5 quantization bound + idempotent 2nd pass).
    EXPECT_TRUE(ConvertImageSurface(PixelFormat::RGBA8, rgba.data(), PixelFormat::RGB565, rgb565.data(), kW, kH,
                                    kRgbaStride, k565Stride));
    EXPECT_TRUE(ConvertImageSurface(PixelFormat::RGB565, rgb565.data(), PixelFormat::BGRA8, bgra_from_565.data(), kW,
                                    kH, k565Stride, kBgraStride));
    EXPECT_TRUE(ConvertImageSurface(PixelFormat::BGRA8, bgra_from_565.data(), PixelFormat::RGB565, rgb565_2.data(), kW,
                                    kH, kBgraStride, k565Stride));
    for (u32 y = 0u; y < kH; ++y)
    {
        for (u32 x = 0u; x < kW; ++x)
        {
            const u32 orig = expected[static_cast<usize>(y) * kW + x];
            const u32 rt565 = UnpackPixelToArgb(PixelFormat::BGRA8, bgra_from_565.data() + y * kBgraStride + x * 4u);
            EXPECT_EQ(static_cast<u32>(ArgbAlpha(rt565)), 255u);
            EXPECT_TRUE(AbsDiffU32(ArgbRed(rt565), ArgbRed(orig)) <= 4u);
            EXPECT_TRUE(AbsDiffU32(ArgbGreen(rt565), ArgbGreen(orig)) <= 2u);
            EXPECT_TRUE(AbsDiffU32(ArgbBlue(rt565), ArgbBlue(orig)) <= 4u);
            // Second RGB565 pass must be bit-identical to first RGB565 pass.
            const usize off = y * k565Stride + x * 2u;
            EXPECT_EQ(rgb565[off], rgb565_2[off]);
            EXPECT_EQ(rgb565[off + 1u], rgb565_2[off + 1u]);
        }
        for (usize pad = kW * 2u; pad < k565Stride; ++pad)
        {
            EXPECT_EQ(rgb565[y * k565Stride + pad], kByteGuard);
        }
    }

    // 3) BGRA8 -> R8 -> BGRA8 (exact R preservation, G=B=0, A=255).
    EXPECT_TRUE(ConvertImageSurface(PixelFormat::BGRA8, bgra.data(), PixelFormat::R8, r8.data(), kW, kH, kBgraStride,
                                    kR8Stride));
    EXPECT_TRUE(ConvertImageSurface(PixelFormat::R8, r8.data(), PixelFormat::BGRA8, bgra_from_r8.data(), kW, kH,
                                    kR8Stride, kBgraStride));
    for (u32 y = 0u; y < kH; ++y)
    {
        for (u32 x = 0u; x < kW; ++x)
        {
            const u8 orig_r = ArgbRed(expected[static_cast<usize>(y) * kW + x]);
            EXPECT_EQ(r8[y * kR8Stride + x], orig_r);
            const u32 got = UnpackPixelToArgb(PixelFormat::BGRA8, bgra_from_r8.data() + y * kBgraStride + x * 4u);
            EXPECT_EQ(got, MakeArgb(255u, orig_r, 0u, 0u));
        }
        for (usize pad = kW; pad < kR8Stride; ++pad)
        {
            EXPECT_EQ(r8[y * kR8Stride + pad], kByteGuard);
        }
    }

    // 4) BGRA8 -> RGB8 -> BGR8 -> BGRA8 (RGB channels exact, alpha forced opaque).
    EXPECT_TRUE(ConvertImageSurface(PixelFormat::BGRA8, bgra.data(), PixelFormat::RGB8, rgb8.data(), kW, kH,
                                    kBgraStride, kRgb8Stride));
    EXPECT_TRUE(ConvertImageSurface(PixelFormat::RGB8, rgb8.data(), PixelFormat::BGR8, bgr8.data(), kW, kH, kRgb8Stride,
                                    kRgb8Stride));
    for (u32 y = 0u; y < kH; ++y)
    {
        for (u32 x = 0u; x < kW; ++x)
        {
            const u32 orig = expected[static_cast<usize>(y) * kW + x];
            const u32 got = UnpackPixelToArgb(PixelFormat::BGR8, bgr8.data() + y * kRgb8Stride + x * 3u);
            EXPECT_EQ(got, (0xFF000000u | (orig & 0x00FFFFFFu)));
        }
    }

    // 5) In-place same-bpp conversion (BGRA8 -> RGBA8 in place).
    std::vector<u8> inplace = bgra;
    EXPECT_TRUE(ConvertImageSurface(PixelFormat::BGRA8, inplace.data(), PixelFormat::RGBA8, inplace.data(), kW, kH,
                                    kBgraStride, kBgraStride));
    EXPECT_EQ(UnpackPixelToArgb(PixelFormat::RGBA8, inplace.data()), expected[0]);

    // 6) Bounds, stride, overflow, invalid format, and overlap rejections.
    EXPECT_FALSE(ConvertImageSurface(PixelFormat::BGRA8, nullptr, PixelFormat::RGBA8, rgba.data(), kW, kH, kBgraStride,
                                     kRgbaStride));
    EXPECT_FALSE(ConvertImageSurface(PixelFormat::BGRA8, bgra.data(), PixelFormat::RGBA8, nullptr, kW, kH, kBgraStride,
                                     kRgbaStride));
    EXPECT_FALSE(ConvertImageSurface(PixelFormat::BGRA8, bgra.data(), PixelFormat::RGBA8, rgba.data(), 0u, kH,
                                     kBgraStride, kRgbaStride));
    EXPECT_FALSE(ConvertImageSurface(PixelFormat::BGRA8, bgra.data(), PixelFormat::RGBA8, rgba.data(), kW, 0u,
                                     kBgraStride, kRgbaStride));
    EXPECT_FALSE(ConvertImageSurface(static_cast<PixelFormat>(250u), bgra.data(), PixelFormat::RGBA8, rgba.data(), kW,
                                     kH, kBgraStride, kRgbaStride));
    EXPECT_FALSE(ConvertImageSurface(PixelFormat::BGRA8, bgra.data(), PixelFormat::RGBA8, rgba.data(), kW, kH,
                                     kW * 4u - 1u, kRgbaStride)); // undersized src_stride
    EXPECT_FALSE(ConvertImageSurface(PixelFormat::BGRA8, bgra.data(), PixelFormat::RGBA8, rgba.data(), kW, kH,
                                     kBgraStride, kW * 4u - 1u)); // undersized dst_stride
    EXPECT_FALSE(ConvertImageSurface(PixelFormat::BGRA8, bgra.data(), PixelFormat::RGBA8, rgba.data(), kW, kH,
                                     0x4000000000000000ULL, kRgbaStride)); // height * stride u64 overflow
    EXPECT_FALSE(ConvertImageSurface(PixelFormat::BGRA8, bgra.data(), PixelFormat::RGBA8, rgba.data(), kW, kH,
                                     kBgraStride, 0x4000000000000000ULL));
    EXPECT_FALSE(ConvertImageSurface(PixelFormat::BGRA8, bgra.data(), PixelFormat::RGBA8, rgba.data(), kW, kH,
                                     0x8000000000000000ULL, kRgbaStride)); // (height - 1) * stride u64 overflow
    EXPECT_FALSE(ConvertImageSurface(PixelFormat::BGRA8, bgra.data(), PixelFormat::RGBA8, rgba.data(), kW, kH,
                                     kBgraStride, 0x8000000000000000ULL));
    EXPECT_FALSE(ConvertImageSurface(PixelFormat::BGRA8, bgra.data(), PixelFormat::RGBA8, rgba.data(), kW, 1u,
                                     static_cast<usize>(kMaxSurfaceSpanBytes) + 1u, kRgbaStride)); // > span ceiling
    // Partially overlapping buffers must be rejected.
    EXPECT_FALSE(ConvertImageSurface(PixelFormat::BGRA8, bgra.data(), PixelFormat::RGBA8, bgra.data() + 4u, kW, kH,
                                     kBgraStride, kBgraStride));
    // Checked variant: 1 byte short on src_size or dst_size fails.
    const usize exact_src_span = (kH - 1u) * kBgraStride + kW * 4u;
    const usize exact_dst_span = (kH - 1u) * kRgbaStride + kW * 4u;
    EXPECT_FALSE(ConvertImageSurfaceChecked(PixelFormat::BGRA8, bgra.data(), exact_src_span - 1u, PixelFormat::RGBA8,
                                            rgba.data(), exact_dst_span, kW, kH, kBgraStride, kRgbaStride));
    EXPECT_FALSE(ConvertImageSurfaceChecked(PixelFormat::BGRA8, bgra.data(), exact_src_span, PixelFormat::RGBA8,
                                            rgba.data(), exact_dst_span - 1u, kW, kH, kBgraStride, kRgbaStride));
    EXPECT_TRUE(ConvertImageSurfaceChecked(PixelFormat::BGRA8, bgra.data(), exact_src_span, PixelFormat::RGBA8,
                                           rgba.data(), exact_dst_span, kW, kH, kBgraStride, kRgbaStride));
}

// ===========================================================================
// 4. D2D Command-List Recording, Validation & Execution
// ===========================================================================
void TestD2dCommandListExecutionAndValidation()
{
    auto cmd = std::make_unique<D2dCommandList>();
    auto scratch = std::make_unique<D2dBridgeScratch>();
    auto path = std::make_unique<D2dPathBuilder>();

    GuardedSurface surf;
    surf.Init(64u, 48u);
    D2dRenderTarget rt{};
    EXPECT_TRUE(rt.Init(surf.View()));

    const u32 kBg = MakeArgb(255u, 10u, 20u, 30u);
    const u32 kRed = MakeArgb(255u, 255u, 0u, 0u);
    const u32 kGreen = MakeArgb(255u, 0u, 255u, 0u);
    const u32 kBlue = MakeArgb(255u, 0u, 0u, 255u);
    const u32 kYellow = MakeArgb(255u, 255u, 255u, 0u);
    const u32 kWhite = MakeArgb(255u, 255u, 255u, 255u);

    // Build a complete batch covering all 10 ops.
    cmd->Reset();
    path->Reset();
    EXPECT_TRUE(path->MoveTo(FxFromInt(40), FxFromInt(6)));
    EXPECT_TRUE(path->LineTo(FxFromInt(54), FxFromInt(6)));
    EXPECT_TRUE(path->LineTo(FxFromInt(54), FxFromInt(18)));
    EXPECT_TRUE(path->LineTo(FxFromInt(40), FxFromInt(18)));
    EXPECT_TRUE(path->Close());

    EXPECT_TRUE(cmd->BeginDraw());
    EXPECT_TRUE(cmd->Clear(kBg));
    EXPECT_TRUE(cmd->PushClip(D2dRect{4, 4, 60, 44}));
    // FillRect extending left outside clip (x=0..16, y=4..16): (2,6) clipped, (8,8) painted!
    EXPECT_TRUE(cmd->FillRect(FxFromInt(0), FxFromInt(4), FxFromInt(16), FxFromInt(12), D2dBrush::MakeSolid(kRed)));
    EXPECT_TRUE(cmd->FillRoundedRect(FxFromInt(20), FxFromInt(6), FxFromInt(14), FxFromInt(12), FxFromInt(2),
                                     FxFromInt(2), D2dBrush::MakeSolid(kGreen)));
    EXPECT_TRUE(cmd->FillPath(*path, D2dBrush::MakeSolid(kBlue), D2dFillRule::NonZero));
    EXPECT_TRUE(cmd->DrawLine(FxFromInt(6), FxFromInt(38), FxFromInt(54), FxFromInt(38), D2dBrush::MakeSolid(kYellow),
                              FxFromInt(2)));
    EXPECT_TRUE(cmd->DrawText("DUET", 4u, FxFromInt(6), FxFromInt(22), FxFromInt(50), FxFromInt(14),
                              D2dBrush::MakeSolid(kWhite), FxFromInt(12), true, DWriteTextAlignment::Leading));
    EXPECT_TRUE(cmd->PopClip());
    EXPECT_TRUE(cmd->EndDraw());

    EXPECT_EQ(D2dValidateCommandList(*cmd), D2dValidationError::Ok);
    EXPECT_TRUE(D2dExecuteCommandList(*cmd, rt, *scratch));
    EXPECT_EQ(scratch->last_error, D2dValidationError::Ok);
    EXPECT_EQ(scratch->commands_executed, cmd->cmd_count);
    EXPECT_EQ(scratch->glyphs_rendered, 4u);
    EXPECT_TRUE(surf.GuardsIntact());

    // Clip check: (2, 6) was inside FillRect but outside clip [4..60), so it stays kBg.
    EXPECT_EQ(surf.At(2u, 6u), kBg);
    // Inside FillRect & clip -> kRed.
    EXPECT_EQ(surf.At(8u, 8u), kRed);
    // Inside FillRoundedRect center -> kGreen.
    EXPECT_EQ(surf.At(27u, 12u), kGreen);
    // Inside FillPath -> kBlue.
    EXPECT_EQ(surf.At(46u, 12u), kBlue);
    // On DrawLine -> kYellow.
    EXPECT_EQ(surf.At(30u, 38u), kYellow);
    // Text region y=22..32 must have painted white pixels.
    u32 white_text_px = 0u;
    for (u32 y = 22u; y < 34u; ++y)
    {
        for (u32 x = 6u; x < 54u; ++x)
        {
            if (surf.At(x, y) == kWhite)
            {
                ++white_text_px;
            }
        }
    }
    EXPECT_TRUE(white_text_px >= 20u);

    // --- Validation rejection tests ---

    // 1) Drawing outside BeginDraw/EndDraw.
    cmd->Reset();
    EXPECT_FALSE(cmd->Clear(kBg));
    EXPECT_EQ(cmd->last_error, D2dValidationError::NotInDrawSession);
    EXPECT_FALSE(cmd->FillRect(FxFromInt(0), FxFromInt(0), FxFromInt(4), FxFromInt(4), D2dBrush::MakeSolid(kRed)));
    EXPECT_EQ(cmd->last_error, D2dValidationError::NotInDrawSession);
    EXPECT_FALSE(cmd->PushClip(D2dRect{0, 0, 10, 10}));
    EXPECT_EQ(cmd->last_error, D2dValidationError::NotInDrawSession);
    EXPECT_FALSE(cmd->EndDraw());
    EXPECT_EQ(cmd->last_error, D2dValidationError::NotInDrawSession);

    // 2) Nested BeginDraw.
    EXPECT_TRUE(cmd->BeginDraw());
    EXPECT_FALSE(cmd->BeginDraw());
    EXPECT_EQ(cmd->last_error, D2dValidationError::NestedBeginDraw);

    // 3) PopClip on empty clip stack.
    EXPECT_FALSE(cmd->PopClip());
    EXPECT_EQ(cmd->last_error, D2dValidationError::UnbalancedClipStack);

    // 4) Degenerate rects & invalid parameters.
    EXPECT_FALSE(cmd->PushClip(D2dRect{10, 10, 10, 20}));
    EXPECT_EQ(cmd->last_error, D2dValidationError::DegenerateRect);
    EXPECT_FALSE(cmd->PushClip(D2dRect{10, 20, 20, 10}));
    EXPECT_EQ(cmd->last_error, D2dValidationError::DegenerateRect);
    EXPECT_FALSE(cmd->FillRect(FxFromInt(0), FxFromInt(0), kFxZero, FxFromInt(5), D2dBrush::MakeSolid(kRed)));
    EXPECT_EQ(cmd->last_error, D2dValidationError::DegenerateRect);
    EXPECT_FALSE(cmd->FillRoundedRect(FxFromInt(0), FxFromInt(0), FxFromInt(5), FxFromInt(5), FxFromInt(-1), kFxZero,
                                      D2dBrush::MakeSolid(kRed)));
    EXPECT_EQ(cmd->last_error, D2dValidationError::DegenerateRect);
    EXPECT_FALSE(
        cmd->DrawLine(FxFromInt(0), FxFromInt(0), FxFromInt(5), FxFromInt(5), D2dBrush::MakeSolid(kRed), kFxZero));
    EXPECT_EQ(cmd->last_error, D2dValidationError::InvalidLineParams);
    EXPECT_FALSE(
        cmd->DrawText(nullptr, 3u, kFxZero, kFxZero, FxFromInt(20), FxFromInt(20), D2dBrush::MakeSolid(kWhite)));
    EXPECT_EQ(cmd->last_error, D2dValidationError::InvalidText);
    EXPECT_FALSE(cmd->DrawText("A", 0u, kFxZero, kFxZero, FxFromInt(20), FxFromInt(20), D2dBrush::MakeSolid(kWhite)));
    EXPECT_EQ(cmd->last_error, D2dValidationError::InvalidText);

    // 5) Unbalanced clip at EndDraw + unclosed session refused by D2dExecuteCommandList without touching rt.
    EXPECT_TRUE(cmd->PushClip(D2dRect{0, 0, 20, 20}));
    EXPECT_FALSE(cmd->EndDraw());
    EXPECT_EQ(cmd->last_error, D2dValidationError::UnbalancedClipStack);

    rt.Clear(kBg);
    EXPECT_FALSE(D2dExecuteCommandList(*cmd, rt, *scratch));
    EXPECT_EQ(scratch->last_error, D2dValidationError::UnbalancedClipStack);
    EXPECT_EQ(scratch->commands_executed, 0u);
    EXPECT_EQ(surf.CountNotEqual(kBg), 0u);

    // 6) Manually forged unbalanced clip stream (BeginDraw, PushClip, EndDraw) must be rejected by validator.
    cmd->Reset();
    cmd->cmds[0].kind = D2dCmdKind::BeginDraw;
    cmd->cmds[1].kind = D2dCmdKind::PushClip;
    cmd->cmds[1].clip_rect = D2dRect{0, 0, 10, 10};
    cmd->cmds[2].kind = D2dCmdKind::EndDraw;
    cmd->cmd_count = 3u;
    EXPECT_EQ(D2dValidateCommandList(*cmd), D2dValidationError::UnbalancedClipStack);
    EXPECT_FALSE(D2dExecuteCommandList(*cmd, rt, *scratch));
    EXPECT_EQ(scratch->last_error, D2dValidationError::UnbalancedClipStack);

    // 7) Capacity ceiling check (kD2dMaxCmds = 64).
    cmd->Reset();
    EXPECT_TRUE(cmd->BeginDraw());
    for (u32 i = 1u; i < kD2dMaxCmds; ++i)
    {
        EXPECT_TRUE(cmd->Clear(kBg));
    }
    EXPECT_EQ(cmd->cmd_count, kD2dMaxCmds);
    EXPECT_FALSE(cmd->EndDraw());
    EXPECT_EQ(cmd->last_error, D2dValidationError::CapacityExceeded);
}

// ===========================================================================
// 5. D2D RenderTarget Format Blit (RGBA8, RGB565, R8, R16, RGB8)
// ===========================================================================
void TestD2dFormatBlit()
{
    GuardedSurface surf;
    surf.Init(24u, 16u);
    D2dRenderTarget rt{};
    EXPECT_TRUE(rt.Init(surf.View()));

    const u32 kBg = MakeArgb(255u, 20u, 40u, 60u);
    const u32 kPureRed = MakeArgb(255u, 255u, 0u, 0u);
    const u32 kPureBlue = MakeArgb(255u, 0u, 0u, 255u);
    rt.Clear(kBg);
    EXPECT_TRUE(D2dFillRect(rt, FxFromInt(2), FxFromInt(2), FxFromInt(8), FxFromInt(8), D2dBrush::MakeSolid(kPureRed)));
    EXPECT_TRUE(
        D2dFillRect(rt, FxFromInt(12), FxFromInt(2), FxFromInt(8), FxFromInt(8), D2dBrush::MakeSolid(kPureBlue)));

    constexpr u32 kW = 24u;
    constexpr u32 kH = 16u;

    // RGBA8 blit with padded stride + guard bytes.
    constexpr usize kRgbaStride = kW * 4u + 8u;
    std::vector<u8> rgba_out(kRgbaStride * kH, kByteGuard);
    EXPECT_TRUE(
        D2dBlitRenderTargetToFormatChecked(rt, PixelFormat::RGBA8, rgba_out.data(), kRgbaStride, rgba_out.size()));
    const u8* red_rgba = rgba_out.data() + 4u * kRgbaStride + 4u * 4u;
    EXPECT_EQ(static_cast<u32>(red_rgba[0]), 255u);
    EXPECT_EQ(static_cast<u32>(red_rgba[1]), 0u);
    EXPECT_EQ(static_cast<u32>(red_rgba[2]), 0u);
    EXPECT_EQ(static_cast<u32>(red_rgba[3]), 255u);
    const u8* blue_rgba = rgba_out.data() + 4u * kRgbaStride + 14u * 4u;
    EXPECT_EQ(static_cast<u32>(blue_rgba[0]), 0u);
    EXPECT_EQ(static_cast<u32>(blue_rgba[1]), 0u);
    EXPECT_EQ(static_cast<u32>(blue_rgba[2]), 255u);
    EXPECT_EQ(static_cast<u32>(blue_rgba[3]), 255u);
    EXPECT_EQ(rgba_out[kW * 4u], kByteGuard);

    // RGB565 blit.
    constexpr usize k565Stride = kW * 2u + 4u;
    std::vector<u8> r565_out(k565Stride * kH, kByteGuard);
    EXPECT_TRUE(D2dBlitRenderTargetToFormat(rt, PixelFormat::RGB565, r565_out.data(), k565Stride));
    EXPECT_EQ(UnpackPixelToArgb(PixelFormat::RGB565, r565_out.data() + 4u * k565Stride + 4u * 2u), kPureRed);
    EXPECT_EQ(UnpackPixelToArgb(PixelFormat::RGB565, r565_out.data() + 4u * k565Stride + 14u * 2u), kPureBlue);
    EXPECT_EQ(r565_out[kW * 2u], kByteGuard);

    // R8 blit.
    constexpr usize kR8Stride = kW + 4u;
    std::vector<u8> r8_out(kR8Stride * kH, kByteGuard);
    EXPECT_TRUE(D2dBlitRenderTargetToFormatChecked(rt, PixelFormat::R8, r8_out.data(), kR8Stride, r8_out.size()));
    EXPECT_EQ(static_cast<u32>(r8_out[4u * kR8Stride + 4u]), 255u); // pure red -> R=255
    EXPECT_EQ(static_cast<u32>(r8_out[4u * kR8Stride + 14u]), 0u);  // pure blue -> R=0
    EXPECT_EQ(static_cast<u32>(r8_out[0u]), 20u);                   // background -> R=20
    EXPECT_EQ(r8_out[kW], kByteGuard);

    // Rejection on undersized stride / undersized destination buffer / invalid RT.
    EXPECT_FALSE(D2dBlitRenderTargetToFormat(rt, PixelFormat::RGBA8, rgba_out.data(), kW * 4u - 1u));
    EXPECT_FALSE(D2dBlitRenderTargetToFormatChecked(rt, PixelFormat::R8, r8_out.data(), kR8Stride, 8u));
    D2dRenderTarget invalid_rt{};
    EXPECT_FALSE(D2dBlitRenderTargetToFormat(invalid_rt, PixelFormat::RGBA8, rgba_out.data(), kRgbaStride));
}

// ===========================================================================
// 6. Kernel Boot Self-Test Integration
// ===========================================================================
void TestKernelSelfTest()
{
    g_crypto_serial.clear();
    D2dVkDepthSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[d2d-vk-depth-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
    // Single-line output check: exactly one newline at the end.
    const std::size_t first_nl = g_crypto_serial.find('\n');
    EXPECT_NE(first_nl, std::string::npos);
    EXPECT_EQ(first_nl + 1u, g_crypto_serial.size());
}

} // namespace

int main()
{
    TestPerRtDepthIsolationAndExternalBuffers();
    TestAllEightCompareOpsAndWriteMask();
    TestMultiFormatPackUnpackAndSurfaceConvert();
    TestD2dCommandListExecutionAndValidation();
    TestD2dFormatBlit();
    TestKernelSelfTest();
    return ::duetos_host_test::finish_main("d2d_vk_depth_wave21");
}
