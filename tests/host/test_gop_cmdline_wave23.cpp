// SPDX-License-Identifier: MIT
//
// Covers:
//   - boot/uefi/boot_info.h (DuetosBootInfo ABI, >4 GiB GOP aperture, mode scoring, LoadOptions UTF-16LE -> ASCII)
//   - kernel/core/boot_cmdline.{h,cpp} (CmdlineContains, CmdlineValue, CmdlineMatches, FindBootCmdline)
//   - kernel/core/boot_safety_policy.h (hw-safe=1, nomodeset, no-disk-write, duetos-hw-probe=1, iommu=*)
//   - kernel/drivers/video/framebuffer.h (BGRX/RGBX/24bpp/custom color packing, >4 GiB validation, PAT WC, HiDPI scale)

#include "host_test_helper.h"

#include "../../boot/uefi/boot_info.h"
#include "core/boot_cmdline.h"
#include "core/boot_safety_policy.h"
#include "drivers/video/framebuffer.h"

#include <cstring>
#include <limits>

namespace
{

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;

// Compile-time ABI & constexpr parser proofs.
static_assert(sizeof(duetos::boot::DuetosBootInfo) == 168u, "DuetosBootInfo ABI size pinned at 168 bytes");
static_assert(alignof(duetos::boot::DuetosBootInfo) == 8u, "DuetosBootInfo ABI alignment pinned at 8 bytes");
static_assert(duetos::core::BootSafetyPolicyParse("hw-safe=1").safe_mode);
static_assert(duetos::core::BootSafetyPolicyParse("hw-safe=1").nomodeset);
static_assert(duetos::core::BootSafetyPolicyParse("hw-safe=1").no_disk_write);
static_assert(duetos::core::BootSafetyPolicyParse("hw-safe=1").iommu_mode == duetos::core::BootIommuMode::Off);
static_assert(duetos::core::BootSafetyPolicyParse("hw-safe=1 iommu=passthrough").iommu_mode ==
              duetos::core::BootIommuMode::Passthrough);
static_assert(duetos::drivers::video::FramebufferComputeDpiScale(2199u) == 1u);
static_assert(duetos::drivers::video::FramebufferComputeDpiScale(2200u) == 2u);
static_assert(duetos::drivers::video::FramebufferPackColor(0x00FF0000U,
                                                           duetos::drivers::video::FramebufferRgbxLayout()) ==
              0x000000FFU);

duetos::boot::DuetosBootInfo MakeBaseBootInfo()
{
    using namespace duetos::boot;
    DuetosBootInfo bi{};
    bi.magic = kDuetosBootInfoMagic;
    bi.version = kDuetosBootInfoVersion;
    bi.size = sizeof(DuetosBootInfo);
    bi.kaslr_slide = 4ULL * kKaslrAlignment;
    bi.kernel_phys_base = kKernelLinkedMinPhys + bi.kaslr_slide;
    bi.kernel_phys_end = bi.kernel_phys_base + 12ULL * 1024ULL * 1024ULL;
    bi.kernel_linked_end_phys = 16ULL * 1024ULL * 1024ULL;
    bi.uefi_reserved_base = 0x1DF00000ULL;
    bi.uefi_reserved_end = 0x1DF12000ULL;
    bi.pml4_phys = 0x1DF00000ULL;
    bi.mb_info_phys = 0x1DF0A000ULL;
    bi.mb_info_size = 512ULL;
    bi.mmap_total_bytes = 1024ULL * 1024ULL * 1024ULL;
    bi.mmap_entry_count = 8u;
    return bi;
}

void TestCmdlineHelpers()
{
    using duetos::core::CmdlineContains;
    using duetos::core::CmdlineMatches;
    using duetos::core::CmdlineValue;
    using duetos::core::FindBootCmdline;

    // CmdlineContains: exact whitespace-delimited tokens, no substring false positives.
    EXPECT_FALSE(CmdlineContains(nullptr, "nomodeset"));
    EXPECT_FALSE(CmdlineContains("nomodeset", nullptr));
    EXPECT_FALSE(CmdlineContains("nomodeset", ""));
    EXPECT_FALSE(CmdlineContains("", "nomodeset"));

    const char* sample = "  boot=tty\tnomodeset  no-disk-write=1\r\niommu=passthrough  ";
    EXPECT_TRUE(CmdlineContains(sample, "boot=tty"));
    EXPECT_TRUE(CmdlineContains(sample, "nomodeset"));
    EXPECT_TRUE(CmdlineContains(sample, "no-disk-write=1"));
    EXPECT_TRUE(CmdlineContains(sample, "iommu=passthrough"));
    EXPECT_FALSE(CmdlineContains(sample, "nomodeset=1"));
    EXPECT_FALSE(CmdlineContains(sample, "no-disk-write"));
    EXPECT_FALSE(CmdlineContains(sample, "mode"));
    EXPECT_FALSE(CmdlineContains("xnomodeset nomodesetx", "nomodeset"));

    // CmdlineMatches: null safety and exact value match.
    EXPECT_FALSE(CmdlineMatches(nullptr, "boot", "tty"));
    EXPECT_FALSE(CmdlineMatches(sample, nullptr, "tty"));
    EXPECT_FALSE(CmdlineMatches(sample, "boot", nullptr));
    EXPECT_FALSE(CmdlineMatches(sample, "", "tty"));
    EXPECT_TRUE(CmdlineMatches(sample, "boot", "tty"));
    EXPECT_TRUE(CmdlineMatches(sample, "iommu", "passthrough"));
    EXPECT_FALSE(CmdlineMatches(sample, "iommu", "pass"));

    // CmdlineValue: single, last-wins override, empty value, exact fit, and truncation guard.
    char buf[16]{};
    EXPECT_FALSE(CmdlineValue(nullptr, "iommu", buf, sizeof(buf)));
    EXPECT_FALSE(CmdlineValue(sample, nullptr, buf, sizeof(buf)));
    EXPECT_FALSE(CmdlineValue(sample, "", buf, sizeof(buf)));
    EXPECT_FALSE(CmdlineValue(sample, "iommu", nullptr, sizeof(buf)));
    EXPECT_FALSE(CmdlineValue(sample, "iommu", buf, 0u));

    EXPECT_TRUE(CmdlineValue(sample, "boot", buf, sizeof(buf)));
    EXPECT_STREQ(buf, "tty");

    EXPECT_TRUE(CmdlineValue("iommu=strict iommu=off", "iommu", buf, sizeof(buf)));
    EXPECT_STREQ(buf, "off");

    EXPECT_TRUE(CmdlineValue("iommu=off iommu=passthrough", "iommu", buf, sizeof(buf)));
    EXPECT_STREQ(buf, "passthrough");

    // Empty value `key=` succeeds with empty string.
    EXPECT_TRUE(CmdlineValue("foo= bar=baz", "foo", buf, sizeof(buf)));
    EXPECT_STREQ(buf, "");

    // Exact capacity fit (len == cap - 1).
    char exact[4]{};
    EXPECT_TRUE(CmdlineValue("iommu=off", "iommu", exact, sizeof(exact)));
    EXPECT_STREQ(exact, "off");

    // Insufficient buffer fails cleanly and zeroes out[0] (no prefix spoofing).
    char tiny[4]{'X', 'Y', 'Z', '\0'};
    EXPECT_FALSE(CmdlineValue("iommu=off-not-really", "iommu", tiny, sizeof(tiny)));
    EXPECT_STREQ(tiny, "");

    // Missing key clears previous buffer content.
    EXPECT_FALSE(CmdlineValue("boot=tty", "missing", buf, sizeof(buf)));
    EXPECT_STREQ(buf, "");

    // Synthetic Multiboot2 tag list round-trip through FindBootCmdline.
    alignas(8) u8 mb_buf[128]{};
    const char* mb_str = "boot=tty hw-safe=1 duetos-hw-probe=1";
    const u32 str_len = static_cast<u32>(std::strlen(mb_str));
    const u32 cmd_tag_size = 8u + str_len + 1u;
    const u32 cmd_tag_aligned = (cmd_tag_size + 7u) & ~7u;
    const u32 total_size = 8u + cmd_tag_aligned + 8u;

    auto write_u32 = [](u8* dst, u32 v)
    {
        dst[0] = static_cast<u8>(v & 0xFFu);
        dst[1] = static_cast<u8>((v >> 8) & 0xFFu);
        dst[2] = static_cast<u8>((v >> 16) & 0xFFu);
        dst[3] = static_cast<u8>((v >> 24) & 0xFFu);
    };

    write_u32(mb_buf + 0u, total_size);
    write_u32(mb_buf + 4u, 0u);
    write_u32(mb_buf + 8u, 1u); // kMultibootTagCmdline
    write_u32(mb_buf + 12u, cmd_tag_size);
    std::memcpy(mb_buf + 16u, mb_str, str_len + 1u);
    write_u32(mb_buf + 8u + cmd_tag_aligned, 0u); // kMultibootTagEnd
    write_u32(mb_buf + 12u + cmd_tag_aligned, 8u);

    const char* resolved = FindBootCmdline(reinterpret_cast<duetos::uptr>(mb_buf));
    EXPECT_STREQ(resolved, mb_str);
    // Second call uses cache even when passed 0.
    EXPECT_STREQ(FindBootCmdline(0), mb_str);
}

void TestBootSafetyPolicy()
{
    using namespace duetos::core;

    // 1. Empty / default cmdline.
    {
        const BootSafetyPolicy p = BootSafetyPolicyParse(nullptr);
        EXPECT_FALSE(p.safe_mode);
        EXPECT_FALSE(p.nomodeset);
        EXPECT_FALSE(p.no_disk_write);
        EXPECT_FALSE(p.hw_probe);
        EXPECT_EQ(p.iommu_mode, BootIommuMode::Default);
        EXPECT_FALSE(p.iommu_explicit);
    }
    {
        const BootSafetyPolicy p = BootSafetyPolicyParse("boot=desktop selftests=full");
        EXPECT_FALSE(p.safe_mode);
        EXPECT_FALSE(p.nomodeset);
        EXPECT_FALSE(p.no_disk_write);
        EXPECT_FALSE(p.hw_probe);
        EXPECT_EQ(p.iommu_mode, BootIommuMode::Default);
    }

    // 2. hw-safe=1 enforces conservative defaults across all gates.
    {
        const BootSafetyPolicy p = BootSafetyPolicyParse("boot=tty hw-safe=1");
        EXPECT_TRUE(p.safe_mode);
        EXPECT_TRUE(p.nomodeset);
        EXPECT_TRUE(p.no_disk_write);
        EXPECT_FALSE(p.hw_probe);
        EXPECT_EQ(p.iommu_mode, BootIommuMode::Off);
        EXPECT_FALSE(p.iommu_explicit);
    }

    // 3. hw-safe=1 with explicit iommu override (order-independent).
    {
        const BootSafetyPolicy a = BootSafetyPolicyParse("hw-safe=1 iommu=passthrough");
        EXPECT_TRUE(a.safe_mode);
        EXPECT_TRUE(a.nomodeset);
        EXPECT_TRUE(a.no_disk_write);
        EXPECT_EQ(a.iommu_mode, BootIommuMode::Passthrough);
        EXPECT_TRUE(a.iommu_explicit);

        const BootSafetyPolicy b = BootSafetyPolicyParse("iommu=strict hw-safe=1");
        EXPECT_TRUE(b.safe_mode);
        EXPECT_TRUE(b.nomodeset);
        EXPECT_TRUE(b.no_disk_write);
        EXPECT_EQ(b.iommu_mode, BootIommuMode::Strict);
        EXPECT_TRUE(b.iommu_explicit);
    }

    // 4. Individual flags (bare and =1 forms) + negative/lookalike guards.
    {
        EXPECT_TRUE(BootSafetyPolicyParse("nomodeset").nomodeset);
        EXPECT_TRUE(BootSafetyPolicyParse("nomodeset=1").nomodeset);
        EXPECT_FALSE(BootSafetyPolicyParse("nomodeset=0").nomodeset);
        EXPECT_FALSE(BootSafetyPolicyParse("xnomodeset nomodeset2").nomodeset);

        EXPECT_TRUE(BootSafetyPolicyParse("no-disk-write").no_disk_write);
        EXPECT_TRUE(BootSafetyPolicyParse("no-disk-write=1").no_disk_write);
        EXPECT_FALSE(BootSafetyPolicyParse("no-disk-write=0").no_disk_write);
        EXPECT_FALSE(BootSafetyPolicyParse("my-no-disk-write").no_disk_write);

        EXPECT_TRUE(BootSafetyPolicyParse("duetos-hw-probe=1").hw_probe);
        EXPECT_FALSE(BootSafetyPolicyParse("duetos-hw-probe=0").hw_probe);
        EXPECT_FALSE(BootSafetyPolicyParse("duetos-hw-probe").hw_probe);
        EXPECT_FALSE(BootSafetyPolicyParse("hw-safe=0").safe_mode);
    }

    // 5. IOMMU policy permutations and last-wins precedence.
    {
        EXPECT_EQ(BootSafetyPolicyParse("iommu=off").iommu_mode, BootIommuMode::Off);
        EXPECT_EQ(BootSafetyPolicyParse("iommu=passthrough").iommu_mode, BootIommuMode::Passthrough);
        EXPECT_EQ(BootSafetyPolicyParse("iommu=strict").iommu_mode, BootIommuMode::Strict);
        EXPECT_EQ(BootSafetyPolicyParse("iommu=bogus").iommu_mode, BootIommuMode::Default);
        EXPECT_EQ(BootSafetyPolicyParse("iommu=strict iommu=off").iommu_mode, BootIommuMode::Off);
        EXPECT_EQ(BootSafetyPolicyParse("iommu=off iommu=passthrough").iommu_mode, BootIommuMode::Passthrough);
        EXPECT_EQ(BootSafetyPolicyParse("iommu=passthrough iommu=strict").iommu_mode, BootIommuMode::Strict);
        EXPECT_STREQ(BootIommuModeName(BootIommuMode::Default), "default");
        EXPECT_STREQ(BootIommuModeName(BootIommuMode::Off), "off");
        EXPECT_STREQ(BootIommuModeName(BootIommuMode::Passthrough), "passthrough");
        EXPECT_STREQ(BootIommuModeName(BootIommuMode::Strict), "strict");
    }

    // 6. Cached BootSafetyPolicyInit + getters.
    {
        BootSafetyPolicyInit("boot=tty hw-safe=1 duetos-hw-probe=1");
        EXPECT_TRUE(BootSafetyPolicyInitialized());
        EXPECT_TRUE(BootIsSafeMode());
        EXPECT_TRUE(BootNoModeset());
        EXPECT_TRUE(BootNoDiskWrite());
        EXPECT_TRUE(BootIsHwProbe());
        EXPECT_EQ(BootIommuPolicy(), BootIommuMode::Off);
        EXPECT_TRUE(BootSafetyPolicyGet().safe_mode);

        BootSafetyPolicyInit("nomodeset iommu=strict");
        EXPECT_FALSE(BootIsSafeMode());
        EXPECT_TRUE(BootNoModeset());
        EXPECT_FALSE(BootNoDiskWrite());
        EXPECT_FALSE(BootIsHwProbe());
        EXPECT_EQ(BootIommuPolicy(), BootIommuMode::Strict);

        BootSafetyPolicyInit(nullptr);
        EXPECT_FALSE(BootIsSafeMode());
        EXPECT_FALSE(BootNoModeset());
        EXPECT_FALSE(BootNoDiskWrite());
        EXPECT_FALSE(BootIsHwProbe());
        EXPECT_EQ(BootIommuPolicy(), BootIommuMode::Default);
    }
}

void TestUefiGopAbove4GAndLoadOptions()
{
    using namespace duetos::boot;

    // 1. DuetosBootInfo validation with >4 GiB 64-bit GOP BAR (e.g. RX 9060 XT / RTX 5070 Ti ReBAR).
    {
        DuetosBootInfo bi = MakeBaseBootInfo();
        bi.fb_phys = 0x0000004000000000ULL; // 256 GiB
        bi.fb_width = 3840u;
        bi.fb_height = 2160u;
        bi.fb_pitch = 3840u * 4u;
        bi.fb_bpp = 32u;
        bi.fb_red_pos = 0u;
        bi.fb_red_size = 8u;
        bi.fb_green_pos = 8u;
        bi.fb_green_size = 8u;
        bi.fb_blue_pos = 16u;
        bi.fb_blue_size = 8u;
        bi.fb_present = 1u;
        bi.fb_pixel_format = kBootFbPixelFormatRgbx;
        bi.flags = kBootInfoFlagGopPresent | kBootInfoFlagGopAbove4G | kBootInfoFlagLoadOptionsCmdline;
        EXPECT_TRUE(ValidateDuetosBootInfo(&bi));

        // Corrupt framebuffer geometries rejected.
        DuetosBootInfo bad = bi;
        bad.fb_phys = 0ULL;
        EXPECT_FALSE(ValidateDuetosBootInfo(&bad));

        bad = bi;
        bad.fb_pitch = bi.fb_width * 4u - 4u;
        EXPECT_FALSE(ValidateDuetosBootInfo(&bad));

        bad = bi;
        bad.fb_bpp = 16u;
        EXPECT_FALSE(ValidateDuetosBootInfo(&bad));

        bad = bi;
        bad.fb_phys = std::numeric_limits<u64>::max() - 4096ULL;
        EXPECT_FALSE(ValidateDuetosBootInfo(&bad));
    }

    // 2. GOP pixel mask decoding & format classification.
    {
        const GopBitMaskChannel r = DecodeGopChannelMask(0x00FF0000u);
        EXPECT_TRUE(r.valid);
        EXPECT_EQ(r.pos, 16u);
        EXPECT_EQ(r.size, 8u);

        EXPECT_FALSE(DecodeGopChannelMask(0u).valid);
        EXPECT_FALSE(DecodeGopChannelMask(0x00FF00FFu).valid); // non-contiguous
        EXPECT_FALSE(DecodeGopChannelMask(0x00000101u).valid);

        const GopPixelLayout rgbx = ClassifyGopPixelFormat(0u, 0u, 0u, 0u, 0u);
        EXPECT_TRUE(rgbx.valid);
        EXPECT_EQ(rgbx.bpp, 32u);
        EXPECT_EQ(rgbx.red_pos, 0u);
        EXPECT_EQ(rgbx.green_pos, 8u);
        EXPECT_EQ(rgbx.blue_pos, 16u);
        EXPECT_EQ(rgbx.format_tag, kBootFbPixelFormatRgbx);

        const GopPixelLayout bgrx = ClassifyGopPixelFormat(1u, 0u, 0u, 0u, 0u);
        EXPECT_TRUE(bgrx.valid);
        EXPECT_EQ(bgrx.bpp, 32u);
        EXPECT_EQ(bgrx.red_pos, 16u);
        EXPECT_EQ(bgrx.green_pos, 8u);
        EXPECT_EQ(bgrx.blue_pos, 0u);
        EXPECT_EQ(bgrx.format_tag, kBootFbPixelFormatBgrx);

        // PixelBitMask 32bpp RGBX and 24bpp packed fallback.
        const GopPixelLayout mask_rgbx = ClassifyGopPixelFormat(2u, 0x000000FFu, 0x0000FF00u, 0x00FF0000u, 0xFF000000u);
        EXPECT_TRUE(mask_rgbx.valid);
        EXPECT_EQ(mask_rgbx.bpp, 32u);
        EXPECT_EQ(mask_rgbx.format_tag, kBootFbPixelFormatRgbx);

        const GopPixelLayout mask_24 = ClassifyGopPixelFormat(2u, 0x00FF0000u, 0x0000FF00u, 0x000000FFu, 0u,
                                                              1024ULL * 768ULL * 3ULL, 1024ULL * 768ULL * 4ULL);
        EXPECT_TRUE(mask_24.valid);
        EXPECT_EQ(mask_24.bpp, 24u);
        EXPECT_EQ(mask_24.format_tag, kBootFbPixelFormatBitMask);

        // Overlapping masks and PixelBltOnly rejected.
        EXPECT_FALSE(ClassifyGopPixelFormat(2u, 0x00FF0000u, 0x000FFF00u, 0x000000FFu, 0u).valid);
        EXPECT_FALSE(ClassifyGopPixelFormat(3u, 0u, 0u, 0u, 0u).valid);
        EXPECT_FALSE(ClassifyGopPixelFormat(99u, 0u, 0u, 0u, 0u).valid);
    }

    // 3. >4 GiB GOP 2 MiB-aligned aperture plans across 4 GiB, 1 GiB, and 512 GiB boundaries.
    {
        // Sub-4 GiB standard UEFI GOP.
        const GopAperturePlan lo = ComputeGopAperturePlan(0x80000000ULL, 1024u, 768u, 4096u, 32u, 0x400000ULL);
        EXPECT_TRUE(lo.valid);
        EXPECT_FALSE(lo.above_4gib);
        EXPECT_FALSE(lo.needs_high_map);
        EXPECT_EQ(lo.fb_phys, 0x80000000ULL);
        EXPECT_EQ(lo.fb_bytes, 1024ULL * 768ULL * 4ULL);

        // 256 GiB 64-bit BAR (4K 3840x2160x32 = 33,177,600 bytes -> 16 x 2 MiB pages).
        const GopAperturePlan hi =
            ComputeGopAperturePlan(0x0000004000000000ULL, 3840u, 2160u, 3840u * 4u, 32u, 64ULL * 1024ULL * 1024ULL);
        EXPECT_TRUE(hi.valid);
        EXPECT_TRUE(hi.above_4gib);
        EXPECT_TRUE(hi.needs_high_map);
        EXPECT_EQ(hi.fb_phys, 0x0000004000000000ULL);
        EXPECT_EQ(hi.map_aligned_base, 0x0000004000000000ULL);
        EXPECT_EQ(hi.page_count_2m, 16u);
        EXPECT_EQ(hi.pd_span_count, 1u);
        EXPECT_EQ(hi.pdpt_span_count, 1u);

        // Straddling a 1 GiB PD boundary above 4 GiB.
        const GopAperturePlan cross_1g =
            ComputeGopAperturePlan(0x00000003FFE00000ULL, 1920u, 1080u, 1920u * 4u, 32u, 16ULL * 1024ULL * 1024ULL);
        EXPECT_TRUE(cross_1g.valid);
        EXPECT_TRUE(cross_1g.above_4gib);
        EXPECT_TRUE(cross_1g.needs_high_map);
        EXPECT_EQ(cross_1g.pd_span_count, 2u);
        EXPECT_EQ(cross_1g.pdpt_span_count, 1u);

        // Straddling the 4 GiB boundary: high map starts cleanly at 4 GiB.
        const GopAperturePlan cross_4g =
            ComputeGopAperturePlan(0x00000000FFE00000ULL, 1920u, 1080u, 1920u * 4u, 32u, 16ULL * 1024ULL * 1024ULL);
        EXPECT_TRUE(cross_4g.valid);
        EXPECT_TRUE(cross_4g.above_4gib);
        EXPECT_TRUE(cross_4g.needs_high_map);
        EXPECT_EQ(cross_4g.map_aligned_base, kFourGiB);

        // Straddling a 512 GiB PML4 boundary (PML4[0] -> PML4[1]).
        const GopAperturePlan cross_512g =
            ComputeGopAperturePlan(0x0000007FFFE00000ULL, 1920u, 1080u, 1920u * 4u, 32u, 16ULL * 1024ULL * 1024ULL);
        EXPECT_TRUE(cross_512g.valid);
        EXPECT_EQ(cross_512g.pdpt_span_count, 2u);
        EXPECT_EQ(cross_512g.pd_span_count, 2u);

        // Reject reported size too small, overflow, and >= 128 TiB.
        EXPECT_FALSE(ComputeGopAperturePlan(0x4000000000ULL, 1920u, 1080u, 1920u * 4u, 32u, 1024ULL).valid);
        EXPECT_FALSE(ComputeGopAperturePlan(0x0000800000000000ULL, 1024u, 768u, 4096u, 32u, 0ULL).valid);
        EXPECT_FALSE(
            ComputeGopAperturePlan(std::numeric_limits<u64>::max() - 4096ULL, 1024u, 768u, 4096u, 32u, 0ULL).valid);
        EXPECT_FALSE(ComputeGopAperturePlan(0x80000000ULL, 16384u, 16384u, 16384u * 4u, 32u, 0ULL).valid);
    }

    // 4. GOP multi-mode selection scorer.
    {
        const u64 blt_only = ScoreGopModeCandidate(1920u, 1080u, 1920u, 3u, 0u, 0u, 0u, 0u);
        const u64 tiny_mode = ScoreGopModeCandidate(320u, 200u, 320u, 1u, 0u, 0u, 0u, 0u);
        const u64 hd_rgbx = ScoreGopModeCandidate(1920u, 1080u, 1920u, 0u, 0u, 0u, 0u, 0u);
        const u64 hd_bgrx = ScoreGopModeCandidate(1920u, 1080u, 1920u, 1u, 0u, 0u, 0u, 0u);
        const u64 uhd_4k = ScoreGopModeCandidate(3840u, 2160u, 3840u, 1u, 0u, 0u, 0u, 0u);
        const u64 over_5k = ScoreGopModeCandidate(5120u, 2880u, 5120u, 1u, 0u, 0u, 0u, 0u);
        const u64 bad_overflow = ScoreGopModeCandidate(1024u, 768u, 0x50000000u, 1u, 0u, 0u, 0u, 0u);

        EXPECT_EQ(blt_only, 0ULL);
        EXPECT_EQ(bad_overflow, 0ULL);
        EXPECT_TRUE(tiny_mode > 0ULL);
        EXPECT_TRUE(hd_rgbx > tiny_mode);
        EXPECT_TRUE(hd_bgrx > hd_rgbx);
        EXPECT_TRUE(uhd_4k > hd_bgrx);
        EXPECT_TRUE(uhd_4k > over_5k); // <= 3840x2160 preferred over >4K
    }

    // 5. UEFI LoadedImage->LoadOptions UTF-16LE -> bounded ASCII conversion.
    {
        char out[64]{};
        const u16 bom_opts[] = {0xFEFFu, ' ', ' ', 'b', 'o', 'o', 't', '=', 't',  't',  'y', '\t',   'h',
                                'w',     '-', 's', 'a', 'f', 'e', '=', '1', '\r', '\n', ' ', 0x0000u};
        const u32 n = ConvertUefiLoadOptionsToAscii(bom_opts, static_cast<u32>(sizeof(bom_opts)), out,
                                                    static_cast<u32>(sizeof(out)));
        EXPECT_EQ(n, 18u);
        EXPECT_STREQ(out, "boot=tty hw-safe=1");

        // Non-ASCII code units are skipped cleanly; embedded NUL stops conversion.
        const u16 mixed[] = {'n', 'o', 0x2603u, 'm', 'o', 'd', 'e', 's', 'e', 't', 0u, 'x', 'y'};
        const u32 n2 =
            ConvertUefiLoadOptionsToAscii(mixed, static_cast<u32>(sizeof(mixed)), out, static_cast<u32>(sizeof(out)));
        EXPECT_EQ(n2, 9u);
        EXPECT_STREQ(out, "nomodeset");

        // Bounded truncation to cap - 1 with trailing NUL.
        char small[8]{};
        const u16 long_opt[] = {'d', 'u', 'e', 't', 'o', 's', '-', 'h', 'w', '-', 'p', 'r', 'o', 'b', 'e', '=', '1'};
        const u32 n3 = ConvertUefiLoadOptionsToAscii(long_opt, static_cast<u32>(sizeof(long_opt)), small,
                                                     static_cast<u32>(sizeof(small)));
        EXPECT_EQ(n3, 7u);
        EXPECT_STREQ(small, "duetos-");

        // Empty / whitespace-only / odd-byte-length fallback returns 0.
        const u16 spaces[] = {' ', '\t', '\r', '\n'};
        EXPECT_EQ(
            ConvertUefiLoadOptionsToAscii(spaces, static_cast<u32>(sizeof(spaces)), out, static_cast<u32>(sizeof(out))),
            0u);
        EXPECT_STREQ(out, "");
        EXPECT_EQ(ConvertUefiLoadOptionsToAscii(nullptr, 16u, out, static_cast<u32>(sizeof(out))), 0u);
        EXPECT_EQ(ConvertUefiLoadOptionsToAscii(spaces, 1u, out, static_cast<u32>(sizeof(out))), 0u);
    }
}

void TestFramebufferPackingValidationPatAndHiDpi()
{
    using namespace duetos::drivers::video;

    // 1. BGRX (R=16/8, G=8/8, B=0/8).
    {
        const FramebufferColorLayout bgrx = FramebufferMakeColorLayout(32u, 16u, 8u, 8u, 8u, 0u, 8u);
        EXPECT_TRUE(bgrx.is_native_bgrx);
        EXPECT_TRUE(FramebufferColorLayoutValid(bgrx));
        EXPECT_EQ(FramebufferPackColor(0x00FF0000U, bgrx), 0x00FF0000U);
        EXPECT_EQ(FramebufferPackColor(0x0000FF00U, bgrx), 0x0000FF00U);
        EXPECT_EQ(FramebufferPackColor(0x000000FFU, bgrx), 0x000000FFU);
        EXPECT_EQ(FramebufferPackColor(0xFF123456U, bgrx), 0x00123456U);
        EXPECT_EQ(FramebufferUnpackColor(0x00123456U, bgrx), 0x00123456U);
    }

    // 2. RGBX (R=0/8, G=8/8, B=16/8): red & blue swap cleanly and round-trip.
    {
        const FramebufferColorLayout rgbx = FramebufferMakeColorLayout(32u, 0u, 8u, 8u, 8u, 16u, 8u);
        EXPECT_FALSE(rgbx.is_native_bgrx);
        EXPECT_TRUE(FramebufferColorLayoutValid(rgbx));
        EXPECT_EQ(FramebufferPackColor(0x00FF0000U, rgbx), 0x000000FFU);
        EXPECT_EQ(FramebufferPackColor(0x0000FF00U, rgbx), 0x0000FF00U);
        EXPECT_EQ(FramebufferPackColor(0x000000FFU, rgbx), 0x00FF0000U);
        const u32 packed = FramebufferPackColor(0x00123456U, rgbx);
        EXPECT_EQ(packed, 0x00563412U);
        EXPECT_EQ(FramebufferUnpackColor(packed, rgbx), 0x00123456U);
    }

    // 3. 24-bit packed fallback (BGR24 and RGB24).
    {
        const FramebufferColorLayout bgr24 = FramebufferMakeColorLayout(24u, 16u, 8u, 8u, 8u, 0u, 8u);
        const FramebufferColorLayout rgb24 = FramebufferMakeColorLayout(24u, 0u, 8u, 8u, 8u, 16u, 8u);
        EXPECT_FALSE(bgr24.is_native_bgrx);
        EXPECT_TRUE(FramebufferColorLayoutValid(bgr24));
        EXPECT_TRUE(FramebufferColorLayoutValid(rgb24));

        const u32 p_bgr24 = FramebufferPackColor(0x00AABBCCU, bgr24);
        EXPECT_EQ(p_bgr24, 0x00AABBCCU);
        EXPECT_EQ(FramebufferUnpackColor(p_bgr24, bgr24), 0x00AABBCCU);

        const u32 p_rgb24 = FramebufferPackColor(0x00AABBCCU, rgb24);
        EXPECT_EQ(p_rgb24, 0x00CCBBAAU);
        EXPECT_EQ(FramebufferUnpackColor(p_rgb24, rgb24), 0x00AABBCCU);
    }

    // 4. Arbitrary 32-bit masks: 10-bit RGB10A2 and 565-in-32.
    {
        const FramebufferColorLayout rgb10 = FramebufferMakeColorLayout(32u, 20u, 10u, 10u, 10u, 0u, 10u);
        EXPECT_TRUE(FramebufferColorLayoutValid(rgb10));
        EXPECT_EQ(FramebufferPackColor(0x00FF0000U, rgb10), 0x3FF00000U);
        EXPECT_EQ(FramebufferPackColor(0x0000FF00U, rgb10), 0x000FFC00U);
        EXPECT_EQ(FramebufferPackColor(0x000000FFU, rgb10), 0x000003FFU);
        EXPECT_EQ(FramebufferUnpackColor(FramebufferPackColor(0x00A45C19U, rgb10), rgb10), 0x00A45C19U);

        const FramebufferColorLayout rgb565 = FramebufferMakeColorLayout(32u, 11u, 5u, 5u, 6u, 0u, 5u);
        EXPECT_TRUE(FramebufferColorLayoutValid(rgb565));
        EXPECT_EQ(FramebufferPackColor(0x00FFFFFFU, rgb565), 0x0000FFFFU);
        EXPECT_EQ(FramebufferUnpackColor(0x0000FFFFU, rgb565), 0x00FFFFFFU);
        EXPECT_EQ(FramebufferPackColor(0x00000000U, rgb565), 0x00000000U);
        EXPECT_EQ(FramebufferUnpackColor(0x00000000U, rgb565), 0x00000000U);

        // Invalid layouts rejected (overlap, out-of-range shift, bad bpp).
        EXPECT_FALSE(FramebufferColorLayoutValid({32u, 16u, 8u, 12u, 8u, 0u, 8u, false}));
        EXPECT_FALSE(FramebufferColorLayoutValid({32u, 28u, 8u, 8u, 8u, 0u, 8u, false}));
        EXPECT_FALSE(FramebufferColorLayoutValid({24u, 20u, 8u, 8u, 8u, 0u, 8u, false}));
        EXPECT_FALSE(FramebufferColorLayoutValid({16u, 11u, 5u, 5u, 6u, 0u, 5u, false}));
    }

    // 5. >4 GiB geometry validation & overflow rejection.
    {
        const FramebufferGeometryValidation ok_hi =
            ValidateFramebufferGeometry(0x0000004000000000ULL, 3840u, 2160u, 3840u * 4u, 32u);
        EXPECT_TRUE(ok_hi.valid);
        EXPECT_TRUE(ok_hi.above_4gib);
        EXPECT_EQ(ok_hi.bytes_per_pixel, 4u);
        EXPECT_EQ(ok_hi.total_bytes, 3840ULL * 2160ULL * 4ULL);

        const FramebufferGeometryValidation ok_24 =
            ValidateFramebufferGeometry(0x0000000100000000ULL, 1920u, 1080u, 1920u * 3u, 24u);
        EXPECT_TRUE(ok_24.valid);
        EXPECT_TRUE(ok_24.above_4gib);
        EXPECT_EQ(ok_24.bytes_per_pixel, 3u);
        EXPECT_EQ(ok_24.total_bytes, 1920ULL * 1080ULL * 3ULL);

        // Overflow and invalid cases.
        EXPECT_FALSE(ValidateFramebufferGeometry(0ULL, 1024u, 768u, 4096u, 32u).valid);
        EXPECT_FALSE(ValidateFramebufferGeometry(0xFD000000ULL, 0u, 768u, 4096u, 32u).valid);
        EXPECT_FALSE(ValidateFramebufferGeometry(0xFD000000ULL, 1024u, 0u, 4096u, 32u).valid);
        EXPECT_FALSE(ValidateFramebufferGeometry(0xFD000000ULL, 1024u, 768u, 4092u, 32u).valid);
        EXPECT_FALSE(ValidateFramebufferGeometry(0xFD000000ULL, 1024u, 768u, 4098u, 32u).valid);
        EXPECT_FALSE(ValidateFramebufferGeometry(0xFD000000ULL, 1024u, 768u, 2048u, 16u).valid);
        // u32 width * 4 wraparound attempt: 0x40000001 * 4 == 4 in 32-bit, must reject in 64-bit!
        EXPECT_FALSE(ValidateFramebufferGeometry(0xFD000000ULL, 0x40000001u, 1u, 16u, 32u).valid);
        // pitch * height overflow / arena cap exceed.
        EXPECT_FALSE(ValidateFramebufferGeometry(0xFD000000ULL, 1024u, 0xFFFFFFFFu, 0xFFFFFFFCu, 32u).valid);
        EXPECT_FALSE(ValidateFramebufferGeometry(0xFD000000ULL, 10000u, 10000u, 40000u, 32u).valid);
        // Physical address wraparound and >52-bit PA rejection.
        EXPECT_FALSE(ValidateFramebufferGeometry(0xFFFFFFFFFFFF0000ULL, 1024u, 768u, 4096u, 32u).valid);
        EXPECT_FALSE(ValidateFramebufferGeometry(0x0010000000000000ULL, 1024u, 768u, 4096u, 32u).valid);
    }

    // 6. PAT Write-Combining encoding & PTE flag mapping.
    {
        constexpr u64 kResetPat = 0x0007040600070406ULL;
        EXPECT_EQ(PatDecodeSlot(kResetPat, 0u), kPatTypeWb);
        EXPECT_EQ(PatDecodeSlot(kResetPat, 2u), kPatTypeUcMinus);
        EXPECT_EQ(PatDecodeSlot(kResetPat, kPatWcSlotIndex), kPatTypeUcMinus);
        EXPECT_EQ(PatFindWcSlot(kResetPat), 0xFFu);

        const u64 updated = PatEncodeSlot(kResetPat, kPatWcSlotIndex, kPatTypeWc);
        EXPECT_EQ(PatDecodeSlot(updated, kPatWcSlotIndex), kPatTypeWc);
        EXPECT_EQ(PatDecodeSlot(updated, 0u), kPatTypeWb);
        EXPECT_EQ(PatDecodeSlot(updated, 1u), kPatTypeWt);
        EXPECT_EQ(PatDecodeSlot(updated, 2u), kPatTypeUcMinus);
        EXPECT_EQ(PatDecodeSlot(updated, 3u), kPatTypeUc);
        EXPECT_EQ(PatDecodeSlot(updated, 7u), kPatTypeUc);
        EXPECT_EQ(PatFindWcSlot(updated), kPatWcSlotIndex);

        // PA6 = PAT(1<<7) | PCD(1<<4), PWT(1<<3) == 0.
        EXPECT_EQ(PatSlotToPteFlags4K(kPatWcSlotIndex), (1ULL << 7) | (1ULL << 4));
        EXPECT_EQ(PatSlotToPteFlags4K(0u), 0ULL);
        EXPECT_EQ(PatSlotToPteFlags4K(1u), 1ULL << 3);
        EXPECT_EQ(PatSlotToPteFlags4K(7u), (1ULL << 7) | (1ULL << 4) | (1ULL << 3));
    }

    // 7. HiDPI integer UI scale threshold (<2200 -> 1, >=2200 -> 2).
    {
        EXPECT_EQ(FramebufferComputeDpiScale(0u), 1u);
        EXPECT_EQ(FramebufferComputeDpiScale(1024u), 1u);
        EXPECT_EQ(FramebufferComputeDpiScale(1920u), 1u);
        EXPECT_EQ(FramebufferComputeDpiScale(2199u), 1u);
        EXPECT_EQ(FramebufferComputeDpiScale(2200u), 2u);
        EXPECT_EQ(FramebufferComputeDpiScale(2560u), 2u);
        EXPECT_EQ(FramebufferComputeDpiScale(3840u), 2u);
        EXPECT_EQ(FramebufferComputeDpiScale(7680u), 2u);
    }
}

} // namespace

int main()
{
    TestCmdlineHelpers();
    TestBootSafetyPolicy();
    TestUefiGopAbove4GAndLoadOptions();
    TestFramebufferPackingValidationPatAndHiDpi();
    return ::duetos_host_test::finish_main("test_gop_cmdline_wave23");
}
