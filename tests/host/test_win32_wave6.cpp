// test_win32_wave6.cpp — Host unit tests for Wave 6 Slice 4 Win32 primitives:
//   1. Kernel registry change-notification matcher (registry_watch.h).
//   2. Caret blink time validation, compositor interval clamping, and phase math (widget.h).
//   3. GDI DIB 16bpp BI_RGB (5-5-5) + BI_BITFIELDS (5-6-5) unpack/pack & header parsing
//      (gdi_dib.h + userland/libs/gdi32_32/gdi32_32_dib.h).

#include "host_test_helper.h"

#include <cstdint>

#include "drivers/video/widget.h"
#include "subsystems/win32/gdi_dib.h"
#include "subsystems/win32/registry_watch.h"
#include "../../userland/libs/gdi32_32/gdi32_32_dib.h"

namespace
{

using namespace duetos::subsystems::win32;
using namespace duetos::subsystems::win32::registry;
using namespace duetos::drivers::video;

constexpr duetos::u64 kHklm = 0x80000002ULL;
constexpr duetos::u64 kHkcu = 0x80000001ULL;
constexpr duetos::u64 kHkcr = 0x80000000ULL;

void WriteLe16(std::uint8_t* dst, std::uint16_t v)
{
    dst[0] = static_cast<std::uint8_t>(v & 0xFFu);
    dst[1] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
}

void WriteLe32(std::uint8_t* dst, std::uint32_t v)
{
    dst[0] = static_cast<std::uint8_t>(v & 0xFFu);
    dst[1] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[2] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    dst[3] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
}

void TestRegistryWatchValidation()
{
    EXPECT_FALSE(RegistryNotifyFilterValid(0u));
    EXPECT_TRUE(RegistryNotifyFilterValid(kRegNotifyChangeName));
    EXPECT_TRUE(RegistryNotifyFilterValid(kRegNotifyChangeAttributes));
    EXPECT_TRUE(RegistryNotifyFilterValid(kRegNotifyChangeLastSet));
    EXPECT_TRUE(RegistryNotifyFilterValid(kRegNotifyChangeSecurity));
    EXPECT_TRUE(RegistryNotifyFilterValid(kRegNotifyValidMask));
    EXPECT_FALSE(RegistryNotifyFilterValid(0x10u));
    EXPECT_FALSE(RegistryNotifyFilterValid(kRegNotifyChangeLastSet | 0x10u));
    EXPECT_FALSE(RegistryNotifyFilterValid(0xFFFFFFFFu));

    EXPECT_TRUE(RegistryNotifyFlagsValid(0u));
    EXPECT_TRUE(RegistryNotifyFlagsValid(kRegNotifyFlagWatchSubtree));
    EXPECT_TRUE(RegistryNotifyFlagsValid(kRegNotifyFlagAsync));
    EXPECT_TRUE(RegistryNotifyFlagsValid(kRegNotifyFlagWatchSubtree | kRegNotifyFlagAsync));
    EXPECT_FALSE(RegistryNotifyFlagsValid(0x4u));
    EXPECT_FALSE(RegistryNotifyFlagsValid(1ULL << 32));
}

void TestRegistryWatchMatching()
{
    // Exact match + case-insensitivity (non-subtree).
    EXPECT_TRUE(RegistryWatchMatches(kHklm, "Software\\Microsoft", false, kRegNotifyChangeLastSet, kHklm,
                                     "SOFTWARE\\microsoft", kRegNotifyChangeLastSet));

    // Leading / trailing backslashes normalized away.
    EXPECT_TRUE(RegistryWatchMatches(kHklm, "\\Software\\Microsoft\\", false, kRegNotifyChangeLastSet, kHklm,
                                     "Software\\Microsoft", kRegNotifyChangeLastSet));
    EXPECT_TRUE(RegistryWatchMatches(kHklm, "Software\\Microsoft", false, kRegNotifyChangeLastSet, kHklm,
                                     "\\SOFTWARE\\Microsoft\\", kRegNotifyChangeLastSet));

    // Non-subtree rejects children and grandchildren.
    EXPECT_FALSE(RegistryWatchMatches(kHklm, "Software", false, kRegNotifyChangeLastSet, kHklm, "Software\\Microsoft",
                                      kRegNotifyChangeLastSet));
    EXPECT_FALSE(RegistryWatchMatches(kHklm, "Software", false, kRegNotifyChangeLastSet, kHklm,
                                      "Software\\Microsoft\\Windows", kRegNotifyChangeLastSet));

    // Subtree matches self, direct child, and grandchild (case-insensitive).
    EXPECT_TRUE(
        RegistryWatchMatches(kHklm, "Software", true, kRegNotifyChangeName, kHklm, "SOFTWARE", kRegNotifyChangeName));
    EXPECT_TRUE(RegistryWatchMatches(kHklm, "Software", true, kRegNotifyChangeName, kHklm, "SOFTWARE\\Microsoft",
                                     kRegNotifyChangeName));
    EXPECT_TRUE(RegistryWatchMatches(kHklm, "Software\\", true, kRegNotifyChangeName, kHklm,
                                     "\\software\\Microsoft\\Windows NT\\CurrentVersion\\", kRegNotifyChangeName));

    // Prefix collision MUST NOT match ("Software" vs "Software2").
    EXPECT_FALSE(
        RegistryWatchMatches(kHklm, "Software", true, kRegNotifyChangeName, kHklm, "Software2", kRegNotifyChangeName));
    EXPECT_FALSE(RegistryWatchMatches(kHklm, "Software", true, kRegNotifyChangeName, kHklm, "Software2\\Microsoft",
                                      kRegNotifyChangeName));

    // Parent mutation must NOT fire a child watch.
    EXPECT_FALSE(RegistryWatchMatches(kHklm, "Software\\Microsoft", true, kRegNotifyChangeLastSet, kHklm, "Software",
                                      kRegNotifyChangeLastSet));

    // Predefined hive-root ("", nullptr, "\\\\") subtree vs non-subtree.
    EXPECT_TRUE(RegistryWatchMatches(kHkcu, "", true, kRegNotifyChangeLastSet, kHkcu, "Volatile Environment",
                                     kRegNotifyChangeLastSet));
    EXPECT_TRUE(RegistryWatchMatches(kHkcu, nullptr, true, kRegNotifyChangeLastSet, kHkcu, "Software\\Valve\\Steam",
                                     kRegNotifyChangeLastSet));
    EXPECT_TRUE(RegistryWatchMatches(kHkcu, "\\\\", true, kRegNotifyChangeLastSet, kHkcu, "", kRegNotifyChangeLastSet));
    EXPECT_FALSE(RegistryWatchMatches(kHkcu, "", false, kRegNotifyChangeLastSet, kHkcu, "Volatile Environment",
                                      kRegNotifyChangeLastSet));
    EXPECT_TRUE(RegistryWatchMatches(kHkcu, "", false, kRegNotifyChangeName, kHkcu, "", kRegNotifyChangeName));

    // Filter bitmask matching (NAME / ATTRIBUTES / LAST_SET / SECURITY).
    EXPECT_FALSE(RegistryWatchMatches(kHklm, "Software", true, kRegNotifyChangeName, kHklm, "Software",
                                      kRegNotifyChangeLastSet));
    EXPECT_FALSE(RegistryWatchMatches(kHklm, "Software", true, kRegNotifyChangeAttributes, kHklm, "Software",
                                      kRegNotifyChangeSecurity));
    EXPECT_TRUE(RegistryWatchMatches(kHklm, "Software", true, kRegNotifyChangeName | kRegNotifyChangeLastSet, kHklm,
                                     "Software\\Microsoft", kRegNotifyChangeLastSet));
    EXPECT_TRUE(RegistryWatchMatches(kHklm, "Software", false, kRegNotifyChangeSecurity, kHklm, "Software",
                                     kRegNotifyChangeSecurity));
    EXPECT_FALSE(RegistryWatchMatches(kHklm, "Software", true, kRegNotifyValidMask, kHklm, "Software", 0u));

    // Wrong hive root rejected even with identical path and filter.
    EXPECT_FALSE(RegistryWatchMatches(kHklm, "Software", true, kRegNotifyChangeLastSet, kHkcu, "Software",
                                      kRegNotifyChangeLastSet));
    EXPECT_FALSE(RegistryWatchMatches(kHkcr, "", true, kRegNotifyValidMask, kHklm, "CLSID", kRegNotifyChangeName));
}

void TestCaretBlinkPolicy()
{
    static_assert(kCaretBlinkDefaultMs == 500u, "default caret blink time must be 500 ms");

    // Validation: 0 rejected; 1..INFINITE accepted.
    const struct
    {
        duetos::u32 msec;
        bool valid;
    } kValidCases[] = {
        {0u, false},
        {1u, true},
        {500u, true},
        {kCaretBlinkInfiniteMs, true},
    };
    for (const auto& tc : kValidCases)
        EXPECT_EQ(CaretBlinkTimeValid(tc.msec), tc.valid);

    // Compositor timer clamping prevents divide-by-zero / starvation while
    // mapping INFINITE to 0 (solid non-blinking caret).
    const struct
    {
        duetos::u32 msec;
        duetos::u32 expected_interval;
    } kClampCases[] = {
        {1u, kCaretBlinkMinTimerMs},     {49u, kCaretBlinkMinTimerMs}, {50u, 50u}, {500u, 500u}, {5000u, 5000u},
        {60000u, kCaretBlinkMaxTimerMs}, {kCaretBlinkInfiniteMs, 0u},
    };
    for (const auto& tc : kClampCases)
        EXPECT_EQ(CaretBlinkCompositorIntervalMs(tc.msec), tc.expected_interval);

    // Phase evaluation: normal toggling at 500 ms half-period, tiny clamp,
    // INFINITE solid caret, and defensive non-underflow when now < start.
    const struct
    {
        duetos::u64 now_ms;
        duetos::u64 phase_start_ms;
        duetos::u32 blink_ms;
        bool expected_visible;
    } kPhaseCases[] = {
        {1000u, 1000u, 500u, true},
        {1499u, 1000u, 500u, true},
        {1500u, 1000u, 500u, false},
        {1999u, 1000u, 500u, false},
        {2000u, 1000u, 500u, true},
        {0u, 0u, 1u, true},
        {49u, 0u, 1u, true},
        {50u, 0u, 1u, false},
        {100u, 0u, 1u, true},
        {0u, 0u, kCaretBlinkInfiniteMs, true},
        {999999u, 0u, kCaretBlinkInfiniteMs, true},
        {100u, 500u, 500u, true},
    };
    for (const auto& tc : kPhaseCases)
        EXPECT_EQ(CaretBlinkVisibleAt(tc.now_ms, tc.phase_start_ms, tc.blink_ms), tc.expected_visible);
}

void TestDibFormatWordValidation()
{
    DibPixelFormat fmt{};

    EXPECT_TRUE(DibDecodeFormatWord(16u, &fmt));
    EXPECT_EQ(fmt.bpp, 16u);
    EXPECT_FALSE(fmt.rgb565);

    EXPECT_TRUE(DibDecodeFormatWord(16u | kDibFormatRgb565Flag, &fmt));
    EXPECT_EQ(fmt.bpp, 16u);
    EXPECT_TRUE(fmt.rgb565);

    EXPECT_TRUE(DibDecodeFormatWord(24u, &fmt));
    EXPECT_EQ(fmt.bpp, 24u);
    EXPECT_FALSE(fmt.rgb565);

    EXPECT_TRUE(DibDecodeFormatWord(32u, &fmt));
    EXPECT_EQ(fmt.bpp, 32u);
    EXPECT_FALSE(fmt.rgb565);

    // Fail closed: RGB565 flag on non-16bpp rejected.
    EXPECT_FALSE(DibDecodeFormatWord(24u | kDibFormatRgb565Flag, &fmt));
    EXPECT_FALSE(DibDecodeFormatWord(32u | kDibFormatRgb565Flag, &fmt));

    // Fail closed: unknown flag bits, upper 32-bit garbage, unsupported bpp, null out.
    EXPECT_FALSE(DibDecodeFormatWord(16u | 0x20000u, &fmt));
    EXPECT_FALSE(DibDecodeFormatWord((1ULL << 32) | 16u, &fmt));
    EXPECT_FALSE(DibDecodeFormatWord(8u, &fmt));
    EXPECT_FALSE(DibDecodeFormatWord(0u, &fmt));
    EXPECT_FALSE(DibDecodeFormatWord(16u, nullptr));
}

void TestDibRgb565And555PixelMath()
{
    // BI_BITFIELDS 5-6-5 edge colors with high-bit replication.
    const struct
    {
        duetos::u16 packed;
        duetos::u32 expected_rgb;
    } kRgb565Cases[] = {
        {0x0000u, 0x000000u},
        {0xFFFFu, 0xFFFFFFu},
        {0xF800u, 0xFF0000u},
        {0x07E0u, 0x00FF00u},
        {0x001Fu, 0x0000FFu},
        // Mid-tone check: r5=16 -> 0x84, g6=32 -> 0x82, b5=16 -> 0x84.
        {0x8410u, 0x848284u},
    };
    for (const auto& tc : kRgb565Cases)
        EXPECT_EQ(DibUnpackRgb565(tc.packed), tc.expected_rgb);

    // BI_RGB 5-5-5 edge colors with high-bit replication (X1 bit ignored).
    const struct
    {
        duetos::u16 packed;
        duetos::u32 expected_rgb;
    } kRgb555Cases[] = {
        {0x0000u, 0x000000u}, {0x7FFFu, 0xFFFFFFu}, {0xFFFFu, 0xFFFFFFu},
        {0x7C00u, 0xFF0000u}, {0x03E0u, 0x00FF00u}, {0x001Fu, 0x0000FFu},
    };
    for (const auto& tc : kRgb555Cases)
        EXPECT_EQ(DibUnpackRgb555(tc.packed), tc.expected_rgb);

    // Exhaustive bit-exact round-trip across every 16-bit 5-6-5 value.
    for (duetos::u32 v = 0u; v <= 0xFFFFu; ++v)
    {
        const duetos::u16 src = static_cast<duetos::u16>(v);
        const duetos::u32 rgb = DibUnpackRgb565(src);
        EXPECT_EQ(rgb & 0xFF000000u, 0u);
        EXPECT_EQ(DibPackRgb565(rgb), src);
    }

    // Exhaustive bit-exact round-trip across every 15-bit 5-5-5 value.
    for (duetos::u32 v = 0u; v <= 0x7FFFu; ++v)
    {
        const duetos::u16 src = static_cast<duetos::u16>(v);
        const duetos::u32 rgb = DibUnpackRgb555(src);
        EXPECT_EQ(rgb & 0xFF000000u, 0u);
        EXPECT_EQ(DibPackRgb555(rgb), src);
    }

    // Row-level unpack/pack round-trips for 5-6-5, 5-5-5, 24bpp, and 32bpp.
    {
        const duetos::u16 in565[5] = {0x0000u, 0xF800u, 0x07E0u, 0x001Fu, 0xFFFFu};
        duetos::u8 raw_in[10] = {};
        for (duetos::u32 i = 0u; i < 5u; ++i)
            WriteLe16(raw_in + i * 2u, in565[i]);

        duetos::u32 px[5] = {};
        DibUnpackRow(raw_in, px, 5u, 16u, /*rgb565=*/true);
        EXPECT_EQ(px[0], 0x000000u);
        EXPECT_EQ(px[1], 0xFF0000u);
        EXPECT_EQ(px[2], 0x00FF00u);
        EXPECT_EQ(px[3], 0x0000FFu);
        EXPECT_EQ(px[4], 0xFFFFFFu);

        duetos::u8 raw_out[10] = {};
        DibPackRow(px, raw_out, 5u, 16u, /*rgb565=*/true);
        for (duetos::u32 i = 0u; i < 10u; ++i)
            EXPECT_EQ(raw_out[i], raw_in[i]);
    }
    {
        const duetos::u16 in555[4] = {0x0000u, 0x7C00u, 0x03E0u, 0x7FFFu};
        duetos::u8 raw_in[8] = {};
        for (duetos::u32 i = 0u; i < 4u; ++i)
            WriteLe16(raw_in + i * 2u, in555[i]);

        duetos::u32 px[4] = {};
        DibUnpackRow(raw_in, px, 4u, 16u, /*rgb565=*/false);
        EXPECT_EQ(px[0], 0x000000u);
        EXPECT_EQ(px[1], 0xFF0000u);
        EXPECT_EQ(px[2], 0x00FF00u);
        EXPECT_EQ(px[3], 0xFFFFFFu);

        duetos::u8 raw_out[8] = {};
        DibPackRow(px, raw_out, 4u, 16u, /*rgb565=*/false);
        for (duetos::u32 i = 0u; i < 8u; ++i)
            EXPECT_EQ(raw_out[i], raw_in[i]);
    }
    {
        const duetos::u32 px[2] = {0x123456u, 0xABCDEFu};
        duetos::u8 row32[8] = {};
        DibPackRow(px, row32, 2u, 32u, false);
        EXPECT_EQ(row32[0], 0x56u);
        EXPECT_EQ(row32[1], 0x34u);
        EXPECT_EQ(row32[2], 0x12u);
        EXPECT_EQ(row32[3], 0xFFu);

        duetos::u32 round32[2] = {};
        DibUnpackRow(row32, round32, 2u, 32u, false);
        EXPECT_EQ(round32[0], px[0]);
        EXPECT_EQ(round32[1], px[1]);

        duetos::u8 row24[6] = {};
        DibPackRow(px, row24, 2u, 24u, false);
        duetos::u32 round24[2] = {};
        DibUnpackRow(row24, round24, 2u, 24u, false);
        EXPECT_EQ(round24[0], px[0]);
        EXPECT_EQ(round24[1], px[1]);
    }
}

void TestGdi32BitfieldsHeaderParsing()
{
    std::uint8_t bmi[52] = {};
    int w = 0;
    int h = 0;
    unsigned bpp = 0u;
    unsigned flags = 0u;

    // 16bpp BI_RGB => accepted, flags == 0.
    WriteLe32(bmi + 0, 40u);
    WriteLe32(bmi + 4, 64u);
    WriteLe32(bmi + 8, static_cast<std::uint32_t>(-32));
    WriteLe16(bmi + 14, 16u);
    WriteLe32(bmi + 16, GDI32_BI_RGB);
    EXPECT_EQ(gdi32_dib_header_ex(bmi, &w, &h, &bpp, &flags), 1);
    EXPECT_EQ(w, 64);
    EXPECT_EQ(h, -32);
    EXPECT_EQ(bpp, 16u);
    EXPECT_EQ(flags, 0u);

    // 16bpp BI_BITFIELDS with {0xF800, 0x07E0, 0x001F} => accepted, RGB565 flag set.
    WriteLe32(bmi + 16, GDI32_BI_BITFIELDS);
    WriteLe32(bmi + 40, kDibMask565R);
    WriteLe32(bmi + 44, kDibMask565G);
    WriteLe32(bmi + 48, kDibMask565B);
    EXPECT_EQ(gdi32_dib_header_ex(bmi, &w, &h, &bpp, &flags), 1);
    EXPECT_EQ(bpp, 16u);
    EXPECT_EQ(flags, GDI32_DIB_FMT_RGB565);
    EXPECT_EQ(flags, kDibFormatRgb565Flag);

    // 16bpp BI_BITFIELDS with explicit 5-5-5 masks => accepted, flags == 0.
    WriteLe32(bmi + 40, 0x7C00u);
    WriteLe32(bmi + 44, 0x03E0u);
    WriteLe32(bmi + 48, 0x001Fu);
    EXPECT_EQ(gdi32_dib_header_ex(bmi, &w, &h, &bpp, &flags), 1);
    EXPECT_EQ(bpp, 16u);
    EXPECT_EQ(flags, 0u);

    // Unsupported arbitrary bitfields masks (e.g. BGR565, RGB444) => fail closed.
    WriteLe32(bmi + 40, 0x001Fu);
    WriteLe32(bmi + 44, 0x07E0u);
    WriteLe32(bmi + 48, 0xF800u);
    EXPECT_EQ(gdi32_dib_header_ex(bmi, &w, &h, &bpp, &flags), 0);

    WriteLe32(bmi + 40, 0x0F00u);
    WriteLe32(bmi + 44, 0x00F0u);
    WriteLe32(bmi + 48, 0x000Fu);
    EXPECT_EQ(gdi32_dib_header_ex(bmi, &w, &h, &bpp, &flags), 0);

    // BI_BITFIELDS on 24bpp or 32bpp => fail closed.
    WriteLe32(bmi + 40, kDibMask565R);
    WriteLe32(bmi + 44, kDibMask565G);
    WriteLe32(bmi + 48, kDibMask565B);
    WriteLe16(bmi + 14, 32u);
    EXPECT_EQ(gdi32_dib_header_ex(bmi, &w, &h, &bpp, &flags), 0);
    WriteLe16(bmi + 14, 24u);
    EXPECT_EQ(gdi32_dib_header_ex(bmi, &w, &h, &bpp, &flags), 0);

    // Unsupported compression (BI_RLE8 = 1, BI_JPEG = 4) => fail closed.
    WriteLe16(bmi + 14, 16u);
    WriteLe32(bmi + 16, 1u);
    EXPECT_EQ(gdi32_dib_header_ex(bmi, &w, &h, &bpp, &flags), 0);
    WriteLe32(bmi + 16, 4u);
    EXPECT_EQ(gdi32_dib_header_ex(bmi, &w, &h, &bpp, &flags), 0);

    // Regression (NB #9): strict 40-byte BITMAPINFOHEADER with BI_BITFIELDS
    // (as passed to CreateDIBitmap without CBM_INIT or with bmi == NULL) MUST
    // parse cleanly via gdi32_dib_header_geometry without reading bytes 40..51
    // (ASan catches any OOB read past the 40-byte stack array).
    std::uint8_t bare40[40] = {};
    WriteLe32(bare40 + 0, 40u);
    WriteLe32(bare40 + 4, 32u);
    WriteLe32(bare40 + 8, 16u);
    WriteLe16(bare40 + 14, 16u);
    WriteLe32(bare40 + 16, GDI32_BI_BITFIELDS);
    EXPECT_EQ(gdi32_dib_header_geometry(bare40, &w, &h, &bpp), 1);
    EXPECT_EQ(w, 32);
    EXPECT_EQ(h, 16);
    EXPECT_EQ(bpp, 16u);

    // 32bpp BI_BITFIELDS and BI_RLE8 still fail closed on the 40-byte geometry check.
    WriteLe16(bare40 + 14, 32u);
    EXPECT_EQ(gdi32_dib_header_geometry(bare40, &w, &h, &bpp), 0);
    WriteLe16(bare40 + 14, 16u);
    WriteLe32(bare40 + 16, 1u);
    EXPECT_EQ(gdi32_dib_header_geometry(bare40, &w, &h, &bpp), 0);
}

} // namespace

int main()
{
    TestRegistryWatchValidation();
    TestRegistryWatchMatching();
    TestCaretBlinkPolicy();
    TestDibFormatWordValidation();
    TestDibRgb565And555PixelMath();
    TestGdi32BitfieldsHeaderParsing();
    return duetos_host_test::finish_main("win32_wave6");
}
