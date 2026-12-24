// tests/host/test_ttf_kerning.cpp
//
// Text spacing with the shipped chrome fonts
// (kernel/drivers/video/ttf.cpp, ttf_raster.cpp):
//   - pairs the font kerns (AV, VA, AT, TA) pull together, so "AVATAR" is
//     narrower than its six glyphs measured one by one;
//   - a long run does not lose up to a pixel per glyph: 40 letters measure
//     within 1 px of the exact advance sum;
//   - the pen the draw uses is the pen the measure reports (to within the
//     measure's rounding);
//   - a damaged kern table is ignored or refused, never read out of bounds
//     (this test runs under ASan).

#include "host_test_helper.h"

#include "drivers/video/ttf.h"
#include "drivers/video/ttf_raster.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <limits>
#include <string>
#include <vector>

#ifndef DUETOS_SOURCE_DIR
#error "DUETOS_SOURCE_DIR must name the repository root"
#endif

namespace
{
// Leftmost and rightmost column any glyph coverage was blended into.
int g_ink_left = std::numeric_limits<int>::max();
int g_ink_right = std::numeric_limits<int>::min();
} // namespace

namespace duetos::arch
{
void SerialWrite(const char* /*str*/) {}
} // namespace duetos::arch

namespace duetos::drivers::video
{
void FramebufferBlendFill(u32 x, u32 /*y*/, u32 w, u32 /*h*/, u32 argb)
{
    // Ignore faint anti-aliasing fringes; a quarter coverage is "ink".
    if ((argb >> 24) < 64U || w == 0)
        return;
    if (static_cast<int>(x) < g_ink_left)
        g_ink_left = static_cast<int>(x);
    if (static_cast<int>(x + w - 1) > g_ink_right)
        g_ink_right = static_cast<int>(x + w - 1);
}
} // namespace duetos::drivers::video

namespace
{

using namespace duetos::drivers::video;

std::vector<duetos::u8> ReadFile(const char* path)
{
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file.is_open())
        return {};
    const std::streamsize size = file.tellg();
    file.seekg(0, std::ios::beg);
    std::vector<duetos::u8> bytes(static_cast<std::size_t>(size));
    file.read(reinterpret_cast<char*>(bytes.data()), size);
    return bytes;
}

duetos::u32 Be16(const duetos::u8* p)
{
    return (static_cast<duetos::u32>(p[0]) << 8) | p[1];
}
duetos::u32 Be32(const duetos::u8* p)
{
    return (Be16(p) << 16) | Be16(p + 2);
}
void PutBe16(duetos::u8* p, duetos::u32 v)
{
    p[0] = static_cast<duetos::u8>(v >> 8);
    p[1] = static_cast<duetos::u8>(v);
}
void PutBe32(duetos::u8* p, duetos::u32 v)
{
    PutBe16(p, v >> 16);
    PutBe16(p + 2, v & 0xFFFFU);
}

// Offset of the 16-byte directory record of table `tag`, or 0.
duetos::u32 FindTableRecord(const std::vector<duetos::u8>& font, const char* tag)
{
    const duetos::u32 count = Be16(font.data() + 4);
    for (duetos::u32 i = 0; i < count; ++i)
    {
        const duetos::u32 rec = 12U + i * 16U;
        if (std::memcmp(font.data() + rec, tag, 4) == 0)
            return rec;
    }
    return 0;
}

// Sum over the string of each character measured alone.
duetos::u32 SumOfSingleMeasures(const TtfFont& font, const char* text, duetos::u32 px)
{
    duetos::u32 sum = 0;
    for (const char* p = text; *p != '\0'; ++p)
    {
        const char one[2] = {*p, '\0'};
        sum += TtfMeasureString(font, one, px);
    }
    return sum;
}

// Sum of the hmtx advances of an ASCII string, in design units.
std::int64_t AdvanceUnits(const TtfFont& font, const char* text)
{
    std::int64_t units = 0;
    for (const char* p = text; *p != '\0'; ++p)
    {
        const auto hm = TtfGetHMetric(font, TtfGlyphIndex(font, static_cast<duetos::u8>(*p)));
        if (hm.has_value())
            units += hm.value().advance_width;
    }
    return units;
}

// Sum of the kern-table adjustments between neighbours of an ASCII string,
// in design units. A plain linear scan of the first subtable, written
// separately from the kernel's lookup on purpose.
std::int64_t KernUnits(const std::vector<duetos::u8>& bytes, const TtfFont& font, const char* text)
{
    const duetos::u32 rec = FindTableRecord(bytes, "kern");
    if (rec == 0)
        return 0;
    const duetos::u32 kern = Be32(bytes.data() + rec + 8);
    const duetos::u32 pairs = Be16(bytes.data() + kern + 4 + 6);
    std::int64_t units = 0;
    for (const char* p = text; p[0] != '\0' && p[1] != '\0'; ++p)
    {
        const duetos::u32 left = TtfGlyphIndex(font, static_cast<duetos::u8>(p[0]));
        const duetos::u32 right = TtfGlyphIndex(font, static_cast<duetos::u8>(p[1]));
        for (duetos::u32 i = 0; i < pairs; ++i)
        {
            const duetos::u8* e = bytes.data() + kern + 4 + 14 + i * 6U;
            if (Be16(e) == left && Be16(e + 2) == right)
            {
                units += static_cast<std::int16_t>(Be16(e + 4));
                break;
            }
        }
    }
    return units;
}

// Exact advance sum of an ASCII string in 1/64 px, from hmtx alone.
std::uint64_t ExactAdvance64(const TtfFont& font, const char* text, duetos::u32 px)
{
    std::uint64_t units = 0;
    for (const char* p = text; *p != '\0'; ++p)
    {
        const auto hm = TtfGetHMetric(font, TtfGlyphIndex(font, static_cast<duetos::u8>(*p)));
        if (hm.has_value())
            units += hm.value().advance_width;
    }
    return (units * px * 64U) / font.units_per_em;
}

int LeftInkColumnOfDraw(const TtfFont& font, duetos::u32 x, const char* text, duetos::u32 px)
{
    g_ink_left = std::numeric_limits<int>::max();
    g_ink_right = std::numeric_limits<int>::min();
    TtfDrawStringFont(font, x, 10, text, 0x00FFFFFF, px);
    return g_ink_left;
}
int RightInkColumnOfDraw(const TtfFont& font, duetos::u32 x, const char* text, duetos::u32 px)
{
    (void)LeftInkColumnOfDraw(font, x, text, px);
    return g_ink_right;
}

int TestFace(const char* path)
{
    const std::vector<duetos::u8> bytes = ReadFile(path);
    ASSERT_TRUE(!bytes.empty());
    auto loaded = TtfLoad(bytes.data(), static_cast<duetos::u32>(bytes.size()));
    ASSERT_TRUE(loaded.has_value());
    const TtfFont font = loaded.value();

    for (const duetos::u32 px : {11U, 13U, 16U, 72U})
    {
        // (1) Kerned pairs pull together. The expected width comes from
        //     this test's own reading of hmtx and the kern pairs.
        for (const char* word : {"AVATAR", "To", "WAVE", "Ty.", "LT"})
        {
            const std::int64_t whole = TtfMeasureString(font, word, px);
            const std::int64_t units = AdvanceUnits(font, word) + KernUnits(bytes, font, word);
            const std::int64_t want = (units * px * 64 / font.units_per_em + 32) / 64;
            const std::int64_t off = whole > want ? whole - want : want - whole;
            if (off > 1)
                std::fprintf(stderr, "%s %u px: measure(\"%s\") = %lld, advances plus kerning = %lld\n", path, px, word,
                             static_cast<long long>(whole), static_cast<long long>(want));
            EXPECT_TRUE(off <= 1);
            EXPECT_TRUE(KernUnits(bytes, font, word) < 0);
        }
        if (px == 72U)
        {
            // Large enough that rounding cannot hide it: the word is
            // narrower than its glyphs measured one by one.
            const duetos::u32 whole = TtfMeasureString(font, "AVATAR", px);
            const duetos::u32 parts = SumOfSingleMeasures(font, "AVATAR", px);
            if (!(whole < parts))
                std::fprintf(stderr, "%s 72 px: measure(\"AVATAR\") = %u, sum of its glyphs = %u (not kerned)\n", path,
                             whole, parts);
            EXPECT_TRUE(whole < parts);
        }

        // (2) No per-glyph truncation: 40 letters that have no kerning
        //     between them measure within 1 px of the exact sum.
        for (const char letter : {'n', 'H', 'e'})
        {
            const std::string run(40, letter);
            const std::uint64_t exact64 = ExactAdvance64(font, run.c_str(), px);
            const std::int64_t exact_px = static_cast<std::int64_t>((exact64 + 32U) / 64U);
            const std::int64_t got = TtfMeasureString(font, run.c_str(), px);
            const std::int64_t off = got > exact_px ? got - exact_px : exact_px - got;
            if (off > 1)
                std::fprintf(stderr, "%s %u px: 40 x '%c' measures %lld px, exact advance sum is %lld px\n", path, px,
                             letter, static_cast<long long>(got), static_cast<long long>(exact_px));
            EXPECT_TRUE(off <= 1);
        }

        // (3) Draw and measure agree. An 'H' drawn right after a string
        //     sits where an 'H' drawn alone at x + measure(string) sits,
        //     to within the measure's rounding: the draw keeps the pen's
        //     fraction (quarter-pixel placement) and the measure is a
        //     whole number of pixels, so the two can be up to half a pixel
        //     apart, which is at most one column of ink.
        //     Every string ends in a space, which the font does not kern
        //     against 'H', so the pair across the join adds nothing.
        for (const char* text : {"AVATAR ", "To Whom It May Concern, ", "Refresh the file list ",
                                 "nnnnnnnnnnnnnnnnnnnn ", "first boot:  admin "})
        {
            const duetos::u32 x0 = 50;
            const std::string joined = std::string(text) + "H";
            const int right_in_string = RightInkColumnOfDraw(font, x0, joined.c_str(), px);
            const int right_alone = RightInkColumnOfDraw(font, x0 + TtfMeasureString(font, text, px), "H", px);
            const int apart =
                right_in_string > right_alone ? right_in_string - right_alone : right_alone - right_in_string;
            if (apart > 1)
                std::fprintf(stderr, "%s %u px \"%s\": draw puts the next glyph's right edge at %d, measure says %d\n",
                             path, px, text, right_in_string, right_alone);
            EXPECT_TRUE(apart <= 1);
        }
    }

    // (4) Damaged kern tables. Each variant is copied into a buffer of
    //     exactly its own size so ASan sees any read past the end.
    const duetos::u32 rec = FindTableRecord(bytes, "kern");
    ASSERT_TRUE(rec != 0);
    const duetos::u32 kern_off = Be32(bytes.data() + rec + 8);
    const duetos::u32 kern_len = Be32(bytes.data() + rec + 12);
    ASSERT_TRUE(kern_off + kern_len <= bytes.size());
    ASSERT_TRUE(kern_len >= 18);

    auto measure_damaged = [&](std::vector<duetos::u8> damaged)
    {
        // Exact-size heap copy.
        std::vector<duetos::u8> exact(damaged.begin(), damaged.end());
        exact.shrink_to_fit();
        auto r = TtfLoad(exact.data(), static_cast<duetos::u32>(exact.size()));
        if (!r.has_value())
            return; // refusing the font is fine
        const TtfFont f = r.value();
        // Must not crash and must stay a sane width whatever the table says.
        const duetos::u32 w = TtfMeasureString(f, "AVATAR To WAVE Ty. LT", 13);
        EXPECT_TRUE(w < 13U * 64U);
        (void)TtfDrawStringFont(f, 50, 10, "AVATAR To WAVE", 0x00FFFFFF, 13);
    };

    {
        // Pair count far beyond the table.
        std::vector<duetos::u8> d = bytes;
        PutBe16(d.data() + kern_off + 4 + 6, 0xFFFF);
        measure_damaged(d);
    }
    {
        // Subtable length field far beyond the table.
        std::vector<duetos::u8> d = bytes;
        PutBe16(d.data() + kern_off + 4 + 2, 0xFFFF);
        measure_damaged(d);
    }
    {
        // Subtable count absurd, and an unknown table version.
        std::vector<duetos::u8> d = bytes;
        PutBe16(d.data() + kern_off + 2, 0xFFFF);
        measure_damaged(d);
        PutBe16(d.data() + kern_off, 0x0001);
        measure_damaged(d);
    }
    {
        // Format byte says "not format 0" / vertical / cross-stream.
        std::vector<duetos::u8> d = bytes;
        PutBe16(d.data() + kern_off + 4 + 4, 0x0200);
        measure_damaged(d);
        PutBe16(d.data() + kern_off + 4 + 4, 0x0004);
        measure_damaged(d);
    }
    // Directory says the table is shorter than its own headers.
    for (const duetos::u32 short_len : {0U, 1U, 3U, 4U, 9U, 17U, 19U, 23U})
    {
        std::vector<duetos::u8> d = bytes;
        PutBe32(d.data() + rec + 12, short_len);
        measure_damaged(d);
    }
    // Directory points the table at, and past, the end of the file.
    for (const duetos::u32 delta : {0U, 1U, 5U, 17U})
    {
        std::vector<duetos::u8> d = bytes;
        PutBe32(d.data() + rec + 8, static_cast<duetos::u32>(d.size()) - delta);
        measure_damaged(d);
        PutBe32(d.data() + rec + 8, 0xFFFFFFF0U);
        measure_damaged(d);
    }
    {
        // Pairs out of order: the binary search must still terminate and
        // stay in bounds (what it finds is unspecified).
        std::vector<duetos::u8> d = bytes;
        const duetos::u32 pairs = Be16(d.data() + kern_off + 4 + 6);
        const duetos::u32 first = kern_off + 4 + 14;
        for (duetos::u32 i = 0; i + 1 < pairs && first + (i + 1) * 6U <= kern_off + kern_len; i += 2)
            std::memset(d.data() + first + i * 6U, 0xFF, 4);
        measure_damaged(d);
    }
    return 0;
}

} // namespace

int main()
{
    (void)TestFace(DUETOS_SOURCE_DIR "/userland/assets/fonts/duet-chrome.ttf");
    (void)TestFace(DUETOS_SOURCE_DIR "/userland/assets/fonts/duet-chrome-bold.ttf");
    return ::duetos_host_test::finish_main("tests/host/test_ttf_kerning.cpp");
}
