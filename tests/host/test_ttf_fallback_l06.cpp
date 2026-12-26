// Real-font test for the chrome fallback chain (lane L06):
// kernel/drivers/video/{ttf,ttf_raster}.cpp and the fonts under
// userland/assets/fonts.
//
// The chrome font (Liberation Sans) has no kana or kanji, and its accented
// Latin letters are composite glyphs, which the parser refuses. Before the
// fallback chain a string such as "Configuraci\xC3\xB3n" drew a gap where
// the o-acute belongs and Japanese drew nothing at all. With the two Noto
// subsets registered, every such code point must come out as ink, the
// measure must use the advance of the face that draws, and the 8x8 text
// path must be able to put one glyph in one cell.

#include "host_test_helper.h"

#include "drivers/video/ttf.h"
#include "drivers/video/ttf_raster.h"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <string>
#include <vector>

#ifndef DUETOS_SOURCE_DIR
#error "DUETOS_SOURCE_DIR must name the repository root"
#endif

namespace duetos::arch
{

void SerialWrite(const char* /*str*/) {}

} // namespace duetos::arch

namespace
{

// What the rasteriser painted since the last ResetPaint().
struct Paint
{
    duetos::u64 pixels = 0;
    duetos::u32 min_x = std::numeric_limits<duetos::u32>::max();
    duetos::u32 min_y = std::numeric_limits<duetos::u32>::max();
    duetos::u32 max_x = 0;
    duetos::u32 max_y = 0;
};
Paint g_paint;

void ResetPaint()
{
    g_paint = Paint{};
}

} // namespace

namespace duetos::drivers::video
{

void FramebufferBlendFill(u32 x, u32 y, u32 w, u32 h, u32 argb)
{
    if (w == 0 || h == 0 || (argb >> 24) < 64u) // faint anti-aliasing is not ink
        return;
    g_paint.pixels += static_cast<u64>(w) * h;
    if (x < g_paint.min_x)
        g_paint.min_x = x;
    if (y < g_paint.min_y)
        g_paint.min_y = y;
    if (x + w - 1 > g_paint.max_x)
        g_paint.max_x = x + w - 1;
    if (y + h - 1 > g_paint.max_y)
        g_paint.max_y = y + h - 1;
}

} // namespace duetos::drivers::video

namespace
{

using namespace duetos;
using namespace duetos::drivers::video;

std::vector<u8> ReadFile(const char* rel)
{
    const std::string path = std::string(DUETOS_SOURCE_DIR) + "/" + rel;
    std::ifstream in(path, std::ios::binary);
    std::vector<u8> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (bytes.empty())
    {
        std::fprintf(stderr, "cannot read %s\n", path.c_str());
        std::exit(2);
    }
    return bytes;
}

TtfFont Load(const std::vector<u8>& bytes)
{
    auto r = TtfLoad(bytes.data(), static_cast<u32>(bytes.size()));
    if (!r.has_value())
    {
        std::fprintf(stderr, "TtfLoad failed\n");
        std::exit(2);
    }
    return r.value();
}

// Kanji listed in userland/assets/fonts/cjk-common.txt ("U+XXXX" entries).
std::vector<u32> ListedKanji()
{
    const std::vector<u8> raw = ReadFile("userland/assets/fonts/cjk-common.txt");
    const std::string text(raw.begin(), raw.end());
    std::vector<u32> out;
    size_t line_start = 0;
    while (line_start < text.size())
    {
        size_t line_end = text.find('\n', line_start);
        if (line_end == std::string::npos)
            line_end = text.size();
        std::string line = text.substr(line_start, line_end - line_start);
        line = line.substr(0, line.find('#'));
        for (size_t at = line.find("U+"); at != std::string::npos; at = line.find("U+", at + 2))
        {
            out.push_back(static_cast<u32>(std::strtoul(line.c_str() + at + 2, nullptr, 16)));
        }
        line_start = line_end + 1;
    }
    return out;
}

bool Renders(const TtfFont& font, u32 cp, u32 px, u64* ink_out = nullptr)
{
    static std::array<u8, 128U * 128U> pixels{};
    static std::array<TtfPoint, 1024> points{};
    static std::array<u16, 64> endpoints{};
    TtfRenderedGlyph rg{};
    if (!TtfRenderGlyph(font, cp, px, pixels.data(), static_cast<u32>(pixels.size()), points.data(),
                        static_cast<u32>(points.size()), endpoints.data(), static_cast<u16>(endpoints.size()), &rg))
        return false;
    u64 ink = 0;
    for (u32 i = 0; i < rg.width * rg.height; ++i)
    {
        if (pixels[i] >= 64)
            ++ink;
    }
    if (ink_out != nullptr)
        *ink_out = ink;
    return true;
}

// Coverage as text, for a human reading the test log.
void Dump(const TtfFont& font, u32 cp, u32 px)
{
    static std::array<u8, 128U * 128U> pixels{};
    static std::array<TtfPoint, 1024> points{};
    static std::array<u16, 64> endpoints{};
    TtfRenderedGlyph rg{};
    if (!TtfRenderGlyph(font, cp, px, pixels.data(), static_cast<u32>(pixels.size()), points.data(),
                        static_cast<u32>(points.size()), endpoints.data(), static_cast<u16>(endpoints.size()), &rg))
        return;
    std::printf("U+%04X at %u px (%ux%u):\n", static_cast<unsigned>(cp), static_cast<unsigned>(px),
                static_cast<unsigned>(rg.width), static_cast<unsigned>(rg.height));
    for (u32 y = 0; y < rg.height; ++y)
    {
        for (u32 x = 0; x < rg.width; ++x)
        {
            const u8 a = pixels[y * rg.width + x];
            std::putchar(a >= 192 ? '#' : (a >= 96 ? '+' : (a >= 32 ? '.' : ' ')));
        }
        std::putchar('\n');
    }
}

void TestFonts(const TtfFont& chrome, const TtfFont& latin, const TtfFont& cjk)
{
    // The premise: what the chrome font cannot do on its own.
    EXPECT_TRUE(TtfFontCanDraw(chrome, 'A'));
    EXPECT_TRUE(TtfFontCanDraw(chrome, ' '));    // empty glyph counts as drawable
    EXPECT_FALSE(TtfFontCanDraw(chrome, 0xF3u)); // o-acute: composite glyph
    EXPECT_FALSE(TtfFontCanDraw(chrome, 0x3042u));
    EXPECT_FALSE(TtfFontCanDraw(chrome, 0xE000u)); // not in any font

    // Latin subset: every printable Latin-1 Supplement letter and sign,
    // Latin Extended-A, Greek and Cyrillic letters, each as a simple glyph
    // that really rasterises.
    u32 latin_checked = 0;
    auto check_latin = [&](u32 lo, u32 hi)
    {
        for (u32 cp = lo; cp <= hi; ++cp)
        {
            EXPECT_TRUE(TtfFontCanDraw(latin, cp));
            EXPECT_TRUE(Renders(latin, cp, 16u));
            ++latin_checked;
        }
    };
    check_latin(0x00A1u, 0x00ACu);
    check_latin(0x00AEu, 0x00FFu);
    check_latin(0x0100u, 0x017Fu);
    check_latin(0x0391u, 0x03A1u); // Alpha..Rho
    check_latin(0x03A3u, 0x03C9u); // Sigma..omega
    check_latin(0x0410u, 0x044Fu); // A..ya
    EXPECT_TRUE(latin_checked > 300u);

    // CJK subset: all hiragana and katakana, CJK punctuation, the listed
    // kanji and the kanji the ja-JP catalog starts "Settings" with.
    u32 cjk_checked = 0;
    auto check_cjk = [&](u32 cp)
    {
        u64 ink = 0;
        EXPECT_TRUE(TtfFontCanDraw(cjk, cp));
        EXPECT_TRUE(Renders(cjk, cp, 16u, &ink));
        EXPECT_TRUE(ink > 0u);
        // Legible sizes are not the only ones used: the 8x8 text path asks
        // for 8 px.
        EXPECT_TRUE(Renders(cjk, cp, 8u, &ink));
        EXPECT_TRUE(ink > 0u);
        ++cjk_checked;
    };
    for (u32 cp = 0x3041u; cp <= 0x3096u; ++cp)
        check_cjk(cp);
    for (u32 cp = 0x30A1u; cp <= 0x30FAu; ++cp)
        check_cjk(cp);
    check_cjk(0x3001u);
    check_cjk(0x3002u);
    check_cjk(0x8A2Du);
    check_cjk(0x5B9Au);
    const std::vector<u32> kanji = ListedKanji();
    EXPECT_EQ(kanji.size(), static_cast<size_t>(80));
    for (const u32 cp : kanji)
        check_cjk(cp);
    EXPECT_TRUE(cjk_checked > 250u);
}

void TestChain(const TtfFont& chrome, const TtfFont& bold, const TtfFont& latin, const TtfFont& cjk)
{
    const char* o_acute = "\xC3\xB3";
    const char* kana = "\xE3\x81\x82\xE3\x82\xAB"; // hiragana A, katakana KA
    const u32 px = 16u;

    // Empty chain: the old behaviour. The o-acute paints nothing (kana fall
    // to the chrome font's .notdef glyph, so they are checked by face below).
    TtfChromeFallbackClear();
    EXPECT_EQ(TtfChromeFallbackCount(), 0u);
    EXPECT_TRUE(&TtfResolveFace(chrome, 0xF3u) == &chrome);
    ResetPaint();
    EXPECT_TRUE(TtfDrawStringFont(chrome, 100u, 100u, o_acute, 0x00FFFFFFu, px));
    EXPECT_EQ(g_paint.pixels, static_cast<u64>(0));

    // Registration: bounded, null refused, order kept.
    EXPECT_FALSE(TtfChromeFallbackAdd(nullptr));
    EXPECT_TRUE(TtfChromeFallbackAdd(&latin));
    EXPECT_TRUE(TtfChromeFallbackAdd(&cjk));
    EXPECT_EQ(TtfChromeFallbackCount(), 2u);
    EXPECT_TRUE(TtfChromeFallbackGet(0u) == &latin);
    EXPECT_TRUE(TtfChromeFallbackGet(1u) == &cjk);
    EXPECT_TRUE(TtfChromeFallbackGet(2u) == nullptr);
    EXPECT_TRUE(TtfChromeFallbackAdd(&latin));
    EXPECT_TRUE(TtfChromeFallbackAdd(&latin));
    EXPECT_FALSE(TtfChromeFallbackAdd(&latin)); // full at kTtfMaxFallbackFonts
    TtfChromeFallbackClear();
    EXPECT_TRUE(TtfChromeFallbackAdd(&latin));
    EXPECT_TRUE(TtfChromeFallbackAdd(&cjk));

    // Face resolution: the primary when it can draw, else the first
    // fallback that can, else the primary again.
    EXPECT_TRUE(&TtfResolveFace(chrome, 'A') == &chrome);
    EXPECT_TRUE(&TtfResolveFace(bold, 'A') == &bold);
    EXPECT_TRUE(&TtfResolveFace(chrome, 0xF3u) == &latin);
    EXPECT_TRUE(&TtfResolveFace(bold, 0xF3u) == &latin);
    EXPECT_TRUE(&TtfResolveFace(chrome, 0x03B1u) == &chrome); // Greek is in the chrome font
    EXPECT_TRUE(&TtfResolveFace(chrome, 0x3042u) == &cjk);
    EXPECT_TRUE(&TtfResolveFace(chrome, 0x8A2Du) == &cjk);
    EXPECT_TRUE(&TtfResolveFace(chrome, 0xE000u) == &chrome);
    EXPECT_TRUE(TtfAnyFontCanDraw(0xF3u));
    EXPECT_TRUE(TtfAnyFontCanDraw(0x30ABu));
    EXPECT_FALSE(TtfAnyFontCanDraw(0xE000u));

    // Draw: both strings now leave ink.
    ResetPaint();
    EXPECT_TRUE(TtfDrawStringFont(chrome, 100u, 100u, o_acute, 0x00FFFFFFu, px));
    EXPECT_TRUE(g_paint.pixels > 10u);
    ResetPaint();
    EXPECT_TRUE(TtfDrawStringFont(chrome, 100u, 100u, kana, 0x00FFFFFFu, px));
    EXPECT_TRUE(g_paint.pixels > 40u);
    EXPECT_TRUE(g_paint.max_x - g_paint.min_x > 16u); // two full-width glyphs side by side

    // Measure: the advance of the face that draws. Both Noto subsets are
    // 1000 units per em; kana are full width.
    // The pen runs in 1/64 px and is rounded once, at the end of the string.
    const TtfHMetric o_metric = TtfGetHMetric(latin, TtfGlyphIndex(latin, 0xF3u)).value();
    const u32 o_pen = (static_cast<u32>(o_metric.advance_width) * px * 64u + 500u) / 1000u;
    EXPECT_EQ(TtfMeasureString(chrome, o_acute, px), (o_pen + 32u) / 64u);
    EXPECT_EQ(TtfMeasureString(chrome, kana, px), 2u * px);
    // A mixed string is the sum of its parts (no kerning across two faces).
    // Each part is rounded on its own, the whole string once, so the two
    // may differ by one pixel and no more.
    const u32 whole = TtfMeasureString(chrome, "Configuraci\xC3\xB3n", px);
    const u32 parts = TtfMeasureString(chrome, "Configuraci", px) + TtfMeasureString(chrome, o_acute, px) +
                      TtfMeasureString(chrome, "n", px);
    EXPECT_TRUE(whole + 1u >= parts && whole <= parts + 1u);
    // The fallback glyph is counted: leaving it out would lose its advance.
    EXPECT_TRUE(whole > TtfMeasureString(chrome, "Configuracin", px) + 4u);
}

void TestCellDraw()
{
    // One glyph in one cell, as the 8x8 string path asks for it.
    for (const u32 cell : {8u, 16u, 24u})
    {
        for (const u32 cp : {0x3042u, 0x30ABu, 0x8A2Du, 0x0416u, 0x00F3u})
        {
            ResetPaint();
            EXPECT_TRUE(TtfDrawGlyphInCell(200u, 300u, cell, cell, cp, 0x00FFFFFFu));
            EXPECT_TRUE(g_paint.pixels > 0u);
            // Ink stays in the cell: one pixel of slack above (overshoot)
            // and on the right (a glyph exactly one em wide rounds up).
            EXPECT_TRUE(g_paint.min_x >= 200u);
            EXPECT_TRUE(g_paint.max_x <= 200u + cell);
            EXPECT_TRUE(g_paint.min_y + 1u >= 300u);
            EXPECT_TRUE(g_paint.max_y < 300u + cell);
        }
    }
    // No font has it: nothing painted, the caller draws its box.
    ResetPaint();
    EXPECT_FALSE(TtfDrawGlyphInCell(200u, 300u, 8u, 8u, 0xE000u, 0x00FFFFFFu));
    EXPECT_EQ(g_paint.pixels, static_cast<u64>(0));
    EXPECT_FALSE(TtfDrawGlyphInCell(200u, 300u, 0u, 8u, 0x3042u, 0x00FFFFFFu));
    // A space is drawable and paints nothing.
    ResetPaint();
    EXPECT_TRUE(TtfDrawGlyphInCell(200u, 300u, 8u, 8u, 0x3000u, 0x00FFFFFFu));
    EXPECT_EQ(g_paint.pixels, static_cast<u64>(0));
}

} // namespace

int main()
{
    const std::vector<u8> chrome_bytes = ReadFile("userland/assets/fonts/duet-chrome.ttf");
    const std::vector<u8> bold_bytes = ReadFile("userland/assets/fonts/duet-chrome-bold.ttf");
    const std::vector<u8> latin_bytes = ReadFile("userland/assets/fonts/duet-fallback-latin.ttf");
    const std::vector<u8> cjk_bytes = ReadFile("userland/assets/fonts/duet-fallback-cjk.ttf");
    const TtfFont chrome = Load(chrome_bytes);
    const TtfFont bold = Load(bold_bytes);
    const TtfFont latin = Load(latin_bytes);
    const TtfFont cjk = Load(cjk_bytes);
    TtfChromeFontSet(&chrome);

    TestFonts(chrome, latin, cjk);
    TestChain(chrome, bold, latin, cjk);
    TestCellDraw();

    for (const u32 px : {8u, 16u})
    {
        Dump(cjk, 0x3042u, px);
        Dump(cjk, 0x8A2Du, px);
        Dump(latin, 0x0416u, px);
    }

    TtfChromeFallbackClear();
    TtfChromeFontSet(nullptr);
    return ::duetos_host_test::finish_main("ttf_fallback_l06");
}
