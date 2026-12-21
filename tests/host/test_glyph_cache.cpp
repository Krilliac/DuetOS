// Glyph cache behaviour, through the text entry points and the real fonts
// (kernel/drivers/video/{ttf,ttf_raster}.cpp, userland/assets/fonts).
//
// The compositor repaints every string on every compose. Without a cache each
// glyph is decoded, flattened and scan-converted again every time (review
// item VAA-1). These tests pin what a cache has to deliver:
//   - a string drawn a second time rasterises nothing,
//   - a repeated letter inside one string is rasterised once,
//   - what reaches the framebuffer is identical with and without a warm cache,
//     at every chrome size, both weights and the fallback faces,
//   - a font loaded again into the same storage is not drawn from stale
//     entries,
//   - overflowing the cache stays correct (run under ASan).

#include "host_test_helper.h"

#include "drivers/video/ttf.h"
#include "drivers/video/ttf_raster.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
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

// One FramebufferBlendFill call.
struct Op
{
    duetos::u32 x;
    duetos::u32 y;
    duetos::u32 w;
    duetos::u32 h;
    duetos::u32 argb;
    bool operator==(const Op& o) const
    {
        return x == o.x && y == o.y && w == o.w && h == o.h && argb == o.argb;
    }
};
std::vector<Op> g_ops;

} // namespace

namespace duetos::drivers::video
{

void FramebufferBlendFill(u32 x, u32 y, u32 w, u32 h, u32 argb)
{
    g_ops.push_back(Op{x, y, w, h, argb});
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

TtfFont Load(const u8* bytes, size_t size)
{
    auto r = TtfLoad(bytes, static_cast<u32>(size));
    if (!r.has_value())
    {
        std::fprintf(stderr, "TtfLoad failed\n");
        std::exit(2);
    }
    return r.value();
}

// Draw `text` and return what was painted plus how many glyphs were
// rasterised for it.
struct Drawn
{
    std::vector<Op> ops;
    u64 rasterised;
    u64 drawn;
};

Drawn Draw(const TtfFont& font, const char* text, u32 px)
{
    g_ops.clear();
    const TtfRasterStats before = TtfRasterStatsRead();
    EXPECT_TRUE(TtfDrawStringFont(font, 200u, 300u, text, 0x00FFFFFFu, px));
    const TtfRasterStats after = TtfRasterStatsRead();
    return Drawn{g_ops, after.glyphs_rasterised - before.glyphs_rasterised, after.glyphs_drawn - before.glyphs_drawn};
}

// Re-registering a font is the documented way to tell every cache that
// font data may have changed; it leaves the next draw cold.
void ForgetGlyphs()
{
    TtfChromeFallbackClear();
}

constexpr const char* kAscii = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`"
                               "abcdefghijklmnopqrstuvwxyz{|}~";

} // namespace

int main()
{
    const std::vector<u8> regular_bytes = ReadFile("userland/assets/fonts/duet-chrome.ttf");
    const std::vector<u8> bold_bytes = ReadFile("userland/assets/fonts/duet-chrome-bold.ttf");
    const std::vector<u8> latin_bytes = ReadFile("userland/assets/fonts/duet-fallback-latin.ttf");
    const std::vector<u8> cjk_bytes = ReadFile("userland/assets/fonts/duet-fallback-cjk.ttf");
    const TtfFont regular = Load(regular_bytes.data(), regular_bytes.size());
    const TtfFont bold = Load(bold_bytes.data(), bold_bytes.size());
    const TtfFont latin = Load(latin_bytes.data(), latin_bytes.size());
    const TtfFont cjk = Load(cjk_bytes.data(), cjk_bytes.size());

    TtfChromeFontSet(&regular);
    TtfChromeBoldSet(&bold);

    // ---- A string drawn again rasterises nothing ------------------------
    {
        ForgetGlyphs();
        // 13 characters, 12 of them ink, 10 distinct ink glyphs (l and e repeat).
        const char* text = "Hello, DuetOS";
        const Drawn first = Draw(regular, text, 13u);
        const Drawn second = Draw(regular, text, 13u);
        EXPECT_EQ(first.drawn, 13u);
        EXPECT_EQ(second.drawn, 13u);
        EXPECT_EQ(first.rasterised, 10u);
        EXPECT_EQ(second.rasterised, 0u);
        EXPECT_TRUE(!first.ops.empty());
        EXPECT_TRUE(first.ops == second.ops);
    }

    // ---- Warm output is identical to cold output ------------------------
    // Every chrome role size, both weights, printable ASCII. A cold draw of a
    // string of distinct letters rasterises each one into the scratch; the
    // warm draw must paint the very same spans.
    {
        const u32 sizes[] = {11u, 13u, 16u, 24u, 32u, 72u};
        const TtfFont* faces[] = {&regular, &bold};
        for (const TtfFont* face : faces)
        {
            for (const u32 px : sizes)
            {
                ForgetGlyphs();
                const Drawn cold = Draw(*face, kAscii, px);
                const Drawn warm = Draw(*face, kAscii, px);
                EXPECT_TRUE(cold.rasterised > 80u);
                EXPECT_EQ(warm.rasterised, 0u);
                EXPECT_TRUE(cold.ops == warm.ops);
            }
        }
    }

    // ---- Same glyph, different face or size: separate entries -----------
    {
        ForgetGlyphs();
        const Drawn reg13 = Draw(regular, "Ag", 13u);
        const Drawn bold13 = Draw(bold, "Ag", 13u);
        const Drawn reg16 = Draw(regular, "Ag", 16u);
        EXPECT_EQ(reg13.rasterised, 2u);
        EXPECT_EQ(bold13.rasterised, 2u);
        EXPECT_EQ(reg16.rasterised, 2u);
        EXPECT_TRUE(!(reg13.ops == bold13.ops));
        EXPECT_TRUE(!(reg13.ops == reg16.ops));
        // And each still comes back as itself.
        EXPECT_TRUE(Draw(regular, "Ag", 13u).ops == reg13.ops);
        EXPECT_TRUE(Draw(bold, "Ag", 13u).ops == bold13.ops);
        EXPECT_TRUE(Draw(regular, "Ag", 16u).ops == reg16.ops);
    }

    // ---- Fallback faces go through the same cache -----------------------
    {
        ForgetGlyphs();
        EXPECT_TRUE(TtfChromeFallbackAdd(&latin));
        EXPECT_TRUE(TtfChromeFallbackAdd(&cjk));
        const char* mixed = "Configuraci\xC3\xB3n \xE3\x81\x82\xE3\x81\x84"; // o-acute, hiragana a, i
        const Drawn cold = Draw(regular, mixed, 13u);
        const Drawn warm = Draw(regular, mixed, 13u);
        EXPECT_TRUE(cold.rasterised > 0u);
        EXPECT_EQ(warm.rasterised, 0u);
        EXPECT_TRUE(cold.ops == warm.ops);

        // The one-glyph-per-cell draw the 8x8 text path uses.
        g_ops.clear();
        EXPECT_TRUE(TtfDrawGlyphInCell(40u, 40u, 16u, 16u, 0x3042u, 0x00FFFFFFu));
        const std::vector<Op> cell_cold = g_ops;
        const u64 before = TtfRasterStatsRead().glyphs_rasterised;
        g_ops.clear();
        EXPECT_TRUE(TtfDrawGlyphInCell(40u, 40u, 16u, 16u, 0x3042u, 0x00FFFFFFu));
        EXPECT_EQ(TtfRasterStatsRead().glyphs_rasterised - before, 0u);
        EXPECT_TRUE(!cell_cold.empty());
        EXPECT_TRUE(cell_cold == g_ops);
        TtfChromeFallbackClear();
    }

    // ---- A font loaded again into the same storage ----------------------
    // Same byte buffer, same length, same TtfFont object: nothing about the
    // face's address tells the old font from the new one. Registering the
    // reloaded font must be enough for the next draw to show the new glyphs.
    {
        const size_t slot_size = (regular_bytes.size() > bold_bytes.size()) ? regular_bytes.size() : bold_bytes.size();
        std::vector<u8> slot(slot_size, 0);
        std::memcpy(slot.data(), regular_bytes.data(), regular_bytes.size());
        TtfFont face = Load(slot.data(), slot.size());
        TtfChromeFontSet(&face);
        const Drawn as_regular = Draw(face, "Wag", 16u);

        std::memset(slot.data(), 0, slot.size());
        std::memcpy(slot.data(), bold_bytes.data(), bold_bytes.size());
        face = Load(slot.data(), slot.size());
        TtfChromeFontSet(&face);
        const Drawn as_bold = Draw(face, "Wag", 16u);

        ForgetGlyphs();
        const Drawn bold_reference = Draw(bold, "Wag", 16u);
        EXPECT_TRUE(!(as_regular.ops == as_bold.ops));
        EXPECT_TRUE(as_bold.ops == bold_reference.ops);
        TtfChromeFontSet(&regular);
    }

    // ---- Far more glyphs than any bounded cache can hold ----------------
    // Every size from 8 to 90 px in two weights is tens of megabytes of
    // coverage. Whatever the cache keeps or drops, a string must paint the
    // same spans the second time as the first.
    {
        ForgetGlyphs();
        const TtfFont* faces[] = {&regular, &bold};
        u64 strings = 0;
        for (u32 px = 8u; px <= 90u; ++px)
        {
            for (const TtfFont* face : faces)
            {
                const Drawn a = Draw(*face, kAscii, px);
                const Drawn b = Draw(*face, kAscii, px);
                EXPECT_TRUE(a.ops == b.ops);
                ++strings;
            }
        }
        EXPECT_EQ(strings, 166u);
        // The first strings were pushed out long ago; they still draw right.
        ForgetGlyphs();
        const Drawn cold = Draw(regular, kAscii, 8u);
        const Drawn warm = Draw(regular, kAscii, 8u);
        EXPECT_TRUE(cold.ops == warm.ops);
        EXPECT_EQ(warm.rasterised, 0u);
    }

    TtfChromeFontSet(nullptr);
    TtfChromeBoldSet(nullptr);
    return ::duetos_host_test::finish_main(__FILE__);
}
