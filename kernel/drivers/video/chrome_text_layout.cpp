#include "drivers/video/chrome_text_layout.h"

#include "drivers/video/theme.h"
#include "drivers/video/ttf.h"

namespace duetos::drivers::video
{

namespace
{

// Cap height of the last (font, px) pair asked for. Chrome draws two or
// three sizes from one face, so a tiny direct-mapped cache removes the
// glyph decode from every row of every menu paint. Compositor state.
struct CapCacheEntry
{
    const TtfFont* font;
    u32 px;
    u32 cap_px;
};
constexpr u32 kCapCacheSlots = 4;
constinit CapCacheEntry g_cap_cache[kCapCacheSlots] = {};

// Liberation Sans' cap height is 1409 / 2048 of the em. Used only when the
// face has no decodable 'H' (a composite glyph, or no Latin at all).
constexpr u32 kFallbackCapNum = 1409;
constexpr u32 kFallbackCapDen = 2048;

u32 TtfCapPx(const TtfFont& font, u32 px)
{
    const u32 slot = px % kCapCacheSlots;
    CapCacheEntry& e = g_cap_cache[slot];
    if (e.font == &font && e.px == px)
    {
        return e.cap_px;
    }
    u32 cap_px = CapHeightPx(kFallbackCapNum, kFallbackCapDen, px);
    // A plain 'H' is 12 points in one contour in every Latin face; the
    // scratch is sized well past that so a decorated H still decodes.
    TtfPoint points[64];
    u16 endpoints[8];
    const u16 gid = TtfGlyphIndex(font, 'H');
    if (gid != 0)
    {
        const auto glyph = TtfDecodeGlyph(font, gid, points, 64, endpoints, 8);
        if (glyph.has_value() && glyph.value().y_max > 0 && font.units_per_em != 0)
        {
            cap_px = CapHeightPx(static_cast<u32>(glyph.value().y_max), font.units_per_em, px);
        }
    }
    e.font = &font;
    e.px = px;
    e.cap_px = cap_px;
    return cap_px;
}

} // namespace

bool ChromeTextUsesTtf()
{
    return ThemeCurrent().font_kind == Theme::FontKind::Ttf && TtfChromeFontGet() != nullptr;
}

u32 ChromeTextCapHeight(ChromeTextRole role)
{
    const u32 h = ChromeTextRoleHeight(role);
    if (!ChromeTextUsesTtf())
    {
        // 8x8 cell: capitals light rows 0..6, row 7 is the descender row.
        return (h * 7u) / 8u;
    }
    return TtfCapPx(*TtfChromeFontGet(), h);
}

u32 ChromeTextCenterY(ChromeTextRole role, u32 box_y, u32 box_h)
{
    const u32 h = ChromeTextRoleHeight(role);
    const i32 off = ChromeTextUsesTtf() ? TtfCapCenteredOffset(box_h, h, TtfCapPx(*TtfChromeFontGet(), h))
                                        : CellCenteredOffset(box_h, h);
    const i32 y = static_cast<i32>(box_y) + off;
    return (y < 0) ? 0u : static_cast<u32>(y);
}

void ChromeTextDrawClipped(ChromeTextRole role, u32 x, u32 y, u32 max_w, const char* text, u32 fg, u32 bg,
                           ChromeTextWeight weight)
{
    if (text == nullptr || text[0] == '\0' || max_w == 0u)
    {
        return;
    }
    if (ChromeTextMeasure(role, text, weight) <= max_w)
    {
        ChromeTextDraw(role, x, y, text, fg, bg, weight);
        return;
    }
    // Room for the text, the two dots and the NUL.
    char buf[kChromeTextClipCap + 3u];
    u32 n = 0u;
    while (text[n] != '\0' && n < kChromeTextClipCap)
    {
        buf[n] = text[n];
        ++n;
    }
    // Keep the first n bytes, shrinking until the shortened string fits.
    // A cut that would land inside a UTF-8 sequence (the first dropped byte
    // is a continuation byte) is skipped.
    while (n > 0u)
    {
        if ((static_cast<u8>(text[n]) & 0xC0u) != 0x80u)
        {
            buf[n] = '.';
            buf[n + 1u] = '.';
            buf[n + 2u] = '\0';
            if (ChromeTextMeasure(role, buf, weight) <= max_w)
            {
                ChromeTextDraw(role, x, y, buf, fg, bg, weight);
                return;
            }
        }
        --n;
    }
}

} // namespace duetos::drivers::video
