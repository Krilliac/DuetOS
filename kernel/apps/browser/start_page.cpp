#include "apps/browser/start_page.h"

#include "apps/browser/omnibox_classify.h"
#include "apps/browser/tokens.h"

namespace duetos::apps::browser
{
using duetos::u32;

namespace
{
void CopyZ(char* dst, u32 cap, const char* src)
{
    u32 i = 0;
    for (; src[i] != '\0' && i + 1 < cap; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}

void AddTile(StartPage& p, const char* label, const char* url, u32 accent)
{
    if (p.tileCount >= kMaxTiles)
        return;
    StartTile& t = p.tiles[p.tileCount];
    CopyZ(t.label, kStartLabelCap, label);
    CopyZ(t.url, kStartUrlCap, url);
    t.accent = accent;
    ++p.tileCount;
}
} // namespace

void StartPage::InitDefault()
{
    tileCount = 0;
    AddTile(*this, "Home", "duet://welcome", tokens::kAccentTeal);
    AddTile(*this, "Docs", kBrowserDocsUrl, tokens::kAccentAmber);
    AddTile(*this, "GitHub", "https://github.com/Krilliac/DuetOS", 0x005B8DEF);
    AddTile(*this, "Wiki", "https://en.wikipedia.org/wiki/Main_Page", 0x002F9E78);
    AddTile(*this, "+ Pin", "", tokens::kInkDim);
}

Rect StartPage::WordmarkRect(const Rect& content) const
{
    const u32 w = 160;
    const u32 h = 28;
    const u32 y = content.h * 22 / 100;
    if (content.w < 64 || y + h > content.h) // no room for the emblem and a letter
        return Rect{0, 0, 0, 0};
    return Rect{content.x + (content.w > w ? (content.w - w) / 2 : 0), content.y + y, w, h};
}

Rect StartPage::PromptRect(const Rect& content) const
{
    const u32 w = content.w * 62 / 100;
    const u32 h = 38;
    const u32 y = content.h * 38 / 100;
    if (w < 40 || y + h > content.h) // the glyph alone needs that much
        return Rect{0, 0, 0, 0};
    return Rect{content.x + (content.w - w) / 2, content.y + y, w, h};
}

Rect StartPage::QuickChipRect(u32 i, const Rect& content) const
{
    if (i >= kStartQuickChipCount || content.w < 240u || content.h < 320u)
    {
        return Rect{0u, 0u, 0u, 0u};
    }
    const Rect pr = PromptRect(content);
    const Rect tr = TileRect(0u, content);
    const u32 y = pr.y + pr.h + 10u;
    if (y + kStartQuickChipH + 8u > tr.y)
    {
        return Rect{0u, 0u, 0u, 0u};
    }
    const u32 availW = (content.w > 24u) ? (content.w - 24u) : content.w;
    const u32 maxPerChip = (availW > (kStartQuickChipCount - 1u) * kStartQuickChipGap)
                               ? ((availW - (kStartQuickChipCount - 1u) * kStartQuickChipGap) / kStartQuickChipCount)
                               : 0u;
    if (maxPerChip < 48u)
    {
        return Rect{0u, 0u, 0u, 0u};
    }
    const u32 chipW = (maxPerChip < kStartQuickChipW) ? maxPerChip : kStartQuickChipW;
    const u32 totalW = kStartQuickChipCount * chipW + (kStartQuickChipCount - 1u) * kStartQuickChipGap;
    const u32 startX = content.x + ((content.w > totalW) ? ((content.w - totalW) / 2u) : 0u);
    return Rect{startX + i * (chipW + kStartQuickChipGap), y, chipW, kStartQuickChipH};
}

// The row of tiles never leaves `content`: in a narrow window the tiles get
// narrower (down to kMinTileW), then the last ones are left out; with no room
// below the 60 % line there is no row. A tile that is not shown has an empty
// rectangle, so the painter skips it and HitTest cannot land on it.
Rect StartPage::TileRect(u32 i, const Rect& content) const
{
    constexpr u32 kMinTileW = 44; // badge plus four label characters
    constexpr u32 kSideMargin = 8;
    const u32 n = tileCount ? tileCount : 1;
    const u32 y = content.y + content.h * 60 / 100;
    if (content.w < 2 * kSideMargin + kMinTileW || y + kTileH > content.y + content.h)
        return Rect{0, 0, 0, 0};
    const u32 avail = content.w - 2 * kSideMargin;
    u32 shown = n;
    while (shown > 1 && shown * kMinTileW + (shown - 1) * kTileGap > avail)
        --shown;
    if (i >= shown)
        return Rect{0, 0, 0, 0};
    const u32 fitW = (avail - (shown - 1) * kTileGap) / shown;
    const u32 tileW = (fitW < kTileW) ? fitW : kTileW;
    const u32 total = shown * tileW + (shown - 1) * kTileGap;
    const u32 startX = content.x + (content.w - total) / 2;
    return Rect{startX + i * (tileW + kTileGap), y, tileW, kTileH};
}

StartHit StartPage::HitTest(const Rect& content, u32 cx, u32 cy) const
{
    if (PromptRect(content).Contains(cx, cy))
    {
        return StartHit{StartHitKind::Prompt, 0};
    }
    for (u32 i = 0; i < kStartQuickChipCount; ++i)
    {
        const Rect cr = QuickChipRect(i, content);
        if (cr.w > 0u && cr.Contains(cx, cy))
        {
            return StartHit{StartHitKind::QuickAsk, i};
        }
    }
    for (u32 i = 0; i < tileCount; ++i)
    {
        if (TileRect(i, content).Contains(cx, cy))
        {
            return StartHit{StartHitKind::Tile, i};
        }
    }
    return StartHit{StartHitKind::None, 0};
}

u32 StartPage::TileAccentForPalette(u32 i, const tokens::BrowserPalette& pal) const
{
    if (i >= tileCount)
    {
        return pal.ink_dim;
    }
    return tokens::AdaptAccent(tiles[i].accent, pal);
}

const char* StartPage::QuickChipLabel(u32 i)
{
    static constexpr const char* kLabels[kStartQuickChipCount] = {
        "Shortcuts",
        "Commands",
        "Math / Hex",
        "Welcome",
    };
    return (i < kStartQuickChipCount) ? kLabels[i] : "";
}

const char* StartPage::QuickChipQuery(u32 i)
{
    static constexpr const char* kQueries[kStartQuickChipCount] = {
        "duetos shortcuts",
        "shell commands",
        "0xFF",
        "open welcome",
    };
    return (i < kStartQuickChipCount) ? kQueries[i] : "help";
}

} // namespace duetos::apps::browser
