#pragma once

#include "apps/browser/tokens.h"
#include "drivers/video/app_widgets/widget.h" // Rect
#include "util/types.h"

/*
 * DuetOS browser — TabStrip: the Chrome-style tab model + layout math +
 * hit-testing + horizontal overflow scroll arrows. Each Tab stores its
 * url/title/accent/scrollY; the browser activates one live page at a time
 * and swaps state when switching, opening, or closing tabs.
 *
 * Pure model + geometry — boot-self-tested and host-tested under ASan/UBSan.
 */

namespace duetos::apps::browser
{
using duetos::drivers::video::app_widgets::Rect;

constexpr duetos::u32 kTabUrlCap = 256;
constexpr duetos::u32 kTabTitleCap = 64;
constexpr duetos::u32 kMaxTabs = 16;
constexpr duetos::u32 kTabMin = 120; // shrink floor; beyond this the strip enables scroll arrows
constexpr duetos::u32 kTabMax = 160;
constexpr duetos::u32 kNewBtnW = 26;
constexpr duetos::u32 kTabCloseW = 16;
constexpr duetos::u32 kTabScrollBtnW = 20;

// Identity accent (dual-accent DuetOS touch): teal = native, amber = doc.
enum class TabAccent : duetos::u8
{
    Native = 0,
    Doc = 1,
};

// Compact 16x16 BGRA (0xAARRGGBB; alpha in high byte) favicon bitmap per tab.
// When `valid == false` (offline, unavailable, or decode failed), the tab strip
// gracefully falls back to the dual-accent chip.
constexpr duetos::u32 kTabFaviconDim = 16;
constexpr duetos::u32 kTabFaviconPixels = kTabFaviconDim * kTabFaviconDim;

struct TabFavicon
{
    duetos::u32 pixels[kTabFaviconPixels] = {};
    bool valid = false;

    void Clear()
    {
        valid = false;
        for (duetos::u32 i = 0; i < kTabFaviconPixels; ++i)
            pixels[i] = 0u;
    }
};

struct Tab
{
    duetos::u32 id = 0; // monotonic tab ID assigned by TabStrip::AddTab
    char url[kTabUrlCap] = {};
    char title[kTabTitleCap] = {};
    TabAccent accent = TabAccent::Native;
    duetos::i32 scrollY = 0;
    bool live = false; // is this tab's page currently rendered?
    TabFavicon favicon{};
};

enum class TabHitKind : duetos::u8
{
    None = 0,
    Tab = 1,
    NewTab = 2,
    Close = 3,
    ScrollLeft = 4,
    ScrollRight = 5,
};

struct TabHit
{
    TabHitKind kind = TabHitKind::None;
    duetos::u32 index = 0; // tab index for Tab/Close
};

struct TabStrip
{
    Tab tabs[kMaxTabs] = {};
    duetos::u32 count = 0;
    duetos::u32 active = 0;
    duetos::u32 scrollOffset = 0; // first visible tab index when overflowing
    duetos::u32 nextTabId = 1;    // monotonic per-tab handle generator

    // Append a tab; becomes active. Returns the new index, or `count` (no-op)
    // when full. A null/empty url is allowed (a new-tab/start-page tab).
    duetos::u32 AddTab(const char* url, const char* title, TabAccent accent);
    // Close tab i; never drops below one tab (closing the last is a no-op).
    void CloseTab(duetos::u32 i);
    // Make tab i active (no-op if out of range).
    void Select(duetos::u32 i);
    // Cycle active tab forward (reverse=false) or backward (reverse=true),
    // wrapping around [0, count). Returns the resulting active index.
    duetos::u32 CycleActive(bool reverse = false);
    // Update tab i's url/title/accent in place (no-op if out of range).
    void SetTabMeta(duetos::u32 i, const char* url, const char* title, TabAccent accent);
    // Stable ID of the active tab (0 if empty).
    duetos::u32 ActiveTabId() const { return (count > 0 && active < count) ? tabs[active].id : 0u; }
    // Install or clear tab i's 16x16 favicon bitmap (no-op if out of range).
    void SetTabFavicon(duetos::u32 i, const TabFavicon& icon);
    void ClearTabFavicon(duetos::u32 i);

    // Overflow & horizontal scroll math (safe for arbitrary narrow strip widths).
    bool HasOverflow(const Rect& strip) const;
    duetos::u32 VisibleCapacity(const Rect& strip) const;
    duetos::u32 MaxScrollOffset(const Rect& strip) const;
    duetos::u32 ClampedScrollOffset(const Rect& strip) const;
    bool CanScrollLeft(const Rect& strip) const;
    bool CanScrollRight(const Rect& strip) const;
    bool ScrollLeft(const Rect& strip);
    bool ScrollRight(const Rect& strip);
    void EnsureVisible(duetos::u32 i, const Rect& strip);

    // Per-tab width given the strip rect: shrink-to-fit between [kTabMin,kTabMax].
    duetos::u32 TabWidth(const Rect& strip) const;
    Rect ScrollLeftRect(const Rect& strip) const;
    Rect ScrollRightRect(const Rect& strip) const;
    Rect TabRect(duetos::u32 i, const Rect& strip) const;
    Rect NewTabRect(const Rect& strip) const;
    Rect CloseRect(duetos::u32 i, const Rect& strip) const;
    TabHit HitTest(const Rect& strip, duetos::u32 cx, duetos::u32 cy) const;
};

/// Resolve the display accent colour for a tab's top-bar/favicon chip against
/// the active Aurora Dark or Light palette (armed tabs always render danger).
duetos::u32 TabAccentColor(TabAccent accent, bool armed, const tokens::BrowserPalette& pal);

void TabStripSelfTest();

} // namespace duetos::apps::browser
