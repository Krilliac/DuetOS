#include "apps/browser/tab_strip.h"

namespace duetos::apps::browser
{
using duetos::u32;

namespace
{
void CopyZ(char* dst, u32 cap, const char* src)
{
    u32 i = 0;
    if (src != nullptr)
    {
        for (; src[i] != '\0' && i + 1 < cap; ++i)
            dst[i] = src[i];
    }
    dst[i] = '\0';
}

u32 Clamp(u32 v, u32 lo, u32 hi)
{
    if (v < lo)
        return lo;
    if (v > hi)
        return hi;
    return v;
}
} // namespace

u32 TabStrip::AddTab(const char* url, const char* title, TabAccent accent)
{
    if (count >= kMaxTabs)
        return count; // full — no-op
    for (u32 j = 0; j < count; ++j)
        tabs[j].live = false;
    Tab& t = tabs[count];
    t = Tab{};
    if (nextTabId == 0u)
        nextTabId = 1u;
    t.id = nextTabId++;
    CopyZ(t.url, kTabUrlCap, url);
    CopyZ(t.title, kTabTitleCap, (title != nullptr && title[0] != '\0') ? title : "New Tab");
    t.accent = accent;
    t.scrollY = 0;
    t.live = true;
    t.favicon.Clear();
    active = count;
    ++count;
    return active;
}

void TabStrip::CloseTab(u32 i)
{
    if (i >= count || count <= 1)
        return; // never below one tab.
    for (u32 j = i; j + 1 < count; ++j)
        tabs[j] = tabs[j + 1];
    --count;
    tabs[count] = Tab{};
    // Re-home the active index.
    if (active > i)
        --active;
    else if (active == i)
        active = (i < count) ? i : count - 1;
    if (scrollOffset >= count)
        scrollOffset = count - 1;
    for (u32 j = 0; j < count; ++j)
        tabs[j].live = (j == active);
}

void TabStrip::Select(u32 i)
{
    if (i >= count)
        return;
    for (u32 j = 0; j < count; ++j)
        tabs[j].live = false;
    active = i;
    tabs[active].live = true;
}

u32 TabStrip::CycleActive(bool reverse)
{
    if (count <= 1)
        return active;
    const u32 next = reverse ? ((active == 0) ? (count - 1) : (active - 1)) : ((active + 1) % count);
    Select(next);
    return active;
}

void TabStrip::SetTabMeta(u32 i, const char* url, const char* title, TabAccent accent)
{
    if (i >= count)
        return;
    CopyZ(tabs[i].url, kTabUrlCap, url);
    CopyZ(tabs[i].title, kTabTitleCap, (title != nullptr && title[0] != '\0') ? title : "New Tab");
    tabs[i].accent = accent;
}

void TabStrip::SetTabFavicon(u32 i, const TabFavicon& icon)
{
    if (i >= count)
        return;
    tabs[i].favicon = icon;
}

void TabStrip::ClearTabFavicon(u32 i)
{
    if (i >= count)
        return;
    tabs[i].favicon.Clear();
}

bool TabStrip::HasOverflow(const Rect& strip) const
{
    if (count == 0)
        return false;
    if (strip.w <= kNewBtnW)
        return true;
    const u32 usable = strip.w - kNewBtnW;
    return count * kTabMin > usable;
}

u32 TabStrip::VisibleCapacity(const Rect& strip) const
{
    if (count == 0)
        return 0;
    if (!HasOverflow(strip))
        return count;
    const u32 chrome = kNewBtnW + 2u * kTabScrollBtnW;
    const u32 area = (strip.w > chrome) ? (strip.w - chrome) : 0u;
    if (area == 0)
        return 0;
    const u32 full = area / kTabMin;
    const u32 cap = (full > 0u) ? full : 1u;
    return (cap < count) ? cap : count;
}

u32 TabStrip::MaxScrollOffset(const Rect& strip) const
{
    if (!HasOverflow(strip))
        return 0;
    const u32 cap = VisibleCapacity(strip);
    if (cap == 0 || count <= cap)
        return 0;
    return count - cap;
}

u32 TabStrip::ClampedScrollOffset(const Rect& strip) const
{
    const u32 maxOff = MaxScrollOffset(strip);
    return (scrollOffset > maxOff) ? maxOff : scrollOffset;
}

bool TabStrip::CanScrollLeft(const Rect& strip) const
{
    return HasOverflow(strip) && ClampedScrollOffset(strip) > 0u;
}

bool TabStrip::CanScrollRight(const Rect& strip) const
{
    return HasOverflow(strip) && ClampedScrollOffset(strip) < MaxScrollOffset(strip);
}

bool TabStrip::ScrollLeft(const Rect& strip)
{
    if (!HasOverflow(strip))
    {
        scrollOffset = 0;
        return false;
    }
    const u32 cur = ClampedScrollOffset(strip);
    if (cur == 0)
    {
        scrollOffset = 0;
        return false;
    }
    scrollOffset = cur - 1u;
    return true;
}

bool TabStrip::ScrollRight(const Rect& strip)
{
    if (!HasOverflow(strip))
    {
        scrollOffset = 0;
        return false;
    }
    const u32 cur = ClampedScrollOffset(strip);
    const u32 maxOff = MaxScrollOffset(strip);
    if (cur >= maxOff)
    {
        scrollOffset = maxOff;
        return false;
    }
    scrollOffset = cur + 1u;
    return true;
}

void TabStrip::EnsureVisible(u32 i, const Rect& strip)
{
    if (i >= count)
        return;
    if (!HasOverflow(strip))
    {
        scrollOffset = 0;
        return;
    }
    const u32 cap = VisibleCapacity(strip);
    if (cap == 0)
    {
        scrollOffset = 0;
        return;
    }
    u32 off = ClampedScrollOffset(strip);
    if (i < off)
        off = i;
    else if (i >= off + cap)
        off = i - cap + 1u;
    const u32 maxOff = MaxScrollOffset(strip);
    scrollOffset = (off > maxOff) ? maxOff : off;
}

u32 TabStrip::TabWidth(const Rect& strip) const
{
    if (count == 0)
        return kTabMax;
    if (HasOverflow(strip))
        return kTabMin;
    const u32 usable = strip.w - kNewBtnW;
    return Clamp(usable / count, kTabMin, kTabMax);
}

Rect TabStrip::ScrollLeftRect(const Rect& strip) const
{
    if (!HasOverflow(strip) || strip.w < kNewBtnW + 2u * kTabScrollBtnW || strip.h == 0)
        return Rect{0, 0, 0, 0};
    return Rect{strip.x, strip.y, kTabScrollBtnW, strip.h};
}

Rect TabStrip::NewTabRect(const Rect& strip) const
{
    if (strip.w == 0 || strip.h == 0)
        return Rect{0, 0, 0, 0};
    if (!HasOverflow(strip))
    {
        const u32 w = TabWidth(strip);
        const u32 nx = strip.x + count * w;
        const u32 stripEnd = strip.x + strip.w;
        if (nx >= stripEnd)
            return Rect{0, 0, 0, 0};
        const u32 rem = stripEnd - nx;
        const u32 nw = (rem >= kNewBtnW) ? kNewBtnW : rem;
        return Rect{nx, strip.y, nw, strip.h};
    }
    const u32 nw = (strip.w >= kNewBtnW) ? kNewBtnW : strip.w;
    const u32 nx = strip.x + strip.w - nw;
    return Rect{nx, strip.y, nw, strip.h};
}

Rect TabStrip::ScrollRightRect(const Rect& strip) const
{
    if (!HasOverflow(strip) || strip.w < kNewBtnW + 2u * kTabScrollBtnW || strip.h == 0)
        return Rect{0, 0, 0, 0};
    const Rect nt = NewTabRect(strip);
    return Rect{nt.x - kTabScrollBtnW, strip.y, kTabScrollBtnW, strip.h};
}

Rect TabStrip::TabRect(u32 i, const Rect& strip) const
{
    if (i >= count || strip.w == 0 || strip.h == 0)
        return Rect{0, 0, 0, 0};
    const u32 w = TabWidth(strip);
    if (!HasOverflow(strip))
        return Rect{strip.x + i * w, strip.y, w, strip.h};
    const u32 off = ClampedScrollOffset(strip);
    if (i < off)
        return Rect{0, 0, 0, 0};
    const Rect sl = ScrollLeftRect(strip);
    const Rect sr = ScrollRightRect(strip);
    const u32 tabsStart = (sl.w > 0) ? (sl.x + sl.w) : strip.x;
    const u32 tabsEnd = (sr.w > 0) ? sr.x : NewTabRect(strip).x;
    if (tabsEnd <= tabsStart)
        return Rect{0, 0, 0, 0};
    const u32 rel = i - off;
    const u32 areaW = tabsEnd - tabsStart;
    if (rel * w >= areaW)
        return Rect{0, 0, 0, 0};
    const u32 x = tabsStart + rel * w;
    const u32 rem = tabsEnd - x;
    const u32 rw = (w < rem) ? w : rem;
    return Rect{x, strip.y, rw, strip.h};
}

Rect TabStrip::CloseRect(u32 i, const Rect& strip) const
{
    const Rect t = TabRect(i, strip);
    if (t.w < kTabCloseW + 8u || t.h == 0)
        return Rect{0, 0, 0, 0};
    const u32 x = t.x + t.w - kTabCloseW - 4u;
    return Rect{x, t.y, kTabCloseW, t.h};
}

TabHit TabStrip::HitTest(const Rect& strip, u32 cx, u32 cy) const
{
    if (!strip.Contains(cx, cy))
        return TabHit{TabHitKind::None, 0};
    if (NewTabRect(strip).Contains(cx, cy))
        return TabHit{TabHitKind::NewTab, 0};
    if (ScrollLeftRect(strip).Contains(cx, cy))
        return TabHit{TabHitKind::ScrollLeft, 0};
    if (ScrollRightRect(strip).Contains(cx, cy))
        return TabHit{TabHitKind::ScrollRight, 0};
    const u32 start = HasOverflow(strip) ? ClampedScrollOffset(strip) : 0u;
    for (u32 i = start; i < count; ++i)
    {
        const Rect t = TabRect(i, strip);
        if (t.w == 0)
            break;
        // Close takes priority over the tab body (it sits within the tab).
        const Rect cr = CloseRect(i, strip);
        if (cr.w > 0 && cr.Contains(cx, cy))
            return TabHit{TabHitKind::Close, i};
        if (t.Contains(cx, cy))
            return TabHit{TabHitKind::Tab, i};
    }
    return TabHit{TabHitKind::None, 0};
}

u32 TabAccentColor(TabAccent accent, bool armed, const tokens::BrowserPalette& pal)
{
    if (armed)
        return pal.accent_danger;
    return (accent == TabAccent::Doc) ? pal.accent_amber : pal.accent_teal;
}

} // namespace duetos::apps::browser
