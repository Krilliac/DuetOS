#include "apps/browser/dock_surface.h"

namespace duetos::apps::browser
{
using duetos::i64;
using duetos::u32;
using duetos::u64;

namespace
{
void CopyStrCap(char* dst, u32 cap, const char* src)
{
    if (dst == nullptr || cap == 0u)
        return;
    u32 i = 0u;
    if (src != nullptr)
    {
        for (; src[i] != '\0' && i + 1u < cap; ++i)
            dst[i] = src[i];
    }
    dst[i] = '\0';
}

Rect ClampFloatToClient(const Rect& r, const Rect& client)
{
    if (client.w == 0u || client.h == 0u)
        return Rect{client.x, client.y, 0u, 0u};
    const u32 w = (r.w > client.w) ? client.w : r.w;
    const u32 h = (r.h > client.h) ? client.h : r.h;
    u32 x = r.x;
    u32 y = r.y;
    if (x < client.x)
        x = client.x;
    if (y < client.y)
        y = client.y;
    if (x > client.x + (client.w - w))
        x = client.x + (client.w - w);
    if (y > client.y + (client.h - h))
        y = client.y + (client.h - h);
    return Rect{x, y, w, h};
}

// Between screen coordinates and DockSurface::floatRect's, which count from
// the client's top-left corner. `r` lies inside `client` for the first.
Rect ToClientSpace(const Rect& r, const Rect& client)
{
    return Rect{r.x - client.x, r.y - client.y, r.w, r.h};
}

Rect ToScreenSpace(const Rect& r, const Rect& client)
{
    return Rect{r.x + client.x, r.y + client.y, r.w, r.h};
}

void AppendUint(char* out, u32 cap, u32* pos, u32 val)
{
    if (out == nullptr || pos == nullptr || *pos + 1u >= cap)
        return;
    char tmp[16];
    u32 n = 0u;
    if (val == 0u)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (val > 0u && n < sizeof(tmp))
        {
            tmp[n++] = static_cast<char>('0' + (val % 10u));
            val /= 10u;
        }
    }
    while (n > 0u && *pos + 1u < cap)
    {
        out[(*pos)++] = tmp[--n];
    }
    out[*pos] = '\0';
}

void AppendLit(char* out, u32 cap, u32* pos, const char* lit)
{
    if (out == nullptr || pos == nullptr || lit == nullptr)
        return;
    for (u32 i = 0u; lit[i] != '\0' && *pos + 1u < cap; ++i)
        out[(*pos)++] = lit[i];
    if (*pos < cap)
        out[*pos] = '\0';
}
} // namespace

DockEdge DockSurface::GutterHit(const Rect& client, u32 cx, u32 cy)
{
    // Outside the client rect snaps to nothing.
    if (cx < client.x || cy < client.y || cx >= client.x + client.w || cy >= client.y + client.h)
        return DockEdge::None;

    const u32 lx = client.x;
    const u32 rx = client.x + client.w;
    const u32 ty = client.y;
    const u32 by = client.y + client.h;

    // Left/Right take priority over Top/Bottom in the corners (arbitrary but stable).
    if (cx - lx < kDockGutter)
        return DockEdge::Left;
    if (rx - cx < kDockGutter)
        return DockEdge::Right;
    if (cy - ty < kDockGutter)
        return DockEdge::Top;
    if (by - cy < kDockGutter)
        return DockEdge::Bottom;
    return DockEdge::None;
}

DockEdge DockSurface::GutterHitWithHysteresis(const Rect& client, u32 cx, u32 cy, DockEdge currentHover)
{
    if (cx < client.x || cy < client.y || cx >= client.x + client.w || cy >= client.y + client.h)
        return DockEdge::None;

    const DockEdge entered = GutterHit(client, cx, cy);
    if (entered != DockEdge::None)
        return entered;

    if (currentHover == DockEdge::None)
        return DockEdge::None;

    const u32 lx = client.x;
    const u32 rx = client.x + client.w;
    const u32 ty = client.y;
    const u32 by = client.y + client.h;
    switch (currentHover)
    {
    case DockEdge::Left:
        return (cx - lx < kDockSnapExitGutter) ? DockEdge::Left : DockEdge::None;
    case DockEdge::Right:
        return (rx - cx < kDockSnapExitGutter) ? DockEdge::Right : DockEdge::None;
    case DockEdge::Top:
        return (cy - ty < kDockSnapExitGutter) ? DockEdge::Top : DockEdge::None;
    case DockEdge::Bottom:
        return (by - cy < kDockSnapExitGutter) ? DockEdge::Bottom : DockEdge::None;
    default:
        return DockEdge::None;
    }
}

Rect DockSurface::DockedRectForEdge(const Rect& client, DockEdge targetEdge) const
{
    if (client.w == 0u || client.h == 0u)
        return Rect{};

    auto clampPct = [](u32 v, u32 lo, u32 hi) -> u32
    {
        if (v < lo)
            return lo;
        if (v > hi)
            return hi;
        return v;
    };

    switch (targetEdge)
    {
    case DockEdge::Left:
    {
        const u32 pct = clampPct(sidePct, kDockMinSidePct, kDockMaxSidePct);
        const u32 w = static_cast<u32>((static_cast<u64>(client.w) * pct) / 100ULL);
        return Rect{client.x, client.y, w, client.h};
    }
    case DockEdge::Right:
    {
        const u32 pct = clampPct(sidePct, kDockMinSidePct, kDockMaxSidePct);
        const u32 w = static_cast<u32>((static_cast<u64>(client.w) * pct) / 100ULL);
        return Rect{client.x + client.w - w, client.y, w, client.h};
    }
    case DockEdge::Top:
    {
        const u32 pct = clampPct(topPct, kDockMinTopPct, kDockMaxTopPct);
        const u32 h = static_cast<u32>((static_cast<u64>(client.h) * pct) / 100ULL);
        return Rect{client.x, client.y, client.w, h};
    }
    case DockEdge::Bottom:
    {
        const u32 pct = clampPct(bottomPct, kDockMinBottomPct, kDockMaxBottomPct);
        const u32 h = static_cast<u32>((static_cast<u64>(client.h) * pct) / 100ULL);
        return Rect{client.x, client.y + client.h - h, client.w, h};
    }
    default:
        return Rect{};
    }
}

Rect DockSurface::SnapPreviewRect(const Rect& client) const
{
    if (!dragging || hoverEdge == DockEdge::None)
        return Rect{};
    return DockedRectForEdge(client, hoverEdge);
}

void DockSurface::SetDockedSizePct(u32 pct)
{
    auto clampPct = [](u32 v, u32 lo, u32 hi) -> u32
    {
        if (v < lo)
            return lo;
        if (v > hi)
            return hi;
        return v;
    };
    if (edge == DockEdge::Bottom)
        bottomPct = clampPct(pct, kDockMinBottomPct, kDockMaxBottomPct);
    else if (edge == DockEdge::Top)
        topPct = clampPct(pct, kDockMinTopPct, kDockMaxTopPct);
    else
        sidePct = clampPct(pct, kDockMinSidePct, kDockMaxSidePct);
}

void DockSurface::ResizeDockedByDelta(const Rect& client, duetos::i32 deltaPx)
{
    if (mode != DockMode::Docked || deltaPx == 0)
        return;
    const Rect cur = SurfaceRect(client);
    if (edge == DockEdge::Left || edge == DockEdge::Right)
    {
        if (client.w == 0u)
            return;
        i64 target = static_cast<i64>(cur.w) + static_cast<i64>(deltaPx);
        if (target < 0)
            target = 0;
        const u32 pct = static_cast<u32>((static_cast<u64>(target) * 100ULL) / client.w);
        SetDockedSizePct(pct);
    }
    else if (edge == DockEdge::Bottom || edge == DockEdge::Top)
    {
        if (client.h == 0u)
            return;
        i64 target = static_cast<i64>(cur.h) + static_cast<i64>(deltaPx);
        if (target < 0)
            target = 0;
        const u32 pct = static_cast<u32>((static_cast<u64>(target) * 100ULL) / client.h);
        SetDockedSizePct(pct);
    }
}

Rect DockSurface::SurfaceRect(const Rect& client) const
{
    if (mode == DockMode::Floating)
        return ClampFloatToClient(ToScreenSpace(floatRect, client), client);

    if (mode == DockMode::Docked)
        return DockedRectForEdge(client, edge);

    return Rect{}; // Hidden
}

Rect DockSurface::ContentRect(const Rect& client) const
{
    if (mode != DockMode::Docked)
        return client; // Hidden / Floating overlay — no reflow.

    const Rect s = SurfaceRect(client);
    switch (edge)
    {
    case DockEdge::Left:
        return Rect{client.x + s.w, client.y, client.w - s.w, client.h};
    case DockEdge::Right:
        return Rect{client.x, client.y, client.w - s.w, client.h};
    case DockEdge::Top:
        return Rect{client.x, client.y + s.h, client.w, client.h - s.h};
    case DockEdge::Bottom:
        return Rect{client.x, client.y, client.w, client.h - s.h};
    default:
        return client;
    }
}

Rect DockSurface::ReflowContentRect(const Rect& client, const DockSurface& primary, const DockSurface& secondary)
{
    const Rect afterPrimary = primary.ContentRect(client);
    return secondary.ContentRect(afterPrimary);
}

void DockSurface::Summon(const Rect& client)
{
    if (mode != DockMode::Hidden)
        return; // already visible — preserve current Floating/Docked state.

    // Default to a floating card in the bottom-right if we have no prior rect.
    if (floatRect.w == 0 || floatRect.h == 0)
    {
        const u32 w = client.w * kDockSidePct / 100;
        const u32 h = client.h * kDockBottomPct / 100;
        const u32 x = (client.w > w + 16) ? client.x + client.w - w - 16 : client.x;
        const u32 y = (client.h > h + 16) ? client.y + client.h - h - 16 : client.y;
        floatRect = ToClientSpace(Rect{x, y, w, h}, client);
    }
    mode = DockMode::Floating;
}

void DockSurface::SummonWithSize(const Rect& client, u32 widthPct, u32 heightPct, u32 minW, u32 minH)
{
    if (mode != DockMode::Hidden)
        return;
    if (floatRect.w == 0u || floatRect.h == 0u)
    {
        u32 w = static_cast<u32>((static_cast<u64>(client.w) * widthPct) / 100ULL);
        u32 h = static_cast<u32>((static_cast<u64>(client.h) * heightPct) / 100ULL);
        if (w < minW)
            w = minW;
        if (h < minH)
            h = minH;
        if (w > client.w)
            w = client.w;
        if (h > client.h)
            h = client.h;
        const u32 x = (client.w > w + 12u) ? (client.x + client.w - w - 12u) : client.x;
        const u32 y = (client.h > h + 12u) ? (client.y + client.h - h - 12u) : client.y;
        floatRect = ToClientSpace(ClampFloatToClient(Rect{x, y, w, h}, client), client);
    }
    mode = DockMode::Floating;
}

void DockSurface::Dismiss()
{
    dragging = false;
    hoverEdge = DockEdge::None;
    mode = DockMode::Hidden; // floatRect / edge retained for re-summon.
}

void DockSurface::ToggleDockFloat(const Rect& client, DockEdge preferredEdge)
{
    dragging = false;
    hoverEdge = DockEdge::None;
    if (mode == DockMode::Hidden)
    {
        Summon(client);
        return;
    }
    if (mode == DockMode::Floating)
    {
        if (edge == DockEdge::None)
            edge = (preferredEdge != DockEdge::None) ? preferredEdge : DockEdge::Right;
        mode = DockMode::Docked;
        return;
    }
    // Docked -> Floating: the previous floatRect, or a default one.
    if (floatRect.w == 0u || floatRect.h == 0u)
    {
        const u32 w = client.w * kDockSidePct / 100u;
        const u32 h = client.h * kDockBottomPct / 100u;
        const u32 x = (client.w > w + 16u) ? (client.x + client.w - w - 16u) : client.x;
        const u32 y = (client.h > h + 16u) ? (client.y + client.h - h - 16u) : client.y;
        floatRect = ToClientSpace(Rect{x, y, w, h}, client);
    }
    mode = DockMode::Floating;
}

void DockSurface::DragBegin()
{
    dragging = true;
    hoverEdge = DockEdge::None;
}

void DockSurface::DragUpdate(const Rect& client, u32 cx, u32 cy)
{
    if (!dragging)
        return;
    hoverEdge = GutterHitWithHysteresis(client, cx, cy, hoverEdge);

    // A floating surface tracks the cursor (grabbed at its header).
    if (mode == DockMode::Floating)
    {
        // What is on screen is what the pointer holds: the clamped size.
        const u32 fullW = floatRect.w ? floatRect.w : client.w * kDockSidePct / 100;
        const u32 fullH = floatRect.h ? floatRect.h : client.h * kDockBottomPct / 100;
        const u32 w = (fullW < client.w) ? fullW : client.w;
        const u32 h = (fullH < client.h) ? fullH : client.h;
        i64 nx = static_cast<i64>(cx) - static_cast<i64>(w) / 2;
        i64 ny = static_cast<i64>(cy) - 8;
        const i64 maxX = static_cast<i64>(client.x) + static_cast<i64>(client.w) - static_cast<i64>(w);
        const i64 maxY = static_cast<i64>(client.y) + static_cast<i64>(client.h) - static_cast<i64>(h);
        if (nx < static_cast<i64>(client.x))
            nx = client.x;
        if (ny < static_cast<i64>(client.y))
            ny = client.y;
        if (nx > maxX)
            nx = (maxX < static_cast<i64>(client.x)) ? client.x : maxX;
        if (ny > maxY)
            ny = (maxY < static_cast<i64>(client.y)) ? client.y : maxY;
        floatRect = ToClientSpace(Rect{static_cast<u32>(nx), static_cast<u32>(ny), fullW, fullH}, client);
    }
}

void DockSurface::DragEnd(const Rect& client)
{
    dragging = false;
    if (hoverEdge != DockEdge::None)
    {
        mode = DockMode::Docked;
        edge = hoverEdge;
    }
    else if (mode != DockMode::Floating)
    {
        // Released in the middle while docked — pop back to a centred float.
        const u32 w = client.w * kDockSidePct / 100;
        const u32 h = client.h * kDockBottomPct / 100;
        floatRect = Rect{(client.w - w) / 2, (client.h - h) / 2, w, h};
        mode = DockMode::Floating;
    }
    hoverEdge = DockEdge::None;
}

Rect DockSurface::HeaderRect(const Rect& client) const
{
    if (mode == DockMode::Hidden)
        return Rect{0u, 0u, 0u, 0u};
    const Rect r = SurfaceRect(client);
    if (r.w == 0u || r.h <= 1u)
        return Rect{0u, 0u, 0u, 0u};
    const u32 avail = r.h - 1u;
    const u32 hh = (avail < kDockHeaderH) ? avail : kDockHeaderH;
    return Rect{r.x, r.y + 1u, r.w, hh};
}

Rect DockSurface::CloseBtnRect(const Rect& client) const
{
    const Rect hdr = HeaderRect(client);
    if (hdr.w < kDockHeaderBtnW + 4u || hdr.h < 8u)
        return Rect{0u, 0u, 0u, 0u};
    const u32 bh = (hdr.h > 4u && hdr.h - 4u < kDockHeaderBtnH) ? (hdr.h - 4u) : kDockHeaderBtnH;
    const u32 by = hdr.y + (hdr.h > bh ? (hdr.h - bh) / 2u : 0u);
    return Rect{hdr.x + hdr.w - kDockHeaderBtnW - 2u, by, kDockHeaderBtnW, bh};
}

Rect DockSurface::DockToggleBtnRect(const Rect& client) const
{
    const Rect hdr = HeaderRect(client);
    const Rect close = CloseBtnRect(client);
    if (close.w == 0u || hdr.w < 2u * kDockHeaderBtnW + 12u)
        return Rect{0u, 0u, 0u, 0u};
    const u32 x = close.x - kDockHeaderBtnW - 2u;
    return Rect{x, close.y, kDockHeaderBtnW, close.h};
}

DockHeaderHit DockSurface::HitTestSurface(const Rect& client, u32 cx, u32 cy) const
{
    if (mode == DockMode::Hidden)
        return DockHeaderHit::None;
    const Rect r = SurfaceRect(client);
    if (r.w == 0u || r.h == 0u || !r.Contains(cx, cy))
        return DockHeaderHit::None;
    const Rect close = CloseBtnRect(client);
    if (close.w > 0u && close.Contains(cx, cy))
        return DockHeaderHit::Close;
    const Rect toggle = DockToggleBtnRect(client);
    if (toggle.w > 0u && toggle.Contains(cx, cy))
        return DockHeaderHit::ToggleDock;
    const Rect hdr = HeaderRect(client);
    if (hdr.w > 0u && hdr.Contains(cx, cy))
        return DockHeaderHit::DragBar;
    return DockHeaderHit::Body;
}

// ---------------------------------------------------------------------------
// Interactive Library dock panel layout, hit-testing & Downloads log.
// ---------------------------------------------------------------------------

Rect LibraryTabRect(const Rect& surface, LibrarySection section)
{
    const u32 topOffset = 1u + kDockHeaderH;
    if (surface.w < 24u || surface.h <= topOffset + 4u)
        return Rect{0u, 0u, 0u, 0u};
    const u32 availH = surface.h - topOffset;
    const u32 tabH = (availH < kLibraryTabBarH) ? availH : kLibraryTabBarH;
    const u32 y = surface.y + topOffset;
    const u32 idx = static_cast<u32>(section);
    if (idx >= 3u)
        return Rect{0u, 0u, 0u, 0u};
    const u32 baseW = surface.w / 3u;
    const u32 x = surface.x + idx * baseW;
    const u32 w = (idx == 2u) ? (surface.w - 2u * baseW) : baseW;
    return Rect{x, y, w, tabH};
}

Rect LibraryListRect(const Rect& surface)
{
    const u32 topOffset = 1u + kDockHeaderH + kLibraryTabBarH + kLibraryPadY;
    if (surface.w <= 2u * kLibraryPadX || surface.h <= topOffset + kLibraryPadY)
        return Rect{0u, 0u, 0u, 0u};
    return Rect{surface.x + kLibraryPadX, surface.y + topOffset, surface.w - 2u * kLibraryPadX,
                surface.h - topOffset - kLibraryPadY};
}

u32 LibraryVisibleRows(const Rect& surface)
{
    const Rect list = LibraryListRect(surface);
    if (list.w == 0u || list.h < kLibraryRowH)
        return 0u;
    return list.h / kLibraryRowH;
}

u32 LibraryClampScroll(u32 scrollOffset, u32 itemCount, u32 visibleRows)
{
    if (visibleRows == 0u || itemCount <= visibleRows)
        return 0u;
    const u32 maxScroll = itemCount - visibleRows;
    return (scrollOffset > maxScroll) ? maxScroll : scrollOffset;
}

Rect LibraryRowRect(const Rect& surface, u32 visibleRow)
{
    const Rect list = LibraryListRect(surface);
    const u32 vis = LibraryVisibleRows(surface);
    if (vis == 0u || visibleRow >= vis)
        return Rect{0u, 0u, 0u, 0u};
    return Rect{list.x, list.y + visibleRow * kLibraryRowH, list.w, kLibraryRowH};
}

LibraryHit LibraryHitTest(const DockSurface& dock, const Rect& client, u32 cx, u32 cy, u32 itemCount, u32 scrollOffset)
{
    const DockHeaderHit hh = dock.HitTestSurface(client, cx, cy);
    if (hh == DockHeaderHit::None)
        return LibraryHit{};
    if (hh == DockHeaderHit::Close)
        return LibraryHit{LibraryHitKind::Close, LibrarySection::Bookmarks, 0u};
    if (hh == DockHeaderHit::ToggleDock)
        return LibraryHit{LibraryHitKind::ToggleDock, LibrarySection::Bookmarks, 0u};
    if (hh == DockHeaderHit::DragBar)
        return LibraryHit{LibraryHitKind::DragBar, LibrarySection::Bookmarks, 0u};

    const Rect surf = dock.SurfaceRect(client);
    constexpr LibrarySection kSections[3] = {LibrarySection::Bookmarks, LibrarySection::History,
                                             LibrarySection::Downloads};
    for (u32 i = 0u; i < 3u; ++i)
    {
        const Rect tr = LibraryTabRect(surf, kSections[i]);
        if (tr.w > 0u && tr.Contains(cx, cy))
            return LibraryHit{LibraryHitKind::Tab, kSections[i], 0u};
    }

    const Rect list = LibraryListRect(surf);
    const u32 vis = LibraryVisibleRows(surf);
    if (vis > 0u && itemCount > 0u && list.Contains(cx, cy))
    {
        const u32 clampedScroll = LibraryClampScroll(scrollOffset, itemCount, vis);
        const u32 relRow = (cy - list.y) / kLibraryRowH;
        if (relRow < vis)
        {
            const u32 idx = clampedScroll + relRow;
            if (idx < itemCount)
                return LibraryHit{LibraryHitKind::Row, LibrarySection::Bookmarks, idx};
        }
    }

    return LibraryHit{LibraryHitKind::Body, LibrarySection::Bookmarks, 0u};
}

u32 LibraryHistoryItemIndex(u32 displayRow, u32 historyCount)
{
    if (historyCount == 0u || displayRow >= historyCount)
        return historyCount;
    return historyCount - 1u - displayRow;
}

void DownloadLog::Clear()
{
    count = 0u;
    for (u32 i = 0u; i < kDownloadHistoryCap; ++i)
        entries[i] = DownloadEntry{};
}

void DownloadLog::Record(const char* filename, const char* url, u32 bytes, bool ok)
{
    if (filename == nullptr || filename[0] == '\0')
        return;
    const u32 keep = (count < kDownloadHistoryCap) ? count : (kDownloadHistoryCap - 1u);
    for (u32 i = keep; i > 0u; --i)
        entries[i] = entries[i - 1u];
    entries[0] = DownloadEntry{};
    CopyStrCap(entries[0].filename, kDownloadNameCap, filename);
    CopyStrCap(entries[0].url, kDownloadUrlCap, url);
    entries[0].bytes = bytes;
    entries[0].ok = ok;
    if (count < kDownloadHistoryCap)
        ++count;
}

void FormatDownloadBytes(u32 bytes, char* out, u32 cap)
{
    if (out == nullptr || cap == 0u)
        return;
    out[0] = '\0';
    u32 pos = 0u;
    if (bytes < 1024u)
    {
        AppendUint(out, cap, &pos, bytes);
        AppendLit(out, cap, &pos, " B");
        return;
    }
    if (bytes < 1024u * 1024u)
    {
        const u32 whole = bytes / 1024u;
        const u32 tenth = ((bytes % 1024u) * 10u) / 1024u;
        AppendUint(out, cap, &pos, whole);
        AppendLit(out, cap, &pos, ".");
        AppendUint(out, cap, &pos, tenth);
        AppendLit(out, cap, &pos, " KB");
        return;
    }
    const u32 whole = bytes / (1024u * 1024u);
    const u32 tenth = static_cast<u32>((static_cast<u64>(bytes % (1024u * 1024u)) * 10ULL) / (1024ULL * 1024ULL));
    AppendUint(out, cap, &pos, whole);
    AppendLit(out, cap, &pos, ".");
    AppendUint(out, cap, &pos, tenth);
    AppendLit(out, cap, &pos, " MB");
}

// ---------------------------------------------------------------------------
// Interactive Assistant (`✦ Ask`) dock panel layout & hit-testing.
// ---------------------------------------------------------------------------

Rect AssistantChipBarRect(const Rect& surface)
{
    const u32 topOffset = 1u + kDockHeaderH;
    if (surface.w < 48u || surface.h <= topOffset + kAssistantInputBarH + kAssistantChipBarH + 8u)
    {
        return Rect{0u, 0u, 0u, 0u};
    }
    return Rect{surface.x + 6u, surface.y + topOffset + 3u, surface.w - 12u, kAssistantChipBarH - 4u};
}

Rect AssistantChipRect(const Rect& surface, u32 chipIndex)
{
    if (chipIndex >= kAssistantChipCount)
    {
        return Rect{0u, 0u, 0u, 0u};
    }
    const Rect bar = AssistantChipBarRect(surface);
    constexpr u32 kGap = 4u;
    const u32 totalGap = (kAssistantChipCount - 1u) * kGap;
    if (bar.w < kAssistantChipCount * 20u + totalGap || bar.h == 0u)
    {
        return Rect{0u, 0u, 0u, 0u};
    }
    const u32 usable = bar.w - totalGap;
    const u32 baseW = usable / kAssistantChipCount;
    const u32 x = bar.x + chipIndex * (baseW + kGap);
    const u32 w = (chipIndex + 1u == kAssistantChipCount) ? (bar.x + bar.w - x) : baseW;
    return Rect{x, bar.y, w, bar.h};
}

Rect AssistantInputPillRect(const Rect& surface)
{
    const u32 topOffset = 1u + kDockHeaderH;
    if (surface.w < 48u || surface.h <= topOffset + kAssistantInputBarH + 8u)
    {
        return Rect{0u, 0u, 0u, 0u};
    }
    return Rect{surface.x + 6u, surface.y + surface.h - kAssistantInputBarH - 4u, surface.w - 12u,
                kAssistantInputBarH - 2u};
}

Rect AssistantSendBtnRect(const Rect& surface)
{
    const Rect pill = AssistantInputPillRect(surface);
    if (pill.w < 104u || pill.h <= 6u)
    {
        return Rect{0u, 0u, 0u, 0u};
    }
    constexpr u32 kBtnW = 34u;
    return Rect{pill.x + pill.w - kBtnW - 3u, pill.y + 3u, kBtnW, pill.h - 6u};
}

Rect AssistantTranscriptRect(const Rect& surface)
{
    const u32 topOffset = 1u + kDockHeaderH;
    if (surface.w <= 12u || surface.h <= topOffset + 12u)
    {
        return Rect{0u, 0u, 0u, 0u};
    }
    const Rect chips = AssistantChipBarRect(surface);
    const Rect input = AssistantInputPillRect(surface);
    const u32 top = (chips.w > 0u) ? (chips.y + chips.h + 4u) : (surface.y + topOffset + 4u);
    const u32 bot = (input.w > 0u) ? ((input.y > 4u) ? (input.y - 4u) : input.y)
                                   : ((surface.y + surface.h > 4u) ? (surface.y + surface.h - 4u) : surface.y);
    if (bot <= top || (bot - top) < kAssistantLineH)
    {
        return Rect{0u, 0u, 0u, 0u};
    }
    return Rect{surface.x + 6u, top, surface.w - 12u, bot - top};
}

Rect AssistantScrollbarRect(const Rect& surface, bool hasOverflow)
{
    if (!hasOverflow)
    {
        return Rect{0u, 0u, 0u, 0u};
    }
    const Rect tr = AssistantTranscriptRect(surface);
    if (tr.w < 36u || tr.h < kAssistantLineH)
    {
        return Rect{0u, 0u, 0u, 0u};
    }
    return Rect{tr.x + tr.w - 8u, tr.y, 8u, tr.h};
}

u32 AssistantVisibleLines(const Rect& surface)
{
    const Rect tr = AssistantTranscriptRect(surface);
    if (tr.w == 0u || tr.h < kAssistantLineH)
    {
        return 0u;
    }
    return tr.h / kAssistantLineH;
}

u32 AssistantMaxCharsPerLine(const Rect& surface, bool hasOverflow)
{
    const Rect tr = AssistantTranscriptRect(surface);
    const u32 sbW = hasOverflow ? 10u : 0u;
    constexpr u32 kBubblePadX = 14u;
    if (tr.w <= sbW + kBubblePadX + 8u)
    {
        return 0u;
    }
    return (tr.w - sbW - kBubblePadX) / 8u;
}

AssistantHit AssistantHitTest(const DockSurface& dock, const Rect& client, u32 cx, u32 cy, bool hasScrollOverflow)
{
    const DockHeaderHit hh = dock.HitTestSurface(client, cx, cy);
    if (hh == DockHeaderHit::None)
    {
        return AssistantHit{};
    }
    if (hh == DockHeaderHit::Close)
    {
        return AssistantHit{AssistantHitKind::Close, 0u};
    }
    if (hh == DockHeaderHit::ToggleDock)
    {
        return AssistantHit{AssistantHitKind::ToggleDock, 0u};
    }
    if (hh == DockHeaderHit::DragBar)
    {
        return AssistantHit{AssistantHitKind::DragBar, 0u};
    }

    const Rect surf = dock.SurfaceRect(client);
    for (u32 i = 0u; i < kAssistantChipCount; ++i)
    {
        const Rect cr = AssistantChipRect(surf, i);
        if (cr.w > 0u && cr.Contains(cx, cy))
        {
            return AssistantHit{AssistantHitKind::Chip, i};
        }
    }

    const Rect sendBtn = AssistantSendBtnRect(surf);
    if (sendBtn.w > 0u && sendBtn.Contains(cx, cy))
    {
        return AssistantHit{AssistantHitKind::SendBtn, 0u};
    }

    const Rect pill = AssistantInputPillRect(surf);
    if (pill.w > 0u && pill.Contains(cx, cy))
    {
        return AssistantHit{AssistantHitKind::InputBox, 0u};
    }

    const Rect sb = AssistantScrollbarRect(surf, hasScrollOverflow);
    if (sb.w > 0u && sb.Contains(cx, cy))
    {
        return AssistantHit{AssistantHitKind::Scrollbar, 0u};
    }

    const Rect tr = AssistantTranscriptRect(surf);
    if (tr.w > 0u && tr.Contains(cx, cy))
    {
        return AssistantHit{AssistantHitKind::Transcript, 0u};
    }

    return AssistantHit{AssistantHitKind::Body, 0u};
}

} // namespace duetos::apps::browser
