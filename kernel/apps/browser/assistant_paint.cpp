#include "apps/browser/assistant_backend.h"
#include "apps/browser/dock_surface.h"
#include "apps/browser/start_page.h"
#include "apps/browser/tokens.h"

#include "drivers/input/ps2kbd.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/scrollbar.h"
#include "util/utf8.h"

namespace duetos::apps::browser
{

static_assert(kAssistKeyArrowUp == static_cast<duetos::u16>(duetos::drivers::input::kKeyArrowUp));
static_assert(kAssistKeyArrowDown == static_cast<duetos::u16>(duetos::drivers::input::kKeyArrowDown));
static_assert(kAssistKeyArrowLeft == static_cast<duetos::u16>(duetos::drivers::input::kKeyArrowLeft));
static_assert(kAssistKeyArrowRight == static_cast<duetos::u16>(duetos::drivers::input::kKeyArrowRight));
static_assert(kAssistKeyHome == static_cast<duetos::u16>(duetos::drivers::input::kKeyHome));
static_assert(kAssistKeyEnd == static_cast<duetos::u16>(duetos::drivers::input::kKeyEnd));
static_assert(kAssistKeyPageUp == static_cast<duetos::u16>(duetos::drivers::input::kKeyPageUp));
static_assert(kAssistKeyPageDown == static_cast<duetos::u16>(duetos::drivers::input::kKeyPageDown));
static_assert(kAssistKeyDelete == static_cast<duetos::u16>(duetos::drivers::input::kKeyDelete));

namespace
{
using duetos::i32;
using duetos::u32;
using duetos::drivers::video::FramebufferBlendRoundRect;
using duetos::drivers::video::FramebufferDrawLine;
using duetos::drivers::video::FramebufferDrawRect;
using duetos::drivers::video::FramebufferDrawRoundRect;
using duetos::drivers::video::FramebufferDrawString;
using duetos::drivers::video::FramebufferFillRect;
using duetos::drivers::video::FramebufferFillRoundRect;
using duetos::drivers::video::ScrollbarPaint;
using duetos::drivers::video::ScrollbarState;

u32 StrLenLocal(const char* s)
{
    if (s == nullptr)
    {
        return 0u;
    }
    u32 n = 0u;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

void DrawClippedText(u32 x, u32 y, const char* s, u32 maxChars, u32 fg, u32 bg)
{
    if (s == nullptr || maxChars == 0u)
    {
        return;
    }
    char buf[96];
    const u32 cap = (maxChars < static_cast<u32>(sizeof(buf) - 1u)) ? maxChars : static_cast<u32>(sizeof(buf) - 1u);
    const u32 len = StrLenLocal(s);
    if (len <= cap)
    {
        FramebufferDrawString(x, y, s, fg, bg);
        return;
    }
    const u32 copy = (cap >= 3u) ? (cap - 2u) : cap;
    for (u32 i = 0u; i < copy; ++i)
    {
        buf[i] = s[i];
    }
    if (cap >= 3u)
    {
        buf[copy] = '.';
        buf[copy + 1u] = '.';
        buf[copy + 2u] = '\0';
    }
    else
    {
        buf[copy] = '\0';
    }
    FramebufferDrawString(x, y, buf, fg, bg);
}

void DrawSliceText(u32 x, u32 y, const char* s, u32 len, u32 maxChars, u32 fg, u32 bg)
{
    if (s == nullptr || len == 0u || maxChars == 0u)
    {
        return;
    }
    // `maxChars` counts glyph cells (code points); only whole ones are copied.
    char buf[384];
    u32 n = 0u;
    for (u32 cells = 0u; n < len && cells < maxChars; ++cells)
    {
        u32 used = 1u;
        (void)duetos::util::Utf8DecodeNext(s + n, len - n, &used);
        if (n + used + 1u > static_cast<u32>(sizeof(buf)))
        {
            break;
        }
        for (u32 i = 0u; i < used; ++i, ++n)
        {
            buf[n] = s[n];
        }
    }
    buf[n] = '\0';
    FramebufferDrawString(x, y, buf, fg, bg);
}

void DrawSparkGlyph(i32 cx, i32 cy, u32 rgb)
{
    if (cx < 6 || cy < 6)
    {
        return;
    }
    FramebufferFillRect(static_cast<u32>(cx), static_cast<u32>(cy - 5), 1u, 11u, rgb);
    FramebufferFillRect(static_cast<u32>(cx - 5), static_cast<u32>(cy), 11u, 1u, rgb);
    FramebufferFillRect(static_cast<u32>(cx - 1), static_cast<u32>(cy - 2), 3u, 5u, rgb);
    FramebufferFillRect(static_cast<u32>(cx - 2), static_cast<u32>(cy - 1), 5u, 3u, rgb);
}

void DrawCloseXGlyph(i32 cx, i32 cy, i32 half, u32 rgb)
{
    if (cx < half + 1 || cy < half + 1)
    {
        return;
    }
    FramebufferDrawLine(cx - half, cy - half, cx + half, cy + half, rgb);
    FramebufferDrawLine(cx - half, cy + half, cx + half, cy - half, rgb);
}

void DrawDockToggleGlyph(i32 cx, i32 cy, bool docked, u32 rgb, u32 bg)
{
    if (cx < 5 || cy < 5)
    {
        return;
    }
    if (!docked)
    {
        FramebufferDrawRect(static_cast<u32>(cx - 4), static_cast<u32>(cy - 4), 9u, 9u, rgb, 1u);
        FramebufferFillRect(static_cast<u32>(cx + 1), static_cast<u32>(cy - 3), 3u, 7u, rgb);
    }
    else
    {
        FramebufferDrawRect(static_cast<u32>(cx - 2), static_cast<u32>(cy - 4), 7u, 7u, rgb, 1u);
        FramebufferFillRect(static_cast<u32>(cx - 4), static_cast<u32>(cy - 2), 7u, 7u, bg);
        FramebufferDrawRect(static_cast<u32>(cx - 4), static_cast<u32>(cy - 2), 7u, 7u, rgb, 1u);
    }
}

void DrawSendArrowGlyph(i32 cx, i32 cy, u32 rgb)
{
    if (cx < 5 || cy < 5)
    {
        return;
    }
    FramebufferFillRect(static_cast<u32>(cx - 4), static_cast<u32>(cy), 8u, 1u, rgb);
    FramebufferDrawLine(cx + 1, cy - 3, cx + 4, cy, rgb);
    FramebufferDrawLine(cx + 1, cy + 3, cx + 4, cy, rgb);
}

void DrawAssistantHeader(const DockSurface& dock, const AssistantSession& session, const AssistantPageContext& ctx,
                         const Rect& body, const tokens::BrowserPalette& pal, const AssistantHit& hoverHit)
{
    const Rect r = dock.SurfaceRect(body);
    if (r.w == 0u || r.h == 0u)
    {
        return;
    }
    const u32 cornerRad = (dock.mode == DockMode::Floating) ? tokens::kRadPanel : 0u;
    if (cornerRad > 0u)
    {
        FramebufferFillRoundRect(r.x, r.y, r.w, r.h, cornerRad, pal.panel);
        FramebufferDrawRoundRect(r.x, r.y, r.w, r.h, cornerRad, pal.border);
        if (r.w > 8u)
        {
            FramebufferFillRect(r.x + 4u, r.y, r.w - 8u, (r.h < 2u) ? r.h : 2u, pal.accent_teal);
        }
    }
    else
    {
        FramebufferFillRect(r.x, r.y, r.w, r.h, pal.panel);
        FramebufferDrawRect(r.x, r.y, r.w, r.h, pal.border, 1u);
        FramebufferFillRect(r.x, r.y, r.w, (r.h < 2u) ? r.h : 2u, pal.accent_teal);
    }

    const Rect hdr = dock.HeaderRect(body);
    if (hdr.w < 8u || hdr.h < 12u)
    {
        return; // the glyphs and the title need that much; the frame is all that fits
    }
    const u32 hdrFillW = hdr.w - 2u;
    if (cornerRad > 0u && hdr.h > 4u)
    {
        FramebufferFillRoundRect(hdr.x + 1u, hdr.y + 1u, hdrFillW, hdr.h - 1u, cornerRad - 1u, pal.panel_hi);
        FramebufferFillRect(hdr.x + 1u, hdr.y + hdr.h / 2u, hdrFillW, hdr.h - hdr.h / 2u, pal.panel_hi);
    }
    else
    {
        FramebufferFillRect(hdr.x + 1u, hdr.y, hdrFillW, hdr.h, pal.panel_hi);
    }
    if (hdr.h >= 2u)
    {
        FramebufferFillRect(hdr.x + 1u, hdr.y + hdr.h - 1u, hdrFillW, 1u, pal.border);
    }

    const Rect toggleBtn = dock.DockToggleBtnRect(body);
    const Rect closeBtn = dock.CloseBtnRect(body);
    const u32 controlsLeft = (toggleBtn.w > 0u) ? toggleBtn.x : ((closeBtn.w > 0u) ? closeBtn.x : (hdr.x + hdr.w - 4u));

    const i32 midY = static_cast<i32>(hdr.y + hdr.h / 2u);
    if (hdr.w >= 48u)
    {
        DrawSparkGlyph(static_cast<i32>(hdr.x + 12u), midY, pal.accent_teal);
    }
    const u32 titleX = hdr.x + 22u;
    const u32 textY = hdr.y + ((hdr.h > 8u) ? ((hdr.h - 8u) / 2u) : 0u);
    if (controlsLeft > titleX + 24u)
    {
        DrawClippedText(titleX, textY, "Ask", 4u, pal.ink_bright, pal.panel_hi);
    }

    // Honest mode badge pill: clearly distinguishes On-Device local mode vs Remote LLM.
    const char* badgeText = session.inFlight ? "THINKING" : (ctx.remoteConfigured ? "REMOTE" : "ON-DEVICE");
    const u32 badgeChars = StrLenLocal(badgeText);
    const u32 badgeW = badgeChars * 8u + 10u;
    const u32 minXAfterTitle = titleX + 32u;
    if (controlsLeft > minXAfterTitle + badgeW + 6u && hdr.h >= 16u)
    {
        const u32 bx = controlsLeft - badgeW - 6u;
        const u32 bh = 14u;
        const u32 by = hdr.y + (hdr.h - bh) / 2u;
        const u32 badgeAccent = session.inFlight ? pal.accent_amber : pal.accent_teal;
        const u32 badgeBg = pal.ask_active_bg;
        FramebufferFillRoundRect(bx, by, badgeW, bh, 6u, badgeBg);
        FramebufferDrawRoundRect(bx, by, badgeW, bh, 6u, badgeAccent);
        FramebufferDrawString(bx + 5u, by + 3u, badgeText, badgeAccent, badgeBg);
    }

    if (toggleBtn.w > 0u)
    {
        const bool hovToggle = (hoverHit.kind == AssistantHitKind::ToggleDock);
        const u32 btnBg = hovToggle ? pal.ask_active_bg : pal.panel_hi;
        if (hovToggle)
        {
            FramebufferFillRoundRect(toggleBtn.x, toggleBtn.y, toggleBtn.w, toggleBtn.h, 4u, btnBg);
        }
        DrawDockToggleGlyph(static_cast<i32>(toggleBtn.x + toggleBtn.w / 2u),
                            static_cast<i32>(toggleBtn.y + toggleBtn.h / 2u), (dock.mode == DockMode::Docked),
                            hovToggle ? pal.accent_teal : pal.ink_mute, btnBg);
    }

    if (closeBtn.w > 0u)
    {
        const bool hovClose = (hoverHit.kind == AssistantHitKind::Close);
        if (hovClose)
        {
            FramebufferFillRoundRect(closeBtn.x, closeBtn.y, closeBtn.w, closeBtn.h, 4u, pal.accent_danger);
        }
        DrawCloseXGlyph(static_cast<i32>(closeBtn.x + closeBtn.w / 2u), static_cast<i32>(closeBtn.y + closeBtn.h / 2u),
                        3, hovClose ? 0x00FFFFFFu : pal.ink_mute);
    }
}

} // namespace

void PaintAssistantDockSurface(const DockSurface& dock, AssistantSession& session, const AssistantPageContext& ctx,
                               const Rect& body, const tokens::BrowserPalette& pal, bool inputFocused,
                               const AssistantHit& hoverHit)
{
    if (dock.mode == DockMode::Hidden)
    {
        return;
    }

    // Live edge-snap preview ghost while dragging the header.
    const Rect ghost = dock.SnapPreviewRect(body);
    if (ghost.w > 0u && ghost.h > 0u)
    {
        FramebufferBlendRoundRect(ghost.x, ghost.y, ghost.w, ghost.h, tokens::kRadPanel, pal.focus_halo_argb);
        FramebufferDrawRoundRect(ghost.x, ghost.y, ghost.w, ghost.h, tokens::kRadPanel, pal.accent_teal);
    }

    const Rect surf = dock.SurfaceRect(body);
    if (surf.w == 0u || surf.h == 0u)
    {
        return;
    }

    session.EnsureWelcome();
    DrawAssistantHeader(dock, session, ctx, body, pal, hoverHit);

    // 1. Context-adaptive Quick-Action Chips row.
    for (u32 i = 0u; i < kAssistantChipCount; ++i)
    {
        const Rect cr = AssistantChipRect(surf, i);
        if (cr.w == 0u || cr.h == 0u)
        {
            continue;
        }
        const bool hov = (hoverHit.kind == AssistantHitKind::Chip && hoverHit.chipIndex == i);
        const u32 chipBg = hov ? pal.ask_active_bg : pal.panel_hi;
        const u32 chipBorder = hov ? pal.accent_teal : pal.border;
        const u32 chipFg = hov ? pal.ink_hover : pal.accent_teal;
        FramebufferFillRoundRect(cr.x, cr.y, cr.w, cr.h, 9u, chipBg);
        FramebufferDrawRoundRect(cr.x, cr.y, cr.w, cr.h, 9u, chipBorder);

        const char* lbl = AssistantChipLabel(i, ctx);
        const u32 maxChars = (cr.w > 8u) ? ((cr.w - 8u) / 8u) : 0u;
        const u32 lblLen = StrLenLocal(lbl);
        const u32 visLen = (lblLen < maxChars) ? lblLen : maxChars;
        const u32 textPx = visLen * 8u;
        const u32 tx = cr.x + ((cr.w > textPx) ? ((cr.w - textPx) / 2u) : 2u);
        const u32 ty = cr.y + ((cr.h > 8u) ? ((cr.h - 8u) / 2u) : 0u);
        DrawClippedText(tx, ty, lbl, maxChars, chipFg, chipBg);
    }

    // 2. Word-wrapped scrollable message bubble transcript.
    const Rect tr = AssistantTranscriptRect(surf);
    const u32 visLines = AssistantVisibleLines(surf);
    if (tr.w > 0u && visLines > 0u)
    {
        AssistantVisualLine lines[kAssistantMaxVisualLines];
        u32 maxCols = AssistantMaxCharsPerLine(surf, /*hasOverflow=*/false);
        u32 totalLines = session.BuildVisualLines(maxCols, nullptr, 0u);
        const bool hasOverflow = (totalLines > visLines);
        if (hasOverflow)
        {
            maxCols = AssistantMaxCharsPerLine(surf, /*hasOverflow=*/true);
            totalLines = session.BuildVisualLines(maxCols, nullptr, 0u);
        }
        // Scroll over the whole transcript, then lay out the window in view.
        const u32 shownLines = (visLines < kAssistantMaxVisualLines) ? visLines : kAssistantMaxVisualLines;
        const u32 firstLine = session.ClampScroll(totalLines, shownLines);
        (void)session.BuildVisualLines(maxCols, lines, shownLines, firstLine);
        const u32 inView = (totalLines > firstLine) ? (totalLines - firstLine) : 0u;
        const u32 rows = (inView < shownLines) ? inView : shownLines;
        const Rect sb = AssistantScrollbarRect(surf, hasOverflow);
        const u32 bubbleAreaW = (sb.w > 0u && tr.w > sb.w + 4u) ? (tr.w - sb.w - 4u) : tr.w;

        // Group contiguous visible rows belonging to the same message into clean rounded bubble cards.
        u32 vr = 0u;
        while (vr < rows)
        {
            const AssistantVisualLine& startVl = lines[vr];
            if (startVl.isHeader == 2u)
            {
                ++vr;
                continue;
            }
            const u8 msgIdx = startVl.msgIndex;
            u32 span = 1u;
            while ((vr + span) < rows)
            {
                const AssistantVisualLine& nextVl = lines[vr + span];
                if (nextVl.isHeader == 2u || nextVl.msgIndex != msgIdx)
                {
                    break;
                }
                ++span;
            }

            const bool isUser = (startVl.role == AssistantMsgRole::User);
            const u32 indent = (isUser && bubbleAreaW > 48u) ? 16u : 0u;
            const u32 bx = tr.x + indent;
            const u32 bw = (bubbleAreaW > indent) ? (bubbleAreaW - indent) : bubbleAreaW;
            const u32 by = tr.y + vr * kAssistantLineH;
            const u32 bh = span * kAssistantLineH;
            const u32 bubbleBg = isUser ? pal.ask_active_bg : (pal.light ? pal.prompt_bg : pal.panel_hi);
            const u32 bubbleBorder = isUser ? pal.accent_teal : pal.border;

            if (bw > 6u && bh >= 8u)
            {
                FramebufferFillRoundRect(bx, by, bw, bh, 6u, bubbleBg);
                FramebufferDrawRoundRect(bx, by, bw, bh, 6u, bubbleBorder);
                if (!isUser && bh > 6u)
                {
                    const u32 stripeCol =
                        (startVl.role == AssistantMsgRole::AssistantRemote) ? pal.accent_amber : pal.accent_teal;
                    FramebufferFillRect(bx + 1u, by + 3u, 2u, bh - 6u, stripeCol);
                }
            }

            for (u32 k = 0u; k < span; ++k)
            {
                const AssistantVisualLine& vl = lines[vr + k];
                const u32 rowY = by + k * kAssistantLineH + 2u;
                const u32 textX = bx + (isUser ? 7u : 8u);
                const u32 rowMaxChars = (bw > 14u) ? ((bw - 14u) / 8u) : 0u;
                if (vl.isHeader == 1u)
                {
                    const char* hdrLabel =
                        isUser
                            ? "You"
                            : ((vl.role == AssistantMsgRole::AssistantRemote) ? "* Remote LLM" : "* Local Assistant");
                    const u32 hdrCol =
                        isUser ? pal.accent_teal
                               : ((vl.role == AssistantMsgRole::AssistantRemote) ? pal.accent_amber : pal.accent_teal);
                    if (!isUser && bw > 24u)
                    {
                        DrawSparkGlyph(static_cast<i32>(textX + 3u), static_cast<i32>(rowY + 4u), hdrCol);
                        DrawClippedText(textX + 10u, rowY, hdrLabel + 2, (rowMaxChars > 1u) ? (rowMaxChars - 1u) : 0u,
                                        hdrCol, bubbleBg);
                    }
                    else
                    {
                        DrawClippedText(textX, rowY, hdrLabel, rowMaxChars, hdrCol, bubbleBg);
                    }
                }
                else if (vl.msgIndex < session.messageCount && vl.len > 0u)
                {
                    const char* base = session.messages[vl.msgIndex].text;
                    if (vl.startOff < session.messages[vl.msgIndex].len)
                    {
                        DrawSliceText(textX, rowY, base + vl.startOff, vl.len, rowMaxChars,
                                      isUser ? pal.ink_bright : pal.ink, bubbleBg);
                    }
                }
            }

            vr += span;
        }

        if (sb.w > 0u && sb.h > 0u)
        {
            ScrollbarPaint(sb.x, sb.y, sb.w, sb.h, ScrollbarState{totalLines, shownLines, firstLine});
        }
    }

    // 3. Bottom Input Pill with zero-overlap caret, placeholder, horizontal windowing, and Send button.
    const Rect pill = AssistantInputPillRect(surf);
    if (pill.w > 0u && pill.h > 0u)
    {
        if (inputFocused && pill.x >= 2u && pill.y >= 2u)
        {
            FramebufferBlendRoundRect(pill.x - 2u, pill.y - 2u, pill.w + 4u, pill.h + 4u, 12u, pal.focus_halo_argb);
        }
        FramebufferFillRoundRect(pill.x, pill.y, pill.w, pill.h, 10u, pal.prompt_bg);
        FramebufferDrawRoundRect(pill.x, pill.y, pill.w, pill.h, 10u, inputFocused ? pal.accent_teal : pal.border);
        if (inputFocused && pill.w > 4u && pill.h > 4u)
        {
            FramebufferDrawRoundRect(pill.x + 1u, pill.y + 1u, pill.w - 2u, pill.h - 2u, 9u, pal.accent_teal);
        }

        const Rect sendBtn = AssistantSendBtnRect(surf);
        const u32 textX = pill.x + 8u;
        const u32 textRight =
            (sendBtn.w > 0u && sendBtn.x > 6u) ? (sendBtn.x - 6u) : ((pill.w > 8u) ? (pill.x + pill.w - 8u) : pill.x);
        const u32 availPx = (textRight > textX) ? (textRight - textX) : 0u;
        const u32 maxChars = availPx / 8u;
        const u32 textY = pill.y + ((pill.h > 8u) ? ((pill.h - 8u) / 2u) : 0u);
        const u32 caretH = (pill.h > 10u) ? (pill.h - 10u) : pill.h;
        const u32 caretY = pill.y + ((pill.h > caretH) ? ((pill.h - caretH) / 2u) : 0u);

        if (session.inputLen == 0u)
        {
            if (inputFocused)
            {
                // Caret sits cleanly at textX; placeholder starts 6px to the right (zero overlap!).
                FramebufferFillRect(textX, caretY, 2u, caretH, pal.accent_teal);
                if (maxChars > 1u)
                {
                    DrawClippedText(textX + 6u, textY, "Ask page, 0xFF, shortcuts...", maxChars - 1u, pal.ink_dim,
                                    pal.prompt_bg);
                }
            }
            else if (maxChars > 0u)
            {
                DrawClippedText(textX, textY, ctx.remoteConfigured ? "Click to ask..." : "Click to ask locally...",
                                maxChars, pal.ink_dim, pal.prompt_bg);
            }
        }
        else if (maxChars > 0u)
        {
            const u32 visCap = (maxChars > 1u) ? (maxChars - 1u) : 1u;
            const u32 caret = (session.caretPos <= session.inputLen) ? session.caretPos : session.inputLen;
            u32 winStart = 0u;
            if (caret > visCap)
            {
                winStart = caret - visCap;
            }
            if (winStart + visCap < session.inputLen && session.inputLen > visCap && caret == session.inputLen)
            {
                winStart = session.inputLen - visCap;
            }
            const u32 winLen = ((session.inputLen - winStart) < visCap) ? (session.inputLen - winStart) : visCap;
            DrawSliceText(textX, textY, session.input + winStart, winLen, visCap, pal.ink_bright, pal.prompt_bg);

            if (inputFocused)
            {
                const u32 caretCol = caret - winStart;
                const u32 caretX = textX + caretCol * 8u;
                if (caretX + 2u <= textRight + 2u)
                {
                    FramebufferFillRect(caretX, caretY, 2u, caretH, pal.accent_teal);
                }
            }
        }

        if (sendBtn.w > 0u && sendBtn.h > 0u)
        {
            const bool canSend = (session.inputLen > 0u && !session.inFlight);
            const bool hovSend = canSend && (hoverHit.kind == AssistantHitKind::SendBtn);
            const u32 sendBg = hovSend ? pal.accent_teal : (canSend ? pal.ask_active_bg : pal.panel_hi);
            const u32 sendFg =
                hovSend ? (pal.light ? 0x00FFFFFFu : pal.canvas) : (canSend ? pal.accent_teal : pal.ink_dim);
            FramebufferFillRoundRect(sendBtn.x, sendBtn.y, sendBtn.w, sendBtn.h, 7u, sendBg);
            if (canSend && !hovSend)
            {
                FramebufferDrawRoundRect(sendBtn.x, sendBtn.y, sendBtn.w, sendBtn.h, 7u, pal.accent_teal);
            }
            DrawSendArrowGlyph(static_cast<i32>(sendBtn.x + sendBtn.w / 2u),
                               static_cast<i32>(sendBtn.y + sendBtn.h / 2u), sendFg);
        }
    }
}

void PaintStartPage(const StartPage& page, const Rect& content, const tokens::BrowserPalette& pal,
                    const StartHit& hoverHit)
{
    if (content.w == 0u || content.h == 0u)
    {
        return;
    }
    FramebufferFillRect(content.x, content.y, content.w, content.h, pal.canvas);

    // 1. Wordmark emblem + subtitle.
    const Rect wm = page.WordmarkRect(content);
    constexpr u32 kWordmarkTextX = 50u;
    if (wm.w > 0u)
    {
        DrawSparkGlyph(static_cast<i32>(wm.x + 36u), static_cast<i32>(wm.y + 12u), pal.accent_teal);
        const u32 room = content.x + content.w - (wm.x + kWordmarkTextX);
        DrawClippedText(wm.x + kWordmarkTextX, wm.y + 8u, "DuetOS", room / 8u, pal.ink_bright, pal.canvas);
    }
    if (content.w >= 300u && content.h >= 280u)
    {
        const char* kSub = AssistantRemoteIsConfigured() ? "Private Browser  *  Remote Assistant"
                                                         : "Private Browser  *  On-Device Assistant";
        const u32 subPx = StrLenLocal(kSub) * 8u;
        const u32 subX = content.x + ((content.w > subPx) ? ((content.w - subPx) / 2u) : 4u);
        DrawClippedText(subX, wm.y + 24u, kSub, (content.x + content.w - subX) / 8u, pal.ink_dim, pal.canvas);
    }

    // 2. Centered Ask / URL Prompt Pill.
    const Rect pr = page.PromptRect(content);
    const bool hovPrompt = (hoverHit.kind == StartHitKind::Prompt);
    if (hovPrompt && pr.x >= 2u && pr.y >= 2u)
    {
        FramebufferBlendRoundRect(pr.x - 2u, pr.y - 2u, pr.w + 4u, pr.h + 4u, tokens::kRadPill + 2u,
                                  pal.focus_halo_argb);
    }
    if (pr.w == 0u)
    {
        return; // too low or too narrow for the prompt, and so for what is below it
    }
    FramebufferFillRoundRect(pr.x, pr.y, pr.w, pr.h, tokens::kRadPill, pal.prompt_bg);
    FramebufferDrawRoundRect(pr.x, pr.y, pr.w, pr.h, tokens::kRadPill,
                             hovPrompt ? pal.accent_teal : (pal.light ? pal.accent_teal : pal.border));
    if (hovPrompt && pr.w > 4u && pr.h > 4u)
    {
        FramebufferDrawRoundRect(pr.x + 1u, pr.y + 1u, pr.w - 2u, pr.h - 2u, tokens::kRadPill - 1u, pal.accent_teal);
    }
    DrawSparkGlyph(static_cast<i32>(pr.x + 18u), static_cast<i32>(pr.y + pr.h / 2u), pal.accent_teal);
    const u32 promptMaxCh = (pr.w > 44u) ? ((pr.w - 44u) / 8u) : 0u;
    DrawClippedText(pr.x + 32u, pr.y + pr.h / 2u - 4u, "Ask anything, or type a URL", promptMaxCh,
                    hovPrompt ? pal.ink : pal.ink_mute, pal.prompt_bg);

    // 3. One-click Quick-Ask starter chips between prompt and shortcut tiles.
    for (u32 i = 0u; i < kStartQuickChipCount; ++i)
    {
        const Rect cr = page.QuickChipRect(i, content);
        if (cr.w == 0u || cr.h == 0u)
        {
            continue;
        }
        const bool hovChip = (hoverHit.kind == StartHitKind::QuickAsk && hoverHit.index == i);
        const u32 chipBg = hovChip ? pal.ask_active_bg : pal.panel;
        const u32 chipBorder = hovChip ? pal.accent_teal : pal.border;
        const u32 chipFg = hovChip ? pal.ink_hover : pal.ink_mute;
        FramebufferFillRoundRect(cr.x, cr.y, cr.w, cr.h, 10u, chipBg);
        FramebufferDrawRoundRect(cr.x, cr.y, cr.w, cr.h, 10u, chipBorder);
        const char* lbl = StartPage::QuickChipLabel(i);
        const u32 maxCh = (cr.w > 8u) ? ((cr.w - 8u) / 8u) : 0u;
        const u32 len = StrLenLocal(lbl);
        const u32 vis = (len < maxCh) ? len : maxCh;
        const u32 tx = cr.x + ((cr.w > vis * 8u) ? ((cr.w - vis * 8u) / 2u) : 2u);
        const u32 ty = cr.y + ((cr.h > 8u) ? ((cr.h - 8u) / 2u) : 0u);
        DrawClippedText(tx, ty, lbl, maxCh, chipFg, chipBg);
    }

    // 4. Shortcut Tiles with centered monogram badges and hover borders.
    for (u32 i = 0u; i < page.tileCount; ++i)
    {
        const Rect t = page.TileRect(i, content);
        if (t.w == 0u || t.h == 0u)
        {
            continue; // no room for this tile in a window this narrow or short
        }
        const bool hovTile = (hoverHit.kind == StartHitKind::Tile && hoverHit.index == i);
        const u32 tileBg = hovTile ? pal.panel_hi : pal.panel;
        FramebufferFillRoundRect(t.x, t.y, t.w, t.h, tokens::kRadTile, tileBg);
        if (hovTile || pal.light)
        {
            FramebufferDrawRoundRect(t.x, t.y, t.w, t.h, tokens::kRadTile, hovTile ? pal.accent_teal : pal.border);
        }

        const u32 badgeCol = page.TileAccentForPalette(i, pal);
        const u32 bx = t.x + t.w / 2u - 9u;
        const u32 by = t.y + 10u;
        FramebufferFillRoundRect(bx, by, 18u, 18u, 5u, badgeCol);
        char monogram[2] = {page.tiles[i].label[0], '\0'};
        if (monogram[0] != '\0')
        {
            FramebufferDrawString(bx + 5u, by + 5u, monogram, 0x00FFFFFFu, badgeCol);
        }

        const char* lbl = page.tiles[i].label;
        const u32 maxCh = (t.w > 6u) ? ((t.w - 6u) / 8u) : 0u;
        const u32 len = StrLenLocal(lbl);
        const u32 vis = (len < maxCh) ? len : maxCh;
        const u32 lx = t.x + ((t.w > vis * 8u) ? ((t.w - vis * 8u) / 2u) : 3u);
        DrawClippedText(lx, t.y + t.h - 14u, lbl, maxCh, hovTile ? pal.ink_hover : pal.ink_mute, tileBg);
    }
}

} // namespace duetos::apps::browser
