/*
 * DuetOS — inline formatting for the layout engine.
 *
 * Turns a block's inline children (text nodes + inline elements) into
 * line boxes within the block's content width, wrapping at word
 * boundaries (hard-breaking an over-long word), honoring text-align
 * per line and white-space:pre. Emits one TextRun display command per
 * fragment. The block pass (layout.cpp) calls LayoutInline; the shared
 * seam is layout_internal.h.
 *
 * Monospace only: each glyph advances TextMetrics::glyphW (scaled by
 * font-size). GAP: proportional/measured fonts, bidi/RTL, vertical-
 * align, inline-block sizing nuances, inline images.
 */

#include "web/layout_internal.h"

#include "util/string.h"
#include "web/css_arena.h"
#include "web/stack_guard.h"

namespace duetos::web
{
namespace layout_detail
{

void EmitTextRun(LayoutCtx& ctx, const InlineRun& run, u32 start, u32 len, i32 x, i32 y)
{
    if (len == 0)
    {
        return;
    }
    const ComputedStyle& s = *run.style;
    DisplayItem it;
    it.cmd = DisplayCmd::TextRun;
    it.rect.x = x;
    it.rect.y = y;
    it.rect.w = ctx.metrics.AdvanceFor(len, s.fontSize);
    it.rect.h = ctx.metrics.CellHeight(s.fontSize);
    it.color = s.color;
    it.text = run.text + start;
    it.textLen = len;
    it.bold = (s.fontWeight == FontWeight::Bold);
    it.italic = (s.fontStyle == FontStyleKind::Italic);
    it.fontPx = s.fontSize;
    if (run.href != nullptr)
    {
        it.href = run.href;
        it.hrefLen = static_cast<u32>(duetos::core::StrLen(run.href));
    }
    it.node = run.node; // hit-test back-ref: the element this run belongs to
    PushItem(ctx, it);
}

namespace
{

// The nearest ELEMENT ancestor of `n` (walking up parent links), or
// nullptr if none exists. A text node's owning element for hit-testing is
// its nearest element ancestor; the immediate parent is normally that
// element, but we walk up defensively in case it is not (e.g. a text node
// directly under a non-element). Returns `n` itself if it is an element.
const Node* NearestElement(const Node* n)
{
    while (n != nullptr && n->kind != NodeKind::Element)
    {
        n = n->parent;
    }
    return n;
}

// Collect inline runs from `parent`'s inline subtree into `runs[]`
// (bounded by `cap`); returns the count produced. Inline elements
// contribute their text children carrying the element's own style.
// display:none subtrees are skipped. (GAP: inline images.)
u32 CollectInlineRuns(const LayoutCtx& ctx, const Node* parent, const ComputedStyle* inheritedStyle,
                      const char* inheritedHref, InlineRun* runs, u32 cap, u32 count, u32 depth)
{
    // The `count >= cap` break below bounds the number of RUNS collected,
    // not the descent: a deep chain of empty elements (<span><span>...)
    // emits no runs at all, so `count` never grows and the recursion runs
    // the full DOM depth — bounded only by Arena::kMaxNodes (4096), which a
    // page can reach via JS appendChild. Guard the native stack too.
    // GAP: text below the depth guard is not collected into runs, so it does
    // not render — a visual degradation, never a fault.
    if (depth >= kWebMaxWalkDepth || WebStackExhausted())
    {
        return count;
    }
    for (const Node* c = parent->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (count >= cap)
        {
            break;
        }
        if (c->kind == NodeKind::Text)
        {
            if (c->text != nullptr && c->text[0] != '\0')
            {
                runs[count].text = c->text;
                runs[count].len = static_cast<u32>(duetos::core::StrLen(c->text));
                runs[count].style = inheritedStyle;
                runs[count].href = inheritedHref;
                // Hit-test back-ref: the nearest element ancestor of this
                // text node owns the run (nullptr for anonymous content).
                runs[count].node = NearestElement(c->parent);
                ++count;
            }
        }
        else if (c->kind == NodeKind::Element)
        {
            const ComputedStyle* cs = StyleOf(ctx, c);
            if (cs != nullptr && cs->display == Display::None)
            {
                continue;
            }
            const ComputedStyle* childStyle = (cs != nullptr) ? cs : inheritedStyle;
            // An inline <a href> in the descent sets the link for its
            // subtree; a nested <a> (illegal HTML, but be defensive) just
            // shadows the outer one. Non-anchor elements keep the
            // inherited link so a <b>/<span> inside an <a> stays a link.
            const char* childHref = AnchorHref(c);
            if (childHref == nullptr)
            {
                childHref = inheritedHref;
            }
            count = CollectInlineRuns(ctx, c, childStyle, childHref, runs, cap, count, depth + 1);
        }
    }
    return count;
}

// One pending fragment on the current line: a (run, start, len) slice
// plus its measured pixel width and x within the line content.
struct LineFrag
{
    const InlineRun* run = nullptr;
    u32 start = 0;
    u32 len = 0;
    i32 x = 0; // x offset within the content box (pre-align)
    i32 w = 0;
};

// Flush the accumulated line fragments at vertical `y`, applying `align`
// across [contentX, contentX+contentW). `lineW` is the used width.
void FlushLine(LayoutCtx& ctx, LineFrag* frags, u32 nFrags, i32 contentX, i32 contentW, i32 lineW, i32 y,
               TextAlign align)
{
    i32 shift = 0;
    if (align == TextAlign::Center)
    {
        shift = (contentW - lineW) / 2;
        if (shift < 0)
        {
            shift = 0;
        }
    }
    else if (align == TextAlign::Right)
    {
        shift = contentW - lineW;
        if (shift < 0)
        {
            shift = 0;
        }
    }
    for (u32 i = 0; i < nFrags; ++i)
    {
        const LineFrag& f = frags[i];
        EmitTextRun(ctx, *f.run, f.start, f.len, SatAdd(contentX, SatAdd(f.x, shift)), y);
    }
}

// Collect inline runs from the half-open sibling range [first, stopBefore)
// into `runs[]` (bounded by `cap`); returns the count produced. Used by
// the anonymous-block path: a contiguous run of inline-level siblings that
// sits between block siblings is wrapped in an anonymous block whose
// inline content is exactly this slice. Each sibling contributes the same
// way it would as a direct inline child of a block (text nodes carry the
// inherited style; inline elements recurse with their own style).
u32 CollectInlineSiblings(const LayoutCtx& ctx, const ComputedStyle* inheritedStyle, const char* inheritedHref,
                          const Node* first, const Node* stopBefore, InlineRun* runs, u32 cap)
{
    u32 count = 0;
    for (const Node* c = first; c != nullptr && c != stopBefore; c = c->nextSibling)
    {
        if (count >= cap)
        {
            break;
        }
        if (c->kind == NodeKind::Text)
        {
            if (c->text != nullptr && c->text[0] != '\0')
            {
                runs[count].text = c->text;
                runs[count].len = static_cast<u32>(duetos::core::StrLen(c->text));
                runs[count].style = inheritedStyle;
                runs[count].href = inheritedHref;
                // Hit-test back-ref: the nearest element ancestor of this
                // text node owns the run (nullptr for anonymous content).
                runs[count].node = NearestElement(c->parent);
                ++count;
            }
        }
        else if (c->kind == NodeKind::Element)
        {
            const ComputedStyle* cs = StyleOf(ctx, c);
            if (cs != nullptr && cs->display == Display::None)
            {
                continue;
            }
            const ComputedStyle* childStyle = (cs != nullptr) ? cs : inheritedStyle;
            const char* childHref = AnchorHref(c);
            if (childHref == nullptr)
            {
                childHref = inheritedHref;
            }
            // Sibling slice: each inline element begins a fresh descent, so
            // this is depth 0 for CollectInlineRuns' own guard.
            count = CollectInlineRuns(ctx, c, childStyle, childHref, runs, cap, count, 0);
        }
    }
    return count;
}

// Break `nRuns` collected inline runs into line boxes within
// [contentX, contentX+contentW) starting at `originY`, applying
// `parentStyle`'s text-align and "normal" line-height default. Returns the
// y just past the last line. The run-gathering differs between a whole
// parent subtree (LayoutInline) and a sibling slice (LayoutInlineSiblings);
// this is the shared line-breaking core both feed.
i32 LayInlineRuns(LayoutCtx& ctx, const InlineRun* runs, u32 nRuns, const ComputedStyle& parentStyle, i32 contentX,
                  i32 contentW, i32 originY)
{
    // Line accumulator. Fragments per line are bounded; busy lines
    // truncate (GAP).
    constexpr u32 kMaxFragsPerLine = 256;
    LineFrag* frags = ArenaArray<LineFrag>(ctx.arena, kMaxFragsPerLine);
    if (frags == nullptr)
    {
        return originY;
    }

    i32 y = originY;
    i32 penX = 0;       // x within current line band for the next fragment
    u32 nFrags = 0;     // fragments on the current line
    i32 lineHeight = 0; // tallest line-height seen on the current line
    const TextAlign align = parentStyle.textAlign;
    const i32 fullRight = SatAdd(contentX, contentW);
    i32 lineLeft = contentX;
    i32 lineRight = fullRight;

    auto refreshBand = [&](i32 minH)
    {
        const i32 h = (minH > 0) ? minH : LineHeightPx(parentStyle);
        GetFloatBand(ctx, contentX, contentW, y, h, lineLeft, lineRight);
    };
    refreshBand(0);

    auto finishLine = [&]()
    {
        if (lineHeight == 0)
        {
            lineHeight = LineHeightPx(parentStyle);
        }
        FlushLine(ctx, frags, nFrags, lineLeft, ClampNonNegPx(SatSub(lineRight, lineLeft)), penX, y, align);
        y = SatAdd(y, lineHeight);
        penX = 0;
        nFrags = 0;
        lineHeight = 0;
        refreshBand(0);
    };

    for (u32 ri = 0; ri < nRuns; ++ri)
    {
        const InlineRun& run = runs[ri];
        const ComputedStyle& rs = *run.style;
        const bool pre = (rs.whiteSpace == WhiteSpace::Pre);
        const i32 rlh = LineHeightPx(rs);
        if (rlh > lineHeight)
        {
            lineHeight = rlh;
            if (nFrags == 0)
            {
                refreshBand(lineHeight);
            }
        }

        u32 i = 0;
        while (i < run.len)
        {
            const i32 lineAvailW = ClampNonNegPx(SatSub(lineRight, lineLeft));
            if (pre)
            {
                // white-space:pre — emit up to a newline verbatim, no
                // wrapping; newline forces a line break.
                u32 segStart = i;
                while (i < run.len && run.text[i] != '\n')
                {
                    ++i;
                }
                const u32 segLen = i - segStart;
                if (segLen > 0 && nFrags < kMaxFragsPerLine)
                {
                    const i32 w = ctx.metrics.AdvanceFor(segLen, rs.fontSize);
                    frags[nFrags] = LineFrag{&run, segStart, segLen, penX, w};
                    ++nFrags;
                    penX = SatAdd(penX, w);
                }
                if (i < run.len && run.text[i] == '\n')
                {
                    ++i; // consume newline
                    finishLine();
                    lineHeight = rlh;
                    refreshBand(lineHeight);
                }
                continue;
            }

            // Normal white-space: skip runs of whitespace (collapse to a
            // single advance only when a word already sits on the line).
            if (IsWhitespaceByte(run.text[i]))
            {
                while (i < run.len && IsWhitespaceByte(run.text[i]))
                {
                    ++i;
                }
                if (nFrags > 0 && i < run.len)
                {
                    // A single inter-word space, if it fits; otherwise the
                    // next word's fit check will wrap.
                    const i32 spaceW = ctx.metrics.AdvanceFor(1, rs.fontSize);
                    if (SatAdd(penX, spaceW) <= lineAvailW)
                    {
                        penX = SatAdd(penX, spaceW);
                    }
                }
                continue;
            }

            // Measure the next word [i, wordEnd).
            u32 wordEnd = i;
            while (wordEnd < run.len && !IsWhitespaceByte(run.text[wordEnd]))
            {
                ++wordEnd;
            }
            const u32 wordLen = wordEnd - i;
            const i32 wordW = ctx.metrics.AdvanceFor(wordLen, rs.fontSize);

            if (SatAdd(penX, wordW) > lineAvailW && penX > 0)
            {
                // Doesn't fit and the line isn't empty: wrap first.
                finishLine();
                lineHeight = rlh;
                refreshBand(lineHeight);
            }

            // If an empty line is narrowed by floats and even this word won't
            // fit, drop past the encroaching float(s) until it fits or floats clear.
            if (penX == 0)
            {
                for (u32 dropGuard = 0; dropGuard <= ctx.floatCount; ++dropGuard)
                {
                    const i32 curAvail = ClampNonNegPx(SatSub(lineRight, lineLeft));
                    const bool narrowed = (lineLeft > contentX || lineRight < fullRight);
                    if (!narrowed || wordW <= curAvail)
                    {
                        break;
                    }
                    const i32 dropBandH = (lineHeight > 0) ? lineHeight : rlh;
                    const i32 nextY = NextFloatBottom(ctx, y, dropBandH);
                    if (nextY <= y)
                    {
                        break;
                    }
                    y = nextY;
                    refreshBand(dropBandH);
                }
            }

            const i32 curLineAvailW = ClampNonNegPx(SatSub(lineRight, lineLeft));
            if (wordW <= curLineAvailW)
            {
                // Whole word fits on a (possibly fresh) line.
                if (nFrags < kMaxFragsPerLine)
                {
                    frags[nFrags] = LineFrag{&run, i, wordLen, penX, wordW};
                    ++nFrags;
                    penX = SatAdd(penX, wordW);
                }
                i = wordEnd;
            }
            else
            {
                // Hard-break an over-long word across lines, chunk by
                // chunk, until it is consumed.
                const i32 cellW = ctx.metrics.AdvanceFor(1, rs.fontSize);
                u32 chunkStart = i;
                while (chunkStart < wordEnd)
                {
                    const i32 availNow = ClampNonNegPx(SatSub(lineRight, lineLeft));
                    const u32 perLine = (cellW > 0 && availNow > 0) ? static_cast<u32>(availNow / cellW) : wordLen;
                    u32 take = perLine;
                    if (take == 0)
                    {
                        take = 1; // always make progress
                    }
                    if (chunkStart + take > wordEnd)
                    {
                        take = wordEnd - chunkStart;
                    }
                    if (penX > 0)
                    {
                        finishLine();
                        lineHeight = rlh;
                        refreshBand(lineHeight);
                    }
                    if (nFrags < kMaxFragsPerLine)
                    {
                        const i32 w = ctx.metrics.AdvanceFor(take, rs.fontSize);
                        frags[nFrags] = LineFrag{&run, chunkStart, take, penX, w};
                        ++nFrags;
                        penX = SatAdd(penX, w);
                    }
                    chunkStart += take;
                    if (chunkStart < wordEnd)
                    {
                        finishLine();
                        lineHeight = rlh;
                        refreshBand(lineHeight);
                    }
                }
                i = wordEnd;
            }
        }
    }

    if (nFrags > 0 || penX > 0)
    {
        finishLine();
    }

    return y;
}

} // namespace

i32 LayoutInline(LayoutCtx& ctx, const Node* parent, const ComputedStyle& parentStyle, i32 contentX, i32 contentW,
                 i32 originY, const char* parentHref)
{
    // Scope the transient run/line scratch: mark BEFORE allocating `runs`,
    // rewind on exit. LayInlineRuns allocates its line-fragment scratch
    // ABOVE this mark, so the single rewind reclaims both — preventing
    // per-block scratch from accumulating in the non-reclaiming arena
    // (which would exhaust it and truncate a complex page's render). The
    // returned y is a value, not a pointer, so reclaiming is safe.
    const u32 mark = ctx.arena.BytesUsed();
    i32 result = originY;
    // Gather runs. Bound the run count; deep inline trees beyond this
    // truncate (GAP) rather than over-allocating.
    constexpr u32 kMaxRuns = 256;
    InlineRun* runs = ArenaArray<InlineRun>(ctx.arena, kMaxRuns);
    if (runs != nullptr)
    {
        // If the inline-context block is itself an <a href>, its inline
        // content is part of that link; otherwise inherit the link the
        // block pass threaded down (an ancestor anchor wrapping a block).
        const char* selfHref = AnchorHref(parent);
        if (selfHref == nullptr)
        {
            selfHref = parentHref;
        }
        const u32 nRuns = CollectInlineRuns(ctx, parent, &parentStyle, selfHref, runs, kMaxRuns, 0, 0);
        if (nRuns != 0)
        {
            result = LayInlineRuns(ctx, runs, nRuns, parentStyle, contentX, contentW, originY);
        }
    }
    ctx.arena.Rewind(mark);
    return result;
}

i32 LayoutInlineSiblings(LayoutCtx& ctx, const ComputedStyle& parentStyle, const Node* first, const Node* stopBefore,
                         i32 contentX, i32 contentW, i32 originY, const char* parentHref)
{
    // The anonymous block is generated by the containing block, so its
    // inline content inherits the containing block's style + link. There
    // is no anchor element AT the anonymous-block level (anonymous boxes
    // carry no element), so the link is purely the threaded `parentHref`.
    // Scope the transient scratch — same mark/rewind discipline as
    // LayoutInline (reclaims this call's `runs` + LayInlineRuns' frags).
    const u32 mark = ctx.arena.BytesUsed();
    i32 result = originY;
    constexpr u32 kMaxRuns = 256;
    InlineRun* runs = ArenaArray<InlineRun>(ctx.arena, kMaxRuns);
    if (runs != nullptr)
    {
        const u32 nRuns = CollectInlineSiblings(ctx, &parentStyle, parentHref, first, stopBefore, runs, kMaxRuns);
        if (nRuns != 0)
        {
            result = LayInlineRuns(ctx, runs, nRuns, parentStyle, contentX, contentW, originY);
        }
    }
    ctx.arena.Rewind(mark);
    return result;
}

} // namespace layout_detail
} // namespace duetos::web
