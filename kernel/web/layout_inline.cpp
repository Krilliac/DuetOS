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
 * font-size). Inline replaced elements (`<img>`) flow inline with text,
 * sized by CSS or HTML `width`/`height` attributes + aspect-ratio fallback
 * and placed on the line baseline. GAP: proportional/measured fonts,
 * bidi/RTL, non-baseline vertical-align, non-replaced inline-block sizing.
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

// Parse a non-negative integer pixel dimension from an HTML `<img>` attribute
// (`width="64"` or `width="64px"`). Rejects percentages, negatives, and junk.
bool ParseHtmlImgAttrPx(const Node* node, const char* attrName, i32& outPx)
{
    if (node == nullptr)
    {
        return false;
    }
    const char* raw = node->GetAttr(attrName);
    if (raw == nullptr)
    {
        return false;
    }
    while (*raw != '\0' && IsWhitespaceByte(*raw))
    {
        ++raw;
    }
    if (*raw < '0' || *raw > '9')
    {
        return false;
    }
    i64 val = 0;
    while (*raw >= '0' && *raw <= '9')
    {
        val = val * 10 + static_cast<i64>(*raw - '0');
        if (val > kMaxLayoutPx)
        {
            val = kMaxLayoutPx;
        }
        ++raw;
    }
    while (*raw != '\0' && IsWhitespaceByte(*raw))
    {
        ++raw;
    }
    if ((raw[0] == 'p' || raw[0] == 'P') && (raw[1] == 'x' || raw[1] == 'X'))
    {
        raw += 2;
        while (*raw != '\0' && IsWhitespaceByte(*raw))
        {
            ++raw;
        }
    }
    if (*raw != '\0')
    {
        return false; // e.g. "%" or invalid suffix
    }
    outPx = ClampNonNegPx(val);
    return true;
}

bool IsInlineImgElement(const Node* n)
{
    return n != nullptr && n->kind == NodeKind::Element && n->tag != nullptr && duetos::core::StrEqual(n->tag, "img");
}

bool IsInlineImgRun(const InlineRun& run)
{
    return run.text == nullptr && IsInlineImgElement(run.node);
}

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

// One frame on the iterative inline-collection workstack (arena-allocated and
// reclaimed by LayoutInline / LayoutInlineSiblings via Arena::Rewind).
struct InlineWalkFrame
{
    const Node* nextChild = nullptr;
    const ComputedStyle* style = nullptr;
    const char* href = nullptr;
};

// Collect inline runs from `parent`'s inline subtree into `runs[]`
// (bounded by `cap`); returns the count produced. Uses an iterative
// arena-backed workstack (O(1) native C++ stack space) so deep inline chains
// (e.g. >512 nested <span>s created via JS appendChild) collect all text runs
// and inline replaced `<img>` elements cleanly without approaching the kstack
// guard page. display:none subtrees are skipped.
u32 CollectInlineRuns(const LayoutCtx& ctx, const Node* parent, const ComputedStyle* inheritedStyle,
                      const char* inheritedHref, InlineRun* runs, u32 cap, u32 count)
{
    if (parent == nullptr || parent->firstChild == nullptr || count >= cap)
    {
        return count;
    }

    const u32 mark = ctx.arena.BytesUsed();
    const u32 avail = (ctx.arena.Capacity() > mark) ? (ctx.arena.Capacity() - mark) : 0u;
    u32 stackCap = 1024u;
    const u32 maxByBudget = avail / (static_cast<u32>(sizeof(InlineWalkFrame)) * 4u);
    if (maxByBudget < stackCap)
    {
        stackCap = maxByBudget;
    }
    if (stackCap < 16u)
    {
        stackCap = 16u;
    }
    InlineWalkFrame* stack = ArenaArray<InlineWalkFrame>(ctx.arena, stackCap);
    if (stack == nullptr)
    {
        ctx.arena.Rewind(mark);
        return count;
    }

    constexpr u32 kMaxInlineWalkSteps = 16384u;
    u32 steps = 0;
    u32 top = 0;
    stack[top++] = InlineWalkFrame{parent->firstChild, inheritedStyle, inheritedHref};

    while (top > 0u && count < cap && steps < kMaxInlineWalkSteps)
    {
        InlineWalkFrame& f = stack[top - 1u];
        const Node* c = f.nextChild;
        if (c == nullptr)
        {
            --top;
            continue;
        }
        f.nextChild = c->nextSibling;
        ++steps;

        if (c->kind == NodeKind::Text)
        {
            if (c->text != nullptr && c->text[0] != '\0')
            {
                runs[count].text = c->text;
                runs[count].len = static_cast<u32>(duetos::core::StrLen(c->text));
                runs[count].style = f.style;
                runs[count].href = f.href;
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
            const ComputedStyle* childStyle = (cs != nullptr) ? cs : f.style;
            // An inline <a href> in the descent sets the link for its
            // subtree; a nested <a> (illegal HTML, but be defensive) just
            // shadows the outer one. Non-anchor elements keep the
            // inherited link so a <b>/<span> inside an <a> stays a link.
            const char* childHref = AnchorHref(c);
            if (childHref == nullptr)
            {
                childHref = f.href;
            }
            if (IsInlineImgElement(c))
            {
                runs[count].text = nullptr;
                runs[count].len = 0;
                runs[count].style = childStyle;
                runs[count].href = childHref;
                runs[count].node = c;
                ++count;
                continue;
            }
            if (c->firstChild != nullptr && top < stackCap)
            {
                stack[top++] = InlineWalkFrame{c->firstChild, childStyle, childHref};
            }
        }
    }

    ctx.arena.Rewind(mark);
    return count;
}

// One pending fragment on the current line: either a text `(run, start, len)`
// slice or an inline replaced `<img>` box, plus its measured extents and
// baseline ascent (`ascent` = distance from fragment top to baseline).
struct LineFrag
{
    const InlineRun* run = nullptr;
    u32 start = 0;
    u32 len = 0;
    i32 x = 0;      // x offset within the content box (pre-align)
    i32 w = 0;      // horizontal advance (outer margin box width for inline <img>)
    i32 imgW = 0;   // content width for inline <img>
    i32 imgH = 0;   // content height for inline <img>
    i32 boxH = 0;   // outer margin-box height for inline <img>
    i32 ascent = 0; // baseline distance from top of fragment
    bool isImg = false;
};

void EmitInlineImgFrag(LayoutCtx& ctx, const LineFrag& f, i32 marginX, i32 marginY, i32 cbWidth)
{
    const InlineRun& run = *f.run;
    const ComputedStyle& s = *run.style;
    const Node* node = run.node;

    const i32 mTop = EdgePx(s.margin.top, cbWidth);
    const i32 mLeft = EdgePx(s.margin.left, cbWidth);
    const i32 pTop = PaddingPx(s.padding.top, cbWidth);
    const i32 pRight = PaddingPx(s.padding.right, cbWidth);
    const i32 pBot = PaddingPx(s.padding.bottom, cbWidth);
    const i32 pLeft = PaddingPx(s.padding.left, cbWidth);
    const ResolvedBorders rb = ResolveBorders(s);

    const i32 borderX = SatAdd(marginX, mLeft);
    const i32 borderY = SatAdd(marginY, mTop);
    const i32 padX = SatAdd(borderX, rb.leftW);
    const i32 padY = SatAdd(borderY, rb.topW);
    const i32 padW = SatAdd(f.imgW, SatAdd(pLeft, pRight));
    const i32 padH = SatAdd(f.imgH, SatAdd(pTop, pBot));
    const i32 bordW = SatAdd(padW, rb.Horizontal());
    const i32 bordH = SatAdd(padH, rb.Vertical());
    const i32 imgX = SatAdd(padX, pLeft);
    const i32 imgY = SatAdd(padY, pTop);

    const u32 hrefLen = (run.href != nullptr) ? static_cast<u32>(duetos::core::StrLen(run.href)) : 0u;
    const bool imgPositioned = (s.position == Position::Relative || s.position == Position::Sticky);
    const u32 startIdx = ctx.out->count;
    const i32 savedZ = ctx.currentElemZ;
    if (imgPositioned && s.hasZIndex)
    {
        ctx.currentElemZ = s.zIndex;
    }

    if (s.backgroundColor.a != 0)
    {
        DisplayItem bg;
        bg.cmd = DisplayCmd::FillRect;
        bg.rect = Rect{padX, padY, padW, padH};
        bg.color = s.backgroundColor;
        bg.href = run.href;
        bg.hrefLen = hrefLen;
        bg.node = node;
        PushItem(ctx, bg);
    }
    if (rb.HasAny())
    {
        DisplayItem bd;
        PopulateBorderItem(bd, rb);
        bd.rect = Rect{borderX, borderY, bordW, bordH};
        bd.href = run.href;
        bd.hrefLen = hrefLen;
        bd.node = node;
        PushItem(ctx, bd);
    }

    DisplayItem it;
    it.cmd = DisplayCmd::ImageBox;
    it.rect = Rect{imgX, imgY, f.imgW, f.imgH};
    const char* src = (node != nullptr) ? node->GetAttr("src") : nullptr;
    if (src != nullptr)
    {
        it.src = src;
        it.srcLen = static_cast<u32>(duetos::core::StrLen(src));
    }
    if (run.href != nullptr)
    {
        it.href = run.href;
        it.hrefLen = hrefLen;
    }
    it.node = node;
    PushItem(ctx, it);

    if (imgPositioned)
    {
        i32 dx = 0;
        i32 dy = 0;
        if (s.position == Position::Relative)
        {
            if (!s.left.IsAuto())
            {
                dx = ResolveLength(s.left, cbWidth, 0);
            }
            else if (!s.right.IsAuto())
            {
                dx = ClampLayoutPx(-static_cast<i64>(ResolveLength(s.right, cbWidth, 0)));
            }
            if (!s.top.IsAuto())
            {
                dy = ResolveLength(s.top, 0, 0);
            }
            else if (!s.bottom.IsAuto())
            {
                dy = ClampLayoutPx(-static_cast<i64>(ResolveLength(s.bottom, 0, 0)));
            }
        }
        ShiftItemRange(ctx, startIdx, ctx.out->count, dx, dy);
        if (s.hasZIndex)
        {
            FinalizeStackingContext(ctx, startIdx, startIdx, ctx.out->count, s.zIndex);
        }
    }
    ctx.currentElemZ = savedZ;
}

// Flush the accumulated line fragments at vertical `y`, applying `align`
// across [contentX, contentX+contentW). `lineW` is the used width.
// When the line contains any inline replaced `<img>`, every fragment's
// baseline (bottom margin edge for `<img>`, cell bottom for `TextRun`) aligns
// to `y + lineBaseline`. Pure-text lines keep `y` directly for exact
// compatibility with existing monospace line placement.
// Per CSS Text §7.1, `text-align: justify` distributes leftover width across
// inter-fragment gaps on wrapped (non-last) lines with >= 2 fragments while
// leaving the final/forced-break line left-aligned.
void FlushLine(LayoutCtx& ctx, LineFrag* frags, u32 nFrags, i32 contentX, i32 contentW, i32 lineW, i32 y,
               TextAlign align, bool isLastLine)
{
    bool hasImg = false;
    i32 lineBaseline = 0;
    for (u32 i = 0; i < nFrags; ++i)
    {
        if (frags[i].isImg)
        {
            hasImg = true;
        }
        if (frags[i].ascent > lineBaseline)
        {
            lineBaseline = frags[i].ascent;
        }
    }

    auto emitFrag = [&](const LineFrag& f, i32 fx)
    {
        const i32 fy = hasImg ? SatAdd(y, SatSub(lineBaseline, f.ascent)) : y;
        if (f.isImg)
        {
            EmitInlineImgFrag(ctx, f, fx, fy, contentW);
        }
        else
        {
            EmitTextRun(ctx, *f.run, f.start, f.len, fx, fy);
        }
    };

    if (align == TextAlign::Justify && !isLastLine && nFrags >= 2u)
    {
        const LineFrag& lastF = frags[nFrags - 1u];
        const i32 inkEnd = SatAdd(lastF.x, lastF.w);
        const i32 extra = SatSub(contentW, inkEnd);
        if (extra > 0)
        {
            const i64 gaps = static_cast<i64>(nFrags - 1u);
            for (u32 i = 0; i < nFrags; ++i)
            {
                const LineFrag& f = frags[i];
                const i32 fragShift = ClampLayoutPx((static_cast<i64>(extra) * static_cast<i64>(i)) / gaps);
                emitFrag(f, SatAdd(contentX, SatAdd(f.x, fragShift)));
            }
            return;
        }
    }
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
        emitFrag(f, SatAdd(contentX, SatAdd(f.x, shift)));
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
            if (IsInlineImgElement(c))
            {
                runs[count].text = nullptr;
                runs[count].len = 0;
                runs[count].style = childStyle;
                runs[count].href = childHref;
                runs[count].node = c;
                ++count;
                continue;
            }
            // Sibling slice: collect each inline element's subtree iteratively.
            count = CollectInlineRuns(ctx, c, childStyle, childHref, runs, cap, count);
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
    // Line accumulator. Starts at kInitialFragsPerLine and doubles on demand
    // (see roomForFrag below), so a very busy line -- a wide nowrap run of
    // short words, say -- keeps every fragment instead of dropping the tail.
    // The outgrown array is reclaimed with the rest of this block's scratch
    // by the caller's arena mark/rewind.
    constexpr u32 kInitialFragsPerLine = 256;
    constexpr u32 kMaxFragsPerLine = 1u << 16; // growth backstop; the arena is the real bound
    u32 fragCap = kInitialFragsPerLine;
    LineFrag* frags = ArenaArray<LineFrag>(ctx.arena, fragCap);
    if (frags == nullptr)
    {
        return originY;
    }

    i32 y = originY;
    i32 penX = 0;       // x within current line band for the next fragment
    u32 nFrags = 0;     // fragments on the current line
    i32 lineHeight = 0; // tallest line-height seen on the current line
    // True when frags[nFrags] may be written, growing the array if it is
    // full. False only when the arena (or the backstop) refuses the growth;
    // the fragment is then dropped, the one remaining truncation path.
    auto roomForFrag = [&]() -> bool
    {
        if (nFrags < fragCap)
        {
            return true;
        }
        if (fragCap >= kMaxFragsPerLine)
        {
            return false;
        }
        LineFrag* bigger = ArenaArray<LineFrag>(ctx.arena, fragCap * 2u);
        if (bigger == nullptr)
        {
            return false;
        }
        for (u32 k = 0; k < nFrags; ++k)
        {
            bigger[k] = frags[k];
        }
        frags = bigger;
        fragCap *= 2u;
        return true;
    };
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

    auto finishLine = [&](bool isLastLine)
    {
        if (lineHeight == 0)
        {
            lineHeight = LineHeightPx(parentStyle);
        }
        FlushLine(ctx, frags, nFrags, lineLeft, ClampNonNegPx(SatSub(lineRight, lineLeft)), penX, y, align, isLastLine);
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
        const bool nowrap = (rs.whiteSpace == WhiteSpace::Nowrap);

        if (IsInlineImgRun(run))
        {
            i32 imgW = 0;
            i32 imgH = 0;
            ResolveImageDimensions(run.node, rs, contentW, -1, imgW, imgH);
            const i32 mTop = EdgePx(rs.margin.top, contentW);
            const i32 mRight = EdgePx(rs.margin.right, contentW);
            const i32 mBot = EdgePx(rs.margin.bottom, contentW);
            const i32 mLeft = EdgePx(rs.margin.left, contentW);
            const i32 pTop = PaddingPx(rs.padding.top, contentW);
            const i32 pRight = PaddingPx(rs.padding.right, contentW);
            const i32 pBot = PaddingPx(rs.padding.bottom, contentW);
            const i32 pLeft = PaddingPx(rs.padding.left, contentW);
            const ResolvedBorders rb = ResolveBorders(rs);
            const i32 outerW = ClampNonNegPx(
                SatAdd(imgW, SatAdd(SatAdd(mLeft, mRight), SatAdd(SatAdd(pLeft, pRight), rb.Horizontal()))));
            const i32 outerH =
                ClampNonNegPx(SatAdd(imgH, SatAdd(SatAdd(mTop, mBot), SatAdd(SatAdd(pTop, pBot), rb.Vertical()))));

            const i32 lineAvailW = ClampNonNegPx(SatSub(lineRight, lineLeft));
            if (!nowrap && SatAdd(penX, outerW) > lineAvailW && penX > 0)
            {
                finishLine(false);
            }
            if (outerH > lineHeight)
            {
                lineHeight = outerH;
                if (nFrags == 0)
                {
                    refreshBand(lineHeight);
                }
            }
            if (!nowrap && penX == 0)
            {
                for (u32 dropGuard = 0; dropGuard <= ctx.floatCount; ++dropGuard)
                {
                    const i32 curAvail = ClampNonNegPx(SatSub(lineRight, lineLeft));
                    const bool narrowed = (lineLeft > contentX || lineRight < fullRight);
                    if (!narrowed || outerW <= curAvail)
                    {
                        break;
                    }
                    const i32 dropBandH = (lineHeight > 0) ? lineHeight : outerH;
                    const i32 nextY = NextFloatBottom(ctx, y, dropBandH);
                    if (nextY <= y)
                    {
                        break;
                    }
                    y = nextY;
                    refreshBand(dropBandH);
                }
            }
            if (roomForFrag())
            {
                frags[nFrags] = LineFrag{&run, 0, 0, penX, outerW, imgW, imgH, outerH, outerH, true};
                ++nFrags;
                penX = SatAdd(penX, outerW);
            }
            continue;
        }

        const i32 rlh = LineHeightPx(rs);
        const i32 textAscent = ctx.metrics.CellHeight(rs.fontSize);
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
                if (segLen > 0 && roomForFrag())
                {
                    const i32 w = ctx.metrics.AdvanceFor(segLen, rs.fontSize);
                    frags[nFrags] = LineFrag{&run, segStart, segLen, penX, w, 0, 0, 0, textAscent, false};
                    ++nFrags;
                    penX = SatAdd(penX, w);
                }
                if (i < run.len && run.text[i] == '\n')
                {
                    ++i; // consume newline
                    finishLine(true);
                    lineHeight = rlh;
                    refreshBand(lineHeight);
                }
                continue;
            }

            // Normal / nowrap white-space: skip runs of whitespace (collapse to
            // a single advance only when a word already sits on the line).
            if (IsWhitespaceByte(run.text[i]))
            {
                while (i < run.len && IsWhitespaceByte(run.text[i]))
                {
                    ++i;
                }
                const bool nextIsImg = (ri + 1u < nRuns) && IsInlineImgRun(runs[ri + 1u]);
                if (nFrags > 0 && (i < run.len || ((nowrap || nextIsImg) && ri + 1u < nRuns)))
                {
                    // A single inter-word space: always advance under `nowrap`,
                    // else advance only if it fits so the next word/image wraps cleanly.
                    const i32 spaceW = ctx.metrics.AdvanceFor(1, rs.fontSize);
                    if (nowrap || SatAdd(penX, spaceW) <= lineAvailW)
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

            if (!nowrap && SatAdd(penX, wordW) > lineAvailW && penX > 0)
            {
                // Doesn't fit and the line isn't empty: wrap first.
                finishLine(false);
                lineHeight = rlh;
                refreshBand(lineHeight);
            }

            // If an empty line is narrowed by floats and even this word won't
            // fit, drop past the encroaching float(s) until it fits or floats clear.
            if (!nowrap && penX == 0)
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
            if (nowrap || wordW <= curLineAvailW)
            {
                // Whole word fits on a (possibly fresh) line (or nowrap forbids breaking).
                if (roomForFrag())
                {
                    frags[nFrags] = LineFrag{&run, i, wordLen, penX, wordW, 0, 0, 0, textAscent, false};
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
                        finishLine(false);
                        lineHeight = rlh;
                        refreshBand(lineHeight);
                    }
                    if (roomForFrag())
                    {
                        const i32 w = ctx.metrics.AdvanceFor(take, rs.fontSize);
                        frags[nFrags] = LineFrag{&run, chunkStart, take, penX, w, 0, 0, 0, textAscent, false};
                        ++nFrags;
                        penX = SatAdd(penX, w);
                    }
                    chunkStart += take;
                    if (chunkStart < wordEnd)
                    {
                        finishLine(false);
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
        finishLine(true);
    }

    return y;
}

} // namespace

void ResolveImageDimensions(const Node* node, const ComputedStyle& s, i32 cbWidth, i32 cbHeight, i32& outW, i32& outH)
{
    i32 attrW = 0;
    i32 attrH = 0;
    const bool hasAttrW = ParseHtmlImgAttrPx(node, "width", attrW);
    const bool hasAttrH = ParseHtmlImgAttrPx(node, "height", attrH);

    const bool hasCssW = !s.width.IsAuto();
    const bool hasCssH = (s.height.kind == LengthKind::Px) || (s.height.kind == LengthKind::Percent && cbHeight >= 0);

    i32 w = kDefaultImgW;
    i32 h = kDefaultImgH;

    if (hasCssW && hasCssH)
    {
        w = ClampNonNegPx(ResolveLength(s.width, cbWidth, kDefaultImgW));
        h = ClampNonNegPx(ResolveLength(s.height, cbHeight, kDefaultImgH));
    }
    else if (hasCssW)
    {
        w = ClampNonNegPx(ResolveLength(s.width, cbWidth, kDefaultImgW));
        if (hasAttrW && hasAttrH && attrW > 0)
        {
            h = ClampNonNegPx((static_cast<i64>(w) * static_cast<i64>(attrH) + static_cast<i64>(attrW) / 2) /
                              static_cast<i64>(attrW));
        }
        else if (!hasAttrW && hasAttrH)
        {
            h = attrH;
        }
        else
        {
            h = ClampNonNegPx(
                (static_cast<i64>(w) * static_cast<i64>(kDefaultImgH) + static_cast<i64>(kDefaultImgW) / 2) /
                static_cast<i64>(kDefaultImgW));
        }
    }
    else if (hasCssH)
    {
        h = ClampNonNegPx(ResolveLength(s.height, cbHeight, kDefaultImgH));
        if (hasAttrW && hasAttrH && attrH > 0)
        {
            w = ClampNonNegPx((static_cast<i64>(h) * static_cast<i64>(attrW) + static_cast<i64>(attrH) / 2) /
                              static_cast<i64>(attrH));
        }
        else if (hasAttrW && !hasAttrH)
        {
            w = attrW;
        }
        else
        {
            w = ClampNonNegPx(
                (static_cast<i64>(h) * static_cast<i64>(kDefaultImgW) + static_cast<i64>(kDefaultImgH) / 2) /
                static_cast<i64>(kDefaultImgH));
        }
    }
    else
    {
        if (hasAttrW && hasAttrH)
        {
            w = attrW;
            h = attrH;
        }
        else if (hasAttrW)
        {
            w = attrW;
            h = ClampNonNegPx(
                (static_cast<i64>(attrW) * static_cast<i64>(kDefaultImgH) + static_cast<i64>(kDefaultImgW) / 2) /
                static_cast<i64>(kDefaultImgW));
        }
        else if (hasAttrH)
        {
            h = attrH;
            w = ClampNonNegPx(
                (static_cast<i64>(attrH) * static_cast<i64>(kDefaultImgW) + static_cast<i64>(kDefaultImgH) / 2) /
                static_cast<i64>(kDefaultImgH));
        }
        else
        {
            w = kDefaultImgW;
            h = kDefaultImgH;
        }
    }

    const i32 minW = s.minWidth.IsAuto() ? 0 : ClampNonNegPx(ResolveLength(s.minWidth, cbWidth, 0));
    const i32 maxW =
        s.maxWidth.IsAuto() ? kMaxLayoutPx : ClampNonNegPx(ResolveLength(s.maxWidth, cbWidth, kMaxLayoutPx));
    const i32 minH = (s.minHeight.kind == LengthKind::Px)
                         ? ClampNonNegPx(s.minHeight.value)
                         : ((s.minHeight.kind == LengthKind::Percent && cbHeight >= 0)
                                ? ClampNonNegPx(ResolvePercentPx(s.minHeight.value, cbHeight))
                                : 0);
    const i32 maxH = (s.maxHeight.kind == LengthKind::Px)
                         ? ClampNonNegPx(s.maxHeight.value)
                         : ((s.maxHeight.kind == LengthKind::Percent && cbHeight >= 0)
                                ? ClampNonNegPx(ResolvePercentPx(s.maxHeight.value, cbHeight))
                                : kMaxLayoutPx);
    outW = ClampMinMaxPx(w, minW, maxW);
    outH = ClampMinMaxPx(h, minH, maxH);
}

// Gather a block's inline runs into arena scratch above `mark`, with no
// fixed run cap: start at kInitialRuns and, while the collector fills the
// array (so it may have stopped early), rewind and retry at double the
// size. `collect(runs, cap)` must be repeatable (the collectors only read
// the DOM) and return the run count. If the arena cannot hold a larger
// array the last size that fit is used, so only then is content dropped.
// Returns nullptr (nRuns = 0) when even the initial array does not fit.
template <typename CollectFn> InlineRun* CollectRunsGrowing(LayoutCtx& ctx, u32 mark, CollectFn collect, u32& nRuns)
{
    constexpr u32 kInitialRuns = 256;
    constexpr u32 kMaxRuns = 1u << 16; // growth backstop; the arena is the real bound
    nRuns = 0;
    u32 cap = kInitialRuns;
    bool last = false;
    for (;;)
    {
        ctx.arena.Rewind(mark);
        InlineRun* runs = ArenaArray<InlineRun>(ctx.arena, cap);
        if (runs == nullptr)
        {
            if (cap == kInitialRuns)
            {
                return nullptr;
            }
            cap /= 2u; // the previous size fit: settle for it
            last = true;
            continue;
        }
        const u32 n = collect(runs, cap);
        if (n < cap || last || cap >= kMaxRuns)
        {
            nRuns = n;
            return runs;
        }
        cap *= 2u;
    }
}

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
    // If the inline-context block is itself an <a href>, its inline
    // content is part of that link; otherwise inherit the link the
    // block pass threaded down (an ancestor anchor wrapping a block).
    const char* selfHref = AnchorHref(parent);
    if (selfHref == nullptr)
    {
        selfHref = parentHref;
    }
    // Gather runs (growable: see CollectRunsGrowing).
    u32 nRuns = 0;
    InlineRun* runs = CollectRunsGrowing(
        ctx, mark, [&](InlineRun* buf, u32 cap)
        { return CollectInlineRuns(ctx, parent, &parentStyle, selfHref, buf, cap, 0); }, nRuns);
    if (runs != nullptr && nRuns != 0)
    {
        result = LayInlineRuns(ctx, runs, nRuns, parentStyle, contentX, contentW, originY);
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
    u32 nRuns = 0;
    InlineRun* runs = CollectRunsGrowing(
        ctx, mark, [&](InlineRun* buf, u32 cap)
        { return CollectInlineSiblings(ctx, &parentStyle, parentHref, first, stopBefore, buf, cap); }, nRuns);
    if (runs != nullptr && nRuns != 0)
    {
        result = LayInlineRuns(ctx, runs, nRuns, parentStyle, contentX, contentW, originY);
    }
    ctx.arena.Rewind(mark);
    return result;
}

} // namespace layout_detail
} // namespace duetos::web
