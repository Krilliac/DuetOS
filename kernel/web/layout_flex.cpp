/*
 * DuetOS — CSS Flexbox layout engine (`display: flex` and `display: inline-flex`).
 *
 * Implements a practical, overflow-safe, freestanding C++23 subset of CSS
 * Flexible Box Layout Module Level 1 (§9):
 *   - `flex-direction`: row, row-reverse, column, column-reverse
 *   - `flex-wrap`: nowrap, wrap, wrap-reverse (and `flex-flow` shorthand)
 *   - `justify-content`: flex-start, flex-end, center, space-between,
 *     space-around, space-evenly
 *   - `align-items` & per-item `align-self`: stretch, flex-start, flex-end,
 *     center
 *   - `flex-grow`, `flex-shrink`, `flex-basis` (auto / px / % / em / rem / 0),
 *     `flex` shorthand, and the CSS §9.7 freeze loop with `min-width` /
 *     `max-width` / `min-height` / `max-height` clamping
 *   - `gap`, `row-gap`, `column-gap`
 *   - `display: flex` (block-level) and `display: inline-flex` (shrink-wrap)
 *   - `order` item sorting (stable sort preserving DOM order on ties)
 *   - `align-content` (`flex-start`, `flex-end`, `center`, `space-between`,
 *     `space-around`, `stretch`) for multi-line flex containers
 *   - `align-items: baseline` / `align-self: baseline`
 *   - Flex item `margin: auto` free-space absorption (main and cross axes)
 *   - Per-edge borders and `overflow` clipping
 *   - Nested flex containers and anonymous text flex items
 *
 * Memory & security discipline:
 *   - All scratch arrays (`FlexItem[]`, `FlexLine[]`) are carved from the
 *     caller's `web::Arena` and reclaimed via `Arena::Rewind` on return.
 *   - All geometry and flex-factor math is integer / fixed-point (`i64`/`u64`)
 *     with saturation to `[-kMaxLayoutPx, kMaxLayoutPx]` and zero divide-by-zero
 *     or signed-overflow UB under hostile stylesheets.
 *   - Recursion is guarded by `kWebMaxWalkDepth` + `WebStackExhausted()`, and
 *     nested measurement / stretch re-layouts are bounded by `kMaxFlexMeasureOps`
 *     / `kMaxFlexRelayoutOps` to prevent exponential blowup on deep nesting.
 */

#include "util/string.h"
#include "web/css_arena.h"
#include "web/layout_internal.h"
#include "web/stack_guard.h"

namespace duetos::web
{
namespace layout_detail
{

namespace
{

constexpr u8 kFlagAnonText = 1u << 0;
constexpr u8 kFlagFrozen = 1u << 1;
constexpr u8 kFlagEmitted = 1u << 2;
constexpr u8 kFlagDefiniteCross = 1u << 3;
constexpr u8 kFlagIsFlexChild = 1u << 4;

constexpr u8 kMarginAutoMainStart = 1u << 0;
constexpr u8 kMarginAutoMainEnd = 1u << 1;
constexpr u8 kMarginAutoCrossStart = 1u << 2;
constexpr u8 kMarginAutoCrossEnd = 1u << 3;

struct FlexItem
{
    const Node* node = nullptr;
    const ComputedStyle* style = nullptr;

    i32 order = 0;

    i32 mTop = 0;
    i32 mRight = 0;
    i32 mBot = 0;
    i32 mLeft = 0;
    i32 pTop = 0;
    i32 pRight = 0;
    i32 pBot = 0;
    i32 pLeft = 0;
    i32 bTop = 0;
    i32 bRight = 0;
    i32 bBot = 0;
    i32 bLeft = 0;

    i32 mainPadBorder = 0;
    i32 crossPadBorder = 0;
    i32 mainMargin = 0;
    i32 crossMargin = 0;

    i32 flexBaseContent = 0;
    i32 hypoMainContent = 0;
    i32 hypoOuterMain = 0;
    i32 minMainContent = 0;
    i32 maxMainContent = kMaxLayoutPx;
    i32 minCrossContent = 0;
    i32 maxCrossContent = kMaxLayoutPx;

    i32 targetMainContent = 0;
    i32 finalCrossContent = 0;
    i32 measuredContentH = 0;
    i32 outerMain = 0;
    i32 outerCross = 0;
    i32 baseline = 0; // distance from margin-box top to first text baseline (row mode)

    i32 posX = 0;
    i32 posY = 0;

    u32 startItem = 0;
    u32 endItem = 0;
    u32 bgSlot = kNoDisplaySlot;
    u32 borderSlot = kNoDisplaySlot;

    u32 flexGrow = 0;
    u32 flexShrink = kFlexFactorScale;

    i8 violationSign = 0;
    u8 flags = 0;
    u8 autoMargins = 0;
};

struct FlexLine
{
    u32 start = 0;
    u32 end = 0;
    i32 crossSize = 0;
    i32 maxBaseline = 0;
};

bool HasNonWhitespace(const char* s)
{
    if (s == nullptr)
    {
        return false;
    }
    for (const char* p = s; *p != '\0'; ++p)
    {
        if (!IsWhitespaceByte(*p))
        {
            return true;
        }
    }
    return false;
}

AlignItems ResolveItemAlignment(AlignSelf self, AlignItems containerAlign)
{
    switch (self)
    {
    case AlignSelf::Stretch:
        return AlignItems::Stretch;
    case AlignSelf::FlexStart:
        return AlignItems::FlexStart;
    case AlignSelf::FlexEnd:
        return AlignItems::FlexEnd;
    case AlignSelf::Center:
        return AlignItems::Center;
    case AlignSelf::Baseline:
        return AlignItems::Baseline;
    case AlignSelf::Auto:
    default:
        return containerAlign;
    }
}

i64 ClampI64(i64 v, i64 lo, i64 hi)
{
    if (v < lo)
    {
        return lo;
    }
    if (v > hi)
    {
        return hi;
    }
    return v;
}

i64 AlignContentExtraBefore(AlignContent ac, i64 freeCross, u32 l, u32 lineCount)
{
    const i64 clampedFree =
        ClampI64(freeCross, -static_cast<i64>(kMaxLayoutPx) * 2, static_cast<i64>(kMaxLayoutPx) * 2);
    switch (ac)
    {
    case AlignContent::FlexEnd:
        return clampedFree;
    case AlignContent::Center:
        return clampedFree / 2;
    case AlignContent::SpaceBetween:
        if (clampedFree <= 0 || lineCount <= 1)
        {
            return 0;
        }
        return (clampedFree * static_cast<i64>(l)) / static_cast<i64>(lineCount - 1);
    case AlignContent::SpaceAround:
        if (clampedFree <= 0 || lineCount == 0)
        {
            return clampedFree / 2;
        }
        return (clampedFree * static_cast<i64>(2u * l + 1u)) / static_cast<i64>(2u * lineCount);
    case AlignContent::Stretch:
    case AlignContent::FlexStart:
    default:
        return 0;
    }
}

// Compute the distance from an emitted row flex item's margin-box top to its
// first inline text baseline. Falls back to the item's margin-box bottom when
// the item contains no TextRun (CSS Flexbox §9.4).
i32 ComputeItemBaseline(const LayoutCtx& ctx, const FlexItem& it)
{
    if (ctx.out != nullptr && ctx.out->items != nullptr && (it.flags & kFlagEmitted) != 0)
    {
        const u32 lim = (it.endItem <= ctx.out->count) ? it.endItem : ctx.out->count;
        for (u32 d = it.startItem; d < lim; ++d)
        {
            const DisplayItem& di = ctx.out->items[d];
            if (di.cmd == DisplayCmd::TextRun)
            {
                return SatAdd(it.mTop, SatAdd(di.rect.y, di.rect.h));
            }
        }
    }
    return it.outerCross;
}

// Track single-line unwrapped width across an inline subtree for max-content
// sizing of auto-width flex items.
struct InlineMeasureState
{
    i32 curLineW = 0;
    i32 maxLineW = 0;
    bool hasContentOnLine = false;
    bool pendingSpace = false;
    i32 pendingSpaceW = 0;
};

void MeasureTextBytes(const LayoutCtx& ctx, const char* text, const ComputedStyle& rs, InlineMeasureState& st)
{
    if (text == nullptr)
    {
        return;
    }
    const bool pre = (rs.whiteSpace == WhiteSpace::Pre);
    const i32 spaceW = ctx.metrics.AdvanceFor(1, rs.fontSize);

    for (const char* p = text; *p != '\0';)
    {
        if (pre)
        {
            u32 segLen = 0;
            while (p[segLen] != '\0' && p[segLen] != '\n')
            {
                ++segLen;
            }
            if (segLen > 0)
            {
                st.curLineW = SatAdd(st.curLineW, ctx.metrics.AdvanceFor(segLen, rs.fontSize));
                if (st.curLineW > st.maxLineW)
                {
                    st.maxLineW = st.curLineW;
                }
                st.hasContentOnLine = true;
            }
            p += segLen;
            if (*p == '\n')
            {
                st.curLineW = 0;
                st.hasContentOnLine = false;
                st.pendingSpace = false;
                ++p;
            }
            continue;
        }
        if (IsWhitespaceByte(*p))
        {
            while (*p != '\0' && IsWhitespaceByte(*p))
            {
                ++p;
            }
            if (st.hasContentOnLine)
            {
                st.pendingSpace = true;
                st.pendingSpaceW = spaceW;
            }
            continue;
        }
        u32 wordLen = 0;
        while (p[wordLen] != '\0' && !IsWhitespaceByte(p[wordLen]))
        {
            ++wordLen;
        }
        if (st.pendingSpace)
        {
            st.curLineW = SatAdd(st.curLineW, st.pendingSpaceW);
            st.pendingSpace = false;
        }
        st.curLineW = SatAdd(st.curLineW, ctx.metrics.AdvanceFor(wordLen, rs.fontSize));
        if (st.curLineW > st.maxLineW)
        {
            st.maxLineW = st.curLineW;
        }
        st.hasContentOnLine = true;
        p += wordLen;
    }
}

void MeasureInlineSubtree(LayoutCtx& ctx, const Node* node, const ComputedStyle& inherited, InlineMeasureState& st,
                          u32 depth)
{
    if (node == nullptr || depth >= kWebMaxWalkDepth || WebStackExhausted() || ctx.flexMeasureOps >= kMaxFlexMeasureOps)
    {
        return;
    }
    ++ctx.flexMeasureOps;
    for (const Node* c = node->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Text)
        {
            MeasureTextBytes(ctx, c->text, inherited, st);
        }
        else if (c->kind == NodeKind::Element)
        {
            const ComputedStyle* cs = StyleOf(ctx, c);
            if (cs != nullptr && cs->display == Display::None)
            {
                continue;
            }
            const ComputedStyle& childStyle = (cs != nullptr) ? *cs : inherited;
            if (c->tag != nullptr && duetos::core::StrEqual(c->tag, "img"))
            {
                i32 imgW = 0;
                i32 imgH = 0;
                ResolveImageDimensions(c, childStyle, 0, -1, imgW, imgH);
                (void)imgH;
                const i32 mL = EdgePx(childStyle.margin.left, 0);
                const i32 mR = EdgePx(childStyle.margin.right, 0);
                const i32 pL = PaddingPx(childStyle.padding.left, 0);
                const i32 pR = PaddingPx(childStyle.padding.right, 0);
                const ResolvedBorders rb = ResolveBorders(childStyle);
                const i32 imgOuterW =
                    ClampNonNegPx(SatAdd(imgW, SatAdd(SatAdd(mL, mR), SatAdd(SatAdd(pL, pR), rb.Horizontal()))));
                if (st.pendingSpace)
                {
                    st.curLineW = SatAdd(st.curLineW, st.pendingSpaceW);
                    st.pendingSpace = false;
                }
                st.curLineW = SatAdd(st.curLineW, imgOuterW);
                if (st.curLineW > st.maxLineW)
                {
                    st.maxLineW = st.curLineW;
                }
                st.hasContentOnLine = true;
                continue;
            }
            MeasureInlineSubtree(ctx, c, childStyle, st, depth + 1);
        }
    }
}

i32 MeasureIntrinsicContentWidth(LayoutCtx& ctx, const Node* node, const ComputedStyle& cs, i32 availW, u32 depth);

i32 MeasureChildOuterIntrinsicWidth(LayoutCtx& ctx, const Node* child, const ComputedStyle& parentStyle, i32 availW,
                                    u32 depth)
{
    if (child == nullptr || depth >= kWebMaxWalkDepth || WebStackExhausted() ||
        ctx.flexMeasureOps >= kMaxFlexMeasureOps)
    {
        return 0;
    }
    if (child->kind == NodeKind::Text)
    {
        if (!HasNonWhitespace(child->text))
        {
            return 0;
        }
        InlineMeasureState st{};
        MeasureTextBytes(ctx, child->text, parentStyle, st);
        return st.maxLineW;
    }
    if (child->kind != NodeKind::Element)
    {
        return 0;
    }
    const ComputedStyle* cs = StyleOf(ctx, child);
    if (cs == nullptr || cs->display == Display::None)
    {
        return 0;
    }
    const i32 refW = (availW > 0) ? availW : 0;
    const i32 mL = EdgePx(cs->margin.left, refW);
    const i32 mR = EdgePx(cs->margin.right, refW);
    const i32 pL = PaddingPx(cs->padding.left, refW);
    const i32 pR = PaddingPx(cs->padding.right, refW);
    const ResolvedBorders rb = ResolveBorders(*cs);
    const i32 chrome = SatAdd(SatAdd(mL, mR), SatAdd(SatAdd(pL, pR), rb.Horizontal()));
    const i32 innerAvail = ClampNonNegPx(SatSub(refW, chrome));
    const i32 cw = MeasureIntrinsicContentWidth(ctx, child, *cs, innerAvail, depth + 1);
    return ClampNonNegPx(SatAdd(cw, chrome));
}

i32 MeasureIntrinsicContentWidth(LayoutCtx& ctx, const Node* node, const ComputedStyle& cs, i32 availW, u32 depth)
{
    if (node == nullptr || depth >= kWebMaxWalkDepth || WebStackExhausted() || ctx.flexMeasureOps >= kMaxFlexMeasureOps)
    {
        return 0;
    }
    ++ctx.flexMeasureOps;

    const i32 refW = (availW > 0) ? availW : 0;
    const i32 minW = cs.minWidth.IsAuto() ? 0 : ClampNonNegPx(ResolveLength(cs.minWidth, refW, 0));
    const i32 maxW =
        cs.maxWidth.IsAuto() ? kMaxLayoutPx : ClampNonNegPx(ResolveLength(cs.maxWidth, refW, kMaxLayoutPx));

    if (cs.width.kind == LengthKind::Px)
    {
        return ClampMinMaxPx(ClampNonNegPx(cs.width.value), minW, maxW);
    }
    if (cs.width.kind == LengthKind::Percent && availW >= 0)
    {
        return ClampMinMaxPx(ClampNonNegPx(ResolvePercentPx(cs.width.value, availW)), minW, maxW);
    }
    if (node->tag != nullptr && duetos::core::StrEqual(node->tag, "img"))
    {
        i32 imgW = 0;
        i32 imgH = 0;
        ResolveImageDimensions(node, cs, refW, -1, imgW, imgH);
        (void)imgH;
        return ClampMinMaxPx(imgW, minW, maxW);
    }

    if (IsFlexDisplay(cs.display))
    {
        const bool childIsRow =
            (cs.flexDirection == FlexDirection::Row || cs.flexDirection == FlexDirection::RowReverse);
        const i32 colGap = (cs.columnGap.kind == LengthKind::Px) ? ClampNonNegPx(cs.columnGap.value) : 0;
        i32 accum = 0;
        u32 nItems = 0;
        for (const Node* c = node->firstChild; c != nullptr; c = c->nextSibling)
        {
            if (c->kind == NodeKind::Comment)
            {
                continue;
            }
            if (c->kind == NodeKind::Text && !HasNonWhitespace(c->text))
            {
                continue;
            }
            if (c->kind == NodeKind::Element)
            {
                const ComputedStyle* sub = StyleOf(ctx, c);
                if (sub == nullptr || sub->display == Display::None)
                {
                    continue;
                }
            }
            i32 itemW = 0;
            if (c->kind == NodeKind::Element)
            {
                const ComputedStyle* sub = StyleOf(ctx, c);
                if (childIsRow && sub->flexBasis.kind == LengthKind::Px)
                {
                    const i32 mL = EdgePx(sub->margin.left, refW);
                    const i32 mR = EdgePx(sub->margin.right, refW);
                    const i32 pL = PaddingPx(sub->padding.left, refW);
                    const i32 pR = PaddingPx(sub->padding.right, refW);
                    const ResolvedBorders subRb = ResolveBorders(*sub);
                    const i32 subMin =
                        sub->minWidth.IsAuto() ? 0 : ClampNonNegPx(ResolveLength(sub->minWidth, refW, 0));
                    const i32 subMax = sub->maxWidth.IsAuto()
                                           ? kMaxLayoutPx
                                           : ClampNonNegPx(ResolveLength(sub->maxWidth, refW, kMaxLayoutPx));
                    const i32 base = ClampMinMaxPx(ClampNonNegPx(sub->flexBasis.value), subMin, subMax);
                    itemW =
                        ClampNonNegPx(SatAdd(base, SatAdd(SatAdd(mL, mR), SatAdd(SatAdd(pL, pR), subRb.Horizontal()))));
                }
                else
                {
                    itemW = MeasureChildOuterIntrinsicWidth(ctx, c, cs, availW, depth + 1);
                }
            }
            else
            {
                itemW = MeasureChildOuterIntrinsicWidth(ctx, c, cs, availW, depth + 1);
            }

            if (childIsRow)
            {
                if (nItems > 0)
                {
                    accum = SatAdd(accum, colGap);
                }
                accum = SatAdd(accum, itemW);
            }
            else if (itemW > accum)
            {
                accum = itemW;
            }
            ++nItems;
        }
        return ClampMinMaxPx(accum, minW, maxW);
    }

    if (!HasBlockChild(ctx, node))
    {
        InlineMeasureState st{};
        MeasureInlineSubtree(ctx, node, cs, st, depth + 1);
        return ClampMinMaxPx(st.maxLineW, minW, maxW);
    }

    // Block container with block/mixed children: max width across children and
    // intervening inline sibling runs.
    i32 maxChildW = 0;
    InlineMeasureState inlineRun{};
    auto flushInlineRun = [&]()
    {
        if (inlineRun.maxLineW > maxChildW)
        {
            maxChildW = inlineRun.maxLineW;
        }
        inlineRun = InlineMeasureState{};
    };
    for (const Node* c = node->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (IsBlockLevelChild(ctx, c))
        {
            flushInlineRun();
            const i32 w = MeasureChildOuterIntrinsicWidth(ctx, c, cs, availW, depth + 1);
            if (w > maxChildW)
            {
                maxChildW = w;
            }
        }
        else if (c->kind == NodeKind::Text)
        {
            MeasureTextBytes(ctx, c->text, cs, inlineRun);
        }
        else if (c->kind == NodeKind::Element)
        {
            const ComputedStyle* sub = StyleOf(ctx, c);
            if (sub != nullptr && sub->display != Display::None)
            {
                MeasureInlineSubtree(ctx, c, *sub, inlineRun, depth + 1);
            }
        }
    }
    flushInlineRun();
    return ClampMinMaxPx(maxChildW, minW, maxW);
}

// Erase DisplayList commands in `[startItem, endItem)` belonging to one item
// so it can be re-emitted cleanly at updated dimensions without leaving stale
// or duplicate draw items behind.
void EraseEmittedItem(LayoutCtx& ctx, FlexItem* items, u32 itemCount, FlexItem& target)
{
    if ((target.flags & kFlagEmitted) == 0 || ctx.out == nullptr || ctx.out->items == nullptr)
    {
        return;
    }
    const u32 sIdx = target.startItem;
    const u32 eIdx = target.endItem;
    if (sIdx < eIdx && eIdx <= ctx.out->count)
    {
        const u32 removed = eIdx - sIdx;
        for (u32 i = eIdx; i < ctx.out->count; ++i)
        {
            ctx.out->items[i - removed] = ctx.out->items[i];
            if (ctx.zKeys != nullptr && i < ctx.out->cap)
            {
                ctx.zKeys[i - removed] = ctx.zKeys[i];
            }
        }
        ctx.out->count -= removed;

        for (u32 j = 0; j < itemCount; ++j)
        {
            FlexItem& o = items[j];
            if (&o == &target || (o.flags & kFlagEmitted) == 0)
            {
                continue;
            }
            if (o.startItem >= eIdx)
            {
                o.startItem -= removed;
                o.endItem -= removed;
            }
            if (o.bgSlot != kNoDisplaySlot && o.bgSlot >= eIdx)
            {
                o.bgSlot -= removed;
            }
            if (o.borderSlot != kNoDisplaySlot && o.borderSlot >= eIdx)
            {
                o.borderSlot -= removed;
            }
        }
    }
    target.startItem = ctx.out->count;
    target.endItem = ctx.out->count;
    target.bgSlot = kNoDisplaySlot;
    target.borderSlot = kNoDisplaySlot;
    target.flags = static_cast<u8>(target.flags & ~kFlagEmitted);
}

// Update an already-emitted non-flex item's background, border, and overflow
// clip rects in place when its width or height changed due to flex
// stretching/growing/clamping.
void ResizeEmittedBoxInPlace(LayoutCtx& ctx, const FlexItem& it, i32 oldContentW, i32 oldContentH, i32 contentW,
                             i32 contentH)
{
    if (ctx.out == nullptr || ctx.out->items == nullptr)
    {
        return;
    }
    const i32 oldPadW = SatAdd(oldContentW, SatAdd(it.pLeft, it.pRight));
    const i32 oldPadH = SatAdd(oldContentH, SatAdd(it.pTop, it.pBot));
    const i32 padW = SatAdd(contentW, SatAdd(it.pLeft, it.pRight));
    const i32 padH = SatAdd(contentH, SatAdd(it.pTop, it.pBot));
    const i32 bordW = SatAdd(padW, SatAdd(it.bLeft, it.bRight));
    const i32 bordH = SatAdd(padH, SatAdd(it.bTop, it.bBot));

    if (it.bgSlot != kNoDisplaySlot && it.bgSlot < ctx.out->count)
    {
        ctx.out->items[it.bgSlot].rect.w = padW;
        ctx.out->items[it.bgSlot].rect.h = padH;
    }
    if (it.borderSlot != kNoDisplaySlot && it.borderSlot < ctx.out->count)
    {
        ctx.out->items[it.borderSlot].rect.w = bordW;
        ctx.out->items[it.borderSlot].rect.h = bordH;
    }

    if ((it.flags & kFlagAnonText) == 0 && it.style != nullptr &&
        (IsClippingOverflow(it.style->overflowX) || IsClippingOverflow(it.style->overflowY)))
    {
        u32 childStart = it.startItem;
        if (it.bgSlot != kNoDisplaySlot && it.bgSlot + 1u > childStart)
        {
            childStart = it.bgSlot + 1u;
        }
        if (it.borderSlot != kNoDisplaySlot && it.borderSlot + 1u > childStart)
        {
            childStart = it.borderSlot + 1u;
        }
        const u32 lim = (it.endItem <= ctx.out->count) ? it.endItem : ctx.out->count;
        for (u32 d = childStart; d < lim; ++d)
        {
            DisplayItem& di = ctx.out->items[d];
            if (di.hasClip && di.clipRect.x == it.bLeft && di.clipRect.y == it.bTop && di.clipRect.w == oldPadW &&
                di.clipRect.h == oldPadH)
            {
                di.clipRect.w = padW;
                di.clipRect.h = padH;
            }
        }
    }
}

// Emit one flex item at provisional border-box origin `(0, 0)` with content
// width `contentW` and optional forced content height `forcedH` (`< 0` to
// measure from content). Captures its DisplayList range + bg/border slots.
void EmitFlexItemAtOrigin(LayoutCtx& ctx, FlexItem& it, const ComputedStyle& containerStyle, i32 contentW, i32 forcedH,
                          i32 containerW, i32 containerH, const char* selfHref)
{
    it.startItem = ctx.out->count;
    it.bgSlot = kNoDisplaySlot;
    it.borderSlot = kNoDisplaySlot;
    if ((it.flags & kFlagAnonText) != 0)
    {
        const i32 endY = LayoutInlineSiblings(ctx, containerStyle, it.node, it.node->nextSibling, 0,
                                              ClampNonNegPx(contentW), 0, selfHref);
        it.measuredContentH = ClampNonNegPx(endY);
    }
    else
    {
        ++ctx.depth;
        const BoxEmitResult r =
            LayoutBoxFixed(ctx, it.node, 0, 0, ClampNonNegPx(contentW), forcedH, containerW, containerH, selfHref);
        --ctx.depth;
        it.measuredContentH = r.contentH;
        it.bgSlot = r.bgSlot;
        it.borderSlot = r.borderSlot;
    }
    it.endItem = ctx.out->count;
    it.flags = static_cast<u8>(it.flags | kFlagEmitted);
    if ((it.flags & kFlagAnonText) == 0 && it.style != nullptr && it.style->hasZIndex &&
        it.style->position == Position::Static)
    {
        // CSS Flexbox §5.4: a flex item with non-auto `z-index` creates a
        // stacking context even when `position: static`.
        u32 childStart = it.startItem;
        if (it.bgSlot != kNoDisplaySlot && it.bgSlot + 1 > childStart)
        {
            childStart = it.bgSlot + 1;
        }
        if (it.borderSlot != kNoDisplaySlot && it.borderSlot + 1 > childStart)
        {
            childStart = it.borderSlot + 1;
        }
        FinalizeStackingContext(ctx, it.startItem, childStart, it.endItem, it.style->zIndex);
    }
}

// Resolve flexible lengths (CSS Flexbox §9.7) for one flex line using strictly
// integer/fixed-point 64-bit arithmetic with common-shift overflow prevention
// and deterministic remainder distribution.
void ResolveFlexibleLengths(FlexItem* items, const FlexLine& line, i32 innerMain, i32 mainGap)
{
    const u32 lineCount = line.end - line.start;
    if (lineCount == 0)
    {
        return;
    }
    const i64 totalGap = (lineCount > 1) ? static_cast<i64>(mainGap) * static_cast<i64>(lineCount - 1) : 0;

    i64 sumHypoOuter = totalGap;
    for (u32 i = line.start; i < line.end; ++i)
    {
        sumHypoOuter += static_cast<i64>(items[i].hypoOuterMain);
    }
    const bool growing = (sumHypoOuter < static_cast<i64>(innerMain));

    // Step 2: size inflexible items and freeze them.
    i64 initialFreeSpace = static_cast<i64>(innerMain) - totalGap;
    for (u32 i = line.start; i < line.end; ++i)
    {
        FlexItem& it = items[i];
        it.flags = static_cast<u8>(it.flags & ~kFlagFrozen);
        it.targetMainContent = it.hypoMainContent;
        const bool inflexible = (growing && it.flexGrow == 0) || (!growing && it.flexShrink == 0) ||
                                (growing && it.flexBaseContent > it.hypoMainContent) ||
                                (!growing && it.flexBaseContent < it.hypoMainContent);
        const i64 chrome = static_cast<i64>(it.mainPadBorder) + static_cast<i64>(it.mainMargin);
        if (inflexible)
        {
            it.flags = static_cast<u8>(it.flags | kFlagFrozen);
            initialFreeSpace -= static_cast<i64>(it.targetMainContent) + chrome;
        }
        else
        {
            initialFreeSpace -= static_cast<i64>(it.flexBaseContent) + chrome;
        }
    }

    // Step 4: iterative freeze loop (bounded by lineCount + 1 iterations).
    for (u32 iter = 0; iter <= lineCount; ++iter)
    {
        u32 unfrozenCount = 0;
        u64 sumFlexFactors = 0;
        u64 sumScaledShrink = 0;
        i64 remainingFree = static_cast<i64>(innerMain) - totalGap;

        for (u32 i = line.start; i < line.end; ++i)
        {
            const FlexItem& it = items[i];
            const i64 chrome = static_cast<i64>(it.mainPadBorder) + static_cast<i64>(it.mainMargin);
            if ((it.flags & kFlagFrozen) != 0)
            {
                remainingFree -= static_cast<i64>(it.targetMainContent) + chrome;
            }
            else
            {
                ++unfrozenCount;
                remainingFree -= static_cast<i64>(it.flexBaseContent) + chrome;
                if (growing)
                {
                    sumFlexFactors += static_cast<u64>(it.flexGrow);
                }
                else
                {
                    sumFlexFactors += static_cast<u64>(it.flexShrink);
                    const u64 basePos = (it.flexBaseContent > 0) ? static_cast<u64>(it.flexBaseContent) : 0u;
                    sumScaledShrink += static_cast<u64>(it.flexShrink) * basePos;
                }
            }
        }

        if (unfrozenCount == 0)
        {
            break;
        }

        // CSS Flexbox §9.7 step 4b: if sum of unfrozen flex factors < 1.0,
        // scale initialFreeSpace by that sum and cap remainingFree magnitude.
        if (sumFlexFactors < static_cast<u64>(kFlexFactorScale))
        {
            const i64 clampedInit =
                ClampI64(initialFreeSpace, -static_cast<i64>(kMaxLayoutPx) * 2, static_cast<i64>(kMaxLayoutPx) * 2);
            const i64 scaledInit =
                (clampedInit * static_cast<i64>(sumFlexFactors)) / static_cast<i64>(kFlexFactorScale);
            if (growing)
            {
                if (scaledInit < remainingFree)
                {
                    remainingFree = scaledInit;
                }
            }
            else if (scaledInit > remainingFree)
            {
                remainingFree = scaledInit;
            }
        }

        // Step 4c: distribute remainingFree proportionally with remainder carry.
        if (growing && remainingFree > 0 && sumFlexFactors > 0)
        {
            const u64 freeU = static_cast<u64>(ClampI64(remainingFree, 0, static_cast<i64>(kMaxLayoutPx) * 2));
            u64 accumNum = 0;
            for (u32 i = line.start; i < line.end; ++i)
            {
                FlexItem& it = items[i];
                if ((it.flags & kFlagFrozen) != 0)
                {
                    continue;
                }
                const u64 prod = freeU * static_cast<u64>(it.flexGrow) + accumNum;
                const u64 share = prod / sumFlexFactors;
                accumNum = prod % sumFlexFactors;
                it.targetMainContent = ClampNonNegPx(static_cast<i64>(it.flexBaseContent) + static_cast<i64>(share));
            }
        }
        else if (!growing && remainingFree < 0 && sumScaledShrink > 0)
        {
            const u64 deficit = static_cast<u64>(ClampI64(-remainingFree, 0, static_cast<i64>(kMaxLayoutPx) * 2));
            // Downshift scaled shrink factors uniformly so denom <= 2^32,
            // ensuring deficit (<= 2e7) * weight (<= 2^32) < 2^57 << UINT64_MAX.
            u32 shift = 0;
            while ((sumScaledShrink >> shift) > (1ULL << 32))
            {
                ++shift;
            }
            u64 denom = 0;
            for (u32 i = line.start; i < line.end; ++i)
            {
                const FlexItem& it = items[i];
                if ((it.flags & kFlagFrozen) != 0)
                {
                    continue;
                }
                const u64 basePos = (it.flexBaseContent > 0) ? static_cast<u64>(it.flexBaseContent) : 0u;
                denom += (static_cast<u64>(it.flexShrink) * basePos) >> shift;
            }
            if (denom > 0)
            {
                u64 accumNum = 0;
                for (u32 i = line.start; i < line.end; ++i)
                {
                    FlexItem& it = items[i];
                    if ((it.flags & kFlagFrozen) != 0)
                    {
                        continue;
                    }
                    const u64 basePos = (it.flexBaseContent > 0) ? static_cast<u64>(it.flexBaseContent) : 0u;
                    const u64 weight = (static_cast<u64>(it.flexShrink) * basePos) >> shift;
                    const u64 prod = deficit * weight + accumNum;
                    const u64 shrinkBy = prod / denom;
                    accumNum = prod % denom;
                    it.targetMainContent =
                        ClampNonNegPx(static_cast<i64>(it.flexBaseContent) - static_cast<i64>(shrinkBy));
                }
            }
            else
            {
                for (u32 i = line.start; i < line.end; ++i)
                {
                    if ((items[i].flags & kFlagFrozen) == 0)
                    {
                        items[i].targetMainContent = items[i].flexBaseContent;
                    }
                }
            }
        }
        else
        {
            for (u32 i = line.start; i < line.end; ++i)
            {
                if ((items[i].flags & kFlagFrozen) == 0)
                {
                    items[i].targetMainContent = items[i].flexBaseContent;
                }
            }
        }

        // Step 4d: clamp min/max and accumulate violation sign.
        i64 totalViolation = 0;
        for (u32 i = line.start; i < line.end; ++i)
        {
            FlexItem& it = items[i];
            if ((it.flags & kFlagFrozen) != 0)
            {
                it.violationSign = 0;
                continue;
            }
            const i32 unclamped = it.targetMainContent;
            const i32 clamped = ClampMinMaxPx(unclamped, it.minMainContent, it.maxMainContent);
            it.targetMainContent = clamped;
            if (clamped > unclamped)
            {
                it.violationSign = 1;
            }
            else if (clamped < unclamped)
            {
                it.violationSign = -1;
            }
            else
            {
                it.violationSign = 0;
            }
            totalViolation += static_cast<i64>(clamped) - static_cast<i64>(unclamped);
        }

        // Step 4e: freeze items matching totalViolation sign (or all if 0).
        if (totalViolation == 0)
        {
            for (u32 i = line.start; i < line.end; ++i)
            {
                items[i].flags = static_cast<u8>(items[i].flags | kFlagFrozen);
            }
            break;
        }
        const i8 freezeSign = static_cast<i8>((totalViolation > 0) ? 1 : -1);
        bool frozeAny = false;
        for (u32 i = line.start; i < line.end; ++i)
        {
            if ((items[i].flags & kFlagFrozen) == 0 && items[i].violationSign == freezeSign)
            {
                items[i].flags = static_cast<u8>(items[i].flags | kFlagFrozen);
                frozeAny = true;
            }
        }
        if (!frozeAny)
        {
            for (u32 i = line.start; i < line.end; ++i)
            {
                items[i].flags = static_cast<u8>(items[i].flags | kFlagFrozen);
            }
            break;
        }
    }

    for (u32 i = line.start; i < line.end; ++i)
    {
        FlexItem& it = items[i];
        it.outerMain = SatAdd(SatAdd(it.targetMainContent, it.mainPadBorder), it.mainMargin);
    }
}

// Compute the extra main-axis offset before item `k` (0-based within a line of
// `n` items) due to `justify-content`.
i64 JustifyExtraBefore(JustifyContent jc, i64 freeMain, u32 k, u32 n)
{
    const i64 clampedFree = ClampI64(freeMain, -static_cast<i64>(kMaxLayoutPx) * 2, static_cast<i64>(kMaxLayoutPx) * 2);
    switch (jc)
    {
    case JustifyContent::FlexEnd:
        return clampedFree;
    case JustifyContent::Center:
        return clampedFree / 2;
    case JustifyContent::SpaceBetween:
        if (clampedFree <= 0 || n <= 1)
        {
            return 0;
        }
        return (clampedFree * static_cast<i64>(k)) / static_cast<i64>(n - 1);
    case JustifyContent::SpaceAround:
        if (clampedFree <= 0 || n == 0)
        {
            return clampedFree / 2;
        }
        return (clampedFree * static_cast<i64>(2u * k + 1u)) / static_cast<i64>(2u * n);
    case JustifyContent::SpaceEvenly:
        if (clampedFree <= 0 || n == 0)
        {
            return clampedFree / 2;
        }
        return (clampedFree * static_cast<i64>(k + 1u)) / static_cast<i64>(n + 1u);
    case JustifyContent::FlexStart:
    default:
        return 0;
    }
}

BoxEmitResult LayoutFlexCore(LayoutCtx& ctx, const Node* node, i32 borderX, i32 borderY, i32 forcedContentW,
                             i32 forcedContentH, i32 cbWidth, i32 cbHeight, const char* linkHref)
{
    BoxEmitResult res{};
    if (node == nullptr)
    {
        return res;
    }
    if (ctx.depth >= kWebMaxWalkDepth || WebStackExhausted())
    {
        return FlattenBoxAtGuard(ctx, node, borderX, borderY, forcedContentW, cbWidth);
    }
    const ComputedStyle* sp = StyleOf(ctx, node);
    if (sp == nullptr || sp->display == Display::None)
    {
        return res;
    }
    const ComputedStyle& s = *sp;

    const char* selfHref = AnchorHref(node);
    if (selfHref == nullptr)
    {
        selfHref = linkHref;
    }
    const u32 selfHrefLen = (selfHref != nullptr) ? static_cast<u32>(duetos::core::StrLen(selfHref)) : 0;

    const i32 mRight = EdgePx(s.margin.right, cbWidth);
    const i32 mLeft = EdgePx(s.margin.left, cbWidth);
    const i32 pTop = PaddingPx(s.padding.top, cbWidth);
    const i32 pRight = PaddingPx(s.padding.right, cbWidth);
    const i32 pBot = PaddingPx(s.padding.bottom, cbWidth);
    const i32 pLeft = PaddingPx(s.padding.left, cbWidth);
    const ResolvedBorders rb = ResolveBorders(s);

    const i32 containerMinW = s.minWidth.IsAuto() ? 0 : ClampNonNegPx(ResolveLength(s.minWidth, cbWidth, 0));
    const i32 containerMaxW =
        s.maxWidth.IsAuto() ? kMaxLayoutPx : ClampNonNegPx(ResolveLength(s.maxWidth, cbWidth, kMaxLayoutPx));
    const i32 containerMinH = (s.minHeight.kind == LengthKind::Px)
                                  ? ClampNonNegPx(s.minHeight.value)
                                  : ((s.minHeight.kind == LengthKind::Percent && cbHeight >= 0)
                                         ? ClampNonNegPx(ResolvePercentPx(s.minHeight.value, cbHeight))
                                         : 0);
    const i32 containerMaxH = (s.maxHeight.kind == LengthKind::Px)
                                  ? ClampNonNegPx(s.maxHeight.value)
                                  : ((s.maxHeight.kind == LengthKind::Percent && cbHeight >= 0)
                                         ? ClampNonNegPx(ResolvePercentPx(s.maxHeight.value, cbHeight))
                                         : kMaxLayoutPx);

    const i32 hChrome = SatAdd(SatAdd(mLeft, mRight), SatAdd(SatAdd(pLeft, pRight), rb.Horizontal()));
    const i32 autoBlockW = ClampNonNegPx(SatSub(cbWidth, hChrome));

    i32 containerW = 0;
    i32 availWForWrap = autoBlockW;
    bool definiteW = false;
    if (forcedContentW >= 0)
    {
        containerW = ClampNonNegPx(forcedContentW);
        availWForWrap = containerW;
        definiteW = true;
    }
    else if (!s.width.IsAuto())
    {
        containerW = ClampMinMaxPx(ClampNonNegPx(ResolveLength(s.width, cbWidth, 0)), containerMinW, containerMaxW);
        availWForWrap = containerW;
        definiteW = true;
    }
    else if (s.display == Display::Flex)
    {
        containerW = ClampMinMaxPx(autoBlockW, containerMinW, containerMaxW);
        availWForWrap = containerW;
        definiteW = true;
    }
    else
    {
        // display: inline-flex with width: auto shrink-wraps to its flex items.
        availWForWrap = ClampMinMaxPx(autoBlockW, 0, containerMaxW);
        containerW = 0;
        definiteW = false;
    }

    i32 containerH = 0;
    bool definiteH = false;
    if (forcedContentH >= 0)
    {
        containerH = ClampNonNegPx(forcedContentH);
        definiteH = true;
    }
    else if (s.height.kind == LengthKind::Px)
    {
        containerH = ClampMinMaxPx(ClampNonNegPx(s.height.value), containerMinH, containerMaxH);
        definiteH = true;
    }
    else if (s.height.kind == LengthKind::Percent && cbHeight >= 0)
    {
        containerH =
            ClampMinMaxPx(ClampNonNegPx(ResolvePercentPx(s.height.value, cbHeight)), containerMinH, containerMaxH);
        definiteH = true;
    }

    const i32 contentX = SatAdd(SatAdd(borderX, rb.leftW), pLeft);
    const i32 contentTop = SatAdd(SatAdd(borderY, rb.topW), pTop);

    // Reserve container background + border slots BEFORE emitting items so
    // paint order matches CSS (container chrome behind flex items).
    const u32 elemStart = ctx.out->count;
    const i32 savedElemZ = ctx.currentElemZ;
    if (s.position != Position::Static && s.hasZIndex)
    {
        ctx.currentElemZ = s.zIndex;
    }

    u32 bgSlot = kNoDisplaySlot;
    u32 borderSlot = kNoDisplaySlot;
    if (s.backgroundColor.a != 0)
    {
        DisplayItem placeholder;
        placeholder.cmd = DisplayCmd::FillRect;
        placeholder.color = s.backgroundColor;
        placeholder.href = selfHref;
        placeholder.hrefLen = selfHrefLen;
        placeholder.node = node;
        if (PushItem(ctx, placeholder))
        {
            bgSlot = ctx.out->count - 1;
        }
    }
    if (rb.HasAny())
    {
        DisplayItem placeholder;
        PopulateBorderItem(placeholder, rb);
        placeholder.href = selfHref;
        placeholder.hrefLen = selfHrefLen;
        placeholder.node = node;
        if (PushItem(ctx, placeholder))
        {
            borderSlot = ctx.out->count - 1;
        }
    }
    const u32 firstChildItem = ctx.out->count;

    // A flex container establishes an independent formatting context (fresh float
    // scope) and, if positioned, a containing block for `position: absolute`
    // descendants.
    const u32 savedFloatBase = ctx.floatBase;
    ctx.floatBase = ctx.floatCount;

    const bool isPositioned = (s.position != Position::Static);
    const u32 savedPosToken = ctx.posCbToken;
    u32 myPosToken = 0;
    if (isPositioned)
    {
        myPosToken = ctx.nextPosToken++;
        ctx.posCbToken = myPosToken;
    }

    const bool clipsOverflow = IsClippingOverflow(s.overflowX) || IsClippingOverflow(s.overflowY);

    auto finishContainer = [&](i32 finalW, i32 finalH) -> BoxEmitResult
    {
        const i32 padX = SatAdd(borderX, rb.leftW);
        const i32 padY = SatAdd(borderY, rb.topW);
        const i32 padW = SatAdd(finalW, SatAdd(pLeft, pRight));
        const i32 padH = SatAdd(finalH, SatAdd(pTop, pBot));
        const i32 bordW = SatAdd(padW, rb.Horizontal());
        const i32 bordH = SatAdd(padH, rb.Vertical());
        const Rect padRect{padX, padY, padW, padH};
        if (bgSlot != kNoDisplaySlot && bgSlot < ctx.out->count)
        {
            ctx.out->items[bgSlot].rect = padRect;
        }
        if (borderSlot != kNoDisplaySlot && borderSlot < ctx.out->count)
        {
            ctx.out->items[borderSlot].rect = Rect{borderX, borderY, bordW, bordH};
        }

        // Restore float scope before draining positioned children.
        ctx.floatCount = ctx.floatBase;
        ctx.floatBase = savedFloatBase;

        if (isPositioned)
        {
            ctx.posCbToken = savedPosToken;
            DrainPositionedFor(ctx, myPosToken, padRect);
        }

        if (clipsOverflow)
        {
            ApplyClipToRange(ctx, firstChildItem, ctx.out->count, padRect);
        }

        if (isPositioned && s.hasZIndex)
        {
            FinalizeStackingContext(ctx, elemStart, firstChildItem, ctx.out->count, s.zIndex);
        }
        ctx.currentElemZ = savedElemZ;

        res.contentW = finalW;
        res.contentH = finalH;
        res.bgSlot = bgSlot;
        res.borderSlot = borderSlot;
        return res;
    };

    // Count renderable in-flow flex items (out-of-flow absolute/fixed children
    // are queued for deferred positioned layout instead of becoming flex items).
    constexpr u32 kMaxFlexItems = 60000u / static_cast<u32>(sizeof(FlexItem));
    u32 itemCount = 0;
    for (const Node* c = node->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Text)
        {
            if (HasNonWhitespace(c->text) && itemCount < kMaxFlexItems)
            {
                ++itemCount;
            }
        }
        else if (c->kind == NodeKind::Element)
        {
            const ComputedStyle* cs = StyleOf(ctx, c);
            if (cs == nullptr || cs->display == Display::None)
            {
                continue;
            }
            if (cs->position == Position::Absolute || cs->position == Position::Fixed)
            {
                QueuePositioned(ctx, c, selfHref, contentX, contentTop, cs->position == Position::Fixed);
                continue;
            }
            if (itemCount < kMaxFlexItems)
            {
                ++itemCount;
            }
        }
    }

    if (itemCount == 0)
    {
        const i32 emptyW = definiteW ? containerW : ClampMinMaxPx(0, containerMinW, containerMaxW);
        const i32 emptyH = definiteH ? containerH : ClampMinMaxPx(0, containerMinH, containerMaxH);
        return finishContainer(emptyW, emptyH);
    }

    const u32 arenaMark = ctx.arena.BytesUsed();
    FlexItem* items = ArenaArray<FlexItem>(ctx.arena, itemCount);
    FlexLine* lines = ArenaArray<FlexLine>(ctx.arena, itemCount);
    if (items == nullptr || lines == nullptr)
    {
        ctx.arena.Rewind(arenaMark);
        const i32 fallbackW = definiteW ? containerW : ClampMinMaxPx(0, containerMinW, containerMaxW);
        const i32 fallbackH = definiteH ? containerH : ClampMinMaxPx(0, containerMinH, containerMaxH);
        return finishContainer(fallbackW, fallbackH);
    }

    const bool isRow = (s.flexDirection == FlexDirection::Row || s.flexDirection == FlexDirection::RowReverse);
    const bool isMainReverse =
        (s.flexDirection == FlexDirection::RowReverse || s.flexDirection == FlexDirection::ColumnReverse);
    const bool isWrap = (s.flexWrap == FlexWrap::Wrap || s.flexWrap == FlexWrap::WrapReverse);
    const bool isWrapReverse = (s.flexWrap == FlexWrap::WrapReverse);

    const i32 rowGapPx = (s.rowGap.kind == LengthKind::Px)
                             ? ClampNonNegPx(s.rowGap.value)
                             : ((s.rowGap.kind == LengthKind::Percent && definiteH)
                                    ? ClampNonNegPx(ResolvePercentPx(s.rowGap.value, containerH))
                                    : 0);
    const i32 colGapPx = (s.columnGap.kind == LengthKind::Px)
                             ? ClampNonNegPx(s.columnGap.value)
                             : ((s.columnGap.kind == LengthKind::Percent && definiteW)
                                    ? ClampNonNegPx(ResolvePercentPx(s.columnGap.value, containerW))
                                    : 0);
    const i32 mainGap = isRow ? colGapPx : rowGapPx;
    const i32 crossGap = isRow ? rowGapPx : colGapPx;

    // Step 1: collect flex items and stable-sort by CSS `order` (preserving DOM
    // order on ties) BEFORE measurement / emission so both layout and paint
    // follow order-modified document order (CSS Flexbox §5.4).
    u32 idx = 0;
    for (const Node* c = node->firstChild; c != nullptr && idx < itemCount; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Text)
        {
            if (!HasNonWhitespace(c->text))
            {
                continue;
            }
            FlexItem& it = items[idx++];
            it.node = c;
            it.style = &s;
            it.order = 0;
            it.flags = kFlagAnonText;
        }
        else if (c->kind == NodeKind::Element)
        {
            const ComputedStyle* cs = StyleOf(ctx, c);
            if (cs == nullptr || cs->display == Display::None)
            {
                continue;
            }
            if (cs->position == Position::Absolute || cs->position == Position::Fixed)
            {
                continue;
            }
            FlexItem& it = items[idx++];
            it.node = c;
            it.style = cs;
            it.order = cs->order;
            it.flags = IsFlexDisplay(cs->display) ? kFlagIsFlexChild : 0u;
        }
    }
    itemCount = idx;

    // Stable insertion sort by `order`.
    for (u32 i = 1; i < itemCount; ++i)
    {
        const FlexItem keyItem = items[i];
        u32 j = i;
        while (j > 0 && items[j - 1].order > keyItem.order)
        {
            items[j] = items[j - 1];
            --j;
        }
        items[j] = keyItem;
    }

    // Step 2: resolve box metrics, min/max, auto margins, and hypothetical main sizes.
    const i32 pctWidthBasis = definiteW ? containerW : 0;
    for (u32 i = 0; i < itemCount; ++i)
    {
        FlexItem& it = items[i];
        const Node* c = it.node;
        if ((it.flags & kFlagAnonText) != 0)
        {
            it.flexGrow = 0;
            it.flexShrink = kFlexFactorScale;
            it.minMainContent = 0;
            it.maxMainContent = kMaxLayoutPx;
            it.minCrossContent = 0;
            it.maxCrossContent = kMaxLayoutPx;

            InlineMeasureState st{};
            MeasureTextBytes(ctx, c->text, s, st);
            if (isRow)
            {
                it.flexBaseContent = st.maxLineW;
            }
            else
            {
                const i32 crossW = (s.alignItems == AlignItems::Stretch && !isWrap && definiteW)
                                       ? containerW
                                       : ClampMinMaxPx(st.maxLineW, 0, availWForWrap);
                it.finalCrossContent = crossW;
                it.outerCross = crossW;
                EmitFlexItemAtOrigin(ctx, it, s, crossW, -1, containerW, (definiteH ? containerH : -1), selfHref);
                it.flexBaseContent = it.measuredContentH;
            }
            it.hypoMainContent = ClampMinMaxPx(it.flexBaseContent, it.minMainContent, it.maxMainContent);
            it.hypoOuterMain = it.hypoMainContent;
            continue;
        }

        const ComputedStyle* cs = it.style;
        it.flexGrow = cs->flexGrow;
        it.flexShrink = cs->flexShrink;

        // Track logical auto margins for main-axis and cross-axis free-space absorption.
        u8 autoM = 0;
        const bool autoL = cs->margin.left.IsAuto();
        const bool autoR = cs->margin.right.IsAuto();
        const bool autoT = cs->margin.top.IsAuto();
        const bool autoB = cs->margin.bottom.IsAuto();
        if (isRow)
        {
            if (isMainReverse ? autoR : autoL)
            {
                autoM = static_cast<u8>(autoM | kMarginAutoMainStart);
            }
            if (isMainReverse ? autoL : autoR)
            {
                autoM = static_cast<u8>(autoM | kMarginAutoMainEnd);
            }
            if (isWrapReverse ? autoB : autoT)
            {
                autoM = static_cast<u8>(autoM | kMarginAutoCrossStart);
            }
            if (isWrapReverse ? autoT : autoB)
            {
                autoM = static_cast<u8>(autoM | kMarginAutoCrossEnd);
            }
        }
        else
        {
            if (isMainReverse ? autoB : autoT)
            {
                autoM = static_cast<u8>(autoM | kMarginAutoMainStart);
            }
            if (isMainReverse ? autoT : autoB)
            {
                autoM = static_cast<u8>(autoM | kMarginAutoMainEnd);
            }
            if (isWrapReverse ? autoR : autoL)
            {
                autoM = static_cast<u8>(autoM | kMarginAutoCrossStart);
            }
            if (isWrapReverse ? autoL : autoR)
            {
                autoM = static_cast<u8>(autoM | kMarginAutoCrossEnd);
            }
        }
        it.autoMargins = autoM;

        it.mTop = EdgePx(cs->margin.top, pctWidthBasis);
        it.mRight = EdgePx(cs->margin.right, pctWidthBasis);
        it.mBot = EdgePx(cs->margin.bottom, pctWidthBasis);
        it.mLeft = EdgePx(cs->margin.left, pctWidthBasis);
        it.pTop = PaddingPx(cs->padding.top, pctWidthBasis);
        it.pRight = PaddingPx(cs->padding.right, pctWidthBasis);
        it.pBot = PaddingPx(cs->padding.bottom, pctWidthBasis);
        it.pLeft = PaddingPx(cs->padding.left, pctWidthBasis);
        const ResolvedBorders irb = ResolveBorders(*cs);
        it.bTop = irb.topW;
        it.bRight = irb.rightW;
        it.bBot = irb.bottomW;
        it.bLeft = irb.leftW;

        const i32 hPadBorder = SatAdd(SatAdd(it.pLeft, it.pRight), irb.Horizontal());
        const i32 vPadBorder = SatAdd(SatAdd(it.pTop, it.pBot), irb.Vertical());
        const i32 hMargin = SatAdd(it.mLeft, it.mRight);
        const i32 vMargin = SatAdd(it.mTop, it.mBot);

        it.mainPadBorder = isRow ? hPadBorder : vPadBorder;
        it.crossPadBorder = isRow ? vPadBorder : hPadBorder;
        it.mainMargin = isRow ? hMargin : vMargin;
        it.crossMargin = isRow ? vMargin : hMargin;

        const i32 itemMinW = (cs->minWidth.kind == LengthKind::Px)
                                 ? ClampNonNegPx(cs->minWidth.value)
                                 : ((cs->minWidth.kind == LengthKind::Percent && definiteW)
                                        ? ClampNonNegPx(ResolvePercentPx(cs->minWidth.value, containerW))
                                        : 0);
        const i32 itemMaxW = (cs->maxWidth.kind == LengthKind::Px)
                                 ? ClampNonNegPx(cs->maxWidth.value)
                                 : ((cs->maxWidth.kind == LengthKind::Percent && definiteW)
                                        ? ClampNonNegPx(ResolvePercentPx(cs->maxWidth.value, containerW))
                                        : kMaxLayoutPx);
        const i32 itemMinH = (cs->minHeight.kind == LengthKind::Px)
                                 ? ClampNonNegPx(cs->minHeight.value)
                                 : ((cs->minHeight.kind == LengthKind::Percent && definiteH)
                                        ? ClampNonNegPx(ResolvePercentPx(cs->minHeight.value, containerH))
                                        : 0);
        const i32 itemMaxH = (cs->maxHeight.kind == LengthKind::Px)
                                 ? ClampNonNegPx(cs->maxHeight.value)
                                 : ((cs->maxHeight.kind == LengthKind::Percent && definiteH)
                                        ? ClampNonNegPx(ResolvePercentPx(cs->maxHeight.value, containerH))
                                        : kMaxLayoutPx);

        it.minMainContent = isRow ? itemMinW : itemMinH;
        it.maxMainContent = isRow ? itemMaxW : itemMaxH;
        it.minCrossContent = isRow ? itemMinH : itemMinW;
        it.maxCrossContent = isRow ? itemMaxH : itemMaxW;

        const bool isImg = (c->tag != nullptr && duetos::core::StrEqual(c->tag, "img"));
        const AlignItems effAlign = ResolveItemAlignment(cs->alignSelf, s.alignItems);
        const bool hasAutoCross = ((autoM & (kMarginAutoCrossStart | kMarginAutoCrossEnd)) != 0);

        if (isRow)
        {
            if (cs->height.kind == LengthKind::Px || (cs->height.kind == LengthKind::Percent && definiteH))
            {
                it.flags = static_cast<u8>(it.flags | kFlagDefiniteCross);
            }

            if (cs->flexBasis.kind == LengthKind::Px)
            {
                it.flexBaseContent = ClampNonNegPx(cs->flexBasis.value);
            }
            else if (cs->flexBasis.kind == LengthKind::Percent && definiteW)
            {
                it.flexBaseContent = ClampNonNegPx(ResolvePercentPx(cs->flexBasis.value, containerW));
            }
            else if (cs->width.kind == LengthKind::Px)
            {
                it.flexBaseContent = ClampNonNegPx(cs->width.value);
            }
            else if (cs->width.kind == LengthKind::Percent && definiteW)
            {
                it.flexBaseContent = ClampNonNegPx(ResolvePercentPx(cs->width.value, containerW));
            }
            else if (isImg)
            {
                i32 imgW = 0;
                i32 imgH = 0;
                ResolveImageDimensions(c, *cs, (definiteW ? containerW : availWForWrap), (definiteH ? containerH : -1),
                                       imgW, imgH);
                (void)imgH;
                it.flexBaseContent = imgW;
            }
            else
            {
                const i32 innerAvail = ClampNonNegPx(SatSub(availWForWrap, SatAdd(hMargin, hPadBorder)));
                it.flexBaseContent = MeasureIntrinsicContentWidth(ctx, c, *cs, innerAvail, 0);
            }
        }
        else
        {
            // Column direction: determine initial cross (width) size first.
            i32 initCrossW = 0;
            if (cs->width.kind == LengthKind::Px)
            {
                it.flags = static_cast<u8>(it.flags | kFlagDefiniteCross);
                initCrossW = ClampMinMaxPx(ClampNonNegPx(cs->width.value), itemMinW, itemMaxW);
            }
            else if (cs->width.kind == LengthKind::Percent && definiteW)
            {
                it.flags = static_cast<u8>(it.flags | kFlagDefiniteCross);
                initCrossW =
                    ClampMinMaxPx(ClampNonNegPx(ResolvePercentPx(cs->width.value, containerW)), itemMinW, itemMaxW);
            }
            else if (effAlign == AlignItems::Stretch && !hasAutoCross && !isWrap && definiteW)
            {
                const i32 availCross = ClampNonNegPx(SatSub(containerW, SatAdd(hMargin, hPadBorder)));
                initCrossW = ClampMinMaxPx(availCross, itemMinW, itemMaxW);
            }
            else if (isImg)
            {
                i32 imgW = 0;
                i32 imgH = 0;
                ResolveImageDimensions(c, *cs, (definiteW ? containerW : availWForWrap), (definiteH ? containerH : -1),
                                       imgW, imgH);
                (void)imgH;
                initCrossW = ClampMinMaxPx(imgW, itemMinW, itemMaxW);
            }
            else
            {
                const i32 innerAvail = ClampNonNegPx(SatSub(availWForWrap, SatAdd(hMargin, hPadBorder)));
                initCrossW =
                    ClampMinMaxPx(MeasureIntrinsicContentWidth(ctx, c, *cs, innerAvail, 0), itemMinW, itemMaxW);
            }
            it.finalCrossContent = initCrossW;
            it.outerCross = SatAdd(SatAdd(initCrossW, it.crossPadBorder), it.crossMargin);

            if (cs->flexBasis.kind == LengthKind::Px)
            {
                it.flexBaseContent = ClampNonNegPx(cs->flexBasis.value);
            }
            else if (cs->flexBasis.kind == LengthKind::Percent && definiteH)
            {
                it.flexBaseContent = ClampNonNegPx(ResolvePercentPx(cs->flexBasis.value, containerH));
            }
            else if (cs->height.kind == LengthKind::Px)
            {
                it.flexBaseContent = ClampNonNegPx(cs->height.value);
            }
            else if (cs->height.kind == LengthKind::Percent && definiteH)
            {
                it.flexBaseContent = ClampNonNegPx(ResolvePercentPx(cs->height.value, containerH));
            }
            else if (isImg)
            {
                i32 imgW = 0;
                i32 imgH = 0;
                ResolveImageDimensions(c, *cs, (definiteW ? containerW : availWForWrap), (definiteH ? containerH : -1),
                                       imgW, imgH);
                (void)imgW;
                it.flexBaseContent = imgH;
            }
            else
            {
                EmitFlexItemAtOrigin(ctx, it, s, initCrossW, -1, (definiteW ? containerW : availWForWrap),
                                     (definiteH ? containerH : -1), selfHref);
                it.flexBaseContent = it.measuredContentH;
            }
        }

        it.hypoMainContent = ClampMinMaxPx(it.flexBaseContent, it.minMainContent, it.maxMainContent);
        it.hypoOuterMain = SatAdd(SatAdd(it.hypoMainContent, it.mainPadBorder), it.mainMargin);
    }

    // Step 3: collect flex items into flex lines.
    u32 lineCount = 0;
    const i32 mainAvail = isRow ? (definiteW ? containerW : availWForWrap) : (definiteH ? containerH : containerMaxH);
    if (!isWrap)
    {
        lines[0] = FlexLine{0, itemCount, 0};
        lineCount = 1;
    }
    else
    {
        u32 lineStart = 0;
        i64 lineUsed = 0;
        u32 onLine = 0;
        for (u32 i = 0; i < itemCount; ++i)
        {
            const i64 add = (onLine > 0) ? (static_cast<i64>(mainGap) + static_cast<i64>(items[i].hypoOuterMain))
                                         : static_cast<i64>(items[i].hypoOuterMain);
            if (onLine > 0 && lineUsed + add > static_cast<i64>(mainAvail))
            {
                lines[lineCount++] = FlexLine{lineStart, i, 0};
                lineStart = i;
                lineUsed = static_cast<i64>(items[i].hypoOuterMain);
                onLine = 1;
            }
            else
            {
                lineUsed += add;
                ++onLine;
            }
        }
        lines[lineCount++] = FlexLine{lineStart, itemCount, 0};
    }

    // Shrink-wrap container width for `display: inline-flex` with `width: auto`
    // in row mode before resolving flexible lengths.
    if (isRow && !definiteW)
    {
        i64 maxLineHypo = 0;
        for (u32 l = 0; l < lineCount; ++l)
        {
            const u32 n = lines[l].end - lines[l].start;
            i64 sum = (n > 1) ? static_cast<i64>(mainGap) * static_cast<i64>(n - 1) : 0;
            for (u32 i = lines[l].start; i < lines[l].end; ++i)
            {
                sum += static_cast<i64>(items[i].hypoOuterMain);
            }
            if (sum > maxLineHypo)
            {
                maxLineHypo = sum;
            }
        }
        containerW = ClampMinMaxPx(ClampNonNegPx(maxLineHypo), containerMinW, containerMaxW);
    }

    // Step 4: resolve flexible lengths on every line.
    for (u32 l = 0; l < lineCount; ++l)
    {
        i32 lineInnerMain = 0;
        if (isRow)
        {
            lineInnerMain = containerW;
        }
        else if (definiteH)
        {
            lineInnerMain = containerH;
        }
        else
        {
            const u32 n = lines[l].end - lines[l].start;
            i64 sum = (n > 1) ? static_cast<i64>(mainGap) * static_cast<i64>(n - 1) : 0;
            for (u32 i = lines[l].start; i < lines[l].end; ++i)
            {
                sum += static_cast<i64>(items[i].hypoOuterMain);
            }
            lineInnerMain = ClampMinMaxPx(ClampNonNegPx(sum), containerMinH, containerMaxH);
        }
        ResolveFlexibleLengths(items, lines[l], lineInnerMain, mainGap);
    }

    // Step 5: emit items at resolved main sizes, measure cross sizes, and apply
    // `align-items` / `align-self: stretch`.
    if (isRow)
    {
        for (u32 i = 0; i < itemCount; ++i)
        {
            FlexItem& it = items[i];
            i32 forcedH = -1;
            if ((it.flags & kFlagDefiniteCross) != 0)
            {
                const ComputedStyle& cs = *it.style;
                const i32 rawH = (cs.height.kind == LengthKind::Px)
                                     ? ClampNonNegPx(cs.height.value)
                                     : ClampNonNegPx(ResolvePercentPx(cs.height.value, containerH));
                forcedH = ClampMinMaxPx(rawH, it.minCrossContent, it.maxCrossContent);
            }
            EmitFlexItemAtOrigin(ctx, it, s, it.targetMainContent, forcedH, containerW, (definiteH ? containerH : -1),
                                 selfHref);
            const i32 clampedCross = ClampMinMaxPx(it.measuredContentH, it.minCrossContent, it.maxCrossContent);
            it.finalCrossContent = clampedCross;
            if (clampedCross != it.measuredContentH)
            {
                if ((it.flags & kFlagIsFlexChild) != 0 && ctx.flexRelayoutOps < kMaxFlexRelayoutOps)
                {
                    ++ctx.flexRelayoutOps;
                    EraseEmittedItem(ctx, items, itemCount, it);
                    EmitFlexItemAtOrigin(ctx, it, s, it.targetMainContent, clampedCross, containerW,
                                         (definiteH ? containerH : -1), selfHref);
                }
                else
                {
                    ResizeEmittedBoxInPlace(ctx, it, it.targetMainContent, it.measuredContentH, it.targetMainContent,
                                            clampedCross);
                }
            }
            it.outerCross = SatAdd(SatAdd(it.finalCrossContent, it.crossPadBorder), it.crossMargin);
            it.baseline = ComputeItemBaseline(ctx, it);
        }

        i64 totalLineCross = (lineCount > 1) ? static_cast<i64>(crossGap) * static_cast<i64>(lineCount - 1) : 0;
        for (u32 l = 0; l < lineCount; ++l)
        {
            i32 maxCross = 0;
            i32 maxAscent = 0;
            i32 maxDescent = 0;
            bool anyBaseline = false;
            for (u32 i = lines[l].start; i < lines[l].end; ++i)
            {
                const FlexItem& it = items[i];
                const AlignItems effAlign = ((it.flags & kFlagAnonText) != 0)
                                                ? s.alignItems
                                                : ResolveItemAlignment(it.style->alignSelf, s.alignItems);
                const bool hasAutoCross = ((it.autoMargins & (kMarginAutoCrossStart | kMarginAutoCrossEnd)) != 0);
                if (effAlign == AlignItems::Baseline && !hasAutoCross)
                {
                    anyBaseline = true;
                    if (it.baseline > maxAscent)
                    {
                        maxAscent = it.baseline;
                    }
                    const i32 desc = SatSub(it.outerCross, it.baseline);
                    if (desc > maxDescent)
                    {
                        maxDescent = desc;
                    }
                }
                else if (it.outerCross > maxCross)
                {
                    maxCross = it.outerCross;
                }
            }
            if (anyBaseline)
            {
                lines[l].maxBaseline = maxAscent;
                const i32 baseH = SatAdd(maxAscent, maxDescent);
                if (baseH > maxCross)
                {
                    maxCross = baseH;
                }
            }
            lines[l].crossSize = maxCross;
            totalLineCross += static_cast<i64>(maxCross);
        }

        if (!definiteH)
        {
            containerH = ClampMinMaxPx(ClampNonNegPx(totalLineCross), containerMinH, containerMaxH);
        }
        if (!isWrap)
        {
            lines[0].crossSize = containerH;
        }
        else if (s.hasAlignContent && s.alignContent == AlignContent::Stretch && lineCount > 0)
        {
            const i64 freeCross = static_cast<i64>(containerH) - totalLineCross;
            if (freeCross > 0)
            {
                for (u32 l = 0; l < lineCount; ++l)
                {
                    const i64 share = (freeCross * static_cast<i64>(l + 1u)) / static_cast<i64>(lineCount) -
                                      (freeCross * static_cast<i64>(l)) / static_cast<i64>(lineCount);
                    lines[l].crossSize = SatAdd(lines[l].crossSize, ClampNonNegPx(share));
                }
            }
        }

        for (u32 l = 0; l < lineCount; ++l)
        {
            for (u32 i = lines[l].start; i < lines[l].end; ++i)
            {
                FlexItem& it = items[i];
                if ((it.flags & kFlagAnonText) != 0 || (it.flags & kFlagDefiniteCross) != 0 ||
                    (it.autoMargins & (kMarginAutoCrossStart | kMarginAutoCrossEnd)) != 0)
                {
                    continue;
                }
                const AlignItems effAlign = ResolveItemAlignment(it.style->alignSelf, s.alignItems);
                if (effAlign != AlignItems::Stretch)
                {
                    continue;
                }
                const i32 availCross =
                    ClampNonNegPx(SatSub(lines[l].crossSize, SatAdd(it.crossMargin, it.crossPadBorder)));
                const i32 stretched = ClampMinMaxPx(availCross, it.minCrossContent, it.maxCrossContent);
                if (stretched != it.finalCrossContent)
                {
                    const i32 prevCross = it.finalCrossContent;
                    it.finalCrossContent = stretched;
                    it.outerCross = SatAdd(SatAdd(stretched, it.crossPadBorder), it.crossMargin);
                    if ((it.flags & kFlagIsFlexChild) != 0 && ctx.flexRelayoutOps < kMaxFlexRelayoutOps)
                    {
                        ++ctx.flexRelayoutOps;
                        EraseEmittedItem(ctx, items, itemCount, it);
                        EmitFlexItemAtOrigin(ctx, it, s, it.targetMainContent, stretched, containerW, containerH,
                                             selfHref);
                    }
                    else
                    {
                        ResizeEmittedBoxInPlace(ctx, it, it.targetMainContent, prevCross, it.targetMainContent,
                                                stretched);
                    }
                }
            }
        }
    }
    else
    {
        for (u32 i = 0; i < itemCount; ++i)
        {
            FlexItem& it = items[i];
            if ((it.flags & kFlagEmitted) == 0)
            {
                EmitFlexItemAtOrigin(ctx, it, s, it.finalCrossContent, it.targetMainContent,
                                     (definiteW ? containerW : availWForWrap), (definiteH ? containerH : -1), selfHref);
            }
            else if (it.targetMainContent != it.measuredContentH)
            {
                if ((it.flags & kFlagIsFlexChild) != 0 && ctx.flexRelayoutOps < kMaxFlexRelayoutOps)
                {
                    ++ctx.flexRelayoutOps;
                    EraseEmittedItem(ctx, items, itemCount, it);
                    EmitFlexItemAtOrigin(ctx, it, s, it.finalCrossContent, it.targetMainContent,
                                         (definiteW ? containerW : availWForWrap), (definiteH ? containerH : -1),
                                         selfHref);
                }
                else
                {
                    ResizeEmittedBoxInPlace(ctx, it, it.finalCrossContent, it.measuredContentH, it.finalCrossContent,
                                            it.targetMainContent);
                }
            }
        }

        i64 totalLineCross = (lineCount > 1) ? static_cast<i64>(crossGap) * static_cast<i64>(lineCount - 1) : 0;
        i64 maxLineMain = 0;
        for (u32 l = 0; l < lineCount; ++l)
        {
            const u32 n = lines[l].end - lines[l].start;
            i32 maxCross = 0;
            i64 lineMain = (n > 1) ? static_cast<i64>(mainGap) * static_cast<i64>(n - 1) : 0;
            for (u32 i = lines[l].start; i < lines[l].end; ++i)
            {
                if (items[i].outerCross > maxCross)
                {
                    maxCross = items[i].outerCross;
                }
                lineMain += static_cast<i64>(items[i].outerMain);
            }
            lines[l].crossSize = maxCross;
            totalLineCross += static_cast<i64>(maxCross);
            if (lineMain > maxLineMain)
            {
                maxLineMain = lineMain;
            }
        }

        if (!definiteW)
        {
            containerW = ClampMinMaxPx(ClampNonNegPx(totalLineCross), containerMinW, containerMaxW);
        }
        if (!definiteH)
        {
            containerH = ClampMinMaxPx(ClampNonNegPx(maxLineMain), containerMinH, containerMaxH);
        }
        if (!isWrap)
        {
            lines[0].crossSize = containerW;
        }
        else if (s.hasAlignContent && s.alignContent == AlignContent::Stretch && lineCount > 0)
        {
            const i64 freeCross = static_cast<i64>(containerW) - totalLineCross;
            if (freeCross > 0)
            {
                for (u32 l = 0; l < lineCount; ++l)
                {
                    const i64 share = (freeCross * static_cast<i64>(l + 1u)) / static_cast<i64>(lineCount) -
                                      (freeCross * static_cast<i64>(l)) / static_cast<i64>(lineCount);
                    lines[l].crossSize = SatAdd(lines[l].crossSize, ClampNonNegPx(share));
                }
            }
        }

        for (u32 l = 0; l < lineCount; ++l)
        {
            for (u32 i = lines[l].start; i < lines[l].end; ++i)
            {
                FlexItem& it = items[i];
                if ((it.flags & kFlagAnonText) != 0 || (it.flags & kFlagDefiniteCross) != 0 ||
                    (it.autoMargins & (kMarginAutoCrossStart | kMarginAutoCrossEnd)) != 0)
                {
                    continue;
                }
                const AlignItems effAlign = ResolveItemAlignment(it.style->alignSelf, s.alignItems);
                if (effAlign != AlignItems::Stretch)
                {
                    continue;
                }
                const i32 availCross =
                    ClampNonNegPx(SatSub(lines[l].crossSize, SatAdd(it.crossMargin, it.crossPadBorder)));
                const i32 stretched = ClampMinMaxPx(availCross, it.minCrossContent, it.maxCrossContent);
                if (stretched != it.finalCrossContent)
                {
                    const i32 prevCross = it.finalCrossContent;
                    it.finalCrossContent = stretched;
                    it.outerCross = SatAdd(SatAdd(stretched, it.crossPadBorder), it.crossMargin);
                    if (ctx.flexRelayoutOps < kMaxFlexRelayoutOps)
                    {
                        ++ctx.flexRelayoutOps;
                        EraseEmittedItem(ctx, items, itemCount, it);
                        EmitFlexItemAtOrigin(ctx, it, s, stretched, it.targetMainContent, containerW, containerH,
                                             selfHref);
                    }
                    else
                    {
                        ResizeEmittedBoxInPlace(ctx, it, prevCross, it.targetMainContent, stretched,
                                                it.targetMainContent);
                    }
                }
            }
        }
    }

    // Step 6 & 7: main-axis (`justify-content` + auto margins) and cross-axis
    // (`align-content`, `align-items` / `align-self`, baseline, auto margins)
    // positioning across all flex lines.
    const i32 containerMain = isRow ? containerW : containerH;
    const i32 containerCross = isRow ? containerH : containerW;

    i64 sumLinesCross = (lineCount > 1) ? static_cast<i64>(crossGap) * static_cast<i64>(lineCount - 1) : 0;
    for (u32 l = 0; l < lineCount; ++l)
    {
        sumLinesCross += static_cast<i64>(lines[l].crossSize);
    }
    const i64 freeCross = static_cast<i64>(containerCross) - sumLinesCross;
    const AlignContent effAlignContent = (isWrap && s.hasAlignContent) ? s.alignContent : AlignContent::FlexStart;

    i64 logicalCrossCursor = 0;
    for (u32 l = 0; l < lineCount; ++l)
    {
        const FlexLine& line = lines[l];
        const u32 n = line.end - line.start;
        const i64 acExtra = isWrap ? AlignContentExtraBefore(effAlignContent, freeCross, l, lineCount) : 0;
        const i64 logicalLineStart = logicalCrossCursor + acExtra;
        logicalCrossCursor += static_cast<i64>(line.crossSize) + static_cast<i64>(crossGap);
        const i32 lineCrossStart =
            isWrapReverse
                ? ClampLayoutPx(static_cast<i64>(containerCross) - logicalLineStart - static_cast<i64>(line.crossSize))
                : ClampLayoutPx(logicalLineStart);

        i64 usedMain = (n > 1) ? static_cast<i64>(mainGap) * static_cast<i64>(n - 1) : 0;
        u32 autoMainCount = 0;
        for (u32 i = line.start; i < line.end; ++i)
        {
            usedMain += static_cast<i64>(items[i].outerMain);
            if ((items[i].autoMargins & kMarginAutoMainStart) != 0)
            {
                ++autoMainCount;
            }
            if ((items[i].autoMargins & kMarginAutoMainEnd) != 0)
            {
                ++autoMainCount;
            }
        }
        const i64 freeMain = static_cast<i64>(containerMain) - usedMain;
        const bool useAutoMain = (autoMainCount > 0 && freeMain > 0);
        const i64 clampedFreeMain = useAutoMain ? ClampI64(freeMain, 0, static_cast<i64>(kMaxLayoutPx) * 2) : 0;
        u32 autoMainIdx = 0;

        i64 baseCursor = 0;
        for (u32 k = 0; k < n; ++k)
        {
            FlexItem& it = items[line.start + k];
            i64 outerMainStart = 0;
            if (useAutoMain)
            {
                if ((it.autoMargins & kMarginAutoMainStart) != 0)
                {
                    const i64 share =
                        (clampedFreeMain * static_cast<i64>(autoMainIdx + 1u)) / static_cast<i64>(autoMainCount) -
                        (clampedFreeMain * static_cast<i64>(autoMainIdx)) / static_cast<i64>(autoMainCount);
                    baseCursor += share;
                    ++autoMainIdx;
                }
                outerMainStart = baseCursor;
                baseCursor += static_cast<i64>(it.outerMain);
                if ((it.autoMargins & kMarginAutoMainEnd) != 0)
                {
                    const i64 share =
                        (clampedFreeMain * static_cast<i64>(autoMainIdx + 1u)) / static_cast<i64>(autoMainCount) -
                        (clampedFreeMain * static_cast<i64>(autoMainIdx)) / static_cast<i64>(autoMainCount);
                    baseCursor += share;
                    ++autoMainIdx;
                }
                baseCursor += static_cast<i64>(mainGap);
            }
            else
            {
                const i64 extra = JustifyExtraBefore(s.justifyContent, freeMain, k, n);
                outerMainStart = baseCursor + extra;
                baseCursor += static_cast<i64>(it.outerMain) + static_cast<i64>(mainGap);
            }

            i32 mainBorderPos = 0;
            if (!isMainReverse)
            {
                const i32 startMargin = isRow ? it.mLeft : it.mTop;
                mainBorderPos = ClampLayoutPx(outerMainStart + static_cast<i64>(startMargin));
            }
            else
            {
                const i64 physOuterStart =
                    static_cast<i64>(containerMain) - outerMainStart - static_cast<i64>(it.outerMain);
                const i32 startMargin = isRow ? it.mLeft : it.mTop;
                mainBorderPos = ClampLayoutPx(physOuterStart + static_cast<i64>(startMargin));
            }

            const AlignItems effAlign = ((it.flags & kFlagAnonText) != 0)
                                            ? s.alignItems
                                            : ResolveItemAlignment(it.style->alignSelf, s.alignItems);
            const i32 crossFree = SatSub(line.crossSize, it.outerCross);
            const bool autoCS = ((it.autoMargins & kMarginAutoCrossStart) != 0);
            const bool autoCE = ((it.autoMargins & kMarginAutoCrossEnd) != 0);
            i32 crossOff = 0;
            if (autoCS && autoCE)
            {
                crossOff = (crossFree > 0) ? (crossFree / 2) : 0;
            }
            else if (autoCS)
            {
                const i32 pos = (crossFree > 0) ? crossFree : 0;
                crossOff = isWrapReverse ? 0 : pos;
            }
            else if (autoCE)
            {
                const i32 pos = (crossFree > 0) ? crossFree : 0;
                crossOff = isWrapReverse ? pos : 0;
            }
            else
            {
                switch (effAlign)
                {
                case AlignItems::FlexEnd:
                    crossOff = isWrapReverse ? 0 : crossFree;
                    break;
                case AlignItems::Center:
                    crossOff = crossFree / 2;
                    break;
                case AlignItems::Baseline:
                    if (isRow)
                    {
                        crossOff = SatSub(line.maxBaseline, it.baseline);
                    }
                    else
                    {
                        crossOff = isWrapReverse ? crossFree : 0;
                    }
                    break;
                case AlignItems::Stretch:
                case AlignItems::FlexStart:
                default:
                    crossOff = isWrapReverse ? crossFree : 0;
                    break;
                }
            }
            const i32 crossStartMargin = isRow ? it.mTop : it.mLeft;
            const i32 crossBorderPos = SatAdd(SatAdd(lineCrossStart, crossOff), crossStartMargin);

            if (isRow)
            {
                it.posX = mainBorderPos;
                it.posY = crossBorderPos;
            }
            else
            {
                it.posX = crossBorderPos;
                it.posY = mainBorderPos;
            }
        }
    }

    // Step 8: translate every item's emitted DisplayList slice to its final
    // viewport coordinates (also shifting any inner overflow clip rects).
    if (ctx.out != nullptr && ctx.out->items != nullptr)
    {
        for (u32 i = 0; i < itemCount; ++i)
        {
            const FlexItem& it = items[i];
            if ((it.flags & kFlagEmitted) == 0)
            {
                continue;
            }
            const i32 dx = SatAdd(contentX, it.posX);
            const i32 dy = SatAdd(contentTop, it.posY);
            const u32 end = (it.endItem <= ctx.out->count) ? it.endItem : ctx.out->count;
            ShiftItemRange(ctx, it.startItem, end, dx, dy);
        }
    }

    ctx.arena.Rewind(arenaMark);
    return finishContainer(containerW, containerH);
}

} // namespace

i32 MeasureNodeIntrinsicWidth(LayoutCtx& ctx, const Node* node, const ComputedStyle& cs, i32 availW)
{
    return MeasureIntrinsicContentWidth(ctx, node, cs, availW, 0);
}

BoxEmitResult LayoutFlexBoxFixed(LayoutCtx& ctx, const Node* node, i32 borderX, i32 borderY, i32 forcedContentW,
                                 i32 forcedContentH, i32 cbWidth, i32 cbHeight, const char* linkHref)
{
    return LayoutFlexCore(ctx, node, borderX, borderY, forcedContentW, forcedContentH, cbWidth, cbHeight, linkHref);
}

i32 LayoutFlexContainer(LayoutCtx& ctx, const Node* node, i32 cbX, i32 cbWidth, i32 originY, const char* linkHref,
                        i32* carryMargin)
{
    if (node == nullptr || ctx.depth >= kWebMaxWalkDepth || WebStackExhausted())
    {
        if (ctx.out == nullptr || node == nullptr)
        {
            return originY;
        }
        const i32 flatY = FlattenAtGuard(ctx, node, cbX, cbWidth, SatAdd(originY, *carryMargin));
        *carryMargin = 0;
        return flatY;
    }
    const ComputedStyle* sp = StyleOf(ctx, node);
    if (sp == nullptr || sp->display == Display::None)
    {
        return originY;
    }
    const ComputedStyle& s = *sp;

    const i32 mTop = EdgePx(s.margin.top, cbWidth);
    const i32 mBot = EdgePx(s.margin.bottom, cbWidth);
    const i32 pTop = PaddingPx(s.padding.top, cbWidth);
    const i32 pBot = PaddingPx(s.padding.bottom, cbWidth);
    const i32 pLeft = PaddingPx(s.padding.left, cbWidth);
    const i32 pRight = PaddingPx(s.padding.right, cbWidth);
    const ResolvedBorders rb = ResolveBorders(s);

    // A flex container establishes a new formatting context: its outer top
    // margin collapses with the preceding BFC sibling, never with its items.
    const i32 incomingTop = CollapseMargins(*carryMargin, mTop);
    const bool hasAutoHoriz = s.margin.left.IsAuto() || s.margin.right.IsAuto();
    const i32 initLeft = hasAutoHoriz ? 0 : EdgePx(s.margin.left, cbWidth);
    const i32 borderX = SatAdd(cbX, initLeft);
    const i32 borderY = SatAdd(originY, incomingTop);

    const u32 startItem = ctx.out->count;
    const BoxEmitResult box =
        LayoutFlexCore(ctx, node, borderX, borderY, /*forcedContentW=*/-1, /*forcedContentH=*/-1, cbWidth,
                       /*cbHeight=*/-1, linkHref);

    const i32 borderBoxW = SatAdd(SatAdd(box.contentW, SatAdd(pLeft, pRight)), rb.Horizontal());
    const i32 borderBoxH = SatAdd(SatAdd(box.contentH, SatAdd(pTop, pBot)), rb.Vertical());

    if (hasAutoHoriz)
    {
        i32 autoML = 0;
        i32 autoMR = 0;
        ResolveBlockHorizMargins(s, cbWidth, borderBoxW, autoML, autoMR);
        if (autoML != 0)
        {
            ShiftItemRange(ctx, startItem, ctx.out->count, autoML, 0);
        }
    }

    *carryMargin = mBot;
    return SatAdd(borderY, borderBoxH);
}

} // namespace layout_detail
} // namespace duetos::web
