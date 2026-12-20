/*
 * DuetOS — block formatting + the public LayoutDocument entry point.
 *
 * Walks a styled DOM and produces a flat, paint-order DisplayList. See
 * layout.h for the feature/GAP contract; inline formatting (line boxes,
 * word wrap) lives in layout_inline.cpp; the shared seam is
 * layout_internal.h. Every allocation comes from the caller's web::Arena
 * (reused via web/css_arena.h's ArenaNew/ArenaArray).
 *
 * Block formatting: block-level boxes stack vertically; the box width is
 * the containing-block width minus the box's own horizontal margin /
 * border / padding (honoring width:px/% / auto); the height is the
 * content height (sum of in-flow children) unless `height` is set; the
 * padding-box background paints first, then the border, then content.
 * A block whose children are all inline runs an inline formatting
 * context; a block child breaks the inline flow, and each consecutive run
 * of inline-level siblings adjacent to block siblings is wrapped in an
 * anonymous block box (CSS box generation). An inline element that
 * contains a block-level descendant is itself split around that block
 * (block-in-inline): the inline content before/after each becomes an
 * anonymous block and the block is pulled out, all stacking vertically.
 * display:none skips the subtree. Adjacent in-flow block siblings collapse
 * their touching vertical margins (CSS2 §8.3.1) via a carried bottom margin
 * threaded between siblings (see CollapseMargins / LayoutBlock's
 * `carryMargin`). A block's top margin also collapses with its first
 * in-flow block child's (and bottom with its last child's) when no
 * border/padding separates them — the parent's border box is re-seated so
 * the collapsed margin lands outside it (see `deferTop` /
 * `topCollapsedThrough` and the bottom-margin reporting near the return);
 * an empty borderless/paddingless zero-height block collapses its own top
 * and bottom margins through itself (`selfCollapses`). GAP: deeper-than-
 * one-level parent-child collapse-through hoisting — see layout.h (which
 * also lists what IS implemented: floats, positioning, flex, grid, tables,
 * block-in-inline split decoration re-draw).
 */

#include "web/layout.h"

#include "util/string.h"
#include "web/css_arena.h"
#include "web/layout_internal.h"
#include "web/stack_guard.h"

namespace duetos::web
{

using layout_detail::CollapseMargins;
using layout_detail::EdgePx;
using layout_detail::IsWhitespaceByte;
using layout_detail::kDefaultImgH;
using layout_detail::kDefaultImgW;
using layout_detail::LayoutCtx;
using layout_detail::LayoutInline;
using layout_detail::LayoutInlineSiblings;
using layout_detail::ResolveLength;
using layout_detail::StyleOf;

namespace layout_detail
{

// Is child `c` a block-level box that breaks its parent's inline flow?
// Block / inline-block (non-img) / flex / inline-flex / grid / inline-grid /
// table displays, floated boxes, and out-of-flow positioned boxes count as
// block-level for box generation; text nodes, normal-flow inline elements, and
// normal-flow inline/inline-block `<img>` replaced elements participate in the
// inline formatting context. display:none and unstyled elements contribute no box.
bool IsBlockLevelChild(const LayoutCtx& ctx, const Node* c)
{
    if (c->kind != NodeKind::Element)
    {
        return false;
    }
    const ComputedStyle* cs = StyleOf(ctx, c);
    if (cs == nullptr || cs->display == Display::None)
    {
        return false;
    }
    if (cs->position == Position::Absolute || cs->position == Position::Fixed || cs->floatKind != FloatKind::None)
    {
        return true;
    }
    if (c->tag != nullptr && duetos::core::StrEqual(c->tag, "img"))
    {
        return cs->display == Display::Block || IsFlexDisplay(cs->display) || IsGridDisplay(cs->display) ||
               IsTableDisplay(cs->display);
    }
    return cs->display == Display::Block || cs->display == Display::InlineBlock || IsFlexDisplay(cs->display) ||
           IsGridDisplay(cs->display) || IsTableDisplay(cs->display);
}

namespace
{

// Does inline-level element `root`'s subtree TRANSITIVELY contain a
// block-level box? Per CSS box generation, a block box nested inside an
// inline box forces the inline box to be split around the block (the
// "block-in-inline" case). Uses an O(1)-stack iterative DOM walk via
// `firstChild`/`nextSibling`/`parent` links so deep inline chains (>512
// nested <span>s created via JS appendChild) are classified accurately
// without touching the native C++ stack. Skips display:none subtrees.
bool ContainsBlockDescendant(const LayoutCtx& ctx, const Node* root)
{
    if (root == nullptr)
    {
        return false;
    }
    constexpr u32 kMaxWalkSteps = 16384u;
    u32 steps = 0;
    const Node* cur = root->firstChild;
    while (cur != nullptr && cur != root && steps < kMaxWalkSteps)
    {
        ++steps;
        bool descend = false;
        if (cur->kind == NodeKind::Element)
        {
            const ComputedStyle* cs = StyleOf(ctx, cur);
            if (cs != nullptr && cs->display != Display::None)
            {
                if (IsBlockLevelChild(ctx, cur))
                {
                    return true;
                }
                descend = (cur->firstChild != nullptr);
            }
        }
        if (descend)
        {
            cur = cur->firstChild;
            continue;
        }
        while (cur != nullptr && cur != root)
        {
            if (cur->nextSibling != nullptr)
            {
                cur = cur->nextSibling;
                break;
            }
            cur = cur->parent;
        }
    }
    return false;
}

// Is direct child `c` a child that breaks its parent's inline flow? This
// is true for a block-level box (IsBlockLevelChild) AND for an
// inline-level element that transitively contains a block descendant
// (the block-in-inline split case — that inline element must be pulled
// apart into stacked block-level pieces). Text/inline content without a
// block descendant does not break the flow.
bool BreaksInlineFlow(const LayoutCtx& ctx, const Node* c)
{
    if (IsBlockLevelChild(ctx, c))
    {
        return true;
    }
    if (c->kind != NodeKind::Element)
    {
        return false;
    }
    const ComputedStyle* cs = StyleOf(ctx, c);
    if (cs == nullptr || cs->display == Display::None)
    {
        return false;
    }
    return ContainsBlockDescendant(ctx, c);
}

// Does the half-open sibling range [first, stopBefore) hold any inline-
// level content worth wrapping in an anonymous block? An all-whitespace
// text run between two block siblings generates no anonymous box (per CSS
// box generation, white space adjacent to block-level boxes that would
// otherwise be collapsed away produces no box). Empty/whitespace-only runs
// are skipped so we don't stack zero-height anonymous boxes.
bool HasRenderableInline(const LayoutCtx& ctx, const Node* first, const Node* stopBefore)
{
    for (const Node* c = first; c != nullptr && c != stopBefore; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Text)
        {
            if (c->text == nullptr)
            {
                continue;
            }
            for (const char* p = c->text; *p != '\0'; ++p)
            {
                if (!IsWhitespaceByte(*p))
                {
                    return true;
                }
            }
            continue;
        }
        if (c->kind == NodeKind::Element)
        {
            const ComputedStyle* cs = StyleOf(ctx, c);
            if (cs != nullptr && cs->display != Display::None)
            {
                return true; // an inline element generates a box
            }
        }
    }
    return false;
}

// The collapsible top margin (device px, resolved against `cbWidth`) of
// the FIRST in-flow content `node` would place, for parent-child top
// collapsing. Mirrors LayoutBlock's own placement decision: a block-level
// child contributes its resolved top margin; inline-level content (text /
// inline element with no block descendant) contributes none (an anonymous
// block box carries no collapsible margin). Returns 0 when `node` has no
// in-flow content. Used to peek how far the parent's collapsed-through top
// margin sinks before the parent's border box is positioned.
i32 FirstChildTopMargin(const LayoutCtx& ctx, const Node* node, i32 cbWidth)
{
    for (const Node* c = node->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (BreaksInlineFlow(ctx, c))
        {
            if (IsBlockLevelChild(ctx, c))
            {
                const ComputedStyle* cs = StyleOf(ctx, c);
                if (cs == nullptr || cs->display == Display::None || cs->position == Position::Absolute ||
                    cs->position == Position::Fixed || cs->floatKind != FloatKind::None)
                {
                    continue; // out-of-flow or generates no box; not the first in-flow child
                }
                return EdgePx(cs->margin.top, cbWidth);
            }
            // An inline element split around a block (block-in-inline): its
            // leading fragment is an anonymous block — no collapsible margin.
            return 0;
        }
        if (c->kind == NodeKind::Text)
        {
            // Renderable loose text starts an anonymous block (no margin);
            // pure whitespace between blocks generates no box, so skip it.
            if (c->text != nullptr)
            {
                for (const char* p = c->text; *p != '\0'; ++p)
                {
                    if (!IsWhitespaceByte(*p))
                    {
                        return 0;
                    }
                }
            }
            continue;
        }
        if (c->kind == NodeKind::Element)
        {
            const ComputedStyle* cs = StyleOf(ctx, c);
            if (cs == nullptr || cs->display == Display::None)
            {
                continue;
            }
            return 0; // an in-flow inline element -> anonymous block, no margin
        }
    }
    return 0;
}

// Emit a block-level <img> ImageBox sized by CSS width/height, HTML
// width/height attributes, or aspect-ratio/placeholder fallback. Returns the
// box height consumed. `linkHref` (when non-null) tags the box so an
// <a href><img></a> is hit-testable as a link.
i32 LayoutImage(LayoutCtx& ctx, const Node* node, const ComputedStyle& s, i32 x, i32 cbWidth, i32 cbHeight, i32 y,
                const char* linkHref)
{
    i32 w = 0;
    i32 h = 0;
    ResolveImageDimensions(node, s, cbWidth, cbHeight, w, h);
    DisplayItem it;
    it.cmd = DisplayCmd::ImageBox;
    it.rect.x = x;
    it.rect.y = y;
    it.rect.w = w;
    it.rect.h = h;
    const char* src = node->GetAttr("src");
    if (src != nullptr)
    {
        it.src = src;
        it.srcLen = static_cast<u32>(duetos::core::StrLen(src));
    }
    if (linkHref != nullptr)
    {
        it.href = linkHref;
        it.hrefLen = static_cast<u32>(duetos::core::StrLen(linkHref));
    }
    it.node = node; // hit-test back-ref: the <img> element this box came from
    PushItem(ctx, it);
    return it.rect.h;
}

// Compute the (dx, dy) visual offset for `position: relative` or `position: sticky`.
// For a vertically sticky box `dyOut` is its offset at scrollY = 0 and
// `stickyOut` carries the scroll-dependent rest (see ScrollAnchor); every
// other case leaves `stickyOut` as ScrollPin::Document.
void ComputeRelativeOrStickyOffset(const LayoutCtx& ctx, const ComputedStyle& s, i32 borderX, i32 borderY,
                                   i32 borderBoxW, i32 borderBoxH, i32 cbX, i32 cbY, i32 cbWidth, i32 cbHeight,
                                   i32& dxOut, i32& dyOut, ScrollAnchor& stickyOut)
{
    dxOut = 0;
    dyOut = 0;
    stickyOut = ScrollAnchor{};
    if (s.position == Position::Relative)
    {
        if (!s.left.IsAuto())
        {
            dxOut = ResolveLength(s.left, cbWidth, 0);
        }
        else if (!s.right.IsAuto())
        {
            dxOut = ClampLayoutPx(-static_cast<i64>(ResolveLength(s.right, cbWidth, 0)));
        }
        if (!s.top.IsAuto())
        {
            dyOut = ResolveLength(s.top, (cbHeight >= 0 ? cbHeight : 0), 0);
        }
        else if (!s.bottom.IsAuto())
        {
            dyOut = ClampLayoutPx(-static_cast<i64>(ResolveLength(s.bottom, (cbHeight >= 0 ? cbHeight : 0), 0)));
        }
    }
    else if (s.position == Position::Sticky)
    {
        i32 targetX = borderX;
        const i32 vpW = ctx.viewportW;
        const i32 vpH = ctx.viewportH;
        const i32 cbRight = SatAdd(cbX, cbWidth);

        // Vertical stickiness depends on the live scroll offset S, so it is
        // expressed as dy(S) = clamp(S + bias, lo, hi) relative to the static
        // border-box top B. top: the box's viewport top S + inset never goes
        // above B, nor its bottom past the containing block's bottom (hi).
        // bottom: its viewport bottom S + vpH - inset never goes below B + H,
        // nor its top above the containing block's top (lo).
        bool stickyY = false;
        i64 bias = 0;
        i64 lo = 0;
        i64 hi = 0;
        if (!s.top.IsAuto())
        {
            bias = static_cast<i64>(ResolveLength(s.top, vpH, 0)) - borderY;
            lo = 0;
            hi = kMaxLayoutPx;
            if (cbHeight >= 0)
            {
                const i64 room = static_cast<i64>(cbY) + cbHeight - borderBoxH - borderY;
                hi = (room > 0) ? room : 0;
            }
            stickyY = true;
        }
        else if (!s.bottom.IsAuto())
        {
            bias = static_cast<i64>(vpH) - ResolveLength(s.bottom, vpH, 0) - borderBoxH - borderY;
            lo = -static_cast<i64>(kMaxLayoutPx);
            hi = 0;
            if (cbHeight >= 0)
            {
                const i64 room = static_cast<i64>(cbY) - borderY;
                lo = (room < 0) ? room : 0;
            }
            stickyY = true;
        }
        if (stickyY)
        {
            const i64 d0 = (bias < lo) ? lo : ((bias > hi) ? hi : bias);
            dyOut = ClampLayoutPx(d0);
            stickyOut.pin = ScrollPin::Sticky;
            stickyOut.bias = ClampLayoutPx(bias - d0);
            stickyOut.minDy = ClampLayoutPx(lo - d0);
            stickyOut.maxDy = ClampLayoutPx(hi - d0);
        }

        if (!s.left.IsAuto())
        {
            const i32 minX = ResolveLength(s.left, vpW, 0);
            if (targetX < minX)
            {
                targetX = minX;
            }
            const i32 maxX = SatSub(cbRight, borderBoxW);
            if (targetX > maxX)
            {
                targetX = (maxX >= borderX) ? maxX : borderX;
            }
        }
        else if (!s.right.IsAuto())
        {
            const i32 maxX = SatSub(SatSub(vpW, ResolveLength(s.right, vpW, 0)), borderBoxW);
            if (targetX > maxX)
            {
                targetX = maxX;
            }
            if (targetX < cbX)
            {
                targetX = (cbX <= borderX) ? cbX : borderX;
            }
        }

        dxOut = SatSub(targetX, borderX);
    }
}

// Apply `position: relative` / `sticky` to the items [startIdx, count) just
// emitted for a box: shift them by the scrollY = 0 offset and, for a vertically
// sticky box, pin them so paint / hit-test add the scroll-dependent rest.
void ApplyRelativeOrSticky(LayoutCtx& ctx, const ComputedStyle& s, i32 borderX, i32 borderY, i32 borderBoxW,
                           i32 borderBoxH, i32 cbX, i32 cbY, i32 cbWidth, i32 cbHeight, u32 startIdx)
{
    i32 dx = 0;
    i32 dy = 0;
    ScrollAnchor sticky{};
    ComputeRelativeOrStickyOffset(ctx, s, borderX, borderY, borderBoxW, borderBoxH, cbX, cbY, cbWidth, cbHeight, dx, dy,
                                  sticky);
    ShiftItemRange(ctx, startIdx, ctx.out->count, dx, dy);
    if (sticky.pin == ScrollPin::Sticky)
    {
        PinItemRange(ctx, startIdx, ctx.out->count, sticky);
    }
}

// Lay out a floated element (`float: left` or `float: right`) within the
// containing block `[cbX, cbX + cbWidth)` starting at vertical position `curY`,
// registering its margin box in `ctx.floats`.
void LayoutFloatedBox(LayoutCtx& ctx, const Node* node, const ComputedStyle& s, i32 cbX, i32 cbWidth, i32 curY,
                      const char* linkHref)
{
    if (ctx.depth >= kWebMaxWalkDepth || WebStackExhausted())
    {
        // Out of flow: render the text in place; the float is not registered.
        FlattenAtGuard(ctx, node, cbX, cbWidth, curY);
        return;
    }

    const i32 mTop = EdgePx(s.margin.top, cbWidth);
    const i32 mRight = EdgePx(s.margin.right, cbWidth);
    const i32 mBot = EdgePx(s.margin.bottom, cbWidth);
    const i32 mLeft = EdgePx(s.margin.left, cbWidth);
    const i32 pTop = PaddingPx(s.padding.top, cbWidth);
    const i32 pRight = PaddingPx(s.padding.right, cbWidth);
    const i32 pBot = PaddingPx(s.padding.bottom, cbWidth);
    const i32 pLeft = PaddingPx(s.padding.left, cbWidth);
    const ResolvedBorders rb = ResolveBorders(s);
    const i32 hPadBorder = SatAdd(SatAdd(pLeft, pRight), rb.Horizontal());
    const i32 vPadBorder = SatAdd(SatAdd(pTop, pBot), rb.Vertical());
    const i32 hChrome = SatAdd(SatAdd(mLeft, mRight), hPadBorder);

    const i32 minW =
        s.minWidth.IsAuto() ? 0 : ToContentBox(s, ClampNonNegPx(ResolveLength(s.minWidth, cbWidth, 0)), hPadBorder);
    const i32 maxW = s.maxWidth.IsAuto()
                         ? kMaxLayoutPx
                         : ToContentBox(s, ClampNonNegPx(ResolveLength(s.maxWidth, cbWidth, kMaxLayoutPx)), hPadBorder);

    i32 contentW = 0;
    if (!s.width.IsAuto())
    {
        contentW =
            ClampMinMaxPx(ToContentBox(s, ClampNonNegPx(ResolveLength(s.width, cbWidth, 0)), hPadBorder), minW, maxW);
    }
    else
    {
        const i32 availInner = ClampNonNegPx(SatSub(cbWidth, hChrome));
        const i32 intrinsic = MeasureNodeIntrinsicWidth(ctx, node, s, availInner);
        contentW = ClampMinMaxPx(ClampMinMaxPx(intrinsic, 0, availInner), minW, maxW);
    }

    const i32 minH =
        (s.minHeight.kind == LengthKind::Px) ? ToContentBox(s, ClampNonNegPx(s.minHeight.value), vPadBorder) : 0;
    const i32 maxH = (s.maxHeight.kind == LengthKind::Px)
                         ? ToContentBox(s, ClampNonNegPx(s.maxHeight.value), vPadBorder)
                         : kMaxLayoutPx;
    const i32 forcedH = (s.height.kind == LengthKind::Px)
                            ? ClampMinMaxPx(ToContentBox(s, ClampNonNegPx(s.height.value), vPadBorder), minH, maxH)
                            : -1;

    const i32 marginBoxW = SatAdd(contentW, hChrome);

    // Honor `clear` on the float itself before finding a horizontal slot.
    i32 floatY = ClearFloatsY(ctx, s.clearKind, curY);
    i32 marginX = cbX;
    for (u32 guard = 0; guard <= ctx.floatCount; ++guard)
    {
        i32 bandL = cbX;
        i32 bandR = SatAdd(cbX, cbWidth);
        GetFloatBand(ctx, cbX, cbWidth, floatY, 1, bandL, bandR);
        const i32 availBand = SatSub(bandR, bandL);
        if (availBand >= marginBoxW || (bandL == cbX && bandR == SatAdd(cbX, cbWidth)))
        {
            marginX = (s.floatKind == FloatKind::Right) ? SatSub(bandR, marginBoxW) : bandL;
            break;
        }
        const i32 nextY = NextFloatBottom(ctx, floatY);
        if (nextY <= floatY)
        {
            marginX = (s.floatKind == FloatKind::Right) ? SatSub(bandR, marginBoxW) : bandL;
            break;
        }
        floatY = nextY;
    }

    const i32 borderX = SatAdd(marginX, mLeft);
    const i32 borderY = SatAdd(floatY, mTop);

    ++ctx.depth;
    const BoxEmitResult box = LayoutBoxFixed(ctx, node, borderX, borderY, contentW, forcedH, cbWidth, -1, linkHref);
    --ctx.depth;

    const i32 finalH = ClampMinMaxPx(box.contentH, minH, maxH);
    const i32 marginBoxH = SatAdd(SatAdd(finalH, vPadBorder), SatAdd(mTop, mBot));

    if (ctx.floats != nullptr && ctx.floatCount < ctx.floatCap)
    {
        ctx.floats[ctx.floatCount++] =
            FloatBox{marginX, floatY, SatAdd(marginX, marginBoxW), SatAdd(floatY, marginBoxH), s.floatKind};
    }
}

// Parse a positive HTML `colspan` attribute clamped to [1, kMaxGridTracks].
u32 ParseColspanAttr(const Node* cell)
{
    if (cell == nullptr)
    {
        return 1;
    }
    const char* attr = cell->GetAttr("colspan");
    if (attr == nullptr)
    {
        return 1;
    }
    while (*attr != '\0' && IsWhitespaceByte(*attr))
    {
        ++attr;
    }
    u32 val = 0;
    bool any = false;
    while (*attr >= '0' && *attr <= '9')
    {
        any = true;
        val = val * 10u + static_cast<u32>(*attr - '0');
        if (val > kMaxGridTracks)
        {
            val = kMaxGridTracks;
        }
        ++attr;
    }
    if (!any || val == 0)
    {
        return 1;
    }
    return val;
}

// Parse an HTML `rowspan` attribute clamped to [1, maxRows]. Per HTML5 §4.9.11,
// `rowspan="0"` spans all remaining rows in the table (`maxRows`).
u32 ParseRowspanAttr(const Node* cell, u32 maxRows)
{
    if (cell == nullptr || maxRows <= 1u)
    {
        return 1u;
    }
    const char* attr = cell->GetAttr("rowspan");
    if (attr == nullptr)
    {
        return 1u;
    }
    while (*attr != '\0' && IsWhitespaceByte(*attr))
    {
        ++attr;
    }
    u32 val = 0;
    bool any = false;
    while (*attr >= '0' && *attr <= '9')
    {
        any = true;
        val = val * 10u + static_cast<u32>(*attr - '0');
        if (val > maxRows)
        {
            val = maxRows;
        }
        ++attr;
    }
    if (!any)
    {
        return 1u;
    }
    if (val == 0u)
    {
        return maxRows;
    }
    return (val > maxRows) ? maxRows : val;
}

bool NodeHasTag(const Node* n, const char* tag)
{
    return n != nullptr && n->kind == NodeKind::Element && n->tag != nullptr && duetos::core::StrEqual(n->tag, tag);
}

enum class TableSectionRole : u8
{
    None,
    Header,
    Body,
    Footer,
    Row,
};

// Mutually-exclusive classification of a direct table child (or section child
// row). CSS `display` wins over the HTML tag so e.g. `<tfoot style="display:
// table-header-group">` is collected exactly once in the header pass rather
// than also matching `tfoot` in the footer pass.
TableSectionRole ClassifyTableChild(const LayoutCtx& ctx, const Node* n)
{
    if (n == nullptr || n->kind != NodeKind::Element)
    {
        return TableSectionRole::None;
    }
    const ComputedStyle* cs = StyleOf(ctx, n);
    if (cs != nullptr)
    {
        switch (cs->display)
        {
        case Display::None:
            return TableSectionRole::None;
        case Display::TableHeaderGroup:
            return TableSectionRole::Header;
        case Display::TableRowGroup:
            return TableSectionRole::Body;
        case Display::TableFooterGroup:
            return TableSectionRole::Footer;
        case Display::TableRow:
            return TableSectionRole::Row;
        default:
            break;
        }
    }
    if (NodeHasTag(n, "thead"))
    {
        return TableSectionRole::Header;
    }
    if (NodeHasTag(n, "tbody"))
    {
        return TableSectionRole::Body;
    }
    if (NodeHasTag(n, "tfoot"))
    {
        return TableSectionRole::Footer;
    }
    if (NodeHasTag(n, "tr"))
    {
        return TableSectionRole::Row;
    }
    return TableSectionRole::None;
}

bool IsTableCellNode(const LayoutCtx& ctx, const Node* n)
{
    const ComputedStyle* cs = StyleOf(ctx, n);
    if (cs != nullptr && cs->display == Display::TableCell)
    {
        return true;
    }
    return NodeHasTag(n, "td") || NodeHasTag(n, "th");
}

} // namespace

// Lay out all queued `position: absolute` (or `fixed` when `ownerToken == 0`)
// elements owned by `ownerToken` against containing block `cbRect`.
void DrainPositionedFor(LayoutCtx& ctx, u32 ownerToken, const Rect& cbRect)
{
    if (ctx.pendingPos == nullptr || ctx.pendingPosCount == 0 || ctx.depth >= kWebMaxWalkDepth || WebStackExhausted())
    {
        return;
    }

    // Drain matching entries in small fixed-size stack batches (16 entries =
    // ~512 B per recursion frame) until no matching entries remain — handling
    // >16 siblings as well as nested `position: fixed` elements appended to the
    // queue while draining the root viewport pass. Bounded by
    // `kMaxPendingPositioned` so a pathological chain cannot spin.
    constexpr u32 kBatchCap = 16u;
    u32 totalDrained = 0;
    while (totalDrained < kMaxPendingPositioned && ctx.pendingPosCount > 0 && ctx.depth < kWebMaxWalkDepth &&
           !WebStackExhausted())
    {
        PendingPositioned batch[kBatchCap]{};
        u32 batchCount = 0;
        u32 writeIdx = 0;
        for (u32 i = 0; i < ctx.pendingPosCount; ++i)
        {
            const PendingPositioned& e = ctx.pendingPos[i];
            const bool match =
                (ownerToken == 0) ? (e.ownerToken == 0 || e.isFixed) : (!e.isFixed && e.ownerToken == ownerToken);
            if (match && batchCount < kBatchCap)
            {
                batch[batchCount++] = e;
            }
            else
            {
                ctx.pendingPos[writeIdx++] = e;
            }
        }
        ctx.pendingPosCount = writeIdx;
        if (batchCount == 0)
        {
            break;
        }
        totalDrained += batchCount;

        for (u32 i = 0; i < batchCount; ++i)
        {
            const PendingPositioned& e = batch[i];
            const Node* node = e.node;
            if (node == nullptr)
            {
                continue;
            }
            const ComputedStyle* sp = StyleOf(ctx, node);
            if (sp == nullptr || sp->display == Display::None)
            {
                continue;
            }
            const ComputedStyle& s = *sp;

            const i32 cbW = ClampNonNegPx(cbRect.w);
            const i32 cbH = ClampNonNegPx(cbRect.h);
            const i32 mTop = EdgePx(s.margin.top, cbW);
            const i32 mRight = EdgePx(s.margin.right, cbW);
            const i32 mBot = EdgePx(s.margin.bottom, cbW);
            const i32 mLeft = EdgePx(s.margin.left, cbW);
            const i32 pTop = PaddingPx(s.padding.top, cbW);
            const i32 pRight = PaddingPx(s.padding.right, cbW);
            const i32 pBot = PaddingPx(s.padding.bottom, cbW);
            const i32 pLeft = PaddingPx(s.padding.left, cbW);
            const ResolvedBorders rb = ResolveBorders(s);
            const i32 hPadBorder = SatAdd(SatAdd(pLeft, pRight), rb.Horizontal());
            const i32 vPadBorder = SatAdd(SatAdd(pTop, pBot), rb.Vertical());

            const i32 minW =
                s.minWidth.IsAuto() ? 0 : ToContentBox(s, ClampNonNegPx(ResolveLength(s.minWidth, cbW, 0)), hPadBorder);
            const i32 maxW =
                s.maxWidth.IsAuto()
                    ? kMaxLayoutPx
                    : ToContentBox(s, ClampNonNegPx(ResolveLength(s.maxWidth, cbW, kMaxLayoutPx)), hPadBorder);
            const i32 minH =
                (s.minHeight.kind == LengthKind::Px)
                    ? ToContentBox(s, ClampNonNegPx(s.minHeight.value), vPadBorder)
                    : ((s.minHeight.kind == LengthKind::Percent)
                           ? ToContentBox(s, ClampNonNegPx(ResolvePercentPx(s.minHeight.value, cbH)), vPadBorder)
                           : 0);
            const i32 maxH =
                (s.maxHeight.kind == LengthKind::Px)
                    ? ToContentBox(s, ClampNonNegPx(s.maxHeight.value), vPadBorder)
                    : ((s.maxHeight.kind == LengthKind::Percent)
                           ? ToContentBox(s, ClampNonNegPx(ResolvePercentPx(s.maxHeight.value, cbH)), vPadBorder)
                           : kMaxLayoutPx);

            const bool hasL = !s.left.IsAuto();
            const bool hasR = !s.right.IsAuto();
            const bool hasT = !s.top.IsAuto();
            const bool hasB = !s.bottom.IsAuto();
            const i32 leftPx = hasL ? ResolveLength(s.left, cbW, 0) : 0;
            const i32 rightPx = hasR ? ResolveLength(s.right, cbW, 0) : 0;
            const i32 topPx = hasT ? ResolveLength(s.top, cbH, 0) : 0;
            const i32 botPx = hasB ? ResolveLength(s.bottom, cbH, 0) : 0;

            i32 contentW = 0;
            if (!s.width.IsAuto())
            {
                contentW = ClampMinMaxPx(ToContentBox(s, ClampNonNegPx(ResolveLength(s.width, cbW, 0)), hPadBorder),
                                         minW, maxW);
            }
            else if (hasL && hasR)
            {
                const i32 avail =
                    SatSub(SatSub(cbW, SatAdd(leftPx, rightPx)), SatAdd(SatAdd(mLeft, mRight), hPadBorder));
                contentW = ClampMinMaxPx(ClampNonNegPx(avail), minW, maxW);
            }
            else
            {
                const i32 avail = ClampNonNegPx(SatSub(cbW, SatAdd(SatAdd(mLeft, mRight), hPadBorder)));
                contentW =
                    ClampMinMaxPx(ClampMinMaxPx(MeasureNodeIntrinsicWidth(ctx, node, s, avail), 0, avail), minW, maxW);
            }

            i32 forcedH = -1;
            if (!s.height.IsAuto())
            {
                forcedH = ClampMinMaxPx(ToContentBox(s, ClampNonNegPx(ResolveLength(s.height, cbH, 0)), vPadBorder),
                                        minH, maxH);
            }
            else if (hasT && hasB)
            {
                const i32 avail = SatSub(SatSub(cbH, SatAdd(topPx, botPx)), SatAdd(SatAdd(mTop, mBot), vPadBorder));
                forcedH = ClampMinMaxPx(ClampNonNegPx(avail), minH, maxH);
            }

            const i32 borderBoxW = SatAdd(contentW, hPadBorder);
            i32 borderX = 0;
            if (hasL && hasR)
            {
                if (s.margin.left.IsAuto() && s.margin.right.IsAuto())
                {
                    const i32 span = SatSub(cbW, SatAdd(leftPx, rightPx));
                    const i32 rem = SatSub(span, borderBoxW);
                    const i32 off = (rem > 0) ? (rem / 2) : 0;
                    borderX = SatAdd(SatAdd(cbRect.x, leftPx), off);
                }
                else if (s.margin.left.IsAuto())
                {
                    borderX = SatSub(SatSub(SatAdd(cbRect.x, cbW), rightPx), SatAdd(mRight, borderBoxW));
                }
                else
                {
                    borderX = SatAdd(SatAdd(cbRect.x, leftPx), mLeft);
                }
            }
            else if (hasL)
            {
                borderX = SatAdd(SatAdd(cbRect.x, leftPx), mLeft);
            }
            else if (hasR)
            {
                borderX = SatSub(SatSub(SatAdd(cbRect.x, cbW), rightPx), SatAdd(mRight, borderBoxW));
            }
            else
            {
                borderX = SatAdd(e.staticX, mLeft);
            }

            // Provisional Y (adjusted after measuring content height if `bottom`
            // is set without `top`, or when vertical `margin: auto` distributes
            // free space between `top` and `bottom` per CSS2 §10.6.4).
            const bool resolveBottomAfter = (!hasT && hasB);
            const bool resolveAutoVertAfter = (hasT && hasB && (s.margin.top.IsAuto() || s.margin.bottom.IsAuto()));
            i32 borderY = 0;
            if (hasT)
            {
                borderY = SatAdd(SatAdd(cbRect.y, topPx), mTop);
            }
            else if (hasB)
            {
                borderY = cbRect.y; // shifted after layout once borderBoxH is known
            }
            else
            {
                borderY = SatAdd(e.staticY, mTop);
            }

            const u32 startItem = ctx.out->count;
            ++ctx.depth;
            const BoxEmitResult box =
                LayoutBoxFixed(ctx, node, borderX, borderY, contentW, forcedH, cbW, cbH, e.linkHref);
            --ctx.depth;

            const i32 finalH = ClampMinMaxPx(box.contentH, minH, maxH);
            const i32 borderBoxH = SatAdd(finalH, vPadBorder);
            if (finalH != box.contentH)
            {
                const i32 padH = SatAdd(finalH, SatAdd(pTop, pBot));
                if (box.bgSlot != kNoDisplaySlot && box.bgSlot < ctx.out->count)
                {
                    ctx.out->items[box.bgSlot].rect.h = padH;
                }
                if (box.borderSlot != kNoDisplaySlot && box.borderSlot < ctx.out->count)
                {
                    ctx.out->items[box.borderSlot].rect.h = borderBoxH;
                }
            }
            if (resolveBottomAfter)
            {
                const i32 targetY = SatSub(SatSub(SatAdd(cbRect.y, cbH), botPx), SatAdd(mBot, borderBoxH));
                const i32 dy = SatSub(targetY, borderY);
                if (dy != 0)
                {
                    ShiftItemRange(ctx, startItem, ctx.out->count, 0, dy);
                }
            }
            else if (resolveAutoVertAfter)
            {
                i32 targetY = borderY;
                if (s.margin.top.IsAuto() && s.margin.bottom.IsAuto())
                {
                    const i32 span = SatSub(cbH, SatAdd(topPx, botPx));
                    const i32 rem = SatSub(span, borderBoxH);
                    const i32 off = (rem > 0) ? (rem / 2) : 0;
                    targetY = SatAdd(SatAdd(cbRect.y, topPx), off);
                }
                else if (s.margin.top.IsAuto())
                {
                    targetY = SatSub(SatSub(SatAdd(cbRect.y, cbH), botPx), SatAdd(mBot, borderBoxH));
                }
                const i32 dy = SatSub(targetY, borderY);
                if (dy != 0)
                {
                    ShiftItemRange(ctx, startItem, ctx.out->count, 0, dy);
                }
            }

            // A `position: fixed` subtree is placed against the viewport and
            // must stay there as the page scrolls: pin every item it emitted.
            if (e.isFixed)
            {
                ScrollAnchor fixedAnchor{};
                fixedAnchor.pin = ScrollPin::Fixed;
                PinItemRange(ctx, startItem, ctx.out->count, fixedAnchor);
            }
        }
    }
}

// Does `node` contain any direct child that breaks its inline flow?
// Decides between an inline and a block formatting context for its
// children. A block-level child OR an inline child carrying a block
// descendant (block-in-inline) both force the block path.
bool HasBlockChild(const LayoutCtx& ctx, const Node* node)
{
    for (const Node* c = node->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (BreaksInlineFlow(ctx, c))
        {
            return true;
        }
    }
    return false;
}

// Forward declaration: split an inline element that contains a block
// descendant into stacked block-level pieces. Mutually recursive with
// LayoutBlock (the contained block is laid out via LayoutBlock, which may
// in turn re-enter the mixed-children walk). Defined below LayoutBlock.
i32 LayoutBlockInInline(LayoutCtx& ctx, const Node* inlineEl, const ComputedStyle& cbStyle, i32 cbX, i32 cbWidth,
                        i32 originY, const char* linkHref, i32* carryMargin);

// Lay one block-level `node` out. The containing block content runs from
// [cbX, cbX+cbWidth). `originY` is the y just past the preceding sibling's
// bottom BORDER edge; the gap between that edge and this box's top border
// edge is the COLLAPSED margin (CollapseMargins of `*carryMargin` and this
// box's top margin), not their sum. Returns the y of this box's bottom
// border edge; reports this box's own bottom margin back through
// `*carryMargin` for the next sibling to collapse against.
i32 LayoutBlockWithCb(LayoutCtx& ctx, const Node* node, i32 cbX, i32 cbY, i32 cbWidth, i32 cbHeight, i32 originY,
                      const char* linkHref, i32* carryMargin);

// Iterative plain-text rendering of a subtree nested past the depth / native-stack
// guard. Walks pre-order over firstChild / nextSibling / parent (O(1) native
// stack), skips script / style / template / head subtrees and any element whose
// style is known to be display:none, and emits each Text node as stacked
// TextRun lines wrapped to `cbWidth` using the nearest styled ancestor's color
// and font size. Every run's `node` is the text's parent element, so hit
// testing and geometry still map the pixels back to a DOM element. Returns the
// y below the last emitted line.
i32 LayoutFlattenedText(LayoutCtx& ctx, const Node* root, i32 cbX, i32 cbWidth, i32 y)
{
    ++ctx.out->flattenedSubtrees;
    const ComputedStyle* inherit = nullptr;
    for (const Node* a = root; a != nullptr && inherit == nullptr; a = a->parent)
    {
        inherit = StyleOf(ctx, a);
    }
    Color color{0, 0, 0, 255};
    i32 fontPx = ctx.metrics.baseFontPx > 0 ? ctx.metrics.baseFontPx : 16;
    if (inherit != nullptr)
    {
        color = inherit->color;
        if (inherit->fontSize > 0)
        {
            fontPx = inherit->fontSize;
        }
    }
    i32 cellW = ctx.metrics.AdvanceFor(1, fontPx);
    if (cellW < 1)
    {
        cellW = 1;
    }
    i32 lineH = ctx.metrics.baseFontPx > 0
                    ? static_cast<i32>((static_cast<i64>(ctx.metrics.glyphH) * fontPx) / ctx.metrics.baseFontPx)
                    : ctx.metrics.glyphH;
    if (lineH < 1)
    {
        lineH = 1;
    }
    i32 perLine = cbWidth / cellW;
    if (perLine < 1)
    {
        perLine = 1;
    }

    const Node* cur = root->firstChild;
    u32 steps = 0;
    while (cur != nullptr && steps++ < 2u * Arena::kMaxNodes)
    {
        bool descend = false;
        if (cur->kind == NodeKind::Element)
        {
            const char* tag = cur->tag != nullptr ? cur->tag : "";
            const bool skipTag = duetos::core::StrEqual(tag, "script") || duetos::core::StrEqual(tag, "style") ||
                                 duetos::core::StrEqual(tag, "template") || duetos::core::StrEqual(tag, "head") ||
                                 duetos::core::StrEqual(tag, "noscript");
            const ComputedStyle* cs = StyleOf(ctx, cur);
            const bool hidden = cs != nullptr && cs->display == Display::None;
            descend = !skipTag && !hidden;
        }
        else if (cur->kind == NodeKind::Text && cur->text != nullptr && cur->parent != nullptr)
        {
            const char* t = cur->text;
            u32 i = 0;
            while (t[i] != '\0')
            {
                while (t[i] == ' ' || t[i] == '\t' || t[i] == '\n' || t[i] == '\r')
                {
                    ++i;
                }
                if (t[i] == '\0')
                {
                    break;
                }
                u32 end = i;
                u32 lastSpace = 0;
                while (t[end] != '\0' && t[end] != '\n' && t[end] != '\r' && end - i < static_cast<u32>(perLine))
                {
                    if (t[end] == ' ' || t[end] == '\t')
                    {
                        lastSpace = end;
                    }
                    ++end;
                }
                if (t[end] != '\0' && t[end] != '\n' && t[end] != '\r' && lastSpace > i)
                {
                    end = lastSpace; // break at the last space that fits
                }
                u32 trimmed = end;
                while (trimmed > i && (t[trimmed - 1] == ' ' || t[trimmed - 1] == '\t'))
                {
                    --trimmed;
                }
                DisplayItem it{};
                it.cmd = DisplayCmd::TextRun;
                it.rect = Rect{cbX, y, ctx.metrics.AdvanceFor(trimmed - i, fontPx), lineH};
                it.color = color;
                it.text = t + i;
                it.textLen = trimmed - i;
                it.fontPx = fontPx;
                it.node = cur->parent;
                if (!PushItem(ctx, it))
                {
                    return y; // display list full
                }
                y = SatAdd(y, lineH);
                i = end;
            }
        }
        if (descend && cur->firstChild != nullptr)
        {
            cur = cur->firstChild;
            continue;
        }
        while (cur != nullptr && cur != root && cur->nextSibling == nullptr)
        {
            cur = cur->parent;
        }
        if (cur == nullptr || cur == root)
        {
            break;
        }
        cur = cur->nextSibling;
    }
    return y;
}

i32 FlattenAtGuard(LayoutCtx& ctx, const Node* node, i32 cbX, i32 cbWidth, i32 y)
{
    if (ctx.out == nullptr || node == nullptr)
    {
        return y;
    }
    // Past the guard the nested shrink-to-fit widths are degenerate (the flex /
    // table measure guards bail at the same depth and report 0), so never wrap
    // narrower than the viewport. GAP: a genuinely narrower box may overflow.
    return LayoutFlattenedText(ctx, node, cbX, cbWidth < ctx.viewportW ? ctx.viewportW : cbWidth, y);
}

BoxEmitResult FlattenBoxAtGuard(LayoutCtx& ctx, const Node* node, i32 borderX, i32 borderY, i32 forcedContentW,
                                i32 cbWidth)
{
    BoxEmitResult res{};
    const i32 w = forcedContentW > cbWidth ? forcedContentW : cbWidth;
    const i32 y = FlattenAtGuard(ctx, node, borderX, w, borderY);
    res.contentW = w > 0 ? w : 0;
    const i64 h = static_cast<i64>(y) - static_cast<i64>(borderY);
    res.contentH = h > 0 ? (h > 0x7fffffff ? 0x7fffffff : static_cast<i32>(h)) : 0;
    return res;
}

i32 LayoutBlock(LayoutCtx& ctx, const Node* node, i32 cbX, i32 cbWidth, i32 originY, const char* linkHref,
                i32* carryMargin)
{
    return LayoutBlockWithCb(ctx, node, cbX, 0, cbWidth, -1, originY, linkHref, carryMargin);
}

i32 LayoutBlockWithCb(LayoutCtx& ctx, const Node* node, i32 cbX, i32 cbY, i32 cbWidth, i32 cbHeight, i32 originY,
                      const char* linkHref, i32* carryMargin)
{
    // Native-stack guard for the LayoutBlock <-> LayoutBlockInInline mutual
    // recursion, which descends once per DOM level with a large frame. Tree
    // depth is bounded only by Arena::kMaxNodes (4096) — reachable via JS
    // appendChild — so without this a page can walk into the kstack guard
    // page. GAP: past the guard a subtree renders as plain stacked text (no
    // boxes, no inline formatting); DisplayList::flattenedSubtrees counts it.
    if (ctx.depth >= kWebMaxWalkDepth || WebStackExhausted())
    {
        if (ctx.out == nullptr)
        {
            return originY;
        }
        const i32 y = FlattenAtGuard(ctx, node, cbX, cbWidth, SatAdd(originY, *carryMargin));
        *carryMargin = 0;
        return y;
    }
    const ComputedStyle* sp = StyleOf(ctx, node);
    if (sp == nullptr)
    {
        return originY; // unstyled element — nothing to place; carry passes through
    }
    const ComputedStyle& s = *sp;
    if (s.display == Display::None)
    {
        return originY; // skip subtree entirely; carry passes through
    }

    // An <a href> at block level becomes the active link for this box and
    // everything it contains; non-anchor blocks keep the inherited link so
    // a block wrapped by an ancestor anchor stays a link surface.
    const char* selfHref = AnchorHref(node);
    if (selfHref == nullptr)
    {
        selfHref = linkHref;
    }

    // Out-of-flow positioned boxes (`position: absolute` / `fixed`): queue for
    // layout against their containing block without advancing normal flow or
    // disturbing `*carryMargin`.
    if (s.position == Position::Absolute || s.position == Position::Fixed)
    {
        QueuePositioned(ctx, node, selfHref, cbX, SatAdd(originY, *carryMargin), s.position == Position::Fixed);
        return originY;
    }

    // Floated boxes (`float: left | right`): removed from normal block flow and
    // registered in the current BFC's float table.
    if (s.floatKind != FloatKind::None)
    {
        LayoutFloatedBox(ctx, node, s, cbX, cbWidth, SatAdd(originY, *carryMargin), selfHref);
        return originY;
    }

    // Clearance (`clear: left | right | both`): advance below matching floats.
    if (s.clearKind != ClearKind::None)
    {
        const i32 clearedY = ClearFloatsY(ctx, s.clearKind, originY);
        if (clearedY > originY)
        {
            originY = clearedY;
            *carryMargin = 0;
        }
    }

    // Helper for `position: relative` / `sticky` post-offset on container
    // dispatches (flex, grid, table).
    auto applyContainerRelSticky = [&](u32 startIdx, i32 boxStartY, i32 boxEndY)
    {
        if (s.position == Position::Relative || s.position == Position::Sticky)
        {
            const i32 boxH = ClampNonNegPx(SatSub(boxEndY, boxStartY));
            ApplyRelativeOrSticky(ctx, s, cbX, boxStartY, cbWidth, boxH, cbX, cbY, cbWidth, cbHeight, startIdx);
        }
    };

    if (IsFlexDisplay(s.display))
    {
        const u32 startIdx = ctx.out->count;
        const i32 mTop = EdgePx(s.margin.top, cbWidth);
        const i32 boxStartY = SatAdd(originY, CollapseMargins(*carryMargin, mTop));
        const i32 endY = LayoutFlexContainer(ctx, node, cbX, cbWidth, originY, selfHref, carryMargin);
        applyContainerRelSticky(startIdx, boxStartY, endY);
        return endY;
    }
    if (IsGridDisplay(s.display))
    {
        const u32 startIdx = ctx.out->count;
        const i32 mTop = EdgePx(s.margin.top, cbWidth);
        const i32 boxStartY = SatAdd(originY, CollapseMargins(*carryMargin, mTop));
        const i32 endY = LayoutGridContainer(ctx, node, cbX, cbWidth, originY, selfHref, carryMargin);
        applyContainerRelSticky(startIdx, boxStartY, endY);
        return endY;
    }
    if (IsTableDisplay(s.display))
    {
        const u32 startIdx = ctx.out->count;
        const i32 mTop = EdgePx(s.margin.top, cbWidth);
        const i32 boxStartY = SatAdd(originY, CollapseMargins(*carryMargin, mTop));
        const i32 endY = LayoutTableContainer(ctx, node, cbX, cbWidth, originY, selfHref, carryMargin);
        applyContainerRelSticky(startIdx, boxStartY, endY);
        return endY;
    }

    // <img> as a block-level box.
    if (node->tag != nullptr && duetos::core::StrEqual(node->tag, "img"))
    {
        const i32 mTop = EdgePx(s.margin.top, cbWidth);
        const i32 mBot = EdgePx(s.margin.bottom, cbWidth);
        i32 imgW = 0;
        i32 imgH = 0;
        ResolveImageDimensions(node, s, cbWidth, cbHeight, imgW, imgH);
        (void)imgH;
        i32 mLeft = 0;
        i32 mRight = 0;
        ResolveBlockHorizMargins(s, cbWidth, imgW, mLeft, mRight);
        // Collapse the carried bottom margin of the previous sibling with
        // this box's top margin; advance the top edge by the collapsed gap.
        const i32 topGap = CollapseMargins(*carryMargin, mTop);
        const i32 imgY = SatAdd(originY, topGap);
        const u32 startIdx = ctx.out->count;
        const bool imgPositioned = (s.position == Position::Relative || s.position == Position::Sticky);
        const i32 savedImgZ = ctx.currentElemZ;
        if (imgPositioned && s.hasZIndex)
        {
            ctx.currentElemZ = s.zIndex;
        }
        const i32 h = LayoutImage(ctx, node, s, SatAdd(cbX, mLeft), cbWidth, cbHeight, imgY, selfHref);
        if (imgPositioned)
        {
            ApplyRelativeOrSticky(ctx, s, SatAdd(cbX, mLeft), imgY, imgW, h, cbX, cbY, cbWidth, cbHeight, startIdx);
            if (s.hasZIndex)
            {
                FinalizeStackingContext(ctx, startIdx, startIdx, ctx.out->count, s.zIndex);
            }
        }
        ctx.currentElemZ = savedImgZ;
        *carryMargin = mBot;    // carry this box's bottom margin to the next sibling
        return SatAdd(imgY, h); // bottom border edge (no border on <img>)
    }

    // Box metrics, resolved against the containing block width.
    const i32 mTop = EdgePx(s.margin.top, cbWidth);
    const i32 mBot = EdgePx(s.margin.bottom, cbWidth);
    const i32 nonAutoML = EdgePx(s.margin.left, cbWidth);
    const i32 nonAutoMR = EdgePx(s.margin.right, cbWidth);
    const i32 pTop = PaddingPx(s.padding.top, cbWidth);
    const i32 pRight = PaddingPx(s.padding.right, cbWidth);
    const i32 pBot = PaddingPx(s.padding.bottom, cbWidth);
    const i32 pLeft = PaddingPx(s.padding.left, cbWidth);
    const ResolvedBorders rb = ResolveBorders(s);

    // Resolved content width: explicit width:px/% wins, else fill the
    // containing block minus own horizontal box metrics ("auto"), then apply
    // min-width / max-width clamping.
    const i32 hChrome = SatAdd(SatAdd(nonAutoML, nonAutoMR), SatAdd(SatAdd(pLeft, pRight), rb.Horizontal()));
    const i32 autoContentW = ClampNonNegPx(SatSub(cbWidth, hChrome));
    const i32 hPadBorderW = SatAdd(SatAdd(pLeft, pRight), rb.Horizontal());
    i32 contentW = s.width.IsAuto()
                       ? autoContentW
                       : ToContentBox(s, ClampNonNegPx(ResolveLength(s.width, cbWidth, autoContentW)), hPadBorderW);
    const i32 minW =
        s.minWidth.IsAuto() ? 0 : ToContentBox(s, ClampNonNegPx(ResolveLength(s.minWidth, cbWidth, 0)), hPadBorderW);
    const i32 maxW =
        s.maxWidth.IsAuto()
            ? kMaxLayoutPx
            : ToContentBox(s, ClampNonNegPx(ResolveLength(s.maxWidth, cbWidth, kMaxLayoutPx)), hPadBorderW);
    contentW = ClampMinMaxPx(contentW, minW, maxW);

    const i32 borderBoxW = SatAdd(SatAdd(contentW, SatAdd(pLeft, pRight)), rb.Horizontal());
    i32 mLeft = 0;
    i32 mRight = 0;
    ResolveBlockHorizMargins(s, cbWidth, borderBoxW, mLeft, mRight);

    const bool clipsOverflow = IsClippingOverflow(s.overflowX) || IsClippingOverflow(s.overflowY);
    const bool isPositioned = (s.position != Position::Static);
    const bool establishesBfc = clipsOverflow;

    // Whether each vertical edge is "open" for parent-child collapsing: a
    // zero border AND zero padding on that edge (and not establishing a BFC)
    // means nothing separates the parent's margin from its first/last in-flow
    // child's margin, so they collapse through (CSS2 §8.3.1).
    const bool topEdgeOpen = (!establishesBfc && rb.topW == 0 && pTop == 0);
    const bool botEdgeOpen = (!establishesBfc && rb.bottomW == 0 && pBot == 0);

    const bool hasBlockCtx = HasBlockChild(ctx, node);

    const i32 incomingTop = CollapseMargins(*carryMargin, mTop);
    const bool deferTop = topEdgeOpen && hasBlockCtx;
    const i32 borderX = SatAdd(cbX, mLeft);
    i32 borderY = deferTop ? originY : SatAdd(originY, incomingTop);
    const i32 contentX = SatAdd(SatAdd(borderX, rb.leftW), pLeft);
    i32 contentTop = SatAdd(SatAdd(borderY, rb.topW), pTop);

    // Reserve display-list slots for the background + border NOW, before
    // any child content is pushed, so paint order is correct (background
    // and border paint behind the box's content).
    const u32 elemStart = ctx.out->count;
    const i32 savedElemZ = ctx.currentElemZ;
    if (isPositioned && s.hasZIndex)
    {
        ctx.currentElemZ = s.zIndex;
    }

    constexpr u32 kNoSlot = 0xFFFFFFFFu;
    u32 bgSlot = kNoSlot;
    u32 borderSlot = kNoSlot;
    const u32 selfHrefLen = (selfHref != nullptr) ? static_cast<u32>(duetos::core::StrLen(selfHref)) : 0;
    if (s.backgroundColor.a != 0)
    {
        DisplayItem placeholder; // FillRect, geometry backfilled below
        placeholder.cmd = DisplayCmd::FillRect;
        placeholder.color = s.backgroundColor;
        placeholder.href = selfHref;
        placeholder.hrefLen = selfHrefLen;
        placeholder.node = node; // hit-test back-ref: this box's element
        if (PushItem(ctx, placeholder))
        {
            bgSlot = ctx.out->count - 1;
        }
    }
    if (rb.HasAny())
    {
        DisplayItem placeholder; // Border, geometry backfilled below
        PopulateBorderItem(placeholder, rb);
        placeholder.href = selfHref;
        placeholder.hrefLen = selfHrefLen;
        placeholder.node = node; // hit-test back-ref: this box's element
        if (PushItem(ctx, placeholder))
        {
            borderSlot = ctx.out->count - 1;
        }
    }
    const u32 firstChildItem = ctx.out->count;

    const u32 savedFloatBase = ctx.floatBase;
    if (establishesBfc)
    {
        ctx.floatBase = ctx.floatCount;
    }

    const u32 savedPosToken = ctx.posCbToken;
    u32 myPosToken = 0;
    if (isPositioned)
    {
        myPosToken = ctx.nextPosToken++;
        ctx.posCbToken = myPosToken;
    }

    // Lay children to learn content height (unless height is fixed).
    // `topCollapsedThrough` is how far below the provisional border top
    // (originY, for a deferred open top edge) the first in-flow block child's
    // top edge landed — the parent-child collapsed top margin that belongs
    // ABOVE this box's border box; it re-seats the border box below. It stays
    // 0 for a closed top edge or an inline-formatting box. `lastChildCarry`
    // holds the last in-flow block child's leftover bottom margin so an open
    // bottom edge can collapse it OUT through this box (parent-child bottom
    // collapse) instead of retaining it as interior space.
    i32 childY = contentTop;
    i32 topCollapsedThrough = 0;
    i32 lastChildCarry = 0;
    const bool inlineCtx = !hasBlockCtx;
    if (inlineCtx)
    {
        // An inline formatting context: its content was placed at `contentTop`,
        // which already includes this box's top offset (`incomingTop`) since an
        // inline box's top margin does not collapse through its line content.
        childY = LayoutInline(ctx, node, s, contentX, contentW, contentTop, selfHref);
    }
    else
    {
        // Mixed block + inline children: per CSS box generation, each
        // consecutive run of inline-level siblings (text + inline elements)
        // adjacent to block siblings is wrapped in an ANONYMOUS BLOCK box
        // that establishes its own inline formatting context, and those
        // anonymous blocks stack vertically alongside the real block boxes.
        // Walk the child list, flushing a pending inline run into an
        // anonymous block whenever a block-level child interrupts it (and
        // once more at the end).
        // Bottom margin carried between consecutive in-flow block children
        // so adjacent siblings collapse (CSS2 §8.3.1). An anonymous block of
        // inline content has no collapsible vertical margin, so the carry is
        // flushed to 0 on either side of one.
        //
        // Parent-child TOP collapsing: when the top edge is open (zero top
        // border+padding), this box's collapsible top margin (`incomingTop`)
        // is seeded into the child carry so the FIRST in-flow block child's
        // top margin collapses with it; the collapsed-through amount is
        // captured into `topCollapsedThrough` (via a peek of the first
        // child's top margin) and re-applied to the parent's border-box top
        // below, so the margin appears ABOVE this box's border box rather
        // than as interior space. A closed top edge keeps `incomingTop` as
        // this box's offset (already folded into provisional `borderY`) and
        // seeds the carry at 0.
        i32 childCarry = 0;
        if (deferTop)
        {
            childCarry = incomingTop;
            // Peek where the first in-flow child's top edge will land relative
            // to the provisional border top (originY == contentTop here). For
            // a block first child this is the collapse of the seeded carry with
            // its own top margin; for inline-first content the carry flushes as
            // plain space (inline content does not collapse through).
            topCollapsedThrough = CollapseMargins(incomingTop, FirstChildTopMargin(ctx, node, cbWidth));
        }
        // Precompute definite child containing-block height (when this block has
        // an explicit `height`) so `position: sticky` / percentage-height
        // children can clamp cleanly within this containing block.
        const i32 childMinH = (s.minHeight.kind == LengthKind::Px) ? ClampNonNegPx(s.minHeight.value) : 0;
        const i32 childMaxH = (s.maxHeight.kind == LengthKind::Px) ? ClampNonNegPx(s.maxHeight.value) : kMaxLayoutPx;
        i32 childCbH = -1;
        if (s.height.kind == LengthKind::Px)
        {
            childCbH = ClampMinMaxPx(ClampNonNegPx(s.height.value), childMinH, childMaxH);
        }
        else if (s.height.kind == LengthKind::Percent && cbHeight >= 0)
        {
            childCbH = ClampMinMaxPx(ClampNonNegPx(ResolvePercentPx(s.height.value, cbHeight)), childMinH, childMaxH);
        }
        const i32 childCbY = SatAdd(contentTop, topCollapsedThrough);
        const Node* inlineStart = nullptr; // first sibling of the pending inline run
        for (const Node* c = node->firstChild; c != nullptr; c = c->nextSibling)
        {
            if (BreaksInlineFlow(ctx, c))
            {
                // Flush any inline run that preceded this block-breaking
                // child into an anonymous block laid out as a normal block
                // box. The pending block child's bottom margin (childCarry)
                // does not collapse across the intervening inline content, so
                // settle it into childY first, then reset.
                if (inlineStart != nullptr && HasRenderableInline(ctx, inlineStart, c))
                {
                    childY = SatAdd(childY, childCarry);
                    childCarry = 0;
                    childY = LayoutInlineSiblings(ctx, s, inlineStart, c, contentX, contentW, childY, selfHref);
                }
                inlineStart = nullptr;
                if (IsBlockLevelChild(ctx, c))
                {
                    // A genuine block-level child: lay it out directly.
                    ++ctx.depth;
                    childY = LayoutBlockWithCb(ctx, c, contentX, childCbY, contentW, childCbH, childY, selfHref,
                                               &childCarry);
                    --ctx.depth;
                }
                else
                {
                    // An inline element carrying a block descendant: split
                    // the inline box around the block (block-in-inline).
                    ++ctx.depth;
                    childY = LayoutBlockInInline(ctx, c, s, contentX, contentW, childY, selfHref, &childCarry);
                    --ctx.depth;
                }
            }
            else
            {
                // Inline-level (text node or inline element with no block
                // descendant): start a new pending run if none is open;
                // otherwise extend it.
                if (inlineStart == nullptr)
                {
                    inlineStart = c;
                }
            }
        }
        // A trailing inline run after the last block child: settle any
        // carried block bottom margin before it. A trailing inline run means
        // the LAST in-flow content is inline (an anonymous block), which has
        // no collapsible bottom margin — so its presence closes the bottom
        // collapse and childCarry is consumed as interior space here.
        if (inlineStart != nullptr && HasRenderableInline(ctx, inlineStart, nullptr))
        {
            childY = SatAdd(childY, childCarry);
            childCarry = 0;
            childY = LayoutInlineSiblings(ctx, s, inlineStart, nullptr, contentX, contentW, childY, selfHref);
        }
        // `childCarry` now holds the last in-flow block child's bottom margin
        // (0 if the last in-flow content was inline). When the bottom edge is
        // open it collapses OUT through this box (handled below by reporting
        // it as part of this box's own bottom margin); otherwise it stays as
        // interior space and is folded into the content height here.
        lastChildCarry = childCarry;
        if (!botEdgeOpen)
        {
            childY = SatAdd(childY, lastChildCarry);
            lastChildCarry = 0;
        }
    }

    // When the top edge collapsed through (deferred block context), the
    // parent's border box top sinks to where the first child's top edge
    // landed; the collapsed margin sits above the border box (which was
    // provisionally placed at originY). Re-seat the border box and content
    // top so the interior space excludes the collapsed-through margin. The
    // block children are already at their absolute positions (originY +
    // collapsed), so only the box frame moves to wrap them.
    if (establishesBfc)
    {
        childY = MaxActiveFloatBottom(ctx, childY);
        ctx.floatCount = ctx.floatBase;
        ctx.floatBase = savedFloatBase;
    }

    if (topCollapsedThrough != 0)
    {
        borderY = SatAdd(borderY, topCollapsedThrough);
        contentTop = SatAdd(contentTop, topCollapsedThrough);
    }

    const i32 contentHeight = ClampNonNegPx(SatSub(childY, contentTop));

    // Resolved content height: explicit height wins, else measured, then clamp
    // by min-height / max-height.
    const i32 vPadBorderH = SatAdd(SatAdd(pTop, pBot), rb.Vertical());
    i32 finalContentH =
        s.height.IsAuto()
            ? contentHeight
            : ToContentBox(s, ClampNonNegPx(ResolveLength(s.height, (cbHeight >= 0 ? cbHeight : 0), contentHeight)),
                           vPadBorderH);
    const i32 minH =
        (s.minHeight.kind == LengthKind::Px) ? ToContentBox(s, ClampNonNegPx(s.minHeight.value), vPadBorderH) : 0;
    const i32 maxH = (s.maxHeight.kind == LengthKind::Px)
                         ? ToContentBox(s, ClampNonNegPx(s.maxHeight.value), vPadBorderH)
                         : kMaxLayoutPx;
    finalContentH = ClampMinMaxPx(finalContentH, minH, maxH);

    const i32 paddingBoxX = SatAdd(borderX, rb.leftW);
    const i32 paddingBoxW = SatAdd(contentW, SatAdd(pLeft, pRight));
    const i32 paddingBoxH = SatAdd(finalContentH, SatAdd(pTop, pBot));
    const i32 borderBoxH = SatAdd(paddingBoxH, rb.Vertical());

    const bool selfCollapses = botEdgeOpen && topEdgeOpen && finalContentH == 0;
    if (selfCollapses)
    {
        borderY = originY;
    }

    const i32 finalPaddingBoxY = SatAdd(borderY, rb.topW);
    const Rect padRect{paddingBoxX, finalPaddingBoxY, paddingBoxW, paddingBoxH};

    // Backfill the reserved slots now that geometry is known.
    if (bgSlot != kNoSlot)
    {
        ctx.out->items[bgSlot].rect = padRect;
    }
    if (borderSlot != kNoSlot)
    {
        ctx.out->items[borderSlot].rect = Rect{borderX, borderY, borderBoxW, borderBoxH};
    }

    // Drain any `position: absolute` descendants anchored to this positioned box.
    if (isPositioned)
    {
        ctx.posCbToken = savedPosToken;
        DrainPositionedFor(ctx, myPosToken, padRect);
    }

    // Apply `overflow: hidden|clip|scroll|auto` clip rectangle to descendants.
    if (clipsOverflow)
    {
        ApplyClipToRange(ctx, firstChildItem, ctx.out->count, padRect);
    }

    // Apply `position: relative` / `position: sticky` visual shift without
    // affecting normal-flow layout geometry.
    if (s.position == Position::Relative || s.position == Position::Sticky)
    {
        ApplyRelativeOrSticky(ctx, s, borderX, borderY, borderBoxW, borderBoxH, cbX, cbY, cbWidth, cbHeight, elemStart);
    }

    // Finalize stacking context if this positioned element has an explicit z-index.
    if (isPositioned && s.hasZIndex)
    {
        FinalizeStackingContext(ctx, elemStart, firstChildItem, ctx.out->count, s.zIndex);
    }
    ctx.currentElemZ = savedElemZ;

    if (selfCollapses)
    {
        *carryMargin = CollapseMargins(incomingTop, mBot);
    }
    else if (botEdgeOpen)
    {
        *carryMargin = CollapseMargins(lastChildCarry, mBot);
    }
    else
    {
        *carryMargin = mBot;
    }
    return SatAdd(borderY, borderBoxH);
}

BoxEmitResult LayoutBoxFixed(LayoutCtx& ctx, const Node* node, i32 borderX, i32 borderY, i32 forcedContentW,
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
    if (IsFlexDisplay(s.display))
    {
        const u32 startIdx = ctx.out->count;
        BoxEmitResult fr = LayoutFlexBoxFixed(ctx, node, borderX, borderY, forcedContentW, forcedContentH, cbWidth,
                                              cbHeight, linkHref);
        if (s.position == Position::Relative || s.position == Position::Sticky)
        {
            ApplyRelativeOrSticky(ctx, s, borderX, borderY, fr.contentW, fr.contentH, 0, 0, cbWidth, cbHeight,
                                  startIdx);
        }
        return fr;
    }
    if (IsGridDisplay(s.display))
    {
        const u32 startIdx = ctx.out->count;
        BoxEmitResult gr = LayoutGridBoxFixed(ctx, node, borderX, borderY, forcedContentW, forcedContentH, cbWidth,
                                              cbHeight, linkHref);
        if (s.position == Position::Relative || s.position == Position::Sticky)
        {
            ApplyRelativeOrSticky(ctx, s, borderX, borderY, gr.contentW, gr.contentH, 0, 0, cbWidth, cbHeight,
                                  startIdx);
        }
        return gr;
    }
    if (IsTableDisplay(s.display))
    {
        const u32 startIdx = ctx.out->count;
        BoxEmitResult tr = LayoutTableBoxFixed(ctx, node, borderX, borderY, forcedContentW, forcedContentH, cbWidth,
                                               cbHeight, linkHref);
        if (s.position == Position::Relative || s.position == Position::Sticky)
        {
            ApplyRelativeOrSticky(ctx, s, borderX, borderY, tr.contentW, tr.contentH, 0, 0, cbWidth, cbHeight,
                                  startIdx);
        }
        return tr;
    }

    const char* selfHref = AnchorHref(node);
    if (selfHref == nullptr)
    {
        selfHref = linkHref;
    }
    const u32 selfHrefLen = (selfHref != nullptr) ? static_cast<u32>(duetos::core::StrLen(selfHref)) : 0;

    const i32 pTop = PaddingPx(s.padding.top, cbWidth);
    const i32 pRight = PaddingPx(s.padding.right, cbWidth);
    const i32 pBot = PaddingPx(s.padding.bottom, cbWidth);
    const i32 pLeft = PaddingPx(s.padding.left, cbWidth);
    const ResolvedBorders rb = ResolveBorders(s);

    const i32 contentW = ClampNonNegPx(forcedContentW);
    const i32 contentX = SatAdd(SatAdd(borderX, rb.leftW), pLeft);
    const i32 contentTop = SatAdd(SatAdd(borderY, rb.topW), pTop);

    const bool isPositioned = (s.position != Position::Static);
    const bool clipsOverflow = IsClippingOverflow(s.overflowX) || IsClippingOverflow(s.overflowY);

    const u32 elemStart = ctx.out->count;
    const i32 savedElemZ = ctx.currentElemZ;
    if (isPositioned && s.hasZIndex)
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

    // Independent formatting context (CSS Flexbox / Grid / Table / Float / Abs):
    // isolate floats inside this box.
    const u32 savedFloatBase = ctx.floatBase;
    ctx.floatBase = ctx.floatCount;

    const u32 savedPosToken = ctx.posCbToken;
    u32 myPosToken = 0;
    if (isPositioned)
    {
        myPosToken = ctx.nextPosToken++;
        ctx.posCbToken = myPosToken;
    }

    i32 measuredH = 0;
    if (node->tag != nullptr && duetos::core::StrEqual(node->tag, "img"))
    {
        i32 natW = 0;
        i32 natH = 0;
        ResolveImageDimensions(node, s, cbWidth, cbHeight, natW, natH);
        (void)natW;
        const i32 imgH = (forcedContentH >= 0) ? ClampNonNegPx(forcedContentH) : natH;
        DisplayItem it;
        it.cmd = DisplayCmd::ImageBox;
        it.rect = Rect{contentX, contentTop, contentW, imgH};
        const char* src = node->GetAttr("src");
        if (src != nullptr)
        {
            it.src = src;
            it.srcLen = static_cast<u32>(duetos::core::StrLen(src));
        }
        if (selfHref != nullptr)
        {
            it.href = selfHref;
            it.hrefLen = selfHrefLen;
        }
        it.node = node;
        PushItem(ctx, it);
        measuredH = imgH;
    }
    else
    {
        i32 childY = contentTop;
        if (!HasBlockChild(ctx, node))
        {
            childY = LayoutInline(ctx, node, s, contentX, contentW, contentTop, selfHref);
        }
        else
        {
            i32 childCarry = 0;
            const Node* inlineStart = nullptr;
            for (const Node* c = node->firstChild; c != nullptr; c = c->nextSibling)
            {
                if (BreaksInlineFlow(ctx, c))
                {
                    if (inlineStart != nullptr && HasRenderableInline(ctx, inlineStart, c))
                    {
                        childY = SatAdd(childY, childCarry);
                        childCarry = 0;
                        childY = LayoutInlineSiblings(ctx, s, inlineStart, c, contentX, contentW, childY, selfHref);
                    }
                    inlineStart = nullptr;
                    if (IsBlockLevelChild(ctx, c))
                    {
                        ++ctx.depth;
                        const i32 fixedChildCbH = (forcedContentH >= 0) ? ClampNonNegPx(forcedContentH) : -1;
                        childY = LayoutBlockWithCb(ctx, c, contentX, contentTop, contentW, fixedChildCbH, childY,
                                                   selfHref, &childCarry);
                        --ctx.depth;
                    }
                    else
                    {
                        ++ctx.depth;
                        childY = LayoutBlockInInline(ctx, c, s, contentX, contentW, childY, selfHref, &childCarry);
                        --ctx.depth;
                    }
                }
                else if (inlineStart == nullptr)
                {
                    inlineStart = c;
                }
            }
            if (inlineStart != nullptr && HasRenderableInline(ctx, inlineStart, nullptr))
            {
                childY = SatAdd(childY, childCarry);
                childCarry = 0;
                childY = LayoutInlineSiblings(ctx, s, inlineStart, nullptr, contentX, contentW, childY, selfHref);
            }
            childY = SatAdd(childY, childCarry);
        }
        childY = MaxActiveFloatBottom(ctx, childY);
        measuredH = ClampNonNegPx(SatSub(childY, contentTop));
    }

    ctx.floatCount = ctx.floatBase;
    ctx.floatBase = savedFloatBase;

    const i32 finalContentH = (forcedContentH >= 0) ? ClampNonNegPx(forcedContentH) : measuredH;
    const i32 paddingBoxX = SatAdd(borderX, rb.leftW);
    const i32 paddingBoxY = SatAdd(borderY, rb.topW);
    const i32 paddingBoxW = SatAdd(contentW, SatAdd(pLeft, pRight));
    const i32 paddingBoxH = SatAdd(finalContentH, SatAdd(pTop, pBot));
    const i32 borderBoxW = SatAdd(paddingBoxW, rb.Horizontal());
    const i32 borderBoxH = SatAdd(paddingBoxH, rb.Vertical());
    const Rect padRect{paddingBoxX, paddingBoxY, paddingBoxW, paddingBoxH};

    if (bgSlot != kNoDisplaySlot)
    {
        ctx.out->items[bgSlot].rect = padRect;
    }
    if (borderSlot != kNoDisplaySlot)
    {
        ctx.out->items[borderSlot].rect = Rect{borderX, borderY, borderBoxW, borderBoxH};
    }

    if (isPositioned)
    {
        ctx.posCbToken = savedPosToken;
        DrainPositionedFor(ctx, myPosToken, padRect);
    }

    if (clipsOverflow)
    {
        ApplyClipToRange(ctx, firstChildItem, ctx.out->count, padRect);
    }

    if (s.position == Position::Relative || s.position == Position::Sticky)
    {
        ApplyRelativeOrSticky(ctx, s, borderX, borderY, borderBoxW, borderBoxH, 0, 0, cbWidth, cbHeight, elemStart);
    }

    if (isPositioned && s.hasZIndex)
    {
        FinalizeStackingContext(ctx, elemStart, firstChildItem, ctx.out->count, s.zIndex);
    }
    ctx.currentElemZ = savedElemZ;

    res.contentW = contentW;
    res.contentH = finalContentH;
    res.bgSlot = bgSlot;
    res.borderSlot = borderSlot;
    return res;
}

// Split an inline element that contains a block-level descendant into
// vertically-stacked block-level pieces (CSS box generation's
// "block-in-inline"): the inline content before the block forms an
// anonymous block, the block child is pulled out as its own block box,
// and the inline content after forms another anonymous block. Re-draws
// `inlineEl`'s own background, padding, and per-edge borders on the
// split inline fragments (leading fragment carries left border/padding,
// trailing fragment carries right border/padding, all fragments carry
// top/bottom border/padding and background).
i32 LayoutBlockInInline(LayoutCtx& ctx, const Node* inlineEl, const ComputedStyle& cbStyle, i32 cbX, i32 cbWidth,
                        i32 originY, const char* linkHref, i32* carryMargin)
{
    if (ctx.depth >= kWebMaxWalkDepth || WebStackExhausted())
    {
        if (ctx.out == nullptr || inlineEl == nullptr)
        {
            return originY;
        }
        const i32 y = FlattenAtGuard(ctx, inlineEl, cbX, cbWidth, SatAdd(originY, *carryMargin));
        *carryMargin = 0;
        return y;
    }
    const ComputedStyle* sp = StyleOf(ctx, inlineEl);
    const ComputedStyle& runStyle = (sp != nullptr) ? *sp : cbStyle;

    const char* selfHref = AnchorHref(inlineEl);
    if (selfHref == nullptr)
    {
        selfHref = linkHref;
    }
    const u32 selfHrefLen = (selfHref != nullptr) ? static_cast<u32>(duetos::core::StrLen(selfHref)) : 0;

    const ResolvedBorders inlineRb = ResolveBorders(runStyle);
    const i32 inlinePTop = PaddingPx(runStyle.padding.top, cbWidth);
    const i32 inlinePRight = PaddingPx(runStyle.padding.right, cbWidth);
    const i32 inlinePBot = PaddingPx(runStyle.padding.bottom, cbWidth);
    const i32 inlinePLeft = PaddingPx(runStyle.padding.left, cbWidth);
    const bool hasDecorations = (runStyle.backgroundColor.a != 0) || inlineRb.HasAny() || inlinePTop > 0 ||
                                inlinePRight > 0 || inlinePBot > 0 || inlinePLeft > 0;

    // Emit one split inline fragment `[fragFirst, fragStop)` with `inlineEl`'s
    // own split decorations (`isFirstFrag` carries left border+padding;
    // `isLastFrag` carries right border+padding).
    auto emitSplitFragment = [&](const Node* fragFirst, const Node* fragStop, bool isFirstFrag, bool isLastFrag,
                                 i32 fragY) -> i32
    {
        if (!hasDecorations)
        {
            return LayoutInlineSiblings(ctx, runStyle, fragFirst, fragStop, cbX, cbWidth, fragY, selfHref);
        }

        ResolvedBorders fragRb = inlineRb;
        if (!isFirstFrag)
        {
            fragRb.leftW = 0;
        }
        if (!isLastFrag)
        {
            fragRb.rightW = 0;
        }
        const i32 pL = isFirstFrag ? inlinePLeft : 0;
        const i32 pR = isLastFrag ? inlinePRight : 0;
        const i32 pT = inlinePTop;
        const i32 pB = inlinePBot;

        u32 bgSlot = kNoDisplaySlot;
        u32 borderSlot = kNoDisplaySlot;
        if (runStyle.backgroundColor.a != 0)
        {
            DisplayItem bg;
            bg.cmd = DisplayCmd::FillRect;
            bg.color = runStyle.backgroundColor;
            bg.href = selfHref;
            bg.hrefLen = selfHrefLen;
            bg.node = inlineEl;
            if (PushItem(ctx, bg))
            {
                bgSlot = ctx.out->count - 1;
            }
        }
        if (fragRb.HasAny())
        {
            DisplayItem bd;
            PopulateBorderItem(bd, fragRb);
            bd.href = selfHref;
            bd.hrefLen = selfHrefLen;
            bd.node = inlineEl;
            if (PushItem(ctx, bd))
            {
                borderSlot = ctx.out->count - 1;
            }
        }

        const i32 fragContentX = SatAdd(SatAdd(cbX, fragRb.leftW), pL);
        const i32 fragContentW = ClampNonNegPx(SatSub(cbWidth, SatAdd(SatAdd(pL, pR), fragRb.Horizontal())));
        const i32 fragContentY = SatAdd(SatAdd(fragY, fragRb.topW), pT);

        const u32 firstRunIdx = ctx.out->count;
        const i32 endY = LayoutInlineSiblings(ctx, runStyle, fragFirst, fragStop, fragContentX, fragContentW,
                                              fragContentY, selfHref);

        // Measure the tight horizontal extent of the emitted inline runs.
        i32 maxRight = fragContentX;
        for (u32 d = firstRunIdx; d < ctx.out->count; ++d)
        {
            const DisplayItem& it = ctx.out->items[d];
            if (it.cmd == DisplayCmd::TextRun)
            {
                const i32 r = SatAdd(it.rect.x, it.rect.w);
                if (r > maxRight)
                {
                    maxRight = r;
                }
            }
        }
        const i32 usedW = ClampNonNegPx(SatSub(maxRight, fragContentX));
        const i32 contentH = ClampNonNegPx(SatSub(endY, fragContentY));

        const i32 padX = SatAdd(cbX, fragRb.leftW);
        const i32 padY = SatAdd(fragY, fragRb.topW);
        const i32 padW = SatAdd(usedW, SatAdd(pL, pR));
        const i32 padH = SatAdd(contentH, SatAdd(pT, pB));
        const i32 bordW = SatAdd(padW, fragRb.Horizontal());
        const i32 bordH = SatAdd(padH, fragRb.Vertical());

        if (bgSlot != kNoDisplaySlot && bgSlot < ctx.out->count)
        {
            ctx.out->items[bgSlot].rect = Rect{padX, padY, padW, padH};
        }
        if (borderSlot != kNoDisplaySlot && borderSlot < ctx.out->count)
        {
            ctx.out->items[borderSlot].rect = Rect{cbX, fragY, bordW, bordH};
        }
        return SatAdd(fragY, bordH);
    };

    i32 y = originY;
    const Node* inlineStart = nullptr;
    bool seenAnyBlock = false;
    for (const Node* c = inlineEl->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (BreaksInlineFlow(ctx, c))
        {
            if (inlineStart != nullptr && HasRenderableInline(ctx, inlineStart, c))
            {
                y = SatAdd(y, *carryMargin);
                *carryMargin = 0;
                const bool isFirst = !seenAnyBlock;
                y = emitSplitFragment(inlineStart, c, isFirst, /*isLastFrag=*/false, y);
            }
            inlineStart = nullptr;
            seenAnyBlock = true;
            if (IsBlockLevelChild(ctx, c))
            {
                ++ctx.depth;
                y = LayoutBlock(ctx, c, cbX, cbWidth, y, selfHref, carryMargin);
                --ctx.depth;
            }
            else
            {
                ++ctx.depth;
                y = LayoutBlockInInline(ctx, c, cbStyle, cbX, cbWidth, y, selfHref, carryMargin);
                --ctx.depth;
            }
        }
        else
        {
            if (inlineStart == nullptr)
            {
                inlineStart = c;
            }
        }
    }
    if (inlineStart != nullptr && HasRenderableInline(ctx, inlineStart, nullptr))
    {
        y = SatAdd(y, *carryMargin);
        *carryMargin = 0;
        const bool isFirst = !seenAnyBlock;
        y = emitSplitFragment(inlineStart, nullptr, isFirst, /*isLastFrag=*/true, y);
    }
    return y;
}

// =====================================================================
// CSS Grid Layout (`display: grid` / `display: inline-grid`)
// =====================================================================

namespace
{

struct GridItemInfo
{
    const Node* node = nullptr;
    const ComputedStyle* style = nullptr;
    i32 order = 0;
    u32 row = 0;
    u32 col = 0;
    u32 rowSpan = 1;
    u32 colSpan = 1;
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
    i32 measuredOuterW = 0;
    i32 measuredOuterH = 0;
    u32 startItem = 0;
    u32 endItem = 0;
    u32 bgSlot = kNoDisplaySlot;
    u32 borderSlot = kNoDisplaySlot;
    bool isAnonText = false;
    bool definiteH = false;
    bool emitted = false;
    bool autoML = false;
    bool autoMR = false;
    bool autoMT = false;
    bool autoMB = false;
    bool hasExplicitRow = false;
    bool hasExplicitCol = false;
};

i32 ResolveGridLineIndex(i32 lineNum, u32 explicitTracks)
{
    const i32 explicitLines = static_cast<i32>(explicitTracks > 0u ? explicitTracks : 1u) + 1;
    i32 zeroBased = (lineNum > 0) ? (lineNum - 1) : (explicitLines + lineNum);
    if (zeroBased < 0)
    {
        zeroBased = 0;
    }
    if (zeroBased > static_cast<i32>(kMaxGridTracks))
    {
        zeroBased = static_cast<i32>(kMaxGridTracks);
    }
    return zeroBased;
}

void ResolveGridAxisPlacement(GridLine start, GridLine end, u32 explicitTracks, u32& posOut, u32& spanOut,
                              bool& definiteOut)
{
    posOut = 0;
    spanOut = 1;
    definiteOut = false;

    const bool sLine = (start.kind == GridLineKind::Line);
    const bool eLine = (end.kind == GridLineKind::Line);
    const bool sSpan = (start.kind == GridLineKind::Span);
    const bool eSpan = (end.kind == GridLineKind::Span);

    if (sLine && eLine)
    {
        i32 a = ResolveGridLineIndex(start.value, explicitTracks);
        i32 b = ResolveGridLineIndex(end.value, explicitTracks);
        if (a > b)
        {
            const i32 tmp = a;
            a = b;
            b = tmp;
        }
        i32 sp = (b > a) ? (b - a) : 1;
        if (a >= static_cast<i32>(kMaxGridTracks))
        {
            a = static_cast<i32>(kMaxGridTracks) - 1;
        }
        if (a + sp > static_cast<i32>(kMaxGridTracks))
        {
            sp = static_cast<i32>(kMaxGridTracks) - a;
        }
        posOut = static_cast<u32>(a);
        spanOut = static_cast<u32>(sp > 0 ? sp : 1);
        definiteOut = true;
        return;
    }
    if (sLine)
    {
        i32 a = ResolveGridLineIndex(start.value, explicitTracks);
        if (a >= static_cast<i32>(kMaxGridTracks))
        {
            a = static_cast<i32>(kMaxGridTracks) - 1;
        }
        i32 sp = (eSpan && end.value > 0) ? end.value : 1;
        if (a + sp > static_cast<i32>(kMaxGridTracks))
        {
            sp = static_cast<i32>(kMaxGridTracks) - a;
        }
        posOut = static_cast<u32>(a);
        spanOut = static_cast<u32>(sp > 0 ? sp : 1);
        definiteOut = true;
        return;
    }
    if (eLine)
    {
        i32 b = ResolveGridLineIndex(end.value, explicitTracks);
        i32 sp = (sSpan && start.value > 0) ? start.value : 1;
        if (sp > static_cast<i32>(kMaxGridTracks))
        {
            sp = static_cast<i32>(kMaxGridTracks);
        }
        i32 a = b - sp;
        if (a < 0)
        {
            a = 0;
            if (b > 0 && b < sp)
            {
                sp = b;
            }
        }
        if (a >= static_cast<i32>(kMaxGridTracks))
        {
            a = static_cast<i32>(kMaxGridTracks) - 1;
        }
        if (a + sp > static_cast<i32>(kMaxGridTracks))
        {
            sp = static_cast<i32>(kMaxGridTracks) - a;
        }
        posOut = static_cast<u32>(a);
        spanOut = static_cast<u32>(sp > 0 ? sp : 1);
        definiteOut = true;
        return;
    }
    i32 sp = 1;
    if (sSpan)
    {
        sp = start.value;
    }
    else if (eSpan)
    {
        sp = end.value;
    }
    if (sp < 1)
    {
        sp = 1;
    }
    if (sp > static_cast<i32>(kMaxGridTracks))
    {
        sp = static_cast<i32>(kMaxGridTracks);
    }
    spanOut = static_cast<u32>(sp);
}

i64 GridAlignContentExtraBefore(AlignContent ac, i64 freeCross, u32 r, u32 rowCount)
{
    const i64 lim = static_cast<i64>(kMaxLayoutPx) * 2;
    const i64 clamped = (freeCross < -lim) ? -lim : ((freeCross > lim) ? lim : freeCross);
    switch (ac)
    {
    case AlignContent::FlexEnd:
        return clamped;
    case AlignContent::Center:
        return clamped / 2;
    case AlignContent::SpaceBetween:
        if (clamped <= 0 || rowCount <= 1)
        {
            return 0;
        }
        return (clamped * static_cast<i64>(r)) / static_cast<i64>(rowCount - 1u);
    case AlignContent::SpaceAround:
        if (clamped <= 0 || rowCount == 0)
        {
            return clamped / 2;
        }
        return (clamped * static_cast<i64>(2u * r + 1u)) / static_cast<i64>(2u * rowCount);
    case AlignContent::Stretch:
    case AlignContent::FlexStart:
    default:
        return 0;
    }
}

bool GridHasNonWs(const char* s)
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

BoxEmitResult LayoutGridCore(LayoutCtx& ctx, const Node* node, i32 borderX, i32 borderY, i32 forcedContentW,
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
    bool definiteW = false;
    if (forcedContentW >= 0)
    {
        containerW = ClampNonNegPx(forcedContentW);
        definiteW = true;
    }
    else if (!s.width.IsAuto())
    {
        containerW = ClampMinMaxPx(ClampNonNegPx(ResolveLength(s.width, cbWidth, 0)), containerMinW, containerMaxW);
        definiteW = true;
    }
    else if (s.display == Display::Grid)
    {
        containerW = ClampMinMaxPx(autoBlockW, containerMinW, containerMaxW);
        definiteW = true;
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

    const u32 elemStart = ctx.out->count;
    const i32 savedElemZ = ctx.currentElemZ;
    const bool isPositioned = (s.position != Position::Static);
    if (isPositioned && s.hasZIndex)
    {
        ctx.currentElemZ = s.zIndex;
    }

    u32 bgSlot = kNoDisplaySlot;
    u32 borderSlot = kNoDisplaySlot;
    if (s.backgroundColor.a != 0)
    {
        DisplayItem bg;
        bg.cmd = DisplayCmd::FillRect;
        bg.color = s.backgroundColor;
        bg.href = selfHref;
        bg.hrefLen = selfHrefLen;
        bg.node = node;
        if (PushItem(ctx, bg))
        {
            bgSlot = ctx.out->count - 1;
        }
    }
    if (rb.HasAny())
    {
        DisplayItem bd;
        PopulateBorderItem(bd, rb);
        bd.href = selfHref;
        bd.hrefLen = selfHrefLen;
        bd.node = node;
        if (PushItem(ctx, bd))
        {
            borderSlot = ctx.out->count - 1;
        }
    }
    const u32 firstChildItem = ctx.out->count;

    const u32 savedFloatBase = ctx.floatBase;
    ctx.floatBase = ctx.floatCount;

    const u32 savedPosToken = ctx.posCbToken;
    u32 myPosToken = 0;
    if (isPositioned)
    {
        myPosToken = ctx.nextPosToken++;
        ctx.posCbToken = myPosToken;
    }

    const bool clipsOverflow = IsClippingOverflow(s.overflowX) || IsClippingOverflow(s.overflowY);

    auto finishGrid = [&](i32 finalW, i32 finalH) -> BoxEmitResult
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

    // Count in-flow grid items (queue out-of-flow absolute/fixed children).
    constexpr u32 kMaxGridItems = 256u;
    u32 itemCount = 0;
    for (const Node* c = node->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Text)
        {
            if (GridHasNonWs(c->text) && itemCount < kMaxGridItems)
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
            if (itemCount < kMaxGridItems)
            {
                ++itemCount;
            }
        }
    }

    if (itemCount == 0)
    {
        return finishGrid(definiteW ? containerW : ClampMinMaxPx(0, containerMinW, containerMaxW),
                          definiteH ? containerH : ClampMinMaxPx(0, containerMinH, containerMaxH));
    }

    const u32 arenaMark = ctx.arena.BytesUsed();
    GridTrack* colTracks = ArenaArray<GridTrack>(ctx.arena, kMaxGridTracks);
    GridTrack* rowTracks = ArenaArray<GridTrack>(ctx.arena, kMaxGridTracks);
    GridItemInfo* items = ArenaArray<GridItemInfo>(ctx.arena, itemCount);
    if (colTracks == nullptr || rowTracks == nullptr || items == nullptr)
    {
        ctx.arena.Rewind(arenaMark);
        return finishGrid(definiteW ? containerW : ClampMinMaxPx(0, containerMinW, containerMaxW),
                          definiteH ? containerH : ClampMinMaxPx(0, containerMinH, containerMaxH));
    }

    u32 numCols = 0;
    if (s.gridTemplateColumns != nullptr)
    {
        ParseGridTrackList(s.gridTemplateColumns, colTracks, kMaxGridTracks, numCols);
    }
    if (numCols == 0)
    {
        colTracks[0] = GridTrack{GridTrackKind::Fr, static_cast<i32>(kFlexFactorScale)};
        numCols = 1;
    }

    u32 explicitRows = 0;
    if (s.gridTemplateRows != nullptr)
    {
        ParseGridTrackList(s.gridTemplateRows, rowTracks, kMaxGridTracks, explicitRows);
    }

    // Collect items and stable-sort by CSS `order`.
    u32 idx = 0;
    for (const Node* c = node->firstChild; c != nullptr && idx < itemCount; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Text)
        {
            if (!GridHasNonWs(c->text))
            {
                continue;
            }
            GridItemInfo& it = items[idx++];
            it.node = c;
            it.style = &s;
            it.order = 0;
            it.isAnonText = true;
        }
        else if (c->kind == NodeKind::Element)
        {
            const ComputedStyle* cs = StyleOf(ctx, c);
            if (cs == nullptr || cs->display == Display::None || cs->position == Position::Absolute ||
                cs->position == Position::Fixed)
            {
                continue;
            }
            GridItemInfo& it = items[idx++];
            it.node = c;
            it.style = cs;
            it.order = cs->order;
        }
    }
    itemCount = idx;

    for (u32 i = 1; i < itemCount; ++i)
    {
        const GridItemInfo keyItem = items[i];
        u32 j = i;
        while (j > 0 && items[j - 1].order > keyItem.order)
        {
            items[j] = items[j - 1];
            --j;
        }
        items[j] = keyItem;
    }

    // Resolve explicit `grid-column-start/end` & `grid-row-start/end` lines
    // and spans, expanding implicit columns if needed (capped at kMaxGridTracks).
    const u32 explicitCols = numCols;
    for (u32 i = 0; i < itemCount; ++i)
    {
        GridItemInfo& it = items[i];
        if (!it.isAnonText && it.style != nullptr)
        {
            ResolveGridAxisPlacement(it.style->gridColumnStart, it.style->gridColumnEnd, explicitCols, it.col,
                                     it.colSpan, it.hasExplicitCol);
            ResolveGridAxisPlacement(it.style->gridRowStart, it.style->gridRowEnd, explicitRows, it.row, it.rowSpan,
                                     it.hasExplicitRow);
            if (it.hasExplicitCol && it.col + it.colSpan > numCols)
            {
                numCols = it.col + it.colSpan;
            }
            else if (!it.hasExplicitCol && it.colSpan > numCols)
            {
                numCols = it.colSpan;
            }
        }
    }
    if (numCols > kMaxGridTracks)
    {
        numCols = kMaxGridTracks;
    }
    for (u32 c = explicitCols; c < numCols; ++c)
    {
        colTracks[c] = GridTrack{GridTrackKind::Auto, 0};
    }
    for (u32 i = 0; i < itemCount; ++i)
    {
        GridItemInfo& it = items[i];
        if (it.col >= numCols)
        {
            it.col = numCols - 1u;
        }
        if (it.colSpan == 0)
        {
            it.colSpan = 1;
        }
        if (it.hasExplicitCol && it.col + it.colSpan > numCols)
        {
            it.colSpan = numCols - it.col;
        }
        else if (!it.hasExplicitCol && it.colSpan > numCols)
        {
            it.colSpan = numCols;
        }
        if (it.row >= kMaxGridTracks)
        {
            it.row = kMaxGridTracks - 1u;
        }
        if (it.rowSpan == 0)
        {
            it.rowSpan = 1;
        }
        if (it.row + it.rowSpan > kMaxGridTracks)
        {
            it.rowSpan = kMaxGridTracks - it.row;
        }
    }

    // Bounded CSS Grid §8.5 placement via arena-allocated occupancy grid
    // (at most kMaxGridTracks * kMaxGridTracks == 4096 bytes).
    u8* occupied = ArenaArray<u8>(ctx.arena, kMaxGridTracks * numCols);
    auto isGridRectFree = [&](u32 r, u32 c, u32 rSpan, u32 cSpan) -> bool
    {
        if (occupied == nullptr)
        {
            return true;
        }
        if (r + rSpan > kMaxGridTracks || c + cSpan > numCols)
        {
            return false;
        }
        for (u32 dr = 0; dr < rSpan; ++dr)
        {
            for (u32 dc = 0; dc < cSpan; ++dc)
            {
                if (occupied[(r + dr) * numCols + (c + dc)] != 0u)
                {
                    return false;
                }
            }
        }
        return true;
    };
    auto markGridRect = [&](u32 r, u32 c, u32 rSpan, u32 cSpan)
    {
        if (occupied == nullptr)
        {
            return;
        }
        for (u32 dr = 0; dr < rSpan && (r + dr) < kMaxGridTracks; ++dr)
        {
            for (u32 dc = 0; dc < cSpan && (c + dc) < numCols; ++dc)
            {
                occupied[(r + dr) * numCols + (c + dc)] = 1u;
            }
        }
    };

    u32 numRows = explicitRows;
    // Pass 1: items with both definite row and definite column.
    for (u32 i = 0; i < itemCount; ++i)
    {
        GridItemInfo& it = items[i];
        if (it.hasExplicitRow && it.hasExplicitCol)
        {
            markGridRect(it.row, it.col, it.rowSpan, it.colSpan);
            if (it.row + it.rowSpan > numRows)
            {
                numRows = it.row + it.rowSpan;
            }
        }
    }
    // Pass 2: items locked to an explicit row with auto column.
    for (u32 i = 0; i < itemCount; ++i)
    {
        GridItemInfo& it = items[i];
        if (it.hasExplicitRow && !it.hasExplicitCol)
        {
            u32 chosenCol = 0;
            bool found = false;
            const u32 maxStartCol = (numCols >= it.colSpan) ? (numCols - it.colSpan) : 0u;
            for (u32 c = 0; c <= maxStartCol; ++c)
            {
                if (isGridRectFree(it.row, c, it.rowSpan, it.colSpan))
                {
                    chosenCol = c;
                    found = true;
                    break;
                }
            }
            it.col = found ? chosenCol : 0u;
            markGridRect(it.row, it.col, it.rowSpan, it.colSpan);
            if (it.row + it.rowSpan > numRows)
            {
                numRows = it.row + it.rowSpan;
            }
        }
    }
    // Pass 3: items with auto row (explicit column OR fully auto), in
    // order-modified document order using sparse row-major cursor packing.
    u32 curGridR = 0;
    u32 curGridC = 0;
    for (u32 i = 0; i < itemCount; ++i)
    {
        GridItemInfo& it = items[i];
        if (it.hasExplicitRow)
        {
            continue;
        }
        const u32 maxStartRow = (kMaxGridTracks >= it.rowSpan) ? (kMaxGridTracks - it.rowSpan) : 0u;
        if (it.hasExplicitCol)
        {
            if (it.col < curGridC && curGridR < maxStartRow)
            {
                ++curGridR;
            }
            u32 chosenRow = maxStartRow;
            for (u32 r = curGridR; r <= maxStartRow; ++r)
            {
                if (isGridRectFree(r, it.col, it.rowSpan, it.colSpan))
                {
                    chosenRow = r;
                    break;
                }
            }
            it.row = chosenRow;
            curGridR = chosenRow;
            curGridC = it.col + it.colSpan;
            if (curGridC >= numCols)
            {
                curGridC = 0;
                if (curGridR < maxStartRow)
                {
                    ++curGridR;
                }
            }
        }
        else
        {
            const u32 maxStartCol = (numCols >= it.colSpan) ? (numCols - it.colSpan) : 0u;
            u32 foundR = maxStartRow;
            u32 foundC = 0;
            bool placed = false;
            for (u32 r = curGridR; r <= maxStartRow && !placed; ++r)
            {
                const u32 startC = (r == curGridR) ? curGridC : 0u;
                for (u32 c = startC; c <= maxStartCol; ++c)
                {
                    if (isGridRectFree(r, c, it.rowSpan, it.colSpan))
                    {
                        foundR = r;
                        foundC = c;
                        placed = true;
                        break;
                    }
                }
            }
            it.row = foundR;
            it.col = foundC;
            curGridR = foundR;
            curGridC = foundC + it.colSpan;
            if (curGridC >= numCols)
            {
                curGridC = 0;
                if (curGridR < maxStartRow)
                {
                    ++curGridR;
                }
            }
        }
        markGridRect(it.row, it.col, it.rowSpan, it.colSpan);
        if (it.row + it.rowSpan > numRows)
        {
            numRows = it.row + it.rowSpan;
        }
    }
    if (numRows == 0)
    {
        numRows = 1;
    }
    if (numRows > kMaxGridTracks)
    {
        numRows = kMaxGridTracks;
    }

    const i32 colGap = (s.columnGap.kind == LengthKind::Px)
                           ? ClampNonNegPx(s.columnGap.value)
                           : ((s.columnGap.kind == LengthKind::Percent && definiteW)
                                  ? ClampNonNegPx(ResolvePercentPx(s.columnGap.value, containerW))
                                  : 0);
    const i32 rowGap = (s.rowGap.kind == LengthKind::Px)
                           ? ClampNonNegPx(s.rowGap.value)
                           : ((s.rowGap.kind == LengthKind::Percent && definiteH)
                                  ? ClampNonNegPx(ResolvePercentPx(s.rowGap.value, containerH))
                                  : 0);

    i32* colW = ArenaArray<i32>(ctx.arena, numCols);
    i32* colX = ArenaArray<i32>(ctx.arena, numCols);
    i32* rowH = ArenaArray<i32>(ctx.arena, numRows);
    i32* rowY = ArenaArray<i32>(ctx.arena, numRows);
    if (colW == nullptr || colX == nullptr || rowH == nullptr || rowY == nullptr)
    {
        ctx.arena.Rewind(arenaMark);
        return finishGrid(definiteW ? containerW : ClampMinMaxPx(0, containerMinW, containerMaxW),
                          definiteH ? containerH : ClampMinMaxPx(0, containerMinH, containerMaxH));
    }

    // Resolve per-item box chrome.
    const i32 pctWBasis = definiteW ? containerW : autoBlockW;
    for (u32 i = 0; i < itemCount; ++i)
    {
        GridItemInfo& it = items[i];
        if (!it.isAnonText)
        {
            const ComputedStyle& cs = *it.style;
            it.mTop = EdgePx(cs.margin.top, pctWBasis);
            it.mRight = EdgePx(cs.margin.right, pctWBasis);
            it.mBot = EdgePx(cs.margin.bottom, pctWBasis);
            it.mLeft = EdgePx(cs.margin.left, pctWBasis);
            it.autoMT = cs.margin.top.IsAuto();
            it.autoMR = cs.margin.right.IsAuto();
            it.autoMB = cs.margin.bottom.IsAuto();
            it.autoML = cs.margin.left.IsAuto();
            it.pTop = PaddingPx(cs.padding.top, pctWBasis);
            it.pRight = PaddingPx(cs.padding.right, pctWBasis);
            it.pBot = PaddingPx(cs.padding.bottom, pctWBasis);
            it.pLeft = PaddingPx(cs.padding.left, pctWBasis);
            const ResolvedBorders irb = ResolveBorders(cs);
            it.bTop = irb.topW;
            it.bRight = irb.rightW;
            it.bBot = irb.bottomW;
            it.bLeft = irb.leftW;
            it.definiteH = (cs.height.kind == LengthKind::Px || (cs.height.kind == LengthKind::Percent && definiteH));
        }
    }

    // Column track sizing: fixed px, %, auto (intrinsic, single-col then span
    // expansion), then fr distribution.
    auto isIntrinsicColTrack = [&](u32 c) -> bool
    {
        const GridTrackKind k = colTracks[c].kind;
        return k == GridTrackKind::Auto || (!definiteW && (k == GridTrackKind::Fr || k == GridTrackKind::Percent));
    };
    auto measureGridItemOuterW = [&](const GridItemInfo& it) -> i32
    {
        const i32 itemChrome =
            SatAdd(SatAdd(it.mLeft, it.mRight), SatAdd(SatAdd(it.pLeft, it.pRight), SatAdd(it.bLeft, it.bRight)));
        const i32 intrinsic =
            it.isAnonText ? ctx.metrics.AdvanceFor(static_cast<u32>(duetos::core::StrLen(it.node->text)), s.fontSize)
                          : MeasureNodeIntrinsicWidth(ctx, it.node, *it.style, autoBlockW);
        return SatAdd(intrinsic, itemChrome);
    };

    u64 totalColFr = 0;
    i64 fixedColSum = 0;
    for (u32 c = 0; c < numCols; ++c)
    {
        colW[c] = 0;
        const GridTrack& tr = colTracks[c];
        if (tr.kind == GridTrackKind::Px)
        {
            colW[c] = ClampNonNegPx(tr.value);
            fixedColSum += static_cast<i64>(colW[c]);
        }
        else if (tr.kind == GridTrackKind::Percent && definiteW)
        {
            colW[c] = ClampNonNegPx(ResolvePercentPx(tr.value, containerW));
            fixedColSum += static_cast<i64>(colW[c]);
        }
        else if (isIntrinsicColTrack(c))
        {
            i32 maxAuto = 0;
            for (u32 i = 0; i < itemCount; ++i)
            {
                if (items[i].col != c || items[i].colSpan != 1u)
                {
                    continue;
                }
                const i32 outer = measureGridItemOuterW(items[i]);
                if (outer > maxAuto)
                {
                    maxAuto = outer;
                }
            }
            colW[c] = maxAuto;
            fixedColSum += static_cast<i64>(colW[c]);
            if (tr.kind == GridTrackKind::Fr)
            {
                totalColFr += static_cast<u64>(ClampNonNegPx(tr.value));
            }
        }
        else if (tr.kind == GridTrackKind::Fr)
        {
            totalColFr += static_cast<u64>(ClampNonNegPx(tr.value));
        }
    }

    // Expand spanned intrinsic/auto columns if a multi-column item needs more width.
    for (u32 i = 0; i < itemCount; ++i)
    {
        const GridItemInfo& it = items[i];
        if (it.colSpan <= 1u)
        {
            continue;
        }
        u32 autoSpanCols = 0;
        i64 curSpanW = static_cast<i64>(colGap) * static_cast<i64>(it.colSpan - 1u);
        for (u32 k = 0; k < it.colSpan && (it.col + k) < numCols; ++k)
        {
            const u32 c = it.col + k;
            curSpanW += static_cast<i64>(colW[c]);
            if (isIntrinsicColTrack(c))
            {
                ++autoSpanCols;
            }
        }
        if (autoSpanCols == 0)
        {
            continue;
        }
        const i32 needW = measureGridItemOuterW(it);
        if (static_cast<i64>(needW) > curSpanW)
        {
            const i64 extra = static_cast<i64>(needW) - curSpanW;
            u32 autoIdx = 0;
            for (u32 k = 0; k < it.colSpan && (it.col + k) < numCols; ++k)
            {
                const u32 c = it.col + k;
                if (!isIntrinsicColTrack(c))
                {
                    continue;
                }
                const i64 share = (extra * static_cast<i64>(autoIdx + 1u)) / static_cast<i64>(autoSpanCols) -
                                  (extra * static_cast<i64>(autoIdx)) / static_cast<i64>(autoSpanCols);
                const i32 addPx = ClampNonNegPx(share);
                colW[c] = SatAdd(colW[c], addPx);
                fixedColSum += static_cast<i64>(addPx);
                ++autoIdx;
            }
        }
    }

    const i64 totalColGap = (numCols > 1) ? static_cast<i64>(colGap) * static_cast<i64>(numCols - 1u) : 0;
    if (!definiteW)
    {
        containerW = ClampMinMaxPx(ClampNonNegPx(fixedColSum + totalColGap), containerMinW, containerMaxW);
    }
    else if (totalColFr > 0)
    {
        const i64 remW = static_cast<i64>(containerW) - totalColGap - fixedColSum;
        if (remW > 0)
        {
            const u64 freeU = static_cast<u64>(ClampNonNegPx(remW));
            const u64 frDenom =
                (totalColFr < static_cast<u64>(kFlexFactorScale)) ? static_cast<u64>(kFlexFactorScale) : totalColFr;
            u64 accumNum = 0;
            for (u32 c = 0; c < numCols; ++c)
            {
                if (colTracks[c].kind != GridTrackKind::Fr)
                {
                    continue;
                }
                const u64 weight = static_cast<u64>(ClampNonNegPx(colTracks[c].value));
                const u64 prod = freeU * weight + accumNum;
                const u64 share = prod / frDenom;
                accumNum = prod % frDenom;
                colW[c] = ClampNonNegPx(static_cast<i64>(share));
            }
        }
    }

    i32 curX = 0;
    for (u32 c = 0; c < numCols; ++c)
    {
        colX[c] = curX;
        curX = SatAdd(curX, SatAdd(colW[c], colGap));
    }

    auto spanColWidth = [&](const GridItemInfo& it) -> i32
    {
        i32 w = 0;
        for (u32 k = 0; k < it.colSpan && (it.col + k) < numCols; ++k)
        {
            w = SatAdd(w, colW[it.col + k]);
            if (k + 1u < it.colSpan && (it.col + k + 1u) < numCols)
            {
                w = SatAdd(w, colGap);
            }
        }
        return w;
    };

    // Emit grid items at provisional (0, 0) with resolved (possibly spanned)
    // column widths so auto row heights can be measured accurately.
    for (u32 i = 0; i < itemCount; ++i)
    {
        GridItemInfo& it = items[i];
        const i32 cellW = spanColWidth(it);
        const i32 itemHChrome =
            SatAdd(SatAdd(it.mLeft, it.mRight), SatAdd(SatAdd(it.pLeft, it.pRight), SatAdd(it.bLeft, it.bRight)));
        const i32 itemVChrome =
            SatAdd(SatAdd(it.mTop, it.mBot), SatAdd(SatAdd(it.pTop, it.pBot), SatAdd(it.bTop, it.bBot)));

        i32 itemContentW = ClampNonNegPx(SatSub(cellW, itemHChrome));
        i32 forcedH = -1;
        if (!it.isAnonText)
        {
            const ComputedStyle& cs = *it.style;
            if (!cs.width.IsAuto())
            {
                itemContentW = ClampNonNegPx(ResolveLength(cs.width, cellW, itemContentW));
            }
            else if (it.autoML || it.autoMR)
            {
                const i32 availCellInner = itemContentW;
                const i32 intrW = MeasureNodeIntrinsicWidth(ctx, it.node, cs, availCellInner);
                itemContentW = ClampMinMaxPx(intrW, 0, availCellInner);
            }
            const i32 iminW = cs.minWidth.IsAuto() ? 0 : ClampNonNegPx(ResolveLength(cs.minWidth, cellW, 0));
            const i32 imaxW =
                cs.maxWidth.IsAuto() ? kMaxLayoutPx : ClampNonNegPx(ResolveLength(cs.maxWidth, cellW, kMaxLayoutPx));
            itemContentW = ClampMinMaxPx(itemContentW, iminW, imaxW);

            if (it.definiteH)
            {
                const i32 rawH = (cs.height.kind == LengthKind::Px)
                                     ? ClampNonNegPx(cs.height.value)
                                     : ClampNonNegPx(ResolvePercentPx(cs.height.value, containerH));
                forcedH = rawH;
            }
            else if (!it.autoMT && !it.autoMB)
            {
                bool allPxRows = true;
                i32 pxSum = 0;
                for (u32 k = 0; k < it.rowSpan; ++k)
                {
                    const u32 rr = it.row + k;
                    if (rr >= explicitRows || rowTracks[rr].kind != GridTrackKind::Px)
                    {
                        allPxRows = false;
                        break;
                    }
                    pxSum = SatAdd(pxSum, ClampNonNegPx(rowTracks[rr].value));
                    if (k + 1u < it.rowSpan)
                    {
                        pxSum = SatAdd(pxSum, rowGap);
                    }
                }
                if (allPxRows)
                {
                    forcedH = ClampNonNegPx(SatSub(pxSum, itemVChrome));
                }
            }
        }

        it.startItem = ctx.out->count;
        if (it.isAnonText)
        {
            const i32 endY = LayoutInlineSiblings(ctx, s, it.node, it.node->nextSibling, 0, itemContentW, 0, selfHref);
            it.measuredOuterW = itemContentW;
            it.measuredOuterH = ClampNonNegPx(endY);
        }
        else
        {
            const bool staticGridZ =
                (it.style != nullptr && it.style->hasZIndex && it.style->position == Position::Static);
            const i32 savedItemZ = ctx.currentElemZ;
            if (staticGridZ)
            {
                ctx.currentElemZ = it.style->zIndex;
            }
            ++ctx.depth;
            const BoxEmitResult br = LayoutBoxFixed(ctx, it.node, 0, 0, itemContentW, forcedH, cellW,
                                                    (definiteH ? containerH : -1), selfHref);
            --ctx.depth;
            ctx.currentElemZ = savedItemZ;
            it.bgSlot = br.bgSlot;
            it.borderSlot = br.borderSlot;
            it.measuredOuterW = SatAdd(br.contentW, itemHChrome);
            it.measuredOuterH = SatAdd(br.contentH, itemVChrome);
            it.endItem = ctx.out->count;
            if (staticGridZ)
            {
                // CSS Grid §5.4: a grid item with non-auto `z-index` creates a
                // stacking context even when `position: static`.
                u32 childStart = it.startItem;
                if (it.bgSlot != kNoDisplaySlot && it.bgSlot + 1u > childStart)
                {
                    childStart = it.bgSlot + 1u;
                }
                if (it.borderSlot != kNoDisplaySlot && it.borderSlot + 1u > childStart)
                {
                    childStart = it.borderSlot + 1u;
                }
                FinalizeStackingContext(ctx, it.startItem, childStart, it.endItem, it.style->zIndex);
            }
        }
        it.endItem = ctx.out->count;
        it.emitted = true;
    }

    // Row track sizing: explicit px, %, auto (max measured item height, single
    // row then multi-row span expansion), then fr.
    auto isIntrinsicRowTrack = [&](u32 r) -> bool
    {
        if (r >= explicitRows)
        {
            return true;
        }
        const GridTrackKind k = rowTracks[r].kind;
        return k == GridTrackKind::Auto || (!definiteH && (k == GridTrackKind::Fr || k == GridTrackKind::Percent));
    };

    u64 totalRowFr = 0;
    i64 fixedRowSum = 0;
    for (u32 r = 0; r < numRows; ++r)
    {
        const GridTrack tr = (r < explicitRows) ? rowTracks[r] : GridTrack{GridTrackKind::Auto, 0};
        rowH[r] = 0;
        if (tr.kind == GridTrackKind::Px)
        {
            rowH[r] = ClampNonNegPx(tr.value);
            fixedRowSum += static_cast<i64>(rowH[r]);
        }
        else if (tr.kind == GridTrackKind::Percent && definiteH)
        {
            rowH[r] = ClampNonNegPx(ResolvePercentPx(tr.value, containerH));
            fixedRowSum += static_cast<i64>(rowH[r]);
        }
        else if (tr.kind == GridTrackKind::Fr && definiteH)
        {
            totalRowFr += static_cast<u64>(ClampNonNegPx(tr.value));
        }
        else
        {
            i32 maxH = 0;
            for (u32 i = 0; i < itemCount; ++i)
            {
                if (items[i].row == r && items[i].rowSpan == 1u && items[i].measuredOuterH > maxH)
                {
                    maxH = items[i].measuredOuterH;
                }
            }
            rowH[r] = maxH;
            fixedRowSum += static_cast<i64>(rowH[r]);
        }
    }

    // Expand spanned auto/implicit rows if a `rowSpan > 1` item needs more height.
    for (u32 i = 0; i < itemCount; ++i)
    {
        const GridItemInfo& it = items[i];
        if (it.rowSpan <= 1u)
        {
            continue;
        }
        u32 autoSpanRows = 0;
        i64 curSpanH = static_cast<i64>(rowGap) * static_cast<i64>(it.rowSpan - 1u);
        for (u32 k = 0; k < it.rowSpan && (it.row + k) < numRows; ++k)
        {
            const u32 rr = it.row + k;
            curSpanH += static_cast<i64>(rowH[rr]);
            if (isIntrinsicRowTrack(rr))
            {
                ++autoSpanRows;
            }
        }
        if (autoSpanRows == 0 || static_cast<i64>(it.measuredOuterH) <= curSpanH)
        {
            continue;
        }
        const i64 extra = static_cast<i64>(it.measuredOuterH) - curSpanH;
        u32 autoIdx = 0;
        for (u32 k = 0; k < it.rowSpan && (it.row + k) < numRows; ++k)
        {
            const u32 rr = it.row + k;
            if (!isIntrinsicRowTrack(rr))
            {
                continue;
            }
            const i64 share = (extra * static_cast<i64>(autoIdx + 1u)) / static_cast<i64>(autoSpanRows) -
                              (extra * static_cast<i64>(autoIdx)) / static_cast<i64>(autoSpanRows);
            const i32 addPx = ClampNonNegPx(share);
            rowH[rr] = SatAdd(rowH[rr], addPx);
            fixedRowSum += static_cast<i64>(addPx);
            ++autoIdx;
        }
    }

    const i64 totalRowGap = (numRows > 1) ? static_cast<i64>(rowGap) * static_cast<i64>(numRows - 1u) : 0;
    if (definiteH && totalRowFr > 0)
    {
        const i64 remH = static_cast<i64>(containerH) - totalRowGap - fixedRowSum;
        if (remH > 0)
        {
            const u64 freeU = static_cast<u64>(ClampNonNegPx(remH));
            const u64 frDenom =
                (totalRowFr < static_cast<u64>(kFlexFactorScale)) ? static_cast<u64>(kFlexFactorScale) : totalRowFr;
            u64 accumNum = 0;
            for (u32 r = 0; r < numRows; ++r)
            {
                if (r >= explicitRows || rowTracks[r].kind != GridTrackKind::Fr)
                {
                    continue;
                }
                const u64 weight = static_cast<u64>(ClampNonNegPx(rowTracks[r].value));
                const u64 prod = freeU * weight + accumNum;
                const u64 share = prod / frDenom;
                accumNum = prod % frDenom;
                rowH[r] = ClampNonNegPx(static_cast<i64>(share));
            }
        }
    }

    i64 sumRowsH = totalRowGap;
    for (u32 r = 0; r < numRows; ++r)
    {
        sumRowsH += static_cast<i64>(rowH[r]);
    }
    if (!definiteH)
    {
        containerH = ClampMinMaxPx(ClampNonNegPx(sumRowsH), containerMinH, containerMaxH);
    }
    else if (s.hasAlignContent && s.alignContent == AlignContent::Stretch && numRows > 0)
    {
        const i64 freeStretchH = static_cast<i64>(containerH) - sumRowsH;
        if (freeStretchH > 0)
        {
            u32 autoRowCount = 0;
            for (u32 r = 0; r < numRows; ++r)
            {
                const bool isAutoRow = (r >= explicitRows || rowTracks[r].kind == GridTrackKind::Auto);
                if (isAutoRow)
                {
                    ++autoRowCount;
                }
            }
            if (autoRowCount > 0)
            {
                u32 autoIdx = 0;
                for (u32 r = 0; r < numRows; ++r)
                {
                    const bool isAutoRow = (r >= explicitRows || rowTracks[r].kind == GridTrackKind::Auto);
                    if (!isAutoRow)
                    {
                        continue;
                    }
                    const i64 share = (freeStretchH * static_cast<i64>(autoIdx + 1u)) / static_cast<i64>(autoRowCount) -
                                      (freeStretchH * static_cast<i64>(autoIdx)) / static_cast<i64>(autoRowCount);
                    rowH[r] = SatAdd(rowH[r], ClampNonNegPx(share));
                    ++autoIdx;
                }
                sumRowsH = static_cast<i64>(containerH);
            }
        }
    }

    const i64 freeRowsH = definiteH ? (static_cast<i64>(containerH) - sumRowsH) : 0;
    const AlignContent effGridAC = (definiteH && s.hasAlignContent) ? s.alignContent : AlignContent::FlexStart;
    i32 curY = 0;
    for (u32 r = 0; r < numRows; ++r)
    {
        const i64 extraY = GridAlignContentExtraBefore(effGridAC, freeRowsH, r, numRows);
        rowY[r] = ClampLayoutPx(static_cast<i64>(curY) + extraY);
        curY = SatAdd(curY, SatAdd(rowH[r], rowGap));
    }

    auto spanRowHeight = [&](const GridItemInfo& it) -> i32
    {
        i32 h = 0;
        for (u32 k = 0; k < it.rowSpan && (it.row + k) < numRows; ++k)
        {
            h = SatAdd(h, rowH[it.row + k]);
            if (k + 1u < it.rowSpan && (it.row + k + 1u) < numRows)
            {
                h = SatAdd(h, rowGap);
            }
        }
        return h;
    };

    // Stretch auto-height items to their (possibly spanned) row height (unless
    // vertical `margin: auto` absorbs free space) and translate every item to
    // its final cell origin (honoring horizontal and vertical `margin: auto`).
    for (u32 i = 0; i < itemCount; ++i)
    {
        const GridItemInfo& it = items[i];
        if (!it.emitted)
        {
            continue;
        }
        const i32 cellW = spanColWidth(it);
        const i32 cellH = spanRowHeight(it);
        if (!it.isAnonText && !it.definiteH && !it.autoMT && !it.autoMB)
        {
            const i32 oldPadH =
                ClampNonNegPx(SatSub(it.measuredOuterH, SatAdd(SatAdd(it.mTop, it.mBot), SatAdd(it.bTop, it.bBot))));
            const i32 targetBordH = ClampNonNegPx(SatSub(cellH, SatAdd(it.mTop, it.mBot)));
            const i32 targetPadH = ClampNonNegPx(SatSub(targetBordH, SatAdd(it.bTop, it.bBot)));
            if (it.bgSlot != kNoDisplaySlot && it.bgSlot < ctx.out->count &&
                ctx.out->items[it.bgSlot].rect.h < targetPadH)
            {
                ctx.out->items[it.bgSlot].rect.h = targetPadH;
            }
            if (it.borderSlot != kNoDisplaySlot && it.borderSlot < ctx.out->count &&
                ctx.out->items[it.borderSlot].rect.h < targetBordH)
            {
                ctx.out->items[it.borderSlot].rect.h = targetBordH;
            }
            if (targetPadH > oldPadH && it.style != nullptr &&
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
                    if (di.hasClip && di.clipRect.x == it.bLeft && di.clipRect.y == it.bTop && di.clipRect.h == oldPadH)
                    {
                        di.clipRect.h = targetPadH;
                    }
                }
            }
        }
        i32 autoOffX = 0;
        if (it.autoML || it.autoMR)
        {
            const i32 remX = SatSub(cellW, it.measuredOuterW);
            if (remX > 0)
            {
                if (it.autoML && it.autoMR)
                {
                    autoOffX = remX / 2;
                }
                else if (it.autoML)
                {
                    autoOffX = remX;
                }
            }
        }
        i32 autoOffY = 0;
        if (it.autoMT || it.autoMB)
        {
            const i32 remY = SatSub(cellH, it.measuredOuterH);
            if (remY > 0)
            {
                if (it.autoMT && it.autoMB)
                {
                    autoOffY = remY / 2;
                }
                else if (it.autoMT)
                {
                    autoOffY = remY;
                }
            }
        }
        const i32 dx = SatAdd(contentX, SatAdd(colX[it.col], SatAdd(it.mLeft, autoOffX)));
        const i32 dy = SatAdd(contentTop, SatAdd(rowY[it.row], SatAdd(it.mTop, autoOffY)));
        ShiftItemRange(ctx, it.startItem, it.endItem, dx, dy);
    }

    ctx.arena.Rewind(arenaMark);
    return finishGrid(containerW, containerH);
}

// =====================================================================
// HTML Table Layout (`<table>`, `<thead>`, `<tbody>`, `<tfoot>`, `<tr>`, `<td>`, `<th>`)
// =====================================================================

struct TableCellInfo
{
    const Node* node = nullptr;
    const ComputedStyle* style = nullptr;
    u32 row = 0;
    u32 col = 0;
    u32 colspan = 1;
    u32 rowspan = 1;
    i32 pTop = 0;
    i32 pRight = 0;
    i32 pBot = 0;
    i32 pLeft = 0;
    i32 bTop = 0;
    i32 bRight = 0;
    i32 bBot = 0;
    i32 bLeft = 0;
    i32 borderBoxH = 0;
    u32 startItem = 0;
    u32 endItem = 0;
    u32 bgSlot = kNoDisplaySlot;
    u32 borderSlot = kNoDisplaySlot;
};

BoxEmitResult LayoutTableCore(LayoutCtx& ctx, const Node* node, i32 borderX, i32 borderY, i32 forcedContentW,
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

    const i32 minW = s.minWidth.IsAuto() ? 0 : ClampNonNegPx(ResolveLength(s.minWidth, cbWidth, 0));
    const i32 maxW =
        s.maxWidth.IsAuto() ? kMaxLayoutPx : ClampNonNegPx(ResolveLength(s.maxWidth, cbWidth, kMaxLayoutPx));
    const i32 minH = (s.minHeight.kind == LengthKind::Px) ? ClampNonNegPx(s.minHeight.value) : 0;
    const i32 maxH = (s.maxHeight.kind == LengthKind::Px) ? ClampNonNegPx(s.maxHeight.value) : kMaxLayoutPx;

    const i32 hChrome = SatAdd(SatAdd(mLeft, mRight), SatAdd(SatAdd(pLeft, pRight), rb.Horizontal()));
    const i32 availW = ClampNonNegPx(SatSub(cbWidth, hChrome));

    i32 tableW = 0;
    bool definiteW = false;
    if (forcedContentW >= 0)
    {
        tableW = ClampNonNegPx(forcedContentW);
        definiteW = true;
    }
    else if (!s.width.IsAuto())
    {
        tableW = ClampMinMaxPx(ClampNonNegPx(ResolveLength(s.width, cbWidth, 0)), minW, maxW);
        definiteW = true;
    }

    i32 tableH = 0;
    bool definiteH = false;
    if (forcedContentH >= 0)
    {
        tableH = ClampNonNegPx(forcedContentH);
        definiteH = true;
    }
    else if (s.height.kind == LengthKind::Px)
    {
        tableH = ClampMinMaxPx(ClampNonNegPx(s.height.value), minH, maxH);
        definiteH = true;
    }
    else if (s.height.kind == LengthKind::Percent && cbHeight >= 0)
    {
        tableH = ClampMinMaxPx(ClampNonNegPx(ResolvePercentPx(s.height.value, cbHeight)), minH, maxH);
        definiteH = true;
    }

    const i32 contentX = SatAdd(SatAdd(borderX, rb.leftW), pLeft);
    const i32 contentTop = SatAdd(SatAdd(borderY, rb.topW), pTop);

    const u32 elemStart = ctx.out->count;
    const i32 savedElemZ = ctx.currentElemZ;
    const bool isPositioned = (s.position != Position::Static);
    if (isPositioned && s.hasZIndex)
    {
        ctx.currentElemZ = s.zIndex;
    }

    u32 bgSlot = kNoDisplaySlot;
    u32 borderSlot = kNoDisplaySlot;
    if (s.backgroundColor.a != 0)
    {
        DisplayItem bg;
        bg.cmd = DisplayCmd::FillRect;
        bg.color = s.backgroundColor;
        bg.href = selfHref;
        bg.hrefLen = selfHrefLen;
        bg.node = node;
        if (PushItem(ctx, bg))
        {
            bgSlot = ctx.out->count - 1;
        }
    }
    if (rb.HasAny())
    {
        DisplayItem bd;
        PopulateBorderItem(bd, rb);
        bd.href = selfHref;
        bd.hrefLen = selfHrefLen;
        bd.node = node;
        if (PushItem(ctx, bd))
        {
            borderSlot = ctx.out->count - 1;
        }
    }
    const u32 firstChildItem = ctx.out->count;

    const u32 savedFloatBase = ctx.floatBase;
    ctx.floatBase = ctx.floatCount;

    const u32 savedPosToken = ctx.posCbToken;
    u32 myPosToken = 0;
    if (isPositioned)
    {
        myPosToken = ctx.nextPosToken++;
        ctx.posCbToken = myPosToken;
    }

    const bool clipsOverflow = IsClippingOverflow(s.overflowX) || IsClippingOverflow(s.overflowY);

    auto finishTable = [&](i32 finalW, i32 finalH) -> BoxEmitResult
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

    const u32 arenaMark = ctx.arena.BytesUsed();
    constexpr u32 kMaxRows = 128u;
    constexpr u32 kMaxCells = 512u;

    // Count actual rows and cells up front so tight arenas only allocate what
    // this table needs (capped at kMaxRows / kMaxCells).
    u32 estRows = 0;
    u32 estCells = 0;
    auto countRowCells = [&](const Node* r)
    {
        for (const Node* c = r->firstChild; c != nullptr && estCells < kMaxCells; c = c->nextSibling)
        {
            if (c->kind != NodeKind::Element)
            {
                continue;
            }
            const ComputedStyle* cs = StyleOf(ctx, c);
            if (cs == nullptr || cs->display == Display::None)
            {
                continue;
            }
            if (IsTableCellNode(ctx, c))
            {
                ++estCells;
            }
        }
    };
    for (const Node* c = node->firstChild; c != nullptr && estRows < kMaxRows; c = c->nextSibling)
    {
        const TableSectionRole role = ClassifyTableChild(ctx, c);
        if (role == TableSectionRole::Header || role == TableSectionRole::Body || role == TableSectionRole::Footer)
        {
            for (const Node* r = c->firstChild; r != nullptr && estRows < kMaxRows; r = r->nextSibling)
            {
                if (ClassifyTableChild(ctx, r) == TableSectionRole::Row)
                {
                    ++estRows;
                    countRowCells(r);
                }
            }
        }
        else if (role == TableSectionRole::Row)
        {
            ++estRows;
            countRowCells(c);
        }
    }
    if (estRows == 0 || estCells == 0)
    {
        return finishTable(definiteW ? tableW : ClampMinMaxPx(0, minW, maxW),
                           definiteH ? tableH : ClampMinMaxPx(0, minH, maxH));
    }

    const Node** rowNodes = ArenaArray<const Node*>(ctx.arena, estRows);
    TableCellInfo* cells = ArenaArray<TableCellInfo>(ctx.arena, estCells);
    if (rowNodes == nullptr || cells == nullptr)
    {
        ctx.arena.Rewind(arenaMark);
        return finishTable(definiteW ? tableW : ClampMinMaxPx(0, minW, maxW),
                           definiteH ? tableH : ClampMinMaxPx(0, minH, maxH));
    }

    // Collect rows in CSS visual section order: <thead>, then <tbody> / direct
    // <tr>, then <tfoot>.
    u32 numRows = 0;
    auto collectRowsInSection = [&](const Node* sec)
    {
        for (const Node* r = sec->firstChild; r != nullptr && numRows < estRows; r = r->nextSibling)
        {
            if (ClassifyTableChild(ctx, r) == TableSectionRole::Row)
            {
                rowNodes[numRows++] = r;
            }
        }
    };

    // Pass 1: header sections (`thead` or `display: table-header-group`)
    for (const Node* c = node->firstChild; c != nullptr && numRows < estRows; c = c->nextSibling)
    {
        if (ClassifyTableChild(ctx, c) == TableSectionRole::Header)
        {
            collectRowsInSection(c);
        }
    }
    // Pass 2: body sections (`tbody` / `table-row-group`) and direct `<tr>`
    for (const Node* c = node->firstChild; c != nullptr && numRows < estRows; c = c->nextSibling)
    {
        const TableSectionRole role = ClassifyTableChild(ctx, c);
        if (role == TableSectionRole::Body)
        {
            collectRowsInSection(c);
        }
        else if (role == TableSectionRole::Row)
        {
            rowNodes[numRows++] = c;
        }
    }
    // Pass 3: footer sections (`tfoot` or `display: table-footer-group`)
    for (const Node* c = node->firstChild; c != nullptr && numRows < estRows; c = c->nextSibling)
    {
        if (ClassifyTableChild(ctx, c) == TableSectionRole::Footer)
        {
            collectRowsInSection(c);
        }
    }

    // Collect cells across all rows and compute column count honoring both
    // `colspan` and `rowspan` via an arena-backed occupancy grid.
    u8* occupied = (numRows > 0u) ? ArenaArray<u8>(ctx.arena, numRows * kMaxGridTracks) : nullptr;
    u32 cellCount = 0;
    u32 numCols = 0;
    for (u32 r = 0; r < numRows; ++r)
    {
        u32 colCursor = 0;
        for (const Node* c = rowNodes[r]->firstChild; c != nullptr && cellCount < estCells; c = c->nextSibling)
        {
            if (c->kind != NodeKind::Element)
            {
                continue;
            }
            const ComputedStyle* cs = StyleOf(ctx, c);
            if (cs == nullptr || cs->display == Display::None)
            {
                continue;
            }
            if (!IsTableCellNode(ctx, c))
            {
                continue;
            }
            while (colCursor < kMaxGridTracks && occupied != nullptr && occupied[r * kMaxGridTracks + colCursor] != 0u)
            {
                ++colCursor;
            }
            if (colCursor >= kMaxGridTracks)
            {
                break;
            }
            u32 span = ParseColspanAttr(c);
            if (colCursor + span > kMaxGridTracks)
            {
                span = kMaxGridTracks - colCursor;
            }
            const u32 remRows = numRows - r;
            u32 rspan = (occupied != nullptr) ? ParseRowspanAttr(c, remRows) : 1u;
            if (rspan > remRows)
            {
                rspan = remRows;
            }
            if (occupied != nullptr)
            {
                for (u32 dr = 0; dr < rspan; ++dr)
                {
                    for (u32 dc = 0; dc < span; ++dc)
                    {
                        occupied[(r + dr) * kMaxGridTracks + (colCursor + dc)] = 1u;
                    }
                }
            }
            TableCellInfo& ci = cells[cellCount++];
            ci.node = c;
            ci.style = cs;
            ci.row = r;
            ci.col = colCursor;
            ci.colspan = span;
            ci.rowspan = rspan;
            const i32 basisW = definiteW ? tableW : availW;
            ci.pTop = PaddingPx(cs->padding.top, basisW);
            ci.pRight = PaddingPx(cs->padding.right, basisW);
            ci.pBot = PaddingPx(cs->padding.bottom, basisW);
            ci.pLeft = PaddingPx(cs->padding.left, basisW);
            const ResolvedBorders crb = ResolveBorders(*cs);
            ci.bTop = crb.topW;
            ci.bRight = crb.rightW;
            ci.bBot = crb.bottomW;
            ci.bLeft = crb.leftW;

            colCursor += span;
            if (colCursor > numCols)
            {
                numCols = colCursor;
            }
        }
    }

    if (numRows == 0 || numCols == 0 || cellCount == 0)
    {
        ctx.arena.Rewind(arenaMark);
        return finishTable(definiteW ? tableW : ClampMinMaxPx(0, minW, maxW),
                           definiteH ? tableH : ClampMinMaxPx(0, minH, maxH));
    }

    i32* colW = ArenaArray<i32>(ctx.arena, numCols);
    i32* colX = ArenaArray<i32>(ctx.arena, numCols);
    if (colW == nullptr || colX == nullptr)
    {
        ctx.arena.Rewind(arenaMark);
        return finishTable(definiteW ? tableW : ClampMinMaxPx(0, minW, maxW),
                           definiteH ? tableH : ClampMinMaxPx(0, minH, maxH));
    }
    for (u32 c = 0; c < numCols; ++c)
    {
        colW[c] = 0;
    }

    const i32 colSpacing = (s.columnGap.kind == LengthKind::Px) ? ClampNonNegPx(s.columnGap.value) : 0;
    const i32 rowSpacing = (s.rowGap.kind == LengthKind::Px) ? ClampNonNegPx(s.rowGap.value) : 0;

    auto measureCellOuterW = [&](const TableCellInfo& ci) -> i32
    {
        const ComputedStyle& cs = *ci.style;
        const i32 chrome = SatAdd(SatAdd(ci.pLeft, ci.pRight), SatAdd(ci.bLeft, ci.bRight));
        if (cs.width.kind == LengthKind::Px)
        {
            return SatAdd(ClampNonNegPx(cs.width.value), chrome);
        }
        if (cs.width.kind == LengthKind::Percent && definiteW)
        {
            return SatAdd(ClampNonNegPx(ResolvePercentPx(cs.width.value, tableW)), chrome);
        }
        const i32 intrinsic = MeasureNodeIntrinsicWidth(ctx, ci.node, cs, definiteW ? tableW : availW);
        return SatAdd(intrinsic, chrome);
    };

    // Pass 1: size columns from single-column cells (`colspan == 1`).
    for (u32 i = 0; i < cellCount; ++i)
    {
        if (cells[i].colspan == 1)
        {
            const i32 w = measureCellOuterW(cells[i]);
            if (w > colW[cells[i].col])
            {
                colW[cells[i].col] = w;
            }
        }
    }

    // Pass 2: expand spanned columns if a `colspan > 1` cell needs more width.
    for (u32 i = 0; i < cellCount; ++i)
    {
        if (cells[i].colspan > 1)
        {
            const u32 c0 = cells[i].col;
            const u32 span = cells[i].colspan;
            i64 sumSpan = static_cast<i64>(colSpacing) * static_cast<i64>(span - 1u);
            for (u32 k = 0; k < span; ++k)
            {
                sumSpan += static_cast<i64>(colW[c0 + k]);
            }
            const i32 need = measureCellOuterW(cells[i]);
            if (static_cast<i64>(need) > sumSpan)
            {
                const i64 extra = static_cast<i64>(need) - sumSpan;
                for (u32 k = 0; k < span; ++k)
                {
                    const i64 share = (extra * static_cast<i64>(k + 1u)) / static_cast<i64>(span) -
                                      (extra * static_cast<i64>(k)) / static_cast<i64>(span);
                    colW[c0 + k] = SatAdd(colW[c0 + k], ClampNonNegPx(share));
                }
            }
        }
    }

    // Reconcile column widths against definite table width or available width.
    const i64 totalSpacing = (numCols > 1) ? static_cast<i64>(colSpacing) * static_cast<i64>(numCols - 1u) : 0;
    i64 sumCols = 0;
    for (u32 c = 0; c < numCols; ++c)
    {
        sumCols += static_cast<i64>(colW[c]);
    }
    if (definiteW)
    {
        const i64 target = static_cast<i64>(tableW) - totalSpacing;
        if (target > 0 && sumCols != target)
        {
            if (sumCols == 0)
            {
                for (u32 c = 0; c < numCols; ++c)
                {
                    const i64 share = (target * static_cast<i64>(c + 1u)) / static_cast<i64>(numCols) -
                                      (target * static_cast<i64>(c)) / static_cast<i64>(numCols);
                    colW[c] = ClampNonNegPx(share);
                }
            }
            else if (sumCols < target)
            {
                const i64 extra = target - sumCols;
                for (u32 c = 0; c < numCols; ++c)
                {
                    const i64 share = (extra * static_cast<i64>(c + 1u)) / static_cast<i64>(numCols) -
                                      (extra * static_cast<i64>(c)) / static_cast<i64>(numCols);
                    colW[c] = SatAdd(colW[c], ClampNonNegPx(share));
                }
            }
            else
            {
                const u64 targetU = static_cast<u64>(target);
                const u64 sumU = static_cast<u64>(sumCols);
                u64 accumNum = 0;
                for (u32 c = 0; c < numCols; ++c)
                {
                    const u64 prod = targetU * static_cast<u64>(colW[c]) + accumNum;
                    const u64 scaled = prod / sumU;
                    accumNum = prod % sumU;
                    colW[c] = ClampNonNegPx(static_cast<i64>(scaled));
                }
            }
        }
    }
    else
    {
        const i64 maxAvailCols = static_cast<i64>(availW) - totalSpacing;
        if (maxAvailCols > 0 && sumCols > maxAvailCols)
        {
            const u64 targetU = static_cast<u64>(maxAvailCols);
            const u64 sumU = static_cast<u64>(sumCols);
            u64 accumNum = 0;
            for (u32 c = 0; c < numCols; ++c)
            {
                const u64 prod = targetU * static_cast<u64>(colW[c]) + accumNum;
                const u64 scaled = prod / sumU;
                accumNum = prod % sumU;
                colW[c] = ClampNonNegPx(static_cast<i64>(scaled));
            }
            sumCols = maxAvailCols;
        }
        tableW = ClampMinMaxPx(ClampNonNegPx(sumCols + totalSpacing), minW, maxW);
    }

    i32 curX = 0;
    for (u32 c = 0; c < numCols; ++c)
    {
        colX[c] = curX;
        curX = SatAdd(curX, SatAdd(colW[c], colSpacing));
    }

    // Allocate per-row geometry & background/border slot arrays.
    i32* rowH = ArenaArray<i32>(ctx.arena, numRows);
    i32* rowY = ArenaArray<i32>(ctx.arena, numRows);
    u32* rowBgSlots = ArenaArray<u32>(ctx.arena, numRows);
    u32* rowBorderSlots = ArenaArray<u32>(ctx.arena, numRows);
    if (rowH == nullptr || rowY == nullptr || rowBgSlots == nullptr || rowBorderSlots == nullptr)
    {
        ctx.arena.Rewind(arenaMark);
        return finishTable(definiteW ? tableW : ClampMinMaxPx(0, minW, maxW),
                           definiteH ? tableH : ClampMinMaxPx(0, minH, maxH));
    }

    // Pass A0: reserve all row backgrounds/borders BEFORE cells (CSS2 §17.5.1
    // table layer order so a `rowspan` cell from row r is never overdrawn by
    // row r+1's background) and seed explicit row heights.
    for (u32 r = 0; r < numRows; ++r)
    {
        const Node* rowNode = rowNodes[r];
        const ComputedStyle* rcs = StyleOf(ctx, rowNode);
        rowBgSlots[r] = kNoDisplaySlot;
        rowBorderSlots[r] = kNoDisplaySlot;
        rowH[r] = (rcs != nullptr && rcs->height.kind == LengthKind::Px) ? ClampNonNegPx(rcs->height.value) : 0;
        if (rcs != nullptr)
        {
            if (rcs->backgroundColor.a != 0)
            {
                DisplayItem rbg;
                rbg.cmd = DisplayCmd::FillRect;
                rbg.color = rcs->backgroundColor;
                rbg.href = selfHref;
                rbg.hrefLen = selfHrefLen;
                rbg.node = rowNode;
                if (PushItem(ctx, rbg))
                {
                    rowBgSlots[r] = ctx.out->count - 1;
                }
            }
            const ResolvedBorders rrb = ResolveBorders(*rcs);
            if (rrb.HasAny())
            {
                DisplayItem rbd;
                PopulateBorderItem(rbd, rrb);
                rbd.href = selfHref;
                rbd.hrefLen = selfHrefLen;
                rbd.node = rowNode;
                if (PushItem(ctx, rbd))
                {
                    rowBorderSlots[r] = ctx.out->count - 1;
                }
            }
        }
    }

    // Pass A1: lay out all cells at provisional (0, 0) in visual row order and
    // record single-row cell contributions to `rowH[]`.
    for (u32 r = 0; r < numRows; ++r)
    {
        for (u32 i = 0; i < cellCount; ++i)
        {
            if (cells[i].row != r)
            {
                continue;
            }
            TableCellInfo& ci = cells[i];
            i32 spanW = 0;
            for (u32 k = 0; k < ci.colspan; ++k)
            {
                spanW = SatAdd(spanW, colW[ci.col + k]);
                if (k + 1 < ci.colspan)
                {
                    spanW = SatAdd(spanW, colSpacing);
                }
            }
            const i32 cellHChrome = SatAdd(SatAdd(ci.pLeft, ci.pRight), SatAdd(ci.bLeft, ci.bRight));
            const i32 cellVChrome = SatAdd(SatAdd(ci.pTop, ci.pBot), SatAdd(ci.bTop, ci.bBot));
            const i32 cellContentW = ClampNonNegPx(SatSub(spanW, cellHChrome));
            const i32 forcedCellH =
                (ci.style->height.kind == LengthKind::Px) ? ClampNonNegPx(ci.style->height.value) : -1;

            ci.startItem = ctx.out->count;
            ++ctx.depth;
            const BoxEmitResult br = LayoutBoxFixed(ctx, ci.node, 0, 0, cellContentW, forcedCellH, spanW, -1, selfHref);
            --ctx.depth;
            ci.endItem = ctx.out->count;
            ci.bgSlot = br.bgSlot;
            ci.borderSlot = br.borderSlot;
            ci.borderBoxH = SatAdd(br.contentH, cellVChrome);
            if (ci.rowspan == 1u && ci.borderBoxH > rowH[r])
            {
                rowH[r] = ci.borderBoxH;
            }
        }
    }

    // Pass B: expand spanned rows evenly whenever a `rowspan > 1` cell needs
    // more vertical space than the sum of its spanned rows + inter-row spacing.
    for (u32 i = 0; i < cellCount; ++i)
    {
        const TableCellInfo& ci = cells[i];
        if (ci.rowspan <= 1u)
        {
            continue;
        }
        i64 sumSpanH = static_cast<i64>(rowSpacing) * static_cast<i64>(ci.rowspan - 1u);
        for (u32 k = 0; k < ci.rowspan; ++k)
        {
            sumSpanH += static_cast<i64>(rowH[ci.row + k]);
        }
        if (static_cast<i64>(ci.borderBoxH) > sumSpanH)
        {
            const i64 extra = static_cast<i64>(ci.borderBoxH) - sumSpanH;
            for (u32 k = 0; k < ci.rowspan; ++k)
            {
                const i64 share = (extra * static_cast<i64>(k + 1u)) / static_cast<i64>(ci.rowspan) -
                                  (extra * static_cast<i64>(k)) / static_cast<i64>(ci.rowspan);
                rowH[ci.row + k] = SatAdd(rowH[ci.row + k], ClampNonNegPx(share));
            }
        }
    }

    // Pass C: compute final `rowY[]`, backfill row backgrounds/borders, stretch
    // cells to their full spanned height, and shift cells into final position.
    i32 curY = 0;
    for (u32 r = 0; r < numRows; ++r)
    {
        rowY[r] = curY;
        if (rowBgSlots[r] != kNoDisplaySlot && rowBgSlots[r] < ctx.out->count)
        {
            ctx.out->items[rowBgSlots[r]].rect = Rect{contentX, SatAdd(contentTop, curY), tableW, rowH[r]};
        }
        if (rowBorderSlots[r] != kNoDisplaySlot && rowBorderSlots[r] < ctx.out->count)
        {
            ctx.out->items[rowBorderSlots[r]].rect = Rect{contentX, SatAdd(contentTop, curY), tableW, rowH[r]};
        }
        curY = SatAdd(curY, rowH[r]);
        if (r + 1 < numRows)
        {
            curY = SatAdd(curY, rowSpacing);
        }
    }

    for (u32 i = 0; i < cellCount; ++i)
    {
        const TableCellInfo& ci = cells[i];
        i32 spanH = 0;
        for (u32 k = 0; k < ci.rowspan; ++k)
        {
            spanH = SatAdd(spanH, rowH[ci.row + k]);
            if (k + 1 < ci.rowspan)
            {
                spanH = SatAdd(spanH, rowSpacing);
            }
        }
        if (ci.borderBoxH < spanH)
        {
            const i32 padH = ClampNonNegPx(SatSub(spanH, SatAdd(ci.bTop, ci.bBot)));
            if (ci.bgSlot != kNoDisplaySlot && ci.bgSlot < ctx.out->count)
            {
                ctx.out->items[ci.bgSlot].rect.h = padH;
            }
            if (ci.borderSlot != kNoDisplaySlot && ci.borderSlot < ctx.out->count)
            {
                ctx.out->items[ci.borderSlot].rect.h = spanH;
            }
        }
        ShiftItemRange(ctx, ci.startItem, ci.endItem, SatAdd(contentX, colX[ci.col]), SatAdd(contentTop, rowY[ci.row]));
    }

    const i32 finalH = definiteH ? tableH : ClampMinMaxPx(ClampNonNegPx(curY), minH, maxH);
    ctx.arena.Rewind(arenaMark);
    return finishTable(tableW, finalH);
}

} // namespace

BoxEmitResult LayoutGridBoxFixed(LayoutCtx& ctx, const Node* node, i32 borderX, i32 borderY, i32 forcedContentW,
                                 i32 forcedContentH, i32 cbWidth, i32 cbHeight, const char* linkHref)
{
    return LayoutGridCore(ctx, node, borderX, borderY, forcedContentW, forcedContentH, cbWidth, cbHeight, linkHref);
}

i32 LayoutGridContainer(LayoutCtx& ctx, const Node* node, i32 cbX, i32 cbWidth, i32 originY, const char* linkHref,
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

    const i32 incomingTop = CollapseMargins(*carryMargin, mTop);
    const bool hasAutoHoriz = s.margin.left.IsAuto() || s.margin.right.IsAuto();
    const i32 initLeft = hasAutoHoriz ? 0 : EdgePx(s.margin.left, cbWidth);
    const i32 borderX = SatAdd(cbX, initLeft);
    const i32 borderY = SatAdd(originY, incomingTop);

    const u32 startItem = ctx.out->count;
    const BoxEmitResult box = LayoutGridCore(ctx, node, borderX, borderY, -1, -1, cbWidth, -1, linkHref);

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

BoxEmitResult LayoutTableBoxFixed(LayoutCtx& ctx, const Node* node, i32 borderX, i32 borderY, i32 forcedContentW,
                                  i32 forcedContentH, i32 cbWidth, i32 cbHeight, const char* linkHref)
{
    return LayoutTableCore(ctx, node, borderX, borderY, forcedContentW, forcedContentH, cbWidth, cbHeight, linkHref);
}

i32 LayoutTableContainer(LayoutCtx& ctx, const Node* node, i32 cbX, i32 cbWidth, i32 originY, const char* linkHref,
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

    const i32 incomingTop = CollapseMargins(*carryMargin, mTop);
    const bool hasAutoHoriz = s.margin.left.IsAuto() || s.margin.right.IsAuto();
    const i32 initLeft = hasAutoHoriz ? 0 : EdgePx(s.margin.left, cbWidth);
    const i32 borderX = SatAdd(cbX, initLeft);
    const i32 borderY = SatAdd(originY, incomingTop);

    const u32 startItem = ctx.out->count;
    const BoxEmitResult box = LayoutTableCore(ctx, node, borderX, borderY, -1, -1, cbWidth, -1, linkHref);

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

DisplayList* LayoutDocument(const Node* doc, const StyleMap& styles, u32 viewportW, const TextMetrics& metrics,
                            Arena& arena)
{
    return LayoutDocument(doc, styles, viewportW, 0u, metrics, arena);
}

DisplayList* LayoutDocument(const Node* doc, const StyleMap& styles, u32 viewportW, u32 viewportH,
                            const TextMetrics& metrics, Arena& arena)
{
    DisplayList* list = ArenaNew<DisplayList>(arena);
    if (list == nullptr)
    {
        return nullptr;
    }
    // Display-list capacity: bounded by the styled node count (a couple
    // of commands per element plus inline runs). Cap to 4096 items, reserve
    // working headroom in tight arenas, and halve-fallback if the arena cannot
    // fit the initial estimate instead of silently producing an empty list.
    constexpr u32 kCmdsPerNode = 6;
    constexpr u32 kMaxDisplayItems = 4096;
    const u64 rawCap = (static_cast<u64>(styles.count) + 1ull) * static_cast<u64>(kCmdsPerNode);
    u32 cap = (rawCap > static_cast<u64>(kMaxDisplayItems)) ? kMaxDisplayItems : static_cast<u32>(rawCap);
    if (cap < 64)
    {
        cap = 64;
    }
    const u32 availBytes = (arena.Capacity() > arena.BytesUsed()) ? (arena.Capacity() - arena.BytesUsed()) : 0u;
    const u32 reserveBytes = (availBytes / 2u < 32768u) ? (availBytes / 2u) : 32768u;
    const u32 budgetBytes = (availBytes > reserveBytes) ? (availBytes - reserveBytes) : availBytes;
    while (cap > 64u && static_cast<u64>(cap) * static_cast<u64>(sizeof(DisplayItem)) > static_cast<u64>(budgetBytes))
    {
        cap /= 2u;
    }
    list->items = nullptr;
    list->count = 0;
    list->cap = 0;
    while (cap >= 8u && list->items == nullptr)
    {
        list->items = ArenaArray<DisplayItem>(arena, cap);
        if (list->items != nullptr)
        {
            list->cap = cap;
            break;
        }
        cap /= 2u;
    }

    if (doc == nullptr)
    {
        return list;
    }

    const i32 clampedViewportW = layout_detail::ClampNonNegPx(static_cast<i64>(viewportW));
    layout_detail::LayoutCtx ctx{styles, metrics, list, arena};
    ctx.viewportW = clampedViewportW;
    ctx.viewportH = (viewportH != 0u) ? layout_detail::ClampNonNegPx(static_cast<i64>(viewportH))
                                      : layout_detail::kDefaultViewportH;

    // Transient layout side tables (z-index sort keys, BFC floats, deferred
    // positioned queue): allocated above a rewind mark so they do not bloat
    // the caller's arena after LayoutDocument returns.
    const u32 sideMark = arena.BytesUsed();
    if (list->cap > 0)
    {
        ctx.zKeys = ArenaArray<i32>(arena, list->cap);
    }
    ctx.floats = ArenaArray<layout_detail::FloatBox>(arena, layout_detail::kMaxActiveFloats);
    ctx.floatCap = (ctx.floats != nullptr) ? layout_detail::kMaxActiveFloats : 0;
    ctx.pendingPos = ArenaArray<layout_detail::PendingPositioned>(arena, layout_detail::kMaxPendingPositioned);
    ctx.pendingPosCap = (ctx.pendingPos != nullptr) ? layout_detail::kMaxPendingPositioned : 0;

    // The Document root has no box; lay its element children out as block
    // boxes filling the viewport, stacked vertically from y=0.
    i32 y = 0;
    i32 carry = 0;
    for (const Node* c = doc->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Element)
        {
            y = layout_detail::LayoutBlock(ctx, c, 0, clampedViewportW, y, /*linkHref=*/nullptr, &carry);
        }
    }

    // Drain root-level `position: absolute` and all `position: fixed` boxes
    // against the viewport (escaping any ancestor `overflow` clip).
    layout_detail::DrainPositionedFor(ctx, 0u, Rect{0, 0, clampedViewportW, ctx.viewportH});

    // Sort root stacking context into exact `z-index` paint order (stable).
    layout_detail::StableSortRangeByZ(ctx, 0, list->count);

    arena.Rewind(sideMark);
    return list;
}

} // namespace duetos::web
