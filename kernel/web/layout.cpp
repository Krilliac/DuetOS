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
 * one-level parent-child collapse-through hoisting, inline-box DECORATION
 * splitting (split fragments don't re-draw the inline element's
 * border/padding), floats, positioning — see layout.h.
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
// Block / inline-block / flex / inline-flex displays and a bare <img> count
// as block-level for box generation; text nodes and inline elements do not.
// display:none and unstyled elements are neither (they contribute no box).
// Returns false for non-element nodes (text/comment) — those are inline-level.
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
    if (cs->display == Display::Block || cs->display == Display::InlineBlock || IsFlexDisplay(cs->display))
    {
        return true;
    }
    return c->tag != nullptr && duetos::core::StrEqual(c->tag, "img");
}

namespace
{

// Does inline-level element `node`'s subtree TRANSITIVELY contain a
// block-level box? Per CSS box generation, a block box nested inside an
// inline box forces the inline box to be split around the block (the
// "block-in-inline" case). This predicate lets the parent's
// formatting-context decision treat such an inline child as
// block-breaking even though the child itself is inline-level. Skips
// display:none subtrees (they generate no box).
//
// Recursion is bounded by the shared native-stack guard (web/stack_guard.h),
// NOT by Arena::kMaxNodes as this comment used to claim: 4096 frames were
// never going to fit a 128 KiB kstack-arena slot, and JS appendChild can
// build a chain that deep (the HTML parser's 256-level Builder::kMaxDepth,
// which is what actually held in practice, does not bound the DOM).
// GAP: below the guard the predicate reports "no block descendant", so a
// pathologically deep inline nest lays out without the block-in-inline
// split — a visual degradation, never a fault.
bool ContainsBlockDescendant(const LayoutCtx& ctx, const Node* node, u32 depth)
{
    if (depth >= kWebMaxWalkDepth || WebStackExhausted())
    {
        return false;
    }
    for (const Node* c = node->firstChild; c != nullptr; c = c->nextSibling)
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
        if (IsBlockLevelChild(ctx, c))
        {
            return true;
        }
        // Recurse only through inline-level element children.
        if (ContainsBlockDescendant(ctx, c, depth + 1))
        {
            return true;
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
    return ContainsBlockDescendant(ctx, c, 0);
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
                if (cs == nullptr || cs->display == Display::None)
                {
                    continue; // generates no box; not the first in-flow child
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

// Emit an <img> ImageBox sized by width/height style (default placeholder
// otherwise). Returns the box height consumed. `linkHref` (when non-null)
// tags the box so an <a href><img></a> is hit-testable as a link.
i32 LayoutImage(LayoutCtx& ctx, const Node* node, const ComputedStyle& s, i32 x, i32 cbWidth, i32 y,
                const char* linkHref)
{
    const i32 w = ResolveLength(s.width, cbWidth, kDefaultImgW);
    const i32 h = ResolveLength(s.height, 0, kDefaultImgH);
    DisplayItem it;
    it.cmd = DisplayCmd::ImageBox;
    it.rect.x = x;
    it.rect.y = y;
    it.rect.w = (w > 0) ? w : kDefaultImgW;
    it.rect.h = (h > 0) ? h : kDefaultImgH;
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
    ctx.out->Push(it);
    return it.rect.h;
}

} // namespace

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
i32 LayoutBlock(LayoutCtx& ctx, const Node* node, i32 cbX, i32 cbWidth, i32 originY, const char* linkHref,
                i32* carryMargin)
{
    // Native-stack guard for the LayoutBlock <-> LayoutBlockInInline mutual
    // recursion, which descends once per DOM level with a large frame. Tree
    // depth is bounded only by Arena::kMaxNodes (4096) — reachable via JS
    // appendChild — so without this a page can walk into the kstack guard
    // page. GAP: a subtree below the guard generates no boxes (it lays out
    // as empty) rather than faulting the box.
    if (ctx.depth >= kWebMaxWalkDepth || WebStackExhausted())
    {
        return originY;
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
    if (IsFlexDisplay(s.display))
    {
        return LayoutFlexContainer(ctx, node, cbX, cbWidth, originY, linkHref, carryMargin);
    }

    // An <a href> at block level becomes the active link for this box and
    // everything it contains; non-anchor blocks keep the inherited link so
    // a block wrapped by an ancestor anchor stays a link surface.
    const char* selfHref = AnchorHref(node);
    if (selfHref == nullptr)
    {
        selfHref = linkHref;
    }

    // <img> as a block-level box.
    if (node->tag != nullptr && duetos::core::StrEqual(node->tag, "img"))
    {
        const i32 mTop = EdgePx(s.margin.top, cbWidth);
        const i32 mBot = EdgePx(s.margin.bottom, cbWidth);
        const i32 mLeft = EdgePx(s.margin.left, cbWidth);
        // Collapse the carried bottom margin of the previous sibling with
        // this box's top margin; advance the top edge by the collapsed gap.
        const i32 topGap = CollapseMargins(*carryMargin, mTop);
        const i32 imgY = SatAdd(originY, topGap);
        const i32 h = LayoutImage(ctx, node, s, SatAdd(cbX, mLeft), cbWidth, imgY, selfHref);
        *carryMargin = mBot;    // carry this box's bottom margin to the next sibling
        return SatAdd(imgY, h); // bottom border edge (no border on <img>)
    }

    // Box metrics, resolved against the containing block width.
    const i32 mTop = EdgePx(s.margin.top, cbWidth);
    const i32 mRight = EdgePx(s.margin.right, cbWidth);
    const i32 mBot = EdgePx(s.margin.bottom, cbWidth);
    const i32 mLeft = EdgePx(s.margin.left, cbWidth);
    const i32 pTop = PaddingPx(s.padding.top, cbWidth);
    const i32 pRight = PaddingPx(s.padding.right, cbWidth);
    const i32 pBot = PaddingPx(s.padding.bottom, cbWidth);
    const i32 pLeft = PaddingPx(s.padding.left, cbWidth);
    const i32 bw = (s.border.style != BorderStyle::None && s.border.width > 0) ? ClampNonNegPx(s.border.width) : 0;

    // Resolved content width: explicit width:px/% wins, else fill the
    // containing block minus own horizontal box metrics ("auto"), then apply
    // min-width / max-width clamping.
    const i32 hChrome = SatAdd(SatAdd(mLeft, mRight), SatAdd(SatAdd(pLeft, pRight), SatAdd(bw, bw)));
    const i32 autoContentW = ClampNonNegPx(SatSub(cbWidth, hChrome));
    i32 contentW = ClampNonNegPx(ResolveLength(s.width, cbWidth, autoContentW));
    const i32 minW = s.minWidth.IsAuto() ? 0 : ClampNonNegPx(ResolveLength(s.minWidth, cbWidth, 0));
    const i32 maxW =
        s.maxWidth.IsAuto() ? kMaxLayoutPx : ClampNonNegPx(ResolveLength(s.maxWidth, cbWidth, kMaxLayoutPx));
    contentW = ClampMinMaxPx(contentW, minW, maxW);

    // Whether each vertical edge is "open" for parent-child collapsing: a
    // zero border AND zero padding on that edge means nothing separates the
    // parent's margin from its first/last in-flow child's margin, so they
    // collapse through (CSS2 §8.3.1). Top openness lets this box's top margin
    // collapse with its first child's; bottom openness lets the last child's
    // bottom margin collapse out through this box.
    const bool topEdgeOpen = (bw == 0 && pTop == 0);
    const bool botEdgeOpen = (bw == 0 && pBot == 0);

    // Formatting context: a block context (has block-level children) collapses
    // its top margin THROUGH into its first block child when the top edge is
    // open, so we defer this box's top offset and let the child carry resolve
    // it. An inline context (text / inline children only) does not collapse
    // its top margin through its line content, so it keeps `incomingTop` as a
    // plain offset. Computed up front because it drives the provisional
    // border-box top.
    const bool hasBlockCtx = HasBlockChild(ctx, node);

    // Border-box + content-box top-left. The top margin collapses with the
    // carried bottom margin of the preceding in-flow sibling (CSS2 §8.3.1):
    // the gap is CollapseMargins(carry, mTop), not their sum. `incomingTop` is
    // that collapsed margin entering this box. When the top edge is open AND
    // this is a block context, the offset is DEFERRED: the box is provisionally
    // placed at `originY`, `incomingTop` is seeded into the child carry so it
    // collapses with the first block child's top margin, and the real border
    // top is re-seated once the collapse resolves (see `topCollapsedThrough`).
    // Otherwise `incomingTop` is this box's own top offset.
    const i32 incomingTop = CollapseMargins(*carryMargin, mTop);
    const bool deferTop = topEdgeOpen && hasBlockCtx;
    const i32 borderX = SatAdd(cbX, mLeft);
    i32 borderY = deferTop ? originY : SatAdd(originY, incomingTop);
    const i32 borderBoxW = SatAdd(SatAdd(contentW, SatAdd(pLeft, pRight)), SatAdd(bw, bw));
    const i32 contentX = SatAdd(SatAdd(borderX, bw), pLeft);
    i32 contentTop = SatAdd(SatAdd(borderY, bw), pTop);

    // Reserve display-list slots for the background + border NOW, before
    // any child content is pushed, so paint order is correct (background
    // and border paint behind the box's content). Backfill their geometry
    // once the box height is known; kNoSlot means "this box has none".
    constexpr u32 kNoSlot = 0xFFFFFFFFu;
    u32 bgSlot = kNoSlot;
    u32 borderSlot = kNoSlot;
    // A styled <a href> block (background / border) is a clickable surface
    // too, so tag its bg/border items with the link — that way a link with
    // no text run (e.g. an image-only or padding-only anchor) is still
    // hit-testable from its painted box.
    const u32 selfHrefLen = (selfHref != nullptr) ? static_cast<u32>(duetos::core::StrLen(selfHref)) : 0;
    if (s.backgroundColor.a != 0)
    {
        DisplayItem placeholder; // FillRect, geometry backfilled below
        placeholder.cmd = DisplayCmd::FillRect;
        placeholder.color = s.backgroundColor;
        placeholder.href = selfHref;
        placeholder.hrefLen = selfHrefLen;
        placeholder.node = node; // hit-test back-ref: this box's element
        if (ctx.out->Push(placeholder))
        {
            bgSlot = ctx.out->count - 1;
        }
    }
    if (bw > 0)
    {
        DisplayItem placeholder; // Border, geometry backfilled below
        placeholder.cmd = DisplayCmd::Border;
        placeholder.color = s.border.color;
        placeholder.borderWidth = bw;
        placeholder.href = selfHref;
        placeholder.hrefLen = selfHrefLen;
        placeholder.node = node; // hit-test back-ref: this box's element
        if (ctx.out->Push(placeholder))
        {
            borderSlot = ctx.out->count - 1;
        }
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
                    childY = LayoutBlock(ctx, c, contentX, contentW, childY, selfHref, &childCarry);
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
    if (topCollapsedThrough != 0)
    {
        borderY = SatAdd(borderY, topCollapsedThrough);
        contentTop = SatAdd(contentTop, topCollapsedThrough);
    }

    const i32 contentHeight = ClampNonNegPx(SatSub(childY, contentTop));

    // Resolved content height: explicit height wins, else measured, then clamp
    // by min-height / max-height.
    i32 finalContentH = ClampNonNegPx(ResolveLength(s.height, 0, contentHeight));
    const i32 minH = (s.minHeight.kind == LengthKind::Px) ? ClampNonNegPx(s.minHeight.value) : 0;
    const i32 maxH = (s.maxHeight.kind == LengthKind::Px) ? ClampNonNegPx(s.maxHeight.value) : kMaxLayoutPx;
    finalContentH = ClampMinMaxPx(finalContentH, minH, maxH);

    // The padding box wraps content + padding (background paints here);
    // the border box wraps the padding box + the border stroke. The padding
    // box top (y) is computed after the self-collapse re-seat below, since an
    // empty self-collapsing box pulls its border top back to originY.
    const i32 paddingBoxX = SatAdd(borderX, bw);
    const i32 paddingBoxW = SatAdd(contentW, SatAdd(pLeft, pRight));
    const i32 paddingBoxH = SatAdd(finalContentH, SatAdd(pTop, pBot));
    const i32 borderBoxH = SatAdd(paddingBoxH, SatAdd(bw, bw));

    // Empty-block self-collapsing (CSS2 §8.3.1): a box with no border, no
    // padding, no in-flow content and no explicit height has nothing to
    // separate its top margin from its bottom margin, so they collapse
    // THROUGH it together (along with any margin collapsing in from above).
    // The zero-height border box was provisionally placed at originY +
    // incomingTop; pull it back to originY and let the WHOLE collapsed margin
    // — incomingTop collapsed with this box's own bottom margin — pass out to
    // the next sibling via `*carryMargin`. The next sibling then positions
    // itself relative to originY, exactly as if this box contributed only a
    // single collapsed margin.
    const bool selfCollapses = botEdgeOpen && topEdgeOpen && finalContentH == 0;
    if (selfCollapses)
    {
        borderY = originY;
    }

    // The padding box backfills with the (possibly re-seated) border top.
    const i32 finalPaddingBoxY = SatAdd(borderY, bw);

    // Backfill the reserved slots now that geometry is known.
    if (bgSlot != kNoSlot)
    {
        ctx.out->items[bgSlot].rect = Rect{paddingBoxX, finalPaddingBoxY, paddingBoxW, paddingBoxH};
    }
    if (borderSlot != kNoSlot)
    {
        ctx.out->items[borderSlot].rect = Rect{borderX, borderY, borderBoxW, borderBoxH};
    }

    // Report this box's bottom margin for the next sibling to collapse
    // against, and return the bottom BORDER edge (the bottom margin is no
    // longer baked into the return — see CollapseMargins / carryMargin).
    //   - Self-collapsing empty box: report incomingTop collapsed with mBot so
    //     the entire run of margins passes through as one.
    //   - Open bottom edge with a last block child: that child's leftover
    //     bottom margin (lastChildCarry) collapses with this box's own bottom
    //     margin and is reported together (parent-child bottom collapse).
    //   - Otherwise: just this box's own bottom margin.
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
    if (node == nullptr || ctx.depth >= kWebMaxWalkDepth || WebStackExhausted())
    {
        return res;
    }
    const ComputedStyle* sp = StyleOf(ctx, node);
    if (sp == nullptr || sp->display == Display::None)
    {
        return res;
    }
    const ComputedStyle& s = *sp;
    if (IsFlexDisplay(s.display))
    {
        return LayoutFlexBoxFixed(ctx, node, borderX, borderY, forcedContentW, forcedContentH, cbWidth, cbHeight,
                                  linkHref);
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
    const i32 bw = (s.border.style != BorderStyle::None && s.border.width > 0) ? ClampNonNegPx(s.border.width) : 0;

    const i32 contentW = ClampNonNegPx(forcedContentW);
    const i32 contentX = SatAdd(SatAdd(borderX, bw), pLeft);
    const i32 contentTop = SatAdd(SatAdd(borderY, bw), pTop);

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
        if (ctx.out->Push(placeholder))
        {
            bgSlot = ctx.out->count - 1;
        }
    }
    if (bw > 0)
    {
        DisplayItem placeholder;
        placeholder.cmd = DisplayCmd::Border;
        placeholder.color = s.border.color;
        placeholder.borderWidth = bw;
        placeholder.href = selfHref;
        placeholder.hrefLen = selfHrefLen;
        placeholder.node = node;
        if (ctx.out->Push(placeholder))
        {
            borderSlot = ctx.out->count - 1;
        }
    }

    i32 measuredH = 0;
    if (node->tag != nullptr && duetos::core::StrEqual(node->tag, "img"))
    {
        const i32 imgH = (forcedContentH >= 0)
                             ? ClampNonNegPx(forcedContentH)
                             : ClampNonNegPx(ResolveLength(s.height, (cbHeight >= 0 ? cbHeight : 0), kDefaultImgH));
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
        ctx.out->Push(it);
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
            // Independent formatting context (CSS Flexbox §4): child margins
            // collapse with each other inside the item, never out of the item.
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
                        childY = LayoutBlock(ctx, c, contentX, contentW, childY, selfHref, &childCarry);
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
        measuredH = ClampNonNegPx(SatSub(childY, contentTop));
    }

    const i32 finalContentH = (forcedContentH >= 0) ? ClampNonNegPx(forcedContentH) : measuredH;
    const i32 paddingBoxX = SatAdd(borderX, bw);
    const i32 paddingBoxY = SatAdd(borderY, bw);
    const i32 paddingBoxW = SatAdd(contentW, SatAdd(pLeft, pRight));
    const i32 paddingBoxH = SatAdd(finalContentH, SatAdd(pTop, pBot));
    const i32 borderBoxW = SatAdd(paddingBoxW, SatAdd(bw, bw));
    const i32 borderBoxH = SatAdd(paddingBoxH, SatAdd(bw, bw));

    if (bgSlot != kNoDisplaySlot)
    {
        ctx.out->items[bgSlot].rect = Rect{paddingBoxX, paddingBoxY, paddingBoxW, paddingBoxH};
    }
    if (borderSlot != kNoDisplaySlot)
    {
        ctx.out->items[borderSlot].rect = Rect{borderX, borderY, borderBoxW, borderBoxH};
    }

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
// and the inline content after forms another anonymous block. The three
// stack in the containing block formatting context. `inlineEl` is the
// inline element being split (e.g. a <span>); `cbStyle` is the
// containing block's style (drives the anonymous blocks' inline
// formatting context — text-align, line-height); the runs themselves
// carry `inlineEl`'s own computed style so the span's color/font/weight
// is preserved. Returns the y just past the last piece.
//
// GAP: the split does NOT re-create `inlineEl`'s own borders/padding/
// background on the before/after fragments (CSS would draw the inline
// box's left/right border on the first/last fragment) — only the text
// content is stacked. Revisit when inline-box decoration splitting is
// needed.
i32 LayoutBlockInInline(LayoutCtx& ctx, const Node* inlineEl, const ComputedStyle& cbStyle, i32 cbX, i32 cbWidth,
                        i32 originY, const char* linkHref, i32* carryMargin)
{
    // Same native-stack guard as LayoutBlock — this is the other half of
    // the mutual recursion, and it can re-enter itself directly (below).
    if (ctx.depth >= kWebMaxWalkDepth || WebStackExhausted())
    {
        return originY;
    }
    const ComputedStyle* sp = StyleOf(ctx, inlineEl);
    // The inline element's own style drives its text runs; fall back to
    // the containing block's style if (defensively) it has none.
    const ComputedStyle& runStyle = (sp != nullptr) ? *sp : cbStyle;

    // An <a href> inline element makes its content a link surface;
    // otherwise inherit the threaded link.
    const char* selfHref = AnchorHref(inlineEl);
    if (selfHref == nullptr)
    {
        selfHref = linkHref;
    }

    // `carryMargin` is threaded through the pulled-out block pieces so they
    // collapse with the surrounding block siblings; the inline (anonymous
    // block) fragments have no collapsible vertical margin and flush it to 0.
    i32 y = originY;
    const Node* inlineStart = nullptr; // first pending inline-run child
    for (const Node* c = inlineEl->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (BreaksInlineFlow(ctx, c))
        {
            // Flush the inline run that preceded this block-breaking child
            // into an anonymous block carrying the split inline element's
            // style. Settle any pending block bottom margin first (it does
            // not collapse across the intervening inline fragment).
            if (inlineStart != nullptr && HasRenderableInline(ctx, inlineStart, c))
            {
                y += *carryMargin;
                *carryMargin = 0;
                y = LayoutInlineSiblings(ctx, runStyle, inlineStart, c, cbX, cbWidth, y, selfHref);
            }
            inlineStart = nullptr;
            if (IsBlockLevelChild(ctx, c))
            {
                ++ctx.depth;
                y = LayoutBlock(ctx, c, cbX, cbWidth, y, selfHref, carryMargin);
                --ctx.depth;
            }
            else
            {
                // A nested inline element that itself carries a block
                // descendant: recurse to split it too.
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
    // Trailing inline run after the last block-breaking child.
    if (inlineStart != nullptr && HasRenderableInline(ctx, inlineStart, nullptr))
    {
        y += *carryMargin;
        *carryMargin = 0;
        y = LayoutInlineSiblings(ctx, runStyle, inlineStart, nullptr, cbX, cbWidth, y, selfHref);
    }
    return y;
}

} // namespace layout_detail

DisplayList* LayoutDocument(const Node* doc, const StyleMap& styles, u32 viewportW, const TextMetrics& metrics,
                            Arena& arena)
{
    DisplayList* list = ArenaNew<DisplayList>(arena);
    if (list == nullptr)
    {
        return nullptr;
    }
    // Display-list capacity: bounded by the styled node count (a couple
    // of commands per element plus inline runs). Use a generous multiple.
    constexpr u32 kCmdsPerNode = 6;
    u32 cap = (styles.count + 1) * kCmdsPerNode;
    if (cap < 64)
    {
        cap = 64;
    }
    list->items = ArenaArray<DisplayItem>(arena, cap);
    list->count = 0;
    list->cap = (list->items != nullptr) ? cap : 0;

    if (doc == nullptr)
    {
        return list;
    }

    layout_detail::LayoutCtx ctx{styles, metrics, list, arena};

    // The Document root has no box; lay its element children out as block
    // boxes filling the viewport, stacked vertically from y=0. A bottom
    // margin carried between consecutive root blocks collapses with the next
    // block's top margin (CSS2 §8.3.1).
    const i32 clampedViewportW = layout_detail::ClampNonNegPx(static_cast<i64>(viewportW));
    i32 y = 0;
    i32 carry = 0; // bottom margin carried from the previous root block
    for (const Node* c = doc->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Element)
        {
            y = layout_detail::LayoutBlock(ctx, c, 0, clampedViewportW, y, /*linkHref=*/nullptr, &carry);
        }
    }
    return list;
}

} // namespace duetos::web
