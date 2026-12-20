#pragma once

/*
 * DuetOS — internal shared declarations for the layout engine.
 *
 * The layout engine is split across three translation units that share a
 * small set of helpers and a context struct:
 *   - layout.cpp        — block formatting + the public LayoutDocument.
 *   - layout_inline.cpp — inline formatting (line boxes, word wrap).
 *   - layout_flex.cpp   — CSS Flexbox formatting (`display: flex | inline-flex`).
 * This header is the seam between them. It is NOT part of the public API
 * (layout.h is) — only the layout TUs include it.
 *
 * Everything here is freestanding kernel code: no libc, allocations go
 * through the caller's web::Arena (reused from dom.h via css_arena.h).
 */

#include "util/string.h" // StrEqual / StrLen (AnchorHref helper)
#include "util/types.h"
#include "web/css.h"
#include "web/display_list.h"
#include "web/dom.h"
#include "web/layout.h" // TextMetrics

namespace duetos::web
{

using duetos::i32;
using duetos::i64;
using duetos::u32;
using duetos::u64;

namespace layout_detail
{

// The block default line-height multiple, applied when ComputedStyle's
// lineHeight is 0 ("normal"): line box height = fontSize * 12 / 10.
constexpr i32 kNormalLineNum = 12;
constexpr i32 kNormalLineDen = 10;

// Default <img> placeholder box when neither width nor height is styled.
constexpr i32 kDefaultImgW = 32;
constexpr i32 kDefaultImgH = 32;

// Layout coordinate / dimension saturation bound (10M px). Large enough for
// any legitimate document while keeping all i32/i64 arithmetic strictly
// overflow-free even under hostile stylesheets.
constexpr i32 kMaxLayoutPx = 10000000;

// Sentinel for "no DisplayList item reserved for this background/border".
constexpr u32 kNoDisplaySlot = 0xFFFFFFFFu;

// Work budgets bounding nested flex measurement / stretch re-layouts so
// pathologically nested flex trees cannot cause exponential traversal.
constexpr u32 kMaxFlexMeasureOps = 65536u;
constexpr u32 kMaxFlexRelayoutOps = 64u;

inline i32 ClampLayoutPx(i64 v)
{
    if (v > kMaxLayoutPx)
    {
        return kMaxLayoutPx;
    }
    if (v < -kMaxLayoutPx)
    {
        return -kMaxLayoutPx;
    }
    return static_cast<i32>(v);
}

inline i32 ClampNonNegPx(i64 v)
{
    if (v <= 0)
    {
        return 0;
    }
    if (v > kMaxLayoutPx)
    {
        return kMaxLayoutPx;
    }
    return static_cast<i32>(v);
}

inline i32 SatAdd(i32 a, i32 b)
{
    return ClampLayoutPx(static_cast<i64>(a) + static_cast<i64>(b));
}

inline i32 SatSub(i32 a, i32 b)
{
    return ClampLayoutPx(static_cast<i64>(a) - static_cast<i64>(b));
}

/// Apply CSS min/max clamping (`max(minV, min(v, maxV))`): `minV` wins when
/// `minV > maxV` per CSS Sizing §5 / Flexbox §9.7.
inline i32 ClampMinMaxPx(i32 v, i32 minV, i32 maxV)
{
    if (v > maxV)
    {
        v = maxV;
    }
    if (v < minV)
    {
        v = minV;
    }
    return v;
}

inline i32 ResolvePercentPx(i32 pct, i32 basis)
{
    return ClampLayoutPx((static_cast<i64>(basis) * static_cast<i64>(pct)) / 100);
}

// Viewport height LayoutDocument falls back to when the caller passes no
// height (the width-only overload, or viewportH == 0). The browser always
// passes its live body-band height; this default serves headless callers
// (self-tests, host tests) that have no window.
constexpr i32 kDefaultViewportH = 600;

// Maximum active floats tracked in a document walk (arena-allocated).
constexpr u32 kMaxActiveFloats = 64u;

// Maximum deferred out-of-flow (`position: absolute` / `fixed`) elements.
constexpr u32 kMaxPendingPositioned = 128u;

/// Resolved per-edge border widths and colors for one box.
struct ResolvedBorders
{
    i32 topW = 0;
    i32 rightW = 0;
    i32 bottomW = 0;
    i32 leftW = 0;
    Color topColor{0, 0, 0, 255};
    Color rightColor{0, 0, 0, 255};
    Color bottomColor{0, 0, 0, 255};
    Color leftColor{0, 0, 0, 255};

    bool HasAny() const { return topW > 0 || rightW > 0 || bottomW > 0 || leftW > 0; }
    i32 Horizontal() const { return SatAdd(leftW, rightW); }
    i32 Vertical() const { return SatAdd(topW, bottomW); }
};

inline ResolvedBorders ResolveBorders(const ComputedStyle& s)
{
    ResolvedBorders rb{};
    auto edge = [](const Border& b, i32& wOut, Color& cOut)
    {
        if (b.style != BorderStyle::None && b.width > 0)
        {
            wOut = ClampNonNegPx(b.width);
            cOut = b.color;
        }
        else
        {
            wOut = 0;
            cOut = b.color;
        }
    };
    if (s.hasPerEdgeBorder)
    {
        edge(s.borderTop, rb.topW, rb.topColor);
        edge(s.borderRight, rb.rightW, rb.rightColor);
        edge(s.borderBottom, rb.bottomW, rb.bottomColor);
        edge(s.borderLeft, rb.leftW, rb.leftColor);
    }
    else
    {
        i32 w = 0;
        Color c{0, 0, 0, 255};
        edge(s.border, w, c);
        rb.topW = rb.rightW = rb.bottomW = rb.leftW = w;
        rb.topColor = rb.rightColor = rb.bottomColor = rb.leftColor = c;
    }
    return rb;
}

/// Populate a `DisplayCmd::Border` item with per-edge widths/colors and
/// backward-compatible uniform `borderWidth` + `color` mirrors.
/// `box-sizing: border-box`: a resolved width/height (or min/max) names the
/// border box, so the content box is that minus the padding + border `chrome`
/// along the axis (clamped at 0). content-box styles pass through untouched.
inline i32 ToContentBox(const ComputedStyle& s, i32 v, i32 chrome)
{
    return s.boxSizingBorder ? ClampNonNegPx(SatSub(v, chrome)) : v;
}

inline void PopulateBorderItem(DisplayItem& it, const ResolvedBorders& rb)
{
    it.cmd = DisplayCmd::Border;
    it.borderTopW = rb.topW;
    it.borderRightW = rb.rightW;
    it.borderBottomW = rb.bottomW;
    it.borderLeftW = rb.leftW;
    it.borderTopColor = rb.topColor;
    it.borderRightColor = rb.rightColor;
    it.borderBottomColor = rb.bottomColor;
    it.borderLeftColor = rb.leftColor;

    i32 maxW = rb.topW;
    if (rb.rightW > maxW)
    {
        maxW = rb.rightW;
    }
    if (rb.bottomW > maxW)
    {
        maxW = rb.bottomW;
    }
    if (rb.leftW > maxW)
    {
        maxW = rb.leftW;
    }
    it.borderWidth = maxW;
    if (rb.topW > 0)
    {
        it.color = rb.topColor;
    }
    else if (rb.rightW > 0)
    {
        it.color = rb.rightColor;
    }
    else if (rb.bottomW > 0)
    {
        it.color = rb.bottomColor;
    }
    else
    {
        it.color = rb.leftColor;
    }
}

/// Intersect two device-pixel rectangles; empty intersection returns {0,0,0,0}
/// with w == 0 || h == 0.
inline Rect IntersectRect(const Rect& a, const Rect& b)
{
    const i32 x0 = (a.x > b.x) ? a.x : b.x;
    const i32 y0 = (a.y > b.y) ? a.y : b.y;
    const i32 ax1 = SatAdd(a.x, a.w);
    const i32 ay1 = SatAdd(a.y, a.h);
    const i32 bx1 = SatAdd(b.x, b.w);
    const i32 by1 = SatAdd(b.y, b.h);
    const i32 x1 = (ax1 < bx1) ? ax1 : bx1;
    const i32 y1 = (ay1 < by1) ? ay1 : by1;
    const i32 w = (x1 > x0) ? SatSub(x1, x0) : 0;
    const i32 h = (y1 > y0) ? SatSub(y1, y0) : 0;
    return Rect{x0, y0, w, h};
}

/// Active floated box recorded within the current Block Formatting Context.
struct FloatBox
{
    i32 x = 0;      // margin-box left
    i32 y = 0;      // margin-box top
    i32 right = 0;  // margin-box right
    i32 bottom = 0; // margin-box bottom
    FloatKind kind = FloatKind::None;
};

/// Deferred out-of-flow positioned element (`position: absolute` or `fixed`)
/// queued until its containing block's final padding-box geometry is known.
struct PendingPositioned
{
    const Node* node = nullptr;
    const char* linkHref = nullptr;
    i32 staticX = 0;
    i32 staticY = 0;
    u32 ownerToken = 0; // 0 == root/viewport; non-zero == positioned ancestor token
    bool isFixed = false;
};

/// Per-walk layout state shared by the block + inline + flex + grid + table passes.
struct LayoutCtx
{
    const StyleMap& styles;
    const TextMetrics& metrics;
    DisplayList* out;
    Arena& arena;

    /// Current LayoutBlock/LayoutBlockInInline/LayoutFlex recursion depth. The
    /// box walk descends once per DOM level over a tree whose depth is bounded
    /// only by Arena::kMaxNodes (4096) — a page can build that chain via JS
    /// appendChild — so the walk needs the web engine's native-stack guard
    /// (web/stack_guard.h). This counter is the coarse backstop for
    /// boot-context threads, where the frame-address range check is false.
    u32 depth = 0;

    /// Cumulative intrinsic-width measurement operations across the document
    /// (caps pathological nested flex trees to linear/bounded work).
    u32 flexMeasureOps = 0;

    /// Cumulative nested-flex re-layout passes used when a flex item's cross
    /// or main size changes after initial emission (prevents 2^depth blowup).
    u32 flexRelayoutOps = 0;

    /// Viewport extents for `position: fixed` / `sticky` and root containing block.
    i32 viewportW = 0;
    i32 viewportH = kDefaultViewportH;

    /// Parallel array (same capacity as `out->cap`, arena-allocated) holding the
    /// stacking-context z-index sort key for each emitted DisplayItem.
    i32* zKeys = nullptr;

    /// Current element's own z-index stamped onto DisplayItem::zIndex on push.
    i32 currentElemZ = 0;

    /// Arena-allocated BFC float tracker. `[floatBase, floatCount)` are the
    /// floats active in the current BFC.
    FloatBox* floats = nullptr;
    u32 floatCount = 0;
    u32 floatCap = 0;
    u32 floatBase = 0;

    /// Arena-allocated queue of deferred `position: absolute` / `fixed` nodes.
    PendingPositioned* pendingPos = nullptr;
    u32 pendingPosCount = 0;
    u32 pendingPosCap = 0;

    /// Token identifying the nearest enclosing positioned ancestor (`0` = root).
    u32 posCbToken = 0;
    u32 nextPosToken = 1;
};

/// Push a DisplayItem into `ctx.out` while keeping `ctx.zKeys` synchronized.
inline bool PushItem(LayoutCtx& ctx, DisplayItem it)
{
    if (ctx.out == nullptr)
    {
        return false;
    }
    it.zIndex = ctx.currentElemZ;
    if (!ctx.out->Push(it))
    {
        return false;
    }
    if (ctx.zKeys != nullptr && ctx.out->count > 0 && (ctx.out->count - 1) < ctx.out->cap)
    {
        ctx.zKeys[ctx.out->count - 1] = 0;
    }
    return true;
}

/// Apply an `overflow: hidden|clip|scroll|auto` clip rectangle to all descendant
/// DisplayItems in `[startIdx, endIdx)`, intersecting with any inner clip already
/// attached. A `position: sticky` descendant sticks to its nearest clipping
/// ancestor's scrollport, not the viewport, and nested scrollports never
/// scroll here, so its items drop back to ScrollPin::Document at their
/// scrollY = 0 placement (which the rect already holds).
inline void ApplyClipToRange(LayoutCtx& ctx, u32 startIdx, u32 endIdx, const Rect& clip)
{
    if (ctx.out == nullptr || ctx.out->items == nullptr)
    {
        return;
    }
    const u32 lim = (endIdx <= ctx.out->count) ? endIdx : ctx.out->count;
    for (u32 i = startIdx; i < lim; ++i)
    {
        DisplayItem& it = ctx.out->items[i];
        if (it.scroll.pin == ScrollPin::Sticky)
        {
            it.scroll = ScrollAnchor{};
        }
        if (!it.hasClip)
        {
            it.hasClip = true;
            it.clipRect = clip;
        }
        else
        {
            it.clipRect = IntersectRect(it.clipRect, clip);
        }
    }
}

/// Translate DisplayItems in `[startIdx, endIdx)` by `(dx, dy)`, also shifting
/// any inner clip rectangles already stamped within that subtree. A sticky
/// item moved down by `dy` reaches its sticky inset `dy` px of scroll later,
/// so its anchor bias drops by `dy`; its travel limits move with the subtree.
/// (Flex / grid items are laid out at a local origin and placed by this
/// shift, so the bias is what turns a local sticky threshold into a page one.)
inline void ShiftItemRange(LayoutCtx& ctx, u32 startIdx, u32 endIdx, i32 dx, i32 dy)
{
    if ((dx == 0 && dy == 0) || ctx.out == nullptr || ctx.out->items == nullptr)
    {
        return;
    }
    const u32 lim = (endIdx <= ctx.out->count) ? endIdx : ctx.out->count;
    for (u32 i = startIdx; i < lim; ++i)
    {
        DisplayItem& it = ctx.out->items[i];
        it.rect.x = SatAdd(it.rect.x, dx);
        it.rect.y = SatAdd(it.rect.y, dy);
        if (it.hasClip)
        {
            it.clipRect.x = SatAdd(it.clipRect.x, dx);
            it.clipRect.y = SatAdd(it.clipRect.y, dy);
        }
        if (it.scroll.pin == ScrollPin::Sticky)
        {
            it.scroll.bias = SatSub(it.scroll.bias, dy);
        }
    }
}

/// Stamp scroll anchor `anchor` on every DisplayItem in `[startIdx, endIdx)`.
/// Pinning a `position: fixed` subtree overrides any sticky anchor inside it
/// (a sticky box in a fixed box never moves against the viewport). A sticky
/// anchor overrides an inner sticky one too.
// GAP: nested sticky boxes follow only the outermost sticky ancestor; the
// inner box's own threshold is dropped — revisit if a real page nests them.
inline void PinItemRange(LayoutCtx& ctx, u32 startIdx, u32 endIdx, const ScrollAnchor& anchor)
{
    if (ctx.out == nullptr || ctx.out->items == nullptr)
    {
        return;
    }
    const u32 lim = (endIdx <= ctx.out->count) ? endIdx : ctx.out->count;
    for (u32 i = startIdx; i < lim; ++i)
    {
        DisplayItem& it = ctx.out->items[i];
        if (it.scroll.pin == ScrollPin::Fixed)
        {
            continue; // a fixed subtree inside this range keeps its own pin
        }
        it.scroll = anchor;
    }
}

/// Stable insertion-sort of DisplayItems in `[startIdx, endIdx)` by ascending
/// `ctx.zKeys` (preserving DOM paint order on equal keys). No-op if all keys in
/// the range are 0.
inline void StableSortRangeByZ(LayoutCtx& ctx, u32 startIdx, u32 endIdx)
{
    if (ctx.out == nullptr || ctx.out->items == nullptr || ctx.zKeys == nullptr)
    {
        return;
    }
    const u32 lim = (endIdx <= ctx.out->count) ? endIdx : ctx.out->count;
    if (lim <= startIdx + 1)
    {
        return;
    }
    bool anyNonZero = false;
    for (u32 i = startIdx; i < lim; ++i)
    {
        if (ctx.zKeys[i] != 0)
        {
            anyNonZero = true;
            break;
        }
    }
    if (!anyNonZero)
    {
        return;
    }
    for (u32 i = startIdx + 1; i < lim; ++i)
    {
        const i32 key = ctx.zKeys[i];
        const DisplayItem item = ctx.out->items[i];
        u32 j = i;
        while (j > startIdx && ctx.zKeys[j - 1] > key)
        {
            ctx.zKeys[j] = ctx.zKeys[j - 1];
            ctx.out->items[j] = ctx.out->items[j - 1];
            --j;
        }
        ctx.zKeys[j] = key;
        ctx.out->items[j] = item;
    }
}

/// Finalize a stacking-context element spanning `[elemStart, elemEnd)` whose own
/// background/border end at `childStart`: stably sorts child layers inside the
/// stacking context, then stamps `zIndex` across `[elemStart, elemEnd)` so the
/// enclosing stacking context treats this subtree as one atomic layer.
inline void FinalizeStackingContext(LayoutCtx& ctx, u32 elemStart, u32 childStart, u32 elemEnd, i32 zIndex)
{
    if (ctx.zKeys == nullptr || ctx.out == nullptr)
    {
        return;
    }
    const u32 lim = (elemEnd <= ctx.out->count) ? elemEnd : ctx.out->count;
    if (childStart < lim)
    {
        StableSortRangeByZ(ctx, childStart, lim);
    }
    for (u32 i = elemStart; i < lim; ++i)
    {
        ctx.zKeys[i] = zIndex;
    }
}

/// Compute the available horizontal band `[outLeft, outRight)` at vertical range
/// `[y, y + bandH)` inside `[cbX, cbX + cbWidth)`, accounting for active left
/// and right floats in the current BFC.
inline void GetFloatBand(const LayoutCtx& ctx, i32 cbX, i32 cbWidth, i32 y, i32 bandH, i32& outLeft, i32& outRight)
{
    i32 left = cbX;
    i32 right = SatAdd(cbX, cbWidth);
    if (ctx.floats != nullptr)
    {
        const i32 yEnd = (bandH > 0) ? SatAdd(y, bandH) : SatAdd(y, 1);
        for (u32 i = ctx.floatBase; i < ctx.floatCount; ++i)
        {
            const FloatBox& f = ctx.floats[i];
            if (f.y < yEnd && f.bottom > y)
            {
                if (f.kind == FloatKind::Left && f.right > left)
                {
                    left = f.right;
                }
                else if (f.kind == FloatKind::Right && f.x < right)
                {
                    right = f.x;
                }
            }
        }
    }
    if (right < left)
    {
        right = left;
    }
    outLeft = left;
    outRight = right;
}

/// Lowest `bottom > y` among active floats overlapping the vertical band
/// `[y, y + bandH)` (matching `GetFloatBand`'s overlap test so a line narrowed
/// by a float that starts inside `[y, y + bandH)` always advances past it).
/// Returns `y` if no float overlaps.
inline i32 NextFloatBottom(const LayoutCtx& ctx, i32 y, i32 bandH = 1)
{
    i32 nextY = kMaxLayoutPx;
    bool found = false;
    if (ctx.floats != nullptr)
    {
        const i32 yEnd = (bandH > 0) ? SatAdd(y, bandH) : SatAdd(y, 1);
        for (u32 i = ctx.floatBase; i < ctx.floatCount; ++i)
        {
            const FloatBox& f = ctx.floats[i];
            if (f.y < yEnd && f.bottom > y)
            {
                if (!found || f.bottom < nextY)
                {
                    nextY = f.bottom;
                    found = true;
                }
            }
        }
    }
    return found ? nextY : y;
}

/// Compute the minimum y that clears active floats per `clearKind`.
inline i32 ClearFloatsY(const LayoutCtx& ctx, ClearKind clearKind, i32 curY)
{
    if (clearKind == ClearKind::None || ctx.floats == nullptr)
    {
        return curY;
    }
    i32 y = curY;
    for (u32 i = ctx.floatBase; i < ctx.floatCount; ++i)
    {
        const FloatBox& f = ctx.floats[i];
        const bool matchL = (clearKind == ClearKind::Left || clearKind == ClearKind::Both) && f.kind == FloatKind::Left;
        const bool matchR =
            (clearKind == ClearKind::Right || clearKind == ClearKind::Both) && f.kind == FloatKind::Right;
        if ((matchL || matchR) && f.bottom > y)
        {
            y = f.bottom;
        }
    }
    return y;
}

/// Highest bottom edge among active floats in the current BFC (for BFC auto-height
/// containment).
inline i32 MaxActiveFloatBottom(const LayoutCtx& ctx, i32 minY)
{
    i32 y = minY;
    if (ctx.floats != nullptr)
    {
        for (u32 i = ctx.floatBase; i < ctx.floatCount; ++i)
        {
            if (ctx.floats[i].bottom > y)
            {
                y = ctx.floats[i].bottom;
            }
        }
    }
    return y;
}

/// Queue an out-of-flow (`position: absolute` or `fixed`) element for deferred
/// layout against its containing block.
inline void QueuePositioned(LayoutCtx& ctx, const Node* node, const char* linkHref, i32 staticX, i32 staticY,
                            bool isFixed)
{
    if (ctx.pendingPos == nullptr || ctx.pendingPosCount >= ctx.pendingPosCap)
    {
        return;
    }
    ctx.pendingPos[ctx.pendingPosCount++] =
        PendingPositioned{node, linkHref, staticX, staticY, isFixed ? 0u : ctx.posCbToken, isFixed};
}

/// Computed line-box height (device px) for a style: explicit
/// line-height wins, else fontSize scaled by the "normal" multiple.
inline i32 LineHeightPx(const ComputedStyle& s)
{
    if (s.lineHeight > 0)
    {
        return ClampNonNegPx(s.lineHeight);
    }
    const i64 fs = (s.fontSize > 0) ? static_cast<i64>(s.fontSize) : 16;
    return ClampNonNegPx((fs * static_cast<i64>(kNormalLineNum)) / static_cast<i64>(kNormalLineDen));
}

/// Resolve a CSS Length against a containing-block extent. `autoVal` is
/// returned for `auto`; percentages resolve against `basis`.
inline i32 ResolveLength(const Length& len, i32 basis, i32 autoVal)
{
    switch (len.kind)
    {
    case LengthKind::Px:
        return ClampLayoutPx(len.value);
    case LengthKind::Percent:
        return ResolvePercentPx(len.value, basis);
    case LengthKind::Auto:
    default:
        return ClampLayoutPx(autoVal);
    }
}

/// Edge resolution for non-auto margin/padding lengths (`auto` resolves to 0;
/// callers handling `margin: auto` centering inspect `Length::IsAuto()` via
/// `ResolveBlockHorizMargins` or flex auto-margin absorption).
inline i32 EdgePx(const Length& len, i32 basis)
{
    return ResolveLength(len, basis, 0);
}

/// Resolve horizontal margins for a normal-flow block box per CSS2 §10.3.3,
/// implementing `margin-left: auto; margin-right: auto` centering (and single-
/// side `auto` right/left alignment) when the block's border-box width is
/// narrower than its containing block.
inline void ResolveBlockHorizMargins(const ComputedStyle& s, i32 cbWidth, i32 borderBoxW, i32& mLeftOut, i32& mRightOut)
{
    const bool autoL = s.margin.left.IsAuto();
    const bool autoR = s.margin.right.IsAuto();
    if (!autoL && !autoR)
    {
        mLeftOut = EdgePx(s.margin.left, cbWidth);
        mRightOut = EdgePx(s.margin.right, cbWidth);
        return;
    }
    const i32 rem = SatSub(cbWidth, borderBoxW);
    if (autoL && autoR)
    {
        if (rem > 0)
        {
            mLeftOut = rem / 2;
            mRightOut = SatSub(rem, mLeftOut);
        }
        else
        {
            mLeftOut = 0;
            mRightOut = 0;
        }
    }
    else if (autoL)
    {
        mRightOut = EdgePx(s.margin.right, cbWidth);
        const i32 avail = SatSub(rem, mRightOut);
        mLeftOut = (avail > 0) ? avail : 0;
    }
    else
    {
        mLeftOut = EdgePx(s.margin.left, cbWidth);
        const i32 avail = SatSub(rem, mLeftOut);
        mRightOut = (avail > 0) ? avail : 0;
    }
}

/// Non-negative edge resolution for padding (CSS padding cannot be negative).
inline i32 PaddingPx(const Length& len, i32 basis)
{
    return ClampNonNegPx(ResolveLength(len, basis, 0));
}

/// Collapse two adjacent vertical margins (CSS2 §8.3.1). Two touching
/// margins do not sum: the collapsed value is the larger of the positive
/// margins plus the most-negative of the negative margins (so a positive
/// and a negative margin partially cancel). `prev` is the bottom margin
/// carried from the preceding in-flow block; `next` is the top margin of
/// the block about to be placed. For two non-negative margins this reduces
/// to max(prev, next) — the common case the self-test pins.
inline i32 CollapseMargins(i32 prev, i32 next)
{
    const i32 maxPos = (prev > next) ? prev : next; // larger positive
    const i32 minNeg = (prev < next) ? prev : next; // more-negative
    const i32 pos = (maxPos > 0) ? maxPos : 0;      // ignore if both <= 0
    const i32 neg = (minNeg < 0) ? minNeg : 0;      // ignore if both >= 0
    return SatAdd(pos, neg);
}

inline bool IsWhitespaceByte(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
}

/// The computed style for a node (nullptr for text/comment nodes).
inline const ComputedStyle* StyleOf(const LayoutCtx& ctx, const Node* n)
{
    return ctx.styles.Get(n);
}

/// If `n` is an <a> element with a non-empty href attribute, return that
/// (arena-owned, NUL-terminated) href string; otherwise nullptr. Used to
/// thread the nearest-ancestor anchor's href into the display items its
/// content produces so the browser can hit-test links back to a target.
inline const char* AnchorHref(const Node* n)
{
    if (n == nullptr || n->kind != NodeKind::Element || n->tag == nullptr)
    {
        return nullptr;
    }
    if (!duetos::core::StrEqual(n->tag, "a"))
    {
        return nullptr;
    }
    const char* href = n->GetAttr("href");
    if (href == nullptr || href[0] == '\0')
    {
        return nullptr;
    }
    return href;
}

/// An inline "run": a contiguous text slice carrying the style of the
/// element that owns it. Shared between the block pass (loose-text
/// fallback) and the inline pass.
struct InlineRun
{
    const char* text = nullptr; // points into arena-owned DOM text
    u32 len = 0;
    const ComputedStyle* style = nullptr; // owning element's style
    // Nearest-ancestor <a href> for this run (arena-owned, NUL-terminated),
    // or nullptr when the run is not inside a link. Threaded onto every
    // TextRun the run emits so the painter/browser can hit-test it.
    const char* href = nullptr;
    // The DOM element this run's text belongs to (the nearest element
    // ancestor of the text node, or the inline element itself). Non-owning;
    // threaded onto every TextRun the run emits for hit-testing. nullptr
    // for runs with no element ancestor (anonymous content).
    const Node* node = nullptr;
};

// Defined in layout_inline.cpp: emit one TextRun command for the slice
// [start, start+len) of `run` at top-left (x, y). Shared so the block
// pass's loose-text fallback can emit a single run without duplicating
// the metric math.
void EmitTextRun(LayoutCtx& ctx, const InlineRun& run, u32 start, u32 len, i32 x, i32 y);

// Defined in layout_inline.cpp: lay the inline runs of `parent` out
// within the content box [contentX, contentX+contentW) from `originY`;
// returns the y just past the last line. `parentHref` is the nearest
// ancestor <a href> threaded from the block pass (nullptr when no anchor
// wraps this block); each emitted TextRun carries the resolved link so the
// browser can hit-test it.
i32 LayoutInline(LayoutCtx& ctx, const Node* parent, const ComputedStyle& parentStyle, i32 contentX, i32 contentW,
                 i32 originY, const char* parentHref);

// Defined in layout_inline.cpp: lay an ANONYMOUS BLOCK's inline content
// out. The anonymous block wraps the consecutive inline-level sibling run
// [first, stopBefore) (a half-open range over a block container's child
// list, where `stopBefore` is the first block-level sibling that ended the
// run, or nullptr to run to the end of the list). The run inherits
// `parentStyle` (the containing block establishes the IFC's default
// style); `parentHref` threads the nearest ancestor <a href>. Behaves like
// LayoutInline but gathers runs from a sibling slice rather than a single
// parent's whole subtree. Returns the y just past the last line.
i32 LayoutInlineSiblings(LayoutCtx& ctx, const ComputedStyle& parentStyle, const Node* first, const Node* stopBefore,
                         i32 contentX, i32 contentW, i32 originY, const char* parentHref);

// Defined in layout.cpp: lay one block-level box out. Returns the y of the
// box's BOTTOM BORDER edge (NOT including the box's own bottom margin) so
// adjacent-sibling margin collapsing works: the box's bottom margin is
// reported back via `*carryMargin` instead of being baked into the return,
// letting the next sibling collapse its top margin against it.
//
// `*carryMargin` is in/out: on entry it holds the bottom margin carried
// from the preceding in-flow block sibling (0 when this is the first child
// or there is no preceding margin to collapse with); the box advances its
// top margin edge by the COLLAPSED gap (see CollapseMargins) rather than
// summing. On return `*carryMargin` holds the bottom margin this box hands
// to its next sibling: normally its own bottom margin, but when the box's
// bottom edge is open (no bottom border/padding) it is COLLAPSED with the
// last in-flow block child's leftover bottom margin (parent-child bottom
// collapse), and when the box is empty and self-collapsing it is the whole
// run of through-collapsed margins. A caller that wants the y past the
// final box's bottom margin adds the leftover `*carryMargin` after the
// loop.
//
// Parent-child TOP collapse is internal: when the box's top edge is open
// (no top border/padding) and it establishes a block formatting context,
// its incoming top margin is collapsed with its first in-flow block child's
// top margin and re-seated to sit ABOVE the box's border box rather than as
// interior space. An empty borderless/paddingless zero-height box collapses
// its top and bottom margins through itself.
//
// `linkHref` is the nearest-ancestor <a href> (nullptr when none) so a
// link wrapping block content tags the items its subtree produces.
/// Return value of fixed-origin box layout helpers (`LayoutBoxFixed` and
/// `LayoutFlexBoxFixed`), carrying the resolved content-box dimensions plus
/// the DisplayList slot indices of the box's own background / border commands
/// (so flex cross/main stretch can adjust box height/width in place).
struct BoxEmitResult
{
    i32 contentW = 0;
    i32 contentH = 0;
    u32 bgSlot = kNoDisplaySlot;
    u32 borderSlot = kNoDisplaySlot;
};

// Defined in layout.cpp: depth-guard truncation helpers. Every walker guard that
// would otherwise SKIP emitting a subtree (not the measure-only flex guards)
// calls these so the subtree renders as flattened plain text and
// DisplayList::flattenedSubtrees counts it. FlattenAtGuard returns the y below
// the emitted text (`y` when ctx.out is null / node is null); FlattenBoxAtGuard
// wraps it as a BoxEmitResult (contentW = forced width or cbWidth, contentH =
// text height) for the *Core / *BoxFixed entry points.
i32 FlattenAtGuard(LayoutCtx& ctx, const Node* node, i32 cbX, i32 cbWidth, i32 y);
BoxEmitResult FlattenBoxAtGuard(LayoutCtx& ctx, const Node* node, i32 borderX, i32 borderY, i32 forcedContentW,
                                i32 cbWidth);

// Defined in layout.cpp: block-level / flow-breaking classification helpers
// shared with layout_flex.cpp's intrinsic-width measurement.
bool IsBlockLevelChild(const LayoutCtx& ctx, const Node* c);
bool HasBlockChild(const LayoutCtx& ctx, const Node* node);

// Defined in layout.cpp: lay out a single non-flex element at exact border-box
// origin `(borderX, borderY)` with exact `forcedContentW` (>= 0) and optional
// `forcedContentH` (>= 0 to force height, < 0 to measure from content).
// Establishes an independent formatting context (no margin collapse-through).
BoxEmitResult LayoutBoxFixed(LayoutCtx& ctx, const Node* node, i32 borderX, i32 borderY, i32 forcedContentW,
                             i32 forcedContentH, i32 cbWidth, i32 cbHeight, const char* linkHref);

// Defined in layout_flex.cpp: lay out a block- or inline-flex container within
// a block formatting context (called from LayoutBlock when IsFlexDisplay).
i32 LayoutFlexContainer(LayoutCtx& ctx, const Node* node, i32 cbX, i32 cbWidth, i32 originY, const char* linkHref,
                        i32* carryMargin);

// Defined in layout_flex.cpp: lay out a flex container at exact border-box
// origin `(borderX, borderY)` with optional forced content dimensions (used
// for nested flex containers acting as flex items).
BoxEmitResult LayoutFlexBoxFixed(LayoutCtx& ctx, const Node* node, i32 borderX, i32 borderY, i32 forcedContentW,
                                 i32 forcedContentH, i32 cbWidth, i32 cbHeight, const char* linkHref);

// Defined in layout_flex.cpp: intrinsic max-content width measurement helper
// shared with layout.cpp (used for shrink-to-fit floats, absolute boxes, grids,
// and tables).
i32 MeasureNodeIntrinsicWidth(LayoutCtx& ctx, const Node* node, const ComputedStyle& cs, i32 availW);

// Defined in layout.cpp: drain queued `position: absolute` (or `fixed` when
// `ownerToken == 0`) elements belonging to `ownerToken`, laying them out
// against `cbRect` (padding box of the positioned ancestor, or viewport for 0).
void DrainPositionedFor(LayoutCtx& ctx, u32 ownerToken, const Rect& cbRect);

// Defined in layout.cpp: lay out a `display: grid` / `inline-grid` container.
i32 LayoutGridContainer(LayoutCtx& ctx, const Node* node, i32 cbX, i32 cbWidth, i32 originY, const char* linkHref,
                        i32* carryMargin);
BoxEmitResult LayoutGridBoxFixed(LayoutCtx& ctx, const Node* node, i32 borderX, i32 borderY, i32 forcedContentW,
                                 i32 forcedContentH, i32 cbWidth, i32 cbHeight, const char* linkHref);

// Defined in layout.cpp: lay out a `display: table` container.
i32 LayoutTableContainer(LayoutCtx& ctx, const Node* node, i32 cbX, i32 cbWidth, i32 originY, const char* linkHref,
                         i32* carryMargin);
BoxEmitResult LayoutTableBoxFixed(LayoutCtx& ctx, const Node* node, i32 borderX, i32 borderY, i32 forcedContentW,
                                  i32 forcedContentH, i32 cbWidth, i32 cbHeight, const char* linkHref);

i32 LayoutBlock(LayoutCtx& ctx, const Node* node, i32 cbX, i32 cbWidth, i32 originY, const char* linkHref,
                i32* carryMargin);

} // namespace layout_detail

} // namespace duetos::web
