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

/// Per-walk layout state shared by the block + inline + flex passes.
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
};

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

/// Edge resolution for margin/padding. `auto` resolves to 0 here
/// (GAP: auto-margin centering — text-align covers inline centering).
inline i32 EdgePx(const Length& len, i32 basis)
{
    return ResolveLength(len, basis, 0);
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

i32 LayoutBlock(LayoutCtx& ctx, const Node* node, i32 cbX, i32 cbWidth, i32 originY, const char* linkHref,
                i32* carryMargin);

} // namespace layout_detail

} // namespace duetos::web
