#pragma once

/*
 * DuetOS — block + inline box-layout engine (DOM + styles -> display list).
 *
 * Consumes a styled DOM — a `Document*` plus the `css::StyleMap` of
 * per-node ComputedStyle that ComputeStyles produced — and emits a flat,
 * paint-order `DisplayList` of drawing commands (see display_list.h).
 * There is NO framebuffer drawing here: we describe the draws; the
 * browser/painter swarm executes them.
 *
 * Text is treated as MONOSPACE against a fixed glyph cell, because the
 * kernel framebuffer font is a fixed cell. The caller supplies the cell
 * metrics (glyph_w, glyph_h) and a bold/size scale via `TextMetrics`, so
 * the self-test is deterministic. A char advances glyph_w; a line
 * advances glyph_h * line-height.
 *
 * What is REAL:
 *   - Block formatting: block boxes stack vertically; width = containing
 *     block width minus own horizontal margin/border/padding (honoring
 *     width:px/% / auto); height = content height unless height is set;
 *     margin/padding/border box metrics; FillRect for the padding box;
 *     Border commands when border width > 0. display:none skips the
 *     subtree.
 *   - Inline formatting: inline content (text + inline elements) flows
 *     left-to-right into line boxes within the content width, WRAPPING at
 *     word boundaries (hard-breaking an over-long word); each line
 *     advances by glyph_h * line-height; one TextRun per run with the
 *     element's color/bold/italic/font-size; text-align left/center/right
 *     per line; white-space:pre keeps spaces + honors newlines.
 *   - Block-in-inline split: an inline element (e.g. <span>) that
 *     contains a block-level descendant is split around the block per
 *     CSS box generation — the inline content before/after the block
 *     each forms an anonymous block, the block child is pulled out, and
 *     the three stack vertically in the block formatting context (the
 *     inverse of the anonymous-block wrapping that wraps loose inline
 *     siblings around a block). The split fragments carry the inline
 *     element's own style.
 *   - <img> -> inline replaced-element ImageBox (or block-level when styled
 *     `display: block`) sized by CSS `width`/`height` or HTML `width`/`height`
 *     attributes with aspect-ratio fallback, baseline-aligned on inline lines;
 *     carries the src attr for the painter.
 *   - Vertical margin collapsing (CSS2 §8.3.1), ADJACENT SIBLINGS: the
 *     bottom margin of an in-flow block and the top margin of the next
 *     in-flow block sibling collapse — the gap between them is the larger
 *     positive margin plus the most-negative negative margin (so two
 *     non-negative margins collapse to max(), and a positive + a negative
 *     partially cancel), NOT their sum. Applies at the document root and
 *     among a block's block-level children, including the anonymous-block
 *     and block-in-inline split pieces (an inline/anonymous fragment has no
 *     collapsible vertical margin and breaks the carry).
 *   - Vertical margin collapsing, PARENT-CHILD: a block's top margin
 *     collapses with its FIRST in-flow block child's top margin when no
 *     top border/padding separates them (the collapsed margin appears
 *     ABOVE the parent's border box, not as interior space); symmetrically
 *     its bottom margin collapses with its LAST in-flow block child's
 *     bottom margin when no bottom border/padding separates them (the
 *     child's bottom margin escapes out through the parent to the next
 *     sibling). An inline formatting context's top/bottom margin does NOT
 *     collapse through its line content (only block-level first/last
 *     children participate).
 *   - Empty-block SELF-collapsing: a block with no in-flow content, no
 *     explicit height, and no top/bottom border/padding collapses its own
 *     top and bottom margins together (and any margin collapsing in from
 *     above) — they all pass THROUGH the zero-height box to the next
 *     sibling as one collapsed margin.
 *   - Flexbox formatting (`display: flex` and `display: inline-flex`, in
 *     `layout_flex.cpp`): `flex-direction`, `flex-wrap`, `flex-flow`,
 *     `justify-content`, `align-items` & `align-self` (including `baseline`),
 *     `align-content` (flex-start/flex-end/center/space-between/space-around/
 *     stretch), `order` stable item sorting, `flex-grow`/`flex-shrink`/
 *     `flex-basis`, `flex` shorthand, `gap`/`row-gap`/`column-gap`,
 *     `min/max` clamping, flex item `margin: auto` free-space absorption,
 *     nested flex containers, and anonymous text flex items.
 *   - Block `margin: auto` horizontal centering, per-edge borders, and
 *     block-in-inline split decoration re-draw (border/padding/background).
 *   - Positioning (`static`/`relative`/`absolute`/`fixed`/`sticky`), `z-index`
 *     paint-order sorting & stacking contexts, `overflow` clip-rect emission,
 *     and `float: left|right` with inline line-shortening & `clear`.
 *   - CSS Grid (`display: grid` / `inline-grid`, `grid-template-columns`/
 *     `grid-template-rows` with `px`/`%`/`fr`/`auto`/`repeat()`, `gap`,
 *     `grid-column-start/end`, `grid-row-start/end`, `grid-column`/`grid-row`
 *     shorthands, spanning, explicit & auto placement) and HTML Tables
 *     (`<table>`/`<thead>`/`<tbody>`/`<tfoot>`/`<tr>`/`<td>`/`<th>` with
 *     `colspan`, `rowspan`, column sizing, row heights, borders & padding).
 *
 * box-sizing: border-box is honored in the block, float and absolute-position
 * paths (width, height, min and max variants; px and %). GAP: flex items, grid items and
 * tables size as content-box. Parent-child margin collapse-through is verified
 * to nest several levels (test_web_layout_pass2). Also out of scope: proportional/
 * measured fonts (monospace only); inline-block sizing nuances; vertical-
 * align keywords beyond baseline; bidi/RTL; writing-modes.
 *
 * Memory discipline (kernel rules: no naked new/delete, no libc): the
 * DisplayList, its item array, and any scratch all come from the
 * caller's `duetos::web::Arena` (reused from dom.h). Exhaustion truncates
 * the list rather than faulting.
 */

#include "util/types.h"
#include "web/css.h"
#include "web/display_list.h"
#include "web/dom.h"

namespace duetos::web
{

using duetos::i32;
using duetos::i64;
using duetos::u32;

/// Fixed-cell font metrics. The kernel framebuffer font is monospace, so
/// every glyph occupies `glyphW x glyphH` device px. `boldScale` and
/// `sizeScaleNum/Den` let the caller widen bold runs / scale the cell to
/// the computed font-size; the engine keeps them simple integer ratios so
/// layout stays deterministic for the self-test.
struct TextMetrics
{
    i32 glyphW = 8;      // advance per char, device px
    i32 glyphH = 16;     // cell height, device px
    i32 baseFontPx = 16; // the font-size glyphW/glyphH were measured at

    /// Advance width (device px) for a run of `chars` glyphs at the given
    /// computed font-size. Scales the cell linearly by fontPx/baseFontPx
    /// using 64-bit saturated arithmetic so hostile font sizes cannot overflow.
    i32 AdvanceFor(u32 chars, i32 fontPx) const
    {
        const i64 fp = (fontPx > 0) ? static_cast<i64>(fontPx) : 0;
        const i64 gw = (glyphW > 0) ? static_cast<i64>(glyphW) : 0;
        const i64 cellW = (baseFontPx > 0) ? (gw * fp) / static_cast<i64>(baseFontPx) : gw;
        if (cellW <= 0)
        {
            return 0;
        }
        const i64 clampedCell = (cellW > 10000000) ? 10000000 : cellW;
        const i64 total = static_cast<i64>(chars) * clampedCell;
        return (total > 10000000) ? 10000000 : static_cast<i32>(total);
    }

    /// Glyph cell height (device px) for the given computed font-size.
    i32 CellHeight(i32 fontPx) const
    {
        const i64 fp = (fontPx > 0) ? static_cast<i64>(fontPx) : 0;
        const i64 gh = (glyphH > 0) ? static_cast<i64>(glyphH) : 0;
        const i64 cellH = (baseFontPx > 0) ? (gh * fp) / static_cast<i64>(baseFontPx) : gh;
        if (cellH < 0)
        {
            return 0;
        }
        return (cellH > 10000000) ? 10000000 : static_cast<i32>(cellH);
    }
};

/// Lay `doc` out at `viewportW` x `viewportH` device px (0 height = the
/// 600 px default) using `styles` + `metrics`, returning an
/// arena-allocated DisplayList in paint order. Never null:
/// on arena exhaustion the returned list is empty / truncated. A subtree
/// nested past the native-stack / kWebMaxWalkDepth guard is rendered as plain
/// stacked text (no boxes or inline formatting) and counted in
/// DisplayList::flattenedSubtrees. The returned pointer and every item it
/// holds live in `arena`.
/// (Note: ComputeStyles / StyleMap / ComputedStyle live directly in the
/// duetos::web namespace — there is no nested `css::` namespace; the
/// `css.h` header just declares them here.)
DisplayList* LayoutDocument(const Node* doc, const StyleMap& styles, u32 viewportW, u32 viewportH,
                            const TextMetrics& metrics, Arena& arena);

/// Width-only form for headless callers (self-tests, host tests): lays out
/// against the default 600 px viewport height. The browser passes its live
/// height through the overload above, which `position: fixed` / `sticky`
/// and the root containing block resolve against.
DisplayList* LayoutDocument(const Node* doc, const StyleMap& styles, u32 viewportW, const TextMetrics& metrics,
                            Arena& arena);

/// Boot self-test: parses a small HTML doc, computes styles, lays it out
/// at a fixed width + metrics, and asserts the display list (styled div
/// FillRect at the expected rect; bold heading run at the expected y;
/// long paragraph wraps to >= 2 runs; stacked blocks' y offsets;
/// display:none emits nothing; text-align:center shifts a run's x).
/// Emits `[layout-selftest] PASS (...)`; on the first failed sub-check
/// fires KBP_PROBE_V(kBootSelftestFail, <#>) and emits a FAIL line.
void LayoutSelfTest();

namespace layout_detail
{
/// Resolve content `(outW, outH)` for an `<img>` replaced element from CSS
/// `width`/`height`, HTML `width`/`height` attributes, aspect-ratio fallback,
/// and `min/max` constraints. Defined in `layout_inline.cpp`.
void ResolveImageDimensions(const Node* node, const ComputedStyle& s, i32 cbWidth, i32 cbHeight, i32& outW, i32& outH);
} // namespace layout_detail

} // namespace duetos::web
