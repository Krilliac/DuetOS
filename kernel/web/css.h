#pragma once

/*
 * DuetOS — CSS cascade engine (computed style per DOM element).
 *
 * This consumes the DOM that kernel/web/dom.{h,cpp} + html.{h,cpp}
 * produce and emits one `ComputedStyle` per element. It is the input
 * the *next* swarm's layout/paint will consume — there is NO layout
 * and NO painting here. The job is strictly: tokenize/parse CSS,
 * match selectors, run the cascade (origin → specificity → source
 * order), inherit the inherited properties, and hand back a style
 * map keyed by Node*.
 *
 * Memory discipline (kernel rules: no naked new/delete, no libc):
 * every parsed rule, selector, declaration, and the per-node
 * ComputedStyle blocks are carved out of a caller-supplied
 * `duetos::web::Arena` (the SAME arena type the DOM uses — this
 * header reuses it, it does NOT define a second one). Arena
 * exhaustion is signalled by a null return / a truncated rule list;
 * nothing here faults or calls a global allocator.
 *
 * What is REAL:
 *   - Tokenizer + parser for stylesheets and inline `style="..."`.
 *   - Selectors: type, .class, #id, *, the descendant (space), child (>),
 *     adjacent-sibling (+) and general-sibling (~) combinators,
 *     compound (div.note#x), comma selector-lists. Specificity (a,b,c).
 *   - Structural pseudo-classes: :first-child, :last-child,
 *     :nth-child(N | even | odd | an+b).
 *   - Negation :not(simple) of a single simple selector; matches-any :is(...)
 *     (specificity of its most specific argument) and :where(...) (zero).
 *   - Attribute selectors: [attr], [attr="v"], [attr~="v"], [attr^="v"],
 *     [attr$="v"], [attr*="v"].
 *   - A practical ComputedStyle subset (see the struct below).
 *   - Value parsing: px, %, em/rem, named colors + #rgb/#rgba/#rrggbb/#rrggbbaa + rgb()/rgba().
 *   - Flexbox properties: display:flex/inline-flex, flex-direction, flex-wrap,
 *     flex-flow, justify-content, align-items (incl. baseline), align-self,
 *     align-content, order, flex-grow, flex-shrink, flex-basis, flex shorthand,
 *     gap/row-gap/column-gap, and min/max width & height.
 *   - Positioning, stacking, clipping & floats: position (static/relative/
 *     absolute/fixed/sticky), top/right/bottom/left, z-index, overflow/
 *     overflow-x/overflow-y (visible/hidden/clip/scroll/auto), float
 *     (none/left/right), clear (none/left/right/both).
 *   - Grid & Tables: display:grid/inline-grid/table/table-row-group/
 *     table-header-group/table-footer-group/table-row/table-cell,
 *     grid-template-columns/grid-template-rows (px, %, em/rem, fr, auto,
 *     repeat(N, ...)), grid-column-start/end, grid-row-start/end,
 *     grid-column/grid-row shorthands.
 *   - Per-edge borders: border-{top,right,bottom,left}{,-width,-color,-style}.
 *   - A built-in User-Agent default stylesheet.
 *   - Cascade UA < author, specificity then source order, !important (UA
 *     !important beats author !important; inline beats sheet), inheritance,
 *     and the CSS-wide keywords inherit / initial / unset for every modelled
 *     property. box-sizing: content-box | border-box.
 *
 * GAP (deliberately out of scope for this slice):
 *   - :hover and other dynamic/state pseudo-classes, ::before / ::after
 *     pseudo-elements.
 *   - The column combinator (||).
 *   - @media / @import / @font-face (parsed-past, not honored).
 *   - calc(), custom properties / var(), vh/vw units. We support px + % +
 *     em/rem + fr + a practical keyword subset.
 */

#include "util/types.h"
#include "web/dom.h"

namespace duetos::web
{

using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u8;

/// An sRGB color with 8-bit channels + alpha. `a == 0` is fully
/// transparent; the `transparent` keyword and an unset background map
/// to {0,0,0,0}.
struct Color
{
    u8 r = 0;
    u8 g = 0;
    u8 b = 0;
    u8 a = 255;

    constexpr bool operator==(const Color& o) const { return r == o.r && g == o.g && b == o.b && a == o.a; }
};

/// A CSS length: either an absolute pixel count, a percentage of some
/// layout-defined basis, or the `auto` keyword. We do not resolve
/// percentages here — that is layout's job; we only carry the kind +
/// magnitude through the cascade.
enum class LengthKind : u8
{
    Auto,
    Px,
    Percent,
};

struct Length
{
    LengthKind kind = LengthKind::Auto;
    i32 value = 0; // px or percent magnitude; meaningless when Auto

    static constexpr Length Px(i32 v) { return Length{LengthKind::Px, v}; }
    static constexpr Length AutoVal() { return Length{LengthKind::Auto, 0}; }
    constexpr bool IsAuto() const { return kind == LengthKind::Auto; }
};

enum class Display : u8
{
    Block,
    Inline,
    InlineBlock,
    Flex,
    InlineFlex,
    None,
    Grid,
    InlineGrid,
    Table,
    TableRowGroup,
    TableHeaderGroup,
    TableFooterGroup,
    TableRow,
    TableCell,
};

enum class FlexDirection : u8
{
    Row,
    RowReverse,
    Column,
    ColumnReverse,
};

enum class FlexWrap : u8
{
    Nowrap,
    Wrap,
    WrapReverse,
};

enum class JustifyContent : u8
{
    FlexStart,
    FlexEnd,
    Center,
    SpaceBetween,
    SpaceAround,
    SpaceEvenly,
};

enum class AlignItems : u8
{
    Stretch,
    FlexStart,
    FlexEnd,
    Center,
    Baseline,
};

enum class AlignSelf : u8
{
    Auto,
    Stretch,
    FlexStart,
    FlexEnd,
    Center,
    Baseline,
};

enum class AlignContent : u8
{
    Stretch,
    FlexStart,
    FlexEnd,
    Center,
    SpaceBetween,
    SpaceAround,
};

enum class Position : u8
{
    Static,
    Relative,
    Absolute,
    Fixed,
    Sticky,
};

enum class Overflow : u8
{
    Visible,
    Hidden,
    Clip,
    Scroll,
    Auto,
};

enum class FloatKind : u8
{
    None,
    Left,
    Right,
};

enum class ClearKind : u8
{
    None,
    Left,
    Right,
    Both,
};

enum class GridTrackKind : u8
{
    Auto,
    Px,
    Percent,
    Fr, // value scaled by kFlexFactorScale (1000 == 1fr)
};

struct GridTrack
{
    GridTrackKind kind = GridTrackKind::Auto;
    i32 value = 0; // px, percent, or milli-fr (1000 == 1fr)
};

/// Upper bound on parsed grid tracks per axis (bounds repeat() expansion).
inline constexpr u32 kMaxGridTracks = 64u;

/// A CSS Grid line placement value (`grid-column-start`, `grid-column-end`,
/// `grid-row-start`, `grid-row-end`): `auto`, a 1-based non-zero grid line
/// index (positive from start, negative from end of explicit grid), or
/// `span <positive-integer>`.
enum class GridLineKind : u8
{
    Auto,
    Line,
    Span,
};

struct GridLine
{
    GridLineKind kind = GridLineKind::Auto;
    i32 value = 0; // non-zero line index (Line) or positive track span count (Span)

    static constexpr GridLine AutoVal() { return GridLine{GridLineKind::Auto, 0}; }
    constexpr bool IsAuto() const { return kind == GridLineKind::Auto; }
};

/// Fixed-point scale for `flex-grow` and `flex-shrink` factors (1000 == 1.0).
/// Keeps layout strictly integer/fixed-point (no FPU/SSE in kernel code).
inline constexpr u32 kFlexFactorScale = 1000u;

/// Upper saturation bound on parsed `flex-grow` / `flex-shrink` factors
/// (1000.0). Bounds hostile stylesheet inputs so flex-factor sums stay well
/// within 64-bit integer range.
inline constexpr u32 kMaxFlexFactor = 1000000u;

inline constexpr bool IsFlexDisplay(Display d)
{
    return d == Display::Flex || d == Display::InlineFlex;
}

inline constexpr bool IsGridDisplay(Display d)
{
    return d == Display::Grid || d == Display::InlineGrid;
}

inline constexpr bool IsTableDisplay(Display d)
{
    return d == Display::Table;
}

inline constexpr bool IsClippingOverflow(Overflow o)
{
    return o == Overflow::Hidden || o == Overflow::Clip || o == Overflow::Scroll || o == Overflow::Auto;
}

enum class FontWeight : u8
{
    Normal,
    Bold,
};

enum class FontStyleKind : u8
{
    Normal,
    Italic,
};

enum class TextAlign : u8
{
    Left,
    Right,
    Center,
    Justify,
};

enum class WhiteSpace : u8
{
    Normal,
    Pre,
    Nowrap,
};

enum class BorderStyle : u8
{
    None,
    Solid, // any non-`none` style collapses to Solid in this subset
};

/// Per-edge box metrics (margin / padding). Top/right/bottom/left.
/// CSS initial value for margin and padding is 0px (not `auto`), so
/// `margin-*: auto` is distinguishable from an unset margin.
struct EdgeLengths
{
    Length top = Length::Px(0);
    Length right = Length::Px(0);
    Length bottom = Length::Px(0);
    Length left = Length::Px(0);
};

/// A single resolved border edge: width (px), color, on/off style.
struct Border
{
    i32 width = 0;
    Color color{0, 0, 0, 255};
    BorderStyle style = BorderStyle::None;
};

/// The computed style for one element. This is a *practical* subset of
/// CSS, not the full property set — enough for a text-document layout
/// engine to render headings, paragraphs, links, lists, and simple
/// boxes. Inherited properties (color, font-*, text-align, line-height,
/// white-space, list-style) propagate from the parent; everything else
/// resets to the initial values baked into this struct's defaults.
struct ComputedStyle
{
    // --- inherited ---
    Color color{0, 0, 0, 255};
    i32 fontSize = 16; // px
    FontWeight fontWeight = FontWeight::Normal;
    FontStyleKind fontStyle = FontStyleKind::Normal;
    TextAlign textAlign = TextAlign::Left;
    i32 lineHeight = 0; // px; 0 == "normal" (layout derives from fontSize)
    WhiteSpace whiteSpace = WhiteSpace::Normal;
    bool listStyleNone = false; // list-style: none

    // --- non-inherited ---
    Display display = Display::Inline;
    Color backgroundColor{0, 0, 0, 0}; // transparent
    bool underline = false;            // text-decoration: underline
    EdgeLengths margin{};
    EdgeLengths padding{};
    Border border{}; // single uniform border for all edges (subset)
    Length width = Length::AutoVal();
    Length height = Length::AutoVal();
    Length minWidth = Length::AutoVal();
    Length maxWidth = Length::AutoVal(); // Auto == `none` (unconstrained)
    Length minHeight = Length::AutoVal();
    Length maxHeight = Length::AutoVal(); // Auto == `none` (unconstrained)
    FlexDirection flexDirection = FlexDirection::Row;
    FlexWrap flexWrap = FlexWrap::Nowrap;
    JustifyContent justifyContent = JustifyContent::FlexStart;
    AlignItems alignItems = AlignItems::Stretch;
    AlignSelf alignSelf = AlignSelf::Auto;
    u32 flexGrow = 0;                  // scaled by kFlexFactorScale (0 == 0.0)
    u32 flexShrink = kFlexFactorScale; // scaled by kFlexFactorScale (1000 == 1.0)
    Length flexBasis = Length::AutoVal();
    Length rowGap = Length::Px(0);
    Length columnGap = Length::Px(0);

    // --- Wave 12 additions (all non-inherited, default-initialized) ---
    i32 order = 0;
    AlignContent alignContent = AlignContent::Stretch;
    bool hasAlignContent = false;
    Position position = Position::Static;
    Length top = Length::AutoVal();
    Length right = Length::AutoVal();
    Length bottom = Length::AutoVal();
    Length left = Length::AutoVal();
    i32 zIndex = 0;
    bool hasZIndex = false; // false == `z-index: auto`
    Overflow overflowX = Overflow::Visible;
    Overflow overflowY = Overflow::Visible;
    FloatKind floatKind = FloatKind::None;
    ClearKind clearKind = ClearKind::None;
    const char* gridTemplateColumns = nullptr; // arena-owned validated track list
    const char* gridTemplateRows = nullptr;    // arena-owned validated track list
    Border borderTop{};
    Border borderRight{};
    Border borderBottom{};
    Border borderLeft{};
    bool hasPerEdgeBorder = false;

    // --- Wave 25 additions (all non-inherited, default-initialized) ---
    GridLine gridColumnStart = GridLine::AutoVal();
    GridLine gridColumnEnd = GridLine::AutoVal();
    GridLine gridRowStart = GridLine::AutoVal();
    GridLine gridRowEnd = GridLine::AutoVal();

    // `box-sizing: border-box` (non-inherited): width/height/min-*/max-* then
    // name the border box, so layout deducts padding + border to get the
    // content box. Default content-box.
    bool boxSizingBorder = false;
};

// ---------------------------------------------------------------------
// Parsed stylesheet representation
// ---------------------------------------------------------------------

/// Structural pseudo-classes carried on a compound selector. `None`
/// means no structural constraint. `:nth-child(N)` carries its literal
/// position in `SimpleSelector::nthChild` (1-based; even/odd are mapped
/// to the nth=2/0 parity test below). `:nth-child(an+b)` carries its
/// coefficients in `SimpleSelector::nthA` / `nthB`.
enum class StructuralPseudo : u8
{
    None,
    FirstChild,      // :first-child / :first-of-type  (position 1)
    LastChild,       // :last-child  / :last-of-type   (position == count)
    NthChildLit,     // :nth-child(<integer>)  — match the Nth element child
    NthChildEven,    // :nth-child(even)
    NthChildOdd,     // :nth-child(odd)
    NthChildFormula, // :nth-child(an+b)  — match positions a*k + b (k >= 0)
    OnlyChild,       // :only-child / :only-of-type    (sole child of its set)
    Empty            // :empty (no element children and no non-empty text)
};
//
// The `ofType` and `fromEnd` flags on SimpleSelector modulate the pseudo
// above so the "-of-type", "nth-last-*", and "only-*" families reuse the
// same enum values rather than multiplying them:
//   ofType  — count only siblings sharing `el`'s tag name (the *-of-type
//             variants) instead of all element siblings.
//   fromEnd — count position from the last sibling (the nth-last-* variants).
// e.g. :nth-of-type(an+b)     == NthChildFormula + ofType
//      :nth-last-child(an+b)  == NthChildFormula + fromEnd
//      :nth-last-of-type(...) == NthChildFormula + ofType + fromEnd
//      :first-of-type         == FirstChild + ofType
//      :last-of-type          == LastChild + ofType
//      :only-of-type          == OnlyChild + ofType

/// The relationship between a compound selector and the compound to its
/// left (its `ancestor` link). The rightmost compound of a complex
/// selector is matched against the candidate element directly; each
/// link to its left is evaluated per this combinator.
enum class Combinator : u8
{
    Descendant, // "A B"  — B's match has some ancestor matching A
    Child,      // "A > B" — B's match's direct parent matches A
    Adjacent,   // "A + B" — B's immediately-preceding element sibling matches A
    General,    // "A ~ B" — some preceding element sibling of B matches A
};

/// The match operator of an attribute selector.
enum class AttrOp : u8
{
    Exists,     // [attr]
    Exact,      // [attr="v"]
    Whitespace, // [attr~="v"]  — v is one space-separated word of attr
    Prefix,     // [attr^="v"]
    Suffix,     // [attr$="v"]
    Substring,  // [attr*="v"]
};

/// One attribute selector clause on a compound, e.g. `[type="text"]`.
/// `name` is lowercased (HTML attribute names are case-insensitive);
/// `value` keeps the author's case. Chained via `next` so a compound may
/// carry several, e.g. `a[href][target="_blank"]`.
struct AttrSelector
{
    const char* name = nullptr;  // attribute name, lowercased
    const char* value = nullptr; // match value (Exists ignores it)
    AttrOp op = AttrOp::Exists;
    AttrSelector* next = nullptr;
};

/// One additional `.class` token on a multi-class compound selector
/// (e.g. `li.item.active`). The first class sits in
/// `SimpleSelector::className`; any extra classes chain via `next`.
struct ClassSelector
{
    const char* name = nullptr;
    ClassSelector* next = nullptr;
};

/// One simple compound selector, e.g. `div.note#x`. A complex selector
/// chains several of these via `ancestor`; the `combinator` field on each
/// compound describes how it relates to the compound on its left.
struct SimpleSelector
{
    const char* tag = nullptr;                        // type selector; nullptr == universal/none
    const char* id = nullptr;                         // #id (one supported)
    const char* className = nullptr;                  // primary .class
    ClassSelector* extraClasses = nullptr;            // additional .class tokens on this compound
    bool universal = false;                           // `*`
    StructuralPseudo pseudo = StructuralPseudo::None; // structural pseudo-class
    i32 nthChild = 0;                                 // literal N for NthChildLit
    i32 nthA = 0;                                     // 'a' coefficient for NthChildFormula
    i32 nthB = 0;                                     // 'b' offset for NthChildFormula
    bool ofType = false;                              // count only same-tag siblings (-of-type family)
    bool fromEnd = false;                             // count position from the last sibling (nth-last-*)
    AttrSelector* attrs = nullptr;                    // [attr...] clauses (linked list)
    // :not(...) arguments. Each entry is a compound/complex selector that
    // the element must NOT match. Chained via `notNext`.
    SimpleSelector* negations = nullptr;
    SimpleSelector* notNext = nullptr;
    // :is(...) / :where(...) arguments. `isGroups` is a chain (via `notNext`)
    // of holder selectors, one per :is()/:where() on this compound; each
    // holder's `anyOf` chain (via `notNext`) is the OR-list of its arguments.
    // The compound matches only if EVERY holder has at least one matching
    // argument (two :is() on one compound AND together).
    SimpleSelector* isGroups = nullptr;
    SimpleSelector* anyOf = nullptr;
    // :has(...) arguments. Each entry is a relative/complex selector that
    // must match inside (or relative to) the element. Chained via `notNext`.
    SimpleSelector* hasSelectors = nullptr;
    Combinator leadingCombinator = Combinator::Descendant;
    bool hasLeadingCombinator = false;
    // Relationship to the compound to the left (`ancestor`). For the
    // rightmost / only compound this is Descendant and unused.
    Combinator combinator = Combinator::Descendant;
    // The compound to the left of this one in a complex selector, or
    // nullptr if this is the leftmost. Combined with `combinator` above.
    SimpleSelector* ancestor = nullptr;
};

/// One declaration: `property: value`. The value is the raw,
/// whitespace-trimmed token string; the cascade interprets it per
/// property.
struct Declaration
{
    const char* property = nullptr; // lowercased
    const char* value = nullptr;    // trimmed raw value
    bool important = false;         // `!important`: applied in the cascade's second pass (css.cpp)
    Declaration* next = nullptr;
};

/// One rule: a selector (the rightmost compound of a complex selector)
/// + its declaration block + a precomputed specificity and source
/// order. A comma selector-list expands into one Rule per selector.
struct Rule
{
    SimpleSelector* selector = nullptr;
    Declaration* decls = nullptr;
    u32 specificity = 0; // packed (a<<16)|(b<<8)|c
    u32 order = 0;       // source order within the parsed sheet sequence
    bool userAgent = false;
    Rule* next = nullptr;
};

/// A parsed stylesheet: a singly-linked list of rules in source order.
struct StyleSheet
{
    Rule* rules = nullptr;
    Rule* tail = nullptr;
    u32 ruleCount = 0;
};

// ---------------------------------------------------------------------
// Per-node style attachment
// ---------------------------------------------------------------------

/// The computed-style map. Styles are attached *out of band* (the DOM
/// Node has no style pointer), keyed by Node*. Layout looks a node's
/// style up via `Get`. Backed by an arena-allocated parallel array.
struct StyleMap
{
    const Node** keys = nullptr;
    ComputedStyle* styles = nullptr;
    u32 count = 0;
    u32 cap = 0;

    /// Returns the computed style for `n`, or nullptr if `n` was not an
    /// element styled during ComputeStyles (e.g. a text/comment node).
    const ComputedStyle* Get(const Node* n) const;
};

// ---------------------------------------------------------------------
// API
// ---------------------------------------------------------------------

/// Parse a stylesheet from `css` (`len` bytes) into `sheet`, appending
/// rules. `userAgent` tags the rules as UA-origin (lower cascade
/// priority than author rules). Unknown @-rules are skipped without
/// choking. Safe to call repeatedly to layer sheets into one StyleSheet
/// (source order is preserved across calls).
void ParseStyleSheet(StyleSheet& sheet, const char* css, u32 len, bool userAgent, Arena& arena);

/// Parse an inline `style="..."` declaration block (no selector, no
/// braces) into a declaration list. Returns the head, or nullptr if
/// empty / out of arena.
Declaration* ParseInlineStyle(const char* style, u32 len, Arena& arena);

/// Append DuetOS's built-in User-Agent default stylesheet into `sheet`
/// (tagged userAgent=true). Call this before the author sheet so author
/// rules win ties.
void AppendUserAgentStyles(StyleSheet& sheet, Arena& arena);

/// Walk `doc`, matching `sheet` against every element, folding in each
/// element's inline style, and inheriting from the parent's computed
/// style. Returns a StyleMap keyed by Node*. The map and every style in
/// it are arena-allocated.
StyleMap ComputeStyles(const Node* doc, const StyleSheet& sheet, Arena& arena);

/// ComputeStyles with an explicit page-wide selector-matching step budget
/// (`pageSteps`; ComputeStyles uses an internal default of 2^24). Combinator
/// hops, `:is()`/`:where()`/`:has()`, structural pseudo-class scans, and
/// sibling/anchor walks draw from this pool; when a selector needs a step
/// after the pool reaches zero, the rule fails as a whole (including under
/// `:not()`). Purely local compound rules (tag / `#id` / `.class` / `[attr]`,
/// zero steps) and UA rules keep matching.
/// `outStepsUsed` (optional) receives the steps actually spent.
StyleMap ComputeStylesBudgeted(const Node* doc, const StyleSheet& sheet, Arena& arena, u32 pageSteps,
                               u32* outStepsUsed);

/// Parse a CSS color value (named / #rgb / #rrggbb / rgb() / rgba())
/// into `out`. Returns true on success. Exposed for the self-test.
bool ParseColor(const char* s, Color& out);

/// Parse a CSS length token ("12px", "50%", "1.5em", "2rem", "auto", bare
/// number) into `out`. Returns true on success.
bool ParseLength(const char* s, Length& out);

/// Parse a non-negative CSS `<number>` (e.g. "0", "1", "0.5", "2.25") into
/// fixed-point milli-units scaled by `kFlexFactorScale` (1000 == 1.0),
/// saturating at `kMaxFlexFactor`. Rejects negative values and trailing units.
bool ParseFlexFactor(const char* s, u32& out);

/// Parse a CSS `grid-template-columns` / `grid-template-rows` value supporting
/// `none`, `auto`, `px`, `%`, `em`/`rem`, `<number>fr`, and `repeat(N, ...)`.
/// Writes up to `cap` tracks into `out` and sets `countOut`. Returns true iff
/// valid.
bool ParseGridTrackList(const char* s, GridTrack* out, u32 cap, u32& countOut);

/// Parse a CSS Grid line placement value (`auto`, `<non-zero-integer>`, or
/// `span [<positive-integer>]`) into `out`. Returns true iff valid.
bool ParseGridLine(const char* s, GridLine& out);

/// Parse a single complex CSS selector (`sel`..`sel+len`) into an
/// arena-allocated right-anchored `SimpleSelector` chain, or nullptr if
/// empty / malformed / out of arena.
SimpleSelector* ParseSelector(const char* sel, u32 len, Arena& arena);

/// Return true iff element `el` matches the parsed complex selector `sel`
/// (combinator chain, attribute selectors, structural pseudos, `:not(...)`,
/// `:has(...)`, `:empty`).
bool MatchesSelector(const SimpleSelector* sel, const Node* el);

/// Per-call CSS selector step cap for JS query calls (`querySelector`,
/// `querySelectorAll`, `matches`, `closest`): shared by every element visited
/// in the call and also capped by / deducted from `Interp::stepBudget`.
inline constexpr u32 kMaxQueryMatchSteps = 1u << 20;

/// MatchesSelector drawing its matching steps from the caller-owned pool
/// `steps` (at most 20000 per selector) and charging back what it spent.
/// Spending the final available step can still produce a match; requesting
/// another step after the pool reaches zero fails the selector closed.
bool MatchesSelectorBudgeted(const SimpleSelector* sel, const Node* el, u32& steps);

/// Return true iff element `el` matches ANY comma-separated complex
/// selector in the selector list `selList` (`len` bytes). Uses `arena` as
/// transient scratch (rewound before returning so repeated DOM queries do
/// not consume the arena).
bool MatchesSelectorList(const char* selList, u32 len, const Node* el, Arena& arena);

/// Boot self-test: builds a small DOM + author sheet, computes styles,
/// and asserts specificity ordering, inline-over-sheet, inheritance, a
/// UA default, display:none, and color-equivalence. Emits
/// `[css-selftest] PASS (...)`; on first failed sub-check fires
/// KBP_PROBE_V(kBootSelftestFail, <check#>) and emits a FAIL line.
void CssSelfTest();

} // namespace duetos::web
