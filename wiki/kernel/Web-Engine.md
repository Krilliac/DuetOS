# In-Kernel Web Engine

> **Audience:** Kernel hackers, browser/UI hackers, security reviewers
>
> **Execution context:** Kernel — runs in the calling thread's context
> (the browser app thread / its fetch worker). All parsing, styling,
> scripting, layout and paint happen over bump arenas; no global mutable
> state.
>
> **Maturity:** v0 — every stage is boot self-tested. Renders a useful
> subset of real HTML/CSS; the JS engine runs a bounded ES2015+ subset. Many
> CSS/HTML/JS features are deliberately out of scope (see **Known
> limits**).

## Overview

DuetOS ships a from-scratch web rendering engine in
[`kernel/web/`](../../kernel/web/), driven by the
[`browser`](../../kernel/apps/browser.cpp) in-kernel app. It is **not** a
port of any existing engine — HTML parsing, the CSS cascade, a DOM, a
tree-walking JavaScript interpreter, block+inline layout, a paint /
display-list pass, and PNG/JPEG decoders are all native.

The pipeline for one page:

```
HTTP(S) fetch  ->  ParseHtml      ->  ComputeStyles   ->  run <script>s
(net/http,         (web/html.cpp,     (web/css*.cpp,      (web/js/* via
 tls_socket)        -> DOM tree)       cascade -> styles)  web/js_dom.cpp)
                                                              |
   framebuffer  <-  paint  <-  LayoutDocument  <-------------+
   (web/paint)      (display    (web/layout*.cpp: block +
                     list)       inline boxes -> DisplayList)
```

The fetch/transport half (DNS, TCP, TLS, HTTP redirects, keep-alive
connection pool + RFC 9111 response cache via `HttpCachedPooledRequest`,
cookies, the test trust store) lives in the browser app; the engine proper is
fetch-agnostic — `LayoutDocument` consumes a styled DOM and emits a
device-pixel `DisplayList` that the painter rasterises into an off-screen
RGBA canvas, then blits to the window.

## Components

| Area | Files | What's REAL |
|------|-------|-------------|
| HTML | `html.cpp`, `entities.cpp`, `dom.{h,cpp}` | Tokeniser + tree builder, void elements, comments, named/numeric entities, `<p>`/`<li>` recovery, raw-text elements (`script`/`style`/`title`/`textarea`) that close only on `</tag` followed by whitespace, `/` or `>` (so `</scripture>` inside a script stays text). Fragment parse (`ParseHtmlFragment`) backs `innerHTML`. |
| CSS | `css*.cpp` (`parse`, `apply`, `values`, `ua`) | Selector parse, specificity cascade (incl. **`!important` cascade tier**), inheritance, the UA sheet, `display:none`, the common box/text/colour properties (incl. **1/2/3/4-value `margin`/`padding` shorthands**, **`#rgba`/`#rrggbbaa` hex colours**, **`em`/`rem` length units**, **Flexbox properties** — `display:flex`/`inline-flex`, `flex-direction`, `flex-wrap`, `flex-flow`, `justify-content`, `align-items`, `align-self`, `flex-grow`/`flex-shrink`/`flex-basis`, `flex` shorthand, `gap`/`row-gap`/`column-gap` — and **`min-width`/`max-width`/`min-height`/`max-height`**). **Multi-class compound selectors** (`li.item.active`), **structural pseudo-classes** — `:first-child`/`:last-child`/`:nth-child(an+b\|even\|odd)`/`:empty`, the **of-type family** (`:first-of-type`/`:last-of-type`/`:nth-of-type`/`:only-of-type`), the **from-end variants** (`:nth-last-child`/`:nth-last-of-type`), and `:only-child` — **attribute selectors** (`[attr]`, `[attr=]`, `~=`/`^=`/`$=`/`*=`), the **`>`/`+`/`~` combinators**, and **`:not(...)` + `:has(...)` with simple, compound, or complex selector arguments**. |
| DOM bindings | `js_dom.cpp` | `document`/element host objects: `getElementById`, `getElementsByTagName`/`ClassName`, **`querySelector`/`querySelectorAll`/`matches`/`closest` backed by the full CSS selector engine** (combinators, multi-class, attribute, structural/relational pseudos, and comma selector lists), `classList` (`add`/`remove`/`contains`/`toggle`/`replace`/`item`/`length`), a **live event model** (`addEventListener`/`removeEventListener`/`dispatchEvent`/`click()` with capture + target + bubble phases over an unbounded event path (one interpreter step per node visited); a throwing listener no longer stops the walk or drops `preventDefault()`, the first error is re-raised afterwards; `stopPropagation` lets the same node finish while `stopImmediatePropagation` does not; engine-builtin and bound functions work as listeners and timer callbacks; `capture`/`once`/`passive` options with **`passive: true` `preventDefault()` suppression**, `stopPropagation`/`preventDefault`, `currentTarget`/`bubbles`/`key`/`keyCode`, and `JsDomContextDispatchEvent`/`Key`), tree navigation & mutation (`children`, `firstElementChild`, `lastElementChild`, `nextElementSibling`, `previousElementSibling`, `parentElement`, `lastChild`, `previousSibling`, `insertBefore`, `replaceChild`, `remove`, `cloneNode` (also of a fragment), `contains`), `<template>.content` (inert fragment, read by `innerHTML`, cloned deep), in-place `textContent`/`setAttribute` buffer reuse, and `innerHTML` get **and set**. |
| JavaScript | `js/*` | Two-pass lexer (see **Script size**) → Pratt parser → tree-walking interp. Closures, `arguments`, `?.`, `??`, `**`, the bitwise / shift operators and every assignment form incl. `&&=` `\|\|=` `??=`, `for`/`while`, recursion, objects/arrays, **`++`/`--` (prefix + postfix)**, **`try`/`catch`/`finally`/`throw`**, **prototype chain** (`Object.prototype`), **template literals**, object-to-primitive coercion, `JSON.parse`/`stringify`, **a bounded RegExp engine** (`regexp*.cpp` — bytecode + explicit backtrack stack, step-budget-bounded), `new` (native constructors and user functions), **`Promise`** (`then`/`catch`/`finally`, `resolve`/`reject`/`all`/`race`, `queueMicrotask`; microtask checkpoints after every timer callback, script and event dispatch; a tab-context reset drops still-queued jobs, see `JsDomContextPendingMicrotasks`; no async/await or `fetch` yet). Built-ins: `Array` (`isArray`, `map`/`filter`/`forEach`/`find`/`findIndex`/`some`/`every`/`reduce`/`slice`/`concat`/`reverse`/`shift`/`unshift`/`splice`/`includes`/`indexOf`/`join`/…), `String` (incl. function-replacer `replace`/`replaceAll`, regex capture-splicing `split`, UTF-8 NBSP `trim`/`trimStart`/`trimEnd`, `startsWith`/`endsWith`/`includes`/`repeat`/`padStart`/`padEnd`/`substring`/`lastIndexOf`/`fromCharCode`), `Number` (`isInteger`/`isSafeInteger`/`isFinite`/`isNaN`, the safe-integer constants, `toFixed`, `toString(radix)` with fractional digits), `Boolean`, `Math` (incl. `PI` `E` `trunc` `sign` `hypot` `log2` `log10` `cbrt`), `console.log`/`info`/`warn`/`error`/`debug` (one page console), `encodeURI(Component)`/`decodeURI(Component)` with `URIError`, **`Date`** (`new Date(ms\|isoStr\|y,m,...)`, `Date.now`, `Date.parse`, `Date.UTC`, UTC getters + setters, `toISOString`), `Object.keys`/`values`/`entries`/`assign`/`hasOwnProperty` (strict insertion order across multi-chunk objects), `parseInt(radix)`/`parseFloat`/`isNaN`/`isFinite`. |
| Layout | `layout*.cpp` (`layout`, `layout_inline`, `layout_flex`), `display_list.h` | Block formatting (vertical stacking, margin/border/padding box, width/height + min/max clamping), inline formatting (line boxes, word wrap, text-align), **CSS Flexbox** (`display:flex`/`inline-flex`, all 4 directions, `nowrap`/`wrap`/`wrap-reverse`, all 6 `justify-content` modes, `align-items`/`align-self`, integer fixed-point `flex-grow`/`flex-shrink`/`flex-basis` with CSS §9.7 min/max freeze loop, `gap`/`row-gap`/`column-gap`, nested flex containers, anonymous text flex items), `<img>` boxes, **anonymous-block wrapping**, the **block-in-inline split**, and **vertical margin collapsing** (adjacent-sibling + parent-child + empty-block). |
| Paint | `paint.cpp` | Fills, glyph runs, borders, image blits, clip rects, scroll offset → framebuffer. |
| Images | `png.cpp`, `jpeg.cpp` | PNG: greyscale/palette/truecolour ±alpha, bit depths **1/2/4/8/16**, **Adam7 interlacing**, tRNS (full 16-bit compare at depth 16), **APNG**. JPEG: baseline + progressive, 4:2:0 / 4:2:2 / greyscale. Both reject corrupt/truncated input. |

## Native-stack safety (important)

JS-to-JS calls do not recurse on the C++ kernel stack. The interpreter
([`js/interp.cpp`](../../kernel/web/js/interp.cpp)) runs them on its own
arena-backed frame stack, up to `kMaxCallDepth` (512) deep; past that it
raises a catchable `RangeError`. The kernel's arena stack is **128 KiB
usable** (32 pages + 1 guard page, see
[`kernel/mm/kstack.h`](../../kernel/mm/kstack.h)).

A **native-stack guard** still covers the parser and callbacks re-entered
from native code: when the current thread runs on a kstack-arena slot, it
returns `ErrorCode::Overflow` once the frame descends within
`kJsStackGuardMargin` of the slot's guard page. It measures bytes consumed
via `__builtin_frame_address`, not a frame count.

The **parser** recurses on the native kernel stack (the Pratt expression
chain *and* the statement-brace chain `ParseStatement`→`ParseBlock`,
whose frame carries a 2 KiB `tmp[256]`). Because per-level byte cost
differs ~10× between those paths, a single logical-depth cap can't be
both safe and non-rejecting — so `ParsePrimary` and `ParseStatement`
([`js/parser.cpp`](../../kernel/web/js/parser.cpp)) carry the **same
`__builtin_frame_address` guard** as `CallFunction`, bailing with a
graceful parse error (`p.Fail`, not a panic) near the guard page; a
coarse `kMaxParseDepth` backstop covers boot-context (non-arena) stacks.
This stops untrusted `(((…)))` / `{{{…}}}` from guard-faulting the
kernel. (Security audit SEC-007, CWE-674, 2026-06-07.)

### The same guard, engine-wide (2026-07-28)

The JS engine was for a while the *only* part of `kernel/web/` carrying
that guard, while the CSS parser, the selector matcher, the style walk
and the layout walk all recursed on the same stack over the same
page-supplied input. [`web/stack_guard.h`](../../kernel/web/stack_guard.h)
now exports the shared `WebStackExhausted()` (plus
`kWebMaxWalkDepth`, the coarse backstop for boot-context threads whose
stack is not an arena slot) and every one of those walkers uses it. The
measurement itself is in [`mm/stack_guard.h`](../../kernel/mm/stack_guard.h),
which the AML interpreter shares:

| Walker | File | Bail |
|---|---|---|
| `ParseCompound` ⇄ `ParsePseudo` (`:not()`/`:has()` nesting) | `css_parse.cpp` | drop the negation/relational clause (over-match) |
| `MatchFrom` (combinator chain) | `css.cpp` | report no-match |
| `CountElements`, `StyleSubtree` | `css.cpp` | iterative pre-order walk via intrusive DOM links (`NextInSubtree`, O(1) stack) |
| `ContainsBlockDescendant`, `LayoutBlock` ⇄ `LayoutBlockInInline` ⇄ `LayoutFlexContainer` | `layout.cpp`, `layout_flex.cpp` | no boxes for the subtree (plus bounded `kMaxFlexMeasureOps` / `kMaxFlexRelayoutOps` work budgets) |
| `CollectInlineRuns` | `layout_inline.cpp` | text not collected into runs |
| `FindById`, `CollectByTag`, `CollectByClass`, `QueryFindFirst`, `QueryCollect`, `SerializeChildren` | `js_dom.cpp` | iterative pre-order walk via intrusive DOM links (`NextInSubtree`, O(1) stack) |
| `GatherStyles`, `RunScripts`, `ExtractHtmlTitle` | `apps/browser.cpp` | iterative document-order walk via intrusive DOM links (O(1) stack, bounded by `Arena::kMaxNodes`) |

Every bail is a **visual degradation, never a fault**.

Two known-limits worth keeping in mind:

- **`:not()` nesting depth is capped at 32** (`kMaxSelectorNestDepth`).
  Per-level input cost was only ~6 bytes of stylesheet text, so a
  2–4 KB `<style>` block used to be enough to reach the guard page.
- **Selector matching is budgeted** at `kMaxMatchSteps` (20 000) steps
  per `Matches()` call and, for author rules in one style pass, at
  `kMaxPageMatchSteps` (2^24) in total (`ComputeStylesBudgeted`; the JS
  query family — `querySelector`, `querySelectorAll`, `matches`, `closest` —
  draws from a `kMaxQueryMatchSteps` (2^20) per-call pool that is also
  capped by and deducted from `Interp::stepBudget`). `MatchFrom`'s
  descendant and general-sibling arms, `:is()`/`:where()`/`:has()`,
  structural pseudo-class scans, and sibling/anchor walks all draw from
  `MatchBudget`. Requesting a step after the pool reaches zero fails the
  rule closed (as a whole, also under `:not()`), so pathological selectors
  under-style rather than peg the browser worker. Purely local compound
  rules (tag / `#id` / `.class` / `[attr]`, zero steps) and UA rules keep
  matching once the page pool is empty; the exhaustion is silent (a `GAP:`
  marker in `css.cpp`).

Separately, **`AppendChild` now enforces the DOM's
`HierarchyRequestError`** (`js_dom.cpp`). It previously had *no*
hierarchy check, so `a.appendChild(a)` built a cyclic node graph that
every element-scoped walker then recursed into **infinitely** — a
guaranteed guard-page overflow from one line of page JS. A depth guard
alone would not have retired that; the cycle had to be refused at the
mutation.

## Self-tests

Every stage boots a self-test, registered in
[`kernel/core/boot_bringup.cpp`](../../kernel/core/boot_bringup.cpp) via
`DUETOS_BOOT_SELFTEST`. A clean boot prints one `PASS` line each:

- `[png-selftest]` — rgba, rgb-paeth, palette+tRNS, gray±alpha, gray4
  (sub-byte), gray16 (16-bit), adam7 (interlaced) + corrupt/truncated
  rejection.
- `[jpeg-selftest]` — 4:2:0 / 4:2:2 / gray, progressive, garbage
  rejection.
- `[html-dom-selftest]` — nesting, void elements, entities, `<p>`/`<li>`
  recovery, comments, doc text.
- `[js-selftest]` — snippets covering precedence, closures, recursion, loops,
  `++`/`--` (prefix + postfix, ident/member/index lvalues),
  `try`/`catch`/`finally`/`throw` (caught/uncaught/re-throw/finally-order,
  plus the guard case proving a runaway loop in `try` is **not** caught),
  string methods, JSON round-trip, template literals, object coercion,
  plus runaway-loop / depth-cap / syntax-error error paths.
- `[css-selftest]` — cascade, specificity, inline, inheritance, UA,
  `display:none`, colour, the structural pseudo-class families (incl. the
  `:nth-child` vs `:nth-of-type` divergence on mixed-tag siblings), and
  Flexbox properties/shorthands.
  Also pins the `:not()` nesting bound: a 200-level `:not(` stylesheet
  must parse without faulting (check 22).
- `[js-dom-selftest]` — DOM queries and the `innerHTML` get/set round
  trip, plus the cyclic-`appendChild` refusal (self-append and two-node
  cycle rejected; a legitimate append still succeeds).
- `[layout-selftest]` — bg rect, bold heading, wrap, stacked-y,
  `display:none`, center-align, anon-block-wrap, block-in-inline,
  margin-collapse, parent-child-collapse, node-ref, and Flexbox row grow /
  gap / stretch / `align-self`.
- `[paint-selftest]` — fill, glyph pixels, borders, image blit, clip,
  scroll offset.
- `[browser-selftest]` — URL parse, HTTPS routing, cookies, redirect
  (loopback transport).
- `[dock-selftest]` / `[tabstrip-selftest]` / `[omnibox-selftest]` /
  `[startpage-selftest]` — the shell-redesign models (see below).

## Browser shell (Phase 1 redesign)

The browser app's chrome is a from-scratch redesign (Chrome × Comet ×
DuetOS — see the design spec
`docs/superpowers/specs/2026-06-04-browser-ui-redesign-design.md`). The
shell is built from small, value-semantic, boot-self-tested models under
[`kernel/apps/browser/`](../../kernel/apps/browser/), composed into the
live `DrawFn` / mouse routing in
[`browser.cpp`](../../kernel/apps/browser.cpp):

- **`DockSurface`** (`dock_surface.*`) — one movable surface with a
  Floating default and four Aero-snap dock targets, reused for both the
  **Assistant** (`✦`) and the **Library** (`▤`). State machine
  (`Hidden`/`Floating`/`Docked`) + snap-zone geometry; the toolbar buttons
  toggle them.
- **`TabStrip`** (`tab_strip.*`) — Chrome-style tabs with shrink-fit
  layout, dual-accent favicon chips, and new-tab/close hit-testing. Each
  tab has its own runtime (up to 16, `kMaxTabs`).
- **`Omnibox`** (`omnibox.*`) — the unified URL/search field + the toolbar
  control geometry (nav / pill / Ask / Library / menu). A typed URL without a
  scheme is fetched over HTTPS (port 443) via `OmniboxNormalizeUrl`
  (`omnibox_classify.h`); `localhost`, IPv4 literals and an explicit `:80` use
  HTTP; type `http://` for a cleartext site. A TLS failure is reported, never
  silently retried over HTTP. Old bookmarks holding a bare host still replay
  through `ParseUrl`'s http default.
- **`StartPage`** (`start_page.*`) — the new-tab command-center (wordmark,
  Ask/URL prompt, dual-accent shortcut tiles).
- **`tokens.h`** — the "DuetOS touch" motif set (corner radii, soft-shadow
  tiers, dual-accent palette).

**GAPs:** ASCII glyph fallbacks (no `✦`/`◁`/`▤` glyphs yet); browsing
history is in memory (32 entries) and is not saved. Docked surfaces reflow
the page, and drag-to-snap shows a ghost preview. The assistant dock has a
live v1 backend (see **Assistant dock backend** below) and
[Privileged-Origin Mode](Privileged-Origin.md) exists. Pixel layout is
verified by VM screenshot, not the headless self-tests.

## Assistant dock backend

The Assistant dock (`✦`) is no longer a placeholder. The backend
contract is one method —
[`AssistantRespond`](../../kernel/apps/browser/assistant_backend.h)
(`assistant_backend.h:20`), which maps a user message to a reply.
v1 ships a deterministic **LocalHeuristic**
([`assistant_heuristic.cpp`](../../kernel/apps/browser/assistant_heuristic.cpp)):
a small fixed intent set plus a graceful catch-all fallback, with no
external dependency. A reply that begins `navigate:<url>` is an
**intent** the dock host acts on (it performs the navigation); all
other replies are display text. The path is CI-testable —
`AssistantHeuristicSelfTest` (`assistant_heuristic_selftest.cpp`)
runs the intent set at boot.

The `RemoteLlm` backend and the sealed key store exist, but nothing calls
`BrowserConfigureRemoteAssistantFromSealed` yet, so the local heuristic is
the only live path.

## Known limits (greppable `// GAP:`)

- **JS:** `Array`/`String`/`Number` methods dispatch through a
  special-cased path: there is no `Array.prototype` or `String.prototype`
  object, so `Array.prototype.slice.call(x)` fails while `[].slice.call(x)`
  works. `new String(x)` / `new Number(x)` / `new Boolean(x)` give the
  primitive. `arguments` is not linked to the parameters, and writing past its
  end raises its `length`. Reading
  `undefined` always gives the value undefined, even where a parameter has
  that name. `(a?.b)()` calls with `this` undefined. No generators, `async`
  functions or `#private` names. `toFixed` rounds half-away and carries only
  binary32 precision. `**` and `Math.pow` are exact for whole numbers with an
  exponent under 64 and a result up to 2^53; outside that a negative base gives
  `NaN` (`(-2)**62`, `(-2.5)**2`) and `0**-1` gives 0. `Math.pow` does not
  convert string arguments. `TypeError` / `RangeError` raised by the engine are
  catchable, while the step-budget `Timeout` / stack-guard `Overflow`
  propagate **through** `try`/`catch` by design.
  The **RegExp** engine is a bounded subset supporting `g`, `i`, `m`,
  `s` (dotAll), `u` (unicode — UTF-8 code-point matching, `\u{H...}`,
  surrogate-pair combining, bounded `ReUnicodeRange` classes, strict
  identity-escape validation; without `u`, `\xHH` / `\uXXXX` match the character
  too, except surrogate escapes: a pair such as `\ud83d\ude00` matches only with
  `u`, and a lone half matches in neither mode; a class such as
  `[\u4e00-\u9fa5]` without `u` still matches single bytes, so `[\xA0]` also
  matches the second byte of U+00E0), and `y` (sticky — strict `lastIndex`
  anchoring across `exec`/`test`/`String.match`/`replace`/`split`/`search`,
  pinned by `selftest.cpp` 70b–70f and `tests/host/test_js_regexp_uy.cpp`);
  Wave 12 added positive/negative lookahead & lookbehind, numeric backreferences
  (`\1`..`\15`), Unicode property escapes (`\p{...}`/`\P{...}`), catchable
  `TypeError`/`RangeError`, `Symbol.toPrimitive`, ASI before postfix `++`/`--`,
  string-to-number coercion, and an iterative arena-backed deep-recursion VM
  (`tests/host/test_web_js_wave12.cpp`), and Wave 22 further extended JS
  type conversion/parser/interpreter semantics and CSS block/flex/grid/table
  layout fidelity (`kernel/web/js/{convert,interp,parser}.cpp`,
  `kernel/web/layout.cpp`, `tests/host/test_web_js_layout_wave22.cpp`). A backtrack/input-overflow safety valve
  (up to 16 MiB) may miss a match rather than hang.
  `Math` transcendentals carry soft-float (not double) precision;
  `Math.random` draws kernel entropy. **`Date`** operates in UTC (supports
  ISO-8601 / RFC-3339 date-string parsing via `new Date("...")` and
  `Date.parse`, `Date.UTC`, and UTC getters/setters, without local-timezone
  tables).
- **The step budget covers work inside a call (DP-16).** One evaluated node is
  one step; loops in the engine add 1 step per 64 items
  (`Interp::ChargeBulk`, remainder carried). `ArenaWorkGuard` at the
  `CallNative`, `hostGet` and `hostSet` dispatch points charges the arena bytes
  a call leaves behind, which covers every builtin that copies or serialises.
  Scans that allocate nothing charge themselves: array search / reverse / shift
  / sort, string compare (`===`, `==`, `<`, `Object.is`, `startsWith`,
  `endsWith`), index into non-ASCII text, trim and number parsing,
  for-in and spread. A property lookup (get, set, `in`, `hasOwnProperty`,
  `delete`, define) is charged by a `PropMeter` for the slots it saw along the
  whole prototype chain once they pass 256, and for the key bytes it compared
  or copied from 64 on; variable names are charged for their bytes too.
  `instanceof`, `isPrototypeOf` and the `__proto__` cycle check count one item
  per link. `JSON.parse` stops when the budget runs out inside one call. DOM
  id/tag/class/`textContent` walks charge one step per visited node like
  `querySelector`. Sibling and ancestor walks, attribute lists and values
  (`ReadAttr`, `SetAttribute`: class lists, inline style and dataset too) and
  the listener table use the bulk rate. A full miss on a
  4096-node page costs 4096 of the 5,000,000 steps, so a script gets about
  1,200 of them. Host test `tests/host/test_web_js_dom_caps.cpp`.
  **GAP:** variable lookup in a scope with hundreds of names is still one step,
  and an id/tag/class walk does not count the attributes of the nodes it visits.
- **Layout:** CSS Flexbox (`layout_flex.cpp`) implements `display:flex`/`inline-flex`,
  `flex-direction`, `flex-wrap`, `justify-content`, `align-items`/`align-self`
  (including `baseline`), `align-content`, `order`, `margin: auto`,
  `flex-grow`/`flex-shrink`/`flex-basis`/`flex`, `gap`, `min`/`max` clamping,
  and nested containers (`tests/host/test_web_flexbox.cpp`). Wave 12 added
  `position: static|relative|absolute|fixed|sticky`, `z-index` stacking contexts,
  `overflow: hidden|clip`, floats (`left`/`right`) + `clear`, CSS Grid
  (`grid-template-columns`/`rows`, `fr`/`px`/`repeat`/`gap`), HTML tables,
  block-in-inline decoration splitting, per-edge borders, `<template>` inert
  fragments, and HTML5 table foster-parenting (`tests/host/test_web_layout_wave12.cpp`).
- **Layout (scrolling):** layout places every display item at its
  `scrollY = 0` position and stamps a `ScrollAnchor` (`display_list.h`) on
  `position: fixed` and `position: sticky` subtrees; the painter and the
  browser hit-tester add `ScrollAnchorDy(anchor, scrollY)` at the live scroll
  offset, so a fixed header stays in view and a sticky box sticks at its
  `top`/`bottom` inset until its containing block runs out
  (`tests/host/test_web_render_h8.cpp`). `LayoutDocument` takes the viewport
  height (the browser passes its live body band and re-lays the page out from
  `BrowserTick` when the window size changes); the width-only overload keeps
  a 600 px default for headless callers. Fixed items add no scrollable page
  height. GAP: a sticky box inside an `overflow` clip stays in flow (nested
  scrollports never scroll), horizontal stickiness is resolved at
  `scrollX = 0` only (there is no horizontal page scroll), and nested sticky
  boxes follow only the outermost sticky ancestor.
- **CSS:** every rule that matches an element takes part in its cascade
  (the matched-rule scratch is sized to the sheet's rule count and heap
  sorted, O(n log n)); the sort key gives origin, specificity and the full
  32-bit source order separate bit ranges, so a sheet past 65535 rules
  cannot let source order outrank specificity. Compound/complex `:not(...)`
  and `:has(...)`, `:empty`, multi-class compounds, `!important` cascade
  ordering, 1/2/3/4-value
  `margin`/`padding` shorthands, `#rgba`/`#rrggbbaa` hex colours, and
  `em`/`rem` length units are supported. Still out of scope: `:nth-col` /
  column combinator (`||`) and dynamic/state pseudo-classes
  (`:hover`/`:focus` parse without breaking the rule but never match
  statically).
- **DOM:** `querySelector`/`querySelectorAll`/`matches`/`closest` reuse the
  full CSS selector engine (`ParseSelector` + `MatchesSelector`), and
  `CountElements` / `StyleSubtree` / `FindById` / `CollectByTag` /
  `CollectByClass` / `QueryFindFirst` / `QueryCollect` /
  `SerializeChildren` walk the DOM iteratively in O(1) native stack space.
  `getElementsBy*`/`querySelectorAll`/`children`/`childNodes` return array
  snapshots, not live collections. Window-manager mouse
  (`mousedown`/`mouseup`/`click`) and keyboard events route through the
  retained `JsDomContext`, and `passive: true` listeners enforce
  `preventDefault()` suppression.
- **DOM bindings (type safety and limits):** every host object carries a
  `JsHostKind` tag set through `ObjSetHost` (DOM node, classList, event,
  privileged binding), and every DOM native reads `this` and node arguments
  through checked accessors that also require the object to belong to the
  native's own `DomCtx`; a wrong-kind or foreign object (`.call` / `.apply` /
  `bind` with an event as an element, an element as an event, ...) throws
  `TypeError: Illegal invocation` instead of reinterpreting one payload as
  another (D-S1). Collections, text and attribute values have no fixed cap,
  and the wrapper cache is a growable hash, so `x === x` holds for every node
  (D-S20, D-S21). String *arguments* (selectors, attribute names, ids, tags,
  class names, classList tokens, event types, a non-string `innerHTML`) go
  through JS ToString at full length; they used to be cut to 64..256-byte
  stack buffers, so a long id or selector matched a different set and a long
  attribute name, token or event type aliased another. The listener table
  (grows in the JS arena from 32 to 512 live entries per page) compacts removed and fired-`once` tombstones, keeping
  registration order, when the outermost dispatch starts and ends and when a
  top-level registration finds it full. It never compacts while a dispatch is
  walking the slots (`DomCtx::dispatchDepth`), so a listener added during a
  dispatch never fires in that same dispatch. GAP: more than 512 *live*
  listeners per page (or 64 pending timers), or live listeners plus the
  tombstones made within one dispatch reaching the cap, drops the
  registration; the first drop per context is reported once in the page console
  (`[web] addEventListener dropped: listener table full`). Regression tests:
  `tests/host/test_web_js_host_kind.cpp`, `tests/host/test_web_js_dom_caps.cpp`.
- **CSSOM-lite:** `element.style` (inline `style` attribute, camelCase to
  kebab-case, `cssText`, `setProperty` / `getPropertyValue` / `removeProperty`)
  and `element.dataset` (`data-*`) are live facades; writes go through
  `SetAttribute` so the browser re-lays out. `getBoundingClientRect`,
  `offsetWidth/Height`, `clientWidth/Height` and `getComputedStyle` (display,
  position, color, background-color, font-size, width, height) read the layout
  the browser published with `JsDomContextSetLayout`, which it withdraws before
  rewinding its layout arena. GAP: values are the last layout (no forced
  reflow); other computed properties read `''`; shorthand / `!important` are
  not interpreted; `delete el.dataset.x` is unsupported. Code:
  `kernel/web/js_dom_cssom.cpp` (shared `DomCtx` / helpers in
  `kernel/web/js_dom_internal.h`). Tests:
  `tests/host/test_web_js_cssom.cpp`, `tests/host/test_web_js_geometry.cpp`.
- **Layout depth guard:** a subtree nested past `kWebMaxWalkDepth` (reachable
  only via JS `appendChild`) is rendered as plain stacked text by an iterative
  walk (`LayoutFlattenedText`) and counted in `DisplayList::flattenedSubtrees`.
  Every guard that would skip emitting a subtree flattens it (block, block-in-
  inline, float, `LayoutBoxFixed`, flex, grid and table cores and containers);
  only the measure-only flex guards bail silently. The wrap width floors at the
  viewport. The browser notes it on the status line. GAP: no boxes or inline formatting
  below the guard. Test: `tests/host/test_web_layout_deep.cpp`.
- **DOM:** `ParseHtmlFragment` seeds the element-specific *initial*
  insertion context (`table`/`tbody`/`thead`/`tfoot`/`tr`/`colgroup`/
  `select`), so `el.innerHTML = '<td>…'` on a `<tr>` parses correctly. It
  is not the full HTML5 insertion-mode state machine.
- **Layout (block/inline):** vertical margin collapsing handles
  adjacent-sibling + parent-child + empty-block, but parent-child re-seating
  is first-level only (a grandchild's larger margin lays out correctly but
  doesn't hoist the ancestor's border box); monospace metrics only.
- **PNG:** APNG (`PngIsApng` / `PngDecodeApng`: acTL/fcTL/fdAT, dispose +
  blend ops) is supported, and a frame's IDAT/fdAT data may follow ancillary
  chunks after its fcTL. 16-bit gray/RGB tRNS compares all 16 bits of a
  sample (8-bit and sub-byte depths use the sample's low byte). No
  gamma/ICC colour management; ancillary chunks other than tRNS are walked
  past, not interpreted.
- **HTTP keep-alive pool & response cache (W4-3 / US13):**
  `apps/browser.cpp::FetchUrl` routes non-injected fetches through
  `net::http::HttpCachedPooledRequest` backed by BSS-allocated
  `HttpConnectionPool` and `HttpResponseCache` tables (`PoolLock` held only
  for table ops, never across network I/O or `BrowserHttpClose`).
  `TlsState` is owned by the pooled connection and freed in
  `BrowserHttpClose`. Caching applies only to `GET` responses without
  `Set-Cookie`, without a request `Authorization` or `Cookie` header, without
  `Cache-Control: no-store` or `private`, and only when all response headers
  fit without dropping or truncation; cache keys and pooled connections carry
  the auth-session generation and `ScrubDesktopState` calls
  `BrowserPurgeHttpState` alongside `CookieJarClear()` on login, logout, and
  `su`. Privileged (pinned) origins
  always bypass the response cache and reuse a pooled TLS connection only
  when its recorded leaf SPKI matches one of the origin's pins.
- **TLS trust:** HTTPS verifies the server's full chain against x509's
  embedded **real** roots (incl. ISRG Root X1) — see
  `apps/browser.cpp::BrowserCertVerify`. Any certificate acting as an
  issuer must prove it is a CA (basicConstraints cA:TRUE + keyUsage
  keyCertSign — see [TLS Roadmap](../networking/TLS-Roadmap.md)), and a
  certificate carrying an unrecognised **critical** extension is rejected
  outright rather than having that constraint ignored. `nameConstraints`
  are enforced. Revocation is checked for the leaf only, by OCSP staple,
  online OCSP or CRL: a revoked certificate stops the page load; when the
  check cannot be completed the page loads and the status bar says
  "certificate revocation status unknown" (see
  [TLS Roadmap](../networking/TLS-Roadmap.md)). The roots are the NSS
  server-auth set (sites chaining to any other root fail closed).

Re-derive the live inventory with `git grep -nE "// (STUB|GAP):"
kernel/web`.

## JS arena call scopes (DP-13)

The JS engine allocates everything from one bump arena
(`kernel/web/js/arena.h`) and has no collector. Before DP-13 a call's `Env`,
rest array, strings and object temporaries stayed allocated until the eval
ended, so about 3,000 calls exhausted a tab's 256 KiB arena. Each JS closure
call (the iterative `Call` frame path in `interp.cpp`) now runs in an arena
**scope**: `Mark()` before the call `Env` is bound, `ScopeEnd()` when the
`JsCall` frame completes. The scope is released (the bump pointer rewinds)
only when the arena can prove no pointer into it survives:

- **Write barrier.** Every store of a pointer-bearing value, or any store that
  allocated, into a container calls `Arena::NoteMutation(container)`; the
  lowest mutated offset is tracked, and a scope is kept if it is below the
  scope's mark (an older container now reaches scope memory). The barrier
  lives in the `object.cpp` primitives (`ObjSet`, `ObjDefine`,
  `ObjDefineAccessor`, `ObjSetSym`, `ArrPush` / `ArrSet` / `ArrResize`,
  `EnvDefine`, `EnvAssign`) plus the few direct writers (`[[Prototype]]`
  assignment, `Object.setPrototypeOf`, `unshift`, `Object.defineProperty` on a
  non-configurable slot, the lazy `Function.props`). A store into an object
  born inside the scope is free, so the typical pure helper is released.
- **Host state.** A host callback or host property hook (DOM natives, timers,
  listeners, and every `kNativeCallback` function) can retain `JsValue`s in C++
  state, so those entry points call `Arena::Poison()` and the scope and all
  enclosing scopes are kept. Ordinary `Function.prototype.bind` results and
  builtin iterator `next()` are `kNativeCallback` too, so using them inside a
  call also keeps that call's scope (correct, but conservative).
- **Pinned allocations.** The frame / argument stack chunks and the cached RegExp
  scratch call `Arena::Pin()`; a release never rewinds below the pin watermark.
  A pin can be taken in the middle of a call (first RegExp, frame stack past
  128 frames, more than 64 pushed args), leaving a result below the pin while
  its later-written property tables and strings sit above it, so the result
  check uses the whole scope range `[mark, Used())`, not the releasable range.
- **Results.** A number / boolean / undefined / null result releases the scope;
  a returned string is moved down to the new top (`ScopeEndKeeping`); a returned
  object / function / symbol that lives inside the scope keeps it; an abrupt exit
  (throw, timeout) abandons the scope (`ScopeAbandon`).

Anything the checks cannot prove stays allocated, exactly the old behaviour. The
proof rests on the write-barrier audit above, so the guarantee is "audited safe
plus poison-tested", not safe by construction. Pinned by
`tests/host/test_web_js_scoped_arena.cpp` (20,000 calls leave usage flat;
returned strings / objects / closures, stores into globals, outer objects,
arrays, `this`, prototype links, function properties, accessors and thrown
objects stay valid, including results whose call took a mid-call pin), built
with `DUETOS_JS_ARENA_POISON_RELEASE` so released bytes read as `0xDD`. Define the same macro to re-run any other JS host test with
poisoning.

Closure calls, re-entrant `CallFunction` calls (builtin callbacks such as
`map` / `forEach`, listener and timer dispatch) and every loop-body iteration
(`for`, `while`, `for-of`, `for-in`; do-while and `switch` are lowered to
`for`) run in their own scope; a loop frame popped mid-body (throw, break
out, return) closes its scope kept, never released. Pinned by
`tests/host/test_web_js_arena_loop_scope.cpp` (200,000 iterations stay under
72 KiB of high-water mark, `Arena::Peak()`; the bound includes the ~66 KiB
Promise builtins baseline). The write barrier already skips
in-place non-pointer overwrites (`NoteStore` in `object.cpp`).

GAP: `super(...)` frames and straight-line top-level temporaries still
accumulate until the eval ends; a loop body that stores a pointer-valued
temporary into an outer binding keeps that iteration's scope; a
function that stores a pointer into any older object keeps its whole scope; a
string returned in a loop is re-allocated once per call (the previous value is
not reclaimed without a collector). A new direct writer of a JS container that
bypasses the `object.cpp` primitives must call `Arena::NoteMutation` itself.

## Script size

The lexer scans a script twice. The first pass counts the tokens and allocates
nothing; the second fills an array of exactly that size at the **top** end of
the arena (`Arena::AllocTop`), and `ParseScript` gives it back when the tree is
built. A `Token` is at most 32 bytes. A literal without escapes is a slice of
the source; one with escapes gets a buffer of its decoded length. What a script
keeps is therefore its tree plus its source: `JsDomContextRunScript` copies the
source into the JS arena, because the tree points into it and a page can rewrite
its own `<script>` text while a callback is still registered.

A script that does not lex or parse leaves nothing in the arena. Its message and
line go to the page console (`[web] script error, line N: ...`).

## Threading & Locking Model

Every stage (parse, style, script, layout, paint) runs in the
**calling thread's context** — the browser app thread or its fetch
worker — over per-page bump arenas with no global mutable state, so
two pages on two threads do not contend. JS calls run on the
interpreter's own frame stack; the native-stack guard described under
**Native-stack safety** above covers the parser and native re-entry.
There is no engine-wide lock.

## Capability / Privilege Surface

The engine reaches the network only through the kernel HTTP/TLS
stack (`net/http`, `tls_socket`). The engine runs in the kernel, so
these HTTP and TLS calls are **not** capability-gated.

There is no Content-Security-Policy support. Unprivileged page script has
no network API of its own: there is no `fetch` or `XMLHttpRequest`, and
`window.duetos.net.fetch` exists only on an armed privileged origin. A
script can still cause requests through the DOM, for example by adding an
`<img>`. HTTP redirects check the origin: a cross-origin hop drops the
caller's `Cookie` and `Authorization` values and never replays a POST
body. Elevated-origin behaviour is described in
[Privileged-Origin Mode](Privileged-Origin.md). See
[Capabilities](../security/Capabilities.md).

**Dense-array index bound.** Integer array indices `>= kMaxArrayIndex`
(`2^24`, in `js/object.h`) are treated as ordinary string-keyed
properties on both the write (`DoAssign`) and read (`EvalExpr` Index)
paths, and `ArrEnsure` grows capacity in `u64` with a clamp. This stops
a hostile script index such as `a[4294967295]` from wrapping a `u32`
capacity to 0 and driving an out-of-bounds kernel-heap write. Regression
cases live in `js/selftest.cpp` (snippets 24–26). (Security audit
SEC-002, CWE-787/190, 2026-06-07.)

**Native-method receiver guard.** The String/Array prototype methods are
first-class values, so a script can detach one and call it on a wrong-tag
receiver (`var f = [].push; f(1)`, or stashing `"x".charCodeAt` on a
plain object). `CallNative` (`js/builtins.cpp`) validates the receiver
tag up front — String methods require a `String` receiver, Array methods
an `isArray` object — returning a `BadState` type-error instead of
blind-casting `recv.as.str`/`recv.as.obj` into a kernel null-deref or
wild-pointer read. Regression cases: `js/selftest.cpp` snippets 27–29.
(Security audit SEC-101, CWE-843/476, 2026-06-17.)

## See also

- [In-Kernel Apps](Kernel-Apps.md) — the `browser` app shell, chrome, and
  navigation.
- [Subsystem Isolation](Subsystem-Isolation.md) — why the engine is a
  kernel-owned single source of truth, not a per-ABI facade.
- [Memory Management](Memory-Management.md) — the kstack arena the JS
  native-stack guard keys off.
