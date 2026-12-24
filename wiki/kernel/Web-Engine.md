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
| JavaScript | `js/*` | Two-pass lexer (see **Script size**) → Pratt parser → tree-walking interp. Closures, `arguments`, `?.`, `??`, `**`, the bitwise / shift operators and every assignment form incl. `&&=` `\|\|=` `??=`, `for`/`while`, recursion, objects/arrays, **`++`/`--` (prefix + postfix)**, **`try`/`catch`/`finally`/`throw`**, **prototype chain** (`Object.prototype`), **template literals**, object-to-primitive coercion, `JSON.parse`/`stringify`, **a bounded RegExp engine** (`regexp*.cpp` — bytecode + explicit backtrack stack, step-budget-bounded), `new` (native constructors and user functions), **`Promise`** (`then`/`catch`/`finally`, `resolve`/`reject`/`all`/`race`, `queueMicrotask`; microtask checkpoints after every timer callback, script and event dispatch; a tab-context reset drops still-queued jobs, see `JsDomContextPendingMicrotasks`; no `fetch` yet), **`Map` / `Set` / `WeakMap` / `WeakSet`** (see **Map and Set**). Built-ins: `Array` (`isArray`, `map`/`filter`/`forEach`/`find`/`findIndex`/`some`/`every`/`reduce`/`reduceRight`/`slice`/`concat`/`reverse`/`shift`/`unshift`/`splice`/`fill`/`copyWithin`/`includes`/`indexOf`/`lastIndexOf`/`join`/…), `String` (incl. function-replacer `replace`/`replaceAll`, regex capture-splicing `split`, UTF-8 NBSP `trim`/`trimStart`/`trimEnd`, `startsWith`/`endsWith`/`includes`/`repeat`/`padStart`/`padEnd`/`substring`/`lastIndexOf`/`fromCharCode`), `Number` (`isInteger`/`isSafeInteger`/`isFinite`/`isNaN`, the safe-integer constants, `toFixed`, `toString(radix)` with fractional digits), `Boolean`, `Math` (incl. `PI` `E` `trunc` `sign` `hypot` `log2` `log10` `cbrt`), `console.log`/`info`/`warn`/`error`/`debug` (one page console), `encodeURI(Component)`/`decodeURI(Component)` with `URIError`, **`Date`** (`new Date(ms\|isoStr\|y,m,...)`, `Date.now`, `Date.parse`, `Date.UTC`, UTC getters + setters, `toISOString`), `Object.keys`/`values`/`entries`/`assign`/`hasOwnProperty` (strict insertion order across multi-chunk objects), `parseInt(radix)`/`parseFloat`/`isNaN`/`isFinite`. |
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

The margin must cover everything that runs between one check and the next:

- The regular-expression compiler recurses once per group, so it checks at
  every `(`. The depth cap (`kReMaxParseDepth`) alone allowed more than the
  margin.
- `name` and `length` of a bound function walk the chain of `bind()` calls in
  a loop, one step of the budget per level.
- Debug builds compile the engine, the CSS code and the layout with `-O2`
  (`kernel/CMakeLists.txt`). At `-O0` single engine frames are 16 to 22 KiB
  and a flex container takes 13 KiB, more than the margins leave.

`tests/host/test_web_js_native_stack.cpp` runs the engine on a real 128 KiB
stack slot, starting at every depth, and fails when a run passes the end. It
uses the debug kernel's `-O2 -fstack-protector-all`, but the host compiler's
frames differ from the kernel's, so its spare bytes are no kernel figure.
`tools/debug/native-recursion-report.py` lists the call cycles without a check
and the measured frame sizes of a build. Functions that share a name (one per
source, in an anonymous namespace) are listed apart, each with its file.

The step budget also pays for work on text whose size the script chose, one
step per 64 characters (`Interp::ChargeBulk`; what is left over counts towards
the next call; the search loops of `indexOf`, `includes`, `split` and `replace`
count per call instead): searches, comparisons (the bytes compared), the walk to a
UTF-16 index in non-ASCII text, and parsing (text to number in operators and
`parseInt`/`parseFloat`, `JSON.parse`, `Date.parse`, `RegExp` patterns,
`encodeURI`/`decodeURI`), `trim`, `console.log`, `split`, and
`replace`/`replaceAll` (the replacement once per match, and the result). Plain
copies are cheaper, one step per 512 bytes: string `+`, and the arena bytes any
other native or DOM call leaves behind (**The step budget covers work inside a
call** below). New natives that loop over a string or an array must call
`Tick()` or `ChargeBulk()` too.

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
- **`Omnibox`** (`omnibox.*`) — the toolbar control geometry (nav / pill /
  Ask / Library / menu) of the unified URL/search field. The text in it is
  edited through `apps/text_edit_core.h` (see **Address bar and keys** below).
  A typed URL without a
  scheme is fetched over HTTPS (port 443) via `OmniboxNormalizeUrl`
  (`omnibox_classify.h`); `localhost`, IPv4 literals and an explicit `:80` use
  HTTP; type `http://` for a cleartext site. A TLS failure is reported, never
  silently retried over HTTP. Old bookmarks holding a bare host still replay
  through `ParseUrl`'s http default.
  A typed line goes to the Assistant instead only when it is `?...`,
  `@page ...`, `ask <calculation or page command>`, `= ...`, or the whole line
  is a calculation or unit/base conversion (`OmniboxShouldRouteToAssistant`).
  Dates, ranges, ratios, phone numbers, model names, bare literals and plain
  command words are searches. A temperature is a conversion only when the line
  ends at the target unit (`100 f in c`, `100 c to fahrenheit`); `100 f in
  california` is a search. Two years with the earlier one first (`2020 - 2024`,
  spaced any way) are a range and a search; the later one first (`2024 - 1990`)
  is a sum. Three numbers joined by the same `-` or `/`, spaced any way, are a
  date and a search when one end is a year and the other two can be a day and a
  month (`2024 - 12 - 25`, `25 / 12 / 2024`); `100 - 12 - 25` is a sum.
  `= ...` computes any of them.
- **`StartPage`** (`start_page.*`) — the new-tab command-center (wordmark,
  Ask/URL prompt, dual-accent shortcut tiles). Home is `duet://welcome`; Docs
  is the in-tree wiki on GitHub (`kBrowserDocsUrl`).
- **`PageStore`** (`page_source.h`) — per-tab committed URL and fetched source.
  The Assistant, Save and the favicon lookup read the active tab's record, so
  they follow tab switches and ignore half-typed URL-bar text. Closing a tab or
  logging out wipes the record.
- **`tokens.h`** — the "DuetOS touch" motif set (corner radii, soft-shadow
  tiers, dual-accent palette).

### Address bar and keys

The address bar is a one-line editor over `g_state.url`:
[`kernel/apps/text_edit_core.h`](../../kernel/apps/text_edit_core.h)
(`LineEdit`) holds the caret, the selection and the scroll position; it is
header-only and has no browser dependency, so other one-line fields can use it.
It accepts printable ASCII only, so a pasted line break or tab never reaches
the buffer, and it stops at the buffer's capacity (`kUrlCap`).

**The bar and the tab's address are two things.** The address of the page a
tab shows or is loading is its `PageStore` record (`ActiveTabAddress()`):
`StartFetch` writes it when a navigation starts, the fetch worker when a
response lands on a redirect target. `g_state.url` is the user's text only
while the bar has the keyboard (`Mode::UrlEdit`). Every focus change goes
through `SetMode`, and leaving the bar in any way (Esc, a click elsewhere, a
toolbar button, the Assistant, a list) copies the tab's address back, so
outside an edit the bar names the page on screen. The one exception is an
address that waits for a load to be stopped (`g_queued_nav`, below): the bar
shows where the tab is going. Tab titles, the error page, bookmarks, Ctrl+C,
the per-tab saved state and the privileged-origin checks read the tab's
address, never the bar. The lock (`BarNamesSecurePage`) stands only beside the
address of an HTTPS page that has landed; while a page loads, after a load
failed, and beside typed or waiting text the bar shows the globe.

- A navigation that starts (Enter, a link, Back / Forward, Reload, a tile, a
  tab switch) ends an edit and shows its address.
- A redirect that lands while the bar has focus: untouched text follows it and
  is selected again; text the user typed meanwhile is left alone. The tab
  takes the landed address either way, and Esc shows it.
- Enter while another page loads, in the bar or in the History / Bookmarks list
  (a double-click on a bookmark too), stops that load and keeps the new address
  in `g_queued_nav` (`GoToAddress`); `BrowserTick` starts it once the fetch
  token is free (one navigation at a time stays the rule). Stop or Esc forgets
  it, and so does anything else that changes the tab or what it shows first (a
  tab switch, closing the tab, Home, another navigation). If the bar has
  the keyboard again by then, the tab goes to the queued address and the bar
  keeps its text, caret, selection and focus (`ResumeUrlEdit`).
- Ctrl+T or `+` while a page loads stops that load and sets
  `g_new_tab_pending`: the bar is cleared, focused and the new tab's from that
  moment, and `BrowserTick` opens the tab with whatever was typed when the
  fetch token is free (`OpenPendingNewTabLocked`). Enter before the tab could
  open queues the address for the new tab. Stop, or Esc in that bar or on the
  page, takes the request back (`ForgetQueuedNavigation`). An address that was
  waiting in the old tab is dropped, as Stop drops it; the old tab keeps the
  address it was loading and loads it again when it is selected.
- An address or a new tab that waits belongs to the session it was typed in:
  `BrowserTick` follows a shell `su` / `login` (`LoginDesktopFollowSession`)
  before it starts either, and the reset drops both.
- A navigation whose worker cannot be started is a failed load of the new
  address: the old page is dropped, the error page names the new address and
  Reload retries it.
- While a page loads the body shows "Fetching... please wait." and under it
  the status line: what the load is doing, or what is waiting for it to end
  ("Stopping the page that was loading...").
- The History / Bookmarks list stays on screen when a load starts under it (F5),
  because it keeps the keyboard; the load's status line moves into the list's
  footer. Esc closes the list, a second Esc stops the load. The painter and
  the double-click share the row geometry (`ListVisibleRows`, `ListFirstRow`),
  so only a row that is painted can be opened: not one cut off by the window,
  behind the Library or the Assistant, or under the "Arm access" dialog.
- What an action of the user did (Mark, Remove, Save, a download, no more
  history, no more tabs) is a notice (`NoticeSet`), painted in the band at the
  bottom of the pane (`DrawNotice`) on a page, a list, a load and the start page
  alike. It goes when the tab goes elsewhere. The status line is only for what a
  load is doing. Mark says "bookmarked" only when the list is on disk;
  otherwise the notice keeps the reason `SaveBookmarks` gave.
- A press that follows another one within the double-click time and 8 pixels
  counts only for the thing the series started on. For what is in front of the
  browser (the "Save download" dialog, a menu, another window) the mouse reader
  sees to that ([Compositor](../subsystems/Compositor.md), Double-Click); for
  what the browser shows in its own window `PressGuard` does
  (`apps/browser/press_guard.h`): the second press on a panel's X or on the "Arm
  access" dialog does not open the row, link or dialog that is there now, and
  does not click a page that landed in between. The tab strip and the toolbar
  are one thing here and act on what is there: a double-click on a tab's X
  closes two tabs, because the next one slides under the pointer, as in other
  browsers. A double-click opens a list row only when
  both presses were on that row. A Library history row does not open while a
  landing has just moved the rows.
- The "Save download" dialog opens when the server answers, so it takes an
  answer only after a pause without a press or a key (`DialogRequirePause`,
  `drivers/video/dialog.h`); Esc cancels at once.
- The Assistant and the Library, when they float, keep their place in the
  browser window (`DockSurface::floatRect` counts from the client's corner) and
  are fitted into it when it moves or shrinks.
- Reload (R, F5, Ctrl+R, the button) after a failed or stopped load retries the
  tab's address: such a load never reached the history.
- Every copy the browser makes is stored with `WindowClipboardSetTextUntrusted`
  ([Auth and Login](../security/Auth-and-Login.md), clipboard).

| Key | In the address bar |
|-----|--------------------|
| Left / Right / Home / End | move the caret; with Shift, extend the selection |
| Backspace / Delete | remove the selection, else the character before / after the caret |
| Ctrl+A / Ctrl+C / Ctrl+X / Ctrl+V | select all / copy / cut / paste (the desktop clipboard) |
| Enter | navigate, search, or ask the Assistant; while another page loads, stop it and go to the new address next |
| Esc | leave the bar, which shows the tab's address again; stops a page that is still loading and forgets an address, or a new tab, waiting for it |

A click on the bar, Ctrl+L, Tab / U, Ctrl+T and the `+` button focus it with the
whole address selected, so typing replaces the address. A second click places
the caret. Outside the bar, Ctrl+C copies the page address and Esc stops a
load.

Every key first goes through `RouteBrowserKey`
([`key_route.h`](../../kernel/apps/browser/key_route.h)), one pure decision
taken before the older per-mode code: a focused text field gets the text keys,
the start page has no one-letter shortcuts (a character typed there starts an
address), and a Ctrl chord never types its letter. The one-letter shortcuts
(`b` `f` `r` `h` `l` `m` `s` `t` `w` `j` `k` `n`) work on a loaded page and on
the error page only. The key loop in `kernel/core/boot_tasks.cpp` hands the
Browser every Ctrl chord plus Left / Right / Delete through `BrowserFeedKey`.

Chrome text is drawn with the 8 px console font and the framebuffer has no
clip rectangle, so every string is cut to its box first
([`text_fit.h`](../../kernel/apps/browser/text_fit.h)): one line is elided
with `..`, a block (the address on the error and loading pages) is wrapped.
The start page's tiles get narrower in a narrow window and the last ones are
left out when they no longer fit (`StartPage::TileRect`; a tile that is not
shown cannot be clicked). Log lines about a page name the site only
([`url_origin.h`](../../kernel/apps/browser/url_origin.h): scheme, host and
port; a path, query or fragment can carry a token).

### Page canvas

A page is painted on its own canvas, not on the browser's window colour: white
with the engine's black default text, unless the page sets a background on
`<html>` or, when `<html>` has none, on `<body>`
([`page_canvas.h`](../../kernel/apps/browser/page_canvas.h)). That colour
covers the whole canvas, below the end of the content too. `RelayoutFromDoc`
computes it with the display list and keeps it per tab. The CSS colour function
`light-dark(a, b)` resolves to `a`: the browser always renders the light
scheme.

Tests: `test_text_edit_core`, `test_browser_omnibox_keys`,
`test_browser_address_bar` (the real `SubmitUrlBar`, `CancelUrlBar`,
`BrowserFeedChar`, `RunKeyRoute`, `Reload`, `NavigateBackForward`, the tab
switches, `BookmarkCurrent`, `SaveBookmarks`, `DrawList`, `BrowserOnDoubleClick`,
`DrawFn`'s choice of what fills the body pane, the lock and the address lines of
`StartFetch` / `DoFetch`, cut out of `browser.cpp`),
`test_browser_page_canvas`, and check 1 of `OmniboxSelfTest` at boot. Home and
End reach the bar from a USB keyboard through the HID navigation-key mapping
([Input](../drivers/Input.md), `test_hid_keyboard_nav_keys`).

**GAPs (Phase 1):** the Assistant's question line has no caret or selection
(paste appends; Ctrl+A / C / X do nothing there); the address bar has no mouse
drag selection, word jumps or undo; there is no framebuffer clip rectangle, so
the privileged-origin dialog (fixed 520 px) can still extend past a narrower
window, and so can the start page's wordmark below about 100 px of content
width; typed text is not kept when the bar loses focus; an address entered
during a load, and a tab asked for during one, start only when that load's
worker has let go: stopping ends a network wait at once, but a page that is
already being parsed is finished first; closing a
tab, switching tabs, opening History or Bookmarks, a click in the Library
panel, Mark, Save and link clicks are refused without a message while a page
loads (one fetch worker owns the page
state; `// GAP:` on `BrowserCloseTab`). ASCII glyph fallbacks (no `✦`/`◁`/`▤` glyphs yet); browsing
history is in memory (32 entries) and is not saved. Docked surfaces reflow
the page, and drag-to-snap shows a ghost preview. The assistant dock has a
live v1 backend (see **Assistant dock backend** below). See also
[Privileged-Origin Mode](Privileged-Origin.md). Pixel layout is verified by VM screenshot, not
the headless self-tests.

## Assistant dock backend

The dock runs an on-device **LocalHeuristic**
([`assistant_heuristic.cpp`](../../kernel/apps/browser/assistant_heuristic.cpp),
contract in
[`assistant_backend.h`](../../kernel/apps/browser/assistant_backend.h)): page
summary / links / headings / status / error explanation, DuetOS shortcuts and
commands, a calculator and unit conversions, and `navigate:<url>` intents the
dock host acts on.

- **Page reading.** One bounded pass over the tab's fetched source. Raw-text
  elements (`script`, `style`, `textarea`, `title`, ...) and comments end only
  at their own terminator; text is decoded as UTF-8; links resolve like the
  page loader's and only `http`, `https` and `duet` are listed.
- **Calculator.** One typed value (64-bit integer, exact fraction, or error)
  with checked arithmetic; the output form depends only on the final value.
- **Remote model** ([`assistant_remote.cpp`](../../kernel/apps/browser/assistant_remote.cpp);
  off unless configured, and nothing calls `BrowserConfigureRemoteAssistantFromSealed` yet, so the shipped UI has the on-device path only). Only the
  question is sent. A line starting `@page ` also sends the page's title,
  address (without userinfo, query or fragment) and an excerpt. The transcript
  states which was sent. If the request fails, the on-device answer computed
  from the same page at submit time is shown. Replies are display text only and
  never navigate.

Tests: `test_browser_assistant_fixes`, `test_apps_browser_wave12`,
`test_browser_page_store`, `test-browser-assistant-context-contract.py`, and
`AssistantHeuristicSelfTest` at boot.

Known limits: the summary reads the fetched source, not the script-modified
DOM. Web engine, seen in a VM on 2026-12-21: a large page opened in a second tab
painted blank (those tabs get 512 KiB render arenas, the likely cause).

## Known limits (greppable `// GAP:`)

- **JS:** `Array`/`String`/`Number` methods dispatch through a
  special-cased path. `Array.prototype` is an object (see **Array methods**);
  there is still no `String.prototype` or `Number.prototype`. `new String(x)` / `new Number(x)` / `new Boolean(x)` give the
  primitive. `arguments` is not linked to the parameters, and writing past its
  end raises its `length`. Reading
  `undefined` always gives the value undefined, even where a parameter has
  that name. `(a?.b)()` calls with `this` undefined. No `#private` names.
  **Generators and async functions** (`function*`, `yield`, `yield*`,
  `async` functions, arrows and methods, `await`) run as coroutines
  (`kernel/web/js/coroutine.h`): a body that stops has its frames moved off
  the shared frame stack and moved back when it goes on. Missing: async
  generators, `for await` and top-level `await` (such a script is refused as
  a whole); generator functions have no `prototype`; a generator's parameter
  defaults are evaluated by its first `next()`, not by the call. At most 32
  bodies can be running inside each other (16 when each is resumed by a
  script's own `next()` call), then a `RangeError`. A loop inside such a body
  that suspends keeps what each pass allocates until the page goes (about
  0.6 KiB for each block with its own `let` / `const`, DP-13). A stop is
  charged for what it moves, and no class can extend a generator or an async
  function. **Numbers are IEEE-754 binary64** in integer
  code (`kernel/util/soft_double.h`; see the Design-Decisions entry "Page
  scripts compute binary64 in integer code"): arithmetic, `%`, `Math.sqrt`,
  literals and string-to-number conversion round correctly, a number prints as
  its shortest round-trip text, and `toFixed` / `toPrecision` /
  `toExponential` / `toString(radix)` print exact digits. `Math.exp`, `log`,
  `log2`, `log10`, `pow`, `cbrt`, `sin`, `cos`, `tan` are within 0.501 units in
  the last place. `Math.asin` / `acos` / `atan` / `atan2` and the hyperbolic
  functions are missing. `TypeError` / `RangeError` raised by the engine are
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
  `kernel/web/layout.cpp`, `tests/host/test_web_js_layout_wave22.cpp`). Its limits
  are in **RegExp limits**.
  `Math.random` draws 53 bits of kernel entropy. **`Date`** has one time zone
  (UTC) and one locale (en-US): `getTimezoneOffset()` is 0 and the
  `toLocale*String` functions ignore their arguments
  (`kernel/web/js/date_text.h`). `new Date(date)` copies the time value, and
  text that is no date gives an invalid Date (`getTime()` is `NaN`, the text
  forms are `Invalid Date`, `toJSON()` is `null`, `toISOString()` throws).
  `Date.parse` reads ISO 8601 / RFC 3339, the output of `toString` and
  `toUTCString`, month-name forms in any order (`March 7, 2025`,
  `7 Mar 2025 10:00 PM +0100`) and `3/7/2025`; other legacy forms that
  browsers guess at give `NaN`. Signed years have six digits
  (`-000001-01-01T00:00:00Z`). `Date()` without `new` is the current time as
  text, except when a builtin calls it (`[1].map(Date)`).
- **The step budget covers work inside a call (DP-16).** One evaluated node is
  one step; loops in the engine add 1 step per 64 items
  (`Interp::ChargeBulk`, remainder carried). `ArenaWorkGuard` at the
  `CallNative`, `hostGet` and `hostSet` dispatch points charges the arena bytes
  a call leaves behind, which covers every builtin that copies or serialises.
  Scans that allocate nothing charge themselves: array search / reverse / shift
  / sort, for-in and spread, and the work on text listed under the stack checks
  above. A property lookup (get, set, `in`, `hasOwnProperty`,
  `delete`, define) is charged by a `PropMeter` for the slots it saw along the
  whole prototype chain once they pass 256, and for the key bytes it compared
  or copied from 64 on; variable names count the same way, over every scope up
  to the one that has the name. Work beside the code that runs counts as well:
  what a `yield` or `await` moves (`CoSuspend`), statements that a call scans
  for `var`s and never reaches, long literals, bound, rest and `apply`
  arguments, class members, per-pass copies of `let` bindings, and a string
  handed back through many calls.
  `instanceof`, `isPrototypeOf` and the `__proto__` cycle check count one item
  per link. `JSON.parse` stops when the budget runs out inside one call. DOM
  id/tag/class/`textContent` walks charge one step per visited node like
  `querySelector`. Sibling and ancestor walks, attribute lists and values
  (`ReadAttr`, `SetAttribute`: class lists, inline style and dataset too) and
  the listener table use the bulk rate. A full miss on a
  4096-node page costs 4096 of the 5,000,000 steps, so a script gets about
  1,200 of them. Host test `tests/host/test_web_js_dom_caps.cpp`.
  **GAP:** an id/tag/class walk does not count the attributes of the nodes it
  visits.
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
- **Keys:** when the page has the keyboard and a `keydown` listener,
  `RouteBrowserKey` (`kernel/apps/browser/key_route.h`) answers `Page`: the
  listener runs first (at `<body>`, bubbling to `document`), and the browser's
  own action for the key follows unless it called `preventDefault()`. The page
  never gets what is typed in the address bar, the Assistant, a list or the
  start page, nor keys pressed while a page loads or the privileged-page dialog
  is open, and it cannot take the reserved keys: Ctrl+T/W/L/R/B/H/J, Ctrl+Tab,
  Ctrl+A/C/X/V, Alt chords and F5. Events carry `key`, `code`, `keyCode`,
  `which` and the four modifier flags (`page_key.h`, US layout). Missing:
  `keyup` and `keypress`, function keys other than F5 (the desktop does not
  pass them on), `repeat`, and a target other than `<body>`.
- **Element properties** (`kernel/web/js_dom_props.cpp`): one table maps the
  properties that mirror an attribute (`href`, `src`, `alt`, `title`, `hidden`,
  `disabled`, `type`, `tabIndex`, `colSpan`, ...) to it, for the elements that
  have them; `a.href` and `img.src` read as absolute addresses. `el.onclick = f`
  and `onclick="..."` are one listener slot per node and type: replacing keeps
  the place in the order, `null` removes it, `return false` cancels the event,
  and an attribute is compiled when the first event of its type passes. Also
  `nodeType`, `nodeName`, `nodeValue`, `data`, `ownerDocument`, `append`,
  `prepend`, `replaceChildren`, `before`, `after`, `replaceWith`,
  `insertAdjacentHTML` / `Element` / `Text` and `createDocumentFragment`. The
  built-in style sheet hides `[hidden]`. Missing: `value` and `checked` of form
  controls, URL parts (`a.host`), enumerated attributes other than `type`, and
  the element and document scopes of an attribute handler; an address over 255
  bytes reads as it was written.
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
- **Host state.** A host callback or host property hook can retain `JsValue`s
  in C++ state. The interpreter calls `Arena::Poison()` before each one (the
  scope and all enclosing scopes are kept) unless the callback has promised to
  tell the arena itself: `JsFunction::hostNotes` for a callback,
  `HostKindNotes(kind)` in `object.h` for the hooks of a host object kind. The
  DOM binding makes that promise (`Method()` in `js_dom.cpp`; the node, event,
  classList, style, dataset and computed-style objects): its hooks copy what
  they keep into the DOM arena, and the four places that do keep a JS pointer
  say so where they store it (the wrapper map, the listener table, the timer
  table, the pinned ancestor scratch). `Function.prototype.bind` results and
  builtin iterator `next()` keep nothing either. Promise resolving functions,
  the privileged binding and RegExp property writes still poison. A new host
  kind or callback starts as "keeps something".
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

**Turns.** A timer callback or a host event dispatch (`JsDomContextRunTimers`,
`JsDomContextDispatchEvent` / `DispatchKey`) runs with its microtask checkpoint
as one turn, `Arena::TurnBegin` / `TurnEnd` (`HostTurn` in `js_dom.cpp`): a
scope around everything the callback does, so a clock that writes
`textContent` once a second, or a menu clicked all day, uses no lasting script
memory. Before this every tick and every click, heard or not, left its
allocations in the tab's 256 KiB arena, and after some hundreds of them every
later callback failed with OutOfMemory. A queued promise job keeps the scopes
inside the turn but not the turn (`Arena::RetainForTurn`); a turn that ends
with jobs still queued is kept. A dispatch for which no listener of that type
is registered allocates no event object at all. Pinned by
`tests/host/test_web_js_timers.cpp` (5,000 ticks and clicks of each kind) and
`test_web_js_page_events.cpp` (10,000 key presses and clicks, with async and
generator listeners too), both built with `DUETOS_JS_ARENA_POISON_RELEASE`.

GAP: there is still no collector. A callback that stores a new string, object
or closure in an older variable or property keeps the memory of its whole
turn, also when the value is replaced on the next tick (`last = e.type` in a
listener, `setTimeout(function () {...})` with a fresh closure from inside a
callback, an `await` that is still waiting when the turn ends, the first
wrapper made for a node). Numbers and booleans are free.
Such a page still runs out of script memory, only later -- revisit with a
collector or a second space for values that outlive their turn.

GAP: `super(...)` frames and straight-line top-level temporaries still
accumulate until the eval ends; a loop body that stores a pointer-valued
temporary into an outer binding keeps that iteration's scope; a
function that stores a pointer into any older object keeps its whole scope; a
string returned in a loop is re-allocated once per call (the previous value is
not reclaimed without a collector). A new direct writer of a JS container that
bypasses the `object.cpp` primitives must call `Arena::NoteMutation` itself.

## RegExp limits

A page pattern runs against page text, so `ReExecBudgeted`
(`js/regexp_exec.cpp`) has hard bounds. What a script sees at each:

| Bound | At the bound |
|-------|--------------|
| Room for saved positions, `kReStackWords` (78 KB: about 3,900 for a pattern without groups, about 400 at the limits), and nested lookarounds (32) | catchable `RangeError` |
| Script memory for the matcher's stacks (about 80 KB, once per page) | `OutOfMemory` (not catchable) |
| Steps per call (500,000) | catchable `RangeError` |
| Pattern size (2,048 instructions, 15 groups) | catchable `RangeError` |
| The script's own step budget | `Timeout` (not catchable) |

Since 2026-12-24 a repeated **single character** (`a+`, `.*`, `[^>]*`, `\w{2,}`,
greedy or lazy, also with `u` and inside a lookbehind) is one `Repeat`
instruction: the VM scans in a loop and keeps one saved position however often
it repeats. It used to need one per round, and at 512 the search dropped that
start and went on with a later one: `/^\w+$/` was false for 600 letters, and
`s.replace(/<[^>]*>/g, '')` left a tag of more than 512 characters in, without
an error. A search that runs out of saved positions now ends there, because an
earlier start could still have matched.

An optional round of a group that matches nothing does not count, and every
round starts with fresh captures (`/([ab]*)?c/` on `c` leaves group 1
undefined). Leaving a `{n,m}` repeat at one optional round leaves all later
ones too, so `/(a|a*.{2,}?){1,3}?c/` tries its rounds in the order of the
standard.

A repeated **group** saves a position only where it has another way to go on:
`LookAhead` (`js/regexp_exec.cpp`) drops a branch that fails on its first
character, and what lies below a branch that would end the match. So
`/"(?:[^"\\]|\\.)*"/`, `/^(?:\w+\s*)+$/` and `/(?:ab)+/` take texts of tens of
thousands of characters. A pattern that begins with a run of one character does
not try again from inside a run that led nowhere, so `/\s+$/` is linear.

Since 2026-12-24 a search that reaches the step cap throws the same
`RangeError`. It used to answer "no match", and
`/a*b|<script>/.test('a'.repeat(1000) + '<script>')` was false: a page's own
filter let through what it had not looked at. GAP: V8 answers such a search
after a long time, here the script gets the error -- revisit with a linear-time
matcher for patterns without backreferences.

Pinned by `tests/host/test_web_grid_regexp_wave25.cpp`
(`TestJsRegExpLongRepeat`) and `test_web_js_es6.cpp`
(`TestRegExpWithoutMemory`).

## Array methods

Arrays resolve their methods by name in `GetMemberImpl` (`js/builtins.cpp`),
not through a prototype link. Since 2026-12-24:

- **`Array.prototype` is an object**, built when a script first reads it
  (`ArrayPrototype`; it would otherwise cost every tab several KiB). It holds
  the same function values an array hands out, so
  `Array.prototype.slice.call(x)` works, and what a page adds to it (a
  polyfill) is found on every array.
- **Array-likes.** The methods that only read their receiver (`slice`, `join`,
  `indexOf`, `lastIndexOf`, `includes`, `map`, `filter`, `forEach`,
  `find*`, `some`, `every`, `reduce*`, `at`, `flat*`) also take any object
  with a `length`: `CallNative` reads it into a fresh array first
  (`ArrayLikeToArray`, one step per element, RangeError from
  `kMaxArrayIndex`). `concat` takes such an object as one element, as the
  language says. The methods that change their receiver still demand a
  real array (SEC-101, below).
- **Callbacks.** `forEach` / `map` / `filter` / `some` / `every` / `find*` /
  `flatMap` pass their second argument as `this`. They and `reduce` /
  `reduceRight` read the length once, so `a.forEach(x => a.push(x))` ends,
  and skip an element a callback removed (`find` / `findIndex` see it as
  undefined, as `findLast` / `findLastIndex` do).
- `lastIndexOf`, `fill`, `reduceRight` and `copyWithin` exist.

GAP: a builtin method that a page replaces on `Array.prototype` still wins on
arrays; arrays do not link to the object through `[[Prototype]]`;
so `[].map === Array.prototype.map` and `Object.create(Array.prototype)
instanceof Array` are false, as is `Array.isArray(Array.prototype)`. With an array-like receiver a
callback's third argument is the copy, and a string receiver is refused.
`map` over an array that a callback shortened gives a shorter result instead
of one with holes.

Pinned by `tests/host/test_web_js_es6.cpp` (`TestArrayPrototype`).

## Map and Set

`Map`, `Set`, `WeakMap` and `WeakSet` (`kernel/web/js/collections.cpp`,
ECMA-262 24.1 to 24.4) share one insertion-ordered hash table in the JS
arena: an entry array plus an open-addressed index of entry numbers, keys
compared with SameValueZero (`NaN` finds `NaN`, `-0` is stored as `+0`, an
integer and a float that compare equal are one key, strings hash by UTF-16
unit). Methods: `get` / `set` / `add` / `has` / `delete` / `clear` / `size` /
`forEach` / `keys` / `values` / `entries` / `[Symbol.iterator]`, and the
constructors take any iterable. The instances are host objects tagged
`JsHostKind::Collection`; every method checks that tag and the collection
kind, so `Map.prototype.get.call({})` and `Set.prototype.add.call(new Map())`
throw a TypeError.

- **Prototypes are built on first use** (`CollectionPrototype`): the methods
  of all four would otherwise take about 8 KiB of every tab's 256 KiB.
- **Bounds.** Every probe and every entry stepped over is charged to the step
  budget, string keys by their bytes and a table rebuild by its entries, so
  colliding keys cost the page its own budget. `clear()` works in place, and a
  full table drops its deleted entries in place when they are a quarter of it;
  else it doubles (at most `kMaxCollectionEntries`). A page can empty a map, or
  add and delete, on every timer tick for as long as it is open.
- **Changes during iteration.** Every entry has an insertion number that rises
  along the table. An iterator or a `forEach` whose entries moved looks for the
  first number after the last it visited, so it visits entries added meanwhile,
  skips deleted ones, and continues after `clear()`.
- **Subclasses.** `class X extends Map` (`Set`, `Promise`) works: `super()`
  hands its entries to the instance. The four and `Promise` throw without `new`.
- **Arena scopes (DP-13).** A store of a pointer-bearing key or value notes the
  storage, growth notes the collection, so entries outlive the call that
  stored them; a collection that stays local to a call is released with it.

GAP: the storage a growing table leaves behind is not freed (no collector).
GAP: `WeakMap` / `WeakSet` hold their keys strongly.
GAP: `new Map(iterable)` does not call a patched `Map.prototype.set`;
`Object.prototype.toString.call(map)` says `[object Object]`.

Pinned by `tests/host/test_web_js_es6.cpp` (`TestCollections`) and, with
released memory poisoned, `tests/host/test_web_js_arena_loop_scope.cpp`
(`TestCollectionsKeep`).

## Building a string with `+=`

`html += row` in a loop used to copy the whole text for every row and leave
the old copy behind (no collector), so 200 rows of 100 bytes needed about
2 MB and ended in OutOfMemory near row 60. A `name += expr` **statement** on a
string variable now appends behind the text it already has
(`EnvAppendString` in `object.cpp`, `JsOwnedStr` in `object.h`):

- The string such a statement stores is referenced by the variable's slot and
  by nothing else. `JsString::owned` marks it. Every way of copying a value out
  of a variable clears the mark (`EnvGet`, `EnvCloneOwn`, `EnvCopyValues`, and
  `EvalStmt` for the statement's own value), and from then on it is an ordinary
  immutable string: the next `+=` makes a new one.
- While the mark is set the next append writes in place. A buffer that is too
  small is replaced by one of twice the new length, so n appends copy O(final
  length) bytes; the first buffer is exact, so one `s += x` costs what it did.
  In-place appends store no pointer, so the loop iteration or call around them
  is released as usual.
- The statement reads the variable before it runs its right-hand side, and a
  call there can append to the same variable. The length at the read is kept
  in the frame: if the text has grown since, the front part is copied out and
  counts, as the language says (`s += f()`).
- Every string stays NUL-terminated at its length. Sharing one buffer between
  a shorter and a longer string was ruled out for that reason
  ([Design Decisions](../reference/Design-Decisions.md)).

Not covered: a right-hand side that is an object (its conversion can run
script), an append that would fuse a surrogate pair, `const`, and any target
that is not a plain variable name.

GAP: `obj.html += row` and `arr[i] += row` still copy the whole text each
time -- revisit by giving property slots the same ownership rule.

Pinned by `tests/host/test_web_js_dom_caps.cpp` (`TestStringAppend`: 20,000
bytes in a tab arena, and every way of taking a second reference first) and
`tests/host/test_web_js_scoped_arena.cpp` (`TestAppendInPlace`, with released
memory poisoned).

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
an `isArray` object (the ones that only read it also take an array-like
object, copied into a fresh array first; see **Array methods**) — returning a
`BadState` type-error instead of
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
