/*
 * Hosted unit test for DuetOS Wave 24 Track 4 (Web Engine / JS MSVC Portability
 * + Remaining CSS/Layout/JS Software Depth).
 *
 * Covers:
 *   - kernel/web/stack_guard.h (MSVC-portable frame address & kstack guard math)
 *   - kernel/web/js/{parser,interp,convert,builtins,selftest}.cpp
 *   - kernel/web/{layout,layout_inline,layout_flex}.cpp
 *
 * Verifies:
 *   1. Portable stack guard (`CurrentStackFrameAddr`, `WebStackExhausted`,
 *      `IsStackFrameNearKernelGuard` exact slot/guard/margin boundaries) and
 *      parser depth-cap graceful rejection
 *   2. Wave 24 JS builtins & coercion fidelity: `Array.prototype.{at,flat,
 *      flatMap,findLast,findLastIndex}`, `String.prototype.at`,
 *      `Object.{fromEntries,hasOwn,is}`, `hasOwnProperty` canonical array index
 *      fix, `padStart`/`padEnd`/`join`/`repeat` coercion & `RangeError`, and
 *      SEC-101 detached-receiver `TypeError` guards on all new methods
 *   3. Wave 24 CSS/Layout depth: `position: sticky` containing-block clamping
 *      (top & bottom with non-zero `cbY`), HTML table `rowspan` (incl.
 *      `rowspan="0"`, `rowspan`+`colspan`, tall-cell row expansion, and CSS2
 *      row-bg-behind-cell paint order), `white-space: nowrap`, `text-align:
 *      justify`, deep inline nesting (>550 nested `<span>`s via iterative
 *      `CollectInlineRuns` & `ContainsBlockDescendant`), and stretched
 *      `overflow: hidden` flex item clip-rect synchronization
 *   4. Boot selftest batteries: `JsSelfTest()`, `CssSelfTest()`, `LayoutSelfTest()`
 *
 * Coordinator CMake wiring (tests/host/CMakeLists.txt):
 *   add_host_test(web_depth_wave24)
 *   target_compile_definitions(test_web_depth_wave24 PRIVATE DUETOS_HOST_TEST=1)
 *   target_sources(
 *       test_web_depth_wave24
 *       PRIVATE
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/lexer.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/parser.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/value.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/convert.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/object.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/builtins.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp_exec.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/interp.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/engine.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/selftest.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/dom.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/entities.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/html.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/css.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/css_parse.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/css_apply.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/css_values.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/css_ua.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/css_selftest.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/layout.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_inline.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_flex.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_selftest.cpp"
 *   )
 *   if(NOT MSVC)
 *       target_compile_options(test_web_depth_wave24 PRIVATE -Wno-conversion -Wno-sign-conversion)
 *   endif()
 */

#include <cstdio>
#include <cstdlib>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "mm/kstack.h"
#include "util/string.h"
#include "web/css.h"
#include "web/display_list.h"
#include "web/dom.h"
#include "web/html.h"
#include "web/js/engine.h"
#include "web/layout.h"
#include "web/stack_guard.h"

namespace
{

int g_failures = 0;
bool g_sawJsPass = false;
bool g_sawCssPass = false;
bool g_sawLayoutPass = false;

bool StrContains(const char* hay, const char* needle)
{
    if (!hay || !needle)
    {
        return false;
    }
    const duetos::u32 nlen = static_cast<duetos::u32>(duetos::core::StrLen(needle));
    for (duetos::u32 i = 0; hay[i] != '\0'; ++i)
    {
        bool match = true;
        for (duetos::u32 j = 0; j < nlen; ++j)
        {
            if (hay[i + j] != needle[j])
            {
                match = false;
                break;
            }
        }
        if (match)
        {
            return true;
        }
    }
    return false;
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    if (!s)
    {
        return;
    }
    if (StrContains(s, "[js-selftest] PASS"))
    {
        g_sawJsPass = true;
    }
    if (StrContains(s, "[css-selftest] PASS"))
    {
        g_sawCssPass = true;
    }
    if (StrContains(s, "[layout-selftest] PASS"))
    {
        g_sawLayoutPass = true;
    }
    if (StrContains(s, "FAIL"))
    {
        std::fprintf(stderr, "SELFTEST FAIL: %s\n", s);
        ++g_failures;
    }
}
void SerialWriteHex(duetos::u64) {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId, duetos::u64, duetos::u64)
{
    ++g_failures;
}
} // namespace duetos::debug

namespace duetos::core
{
[[noreturn]] void BoundsCheckedFailed(const char*, usize, usize)
{
    std::abort();
}
u64 RandomU64()
{
    return 0x123456789ABCDEF0ULL;
}
} // namespace duetos::core

namespace duetos::time
{
u64 RealtimeFiletime()
{
    return 116444736000000000ULL + 17000000000000000ULL;
}
} // namespace duetos::time

namespace
{

using duetos::i32;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::core::ErrorCode;
using duetos::core::Result;
using duetos::core::StrEqual;
using duetos::core::StrLen;

void CheckTrue(bool cond, const char* expr, int line)
{
    if (!cond)
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s\n", __FILE__, line, expr);
        ++g_failures;
    }
}

void CheckEq(i32 got, i32 want, const char* label, int line)
{
    if (got != want)
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s (got=%d want=%d)\n", __FILE__, line, label, got, want);
        ++g_failures;
    }
}

void CheckStrEq(const char* got, const char* want, const char* label, int line)
{
    if (!got || !want || !StrEqual(got, want))
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s -- got \"%s\", want \"%s\"\n", __FILE__, line, label,
                     got ? got : "(null)", want ? want : "(null)");
        ++g_failures;
    }
}

#define EXPECT_TRUE(c) CheckTrue(static_cast<bool>(c), #c, __LINE__)
#define EXPECT_EQ(a, b, lbl) CheckEq((a), (b), (lbl), __LINE__)

// =========================================================================
// 1. Portable Stack Guard Tests
// =========================================================================

void TestPortableStackGuard()
{
    const u64 frameAddr = duetos::web::CurrentStackFrameAddr();
    EXPECT_TRUE(frameAddr != 0u);
    EXPECT_TRUE(!duetos::web::WebStackExhausted());
    EXPECT_TRUE(!duetos::web::WebStackExhausted(duetos::web::js::kJsStackGuardMargin));

    const u64 base = duetos::mm::kKernelStackArenaBase;
    const u64 arenaBytes = duetos::mm::kKernelStackArenaBytes;
    const u64 slotBytes = duetos::mm::kKernelStackSlotBytes;
    const u64 guardBytes = duetos::mm::kKernelStackGuardPages * duetos::mm::kPageSize;
    const u64 margin = duetos::web::kWebStackGuardMargin;

    // Outside arena: always false.
    EXPECT_TRUE(!duetos::web::IsStackFrameNearKernelGuard(0u, margin));
    EXPECT_TRUE(!duetos::web::IsStackFrameNearKernelGuard(base - 1u, margin));
    EXPECT_TRUE(!duetos::web::IsStackFrameNearKernelGuard(base + arenaBytes, margin));

    // Slot 0: inside guard page and at exact guard+margin floor -> true; +1 byte -> false.
    EXPECT_TRUE(duetos::web::IsStackFrameNearKernelGuard(base, margin));
    EXPECT_TRUE(duetos::web::IsStackFrameNearKernelGuard(base + guardBytes - 1u, margin));
    EXPECT_TRUE(duetos::web::IsStackFrameNearKernelGuard(base + guardBytes + margin, margin));
    EXPECT_TRUE(!duetos::web::IsStackFrameNearKernelGuard(base + guardBytes + margin + 1u, margin));
    EXPECT_TRUE(!duetos::web::IsStackFrameNearKernelGuard(base + slotBytes - 1u, margin));

    // Slot 7: same boundary check using JS margin.
    const u64 jsMargin = duetos::web::js::kJsStackGuardMargin;
    const u64 slot7 = base + 7u * slotBytes;
    EXPECT_TRUE(duetos::web::IsStackFrameNearKernelGuard(slot7 + guardBytes + jsMargin, jsMargin));
    EXPECT_TRUE(!duetos::web::IsStackFrameNearKernelGuard(slot7 + guardBytes + jsMargin + 1u, jsMargin));

    // Saturated huge margin: overflow-safe, reports true inside arena.
    EXPECT_TRUE(duetos::web::IsStackFrameNearKernelGuard(base + slotBytes - 1u, slotBytes));
    EXPECT_TRUE(duetos::web::IsStackFrameNearKernelGuard(base + slotBytes - 1u, ~0ULL));
}

// =========================================================================
// 2. JS Runtime Depth Tests
// =========================================================================

void ExpectJsVal(const char* src, const char* want, int line)
{
    char resBuf[512] = {};
    char conBuf[256] = {};
    duetos::web::js::EvalConfig cfg;
    Result<void> r =
        duetos::web::js::JsEvalToString(src, static_cast<u32>(StrLen(src)), resBuf, static_cast<u32>(sizeof(resBuf)),
                                        conBuf, static_cast<u32>(sizeof(conBuf)), cfg);
    if (!r.has_value())
    {
        std::fprintf(stderr, "%s:%d: FAIL: JsEvalToString(%s) error=%u\n", __FILE__, line, src,
                     static_cast<unsigned>(r.error()));
        ++g_failures;
        return;
    }
    CheckStrEq(resBuf, want, src, line);
}

void ExpectJsErr(const char* src, ErrorCode want, const duetos::web::js::EvalConfig& cfg, int line)
{
    duetos::web::js::JsValue v = duetos::web::js::JsValue::Undefined();
    char conBuf[128] = {};
    Result<void> r =
        duetos::web::js::JsEval(src, static_cast<u32>(StrLen(src)), &v, conBuf, static_cast<u32>(sizeof(conBuf)), cfg);
    if (r.has_value() || r.error() != want)
    {
        std::fprintf(stderr, "%s:%d: FAIL: ExpectJsErr(%s) hasVal=%d err=%u want=%u\n", __FILE__, line, src,
                     r.has_value() ? 1 : 0, r.has_value() ? 0u : static_cast<unsigned>(r.error()),
                     static_cast<unsigned>(want));
        ++g_failures;
    }
}

#define CHECK_JS(src, want) ExpectJsVal(src, want, __LINE__)
#define CHECK_JS_ERR(src, want, cfg) ExpectJsErr(src, want, cfg, __LINE__)

void TestJsArrayAndStringDepth()
{
    // Array.prototype.at + String.prototype.at (positive, negative, OOB, Infinity, coercion).
    CHECK_JS("let a = [10, 20, 30]; "
             "a.at(0) + ',' + a.at(-1) + ',' + a.at('-2') + ',' + a.at(NaN) + ',' + "
             "(a.at(3) === undefined) + ',' + (a.at(-4) === undefined) + ',' + "
             "(a.at(Infinity) === undefined) + ',' + (a.at(-Infinity) === undefined);",
             "10,30,20,10,true,true,true,true");
    CHECK_JS("'duet'.at(0) + ',' + 'duet'.at(-1) + ',' + 'duet'.at('-3') + ',' + "
             "('duet'.at(9) === undefined) + ',' + ('duet'.at(-9) === undefined) + ',' + "
             "('duet'.at(Infinity) === undefined);",
             "d,t,u,true,true,true");
    // Symbol index to .at() throws catchable TypeError (ToNumber on Symbol).
    CHECK_JS("let r = ''; "
             "try { [1,2].at(Symbol('x')); } catch (e) { r += e.name + ','; } "
             "try { 'ab'.at(Symbol('y')); } catch (e) { r += e.name; } r;",
             "TypeError,TypeError");

    // Array.prototype.flat: default depth=1, 0, 2, Infinity, negative, cyclic RangeError.
    CHECK_JS("let a = [1, [2, [3, [4]]]]; "
             "a.flat().join(',') + '|' + a.flat(2).join(',') + '|' + a.flat(Infinity).join(',') + '|' + "
             "(a.flat(0) !== a) + '|' + a.flat(0).length + '|' + a.flat(-1).length;",
             "1,2,3,4|1,2,3,4|1,2,3,4|true|2|2");
    CHECK_JS("let b = [1, [2, [3]]]; "
             "Array.isArray(b.flat()[2]) + ',' + Array.isArray(b.flat(2)[2]) + ',' + b.flat('2').join('-');",
             "true,false,1-2-3");
    CHECK_JS("let cyc = []; cyc.push(cyc); let r = ''; "
             "try { cyc.flat(Infinity); } catch (e) { r = e.name; } r;",
             "RangeError");

    // Array.prototype.flatMap: 1-level flatten, scalar+array mix, non-callable TypeError.
    CHECK_JS("[1, 2, 3].flatMap((x, i) => [x, x + i]).join(',') + '|' + "
             "[1, 2].flatMap(x => [[x]]).map(a => Array.isArray(a)).join(',') + '|' + "
             "[1, 2].flatMap(x => x * 5).join(',');",
             "1,1,2,3,3,5|true,true|5,10");
    CHECK_JS("let r = ''; try { [1].flatMap(123); } catch (e) { r = e.name; } r;", "TypeError");

    // Array.prototype.findLast / findLastIndex: reverse iteration order + miss + TypeError.
    CHECK_JS("let order = ''; "
             "let v = [10, 20, 30, 20, 5].findLast((x, i) => { order += i; return x === 20; }); "
             "let idx = [10, 20, 30, 20, 5].findLastIndex(x => x === 20); "
             "let miss = [1, 2].findLast(x => x > 9); "
             "let missI = [1, 2].findLastIndex(x => x > 9); "
             "order + '|' + v + '|' + idx + '|' + (miss === undefined) + '|' + missI;",
             "43|20|3|true|-1");
    CHECK_JS("let r = ''; "
             "try { [1].findLast(null); } catch (e) { r += e.name + ','; } "
             "try { [1].findLastIndex(null); } catch (e) { r += e.name; } r;",
             "TypeError,TypeError");

    // SEC-101 detached receiver guards for every new Array / String prototype method.
    CHECK_JS("let r = ''; "
             "try { var f = [].at; f(0); } catch (e) { r += e.name + ','; } "
             "try { var f = [].flat; f(); } catch (e) { r += e.name + ','; } "
             "try { var f = [].flatMap; f(x => x); } catch (e) { r += e.name + ','; } "
             "try { var f = [].findLast; f(x => true); } catch (e) { r += e.name + ','; } "
             "try { var f = [].findLastIndex; f(x => true); } catch (e) { r += e.name + ','; } "
             "try { var o = {}; o.f = 'x'.at; o.f(0); } catch (e) { r += e.name; } r;",
             "TypeError,TypeError,TypeError,TypeError,TypeError,TypeError");

    // Timeout remains uncatchable inside findLast callback.
    duetos::web::js::EvalConfig tight;
    tight.stepBudget = 10000;
    CHECK_JS_ERR("try { [1, 2].findLast(() => { while (true) {} }); } catch (e) { 1; }", ErrorCode::Timeout, tight);

    // Parser nesting guard: >200 nested parens fails cleanly with InvalidArgument.
    char deepParens[520] = {};
    for (u32 i = 0; i < 230u; ++i)
    {
        deepParens[i] = '(';
    }
    deepParens[230] = '1';
    for (u32 i = 0; i < 230u; ++i)
    {
        deepParens[231u + i] = ')';
    }
    deepParens[461] = ';';
    deepParens[462] = '\0';
    duetos::web::js::EvalConfig dcfg;
    CHECK_JS_ERR(deepParens, ErrorCode::InvalidArgument, dcfg);
}

void TestJsObjectAndCoercionDepth()
{
    // Object.fromEntries: array pairs, plain {0,1} objects, Symbol keys, last-write-wins, TypeError.
    CHECK_JS("let sym = Symbol('k'); "
             "let o = Object.fromEntries([['a', 1], ['b', 2], ['a', 9], { 0: 'c', 1: 3 }, [sym, 42]]); "
             "o.a + ',' + o.b + ',' + o.c + ',' + o[sym] + ',' + Object.entries(o).length;",
             "9,2,3,42,3");
    CHECK_JS("let orig = { x: 10, y: 20 }; "
             "let rt = Object.fromEntries(Object.entries(orig)); "
             "rt.x + ',' + rt.y;",
             "10,20");
    CHECK_JS("let r = ''; "
             "try { Object.fromEntries(null); } catch (e) { r += e.name + ','; } "
             "try { Object.fromEntries([42]); } catch (e) { r += e.name; } r;",
             "TypeError,TypeError");

    // Object.hasOwn & hasOwnProperty canonical array-index fix.
    CHECK_JS("let sym = Symbol('s'); let o = { a: 1, [sym]: 2 }; "
             "let arr = [10, 20]; "
             "Object.hasOwn(o, 'a') + ',' + Object.hasOwn(o, sym) + ',' + Object.hasOwn(o, 'toString') + ',' + "
             "Object.hasOwn('hi', '1') + ',' + Object.hasOwn('hi', 'length') + ',' + Object.hasOwn('hi', '2') + ',' + "
             "Object.hasOwn(arr, '0') + ',' + Object.hasOwn(arr, '0px') + ',' + Object.hasOwn(arr, '01') + ',' + "
             "arr.hasOwnProperty('0px') + ',' + arr.hasOwnProperty('01') + ',' + arr.hasOwnProperty('1');",
             "true,true,false,true,true,false,true,false,false,false,false,true");
    CHECK_JS("let r = ''; "
             "try { Object.hasOwn(null, 'a'); } catch (e) { r += e.name + ','; } "
             "try { Object.hasOwn(undefined, 'a'); } catch (e) { r += e.name; } r;",
             "TypeError,TypeError");

    // Object.is (SameValue: NaN === NaN, -0 !== +0).
    CHECK_JS("let o = {}; "
             "Object.is(NaN, NaN) + ',' + Object.is(0, 0) + ',' + "
             "Object.is(-1 / Infinity, 0) + ',' + Object.is(-1 / Infinity, -1 / Infinity) + ',' + "
             "Object.is(o, o) + ',' + Object.is({}, {}) + ',' + Object.is(1, '1');",
             "true,true,false,true,true,false,false");

    // Coercion & RangeError fixes in padStart/padEnd, join, repeat.
    CHECK_JS("'7'.padStart('4', 0) + '|' + 'a'.padEnd('3', { toString() { return '!'; } }) + '|' + "
             "[1, 2, 3].join(0) + '|' + [1, 2].join({ [Symbol.toPrimitive]() { return ':'; } });",
             "0007|a!!|10203|1:2");
    CHECK_JS("let r = ''; "
             "try { 'abcde'.repeat(65536); } catch (e) { r += e.name + ','; } "
             "try { 'x'.padStart(Infinity, '0'); } catch (e) { r += e.name + ','; } "
             "try { 'x'.padEnd(300000, '0'); } catch (e) { r += e.name + ','; } "
             "try { [1, 2].join(Symbol('sep')); } catch (e) { r += e.name; } r;",
             "RangeError,RangeError,RangeError,TypeError");
}

// =========================================================================
// 3. CSS / Layout Depth Tests
// =========================================================================

struct RenderFixture
{
    static constexpr u32 kArenaBytes = 512u * 1024u;
    u8* buf = nullptr;
    duetos::web::Arena arena;
    duetos::web::Node* doc = nullptr;
    duetos::web::StyleMap styles{};
    duetos::web::DisplayList* dl = nullptr;

    RenderFixture(const char* html, const char* css, u32 viewportW = 400u)
        : buf(static_cast<u8*>(std::malloc(kArenaBytes))), arena(buf, kArenaBytes)
    {
        doc = duetos::web::ParseHtml(html, static_cast<u32>(StrLen(html)), arena);
        duetos::web::StyleSheet sheet{};
        duetos::web::AppendUserAgentStyles(sheet, arena);
        const char* reset = "body { margin: 0; line-height: 16px; } div, p, span, td, th { line-height: 16px; }";
        duetos::web::ParseStyleSheet(sheet, reset, static_cast<u32>(StrLen(reset)), false, arena);
        duetos::web::ParseStyleSheet(sheet, css, static_cast<u32>(StrLen(css)), false, arena);
        styles = duetos::web::ComputeStyles(doc, sheet, arena);
        duetos::web::TextMetrics tm{};
        tm.glyphW = 8;
        tm.glyphH = 16;
        tm.baseFontPx = 16;
        dl = duetos::web::LayoutDocument(doc, styles, viewportW, tm, arena);
    }

    ~RenderFixture() { std::free(buf); }
    RenderFixture(const RenderFixture&) = delete;
    RenderFixture& operator=(const RenderFixture&) = delete;
};

const duetos::web::Node* FindElById(const duetos::web::Node* root, const char* id)
{
    if (!root)
    {
        return nullptr;
    }
    for (const duetos::web::Node* c = root->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind == duetos::web::NodeKind::Element)
        {
            const char* cid = c->GetAttr("id");
            if (cid && StrEqual(cid, id))
            {
                return c;
            }
        }
        if (const duetos::web::Node* hit = FindElById(c, id))
        {
            return hit;
        }
    }
    return nullptr;
}

const duetos::web::DisplayItem* FindItemById(const RenderFixture& f, const char* id, duetos::web::DisplayCmd cmd,
                                             u32* indexOut = nullptr)
{
    const duetos::web::Node* n = FindElById(f.doc, id);
    if (!n || !f.dl)
    {
        return nullptr;
    }
    for (u32 i = 0; i < f.dl->count; ++i)
    {
        const duetos::web::DisplayItem& it = f.dl->items[i];
        if (it.cmd == cmd && it.node == n)
        {
            if (indexOut)
            {
                *indexOut = i;
            }
            return &it;
        }
    }
    return nullptr;
}

const duetos::web::DisplayItem* FindFillById(const RenderFixture& f, const char* id, u32* indexOut = nullptr)
{
    return FindItemById(f, id, duetos::web::DisplayCmd::FillRect, indexOut);
}

void CheckRect(const duetos::web::DisplayItem* it, i32 x, i32 y, i32 w, i32 h, const char* label, int line)
{
    if (!it)
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s (missing display item)\n", __FILE__, line, label);
        ++g_failures;
        return;
    }
    if (it->rect.x != x || it->rect.y != y || it->rect.w != w || it->rect.h != h)
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s got={%d,%d,%d,%d} want={%d,%d,%d,%d}\n", __FILE__, line, label,
                     it->rect.x, it->rect.y, it->rect.w, it->rect.h, x, y, w, h);
        ++g_failures;
    }
}

#define CHECK_RECT(it, x, y, w, h, lbl) CheckRect((it), (x), (y), (w), (h), (lbl), __LINE__)

void TestStickyContainingBlockClamping()
{
    // Sticky element inside an explicit-height containing block at non-zero cbY
    // must clamp to [cbY, cbY + cbHeight - borderBoxH], never escaping its box.
    const char* html = "<body>"
                       "<div id=spacer></div>"
                       "<div id=cb_top><div id=stk_top></div></div>"
                       "<div id=cb_bot><div id=pad_bot></div><div id=stk_bot></div></div>"
                       "</body>";
    const char* css = "#spacer { height: 20px; }"
                      "#cb_top { width: 200px; height: 100px; background: #101010; }"
                      "#stk_top { position: sticky; top: 250px; width: 60px; height: 20px; background: #202020; }"
                      "#cb_bot { width: 200px; height: 100px; background: #303030; }"
                      "#pad_bot { height: 70px; }"
                      "#stk_bot { position: sticky; bottom: 580px; width: 60px; height: 20px; background: #404040; }";
    RenderFixture f(html, css, 400u);
    // #cb_top spans y=[20, 120). #stk_top normal y=20, top:250px clamps to 120-20 = 100!
    CHECK_RECT(FindFillById(f, "stk_top"), 0, 100, 60, 20, "sticky.top-clamped-to-cb-bottom");
    // #cb_bot spans y=[120, 220). #stk_bot normal y=190, bottom:580px (vpH=600 -> maxY=0) clamps to cbY=120!
    CHECK_RECT(FindFillById(f, "stk_bot"), 0, 120, 60, 20, "sticky.bottom-clamped-to-cb-top");
}

void TestTableRowspanDepth()
{
    // 1. rowspan="2" skips col 0 on row 1, stretches to row0 + rowGap + row1,
    //    and paints AFTER row 1's background (CSS2 §17.5.1).
    {
        const char* html = "<body><table id=t>"
                           "<tr id=r0><td id=a rowspan=\"2\">A</td><td id=b>B</td></tr>"
                           "<tr id=r1><td id=c>C</td></tr>"
                           "</table></body>";
        const char* css = "#t { width: 200px; row-gap: 4px; }"
                          "#r0 { background: #010101; }"
                          "#r1 { background: #020202; }"
                          "#a { width: 100px; height: 20px; background: #100000; }"
                          "#b { width: 100px; height: 30px; background: #200000; }"
                          "#c { width: 100px; height: 40px; background: #300000; }";
        RenderFixture f(html, css, 400u);
        u32 idxR1 = 0;
        u32 idxA = 0;
        const duetos::web::DisplayItem* dR1 = FindFillById(f, "r1", &idxR1);
        const duetos::web::DisplayItem* dA = FindFillById(f, "a", &idxA);
        // Row 0 height=30 at y=0, rowGap=4, Row 1 height=40 at y=34.
        // Cell #a spans rows 0..1 -> height = 30 + 4 + 40 = 74.
        // Cell #c placed in col 1 (x=100, y=34) without colliding with #a!
        CHECK_RECT(dA, 0, 0, 100, 74, "table.rowspan2-stretched");
        CHECK_RECT(FindFillById(f, "b"), 100, 0, 100, 30, "table.rowspan2-row0-col1");
        CHECK_RECT(FindFillById(f, "c"), 100, 34, 100, 40, "table.rowspan2-row1-shifted-col1");
        EXPECT_TRUE(dR1 != nullptr && dA != nullptr && idxR1 < idxA);
    }

    // 2. Tall rowspan="2" cell (90px) expands two shorter rows (20px each) evenly,
    //    and rowspan="0" spans all remaining rows to the end of the table.
    {
        const char* html = "<body><table id=t2>"
                           "<tr><td id=tall rowspan=\"2\">T</td><td id=s1>S1</td><td id=z rowspan=\"0\">Z</td></tr>"
                           "<tr><td id=s2>S2</td></tr>"
                           "<tr><td id=b0>B0</td><td id=b1>B1</td></tr>"
                           "</table></body>";
        const char* css = "#t2 { width: 300px; }"
                          "#tall { width: 100px; height: 90px; background: #111111; }"
                          "#s1, #s2, #b0, #b1 { width: 100px; height: 20px; background: #222222; }"
                          "#z { width: 100px; height: 10px; background: #333333; }";
        RenderFixture f(html, css, 400u);
        // Rows 0+1 start at 20+20=40, expanded by +50 -> 45 each (total 90).
        // Row 2 has height 20 at y=90.
        // #z (rowspan="0") spans all 3 rows -> height = 45 + 45 + 20 = 110!
        CHECK_RECT(FindFillById(f, "tall"), 0, 0, 100, 90, "table.tall-rowspan2");
        CHECK_RECT(FindFillById(f, "s1"), 100, 0, 100, 45, "table.tall-rowspan2-expands-row0");
        CHECK_RECT(FindFillById(f, "s2"), 100, 45, 100, 45, "table.tall-rowspan2-expands-row1");
        CHECK_RECT(FindFillById(f, "b0"), 0, 90, 100, 20, "table.row2-col0-after-rowspan2");
        CHECK_RECT(FindFillById(f, "b1"), 100, 90, 100, 20, "table.row2-col1");
        CHECK_RECT(FindFillById(f, "z"), 200, 0, 100, 110, "table.rowspan0-all-rows");
    }

    // 3. Combined colspan="2" rowspan="2" occupies a 2x2 block cleanly.
    {
        const char* html = "<body><table id=t3>"
                           "<tr><td id=blk colspan=\"2\" rowspan=\"2\">BLK</td><td id=r0c2>R0C2</td></tr>"
                           "<tr><td id=r1c2>R1C2</td></tr>"
                           "<tr><td id=r2c0>R2C0</td><td id=r2c1>R2C1</td><td id=r2c2>R2C2</td></tr>"
                           "</table></body>";
        const char* css = "#t3 { width: 150px; }"
                          "td { width: 50px; height: 20px; background: #444444; }";
        RenderFixture f(html, css, 400u);
        CHECK_RECT(FindFillById(f, "blk"), 0, 0, 100, 40, "table.colspan2-rowspan2");
        CHECK_RECT(FindFillById(f, "r0c2"), 100, 0, 50, 20, "table.colspan2-rowspan2-r0c2");
        CHECK_RECT(FindFillById(f, "r1c2"), 100, 20, 50, 20, "table.colspan2-rowspan2-r1c2");
        CHECK_RECT(FindFillById(f, "r2c0"), 0, 40, 50, 20, "table.colspan2-rowspan2-r2c0");
    }
}

void TestInlineNowrapJustifyAndDeepNesting()
{
    // 1. white-space: nowrap collapses whitespace and suppresses all line wrapping.
    {
        const char* html = "<body><div id=nw>hello   world   again</div></body>";
        const char* css = "#nw { width: 40px; white-space: nowrap; background: #102030; }";
        RenderFixture f(html, css, 400u);
        // Box height must be 1 line (16px), and all 3 words sit on y=0 at x=0, 48, 96.
        CHECK_RECT(FindFillById(f, "nw"), 0, 0, 40, 16, "inline.nowrap-single-line-height");
        u32 found = 0;
        i32 xs[4] = {};
        i32 ys[4] = {};
        for (u32 i = 0; i < f.dl->count && found < 4u; ++i)
        {
            if (f.dl->items[i].cmd == duetos::web::DisplayCmd::TextRun)
            {
                xs[found] = f.dl->items[i].rect.x;
                ys[found] = f.dl->items[i].rect.y;
                ++found;
            }
        }
        EXPECT_EQ(static_cast<i32>(found), 3, "inline.nowrap-3-words");
        EXPECT_EQ(ys[0], 0, "inline.nowrap-y0");
        EXPECT_EQ(ys[1], 0, "inline.nowrap-y1");
        EXPECT_EQ(ys[2], 0, "inline.nowrap-y2");
        EXPECT_EQ(xs[0], 0, "inline.nowrap-x0");
        EXPECT_EQ(xs[1], 48, "inline.nowrap-x1");
        EXPECT_EQ(xs[2], 96, "inline.nowrap-x2");
    }

    // 2. text-align: justify stretches wrapped lines flush to contentW, keeps last line left-aligned.
    {
        const char* html = "<body><div id=j>aa bb cc ddddddddd</div></body>";
        const char* css = "#j { width: 120px; text-align: justify; }";
        RenderFixture f(html, css, 400u);
        // Line 1: "aa" (16px), "bb" (16px), "cc" (16px), used=64px, extra=56px across 2 gaps (+28 each):
        // x = 0, 24+28=52, 48+56=104 (right edge = 104+16 = 120 == width!).
        // Line 2 (last line): "ddddddddd" left-aligned at x=0, y=16.
        u32 found = 0;
        i32 xs[4] = {};
        i32 ys[4] = {};
        i32 ws[4] = {};
        for (u32 i = 0; i < f.dl->count && found < 4u; ++i)
        {
            if (f.dl->items[i].cmd == duetos::web::DisplayCmd::TextRun)
            {
                xs[found] = f.dl->items[i].rect.x;
                ys[found] = f.dl->items[i].rect.y;
                ws[found] = f.dl->items[i].rect.w;
                ++found;
            }
        }
        EXPECT_EQ(static_cast<i32>(found), 4, "inline.justify-4-words");
        EXPECT_EQ(xs[0], 0, "inline.justify-w0-flush-left");
        EXPECT_EQ(xs[1], 52, "inline.justify-w1-centered-gap");
        EXPECT_EQ(xs[2] + ws[2], 120, "inline.justify-w2-flush-right");
        EXPECT_EQ(ys[3], 16, "inline.justify-last-line-y");
        EXPECT_EQ(xs[3], 0, "inline.justify-last-line-left");
    }

    // 3. Deep inline nesting (600 nested <span>s > kWebMaxWalkDepth=512):
    //    proves iterative CollectInlineRuns & iterative ContainsBlockDescendant
    //    both work past the old 512 recursion cap with O(1) native stack usage.
    {
        constexpr u32 kArenaSz = 1024u * 1024u;
        u8* raw = static_cast<u8*>(std::malloc(kArenaSz));
        duetos::web::Arena arena(raw, kArenaSz);
        duetos::web::Node* doc = arena.AllocNode();
        doc->kind = duetos::web::NodeKind::Document;
        duetos::web::Node* body = arena.AllocNode();
        body->kind = duetos::web::NodeKind::Element;
        body->tag = arena.CopyString("body", 4u);
        body->parent = doc;
        doc->firstChild = body;
        doc->lastChild = body;

        duetos::web::Node* cur = body;
        constexpr u32 kDepth = 600u;
        for (u32 i = 0; i < kDepth; ++i)
        {
            duetos::web::Node* sp = arena.AllocNode();
            sp->kind = duetos::web::NodeKind::Element;
            sp->tag = arena.CopyString("span", 4u);
            sp->parent = cur;
            cur->firstChild = sp;
            cur->lastChild = sp;
            cur = sp;
        }
        duetos::web::Node* leaf = arena.AllocNode();
        leaf->kind = duetos::web::NodeKind::Text;
        leaf->text = arena.CopyString("DEEP_LEAF", 9u);
        leaf->parent = cur;
        cur->firstChild = leaf;
        cur->lastChild = leaf;

        duetos::web::StyleSheet sheet{};
        duetos::web::AppendUserAgentStyles(sheet, arena);
        const char* css = "body { margin: 0; line-height: 16px; } span { line-height: 16px; }";
        duetos::web::ParseStyleSheet(sheet, css, static_cast<u32>(StrLen(css)), false, arena);
        duetos::web::StyleMap styles = duetos::web::ComputeStyles(doc, sheet, arena);
        duetos::web::TextMetrics tm{};
        tm.glyphW = 8;
        tm.glyphH = 16;
        tm.baseFontPx = 16;
        duetos::web::DisplayList* dl = duetos::web::LayoutDocument(doc, styles, 400u, tm, arena);
        bool sawDeepLeaf = false;
        if (dl)
        {
            for (u32 i = 0; i < dl->count; ++i)
            {
                const duetos::web::DisplayItem& it = dl->items[i];
                if (it.cmd == duetos::web::DisplayCmd::TextRun && it.textLen == 9u && StrContains(it.text, "DEEP_LEAF"))
                {
                    sawDeepLeaf = true;
                    break;
                }
            }
        }
        EXPECT_TRUE(sawDeepLeaf);
        std::free(raw);
    }
}

void TestFlexStretchedOverflowClipSync()
{
    // A flex item with `overflow: hidden` whose auto height (20px) is stretched
    // to 100px by `align-items: stretch` must update its child's `clipRect.h`
    // to the stretched 100px padding box instead of leaving it clipped at 20px!
    const char* html = "<body><div id=fx>"
                       "<div id=item><div id=inner></div></div>"
                       "</div></body>";
    const char* css = "#fx { display: flex; width: 200px; height: 100px; align-items: stretch; }"
                      "#item { width: 80px; overflow: hidden; background: #101010; }"
                      "#inner { width: 80px; height: 20px; background: #202020; }";
    RenderFixture f(html, css, 400u);
    const duetos::web::DisplayItem* dItem = FindFillById(f, "item");
    const duetos::web::DisplayItem* dInner = FindFillById(f, "inner");
    CHECK_RECT(dItem, 0, 0, 80, 100, "flex.stretch-overflow-item");
    EXPECT_TRUE(dInner != nullptr && dInner->hasClip);
    if (dInner != nullptr)
    {
        EXPECT_EQ(dInner->clipRect.x, 0, "flex.stretch-clip-x");
        EXPECT_EQ(dInner->clipRect.y, 0, "flex.stretch-clip-y");
        EXPECT_EQ(dInner->clipRect.w, 80, "flex.stretch-clip-w");
        EXPECT_EQ(dInner->clipRect.h, 100, "flex.stretch-clip-h-synced");
    }
}

} // namespace

int main()
{
    TestPortableStackGuard();
    TestJsArrayAndStringDepth();
    TestJsObjectAndCoercionDepth();
    TestStickyContainingBlockClamping();
    TestTableRowspanDepth();
    TestInlineNowrapJustifyAndDeepNesting();
    TestFlexStretchedOverflowClipSync();

    // Run boot selftests to verify all existing and Wave 24 boot checks pass.
    duetos::web::js::JsSelfTest();
    duetos::web::CssSelfTest();
    duetos::web::LayoutSelfTest();

    EXPECT_TRUE(g_sawJsPass);
    EXPECT_TRUE(g_sawCssPass);
    EXPECT_TRUE(g_sawLayoutPass);

    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_depth_wave24] FAIL (%d failures)\n", g_failures);
        return 1;
    }
    std::printf("[test_web_depth_wave24] PASS\n");
    return 0;
}
