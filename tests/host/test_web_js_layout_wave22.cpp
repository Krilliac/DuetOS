/*
 * Hosted unit test for DuetOS Wave 22 Track 6 (Web Engine JS Runtime & CSS Layout Depth).
 *
 * Covers:
 *   - kernel/web/js/convert.cpp, kernel/web/js/parser.cpp, kernel/web/js/interp.cpp
 *   - kernel/web/layout.cpp (plus layout_flex.cpp / layout_inline.cpp / css / html / dom)
 *
 * Verifies:
 *   1. Catchable TypeError & RangeError objects (calling non-function with ES2023 arg
 *      evaluation order, null/undefined property read/write/update, invalid array length
 *      including huge floats >= kMaxArrayIndex, `new` construction + TypeError on
 *      non-constructors like arrow functions & Symbol, recursion depth overflow,
 *      uncatchable Timeout invariant)
 *   2. ToNumber string-to-number coercion across -, *, /, %, unary +/-, ++/--,
 *      large/small exponent scaling without intermediate Sf32 overflow, canonical
 *      string-numeric array indexing, and string character indexing
 *   3. ASI before postfix ++ / -- across line terminators (LF, CR, CRLF, multiline
 *      block comment, U+2028), keyword IdentifierNames after `.` / in object literals,
 *      ES6 shorthand properties, and `[no LineTerminator here] =>`
 *   4. Symbol.toPrimitive & OrdinaryToPrimitive (function-return rejection as non-primitive,
 *      Date default-string vs number hint, single ToPropertyKey coercion on obj[k]++ /
 *      obj[k] += v / { [k]: v })
 *   5. CSS Layout depth: flexbox `order` stable sort, flex `margin: auto` (main & cross),
 *      multi-line `align-content` (flex-start/flex-end/center/space-between/space-around/
 *      stretch), positioned (`absolute`/`fixed`) horizontal + vertical `margin: auto` &
 *      `min-height`, `z-index` paint-order sorting across `relative`/`absolute`/`fixed`/
 *      positioned `<img>`/static grid items + nested stacking contexts, and grid
 *      `margin: auto` + `align-content`
 *   6. Boot selftest batteries: JsSelfTest(), CssSelfTest(), LayoutSelfTest()
 *
 * Coordinator CMake wiring (tests/host/CMakeLists.txt):
 *   add_host_test(web_js_layout_wave22)
 *   target_sources(test_web_js_layout_wave22 PRIVATE
 *       kernel/web/js/{lexer,parser,value,convert,object,builtins,regexp,regexp_exec,interp,engine,selftest}.cpp
 *       kernel/util/soft_float.cpp
 *       kernel/web/{dom,entities,html,css,css_parse,css_apply,css_values,css_ua,css_selftest}.cpp
 *       kernel/web/{layout,layout_inline,layout_flex,layout_selftest}.cpp
 *   )
 *   if(NOT MSVC)
 *       target_compile_options(test_web_js_layout_wave22 PRIVATE -Wno-conversion -Wno-sign-conversion)
 *   endif()
 */

#include <cstdio>
#include <cstdlib>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/css.h"
#include "web/display_list.h"
#include "web/dom.h"
#include "web/html.h"
#include "web/js/engine.h"
#include "web/layout.h"

namespace
{

int g_failures = 0;
bool g_sawJsPass = false;
bool g_sawCssPass = false;
bool g_sawLayoutPass = false;

bool StrContains(const char* hay, const char* needle)
{
    if (!hay || !needle)
        return false;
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
            return true;
    }
    return false;
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    if (!s)
        return;
    if (StrContains(s, "[js-selftest] PASS"))
        g_sawJsPass = true;
    if (StrContains(s, "[css-selftest] PASS"))
        g_sawCssPass = true;
    if (StrContains(s, "[layout-selftest] PASS"))
        g_sawLayoutPass = true;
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
// JS Runtime Tests
// =========================================================================

void ExpectJsVal(const char* src, const char* want, int line)
{
    char resBuf[512] = {};
    char conBuf[256] = {};
    duetos::web::js::EvalConfig cfg;
    Result<void> r = duetos::web::js::JsEvalToString(src, static_cast<u32>(StrLen(src)), resBuf, sizeof(resBuf), conBuf,
                                                     sizeof(conBuf), cfg);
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
    Result<void> r = duetos::web::js::JsEval(src, static_cast<u32>(StrLen(src)), &v, conBuf, sizeof(conBuf), cfg);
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

void TestCatchableTypeAndRangeErrors()
{
    // TypeError: calling non-function; ES2023 evaluates arguments BEFORE IsCallable check.
    CHECK_JS("let side = 0; let r = ''; "
             "try { (42)(side = 7); } catch (e) { r = e.name + '|' + (e.message.length > 0) + '|' + side; } r;",
             "TypeError|true|7");
    CHECK_JS("let r = ''; try { var o = {}; o.missing(); } catch (e) { r = e.name; } r;", "TypeError");
    CHECK_JS("let r = ''; try { var f = null; f(); } catch (e) { r = e.name; } r;", "TypeError");

    // TypeError: null / undefined property read, write, compound assign, and ++/--.
    CHECK_JS("let r = ''; "
             "try { var a = null; a.x; } catch (e) { r += e.name + ','; } "
             "try { var b = undefined; b['y']; } catch (e) { r += e.name + ','; } "
             "try { var c = null; c.z = 1; } catch (e) { r += e.name + ','; } "
             "try { var d = undefined; d[0]++; } catch (e) { r += e.name + ','; } "
             "try { var f = null; f[0] += 1; } catch (e) { r += e.name; } r;",
             "TypeError,TypeError,TypeError,TypeError,TypeError");

    // `new` user constructors + catchable TypeError on non-constructors (arrows, Symbol, primitives).
    CHECK_JS("function Vec(x, y) { this.x = x; this.y = y; } "
             "let v = new Vec(3, 4); v.x + ',' + v.y;",
             "3,4");
    CHECK_JS("function PrimRet(x) { this.x = x; return 99; } "
             "function ObjRet() { this.x = 1; return { x: 42 }; } "
             "(new PrimRet(7)).x + ',' + (new ObjRet()).x;",
             "7,42");
    CHECK_JS("let r = ''; "
             "try { new (() => 1)(); } catch (e) { r += e.name + ','; } "
             "try { new Symbol('x'); } catch (e) { r += e.name + ','; } "
             "try { new (42)(); } catch (e) { r += e.name; } r;",
             "TypeError,TypeError,TypeError");

    // RangeError: invalid Array length (ctor + .length, including float >= kMaxArrayIndex / >= 2^32).
    CHECK_JS("let r = ''; "
             "try { new Array(-1); } catch (e) { r += e.name + ','; } "
             "try { Array(1.5); } catch (e) { r += e.name + ','; } "
             "try { new Array(NaN); } catch (e) { r += e.name + ','; } "
             "try { new Array(Infinity); } catch (e) { r += e.name + ','; } "
             "let a = [1, 2, 3]; "
             "try { a.length = -2; } catch (e) { r += e.name + ','; } "
             "try { a.length = 1e20; } catch (e) { r += e.name + ','; } "
             "try { a.length = 4294967296; } catch (e) { r += e.name; } "
             "r + '|' + a.length;",
             "RangeError,RangeError,RangeError,RangeError,RangeError,RangeError,RangeError|3");

    // RangeError: recursion depth overflow is catchable; Timeout remains uncatchable.
    CHECK_JS("function dive(n) { return dive(n + 1); } "
             "let r = ''; try { dive(0); } catch (e) { r = e.name + '|' + (e.message.length > 0); } r;",
             "RangeError|true");

    duetos::web::js::EvalConfig tight;
    tight.stepBudget = 10000;
    CHECK_JS_ERR("try { while (true) {} } catch (e) { 1; } finally { 2; }", ErrorCode::Timeout, tight);
}

void TestToNumberAndStringIndexing()
{
    // Core arithmetic string-to-number coercion.
    CHECK_JS("('42' - 2 === 40) + ',' + ('3.5' * 2 === 7) + ',' + ('' * 5 === 0) + ',' + "
             "isNaN('abc' - 1) + ',' + ('100' / '4' === 25) + ',' + ('17' % '5' === 2);",
             "true,true,true,true,true,true");

    // Unary +/-, whitespace, bases, Infinity, NaN.
    CHECK_JS("(+' 42 ') + ',' + (-'3.5') + ',' + (+'') + ',' + (+'0x2A') + ',' + (+'0b1101') + ',' + "
             "(+'0o77') + ',' + (+'Infinity' === Infinity) + ',' + isNaN(+'abc');",
             "42,-3.5,0,42,13,63,true,true");

    // Iterative exponent scaling: avoid premature 10^39 overflow in Sf32!
    CHECK_JS("(+'10000000000e-40' > 0) + ',' + isFinite(+'10000000000e-40') + ',' + "
             "isFinite(+'0.0000000001e40') + ',' + (+'0.0000000001e40' > 1e20) + ',' + "
             "(+'1e999999999' === Infinity) + ',' + (+'1e-999999999' === 0);",
             "true,true,true,true,true,true");

    // Prefix & postfix ++ / -- on numeric strings (ident, member, index).
    CHECK_JS("let s = '41'; let a = ++s; let t = '10'; let b = t--; "
             "let o = { v: '3.5' }; let c = o.v++; "
             "let arr = ['7']; let d = --arr[0]; "
             "a + ',' + s + ',' + b + ',' + t + ',' + c + ',' + o.v + ',' + d + ',' + arr[0];",
             "42,42,10,9,3.5,4.5,6,6");

    // Canonical string-numeric array indices & string character indexing.
    CHECK_JS("let a = [10, 20, 30]; "
             "let v1 = a['1']; "
             "a['1'] = 99; "
             "a['4'] = 55; "
             "a['01'] = 777; "
             "let v2 = a['2.0' / 2]; "
             "v1 + ',' + a[1] + ',' + v2 + ',' + a.length + ',' + a[4] + ',' + a['01'];",
             "20,99,99,5,55,777");
    CHECK_JS("'hello'[0] + ',' + 'hello'['4'] + ',' + ('hello'[9] === undefined);", "h,o,true");
}

void TestAsiAndParserFidelity()
{
    // ECMA-262 [no LineTerminator here] before postfix ++ / --.
    CHECK_JS("let a = 1; let b = 2;\na\n++b\na + ',' + b;", "1,3");
    CHECK_JS("let a = 5; let b = 10;\na\n--b\na + ',' + b;", "5,9");
    CHECK_JS("let a = 1; let b = 2;\r\na\r\n++b\r\na + ',' + b;", "1,3");
    CHECK_JS("let a = 1; let b = 2; a /*\n*/ ++b; a + ',' + b;", "1,3");
    CHECK_JS("let a = 1; let b = 2; a\xE2\x80\xA8++b; a + ',' + b;", "1,3");
    CHECK_JS("let a = 1; let b = 2;\na\n++\nb\na + ',' + b;", "1,3");
    CHECK_JS("let a = 7; let b = 2;\nlet x = a\n++b\nx + ',' + a + ',' + b;", "7,7,3");
    CHECK_JS("let o = { v: 1 }; let b = 2;\no.v\n++b\no.v + ',' + b;", "1,3");
    CHECK_JS("let arr = [4]; let b = 9;\narr[0]\n--b\narr[0] + ',' + b;", "4,8");
    CHECK_JS("let a = 1; a ++; a;", "2");
    CHECK_JS("function f() { let b = 1; return\n++b; } typeof f();", "undefined");

    // Trailing `a\n++` with no operand is a syntax error, NOT `a++`.
    duetos::web::js::EvalConfig cfg;
    CHECK_JS_ERR("let a = 1;\na\n++", ErrorCode::InvalidArgument, cfg);
    // `[no LineTerminator here] =>` rejects newline before `=>`.
    CHECK_JS_ERR("let f = x\n=> x;", ErrorCode::InvalidArgument, cfg);

    // ES5+ IdentifierName (keywords as property names/keys) & ES6 object shorthand.
    CHECK_JS("let x = 10; let y = 20; "
             "let o = { x, y, return: 3, in: 4, new: 5, catch() { return this.return + this.in; } }; "
             "o.x + ',' + o.y + ',' + o.return + ',' + o.new + ',' + o.catch();",
             "10,20,3,5,7");
}

void TestSymbolToPrimitiveAndCoercion()
{
    // [Symbol.toPrimitive] with all three hints + receiver `this`.
    CHECK_JS("let o = { n: 20, [Symbol.toPrimitive](hint) { "
             "  if (hint === 'number') return this.n; "
             "  if (hint === 'string') return 'N=' + this.n; "
             "  return this.n + 5; "
             "} }; "
             "(+o) + '|' + (o * 2) + '|' + `${o}` + '|' + (o + 1) + '|' + (o == 25);",
             "20|40|N=20|26|true");

    // ES2023 §7.1.1: a Function is NOT a primitive!
    // [Symbol.toPrimitive] returning a function throws catchable TypeError.
    CHECK_JS("let o = { [Symbol.toPrimitive]() { return function() {}; } }; "
             "let r = ''; try { +o; } catch (e) { r = e.name; } r;",
             "TypeError");
    // OrdinaryToPrimitive: valueOf returning a function falls through to toString!
    CHECK_JS("let o = { valueOf() { return () => 1; }, toString() { return '33'; } }; "
             "(+o) + ',' + (o - 3);",
             "33,30");
    // Both valueOf & toString returning non-primitives (object/function) throw TypeError.
    CHECK_JS("let o = { valueOf() { return () => 1; }, toString() { return {}; } }; "
             "let r = ''; try { o + 1; } catch (e) { r = e.name; } r;",
             "TypeError");

    // Date.prototype[@@toPrimitive]: default hint -> string, number hint -> epoch ms.
    CHECK_JS("let d = new Date(0); (d + '') + '|' + (+d) + '|' + (d - 0);",
             "Thu Jan 01 1970 00:00:00 GMT+0000 (Coordinated Universal Time)|0|0");

    // Single ToPropertyKey coercion in obj[key]++, obj[key] += v, and { [key]: val } order.
    CHECK_JS("let calls = 0; "
             "let k = { [Symbol.toPrimitive](h) { calls++; return 'a'; } }; "
             "let o = { a: 10 }; "
             "o[k]++; "
             "o[k] += 5; "
             "o.a + ',' + calls;",
             "16,2");
    CHECK_JS("let log = ''; "
             "function mkVal() { log += 'V'; return 42; } "
             "let k = { [Symbol.toPrimitive]() { log += 'K'; return 'p'; } }; "
             "let o = { [k]: mkVal() }; "
             "log + ',' + o.p;",
             "KV,42");
    // Symbol key via [Symbol.toPrimitive] indexing into array.
    CHECK_JS("let arr = ['zero', 'one', 'two']; "
             "let k = { [Symbol.toPrimitive]() { return 2; } }; "
             "arr[k];",
             "two");
}

// =========================================================================
// CSS Layout Tests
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
        const char* reset = "body { margin: 0; line-height: 16px; } div, p, span { line-height: 16px; }";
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
        return nullptr;
    for (const duetos::web::Node* c = root->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind == duetos::web::NodeKind::Element)
        {
            const char* cid = c->GetAttr("id");
            if (cid && StrEqual(cid, id))
                return c;
        }
        if (const duetos::web::Node* hit = FindElById(c, id))
            return hit;
    }
    return nullptr;
}

const duetos::web::DisplayItem* FindItemById(const RenderFixture& f, const char* id, duetos::web::DisplayCmd cmd,
                                             u32* indexOut = nullptr)
{
    const duetos::web::Node* n = FindElById(f.doc, id);
    if (!n || !f.dl)
        return nullptr;
    for (u32 i = 0; i < f.dl->count; ++i)
    {
        const duetos::web::DisplayItem& it = f.dl->items[i];
        if (it.cmd == cmd && it.node == n)
        {
            if (indexOut)
                *indexOut = i;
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

void TestCssFlexboxOrderAutoMarginsAlignContent()
{
    // 1. Stable `order` sorting across wrapped flex lines (negative < 0-ties < positive).
    {
        const char* html = "<body><div id=fx>"
                           "<div id=i1></div><div id=i2></div><div id=i3></div><div id=i4></div>"
                           "</div></body>";
        const char* css = "#fx { display: flex; flex-wrap: wrap; width: 100px; }"
                          "#i1 { order: 3; width: 50px; height: 20px; background: #100000; }"
                          "#i2 { order: 0; width: 50px; height: 20px; background: #200000; }"
                          "#i3 { order: -2; width: 50px; height: 20px; background: #300000; }"
                          "#i4 { order: 0; width: 50px; height: 20px; background: #400000; }";
        RenderFixture f(html, css, 400);
        // Line 1: i3 (-2) at (0,0), i2 (0, first) at (50,0)
        // Line 2: i4 (0, second) at (0,20), i1 (3) at (50,20)
        CHECK_RECT(FindFillById(f, "i3"), 0, 0, 50, 20, "flex.wrap-order-neg2");
        CHECK_RECT(FindFillById(f, "i2"), 50, 0, 50, 20, "flex.wrap-order-0-first");
        CHECK_RECT(FindFillById(f, "i4"), 0, 20, 50, 20, "flex.wrap-order-0-second");
        CHECK_RECT(FindFillById(f, "i1"), 50, 20, 50, 20, "flex.wrap-order-pos3");
    }

    // 2. Flex `margin: auto` on main & cross axes (both centering and single-edge push).
    {
        const char* html = "<body>"
                           "<div id=row><div id=l></div><div id=m></div><div id=r></div></div>"
                           "<div id=col><div id=c1></div><div id=c2></div></div>"
                           "</body>";
        const char* css = "#row { display: flex; width: 300px; height: 80px; }"
                          "#l { width: 40px; height: 20px; background: #111111; }"
                          "#m { width: 60px; height: 20px; margin: auto; background: #222222; }"
                          "#r { width: 40px; height: 20px; margin-top: auto; background: #333333; }"
                          "#col { display: flex; flex-direction: column; width: 120px; height: 200px; }"
                          "#c1 { width: 40px; height: 30px; margin: auto; background: #444444; }"
                          "#c2 { width: 40px; height: 30px; margin-left: auto; background: #555555; }";
        RenderFixture f(html, css, 400);
        // #row: usedMain = 40+60+40 = 140, freeMain = 160 split across #m left & right (80 each):
        // #l at x=0,y=0; #m at x=40+80=120, y=(80-20)/2=30; #r at x=120+60+80=260, y=80-20=60.
        CHECK_RECT(FindFillById(f, "l"), 0, 0, 40, 20, "flex.auto-row-left");
        CHECK_RECT(FindFillById(f, "m"), 120, 30, 60, 20, "flex.auto-row-mid-both-axes");
        CHECK_RECT(FindFillById(f, "r"), 260, 60, 40, 20, "flex.auto-row-right-bottom");
        // #col starts at y=80, height=200: usedMain=60, freeMain=140 split across #c1 top & bottom (70 each):
        // #c1 at x=(120-40)/2=40, y=80+70=150; #c2 at x=120-40=80, y=80+70+30+70=250.
        CHECK_RECT(FindFillById(f, "c1"), 40, 150, 40, 30, "flex.auto-col-center");
        CHECK_RECT(FindFillById(f, "c2"), 80, 250, 40, 30, "flex.auto-col-right");
    }

    // 3. Multi-line `align-content`: flex-start, flex-end, center, space-between, space-around, stretch.
    {
        const char* html = "<body>"
                           "<div id=fs><div id=fs1></div><div id=fs2></div></div>"
                           "<div id=fe><div id=fe1></div><div id=fe2></div></div>"
                           "<div id=ct><div id=ct1></div><div id=ct2></div></div>"
                           "<div id=sb><div id=sb1></div><div id=sb2></div></div>"
                           "<div id=sa><div id=sa1></div><div id=sa2></div></div>"
                           "<div id=st><div id=st1></div><div id=st2></div></div>"
                           "</body>";
        const char* css =
            "#fs, #fe, #ct, #sb, #sa, #st { display: flex; flex-wrap: wrap; width: 100px; height: 100px; }"
            "#fs { align-content: flex-start; }"
            "#fe { align-content: flex-end; }"
            "#ct { align-content: center; }"
            "#sb { align-content: space-between; }"
            "#sa { align-content: space-around; }"
            "#st { align-content: stretch; align-items: stretch; }"
            "#fs1, #fs2, #fe1, #fe2, #ct1, #ct2, #sb1, #sb2, #sa1, #sa2 { width: 80px; height: 20px; "
            "background: #102030; }"
            "#st1, #st2 { width: 80px; background: #203040; }";
        RenderFixture f(html, css, 400);
        // Each container 100px tall stacked at y = 0, 100, 200, 300, 400, 500.
        CHECK_RECT(FindFillById(f, "fs1"), 0, 0, 80, 20, "flex.ac-flex-start-1");
        CHECK_RECT(FindFillById(f, "fs2"), 0, 20, 80, 20, "flex.ac-flex-start-2");
        CHECK_RECT(FindFillById(f, "fe1"), 0, 160, 80, 20, "flex.ac-flex-end-1");
        CHECK_RECT(FindFillById(f, "fe2"), 0, 180, 80, 20, "flex.ac-flex-end-2");
        CHECK_RECT(FindFillById(f, "ct1"), 0, 230, 80, 20, "flex.ac-center-1");
        CHECK_RECT(FindFillById(f, "ct2"), 0, 250, 80, 20, "flex.ac-center-2");
        CHECK_RECT(FindFillById(f, "sb1"), 0, 300, 80, 20, "flex.ac-space-between-1");
        CHECK_RECT(FindFillById(f, "sb2"), 0, 380, 80, 20, "flex.ac-space-between-2");
        CHECK_RECT(FindFillById(f, "sa1"), 0, 415, 80, 20, "flex.ac-space-around-1");
        CHECK_RECT(FindFillById(f, "sa2"), 0, 465, 80, 20, "flex.ac-space-around-2");
        CHECK_RECT(FindFillById(f, "st1"), 0, 500, 80, 50, "flex.ac-stretch-1");
        CHECK_RECT(FindFillById(f, "st2"), 0, 550, 80, 50, "flex.ac-stretch-2");
    }
}

void TestCssPositionAutoMarginsGridAndZIndex()
{
    // 1. Positioned (`absolute` & `fixed`) horizontal + vertical `margin: auto`, single-side auto, and `min-height`.
    {
        const char* html = "<body>"
                           "<div id=cb>"
                           "  <div id=abs_center></div>"
                           "  <div id=abs_br></div>"
                           "  <div id=abs_minh></div>"
                           "</div>"
                           "<div id=fix_modal></div>"
                           "</body>";
        const char* css =
            "#cb { position: relative; width: 200px; height: 100px; background: #101010; }"
            "#abs_center { position: absolute; top: 10px; bottom: 10px; left: 20px; right: 20px; "
            "  width: 60px; height: 40px; margin: auto; background: #202020; }"
            "#abs_br { position: absolute; top: 0; bottom: 0; left: 0; right: 0; width: 50px; height: 20px; "
            "  margin-left: auto; margin-right: 10px; margin-top: auto; margin-bottom: 5px; background: #303030; }"
            "#abs_minh { position: absolute; top: 0; left: 0; width: 30px; min-height: 45px; background: #353535; }"
            "#fix_modal { position: fixed; top: 0; bottom: 0; left: 0; right: 0; width: 200px; height: 100px; "
            "  margin: auto; background: #404040; }";
        RenderFixture f(html, css, 400);
        // #abs_center: spanX=160 -> offX=50 -> x=70; spanY=80 -> offY=20 -> y=30.
        CHECK_RECT(FindFillById(f, "abs_center"), 70, 30, 60, 40, "pos.abs-margin-auto-both-axes");
        // #abs_br: x = 200 - 10 - 50 = 140; y = 100 - 5 - 20 = 75.
        CHECK_RECT(FindFillById(f, "abs_br"), 140, 75, 50, 20, "pos.abs-margin-auto-single-side");
        // #abs_minh: empty auto-height box clamped up to min-height: 45px!
        CHECK_RECT(FindFillById(f, "abs_minh"), 0, 0, 30, 45, "pos.abs-min-height-resized");
        // #fix_modal: viewport is 400x600 -> x=(400-200)/2=100, y=(600-100)/2=250.
        CHECK_RECT(FindFillById(f, "fix_modal"), 100, 250, 200, 100, "pos.fixed-modal-centered");
    }

    // 2. `z-index` paint-order sorting across relative, absolute, fixed, positioned <img>, and nested stacking ctxs.
    {
        const char* html = "<body>"
                           "<div id=fix_hi></div>"
                           "<div id=rel_mid></div>"
                           "<img id=img_z src=\"a.png\">"
                           "<div id=sc_zero><div id=sc_zero_child></div></div>"
                           "<div id=abs_neg></div>"
                           "<div id=rel_one></div>"
                           "</body>";
        const char* css =
            "#fix_hi { position: fixed; z-index: 20; width: 20px; height: 20px; background: #100000; }"
            "#rel_mid { position: relative; z-index: 5; width: 20px; height: 20px; background: #200000; }"
            "#img_z { position: relative; z-index: 8; width: 16px; height: 16px; }"
            "#sc_zero { position: relative; z-index: 0; width: 20px; height: 20px; background: #300000; }"
            "#sc_zero_child { position: absolute; z-index: 999; width: 10px; height: 10px; background: #400000; }"
            "#abs_neg { position: absolute; z-index: -2; width: 20px; height: 20px; background: #500000; }"
            "#rel_one { position: relative; z-index: 1; width: 20px; height: 20px; background: #600000; }";
        RenderFixture f(html, css, 400);
        u32 iNeg = 0, iZero = 0, iZeroChild = 0, iOne = 0, iMid = 0, iImg = 0, iFix = 0;
        const duetos::web::DisplayItem* dNeg = FindFillById(f, "abs_neg", &iNeg);
        const duetos::web::DisplayItem* dZero = FindFillById(f, "sc_zero", &iZero);
        const duetos::web::DisplayItem* dZeroChild = FindFillById(f, "sc_zero_child", &iZeroChild);
        const duetos::web::DisplayItem* dOne = FindFillById(f, "rel_one", &iOne);
        const duetos::web::DisplayItem* dMid = FindFillById(f, "rel_mid", &iMid);
        const duetos::web::DisplayItem* dImg = FindItemById(f, "img_z", duetos::web::DisplayCmd::ImageBox, &iImg);
        const duetos::web::DisplayItem* dFix = FindFillById(f, "fix_hi", &iFix);
        EXPECT_TRUE(dNeg && dZero && dZeroChild && dOne && dMid && dImg && dFix);
        if (dNeg && dZero && dZeroChild && dOne && dMid && dImg && dFix)
        {
            // Paint order: abs_neg(-2) < sc_zero(0) < sc_zero_child(trapped in z=0) < rel_one(1) < rel_mid(5) <
            //              img_z(8) < fix_hi(20).
            EXPECT_TRUE(iNeg < iZero);
            EXPECT_TRUE(iZero < iZeroChild);
            EXPECT_TRUE(iZeroChild < iOne);
            EXPECT_TRUE(iOne < iMid);
            EXPECT_TRUE(iMid < iImg);
            EXPECT_TRUE(iImg < iFix);
            EXPECT_EQ(dImg->zIndex, 8, "zindex.img-stamped");
            EXPECT_EQ(dFix->zIndex, 20, "zindex.fixed-stamped");
            EXPECT_EQ(dNeg->zIndex, -2, "zindex.abs-neg-stamped");
        }
    }

    // 3. CSS Grid: `margin: auto` cell centering, `align-content`, and static grid-item `z-index`.
    {
        const char* html = "<body>"
                           "<div id=g_auto><div id=ga1></div><div id=ga2></div></div>"
                           "<div id=g_ac><div id=gac1></div><div id=gac2></div></div>"
                           "<div id=g_z><div id=gz_hi></div><div id=gz_lo></div></div>"
                           "</body>";
        const char* css =
            "#g_auto { display: grid; width: 200px; grid-template-columns: 100px 100px; grid-template-rows: 60px; }"
            "#ga1 { width: 40px; height: 20px; margin: auto; background: #111111; }"
            "#ga2 { width: 40px; height: 20px; margin-left: auto; margin-top: auto; background: #222222; }"
            "#g_ac { display: grid; width: 100px; height: 100px; grid-template-columns: 100px; "
            "  grid-template-rows: 20px 20px; align-content: space-between; }"
            "#gac1, #gac2 { height: 20px; background: #333333; }"
            "#g_z { display: grid; width: 100px; grid-template-columns: 50px 50px; }"
            "#gz_hi { z-index: 4; height: 20px; background: #444444; }"
            "#gz_lo { z-index: 1; height: 20px; background: #555555; }";
        RenderFixture f(html, css, 400);
        // #g_auto at y=0..60: ga1 centered in [0,100)x[0,60) -> (30, 20); ga2 bottom-right in [100,200)x[0,60) ->
        // (160, 40).
        CHECK_RECT(FindFillById(f, "ga1"), 30, 20, 40, 20, "grid.margin-auto-center");
        CHECK_RECT(FindFillById(f, "ga2"), 160, 40, 40, 20, "grid.margin-auto-br");
        // #g_ac at y=60..160: space-between places row 0 at 60 and row 1 at 140.
        CHECK_RECT(FindFillById(f, "gac1"), 0, 60, 100, 20, "grid.align-content-sb-0");
        CHECK_RECT(FindFillById(f, "gac2"), 0, 140, 100, 20, "grid.align-content-sb-1");
        // #g_z: static grid items with z-index 4 and 1 paint in ascending z order (gz_lo before gz_hi).
        u32 idxHi = 0, idxLo = 0;
        const duetos::web::DisplayItem* dHi = FindFillById(f, "gz_hi", &idxHi);
        const duetos::web::DisplayItem* dLo = FindFillById(f, "gz_lo", &idxLo);
        EXPECT_TRUE(dHi && dLo);
        if (dHi && dLo)
        {
            EXPECT_TRUE(idxLo < idxHi);
            EXPECT_EQ(dHi->zIndex, 4, "grid.static-zindex-hi");
            EXPECT_EQ(dLo->zIndex, 1, "grid.static-zindex-lo");
        }
    }
}

} // namespace

int main()
{
    TestCatchableTypeAndRangeErrors();
    TestToNumberAndStringIndexing();
    TestAsiAndParserFidelity();
    TestSymbolToPrimitiveAndCoercion();
    TestCssFlexboxOrderAutoMarginsAlignContent();
    TestCssPositionAutoMarginsGridAndZIndex();

    // Run boot selftests to guarantee all existing WebSelfTest checks stay green.
    duetos::web::js::JsSelfTest();
    duetos::web::CssSelfTest();
    duetos::web::LayoutSelfTest();

    EXPECT_TRUE(g_sawJsPass);
    EXPECT_TRUE(g_sawCssPass);
    EXPECT_TRUE(g_sawLayoutPass);

    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_js_layout_wave22] FAIL (%d failures)\n", g_failures);
        return 1;
    }
    std::printf("[test_web_js_layout_wave22] PASS\n");
    return 0;
}
