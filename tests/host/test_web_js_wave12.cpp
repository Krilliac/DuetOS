/*
 * Hosted unit test for DuetOS Web Engine Wave 12 Slice 1 (JS Runtime Fidelity).
 *
 * Covers:
 *   1. Catchable TypeError & RangeError (calling non-fn, null/undefined prop
 *      read/write, invalid receiver, invalid array length, invalid toFixed
 *      digits, invalid radix/repeat, recursion depth overflow, Error ctors,
 *      uncatchable Timeout security invariant)
 *   2. String-to-Number coercion (ToNumber) across -, *, /, %, unary +/-,
 *      compound assigns, relational ops, and prefix/postfix ++/--
 *   3. ASI before postfix ++ / -- (LF, CR, CRLF, multiline block comment,
 *      U+2028 line separator, same-line postfix preserved)
 *   4. Symbol.toPrimitive & ToPrimitive (number/string/default hints, `this`,
 *      fallback to valueOf/toString, TypeError on non-primitive / Symbol)
 *   5. Arena-backed dynamic JS call-frame stack (256..650+ recursive frames,
 *      catchable RangeError at cap, try/finally unwind, zero ASan leaks)
 *   6. RegExp depth (positive/negative lookahead & lookbehind, backreferences
 *      \1..\9, \p{...}/\P{...} Unicode property escapes case-aware, hostile
 *      ReDoS/UTF-8 bounds safety, and >1 MiB input scanning without OOM)
 *   7. Boot JsSelfTest() battery
 */

#include <cstdio>
#include <cstdlib>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/js/ast.h"
#include "web/js/builtins.h"
#include "web/js/engine.h"
#include "web/js/interp.h"
#include "web/js/lexer.h"
#include "web/js/regexp.h"

static int g_failures = 0;

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    if (!s)
        return;
    for (u32 i = 0; s[i] != '\0'; ++i)
    {
        if (s[i] == 'F' && s[i + 1] == 'A' && s[i + 2] == 'I' && s[i + 3] == 'L')
        {
            std::fprintf(stderr, "SELFTEST FAIL: %s\n", s);
            ++g_failures;
            break;
        }
    }
}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64)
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

using namespace duetos;
using duetos::core::ErrorCode;
using duetos::core::Result;
using namespace duetos::web::js;

void CheckTrue(bool cond, const char* expr, int line)
{
    if (!cond)
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s\n", __FILE__, line, expr);
        ++g_failures;
    }
}

void CheckStrEq(const char* got, const char* want, const char* label, int line)
{
    if (!got || !want || !core::StrEqual(got, want))
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s -- got \"%s\", want \"%s\"\n", __FILE__, line, label,
                     got ? got : "(null)", want ? want : "(null)");
        ++g_failures;
    }
}

#define EXPECT_TRUE(c) CheckTrue(static_cast<bool>(c), #c, __LINE__)
#define EXPECT_FALSE(c) CheckTrue(!static_cast<bool>(c), "!(" #c ")", __LINE__)
#define EXPECT_EQ(a, b) CheckTrue((a) == (b), #a " == " #b, __LINE__)

void ExpectJsVal(const char* src, const char* want, int line)
{
    char resBuf[512] = {};
    char conBuf[256] = {};
    EvalConfig cfg;
    Result<void> r =
        JsEvalToString(src, static_cast<u32>(core::StrLen(src)), resBuf, sizeof(resBuf), conBuf, sizeof(conBuf), cfg);
    if (!r.has_value())
    {
        std::fprintf(stderr, "%s:%d: FAIL: JsEvalToString(%s) error=%u\n", __FILE__, line, src,
                     static_cast<unsigned>(r.error()));
        ++g_failures;
        return;
    }
    CheckStrEq(resBuf, want, src, line);
}

void ExpectJsErr(const char* src, ErrorCode want, const EvalConfig& cfg, int line)
{
    JsValue v = JsValue::Undefined();
    char conBuf[128] = {};
    Result<void> r = JsEval(src, static_cast<u32>(core::StrLen(src)), &v, conBuf, sizeof(conBuf), cfg);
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
    // TypeError: calling non-function.
    CHECK_JS("var r=''; try { (42)(); } catch (e) { r = e.name + '|' + (e.message.length > 0); } r;", "TypeError|true");
    CHECK_JS("var r=''; try { var n = null; n(); } catch (e) { r = e.name; } r;", "TypeError");
    CHECK_JS("var r=''; try { var o = {}; o.missing(); } catch (e) { r = e.name; } r;", "TypeError");

    // TypeError: reading/writing properties of null or undefined.
    CHECK_JS("var r=''; try { var x = null; x.foo; } catch (e) { r = e.name; } r;", "TypeError");
    CHECK_JS("var r=''; try { var x = undefined; x.bar; } catch (e) { r = e.name; } r;", "TypeError");
    CHECK_JS("var r=''; try { var x = null; x['a']; } catch (e) { r = e.name; } r;", "TypeError");
    CHECK_JS("var r=''; try { var x = undefined; x[0]; } catch (e) { r = e.name; } r;", "TypeError");
    CHECK_JS("var r=''; try { var x = null; x.a = 1; } catch (e) { r = e.name; } r;", "TypeError");
    CHECK_JS("var r=''; try { var x = undefined; x.a = 1; } catch (e) { r = e.name; } r;", "TypeError");

    // TypeError: invalid receivers & callbacks.
    CHECK_JS("var r=''; try { var f = [].push; f(1); } catch (e) { r = e.name; } r;", "TypeError");
    CHECK_JS("var r=''; try { var f = 'a'.charCodeAt; f(0); } catch (e) { r = e.name; } r;", "TypeError");
    CHECK_JS("var r=''; try { var f = /a/.test; f('a'); } catch (e) { r = e.name; } r;", "TypeError");
    CHECK_JS("var r=''; try { var f = (1).toFixed; f(2); } catch (e) { r = e.name; } r;", "TypeError");
    CHECK_JS("var r=''; try { [1,2].map(123); } catch (e) { r = e.name; } r;", "TypeError");
    CHECK_JS("var r=''; try { [].reduce(function(a,b){ return a+b; }); } catch (e) { r = e.name; } r;", "TypeError");

    // RangeError: invalid Array length (ctor & .length assignment).
    CHECK_JS("var r=''; try { new Array(-1); } catch (e) { r = e.name; } r;", "RangeError");
    CHECK_JS("var r=''; try { Array(1.5); } catch (e) { r = e.name; } r;", "RangeError");
    CHECK_JS("var r=''; try { new Array(NaN); } catch (e) { r = e.name; } r;", "RangeError");
    CHECK_JS("var r=''; try { new Array(Infinity); } catch (e) { r = e.name; } r;", "RangeError");
    CHECK_JS("var a=[1,2,3]; var r=''; try { a.length = -5; } catch (e) { r = e.name; } r + ',' + a.length;",
             "RangeError,3");
    CHECK_JS("var a=[1,2,3]; var r=''; try { a.length = 2.5; } catch (e) { r = e.name; } r + ',' + a.length;",
             "RangeError,3");
    CHECK_JS("var a=[1,2,3,4]; a.length = 2; a.join(',') + '|' + new Array(3).length + '|' + Array(7,8).join('-');",
             "1,2|3|7-8");

    // RangeError: toFixed digits, toString radix, repeat count.
    CHECK_JS("var r=''; try { (1.5).toFixed(-1); } catch (e) { r = e.name; } r;", "RangeError");
    CHECK_JS("var r=''; try { (1.5).toFixed(101); } catch (e) { r = e.name; } r;", "RangeError");
    CHECK_JS("var r=''; try { (1.5).toFixed(Infinity); } catch (e) { r = e.name; } r;", "RangeError");
    CHECK_JS("(5).toFixed(25).length;", "27");
    CHECK_JS("var r=''; try { (10).toString(1); } catch (e) { r = e.name; } r;", "RangeError");
    CHECK_JS("var r=''; try { (10).toString(37); } catch (e) { r = e.name; } r;", "RangeError");
    CHECK_JS("var r=''; try { 'x'.repeat(-1); } catch (e) { r = e.name; } r;", "RangeError");
    CHECK_JS("var r=''; try { 'x'.repeat(Infinity); } catch (e) { r = e.name; } r;", "RangeError");

    // Error / TypeError / RangeError constructors & toString().
    CHECK_JS("var e = new TypeError('bad'); e.name + '|' + e.message + '|' + e.toString();",
             "TypeError|bad|TypeError: bad");
    CHECK_JS("var r=''; try { throw new RangeError('oob'); } catch (e) { r = '' + e; } r;", "RangeError: oob");
    CHECK_JS("new Error().toString();", "Error");

    // Uncaught top-level error codes preserved & Timeout remains uncatchable.
    EvalConfig cfg;
    CHECK_JS_ERR("(42)();", ErrorCode::BadState, cfg);
    CHECK_JS_ERR("var x = null; x.a;", ErrorCode::BadState, cfg);

    EvalConfig tight;
    tight.stepBudget = 100000;
    CHECK_JS_ERR("try { while (true) {} } catch (e) { 1; }", ErrorCode::Timeout, tight);
}

void TestStringToNumberCoercion()
{
    // Arithmetic operators -, *, /, %.
    CHECK_JS("('42' - 2) + ',' + ('6' * '7') + ',' + ('100' / '4') + ',' + ('17' % '5');", "40,42,25,2");

    // Whitespace trimming & empty string -> 0.
    CHECK_JS("('  \\t\\n\\r 42 \\v\\f ' - 2) + ',' + ('' - 1) + ',' + (+'   ') + ',' + (+'');", "40,-1,0,0");

    // Hex, binary, octal, signed decimals, exponents.
    CHECK_JS("(+'0x1F') + ',' + (+'0b1010') + ',' + (+'0o77') + ',' + isNaN(+'-0x10');", "31,10,63,true");
    CHECK_JS("(+'-3.5') + ',' + (+'+1.25') + ',' + (+'1e3') + ',' + (-'42');", "-3.5,1.25,1000,-42");

    // Infinity, -Infinity, NaN, invalid numeric strings.
    CHECK_JS("(+'Infinity' === Infinity) + ',' + (+'-Infinity' === -Infinity) + ',' + "
             "isNaN(+'NaN') + ',' + isNaN(+'12px') + ',' + isNaN(+'1e') + ',' + isNaN(+'.');",
             "true,true,true,true,true,true");

    // Prefix & postfix ++ / -- on strings.
    CHECK_JS("let x = '9'; let a = ++x; a + ',' + x;", "10,10");
    CHECK_JS("let y = '9'; let b = y++; b + ',' + y;", "9,10");
    CHECK_JS("let z = ' 5 '; let c = --z; c + ',' + z;", "4,4");
    CHECK_JS("let o = { n: '19' }; let prev = o.n++; prev + ',' + o.n;", "19,20");
    CHECK_JS("let arr = ['3']; let next = ++arr[0]; next + ',' + arr[0];", "4,4");
    CHECK_JS("let w = 'abc'; isNaN(++w) + ',' + isNaN(w);", "true,true");

    // Compound assignment & relational & loose equality.
    CHECK_JS("let x = '10'; x -= 3; let y = '4'; y *= '5'; let z = '9'; z /= '3'; x + ',' + y + ',' + z;", "7,20,3");
    CHECK_JS("('10' > 2) + ',' + ('2' < 10) + ',' + ('' == 0) + ',' + (true + true) + ',' + (null + 5);",
             "true,true,true,2,5");

    // Huge exponent / digits must not overflow or UB.
    CHECK_JS("(+'1e999999999' === Infinity) + ',' + (+'1e-999999999' === 0) + ',' + "
             "isFinite(+'999999999999999999999999999');",
             "true,true,true");
}

void TestAsiBeforePostfixIncDec()
{
    // LF before ++ / -- inserts semicolon.
    CHECK_JS("let a = 1; let b = 2;\na\n++b\na + ',' + b;", "1,3");
    CHECK_JS("let a = 5; let b = 10;\na\n--b\na + ',' + b;", "5,9");

    // CR and CRLF before ++ / --.
    CHECK_JS("let a = 1; let b = 2;\ra\r++b\ra + ',' + b;", "1,3");
    CHECK_JS("let a = 1; let b = 2;\r\na\r\n++b\r\na + ',' + b;", "1,3");

    // Multiline block comment between identifier and ++.
    CHECK_JS("let a = 1; let b = 2; a /*\n*/ ++b; a + ',' + b;", "1,3");

    // UTF-8 U+2028 Line Separator before ++.
    CHECK_JS("let a = 1; let b = 2; a\xE2\x80\xA8++b; a + ',' + b;", "1,3");

    // Same-line ++ / -- (with spaces or single-line comment) remains postfix.
    CHECK_JS("let a = 1; a ++; a;", "2");
    CHECK_JS("let a = 1; a /* ok */ ++; a;", "2");
    CHECK_JS("let a = 1; let b = 2;\na++\n++b\na + ',' + b;", "2,3");

    // ASI after return followed by ++b.
    CHECK_JS("function f(){ let b = 1; return\n++b; } typeof f();", "undefined");
}

void TestSymbolToPrimitive()
{
    // Symbol identity, typeof, description, toString.
    CHECK_JS("(typeof Symbol) + ',' + (typeof Symbol.toPrimitive) + ',' + "
             "(Symbol('a') === Symbol('a')) + ',' + (Symbol.toPrimitive === Symbol.toPrimitive) + ',' + "
             "Symbol('tag').description + ',' + Symbol('tag').toString();",
             "function,symbol,false,true,tag,Symbol(tag)");

    // [Symbol.toPrimitive](hint) with all three hints + `this` access.
    CHECK_JS("let o = { v: 100, [Symbol.toPrimitive](hint) { "
             "  if (hint === 'number') return this.v; "
             "  if (hint === 'string') return 'VAL:' + this.v; "
             "  return this.v + 1; "
             "} }; "
             "(+o) + '|' + (o - 10) + '|' + `${o}` + '|' + (o + 0) + '|' + (o == 101);",
             "100|90|VAL:100|101|true");

    // Assigned via bracket syntax obj[Symbol.toPrimitive] = ...
    CHECK_JS("let o = {}; o[Symbol.toPrimitive] = (h) => h === 'number' ? 7 : 'S'; (o * 6) + ',' + `${o}`;", "42,S");

    // Fallback to valueOf/toString when [Symbol.toPrimitive] is absent or null.
    CHECK_JS("let o = { [Symbol.toPrimitive]: null, valueOf() { return 12; } }; o + 3;", "15");
    CHECK_JS("let o = { toString() { return 'hi'; } }; `${o}`;", "hi");

    // Catchable TypeError when [Symbol.toPrimitive] is non-callable or returns object.
    CHECK_JS("let o = { [Symbol.toPrimitive]: 42 }; let r=''; try { +o; } catch (e) { r = e.name; } r;", "TypeError");
    CHECK_JS("let o = { [Symbol.toPrimitive](h) { return {}; } }; let r=''; try { o + 1; } catch (e) { r = e.name; } "
             "r;",
             "TypeError");

    // Catchable TypeError when both valueOf and toString return non-primitives.
    CHECK_JS("let o = { valueOf() { return {}; }, toString() { return {}; } }; "
             "let r=''; try { o + 1; } catch (e) { r = e.name; } r;",
             "TypeError");
    CHECK_JS("let o = { valueOf: null, toString: null }; "
             "let r=''; try { '' + o; } catch (e) { r = e.name; } r;",
             "TypeError");

    // Catchable TypeError on implicit Symbol -> number / string coercion.
    CHECK_JS("let r=''; try { +Symbol('x'); } catch (e) { r += e.name + ','; } "
             "try { `${Symbol('x')}`; } catch (e) { r += e.name; } r;",
             "TypeError,TypeError");

    // Symbol keys are hidden from Object.keys and JSON.stringify, preserved by Object.assign / hasOwnProperty.
    CHECK_JS("let s = Symbol('k'); let o = { a: 1, [s]: 99 }; "
             "let c = Object.assign({}, o); "
             "Object.keys(o).join(',') + '|' + JSON.stringify(o) + '|' + o.hasOwnProperty(s) + '|' + c[s];",
             "a|{\"a\":1}|true|99");
}

void TestHeapBackedDynamicCallStack()
{
    // 256+ and 350+ deep recursion cleanly with default config (kMaxCallDepth == 512).
    CHECK_JS("function sum(n) { if (n <= 0) return 0; return n + sum(n - 1); } sum(300);", "45150");
    CHECK_JS("function isEven(n) { if (n === 0) return true; return isOdd(n - 1); } "
             "function isOdd(n) { if (n === 0) return false; return isEven(n - 1); } "
             "isEven(300) + ',' + isOdd(301);",
             "true,true");

    // Exceeding kMaxCallDepth raises a catchable RangeError, and subsequent calls still work!
    CHECK_JS("function rec(n) { return rec(n + 1); } "
             "let err = ''; "
             "try { rec(0); } catch (e) { err = e.name + ':' + (e.message.length > 0); } "
             "function ok(n) { if (n <= 0) return 0; return 1 + ok(n - 1); } "
             "err + '|' + ok(260);",
             "RangeError:true|260");

    // try/finally across deep recursive unwind runs every finally cleanly.
    CHECK_JS("let finCount = 0; "
             "function boom(n) { try { if (n === 0) throw 'hit'; return boom(n - 1); } finally { finCount++; } } "
             "let caught = ''; try { boom(100); } catch (e) { caught = e; } "
             "caught + ',' + finCount;",
             "hit,101");

    // Caller-owned heap scratch arena with custom maxDepth = 700: succeeds at 650, RangeError at 750.
    {
        constexpr u64 kBigArena = 2u * 1024u * 1024u;
        u8* scratch = static_cast<u8*>(std::malloc(kBigArena));
        EXPECT_TRUE(scratch != nullptr);
        if (scratch)
        {
            EvalConfig cfg;
            cfg.maxDepth = 700;
            cfg.stepBudget = 10'000'000;
            const char* srcOk = "function sum(n){ if (n <= 0) return 0; return n + sum(n - 1); } sum(650);";
            JsValue out = JsValue::Undefined();
            char conBuf[64] = {};
            Result<void> r = JsEval(srcOk, static_cast<u32>(core::StrLen(srcOk)), &out, conBuf, sizeof(conBuf), cfg,
                                    scratch, kBigArena);
            EXPECT_TRUE(r.has_value());
            if (r.has_value())
            {
                EXPECT_TRUE(out.IsNumber() && out.as.num.isInt);
                EXPECT_EQ(out.as.num.ival, 650LL * 651LL / 2LL);
            }

            const char* srcCatch = "function sum(n){ if (n <= 0) return 0; return n + sum(n - 1); } "
                                   "let name=''; try { sum(750); } catch (e) { name = e.name; } name;";
            Result<void> r2 = JsEval(srcCatch, static_cast<u32>(core::StrLen(srcCatch)), &out, conBuf, sizeof(conBuf),
                                     cfg, scratch, kBigArena);
            EXPECT_TRUE(r2.has_value());
            if (r2.has_value())
            {
                EXPECT_TRUE(out.type == JsType::String && out.as.str != nullptr);
                if (out.type == JsType::String && out.as.str != nullptr)
                    CheckStrEq(out.as.str->data, "RangeError", "deep custom maxDepth catch", __LINE__);
            }

            const char* srcUncaught = "function rec(){ return rec(); } rec();";
            Result<void> r3 = JsEval(srcUncaught, static_cast<u32>(core::StrLen(srcUncaught)), &out, conBuf,
                                     sizeof(conBuf), cfg, scratch, kBigArena);
            EXPECT_FALSE(r3.has_value());
            if (!r3.has_value())
                EXPECT_EQ(r3.error(), ErrorCode::Overflow);

            std::free(scratch);
        }
    }
}

void TestRegExpLookaroundBackrefAndUnicodeProps()
{
    // Positive & negative lookahead.
    CHECK_JS("/foo(?=bar)/.test('foobar') + ',' + /foo(?=bar)/.test('foobaz') + ',' + "
             "/foo(?!bar)/.test('foobaz') + ',' + /foo(?!bar)/.test('foobar');",
             "true,false,true,false");
    // Lookahead is zero-width & preserves captures inside positive lookahead.
    CHECK_JS("var m = /a(?=(\\d+))\\d/.exec('a123'); m[0] + ',' + m[1];", "a1,123");
    // Nested lookaround: positive lookahead containing negative lookahead.
    CHECK_JS("/(?=(?!ab)a.)../.test('ac') + ',' + /(?=(?!ab)a.)../.test('ab');", "true,false");

    // Positive & negative lookbehind (fixed & variable length, with captures).
    CHECK_JS("/(?<=\\$)\\d+/.exec('price $199')[0] + ',' + /(?<!\\$)\\d+/.exec('id 42')[0];", "199,42");
    CHECK_JS("/(?<!foo)bar/.test('foobar') + ',' + /(?<!foo)bar/.test('bazbar');", "false,true");
    CHECK_JS("var m = /(?<=(\\d+))x/.exec('foo123x'); m[0] + ',' + m[1];", "x,123");
    CHECK_JS("var m = /(?<=(\\w+)-)bar/.exec('hello-bar'); m[0] + ',' + m[1];", "bar,hello");
    // Combined lookbehind + lookahead.
    CHECK_JS("/(?<=\\[)[^\\]]+(?=\\])/.exec('a[target]b')[0];", "target");
    // Unicode lookbehind.
    CHECK_JS("/(?<=\\u{1F600})ok/u.test('\xF0\x9F\x98\x80ok') + ',' + "
             "/(?<=\\p{L})!/u.test('\xC3\xA9!');",
             "true,true");

    // Numeric backreferences \1..\9 (including case-insensitive, quantified, optional, inside lookbehind).
    CHECK_JS("/(\\w+)-\\1/.test('ha-ha') + ',' + /(\\w+)-\\1/.test('ha-ho');", "true,false");
    CHECK_JS("/([a-z]+)=\\1/i.test('AbC=aBc');", "true");
    CHECK_JS("/(\\w)\\1+/.exec('abbbbc')[0];", "bbbb");
    CHECK_JS("/(a)?b\\1/.test('b') + ',' + /(a)?b\\1/.test('aba');", "true,true");
    // ES2023 right-to-left lookbehind evaluation order: \1 references (\w) captured to its right.
    CHECK_JS("/(?<=\\1(\\w))x/.test('aax') + ',' + /(?<=\\1(\\w))x/.test('abx');", "true,false");
    CHECK_JS("/(a)(b)(c)(d)(e)(f)(g)(h)(i)\\9\\1/.test('abcdefghiia');", "true");

    // Unicode property escapes: \p{L}, \p{N}, \p{ASCII}, \p{White_Space}, \p{Lu}/\p{Ll}, \P{...}, case-aware.
    CHECK_JS("/^\\p{L}+$/u.test('abc\xC3\xA9\xCE\xB1\xD0\x94\xE4\xB8\xAD') + ',' + "
             "/^\\p{L}+$/u.test('abc123');",
             "true,false");
    CHECK_JS("/^\\p{N}+$/u.test('0129\xD9\xA0\xD9\xA9') + ',' + /^\\p{Nd}+$/u.test('42');", "true,true");
    CHECK_JS("/^\\p{ASCII}+$/u.test('Hi! 42') + ',' + /^\\p{ASCII}+$/u.test('\xC3\xA9') + ',' + "
             "/^\\P{ASCII}+$/u.test('\xC3\xA9\xF0\x9F\x98\x80');",
             "true,false,true");
    CHECK_JS("/^\\p{White_Space}+$/u.test(' \\t\\n\xC2\xA0\xE3\x80\x80') + ',' + "
             "/^\\P{White_Space}+$/u.test('abc');",
             "true,true");
    CHECK_JS("/^\\p{Lu}$/u.test('A') + ',' + /^\\p{Lu}$/u.test('a') + ',' + "
             "/^\\p{Lu}$/iu.test('a') + ',' + /^\\P{Lu}$/iu.test('a') + ',' + "
             "/^\\p{Lu}$/iu.test('\xCE\xB1');",
             "true,false,true,false,true");
    CHECK_JS("/^[\\p{L}\\p{N}]+$/u.test('a1\xC3\xA9\xD9\xA5') + ',' + "
             "/^[\\P{ASCII}]+$/u.test('\xCE\xB1\xCE\xB2');",
             "true,true");
    CHECK_JS("/^\\p{General_Category=Letter}+$/u.test('Hi\xCE\xB1') + ',' + "
             "/^\\p{gc=Decimal_Number}+$/u.test('987');",
             "true,true");

    // Invalid patterns rejected cleanly with InvalidArgument.
    EvalConfig cfg;
    CHECK_JS_ERR("/\\p{NotAProperty}/u;", ErrorCode::InvalidArgument, cfg);
    CHECK_JS_ERR("/\\p{}/u;", ErrorCode::InvalidArgument, cfg);
    CHECK_JS_ERR("/\\p/u;", ErrorCode::InvalidArgument, cfg);
    CHECK_JS_ERR("/[\\p{L}-z]/u;", ErrorCode::InvalidArgument, cfg);
    CHECK_JS_ERR("/\\2/u;", ErrorCode::InvalidArgument, cfg);
    CHECK_JS_ERR("/(?<=a)+/;", ErrorCode::InvalidArgument, cfg);
    CHECK_JS_ERR("/(?=a)+/u;", ErrorCode::InvalidArgument, cfg);

    // Hostile ReDoS inside lookahead/lookbehind/backreference terminates cleanly.
    CHECK_JS("try { /(?=(a+)+$)a/.test('aaaaaaaaaaaaaaaaaaaaaaaaaaaa!') } catch (e) { e.name }", "RangeError");
    CHECK_JS("/(?<=(a+)+)b/.test('!aaaaaaaaaaaaaaaaaaaaaaaaaaaa');", "false");

    // Hostile malformed UTF-8 in exact malloc buffers under lookbehind + \p{...}/\P{...} (ASan OOB guard).
    {
        alignas(16) static u8 s_progBuf[128 * 1024];
        alignas(16) static u8 s_execBuf[128 * 1024];
        Arena progArena(s_progBuf, sizeof(s_progBuf));
        auto prLb = ReCompile(progArena, "(?<=\\p{L}).", 11, "u", 1);
        auto prNegP = ReCompile(progArena, "\\P{L}+", 6, "u", 1);
        auto prLbDot = ReCompile(progArena, "(?<=.).", 7, "u", 1);
        EXPECT_TRUE(prLb.has_value());
        EXPECT_TRUE(prNegP.has_value());
        EXPECT_TRUE(prLbDot.has_value());

        const u8 badSeq[4] = {0xF0, 0x9F, 0x80, 0xFF};
        for (u32 len = 1; len <= 4; ++len)
        {
            char* exact = static_cast<char*>(std::malloc(len));
            EXPECT_TRUE(exact != nullptr);
            if (!exact)
                continue;
            for (u32 i = 0; i < len; ++i)
                exact[i] = static_cast<char>(badSeq[i]);

            if (prLb.has_value())
            {
                Arena ea(s_execBuf, sizeof(s_execBuf));
                EXPECT_FALSE(ReExec(ea, prLb.value(), exact, len, 0, 50000).matched);
            }
            if (prNegP.has_value())
            {
                Arena ea(s_execBuf, sizeof(s_execBuf));
                ReMatch m = ReExec(ea, prNegP.value(), exact, len, 0, 50000);
                EXPECT_TRUE(m.matched);
                EXPECT_EQ(m.end, len);
            }
            if (prLbDot.has_value())
            {
                Arena ea(s_execBuf, sizeof(s_execBuf));
                ReMatch m = ReExec(ea, prLbDot.value(), exact, len, 0, 50000);
                EXPECT_EQ(m.matched, len >= 2);
            }
            std::free(exact);
        }
    }

    // >1 MiB input scanning without truncation or OOM (2 MiB input, needle at 1.5 MiB).
    {
        constexpr u32 kTwoMiB = 2u * 1024u * 1024u;
        constexpr u32 kNeedleOff = 1500000u;
        const char* kNeedle = "NEEDLE_2MB";
        const u32 kNeedleLen = static_cast<u32>(core::StrLen(kNeedle));

        char* big = static_cast<char*>(std::malloc(kTwoMiB));
        EXPECT_TRUE(big != nullptr);
        if (big)
        {
            memset(big, 'x', kTwoMiB);
            memcpy(big + kNeedleOff, kNeedle, kNeedleLen);

            // Small fixed 128 KiB arena proves O(1) memory usage even for 2 MiB input!
            alignas(16) static u8 s_smallArena[128 * 1024];
            Arena progArena(s_smallArena, 32 * 1024);
            Arena execArena(s_smallArena + 32 * 1024, 96 * 1024);

            auto prNeedle = ReCompile(progArena, "NEEDLE_2MB", 10, "", 0);
            EXPECT_TRUE(prNeedle.has_value());
            if (prNeedle.has_value())
            {
                ReMatch m = ReExec(execArena, prNeedle.value(), big, kTwoMiB, 0, kReDefaultSteps);
                EXPECT_TRUE(m.matched);
                EXPECT_EQ(m.start, kNeedleOff);
                EXPECT_EQ(m.end, kNeedleOff + kNeedleLen);
            }

            // Leading ^ non-multiline fails immediately at offset 0 without scanning 2 MiB.
            Arena execArena2(s_smallArena + 32 * 1024, 96 * 1024);
            auto prAnchor = ReCompile(progArena, "^NEEDLE_2MB", 11, "", 0);
            EXPECT_TRUE(prAnchor.has_value());
            if (prAnchor.has_value())
            {
                ReMatch m = ReExec(execArena2, prAnchor.value(), big, kTwoMiB, 0, 100);
                EXPECT_FALSE(m.matched);
            }

            std::free(big);
        }
    }
}

void TestSecurityAndFidelityRegressions()
{
    // S1-B1: Re-entrant native/coercion C++ recursion must stop with catchable
    // RangeError (or Overflow) before overflowing the native stack.
    CHECK_JS("let e = new Error(); e.name = e; let r = ''; try { e.toString(); } catch (err) { r = err.name; } r;",
             "RangeError");
    CHECK_JS("let o = { [Symbol.toPrimitive]() { return +this; } }; let r = ''; try { +o; } catch (err) { r = "
             "err.name; } r;",
             "RangeError");
    CHECK_JS("let o = { toString() { return '' + this; } }; let r = ''; try { '' + o; } catch (err) { r = err.name; "
             "} r;",
             "RangeError");

    // S1-B2: Timeout and OutOfMemory must NOT be swallowed by catch or finally,
    // and stale hasPendingThrow must not leak across sequential evals on a
    // retained Interp.
    {
        EvalConfig tight;
        tight.stepBudget = 4000;
        CHECK_JS_ERR("function f() { try { while (true) {} } finally { return 1; } } f();", ErrorCode::Timeout, tight);
        CHECK_JS_ERR("let x = 0; try { while (true) {} } catch (e) { x = 1; } finally { x = 2; } x;",
                     ErrorCode::Timeout, tight);
    }
    {
        alignas(16) static u8 s_oomScratch[128 * 1024];
        EvalConfig oomCfg;
        oomCfg.stepBudget = 200000;
        const char* src = "function f() { try { let s = 'a'; for (let i = 0; i < 30; ++i) s = s + s; } finally { "
                          "return 1; } } f();";
        JsValue v = JsValue::Undefined();
        Result<void> r = JsEval(src, static_cast<u32>(core::StrLen(src)), &v, nullptr, 0, oomCfg, s_oomScratch,
                                sizeof(s_oomScratch));
        EXPECT_FALSE(r.has_value());
        if (!r.has_value())
            EXPECT_EQ(r.error(), ErrorCode::OutOfMemory);
    }
    {
        // Sequential evals on a retained Interp (like js_dom): an uncaught throw
        // in eval 1 must not make a Timeout in eval 2 catchable.
        alignas(16) static u8 s_retScratch[256 * 1024];
        Arena retArena(s_retScratch, sizeof(s_retScratch));
        ConsoleBuf retCon{};
        Interp I(retArena, retCon);
        I.global = EnvNew(retArena, nullptr);
        EXPECT_TRUE(I.global != nullptr);
        I.stepBudget = 5000;
        I.maxDepth = kMaxCallDepth;
        EXPECT_TRUE(InstallBuiltins(I));

        auto runRetained = [&](const char* src) -> Result<JsValue>
        {
            TokenStream lx = Lex(src, static_cast<u32>(core::StrLen(src)), I.arena);
            if (!lx.ok)
                return core::Err{ErrorCode::InvalidArgument};
            ParseResult pr = Parse(lx, I.arena);
            if (!pr.ok || !pr.program)
                return core::Err{ErrorCode::InvalidArgument};
            return EvalStmt(I, pr.program, I.global);
        };

        Result<JsValue> r1 = runRetained("throw 1;");
        EXPECT_FALSE(r1.has_value());

        I.stepBudget = 4000;
        Result<JsValue> r2 = runRetained("try { while (true) {} } catch (e) { 42; }");
        EXPECT_FALSE(r2.has_value());
        if (!r2.has_value())
            EXPECT_EQ(r2.error(), ErrorCode::Timeout);
    }

    // S1-B3: RegExp/Object coercion paths propagate exceptions & Timeout cleanly.
    {
        EvalConfig tight;
        tight.stepBudget = 4000;
        CHECK_JS_ERR("let b = { [Symbol.toPrimitive]() { while (true) {} } }; /a/.test(b);", ErrorCode::Timeout, tight);
        CHECK_JS_ERR("let b = { [Symbol.toPrimitive]() { while (true) {} } }; /a/.exec(b);", ErrorCode::Timeout, tight);
        CHECK_JS_ERR("let b = { [Symbol.toPrimitive]() { while (true) {} } }; new RegExp(b);", ErrorCode::Timeout,
                     tight);
        CHECK_JS_ERR("let b = { [Symbol.toPrimitive]() { while (true) {} } }; 'abc'.match(b);", ErrorCode::Timeout,
                     tight);
        CHECK_JS_ERR("let b = { [Symbol.toPrimitive]() { while (true) {} } }; 'abc'.search(b);", ErrorCode::Timeout,
                     tight);
        CHECK_JS_ERR("let b = { [Symbol.toPrimitive]() { while (true) {} } }; ({}).hasOwnProperty(b);",
                     ErrorCode::Timeout, tight);
    }
    CHECK_JS("let t = { [Symbol.toPrimitive]() { throw new TypeError('boom'); } }; let r = ''; try { /a/.test(t); } "
             "catch (e) { r = e.message; } r;",
             "boom");
    CHECK_JS("let t = { [Symbol.toPrimitive]() { throw new TypeError('boom2'); } }; let r = ''; try { /a/.exec(t); } "
             "catch (e) { r = e.message; } r;",
             "boom2");
    CHECK_JS("let t = { [Symbol.toPrimitive]() { throw new TypeError('boom3'); } }; let r = ''; try { new RegExp(t); "
             "} catch (e) { r = e.message; } r;",
             "boom3");
    CHECK_JS("let t = { [Symbol.toPrimitive]() { throw new TypeError('boom4'); } }; let r = ''; try { 'x'.match(t); "
             "} catch (e) { r = e.message; } r;",
             "boom4");
    CHECK_JS("let t = { [Symbol.toPrimitive]() { throw new TypeError('boom5'); } }; let r = ''; try { 'x'.search(t); "
             "} catch (e) { r = e.message; } r;",
             "boom5");
    CHECK_JS("let t = { [Symbol.toPrimitive]() { throw new TypeError('boom6'); } }; let r = ''; try { "
             "({}).hasOwnProperty(t); } catch (e) { r = e.message; } r;",
             "boom6");

    // S1-B4: Nested call returning inside finally must NOT clobber outer
    // saved return value.
    CHECK_JS("function f() { try { return 10; } finally { (function() { return 99; })(); } } f();", "10");
    CHECK_JS("function g() { try { return 'outer'; } finally { let h = () => 'inner'; h(); } } g();", "outer");

    // S1-B5: Deeply nested parser productions (new, unary, ternary, assign) must
    // fail cleanly with InvalidArgument rather than overflowing the native stack.
    {
        auto checkDeepParse = [](const char* prefix, u32 reps, const char* suffix)
        {
            const u32 pLen = static_cast<u32>(core::StrLen(prefix));
            const u32 sLen = static_cast<u32>(core::StrLen(suffix));
            const u32 total = pLen * reps + sLen;
            char* buf = static_cast<char*>(std::malloc(total + 1));
            EXPECT_TRUE(buf != nullptr);
            if (!buf)
                return;
            u32 pos = 0;
            for (u32 i = 0; i < reps; ++i)
            {
                memcpy(buf + pos, prefix, pLen);
                pos += pLen;
            }
            memcpy(buf + pos, suffix, sLen);
            buf[total] = '\0';

            EvalConfig cfg;
            JsValue v = JsValue::Undefined();
            Result<void> r = JsEval(buf, total, &v, nullptr, 0, cfg);
            EXPECT_FALSE(r.has_value());
            if (!r.has_value())
                EXPECT_TRUE(r.error() == ErrorCode::InvalidArgument || r.error() == ErrorCode::OutOfMemory ||
                            r.error() == ErrorCode::Overflow);
            std::free(buf);
        };
        checkDeepParse("new ", 4000, "f()");
        checkDeepParse("!", 4000, "x");
        checkDeepParse("a=", 4000, "1");
        checkDeepParse("1?2:", 4000, "3");
    }

    // S1-B6: RegExp scratch is reused (no 74 KiB/call arena leak) AND exact
    // RegExp backtracking steps are charged to the JS stepBudget.
    {
        // 30 global matches in a small 192 KiB arena: previously 30 * 74 KiB =
        // 2.2 MiB -> instant OOM! With cached ReScratch, succeeds cleanly.
        alignas(16) static u8 s_smallReScratch[192 * 1024];
        EvalConfig smallCfg;
        smallCfg.stepBudget = 100000;
        const char* src = "'012345678901234567890123456789'.match(/\\d/g).length;";
        JsValue v = JsValue::Undefined();
        Result<void> r = JsEval(src, static_cast<u32>(core::StrLen(src)), &v, nullptr, 0, smallCfg, s_smallReScratch,
                                sizeof(s_smallReScratch));
        EXPECT_TRUE(r.has_value());
        if (r.has_value())
        {
            char resBuf[64] = {};
            u32 n = ValueToChars(v, resBuf, sizeof(resBuf) - 1);
            resBuf[n] = '\0';
            CheckStrEq(resBuf, "30", "cached ReScratch global match", __LINE__);
        }
    }
    {
        // Repeated ReDoS calls must exhaust stepBudget cleanly (Timeout), not
        // get 500k uncharged steps per call!
        EvalConfig redosCfg;
        redosCfg.stepBudget = 200000;
        CHECK_JS_ERR("let c = 0; for (let i = 0; i < 100; ++i) { if (/(a+)+b/.test('aaaaaaaaaaaaaaaaaaaaaaaaaaaa!')) "
                     "++c; } c;",
                     ErrorCode::Timeout, redosCfg);
    }

    // S1-B7a: Cyclic arrays/objects in ValueToChars and JSON.stringify; deep
    // JSON.parse nesting cap.
    CHECK_JS("let a = []; a[0] = a; '' + a;", "");
    CHECK_JS("let a = []; a[0] = a; let r = ''; try { JSON.stringify(a); } catch (e) { r = e.name; } r;", "TypeError");
    CHECK_JS("let o = {}; o.self = o; let r = ''; try { JSON.stringify(o); } catch (e) { r = e.name; } r;",
             "TypeError");
    CHECK_JS(
        "let s = '['.repeat(200) + ']'.repeat(200); let r = ''; try { JSON.parse(s); } catch (e) { r = e.name; } r;",
        "RangeError");

    // S1-B7b: Passing native functions as Array HOF callbacks.
    CHECK_JS("[1, -2, 3, -4].map(Math.abs).join(',');", "1,2,3,4");
    CHECK_JS("['10.5', '20.5', '30'].map(parseFloat).join(',');", "10.5,20.5,30");
    CHECK_JS("Math.min(1, NaN);", "NaN");
    CHECK_JS("Math.max(NaN, 1);", "NaN");

    // S1-B7c: Out-of-range Date / toISOString must never overflow i64 or stack.
    CHECK_JS("let r = ''; try { new Date(100000000, 0, 1).toISOString(); } catch (e) { r = e.name; } r;", "RangeError");
    CHECK_JS("new Date(20000, 0, 1).toISOString();", "+020000-01-01T00:00:00.000Z");

    // S1-B7d: No signed integer overflow UB / INT64_MIN / -1 crash.
    CHECK_JS("typeof (Math.pow(8, 21) / -1);", "number");
    CHECK_JS("typeof (0x8000000000000000 % -1);", "number");
    CHECK_JS("typeof (parseInt('0x8000000000000000') % -1);", "number");
    CHECK_JS("Math.abs(-9007199254740991);", "9007199254740991");
    // The radix is taken modulo 2^32 (ToInt32): 2^32 is 0, which means 10.
    CHECK_JS("parseInt('10', 4294967296) + ',' + parseInt('10', 4294967298) + ',' + parseInt('11', 37);", "10,2,NaN");
    CHECK_JS("new Array(-0.0).length;", "0");

    // S1-B7f: Trailing backslash at EOF in exact malloc'd buffers (ASan OOB test).
    {
        const char* samples[2] = {"\"\\", "`\\"};
        for (u32 i = 0; i < 2; ++i)
        {
            char* exact = static_cast<char*>(std::malloc(2));
            EXPECT_TRUE(exact != nullptr);
            if (!exact)
                continue;
            exact[0] = samples[i][0];
            exact[1] = samples[i][1];
            JsValue v = JsValue::Undefined();
            Result<void> r = JsEval(exact, 2, &v, nullptr, 0, EvalConfig{});
            EXPECT_FALSE(r.has_value());
            if (!r.has_value())
                EXPECT_EQ(r.error(), ErrorCode::InvalidArgument);
            std::free(exact);
        }
    }

    // S1-B7g: Long string search/split/replace respects stepBudget.
    {
        EvalConfig tight;
        tight.stepBudget = 1500;
        CHECK_JS_ERR("let s = 'a'.repeat(4000); let p = 'a'.repeat(500) + 'b'; s.indexOf(p);", ErrorCode::Timeout,
                     tight);
        CHECK_JS_ERR("let s = 'a'.repeat(4000); let p = 'a'.repeat(500) + 'b'; s.lastIndexOf(p);", ErrorCode::Timeout,
                     tight);
        CHECK_JS_ERR("let s = 'a'.repeat(4000); let p = 'a'.repeat(500) + 'b'; s.replace(p, 'x');", ErrorCode::Timeout,
                     tight);
    }
}

} // namespace

int main()
{
    TestCatchableTypeAndRangeErrors();
    TestStringToNumberCoercion();
    TestAsiBeforePostfixIncDec();
    TestSymbolToPrimitive();
    TestHeapBackedDynamicCallStack();
    TestRegExpLookaroundBackrefAndUnicodeProps();
    TestSecurityAndFidelityRegressions();

    // Run full boot selftest battery including new Wave 12 cases.
    duetos::web::js::JsSelfTest();

    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_js_wave12] FAIL (%d failures)\n", g_failures);
        return 1;
    }
    std::printf("[test_web_js_wave12] PASS (all Wave 12 JS runtime fidelity tests passed)\n");
    return 0;
}
