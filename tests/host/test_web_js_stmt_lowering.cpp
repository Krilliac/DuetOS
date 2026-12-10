/*
 * Hosted unit test for the kernel/web/js statement lowering and the JS
 * GAP closures that ride with it:
 *   1. do-while        (body-first, continue re-tests the condition, break)
 *   2. switch          (strict match, fall-through, default anywhere, lazy
 *                       case evaluation, shared clause scope, hoisted
 *                       function declarations, break, and `continue`
 *                       reaching the enclosing loop through nested switches)
 *   3. for-of          (arrays, strings, array growth mid-loop, per-iteration
 *                       bindings, bare-identifier target, TypeError on a
 *                       non-iterable / null)
 *   4. for-in          (object keys in insertion order, array indices,
 *                       null/undefined/primitive => no iterations)
 *   5. Keywords as property names still parse (obj.default, {case: 1}).
 *   6. No silent truncation in Array.prototype.join (was 512 bytes),
 *      JSON.stringify (was 1024 bytes) or console.log of a string (was 256
 *      bytes); JSON string escaping of control characters; NaN/Infinity
 *      serialize as null.
 *   7. Boot JsSelfTest() battery (regression guard for the parser edits).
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

void CheckStrEq(const char* got, const char* want, const char* label, int line)
{
    if (!got || !want || !core::StrEqual(got, want))
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s -- got \"%s\", want \"%s\"\n", __FILE__, line, label,
                     got ? got : "(null)", want ? want : "(null)");
        ++g_failures;
    }
}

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

void TestDoWhile()
{
    // Body runs once even when the condition is false up front.
    CHECK_JS("var n = 0; do { n = n + 1; } while (false); n;", "1");
    CHECK_JS("var n = 0; do n = n + 1; while (n < 5); n;", "5");
    // No trailing semicolon needed (ES2015 ASI special case).
    CHECK_JS("var n = 0; do { n++; } while (n < 3) n;", "3");
    // continue re-tests the condition (and does not skip the test).
    CHECK_JS("var i = 0; var s = ''; do { i++; if (i == 2) continue; s = s + i; } while (i < 4); s;", "134");
    // A continue on the final pass still terminates.
    CHECK_JS("var i = 0; do { i++; continue; } while (i < 3); i;", "3");
    CHECK_JS("var i = 0; do { i++; if (i == 3) break; } while (true); i;", "3");
    // Nested do-while: the hidden first-pass flags do not interfere.
    CHECK_JS("var c = 0; var i = 0; do { var j = 0; do { c++; j++; } while (j < 3); i++; } while (i < 2); c;", "6");
    // return from inside a do-while body.
    CHECK_JS("function f() { var i = 0; do { i++; if (i == 4) return i * 10; } while (true); } f();", "40");
    // The condition sees body-scope-external state only; a closure made in the body still works.
    CHECK_JS("var fs = []; var i = 0; do { let k = i; fs.push(function () { return k; }); i++; } while (i < 3);"
             "fs[0]() + '' + fs[1]() + fs[2]();",
             "012");
    EvalConfig cfg;
    CHECK_JS_ERR("do { } until (1);", ErrorCode::InvalidArgument, cfg);
}

void TestSwitch()
{
    CHECK_JS("var r = ''; switch (2) { case 1: r = 'a'; break; case 2: r = 'b'; break; case 3: r = 'c'; break; } r;",
             "b");
    // Fall-through until break.
    CHECK_JS(
        "var r = ''; switch (1) { case 1: r += 'a'; case 2: r += 'b'; case 3: r += 'c'; break; case 4: r += 'd'; } "
        "r;",
        "abc");
    // No match, no default: nothing runs.
    CHECK_JS("var r = 'x'; switch (9) { case 1: r = 'a'; break; case 2: r = 'b'; } r;", "x");
    // default at the end, in the middle (falls through to later clauses), and first.
    CHECK_JS("var r = ''; switch (9) { case 1: r += 'a'; break; default: r += 'd'; } r;", "d");
    CHECK_JS("var r = ''; switch (9) { case 1: r += 'a'; default: r += 'd'; case 2: r += 'b'; } r;", "db");
    CHECK_JS("var r = ''; switch (2) { case 1: r += 'a'; default: r += 'd'; case 2: r += 'b'; } r;", "b");
    CHECK_JS("var r = ''; switch (1) { default: r += 'd'; break; case 1: r += 'a'; } r;", "a");
    CHECK_JS("var r = ''; switch (7) { default: r += 'd'; case 1: r += 'a'; } r;", "da");
    // Strict equality: '1' does not match 1.
    CHECK_JS("var r = ''; switch ('1') { case 1: r = 'num'; break; case '1': r = 'str'; break; } r;", "str");
    CHECK_JS("var r = 'none'; switch (1) { case '1': r = 'str'; break; case true: r = 'bool'; break; } r;", "none");
    // Stacked labels.
    CHECK_JS("function k(x) { switch (x) { case 1: case 2: case 3: return 'low'; case 4: return 'four'; default: "
             "return 'other'; } } k(1) + k(3) + k(4) + k(8);",
             "lowlowfourother");
    // Case expressions are evaluated lazily, in order, stopping at the first match;
    // the discriminant is evaluated exactly once.
    CHECK_JS("var log = ''; function t(v) { log += v; return v; } switch (t(2)) { case t(1): break; case t(2): break; "
             "case t(3): break; } log;",
             "212");
    // Empty switch still evaluates the discriminant.
    CHECK_JS("var n = 0; switch (n = 5) { } n;", "5");
    // One scope for all clauses: a let declared in an earlier clause is visible when falling through.
    CHECK_JS("var r = 0; switch (1) { case 1: let a = 4; case 2: r = a + 1; } r;", "5");
    // Function declarations in a clause are hoisted to the switch block.
    CHECK_JS("var r = 0; switch (2) { case 1: function g() { return 7; } case 2: r = g(); } r;", "7");
    // break inside a nested loop belongs to the loop, not the switch.
    CHECK_JS("var r = ''; switch (1) { case 1: for (var i = 0; i < 5; i++) { if (i == 2) break; r += i; } r += 'x'; "
             "break; case 2: r += 'no'; } r;",
             "01x");
    // switch inside a loop: break leaves the switch only; continue reaches the loop.
    CHECK_JS("var r = ''; for (var i = 0; i < 5; i++) { switch (i) { case 1: continue; case 3: break; default: r += "
             "i; } r += '.'; } r;",
             "0.2..4.");
    CHECK_JS("var r = ''; var i = 0; while (i < 4) { i++; switch (i) { case 2: continue; } r += i; } r;", "134");
    CHECK_JS("var r = ''; var i = 0; do { i++; switch (i) { case 2: continue; } r += i; } while (i < 4); r;", "134");
    // continue through two nested switches reaches the loop.
    CHECK_JS("var r = ''; for (var i = 0; i < 4; i++) { switch (i % 2) { case 0: switch (i) { case 2: continue; "
             "default: r += 'e'; } r += 'E'; break; case 1: r += 'o'; } r += i; } r;",
             "eE0o1o3");
    // An inner switch that continues does not disturb an outer switch that also continues elsewhere.
    CHECK_JS("var r = ''; for (var i = 0; i < 4; i++) { switch (i) { case 0: continue; case 1: switch (i) { case 1: "
             "r += 'in'; } r += 'out'; break; case 2: switch (1) { case 1: continue; } } r += i; } r;",
             "inout13");
    // A loop nested in a switch owns its own continue.
    CHECK_JS("var r = ''; switch (1) { case 1: for (var i = 0; i < 4; i++) { if (i == 1) continue; r += i; } } r;",
             "023");
    // A function defined inside a switch has its own continue context.
    CHECK_JS("var r = ''; switch (1) { case 1: var f = function () { for (var i = 0; i < 3; i++) { if (i == 1) "
             "continue; r += i; } }; f(); } r;",
             "02");
    // return from a switch in a function, and switch inside try/finally.
    CHECK_JS("function f(x) { try { switch (x) { case 1: return 'one'; } return 'other'; } finally { x = 0; } } f(1) + "
             "f(2);",
             "oneother");
    // Regex literal directly after `case`.
    CHECK_JS("var r = ''; switch ('ab') { case /x/.test('x') ? 'ab' : 'no': r = 'hit'; } r;", "hit");
    // Syntax errors.
    EvalConfig cfg;
    CHECK_JS_ERR("switch (1) { var x = 1; }", ErrorCode::InvalidArgument, cfg);
    CHECK_JS_ERR("switch (1) { default: 1; default: 2; }", ErrorCode::InvalidArgument, cfg);
    CHECK_JS_ERR("switch (1) { case 1 2; }", ErrorCode::InvalidArgument, cfg);
    CHECK_JS_ERR("case 1: 2;", ErrorCode::InvalidArgument, cfg);
}

void TestForOf()
{
    CHECK_JS("var s = 0; for (var v of [1, 2, 3, 4]) { s += v; } s;", "10");
    CHECK_JS("var s = ''; for (let v of ['a', 'b', 'c']) s += v; s;", "abc");
    CHECK_JS("var s = ''; for (const v of ['a', 'b']) { s += v; } s;", "ab");
    // Bare identifier target.
    CHECK_JS("var v; var s = ''; for (v of [7, 8]) { s += v; } s + v;", "788");
    // Strings iterate per character; an empty array runs zero times.
    CHECK_JS("var s = ''; for (var ch of 'xyz') { s = ch + s; } s;", "zyx");
    CHECK_JS("var n = 0; for (var v of []) { n++; } n;", "0");
    // break / continue.
    CHECK_JS("var s = ''; for (var v of [1, 2, 3, 4, 5]) { if (v == 2) continue; if (v == 5) break; s += v; } s;",
             "134");
    // Growth during iteration is observed (array-iterator semantics).
    CHECK_JS("var a = [1, 2]; var n = 0; for (var v of a) { if (n < 3) a.push(9); n++; } n;", "5");
    // Fresh binding per iteration for let: closures capture distinct values.
    CHECK_JS(
        "var fs = []; for (let v of [1, 2, 3]) { fs.push(function () { return v; }); } fs[0]() + fs[1]() + fs[2]();",
        "6");
    // Nested for-of and the iterable evaluated exactly once.
    CHECK_JS("var s = ''; for (var row of [[1, 2], [3]]) { for (var c of row) { s += c; } s += '|'; } s;", "12|3|");
    CHECK_JS("var calls = 0; function mk() { calls++; return [1, 2, 3]; } for (var v of mk()) { } calls;", "1");
    // The loop variable does not leak a hidden name and `of` stays an ordinary identifier.
    CHECK_JS("var of = 3; var s = 0; for (var v of [of, of]) { s += v; } s;", "6");
    // return out of a for-of.
    CHECK_JS("function find(a, x) { for (var v of a) { if (v == x) return 'y'; } return 'n'; } find([1, 2], 2) + "
             "find([1], 5);",
             "yn");
    // Not iterable => TypeError (catchable), for plain objects, numbers, null and undefined.
    CHECK_JS("var r = ''; try { for (var v of {a: 1}) { r += 'ran'; } } catch (e) { r += e.name; } r;", "TypeError");
    CHECK_JS("var r = ''; try { for (var v of 5) { r += 'ran'; } } catch (e) { r += e.name; } r;", "TypeError");
    CHECK_JS("var r = ''; try { for (var v of null) { r += 'ran'; } } catch (e) { r += e.name; } r;", "TypeError");
    CHECK_JS("var r = ''; try { for (var v of undefined) { r += 'ran'; } } catch (e) { r += e.name; } r;", "TypeError");
    // The classic three-clause for is unaffected.
    CHECK_JS("var s = 0; for (var i = 0; i < 4; i++) { s += i; } s;", "6");
    CHECK_JS("var s = 0; var i; for (i = 0; i < 4; i++) { s += i; } s;", "6");
}

void TestForIn()
{
    CHECK_JS("var o = {a: 1, b: 2, c: 3}; var s = ''; for (var k in o) { s += k + o[k]; } s;", "a1b2c3");
    CHECK_JS("var s = ''; for (let k in {x: 1, y: 2}) s += k; s;", "xy");
    CHECK_JS("var k; var s = ''; for (k in {p: 1, q: 2}) { s += k; } s + k;", "pqq");
    // Arrays enumerate their indices as strings.
    CHECK_JS("var s = ''; for (var i in ['a', 'b', 'c']) { s += i + typeof i + '|'; } s;", "0string|1string|2string|");
    // null / undefined / number / empty object: zero iterations, no throw.
    CHECK_JS("var n = 0; for (var k in null) { n++; } n;", "0");
    CHECK_JS("var n = 0; for (var k in undefined) { n++; } n;", "0");
    CHECK_JS("var n = 0; for (var k in 42) { n++; } n;", "0");
    CHECK_JS("var n = 0; for (var k in {}) { n++; } n;", "0");
    // break / continue and a property added mid-loop is not visited (key snapshot).
    CHECK_JS("var s = ''; for (var k in {a: 1, b: 2, c: 3, d: 4}) { if (k == 'b') continue; if (k == 'd') break; s += "
             "k; } s;",
             "ac");
    CHECK_JS("var o = {a: 1, b: 2}; var n = 0; for (var k in o) { o['z' + n] = 1; n++; } n;", "2");
    // Per-iteration let binding.
    CHECK_JS("var fs = []; for (let k in {a: 1, b: 2}) { fs.push(function () { return k; }); } fs[0]() + fs[1]();",
             "ab");
}

void TestKeywordPropertyNames()
{
    // The new reserved words stay usable as property names and object keys.
    CHECK_JS("var o = {default: 1, case: 2, switch: 3, do: 4}; o.default + o.case + o.switch + o.do;", "10");
    CHECK_JS("var o = {}; o.default = 'd'; o['case'] = 'c'; o.default + o.case;", "dc");
}

void TestNoSilentTruncation()
{
    // Array.join: 100 pieces of 20 bytes + 99 separators, exact.
    CHECK_JS("var a = []; for (var i = 0; i < 100; i++) { a.push('abcdefghij0123456789'); } var s = a.join('-');"
             "s.length + '|' + s.substring(2079) + '|' + s.substring(0, 22);",
             "2099|abcdefghij0123456789|abcdefghij0123456789-a");
    CHECK_JS("[1, null, 'x', undefined, true].join('+');", "1++x++true");
    CHECK_JS("[].join('-') + '|' + [7].join('-') + '|' + [1, 2, 3].join();", "|7|1,2,3");
    // An element's toString runs exactly once.
    CHECK_JS("var n = 0; var o = { toString: function () { n++; return 'T'; } }; [o, o].join('') + n;", "TT2");
    // Nested arrays join recursively with ","; a cyclic reference contributes the empty string.
    CHECK_JS("[1, [2, [3, 4]], 5].join('-');", "1-2,3,4-5");
    CHECK_JS("var a = [1]; a.push(a); a.push(2); a.join('+');", "1++2");
    CHECK_JS("let a = []; a[0] = a; '' + a;", "");
    CHECK_JS("var a = [1]; var b = [a, 2]; a.push(b); a.join('|');", "1|,2");
    CHECK_JS("var a = []; var t = a; for (var i = 0; i < 40; i++) { var n = []; t.push(n); t = n; }"
             "var r = ''; try { a.join(','); } catch (e) { r = e.name; } r;",
             "RangeError");
    // JSON.stringify past the old 1 KiB cap stays valid JSON and round-trips.
    CHECK_JS("var a = []; for (var i = 0; i < 300; i++) { a.push({ id: i, name: 'item' + i }); }"
             "var j = JSON.stringify(a); var back = JSON.parse(j);"
             "(j.length > 6000) + '|' + j.substring(j.length - 28) + '|' + back.length + '|' + back[299].name;",
             "true|{\"id\":299,\"name\":\"item299\"}]|300|item299");
    CHECK_JS("var s = 'x'.repeat(3000); var j = JSON.stringify({ k: s }); j.length + '|' + JSON.parse(j).k.length;",
             "3008|3000");
    // Control characters are escaped; the result parses back to the same string.
    CHECK_JS("JSON.stringify('a\\tb\\rc\\nd\"e\\\\f');", "\"a\\tb\\rc\\nd\\\"e\\\\f\"");
    CHECK_JS("var s = 'a' + String.fromCharCode(1) + 'b' + String.fromCharCode(31); var j = JSON.stringify(s);"
             "j + '|' + (JSON.parse(j) === s);",
             "\"a\\u0001b\\u001f\"|true");
    // NaN / Infinity have no JSON literal.
    CHECK_JS("JSON.stringify([0 / 0, 1 / 0, 1.5, 2]);", "[null,null,1.5,2]");
    // Small values are unchanged.
    CHECK_JS("JSON.stringify({ a: [1, 'two', true, null], b: { c: 'd' } });",
             "{\"a\":[1,\"two\",true,null],\"b\":{\"c\":\"d\"}}");

    // console.log prints a long string in full.
    static char con[2048];
    con[0] = '\0';
    JsValue v = JsValue::Undefined();
    EvalConfig cfg;
    const char* src = "console.log('y'.repeat(700) + 'END'); console.log(1, 'a', true);";
    Result<void> r = JsEval(src, static_cast<u32>(core::StrLen(src)), &v, con, sizeof(con), cfg);
    const u32 n = static_cast<u32>(core::StrLen(con));
    if (!r.has_value() || n != 704 + 9 || con[699] != 'y' || con[700] != 'E' || con[703] != '\n' ||
        !core::StrEqual(con + 704, "1 a true\n"))
    {
        std::fprintf(stderr, "%s:%d: FAIL: console.log long string (len=%u)\n", __FILE__, __LINE__, n);
        ++g_failures;
    }
}

} // namespace

int main()
{
    TestDoWhile();
    TestSwitch();
    TestForOf();
    TestForIn();
    TestKeywordPropertyNames();
    TestNoSilentTruncation();

    // Full boot selftest battery: regression guard for the parser/lexer edits.
    duetos::web::js::JsSelfTest();

    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_js_stmt_lowering] FAIL (%d failures)\n", g_failures);
        return 1;
    }
    std::printf("[test_web_js_stmt_lowering] PASS\n");
    return 0;
}
