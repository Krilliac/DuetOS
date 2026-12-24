/*
 * Hosted unit test for the kernel/web/js ES2015+ language and library
 * surface:
 *   1. JSON         (parse throws SyntaxError / RangeError, reviver,
 *                    stringify replacer / indent / toJSON / omission)
 *   2. Iteration    (Symbol.iterator protocol, iterator close on break,
 *                    for-in over the prototype chain, Array.from / of,
 *                    keys / values / entries)
 *   3. Labels       (labelled break / continue, labelled blocks)
 *   4. Destructuring (declarations, params, defaults, rest, assignment,
 *                    catch bindings, for-of heads)
 *   5. Spread       (calls, new, arrays, objects)
 *   6. Classes      (ctor, methods, static, accessors, fields, extends /
 *                    super, instanceof, getPrototypeOf)
 *   7. Tagged templates and String.raw
 *   8. Unicode      (identifiers, escapes, UTF-16 code-unit semantics,
 *                    case mapping)
 *   9. ASI
 *  10. RegExp named groups
 *  11. Object reflection API, accessors, call / apply / bind, operators
 *  12. Boot JsSelfTest() battery.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/soft_float.h"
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

void ExpectJsErr(const char* src, ErrorCode want, int line)
{
    JsValue v = JsValue::Undefined();
    char conBuf[128] = {};
    EvalConfig cfg;
    cfg.stepBudget = 3000; // trip Timeout well before the 1 MiB arena fills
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
#define CHECK_JS_ERR(src, want) ExpectJsErr(src, want, __LINE__)

// Evaluates `body` inside try and yields the caught error's name.
#define THROWS(body) "let r_ = 'none'; try { " body " } catch (e) { r_ = e.name; } r_;"

void TestJson()
{
    CHECK_JS(THROWS("JSON.parse('{bad');"), "SyntaxError");
    CHECK_JS(THROWS("JSON.parse('[1,]');"), "SyntaxError");
    CHECK_JS(THROWS("JSON.parse('');"), "SyntaxError");
    CHECK_JS("let r = ''; try { JSON.parse('{bad'); } catch (e) { r = (e instanceof SyntaxError) + ',' + "
             "(e instanceof Error); } r;",
             "true,true");
    CHECK_JS(THROWS("JSON.parse('['.repeat(100) + ']'.repeat(100));"), "RangeError");
    CHECK_JS("JSON.parse(' [1, 2] ').length;", "2");
    CHECK_JS("JSON.parse('[1,2]', (k, v) => typeof v === 'number' ? v * 2 : v).join();", "2,4");
    CHECK_JS("JSON.stringify(JSON.parse('{\"a\":1,\"b\":2}', (k, v) => k === 'a' ? undefined : v));", "{\"b\":2}");
    CHECK_JS("let ks = []; JSON.parse('{\"a\":{\"b\":1}}', function (k, v) { ks.push(k); return v; }); ks.join('|');",
             "b|a|");
    CHECK_JS("JSON.parse('\"\\\\ud83d\\\\ude00\"').length;", "2");

    CHECK_JS("JSON.stringify({ a: 1, b: [1, 2] }, null, 2);", "{\n  \"a\": 1,\n  \"b\": [\n    1,\n    2\n  ]\n}");
    CHECK_JS("JSON.stringify([1], null, '--');", "[\n--1\n]");
    CHECK_JS("JSON.stringify({}, null, 2) + JSON.stringify([], null, 2);", "{}[]");
    CHECK_JS("JSON.stringify({ a: 1, b: 2, c: 3 }, ['c', 'a']);", "{\"c\":3,\"a\":1}");
    CHECK_JS("JSON.stringify({ a: 1, b: 'x' }, (k, v) => typeof v === 'number' ? v + 1 : v);", "{\"a\":2,\"b\":\"x\"}");
    CHECK_JS("JSON.stringify({ x: { toJSON(k) { return 'k=' + k; } } });", "{\"x\":\"k=x\"}");
    CHECK_JS("JSON.stringify({ a: undefined, b: function () {}, c: 1, d: Symbol('s') });", "{\"c\":1}");
    CHECK_JS("JSON.stringify([undefined, function () {}]);", "[null,null]");
    CHECK_JS("typeof JSON.stringify(undefined);", "undefined");
    CHECK_JS("JSON.stringify({ get a() { return 7; } });", "{\"a\":7}");
    CHECK_JS("let o = {}; Object.defineProperty(o, 'h', { value: 1 }); o.v = 2; JSON.stringify(o);", "{\"v\":2}");
    CHECK_JS("JSON.stringify(new Date(0));", "\"1970-01-01T00:00:00.000Z\"");
    CHECK_JS("JSON.stringify('\\ud800');", "\"\\ud800\"");
    // Side effects are seen exactly once (single-pass serializer).
    CHECK_JS("let n = 0; let big = 'y'.repeat(2000); JSON.stringify({ get a() { n++; return big; } }); n;", "1");
}

void TestIteration()
{
    CHECK_JS("let it = { [Symbol.iterator]() { let i = 0; return { next() { return i < 3 ? { value: i++, done: false } "
             ": { value: undefined, done: true }; } }; } }; let r = []; for (const x of it) r.push(x); r.join();",
             "0,1,2");
    CHECK_JS("let closed = false; let it = { [Symbol.iterator]() { return { next() { return { value: 1, done: false }; "
             "}, return() { closed = true; return {}; } }; } }; for (const x of it) break; closed;",
             "true");
    CHECK_JS("let closed = 0; let it = { [Symbol.iterator]() { return { next() { return { value: 1, done: false }; }, "
             "return() { closed++; return {}; } }; } }; try { for (const x of it) throw 1; } catch (e) {} closed;",
             "1");
    CHECK_JS("let [a, b] = { [Symbol.iterator]() { let i = 10; return { next: () => ({ value: i++, done: false }) }; } "
             "}; a + b;",
             "21");
    CHECK_JS("typeof Symbol.iterator + ',' + typeof [][Symbol.iterator];", "symbol,function");
    CHECK_JS("[...['a', 'b'].entries()].map(e => e.join(':')).join();", "0:a,1:b");
    CHECK_JS("[...['a', 'b'].keys()].join();", "0,1");
    CHECK_JS("let r = []; for (const v of ['x', 'y'].values()) r.push(v); r.join();", "x,y");
    CHECK_JS("Array.from('abc').join('-');", "a-b-c");
    CHECK_JS("Array.from({ length: 2, 0: 'x', 1: 'y' }).join();", "x,y");
    CHECK_JS("Array.from([1, 2], x => x * 2).join();", "2,4");
    CHECK_JS("Array.of(7, 8).length;", "2");
    CHECK_JS(THROWS("for (const x of 5) {}"), "TypeError");
    CHECK_JS(THROWS("let [a] = {};"), "TypeError");

    CHECK_JS("let o = { a: 1, b: 2 }; let r = ''; for (let k in o) r += k; r;", "ab");
    CHECK_JS("function P() { this.a = 1; } P.prototype.b = 2; let r = ''; for (let k in new P()) r += k; r;", "ab");
    CHECK_JS("let o = {}; Object.defineProperty(o, 'h', { value: 1 }); o.v = 2; let r = ''; for (let k in o) r += k; "
             "r;",
             "v");
    CHECK_JS("let r = ''; for (var k in 'hi') r += k; r + k;", "011");
    CHECK_JS("let r = 0; for (let k in null) r++; for (let k in undefined) r++; r;", "0");
    CHECK_JS("class A { m() {} } let r = ''; for (let k in new A()) r += k; r === '';", "true");
}

void TestLabels()
{
    CHECK_JS("let r = 0; outer: for (let i = 0; i < 3; i++) { for (let j = 0; j < 3; j++) { if (j == 1) continue "
             "outer; if (i == 2) break outer; r++; } } r;",
             "2");
    CHECK_JS("let x = 0; blk: { x = 1; break blk; x = 2; } x;", "1");
    CHECK_JS("let n = 0; a: while (true) { b: do { n++; if (n > 3) break a; continue a; } while (false); } n;", "4");
    CHECK_JS("let s = ''; o: for (const x of [1, 2, 3]) { for (const y of [1, 2]) { if (y == 2) continue o; s += x; } "
             "} s;",
             "123");
    CHECK_JS("let s = ''; L: { try { break L; } finally { s += 'f'; } s += 'x'; } s;", "f");
    CHECK_JS("let r = 0; sw: switch (1) { case 1: for (;;) { r = 5; break sw; } } r;", "5");
}

void TestDestructuring()
{
    CHECK_JS("let [a, , b = 5, ...rest] = [1, 2, undefined, 4, 5]; a + ',' + b + ',' + rest.join('|');", "1,5,4|5");
    CHECK_JS("let { x, y: { z = 3 } = {}, ...o } = { x: 1, p: 2, q: 3 }; x + ',' + z + ',' + Object.keys(o).join();",
             "1,3,p,q");
    CHECK_JS("function f({ a, b = 2 }, [c] = [9], ...r) { return a + b + c + r.length; } f({ a: 1 });", "12");
    CHECK_JS("function f(a, b = a * 2) { return b; } f(3);", "6");
    CHECK_JS("(({ a }) => a)({ a: 4 });", "4");
    CHECK_JS("(([a, b]) => a * b)([3, 4]);", "12");
    CHECK_JS("let a, b; [a, b] = [1, 2]; [a, b] = [b, a]; a + ',' + b;", "2,1");
    CHECK_JS("let o = {}; ({ p: o.q, r: o['s'] } = { p: 1, r: 2 }); o.q + o.s;", "3");
    CHECK_JS("let k = 'z'; let { [k]: v } = { z: 9 }; v;", "9");
    CHECK_JS(THROWS("let { a } = null;"), "TypeError");
    CHECK_JS(THROWS("let [a] = undefined;"), "TypeError");
    CHECK_JS("let r; try { throw { m: 'x' }; } catch ({ m }) { r = m; } r;", "x");
    CHECK_JS("let s = 0; for (const [k, v] of [[1, 2], [3, 4]]) s += k * v; s;", "14");
    CHECK_JS("let s = ''; for (const { n } of [{ n: 'a' }, { n: 'b' }]) s += n; s;", "ab");
    CHECK_JS("let [x = 1, y = x + 1] = []; x + y;", "3");
    CHECK_JS("let { length } = 'abc'; length;", "3");
    CHECK_JS("let [c1, c2] = 'hi'; c1 + c2;", "hi");
    CHECK_JS("var { a: aa = 10, b: bb = 20 } = { a: 1 }; aa + bb;", "21");
    CHECK_JS("let n = 0; let { a = n++ } = { a: 5 }; n;", "0");
    CHECK_JS("function f(...[a, b]) { return a - b; } f(9, 4);", "5");
    CHECK_JS("let x = 1, [y] = [2], { z } = { z: 3 }; x + y + z;", "6");
    CHECK_JS("let { a, ...rest } = { a: 1, b: 2, c: 3 }; JSON.stringify(rest);", "{\"b\":2,\"c\":3}");
    CHECK_JS("let r = [1, 2, 3]; let [first, ...others] = r; others.length + first;", "3");
    CHECK_JS("function f(a, b = 1, c) {} function g(a, ...b) {} f.length + ',' + g.length;", "1,1");
}

void TestSpread()
{
    CHECK_JS("Math.max(...[1, 5, 3]);", "5");
    CHECK_JS("[0, ...[1, 2], ...'ab'].join();", "0,1,2,a,b");
    CHECK_JS("let o = { ...{ a: 1, b: 2 }, b: 3 }; o.a + o.b;", "4");
    CHECK_JS("let o = { ...null, ...undefined, ...'hi' }; o[0] + o[1];", "hi");
    CHECK_JS("function f(...a) { return a.length; } f(...[1, 2], 3, ...[]);", "3");
    CHECK_JS("function P(a, b) { this.s = a + b; } new P(...[1, 2]).s;", "3");
    CHECK_JS("[...[...[1, 2]]].length;", "2");
    CHECK_JS("let a = [1, , 3]; a.length + ',' + a[1];", "3,undefined");
    CHECK_JS("let o = { m(...xs) { return this.k + xs.length; }, k: 10 }; o.m(...[1, 2]);", "12");
    CHECK_JS(THROWS("Math.max(...5);"), "TypeError");
}

void TestClasses()
{
    CHECK_JS("class A { constructor(x) { this.x = x; } get dbl() { return this.x * 2; } static make() { return new "
             "A(5); } m() { return this.x; } } A.make().dbl;",
             "10");
    CHECK_JS("class A { constructor(x) { this.x = x; } hi() { return 'A' + this.x; } } class B extends A { "
             "constructor() { super(7); } hi() { return 'B' + super.hi(); } } new B().hi();",
             "BA7");
    CHECK_JS("class A { constructor(a, b) { this.s = a + b; } } class B extends A {} new B(1, 2).s;", "3");
    CHECK_JS("class A {} class B extends A {} let b = new B(); (b instanceof B) + ',' + (b instanceof A) + ',' + (b "
             "instanceof Object);",
             "true,true,true");
    CHECK_JS("class A { static f() { return 1; } } class B extends A {} B.f();", "1");
    CHECK_JS("class C { set v(x) { this._v = x * 2; } get v() { return this._v; } } let c = new C(); c.v = 4; c.v;",
             "8");
    CHECK_JS("class C { a = 1; static s = 2; b = this.a + 1; } new C().b + C.s;", "4");
    CHECK_JS("class A { x = 'a'; } class B extends A { y = this.x + 'b'; } new B().y;", "ab");
    CHECK_JS(THROWS("class A {} A();"), "TypeError");
    CHECK_JS("class C { m() {} } Object.keys(C.prototype).length;", "0");
    CHECK_JS("class A {} class B extends A {} (Object.getPrototypeOf(B) === A) + ',' + (Object.getPrototypeOf(new "
             "B()) === B.prototype);",
             "true,true");
    CHECK_JS("let n = 'go'; class C { [n]() { return 1; } } new C().go();", "1");
    CHECK_JS("class R { [Symbol.iterator]() { let i = 0; return { next: () => ({ value: i, done: i++ >= 2 }) }; } } "
             "[...new R()].join();",
             "0,1");
    CHECK_JS("typeof class {};", "function");
    CHECK_JS("class A { m() { return 'a'; } } class B extends A { m() { return super.m() + 'b'; } } class C extends "
             "B { m() { return super.m() + 'c'; } } new C().m();",
             "abc");
    CHECK_JS("class P { constructor() { this.t = 'p'; } } class Q extends P { constructor() { super(); this.t += 'q'; "
             "} } new Q().t;",
             "pq");
    CHECK_JS("class A { static s() { return this.n; } } A.n = 4; A.s();", "4");
    CHECK_JS("let C = class Named { who() { return typeof Named; } }; new C().who();", "function");
    CHECK_JS("class A { get [Symbol.toPrimitive]() { return 0; } } 'ok';", "ok");
    CHECK_JS("class E extends Error { constructor(m) { super(m); this.name = 'E'; } } let e = new E('boom'); e.name + "
             "':' + e.message + ':' + (e instanceof Error);",
             "E:boom:true");
}

void TestBoundNameAndLength()
{
    CHECK_JS("function f(a, b, c) {} f.bind(null, 1).length;", "2");
    CHECK_JS("function f(a, b, c) {} f.bind(null, 1).bind(null, 2).bind().length;", "1");
    CHECK_JS("function f(a) {} f.bind(null, 1, 2).bind(null, 3).length;", "0");
    CHECK_JS("function f() {} f.bind().bind().name;", "bound bound f");
    // An own property on the way ends the walk there, as reading it would.
    CHECK_JS("function f(a, b) {} let g = f.bind(); Object.defineProperty(g, 'length', { value: 9 }); "
             "g.bind(null, 1).bind(null, 2).length;",
             "7");
    CHECK_JS("function f() {} let g = f.bind(); Object.defineProperty(g, 'name', { value: 'own' }); "
             "g.bind().bind().name;",
             "bound bound own");
    CHECK_JS("function f() {} let g = f.bind(); "
             "Object.defineProperty(g, 'name', { get() { return this === g ? 'g' : 'other'; } }); g.bind().name;",
             "bound g");
    // A name that is not a String counts as the empty one, and no toString
    // of the page runs for it (ECMA-262 20.2.3.2, step 9).
    CHECK_JS("function f() {} Object.defineProperty(f, 'name', { value: true }); '[' + f.bind().name + ']';",
             "[bound ]");
    CHECK_JS("let ran = 0; function f() {} "
             "Object.defineProperty(f, 'name', { value: { toString() { ran = 1; return 'x'; } } }); "
             "'[' + f.bind().bind().name + ']' + ran;",
             "[bound bound ]0");
    CHECK_JS("function f(a, b) {} let g = f.bind(); g.other = 1; g.bind().length;", "2");
}

void TestTemplates()
{
    CHECK_JS("function t(s, ...v) { return s.raw.join('|') + '#' + v.join(','); } t`a${1}b${2}c`;", "a|b|c#1,2");
    CHECK_JS("String.raw`x\\ny${1}`;", "x\\ny1");
    CHECK_JS("(s => s[0])`\\u0041`;", "A");
    CHECK_JS("(s => s.raw[0])`\\u0041`;", "\\u0041");
    CHECK_JS("(s => s.length)``;", "1");
    CHECK_JS("let o = { f(s) { return this === o; } }; o.f`x`;", "true");
    CHECK_JS("String.raw({ raw: ['a', 'b', 'c'] }, 1, 2);", "a1b2c");
}

void TestUnicode()
{
    CHECK_JS("var caf\xC3\xA9 = 3; caf\xC3\xA9 + 1;", "4");
    CHECK_JS("var \\u0061b = 5; ab;", "5");
    CHECK_JS("var \\u{62}c = 6; bc;", "6");
    CHECK_JS("let \xCF\x80 = 3; \xCF\x80 * 2;", "6");
    CHECK_JS("'\\u00e9t\\u00e9'.length;", "3");
    CHECK_JS("'\\uD83D\\uDE00'.length;", "2");
    CHECK_JS("'\\u{1F600}' === '\\uD83D\\uDE00';", "true");
    CHECK_JS("'a\\uD83D\\uDE00b'.charCodeAt(1);", "55357");
    CHECK_JS("'a\\uD83D\\uDE00b'.charCodeAt(2);", "56832");
    CHECK_JS("'a\\uD83D\\uDE00b'.codePointAt(1);", "128512");
    CHECK_JS("[...'a\\uD83D\\uDE00b'].length;", "3");
    CHECK_JS("'a\\uD83D\\uDE00b'.slice(1, 3) === '\\uD83D\\uDE00';", "true");
    CHECK_JS("let s = '\\uD83D\\uDE00'; (s[0] + s[1]) === s;", "true");
    CHECK_JS("'\\uD83D\\uDE00'.slice(0, 1).length + ',' + '\\uD83D\\uDE00'.slice(1).charCodeAt(0);", "1,56832");
    CHECK_JS("'x\\uD83D\\uDE00y'.indexOf('y') + ',' + 'x\\uD83D\\uDE00y'.lastIndexOf('x');", "3,0");
    CHECK_JS("'h\\u00e9llo'.indexOf('l') + ',' + 'h\\u00e9llo'.substring(2, 4) + ',' + 'h\\u00e9llo'.at(-1);",
             "2,ll,o");
    CHECK_JS("'\\u00e9'.toUpperCase() === '\\u00c9';", "true");
    CHECK_JS("'\\u0391\\u0392'.toLowerCase() === '\\u03b1\\u03b2';", "true");
    CHECK_JS("'stra\\u00dfe'.toUpperCase();", "STRASSE");
    CHECK_JS("'\\u0416'.toLowerCase() === '\\u0436';", "true");
    CHECK_JS("String.fromCharCode(0xD83D, 0xDE00) === '\\uD83D\\uDE00';", "true");
    CHECK_JS("String.fromCodePoint(128512).length + ',' + String.fromCodePoint(65, 66);", "2,AB");
    CHECK_JS(THROWS("String.fromCodePoint(0x110000);"), "RangeError");
    CHECK_JS("'\\u00e9\\u00e9'.split('').length;", "2");
    CHECK_JS("'ab'.padStart(5, '\\u00e9').length + ',' + 'ab'.padEnd(4, 'xyz');", "5,abxy");
    CHECK_JS("'\\u00e9abc'.startsWith('ab', 1) + ',' + '\\u00e9abc'.endsWith('\\u00e9a', 2);", "true,true");
    CHECK_JS("'abc'.substr(-2, 1) + 'abcdef'.substr(2);", "bcdef");
    CHECK_JS("let r = ''; for (const c of '\\u00e9x') r += c.length; r;", "11");
    CHECK_JS("'caf\\u00e9!'.match(/!/).index;", "4");
    CHECK_JS("'\\u00e9-x'.search(/x/);", "2");
    CHECK_JS("Object.keys('\\u00e9b').join();", "0,1");
}

void TestAsi()
{
    CHECK_JS("let a = 1\nlet b = 2\na + b", "3");
    CHECK_JS("let x = 1\nlet y = x\n++x\nx", "2");
    CHECK_JS("function f() { return\n 5 } typeof f()", "undefined");
    CHECK_JS("let s = 'a'\n;[1, 2].forEach(v => s += v)\ns", "a12");
    CHECK_JS("let i = 0\ni\n++\ni\ni", "1");
    CHECK_JS("let n = 0; do n++\nwhile (n < 3) n", "3");
    CHECK_JS("var o = { a: 1 }\nvar k = o\n.a\nk", "1");
    CHECK_JS("let t = 0, lab = 0\nlab: for (;;) { t++; if (t > 2) break\nlab }\nt", "3");
}

void TestNamedGroups()
{
    CHECK_JS("'2024-05'.match(/(?<y>\\d+)-(?<m>\\d+)/).groups.m;", "05");
    CHECK_JS("'2024-05'.replace(/(?<y>\\d+)-(?<m>\\d+)/, '$<m>/$<y>');", "05/2024");
    CHECK_JS("/(?<a>x)\\k<a>/.test('xx') + ',' + /(?<a>x)\\k<a>/.test('xy');", "true,false");
    CHECK_JS("/(?<n>\\d)/.exec('a1').groups.n;", "1");
    CHECK_JS("typeof /(\\d)/.exec('a1').groups;", "undefined");
    CHECK_JS("'ab'.replace(/(?<f>a)/, (m, p1, off, s, g) => g.f + off);", "a0b");
    CHECK_JS("let g = /(?<q>z)?y/.exec('y').groups; ('q' in g) + ',' + typeof g.q;", "true,undefined");
    CHECK_JS(THROWS("new RegExp('(?<a>x)(?<a>y)');"), "SyntaxError");
}

void TestObjectApi()
{
    CHECK_JS("Object.getPrototypeOf({}) === Object.prototype;", "true");
    CHECK_JS("let o = Object.create(null); typeof o.toString + ',' + Object.getPrototypeOf(o);", "undefined,null");
    CHECK_JS("let p = { g() { return 1; } }; let o = Object.create(p); o.g() + ',' + p.isPrototypeOf(o);", "1,true");
    CHECK_JS("let o = Object.create({}, { x: { value: 3, enumerable: true } }); o.x + Object.keys(o).join();", "3x");
    CHECK_JS("let o = {}; Object.setPrototypeOf(o, { z: 3 }); o.z;", "3");
    CHECK_JS(THROWS("let a = {}; let b = Object.create(a); Object.setPrototypeOf(a, b);"), "TypeError");
    CHECK_JS("let o = {}; Object.defineProperty(o, 'x', { get() { return 42; } }); o.x;", "42");
    CHECK_JS("let o = {}; Object.defineProperty(o, 'x', { value: 1 }); o.x = 2; o.x + ',' + Object.keys(o).length;",
             "1,0");
    CHECK_JS("let d = Object.getOwnPropertyDescriptor({ a: 1 }, 'a'); d.value + ',' + d.writable + ',' + d.enumerable "
             "+ ',' + d.configurable;",
             "1,true,true,true");
    CHECK_JS("let d = Object.getOwnPropertyDescriptor({ get a() { return 1; } }, 'a'); typeof d.get + typeof d.set;",
             "functionundefined");
    CHECK_JS("let o = Object.freeze({ a: 1 }); o.a = 2; o.b = 3; o.a + ',' + o.b + ',' + Object.isFrozen(o);",
             "1,undefined,true");
    CHECK_JS(THROWS("Object.freeze([1]).push(2);"), "TypeError");
    CHECK_JS("let a = Object.freeze([1]); a[0] = 9; a[0];", "1");
    CHECK_JS("let o = Object.seal({ a: 1 }); o.a = 2; delete o.a; o.b = 1; o.a + ',' + Object.isSealed(o) + ',' + "
             "o.b;",
             "2,true,undefined");
    CHECK_JS("let o = Object.preventExtensions({ a: 1 }); o.b = 1; Object.isExtensible(o) + ',' + o.b;",
             "false,undefined");
    CHECK_JS(THROWS("let o = Object.freeze({ a: 1 }); Object.defineProperty(o, 'a', { value: 2 });"), "TypeError");
    CHECK_JS("let o = {}; Object.defineProperty(o, 'h', { value: 1 }); o.v = 2; Object.getOwnPropertyNames(o).join();",
             "h,v");
    CHECK_JS("Object.defineProperties({}, { a: { value: 1, enumerable: true }, b: { value: 2 } }).a;", "1");
    CHECK_JS("let o = { a: 1 }; o.propertyIsEnumerable('a') + ',' + o.propertyIsEnumerable('toString');", "true,false");
    CHECK_JS("Object.keys(Object.prototype).length;", "0");

    CHECK_JS("('a' in { a: 1 }) + ',' + ('toString' in {}) + ',' + (0 in [1]) + ',' + (1 in [1]);",
             "true,true,true,false");
    CHECK_JS(THROWS("'a' in 'abc';"), "TypeError");
    CHECK_JS("let o = { a: 1, b: 2 }; delete o.a; Object.keys(o).join() + ',' + o.a;", "b,undefined");
    CHECK_JS("let o = Object.freeze({ a: 1 }); delete o.a;", "false");
    CHECK_JS("typeof void 0 + ',' + (1, 2);", "undefined,2");
    CHECK_JS("let o = { __proto__: { q: 1 } }; o.q + ',' + Object.keys(o).length;", "1,0");
    CHECK_JS("let o = { _a: 1, get a() { return this._a + 1; }, set a(v) { this._a = v; } }; o.a = 5; o.a;", "6");
    CHECK_JS("let o = { a: 1 }; o.__proto__ === Object.prototype;", "true");
    CHECK_JS("let p = { get v() { return this.k; } }; let o = Object.create(p); o.k = 7; o.v;", "7");
    CHECK_JS("let log = ''; let p = { set v(x) { log += x; } }; let o = Object.create(p); o.v = 3; log + ',' + "
             "o.hasOwnProperty('v');",
             "3,false");

    CHECK_JS("function f(a, b) { return this.x + a + b; } f.call({ x: 1 }, 2, 3);", "6");
    CHECK_JS("function f(a, b) { return this.x + a + b; } f.apply({ x: 1 }, [2, 3]);", "6");
    CHECK_JS("function f(a, b) { return this.x + a + b; } let g = f.bind({ x: 1 }, 2); g(3) + ',' + g.name + ',' + "
             "g.length;",
             "6,bound f,1");
    CHECK_JS("function F() {} (F.prototype.constructor === F) + ',' + (new F() instanceof F);", "true,true");
    CHECK_JS("function F() { this.a = 1; } F.prototype.get = function () { return this.a; }; new F().get();", "1");
    CHECK_JS("function f(a, b, c) {} f.length + ',' + f.name;", "3,f");
    CHECK_JS("[1, 2, 3].map(function (x) { return x * this.k; }.bind({ k: 2 })).join();", "2,4,6");
    CHECK_JS("Math.max.apply(null, [1, 9, 3]);", "9");
    CHECK_JS("function F(a) { this.a = a; } let B = F.bind(null, 4); new B().a;", "4");
    CHECK_JS("let e = new TypeError('x'); (e instanceof TypeError) + ',' + (e instanceof RangeError) + ',' + (e "
             "instanceof Error);",
             "true,false,true");
    CHECK_JS("([] instanceof Array) + ',' + ({} instanceof Array) + ',' + (/x/ instanceof RegExp);", "true,false,true");
    CHECK_JS(THROWS("({}) instanceof 5;"), "TypeError");
}

void TestUncatchable()
{
    // Runaway iterators still hit the step budget (Timeout is uncatchable,
    // and is not swallowed by the for-of IteratorClose path).
    CHECK_JS_ERR("let it = { [Symbol.iterator]() { return { next() { return { value: 1, done: false }; }, return() "
                 "{ return {}; } }; } }; try { for (const x of it) {} } catch (e) {}",
                 ErrorCode::Timeout);
    // A throw from return() during a throw-close is suppressed.
    CHECK_JS("let it = { [Symbol.iterator]() { return { next() { return { value: 1, done: false }; }, return() { "
             "throw 'inner'; } }; } }; let r; try { for (const x of it) throw 'outer'; } catch (e) { r = e; } r;",
             "outer");
}

// The length and name of a bound function never recurse per bind() level: a
// page can build a chain far longer than any native stack (kernel tasks have
// 128 KiB). The chain needs more room than the shared static arena.
void ExpectBigJs(const char* src, const char* want, int line)
{
    static constexpr u64 kBigArena = 128ULL * 1024 * 1024;
    u8* scratch = static_cast<u8*>(std::aligned_alloc(16, kBigArena));
    if (!scratch)
        std::abort();
    EvalConfig cfg;
    cfg.stepBudget = 1'000'000'000ULL;
    JsValue v = JsValue::Undefined();
    char conBuf[64] = {};
    Result<void> r =
        JsEval(src, static_cast<u32>(core::StrLen(src)), &v, conBuf, sizeof(conBuf), cfg, scratch, kBigArena);
    char got[128] = {};
    if (!r.has_value())
        std::snprintf(got, sizeof(got), "error %u", static_cast<unsigned>(r.error()));
    else
        got[ValueToChars(v, got, sizeof(got) - 1)] = '\0';
    CheckStrEq(got, want, src, line);
    std::free(scratch);
}

void TestBoundChain()
{
    CHECK_JS("function f(a, b, c) {} let g = f.bind(null, 1).bind(null, 2); g.length + ',' + g.name;",
             "1,bound bound f");
    CHECK_JS("function f(a) {} f.bind(null, 1, 2, 3).length;", "0");
    // length is fixed at bind time (ECMA-262 20.2.3.2).
    CHECK_JS("function f(a, b) {} let g = f.bind(null); Object.defineProperty(f, 'length', { value: 9 }); g.length;",
             "2");
    ExpectBigJs("var f=function(){}; for(var i=0;i<600;i++) f=f.bind(null); f.name.slice(0,12)+f.name.length;",
                "bound bound 3600", __LINE__);
    ExpectBigJs("var f=function(a,b){}; for(var i=0;i<200000;i++) f=f.bind(null); f.length;", "2", __LINE__);
    ExpectBigJs("var f=function(a,b){}; for(var i=0;i<200000;i++) f=f.bind(null); f.name.length;", "1200000", __LINE__);
}

void TestNativeArgCount()
{
    // Every argument reaches a builtin, however long the list is.
    CHECK_JS("let s=[]; for(let i=0;i<100;i++) s.push(i); let a=[]; a.push(...s); let b=[]; b.push.apply(b,s); "
             "a.length+','+b.length+','+Math.max(...s)+','+String.fromCharCode(...s.map(x=>65)).length;",
             "100,100,99,100");
    CHECK_JS("let s=[]; for(let i=0;i<64;i++) s.push(i); let a=[]; a.push(...s); a.push(...s, 7); "
             "a.length+','+a[63]+','+a[128];",
             "129,63,7");
    CHECK_JS("let s=[]; for(let i=0;i<1500;i++) s.push(i); let a=[]; a.unshift(...s); a.length+','+a[1499];",
             "1500,1499");
    CHECK_JS("let s=[]; for(let i=0;i<100;i++) s.push(i); let g=Math.max.bind(null, 5, ...s); g(3, 200);", "200");
}

void ExpectParseError(const char* src, int line)
{
    ExpectJsErr(src, ErrorCode::InvalidArgument, line);
}

void TestBitwise()
{
    CHECK_JS("(7.9|0)+','+(5&3)+','+(5^3)+','+(~5)+','+(1<<4)+','+(-1>>>28);", "7,1,6,-6,16,15");
    CHECK_JS("2**3**2;", "512");
    CHECK_JS("(2**-1)+','+((-2)**2)+','+(2*3**2);", "0.5,4,18");
    ExpectParseError("-2**2;", __LINE__);
    CHECK_JS("(-1>>>0)+','+(1<<31)+','+(-9>>1)+','+(1<<33)+','+(~~-7.9);", "4294967295,-2147483648,-5,2,-7");
    CHECK_JS("((4294967296+5)|0)+','+('12'|0)+','+(NaN|0)+','+(null|0)+','+(undefined>>>0)+','+(Infinity|0);",
             "5,12,0,0,0,0");
    // Precedence: | < ^ < & < == < relational < shift < additive.
    CHECK_JS("(1|2&3^1)+','+(1+2<<1)+','+(5&1==1)+','+(1<2<<1)+','+(1||2|4);", "3,6,1,true,1");
    CHECK_JS("var a=5; a&=3; a|=8; a^=1; a<<=2; a>>=1; a>>>=0; a**=2; a;", "256");
    CHECK_JS("var o={n:6}; o.n&=3; o['n']<<=3; o.n;", "16");
    CHECK_JS("var h=5381; var s='hello'; for(var i=0;i<s.length;i++) h=((h<<5)+h+s.charCodeAt(i))|0; h;", "261238937");
    CHECK_JS(THROWS("Symbol('x')|0;"), "TypeError");
    // An exponent of zero gives 1 for every base.
    CHECK_JS("(NaN**0)+','+(NaN**-0)+','+Math.pow(NaN,0)+','+(Infinity**0)+','+(0**0)+','+(2**NaN);", "1,1,1,1,1,NaN");
}

void TestNullish()
{
    CHECK_JS("(null?\?'a')+','+(undefined?\?'b')+','+(0?\?'c')+','+(''?\?'d')+','+(false?\?1);", "a,b,0,,false");
    CHECK_JS("var c=0; 1?\?c++; c;", "0");
    CHECK_JS("((null||0)?\?5)+','+(null?\?(0||7));", "0,7");
    ExpectParseError("null?\?1||2;", __LINE__);
    ExpectParseError("1&&2?\?3;", __LINE__);
    CHECK_JS("var c=0,p={n:1}; p.n ||= ++c; c;", "0");
    CHECK_JS("var o={n:0}; o.n||=4; o['m']?\?=5; var z=1; z&&=9; var u=null; u?\?=3; o.n+','+o.m+','+z+','+u;",
             "4,5,9,3");
    // A skipped assignment does not write (no setter call).
    CHECK_JS("var w=0,o={get x(){return 1},set x(v){w++}}; o.x||=2; o.x?\?=2; o['x']||=2; o.x&&=2; w;", "1");
    CHECK_JS("var a=[null,1],i=0; a[i++]?\?=8; a[i]?\?=8; a.join()+i;", "8,11");
}

void TestOptionalChain()
{
    CHECK_JS("var o=null; (o?.a.b.c()) ?\? 'd';", "d");
    CHECK_JS("var o={a:{b:2}}; o?.a?.b+','+o?.['a'].b+','+o.x?.y.z;", "2,2,undefined");
    CHECK_JS("var o={f(){return this.v},v:3}; o?.f()+','+o.f?.()+','+o?.f?.()+','+o['f']?.()+','+o.g?.();",
             "3,3,3,3,undefined");
    // The skipped part of the chain is not evaluated.
    CHECK_JS("var c=0,n=null; n?.[c++]; n?.f(c++).g[c++]; n?.a.b(c++); c;", "0");
    CHECK_JS("true?.5:1;", "0.5");
    CHECK_JS("var o={a:null}; " THROWS("(o?.a).b;"), "TypeError");
    CHECK_JS("var o=null; " THROWS("(o?.a).b;"), "TypeError");
    CHECK_JS("var o={a:1}; " THROWS("o?.a();"), "TypeError");
    CHECK_JS("var o={a:1},n=null; (delete o?.a)+','+('a' in o)+','+(delete n?.a);", "true,false,true");
    CHECK_JS("var f=null,g=x=>x*2; f?.(1)+','+g?.(4);", "undefined,8");
    CHECK_JS("var r=[]; for (const e of [null,{id:7}]) r.push(e?.id ?\? 'none'); r.join();", "none,7");
    ExpectParseError("var o={}; o?.a=1;", __LINE__);
    ExpectParseError("var o={}; o?.a++;", __LINE__);
    ExpectParseError("var o={}; new o?.a();", __LINE__);
    ExpectParseError("var o={}; o?.a`x`;", __LINE__);
}

void TestLiteralForms()
{
    CHECK_JS("('\\xA9'==='\\u00A9')+','+'\\xA9'.length+','+'\\x41';", "true,1,A");
    CHECK_JS("(`\\xA9`==='\\u00A9')+','+`\\x41`;", "true,A");
    // Two escapes whose values form a UTF-8 sequence are still two characters.
    CHECK_JS("'\\xC3\\xA9'.length+','+`\\xC3\\xA9`.length+','+('\\xC3\\xA9'==='\\u00C3\\u00A9')+','+"
             "'\\xC3\\xA9'.charCodeAt(1);",
             "2,2,true,169");
    CHECK_JS("'ab\\\ncd'+'|'+'e\\\r\nf'+'|'+`g\\\nh`;", "abcd|ef|gh");
    CHECK_JS("1_000+','+0b101+','+0B11+','+0o17+','+0xFF_FF+','+1_0.5_0+','+0b1111_0000;",
             "1000,5,3,15,65535,10.5,240");
    ExpectParseError("1__0;", __LINE__);
    ExpectParseError("1_;", __LINE__);
    ExpectParseError("0b12;", __LINE__);
    ExpectParseError("0o8;", __LINE__);
    ExpectParseError("3in [];", __LINE__);
}

// A literal with up to nine fraction digits and no exponent is one correctly
// rounded division: `.5` used to read back as 0.499999 because a quotient below 1
// lost its last bit. Each step of an exponent rounds again.
void TestDecimals()
{
    CHECK_JS(".5+','+0.5+','+0.1+','+0.25+','+(1/10)+','+(5/8)+','+1.5e-1;", "0.5,0.5,0.1,0.25,0.1,0.625,0.15");
    CHECK_JS("(.5===1/2)+','+(0.1===1/10)+','+(2.7===27/10)+','+(0.3===3/10);", "true,true,true,true");
    // Up to nine fraction digits against strtod, which rounds correctly.
    u32 literalsWrong = 0;
    u32 seed = 12345;
    for (u32 n = 0; n < 20000; ++n)
    {
        seed = seed * 1664525u + 1013904223u;
        const u32 whole = (seed >> 8) % 100u;
        seed = seed * 1664525u + 1013904223u;
        const int digits = static_cast<int>(n % 9u) + 1;
        u32 den = 1;
        for (int k = 0; k < digits; ++k)
            den *= 10u;
        char text[24];
        const int len = std::snprintf(text, sizeof(text), "%u.%0*u", whole, digits, seed % den);
        JsValue v;
        const bool ok = ParseNumberText(text, static_cast<u32>(len), v);
        const double want = std::strtod(text, nullptr);
        u64 wantBits = 0;
        std::memcpy(&wantBits, &want, sizeof(wantBits));
        if (!ok || !v.IsNumber() || NumberToF64(v).bits != wantBits)
            ++literalsWrong;
    }
    if (literalsWrong != 0)
    {
        std::fprintf(stderr, "FAIL: %u of 20000 decimal literals differ from strtod\n", literalsWrong);
        ++g_failures;
    }
    u32 wrong = 0;
    for (u32 a = 1; a <= 300; ++a)
        for (u32 b = 1; b <= 300; ++b)
        {
            const float want = static_cast<float>(a) / static_cast<float>(b);
            u32 wantBits = 0;
            std::memcpy(&wantBits, &want, sizeof(wantBits));
            if (core::Sf32Div(core::Sf32FromU32(a), core::Sf32FromU32(b)).bits != wantBits)
                ++wrong;
        }
    if (wrong != 0)
    {
        std::fprintf(stderr, "FAIL: %u of 90000 soft-float quotients differ from IEEE-754 division\n", wrong);
        ++g_failures;
    }
}

// Keys that start with '%' are ordinary keys; only the parent link a derived
// class keeps in its own properties stays hidden.
void TestPercentKeys()
{
    CHECK_JS("var o={}; o['%20']=1; o.hasOwnProperty('%20')+','+Object.hasOwn({'%E3':1},'%E3')+','+"
             "Object.hasOwn(Object.fromEntries([['%2F',1]]),'%2F')+','+o.hasOwnProperty('%21');",
             "true,true,true,false");
    CHECK_JS(
        "var c={}; function look(s){return c.hasOwnProperty(s) ? 'hit' : (c[s]=1,'miss')} look('%41')+look('%41');",
        "misshit");
    CHECK_JS("var o={'%parent':1}; function f(){} f['%a']=1; o.hasOwnProperty('%parent')+','+f.hasOwnProperty('%a');",
             "true,true");
    CHECK_JS("var o={'%a':1,b:2}; Object.keys(o).join()+'|'+Object.values(o).join()+'|'+Object.entries(o).join()+'|'+"
             "Object.getOwnPropertyNames(o).join();",
             "%a,b|1,2|%a,1,b,2|%a,b");
    CHECK_JS("JSON.stringify({'%a':1,n:{'%b':[2]}})+JSON.stringify(JSON.parse('{\"%c\":3}'));",
             "{\"%a\":1,\"n\":{\"%b\":[2]}}{\"%c\":3}");
    CHECK_JS("var o={'%a':1,b:2}; var s={...o}, {b,...r}=o, t=Object.assign({},o); s['%a']+','+r['%a']+','+t['%a'];",
             "1,1,1");
    CHECK_JS("var s=''; for(var k in {'%a':1,b:2}) s+=k; s;", "%ab");
    CHECK_JS("var o={'%a':1}; o.propertyIsEnumerable('%a')+','+Object.getOwnPropertyDescriptor(o,'%a').value+','+"
             "Object.defineProperties({},{'%d':{value:4}})['%d'];",
             "true,1,4");
    CHECK_JS("Object.isFrozen(Object.preventExtensions({'%a':1}))+','+Object.isFrozen(Object.freeze({'%a':1}));",
             "false,true");
    CHECK_JS(
        "class A{} class B extends A{} var s=''; for(var k in B) s+=k; B.x=1; B.hasOwnProperty('%parent')+','+"
        "Object.hasOwn(B,'%parent')+','+Object.keys(B).join()+','+Object.getOwnPropertyNames(B).includes('%parent')+"
        "','+Object.getOwnPropertyDescriptor(B,'%parent')+','+B.propertyIsEnumerable('%parent')+','+s+','+"
        "JSON.stringify({...B})+','+(Object.getPrototypeOf(B)===A);",
        "false,false,x,false,undefined,false,,{\"x\":1},true");
    CHECK_JS("function f(){} f['%parent']=9; (Object.getPrototypeOf(f)===9)+','+f['%parent'];", "false,9");
}

void TestCoreGlobals()
{
    CHECK_JS("String(5)+Number('7')+[0,1,'',2].filter(Boolean).length;", "572");
    CHECK_JS("typeof String+typeof Object+(({}) instanceof Object);", "functionfunctiontrue");
    CHECK_JS("console.warn('x'); console.error('y'); console.info('z'); console.debug('w'); 'after';", "after");
    CHECK_JS("encodeURIComponent('a b&\\u00e9');", "a%20b%26%C3%A9");
    CHECK_JS("Number.isInteger(3)&&Math.trunc(-2.5)===-2;", "true");
    CHECK_JS("var a=[1,2,3,4]; var r=a.splice(1,2,9); a.join()+'|'+r.join();", "1,9,4|2,3");

    CHECK_JS("String()+'|'+String(null)+'|'+String([1,2])+'|'+String(Symbol('q'))+'|'+String({});",
             "|null|1,2|Symbol(q)|[object Object]");
    CHECK_JS("[1,2].map(String).join('')+['3','4'].map(Number).reduce((a,b)=>a+b,0)+String.fromCharCode(65);", "127A");
    CHECK_JS("Number()+','+Number('')+','+Number('zz')+','+Number(true)+','+Number('0x10')+','+Number(null);",
             "0,0,NaN,1,16,0");
    CHECK_JS("Boolean()+','+Boolean('')+','+Boolean('0')+','+Boolean([]);", "false,false,true,true");
    CHECK_JS(THROWS("Number(Symbol('x'));"), "TypeError");

    CHECK_JS("var o={a:1}; (Object(o)===o)+','+Object.keys(new Object()).length+','+typeof new Object();",
             "true,0,object");
    CHECK_JS("Object.keys({a:1,b:2}).join()+','+Object.prototype.hasOwnProperty.call({x:1},'x')+','+"
             "(({}).constructor===Object)+','+Object.keys(Object).length;",
             "a,b,true,true,0");
    CHECK_JS("([] instanceof Object)+','+(function(){} instanceof Object)+','+(5 instanceof Object)+','+"
             "(Object.create(null) instanceof Object)+','+(Object.create({}) instanceof Object);",
             "true,true,false,false,true");
    CHECK_JS("for (var k in {}) throw k; var n=0; for (var k in Object('')) n++; n;", "0");

    CHECK_JS("Number.isInteger(2.5)+','+Number.isInteger('3')+','+Number.isFinite('3')+','+Number.isNaN('x')+','+"
             "Number.isNaN(NaN)+','+Number.isSafeInteger(9007199254740991);",
             "false,false,false,false,true,true");
    CHECK_JS("Number.MAX_SAFE_INTEGER+','+Number.MIN_SAFE_INTEGER+','+(Number.parseInt==parseInt)+','+"
             "Number.parseFloat('2.5x')+','+(Number.POSITIVE_INFINITY===Infinity);",
             "9007199254740991,-9007199254740991,true,2.5,true");

    CHECK_JS("(Math.PI>3.1415&&Math.PI<3.1416)+','+(Math.E>2.718&&Math.E<2.7183)+','+Math.sign(-3)+','+"
             "Math.sign('0')+','+Math.hypot(3,4)+','+Math.log2(8)+','+Math.log10(1000)+','+Math.cbrt(27)+','+"
             "Math.cbrt(-8);",
             "true,true,-1,0,5,3,3,3,-2");
    CHECK_JS(
        "Math.trunc('7.8')+','+Math.trunc(-0.5)+','+Math.trunc(1000000000000000)+','+Math.sign('x')+','+Math.hypot();",
        "7,0,1000000000000000,NaN,0");

    CHECK_JS(
        "encodeURIComponent(\"-_.!~*'()AZaz09\")+encodeURIComponent('/?:@&=+$,#')+encodeURIComponent('\\u{1F600}');",
        "-_.!~*'()AZaz09%2F%3F%3A%40%26%3D%2B%24%2C%23%F0%9F%98%80");
    CHECK_JS("encodeURI('http://h/a b?c=\\u00e9&d#f%');", "http://h/a%20b?c=%C3%A9&d#f%25");
    CHECK_JS("decodeURIComponent('a%20b%26%C3%A9%F0%9F%98%80')==='a b&\\u00e9\\u{1F600}';", "true");
    CHECK_JS("decodeURI('%23%41%2f%20')+'|'+decodeURIComponent('%23%41%2f');", "%23A%2f |#A/");
    CHECK_JS(THROWS("decodeURIComponent('%');"), "URIError");
    CHECK_JS(THROWS("decodeURIComponent('%E9');"), "URIError");
    CHECK_JS(THROWS("decodeURIComponent('%C0%80');"), "URIError");
    CHECK_JS(THROWS("decodeURIComponent('%ED%A0%80');"), "URIError");
    CHECK_JS(THROWS("encodeURIComponent('\\ud800');"), "URIError");
    CHECK_JS("var e; try { decodeURI('%zz'); } catch (x) { e=x; } (e instanceof URIError)+','+(e instanceof Error);",
             "true,true");
    CHECK_JS("var e=new URIError('m'); e.name+','+e.message+','+(e instanceof URIError)+','+(e instanceof Error);",
             "URIError,m,true,true");
    CHECK_JS("var e=URIError('m'); e.name+','+e.message+','+(e instanceof SyntaxError);", "URIError,m,false");

    // A function's own properties: its statics, `name`, `length`, `prototype`.
    CHECK_JS("Object.hasOwnProperty('keys')+','+Object.hasOwnProperty('assign')+','+String.hasOwnProperty('raw')+','+"
             "Object.prototype.hasOwnProperty.call(String,'fromCharCode')+','+Object.hasOwn(Object,'assign')+','+"
             "Object.hasOwn(Number,'isInteger')+','+Object.hasOwnProperty('nope');",
             "true,true,true,true,true,true,false");
    CHECK_JS("Array.hasOwnProperty('from')+','+Array.hasOwnProperty('isArray')+','+Date.hasOwnProperty('now')+','+"
             "Symbol.hasOwnProperty('iterator')+','+Promise.hasOwnProperty('all')+','+Array.hasOwnProperty('now');",
             "true,true,true,true,true,false");
    CHECK_JS("function f(a){} f.x=1; var g=()=>1; ['x','name','length','prototype','call','toString','y']"
             ".map(k=>+f.hasOwnProperty(k)).join('')+','+['name','length','prototype'].map(k=>+Object.hasOwn(g,k))."
             "join('');",
             "1111000,110");
    CHECK_JS("class A{static s(){}} class B extends A{} var y=Symbol('y'); A[y]=1; A.hasOwnProperty('s')+','+"
             "B.hasOwnProperty('s')+','+A.hasOwnProperty(y)+','+Object.hasOwn(B,y)+','+B.hasOwnProperty('%parent');",
             "true,false,true,false,false");
    CHECK_JS("(Object.valueOf()===Object)+','+(function(){}).propertyIsEnumerable('name')+','+"
             "Object.propertyIsEnumerable('keys')+','+Object.isPrototypeOf({});",
             "true,false,false,false");
    CHECK_JS("class A{} class B extends A{} A.isPrototypeOf(B)+','+B.isPrototypeOf(A)+','+"
             "Object.prototype.isPrototypeOf(A);",
             "true,false,true");
    CHECK_JS("[].hasOwnProperty('length')+','+Object.prototype.hasOwnProperty.call('ab','length')+','+"
             "Object.prototype.hasOwnProperty.call('ab',1)+','+Object.hasOwn('\\u00e9',1)+','+(5).toFixed."
             "hasOwnProperty('x');",
             "true,true,true,false,false");
    CHECK_JS(THROWS("Object.prototype.hasOwnProperty.call(null,'x');"), "TypeError");
    TestPercentKeys();
    // Asking for a constructor's static allocates nothing: 1 MiB is enough for any number of queries.
    // They stand in the loop's condition because what a loop body allocates is released per round; a
    // string literal there would allocate too.
    static u8 small[1024 * 1024];
    char con[8] = {};
    EvalConfig cfg;
    cfg.stepBudget = 100ull * 1000 * 1000;
    const char* loop = "var h=Object.hasOwn,a='isArray',d='now',n=0; while(n<60000&&h(Array,a)&&h(Date,d)) n++; n;";
    JsValue n = JsValue::Undefined();
    Result<void> r =
        JsEval(loop, static_cast<u32>(core::StrLen(loop)), &n, con, sizeof(con), cfg, small, sizeof(small));
    if (!r.has_value() || !n.IsNumber() || n.as.num.ival != 60000)
    {
        std::fprintf(stderr, "FAIL: hasOwn on constructor statics: error=%u count=%d\n",
                     r.has_value() ? 0u : static_cast<unsigned>(r.error()),
                     r.has_value() && n.IsNumber() ? static_cast<int>(n.as.num.ival) : -1);
        ++g_failures;
    }

    // Each argument is converted once.
    CHECK_JS("var n=0; var h=Math.hypot({valueOf(){n++; return n*1.5}}, 2); n+','+h;", "1,2.5");
    CHECK_JS(
        "var n=0; var v={valueOf(){n++; return NaN}}; Math.hypot(Infinity,v,-Infinity,v)+','+Math.hypot(v,-Infinity)+"
        "','+n;",
        "Infinity,Infinity,3");
    CHECK_JS(THROWS("Math.hypot(Infinity,{valueOf(){throw new RangeError('x')}});"), "RangeError");

    CHECK_JS("var a=[1,2,3,4,5]; var r=a.splice(-2); var q=a.splice(1,0,'x','y'); a.join()+'|'+r.join()+'|'+q.length;",
             "1,x,y,2,3|4,5|0");
    CHECK_JS("var a=[1,2,3]; a.splice().length+','+a.length+','+a.splice(0,99).length+','+a.length;", "0,3,3,0");
    CHECK_JS("var a=[1,2,3]; a.splice(1,undefined).length+','+a.splice(9,1,7).length+','+a.join();", "0,0,1,2,3,7");
    CHECK_JS(THROWS("Object.freeze([1,2]).splice(0,1);"), "TypeError");
    CHECK_JS("([].constructor===Array)+','+(new Date(0).constructor===Date)+','+(/x/.constructor===RegExp)+','+"
             "(new Error('x').constructor===Error)+','+(Promise.resolve(1).constructor===Promise)+','+"
             "(Object.prototype instanceof Object);",
             "true,true,true,true,true,false");
    // Page code run by an argument conversion shortens the array first.
    CHECK_JS("var a=[1,2,3,4]; var r=a.splice(1,{valueOf(){a.length=2; return 3}}); a.join()+'|'+r.join();", "1|2");
    // Survives a call scope that releases its temporaries.
    CHECK_JS("var a=[]; function add(i){ a.splice(0,0,{v:'k'+i}); } for(var i=0;i<20;i++) add(i); a[0].v+a[19].v;",
             "k19k0");
}

void TestArgumentsAndSelfName()
{
    CHECK_JS("function f(){return arguments.length+':'+arguments[1]} f(4,5,6);", "3:5");
    CHECK_JS("var f=function g(n){return n?n+g(n-1):0}; f(4);", "10");
    CHECK_JS("(function(a,undefined){return a===undefined})();", "true");

    CHECK_JS(
        "function f(){return typeof arguments+','+Array.isArray(arguments)+','+[...arguments].length+','+"
        "Array.from(arguments).join('')+','+Math.max.apply(null,arguments)+','+[].slice.call(arguments,1).join('')}"
        "f(1,2,3);",
        "object,false,3,123,3,23");
    CHECK_JS("var dl=[]; function gtag(){ dl.push(arguments); } gtag('js',1); gtag('config','G-1',{a:2}); "
             "dl.length+','+dl[0][0]+','+dl[1].length+','+dl[1][2].a;",
             "2,js,3,2");
    CHECK_JS("function f(){var t=0; for(var i=0;i<arguments.length;i++) t+=arguments[i]; return t} f(1,2,3,4);", "10");
    // An arrow sees the enclosing function's arguments.
    CHECK_JS("function f(){return (()=>arguments[0])(9)} f(3);", "3");
    CHECK_JS("function f(a=arguments.length){return a} f()+','+f(5);", "0,5");
    CHECK_JS("var o={m(){return arguments.length}}; class C{constructor(){this.n=arguments.length}} "
             "o.m(1,2)+','+new C(1,2,3).n;",
             "2,3");
    CHECK_JS("function f(){return {arguments}.arguments.length} f(1,2);", "2");
    // Not an Array: neither flattened nor written as a JSON array.
    CHECK_JS("function f(){return [arguments].flat().length+','+[1].flatMap(()=>arguments).length} f(1,2,3);", "1,1");
    CHECK_JS("function f(){return JSON.stringify(arguments)+JSON.stringify({a:arguments},['a','1'])} f(1,'b');",
             "{\"0\":1,\"1\":\"b\"}{\"a\":{\"1\":\"b\"}}");
    CHECK_JS("function f(){return JSON.stringify({a:1,b:2},arguments)} f('a');", "{\"a\":1,\"b\":2}");
    CHECK_JS("function f(){return arguments.hasOwnProperty('length')+','+arguments.hasOwnProperty(1)+','+"
             "arguments.hasOwnProperty(2)} f(1,2);",
             "true,true,false");
    // Ordinary bindings of the same name win.
    CHECK_JS("function f(arguments){return arguments} f(7);", "7");
    CHECK_JS("function f(){var arguments; return arguments.length} f(1,2);", "2");
    CHECK_JS("function f(){function g(){return arguments.length} return g(1)} f(1,2,3);", "1");
    CHECK_JS("typeof arguments;", "undefined");
    // Its class tag is Arguments, however it is asked for.
    CHECK_JS("function f(){return Object.prototype.toString.call(arguments)} f(1);", "[object Arguments]");
    CHECK_JS("function f(){return arguments.toString()} f(1,2);", "[object Arguments]");
    CHECK_JS("function f(){return ''+arguments} f(1,2);", "[object Arguments]");
    CHECK_JS("function f(){return String(arguments)+`,${arguments}`} f();", "[object Arguments],[object Arguments]");
    CHECK_JS("function f(){return [arguments, 3].join(';')} f(1,2);", "[object Arguments];3");

    CHECK_JS("var f=function g(){return typeof g}; typeof g+','+f();", "undefined,function");
    CHECK_JS("var f=function g(g){return g}; f(2);", "2");
    CHECK_JS("var f=function g(){var g=4; return g}; f();", "4");
    CHECK_JS("var f=function g(){g=1; return typeof g}; f();", "function");
    CHECK_JS("var f=function g(){return (()=>g)()===f}; f();", "true");
    CHECK_JS("(function(undefined){return typeof undefined})(1);", "undefined");
    CHECK_JS("(undefined=>1)()+','+((a,undefined)=>a)(6);", "1,6");
}

} // namespace

// Map / Set / WeakMap / WeakSet (kernel/web/js/collections.cpp).
void TestCollections()
{
    CHECK_JS("[...new Set([3,1,3,2])].join()", "3,1,2");
    CHECK_JS("var k={}; var m=new Map([[k,1],['1',2],[1,3]]); m.get(k)+','+m.get('1')+','+m.get(1)+','+m.size",
             "1,2,3,3");
    CHECK_JS("new Map([[NaN,'n']]).get(NaN)", "n");
    CHECK_JS(THROWS("Map.prototype.get.call({}, 1);"), "TypeError");
    // Keys: SameValueZero.
    CHECK_JS("var m=new Map(); m.set(-0,'z'); m.get(0)+','+Object.is([...m.keys()][0], 0)", "z,true");
    CHECK_JS("var m=new Map(); m.set(1,'a'); m.set(1.0,'b'); m.set(0.5,'h'); m.size+','+m.get(1)+','+m.get(0.5)",
             "2,b,h");
    CHECK_JS("var m=new Map(); m.set('ab',1); m.set('a'+'b',2); m.size+','+m.get('ab')", "1,2");
    CHECK_JS("var a={}, b={}; var m=new Map([[a,1],[b,2]]); ''+m.get(a)+m.get(b)+(m.get({})===undefined)", "12true");
    CHECK_JS("var f=function(){}, y=Symbol('y'); var m=new Map([[f,'f'],[y,'s']]); m.get(f)+m.get(y)", "fs");
    CHECK_JS("var m=new Map([[undefined,'u'],[null,'n'],[true,'t'],[false,'f']]);"
             "m.get()+m.get(null)+m.get(true)+m.get(false)+m.size",
             "untf4");
    // Results and order.
    CHECK_JS("new Map().set('a',1).set('b',2).size", "2");
    CHECK_JS("new Set().add(1).add(1).add('1').size", "2");
    CHECK_JS("var s=new Set([1,2,3]); s.delete(2)+','+s.delete(2)+','+s.has(2)+','+s.has(3)+','+s.size",
             "true,false,false,true,2");
    CHECK_JS("var s=new Set([1,2,3]); s.delete(1); s.add(1); [...s].join()", "2,3,1");
    CHECK_JS("var m=new Map([['a',1],['b',2]]); m.set('a',9); [...m].join('|')", "a,9|b,2");
    CHECK_JS("var m=new Map([[1,'a']]); m.clear(); m.size+','+m.has(1)+','+m.set(2,'b').get(2)", "0,false,b");
    // Entries move when a full collection drops its deleted ones; iterators go on.
    CHECK_JS("var m=new Map(); for (var i=0;i<8;i++) m.set(i,i); var it=m.keys(); it.next(); it.next(); it.next();"
             "for (i=0;i<6;i++) m.delete(i); for (i=10;i<40;i++) m.set(i,i); m.delete(6); var r=[]; for (var k of it) "
             "{ r.push(k); if (k===12) { for (i=13;i<38;i++) m.delete(i); m.set(7,0); m.set(6,0) } } r.join()",
             "7,10,11,12,38,39,6");
    CHECK_JS("var s=new Set([1,2,3]), n=0, r=[]; s.forEach(function(v){ r.push(v); if (n++<30) { s.delete(v); "
             "s.add(v+3) } }); r.length+','+[...s].join()",
             "33,31,32,33");
    CHECK_JS(
        "var s=new Set([1,2]), it=s.values(); it.next(); s.clear(); s.add(5).add(6); [...it].join()+','+[...s].join()",
        "5,6,5,6");
    CHECK_JS(
        "class M extends Map { constructor(a){ super(a); this.tag='t' } twice(k){ return this.get(k)*2 } }"
        "var m=new M([['a',4]]); m.set('b',5); [m.twice('a'),m.twice('b'),m.size,m.tag,m instanceof M,m instanceof Map,"
        "[...m].join('/')].join()",
        "8,10,2,t,true,true,a,4/b,5");
    CHECK_JS("class S extends Set {} class P extends Promise {} var s=new S('aab'); s.has('b')+','+s.size+','+"
             "(typeof new P(r=>r(1)).then)",
             "true,2,function");
    CHECK_JS(
        "[()=>Map(),()=>Set([1]),()=>Promise(()=>1),()=>WeakMap.call({})].map(f=>{ try { f(); return 'made' } catch "
        "(e) { return e.name } }).join()",
        "TypeError,TypeError,TypeError,TypeError");
    CHECK_JS("new Map(null).size + new Set(undefined).size + new Map().size", "0");
    CHECK_JS("new Map(new Map([[1,'a']])).get(1)", "a");
    CHECK_JS("new Set('aab').size", "2");
    // Growth, and add/delete cycles.
    CHECK_JS("var m=new Map(); for (var i=0;i<1000;i++) m.set('k'+i, i); var s=0;"
             "for (var i=0;i<1000;i++) s+=m.get('k'+i); m.size+','+s+','+m.has('k1000')",
             "1000,499500,false");
    CHECK_JS("var s=new Set(); for (var i=0;i<2000;i++){ s.add(i); s.delete(i); } s.size+','+s.has(1999)", "0,false");
    CHECK_JS("var s=new Set(); for (var i=0;i<500;i++) s.add(i); for (var i=0;i<500;i+=2) s.delete(i);"
             "for (var i=500;i<600;i++) s.add(i); var t=0; for (var v of s) t+=v; s.size+','+t",
             "350,117450");
    // Iterators, and changes while one runs.
    CHECK_JS("var m=new Map([['a',1]]); var it=m.entries(); var r=it.next();"
             "r.value.join()+','+r.done+','+it.next().done+','+it.next().done+','+(it[Symbol.iterator]()===it)",
             "a,1,false,true,true,true");
    CHECK_JS("[...new Map([[1,2]]).keys()].join()+[...new Map([[1,2]]).values()].join()", "12");
    CHECK_JS("[...new Set(['x']).entries()][0].join()+[...new Set(['y']).keys()].join()", "x,xy");
    CHECK_JS(
        "var s=new Set([1,2,3]); var out=[]; for (var v of s) { out.push(v); if (v===1) { s.delete(2); s.add(4); } }"
        "out.join()",
        "1,3,4");
    CHECK_JS("var s=new Set([0]); var n=0; for (var v of s) { n++; if (v<50) s.add(v+1); } n+','+s.size", "51,51");
    CHECK_JS("var s=new Set([1,2]); var out=[]; for (var v of s) { out.push(v); if (v===1) { s.clear(); s.add(9); } }"
             "out.join()",
             "1,9");
    CHECK_JS("var s=new Set([1,2,3,4,5,6,7,8]); var it=s.values(); it.next(); it.next();"
             "for (var i=10;i<40;i++) s.add(i); s.delete(3); var r=it.next().value;"
             "for (var i=40;i<200;i++) { s.add(i); s.delete(i-1); } r+','+it.next().value+','+s.size",
             "4,5,37");
    CHECK_JS("var m=new Map([['a',1],['b',2]]); var o={t:''};"
             "m.forEach(function(v,k,mm){ this.t += k+v+(mm===m) }, o); o.t",
             "a1trueb2true");
    CHECK_JS("var m=new Map([[1,1],[2,2],[3,3]]); var out=[]; m.forEach(function(v,k){ out.push(k); m.delete(k+1) });"
             "out.join()",
             "1,3");
    CHECK_JS("var s=new Set([1]); var n=0; s.forEach(function(v){ if (n++<5) s.add(v+1) }); n+','+s.size", "6,6");
    // Kinds and receivers.
    CHECK_JS("(new Map() instanceof Map)+','+(new Set() instanceof Map)+','+"
             "(Object.getPrototypeOf(new Set())===Set.prototype)+','+typeof Map+','+(Map.prototype.constructor===Map)",
             "true,false,true,function,true");
    CHECK_JS(THROWS("Set.prototype.add.call(new Map(), 1);"), "TypeError");
    CHECK_JS(THROWS("Map.prototype.set.call(new Set(), 1, 2);"), "TypeError");
    CHECK_JS(THROWS("Map.prototype.get.call(null, 1);"), "TypeError");
    CHECK_JS(THROWS("Map.prototype.has.call(new Promise(function(){}), 1);"), "TypeError");
    CHECK_JS(THROWS("Map.prototype.size;"), "TypeError");
    CHECK_JS(THROWS("Map.prototype.forEach.call(new WeakMap(), function(){});"), "TypeError");
    CHECK_JS(THROWS("new Map([1,2]);"), "TypeError");
    CHECK_JS(THROWS("new Set(5);"), "TypeError");
    CHECK_JS(THROWS("new Map().forEach(1);"), "TypeError");
    // The weak kinds: object keys only, nothing to enumerate.
    CHECK_JS("var k={}; var w=new WeakMap([[k,1]]); w.set(k,2);"
             "w.get(k)+','+w.has(k)+','+w.has({})+','+w.delete(k)+','+w.has(k)+','+typeof w.size+','+typeof w.forEach",
             "2,true,false,true,false,undefined,undefined");
    CHECK_JS("var k=function(){}; var w=new WeakSet(); w.add(k).add(k); w.has(k)+','+w.delete(k)+','+w.has(k)",
             "true,true,false");
    CHECK_JS(THROWS("new WeakMap().set(1,2);"), "TypeError");
    CHECK_JS(THROWS("new WeakSet().add('x');"), "TypeError");
    CHECK_JS(THROWS("new WeakSet([1]);"), "TypeError");
    // A page cannot buy unbounded work or memory with them.
    CHECK_JS_ERR("var m=new Map(); for(;;) m.set({}, 1);", ErrorCode::Timeout);
    CHECK_JS_ERR("var s=new Set(); for (var i=0;i<100;i++) s.add('k'+i); for(;;) s.has('zz');", ErrorCode::Timeout);
}

// Array.prototype as an object, generic read-only methods, thisArg, and the
// methods that were missing (js-array-prototype-thisarg).
void TestArrayPrototype()
{
    CHECK_JS("Array.prototype.slice.call({0:'a',1:'b',length:2}).join()", "a,b");
    CHECK_JS("var o={n:0}; [1,2].forEach(function(x){this.n+=x},o); o.n", "3");
    CHECK_JS("var a=[1,2]; a.forEach(x=>a.push(x)); a.length", "4");
    CHECK_JS("[1,2,1].lastIndexOf(1)", "2");
    // thisArg reaches every callback method; an arrow keeps its own `this`.
    CHECK_JS("var o={k:10}; [1,2].map(function(x){return x+this.k},o).join()", "11,12");
    CHECK_JS("var o={k:1}; [1,2,3].filter(function(x){return x>this.k},o).join()", "2,3");
    CHECK_JS("var o={k:2}; [[1,2].some(function(x){return x===this.k},o),"
             "[1,2].every(function(x){return x<=this.k},o),"
             "[1,2].find(function(x){return x===this.k},o),"
             "[1,2].findIndex(function(x){return x===this.k},o)].join()",
             "true,true,2,1");
    CHECK_JS("var o={k:2}; [[1,2,3].findLast(function(x){return x<this.k},o),"
             "[1,2,3].findLastIndex(function(x){return x===this.k},o),"
             "[1,2].flatMap(function(x){return [x,this.k]},o).join()].join('|')",
             "1|1|1,2,2,2");
    CHECK_JS("var seen; [1].forEach(function(){ seen = this; }); seen === undefined", "true");
    // The length is read once; what a callback removes is not visited.
    CHECK_JS("var a=[1,2,3]; var r=a.map(function(x){ a.push(0); return x*2 }); r.join()+'|'+a.length", "2,4,6|6");
    CHECK_JS("var a=[1,2,3,4], seen=[]; a.forEach(function(x){ seen.push(x); a.pop(); }); seen.join()", "1,2");
    CHECK_JS("var a=[1,2,3]; a.reduce(function(s,x){ a.push(9); return s+x }, 0)+'|'+a.length", "6|6");
    // find and findIndex do visit it, as undefined.
    CHECK_JS("var n=0; var a=[1,2,3]; a.find(function(x){ n++; a.length=1; return false }); n", "3");
    CHECK_JS("var a=[1,2,3]; a.findIndex(function(x){ a.length=1; return x===undefined })", "1");
    // lastIndexOf, fill, reduceRight, copyWithin.
    CHECK_JS("[[1,2,1].lastIndexOf(1,1), [1,2,1].lastIndexOf(1,-2), [1,2,1].lastIndexOf(3), [].lastIndexOf(1),"
             "[1,2,1].lastIndexOf(1,9), [1,2,1].lastIndexOf(1,-9), [NaN].lastIndexOf(NaN)].join()",
             "0,0,-1,-1,2,-1,-1");
    CHECK_JS("var a=[1,2,3,4]; var r=a.fill(0,1,3); (r===a)+'|'+a.join()", "true|1,0,0,4");
    CHECK_JS("[[1,2,3].fill(7).join(), [1,2,3].fill(7,-1).join(), [1,2,3].fill(7,1,-1).join(),"
             "[1,2,3].fill(7,5).join(), [1,2,3].fill(7,2,1).join(), [].fill(7).length].join('|')",
             "7,7,7|1,2,7|1,7,3|1,2,3|1,2,3|0");
    CHECK_JS("var o={}; var a=[0,0].fill(o); (a[0]===o)+','+(a[1]===o)", "true,true");
    CHECK_JS(THROWS("Object.freeze([1,2]).fill(0);"), "TypeError");
    CHECK_JS("['a','b','c'].reduceRight(function(s,x){return s+x})+'|'+"
             "['a','b'].reduceRight(function(s,x,i){return s+x+i},'>')+'|'+[].reduceRight(function(){},'e')",
             "cba|>b1a0|e");
    CHECK_JS(THROWS("[].reduceRight(function(){});"), "TypeError");
    CHECK_JS(THROWS("[1].reduceRight(5);"), "TypeError");
    CHECK_JS("[[1,2,3,4,5].copyWithin(0,3).join(), [1,2,3,4,5].copyWithin(1,0,3).join(),"
             "[1,2,3,4,5].copyWithin(-2,0).join(), [1,2,3,4,5].copyWithin(0,1,-1).join(),"
             "[1,2,3].copyWithin(9,0).join(), [1,2,3].copyWithin(0,0).join()].join('|')",
             "4,5,3,4,5|1,1,2,3,5|1,2,3,1,2|2,3,4,4,5|1,2,3|1,2,3");
    CHECK_JS(THROWS("Object.freeze([1,2]).copyWithin(0,1);"), "TypeError");
    // Array.prototype is an object; its read-only methods take array-likes.
    CHECK_JS("(typeof Array.prototype)+','+(typeof Array.prototype.map)+','+(Array.prototype===Array.prototype)+','+"
             "(Array.prototype.constructor===Array)+','+([] instanceof Array)",
             "object,function,true,true,true");
    CHECK_JS("Array.prototype.map.call({length:2,0:1,1:2}, function(x){return x*2}).join()", "2,4");
    CHECK_JS("Array.prototype.indexOf.call({length:3,0:'x',2:'y'}, 'y')+','+"
             "Array.prototype.join.call({length:2,0:'p',1:'q'}, '-')+','+"
             "Array.prototype.slice.call({length:0}).length+','+Array.prototype.slice.call({}).length",
             "2,p-q,0,0");
    CHECK_JS("function f(){ return Array.prototype.slice.call(arguments, 1).join() } f(1,2,3)", "2,3");
    CHECK_JS("var n=0; Array.prototype.forEach.call({length:3,0:'a',1:'b',2:'c'}, function(){ n++ }); n", "3");
    CHECK_JS("[].slice.call({0:'a',length:1})[0]", "a");
    // concat takes its receiver as one element unless it is an array.
    CHECK_JS("var o={length:2,0:'a',1:'b'}; var r=Array.prototype.concat.call(o,[1],2); r.length+','+(r[0]===o)",
             "3,true");
    // The length converts like a number; a getter that throws ends the call.
    CHECK_JS("[{length:'2'},{length:1.9},{length:NaN},{length:null},{length:'x'}]"
             ".map(function(o){return Array.prototype.slice.call(o).length}).join()",
             "2,1,0,0,0");
    CHECK_JS(THROWS("Array.prototype.slice.call({length: Infinity});"), "RangeError");
    CHECK_JS(THROWS("Array.prototype.slice.call({get length(){ throw new TypeError('x') }});"), "TypeError");
    // The methods that change their receiver still want a real array.
    CHECK_JS(THROWS("Array.prototype.push.call({length:0}, 1);"), "TypeError");
    CHECK_JS(THROWS("Array.prototype.fill.call({length:2}, 1);"), "TypeError");
    CHECK_JS(THROWS("Array.prototype.sort.call({length:2,0:2,1:1});"), "TypeError");
    CHECK_JS(THROWS("Array.prototype.slice.call(null);"), "TypeError");
    CHECK_JS(THROWS("Array.prototype.slice.call(5);"), "TypeError");
    // A length a page made up is refused before anything is copied.
    CHECK_JS(THROWS("Array.prototype.slice.call({length: 1e9});"), "RangeError");
    CHECK_JS(THROWS("Array.prototype.slice.call({length: 16777216});"), "RangeError");
    CHECK_JS_ERR("Array.prototype.slice.call({length: 16777215});", ErrorCode::Timeout);
    CHECK_JS("var n=0; Array.prototype.forEach.call({length:-1,0:'a'}, function(){ n++ }); n", "0");
    CHECK_JS_ERR("var big={length:100000}; for(;;) Array.prototype.indexOf.call(big, 1);", ErrorCode::Timeout);
    // A page's own additions to Array.prototype are found on arrays.
    CHECK_JS("Array.prototype.last = function(){ return this[this.length-1] }; [1,2,3].last()+','+typeof [].last",
             "3,function");
    CHECK_JS("Array.prototype.zz = 7; var a=[1]; a.zz+','+a.hasOwnProperty('zz')+','+Object.keys(a).join()",
             "7,false,0");
}

// The RegExp matcher needs about 80 KB of script memory once per page. When
// they are not there the result is unknown: an error, never "no match". The
// text fills the 1 MiB arena a little further on each round.
void TestRegExpWithoutMemory()
{
    u32 found = 0;
    u32 outOfMemory = 0;
    for (u32 fill = 8000; fill <= 256000; fill += 8000)
    {
        char src[256];
        std::snprintf(src, sizeof(src), "var p='x'.repeat(8), a=[p.repeat(32000), p.repeat(%u)]; /z/.test('xz')",
                      fill / 8u);
        char resBuf[64] = {};
        char conBuf[64] = {};
        Result<void> r =
            JsEvalToString(src, static_cast<u32>(core::StrLen(src)), resBuf, sizeof(resBuf), conBuf, sizeof(conBuf));
        if (r.has_value() && core::StrEqual(resBuf, "true"))
        {
            ++found;
        }
        else if (!r.has_value() && r.error() == ErrorCode::OutOfMemory)
        {
            ++outOfMemory;
        }
        else
        {
            std::fprintf(stderr, "FAIL: RegExp with %u bytes filled: \"%s\" err=%u\n", fill, resBuf,
                         r.has_value() ? 0u : static_cast<unsigned>(r.error()));
            ++g_failures;
        }
    }
    if (found == 0 || outOfMemory == 0)
    {
        std::fprintf(stderr, "FAIL: RegExp memory rounds found=%u oom=%u\n", found, outOfMemory);
        ++g_failures;
    }
}

int main()
{
    TestJson();
    TestIteration();
    TestLabels();
    TestDestructuring();
    TestSpread();
    TestClasses();
    TestBoundNameAndLength();
    TestTemplates();
    TestUnicode();
    TestAsi();
    TestNamedGroups();
    TestObjectApi();
    TestUncatchable();

    // Full boot selftest battery: regression guard for the engine edits.
    duetos::web::js::JsSelfTest();
    TestBoundChain();
    TestNativeArgCount();
    TestBitwise();
    TestNullish();
    TestOptionalChain();
    TestLiteralForms();
    TestDecimals();
    TestCoreGlobals();
    TestArgumentsAndSelfName();
    TestCollections();
    TestArrayPrototype();
    TestRegExpWithoutMemory();

    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_js_es6] FAIL (%d failures)\n", g_failures);
        return 1;
    }
    std::printf("[test_web_js_es6] PASS\n");
    return 0;
}
