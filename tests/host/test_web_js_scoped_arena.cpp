/*
 * Hosted test for DP-13: the JS bump arena used to keep every per-call
 * temporary (call Env, argument copies, string / object temporaries) for the
 * whole eval, so a script that called a function in a loop exhausted the
 * arena. A call now runs in an arena scope (kernel/web/js/arena.h) that is
 * released on return when nothing outside the call can reach it.
 *
 *   bounded : N calls of a temporary-heavy function leave arena usage flat
 *             (usage after 20000 calls == usage after 200 calls) and 20000
 *             calls fit a 256 KiB arena that HEAD exhausts in ~3000.
 *   escape  : values that escape a call stay valid after later calls reuse
 *             the released memory (this target compiles with
 *             DUETOS_JS_ARENA_POISON_RELEASE, so released bytes are 0xDD and a
 *             dangling read is loud): returned strings / objects / closures,
 *             stores into globals, outer objects and arrays, `this`, a
 *             __proto__ / setPrototypeOf link, function properties, thrown
 *             objects, nested calls.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/js/ast.h"
#include "web/js/builtins.h"
#include "web/js/engine.h"
#include "web/js/interp.h"
#include "web/js/lexer.h"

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

constexpr u64 kArenaBytes = 256 * 1024;
alignas(16) u8 g_buf[kArenaBytes];

void Check(bool cond, const char* what, int line)
{
    if (!cond)
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s\n", __FILE__, line, what);
        ++g_failures;
    }
}
#define CHECK(c) Check(static_cast<bool>(c), #c, __LINE__)

struct RunResult
{
    bool ok = false;
    ErrorCode err = ErrorCode::Ok;
    char text[256] = {};
    u64 used = 0;
};

// Run `src` in a fresh 256 KiB arena (the per-tab size) and report the
// stringified completion value and the arena bytes in use afterwards.
RunResult Run(const char* src)
{
    RunResult out;
    Arena arena(g_buf, kArenaBytes);
    char conBuf[64] = {};
    ConsoleBuf con{conBuf, sizeof(conBuf), 0};
    Interp I(arena, con);
    I.global = EnvNew(arena, nullptr);
    I.stepBudget = 200'000'000;
    I.maxDepth = kMaxCallDepth;
    I.depth = 0;
    I.flow = Flow::Normal;
    I.returnValue = JsValue::Undefined();
    I.hasPendingThrow = false;
    I.pendingThrow = JsValue::Undefined();
    if (!I.global || !InstallBuiltins(I))
        return out;
    TokenStream lx = Lex(src, static_cast<u32>(core::StrLen(src)), arena);
    if (!lx.ok)
        return out;
    ParseResult pr = Parse(lx, arena);
    if (!pr.ok || !pr.program)
        return out;
    Result<JsValue> r = EvalStmt(I, pr.program, I.global);
    out.used = arena.Used();
    if (!r.has_value())
    {
        out.err = r.error();
        return out;
    }
    out.ok = true;
    u32 n = ValueToChars(r.value(), out.text, sizeof(out.text) - 1);
    out.text[n] = '\0';
    return out;
}

void ExpectText(const char* label, const char* src, const char* want)
{
    RunResult r = Run(src);
    if (!r.ok)
    {
        std::fprintf(stderr, "FAIL %s: eval error %u\n", label, static_cast<unsigned>(r.err));
        ++g_failures;
        return;
    }
    if (!core::StrEqual(r.text, want))
    {
        std::fprintf(stderr, "FAIL %s: got \"%s\" want \"%s\"\n", label, r.text, want);
        ++g_failures;
    }
}

// A function whose every call makes an Env, strings, an object and an array.
const char kPure[] =
    "function pure(i){ var s='item-'+i; var o={a:s,b:[i,i+1]}; var t=o.a+o.b[1]; return t.length+i; }\n";
// 400 calls of it: enough to overwrite released memory if anything dangles.
const char kChurn[] = "var q=0; while(q<400){ pure(q); q=q+1; }\n";

void TestBounded()
{
    char src[512];
    u64 expect = 0;
    for (int i = 0; i < 20000; ++i)
    {
        char tmp[32];
        const int len = std::snprintf(tmp, sizeof(tmp), "item-%d%d", i, i + 1);
        expect += static_cast<u64>(len) + static_cast<u64>(i);
    }
    std::snprintf(src, sizeof(src), "%svar n=0,i=0; while(i<20000){ n=n+pure(i); i=i+1; } n", kPure);
    RunResult big = Run(src);
    CHECK(big.ok);
    if (big.ok)
    {
        char want[32];
        std::snprintf(want, sizeof(want), "%llu", static_cast<unsigned long long>(expect));
        CHECK(core::StrEqual(big.text, want));
    }
    std::snprintf(src, sizeof(src), "%svar n=0,i=0; while(i<200){ n=n+pure(i); i=i+1; } n", kPure);
    RunResult small = Run(src);
    CHECK(small.ok);
    // Flat: 100x the calls must not grow the arena.
    CHECK(big.used <= small.used + 512); // the two sources differ only in a few literal bytes
    CHECK(big.used < kArenaBytes / 2);

    // Recursion: every frame's scope closes; usage stays flat across repeats.
    RunResult f1 = Run("function fib(n){ return n<2 ? n : fib(n-1)+fib(n-2); } var k=0,s=0; while(k<4){ s=s+fib(12); "
                       "k=k+1; } s");
    RunResult f2 = Run("function fib(n){ return n<2 ? n : fib(n-1)+fib(n-2); } var k=0,s=0; while(k<40){ s=s+fib(12); "
                       "k=k+1; } s");
    CHECK(f1.ok && f2.ok);
    CHECK(f2.ok && core::StrEqual(f2.text, "5760"));
    CHECK(f2.used <= f1.used + 64);

    // Methods and constructors on an old receiver that only touch numbers.
    RunResult m = Run("function C(){ this.n=0; } C.prototype.inc=function(d){ var t='x'+d; this.n=this.n+t.length; "
                      "return this.n; }; var c=new C(); var i=0; while(i<20000){ c.inc(i); i=i+1; } c.n");
    CHECK(m.ok);
    if (m.ok)
        CHECK(m.used < kArenaBytes / 2);
}

void TestEscapes()
{
    char src[1024];
    auto Build = [&](const char* decls, const char* use, const char* tail)
    { std::snprintf(src, sizeof(src), "%s%s%s%s%s", kPure, decls, use, kChurn, tail); };

    // Returned string is moved out of the released scope.
    Build("function mk(i){ return 'k'+i+'-'+(i*2); } var last='';", "var j=0; while(j<3000){ last=mk(j); j=j+1; }\n",
          "last");
    ExpectText("returned string", src, "k2999-5998");

    // Returned object (scope kept) and its nested array / string.
    Build("function mkObj(i){ return {id:i, tag:'t'+i, list:[i,'s'+i]}; } var r;", "r=mkObj(7);\n",
          "r.id+r.tag+r.list[1]");
    ExpectText("returned object", src, "7t7s7");

    // Closure counter: the captured Env outlives the call that made it.
    Build("function counter(){ var c=0; return function(){ c=c+1; return c; }; } var a=counter();", "a(); a();\n",
          "a()");
    ExpectText("closure", src, "3");

    // Store into a global from inside a call.
    Build("var g; function setG(i){ g='g'+i; }", "setG(49);\n", "g");
    ExpectText("global store", src, "g49");

    // Store into an outer object: existing key, new key, nested object.
    Build("var box={}; function put(i){ box.v='v'+i; box['k'+i]=i; box.n={z:'z'+i}; }", "put(5);\n",
          "box.v+box.k5+box.n.z");
    ExpectText("outer object", src, "v55z5");

    // Push / unshift into an outer array.
    Build("var arr=[]; function add(i){ arr.push('e'+i); arr.unshift('u'+i); }", "add(1); add(2);\n", "arr.join(',')");
    ExpectText("outer array", src, "u2,u1,e1,e2");

    // `this` mutation through a constructor and a method.
    Build("function P(x){ this.name='n'+x; } P.prototype.tag=function(y){ this.t='t'+y; }; var p=new P(5);",
          "p.tag(9);\n", "p.name+p.t");
    ExpectText("this store", src, "n5t9");

    // [[Prototype]] link installed from inside a call.
    Build("var box={}; function sp(){ var p={m:function(){ return 'pm'; }}; Object.setPrototypeOf(box,p); }", "sp();\n",
          "box.m()");
    ExpectText("setPrototypeOf", src, "pm");
    Build("var box={}; function sp2(){ var p={m:function(){ return 'pq'; }}; box.__proto__=p; }", "sp2();\n",
          "box.m()");
    ExpectText("__proto__ store", src, "pq");

    // Property added to a function object.
    Build("function f2(){} function addp(){ f2.extra={z:'zz'}; }", "addp();\n", "f2.extra.z");
    ExpectText("function property", src, "zz");

    // Accessor defined on an outer object from inside a call.
    Build("var o2={}; function acc(){ var v='acc'; Object.defineProperty(o2,'p',{get:function(){ return v; }}); }",
          "acc();\n", "o2.p");
    ExpectText("accessor", src, "acc");

    // Thrown object escapes the call as the exception value.
    Build("function th(i){ throw {m:'bad'+i}; } var msg='';", "try { th(3); } catch(e) { msg=e.m; }\n", "msg");
    ExpectText("thrown", src, "bad3");

    // Nested calls: the inner call stores into the outer call's own array.
    Build("function inner(a,i){ a.push('i'+i); } function outer(n){ var a=[]; var k=0; while(k<n){ inner(a,k); "
          "k=k+1; } return a.join('+'); }",
          "var res=outer(4);\n", "res");
    ExpectText("nested", src, "i0+i1+i2+i3");

    // Error unwinding through scopes keeps the nesting consistent.
    Build("function boom(i){ var t='x'+i; throw new Error('e'+t); } function mid(i){ var u='y'+i; boom(i); } "
          "var caught=0;",
          "var z=0; while(z<8){ try { mid(z); } catch(e) { caught=caught+1; } z=z+1; }\n", "caught");
    ExpectText("unwind", src, "8");

    // Array.map callback (native re-entry into a scoped call) with escapes.
    Build("var out=[1,2,3].map(function(x){ var s='m'+x; return s; });", "", "out.join('')");
    ExpectText("map callback", src, "m1m2m3");
}

// A Pin() taken in the middle of a call (first RegExp scratch, frame-stack
// growth past 128 frames) lands between the result and the allocations made
// after it. The result must still keep its property tables and strings.
void TestMidCallPin()
{
    char src[1024];
    auto Build = [&](const char* decls, const char* use, const char* tail)
    { std::snprintf(src, sizeof(src), "%s%s%s%s%s", kPure, decls, use, kChurn, tail); };

    // Result object allocated first, first-ever regex pins, then properties are written.
    Build("function mk(n){ var o={}; /a/.test('a'); o.s='x'+n; o.t='y'+n; o.u=[n,'z'+n]; return o; } var r;",
          "r=mk(5);\n", "r.s+r.t+r.u[1]");
    ExpectText("pin mid-call object", src, "x5y5z5");

    // Returned closure: the function and its Env sit below the pin, the Env's slots above.
    Build("function mkf(n){ var f=function(){ return v+w; }; /a/.test('a'); var v='p'+n; var w='q'+n; return f; } "
          "var r;",
          "r=mkf(3);\n", "r()");
    ExpectText("pin mid-call closure", src, "p3q3");

    // Deep recursion inside the call grows the frame stack past one chunk.
    Build("function deep(n){ return n>0 ? deep(n-1) : 0; } "
          "function mkd(n){ var o={}; deep(70); o.s='x'+n; o.t='y'+n; return o; } var r;",
          "r=mkd(8);\n", "r.s+r.t");
    ExpectText("pin deep recursion", src, "x8y8");

    // More than 64 pushed arguments inside the call grow the argument stack.
    Build("function cnt(a){ return a; } "
          "function mka(n){ var o={}; "
          "cnt(0,1,2,3,4,5,6,7,8,9,0,1,2,3,4,5,6,7,8,9,0,1,2,3,4,5,6,7,8,9,0,1,2,3,4,5,6,7,8,9,"
          "0,1,2,3,4,5,6,7,8,9,0,1,2,3,4,5,6,7,8,9,0,1,2,3,4,5,6,7,8,9,0,1,2,3,4,5,6,7,8,9); "
          "o.s='x'+n; return o; } var r;",
          "r=mka(4);\n", "r.s");
    ExpectText("pin arg stack", src, "x4");
}

} // namespace

// `s += x` statements append in place (JsOwnedStr in object.h). The text has to
// survive the call and loop scopes the appends run in, a copy taken on the way
// must keep its own text, and the total stays linear.
void TestAppendInPlace()
{
    char src[1024];
    std::snprintf(src, sizeof(src),
                  "%svar s=''; function grow(i){ s += 'r' + i; s += ';'; } var i=0;"
                  "while(i<300){ grow(i); pure(i); i=i+1; } %s s.length+':'+s.slice(0,8)+':'+s.slice(-5)",
                  kPure, kChurn);
    ExpectText("append from calls", src, "1390:r0;r1;r2:r299;");
    std::snprintf(src, sizeof(src),
                  "%svar s='', snaps=[]; function grow(i){ s += 'x'; if (i%%50===0) snaps.push(s); } var i=0;"
                  "while(i<200){ grow(i); pure(i); i=i+1; } %s snaps.map(function(t){ return t.length }).join()",
                  kPure, kChurn);
    ExpectText("copies taken between appends", src, "1,51,101,151");
    std::snprintf(src, sizeof(src),
                  "%sfunction build(n){ var t=''; for (var j=0;j<n;j++) { t += j; t += ','; } return t; }"
                  "var a=build(30), b=build(5); %s a.length+':'+b",
                  kPure, kChurn);
    ExpectText("a builder returns its text", src, "80:0,1,2,3,4,");
    RunResult big = Run("var s=''; var i=0; while(i<2000){ s += 'abcdefghij'; i=i+1; } s.length");
    CHECK(big.ok && core::StrEqual(big.text, "20000"));
    CHECK(big.used < kArenaBytes * 3 / 4); // copying every time needs 20 MB
}

int main()
{
    TestBounded();
    TestEscapes();
    TestMidCallPin();
    TestAppendInPlace();
    if (g_failures)
    {
        std::fprintf(stderr, "test_web_js_scoped_arena: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_web_js_scoped_arena: PASS\n");
    return 0;
}
