/*
 * Hosted test for the DP-13 follow-up: per-iteration arena scopes for loop bodies
 * and arena-scoped CallFunction (builtin callbacks such as map/forEach).
 *
 *   bounded : 20000 / 200000 iterations of a temporary-heavy loop body fit a
 *             256 KiB arena and keep the arena high-water mark (Arena::Peak())
 *             small; they exhaust the arena when loop bodies and builtin
 *             callbacks are not scoped.
 *   escape  : values that escape an iteration (labelled break/continue, thrown
 *             objects, closures, stores into outer containers) stay valid after
 *             later iterations reuse the released memory (this target compiles
 *             with DUETOS_JS_ARENA_POISON_RELEASE, so released bytes are 0xDD).
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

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
    u64 peak = 0;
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
    out.peak = arena.Peak();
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


void Expect(const char* label, const char* src, const char* want)
{
    ExpectText(label, src, want);
}

// Heavy churn run between building retained state and reading it back, so a
// wrongly released range is overwritten by different data.
const char kHeavy[] = "for(var hk=0;hk<400;hk++){ [hk,hk+1,'h'+hk].map(function(x){ return [x,'z'+x]; }); }\n";

void TestBounded()
{
    RunResult a = Run("var s=0,i=0; while(i<20000){ s+=[1,2,3].map(function(x){return x*2;})[1]; i++; } s");
    CHECK(a.ok);
    if (a.ok)
        CHECK(core::StrEqual(a.text, "80000"));

    RunResult b =
        Run("var bad=0; for(var i=0;i<200000;i++){ if([1,2,3].map(function(x){return x*2;})[2]!==6) bad=1; } bad");
    CHECK(b.ok);
    if (b.ok)
    {
        CHECK(core::StrEqual(b.text, "0"));
        // Baseline (lexer + AST + builtins incl. Promise) is ~66 KiB; unscoped, 200000 iterations would be MiB.
        CHECK(b.peak < 72 * 1024);
    }

    // Straight-line loop-body temporaries (no callbacks at all).
    // `let t` and anonymous `[i,i+1]` are loop-body-local temporaries (`var t`
    // hoists to the enclosing var scope so its last value escapes the loop and
    // is pinned in TestVarScoping).
    RunResult c = Run("var n=0; for(var i=0;i<100000;i++){ let t=[i,i+1]; n+=t.length; } n");
    CHECK(c.ok);
    if (c.ok)
    {
        CHECK(core::StrEqual(c.text, "200000"));
        CHECK(c.peak < 64 * 1024);
    }

    RunResult cAnon = Run("var n=0; for(var i=0;i<100000;i++){ n+=[i,i+1].length; } n");
    CHECK(cAnon.ok);
    if (cAnon.ok)
    {
        CHECK(core::StrEqual(cAnon.text, "200000"));
        CHECK(cAnon.peak < 64 * 1024);
    }

    // Per-iteration lexical `for (let ...)` env stays bounded when no closure escapes.
    RunResult cLet = Run("var n=0; for(let i=0;i<100000;i++){ let t=[i,i+1]; n+=t.length; } n");
    CHECK(cLet.ok);
    if (cLet.ok)
    {
        CHECK(core::StrEqual(cLet.text, "200000"));
        CHECK(cLet.peak < 72 * 1024);
    }

    // Unchanged pointer-bearing `for (let ...)` binding skips DP-13 write barrier in EnvCopyValues.
    RunResult cLetPtr = Run("var n=0; for(let i=0,tag='p'+1;i<50000;i++){ let t=[tag,i]; n+=t.length; } n");
    CHECK(cLetPtr.ok);
    if (cLetPtr.ok)
    {
        CHECK(core::StrEqual(cLetPtr.text, "100000"));
        CHECK(cLetPtr.peak < 72 * 1024);
    }

    // Array.prototype.sort with an allocating comparator (including string-returning
    // comparator whose result is consumed by ToNumber inside a comparison-level scope)
    // reclaims per-comparison temporaries inside the 256 KiB arena.
    RunResult cSort = Run("var a=[]; for(var i=120;i>0;i--){ a.push(i); }"
                          "a.sort(function(x,y){ var tag='cmp:'+x+':'+y; var box=[tag,x,y]; return box[1]-box[2]; });"
                          "a[0]+':'+a[119]+':'+a.length");
    CHECK(cSort.ok);
    if (cSort.ok)
    {
        CHECK(core::StrEqual(cSort.text, "1:120:120"));
        CHECK(cSort.peak < 128 * 1024);
    }

    RunResult cSortStr = Run("var a=[]; for(var i=120;i>0;i--){ a.push(i); }"
                             "a.sort(function(x,y){ return '   '+(x-y)+'   '; });"
                             "a[0]+':'+a[119]+':'+a.length");
    CHECK(cSortStr.ok);
    if (cSortStr.ok)
    {
        CHECK(core::StrEqual(cSortStr.text, "1:120:120"));
        CHECK(cSortStr.peak < 128 * 1024);
    }

    RunResult d =
        Run("var s=0; for(var k=0;k<3000;k++){ for(var x of [1,2,3]){ s+=[x].map(function(y){return y;})[0]; } } s");
    CHECK(d.ok);
    if (d.ok)
        CHECK(core::StrEqual(d.text, "18000"));

    RunResult e = Run("var o={a:1,b:2,c:3}; var s=0; for(var k=0;k<5000;k++){ for(let q in o){ s+=o[q]; } } s");
    CHECK(e.ok);
    if (e.ok)
        CHECK(core::StrEqual(e.text, "30000"));
}

void TestEscapes()
{
    char src[1024];
    auto Build = [&](const char* a, const char* b) { std::snprintf(src, sizeof(src), "%s%s%s", a, kHeavy, b); };

    Build("var r=[];o:for(var i=0;i<5;i++){for(var j=0;j<5;j++){r.push([i,j]);if(j===2)continue o;if(i===3)break o;}}",
          "r.length+':'+r[r.length-1][0]+r[r.length-1][1]");
    Expect("labelled break/continue", src, "10:30");

    Build("var e2=[];for(var i=0;i<20;i++){try{[1].forEach(function(){throw {v:'t'+i};});}catch(e){e2.push(e);}}",
          "e2[19].v+e2[0].v");
    Expect("throw from scoped callback", src, "t19t0");

    Build("var fs=[];for(let i=0;i<30;i++){fs.push(function(){return 'L'+i;});}"
          "var o={a:1,b:2},ks='';for(var k in o){ks=ks+k;}"
          "var d=0;do{d++;}while(d<1000);"
          "var sw='';for(var n=0;n<3;n++){switch(n){case 1:sw=sw+'one';break;"
          "default:sw=sw+[n].map(function(x){return 'd'+x;})[0];}}",
          "fs.length+':'+fs[0]()+':'+fs[29]()+':'+ks+d+sw");
    // Each let-loop closure captures its own per-iteration binding and survives
    // subsequent churn under DUETOS_JS_ARENA_POISON_RELEASE.
    Expect("for-in / do-while / switch / for-let", src, "30:L0:L29:ab1000d0oned2");

    Build("var outer={};[1,2,3].forEach(function(x){outer['k'+x]=[x];});", "outer.k3[0]+outer.k1[0]");
    Expect("callback store into outer container", src, "4");

    Build("var last='';for(var i=0;i<300;i++){ last='k'+i; }", "last");
    Expect("string stored into outer var", src, "k299");

    Build("var keep=[];for(var i=0;i<50;i++){ var o={n:i,s:'v'+i}; if(i%10===0) keep.push(o); }",
          "keep.length+keep[3].s+keep[4].n");
    Expect("object kept in outer array", src, "5v3040");

    Build("function f(){ for(var i=0;i<10;i++){ var o={id:'r'+i}; if(i===6) return o; } } var got=f();", "got.id");
    Expect("return from loop body", src, "r6");

    Build("var s='';for(var x of ['a','b','c']){ var t=x+x; s+=t; }", "s");
    Expect("for-of strings", src, "aabbcc");

    Build("var fs=[];for(var i=0;i<5;i++){ (function(j){ fs.push(function(){ return 'c'+j; }); })(i); }",
          "fs[0]()+fs[4]()");
    Expect("closure per iteration", src, "c0c4");
}

void TestVarScoping()
{
    char src[1024];
    auto Build = [&](const char* a, const char* b) { std::snprintf(src, sizeof(src), "%s%s%s", a, kHeavy, b); };

    // Block-declared var is visible after the block.
    Expect("var in block", "{ var b = 1; } b", "1");

    // Loop-body var escapes the loop and survives arena churn (DP-13 write barrier).
    Build("for (var i = 0; i < 3; i++) { var t = [i, i + 1]; }", "i + ':' + t[0] + ':' + t[1]");
    Expect("var in for body survives churn", src, "3:2:3");

    // Unreached branch still hoists var to undefined, shadowing an outer sentinel.
    Expect("hoisted unreached var shadows outer",
           "var h = 'outer'; function f() { var before = h; if (false) { var h = 99; } "
           "return (before === undefined) + ':' + (h === undefined); } f() + ':' + h",
           "true:true:outer");

    // Function-scoped hoisting shadows outer sentinel and does not leak to global.
    Expect("var hoisted in function shadows outer",
           "var x = 'outer'; function f() { var before = x; { var x = 7; } return [before === undefined, x]; }"
           "var r = f(); r.join(',') + ':' + x",
           "true,7:outer");

    // Annex B.3.5: initialized `var` and `for (var ... of/in ...)` inside `catch (e)`
    // assign to the catch parameter rather than bypassing it to outer `var e`.
    Expect("var inside catch assigns catch binding",
           "var e = 'outer', inside = ''; try { throw 'caught'; } catch (e) { var e = 'assigned'; inside = e; } "
           "inside + ':' + e",
           "assigned:outer");
    Expect("for-of var inside catch assigns catch binding",
           "var e = 'outer', inside = ''; try { throw 'caught'; } catch (e) { for (var e of ['a', 'b']) {} inside = "
           "e; } inside + ':' + e",
           "b:outer");
    Expect("for-in var inside catch assigns catch binding",
           "var e = 'outer', inside = ''; try { throw 'caught'; } catch (e) { for (var e in { p: 1, q: 2 }) {} inside "
           "= e; } inside + ':' + e",
           "q:outer");

    // Parameter and prior var value are not clobbered by uninitialized `var`.
    Expect("var redecl preserves param and value",
           "function f(p) { var p; var a = 1; var a; return p + ':' + a; } f(5)", "5:1");

    // Hoisted function declaration vs `var` (uninitialized keeps fn; initialized overwrites).
    Expect("var vs hoisted function",
           "function f1() { function g() { return 1; } var g; return g(); }"
           "function f2() { function g() { return 1; } var g = 2; return g; }"
           "f1() + ':' + f2()",
           "1:2");

    // Block-nested for-in / for-of `var` escapes block.
    Expect("for-in/of var inside block", "{ for (var k in { a: 1, b: 2 }) {} for (var v of [10, 20]) {} } k + ':' + v",
           "b:20");

    // Arrow function creates its own var scope.
    Expect("var in arrow does not leak",
           "var a = () => { { var inner = 42; } return inner; }; a() + ':' + typeof inner", "42:undefined");

    // `let` remains block-scoped.
    Expect("let stays block-scoped", "var y = 'outer'; { let y = 'inner'; } y", "outer");
}

void TestForLetPerIterationBindings()
{
    char src[1024];
    auto Build = [&](const char* a, const char* b) { std::snprintf(src, sizeof(src), "%s%s%s", a, kHeavy, b); };

    // Classic L0L1L2L3L4 closure capture across churn.
    Build("var fs = []; for (let i = 0; i < 5; i++) { fs.push(function() { return 'L' + i; }); }",
          "fs.map(function(f) { return f(); }).join('')");
    Expect("for-let L0..L4", src, "L0L1L2L3L4");

    // Body mutation updates the current iteration's binding; update runs in the next iteration's binding.
    Build("var fs = []; for (let i = 0; i < 6; i++) { fs.push(function() { return i; }); i += 2; }",
          "fs.map(function(f) { return f(); }).join(',')");
    Expect("for-let body mutation vs update", src, "2,5");

    // `continue` still advances into a fresh per-iteration binding.
    Expect("for-let continue",
           "var fs = []; for (let i = 0; i < 4; i++) { if (i === 1) continue; fs.push(function() { return i; }); }"
           "fs.map(function(f) { return f(); }).join(',')",
           "0,2,3");

    // Multiple lexical bindings in one header.
    Build("var fs = []; for (let i = 0, j = 10; i < 3; i++, j -= 2) { fs.push(function() { return i + ':' + j; }); }",
          "fs.map(function(f) { return f(); }).join('|')");
    Expect("for-let multi-var", src, "0:10|1:8|2:6");

    // Closure created in `init` keeps the initial binding (0), separate from iteration bindings.
    Expect(
        "for-let init closure",
        "var fs = [], initFn;"
        "for (let i = 0, f0 = (initFn = function() { return i; }); i < 3; i++) { fs.push(function() { return i; }); }"
        "initFn() + ':' + fs.map(function(f) { return f(); }).join(',')",
        "0:0,1,2");

    // Pointer-bearing loop variable (string) stays live across iterations and churn under POISON_RELEASE.
    Build("var fs = []; for (let s = 'a'; s.length < 4; s += 'b') { fs.push(function() { return s; }); }",
          "fs.map(function(f) { return f(); }).join(',')");
    Expect("for-let pointer loop var", src, "a,ab,abb");

    // Nested `for (let ...)` loops.
    Expect("for-let nested",
           "var fs = []; for (let i = 0; i < 2; i++) { for (let j = 0; j < 2; j++) { fs.push(function() { return i + "
           "'' + j; }); } }"
           "fs.map(function(f) { return f(); }).join(',')",
           "00,01,10,11");

    // Classic `for (const ...)` stays lexically scoped without per-iteration cloning.
    Expect("for-const single lexical scope", "var s = 0; for (const k = 3; s < 9; ) { s += k; } s + ':' + typeof k",
           "9:undefined");
}

void TestArraySort()
{
    char src[1024];
    auto Build = [&](const char* a, const char* b) { std::snprintf(src, sizeof(src), "%s%s%s", a, kHeavy, b); };

    // Allocating comparator over >32 elements (exercises arena-backed merge scratch + EndCallScope).
    Build("var a = []; for (var i = 40; i > 0; i--) a.push({ v: i, s: 'k' + i });"
          "var ret = a.sort(function(x, y) { var tmp = [x.s + ':' + y.s, { d: x.v - y.v }]; return tmp[1].d; });",
          "(ret === a) + ':' + a[0].s + ':' + a[19].s + ':' + a[39].s");
    Expect("Array.sort allocating comparator", src, "true:k1:k20:k40");

    // Default lexicographical UTF-16 code-unit sort (numbers stringify; astral < U+FFFF in UTF-16).
    Expect("Array.sort default UTF-16",
           "var a = [10, 2, 1, 20]; a.sort(); var b = ['\\uFFFF', '\\u{10000}', 'a']; b.sort();"
           "a.join(',') + '|' + (b[0] === 'a') + ',' + (b[1] === '\\u{10000}') + ',' + (b[2] === '\\uFFFF')",
           "1,10,2,20|true,true,true");

    // `undefined` elements sort to the end without calling comparator.
    Expect("Array.sort undefined to end",
           "var sawUndef = false; var a = [3, undefined, 1, undefined, 2];"
           "a.sort(function(x, y) { if (x === undefined || y === undefined) sawUndef = true; return x - y; });"
           "sawUndef + ':' + a.length + ':' + a[0] + ',' + a[1] + ',' + a[2] + ',' + a[3] + ',' + a[4]",
           "false:5:1,2,3,undefined,undefined");

    // Stability across >32 elements with duplicate keys + float/NaN/-0/Infinity comparator returns.
    Expect("Array.sort stable + float/NaN/-0/Inf",
           "var a = []; for (var i = 0; i < 40; i++) a.push({ k: i % 4, id: i });"
           "a.sort(function(x, y) { if (x.k === y.k) return (x.id % 2 === 0) ? -0.0 : NaN; "
           "return x.k < y.k ? (x.k === 0 ? -Infinity : -0.5) : (y.k === 0 ? Infinity : 0.5); });"
           "var ok = true; for (var i = 1; i < a.length; i++) { if (a[i].k < a[i-1].k || (a[i].k === a[i-1].k && "
           "a[i].id < a[i-1].id)) ok = false; }"
           "ok + ':' + a[0].id + ':' + a[9].id + ':' + a[10].id",
           "true:0:36:1");

    // Error handling: non-callable comparator, frozen array, throwing comparator.
    Expect("Array.sort error cases",
           "var r = [];"
           "try { [2, 1].sort(42); r.push('no'); } catch (e) { r.push(e.name); }"
           "try { Object.freeze([2, 1]).sort(); r.push('no'); } catch (e) { r.push(e.name); }"
           "try { [2, 1].sort(function() { throw 'boom'; }); r.push('no'); } catch (e) { r.push(e); }"
           "r.join(',')",
           "TypeError,TypeError,boom");
}

} // namespace

// Map and Set store what a call hands them (collections.cpp): keys, values and
// replaced tables must outlive the scopes they were made in (released memory
// reads as 0xDD in this build), and a collection that stays local is released.
void TestCollectionsKeep()
{
    const char* churn = "function pure(i){ var s='item-'+i; var o={a:s,b:[i,i+1]}; return (o.a+o.b[1]).length; }"
                        "function churn(){ var q=0; while(q<400){ pure(q); q=q+1; } }";
    std::string src = std::string(churn) +
                      "var m=new Map(), s=new Set(); function put(i){ m.set('k'+i, 'v'+i); s.add('s'+i); pure(i); }"
                      "var i=0; while(i<100){ put(i); i=i+1; } churn(); var ok=0; i=0;"
                      "while(i<100){ if (m.get('k'+i)==='v'+i && s.has('s'+i)) ok=ok+1; i=i+1; }"
                      "ok+':'+m.size+':'+s.size";
    RunResult kept = Run(src.c_str());
    CHECK(kept.ok && core::StrEqual(kept.text, "100:100:100"));

    src = std::string(churn) + "var s=new Set(['a']); var it=s.values(); function more(i){ s.add('n'+i); pure(i); }"
                               "var i=0; while(i<100){ more(i); i=i+1; } churn(); var n=0, last=''; var r=it.next();"
                               "while(!r.done){ n=n+1; last=r.value; r=it.next(); } n+':'+last";
    RunResult iter = Run(src.c_str());
    CHECK(iter.ok && core::StrEqual(iter.text, "101:n99"));

    src = "function count(n){ var seen=new Set(); for (var j=0;j<n;j++) seen.add('w'+(j%7)); return seen.size; }"
          "var t=0, i=0; while(i<2000){ t=t+count(20); i=i+1; } t";
    RunResult local = Run(src.c_str());
    CHECK(local.ok && core::StrEqual(local.text, "14000"));
    CHECK(local.used < kArenaBytes / 2);

    // A map that grows until the arena is full: the table that could not be
    // replaced is reported as OutOfMemory (never caught), nothing is overrun.
    RunResult full =
        Run("var m=new Map(), s=new Set(); var i=0; try { while(true){ m.set(i, 'v'+i); s.add('k'+i); i=i+1; } }"
            "catch (e) { i=-1; } i");
    CHECK(!full.ok && full.err == ErrorCode::OutOfMemory);
}

int main()
{
    TestBounded();
    TestEscapes();
    TestVarScoping();
    TestForLetPerIterationBindings();
    TestArraySort();
    TestCollectionsKeep();
    if (g_failures)
    {
        std::fprintf(stderr, "test_web_js_arena_loop_scope: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_web_js_arena_loop_scope: PASS\n");
    return 0;
}
