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
    RunResult c = Run("var n=0; for(var i=0;i<100000;i++){ var t=[i,i+1]; n+=t.length; } n");
    CHECK(c.ok);
    if (c.ok)
        CHECK(c.peak < 64 * 1024);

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
          "fs.length+fs[0]().charAt(0)+fs[29]().charAt(0)+ks+d+sw");
    // The let-loop closures escape the loop-body scope intact (callable after
    // the churn). Which binding each one sees is not pinned here: closures in
    // for(let ...) currently share one binding (a pre-existing engine bug,
    // tracked separately), so only their survival is checked.
    Expect("for-in / do-while / switch", src, "30LLab1000d0oned2");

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

} // namespace

int main()
{
    TestBounded();
    TestEscapes();
    if (g_failures)
    {
        std::fprintf(stderr, "test_web_js_arena_loop_scope: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_web_js_arena_loop_scope: PASS\n");
    return 0;
}
