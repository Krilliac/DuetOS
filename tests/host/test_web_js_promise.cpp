/*
 * Hosted unit test for kernel/web/js Promise + the microtask queue:
 *   1. JsEval end-of-script checkpoint (then callbacks run and their console
 *      output is captured).
 *   2. JsDomContext checkpoints: end of RunScript, after EVERY timer callback
 *      (macrotask ordering "S P1 T"), and after a host event dispatch.
 *   3. Promise.resolve / reject / all / race, then / catch / finally,
 *      thenable adoption, executor throw, chaining, queueMicrotask.
 *   4. A self-requeueing microtask chain ends with Timeout, not a hang.
 *   5. JsDomContextDispatchClick / DispatchKey run the listener's microtasks
 *      before they return (checked from C++, with no further script run).
 *   6. A job left queued by a faulting checkpoint is dropped when the tab's
 *      slot is reset (JsDomContextDestroy, or CreateForTab replacing the page).
 */

#include <cstdio>
#include <cstdlib>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/dom.h"
#include "web/html.h"
#include "web/js/engine.h"
#include "web/js_dom.h"
#include "web/priv_binding.h"

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch
namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64)
{
    std::fprintf(stderr, "FAIL: probe fired\n");
    std::exit(1);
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
namespace duetos::web::priv
{
bool PrivBindingInstall(duetos::web::js::Interp&, PrivBind*)
{
    return false;
}
} // namespace duetos::web::priv

namespace
{
using namespace duetos;
using namespace duetos::web;

int g_failures = 0;
alignas(16) u8 g_dom[256 * 1024];
alignas(16) u8 g_dom2[256 * 1024];
char g_console[4096];

void Check(bool cond, const char* name)
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL: %s\n", name);
        ++g_failures;
    }
}

bool Contains(const char* hay, const char* needle)
{
    const usize nl = duetos::core::StrLen(needle);
    for (usize i = 0; hay[i] != 0; ++i)
    {
        usize j = 0;
        while (j < nl && hay[i + j] == needle[j])
            ++j;
        if (j == nl)
            return true;
    }
    return false;
}

u32 Len(const char* s)
{
    return static_cast<u32>(duetos::core::StrLen(s));
}

// One-shot JsEval: the console text after the end-of-script checkpoint.
bool EvalConsole(const char* src, char* out, u32 cap)
{
    js::JsValue v = js::JsValue::Undefined();
    duetos::core::Result<void> r = js::JsEval(src, Len(src), &v, out, cap);
    return static_cast<bool>(r);
}

void ExpectEval(const char* src, const char* want)
{
    char con[512] = {};
    const bool ok = EvalConsole(src, con, sizeof(con));
    if (!ok || !Contains(con, want))
    {
        std::fprintf(stderr, "FAIL: JsEval(%s): ok=%d console=\"%s\" want \"%s\"\n", src, ok ? 1 : 0, con, want);
        ++g_failures;
    }
}

// Run `script` in a live context, advance the clock by `advanceMs` (pump), run
// a closing script that prints "<" + log + ">", and check it.
void ExpectLog(const char* script, unsigned advanceMs, const char* want)
{
    Arena dom(g_dom, sizeof(g_dom));
    const char* html = "<p id=a>0</p>";
    Node* doc = ParseHtml(html, Len(html), dom);
    g_console[0] = '\0';
    JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
    if (ctx == nullptr)
    {
        std::fprintf(stderr, "FAIL: context create (%s)\n", script);
        ++g_failures;
        return;
    }
    JsDomContextSetClock(ctx, 1000);
    const bool ran = static_cast<bool>(JsDomContextRunScript(ctx, script, Len(script)));
    if (advanceMs != 0)
        (void)JsDomContextRunTimers(ctx, 1000 + advanceMs);
    const char* closer = "console.log('<' + log + '>');";
    (void)JsDomContextRunScript(ctx, closer, Len(closer));
    char needle[160] = {};
    std::snprintf(needle, sizeof(needle), "<%s>", want);
    if (!ran || !Contains(g_console, needle))
    {
        std::fprintf(stderr, "FAIL: script \"%s\": ran=%d console=\"%s\" want %s\n", script, ran ? 1 : 0, g_console,
                     needle);
        ++g_failures;
    }
    JsDomContextDestroy(ctx);
}

// The element whose id attribute is `id` (pre-order walk), or nullptr.
Node* FindId(Node* n, const char* id)
{
    for (; n != nullptr; n = n->nextSibling)
    {
        if (n->kind == NodeKind::Element)
        {
            const char* v = n->GetAttr("id");
            if (v != nullptr && duetos::core::StrEqual(v, id))
                return n;
        }
        if (Node* hit = FindId(n->firstChild, id))
            return hit;
    }
    return nullptr;
}

bool AttrIs(const Node* n, const char* name, const char* want)
{
    const char* v = n ? n->GetAttr(name) : nullptr;
    return v != nullptr && duetos::core::StrEqual(v, want);
}

// 5. A host event dispatch is a microtask checkpoint: the jobs a listener
// queues have run by the time JsDomContextDispatch* returns. Checked from C++
// before any further script runs (a closing script would drain them itself).
void TestDispatchCheckpoint()
{
    Arena dom(g_dom, sizeof(g_dom));
    const char* html = "<p id=a>0</p>";
    Node* doc = ParseHtml(html, Len(html), dom);
    g_console[0] = '\0';
    JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
    if (ctx == nullptr)
    {
        Check(false, "dispatch checkpoint: context create");
        return;
    }
    const char* setup = "var el = document.getElementById('a');"
                        "el.addEventListener('click', function(){"
                        "  el.setAttribute('data-sync', '1');"
                        "  Promise.resolve('click').then(function(v){ el.setAttribute('data-mt', v); });"
                        "});"
                        "el.addEventListener('keydown', function(e){"
                        "  var k = e.key;"
                        "  queueMicrotask(function(){ el.setAttribute('data-key', k); });"
                        "});";
    Check(static_cast<bool>(JsDomContextRunScript(ctx, setup, Len(setup))), "dispatch checkpoint: setup script ran");
    Node* a = FindId(doc, "a");
    Check(a != nullptr, "dispatch checkpoint: #a found");
    Check(a != nullptr && a->GetAttr("data-mt") == nullptr, "dispatch checkpoint: no job ran before the click");

    (void)JsDomContextDispatchClick(ctx, a);
    Check(AttrIs(a, "data-sync", "1"), "dispatch checkpoint: click listener ran");
    Check(AttrIs(a, "data-mt", "click"), "dispatch checkpoint: then() ran before JsDomContextDispatchClick returned");

    (void)JsDomContextDispatchKey(ctx, a, "keydown", "q", 81);
    Check(AttrIs(a, "data-key", "q"),
          "dispatch checkpoint: queueMicrotask job ran before JsDomContextDispatchKey returned");
    JsDomContextDestroy(ctx);
}

// 6. A faulting checkpoint keeps the rest of the queue for the next one (the
// first job spins to Timeout, so the second stays queued). Resetting the tab's
// slot must drop that queue: the new page's first checkpoint must not run a
// job whose closure, promise and queue node live in the old page's arena.
// The stale job writes through a function-local wrapper of the OLD page's #a,
// so it would show up on the old node if it ran.
void TestResetDropsQueue(bool destroyFirst)
{
    const char* label = destroyFirst ? "reset (Destroy then Create)" : "reset (CreateForTab replaces the page)";
    constexpr u32 kTab = 7;
    const char* html = "<p id=a>0</p>";
    Arena dom1(g_dom, sizeof(g_dom));
    Node* doc1 = ParseHtml(html, Len(html), dom1);
    g_console[0] = '\0';
    JsDomContext* c1 = JsDomContextCreateForTab(kTab, doc1, dom1, g_console, sizeof(g_console));
    if (c1 == nullptr)
    {
        Check(false, "reset: first context create");
        return;
    }
    // Leading padding keeps the new page's (short) script allocations inside
    // this script's token area, away from the stale job's closure.
    const char* s1 = "var p0=0,p1=1,p2=2,p3=3,p4=4,p5=5,p6=6,p7=7,p8=8,p9=9,q0=0,q1=1,q2=2,q3=3,q4=4,q5=5;"
                     "var r0=0,r1=1,r2=2,r3=3,r4=4,r5=5,r6=6,r7=7,r8=8,r9=9,t0=0,t1=1,t2=2,t3=3,t4=4,t5=5;"
                     "(function(){"
                     "  var mine = document.getElementById('a');"
                     "  Promise.resolve().then(function(){ for(;;){} });"
                     "  Promise.resolve().then(function(){ mine.setAttribute('data-stale', '1'); });"
                     "})();";
    const bool ran1 = static_cast<bool>(JsDomContextRunScript(c1, s1, Len(s1)));
    Node* a1 = FindId(doc1, "a");
    const u32 pending1 = JsDomContextPendingMicrotasks(c1);
    if (ran1 || pending1 != 1 || a1 == nullptr || a1->GetAttr("data-stale") != nullptr)
    {
        std::fprintf(stderr, "FAIL: %s: setup (ran=%d pending=%u, want a Timeout with the second job still queued)\n",
                     label, ran1 ? 1 : 0, pending1);
        ++g_failures;
        JsDomContextDestroy(c1);
        return;
    }
    if (destroyFirst)
        JsDomContextDestroy(c1);

    Arena dom2(g_dom2, sizeof(g_dom2));
    Node* doc2 = ParseHtml(html, Len(html), dom2);
    JsDomContext* c2 = JsDomContextCreateForTab(kTab, doc2, dom2, g_console, sizeof(g_console));
    if (c2 == nullptr)
    {
        std::fprintf(stderr, "FAIL: %s: second context create\n", label);
        ++g_failures;
        return;
    }
    const u32 pending2 = JsDomContextPendingMicrotasks(c2);
    if (pending2 != 0)
    {
        std::fprintf(stderr, "FAIL: %s: the new page starts with %u queued job(s) from the old page\n", label,
                     pending2);
        ++g_failures;
        // Running a checkpoint now would execute a job whose memory belongs to the old page.
        JsDomContextDestroy(c2);
        return;
    }
    const char* s2 = "var z=1;";
    const bool ran2 = static_cast<bool>(JsDomContextRunScript(c2, s2, Len(s2)));
    Node* a2 = FindId(doc2, "a");
    if (!ran2 || a1->GetAttr("data-stale") != nullptr || (a2 != nullptr && a2->GetAttr("data-stale") != nullptr))
    {
        std::fprintf(stderr, "FAIL: %s: the old page's queued job ran in the new page (ran=%d)\n", label, ran2 ? 1 : 0);
        ++g_failures;
    }
    JsDomContextDestroy(c2);
}
} // namespace

int main()
{
    // 1. JsEval end-of-script checkpoint.
    ExpectEval("Promise.resolve(7).then(function(v){ console.log('got' + v); });", "got7");
    ExpectEval("console.log(typeof Promise, typeof queueMicrotask, Promise.resolve(1) instanceof Promise);",
               "function function true");

    // 2. The ordering the HTML event loop guarantees: sync, then microtask, then timer.
    ExpectLog("var log=''; setTimeout(function(){ log+='T'; }, 0);"
              "Promise.resolve(1).then(function(v){ log+='P'+v; }); log+='S';",
              5, "SP1T");
    // A microtask checkpoint runs after EACH timer callback, before the next timer.
    ExpectLog("var log=''; setTimeout(function(){ log+='A'; Promise.resolve().then(function(){ log+='a'; }); }, 1);"
              "setTimeout(function(){ log+='B'; }, 1);",
              5, "AaB");
    // queueMicrotask and reaction FIFO order.
    ExpectLog("var log=''; Promise.resolve().then(function(){ log+='1'; });"
              "queueMicrotask(function(){ log+='2'; }); Promise.resolve().then(function(){ log+='3'; });",
              0, "123");

    // 3. then / catch / finally, chaining and rejection.
    ExpectLog("var log=''; Promise.reject(new Error('x')).catch(function(e){ log+=e.message; });", 0, "x");
    ExpectLog("var log=''; Promise.resolve(1).then(function(v){ return v + 1; }).then(function(v){ log+=v; });", 0,
              "2");
    ExpectLog("var log=''; Promise.resolve(1).then(function(){ throw new Error('boom'); })"
              ".then(function(){ log+='no'; }).catch(function(e){ log+=e.message; });",
              0, "boom");
    ExpectLog("var log=''; Promise.resolve(5).finally(function(){ log+='F'; }).then(function(v){ log+=v; });", 0, "F5");
    ExpectLog("var log=''; Promise.reject(3).finally(function(){ log+='F'; }).catch(function(v){ log+=v; });", 0, "F3");
    ExpectLog("var log=''; new Promise(function(){ throw new Error('ex'); }).catch(function(e){ log+=e.message; });", 0,
              "ex");
    ExpectLog("var log=''; new Promise(function(res, rej){ res(1); rej(2); res(3); })"
              ".then(function(v){ log+=v; }, function(){ log+='bad'; });",
              0, "1");
    // Resolving with a thenable adopts its state (extra ticks, same outcome).
    ExpectLog("var log=''; var th = { then: function(ok){ ok(9); } };"
              "Promise.resolve(th).then(function(v){ log+=v; });",
              0, "9");
    ExpectLog("var log=''; new Promise(function(r){ r(Promise.resolve(4)); }).then(function(v){ log+=v; });", 0, "4");
    // Settling later, from a timer.
    ExpectLog("var log=''; var go; var p = new Promise(function(r){ go = r; });"
              "p.then(function(v){ log+='got'+v; }); setTimeout(function(){ go(8); }, 2);",
              10, "got8");
    // A reaction created inside a called function survives the call's arena scope.
    ExpectLog("var log=''; var go; function g(p){ p.then(function(v){ log+='v'+v; }); }"
              "var p = new Promise(function(r){ go = r; }); g(p); go(5);",
              0, "v5");

    // Promise.all / race.
    ExpectLog("var log=''; Promise.all([1, Promise.resolve(2), new Promise(function(r){ r(3); })])"
              ".then(function(a){ log+=a.join(','); });",
              0, "1,2,3");
    ExpectLog("var log=''; Promise.all([]).then(function(a){ log+='e'+a.length; });", 0, "e0");
    ExpectLog("var log=''; Promise.all([Promise.resolve(1), Promise.reject('no'), Promise.resolve(3)])"
              ".then(function(){ log+='ok'; }, function(e){ log+=e; });",
              0, "no");
    ExpectLog("var log=''; Promise.race([new Promise(function(){}), Promise.resolve('w'), Promise.resolve('l')])"
              ".then(function(v){ log+=v; });",
              0, "w");

    // A non-function executor / receiver is a catchable TypeError.
    ExpectLog("var log=''; try { new Promise(5); } catch (e) { log+='T'; }", 0, "T");
    ExpectLog("var log=''; try { Promise.prototype.then.call({}, function(){}); } catch (e) { log+='T'; }", 0, "T");

    // 4. A self-requeueing chain is bounded by the step budget (Timeout), not the arena.
    {
        const char* src = "function f(){ Promise.resolve().then(f); } f();";
        char con[64] = {};
        js::EvalConfig cfg;
        cfg.stepBudget = 2000;
        js::JsValue v = js::JsValue::Undefined();
        duetos::core::Result<void> r = js::JsEval(src, Len(src), &v, con, sizeof(con), cfg);
        Check(!r && r.error() == duetos::core::ErrorCode::Timeout, "runaway microtask chain returns Timeout");
    }

    // 5. Host event dispatch checkpoint.
    TestDispatchCheckpoint();

    // 6. A slot reset drops the old page's pending jobs.
    TestResetDropsQueue(true);
    TestResetDropsQueue(false);

    if (g_failures != 0)
    {
        std::fprintf(stderr, "%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_web_js_promise: all checks passed\n");
    return 0;
}
