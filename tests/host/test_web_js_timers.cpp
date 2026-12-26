/*
 * Hosted unit test for kernel/web/js_dom.cpp timers: setTimeout / setInterval /
 * clearTimeout / clearInterval driven by JsDomContextRunTimers (the browser
 * event loop's pump).
 *
 * Expected firing times follow the HTML timer model: a timer registered at
 * clock T with delay D is due at T + max(D, 1) (this engine's 1 ms floor);
 * setInterval re-arms from the pump time; a clear removes either kind.
 */

#include <cstdio>
#include <cstdlib>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/dom.h"
#include "web/html.h"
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
char g_console[1024];
char g_console2[4096];

void Check(bool cond, const char* name, unsigned a = 0, unsigned b = 0)
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL: %s (%u, %u)\n", name, a, b);
        ++g_failures;
    }
}

bool Eq(const char* a, const char* b)
{
    return duetos::core::StrEqual(a, b);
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

const char* TextOf(const Node* n)
{
    return (n != nullptr && n->firstChild != nullptr && n->firstChild->text != nullptr) ? n->firstChild->text : "";
}

const Node* ById(const Node* root, const char* id)
{
    for (const Node* c = root->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind != NodeKind::Element)
            continue;
        const char* v = c->GetAttr("id");
        if (v != nullptr && Eq(v, id))
            return c;
        if (const Node* r = ById(c, id))
            return r;
    }
    return nullptr;
}
} // namespace

int main()
{
    Arena dom(g_dom, sizeof(g_dom));
    const char* html = "<p id=a>0</p><p id=b>0</p><p id=c>0</p>";
    Node* doc = ParseHtml(html, static_cast<u32>(duetos::core::StrLen(html)), dom);
    JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
    Check(ctx != nullptr, "context created");
    if (ctx == nullptr)
        return 1;

    JsDomContextSetClock(ctx, 1000);
    const char* script =
        "var n = 0;"
        "var t = setTimeout(function () { document.getElementById('a').textContent = 'T' + n; }, 100);"
        "var iv = setInterval(function () {"
        "  n++; document.getElementById('b').textContent = 'I' + n;"
        "  if (n === 3) clearInterval(iv);"
        "}, 50);"
        "var dead = setTimeout(function () { document.getElementById('c').textContent = 'DEAD'; }, 10);"
        "clearTimeout(dead);"
        "var nested = setTimeout(function () {"
        "  setTimeout(function () { document.getElementById('c').textContent = 'N2'; }, 0);"
        "}, 20);"
        "console.log(typeof t, typeof iv, t !== iv);";
    Check(static_cast<bool>(JsDomContextRunScript(ctx, script, static_cast<u32>(duetos::core::StrLen(script)))),
          "script runs");
    Check(Contains(g_console, "number number true"), "timer ids are distinct numbers");

    u64 due = 0;
    Check(JsDomContextNextTimerDue(ctx, &due) && due == 1020, "earliest due = nested(1020)", unsigned(due));

    Check(JsDomContextRunTimers(ctx, 1019) == 0, "nothing due at 1019");
    // 1020: only `nested` is due; its inner setTimeout(...,0) is floored to 1 ms
    // (due 1021) and must NOT fire in the same pump.
    Check(JsDomContextRunTimers(ctx, 1020) == 1, "pump 1020 fires nested only");
    Check(Eq(TextOf(ById(doc, "c")), "0"), "inner timer did not fire in the same pump");
    Check(JsDomContextConsumeDirty(ctx) == false, "no DOM mutation yet");
    // 1021: the inner timer. The interval (due 1050) and the 100 ms timeout are not due.
    Check(JsDomContextRunTimers(ctx, 1021) == 1, "pump 1021 fires the inner timer");
    Check(Eq(TextOf(ById(doc, "c")), "N2"), "inner timer ran");
    Check(JsDomContextConsumeDirty(ctx) == true, "timer callback marked the DOM dirty");
    // 1050: interval #1.
    Check(JsDomContextRunTimers(ctx, 1050) == 1, "interval fires at 1050");
    Check(Eq(TextOf(ById(doc, "b")), "I1"), "interval count 1");
    // 1100: timeout (due 1100) and interval #2 (re-armed to 1100).
    Check(JsDomContextRunTimers(ctx, 1100) == 2, "pump 1100 fires timeout + interval");
    Check(Eq(TextOf(ById(doc, "b")), "I2"), "interval count 2");
    Check(Eq(TextOf(ById(doc, "a")), "T1"),
          "setTimeout(100) fires before the interval tick that ties at 1100 (registration order)");
    // A stalled loop: pump at 5000. The interval fires ONCE (re-armed from now,
    // no replay of missed periods), clears itself at n == 3, and nothing remains.
    Check(JsDomContextRunTimers(ctx, 5000) == 1, "stalled pump fires interval once");
    Check(Eq(TextOf(ById(doc, "b")), "I3"), "interval count 3");
    Check(JsDomContextRunTimers(ctx, 9000) == 0, "interval cleared itself at n == 3");
    Check(!JsDomContextNextTimerDue(ctx, &due), "no timers pending");
    Check(!Eq(TextOf(ById(doc, "c")), "DEAD"), "cleared timeout never fired");

    // A throwing callback does not stop later timers in the same pump.
    JsDomContextSetClock(ctx, 10000);
    const char* script2 = "setTimeout(function () { throw new Error('boom'); }, 5);"
                          "setTimeout(function () { document.getElementById('c').textContent = 'after'; }, 6);";
    Check(static_cast<bool>(JsDomContextRunScript(ctx, script2, static_cast<u32>(duetos::core::StrLen(script2)))),
          "script2 runs");
    Check(JsDomContextRunTimers(ctx, 10010) == 2, "both timers fire despite the throw");
    Check(Eq(TextOf(ById(doc, "c")), "after"), "timer after a throwing one still ran");

    // Non-function callbacks and a full table are tolerated.
    const char* script3 =
        "var bad = setTimeout('alert(1)', 10);"
        "var cnt = 0; for (var i = 0; i < 100; i++) { if (setTimeout(function(){}, 1000) !== undefined) cnt++; }"
        "console.log(typeof bad, cnt);";
    Check(static_cast<bool>(JsDomContextRunScript(ctx, script3, static_cast<u32>(duetos::core::StrLen(script3)))),
          "script3 runs");
    Check(Contains(g_console, "undefined 64"), "string callback ignored; table capped at 64", 0, 0);

    JsDomContextDestroy(ctx);

    // Review W1: the timer pump owns its own step budget, refilled per pump.
    {
        Arena dom2(g_dom2, sizeof(g_dom2));
        const char* html2 = "<p id=a>0</p><p id=b>0</p>";
        Node* doc2 = ParseHtml(html2, static_cast<u32>(duetos::core::StrLen(html2)), dom2);
        JsDomContext* c2 = JsDomContextCreate(doc2, dom2, g_console2, sizeof(g_console2));
        Check(c2 != nullptr, "context 2 created");
        if (c2 == nullptr)
            return 1;
        JsDomContextSetClock(c2, 1000);
        // A load script registers an interval, then burns its whole budget.
        // The script fails (Timeout), but the interval it registered must
        // still fire: the pump does not inherit the exhausted budget.
        const char* load = "var k = 0;"
                           "setInterval(function () { k++; document.getElementById('a').textContent = 'K' + k; }, 10);"
                           "while (true) {}";
        Check(!JsDomContextRunScript(c2, load, static_cast<u32>(duetos::core::StrLen(load))),
              "runaway load script times out");
        Check(JsDomContextRunTimers(c2, 1010) == 1, "interval due after an exhausted load script");
        Check(Eq(TextOf(ById(doc2, "a")), "K1"), "interval ran after the load script exhausted its budget");
        Check(JsDomContextRunTimers(c2, 1020) == 1, "interval fires again");
        Check(Eq(TextOf(ById(doc2, "a")), "K2"), "interval keeps running");

        // A runaway interval is cut per pump (at the smaller pump budget), not
        // permanently: it makes progress again on the next pump.
        const char* runaway = "var spins = 0; var hog = setInterval(function () { while (true) { spins++; } }, 5);";
        Check(static_cast<bool>(JsDomContextRunScript(c2, runaway, static_cast<u32>(duetos::core::StrLen(runaway)))),
              "runaway script registers");
        JsDomContextRunTimers(c2, 1025);
        const char* probe = "console.log('spins=' + (spins > 0) + ',' + (spins < 500000) + ';');";
        Check(static_cast<bool>(JsDomContextRunScript(c2, probe, static_cast<u32>(duetos::core::StrLen(probe)))),
              "probe 1 runs");
        Check(Contains(g_console2, "spins=true,true;"), "runaway interval ran but was capped by the per-pump budget");
        const char* save = "var s1 = spins;";
        Check(static_cast<bool>(JsDomContextRunScript(c2, save, static_cast<u32>(duetos::core::StrLen(save)))),
              "save runs");
        JsDomContextRunTimers(c2, 1040);
        const char* probe2 =
            "console.log('again=' + (spins > s1) + ',' + (spins - s1 < 500000) + ';'); clearInterval(hog);";
        Check(static_cast<bool>(JsDomContextRunScript(c2, probe2, static_cast<u32>(duetos::core::StrLen(probe2)))),
              "probe 2 runs");
        Check(Contains(g_console2, "again=true,true;"), "runaway interval cut per pump, not permanently");
        // The well-behaved interval was not starved for good by the hog.
        JsDomContextRunTimers(c2, 1100);
        Check(!Eq(TextOf(ById(doc2, "a")), "K2"), "other interval still fires once the hog is gone");
        JsDomContextDestroy(c2);
    }

    // A named function expression can re-arm itself by its own name.
    {
        Arena dom3(g_dom, sizeof(g_dom));
        const char* html3 = "<p id=a>0</p>";
        Node* doc3 = ParseHtml(html3, static_cast<u32>(duetos::core::StrLen(html3)), dom3);
        JsDomContext* c3 = JsDomContextCreate(doc3, dom3, g_console, sizeof(g_console));
        Check(c3 != nullptr, "context 3 created");
        if (c3 == nullptr)
            return 1;
        JsDomContextSetClock(c3, 1000);
        const char* poll = "var n = 0; setTimeout(function tick() { n++;"
                           " document.getElementById('a').textContent = 'P' + n; setTimeout(tick, 50); }, 50);";
        Check(static_cast<bool>(JsDomContextRunScript(c3, poll, static_cast<u32>(duetos::core::StrLen(poll)))),
              "self-arming script runs");
        Check(JsDomContextRunTimers(c3, 1050) == 1, "tick 1");
        Check(JsDomContextRunTimers(c3, 1100) == 1, "tick 2");
        Check(JsDomContextRunTimers(c3, 1150) == 1, "tick 3");
        Check(Eq(TextOf(ById(doc3, "a")), "P3"), "the callback ran three times");
        JsDomContextDestroy(c3);
    }

    // A callback that keeps nothing uses no lasting script memory: a page clock,
    // a menu that is clicked all day, and clicks nobody listens for.
    {
        Arena dom4(g_dom, sizeof(g_dom));
        const char* html4 = "<div id=out><p id=a>0</p></div><p id=b>0</p><p id=c>0</p>";
        Node* doc4 = ParseHtml(html4, static_cast<u32>(duetos::core::StrLen(html4)), dom4);
        JsDomContext* c4 = JsDomContextCreate(doc4, dom4, g_console2, sizeof(g_console2));
        Check(c4 != nullptr, "context 4 created");
        if (c4 == nullptr)
            return 1;
        const auto run = [&](const char* src)
        { return static_cast<bool>(JsDomContextRunScript(c4, src, static_cast<u32>(duetos::core::StrLen(src)))); };
        Node* a = const_cast<Node*>(ById(doc4, "a"));
        Node* b = const_cast<Node*>(ById(doc4, "b"));
        JsDomContextSetClock(c4, 1000);

        // 5,000 clicks on a node without a listener.
        for (u32 i = 0; i < 5000; ++i)
            JsDomContextDispatchClick(c4, b);
        Check(run("var n = 0;"), "a script still runs after 5000 unheard clicks");

        // An interval that writes to the page, for 5,000 ticks.
        Check(run("var iv = setInterval(function () {"
                  "  var el = document.getElementById('a'); el.textContent = '' + (n++);"
                  "  el.style.color = n % 2 ? 'red' : 'blue'; el.classList.toggle('on');"
                  "}, 1000);"),
              "clock script runs");
        u64 now = 1000;
        for (u32 i = 0; i < 5000; ++i)
            JsDomContextRunTimers(c4, now += 1000);
        Check(Eq(TextOf(a), "4999"), "the clock shows its 5000th tick");

        // The same through a bound method, a re-armed setTimeout and a promise job.
        Check(run("clearInterval(iv); n = 0;"
                  "var o = { k: 0, tick: function () { this.k++; b.textContent = 'k' + this.k;"
                  "  return { made: 'r' + this.k }; } };"
                  "var b = document.getElementById('b'), c = document.getElementById('c');"
                  "var iv2 = setInterval(o.tick.bind(o), 1000);"
                  "function arm() { n++; c.textContent = 'n' + n; setTimeout(arm, 1000); } arm();"
                  "var jobs = 0;"
                  "setInterval(function () { Promise.resolve({ v: 1 }).then(function (x) { jobs += x.v; }); }, 1000);"
                  "var thrown = 0;"
                  "setInterval(function () { thrown++; throw new Error('tick ' + thrown); }, 1000);"),
              "second clock script runs");
        for (u32 i = 0; i < 5000; ++i)
            JsDomContextRunTimers(c4, now += 1000);
        Check(Eq(TextOf(b), "k5000"), "a bound interval callback ran 5000 times");
        Check(Eq(TextOf(ById(doc4, "c")), "n5001"), "a re-armed timeout ran 5000 times");
        Check(run("console.log('jobs=' + jobs + ',' + thrown + ';');"), "a script runs after the clocks");
        Check(Contains(g_console2, "jobs=5000,5000;"), "a promise job ran, and a callback threw, on every tick");

        // A listener that reads the event, then one that throws. It keeps numbers
        // only: a string or an object stored in an outer variable keeps the memory
        // of its turn, because the engine has no collector (GAP at HostTurn in
        // js_dom.cpp; the block below checks that such values stay valid).
        Check(run("var hits = 0, seen = 0;"
                  "document.getElementById('out').addEventListener('click', function (e) {"
                  "  hits++; if (e.type + ':' + e.target.id === 'click:a') seen++; e.preventDefault();"
                  "  if (hits > 2500) throw new Error('late ' + hits);"
                  "});"),
              "listener script runs");
        bool prevented = true;
        for (u32 i = 0; i < 5000; ++i)
            prevented = JsDomContextDispatchClick(c4, a) && prevented;
        Check(prevented, "every click reached the listener");
        for (u32 i = 0; i < 5000; ++i)
            JsDomContextDispatchKey(c4, a, "keydown", "Enter", 13);
        Check(run("console.log('hits=' + hits + ',' + seen + ';');"), "a script runs after 5000 heard clicks");
        Check(Contains(g_console2, "hits=5000,5000;"), "the listener counted every click");
        JsDomContextDestroy(c4);
    }

    // A path deeper than the inline 64 ancestors: the first dispatch pins its
    // path buffer in the middle of a turn, the later ones reuse it.
    {
        Arena dom6(g_dom, sizeof(g_dom));
        const char* html6 = "<div id=top></div>";
        Node* doc6 = ParseHtml(html6, static_cast<u32>(duetos::core::StrLen(html6)), dom6);
        JsDomContext* c6 = JsDomContextCreate(doc6, dom6, g_console2, sizeof(g_console2));
        Check(c6 != nullptr, "context 6 created");
        if (c6 == nullptr)
            return 1;
        const auto run = [&](const char* src)
        { return static_cast<bool>(JsDomContextRunScript(c6, src, static_cast<u32>(duetos::core::StrLen(src)))); };
        Check(run("var deep = 0, top = document.getElementById('top'), cur = top;"
                  "for (var i = 0; i < 80; i++) { var d = document.createElement('div'); cur.appendChild(d); cur = d; }"
                  "cur.setAttribute('id', 'leaf');"
                  "top.addEventListener('click', function (e) { if (e.target.id === 'leaf') deep++; });"),
              "deep tree script runs");
        Node* leaf = const_cast<Node*>(ById(doc6, "leaf"));
        Check(leaf != nullptr, "the leaf exists");
        for (u32 i = 0; leaf != nullptr && i < 3000; ++i)
            JsDomContextDispatchClick(c6, leaf);
        Check(run("console.log('deep=' + deep + ';');"), "a script runs after 3000 deep clicks");
        Check(Contains(g_console2, "deep=3000;"), "every deep click bubbled to the top");
        JsDomContextDestroy(c6);
    }

    // The edges: a turn that ends with promise jobs still queued, and callbacks
    // that run when the script memory is already full.
    {
        Arena dom7(g_dom, sizeof(g_dom));
        const char* html7 = "<p id=a>0</p>";
        Node* doc7 = ParseHtml(html7, static_cast<u32>(duetos::core::StrLen(html7)), dom7);
        JsDomContext* c7 = JsDomContextCreate(doc7, dom7, g_console2, sizeof(g_console2));
        Check(c7 != nullptr, "context 7 created");
        if (c7 == nullptr)
            return 1;
        const auto run = [&](const char* src)
        { return static_cast<bool>(JsDomContextRunScript(c7, src, static_cast<u32>(duetos::core::StrLen(src)))); };
        Node* a7 = const_cast<Node*>(ById(doc7, "a"));
        JsDomContextSetClock(c7, 1000);
        // The first job spends the pump's steps, so the turn ends with the
        // second one still queued: what that one holds (a closure and a string
        // made in the turn) must survive until a later checkpoint runs it.
        Check(run("var spun = 0, word = '', stop = false;"
                  "setTimeout(function () { let w = 'kept' + spun;"
                  "  queueMicrotask(function () { spun++; while (!stop) {} });"
                  "  queueMicrotask(function () { word = w; }); }, 10);"
                  "document.getElementById('a').addEventListener('click', function () {"
                  "  var junk = []; for (var i = 0; i < 200; i++) junk.push('j' + i); stop = true; });"),
              "queued-job script runs");
        JsDomContextRunTimers(c7, 1010);
        JsDomContextRunTimers(c7, 1020);
        // The listener allocates first (over the old turn, had it been given
        // back), then this dispatch's checkpoint runs the job that was left.
        JsDomContextDispatchClick(c7, a7);
        for (u32 i = 0; i < 50; ++i)
            JsDomContextDispatchKey(c7, a7, "keydown", "Enter", 13);
        Check(run("console.log('word=' + word + ',' + spun + ';');"), "a script runs after the queued job");
        Check(Contains(g_console2, "word=kept0,1;"), "the queued job kept its closure");

        // Fill the arena (the fault cannot be caught), then keep the page busy.
        Check(run("setInterval(function () { document.getElementById('a').textContent = 'full'; }, 1000);"),
              "interval registered");
        Check(!run("var hog = []; while (true) hog.push({ a: 1, b: 2 });"), "the arena fills up");
        u64 now7 = 2000;
        for (u32 i = 0; i < 200; ++i)
        {
            JsDomContextRunTimers(c7, now7 += 1000);
            JsDomContextDispatchClick(c7, a7);
            JsDomContextDispatchKey(c7, a7, "keydown", "Enter", 13);
        }
        Check(a7 != nullptr && a7->GetAttr("id") != nullptr, "the page survives callbacks on a full arena");
        JsDomContextDestroy(c7);
    }

    // What a callback does keep stays valid while later callbacks run.
    {
        Arena dom5(g_dom, sizeof(g_dom));
        const char* html5 = "<div id=out><p id=a>0</p></div><p id=b>0</p>";
        Node* doc5 = ParseHtml(html5, static_cast<u32>(duetos::core::StrLen(html5)), dom5);
        JsDomContext* c5 = JsDomContextCreate(doc5, dom5, g_console2, sizeof(g_console2));
        Check(c5 != nullptr, "context 5 created");
        if (c5 == nullptr)
            return 1;
        const auto run = [&](const char* src)
        { return static_cast<bool>(JsDomContextRunScript(c5, src, static_cast<u32>(duetos::core::StrLen(src)))); };
        JsDomContextSetClock(c5, 1000);
        // Each first tick keeps something another way: a wrapper with its own
        // property, an event, a listener, a timer closure, a style facade, a
        // pending promise, an object with a new prototype.
        Check(run("var log = [], kept = {}, tick = 0;"
                  "document.getElementById('b').addEventListener('click', function (e) {"
                  "  if (!kept.ev) { kept.ev = e; e.note = { text: 'note' + tick }; } });"
                  "setInterval(function () {"
                  "  tick++;"
                  "  if (tick === 1) { var el = document.getElementById('a'); el.mine = { v: 'mine' + tick };"
                  "    kept.style = el.style; kept.set = el.setAttribute; }"
                  "  if (tick === 2) { let s = 'in' + tick; var el2 = document.getElementById('out');"
                  "    el2.addEventListener('click', function () { log.push(s); }); }"
                  "  if (tick === 3) { let t = 'late' + tick; setTimeout(function () { log.push(t); }, 5000); }"
                  "  if (tick === 4) { document.getElementById('b').click(); }"
                  "  if (tick === 5) { let v = 'job' + tick;"
                  "    kept.p = new Promise(function (ok) { kept.ok = ok; });"
                  "    kept.p.then(function (x) { log.push(v + x); }); }"
                  "  if (tick === 6) { kept.ok('!' + tick); }"
                  "  if (tick === 7) { kept.o = {}; Object.setPrototypeOf(kept.o, { hi: 'proto' + tick }); }"
                  "  var junk = []; for (var i = 0; i < 20; i++) junk.push('x' + i + tick);"
                  "}, 1000);"),
              "keeping script runs");
        for (u64 now = 2000; now < 40000; now += 1000)
            JsDomContextRunTimers(c5, now);
        JsDomContextDispatchClick(c5, const_cast<Node*>(ById(doc5, "a")));
        Check(run("var a = document.getElementById('a'); kept.style.color = 'red'; kept.set.call(a, 'title', 'tt');"
                  "console.log(a.mine.v, kept.ev.type, kept.ev.note.text, kept.ev.target.id, a.getAttribute('style'),"
                  "  a.getAttribute('title'), kept.o.hi, log.join('/') + ';');"),
              "kept values can be read");
        Check(Contains(g_console2, "mine1 click note4 b color: red; tt proto7 job5!6/late3/in2;"),
              "kept values are intact");
        if (g_failures != 0)
            std::fprintf(stderr, "console: %s\n", g_console2);
        JsDomContextDestroy(c5);
    }

    if (g_failures != 0)
    {
        std::fprintf(stderr, "%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("web_js_timers: all passed\n");
    return 0;
}
