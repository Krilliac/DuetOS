/*
 * Hosted test for kernel/web/js_dom.cpp host-object type safety and DOM
 * limits (deep-pass findings D-S1, D-S20, D-S21).
 *
 *   s1  : page JS passes the wrong kind of host object as `this` or as an
 *         argument through .call / .apply / bind (an event object to an
 *         element method, an element to an event method, a classList to an
 *         element method, an element to a document method, ...). Before the
 *         fix the natives cast `hostData` blindly and wrote through the wrong
 *         struct (EventState as NodeBind => AppendChild on a DomCtx* posing
 *         as a Node*). Every such call must now throw a catchable TypeError
 *         and leave the DOM and the context intact.
 *   s20 : collections (querySelectorAll / getElementsBy* / childNodes /
 *         children) are not capped at 256 nodes, and textContent /
 *         setAttribute / classList are not capped at 1 KiB.
 *   s21 : wrapper identity holds past the first 256 wrapped nodes.
 *   args: string ARGUMENTS (selectors, attribute names, ids, tags, class
 *         names, classList tokens, event types, a non-string innerHTML) are
 *         taken at full length. They used to be cut to 64..256-byte stack
 *         buffers, so a long id / selector / token silently matched a
 *         different set and a long attribute name or event type aliased
 *         another one.
 *   lst : removed and fired-`once` listener slots are reclaimed. The
 *         128-slot table used to keep their tombstones forever, so 128
 *         add/remove (or once) cycles over a page's life silently dropped
 *         every later registration.
 *
 * Usage: test_web_js_host_kind [s1|s20|s21|args|lst]   (no argument = all cases).
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>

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
alignas(16) u8 g_dom[512 * 1024];
char g_console[1024];
char g_html[64 * 1024];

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
    return std::strstr(hay, needle) != nullptr;
}

// Run `script` in a FRESH context over `doc` (the JS engine's per-context
// bump arena never reclaims temporaries, so each check gets its own budget;
// the DOM arena, and so any DOM corruption, persists across contexts).
// Returns whether the script ran to completion; g_console holds its output.
bool RunFresh(Document* doc, Arena& dom, const char* script)
{
    std::memset(g_console, 0, sizeof(g_console));
    JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
    if (ctx == nullptr)
    {
        std::fprintf(stderr, "  context create failed\n");
        return false;
    }
    auto r = JsDomContextRunScript(ctx, script, static_cast<u32>(std::strlen(script)));
    if (!r)
        std::fprintf(stderr, "  script failed: error %d, console: %s\n", static_cast<int>(r.error()), g_console);
    JsDomContextDestroy(ctx);
    return static_cast<bool>(r);
}

const Node* ById(const Node* root, const char* id)
{
    for (const Node* c = root->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind != NodeKind::Element)
            continue;
        const char* v = c->GetAttr("id");
        if (v != nullptr && std::strcmp(v, id) == 0)
            return c;
        if (const Node* r = ById(c, id))
            return r;
    }
    return nullptr;
}

// ---- D-S1: cross-kind receivers and arguments ----

// Each probe passes the wrong kind of host object as `this` (through .call /
// .apply / bind) or as a Node argument. `f` is a live event object, `b` the
// body element. Before the fix most of these "succeeded" by reinterpreting
// one host payload as another (an EventState as a NodeBind and so on).
const char* const kS1Probes[] = {
    // event methods with an element / document / plain object as `this`
    "f.stopPropagation.call(b);",
    "f.preventDefault.call(b);",
    "f.preventDefault.apply(document, []);",
    "var g = f.stopPropagation.bind({}); g();",
    // element methods with the event as `this`
    "b.appendChild.call(f, document.getElementById('p'));",
    "b.setAttribute.call(f, 'a', 'b');",
    "b.getAttribute.call(f, 'id');",
    "b.addEventListener.call(f, 'x', function () {});",
    "b.removeChild.call(f, document.getElementById('p'));",
    "b.remove.call(f);",
    "b.cloneNode.call(f, true);",
    "b.querySelectorAll.call(f, 'p');",
    "b.click.call(f);",
    // element methods with a plain object / a classList as `this`
    "b.getAttribute.call({}, 'x');",
    "b.getAttribute.call(b.classList, 'id');",
    // classList methods with the element / the event as `this`
    "b.classList.add.call(b, 'z');",
    "b.classList.toggle.call(f, 'z');",
    // document methods with an element / the event as `this`
    "document.getElementById.call(b, 'p');",
    "document.createElement.call(f, 'div');",
    // the event / a plain object as a Node ARGUMENT
    "b.appendChild(f);",
    "b.insertBefore(document.createElement('i'), f);",
    "b.contains(f);",
    "b.replaceChild({}, document.getElementById('p'));",
};

void CaseS1()
{
    Arena dom(g_dom, sizeof(g_dom));
    const char* html = "<html><body id='b'><p id='p'>x</p><span id='out'>0</span></body></html>";
    Document* doc = ParseHtml(html, static_cast<u32>(std::strlen(html)), dom);
    Check(doc != nullptr, "s1: page parses");
    if (doc == nullptr)
        return;

    // Each probe runs in its own context: capture a live event object, misuse
    // it, and log the thrown error's name (or "none").
    const char* prelude = "var f = null; var b = document.body;"
                          "b.addEventListener('click', function (e) { f = e; });"
                          "b.click();"
                          "var res = 'none';"
                          "try { ";
    const char* coda = " } catch (x) { res = x.name; }"
                       "console.log('P ' + res);";
    for (const char* probe : kS1Probes)
    {
        char script[1024];
        std::snprintf(script, sizeof(script), "%s%s%s", prelude, probe, coda);
        const bool ran = RunFresh(doc, dom, script);
        const bool threw = ran && Contains(g_console, "P TypeError");
        if (!threw)
            std::fprintf(stderr, "  probe '%s' -> ran=%d console='%s'\n", probe, int(ran), g_console);
        Check(threw, "s1: cross-kind call throws TypeError");
    }

    // The page survived: an independent C++ walk of the DOM finds the
    // original structure, and a fresh context still dispatches to listeners.
    const char* after = "var b = document.body; var hits = 0;"
                        "b.addEventListener('click', function () { hits = hits + 1; });"
                        "b.click();"
                        "document.getElementById('out').textContent = 'hits=' + hits + ' tag=' + b.tagName +"
                        " ' parent=' + b.parentNode.tagName + ' p=' + document.getElementById('p').parentNode.id;";
    Check(RunFresh(doc, dom, after), "s1: page still scriptable after misuse");
    const Node* out = ById(doc, "out");
    char buf[128] = {};
    const u32 n = out ? CollectText(out, buf, sizeof(buf)) : 0;
    const bool intact = n > 0 && std::strcmp(buf, "hits=1 tag=BODY parent=HTML p=b") == 0;
    Check(intact, "s1: DOM intact after misuse");
    if (!intact)
        std::fprintf(stderr, "  out text: '%s'\n", buf);
    const Node* body = ById(doc, "b");
    const Node* p = ById(doc, "p");
    Check(body != nullptr && p != nullptr && p->parent == body && body->parent != nullptr &&
              body->parent->tag != nullptr && std::strcmp(body->parent->tag, "html") == 0,
          "s1: DOM links intact (C++ walk)");
}

// Build <ul id=list> with `count` <li id=iN class=item>N</li> children, then
// <p id=long> holding 3000 characters of text.
void BuildListPage(u32 count)
{
    usize o = 0;
    auto put = [&](const char* s)
    {
        const usize l = std::strlen(s);
        std::memcpy(g_html + o, s, l);
        o += l;
    };
    put("<html><body><ul id='list'>");
    for (u32 i = 0; i < count; ++i)
    {
        char li[64];
        std::snprintf(li, sizeof(li), "<li id='i%u' class='item'>%u</li>", i, i % 10);
        put(li);
    }
    put("</ul><p id='long'>");
    for (u32 i = 0; i < 3000; ++i)
        g_html[o++] = static_cast<char>('a' + (i % 26));
    put("</p></body></html>");
    g_html[o] = 0;
}

struct ScriptCheck
{
    const char* name;
    const char* script;
    const char* want; // substring the console must contain
};

// 2000 chars built by repetition (a char-at-a-time loop would burn O(n^2) of
// the bump arena).
#define S20_LONG "var s = 'qqqqqqqqqqqqqqqqqqqqqqqqq'; s = s + s + s + s; s = s + s + s + s + s; s = s + s + s + s;"

const ScriptCheck kS20Checks[] = {
    {"s20: document.querySelectorAll not capped at 256", "console.log('n=' + document.querySelectorAll('li').length);",
     "n=300"},
    {"s20: document.getElementsByTagName not capped", "console.log('n=' + document.getElementsByTagName('li').length);",
     "n=300"},
    {"s20: document.getElementsByClassName not capped",
     "console.log('n=' + document.getElementsByClassName('item').length);", "n=300"},
    {"s20: element.querySelectorAll not capped",
     "console.log('n=' + document.getElementById('list').querySelectorAll('li').length);", "n=300"},
    {"s20: element.getElementsByTagName not capped",
     "console.log('n=' + document.getElementById('list').getElementsByTagName('li').length);", "n=300"},
    {"s20: element.getElementsByClassName not capped",
     "console.log('n=' + document.getElementById('list').getElementsByClassName('item').length);", "n=300"},
    {"s20: childNodes not capped", "console.log('n=' + document.getElementById('list').childNodes.length);", "n=300"},
    {"s20: children not capped", "console.log('n=' + document.getElementById('list').children.length);", "n=300"},
    {"s20: last list entry is the 300th node", "console.log('id=' + document.querySelectorAll('li')[299].id);",
     "id=i299"},
    {"s20: textContent getter not capped at 1 KiB",
     "console.log('n=' + document.getElementById('long').textContent.length);", "n=3000"},
    {"s20: textContent setter not capped at 1 KiB",
     S20_LONG "var p = document.getElementById('long'); p.textContent = s; console.log('n=' + p.textContent.length);",
     "n=2000"},
    {"s20: setAttribute value not capped",
     S20_LONG "var p = document.getElementById('long'); p.setAttribute('data-x', s);"
              "console.log('n=' + p.getAttribute('data-x').length);",
     "n=2000"},
    {"s20: classList.add on a > 1 KiB class list",
     S20_LONG "var p = document.getElementById('long'); p.className = s; p.classList.add('zz');"
              "console.log('n=' + p.className.length + ' ' + p.classList.contains('zz'));",
     "n=2003 true"},
    {"s20: classList.replace on a > 1 KiB class list",
     S20_LONG "var p = document.getElementById('long'); p.className = s + ' zz'; p.classList.replace('zz', 'yyyy');"
              "console.log('n=' + p.className.length);",
     "n=2005"},
    {"s20: createTextNode not capped", S20_LONG "console.log('n=' + document.createTextNode(s).textContent.length);",
     "n=2000"},
};

// ---- D-S20: no 256-node / 1 KiB caps ----
void CaseS20()
{
    BuildListPage(300);
    Arena dom(g_dom, sizeof(g_dom));
    Document* doc = ParseHtml(g_html, static_cast<u32>(std::strlen(g_html)), dom);
    Check(doc != nullptr, "s20: page parses");
    if (doc == nullptr)
        return;
    for (const ScriptCheck& c : kS20Checks)
    {
        const bool ok = RunFresh(doc, dom, c.script) && Contains(g_console, c.want);
        if (!ok)
            std::fprintf(stderr, "  want '%s', console '%s'\n", c.want, g_console);
        Check(ok, c.name);
    }
}

// ---- D-S21: identity past 256 wrappers ----
void CaseS21()
{
    BuildListPage(300);
    Arena dom(g_dom, sizeof(g_dom));
    Document* doc = ParseHtml(g_html, static_cast<u32>(std::strlen(g_html)), dom);
    Check(doc != nullptr, "s21: page parses");
    if (doc == nullptr)
        return;
    // Wrap well over 256 distinct nodes (every <li>, plus the document and
    // the list), then re-fetch: every wrapper must come back identical. The
    // last <li> is fetched through three different paths.
    const char* script =
        "var ul = document.getElementById('list');"
        "var a = ul.getElementsByTagName('li');"
        "var b = ul.getElementsByTagName('li');"
        "var same = 0;"
        "for (var j = 0; j < a.length; j++) if (a[j] === b[j]) same = same + 1;"
        "var last = ul.lastChild;"
        "console.log('I ' + same + ' ' + (last === ul.lastChild) + ' ' + (last === document.getElementById('i299')) +"
        " ' ' + (last.parentNode === ul));";
    const bool ok = RunFresh(doc, dom, script) && Contains(g_console, "I 300 true true true");
    if (!ok)
        std::fprintf(stderr, "  console: %s\n", g_console);
    Check(ok, "s21: wrapper identity holds for all 300 nodes");
}

// ---- D-S20 (arguments): string arguments are not cut to a stack buffer ----

// N is 300 chars (past the old 128 / 256-byte argument buffers), T is 100
// lowercase chars (past the old 64-byte tag / event-type buffers).
#define ARGS_STRS                                                                                                      \
    "var N = 'abcdefghij'; N = N + N + N; N = N + N + N + N + N + N + N + N + N + N;"                                  \
    "var T = 'abcdefghij'; T = T + T + T + T + T + T + T + T + T + T;"                                                 \
    "var p = document.getElementById('p');"

const ScriptCheck kArgChecks[] = {
    {"args: long attribute name does not alias its 127-char prefix",
     ARGS_STRS "p.setAttribute(N, 'v'); console.log('A ' + p.hasAttribute(N + 'x') + ' ' + p.getAttribute(N));",
     "A false v"},
    {"args: getElementById with a long id",
     ARGS_STRS "p.id = N; console.log('B ' + (document.getElementById(N) === p));", "B true"},
    {"args: querySelector / matches with a long selector",
     ARGS_STRS "p.id = N; console.log('C ' + (document.querySelector('#' + N) === p) + ' ' + p.matches('#' + N) + ' ' +"
               " document.querySelectorAll('#' + N).length);",
     "C true true 1"},
    {"args: getElementsByClassName / classList.contains with a long class",
     ARGS_STRS "p.className = N; console.log('D ' + document.getElementsByClassName(N).length + ' ' +"
               " p.classList.contains(N) + ' ' + p.classList.contains(N + 'x'));",
     "D 1 true false"},
    {"args: createElement keeps a long tag; tagName is not cut",
     ARGS_STRS "var e = document.createElement(T); document.body.appendChild(e);"
               "console.log('E ' + e.tagName.length + ' ' + document.getElementsByTagName(T).length + ' ' +"
               " document.getElementsByTagName(T + 'x').length);",
     "E 100 1 0"},
    {"args: long event types do not alias",
     ARGS_STRS "var hits = 0; p.addEventListener(T, function () { hits = hits + 1; });"
               "p.dispatchEvent(T + 'x'); p.dispatchEvent(T); console.log('F ' + hits);",
     "F 1"},
    {"args: non-string innerHTML is not cut at 255",
     ARGS_STRS "p.innerHTML = [N]; console.log('G ' + p.textContent.length);", "G 300"},
};

void CaseArgs()
{
    const char* html = "<html><body><p id='p'>x</p></body></html>";
    for (const ScriptCheck& c : kArgChecks)
    {
        // A fresh DOM per check: earlier checks rename / re-class <p>.
        Arena dom(g_dom, sizeof(g_dom));
        Document* doc = ParseHtml(html, static_cast<u32>(std::strlen(html)), dom);
        Check(doc != nullptr, "args: page parses");
        if (doc == nullptr)
            return;
        const bool ok = RunFresh(doc, dom, c.script) && Contains(g_console, c.want);
        if (!ok)
            std::fprintf(stderr, "  want '%s', console '%s'\n", c.want, g_console);
        Check(ok, c.name);
    }
}

// ---- listener-table reclamation ----
const ScriptCheck kListenerChecks[] = {
    {"lst: 300 add/remove cycles do not exhaust the listener table",
     "var p = document.getElementById('p'); var f = function () {};"
     "for (var i = 0; i < 300; i++) { p.addEventListener('x', f); p.removeEventListener('x', f); }"
     "var hits = 0; p.addEventListener('x', function () { hits = hits + 1; }); p.dispatchEvent('x');"
     "console.log('L ' + hits);",
     "L 1"},
    // Two batches of 100 distinct once-listeners, each batch fired once (one
    // dispatch per batch keeps the bump arena's per-dispatch cost out of it).
    {"lst: fired once-listeners do not exhaust the listener table",
     "var p = document.getElementById('p'); var n = 0; var o = {once: true};"
     "for (var k = 0; k < 2; k++) {"
     "  for (var i = 0; i < 100; i++) p.addEventListener('y', function () { n = n + 1; }, o);"
     "  p.dispatchEvent('y'); }"
     "console.log('M ' + n);",
     "M 200"},
    {"lst: reclaiming keeps live listeners in registration order",
     "var p = document.getElementById('p'); var f = function () {}; var o = '';"
     "p.addEventListener('z', function () { o = o + 'a'; });"
     "for (var i = 0; i < 200; i++) { p.addEventListener('w', f); p.removeEventListener('w', f); }"
     "p.addEventListener('z', function () { o = o + 'b'; }); p.dispatchEvent('z'); console.log('N ' + o);",
     "N ab"},
    // 300 add/remove cycles made INSIDE a listener over six dispatches (50
    // per dispatch, well under the cap within any one dispatch). A listener
    // added inside the handler on the fifth dispatch must fire on the sixth:
    // the dispatch itself reclaims its tombstones, no top-level add needed.
    {"lst: add/remove cycles inside a listener are reclaimed by the dispatch",
     "var p = document.getElementById('p'); var f = function () {}; var hits = 0; var round = 0;"
     "p.addEventListener('c', function () {"
     "  round = round + 1;"
     "  for (var i = 0; i < 50; i++) { p.addEventListener('w', f); p.removeEventListener('w', f); }"
     "  if (round == 5) p.addEventListener('c', function () { hits = hits + 1; }); });"
     "for (var k = 0; k < 6; k++) p.dispatchEvent('c');"
     "console.log('P ' + round + ' ' + hits);",
     "P 6 1"},
    // Slots must not move while a dispatch walks them. A (first) removes 120
    // dummies registered between it and B/C, then adds six listeners: the table
    // fills and grows mid-dispatch (it cannot compact). B and C must fire
    // exactly once and none of the new listeners may fire in this dispatch
    // (compacting here would shift B, C and the new ones under the loop). On
    // the next dispatch all six fire: the table now grows in the JS arena
    // mid-dispatch (indices preserved), so the sixth is no longer dropped.
    {"lst: no compaction while a dispatch walks the table",
     "var p = document.getElementById('p'); var d = []; var b = 0; var c = 0; var e = 0; var armed = true;"
     "p.addEventListener('g', function () {"
     "  if (!armed) return; armed = false;"
     "  for (var i = 0; i < 120; i++) p.removeEventListener('g', d[i]);"
     "  for (var j = 0; j < 6; j++) p.addEventListener('g', function () { e = e + 1; }); });"
     "for (var i = 0; i < 120; i++) { d[i] = function () {}; p.addEventListener('g', d[i]); }"
     "p.addEventListener('g', function () { b = b + 1; }); p.addEventListener('g', function () { c = c + 1; });"
     "p.dispatchEvent('g'); var s1 = b + ' ' + c + ' ' + e; p.dispatchEvent('g');"
     "console.log('Q ' + s1 + ' ' + b + ' ' + c + ' ' + e);",
     "Q 1 1 0 2 2 6"},
};

void CaseListeners()
{
    const char* html = "<html><body><p id='p'>x</p></body></html>";
    for (const ScriptCheck& c : kListenerChecks)
    {
        Arena dom(g_dom, sizeof(g_dom));
        Document* doc = ParseHtml(html, static_cast<u32>(std::strlen(html)), dom);
        Check(doc != nullptr, "lst: page parses");
        if (doc == nullptr)
            return;
        const bool ok = RunFresh(doc, dom, c.script) && Contains(g_console, c.want);
        if (!ok)
            std::fprintf(stderr, "  want '%s', console '%s'\n", c.want, g_console);
        Check(ok, c.name);
    }
}
} // namespace

int main(int argc, char** argv)
{
    const char* only = argc > 1 ? argv[1] : nullptr;
    if (!only || std::strcmp(only, "s1") == 0)
        CaseS1();
    if (!only || std::strcmp(only, "s20") == 0)
        CaseS20();
    if (!only || std::strcmp(only, "s21") == 0)
        CaseS21();
    if (!only || std::strcmp(only, "args") == 0)
        CaseArgs();
    if (!only || std::strcmp(only, "lst") == 0)
        CaseListeners();
    if (g_failures)
    {
        std::fprintf(stderr, "web_js_host_kind: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("web_js_host_kind: all checks passed\n");
    return 0;
}
