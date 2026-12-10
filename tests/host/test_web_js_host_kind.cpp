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
 *
 * Usage: test_web_js_host_kind [s1|s20|s21]   (no argument = all cases).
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
    if (g_failures)
    {
        std::fprintf(stderr, "web_js_host_kind: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("web_js_host_kind: all checks passed\n");
    return 0;
}
