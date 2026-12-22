/*
 * Hosted regression test for the LG-web-dom-css lane (triage-D G9/S12 and
 * H7 BS38, BS49, BS50, BS53, US9, US10, US11):
 *   BS38  a throwing listener must not discard an earlier preventDefault(),
 *         and later listeners still run.
 *   BS49  stopPropagation() lets the remaining listeners of the SAME node run
 *         but stops the walk to other nodes.
 *   BS50  the event path is not capped at 64 ancestors (document listener
 *         reached from 100 levels deep).
 *   US9   bound / native timer callbacks run.
 *   US10  a builtin function (console.log) works as an event listener.
 *   US11  <template>.content is visible to script, innerHTML and cloneNode.
 *   BS53  JS string relational compare orders by UTF-16 code units.
 *   S12   the CSS selector-matching budget is per page, not per call.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/css.h"
#include "web/dom.h"
#include "web/html.h"
#include "web/js/builtins.h"
#include "web/js/interp.h"
#include "web/js/lexer.h"
#include "web/js/object.h"
#include "web/js/utf16.h"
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
char g_console[4096];
alignas(16) u8 g_dom2[128 * 1024];

void Check(bool cond, const char* name)
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL: %s\n", name);
        ++g_failures;
    }
}

u32 Len(const char* s)
{
    return static_cast<u32>(std::strlen(s));
}

bool Contains(const char* hay, const char* needle)
{
    return std::strstr(hay, needle) != nullptr;
}

Node* ById(Node* root, const char* id)
{
    for (Node* c = root->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind != NodeKind::Element)
            continue;
        const char* v = c->GetAttr("id");
        if (v != nullptr && std::strcmp(v, id) == 0)
            return c;
        if (Node* r = ById(c, id))
            return r;
    }
    return nullptr;
}

// One page: a fresh DOM arena + retained JS context per scenario.
struct Page
{
    Arena dom;
    Node* doc = nullptr;
    JsDomContext* ctx = nullptr;
    explicit Page(const char* html) : dom(g_dom, sizeof(g_dom))
    {
        g_console[0] = '\0';
        doc = ParseHtml(html, Len(html), dom);
        ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
    }
    ~Page()
    {
        if (ctx != nullptr)
            JsDomContextDestroy(ctx);
    }
    bool Run(const char* script)
    {
        return ctx != nullptr && static_cast<bool>(JsDomContextRunScript(ctx, script, Len(script)));
    }
};

void TestThrowingListenerKeepsPrevented()
{
    Page p("<button id=b>x</button>");
    Check(p.ctx != nullptr, "bs38: context");
    if (p.ctx == nullptr)
        return;
    Check(p.Run("var after = 0; var b = document.getElementById('b');"
                "b.addEventListener('click', function (e) { e.preventDefault(); });"
                "b.addEventListener('click', function (e) { throw new Error('boom'); });"
                "b.addEventListener('click', function (e) { after = 1; });"),
          "bs38: script runs");
    const bool prevented = JsDomContextDispatchEvent(p.ctx, ById(p.doc, "b"), "click");
    Check(prevented, "bs38: preventDefault survives a later throwing listener");
    Check(p.Run("console.log('after=' + after);"), "bs38: probe runs");
    Check(Contains(g_console, "after=1"), "bs38: listener after the throwing one still ran");
}

void TestStopPropagationSameNode()
{
    Page p("<div id=outer><button id=b>x</button></div>");
    Check(p.ctx != nullptr, "bs49: context");
    if (p.ctx == nullptr)
        return;
    Check(p.Run("var second = 0, outer = 0, imm = 0;"
                "var b = document.getElementById('b');"
                "b.addEventListener('click', function (e) { e.stopPropagation(); });"
                "b.addEventListener('click', function (e) { second = 1; });"
                "document.getElementById('outer').addEventListener('click', function () { outer = 1; });"),
          "bs49: script runs");
    JsDomContextDispatchEvent(p.ctx, ById(p.doc, "b"), "click");
    Check(p.Run("console.log('second=' + second + ' outer=' + outer);"), "bs49: probe runs");
    Check(Contains(g_console, "second=1"), "bs49: second same-node listener ran after stopPropagation");
    Check(Contains(g_console, "outer=0"), "bs49: stopPropagation still stops the walk to the parent");

    // stopImmediatePropagation halts the remaining same-node listeners too.
    Page q("<div id=outer><button id=b>x</button></div>");
    Check(q.Run("var second = 0, outer = 0;"
                "var b = document.getElementById('b');"
                "b.addEventListener('click', function (e) { e.stopImmediatePropagation(); });"
                "b.addEventListener('click', function (e) { second = 1; });"
                "document.getElementById('outer').addEventListener('click', function () { outer = 1; });"),
          "bs49: immediate script runs");
    JsDomContextDispatchEvent(q.ctx, ById(q.doc, "b"), "click");
    Check(q.Run("console.log('second=' + second + ' outer=' + outer);"), "bs49: immediate probe runs");
    Check(Contains(g_console, "second=0 outer=0"), "bs49: stopImmediatePropagation halts same-node listeners");
}

void TestDeepEventPath()
{
    static char html[8192];
    char* o = html;
    for (int i = 0; i < 100; ++i)
        o += std::snprintf(o, 16, "<div>");
    o += std::snprintf(o, 64, "<button id=btn>x</button>");
    Page p(html);
    Check(p.ctx != nullptr, "bs50: context");
    if (p.ctx == nullptr)
        return;
    Check(p.Run("var hits = 0, caps = 0;"
                "document.addEventListener('click', function () { hits++; });"
                "document.addEventListener('click', function () { caps++; }, true);"),
          "bs50: script runs");
    JsDomContextDispatchEvent(p.ctx, ById(p.doc, "btn"), "click");
    Check(p.Run("console.log('hits=' + hits + ' caps=' + caps);"), "bs50: probe runs");
    Check(Contains(g_console, "hits=1 caps=1"), "bs50: document listeners reached from 100 levels deep");
}

void TestTimersNativeAndBound()
{
    Page p("<p id=a>0</p>");
    Check(p.ctx != nullptr, "us9: context");
    if (p.ctx == nullptr)
        return;
    JsDomContextSetClock(p.ctx, 1000);
    Check(p.Run("var o = {v: 7};"
                "setTimeout(function () { console.log('bound-ran ' + this.v); }.bind(o), 1);"
                "setTimeout(console.log.bind(console, 'native-bound'), 2);"),
          "us9: script runs");
    Check(JsDomContextRunTimers(p.ctx, 1010) == 2, "us9: both timers fired");
    (void)JsDomContextRunScript(p.ctx, "0;", 2); // pump the console mirror
    Check(Contains(g_console, "bound-ran 7"), "us9: bound closure callback ran");
    Check(Contains(g_console, "native-bound"), "us9: bound native callback ran");
}

void TestBuiltinListener()
{
    Page p("<button id=b>x</button>");
    Check(p.ctx != nullptr, "us10: context");
    if (p.ctx == nullptr)
        return;
    Check(p.Run("document.getElementById('b').addEventListener('click', console.log);"), "us10: script runs");
    const usize before = std::strlen(g_console);
    JsDomContextDispatchEvent(p.ctx, ById(p.doc, "b"), "click");
    (void)JsDomContextRunScript(p.ctx, "0;", 2); // pump the console mirror
    Check(std::strlen(g_console) > before, "us10: console.log as a listener produced output");
}

void TestTemplateContent()
{
    Page p("<template id=tpl><span id=in>x</span></template><p id=host>h</p>");
    Check(p.ctx != nullptr, "us11: context");
    if (p.ctx == nullptr)
        return;
    Check(p.Run("var t = document.getElementById('tpl');"
                "console.log('first=' + t.firstChild);"
                "console.log('content=' + t.content.firstChild.textContent);"
                "console.log('html=' + t.innerHTML);"
                "var c = t.cloneNode(true);"
                "console.log('clone=' + c.content.firstChild.textContent);"
                "var n = document.createElement('template');"
                "n.innerHTML = '<b>y</b>';"
                "console.log('made=' + n.content.firstChild.textContent);"
                "console.log('madehtml=' + n.innerHTML);"),
          "us11: script runs");
    Check(Contains(g_console, "first=null"), "us11: template children stay inert (firstChild null)");
    Check(Contains(g_console, "content=x"), "us11: template.content.firstChild reads the parsed content");
    Check(Contains(g_console, "html=<span id=\"in\">x</span>"), "us11: template.innerHTML serializes the content");
    Check(Contains(g_console, "clone=x"), "us11: deep cloneNode copies the template content");
    Check(Contains(g_console, "made=y"), "us11: createElement('template') + innerHTML fills .content");
    Check(Contains(g_console, "madehtml=<b>y</b>"), "us11: script-built template.innerHTML reads back");
}

void TestStringCompareUtf16()
{
    Page p("<p>x</p>");
    Check(p.ctx != nullptr, "bs53: context");
    if (p.ctx == nullptr)
        return;
    // U+10000 is the surrogate pair D800 DC00, which sorts BELOW U+E000 in
    // UTF-16 code units although its UTF-8 bytes (F0 ...) sort above (EE ...).
    const char* script = "var s1 = '\xF0\x90\x80\x80', s2 = '\xEE\x80\x80';"
                         "console.log('lt=' + (s1 < s2) + ' gt=' + (s1 > s2) + ' ge=' + (s2 >= s1));"
                         "console.log('ascii=' + ('abc' < 'abd') + ('b' > 'a') + ('a' < 'ab'));"
                         "console.log('bmp=' + ('\xEE\x80\x80' < '\xEF\xBF\xBD'));";
    Check(p.Run(script), "bs53: script runs");
    Check(Contains(g_console, "lt=true gt=false ge=true"), "bs53: U+10000 < U+E000 by UTF-16 units");
    Check(Contains(g_console, "ascii=truetruetrue"), "bs53: ASCII ordering unchanged");
    Check(Contains(g_console, "bmp=true"), "bs53: BMP-only ordering unchanged");
}

// S12: a page of adversarial descendant selectors must not cost
// rules x elements x per-call-cap. 60 rules x 60 deep leaves is ~3600 calls
// of up to 20000 steps each pre-fix; the page budget below caps the total.
void TestCssPageBudget()
{
    static char html[16384];
    char* o = html;
    for (int i = 0; i < 100; ++i)
        o += std::snprintf(o, 32, "<div class=x>");
    for (int i = 0; i < 60; ++i)
        o += std::snprintf(o, 32, "<p></p>");
    o += std::snprintf(o, 64, "<span id=tail></span>");

    static char css[16384];
    char* c = css;
    for (int i = 0; i < 60; ++i)
        c += std::snprintf(c, 160, ".q .x .x .x .x .x .x .x .x .x .x .x p{color:red}");
    c += std::snprintf(c, 96, "div span{color:green}");
    c += std::snprintf(c, 96, "#tail{background-color:blue}");

    Arena arena(g_dom, sizeof(g_dom));
    Node* doc = ParseHtml(html, Len(html), arena);
    StyleSheet sheet;
    ParseStyleSheet(sheet, css, Len(css), false, arena);

    constexpr u32 kBudget = 200000;
    u32 used = 0;
    StyleMap map = ComputeStylesBudgeted(doc, sheet, arena, kBudget, &used);
    Check(map.count > 0, "s12: styles computed");
    Check(used == kBudget, "s12: adversarial selectors exhausted the page budget");

    const Node* tail = ById(doc, "tail");
    const ComputedStyle* ts = tail != nullptr ? map.Get(tail) : nullptr;
    Check(ts != nullptr, "s12: tail styled");
    if (ts != nullptr)
    {
        Check(ts->backgroundColor.b == 255 && ts->backgroundColor.r == 0,
              "s12: a simple rule still applies after the budget is spent");
        Check(!(ts->color.g == 128 && ts->color.r == 0),
              "s12: a combinator rule no longer matches after the budget is spent");
    }

    // The default ComputeStyles path stays functional on an ordinary page.
    Arena a2(g_dom, sizeof(g_dom));
    const char* h2 = "<div><p id=in>t</p></div>";
    Node* d2 = ParseHtml(h2, Len(h2), a2);
    StyleSheet s2;
    const char* c2 = "div p{color:#00ff00}";
    ParseStyleSheet(s2, c2, Len(c2), false, a2);
    StyleMap m2 = ComputeStyles(d2, s2, a2);
    const Node* in = ById(d2, "in");
    const ComputedStyle* is = in != nullptr ? m2.Get(in) : nullptr;
    Check(is != nullptr && is->color.g == 255, "s12: ordinary descendant rule still matches under the default budget");
}

// Fix cycle 1: fragment cloneNode, lone-surrogate order, :not() under budget
// exhaustion, and the per-call pool of querySelector-family matching.
void TestFixCycle1()
{
    Page p("<template id=tpl><span>x</span></template><div id=d><span id=s>t</span></div>");
    Check(p.ctx != nullptr, "fc1: context");
    if (p.ctx == nullptr)
        return;
    Check(
        p.Run(
            "var t = document.getElementById('tpl'); var r1 = 'none', r2 = 'none';"
            "try { var f = t.content.cloneNode(true); r1 = 'ok:' + f.firstChild.textContent; } catch (e) { r1 = "
            "'caught'; }"
            "try { document.cloneNode(true); r2 = 'nothrow'; } catch (e) { r2 = 'caught:' + (e && e.name); }"
            "console.log('fragclone=' + r1 + ' doc=' + r2);"
            "console.log('P3=' + ('\\uD800\\uE000' > '\\u{10000}') + ' P4=' + ('a\\uD800' < 'a\\u{10000}') + ' P5=' + "
            "('\\u{10000}' < '\\uD800\\uE000'));"),
        "fc1: script runs");
    Check(Contains(g_console, "fragclone=ok:x"), "us11: t.content.cloneNode(true) clones the fragment");
    Check(Contains(g_console, "doc=caught:TypeError"),
          "us11: Document cloneNode is refused with a catchable TypeError");
    Check(Contains(g_console, "P3=true P4=true P5=true"), "bs53: lone high surrogate orders by the next UTF-16 unit");

    // S12: an exhausted budget fails the whole rule, also under :not().
    Arena arena(g_dom2, sizeof(g_dom2));
    const char* html = "<div><span id=t>x</span></div>";
    Node* doc = ParseHtml(html, Len(html), arena);
    StyleSheet sheet;
    const char* css = "span:not(div span){color:#ff0000}";
    ParseStyleSheet(sheet, css, Len(css), false, arena);
    for (const u32 steps : {0u, 1000000u})
    {
        StyleMap map = ComputeStylesBudgeted(doc, sheet, arena, steps, nullptr);
        const Node* t = ById(doc, "t");
        const ComputedStyle* cs = t != nullptr ? map.Get(t) : nullptr;
        Check(cs != nullptr && cs->color.r != 255, "s12: :not(div span) never matches a span inside a div");
    }

    // Per-call pool for the JS query family.
    SimpleSelector* sel = ParseSelector("div span", 8, arena);
    const Node* s = ById(doc, "t");
    u32 pool = 0;
    Check(sel != nullptr && s != nullptr && !MatchesSelectorBudgeted(sel, s, pool),
          "s12: a query selector that needs a step fails on an empty pool");
    pool = 100;
    Check(MatchesSelectorBudgeted(sel, s, pool) && pool < 100, "s12: a query selector draws from the pool it is given");
}

// Fix cycle 2: the JS query entry points draw from one per-call step pool
// (querySelectorAll / querySelector / closest), a host-method listener hits
// the native re-entry guard, and a fragment inserts its children.
void TestFixCycle2()
{
    // 60 nested div.x, 80 p leaves, then a span. Each leaf match attempt of
    // the first alternative costs up to the 20000-step per-selector cap, so
    // the 2^20 pool is gone before the span is reached; the cheap second
    // alternative then fails closed. Without the pool (per-candidate budget)
    // the span matches.
    static char html[16384];
    char* o = html;
    o += std::snprintf(o, 32, "<div id=d>");
    for (int i = 0; i < 60; ++i)
        o += std::snprintf(o, 32, "<div class=x>");
    for (int i = 0; i < 80; ++i)
        o += std::snprintf(o, 32, "<p></p>");
    o += std::snprintf(o, 32, "<span id=sp></span>");
    for (int i = 0; i < 60; ++i)
        o += std::snprintf(o, 32, "</div>");
    o += std::snprintf(o, 32, "</div>");
    // Positive control: the complete heavy selector (including its final
    // alternative `div span`) parses and matches on a small tree.
    {
        Page pSmall("<div id=d><span id=sp></span></div>");
        Check(pSmall.ctx != nullptr, "fc2: small query context");
        if (pSmall.ctx != nullptr)
        {
            Check(pSmall.Run("var heavy = '.q .x .x .x .x .x .x .x .x .x .x .x p, div span';"
                             "console.log('small_qsa=' + document.querySelectorAll(heavy).length + ' small_qs=' + "
                             "(document.querySelector(heavy) !== null));"),
                  "fc2: small heavy-selector control runs");
            Check(Contains(g_console, "small_qsa=1 small_qs=true"),
                  "fc2: heavy selector parses completely and matches its second alternative");
        }
    }
    {
        Page p(html);
        Check(p.ctx != nullptr, "fc2: context");
        if (p.ctx != nullptr)
        {
            Check(p.Run("var heavy = '.q .x .x .x .x .x .x .x .x .x .x .x p, div span';"
                        "console.log('qsa_cheap=' + document.querySelectorAll('div span').length);"
                        "console.log('qsa_heavy=' + document.querySelectorAll(heavy).length);"
                        "console.log('qs_heavy=' + (document.querySelector(heavy) === null ? 'null' : 'node'));"),
                  "fc2: query script runs");
            Check(Contains(g_console, "qsa_cheap=1"), "fc2: the cheap query still finds the span");
            Check(Contains(g_console, "qsa_heavy=0"), "s12: querySelectorAll draws from one per-call pool");
            Check(Contains(g_console, "qs_heavy=null"), "s12: querySelector draws from one per-call pool");
        }
    }

    // closest(): 100 ancestors that each burn the per-selector cap, then #d
    // inside #outer. The second alternative (`#outer #d`) needs one combinator
    // step so an empty per-call pool fails it closed (simple `#d` would still
    // match at zero steps by design); without a shared pool it still matches.
    {
        Page pSmall("<div id=outer><div id=d><span id=sp></span></div></div>");
        Check(pSmall.ctx != nullptr, "fc2: small closest context");
        if (pSmall.ctx != nullptr)
        {
            Check(pSmall.Run("var sp = document.getElementById('sp');"
                             "var r = sp.closest('.q .x .x .x .x .x .x .x .x .x .x .x .x, #outer #d');"
                             "console.log('closest_ctrl=' + (r !== null && r.id === 'd'));"),
                  "fc2: small closest control runs");
            Check(Contains(g_console, "closest_ctrl=true"),
                  "fc2: closest heavy selector parses completely and matches #outer #d on small tree");
        }
    }
    static char html2[16384];
    char* o2 = html2;
    o2 += std::snprintf(o2, 32, "<div id=outer><div id=d>");
    for (int i = 0; i < 100; ++i)
        o2 += std::snprintf(o2, 32, "<div class=x>");
    o2 += std::snprintf(o2, 32, "<span id=sp></span>");
    for (int i = 0; i < 100; ++i)
        o2 += std::snprintf(o2, 32, "</div>");
    o2 += std::snprintf(o2, 32, "</div></div>");
    {
        Page p(html2);
        Check(p.ctx != nullptr, "fc2: closest context");
        if (p.ctx != nullptr)
        {
            Check(p.Run("var sp = document.getElementById('sp');"
                        "var r = sp.closest('.q .x .x .x .x .x .x .x .x .x .x .x .x, #outer #d');"
                        "console.log('closest_cheap=' + (sp.closest('#outer #d') !== null));"
                        "console.log('closest_heavy=' + (r === null ? 'null' : 'node'));"),
                  "fc2: closest script runs");
            Check(Contains(g_console, "closest_cheap=true"), "fc2: closest of a cheap selector finds #d");
            Check(Contains(g_console, "closest_heavy=null"), "s12: closest draws from one per-call pool");
        }
    }

    // A host-method listener on its own element re-enters click() until the
    // native depth guard throws a RangeError the script can catch.
    {
        Page p("<button id=b></button>");
        Check(p.ctx != nullptr, "fc2: recurse context");
        if (p.ctx != nullptr)
        {
            Check(p.Run("var b = document.getElementById('b'); var st = 'none';"
                        "b.addEventListener('click', b.click);"
                        "try { b.click(); st = 'nothrow'; } catch (e) { st = 'caught:' + (e && e.name); }"
                        "console.log('recurse=' + st + ' after=ok');"),
                  "fc2: recursive host listener script survives");
            Check(Contains(g_console, "recurse=caught:RangeError after=ok"),
                  "us10: a host-method listener hits the native re-entry RangeError guard");
        }
    }

    // appendChild / insertBefore / replaceChild of a DocumentFragment move its
    // children in order while preserving node identity.
    {
        Page p("<template id=tpl><i id=a>1</i><b id=b2>2</b></template><div id=host><em id=old></em></div>");
        Check(p.ctx != nullptr, "fc2: fragment context");
        if (p.ctx != nullptr)
        {
            Check(p.Run("var host = document.getElementById('host');"
                        "var t = document.getElementById('tpl');"
                        "var f1 = t.content.cloneNode(true); var f1a = f1.firstChild; var f1b = f1.lastChild;"
                        "host.appendChild(f1);"
                        "var id1 = (host.children[1] === f1a && host.children[2] === f1b);"
                        "var f2 = t.content.cloneNode(true); var f2a = f2.firstChild;"
                        "host.insertBefore(f2, host.firstChild);"
                        "var id2 = (host.firstChild === f2a);"
                        "var f3 = t.content.cloneNode(true);"
                        "host.replaceChild(f3, document.getElementById('old'));"
                        "var tags = []; for (var k = 0; k < host.children.length; k++) tags.push(host.children[k].id);"
                        "console.log('frag order=' + tags.join(',') + ' id=' + id1 + '/' + id2 + ' empty=' + "
                        "(f1.firstChild === null && f2.firstChild === null && f3.firstChild === null) + ' old=' + "
                        "(document.getElementById('old') === null));"),
                  "fc2: fragment insertion script runs");
            Check(Contains(g_console, "frag order=a,b2,a,b2,a,b2 id=true/true empty=true old=true"),
                  "us11: fragment insertion preserves order, identity, and empties fragments");
        }
    }
}

// Fix cycle 3 (r2 review + S12 security): atomic fragment insertion, template
// host cycle checks, UTF-16 equivalent surrogate comparison + malformed UTF-8,
// target-phase capture stopPropagation, EventState.bubbles/currentTarget
// cleanup, iterative deep cloneNode OOM/depth handling, template serialization
// substitution, JS query-loop stepBudget deduction, and structural pseudo metering.
void TestFixCycle3()
{
    // 1. Atomic DocumentFragment insertion + empty-fragment ref & parent-kind validation (B1).
    {
        Page p("<div id=outer><div id=host><em id=old></em></div></div><span id=other></span>"
               "<template id=empty></template><p id=tparent>hello</p>");
        Check(p.ctx != nullptr, "fc3: atomic fragment context");
        if (p.ctx != nullptr)
        {
            Check(p.Run("var outer = document.getElementById('outer');"
                        "var host = document.getElementById('host');"
                        "var old = document.getElementById('old');"
                        "var other = document.getElementById('other');"
                        "var empty = document.getElementById('empty');"
                        "var txt = document.getElementById('tparent').firstChild;"
                        "var f = empty.content.cloneNode(false);"
                        "var good = document.createElement('span'); good.id = 'good';"
                        "f.appendChild(good);"),
                  "fc3: setup fragment");
            (void)JsDomContextConsumeDirty(p.ctx);

            // Empty fragment with unrelated ref must be rejected (and not set dirty).
            Check(p.Run("var ef = empty.content.cloneNode(false); var rEmptyRef = 'ok';"
                        "try { host.insertBefore(ef, other); } catch (e) { rEmptyRef = e.name; }"
                        "var rTextParent = 'ok';"
                        "try { txt.appendChild(ef); } catch (e) { rTextParent = e.name; }"
                        "var rDocChild = 'ok';"
                        "try { host.appendChild(document); } catch (e) { rDocChild = e.name; }"
                        "var rDocText = 'ok';"
                        "try { document.appendChild(document.createTextNode('x')); } catch (e) { rDocText = e.name; }"
                        "var rDocElem2 = 'ok';"
                        "try { document.appendChild(document.createElement('div')); } catch (e) { rDocElem2 = e.name; }"
                        "console.log('pre=' + rEmptyRef + ',' + rTextParent + ',' + rDocChild + ',' + rDocText + ',' + "
                        "rDocElem2);"),
                  "fc3: pre-insertion checks run");
            Check(Contains(g_console,
                           "pre=NotFoundError,HierarchyRequestError,HierarchyRequestError,HierarchyRequestError,"
                           "HierarchyRequestError"),
                  "fc3: empty-frag ref, Text parent, Document child, Document Text/2nd Element all rejected");
            Check(!JsDomContextConsumeDirty(p.ctx), "fc3: rejected pre-insertion checks leave domMutated false");

            // Fragment [good, outer] into host (descendant of outer): must fail ATOMICALLY.
            Check(p.Run("f.appendChild(outer);"), "fc3: populate bad fragment");
            (void)JsDomContextConsumeDirty(p.ctx);
            Check(p.Run("var rApp = 'ok', rIns = 'ok', rRep = 'ok';"
                        "try { host.appendChild(f); } catch (e) { rApp = e.name; }"
                        "try { host.insertBefore(f, old); } catch (e) { rIns = e.name; }"
                        "try { host.replaceChild(f, old); } catch (e) { rRep = e.name; }"
                        "console.log('atom=' + rApp + ',' + rIns + ',' + rRep + ' goodInFrag=' + "
                        "(good.parentNode === f && f.firstChild === good) + ' hostKids=' + host.children.length + "
                        "' oldStill=' + (old.parentNode === host));"),
                  "fc3: atomic fragment rejection script runs");
            Check(Contains(g_console, "atom=HierarchyRequestError,HierarchyRequestError,HierarchyRequestError "
                                      "goodInFrag=true hostKids=1 oldStill=true"),
                  "fc3: failed fragment append/insert/replace leaves both trees completely unchanged");
            Check(!JsDomContextConsumeDirty(p.ctx), "fc3: failed fragment insertion leaves domMutated false");
        }
    }

    // 2. Template host cycle rejection across direct, nested, replace, and fragment paths (B4).
    {
        Page p("<template id=t1><div id=w><template id=t2><span id=leaf>z</span></template></div></template>"
               "<template id=scratch></template>");
        Check(p.ctx != nullptr, "fc3: template host context");
        if (p.ctx != nullptr)
        {
            Check(p.Run("var t1 = document.getElementById('t1');"
                        "var w = t1.content.firstChild;"
                        "var t2 = w.firstChild;"
                        "var leaf = t2.content.firstChild;"
                        "var r1 = 'ok', r2 = 'ok', r3 = 'ok', r4 = 'ok', r5 = 'ok';"
                        "try { t1.content.appendChild(t1); } catch (e) { r1 = e.name; }"
                        "try { t1.content.insertBefore(t1, w); } catch (e) { r2 = e.name; }"
                        "try { t1.content.replaceChild(t1, w); } catch (e) { r3 = e.name; }"
                        "try { t2.content.appendChild(t1); } catch (e) { r4 = e.name; }"
                        "var f = document.getElementById('scratch').content.cloneNode(false);"
                        "var s = document.createElement('i'); f.appendChild(s); f.appendChild(t1);"
                        "try { t2.content.appendChild(f); } catch (e) { r5 = e.name; }"
                        "console.log('tplcyc=' + r1 + ',' + r2 + ',' + r3 + ',' + r4 + ',' + r5 + ' intact=' + "
                        "(w.parentNode === t1.content && leaf.parentNode === t2.content && s.parentNode === f));"),
                  "fc3: template host cycle script runs");
            Check(Contains(g_console, "tplcyc=HierarchyRequestError,HierarchyRequestError,HierarchyRequestError,"
                                      "HierarchyRequestError,HierarchyRequestError intact=true"),
                  "fc3: host-including ancestor check blocks direct, nested, replace, and fragment template cycles");
        }
    }

    // 3. UTF-16 equivalent surrogate comparison + equality + malformed UTF-8 (B2 + I2).
    {
        Page p("<p>x</p>");
        Check(p.ctx != nullptr, "fc3: utf16 context");
        if (p.ctx != nullptr)
        {
            Check(p.Run("var a = String.fromCodePoint(0xD800, 0xDC00);"
                        "var b = String.fromCodePoint(0x10000);"
                        "console.log('eq=' + (a === b) + ' lt=' + (a < b) + ' gt=' + (a > b) + ' le=' + (a <= b) + "
                        "' ge=' + (a >= b) + ' tz=' + ((a + 'z') > (b + 'a')) + ' ta=' + ((a + 'a') < (b + 'z')));"),
                  "fc3: surrogate equivalence script runs");
            Check(Contains(g_console, "eq=true lt=false gt=false le=true ge=true tz=true ta=true"),
                  "fc3: String.fromCodePoint(0xD800, 0xDC00) matches U+10000 in ==, ===, <, >, <=, >=");
        }
        // Direct C++ check on raw unfused WTF-8 bytes (ED A0 80 ED B0 80 vs F0 90 80 80)
        // so CompareStringsUtf16 / StrictEquals are proven independently of fromCodePoint fusion.
        u8 cmpMem[256];
        js::Arena cmpArena(cmpMem, sizeof(cmpMem));
        js::ConsoleBuf cmpConsole{};
        js::Interp cmpInterp(cmpArena, cmpConsole);
        js::JsString unfused{"\xED\xA0\x80\xED\xB0\x80", 6, 0, 0};
        js::JsString fused{"\xF0\x90\x80\x80", 4, 0, 0};
        js::JsString unfusedZ{"\xED\xA0\x80\xED\xB0\x80"
                              "z",
                              7, 0, 0};
        js::JsString fusedA{"\xF0\x90\x80\x80"
                            "a",
                            5, 0, 0};
        Check(js::CompareStringsUtf16(&unfused, &fused) == 0,
              "fc3: raw unfused surrogate pair compares equal (0) to fused 4-byte UTF-8");
        Check(js::CompareStringsUtf16(&fused, &unfused) == 0,
              "fc3: fused 4-byte UTF-8 compares equal (0) to raw unfused surrogate pair");
        Check(js::StrictEquals(cmpInterp, js::JsValue::Str(&unfused), js::JsValue::Str(&fused)),
              "fc3: StrictEquals agrees with UTF-16 comparison on raw unfused vs fused surrogate pairs");
        Check(js::CompareStringsUtf16(&unfusedZ, &fusedA) > 0,
              "fc3: trailing chars after equivalent surrogate pair decide order (z > a)");
        Check(js::CompareStringsUtf16(&fusedA, &unfusedZ) < 0,
              "fc3: trailing chars after equivalent surrogate pair are symmetric (a < z)");

        // Malformed UTF-8: overlong 3-byte, overlong 4-byte, >U+10FFFF, and symmetric truncated lead.
        u32 cp = 0;
        const char overlong3[] = "\xE0\x80\xAF"; // overlong '/'
        Check(js::Wtf8Decode(overlong3, 3, 0, cp) == 1 && cp == 0xE0u,
              "fc3: overlong 3-byte UTF-8 degrades to single lead byte");
        const char overlong4[] = "\xF0\x80\x80\xAF"; // overlong '/'
        Check(js::Wtf8Decode(overlong4, 4, 0, cp) == 1 && cp == 0xF0u,
              "fc3: overlong 4-byte UTF-8 degrades to single lead byte");
        const char aboveMax[] = "\xF4\x90\x80\x80"; // U+110000
        Check(js::Wtf8Decode(aboveMax, 4, 0, cp) == 1 && cp == 0xF4u,
              "fc3: >U+10FFFF UTF-8 degrades to single lead byte");
        const char loneSur[] = "\xED\xA0\x80"; // legitimate WTF-8 lone high surrogate
        Check(js::Wtf8Decode(loneSur, 3, 0, cp) == 3 && cp == 0xD800u,
              "fc3: legitimate WTF-8 lone surrogate preserved");
        js::JsString sOver3{overlong3, 3, 0, 0};
        js::JsString sSlash{"/", 1, 0, 0};
        Check(js::CompareStringsUtf16(&sOver3, &sSlash) > 0 && js::CompareStringsUtf16(&sSlash, &sOver3) < 0,
              "fc3: overlong 3-byte sequence does not compare equal to ASCII '/'");
        js::JsString sValid2{"\xC2\xA0", 2, 0, 0};
        js::JsString sBadLead{"\xC2"
                              "A",
                              2, 0, 0};
        const int c1 = js::CompareStringsUtf16(&sValid2, &sBadLead);
        const int c2 = js::CompareStringsUtf16(&sBadLead, &sValid2);
        Check(c1 != 0 && c1 == -c2, "fc3: malformed UTF-8 boundary comparison is strictly antisymmetric");
    }

    // 4. Target-phase capture stopPropagation (B3), bubbles & currentTarget cleanup (I3),
    //    and dispatch edge cases (dynamic add/remove, nested once, reparenting, key preventDefault).
    {
        Page p("<div id=outer><button id=b>x</button></div><div id=alt></div>");
        Check(p.ctx != nullptr, "fc3: event dispatch context");
        if (p.ctx != nullptr)
        {
            Check(p.Run("var log = [], savedEv = null, bub = false, ctIn = false;"
                        "var outer = document.getElementById('outer');"
                        "var b = document.getElementById('b');"
                        "b.addEventListener('click', function (e) {"
                        "  savedEv = e; bub = (e.bubbles === true); ctIn = (e.currentTarget === b);"
                        "  log.push('cap'); e.stopPropagation();"
                        "}, true);"
                        "b.addEventListener('click', function (e) { log.push('bub:' + (e.currentTarget === b)); });"
                        "outer.addEventListener('click', function () { log.push('outer'); });"),
                  "fc3: target capture stopPropagation setup");
            JsDomContextDispatchEvent(p.ctx, ById(p.doc, "b"), "click");
            Check(p.Run("console.log('tstop=' + log.join(',') + ' bub=' + bub + ' ctIn=' + ctIn + ' ctOut=' + "
                        "(savedEv.currentTarget === null));"),
                  "fc3: target capture stopPropagation probe");
            Check(Contains(g_console, "tstop=cap,bub:true bub=true ctIn=true ctOut=true"),
                  "fc3: target capture stopPropagation runs target bubble, stops parent, bubbles=true, "
                  "currentTarget=null post-dispatch");
        }
        // stopImmediatePropagation on target capture still skips target bubble.
        {
            Page p2("<div id=outer><button id=b>x</button></div>");
            Check(p2.ctx != nullptr, "fc3: target imm context");
            if (p2.ctx != nullptr)
            {
                Check(p2.Run("var log = []; var b = document.getElementById('b');"
                             "b.addEventListener('click', function (e) { log.push('cap'); "
                             "e.stopImmediatePropagation(); }, true);"
                             "b.addEventListener('click', function () { log.push('bub'); });"),
                      "fc3: target imm setup");
                JsDomContextDispatchEvent(p2.ctx, ById(p2.doc, "b"), "click");
                Check(p2.Run("console.log('timm=' + log.join(','));"), "fc3: target imm probe");
                Check(Contains(g_console, "timm=cap\n") && !Contains(g_console, "timm=cap,bub"),
                      "fc3: target capture stopImmediatePropagation skips target bubble");
            }
        }
        // Dynamic add/remove during dispatch, nested `once` re-entry, reparenting during propagation,
        // and keyboard cancellation surviving a later throwing listener.
        {
            Page p3("<div id=p1><button id=b>x</button></div><div id=p2></div>");
            Check(p3.ctx != nullptr, "fc3: event edge cases context");
            if (p3.ctx != nullptr)
            {
                Check(
                    p3.Run(
                        "var out = [], onceHits = 0;"
                        "var p1 = document.getElementById('p1'), p2 = document.getElementById('p2');"
                        "var b = document.getElementById('b');"
                        "function removedFn() { out.push('rem'); }"
                        "b.addEventListener('ev', function () {"
                        "  out.push('a');"
                        "  b.removeEventListener('ev', removedFn);"
                        "  b.addEventListener('ev', function () { out.push('late'); });"
                        "});"
                        "b.addEventListener('ev', removedFn);"
                        "b.addEventListener('onceev', function () { onceHits++; b.dispatchEvent('onceev'); }, "
                        "{once: true});"
                        "p1.addEventListener('repar', function () { out.push('p1cap'); p2.appendChild(b); }, true);"
                        "p1.addEventListener('repar', function () { out.push('p1bub'); });"
                        "p2.addEventListener('repar', function () { out.push('p2bub'); });"
                        "b.dispatchEvent('ev'); b.dispatchEvent('onceev'); b.dispatchEvent('repar');"
                        "console.log('edge=' + out.join(',') + ' once=' + onceHits + ' rep=' + (b.parentNode === p2));"
                        "b.addEventListener('keydown', function (e) { e.preventDefault(); });"
                        "b.addEventListener('keydown', function () { throw new Error('kboom'); });"),
                    "fc3: event edge cases script runs");
                Check(Contains(g_console, "edge=a,p1cap,p1bub once=1 rep=true\n"),
                      "fc3: dynamic remove/add, nested once, and reparented snapshotted path behave per DOM");
                const bool kPrev = JsDomContextDispatchKey(p3.ctx, ById(p3.doc, "b"), "keydown", "Enter", 13);
                Check(kPrev, "fc3: keyboard preventDefault survives a later throwing listener");
            }
        }
    }

    // 5. Deep cloneNode(true) completeness (>8 nested templates), shallow clone, OOM propagation,
    //    and template serialization substitution (B5 + I4).
    {
        // Build 10 nested templates (> old depth-8 cap) and verify both innerHTML and deep cloneNode.
        static char deepTpl[2048];
        char* o = deepTpl;
        o += std::snprintf(o, 64, "<div id=wrap><template id=t0>");
        for (int i = 1; i < 10; ++i)
            o += std::snprintf(o, 32, "<template id=t%d>", i);
        o += std::snprintf(o, 64, "<span id=deep>deep10</span>");
        for (int i = 0; i < 10; ++i)
            o += std::snprintf(o, 32, "</template>");
        o += std::snprintf(o, 32, "</div>");
        Page p(deepTpl);
        Check(p.ctx != nullptr, "fc3: deep template context");
        if (p.ctx != nullptr)
        {
            Check(
                p.Run("var t0 = document.getElementById('t0');"
                      "var sh = t0.cloneNode(false);"
                      "var shFrag = t0.content.cloneNode(false);"
                      "var dp = t0.cloneNode(true);"
                      "var cur = dp; for (var k = 0; k < 10; k++) cur = cur.content.firstChild;"
                      "var html = document.getElementById('wrap').innerHTML;"
                      // Also attach an ordinary child to t0: innerHTML must substitute templateContent, not emit both.
                      "var extra = document.createElement('i'); extra.id = 'ghost'; t0.appendChild(extra);"
                      "var htmlAfter = document.getElementById('wrap').innerHTML;"
                      "console.log('sh=' + (sh.content.firstChild === null) + '/' + (shFrag.firstChild === null) + "
                      "' dp=' + cur.textContent + ' ser=' + (html.indexOf('deep10') >= 0) + ' noGhost=' + "
                      "(htmlAfter.indexOf('ghost') < 0 && htmlAfter.indexOf('deep10') >= 0));"),
                "fc3: deep template clone + serialize script runs");
            Check(Contains(g_console, "sh=true/true dp=deep10 ser=true noGhost=true"),
                  "fc3: shallow clone empty, 10-deep template clones & serializes, template innerHTML omits ordinary "
                  "children");
        }

        // OOM during deep cloneNode(true) must propagate OutOfMemory (not silently return truncated clone)
        // and must restore domMutated.
        alignas(16) static u8 tightBuf[32768];
        static char bigHtml[2048];
        char* bh = bigHtml;
        bh += std::snprintf(bh, 64, "<div id=src>");
        for (int i = 0; i < 40; ++i)
            bh += std::snprintf(bh, 64, "<span data-k=\"vvvvvvvvvvvvvvvv\">item%d</span>", i);
        bh += std::snprintf(bh, 32, "</div>");
        Arena tightArena(tightBuf, sizeof(tightBuf));
        Node* tightDoc = ParseHtml(bigHtml, Len(bigHtml), tightArena);
        Check(tightDoc != nullptr && ById(tightDoc, "src") != nullptr, "fc3: tight arena parsed source");
        // Size a second arena that fits parsing but has too little room left for a full deep clone.
        const u32 parsedBytes = tightArena.BytesUsed();
        const u32 oomCap = parsedBytes + 512u;
        Check(oomCap <= sizeof(tightBuf), "fc3: tight oom cap fits buffer");
        if (oomCap <= sizeof(tightBuf))
        {
            Arena oomArena(tightBuf, oomCap);
            Node* oomDoc = ParseHtml(bigHtml, Len(bigHtml), oomArena);
            g_console[0] = '\0';
            JsDomContext* oomCtx = JsDomContextCreate(oomDoc, oomArena, g_console, sizeof(g_console));
            Check(oomCtx != nullptr, "fc3: oom clone context");
            if (oomCtx != nullptr)
            {
                (void)JsDomContextConsumeDirty(oomCtx);
                const char* cloneScript = "var c = document.getElementById('src').cloneNode(true);";
                auto res = JsDomContextRunScript(oomCtx, cloneScript, Len(cloneScript));
                Check(!res && res.error() == ErrorCode::OutOfMemory,
                      "fc3: deep cloneNode(true) propagates OutOfMemory instead of returning truncated clone");
                Check(!JsDomContextConsumeDirty(oomCtx),
                      "fc3: failed deep cloneNode(true) restores domMutated to false");
                JsDomContextDestroy(oomCtx);
            }
        }
    }

    // 6. S12 JS query-loop Interp::stepBudget deduction (querySelector / querySelectorAll / closest / matches)
    //    and structural pseudo-class metering under ComputeStylesBudgeted (#56 + I1).
    {
        static char html[16384];
        char* o = html;
        o += std::snprintf(o, 32, "<div id=outer><div id=d>");
        for (int i = 0; i < 60; ++i)
            o += std::snprintf(o, 32, "<div class=x>");
        for (int i = 0; i < 80; ++i)
            o += std::snprintf(o, 32, "<p></p>");
        o += std::snprintf(o, 32, "<span id=sp></span>");
        for (int i = 0; i < 60; ++i)
            o += std::snprintf(o, 32, "</div>");
        o += std::snprintf(o, 32, "</div></div>");

        // Loop of heavy querySelector calls must exhaust I.stepBudget and return uncatchable Timeout.
        {
            Page p(html);
            Check(p.ctx != nullptr, "s12-loop: qs context");
            if (p.ctx != nullptr)
            {
                const char* s = "var heavy = '.q .x .x .x .x .x .x .x .x .x .x .x p, div span';"
                                "try { for (var i = 0; i < 12; i++) document.querySelector(heavy); } catch (e) {}";
                auto r = JsDomContextRunScript(p.ctx, s, Len(s));
                Check(!r && r.error() == ErrorCode::Timeout,
                      "s12-loop: querySelector loop charges I.stepBudget and hits uncatchable Timeout");
            }
        }
        // Loop of heavy querySelectorAll calls hits Timeout.
        {
            Page p(html);
            Check(p.ctx != nullptr, "s12-loop: qsa context");
            if (p.ctx != nullptr)
            {
                const char* s = "var heavy = '.q .x .x .x .x .x .x .x .x .x .x .x p, div span';"
                                "try { for (var i = 0; i < 12; i++) document.querySelectorAll(heavy); } catch (e) {}";
                auto r = JsDomContextRunScript(p.ctx, s, Len(s));
                Check(!r && r.error() == ErrorCode::Timeout,
                      "s12-loop: querySelectorAll loop charges I.stepBudget and hits uncatchable Timeout");
            }
        }
        // Loop of heavy closest calls hits Timeout.
        {
            Page p(html);
            Check(p.ctx != nullptr, "s12-loop: closest context");
            if (p.ctx != nullptr)
            {
                const char* s = "var sp = document.getElementById('sp');"
                                "var heavy = '.q .x .x .x .x .x .x .x .x .x .x .x .x, #outer #d';"
                                "try { for (var i = 0; i < 12; i++) sp.closest(heavy); } catch (e) {}";
                auto r = JsDomContextRunScript(p.ctx, s, Len(s));
                Check(!r && r.error() == ErrorCode::Timeout,
                      "s12-loop: closest loop charges I.stepBudget and hits uncatchable Timeout");
            }
        }
        // Direct el.matches(): normal call works; loop of heavy matches() hits Timeout.
        {
            Page p(html);
            Check(p.ctx != nullptr, "s12-loop: matches context");
            if (p.ctx != nullptr)
            {
                Check(p.Run("var sp = document.getElementById('sp');"
                            "console.log('m_ok=' + sp.matches('div span') + ' m_no=' + sp.matches('.q span'));"),
                      "s12-loop: direct matches() works");
                Check(Contains(g_console, "m_ok=true m_no=false"), "s12-loop: direct matches() accurate");
                const char* s = "var sp = document.getElementById('sp');"
                                "var heavy = '.q .x .x .x .x .x .x .x .x .x .x .x span';"
                                "try { for (var i = 0; i < 400; i++) sp.matches(heavy); } catch (e) {}";
                auto r = JsDomContextRunScript(p.ctx, s, Len(s));
                Check(!r && r.error() == ErrorCode::Timeout,
                      "s12-loop: matches() loop charges I.stepBudget and hits uncatchable Timeout");
            }
        }
        // Structural pseudo-classes (:nth-child, :empty) are metered against MatchBudget.
        {
            Arena a(g_dom2, sizeof(g_dom2));
            const char* h = "<div><span id=s1></span><span id=s2>x</span><span id=s3></span></div>";
            Node* d = ParseHtml(h, Len(h), a);
            StyleSheet ss;
            const char* c =
                "span:nth-child(odd){color:#ff0000} span:empty{background-color:#00ff00} #s1{font-weight:bold}";
            ParseStyleSheet(ss, c, Len(c), false, a);
            u32 usedNorm = 0;
            StyleMap mNorm = ComputeStylesBudgeted(d, ss, a, 10000, &usedNorm);
            const ComputedStyle* cs1 = mNorm.Get(ById(d, "s1"));
            Check(usedNorm > 0 && cs1 != nullptr && cs1->color.r == 255 && cs1->backgroundColor.g == 255,
                  "fc3: structural pseudos spend MatchBudget steps and match with budget");
            u32 usedZero = 0;
            StyleMap mZero = ComputeStylesBudgeted(d, ss, a, 0, &usedZero);
            const ComputedStyle* cs1z = mZero.Get(ById(d, "s1"));
            Check(usedZero == 0 && cs1z != nullptr && cs1z->color.r != 255 && cs1z->backgroundColor.g != 255 &&
                      cs1z->fontWeight == FontWeight::Bold,
                  "fc3: structural pseudos fail closed at 0 budget while simple #id rule still matches");
        }
    }
}

void TestFixCycle4()
{
    // 1. S12 :has() 0-budget fail-closed under :not(:has(...)) on empty and Text-only elements (B1).
    {
        Arena a(g_dom2, sizeof(g_dom2));
        const char* h = "<div id=e></div><div id=t>a<!--c-->b</div>";
        Node* d = ParseHtml(h, Len(h), a);
        StyleSheet ss;
        const char* c = "div:not(:has(> span)){color:#ff0000}"
                        "div:not(:has(span)){background-color:#00ff00}"
                        "div:not(:has(+ span)){font-weight:bold}"
                        "div:not(:has(~ span)){text-align:center}";
        ParseStyleSheet(ss, c, Len(c), false, a);

        // Positive control with budget: all 4 rules match on both #e and #t.
        u32 usedNorm = 0;
        StyleMap mNorm = ComputeStylesBudgeted(d, ss, a, 10000, &usedNorm);
        const ComputedStyle* ce = mNorm.Get(ById(d, "e"));
        const ComputedStyle* ct = mNorm.Get(ById(d, "t"));
        Check(usedNorm > 0 && ce != nullptr && ct != nullptr && ce->color.r == 255 && ce->backgroundColor.g == 255 &&
                  ce->fontWeight == FontWeight::Bold && ce->textAlign == TextAlign::Center && ct->color.r == 255 &&
                  ct->backgroundColor.g == 255 && ct->fontWeight == FontWeight::Bold &&
                  ct->textAlign == TextAlign::Center,
              "fc4: :not(:has(...)) positive control matches with budget");

        // Zero budget: EVERY :not(:has(...)) rule must fail closed (never match).
        u32 usedZero = 0;
        StyleMap mZero = ComputeStylesBudgeted(d, ss, a, 0, &usedZero);
        const ComputedStyle* cez = mZero.Get(ById(d, "e"));
        const ComputedStyle* ctz = mZero.Get(ById(d, "t"));
        Check(usedZero == 0 && cez != nullptr && ctz != nullptr && cez->color.r != 255 &&
                  cez->backgroundColor.g != 255 && cez->fontWeight != FontWeight::Bold &&
                  cez->textAlign != TextAlign::Center && ctz->color.r != 255 && ctz->backgroundColor.g != 255 &&
                  ctz->fontWeight != FontWeight::Bold && ctz->textAlign != TextAlign::Center,
              "fc4: :not(:has(...)) fails closed at 0 budget on empty and Text-only elements");
    }

    // 2. S12 :has() non-element forward traversal metering (child, descendant, adjacent, sibling, sibling-subtree) (B1).
    {
        auto appendTextNodes = [](Node* parent, Arena& arena, u32 count)
        {
            for (u32 i = 0; i < count; ++i)
            {
                Node* tn = arena.AllocNode();
                if (!tn)
                    return false;
                tn->kind = NodeKind::Text;
                tn->text = "x";
                tn->parent = parent;
                if (parent->lastChild)
                {
                    parent->lastChild->nextSibling = tn;
                    parent->lastChild = tn;
                }
                else
                {
                    parent->firstChild = tn;
                    parent->lastChild = tn;
                }
            }
            return true;
        };

        // (a) :has(> a) over many Text children hits Timeout.
        {
            Page p("<div id=d></div>");
            Check(p.ctx != nullptr && appendTextNodes(ById(p.doc, "d"), p.dom, 1500), "fc4: has-child text setup");
            if (p.ctx != nullptr)
            {
                const char* s = "var d = document.getElementById('d');"
                                "var sel = 'div:has(>a,>b,>c,>d,>e,>f)';"
                                "try { for (var k = 0; k < 700; k++) d.matches(sel); } catch (e) {}";
                auto r = JsDomContextRunScript(p.ctx, s, Len(s));
                Check(!r && r.error() == ErrorCode::Timeout,
                      "fc4: :has(> a) over Text children charges MatchBudget and hits Timeout");
            }
        }
        // (b) :has(a) descendant scan over many Text children hits Timeout.
        {
            Page p("<div id=d></div>");
            Check(p.ctx != nullptr && appendTextNodes(ById(p.doc, "d"), p.dom, 1500), "fc4: has-desc text setup");
            if (p.ctx != nullptr)
            {
                const char* s = "var d = document.getElementById('d');"
                                "var sel = 'div:has(a,b,c,d,e,f)';"
                                "try { for (var k = 0; k < 700; k++) d.matches(sel); } catch (e) {}";
                auto r = JsDomContextRunScript(p.ctx, s, Len(s));
                Check(!r && r.error() == ErrorCode::Timeout,
                      "fc4: :has(a) over Text children charges MatchBudget and hits Timeout");
            }
        }
        // (c) :has(+ a) and :has(~ a) over many Text siblings hits Timeout (NextElementSibling metered).
        {
            Page p("<div id=p><div id=s></div></div>");
            Check(p.ctx != nullptr && appendTextNodes(ById(p.doc, "p"), p.dom, 1500), "fc4: has-sib text setup");
            if (p.ctx != nullptr)
            {
                const char* s = "var s = document.getElementById('s');"
                                "var sel = 'div:has(+a,~b,+c,~d,+e,~f)';"
                                "try { for (var k = 0; k < 700; k++) s.matches(sel); } catch (e) {}";
                auto r = JsDomContextRunScript(p.ctx, s, Len(s));
                Check(!r && r.error() == ErrorCode::Timeout,
                      "fc4: :has(+ a) / :has(~ a) over Text siblings charges NextElementSibling and hits Timeout");
            }
        }
        // (d) :has(~ a b) over an Element sibling containing many Text children hits Timeout.
        {
            Page p("<div id=p><div id=s></div><a id=sib></a></div>");
            Check(p.ctx != nullptr && appendTextNodes(ById(p.doc, "sib"), p.dom, 1500), "fc4: has-sib-sub text setup");
            if (p.ctx != nullptr)
            {
                const char* s = "var s = document.getElementById('s');"
                                "var sel = 'div:has(~ a b,~ a c,~ a d,~ a e)';"
                                "try { for (var k = 0; k < 1000; k++) s.matches(sel); } catch (e) {}";
                auto r = JsDomContextRunScript(p.ctx, s, Len(s));
                Check(!r && r.error() == ErrorCode::Timeout,
                      "fc4: :has(~ a b) over Text descendants charges MatchBudget and hits Timeout");
            }
        }
    }

    // 3. BS53 property-key WTF-8 canonicalization & KeyEq consistency (B2).
    {
        Page p("<div></div>");
        Check(p.ctx != nullptr, "fc4: bs53 prop-key context");
        if (p.ctx != nullptr)
        {
            Check(p.Run("var k1 = ['\\uD800', '\\uDC00'].join('');"
                        "var k2 = '\\u{10000}';"
                        "var k3 = `${'\\uD800'}${'\\uDC00'}`;"
                        "var eq12 = (k1 === k2), eq13 = (k1 === k3);"
                        "var o = {};"
                        "o[k1] = 1;"
                        "var g2 = o[k2], g3 = o[k3];"
                        "o[k2] = 2;"
                        "var g2after = o[k1];"
                        "var ks = Object.keys(o);"
                        "var inOk = (k1 in o) && (k2 in o) && (k3 in o);"
                        "var delOk = delete o[k2];"
                        "var gone = (o[k1] === undefined) && (Object.keys(o).length === 0);"
                        "console.log('pk=' + eq12 + ',' + eq13 + ',' + g2 + ',' + g3 + ',' + g2after + ',' + o[k1] + "
                        "',' + ks.length + ',' + (ks[0] === k2) + ',' + inOk + ',' + delOk + ',' + gone);"),
                  "fc4: bs53 prop-key script runs");
            Check(Contains(g_console, "pk=true,true,1,1,2,undefined,1,true,true,true,true\n"),
                  "fc4: joined/template/literal astral surrogate pairs share one property key");
        }
        // Direct C++ object-store test with raw unfused 6-byte WTF-8 vs canonical 4-byte UTF-8.
        static u8 objMem[16384];
        js::Arena ja(objMem, sizeof(objMem));
        js::JsObject* obj = js::ObjNew(ja, false);
        Check(obj != nullptr, "fc4: raw ObjNew");
        if (obj != nullptr)
        {
            const char rawUnfused[6] = {'\xED', '\xA0', '\x80', '\xED', '\xB0', '\x80'};
            const char rawCanon[4] = {'\xF0', '\x90', '\x80', '\x80'};
            Check(js::ObjSet(obj, ja, rawUnfused, 6, js::JsValue::Int(42)), "fc4: ObjSet raw unfused");
            js::JsValue got{};
            Check(js::ObjGet(obj, rawCanon, 4, got) && got.type == js::JsType::Number && got.as.num.ival == 42,
                  "fc4: ObjGet canonical matches raw unfused key");
            js::Prop* slot = js::ObjFindOwn(obj, rawCanon, 4);
            Check(slot != nullptr && slot->keyLen == 4, "fc4: DupKey stores canonical 4-byte key");
            Check(js::ObjSet(obj, ja, rawCanon, 4, js::JsValue::Int(99)) && obj->propCount == 1,
                  "fc4: ObjSet canonical overwrites existing slot without duplicating");
            Check(js::ObjDeleteOwn(obj, rawUnfused, 6) && !js::ObjHas(obj, rawCanon, 4),
                  "fc4: ObjDeleteOwn raw unfused removes canonical key");
        }
    }

    // 4. WHATWG DOM Document self-append rejection & MReplaceChild validation order (I2).
    {
        Page p("<div id=parent><span id=child>x</span></div>");
        Check(p.ctx != nullptr, "fc4: dom replace/doc context");
        if (p.ctx != nullptr)
        {
            Check(
                p.Run(
                    "var res = [];"
                    "function catchName(fn) { try { fn(); return 'OK'; } catch (e) { return e.name; } }"
                    "res.push('docApp=' + catchName(function () { document.appendChild(document.documentElement); }));"
                    "res.push('docRep=' + (document.replaceChild(document.documentElement, document.documentElement) "
                    "=== document.documentElement));"
                    "var t = document.createTextNode('hi');"
                    "var d = document.createElement('div');"
                    "var det = document.createElement('b');"
                    "res.push('txtRep=' + catchName(function () { t.replaceChild(d, det); }));"
                    "var par = document.getElementById('parent'), ch = document.getElementById('child');"
                    "res.push('cycRep=' + catchName(function () { ch.replaceChild(par, det); }));"
                    "res.push('nfRep=' + catchName(function () { par.replaceChild(d, det); }));"
                    "console.log(res.join(' '));"),
                "fc4: dom replace/doc script runs");
            Check(Contains(g_console, "docApp=HierarchyRequestError docRep=true txtRep=HierarchyRequestError "
                                      "cycRep=HierarchyRequestError nfRep=NotFoundError\n"),
                  "fc4: Document self-append throws HierarchyRequestError and replaceChild follows WHATWG order");
        }
    }

    // 5. HTML <template> OOM integrity: never emit a <template> with null templateContent (I4).
    {
        // Fit Document + html + head + body + template element, but NOT the templateContent fragment.
        for (u32 cap = 128; cap <= 4096; cap += 64)
        {
            static u8 smallBuf[4096];
            Arena smallArena(smallBuf, cap);
            const char* h = "<template><span>x</span></template>";
            Node* root = ParseHtml(h, Len(h), smallArena);
            if (!root)
                continue;
            bool nullTemplate = false;
            u32 guard = 0;
            for (Node* n = root; n && guard < Arena::kMaxNodes; ++guard)
            {
                if (n->kind == NodeKind::Element && n->tag && std::strcmp(n->tag, "template") == 0 &&
                    n->templateContent == nullptr)
                {
                    nullTemplate = true;
                    break;
                }
                if (n->firstChild)
                    n = n->firstChild;
                else
                {
                    while (n && !n->nextSibling)
                        n = n->parent;
                    if (n)
                        n = n->nextSibling;
                }
            }
            Check(!nullTemplate,
                  "fc4: ParseHtml never leaves a <template> element with null templateContent under OOM");
            if (nullTemplate)
                break;
        }
    }
}

void TestFollowups()
{
    // 1. FL-web-dom-css-followups (1): :has(~ span b) must stop immediately after matching inside
    //    the sibling's subtree without executing an extra NextElementSibling step onto a later sibling.
    {
        Arena aA(g_dom, sizeof(g_dom));
        Arena aB(g_dom2, sizeof(g_dom2));
        const char* hA = "<div id=t></div><span><b></b></span>";
        const char* hB = "<div id=t></div><span><b></b></span><p></p>";
        Node* dA = ParseHtml(hA, Len(hA), aA);
        Node* dB = ParseHtml(hB, Len(hB), aB);
        StyleSheet ssA, ssB;
        const char* css = "div:has(~ span b){color:#123456}";
        ParseStyleSheet(ssA, css, Len(css), false, aA);
        ParseStyleSheet(ssB, css, Len(css), false, aB);

        u32 stepsA = 0;
        StyleMap mA = ComputeStylesBudgeted(dA, ssA, aA, 1000, &stepsA);
        const ComputedStyle* cA = mA.Get(ById(dA, "t"));
        Check(stepsA > 0 && cA != nullptr && cA->color.r == 0x12 && cA->color.g == 0x34 && cA->color.b == 0x56,
              "fu1: :has(~ span b) matches baseline DOM without trailing sibling");

        // Supply the exact budget consumed by DOM A to DOM B (which adds a trailing <p></p> sibling).
        // Without `if (anyHasMatched) break;`, the post-match NextElementSibling hop onto <p> exhausts
        // the budget and makes #t fail to match.
        u32 stepsB = 0;
        StyleMap mB = ComputeStylesBudgeted(dB, ssB, aB, stepsA, &stepsB);
        const ComputedStyle* cB = mB.Get(ById(dB, "t"));
        Check(stepsB == stepsA && cB != nullptr && cB->color.r == 0x12 && cB->color.g == 0x34 && cB->color.b == 0x56,
              "fu1: :has(~ span b) does not consume an extra NextElementSibling step after matching");
    }

    // 2. FL-web-dom-css-followups (2): UTF-16 code-unit substring search/match/split/replace on fused
    //    4-byte astral sequences finds lone surrogate halves at their exact UTF-16 code-unit indices.
    {
        Page p("<div></div>");
        Check(p.ctx != nullptr, "fu2a: utf16 search context");
        if (p.ctx != nullptr)
        {
            Check(p.Run("var s=['\\uD800','\\uDC00'].join(''),t='x'+s+'y'+s;"
                        "var a=s.indexOf('\\uD800')===0&&s.indexOf('\\uDC00')===1&&"
                        "s.indexOf('\\uD800',1)===-1&&s.indexOf('\\uDC00',1)===1;"
                        "var b=t.lastIndexOf('\\uDC00')===5&&t.lastIndexOf('\\uDC00',3)===2&&"
                        "t.lastIndexOf('\\uD800',1)===1&&t.lastIndexOf('\\uDC00',NaN)===5&&"
                        "'aba'.lastIndexOf('a',NaN)===2;"
                        "var c=s.includes('\\uD800')&&s.includes('\\uDC00')&&"
                        "s.startsWith('\\uD800')&&s.startsWith('\\uDC00',1)&&!s.startsWith('\\uDC00')&&"
                        "s.endsWith('\\uDC00')&&s.endsWith('\\uD800',1)&&!s.endsWith('\\uD800');"
                        "console.log('u16a='+a+','+b+','+c);"),
                  "fu2a: utf16 indexOf/lastIndexOf/includes/startsWith/endsWith script runs");
            Check(Contains(g_console, "u16a=true,true,true\n"),
                  "fu2a: indexOf/lastIndexOf/includes/startsWith/endsWith handle lone surrogates in astral sequences");
        }
    }
    {
        Page p("<div></div>");
        Check(p.ctx != nullptr, "fu2b: utf16 split/replace context");
        if (p.ctx != nullptr)
        {
            Check(p.Run("var s=['\\uD800','\\uDC00'].join('');"
                        "var p1=('a'+s+'b').split('\\uD800'),p2=('a'+s+'b').split('\\uDC00');"
                        "var a=p1.length===2&&p1[0]==='a'&&p1[1].length===2&&p1[1].charCodeAt(0)===0xDC00&&"
                        "p2.length===2&&p2[0].length===2&&p2[0].charCodeAt(1)===0xD800&&p2[1]==='b';"
                        "var r1=s.replace('\\uD800','X'),r2=(s+s).replaceAll('\\uDC00','Y');"
                        "var r3=s.replace('\\uDC00',function(m,o){return '['+m.charCodeAt(0)+'@'+o+']';});"
                        "var r4=s.replaceAll('','-');"
                        "var b=r1.charCodeAt(0)===88&&r1.charCodeAt(1)===0xDC00&&"
                        "r2.length===4&&r2.charCodeAt(1)===89&&r2.charCodeAt(3)===89&&"
                        "r3.charCodeAt(0)===0xD800&&r3.slice(1)==='[56320@1]'&&"
                        "('X\\uDC00').replace('X','\\uD800')==='\\u{10000}'&&"
                        "r4.length===5&&r4.charCodeAt(1)===0xD800&&r4.charCodeAt(3)===0xDC00;"
                        "console.log('u16b='+a+','+b);"),
                  "fu2b: utf16 split/replace/replaceAll script runs");
            Check(Contains(g_console, "u16b=true,true\n"),
                  "fu2b: split/replace/replaceAll handle lone surrogates in astral sequences");
        }
    }
    // 2c. B2: Non-ASCII split / replace / replaceAll stream O(N) without from-0 re-scans
    //     and honor I.stepBudget metering (clean ErrorCode::Timeout on tight budget).
    {
        auto runBudgeted = [](const char* src, u64 budget, core::ErrorCode& outErr, i64& outInt, u64& outTicksUsed)
        {
            alignas(16) static u8 jsMem[512 * 1024];
            js::Arena ja(jsMem, sizeof(jsMem));
            char cb[64] = {};
            js::ConsoleBuf con{cb, sizeof(cb), 0};
            js::Interp I(ja, con);
            I.global = js::EnvNew(ja, nullptr);
            I.stepBudget = budget;
            I.maxDepth = 64;
            I.depth = 0;
            I.flow = js::Flow::Normal;
            I.returnValue = js::JsValue::Undefined();
            I.hasPendingThrow = false;
            I.pendingThrow = js::JsValue::Undefined();
            outErr = core::ErrorCode::OutOfMemory;
            outInt = -1;
            outTicksUsed = 0;
            if (!I.global || !js::InstallBuiltins(I))
                return false;
            js::TokenStream lx = js::Lex(src, Len(src), ja);
            if (!lx.ok)
                return false;
            js::ParseResult pr = js::Parse(lx, ja);
            if (!pr.ok || !pr.program)
                return false;
            auto r = js::EvalStmt(I, pr.program, I.global);
            outTicksUsed = budget - I.stepBudget;
            if (!r)
            {
                outErr = r.error();
                return false;
            }
            outErr = core::ErrorCode::Ok;
            if (r.value().type == js::JsType::Number && r.value().as.num.isInt)
                outInt = r.value().as.num.ival;
            return true;
        };

        core::ErrorCode err = core::ErrorCode::Ok;
        i64 iv = -1;
        u64 used = 0;
        // Tight budgets MUST hit Timeout on non-ASCII split, replace tail copy, and replaceAll.
        Check(!runBudgeted("var s='\\u00e9'.repeat(4000); s.split('\\u00e9').length;", 60, err, iv, used) &&
                  err == core::ErrorCode::Timeout,
              "fu2c: non-ASCII split honors stepBudget timeout");
        Check(!runBudgeted("var s='a'+'\\u00e9'.repeat(6000); s.replace('a','b').length;", 60, err, iv, used) &&
                  err == core::ErrorCode::Timeout,
              "fu2c: non-ASCII replace tail copy honors stepBudget timeout");
        Check(!runBudgeted("var s='\\u00e9'.repeat(2000); s.replaceAll('\\u00e9','x').length;", 500, err, iv, used) &&
                  err == core::ErrorCode::Timeout,
              "fu2c: non-ASCII replaceAll honors stepBudget timeout");
        Check(!runBudgeted("var s='\\u00e9'.repeat(2000); s.replaceAll('','-').length;", 500, err, iv, used) &&
                  err == core::ErrorCode::Timeout,
              "fu2c: non-ASCII empty-pattern replaceAll honors stepBudget timeout");

        // Generous budgets succeed in O(N) with bounded tick counts.
        Check(runBudgeted("var s='\\u00e9'.repeat(1500); s.split('\\u00e9').length;", 500000, err, iv, used) &&
                  iv == 1501 && used >= 50 && used < 20000,
              "fu2c: non-ASCII split(1500) succeeds in O(N) metered ticks");
        Check(runBudgeted("var s='\\u00e9'.repeat(1500); s.replaceAll('\\u00e9','x').length;", 500000, err, iv, used) &&
                  iv == 1500 && used >= 1500 && used < 20000,
              "fu2c: non-ASCII replaceAll(1500) succeeds in O(N) metered ticks");
        Check(runBudgeted("var s='\\u00e9'.repeat(1500); s.replaceAll('','-').length;", 500000, err, iv, used) &&
                  iv == 3001 && used >= 1500 && used < 20000,
              "fu2c: non-ASCII empty-pattern replaceAll(1500) succeeds in O(N) metered ticks");
    }

    // 3. FL-web-dom-css-followups (3): repeated deep (>64) event dispatches reuse DomCtx::ancScratch
    //    without exhausting the 256 KiB tab JS arena, and nested re-entrant deep dispatches do not
    //    clobber the outer ancestor snapshot.
    {
        static char deepHtml[16384];
        char* w = deepHtml;
        const int depth = 220;
        for (int i = 0; i < depth; ++i)
            w += std::snprintf(w, 16, "<div id=d%d>", i);
        w += std::snprintf(w, 32, "<span id=leaf>ok</span>");
        for (int i = 0; i < depth; ++i)
            w += std::snprintf(w, 8, "</div>");

        Page p(deepHtml);
        Check(p.ctx != nullptr, "fu3a: deep event scratch context");
        if (p.ctx != nullptr)
        {
            // 110 dispatches at depth ~223: allocating a fresh Node*[223] (~1784 B) per dispatch
            // would consume ~200 KiB of ancestor arrays alone and OOM the 256 KiB tab JS arena;
            // reusing DomCtx::ancScratch keeps the entire run comfortably inside the tab arena.
            Check(p.Run("var h=0,el=document.getElementById('leaf');"
                        "document.addEventListener('ping',function(){h++;},true);"
                        "for(var i=0;i<110;i++)el.dispatchEvent('ping');"
                        "console.log('deep='+h);"),
                  "fu3a: 110 deep dispatches reuse ancScratch without OOM");
            Check(Contains(g_console, "deep=110\n"), "fu3a: all 110 deep dispatches reach document listener");
        }
    }
    {
        static char nestedHtml[16384];
        char* w = nestedHtml;
        const int depth = 80;
        for (int i = 0; i < depth; ++i)
            w += std::snprintf(w, 16, "<div id=d%d>", i);
        w += std::snprintf(w, 32, "<span id=l1>ok</span>");
        for (int i = 0; i < depth; ++i)
            w += std::snprintf(w, 8, "</div>");
        for (int i = 0; i < depth; ++i)
            w += std::snprintf(w, 16, "<div id=b%d>", i);
        w += std::snprintf(w, 32, "<span id=l2>in</span>");
        for (int i = 0; i < depth; ++i)
            w += std::snprintf(w, 8, "</div>");

        Page p(nestedHtml);
        Check(p.ctx != nullptr, "fu3b: nested deep event context");
        if (p.ctx != nullptr)
        {
            Check(p.Run("var tr=[],l1=document.getElementById('l1'),l2=document.getElementById('l2');"
                        "var d0=document.getElementById('d0'),b0=document.getElementById('b0');"
                        "d0.addEventListener('o',function(){tr.push('d0c');l2.dispatchEvent('i');},true);"
                        "l1.addEventListener('o',function(){tr.push('l1');});"
                        "d0.addEventListener('o',function(){tr.push('d0b');});"
                        "b0.addEventListener('i',function(){tr.push('b0c');},true);"
                        "l2.addEventListener('i',function(){tr.push('l2');});"
                        "b0.addEventListener('i',function(){tr.push('b0b');});"
                        "l1.dispatchEvent('o');"
                        "console.log('nest='+tr.join(','));"),
                  "fu3b: nested re-entrant deep dispatch runs");
            Check(Contains(g_console, "nest=d0c,b0c,l2,b0b,l1,d0b\n"),
                  "fu3b: nested re-entrant deep dispatch preserves outer ancestor snapshot");
        }
    }

    // 4. NIT #2 / defensive WTF-8 concat: a malformed trailing high surrogate whose 3rd byte is
    //    NOT a continuation byte (0x80..0xBF) must not fuse with a leading low surrogate.
    {
        const char bad[6] = {'\xED', '\xA0', 'A', '\xED', '\xB0', '\x80'};
        char out[8] = {};
        const u32 n = js::CanonicalizeWtf8Copy(bad, 6, out);
        Check(n == 6 && out[2] == 'A', "fu3: CanonicalizeWtf8Copy does not fuse malformed 3rd byte");

        static u8 concatBuf[65536];
        js::Arena ja(concatBuf, sizeof(concatBuf));
        char cb[32] = {};
        js::ConsoleBuf con{cb, sizeof(cb), 0};
        js::Interp I(ja, con);
        I.global = js::EnvNew(ja, nullptr);
        I.stepBudget = 10000;
        I.maxDepth = 16;
        I.depth = 0;
        I.flow = js::Flow::Normal;
        I.returnValue = js::JsValue::Undefined();
        I.hasPendingThrow = false;
        I.pendingThrow = js::JsValue::Undefined();
        js::JsString sa{bad, 3, 0, 0};
        js::JsString sb{bad + 3, 3, 0, 0};
        Check(I.global != nullptr && js::EnvDefine(I.global, ja, "a", 1, js::JsValue::Str(&sa)) &&
                  js::EnvDefine(I.global, ja, "b", 1, js::JsValue::Str(&sb)),
              "fu3: ConcatStrings env setup");
        js::AstNode lhs{};
        lhs.kind = js::Ast::Ident;
        lhs.str = "a";
        lhs.strLen = 1;
        js::AstNode rhs{};
        rhs.kind = js::Ast::Ident;
        rhs.str = "b";
        rhs.strLen = 1;
        js::AstNode add{};
        add.kind = js::Ast::Binary;
        add.op = js::Op::Add;
        add.a = &lhs;
        add.b = &rhs;
        auto res = js::EvalExpr(I, &add, I.global);
        Check(res.has_value() && res.value().type == js::JsType::String && res.value().as.str != nullptr &&
                  res.value().as.str->len == 6 && res.value().as.str->data[2] == 'A',
              "fu3: ConcatStrings does not fuse malformed non-continuation 3rd byte");
    }
}
} // namespace

int main()
{
    TestThrowingListenerKeepsPrevented();
    TestStopPropagationSameNode();
    TestDeepEventPath();
    TestTimersNativeAndBound();
    TestBuiltinListener();
    TestTemplateContent();
    TestStringCompareUtf16();
    TestCssPageBudget();
    TestFixCycle1();
    TestFixCycle2();
    TestFixCycle3();
    TestFixCycle4();
    TestFollowups();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "web_lg_dom_css: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("web_lg_dom_css: PASS\n");
    return 0;
}
