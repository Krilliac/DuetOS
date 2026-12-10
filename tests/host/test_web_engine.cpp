/*
 * Hosted unit test for the DuetOS Web Engine (JS builtins, CSS selectors /
 * cascade / shorthands / units / colors, and JS<->DOM bindings).
 *
 * Exercises every GAP closed in:
 *   - kernel/web/js/builtins.cpp & object.cpp
 *   - kernel/web/css.cpp, css_parse.cpp, css_apply.cpp, css_values.cpp
 *   - kernel/web/js_dom.cpp
 */

#include <cstdio>
#include <cstdlib>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/css.h"
#include "web/dom.h"
#include "web/html.h"
#include "web/js/engine.h"
#include "web/js_dom.h"
#include "web/priv_binding.h"

int g_failures = 0;

// Minimal host stubs for kernel-only symbols referenced by html.cpp / js_dom.cpp / builtins.cpp.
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

void Check(bool cond, const char* name, const char* detail = "")
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL: %s (%s)\n", name, detail);
        ++g_failures;
    }
}

void CheckJsConsole(const char* name, const char* src, const char* expected)
{
    char out[512] = {};
    js::JsValue val{};
    core::Result<void> res = js::JsEval(src, static_cast<u32>(core::StrLen(src)), &val, out, sizeof(out));
    if (!res)
    {
        std::fprintf(stderr, "FAIL: %s (eval error)\n", name);
        ++g_failures;
        return;
    }
    if (!core::StrEqual(out, expected))
    {
        std::fprintf(stderr, "FAIL: %s (got '%s', expected '%s')\n", name, out, expected);
        ++g_failures;
    }
}

void CheckDomScript(const char* name, const char* html, const char* script, const char* expected)
{
    static u8 s_domBuf[128 * 1024];
    Arena domArena(s_domBuf, sizeof(s_domBuf));
    Node* doc = ParseHtml(html, static_cast<u32>(core::StrLen(html)), domArena);
    if (!doc)
    {
        std::fprintf(stderr, "FAIL: %s (ParseHtml returned null)\n", name);
        ++g_failures;
        return;
    }
    char out[512] = {};
    JsDomResult res = JsRunOnDocument(doc, script, static_cast<u32>(core::StrLen(script)), domArena, out, sizeof(out));
    if (!res.status)
    {
        std::fprintf(stderr, "FAIL: %s (JsRunOnDocument error)\n", name);
        ++g_failures;
        return;
    }
    if (!core::StrEqual(out, expected))
    {
        std::fprintf(stderr, "FAIL: %s (got '%s', expected '%s')\n", name, out, expected);
        ++g_failures;
    }
}

const Node* FindElById(const Node* root, const char* id)
{
    if (!root)
        return nullptr;
    for (const Node* c = root->firstChild; c; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Element)
        {
            const char* cid = c->GetAttr("id");
            if (cid && core::StrEqual(cid, id))
                return c;
        }
        if (const Node* hit = FindElById(c, id))
            return hit;
    }
    return nullptr;
}

void TestJsBuiltins()
{
    // 1. String.prototype.replace with function replacer (string & regex with captures)
    CheckJsConsole(
        "str.replace-fn-string",
        "console.log('a-b-c'.replace('-', function(m, off, s){ return '[' + m + '@' + off + ':' + s.length + ']'; }));",
        "a[-@1:5]b-c\n");
    CheckJsConsole("str.replaceAll-fn",
                   "console.log('a1b2c3'.replaceAll(/([a-z])(\\d)/g, function(m, c1, c2, off){ return c1.toUpperCase() "
                   "+ c2 + off; }));",
                   "A10B22C34\n");

    // 2. String.prototype.trim / trimStart / trimEnd with NBSP (\u00A0).
    //    String.length counts UTF-16 code units (ECMA-262 6.1.4; the JS ES6
    //    lane moved the engine from UTF-8 byte lengths to UTF-16 semantics):
    //    "hello \u00a0" is 7 units, "\u00a0\t hello" is 8.
    CheckJsConsole("str.trim-nbsp",
                   "var s = '\\u00a0\\t hello \\u00a0'; console.log(s.trim() + '|' + s.trimStart().length + '|' + "
                   "s.trimEnd().length);",
                   "hello|7|8\n");

    // 3. String helpers: startsWith, endsWith, includes, repeat, padStart, padEnd, substring, lastIndexOf, fromCharCode
    CheckJsConsole("str.search-helpers",
                   "var s = 'DuetOS Kernel'; console.log(s.startsWith('Duet'), s.endsWith('Kernel'), s.includes('OS'), "
                   "s.lastIndexOf('e'));",
                   "true true true 11\n");
    CheckJsConsole("str.pad-repeat-sub",
                   "console.log('7'.padStart(3, '0') + '-' + 'x'.padEnd(3, '!') + '-' + 'ab'.repeat(2) + '-' + "
                   "'abcdef'.substring(4, 1) + '-' + String.fromCharCode(65, 66));",
                   "007-x!!-abab-bcd-AB\n");

    // 4. Number.prototype.toString(radix) with fractional digits
    CheckJsConsole("num.toString-radix-frac", "console.log((3.5).toString(2), (-10.25).toString(16));", "11.1 -a.4\n");

    // 5. String.prototype.split with regex capture groups
    CheckJsConsole("str.split-regex-captures", "console.log('a1b2c'.split(/(\\d)/).join(','));", "a,1,b,2,c\n");

    // 6. Date ISO-8601 parsing, Date.UTC, and UTC setters
    CheckJsConsole("date.iso-parse-and-setters",
                   "var d = new Date('2026-11-30T12:34:56.789Z');"
                   "console.log(d.getFullYear(), d.getMonth(), d.getDate(), d.getHours(), d.getMinutes(), "
                   "d.getSeconds(), d.getMilliseconds());"
                   "d.setFullYear(2027); d.setMonth(0); d.setDate(15);"
                   "console.log(d.toISOString());",
                   "2026 10 30 12 34 56 789\n2027-01-15T12:34:56.789Z\n");

    // 7. Object.keys / values / entries / assign / hasOwnProperty with >8 properties (multi-chunk insertion order)
    CheckJsConsole("obj.insertion-order-and-helpers",
                   "var o = {k1:1, k2:2, k3:3, k4:4, k5:5, k6:6, k7:7, k8:8, k9:9, k10:10};"
                   "console.log(Object.keys(o).join(','));"
                   "var t = Object.assign({a:1}, {b:2, c:3});"
                   "console.log(t.hasOwnProperty('b'), Object.values(t).join(','), Object.entries(t).length);",
                   "k1,k2,k3,k4,k5,k6,k7,k8,k9,k10\ntrue 1,2,3 3\n");

    // 8. Array higher-order & mutation methods
    CheckJsConsole("arr.builtins",
                   "var a = [2, 3, 4];"
                   "a.unshift(1);"
                   "var first = a.shift();"
                   "console.log(Array.isArray(a), first, a.includes(3), a.find(function(x){return x>2;}), "
                   "a.findIndex(function(x){return x===4;}));"
                   "console.log(a.some(function(x){return x===4;}), a.every(function(x){return x>1;}), "
                   "a.reduce(function(acc,x){return acc+x;}, 0));"
                   "console.log(a.concat([5,6]).reverse().join(','));",
                   "true 1 true 3 2\ntrue true 9\n6,5,4,3,2\n");
}

void TestCssEngine()
{
    static u8 s_arenaBuf[192 * 1024];
    Arena arena(s_arenaBuf, sizeof(s_arenaBuf));

    // 1. #rgba, #rrggbbaa, and named colors
    {
        Color c4{}, c8{}, cn{};
        Check(ParseColor("#f08c", c4) && c4.r == 255 && c4.g == 0 && c4.b == 136 && c4.a == 204, "css.color-#rgba");
        Check(ParseColor("#11223344", c8) && c8.r == 0x11 && c8.g == 0x22 && c8.b == 0x33 && c8.a == 0x44,
              "css.color-#rrggbbaa");
        Check(ParseColor("rebeccapurple", cn) && cn.r == 102 && cn.g == 51 && cn.b == 153, "css.color-rebeccapurple");
    }

    // 2. em and rem length units
    {
        Length lem{}, lrem{};
        Check(ParseLength("1.5em", lem) && lem.kind == LengthKind::Px && lem.value == 24, "css.length-em");
        Check(ParseLength("2rem", lrem) && lrem.kind == LengthKind::Px && lrem.value == 32, "css.length-rem");
    }

    // 3. Multi-class compound selectors, :empty, compound :not(), :has(), !important, and 2/3/4-value margin/padding
    const char* html = "<html><body>"
                       "<div id=\"card1\" class=\"card active\"><span class=\"badge\">ok</span></div>"
                       "<div id=\"card2\" class=\"card\"><span id=\"emptySpan\"></span></div>"
                       "<p id=\"imp\" class=\"note\" style=\"color: green\">text</p>"
                       "<div id=\"box4\">box</div>"
                       "</body></html>";
    Node* doc = ParseHtml(html, static_cast<u32>(core::StrLen(html)), arena);
    Check(doc != nullptr, "css.parse-html");

    const char* css = "div.card.active { background-color: rgb(10, 20, 30); }"
                      "div:has(> span.badge) { border-width: 3px; }"
                      "span:empty { display: none; }"
                      "div.card:not(.active) { background-color: rgb(40, 50, 60); }"
                      ".note { color: red !important; }"
                      "#imp { color: blue; }"
                      "#box4 { margin: 2px 4px 6px 8px; padding: 10px 20px; }";
    StyleSheet sheet{};
    ParseStyleSheet(sheet, css, static_cast<u32>(core::StrLen(css)), /*userAgent=*/false, arena);
    StyleMap map = ComputeStyles(doc, sheet, arena);

    const Node* card1 = FindElById(doc, "card1");
    const Node* card2 = FindElById(doc, "card2");
    const Node* emptySpan = FindElById(doc, "emptySpan");
    const Node* imp = FindElById(doc, "imp");
    const Node* box4 = FindElById(doc, "box4");
    Check(card1 && card2 && emptySpan && imp && box4, "css.find-nodes");

    const ComputedStyle* sCard1 = map.Get(card1);
    const ComputedStyle* sCard2 = map.Get(card2);
    const ComputedStyle* sEmpty = map.Get(emptySpan);
    const ComputedStyle* sImp = map.Get(imp);
    const ComputedStyle* sBox4 = map.Get(box4);
    Check(sCard1 && sCard2 && sEmpty && sImp && sBox4, "css.styles-present");

    if (sCard1 && sCard2 && sEmpty && sImp && sBox4)
    {
        Check(sCard1->backgroundColor.r == 10 && sCard1->backgroundColor.g == 20, "css.multi-class-match");
        Check(sCard1->border.width == 3 && sCard2->border.width == 0, "css.has-child-combinator");
        Check(sEmpty->display == Display::None, "css.empty-pseudo");
        Check(sCard2->backgroundColor.r == 40 && sCard2->backgroundColor.g == 50, "css.not-compound");
        Check(sImp->color.r == 255 && sImp->color.g == 0 && sImp->color.b == 0, "css.important-beats-id-and-inline");
        Check(sBox4->margin.top.value == 2 && sBox4->margin.right.value == 4 && sBox4->margin.bottom.value == 6 &&
                  sBox4->margin.left.value == 8,
              "css.margin-4-value");
        Check(sBox4->padding.top.value == 10 && sBox4->padding.bottom.value == 10 && sBox4->padding.left.value == 20 &&
                  sBox4->padding.right.value == 20,
              "css.padding-2-value");
    }
}

void TestDomBindings()
{
    const char* html = "<html><body>"
                       "<div id=\"wrap\" class=\"container main\">"
                       "  <ul id=\"list\">"
                       "    <li class=\"item first\" data-id=\"1\">one</li>"
                       "    <li class=\"item active highlight\" data-id=\"2\"><span id=\" leaf \">two</span></li>"
                       "    <li class=\"item\" data-id=\"3\"></li>"
                       "  </ul>"
                       "</div>"
                       "</body></html>";

    // 1. querySelector / querySelectorAll with combinators, multi-class, :empty, :has, :not, and comma lists
    CheckDomScript("dom.querySelector-complex", html,
                   "var a = document.querySelector('#wrap > ul li.item.active');"
                   "var b = document.querySelector('li:empty');"
                   "var c = document.querySelectorAll('li:not(.active), div:has(> ul)');"
                   "console.log(a.getAttribute('data-id'), b.getAttribute('data-id'), c.length);",
                   "2 3 3\n");

    // 2. element.matches() and element.closest()
    CheckDomScript("dom.matches-and-closest", html,
                   "var li = document.querySelector('li.active');"
                   "console.log(li.matches('.item.highlight'), li.matches(':empty'), li.closest('div.container').id);",
                   "true false wrap\n");

    // 3. classList.replace, item, length
    CheckDomScript(
        "dom.classList-extended", html,
        "var w = document.getElementById('wrap');"
        "console.log(w.classList.length, w.classList.item(1), w.classList.replace('main', 'primary'), w.className);",
        "2 main true container primary\n");

    // 4. DOM navigation & mutation: firstElementChild, lastElementChild, nextElementSibling, previousElementSibling,
    //    insertBefore, replaceChild, remove, cloneNode, contains
    CheckDomScript(
        "dom.tree-nav-and-mutation", html,
        "var ul = document.getElementById('list');"
        "var first = ul.firstElementChild;"
        "var second = first.nextElementSibling;"
        "var last = ul.lastElementChild;"
        "console.log(first.getAttribute('data-id'), second.previousElementSibling === first, ul.contains(second));"
        "var clone = first.cloneNode(true);"
        "clone.setAttribute('data-id', '0');"
        "ul.insertBefore(clone, first);"
        "last.remove();"
        "console.log(ul.children.length, ul.firstElementChild.getAttribute('data-id'));",
        "1 true true\n3 0\n");

    // 5. Passive event listener enforcement & currentTarget
    CheckDomScript("dom.passive-listener-and-currentTarget", html,
                   "var ul = document.getElementById('list');"
                   "var li = ul.firstElementChild;"
                   "var targetTag = '';"
                   "ul.addEventListener('click', function(e){ e.preventDefault(); targetTag = e.currentTarget.tagName; "
                   "}, {passive: true});"
                   "var notCancelled = li.dispatchEvent('click');"
                   "console.log(notCancelled, targetTag);",
                   "true UL\n");

    // 6. SetTextContent & SetAttribute in-place reuse (arena usage does not grow on repeated equal-size updates)
    {
        static u8 s_domBuf[64 * 1024];
        Arena domArena(s_domBuf, sizeof(s_domBuf));
        Node* doc = ParseHtml("<html><body><div id=\"c\" data-v=\"1234\">0000</div></body></html>", 58, domArena);
        Check(doc != nullptr, "dom.inplace-parse");
        char out[128] = {};
        JsDomContext* ctx = JsDomContextCreate(doc, domArena, out, sizeof(out));
        Check(ctx != nullptr, "dom.inplace-ctx");
        const char* initScript =
            "var el = document.getElementById('c'); el.textContent = '1000'; el.setAttribute('data-v', 'abcd');";
        Check(bool(JsDomContextRunScript(ctx, initScript, static_cast<u32>(core::StrLen(initScript)))),
              "dom.inplace-init");
        const u32 markAfterFirst = domArena.BytesUsed();
        const u32 nodesAfterFirst = domArena.NodeCount();
        const char* loopScript =
            "for (var i = 0; i < 50; i++) { el.textContent = '2000'; el.setAttribute('data-v', 'wxyz'); }";
        Check(bool(JsDomContextRunScript(ctx, loopScript, static_cast<u32>(core::StrLen(loopScript)))),
              "dom.inplace-loop");
        Check(domArena.BytesUsed() == markAfterFirst && domArena.NodeCount() == nodesAfterFirst,
              "dom.inplace-zero-arena-growth");
    }
}

} // namespace

int main()
{
    js::JsSelfTest();
    CssSelfTest();
    JsDomSelfTest();
    TestJsBuiltins();
    TestCssEngine();
    TestDomBindings();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_engine] FAILED (%d failure(s))\n", g_failures);
        return 1;
    }
    std::printf("[test_web_engine] PASS (all JS builtins, CSS selectors/cascade, and DOM bindings checks passed)\n");
    return 0;
}
