/*
 * Hosted unit test for the element properties of kernel/web/js_dom_props.cpp:
 * properties that mirror an attribute (HTML 2.6.1), event handler properties
 * and attributes (HTML 8.1.8), node facts and the ParentNode / ChildNode
 * insertion methods (DOM 4.2.6, 4.2.8).
 *
 * A row is `page markup, script -> console text`. The expected texts are what
 * the two standards say, worked out by hand.
 */

#include <cstdio>
#include <cstdlib>
#include <initializer_list>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/css.h"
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
char g_console[4096];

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
    return static_cast<u32>(duetos::core::StrLen(s));
}


constexpr const char* kPage = "<html><body><a id=a href='/x'>t</a><img id=i><div id=d><b>1</b><i>2</i></div>"
                              "<input id=n disabled><button id=b>go</button><p id=p>text</p></body></html>";

void CheckText(const char* got, const char* want, const char* name)
{
    if (!duetos::core::StrEqual(got, want))
    {
        std::fprintf(stderr, "FAIL: %s: got \"%s\", want \"%s\"\n", name, got, want);
        ++g_failures;
    }
}

struct Case
{
    const char* html; // nullptr = kPage
    const char* script;
    const char* want; // console text without the last newline
};

#define EL "var $ = id => document.getElementById(id), log = (...x) => console.log(...x);"

constexpr Case kCases[] = {
    // ---- event handler properties ----
    {nullptr, EL "var a=$('a'),n=0; a.onclick=function(){n++}; a.click(); log(n)", "1"},
    {nullptr, EL "$('a').onclick=e=>log(e.type, e.target.id); $('a').click()", "click a"},
    {nullptr, EL "$('a').onclick=function(){ log(this.id) }; $('a').click()", "a"},
    // Replaced, not added; null and any other value that is no function remove it.
    {nullptr,
     EL "var a=$('a'); a.onclick=()=>log(1); a.onclick=()=>log(2); a.click(); a.onclick=null; a.click(); "
        "log(a.onclick); a.onclick=()=>log(3); a.onclick='x'; a.click(); log(a.onclick===null)",
     "2\nnull\ntrue"},
    {nullptr, EL "var f=()=>log('f'); log($('a').onclick); $('a').onclick=f; log($('a').onclick===f)", "null\ntrue"},
    // Next to listeners, in the order in which they were set; the slot stays.
    {nullptr,
     EL "var a=$('a'),f=()=>log('p'); a.addEventListener('click',()=>log(1)); a.onclick=()=>log('old'); "
        "a.addEventListener('click',()=>log(3)); a.onclick=f; a.addEventListener('click',f); a.click(); "
        "a.removeEventListener('click',f); a.click()",
     "1\np\n3\np\n1\np\n3"},
    {nullptr, EL "$('d').onclick=()=>log('div'); document.onclick=()=>log('doc'); $('d').firstChild.click()",
     "div\ndoc"},
    // `return false` cancels.
    {nullptr,
     EL "var a=$('a'); a.onclick=()=>false; log(a.dispatchEvent('click')); a.onclick=()=>0; "
        "log(a.dispatchEvent('click'))",
     "false\ntrue"},
    {nullptr, EL "$('a').addEventListener('click',()=>false); log($('a').dispatchEvent('click'))", "true"},
    // A handler that changes itself while it runs.
    {nullptr, EL "var a=$('a'); a.onclick=()=>{ log(1); a.onclick=()=>log(2) }; a.click(); a.click()", "1\n2"},
    {nullptr, EL "var a=$('a'); a.onclick=()=>{ log(1); a.onclick=null }; a.click(); a.click()", "1"},
    {nullptr, EL "$('a').onclick=async e=>{ await null; log('later') }; $('a').click(); log('now')", "now\nlater"},
    // Not an event name: an ordinary property.
    {nullptr, EL "$('a').once=5; $('a').onward=()=>1; log($('a').once, typeof $('a').onward)", "5 function"},
    // ---- event handler attributes ----
    {"<button id=b onclick=\"n++; console.log(this.id, event.type, n)\">x</button>",
     "var n=0; var b=document.getElementById('b'); b.click(); b.click()", "b click 1\nb click 2"},
    {"<div onclick=\"console.log('outer')\"><b id=b onclick=\"console.log('inner')\">x</b></div>",
     "document.getElementById('b').click()", "inner\nouter"},
    {"<b id=b onclick=\"return false\">x</b>", "console.log(document.getElementById('b').dispatchEvent('click'))",
     "false"},
    // It was there before the script: first in the order.
    {"<b id=b onclick=\"console.log('attr')\">x</b>",
     "var b=document.getElementById('b'); b.addEventListener('click',()=>console.log('added')); b.click()",
     "attr\nadded"},
    {"<b id=b onclick=\"console.log('attr')\">x</b>",
     "var b=document.getElementById('b'); console.log(typeof b.onclick); b.onclick=()=>console.log('prop'); b.click(); "
     "b.onclick=null; b.click(); b.setAttribute('onclick','console.log(\"again\")'); b.click(); "
     "b.setAttribute('onclick','console.log(\"new\")'); b.click(); b.removeAttribute('onclick'); b.click(); "
     "console.log(b.onclick)",
     "function\nprop\nagain\nnew\nnull"},
    // A handler that does not parse does nothing and leaves the page alone.
    {"<b id=b onclick=\"if (\">x</b><i id=c onclick=\"console.log('ok')\">y</i>",
     "var b=document.getElementById('b'); b.click(); b.click(); console.log(b.onclick); "
     "document.getElementById('c').click()",
     "[web] onclick=\"...\" is not run: syntax error or no memory\nnull\nok"},
    {"<b id=b onclick=\"console.log('x') // note\">x</b>", "document.getElementById('b').click()", "x"},
    {"<b id=b onclick=\"\">x</b>", "document.getElementById('b').click(); console.log('done')", "done"},
    {"<div id=d></div>",
     "var d=document.getElementById('d'); d.innerHTML='<b onclick=\"console.log(7)\">x</b>'; d.firstChild.click(); "
     "d.firstChild.cloneNode(true).click()",
     "7\n7"},
    // ---- properties that mirror an attribute ----
    {nullptr, EL "$('i').src='p.png'; log($('i').getAttribute('src'), $('i').src)", "p.png http://h/dir/p.png"},
    {nullptr,
     EL "log($('a').href, $('a').getAttribute('href')); $('a').href='#s'; log($('a').href); "
        "$('a').href='mailto:x@y'; log($('a').href)",
     "http://h/x /x\nhttp://h/dir/page#s\nmailto:x@y"},
    {nullptr,
     EL "log($('i').src==='', $('i').alt==='', $('i').hasAttribute('alt')); $('i').alt=5; "
        "log($('i').getAttribute('alt'))",
     "true true false\n5"},
    {nullptr,
     EL "var a=$('a'); log(a.hidden); a.hidden=true; log(a.hidden, a.hasAttribute('hidden'), "
        "a.getAttribute('hidden')===''); a.hidden=0; log(a.hidden, a.hasAttribute('hidden'))",
     "false\ntrue true true\nfalse false"},
    {nullptr,
     EL "var n=$('n'); log(n.disabled); n.disabled=false; log(n.hasAttribute('disabled')); n.disabled='x'; "
        "log(n.disabled, n.type); n.type='checkbox'; log(n.type, n.getAttribute('type'))",
     "true\nfalse\ntrue text\ncheckbox checkbox"},
    {nullptr,
     EL "log($('b').type, $('a').title===''); $('a').title='tip'; $('a').target='_blank'; $('a').rel='next'; "
        "log($('a').title, $('a').getAttribute('target'), $('a').rel)",
     "submit true\ntip _blank next"},
    // Only on the elements that have the property.
    {nullptr,
     EL "$('p').href='x'; $('p').src='y'; $('p').disabled=true; log($('p').href, "
        "$('p').hasAttribute('href'), $('p').hasAttribute('src'), $('p').hasAttribute('disabled'))",
     "x false false false"},
    {"<label id=l for=q>x</label><td id=t></td><table><tr><td id=c colspan=3></table>",
     "var g=id=>document.getElementById(id); console.log(g('l').htmlFor); g('l').htmlFor='z'; "
     "console.log(g('l').getAttribute('for'), g('c').colSpan, g('c').rowSpan, g('l').tabIndex); g('c').colSpan='4'; "
     "g('l').tabIndex=2; console.log(g('c').getAttribute('colspan'), g('l').getAttribute('tabindex'))",
     "q\nz 3 1 -1\n4 2"},
    // ---- node facts ----
    {nullptr,
     EL "var a=$('a'), t=a.firstChild; log(a.nodeType, a.nodeName, a.nodeValue); log(t.nodeType, t.nodeName, "
        "t.nodeValue, t.data); log(document.nodeType, document.nodeName, a.ownerDocument===document, "
        "document.ownerDocument)",
     "1 A null\n3 #text t t\n9 #document true null"},
    {"<p id=p><!--c--></p>",
     "var c=document.getElementById('p').firstChild; console.log(c.nodeType, c.nodeName, c.data, c.textContent)",
     "8 #comment c c"},
    {nullptr,
     EL "var t=$('p').firstChild; t.textContent='x'; log($('p').innerHTML); t.data='yy<'; "
        "log($('p').innerHTML); t.nodeValue=null; log($('p').textContent==='', $('p').childNodes.length)",
     "x\nyy&lt;\ntrue 1"},
    {nullptr, EL "$('a').nodeValue='q'; $('a').nodeType=7; log($('a').textContent, $('a').nodeType)", "t 1"},
    // ---- insertion ----
    {nullptr,
     EL "var d=$('d'), u=document.createElement('u'); d.append(u,'x<',3); log(d.innerHTML); d.prepend('0',u); "
        "log(d.innerHTML); d.append(); log(d.childNodes.length)",
     "<b>1</b><i>2</i><u></u>x&lt;3\n0<u></u><b>1</b><i>2</i>x&lt;3\n6"},
    {nullptr,
     EL "var d=$('d'), b=d.firstChild, i=d.lastChild; i.after('A',b); log(d.innerHTML); i.before(b,'B'); "
        "log(d.innerHTML); b.before(b); log(d.innerHTML); b.after(b,'C'); log(d.innerHTML)",
     "<i>2</i>A<b>1</b>\n<b>1</b>B<i>2</i>A\n<b>1</b>B<i>2</i>A\n<b>1</b>CB<i>2</i>A"},
    {nullptr,
     EL "var d=$('d'); d.firstChild.replaceWith('x',document.createElement('s')); log(d.innerHTML); "
        "d.replaceChildren('only'); log(d.innerHTML); d.replaceChildren(); log(d.childNodes.length)",
     "x<s></s><i>2</i>\nonly\n0"},
    // A node without a parent: before, after and replaceWith do nothing.
    {nullptr,
     EL "var u=document.createElement('u'); u.before('x'); u.after('x'); u.replaceWith('x'); "
        "log(u.parentNode)",
     "null"},
    {nullptr,
     EL "var f=document.createDocumentFragment(); log(f.nodeType, f.nodeName, f.parentNode); "
        "f.append(document.createElement('u'),'t'); f.appendChild(document.createElement('s')); "
        "log(f.childNodes.length, f.querySelector('s').tagName, f.children.length, f.textContent); "
        "$('d').append(f); log($('d').innerHTML, f.childNodes.length)",
     "11 #document-fragment null\n3 S 2 t\n<b>1</b><i>2</i><u></u>t<s></s> 0"},
    {nullptr,
     EL "var d=$('d'); d.insertAdjacentHTML('beforeend','<u>e</u>f'); d.insertAdjacentHTML('afterbegin',"
        "'s<s></s>'); log(d.innerHTML); d.insertAdjacentHTML('beforebegin','<hr>'); "
        "d.insertAdjacentHTML('AfterEnd','<em>n</em>'); log(d.previousSibling.tagName, d.nextSibling.tagName)",
     "s<s></s><b>1</b><i>2</i><u>e</u>f\nHR EM"},
    {nullptr,
     EL "var d=$('d'), u=document.createElement('u'); log(d.insertAdjacentElement('afterbegin',u)===u); "
        "d.insertAdjacentText('beforeend','<z'); log(d.innerHTML)",
     "true\n<u></u><b>1</b><i>2</i>&lt;z"},
    // Refused with the DOM's own errors.
    {nullptr,
     EL "var d=$('d'); for (const f of [()=>d.firstChild.append('x',d), ()=>d.append(d), "
        "()=>d.insertAdjacentHTML('middle','x'), ()=>document.createElement('u').insertAdjacentHTML("
        "'beforebegin','x'), ()=>d.append.call({}, 'x'), ()=>document.append('text')]) { try { f(); "
        "log('no error') } catch (e) { log(e.name) } } log(d.innerHTML)",
     "HierarchyRequestError\nHierarchyRequestError\nSyntaxError\nNoModificationAllowedError\nTypeError\n"
     "HierarchyRequestError\n<b>1</b><i>2</i>"},
    {"<template id=t></template>",
     "var t=document.getElementById('t'); t.content.append('x', document.createElement('b')); console.log(t.innerHTML)",
     "x<b></b>"},
};

// The page is http://h/dir/page, as the browser would resolve against it.
bool Resolve(const char* ref, char* out, u32 cap)
{
    const char* base = ref[0] == '/' ? "http://h" : ref[0] == '#' ? "http://h/dir/page" : "http://h/dir/";
    for (u32 i = 0; ref[i] != '\0'; ++i)
        if (ref[i] == ':')
            return false;
    if (Len(base) + Len(ref) >= cap)
        return false;
    u32 n = 0;
    for (const char* part : {base, ref})
        for (u32 i = 0; part[i] != '\0'; ++i)
            out[n++] = part[i];
    out[n] = '\0';
    return true;
}

void RunCases()
{
    for (const Case& c : kCases)
    {
        Arena dom(g_dom, sizeof(g_dom));
        const char* html = c.html ? c.html : kPage;
        Node* doc = ParseHtml(html, Len(html), dom);
        g_console[0] = '\0';
        JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
        Check(ctx != nullptr, "context");
        if (ctx == nullptr)
            return;
        JsDomContextSetUrlResolver(ctx, Resolve);
        const bool ran = static_cast<bool>(JsDomContextRunScript(ctx, c.script, Len(c.script)));
        const u32 n = Len(g_console);
        if (n != 0 && g_console[n - 1] == '\n')
            g_console[n - 1] = '\0';
        if (!ran || !duetos::core::StrEqual(g_console, c.want))
        {
            std::fprintf(stderr, "FAIL: %s\n  ran=%d got \"%s\"\n  want \"%s\"\n", c.script, ran ? 1 : 0, g_console,
                         c.want);
            ++g_failures;
        }
        JsDomContextDestroy(ctx);
    }
}

// What the browser asks and does: a handler set by property or attribute counts
// as a listener, cancels a click, and marks the page for a new layout.
void TestFromTheBrowser()
{
    Arena dom(g_dom, sizeof(g_dom));
    const char* html = "<html><body onkeydown=\"console.log('key ' + event.key); return false\"><a id=a href=x>l</a>"
                       "<img id=i></body></html>";
    Node* doc = ParseHtml(html, Len(html), dom);
    JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
    Check(ctx != nullptr, "browser: context");
    if (ctx == nullptr)
        return;
    Check(JsDomContextHasListener(ctx, "keydown"), "browser: onkeydown attribute counts");
    Check(!JsDomContextHasListener(ctx, "keyup"), "browser: no onkeyup");
    Check(JsDomContextDispatchKey(ctx, nullptr, "keydown", "x", 88), "browser: return false cancels the key");
    const char* script = "var a=document.getElementById('a'); a.onclick=()=>false; document.body.onkeydown=null; "
                         "document.getElementById('i').src='n.png';";
    (void)JsDomContextConsumeDirty(ctx);
    Check(static_cast<bool>(JsDomContextRunScript(ctx, script, Len(script))), "browser: script");
    Check(duetos::core::StrEqual(g_console, "key x\n"), "browser: the attribute ran once");
    Check(JsDomContextConsumeDirty(ctx), "browser: src marks the page dirty");
    Node* link = doc->FirstChildByTag("html")->FirstChildByTag("body")->FirstChildByTag("a");
    Check(JsDomContextDispatchClick(ctx, link), "browser: onclick returning false keeps the link");
    Check(!JsDomContextDispatchKey(ctx, nullptr, "keydown", "x", 88), "browser: removed handler");
    JsDomContextDestroy(ctx);
}

// `hidden` takes the element out of the layout, and clearing it brings it back.
void TestHiddenIsNotDisplayed()
{
    alignas(16) static u8 styleBuf[256 * 1024];
    Arena dom(g_dom, sizeof(g_dom));
    const char* html = "<html><body><p id=p>x</p></body></html>";
    Node* doc = ParseHtml(html, Len(html), dom);
    JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
    const Node* p = doc->FirstChildByTag("html")->FirstChildByTag("body")->FirstChildByTag("p");
    for (const bool hide : {true, false})
    {
        const char* script =
            hide ? "document.getElementById('p').hidden=true" : "document.getElementById('p').hidden=false";
        Check(ctx != nullptr && static_cast<bool>(JsDomContextRunScript(ctx, script, Len(script))), "hidden: script");
        Arena styles(styleBuf, sizeof(styleBuf));
        StyleSheet sheet{};
        AppendUserAgentStyles(sheet, styles);
        const ComputedStyle* cs = ComputeStyles(doc, sheet, styles).Get(p);
        Check(cs != nullptr && (cs->display == Display::None) == hide, "hidden: display");
    }
    JsDomContextDestroy(ctx);
}

// Events on a page whose handler attributes find the listener table full: no
// memory is spent on compiling them over and over.
void TestFullTable()
{
    Arena dom(g_dom, sizeof(g_dom));
    const char* html = "<b id=b onclick=\"console.log('ran')\">x</b><i id=i>y</i>";
    Node* doc = ParseHtml(html, Len(html), dom);
    JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
    const char* script = "var b=document.getElementById('b'), i=document.getElementById('i'), f=()=>0, k; "
                         "for (k=0;k<513;k++) i.addEventListener('x'+k, f); for (k=0;k<60;k++) b.click(); "
                         "console.log('end')";
    Check(ctx != nullptr && static_cast<bool>(JsDomContextRunScript(ctx, script, Len(script))), "full table: script");
    CheckText(g_console, "[web] addEventListener dropped: listener table full\nend\n", "full table");
    JsDomContextDestroy(ctx);
}

// Many replacements use one listener slot, and the table's cap still holds.
void TestSlots()
{
    Arena dom(g_dom, sizeof(g_dom));
    const char* html = "<p id=p>x</p>";
    Node* doc = ParseHtml(html, Len(html), dom);
    JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
    const char* script =
        "var p=document.getElementById('p'), n=0, f=()=>{n++}, g=()=>{n+=100}; for (var k=0;k<2000;k++) { p.onclick = "
        "k%2 "
        "? f : g } p.click(); console.log(n); for (var k=0;k<1500;k++) { p.onclick=f; p.onclick=null } p.click(); "
        "console.log(n)";
    Check(ctx != nullptr && static_cast<bool>(JsDomContextRunScript(ctx, script, Len(script))), "slots: script");
    Check(duetos::core::StrEqual(g_console, "1\n1\n"), "slots: one slot, replaced");
    if (!duetos::core::StrEqual(g_console, "1\n1\n"))
        std::fprintf(stderr, "  got \"%s\"\n", g_console);
    JsDomContextDestroy(ctx);
}

} // namespace

int main()
{
    RunCases();
    TestFromTheBrowser();
    TestSlots();
    TestHiddenIsNotDisplayed();
    TestFullTable();
    std::printf("[test_web_js_dom_props] %s (%u rows, %d failures)\n", g_failures ? "FAIL" : "PASS",
                static_cast<unsigned>(sizeof(kCases) / sizeof(kCases[0])), g_failures);
    return g_failures ? 1 : 0;
}
