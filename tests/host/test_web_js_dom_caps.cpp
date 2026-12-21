/*
 * Hosted test for the js_dom.cpp listener / timer tables: the listener table
 * grows in the JS arena past the old 128-slot bound, a registration past a hard
 * cap is dropped and reported ONCE in the page console, and growth during a
 * dispatch preserves `once` semantics and registrations made inside calls.
 *
 * DP-16: the step budget also covers work done INSIDE one builtin or DOM call.
 * Each hostile snippet repeats a call whose cost grows with page-made data; it
 * must hit the budget (Timeout). The ordinary snippets must not.
 */

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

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
char g_console[1024];

struct Case
{
    const char* label;
    const char* script;
    const char* want; // exact console
};

const Case kCases[] = {
    {"150th of 200 listeners fires",
     "var box=document.getElementById('box'); var hit='';"
     "function h(e){ hit=hit+e.type; }"
     "for(var i=0;i<200;i++) box.addEventListener('t'+i,h);"
     "box.dispatchEvent('t149');"
     "console.log(hit);",
     "t149\n"},
    {"listener cap warns once",
     "var t=document.getElementById('box'); var add=t.addEventListener;"
     "function h(){}"
     "for(var i=0;i<514;i++) add.call(t,'x'+i,h);"
     "console.log('done');",
     "[web] addEventListener dropped: listener table full\ndone\n"},
    {"timer cap warns once",
     "var a=0,b=0;"
     "for(var i=0;i<66;i++){ var id=setTimeout(function(){},100000);"
     " if(i==63) a=id; if(i==64) b=id; }"
     "console.log((a>0)+','+(b===undefined));",
     "[web] setTimeout dropped: timer table full\ntrue,true\n"},
    {"growth during dispatch keeps once semantics",
     "var box2=document.getElementById('box'); var t2=document.getElementById('box'); var log='';"
     "function o(){ log=log+'O'; } function o2(){}"
     "function g(){ for(var k=0;k<40;k++) t2.addEventListener('z'+k,o2); }"
     "box2.addEventListener('click',o,{once:true}); box2.addEventListener('click',g);"
     "for(var i=0;i<29;i++) t2.addEventListener('y'+i,o2);"
     "box2.click(); box2.click();"
     "console.log(log);",
     "O\n"},
    {"listener registered in a function survives its call scope",
     "var lg=''; var tgt=document.getElementById('box');"
     "function reg(el,n){ el.addEventListener('click',function(){ lg=lg+n; }); }"
     "for(var i=0;i<3;i++) reg(tgt,'r'+i);"
     "for(var k=0;k<300;k++){ [k].map(function(x){ return [x,'s'+x]; }); }"
     "tgt.click();"
     "console.log(lg);",
     "r0r1r2\n"},
};

// ---- DP-16: charged builtin and DOM work ----

// Pure-JS snippets run under a small budget: the loop alone costs well under
// it, the work inside the calls is worth several times it.
constexpr u64 kSmallBudget = 100'000;

const Case kChargedJs[] = {
    {"indexOf over 10,000 items", "a.length=10000; for(var i=0;i<1500;i++) a.indexOf(1); console.log('ran');", ""},
    {"includes over 10,000 items", "a.length=10000; for(var i=0;i<1500;i++) a.includes(1); console.log('ran');", ""},
    {"reverse of 10,000 items", "a.length=10000; for(var i=0;i<1500;i++) a.reverse(); console.log('ran');", ""},
    {"shift of 10,000 items", "a.length=10000; for(var i=0;i<1500;i++) a.shift(); console.log('ran');", ""},
    {"length regrown to 10,000", "for(var i=0;i<1500;i++){ a.length=10000; a.length=0; } console.log('ran');", ""},
    {"sort of 10,000 empty items", "a.length=10000; for(var i=0;i<1500;i++) a.sort(); console.log('ran');", ""},
    {"slice dropped by the call scope",
     "a.length=4000; function f(){ a.slice(); return 1; } for(var i=0;i<1500;i++) f(); console.log('ran');", ""},
    {"indexOf comparing long strings",
     "var s='x'.repeat(20000); var t='x'.repeat(19999)+'y'; for(var i=0;i<100;i++) a.push(s);"
     "for(var i=0;i<100;i++) a.indexOf(t); console.log('ran');",
     ""},
    {"=== on long strings",
     "var s='x'.repeat(60000); var t='x'.repeat(60000); var n=0;"
     "for(var i=0;i<1500;i++) if(s===t) n++; console.log('ran');",
     ""},
    {"Object.is on long strings",
     "var s='x'.repeat(60000); var t='x'.repeat(60000); var n=0; var is=Object.is;"
     "for(var i=0;i<1500;i++) if(is(s,t)) n++; console.log('ran');",
     ""},
    {"startsWith with a long prefix",
     "var s='x'.repeat(60000); var t='x'.repeat(59999); for(var i=0;i<1500;i++) s.startsWith(t); console.log('ran');",
     ""},
    {"endsWith with a long suffix",
     "var s='x'.repeat(60000); var t='x'.repeat(59999); for(var i=0;i<1500;i++) s.endsWith(t); console.log('ran');",
     ""},
    {"charCodeAt deep in non-ASCII text",
     "var s='\u00e9'.repeat(60000); for(var i=0;i<1500;i++) s.charCodeAt(59999); console.log('ran');", ""},
    {"trim of blank text", "var s=' '.repeat(60000); for(var i=0;i<1500;i++) s.trim(); console.log('ran');", ""},
    {"Number() of blank text", "var s=' '.repeat(60000); for(var i=0;i<1500;i++) +s; console.log('ran');", ""},
    {"missing key on a wide object",
     "var o={}; for(var i=0;i<2000;i++) o['k'+i]=1; var n=0;"
     "for(var i=0;i<4000;i++) if(o.zz===undefined) n++; console.log('ran');",
     ""},
    {"for-in over a wide object",
     "var o={}; for(var i=0;i<2000;i++) o['k'+i]=1; function f(){ for(var k in o) return 1; }"
     "for(var i=0;i<10;i++) f(); console.log('ran');",
     ""},
};

// DOM snippets run inside a timer callback on a 4,000-element page: the pump's
// budget is 500,000 steps, small enough to reach before the page's JS arena
// fills with the function objects each `document.x` read creates.
const Case kChargedDom[] = {
    {"getElementById miss", "for(var i=0;i<200;i++) document.getElementById('none');", ""},
    {"getElementsByTagName miss", "for(var i=0;i<200;i++) document.getElementsByTagName('zz');", ""},
    {"getElementsByClassName miss", "for(var i=0;i<200;i++) document.getElementsByClassName('zz');", ""},
    {"textContent of the page", "for(var i=0;i<200;i++) b.textContent;", ""},
    {"previousSibling of the last node", "for(var i=0;i<12000;i++) l.previousSibling;", ""},
    {"lastElementChild of the page", "for(var i=0;i<12000;i++) b.lastElementChild;", ""},
};

// Work charged per DOM call. Each snippet runs in a timer callback on two pages
// with the same ids, one with long data and one with short; a counter loop then
// uses up the rest of the pump's budget. What the long data cost shows as a
// lower count. `t` / `d` are the ends of a parent chain, `w` carries many
// attributes and a long class and style.
struct ScanCase
{
    const char* label;
    const char* script;
};
const ScanCase kDomScans[] = {
    {"contains up the parent chain", "var f=t.contains; for(var i=0;i<1000;i++) f.call(t,d);"},
    {"appendChild below the parent chain", "var f=d.appendChild; for(var i=0;i<1000;i++) f.call(d,x);"},
    {"event through the parent chain",
     "function h(){} var a=w.addEventListener; for(var i=0;i<200;i++) a.call(w,'e'+i,h);"
     "var m=document.getElementById('mid'); var f=m.dispatchEvent; for(var i=0;i<30;i++) f.call(m,'zz');"},
    {"hasAttribute", "var f=w.hasAttribute; for(var i=0;i<1000;i++) f.call(w,'zz');"},
    {"getAttribute", "var f=w.getAttribute; for(var i=0;i<1000;i++) f.call(w,'zz');"},
    {"removeAttribute", "var f=w.removeAttribute; for(var i=0;i<1000;i++) f.call(w,'zz');"},
    {"setAttribute over a long list", "var f=w.setAttribute; for(var i=0;i<1000;i++) f.call(w,'last','1');"},
    {"dataset", "var s=w.dataset; for(var i=0;i<1000;i++) s.zz;"},
    {"classList.contains", "var l=w.classList; var f=l.contains; for(var i=0;i<500;i++) f.call(l,'zz');"},
    {"classList.length", "var l=w.classList; for(var i=0;i<500;i++) l.length;"},
    {"classList.item", "var l=w.classList; var f=l.item; for(var i=0;i<500;i++) f.call(l,999999);"},
    {"style property", "var s=w.style; for(var i=0;i<500;i++) s.color;"},
};

// Ordinary page work on the same 4,000-element page.
const Case kOrdinaryDom[] = {
    {"600 id lookups", "var n=0; for(var i=0;i<600;i++) if(document.getElementById('last')) n++; console.log(n);",
     "600\n"},
    {"table build, sort and JSON",
     "var rows=[]; for(var i=0;i<40;i++) rows.push({id:(i*37)%40,name:'row'+i});"
     "rows.sort(function(x,y){return x.id-y.id;});"
     "var t=document.getElementById('last'); var h='';"
     "for(var i=0;i<rows.length;i++) h+='<b>'+rows[i].name.toUpperCase()+'</b>';"
     "t.innerHTML=h; var c=JSON.parse(JSON.stringify(rows.slice(0,20)));"
     "console.log(t.children.length+','+c.length+','+rows.indexOf(rows[39]));",
     "40,20,39\n"},
    {"queue drained with shift",
     "var q=[]; for(var i=0;i<1000;i++) q.push(i); var s=0;"
     "while(q.length) s+=q.shift(); console.log(s);",
     "499500\n"},
};

void ExpectCharged(const char* label, const duetos::core::Result<void>& status)
{
    if (status || status.error() != duetos::core::ErrorCode::Timeout)
    {
        std::fprintf(stderr, "FAIL: %s: want Timeout, got ok=%d err=%d console '%s'\n", label, int(bool(status)),
                     status ? 0 : int(status.error()), g_console);
        ++g_failures;
    }
}

Attr* AddAttr(Arena& dom, Node* n, const std::string& name, const std::string& value)
{
    Attr* a = dom.AllocAttr();
    a->name = dom.CopyString(name.c_str(), static_cast<u32>(name.size()));
    a->value = dom.CopyString(value.c_str(), static_cast<u32>(value.size()));
    if (n->attrsTail)
        n->attrsTail->next = a;
    else
        n->attrs = a;
    n->attrsTail = a;
    return a;
}

Node* AddChildElement(Arena& dom, Node* parent)
{
    Node* n = dom.AllocNode();
    n->tag = "div";
    n->parent = parent;
    if (parent->lastChild)
        parent->lastChild->nextSibling = n;
    else
        parent->firstChild = n;
    parent->lastChild = n;
    return n;
}

// The parser caps nesting, so the tree a script would build is linked here.
Node* BuildScanPage(Arena& dom, bool longData)
{
    const char* html = "<html><body><div id='top'></div><p id='wide'></p><b id='x'></b></body></html>";
    Node* doc = ParseHtml(html, static_cast<u32>(duetos::core::StrLen(html)), dom);
    Node* top = doc->FirstChildByTag("html")->FirstChildByTag("body")->FirstChildByTag("div");
    const int many = longData ? 3000 : 3;
    const usize text = longData ? 100000 : 100;
    Node* deep = top;
    for (int i = 0; i < many; ++i)
    {
        deep = AddChildElement(dom, deep);
        if (i == many / 10) // a dispatch wraps every ancestor, so the JS arena limits its depth
            AddAttr(dom, deep, "id", "mid");
    }
    AddAttr(dom, deep, "id", "deep");
    Node* wide = top->nextSibling;
    std::string words;
    while (words.size() < text)
        words += "abcdefg ";
    std::string style;
    while (style.size() < text)
        style += "width: 10px; ";
    AddAttr(dom, wide, "class", words);
    AddAttr(dom, wide, "style", style);
    for (int i = 0; i < many; ++i)
        AddAttr(dom, wide, "a" + std::to_string(i), "1");
    AddAttr(dom, wide, "last", "1");
    return doc;
}

// How far a counter gets on what `c` leaves of the pump's budget. 0 or -1
// means the snippet itself failed.
long CountAfterScan(const ScanCase& c, Arena& dom, bool longData)
{
    Node* doc = BuildScanPage(dom, longData);
    g_console[0] = '\0';
    JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
    const std::string src =
        std::string("var t=document.getElementById('top'); var d=document.getElementById('deep');"
                    "var w=document.getElementById('wide'); var x=document.getElementById('x'); var n=0;"
                    "setTimeout(function(){ ") +
        c.script + " while(true) n++; },0);";
    const char* ask = "console.log(n);";
    const bool ok = ctx != nullptr && bool(JsDomContextRunScript(ctx, src.c_str(), static_cast<u32>(src.size()))) &&
                    JsDomContextRunTimers(ctx, 1000) == 1 &&
                    bool(JsDomContextRunScript(ctx, ask, static_cast<u32>(duetos::core::StrLen(ask))));
    JsDomContextDestroy(ctx);
    return ok ? std::strtol(g_console, nullptr, 10) : -1;
}

// Runs `c` in a timer callback; the pump's budget must stop it.
void ExpectCallbackStopped(const Case& c, Node* doc, Arena& dom, const char* setup)
{
    g_console[0] = '\0';
    JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
    const std::string src =
        std::string(setup) + " var end='stopped'; setTimeout(function(){ " + c.script + " end='ran'; },0);";
    const bool armed = ctx != nullptr && bool(JsDomContextRunScript(ctx, src.c_str(), static_cast<u32>(src.size())));
    const u32 fired = armed ? JsDomContextRunTimers(ctx, 1000) : 0;
    // The pump does not publish the console, so ask a second script.
    const char* ask = "console.log(end);";
    const bool asked = armed && bool(JsDomContextRunScript(ctx, ask, static_cast<u32>(duetos::core::StrLen(ask))));
    if (!asked || fired != 1 || !duetos::core::StrEqual(g_console, "stopped\n"))
    {
        std::fprintf(stderr, "FAIL: %s: want the callback stopped, got armed=%d asked=%d fired=%u console '%s'\n",
                     c.label, int(armed), int(asked), fired, g_console);
        ++g_failures;
    }
    JsDomContextDestroy(ctx);
}

void RunChargedCases()
{
    std::vector<u8> js(4u * 1024u * 1024u);
    for (const Case& c : kChargedJs)
    {
        const std::string src = std::string("var a=[];") + c.script;
        js::EvalConfig cfg;
        cfg.stepBudget = kSmallBudget;
        g_console[0] = '\0';
        ExpectCharged(c.label, js::JsEval(src.c_str(), static_cast<u32>(src.size()), nullptr, g_console,
                                          sizeof(g_console), cfg, js.data(), js.size()));
    }

    std::string html = "<html><body>";
    for (int i = 0; i < 3999; ++i)
        html += "<i></i>";
    html += "<div id='last'></div></body></html>";
    std::vector<u8> mem(8u * 1024u * 1024u);
    for (const Case& c : kChargedDom)
    {
        Arena dom(mem.data(), mem.size());
        Node* doc = ParseHtml(html.c_str(), static_cast<u32>(html.size()), dom);
        ExpectCallbackStopped(c, doc, dom, "var b=document.body; var l=b.lastChild;");
    }
    for (const ScanCase& c : kDomScans)
    {
        Arena longDom(mem.data(), mem.size());
        const long longCount = CountAfterScan(c, longDom, true);
        Arena shortDom(mem.data(), mem.size());
        const long shortCount = CountAfterScan(c, shortDom, false);
        // Every snippet's long data is worth at least 5% of the pump's budget.
        if (longCount <= 0 || shortCount <= 0 || longCount * 100 > shortCount * 95)
        {
            std::fprintf(stderr, "FAIL: %s: long data not charged (count %ld, short data %ld)\n", c.label, longCount,
                         shortCount);
            ++g_failures;
        }
    }
    for (const Case& c : kOrdinaryDom)
    {
        Arena dom(mem.data(), mem.size());
        Node* doc = ParseHtml(html.c_str(), static_cast<u32>(html.size()), dom);
        g_console[0] = '\0';
        const JsDomResult r = JsRunOnDocument(doc, c.script, static_cast<u32>(duetos::core::StrLen(c.script)), dom,
                                              g_console, sizeof(g_console));
        if (!r.status || !duetos::core::StrEqual(g_console, c.want))
        {
            std::fprintf(stderr, "FAIL: ordinary: %s (ok=%d err=%d) want '%s' got '%s'\n", c.label, int(bool(r.status)),
                         r.status ? 0 : int(r.status.error()), c.want, g_console);
            ++g_failures;
        }
    }
}
} // namespace

int main()
{
    const char* html = "<html><body><div id='box'></div></body></html>";
    for (const Case& c : kCases)
    {
        Arena dom(g_dom, sizeof(g_dom));
        Node* doc = ParseHtml(html, static_cast<u32>(duetos::core::StrLen(html)), dom);
        g_console[0] = '\0';
        JsDomResult r = JsRunOnDocument(doc, c.script, static_cast<u32>(duetos::core::StrLen(c.script)), dom, g_console,
                                        sizeof(g_console));
        if (!r.status || !duetos::core::StrEqual(g_console, c.want))
        {
            std::fprintf(stderr, "FAIL: %s (status ok=%d err=%d) want '%s' got '%s'\n", c.label, int(bool(r.status)),
                         r.status ? 0 : int(r.status.error()), c.want, g_console);
            ++g_failures;
        }
    }
    RunChargedCases();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_js_dom_caps] FAILED (%d)\n", g_failures);
        return 1;
    }
    std::printf("[test_web_js_dom_caps] PASS\n");
    return 0;
}
