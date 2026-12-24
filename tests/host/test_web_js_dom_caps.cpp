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
using duetos::core::Result;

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
    {"splice at the front of 10,000 items",
     "a.length=10000; for(var i=0;i<1500;i++) a.splice(0,1); console.log('ran');", ""},
    {"encodeURI that fails at the end of a long string",
     "var s='x'.repeat(60000)+'\\ud800'; var f=0;"
     "for(var i=0;i<1500;i++){ try{ encodeURI(s); }catch(e){ f++; } } console.log('ran');",
     ""},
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
    // A string remembers the character it looked up last, so only a jump walks.
    {"charCodeAt far apart in non-ASCII text",
     "var s='\u00e9'.repeat(60000); for(var i=0;i<1500;i++){ s.charCodeAt(59999); s.charCodeAt(30000); } "
     "console.log('ran');",
     ""},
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
    // Work of a call that no step of the page's own code pays for.
    {"yield with 2,496 arguments pending",
     "for(var i=0;i<96;i++) a.push(i); var n=0; var one={value:1,done:false}; var end={done:true};"
     "var many={[Symbol.iterator](){ return this; }, next(){ return n++<1500 ? one : end; }};"
     "function* g(){ "
     "Math.max(...a,...a,...a,...a,...a,...a,...a,...a,...a,...a,...a,...a,...a,...a,...a,...a,...a,...a,"
     "...a,...a,...a,...a,...a,...a,...a,...a,yield* many); } for(const v of g()){} console.log('ran');",
     ""},
    {"apply with 4,000 items",
     "a.length=4000; function f(){} for(var i=0;i<3000;i++) f.apply(null,a); console.log('ran');", ""},
    {"4,000 bound arguments",
     "a.length=4000; function f(){} var h=f.bind(null,...a); for(var i=0;i<3000;i++) h(); console.log('ran');", ""},
    {"rest parameter of 4,000 items",
     "a.length=4000; function f(...r){ return 1; } for(var i=0;i<1000;i++) f.apply(null,a); console.log('ran');", ""},
    {"spread of a long string into a call",
     "var s='x'.repeat(4000); for(var i=0;i<60;i++) isNaN(...s); console.log('ran');", ""},
    {"string returned through 60 calls",
     "var s='x'.repeat(8000); function r(n){ return n ? r(n-1) : s+s; } for(var i=0;i<100;i++) r(60);"
     "console.log('ran');",
     ""},
};

// Source text whose cost lies in what stands beside the code that runs.
// `many` is repeated `count` times between `head` and `tail`; its `@` becomes a
// name of its own each time.
struct RepeatCase
{
    const char* label;
    const char* head;
    const char* many;
    u32 count;
    const char* tail;
};
const RepeatCase kChargedSource[] = {
    {"await with 4,000 arguments pending",
     "var a=[]; a.length=2000; async function f(){ for(var i=0;i<20;i++) Math.max(...a,...a", ",await 1", 40,
     "); } f();"},
    {"statements behind a return", "function f(){ return 1;", "q;", 2000, "} for(var i=0;i<5000;i++) f();"},
    {"nested statements behind a return", "function f(){ return 1;", "if(q){}", 1000, "} for(var i=0;i<5000;i++) f();"},
    {"statements behind a break", "for(var i=0;i<5000;i++){ l:{ break l;", "q;", 2000, "} }"},
    {"string literal", "for(var i=0;i<8000;i++) '", "x", 20000, "';"},
    {"template text", "for(var i=0;i<4000;i++) `${1}", "x", 20000, "`;"},
    {"tagged template text", "function t(){ return 1; } for(var i=0;i<4000;i++) t`${1}", "x", 20000, "`;"},
    {"class with many methods", "for(var i=0;i<300;i++){ class A{", "m(){}", 1000, "} }"},
    {"new of a class with many methods", "class A{", "m(){}", 2000, "} for(var i=0;i<4000;i++) new A();"},
    {"let bindings copied for each pass", "for(let i=0", ",@", 1000, ";i<4000;i++){}"},
    {"lookup among many names", "var z0", ",@", 2000, "; function f(){ for(var i=0;i<6000;i++) zz; } var zz; f();"},
    {"call with many parameters", "function f(p", ",@", 500, "){} for(var i=0;i<400;i++) f();"},
};

// Property lookups with page-made cost: long keys, long prototype chains and
// slots left behind by deletes. Setup common to all: `s` / `t` are 60,000-byte
// keys differing in the last byte, `o` holds `s`, `p` ends a 3,000-link chain,
// `d` had 800 properties and keeps none.
const char* const kLookupSetup =
    "var x='x'.repeat(60000); var s=x+'a'; var t=x+'b'; var o={}; o[s]=1; var n=0; var i=0;"
    "var p={}; for(i=0;i<3000;i++) p=Object.create(p); var q={}; function F(){}"
    "var d={}; for(i=0;i<800;i++) d['k'+i]=1; for(i=0;i<800;i++) delete d['k'+i];";
const Case kChargedLookups[] = {
    {"read of a missing long key", "for(i=0;i<1500;i++) o[t];", ""},
    {"read of a present long key", "for(i=0;i<1500;i++) o[s];", ""},
    {"read of a prefix of a long key", "for(i=0;i<1500;i++) o[x];", ""},
    {"overwrite of a long key", "for(i=0;i<1500;i++) o[s]=2;", ""},
    {"long key made and dropped", "function f(){ var z={}; z[s]=1; return 1; } for(i=0;i<1500;i++) f();", ""},
    {"long key in a literal", "function f(){ var z={[s]:1}; return 1; } for(i=0;i<1500;i++) f();", ""},
    {"in with a long key", "for(i=0;i<1500;i++) t in o;", ""},
    {"hasOwnProperty with a long key", "for(i=0;i<1500;i++) o.hasOwnProperty(t);", ""},
    {"propertyIsEnumerable with a long key", "for(i=0;i<1500;i++) o.propertyIsEnumerable(t);", ""},
    {"Object.hasOwn with a long key", "var h=Object.hasOwn; for(i=0;i<1500;i++) h(o,t);", ""},
    {"Object.hasOwn on a function with a long key", "F[s]=1; var h=Object.hasOwn; for(i=0;i<1500;i++) h(F,t);", ""},
    {"delete of a long key", "for(i=0;i<1500;i++) delete o[t];", ""},
    {"long key on a function", "F[s]=1; for(i=0;i<1500;i++) F[t];", ""},
    {"getOwnPropertyDescriptor with a long key",
     "var g=Object.getOwnPropertyDescriptor; function f(){ g(o,t); return 1; } for(i=0;i<1500;i++) f();", ""},
    {"read through a long chain", "for(i=0;i<3000;i++) p.zz;", ""},
    {"write through a long chain", "for(i=0;i<3000;i++){ p.zz=1; delete p.zz; }", ""},
    {"in through a long chain", "for(i=0;i<3000;i++) 'zz' in p;", ""},
    {"symbol read through a long chain", "var y=Symbol.iterator; for(i=0;i<3000;i++) p[y];", ""},
    {"symbol in through a long chain", "var y=Symbol.iterator; for(i=0;i<3000;i++) y in p;", ""},
    {"instanceof through a long chain", "for(i=0;i<3000;i++) p instanceof F;", ""},
    {"instanceof Object through a long chain", "for(i=0;i<3000;i++) p instanceof Object;", ""},
    {"isPrototypeOf through a long chain", "for(i=0;i<3000;i++) q.isPrototypeOf(p);", ""},
    {"__proto__ cycle check", "for(i=0;i<3000;i++) q.__proto__=p;", ""},
    {"setPrototypeOf cycle check", "var g=Object.setPrototypeOf; for(i=0;i<3000;i++) g(q,p);", ""},
    {"read on an emptied object", "for(i=0;i<8000;i++) d.zz;", ""},
    {"Object.keys of an emptied object", "var g=Object.keys; function f(){ g(d); return 1; } for(i=0;i<8000;i++) f();",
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
    // The type has a listener (on another node): a dispatch of a type that
    // nobody listens for no longer walks the chain at all.
    {"event through the parent chain",
     "function h(){} var a=w.addEventListener; for(var i=0;i<200;i++) a.call(w,'e'+i,h);"
     "var m=document.getElementById('mid'); var f=m.dispatchEvent; for(var i=0;i<30;i++) f.call(m,'e7');"},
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

void ExpectOk(const char* label, const duetos::core::Result<void>& status)
{
    if (!status)
    {
        std::fprintf(stderr, "FAIL: %s: want ok, got err=%d console '%s'\n", label, int(status.error()), g_console);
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

    const auto eval = [&js](const std::string& src, u64 budget)
    {
        js::EvalConfig cfg;
        cfg.stepBudget = budget;
        g_console[0] = '\0';
        return js::JsEval(src.c_str(), static_cast<u32>(src.size()), nullptr, g_console, sizeof(g_console), cfg,
                          js.data(), js.size());
    };
    // The setup and the loop on their own must fit the budget, or a Timeout
    // would prove nothing.
    constexpr u64 kLookupBudget = 200'000;
    ExpectOk("lookup setup", eval(std::string(kLookupSetup) + "for(i=0;i<8000;i++) q.a;", kLookupBudget));
    for (const Case& c : kChargedLookups)
        ExpectCharged(c.label, eval(std::string(kLookupSetup) + c.script, kLookupBudget));
    // One parse of many long keys with a common prefix compares each new key
    // with all earlier ones; it must stop inside the call.
    ExpectCharged("JSON.parse of many long keys",
                  eval("var x='x'.repeat(1000); var k=[]; for(var i=0;i<300;i++) k.push('\"'+x+i+'\":1');"
                       "JSON.parse('{'+k.join(',')+'}');",
                       50'000));
    // Variable names are keys too.
    const std::string name(10000, 'v');
    ExpectOk("long variable name", eval("var " + name + "a=1; var i=0; " + name + "a;", kSmallBudget));
    ExpectCharged("read of a long variable name",
                  eval("var " + name + "a=1; for(var i=0;i<5000;i++) " + name + "a;", kSmallBudget));
    ExpectCharged("write of a long variable name",
                  eval("var " + name + "a=1; for(var i=0;i<5000;i++) " + name + "a=2;", kSmallBudget));
    ExpectCharged("parameter with a long name",
                  eval("function f(" + name + "a){ return 1; } for(var i=0;i<5000;i++) f(1);", kSmallBudget));
    ExpectCharged("function expression that uses its own long name",
                  eval("function f(){ (function " + name + "a(){ return " + name +
                           "a; }); return 1; } for(var i=0;i<5000;i++) f();",
                       kSmallBudget));

    for (const RepeatCase& c : kChargedSource)
    {
        const auto source = [&c](u32 count)
        {
            std::string src = c.head;
            for (u32 i = 0; i < count; ++i)
                for (const char* p = c.many; *p != '\0'; ++p)
                    src += *p == '@' ? "n" + std::to_string(i) : std::string(1, *p);
            return src + c.tail;
        };
        ExpectOk(c.label, eval(source(1), kSmallBudget)); // the loop itself fits
        ExpectCharged(c.label, eval(source(c.count), kSmallBudget));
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

void Expect(bool ok, const char* label, const char* got = "")
{
    if (!ok)
    {
        std::fprintf(stderr, "FAIL: %s got '%s'\n", label, got);
        ++g_failures;
    }
}

Result<void> RunText(JsDomContext* ctx, const char* script)
{
    return JsDomContextRunScript(ctx, script, static_cast<u32>(duetos::core::StrLen(script)));
}

JsDomContext* OpenPage(Arena& dom, const char* html, Node*& doc)
{
    doc = ParseHtml(html, static_cast<u32>(duetos::core::StrLen(html)), dom);
    g_console[0] = '\0';
    JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
    if (ctx == nullptr)
        std::abort();
    return ctx;
}

// A page that fills its script memory gets OutOfMemory from the binding that
// could not copy a string, never a String value without a string behind it.
void TestStringOutOfMemory()
{
    static char html[61 * 1024];
    u32 n = 0;
    for (const char* p = "<div id='box' x='"; *p; ++p)
        html[n++] = *p;
    for (u32 i = 0; i < 60000; ++i)
        html[n++] = '7';
    for (const char* p = "'></div>"; *p; ++p)
        html[n++] = *p;
    html[n] = '\0';
    const char* const scripts[] = {
        "var el=document.getElementById('box'); var a=[];"
        "for(var i=0;i<10;i++){ var v=el.getAttribute('x'); a.push(v); parseInt(v); }",
        "var el=document.getElementById('box'); var a=[];"
        "for(var i=0;i<10;i++){ var v=el.getAttribute('x'); a.push(v); parseFloat(v); }",
        "var el=document.getElementById('box'); var a=[];"
        "for(var i=0;i<10;i++){ var v=el.dataset.x; a.push(v||el.getAttribute('x')); }",
    };
    for (const char* script : scripts)
    {
        Arena dom(g_dom, sizeof(g_dom));
        Node* doc = nullptr;
        JsDomContext* ctx = OpenPage(dom, html, doc);
        Expect(static_cast<bool>(RunText(ctx, "console.log(document.getElementById('box').getAttribute('x').length);")),
               "60 KB attribute is readable once");
        Expect(duetos::core::StrEqual(g_console, "60000\n"), "attribute length", g_console);
        const Result<void> r = RunText(ctx, script);
        Expect(!r && r.error() == duetos::core::ErrorCode::OutOfMemory, "full script memory is reported", script);
        JsDomContextDestroy(ctx);
    }
}

// `s += x` as a statement appends in place when its variable holds the only
// reference to the string (JsOwnedStr in object.h). Every case that makes a
// second reference first must still see an immutable string.
void TestStringAppend()
{
    const char* html = "<html><body><div id='box'></div></body></html>";
    struct AppendCase
    {
        const char* label;
        std::string script;
        const char* want;
    };
    const std::string row(100, 'r');
    const AppendCase cases[] = {
        {"200 rows of 100 bytes fit in a tab's script memory",
         "var s=''; for (var i=0;i<200;i++) s += '" + row +
             "'; console.log(s.length, s.charAt(19999), s.charAt(20000)==='')",
         "20000 r true\n"},
        {"two strings made from one keep their own text", "var a='x'; var b=a+'y'; var c=a+'z'; console.log(b+c)",
         "xyxz\n"},
        {"a copy taken before an append keeps the old text",
         "var s='a'; s+='b'; var t=s; s+='c'; s+='d'; console.log(t, s)", "ab abcd\n"},
        {"an array element taken before an append keeps the old text",
         "var s='a'; s+='b'; s+='c'; var arr=[s]; s+='d'; s+='e'; console.log(arr[0], s)", "abc abcde\n"},
        {"a closure that read the variable keeps what it read",
         "var s=''; function get(){ return s } s+='a'; s+='b'; var g=get(); s+='c'; console.log(g, s, get())",
         "ab abc abc\n"},
        {"an argument keeps its text while the callee's variable grows",
         "function f(p){ p+='1'; p+='2'; return p } var s='a'; s+='b'; var r=f(s); s+='c'; console.log(r, s)",
         "ab12 abc\n"},
        {"a per-iteration binding keeps each iteration's text",
         "var fs=[]; for (let s='a', i=0; i<3; i++) { s += i; s += '.'; fs.push(function(){ return s }) }"
         "console.log(fs[0](), fs[1](), fs[2]())",
         "a0. a0.1. a0.1.2.\n"},
        {"the right-hand side may read the variable", "var s='a'; s+='b'; s += s; s += s; console.log(s)",
         "abababab\n"},
        {"the right-hand side may assign the variable", "var s='a'; s+='b'; s += (s='q', 'z'); s+='!'; console.log(s)",
         "abz!\n"},
        {"a call on the right may append to the variable: the text read first counts",
         "var s='a'; s+='b'; function f(){ s+='z'; return 'y' } s += f(); s+='!'; console.log(s)", "aby!\n"},
        {"the same when that append moves the text to a larger buffer",
         "var s='a'; s+='b'; function f(){ for (var i=0;i<50;i++) s+='zz'; return 'y' } s += f(); console.log(s)",
         "aby\n"},
        {"an object on the right may append to the variable while it converts",
         "var s='a'; s+='b'; s += { toString: function(){ s+='z'; return 'c' } }; s+='d'; console.log(s)", "abcd\n"},
        {"an empty result on the right after such an append",
         "var s='a'; s+='b'; var t; function f(){ s+='z'; t=s; s+='y'; return '' } s += f(); s+='c'; console.log(s, t)",
         "abc abz\n"},
        {"an object on the right may read the variable while it converts",
         "var s='a'; s+='b'; var k; s += { toString: function(){ k = s; return 'c' } }; s+='d'; console.log(k, s)",
         "ab abcd\n"},
        {"numbers, booleans, null and undefined convert as with +",
         "var s='n'; s+=1; s+=true; s+=null; s+=undefined; s+=1.5; s+=-0; console.log(s)", "n1truenullundefined1.50\n"},
        {"a surrogate pair split over two appends is one code point",
         "var s='x'; s+='\\uD83D'; s+='\\uDE00'; s+='y';"
         "console.log(s.length, s.codePointAt(1), s === 'x\\uD83D\\uDE00y')",
         "4 128512 true\n"},
        {"length and indexing follow an append behind non-ASCII text",
         "var s='\\u00E9'; s+='a'; s+='\\u00FC'; s+='b'; console.log(s.length, s.charAt(3), s.charCodeAt(2))",
         "4 b 252\n"},
        {"a function returns what it built",
         "function build(n){ var s=''; for (var i=0;i<n;i++) s += 'ab'; return s }"
         "var r=build(50), r2=build(3); console.log(r.length, r2, build(0) === '')",
         "100 ababab true\n"},
        {"empty pieces", "var s=''; s+=''; s+=''; var t='a'; t+=''; t+='b'; t+=''; console.log('['+s+']', t, t.length)",
         "[] ab 2\n"},
        {"a variable that was a number first", "var v=1; v+=1; v+='x'; v+='y'; v+=2; console.log(v)", "2xy2\n"},
        {"an undeclared variable", "g1='a'; g1+='b'; g1+='c'; console.log(g1)", "abc\n"},
        {"a property is appended to as before",
         "var o={h:''}; for (var i=0;i<20;i++) o.h += 'ab'; var p=o.h; o.h+='!'; console.log(o.h.length, p.length)",
         "41 40\n"},
        {"text handed to the page is the text at that moment",
         "var s='a'; s+='b'; var el=document.getElementById('box'); el.setAttribute('title', s); s+='c';"
         "el.id=s; s+='d'; console.log(el.getAttribute('title'), el.id, s)",
         "ab abc abcd\n"},
    };
    for (const AppendCase& c : cases)
    {
        Arena dom(g_dom, sizeof(g_dom));
        Node* doc = nullptr;
        JsDomContext* ctx = OpenPage(dom, html, doc);
        const Result<void> r = RunText(ctx, c.script.c_str());
        Expect(static_cast<bool>(r) && duetos::core::StrEqual(g_console, c.want), c.label, g_console);
        JsDomContextDestroy(ctx);
    }
    // The buffer doubles until the script memory is full; then the fault is
    // OutOfMemory, and the text built so far was never cut short or overrun.
    {
        Arena dom(g_dom, sizeof(g_dom));
        Node* doc = nullptr;
        JsDomContext* ctx = OpenPage(dom, html, doc);
        const Result<void> r = RunText(ctx, "var s=''; for (;;) s += '0123456789abcdef';");
        Expect(!r && r.error() == duetos::core::ErrorCode::OutOfMemory, "an endless append ends with OutOfMemory");
        JsDomContextDestroy(ctx);
    }
}

const Node* FindScript(const Node* n)
{
    for (const Node* c = n->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Element && c->tag != nullptr && duetos::core::StrEqual(c->tag, "script"))
            return c;
        if (const Node* hit = FindScript(c))
            return hit;
    }
    return nullptr;
}

// `count` statements `note('<80 characters>');` after a definition of note().
const char* CallScript(u32 count, const char* tail)
{
    static char text[16 * 1024];
    u32 n = 0;
    auto put = [&](const char* s)
    {
        for (; *s; ++s)
            text[n++] = *s;
    };
    put("function note(s){ total+=s.length; } var total=0;\n");
    for (u32 i = 0; i < count; ++i)
    {
        put("note('");
        for (u32 k = 0; k < 80; ++k)
            text[n++] = static_cast<char>('a' + (i + k) % 26);
        put("');\n");
    }
    put(tail);
    text[n] = '\0';
    return text;
}

void TestScriptSize()
{
    const char* html = "<html><body><div id='box'></div></body></html>";
    {
        Arena dom(g_dom, sizeof(g_dom));
        Node* doc = nullptr;
        JsDomContext* ctx = OpenPage(dom, html, doc);
        const char* script = CallScript(60, "console.log('done '+total);");
        Expect(duetos::core::StrLen(script) > 5000, "script is more than 5 KB");
        Expect(static_cast<bool>(RunText(ctx, script)), "a 6 KB inline script runs");
        Expect(duetos::core::StrEqual(g_console, "done 4800\n"), "6 KB script output", g_console);
        JsDomContextDestroy(ctx);
    }
    {
        Arena dom(g_dom, sizeof(g_dom));
        Node* doc = nullptr;
        JsDomContext* ctx = OpenPage(dom, html, doc);
        for (u32 i = 0; i < 5; ++i)
            Expect(static_cast<bool>(RunText(ctx, CallScript(15, "console.log(total);"))), "1.5 KB script in a row");
        Expect(duetos::core::StrEqual(g_console, "1200\n1200\n1200\n1200\n1200\n"), "five scripts", g_console);
        JsDomContextDestroy(ctx);
    }
    {
        // Rejected scripts leave nothing behind, and the page console says why.
        Arena dom(g_dom, sizeof(g_dom));
        Node* doc = nullptr;
        JsDomContext* ctx = OpenPage(dom, html, doc);
        Expect(!RunText(ctx, "var a=1;\nvar b=;\n"), "a syntax error rejects the script");
        Expect(duetos::core::StrEqual(g_console, "[web] script error, line 2: unexpected token in expression\n"),
               "syntax error is in the page console", g_console);
        Expect(!RunText(ctx, "\n\nvar s='open;\n"), "a lexical error rejects the script");
        Expect(duetos::core::StrEqual(g_console, "[web] script error, line 2: unexpected token in expression\n"
                                                 "[web] script error, line 3: newline in string literal\n"),
               "lexical error is in the page console", g_console);
        for (u32 i = 0; i < 200; ++i)
            (void)RunText(ctx, CallScript(15, "var c=;"));
        Expect(static_cast<bool>(RunText(ctx, CallScript(15, "document.getElementById('box').textContent='ran';"))),
               "a good script still runs after 200 rejected ones");
        JsDomContextDestroy(ctx);
    }
    {
        // The syntax tree does not point into the <script> element's text.
        static const char page[] =
            "<html><body><script id='me'>var seen=41; setTimeout(function(){ seen=seen+1; "
            "console.log('seen '+seen); },10); document.getElementById('me').textContent="
            "'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx';</script></body></html>";
        Arena dom(g_dom, sizeof(g_dom));
        Node* doc = nullptr;
        JsDomContext* ctx = OpenPage(dom, page, doc);
        const Node* script = FindScript(doc);
        if (script == nullptr || script->firstChild == nullptr)
            std::abort();
        JsDomContextSetClock(ctx, 1000);
        Expect(static_cast<bool>(RunText(ctx, script->firstChild->text)), "script that edits its own element");
        Expect(script->firstChild->text[0] == 'x', "the element's text changed in place");
        Expect(JsDomContextRunTimers(ctx, 1010) == 1, "its timer fires");
        Expect(static_cast<bool>(RunText(ctx, "0;")), "a script run copies the console out");
        Expect(duetos::core::StrEqual(g_console, "seen 42\n"), "callback keeps its variable names", g_console);
        JsDomContextDestroy(ctx);
    }
}

const Node* FindById(const Node* n, const char* id)
{
    for (const Node* c = n->firstChild; c != nullptr; c = c->nextSibling)
    {
        const char* v = c->kind == NodeKind::Element ? c->GetAttr("id") : nullptr;
        if (v != nullptr && duetos::core::StrEqual(v, id))
            return c;
        if (const Node* hit = FindById(c, id))
            return hit;
    }
    return nullptr;
}

void TestRemoveAttributeIsDrawn()
{
    Arena dom(g_dom, sizeof(g_dom));
    Node* doc = nullptr;
    JsDomContext* ctx = OpenPage(dom, "<div id='box' style='display:none'>Menu</div><p id='btn'>x</p>", doc);
    Expect(static_cast<bool>(RunText(ctx, "var m=document.getElementById('box');"
                                          "document.getElementById('btn').addEventListener('click',"
                                          "function(){ m.removeAttribute('style'); console.log('ran'); });")),
           "listener registered");
    Node* btn = const_cast<Node*>(FindById(doc, "btn"));
    if (btn == nullptr)
        std::abort();
    (void)JsDomContextConsumeDirty(ctx);
    (void)JsDomContextDispatchClick(ctx, btn);
    Expect(JsDomContextConsumeDirty(ctx), "removing an attribute asks for a layout");
    Expect(FindById(doc, "box")->GetAttr("style") == nullptr, "the attribute is gone");
    (void)JsDomContextDispatchClick(ctx, btn);
    Expect(!JsDomContextConsumeDirty(ctx), "removing an absent attribute does not");
    Expect(static_cast<bool>(RunText(ctx, "console.log('end');")), "script after the clicks");
    Expect(duetos::core::StrEqual(g_console, "ran\nran\nend\n"), "listener ran twice", g_console);
    JsDomContextDestroy(ctx);
}
} // namespace

// Property-key equality against the UTF-16 definition, over every pair of
// short strings built from pieces that fuse, split or are malformed.
void TestKeyEquality()
{
    const char* const pieces[] = {"a",    "b",    "\xC3", "\x83",         "\xC3\x83",         "\xED\xA0\x80",
                                  "\xED", "\xB0", "\x80", "\xED\xB0\x80", "\xF0\x90\x80\x80", "\xF0\x90"};
    std::vector<std::string> all{""};
    for (std::size_t from = 0, round = 0; round < 3; ++round)
    {
        const std::size_t to = all.size();
        for (std::size_t i = from; i < to; ++i)
            for (const char* p : pieces)
                all.push_back(all[i] + p);
        from = to;
    }
    int wrong = 0;
    for (const std::string& a : all)
        for (const std::string& b : all)
        {
            const js::JsString ja{a.data(), static_cast<u32>(a.size()), 0, 0};
            const js::JsString jb{b.data(), static_cast<u32>(b.size()), 0, 0};
            const bool want = js::CompareStringsUtf16(&ja, &jb) == 0;
            wrong += js::EqualWtf8Bytes(a.data(), ja.len, b.data(), jb.len) != want;
        }
    if (wrong != 0)
    {
        std::fprintf(stderr, "FAIL: key equality: %d pairs differ from the UTF-16 definition\n", wrong);
        ++g_failures;
    }
}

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
    TestKeyEquality();
    TestStringOutOfMemory();
    TestStringAppend();
    TestScriptSize();
    TestRemoveAttributeIsDrawn();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_js_dom_caps] FAILED (%d)\n", g_failures);
        return 1;
    }
    std::printf("[test_web_js_dom_caps] PASS\n");
    return 0;
}
