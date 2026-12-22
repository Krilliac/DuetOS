/*
 * Hosted test for the js_dom.cpp listener / timer tables: the listener table
 * grows in the JS arena past the old 128-slot bound, a registration past a hard
 * cap is dropped and reported ONCE in the page console, and growth during a
 * dispatch preserves `once` semantics and registrations made inside calls.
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
    TestStringOutOfMemory();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_js_dom_caps] FAILED (%d)\n", g_failures);
        return 1;
    }
    std::printf("[test_web_js_dom_caps] PASS\n");
    return 0;
}
