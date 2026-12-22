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
