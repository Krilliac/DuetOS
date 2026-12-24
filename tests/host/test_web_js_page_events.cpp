/*
 * Hosted unit test for the DOM binding of kernel/web/js_dom.cpp as a page
 * script sees it: keyboard events that the browser delivers.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <string>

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
// The `window` object that a privileged page gets, with one property.
bool PrivBindingInstall(duetos::web::js::Interp& I, PrivBind* bind)
{
    using namespace duetos::web::js;
    const JsHostGet get = [](Interp& in, JsObject*, const char* key, u32 len) -> Result<JsValue>
    { return len == 6 && key[0] == 'd' ? JsValue::Obj(NewPlainObject(in)) : JsValue::Undefined(); };
    JsObject* window = ObjNew(I.arena, false);
    return window != nullptr && ObjSetHost(window, JsHostKind::PrivBinding, bind, get, nullptr) &&
           EnvDefine(I.global, I.arena, "window", 6, JsValue::Obj(window));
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

void CheckText(const char* got, const char* want, const char* name)
{
    if (!duetos::core::StrEqual(got, want))
    {
        std::fprintf(stderr, "FAIL: %s: got \"%s\", want \"%s\"\n", name, got, want);
        ++g_failures;
    }
}

void TestKeyEvents()
{
    Arena dom(g_dom, sizeof(g_dom));
    const char* html = "<html><body><p id=a>0</p></body></html>";
    Node* doc = ParseHtml(html, Len(html), dom);
    JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
    Check(ctx != nullptr, "key events: context");
    if (ctx == nullptr)
        return;
    Check(!JsDomContextHasListener(ctx, "keydown"), "no listener yet");
    Check(!JsDomContextHasListener(nullptr, "keydown"), "no context, no listener");
    const char* script =
        "var fn = async e => { const line = [e.target.tagName, e.type, e.key, e.code, e.keyCode, e.which, e.ctrlKey, "
        "e.shiftKey, e.altKey, e.metaKey].join(); if (e.key === 'Escape') e.preventDefault(); await null; "
        "console.log(line) }; document.addEventListener('keydown', fn);";
    Check(static_cast<bool>(JsDomContextRunScript(ctx, script, Len(script))), "key events: script");
    Check(JsDomContextHasListener(ctx, "keydown"), "listener registered");
    Check(!JsDomContextHasListener(ctx, "keyup"), "for its own type only");

    JsDomKeyInfo info;
    info.code = "KeyK";
    info.ctrl = true;
    info.shift = true;
    Check(!JsDomContextDispatchKey(ctx, nullptr, "keydown", "K", 75, info), "not prevented");
    info = JsDomKeyInfo{};
    info.code = "Escape";
    info.alt = true;
    info.meta = true;
    Check(JsDomContextDispatchKey(ctx, nullptr, "keydown", "Escape", 27, info), "prevented");
    const char* check = "document.removeEventListener('keydown', fn)";
    Check(static_cast<bool>(JsDomContextRunScript(ctx, check, Len(check))), "remove");
    CheckText(g_console,
              "BODY,keydown,K,KeyK,75,75,true,true,false,false\n"
              "BODY,keydown,Escape,Escape,27,27,false,false,true,true\n",
              "key events");
    Check(!JsDomContextHasListener(ctx, "keydown"), "listener removed");
    JsDomContextDestroy(ctx);
    Check(!JsDomContextHasListener(ctx, "keydown"), "dead context");

    // A page without <body> hears keys too, and so does an empty one.
    for (const char* page : {"<p id=a>0</p>", ""})
    {
        Arena dom2(g_dom, sizeof(g_dom));
        Node* doc2 = ParseHtml(page, Len(page), dom2);
        JsDomContext* c2 = JsDomContextCreate(doc2, dom2, g_console, sizeof(g_console));
        const char* s2 = "document.addEventListener('keydown', e => console.log(e.key))";
        Check(c2 != nullptr && static_cast<bool>(JsDomContextRunScript(c2, s2, Len(s2))), "no body: script");
        (void)JsDomContextDispatchKey(c2, nullptr, "keydown", "x", 88);
        const char* s3 = "0";
        (void)JsDomContextRunScript(c2, s3, 1);
        CheckText(g_console, "x\n", "no body: key");
        JsDomContextDestroy(c2);
    }
}

// Events for as long as a page is open: what one of them made is given back.
void TestManyEvents()
{
    struct Page
    {
        const char* name;
        const char* html;
        const char* script; // counts in `n`, a number
    };
    const Page kPages[] = {
        {"keydown listener", "<html><body><p>x</p></body>",
         "var n=0; document.addEventListener('keydown', e => { if (e.key === 'ArrowDown' && e.code === 'ArrowDown') "
         "n++; e.preventDefault(); });"},
        {"async listener", "<html><body><p>x</p></body>",
         "var n=0; document.addEventListener('keydown', async e => { e.preventDefault(); await null; const [a, b] = "
         "await Promise.all([1, 2]); await new Promise(r => r()); if (a + b === 3) n++; });"},
        {"generator in a listener", "<html><body><p>x</p></body>",
         "var n=0; function* g(k){ yield k; yield* [k + 'a', k + 'b'] } document.addEventListener('keydown', e => { "
         "e.preventDefault(); if ([...g(e.key)].length === 3) n++; });"},
        {"handler property", "<html><body><p>x</p></body>",
         "var n=0; document.body.onkeydown = e => { n++; return e.key !== 'ArrowDown' };"},
        {"handler attribute", "<html><body onkeydown=\"n++; return event.key !== 'ArrowDown'\"><p>x</p></body>",
         "var n=0;"},
        {"handler written again by each event", "<html><body><p>x</p></body>",
         "var n=0; function f(e){ n++; document.body.onkeydown = f; return false } document.body.onkeydown = f;"},
        {"page element written", "<html><body><p id=p>x</p></body>",
         "var n=0; document.onkeydown = e => { n++; const p = document.getElementById('p'); p.textContent = 'k' + n % "
         "10; p.hidden = !p.hidden; p.title = e.key; p.className = 'c' + n % 10; return false };"},
        {"window of a privileged page", "<html><body><p>x</p></body>",
         "var n=0; document.onkeydown = e => { if (window.duetos && !window.other) n++; return false };"},
        {"Map and Set emptied by each event", "<html><body><p>x</p></body>",
         "var n=0, m=new Map, s=new Set, q=new Set([1,2,3]); document.onkeydown = e => { m.set(n % 7, n); s.add(n); "
         "s.forEach(v => { if (v === n) n++ }); s.clear(); m.delete((n + 3) % 7); if (n % 3 === 0) m.clear(); "
         "q.add(n); "
         "for (const v of q) { q.delete(v); break } return false };"},
        {"throwing listener", "<html><body><p>x</p></body>",
         "var n=0; document.addEventListener('keydown', e => { n++; e.preventDefault(); throw new Error('no' + n) });"},
    };
    constexpr int kPresses = 10000;
    for (const Page& page : kPages)
    {
        for (const bool click : {false, true})
        {
            Arena dom(g_dom, sizeof(g_dom));
            // The same page with the mouse: click events carry no key.
            std::string html = page.html;
            std::string script = page.script;
            if (click)
            {
                for (std::string* s : {&html, &script})
                    for (usize at = 0; (at = s->find("keydown", at)) != std::string::npos;)
                        s->replace(at, 7, "click");
                script = "var ArrowDown='ArrowDown';" + script;
                for (const char* read : {"e.key", "event.key", "e.code"})
                    for (usize at = 0; (at = script.find(read, at)) != std::string::npos;)
                        script.replace(at, std::strlen(read), "ArrowDown");
                for (usize at = 0; (at = html.find("event.key", at)) != std::string::npos;)
                    html.replace(at, 9, "ArrowDown");
            }
            Node* doc = ParseHtml(html.c_str(), static_cast<u32>(html.size()), dom);
            JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
            const std::string name = std::string(page.name) + (click ? ", clicks" : ", keys");
            priv::PrivBind bind{};
            if (std::strncmp(page.name, "window", 6) == 0)
                Check(JsDomContextInstallPrivBinding(ctx, &bind), "privileged page: window");
            if (ctx == nullptr ||
                !static_cast<bool>(JsDomContextRunScript(ctx, script.c_str(), static_cast<u32>(script.size()))))
            {
                Check(false, (name + ": script").c_str());
                continue;
            }
            Node* body = doc->FirstChildByTag("html")->FirstChildByTag("body");
            JsDomKeyInfo info;
            info.code = "ArrowDown";
            int heard = 0;
            for (int i = 0; i < kPresses; ++i)
                heard += (click ? JsDomContextDispatchClick(ctx, body)
                                : JsDomContextDispatchKey(ctx, nullptr, "keydown", "ArrowDown", 40, info))
                             ? 1
                             : 0;
            const char* ask = "console.log(n)";
            g_console[0] = '\0';
            const bool asked = static_cast<bool>(JsDomContextRunScript(ctx, ask, Len(ask)));
            if (heard != kPresses || !asked || std::strstr(g_console, "10000\n") == nullptr)
            {
                std::fprintf(stderr, "FAIL: %s: %d of %d heard, script afterwards %s, console \"%s\"\n", name.c_str(),
                             heard, kPresses, asked ? "runs" : "fails", g_console);
                ++g_failures;
            }
            JsDomContextDestroy(ctx);
        }
    }

    // The timer pump is the third way in.
    Arena dom(g_dom, sizeof(g_dom));
    const char* html = "<html><body><p>x</p></body>";
    Node* doc = ParseHtml(html, Len(html), dom);
    JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
    const char* script = "var n=0; function* g(){ yield 1; yield 2 } setInterval(async () => { const a = [...g()]; "
                         "await null; if (a.length === 2 && await a[1] === 2) n++ }, 10);";
    Check(ctx != nullptr && static_cast<bool>(JsDomContextRunScript(ctx, script, Len(script))), "async timer: script");
    for (u64 i = 1; i <= kPresses; ++i)
        (void)JsDomContextRunTimers(ctx, i * 10);
    const char* ask = "console.log(n)";
    Check(static_cast<bool>(JsDomContextRunScript(ctx, ask, Len(ask))), "async timer: script afterwards");
    CheckText(g_console, "10000\n", "async timer: every tick finished");
    JsDomContextDestroy(ctx);
}

} // namespace

int main()
{
    TestKeyEvents();
    TestManyEvents();
    std::printf("[test_web_js_page_events] %s\n", g_failures ? "FAIL" : "PASS");
    return g_failures ? 1 : 0;
}
