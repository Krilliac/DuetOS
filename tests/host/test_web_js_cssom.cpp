/*
 * Hosted test for the js_dom.cpp CSSOM-lite facades: element.style (inline
 * style attribute read / write, camelCase to kebab-case, cssText, setProperty
 * family) and element.dataset (data-* attributes), plus the layout effect of a
 * style write (display:none removes the element's box).
 */

#include <cstdio>
#include <cstdlib>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/dom.h"
#include "web/css.h"
#include "web/display_list.h"
#include "web/html.h"
#include "web/layout.h"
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

struct Case
{
    const char* label;
    const char* script;
    const char* want; // exact console
};

const Case kCases[] = {
    {"style write lands in the style attribute",
     "var b=document.getElementById('box'); b.style.display='none'; console.log(b.getAttribute('style'));",
     "display: none;\n"},
    {"style read, camelCase to kebab-case",
     "var b=document.getElementById('box'); b.style.backgroundColor='red';"
     "console.log(b.style.backgroundColor+'|'+b.getAttribute('style')+'|'+b.style.color+'|');",
     "red|background-color: red;||\n"},
    {"style overwrite and delete",
     "var b=document.getElementById('box'); b.style.color='blue'; b.style.display='none'; b.style.color='green';"
     "console.log(b.getAttribute('style')); b.style.display=''; console.log(b.getAttribute('style'));",
     "display: none; color: green;\ncolor: green;\n"},
    {"cssText and setProperty family",
     "var b=document.getElementById('box'); b.style.setProperty('margin-top','4px');"
     "console.log(b.style.cssText+'|'+b.style.getPropertyValue('margin-top')+'|'+b.style.marginTop);"
     "b.style.removeProperty('margin-top'); console.log('['+b.style.cssText+']');",
     "margin-top: 4px;|4px|4px\n[]\n"},
    {"existing inline style is parsed",
     "var p=document.getElementById('pre'); console.log(p.style.width+','+p.style.height);", "10px,20px\n"},
    {"dataset round trip",
     "var b=document.getElementById('box'); b.dataset.fooBar='1';"
     "console.log(b.getAttribute('data-foo-bar')+b.dataset.fooBar+typeof b.dataset.nope);",
     "11undefined\n"},
    {"style facade methods reject a foreign this",
     "var b=document.getElementById('box'); var f=b.style.getPropertyValue; var r='';"
     "try{ f.call({},'x'); }catch(e){ r=e.name; } console.log(r);",
     "TypeError\n"},
    {"compact multi-declaration style survives a write",
     "var e=document.getElementById('cmp'); e.style.color='red'; console.log(e.style.cssText);",
     "a: b; c: d; e: f; color: red;\n"},
    {"empty-named declaration is skipped, later ones kept",
     "var e=document.getElementById('emp'); e.style.color='red'; console.log(e.style.cssText+'|'+e.style.width);",
     "a: b; c: d; color: red;|\n"},
};

bool Run(const Case& c)
{
    Arena dom(g_dom, sizeof(g_dom));
    const char* html = "<html><body><div id='box'></div><p id='pre' style='width:10px; height:20px'></p><i id='cmp' "
                       "style='a:b;c:d;e:f'></i><i id='emp' style='a:b; :x; c:d'></i></body></html>";
    Node* doc = ParseHtml(html, static_cast<u32>(duetos::core::StrLen(html)), dom);
    g_console[0] = '\0';
    JsDomResult r = JsRunOnDocument(doc, c.script, static_cast<u32>(duetos::core::StrLen(c.script)), dom, g_console,
                                    sizeof(g_console));
    if (!r.status || !duetos::core::StrEqual(g_console, c.want))
    {
        std::fprintf(stderr, "FAIL: %s (status ok=%d err=%d) want '%s' got '%s'\n", c.label, int(bool(r.status)),
                     r.status ? 0 : int(r.status.error()), c.want, g_console);
        return false;
    }
    return true;
}

bool HasFill(const DisplayList& dl, u8 r, u8 g, u8 b)
{
    for (u32 i = 0; i < dl.count; ++i)
    {
        const DisplayItem& it = dl.items[i];
        if (it.cmd == DisplayCmd::FillRect && it.color.r == r && it.color.g == g && it.color.b == b)
            return true;
    }
    return false;
}

// display:none written through element.style removes the element's box on the next layout.
bool LayoutEffect()
{
    Arena dom(g_dom, sizeof(g_dom));
    const char* html =
        "<html><body><div id='box' style='background:#00ff00;width:10px;height:10px'></div></body></html>";
    Node* doc = ParseHtml(html, static_cast<u32>(duetos::core::StrLen(html)), dom);
    auto layout = [&](bool* green)
    {
        StyleSheet sheet;
        AppendUserAgentStyles(sheet, dom);
        StyleMap map = ComputeStyles(doc, sheet, dom);
        TextMetrics tm;
        DisplayList* dl = LayoutDocument(doc, map, 400, tm, dom);
        *green = dl != nullptr && HasFill(*dl, 0, 255, 0);
    };
    bool before = false;
    layout(&before);
    if (!before)
    {
        std::fprintf(stderr, "FAIL: layout control: green box not painted before the style write\n");
        return false;
    }
    const u32 mark = dom.BytesUsed();
    (void)mark;
    const char* script = "document.getElementById('box').style.display='none';";
    JsDomResult r =
        JsRunOnDocument(doc, script, static_cast<u32>(duetos::core::StrLen(script)), dom, g_console, sizeof(g_console));
    if (!r.status)
    {
        std::fprintf(stderr, "FAIL: style write script failed (err=%d)\n", int(r.status.error()));
        return false;
    }
    bool after = true;
    layout(&after);
    if (after)
    {
        std::fprintf(stderr, "FAIL: display:none via element.style still paints the box\n");
        return false;
    }
    return true;
}
} // namespace

int main()
{
    for (const Case& c : kCases)
        if (!Run(c))
            ++g_failures;
    if (!LayoutEffect())
        ++g_failures;
    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_js_cssom] FAILED (%d)\n", g_failures);
        return 1;
    }
    std::printf("[test_web_js_cssom] PASS\n");
    return 0;
}
