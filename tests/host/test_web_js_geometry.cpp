/*
 * Hosted test for the CSSOM geometry seam: JsDomContextSetLayout publishes the
 * browser's last layout, and element.getBoundingClientRect / offset* / client*
 * and getComputedStyle read it. Values are the LAST layout (no forced reflow);
 * clearing the layout (as the browser does before rewinding its layout arena)
 * makes the geometry read as zero instead of touching freed memory.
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
alignas(16) u8 g_layout[512 * 1024];
char g_console[1024];

void Check(bool ok, const char* what)
{
    if (!ok)
    {
        std::fprintf(stderr, "FAIL: %s (console '%s')\n", what, g_console);
        ++g_failures;
    }
}

bool Run(JsDomContext* ctx, const char* script)
{
    g_console[0] = '\0';
    const bool ok =
        static_cast<bool>(JsDomContextRunScript(ctx, script, static_cast<u32>(duetos::core::StrLen(script))));
    return ok;
}
} // namespace

int main()
{
    Arena dom(g_dom, sizeof(g_dom));
    Arena la(g_layout, sizeof(g_layout));
    const char* html = "<html><body><div id='g' style='width:40px;height:12px;background:#506070'></div>"
                       "<span id='s'>hi</span></body></html>";
    Node* doc = ParseHtml(html, static_cast<u32>(duetos::core::StrLen(html)), dom);
    JsDomContext* ctx = JsDomContextCreate(doc, dom, g_console, sizeof(g_console));
    Check(ctx != nullptr, "context created");
    if (ctx == nullptr)
        return 1;

    StyleSheet sheet;
    AppendUserAgentStyles(sheet, la);
    ParseStyleSheet(sheet, "html,body{margin:0}", 19, false, la);
    StyleMap map = ComputeStyles(doc, sheet, la);
    TextMetrics tm;
    DisplayList* dl = LayoutDocument(doc, map, 400, tm, la);
    Check(dl != nullptr, "layout produced a list");
    JsDomContextSetLayout(ctx, dl, &map, 0);

    Check(Run(ctx, "var g=document.getElementById('g'); var r=g.getBoundingClientRect();"
                   "console.log(r.width+','+r.height+','+g.offsetWidth+','+g.offsetHeight+','+g.clientWidth+','+"
                   "(r.right-r.left)+','+(r.bottom-r.top)+','+getComputedStyle(g).display);"),
          "geometry script runs");
    Check(duetos::core::StrEqual(g_console, "40,12,40,12,40,40,12,block\n"), "box geometry and computed display");

    // Inline text reports a non-empty rect built from its own text runs.
    Check(Run(ctx, "var s=document.getElementById('s'); var q=s.getBoundingClientRect();"
                   "console.log((q.width>0)+','+(q.height>0)+','+getComputedStyle(s).display);"),
          "inline geometry script runs");
    Check(duetos::core::StrEqual(g_console, "40,12,40,12,40,40,12,block\ntrue,true,inline\n"), "inline element rect");

    // Browser-side invalidation: after SetLayout(nullptr) geometry reads zero.
    JsDomContextSetLayout(ctx, nullptr, nullptr, 0);
    Check(Run(ctx, "var z=document.getElementById('g').getBoundingClientRect();"
                   "console.log(z.width+','+z.height+','+document.getElementById('g').offsetWidth);"),
          "cleared-layout script runs");
    Check(duetos::core::StrEqual(g_console, "40,12,40,12,40,40,12,block\ntrue,true,inline\n0,0,0\n"),
          "geometry is zero once the layout is cleared");

    JsDomContextDestroy(ctx);
    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_js_geometry] FAILED (%d)\n", g_failures);
        return 1;
    }
    std::printf("[test_web_js_geometry] PASS\n");
    return 0;
}
