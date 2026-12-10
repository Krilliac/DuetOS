/*
 * Hosted unit test for kernel/web/layout.cpp block margin collapsing
 * (CSS2 8.3.1) beyond one level of parent/child nesting. Expected y
 * coordinates come from the CSS2 collapsing rules (fixed 8x16 glyph cell,
 * 400px viewport, no UA sheet so body/html carry no default margin).
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "web/css.h"
#include "web/display_list.h"
#include "web/dom.h"
#include "web/html.h"
#include "web/layout.h"

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch
namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug
namespace duetos::core
{
[[noreturn]] void BoundsCheckedFailed(const char*, usize, usize)
{
    std::abort();
}
} // namespace duetos::core

namespace
{
using namespace duetos;
using namespace duetos::web;

int g_failures = 0;
alignas(16) u8 g_buf[1024 * 1024];

// Lay out `html` + author `css`; return the y of the first TextRun whose bytes equal `text`
// (or -1000 if absent).
i32 TextY(const char* html, const char* css, const char* text)
{
    Arena arena(g_buf, sizeof(g_buf));
    Node* doc = ParseHtml(html, static_cast<u32>(std::strlen(html)), arena);
    StyleSheet sheet;
    AppendUserAgentStyles(sheet, arena);
    ParseStyleSheet(sheet, "html,body{margin:0} div,p{margin:0}", 35, false, arena);
    ParseStyleSheet(sheet, css, static_cast<u32>(std::strlen(css)), false, arena);
    StyleMap map = ComputeStyles(doc, sheet, arena);
    TextMetrics tm;
    DisplayList* dl = LayoutDocument(doc, map, 400, tm, arena);
    for (u32 i = 0; dl != nullptr && i < dl->count; ++i)
    {
        const DisplayItem& it = dl->items[i];
        if (it.cmd == DisplayCmd::TextRun && it.text != nullptr && it.textLen == std::strlen(text) &&
            std::memcmp(it.text, text, it.textLen) == 0)
        {
            return it.rect.y;
        }
    }
    return -1000;
}

// Rect of the first FillRect painted with background #0000ff.
Rect BlueRect(const char* html, const char* css)
{
    Arena arena(g_buf, sizeof(g_buf));
    Node* doc = ParseHtml(html, static_cast<u32>(std::strlen(html)), arena);
    StyleSheet sheet;
    AppendUserAgentStyles(sheet, arena);
    ParseStyleSheet(sheet, "html,body{margin:0} div,p{margin:0}", 35, false, arena);
    ParseStyleSheet(sheet, css, static_cast<u32>(std::strlen(css)), false, arena);
    StyleMap map = ComputeStyles(doc, sheet, arena);
    TextMetrics tm;
    DisplayList* dl = LayoutDocument(doc, map, 400, tm, arena);
    for (u32 i = 0; dl != nullptr && i < dl->count; ++i)
    {
        const DisplayItem& it = dl->items[i];
        if (it.cmd == DisplayCmd::FillRect && it.color.r == 0 && it.color.g == 0 && it.color.b == 255)
        {
            return it.rect;
        }
    }
    return Rect{-1, -1, -1, -1};
}

void ExpectRect(const char* name, const Rect& got, i32 w, i32 h)
{
    if (got.w != w || got.h != h)
    {
        std::fprintf(stderr, "FAIL: %s: want %dx%d got %dx%d\n", name, w, h, got.w, got.h);
        ++g_failures;
    }
}

void Expect(const char* name, i32 got, i32 want)
{
    if (got != want)
    {
        std::fprintf(stderr, "FAIL: %s: want y=%d got %d\n", name, want, got);
        ++g_failures;
    }
}
} // namespace

int main()
{
    // One level: parent has no border/padding, child's 20px top margin collapses through it.
    Expect("1-level", TextY("<div><p>A</p></div>", "p{margin:20px 0}", "A"), 20);
    // Three levels deep, every ancestor margin-free: still 20.
    Expect("3-level", TextY("<div><div><div><p>A</p></div></div></div>", "p{margin:20px 0}", "A"), 20);
    // Collapsed margin is the MAX of the chain (30 from the outer div, 20 from the inner p).
    Expect("max-chain", TextY("<div><div><p>A</p></div></div>", "div{margin-top:30px} p{margin-top:20px}", "A"), 30);
    // Padding on the middle box stops the collapse below it: outer top margin 10 + pad 5 + p's 20.
    Expect("padding-stops2",
           TextY("<div id=o><div id=m><p>A</p></div></div>",
                 "#o{margin-top:10px} #m{padding-top:5px} p{margin-top:20px}", "A"),
           10 + 5 + 20);
    // Sibling gap collapse across a nesting boundary: A's bottom 15 (via two levels) and B's top 25
    // (via two levels) collapse to 25. The line pitch L is measured from a margin-free baseline.
    const i32 pitch = TextY("<p>A</p><p>B</p>", "", "B") - TextY("<p>A</p><p>B</p>", "", "A");
    Expect("sibling-deep",
           TextY("<div><div><p>A</p></div></div><div><div><p>B</p></div></div>",
                 "p{margin-top:25px;margin-bottom:15px}", "B"),
           25 + pitch + 25);
    // box-sizing (CSS Sizing 3): the FillRect is the padding box (border box minus the 2px border).
    const char* box = "div{background:#0000ff;padding:10px;border:2px solid #000000;";
    char css[256];
    std::snprintf(css, sizeof(css), "%swidth:200px;height:100px}", box);
    ExpectRect("content-box 200x100", BlueRect("<div></div>", css), 220, 120);
    std::snprintf(css, sizeof(css), "%swidth:200px;height:100px;box-sizing:border-box}", box);
    ExpectRect("border-box 200x100", BlueRect("<div></div>", css), 196, 96);
    std::snprintf(css, sizeof(css), "%swidth:50%%;height:100px;box-sizing:border-box}", box);
    ExpectRect("border-box 50% of 400", BlueRect("<div></div>", css), 196, 96);
    std::snprintf(css, sizeof(css), "%swidth:200px;box-sizing:border-box;max-width:100px;min-height:50px}", box);
    ExpectRect("border-box max-width/min-height", BlueRect("<div></div>", css), 96, 46);
    std::snprintf(css, sizeof(css), "%sbox-sizing:border-box;position:absolute;width:200px;height:100px}", box);
    ExpectRect("border-box absolute", BlueRect("<div></div>", css), 196, 96);
    std::snprintf(css, sizeof(css), "%sbox-sizing:border-box;float:left;width:200px;height:100px}", box);
    ExpectRect("border-box float", BlueRect("<div></div>", css), 196, 96);
    std::snprintf(css, sizeof(css), "%sbox-sizing:border-box;width:200px;height:100px;box-sizing:content-box}", box);
    ExpectRect("content-box overrides", BlueRect("<div></div>", css), 220, 120);

    if (g_failures != 0)
    {
        std::fprintf(stderr, "%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("web_layout_pass2: all passed\n");
    return 0;
}
