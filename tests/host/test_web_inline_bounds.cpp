/*
 * Hosted unit test for the kernel/web/layout_inline.cpp bounded-scratch GAP
 * closures: the per-block inline-run array and the per-line fragment array
 * both grow on demand instead of silently dropping content past 256.
 *
 *   1. A paragraph with 600 inline links (1200 runs): every link is laid out.
 *   2. A sibling-slice anonymous block (inline run next to a block sibling)
 *      with 500 inline elements: every one is laid out.
 *   3. One white-space:nowrap line carrying 400 inline elements (well over
 *      256 fragments on a single line): every one is placed, on one line.
 *   4. A tiny arena still degrades cleanly (no crash, bounded output).
 *   5. The boot CssSelfTest / LayoutSelfTest batteries.
 */

#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <string>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/css.h"
#include "web/dom.h"
#include "web/html.h"
#include "web/layout.h"

static int g_failures = 0;
static bool g_sawCssSelftestPass = false;
static bool g_sawLayoutSelftestPass = false;

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    if (!s)
    {
        return;
    }
    const auto contains = [](const char* hay, const char* needle) -> bool
    {
        const duetos::u32 nlen = static_cast<duetos::u32>(duetos::core::StrLen(needle));
        for (duetos::u32 i = 0; hay[i] != '\0'; ++i)
        {
            bool match = true;
            for (duetos::u32 j = 0; j < nlen; ++j)
            {
                if (hay[i + j] != needle[j])
                {
                    match = false;
                    break;
                }
            }
            if (match)
            {
                return true;
            }
        }
        return false;
    };
    if (contains(s, "[css-selftest] PASS"))
    {
        g_sawCssSelftestPass = true;
    }
    if (contains(s, "[layout-selftest] PASS"))
    {
        g_sawLayoutSelftestPass = true;
    }
    if (contains(s, "FAIL"))
    {
        std::fprintf(stderr, "SELFTEST FAIL: %s\n", s);
        ++g_failures;
    }
}
void SerialWriteHex(duetos::u64) {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId, duetos::u64, duetos::u64)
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
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::web;

void Check(bool cond, const char* name)
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL: %s\n", name);
        ++g_failures;
    }
}

struct RenderFixture
{
    static constexpr u32 kArenaBytes = 2 * 1024 * 1024;
    u8* buf = nullptr;
    Arena arena;
    Node* doc = nullptr;
    StyleMap styles{};
    DisplayList* dl = nullptr;

    RenderFixture(const char* html, const char* css, u32 viewportW = 400)
        : buf(static_cast<u8*>(std::malloc(kArenaBytes))), arena(buf, kArenaBytes)
    {
        doc = ParseHtml(html, static_cast<u32>(core::StrLen(html)), arena);
        StyleSheet sheet{};
        AppendUserAgentStyles(sheet, arena);
        const char* reset = "body { margin: 0; line-height: 16px; } div, p, span { line-height: 16px; }";
        ParseStyleSheet(sheet, reset, static_cast<u32>(core::StrLen(reset)), /*userAgent=*/false, arena);
        ParseStyleSheet(sheet, css, static_cast<u32>(core::StrLen(css)), /*userAgent=*/false, arena);
        styles = ComputeStyles(doc, sheet, arena);
        TextMetrics tm{};
        tm.glyphW = 8;
        tm.glyphH = 16;
        tm.baseFontPx = 16;
        dl = LayoutDocument(doc, styles, viewportW, tm, arena);
    }

    ~RenderFixture() { std::free(buf); }
    RenderFixture(const RenderFixture&) = delete;
    RenderFixture& operator=(const RenderFixture&) = delete;
};

u32 CountRuns(const DisplayList* dl, char first, u32 minLen)
{
    u32 n = 0;
    if (dl == nullptr)
    {
        return 0;
    }
    for (u32 i = 0; i < dl->count; ++i)
    {
        const DisplayItem& it = dl->items[i];
        if (it.cmd == DisplayCmd::TextRun && it.text != nullptr && it.textLen >= minLen && it.text[0] == first)
        {
            ++n;
        }
    }
    return n;
}

void CheckCount(u32 got, u32 want, const char* name)
{
    if (got != want)
    {
        std::fprintf(stderr, "FAIL: %s (got=%u expected=%u)\n", name, got, want);
        ++g_failures;
    }
}

void TestManyInlineRuns()
{
    std::string html = "<body><p id='p'>";
    for (int i = 0; i < 600; ++i)
    {
        html += "<a href='/p" + std::to_string(i) + "'>w" + std::to_string(1000 + i) + "</a> ";
    }
    html += "</p></body>";
    RenderFixture f(html.c_str(), "");
    Check(f.dl != nullptr, "many runs: display list");
    // Each link text "wNNNN" is one unbreakable word => exactly one TextRun.
    CheckCount(CountRuns(f.dl, 'w', 5), 600, "many runs: all 600 links laid out");
    // The very last link is present and carries its own href.
    bool sawLast = false;
    for (u32 i = 0; f.dl != nullptr && i < f.dl->count; ++i)
    {
        const DisplayItem& it = f.dl->items[i];
        if (it.cmd == DisplayCmd::TextRun && it.textLen == 5 && it.text[0] == 'w' && it.text[1] == '1' &&
            it.text[2] == '5' && it.text[3] == '9' && it.text[4] == '9')
        {
            sawLast = it.href != nullptr && core::StrEqual(it.href, "/p599");
        }
    }
    Check(sawLast, "many runs: last link present with its href");
}

void TestManyInlineSiblings()
{
    // Inline content next to a block sibling goes through LayoutInlineSiblings.
    std::string html = "<body><div id='d'>";
    for (int i = 0; i < 500; ++i)
    {
        html += "<b>s" + std::to_string(1000 + i) + "</b> ";
    }
    html += "<p>BLOCK</p></div></body>";
    RenderFixture f(html.c_str(), "");
    CheckCount(CountRuns(f.dl, 's', 5), 500, "sibling slice: all 500 inline elements laid out");
    CheckCount(CountRuns(f.dl, 'B', 5), 1, "sibling slice: block sibling still laid out");
}

void TestBusyNowrapLine()
{
    std::string html = "<body><p class='nw'>";
    for (int i = 0; i < 400; ++i)
    {
        html += "<i>x" + std::to_string(i % 10) + "</i> ";
    }
    html += "</p></body>";
    RenderFixture f(html.c_str(), ".nw { white-space: nowrap; }");
    CheckCount(CountRuns(f.dl, 'x', 2), 400, "nowrap line: all 400 fragments placed");
    // All on ONE line: a single y, strictly increasing x.
    bool oneLine = true;
    bool increasing = true;
    bool have = false;
    i32 y0 = 0;
    i32 lastX = 0;
    for (u32 i = 0; f.dl != nullptr && i < f.dl->count; ++i)
    {
        const DisplayItem& it = f.dl->items[i];
        if (it.cmd != DisplayCmd::TextRun || it.text == nullptr || it.textLen < 2 || it.text[0] != 'x')
        {
            continue;
        }
        if (!have)
        {
            have = true;
            y0 = it.rect.y;
        }
        else
        {
            oneLine = oneLine && (it.rect.y == y0);
            increasing = increasing && (it.rect.x > lastX);
        }
        lastX = it.rect.x;
    }
    Check(have && oneLine, "nowrap line: every fragment on the same line");
    Check(increasing, "nowrap line: x strictly increasing");
}

void TestTinyArenaDegradesCleanly()
{
    std::string html = "<body><p>";
    for (int i = 0; i < 600; ++i)
    {
        html += "<a href='/p'>w" + std::to_string(1000 + i) + "</a> ";
    }
    html += "</p></body>";
    for (u32 sz : {4096u, 16384u, 65536u, 131072u})
    {
        u8* tiny = static_cast<u8*>(std::malloc(sz));
        {
            Arena arena(tiny, sz);
            Node* doc = ParseHtml(html.c_str(), static_cast<u32>(html.size()), arena);
            if (doc != nullptr)
            {
                StyleSheet sheet{};
                StyleMap styles = ComputeStyles(doc, sheet, arena);
                TextMetrics tm{};
                DisplayList* dl = LayoutDocument(doc, styles, 200, tm, arena);
                Check(dl == nullptr || dl->count <= dl->cap, "tiny arena: display list within its cap");
                Check(arena.BytesUsed() <= arena.Capacity(), "tiny arena: no overrun");
            }
        }
        std::free(tiny);
    }
}

} // namespace

int main()
{
    TestManyInlineRuns();
    TestManyInlineSiblings();
    TestBusyNowrapLine();
    TestTinyArenaDegradesCleanly();
    CssSelfTest();
    LayoutSelfTest();
    Check(g_sawCssSelftestPass, "css selftest PASS line seen");
    Check(g_sawLayoutSelftestPass, "layout selftest PASS line seen");
    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_inline_bounds] FAILED (%d failure(s))\n", g_failures);
        return 1;
    }
    std::printf("[test_web_inline_bounds] PASS\n");
    return 0;
}
