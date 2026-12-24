/*
 * Hosted unit test for DuetOS Wave 25 Track 14 — Web Engine Depth:
 *   - CSS Grid (`px`/`%`/`fr`/`auto`/`repeat()`/`gap`, explicit
 *     `grid-column-start/end`, `grid-row-start/end`, `grid-column`/`grid-row`
 *     shorthands, negative lines, spanning, occupancy auto-placement, implicit
 *     rows/columns, `inline-grid`, hostile bounds)
 *   - Flexbox `order` stable sorting & multi-line `align-content`
 *     (`flex-start`, `flex-end`, `center`, `space-between`, `space-around`,
 *     `stretch`, row & column wrapping)
 *   - Inline replaced-element (`<img>`) sizing (HTML `width`/`height` attrs,
 *     CSS overrides, aspect-ratio fallback), baseline placement, wrapping,
 *     link propagation, and flex intrinsic measurement
 *   - JS RegExp lookahead `(?=...)`, negative lookahead `(?!...)`, bounded
 *     backreferences `\1`..`\9` (case-sensitive and `/i`), zero-width
 *     quantifier loop guards, and hard step-budget ReDoS termination
 *   - JS `Symbol.toPrimitive` (`"number"`, `"string"`, `"default"` hints),
 *     prototype inheritance, `null`/`undefined` fallback to `valueOf`/
 *     `toString`, and `TypeError` guards
 *   - Boot selftest batteries: `JsSelfTest()`, `CssSelfTest()`, `LayoutSelfTest()`
 *
 * Covers:
 *   - kernel/web/css.h, css_parse.cpp, css_values.cpp, css_apply.cpp
 *   - kernel/web/layout.h, layout.cpp, layout_flex.cpp, layout_inline.cpp
 *   - kernel/web/js/regexp.h, regexp.cpp, regexp_exec.cpp, convert.cpp
 *
 * Coordinator CMake wiring (tests/host/CMakeLists.txt):
 *   add_host_test(web_grid_regexp_wave25)
 *   target_compile_definitions(test_web_grid_regexp_wave25 PRIVATE DUETOS_HOST_TEST=1)
 *   target_sources(
 *       test_web_grid_regexp_wave25
 *       PRIVATE
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/lexer.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/parser.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/value.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/convert.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/object.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/builtins.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp_exec.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/interp.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/engine.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/js/selftest.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/dom.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/entities.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/html.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/css.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/css_parse.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/css_apply.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/css_values.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/css_ua.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/css_selftest.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/layout.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_inline.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_flex.cpp"
 *           "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_selftest.cpp"
 *   )
 *   if(NOT MSVC)
 *       target_compile_options(test_web_grid_regexp_wave25 PRIVATE -Wno-conversion -Wno-sign-conversion)
 *   endif()
 */

#include <cstdio>
#include <cstdlib>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/css.h"
#include "web/display_list.h"
#include "web/dom.h"
#include "web/html.h"
#include "web/js/engine.h"
#include "web/js/regexp.h"
#include "web/layout.h"

namespace
{

int g_failures = 0;
bool g_sawJsPass = false;
bool g_sawCssPass = false;
bool g_sawLayoutPass = false;

bool StrContains(const char* hay, const char* needle)
{
    if (!hay || !needle)
    {
        return false;
    }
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
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    if (!s)
    {
        return;
    }
    if (StrContains(s, "[js-selftest] PASS"))
    {
        g_sawJsPass = true;
    }
    if (StrContains(s, "[css-selftest] PASS"))
    {
        g_sawCssPass = true;
    }
    if (StrContains(s, "[layout-selftest] PASS"))
    {
        g_sawLayoutPass = true;
    }
    if (StrContains(s, "FAIL"))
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

namespace
{

using duetos::i32;
using duetos::u32;
using duetos::u8;
using duetos::core::Result;
using duetos::core::StrEqual;
using duetos::core::StrLen;

void CheckTrue(bool cond, const char* expr, int line)
{
    if (!cond)
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s\n", __FILE__, line, expr);
        ++g_failures;
    }
}

void CheckEq(i32 got, i32 want, const char* label, int line)
{
    if (got != want)
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s (got=%d want=%d)\n", __FILE__, line, label, got, want);
        ++g_failures;
    }
}

void CheckStrEq(const char* got, const char* want, const char* label, int line)
{
    if (!got || !want || !StrEqual(got, want))
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s -- got \"%s\", want \"%s\"\n", __FILE__, line, label,
                     got ? got : "(null)", want ? want : "(null)");
        ++g_failures;
    }
}

#define EXPECT_TRUE(c) CheckTrue(static_cast<bool>(c), #c, __LINE__)
#define EXPECT_FALSE(c) CheckTrue(!static_cast<bool>(c), "!(" #c ")", __LINE__)
#define EXPECT_EQ(a, b, lbl) CheckEq((a), (b), (lbl), __LINE__)

struct RenderFixture
{
    static constexpr u32 kArenaBytes = 512u * 1024u;
    u8* buf = nullptr;
    duetos::web::Arena arena;
    duetos::web::Node* doc = nullptr;
    duetos::web::StyleMap styles{};
    duetos::web::DisplayList* dl = nullptr;

    RenderFixture(const char* html, const char* css, u32 viewportW = 400u)
        : buf(static_cast<u8*>(std::malloc(kArenaBytes))), arena(buf, kArenaBytes)
    {
        doc = duetos::web::ParseHtml(html, static_cast<u32>(StrLen(html)), arena);
        duetos::web::StyleSheet sheet{};
        duetos::web::AppendUserAgentStyles(sheet, arena);
        const char* reset = "body { margin: 0; line-height: 16px; } div, p, span, td, th { line-height: 16px; }";
        duetos::web::ParseStyleSheet(sheet, reset, static_cast<u32>(StrLen(reset)), false, arena);
        duetos::web::ParseStyleSheet(sheet, css, static_cast<u32>(StrLen(css)), false, arena);
        styles = duetos::web::ComputeStyles(doc, sheet, arena);
        duetos::web::TextMetrics tm{};
        tm.glyphW = 8;
        tm.glyphH = 16;
        tm.baseFontPx = 16;
        dl = duetos::web::LayoutDocument(doc, styles, viewportW, tm, arena);
    }

    ~RenderFixture() { std::free(buf); }
    RenderFixture(const RenderFixture&) = delete;
    RenderFixture& operator=(const RenderFixture&) = delete;
};

const duetos::web::Node* FindElById(const duetos::web::Node* root, const char* id)
{
    if (!root)
    {
        return nullptr;
    }
    for (const duetos::web::Node* c = root->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind == duetos::web::NodeKind::Element)
        {
            const char* cid = c->GetAttr("id");
            if (cid && StrEqual(cid, id))
            {
                return c;
            }
        }
        if (const duetos::web::Node* hit = FindElById(c, id))
        {
            return hit;
        }
    }
    return nullptr;
}

const duetos::web::DisplayItem* FindItemById(const RenderFixture& f, const char* id, duetos::web::DisplayCmd cmd)
{
    const duetos::web::Node* n = FindElById(f.doc, id);
    if (!n || !f.dl)
    {
        return nullptr;
    }
    for (u32 i = 0; i < f.dl->count; ++i)
    {
        const duetos::web::DisplayItem& it = f.dl->items[i];
        if (it.cmd == cmd && it.node == n)
        {
            return &it;
        }
    }
    return nullptr;
}

const duetos::web::DisplayItem* FindFillById(const RenderFixture& f, const char* id)
{
    return FindItemById(f, id, duetos::web::DisplayCmd::FillRect);
}

const duetos::web::DisplayItem* FindImgById(const RenderFixture& f, const char* id)
{
    return FindItemById(f, id, duetos::web::DisplayCmd::ImageBox);
}

const duetos::web::DisplayItem* FindTextStarting(const duetos::web::DisplayList* dl, const char* prefix)
{
    if (!dl || !prefix)
    {
        return nullptr;
    }
    const u32 plen = static_cast<u32>(StrLen(prefix));
    for (u32 i = 0; i < dl->count; ++i)
    {
        const duetos::web::DisplayItem& it = dl->items[i];
        if (it.cmd != duetos::web::DisplayCmd::TextRun || it.textLen < plen)
        {
            continue;
        }
        bool match = true;
        for (u32 j = 0; j < plen; ++j)
        {
            if (it.text[j] != prefix[j])
            {
                match = false;
                break;
            }
        }
        if (match)
        {
            return &it;
        }
    }
    return nullptr;
}

void CheckRect(const duetos::web::DisplayItem* it, i32 x, i32 y, i32 w, i32 h, const char* label, int line)
{
    if (!it)
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s (missing display item)\n", __FILE__, line, label);
        ++g_failures;
        return;
    }
    if (it->rect.x != x || it->rect.y != y || it->rect.w != w || it->rect.h != h)
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s got={%d,%d,%d,%d} want={%d,%d,%d,%d}\n", __FILE__, line, label,
                     it->rect.x, it->rect.y, it->rect.w, it->rect.h, x, y, w, h);
        ++g_failures;
    }
}

#define CHECK_RECT(it, x, y, w, h, lbl) CheckRect((it), (x), (y), (w), (h), (lbl), __LINE__)

void ExpectJsVal(const char* src, const char* want, int line)
{
    char resBuf[512] = {};
    char conBuf[256] = {};
    duetos::web::js::EvalConfig cfg;
    Result<void> r =
        duetos::web::js::JsEvalToString(src, static_cast<u32>(StrLen(src)), resBuf, static_cast<u32>(sizeof(resBuf)),
                                        conBuf, static_cast<u32>(sizeof(conBuf)), cfg);
    if (!r.has_value())
    {
        std::fprintf(stderr, "%s:%d: FAIL: JsEvalToString(%s) error=%u\n", __FILE__, line, src,
                     static_cast<unsigned>(r.error()));
        ++g_failures;
        return;
    }
    CheckStrEq(resBuf, want, src, line);
}

#define CHECK_JS(src, want) ExpectJsVal(src, want, __LINE__)

// =========================================================================
// 1. CSS Grid Tests (px, %, fr, auto, repeat(), gap, explicit placement & spanning)
// =========================================================================

void TestCssGridDepth()
{
    // 1a. ParseGridLine parser validation.
    {
        duetos::web::GridLine gl{};
        EXPECT_TRUE(duetos::web::ParseGridLine("auto", gl) && gl.IsAuto());
        EXPECT_TRUE(duetos::web::ParseGridLine(" 2 ", gl) && gl.kind == duetos::web::GridLineKind::Line &&
                    gl.value == 2);
        EXPECT_TRUE(duetos::web::ParseGridLine("-1", gl) && gl.kind == duetos::web::GridLineKind::Line &&
                    gl.value == -1);
        EXPECT_TRUE(duetos::web::ParseGridLine("span", gl) && gl.kind == duetos::web::GridLineKind::Span &&
                    gl.value == 1);
        EXPECT_TRUE(duetos::web::ParseGridLine("SPAN 3", gl) && gl.kind == duetos::web::GridLineKind::Span &&
                    gl.value == 3);
        EXPECT_FALSE(duetos::web::ParseGridLine("0", gl));
        EXPECT_FALSE(duetos::web::ParseGridLine("span 0", gl));
        EXPECT_FALSE(duetos::web::ParseGridLine("span -2", gl));
        EXPECT_FALSE(duetos::web::ParseGridLine("2px", gl));
        EXPECT_FALSE(duetos::web::ParseGridLine("auto 1", gl));
        EXPECT_FALSE(duetos::web::ParseGridLine("", gl));
    }

    // 1b. Track sizing mix: px + % + repeat(2, 1fr) + auto + grid-gap.
    {
        const char* html = "<body><div id=g>"
                           "<div id=t0>A</div><div id=t1>B</div><div id=t2>C</div>"
                           "<div id=t3>D</div><div id=t4>ABCD</div>"
                           "</div></body>";
        const char* css = "#g { display: grid; width: 400px; "
                          "grid-template-columns: 50px 25% repeat(2, 1fr) auto; grid-gap: 10px; }"
                          "#t0, #t1, #t2, #t3, #t4 { height: 20px; background: #102030; }";
        RenderFixture f(html, css, 400u);
        // Col widths: 50, 100 (25%), 89, 89, 32 ("ABCD"), 4*10=40 gaps => sum 400.
        // Xs: 0, 60, 170, 269, 368.
        CHECK_RECT(FindFillById(f, "t0"), 0, 0, 50, 20, "grid.mix-px");
        CHECK_RECT(FindFillById(f, "t1"), 60, 0, 100, 20, "grid.mix-pct");
        CHECK_RECT(FindFillById(f, "t2"), 170, 0, 89, 20, "grid.mix-fr1");
        CHECK_RECT(FindFillById(f, "t3"), 269, 0, 89, 20, "grid.mix-fr2");
        CHECK_RECT(FindFillById(f, "t4"), 368, 0, 32, 20, "grid.mix-auto");
    }

    // 1c. Explicit placement, negative line (-1), column & row spanning,
    //     occupancy-grid auto-placement around spanned cells, and tall row-span
    //     expansion across implicit auto rows.
    {
        const char* html = "<body><div id=g>"
                           "<div id=hdr>H</div>"
                           "<div id=side>S</div>"
                           "<div id=a>A</div><div id=b>B</div>"
                           "<div id=c>C</div><div id=d>D</div>"
                           "</div></body>";
        const char* css = "#g { display: grid; width: 300px; grid-template-columns: repeat(3, 1fr); gap: 10px; }"
                          "#hdr { grid-column: 1 / -1; height: 20px; background: #110000; }"
                          "#side { grid-column-start: 1; grid-column-end: 2; grid-row-start: 2; grid-row-end: span 2; "
                          "  height: 90px; background: #220000; }"
                          "#a { height: 30px; background: #330000; }"
                          "#b { background: #440000; }"
                          "#c { height: 30px; background: #550000; }"
                          "#d { background: #660000; }";
        RenderFixture f(html, css, 400u);
        // 300px - 2*10 gap = 280px across 3 cols -> 93, 93, 94 (xs: 0, 103, 206).
        // #hdr spans cols 0..2 -> w=300, y=0, h=20.
        // #side spans rows 1..2 in col 0 (y=30, h=90) -> expands auto rows 1 & 2 from 30 each to 40 each!
        // #a, #b auto-placed in row 1 cols 1 & 2 (y=30); #b stretches to rowH[1]=40.
        // #c, #d auto-placed in row 2 cols 1 & 2 (y=80); #d stretches to rowH[2]=40.
        CHECK_RECT(FindFillById(f, "hdr"), 0, 0, 300, 20, "grid.span-hdr-full-width");
        CHECK_RECT(FindFillById(f, "side"), 0, 30, 93, 90, "grid.span-side-2rows");
        CHECK_RECT(FindFillById(f, "a"), 103, 30, 93, 30, "grid.auto-around-side-r1c1");
        CHECK_RECT(FindFillById(f, "b"), 206, 30, 94, 40, "grid.auto-around-side-r1c2-stretch");
        CHECK_RECT(FindFillById(f, "c"), 103, 80, 93, 30, "grid.auto-around-side-r2c1");
        CHECK_RECT(FindFillById(f, "d"), 206, 80, 94, 40, "grid.auto-around-side-r2c2-stretch");
    }

    // 1d. Reversed line indices (3 / 1 -> 1 / 3), `span 2` auto-placement
    //     wrapping to next row, implicit column creation, and `inline-grid`.
    {
        const char* html = "<body>"
                           "<div id=g2>"
                           "  <div id=rev>R</div>"
                           "  <div id=s1>1</div>"
                           "  <div id=sp2>2</div>"
                           "</div>"
                           "<div id=ig><div id=ig1></div><div id=ig2></div></div>"
                           "</body>";
        const char* css =
            "#g2 { display: grid; width: 150px; grid-template-columns: 50px 50px 50px; }"
            "#rev { grid-column: 3 / 1; grid-row: 1; height: 20px; background: #101010; }"
            "#s1 { height: 20px; background: #202020; }"
            "#sp2 { grid-column: span 2; height: 20px; background: #303030; }"
            "#ig { display: inline-grid; grid-template-columns: 40px 60px; column-gap: 10px; background: #404040; }"
            "#ig1, #ig2 { height: 16px; background: #505050; }";
        RenderFixture f(html, css, 400u);
        // #rev occupies (0, 0..1) w=100; #s1 lands at (0, 2) x=100; #sp2 (span 2) wraps to (1, 0..1) x=0, y=20, w=100.
        CHECK_RECT(FindFillById(f, "rev"), 0, 0, 100, 20, "grid.reversed-lines-swap");
        CHECK_RECT(FindFillById(f, "s1"), 100, 0, 50, 20, "grid.after-rev-r0c2");
        CHECK_RECT(FindFillById(f, "sp2"), 0, 20, 100, 20, "grid.auto-span2-wraps");
        // #ig shrink-wraps to 40 + 10 + 60 = 110px at y=40.
        CHECK_RECT(FindFillById(f, "ig"), 0, 40, 110, 16, "grid.inline-grid-shrink-wrap");
        CHECK_RECT(FindFillById(f, "ig2"), 50, 40, 60, 16, "grid.inline-grid-col2");
    }

    // 1e. Hostile grid bounds (extreme lines/spans/repeat, tiny arenas) never crash or OOB.
    {
        const char* html = "<body><div id=hg>"
                           "<div id=hi1>X</div><div id=hi2>Y</div>"
                           "</div></body>";
        const char* css = "#hg { display: grid; grid-template-columns: repeat(64, 1fr); gap: 5px; }"
                          "#hi1 { grid-column: 999 / span 999; grid-row: 999 / span 999; height: 10px; }"
                          "#hi2 { grid-column: -999 / 999; grid-row: -999 / span 999; height: 10px; }";
        RenderFixture f(html, css, 320u);
        EXPECT_TRUE(f.dl != nullptr);
    }
}

// =========================================================================
// 2. Flexbox `order` + Multi-Line `align-content` Tests
// =========================================================================

void TestFlexOrderAndAlignContentDepth()
{
    // 2a. Stable `order` sorting interacts cleanly with line wrapping.
    {
        const char* html = "<body><div id=fx>"
                           "<div id=a>A</div><div id=b>B</div><div id=c>C</div><div id=d>D</div>"
                           "</div></body>";
        const char* css = "#fx { display: flex; flex-wrap: wrap; width: 100px; }"
                          "#a { order: 2; width: 60px; height: 20px; background: #100000; }"
                          "#b { order: 0; width: 40px; height: 20px; background: #200000; }"
                          "#c { order: -1; width: 60px; height: 20px; background: #300000; }"
                          "#d { order: 0; width: 40px; height: 20px; background: #400000; }";
        RenderFixture f(html, css, 400u);
        // Sorted order: c (-1, 60), b (0, first, 40) -> line 0 (w=100);
        //               d (0, second, 40), a (2, 60) -> line 1 (w=100).
        CHECK_RECT(FindFillById(f, "c"), 0, 0, 60, 20, "flex.order-wrap-c");
        CHECK_RECT(FindFillById(f, "b"), 60, 0, 40, 20, "flex.order-wrap-b-stable0");
        CHECK_RECT(FindFillById(f, "d"), 0, 20, 40, 20, "flex.order-wrap-d-stable1");
        CHECK_RECT(FindFillById(f, "a"), 40, 20, 60, 20, "flex.order-wrap-a-last");
    }

    // 2b. All 6 multi-line `align-content` modes across 3 wrapped lines.
    {
        const char* html = "<body>"
                           "<div id=fs><div id=fs1></div><div id=fs2></div><div id=fs3></div></div>"
                           "<div id=fe><div id=fe1></div><div id=fe2></div><div id=fe3></div></div>"
                           "<div id=ct><div id=ct1></div><div id=ct2></div><div id=ct3></div></div>"
                           "<div id=sb><div id=sb1></div><div id=sb2></div><div id=sb3></div></div>"
                           "<div id=sa><div id=sa1></div><div id=sa2></div><div id=sa3></div></div>"
                           "<div id=st><div id=st1></div><div id=st2></div><div id=st3></div></div>"
                           "</body>";
        const char* css =
            "#fs, #fe, #ct, #sb, #sa, #st { display: flex; flex-wrap: wrap; width: 100px; height: 120px; }"
            "#fs { align-content: flex-start; }"
            "#fe { align-content: flex-end; }"
            "#ct { align-content: center; }"
            "#sb { align-content: space-between; }"
            "#sa { align-content: space-around; }"
            "#st { align-content: stretch; align-items: stretch; }"
            "#fs1,#fs2,#fs3,#fe1,#fe2,#fe3,#ct1,#ct2,#ct3,#sb1,#sb2,#sb3,#sa1,#sa2,#sa3 "
            "  { width: 80px; height: 20px; background: #102030; }"
            "#st1,#st2,#st3 { width: 80px; background: #304050; }";
        RenderFixture f(html, css, 400u);
        // Each container is 120px tall; 3 lines * 20px = 60px, free = 60px.
        // flex-start (y=0): 0, 20, 40
        CHECK_RECT(FindFillById(f, "fs1"), 0, 0, 80, 20, "flex.ac3-fs-1");
        CHECK_RECT(FindFillById(f, "fs2"), 0, 20, 80, 20, "flex.ac3-fs-2");
        CHECK_RECT(FindFillById(f, "fs3"), 0, 40, 80, 20, "flex.ac3-fs-3");
        // flex-end (y=120): 180, 200, 220
        CHECK_RECT(FindFillById(f, "fe1"), 0, 180, 80, 20, "flex.ac3-fe-1");
        CHECK_RECT(FindFillById(f, "fe3"), 0, 220, 80, 20, "flex.ac3-fe-3");
        // center (y=240): 270, 290, 310
        CHECK_RECT(FindFillById(f, "ct1"), 0, 270, 80, 20, "flex.ac3-ct-1");
        CHECK_RECT(FindFillById(f, "ct2"), 0, 290, 80, 20, "flex.ac3-ct-2");
        CHECK_RECT(FindFillById(f, "ct3"), 0, 310, 80, 20, "flex.ac3-ct-3");
        // space-between (y=360): 360, 410, 460
        CHECK_RECT(FindFillById(f, "sb1"), 0, 360, 80, 20, "flex.ac3-sb-1");
        CHECK_RECT(FindFillById(f, "sb2"), 0, 410, 80, 20, "flex.ac3-sb-2");
        CHECK_RECT(FindFillById(f, "sb3"), 0, 460, 80, 20, "flex.ac3-sb-3");
        // space-around (y=480): free=60, 3 lines -> edges 10, gaps 20 -> 490, 530, 570
        CHECK_RECT(FindFillById(f, "sa1"), 0, 490, 80, 20, "flex.ac3-sa-1");
        CHECK_RECT(FindFillById(f, "sa2"), 0, 530, 80, 20, "flex.ac3-sa-2");
        CHECK_RECT(FindFillById(f, "sa3"), 0, 570, 80, 20, "flex.ac3-sa-3");
        // stretch (y=600): 3 auto-height lines stretch to 40px each -> 600, 640, 680
        CHECK_RECT(FindFillById(f, "st1"), 0, 600, 80, 40, "flex.ac3-st-1");
        CHECK_RECT(FindFillById(f, "st2"), 0, 640, 80, 40, "flex.ac3-st-2");
        CHECK_RECT(FindFillById(f, "st3"), 0, 680, 80, 40, "flex.ac3-st-3");
    }

    // 2c. Multi-column `align-content: space-between` (`flex-direction: column; flex-wrap: wrap`).
    {
        const char* html = "<body><div id=col><div id=c1></div><div id=c2></div></div></body>";
        const char* css = "#col { display: flex; flex-direction: column; flex-wrap: wrap; "
                          "width: 200px; height: 50px; align-content: space-between; }"
                          "#c1, #c2 { width: 40px; height: 40px; background: #123456; }";
        RenderFixture f(html, css, 400u);
        // Col 0 at x=0, Col 1 pushed to x=200-40=160!
        CHECK_RECT(FindFillById(f, "c1"), 0, 0, 40, 40, "flex.col-ac-sb-1");
        CHECK_RECT(FindFillById(f, "c2"), 160, 0, 40, 40, "flex.col-ac-sb-2");
    }
}

// =========================================================================
// 3. Inline Replaced-Element (`<img>`) Sizing & Baseline Placement Tests
// =========================================================================

void TestInlineImageReplacedElements()
{
    // 3a. Inline <img> flows on the SAME line between text words with baseline alignment
    //     for both tall (24px > 16px) and short (10px < 16px) images.
    {
        const char* html = "<body>"
                           "<p id=p1>Hi <img id=tall src=\"a.png\" width=\"24\" height=\"24\"> ok</p>"
                           "<p id=p2>Go <img id=tiny src=\"b.png\" width=\"10\" height=\"10\"> up</p>"
                           "</body>";
        const char* css = "p { margin: 0; width: 200px; }";
        RenderFixture f(html, css, 400u);

        const duetos::web::DisplayItem* hi = FindTextStarting(f.dl, "Hi");
        const duetos::web::DisplayItem* tall = FindImgById(f, "tall");
        const duetos::web::DisplayItem* ok = FindTextStarting(f.dl, "ok");
        EXPECT_TRUE(hi != nullptr && tall != nullptr && ok != nullptr);
        if (hi && tall && ok)
        {
            // Line 0 baseline = max(16, 24) = 24.
            // "Hi" (16px wide) at x=0, y=8 (bottom=24); tall at x=24, y=0 (bottom=24); "ok" at x=56, y=8 (bottom=24).
            CHECK_RECT(hi, 0, 8, 16, 16, "img.inline-tall-text-before");
            CHECK_RECT(tall, 24, 0, 24, 24, "img.inline-tall-box");
            CHECK_RECT(ok, 56, 8, 16, 16, "img.inline-tall-text-after");
            EXPECT_EQ(hi->rect.y + hi->rect.h, tall->rect.y + tall->rect.h, "img.tall-baseline-eq-before");
            EXPECT_EQ(ok->rect.y + ok->rect.h, tall->rect.y + tall->rect.h, "img.tall-baseline-eq-after");
        }

        const duetos::web::DisplayItem* go = FindTextStarting(f.dl, "Go");
        const duetos::web::DisplayItem* tiny = FindImgById(f, "tiny");
        const duetos::web::DisplayItem* up = FindTextStarting(f.dl, "up");
        EXPECT_TRUE(go != nullptr && tiny != nullptr && up != nullptr);
        if (go && tiny && up)
        {
            // p2 starts at y=24; line baseline = max(16, 10) = 16 -> bottom at 24+16=40.
            // "Go" at (0, 24, 16, 16); tiny at (24, 30, 10, 10); "up" at (42, 24, 16, 16).
            CHECK_RECT(go, 0, 24, 16, 16, "img.inline-tiny-text-before");
            CHECK_RECT(tiny, 24, 30, 10, 10, "img.inline-tiny-box");
            CHECK_RECT(up, 42, 24, 16, 16, "img.inline-tiny-text-after");
            EXPECT_EQ(go->rect.y + go->rect.h, tiny->rect.y + tiny->rect.h, "img.tiny-baseline-eq");
        }
    }

    // 3b. Aspect-ratio fallback across CSS + HTML attribute combinations.
    {
        const char* html = "<body>"
                           "<div id=d1><img id=ar_w width=\"100\" height=\"50\" src=\"1.png\"></div>"
                           "<div id=d2><img id=ar_h width=\"100\" height=\"50\" src=\"2.png\"></div>"
                           "<div id=d3><img id=ar_def src=\"3.png\"></div>"
                           "<div id=d4><img id=ar_one width=\"40\" src=\"4.png\"></div>"
                           "<div id=d5><img id=ar_both width=\"100\" height=\"50\" src=\"5.png\"></div>"
                           "</body>";
        const char* css = "#ar_w { width: 200px; }"
                          "#ar_h { height: 25px; }"
                          "#ar_def { width: 48px; }"
                          "#ar_both { width: 60px; height: 20px; }";
        RenderFixture f(html, css, 400u);

        const duetos::web::DisplayItem* arW = FindImgById(f, "ar_w");
        const duetos::web::DisplayItem* arH = FindImgById(f, "ar_h");
        const duetos::web::DisplayItem* arDef = FindImgById(f, "ar_def");
        const duetos::web::DisplayItem* arOne = FindImgById(f, "ar_one");
        const duetos::web::DisplayItem* arBoth = FindImgById(f, "ar_both");
        EXPECT_TRUE(arW && arH && arDef && arOne && arBoth);
        if (arW && arH && arDef && arOne && arBoth)
        {
            EXPECT_EQ(arW->rect.w, 200, "img.ar-css-w");
            EXPECT_EQ(arW->rect.h, 100, "img.ar-css-w-preserves-ratio");
            EXPECT_EQ(arH->rect.w, 50, "img.ar-css-h-preserves-ratio");
            EXPECT_EQ(arH->rect.h, 25, "img.ar-css-h");
            EXPECT_EQ(arDef->rect.w, 48, "img.ar-default-ratio-w");
            EXPECT_EQ(arDef->rect.h, 48, "img.ar-default-ratio-h");
            EXPECT_EQ(arOne->rect.w, 40, "img.ar-single-attr-w");
            EXPECT_EQ(arOne->rect.h, 40, "img.ar-single-attr-h");
            EXPECT_EQ(arBoth->rect.w, 60, "img.ar-css-both-w");
            EXPECT_EQ(arBoth->rect.h, 20, "img.ar-css-both-h");
        }
    }

    // 3c. Line wrapping of inline <img>, <a href> link propagation, and flex
    //     intrinsic width measurement containing inline <img>.
    {
        const char* html =
            "<body>"
            "<div id=wrap>Hello <a href=\"/pic\"><img id=wimg src=\"p.png\" width=\"30\" height=\"20\"></a></div>"
            "<div id=fx><div id=fxitem>Hi <img id=fimg width=\"24\" height=\"16\" src=\"q.png\"></div></div>"
            "</body>";
        const char* css = "#wrap { width: 60px; }"
                          "#fx { display: inline-flex; background: #102030; }"
                          "#fxitem { background: #203040; }";
        RenderFixture f(html, css, 400u);

        const duetos::web::DisplayItem* hello = FindTextStarting(f.dl, "Hello");
        const duetos::web::DisplayItem* wimg = FindImgById(f, "wimg");
        EXPECT_TRUE(hello != nullptr && wimg != nullptr);
        if (hello && wimg)
        {
            // "Hello" = 40px + space 8px + img 30px = 78px > 60px -> img wraps to y=16, x=0.
            CHECK_RECT(hello, 0, 0, 40, 16, "img.wrap-hello-line0");
            CHECK_RECT(wimg, 0, 16, 30, 20, "img.wrap-img-line1");
            EXPECT_TRUE(wimg->href != nullptr && StrEqual(wimg->href, "/pic"));
            EXPECT_TRUE(wimg->src != nullptr && StrEqual(wimg->src, "p.png"));
        }
        // inline-flex shrink-wraps "Hi " (16+8) + img (24) = 48px!
        CHECK_RECT(FindFillById(f, "fx"), 0, 36, 48, 16, "img.inline-flex-intrinsic-width");
    }
}

// =========================================================================
// 4. JS RegExp Lookaround, Backreferences & ReDoS Step-Budget Guard Tests
// =========================================================================

void TestJsRegExpLookaroundBackrefAndReDoS()
{
    // 4a. Positive lookahead (?=...) & negative lookahead (?!...).
    CHECK_JS("/foo(?=bar)/.exec('foobar')[0] + '|' + (/foo(?=bar)/.exec('foobaz') === null) + '|' + "
             "/foo(?!bar)/.exec('foobaz')[0] + '|' + (/foo(?!bar)/.exec('foobar') === null);",
             "foo|true|foo|true");
    // Chained lookaheads, nested lookahead, and capture inside positive lookahead.
    CHECK_JS("/(?=.*[a-z])(?=.*\\d)\\w+/.test('abc1') + ',' + /(?=.*[a-z])(?=.*\\d)\\w+/.test('abcd') + ',' + "
             "/(?=a(?!b))a/.test('ac') + ',' + /(?=a(?!b))a/.test('ab') + ',' + "
             "/(?=(a+))a+b/.exec('aaab')[1] + ',' + (/(?!(a)b)ac/.exec('ac')[1] === undefined);",
             "true,false,true,false,aaa,true");

    // 4b. Bounded backreferences \1..\9 (case-sensitive, /i case-insensitive,
    //     multi-group, unmatched optional group).
    CHECK_JS("/(\\w+)\\s+\\1/.test('hi hi') + ',' + /(\\w+)\\s+\\1/.test('Hi hi') + ',' + "
             "/(\\w+)\\s+\\1/i.exec('Hi hi')[0] + '|' + "
             "/(a)(b)(c)\\3\\2\\1/.test('abccba') + ',' + "
             "/(a)(b)(c)(d)(e)(f)(g)(h)(i)\\9\\1/.test('abcdefghii' + 'a') + ',' + "
             "/(a)?b\\1/.exec('b')[0];",
             "true,false,Hi hi|true,true,b");

    // 4c. Zero-width quantifier loop guard & capture reset per ES2023 §22.2.2.5.1.
    CHECK_JS("/(a*)*b/.test('b') + ',' + /(a*)+b/.test('b') + ',' + "
             "/(?:(a)|b)+/.exec('ab')[0] + ',' + (/(?:(a)|b)+/.exec('ab')[1] === undefined);",
             "true,true,ab,true");

    // 4d. Direct C++ step-budget ReDoS guard on catastrophic pattern `(a+)+b`.
    {
        alignas(16) static u8 s_reArenaBuf[256u * 1024u];
        duetos::web::js::Arena arena(s_reArenaBuf, sizeof(s_reArenaBuf));
        Result<duetos::web::js::ReProgram*> pr = duetos::web::js::ReCompile(arena, "(a+)+b", 6u, "", 0u);
        EXPECT_TRUE(pr.has_value());
        if (pr.has_value())
        {
            const char* evil = "aaaaaaaaaaaaaaaaaaaaaaaaaaaa!"; // 28 'a's + '!'
            duetos::web::js::ReMatch m = duetos::web::js::ReExec(arena, pr.value(), evil, 29u, 0u, 20000u);
            EXPECT_FALSE(m.matched);
            EXPECT_TRUE(m.budgetExhausted);

            // Legitimate match still succeeds cleanly with budgetExhausted == false.
            const char* good = "aaaaab";
            duetos::web::js::ReMatch ok = duetos::web::js::ReExec(arena, pr.value(), good, 6u, 0u, 20000u);
            EXPECT_TRUE(ok.matched);
            EXPECT_FALSE(ok.budgetExhausted);
            EXPECT_EQ(static_cast<i32>(ok.start), 0, "regexp.redos-good-start");
            EXPECT_EQ(static_cast<i32>(ok.end), 6, "regexp.redos-good-end");
        }
    }

    // 4e. Catastrophic `(a+)+b` inside JsEval ends at the per-call cap, with an error that can be caught.
    CHECK_JS("try { /(a+)+b/.test('aaaaaaaaaaaaaaaaaaaaaaaaaaaa!') } catch (e) { e.name }", "RangeError");
}

// 4f. A repeated single character is matched however often it repeats, and a
//     search that runs out of room says so (js-regexp-512-repeat).
void TestJsRegExpLongRepeat()
{
    CHECK_JS("/^\\w+$/.test('a'.repeat(600))", "true");
    CHECK_JS("var m=/a+/.exec('a'.repeat(600)); m[0].length+','+m.index", "600,0");
    CHECK_JS("('<b '+'x'.repeat(600)+'>hi').replace(/<[^>]*>/g,'')", "hi");
    CHECK_JS("[511,512,513,20000].map(function(n){ var s='a'.repeat(n);"
             "return [/^a*$/.test(s), /^.+$/.test(s), /^[a-c]+$/.test(s), /^a*?$/.test(s), /a+b/.test(s)].join() "
             "}).join('|')",
             "true,true,true,true,false|true,true,true,true,false|true,true,true,true,false|true,true,true,true,false");
    // Characters are given back one at a time, and only down to the minimum.
    CHECK_JS("/^(a+)(a{3})$/.exec('a'.repeat(700)).slice(1).map(function(t){return t.length}).join()", "697,3");
    CHECK_JS("/^(a{2,})(a+)$/.exec('a'.repeat(700)).slice(1).map(function(t){return t.length}).join()", "699,1");
    CHECK_JS("/^a+a{3}$/.test('aaa')+','+/^a+a{3}$/.test('aaaa')+','+/^a{2,}a$/.test('aa')", "false,true,false");
    CHECK_JS("('k: '+'v'.repeat(900)+';').replace(/^(\\w+): (.*);$/, '$2').length", "900");
    CHECK_JS(
        "'x'.repeat(300).split(/x{100}/).length+','+(' '.repeat(800)+'t'+' '.repeat(800)).replace(/^\\s+|\\s+$/g,'')",
        "4,t");
    // Lazy forms take the minimum first and grow up to the maximum.
    CHECK_JS(
        "var s='a'.repeat(600)+'b'; [/a+?/.exec(s)[0].length, /a*?/.exec(s)[0].length, /^a+?b/.exec(s)[0].length,"
        "/^a*?b/.exec(s)[0].length, /a{2,4}?/.exec(s)[0].length, /^a{2,4}?b/.test(s), /a{2,4}?b/.exec(s).index].join()",
        "1,0,601,601,2,false,596");
    // Counted forms.
    CHECK_JS(
        "var s='a'.repeat(600); [/^a{600}$/.test(s), /^a{601}/.test(s), /^a{0,599}$/.test(s), /^a{0,600}$/.test(s),"
        "/^a{600,}$/.test(s), /^a{601,}$/.test(s), /a{0}/.exec(s)[0].length, /a{0,0}/.exec(s)[0].length,"
        "/^a?$/.test(''), /^a?a$/.test('a'), /^a??a/.exec('aa')[0], /^a{1}$/.test('a')].join()",
        "true,false,false,true,true,false,0,0,true,true,a,true");
    // With `u`, whole characters are taken and given back.
    CHECK_JS("var s='\\u{1F600}'.repeat(600); [/^\\u{1F600}+$/u.test(s), /^.+$/u.test(s), /^[^x]+$/u.test(s),"
             "/^\\p{L}+$/u.test('\\u00e9'.repeat(600)), /^(.+)(..)$/u.exec(s)[2].length].join()",
             "true,true,true,true,4");
    CHECK_JS("var m=/^(.+)(..)$/u.exec('a\\u00e9\\u4e2d\\u{1F600}z\\u00fc'); m[1]+'|'+m[2]",
             "a\xC3\xA9\xE4\xB8\xAD\xF0\x9F\x98\x80|z\xC3\xBC");
    CHECK_JS("var m=/^(\\xe9+)(\\xe9)/.exec('\\xe9'.repeat(600)); m[1].length+','+m[2].length", "599,1");
    // Inside a lookbehind the repeat runs towards the start.
    CHECK_JS("var s='a'.repeat(600)+'b'; [/(?<=^a+)b/.test(s), /(?<=^a+?)b/.test(s), /(?<=(a{1,3}))b/.exec(s)[1],"
             "/(?<=(a{1,3}?))b/.exec(s)[1], /(?<=^a{601,})b/.test(s), /(?<!^a+)b/.test(s)].join()",
             "true,true,aaa,a,false,false");
    CHECK_JS("var m=/(?<=^(..)(.+))b/u.exec('a\\u00e9\\u4e2d\\u{1F600}b'); m[1]+'|'+m[2]",
             "a\xC3\xA9|\xE4\xB8\xAD\xF0\x9F\x98\x80");
    // A repeat of a longer group still needs one saved position per round. When
    // they run out the answer is unknown, and that is an error, not a miss.
    CHECK_JS("/^(?:ab)+$/.test('ab'.repeat(200))", "true");
    CHECK_JS("var r=[]; ["
             "function(s){ return /^(?:ab)+a/.test(s) }, function(s){ return /(?:ab)+ab/.exec(s).index },"
             "function(s){ return s.replace(/(?:ab)*a/g,'') }, function(s){ return s.match(/(?:ab)+a/) },"
             "function(s){ return s.split(/(?:ab)+a/) }, function(s){ return s.search(/(?:ab)+a/) }"
             "].forEach(function(f){ try { r.push(f('ab'.repeat(6000))) } catch (e) { r.push(e.name) } }); r.join()",
             "RangeError,RangeError,RangeError,RangeError,RangeError,RangeError");
    // An optional round that matches nothing does not count (ECMA-262
    // RepeatMatcher step 2.b), and every round starts with fresh captures.
    CHECK_JS(
        "function j(m){ return m.map(function(x){ return x===undefined ? '~' : x }).join() }"
        "[j(/([ab]*)?c/.exec('c')), j(/(a?\?){0,2}/.exec('aa')), j(/(?:.*?)?/.exec('ab')), j(/(a?){0,2}b/.exec('ab')),"
        "j(/(?:(a)|b){2}/.exec('ab')), j(/(?:(a)|b){1,2}/.exec('ab')), j(/(?:(a)|b){2,}/.exec('aab')),"
        "j(/(?:(a)|(b)){3}/.exec('aba')), j(/(?:ab){0,2}?c/.exec('ababc')), j(/(?<=(a?){0,2})c/.exec('c')),"
        "j(/((a)|b)?/.exec('b'))].join('|')",
        "c,~|aa,a|a|ab,a|ab,~|ab,~|aab,~|aba,a,~|ababc|c,~|b,b,~");
    // Ending a {n,m} repeat early ends it: a later optional round never runs
    // without the ones before it. A lazy repeat then tries its answers in order,
    // and a greedy one does not try the same split again and again.
    CHECK_JS(
        "[/^(a|a*.{2,}?){1,3}?c/.exec('a aaaaca')[1], /^(?:(a|ab)(c|bcd)?){0,2}?$/.exec('abcd').join(),"
        "/^(?:(?:ab){0,30}c|ab)/.exec('ab'.repeat(15)+'!')[0], /^(?:(a)|b){1,30}!/.exec('ab'.repeat(12)+'!').join(),"
        "/(?<=^(?:ab|a|b){0,20}?)!/.test('ab'.repeat(8)+'!')].join('|')",
        "aaa|abcd,a,bcd|ab|abababababababababababab!,|true");
    // Ordinary patterns with a repeated group, on texts that used to need more
    // saved positions than there were.
    CHECK_JS("var s='\"'+'x'.repeat(20000)+'\\\\\"y\"'; [/\"(?:[^\"\\\\]|\\\\.)*\"/.exec(s)[0].length, "
             "/^(?:\\w+\\s*)+$/.test('word '.repeat(1500)), /^(?:[^,]*,)*[^,]*$/.test('abc,'.repeat(1500)), "
             "/(?:ab)+/.exec('ab'.repeat(20000))[0].length, /^(?:ab)+$/.test('ab'.repeat(20000)), "
             "/(\\w+\\s*)*/.exec('ab '.repeat(5000))[1]].join()",
             "20005,true,true,40000,true,ab ");
    CHECK_JS(
        "var s='ab'.repeat(1000)+'c'; [/(?:ab)+?c/.exec(s).index, /^(?:a|b)*c/.test(s), /^(?:(a)|(b))*c/.exec(s)[2],"
        "/(?=(?:ab)+c)a/.exec(s).index, /(?<=^(?:ab)+)c/.exec(s.slice(-201)).index].join()",
        "0,true,b,0,200");
    // A run that led nowhere is not tried again from each of its characters.
    CHECK_JS(
        "var b=' '.repeat(20000); [/\\s+$/.test(b+'x '), /\\s+$/.exec(b+'x  ').index, /\\s*x/.exec('y'+b+'x').index,"
        "/a+b/.test('a'.repeat(20000)), / {2,3}x/.exec('     x').index, /a{2,}b/.exec('ab aab').index,"
        "/(a+)\\1b/.exec('aaab')[0], /(a+)b/.exec('aaacaab')[1], /a*/.exec('baa')[0].length,"
        "/^a+b/m.exec('aa\\naab').index, /\\u00e9+x/u.exec('\\u00e9\\u00e9y\\u00e9x').index].join()",
        "true,20001,1,false,2,3,aab,aa,0,3,3");
    // More than four levels of optional groups clear their captures too.
    CHECK_JS("/((((((a)?)?)?)?)?)?b/.exec('b').map(t=>t===undefined?'~':t).join()+'|'+"
             "/((((((a)*)*)*)*)*)*b/.exec('aab').map(t=>t===undefined?'~':t).join()",
             "b,~,~,~,~,~,~|aab,aa,aa,aa,aa,aa,a");
    // Large counts: of one character without a limit; a pattern over the size
    // limit is an error that can be caught.
    CHECK_JS("var s='a'.repeat(5000); [/^.{1,5000}$/.test(s), /^.{1,4999}$/.test(s), /^a{5000}$/.test(s), "
             "/a{5001}/.test(s), new RegExp('^(?:ab){300}$').test('ab'.repeat(300)), "
             "new RegExp('^(?:(a)|b){250}$').exec('ab'.repeat(125))[1]].join()",
             "true,false,true,false,true,");
    CHECK_JS("try { new RegExp('(?:abc){3000}') } catch (e) { e.name }", "RangeError");
    // Backtracking without end has no answer either: an error, not a miss.
    CHECK_JS(
        "[()=>/(a+)+b/.test('a'.repeat(3000)), ()=>/^(a+)+$/.test('a'.repeat(600)+'!'),"
        "()=>/a*b|<script>/.test('a'.repeat(3000)+'<script>'), ()=>/a*b|<script>/.test('a'.repeat(500)+'<script>')]"
        ".map(f=>{ try { return f() } catch (e) { return e.name } }).join()",
        "RangeError,RangeError,RangeError,true");
}

// =========================================================================
// 5. JS `Symbol.toPrimitive` Coercion Tests
// =========================================================================

void TestJsSymbolToPrimitiveDepth()
{
    // 5a. Custom [Symbol.toPrimitive](hint) for "number", "string", "default" + `this` binding.
    CHECK_JS("let log = []; "
             "let o = { val: 10, [Symbol.toPrimitive](hint) { "
             "  log.push(hint); "
             "  if (hint === 'number') return this.val * 3; "
             "  if (hint === 'string') return 'S:' + this.val; "
             "  return this.val + 1; "
             "} }; "
             "let n = +o; let s = `${o}`; let d = o + 5; let eq = (o == 11); "
             "n + '|' + s + '|' + d + '|' + eq + '|' + log.join(',');",
             "30|S:10|16|true|number,string,default,default");

    // 5b. Inherited [Symbol.toPrimitive] via prototype chain (`Object.prototype`).
    CHECK_JS("Object.prototype[Symbol.toPrimitive] = function(h) { return h === 'string' ? this.tag : this.n; }; "
             "let child = { tag: 'P', n: 7 }; "
             "(child * 6) + '|' + [1, 2].join(child);",
             "42|1P2");

    // 5c. [Symbol.toPrimitive]: null / undefined falls back cleanly to valueOf / toString.
    CHECK_JS("let a = { [Symbol.toPrimitive]: null, valueOf() { return 9; }, toString() { return 'A'; } }; "
             "let b = { [Symbol.toPrimitive]: undefined, valueOf() { return {}; }, toString() { return '12'; } }; "
             "(+a) + '|' + `${a}` + '|' + (+b) + '|' + `${b}`;",
             "9|A|12|12");

    // 5d. Non-callable [Symbol.toPrimitive], non-primitive return, and missing fallback throw catchable TypeError.
    CHECK_JS("let r = ''; "
             "let o1 = { [Symbol.toPrimitive]: 42 }; "
             "let o2 = { [Symbol.toPrimitive]() { return {}; } }; "
             "let o3 = { [Symbol.toPrimitive]() { return function() {}; } }; "
             "let o4 = { valueOf: null, toString: null }; "
             "try { +o1; } catch (e) { r += e.name + ','; } "
             "try { `${o2}`; } catch (e) { r += e.name + ','; } "
             "try { +o3; } catch (e) { r += e.name + ','; } "
             "try { +o4; } catch (e) { r += e.name; } r;",
             "TypeError,TypeError,TypeError,TypeError");
}

} // namespace

int main()
{
    TestCssGridDepth();
    TestFlexOrderAndAlignContentDepth();
    TestInlineImageReplacedElements();
    TestJsRegExpLookaroundBackrefAndReDoS();
    TestJsRegExpLongRepeat();
    TestJsSymbolToPrimitiveDepth();

    // Preserve 100% of existing boot selftest batteries.
    duetos::web::js::JsSelfTest();
    duetos::web::CssSelfTest();
    duetos::web::LayoutSelfTest();

    EXPECT_TRUE(g_sawJsPass);
    EXPECT_TRUE(g_sawCssPass);
    EXPECT_TRUE(g_sawLayoutPass);

    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_grid_regexp_wave25] FAIL (%d failures)\n", g_failures);
        return 1;
    }
    std::printf("[test_web_grid_regexp_wave25] PASS\n");
    return 0;
}
