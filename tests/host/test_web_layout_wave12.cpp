/*
 * Hosted unit & adversarial test suite for DuetOS Web Engine Wave 12:
 *   - Flexbox depth: `order`, `align-content`, `align-items: baseline`,
 *     block & flex `margin: auto` centering
 *   - Positioning (`static`, `relative`, `absolute`, `fixed`, `sticky`),
 *     `z-index` paint-order sorting + nested stacking contexts,
 *     `overflow` clip-rect emission & nested intersection,
 *     `float: left|right` line-shortening & `clear: left|right|both`
 *   - CSS Grid (`px`, `%`, `fr`, `auto`, `repeat()`, `gap`, auto-placement)
 *   - HTML Tables (`<thead>`/`<tbody>`/`<tfoot>` ordering, `colspan`,
 *     column sizing, row heights, borders & padding)
 *   - Block-in-inline split border/padding/background re-draw & per-edge borders
 *   - HTML `<template>` inert content fragments & HTML5 table foster-parenting
 *
 * Compiles cleanly under both Clang (-std=c++23 -Wall -Wextra -Wpedantic
 * -Werror -Wshadow -Wconversion -Wsign-conversion -fsanitize=address,undefined)
 * and MSVC (/std:c++latest /W4 /WX /wd4127).
 */

#include <cstdio>
#include <cstdlib>

// MSVC host compatibility shims for GCC/Clang builtins used by kernel headers
// (`util/string.h` and `web/stack_guard.h`). Not active under Clang/GCC.
#if defined(_MSC_VER) && !defined(__clang__)
#ifndef __builtin_object_size
#define __builtin_object_size(ptr, type) (static_cast<size_t>(-1))
#endif
#ifndef __builtin_expect
#define __builtin_expect(expr, val) (expr)
#endif
#ifndef __builtin_frame_address
#define __builtin_frame_address(level) (static_cast<void*>(nullptr))
#endif
#endif

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/css.h"
#include "web/display_list.h"
#include "web/dom.h"
#include "web/html.h"
#include "web/layout.h"
#include "web/paint.h"

// Include the web engine TUs directly so this test compiles and links as a
// standalone single-TU under `add_host_test(web_layout_wave12)` on both Clang
// and MSVC without extra CMake target_sources wiring. Scoped macros prevent
// internal anonymous-namespace helper name collisions across TUs.
#include "../../kernel/web/dom.cpp"

#define IsDigit w12_ent_IsDigit
#include "../../kernel/web/entities.cpp"
#undef IsDigit

#define IsSpace w12_html_IsSpace
#define Lower w12_html_Lower
#define CopyLower w12_html_CopyLower
#define TagEq w12_html_TagEq
#include "../../kernel/web/html.cpp"
#undef TagEq
#undef CopyLower
#undef Lower
#undef IsSpace

#define StrEq w12_css_StrEq
#define IsSpace w12_css_IsSpace
#define TagEq w12_css_TagEq
#include "../../kernel/web/css.cpp"
#undef TagEq
#undef IsSpace
#undef StrEq

#define IsSpace w12_cp_IsSpace
#define Lower w12_cp_Lower
#define CopyLower w12_cp_CopyLower
#include "../../kernel/web/css_parse.cpp"
#undef CopyLower
#undef Lower
#undef IsSpace

#define StrEq w12_ca_StrEq
#define IsSpace w12_ca_IsSpace
#define Lower w12_ca_Lower
#include "../../kernel/web/css_apply.cpp"
#undef Lower
#undef IsSpace
#undef StrEq

#define IsSpace w12_cv_IsSpace
#define Lower w12_cv_Lower
#define IsDigit w12_cv_IsDigit
#include "../../kernel/web/css_values.cpp"
#undef IsDigit
#undef Lower
#undef IsSpace

#include "../../kernel/web/css_ua.cpp"
#include "../../kernel/web/layout_flex.cpp"
#include "../../kernel/web/layout_inline.cpp"
#include "../../kernel/web/layout.cpp"
#include "../../kernel/web/paint.cpp"

#define StrEq w12_hs_StrEq
#define Fail w12_hs_Fail
#include "../../kernel/web/html_selftest.cpp"
#undef Fail
#undef StrEq

#define Fail w12_cs_Fail
#include "../../kernel/web/css_selftest.cpp"
#undef Fail

#define Fail w12_ls_Fail
#include "../../kernel/web/layout_selftest.cpp"
#undef Fail

namespace
{

int g_failures = 0;
bool g_sawHtmlPass = false;
bool g_sawCssPass = false;
bool g_sawLayoutPass = false;

bool StrContains(const char* hay, const char* needle)
{
    if (hay == nullptr || needle == nullptr)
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
    if (s == nullptr)
    {
        return;
    }
    if (StrContains(s, "[html-dom-selftest] PASS"))
    {
        g_sawHtmlPass = true;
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
} // namespace duetos::core

namespace duetos::drivers::video
{
const u8* Font8x8Lookup(char ch)
{
    static constexpr u8 kSpace[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    static constexpr u8 kSolid[8] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    return (ch == ' ') ? kSpace : kSolid;
}
void FramebufferBlit(u32, u32, const u32*, u32, u32, u32) {}
} // namespace duetos::drivers::video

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

void CheckEq(i32 got, i32 expected, const char* name)
{
    if (got != expected)
    {
        std::fprintf(stderr, "FAIL: %s (got=%d expected=%d)\n", name, got, expected);
        ++g_failures;
    }
}

struct RenderFixture
{
    static constexpr u32 kArenaBytes = 512u * 1024u;
    u8* buf = nullptr;
    Arena arena;
    Node* doc = nullptr;
    StyleMap styles{};
    DisplayList* dl = nullptr;

    RenderFixture(const char* html, const char* css, u32 viewportW = 400u)
        : buf(static_cast<u8*>(std::malloc(kArenaBytes))), arena(buf, kArenaBytes)
    {
        doc = ParseHtml(html, static_cast<u32>(core::StrLen(html)), arena);
        StyleSheet sheet{};
        AppendUserAgentStyles(sheet, arena);
        const char* reset = "body { margin: 0; line-height: 16px; } div, p, span, td, th { line-height: 16px; }";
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

const Node* FindElById(const Node* root, const char* id)
{
    if (root == nullptr)
    {
        return nullptr;
    }
    for (const Node* c = root->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Element)
        {
            const char* cid = c->GetAttr("id");
            if (cid != nullptr && core::StrEqual(cid, id))
            {
                return c;
            }
        }
        if (const Node* hit = FindElById(c, id))
        {
            return hit;
        }
    }
    return nullptr;
}

const DisplayItem* FindItemById(const RenderFixture& f, const char* id, DisplayCmd cmd, u32* indexOut = nullptr)
{
    const Node* n = FindElById(f.doc, id);
    if (n == nullptr || f.dl == nullptr)
    {
        return nullptr;
    }
    for (u32 i = 0; i < f.dl->count; ++i)
    {
        const DisplayItem& it = f.dl->items[i];
        if (it.cmd == cmd && it.node == n)
        {
            if (indexOut != nullptr)
            {
                *indexOut = i;
            }
            return &it;
        }
    }
    return nullptr;
}

const DisplayItem* FindFillById(const RenderFixture& f, const char* id, u32* indexOut = nullptr)
{
    return FindItemById(f, id, DisplayCmd::FillRect, indexOut);
}

const DisplayItem* FindBorderById(const RenderFixture& f, const char* id)
{
    return FindItemById(f, id, DisplayCmd::Border);
}

const DisplayItem* FindTextStarting(const DisplayList* dl, const char* prefix)
{
    if (dl == nullptr)
    {
        return nullptr;
    }
    const u32 plen = static_cast<u32>(core::StrLen(prefix));
    for (u32 i = 0; i < dl->count; ++i)
    {
        const DisplayItem& it = dl->items[i];
        if (it.cmd != DisplayCmd::TextRun || it.textLen < plen)
        {
            continue;
        }
        bool ok = true;
        for (u32 j = 0; j < plen; ++j)
        {
            if (it.text[j] != prefix[j])
            {
                ok = false;
                break;
            }
        }
        if (ok)
        {
            return &it;
        }
    }
    return nullptr;
}

void CheckRect(const DisplayItem* it, i32 x, i32 y, i32 w, i32 h, const char* label)
{
    if (it == nullptr)
    {
        std::fprintf(stderr, "FAIL: %s (missing display item)\n", label);
        ++g_failures;
        return;
    }
    if (it->rect.x != x || it->rect.y != y || it->rect.w != w || it->rect.h != h)
    {
        std::fprintf(stderr, "FAIL: %s got={%d,%d,%d,%d} expected={%d,%d,%d,%d}\n", label, it->rect.x, it->rect.y,
                     it->rect.w, it->rect.h, x, y, w, h);
        ++g_failures;
    }
}

void TestFlexboxDepthAndAutoMargins()
{
    // 1. Flexbox `order` stable sort (negative, 0-tie preserves DOM order, positive).
    {
        const char* html = "<body><div id=c>"
                           "<div id=a>A</div><div id=b>B</div><div id=d>D</div><div id=e>E</div>"
                           "</div></body>";
        const char* css = "#c { display: flex; width: 200px; }"
                          "#a { order: 2; width: 40px; height: 20px; background: #110000; }"
                          "#b { order: 0; width: 40px; height: 20px; background: #220000; }"
                          "#d { order: -1; width: 40px; height: 20px; background: #330000; }"
                          "#e { order: 0; width: 40px; height: 20px; background: #440000; }";
        RenderFixture f(html, css, 400);
        // Expected visual order: d (-1), b (0, first), e (0, second), a (2).
        CheckRect(FindFillById(f, "d"), 0, 0, 40, 20, "flex.order-neg1");
        CheckRect(FindFillById(f, "b"), 40, 0, 40, 20, "flex.order-tie-first");
        CheckRect(FindFillById(f, "e"), 80, 0, 40, 20, "flex.order-tie-second");
        CheckRect(FindFillById(f, "a"), 120, 0, 40, 20, "flex.order-pos2");
    }

    // 2. Multi-line `align-content`: flex-start, flex-end, center, space-between, space-around, stretch.
    {
        const char* html = "<body>"
                           "<div id=ac_fe><div id=fe1></div><div id=fe2></div></div>"
                           "<div id=ac_ct><div id=ct1></div><div id=ct2></div></div>"
                           "<div id=ac_sb><div id=sb1></div><div id=sb2></div></div>"
                           "<div id=ac_sa><div id=sa1></div><div id=sa2></div></div>"
                           "<div id=ac_st><div id=st1></div><div id=st2></div></div>"
                           "</body>";
        const char* css =
            "#ac_fe, #ac_ct, #ac_sb, #ac_sa, #ac_st { display: flex; flex-wrap: wrap; width: 100px; height: 100px; }"
            "#ac_fe { align-content: flex-end; }"
            "#ac_ct { align-content: center; }"
            "#ac_sb { align-content: space-between; }"
            "#ac_sa { align-content: space-around; }"
            "#ac_st { align-content: stretch; align-items: stretch; }"
            "#fe1, #fe2, #ct1, #ct2, #sb1, #sb2, #sa1, #sa2 { width: 80px; height: 20px; background: #102030; }"
            "#st1, #st2 { width: 80px; background: #304050; }";
        RenderFixture f(html, css, 400);
        // Each container is 100px tall; 2 wrapped lines of 20px => freeCross = 60.
        // flex-end (y=0..100): lines at 60, 80.
        CheckRect(FindFillById(f, "fe1"), 0, 60, 80, 20, "flex.ac-flex-end-1");
        CheckRect(FindFillById(f, "fe2"), 0, 80, 80, 20, "flex.ac-flex-end-2");
        // center (y=100..200): lines at 130, 150.
        CheckRect(FindFillById(f, "ct1"), 0, 130, 80, 20, "flex.ac-center-1");
        CheckRect(FindFillById(f, "ct2"), 0, 150, 80, 20, "flex.ac-center-2");
        // space-between (y=200..300): lines at 200, 280.
        CheckRect(FindFillById(f, "sb1"), 0, 200, 80, 20, "flex.ac-space-between-1");
        CheckRect(FindFillById(f, "sb2"), 0, 280, 80, 20, "flex.ac-space-between-2");
        // space-around (y=300..400): free=60 -> half=15 -> 315, 365.
        CheckRect(FindFillById(f, "sa1"), 0, 315, 80, 20, "flex.ac-space-around-1");
        CheckRect(FindFillById(f, "sa2"), 0, 365, 80, 20, "flex.ac-space-around-2");
        // stretch (y=400..500): 2 auto-height lines stretch to 50px each!
        CheckRect(FindFillById(f, "st1"), 0, 400, 80, 50, "flex.ac-stretch-1");
        CheckRect(FindFillById(f, "st2"), 0, 450, 80, 50, "flex.ac-stretch-2");
    }

    // 3. `align-items: baseline` aligns text baselines across different padding-top and font-size.
    {
        const char* html = "<body><div id=bl>"
                           "<div id=b1>BIG</div>"
                           "<div id=b2>SM</div>"
                           "<div id=b3>PAD</div>"
                           "</div></body>";
        const char* css = "#bl { display: flex; width: 300px; align-items: baseline; }"
                          "#b1 { font-size: 32px; line-height: 32px; background: #111111; }"
                          "#b2 { font-size: 16px; line-height: 16px; background: #222222; }"
                          "#b3 { font-size: 16px; line-height: 16px; padding-top: 24px; background: #333333; }";
        RenderFixture f(html, css, 400);
        const DisplayItem* t1 = FindTextStarting(f.dl, "BIG");
        const DisplayItem* t2 = FindTextStarting(f.dl, "SM");
        const DisplayItem* t3 = FindTextStarting(f.dl, "PAD");
        Check(t1 != nullptr && t2 != nullptr && t3 != nullptr, "flex.baseline-runs-present");
        if (t1 != nullptr && t2 != nullptr && t3 != nullptr)
        {
            // b3 has padding-top:24 + 16 = baseline 40 (tallest); b1 baseline=32 -> shifted +8; b2 baseline=16 -> +24.
            const i32 base1 = t1->rect.y + t1->rect.h;
            const i32 base2 = t2->rect.y + t2->rect.h;
            const i32 base3 = t3->rect.y + t3->rect.h;
            CheckEq(base1, 40, "flex.baseline-big");
            CheckEq(base2, 40, "flex.baseline-small");
            CheckEq(base3, 40, "flex.baseline-padded");
        }
    }

    // 4. `margin: auto` centering on block containers AND flex items (both axes).
    {
        const char* html = "<body>"
                           "<div id=blk_ctr></div>"
                           "<div id=blk_right></div>"
                           "<div id=fx_ctr><div id=fx_mid></div></div>"
                           "<div id=fx_nav><div id=nav_l></div><div id=nav_r></div></div>"
                           "</body>";
        const char* css = "#blk_ctr { width: 100px; height: 20px; margin: 0 auto; background: #112233; }"
                          "#blk_right { width: 100px; height: 20px; margin-left: auto; margin-right: 20px; "
                          "background: #223344; }"
                          "#fx_ctr { display: flex; width: 200px; height: 100px; }"
                          "#fx_mid { width: 60px; height: 30px; margin: auto; background: #334455; }"
                          "#fx_nav { display: flex; width: 300px; height: 20px; }"
                          "#nav_l { width: 50px; height: 20px; background: #445566; }"
                          "#nav_r { width: 40px; height: 20px; margin-left: auto; background: #556677; }";
        RenderFixture f(html, css, 400);
        // Block centered in 400px -> x = (400 - 100) / 2 = 150.
        CheckRect(FindFillById(f, "blk_ctr"), 150, 0, 100, 20, "margin-auto.block-center");
        // Block margin-left: auto, margin-right: 20 -> x = 400 - 100 - 20 = 280.
        CheckRect(FindFillById(f, "blk_right"), 280, 20, 100, 20, "margin-auto.block-right");
        // Flex item `margin: auto` inside 200x100 at y=40 -> x=70, y=40+35=75.
        CheckRect(FindFillById(f, "fx_mid"), 70, 75, 60, 30, "margin-auto.flex-both-axes");
        // Navbar right push: nav_l at x=0, nav_r pushed to x=300-40=260.
        CheckRect(FindFillById(f, "nav_l"), 0, 140, 50, 20, "margin-auto.flex-nav-left");
        CheckRect(FindFillById(f, "nav_r"), 260, 140, 40, 20, "margin-auto.flex-nav-right");
    }
}

void TestPositionZIndexOverflowAndFloats()
{
    // 1. relative, absolute (against nearest positioned ancestor, skipping static wrapper), fixed, sticky.
    {
        const char* html = "<body>"
                           "<div id=rel>"
                           "  <div id=static_wrap><div id=abs_child></div><div id=abs_stretch></div></div>"
                           "</div>"
                           "<div id=after_rel></div>"
                           "<div id=stk></div>"
                           "<div id=fix></div>"
                           "</body>";
        const char* css =
            "#rel { position: relative; top: 10px; left: 20px; width: 200px; height: 100px; "
            "border: 5px solid #000000; background: #101010; }"
            "#abs_child { position: absolute; top: 12px; right: 8px; width: 40px; height: 20px; background: #202020; }"
            "#abs_stretch { position: absolute; left: 10px; right: 30px; bottom: 5px; height: 15px; "
            "background: #303030; }"
            "#after_rel { width: 50px; height: 20px; background: #404040; }"
            "#stk { position: sticky; top: 200px; left: 15px; width: 50px; height: 20px; background: #505050; }"
            "#fix { position: fixed; top: 5px; right: 10px; width: 60px; height: 25px; background: #606060; }";
        RenderFixture f(html, css, 400);
        // #rel normal border-box is at (0,0), border=5 => padBox=(5,5,200,100), shifted by (+20,+10) => (25,15,200,100).
        CheckRect(FindFillById(f, "rel"), 25, 15, 200, 100, "pos.relative-shifted");
        // #abs_child is positioned inside #rel's padBox (25,15,200,100):
        // x = 25 + 200 - 8 - 40 = 177, y = 15 + 12 = 27.
        CheckRect(FindFillById(f, "abs_child"), 177, 27, 40, 20, "pos.absolute-top-right");
        // #abs_stretch: left:10 right:30 in 200 => w=160, x=25+10=35; bottom:5 => y=15+100-5-15=95.
        CheckRect(FindFillById(f, "abs_stretch"), 35, 95, 160, 15, "pos.absolute-stretch-bottom");
        // #after_rel sits at #rel's NORMAL flow bottom (borderBoxH = 110), NOT affected by #rel's top:10!
        CheckRect(FindFillById(f, "after_rel"), 0, 110, 50, 20, "pos.after-relative-normal-flow");
        // #stk normal y = 130 < top:200 => clamped to y=200, x=15!
        CheckRect(FindFillById(f, "stk"), 15, 200, 50, 20, "pos.sticky-clamped");
        // #fix anchored to viewport (0,0,400,600): x=400-10-60=330, y=5.
        CheckRect(FindFillById(f, "fix"), 330, 5, 60, 25, "pos.fixed-viewport");
    }

    // 2. `z-index` paint-order sorting (negative < 0 < positive) + nested stacking context isolation.
    {
        const char* html = "<body>"
                           "<div id=z10></div>"
                           "<div id=z0></div>"
                           "<div id=zneg></div>"
                           "<div id=sc_a><div id=sc_a_child></div></div>"
                           "<div id=sc_b></div>"
                           "</body>";
        const char* css = "#z10 { position: relative; z-index: 10; width: 20px; height: 20px; background: #100000; }"
                          "#z0 { width: 20px; height: 20px; background: #200000; }"
                          "#zneg { position: relative; z-index: -1; width: 20px; height: 20px; background: #300000; }"
                          "#sc_a { position: relative; z-index: 1; width: 20px; height: 20px; background: #400000; }"
                          "#sc_a_child { position: absolute; z-index: 99; width: 10px; height: 10px; "
                          "background: #500000; }"
                          "#sc_b { position: relative; z-index: 2; width: 20px; height: 20px; background: #600000; }";
        RenderFixture f(html, css, 400);
        u32 idxNeg = 0, idx0 = 0, idxA = 0, idxAChild = 0, idxB = 0, idx10 = 0;
        Check(FindFillById(f, "zneg", &idxNeg) != nullptr, "zindex.neg-present");
        Check(FindFillById(f, "z0", &idx0) != nullptr, "zindex.zero-present");
        Check(FindFillById(f, "sc_a", &idxA) != nullptr, "zindex.sca-present");
        Check(FindFillById(f, "sc_a_child", &idxAChild) != nullptr, "zindex.scachild-present");
        Check(FindFillById(f, "sc_b", &idxB) != nullptr, "zindex.scb-present");
        Check(FindFillById(f, "z10", &idx10) != nullptr, "zindex.pos10-present");
        // Paint order must be: zneg (-1) < z0 (0) < sc_a (1) < sc_a_child (inside z=1!) < sc_b (2) < z10 (10).
        Check(idxNeg < idx0, "zindex.neg-before-zero");
        Check(idx0 < idxA, "zindex.zero-before-z1");
        Check(idxA < idxAChild, "zindex.parent-before-child");
        Check(idxAChild < idxB, "zindex.nested-sc-isolated-before-z2");
        Check(idxB < idx10, "zindex.z2-before-z10");
    }

    // 3. `overflow: hidden` / `clip` clip-rect emission, nested intersection, and `position: fixed` escaping clip.
    {
        const char* html = "<body>"
                           "<div id=outer_clip>"
                           "  <div id=inner_clip>"
                           "    <div id=deep>CLIPME</div>"
                           "    <div id=escaped></div>"
                           "  </div>"
                           "</div>"
                           "</body>";
        const char* css =
            "#outer_clip { width: 100px; height: 60px; overflow: hidden; background: #111111; }"
            "#inner_clip { margin-left: 50px; margin-top: 20px; width: 100px; height: 80px; overflow: clip; "
            "background: #222222; }"
            "#deep { width: 200px; height: 20px; background: #333333; }"
            "#escaped { position: fixed; top: 0; left: 0; width: 15px; height: 15px; background: #444444; }";
        RenderFixture f(html, css, 400);
        const DisplayItem* outerBg = FindFillById(f, "outer_clip");
        const DisplayItem* innerBg = FindFillById(f, "inner_clip");
        const DisplayItem* deepBg = FindFillById(f, "deep");
        const DisplayItem* escBg = FindFillById(f, "escaped");
        Check(outerBg != nullptr && !outerBg->hasClip, "overflow.outer-not-self-clipped");
        Check(innerBg != nullptr && innerBg->hasClip && innerBg->clipRect.x == 0 && innerBg->clipRect.y == 0 &&
                  innerBg->clipRect.w == 100 && innerBg->clipRect.h == 60,
              "overflow.inner-clipped-by-outer");
        // Intersection of outer {0,0,100,60} and inner {50,20,100,80} is {50,20,50,40}!
        Check(deepBg != nullptr && deepBg->hasClip && deepBg->clipRect.x == 50 && deepBg->clipRect.y == 20 &&
                  deepBg->clipRect.w == 50 && deepBg->clipRect.h == 40,
              "overflow.nested-intersection");
        Check(escBg != nullptr && !escBg->hasClip, "overflow.fixed-escapes-clip");
    }

    // 4. Floats (`float: left`, `float: right`) with line-shortening and `clear: left|right|both`.
    {
        const char* html = "<body>"
                           "<div id=wrap>"
                           "  <div id=fl></div>"
                           "  <div id=fr></div>"
                           "  AAAA BBBB CCCC DDDD EEEE"
                           "  <div id=clr_l></div>"
                           "  <div id=clr_b></div>"
                           "</div>"
                           "</body>";
        const char* css = "#wrap { width: 200px; }"
                          "#fl { float: left; width: 60px; height: 32px; background: #111111; }"
                          "#fr { float: right; width: 40px; height: 64px; background: #222222; }"
                          "#clr_l { clear: left; width: 50px; height: 10px; background: #333333; }"
                          "#clr_b { clear: both; width: 50px; height: 10px; background: #444444; }";
        RenderFixture f(html, css, 400);
        // fl at left (0,0,60,32), fr at right (160,0,40,64).
        CheckRect(FindFillById(f, "fl"), 0, 0, 60, 32, "float.left-rect");
        CheckRect(FindFillById(f, "fr"), 160, 0, 40, 64, "float.right-rect");
        // Line 1 of text starts at x=60 (shortened between fl and fr, avail=100px -> fits "AAAA BBBB" = 72px).
        const DisplayItem* runA = FindTextStarting(f.dl, "AAAA");
        const DisplayItem* runE = FindTextStarting(f.dl, "EEEE");
        Check(runA != nullptr && runE != nullptr, "float.text-runs-present");
        if (runA != nullptr && runE != nullptr)
        {
            CheckEq(runA->rect.x, 60, "float.line1-indented-past-left-float");
            CheckEq(runA->rect.y, 0, "float.line1-y0");
            // Once past fl's bottom (y=32), line expands back to x=0!
            Check(runE->rect.y >= 32 && runE->rect.x == 0, "float.line-expands-after-left-float");
        }
        // clr_l clears left float (y >= 32); clr_b clears both floats (y >= 64).
        const DisplayItem* clrL = FindFillById(f, "clr_l");
        const DisplayItem* clrB = FindFillById(f, "clr_b");
        Check(clrL != nullptr && clrL->rect.y >= 32, "float.clear-left");
        Check(clrB != nullptr && clrB->rect.y >= 64, "float.clear-both");
    }
}

void TestCssGridAndHtmlTables()
{
    // 1. ParseGridTrackList validation (px, %, fr, auto, repeat(), invalid rejection).
    {
        GridTrack tr[kMaxGridTracks]{};
        u32 n = 0;
        Check(ParseGridTrackList("80px repeat(2, 1fr) auto 10%", tr, kMaxGridTracks, n) && n == 5 &&
                  tr[0].kind == GridTrackKind::Px && tr[0].value == 80 && tr[1].kind == GridTrackKind::Fr &&
                  tr[1].value == 1000 && tr[2].kind == GridTrackKind::Fr && tr[3].kind == GridTrackKind::Auto &&
                  tr[4].kind == GridTrackKind::Percent && tr[4].value == 10,
              "grid.parse-tracks");
        Check(!ParseGridTrackList("repeat(0, 1fr)", tr, kMaxGridTracks, n), "grid.reject-repeat-zero");
        Check(!ParseGridTrackList("repeat(2, repeat(2, 1fr))", tr, kMaxGridTracks, n), "grid.reject-nested-repeat");
        Check(!ParseGridTrackList("repeat(999999, 1fr)", tr, kMaxGridTracks, n), "grid.reject-huge-repeat");
    }

    // 2. CSS Grid layout: `px` + `repeat(2, 1fr)` + `auto` + `gap` + multi-row auto-placement.
    {
        const char* html = "<body><div id=g>"
                           "<div id=c1>A</div><div id=c2>B</div><div id=c3>C</div><div id=c4>DDDD</div>"
                           "<div id=c5>E</div><div id=c6>F</div>"
                           "</div></body>";
        const char* css =
            "#g { display: grid; width: 300px; grid-template-columns: 60px repeat(2, 1fr) auto; "
            "grid-template-rows: 30px auto; column-gap: 10px; row-gap: 12px; }"
            "#c1 { background: #100000; } #c2 { background: #200000; } #c3 { background: #300000; }"
            "#c4 { background: #400000; } #c5 { height: 24px; background: #500000; } #c6 { background: #600000; }";
        RenderFixture f(html, css, 400);
        // Col 3 (`auto`) has "DDDD" = 4*8 = 32px. Gaps = 3*10 = 30px. Col 0 = 60px.
        // Remaining for two 1fr cols = 300 - 60 - 30 - 32 = 178 -> 89px each!
        // X positions: 0, 70, 169, 268.
        // Row 0 height = 30px; Row 1 starts at y = 30 + 12 = 42, height = 24px (c5 stretches c6 to 24px).
        CheckRect(FindFillById(f, "c1"), 0, 0, 60, 30, "grid.c1");
        CheckRect(FindFillById(f, "c2"), 70, 0, 89, 30, "grid.c2");
        CheckRect(FindFillById(f, "c3"), 169, 0, 89, 30, "grid.c3");
        CheckRect(FindFillById(f, "c4"), 268, 0, 32, 30, "grid.c4");
        CheckRect(FindFillById(f, "c5"), 0, 42, 60, 24, "grid.c5");
        CheckRect(FindFillById(f, "c6"), 70, 42, 89, 24, "grid.c6-row-stretched");
    }

    // 3. HTML Tables: `<thead>`/`<tbody>`/`<tfoot>` visual order, `colspan`, sizing, borders & padding.
    {
        // Deliberately author <tfoot> BEFORE <tbody> — CSS/HTML renders tfoot LAST!
        const char* html = "<body><table id=tbl>"
                           "<tfoot><tr><td id=ft colspan=\"2\">FOOT</td></tr></tfoot>"
                           "<thead><tr><th id=h1>H1</th><th id=h2>H2</th></tr></thead>"
                           "<tbody><tr><td id=b1>X</td><td id=b2>Y</td></tr></tbody>"
                           "</table></body>";
        const char* css = "#tbl { border: 2px solid #000000; }"
                          "#h1 { width: 50px; padding: 4px; border: 1px solid #111111; background: #102030; }"
                          "#h2 { width: 70px; padding: 4px; border: 1px solid #111111; background: #203040; }"
                          "#b1 { height: 30px; padding: 4px; border: 1px solid #222222; background: #304050; }"
                          "#b2 { padding: 4px; border: 1px solid #222222; background: #405060; }"
                          "#ft { padding: 4px; border: 1px solid #333333; background: #506070; }";
        RenderFixture f(html, css, 400);
        // Col 0 outer width = 50 + 8 + 2 = 60; Col 1 outer width = 70 + 8 + 2 = 80; total table inner W = 140.
        // Table border=2 => content starts at (2, 2).
        // Row 0 (thead): y=2, h = 16 + 8 + 2 = 26 -> h1 padBox=(3,3,58,24), h2 padBox=(63,3,78,24).
        // Row 1 (tbody): y=28, h = 30 + 8 + 2 = 40 -> b1 & b2 BOTH stretch to borderBoxH=40 (padH=38).
        // Row 2 (tfoot, colspan=2): y=68, spans 60+80=140 -> padBox=(3,69,138,24).
        CheckRect(FindFillById(f, "h1"), 3, 3, 58, 24, "table.thead-h1");
        CheckRect(FindFillById(f, "h2"), 63, 3, 78, 24, "table.thead-h2");
        CheckRect(FindFillById(f, "b1"), 3, 29, 58, 38, "table.tbody-b1");
        CheckRect(FindFillById(f, "b2"), 63, 29, 78, 38, "table.tbody-b2-stretched");
        CheckRect(FindFillById(f, "ft"), 3, 69, 138, 24, "table.tfoot-colspan2-last");
        CheckRect(FindBorderById(f, "tbl"), 0, 0, 144, 96, "table.outer-border");
    }
}

void TestBlockInInlineAndPerEdgeBorders()
{
    // 1. Block-in-inline split preserves inline element's background, padding, and split left/right borders.
    {
        const char* html = "<body><div>"
                           "<span id=sp>pre<div id=mid>MID</div>post</span>"
                           "</div></body>";
        const char* css =
            "#sp { background: #ffeeaa; padding: 4px 6px; border-top: 2px solid #aa0000; "
            "border-bottom: 3px solid #00aa00; border-left: 4px solid #0000aa; border-right: 5px solid #aa00aa; }"
            "#mid { height: 20px; background: #cccccc; }";
        RenderFixture f(html, css, 400);
        const Node* spNode = FindElById(f.doc, "sp");
        Check(spNode != nullptr, "bii.span-node");
        const DisplayItem* borders[4]{};
        const DisplayItem* fills[4]{};
        u32 nBorders = 0;
        u32 nFills = 0;
        for (u32 i = 0; i < f.dl->count; ++i)
        {
            const DisplayItem& it = f.dl->items[i];
            if (it.node == spNode)
            {
                if (it.cmd == DisplayCmd::Border && nBorders < 4)
                {
                    borders[nBorders++] = &it;
                }
                else if (it.cmd == DisplayCmd::FillRect && nFills < 4)
                {
                    fills[nFills++] = &it;
                }
            }
        }
        CheckEq(static_cast<i32>(nBorders), 2, "bii.two-split-borders");
        CheckEq(static_cast<i32>(nFills), 2, "bii.two-split-fills");
        if (nBorders == 2 && nFills == 2)
        {
            // Leading fragment: left=4, right=0, top=2, bottom=3.
            CheckEq(borders[0]->borderLeftW, 4, "bii.first-left-border");
            CheckEq(borders[0]->borderRightW, 0, "bii.first-no-right-border");
            CheckEq(borders[0]->borderTopW, 2, "bii.first-top-border");
            CheckEq(borders[0]->borderBottomW, 3, "bii.first-bottom-border");
            // Trailing fragment: left=0, right=5, top=2, bottom=3.
            CheckEq(borders[1]->borderLeftW, 0, "bii.last-no-left-border");
            CheckEq(borders[1]->borderRightW, 5, "bii.last-right-border");
            CheckEq(borders[1]->borderTopW, 2, "bii.last-top-border");
            CheckEq(borders[1]->borderBottomW, 3, "bii.last-bottom-border");
            // Vertical order: first fragment < mid block < last fragment.
            const DisplayItem* midBg = FindFillById(f, "mid");
            Check(midBg != nullptr && borders[0]->rect.y + borders[0]->rect.h == midBg->rect.y &&
                      midBg->rect.y + midBg->rect.h == borders[1]->rect.y,
                  "bii.vertical-stack-exact");
            // The background splits the same way: one fill per fragment, the
            // leading one above the block-level child and the trailing one below.
            Check(midBg != nullptr && fills[0]->rect.y < midBg->rect.y && fills[1]->rect.y >= midBg->rect.y + midBg->rect.h,
                  "bii.fill-fragments-straddle-block");
        }
    }

    // 2. Per-edge border widths & colors + backward-compatible uniform fields.
    {
        const char* html = "<body><div id=pe></div><div id=uni></div></body>";
        const char* css = "#pe { width: 100px; height: 40px; border-top-width: 1px; border-top-color: #ff0000; "
                          "border-right-width: 2px; border-right-color: #00ff00; "
                          "border-bottom-width: 3px; border-bottom-color: #0000ff; "
                          "border-left-width: 4px; border-left-color: #ffff00; background: #123456; }"
                          "#uni { width: 50px; height: 20px; border: 3px solid #112233; }";
        RenderFixture f(html, css, 400);
        const DisplayItem* peB = FindBorderById(f, "pe");
        const DisplayItem* peBg = FindFillById(f, "pe");
        const DisplayItem* uniB = FindBorderById(f, "uni");
        Check(peB != nullptr && peBg != nullptr && uniB != nullptr, "per-edge.items-present");
        if (peB != nullptr && peBg != nullptr && uniB != nullptr)
        {
            CheckEq(peB->borderTopW, 1, "per-edge.topW");
            CheckEq(peB->borderRightW, 2, "per-edge.rightW");
            CheckEq(peB->borderBottomW, 3, "per-edge.bottomW");
            CheckEq(peB->borderLeftW, 4, "per-edge.leftW");
            Check(peB->borderTopColor == Color{255, 0, 0, 255}, "per-edge.topColor");
            Check(peB->borderRightColor == Color{0, 255, 0, 255}, "per-edge.rightColor");
            Check(peB->borderBottomColor == Color{0, 0, 255, 255}, "per-edge.bottomColor");
            Check(peB->borderLeftColor == Color{255, 255, 0, 255}, "per-edge.leftColor");
            // Border box: w = 100 + 4 + 2 = 106, h = 40 + 1 + 3 = 44; padBox at (4, 1).
            CheckRect(peB, 0, 0, 106, 44, "per-edge.border-box");
            CheckRect(peBg, 4, 1, 100, 40, "per-edge.padding-box");
            // Uniform border preserves legacy borderWidth & color fields.
            CheckEq(uniB->borderWidth, 3, "uniform.legacy-borderWidth");
            Check(uniB->color == Color{0x11, 0x22, 0x33, 255}, "uniform.legacy-color");
        }
    }
}

void TestTemplateInertnessAndFosterParenting()
{
    // 1. `<template>` inert content: children stored in `templateContent` DocumentFragment,
    //    NOT rendered, NOT in live `firstChild`, scripts/styles detached from live tree walk.
    {
        const char* html = "<body>"
                           "<div id=live>VISIBLE</div>"
                           "<template id=tpl>"
                           "  <div id=inert_div>INERT_TEXT</div>"
                           "  <script>BOOM()</script>"
                           "  <style>#live { color: red; }</style>"
                           "  <template id=nested_tpl><span>DEEP</span></template>"
                           "</template>"
                           "</body>";
        RenderFixture f(html, "", 400);
        const Node* tpl = FindElById(f.doc, "tpl");
        Check(tpl != nullptr, "template.element-found");
        if (tpl != nullptr)
        {
            Check(tpl->firstChild == nullptr, "template.no-live-children");
            Check(tpl->templateContent != nullptr && tpl->templateContent->kind == NodeKind::DocumentFragment,
                  "template.has-doc-fragment");
            Check(FindElById(f.doc, "inert_div") == nullptr, "template.inert-not-in-live-dom");
            Check(FindElById(tpl->templateContent, "inert_div") != nullptr, "template.inert-in-content");
            const Node* nested = FindElById(tpl->templateContent, "nested_tpl");
            Check(nested != nullptr && nested->firstChild == nullptr && nested->templateContent != nullptr &&
                      nested->templateContent->FirstChildByTag("span") != nullptr,
                  "template.nested-inert");
        }
        // Layout & live CollectText must ignore inert template content completely!
        Check(FindTextStarting(f.dl, "VISIBLE") != nullptr, "template.live-rendered");
        Check(FindTextStarting(f.dl, "INERT_TEXT") == nullptr, "template.inert-not-rendered");
        char liveTxt[128]{};
        CollectText(f.doc, liveTxt, sizeof(liveTxt));
        Check(core::StrEqual(liveTxt, "VISIBLE"), "template.live-collect-text-excludes-inert");
    }

    // 2. HTML5 table foster-parenting: misplaced text and non-table elements inside
    //    `<table>`, `<tbody>`, and `<tr>` are inserted immediately before `<table>`.
    {
        const char* html = "<body><div id=host>"
                           "<table id=t>"
                           "FOSTER_TXT"
                           "<div id=f1>F1</div>"
                           "<tbody><span id=f2>F2</span><tr><td>CELL</td><p id=f3>F3</p></tr></tbody>"
                           "</table>"
                           "</div></body>";
        const char* css = "#f1 { height: 20px; background: #101010; } #t { background: #202020; }";
        RenderFixture f(html, css, 400);
        const Node* host = FindElById(f.doc, "host");
        const Node* tbl = FindElById(f.doc, "t");
        Check(host != nullptr && tbl != nullptr, "foster.host-and-table");
        if (host != nullptr && tbl != nullptr)
        {
            // Verify children of #host appear BEFORE #t in order: Text("FOSTER_TXT"), #f1, #f2, #f3, #t.
            bool sawTxt = false, sawF1 = false, sawF2 = false, sawF3 = false, sawTable = false;
            bool orderOk = true;
            for (const Node* c = host->firstChild; c != nullptr; c = c->nextSibling)
            {
                if (c == tbl)
                {
                    sawTable = true;
                    if (!sawTxt || !sawF1 || !sawF2 || !sawF3)
                    {
                        orderOk = false;
                    }
                }
                else if (c->kind == NodeKind::Text && StrContains(c->text, "FOSTER_TXT"))
                {
                    sawTxt = true;
                    if (sawTable)
                    {
                        orderOk = false;
                    }
                }
                else if (c->kind == NodeKind::Element)
                {
                    const char* cid = c->GetAttr("id");
                    if (cid != nullptr && core::StrEqual(cid, "f1"))
                    {
                        sawF1 = true;
                    }
                    else if (cid != nullptr && core::StrEqual(cid, "f2"))
                    {
                        sawF2 = true;
                    }
                    else if (cid != nullptr && core::StrEqual(cid, "f3"))
                    {
                        sawF3 = true;
                    }
                    if (sawTable)
                    {
                        orderOk = false;
                    }
                }
            }
            Check(sawTxt && sawF1 && sawF2 && sawF3 && sawTable && orderOk, "foster.inserted-before-table-in-order");
            // Misplaced nodes must NOT remain inside the table.
            Check(FindElById(tbl, "f1") == nullptr && FindElById(tbl, "f2") == nullptr &&
                      FindElById(tbl, "f3") == nullptr,
                  "foster.absent-from-table");
        }
        // In layout, foster-parented #f1 must sit ABOVE the table!
        const DisplayItem* f1Bg = FindFillById(f, "f1");
        const DisplayItem* tBg = FindFillById(f, "t");
        Check(f1Bg != nullptr && tBg != nullptr && f1Bg->rect.y < tBg->rect.y, "foster.renders-above-table");
    }
}

void TestHostileAdversarialInputs()
{
    const char* html = "<body>"
                       "<div id=g style=\"display:grid;grid-template-columns:repeat(64,1fr);gap:99999999px\">"
                       "<div>A</div><div>B</div></div>"
                       "<table><tr><td colspan=\"999999\">BIGSPAN</td></tr>"
                       "<div>foster</div><tr><td>X</td></tr></table>"
                       "<div style=\"position:absolute;top:99999999px;left:-99999999px;z-index:-999999\">Z</div>"
                       "<div style=\"float:left;width:99999999px;height:99999999px\">F</div>"
                       "<div style=\"clear:both;overflow:hidden;border-left:9999999px solid red\">C</div>"
                       "<template><table>bad<tr><td><template>deep</template></td></tr></table></template>"
                       "</body>";
    RenderFixture f(html, "", 320);
    Check(f.dl != nullptr, "hostile.survives-all-wave12");

    // Tiny arenas degrade gracefully without crashing or UB.
    const u32 sizes[] = {128u, 512u, 2048u, 8192u};
    for (u32 sz : sizes)
    {
        u8* mem = static_cast<u8*>(std::malloc(sz));
        Arena arena(mem, sz);
        Node* doc = ParseHtml(html, static_cast<u32>(core::StrLen(html)), arena);
        StyleSheet sheet{};
        AppendUserAgentStyles(sheet, arena);
        StyleMap styles = ComputeStyles(doc, sheet, arena);
        TextMetrics tm{};
        DisplayList* dl = LayoutDocument(doc, styles, 200u, tm, arena);
        (void)dl;
        std::free(mem);
    }
    Check(true, "hostile.tiny-arenas-safe");
}

void CheckPixelRgb(const u8* canvas, u32 cw, u32 x, u32 y, u8 r, u8 g, u8 b, const char* name)
{
    const u8* p = canvas + (y * cw + x) * 4u;
    if (p[0] != r || p[1] != g || p[2] != b)
    {
        std::fprintf(stderr, "FAIL: %s at (%u,%u) got=(%u,%u,%u) expected=(%u,%u,%u)\n", name, x, y,
                     static_cast<unsigned>(p[0]), static_cast<unsigned>(p[1]), static_cast<unsigned>(p[2]),
                     static_cast<unsigned>(r), static_cast<unsigned>(g), static_cast<unsigned>(b));
        ++g_failures;
    }
}

void TestFixCycle1Regressions()
{
    // S2-B1: >70 styled elements (10x10 HTML table = 115+ styled elements) must
    // allocate DisplayList cleanly via Arena::AllocZeroed (>64 KiB) rather than
    // silently collapsing to an empty DisplayList.
    {
        char html[4096]{};
        int pos = std::snprintf(html, sizeof(html), "<body><table>");
        for (int r = 0; r < 10 && pos > 0 && static_cast<usize>(pos) < sizeof(html); ++r)
        {
            pos += std::snprintf(html + pos, sizeof(html) - static_cast<usize>(pos), "<tr>");
            for (int c = 0; c < 10 && pos > 0 && static_cast<usize>(pos) < sizeof(html); ++c)
            {
                pos += std::snprintf(html + pos, sizeof(html) - static_cast<usize>(pos), "<td>R%dC%d</td>", r, c);
            }
            pos += std::snprintf(html + pos, sizeof(html) - static_cast<usize>(pos), "</tr>");
        }
        if (pos > 0 && static_cast<usize>(pos) < sizeof(html))
        {
            std::snprintf(html + pos, sizeof(html) - static_cast<usize>(pos), "</table></body>");
        }

        RenderFixture f(html, "td { padding: 2px; }", 600);
        Check(f.dl != nullptr && f.dl->items != nullptr && f.dl->cap >= 512u, "s2-b1.10x10-table-allocates-dl");
        u32 cellTextsFound = 0;
        for (int r = 0; r < 10; ++r)
        {
            for (int c = 0; c < 10; ++c)
            {
                char tag[16]{};
                std::snprintf(tag, sizeof(tag), "R%dC%d", r, c);
                if (FindTextStarting(f.dl, tag) != nullptr)
                {
                    ++cellTextsFound;
                }
            }
        }
        CheckEq(static_cast<i32>(cellTextsFound), 100, "s2-b1.all-100-cells-emitted");

        // Tight arena fallback: construct an arena with only ~72 KiB left after
        // DOM+CSS so the initial ~116 KiB DisplayList estimate does not fit and
        // LayoutDocument must halve `cap` rather than returning an empty list.
        u32 preLayoutBytes = 0;
        {
            u8* probeBuf = static_cast<u8*>(std::malloc(256u * 1024u));
            Arena probeArena(probeBuf, 256u * 1024u);
            Node* pDoc = ParseHtml(html, static_cast<u32>(core::StrLen(html)), probeArena);
            StyleSheet pSheet{};
            AppendUserAgentStyles(pSheet, probeArena);
            (void)ComputeStyles(pDoc, pSheet, probeArena);
            preLayoutBytes = probeArena.BytesUsed();
            std::free(probeBuf);
        }
        const u32 tightBytes = preLayoutBytes + 72u * 1024u;
        u8* tightBuf = static_cast<u8*>(std::malloc(tightBytes));
        Arena tightArena(tightBuf, tightBytes);
        Node* tDoc = ParseHtml(html, static_cast<u32>(core::StrLen(html)), tightArena);
        StyleSheet tSheet{};
        AppendUserAgentStyles(tSheet, tightArena);
        StyleMap tStyles = ComputeStyles(tDoc, tSheet, tightArena);
        TextMetrics tm{};
        DisplayList* tDl = LayoutDocument(tDoc, tStyles, 600u, tm, tightArena);
        Check(tDl != nullptr && tDl->items != nullptr && tDl->cap > 0u && tDl->cap < 512u && tDl->count > 0u,
              "s2-b1.tight-arena-halve-fallback");
        std::free(tightBuf);
    }

    // S2-B2: paint.cpp honors DisplayItem::clipRect (with scrollY), renders
    // distinct per-edge borders, and clamps hostile huge rects without hanging.
    {
        // 2a. overflow: hidden pixel clipping at scrollY=0 and scrollY=10.
        const char* clipHtml = "<body style=\"margin:0\">"
                               "<div style=\"width:40px;height:30px;overflow:hidden\">"
                               "  <div style=\"width:100px;height:80px;background:#ff0000\"></div>"
                               "</div>"
                               "</body>";
        RenderFixture f(clipHtml, "", 200);
        constexpr u32 kW = 100;
        constexpr u32 kH = 100;
        u8 canvas[kW * kH * 4u];
        auto clearWhite = [&]()
        {
            for (u32 i = 0; i < kW * kH * 4u; ++i)
            {
                canvas[i] = 255u;
            }
        };
        PaintMetrics pm{};

        clearWhite();
        PaintToCanvas(*f.dl, canvas, kW, kH, /*scrollY=*/0, pm, nullptr, nullptr);
        CheckPixelRgb(canvas, kW, 10, 10, 255, 0, 0, "s2-b2.clip-inside-red");
        CheckPixelRgb(canvas, kW, 50, 10, 255, 255, 255, "s2-b2.clip-outside-right-white");
        CheckPixelRgb(canvas, kW, 10, 40, 255, 255, 255, "s2-b2.clip-outside-bottom-white");

        clearWhite();
        PaintToCanvas(*f.dl, canvas, kW, kH, /*scrollY=*/10, pm, nullptr, nullptr);
        CheckPixelRgb(canvas, kW, 10, 5, 255, 0, 0, "s2-b2.clip-scrolled-inside-red");
        CheckPixelRgb(canvas, kW, 10, 25, 255, 255, 255, "s2-b2.clip-scrolled-outside-white");

        // 2b. Per-edge border colors & widths rasterized independently.
        const char* edgeHtml = "<body style=\"margin:0\">"
                               "<div style=\"width:20px;height:20px;"
                               "border-top:2px solid #ff0000;border-right:3px solid #00ff00;"
                               "border-bottom:4px solid #0000ff;border-left:5px solid #ffff00;"
                               "background:#101010\"></div></body>";
        RenderFixture ef(edgeHtml, "", 200);
        clearWhite();
        PaintToCanvas(*ef.dl, canvas, kW, kH, /*scrollY=*/0, pm, nullptr, nullptr);
        // Border box is [0, 28) x [0, 26); padding box is [5, 25) x [2, 22).
        CheckPixelRgb(canvas, kW, 10, 1, 255, 0, 0, "s2-b2.per-edge-top-red");
        CheckPixelRgb(canvas, kW, 26, 12, 0, 255, 0, "s2-b2.per-edge-right-green");
        CheckPixelRgb(canvas, kW, 10, 24, 0, 0, 255, "s2-b2.per-edge-bottom-blue");
        CheckPixelRgb(canvas, kW, 2, 12, 255, 255, 0, "s2-b2.per-edge-left-yellow");
        CheckPixelRgb(canvas, kW, 10, 10, 16, 16, 16, "s2-b2.per-edge-interior-fill");
        CheckPixelRgb(canvas, kW, 35, 10, 255, 255, 255, "s2-b2.per-edge-outside-white");

        // 2c. Hostile huge FillRect / Border / ImageBox clamp cleanly without hanging.
        DisplayItem hostileItems[3]{};
        hostileItems[0].cmd = DisplayCmd::FillRect;
        hostileItems[0].rect = Rect{-5000000, -5000000, 10000000, 10000000};
        hostileItems[0].color = Color{0x22, 0x33, 0x44, 255};
        hostileItems[1].cmd = DisplayCmd::Border;
        hostileItems[1].rect = Rect{-1000000, -1000000, 2000000, 2000000};
        hostileItems[1].borderWidth = 5000000;
        hostileItems[1].color = Color{0xAA, 0xBB, 0xCC, 255};
        hostileItems[2].cmd = DisplayCmd::ImageBox;
        hostileItems[2].rect = Rect{0, 0, 10000000, 10000000};
        DisplayList hostileDl{hostileItems, 3u, 3u};
        clearWhite();
        PaintToCanvas(hostileDl, canvas, 32u, 32u, /*scrollY=*/0, pm, nullptr, nullptr);
        Check(true, "s2-b2.hostile-huge-rects-bounded");
    }

    // S2-B3: DrainPositionedFor handles >64 absolute siblings AND nested
    // `position: fixed` inside `position: fixed`.
    {
        char html[12288]{};
        int pos =
            std::snprintf(html, sizeof(html),
                          "<body style=\"margin:0\"><div id=cb style=\"position:relative;width:400px;height:200px\">");
        for (int i = 0; i < 70 && pos > 0 && static_cast<usize>(pos) < sizeof(html); ++i)
        {
            pos += std::snprintf(
                html + pos, sizeof(html) - static_cast<usize>(pos),
                "<div style=\"position:absolute;left:%dpx;top:%dpx;width:4px;height:4px;background:#334455\"></div>",
                (i % 20) * 10, (i / 20) * 10);
        }
        if (pos > 0 && static_cast<usize>(pos) < sizeof(html))
        {
            std::snprintf(
                html + pos, sizeof(html) - static_cast<usize>(pos),
                "</div>"
                "<div style=\"position:fixed;left:5px;top:5px;width:50px;height:50px;background:#111111\">"
                "  <div style=\"position:fixed;left:42px;top:33px;width:12px;height:12px;background:#778899\"></div>"
                "</div></body>");
        }
        RenderFixture f(html, "", 400);
        u32 absCount = 0;
        const DisplayItem* nestedFixed = nullptr;
        for (u32 i = 0; i < f.dl->count; ++i)
        {
            const DisplayItem& it = f.dl->items[i];
            if (it.cmd == DisplayCmd::FillRect && it.color == Color{0x33, 0x44, 0x55, 255})
            {
                ++absCount;
            }
            if (it.cmd == DisplayCmd::FillRect && it.color == Color{0x77, 0x88, 0x99, 255})
            {
                nestedFixed = &it;
            }
        }
        CheckEq(static_cast<i32>(absCount), 70, "s2-b3.all-70-absolute-siblings-drained");
        Check(nestedFixed != nullptr, "s2-b3.nested-fixed-drained");
        if (nestedFixed != nullptr)
        {
            CheckRect(nestedFixed, 42, 33, 12, 12, "s2-b3.nested-fixed-rect");
        }
    }

    // S2-B4: Table section display override (`<tfoot style="display:table-header-group">`)
    // renders ONCE in header position, never duplicated in footer pass.
    {
        const char* html = "<body style=\"margin:0\"><table>"
                           "<tbody><tr><td>BODY_ROW</td></tr></tbody>"
                           "<tfoot style=\"display:table-header-group\"><tr><td>PROMOTED_ONCE</td></tr></tfoot>"
                           "</table></body>";
        RenderFixture f(html, "", 400);
        u32 promotedCount = 0;
        const DisplayItem* promoted = nullptr;
        const DisplayItem* bodyRow = nullptr;
        for (u32 i = 0; i < f.dl->count; ++i)
        {
            const DisplayItem& it = f.dl->items[i];
            if (it.cmd != DisplayCmd::TextRun || it.text == nullptr)
            {
                continue;
            }
            if (it.textLen >= 13u && StrContains(it.text, "PROMOTED_ONCE"))
            {
                ++promotedCount;
                promoted = &it;
            }
            if (it.textLen >= 8u && StrContains(it.text, "BODY_ROW"))
            {
                bodyRow = &it;
            }
        }
        CheckEq(static_cast<i32>(promotedCount), 1, "s2-b4.tfoot-as-header-rendered-once");
        Check(promoted != nullptr && bodyRow != nullptr && promoted->rect.y < bodyRow->rect.y,
              "s2-b4.tfoot-as-header-above-body");
    }

    // S2-B5: Float starting inside `[y, y + lineHeight)` (no float at `f.y <= y`)
    // must still advance the narrowed line past `f.bottom` instead of stalling.
    {
        const char* html = "<body style=\"margin:0\"><div style=\"width:200px\">"
                           "<div style=\"height:10px\"></div>"
                           "<div style=\"float:left;width:160px;height:30px;background:#aaaaaa\"></div>"
                           "<p style=\"margin-top:-6px;margin-bottom:0;line-height:20px;font-size:16px\">WIDEWORD</p>"
                           "</div></body>";
        RenderFixture f(html, "", 200);
        const DisplayItem* wide = FindTextStarting(f.dl, "WIDEWORD");
        Check(wide != nullptr, "s2-b5.wideword-not-hardbroken");
        if (wide != nullptr)
        {
            Check(wide->rect.y >= 40, "s2-b5.line-dropped-below-float-bottom");
            CheckEq(wide->rect.x, 0, "s2-b5.line-full-width-after-drop");
        }
    }
}

} // namespace

int main()
{
    HtmlDomSelfTest();
    CssSelfTest();
    LayoutSelfTest();
    Check(g_sawHtmlPass, "selftest.html-pass");
    Check(g_sawCssPass, "selftest.css-pass");
    Check(g_sawLayoutPass, "selftest.layout-pass");

    TestFlexboxDepthAndAutoMargins();
    TestPositionZIndexOverflowAndFloats();
    TestCssGridAndHtmlTables();
    TestBlockInInlineAndPerEdgeBorders();
    TestTemplateInertnessAndFosterParenting();
    TestHostileAdversarialInputs();
    TestFixCycle1Regressions();

    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_layout_wave12] FAILED (%d failure(s))\n", g_failures);
        return 1;
    }
    std::printf("[test_web_layout_wave12] PASS (HTML/CSS/Layout selftests + Flexbox depth, margin:auto, "
                "positioning, z-index, overflow clipping, floats/clear, CSS Grid, HTML tables, "
                "block-in-inline borders, per-edge borders, <template> inertness, foster-parenting)\n");
    return 0;
}
