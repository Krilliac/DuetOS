/*
 * Hosted unit & adversarial test suite for DuetOS Web Engine CSS Flexbox.
 *
 * Covers:
 *   - kernel/web/css.h, css_values.cpp, css_apply.cpp, css_selftest.cpp
 *   - kernel/web/layout.h, layout_internal.h, layout.cpp, layout_inline.cpp,
 *     layout_flex.cpp, layout_selftest.cpp
 *
 * Exercises every Flexbox feature (display:flex/inline-flex, all 4 directions,
 * wrap/nowrap/wrap-reverse, all 6 justify-content modes, align-items &
 * align-self, flex-grow/shrink/basis, flex shorthand, gap/row-gap/column-gap,
 * min/max clamping freeze loop, nested flex, anonymous text items, links/nodes)
 * plus hostile overflow/fuzz/deep-nesting/tiny-arena stress under ASan+UBSan.
 */

#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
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
    static constexpr u32 kArenaBytes = 512 * 1024;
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

const Node* FindElById(const Node* root, const char* id)
{
    if (!root)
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

const DisplayItem* FindFillById(const RenderFixture& f, const char* id)
{
    const Node* n = FindElById(f.doc, id);
    if (!n || !f.dl)
    {
        return nullptr;
    }
    for (u32 i = 0; i < f.dl->count; ++i)
    {
        const DisplayItem& it = f.dl->items[i];
        if (it.cmd == DisplayCmd::FillRect && it.node == n)
        {
            return &it;
        }
    }
    return nullptr;
}

const DisplayItem* FindBorderById(const RenderFixture& f, const char* id)
{
    const Node* n = FindElById(f.doc, id);
    if (!n || !f.dl)
    {
        return nullptr;
    }
    for (u32 i = 0; i < f.dl->count; ++i)
    {
        const DisplayItem& it = f.dl->items[i];
        if (it.cmd == DisplayCmd::Border && it.node == n)
        {
            return &it;
        }
    }
    return nullptr;
}

const DisplayItem* FindTextStarting(const DisplayList* dl, const char* prefix)
{
    if (!dl)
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
    if (!it)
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

void TestCssParsingAndCascade()
{
    // ParseFlexFactor edge cases.
    u32 fac = 0;
    Check(ParseFlexFactor("0", fac) && fac == 0, "factor.0");
    Check(ParseFlexFactor("1", fac) && fac == 1000, "factor.1");
    Check(ParseFlexFactor("0.5", fac) && fac == 500, "factor.0.5");
    Check(ParseFlexFactor(".25", fac) && fac == 250, "factor..25");
    Check(ParseFlexFactor("2.125", fac) && fac == 2125, "factor.2.125");
    Check(ParseFlexFactor("0.0001", fac) && fac == 1, "factor.tiny-positive-preserved");
    Check(ParseFlexFactor("999999999", fac) && fac == kMaxFlexFactor, "factor.saturates");
    Check(!ParseFlexFactor("-1", fac), "factor.reject-negative");
    Check(!ParseFlexFactor("10px", fac), "factor.reject-unit-px");
    Check(!ParseFlexFactor("50%", fac), "factor.reject-percent");
    Check(!ParseFlexFactor(".", fac), "factor.reject-dot");
    Check(!ParseFlexFactor("", fac), "factor.reject-empty");

    // Full Flexbox CSS property parsing, shorthands, invalid rejection, and non-inheritance.
    const char* html = "<body>"
                       "<div id=c1><div id=child>x</div></div>"
                       "<div id=c2></div>"
                       "<div id=s1></div><div id=s2></div><div id=s3></div>"
                       "<div id=s4></div><div id=s5></div><div id=s6></div>"
                       "<div id=s7></div><div id=s8></div>"
                       "</body>";
    const char* css = "#c1 { display: FLEX; flex-flow: column-reverse wrap-reverse; "
                      "justify-content: space-evenly; align-items: flex-end; gap: 14px 22px; }"
                      "#c2 { display: INLINE-FLEX; flex-direction: row; flex-wrap: nowrap; "
                      "row-gap: normal; column-gap: 10%; justify-content: start; align-items: end; }"
                      "#s1 { flex: 1; }"
                      "#s2 { flex: 2 0 auto; }"
                      "#s3 { flex: none; }"
                      "#s4 { flex: auto; }"
                      "#s5 { flex: 1 0 0; }"
                      "#s6 { flex: 1 50%; }"
                      "#s7 { flex: 2 3; flex: -1; flex: 1 2 3; flex: bogus; }"
                      "#s8 { min-width: 20px; max-width: 100px; min-height: 10%; max-height: 80px; "
                      "min-width: -5px; max-height: -10px; align-self: center; }";
    RenderFixture f(html, css, 400);

    const ComputedStyle* c1 = f.styles.Get(FindElById(f.doc, "c1"));
    const ComputedStyle* ch = f.styles.Get(FindElById(f.doc, "child"));
    const ComputedStyle* c2 = f.styles.Get(FindElById(f.doc, "c2"));
    Check(c1 && ch && c2, "css.flex-nodes");
    if (c1 && ch && c2)
    {
        Check(c1->display == Display::Flex, "css.display-flex-ci");
        Check(c1->flexDirection == FlexDirection::ColumnReverse, "css.flex-flow-dir");
        Check(c1->flexWrap == FlexWrap::WrapReverse, "css.flex-flow-wrap");
        Check(c1->justifyContent == JustifyContent::SpaceEvenly, "css.jc-evenly");
        Check(c1->alignItems == AlignItems::FlexEnd, "css.ai-end");
        Check(c1->rowGap.value == 14 && c1->columnGap.value == 22, "css.gap-2val");

        // Non-inheritance check: #child must reset all flex properties to defaults.
        Check(ch->display == Display::Block, "css.no-inherit-display");
        Check(ch->flexDirection == FlexDirection::Row, "css.no-inherit-dir");
        Check(ch->flexWrap == FlexWrap::Nowrap, "css.no-inherit-wrap");
        Check(ch->justifyContent == JustifyContent::FlexStart, "css.no-inherit-jc");
        Check(ch->alignItems == AlignItems::Stretch, "css.no-inherit-ai");
        Check(ch->rowGap.value == 0 && ch->columnGap.value == 0, "css.no-inherit-gap");

        Check(c2->display == Display::InlineFlex, "css.display-inline-flex");
        Check(c2->rowGap.kind == LengthKind::Px && c2->rowGap.value == 0, "css.row-gap-normal");
        Check(c2->columnGap.kind == LengthKind::Percent && c2->columnGap.value == 10, "css.col-gap-pct");
        Check(c2->justifyContent == JustifyContent::FlexStart && c2->alignItems == AlignItems::FlexEnd,
              "css.start-end-alias");
    }

    const ComputedStyle* s1 = f.styles.Get(FindElById(f.doc, "s1"));
    const ComputedStyle* s2 = f.styles.Get(FindElById(f.doc, "s2"));
    const ComputedStyle* s3 = f.styles.Get(FindElById(f.doc, "s3"));
    const ComputedStyle* s4 = f.styles.Get(FindElById(f.doc, "s4"));
    const ComputedStyle* s5 = f.styles.Get(FindElById(f.doc, "s5"));
    const ComputedStyle* s6 = f.styles.Get(FindElById(f.doc, "s6"));
    const ComputedStyle* s7 = f.styles.Get(FindElById(f.doc, "s7"));
    const ComputedStyle* s8 = f.styles.Get(FindElById(f.doc, "s8"));
    Check(s1 && s2 && s3 && s4 && s5 && s6 && s7 && s8, "css.shorthand-nodes");
    if (s1 && s2 && s3 && s4 && s5 && s6 && s7 && s8)
    {
        Check(s1->flexGrow == 1000 && s1->flexShrink == 1000 && s1->flexBasis.kind == LengthKind::Px &&
                  s1->flexBasis.value == 0,
              "css.flex-1");
        Check(s2->flexGrow == 2000 && s2->flexShrink == 0 && s2->flexBasis.IsAuto(), "css.flex-2-0-auto");
        Check(s3->flexGrow == 0 && s3->flexShrink == 0 && s3->flexBasis.IsAuto(), "css.flex-none");
        Check(s4->flexGrow == 1000 && s4->flexShrink == 1000 && s4->flexBasis.IsAuto(), "css.flex-auto");
        Check(s5->flexGrow == 1000 && s5->flexShrink == 0 && s5->flexBasis.kind == LengthKind::Px &&
                  s5->flexBasis.value == 0,
              "css.flex-1-0-0");
        Check(s6->flexGrow == 1000 && s6->flexShrink == 1000 && s6->flexBasis.kind == LengthKind::Percent &&
                  s6->flexBasis.value == 50,
              "css.flex-1-50pct");
        // Invalid `flex:` declarations after `flex: 2 3` must leave `2 3 0px` intact.
        Check(s7->flexGrow == 2000 && s7->flexShrink == 3000 && s7->flexBasis.kind == LengthKind::Px &&
                  s7->flexBasis.value == 0,
              "css.flex-invalid-ignored");
        Check(s8->minWidth.value == 20 && s8->maxWidth.value == 100 && s8->minHeight.kind == LengthKind::Percent &&
                  s8->minHeight.value == 10 && s8->maxHeight.value == 80 && s8->alignSelf == AlignSelf::Center,
              "css.minmax-and-align-self");
    }
}

void TestDirectionsAndReversal()
{
    // 1. row & row-reverse with gap.
    {
        const char* html = "<body>"
                           "<div id=r><div id=r1></div><div id=r2></div><div id=r3></div></div>"
                           "<div id=rr><div id=rr1></div><div id=rr2></div></div>"
                           "</body>";
        const char* css = "#r { display: flex; flex-direction: row; width: 300px; column-gap: 10px; }"
                          "#r1 { width: 50px; height: 20px; background: #110000; }"
                          "#r2 { width: 60px; height: 30px; background: #220000; }"
                          "#r3 { width: 40px; height: 10px; background: #330000; }"
                          "#rr { display: flex; flex-direction: row-reverse; width: 200px; gap: 10px; }"
                          "#rr1 { width: 50px; height: 20px; background: #440000; }"
                          "#rr2 { width: 30px; height: 20px; background: #550000; }";
        RenderFixture f(html, css, 400);
        CheckRect(FindFillById(f, "r1"), 0, 0, 50, 20, "dir.row-1");
        CheckRect(FindFillById(f, "r2"), 60, 0, 60, 30, "dir.row-2");
        CheckRect(FindFillById(f, "r3"), 130, 0, 40, 10, "dir.row-3");
        // #r height is 30 -> #rr starts at y=30. In row-reverse, rr1 is at right (x=150),
        // rr2 sits 10px left of rr1 (x=150-10-30=110).
        CheckRect(FindFillById(f, "rr1"), 150, 30, 50, 20, "dir.row-rev-1");
        CheckRect(FindFillById(f, "rr2"), 110, 30, 30, 20, "dir.row-rev-2");
    }

    // 2. column & column-reverse with gap and stretch.
    {
        const char* html = "<body>"
                           "<div id=c><div id=c1></div><div id=c2></div></div>"
                           "<div id=cr><div id=cr1></div><div id=cr2></div></div>"
                           "</body>";
        const char* css =
            "#c { display: flex; flex-direction: column; width: 120px; row-gap: 10px; }"
            "#c1 { height: 25px; background: #111100; }"
            "#c2 { height: 35px; width: 50px; background: #222200; }"
            "#cr { display: flex; flex-direction: column-reverse; width: 120px; height: 100px; gap: 8px; }"
            "#cr1 { height: 20px; background: #333300; }"
            "#cr2 { height: 30px; background: #444400; }";
        RenderFixture f(html, css, 400);
        // #c1 has width:auto + align-items:stretch -> stretched to 120px.
        CheckRect(FindFillById(f, "c1"), 0, 0, 120, 25, "dir.col-1-stretch");
        // #c2 has explicit width:50px -> NOT stretched.
        CheckRect(FindFillById(f, "c2"), 0, 35, 50, 35, "dir.col-2-explicit");
        // #c total height = 25 + 10 + 35 = 70 -> #cr starts at y=70, height=100 -> bottom=170.
        // column-reverse: cr1 at bottom (y=170-20=150), cr2 8px above cr1 (y=150-8-30=112).
        CheckRect(FindFillById(f, "cr1"), 0, 150, 120, 20, "dir.col-rev-1");
        CheckRect(FindFillById(f, "cr2"), 0, 112, 120, 30, "dir.col-rev-2");
    }

    // 3. row-reverse + justify-content: flex-end and space-between.
    {
        const char* html = "<body>"
                           "<div id=re><div id=re1></div><div id=re2></div></div>"
                           "<div id=rsb><div id=rsb1></div><div id=rsb2></div></div>"
                           "</body>";
        const char* css = "#re { display: flex; flex-direction: row-reverse; justify-content: flex-end; "
                          "width: 200px; gap: 10px; }"
                          "#re1 { width: 50px; height: 20px; background: #111111; }"
                          "#re2 { width: 30px; height: 20px; background: #222222; }"
                          "#rsb { display: flex; flex-direction: row-reverse; justify-content: space-between; "
                          "width: 200px; }"
                          "#rsb1 { width: 50px; height: 20px; background: #333333; }"
                          "#rsb2 { width: 30px; height: 20px; background: #444444; }";
        RenderFixture f(html, css, 400);
        // row-reverse + flex-end packs toward main-end (left): re2 at x=0, re1 at x=40.
        CheckRect(FindFillById(f, "re2"), 0, 0, 30, 20, "dir.row-rev-fe-2");
        CheckRect(FindFillById(f, "re1"), 40, 0, 50, 20, "dir.row-rev-fe-1");
        // row-reverse + space-between: rsb1 at right (x=150), rsb2 at left (x=0).
        CheckRect(FindFillById(f, "rsb1"), 150, 20, 50, 20, "dir.row-rev-sb-1");
        CheckRect(FindFillById(f, "rsb2"), 0, 20, 30, 20, "dir.row-rev-sb-2");
    }
}

void TestJustifyContentAllModes()
{
    const char* html = "<body>"
                       "<div id=fs><div id=fs1></div><div id=fs2></div></div>"
                       "<div id=fe><div id=fe1></div><div id=fe2></div></div>"
                       "<div id=ct><div id=ct1></div><div id=ct2></div></div>"
                       "<div id=sb><div id=sb1></div><div id=sb2></div><div id=sb3></div></div>"
                       "<div id=sa><div id=sa1></div><div id=sa2></div></div>"
                       "<div id=se><div id=se1></div><div id=se2></div></div>"
                       "<div id=sb1only><div id=sbo></div></div>"
                       "</body>";
    const char* css = "div { margin: 0; }"
                      "#fs, #fe, #ct, #sb, #sa, #se, #sb1only { display: flex; width: 200px; height: 20px; }"
                      "#fs { justify-content: flex-start; }"
                      "#fe { justify-content: flex-end; }"
                      "#ct { justify-content: center; }"
                      "#sb { justify-content: space-between; }"
                      "#sa { justify-content: space-around; }"
                      "#se { justify-content: space-evenly; }"
                      "#sb1only { justify-content: space-between; }"
                      "#fs1, #fs2, #fe1, #fe2, #ct1, #ct2 { width: 30px; height: 20px; background: #102030; }"
                      "#sb1, #sb2, #sb3 { width: 20px; height: 20px; background: #203040; }"
                      "#sa1, #sa2 { width: 40px; height: 20px; background: #304050; }"
                      "#se1, #se2 { width: 40px; height: 20px; background: #405060; }"
                      "#sbo { width: 40px; height: 20px; background: #506070; }";
    RenderFixture f(html, css, 400);

    // flex-start: 0, 30
    CheckRect(FindFillById(f, "fs1"), 0, 0, 30, 20, "jc.fs-1");
    CheckRect(FindFillById(f, "fs2"), 30, 0, 30, 20, "jc.fs-2");

    // flex-end: free=140 -> 140, 170
    CheckRect(FindFillById(f, "fe1"), 140, 20, 30, 20, "jc.fe-1");
    CheckRect(FindFillById(f, "fe2"), 170, 20, 30, 20, "jc.fe-2");

    // center: free=140 -> 70, 100
    CheckRect(FindFillById(f, "ct1"), 70, 40, 30, 20, "jc.center-1");
    CheckRect(FindFillById(f, "ct2"), 100, 40, 30, 20, "jc.center-2");

    // space-between: 3 items * 20 = 60, free=140 -> gap=70 -> x=0, 90, 180
    CheckRect(FindFillById(f, "sb1"), 0, 60, 20, 20, "jc.sb-1");
    CheckRect(FindFillById(f, "sb2"), 90, 60, 20, 20, "jc.sb-2");
    CheckRect(FindFillById(f, "sb3"), 180, 60, 20, 20, "jc.sb-3");

    // space-around: 2 items * 40 = 80, free=120 -> half=30 -> x=30, 130 (gap=60, edges=30)
    CheckRect(FindFillById(f, "sa1"), 30, 80, 40, 20, "jc.sa-1");
    CheckRect(FindFillById(f, "sa2"), 130, 80, 40, 20, "jc.sa-2");

    // space-evenly: 2 items * 40 = 80, free=120 -> 3 slots of 40 -> x=40, 120
    CheckRect(FindFillById(f, "se1"), 40, 100, 40, 20, "jc.se-1");
    CheckRect(FindFillById(f, "se2"), 120, 100, 40, 20, "jc.se-2");

    // space-between with 1 item falls back to flex-start (x=0).
    CheckRect(FindFillById(f, "sbo"), 0, 120, 40, 20, "jc.sb-single-fallback");

    // Overflow justify-content (`freeMain < 0` with `flex-shrink: 0`):
    // space-between falls back to flex-start (0); space-evenly falls back to center (-20).
    {
        const char* ohtml = "<body>"
                            "<div id=osb><div id=osb1></div><div id=osb2></div></div>"
                            "<div id=ose><div id=ose1></div><div id=ose2></div></div>"
                            "</body>";
        const char* ocss = "#osb { display: flex; width: 100px; height: 20px; justify-content: space-between; }"
                           "#ose { display: flex; width: 100px; height: 20px; justify-content: space-evenly; }"
                           "#osb1, #osb2, #ose1, #ose2 { flex: 0 0 70px; height: 20px; background: #123456; }";
        RenderFixture of(ohtml, ocss, 400);
        // freeMain = 100 - 140 = -40.
        CheckRect(FindFillById(of, "osb1"), 0, 0, 70, 20, "jc.overflow-sb-1");
        CheckRect(FindFillById(of, "osb2"), 70, 0, 70, 20, "jc.overflow-sb-2");
        CheckRect(FindFillById(of, "ose1"), -20, 20, 70, 20, "jc.overflow-se-center-1");
        CheckRect(FindFillById(of, "ose2"), 50, 20, 70, 20, "jc.overflow-se-center-2");
    }
}

void TestAlignItemsAndAlignSelf()
{
    const char* html = "<body>"
                       "<div id=row>"
                       "<div id=a1></div>"
                       "<div id=a2></div>"
                       "<div id=a3></div>"
                       "<div id=a4></div>"
                       "</div>"
                       "<div id=col>"
                       "<div id=ca>Hi</div>"
                       "<div id=cb></div>"
                       "</div>"
                       "</body>";
    const char* css = "#row { display: flex; width: 200px; height: 100px; align-items: center; }"
                      "#a1 { width: 40px; height: 20px; align-self: flex-start; background: #111111; }"
                      "#a2 { width: 40px; height: 20px; background: #222222; }"
                      "#a3 { width: 40px; height: 30px; align-self: flex-end; background: #333333; }"
                      "#a4 { width: 40px; align-self: stretch; background: #444444; }"
                      "#col { display: flex; flex-direction: column; width: 200px; align-items: center; }"
                      "#ca { background: #555555; }"
                      "#cb { width: 60px; height: 20px; align-self: flex-end; background: #666666; }";
    RenderFixture f(html, css, 400);

    CheckRect(FindFillById(f, "a1"), 0, 0, 40, 20, "align.self-start");
    CheckRect(FindFillById(f, "a2"), 40, 40, 40, 20, "align.items-center");
    CheckRect(FindFillById(f, "a3"), 80, 70, 40, 30, "align.self-end");
    CheckRect(FindFillById(f, "a4"), 120, 0, 40, 100, "align.self-stretch");

    // Column cross-axis alignment: "Hi" is 2*8=16px wide, centered in 200px => x=92.
    CheckRect(FindFillById(f, "ca"), 92, 100, 16, 16, "align.col-center-intrinsic");
    // #cb is 60px wide, align-self: flex-end => x=140, y=100+16=116.
    CheckRect(FindFillById(f, "cb"), 140, 116, 60, 20, "align.col-self-end");
}

void TestGrowShrinkBasisAndMinMaxFreeze()
{
    // 1. Exact pixel-sum remainder distribution (100px split among 3 flex:1 items).
    {
        const char* html = "<body><div id=c><div id=a></div><div id=b></div><div id=d></div></div></body>";
        const char* css = "#c { display: flex; width: 100px; height: 20px; }"
                          "#a, #b, #d { flex: 1; background: #112233; }";
        RenderFixture f(html, css, 400);
        const DisplayItem* a = FindFillById(f, "a");
        const DisplayItem* b = FindFillById(f, "b");
        const DisplayItem* d = FindFillById(f, "d");
        Check(a && b && d, "grow.3way-present");
        if (a && b && d)
        {
            CheckEq(a->rect.w + b->rect.w + d->rect.w, 100, "grow.3way-exact-sum");
            CheckEq(a->rect.x, 0, "grow.3way-x0");
            CheckEq(b->rect.x, a->rect.w, "grow.3way-x1");
            CheckEq(d->rect.x, a->rect.w + b->rect.w, "grow.3way-x2");
        }
    }

    // 2. Sub-1.0 flex-grow factor: single item with flex-grow: 0.5 in 200px (basis 100px)
    //    absorbs only 50% of the 100px free space => 150px.
    {
        const char* html = "<body><div id=c><div id=a></div></div></body>";
        const char* css = "#c { display: flex; width: 200px; height: 20px; }"
                          "#a { flex-grow: 0.5; flex-basis: 100px; background: #223344; }";
        RenderFixture f(html, css, 400);
        CheckRect(FindFillById(f, "a"), 0, 0, 150, 20, "grow.sub-unit-factor");
    }

    // 3. Weighted flex-shrink: shrink * basis.
    //    Container 200px; A has basis 200, shrink 1 (scaled=200); B has basis 100, shrink 2 (scaled=200).
    //    Deficit = 100px => split 50/50 => A becomes 150px, B becomes 50px!
    {
        const char* html = "<body><div id=c><div id=a></div><div id=b></div></div></body>";
        const char* css = "#c { display: flex; width: 200px; height: 20px; }"
                          "#a { flex: 0 1 200px; background: #111111; }"
                          "#b { flex: 0 2 100px; background: #222222; }";
        RenderFixture f(html, css, 400);
        CheckRect(FindFillById(f, "a"), 0, 0, 150, 20, "shrink.weighted-a");
        CheckRect(FindFillById(f, "b"), 150, 0, 50, 20, "shrink.weighted-b");
    }

    // 4. Freeze loop with max-width during grow and min-width during shrink + min > max conflict.
    {
        const char* html = "<body>"
                           "<div id=g><div id=g1></div><div id=g2></div></div>"
                           "<div id=s><div id=s1></div><div id=s2></div></div>"
                           "<div id=m><div id=m1></div></div>"
                           "</body>";
        const char* css = "#g { display: flex; width: 200px; height: 20px; }"
                          "#g1 { flex: 1; max-width: 60px; background: #100000; }"
                          "#g2 { flex: 1; background: #200000; }"
                          "#s { display: flex; width: 200px; height: 20px; }"
                          "#s1 { flex: 0 1 200px; min-width: 150px; background: #300000; }"
                          "#s2 { flex: 0 1 200px; background: #400000; }"
                          "#m { display: flex; width: 200px; height: 20px; }"
                          "#m1 { flex: 1; min-width: 90px; max-width: 40px; background: #500000; }";
        RenderFixture f(html, css, 400);
        // g1 freezes at max-width 60 -> g2 absorbs remaining 140.
        CheckRect(FindFillById(f, "g1"), 0, 0, 60, 20, "freeze.grow-maxw-1");
        CheckRect(FindFillById(f, "g2"), 60, 0, 140, 20, "freeze.grow-maxw-2");
        // s1 freezes at min-width 150 -> s2 shrinks all the way to 50.
        CheckRect(FindFillById(f, "s1"), 0, 20, 150, 20, "freeze.shrink-minw-1");
        CheckRect(FindFillById(f, "s2"), 150, 20, 50, 20, "freeze.shrink-minw-2");
        // min-width (90) > max-width (40): CSS rule says min wins => 90px.
        CheckRect(FindFillById(f, "m1"), 0, 40, 90, 20, "freeze.min-beats-max");
    }

    // 4b. Multi-iteration CSS §9.7 freeze loop: 300px split among 3 flex:1 items
    //     where A caps at 50px (iter 0), then B caps at 110px (iter 1), leaving
    //     C with 140px (iter 2).
    {
        const char* html = "<body><div id=c><div id=a></div><div id=b></div><div id=d></div></div></body>";
        const char* css = "#c { display: flex; width: 300px; height: 20px; }"
                          "#a { flex: 1; max-width: 50px; background: #111111; }"
                          "#b { flex: 1; max-width: 110px; background: #222222; }"
                          "#d { flex: 1; background: #333333; }";
        RenderFixture f(html, css, 400);
        CheckRect(FindFillById(f, "a"), 0, 0, 50, 20, "freeze.multi-iter-a");
        CheckRect(FindFillById(f, "b"), 50, 0, 110, 20, "freeze.multi-iter-b");
        CheckRect(FindFillById(f, "d"), 160, 0, 140, 20, "freeze.multi-iter-c");
    }

    // 4c. Column direction flex-grow (with auto basis) & flex-shrink (with min-height).
    {
        const char* html = "<body>"
                           "<div id=cg><div id=cg1>A</div><div id=cg2>B</div></div>"
                           "<div id=cs><div id=cs1></div><div id=cs2></div></div>"
                           "</body>";
        const char* css = "#cg { display: flex; flex-direction: column; width: 100px; height: 132px; }"
                          "#cg1 { flex-grow: 1; background: #101010; }"
                          "#cg2 { flex-grow: 3; background: #202020; }"
                          "#cs { display: flex; flex-direction: column; width: 100px; height: 100px; }"
                          "#cs1 { flex: 0 1 80px; min-height: 70px; background: #303030; }"
                          "#cs2 { flex: 0 1 80px; background: #404040; }";
        RenderFixture f(html, css, 400);
        // cg1 & cg2 each have 16px intrinsic line height -> 32px used, 100px free
        // split 1:3 -> +25 (41px) and +75 (91px).
        CheckRect(FindFillById(f, "cg1"), 0, 0, 100, 41, "col.grow-auto-basis-1");
        CheckRect(FindFillById(f, "cg2"), 0, 41, 100, 91, "col.grow-auto-basis-2");
        // cs starts at y=132: cs1 freezes at min-height 70, cs2 shrinks to 30.
        CheckRect(FindFillById(f, "cs1"), 0, 132, 100, 70, "col.shrink-minh-1");
        CheckRect(FindFillById(f, "cs2"), 0, 202, 100, 30, "col.shrink-minh-2");
    }

    // 5. Percentage flex-basis + inline-flex shrink-wrap.
    {
        const char* html = "<body>"
                           "<div id=p><div id=p1></div><div id=p2></div></div>"
                           "<div id=inl><div id=i1></div><div id=i2></div></div>"
                           "</body>";
        const char* css = "#p { display: flex; width: 200px; height: 20px; }"
                          "#p1 { flex: 0 0 25%; background: #010101; }"
                          "#p2 { flex: 0 0 50%; background: #020202; }"
                          "#inl { display: inline-flex; gap: 10px; background: #030303; }"
                          "#i1 { width: 45px; height: 20px; background: #040404; }"
                          "#i2 { width: 35px; height: 20px; background: #050505; }";
        RenderFixture f(html, css, 400);
        CheckRect(FindFillById(f, "p1"), 0, 0, 50, 20, "basis.pct-25");
        CheckRect(FindFillById(f, "p2"), 50, 0, 100, 20, "basis.pct-50");
        // inline-flex shrink-wraps to 45 + 10 + 35 = 90px (NOT 400px viewport!).
        CheckRect(FindFillById(f, "inl"), 0, 20, 90, 20, "inline-flex.shrink-wrap");
        CheckRect(FindFillById(f, "i1"), 0, 20, 45, 20, "inline-flex.item-1");
        CheckRect(FindFillById(f, "i2"), 55, 20, 35, 20, "inline-flex.item-2");
    }
}

void TestWrappingRowColumnAndReverse()
{
    // 1. Row wrap with row-gap & column-gap + per-line flex-grow + align-self.
    {
        const char* html = "<body><div id=w>"
                           "<div id=i1></div><div id=i2></div><div id=i3></div><div id=i4></div>"
                           "</div></body>";
        const char* css = "#w { display: flex; flex-wrap: wrap; width: 200px; gap: 10px 20px; "
                          "align-items: center; background: #eeeeee; }"
                          "#i1 { width: 80px; height: 40px; background: #110000; }"
                          "#i2 { width: 80px; height: 20px; background: #220000; }"
                          "#i3 { flex: 1 0 80px; height: 30px; align-self: flex-end; background: #330000; }"
                          "#i4 { width: 80px; height: 50px; background: #440000; }";
        RenderFixture f(html, css, 400);
        // Line 0: i1 (80) + 20 + i2 (80) = 180 <= 200; line height = 40.
        // Line 1: i3 (flex-grow:1, basis 80 -> grows to 100) + 20 + i4 (80) = 200; line height = 50.
        // Container auto height = 40 + 10 + 50 = 100.
        CheckRect(FindFillById(f, "w"), 0, 0, 200, 100, "wrap.row-container");
        CheckRect(FindFillById(f, "i1"), 0, 0, 80, 40, "wrap.row-i1");
        CheckRect(FindFillById(f, "i2"), 100, 10, 80, 20, "wrap.row-i2-centered");
        CheckRect(FindFillById(f, "i3"), 0, 70, 100, 30, "wrap.row-i3-grow-and-end");
        CheckRect(FindFillById(f, "i4"), 120, 50, 80, 50, "wrap.row-i4");
    }

    // 2. Column wrap with row-gap (main) and column-gap (cross).
    {
        const char* html = "<body><div id=cw>"
                           "<div id=a></div><div id=b></div><div id=c></div>"
                           "</div></body>";
        const char* css = "#cw { display: flex; flex-direction: column; flex-wrap: wrap; "
                          "width: 300px; height: 100px; row-gap: 10px; column-gap: 20px; }"
                          "#a { width: 60px; height: 60px; background: #111111; }"
                          "#b { width: 60px; height: 60px; background: #222222; }"
                          "#c { width: 60px; height: 30px; background: #333333; }";
        RenderFixture f(html, css, 400);
        // Col 0: a (60); b needs 60+10+60=130 > 100 -> wraps to Col 1 (x = 60+20 = 80).
        // Col 1: b (60) + 10 + c (30) = 100 <= 100.
        CheckRect(FindFillById(f, "a"), 0, 0, 60, 60, "wrap.col-a");
        CheckRect(FindFillById(f, "b"), 80, 0, 60, 60, "wrap.col-b");
        CheckRect(FindFillById(f, "c"), 80, 70, 60, 30, "wrap.col-c");
    }

    // 3. wrap-reverse places line 0 at bottom and line 1 above it.
    {
        const char* html = "<body><div id=wr><div id=w1></div><div id=w2></div></div></body>";
        const char* css = "#wr { display: flex; flex-wrap: wrap-reverse; width: 100px; height: 80px; row-gap: 10px; }"
                          "#w1 { width: 80px; height: 30px; background: #111111; }"
                          "#w2 { width: 80px; height: 40px; background: #222222; }";
        RenderFixture f(html, css, 400);
        // Line 0 (w1, h=30) at y = 80 - 30 = 50; Line 1 (w2, h=40) at y = 50 - 10 - 40 = 0.
        CheckRect(FindFillById(f, "w1"), 0, 50, 80, 30, "wrap.rev-line0");
        CheckRect(FindFillById(f, "w2"), 0, 0, 80, 40, "wrap.rev-line1");
    }
}

void TestNestedFlexMarginsAnonAndLinks()
{
    // 1. Nested flex: outer row stretches inner column flex, whose child uses
    //    justify-content: flex-end and snaps to the stretched bottom!
    //    Also tests container padding+border, non-collapsing flex item margins,
    //    anonymous text flex item, and <a href> propagation.
    const char* html = "<body>"
                       "<a href=\"/nav\">"
                       "<div id=outer>"
                       "  <div id=tall></div>"
                       "  <div id=inner><div id=bottom>BOT</div></div>"
                       "  ANON"
                       "</div>"
                       "</a>"
                       "</body>";
    const char* css = "#outer { display: flex; width: 220px; padding: 10px; border: 2px solid #000000; "
                      "background: #fafafa; gap: 10px; align-items: stretch; }"
                      "#tall { width: 50px; height: 100px; margin: 5px; background: #112233; }"
                      "#inner { display: flex; flex-direction: column; justify-content: flex-end; "
                      "flex: 1; background: #445566; }"
                      "#bottom { height: 20px; background: #778899; }";
    RenderFixture f(html, css, 400);

    // Outer border-box starts at (0,0), bw=2, padding=10 -> content box at (12, 12).
    // tall outer height = 100 + 5 + 5 = 110 -> line cross height = 110.
    // inner stretches to height 110, width = 220 - (50+10) - 10 - 32("ANON") - 10 = 108.
    // bottom sits at inner's bottom: y = 12 + 110 - 20 = 102, w = 108, h = 20.
    CheckRect(FindBorderById(f, "outer"), 0, 0, 244, 134, "nested.outer-border");
    CheckRect(FindFillById(f, "outer"), 2, 2, 240, 130, "nested.outer-bg");
    CheckRect(FindFillById(f, "tall"), 17, 17, 50, 100, "nested.tall-with-margin");
    CheckRect(FindFillById(f, "inner"), 82, 12, 108, 110, "nested.inner-stretched");
    CheckRect(FindFillById(f, "bottom"), 82, 102, 108, 20, "nested.bottom-at-stretched-end");

    const DisplayItem* anon = FindTextStarting(f.dl, "ANON");
    Check(anon != nullptr, "nested.anon-text-emitted");
    if (anon)
    {
        CheckEq(anon->rect.x, 200, "nested.anon-text-x");
        CheckEq(anon->rect.y, 12, "nested.anon-text-y");
        Check(anon->href != nullptr && core::StrEqual(anon->href, "/nav"), "nested.link-href-propagated");
    }

    // Paint order check: outer FillRect and Border MUST precede inner/bottom items!
    const DisplayItem* outerBg = FindFillById(f, "outer");
    const DisplayItem* bottomBg = FindFillById(f, "bottom");
    Check(outerBg != nullptr && bottomBg != nullptr && outerBg < bottomBg, "nested.paint-order");

    // Non-collapsing margins between adjacent flex items: margin-right:15 + margin-left:20 = 35px gap!
    {
        const char* mhtml = "<body><div id=mc><div id=m1></div><div id=m2></div></div></body>";
        const char* mcss = "#mc { display: flex; flex-direction: column; width: 100px; }"
                           "#m1 { height: 20px; margin-bottom: 15px; background: #111111; }"
                           "#m2 { height: 20px; margin-top: 20px; background: #222222; }";
        RenderFixture mf(mhtml, mcss, 200);
        // Must NOT collapse: 20 + 15 + 20 = 55 (not 20 + max(15,20) = 40).
        CheckRect(FindFillById(mf, "m1"), 0, 0, 100, 20, "margins.flex-col-1");
        CheckRect(FindFillById(mf, "m2"), 0, 55, 100, 20, "margins.flex-col-no-collapse");
    }

    // Empty flex vs empty inline-flex + <img> direct flex items + block-in-inline split around flex.
    {
        const char* ehtml = "<body>"
                            "<div id=ef></div>"
                            "<div id=eif></div>"
                            "<div id=imgrow><img id=im1 src=\"a.png\"><img id=im2 src=\"b.png\"></div>"
                            "<span>pre<div id=bf><div id=bf1>X</div></div>post</span>"
                            "</body>";
        const char* ecss = "#ef { display: flex; height: 20px; background: #101010; }"
                           "#eif { display: inline-flex; height: 20px; background: #202020; }"
                           "#imgrow { display: flex; gap: 10px; }"
                           "#im1 { width: 40px; height: 30px; }"
                           "#bf { display: flex; width: 100px; }"
                           "#bf1 { flex: 1; background: #303030; }";
        RenderFixture ef(ehtml, ecss, 300);
        // Empty block flex fills 300px viewport; empty inline-flex shrink-wraps to 0px.
        CheckRect(FindFillById(ef, "ef"), 0, 0, 300, 20, "empty.block-flex");
        CheckRect(FindFillById(ef, "eif"), 0, 20, 0, 20, "empty.inline-flex");

        // Verify two ImageBox items laid out horizontally with 10px gap.
        const Node* im1 = FindElById(ef.doc, "im1");
        const Node* im2 = FindElById(ef.doc, "im2");
        const DisplayItem* dIm1 = nullptr;
        const DisplayItem* dIm2 = nullptr;
        for (u32 i = 0; i < ef.dl->count; ++i)
        {
            if (ef.dl->items[i].cmd == DisplayCmd::ImageBox)
            {
                if (ef.dl->items[i].node == im1)
                {
                    dIm1 = &ef.dl->items[i];
                }
                else if (ef.dl->items[i].node == im2)
                {
                    dIm2 = &ef.dl->items[i];
                }
            }
        }
        CheckRect(dIm1, 0, 40, 40, 30, "img.flex-item-1");
        CheckRect(dIm2, 50, 40, 32, 32, "img.flex-item-2");

        // Block-in-inline split: pre, flex row, post stack vertically.
        const DisplayItem* pre = FindTextStarting(ef.dl, "pre");
        const DisplayItem* fx = FindTextStarting(ef.dl, "X");
        const DisplayItem* post = FindTextStarting(ef.dl, "post");
        Check(pre && fx && post && pre->rect.y < fx->rect.y && fx->rect.y < post->rect.y, "block-in-inline.flex-split");
    }
}

void TestHostileOverflowFuzzAndLimits()
{
    // 1. Hostile giant lengths, percentages, gaps, grow/shrink factors, margins,
    //    font sizes, em units, and UINT32_MAX viewport — must not trigger UBSan/ASan.
    {
        const char* html = "<body>"
                           "<div id=h1>"
                           "<div id=a>HUGE TEXT</div>"
                           "<div id=b>MORE</div>"
                           "<div id=c>SHRINK</div>"
                           "</div>"
                           "<div id=h2>"
                           "<div id=z1></div><div id=z2></div>"
                           "</div>"
                           "</body>";
        const char* css = "#h1 { display: flex; flex-wrap: wrap; width: 999999999px; height: 999999999px; "
                          "gap: 999999999px 999999999px; padding: 999999999px; border: 999999999px solid red; "
                          "justify-content: space-evenly; }"
                          "#a { flex: 999999999 999999999 999999999px; margin: 999999999px; font-size: 999999em; "
                          "background: #111111; }"
                          "#b { flex: 999999999 999999999 999999999%; margin: -999999999px; background: #222222; }"
                          "#c { width: 999999999px; min-width: 999999999px; max-width: 999999999px; "
                          "height: 999999999px; background: #333333; }"
                          // Zero-basis shrink with huge padding (sumScaledShrink == 0 -> no div-by-zero!).
                          "#h2 { display: flex; width: 0px; height: 0px; }"
                          "#z1 { flex: 0 1 0px; padding: 500000px; background: #444444; }"
                          "#z2 { flex: 0 999999 0px; padding: 500000px; background: #555555; }";
        RenderFixture f(html, css, 0xFFFFFFFFu);
        Check(f.dl != nullptr, "hostile.giant-values-survive");
        // Zero-width viewport pass as well.
        RenderFixture f0(html, css, 0u);
        Check(f0.dl != nullptr, "hostile.zero-viewport-survives");
    }

    // 2. Direct INT32_MAX / INT32_MIN ComputedStyle injection bypassing parser clamps.
    {
        static u8 s_buf[128 * 1024];
        Arena arena(s_buf, sizeof(s_buf));
        const char* h = "<body><div id=c><div id=a>X</div><div id=b>Y</div></div></body>";
        Node* doc = ParseHtml(h, static_cast<u32>(core::StrLen(h)), arena);
        StyleSheet sheet{};
        StyleMap map = ComputeStyles(doc, sheet, arena);
        for (u32 i = 0; i < map.count; ++i)
        {
            const char* id = map.keys[i]->GetAttr("id");
            if (!id)
            {
                continue;
            }
            if (core::StrEqual(id, "c"))
            {
                map.styles[i].display = Display::Flex;
                map.styles[i].width = Length::Px(INT_MAX);
                map.styles[i].height = Length::Px(INT_MAX);
                map.styles[i].columnGap = Length::Px(INT_MAX);
                map.styles[i].rowGap = Length::Px(INT_MAX);
                map.styles[i].justifyContent = JustifyContent::SpaceAround;
            }
            else if (core::StrEqual(id, "a"))
            {
                map.styles[i].display = Display::Block;
                map.styles[i].flexGrow = UINT32_MAX;
                map.styles[i].flexShrink = UINT32_MAX;
                map.styles[i].flexBasis = Length{LengthKind::Percent, INT_MAX};
                map.styles[i].margin.left = Length::Px(INT_MIN);
                map.styles[i].margin.right = Length::Px(INT_MAX);
                map.styles[i].backgroundColor = Color{1, 2, 3, 255};
            }
            else if (core::StrEqual(id, "b"))
            {
                map.styles[i].display = Display::Block;
                map.styles[i].flexGrow = UINT32_MAX;
                map.styles[i].flexShrink = UINT32_MAX;
                map.styles[i].flexBasis = Length::Px(INT_MAX);
                map.styles[i].fontSize = INT_MAX;
                map.styles[i].lineHeight = INT_MAX;
                map.styles[i].backgroundColor = Color{4, 5, 6, 255};
            }
        }
        TextMetrics tm{};
        DisplayList* dl = LayoutDocument(doc, map, 400, tm, arena);
        Check(dl != nullptr, "hostile.direct-int32-extremes");
    }

    // 2b. Huge scaled flex-shrink weights exercising the u64 common-shift path
    //     (`sumScaledShrink > 2^32`): two identical 1,000,000px items with
    //     flex-shrink: 1000 inside a 200px container must shrink symmetrically to 100px each.
    {
        const char* html = "<body><div id=c><div id=a></div><div id=b></div></div></body>";
        const char* css = "#c { display: flex; width: 200px; height: 20px; }"
                          "#a { flex: 0 1000 1000000px; background: #111111; }"
                          "#b { flex: 0 1000 1000000px; background: #222222; }";
        RenderFixture f(html, css, 400);
        CheckRect(FindFillById(f, "a"), 0, 0, 100, 20, "hostile.huge-shrink-shift-a");
        CheckRect(FindFillById(f, "b"), 100, 0, 100, 20, "hostile.huge-shrink-shift-b");
    }

    // 3. Deeply nested flex containers (60 levels, stretched + auto) must not blow up
    //    exponentially or overflow the stack.
    {
        std::string deepHtml = "<body>";
        for (int i = 0; i < 60; ++i)
        {
            deepHtml += "<div class=nf>";
        }
        deepHtml += "LEAF";
        for (int i = 0; i < 60; ++i)
        {
            deepHtml += "</div>";
        }
        deepHtml += "</body>";
        const char* deepCss = ".nf { display: flex; flex: 1; align-items: stretch; }";
        RenderFixture f(deepHtml.c_str(), deepCss, 400);
        Check(f.dl != nullptr, "hostile.deep-nested-flex-terminates");
        Check(FindTextStarting(f.dl, "LEAF") != nullptr, "hostile.deep-nested-leaf-present");
    }

    // 4. Tiny / exhausted arena degrades gracefully without crashing.
    {
        const u32 sizes[] = {128, 512, 2048, 8192};
        const char* html = "<body><div style=\"display:flex;gap:8px\"><div style=\"flex:1\">A</div>"
                           "<div style=\"flex:1\">B</div></div></body>";
        for (u32 sz : sizes)
        {
            u8* tiny = static_cast<u8*>(std::malloc(sz));
            Arena arena(tiny, sz);
            Node* doc = ParseHtml(html, static_cast<u32>(core::StrLen(html)), arena);
            StyleSheet sheet{};
            AppendUserAgentStyles(sheet, arena);
            StyleMap styles = ComputeStyles(doc, sheet, arena);
            TextMetrics tm{};
            DisplayList* dl = LayoutDocument(doc, styles, 200, tm, arena);
            (void)dl;
            std::free(tiny);
        }
        Check(true, "hostile.tiny-arenas-safe");
    }
}

} // namespace

int main()
{
    CssSelfTest();
    LayoutSelfTest();
    Check(g_sawCssSelftestPass, "selftest.css-pass-sentinel-emitted");
    Check(g_sawLayoutSelftestPass, "selftest.layout-pass-sentinel-emitted");
    TestCssParsingAndCascade();
    TestDirectionsAndReversal();
    TestJustifyContentAllModes();
    TestAlignItemsAndAlignSelf();
    TestGrowShrinkBasisAndMinMaxFreeze();
    TestWrappingRowColumnAndReverse();
    TestNestedFlexMarginsAnonAndLinks();
    TestHostileOverflowFuzzAndLimits();

    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_flexbox] FAILED (%d failure(s))\n", g_failures);
        return 1;
    }
    std::printf("[test_web_flexbox] PASS (CSS/layout selftests + all Flexbox layout, wrapping, "
                "grow/shrink/freeze, justify/align, nested, and hostile-overflow checks passed)\n");
    return 0;
}
