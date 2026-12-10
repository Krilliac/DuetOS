/*
 * Hosted unit test for kernel/web CSS additions:
 *   - CSS-wide keywords inherit / initial / unset (css_apply.cpp).
 *   - :is() / :where() selectors and their specificity (css_parse.cpp, css.cpp).
 *   - !important origin ordering (css.cpp CascadeInto): author !important
 *     is overridden by UA !important; inline !important beats sheet !important.
 *
 * Expected specificities are the CSS Selectors 4 values:
 *   :is()/:not() = most specific argument, :where() = 0, [attr] = class level.
 * Packed as (a<<16)|(b<<8)|c.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "web/css.h"
#include "web/dom.h"
#include "web/html.h"

// util/string.h MemcpyChecked/MemsetChecked report overflow through this
// kernel hook; the host build has no panic path, so abort.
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
alignas(16) u8 g_buf[512 * 1024];

void Check(bool cond, const char* name)
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL: %s\n", name);
        ++g_failures;
    }
}

u32 U32(const char* s)
{
    return static_cast<u32>(std::strlen(s));
}

u32 SpecOf(const char* sel)
{
    Arena arena(g_buf, sizeof(g_buf));
    StyleSheet sheet;
    char css[256];
    std::snprintf(css, sizeof(css), "%s{color:red}", sel);
    ParseStyleSheet(sheet, css, U32(css), false, arena);
    return sheet.rules != nullptr ? sheet.rules->specificity : 0xFFFFFFFFu;
}

const Node* FindId(const Node* n, const char* id)
{
    for (const Node* c = n->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind != NodeKind::Element)
        {
            continue;
        }
        const char* v = c->GetAttr("id");
        if (v != nullptr && std::strcmp(v, id) == 0)
        {
            return c;
        }
        const Node* r = FindId(c, id);
        if (r != nullptr)
        {
            return r;
        }
    }
    return nullptr;
}

struct Page
{
    Arena arena;
    Node* doc;
    StyleSheet sheet;
    StyleMap map;
    Page() : arena(g_buf, sizeof(g_buf)), doc(nullptr), map{} {}
    // uaCss is parsed as UA origin, authorCss as author origin.
    void Load(const char* html, const char* uaCss, const char* authorCss)
    {
        doc = ParseHtml(html, U32(html), arena);
        if (uaCss != nullptr)
        {
            ParseStyleSheet(sheet, uaCss, U32(uaCss), true, arena);
        }
        if (authorCss != nullptr)
        {
            ParseStyleSheet(sheet, authorCss, U32(authorCss), false, arena);
        }
        map = ComputeStyles(doc, sheet, arena);
    }
    const ComputedStyle* Style(const char* id) const
    {
        const Node* n = FindId(doc, id);
        return n != nullptr ? map.Get(n) : nullptr;
    }
};

bool IsColor(const Color& c, u8 r, u8 g, u8 b)
{
    return c.r == r && c.g == g && c.b == b && c.a == 255;
}

void TestSpecificity()
{
    Check(SpecOf(":is(#a, .b)") == (1u << 16), "spec :is(#a,.b) == (1,0,0)");
    Check(SpecOf(":is(.x .y)") == (2u << 8), "spec :is(.x .y) == (0,2,0)");
    Check(SpecOf("a:is(.x .y)") == ((2u << 8) | 1u), "spec a:is(.x .y) == (0,2,1)");
    Check(SpecOf(":where(#a)") == 0u, "spec :where(#a) == 0");
    Check(SpecOf(":where(.a) b") == 1u, "spec :where(.a) b == (0,0,1)");
    Check(SpecOf(":not(.a, #b)") == (1u << 16), "spec :not(.a,#b) == (1,0,0)");
    Check(SpecOf("a:not([x])") == ((1u << 8) | 1u), "spec a:not([x]) == (0,1,1)");
    Check(SpecOf("div > p.x") == ((1u << 8) | 2u), "spec div>p.x == (0,1,2)");
    Check(SpecOf("[href]") == (1u << 8), "spec [href] == (0,1,0)");
}

void TestIsWhere()
{
    Page p;
    p.Load("<div id=a class=k></div><p id=b class=m></p><span id=c></span>",
           nullptr, ":is(#a, .m){color:#ff0000} :where(span, p){color:#00ff00}");
    // :where() has specificity 0 but a later source order, :is(#a,.m) is (1,0,0) / (0,1,0).
    Check(IsColor(p.Style("a")->color, 255, 0, 0), ":is matches id arm");
    Check(IsColor(p.Style("b")->color, 255, 0, 0), ":is beats later :where (specificity)");
    Check(IsColor(p.Style("c")->color, 0, 255, 0), ":where matches type arm");

    // Two :is() on one compound AND together: p matches :is(p,div):is(.m,.z) only with class m or z.
    Page q;
    q.Load("<p id=a class=m></p><p id=b class=n></p><div id=c class=z></div>", nullptr,
           ":is(p, div):is(.m, .z){color:#0000ff}");
    Check(IsColor(q.Style("a")->color, 0, 0, 255), "two :is: p.m matches");
    Check(!IsColor(q.Style("b")->color, 0, 0, 255), "two :is: p.n must not match");
    Check(IsColor(q.Style("c")->color, 0, 0, 255), "two :is: div.z matches");

    // :is() with a complex argument.
    Page r;
    r.Load("<section><p id=a></p></section><p id=b></p>", nullptr, ":is(section p){color:#123456}");
    Check(IsColor(r.Style("a")->color, 0x12, 0x34, 0x56), ":is(complex) matches in context");
    Check(!IsColor(r.Style("b")->color, 0x12, 0x34, 0x56), ":is(complex) does not match outside");
}

void TestCssWide()
{
    Page p;
    p.Load("<div id=a style=\"width:50px;color:#ff0000;margin:4px\">"
           "<span id=b style=\"width:inherit;margin-top:inherit;color:initial\"></span>"
           "<span id=c style=\"color:unset;width:unset\"></span>"
           "<span id=d style=\"display:inherit\"></span></div>",
           nullptr, "#a{display:block;font-size:20px} #b{font-size:inherit}");
    const ComputedStyle* b = p.Style("b");
    const ComputedStyle* c = p.Style("c");
    const ComputedStyle* d = p.Style("d");
    Check(b->width.kind == LengthKind::Px && b->width.value == 50, "width:inherit copies parent's 50px");
    Check(b->margin.top.kind == LengthKind::Px && b->margin.top.value == 4, "margin-top:inherit copies 4px");
    Check(IsColor(b->color, 0, 0, 0), "color:initial resets an inherited red to black");
    Check(b->fontSize == 20, "font-size:inherit == parent's 20px");
    Check(IsColor(c->color, 255, 0, 0), "color:unset on an inherited property inherits");
    Check(c->width.IsAuto(), "width:unset on a non-inherited property is initial (auto)");
    Check(d->display == Display::Block, "display:inherit copies Block from parent");
    // `initial` must not touch other properties: b keeps the 4px top margin only, not right.
    Check(b->margin.right.value == 0, "margin-top:inherit leaves margin-right initial");
}

void TestImportantOrder()
{
    // UA !important beats author !important; author !important beats UA normal.
    Page p;
    p.Load("<p id=a></p><p id=b></p>", "p{color:#0000ff !important} #b{color:#00ff00}",
           "p{color:#ff0000 !important} #b{color:#ffff00}");
    Check(IsColor(p.Style("a")->color, 0, 0, 255), "UA !important overrides author !important");
    Check(IsColor(p.Style("b")->color, 0, 0, 255), "UA !important overrides author normal and UA normal");

    // Author !important beats a higher-specificity author normal rule.
    Page q;
    q.Load("<p id=a></p>", nullptr, "p{color:#ff0000 !important} #a{color:#00ff00}");
    Check(IsColor(q.Style("a")->color, 255, 0, 0), "author !important beats higher-specificity normal");

    // Inline !important beats sheet !important; inline normal loses to sheet !important.
    Page r;
    r.Load("<p id=a style=\"color:#00ff00 !important\"></p><p id=b style=\"color:#00ff00\"></p>", nullptr,
           "p{color:#ff0000 !important}");
    Check(IsColor(r.Style("a")->color, 0, 255, 0), "inline !important beats sheet !important");
    Check(IsColor(r.Style("b")->color, 255, 0, 0), "inline normal loses to sheet !important");
}
} // namespace

int main()
{
    TestSpecificity();
    TestIsWhere();
    TestCssWide();
    TestImportantOrder();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("web_css_cascade_wide: all passed\n");
    return 0;
}
