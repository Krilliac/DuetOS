// Tests for the colour behind a web page (kernel/apps/browser/page_canvas.h)
// and the CSS light-dark() colour it depends on (kernel/web/css_values.cpp).
//
// Seen live: example.com came out as black text on the browser's dark window
// colour. Its sheet is `html{color-scheme:light dark;background:light-dark(#eee,#222)}`;
// the engine dropped the declaration, and the page was painted on the window
// colour instead of a canvas of its own.

#include "apps/browser/page_canvas.h"
#include "host_test_helper.h"
#include "web/css.h"
#include "web/dom.h"
#include "web/html.h"

#include <cstdlib>
#include <cstring>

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
using duetos::apps::browser::kPageCanvasDefault;
using duetos::apps::browser::PageCanvasColor;

alignas(16) u8 g_buf[512 * 1024];

// ASSERT_TRUE returns main()'s exit code; these tests are void functions.
#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        EXPECT_TRUE(cond);                                                                                             \
        if (!(cond))                                                                                                   \
            return;                                                                                                    \
    } while (0)

u32 U32(const char* s)
{
    return static_cast<u32>(std::strlen(s));
}

// What https://example.com/ serves (2026-12-21), and the text of its <style>.
const char kExampleHtml[] =
    "<!doctype html><html lang=en><head><meta charset=utf-8><link rel=icon href=data:,>"
    "<meta name=viewport content=\"width=device-width,initial-scale=1\"><title>Example Domain</title>"
    "<style>html{color-scheme:light dark;background:light-dark(#eee,#222)}"
    "body{font:16px/1.6 system-ui,sans-serif;max-width:26em;margin:auto;padding:25vh 2em 2em;text-align:center}"
    "</style></head><body><p>This domain is for use in documentation examples without needing permission. "
    "This is not a service; avoid relying on it for testing and monitoring purposes.</p>"
    "<script src=/s.js></script></body></html>";
const char kExampleCss[] =
    "html{color-scheme:light dark;background:light-dark(#eee,#222)}"
    "body{font:16px/1.6 system-ui,sans-serif;max-width:26em;margin:auto;padding:25vh 2em 2em;text-align:center}";

struct Page
{
    Arena arena;
    Node* doc = nullptr;
    StyleSheet sheet;
    StyleMap map{};

    Page(const char* html, const char* css) : arena(g_buf, sizeof(g_buf))
    {
        doc = ParseHtml(html, U32(html), arena);
        AppendUserAgentStyles(sheet, arena);
        if (css != nullptr)
            ParseStyleSheet(sheet, css, U32(css), false, arena);
        if (doc != nullptr)
            map = ComputeStyles(doc, sheet, arena);
    }

    Color Canvas() const { return PageCanvasColor(doc, map); }
};

u32 CountTag(const Node* n, const char* tag)
{
    u32 count = 0;
    for (const Node* c = n->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind != NodeKind::Element)
            continue;
        if (c->tag != nullptr && std::strcmp(c->tag, tag) == 0)
            ++count;
        count += CountTag(c, tag);
    }
    return count;
}

bool Is(const Color& c, u32 r, u32 g, u32 b)
{
    return c.r == r && c.g == g && c.b == b && c.a == 255;
}

void TestLightDarkPicksTheLightColour()
{
    Color c{1, 2, 3, 4};
    EXPECT_TRUE(ParseColor("light-dark(#eee,#222)", c) && Is(c, 0xEE, 0xEE, 0xEE));
    EXPECT_TRUE(ParseColor("light-dark( white , black )", c) && Is(c, 255, 255, 255));
    EXPECT_TRUE(ParseColor("LIGHT-DARK(rgb(10, 20, 30), #000)", c) && Is(c, 10, 20, 30));
    EXPECT_TRUE(ParseColor("light-dark(light-dark(#123456, red), blue)", c) && Is(c, 0x12, 0x34, 0x56));

    // Malformed forms are rejected and leave the caller's value alone.
    Color keep{9, 9, 9, 9};
    EXPECT_FALSE(ParseColor("light-dark()", keep));
    EXPECT_FALSE(ParseColor("light-dark(#eee)", keep));
    EXPECT_FALSE(ParseColor("light-dark(nonsense, #222)", keep));
    EXPECT_FALSE(ParseColor("light-dark(#eee,#222", keep));
    EXPECT_TRUE(keep == (Color{9, 9, 9, 9}));
}

void TestExampleDotComIsBlackOnItsOwnGrey()
{
    Page page(kExampleHtml, kExampleCss);
    REQUIRE(page.doc != nullptr);
    EXPECT_TRUE(Is(page.Canvas(), 0xEE, 0xEE, 0xEE));

    const Node* html = page.doc->FirstChildByTag("html");
    REQUIRE(html != nullptr);
    const Node* body = html->FirstChildByTag("body");
    REQUIRE(body != nullptr);
    const Node* para = body->FirstChildByTag("p");
    REQUIRE(para != nullptr);
    const ComputedStyle* ps = page.map.Get(para);
    REQUIRE(ps != nullptr);
    EXPECT_TRUE(Is(ps->color, 0, 0, 0)); // black text, on #eee

    // The page has no heading and no link any more: one paragraph is all of
    // it, so nothing was dropped when only that paragraph showed.
    EXPECT_EQ(CountTag(page.doc, "p"), 1u);
    EXPECT_EQ(CountTag(page.doc, "h1"), 0u);
    EXPECT_EQ(CountTag(page.doc, "a"), 0u);
}

void TestCanvasIsWhiteUnlessThePageSaysOtherwise()
{
    EXPECT_TRUE(Is(kPageCanvasDefault, 255, 255, 255));
    EXPECT_TRUE(Is(Page("<html><body><p>plain</p></body></html>", nullptr).Canvas(), 255, 255, 255));
    EXPECT_TRUE(Is(Page("<p>no html, no body</p>", nullptr).Canvas(), 255, 255, 255));
    EXPECT_TRUE(Is(Page("", nullptr).Canvas(), 255, 255, 255));
    EXPECT_TRUE(Is(PageCanvasColor(nullptr, StyleMap{}), 255, 255, 255));
    // `transparent` is not a colour of its own.
    EXPECT_TRUE(Is(Page("<html><body>x</body></html>", "html,body{background:transparent}").Canvas(), 255, 255, 255));
}

void TestBodyAndHtmlBackgroundsCoverTheCanvas()
{
    // <body> alone: its colour is the canvas.
    EXPECT_TRUE(Is(Page("<html><body>x</body></html>", "body{background:#102030}").Canvas(), 0x10, 0x20, 0x30));
    // <html> wins over <body>.
    EXPECT_TRUE(Is(Page("<html><body>x</body></html>", "html{background:#0a0b0c}body{background:#102030}").Canvas(),
                   0x0A, 0x0B, 0x0C));
    // A body with no <html> around it, and an inline style.
    EXPECT_TRUE(
        Is(Page("<body style=\"background-color:#eef2f8\"><p>x</p></body>", nullptr).Canvas(), 0xEE, 0xF2, 0xF8));
    // A translucent root colour is laid over white; the canvas stays opaque.
    const Color half = Page("<html><body>x</body></html>", "html{background:rgba(0,0,0,0.5)}").Canvas();
    EXPECT_TRUE(half.a == 255 && half.r == half.g && half.g == half.b && (half.r == 127 || half.r == 128));
    // A deeper element's background is its own box, not the canvas.
    EXPECT_TRUE(Is(Page("<html><body><div>x</div></body></html>", "div{background:#000}").Canvas(), 255, 255, 255));
}

// The engine keeps headings and links when a page has them.
void TestHeadingAndLinkSurviveParsing()
{
    Page page("<html><body><div><h1>Example Domain</h1><p>Text.</p>"
              "<p><a href=\"https://iana.org/domains/example\">Learn more</a></p></div></body></html>",
              "a:link,a:visited{color:#348}");
    EXPECT_EQ(CountTag(page.doc, "h1"), 1u);
    EXPECT_EQ(CountTag(page.doc, "a"), 1u);
    EXPECT_TRUE(Is(page.Canvas(), 255, 255, 255));
}

} // namespace

int main()
{
    TestLightDarkPicksTheLightColour();
    TestExampleDotComIsBlackOnItsOwnGrey();
    TestCanvasIsWhiteUnlessThePageSaysOtherwise();
    TestBodyAndHtmlBackgroundsCoverTheCanvas();
    TestHeadingAndLinkSurviveParsing();
    return ::duetos_host_test::finish_main("browser_page_canvas");
}
