/*
 * Hosted unit test for the web rendering / parsing fixes of deep-pass lane H8:
 *   - BS40 css.cpp CascadeInto: every matching rule takes part in the cascade
 *     (the matched-rule scratch was capped at 64, dropping the later, higher-
 *     priority rules), and source order past 65535 can no longer bleed into
 *     the specificity bits of the sort key.
 *   - BS52 html.cpp FindRawClose: `</scripture>` inside a <script> is raw text;
 *     only `</script` followed by whitespace, '/' or '>' closes it.
 *   - BS54 png.cpp: 16-bit gray / RGB tRNS compares all 16 bits of a sample.
 *   - BS55 png.cpp: an APNG frame's data may follow ancillary chunks after its
 *     fcTL (the assembler stopped at the first non-IDAT/fdAT chunk).
 *   - US7 display_list.h / layout.cpp / paint.cpp: `position: fixed` and
 *     `position: sticky` subtrees carry a ScrollAnchor, so the painter keeps a
 *     fixed header in view and sticks a sticky box at its inset when scrolled.
 *   - US8 layout.cpp: LayoutDocument takes the viewport height (it was
 *     hard-wired to 600), so `position: fixed; bottom: 0` lands at the real
 *     bottom edge.
 *   - BS39 browser.cpp: GatherStyles / RunScripts walk the DOM iteratively
 *     (source contract: browser.cpp is not host-linkable).
 *
 * The web engine TUs are #included (as test_web_layout_wave12 does); png.cpp,
 * deflate.cpp and crc32.cpp are separate TUs from the CMake block.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/crc32.h"
#include "util/string.h"
#include "web/css.h"
#include "web/display_list.h"
#include "web/dom.h"
#include "web/html.h"
#include "web/layout.h"
#include "web/paint.h"
#include "web/png.h"

#include "../../kernel/web/dom.cpp"

#define IsDigit h8_ent_IsDigit
#include "../../kernel/web/entities.cpp"
#undef IsDigit

#define IsSpace h8_html_IsSpace
#define Lower h8_html_Lower
#define CopyLower h8_html_CopyLower
#define TagEq h8_html_TagEq
#include "../../kernel/web/html.cpp"
#undef TagEq
#undef CopyLower
#undef Lower
#undef IsSpace

#define StrEq h8_css_StrEq
#define IsSpace h8_css_IsSpace
#define TagEq h8_css_TagEq
#include "../../kernel/web/css.cpp"
#undef TagEq
#undef IsSpace
#undef StrEq

#define IsSpace h8_cp_IsSpace
#define Lower h8_cp_Lower
#define CopyLower h8_cp_CopyLower
#include "../../kernel/web/css_parse.cpp"
#undef CopyLower
#undef Lower
#undef IsSpace

#define StrEq h8_ca_StrEq
#define IsSpace h8_ca_IsSpace
#define Lower h8_ca_Lower
#include "../../kernel/web/css_apply.cpp"
#undef Lower
#undef IsSpace
#undef StrEq

#define IsSpace h8_cv_IsSpace
#define Lower h8_cv_Lower
#define IsDigit h8_cv_IsDigit
#include "../../kernel/web/css_values.cpp"
#undef IsDigit
#undef Lower
#undef IsSpace

#include "../../kernel/web/css_ua.cpp"
#include "../../kernel/web/layout_flex.cpp"
#include "../../kernel/web/layout_inline.cpp"
#include "../../kernel/web/layout.cpp"
#include "../../kernel/web/paint.cpp"

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(duetos::u64) {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId, duetos::u64, duetos::u64) {}
} // namespace duetos::debug

namespace duetos::core
{
[[noreturn]] void BoundsCheckedFailed(const char*, usize, usize)
{
    std::abort();
}
[[noreturn]] void Panic(const char* subsys, const char* msg)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsys, msg);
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

int g_failures = 0;

void Check(bool cond, const char* name)
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL: %s\n", name);
        ++g_failures;
    }
}

void CheckEq(i64 got, i64 expected, const char* name)
{
    if (got != expected)
    {
        std::fprintf(stderr, "FAIL: %s (got=%lld expected=%lld)\n", name, static_cast<long long>(got),
                     static_cast<long long>(expected));
        ++g_failures;
    }
}

u32 Len(const char* s)
{
    return static_cast<u32>(std::strlen(s));
}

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
            if (cid != nullptr && std::strcmp(cid, id) == 0)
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

// Heap-backed arena + parsed page. `viewportH` == 0 uses the width-only
// LayoutDocument overload (the 600 px default).
struct Page
{
    std::vector<u8> buf;
    Arena arena;
    Node* doc = nullptr;
    StyleSheet sheet{};
    StyleMap styles{};
    DisplayList* dl = nullptr;

    explicit Page(u32 arenaBytes) : buf(arenaBytes), arena(buf.data(), arenaBytes) {}

    void Load(const char* html, const char* css, u32 viewportW = 400u, u32 viewportH = 0u)
    {
        doc = ParseHtml(html, Len(html), arena);
        AppendUserAgentStyles(sheet, arena);
        const char* reset = "body { margin: 0; line-height: 16px; } div, p { line-height: 16px; }";
        ParseStyleSheet(sheet, reset, Len(reset), /*userAgent=*/false, arena);
        ParseStyleSheet(sheet, css, Len(css), /*userAgent=*/false, arena);
        styles = ComputeStyles(doc, sheet, arena);
        TextMetrics tm{};
        tm.glyphW = 8;
        tm.glyphH = 16;
        tm.baseFontPx = 16;
        dl = (viewportH == 0u) ? LayoutDocument(doc, styles, viewportW, tm, arena)
                               : LayoutDocument(doc, styles, viewportW, viewportH, tm, arena);
    }

    const ComputedStyle* Style(const char* id) const
    {
        const Node* n = FindElById(doc, id);
        return (n != nullptr) ? styles.Get(n) : nullptr;
    }

    const DisplayItem* Fill(const char* id) const
    {
        const Node* n = FindElById(doc, id);
        if (n == nullptr || dl == nullptr)
        {
            return nullptr;
        }
        for (u32 i = 0; i < dl->count; ++i)
        {
            if (dl->items[i].cmd == DisplayCmd::FillRect && dl->items[i].node == n)
            {
                return &dl->items[i];
            }
        }
        return nullptr;
    }
};

bool IsRgb(const Color& c, u8 r, u8 g, u8 b)
{
    return c.r == r && c.g == g && c.b == b;
}

// ---------------------------------------------------------------- BS40
// 100 author rules match the same element; the LAST one must win. The old
// 64-entry scratch applied rules 0..63 only (green channel 63).
void TestCascadeManyMatchingRules()
{
    Page p(4u * 1024u * 1024u);
    std::string css;
    char rule[64];
    for (int i = 0; i < 100; ++i)
    {
        std::snprintf(rule, sizeof(rule), "div { color: rgb(1, %d, 2); }\n", i);
        css += rule;
    }
    p.Load("<body><div id=t>x</div></body>", css.c_str());
    const ComputedStyle* s = p.Style("t");
    Check(s != nullptr, "bs40.style-present");
    if (s != nullptr)
    {
        CheckEq(s->color.g, 99, "bs40.last-of-100-matching-rules-wins");
    }
}

// Source order past 65535 must not carry into the specificity bits: a
// `body div` rule (specificity 2) early in the sheet beats a `div` rule
// (specificity 1) at order > 131072. The old key (spec<<16 | order) ORed
// order bit 17 into the specificity field, so the later, LESS specific
// rule won.
void TestCascadeOrderDoesNotBleedIntoSpecificity()
{
    Page p(96u * 1024u * 1024u);
    std::string css = "body div { color: rgb(0, 0, 255); }\n";
    css.reserve(131080u * 21u);
    for (int i = 0; i < 131072; ++i)
    {
        css += ".nm { color: red; }\n";
    }
    css += "div { color: rgb(255, 0, 0); }\n";
    p.Load("<body><div id=t>x</div></body>", css.c_str());
    // The late `div` rule must really sit past order 65535 (UA + reset
    // rules come first), or this test proves nothing.
    Check(p.sheet.tail != nullptr && p.sheet.tail->order > 131072u, "bs40.wide-order.late-rule-parsed");
    const ComputedStyle* s = p.Style("t");
    Check(s != nullptr, "bs40.wide-order.style-present");
    if (s != nullptr)
    {
        Check(IsRgb(s->color, 0, 0, 255), "bs40.wide-order.specificity-beats-late-source-order");
    }
}

// ---------------------------------------------------------------- BS52
const Node* FindTag(const Node* root, const char* tag)
{
    for (const Node* c = (root != nullptr) ? root->firstChild : nullptr; c != nullptr; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Element && c->tag != nullptr && std::strcmp(c->tag, tag) == 0)
        {
            return c;
        }
        if (const Node* hit = FindTag(c, tag))
        {
            return hit;
        }
    }
    return nullptr;
}

bool RawTextIs(const Node* el, const char* want)
{
    const Node* t = (el != nullptr) ? el->firstChild : nullptr;
    return t != nullptr && t->kind == NodeKind::Text && t->text != nullptr && std::strcmp(t->text, want) == 0 &&
           t->nextSibling == nullptr;
}

void TestRawTextCloseNeedsDelimiter()
{
    Page p(256u * 1024u);
    const char* html = "<body><script>var a = '</scripture>'; var b = 1;</script><p id=after>x</p></body>";
    p.doc = ParseHtml(html, Len(html), p.arena);
    const Node* script = FindTag(p.doc, "script");
    Check(script != nullptr, "bs52.script-present");
    Check(RawTextIs(script, "var a = '</scripture>'; var b = 1;"), "bs52.scripture-is-raw-text");
    const Node* after = FindElById(p.doc, "after");
    Check(after != nullptr && script != nullptr && after->parent == script->parent, "bs52.p-after-script-is-a-sibling");

    // Each real delimiter still closes: whitespace, '/', and '>' (any case).
    struct Form
    {
        const char* html;
        const char* tag;
    };
    const Form forms[] = {{"<script>a</script >", "script"},
                          {"<script>a</script/>", "script"},
                          {"<style>a</STYLE>", "style"},
                          {"<script>a</script\n>", "script"}};
    for (const Form& f : forms)
    {
        Page q(64u * 1024u);
        q.doc = ParseHtml(f.html, Len(f.html), q.arena);
        Check(RawTextIs(FindTag(q.doc, f.tag), "a"), "bs52.delimited-close-tag-still-closes");
    }
}

// ---------------------------------------------------------------- PNG helpers
void PutU32(std::vector<u8>& v, u32 x)
{
    v.push_back(static_cast<u8>(x >> 24));
    v.push_back(static_cast<u8>(x >> 16));
    v.push_back(static_cast<u8>(x >> 8));
    v.push_back(static_cast<u8>(x));
}

void PutU16(std::vector<u8>& v, u32 x)
{
    v.push_back(static_cast<u8>(x >> 8));
    v.push_back(static_cast<u8>(x));
}

void PutChunk(std::vector<u8>& png, const char* type, const std::vector<u8>& data)
{
    PutU32(png, static_cast<u32>(data.size()));
    std::vector<u8> crcIn(type, type + 4);
    crcIn.insert(crcIn.end(), data.begin(), data.end());
    png.insert(png.end(), crcIn.begin(), crcIn.end());
    PutU32(png, util::Crc32(crcIn.data(), crcIn.size()));
}

// zlib stream holding `raw` in one stored (uncompressed) DEFLATE block.
std::vector<u8> ZlibStored(const std::vector<u8>& raw)
{
    std::vector<u8> z = {0x78, 0x01, 0x01};
    const u32 n = static_cast<u32>(raw.size());
    z.push_back(static_cast<u8>(n));
    z.push_back(static_cast<u8>(n >> 8));
    z.push_back(static_cast<u8>(~n));
    z.push_back(static_cast<u8>((~n) >> 8));
    z.insert(z.end(), raw.begin(), raw.end());
    u32 a = 1;
    u32 b = 0;
    for (u8 c : raw)
    {
        a = (a + c) % 65521u;
        b = (b + a) % 65521u;
    }
    PutU32(z, (b << 16) | a);
    return z;
}

std::vector<u8> PngStart(u32 w, u32 h, u8 depth, u8 colorType)
{
    std::vector<u8> png = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    std::vector<u8> ihdr;
    PutU32(ihdr, w);
    PutU32(ihdr, h);
    ihdr.push_back(depth);
    ihdr.push_back(colorType);
    ihdr.push_back(0); // compression
    ihdr.push_back(0); // filter
    ihdr.push_back(0); // interlace
    PutChunk(png, "IHDR", ihdr);
    return png;
}

struct PngOut
{
    std::vector<u8> arenaBuf = std::vector<u8>(4u * 1024u * 1024u);
    PngArena arena{arenaBuf.data(), static_cast<u32>(arenaBuf.size())};
    PngImage img{};
};

// ---------------------------------------------------------------- BS54
// 16-bit tRNS 0x1200 marks ONLY the sample 0x1200 transparent; 0x1201
// (same high byte) stays opaque. The old high-byte compare hid both.
void TestPng16BitTrns()
{
    {
        std::vector<u8> png = PngStart(2, 1, 16, 0); // gray, 16-bit
        std::vector<u8> trns;
        PutU16(trns, 0x1200);
        PutChunk(png, "tRNS", trns);
        std::vector<u8> raw = {0}; // filter None
        PutU16(raw, 0x1201);
        PutU16(raw, 0x1200);
        PutChunk(png, "IDAT", ZlibStored(raw));
        PutChunk(png, "IEND", {});
        PngOut o;
        const bool ok = PngDecode(png.data(), static_cast<u32>(png.size()), o.arena, &o.img);
        Check(ok, "bs54.gray16.decodes");
        if (ok)
        {
            CheckEq(o.img.pixels[3], 0xFF, "bs54.gray16.0x1201-opaque");
            CheckEq(o.img.pixels[7], 0x00, "bs54.gray16.0x1200-transparent");
            CheckEq(o.img.pixels[0], 0x12, "bs54.gray16.downsample-high-byte");
        }
    }
    {
        std::vector<u8> png = PngStart(2, 1, 16, 2); // RGB, 16-bit
        std::vector<u8> trns;
        PutU16(trns, 0x1200);
        PutU16(trns, 0x3400);
        PutU16(trns, 0x5600);
        PutChunk(png, "tRNS", trns);
        std::vector<u8> raw = {0};
        PutU16(raw, 0x1200);
        PutU16(raw, 0x3400);
        PutU16(raw, 0x5601); // differs in the low byte of blue only
        PutU16(raw, 0x1200);
        PutU16(raw, 0x3400);
        PutU16(raw, 0x5600);
        PutChunk(png, "IDAT", ZlibStored(raw));
        PutChunk(png, "IEND", {});
        PngOut o;
        const bool ok = PngDecode(png.data(), static_cast<u32>(png.size()), o.arena, &o.img);
        Check(ok, "bs54.rgb16.decodes");
        if (ok)
        {
            CheckEq(o.img.pixels[3], 0xFF, "bs54.rgb16.low-byte-mismatch-opaque");
            CheckEq(o.img.pixels[7], 0x00, "bs54.rgb16.exact-match-transparent");
        }
    }
    {
        // 8-bit gray keeps the low-byte rule (tRNS 0x0040 matches sample 0x40).
        std::vector<u8> png = PngStart(2, 1, 8, 0);
        std::vector<u8> trns;
        PutU16(trns, 0x0040);
        PutChunk(png, "tRNS", trns);
        std::vector<u8> raw = {0, 0x40, 0x41};
        PutChunk(png, "IDAT", ZlibStored(raw));
        PutChunk(png, "IEND", {});
        PngOut o;
        const bool ok = PngDecode(png.data(), static_cast<u32>(png.size()), o.arena, &o.img);
        Check(ok && o.img.pixels[3] == 0x00 && o.img.pixels[7] == 0xFF, "bs54.gray8.low-byte-rule-unchanged");
    }
}

// ---------------------------------------------------------------- BS55
std::vector<u8> Fctl(u32 seq, u32 w, u32 h)
{
    std::vector<u8> d;
    PutU32(d, seq);
    PutU32(d, w);
    PutU32(d, h);
    PutU32(d, 0);   // x
    PutU32(d, 0);   // y
    PutU16(d, 1);   // delay num
    PutU16(d, 10);  // delay den
    d.push_back(0); // dispose none
    d.push_back(0); // blend source
    return d;
}

std::vector<u8> Rgb8Frame(u32 w, u32 h, u8 r, u8 g, u8 b)
{
    std::vector<u8> raw;
    for (u32 y = 0; y < h; ++y)
    {
        raw.push_back(0);
        for (u32 x = 0; x < w; ++x)
        {
            raw.push_back(r);
            raw.push_back(g);
            raw.push_back(b);
        }
    }
    return ZlibStored(raw);
}

// fcTL, tEXt, IDAT (default image = frame 0) and fcTL, tEXt, fdAT (frame 1):
// an ancillary chunk between a frame's fcTL and its data is legal.
void TestApngAncillaryBetweenFctlAndData()
{
    const std::vector<u8> text = {'C', 'o', 'm', 'm', 'e', 'n', 't', 0, 'h', 'i'};
    std::vector<u8> png = PngStart(2, 2, 8, 2);
    std::vector<u8> actl;
    PutU32(actl, 2); // frames
    PutU32(actl, 0); // loop forever
    PutChunk(png, "acTL", actl);
    PutChunk(png, "fcTL", Fctl(0, 2, 2));
    PutChunk(png, "tEXt", text);
    PutChunk(png, "IDAT", Rgb8Frame(2, 2, 0xFF, 0x00, 0x00));
    PutChunk(png, "fcTL", Fctl(1, 2, 2));
    PutChunk(png, "tEXt", text);
    std::vector<u8> fdat;
    PutU32(fdat, 2);
    const std::vector<u8> z1 = Rgb8Frame(2, 2, 0x00, 0xFF, 0x00);
    fdat.insert(fdat.end(), z1.begin(), z1.end());
    PutChunk(png, "fdAT", fdat);
    PutChunk(png, "IEND", {});

    Check(PngIsApng(png.data(), static_cast<u32>(png.size())), "bs55.is-apng");
    PngOut o;
    static ApngAnimation anim;
    const bool ok = PngDecodeApng(png.data(), static_cast<u32>(png.size()), o.arena, &anim);
    Check(ok, "bs55.apng-with-ancillary-after-fctl-decodes");
    if (ok)
    {
        CheckEq(anim.frameCount, 2, "bs55.two-frames");
        Check(anim.frames[0].pixels != nullptr && anim.frames[0].pixels[0] == 0xFF && anim.frames[0].pixels[1] == 0,
              "bs55.frame0-red");
        Check(anim.frames[1].pixels != nullptr && anim.frames[1].pixels[0] == 0 && anim.frames[1].pixels[1] == 0xFF,
              "bs55.frame1-green");
    }
}

// ---------------------------------------------------------------- US8
// `position: fixed; bottom: 0` resolves against the viewport height the
// caller passes; the width-only overload keeps the 600 px default.
void TestViewportHeightReachesLayout()
{
    const char* html = "<body><div id=foot></div></body>";
    const char* css = "#foot { position: fixed; bottom: 0; left: 0; width: 50px; height: 20px; background: #ff0000; }";
    {
        Page p(512u * 1024u);
        p.Load(html, css, 400u, 900u);
        const DisplayItem* f = p.Fill("foot");
        Check(f != nullptr, "us8.fixed-footer-present");
        if (f != nullptr)
        {
            CheckEq(f->rect.y, 880, "us8.fixed-bottom0-at-real-viewport-bottom");
        }
    }
    {
        Page p(512u * 1024u);
        p.Load(html, css, 400u, 0u);
        const DisplayItem* f = p.Fill("foot");
        Check(f != nullptr && f->rect.y == 580, "us8.width-only-overload-keeps-600-default");
    }
}

// ---------------------------------------------------------------- US7
constexpr u32 kCanvasW = 200;
constexpr u32 kCanvasH = 300;

// Paint `p` at `scrollY` into a white canvas; return the RGB at (x, y).
u32 PixelAt(const Page& p, i32 scrollY, u32 x, u32 y)
{
    static u8 canvas[kCanvasW * kCanvasH * 4];
    std::memset(canvas, 0xFF, sizeof(canvas));
    PaintMetrics pm{};
    PaintToCanvas(*p.dl, canvas, kCanvasW, kCanvasH, scrollY, pm, nullptr, nullptr);
    const u8* px = canvas + (y * kCanvasW + x) * 4u;
    return (static_cast<u32>(px[0]) << 16) | (static_cast<u32>(px[1]) << 8) | px[2];
}

void TestFixedHeaderStaysInView()
{
    Page p(1024u * 1024u);
    p.Load("<body><div id=hdr></div><div id=tall></div></body>",
           "#hdr { position: fixed; top: 0; left: 0; width: 100px; height: 20px; background: #ff0000; }"
           "#tall { height: 3000px; background: #0000ff; }",
           kCanvasW, kCanvasH);
    const DisplayItem* h = p.Fill("hdr");
    Check(h != nullptr && h->scroll.pin == ScrollPin::Fixed, "us7.fixed-header-pinned-fixed");
    CheckEq(PixelAt(p, 0, 5, 5), 0xFF0000, "us7.fixed-header-visible-at-scroll0");
    CheckEq(PixelAt(p, 500, 5, 5), 0xFF0000, "us7.fixed-header-visible-at-scroll500");
    CheckEq(PixelAt(p, 500, 150, 5), 0x0000FF, "us7.page-body-scrolls-under-fixed-header");
}

void TestStickyBoxSticksWithinItsContainer()
{
    // Unbounded containing block (body has auto height): sticks at top: 0.
    {
        Page p(1024u * 1024u);
        p.Load("<body><div id=pad></div><div id=stk></div><div id=tall></div></body>",
               "#pad { height: 100px; }"
               "#stk { position: sticky; top: 0; width: 100px; height: 20px; background: #00ff00; }"
               "#tall { height: 3000px; }",
               kCanvasW, kCanvasH);
        const DisplayItem* s = p.Fill("stk");
        Check(s != nullptr && s->scroll.pin == ScrollPin::Sticky, "us7.sticky-pinned-sticky");
        if (s != nullptr)
        {
            CheckEq(s->rect.y, 100, "us7.sticky-rect-is-scroll0-position");
        }
        CheckEq(PixelAt(p, 0, 5, 105), 0x00FF00, "us7.sticky-in-flow-at-scroll0");
        CheckEq(PixelAt(p, 50, 5, 55), 0x00FF00, "us7.sticky-scrolls-before-threshold");
        CheckEq(PixelAt(p, 500, 5, 5), 0x00FF00, "us7.sticky-stuck-at-top-at-scroll500");
    }
    // Containing block 300px tall at y=100: the box travels to y=380 at most
    // (reached at scrollY 380), then scrolls away with its container.
    {
        Page p(1024u * 1024u);
        p.Load("<body><div id=pad></div><div id=box><div id=stk2></div></div><div id=tall></div></body>",
               "#pad { height: 100px; }"
               "#box { height: 300px; }"
               "#stk2 { position: sticky; top: 0; width: 100px; height: 20px; background: #00ff00; }"
               "#tall { height: 3000px; }",
               kCanvasW, kCanvasH);
        CheckEq(PixelAt(p, 200, 5, 5), 0x00FF00, "us7.sticky-stuck-inside-container");
        CheckEq(PixelAt(p, 390, 5, 5), 0x00FF00, "us7.sticky-at-container-bottom-top-edge");
        CheckEq(PixelAt(p, 390, 5, 15), 0xFFFFFF, "us7.sticky-stops-at-container-bottom");
        CheckEq(PixelAt(p, 500, 5, 5), 0xFFFFFF, "us7.sticky-leaves-with-its-container");
    }
    // Inside an overflow:hidden ancestor the scrollport is that ancestor,
    // which never scrolls here: the box scrolls with the page.
    {
        Page p(1024u * 1024u);
        p.Load("<body><div id=clip><div id=stk3></div></div><div id=tall></div></body>",
               "#clip { overflow: hidden; height: 200px; }"
               "#stk3 { position: sticky; top: 0; width: 100px; height: 20px; background: #00ff00; }"
               "#tall { height: 3000px; }",
               kCanvasW, kCanvasH);
        const DisplayItem* s = p.Fill("stk3");
        Check(s != nullptr && s->scroll.pin == ScrollPin::Document, "us7.sticky-under-clip-scrolls-with-page");
    }
}

void TestScrollAnchorDyMath()
{
    ScrollAnchor doc{};
    CheckEq(ScrollAnchorDy(doc, 700), 0, "us7.anchor.document-zero");
    ScrollAnchor fx{};
    fx.pin = ScrollPin::Fixed;
    CheckEq(ScrollAnchorDy(fx, 700), 700, "us7.anchor.fixed-cancels-scroll");
    ScrollAnchor st{};
    st.pin = ScrollPin::Sticky;
    st.bias = -100;
    st.minDy = 0;
    st.maxDy = 280;
    CheckEq(ScrollAnchorDy(st, 0), 0, "us7.anchor.sticky-zero-at-scroll0");
    CheckEq(ScrollAnchorDy(st, 150), 50, "us7.anchor.sticky-follows-past-threshold");
    CheckEq(ScrollAnchorDy(st, 5000), 280, "us7.anchor.sticky-clamped-to-max");
}

// ---------------------------------------------------------------- BS39
// browser.cpp is not host-linkable (window system, scheduler); assert the
// two DOM walks it runs on every relayout no longer recurse per DOM level.
std::string FunctionBody(const std::string& src, const char* signature)
{
    const size_t at = src.find(signature);
    if (at == std::string::npos)
    {
        return std::string();
    }
    const size_t open = src.find("\n{\n", at);
    const size_t close = src.find("\n}\n", open);
    if (open == std::string::npos || close == std::string::npos)
    {
        return std::string();
    }
    return src.substr(open, close - open);
}

void TestBrowserDomWalksAreIterative()
{
    const std::string path = std::string(DUETOS_SOURCE_DIR) + "/kernel/apps/browser.cpp";
    FILE* f = std::fopen(path.c_str(), "rb");
    Check(f != nullptr, "bs39.browser-source-readable");
    if (f == nullptr)
    {
        return;
    }
    std::string src;
    char chunk[4096];
    size_t n = 0;
    while ((n = std::fread(chunk, 1, sizeof(chunk), f)) > 0)
    {
        src.append(chunk, n);
    }
    std::fclose(f);
    const std::string gather = FunctionBody(src, "\nu32 GatherStyles(");
    const std::string scripts = FunctionBody(src, "\nvoid RunScripts(");
    Check(!gather.empty(), "bs39.gather-styles-found");
    Check(!scripts.empty(), "bs39.run-scripts-found");
    Check(gather.find("GatherStyles(") == std::string::npos, "bs39.gather-styles-not-recursive");
    Check(scripts.find("RunScripts(") == std::string::npos, "bs39.run-scripts-not-recursive");
    Check(gather.find("Arena::kMaxNodes") != std::string::npos, "bs39.gather-styles-walk-bounded");
    Check(scripts.find("Arena::kMaxNodes") != std::string::npos, "bs39.run-scripts-walk-bounded");
}

} // namespace

int main()
{
    TestCascadeManyMatchingRules();
    TestCascadeOrderDoesNotBleedIntoSpecificity();
    TestRawTextCloseNeedsDelimiter();
    TestPng16BitTrns();
    TestApngAncillaryBetweenFctlAndData();
    TestViewportHeightReachesLayout();
    TestFixedHeaderStaysInView();
    TestStickyBoxSticksWithinItsContainer();
    TestScrollAnchorDyMath();
    TestBrowserDomWalksAreIterative();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_render_h8] %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("[test_web_render_h8] PASS (cascade width/order, raw-text close, PNG tRNS16/APNG, fixed/sticky "
                "scroll anchors, viewport height, iterative DOM walks)\n");
    return 0;
}
