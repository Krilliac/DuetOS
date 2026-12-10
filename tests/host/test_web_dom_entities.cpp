/*
 * Hosted unit test for the kernel/web GAP closures in the HTML/DOM layer:
 *   1. entities.cpp -- complete WHATWG named-character-reference table
 *      (binary search, two-code-point names, legacy no-semicolon prefix
 *      matching, C1 numeric remap, small-buffer refusal).
 *   2. html.cpp -- entity decoding in text that EXPANDS (&nGt;), and in
 *      attribute values (with the HTML5 legacy '&name=' exception).
 *   3. js_dom.cpp -- innerHTML getter escaping (& < > " nbsp, raw-text
 *      elements verbatim), exact round-trip, and no 4 KiB truncation on
 *      either the getter or the setter.
 *   4. The boot HtmlDomSelfTest / JsDomSelfTest batteries.
 */

#include <cstdio>
#include <cstdlib>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/css.h"
#include "web/dom.h"
#include "web/html.h"
#include "web/js/engine.h"
#include "web/js_dom.h"
#include "web/entities.h"
#include "web/priv_binding.h"

int g_failures = 0;

// Minimal host stubs for kernel-only symbols referenced by html.cpp / js_dom.cpp / builtins.cpp.
namespace duetos::arch
{
void SerialWrite(const char* s)
{
    if (!s)
        return;
    for (u32 i = 0; s[i] != '\0'; ++i)
    {
        if (s[i] == 'F' && s[i + 1] == 'A' && s[i + 2] == 'I' && s[i + 3] == 'L')
        {
            std::fprintf(stderr, "SELFTEST FAIL: %s\n", s);
            ++g_failures;
            break;
        }
    }
}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64)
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

void Check(bool cond, const char* name, const char* detail = "")
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL: %s (%s)\n", name, detail);
        ++g_failures;
    }
}


alignas(16) u8 g_dom[512 * 1024];

struct EntCase
{
    const char* ref;
    const char* utf8;
};

void TestEntityTable()
{
    static const EntCase cases[] = {
        {"&amp;", "\x26"},
        {"&lt;", "\x3c"},
        {"&gt;", "\x3e"},
        {"&quot;", "\x22"},
        {"&apos;", "\x27"},
        {"&nbsp;", "\xc2\xa0"},
        {"&copy;", "\xc2\xa9"},
        {"&hellip;", "\xe2\x80\xa6"},
        {"&rarr;", "\xe2\x86\x92"},
        {"&larr;", "\xe2\x86\x90"},
        {"&check;", "\xe2\x9c\x93"},
        {"&hearts;", "\xe2\x99\xa5"},
        {"&nGt;", "\xe2\x89\xab\xe2\x83\x92"},
        {"&nLt;", "\xe2\x89\xaa\xe2\x83\x92"},
        {"&NotEqualTilde;", "\xe2\x89\x82\xcc\xb8"},
        {"&fjlig;", "\x66\x6a"},
        {"&CounterClockwiseContourIntegral;", "\xe2\x88\xb3"},
        {"&Aacute;", "\xc3\x81"},
        {"&zwnj;", "\xe2\x80\x8c"},
        {"&AElig;", "\xc3\x86"},
        {"&alpha;", "\xce\xb1"},
        {"&Omega;", "\xce\xa9"},
        {"&infin;", "\xe2\x88\x9e"},
        {"&ThickSpace;", "\xe2\x81\x9f\xe2\x80\x8a"},
        {"&bne;", "\x3d\xe2\x83\xa5"},
    };
    for (const EntCase& c : cases)
    {
        char out[8] = {};
        u32 consumed = 0;
        const u32 n = DecodeEntity(c.ref, static_cast<u32>(core::StrLen(c.ref)), out, sizeof(out), &consumed);
        const u32 want = static_cast<u32>(core::StrLen(c.utf8));
        bool ok = (n == want) && (consumed == core::StrLen(c.ref));
        for (u32 i = 0; ok && i < want; ++i)
            ok = (out[i] == c.utf8[i]);
        Check(ok, "named entity", c.ref);
    }

    char out[8] = {};
    u32 consumed = 99;
    // Unknown names and a bare '&' stay literal.
    Check(DecodeEntity("&bogusname;", 11, out, sizeof(out), &consumed) == 0 && consumed == 0, "unknown name literal");
    Check(DecodeEntity("& b", 3, out, sizeof(out), &consumed) == 0 && consumed == 0, "bare ampersand literal");
    // Case matters: &Aacute; and &aacute; differ, &AMP is legacy, &Amp is nothing.
    Check(DecodeEntity("&aacute;", 8, out, sizeof(out), &consumed) == 2 && out[0] == '\xc3' && out[1] == '\xa1',
          "aacute");
    Check(DecodeEntity("&Amp;", 5, out, sizeof(out), &consumed) == 0, "Amp is not a name");
    // Legacy names work without ';' ...
    Check(DecodeEntity("&copy 2024", 10, out, sizeof(out), &consumed) == 2 && consumed == 5, "legacy copy no semi");
    Check(DecodeEntity("&amp", 4, out, sizeof(out), &consumed) == 1 && out[0] == '&' && consumed == 4,
          "legacy amp at end of input");
    // ... as the longest legacy PREFIX of the name run: "&notit;" is U+00AC + "it;".
    Check(DecodeEntity("&notit;", 7, out, sizeof(out), &consumed) == 2 && out[0] == '\xc2' && out[1] == '\xac' &&
              consumed == 4,
          "legacy prefix not");
    // ... but "&notin;" is its own (longer) name: U+2209.
    Check(DecodeEntity("&notin;", 7, out, sizeof(out), &consumed) == 3 && consumed == 7, "notin full name wins");
    // Non-legacy names REQUIRE the ';'.
    Check(DecodeEntity("&hellip ", 8, out, sizeof(out), &consumed) == 0 && consumed == 0, "hellip needs semi");
    Check(DecodeEntity("&rarr", 5, out, sizeof(out), &consumed) == 0, "rarr needs semi");
    // Numeric: decimal, hex, C1 remap (&#150; is an en dash, &#x80; the euro sign), undefined C1 unchanged.
    Check(DecodeEntity("&#65;", 5, out, sizeof(out), &consumed) == 1 && out[0] == 'A' && consumed == 5, "dec");
    Check(DecodeEntity("&#x42;", 6, out, sizeof(out), &consumed) == 1 && out[0] == 'B', "hex");
    Check(DecodeEntity("&#150;", 6, out, sizeof(out), &consumed) == 3 && out[0] == '\xe2' && out[1] == '\x80' &&
              out[2] == '\x93',
          "C1 remap 150 -> U+2013");
    Check(DecodeEntity("&#x80;", 6, out, sizeof(out), &consumed) == 3 && out[0] == '\xe2' && out[1] == '\x82' &&
              out[2] == '\xac',
          "C1 remap 0x80 -> U+20AC");
    Check(DecodeEntity("&#x81;", 6, out, sizeof(out), &consumed) == 2 && out[0] == '\xc2' && out[1] == '\x81',
          "C1 0x81 unchanged");
    Check(DecodeEntity("&#160;", 6, out, sizeof(out), &consumed) == 2 && out[0] == '\xc2' && out[1] == '\xa0',
          "160 not remapped");
    // A buffer too small for a two-code-point expansion refuses (literal), never truncates.
    char small[4] = {};
    Check(DecodeEntity("&nGt;", 5, small, sizeof(small), &consumed) == 0 && consumed == 0, "small buffer refuses");
}

Node* FindById(Node* n, const char* id)
{
    for (Node* c = n->firstChild; c; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Element)
        {
            const char* cid = c->GetAttr("id");
            if (cid && core::StrEqual(cid, id))
                return c;
            if (Node* hit = FindById(c, id))
                return hit;
        }
    }
    return nullptr;
}

void TestHtmlDecoding()
{
    Arena dom(g_dom, sizeof(g_dom));
    const char* html = "<body>"
                       "<p id='grow'>&nGt;&nGt;&nGt;&nLt;</p>"
                       "<p id='mix'>a &lt; b &amp;&amp; c &NotEqualTilde; d &bogus; &amp</p>"
                       "<a id='l1' href=\"/s?a=1&amp;b=2\" title='say &quot;hi&quot; &copy; &#65;'>x</a>"
                       "<a id='l2' href='/s?a=1&copy=2&reg;&lt=3&gt'>y</a>"
                       "<a id='l3' href=/u?x&amp;y>z</a>"
                       "</body>";
    Node* doc = ParseHtml(html, static_cast<u32>(core::StrLen(html)), dom);
    Check(doc != nullptr, "parse");
    if (!doc)
        return;
    // Text whose decoded form is LONGER than its source (5 bytes -> 6, four times) is not truncated.
    Node* grow = FindById(doc, "grow");
    Check(grow && grow->firstChild && grow->firstChild->text &&
              core::StrEqual(
                  grow->firstChild->text,
                  "\xe2\x89\xab\xe2\x83\x92\xe2\x89\xab\xe2\x83\x92\xe2\x89\xab\xe2\x83\x92\xe2\x89\xaa\xe2\x83\x92"),
          "expanding text refs", grow && grow->firstChild && grow->firstChild->text ? grow->firstChild->text : "");
    Node* mix = FindById(doc, "mix");
    Check(mix && mix->firstChild && mix->firstChild->text &&
              core::StrEqual(mix->firstChild->text, "a < b && c \xe2\x89\x82\xcc\xb8 d &bogus; &"),
          "mixed text refs", mix && mix->firstChild && mix->firstChild->text ? mix->firstChild->text : "");
    // Attribute values are decoded.
    Node* l1 = FindById(doc, "l1");
    Check(l1 && core::StrEqual(l1->GetAttr("href"), "/s?a=1&b=2"), "attr &amp;", l1 ? l1->GetAttr("href") : "");
    Check(l1 && core::StrEqual(l1->GetAttr("title"), "say \"hi\" \xc2\xa9 A"), "attr quot/copy/numeric",
          l1 ? l1->GetAttr("title") : "");
    // HTML5 attribute exception: a ';'-less legacy name followed by '=' or an
    // alphanumeric stays literal ("&copy=2", "&lt=3"); with ';' ("&reg;") or
    // at the end of the value ("&gt") it decodes.
    Node* l2 = FindById(doc, "l2");
    Check(l2 && core::StrEqual(l2->GetAttr("href"), "/s?a=1&copy=2\xc2\xae&lt=3>"), "attr legacy exception",
          l2 ? l2->GetAttr("href") : "");
    Node* l3 = FindById(doc, "l3");
    Check(l3 && core::StrEqual(l3->GetAttr("href"), "/u?x&y"), "unquoted attr decoded", l3 ? l3->GetAttr("href") : "");
}

void RunDom(const char* name, const char* html, const char* script, const char* want)
{
    Arena dom(g_dom, sizeof(g_dom));
    Node* doc = ParseHtml(html, static_cast<u32>(core::StrLen(html)), dom);
    if (!doc)
    {
        Check(false, name, "parse failed");
        return;
    }
    static char console[16384];
    console[0] = '\0';
    JsDomResult r = JsRunOnDocument(doc, script, static_cast<u32>(core::StrLen(script)), dom, console, sizeof(console));
    if (!r.status)
    {
        Check(false, name, "script error");
        return;
    }
    Check(core::StrEqual(console, want), name, console);
}

void TestInnerHtml()
{
    // Text: & < > are re-encoded, quotes are not; attribute values: & and " are, < > are not.
    RunDom("escape text", "<body><div id='box'>a &lt; b &amp; c &gt; d \"q\"</div></body>",
           "console.log(document.getElementById('box').innerHTML);", "a &lt; b &amp; c &gt; d \"q\"\n");
    RunDom("escape attr",
           "<body><div id='box'><a href='/s?a=1&amp;b=2' title='say &quot;hi&quot; &lt;now&gt;'>x</a></div></body>",
           "console.log(document.getElementById('box').innerHTML);",
           "<a href=\"/s?a=1&amp;b=2\" title=\"say &quot;hi&quot; <now>\">x</a>\n");
    // U+00A0 serializes as &nbsp; in both text and attributes.
    RunDom("escape nbsp", "<body><div id='box'><i title='a&nbsp;b'>c&nbsp;d</i></div></body>",
           "console.log(document.getElementById('box').innerHTML);", "<i title=\"a&nbsp;b\">c&nbsp;d</i>\n");
    // Values set from script (never seen by the parser) are escaped too.
    RunDom("escape setAttribute/textContent", "<body><div id='box'><b id='t'>x</b></div></body>",
           "var t = document.getElementById('t'); t.setAttribute('title', 'a\"b&c'); t.textContent = '1 < 2 & 3';"
           "console.log(document.getElementById('box').innerHTML);",
           "<b id=\"t\" title=\"a&quot;b&amp;c\">1 &lt; 2 &amp; 3</b>\n");
    // Raw-text elements keep their content verbatim.
    RunDom("raw text verbatim", "<body><div id='box'><style>a > b { c: \"&\" }</style></div></body>",
           "console.log(document.getElementById('box').innerHTML);", "<style>a > b { c: \"&\" }</style>\n");
    // Round trip: get -> set -> get is a fixed point, and the reparsed tree holds the decoded values.
    RunDom("round trip",
           "<body><div id='box'><a href='?x=1&amp;y=\"2\"' title='&lt;t&gt;'>R&amp;D &lt;b&gt; &nbsp;</a></div>"
           "<div id='dst'></div></body>",
           "var a = document.getElementById('box').innerHTML; var d = document.getElementById('dst');"
           "d.innerHTML = a; var b = d.innerHTML;"
           "console.log((a === b) + '|' + d.firstChild.getAttribute('href') + '|' + d.firstChild.getAttribute('title')"
           " + '|' + d.firstChild.textContent.indexOf('R&D <b>'));",
           "true|?x=1&y=\"2\"|<t>|0\n");
    // No 4 KiB cap: an ~8 KiB assignment survives the setter and the getter intact.
    RunDom("long innerHTML", "<body><div id='box'></div></body>",
           "var pad = 'abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwx"
           "yz0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789';"
           "var rows = []; for (var i = 0; i < 40; i++) { rows.push('<p>' + (10 + i) + pad + '</p>'); }"
           "var s = rows.join(''); var box = document.getElementById('box'); box.innerHTML = s;"
           "var back = box.innerHTML;"
           "console.log(s.length + '|' + back.length + '|' + (back === s) + '|' + "
           "document.getElementsByTagName('p').length + '|' + box.lastChild.textContent.substring(0, 5));",
           "7560|7560|true|40|49abc\n");
    // Non-string values still stringify.
    RunDom("innerHTML number", "<body><div id='box'>old</div></body>",
           "var box = document.getElementById('box'); box.innerHTML = 42; console.log(box.innerHTML);", "42\n");
}

} // namespace

int main()
{
    TestEntityTable();
    TestHtmlDecoding();
    TestInnerHtml();
    HtmlDomSelfTest();
    JsDomSelfTest();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_dom_entities] FAILED (%d failure(s))\n", g_failures);
        return 1;
    }
    std::printf("[test_web_dom_entities] PASS\n");
    return 0;
}
