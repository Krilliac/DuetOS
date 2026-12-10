/*
 * Hosted unit test for kernel/web/html.cpp tree construction:
 * the HTML Living Standard 13.2.6.4.7 adoption agency algorithm, the list of
 * active formatting elements (reconstruct, markers, Noah's Ark clause) and
 * foster-parenting interplay. Expected trees were derived by hand-running the
 * spec algorithm (the html5lib-tests tree-construction cases of the same
 * shape), not by observing this parser's output.
 *
 * Trees are serialised as tag(children...) with text as 'text'; the builder
 * does not synthesise html/head/body so the Document's children are the
 * top-level nodes.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>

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
alignas(16) u8 g_buf[256 * 1024];

void Ser(const Node* n, char* out, unsigned cap, unsigned& pos)
{
    auto put = [&](const char* s)
    {
        while (*s != '\0' && pos + 1 < cap)
        {
            out[pos++] = *s++;
        }
    };
    for (const Node* c = n->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Text)
        {
            put("'");
            put(c->text);
            put("'");
        }
        else if (c->kind == NodeKind::Element)
        {
            put(c->tag);
            put("(");
            Ser(c, out, cap, pos);
            put(")");
        }
    }
    out[pos] = '\0';
}

void Expect(const char* html, const char* want)
{
    Arena arena(g_buf, sizeof(g_buf));
    Node* doc = ParseHtml(html, static_cast<u32>(std::strlen(html)), arena);
    char got[1024];
    unsigned pos = 0;
    got[0] = '\0';
    if (doc != nullptr)
    {
        Ser(doc, got, sizeof(got), pos);
    }
    if (std::strcmp(got, want) != 0)
    {
        std::fprintf(stderr, "FAIL: %s\n  want %s\n  got  %s\n", html, want, got);
        ++g_failures;
    }
}
} // namespace

int main()
{
    // Formatting element closed, inner formatting element left in the list.
    Expect("<b><i></b></i>", "b(i())");
    // Classic html5lib: furthest block p is re-parented out of b.
    Expect("<b>1<p>2</b>3</p>", "b('1')p(b('2')'3')");
    // Second <a> while one is active runs the adoption agency for "a".
    Expect("<a><p><a>", "a()p(a()a())");
    // <p> closed by block start; b stays in the list and is reconstructed.
    Expect("<p><b><div>x", "p(b())div(b('x'))");
    // Inner-loop clone: i is carried across the furthest block.
    Expect("<b><p><i>x</b>y</i>z", "b()p(b(i('x'))i('y')'z')");
    // Noah's Ark: only three of four identical b entries are reconstructed.
    Expect("<p><b><b><b><b></p>x", "p(b(b(b(b()))))b(b(b('x')))");
    // Different attributes are not "the same" for Noah's Ark.
    Expect("<p><b class=a><b class=b><b class=a><b class=b></p>x",
           "p(b(b(b(b()))))b(b(b(b('x'))))");
    // A marker (td) shields outer formatting from reconstruction.
    Expect("<b><table><tbody><tr><td>x</td></tr></tbody></table>y",
           "b(table(tbody(tr(td('x'))))'y')");
    // Text foster-parented before the table, inside the open b.
    Expect("<b><table>x</table>", "b('x'table())");
    // Formatting element misnested across a table cell boundary stays in the cell.
    Expect("<table><tbody><tr><td><b>a</td><td>c</td></tr></tbody></table>",
           "table(tbody(tr(td(b('a'))td('c'))))");
    // Nested <nobr> runs the adoption agency for nobr.
    Expect("<nobr>1<nobr>2", "nobr('1')nobr('2')");
    // Stray formatting end tag with nothing open is ignored.
    Expect("</b>x", "'x'");
    // No formatting involved: plain nesting is untouched.
    Expect("<div><span>a</span></div>", "div(span('a'))");

    if (g_failures != 0)
    {
        std::fprintf(stderr, "%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("web_html_adoption: all passed\n");
    return 0;
}
