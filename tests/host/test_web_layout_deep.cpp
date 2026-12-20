/*
 * Hosted test for the layout depth guard: a DOM chain nested past
 * kWebMaxWalkDepth (reachable via JS appendChild; the HTML parser caps open
 * elements at 256) is rendered as flattened plain text instead of vanishing,
 * and DisplayList::flattenedSubtrees reports it. A shallow chain is untouched.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <pthread.h>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "web/css.h"
#include "web/display_list.h"
#include "web/dom.h"
#include "web/html.h"
#include "web/layout.h"
#include "web/stack_guard.h"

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
alignas(16) u8 g_buf[2 * 1024 * 1024];

void Check(bool cond, const char* what)
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++g_failures;
    }
}

// Build html>body>(depth nested divs)>text `leafText` by hand and lay it out.
DisplayList* LayoutChain(Arena& arena, u32 depth, const char* leafText, Node** outBody,
                         const char* css = "html,body{margin:0} div{margin:0}", const char* const* tags = nullptr,
                         u32 nTags = 0)
{
    const char* shell = "<html><body></body></html>";
    Node* doc = ParseHtml(shell, static_cast<u32>(std::strlen(shell)), arena);
    Node* body = doc->FirstChildByTag("html")->FirstChildByTag("body");
    *outBody = body;
    Node* parent = body;
    for (u32 i = 0; i < depth; ++i)
    {
        Node* d = arena.AllocNode();
        if (d == nullptr)
            return nullptr;
        d->kind = NodeKind::Element;
        d->tag = nTags != 0 ? tags[i % nTags] : "div";
        d->parent = parent;
        if (parent->lastChild != nullptr)
            parent->lastChild->nextSibling = d;
        else
            parent->firstChild = d;
        parent->lastChild = d;
        parent = d;
    }
    Node* t = arena.AllocNode();
    if (t == nullptr)
        return nullptr;
    t->kind = NodeKind::Text;
    t->text = leafText;
    t->parent = parent;
    parent->firstChild = t;
    parent->lastChild = t;

    StyleSheet sheet;
    AppendUserAgentStyles(sheet, arena);
    ParseStyleSheet(sheet, css, static_cast<u32>(std::strlen(css)), false, arena);
    StyleMap map = ComputeStyles(doc, sheet, arena);
    TextMetrics tm;
    return LayoutDocument(doc, map, 400, tm, arena);
}

const DisplayItem* FindRun(const DisplayList& dl, const char* text)
{
    const usize n = std::strlen(text);
    for (u32 i = 0; i < dl.count; ++i)
    {
        const DisplayItem& it = dl.items[i];
        if (it.cmd == DisplayCmd::TextRun && it.text != nullptr && it.textLen >= n &&
            std::memcmp(it.text, text, n) == 0)
            return &it;
    }
    return nullptr;
}
} // namespace

// The chains below recurse kWebMaxWalkDepth levels deep (the host has no kernel
// stack arena, so the depth cap is the only guard). Under ASan the flex/grid/
// table frames are large, so the walk runs on a thread with a big lazily
// committed stack instead of the 8 MiB main stack.
int RunAll()
{
    {
        Arena arena(g_buf, sizeof(g_buf));
        Node* body = nullptr;
        DisplayList* dl = LayoutChain(arena, 20, "SHALLOW", &body);
        Check(dl != nullptr, "shallow layout returns a list");
        if (dl != nullptr)
        {
            Check(FindRun(*dl, "SHALLOW") != nullptr, "shallow text is laid out");
            Check(dl->flattenedSubtrees == 0, "shallow page flattens nothing");
        }
    }
    {
        Arena arena(g_buf, sizeof(g_buf));
        Node* body = nullptr;
        DisplayList* dl = LayoutChain(arena, kWebMaxWalkDepth + 8, "DEEPTEXT", &body);
        Check(dl != nullptr, "deep layout returns a list");
        if (dl != nullptr)
        {
            const DisplayItem* run = FindRun(*dl, "DEEPTEXT");
            Check(run != nullptr, "deep text is not silently dropped");
            if (run != nullptr)
            {
                Check(run->node != nullptr, "flattened run carries a node back-reference");
                Check(run->node != nullptr && run->node->kind == NodeKind::Element,
                      "back-reference is the parent element");
            }
            Check(dl->flattenedSubtrees == 1, "exactly one subtree was flattened");
        }
    }
    // Every container kind that has its own depth guard must flatten (not drop)
    // a subtree nested past kWebMaxWalkDepth: flex, grid and table chains.
    {
        const char* kCss[] = {"html,body{margin:0} div{margin:0;display:flex}",
                              "html,body{margin:0} div{margin:0;display:grid}",
                              "html,body{margin:0} table,tr,td{margin:0;padding:0}"};
        // 3 * (kWebMaxWalkDepth + 8) levels (one table per three, so the table depth
        // counter still passes the cap): the last element is a <td>, so the leaf text sits in a cell.
        static const char* const kTableTags[] = {"table", "tr", "td"};
        const char* kName[] = {"flex", "grid", "table"};
        for (u32 k = 0; k < 3; ++k)
        {
            Arena arena(g_buf, sizeof(g_buf));
            Node* body = nullptr;
            DisplayList* dl =
                LayoutChain(arena, k == 2 ? 3 * (kWebMaxWalkDepth + 8) : kWebMaxWalkDepth + 8, "CONTAINERTEXT", &body,
                            kCss[k], k == 2 ? kTableTags : nullptr, k == 2 ? 3u : 0u);
            char msg[96];
            std::snprintf(msg, sizeof(msg), "%s chain: layout returns a list", kName[k]);
            Check(dl != nullptr, msg);
            if (dl == nullptr)
                continue;
            std::fprintf(stderr, "[%s] items=%u flattened=%u\n", kName[k], dl->count, dl->flattenedSubtrees);
            for (u32 i = 0; i < dl->count && i < 12; ++i)
            {
                const DisplayItem& di = dl->items[i];
                std::fprintf(stderr, "  item %u cmd=%d len=%u x=%d y=%d w=%d h=%d\n", i, static_cast<int>(di.cmd),
                             di.textLen, di.rect.x, di.rect.y, di.rect.w, di.rect.h);
            }
            std::snprintf(msg, sizeof(msg), "%s chain: deep text is not silently dropped", kName[k]);
            Check(FindRun(*dl, "CONTAINERTEXT") != nullptr, msg);
            std::snprintf(msg, sizeof(msg), "%s chain: flattenedSubtrees counted", kName[k]);
            Check(dl->flattenedSubtrees > 0, msg);
        }
    }
    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_web_layout_deep] FAILED (%d)\n", g_failures);
        return 1;
    }
    std::printf("[test_web_layout_deep] PASS\n");
    return 0;
}

namespace
{
void* ThreadMain(void* out)
{
    *static_cast<int*>(out) = RunAll();
    return nullptr;
}
} // namespace

int main()
{
    int rc = 1;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, static_cast<std::size_t>(1024) * 1024 * 1024);
    pthread_t th;
    if (pthread_create(&th, &attr, ThreadMain, &rc) != 0)
    {
        std::fprintf(stderr, "[test_web_layout_deep] pthread_create failed\n");
        return 1;
    }
    pthread_join(th, nullptr);
    pthread_attr_destroy(&attr);
    return rc;
}
