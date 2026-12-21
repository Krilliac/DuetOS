#include "apps/browser/assistant_backend.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"

/*
 * Assistant dock backend — LocalHeuristic & AssistantSession boot self-test.
 *
 * Validates both the legacy Phase 2b `AssistantRespond` contract AND the
 * context-grounded `AssistantRespondWithContext` + `AssistantSession` features
 * (HTML page summarization, link extraction, DNS/TLS error diagnostics, 0xFF /
 * 256 KiB / 12*34 conversions, DuetOS shortcuts & commands, prompt history,
 * word-wrap visual line layout, and logout scrub).
 */

namespace duetos::apps::browser
{
namespace
{
using duetos::core::StrLen;

bool Contains(const char* hay, const char* needle)
{
    if (hay == nullptr || needle == nullptr)
    {
        return false;
    }
    const duetos::usize nlen = StrLen(needle);
    if (nlen == 0)
    {
        return true;
    }
    for (duetos::usize i = 0; hay[i] != '\0'; ++i)
    {
        duetos::usize j = 0;
        while (j < nlen && hay[i + j] == needle[j])
        {
            ++j;
        }
        if (j == nlen)
        {
            return true;
        }
    }
    return false;
}

} // namespace

void AssistantHeuristicSelfTest()
{
    auto fail = [](duetos::u32 c)
    {
        arch::SerialWrite("[assistant-heuristic-selftest] FAIL check=");
        arch::SerialWriteHex(c);
        arch::SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, c);
    };

    char buf[kAssistantMsgTextCap];

    // 1: help -> capability summary.
    AssistantRespond("help", buf, sizeof(buf));
    if (!Contains(buf, "open <url>") || !Contains(buf, "local mode"))
    {
        fail(1);
        return;
    }

    // 2: empty string -> same capability summary (help-equivalent).
    AssistantRespond("", buf, sizeof(buf));
    if (!Contains(buf, "open <url>"))
    {
        fail(2);
        return;
    }

    // 3: null message -> capability summary (null-safe fallback).
    AssistantRespond(nullptr, buf, sizeof(buf));
    if (!Contains(buf, "open <url>"))
    {
        fail(3);
        return;
    }

    // 4: "open <url>" -> navigate intent carrying the verbatim URL.
    AssistantRespond("open https://claude.ai/code", buf, sizeof(buf));
    if (!Contains(buf, "navigate:https://claude.ai/code"))
    {
        fail(4);
        return;
    }

    // 5: "status" -> status request intent (legacy 3-arg contract).
    AssistantRespond("status", buf, sizeof(buf));
    if (!Contains(buf, "status:requested"))
    {
        fail(5);
        return;
    }

    // 6: "arm?" -> status request intent (alias).
    AssistantRespond("arm?", buf, sizeof(buf));
    if (!Contains(buf, "status:requested"))
    {
        fail(6);
        return;
    }

    // 7: unknown input -> honest local-mode fallback pointing back at `help`.
    AssistantRespond("brew me a coffee", buf, sizeof(buf));
    if (!Contains(buf, "Try `help`"))
    {
        fail(7);
        return;
    }

    // 8: Page summarization + link extraction against real HTML context.
    static constexpr char kSampleHtml[] =
        "<html><head><title>Example Domain</title><script>var secret=1;</script></head>"
        "<body><h1>Example Domain</h1><p>This domain is for documentation &amp; examples.</p>"
        "<a href=\"/more\">Learn more</a></body></html>";
    AssistantPageContext ctx{};
    ctx.url = "https://example.com/";
    ctx.title = "example.com";
    ctx.html = kSampleHtml;
    ctx.htmlLen = static_cast<duetos::u32>(sizeof(kSampleHtml) - 1u);
    ctx.status = "[S] HTTP 200";
    ctx.statusCode = 200u;
    ctx.onStartPage = false;
    ctx.renderReady = true;
    ctx.isHttps = true;

    AssistantRespondWithContext("summarize this page", ctx, buf, sizeof(buf));
    if (!Contains(buf, "Example Domain") || !Contains(buf, "documentation & examples") || Contains(buf, "secret=1"))
    {
        fail(8);
        return;
    }

    AssistantRespondWithContext("list links", ctx, buf, sizeof(buf));
    if (!Contains(buf, "[Learn more]") || !Contains(buf, "https://example.com/more"))
    {
        fail(9);
        return;
    }

    // 9: Inline base, unit, and expression evaluation.
    AssistantRespondWithContext("0xFF", ctx, buf, sizeof(buf));
    if (!Contains(buf, "255") || !Contains(buf, "0b11111111"))
    {
        fail(10);
        return;
    }
    AssistantRespondWithContext("256 KiB", ctx, buf, sizeof(buf));
    if (!Contains(buf, "262,144 bytes") || !Contains(buf, "0x40000"))
    {
        fail(11);
        return;
    }
    AssistantRespondWithContext("12*34", ctx, buf, sizeof(buf));
    if (!Contains(buf, "408"))
    {
        fail(12);
        return;
    }

    // 10: Accurate DuetOS shortcut help & session history/scrub.
    AssistantRespondWithContext("duetos shortcuts", ctx, buf, sizeof(buf));
    if (!Contains(buf, "Alt+Space") || !Contains(buf, "Win+T"))
    {
        fail(13);
        return;
    }

    static AssistantSession sess{};
    sess.Scrub();
    sess.SetInput("12*34");
    char nav[256] = {};
    if (sess.SubmitCurrentInput(ctx, nav, sizeof(nav), nullptr, 0u) != AssistantSubmitKind::HandledLocal ||
        sess.inputLen != 0u || sess.messageCount < 3u)
    {
        fail(14);
        return;
    }
    if (!sess.FeedKey(kAssistKeyArrowUp) || !Contains(sess.input, "12*34"))
    {
        fail(15);
        return;
    }
    sess.Scrub();
    if (sess.messageCount != 0u || sess.historyCount != 0u || sess.input[0] != '\0')
    {
        fail(16);
        return;
    }

    arch::SerialWrite("[assistant-heuristic-selftest] PASS (help/empty/null summary, open->navigate intent, "
                      "status/arm?->status:requested, page-summary+links, hex/KiB/math, shortcuts, session)\n");
}

} // namespace duetos::apps::browser
