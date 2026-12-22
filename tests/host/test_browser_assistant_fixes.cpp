// Behaviour tests for the browser Assistant, omnibox routing and start page
// (review items BA-2..BA-13, BA-15, BA-16).
//
// Covers:
//   - kernel/apps/browser/assistant_heuristic.cpp
//   - kernel/apps/browser/omnibox_classify.h
//   - kernel/apps/browser/start_page.cpp
//   - kernel/apps/browser/dock_surface.cpp (chip geometry)

#include "apps/browser/assistant_backend.h"
#include "apps/browser/dock_surface.h"
#include "apps/browser/omnibox_classify.h"
#include "apps/browser/start_page.h"
#include "host_test_helper.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace
{

using namespace duetos::apps::browser;
using duetos::u32;

constexpr const char* kDocsUrl = "https://github.com/Krilliac/DuetOS/blob/main/wiki/Home.md";

bool Has(const char* hay, const char* needle)
{
    return std::strstr(hay, needle) != nullptr;
}

// Print the offending input and reply, so a failure names its case.
void ExpectHas(const char* what, const char* reply, const char* needle, bool wanted)
{
    if (Has(reply, needle) != wanted)
    {
        std::fprintf(stderr, "FAIL: [%s] %s \"%s\" in reply:\n%s\n", what, wanted ? "missing" : "unexpected", needle,
                     reply);
        ++::duetos_host_test::failure_count();
    }
}

AssistantPageContext LoadedPage(const char* html, const char* url = "https://host.example/dir/page.html")
{
    AssistantPageContext ctx{};
    ctx.url = url;
    ctx.title = "tab title";
    ctx.html = html;
    ctx.htmlLen = static_cast<u32>(std::strlen(html));
    ctx.status = "[S] HTTP 200";
    ctx.statusCode = 200u;
    ctx.onStartPage = false;
    ctx.renderReady = true;
    ctx.isHttps = true;
    return ctx;
}

std::string Ask(const char* q, const AssistantPageContext& ctx)
{
    char out[kAssistantMsgTextCap] = {};
    EXPECT_TRUE(AssistantRespondWithContext(q, ctx, out, sizeof(out)));
    return out;
}

// BA-2: raw-text content is scanned for its own end tag only.
void TestRawTextElements()
{
    struct Case
    {
        const char* html;
        const char* wanted;
        const char* unwanted;
    };
    static constexpr Case kCases[] = {
        {"<script>for(i=0;i<n;i++)f()</script><body><h1>Hi</h1><p>Visible words here</p></body>", "Visible words here",
         "for(i=0"},
        {"<script>var s='<!--';</script><p>After the comment opener</p>", "After the comment opener", "var s"},
        {"<style>a::before{content:'<x'}</style><p>styled text</p>", "styled text", "content:"},
        {"<textarea><p>typed draft</textarea><p>after the area</p>", "after the area", "typed draft"},
        {"<script>a='</scripture>';hidden_call()</script><p>shown text</p>", "shown text", "hidden_call"},
        {"<title>A <b> B</title><p>body text</p>", "Title: A <b> B", "Title: A B"},
        {"<p>1 < 2 and done</p>", "1 < 2 and done", "(Page has no visible body text.)"},
        {"<svg/><p>after an empty svg</p>", "after an empty svg", "(Page has no visible body text.)"},
        {"<template><script>x='</template>'</script></template><p>past template</p>", "past template", "x='"},
        {"<a title=\"a>b\" href=\"/x\">quoted gt</a><p>tail</p>", "quoted gt tail", "b\""},
    };
    for (const Case& c : kCases)
    {
        const std::string r = Ask("summarize", LoadedPage(c.html));
        ExpectHas(c.html, r.c_str(), c.wanted, true);
        ExpectHas(c.html, r.c_str(), c.unwanted, false);
    }
}

// BA-3 + BA-7: one typed value, checked arithmetic, output form from the final value.
void TestExpressionValues()
{
    struct Case
    {
        const char* q;
        const char* wanted;
        const char* unwanted;
    };
    static constexpr Case kCases[] = {
        {"1+7/2", "4.5", "3.5"},
        {"10-5/2", "7.5", "2.5 ("},
        {"7/2*2", "= 7", "quot"},
        {"(10/4)*4", "= 10", "quot"},
        {"10 / 3", "rem 1", "overflow"},
        {"7/2<<1", "whole numbers", "quot"},
        {"(7/2)&1", "whole numbers", "quot"},
        {"1/2+1/2", "= 1", "."},
        {"4<<62", "overflow", "= 0"},
        {"-8>>1", "-4", "9,223"},
        {"1 << 64", "overflow", "= 0"},
        {"9223372036854775807 + 1", "overflow", "= -"},
        {"99999999999999999999 + 1", "overflow", "On-device"},
        {"1/0 + 2", "division by zero", "On-device"},
        {"20000000000000000 s to ms", "overflow", "1,553"},
        {"9999999999999999999 C to F", "overflow", " F ="},
        {"20000000000000000000 ms to s", "overflow", "On-device"},
        {"17179869184 GiB", "overflow", "bytes"},
        {"18446744073709551.9 KiB", "overflow", "bytes"},
    };
    const AssistantPageContext ctx{};
    for (const Case& c : kCases)
    {
        const std::string r = Ask(c.q, ctx);
        ExpectHas(c.q, r.c_str(), c.wanted, true);
        ExpectHas(c.q, r.c_str(), c.unwanted, false);
    }
}

// Every line in `lines` must be classified as `kind`.
template <std::size_t N> void ExpectRoutes(const char* const (&lines)[N], OmniboxIntentKind kind, const char* wanted)
{
    for (const char* s : lines)
    {
        if (OmniboxClassifyInput(s) != kind)
        {
            std::fprintf(stderr, "FAIL: \"%s\" must %s\n", s, wanted);
            ++::duetos_host_test::failure_count();
        }
    }
}

// BA-4 / T8: only a whole expression or conversion with an operator leaves the search path.
void TestOmniboxRouting()
{
    static constexpr const char* kSearches[] = {
        "c++ 20",     "f-16",        "b-52",       "2026-12-21",      "24/7",      "9/11",
        "10-20",      "555-1234",    "x86",        "0x80070005",      "rtx 4090",  "c-130 plane",
        "256 KiB",    "ask reddit",  "-5",         "shell commands",  "1920x1080", "1/2/2026",
        "what is 5g", "@ask reddit", "0xc000007b", "+1-800-555-1234",
    };
    ExpectRoutes(kSearches, OmniboxIntentKind::WebSearch, "be a web search");
    // A temperature needs a unit and nothing after it: these name places and things.
    static constexpr const char* kNotTemperatures[] = {
        "100 f in california", "72 f in chicago",           "20 c in france", "50 f to cancel",
        "100 c to f major",    "100 c to fahrenheit scale", "5 c in f sharp",
    };
    ExpectRoutes(kNotTemperatures, OmniboxIntentKind::WebSearch, "be a web search");
    // Two years, the earlier one first, are a range to look up, spaced or not.
    static constexpr const char* kYearRanges[] = {"2020 - 2024", "1990 - 2024", "1999 -2001"};
    ExpectRoutes(kYearRanges, OmniboxIntentKind::WebSearch, "be a web search");
    // A date stays a date when it is typed with spaces (R3-3).
    static constexpr const char* kSpacedDates[] = {
        "2024 - 12 - 25", "2024 / 12 / 25", "25 / 12 / 2024", "12 / 25 / 2024", "2024 -12 -25", "1 - 2 - 2026?",
    };
    ExpectRoutes(kSpacedDates, OmniboxIntentKind::WebSearch, "be a web search");

    static constexpr const char* kAssistant[] = {
        "12*34",       "(16+8)*4",         "12 - 5",     "1 << 8",  "0xFF + 1",    "100 / 4",
        "0xFF in dec", "256 KiB in bytes", "100 C to F", "= 100/4", "? summarize", "ask duetos shortcuts",
        "ask 12*34",   "@ask list links",
    };
    ExpectRoutes(kAssistant, OmniboxIntentKind::Assistant, "reach the assistant");
    // The whole line is a temperature conversion.
    static constexpr const char* kTemperatures[] = {"72 f in c", "100 C to F?", "100 c to fahrenheit",
                                                    "-40 f to celsius "};
    ExpectRoutes(kTemperatures, OmniboxIntentKind::Assistant, "reach the assistant");
    // The later year first is a sum (an age), and so are other four-digit numbers.
    static constexpr const char* kSums[] = {
        "2024 - 1990",
        "2020 - 20",
        "5000 - 6000",
        "2020 + 2024",
        // Three numbers that are no date: two signs, no such month and day, no year.
        "2024 - 12 / 25",
        "2024 - 40 - 25",
        "2024 - 25 - 25",
        "2024 - 0 - 5",
        "100 - 12 - 25",
        "24 / 4 / 2",
        "2024 - 12 - 25 - 1",
    };
    ExpectRoutes(kSums, OmniboxIntentKind::Assistant, "reach the assistant");
}

// BA-4: a line that only starts like a temperature gets no made-up conversion.
void TestTemperatureNeedsWholeLine()
{
    const AssistantPageContext ctx{};
    ExpectHas("place", Ask("100 f in california", ctx).c_str(), "37.8", false);
    ExpectHas("word", Ask("50 f to cancel", ctx).c_str(), "10 C", false);
    ExpectHas("unit", Ask("100 f in c", ctx).c_str(), "100 F = 37.8 C", true);
    ExpectHas("name", Ask("100 c to fahrenheit?", ctx).c_str(), "100 C = 212 F", true);
    ExpectHas("name", Ask("convert -40 f to celsius", ctx).c_str(), "-40 F = -40 C", true);
}

// BA-5: a cut page is reported as cut, without naming a cap that is not the fetch cap.
void TestTruncatedSummary()
{
    AssistantPageContext ctx = LoadedPage("<p>some text</p>");
    ctx.truncated = true;
    const std::string r = Ask("summarize", ctx);
    ExpectHas("truncated", r.c_str(), "truncated", true);
    ExpectHas("truncated", r.c_str(), "64 KiB", false);
}

// BA-6: the diagnosis follows the failure the browser reported, not a word inside it.
void TestErrorDiagnosis()
{
    struct Case
    {
        const char* status;
        u32 code;
        const char* wanted;
        const char* unwanted;
    };
    static constexpr Case kCases[] = {
        {"DNS resolve failed: nope.example", 0u, "NXDOMAIN", "handshake"},
        {"TCP connect failed: dns.example.com", 0u, "TCP", "NXDOMAIN"},
        {"HTTP error: connection reset or timed out", 0u, "reset", "handshake"},
        {"HTTP error: too many redirects", 0u, "redirect", "Connection closed"},
        {"TLS cert error: certificate not trusted", 0u, "certificate", "NXDOMAIN"},
        {"TLS failed: handshake error", 0u, "TLS", "NXDOMAIN"},
        {"Page too complex or large to render", 200u, "could not lay it out", "Connection closed"},
        {"Stopped", 200u, "stopped", "Connection closed"},
        {"OOM (heap exhausted)", 0u, "memory", "Connection closed"},
        {"Bad URL", 0u, "Malformed URL", "Connection closed"},
    };
    for (const Case& c : kCases)
    {
        AssistantPageContext ctx{};
        ctx.url = "https://tls-dns-connect.example/";
        ctx.status = c.status;
        ctx.statusCode = c.code;
        ctx.onStartPage = false;
        ctx.lastFetchFailed = true;
        const std::string r = Ask("explain error", ctx);
        // Skip the two echo lines (URL and status) and judge the explanation.
        const std::size_t cause = r.find("\nCause: ");
        EXPECT_TRUE(cause != std::string::npos);
        const std::string tail = (cause == std::string::npos) ? r : r.substr(cause);
        ExpectHas(c.status, tail.c_str(), c.wanted, true);
        ExpectHas(c.status, tail.c_str(), c.unwanted, false);
    }
}

// BA-8: however long the transcript, the newest reply's last line can be laid out.
void TestNewestLineReachable()
{
    static AssistantSession sess{};
    sess.Scrub();
    std::string big;
    while (big.size() < 620u)
        big += "several short words ";
    for (u32 i = 0u; i < kAssistantMaxMessages; ++i)
        sess.AppendMessage(AssistantMsgRole::AssistantLocal, big.c_str());

    static AssistantVisualLine lines[kAssistantMaxVisualLines];
    const u32 total = sess.BuildVisualLines(22u, lines, kAssistantMaxVisualLines);
    EXPECT_TRUE(total > kAssistantMaxVisualLines);
    const u32 last = sess.messageCount - 1u;
    const u32 lastLen = sess.messages[last].len;
    bool reached = false;
    for (u32 i = 0u; i < kAssistantMaxVisualLines; ++i)
    {
        if (lines[i].msgIndex == last && lines[i].isHeader == 0u && lines[i].startOff + lines[i].len + 1u >= lastLen)
            reached = true;
    }
    EXPECT_TRUE(reached);
}

// BA-9: listed links are resolved like the page resolves them.
void TestLinkResolution()
{
    static constexpr const char* kHtml = "<a href=\"mailto:a@b.example\">mail</a>"
                                         "<a href=\"tel:123\">call</a>"
                                         "<a href=\"?page=2\">next</a>"
                                         "<a href=\"s?a=1&amp;b=2\">amp</a>"
                                         "<a href=\"../up.html\">up</a>"
                                         "<a href=\"sub/x.html#frag\">sub</a>";
    const std::string r = Ask("list links", LoadedPage(kHtml, "https://host.example/dir/page.html?old=1"));
    ExpectHas("links", r.c_str(), "mail", false);
    ExpectHas("links", r.c_str(), "tel:", false);
    ExpectHas("links", r.c_str(), "[next] https://host.example/dir/page.html?page=2", true);
    ExpectHas("links", r.c_str(), "[amp] https://host.example/dir/s?a=1&b=2", true);
    ExpectHas("links", r.c_str(), "[up] https://host.example/up.html", true);
    ExpectHas("links", r.c_str(), "[sub] https://host.example/dir/sub/x.html", true);
    ExpectHas("links", r.c_str(), "#frag", false);
}

// BA-10: UTF-8 text is text, never dropped and never split.
void TestUtf8Page()
{
    // Cyrillic "privet mir", two CJK ideographs, "cafe" with a raw Latin-1 byte and an entity.
    const std::string cyr = Ask("summarize", LoadedPage("<p>\xD0\x9F\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82 "
                                                        "\xD0\xBC\xD0\xB8\xD1\x80</p>"));
    ExpectHas("cyrillic", cyr.c_str(), "2 words", true);
    ExpectHas("cyrillic", cyr.c_str(), "\xD0\x9F\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82 \xD0\xBC\xD0\xB8\xD1\x80",
              true);
    const std::string cjk = Ask("summarize", LoadedPage("<p>\xE6\x97\xA5\xE6\x9C\xAC</p>"));
    ExpectHas("cjk", cjk.c_str(), "2 words", true);
    ExpectHas("cjk", cjk.c_str(), "\xE6\x97\xA5\xE6\x9C\xAC", true);
    const std::string latin = Ask("summarize", LoadedPage("<p>caf\xE9 &#233;t&#xE9;</p>"));
    ExpectHas("latin1", latin.c_str(), "caf\xC3\xA9 \xC3\xA9t\xC3\xA9", true);

    static AssistantSession sess{};
    sess.Scrub();
    std::string msg;
    for (u32 i = 0u; i < 40u; ++i)
        msg += "\xD0\xB8";
    sess.AppendMessage(AssistantMsgRole::AssistantLocal, msg.c_str());
    AssistantVisualLine lines[32] = {};
    const u32 total = sess.BuildVisualLines(7u, lines, 32u);
    EXPECT_EQ(total, 7u); // header + ceil(40 / 7)
    for (u32 i = 1u; i < total && i < 32u; ++i)
    {
        EXPECT_EQ(lines[i].startOff % 2u, 0u);
        EXPECT_EQ(lines[i].len % 2u, 0u);
    }

    // A reply that hits the message cap ends on a code point boundary.
    std::string longMsg;
    while (longMsg.size() < 2u * kAssistantMsgTextCap)
        longMsg += "\xE6\x97\xA5";
    sess.Scrub();
    sess.AppendMessage(AssistantMsgRole::AssistantLocal, longMsg.c_str());
    EXPECT_EQ(sess.messages[0].len % 3u, 0u);
}

// BA-11 / BA-12 / BA-16: with a remote model configured only the question leaves,
// unless the user asks for the page with "@page ".
void TestRemotePrivacy()
{
    static constexpr const char* kHtml = "<title>Account Overview</title><p>balance 42 coins</p>";
    AssistantPageContext ctx = LoadedPage(kHtml, "https://bank.example/acct?token=SECRET#frag");
    ctx.remoteConfigured = true;

    char prompt[640] = {};
    AssistantBuildRemotePromptWithContext("what does this page teach?", ctx, prompt, sizeof(prompt));
    ExpectHas("question only", prompt, "what does this page teach?", true);
    ExpectHas("question only", prompt, "bank.example", false);
    ExpectHas("question only", prompt, "Account Overview", false);
    ExpectHas("question only", prompt, "balance", false);

    AssistantBuildRemotePromptWithContext("@page what does this teach?", ctx, prompt, sizeof(prompt));
    ExpectHas("@page", prompt, "what does this teach?", true);
    ExpectHas("@page", prompt, "bank.example/acct", true);
    ExpectHas("@page", prompt, "Account Overview", true);
    ExpectHas("@page", prompt, "balance 42", true);
    ExpectHas("@page", prompt, "SECRET", false);
    ExpectHas("@page", prompt, "frag", false);

    // The question survives a URL that alone would fill the prompt.
    std::string longUrl = "https://bank.example/";
    longUrl.append(600u, 'a');
    AssistantPageContext longCtx = ctx;
    longCtx.url = longUrl.c_str();
    AssistantBuildRemotePromptWithContext("@page is the question kept whole?", longCtx, prompt, sizeof(prompt));
    ExpectHas("long url", prompt, "is the question kept whole?", true);

    for (const char* local : {"duetos shortcuts", "browser shortcuts", "shell commands", "summarize page", "list links",
                              "page status", "explain error", "0xFF", "help"})
    {
        if (!AssistantIsDeterministicLocalIntent(local))
        {
            std::fprintf(stderr, "FAIL: \"%s\" must stay on the device\n", local);
            ++::duetos_host_test::failure_count();
        }
    }

    static AssistantSession sess{};
    sess.Scrub();
    char nav[256] = {};
    char remote[640] = {};
    EXPECT_EQ(static_cast<u32>(sess.SubmitPrompt("summarize page", ctx, nav, sizeof(nav), remote, sizeof(remote))),
              static_cast<u32>(AssistantSubmitKind::HandledLocal));
    ExpectHas("local summary", sess.messages[sess.messageCount - 1u].text, "Account Overview", true);

    // A remote failure falls back to an answer about the page the user was on.
    EXPECT_EQ(static_cast<u32>(sess.SubmitPrompt("@page summarize", ctx, nav, sizeof(nav), remote, sizeof(remote))),
              static_cast<u32>(AssistantSubmitKind::DispatchRemote));
    sess.CommitRemoteReply(nullptr, false);
    ExpectHas("fallback", sess.messages[sess.messageCount - 1u].text, "Account Overview", true);
    ExpectHas("fallback", sess.messages[sess.messageCount - 1u].text, "Start Page", false);
}

// BA-12: the fixed texts do not promise what remote mode does not keep.
void TestTruthfulText()
{
    AssistantPageContext ctx{};
    ctx.remoteConfigured = true;
    const std::string help = Ask("help", ctx);
    ExpectHas("remote help", help.c_str(), "zero external data", false);
    ExpectHas("remote help", help.c_str(), "@page", true);
    const std::string unknown = Ask("who won the game tonight", ctx);
    ExpectHas("remote catch-all", unknown.c_str(), "no cloud", false);

    static AssistantSession sess{};
    sess.Scrub();
    sess.EnsureWelcome();
    ExpectHas("welcome", sess.messages[0].text, "no cloud calls", false);
    ExpectHas("welcome", sess.messages[0].text, "@page", true);
}

// BA-13: every chip label fits its chip in the default 640 px window.
void TestChipLabelsFit()
{
    const Rect client{0U, 64U, 636U, 380U};
    DockSurface ask;
    ask.SummonWithSize(client, kAssistantFloatWidthPct, kAssistantFloatHeightPct, kAssistantFloatMinW,
                       kAssistantFloatMinH);
    const Rect surf = ask.SurfaceRect(client);
    AssistantPageContext start{};
    AssistantPageContext loaded{};
    loaded.onStartPage = false;
    AssistantPageContext failed{};
    failed.onStartPage = false;
    failed.lastFetchFailed = true;
    for (const AssistantPageContext& ctx : {start, loaded, failed})
    {
        for (u32 i = 0U; i < kAssistantChipCount; ++i)
        {
            const Rect cr = AssistantChipRect(surf, i);
            const u32 maxChars = (cr.w > 8U) ? (cr.w - 8U) / 8U : 0U;
            const char* label = AssistantChipLabel(i, ctx);
            if (std::strlen(label) > maxChars)
            {
                std::fprintf(stderr, "FAIL: dock chip \"%s\" needs more than %u cells\n", label, maxChars);
                ++::duetos_host_test::failure_count();
            }
        }
    }
    StartPage sp;
    sp.InitDefault();
    const Rect content{0U, 0U, 636U, 380U};
    for (u32 i = 0U; i < kStartQuickChipCount; ++i)
    {
        const Rect qc = sp.QuickChipRect(i, content);
        const u32 maxChars = (qc.w > 8U) ? (qc.w - 8U) / 8U : 0U;
        const char* label = StartPage::QuickChipLabel(i);
        if (std::strlen(label) > maxChars)
        {
            std::fprintf(stderr, "FAIL: start chip \"%s\" needs more than %u cells\n", label, maxChars);
            ++::duetos_host_test::failure_count();
        }
    }
}

// BA-15: each pin goes where its label says.
void TestPinDestinations()
{
    StartPage sp;
    sp.InitDefault();
    EXPECT_STREQ(sp.tiles[0].url, "duet://welcome");
    EXPECT_STREQ(sp.tiles[1].url, kDocsUrl);
    const AssistantPageContext ctx{};
    const std::string docs = Ask("open docs", ctx);
    const std::string wantDocs = std::string("navigate:") + kDocsUrl;
    EXPECT_STREQ(docs.c_str(), wantDocs.c_str());
    const std::string home = Ask("open home", ctx);
    EXPECT_STREQ(home.c_str(), "navigate:duet://welcome");
    const std::string pins = Ask("list links", ctx);
    ExpectHas("pins", pins.c_str(), "duckduckgo", false);
    ExpectHas("pins", pins.c_str(), kDocsUrl, true);
}

// Review F4: at a narrow window the row of tiles was drawn across the right
// border. Every tile that is shown lies inside the content rectangle, a click
// lands on the tile under it, and a tile that is not shown cannot be clicked.
void TestStartTilesStayInsideANarrowWindow()
{
    StartPage sp;
    sp.InitDefault();
    u32 outside = 0;   // shown tiles that leave the content rectangle
    u32 firstBadW = 0; // the first width that happened at
    u32 misrouted = 0; // clicks on a shown tile that did not reach it
    u32 ghostHits = 0; // clicks that reached a tile that is not shown
    u32 crowded = 0;   // slivers and overlaps
    const u32 heights[] = {100U, 200U, 420U};
    for (u32 h : heights)
    {
        for (u32 w = 0U; w <= 420U; ++w)
        {
            const Rect content{40U, 96U, w, h};
            Rect prev{0U, 0U, 0U, 0U};
            for (u32 i = 0; i < sp.tileCount; ++i)
            {
                const Rect t = sp.TileRect(i, content);
                if (t.w == 0U || t.h == 0U)
                {
                    const StartHit none = sp.HitTest(content, t.x, t.y);
                    ghostHits += (none.kind == StartHitKind::Tile && none.index == i) ? 1U : 0U;
                    continue;
                }
                const bool inside = t.x >= content.x && t.y >= content.y && t.x + t.w <= content.x + content.w &&
                                    t.y + t.h <= content.y + content.h;
                if (!inside && outside++ == 0U)
                    firstBadW = w;
                const StartHit hit = sp.HitTest(content, t.x + t.w / 2U, t.y + t.h / 2U);
                misrouted += (hit.kind == StartHitKind::Tile && hit.index == i) ? 0U : 1U;
                crowded += (t.w < 40U || (prev.w != 0U && prev.x + prev.w > t.x)) ? 1U : 0U;
                prev = t;
            }
        }
    }
    if (outside != 0U)
        std::fprintf(stderr, "a tile first leaves the content area at width %u\n", firstBadW);
    EXPECT_EQ(outside, 0U);
    EXPECT_EQ(misrouted, 0U);
    EXPECT_EQ(ghostHits, 0U);
    EXPECT_EQ(crowded, 0U);

    // Room for all of them: nothing shrinks, moves or disappears.
    const Rect wide{0U, 0U, 640U, 400U};
    for (u32 i = 0; i < sp.tileCount; ++i)
    {
        EXPECT_EQ(sp.TileRect(i, wide).w, kTileW);
    }
    EXPECT_EQ(sp.TileRect(0U, wide).x, 153U);
    EXPECT_EQ(sp.TileRect(1U, wide).x, 222U);
}

} // namespace

int main()
{
    TestRawTextElements();
    TestOmniboxRouting();
    TestTemperatureNeedsWholeLine();
    TestTruncatedSummary();
    TestErrorDiagnosis();
    TestNewestLineReachable();
    TestLinkResolution();
    TestUtf8Page();
    TestRemotePrivacy();
    TestTruthfulText();
    TestChipLabelsFit();
    TestPinDestinations();
    TestStartTilesStayInsideANarrowWindow();
    // Last: without the fix this one stops the run on a signed overflow under UBSan.
    TestExpressionValues();
    return ::duetos_host_test::finish_main("browser_assistant_fixes");
}
