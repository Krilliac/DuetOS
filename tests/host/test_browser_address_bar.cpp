// What the Browser's address bar shows, and where Enter, Esc, Back, Reload and
// copy take it (review F1, F2, F5, F6 and the two orchestrator findings on
// 9b4c0f123). The functions under test are the real ones, cut out of
// kernel/apps/browser.cpp by tests/host/CMakeLists.txt; this file supplies the
// state they run on and stands in for the fetch worker.

#include "apps/browser/key_route.h"
#include "apps/browser/omnibox_classify.h"
#include "apps/browser/page_source.h"
#include "apps/browser/tab_strip.h"
#include "apps/text_edit_core.h"
#include "host_test_helper.h"

#if __has_include("apps/browser/url_origin.h")
#include "apps/browser/url_origin.h"
#else
// RED: no helper yet; the log lines print the whole address.
namespace duetos::apps::browser
{
inline void UrlOriginForLog(const char* url, char* out, duetos::u32 cap)
{
    duetos::u32 i = 0;
    for (; i + 1 < cap && url[i] != '\0'; ++i)
        out[i] = url[i];
    out[i] = '\0';
}
} // namespace duetos::apps::browser
#endif

#include <cstdlib>
#include <cstring>
#include <string>

namespace
{
std::string g_clipText;
bool g_clipUntrusted = false;
} // namespace

namespace duetos::drivers::video
{
void WindowClipboardSetText(const char* text)
{
    g_clipText = text;
    g_clipUntrusted = false;
}

void WindowClipboardSetTextUntrusted(const char* text)
{
    g_clipText = text;
    g_clipUntrusted = true;
}

duetos::u32 WindowClipboardGetText(char* buf, duetos::u32 cap)
{
    duetos::u32 n = 0;
    for (; n + 1 < cap && n < g_clipText.size(); ++n)
        buf[n] = g_clipText[n];
    if (cap > 0)
        buf[n] = '\0';
    return n;
}
} // namespace duetos::drivers::video

namespace duetos::apps::browser
{
using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// The Assistant's routing has its own tests; here only "= ..." goes to it.
bool OmniboxShouldRouteToAssistant(const char* typed)
{
    return typed[0] == '=';
}

constexpr u32 kUrlCap = 256;
constexpr u32 kStatusCap = 128;
constexpr u32 kHistoryCap = 32;
constexpr u32 kAssistantInputMax = 192;
constexpr u32 kTabStripH = 30;
constexpr u32 kToolbarH = 30;
constexpr u32 kUrlBarH = 0;
constexpr u32 kStatusRowH = 0;

enum class Mode : u8
{
    View = 0,
    UrlEdit = 1,
    History = 2,
    Bookmarks = 3,
    AssistantEdit = 4,
};

struct State
{
    Mode mode;
    char url[kUrlCap];
    u32 url_len;
    char fetch_url[kUrlCap];
    char status[kStatusCap];
    char history[kHistoryCap][kUrlCap];
    u32 history_count;
    u32 history_idx;
    bool history_replay;
    bool fetch_in_flight;
    bool stop_requested;
    bool last_fetch_failed;
    i32 scroll_y;
};

void* TestAlloc(u64 bytes)
{
    return std::malloc(bytes);
}

void TestFree(void* p)
{
    std::free(p);
}

State g_state{};
TabStrip g_tabs;
PageStore g_pages(TestAlloc, TestFree);
duetos::apps::LineEdit g_url_edit{};
char g_url_before_edit[kUrlCap] = {}; // read by the functions as they were at the RED commit
char g_queued_nav[kUrlCap] = {};

// What the stand-ins saw.
u32 g_fetchStarts = 0;
std::string g_lastFetch;
u32 g_welcomeRenders = 0;
std::string g_assistantQuestion;

struct FakeAssistantSession
{
    bool FeedChar(char) { return true; }
};
FakeAssistantSession g_assist_session;

u32 ActiveTabHandleId()
{
    const u32 tid = g_tabs.ActiveTabId();
    return (tid != 0u) ? tid : 1u;
}

#include "ab_str_len.inc"
#include "ab_str_eqi.inc"
#include "ab_str_copy_cap.inc"

void StatusSet(const char* msg)
{
    StrCopyCap(g_state.status, kStatusCap, msg);
}

void DeriveTabTitleFromUrl(const char* url, char* out, u32 cap)
{
    StrCopyCap(out, cap, url);
}

TabAccent AccentForUrl(const char*)
{
    return TabAccent::Native;
}

bool BrowserClientRect(u32*, u32*, u32*, u32*)
{
    return false;
}

u32 PrivRibbonH()
{
    return 0;
}

void SummonAssistantPanel(const Rect&)
{
    g_state.mode = Mode::AssistantEdit;
}

void SubmitAssistantAction(const char* question)
{
    g_assistantQuestion = (question != nullptr) ? question : "";
}

void StartFetch(const char* url);
void SyncActiveTabFromState(const char* title_override = nullptr);

// Before the fix these did not exist: nothing was queued, and the bar had no
// address of its own to go back to. The real ones (below) win when present.
template <typename... None> bool StartQueuedNavigationLocked(None...)
{
    return false;
}

#include "ab_active_tab_address.inc"
#include "ab_set_mode.inc"
#include "ab_url_bar.inc"
#include "ab_url_bar_commit.inc"
#include "ab_enter_url_edit.inc"

// The welcome page is rendered from a built-in document; what matters here is
// the address it leaves behind.
void RenderWelcomePage()
{
    g_pages.SetUrl(ActiveTabHandleId(), "duet://welcome");
    StrCopyCap(g_state.url, kUrlCap, "duet://welcome");
    g_state.url_len = StrLen(g_state.url);
    g_state.mode = Mode::View;
    ++g_welcomeRenders;
}

#include "ab_sync_active_tab.inc"
#include "ab_forget_queued.inc"
#include "ab_navigate_to.inc"
#include "ab_queue_navigation.inc"
#include "ab_start_queued.inc"
#include "ab_nav_back_forward.inc"
#include "ab_reload.inc"
#include "ab_submit_url_bar.inc"
#include "ab_cancel_url_bar.inc"
#include "ab_url_bar_copy.inc"
#include "ab_url_bar_paste.inc"
#include "ab_run_key_route.inc"

// StartFetch's gate and token as they are, around the lines of the real one
// that decide what the bar and the tab say.
void StartFetch(const char* url)
{
    if (g_state.fetch_in_flight)
        return;
#include "ab_start_fetch_span.inc"
    g_state.stop_requested = false;
    g_state.fetch_in_flight = true;
    ++g_fetchStarts;
    g_lastFetch = g_state.fetch_url;
}

// A press on the page body while the bar may have the keyboard.
void ClickOnPage()
{
#include "ab_click_away_span.inc"
}

} // namespace duetos::apps::browser

namespace duetos::apps::browser
{

#include "ab_history_push.inc"

// ---- the fetch worker, as far as addresses go ------------------------------

// DoFetch's first locked section: the tab is now loading `url`.
void WorkerBegins()
{
    g_pages.SetUrl(ActiveTabHandleId(), g_state.fetch_url);
    g_state.last_fetch_failed = true;
}

// DoFetch's publish of a response: the real lines that commit the landed
// address, then history and the token.
void WorkerLands(const char* final_url_in, bool redirected)
{
    const u32 active_tab_id = ActiveTabHandleId();
    char url[kUrlCap];
    char final_url[kUrlCap];
    StrCopyCap(url, kUrlCap, g_state.fetch_url);
    StrCopyCap(final_url, kUrlCap, final_url_in);
    const bool is_history_replay = g_state.history_replay;
    g_state.history_replay = false;
#include "ab_landing_span.inc"
    g_state.last_fetch_failed = false;
    if (!is_history_replay)
        HistoryPush(effective_url);
    g_state.fetch_in_flight = false;
}

// The worker gave up (DNS, TLS, ...) or honoured a stop: no page, token back.
void WorkerFailsOrStops()
{
    g_state.history_replay = false;
    g_state.fetch_in_flight = false;
}

// ---- the user ---------------------------------------------------------------

void Key(u16 key, u8 mods = 0)
{
    BrowserKeyState s;
    s.barFocused = g_state.mode == Mode::UrlEdit;
    s.loading = g_state.fetch_in_flight;
    (void)RunKeyRoute(RouteBrowserKey(s, key, mods), key, mods);
}

void Type(const char* text)
{
    for (u32 i = 0; text[i] != '\0'; ++i)
        Key(static_cast<u8>(text[i]));
}

// Open `address` in the active tab and let it land where it was asked for.
void Load(const char* address)
{
    EnterUrlEdit();
    Type(address);
    Key(duetos::drivers::input::kKeyEnter);
    WorkerBegins();
    WorkerLands("", /*redirected=*/false);
}

void ResetBrowser()
{
    g_pages.Clear();
    g_state = State{};
    g_tabs = TabStrip{};
    (void)g_tabs.AddTab("", "New Tab", TabAccent::Native);
    g_url_edit = duetos::apps::LineEdit{};
    g_url_before_edit[0] = '\0';
    g_queued_nav[0] = '\0';
    g_fetchStarts = 0;
    g_lastFetch.clear();
    g_welcomeRenders = 0;
    g_assistantQuestion.clear();
    g_clipText.clear();
    g_clipUntrusted = false;
}

const char* TabAddress()
{
    const PageSource* page = g_pages.Find(ActiveTabHandleId());
    return (page != nullptr) ? page->url : "";
}

bool WholeBarSelected()
{
    const duetos::apps::LineEdit& bar = UrlBar();
    return bar.len > 0 && bar.SelStart() == 0 && bar.SelEnd() == bar.len;
}

} // namespace duetos::apps::browser

namespace
{
using namespace duetos::apps::browser;
using duetos::drivers::input::kKeyEnter;
using duetos::drivers::input::kKeyEsc;
using duetos::drivers::input::kKeyModCtrl;

constexpr char kPageA[] = "https://a.example/first";
constexpr char kPageB[] = "https://b.example/second";

// F1 (a): the bar takes focus while a page loads, the load ends at a redirect
// target, Esc. The bar must name the page that answered, all of it selected.
void TestEscAfterARedirectShowsTheLandedAddress()
{
    ResetBrowser();
    EnterUrlEdit();
    Type("http://wikipedia.org");
    Key(kKeyEnter);
    WorkerBegins();
    EnterUrlEdit(); // Ctrl+L during the load
    WorkerLands("https://www.wikipedia.org/", /*redirected=*/true);

    EXPECT_STREQ(g_state.url, "https://www.wikipedia.org/");
    EXPECT_TRUE(WholeBarSelected());
    Key(kKeyEsc);
    EXPECT_TRUE(g_state.mode == Mode::View);
    EXPECT_STREQ(g_state.url, "https://www.wikipedia.org/");
    EXPECT_STREQ(g_tabs.tabs[0].url, "https://www.wikipedia.org/");
}

// A redirect that commits while the user types leaves the typed text alone;
// the tab still takes the landed address, and Esc shows it.
void TestTypingSurvivesARedirect()
{
    ResetBrowser();
    EnterUrlEdit();
    Type("http://wikipedia.org");
    Key(kKeyEnter);
    WorkerBegins();
    EnterUrlEdit();
    Type("exam");
    WorkerLands("https://www.wikipedia.org/", /*redirected=*/true);

    EXPECT_STREQ(g_state.url, "exam");
    EXPECT_EQ(UrlBar().caret, 4u);
    EXPECT_FALSE(UrlBar().HasSelection());
    EXPECT_STREQ(TabAddress(), "https://www.wikipedia.org/");
    EXPECT_STREQ(g_tabs.tabs[0].url, "https://www.wikipedia.org/");
    Type("ple.com");
    EXPECT_STREQ(g_state.url, "example.com");
    Key(kKeyEsc);
    EXPECT_STREQ(g_state.url, "https://www.wikipedia.org/");
}

// F1 (b): type, click the page, click the bar, Esc. Leaving the bar puts the
// page address back, so there is no typed text left to restore.
void TestTypedTextDoesNotOutliveTheEdit()
{
    ResetBrowser();
    Load("https://example.com/");
    EnterUrlEdit();
    Type("junk text");
    ClickOnPage();
    EXPECT_TRUE(g_state.mode == Mode::View);
    EXPECT_STREQ(g_state.url, "https://example.com/");
    EnterUrlEdit();
    EXPECT_TRUE(WholeBarSelected());
    Key(kKeyEsc);
    EXPECT_STREQ(g_state.url, "https://example.com/");
}

// Page B open, click into the bar, Alt+Left loads page A, Esc: the bar must
// not say B over page A. Going back ends the edit.
void TestBackWhileEditingEndsTheEdit()
{
    ResetBrowser();
    Load(kPageA);
    Load(kPageB);
    EnterUrlEdit();
    Type("half an addr");
    NavigateBackForward(/*forward=*/false);
    EXPECT_TRUE(g_state.mode == Mode::View);
    EXPECT_STREQ(g_state.url, kPageA);
    WorkerBegins();
    WorkerLands("", /*redirected=*/false);
    Key(kKeyEsc);
    EXPECT_STREQ(g_state.url, kPageA);
    EXPECT_STREQ(TabAddress(), kPageA);
}

// Esc after a failed load shows the address that failed (the tab's record has
// it from the moment the load starts), not the one before it.
void TestEscAfterAFailedLoadShowsTheFailedAddress()
{
    ResetBrowser();
    Load(kPageA);
    EnterUrlEdit();
    Type("https://nosuch.invalid/x");
    Key(kKeyEnter);
    EnterUrlEdit(); // before the worker has run at all
    Key(kKeyEsc);
    EXPECT_STREQ(g_state.url, "https://nosuch.invalid/x");
    WorkerBegins();
    WorkerFailsOrStops();
    EnterUrlEdit();
    Type("zzz");
    Key(kKeyEsc);
    EXPECT_STREQ(g_state.url, "https://nosuch.invalid/x");
}

// F2: an address entered while another page loads stops that load and starts
// as soon as its worker lets go.
void TestEnterDuringALoadGoesThereNext()
{
    ResetBrowser();
    EnterUrlEdit();
    Type("https://en.wikipedia.org/wiki/Operating_system");
    Key(kKeyEnter);
    WorkerBegins();
    EXPECT_EQ(g_fetchStarts, 1u);

    EnterUrlEdit();
    Type("example.com");
    Key(kKeyEnter);
    EXPECT_TRUE(g_state.stop_requested);
    EXPECT_TRUE(g_state.mode == Mode::View);
    EXPECT_STREQ(g_state.url, "https://example.com");
    EXPECT_EQ(g_fetchStarts, 1u); // one navigation at a time

    WorkerFailsOrStops();
    EXPECT_TRUE(StartQueuedNavigationLocked());
    EXPECT_EQ(g_fetchStarts, 2u);
    EXPECT_STREQ(g_lastFetch.c_str(), "https://example.com");
    EXPECT_STREQ(TabAddress(), "https://example.com");
    EXPECT_FALSE(g_state.stop_requested);
    EXPECT_FALSE(StartQueuedNavigationLocked()); // started once
}

// Esc (or the stop X) also forgets the address that was waiting.
void TestStopForgetsTheWaitingAddress()
{
    ResetBrowser();
    EnterUrlEdit();
    Type(kPageA);
    Key(kKeyEnter);
    WorkerBegins();
    EnterUrlEdit();
    Type("example.com");
    Key(kKeyEnter);
    Key(kKeyEsc); // bar not focused, page loading: stop
    EXPECT_TRUE(g_state.stop_requested);
    EXPECT_STREQ(g_state.url, kPageA);
    WorkerFailsOrStops();
    EXPECT_FALSE(StartQueuedNavigationLocked());
    EXPECT_EQ(g_fetchStarts, 1u);
}

// F5: "Press R to retry" on the error page. A failed load is not in the
// history, so Reload takes the address from the tab.
void TestReloadRetriesAFailedLoad()
{
    ResetBrowser();
    EnterUrlEdit();
    Type("https://nosuch.invalid/");
    Key(kKeyEnter);
    WorkerBegins();
    WorkerFailsOrStops();
    Reload();
    EXPECT_EQ(g_fetchStarts, 2u);
    EXPECT_STREQ(g_lastFetch.c_str(), "https://nosuch.invalid/");
    WorkerBegins();
    WorkerFailsOrStops();

    // With a page in the history, R still retries the failed one...
    ResetBrowser();
    Load(kPageA);
    EnterUrlEdit();
    Type("https://nosuch.invalid/");
    Key(kKeyEnter);
    WorkerBegins();
    WorkerFailsOrStops();
    Reload();
    EXPECT_STREQ(g_lastFetch.c_str(), "https://nosuch.invalid/");
    EXPECT_FALSE(g_state.history_replay); // a first visit: it joins the history when it lands
    WorkerBegins();
    WorkerLands("", /*redirected=*/false);
    EXPECT_EQ(g_state.history_count, 2u);

    // ...and a page that loaded reloads in place.
    Reload();
    EXPECT_STREQ(g_lastFetch.c_str(), "https://nosuch.invalid/");
    EXPECT_TRUE(g_state.history_replay);
    WorkerBegins();
    WorkerLands("", /*redirected=*/false);
    EXPECT_EQ(g_state.history_count, 2u);
}

// F6 and OD-25: Ctrl+C outside the bar copies the page address, and every copy
// the browser makes is marked as not typed at the local console.
void TestCopiesArePageAddressAndUntrusted()
{
    ResetBrowser();
    Load("https://example.com/");
    EnterUrlEdit();
    Type("typed, not a page");
    ClickOnPage();
    Key('c', kKeyModCtrl);
    EXPECT_STREQ(g_clipText.c_str(), "https://example.com/");
    EXPECT_TRUE(g_clipUntrusted);

    g_clipText.clear();
    g_clipUntrusted = false;
    EnterUrlEdit(); // selects the whole address
    Key('c', kKeyModCtrl);
    EXPECT_STREQ(g_clipText.c_str(), "https://example.com/");
    EXPECT_TRUE(g_clipUntrusted);

    g_clipUntrusted = false;
    Key('x', kKeyModCtrl);
    EXPECT_TRUE(g_clipUntrusted);
    EXPECT_STREQ(g_state.url, "");
}

// F3: what a log line may say about an address: scheme, host and port.
void TestLoggedAddressHasNoPathQueryOrCredentials()
{
    char out[64];
    UrlOriginForLog("https://example.com/reset/CODE123?token=SECRET#frag", out, sizeof(out));
    EXPECT_STREQ(out, "https://example.com");
    UrlOriginForLog("https://user:hunter2@host.example:8443/p", out, sizeof(out));
    EXPECT_STREQ(out, "https://host.example:8443");
    UrlOriginForLog("https://host.example?token=SECRET", out, sizeof(out));
    EXPECT_STREQ(out, "https://host.example");
    UrlOriginForLog("https://host.example#SECRET", out, sizeof(out));
    EXPECT_STREQ(out, "https://host.example");
    UrlOriginForLog("host.example:8080/a/b?c", out, sizeof(out));
    EXPECT_STREQ(out, "host.example:8080");
    UrlOriginForLog("http://[::1]:8080/x", out, sizeof(out));
    EXPECT_STREQ(out, "http://[::1]:8080");
    UrlOriginForLog("duet://welcome", out, sizeof(out));
    EXPECT_STREQ(out, "duet://welcome");
    UrlOriginForLog("", out, sizeof(out));
    EXPECT_STREQ(out, "");

    // A short buffer cuts the host; it never writes past the end.
    char tiny[12];
    std::memset(tiny, 'X', sizeof(tiny));
    UrlOriginForLog("https://example.com/secret", tiny, 8);
    EXPECT_STREQ(tiny, "https:/");
    EXPECT_EQ(tiny[8], 'X');
}

} // namespace

int main()
{
    TestEscAfterARedirectShowsTheLandedAddress();
    TestTypingSurvivesARedirect();
    TestTypedTextDoesNotOutliveTheEdit();
    TestBackWhileEditingEndsTheEdit();
    TestEscAfterAFailedLoadShowsTheFailedAddress();
    TestEnterDuringALoadGoesThereNext();
    TestStopForgetsTheWaitingAddress();
    TestReloadRetriesAFailedLoad();
    TestCopiesArePageAddressAndUntrusted();
    TestLoggedAddressHasNoPathQueryOrCredentials();
    g_pages.Clear();
    return ::duetos_host_test::finish_main("browser_address_bar");
}
