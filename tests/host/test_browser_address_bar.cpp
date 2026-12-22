// What the Browser's address bar shows, and where Enter, Esc, Back, Reload and
// copy take it (review F1, F2, F5, F6 and the two orchestrator findings on
// 9b4c0f123). The functions under test are the real ones, cut out of
// kernel/apps/browser.cpp by tests/host/CMakeLists.txt; this file supplies the
// state they run on and stands in for the fetch worker. Second review: what a
// navigation or a new tab that had to wait for a load does to the bar (R2-2,
// R2-3), BrowserTick's lines that start them (R2-5), and a worker that cannot
// be started (R2-6).

#include "apps/browser/key_route.h"
#include "apps/browser/omnibox_classify.h"
#include "apps/browser/page_source.h"
#include "apps/browser/tab_strip.h"
#include "apps/browser/url_origin.h"
#include "apps/text_edit_core.h"
#include "host_test_helper.h"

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

namespace
{
bool g_workerStartOk = true; // false: the scheduler has no task to give
duetos::u32 g_fetchStarts = 0;
std::string g_lastFetch;
duetos::u32 g_jsContextsDestroyed = 0;
} // namespace

namespace duetos::sched
{
struct TaskCreateResult
{
    bool created;
};

// Starts the navigation worker, or reports that it could not.
TaskCreateResult SchedCreate(void (*)(void*), void* arg, const char*)
{
    if (!g_workerStartOk)
        return {false};
    ++g_fetchStarts;
    g_lastFetch = static_cast<const char*>(arg);
    return {true};
}
} // namespace duetos::sched

namespace duetos::web
{
void JsDomContextDestroyForTab(duetos::u32)
{
    ++g_jsContextsDestroyed;
}
} // namespace duetos::web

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
constexpr u32 kNoLink = 0xFFFFFFFFu;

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
    // The page on screen, as far as StartFetch's failure leg clears it.
    bool render_ready;
    const void* render_dl;
    const void* page_ctx;
    const void* page_doc;
    u32 link_count;
    u32 focus_link;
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
char g_queued_nav[kUrlCap] = {};
bool g_new_tab_pending = false;
bool g_logout_teardown_pending = false;

// What the stand-ins saw.
u32 g_welcomeRenders = 0;
u32 g_tabRuntimeSaves = 0;
std::string g_savedTabAddress; // the address the last SaveActiveTabRuntime kept for its tab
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

void CompleteDeferredLogoutTeardownLocked() {}

void EnsureActiveTabVisible() {}

// The address rule of the real one: outside an edit the bar is taken to be
// the tab's address; during one the tab's record is.
void SaveActiveTabRuntime(u32 tab_id)
{
    ++g_tabRuntimeSaves;
    const PageSource* page = (g_state.mode == Mode::UrlEdit) ? g_pages.Find(tab_id) : nullptr;
    g_savedTabAddress = (g_state.mode != Mode::UrlEdit) ? g_state.url : ((page != nullptr) ? page->url : "");
}

void FetchWorker(void*) {}

void StartFetch(const char* url);
void SyncActiveTabFromState(const char* title_override = nullptr);
void BrowserNewTab();
bool OpenPendingNewTabLocked();
void ResumeUrlEdit(const char* typed, const duetos::apps::LineEdit& was);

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

// A blank tab: no page, no address, the start page shows.
void ShowBlankTab()
{
    SetMode(Mode::View);
    g_state.last_fetch_failed = false;
    g_state.render_ready = false;
    g_state.render_dl = nullptr;
    g_state.page_ctx = nullptr;
    g_state.page_doc = nullptr;
    g_state.link_count = 0;
    g_state.focus_link = kNoLink;
    g_pages.Drop(ActiveTabHandleId());
    g_state.status[0] = '\0';
    g_state.url[0] = '\0';
    g_state.url_len = 0;
}

#include "ab_sync_active_tab.inc"
#include "ab_forget_queued.inc"
#include "ab_navigate_to.inc"
#include "ab_queue_navigation.inc"
#include "ab_resume_url_edit.inc"
#include "ab_start_queued.inc"
#include "ab_open_pending_new_tab.inc"
#include "ab_nav_back_forward.inc"
#include "ab_reload.inc"
#include "ab_submit_url_bar.inc"
#include "ab_cancel_url_bar.inc"
#include "ab_url_bar_copy.inc"
#include "ab_url_bar_paste.inc"
#include "ab_run_key_route.inc"

// StartFetch's gate and token as they are, around the lines of the real one
// that decide what the bar and the tab say and the real start of the worker.
void StartFetch(const char* url)
{
    if (g_state.fetch_in_flight)
        return;
#include "ab_start_fetch_span.inc"
    g_state.stop_requested = false;
    g_state.fetch_in_flight = true;
#include "ab_start_fetch_worker_span.inc"
}

#include "ab_new_tab.inc"

// BrowserTick once the fetch token is free: the real lines that start what
// was asked for during the load.
bool Tick()
{
    if (g_state.fetch_in_flight)
        return false;
#include "ab_tick_span.inc"
    return false;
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
    g_state.render_ready = false;
    g_state.render_dl = nullptr;
    g_state.page_ctx = nullptr;
    g_state.page_doc = nullptr;
}

// DoFetch's publish of a response: the real lines that commit the landed
// address, then history and the token. `final_url_in` is the address the
// response came from (a redirect target, say); empty when none was reported.
void WorkerLands(const char* final_url_in)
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
    static const char kRenderedPage = 0;
    g_state.render_ready = true;
    g_state.render_dl = &kRenderedPage;
    g_state.page_ctx = &kRenderedPage;
    g_state.page_doc = &kRenderedPage;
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
    WorkerLands("");
}

void ResetBrowser()
{
    g_pages.Clear();
    g_state = State{};
    g_tabs = TabStrip{};
    (void)g_tabs.AddTab("", "New Tab", TabAccent::Native);
    g_url_edit = duetos::apps::LineEdit{};
    g_queued_nav[0] = '\0';
    g_new_tab_pending = false;
    g_workerStartOk = true;
    g_fetchStarts = 0;
    g_lastFetch.clear();
    g_jsContextsDestroyed = 0;
    g_tabRuntimeSaves = 0;
    g_savedTabAddress.clear();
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
    WorkerLands("https://www.wikipedia.org/");

    EXPECT_STREQ(g_state.url, "https://www.wikipedia.org/");
    EXPECT_TRUE(WholeBarSelected());
    Key(kKeyEsc);
    EXPECT_TRUE(g_state.mode == Mode::View);
    EXPECT_STREQ(g_state.url, "https://www.wikipedia.org/");
    EXPECT_STREQ(g_tabs.tabs[0].url, "https://www.wikipedia.org/");
}

// Without a redirect too, the bar ends up with the address that answered.
void TestBarShowsTheAddressThatAnswered()
{
    ResetBrowser();
    EnterUrlEdit();
    Type("example.com");
    Key(kKeyEnter);
    EXPECT_STREQ(g_state.url, "https://example.com");
    WorkerBegins();
    WorkerLands("https://example.com/");
    EXPECT_STREQ(g_state.url, "https://example.com/");
    EXPECT_STREQ(TabAddress(), "https://example.com/");
    EXPECT_STREQ(g_tabs.tabs[0].url, "https://example.com/");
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
    WorkerLands("https://www.wikipedia.org/");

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
    WorkerLands("");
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
    WorkerLands("");
    EXPECT_EQ(g_state.history_count, 2u);

    // ...and a page that loaded reloads in place.
    Reload();
    EXPECT_STREQ(g_lastFetch.c_str(), "https://nosuch.invalid/");
    EXPECT_TRUE(g_state.history_replay);
    WorkerBegins();
    WorkerLands("");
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

constexpr char kSlowPage[] = "http://10.255.255.1";

// The first load of a tab: `address` is entered and its worker has begun.
void BeginLoad(const char* address)
{
    EnterUrlEdit();
    Type(address);
    Key(kKeyEnter);
    WorkerBegins();
}

// R2-2: page A loading, Enter on B, the bar focused again and C half typed,
// then A's worker ends. B starts in the tab; the bar keeps the text, the caret
// and the keyboard, through B's start and through its landing.
void TestQueuedStartKeepsWhatIsBeingTyped()
{
    ResetBrowser();
    BeginLoad(kSlowPage);
    EnterUrlEdit();
    Type("https://b.example");
    Key(kKeyEnter);
    EnterUrlEdit();
    Type("github.c");
    WorkerFailsOrStops();

    EXPECT_TRUE(Tick());
    EXPECT_EQ(g_fetchStarts, 2u);
    EXPECT_STREQ(g_lastFetch.c_str(), "https://b.example");
    EXPECT_STREQ(TabAddress(), "https://b.example");
    EXPECT_STREQ(g_tabs.tabs[0].url, "https://b.example");
    EXPECT_TRUE(g_state.mode == Mode::UrlEdit);
    EXPECT_STREQ(g_state.url, "github.c");
    EXPECT_EQ(UrlBar().caret, 8u);
    EXPECT_FALSE(UrlBar().HasSelection());

    Type("om");
    EXPECT_STREQ(g_state.url, "github.com");
    WorkerBegins();
    WorkerLands("https://b.example/");
    EXPECT_STREQ(g_state.url, "github.com");
    EXPECT_STREQ(TabAddress(), "https://b.example/");
    Key(kKeyEsc);
    EXPECT_STREQ(g_state.url, "https://b.example/");
}

// The caret and a selection inside the typed text survive the queued start too.
void TestQueuedStartKeepsCaretAndSelection()
{
    using duetos::drivers::input::kKeyArrowLeft;
    using duetos::drivers::input::kKeyModShift;
    ResetBrowser();
    BeginLoad(kSlowPage);
    EnterUrlEdit();
    Type("https://b.example");
    Key(kKeyEnter);
    EnterUrlEdit();
    Type("github.cXom");
    Key(kKeyArrowLeft);
    Key(kKeyArrowLeft);
    Key(kKeyArrowLeft, kKeyModShift); // "X" selected
    WorkerFailsOrStops();

    EXPECT_TRUE(Tick());
    EXPECT_EQ(g_fetchStarts, 2u);
    EXPECT_TRUE(g_state.mode == Mode::UrlEdit);
    EXPECT_EQ(UrlBar().SelStart(), 8u);
    EXPECT_EQ(UrlBar().SelEnd(), 9u);
    Key(duetos::drivers::input::kKeyDelete);
    EXPECT_STREQ(g_state.url, "github.com");
}

// The bar focused again but nothing typed: it still has the keyboard when the
// queued address starts, and shows the address that answered, all selected.
void TestQueuedStartKeepsAFocusedBar()
{
    ResetBrowser();
    BeginLoad(kSlowPage);
    EnterUrlEdit();
    Type("https://b.example");
    Key(kKeyEnter);
    EnterUrlEdit(); // Ctrl+L
    WorkerFailsOrStops();

    EXPECT_TRUE(Tick());
    EXPECT_TRUE(g_state.mode == Mode::UrlEdit);
    EXPECT_STREQ(g_state.url, "https://b.example");
    EXPECT_TRUE(WholeBarSelected());
    WorkerBegins();
    WorkerLands("https://b.example/");
    EXPECT_STREQ(g_state.url, "https://b.example/");
    EXPECT_TRUE(WholeBarSelected());
}

// R2-5: BrowserTick starts the waiting address only once the token is free.
void TestTickStartsTheWaitingAddress()
{
    ResetBrowser();
    BeginLoad(kSlowPage);
    EnterUrlEdit();
    Type("example.com");
    Key(kKeyEnter);
    EXPECT_FALSE(Tick()); // the first load still owns the token
    EXPECT_EQ(g_fetchStarts, 1u);
    WorkerFailsOrStops();
    EXPECT_TRUE(Tick());
    EXPECT_EQ(g_fetchStarts, 2u);
    EXPECT_STREQ(g_lastFetch.c_str(), "https://example.com");
    EXPECT_TRUE(g_state.mode == Mode::View);
    EXPECT_STREQ(g_state.url, "https://example.com");
    EXPECT_FALSE(Tick());
}

// R2-3: Ctrl+T / '+' while a page loads. The load is stopped, the bar is the
// new tab's at once, and the tab opens with what was typed when the worker
// has let go.
void TestNewTabDuringALoadOpensWhenTheLoadEnds()
{
    ResetBrowser();
    Load(kPageA);
    BeginLoad(kSlowPage);
    BrowserNewTab();
    EXPECT_TRUE(g_state.stop_requested);
    EXPECT_TRUE(g_state.mode == Mode::UrlEdit);
    EXPECT_STREQ(g_state.url, "");
    EXPECT_TRUE(g_state.status[0] != '\0');
    EXPECT_EQ(g_tabs.count, 1u); // the worker still owns the page state

    Type("github.com");
    EXPECT_STREQ(g_state.url, "github.com");
    EXPECT_FALSE(Tick());
    EXPECT_EQ(g_tabs.count, 1u);
    WorkerFailsOrStops();

    EXPECT_TRUE(Tick());
    EXPECT_EQ(g_tabs.count, 2u);
    EXPECT_EQ(g_tabs.active, 1u);
    EXPECT_TRUE(g_state.mode == Mode::UrlEdit);
    EXPECT_STREQ(g_state.url, "github.com");
    EXPECT_EQ(UrlBar().caret, 10u);
    EXPECT_FALSE(UrlBar().HasSelection());
    EXPECT_STREQ(TabAddress(), "");
    EXPECT_STREQ(g_tabs.tabs[0].url, kSlowPage);
    EXPECT_STREQ(g_savedTabAddress.c_str(), kSlowPage); // the tab that was left keeps its own address
    EXPECT_EQ(g_fetchStarts, 2u);
    EXPECT_FALSE(Tick()); // opened once

    Key(kKeyEnter);
    EXPECT_EQ(g_fetchStarts, 3u);
    EXPECT_STREQ(g_lastFetch.c_str(), "https://github.com");
    EXPECT_STREQ(g_tabs.tabs[1].url, "https://github.com");
    EXPECT_STREQ(g_tabs.tabs[0].url, kSlowPage);
}

// Enter before the tab could open: the address is the new tab's, not the old one's.
void TestAddressEnteredForATabThatHasNotOpenedYet()
{
    ResetBrowser();
    BeginLoad(kSlowPage);
    BrowserNewTab();
    Type("example.com");
    Key(kKeyEnter);
    EXPECT_TRUE(g_state.mode == Mode::View);
    EXPECT_STREQ(g_state.url, "https://example.com");
    EXPECT_EQ(g_fetchStarts, 1u);
    WorkerFailsOrStops();

    EXPECT_TRUE(Tick());
    EXPECT_EQ(g_tabs.count, 2u);
    EXPECT_EQ(g_fetchStarts, 2u);
    EXPECT_STREQ(g_lastFetch.c_str(), "https://example.com");
    EXPECT_STREQ(g_tabs.tabs[1].url, "https://example.com");
    EXPECT_STREQ(g_tabs.tabs[0].url, kSlowPage);
    // The tab that was left is saved under its own address, not under the one
    // the bar was showing for the new tab.
    EXPECT_STREQ(g_savedTabAddress.c_str(), kSlowPage);
    EXPECT_TRUE(g_state.mode == Mode::View);
    EXPECT_STREQ(g_state.url, "https://example.com");

    // The worker let go before BrowserTick ran, and Enter came first.
    ResetBrowser();
    BeginLoad(kSlowPage);
    BrowserNewTab();
    Type("example.com");
    WorkerFailsOrStops();
    Key(kKeyEnter);
    EXPECT_EQ(g_tabs.count, 2u);
    EXPECT_EQ(g_fetchStarts, 2u);
    EXPECT_STREQ(g_tabs.tabs[1].url, "https://example.com");
    EXPECT_STREQ(g_tabs.tabs[0].url, kSlowPage);
    EXPECT_STREQ(g_savedTabAddress.c_str(), kSlowPage);
    EXPECT_TRUE(g_state.mode == Mode::View);
    WorkerBegins();
    WorkerLands("");
    EXPECT_FALSE(Tick());
    EXPECT_EQ(g_tabs.count, 2u);
}

// Asking twice opens one tab and keeps the text; Esc in that bar takes the
// request back; an address that was waiting in the old tab is dropped, as Stop
// drops it; a full tab strip says so instead of stopping the load.
void TestNewTabRequestEdges()
{
    ResetBrowser();
    BeginLoad(kSlowPage);
    BrowserNewTab();
    Type("gi");
    BrowserNewTab(); // Ctrl+T arrives as a key and as its control byte
    EXPECT_STREQ(g_state.url, "gi");
    WorkerFailsOrStops();
    EXPECT_TRUE(Tick());
    EXPECT_EQ(g_tabs.count, 2u);
    EXPECT_STREQ(g_state.url, "gi");
    EXPECT_FALSE(Tick());
    EXPECT_EQ(g_tabs.count, 2u);

    ResetBrowser();
    BeginLoad(kSlowPage);
    BrowserNewTab();
    Type("gi");
    Key(kKeyEsc);
    EXPECT_TRUE(g_state.mode == Mode::View);
    EXPECT_STREQ(g_state.url, kSlowPage);
    WorkerFailsOrStops();
    EXPECT_FALSE(Tick());
    EXPECT_EQ(g_tabs.count, 1u);

    ResetBrowser();
    BeginLoad(kSlowPage);
    EnterUrlEdit();
    Type("https://b.example");
    Key(kKeyEnter); // waits for the slow page
    BrowserNewTab();
    EXPECT_STREQ(g_state.url, "");
    WorkerFailsOrStops();
    EXPECT_TRUE(Tick());
    EXPECT_EQ(g_tabs.count, 2u);
    EXPECT_EQ(g_fetchStarts, 1u);
    EXPECT_STREQ(g_tabs.tabs[0].url, kSlowPage);
    EXPECT_STREQ(TabAddress(), "");
    EXPECT_TRUE(g_state.mode == Mode::UrlEdit);

    ResetBrowser();
    while (g_tabs.count < kMaxTabs)
        (void)g_tabs.AddTab("", "New Tab", TabAccent::Native);
    BeginLoad(kSlowPage);
    BrowserNewTab();
    EXPECT_STREQ(g_state.status, "tab limit reached (16)");
    EXPECT_FALSE(g_state.stop_requested);
    EXPECT_TRUE(g_state.mode == Mode::View);
    WorkerFailsOrStops();
    EXPECT_FALSE(Tick());
    EXPECT_EQ(g_tabs.count, kMaxTabs);
}

// With no load in the way a new tab opens at once, blank, the bar focused.
void TestNewTabOpensAtOnceWhenNothingLoads()
{
    ResetBrowser();
    Load(kPageA);
    BrowserNewTab();
    EXPECT_EQ(g_tabs.count, 2u);
    EXPECT_TRUE(g_state.mode == Mode::UrlEdit);
    EXPECT_STREQ(g_state.url, "");
    EXPECT_STREQ(g_tabs.tabs[0].url, kPageA);
    EXPECT_FALSE(Tick());
}

// R2-6: no worker could be started. The tab is on the new address already, so
// the old page must not stay on screen under it: it is a failed load of the
// new address, which Reload retries.
void TestWorkerThatCannotStartIsAFailedLoad()
{
    ResetBrowser();
    Load(kPageA);
    EXPECT_TRUE(g_state.render_ready);
    g_workerStartOk = false;
    EnterUrlEdit();
    Type(kPageB);
    Key(kKeyEnter);
    EXPECT_FALSE(g_state.fetch_in_flight);
    EXPECT_STREQ(TabAddress(), kPageB);
    EXPECT_STREQ(g_state.url, kPageB);
    EXPECT_TRUE(g_state.last_fetch_failed);
    EXPECT_FALSE(g_state.render_ready);
    EXPECT_TRUE(g_state.render_dl == nullptr);
    EXPECT_TRUE(g_state.page_ctx == nullptr);
    EXPECT_TRUE(g_state.page_doc == nullptr);
    EXPECT_EQ(g_jsContextsDestroyed, 1u);
    EXPECT_TRUE(g_tabRuntimeSaves > 0u);
    EXPECT_STREQ(g_state.status, "Fetch failed: could not start worker");

    g_workerStartOk = true;
    Reload();
    EXPECT_EQ(g_fetchStarts, 2u);
    EXPECT_STREQ(g_lastFetch.c_str(), kPageB);
    EXPECT_FALSE(g_state.history_replay);

    // A reload that could not start does not mark the next navigation as one.
    ResetBrowser();
    Load(kPageA);
    g_workerStartOk = false;
    Reload();
    EXPECT_FALSE(g_state.history_replay);
    EXPECT_TRUE(g_state.last_fetch_failed);
    g_workerStartOk = true;
    EnterUrlEdit();
    Type(kPageB);
    Key(kKeyEnter);
    WorkerBegins();
    WorkerLands("");
    EXPECT_EQ(g_state.history_count, 2u);
}

} // namespace

int main()
{
    TestEscAfterARedirectShowsTheLandedAddress();
    TestBarShowsTheAddressThatAnswered();
    TestTypingSurvivesARedirect();
    TestTypedTextDoesNotOutliveTheEdit();
    TestBackWhileEditingEndsTheEdit();
    TestEscAfterAFailedLoadShowsTheFailedAddress();
    TestEnterDuringALoadGoesThereNext();
    TestStopForgetsTheWaitingAddress();
    TestReloadRetriesAFailedLoad();
    TestCopiesArePageAddressAndUntrusted();
    TestLoggedAddressHasNoPathQueryOrCredentials();
    TestQueuedStartKeepsWhatIsBeingTyped();
    TestQueuedStartKeepsCaretAndSelection();
    TestQueuedStartKeepsAFocusedBar();
    TestTickStartsTheWaitingAddress();
    TestNewTabDuringALoadOpensWhenTheLoadEnds();
    TestAddressEnteredForATabThatHasNotOpenedYet();
    TestNewTabRequestEdges();
    TestNewTabOpensAtOnceWhenNothingLoads();
    TestWorkerThatCannotStartIsAFailedLoad();
    g_pages.Clear();
    return ::duetos_host_test::finish_main("browser_address_bar");
}
