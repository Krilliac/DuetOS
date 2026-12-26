// What the Browser's address bar shows, and where Enter, Esc, Back, Reload and
// copy take it (review F1, F2, F5, F6 and the two orchestrator findings on
// 9b4c0f123). The functions under test are the real ones, cut out of
// kernel/apps/browser.cpp by tests/host/CMakeLists.txt; this file supplies the
// state they run on and stands in for the fetch worker. Second review: what a
// navigation or a new tab that had to wait for a load does to the bar (R2-2,
// R2-3), BrowserTick's lines that start them (R2-5), and a worker that cannot
// be started (R2-6). Third review: Enter in the History / Bookmarks list during
// a load (R3-1), a session switch while something waits (R3-2), an address that
// waits when the tab changes, the bookmark (R3-4, SV-1) and the lock (SV-2).
// Fourth review: the body pane DrawFn paints against the keys and clicks the
// History / Bookmarks lists take (R4-1), a bookmark that could not be saved
// (R4-2), and Stop against a new tab that waits (SV3-2). Fifth review: a landed
// page and the lists show what Mark and Remove did (R5-1), and the presses of a
// double-click, in the order the desktop delivers them, act on one thing (R5-2).
// Sixth review: the same when its first press answered a dialog or a menu in
// front of the browser (R6-1).

#include "apps/browser/dock_surface.h"
#include "apps/browser/key_route.h"
#include "apps/browser/omnibox_classify.h"
#include "apps/browser/page_source.h"
#if __has_include("apps/browser/press_guard.h")
#include "apps/browser/press_guard.h"
#endif
#include "apps/browser/tab_strip.h"
#include "apps/browser/url_origin.h"
#include "apps/text_edit_core.h"
#include "host_test_helper.h"

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace
{
std::string g_clipText;
bool g_clipUntrusted = false;
} // namespace

namespace
{
duetos::u64 g_now = 1000;        // timer ticks, 10 ms each
duetos::u32 g_topmostWindow = 1; // the window under the pointer; the browser is 1
} // namespace

namespace duetos::drivers::video
{
duetos::u32 WindowDoubleClickTicks()
{
    return 50;
}

duetos::u32 WindowTopmostAt(duetos::u32, duetos::u32)
{
    return g_topmostWindow;
}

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
bool g_pageListens = false;  // the page has a keydown listener
bool g_pagePrevents = false; // which calls preventDefault()
std::string g_pageKeys;      // what it was given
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
bool JsDomContextHasListener(const void* ctx, const char* type)
{
    return ctx != nullptr && g_pageListens && std::string(type) == "keydown";
}
} // namespace duetos::web

namespace
{
bool g_sessionSwitched = false; // a shell `su` / `login` the desktop has not followed yet
} // namespace

namespace duetos::apps::browser
{
void BrowserResetForLogout();
}

namespace duetos::core
{
// The real one scrubs the desktop's state (the browser's hook is
// BrowserResetForLogout) the first time it is used in a new session.
bool LoginDesktopFollowSession()
{
    if (!g_sessionSwitched)
        return false;
    g_sessionSwitched = false;
    duetos::apps::browser::BrowserResetForLogout();
    return true;
}
} // namespace duetos::core

// What SaveBookmarks stands on, each step able to fail.
namespace
{
enum class SaveFault
{
    None,
    NoVolume,
    NoSession,
    NoPath,
    Recovery,
    Owner,
    NoMemory,
    NoDirectory,
    Write,
};
SaveFault g_saveFault = SaveFault::None;
std::string g_savedFile;
} // namespace

namespace duetos::core
{
constexpr duetos::u32 kAuthNameMax = 32;
}

namespace duetos::fs::fat32
{
struct Volume
{
};

const Volume* Fat32Volume(duetos::u32)
{
    static const Volume kVolume{};
    return (g_saveFault == SaveFault::NoVolume) ? nullptr : &kVolume;
}
} // namespace duetos::fs::fat32

namespace duetos::mm
{
void* KMalloc(duetos::u64 bytes)
{
    return (g_saveFault == SaveFault::NoMemory) ? nullptr : std::malloc(bytes);
}

void KFree(void* p)
{
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::apps::user_scope
{
constexpr duetos::u32 kUserScopePathCap = 80;
constexpr char kOwnerHeaderPrefix[] = "#duetos-owner:";
constexpr duetos::u32 kOwnerHeaderPrefixLen = sizeof(kOwnerHeaderPrefix) - 1u;

bool DesktopSessionUserBound(char* out, duetos::u32)
{
    std::strcpy(out, "ada");
    return g_saveFault != SaveFault::NoSession;
}

bool UserScopedPath(const char*, const char*, bool, char* out, duetos::u32)
{
    out[0] = '\0';
    return g_saveFault != SaveFault::NoPath;
}

bool RecoverFatBackup(const char*)
{
    return g_saveFault != SaveFault::Recovery;
}

bool CheckExistingDocOwner(const char*, const char*)
{
    return g_saveFault != SaveFault::Owner;
}

bool EnsureFatDir(const char*)
{
    return g_saveFault != SaveFault::NoDirectory;
}

bool FatWriteAtomic(const char*, const char*, const char* data, duetos::u32 len)
{
    if (g_saveFault == SaveFault::Write)
        return false;
    g_savedFile.assign(data, len);
    return true;
}
} // namespace duetos::apps::user_scope

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(duetos::u64) {}
duetos::u64 TimerTicks()
{
    return g_now;
}
} // namespace duetos::arch

#include "mouse_reader_steps.h"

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
constexpr u32 kBookmarkCap = 32;
constexpr u32 kRowH = 10;
constexpr u32 kFooterH = 12;
constexpr u32 kListTitleH = 4 + kRowH * 2;
constexpr char kBookmarkDir[] = "BOOKMARK";
using duetos::drivers::input::kKeyArrowDown;
using duetos::drivers::input::kKeyArrowUp;

namespace priv
{
struct SpkiPin
{
};
} // namespace priv

struct ParsedUrl
{
    bool ok;
    bool scheme_https;
    char host[128];
    u16 port;
    char path[kUrlCap];
};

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
    u32 handle = 1;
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
    i32 render_total_h;
    u32 status_code;
    bool page_redirected;
    bool page_has_spki;
    priv::SpkiPin page_leaf_spki;
    char bookmarks[kBookmarkCap][kUrlCap];
    u32 bookmark_count;
    u32 list_selection;
};

// What a tab keeps while another one is active, as far as these tests look.
struct TabRuntime
{
    u32 tab_id;
    char url[kUrlCap];
    u32 url_len;
    char history[kHistoryCap][kUrlCap];
    u32 history_count;
    u32 history_idx;
    bool last_fetch_failed;
    bool render_ready;
    const void* render_dl;
    const void* page_ctx;
    const void* page_doc;
};

struct FakePriv
{
    bool IsArmed() const { return false; }
    void OnNavigation(bool) {}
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
TabRuntime g_tab_runtimes[kMaxTabs] = {};
FakePriv g_priv;
bool g_priv_confirm = false;
i32 g_priv_confirm_idx = 0;
u32 g_armed = 0; // times "Arm access" took effect
char g_notice[kStatusCap] = {};
u32 g_page_serial = 0;
u64 g_history_moved_tick = 0;
LibrarySection g_library_section = LibrarySection::Bookmarks;
u32 g_library_scroll = 0;
DownloadLog g_downloads{};
#if __has_include("apps/browser/press_guard.h")
PressGuard g_press_guard;
#endif
i32 g_pending_restore_scroll_y = 0;
DockSurface g_assistant;
DockSurface g_library;

// What the stand-ins saw.
bool g_windowShown = false; // BrowserClientRect has a window to report
u32 g_windowH = 480;
u32 g_welcomeRenders = 0;
u32 g_tabRuntimeSaves = 0;
u32 g_fetchCancels = 0;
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
#include "ab_str_append.inc"

void StatusSet(const char* msg)
{
    StrCopyCap(g_state.status, kStatusCap, msg);
}

#include "ab_notice_set.inc"

// Every stop must also end the worker's network wait (fetch_guard.h).
void FetchCancelAllLocked()
{
    ++g_fetchCancels;
}
#include "ab_request_stop.inc"

void DeriveTabTitleFromUrl(const char* url, char* out, u32 cap)
{
    StrCopyCap(out, cap, url);
}

TabAccent AccentForUrl(const char*)
{
    return TabAccent::Native;
}

bool BrowserClientRect(u32* cx, u32* cy, u32* cw, u32* ch)
{
    if (!g_windowShown)
        return false;
    *cx = 0;
    *cy = 0;
    *cw = 640;
    *ch = g_windowH;
    return true;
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

TabRuntime* FindTabRuntime(u32 tab_id)
{
    for (TabRuntime& tr : g_tab_runtimes)
    {
        if (tr.tab_id == tab_id)
            return &tr;
    }
    return nullptr;
}

TabRuntime* FindOrAllocTabRuntime(u32 tab_id)
{
    TabRuntime* tr = FindTabRuntime(tab_id);
    if (tr == nullptr)
    {
        tr = FindTabRuntime(0);
        if (tr != nullptr)
            tr->tab_id = tab_id;
    }
    return tr;
}

// The real lines that pick the address, then the rest of what is kept here.
void SaveActiveTabRuntime(u32 tab_id)
{
    ++g_tabRuntimeSaves;
#include "ab_save_tab_address_span.inc"
    std::memcpy(tr->history, g_state.history, sizeof(tr->history));
    tr->history_count = g_state.history_count;
    tr->history_idx = g_state.history_idx;
    tr->last_fetch_failed = g_state.last_fetch_failed;
    tr->render_ready = g_state.render_ready;
    tr->render_dl = g_state.render_dl;
    tr->page_ctx = g_state.page_ctx;
    tr->page_doc = g_state.page_doc;
}

bool RestoreTabRuntime(u32 tab_id)
{
    const TabRuntime* tr = FindTabRuntime(tab_id);
    if (tr == nullptr)
        return false;
    std::memcpy(g_state.url, tr->url, sizeof(g_state.url));
    g_state.url_len = tr->url_len;
    std::memcpy(g_state.history, tr->history, sizeof(g_state.history));
    g_state.history_count = tr->history_count;
    g_state.history_idx = tr->history_idx;
    g_state.last_fetch_failed = tr->last_fetch_failed;
    g_state.render_ready = tr->render_ready;
    g_state.render_dl = tr->render_dl;
    g_state.page_ctx = tr->page_ctx;
    g_state.page_doc = tr->page_doc;
    return tr->render_ready && tr->render_dl != nullptr;
}

void DestroyTabRuntime(u32 tab_id)
{
    g_pages.Drop(tab_id);
    TabRuntime* tr = FindTabRuntime(tab_id);
    if (tr != nullptr)
        *tr = TabRuntime{};
}

void PrivBindingTeardownCurrent() {}

bool MaybeReflowForDockChange()
{
    return false;
}

void RescanBookmarks() {}

#include "ab_save_bookmarks.inc"

// Keys BrowserFeedChar hands on that these tests do not press.
void HandleAssistantEditChar(char) {}
void BrowserOpenLibraryBookmarks() {}
#include "ab_bookmark_remove.inc"
void SaveDownload() {}
#include "ab_library_item_count.inc"
#include "ab_priv_dialog_rect.inc"
#include "ab_priv_yes_rect.inc"
constexpr u32 kPrivConfirmOriginCap = 128;
constexpr u32 kPrivConfirmWordsCap = 128;
bool PrivConfirmDescribe(char*, u32, char*, u32)
{
    return true;
}
bool PrivArmAffordanceVisible()
{
    return true;
}
i32 PageMatchPrivilegedOrigin(const char*, bool, bool, const priv::SpkiPin&, const void*)
{
    return g_priv_confirm_idx;
}
void PrivArm()
{
    ++g_armed;
}
void FocusCycleLink(bool) {}
void FollowLink(u32) {}
bool BrowserFeedArrow(u16)
{
    return true;
}

void FetchWorker(void*) {}

void StartFetch(const char* url);
void SyncActiveTabFromState(const char* title_override = nullptr);
void BrowserNewTab();
void ActivateTab(u32 idx, bool save_outgoing_scroll = true);
bool OpenPendingNewTabLocked();
void ResumeUrlEdit(const char* typed, const duetos::apps::LineEdit& was);

#include "ab_active_tab_address.inc"
#include "ab_set_mode.inc"
#include "ab_url_bar.inc"
#include "ab_url_bar_commit.inc"
#include "ab_enter_url_edit.inc"

#include "ab_parse_url.inc"

// The welcome page is rendered from a built-in document; what matters here is
// the address it leaves behind.
void RenderWelcomePage()
{
#include "ab_welcome_span.inc"
    static const char kWelcome = 0;
    g_state.render_ready = true;
    g_state.render_dl = &kWelcome;
    ++g_page_serial; // RenderPage
    ++g_welcomeRenders;
}

#include "ab_show_blank_tab.inc"
#include "ab_sync_active_tab.inc"
#include "ab_forget_queued.inc"
#include "ab_navigate_to.inc"
#include "ab_queue_navigation.inc"
#include "ab_resume_url_edit.inc"
#include "ab_start_queued.inc"
#include "ab_open_pending_new_tab.inc"
#include "ab_nav_back_forward.inc"
#include "ab_reload.inc"
#include "ab_go_to_address.inc"
#include "ab_submit_url_bar.inc"
#include "ab_cancel_url_bar.inc"
#include "ab_url_bar_copy.inc"
#include "ab_url_bar_paste.inc"
bool DispatchKeyToPage(u16 keycode, u8)
{
    g_pageKeys += static_cast<char>(keycode);
    return g_pagePrevents;
}
#include "ab_run_key_route.inc"

// StartFetch's gate and token as they are, around the lines of the real one
// that decide what the bar and the tab say and the real start of the worker.
void StartFetch(const char* url)
{
    if (g_state.fetch_in_flight)
        return;
    (void)core::LoginDesktopFollowSession();
#include "ab_start_fetch_span.inc"
    g_state.stop_requested = false;
    g_state.fetch_in_flight = true;
#include "ab_start_fetch_worker_span.inc"
}

#include "ab_activate_tab.inc"
#include "ab_new_tab.inc"
#include "ab_close_tab.inc"
#include "ab_cycle_tab.inc"
#include "ab_bookmark_contains.inc"
#include "ab_bookmark_current.inc"
#include "ab_show_start_page.inc"
bool g_page_had_key = false;
#include "ab_page_hears_keys.inc"
#include "ab_current_key_state.inc"
#include "ab_feed_char.inc"
#include "ab_list_visible_rows.inc"
#include "ab_list_first_row.inc"
#include "ab_press_spot_at.inc"
#include "ab_press_admitted.inc"
#include "ab_double_click.inc"
#include "ab_click_reload.inc"
#include "ab_bar_names_secure_page.inc"

// The toolbar painter's choice beside the bar's text: a lock (true) or the globe.
bool LockShown()
{
    const bool urlFocused = g_state.mode == Mode::UrlEdit;
    const Rect pill{};
#include "ab_lock_span.inc"
    (void)urlFocused;
    (void)hasUrl;
    (void)iconX;
    return isHttps;
}

// What the real one does to the state these tests hold: nothing of the
// previous user's stays.
void BrowserResetForLogout()
{
    g_pages.Clear();
    for (TabRuntime& tr : g_tab_runtimes)
        tr = TabRuntime{};
    const bool in_flight = g_state.fetch_in_flight;
    g_state = State{};
    g_state.fetch_in_flight = in_flight;
    g_tabs = TabStrip{};
    (void)g_tabs.AddTab("", "DuetOS - Home", TabAccent::Native);
    g_queued_nav[0] = '\0';
    g_new_tab_pending = false;
    g_url_edit = duetos::apps::LineEdit{};
    g_notice[0] = '\0';
}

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

// ---- the painter, as far as the body pane goes ------------------------------

struct PaintedLine
{
    u32 x;
    u32 y;
    std::string text;
};
std::vector<PaintedLine> g_painted;

struct FakePalette
{
    u32 row_sel = 1;
    u32 ink_bright = 2;
};

FakePalette ActiveBrowserPalette()
{
    return {};
}

void FramebufferFillRect(u32, u32, u32, u32, u32) {}

// The real one draws nothing that would cross `bottom`; glyphs are 8 px high.
void DrawTextFit(u32 x, u32 y, const char* text, u32, u32 bottom, u32, u32)
{
    if (y + 8 <= bottom)
        g_painted.push_back({x, y, text});
}

void DrawStartPage(const Rect& content)
{
    g_painted.push_back({content.x, content.y, "<start page>"});
}

void DrawBody(u32 x, u32 y, u32, u32, u32, u32)
{
    g_painted.push_back({x, y, "<page>"});
}

#include "ab_draw_list.inc"
#include "ab_draw_notice.inc"

// DrawFn's choice of what fills the body pane: the real lines.
void PaintBody()
{
    g_painted.clear();
    u32 cx = 0, cy = 0, cw = 0, ch = 0;
    g_windowShown = true;
    (void)BrowserClientRect(&cx, &cy, &cw, &ch);
    const u32 top_band = kTabStripH + kToolbarH + kUrlBarH + kStatusRowH + PrivRibbonH();
    const Rect body{cx, cy + top_band, cw, (ch > top_band) ? ch - top_band : 0U};
    constexpr u32 fg = 3, dim = 4, bg = 5;
#include "ab_paint_body_span.inc"
}

bool PartOnScreen(const char* part)
{
    for (const PaintedLine& line : g_painted)
    {
        if (line.text.find(part) != std::string::npos)
            return true;
    }
    return false;
}

bool OnScreen(const char* text)
{
    for (const PaintedLine& line : g_painted)
    {
        if (line.text == text)
            return true;
    }
    return false;
}

// The address of the list row painted across pixel line `y`, "" for none.
std::string RowAt(u32 y)
{
    for (const PaintedLine& line : g_painted)
    {
        // DrawList puts the text one pixel below the top of its kRowH row.
        if (y + 1 >= line.y && y + 1 < line.y + kRowH && line.text.rfind("https://", 0) == 0)
            return line.text;
    }
    return "";
}

// ---- the mouse --------------------------------------------------------------

#include "ab_library_click.inc"

u32 g_pagePresses = 0; // presses that reached the page or what else is in the pane
bool g_clickPending = false;
u32 g_clickX = 0, g_clickY = 0;
u64 g_clickTick = 0;

// BrowserMouseInput for a press: its real lines up to and including the modal
// dialog, then the panels in their order. (The bars and the ribbon do nothing
// here.)
void Press(u32 cx, u32 cy)
{
    u32 client_x = 0, client_y = 0, client_w = 0, client_h = 0;
    g_windowShown = true;
    if (!BrowserClientRect(&client_x, &client_y, &client_w, &client_h))
        return;
    const u32 client_right = client_x + client_w;
    const u32 client_bottom = client_y + client_h;
    const bool press_edge = true;
#include "ab_inside_window_span.inc"
    // The span opens the block that is closed below.
    // clang-format off
#include "ab_press_top_span.inc"
        if (cy < client_y + kTabStripH + kToolbarH)
            return;
        const u32 body_top = client_y + kTabStripH + kToolbarH;
        if (HandleLibraryClick(Rect{client_x, body_top, client_w, client_bottom - body_top}, cx, cy))
            return;
        ++g_pagePresses;
    }
// clang-format on
}

// The desktop's native-window click path (boot_tasks.cpp): the second press at
// the same pixel goes to BrowserOnDoubleClick first and to the mouse handler
// after it.
void DeliverPress(u32 cx, u32 cy)
{
    if (g_clickPending && g_clickX == cx && g_clickY == cy && g_now - g_clickTick <= 50)
    {
        (void)BrowserOnDoubleClick(cx, cy);
        g_clickPending = false;
    }
    else
    {
        g_clickPending = true;
        g_clickX = cx;
        g_clickY = cy;
        g_clickTick = g_now;
    }
    Press(cx, cy);
}

void Click(u32 cx, u32 cy)
{
    g_now += 10;
    DeliverPress(cx, cy);
}

// The next press belongs to no earlier one.
void Pause()
{
    g_now += 1000;
}

void DoubleClick(u32 cx, u32 cy)
{
    Pause();
    Click(cx, cy);
    Click(cx, cy);
}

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
    ++g_page_serial; // RenderPage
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
    g_fetchCancels = 0;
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
    for (TabRuntime& tr : g_tab_runtimes)
        tr = TabRuntime{};
    g_assistant = DockSurface{};
    g_library = DockSurface{};
    g_saveFault = SaveFault::None;
    g_savedFile.clear();
    g_priv_confirm = false;
    g_pageListens = false;
    g_pagePrevents = false;
    g_pageKeys.clear();
    g_windowShown = false;
    g_windowH = 480;
    g_painted.clear();
    g_sessionSwitched = false;
    g_welcomeRenders = 0;
    g_assistantQuestion.clear();
    g_clipText.clear();
    g_clipUntrusted = false;
    g_notice[0] = '\0';
    g_armed = 0;
    g_topmostWindow = 1;
    g_library_section = LibrarySection::Bookmarks;
    g_library_scroll = 0;
    g_downloads.Clear();
    Pause();
}

const char* TabAddress()
{
    const PageSource* page = g_pages.Find(ActiveTabHandleId());
    return (page != nullptr) ? page->url : "";
}

// The address the tab at `index` was last saved under.
const char* SavedAddress(u32 index)
{
    const TabRuntime* tr = FindTabRuntime(g_tabs.tabs[index].id);
    return (tr != nullptr) ? tr->url : "";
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
    EXPECT_NE(g_fetchCancels, 0u); // the network wait ends too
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
    EXPECT_NE(g_fetchCancels, 0u); // the network wait ends too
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

    // SV4-1: no "://", so no site: at most the scheme, never the text after it.
    const struct
    {
        const char* address;
        const char* logged;
    } kNoSite[] = {
        {"javascript:secret()", "javascript:"},
        {"secret-token-without-scheme", ""},
        {"data:text/html,secret", "data:"},
        {"mailto:someone@host.example", ""},
        {"user:1234@host.example/x", ""},
        {"about:", "about:"},
        {"data:123456", "data:"}, // six digits are no port
        {"data:12,secret", "data:"},
        {":8080/secret", ""},
        {"host.example:/secret", "host.example:"},
        {"host.example:65535?x", "host.example:65535"},
        {"secret path:80/x", ""}, // not a host name
    };
    for (const auto& c : kNoSite)
    {
        UrlOriginForLog(c.address, out, sizeof(out));
        EXPECT_STREQ(out, c.logged);
    }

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
    EXPECT_NE(g_fetchCancels, 0u); // the network wait ends too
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
    EXPECT_STREQ(SavedAddress(0), kSlowPage); // the tab that was left keeps its own address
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
    EXPECT_STREQ(SavedAddress(0), kSlowPage);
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
    EXPECT_STREQ(SavedAddress(0), kSlowPage);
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
    PaintBody();
    EXPECT_TRUE(OnScreen("tab limit reached (16)"));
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

// The user enters `address` while a page loads, and that load ends before
// BrowserTick has run: the address still waits, the fetch token is free.
void EnterDuringALoadThatEnds(const char* address)
{
    EnterUrlEdit();
    Type(address);
    Key(kKeyEnter);
    WorkerFailsOrStops();
}

// R3-1: page A loaded, the next load failed, History open, F5 (its retry
// starts, the list stays), Enter on A. Enter in the list is Enter in the bar:
// the retry stops and A is loaded next. At no point may the bar say A while
// the tab is on the other address with nothing on its way to A.
void TestEnterInAListDuringALoadGoesThereNext()
{
    ResetBrowser();
    Load(kPageA);
    BeginLoad(kSlowPage);
    WorkerFailsOrStops();
    EXPECT_TRUE(BrowserFeedChar('h'));
    EXPECT_TRUE(g_state.mode == Mode::History);
    Reload();
    EXPECT_EQ(g_fetchStarts, 3u);
    EXPECT_STREQ(g_lastFetch.c_str(), kSlowPage);
    WorkerBegins();

    EXPECT_TRUE(BrowserFeedChar('\n'));
    EXPECT_TRUE(g_state.mode == Mode::View);
    EXPECT_TRUE(g_state.stop_requested);
    EXPECT_NE(g_fetchCancels, 0u); // the network wait ends too
    EXPECT_EQ(g_fetchStarts, 3u);  // one navigation at a time
    WorkerFailsOrStops();
    EXPECT_TRUE(Tick());
    EXPECT_EQ(g_fetchStarts, 4u);
    EXPECT_STREQ(g_lastFetch.c_str(), kPageA);
    EXPECT_STREQ(TabAddress(), kPageA);
    EXPECT_STREQ(g_state.url, TabAddress());

    // Esc takes that Enter back: the bar names the tab's page again.
    ResetBrowser();
    Load(kPageA);
    BeginLoad(kSlowPage);
    WorkerFailsOrStops();
    (void)BrowserFeedChar('h');
    Reload();
    WorkerBegins();
    (void)BrowserFeedChar('\n');
    Key(kKeyEsc);
    WorkerFailsOrStops();
    EXPECT_FALSE(Tick());
    EXPECT_STREQ(TabAddress(), kSlowPage);
    EXPECT_STREQ(g_state.url, TabAddress());

    // With nothing loading the list goes there at once.
    (void)BrowserFeedChar('h');
    (void)BrowserFeedChar('\n');
    EXPECT_STREQ(g_lastFetch.c_str(), kPageA);
    EXPECT_STREQ(g_state.url, kPageA);
    EXPECT_STREQ(TabAddress(), kPageA);
}

// The same for a double-click on a bookmark, which was dropped without a word.
void TestDoubleClickOnABookmarkDuringALoadGoesThereNext()
{
    ResetBrowser();
    BeginLoad(kSlowPage);
    WorkerFailsOrStops();
    StrCopyCap(g_state.bookmarks[0], kUrlCap, kPageB);
    g_state.bookmark_count = 1;
    EXPECT_TRUE(BrowserFeedChar('l'));
    EXPECT_TRUE(g_state.mode == Mode::Bookmarks);
    Reload();
    WorkerBegins();
    g_windowShown = true;
    DoubleClick(20, kTabStripH + kToolbarH + 4 + kRowH * 2 + 1);
    EXPECT_TRUE(g_state.mode == Mode::View);
    WorkerFailsOrStops();
    EXPECT_TRUE(Tick());
    EXPECT_STREQ(g_lastFetch.c_str(), kPageB);
    EXPECT_STREQ(g_state.url, TabAddress());
}

// R3-2: a shell `su` changes the session while an address, or a new tab with
// text in its bar, waits for a load. Both are the previous user's: nothing is
// fetched and nothing of them is on screen in the new session.
void TestNothingThatWaitedCrossesASessionSwitch()
{
    ResetBrowser();
    BeginLoad(kSlowPage);
    EnterUrlEdit();
    Type("https://b.example/private");
    Key(kKeyEnter);
    EnterUrlEdit();
    Type("half typed");
    g_sessionSwitched = true;
    WorkerFailsOrStops();
    EXPECT_TRUE(Tick());
    EXPECT_EQ(g_fetchStarts, 1u);
    EXPECT_STREQ(g_state.url, "");
    EXPECT_STREQ(TabAddress(), "");
    EXPECT_TRUE(g_state.mode == Mode::View);
    EXPECT_FALSE(Tick());

    ResetBrowser();
    BeginLoad(kSlowPage);
    BrowserNewTab();
    Type("private words");
    g_sessionSwitched = true;
    WorkerFailsOrStops();
    EXPECT_TRUE(Tick());
    EXPECT_EQ(g_tabs.count, 1u);
    EXPECT_STREQ(g_state.url, "");
    EXPECT_TRUE(g_state.mode == Mode::View);
    EXPECT_FALSE(Tick());

    // Nothing waits: the tick leaves the session to the first use, as before.
    ResetBrowser();
    Load(kPageA);
    g_sessionSwitched = true;
    EXPECT_FALSE(Tick());
    EXPECT_TRUE(g_sessionSwitched);
}

// SV-1: an address waits for a load that has just ended, and the tab changes
// before BrowserTick has run. It was entered for the tab that was left: it is
// not loaded in another one, and the tab that was left is saved under the
// address it was loading.
void TestAWaitingAddressStaysWithItsTab()
{
    // Ctrl+Tab.
    ResetBrowser();
    Load(kPageA);
    BrowserNewTab();
    BeginLoad(kSlowPage);
    EnterDuringALoadThatEnds("https://b.example");
    BrowserCycleTab(/*reverse=*/false);
    EXPECT_EQ(g_tabs.active, 0u);
    EXPECT_STREQ(SavedAddress(1), kSlowPage);
    EXPECT_FALSE(Tick());
    EXPECT_EQ(g_fetchStarts, 2u);
    EXPECT_STREQ(TabAddress(), kPageA);
    EXPECT_STREQ(g_state.url, kPageA);
    EXPECT_TRUE(g_state.render_ready);
    // Back again: that tab loads its own address.
    BrowserCycleTab(/*reverse=*/false);
    EXPECT_EQ(g_tabs.active, 1u);
    EXPECT_STREQ(g_lastFetch.c_str(), kSlowPage);

    // Closing the tab.
    ResetBrowser();
    Load(kPageA);
    BrowserNewTab();
    BeginLoad(kSlowPage);
    EnterDuringALoadThatEnds("https://b.example");
    BrowserCloseTab();
    EXPECT_EQ(g_tabs.count, 1u);
    EXPECT_FALSE(Tick());
    EXPECT_EQ(g_fetchStarts, 2u);
    EXPECT_STREQ(TabAddress(), kPageA);
    EXPECT_STREQ(g_state.url, kPageA);

    // A new tab opened directly: blank, its bar focused.
    ResetBrowser();
    BeginLoad(kSlowPage);
    EnterDuringALoadThatEnds("https://b.example");
    BrowserNewTab();
    EXPECT_STREQ(SavedAddress(0), kSlowPage);
    EXPECT_FALSE(Tick());
    EXPECT_EQ(g_fetchStarts, 1u);
    EXPECT_STREQ(TabAddress(), "");
    EXPECT_TRUE(g_state.mode == Mode::UrlEdit);

    // Home and the welcome page: the user has gone elsewhere since.
    ResetBrowser();
    BeginLoad(kSlowPage);
    EnterDuringALoadThatEnds("https://b.example");
    ShowBlankTab();
    EXPECT_FALSE(Tick());
    EXPECT_EQ(g_fetchStarts, 1u);
    ResetBrowser();
    BeginLoad(kSlowPage);
    EnterDuringALoadThatEnds("https://b.example");
    RenderWelcomePage();
    EXPECT_FALSE(Tick());
    EXPECT_EQ(g_fetchStarts, 1u);
    EXPECT_STREQ(g_state.url, "duet://welcome");
}

// SV-1 / R3-4: a bookmark is the tab's address, not one that only waits, and
// not what is left of a session that has just ended.
void TestBookmarkIsTheTabsAddress()
{
    ResetBrowser();
    BeginLoad(kPageA);
    EnterDuringALoadThatEnds("https://b.example");
    EXPECT_TRUE(BrowserFeedChar('m'));
    EXPECT_EQ(g_state.bookmark_count, 1u);
    EXPECT_STREQ(g_state.bookmarks[0], kPageA);
    EXPECT_TRUE(g_savedFile == std::string("#duetos-owner:ada\n") + kPageA + "\n");
    PaintBody();
    EXPECT_TRUE(OnScreen("bookmarked"));

    ResetBrowser();
    Load(kPageA);
    g_sessionSwitched = true;
    BookmarkCurrent();
    EXPECT_EQ(g_state.bookmark_count, 0u);
    EXPECT_STREQ(g_savedFile.c_str(), "");
}

// SV-2: the lock says the page on screen came over a verified connection from
// the address beside it. Not while that is still to happen, nor after it
// failed, nor beside an address that only waits.
void TestLockStandsForALandedPage()
{
    ResetBrowser();
    BeginLoad(kPageA);
    EXPECT_FALSE(LockShown()); // loading
    WorkerLands("");
    EXPECT_TRUE(LockShown());
    EnterUrlEdit();
    EXPECT_FALSE(LockShown()); // text being edited
    Key(kKeyEsc);
    EXPECT_TRUE(LockShown());

    BeginLoad("https://nosuch.invalid/");
    WorkerFailsOrStops();
    EXPECT_FALSE(LockShown()); // the error page

    ResetBrowser();
    BeginLoad("http://plain.example/");
    EnterUrlEdit();
    Type("https://b.example");
    Key(kKeyEnter);
    EXPECT_FALSE(LockShown()); // waiting, the load still running
    WorkerFailsOrStops();
    EXPECT_FALSE(LockShown());

    // A page that has landed but whose load has not let go yet (its icon is
    // being fetched), then does, before the waiting address starts.
    ResetBrowser();
    Load(kPageA);
    g_state.fetch_in_flight = true;
    EnterDuringALoadThatEnds("https://b.example");
    EXPECT_STREQ(g_state.url, "https://b.example");
    EXPECT_FALSE(LockShown());

    ResetBrowser();
    Load("http://plain.example/");
    EXPECT_FALSE(LockShown());
}

// R4-1: a load that starts under the History / Bookmarks list (F5) leaves the
// list on screen, with the load's status under it: the list keeps the keyboard,
// so the user must see what X and Enter act on.
void TestAListThatTakesKeysIsOnScreenDuringALoad()
{
    ResetBrowser();
    Load(kPageA);
    BeginLoad(kSlowPage);
    PaintBody();
    EXPECT_TRUE(OnScreen("Fetching... please wait.")); // no list: the load has the pane
    WorkerFailsOrStops();
    (void)BrowserFeedChar('h');
    Reload();
    WorkerBegins();
    StatusSet("Connecting...");
    PaintBody();
    EXPECT_TRUE(g_state.mode == Mode::History);
    EXPECT_TRUE(OnScreen(g_state.history[g_state.list_selection]));
    EXPECT_TRUE(OnScreen("Connecting..."));
    EXPECT_FALSE(OnScreen("Fetching... please wait."));
    // Esc closes the list and the load has the pane again.
    (void)BrowserFeedChar(0x1B);
    PaintBody();
    EXPECT_TRUE(OnScreen("Fetching... please wait."));
    EXPECT_FALSE(OnScreen(kPageA));

    ResetBrowser();
    BeginLoad(kSlowPage);
    WorkerFailsOrStops();
    StrCopyCap(g_state.bookmarks[0], kUrlCap, kPageA);
    StrCopyCap(g_state.bookmarks[1], kUrlCap, kPageB);
    g_state.bookmark_count = 2;
    (void)BrowserFeedChar('l');
    Reload();
    WorkerBegins();
    PaintBody();
    EXPECT_TRUE(OnScreen(kPageA));
    EXPECT_TRUE(OnScreen(kPageB));
    (void)BrowserFeedChar('x');
    PaintBody();
    EXPECT_FALSE(OnScreen(kPageA));
    EXPECT_TRUE(OnScreen(kPageB));
    (void)BrowserFeedChar('x');
    PaintBody();
    EXPECT_TRUE(OnScreen("(empty)"));

    // Nothing loads: the list is alone on the pane, without a stale status.
    WorkerFailsOrStops();
    StatusSet("old news");
    PaintBody();
    EXPECT_TRUE(OnScreen("(empty)"));
    EXPECT_FALSE(OnScreen("old news"));
}

// R4-1: a double-click opens the bookmark painted under the pointer and
// nothing else: not a row cut off by the window, not one behind a panel or
// the privilege dialog. Checked for every pixel line of a short window.
void DoubleClickEveryLine(u32 x, bool listVisibleAtX, u32 selection)
{
    const DockSurface library = g_library;
    const bool confirm = g_priv_confirm;
    u32 rowLines = 0;
    for (u32 y = 0; y < g_windowH; ++y)
    {
        StrCopyCap(g_state.url, kUrlCap, "");
        g_queued_nav[0] = '\0';
        g_state.mode = Mode::Bookmarks;
        g_state.list_selection = selection;
        PaintBody();
        const std::string row = listVisibleAtX ? RowAt(y) : std::string();
        rowLines += row.empty() ? 0u : 1u;
        DoubleClick(x, y);
        const bool opened = g_queued_nav[0] != '\0';
        g_library = library; // a press on it may have closed or moved it
        g_priv_confirm = confirm;
        if (opened != !row.empty() || row != g_queued_nav)
        {
            std::printf("line %u: painted '%s', opened '%s'\n", y, row.c_str(), g_queued_nav);
            EXPECT_TRUE(false);
            return;
        }
    }
    EXPECT_EQ(rowLines != 0, listVisibleAtX);
}

void TestDoubleClickOpensTheRowUnderThePointer()
{
    ResetBrowser();
    BeginLoad(kSlowPage);
    for (u32 i = 0; i < kBookmarkCap; ++i)
    {
        const std::string address = "https://b.example/" + std::to_string(i);
        StrCopyCap(g_state.bookmarks[i], kUrlCap, address.c_str());
    }
    g_state.bookmark_count = kBookmarkCap;
    g_windowShown = true;
    g_windowH = 200;
    DoubleClickEveryLine(20, true, 0);
    DoubleClickEveryLine(20, true, kBookmarkCap - 1); // scrolled to the end

    // Heights at which the last row just fits, or just does not; and a pane
    // too low for any row.
    for (g_windowH = 100; g_windowH < 130; ++g_windowH)
        DoubleClickEveryLine(20, g_windowH >= 60 + kFooterH + 4 + kRowH * 3, 0);

    // Behind the Library: docked it takes its strip of the pane, floating it
    // covers part of the list.
    g_windowH = 200;
    g_library.mode = DockMode::Docked;
    g_library.edge = DockEdge::Right;
    DoubleClickEveryLine(630, false, 0);
    DoubleClickEveryLine(20, true, 0);
    g_library.mode = DockMode::Floating;
    g_library.floatRect = Rect{300, 0, 200, 140};
    DoubleClickEveryLine(400, false, 0);
    DoubleClickEveryLine(20, true, 0);
    g_library = DockSurface{};
    g_assistant.mode = DockMode::Floating;
    g_assistant.floatRect = Rect{300, 0, 200, 140};
    DoubleClickEveryLine(400, false, 0);
    g_assistant = DockSurface{};

    // Under the "Arm access" dialog.
    g_priv_confirm = true;
    DoubleClickEveryLine(20, false, 0);
}

// R4-1: a page that lands under the History list changes the list; its
// selection stays on the entry it was on, or on the last one, never outside.
void TestLandingUnderTheHistoryListKeepsItsSelection()
{
    ResetBrowser();
    Load(kPageA);
    Load(kPageB);
    Load(kPageA);
    NavigateBackForward(false);
    WorkerBegins();
    WorkerLands("");
    NavigateBackForward(false);
    WorkerBegins();
    WorkerLands(""); // on the first of three
    BeginLoad(kSlowPage);
    WorkerFailsOrStops();
    (void)BrowserFeedChar('h'); // selects the third
    Reload();
    WorkerBegins();
    WorkerLands(""); // drops the entries ahead, adds itself
    EXPECT_EQ(g_state.history_count, 2u);
    EXPECT_TRUE(g_state.list_selection < g_state.history_count);
    PaintBody();
    EXPECT_TRUE(OnScreen(kSlowPage));

    // A full history drops its oldest entry: the rows move up by one.
    ResetBrowser();
    for (u32 i = 0; i < kHistoryCap; ++i)
        Load(("https://h.example/" + std::to_string(i)).c_str());
    BeginLoad(kSlowPage);
    WorkerFailsOrStops();
    (void)BrowserFeedChar('h');
    g_state.list_selection = 5;
    Reload();
    WorkerBegins();
    WorkerLands("");
    EXPECT_STREQ(g_state.history[g_state.list_selection], "https://h.example/5");
}

// R4-2: "bookmarked" is only said about a bookmark that is on disk; otherwise
// the reason it is not stays in the status line.
void TestBookmarkThatIsNotSavedSaysSo()
{
    for (const SaveFault fault : {SaveFault::NoVolume, SaveFault::NoSession, SaveFault::NoPath, SaveFault::Recovery,
                                  SaveFault::Owner, SaveFault::NoMemory, SaveFault::NoDirectory, SaveFault::Write})
    {
        ResetBrowser();
        Load(kPageA);
        g_saveFault = fault;
        EXPECT_TRUE(BrowserFeedChar('m'));
        EXPECT_STREQ(g_savedFile.c_str(), "");
        PaintBody();
        EXPECT_TRUE(OnScreen("<page>"));
        EXPECT_TRUE(PartOnScreen("not saved"));
        EXPECT_FALSE(PartOnScreen("bookmarked"));
    }
}

// R5-1: what Mark and Remove did is on screen where the user is: under a page
// that has landed, under a load, in the list; until the tab goes elsewhere.
void TestAPageAndTheListsShowWhatMarkAndRemoveDid()
{
    ResetBrowser();
    Load(kPageA);
    PaintBody();
    const size_t quiet = g_painted.size();
    EXPECT_TRUE(BrowserFeedChar('m'));
    PaintBody();
    EXPECT_TRUE(OnScreen("<page>"));
    EXPECT_TRUE(OnScreen("bookmarked"));
    // In the band under the page, which DrawBody leaves free.
    EXPECT_TRUE(g_painted.back().y >= g_windowH - kFooterH && g_painted.back().y + 8 <= g_windowH);
    EXPECT_TRUE(BrowserFeedChar('m'));
    PaintBody();
    EXPECT_TRUE(OnScreen("already bookmarked"));
    EXPECT_FALSE(OnScreen("bookmarked"));

    // In the list, for a removal that is on disk and one that is not.
    EXPECT_TRUE(BrowserFeedChar('l'));
    g_saveFault = SaveFault::Write;
    EXPECT_TRUE(BrowserFeedChar('x'));
    PaintBody();
    EXPECT_TRUE(OnScreen("(empty)"));
    EXPECT_TRUE(PartOnScreen("not saved"));
    g_saveFault = SaveFault::None;
    StrCopyCap(g_state.bookmarks[0], kUrlCap, kPageB);
    g_state.bookmark_count = 1;
    EXPECT_TRUE(BrowserFeedChar('x'));
    PaintBody();
    EXPECT_FALSE(PartOnScreen("not saved"));
    EXPECT_TRUE(OnScreen("bookmark removed"));

    // Gone with the next page.
    BeginLoad(kPageB);
    PaintBody();
    EXPECT_FALSE(OnScreen("bookmark removed"));
    WorkerLands("");
    EXPECT_TRUE(BrowserFeedChar('m'));
    PaintBody();
    EXPECT_TRUE(OnScreen("bookmarked"));

    // Of this tab only, and of this session only.
    BrowserNewTab();
    PaintBody();
    EXPECT_FALSE(OnScreen("bookmarked"));
    BrowserCycleTab(false);
    PaintBody();
    EXPECT_FALSE(OnScreen("bookmarked"));
    EXPECT_TRUE(OnScreen("<page>"));
    EXPECT_TRUE(BrowserFeedChar('m'));
    BrowserCycleTab(false);
    PaintBody();
    EXPECT_FALSE(PartOnScreen("bookmarked"));
    BrowserCycleTab(false);
    PaintBody();
    EXPECT_FALSE(PartOnScreen("bookmarked"));
    RenderWelcomePage();
    PaintBody();
    EXPECT_EQ(g_painted.size(), quiet);

    // On the start page too (a refused download leaves the tab there); a window
    // too low for the band paints nothing outside itself.
    ResetBrowser();
    BookmarkCurrent();
    PaintBody();
    EXPECT_TRUE(OnScreen("no URL to bookmark"));
    for (g_windowH = 0; g_windowH < 90; ++g_windowH)
    {
        PaintBody();
        for (const PaintedLine& line : g_painted)
            EXPECT_TRUE(line.text[0] == '<' || line.y + 8 <= g_windowH);
    }
}

// R5-2: whatever a double-click starts on, it stays with. For every pixel of a
// small window the row that opens is the one that was painted there before the
// first press, and the page under a panel gets nothing.
void TestADoubleClickStaysWithWhatItStartedOn()
{
    ResetBrowser();
    BeginLoad(kSlowPage);
    for (u32 i = 0; i < kBookmarkCap; ++i)
        StrCopyCap(g_state.bookmarks[i], kUrlCap, ("https://b.example/" + std::to_string(i)).c_str());
    g_state.bookmark_count = kBookmarkCap;
    g_windowH = 260;
    u32 rows = 0, covered = 0, wrong = 0;
    for (u32 y = 0; y < g_windowH; ++y)
    {
        for (u32 x = 0; x < 640; x += 5)
        {
            const Rect body{0, kTabStripH + kToolbarH, 640, g_windowH - kTabStripH - kToolbarH};
            g_queued_nav[0] = '\0';
            StrCopyCap(g_state.url, kUrlCap, "");
            g_state.mode = Mode::Bookmarks;
            g_state.list_selection = 0;
            g_library = DockSurface{};
            g_library_section = LibrarySection::Downloads; // no rows of its own
            g_library.SummonWithSize(body, 42, 62, 220, 170);
            const bool under = g_library.SurfaceRect(body).Contains(x, y);
            PaintBody();
            const std::string row = under ? "" : RowAt(y);
            rows += row.empty() ? 0u : 1u;
            covered += under ? 1u : 0u;
            DoubleClick(x, y);
            if (row != g_queued_nav && wrong++ == 0)
                std::printf("%u,%u: painted '%s', opened '%s'\n", x, y, row.c_str(), g_queued_nav);
        }
    }
    EXPECT_EQ(wrong, 0u);
    EXPECT_TRUE(rows > 1000 && covered > 1000);

    // The same X over a page: the second press, and a third, do not follow the
    // link behind it. A later one does, and one beside it.
    ResetBrowser();
    Load(kPageA);
    const Rect body{0, kTabStripH + kToolbarH, 640, 480 - kTabStripH - kToolbarH};
    g_library.SummonWithSize(body, 42, 62, 220, 170);
    const Rect x = g_library.CloseBtnRect(body);
    g_pagePresses = 0;
    DoubleClick(x.x + 5, x.y + 5);
    Click(x.x + 6, x.y + 7);
    Click(x.x + 6, x.y + 7);
    EXPECT_TRUE(g_library.mode == DockMode::Hidden);
    EXPECT_EQ(g_pagePresses, 0u);
    Click(x.x - 40, x.y + 5);
    EXPECT_EQ(g_pagePresses, 1u);
    Pause();
    Click(x.x + 5, x.y + 5);
    EXPECT_EQ(g_pagePresses, 2u);
    Click(x.x + 5, x.y + 5); // a double-click in the page is the page's
    EXPECT_EQ(g_pagePresses, 3u);

    // Undocking moves the panel away from under the pointer.
    g_library.mode = DockMode::Docked;
    g_library.edge = DockEdge::Left;
    const Rect toggle = g_library.DockToggleBtnRect(body);
    g_pagePresses = 0;
    DoubleClick(toggle.x + 5, toggle.y + 5);
    EXPECT_TRUE(g_library.mode == DockMode::Floating);
    EXPECT_EQ(g_pagePresses, 0u);
}

// R5-2: the "Arm access" dialog. It is answered by a press that was aimed at
// it, and its Cancel does not reach what is behind it.
void TestTheArmDialogTakesOnlyPressesAimedAtIt()
{
    const Rect body{0, kTabStripH + kToolbarH, 640, 480 - kTabStripH - kToolbarH};
    const Rect dialog = PrivConfirmDialogRect(body);
    const Rect yes = PrivConfirmYesRect(dialog);
    const u32 cancelX = dialog.x + dialog.w - 60;

    // Cancel, twice, over a page and over the list.
    ResetBrowser();
    Load(kPageA);
    g_priv_confirm = true;
    g_pagePresses = 0;
    DoubleClick(cancelX, yes.y + 5);
    EXPECT_FALSE(g_priv_confirm);
    EXPECT_EQ(g_pagePresses, 0u);
    StrCopyCap(g_state.bookmarks[0], kUrlCap, kPageB);
    g_state.bookmark_count = 1;
    EXPECT_TRUE(BrowserFeedChar('l'));
    g_priv_confirm = true;
    const u32 starts = g_fetchStarts;
    DoubleClick(dialog.x + 5, body.y + kListTitleH + 2);
    EXPECT_FALSE(g_priv_confirm);
    EXPECT_EQ(g_fetchStarts, starts);
    EXPECT_TRUE(g_state.mode == Mode::Bookmarks);

    // A page the user double-clicks on; the dialog opens between the presses.
    ResetBrowser();
    Load(kPageA);
    Pause();
    Click(yes.x + 5, yes.y + 5);
    g_priv_confirm = true;
    Click(yes.x + 5, yes.y + 5);
    Click(yes.x + 5, yes.y + 5);
    EXPECT_EQ(g_armed, 0u);
    EXPECT_TRUE(g_priv_confirm);
    Pause();
    DoubleClick(yes.x + 5, yes.y + 5);
    EXPECT_EQ(g_armed, 1u);
    EXPECT_FALSE(g_priv_confirm);
}

// R5-2, a slow load: what lands under the pointer in the middle of a
// double-click gets nothing of it, and a history that has just moved by a row
// opens nothing.
void TestALandingUnderThePointerIsNotClicked()
{
    ResetBrowser();
    Load(kPageA);
    g_pagePresses = 0;
    Pause();
    Click(200, 200);
    EXPECT_EQ(g_pagePresses, 1u);
    Load(kPageB);
    Click(200, 200);
    EXPECT_EQ(g_pagePresses, 1u);
    Pause();
    Click(200, 200);
    EXPECT_EQ(g_pagePresses, 2u);

    // The start page's Home tile renders at once.
    ResetBrowser();
    g_pagePresses = 0;
    Pause();
    Click(200, 200);
    RenderWelcomePage();
    Click(200, 200);
    EXPECT_EQ(g_pagePresses, 1u);

    ResetBrowser();
    Load(kPageA);
    Load(kPageB);
    const Rect body{0, kTabStripH + kToolbarH, 640, 480 - kTabStripH - kToolbarH};
    g_library.SummonWithSize(body, 42, 62, 220, 170);
    g_library_section = LibrarySection::History;
    const Rect second = LibraryRowRect(g_library.SurfaceRect(body), 1);
    BeginLoad(kSlowPage);
    Pause();
    WorkerLands(""); // kPageB was the first row and is the second now
    const u32 starts = g_fetchStarts;
    Click(second.x + 5, second.y + 5);
    EXPECT_EQ(g_fetchStarts, starts);
    EXPECT_TRUE(g_library.mode == DockMode::Floating);
    Pause();
    Click(second.x + 5, second.y + 5);
    EXPECT_EQ(g_fetchStarts, starts + 1);
    EXPECT_STREQ(g_lastFetch.c_str(), kPageB);
}

// R6-1: a dialog or a menu lies over the browser and a double-click answers it.
// The desktop's mouse reader stands between the presses and the browser.
void TestADoubleClickOnADialogInFrontOpensNothing()
{
    const u32 row_y = kTabStripH + kToolbarH + kListTitleH + 3;
    enum class Behind
    {
        Page,
        StartPage,
        List
    };
    for (const Behind behind : {Behind::Page, Behind::StartPage, Behind::List})
    {
        ResetBrowser();
        if (behind != Behind::StartPage)
            Load(kPageA);
        if (behind == Behind::List)
        {
            StrCopyCap(g_state.bookmarks[0], kUrlCap, kPageB);
            g_state.bookmark_count = 1;
            EXPECT_TRUE(BrowserFeedChar('l'));
        }
        EXPECT_EQ(ShowStartPage(), behind == Behind::StartPage);

        mouse_reader::Reader r;
        bool up = true; // the dialog; any press answers it
        r.in_front = [&]
        {
            const bool was = up;
            up = false;
            return was;
        };
        bool was_down = false;
        r.apps = [&](u8 raw, u8)
        {
            const bool down = (raw & duetos::drivers::input::kMouseButtonLeft) != 0;
            if (down && !was_down)
                DeliverPress(r.cx, r.cy);
            was_down = down;
        };
        g_pagePresses = 0;
        const u32 starts = g_fetchStarts;
        Pause();
        for (u32 i = 0; i < 4; ++i)
        {
            g_now += 10;
            r.Click(20, row_y);
        }
        EXPECT_FALSE(up);
        EXPECT_EQ(g_pagePresses, 0u);
        EXPECT_EQ(g_fetchStarts, starts);

        // The next one is meant for what is there now.
        Pause();
        r.Click(20, row_y);
        EXPECT_EQ(g_pagePresses, 1u);
        g_now += 10;
        r.Click(20, row_y);
        EXPECT_EQ(g_fetchStarts, starts + (behind == Behind::List ? 1u : 0u));
    }
}

// A press on a window that lies over the browser is that window's.
void TestAPressOnAWindowInFrontIsNotTheBrowsers()
{
    ResetBrowser();
    Load(kPageA);
    g_priv_confirm = true;
    g_pagePresses = 0;
    g_topmostWindow = 7;
    Click(200, 200);
    EXPECT_TRUE(g_priv_confirm);
    EXPECT_EQ(g_pagePresses, 0u);
}

// SV3-2: Stop (Esc on the page, the toolbar's X) takes back a new tab that
// waits for the load, as it does an address, and the status line says so.
void TestStopTakesBackAWaitingNewTab()
{
    for (const bool button : {false, true})
    {
        // Asked for, then a click on the page.
        ResetBrowser();
        BeginLoad(kSlowPage);
        BrowserNewTab();
        ClickOnPage();
        if (button)
            ClickReload();
        else
            Key(kKeyEsc);
        EXPECT_TRUE(g_state.stop_requested);
        EXPECT_NE(g_fetchCancels, 0u); // the network wait ends too
        EXPECT_TRUE(std::strstr(g_state.status, "new tab") == nullptr);
        WorkerFailsOrStops();
        EXPECT_FALSE(Tick());
        EXPECT_EQ(g_tabs.count, 1u);
        EXPECT_STREQ(g_state.url, kSlowPage);
        EXPECT_TRUE(g_state.mode == Mode::View);

        // With an address entered for it.
        ResetBrowser();
        BeginLoad(kSlowPage);
        BrowserNewTab();
        Type("https://b.example");
        Key(kKeyEnter);
        if (button)
            ClickReload();
        else
            Key(kKeyEsc);
        WorkerFailsOrStops();
        EXPECT_FALSE(Tick());
        EXPECT_EQ(g_tabs.count, 1u);
        EXPECT_EQ(g_fetchStarts, 1u);
        EXPECT_STREQ(g_state.url, kSlowPage);
    }
}

// A page with a keydown listener hears a key before the browser acts on it,
// and preventDefault() keeps the browser from acting. What the user types into
// the browser itself never reaches the page.
void TestAPageThatListensHearsItsKeys()
{
    ResetBrowser();
    Load(kPageA);
    g_pageListens = true;
    g_pagePrevents = true;
    EXPECT_TRUE(BrowserFeedChar('h'));
    EXPECT_STREQ(g_pageKeys.c_str(), "h");
    EXPECT_TRUE(g_state.mode == Mode::View);
    EXPECT_TRUE(BrowserFeedChar(0x1B));
    EXPECT_TRUE(BrowserFeedChar('\n'));
    EXPECT_TRUE(BrowserFeedChar('\t'));
    EXPECT_STREQ(g_pageKeys.c_str(), "h\x1B\n\t");
    EXPECT_TRUE(g_state.mode == Mode::View);

    // Not prevented: the page hears it once and the browser acts as before.
    g_pagePrevents = false;
    g_pageKeys.clear();
    SetMode(Mode::View);
    EXPECT_TRUE(BrowserFeedChar('h'));
    EXPECT_STREQ(g_pageKeys.c_str(), "h");
    EXPECT_TRUE(g_state.mode == Mode::History);

    // The list, the address bar, the privileged-page dialog, a page on its way
    // out and a page without a listener: nothing.
    g_pageKeys.clear();
    g_pagePrevents = true;
    EXPECT_TRUE(BrowserFeedChar('j'));
    EXPECT_TRUE(BrowserFeedChar(0x1B));
    EXPECT_TRUE(g_state.mode == Mode::View);
    EnterUrlEdit();
    (void)BrowserFeedChar('s');
    (void)BrowserFeedChar('3');
    Key('p');
    (void)BrowserFeedChar(0x1B);
    EXPECT_TRUE(g_state.mode == Mode::View);
    g_priv_confirm = true;
    (void)BrowserFeedChar('q');
    g_priv_confirm = false;
    BeginLoad(kSlowPage);
    (void)BrowserFeedChar('q');
    (void)BrowserFeedChar(0x1B);
    WorkerFailsOrStops();
    g_pageListens = false;
    (void)BrowserFeedChar('q');
    EXPECT_STREQ(g_pageKeys.c_str(), "");
    ResetBrowser();
}

} // namespace

int main()
{
    TestAPageThatListensHearsItsKeys();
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
    TestEnterInAListDuringALoadGoesThereNext();
    TestDoubleClickOnABookmarkDuringALoadGoesThereNext();
    TestNothingThatWaitedCrossesASessionSwitch();
    TestAWaitingAddressStaysWithItsTab();
    TestBookmarkIsTheTabsAddress();
    TestLockStandsForALandedPage();
    TestAListThatTakesKeysIsOnScreenDuringALoad();
    TestDoubleClickOpensTheRowUnderThePointer();
    TestLandingUnderTheHistoryListKeepsItsSelection();
    TestBookmarkThatIsNotSavedSaysSo();
    TestAPageAndTheListsShowWhatMarkAndRemoveDid();
    TestADoubleClickStaysWithWhatItStartedOn();
    TestTheArmDialogTakesOnlyPressesAimedAtIt();
    TestALandingUnderThePointerIsNotClicked();
    TestAPressOnAWindowInFrontIsNotTheBrowsers();
    TestADoubleClickOnADialogInFrontOpensNothing();
    TestStopTakesBackAWaitingNewTab();
    g_pages.Clear();
    return ::duetos_host_test::finish_main("browser_address_bar");
}
