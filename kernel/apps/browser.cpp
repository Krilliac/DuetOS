#include "apps/browser.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "debug/probes.h"
#include "log/klog.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/video/app_widgets/app_button.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/app_widgets/app_toolbar.h"
#include "drivers/video/app_widgets/widget_group.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/dialog.h"
#include "drivers/video/font8x8.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/scrollbar.h"
#include "drivers/video/theme.h"
#include "fs/fat32.h"
#include "fs/system_reserved.h"
#include "mm/kheap.h"
#include "net/cookies.h"
#include "net/dns_retry.h"
#include "net/http.h"
#include "net/http_content.h"
#include "net/http_pool.h"
#include "net/socket.h"
#include "net/stack.h"
#include "net/stream_poll.h"
#include "net/tls_revocation.h"
#include "net/tls_socket.h"
#include "net/x509_verify.h"
#include "sched/sched.h"
#include "time/tick.h"
#include "time/timekeeper.h"
#include "util/string.h"
#include "apps/browser/assistant_backend.h"
#include "apps/browser/dock_surface.h"
#include "apps/browser/favicon.h"
#include "apps/browser/fetch_guard.h"
#include "apps/browser/fetch_policy.h"
#include "apps/browser/key_route.h"
#include "apps/browser/page_key.h"
#include "apps/browser/omnibox.h"
#include "apps/browser/omnibox_classify.h"
#include "apps/browser/page_canvas.h"
#include "apps/browser/page_source.h"
#include "apps/browser/press_guard.h"
#include "apps/browser/priv_exec.h"
#include "apps/browser/privileged/origin_predicate.h"
#include "apps/browser/start_page.h"
#include "apps/browser/tab_strip.h"
#include "apps/browser/text_fit.h"
#include "apps/browser/tokens.h"
#include "apps/browser/url_origin.h"
#include "apps/text_edit_core.h"
#include "apps/user_scope.h"
#include "crypto/asn1.h"
#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "security/auth.h"
#include "security/login.h"
#include "security/privilege/arm_state.h"
#include "security/privilege/config.h"
#include "security/privilege/scope.h"
#include "sync/spinlock.h"
#include "web/css.h"
#include "web/dom.h"
#include "web/html.h"
#include "web/jpeg.h"
#include "web/js_dom.h"
#include "web/layout.h"
#include "web/paint.h"
#include "web/png.h"
#include "web/priv_binding.h"
#include "web/priv_origin_policy.h"

namespace duetos::apps::browser
{

namespace
{

using duetos::drivers::input::kKeyArrowDown;
using duetos::drivers::input::kKeyArrowUp;
using duetos::drivers::video::FramebufferDrawString;
using duetos::drivers::video::FramebufferFillRect;
using duetos::drivers::video::kWindowInvalid;
using duetos::drivers::video::ThemeCurrent;
using duetos::drivers::video::ThemeRole;
using duetos::drivers::video::WindowHandle;
using duetos::drivers::video::WindowSetContentDraw;

constexpr u32 kUrlCap = 256;
// Fetch budget for downloads and subresources. 64 KiB is the same
// budget the v0 single-slot TCP RX buffer carried.
constexpr u32 kHttpResponseCap = 65536;
constexpr u32 kHtmlFetchCap = 384u * 1024u;
constexpr u32 kStatusCap = 96;
// Assistant dock (Phase 2b): the editable query line + the last backend reply.
constexpr u32 kAssistInputCap = 160;
constexpr u32 kAssistReplyCap = 192;
constexpr u32 kHistoryCap = 32;
constexpr u32 kBookmarkCap = 32;
constexpr u32 kRowH = 10;
// Max links we track for hit-testing / keyboard focus on one page. A
// real page can have hundreds of links; beyond this the extras simply
// aren't clickable (the display list still paints them). 256 covers the
// common case without bloating g_state.
constexpr u32 kLinkRectCap = 256;
// Sentinel for "no link focused" in State::focus_link.
constexpr u32 kNoLink = 0xFFFFFFFFu;
// Bookmarks are per desktop user: BOOKMARK/<8 hex>.TXT (apps/user_scope.h).
// The pre-per-user shared root BOOKMARK.TXT is never read again (its owner
// is unknown) and stays on disk.
constexpr const char kBookmarkDir[] = "BOOKMARK";

enum class Mode : u8
{
    View = 0,
    UrlEdit = 1,
    History = 2,
    Bookmarks = 3,
    AssistantEdit = 4, // typing into the Assistant dock's query line (Phase 2b)
};

struct State
{
    WindowHandle handle;
    Mode mode;

    // URL bar — visible in every mode; in UrlEdit it's the live
    // edit target.
    char url[kUrlCap];
    u32 url_len;

    // Last status line (errors / progress / "OK 200").
    char status[kStatusCap];
    u32 status_code; // last HTTP status if known

    // Assistant dock interactive input (Phase 2b): the editable query line (live
    // while Mode::AssistantEdit) and the last backend reply shown above it.
    char assistant_input[kAssistInputCap];
    u32 assistant_input_len;
    char assistant_reply[kAssistReplyCap];
    volatile bool assistant_in_flight;
    char assistant_query_buf[kAssistInputCap];

    // Landed transport provenance for privileged-origin enforcement (spec §13).
    bool page_redirected;
    bool page_has_spki;
    priv::SpkiPin page_leaf_spki;

    // Vertical scroll offset (in wrapped rows). Used by the History /
    // Bookmarks modal lists. Reset to 0 on a successful fetch.
    u32 scroll_row;

    // Rendered-page scroll offset in DEVICE PIXELS. The render
    // pipeline (ParseHtml -> ComputeStyles -> scripts -> LayoutDocument
    // -> DisplayList) produces a pixel-addressed display list; the View
    // body scrolls it by this offset, clamped to [0, total_height -
    // view_h]. Reset to 0 on a successful fetch.
    i32 scroll_y;

    // Render output, produced by RenderPage in the fetch worker and
    // consumed by DrawBody under the compositor lock. `render_dl` points
    // into `render_arena_buf` (persistent so it outlives DoFetch);
    // `render_total_h` is the laid-out page height in device px;
    // `render_ready` gates DrawBody between the painter path and the
    // legacy "Fetching..." / empty state.
    duetos::web::DisplayList* render_dl;
    i32 render_total_h;
    u32 render_viewport_w;
    // Live body-band height (device px), recorded by DrawBody and the
    // reflow check; the next layout resolves `position: fixed` / `sticky`
    // and the root containing block against it. 0 = not known yet (the
    // layout engine's 600 px default).
    u32 render_viewport_h;
    // Viewport the CURRENT render_dl was laid out at. The reflow check
    // re-lays the page out when the live body band no longer matches.
    u32 render_layout_w;
    u32 render_layout_h;
    // Colour behind the page (0x00RRGGBB): white unless <html> / <body> set
    // one (apps/browser/page_canvas.h). Set with render_dl by RelayoutFromDoc.
    u32 render_canvas_rgb;
    volatile bool render_ready;

    // True when the most recent fetch ENDED IN FAILURE (bad URL, DNS,
    // connect, TLS/cert, OOM, HTTP error). Distinguishes "nothing fetched
    // yet" (show the start page) from "a navigation just failed" (show a
    // clear in-page error). Set pessimistically at the top of DoFetch and
    // cleared once a fetch succeeds.
    bool last_fetch_failed;

    // Link hit-test table, rebuilt by BuildLinkRects after every
    // RenderPage. Each entry is a rect in DOCUMENT coordinates (the same
    // space the display list lives in, before the scroll offset is
    // applied) plus the link's RESOLVED absolute href. Clicks and the
    // focus-cycle test against these. `focus_link` is the index of the
    // keyboard-focused link (kNoLink = none); the painter draws a focus
    // outline around it. See kLinkRectCap.
    struct LinkRect
    {
        duetos::web::Rect rect;
        // How the rect moves with the scroll offset (a link inside a fixed
        // header stays put); copied from the display items it covers.
        duetos::web::ScrollAnchor scroll;
        char href[kUrlCap];
    };
    LinkRect link_rects[kLinkRectCap];
    u32 link_count;
    u32 focus_link; // index into link_rects, or kNoLink

    // History — circular buffer of visited URLs. `idx` points
    // past the most-recent entry; back/forward decrement/increment
    // through `count` entries until either end. Push truncates any
    // forward history (Chrome / Firefox semantics).
    char history[kHistoryCap][kUrlCap];
    u32 history_count;
    u32 history_idx; // current position; 0..history_count
    bool history_replay;

    // Bookmarks — persisted on FAT32 root.
    char bookmarks[kBookmarkCap][kUrlCap];
    u32 bookmark_count;

    // Selection within the active modal list (History or Bookmarks).
    u32 list_selection;

    // Fetch worker handshake. The input thread sets `fetch_url`
    // and `fetch_pending=true`; the worker swaps it to in_flight,
    // runs, then clears the in_flight flag. DrawFn checks
    // `fetch_in_flight` to decide what to paint.
    char fetch_url[kUrlCap];
    // Page that initiated the navigation in `fetch_url` (a followed link),
    // or "" for a browser-initiated one. Written with `fetch_url` by
    // StartFetch before the worker starts; read only by that worker (D-S8).
    char fetch_initiator[kUrlCap];
    volatile bool fetch_in_flight;
    // Stop request for the in-flight navigation (the toolbar's stop X).
    // CompositorLock-protected: set by ClickReload, cleared by StartFetch,
    // read by the fetch worker under the lock before it commits a response.
    bool stop_requested;

    // Interactive scripting handle. Each RenderPage of an HTML page
    // (re)creates ONE retained JS context bound to the freshly-parsed
    // DOM root (`page_doc`) out of the render arena, runs every <script>
    // against it so listeners persist, and keeps it alive until the next
    // RenderPage. A user click then hit-tests the display list back to a
    // DOM node and dispatches a bubbling `click` through `page_ctx`, so
    // page JS click handlers fire (on buttons / divs / anything), not just
    // anchors. Both are nullptr before the first render, on a non-HTML
    // page, on a download (no RenderPage), or if context creation fails —
    // callers MUST null-check and fall back to link-only navigation.
    // The pointers reference the persistent render arena + the file-static
    // singleton context, both of which outlive DoFetch.
    duetos::web::JsDomContext* page_ctx;
    duetos::web::Node* page_doc;
};

constinit State g_state = {};

// The outcome of the last thing the user asked for (Mark, Remove, Save, a
// download, ...), painted under the page or the list (DrawNotice). Unlike
// g_state.status, which says how the page's load went, it is not kept per tab:
// it goes when the tab goes elsewhere or another one is selected.
constinit char g_notice[kStatusCap] = {};

// What the last presses were on (BrowserMouseInput, BrowserOnDoubleClick).
constinit PressGuard g_press_guard{};
constinit u32 g_page_serial = 0;        // counts rendered pages: two of them are two things to press
constinit u64 g_history_moved_tick = 0; // when the history rows last changed places

// ---------------------------------------------------------------
// Render pipeline backing storage. All of this is single-page —
// each RenderPage rebuilds the DOM / styles / display list from the
// raw HTML, so we keep ONE persistent arena (the display list it
// produces must outlive DoFetch because DrawBody paints it later).
//
//   - kRenderArenaBytes: the DOM (+ runtime nodes created by click
//     handlers) for one page. 1 MiB; with styles/layout moved to the
//     layout arena, the whole budget is the DOM's, so handler mutations
//     (textContent/innerHTML) have far more headroom before exhaustion.
//   - kLayoutArenaBytes: stylesheets + style map + display list. RESET
//     on every (re)layout (RelayoutFromDoc), so it never grows across
//     re-renders — only the DOM arena does (see the GAP in RelayoutFromDoc).
//   - kCanvasW/kCanvasH: the off-screen RGBA8888 compose surface the
//     painter draws into before blitting to the framebuffer. Sized to
//     a generous window content area; oversize windows clip to this.
//   - Image cache: up to kImageCacheCap decoded images keyed by URL,
//     each decoded into its own slice of kImageArenaBytes.
// ---------------------------------------------------------------
constexpr u32 kRenderArenaBytes = 1024u * 1024u;
constexpr u32 kLayoutArenaBytes = 1024u * 1024u;
constexpr u32 kCanvasW = 1024u;
constexpr u32 kCanvasH = 1024u;
constexpr u32 kImageArenaBytes = 4u * 1024u * 1024u;
constexpr u32 kImageCacheCap = 16u;

alignas(16) u8 g_render_arena_buf[kRenderArenaBytes];
alignas(16) u8 g_layout_arena_buf[kLayoutArenaBytes];
alignas(16) u8 g_canvas[kCanvasW * kCanvasH * 4u];
alignas(16) u8 g_image_arena_buf[kImageArenaBytes];

struct ImageCacheEntry
{
    char url[kUrlCap];
    duetos::web::PaintImage img; // rgba==nullptr => decode failed (placeholder)
    bool used;
};

struct ImageCache
{
    ImageCacheEntry entries[kImageCacheCap];
    u32 count;
    duetos::web::PngArena arena; // bump over g_image_arena_buf
    // Page URL the current cache was resolved against (for relative
    // <img src> resolution). Reset per RenderPage.
    char page_url[kUrlCap];
};

constinit ImageCache g_images = {};

// Logout fence for navigation workers. BrowserResetForLogout increments
// g_reset_epoch; StartFetch copies it into g_fetch_epoch before the worker
// starts, and the worker keeps its own copy for the whole navigation. Every
// worker write into g_state / the tab table / history / downloads happens
// under CompositorLock after FetchEpochCurrentLocked(epoch), so a response
// that lands after a logout (or a session replacement) is dropped instead of
// being written into the next user's browser. Both are CompositorLock-protected.
constinit u32 g_reset_epoch = 0;
constinit u32 g_fetch_epoch = 0;

// Overall deadline and cancellation of running fetches (apps/browser/fetch_guard.h).
// g_fetch_guards is guarded by g_fetch_guard_lock, a leaf lock. The cancel
// counter is atomic: Stop and logout bump it under CompositorLock while the
// transport callbacks read it with no lock held.
duetos::sync::SpinLock g_fetch_guard_lock;
constinit FetchGuardTable g_fetch_guards = {};
constinit u32 g_fetch_cancel_seq = 0;
constinit u32 g_fetch_start_seq = 0; // counter when StartFetch ran; CompositorLock-protected
constexpr u64 kNavBudgetTicks = 60U * 100U;
constexpr u64 kSubresourceBudgetTicks = 20U * 100U;
constexpr u64 kAssistantBudgetTicks = 180U * 100U; // a model may think for a minute or more

u32 FetchCancelSeq()
{
    return __atomic_load_n(&g_fetch_cancel_seq, __ATOMIC_ACQUIRE);
}

// Caller holds CompositorLock. Every fetch running now ends at its next wait.
void FetchCancelAllLocked()
{
    __atomic_add_fetch(&g_fetch_cancel_seq, 1u, __ATOMIC_RELEASE);
}

// Stop the navigation in flight: its network wait ends at once and the worker
// discards what it has. Caller holds CompositorLock.
void RequestStopLocked()
{
    g_state.stop_requested = true;
    FetchCancelAllLocked();
}

FetchStop FetchStopReason()
{
    const u64 task = sched::CurrentTaskId();
    const u64 now = duetos::time::TickCount();
    const u32 seq = FetchCancelSeq();
    duetos::sync::SpinLockGuard guard(g_fetch_guard_lock);
    return g_fetch_guards.Check(task, now, seq);
}

// Must the calling task's fetch end now? Also the TLS layer's interrupt hook,
// so it answers false for tasks that are not fetching for the browser.
bool BrowserFetchInterrupted()
{
    return FetchStopReason() != FetchStop::None;
}

// The TLS layer's silence-limit hook: 0 unless the task's fetch set its own.
u64 BrowserFetchIdleTicks()
{
    const u64 task = sched::CurrentTaskId();
    duetos::sync::SpinLockGuard guard(g_fetch_guard_lock);
    return g_fetch_guards.IdleTicks(task);
}

// Arms the calling task's guard for its lifetime. Stack-only, single task.
class FetchGuardScope
{
  public:
    FetchGuardScope(u64 budget_ticks, u32 cancel_seq)
    {
        const u64 task = sched::CurrentTaskId();
        const u64 now = duetos::time::TickCount();
        duetos::sync::SpinLockGuard guard(g_fetch_guard_lock);
        m_armed = g_fetch_guards.Enter(task, now, budget_ticks, cancel_seq);
    }
    ~FetchGuardScope()
    {
        duetos::sync::SpinLockGuard guard(g_fetch_guard_lock);
        g_fetch_guards.Leave(m_armed);
    }
    FetchGuardScope(const FetchGuardScope&) = delete;
    FetchGuardScope& operator=(const FetchGuardScope&) = delete;
    bool Armed() const { return m_armed.slot != FetchGuardTable::kNoSlot; }
    // The server may be silent this long from now on (TLS reads only).
    void AllowSilence(u64 idle_ticks)
    {
        const u64 task = sched::CurrentTaskId();
        duetos::sync::SpinLockGuard guard(g_fetch_guard_lock);
        g_fetch_guards.AllowSilence(task, idle_ticks);
    }

  private:
    FetchGuardTable::Armed m_armed{};
};

// Caller holds CompositorLock.
bool FetchEpochCurrentLocked(u32 epoch)
{
    return epoch == g_reset_epoch;
}

// SameSite initiator StartFetchFromPage hands to StartFetch (D-S8). Set and
// consumed within one CompositorLock-held call; nullptr otherwise.
constinit const char* g_nav_initiator_pending = nullptr;

// ---------------------------------------------------------------
// Pass D chrome: AppToolbar (back) + 7 AppButton entries
// (BACK / FWD / RLD / HIST / BMRK / MARK / SAVE) + 3 AppLabel
// rows (URL bar, status line, footer hint). The 7 nav buttons
// duplicate the keyboard shortcuts B / F / R / H / L / M / S so
// the chrome stays discoverable without forcing fresh users to
// memorise the footer hint.
//
// Carve-outs that stay raw paint:
//   - URL bar with the crude '_' cursor sits in the AppLabel
//     text buffer (re-composed each frame from g_state.url +
//     mode), but the live caret rendering would clash with
//     AppInput's own focus-driven caret and keystroke handling
//     — Browser's URL editing is mode-gated by Mode::UrlEdit,
//     not by mouse focus, so AppInput's contract doesn't fit.
//   - Modal History / Bookmarks lists keep their custom hit-
//     highlight + selection band (heterogeneous rows + key-
//     driven cursor — AppListRow's per-row click handler
//     doesn't reproduce the j/k navigation semantics).
//   - Body view (HTML-stripped text + scrollbar) stays raw
//     paint — wrapping is computed inline against the live
//     glyph cell, not by a widget primitive.
//
// Layout: toolbar (kToolbarH=28) + URL bar (kRowH+4) +
// status row (kRowH+2) + body band + footer hint (kFooterH=12).

constexpr u32 kToolbarH = 28U;
constexpr u32 kToolbarBtnW = 56U;
constexpr u32 kToolbarBtnH = 22U;
constexpr u32 kToolbarBtnGap = 4U;
constexpr u32 kToolbarPadX = 4U;
constexpr u32 kToolbarPadY = 3U;
constexpr u32 kUrlBarH = kRowH + 4U;
constexpr u32 kUrlBarPadX = 4U;
constexpr u32 kStatusRowH = kRowH + 2U;
constexpr u32 kFooterH = 12U;
constexpr u32 kListTitleH = 4U + kRowH * 2U; // title band of the History / Bookmarks list
// Tab strip band above the toolbar (shell redesign Phase 1). The existing
// toolbar/url/status chrome is anchored kTabStripH lower; the strip is
// painted in [cy, cy+kTabStripH].
constexpr u32 kTabStripH = 30U;

// Live tab model: one page rendered at a time; switching/closing/opening
// tabs persists per-tab URL, title, accent, and scrollY and activates the
// newly selected tab cleanly.
TabStrip g_tabs;
// Unified omnibox + the two dockable surfaces (Assistant / Library) + the
// new-tab start page (shell redesign Phase 1).
Omnibox g_omni;
// Address bar editing: caret, selection and scroll over g_state.url
// (apps/text_edit_core.h). CompositorLock-protected, like g_state.
constinit duetos::apps::LineEdit g_url_edit{};
// An address entered while another page was loading: BrowserTick goes there
// once that load has let go of the fetch token. Empty when nothing waits. It
// belongs to the active tab: whatever else changes what that tab shows, or
// which tab is active, drops it (StartFetch, ActivateTab, ShowBlankTab,
// RenderWelcomePage).
constinit char g_queued_nav[kUrlCap] = {};
// Ctrl+T or the tab strip's '+' while a page was loading: that load is being
// stopped and BrowserTick opens the tab once the fetch token is free
// (OpenPendingNewTabLocked). The address bar is the new tab's from the
// request on. CompositorLock-protected.
constinit bool g_new_tab_pending = false;
// The address text starts this far into the pill (after the lock / globe).
constexpr u32 kPillTextInset = 28U;
DockSurface g_assistant;
DockSurface g_library;
StartPage g_startpage;
constexpr u32 kNavBtnCount = 7U;

// Hover + tab-scroll + Library dock state maintained by BrowserMouseInput
// and sampled by DrawTabStrip / DrawToolbar / DrawLibrarySurface /
// BrowserOnWheel under the compositor lock.
TabHit g_hover_tab{};
OmniHit g_hover_omni{};
constinit bool g_hover_home = false;
constinit bool g_cursor_in_tab_strip = false;
DownloadLog g_downloads{};
constinit LibrarySection g_library_section = LibrarySection::Bookmarks;
constinit u32 g_library_scroll = 0U;
LibraryHit g_hover_library{};
AssistantSession g_assist_session{};
AssistantHit g_hover_assistant{};
StartHit g_hover_start{};
constinit bool g_cursor_in_library = false;
// Scroll offset to restore on the next RenderPage after switching back to
// a previously scrolled tab. Consumed and reset to 0 by RenderPage.
constinit i32 g_pending_restore_scroll_y = 0;

tokens::BrowserPalette ActiveBrowserPalette()
{
    const auto& th = ThemeCurrent();
    return tokens::ResolvePalette(th.role_client[static_cast<u32>(ThemeRole::Browser)]);
}

// Per-tab independent render, history, scroll, and JsDomContext backing table.
// Slot 0 reuses the static g_render_arena_buf / g_layout_arena_buf (zero extra
// heap needed at boot/selftest); additional tabs lazily allocate bounded
// 256 KiB DOM + 256 KiB layout arenas via KMalloc and KFree them cleanly on
// tab close (DestroyTabRuntime).
constexpr u32 kTabDynDomArenaBytes = 512u * 1024u;
constexpr u32 kTabDynLayoutArenaBytes = 512u * 1024u;

struct TabRuntime
{
    u32 tab_id = 0; // 0 = unused slot
    bool in_use = false;
    char url[kUrlCap] = {};
    u32 url_len = 0;
    char page_url[kUrlCap] = {};
    char status[kStatusCap] = {};
    u32 status_code = 0;
    char history[kHistoryCap][kUrlCap] = {};
    u32 history_count = 0;
    u32 history_idx = 0;
    i32 scroll_y = 0;

    u8* dom_buf = nullptr;
    u32 dom_buf_cap = 0;
    bool dom_buf_owned = false;
    duetos::web::Arena dom_arena{nullptr, 0};

    u8* layout_buf = nullptr;
    u32 layout_buf_cap = 0;
    bool layout_buf_owned = false;
    duetos::web::Arena layout_arena{nullptr, 0};

    duetos::web::DisplayList* render_dl = nullptr;
    i32 render_total_h = 0;
    u32 render_viewport_w = 0;
    u32 render_layout_w = 0;
    u32 render_layout_h = 0;
    u32 render_canvas_rgb = 0x00FFFFFFu;
    bool render_ready = false;
    bool last_fetch_failed = false;

    duetos::web::JsDomContext* page_ctx = nullptr;
    duetos::web::Node* page_doc = nullptr;

    bool page_redirected = false;
    bool page_has_spki = false;
    priv::SpkiPin page_leaf_spki{};

    State::LinkRect link_rects[kLinkRectCap] = {};
    u32 link_count = 0;
    u32 focus_link = kNoLink;

    // Reset all fields in-place without constructing a ~78 KiB TabRuntime{}
    // temporary on the 128 KiB kernel stack.
    void Reset()
    {
        tab_id = 0;
        in_use = false;
        url[0] = '\0';
        url_len = 0;
        page_url[0] = '\0';
        status[0] = '\0';
        status_code = 0;
        history_count = 0;
        history_idx = 0;
        scroll_y = 0;
        dom_buf = nullptr;
        dom_buf_cap = 0;
        dom_buf_owned = false;
        dom_arena = duetos::web::Arena{nullptr, 0};
        layout_buf = nullptr;
        layout_buf_cap = 0;
        layout_buf_owned = false;
        layout_arena = duetos::web::Arena{nullptr, 0};
        render_dl = nullptr;
        render_total_h = 0;
        render_viewport_w = 0;
        render_layout_w = 0;
        render_layout_h = 0;
        render_canvas_rgb = 0x00FFFFFFu;
        render_ready = false;
        last_fetch_failed = false;
        page_ctx = nullptr;
        page_doc = nullptr;
        page_redirected = false;
        page_has_spki = false;
        page_leaf_spki = priv::SpkiPin{};
        link_count = 0;
        focus_link = kNoLink;
    }
};

TabRuntime g_tab_runtimes[kMaxTabs];

// Committed URL + source per tab (heap, sized to each page).
PageStore g_pages(mm::KMalloc, mm::KFree);

u32 ActiveTabHandleId()
{
    const u32 tid = g_tabs.ActiveTabId();
    return (tid != 0u) ? tid : duetos::web::kJsDomDefaultTabId;
}

TabRuntime* FindTabRuntime(u32 tab_id)
{
    for (u32 i = 0u; i < kMaxTabs; ++i)
    {
        if (g_tab_runtimes[i].in_use && g_tab_runtimes[i].tab_id == tab_id)
            return &g_tab_runtimes[i];
    }
    return nullptr;
}

TabRuntime* FindOrAllocTabRuntime(u32 tab_id)
{
    if (TabRuntime* existing = FindTabRuntime(tab_id))
        return existing;
    u32 slot = kMaxTabs;
    for (u32 i = 0u; i < kMaxTabs; ++i)
    {
        if (!g_tab_runtimes[i].in_use)
        {
            slot = i;
            break;
        }
    }
    if (slot >= kMaxTabs)
        return nullptr;

    TabRuntime& tr = g_tab_runtimes[slot];
    tr.Reset();
    tr.tab_id = tab_id;
    tr.in_use = true;
    tr.focus_link = kNoLink;

    if (slot == 0u)
    {
        tr.dom_buf = g_render_arena_buf;
        tr.dom_buf_cap = kRenderArenaBytes;
        tr.dom_buf_owned = false;
        tr.layout_buf = g_layout_arena_buf;
        tr.layout_buf_cap = kLayoutArenaBytes;
        tr.layout_buf_owned = false;
    }
    else
    {
        tr.dom_buf = static_cast<u8*>(mm::KMalloc(kTabDynDomArenaBytes));
        tr.layout_buf = static_cast<u8*>(mm::KMalloc(kTabDynLayoutArenaBytes));
        if (tr.dom_buf == nullptr || tr.layout_buf == nullptr)
        {
            if (tr.dom_buf != nullptr)
                mm::KFree(tr.dom_buf);
            if (tr.layout_buf != nullptr)
                mm::KFree(tr.layout_buf);
            tr.Reset();
            return nullptr;
        }
        tr.dom_buf_cap = kTabDynDomArenaBytes;
        tr.dom_buf_owned = true;
        tr.layout_buf_cap = kTabDynLayoutArenaBytes;
        tr.layout_buf_owned = true;
    }
    tr.dom_arena = duetos::web::Arena(tr.dom_buf, tr.dom_buf_cap);
    tr.layout_arena = duetos::web::Arena(tr.layout_buf, tr.layout_buf_cap);
    return &tr;
}

void DestroyTabRuntime(u32 tab_id)
{
    duetos::web::JsDomContextDestroyForTab(tab_id);
    g_pages.Drop(tab_id);
    TabRuntime* tr = FindTabRuntime(tab_id);
    if (tr == nullptr)
        return;
    if (tr->dom_buf_owned && tr->dom_buf != nullptr)
        mm::KFree(tr->dom_buf);
    if (tr->layout_buf_owned && tr->layout_buf != nullptr)
        mm::KFree(tr->layout_buf);
    tr->Reset();
}

void SaveActiveTabRuntime(u32 tab_id)
{
    TabRuntime* tr = FindOrAllocTabRuntime(tab_id);
    if (tr == nullptr)
        return;
    // The tab's own address, never the bar's text (g_state.url): that can be
    // half typed, or an address that still waits for a load to end.
    const PageSource* page = g_pages.Find(tab_id);
    const char* address = (page != nullptr) ? page->url : "";
    u32 address_len = 0u;
    for (; address_len + 1u < kUrlCap && address[address_len] != '\0'; ++address_len)
        tr->url[address_len] = address[address_len];
    for (u32 i = address_len; i < kUrlCap; ++i)
        tr->url[i] = '\0';
    tr->url_len = address_len;
    for (u32 i = 0u; i < kUrlCap; ++i)
        tr->page_url[i] = g_images.page_url[i];
    for (u32 i = 0u; i < kStatusCap; ++i)
        tr->status[i] = g_state.status[i];
    tr->status_code = g_state.status_code;
    tr->history_count = g_state.history_count;
    tr->history_idx = g_state.history_idx;
    for (u32 h = 0u; h < g_state.history_count && h < kHistoryCap; ++h)
    {
        for (u32 k = 0u; k < kUrlCap; ++k)
            tr->history[h][k] = g_state.history[h][k];
    }
    tr->scroll_y = g_state.scroll_y;
    tr->render_dl = g_state.render_dl;
    tr->render_total_h = g_state.render_total_h;
    tr->render_viewport_w = g_state.render_viewport_w;
    tr->render_layout_w = g_state.render_layout_w;
    tr->render_layout_h = g_state.render_layout_h;
    tr->render_canvas_rgb = g_state.render_canvas_rgb;
    tr->render_ready = g_state.render_ready;
    tr->last_fetch_failed = g_state.last_fetch_failed;
    tr->page_ctx = g_state.page_ctx;
    tr->page_doc = g_state.page_doc;
    tr->page_redirected = g_state.page_redirected;
    tr->page_has_spki = g_state.page_has_spki;
    tr->page_leaf_spki = g_state.page_leaf_spki;
    tr->link_count = g_state.link_count;
    tr->focus_link = g_state.focus_link;
    for (u32 i = 0u; i < g_state.link_count && i < kLinkRectCap; ++i)
        tr->link_rects[i] = g_state.link_rects[i];
}

bool RestoreTabRuntime(u32 tab_id)
{
    TabRuntime* tr = FindTabRuntime(tab_id);
    if (tr == nullptr)
        return false;
    for (u32 i = 0u; i < kUrlCap; ++i)
    {
        g_state.url[i] = tr->url[i];
        g_images.page_url[i] = tr->page_url[i];
    }
    g_state.url_len = tr->url_len;
    for (u32 i = 0u; i < kStatusCap; ++i)
        g_state.status[i] = tr->status[i];
    g_state.status_code = tr->status_code;
    g_state.history_count = tr->history_count;
    g_state.history_idx = tr->history_idx;
    for (u32 h = 0u; h < tr->history_count && h < kHistoryCap; ++h)
    {
        for (u32 k = 0u; k < kUrlCap; ++k)
            g_state.history[h][k] = tr->history[h][k];
    }
    g_state.scroll_y = tr->scroll_y;
    g_state.render_dl = tr->render_dl;
    g_state.render_total_h = tr->render_total_h;
    g_state.render_viewport_w = tr->render_viewport_w;
    g_state.render_layout_w = tr->render_layout_w;
    g_state.render_layout_h = tr->render_layout_h;
    g_state.render_canvas_rgb = tr->render_canvas_rgb;
    g_state.render_ready = tr->render_ready;
    g_state.last_fetch_failed = tr->last_fetch_failed;
    g_state.page_ctx = tr->page_ctx;
    g_state.page_doc = tr->page_doc;
    g_state.page_redirected = tr->page_redirected;
    g_state.page_has_spki = tr->page_has_spki;
    g_state.page_leaf_spki = tr->page_leaf_spki;
    g_state.link_count = tr->link_count;
    g_state.focus_link = tr->focus_link;
    for (u32 i = 0u; i < tr->link_count && i < kLinkRectCap; ++i)
        g_state.link_rects[i] = tr->link_rects[i];
    if (tr->page_ctx != nullptr)
        (void)duetos::web::JsDomContextSwitchTab(tab_id);
    return tr->render_ready && tr->render_dl != nullptr;
}

bool MaybeReflowForDockChange();
u32 ContentViewHeight();
void FetchAndStoreActiveTabFavicon(u32 epoch, const char* page_url);
bool BrowserRemoteLlmTransport(const RemoteLlmRequest& req, char* respBuf, u32 respCap, u32* respLen, u32* httpStatus,
                               void* ctx);

void ShowBlankTab();
void SyncActiveTabFromState(const char* title_override = nullptr);
void EnsureActiveTabVisible();
void ActivateTab(u32 idx, bool save_outgoing_scroll = true);
void RenderWelcomePage();
bool BrowserClientRect(u32* cx, u32* cy, u32* cw, u32* ch);

// ---------------------------------------------------------------
// Privileged-Origin Mode (spec §13). The browser owns ONE per-tab arm
// state for the single live page (Phase 1 renders one tab at a time).
// Arming is gated on PrivConfig.available && the live navigation being
// the privileged origin; the armed chrome (crimson omnibox, shield
// glyph, warning ribbon, red tab accent + content border) is the sole
// trust signal because the page can never draw chrome. A reconfirm
// dialog (g_priv_confirm) sits between the arm affordance and Arm().
// ---------------------------------------------------------------
duetos::security::privilege::PrivTab g_priv{};
// The Client-A (browser) bind handed to the page's JS context on arm. Its
// back-pointers (tab => g_priv; roots => the persistent boot config) outlive
// the JsDomContext, so the window.duetos.* host objects stay valid for the
// context's lifetime. Re-initialised on every PrivArm.
duetos::web::priv::PrivBind g_priv_bind{};
// Index of the signed-policy origin entry the tab was armed for (DP-22), or
// -1. Set by PrivArm; a navigation or landed page that matches a DIFFERENT
// entry (even one also in the policy) auto-disarms, so one origin's caps
// never carry over to another. Same lock discipline as g_priv.
duetos::i32 g_priv_origin_idx = -1;
// Reconfirm dialog gate: true while the modal "really arm?" prompt is up.
// The dialog is chrome-drawn + chrome-handled (the page cannot suppress or
// satisfy it).
constinit bool g_priv_confirm = false;
// What the open dialog offers (DP-22): the signed-policy entry index and the
// binding classes PrivArm would grant (default arm scope AND that entry's
// bindings), captured when the dialog opened. The dialog draws exactly this,
// and "Arm access" arms only while the live page still matches the SAME
// entry, so the user confirms the origin that is actually granted. Same lock
// discipline as g_priv_confirm. Meaningless while g_priv_confirm is false.
constinit duetos::i32 g_priv_confirm_idx = -1;
constinit duetos::u16 g_priv_confirm_bindings = 0;
// Arm-state epoch, CompositorLock-protected: bumped on every arm / disarm
// (PrivArm, PrivDisarm, StartFetch's navigation auto-disarm). PrivFetchExec
// drops CompositorLock across its network I/O and compares this on re-lock,
// so a kill switch that lands mid-fetch keeps the response from the page.
constinit u32 g_priv_epoch = 0;
// A disarm whose sandboxed Reload() was refused because a navigation or a
// brokered fetch owned fetch_in_flight. CompositorLock-protected; BrowserTick
// performs the reload once the token is free.
constinit bool g_priv_reload_pending = false;
// A logout that landed while fetch_in_flight was owned (e.g. a parked
// privileged net.fetch). Authority and non-DOM user data are scrubbed at once,
// while tab runtimes / JS contexts stay alive until the suspended call unwinds.
constinit bool g_logout_teardown_pending = false;
void CompleteDeferredLogoutTeardownLocked();
// Full-width warning ribbon height, painted under the toolbar ONLY while
// armed (no layout shift when disarmed — chrome is byte-for-byte as today).
constexpr u32 kPrivRibbonH = 22U;
// Forward decls: the armed-chrome predicate + ribbon-height helper are defined
// further down (next to the draw code) but referenced by the layout/scroll/
// hit-test math above it (top-band reserves include the ribbon while armed).
bool PrivShouldRenderArmed();
u32 PrivRibbonH();

using duetos::drivers::video::ChromeTextRole;
using duetos::drivers::video::ChromeTextWeight;
using duetos::drivers::video::app_widgets::AppButton;
using duetos::drivers::video::app_widgets::AppLabel;
using duetos::drivers::video::app_widgets::AppToolbar;
using duetos::drivers::video::app_widgets::Compose;
using duetos::drivers::video::app_widgets::Event;
using duetos::drivers::video::app_widgets::EventKind;
using duetos::drivers::video::app_widgets::EventResult;
using duetos::drivers::video::app_widgets::MakeWidgetGroup;
using duetos::drivers::video::app_widgets::Rect;

// AppLabel stores text by pointer so the buffers must outlive
// every Paint. DrawFn re-renders them each frame.
constinit char g_urlbar_text[kUrlCap + 8] = {};
constinit char g_footer_text[96] = {};

// Forward decls for the toolbar click trampolines (defined
// below; they have to live above the constinit g_browser that
// captures them by function-pointer value).
void ClickBack();
void ClickForward();
void ClickReload();
void ClickHistory();
void ClickBookmarks();
void ClickMark();
void ClickSave();

// Toolbar (back), then 7 nav AppButtons, then URL-bar label,
// status label, footer label. Reverse declaration order is
// dispatch order — buttons get first refusal on clicks.
constinit auto g_browser = MakeWidgetGroup(AppToolbar{}, AppButton{}, AppButton{}, AppButton{}, AppButton{},
                                           AppButton{}, AppButton{}, AppButton{}, AppLabel{}, AppLabel{}, AppLabel{});

constinit bool g_browser_bound = false;
constinit bool g_prev_left_down = false;
constinit bool g_self_test_passed = false;

// Walk the recursive WidgetChain by hand to grab a stable
// pointer to each nav button. Chain order mirrors the
// MakeWidgetGroup argument list (toolbar -> 7 buttons -> 3
// labels).
AppButton* NavButton(u32 i)
{
    auto& a = g_browser.chain.tail; // toolbar -> btn[0]
    auto& b = a.tail;               // btn[0]   -> btn[1]
    auto& c = b.tail;               // btn[1]   -> btn[2]
    auto& d = c.tail;               // btn[2]   -> btn[3]
    auto& e = d.tail;               // btn[3]   -> btn[4]
    auto& f = e.tail;               // btn[4]   -> btn[5]
    auto& g = f.tail;               // btn[5]   -> btn[6]
    AppButton* btns[kNavBtnCount] = {&a.head, &b.head, &c.head, &d.head, &e.head, &f.head, &g.head};
    return btns[i];
}

// AppLabel accessors — URL bar / status / footer sit at chain
// positions 8, 9, 10 (zero-indexed) after the 1 toolbar + 7
// buttons.
AppLabel& UrlBarLabel()
{
    return g_browser.chain.tail.tail.tail.tail.tail.tail.tail.tail.head;
}
AppLabel& StatusLabel()
{
    return g_browser.chain.tail.tail.tail.tail.tail.tail.tail.tail.tail.head;
}
AppLabel& FooterLabel()
{
    return g_browser.chain.tail.tail.tail.tail.tail.tail.tail.tail.tail.tail.head;
}

void BindBrowserOnce()
{
    if (g_browser_bound)
        return;
    g_browser_bound = true;

    auto& toolbar = g_browser.chain.head;
    toolbar.bg_rgb = 0; // theme.taskbar_bg

    static const char* const kNavLabels[kNavBtnCount] = {"BACK", "FWD", "RLD", "HIST", "BMRK", "MARK", "SAVE"};
    using ClickFn = void (*)();
    static constexpr ClickFn kNavClicks[kNavBtnCount] = {ClickBack,      ClickForward, ClickReload, ClickHistory,
                                                         ClickBookmarks, ClickMark,    ClickSave};
    for (u32 i = 0; i < kNavBtnCount; ++i)
    {
        AppButton* btn = NavButton(i);
        btn->label = kNavLabels[i];
        btn->on_click = kNavClicks[i];
        btn->weight = ChromeTextWeight::Regular;
        btn->bg_rgb = 0; // theme role default
        btn->fg_rgb = 0x00101828U;
    }

    auto& url = UrlBarLabel();
    url.text = g_urlbar_text;
    url.role = ChromeTextRole::Body;
    url.weight = ChromeTextWeight::Regular;
    url.fg_rgb = 0x00181828U;
    url.bg_rgb = 0;
    url.align_left = true;

    auto& status = StatusLabel();
    status.text = g_state.status;
    status.role = ChromeTextRole::Caption;
    status.weight = ChromeTextWeight::Regular;
    status.fg_rgb = 0x00404858U;
    status.bg_rgb = 0;
    status.align_left = true;

    auto& footer = FooterLabel();
    footer.text = g_footer_text;
    footer.role = ChromeTextRole::Caption;
    footer.weight = ChromeTextWeight::Regular;
    footer.fg_rgb = 0x00181828U;
    footer.bg_rgb = 0x00C8C8B8U;
    footer.align_left = true;
}

// Re-anchor the toolbar + buttons + labels to the live client
// rect. Called from DrawFn before PaintAll and from
// BrowserMouseInput before DispatchEvent so hit-tests + visuals
// stay consistent across window moves / resizes.
void RebindBrowserBounds(u32 cx, u32 cy, u32 cw, u32 ch)
{
    auto& toolbar = g_browser.chain.head;
    toolbar.bounds = Rect{cx, cy, cw, kToolbarH};

    for (u32 i = 0; i < kNavBtnCount; ++i)
    {
        const u32 bx = cx + kToolbarPadX + i * (kToolbarBtnW + kToolbarBtnGap);
        NavButton(i)->bounds = Rect{bx, cy + kToolbarPadY, kToolbarBtnW, kToolbarBtnH};
    }

    // URL bar sits directly below the toolbar; status line
    // sits below that. Both span the full client width
    // (carve-out: the '_' caret in UrlEdit mode is appended
    // into g_urlbar_text by RefreshUrlBarText below).
    const u32 urlbar_y = cy + kToolbarH;
    const u32 status_y = urlbar_y + kUrlBarH;
    UrlBarLabel().bounds =
        Rect{cx + kUrlBarPadX, urlbar_y, (cw > 2U * kUrlBarPadX) ? cw - 2U * kUrlBarPadX : cw, kUrlBarH};
    StatusLabel().bounds =
        Rect{cx + kUrlBarPadX, status_y, (cw > 2U * kUrlBarPadX) ? cw - 2U * kUrlBarPadX : cw, kStatusRowH};

    // Footer hint band along the bottom of the client area.
    const u32 fy = (ch > kFooterH) ? cy + ch - kFooterH : cy;
    const u32 fw = (cw > 2U * kUrlBarPadX) ? cw - 2U * kUrlBarPadX : cw;
    FooterLabel().bounds = Rect{cx + kUrlBarPadX, fy, fw, kFooterH};
}

// Re-compose g_urlbar_text from live state. Mirrors the old
// inline build in DrawHeader: '>' prefix when in UrlEdit mode,
// then the URL itself, then a '_' caret when in UrlEdit mode.
void RefreshUrlBarText()
{
    u32 bp = 0;
    g_urlbar_text[bp++] = (g_state.mode == Mode::UrlEdit) ? '>' : ' ';
    g_urlbar_text[bp++] = ' ';
    for (u32 i = 0; i < g_state.url_len && bp + 1 < sizeof(g_urlbar_text); ++i)
        g_urlbar_text[bp++] = g_state.url[i];
    if (g_state.mode == Mode::UrlEdit && bp + 1 < sizeof(g_urlbar_text))
        g_urlbar_text[bp++] = '_';
    g_urlbar_text[bp] = '\0';
}

// Re-compose g_footer_text. The legacy DrawFn paints a static
// hint; we keep the same shape so the migration is a wash from
// the user's perspective.
void RefreshFooterText()
{
    static const char kHint[] =
        "U:URL  B:BACK  F:FWD  R:RELOAD  H:HIST  L:BMARK  M:MARK  S:SAVE  J/K:SCROLL  n/N:LINK  ENTER:GO";
    u32 i = 0;
    for (; kHint[i] != '\0' && i + 1 < sizeof(g_footer_text); ++i)
        g_footer_text[i] = kHint[i];
    g_footer_text[i] = '\0';
}

// Forward declarations.
void DoFetch(const char* url);
void RescanBookmarks();
bool SaveBookmarks();
bool TryParseDottedQuad(const char* host, net::Ipv4Address* out);
void BuildLinkRects(const char* page_url);
void StartFetch(const char* url);
void StartFetchFromPage(const char* url, const char* initiator_url);

// ---------------------------------------------------------------
// String helpers — kept self-contained so the browser doesn't
// need a dependency on whatever string library evolves.
// ---------------------------------------------------------------

u32 StrLen(const char* s)
{
    u32 n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

bool StrEqI(const char* a, const char* b)
{
    auto up = [](char c) { return (c >= 'a' && c <= 'z') ? static_cast<char>(c - ('a' - 'A')) : c; };
    while (*a != '\0' && *b != '\0')
    {
        if (up(*a) != up(*b))
            return false;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

void StrCopyCap(char* dst, u32 cap, const char* src)
{
    u32 i = 0;
    for (; i + 1 < cap && src[i] != '\0'; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}

// Returns false when `src` had to be cut to fit.
bool StrAppend(char* dst, u32 cap, const char* src)
{
    u32 len = StrLen(dst);
    u32 i = 0;
    for (; src[i] != '\0' && len + 1 < cap; ++i)
    {
        dst[len++] = src[i];
    }
    dst[len] = '\0';
    return src[i] == '\0';
}

void StatusSet(const char* msg)
{
    StrCopyCap(g_state.status, kStatusCap, msg);
}

void NoticeSet(const char* msg)
{
    StrCopyCap(g_notice, kStatusCap, msg);
}

// The address bar's edit state, attached to g_state.url. That buffer is the
// user's text only while the bar has the keyboard (Mode::UrlEdit); otherwise
// it mirrors the tab's address (ActiveTabAddress, restored by SetMode).
// Navigation, a tab switch and logout rewrite it directly, so the length is
// re-read and the caret / selection pulled back inside the text on every use.
duetos::apps::LineEdit& UrlBar()
{
    u32 len = 0;
    while (len + 1 < kUrlCap && g_state.url[len] != '\0')
        ++len;
    g_state.url_len = len;
    g_url_edit.text = g_state.url;
    g_url_edit.cap = kUrlCap;
    g_url_edit.len = len;
    g_url_edit.Clamp();
    return g_url_edit;
}

// Publish an edit: the rest of the browser reads g_state.url_len.
void UrlBarCommit()
{
    g_state.url_len = g_url_edit.len;
}

// The address of the page the active tab shows or is loading: its PageStore
// record, which StartFetch and the fetch worker write and the address bar's
// edit buffer never does. Empty on a blank tab. Borrowed until the next
// g_pages write; caller holds CompositorLock.
const char* ActiveTabAddress()
{
    const PageSource* page = g_pages.Find(ActiveTabHandleId());
    return (page != nullptr) ? page->url : "";
}

// Every change of what the keyboard is attached to goes through here. Leaving
// the address bar in any way puts the tab's own address back, so outside an
// edit the bar (g_state.url) names the page on screen and nothing else.
void SetMode(Mode next)
{
    if (g_state.mode == Mode::UrlEdit && next != Mode::UrlEdit)
    {
        StrCopyCap(g_state.url, kUrlCap, ActiveTabAddress());
        g_state.url_len = StrLen(g_state.url);
    }
    g_state.mode = next;
}

// Stop, Esc: forget what was waiting for the load in flight to end, a new tab
// (Ctrl+T) or an address. The bar had been showing the address, so it goes
// back to the tab's own.
void ForgetQueuedNavigation()
{
    if (g_state.fetch_in_flight && (g_new_tab_pending || g_queued_nav[0] != '\0'))
        StatusSet("Stopping the page that was loading..."); // no longer "... to open a new tab"
    g_new_tab_pending = false;
    if (g_queued_nav[0] == '\0')
        return;
    g_queued_nav[0] = '\0';
    if (g_state.mode != Mode::UrlEdit)
    {
        StrCopyCap(g_state.url, kUrlCap, ActiveTabAddress());
        g_state.url_len = StrLen(g_state.url);
    }
}

// ---------------------------------------------------------------
// URL parsing.
//
// Supported forms:
//   scheme://host[:port][/path]
//   host[:port][/path]            (scheme defaulted to http)
//
// Output:
//   `scheme_https`: true if scheme is "https" (routed through TLS)
//   `host`:        zero-terminated, lower-case-tolerant
//   `port`:        80 default, parsed otherwise
//   `path`:        starts with '/'; defaults to "/"
// ---------------------------------------------------------------

struct ParsedUrl
{
    bool ok;
    bool scheme_https;
    char host[128];
    u16 port;
    char path[kUrlCap];
};

ParsedUrl ParseUrl(const char* url)
{
    ParsedUrl out{};
    if (url == nullptr || url[0] == '\0')
        return out;

    const char* p = url;
    // Skip whitespace.
    while (*p == ' ' || *p == '\t')
        ++p;

    // Scheme detection. Tolerant: accept either "http://" or
    // "https://"; if neither, assume http.
    if (StrLen(p) >= 7 && p[0] == 'h' && p[1] == 't' && p[2] == 't' && p[3] == 'p' && p[4] == ':' && p[5] == '/' &&
        p[6] == '/')
    {
        p += 7;
    }
    else if (StrLen(p) >= 8 && p[0] == 'h' && p[1] == 't' && p[2] == 't' && p[3] == 'p' && p[4] == 's' && p[5] == ':' &&
             p[6] == '/' && p[7] == '/')
    {
        out.scheme_https = true;
        p += 8;
    }
    // else: bare "host[:port]/path" — keep p where it is.
    // Callers that take user-typed input normalise via OmniboxNormalizeUrl first (assume http here).

    // Host (and optional :port). The authority ends at '/', '?', '#' or
    // end-of-string (RFC 3986 §3.2), so "h?q=1" is host "h", not "h?q=1".
    u32 hi = 0;
    while (*p != '\0' && *p != '/' && *p != '?' && *p != '#' && hi + 1 < sizeof(out.host))
    {
        out.host[hi++] = *p++;
    }
    out.host[hi] = '\0';
    // Refuse a host that does not fit, never cut it: http.cpp connects to the
    // whole name, and a cut one would count as another site (SameSite).
    if (*p != '\0' && *p != '/' && *p != '?' && *p != '#')
        return out;
    // Trim and parse :port. Default depends on scheme: 443 for
    // https, 80 otherwise. An explicit ":port" below overrides.
    out.port = out.scheme_https ? 443 : 80;
    for (u32 i = 0; i < hi; ++i)
    {
        if (out.host[i] == ':')
        {
            out.host[i] = '\0';
            u32 port = 0;
            for (u32 j = i + 1; j < hi; ++j)
            {
                const char c = out.host[j];
                if (c < '0' || c > '9')
                {
                    return out;
                }
                port = port * 10 + static_cast<u32>(c - '0');
                // Reject as soon as it leaves the u16 range: checking only
                // after the loop let a long digit run wrap u32 back into
                // range (":4294967739" parsed as port 443).
                if (port > 0xFFFFu)
                {
                    return out;
                }
            }
            if (port == 0)
            {
                return out;
            }
            out.port = static_cast<u16>(port);
            break;
        }
    }
    if (out.host[0] == '\0')
        return out;

    // Request target: path (default "/") plus any "?query". The
    // "#fragment" never goes on the wire (RFC 9110 §4.2.4) and must not
    // reach cookie path matching, so it stops the copy.
    if (*p == '\0' || *p == '#')
    {
        out.path[0] = '/';
        out.path[1] = '\0';
    }
    else
    {
        u32 pi = 0;
        if (*p == '?')
        {
            out.path[pi++] = '/'; // "host?q" -> "/?q"
        }
        while (*p != '\0' && *p != '#' && pi + 1 < sizeof(out.path))
        {
            out.path[pi++] = *p++;
        }
        out.path[pi] = '\0';
        if (*p != '\0' && *p != '#')
            return out; // does not fit: a cut path asks for another resource
    }

    out.ok = true;
    return out;
}

// The lock beside the address: the page on screen came over a verified HTTPS
// connection and the bar shows its address. Not while a load is under way or
// after one failed, nor beside text being typed or an address that only waits:
// no connection stands behind those yet.
bool BarNamesSecurePage()
{
    return g_state.mode != Mode::UrlEdit && !g_state.fetch_in_flight && !g_state.last_fetch_failed &&
           g_state.render_ready && StrEqI(g_state.url, ActiveTabAddress()) && ParseUrl(g_state.url).scheme_https;
}

// IPv4 dotted-quad detector. Used to skip DNS when the host is a
// raw address.
bool TryParseDottedQuad(const char* host, net::Ipv4Address* out)
{
    u32 octets[4] = {0, 0, 0, 0};
    u32 oi = 0;
    bool any_digit = false;
    for (u32 i = 0; host[i] != '\0'; ++i)
    {
        const char c = host[i];
        if (c >= '0' && c <= '9')
        {
            octets[oi] = octets[oi] * 10 + static_cast<u32>(c - '0');
            if (octets[oi] > 255)
                return false;
            any_digit = true;
        }
        else if (c == '.')
        {
            if (!any_digit)
                return false;
            ++oi;
            if (oi >= 4)
                return false;
            any_digit = false;
        }
        else
        {
            return false;
        }
    }
    if (oi != 3 || !any_digit)
        return false;
    for (u32 i = 0; i < 4; ++i)
        out->octets[i] = static_cast<u8>(octets[i]);
    return true;
}

// ---------------------------------------------------------------
// HTML stripping (plain-text utility — NOT the live renderer).
//
// Walk the input, drop tag content (<...>), decode known entities,
// and emit a newline at every block-level close. The LIVE page is now
// rendered through the full web engine (ParseHtml -> ComputeStyles ->
// scripts -> LayoutDocument -> DisplayList -> paint); see RenderPage /
// DrawBody below. This stripper survives only as a tested text-
// extraction helper (BrowserSelfTest) and could back a future
// "view source as text" mode.
// ---------------------------------------------------------------

// Block-level open/close tags whose presence implies a paragraph
// break. Compared case-insensitively against the first 16 bytes
// of the tag content (between '<' and '>').
constexpr const char* kBlockTags[] = {
    "/p", "/div", "/li", "/tr", "/h1", "/h2", "/h3", "/h4", "/h5", "/h6", "br",  "br/", "p",   "tr",    "li",     "h1",
    "h2", "h3",   "h4",  "h5",  "h6",  "/td", "/dl", "/dt", "/dd", "ul",  "/ul", "ol",  "/ol", "table", "/table",
};

bool TagIsBlock(const char* tag_inner)
{
    for (auto* t : kBlockTags)
    {
        // Case-insensitive prefix compare against the first
        // alphabetic-or-slash run; ignore trailing attributes.
        u32 i = 0;
        auto up = [](char c) { return (c >= 'a' && c <= 'z') ? static_cast<char>(c - ('a' - 'A')) : c; };
        for (; t[i] != '\0' && tag_inner[i] != '\0'; ++i)
        {
            if (up(tag_inner[i]) != up(t[i]))
                break;
        }
        if (t[i] == '\0')
        {
            const char nxt = tag_inner[i];
            if (nxt == '\0' || nxt == ' ' || nxt == '\t' || nxt == '/' || nxt == '>')
                return true;
        }
    }
    return false;
}

void EmitChar(char* out, u32 cap, u32* len, char c)
{
    if (*len + 1 >= cap)
        return;
    out[(*len)++] = c;
    out[*len] = '\0';
}

// Common HTML entities. v0 covers the cases real pages use most;
// numeric entities (&#NN;) decode in-band by reading the digits.
struct EntityRow
{
    const char* name;
    char repl;
};
constexpr EntityRow kEntities[] = {
    {"amp", '&'}, {"lt", '<'}, {"gt", '>'}, {"quot", '"'}, {"apos", '\''}, {"nbsp", ' '}, {"copy", 'C'}, {"reg", 'R'},
};

bool DecodeEntity(const char*& p, char* out, u32 cap, u32* len)
{
    // Caller has already consumed '&'. Read until ';' or 8 chars.
    char name[10];
    u32 n = 0;
    while (*p != '\0' && *p != ';' && n + 1 < sizeof(name))
    {
        name[n++] = *p++;
    }
    name[n] = '\0';
    if (*p == ';')
        ++p;
    if (n == 0)
        return false;

    if (name[0] == '#' && n >= 2)
    {
        u32 v = 0;
        const u32 base = (name[1] == 'x' || name[1] == 'X') ? 16 : 10;
        const u32 start = (base == 16) ? 2 : 1;
        for (u32 i = start; i < n; ++i)
        {
            const char c = name[i];
            u32 d;
            if (c >= '0' && c <= '9')
                d = static_cast<u32>(c - '0');
            else if (base == 16 && c >= 'a' && c <= 'f')
                d = static_cast<u32>(c - 'a' + 10);
            else if (base == 16 && c >= 'A' && c <= 'F')
                d = static_cast<u32>(c - 'A' + 10);
            else
                return false;
            v = v * base + d;
        }
        EmitChar(out, cap, len, (v >= 0x20 && v < 0x7F) ? static_cast<char>(v) : '?');
        return true;
    }
    for (auto& e : kEntities)
    {
        if (StrEqI(name, e.name))
        {
            EmitChar(out, cap, len, e.repl);
            return true;
        }
    }
    return false;
}

void StripHtml(const u8* src, u32 src_len, char* dst, u32 dst_cap, u32* dst_len)
{
    *dst_len = 0;
    bool in_tag = false;
    bool in_script = false;
    char tag_buf[20];
    u32 tag_n = 0;
    bool prev_blank = true; // collapse leading whitespace
    for (u32 i = 0; i < src_len && *dst_len + 1 < dst_cap; ++i)
    {
        const char c = static_cast<char>(src[i]);
        if (in_script)
        {
            // Skip everything until "</script". Cheap: look for
            // "</s" followed by "cript" anywhere.
            if (c == '<' && i + 8 < src_len && src[i + 1] == '/' && (src[i + 2] == 's' || src[i + 2] == 'S') &&
                (src[i + 3] == 'c' || src[i + 3] == 'C') && (src[i + 4] == 'r' || src[i + 4] == 'R') &&
                (src[i + 5] == 'i' || src[i + 5] == 'I') && (src[i + 6] == 'p' || src[i + 6] == 'P') &&
                (src[i + 7] == 't' || src[i + 7] == 'T'))
            {
                in_script = false;
                in_tag = true;
                tag_n = 0;
            }
            continue;
        }
        if (in_tag)
        {
            if (c == '>')
            {
                in_tag = false;
                tag_buf[tag_n] = '\0';
                if (TagIsBlock(tag_buf))
                {
                    if (!prev_blank)
                    {
                        EmitChar(dst, dst_cap, dst_len, '\n');
                        prev_blank = true;
                    }
                }
                // Detect <script ...> openers — the tag-content
                // starts with "script" (or "SCRIPT").
                if ((tag_buf[0] == 's' || tag_buf[0] == 'S') && (tag_buf[1] == 'c' || tag_buf[1] == 'C') &&
                    (tag_buf[2] == 'r' || tag_buf[2] == 'R') && (tag_buf[3] == 'i' || tag_buf[3] == 'I') &&
                    (tag_buf[4] == 'p' || tag_buf[4] == 'P') && (tag_buf[5] == 't' || tag_buf[5] == 'T') &&
                    (tag_buf[6] == ' ' || tag_buf[6] == '>' || tag_buf[6] == '\0' || tag_buf[6] == '\t'))
                {
                    in_script = true;
                }
                tag_n = 0;
            }
            else if (tag_n + 1 < sizeof(tag_buf))
            {
                tag_buf[tag_n++] = c;
            }
            continue;
        }
        if (c == '<')
        {
            in_tag = true;
            tag_n = 0;
            continue;
        }
        if (c == '&')
        {
            const char* p = reinterpret_cast<const char*>(src + i + 1);
            const char* before = p;
            if (DecodeEntity(p, dst, dst_cap, dst_len))
            {
                i += static_cast<u32>(p - before);
                prev_blank = false;
                continue;
            }
            // Fall through — emit the raw '&'.
        }
        // Whitespace collapse: convert tabs/CR to space, skip
        // runs of whitespace.
        const bool is_space = (c == ' ' || c == '\t' || c == '\r' || c == '\n');
        if (is_space)
        {
            if (!prev_blank)
            {
                EmitChar(dst, dst_cap, dst_len, ' ');
                prev_blank = true;
            }
        }
        else
        {
            EmitChar(dst, dst_cap, dst_len, c);
            prev_blank = false;
        }
    }
}

// ---------------------------------------------------------------
// History.
// ---------------------------------------------------------------

void HistoryPush(const char* url)
{
    // Truncate any forward history — Chrome / Firefox semantics.
    if (g_state.history_idx < g_state.history_count)
    {
        g_state.history_count = g_state.history_idx;
    }
    if (g_state.history_count >= kHistoryCap)
    {
        // Shift down by one — drop the oldest.
        for (u32 i = 1; i < kHistoryCap; ++i)
        {
            for (u32 j = 0; j < kUrlCap; ++j)
                g_state.history[i - 1][j] = g_state.history[i][j];
        }
        --g_state.history_count;
        if (g_state.history_idx > 0)
            --g_state.history_idx;
        // A page can land under the open History list: stay on the same entry.
        if (g_state.mode == Mode::History && g_state.list_selection > 0)
            --g_state.list_selection;
    }
    StrCopyCap(g_state.history[g_state.history_count], kUrlCap, url);
    ++g_state.history_count;
    g_state.history_idx = g_state.history_count;
    g_history_moved_tick = duetos::arch::TimerTicks();
    if (g_state.mode == Mode::History && g_state.list_selection >= g_state.history_count)
        g_state.list_selection = g_state.history_count - 1;
}

// ---------------------------------------------------------------
// Bookmarks load / save.
// ---------------------------------------------------------------

void RescanBookmarks()
{
    namespace fat = fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
        return;
    g_state.bookmark_count = 0;
    char user[core::kAuthNameMax];
    char path[user_scope::kUserScopePathCap];
    if (!user_scope::DesktopSessionUser(user, sizeof(user)) ||
        !user_scope::UserScopedPath(kBookmarkDir, user, false, path, sizeof(path)))
        return; // no Local desktop session: no per-user file to read
    (void)user_scope::RecoverFatBackup(path);
    fat::DirEntry e;
    if (!fat::Fat32LookupPath(v, path, &e))
        return;
    if ((e.attributes & 0x10) != 0)
        return;
    // 32 bookmarks * 256 bytes = ~8 KiB — heap-allocate to keep
    // the kernel stack small. Cap reads to whatever the live
    // bookmark roster could possibly need plus slack for stray
    // newlines / comments.
    constexpr u64 kBufBytes = static_cast<u64>(kBookmarkCap) * (kUrlCap + 4) + 128u;
    char* tmp = static_cast<char*>(mm::KMalloc(kBufBytes));
    if (tmp == nullptr)
        return;
    const u64 cap = (e.size_bytes < kBufBytes) ? e.size_bytes : kBufBytes;
    const i64 n = fat::Fat32ReadFile(v, &e, tmp, cap);
    if (n <= 0)
    {
        mm::KFree(tmp);
        return;
    }
    const char* body = nullptr;
    u32 body_len = 0u;
    bool had_hdr = false;
    if (!user_scope::VerifyAndStripDocOwner(user, tmp, static_cast<u32>(n), &body, &body_len, &had_hdr))
    {
        KLOG_WARN("apps/browser", "bookmarks owner mismatch; refusing load");
        mm::KFree(tmp);
        return;
    }
    u32 line_start = 0;
    for (u32 i = 0; i < body_len && g_state.bookmark_count < kBookmarkCap; ++i)
    {
        if (body[i] == '\n' || i == body_len - 1u)
        {
            const u32 end = (body[i] == '\n') ? i : i + 1u;
            const u32 len = end - line_start;
            if (len > 0 && len + 1 < kUrlCap)
            {
                u32 j = 0;
                for (; j < len; ++j)
                {
                    g_state.bookmarks[g_state.bookmark_count][j] = body[line_start + j];
                }
                g_state.bookmarks[g_state.bookmark_count][j] = '\0';
                if (g_state.bookmarks[g_state.bookmark_count][0] != '\0' &&
                    g_state.bookmarks[g_state.bookmark_count][0] != '#')
                {
                    ++g_state.bookmark_count;
                }
            }
            line_start = i + 1;
        }
    }
    mm::KFree(tmp);
}

// Write the list to this user's bookmark file. False when it is not on disk;
// the notice under the page then says why.
bool SaveBookmarks()
{
    namespace fat = fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        NoticeSet("no disk; bookmarks not saved");
        return false;
    }
    // A su / login since the list was bound to the session: it is the
    // previous user's (BrowserResetForLogout drops it), so it is not saved.
    if (core::LoginDesktopFollowSession())
    {
        NoticeSet("session changed; bookmarks not saved");
        return false;
    }
    char dst[user_scope::kUserScopePathCap];
    char tmp_path[user_scope::kUserScopePathCap];
    // One name snapshot, checked against the session the list is bound to.
    char user[core::kAuthNameMax];
    if (!user_scope::DesktopSessionUserBound(user, sizeof(user)) ||
        !user_scope::UserScopedPath(kBookmarkDir, user, false, dst, sizeof(dst)) ||
        !user_scope::UserScopedPath(kBookmarkDir, user, true, tmp_path, sizeof(tmp_path)))
    {
        NoticeSet("no desktop session; bookmarks not saved");
        return false;
    }
    if (!user_scope::RecoverFatBackup(dst))
    {
        NoticeSet("bookmarks backup recovery failed; not saved");
        return false;
    }
    if (!user_scope::CheckExistingDocOwner(dst, user))
    {
        NoticeSet("bookmarks owner mismatch; not saved");
        return false;
    }
    // 32 * 260 + owner header — heap-allocate so the kernel stack stays small.
    constexpr u64 kBufBytes =
        static_cast<u64>(kBookmarkCap) * (kUrlCap + 4) + user_scope::kOwnerHeaderPrefixLen + core::kAuthNameMax + 4u;
    char* buf = static_cast<char*>(mm::KMalloc(kBufBytes));
    if (buf == nullptr)
    {
        NoticeSet("out of memory; bookmarks not saved");
        return false;
    }
    u32 off = 0;
    for (u32 i = 0; i < user_scope::kOwnerHeaderPrefixLen && off + 1 < kBufBytes; ++i)
        buf[off++] = user_scope::kOwnerHeaderPrefix[i];
    for (u32 i = 0; user[i] != '\0' && off + 1 < kBufBytes; ++i)
        buf[off++] = user[i];
    if (off + 1 < kBufBytes)
        buf[off++] = '\n';
    for (u32 i = 0; i < g_state.bookmark_count; ++i)
    {
        const char* u = g_state.bookmarks[i];
        for (u32 j = 0; u[j] != '\0' && off + 1 < kBufBytes; ++j)
        {
            buf[off++] = u[j];
        }
        if (off + 1 < kBufBytes)
            buf[off++] = '\n';
    }
    const bool saved = user_scope::EnsureFatDir(kBookmarkDir) && user_scope::FatWriteAtomic(tmp_path, dst, buf, off);
    if (!saved)
        NoticeSet("bookmarks not saved (disk error)");
    mm::KFree(buf);
    return saved;
}

bool BookmarkContains(const char* url)
{
    for (u32 i = 0; i < g_state.bookmark_count; ++i)
    {
        if (StrEqI(g_state.bookmarks[i], url))
            return true;
    }
    return false;
}

// ---------------------------------------------------------------
// Download.
// ---------------------------------------------------------------

u32 NextDownloadIndex(const fs::fat32::Volume* v)
{
    namespace fat = fs::fat32;
    fat::DirEntry tmp[fat::kMaxDirEntries];
    const u32 n = fat::Fat32ListDirByCluster(v, v->root_cluster, tmp, fat::kMaxDirEntries);
    u32 max_idx = 0;
    for (u32 i = 0; i < n; ++i)
    {
        const char* nm = tmp[i].name;
        if (!(nm[0] == 'D' && nm[1] == 'L'))
            continue;
        u32 num = 0;
        bool digits_ok = true;
        for (u32 d = 2; d < 6; ++d)
        {
            const char c = nm[d];
            if (c < '0' || c > '9')
            {
                digits_ok = false;
                break;
            }
            num = num * 10 + static_cast<u32>(c - '0');
        }
        if (!digits_ok)
            continue;
        if (nm[6] != '.')
            continue;
        if (num > max_idx)
            max_idx = num;
    }
    return (max_idx + 1 > 9999) ? 0 : (max_idx + 1);
}

bool SaveDownloadAs(const u8* data, u32 len, const char* filename, const char* source_url = nullptr);

void SaveDownload()
{
    namespace fat = fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        NoticeSet("save: no FAT32 volume");
        return;
    }
    const PageSource* page = g_pages.Find(ActiveTabHandleId());
    if (page == nullptr || page->len == 0)
    {
        NoticeSet("save: no content to save");
        return;
    }
    const u32 idx = NextDownloadIndex(v);
    if (idx == 0)
    {
        KLOG_WARN("apps/browser", "download filename counter exhausted (>9999)");
        NoticeSet("save: counter exhausted (>9999)");
        return;
    }
    char path[16];
    path[0] = 'D';
    path[1] = 'L';
    path[2] = static_cast<char>('0' + (idx / 1000) % 10);
    path[3] = static_cast<char>('0' + (idx / 100) % 10);
    path[4] = static_cast<char>('0' + (idx / 10) % 10);
    path[5] = static_cast<char>('0' + idx % 10);
    path[6] = '.';
    path[7] = 'H';
    path[8] = 'T';
    path[9] = 'M';
    path[10] = '\0';
    (void)SaveDownloadAs(reinterpret_cast<const u8*>(page->bytes), page->len, path, page->url);
}

// ---------------------------------------------------------------
// Download decision + filename derivation.
//
// A real browser RENDERS text/* responses and SAVES everything else
// (images, archives, PDFs, octet-streams, or any response marked
// `Content-Disposition: attachment`). These helpers are pure compute
// so the self-test can table-test them without spawning the worker.
// ---------------------------------------------------------------

// Case-insensitive substring search. Returns true iff `needle`
// (which must be lowercase) appears anywhere in `hay`.
bool StrContainsI(const char* hay, const char* needle)
{
    if (needle[0] == '\0')
        return true;
    auto lo = [](char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c; };
    for (u32 i = 0; hay[i] != '\0'; ++i)
    {
        u32 j = 0;
        while (needle[j] != '\0' && hay[i + j] != '\0' && lo(hay[i + j]) == needle[j])
            ++j;
        if (needle[j] == '\0')
            return true;
    }
    return false;
}

// True iff a response carrying `content_type` should be rendered as a
// page rather than saved. A missing/empty type is treated as
// renderable (legacy servers omit it for HTML). Only the renderable
// text types qualify; everything else downloads. Matching is on the
// type prefix so "text/html; charset=utf-8" still renders.
bool IsRenderableType(const char* content_type)
{
    if (content_type == nullptr || content_type[0] == '\0')
        return true;
    auto isPrefixI = [](const char* s, const char* pfx)
    {
        auto lo = [](char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c; };
        u32 i = 0;
        for (; pfx[i] != '\0'; ++i)
            if (lo(s[i]) != pfx[i])
                return false;
        return true;
    };
    return isPrefixI(content_type, "text/html") || isPrefixI(content_type, "text/plain") ||
           isPrefixI(content_type, "application/xhtml+xml");
}

// Render-vs-download predicate. DOWNLOAD when the response is marked
// as an attachment, OR carries a non-renderable Content-Type.
bool ShouldDownload(const char* content_type, const char* content_disposition)
{
    if (content_disposition != nullptr && StrContainsI(content_disposition, "attachment"))
        return true;
    return !IsRenderableType(content_type);
}

// Map a Content-Type to a FAT32 3-char extension for the DLxxxx
// fallback name. GAP: small known-type table — unknown types fall
// back to BIN rather than sniffing the body bytes.
const char* ExtForType(const char* content_type)
{
    if (content_type != nullptr)
    {
        auto pfx = [](const char* s, const char* p)
        {
            auto lo = [](char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c; };
            for (u32 i = 0; p[i] != '\0'; ++i)
                if (lo(s[i]) != p[i])
                    return false;
            return true;
        };
        if (pfx(content_type, "application/pdf"))
            return "PDF";
        if (pfx(content_type, "image/png"))
            return "PNG";
        if (pfx(content_type, "image/jpeg"))
            return "JPG";
        if (pfx(content_type, "application/zip"))
            return "ZIP";
    }
    return "BIN";
}

// Derive a download filename into `out`. Preserves long filenames —
// the FAT32 layer handles LFN (VFAT) entry emission for names that
// exceed 8.3 or contain lowercase. Characters illegal on FAT32
// (control chars, \/:"*?<>|) are stripped; the result is capped at
// `cap - 1` characters.
//
// Priority: (1) a `filename="..."` token in Content-Disposition;
// (2) the URL path's basename if it carries an extension; (3) the
// DLxxxx counter with an extension mapped from Content-Type.
void DeriveDownloadFilename(const char* url, const char* content_type, const char* content_disposition, u32 dl_index,
                            char* out, u32 cap)
{
    // Helper: push a character into buf, skipping FAT32-illegal chars.
    auto pushSafe = [](char* buf, u32 buf_cap, u32* n, char c)
    {
        if (*n >= buf_cap)
            return;
        // FAT32 illegal: control chars, \/:"*?<>|
        if (c < 0x20)
            return;
        switch (c)
        {
        case '\\':
        case '/':
        case ':':
        case '"':
        case '*':
        case '?':
        case '<':
        case '>':
        case '|':
            return;
        default:
            break;
        }
        buf[(*n)++] = c;
    };

    char stem[52]; // enough for a typical long filename stem
    char ext[12];  // enough for long extensions (.torrent, .download, etc.)
    u32 sn = 0;
    u32 en = 0;
    bool have_name = false;

    // (1) Content-Disposition: filename="...".
    if (content_disposition != nullptr)
    {
        const char* fn = nullptr;
        auto lo = [](char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c; };
        const char want[] = "filename";
        for (u32 i = 0; content_disposition[i] != '\0'; ++i)
        {
            const char* p = content_disposition + i;
            u32 j = 0;
            for (; want[j] != '\0'; ++j)
                if (lo(p[j]) != want[j])
                    break;
            if (want[j] != '\0')
                continue;
            const char* q = p + j;
            while (*q == ' ')
                ++q;
            if (*q != '=')
                continue;
            ++q;
            while (*q == ' ' || *q == '"')
                ++q;
            fn = q;
            break;
        }
        if (fn != nullptr)
        {
            char raw_name[64];
            u32 rn = 0;
            for (u32 i = 0; fn[i] != '\0' && fn[i] != '"' && fn[i] != ';' && rn + 1 < sizeof(raw_name); ++i)
                raw_name[rn++] = fn[i];
            raw_name[rn] = '\0';
            u32 dot = rn;
            for (u32 i = 0; i < rn; ++i)
                if (raw_name[i] == '.')
                    dot = i;
            for (u32 i = 0; i < dot; ++i)
                pushSafe(stem, sizeof(stem), &sn, raw_name[i]);
            for (u32 i = dot + 1; i < rn; ++i)
                pushSafe(ext, sizeof(ext), &en, raw_name[i]);
            if (sn > 0)
                have_name = true;
        }
    }

    // (2) URL path basename with an extension.
    if (!have_name && url != nullptr)
    {
        sn = 0;
        en = 0;
        const ParsedUrl pu = ParseUrl(url);
        if (pu.ok)
        {
            const char* path = pu.path;
            u32 plen = StrLen(path);
            for (u32 i = 0; i < plen; ++i)
                if (path[i] == '?')
                {
                    plen = i;
                    break;
                }
            u32 slash = 0;
            for (u32 i = 0; i < plen; ++i)
                if (path[i] == '/')
                    slash = i + 1;
            u32 dot = plen;
            for (u32 i = slash; i < plen; ++i)
                if (path[i] == '.')
                    dot = i;
            if (dot < plen && dot + 1 < plen)
            {
                for (u32 i = slash; i < dot; ++i)
                    pushSafe(stem, sizeof(stem), &sn, path[i]);
                for (u32 i = dot + 1; i < plen; ++i)
                    pushSafe(ext, sizeof(ext), &en, path[i]);
                if (sn > 0 && en > 0)
                    have_name = true;
                else
                {
                    sn = 0;
                    en = 0;
                }
            }
        }
    }

    // (3) DLxxxx fallback, extension from Content-Type.
    if (!have_name)
    {
        sn = 0;
        en = 0;
        stem[sn++] = 'D';
        stem[sn++] = 'L';
        stem[sn++] = static_cast<char>('0' + (dl_index / 1000) % 10);
        stem[sn++] = static_cast<char>('0' + (dl_index / 100) % 10);
        stem[sn++] = static_cast<char>('0' + (dl_index / 10) % 10);
        stem[sn++] = static_cast<char>('0' + dl_index % 10);
        const char* e = ExtForType(content_type);
        for (u32 i = 0; e[i] != '\0'; ++i)
            pushSafe(ext, sizeof(ext), &en, e[i]);
    }

    // An all-illegal stem (sanitized to empty) falls back to "DL".
    if (sn == 0)
    {
        stem[sn++] = 'D';
        stem[sn++] = 'L';
    }
    if (en == 0)
    {
        const char* e = ExtForType(content_type);
        for (u32 i = 0; e[i] != '\0'; ++i)
            pushSafe(ext, sizeof(ext), &en, e[i]);
    }

    // Assemble STEM.EXT into out.
    u32 o = 0;
    for (u32 i = 0; i < sn && o + 1 < cap; ++i)
        out[o++] = stem[i];
    if (en > 0 && o + 1 < cap)
        out[o++] = '.';
    for (u32 i = 0; i < en && o + 1 < cap; ++i)
        out[o++] = ext[i];
    out[o] = '\0';
}

constexpr const char kDownloadDir[] = "DOWNLOAD";

bool ReservedNameMatchCi(const char* name, const char* reserved)
{
    auto up = [](char c) { return (c >= 'a' && c <= 'z') ? static_cast<char>(c - ('a' - 'A')) : c; };
    u32 i = 0;
    while (reserved[i] != '\0')
    {
        if (name[i] == '\0' || up(name[i]) != up(reserved[i]))
            return false;
        ++i;
    }
    const char next = name[i];
    return next == '\0' || next == '.' || next == '~' || next == ' ';
}

bool IsReservedDownloadLeaf(const char* name)
{
    if (name == nullptr || name[0] == '\0' || name[0] == '.' || name[0] == ' ')
        return true;
    u32 len = 0;
    for (; name[len] != '\0'; ++len)
    {
        const u8 c = static_cast<u8>(name[len]);
        if (c < 0x20u || c == 0x7Fu)
            return true;
        switch (name[len])
        {
        case '/':
        case '\\':
        case ':':
        case '*':
        case '?':
        case '"':
        case '<':
        case '>':
        case '|':
            return true;
        default:
            break;
        }
    }
    if (len == 0u || name[len - 1u] == '.' || name[len - 1u] == ' ')
        return true;
    static constexpr const char* kExtraReserved[] = {
        "COOKIES.TXT", "COOKIES.TMP", "COOKIES.BAK", "SESSION.CFG", "SESSION.TMP", "SESSION.BAK", "COOKIES", "SESSION",
    };
    for (const char* r : kExtraReserved)
    {
        if (ReservedNameMatchCi(name, r))
            return true;
    }
    for (const char* r : duetos::fs::kSystemReservedRootFiles)
    {
        if (ReservedNameMatchCi(name, r))
            return true;
    }
    return false;
}

bool BuildUserDownloadDir(const char* user, char* out, u32 cap)
{
    if (user == nullptr || user[0] == '\0' || out == nullptr || cap < 26u)
        return false;
    u8 digest[duetos::crypto::kSha256DigestBytes] = {};
    duetos::crypto::Sha256Hash(reinterpret_cast<const u8*>(user), StrLen(user), digest);
    constexpr char kHex[] = "0123456789ABCDEF";
    StrCopyCap(out, cap, "DOWNLOAD/");
    u32 o = StrLen(out);
    for (u32 i = 0u; i < 8u && o + 2u < cap; ++i)
    {
        out[o++] = kHex[(digest[i] >> 4u) & 0xFu];
        out[o++] = kHex[digest[i] & 0xFu];
    }
    out[o] = '\0';
    return true;
}

bool JoinDirAndLeaf(const char* dir, const char* leaf, char* out, u32 cap)
{
    const u32 dlen = StrLen(dir);
    const u32 llen = StrLen(leaf);
    if (dlen == 0u || llen == 0u || dlen + 1u + llen + 1u > cap)
        return false;
    u32 o = 0;
    for (u32 i = 0; i < dlen; ++i)
        out[o++] = dir[i];
    out[o++] = '/';
    for (u32 i = 0; i < llen; ++i)
        out[o++] = leaf[i];
    out[o] = '\0';
    return true;
}

bool SaveDownloadToDir(const fs::fat32::Volume* v, const char* dir, const u8* data, u32 len, const char* filename,
                       char* out_leaf, u32 leaf_cap)
{
    namespace fat = fs::fat32;
    if (v == nullptr || dir == nullptr || dir[0] == '\0' || IsReservedDownloadLeaf(filename) || out_leaf == nullptr ||
        leaf_cap < 8u)
        return false;
    fat::DirEntry dir_probe{};
    if (!fat::Fat32LookupPath(v, dir, &dir_probe) && !fat::Fat32MkdirAtPath(v, dir))
        return false;

    const u32 flen = StrLen(filename);
    u32 dot = flen;
    for (u32 i = 0; i < flen; ++i)
        if (filename[i] == '.')
            dot = i;
    const u32 ext_len = (dot < flen) ? (flen - dot) : 0u;

    char full[128];
    char cand[68];
    for (u32 attempt = 0u; attempt < 1000u; ++attempt)
    {
        if (attempt == 0u)
        {
            StrCopyCap(cand, sizeof(cand), filename);
        }
        else
        {
            char sfx[8];
            u32 sn = 0;
            sfx[sn++] = '-';
            u32 tmp = attempt;
            char digits[4];
            u32 dn = 0;
            do
            {
                digits[dn++] = static_cast<char>('0' + (tmp % 10u));
                tmp /= 10u;
            } while (tmp > 0u && dn < 4u);
            while (dn > 0u)
                sfx[sn++] = digits[--dn];
            sfx[sn] = '\0';
            if (sn + ext_len + 2u >= sizeof(cand))
                return false;
            const u32 max_stem = static_cast<u32>(sizeof(cand)) - 1u - sn - ext_len;
            const u32 stem_keep = (dot < max_stem) ? dot : max_stem;
            u32 o = 0;
            for (u32 i = 0; i < stem_keep; ++i)
                cand[o++] = filename[i];
            for (u32 i = 0; i < sn; ++i)
                cand[o++] = sfx[i];
            for (u32 i = dot; i < flen; ++i)
                cand[o++] = filename[i];
            cand[o] = '\0';
        }
        if (IsReservedDownloadLeaf(cand) || !JoinDirAndLeaf(dir, cand, full, sizeof(full)))
            return false;
        fat::DirEntry probe{};
        if (fat::Fat32LookupPath(v, full, &probe))
            continue;
        const i64 rc = fat::Fat32CreateAtPath(v, full, data, len);
        if (rc >= 0)
        {
            StrCopyCap(out_leaf, leaf_cap, cand);
            return true;
        }
        return false;
    }
    return false;
}

bool SaveDownloadAs(const u8* data, u32 len, const char* filename, const char* source_url)
{
    namespace fat = fs::fat32;
    if (!core::AuthLocalConsoleIsAdmin())
    {
        NoticeSet("download: admin required");
        return false;
    }
    if (IsReservedDownloadLeaf(filename))
    {
        NoticeSet("download: reserved filename refused");
        return false;
    }
    char user[core::kAuthNameMax];
    char user_dir[32];
    if (!user_scope::DesktopSessionUserBound(user, sizeof(user)) ||
        !BuildUserDownloadDir(user, user_dir, sizeof(user_dir)))
    {
        NoticeSet("download: no desktop session");
        return false;
    }
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        NoticeSet("download: no FAT32 volume");
        return false;
    }
    if (!user_scope::EnsureFatDir(kDownloadDir))
    {
        NoticeSet("download: cannot create DOWNLOAD dir");
        return false;
    }
    char saved_leaf[68] = {};
    if (!SaveDownloadToDir(v, user_dir, data, len, filename, saved_leaf, sizeof(saved_leaf)))
    {
        NoticeSet("download: write failed");
        return false;
    }
    g_downloads.Record(saved_leaf, (source_url != nullptr) ? source_url : ActiveTabAddress(), len, true);
    NoticeSet("Downloaded: ");
    StrAppend(g_notice, kStatusCap, saved_leaf);
    return true;
}

struct PendingDownload
{
    u8* data;
    u32 len;
    u32 epoch;
    char filename[68];
    char url[kUrlCap];
    bool active;
};
constinit PendingDownload g_pending_dl = {};
constinit char g_pending_dl_body[128] = {};

void CancelPendingDownloadLocked()
{
    const bool was_active = g_pending_dl.active;
    if (g_pending_dl.data != nullptr)
    {
        duetos::crypto::VolatileZero(g_pending_dl.data, g_pending_dl.len);
        mm::KFree(g_pending_dl.data);
    }
    duetos::crypto::VolatileZero(&g_pending_dl, sizeof(g_pending_dl));
    duetos::crypto::VolatileZero(g_pending_dl_body, sizeof(g_pending_dl_body));
    if (was_active)
        duetos::drivers::video::DialogDismiss();
}

void OnDownloadConfirm(duetos::drivers::video::DialogResult r, const char* /*text*/, void* /*user*/)
{
    duetos::drivers::video::CompositorLock();
    if (!g_pending_dl.active)
    {
        duetos::drivers::video::CompositorUnlock();
        return;
    }
    PendingDownload pd = g_pending_dl;
    duetos::crypto::VolatileZero(&g_pending_dl, sizeof(g_pending_dl));
    duetos::crypto::VolatileZero(g_pending_dl_body, sizeof(g_pending_dl_body));
    if (r == duetos::drivers::video::DialogResult::Ok && FetchEpochCurrentLocked(pd.epoch))
    {
        (void)SaveDownloadAs(pd.data, pd.len, pd.filename, pd.url);
    }
    else if (FetchEpochCurrentLocked(pd.epoch))
    {
        NoticeSet("Download cancelled");
    }
    if (pd.data != nullptr)
    {
        duetos::crypto::VolatileZero(pd.data, pd.len);
        mm::KFree(pd.data);
    }
    duetos::crypto::VolatileZero(&pd, sizeof(pd));
    duetos::drivers::video::CompositorUnlock();
}

// Returns true iff ownership of `raw` was transferred to g_pending_dl.
bool QueueDownloadConfirm(u8* raw, u32 got, const char* filename, u32 epoch, const char* source_url)
{
    if (!core::AuthLocalConsoleIsAdmin())
    {
        NoticeSet("download refused: admin required");
        return false;
    }
    if (IsReservedDownloadLeaf(filename))
    {
        NoticeSet("download refused: reserved filename");
        return false;
    }
    if (g_pending_dl.active)
    {
        NoticeSet("download busy: confirm or cancel existing prompt");
        return false;
    }
    StrCopyCap(g_pending_dl_body, sizeof(g_pending_dl_body), "Save download: ");
    StrAppend(g_pending_dl_body, sizeof(g_pending_dl_body), filename);
    g_pending_dl.data = raw;
    g_pending_dl.len = got;
    g_pending_dl.epoch = epoch;
    StrCopyCap(g_pending_dl.filename, sizeof(g_pending_dl.filename), filename);
    StrCopyCap(g_pending_dl.url, sizeof(g_pending_dl.url), (source_url != nullptr) ? source_url : "");
    g_pending_dl.active = true;
    if (!duetos::drivers::video::MessageBoxOpen("BROWSER DOWNLOAD", g_pending_dl_body, OnDownloadConfirm, nullptr,
                                                "Save", "Cancel"))
    {
        duetos::crypto::VolatileZero(&g_pending_dl, sizeof(g_pending_dl));
        duetos::crypto::VolatileZero(g_pending_dl_body, sizeof(g_pending_dl_body));
        NoticeSet("download blocked: dialog active");
        return false;
    }
    // The server chose this moment: a click or an Enter that is under way was
    // meant for something else.
    duetos::drivers::video::DialogRequirePause();
    NoticeSet("Download awaiting confirmation...");
    return true;
}

// ---------------------------------------------------------------
// Fetch worker.
// ---------------------------------------------------------------

bool ResolveHost(const char* host, net::Ipv4Address* out)
{
    if (TryParseDottedQuad(host, out))
        return true;
    u32 iface_index = net::kInvalidNetInterfaceIndex;
    net::Ipv4InterfaceConfig config{};
    if (!net::ActiveIpv4ConfigRead(&iface_index, &config, net::Ipv4ConfigRequirement::Dns))
        return false;
    // Receipt-bearing query (D-S7): the receipt-less pair read whichever DNS
    // query was latest, so a concurrent resolver (a ring-3 kSockOpResolveA,
    // the shell, TLS revocation) could hand this fetch its answer. A
    // superseded receipt never completes; net/dns_retry.h decides when to
    // re-issue it, when to re-send a lost datagram and when to give up.
    net::DnsQueryReceipt receipt = net::kInvalidDnsQueryReceipt;
    const net::DnsQueryHold hold(receipt); // given back on every way out
    if (!net::NetDnsQueryA(iface_index, config.dns, host, &receipt))
        return false;
    net::DnsRetryState retry{};
    for (;;)
    {
        if (BrowserFetchInterrupted())
            return false;
        // Wakes as soon as the lookup is decided, at the latest after one tick.
        const net::DnsResult r = net::NetDnsResultWait(receipt, 1);
        if (r.resolved)
        {
            *out = r.ip;
            return true;
        }
        if (r.no_such_name)
            return false; // the resolver answered: asking again cannot help
        if (r.superseded)
            sched::SchedSleepTicks(1); // a decided lookup returns at once, but the retry policy counts ticks
        const net::DnsRetryStep step = net::DnsRetryTick(net::kDnsRetryBrowser, retry, r.superseded);
        if (step == net::DnsRetryStep::GiveUp)
            return false;
        if (step == net::DnsRetryStep::Resend && !net::NetDnsQueryA(iface_index, config.dns, host, &receipt))
            return false;
    }
}

// ---------------------------------------------------------------
// Time + cookie + TLS-trust glue.
//
// The cookie module is timestamp-driven (Max-Age / Expires).
// Convert the kernel's wall-clock (Windows FILETIME = 100ns ticks
// since 1601-01-01) to a UNIX epoch second so CookieSetFromHeader
// / CookieBuildHeader see the same clock the rest of the world
// does. FILETIME->Unix offset is 11644473600 seconds.
// ---------------------------------------------------------------

i64 NowUnix()
{
    constexpr u64 kFiletimePerSecond = 10000000ULL;     // 100ns ticks per second
    constexpr u64 kFiletimeUnixOffset = 11644473600ULL; // seconds 1601->1970
    const u64 ft = duetos::time::RealtimeFiletime();
    if (ft == 0)
        return 0; // RTC unavailable — treat as epoch (cookies still attach by default Path/Domain)
    const u64 secs1601 = ft / kFiletimePerSecond;
    if (secs1601 <= kFiletimeUnixOffset)
        return 0;
    return static_cast<i64>(secs1601 - kFiletimeUnixOffset);
}

// x509 verifier adapter. net::tls::CertVerifyFn hands us the server's
// leaf DER + the intermediate chain it sent + the hostname;
// net::x509::Verify wants the same shape plus a wall-clock. The two
// chain-parameter triples line up 1:1, so we forward them verbatim and
// supply time::RealtimeUnixFloored() for the validity window: the RTC, but
// never before the release floor (time/realtime_floor.h), so a clock rolled
// back (e.g. by a forged SNTP reply) cannot revive certificates that
// expired before this kernel was cut. This verifies the server's
// full chain against x509's embedded trust store — the Mozilla NSS / CCADB
// server-auth root set generated from certdata.txt by
// tools/build/gen-root-store.py (x509_root_store_generated.h, with NSS
// distrust-after dates; see x509_verify.h), so a real-internet leaf that
// chains to a publicly trusted server-auth root is accepted.
//
// net::x509::Verify enforces signatures, chain-to-embedded-root (depth <= 4:
// leaf + up to 3 intermediates), hostname (SAN/CN), validity windows,
// basicConstraints, keyUsage, EKU serverAuth and nameConstraints.
//
// Revocation runs after this verifier accepts a chain, in the checker that
// InstallTlsVerifierOnce() installs (net/tls_revocation.h): stapled OCSP
// (TLS 1.2 CertificateStatus / TLS 1.3 status_request), then online OCSP or
// a CRL over plain HTTP, with a bounded verdict cache. Revoked and RFC 7633
// must-staple violations abort the handshake; no usable answer soft-fails.
// GAP: revocation covers the LEAF only -- intermediates are not checked,
//      a PSK-resumed handshake carries no certificate (NotChecked), and an
//      online fetch blocks the fetch thread for up to the fetcher's DNS +
//      receive timeouts. Trust is the NSS server-auth bit only; there is no
//      further per-purpose filtering of the root set.
// Extract SHA-256(SubjectPublicKeyInfo DER TLV) from an X.509 certificate's
// raw DER bytes. Works identically across RSA, ECDSA, and Ed25519 leaves.
bool ExtractLeafSpkiPin(const u8* leaf_der, u32 leaf_len, priv::SpkiPin* out)
{
    if (leaf_der == nullptr || leaf_len == 0u || out == nullptr)
        return false;
    using namespace duetos::crypto::asn1;
    Element certSeq{};
    if (ReadExpect(leaf_der, leaf_len, kTagSequence, &certSeq) != Status::Ok)
        return false;
    Element tbsSeq{};
    if (ReadExpect(certSeq.value, certSeq.len, kTagSequence, &tbsSeq) != Status::Ok)
        return false;

    const u8* p = tbsSeq.value;
    u32 rem = tbsSeq.len;
    auto advance = [&](const Element& e)
    {
        const u32 total = e.header_len + e.len;
        p += total;
        rem -= total;
    };

    Element elem{};
    if (Read(p, rem, &elem) != Status::Ok)
        return false;
    // Optional [0] EXPLICIT Version (v3 certs start with 0xA0).
    if (elem.tag == 0xA0u)
    {
        advance(elem);
        if (Read(p, rem, &elem) != Status::Ok)
            return false;
    }
    // serialNumber (INTEGER)
    if (elem.tag != kTagInteger)
        return false;
    advance(elem);

    // signature (SEQUENCE), issuer (SEQUENCE), validity (SEQUENCE), subject (SEQUENCE)
    for (u32 step = 0u; step < 4u; ++step)
    {
        if (ReadExpect(p, rem, kTagSequence, &elem) != Status::Ok)
            return false;
        advance(elem);
    }

    // subjectPublicKeyInfo (SEQUENCE) — hash the full DER TLV (header + value).
    Element spki{};
    if (ReadExpect(p, rem, kTagSequence, &spki) != Status::Ok)
        return false;
    const u8* spki_tlv = spki.value - spki.header_len;
    const u32 spki_tlv_len = spki.header_len + spki.len;
    if (spki_tlv_len == 0u)
        return false;
    duetos::crypto::Sha256Hash(spki_tlv, spki_tlv_len, out->sha256);
    return true;
}

// The leaf SPKI pin of the last chain BrowserCertVerify accepted, for
// OpenTransport to read back once TlsSocketConnect returns (the verifier
// hook is process-wide; TlsSocketSetVerifier carries one global ctx). The
// main fetch, the image worker and the favicon fetch handshake on
// different tasks, so the record carries the task that ran the verify:
// the verifier runs synchronously inside the caller's TlsSocketConnect,
// and a reader takes the pin only when its own task wrote it (E-S18). A
// record overwritten by another task's handshake reads as "no pin", which
// fails closed (no privileged origin), never as the other connection's pin.
duetos::sync::SpinLock g_tls_verify_lock;
bool g_last_verified_spki_valid = false;
u64 g_last_verified_task = 0;
char g_last_verified_host[256] = {};
priv::SpkiPin g_last_verified_spki{};
u64 g_last_short_key_task = 0; // task whose last refused chain had a too short leaf key; 0 = none

bool BrowserCertVerify(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                       u32 chain_count, const char* hostname, void* /*ctx*/)
{
    const u64 now = duetos::time::RealtimeUnixFloored();
    if (!net::x509::Verify(leaf_der, leaf_len, chain_ders, chain_lens, chain_count, hostname, now))
    {
        const bool short_key = net::x509::CertificateRsaKeyTooShort(leaf_der, leaf_len);
        const u64 refused_task = sched::CurrentTaskId();
        duetos::sync::SpinLockGuard guard(g_tls_verify_lock);
        if (short_key)
            g_last_short_key_task = refused_task;
        else if (g_last_short_key_task == refused_task) // another task's record stays for that task
            g_last_short_key_task = 0;
        return false;
    }
    priv::SpkiPin pin{};
    const bool has_pin = ExtractLeafSpkiPin(leaf_der, leaf_len, &pin);
    const u64 task = sched::CurrentTaskId();
    {
        duetos::sync::SpinLockGuard guard(g_tls_verify_lock);
        g_last_verified_spki_valid = has_pin;
        g_last_verified_task = task;
        g_last_verified_spki = pin;
        StrCopyCap(g_last_verified_host, sizeof(g_last_verified_host), (hostname != nullptr) ? hostname : "");
    }
    return true;
}

// True once when this task's last chain was refused for its leaf's key length.
bool TakeShortKeyRefusal()
{
    const u64 task = sched::CurrentTaskId();
    duetos::sync::SpinLockGuard guard(g_tls_verify_lock);
    if (g_last_short_key_task != task)
        return false;
    g_last_short_key_task = 0;
    return true;
}

// Forget this task's record before its handshake starts. A record another
// task wrote is left alone: that task's Take is the only reader of it.
void ResetVerifiedSpki()
{
    const u64 task = sched::CurrentTaskId();
    duetos::sync::SpinLockGuard guard(g_tls_verify_lock);
    if (g_last_short_key_task == task)
        g_last_short_key_task = 0;
    if (g_last_verified_task != task)
        return;
    g_last_verified_spki_valid = false;
    g_last_verified_task = 0;
    g_last_verified_host[0] = '\0';
}

// After this task's TlsSocketConnect succeeded: take the pin its own
// verify recorded for `host`. False (nothing written) when another task's
// handshake overwrote the record, or the leaf had no extractable SPKI.
// Consumes the record only when this task wrote it, so a reader that lost
// the race never destroys the winner's record.
bool TakeVerifiedSpki(const char* host, priv::SpkiPin* out)
{
    const u64 task = sched::CurrentTaskId();
    duetos::sync::SpinLockGuard guard(g_tls_verify_lock);
    if (g_last_verified_task != task)
        return false;
    const bool mine = g_last_verified_spki_valid && StrEqI(g_last_verified_host, host);
    if (mine)
        *out = g_last_verified_spki;
    g_last_verified_spki_valid = false;
    return mine;
}

// Called before every HTTPS connection, by the page worker and the image worker
// at once. The flag is set after the setters, so a worker that sees it set has
// a verifier; two that both see it clear both install the same one, which is
// harmless (each setter takes its own lock).
void InstallTlsVerifierOnce()
{
    static bool installed = false;
    if (__atomic_load_n(&installed, __ATOMIC_ACQUIRE))
        return;
    net::tls::TlsSocketSetVerifier(BrowserCertVerify, nullptr);
    net::tls::TlsSocketSetInterruptCheck(BrowserFetchInterrupted);
    net::tls::TlsSocketSetIdleLimit(BrowserFetchIdleTicks);
    // Stapled + online OCSP / CRL revocation checks on every full handshake
    // whose chain BrowserCertVerify accepted (net/tls_revocation.h).
    net::tls::TlsRevocationInstallDefault();
    __atomic_store_n(&installed, true, __ATOMIC_RELEASE);
}

// Log + surface the revocation verdict of one HTTPS handshake. Called on
// both the success and the failure path of OpenTransport: a revoked or
// must-staple-violating leaf aborts the handshake, so the failure path is
// where those verdicts show up.
void ReportTlsRevocation(const char* host, const net::tls::TlsRevocationInfo& info)
{
    using net::tls::TlsRevocationState;
    TlsRevocationStatus shown = TlsRevocationStatus::NotChecked;
    switch (info.state)
    {
    case TlsRevocationState::NotChecked:
        shown = TlsRevocationStatus::NotChecked;
        break;
    case TlsRevocationState::Good:
        shown = TlsRevocationStatus::Good;
        break;
    case TlsRevocationState::Revoked:
    case TlsRevocationState::MustStapleViolation:
        shown = TlsRevocationStatus::Revoked;
        break;
    case TlsRevocationState::Unknown:
    case TlsRevocationState::Unavailable:
        shown = TlsRevocationStatus::Unknown;
        break;
    }
    if (info.state == TlsRevocationState::Revoked || info.state == TlsRevocationState::MustStapleViolation)
    {
        const char* const shown_host = (host != nullptr) ? host : "?";
        KLOG_WARN_S("apps/browser", "TLS revocation check failed", "host", shown_host);
        if (info.reason != nullptr)
            KLOG_WARN_S("apps/browser", "TLS revocation reason", "reason", info.reason);
    }
    else if (info.state != TlsRevocationState::NotChecked && info.state != TlsRevocationState::Good)
    {
        const char* const shown_host = (host != nullptr) ? host : "?";
        KLOG_DEBUG_S("apps/browser", "TLS revocation soft-fail", "host", shown_host);
    }
    BrowserSetTlsRevocationStatus(shown);
}

// ---------------------------------------------------------------
// HttpTransport factories.
//
// http://  — ctx is the socket pool index; read/write hit the TCB
//            stream directly.
// https:// — ctx is a heap-allocated TlsState (TLS session + its
//            socket index). read/write encrypt/decrypt application
//            records.
// ---------------------------------------------------------------

i64 PlainTransportRead(void* ctx, u8* buf, u32 len)
{
    const u32 idx = static_cast<u32>(reinterpret_cast<u64>(ctx));
    return net::StreamRecvPolled([&] { return net::SocketRecvStream(idx, buf, len); }, BrowserFetchInterrupted);
}

i64 PlainTransportWrite(void* ctx, const u8* buf, u32 len)
{
    const u32 idx = static_cast<u32>(reinterpret_cast<u64>(ctx));
    u32 sent = 0;
    while (sent < len)
    {
        const i64 n = net::SocketSendStream(idx, buf + sent, len - sent);
        if (n <= 0)
            return -1;
        sent += static_cast<u32>(n);
    }
    return static_cast<i64>(len);
}

// TLS session + the socket index it rides on, owned for the life of
// one FetchUrl call (and any redirect transports it opens).
struct TlsState
{
    net::tls::TlsSocketState tls;
    i32 sock;
};

i64 TlsTransportRead(void* ctx, u8* buf, u32 len)
{
    return net::tls::TlsSocketRecv(&static_cast<TlsState*>(ctx)->tls, buf, len);
}

i64 TlsTransportWrite(void* ctx, const u8* buf, u32 len)
{
    return net::tls::TlsSocketSend(&static_cast<TlsState*>(ctx)->tls, buf, len);
}

// Result codes FetchUrl reports back so the UI can render a precise
// status without knowing the transport details.
enum class FetchStatus : u8
{
    Ok = 0,
    BadUrl,
    DnsFailed,
    ConnectFailed,
    CertUntrusted,
    TlsHandshakeFailed,
    HttpError,
    Oom,
};

struct FetchErrorDetail
{
    char host[128] = {};
    char reason[64] = {};
    net::http::HttpError http_error = net::http::HttpError::None;
};

const char* HttpErrorReason(net::http::HttpError err)
{
    using net::http::HttpError;
    switch (err)
    {
    case HttpError::None:
        return "none";
    case HttpError::TransportWrite:
        return "connection write failed";
    case HttpError::TransportRead:
        return "connection reset or timed out";
    case HttpError::MalformedStatus:
        return "malformed HTTP response";
    case HttpError::HeadersTooLarge:
        return "response headers too large";
    case HttpError::BadChunk:
        return "invalid chunked encoding";
    case HttpError::BodyOverflow:
        return "page exceeds size limit";
    case HttpError::TooManyRedirects:
        return "too many redirects";
    case HttpError::BadRedirect:
        return "invalid redirect location";
    case HttpError::BadUrl:
        return "invalid URL";
    case HttpError::TransportConnect:
        return "connection failed";
    }
    return "unknown HTTP error";
}

// Open a transport to (scheme_https, host, port). On success fills
// *out, sets *out_sock to the owning socket index (caller releases
// it) and, for TLS, *out_tls to the heap TlsState (caller frees it).
// Returns a FetchStatus. Shared by the initial request and the
// redirect connect hook.
FetchStatus OpenTransport(bool scheme_https, const char* host, u16 port, net::http::HttpTransport* out, i32* out_sock,
                          TlsState** out_tls, priv::SpkiPin* out_spki = nullptr, bool* out_has_spki = nullptr,
                          const net::Ipv4Address* pinned_ip = nullptr, FetchErrorDetail* err_detail = nullptr)
{
    *out_sock = -1;
    *out_tls = nullptr;
    if (out_has_spki != nullptr)
        *out_has_spki = false;
    if (BrowserFetchInterrupted())
        return FetchStatus::ConnectFailed; // no new connection for a fetch that is over

    net::Ipv4Address ip{};
    if (pinned_ip != nullptr)
    {
        ip = *pinned_ip;
    }
    else if (!ResolveHost(host, &ip))
    {
        if (err_detail != nullptr)
        {
            StrCopyCap(err_detail->host, sizeof(err_detail->host), host != nullptr ? host : "");
            StrCopyCap(err_detail->reason, sizeof(err_detail->reason), "DNS resolve failed");
        }
        return FetchStatus::DnsFailed;
    }
    const u32 ip_be = static_cast<u32>(ip.octets[0]) | (static_cast<u32>(ip.octets[1]) << 8) |
                      (static_cast<u32>(ip.octets[2]) << 16) | (static_cast<u32>(ip.octets[3]) << 24);

    if (scheme_https)
    {
        InstallTlsVerifierOnce();
        TlsState* st = static_cast<TlsState*>(mm::KMalloc(sizeof(TlsState)));
        if (st == nullptr)
            return FetchStatus::Oom;
        // In place: `*st = TlsState{}` builds an 18 KiB temporary on the worker
        // stack. The assert fails when a field gains a default initializer,
        // which zeroing would skip.
        static_assert(__is_trivially_copyable(TlsState) && __is_trivially_constructible(TlsState));
        memset(static_cast<void*>(st), 0, sizeof(*st));
        ResetVerifiedSpki();
        const i32 sock = net::tls::TlsSocketConnect(&st->tls, host, ip_be, port);
        // st->tls.revocation is valid on both outcomes (a revoked leaf is a
        // handshake failure); read it before st is freed.
        ReportTlsRevocation(host, st->tls.revocation);
        if (sock < 0)
        {
            const char* tls_err =
                TakeShortKeyRefusal() ? "the certificate's RSA key is shorter than 2048 bits" : st->tls.conn.err;
            const auto rev_state = st->tls.revocation.state;
            if (err_detail != nullptr)
            {
                StrCopyCap(err_detail->host, sizeof(err_detail->host), host != nullptr ? host : "");
                StrCopyCap(err_detail->reason, sizeof(err_detail->reason),
                           tls_err != nullptr ? tls_err : "TLS handshake failed");
            }
            if (tls_err != nullptr)
            {
                KLOG_WARN_S("apps/browser", "HTTPS connect failed", "reason", tls_err);
            }
            mm::KFree(st);
            if (tls_err != nullptr && StrEqI(tls_err, "TCP connect failed"))
                return FetchStatus::ConnectFailed;
            if (rev_state == net::tls::TlsRevocationState::Revoked ||
                rev_state == net::tls::TlsRevocationState::MustStapleViolation ||
                (tls_err != nullptr && (StrContainsI(tls_err, "cert") || StrContainsI(tls_err, "revocation"))))
                return FetchStatus::CertUntrusted;
            return FetchStatus::TlsHandshakeFailed;
        }
        priv::SpkiPin spki{};
        const bool got_spki = TakeVerifiedSpki(host, &spki);
        if (got_spki)
        {
            out->has_leaf_spki = true;
            for (u32 i = 0; i < net::http::kHttpSpkiPinBytes; ++i)
                out->leaf_spki[i] = spki.sha256[i];
            if (out_spki != nullptr && out_has_spki != nullptr)
            {
                *out_spki = spki;
                *out_has_spki = true;
            }
        }
        else
        {
            out->has_leaf_spki = false;
        }
        st->sock = sock;
        out->read = TlsTransportRead;
        out->write = TlsTransportWrite;
        out->ctx = st;
        *out_sock = sock;
        *out_tls = st;
        return FetchStatus::Ok;
    }

    const i32 sock = net::SocketAlloc(net::kSocketDomainInet, net::kSocketTypeStream);
    if (sock < 0)
    {
        KLOG_ONCE_WARN("apps/browser", "socket pool exhausted on TCP open");
        if (err_detail != nullptr)
        {
            StrCopyCap(err_detail->host, sizeof(err_detail->host), host != nullptr ? host : "");
            StrCopyCap(err_detail->reason, sizeof(err_detail->reason), "socket pool exhausted");
        }
        return FetchStatus::ConnectFailed;
    }
    // Small request/response flights: Nagle would park each tail behind the peer's delayed ACK (RFC 9293 3.7.4).
    net::SocketSetTcpNodelay(static_cast<u32>(sock), true);
    if (!net::SocketConnect(static_cast<u32>(sock), ip, port))
    {
        net::SocketRelease(static_cast<u32>(sock));
        if (err_detail != nullptr)
        {
            StrCopyCap(err_detail->host, sizeof(err_detail->host), host != nullptr ? host : "");
            StrCopyCap(err_detail->reason, sizeof(err_detail->reason), "TCP connect failed");
        }
        return FetchStatus::ConnectFailed;
    }
    // Bound blocking recv so a silent-but-established peer can't hang the
    // fetch worker forever: PlainTransportRead gives up after 30 s of silence
    // and polls the fetch guard in between (the TLS path does the same).
    net::SocketSetRecvTimeout(static_cast<u32>(sock), net::kStreamRecvPollTicks);
    out->read = PlainTransportRead;
    out->write = PlainTransportWrite;
    out->ctx = reinterpret_cast<void*>(static_cast<u64>(static_cast<u32>(sock)));
    out->has_leaf_spki = false;
    *out_sock = sock;
    return FetchStatus::Ok;
}

void CloseTransport(i32 sock, TlsState* tls)
{
    if (tls != nullptr)
    {
        net::tls::TlsSocketClose(&tls->tls);
        if (tls->sock >= 0)
            net::SocketRelease(static_cast<u32>(tls->sock));
        mm::KFree(tls);
    }
    else if (sock >= 0)
    {
        net::SocketRelease(static_cast<u32>(sock));
    }
}

// HttpClose callback for g_browser_http_pool: TlsState is owned by the
// pooled connection and freed here (never while any pool/cache lock is held).
void BrowserHttpClose(net::http::HttpTransport* transport, void*)
{
    if (transport == nullptr)
        return;
    if (transport->read == TlsTransportRead)
    {
        TlsState* tls = static_cast<TlsState*>(transport->ctx);
        if (tls != nullptr)
        {
            net::tls::TlsSocketClose(&tls->tls);
            if (tls->sock >= 0)
                net::SocketRelease(static_cast<u32>(tls->sock));
            mm::KFree(tls);
        }
    }
    else if (transport->read == PlainTransportRead)
    {
        const i32 sock = static_cast<i32>(reinterpret_cast<u64>(transport->ctx));
        if (sock >= 0)
            net::SocketRelease(static_cast<u32>(sock));
    }
    transport->read = nullptr;
    transport->write = nullptr;
    transport->ctx = nullptr;
    transport->has_leaf_spki = false;
}

// BSS-backed browser HTTP keep-alive pool and response cache (US13).
net::http::HttpConnectionPool g_browser_http_pool{};
net::http::HttpResponseCache g_browser_http_cache{};
sync::SpinLock g_browser_http_gen_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassBrowserHttpGen};
u64 g_browser_http_generation = 0;
bool g_browser_http_pool_inited = false;
bool g_browser_http_close_cb_set = false;

void EnsureBrowserHttpPoolForSession(u64 session_generation)
{
    // Install BrowserHttpClose once BEFORE publishing g_browser_http_pool_inited
    // so no concurrent thread can ever pool a connection while on_close is null,
    // without taking pool.lock on every steady-state fetch.
    if (!__atomic_load_n(&g_browser_http_close_cb_set, __ATOMIC_ACQUIRE))
    {
        g_browser_http_pool.SetCloseCallback(BrowserHttpClose, nullptr);
        __atomic_store_n(&g_browser_http_close_cb_set, true, __ATOMIC_RELEASE);
    }
    bool need_purge = false;
    {
        const auto irq = sync::SpinLockAcquire(g_browser_http_gen_lock);
        if (!g_browser_http_pool_inited)
        {
            g_browser_http_pool_inited = true;
            g_browser_http_generation = session_generation;
            need_purge = true;
        }
        else if (g_browser_http_generation != session_generation)
        {
            g_browser_http_generation = session_generation;
            need_purge = true;
        }
        sync::SpinLockRelease(g_browser_http_gen_lock, irq);
    }
    if (need_purge)
    {
        g_browser_http_pool.PurgeForSessionChange(session_generation);
        g_browser_http_cache.PurgeForSessionChange(session_generation);
    }
}

struct BrowserPoolConnectCtx
{
    FetchStatus last_status = FetchStatus::Ok;
    FetchErrorDetail err_detail{};
};

bool BrowserPoolConnect(bool scheme_https, const char* host, u16 port, net::http::HttpTransport* out, void* ctx)
{
    BrowserPoolConnectCtx* c = static_cast<BrowserPoolConnectCtx*>(ctx);
    i32 sock = -1;
    TlsState* tls = nullptr;
    FetchErrorDetail* detail = (c != nullptr) ? &c->err_detail : nullptr;
    const FetchStatus st = OpenTransport(scheme_https, host, port, out, &sock, &tls, nullptr, nullptr, nullptr, detail);
    if (c != nullptr)
        c->last_status = st;
    return st == FetchStatus::Ok;
}

duetos::i32 UrlPolicyIndexLexical(const duetos::web::priv::PrivOriginPolicy& policy, const char* url);

// Redirect connect hook: HttpRequest calls this when a 3xx points
// at a (possibly new) origin. We open a fresh transport and stash
// the owning socket/TLS pointers so DoFetch can tear them all down.
// Tracks every transport it opens (up to the redirect hop cap) so
// none leak.
struct RedirectTracker
{
    static constexpr u32 kMaxHops = net::http::kDefaultMaxRedirects + 1;
    i32 socks[kMaxHops];
    TlsState* tlss[kMaxHops];
    u32 count;
    priv::SpkiPin last_spki{};
    bool has_last_spki = false;
    FetchStatus last_status = FetchStatus::Ok;
    FetchErrorDetail err_detail{};
};

bool RedirectConnect(bool scheme_https, const char* host, u16 port, net::http::HttpTransport* out, void* ctx)
{
    RedirectTracker* rt = static_cast<RedirectTracker*>(ctx);
    if (rt->count >= RedirectTracker::kMaxHops)
        return false;
    i32 sock = -1;
    TlsState* tls = nullptr;
    priv::SpkiPin hop_spki{};
    bool hop_has_spki = false;
    const FetchStatus st =
        OpenTransport(scheme_https, host, port, out, &sock, &tls, &hop_spki, &hop_has_spki, nullptr, &rt->err_detail);
    rt->last_status = st;
    if (st != FetchStatus::Ok)
        return false;
    rt->socks[rt->count] = sock;
    rt->tlss[rt->count] = tls;
    rt->last_spki = hop_spki;
    rt->has_last_spki = hop_has_spki;
    ++rt->count;
    return true;
}

// Set-Cookie hook: feed every response header value into the jar,
// keyed by the target of the hop that produced it, with that hop's
// transport security and the redirect chain's SameSite context (D-S4,
// D-S8). FetchUrl opts in to cross-origin cookies
// (spec.cross_origin_cookies), so http.cpp keeps this hook and
// BuildHopCookies live across a redirect to another origin;
// BuildHopCookies re-points host / path / https at each hop and
// downgrades same_site once the chain crosses a site (a scheme change
// counts: schemeful same-site), before that hop's request goes out.
struct CookieCtx
{
    const char* host;
    const char* path;
    i64 now;
    bool https;         // response arrived over TLS
    bool same_site;     // initiator and every hop so far are same-site with the target
    bool top_level_nav; // top-level GET navigation
    // Auth session generation when the fetch started (E-S7).
    u64 session_generation;
    // Redirect-chain state owned by BuildHopCookies. hop_host is a COPY:
    // HttpRequest rewrites the buffer `host` points at before the next
    // hop's provider call (http.h HttpCookieProvider).
    bool have_hop = false;
    bool hop_https = false;
    char hop_host[net::http::kMaxHostLen] = {};
    u64 jar_epoch = 0;
};

void OnSetCookie(const char* header_value, void* ctx)
{
    CookieCtx* cc = static_cast<CookieCtx*>(ctx);
    // A fetch the previous session started can finish after the desktop
    // changed hands (gate admission or a shell `su` cleared the jar). Re-check
    // auth generation and enforce the cookie jar epoch inside g_jar_lock so a
    // session change between check and insert still drops the cookie.
    if (core::AuthCurrentSession().generation != cc->session_generation)
        return;
    (void)net::CookieSetFromHeaderIfEpoch(cc->jar_epoch, cc->host, cc->path, header_value, cc->now, cc->https,
                                          cc->same_site, cc->top_level_nav);
}

// Per-hop Cookie provider (http.h HttpCookieProvider). HttpRequest calls
// it before the first request and before every followed redirect hop,
// same-origin or not (FetchUrl sets spec.cross_origin_cookies), so each hop
// carries the jar's cookies for ITS host and path, including one the
// previous hop just set (an SSO bounce that sets the session cookie the
// landing page needs). A hop into another site makes the chain cross-site
// from then on (RFC 6265bis section 5.2): the jar then withholds Strict
// cookies and allows Lax ones only on a top-level navigation. It also
// re-keys OnSetCookie to the hop: `host` / `path` stay valid until the next
// hop starts, and the ctx is not read after HttpRequest returns.
u32 BuildHopCookies(bool scheme_https, const char* host, const char* path, char* buf, u32 cap, void* ctx)
{
    CookieCtx* cc = static_cast<CookieCtx*>(ctx);
    if (cc->have_hop && !net::CookieIsSameSite(cc->hop_https, cc->hop_host, scheme_https, host))
        cc->same_site = false; // sticky: once the chain crosses a site it stays cross-site
    cc->have_hop = true;
    cc->hop_https = scheme_https;
    u32 n = 0;
    while (host != nullptr && host[n] != '\0' && n + 1 < sizeof(cc->hop_host))
    {
        cc->hop_host[n] = host[n];
        ++n;
    }
    cc->hop_host[n] = '\0';
    cc->host = host;
    cc->path = path;
    cc->https = scheme_https;
    // Same E-S7 rule as OnSetCookie: a redirect hop that runs after the
    // desktop changed hands (gate admission, shell `su` / `login`) must not
    // send the next session's jar in a request the previous session started.
    // GAP: the check and the jar read are not one step - same window, same
    // revisit as OnSetCookie.
    if (core::AuthCurrentSession().generation != cc->session_generation)
        return 0;
    return net::CookieBuildHeader(host, path, scheme_https, cc->now, cc->same_site, cc->top_level_nav, buf, cap);
}

bool HasHopCookies(bool scheme_https, const char* host, const char* path, void* ctx)
{
    const auto* cc = static_cast<const CookieCtx*>(ctx);
    if (cc == nullptr || core::AuthCurrentSession().generation != cc->session_generation)
        return false;
    return net::CookieHasMatch(host, path, scheme_https, cc->now, cc->same_site, cc->top_level_nav);
}

// SameSite request context for FetchUrl (RFC 6265bis section 5.2, D-S8).
struct FetchSite
{
    // URL of the page that caused this request, or nullptr / "" for a
    // browser-initiated navigation (typed URL, bookmark, history, reload,
    // start-page tile), which is same-site by definition.
    const char* initiator_url;
    // True for a top-level navigation (FetchUrl only issues GET); false
    // for a subresource the page pulls in (image, favicon).
    bool top_level_nav;
};

constexpr FetchSite kBrowserNav{nullptr, true};

// Is the request to `target` same-site with its initiator? An initiator
// that does not parse as an http(s) URL is treated as cross-site.
bool FetchIsSameSite(const FetchSite& site, const ParsedUrl& target)
{
    if (site.initiator_url == nullptr || site.initiator_url[0] == '\0')
        return true;
    const ParsedUrl init = ParseUrl(site.initiator_url);
    return init.ok && net::CookieIsSameSite(init.scheme_https, init.host, target.scheme_https, target.host);
}

// May the page take its address from the landed URL? One that does not fit is
// refused, never cut; so is one whose host is too long for a ParsedUrl, or no
// link on the page would resolve.
bool LandedUrlUsable(const char* landed, u32 cap)
{
    return StrLen(landed) < cap && ParseUrl(landed).ok;
}

// ---------------------------------------------------------------
// FetchUrl — UI-decoupled fetch over an HttpTransport.
//
// Parses `url`, opens the right transport (plain / TLS), attaches
// cookies, drives net::http::HttpRequest (redirects + chunked +
// Content-Length), and writes the RAW (un-stripped) response body
// into raw_buf. The caller strips HTML for display. `transport`,
// when non-null, is used as-is (the self-test injects a loopback
// transport); when null FetchUrl opens a real socket/TLS transport.
// ---------------------------------------------------------------
// `ct_out` / `cd_out`, when non-null, receive the response's
// Content-Type / Content-Disposition header values (copied out of the
// short-lived `result`). They are emptied first so a missing header
// reads as "". `ct_cap` / `cd_cap` are their buffer capacities.
FetchStatus FetchUrl(const char* url, const FetchSite& site, u8* raw_buf, u32 raw_cap, u32* raw_len, u16* status_out,
                     bool* truncated_out, net::http::HttpTransport* injected,
                     net::http::HttpConnect injected_connect = nullptr, void* injected_connect_ctx = nullptr,
                     char* ct_out = nullptr, u32 ct_cap = 0, char* cd_out = nullptr, u32 cd_cap = 0,
                     bool* redirected_out = nullptr, char* final_url_out = nullptr, u32 final_url_cap = 0,
                     priv::SpkiPin* leaf_spki_out = nullptr, bool* has_spki_out = nullptr, char* ce_out = nullptr,
                     u32 ce_cap = 0, bool allow_truncate = false, FetchErrorDetail* err_out = nullptr)
{
    *raw_len = 0;
    *status_out = 0;
    *truncated_out = false;
    if (ct_out != nullptr && ct_cap > 0)
        ct_out[0] = '\0';
    if (cd_out != nullptr && cd_cap > 0)
        cd_out[0] = '\0';
    if (ce_out != nullptr && ce_cap > 0)
        ce_out[0] = '\0';
    if (redirected_out != nullptr)
        *redirected_out = false;
    if (final_url_out != nullptr && final_url_cap > 0)
        final_url_out[0] = '\0';
    if (has_spki_out != nullptr)
        *has_spki_out = false;
    if (err_out != nullptr)
        *err_out = FetchErrorDetail{};

    const auto p = ParseUrl(url);
    if (!p.ok)
        return FetchStatus::BadUrl;

    // One deadline for the whole fetch: DNS, every redirect hop, handshakes and
    // body. Inside a navigation (DoFetch) its deadline and cancel point hold too.
    const FetchGuardScope fetch_guard(site.top_level_nav ? kNavBudgetTicks : kSubresourceBudgetTicks, FetchCancelSeq());
    if (!fetch_guard.Armed())
        return FetchStatus::Oom;

    const i64 now = NowUnix();
    const u64 now_sec = (now > 0) ? static_cast<u64>(now) : 0u;
    const u64 session_generation = core::AuthCurrentSession().generation;
    const u64 jar_epoch = net::CookieJarEpoch();
    if (core::AuthCurrentSession().generation != session_generation)
        return FetchStatus::HttpError;

    // Heap-allocate HttpRequestSpec (~2.3 KiB) and HttpResult (~36 KiB) to
    // keep them off the 128 KiB kernel thread stack during deep TLS/X.509/OCSP
    // handshakes (eliminates >=75% kstack pressure warnings).
    auto* spec = static_cast<net::http::HttpRequestSpec*>(mm::KMalloc(sizeof(net::http::HttpRequestSpec)));
    auto* result = static_cast<net::http::HttpResult*>(mm::KMalloc(sizeof(net::http::HttpResult)));
    if (spec == nullptr || result == nullptr)
    {
        if (spec != nullptr)
            mm::KFree(spec);
        if (result != nullptr)
            mm::KFree(result);
        return FetchStatus::Oom;
    }
    struct FreeHttpPair
    {
        net::http::HttpRequestSpec* s;
        net::http::HttpResult* r;
        ~FreeHttpPair()
        {
            mm::KFree(s);
            mm::KFree(r);
        }
    } free_http{spec, result};
    *spec = net::http::HttpRequestSpec{};
    net::http::HttpResultReset(result);

    // The Cookie request header is built from the jar per hop by
    // BuildHopCookies. Secure cookies ride only over TLS; Strict/Lax
    // cookies only same-site (Lax also on a cross-site top-level
    // navigation).
    const bool same_site = FetchIsSameSite(site, p);
    CookieCtx cookie_ctx{p.host, p.path, now, p.scheme_https, same_site, site.top_level_nav, session_generation};
    cookie_ctx.jar_epoch = jar_epoch;
    RedirectTracker redirects{};

    spec->method = net::http::HttpMethod::Get;
    spec->scheme_https = p.scheme_https;
    StrCopyCap(spec->host, sizeof(spec->host), p.host);
    spec->port = p.port;
    StrCopyCap(spec->path, sizeof(spec->path), p.path);
    spec->user_agent = "DuetOS-Browser/0.2";
    spec->accept = "text/html,*/*";
    spec->cookie_provider = BuildHopCookies;
    spec->cookie_has_any = HasHopCookies;
    // The self-test injects a canned redirect harness; production
    // uses the socket-opening RedirectConnect + tracker.
    spec->on_connect = (injected_connect != nullptr) ? injected_connect : RedirectConnect;
    spec->connect_ctx = (injected_connect != nullptr) ? injected_connect_ctx : &redirects;
    spec->body_buf = raw_buf;
    spec->body_cap = raw_cap;
    // A page longer than the buffer is shown as a "(truncated)" prefix; the
    // rest is not downloaded.
    spec->stop_at_cap = allow_truncate;
    spec->on_set_cookie = OnSetCookie;
    // BuildHopCookies tracks the redirect chain's SameSite context, so the
    // jar may follow an SSO / OAuth bounce to another origin (http.h).
    spec->cross_origin_cookies = true;
    cookie_ctx.have_hop = false;
    spec->cookie_ctx = &cookie_ctx;
    spec->session_generation = session_generation;

    // Privileged (pinned) origins never use the response cache, and may reuse
    // a pooled TLS connection only when its recorded leaf SPKI matches one of
    // the origin's pins.
    const auto& priv_policy = duetos::web::priv::PrivOriginPolicyActive();
    const i32 priv_idx = UrlPolicyIndexLexical(priv_policy, url);
    if (priv_idx >= 0 && static_cast<u32>(priv_idx) < priv_policy.count)
    {
        const auto& origin = priv_policy.origins[priv_idx];
        spec->bypass_cache = true;
        spec->require_spki_pin = true;
        const u32 n_pins =
            (origin.pins.count <= net::http::kHttpMaxSpkiPins) ? origin.pins.count : net::http::kHttpMaxSpkiPins;
        spec->required_spki_pin_count = n_pins;
        for (u32 pi = 0; pi < n_pins; ++pi)
        {
            for (u32 b = 0; b < net::http::kHttpSpkiPinBytes; ++b)
                spec->required_spki_pins[pi][b] = origin.pins.pins[pi].sha256[b];
        }
    }

    bool ok = false;
    FetchStatus connect_status = FetchStatus::Ok;
    FetchErrorDetail connect_detail{};
    priv::SpkiPin primary_spki{};
    bool primary_has_spki = false;
    if (injected != nullptr)
    {
        net::http::HttpTransport transport = *injected;
        ok = net::http::HttpRequest(*spec, &transport, result);
    }
    else
    {
        EnsureBrowserHttpPoolForSession(session_generation);
        BrowserPoolConnectCtx conn_ctx{};
        ok = net::http::HttpCachedPooledRequest(&g_browser_http_pool, &g_browser_http_cache, *spec, BrowserPoolConnect,
                                                BrowserHttpClose, &conn_ctx, now_sec, result);
        connect_status = conn_ctx.last_status;
        connect_detail = conn_ctx.err_detail;
        if (ok && result->redirect_count == 0u && result->has_leaf_spki)
        {
            for (u32 b = 0; b < net::http::kHttpSpkiPinBytes; ++b)
                primary_spki.sha256[b] = result->leaf_spki[b];
            primary_has_spki = true;
        }
        // If an auth-session change landed while this fetch was in flight,
        // scrub anything the old session may have returned to pool or cache.
        const u64 post_gen = core::AuthCurrentSession().generation;
        if (post_gen != session_generation)
            BrowserPurgeHttpState(post_gen);
    }

    // Tear down any redirect transports opened during the request.
    for (u32 i = 0; i < redirects.count; ++i)
        CloseTransport(redirects.socks[i], redirects.tlss[i]);

    if (!ok)
    {
        if (result->error == net::http::HttpError::TransportConnect)
        {
            if (redirects.last_status != FetchStatus::Ok)
            {
                if (err_out != nullptr)
                    *err_out = redirects.err_detail;
                return redirects.last_status;
            }
            if (connect_status != FetchStatus::Ok)
            {
                if (err_out != nullptr)
                    *err_out = connect_detail;
                return connect_status;
            }
        }
        if (err_out != nullptr)
        {
            StrCopyCap(err_out->host, sizeof(err_out->host), p.host);
            StrCopyCap(err_out->reason, sizeof(err_out->reason), HttpErrorReason(result->error));
            err_out->http_error = result->error;
        }
        KLOG_WARN_S("apps/browser", "HTTP request failed", "reason", HttpErrorReason(result->error));
        return FetchStatus::HttpError;
    }

    // The page takes its origin and SameSite identity from the landed URL.
    if (final_url_out != nullptr && !LandedUrlUsable(result->final_url, final_url_cap))
    {
        if (err_out != nullptr)
        {
            StrCopyCap(err_out->host, sizeof(err_out->host), p.host);
            StrCopyCap(err_out->reason, sizeof(err_out->reason), "redirected to a URL that is too long");
        }
        return FetchStatus::HttpError;
    }

    *status_out = static_cast<u16>(result->status_code);
    *raw_len = result->body_len;
    *truncated_out = result->body_truncated;
    if (redirected_out != nullptr)
        *redirected_out = (result->redirect_count > 0u);
    if (final_url_out != nullptr && final_url_cap > 0)
        StrCopyCap(final_url_out, final_url_cap, result->final_url);
    if (leaf_spki_out != nullptr && has_spki_out != nullptr)
    {
        if (result->redirect_count == 0u)
        {
            *leaf_spki_out = primary_spki;
            *has_spki_out = primary_has_spki;
        }
        else
        {
            *leaf_spki_out = redirects.last_spki;
            *has_spki_out = redirects.has_last_spki;
        }
    }

    // Copy the content-classification headers out before `result` is freed;
    // the caller uses them to decide render-vs-download, decompression, and
    // saved filename derivation.
    if (ct_out != nullptr && ct_cap > 0)
    {
        const char* ct = result->FindHeader("Content-Type");
        if (ct != nullptr)
            StrCopyCap(ct_out, ct_cap, ct);
    }
    if (cd_out != nullptr && cd_cap > 0)
    {
        const char* cd = result->FindHeader("Content-Disposition");
        if (cd != nullptr)
            StrCopyCap(cd_out, cd_cap, cd);
    }
    if (ce_out != nullptr && ce_cap > 0)
    {
        const char* ce = result->FindHeader("Content-Encoding");
        if (ce != nullptr)
            StrCopyCap(ce_out, ce_cap, ce);
    }

    // Persist any cookies the response set only if the session and cookie jar
    // epoch did not change while this fetch ran.
    if (core::AuthCurrentSession().generation == session_generation && net::CookieJarEpoch() == jar_epoch)
        net::CookieJarSave();
    return FetchStatus::Ok;
}

// Release the fetch_in_flight ownership token. Every reader that acts on the
// flag (StartFetch's check-then-set, the click / timer / image-kick gates)
// runs under CompositorLock, so the worker clears it under the same lock:
// the clear is ordered after every write the worker made to the page state
// it owned, and can never interleave with a gate's check-then-act.
void ReleaseFetchInFlight()
{
    duetos::drivers::video::CompositorLock();
    g_state.fetch_in_flight = false;
    if (g_logout_teardown_pending)
        CompleteDeferredLogoutTeardownLocked();
    duetos::drivers::video::CompositorUnlock();
}

void FetchWorker(void* arg_v)
{
    const char* url = static_cast<const char*>(arg_v);
    DoFetch(url);
    ReleaseFetchInFlight();
    sched::SchedExit();
}

// Append the numeric HTTP status + any truncation banner to a
// caller buffer. Shared by the OK path.
void FormatHttpStatus(char* buf, u32 cap, u16 code, bool truncated, u32 cap_kib = kHttpResponseCap / 1024u)
{
    u32 sp = 0;
    auto append = [&](const char* s)
    {
        for (u32 k = 0; s[k] != '\0' && sp + 1 < cap; ++k)
            buf[sp++] = s[k];
        buf[sp] = '\0';
    };
    auto appendU32 = [&](u32 v)
    {
        char d[12];
        u32 dn = 0;
        if (v == 0u)
        {
            d[dn++] = '0';
        }
        while (v > 0u && dn < sizeof(d))
        {
            d[dn++] = static_cast<char>('0' + v % 10u);
            v /= 10u;
        }
        while (dn > 0u && sp + 1 < cap)
            buf[sp++] = d[--dn];
        buf[sp] = '\0';
    };
    append("HTTP ");
    if (code == 0)
    {
        append("(no code)");
    }
    else
    {
        appendU32(code);
    }
    if (truncated)
    {
        append(" (truncated to ");
        appendU32(cap_kib);
        append(" KiB)");
    }
}

// ---------------------------------------------------------------
// Render pipeline: ParseHtml -> gather author CSS -> ComputeStyles ->
// run <script>s against the live DOM -> LayoutDocument -> DisplayList.
// All allocation comes from g_render_arena_buf so the resulting display
// list outlives DoFetch (DrawBody paints it later, off the same state).
// ---------------------------------------------------------------

// Collapse "/./" and "/seg/../" dot segments in `path` in-place while
// preserving any "?query" suffix. `path` must begin with '/'.
void NormalizeUrlPath(char* path, u32 cap)
{
    if (path == nullptr || path[0] != '/')
        return;

    // Split off any "?query" suffix so dot-segment collapsing applies only
    // to the path hierarchy.
    char query[kUrlCap];
    query[0] = '\0';
    u32 pathEnd = 0;
    while (path[pathEnd] != '\0' && path[pathEnd] != '?')
        ++pathEnd;
    if (path[pathEnd] == '?')
    {
        StrCopyCap(query, sizeof(query), path + pathEnd);
    }

    // Parse path segments between '/' delimiters. A path is shorter than
    // kUrlCap, so the table holds every segment it can have.
    constexpr u32 kMaxSegments = kUrlCap / 2;
    u16 segStart[kMaxSegments];
    u16 segLen[kMaxSegments];
    u32 segCount = 0;
    const bool trailingSlash = (pathEnd > 1 && path[pathEnd - 1] == '/');
    bool trailingDotDir = false;

    u32 i = 0;
    while (i < pathEnd)
    {
        while (i < pathEnd && path[i] == '/')
            ++i;
        if (i >= pathEnd)
            break;
        const u32 s = i;
        while (i < pathEnd && path[i] != '/')
            ++i;
        const u32 len = i - s;
        if (len == 1 && path[s] == '.')
        {
            if (i == pathEnd)
                trailingDotDir = true;
            continue;
        }
        if (len == 2 && path[s] == '.' && path[s + 1] == '.')
        {
            if (segCount > 0)
                --segCount;
            if (i == pathEnd)
                trailingDotDir = true;
            continue;
        }
        if (segCount < kMaxSegments)
        {
            segStart[segCount] = static_cast<u16>(s);
            segLen[segCount] = static_cast<u16>(len);
            ++segCount;
        }
        trailingDotDir = false;
    }

    char norm[kUrlCap];
    u32 out = 0;
    norm[out++] = '/';
    for (u32 k = 0; k < segCount; ++k)
    {
        if (k > 0 && out + 1 < sizeof(norm))
            norm[out++] = '/';
        for (u32 j = 0; j < segLen[k] && out + 1 < sizeof(norm); ++j)
            norm[out++] = path[segStart[k] + j];
    }
    if (segCount > 0 && (trailingSlash || trailingDotDir) && out + 1 < sizeof(norm))
        norm[out++] = '/';
    norm[out] = '\0';
    StrAppend(norm, sizeof(norm), query);
    StrCopyCap(path, cap, norm);
}

void AppendOrigin(const ParsedUrl& bp, char* out, u32 cap)
{
    StrCopyCap(out, cap, bp.scheme_https ? "https://" : "http://");
    StrAppend(out, cap, bp.host);
    const u16 defPort = bp.scheme_https ? 443 : 80;
    if (bp.port != 0 && bp.port != defPort)
    {
        char pbuf[8];
        u32 p = bp.port;
        u32 n = 0;
        char rev[6];
        while (p > 0 && n < sizeof(rev))
        {
            rev[n++] = static_cast<char>('0' + (p % 10));
            p /= 10;
        }
        u32 o = 0;
        pbuf[o++] = ':';
        while (n > 0)
            pbuf[o++] = rev[--n];
        pbuf[o] = '\0';
        StrAppend(out, cap, pbuf);
    }
}

enum class UrlRefStatus : u8
{
    Ok,
    NotNavigable, // empty, a scheme the browser does not fetch, or relative to a base that does not parse
    TooLong,      // the resolved URL does not fit
    SamePage,     // "#fragment" only
};

// Resolve a (possibly relative) reference `ref` against `base` into `out`.
// Unless the result is Ok, `out` is empty: a URL that does not fit is refused,
// because a cut one asks the server for something else. Handles: absolute
// http(s)://, scheme-relative (//host/...), root-relative (/path),
// query-relative (?k=v), and same-directory relative (path, ./path, ../path)
// with RFC-3986 dot-segment collapsing, non-default port preservation, fragment
// stripping, and non-HTTP scheme rejection (javascript:, mailto:, data:, tel:).
UrlRefStatus ResolveUrl(const char* base, const char* ref, char* out, u32 cap)
{
    if (out == nullptr || cap == 0)
        return UrlRefStatus::NotNavigable;
    out[0] = '\0';
    if (ref == nullptr)
        return UrlRefStatus::NotNavigable;
    while (*ref == ' ' || *ref == '\t' || *ref == '\r' || *ref == '\n')
        ++ref;
    if (ref[0] == '\0')
        return UrlRefStatus::NotNavigable;
    if (ref[0] == '#')
        return UrlRefStatus::SamePage;
    const auto tooLong = [out]
    {
        out[0] = '\0';
        return UrlRefStatus::TooLong;
    };

    // Copy ref with any #fragment stripped and trailing whitespace trimmed.
    char cleanRef[kUrlCap];
    u32 cl = 0;
    while (ref[cl] != '\0' && ref[cl] != '#' && cl + 1 < sizeof(cleanRef))
    {
        cleanRef[cl] = ref[cl];
        ++cl;
    }
    u32 rest = cl;
    while (ref[rest] == ' ' || ref[rest] == '\t' || ref[rest] == '\r' || ref[rest] == '\n')
        ++rest;
    const bool refCut = ref[rest] != '\0' && ref[rest] != '#';
    while (cl > 0 && (cleanRef[cl - 1] == ' ' || cleanRef[cl - 1] == '\t' || cleanRef[cl - 1] == '\r' ||
                      cleanRef[cl - 1] == '\n'))
    {
        --cl;
    }
    cleanRef[cl] = '\0';
    if (cl == 0)
        return UrlRefStatus::NotNavigable;

    // Check for an explicit scheme prefix `scheme:`.
    u32 colon = 0;
    bool hasScheme = false;
    for (u32 i = 0; cleanRef[i] != '\0'; ++i)
    {
        const char ch = cleanRef[i];
        if (ch == ':')
        {
            hasScheme = (i > 0);
            colon = i;
            break;
        }
        const bool okChar = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                            (i > 0 && ((ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.'));
        if (!okChar)
            break;
    }
    if (hasScheme)
    {
        const bool isHttp = (colon == 4 && (cleanRef[0] == 'h' || cleanRef[0] == 'H') &&
                             (cleanRef[1] == 't' || cleanRef[1] == 'T') && (cleanRef[2] == 't' || cleanRef[2] == 'T') &&
                             (cleanRef[3] == 'p' || cleanRef[3] == 'P') && cleanRef[5] == '/' && cleanRef[6] == '/');
        const bool isHttps =
            (colon == 5 && (cleanRef[0] == 'h' || cleanRef[0] == 'H') && (cleanRef[1] == 't' || cleanRef[1] == 'T') &&
             (cleanRef[2] == 't' || cleanRef[2] == 'T') && (cleanRef[3] == 'p' || cleanRef[3] == 'P') &&
             (cleanRef[4] == 's' || cleanRef[4] == 'S') && cleanRef[6] == '/' && cleanRef[7] == '/');
        if (!isHttp && !isHttps)
        {
            // Non-navigable scheme (javascript:, mailto:, data:, tel:, etc.).
            return UrlRefStatus::NotNavigable;
        }
        if (refCut)
            return tooLong();
        const auto rp = ParseUrl(cleanRef);
        if (!rp.ok)
            return StrAppend(out, cap, cleanRef) ? UrlRefStatus::Ok : tooLong();
        AppendOrigin(rp, out, cap);
        char normPath[kUrlCap];
        StrCopyCap(normPath, sizeof(normPath), rp.path);
        NormalizeUrlPath(normPath, sizeof(normPath));
        return StrAppend(out, cap, normPath) ? UrlRefStatus::Ok : tooLong();
    }
    if (refCut)
        return tooLong();

    // Without a base there is no URL: "img/a.png" alone would name the host "img".
    const auto bp = ParseUrl(base);
    if (!bp.ok)
        return UrlRefStatus::NotNavigable;
    // Scheme-relative: //host/path.
    if (cleanRef[0] == '/' && cleanRef[1] == '/')
    {
        char tmp[kUrlCap];
        StrCopyCap(tmp, sizeof(tmp), bp.scheme_https ? "https:" : "http:");
        if (!StrAppend(tmp, sizeof(tmp), cleanRef))
            return tooLong();
        return ResolveUrl(base, tmp, out, cap);
    }

    AppendOrigin(bp, out, cap);
    char combinedPath[kUrlCap];
    if (cleanRef[0] == '/')
    {
        StrCopyCap(combinedPath, sizeof(combinedPath), cleanRef);
    }
    else if (cleanRef[0] == '?')
    {
        // Query-relative: keep base path up to any existing '?'.
        StrCopyCap(combinedPath, sizeof(combinedPath), bp.path);
        for (u32 i = 0; combinedPath[i] != '\0'; ++i)
        {
            if (combinedPath[i] == '?')
            {
                combinedPath[i] = '\0';
                break;
            }
        }
        if (!StrAppend(combinedPath, sizeof(combinedPath), cleanRef))
            return tooLong();
    }
    else
    {
        // Same-directory relative: take base path up to the last '/' before '?'.
        StrCopyCap(combinedPath, sizeof(combinedPath), bp.path);
        u32 cut = 0;
        for (u32 i = 0; combinedPath[i] != '\0' && combinedPath[i] != '?'; ++i)
        {
            if (combinedPath[i] == '/')
                cut = i + 1;
        }
        combinedPath[cut] = '\0';
        if (combinedPath[0] == '\0')
        {
            combinedPath[0] = '/';
            combinedPath[1] = '\0';
        }
        if (!StrAppend(combinedPath, sizeof(combinedPath), cleanRef))
            return tooLong();
    }
    NormalizeUrlPath(combinedPath, sizeof(combinedPath));
    return StrAppend(out, cap, combinedPath) ? UrlRefStatus::Ok : tooLong();
}

// Cached decode for an absolute image URL (nullptr = not cached). A hit may be
// a remembered failure (img.rgba == nullptr).
const ImageCacheEntry* ImageCacheFind(const char* abs)
{
    for (u32 i = 0; i < g_images.count; ++i)
    {
        if (g_images.entries[i].used && StrEqI(g_images.entries[i].url, abs))
            return &g_images.entries[i];
    }
    return nullptr;
}

// Fetch + decode the image at `url` into `arena`, returning its PaintImage
// (rgba==nullptr on failure; pixels are w*h*4 RGBA8888 bytes inside `arena`).
// Sniffs PNG vs JPEG by magic. Network I/O: never call under CompositorLock.
// `initiator_url` is the page that embeds the image (its SameSite initiator).
duetos::web::PaintImage DecodeImageFrom(const char* url, const char* initiator_url, duetos::web::PngArena& arena)
{
    duetos::web::PaintImage out{};
    u8* raw = static_cast<u8*>(mm::KMalloc(kHttpResponseCap));
    if (raw == nullptr)
        return out;

    u32 got = 0;
    u16 code = 0;
    bool trunc = false;
    const FetchStatus st = FetchUrl(url, FetchSite{initiator_url, /*top_level_nav=*/false}, raw, kHttpResponseCap, &got,
                                    &code, &trunc, /*injected=*/nullptr);
    if (st != FetchStatus::Ok || got < 4)
    {
        mm::KFree(raw);
        return out;
    }

    if (raw[0] == 0x89 && raw[1] == 0x50 && raw[2] == 0x4E && raw[3] == 0x47)
    {
        duetos::web::PngImage png{};
        if (duetos::web::PngDecode(raw, got, arena, &png))
        {
            out.rgba = png.pixels;
            out.w = png.width;
            out.h = png.height;
        }
    }
    else if (raw[0] == 0xFF && raw[1] == 0xD8)
    {
        duetos::web::JpegImage jpg{};
        if (duetos::web::JpegDecode(raw, got, arena, &jpg))
        {
            out.rgba = jpg.pixels;
            out.w = jpg.width;
            out.h = jpg.height;
        }
    }
    mm::KFree(raw);
    return out;
}

// Painter ImageProvider callback: resolve <img src> against the page
// URL, return a cached decode, or fetch+decode (and cache) on first
// sight. A cache slot with rgba==nullptr is a remembered failure so we
// don't refetch a broken image every paint.
duetos::web::PaintImage ImageProviderFn(const char* src, u32 /*srcLen*/, void* /*ctx*/)
{
    duetos::web::PaintImage none{};
    if (src == nullptr || src[0] == '\0')
        return none;

    char abs[kUrlCap];
    ResolveUrl(g_images.page_url, src, abs, sizeof(abs));
    if (abs[0] == '\0')
        return none;

    if (const ImageCacheEntry* hit = ImageCacheFind(abs))
        return hit->img;
    if (g_images.count >= kImageCacheCap)
        return none; // cache full — placeholder

    ImageCacheEntry& e = g_images.entries[g_images.count++];
    StrCopyCap(e.url, sizeof(e.url), abs);
    e.img = DecodeImageFrom(abs, g_images.page_url, g_images.arena);
    e.used = true;
    return e.img;
}

// ---------------------------------------------------------------
// Deferred image loading (compositor-context paths).
//
// DrawBody and every relayout driven from the compositor (JS timers via
// BrowserTick, click/mouseup handlers, dock reflow) run under CompositorLock,
// so they must never reach FetchUrl (blocking DNS + HTTP/TLS). They paint
// through ImageLookupFn, which is a pure cache lookup: a miss is recorded in
// g_img_queue and a placeholder is painted. BrowserTick (also under the lock)
// hands the queue to a "browser-img" worker. The worker has its OWN ownership
// token (g_img_in_flight), so an image batch never blocks navigation, clicks
// or JS timers (all gated on fetch_in_flight only). It fetches + decodes into
// a private arena with no lock held, then publishes each entry under
// CompositorLock -- copying the pixels into g_images.arena -- and flags
// g_img_arrived so the next BrowserTick recomposes.
//
// Cancellation: every navigation (StartFetch) and every image-cache reset
// (RenderPage) bumps g_img_gen under the lock. The worker re-checks its
// batch's generation under the lock before each fetch and before each
// publish, so a result fetched for a page that is no longer current is
// discarded instead of landing in the new page's cache.
//
// Ownership: g_img_queue, g_images (entries/count/arena/page_url),
// g_img_in_flight, g_img_gen and g_img_job_gen are touched only under
// CompositorLock (RenderPage runs under it too: DoFetch takes the lock around
// it). g_img_job is written by KickImageFetch (lock held, g_img_in_flight
// false -> true) and then owned exclusively by the worker until it clears
// g_img_in_flight.
// ---------------------------------------------------------------
struct ImageFetchQueue
{
    char urls[kImageCacheCap][kUrlCap];
    u32 count;
};
constinit ImageFetchQueue g_img_queue = {};
constinit ImageFetchQueue g_img_job = {};
// Page URL g_img_job's images belong to (their SameSite initiator, D-S8).
// Written with g_img_job by KickImageFetch; owned by the worker after.
constinit char g_img_job_page_url[kUrlCap] = {};
bool g_img_arrived = false;   // CompositorLock-protected
bool g_img_in_flight = false; // CompositorLock-protected: image-worker ownership token
u32 g_img_gen = 0;            // CompositorLock-protected: bumped by navigation / cache reset
u32 g_img_job_gen = 0;        // CompositorLock-protected: g_img_gen the running batch was cut at

// Caller holds CompositorLock. Drop every queued miss and invalidate any batch
// the image worker is running, so results it fetched for the previous page are
// discarded at publish instead of entering the new page's cache.
void ImageFetchCancelLocked()
{
    ++g_img_gen;
    g_img_queue.count = 0;
}

// Record an uncached absolute image URL for the worker. Bounded by the cache
// capacity (anything beyond it would be a placeholder anyway).
void ImageQueueMiss(const char* abs)
{
    if (g_images.count + g_img_queue.count >= kImageCacheCap)
        return;
    for (u32 i = 0; i < g_img_queue.count; ++i)
    {
        if (StrEqI(g_img_queue.urls[i], abs))
            return;
    }
    StrCopyCap(g_img_queue.urls[g_img_queue.count], kUrlCap, abs);
    ++g_img_queue.count;
}

// Paint-time ImageProvider for compositor-context painting: cache lookup
// only, never network I/O. Caller holds CompositorLock.
duetos::web::PaintImage ImageLookupFn(const char* src, u32 /*srcLen*/, void* /*ctx*/)
{
    duetos::web::PaintImage none{};
    if (src == nullptr || src[0] == '\0')
        return none;
    char abs[kUrlCap];
    ResolveUrl(g_images.page_url, src, abs, sizeof(abs));
    if (abs[0] == '\0')
        return none;
    if (const ImageCacheEntry* e = ImageCacheFind(abs))
        return e->img;
    // While a navigation owns fetch_in_flight the painted page is about to be
    // replaced (RenderPage resets the queue and queues the new page's images
    // itself), so its misses are not worth fetching.
    if (!g_state.fetch_in_flight)
        ImageQueueMiss(abs);
    return none;
}

// Caller holds CompositorLock. True while `url` is still wanted by the current
// page: the batch is not stale, the cache has room, and nobody cached it yet.
enum class ImageJobVerdict : u8
{
    Fetch,
    Skip,
    Stop,
};
ImageJobVerdict ImageJobCheckLocked(const char* url)
{
    if (g_img_job_gen != g_img_gen || g_images.count >= kImageCacheCap)
        return ImageJobVerdict::Stop;
    return (ImageCacheFind(url) == nullptr) ? ImageJobVerdict::Fetch : ImageJobVerdict::Skip;
}

// Image-worker form of DecodeImageFrom: the batch's page
// (g_img_job_page_url, owned by the worker while g_img_in_flight) is the
// SameSite initiator.
duetos::web::PaintImage DecodeImage(const char* url, duetos::web::PngArena& arena)
{
    return DecodeImageFrom(url, g_img_job_page_url, arena);
}

void ImageFetchWorker(void* /*arg*/)
{
    // Private decode arena (reset per image): the decoders bump-allocate with
    // no lock held, so they must never touch g_images.arena, which RenderPage
    // resets and the publisher below allocates from under the lock.
    u8* scratch = static_cast<u8*>(mm::KMalloc(kImageArenaBytes));
    if (scratch == nullptr)
        KLOG_WARN("apps/browser", "image worker: no decode arena; batch dropped (placeholders stay)");
    for (u32 i = 0; scratch != nullptr && i < g_img_job.count; ++i)
    {
        const char* url = g_img_job.urls[i];
        duetos::drivers::video::CompositorLock();
        const ImageJobVerdict before = ImageJobCheckLocked(url);
        duetos::drivers::video::CompositorUnlock();
        if (before == ImageJobVerdict::Stop)
            break;
        if (before == ImageJobVerdict::Skip)
            continue;
        // Network + decode with no lock held.
        duetos::web::PngArena decode_arena(scratch, kImageArenaBytes);
        const duetos::web::PaintImage img = DecodeImage(url, decode_arena);
        duetos::drivers::video::CompositorLock();
        const ImageJobVerdict after = ImageJobCheckLocked(url);
        if (after == ImageJobVerdict::Fetch)
        {
            // rgba==nullptr => remembered failure, never refetched (also when
            // the shared arena has no room left for the pixels).
            duetos::web::PaintImage pub{};
            if (img.rgba != nullptr)
            {
                const u64 bytes = static_cast<u64>(img.w) * static_cast<u64>(img.h) * 4u;
                u8* dst = (bytes <= kImageArenaBytes) ? g_images.arena.Alloc(static_cast<u32>(bytes)) : nullptr;
                if (dst != nullptr)
                {
                    memcpy(dst, img.rgba, static_cast<decltype(sizeof(0))>(bytes));
                    pub.rgba = dst;
                    pub.w = img.w;
                    pub.h = img.h;
                }
            }
            ImageCacheEntry& e = g_images.entries[g_images.count];
            StrCopyCap(e.url, sizeof(e.url), url);
            e.img = pub;
            e.used = true;
            ++g_images.count;
            g_img_arrived = true;
        }
        duetos::drivers::video::CompositorUnlock();
        if (after == ImageJobVerdict::Stop)
            break;
    }
    mm::KFree(scratch);
    duetos::drivers::video::CompositorLock();
    g_img_job.count = 0;
    g_img_in_flight = false;
    duetos::drivers::video::CompositorUnlock();
    sched::SchedExit();
}

// Caller holds CompositorLock. Hand any queued image misses to a worker,
// unless a navigation owns fetch_in_flight (its RenderPage replaces the queue)
// or a previous image batch still owns g_img_in_flight.
void KickImageFetch()
{
    if (g_img_queue.count == 0 || g_state.fetch_in_flight || g_img_in_flight)
        return;
    u32 n = 0;
    for (u32 i = 0; i < g_img_queue.count; ++i)
    {
        if (ImageCacheFind(g_img_queue.urls[i]) == nullptr)
            StrCopyCap(g_img_job.urls[n++], kUrlCap, g_img_queue.urls[i]);
    }
    g_img_queue.count = 0;
    g_img_job.count = n;
    if (n == 0)
        return;
    StrCopyCap(g_img_job_page_url, kUrlCap, g_images.page_url);
    g_img_in_flight = true;
    g_img_job_gen = g_img_gen;
    if (!sched::SchedCreate(ImageFetchWorker, nullptr, "browser-img").created)
    {
        // No worker: drop this batch (placeholders stay) rather than wedge
        // image loading with g_img_in_flight stuck true.
        g_img_job.count = 0;
        g_img_in_flight = false;
    }
}

// Concatenate every <style> element's text under `root` into `out`,
// NUL-terminated, truncated to cap-1. Iterative pre-order walk over the
// parent / firstChild / nextSibling links: a JS-built DOM chain can be
// Arena::kMaxNodes (4096) deep, and one native frame per level would
// overrun the 128 KiB kernel stack (the relayout runs on the compositor
// and fetch threads).
u32 GatherStyles(const duetos::web::Node* root, char* out, u32 cap)
{
    using duetos::web::NodeKind;
    if (out == nullptr || cap == 0)
        return 0;
    u32 len = 0;
    const duetos::web::Node* cur = (root != nullptr) ? root->firstChild : nullptr;
    u32 visited = 0;
    while (cur != nullptr && visited < duetos::web::Arena::kMaxNodes)
    {
        ++visited;
        if (cur->kind == NodeKind::Element && cur->tag != nullptr && StrEqI(cur->tag, "style"))
        {
            for (const duetos::web::Node* t = cur->firstChild; t != nullptr; t = t->nextSibling)
            {
                if (t->kind == NodeKind::Text && t->text != nullptr)
                {
                    for (u32 i = 0; t->text[i] != '\0' && len + 1 < cap; ++i)
                        out[len++] = t->text[i];
                }
            }
        }
        if (cur->firstChild != nullptr)
        {
            cur = cur->firstChild;
            continue;
        }
        // Climb to the next pre-order node without leaving root's subtree.
        while (cur != nullptr && cur != root && cur->nextSibling == nullptr)
            cur = cur->parent;
        cur = (cur == nullptr || cur == root) ? nullptr : cur->nextSibling;
    }
    out[len] = '\0';
    return len;
}

// Run every <script> element's text against the RETAINED JS context (so
// scripts mutate the tree before layout AND any listeners they register
// via addEventListener persist into `ctx` for a later user-click
// dispatch). All scripts on the page share the single `ctx`, so a handler
// defined in one <script> sees globals from another. Each RunScript call
// is bounded by the JS engine's step budget, so a runaway page script
// returns an error rather than hanging the browser.
//
// Iterative document-order walk (no native frame per DOM level: a script
// can append an Arena::kMaxNodes-deep chain that this walk then visits).
// `parent` is the node whose children are being walked, held in a local
// the way the recursive walk held it in its frame, so a script that
// detaches itself still lets the walk resume after its parent. Script
// elements are not descended into (their children are the source text).
// Total visits are capped at twice the node cap so a script that keeps
// moving nodes ahead of the walk cannot spin it forever.
void RunScripts(duetos::web::JsDomContext* ctx, duetos::web::Node* root)
{
    using duetos::web::NodeKind;
    if (root == nullptr)
        return;
    duetos::web::Node* parent = root;
    duetos::web::Node* cur = root->firstChild;
    u32 visits = 0;
    while (visits < 2u * duetos::web::Arena::kMaxNodes)
    {
        if (cur == nullptr)
        {
            // This level is done: resume after `parent` in its own parent.
            if (parent == root || parent == nullptr)
                break;
            cur = parent->nextSibling;
            parent = parent->parent;
            continue;
        }
        ++visits;
        if (cur->kind == NodeKind::Element && cur->tag != nullptr && StrEqI(cur->tag, "script"))
        {
            for (duetos::web::Node* t = cur->firstChild; t != nullptr; t = t->nextSibling)
            {
                if (t->kind == NodeKind::Text && t->text != nullptr && t->text[0] != '\0')
                {
                    // A page <script> that fails to parse/run is a normal
                    // web condition (and an engine-coverage gap surfacer) —
                    // log it gated rather than failing the render. Listeners
                    // a failed script would have registered simply don't.
                    const duetos::core::Result<void> sr =
                        duetos::web::JsDomContextRunScript(ctx, t->text, StrLen(t->text));
                    if (!sr)
                    {
                        KLOG_INFO_S("apps/browser", "page script stopped", "reason",
                                    duetos::core::ErrorCodeName(sr.error()));
                    }
                }
            }
            cur = cur->nextSibling;
            continue;
        }
        if (cur->firstChild != nullptr)
        {
            parent = cur;
            cur = cur->firstChild;
        }
        else
        {
            cur = cur->nextSibling;
        }
    }
}

// Compute the laid-out page's total height in device px (max bottom of
// any display item) so the scrollbar / scroll clamp have a real extent.
// `position: fixed` items sit in the viewport, not the page, so they add
// no scrollable extent.
i32 DisplayListHeight(const duetos::web::DisplayList& dl)
{
    i32 maxY = 0;
    for (u32 i = 0; i < dl.count; ++i)
    {
        if (dl.items[i].scroll.pin == duetos::web::ScrollPin::Fixed)
            continue;
        const i32 bottom = dl.items[i].rect.y + dl.items[i].rect.h;
        if (bottom > maxY)
            maxY = bottom;
    }
    return maxY;
}

// BuildLinkRects — scan the freshly-laid-out display list for items the
// layout engine tagged with an <a href> (TextRun / ImageBox / a styled
// anchor's FillRect / Border), resolve each href against `page_url` into
// an absolute URL, and record a DOCUMENT-coordinate hit rect per link.
//
// A single anchor can produce several display items (a wrapped link spans
// multiple TextRuns; an anchor's bg + border + text all carry the same
// href pointer). We coalesce items that share the SAME href POINTER into
// one bounding rect — the layout engine threads the one arena-owned href
// string through every item of an anchor, so pointer identity cleanly
// groups them without a string compare. (Two distinct anchors pointing at
// the same URL keep separate rects, which is what a user expects.)
void BuildLinkRects(const char* page_url)
{
    g_state.link_count = 0;
    g_state.focus_link = kNoLink;
    if (g_state.render_dl == nullptr)
    {
        return;
    }
    const duetos::web::DisplayList& dl = *g_state.render_dl;
    for (u32 i = 0; i < dl.count; ++i)
    {
        const auto& it = dl.items[i];
        if (it.href == nullptr || it.href[0] == '\0')
        {
            continue;
        }
        // Empty geometry can't be hit; skip it (still resolves a later,
        // non-empty item of the same anchor).
        if (it.rect.w <= 0 || it.rect.h <= 0)
        {
            continue;
        }

        // Coalesce into an existing rect sharing the same href pointer.
        bool merged = false;
        for (u32 j = 0; j < g_state.link_count; ++j)
        {
            // Identity is by absolute href string here — the document-side
            // pointer isn't stored, so compare the resolved URL plus
            // require vertical adjacency so two far-apart links to the same
            // page stay distinct. A wrapped link's runs sit on consecutive
            // lines, so their rects touch/overlap vertically.
            State::LinkRect& lr = g_state.link_rects[j];
            char abs_i[kUrlCap];
            ResolveUrl(page_url, it.href, abs_i, sizeof(abs_i));
            // Items of different scroll pins (a fixed header link and the
            // same URL in the page body) never merge into one rect.
            const bool same_pin = lr.scroll.pin == it.scroll.pin && lr.scroll.bias == it.scroll.bias &&
                                  lr.scroll.minDy == it.scroll.minDy && lr.scroll.maxDy == it.scroll.maxDy;
            const bool same_href = same_pin && StrEqI(lr.href, abs_i);
            const i32 lr_bottom = lr.rect.y + lr.rect.h;
            const i32 it_bottom = it.rect.y + it.rect.h;
            const bool adjacent = (it.rect.y <= lr_bottom + 4) && (it_bottom + 4 >= lr.rect.y);
            if (same_href && adjacent)
            {
                const i32 x0 = (lr.rect.x < it.rect.x) ? lr.rect.x : it.rect.x;
                const i32 y0 = (lr.rect.y < it.rect.y) ? lr.rect.y : it.rect.y;
                const i32 x1 =
                    (lr.rect.x + lr.rect.w > it.rect.x + it.rect.w) ? lr.rect.x + lr.rect.w : it.rect.x + it.rect.w;
                const i32 y1 = (lr_bottom > it_bottom) ? lr_bottom : it_bottom;
                lr.rect.x = x0;
                lr.rect.y = y0;
                lr.rect.w = x1 - x0;
                lr.rect.h = y1 - y0;
                merged = true;
                break;
            }
        }
        if (merged)
        {
            continue;
        }

        if (g_state.link_count >= kLinkRectCap)
        {
            break; // table full — remaining links aren't clickable (GAP)
        }
        State::LinkRect& lr = g_state.link_rects[g_state.link_count];
        lr.rect = it.rect;
        lr.scroll = it.scroll;
        ResolveUrl(page_url, it.href, lr.href, sizeof(lr.href));
        if (lr.href[0] == '\0')
        {
            // Unresolvable (e.g. javascript:/mailto: or empty base) —
            // don't record a dead hit rect.
            continue;
        }
        ++g_state.link_count;
    }
}

// RelayoutFromDoc — (re)style + lay out an already-parsed DOM into the
// resettable LAYOUT arena, refreshing render_dl / total height / link
// rects. Called once by RenderPage after scripts run, and again by the
// click path after a handler mutates the DOM (so the change reaches the
// screen). Resets g_layout_arena each call, so re-layout never grows the
// layout arena. SetTextContent and SetAttribute in js_dom.cpp reuse the
// existing Text child and Attr nodes (and overwrite string buffers in-place
// when the new value fits), so repeated click mutations (`el.textContent = n`,
// `classList.toggle(...)`, `setAttribute(...)`) do not grow the DOM arena.
// Uses g_images.page_url (set by RenderPage) for link resolution, so the
// page URL need not be re-threaded. Returns false only if layout itself
// fails (arena exhaustion).
//
// `images`: ImagePrewarm::Sync resolves + fetches + decodes every <img> up
// front — ONLY for callers that hold no lock (the boot self-tests).
// RenderPage from DoFetch / the welcome page runs under CompositorLock and
// uses ImagePrewarm::Queue (the page's images go straight to the browser-img
// worker). Every other caller (click / mouseup / JS timer / dock reflow) uses
// the default ImagePrewarm::Defer: no network I/O here; uncached images are
// queued at paint time by ImageLookupFn and loaded by the browser-img worker
// (see KickImageFetch).
enum class ImagePrewarm : u8
{
    Defer, // misses are queued at paint time by ImageLookupFn
    Sync,  // fetch + decode every image now (no lock held: boot self-tests)
    Queue, // queue every uncached image for the browser-img worker now
};

bool RelayoutFromDoc(duetos::web::Node* doc, u32 viewport_w, ImagePrewarm images = ImagePrewarm::Defer)
{
    if (doc == nullptr)
        return false;

    const u32 tab_id = ActiveTabHandleId();
    TabRuntime* tr = FindTabRuntime(tab_id);

    // Clear render pointers on both g_state and tr BEFORE rewinding the layout
    // arena so a layout failure can never leave dangling DisplayList pointers.
    g_state.render_dl = nullptr;
    g_state.render_ready = false;
    g_state.link_count = 0;
    if (tr != nullptr)
    {
        tr->render_dl = nullptr;
        tr->render_ready = false;
        tr->link_count = 0;
    }

    if (tr == nullptr || tr->layout_buf == nullptr || tr->layout_buf_cap == 0u)
        return false;

    // The JS geometry seam (getBoundingClientRect / getComputedStyle) holds pointers into
    // the layout arena: withdraw them BEFORE the arena is rewound, republish after layout.
    duetos::web::JsDomContext* const geo_ctx = duetos::web::JsDomContextFindForTab(tab_id);
    duetos::web::JsDomContextSetLayout(geo_ctx, nullptr, nullptr, 0);

    tr->layout_arena = duetos::web::Arena(tr->layout_buf, tr->layout_buf_cap);
    duetos::web::Arena& la = tr->layout_arena;

    // Author CSS from <style> elements (inline style="" is folded in by
    // ComputeStyles directly off each element's attribute).
    static char css_buf[16 * 1024];
    GatherStyles(doc, css_buf, sizeof(css_buf));

    duetos::web::StyleSheet sheet;
    duetos::web::AppendUserAgentStyles(sheet, la);
    duetos::web::ParseStyleSheet(sheet, css_buf, StrLen(css_buf), /*userAgent=*/false, la);

    duetos::web::StyleMap styles = duetos::web::ComputeStyles(doc, sheet, la);

    // Monospace metrics matching the 8x8 console font (cell height 16px
    // gives readable line spacing; the painter scales the 8x8 bitmap).
    duetos::web::TextMetrics tm;
    tm.glyphW = 8;
    tm.glyphH = 16;
    tm.baseFontPx = 16;

    // Height: the live body band (0 before the first paint = the layout
    // engine's default), so `position: fixed; bottom: 0` lands on the
    // window's real bottom edge.
    const u32 viewport_h = g_state.render_viewport_h;
    duetos::web::DisplayList* dl = duetos::web::LayoutDocument(doc, styles, viewport_w, viewport_h, tm, la);
    if (dl == nullptr)
        return false;
    if (dl->flattenedSubtrees > 0)
    {
        // Nesting past the layout depth guard renders as plain stacked text.
        KLOG_DEBUG_V("browser", "layout flattened deeply nested subtrees", dl->flattenedSubtrees);
        StatusSet("page nested too deep - some content shown as plain text");
    }

    // Pre-warm the image cache (resolve + decode every ImageBox up front) on
    // the fetch worker only. DrawBody paints through the lookup-only
    // ImageLookupFn, so it never does network I/O under the compositor lock;
    // a deferred relayout's new images are queued by that lookup instead.
    if (images == ImagePrewarm::Sync)
    {
        for (u32 i = 0; i < dl->count; ++i)
        {
            if (dl->items[i].cmd == duetos::web::DisplayCmd::ImageBox)
                ImageProviderFn(dl->items[i].src, dl->items[i].srcLen, nullptr);
        }
    }
    else if (images == ImagePrewarm::Queue)
    {
        // Under CompositorLock (RenderPage from DoFetch / the welcome page):
        // no network I/O, just hand the page's images to the worker.
        for (u32 i = 0; i < dl->count; ++i)
        {
            const auto& it = dl->items[i];
            if (it.cmd != duetos::web::DisplayCmd::ImageBox || it.src == nullptr || it.src[0] == '\0')
                continue;
            char abs[kUrlCap];
            ResolveUrl(g_images.page_url, it.src, abs, sizeof(abs));
            if (abs[0] != '\0' && ImageCacheFind(abs) == nullptr)
                ImageQueueMiss(abs);
        }
    }

    duetos::web::JsDomContextSetLayout(geo_ctx, dl, &styles, g_state.scroll_y);
    const duetos::web::Color canvas = PageCanvasColor(doc, styles);
    g_state.render_canvas_rgb = (static_cast<u32>(canvas.r) << 16) | (static_cast<u32>(canvas.g) << 8) | canvas.b;
    g_state.render_dl = dl;
    g_state.render_total_h = DisplayListHeight(*dl);
    g_state.render_viewport_w = viewport_w;
    g_state.render_layout_w = viewport_w;
    g_state.render_layout_h = viewport_h;
    g_state.render_ready = true;

    // Rebuild the link hit-test table from the laid-out display list
    // (links tagged by layout, resolved against the page URL).
    BuildLinkRects(g_images.page_url);
    tr->render_dl = g_state.render_dl;
    tr->render_total_h = g_state.render_total_h;
    tr->render_viewport_w = g_state.render_viewport_w;
    tr->render_layout_w = g_state.render_layout_w;
    tr->render_layout_h = g_state.render_layout_h;
    tr->render_canvas_rgb = g_state.render_canvas_rgb;
    tr->render_ready = true;
    tr->link_count = g_state.link_count;
    for (u32 i = 0u; i < g_state.link_count && i < kLinkRectCap; ++i)
        tr->link_rects[i] = g_state.link_rects[i];
    return true;
}

bool PageIsPrivilegedOrigin(const char* url, bool redirected, bool has_spki, const priv::SpkiPin& leaf_spki);
bool PageOnArmedOrigin(const char* url, bool redirected, bool has_spki, const priv::SpkiPin& leaf_spki);
bool UrlOnArmedOriginLexical(const char* url);
void PrivBindingTeardownCurrent();

// Iteratively find the first <title> element in `doc` and extract its
// trimmed text into `out` (NUL-terminated). Bounded traversal (zero
// recursion) so adversarial deep DOM trees cannot blow the kernel stack.
void ExtractHtmlTitle(const duetos::web::Node* doc, char* out, u32 cap)
{
    if (out == nullptr || cap == 0)
        return;
    out[0] = '\0';
    if (doc == nullptr)
        return;

    const duetos::web::Node* cur = doc;
    u32 visited = 0;
    while (cur != nullptr && visited < duetos::web::Arena::kMaxNodes)
    {
        ++visited;
        if (cur->kind == duetos::web::NodeKind::Element && cur->tag != nullptr && StrEqI(cur->tag, "title"))
        {
            u32 w = 0;
            bool prev_space = true; // trim leading whitespace
            for (const duetos::web::Node* ch = cur->firstChild; ch != nullptr && w + 1 < cap; ch = ch->nextSibling)
            {
                if (ch->kind != duetos::web::NodeKind::Text || ch->text == nullptr)
                    continue;
                for (u32 i = 0; ch->text[i] != '\0' && w + 1 < cap; ++i)
                {
                    const char c = ch->text[i];
                    const bool ws = (c == ' ' || c == '\t' || c == '\r' || c == '\n');
                    if (ws)
                    {
                        if (!prev_space)
                        {
                            out[w++] = ' ';
                            prev_space = true;
                        }
                    }
                    else if (static_cast<u8>(c) >= 0x20 && static_cast<u8>(c) <= 0x7E)
                    {
                        out[w++] = c;
                        prev_space = false;
                    }
                }
            }
            while (w > 0 && out[w - 1] == ' ')
                --w;
            out[w] = '\0';
            return;
        }
        if (cur->firstChild != nullptr)
        {
            cur = cur->firstChild;
        }
        else
        {
            while (cur != nullptr && cur->nextSibling == nullptr && visited < duetos::web::Arena::kMaxNodes)
            {
                cur = cur->parent;
                ++visited;
            }
            if (cur != nullptr)
                cur = cur->nextSibling;
        }
    }
}

// What a script reads from `a.href` or `img.src` (JsDomUrlResolver): the address
// that FollowHref would go to, with its "#fragment".
bool ResolveForScript(const char* ref, char* out, u32 cap)
{
    const char* fragment = ref;
    while (*fragment != '\0' && *fragment != '#')
        ++fragment;
    if (fragment == ref) // "" or "#place": this page
    {
        StrCopyCap(out, cap, g_images.page_url);
        return StrLen(g_images.page_url) < cap && StrAppend(out, cap, fragment);
    }
    return ResolveUrl(g_images.page_url, ref, out, cap) == UrlRefStatus::Ok && StrAppend(out, cap, fragment);
}

// RenderPage — UI-decoupled: parse, script, lay out one page and stash
// the display list + height for DrawBody. The DOM goes in the persistent
// render arena (so click-time handler mutations persist); styles + layout
// go in the resettable layout arena via RelayoutFromDoc. `page_url` drives
// relative <img src> resolution.
//
// Every live caller holds CompositorLock and passes ImagePrewarm::Queue (DoFetch
// takes the lock around this call; the welcome page renders from input
// handlers), so the painter, the click / JS-timer paths and the image worker
// never observe a half-built page. Only the boot self-tests call it unlocked
// (default ImagePrewarm::Sync, before any browser worker exists).
void RenderPage(const char* html, u32 len, const char* page_url, u32 viewport_w,
                ImagePrewarm images = ImagePrewarm::Sync)
{
    ++g_page_serial;
    const i32 restore_scroll = g_pending_restore_scroll_y;
    g_pending_restore_scroll_y = 0;
    g_state.render_ready = false;
    g_state.render_dl = nullptr;
    g_state.render_total_h = 0;
    g_state.scroll_y = 0;
    g_state.render_viewport_w = viewport_w;
    // Drop the previous page's interactive context up front: if this
    // render bails early (parse failure) or never installs a context
    // (OOM), a stale ctx pointing at a freed/overwritten DOM must not
    // survive into the click path or live in the per-tab JS table.
    const u32 tab_id = ActiveTabHandleId();
    g_state.page_ctx = nullptr;
    g_state.page_doc = nullptr;
    g_state.link_count = 0;
    duetos::web::JsDomContextDestroyForTab(tab_id);

    // Reset the image cache for the new page (the decoded pixels in the
    // image arena are reclaimed wholesale).
    g_images.count = 0;
    g_images.arena = duetos::web::PngArena(g_image_arena_buf, kImageArenaBytes);
    StrCopyCap(g_images.page_url, sizeof(g_images.page_url), page_url);
    // Misses queued against the previous page are stale, and so is any image
    // batch still running for it (its results are discarded at publish).
    ImageFetchCancelLocked();

    // Allocate or look up this tab's PERSISTENT DOM arena. Fail closed on OOM
    // rather than aliasing slot 0's static buffer across another live tab.
    TabRuntime* tr = FindOrAllocTabRuntime(tab_id);
    if (tr == nullptr || tr->dom_buf == nullptr || tr->dom_buf_cap == 0u)
        return;

    // Invalidate cached per-tab pointers BEFORE rewinding tr->dom_arena so an
    // early parse/layout failure can never leave dangling pointers in tr.
    tr->render_ready = false;
    tr->render_dl = nullptr;
    tr->page_doc = nullptr;
    tr->page_ctx = nullptr;
    tr->link_count = 0;

    tr->dom_arena = duetos::web::Arena(tr->dom_buf, tr->dom_buf_cap);
    duetos::web::Arena& arena = tr->dom_arena;

    duetos::web::Node* doc = duetos::web::ParseHtml(html, len, arena);
    if (doc == nullptr)
        return;

    // Run scripts BEFORE styling+layout so DOM mutations are reflected.
    // Create ONE retained per-tab context keyed by `tab_id` so all <script>s
    // share globals AND event listeners survive across tab switches without
    // clobbering any other open tab.
    static char console_buf[4096];
    duetos::web::JsDomContext* ctx =
        duetos::web::JsDomContextCreateForTab(tab_id, doc, arena, console_buf, sizeof(console_buf));
    if (ctx != nullptr)
    {
        if (g_priv.IsArmed())
        {
            if (PageOnArmedOrigin(page_url, g_state.page_redirected, g_state.page_has_spki, g_state.page_leaf_spki))
            {
                duetos::web::JsDomContextInstallPrivBinding(ctx, &g_priv_bind);
            }
            else
            {
                g_priv.OnNavigation(false);
                g_priv_confirm = false;
            }
        }
        // Timers set by page scripts are measured from "now" on the same
        // millisecond clock BrowserTick is later fed with.
        duetos::web::JsDomContextSetClock(ctx, duetos::time::MonotonicNs() / 1000000ull);
        duetos::web::JsDomContextSetUrlResolver(ctx, ResolveForScript);
        RunScripts(ctx, doc);
        if (g_logout_teardown_pending)
            return;
        duetos::web::JsDomContextConsumeDirty(ctx);
        g_state.page_ctx = ctx;
        g_state.page_doc = doc;
    }

    // Style + lay out the (post-script) DOM into this tab's layout arena.
    if (!RelayoutFromDoc(doc, viewport_w, images))
    {
        duetos::web::JsDomContextDestroyForTab(tab_id);
        g_state.page_ctx = nullptr;
        g_state.page_doc = nullptr;
        return;
    }

    if (restore_scroll > 0)
    {
        g_state.scroll_y = (restore_scroll <= g_state.render_total_h) ? restore_scroll : g_state.render_total_h;
    }

    char html_title[kTabTitleCap];
    ExtractHtmlTitle(doc, html_title, sizeof(html_title));
    // Only the page the tab is on names the tab (the address bar may hold
    // other text by now; self-tests render documents no tab is on).
    const char* tab_address = ActiveTabAddress();
    if (tab_address[0] != '\0' && StrEqI(tab_address, page_url))
    {
        SyncActiveTabFromState(html_title[0] != '\0' ? html_title : nullptr);
    }

    g_state.render_ready = true;
    SaveActiveTabRuntime(tab_id);
}

// Fetch worker: publish a status line (plus an optional detail suffix) for a
// navigation that produced no page, and save the tab runtime. Caller holds
// CompositorLock. Drops the write when a logout / session replacement has
// moved the reset epoch since this navigation began, so a late worker never
// writes the previous user's host or URL into the next session. Returns false
// when the navigation was dropped.
bool FetchPublishStatusLocked(u32 epoch, u32 tab_id, const char* msg, const char* detail)
{
    if (!FetchEpochCurrentLocked(epoch))
        return false;
    StatusSet(msg);
    if (detail != nullptr)
        StrAppend(g_state.status, kStatusCap, detail);
    SaveActiveTabRuntime(tab_id);
    return true;
}

bool FetchPublishStatus(u32 epoch, u32 tab_id, const char* msg, const char* detail)
{
    duetos::drivers::video::CompositorLock();
    const bool current = FetchPublishStatusLocked(epoch, tab_id, msg, detail);
    duetos::drivers::video::CompositorUnlock();
    return current;
}

// Fetch worker: final publish of a landed page (status line, history entry,
// tab runtime) with the logout epoch re-checked, so a BrowserResetForLogout
// that ran during the favicon fetch drops the result instead of seeding the
// next session. Caller holds CompositorLock. Returns false when it was dropped.
bool FetchPublishLandedLocked(u32 epoch, u32 tab_id, const char* effective_url, const char* status_buf,
                              bool is_history_replay)
{
    if (!FetchEpochCurrentLocked(epoch))
        return false;
    // Lock indicator: a leading "[S] " marks an HTTPS page whose
    // chain verified (using the final landed URL after any redirect).
    const auto final_p = ParseUrl(effective_url);
    if (final_p.ok && final_p.scheme_https)
    {
        StatusSet("[S] ");
        StrAppend(g_state.status, kStatusCap, status_buf);
    }
    else
    {
        StatusSet(status_buf);
    }

    // Add to history if this was a fresh navigation (not a
    // back/forward/reload replay — those reuse the slot in-place).
    if (!is_history_replay)
        HistoryPush(effective_url);
    SaveActiveTabRuntime(tab_id);
    return true;
}

bool FetchPublishLanded(u32 epoch, u32 tab_id, const char* effective_url, const char* status_buf,
                        bool is_history_replay)
{
    duetos::drivers::video::CompositorLock();
    const bool current = FetchPublishLandedLocked(epoch, tab_id, effective_url, status_buf, is_history_replay);
    duetos::drivers::video::CompositorUnlock();
    return current;
}

// Fetch worker: publish why a navigation produced no page. A Stop click or the
// overall deadline is the cause of whatever transport error it surfaced as, so
// it is named instead. Runs while DoFetch's guard is still armed.
bool FetchPublishFailure(u32 epoch, u32 tab_id, const char* msg, const char* detail)
{
    switch (FetchStopReason())
    {
    case FetchStop::Cancelled:
        return FetchPublishStatus(epoch, tab_id, "Stopped", nullptr);
    case FetchStop::TimedOut:
        return FetchPublishStatus(epoch, tab_id, "Timed out: the server is too slow", nullptr);
    case FetchStop::None:
        break;
    }
    return FetchPublishStatus(epoch, tab_id, msg, detail);
}

// Undo the response's Content-Encoding. On success *raw / *got are the plain
// body (the old buffer is freed when it was replaced). Returns false, with the
// buffer untouched, when the body is still encoded: an unsupported coding, a
// damaged or cut-off stream, or output over `cap`.
bool DecodeFetchedBody(const char* content_enc, bool truncated, u32 cap, u8** raw, u32* got)
{
    if (*got == 0u || content_enc[0] == '\0' || StrEqI(content_enc, "identity"))
        return true;
    if (truncated)
        return false;
    u8* inflated = static_cast<u8*>(mm::KMalloc(cap));
    if (inflated == nullptr)
    {
        KLOG_WARN("apps/browser", "no memory to decode a compressed page");
        return false;
    }
    u32 inflated_len = 0u;
    if (!net::http::DecompressHttpBody(content_enc, *raw, *got, inflated, cap, &inflated_len))
    {
        mm::KFree(inflated);
        return false;
    }
    mm::KFree(*raw);
    *raw = inflated;
    *got = inflated_len;
    return true;
}

void DoFetch(const char* url_arg)
{
    // First browser use: latch the signed privileged-origin policy (DP-22)
    // before any page can be matched against it. Reads FAT32, so it runs here
    // on the fetch worker, never under CompositorLock. No-op once latched and
    // while the --allow-claude-system-access boot flag is absent.
    (void)duetos::web::priv::PrivOriginPolicyLoadOnce();

    // Snapshot the navigation's SameSite initiator and URL (StartFetch wrote
    // them before this worker started; nothing rewrites them while we own
    // fetch_in_flight, but BrowserResetForLogout scrubs them, so the worker
    // keeps private copies). Taken under CompositorLock together with the
    // reset epoch: if a logout already happened, the navigation is dropped
    // before it touches any page state.
    char initiator[kUrlCap];
    char url[kUrlCap];
    duetos::drivers::video::CompositorLock();
    const u32 epoch = g_fetch_epoch;
    const u32 cancel_seq = g_fetch_start_seq;
    if (!FetchEpochCurrentLocked(epoch))
    {
        duetos::drivers::video::CompositorUnlock();
        return;
    }
    StrCopyCap(initiator, kUrlCap, g_state.fetch_initiator);
    StrCopyCap(url, kUrlCap, url_arg);
    const bool is_history_replay = g_state.history_replay;
    g_state.history_replay = false;
    g_state.scroll_row = 0;
    g_state.scroll_y = 0;
    g_state.render_ready = false;
    g_state.render_dl = nullptr;
    g_state.status_code = 0;
    g_state.link_count = 0;
    g_state.focus_link = kNoLink;
    // Pessimistic: assume this navigation fails until it provably
    // succeeds (cleared below once FetchUrl returns Ok). Keeps a failed
    // fetch from silently falling back to the start page.
    g_state.last_fetch_failed = true;
    // Drop the prior page's interactive context and cached TabRuntime pointers:
    // a download / error / non-HTML response below may not call RenderPage, and
    // a stale ctx or display list must not survive across a failed navigation.
    const u32 active_tab_id = ActiveTabHandleId();
    g_pages.SetUrl(active_tab_id, url);
    g_state.page_ctx = nullptr;
    g_state.page_doc = nullptr;
    g_state.page_redirected = false;
    g_state.page_has_spki = false;
    g_state.page_leaf_spki = priv::SpkiPin{};
    duetos::web::JsDomContextDestroyForTab(active_tab_id);
    if (TabRuntime* tr = FindTabRuntime(active_tab_id))
    {
        tr->render_ready = false;
        tr->render_dl = nullptr;
        tr->page_doc = nullptr;
        tr->page_ctx = nullptr;
        tr->page_redirected = false;
        tr->page_has_spki = false;
        tr->page_leaf_spki = priv::SpkiPin{};
        tr->link_count = 0;
    }
    duetos::drivers::video::CompositorUnlock();

    const FetchGuardScope nav_guard(kNavBudgetTicks, cancel_seq);

    const auto p = ParseUrl(url);
    if (!p.ok)
    {
        (void)FetchPublishStatus(epoch, active_tab_id, "bad URL", nullptr);
        return;
    }

    if (!FetchPublishStatus(epoch, active_tab_id, p.scheme_https ? "Connecting (TLS) " : "Connecting ", p.host))
        return;

    u32 fetch_cap = kHtmlFetchCap;
    u8* raw = static_cast<u8*>(mm::KMalloc(fetch_cap));
    if (raw == nullptr)
    {
        fetch_cap = kHttpResponseCap;
        raw = static_cast<u8*>(mm::KMalloc(fetch_cap));
    }
    if (raw == nullptr)
    {
        KLOG_ERROR_V("apps/browser", "KMalloc failed for HTTP response buffer (cap)", fetch_cap);
        (void)FetchPublishStatus(epoch, active_tab_id, "OOM (heap exhausted)", nullptr);
        return;
    }

    u32 got = 0;
    u16 code = 0;
    bool truncated = false;
    char content_type[128] = {};
    char content_disp[256] = {};
    char content_enc[64] = {};
    bool redirected = false;
    char final_url[kUrlCap] = {};
    priv::SpkiPin leaf_spki{};
    bool has_spki = false;
    FetchErrorDetail err_detail{};
    const FetchStatus st = FetchUrl(url, FetchSite{initiator, /*top_level_nav=*/true}, raw, fetch_cap, &got, &code,
                                    &truncated, /*injected=*/nullptr, /*injected_connect=*/nullptr,
                                    /*injected_connect_ctx=*/nullptr, content_type, sizeof(content_type), content_disp,
                                    sizeof(content_disp), &redirected, final_url, sizeof(final_url), &leaf_spki,
                                    &has_spki, content_enc, sizeof(content_enc), /*allow_truncate=*/true, &err_detail);

    if (st != FetchStatus::Ok)
    {
        const char* fail_msg = "HTTP error: ";
        const char* fail_detail = err_detail.reason[0] != '\0' ? err_detail.reason : "no response";
        const char* err_host = err_detail.host[0] != '\0' ? err_detail.host : p.host;
        switch (st)
        {
        case FetchStatus::BadUrl:
            fail_msg = "Bad URL";
            fail_detail = nullptr;
            break;
        case FetchStatus::DnsFailed:
            fail_msg = "DNS resolve failed: ";
            fail_detail = err_host;
            break;
        case FetchStatus::ConnectFailed:
            fail_msg = "TCP connect failed: ";
            fail_detail = err_host;
            break;
        case FetchStatus::CertUntrusted:
            fail_msg = "TLS cert error: ";
            fail_detail = err_detail.reason[0] != '\0' ? err_detail.reason : "certificate not trusted";
            break;
        case FetchStatus::TlsHandshakeFailed:
            fail_msg = "TLS failed: ";
            fail_detail = err_detail.reason[0] != '\0' ? err_detail.reason : "handshake error";
            break;
        case FetchStatus::Oom:
            fail_msg = "OOM (heap exhausted)";
            fail_detail = nullptr;
            break;
        case FetchStatus::HttpError:
        default:
            break;
        }
        mm::KFree(raw);
        (void)FetchPublishFailure(epoch, active_tab_id, fail_msg, fail_detail);
        return;
    }

    // A server may send a compressed body despite Accept-Encoding: identity.
    const bool decoded = DecodeFetchedBody(content_enc, truncated, fetch_cap, &raw, &got);

    // Everything the worker writes from here to the end of the navigation is
    // written under CompositorLock after re-checking the logout epoch (and the
    // user's stop click): a BrowserResetForLogout that ran while the network
    // I/O above was in flight leaves the response unpublished.
    duetos::drivers::video::CompositorLock();
    if (!FetchEpochCurrentLocked(epoch))
    {
        duetos::drivers::video::CompositorUnlock();
        mm::KFree(raw);
        return;
    }
    if (g_state.stop_requested)
    {
        StatusSet("Stopped");
        SaveActiveTabRuntime(active_tab_id);
        duetos::drivers::video::CompositorUnlock();
        mm::KFree(raw);
        return;
    }

    g_state.status_code = code;
    g_state.page_redirected = redirected;
    g_state.page_has_spki = has_spki;
    g_state.page_leaf_spki = leaf_spki;

    const char* effective_url = (final_url[0] != '\0') ? final_url : url;
    g_pages.SetUrl(active_tab_id, effective_url);
    if (final_url[0] != '\0')
    {
        // The bar shows the address that answered (a redirect target, or the
        // same address in the form the server was asked for), all of it
        // selected again when it has the keyboard, unless the user has typed
        // something else there since: that text is theirs. The tab takes the
        // landed address either way.
        const bool editing = g_state.mode == Mode::UrlEdit;
        if (!editing || StrEqI(g_state.url, url))
        {
            StrCopyCap(g_state.url, kUrlCap, effective_url);
            g_state.url_len = StrLen(g_state.url);
            if (editing)
            {
                duetos::apps::LineEdit& bar = UrlBar();
                bar.first = 0;
                bar.SelectAll();
            }
        }
        SyncActiveTabFromState(nullptr);
    }

    // Re-evaluate privileged-origin status against the ACTUAL landed URL,
    // redirect flag, and verified server-leaf SPKI pin (spec §13). Any
    // redirect, scheme/port downgrade, dot-segment path, or SPKI mismatch
    // auto-disarms before any script or page render runs.
    if (g_priv.IsArmed() && !PageOnArmedOrigin(effective_url, redirected, has_spki, leaf_spki))
    {
        g_priv.OnNavigation(false);
        PrivBindingTeardownCurrent();
        g_priv_confirm = false;
        arch::SerialWrite("[priv] auto-disarm: landed origin failed SPKI/no-redirect predicate\n");
    }

    // FetchUrl returned Ok — the navigation succeeded (a download or a
    // rendered page follows). Clear the pessimistic failure flag.
    g_state.last_fetch_failed = false;

    // Download path: an attachment-marked or non-text response is
    // SAVED to disk (raw bytes) instead of rendered. GAP: no resume,
    // no progress UI, no body-byte MIME sniffing — the decision is
    // header-driven only, and a file over kHtmlFetchCap is refused.
    const FetchBodyAction action = DecideFetchBody(FetchBodyFacts{
        ShouldDownload(content_type, content_disp), code >= 200u && code < 300u, truncated, /*undecodable=*/!decoded});
    if (action != FetchBodyAction::Render)
    {
        if (action == FetchBodyAction::SkipDownloadStatus)
        {
            StatusSet("download skipped (non-2xx response)");
        }
        else if (action == FetchBodyAction::RefuseUndecodable)
        {
            StatusSet("Unsupported or damaged compressed page");
        }
        else if (action == FetchBodyAction::RefuseTruncatedDownload)
        {
            StatusSet(fetch_cap == kHtmlFetchCap ? "Download too large (limit 384 KiB)"
                                                 : "Download too large (limit 64 KiB)");
        }
        if (action != FetchBodyAction::Download)
        {
            // A refusal is how this load went, so the failure page names it;
            // without the flag the tab would show an empty start page.
            g_state.last_fetch_failed = true;
            SaveActiveTabRuntime(active_tab_id);
            duetos::drivers::video::CompositorUnlock();
            mm::KFree(raw);
            return;
        }
        namespace fat = fs::fat32;
        const fat::Volume* dlv = fat::Fat32Volume(0);
        const u32 dl_index = (dlv != nullptr) ? NextDownloadIndex(dlv) : 0;
        char filename[68]; // room for long filenames (stem 52 + '.' + ext 12 + NUL)
        DeriveDownloadFilename(effective_url, content_type, content_disp, dl_index, filename, sizeof(filename));
        const bool queued = QueueDownloadConfirm(raw, got, filename, epoch, effective_url);
        if (!queued)
        {
            // The failure page says why too: the reason is in the notice band.
            g_state.last_fetch_failed = true;
            StatusSet(g_notice);
        }
        if (!is_history_replay)
            HistoryPush(effective_url);
        SaveActiveTabRuntime(active_tab_id);
        duetos::drivers::video::CompositorUnlock();
        if (!queued)
            mm::KFree(raw);
        return;
    }

    // Keep the RAW HTML in the tab's page record so Save and the Assistant
    // read the actual page source, and render the page through the full pipeline (parse ->
    // style -> script -> layout -> display list) for DrawBody to paint.
    //
    // Publish under CompositorLock: RenderPage rewrites g_state's page fields
    // (DOM / JS context, display list, link table, scroll) and the image cache,
    // which the painter, the click / JS-timer paths and the image worker read
    // under the same lock. Parse + script + layout are CPU-bound and bounded
    // (JS step budget, fixed arenas) -- the same work the click path already
    // does under this lock. No network I/O happens inside: the page's images
    // are queued for the browser-img worker (ImagePrewarm::Queue).
    // (The lock and epoch / stop checks were taken once above and are still
    // held, so there is no unlocked gap between the checks and this publish.)
    bool rendered_ok = false;
    {
        // Log lines name the site only (UrlOriginForLog): a path, query or
        // fragment can carry a session token or a reset code.
        char log_origin[kUrlCap];
        UrlOriginForLog(effective_url, log_origin, sizeof(log_origin));
        if (!g_pages.SetSource(active_tab_id, raw, got, truncated ? fetch_cap / 1024u : 0u))
            KLOG_WARN_S("apps/browser", "no memory to keep the page source", "site", log_origin);

        // Viewport width for layout: the window content width minus the
        // scrollbar gutter; clamped to the canvas width. DrawBody re-lays
        // nothing — it paints this display list at the live scroll offset.
        // Pass the full heap-fetched HTML buffer (up to 384 KiB) to RenderPage
        // so large modern pages (GitHub, Wikipedia, Google) parse past their
        // <head> styles/scripts into <body> without growing static BSS RAM.
        const u32 vw = (g_state.render_viewport_w != 0) ? g_state.render_viewport_w : 640;
        RenderPage(reinterpret_cast<const char*>(raw), got, effective_url, vw, ImagePrewarm::Queue);
        if (!FetchEpochCurrentLocked(epoch))
        {
            duetos::drivers::video::CompositorUnlock();
            mm::KFree(raw);
            return;
        }
        rendered_ok = g_state.render_ready && g_state.render_dl != nullptr;
        if (!rendered_ok)
        {
            g_state.last_fetch_failed = true;
            StatusSet("Page too complex or large to render");
            SaveActiveTabRuntime(active_tab_id);
            KLOG_WARN_S("apps/browser", "RenderPage produced no display list", "site", log_origin);
        }
    }
    duetos::drivers::video::CompositorUnlock();

    mm::KFree(raw);

    if (!rendered_ok)
        return;

    // Fetch and decode live 16x16 favicon (<link rel="icon"> or fallback
    // /favicon.ico) on the fetch worker thread (never under CompositorLock).
    FetchAndStoreActiveTabFavicon(epoch, effective_url);

    char status_buf[kStatusCap];
    FormatHttpStatus(status_buf, sizeof(status_buf), code, truncated, fetch_cap / 1024u);
    FetchPublishLanded(epoch, active_tab_id, effective_url, status_buf, is_history_replay);
}

// Fetch worker, favicon step 1. Caller holds CompositorLock. When the
// navigation still belongs to the live session, clears the active tab's old
// favicon and resolves the icon URL (from the <link rel="icon"> in the page
// body, which a concurrent BrowserResetForLogout scrubs, so it is read here)
// and returns true with the target tab index.
bool FetchFaviconPrepareLocked(u32 epoch, const char* page_url, u32* target_idx, char* icon_url, u32 icon_cap)
{
    if (!FetchEpochCurrentLocked(epoch) || g_tabs.count == 0u || g_tabs.active >= g_tabs.count)
        return false;
    *target_idx = g_tabs.active;
    g_tabs.ClearTabFavicon(*target_idx);
    char rel_href[kUrlCap] = {};
    const PageSource* page = g_pages.Find(ActiveTabHandleId());
    if (page != nullptr && page->len > 0u && FaviconExtractLinkHref(page->bytes, page->len, rel_href, sizeof(rel_href)))
    {
        ResolveUrl(page_url, rel_href, icon_url, icon_cap);
    }
    return true;
}

// Fetch worker, favicon step 3. Caller holds CompositorLock. Stores the
// decoded icon only while the navigation still belongs to the live session.
bool FetchFaviconStoreLocked(u32 epoch, u32 target_idx, const TabFavicon& decoded)
{
    if (!FetchEpochCurrentLocked(epoch) || target_idx >= g_tabs.count)
        return false;
    g_tabs.SetTabFavicon(target_idx, decoded);
    return true;
}

// Fetch worker. Network I/O runs with no lock held; every write to the tab
// table is made under CompositorLock after re-checking the logout epoch.
void FetchAndStoreActiveTabFavicon(u32 epoch, const char* page_url)
{
    if (page_url == nullptr || page_url[0] == '\0')
        return;

    char icon_url[kUrlCap] = {};
    u32 target_idx = 0u;
    duetos::drivers::video::CompositorLock();
    const bool ready = FetchFaviconPrepareLocked(epoch, page_url, &target_idx, icon_url, sizeof(icon_url));
    duetos::drivers::video::CompositorUnlock();
    if (!ready)
        return;
    if (icon_url[0] == '\0' && !FaviconDefaultUrl(page_url, icon_url, sizeof(icon_url)))
        return;

    u8* raw = static_cast<u8*>(mm::KMalloc(kFaviconMaxInputBytes));
    if (raw == nullptr)
        return;

    u32 got = 0u;
    u16 code = 0u;
    bool trunc = false;
    const FetchStatus st = FetchUrl(icon_url, FetchSite{page_url, /*top_level_nav=*/false}, raw, kFaviconMaxInputBytes,
                                    &got, &code, &trunc, nullptr);
    if (st == FetchStatus::Ok && code >= 200u && code < 300u && got >= 4u)
    {
        TabFavicon decoded{};
        if (FaviconDecodeTo16x16(raw, got, &decoded) && decoded.valid)
        {
            duetos::drivers::video::CompositorLock();
            (void)FetchFaviconStoreLocked(epoch, target_idx, decoded);
            duetos::drivers::video::CompositorUnlock();
        }
    }
    mm::KFree(raw);
}

// ---------------------------------------------------------------
// UI / paint.
// ---------------------------------------------------------------

// DrawHeader is gone — the URL bar + status row now live in
// the AppLabel chain inside g_browser (URL = UrlBarLabel(),
// status = StatusLabel(), both painted via PaintAll from
// DrawFn). RefreshUrlBarText composes the URL bar text from
// g_state.url + the mode-driven '_' caret each frame.

// Chrome text, bounded. The framebuffer has no clip rectangle, so a string
// longer than its box would run over the window edge onto the desktop: every
// console-font string the browser draws is cut to its cells first
// (apps/browser/text_fit.h). `right` / `bottom` are the first pixels the text
// may not touch.
constexpr u32 kChromeLineCap = 128U; // cells; wider boxes elide at this

// One line at (x, y), elided with ".." before `right`.
void DrawTextFit(u32 x, u32 y, const char* s, u32 right, u32 bottom, u32 fg, u32 bg)
{
    if (y + duetos::drivers::video::kGlyphHeight > bottom)
        return;
    char line[kChromeLineCap];
    if (FitText(s, CellsBetween(x, right), line, sizeof(line)) > 0)
        FramebufferDrawString(x, y, line, fg, bg);
}

// A block at (x, y): wrapped before `right` (a URL breaks mid-run), at most
// `maxLines` lines `lineH` apart, the last one elided when text is left over.
// Returns the y below the last line drawn.
u32 DrawTextWrapped(u32 x, u32 y, const char* s, u32 right, u32 bottom, u32 maxLines, u32 lineH, u32 fg, u32 bg)
{
    const u32 cells = CellsBetween(x, right);
    u32 pos = 0;
    for (u32 n = 0; n < maxLines && s[pos] != '\0' && y + duetos::drivers::video::kGlyphHeight <= bottom; ++n)
    {
        char line[kChromeLineCap];
        u32 next = pos;
        if (n + 1 == maxLines)
            FitText(s + pos, cells, line, sizeof(line));
        else
            next = WrapNextLine(s, pos, cells, line, sizeof(line));
        if (line[0] == '\0')
            break;
        FramebufferDrawString(x, y, line, fg, bg);
        y += lineH;
        if (next == pos)
            break;
        pos = next;
    }
    return y;
}

void DrawBody(u32 cx, u32 cy, u32 cw, u32 ch, u32 fg, u32 bg)
{
    // DrawBody now receives the reflowed content rect (below tab strip /
    // toolbar / armed ribbon and shrunk by any docked Assistant or Library
    // panels). Reserve a small 2 px top margin and the footer band at bottom.
    const u32 top_reserved = 2u;
    const u32 bot_reserved = kFooterH + 2u;
    if (ch < top_reserved + bot_reserved || cw == 0u)
        return;
    const u32 view_h = ch - top_reserved - bot_reserved;
    const u32 sbw = duetos::drivers::video::kScrollbarWidth;
    const u32 view_w = (cw > sbw + 4u) ? cw - sbw : cw;

    // Record the live viewport size so the NEXT fetch / reload lays the
    // page out to the current window size. Dock/undock triggers an explicit
    // RelayoutFromDoc outside DrawBody via MaybeReflowForDockChange(), and
    // BrowserTick runs the same check so a window resize re-lays out too.
    g_state.render_viewport_w = view_w;
    g_state.render_viewport_h = view_h;

    if (!g_state.render_ready || g_state.render_dl == nullptr)
    {
        // Text stays inside the body band: 8 px short of its right edge
        // and above the footer.
        const u32 text_right = (cw > 16u) ? cx + cw - 8u : cx;
        const u32 text_bottom = cy + top_reserved + view_h;
        constexpr u32 kLineH = 14u;
        if (g_state.fetch_in_flight)
        {
            const u32 lx = cx + 8;
            u32 ly = cy + top_reserved + 8;
            DrawTextFit(lx, ly, "Loading...", text_right, text_bottom, fg, bg);
            ly = DrawTextWrapped(lx, ly + 18, ActiveTabAddress(), text_right, text_bottom, 4u, kLineH, fg, bg);
            DrawTextWrapped(lx, ly + 4, g_state.status, text_right, text_bottom, 3u, kLineH, fg, bg);
        }
        else if (g_state.last_fetch_failed)
        {
            // Clear, in-page failure state instead of a blank "(no content)"
            // or a silent revert to the start page. g_state.status already
            // carries the specific reason (DNS / TCP / TLS-cert / HTTP). The
            // address is wrapped: it can be far longer than the window is wide.
            const u32 ex = cx + 8;
            u32 ey = cy + top_reserved + 8;
            DrawTextFit(ex, ey, "Couldn't load this page", text_right, text_bottom, fg, bg);
            ey = DrawTextWrapped(ex, ey + 18, ActiveTabAddress(), text_right, text_bottom, 4u, kLineH, fg, bg);
            ey = DrawTextWrapped(ex, ey + 4, g_state.status, text_right, text_bottom, 3u, kLineH, fg, bg);
            DrawTextWrapped(ex, ey + 10, "Press R to retry, or edit the address bar to try another site.", text_right,
                            text_bottom, 3u, kLineH, fg, bg);
        }
        else
        {
            DrawTextFit(cx + 4, cy + top_reserved + 4, "(no content)", text_right, text_bottom, fg, bg);
        }
        duetos::drivers::video::WindowScrollbarSurface s{};
        s.present = false;
        duetos::drivers::video::WindowSetScrollbar(g_state.handle, s);
        return;
    }

    // Clamp the scroll offset to the page extent.
    i32 max_scroll = g_state.render_total_h - static_cast<i32>(view_h);
    if (max_scroll < 0)
        max_scroll = 0;
    if (g_state.scroll_y > max_scroll)
        g_state.scroll_y = max_scroll;
    if (g_state.scroll_y < 0)
        g_state.scroll_y = 0;
    // Keep script-visible geometry (getBoundingClientRect) in step with scrolling.
    duetos::web::JsDomContextSetScrollY(duetos::web::JsDomContextFindForTab(ActiveTabHandleId()), g_state.scroll_y);

    // Compose the page off-screen into the persistent canvas, then blit
    // it into the body band. The canvas is clamped to its fixed size.
    const u32 canvas_w = (view_w < kCanvasW) ? view_w : kCanvasW;
    const u32 canvas_h = (view_h < kCanvasH) ? view_h : kCanvasH;

    duetos::web::PaintMetrics pm;
    pm.glyphW = 8;
    pm.glyphH = 16;
    pm.baseFontPx = 16;

    // Background = the page's own canvas colour (0xRRGGBBAA, opaque), never
    // the browser's window tone: the engine's default text is black.
    const u32 bg_rgba = (g_state.render_canvas_rgb << 8) | 0xFFu;
    // Lookup-only provider: DrawBody runs under CompositorLock.
    duetos::web::PaintToWindow(*g_state.render_dl, g_canvas, canvas_w, canvas_h, g_state.scroll_y, pm, ImageLookupFn,
                               nullptr, cx, cy + top_reserved, bg_rgba);

    // Focus outline: when a link is keyboard-focused, stroke a 2px box
    // around its rect, mapped from document coords into the body band
    // (screenY = body_top + doc_y - scroll_y), clipped to the band. Drawn
    // as four edge FillRects so it sits on top of the composed page.
    if (g_state.focus_link != kNoLink && g_state.focus_link < g_state.link_count)
    {
        const u32 body_top = cy + top_reserved;
        const State::LinkRect& focused = g_state.link_rects[g_state.focus_link];
        const duetos::web::Rect& lr = focused.rect;
        const i32 sx = static_cast<i32>(cx) + lr.x;
        const i32 sy = static_cast<i32>(body_top) + lr.y +
                       duetos::web::ScrollAnchorDy(focused.scroll, g_state.scroll_y) - g_state.scroll_y;
        const i32 band_top = static_cast<i32>(body_top);
        const i32 band_bot = band_top + static_cast<i32>(view_h);
        constexpr u32 kOutline = 0x00FF8000U; // orange focus ring
        constexpr i32 kT = 2;                 // outline thickness
        // Only draw edges that fall inside the body band (cheap clip).
        auto edge = [&](i32 ex, i32 ey, i32 ew, i32 eh)
        {
            if (ew <= 0 || eh <= 0)
                return;
            i32 y0 = ey;
            i32 y1 = ey + eh;
            if (y0 < band_top)
                y0 = band_top;
            if (y1 > band_bot)
                y1 = band_bot;
            if (y1 <= y0 || ex < static_cast<i32>(cx))
                return;
            FramebufferFillRect(static_cast<u32>(ex), static_cast<u32>(y0), static_cast<u32>(ew),
                                static_cast<u32>(y1 - y0), kOutline);
        };
        edge(sx, sy, lr.w, kT);             // top
        edge(sx, sy + lr.h - kT, lr.w, kT); // bottom
        edge(sx, sy, kT, lr.h);             // left
        edge(sx + lr.w - kT, sy, kT, lr.h); // right
    }

    // Scrollbar at the right edge, in pixel units (total/visible/first).
    if (cw > sbw)
    {
        const u32 sb_x = cx + cw - sbw;
        const u32 sb_y = cy + top_reserved;
        const u32 sb_h = view_h;
        const u32 total = static_cast<u32>(g_state.render_total_h);
        const u32 first = static_cast<u32>(g_state.scroll_y);
        duetos::drivers::video::ScrollbarPaint(sb_x, sb_y, sbw, sb_h, {total, view_h, first});
        duetos::drivers::video::WindowScrollbarSurface s{};
        s.present = true;
        s.x = sb_x;
        s.y = sb_y;
        s.w = sbw;
        s.h = sb_h;
        s.total = total;
        s.visible = view_h;
        s.first = first;
        duetos::drivers::video::WindowSetScrollbar(g_state.handle, s);
    }
    else
    {
        duetos::drivers::video::WindowScrollbarSurface s{};
        s.present = false;
        duetos::drivers::video::WindowSetScrollbar(g_state.handle, s);
    }
}

// The full-pane History / Bookmarks list: how many whole rows fit between its
// title and the footer of the content pane, and which entry is in the first of
// them (the selected one stays in view). The painter and the double-click share
// both, so only a row on screen can be hit.
u32 ListVisibleRows(const Rect& content)
{
    const u32 used = kListTitleH + kFooterH;
    return (content.h > used) ? (content.h - used) / kRowH : 0;
}

u32 ListFirstRow(u32 count, u32 visible)
{
    if (visible == 0 || count <= visible || g_state.list_selection < visible)
        return 0;
    return g_state.list_selection - (visible - 1);
}

void DrawList(const Rect& content, const char* title, char list[][kUrlCap], u32 count, u32 fg, u32 dim, u32 bg)
{
    const auto pal = ActiveBrowserPalette();
    const u32 right = (content.w > 8u) ? content.x + content.w - 4u : content.x;
    const u32 bottom = content.y + ((content.h > kFooterH) ? content.h - kFooterH : 0);
    const u32 tx = content.x + 4;
    DrawTextFit(tx, content.y + 4, title, right, bottom, fg, bg);
    // A page can load under the open list (F5): what the load is doing goes
    // into the footer, the list stays, because it still takes the keys.
    if (g_state.fetch_in_flight)
        DrawTextFit(tx, bottom + 2, g_state.status, right, content.y + content.h, dim, bg);
    const u32 top = content.y + kListTitleH;
    if (count == 0)
    {
        DrawTextFit(tx, top, "(empty)", right, bottom, dim, bg);
        return;
    }
    const u32 visible = ListVisibleRows(content);
    const u32 first = ListFirstRow(count, visible);
    for (u32 i = 0; i < visible && first + i < count; ++i)
    {
        const u32 idx = first + i;
        const u32 y = top + i * kRowH;
        if (idx == g_state.list_selection)
        {
            FramebufferFillRect(content.x, y, content.w, kRowH, pal.row_sel);
            DrawTextFit(tx, y + 1, list[idx], right, bottom, pal.ink_bright, pal.row_sel);
        }
        else
        {
            DrawTextFit(tx, y + 1, list[idx], right, bottom, fg, bg);
        }
    }
}

// The outcome of the user's last action, in the band DrawBody and DrawList
// keep free at the bottom of the pane (the start page has nothing there).
void DrawNotice(const Rect& content, u32 fg, u32 bg)
{
    if (g_notice[0] == '\0' || content.w < 16u || content.h < kFooterH)
        return;
    const u32 y = content.y + content.h - kFooterH;
    FramebufferFillRect(content.x, y, content.w, kFooterH, bg);
    DrawTextFit(content.x + 4u, y + 2u, g_notice, content.x + content.w - 4u, content.y + content.h, fg, bg);
}

// ---------------------------------------------------------------
// Privileged-Origin Mode — browser-side logic (spec §13).
//
// The arm/disarm decisions live here; the chrome below renders them.
// All of this runs in kernel-owned browser chrome, never the page —
// that unspoofability is the whole point of the mode.
// ---------------------------------------------------------------

// Parsed + host-folded view of a URL for the privileged-origin predicate. The
// check's string pointers aim into this object's own buffers, so the view
// must outlive every use of `check`.
struct PrivUrlView
{
    ParsedUrl url;
    char lower_host[sizeof(ParsedUrl::host)];
    priv::OriginCheck check;
};

// Build `out` from `url`. False (fail closed) for a non-https or unparseable
// URL.
bool BuildPrivUrlView(const char* url, bool redirected, const priv::SpkiPin* leaf, PrivUrlView* out)
{
    out->url = ParseUrl(url);
    if (!out->url.ok || !out->url.scheme_https)
        return false;
    u32 i = 0;
    for (; out->url.host[i] != '\0' && i + 1 < sizeof(out->lower_host); ++i)
    {
        char c = out->url.host[i];
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
        out->lower_host[i] = c;
    }
    out->lower_host[i] = '\0';
    out->check = priv::OriginCheck{
        .scheme = "https",
        .host = out->lower_host,
        .path = out->url.path,
        .reachedViaRedirect = redirected,
        .leafPin = leaf,
        .port = out->url.port,
    };
    return true;
}

// Lexical leg of the privileged-origin predicate against `policy`: https,
// exact host/port, dot-segment-free path under a policy prefix. Returns the
// matched entry index or -1. Decides whether a navigation target LEFT the
// armed origin before it is fetched; arming and binding installation ALWAYS
// use the full PageMatchPrivilegedOrigin below.
duetos::i32 UrlPolicyIndexLexical(const duetos::web::priv::PrivOriginPolicy& policy, const char* url)
{
    PrivUrlView v;
    if (!BuildPrivUrlView(url, false, nullptr, &v))
        return -1;
    return duetos::web::priv::PrivOriginPolicyMatch(policy, v.check, /*lexicalOnly=*/true, nullptr);
}


// Full section-13 enforcement for a live loaded page against the ACTIVE signed
// policy (DP-22): https, exact host/port, prefix, NO redirect observed, AND
// the verified leaf SPKI in that origin's pin set. Returns the matched policy
// entry index (caps in *caps) or -1. No policy loaded => -1 (fail closed).
duetos::i32 PageMatchPrivilegedOrigin(const char* url, bool redirected, bool has_spki, const priv::SpkiPin& leaf_spki,
                                      duetos::u16* caps)
{
    PrivUrlView v;
    if (!BuildPrivUrlView(url, redirected, has_spki ? &leaf_spki : nullptr, &v))
        return -1;
    return duetos::web::priv::PrivOriginPolicyMatch(duetos::web::priv::PrivOriginPolicyActive(), v.check,
                                                    /*lexicalOnly=*/false, caps);
}

bool PageIsPrivilegedOrigin(const char* url, bool redirected, bool has_spki, const priv::SpkiPin& leaf_spki)
{
    return PageMatchPrivilegedOrigin(url, redirected, has_spki, leaf_spki, nullptr) >= 0;
}

// Is the armed tab still on the SAME policy entry it was armed for? Full
// predicate (pin + no redirect) for a landed page; lexical for a navigation
// target that has not been fetched yet.
bool PageOnArmedOrigin(const char* url, bool redirected, bool has_spki, const priv::SpkiPin& leaf_spki)
{
    return g_priv_origin_idx >= 0 &&
           PageMatchPrivilegedOrigin(url, redirected, has_spki, leaf_spki, nullptr) == g_priv_origin_idx;
}

bool UrlOnArmedOriginLexical(const char* url)
{
    return g_priv_origin_idx >= 0 &&
           UrlPolicyIndexLexical(duetos::web::priv::PrivOriginPolicyActive(), url) == g_priv_origin_idx;
}

// The CURRENT live page's privileged-origin status (full predicate).
bool CurrentUrlIsPrivilegedOrigin()
{
    // The tab's own address: text typed into the address bar must never make
    // the page under it count as the privileged origin.
    return PageIsPrivilegedOrigin(ActiveTabAddress(), g_state.page_redirected, g_state.page_has_spki,
                                  g_state.page_leaf_spki);
}

// Chrome predicate: should the chrome render its crimson armed state?
// (Tab armed — the arm-state machine is the single source of truth.)
bool PrivShouldRenderArmed()
{
    return g_priv.IsArmed();
}

// Pure affordance predicate (spec §13.5): the arm affordance is shown ONLY
// when the feature is available (boot flag set), the live page is the
// privileged origin, and the tab is not already armed. Factored pure so the
// boot self-test can assert the truth table (esp. available=false => false,
// the "feature fully off => no privileged UI" rule) without mutating globals.
bool PrivAffordanceVisibleFor(bool available, bool armed, bool originPriv)
{
    return available && !armed && originPriv;
}

// Chrome predicate: is the arm affordance shown? Wires the live globals into
// the pure predicate above.
bool PrivArmAffordanceVisible()
{
    return PrivAffordanceVisibleFor(duetos::security::privilege::PrivConfigCurrent().available, g_priv.IsArmed(),
                                    CurrentUrlIsPrivilegedOrigin());
}

// Ribbon height: reserved ONLY while armed, so a disarmed tab's chrome
// layout is unchanged from the pre-privilege build (no shift).
u32 PrivRibbonH()
{
    return PrivShouldRenderArmed() ? kPrivRibbonH : 0U;
}

// Tear down the page-side privileged JS binding. The binding's host objects
// (window.duetos.*) live in the JsDomContext's JS arena and are reclaimed when
// the next JsDomContextCreate rebuilds the context — so the sandboxed reload
// PrivDisarm performs is what physically removes them. Crucially, PrivDisarm
// clears the cap scope BEFORE this, so even in the brief window before the
// reload lands, every window.duetos.* call fail-closes at the broker (empty
// scope => "EPERM: not armed"). The engine's env has no "undefine" primitive,
// so the reload IS the teardown; this stays a deliberate no-op hook.
void PrivBindingTeardownCurrent() {}

// Arm the live tab: bind the capability scope and install the page-side
// window.duetos.* binding on the live JS context. Gated by the caller (the
// reconfirm-confirm path) on PrivArmAffordanceVisible(). The scope is the
// default arm set INTERSECTED with the matched signed-policy origin's caps
// (DP-22); if the live page matches no policy origin the tab arms with an
// EMPTY scope, so every window.duetos.* call fails closed at the broker.
void PrivArm()
{
    duetos::u16 policyCaps = 0;
    const duetos::i32 match = PageMatchPrivilegedOrigin(ActiveTabAddress(), g_state.page_redirected,
                                                        g_state.page_has_spki, g_state.page_leaf_spki, &policyCaps);
    duetos::security::privilege::CapSet scope = duetos::security::privilege::DefaultArmScope();
    scope.bits = static_cast<duetos::u16>(scope.bits & ((match >= 0) ? policyCaps : 0u));
    ++g_priv_epoch;
    g_priv.Arm(scope);
    g_priv_origin_idx = match;
    // Build the bind from the live arm-state tab + the persistent boot config
    // roots, then install window.duetos.* onto the page's JS global env. The
    // kernel cap gates (Task 8) re-check every call independently, so the
    // binding is a convenience surface, never the enforcement boundary.
    g_priv_bind = duetos::web::priv::PrivBind{};
    g_priv_bind.tab = &g_priv;
    g_priv_bind.roots = duetos::security::privilege::PrivConfigCurrent().roots;
    // Audit / chrome origin label: points into the latched active policy,
    // which is immutable for the rest of the boot.
    g_priv_bind.origin = (match >= 0)
                             ? duetos::web::priv::PrivOriginPolicyActive().origins[static_cast<u32>(match)].label
                             : "(no policy origin)";
    // Phase 2b: register the app-layer EXECUTORS so proc.spawn / net.fetch
    // actually run (validate -> audit -> execute). Child caps are derived from
    // the armed scope (child <= broker); fetch reuses this app's page-fetch
    // transport. Cleared automatically by the PrivBind{} reset on disarm.
    g_priv_bind.spawnExec = &PrivSpawnExec;
    g_priv_bind.fetchExec = &PrivFetchExec;
    g_priv_bind.execCtx = nullptr; // executors are stateless in v1
    if (g_state.page_ctx == nullptr && g_state.page_doc != nullptr)
    {
        static char s_lazy_console[1024];
        const u32 tab_id = ActiveTabHandleId();
        TabRuntime* tr = FindTabRuntime(tab_id);
        if (tr != nullptr && tr->dom_buf != nullptr)
        {
            g_state.page_ctx = duetos::web::JsDomContextCreateForTab(tab_id, g_state.page_doc, tr->dom_arena,
                                                                     s_lazy_console, sizeof(s_lazy_console));
            duetos::web::JsDomContextSetUrlResolver(g_state.page_ctx, ResolveForScript);
        }
    }
    if (g_state.page_ctx != nullptr && duetos::web::JsDomContextInstallPrivBinding(g_state.page_ctx, &g_priv_bind))
    {
        arch::SerialWrite("[priv] armed: ");
        arch::SerialWrite(g_priv_bind.origin);
        arch::SerialWrite(" (window.duetos.* installed)\n");
    }
    else
    {
        // If no document is rendered yet, RenderPage auto-installs g_priv_bind
        // on the next load of the armed privileged origin.
        arch::SerialWrite("[priv] armed: ");
        arch::SerialWrite(g_priv_bind.origin);
        arch::SerialWrite(" (no live JS context - binding deferred)\n");
    }
}

// Forward decl: Disarm re-fetches the page sandboxed, which lives below.
void Reload();

// Disarm the live tab: drop the cap scope, tear down the binding, and
// re-render the page sandboxed. Instantaneous + total.
void PrivDisarm()
{
    if (!g_priv.IsArmed())
        return;
    g_priv.Disarm();
    ++g_priv_epoch;
    g_priv_confirm = false;
    PrivBindingTeardownCurrent();
    // Re-render sandboxed: re-fetch the current page so the rebuilt JS
    // context carries no privileged binding. Any in-flight privileged call
    // is aborted by the cap scope being cleared above (the broker re-checks
    // PrivTab.scope on every call — an empty scope fails closed).
    arch::SerialWrite("[priv] disarmed (kill/ribbon): re-rendering sandboxed\n");
    // A navigation or a parked brokered fetch (PrivFetchExec) owns
    // fetch_in_flight, so Reload() would be refused: re-render once it is free.
    if (g_state.fetch_in_flight)
        g_priv_reload_pending = true;
    else
        Reload();
}

// ---------------------------------------------------------------
// Geometric vector chrome glyphs (replacing ASCII '<' '>' '@' '*' 'L' ':').
// Every glyph is pixel-aligned around centre (cx, cy) using Framebuffer
// primitives — zero bitmap font dependency, crisp at 1x on all themes.
// ---------------------------------------------------------------

void DrawGlyphChevron(i32 cx, i32 cy, bool left, u32 rgb)
{
    const i32 dir = left ? 1 : -1;
    // Two-pixel-thick 45-degree chevron pointing left or right.
    duetos::drivers::video::FramebufferDrawLine(cx - 2 * dir, cy, cx + 2 * dir, cy - 4, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx - 1 * dir, cy, cx + 3 * dir, cy - 4, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx - 2 * dir, cy, cx + 2 * dir, cy + 4, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx - 1 * dir, cy, cx + 3 * dir, cy + 4, rgb);
}

void DrawGlyphArrowLeft(i32 cx, i32 cy, u32 rgb)
{
    if (cx < 6 || cy < 6)
        return;
    FramebufferFillRect(static_cast<u32>(cx - 4), static_cast<u32>(cy), 10U, 2U, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx - 5, cy, cx - 1, cy - 4, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx - 4, cy, cx, cy - 4, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx - 5, cy + 1, cx - 1, cy + 5, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx - 4, cy + 1, cx, cy + 5, rgb);
}

void DrawGlyphArrowRight(i32 cx, i32 cy, u32 rgb)
{
    if (cx < 6 || cy < 6)
        return;
    FramebufferFillRect(static_cast<u32>(cx - 5), static_cast<u32>(cy), 10U, 2U, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx + 5, cy, cx + 1, cy - 4, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx + 4, cy, cx, cy - 4, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx + 5, cy + 1, cx + 1, cy + 5, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx + 4, cy + 1, cx, cy + 5, rgb);
}

void DrawGlyphReload(i32 cx, i32 cy, u32 rgb)
{
    if (cx < 6 || cy < 6)
        return;
    // 285-degree clockwise arc leaving a crisp gap at top-right for arrowhead.
    duetos::drivers::video::FramebufferStrokeArc(cx, cy, 5, -20, 290, 2U, rgb);
    // Arrowhead at top-right of the circle.
    FramebufferFillRect(static_cast<u32>(cx + 2), static_cast<u32>(cy - 6), 4U, 2U, rgb);
    FramebufferFillRect(static_cast<u32>(cx + 4), static_cast<u32>(cy - 5), 2U, 4U, rgb);
}

void DrawGlyphCloseX(i32 cx, i32 cy, i32 half, u32 rgb)
{
    duetos::drivers::video::FramebufferDrawLine(cx - half, cy - half, cx + half, cy + half, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx - half + 1, cy - half, cx + half, cy + half - 1, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx - half, cy + half, cx + half, cy - half, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx - half + 1, cy + half, cx + half, cy - half + 1, rgb);
}

void DrawGlyphPlus(i32 cx, i32 cy, u32 rgb)
{
    if (cx < 5 || cy < 5)
        return;
    FramebufferFillRect(static_cast<u32>(cx - 4), static_cast<u32>(cy), 9U, 1U, rgb);
    FramebufferFillRect(static_cast<u32>(cx), static_cast<u32>(cy - 4), 1U, 9U, rgb);
    FramebufferFillRect(static_cast<u32>(cx - 4), static_cast<u32>(cy + 1), 9U, 1U, rgb);
    FramebufferFillRect(static_cast<u32>(cx + 1), static_cast<u32>(cy - 4), 1U, 9U, rgb);
}

void DrawGlyphHome(i32 cx, i32 cy, u32 rgb, u32 bg)
{
    if (cx < 6 || cy < 6)
        return;
    // Pitched roof chevron (2px thick).
    duetos::drivers::video::FramebufferDrawLine(cx, cy - 5, cx - 6, cy, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx, cy - 4, cx - 5, cy + 1, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx, cy - 5, cx + 6, cy, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx, cy - 4, cx + 5, cy + 1, rgb);
    // House walls + hollow door cutout.
    FramebufferFillRect(static_cast<u32>(cx - 4), static_cast<u32>(cy + 1), 9U, 5U, rgb);
    FramebufferFillRect(static_cast<u32>(cx - 1), static_cast<u32>(cy + 3), 3U, 3U, bg);
}

void DrawGlyphLock(i32 cx, i32 cy, u32 rgb, u32 bg)
{
    if (cx < 5 || cy < 6)
        return;
    // Shackle U-arch on top.
    duetos::drivers::video::FramebufferStrokeArc(cx, cy - 2, 3, 180, 180, 1U, rgb);
    FramebufferFillRect(static_cast<u32>(cx - 3), static_cast<u32>(cy - 2), 1U, 3U, rgb);
    FramebufferFillRect(static_cast<u32>(cx + 3), static_cast<u32>(cy - 2), 1U, 3U, rgb);
    // Solid rounded body + keyhole notch.
    duetos::drivers::video::FramebufferFillRoundRect(static_cast<u32>(cx - 4), static_cast<u32>(cy), 9U, 6U, 1U, rgb);
    FramebufferFillRect(static_cast<u32>(cx), static_cast<u32>(cy + 2), 1U, 2U, bg);
}

void DrawGlyphShieldAlert(i32 cx, i32 cy, u32 rgb, u32 bg)
{
    if (cx < 6 || cy < 6)
        return;
    // Heraldic shield outline + exclamation point inside.
    FramebufferFillRect(static_cast<u32>(cx - 5), static_cast<u32>(cy - 5), 11U, 2U, rgb);
    FramebufferFillRect(static_cast<u32>(cx - 5), static_cast<u32>(cy - 4), 2U, 5U, rgb);
    FramebufferFillRect(static_cast<u32>(cx + 4), static_cast<u32>(cy - 4), 2U, 5U, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx - 4, cy + 1, cx, cy + 6, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx - 3, cy + 1, cx, cy + 5, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx + 4, cy + 1, cx, cy + 6, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx + 3, cy + 1, cx, cy + 5, rgb);
    // Crisp '!' mark.
    FramebufferFillRect(static_cast<u32>(cx), static_cast<u32>(cy - 3), 1U, 4U, rgb);
    duetos::drivers::video::FramebufferPutPixel(static_cast<u32>(cx), static_cast<u32>(cy + 2), bg);
    duetos::drivers::video::FramebufferPutPixel(static_cast<u32>(cx), static_cast<u32>(cy + 3), rgb);
}

void DrawGlyphGlobe(i32 cx, i32 cy, u32 rgb)
{
    if (cx < 6 || cy < 6)
        return;
    duetos::drivers::video::FramebufferDrawCircle(cx, cy, 5U, rgb);
    FramebufferFillRect(static_cast<u32>(cx - 4), static_cast<u32>(cy), 9U, 1U, rgb);
    FramebufferFillRect(static_cast<u32>(cx), static_cast<u32>(cy - 4), 1U, 9U, rgb);
    duetos::drivers::video::FramebufferPutPixel(static_cast<u32>(cx - 2), static_cast<u32>(cy - 2), rgb);
    duetos::drivers::video::FramebufferPutPixel(static_cast<u32>(cx + 2), static_cast<u32>(cy - 2), rgb);
    duetos::drivers::video::FramebufferPutPixel(static_cast<u32>(cx - 2), static_cast<u32>(cy + 2), rgb);
    duetos::drivers::video::FramebufferPutPixel(static_cast<u32>(cx + 2), static_cast<u32>(cy + 2), rgb);
}

void DrawGlyphSpark(i32 cx, i32 cy, u32 rgb)
{
    if (cx < 6 || cy < 6)
        return;
    // Crisp 4-point DuetOS Assistant star (✦).
    FramebufferFillRect(static_cast<u32>(cx), static_cast<u32>(cy - 5), 1U, 11U, rgb);
    FramebufferFillRect(static_cast<u32>(cx - 5), static_cast<u32>(cy), 11U, 1U, rgb);
    FramebufferFillRect(static_cast<u32>(cx - 1), static_cast<u32>(cy - 2), 3U, 5U, rgb);
    FramebufferFillRect(static_cast<u32>(cx - 2), static_cast<u32>(cy - 1), 5U, 3U, rgb);
}

void DrawGlyphLibrary(i32 cx, i32 cy, u32 rgb)
{
    if (cx < 6 || cy < 6)
        return;
    // Three upright/stacked books on a shelf.
    FramebufferFillRect(static_cast<u32>(cx - 5), static_cast<u32>(cy - 4), 2U, 8U, rgb);
    FramebufferFillRect(static_cast<u32>(cx - 1), static_cast<u32>(cy - 5), 2U, 9U, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx + 3, cy - 4, cx + 5, cy + 3, rgb);
    duetos::drivers::video::FramebufferDrawLine(cx + 4, cy - 4, cx + 6, cy + 3, rgb);
    FramebufferFillRect(static_cast<u32>(cx - 6), static_cast<u32>(cy + 5), 13U, 1U, rgb);
}

void DrawGlyphMenuDots(i32 cx, i32 cy, u32 rgb)
{
    if (cx < 2 || cy < 6)
        return;
    FramebufferFillRect(static_cast<u32>(cx - 1), static_cast<u32>(cy - 5), 2U, 2U, rgb);
    FramebufferFillRect(static_cast<u32>(cx - 1), static_cast<u32>(cy - 1), 2U, 2U, rgb);
    FramebufferFillRect(static_cast<u32>(cx - 1), static_cast<u32>(cy + 3), 2U, 2U, rgb);
}

// Dock/Float header button glyph: when floating, shows a docked-right sidebar
// icon ("dock to side"); when docked, shows overlapping floating cards ("pop out").
void DrawGlyphDockToggle(i32 cx, i32 cy, bool docked, u32 rgb, u32 bg)
{
    if (cx < 5 || cy < 5)
        return;
    if (!docked)
    {
        // Outer frame + right-docked solid sidebar band.
        duetos::drivers::video::FramebufferDrawRect(static_cast<u32>(cx - 4), static_cast<u32>(cy - 4), 9U, 9U, rgb,
                                                    1U);
        FramebufferFillRect(static_cast<u32>(cx + 1), static_cast<u32>(cy - 3), 3U, 7U, rgb);
    }
    else
    {
        // Two overlapping floating frames (pop-out).
        duetos::drivers::video::FramebufferDrawRect(static_cast<u32>(cx - 2), static_cast<u32>(cy - 4), 7U, 7U, rgb,
                                                    1U);
        FramebufferFillRect(static_cast<u32>(cx - 4), static_cast<u32>(cy - 2), 7U, 7U, bg);
        duetos::drivers::video::FramebufferDrawRect(static_cast<u32>(cx - 4), static_cast<u32>(cy - 2), 7U, 7U, rgb,
                                                    1U);
    }
}

// Draw a NUL-terminated string clipped to `max_chars` (with trailing ".." if
// truncated) so text inside tabs and pills never spills past its container.
void DrawClippedString(u32 x, u32 y, const char* s, u32 max_chars, u32 fg, u32 bg)
{
    char buf[96];
    if (FitText(s, max_chars, buf, sizeof(buf)) > 0)
        FramebufferDrawString(x, y, buf, fg, bg);
}

// Dedicated Home button carved cleanly from the left edge of Omnibox::PillRect
// when the toolbar is wide enough, leaving Omnibox geometry untouched.
Rect HomeBtnRect(const Rect& tb)
{
    const Rect raw = g_omni.PillRect(tb);
    if (raw.w < 140U)
        return Rect{0, 0, 0, 0};
    return Rect{raw.x, tb.y, kOmniNavW, tb.h};
}

Rect EffectivePillRect(const Rect& tb)
{
    const Rect raw = g_omni.PillRect(tb);
    const Rect home = HomeBtnRect(tb);
    if (home.w == 0)
        return raw;
    const u32 shift = home.w + kOmniGap;
    return Rect{raw.x + shift, raw.y, (raw.w > shift) ? (raw.w - shift) : 0U, raw.h};
}

// Paint the Chrome-style tab strip in the top band [cy, cy+kTabStripH].
// Active tab carries a teal top-accent (crimson when armed); each tab has a
// dual-accent favicon chip, clipped title, and geometric '×' close button.
// When tabs overflow kTabMin, '<' / '>' scroll arrows bracket the visible slice
// and '+' stays pinned at the right edge.
void DrawTabStrip(u32 cx, u32 cy, u32 cw)
{
    const auto pal = ActiveBrowserPalette();
    FramebufferFillRect(cx, cy, cw, kTabStripH, pal.canvas);
    const Rect strip{cx, cy, cw, kTabStripH};
    const u32 chipY = cy + (kTabStripH - 8U) / 2U;
    const i32 midY = static_cast<i32>(cy + kTabStripH / 2U);

    // Overflow scroll arrows (drawn only when tabs exceed the strip width).
    const Rect sl = g_tabs.ScrollLeftRect(strip);
    if (sl.w > 0)
    {
        const bool canLeft = g_tabs.CanScrollLeft(strip);
        const bool hovLeft = canLeft && g_hover_tab.kind == TabHitKind::ScrollLeft;
        if (hovLeft && sl.w > 2U && sl.h > 8U)
            duetos::drivers::video::FramebufferFillRoundRect(sl.x + 1U, sl.y + 4U, sl.w - 2U, sl.h - 8U, 4U,
                                                             pal.panel_hi);
        DrawGlyphChevron(static_cast<i32>(sl.x + sl.w / 2U), midY, /*left=*/true,
                         hovLeft ? pal.ink_hover : (canLeft ? pal.ink : pal.ink_dim));
    }

    const u32 startIdx = g_tabs.HasOverflow(strip) ? g_tabs.ClampedScrollOffset(strip) : 0U;
    for (u32 i = startIdx; i < g_tabs.count; ++i)
    {
        const Rect t = g_tabs.TabRect(i, strip);
        if (t.w == 0)
            break;
        const bool on = (i == g_tabs.active);
        const bool hovTab =
            (g_hover_tab.kind == TabHitKind::Tab || g_hover_tab.kind == TabHitKind::Close) && g_hover_tab.index == i;
        const bool hovClose = (g_hover_tab.kind == TabHitKind::Close && g_hover_tab.index == i);
        // Privileged-Origin armed: the ACTIVE tab (the one live page) wears a
        // crimson top-accent instead of the teal one — an unspoofable signal.
        const bool armedTab = on && PrivShouldRenderArmed();
        const u32 tabbg = on ? pal.panel_hi : (hovTab ? pal.tab_hover : pal.panel);
        const u32 tw = (t.w > 2U) ? t.w - 2U : t.w;
        duetos::drivers::video::FramebufferFillRoundRect(t.x, t.y + 4U, tw, t.h - 4U, tokens::kRadTab, tabbg);
        if (pal.light && !on && tw > 2U && t.h > 6U)
            duetos::drivers::video::FramebufferDrawRoundRect(t.x, t.y + 4U, tw, t.h - 4U, tokens::kRadTab, pal.border);
        if (on)
            FramebufferFillRect(t.x + 2U, t.y + 4U, (tw > 4U) ? tw - 4U : tw, 2U,
                                armedTab ? pal.accent_danger : pal.accent_teal);
        const u32 chip = TabAccentColor(g_tabs.tabs[i].accent, armedTab, pal);
        const bool hasFavicon = g_tabs.tabs[i].favicon.valid && tw >= 24U;
        if (hasFavicon)
        {
            const u32 fx = t.x + 6U;
            const u32 fy = cy + ((kTabStripH > kTabFaviconDim) ? (kTabStripH - kTabFaviconDim) / 2U : 0U);
            const u32 bgR = (tabbg >> 16U) & 0xFFU;
            const u32 bgG = (tabbg >> 8U) & 0xFFU;
            const u32 bgB = tabbg & 0xFFU;
            for (u32 py = 0U; py < kTabFaviconDim; ++py)
            {
                for (u32 px = 0U; px < kTabFaviconDim; ++px)
                {
                    const u32 argb = g_tabs.tabs[i].favicon.pixels[py * kTabFaviconDim + px];
                    const u32 a = (argb >> 24U) & 0xFFU;
                    if (a == 0U)
                        continue;
                    u32 outRgb = argb & 0x00FFFFFFU;
                    if (a < 255U)
                    {
                        const u32 sr = (argb >> 16U) & 0xFFU;
                        const u32 sg = (argb >> 8U) & 0xFFU;
                        const u32 sb = argb & 0xFFU;
                        const u32 inv = 255U - a;
                        const u32 r = (sr * a + bgR * inv) / 255U;
                        const u32 g = (sg * a + bgG * inv) / 255U;
                        const u32 b = (sb * a + bgB * inv) / 255U;
                        outRgb = (r << 16U) | (g << 8U) | b;
                    }
                    duetos::drivers::video::FramebufferPutPixel(fx + px, fy + py, outRgb);
                }
            }
        }
        else if (tw >= 18U)
        {
            duetos::drivers::video::FramebufferFillRoundRect(t.x + 8U, chipY, 8U, 8U, 2U, chip);
        }

        // Close button rect and title clipping.
        const Rect cr = g_tabs.CloseRect(i, strip);
        const u32 titleX = hasFavicon ? (t.x + 26U) : (t.x + 20U);
        const u32 titleRight = (cr.w > 0 && cr.x > titleX + 2U) ? (cr.x - 2U) : (t.x + tw - 4U);
        if (titleRight > titleX)
        {
            const u32 maxChars = (titleRight - titleX) / 8U;
            DrawClippedString(titleX, chipY, g_tabs.tabs[i].title, maxChars, on ? pal.ink_bright : pal.ink_mute, tabbg);
        }
        if (cr.w > 0 && g_tabs.count > 1)
        {
            const u32 bx = cr.x + 1U;
            const u32 by = cr.y + 7U;
            const u32 bw = (cr.w > 2U) ? (cr.w - 2U) : cr.w;
            const u32 bh = (cr.h > 14U) ? (cr.h - 14U) : cr.h;
            if (hovClose)
                duetos::drivers::video::FramebufferFillRoundRect(bx, by, bw, bh, 3U, pal.accent_danger);
            DrawGlyphCloseX(static_cast<i32>(cr.x + cr.w / 2U), midY, 3,
                            hovClose ? 0x00FFFFFFU : (on ? pal.ink_mute : pal.ink_dim));
        }
    }

    const Rect sr = g_tabs.ScrollRightRect(strip);
    if (sr.w > 0)
    {
        const bool canRight = g_tabs.CanScrollRight(strip);
        const bool hovRight = canRight && g_hover_tab.kind == TabHitKind::ScrollRight;
        if (hovRight && sr.w > 2U && sr.h > 8U)
            duetos::drivers::video::FramebufferFillRoundRect(sr.x + 1U, sr.y + 4U, sr.w - 2U, sr.h - 8U, 4U,
                                                             pal.panel_hi);
        DrawGlyphChevron(static_cast<i32>(sr.x + sr.w / 2U), midY, /*left=*/false,
                         hovRight ? pal.ink_hover : (canRight ? pal.ink : pal.ink_dim));
    }

    const Rect nt = g_tabs.NewTabRect(strip);
    if (nt.w > 0)
    {
        const bool canAdd = (g_tabs.count < kMaxTabs);
        const bool hovNew = canAdd && g_hover_tab.kind == TabHitKind::NewTab;
        if (hovNew && nt.w > 4U && nt.h > 10U)
            duetos::drivers::video::FramebufferFillRoundRect(nt.x + 2U, nt.y + 5U, nt.w - 4U, nt.h - 10U, 5U,
                                                             pal.panel_hi);
        DrawGlyphPlus(static_cast<i32>(nt.x + nt.w / 2U), midY,
                      hovNew ? pal.accent_teal : (canAdd ? pal.ink_mute : pal.ink_dim));
    }
}

// The arm affordance chip — a small "[Arm]" button at the right end of the
// omnibox pill, shown ONLY when PrivArmAffordanceVisible(). Draw + hit-test
// derive geometry from this one helper so they never disagree.
Rect PrivArmChipRect(const Rect& pill, u32 pillY, u32 pillH)
{
    constexpr u32 kChipW = 46U;
    const u32 cx = (pill.x + pill.w > kChipW + 4U) ? pill.x + pill.w - kChipW - 4U : pill.x;
    return Rect{cx, pillY + 3U, kChipW, (pillH > 6U) ? pillH - 6U : pillH};
}

// Unified toolbar: geometric vector nav (Back / Forward / Reload / Home) +
// omnibox pill (Lock/Shield/Globe + URL/search + focus ring + caret) +
// ✦ Ask AI + ▤ Library + ⋮ menu, drawn in the band of height kToolbarH +
// kUrlBarH + kStatusRowH.
//
// Privileged-Origin armed (spec §13.5): the omnibox pill is tinted crimson
// (tokens::kAccentDanger), the lock indicator becomes a white-on-crimson shield
// with '!', and the "[Arm]" affordance is suppressed (the ribbon's "[Disarm]"
// takes over).
void DrawToolbar(u32 cx, u32 cy, u32 cw)
{
    const auto pal = ActiveBrowserPalette();
    const bool armed = PrivShouldRenderArmed();
    const u32 H = kToolbarH + kUrlBarH + kStatusRowH;
    FramebufferFillRect(cx, cy, cw, H, pal.panel_hi);
    FramebufferFillRect(cx, cy + H - 1U, cw, 1U, pal.border);
    const Rect tb{cx, cy, cw, H};
    const u32 pillH = 26U;
    const u32 pillY = cy + (H - pillH) / 2U;
    const i32 midY = static_cast<i32>(cy + H / 2U);

    const bool canBack = (g_state.history_idx >= 2U);
    const bool canFwd = (g_state.history_idx < g_state.history_count);

    // Back / Forward / Reload vector buttons.
    for (u32 i = 0; i < 3U; ++i)
    {
        const Rect r = g_omni.NavRect(i, tb);
        // Reload is live when there is a page to reload; while a navigation
        // is in flight it is the stop X (ClickReload stops the fetch).
        const bool canReload = g_state.fetch_in_flight || g_state.history_idx != 0;
        // A load that failed is not in the history; Reload retries it.
        const bool canRetry = g_state.last_fetch_failed && ActiveTabAddress()[0] != '\0';
        const bool enabled = (i == 0) ? canBack : ((i == 1) ? canFwd : (canReload || canRetry));
        const bool hov = enabled && g_hover_omni.kind == OmniHitKind::Nav && g_hover_omni.navIndex == i;
        if (hov)
            duetos::drivers::video::FramebufferFillRoundRect(r.x, pillY, r.w, pillH, tokens::kRadBtn, pal.panel);
        const u32 fg = hov ? pal.ink_hover : (enabled ? pal.ink : pal.ink_dim);
        const i32 gx = static_cast<i32>(r.x + r.w / 2U);
        if (i == 0)
            DrawGlyphArrowLeft(gx, midY, fg);
        else if (i == 1)
            DrawGlyphArrowRight(gx, midY, fg);
        else if (g_state.fetch_in_flight)
            DrawGlyphCloseX(gx, midY, 4, g_state.stop_requested ? pal.ink_dim : pal.accent_amber);
        else
            DrawGlyphReload(gx, midY, fg);
    }

    // Home vector button (navigates active tab back to the DuetOS Start Page).
    const Rect home = HomeBtnRect(tb);
    if (home.w > 0)
    {
        const u32 homeBg = g_hover_home ? pal.panel : pal.panel_hi;
        if (g_hover_home)
            duetos::drivers::video::FramebufferFillRoundRect(home.x, pillY, home.w, pillH, tokens::kRadBtn, homeBg);
        DrawGlyphHome(static_cast<i32>(home.x + home.w / 2U), midY, g_hover_home ? pal.ink_hover : pal.ink, homeBg);
    }

    // Omnibox pill with subtle unfocused border and crisp 2px focus ring in UrlEdit.
    const Rect pill = EffectivePillRect(tb);
    const bool urlFocused = (g_state.mode == Mode::UrlEdit);
    const u32 pillBg = armed ? pal.accent_danger : pal.canvas;
    if (urlFocused && pill.x >= 2U && pillY >= 2U)
    {
        const u32 halo = armed ? 0x44FFFFFFU : pal.focus_halo_argb;
        duetos::drivers::video::FramebufferBlendRoundRect(pill.x - 2U, pillY - 2U, pill.w + 4U, pillH + 4U,
                                                          tokens::kRadPill + 2U, halo);
    }
    duetos::drivers::video::FramebufferFillRoundRect(pill.x, pillY, pill.w, pillH, tokens::kRadPill, pillBg);
    if (urlFocused)
    {
        const u32 ring = armed ? 0x00FFFFFFU : pal.accent_teal;
        duetos::drivers::video::FramebufferDrawRoundRect(pill.x, pillY, pill.w, pillH, tokens::kRadPill, ring);
        if (pill.w > 2U && pillH > 2U)
            duetos::drivers::video::FramebufferDrawRoundRect(pill.x + 1U, pillY + 1U, pill.w - 2U, pillH - 2U,
                                                             tokens::kRadPill - 1U, ring);
    }
    else
    {
        duetos::drivers::video::FramebufferDrawRoundRect(pill.x, pillY, pill.w, pillH, tokens::kRadPill,
                                                         armed ? 0x00FF8A80U : pal.border);
    }

    // Left-hand security/origin indicator inside the omnibox pill.
    const bool hasUrl = (g_state.url[0] != '\0');
    const bool isHttps = BarNamesSecurePage();
    const i32 iconX = static_cast<i32>(pill.x + 14U);
    if (armed)
        DrawGlyphShieldAlert(iconX, midY, 0x00FFFFFFU, pillBg);
    else if (isHttps)
        DrawGlyphLock(iconX, midY, pal.accent_teal, pillBg);
    else
        DrawGlyphGlobe(iconX, midY, urlFocused ? pal.accent_teal : pal.ink_dim);

    const u32 textX = pill.x + kPillTextInset;
    const bool showArm = PrivArmAffordanceVisible();
    const Rect armChip = showArm ? PrivArmChipRect(pill, pillY, pillH) : Rect{0, 0, 0, 0};
    const u32 textRight = showArm ? ((armChip.x > 6U) ? armChip.x - 6U : pill.x + pill.w)
                                  : ((pill.w > 12U) ? pill.x + pill.w - 12U : pill.x);
    const u32 availPx = (textRight > textX) ? (textRight - textX) : 0U;
    const u32 maxChars = availPx / 8U;
    const u32 urlFg = armed ? 0x00FFFFFFU : (hasUrl ? pal.ink : pal.ink_dim);
    const u32 textY = pillY + pillH / 2U - 4U;

    if (urlFocused)
    {
        // The edit view: text from the bar's scroll position, the selection
        // on a highlight, and the caret at its real place (kept in view).
        duetos::apps::LineEdit& bar = UrlBar();
        bar.ScrollToCaret(maxChars);
        const u32 caretH = (pillH > 12U) ? (pillH - 12U) : pillH;
        const u32 shown = (bar.len - bar.first < maxChars) ? (bar.len - bar.first) : maxChars;
        if (bar.len == 0)
        {
            if (maxChars > 1U)
                DrawClippedString(textX + 4U, textY, "Type a URL or search...", maxChars - 1U, pal.ink_dim, pillBg);
        }
        else if (shown > 0)
        {
            // Three runs: before, inside and after the selection.
            const u32 end = bar.first + shown;
            const u32 selA = (bar.SelStart() < bar.first) ? bar.first : ((bar.SelStart() > end) ? end : bar.SelStart());
            const u32 selB = (bar.SelEnd() < bar.first) ? bar.first : ((bar.SelEnd() > end) ? end : bar.SelEnd());
            const u32 selBg = armed ? 0x00FFFFFFU : pal.accent_teal;
            const u32 selFg = armed ? pal.accent_danger : pal.canvas;
            const u32 edges[4] = {bar.first, selA, selB, end};
            for (u32 run = 0; run < 3U; ++run)
            {
                const u32 from = edges[run];
                const u32 count = edges[run + 1U] - from;
                if (count == 0)
                    continue;
                char piece[kUrlCap];
                for (u32 i = 0; i < count; ++i)
                    piece[i] = bar.text[from + i];
                piece[count] = '\0';
                const u32 px = textX + (from - bar.first) * 8U;
                const bool selected = (run == 1U);
                if (selected)
                    FramebufferFillRect(px, pillY + 6U, count * 8U, caretH, selBg);
                FramebufferDrawString(px, textY, piece, selected ? selFg : urlFg, selected ? selBg : pillBg);
            }
        }
        const u32 caretX = textX + (bar.caret - bar.first) * 8U;
        if (!bar.HasSelection() && caretX + 2U <= textRight)
            FramebufferFillRect(caretX, pillY + 6U, 2U, caretH, armed ? 0x00FFFFFFU : pal.accent_teal);
    }
    else
    {
        DrawClippedString(textX, textY, hasUrl ? g_state.url : "Ask anything, or type a URL", maxChars, urlFg, pillBg);
    }

    // Arm affordance: a "[Arm]" chip inside the pill's right end, only when
    // the feature is available, on the privileged origin, and not yet armed.
    if (showArm)
    {
        duetos::drivers::video::FramebufferFillRoundRect(armChip.x, armChip.y, armChip.w, armChip.h, tokens::kRadBtn,
                                                         pal.accent_danger);
        FramebufferDrawString(armChip.x + 11U, armChip.y + armChip.h / 2U - 4U, "Arm", 0x00FFFFFFU, pal.accent_danger);
    }

    // ✦ Ask AI button with crisp 4-point geometric spark glyph.
    const Rect ask = g_omni.AskRect(tb);
    const bool hovAsk = (g_hover_omni.kind == OmniHitKind::Ask);
    const bool askOpen = (g_assistant.mode != DockMode::Hidden);
    const u32 askBg = (hovAsk || askOpen) ? pal.ask_active_bg : pal.panel;
    duetos::drivers::video::FramebufferFillRoundRect(ask.x, pillY, ask.w, pillH, tokens::kRadPill, askBg);
    if (askOpen || hovAsk)
        duetos::drivers::video::FramebufferDrawRoundRect(ask.x, pillY, ask.w, pillH, tokens::kRadPill, pal.accent_teal);
    else if (pal.light)
        duetos::drivers::video::FramebufferDrawRoundRect(ask.x, pillY, ask.w, pillH, tokens::kRadPill, pal.border);
    DrawGlyphSpark(static_cast<i32>(ask.x + 14U), midY, pal.accent_teal);
    FramebufferDrawString(ask.x + 26U, textY, "Ask", hovAsk ? pal.ink_hover : pal.accent_teal, askBg);

    // ▤ Library button.
    const Rect lib = g_omni.LibraryRect(tb);
    const bool hovLib = (g_hover_omni.kind == OmniHitKind::Library);
    const bool libOpen = (g_library.mode != DockMode::Hidden);
    if (hovLib || libOpen)
    {
        const u32 libBg = libOpen ? pal.ask_active_bg : pal.panel;
        duetos::drivers::video::FramebufferFillRoundRect(lib.x, pillY, lib.w, pillH, tokens::kRadBtn, libBg);
        if (libOpen)
            duetos::drivers::video::FramebufferDrawRoundRect(lib.x, pillY, lib.w, pillH, tokens::kRadBtn,
                                                             pal.accent_teal);
    }
    DrawGlyphLibrary(static_cast<i32>(lib.x + lib.w / 2U), midY, hovLib ? pal.ink_hover : pal.accent_teal);

    // ⋮ Overflow / Bookmarks button.
    const Rect mn = g_omni.MenuRect(tb);
    const bool hovMenu = (g_hover_omni.kind == OmniHitKind::Menu);
    if (hovMenu)
        duetos::drivers::video::FramebufferFillRoundRect(mn.x, pillY, mn.w, pillH, tokens::kRadBtn, pal.panel);
    DrawGlyphMenuDots(static_cast<i32>(mn.x + mn.w / 2U), midY, hovMenu ? pal.ink_hover : pal.ink_mute);
}

// Draw the full-width warning ribbon under the toolbar while armed, plus the
// reconfirm dialog when up. Both are chrome-drawn — the page cannot touch
// either. `cy` is the top of the ribbon band (directly below the toolbar);
// returns nothing (the band height is PrivRibbonH()).
//
// Ribbon: "[!] PRIVILEGED SYSTEM ACCESS ARMED - <policy origin label>   [Disarm]"
// (ASCII "[!]" fallback for the ⚠). The "[Disarm]" hit-rect is the right end.
Rect PrivDisarmBtnRect(u32 cx, u32 cy, u32 cw)
{
    constexpr u32 kBtnW = 72U;
    const u32 bx = (cw > kBtnW + 8U) ? cx + cw - kBtnW - 8U : cx;
    const u32 by = cy + (kPrivRibbonH > 16U ? (kPrivRibbonH - 16U) / 2U : 0U);
    return Rect{bx, by, kBtnW, 16U};
}

void DrawPrivRibbon(u32 cx, u32 cy, u32 cw)
{
    const auto pal = ActiveBrowserPalette();
    FramebufferFillRect(cx, cy, cw, kPrivRibbonH, pal.accent_danger);
    // Name the armed origin from the signed policy (DP-22), never a constant:
    // the user must see WHICH origin holds privilege.
    char ribbon[160];
    StrCopyCap(ribbon, sizeof(ribbon), "[!] PRIVILEGED SYSTEM ACCESS ARMED - ");
    StrAppend(ribbon, sizeof(ribbon), g_priv_bind.origin);
    const Rect db = PrivDisarmBtnRect(cx, cy, cw);
    DrawTextFit(cx + 10U, cy + kPrivRibbonH / 2U - 4U, ribbon, (db.x > 8U) ? db.x - 8U : cx, cy + kPrivRibbonH,
                0x00FFFFFFU, pal.accent_danger);
    duetos::drivers::video::FramebufferFillRoundRect(db.x, db.y, db.w, db.h, tokens::kRadBtn, 0x00FFFFFFU);
    FramebufferDrawString(db.x + 8U, db.y + db.h / 2U - 4U, "Disarm", pal.accent_danger, 0x00FFFFFFU);
}

// Reconfirm dialog geometry (centred over the content). Draw + hit-test
// share these. Returns the dialog rect; the Confirm / Cancel buttons sit in
// its lower half.
Rect PrivConfirmDialogRect(const Rect& content)
{
    // Wide enough that the longest policy origin (https:// + 64-byte host +
    // :65535 + 32-byte prefix = 110 chars) fits in two 8px-glyph lines.
    constexpr u32 kDlgW = 520U;
    constexpr u32 kDlgH = 190U;
    const u32 dx = content.x + ((content.w > kDlgW) ? (content.w - kDlgW) / 2U : 0U);
    const u32 dy = content.y + ((content.h > kDlgH) ? (content.h - kDlgH) / 3U : 0U);
    return Rect{dx, dy, kDlgW, kDlgH};
}
Rect PrivConfirmYesRect(const Rect& dlg)
{
    return Rect{dlg.x + 24U, dlg.y + dlg.h - 40U, 150U, 26U};
}
Rect PrivConfirmNoRect(const Rect& dlg)
{
    return Rect{dlg.x + dlg.w - 150U - 24U, dlg.y + dlg.h - 40U, 150U, 26U};
}

// Draw `text` from (x, y) in lines of at most `maxChars` glyphs, breaking at
// the last space that fits (hard break when a run has none, e.g. a URL), for
// at most `maxLines` lines. Returns the y just below the last line drawn.
u32 DrawWrappedLines(u32 x, u32 y, const char* text, u32 maxChars, u32 maxLines, u32 fg, u32 bg)
{
    constexpr u32 kLineH = 14U;
    char line[96];
    if (maxChars == 0U || maxChars >= sizeof(line))
        maxChars = sizeof(line) - 1U;
    u32 pos = 0;
    for (u32 n = 0; n < maxLines && text[pos] != '\0'; ++n)
    {
        pos = WrapNextLine(text, pos, maxChars, line, sizeof(line));
        FramebufferDrawString(x, y, line, fg, bg);
        y += kLineH;
    }
    return y;
}

// Text of the open dialog: the recorded policy entry's exact origin and the
// bindings it would get. False (nothing armable) when the recorded entry is
// gone or does not fit the buffers; the dialog then disables "Arm access".
constexpr u32 kPrivConfirmOriginCap = sizeof(duetos::web::priv::PolicyOrigin::label) + 8U;
constexpr u32 kPrivConfirmWordsCap = 128U;
bool PrivConfirmDescribe(char* origin, u32 originCap, char* words, u32 wordsCap)
{
    const auto& policy = duetos::web::priv::PrivOriginPolicyActive();
    return g_priv_confirm_idx >= 0 && static_cast<u32>(g_priv_confirm_idx) < policy.count &&
           duetos::web::priv::PrivOriginPolicyDescribe(policy.origins[static_cast<u32>(g_priv_confirm_idx)],
                                                       g_priv_confirm_bindings, origin, originCap, words, wordsCap);
}

// Open the reconfirm dialog for the live page's policy entry. Does nothing
// when the page matches no entry (the affordance is hidden then anyway).
void PrivConfirmOpen()
{
    duetos::u16 policyBindings = 0;
    const duetos::i32 match = PageMatchPrivilegedOrigin(ActiveTabAddress(), g_state.page_redirected,
                                                        g_state.page_has_spki, g_state.page_leaf_spki, &policyBindings);
    if (match < 0)
        return;
    g_priv_confirm_idx = match;
    g_priv_confirm_bindings =
        static_cast<duetos::u16>(duetos::security::privilege::DefaultArmScope().bits & policyBindings);
    g_priv_confirm = true;
}

void DrawPrivConfirm(const Rect& content)
{
    if (!g_priv_confirm)
        return;
    const auto pal = ActiveBrowserPalette();
    FramebufferFillRect(content.x, content.y, content.w, content.h, pal.scrim);
    const Rect d = PrivConfirmDialogRect(content);
    duetos::drivers::video::FramebufferFillRoundRect(d.x, d.y, d.w, d.h, tokens::kRadPanel, pal.panel);
    if (pal.light)
        duetos::drivers::video::FramebufferDrawRoundRect(d.x, d.y, d.w, d.h, tokens::kRadPanel, pal.border);
    FramebufferFillRect(d.x, d.y, d.w, 2U, pal.accent_danger); // danger top-accent
    FramebufferDrawString(d.x + 16U, d.y + 14U, "Arm privileged system access?", pal.ink, pal.panel);

    // Name exactly what is granted (DP-22): the policy entry recorded when the
    // dialog opened, as scheme://host:port + prefix, and its bindings in words.
    // Both strings come from the signed policy, never from the page.
    char origin[kPrivConfirmOriginCap];
    char words[kPrivConfirmWordsCap];
    const bool described = PrivConfirmDescribe(origin, sizeof(origin), words, sizeof(words));
    const u32 maxChars = (d.w > 32U) ? (d.w - 32U) / duetos::drivers::video::kGlyphWidth : 1U;
    u32 y = d.y + 36U;
    FramebufferDrawString(d.x + 16U, y, "Origin:", pal.ink_mute, pal.panel);
    y = DrawWrappedLines(d.x + 16U, y + 14U, described ? origin : "(unknown - do not arm)", maxChars, 2U, pal.ink,
                         pal.panel);
    FramebufferDrawString(d.x + 16U, y + 4U, "Will be allowed to:", pal.ink_mute, pal.panel);
    y = DrawWrappedLines(d.x + 16U, y + 18U, described ? words : "(unknown)", maxChars, 2U, pal.ink, pal.panel);
    FramebufferDrawString(d.x + 16U, y + 4U, "Kernel cap gates enforce it. Ctrl+Shift+Esc revokes instantly.",
                          pal.ink_mute, pal.panel);
    // Nothing to name => nothing to arm: the button is drawn disabled and the
    // click handler refuses it on the same predicate.
    const Rect yes = PrivConfirmYesRect(d);
    const u32 yesBg = described ? pal.accent_danger : pal.panel_hi;
    const u32 yesFg = described ? 0x00FFFFFFU : pal.ink_mute;
    duetos::drivers::video::FramebufferFillRoundRect(yes.x, yes.y, yes.w, yes.h, tokens::kRadBtn, yesBg);
    FramebufferDrawString(yes.x + 10U, yes.y + yes.h / 2U - 4U, "Arm access", yesFg, yesBg);
    const Rect no = PrivConfirmNoRect(d);
    duetos::drivers::video::FramebufferFillRoundRect(no.x, no.y, no.w, no.h, tokens::kRadBtn, pal.panel_hi);
    if (pal.light)
        duetos::drivers::video::FramebufferDrawRoundRect(no.x, no.y, no.w, no.h, tokens::kRadBtn, pal.border);
    FramebufferDrawString(no.x + 10U, no.y + no.h / 2U - 4U, "Cancel", pal.ink, pal.panel_hi);
}

// The DuetOS start page shows when the active tab has no rendered page
// (a fresh / new tab), in View or UrlEdit mode, not mid-fetch.
bool ShowStartPage()
{
    // A failed navigation is NOT the start-page state — show the in-page
    // error (DrawBody) instead of silently reverting to the search tiles.
    return (g_state.mode == Mode::View || g_state.mode == Mode::UrlEdit || g_state.mode == Mode::AssistantEdit) &&
           !g_state.fetch_in_flight && !g_state.render_ready && !g_state.last_fetch_failed;
}

// Render the new-tab start page (wordmark + Ask/URL prompt + quick-ask chips +
// shortcut tiles) via PaintStartPage with full theme palette cohesion.
void DrawStartPage(const Rect& content)
{
    PaintStartPage(g_startpage, content, ActiveBrowserPalette(), g_hover_start);
}

u32 LibraryCurrentItemCount()
{
    switch (g_library_section)
    {
    case LibrarySection::Bookmarks:
        return g_state.bookmark_count;
    case LibrarySection::History:
        return g_state.history_count;
    case LibrarySection::Downloads:
        return g_downloads.count;
    default:
        return 0U;
    }
}

// Translucent snap-gutter preview drawn while dragging a dockable surface into
// one of the four body edges (uses DockSurface::SnapPreviewRect directly).
void DrawDockSnapGhost(const DockSurface& s, const Rect& body, const tokens::BrowserPalette& pal)
{
    const Rect gr = s.SnapPreviewRect(body);
    if (gr.w == 0U || gr.h == 0U)
        return;
    duetos::drivers::video::FramebufferBlendRoundRect(gr.x, gr.y, gr.w, gr.h, tokens::kRadPanel, pal.focus_halo_argb);
    duetos::drivers::video::FramebufferDrawRoundRect(gr.x, gr.y, gr.w, gr.h, tokens::kRadPanel, pal.accent_teal);
}

// Shared dockable surface chrome frame + header bar with title, clickable
// dock/float toggle button, and clickable geometric '×' close button.
void DrawDockFrameHeader(const DockSurface& s, const char* title, const Rect& body, const tokens::BrowserPalette& pal,
                         DockHeaderHit hover_hdr)
{
    const Rect r = s.SurfaceRect(body);
    if (r.w == 0U || r.h == 0U)
        return;
    const u32 cornerRad = (s.mode == DockMode::Floating) ? tokens::kRadPanel : 0U;
    if (cornerRad > 0U)
    {
        duetos::drivers::video::FramebufferFillRoundRect(r.x, r.y, r.w, r.h, cornerRad, pal.panel);
        duetos::drivers::video::FramebufferDrawRoundRect(r.x, r.y, r.w, r.h, cornerRad, pal.border);
    }
    else
    {
        FramebufferFillRect(r.x, r.y, r.w, r.h, pal.panel);
        duetos::drivers::video::FramebufferDrawRect(r.x, r.y, r.w, r.h, pal.border, 1U);
    }
    FramebufferFillRect(r.x, r.y, r.w, 1U, pal.accent_teal); // top accent

    const Rect hdr = s.HeaderRect(body);
    if (hdr.w < 8U || hdr.h < 12U)
        return; // no room for the title and the buttons
    FramebufferFillRect(hdr.x + 1U, hdr.y, hdr.w - 2U, hdr.h, pal.panel_hi);
    FramebufferFillRect(hdr.x + 1U, hdr.y + hdr.h - 1U, hdr.w - 2U, 1U, pal.border);

    const Rect toggleBtn = s.DockToggleBtnRect(body);
    const Rect closeBtn = s.CloseBtnRect(body);
    const u32 titleRight = (toggleBtn.w > 0U) ? toggleBtn.x : ((closeBtn.w > 0U) ? closeBtn.x : (hdr.x + hdr.w));
    const u32 titleX = hdr.x + 8U;
    if (titleRight > titleX + 4U)
    {
        const u32 maxChars = (titleRight - titleX - 4U) / 8U;
        const u32 textY = hdr.y + ((hdr.h > 8U) ? (hdr.h - 8U) / 2U : 0U);
        DrawClippedString(titleX, textY, title, maxChars, pal.accent_teal, pal.panel_hi);
    }

    if (toggleBtn.w > 0U)
    {
        const bool hovToggle = (hover_hdr == DockHeaderHit::ToggleDock);
        const u32 btnBg = hovToggle ? pal.ask_active_bg : pal.panel_hi;
        if (hovToggle)
            duetos::drivers::video::FramebufferFillRoundRect(toggleBtn.x, toggleBtn.y, toggleBtn.w, toggleBtn.h, 4U,
                                                             btnBg);
        DrawGlyphDockToggle(static_cast<i32>(toggleBtn.x + toggleBtn.w / 2U),
                            static_cast<i32>(toggleBtn.y + toggleBtn.h / 2U), (s.mode == DockMode::Docked),
                            hovToggle ? pal.accent_teal : pal.ink_mute, btnBg);
    }

    if (closeBtn.w > 0U)
    {
        const bool hovClose = (hover_hdr == DockHeaderHit::Close);
        if (hovClose)
            duetos::drivers::video::FramebufferFillRoundRect(closeBtn.x, closeBtn.y, closeBtn.w, closeBtn.h, 4U,
                                                             pal.accent_danger);
        DrawGlyphCloseX(static_cast<i32>(closeBtn.x + closeBtn.w / 2U), static_cast<i32>(closeBtn.y + closeBtn.h / 2U),
                        3, hovClose ? 0x00FFFFFFU : pal.ink_mute);
    }
}

// Render the interactive Library dock surface with clickable Bookmarks, History,
// and Downloads tabs, clickable navigation rows, and download size summaries.
void DrawLibrarySurface(const Rect& body, const tokens::BrowserPalette& pal)
{
    if (g_library.mode == DockMode::Hidden)
        return;
    DrawDockSnapGhost(g_library, body, pal);
    const Rect surf = g_library.SurfaceRect(body);
    if (surf.w == 0U || surf.h == 0U)
        return;

    DockHeaderHit hdrHover = DockHeaderHit::None;
    if (g_hover_library.kind == LibraryHitKind::Close)
        hdrHover = DockHeaderHit::Close;
    else if (g_hover_library.kind == LibraryHitKind::ToggleDock)
        hdrHover = DockHeaderHit::ToggleDock;
    DrawDockFrameHeader(g_library, "Library", body, pal, hdrHover);

    // Section tab strip: Bookmarks / History / Downloads.
    static constexpr const char* kTabLabels[3] = {"Bookmarks", "History", "Downloads"};
    static constexpr const char* kTabShort[3] = {"Marks", "Hist", "Dls"};
    constexpr LibrarySection kSections[3] = {LibrarySection::Bookmarks, LibrarySection::History,
                                             LibrarySection::Downloads};
    for (u32 i = 0U; i < 3U; ++i)
    {
        const Rect tr = LibraryTabRect(surf, kSections[i]);
        if (tr.w == 0U || tr.h == 0U)
            continue;
        const bool active = (g_library_section == kSections[i]);
        const bool hovered = (g_hover_library.kind == LibraryHitKind::Tab && g_hover_library.section == kSections[i]);
        const u32 tabBg = active ? pal.panel : (hovered ? pal.row_hover : pal.panel_hi);
        const u32 fillX = (i == 0U) ? (tr.x + 1U) : tr.x;
        const u32 fillW = (i == 0U && tr.w > 1U) ? (tr.w - 1U) : ((i == 2U && tr.w > 1U) ? (tr.w - 1U) : tr.w);
        FramebufferFillRect(fillX, tr.y, fillW, tr.h, tabBg);
        const u32 accent = (kSections[i] == LibrarySection::Bookmarks) ? pal.accent_amber : pal.accent_teal;
        if (active && tr.h >= 2U)
            FramebufferFillRect(fillX, tr.y + tr.h - 2U, fillW, 2U, accent);
        else if (tr.h >= 1U)
            FramebufferFillRect(fillX, tr.y + tr.h - 1U, fillW, 1U, pal.border);

        const char* lbl = (tr.w >= 80U) ? kTabLabels[i] : kTabShort[i];
        const u32 lblLen = StrLen(lbl);
        const u32 lblPx = lblLen * 8U;
        const u32 tx = (tr.w > lblPx) ? (tr.x + (tr.w - lblPx) / 2U) : (tr.x + 2U);
        const u32 ty = tr.y + ((tr.h > 8U) ? (tr.h - 8U) / 2U : 0U);
        const u32 maxCh = (tr.w > 4U) ? (tr.w - 4U) / 8U : 0U;
        const u32 lblFg = active ? pal.ink_bright : (hovered ? pal.ink_hover : pal.ink_mute);
        DrawClippedString(tx, ty, lbl, maxCh, lblFg, tabBg);
    }

    const Rect list = LibraryListRect(surf);
    const u32 visRows = LibraryVisibleRows(surf);
    if (list.w == 0U || visRows == 0U)
        return;

    const u32 total = LibraryCurrentItemCount();
    g_library_scroll = LibraryClampScroll(g_library_scroll, total, visRows);

    if (total == 0U)
    {
        const char* emptyMsg = "No bookmarks yet (M)";
        if (g_library_section == LibrarySection::History)
            emptyMsg = "No history yet";
        else if (g_library_section == LibrarySection::Downloads)
            emptyMsg = "No downloads yet (S)";
        const u32 maxCh = (list.w > 8U) ? (list.w - 8U) / 8U : 0U;
        DrawClippedString(list.x + 4U, list.y + 6U, emptyMsg, maxCh, pal.ink_dim, pal.panel);
        return;
    }

    for (u32 vr = 0U; vr < visRows; ++vr)
    {
        const u32 idx = g_library_scroll + vr;
        if (idx >= total)
            break;
        const Rect rr = LibraryRowRect(surf, vr);
        if (rr.w == 0U || rr.h == 0U)
            break;
        const bool hov = (g_hover_library.kind == LibraryHitKind::Row && g_hover_library.rowIndex == idx);
        const u32 rowBg = hov ? pal.row_hover : pal.panel;
        if (hov)
            duetos::drivers::video::FramebufferFillRoundRect(rr.x, rr.y + 1U, rr.w, (rr.h > 2U) ? (rr.h - 2U) : rr.h,
                                                             4U, rowBg);

        const u32 dotColor = (g_library_section == LibrarySection::Bookmarks) ? pal.accent_amber : pal.accent_teal;
        const u32 dotY = rr.y + ((rr.h > 6U) ? (rr.h - 6U) / 2U : 0U);
        if (rr.w >= 14U)
            duetos::drivers::video::FramebufferFillRoundRect(rr.x + 4U, dotY, 6U, 6U, 2U, dotColor);

        const u32 textX = rr.x + 14U;
        const u32 textY = rr.y + ((rr.h > 8U) ? (rr.h - 8U) / 2U : 0U);
        const u32 textFg = hov ? pal.ink_hover : pal.ink;

        if (g_library_section == LibrarySection::Bookmarks)
        {
            const u32 maxCh = (rr.w > 18U) ? (rr.w - 18U) / 8U : 0U;
            DrawClippedString(textX, textY, g_state.bookmarks[idx], maxCh, textFg, rowBg);
        }
        else if (g_library_section == LibrarySection::History)
        {
            const u32 histIdx = LibraryHistoryItemIndex(idx, g_state.history_count);
            if (histIdx < g_state.history_count)
            {
                const u32 maxCh = (rr.w > 18U) ? (rr.w - 18U) / 8U : 0U;
                DrawClippedString(textX, textY, g_state.history[histIdx], maxCh, textFg, rowBg);
            }
        }
        else
        {
            const DownloadEntry& dl = g_downloads.entries[idx];
            char sizeStr[20];
            FormatDownloadBytes(dl.bytes, sizeStr, sizeof(sizeStr));
            const u32 sizePx = StrLen(sizeStr) * 8U;
            const u32 rightEdge = rr.x + rr.w - 4U;
            if (rightEdge > textX + sizePx + 12U)
            {
                const u32 sizeX = rightEdge - sizePx;
                const u32 nameChars = (sizeX - textX - 4U) / 8U;
                DrawClippedString(textX, textY, dl.filename, nameChars, textFg, rowBg);
                FramebufferDrawString(sizeX, textY, sizeStr, pal.ink_mute, rowBg);
            }
            else
            {
                const u32 maxCh = (rr.w > 18U) ? (rr.w - 18U) / 8U : 0U;
                DrawClippedString(textX, textY, dl.filename, maxCh, textFg, rowBg);
            }
        }
    }
}

void SubmitAssistantAction(const char* promptOrNull);

AssistantPageContext BuildAssistantPageContext(AssistantLinkItem* outLinks, u32 linkCap)
{
    AssistantPageContext ctx{};
    ctx.onStartPage = ShowStartPage();
    ctx.fetchInFlight = g_state.fetch_in_flight;
    ctx.lastFetchFailed = g_state.last_fetch_failed;
    ctx.renderReady = g_state.render_ready;
    // The tab's committed page, not the URL bar (which may hold half-typed text).
    // GAP: the source as fetched, not the script-modified DOM -- revisit if pages that build their text in JS matter.
    const PageSource* page = g_pages.Find(ActiveTabHandleId());
    const char* url = (page != nullptr) ? page->url : "";
    ctx.truncated = page != nullptr && page->truncatedKib > 0u;
    ctx.truncatedKib = (page != nullptr) ? page->truncatedKib : 0u;
    ctx.url = url;
    ctx.title = (g_tabs.active < g_tabs.count) ? g_tabs.tabs[g_tabs.active].title : "";
    ctx.status = g_state.status;
    ctx.statusCode = g_state.status_code;
    ctx.isHttps = url[0] == 'h' && url[1] == 't' && url[2] == 't' && url[3] == 'p' && url[4] == 's' && url[5] == ':';
    ctx.privArmed = PrivShouldRenderArmed();
    ctx.remoteConfigured = AssistantRemoteIsConfigured();

    // CONCURRENCY: DoFetch / RenderPage own the page record and g_state.link_rects
    // while fetch_in_flight is true. Only read them when !fetch_in_flight.
    if (!g_state.fetch_in_flight)
    {
        if (page != nullptr && page->len > 0U)
        {
            ctx.html = page->bytes;
            ctx.htmlLen = page->len;
        }
        ctx.linkCount = g_state.link_count;
        if (outLinks != nullptr && linkCap > 0U)
        {
            u32 n = 0U;
            for (u32 i = 0U; i < g_state.link_count && n < linkCap; ++i)
            {
                if (g_state.link_rects[i].href[0] == '\0')
                    continue;
                // Deduplicate consecutive identical hrefs from multi-line anchors.
                if (n > 0U)
                {
                    const char* prev = outLinks[n - 1U].href;
                    const char* cur = g_state.link_rects[i].href;
                    bool same = true;
                    for (u32 k = 0U;; ++k)
                    {
                        if (prev[k] != cur[k])
                        {
                            same = false;
                            break;
                        }
                        if (prev[k] == '\0')
                            break;
                    }
                    if (same)
                        continue;
                }
                outLinks[n].label = nullptr;
                outLinks[n].href = g_state.link_rects[i].href;
                ++n;
            }
            ctx.links = outLinks;
            ctx.linkItemsCount = n;
        }
    }
    return ctx;
}

// What a press at (cx, cy) inside the client area lands on, in the order
// BrowserMouseInput routes it: the modal dialog takes every press, a panel
// covers the pane, and a row of a list counts only where one is painted.
PressSpot PressSpotAt(u32 cx, u32 cy)
{
    u32 client_x = 0, client_y = 0, client_w = 0, client_h = 0;
    if (!BrowserClientRect(&client_x, &client_y, &client_w, &client_h))
        return PressSpot{};
    if (g_priv_confirm)
        return PressSpot{PressTarget::ArmDialog, 0U};
    const u32 bars = kTabStripH + kToolbarH + kUrlBarH + kStatusRowH;
    // Nothing covers the bars, and a press acts on the control that is there
    // now: pressing a tab's X twice closes two tabs, because the next one slides
    // under the pointer, as in other browsers.
    if (cy < client_y + bars)
        return PressSpot{PressTarget::Bars, 0U};
    const u32 top_band = bars + PrivRibbonH();
    if (cy < client_y + top_band)
        return PressSpot{PressTarget::Ribbon, 0U};
    const Rect body{client_x, client_y + top_band, client_w, (client_h > top_band) ? client_h - top_band : 0U};
    if (g_library.SurfaceRect(body).Contains(cx, cy))
        return PressSpot{PressTarget::Library, 0U};
    if (g_assistant.SurfaceRect(body).Contains(cx, cy))
        return PressSpot{PressTarget::Assistant, 0U};
    if (g_state.mode == Mode::History || g_state.mode == Mode::Bookmarks)
    {
        const bool history = g_state.mode == Mode::History;
        const u32 count = history ? g_state.history_count : g_state.bookmark_count;
        const Rect content = DockSurface::ReflowContentRect(body, g_assistant, g_library);
        const u32 visible = ListVisibleRows(content);
        if (!content.Contains(cx, cy) || cy < content.y + kListTitleH)
            return PressSpot{PressTarget::List, kNoListRow};
        const u32 row = (cy - content.y - kListTitleH) / kRowH;
        const u32 idx = ListFirstRow(count, visible) + row;
        if (row >= visible || idx >= count)
            return PressSpot{PressTarget::List, kNoListRow};
        return PressSpot{PressTarget::List, history ? (idx | kHistoryListRow) : idx};
    }
    if (g_state.fetch_in_flight)
        return PressSpot{PressTarget::Loading, 0U};
    if (ShowStartPage())
        return PressSpot{PressTarget::StartPage, 0U};
    return PressSpot{PressTarget::Page, g_page_serial};
}

// Records a press. False when it only continues a double-click on something
// that is no longer under the pointer (press_guard.h): it must do nothing.
bool PressAdmitted(u32 cx, u32 cy)
{
    return g_press_guard.Admit(PressSpotAt(cx, cy), cx, cy, duetos::arch::TimerTicks(),
                               duetos::drivers::video::WindowDoubleClickTicks());
}

// Route a press to the interactive Assistant dock surface: close, dock/float
// toggle, header drag, quick-action chips, send button, scrollbar, or focus.
bool HandleAssistantClick(const Rect& body, u32 cx, u32 cy)
{
    if (g_assistant.mode == DockMode::Hidden)
        return false;
    const bool hasScroll = (g_assist_session.cachedTotalLines > g_assist_session.cachedVisibleLines);
    const AssistantHit hit = AssistantHitTest(g_assistant, body, cx, cy, hasScroll);
    if (hit.kind == AssistantHitKind::None)
        return false;

    switch (hit.kind)
    {
    case AssistantHitKind::Close:
        g_assistant.Dismiss();
        if (g_state.mode == Mode::AssistantEdit)
            SetMode(Mode::View);
        MaybeReflowForDockChange();
        break;
    case AssistantHitKind::ToggleDock:
        g_assistant.ToggleDockFloat(body, DockEdge::Right);
        MaybeReflowForDockChange();
        break;
    case AssistantHitKind::DragBar:
        g_assistant.DragBegin();
        break;
    case AssistantHitKind::Chip:
    {
        SetMode(Mode::AssistantEdit);
        AssistantLinkItem links[kAssistantMaxPageLinks];
        const AssistantPageContext ctx = BuildAssistantPageContext(links, kAssistantMaxPageLinks);
        SubmitAssistantAction(AssistantChipQuery(hit.chipIndex, ctx));
        break;
    }
    case AssistantHitKind::SendBtn:
        SetMode(Mode::AssistantEdit);
        SubmitAssistantAction(nullptr);
        break;
    case AssistantHitKind::Scrollbar:
    {
        const Rect surf = g_assistant.SurfaceRect(body);
        const Rect sb = AssistantScrollbarRect(surf, hasScroll);
        duetos::drivers::video::ScrollbarState sbs{};
        sbs.total = g_assist_session.cachedTotalLines;
        sbs.visible = g_assist_session.cachedVisibleLines;
        sbs.first = g_assist_session.scrollLine;
        const u32 next = duetos::drivers::video::ScrollbarHitTest(cx, cy, sb.x, sb.y, sb.w, sb.h, sbs);
        if (next != duetos::drivers::video::kScrollbarNoHit)
        {
            g_assist_session.scrollLine = next;
            g_assist_session.autoScrollBottom =
                (next + g_assist_session.cachedVisibleLines >= g_assist_session.cachedTotalLines);
        }
        SetMode(Mode::AssistantEdit);
        break;
    }
    case AssistantHitKind::InputBox:
    case AssistantHitKind::Transcript:
    case AssistantHitKind::Body:
    default:
        SetMode(Mode::AssistantEdit);
        break;
    }
    return true;
}

// Route a press to the interactive Library dock surface: handles Close,
// Dock/Float toggle, Header drag, Bookmarks/History/Downloads tab switches,
// and direct URL navigation on Bookmark/History row clicks.
bool HandleLibraryClick(const Rect& body, u32 cx, u32 cy)
{
    if (g_library.mode == DockMode::Hidden)
        return false;
    const u32 total = LibraryCurrentItemCount();
    const LibraryHit hit = LibraryHitTest(g_library, body, cx, cy, total, g_library_scroll);
    if (hit.kind == LibraryHitKind::None)
        return false;

    switch (hit.kind)
    {
    case LibraryHitKind::Close:
        g_library.Dismiss();
        MaybeReflowForDockChange();
        break;
    case LibraryHitKind::ToggleDock:
        g_library.ToggleDockFloat(body, DockEdge::Right);
        MaybeReflowForDockChange();
        break;
    case LibraryHitKind::DragBar:
        g_library.DragBegin();
        break;
    case LibraryHitKind::Tab:
        g_library_section = hit.section;
        g_library_scroll = 0U;
        if (g_library_section == LibrarySection::Bookmarks)
            RescanBookmarks();
        break;
    case LibraryHitKind::Row:
        if (g_library_section == LibrarySection::Bookmarks)
        {
            if (!g_state.fetch_in_flight && hit.rowIndex < g_state.bookmark_count)
            {
                char tmp[kUrlCap];
                StrCopyCap(tmp, kUrlCap, g_state.bookmarks[hit.rowIndex]);
                StrCopyCap(g_state.url, kUrlCap, tmp);
                g_state.url_len = StrLen(g_state.url);
                SetMode(Mode::View);
                if (g_library.mode == DockMode::Floating)
                    g_library.Dismiss();
                StartFetch(tmp);
            }
        }
        else if (g_library_section == LibrarySection::History)
        {
            // A page that lands adds the top row and moves the others down. A
            // press that comes at that moment was aimed at the row before it.
            const bool rows_just_moved =
                duetos::arch::TimerTicks() - g_history_moved_tick <= duetos::drivers::video::WindowDoubleClickTicks();
            const u32 histIdx = LibraryHistoryItemIndex(hit.rowIndex, g_state.history_count);
            if (!g_state.fetch_in_flight && !rows_just_moved && histIdx < g_state.history_count)
            {
                char tmp[kUrlCap];
                StrCopyCap(tmp, kUrlCap, g_state.history[histIdx]);
                StrCopyCap(g_state.url, kUrlCap, tmp);
                g_state.url_len = StrLen(g_state.url);
                SetMode(Mode::View);
                if (g_library.mode == DockMode::Floating)
                    g_library.Dismiss();
                StartFetch(tmp);
            }
        }
        else if (g_library_section == LibrarySection::Downloads && hit.rowIndex < g_downloads.count)
        {
            const DownloadEntry& dl = g_downloads.entries[hit.rowIndex];
            char sizeStr[20];
            FormatDownloadBytes(dl.bytes, sizeStr, sizeof(sizeStr));
            NoticeSet("Saved: ");
            StrAppend(g_notice, kStatusCap, dl.filename);
            StrAppend(g_notice, kStatusCap, " (");
            StrAppend(g_notice, kStatusCap, sizeStr);
            StrAppend(g_notice, kStatusCap, ")");
        }
        break;
    default:
        break;
    }
    return true;
}

void DrawFn(u32 cx, u32 cy, u32 cw, u32 ch, void* /*cookie*/)
{
    const auto& th = ThemeCurrent();
    const auto pal = ActiveBrowserPalette();
    const u32 bg = th.role_client[static_cast<u32>(ThemeRole::Browser)];
    const u32 fg = pal.light ? pal.ink : th.console_fg;
    const u32 dim = pal.light ? pal.ink_mute : th.banner_fg;
    FramebufferFillRect(cx, cy, cw, ch, bg);

    // Shell redesign chrome: the tab strip + the unified toolbar
    // (Omnibox pill + ✦ Ask + ▤ Library + ⋮) dynamically follow Aurora
    // Dark and Aurora Light themes via ActiveBrowserPalette().
    RefreshUrlBarText();
    DrawTabStrip(cx, cy, cw);
    DrawToolbar(cx, cy + kTabStripH, cw);
    RebindBrowserBounds(cx, cy + kTabStripH, cw, (ch > kTabStripH) ? ch - kTabStripH : 0U);

    // Privileged-Origin armed: the full-width crimson warning ribbon sits
    // directly under the toolbar. Drawn by chrome — the page can never
    // suppress it. PrivRibbonH() == kPrivRibbonH while armed, else 0.
    const u32 ribbon_y = cy + kTabStripH + kToolbarH + kUrlBarH + kStatusRowH;
    if (PrivShouldRenderArmed())
        DrawPrivRibbon(cx, ribbon_y, cw);

    // Body / modal-list paint area starts BELOW the tab strip + toolbar band
    // (+ the armed ribbon band when present). Compute the reflowed content rect
    // after subtracting any docked Assistant / Library strips.
    const u32 top_band = kTabStripH + kToolbarH + kUrlBarH + kStatusRowH + PrivRibbonH();
    const Rect body{cx, cy + top_band, cw, (ch > top_band) ? ch - top_band : 0U};
    const Rect contentRect = DockSurface::ReflowContentRect(body, g_assistant, g_library);

    // The lists come first: they take keys and clicks while a page loads too
    // (F5 with a list open), so they must be what the user sees.
    if (g_state.mode == Mode::History)
    {
        DrawList(contentRect, "HISTORY (Enter:load Esc:back):", g_state.history, g_state.history_count, fg, dim, bg);
    }
    else if (g_state.mode == Mode::Bookmarks)
    {
        DrawList(contentRect, "BOOKMARKS (Enter:load X:remove Esc:back):", g_state.bookmarks, g_state.bookmark_count,
                 fg, dim, bg);
    }
    else if (g_state.fetch_in_flight)
    {
        const u32 text_right = contentRect.x + contentRect.w;
        const u32 text_bottom = contentRect.y + contentRect.h;
        DrawTextFit(contentRect.x + 4, contentRect.y + 4, "Fetching... please wait.", text_right, text_bottom, dim, bg);
        // What the load is doing, or what waits for it to end (Enter or
        // Ctrl+T during a load).
        DrawTextFit(contentRect.x + 4, contentRect.y + 22, g_state.status, text_right, text_bottom, dim, bg);
    }
    else if (ShowStartPage())
    {
        DrawStartPage(contentRect);
    }
    else
    {
        DrawBody(contentRect.x, contentRect.y, contentRect.w, contentRect.h, fg, bg);
    }
    DrawNotice(contentRect, fg, bg);

    // Dockable surfaces overlay/dock within `body`.
    if (g_assistant.mode != DockMode::Hidden)
    {
        DrawDockSnapGhost(g_assistant, body, pal);
        AssistantLinkItem assistLinks[kAssistantMaxPageLinks];
        const AssistantPageContext assistCtx = BuildAssistantPageContext(assistLinks, kAssistantMaxPageLinks);
        PaintAssistantDockSurface(g_assistant, g_assist_session, assistCtx, body, pal,
                                  g_state.mode == Mode::AssistantEdit, g_hover_assistant);
    }
    DrawLibrarySurface(body, pal);

    // Privileged-Origin armed: a crimson border around the content frame —
    // a second unspoofable cue. Drawn after the content so it sits on top.
    if (PrivShouldRenderArmed() && body.w > 4U && body.h > 4U)
    {
        FramebufferFillRect(body.x, body.y, body.w, 2U, pal.accent_danger);
        FramebufferFillRect(body.x, body.y + body.h - 2U, body.w, 2U, pal.accent_danger);
        FramebufferFillRect(body.x, body.y, 2U, body.h, pal.accent_danger);
        FramebufferFillRect(body.x + body.w - 2U, body.y, 2U, body.h, pal.accent_danger);
    }

    // Reconfirm dialog (chrome-drawn, chrome-handled) sits on top of
    // everything — the page can neither suppress nor satisfy it.
    DrawPrivConfirm(body);
}

bool BrowserClientRect(u32* cx, u32* cy, u32* cw, u32* ch)
{
    if (g_state.handle == kWindowInvalid)
        return false;
    u32 x = 0, y = 0, w = 0, h = 0;
    if (!duetos::drivers::video::WindowGetClientRect(g_state.handle, &x, &y, &w, &h))
        return false;
    if (w == 0 || h == 0)
        return false;
    if (cx != nullptr)
        *cx = x;
    if (cy != nullptr)
        *cy = y;
    if (cw != nullptr)
        *cw = w;
    if (ch != nullptr)
        *ch = h;
    return true;
}

void EnsureActiveTabVisible()
{
    u32 cx = 0, cy = 0, cw = 0, ch = 0;
    if (!BrowserClientRect(&cx, &cy, &cw, &ch))
        return;
    const Rect strip{cx, cy, cw, kTabStripH};
    g_tabs.EnsureVisible(g_tabs.active, strip);
}

TabAccent AccentForUrl(const char* url)
{
    if (url == nullptr || url[0] == '\0')
        return TabAccent::Native;
    if (StrEqI(url, "duet://welcome"))
        return TabAccent::Doc;
    const u32 len = StrLen(url);
    if (len >= 3U && url[len - 3U] == '.' && (url[len - 2U] == 'm' || url[len - 2U] == 'M') &&
        (url[len - 1U] == 'd' || url[len - 1U] == 'D'))
        return TabAccent::Doc;
    if (len >= 4U && url[len - 4U] == '.' && (url[len - 3U] == 't' || url[len - 3U] == 'T') &&
        (url[len - 2U] == 'x' || url[len - 2U] == 'X') && (url[len - 1U] == 't' || url[len - 1U] == 'T'))
        return TabAccent::Doc;
    return TabAccent::Native;
}

void DeriveTabTitleFromUrl(const char* url, char* out, u32 cap)
{
    if (out == nullptr || cap == 0)
        return;
    if (url == nullptr || url[0] == '\0')
    {
        StrCopyCap(out, cap, "New Tab");
        return;
    }
    if (StrEqI(url, "duet://welcome"))
    {
        StrCopyCap(out, cap, "Welcome to DuetOS");
        return;
    }
    const auto p = ParseUrl(url);
    if (p.ok && p.host[0] != '\0')
    {
        StrCopyCap(out, cap, p.host);
        return;
    }
    StrCopyCap(out, cap, url);
}

void SyncActiveTabFromState(const char* title_override)
{
    if (g_tabs.count == 0 || g_tabs.active >= g_tabs.count)
        return;
    // The tab's own address, not the bar: the user may be typing there.
    char address[kUrlCap];
    StrCopyCap(address, sizeof(address), ActiveTabAddress());
    char title[kTabTitleCap];
    if (title_override != nullptr && title_override[0] != '\0')
        StrCopyCap(title, sizeof(title), title_override);
    else if (address[0] != '\0')
        DeriveTabTitleFromUrl(address, title, sizeof(title));
    else
        StrCopyCap(title, sizeof(title), "DuetOS - Home");
    g_tabs.SetTabMeta(g_tabs.active, address, title, AccentForUrl(address));
    g_tabs.tabs[g_tabs.active].scrollY = g_state.scroll_y;
    g_tabs.tabs[g_tabs.active].live = true;
}

void RenderWelcomePage()
{
    // duet://welcome is never the privileged origin; always disarm so an armed
    // tab cannot leak privilege or crimson chrome into the local welcome page.
    if (g_priv.IsArmed())
    {
        g_priv.OnNavigation(false);
        PrivBindingTeardownCurrent();
    }
    g_priv_confirm = false;

    static const char kDemoHtml[] =
        "<html><head><title>Welcome to DuetOS</title><style>"
        "body { background:#eef2f8; color:#1a2330; margin:16px; }"
        "h1 { color:#15507a; }"
        ".card { background:#ffffff; border:2px solid #15507a; padding:10px; margin:10px 0; }"
        ".ok { color:#1f8a4c; font-weight:bold; }"
        "a { color:#15507a; }"
        "</style></head><body>"
        "<h1>Welcome to DuetOS</h1>"
        "<p>This page is rendered by the in-kernel web engine: HTML parse, CSS "
        "cascade, JavaScript, layout and paint &mdash; no external browser.</p>"
        "<div class=\"card\">"
        "<p class=\"ok\" id=\"js\">(script did not run)</p>"
        "<ul>"
        "<li>CSS selectors with backtracking combinators</li>"
        "<li>JS try / catch / finally and the dotAll regexp flag</li>"
        "<li>addEventListener capture phase &amp; once option</li>"
        "</ul>"
        "<p><a href=\"http://example.com/\">A sample link</a></p>"
        "</div>"
        "<script>document.getElementById('js').textContent = "
        "'JavaScript executed at render time';</script>"
        "</body></html>";

    g_pages.SetUrl(ActiveTabHandleId(), "duet://welcome");
    g_queued_nav[0] = '\0';
    g_notice[0] = '\0';
    SetMode(Mode::View);
    StrCopyCap(g_state.url, sizeof(g_state.url), "duet://welcome");
    g_state.url_len = StrLen(g_state.url);
    g_state.last_fetch_failed = false;
    StatusSet("Welcome to DuetOS  -  rendered by the in-kernel web engine");

    duetos::u32 cx = 0, cy = 0, cw = 0, ch = 0;
    duetos::u32 vw = 640;
    if (BrowserClientRect(&cx, &cy, &cw, &ch))
    {
        const duetos::u32 sbw = duetos::drivers::video::kScrollbarWidth;
        vw = (cw > sbw) ? cw - sbw : cw;
    }

    (void)g_pages.SetSource(ActiveTabHandleId(), kDemoHtml, StrLen(kDemoHtml), 0u);
    RenderPage(kDemoHtml, StrLen(kDemoHtml), "duet://welcome", vw, ImagePrewarm::Queue);
    SyncActiveTabFromState("Welcome to DuetOS");
}

// Drop the rendered page so the start page shows (a fresh / blank tab).
void ShowBlankTab()
{
    // A blank tab is NOT the privileged origin — leaving a page this way
    // (new tab / tab-select fallback) must auto-disarm just like a fetch
    // navigation does (the start page must never inherit armed privilege).
    if (g_priv.IsArmed())
    {
        g_priv.OnNavigation(false);
        PrivBindingTeardownCurrent();
    }
    g_priv_confirm = false; // it asked about the page that is being left
    g_queued_nav[0] = '\0';
    g_notice[0] = '\0';
    SetMode(Mode::View);
    g_state.last_fetch_failed = false;
    g_state.render_ready = false;
    g_state.render_dl = nullptr;
    g_state.render_total_h = 0;
    g_state.page_ctx = nullptr;
    g_state.page_doc = nullptr;
    g_state.page_redirected = false;
    g_state.page_has_spki = false;
    g_state.page_leaf_spki = priv::SpkiPin{};
    g_state.link_count = 0;
    g_state.focus_link = kNoLink;
    g_pages.Drop(ActiveTabHandleId());
    g_state.status[0] = '\0';
    g_state.status_code = 0;
    g_state.scroll_y = 0;
    g_state.url[0] = '\0';
    g_state.url_len = 0;
    duetos::web::JsDomContextDestroyForTab(ActiveTabHandleId());
    if (g_tabs.count > 0 && g_tabs.active < g_tabs.count)
        g_tabs.ClearTabFavicon(g_tabs.active);
    SaveActiveTabRuntime(ActiveTabHandleId());
}

// Re-lay the page out when the live body band (window size minus chrome and
// docked panels) no longer matches the viewport the current display list was
// laid out at. Called after every dock change and from BrowserTick, so a
// window resize reaches layout too. Returns true when it re-laid the page.
bool MaybeReflowForDockChange()
{
    if (g_state.fetch_in_flight || !g_state.render_ready || g_state.page_doc == nullptr)
        return false;
    u32 cx = 0, cy = 0, cw = 0, ch = 0;
    if (!BrowserClientRect(&cx, &cy, &cw, &ch))
        return false;
    const u32 top_band = kTabStripH + kToolbarH + kUrlBarH + kStatusRowH + PrivRibbonH();
    const Rect body{cx, cy + top_band, cw, (ch > top_band) ? (ch - top_band) : 0U};
    const Rect contentRect = DockSurface::ReflowContentRect(body, g_assistant, g_library);
    const u32 sbw = duetos::drivers::video::kScrollbarWidth;
    const u32 view_w = (contentRect.w > sbw + 4u) ? (contentRect.w - sbw) : contentRect.w;
    const u32 view_h = ContentViewHeight();
    const bool width_changed = view_w != g_state.render_layout_w;
    const bool height_changed = view_h != 0u && view_h != g_state.render_layout_h;
    if (view_w == 0u || (!width_changed && !height_changed))
        return false;
    if (view_h != 0u)
        g_state.render_viewport_h = view_h;
    (void)RelayoutFromDoc(g_state.page_doc, view_w);
    SaveActiveTabRuntime(ActiveTabHandleId());
    return true;
}

void ActivateTab(u32 idx, bool save_outgoing_scroll)
{
    // Never mutate active tab selection or render state while a fetch worker
    // is in flight, preventing tab-strip / g_state / g_priv desync.
    if (g_state.fetch_in_flight)
        return;
    if (g_logout_teardown_pending)
    {
        CompleteDeferredLogoutTeardownLocked();
        return;
    }
    if (g_tabs.count == 0 || idx >= g_tabs.count)
        return;
    // Save outgoing tab's full per-tab state (URL, history, scroll offset,
    // layout display list, and JsDomContext) before switching away.
    if (save_outgoing_scroll && g_tabs.active < g_tabs.count)
    {
        g_tabs.tabs[g_tabs.active].scrollY = g_state.scroll_y;
        SaveActiveTabRuntime(g_tabs.tabs[g_tabs.active].id);
    }

    // Privilege never survives a tab switch; disarm unconditionally up front.
    if (g_priv.IsArmed())
    {
        g_priv.OnNavigation(false);
        PrivBindingTeardownCurrent();
    }
    g_priv_confirm = false;

    g_tabs.Select(idx);
    EnsureActiveTabVisible();
    g_queued_nav[0] = '\0'; // it was entered for the tab that is being left
    g_notice[0] = '\0';

    const Tab& target = g_tabs.tabs[g_tabs.active];
    // Fast path: if the target tab already has a retained render + JsDomContext,
    // restore its live state directly without re-fetching or resetting JS state.
    if (RestoreTabRuntime(target.id))
    {
        g_state.mode = Mode::View;
        MaybeReflowForDockChange();
        return;
    }

    if (target.url[0] == '\0')
    {
        g_state.history_count = 0;
        g_state.history_idx = 0;
        ShowBlankTab();
        return;
    }
    if (StrEqI(target.url, "duet://welcome"))
    {
        g_pending_restore_scroll_y = target.scrollY;
        RenderWelcomePage();
        return;
    }
    char tmp[kUrlCap];
    StrCopyCap(tmp, sizeof(tmp), target.url);
    StrCopyCap(g_state.url, sizeof(g_state.url), tmp);
    g_state.url_len = StrLen(g_state.url);
    g_state.mode = Mode::View;
    g_pending_restore_scroll_y = target.scrollY;
    g_state.history_replay = true;
    StartFetch(tmp);
}

void StartFetch(const char* url)
{
    // SameSite initiator for the worker's cookie context (D-S8): only a
    // page-initiated navigation (StartFetchFromPage) hands one over; every
    // other caller navigates browser-initiated. Consumed here, first,
    // before anything below can touch the caller's page state.
    const char* initiator_url = g_nav_initiator_pending;
    g_nav_initiator_pending = nullptr;
    if (g_state.fetch_in_flight)
        return;
    if (StrLen(url) >= kUrlCap)
    {
        NoticeSet("URL too long"); // never fetch a cut one
        return;
    }
    if (g_logout_teardown_pending)
        CompleteDeferredLogoutTeardownLocked();
    // A shell `su` / `login` since the cookie jar was bound to the session:
    // drop the previous session's cookies before this request reads them.
    (void)core::LoginDesktopFollowSession();
    StrCopyCap(g_state.fetch_initiator, kUrlCap, (initiator_url != nullptr) ? initiator_url : "");
    // Per-navigation privilege lifetime (spec §13.10): EVERY navigation
    // funnels through here (URL submit, link click, back/forward, reload,
    // history/bookmark load, tab select, start-page tile). If the target
    // leaves the privileged origin, privilege auto-disarms before the fetch
    // — privilege NEVER survives leaving the armed signed-policy origin (a
    // different policy entry counts as leaving it). A reload onto the
    // SAME privileged origin keeps the tab armed (the broker re-checks the
    // live page on each call regardless).
    const bool still_priv = UrlOnArmedOriginLexical(url);
    if (g_priv.IsArmed() && !still_priv)
    {
        g_priv.OnNavigation(false);
        ++g_priv_epoch;
        PrivBindingTeardownCurrent();
        g_priv_confirm = false;
        arch::SerialWrite("[priv] auto-disarm on navigation off privileged origin\n");
    }
    else
    {
        g_priv.OnNavigation(still_priv);
    }
    // Any navigation dismisses an open "arm?" dialog, armed tab or not: it
    // described the page being left, and its entry check at confirm time is
    // a backstop, not a reason to keep a stale prompt on screen.
    g_priv_confirm = false;
    g_state.page_redirected = false;
    g_state.page_has_spki = false;
    g_state.page_leaf_spki = priv::SpkiPin{};
    StrCopyCap(g_state.url, kUrlCap, url);
    g_state.url_len = StrLen(g_state.url);
    // From here on the tab is on `url`: its record says so before the worker
    // has run, a navigation that starts ends an address-bar edit (Back,
    // Forward and Reload reach this point with the bar still focused), and it
    // replaces an address that was waiting for the previous load.
    g_pages.SetUrl(ActiveTabHandleId(), url);
    if (g_state.mode == Mode::UrlEdit)
        SetMode(Mode::View);
    g_queued_nav[0] = '\0';
    g_notice[0] = '\0';
    SyncActiveTabFromState(nullptr);
    StrCopyCap(g_state.fetch_url, kUrlCap, url);
    // Callers hold CompositorLock (keyboard / mouse / double-click handlers),
    // so this check-then-set cannot interleave with another StartFetch,
    // KickImageFetch, or a worker's ReleaseFetchInFlight. The navigation
    // cancels the previous page's image loads (they publish nothing now).
    ImageFetchCancelLocked();
    g_state.stop_requested = false;
    g_fetch_epoch = g_reset_epoch;
    g_fetch_start_seq = FetchCancelSeq();
    g_state.fetch_in_flight = true;
    if (!sched::SchedCreate(FetchWorker, g_state.fetch_url, "browser-fetch").created)
    {
        // No worker will run. The tab is on `url` already and the old page's
        // source is gone, so the old page must not stay painted (or keep
        // running scripts) under the new address: this is a failed load of
        // `url`, which the error page names and Reload retries. The worker
        // would have cleared history_replay; nothing else will.
        g_state.fetch_in_flight = false;
        g_state.history_replay = false;
        g_state.last_fetch_failed = true;
        g_state.render_ready = false;
        g_state.render_dl = nullptr;
        g_state.page_ctx = nullptr;
        g_state.page_doc = nullptr;
        g_state.link_count = 0;
        g_state.focus_link = kNoLink;
        duetos::web::JsDomContextDestroyForTab(ActiveTabHandleId());
        SaveActiveTabRuntime(ActiveTabHandleId());
        StatusSet("Fetch failed: could not start worker");
    }
}

// Page-initiated navigation (a followed link): StartFetch with the page at
// `initiator_url` as the SameSite initiator. Same lock contract as
// StartFetch (callers hold CompositorLock), which is what makes the
// g_nav_initiator_pending handoff race-free.
void StartFetchFromPage(const char* url, const char* initiator_url)
{
    g_nav_initiator_pending = initiator_url;
    StartFetch(url);
    g_nav_initiator_pending = nullptr;
}

// ---------------------------------------------------------------
// Link navigation: follow a hit-tested / focused link, and cycle the
// keyboard focus across the page's visible links.
// ---------------------------------------------------------------

// Follow link `idx`: its href is already absolute (BuildLinkRects resolved
// it against the page URL). Mirror the URL into the bar and StartFetch so
// the navigation pushes to history — Back/Forward then work as usual.
void FollowLink(u32 idx)
{
    if (idx >= g_state.link_count || g_state.fetch_in_flight)
        return;
    char tmp[kUrlCap];
    StrCopyCap(tmp, kUrlCap, g_state.link_rects[idx].href);
    StrCopyCap(g_state.url, kUrlCap, tmp);
    g_state.url_len = StrLen(g_state.url);
    SetMode(Mode::View);
    StartFetchFromPage(tmp, g_images.page_url);
}

// Follow a RAW (un-resolved) href, resolving it against the current
// page's URL the same way BuildLinkRects does, then mirror it into the
// URL bar and StartFetch (so history Back/Forward work). Used by the
// node-click path, where the href comes straight off a display item and
// hasn't been pre-resolved into the link table. No-op on a null/empty
// href or while a fetch is in flight.
void FollowHref(const char* raw_href)
{
    if (raw_href == nullptr || raw_href[0] == '\0' || g_state.fetch_in_flight)
        return;
    char abs[kUrlCap];
    // Resolve against the rendered page's URL (g_images.page_url is the
    // base BuildLinkRects also resolved against).
    const UrlRefStatus resolved = ResolveUrl(g_images.page_url, raw_href, abs, sizeof(abs));
    // GAP: a link into this page does not scroll to its anchor -- revisit when layout records element ids.
    if (resolved == UrlRefStatus::SamePage)
        return;
    if (resolved != UrlRefStatus::Ok)
    {
        NoticeSet(resolved == UrlRefStatus::TooLong ? "Link not opened: URL too long"
                                                    : "Link not opened: not a web address");
        return;
    }
    StrCopyCap(g_state.url, kUrlCap, abs);
    g_state.url_len = StrLen(g_state.url);
    SetMode(Mode::View);
    StartFetchFromPage(abs, g_images.page_url);
}

// Compute the content viewport height (device px) inside the body band, so
// scroll-into-view can clamp a focused link to the visible region. Mirrors
// the band math in DrawBody. Returns 0 when bounds are unavailable.
u32 ContentViewHeight()
{
    duetos::u32 cx = 0, cy = 0, cw = 0, ch = 0;
    if (!BrowserClientRect(&cx, &cy, &cw, &ch))
        return 0;
    const u32 top_band = kTabStripH + kToolbarH + kUrlBarH + kStatusRowH + PrivRibbonH();
    const Rect body{cx, cy + top_band, cw, (ch > top_band) ? (ch - top_band) : 0U};
    const Rect contentRect = DockSurface::ReflowContentRect(body, g_assistant, g_library);
    const u32 top_reserved = 2u;
    const u32 bot_reserved = kFooterH + 2u;
    if (contentRect.h < top_reserved + bot_reserved)
        return 0;
    return contentRect.h - top_reserved - bot_reserved;
}

// Scroll so the focused link's rect (document coords) is visible in the
// content viewport, clamped to the page extent.
void ScrollLinkIntoView(u32 idx)
{
    if (idx >= g_state.link_count)
        return;
    const duetos::web::Rect& r = g_state.link_rects[idx].rect;
    const u32 view_h = ContentViewHeight();
    if (view_h == 0)
        return;
    // A link in a fixed / sticky subtree stays on screen whatever the
    // scroll offset; scrolling the page to it would only move the page.
    if (g_state.link_rects[idx].scroll.pin != duetos::web::ScrollPin::Document)
        return;
    // If the link sits above the viewport, scroll up to its top; if below,
    // scroll down so its bottom is just visible.
    if (r.y < g_state.scroll_y)
    {
        g_state.scroll_y = r.y;
    }
    else if (r.y + r.h > g_state.scroll_y + static_cast<i32>(view_h))
    {
        g_state.scroll_y = (r.y + r.h) - static_cast<i32>(view_h);
    }
    if (g_state.scroll_y < 0)
        g_state.scroll_y = 0;
    i32 max_scroll = g_state.render_total_h - static_cast<i32>(view_h);
    if (max_scroll < 0)
        max_scroll = 0;
    if (g_state.scroll_y > max_scroll)
        g_state.scroll_y = max_scroll;
}

// Map a SCREEN-space click to the page's DOCUMENT coordinates, the space
// the display list + link rects live in (before the scroll offset is
// applied). The body band starts at (client_x, client_y + top_reserved);
// doc_y maps to screen via doc_y - scroll_y. Returns true and fills
// *out_doc_x / *out_doc_y only when the click lands inside the body band
// (View mode, excluding the scrollbar gutter); returns false for clicks on
// the chrome / scrollbar / outside the window. The single source of truth
// for the screen->doc transform — HitTestLink and BrowserHitTestNode both
// go through it.
bool ScreenToDoc(u32 screen_cx, u32 screen_cy, i32* out_doc_x, i32* out_doc_y)
{
    if (g_state.mode != Mode::View)
        return false;
    duetos::u32 client_x = 0, client_y = 0, client_w = 0, client_h = 0;
    if (!BrowserClientRect(&client_x, &client_y, &client_w, &client_h))
        return false;
    const u32 top_band = kTabStripH + kToolbarH + kUrlBarH + kStatusRowH + PrivRibbonH();
    const Rect body{client_x, client_y + top_band, client_w, (client_h > top_band) ? (client_h - top_band) : 0U};
    const Rect contentRect = DockSurface::ReflowContentRect(body, g_assistant, g_library);
    const u32 top_reserved = 2u;
    const u32 bot_reserved = kFooterH + 2u;
    if (contentRect.h < top_reserved + bot_reserved)
        return false;
    const u32 view_h = contentRect.h - top_reserved - bot_reserved;
    const u32 body_top = contentRect.y + top_reserved;
    const u32 sbw = duetos::drivers::video::kScrollbarWidth;
    const u32 body_right = (contentRect.w > sbw) ? contentRect.x + contentRect.w - sbw : contentRect.x + contentRect.w;

    // Click must be inside the reflowed body band (excluding the scrollbar gutter).
    if (screen_cx < contentRect.x || screen_cx >= body_right)
        return false;
    if (screen_cy < body_top || screen_cy >= body_top + view_h)
        return false;

    *out_doc_x = static_cast<i32>(screen_cx) - static_cast<i32>(contentRect.x);
    *out_doc_y = static_cast<i32>(screen_cy) - static_cast<i32>(body_top) + g_state.scroll_y;
    return true;
}

// Hit-test a screen-space click against the page's link rects. Returns the
// hit link index, or kNoLink. View mode only; clicks outside the body band
// miss. Used by the keyboard-focus path and as a fallback when the page has
// no interactive context.
u32 HitTestLink(u32 screen_cx, u32 screen_cy)
{
    if (g_state.link_count == 0)
        return kNoLink;
    i32 doc_x = 0;
    i32 doc_y = 0;
    if (!ScreenToDoc(screen_cx, screen_cy, &doc_x, &doc_y))
        return kNoLink;
    for (u32 i = 0; i < g_state.link_count; ++i)
    {
        const duetos::web::Rect& r = g_state.link_rects[i].rect;
        // Fixed / sticky links sit at rect.y + their scroll offset.
        const i32 top = r.y + duetos::web::ScrollAnchorDy(g_state.link_rects[i].scroll, g_state.scroll_y);
        if (doc_x >= r.x && doc_x < r.x + r.w && doc_y >= top && doc_y < top + r.h)
            return i;
    }
    return kNoLink;
}

// Hit-test DOCUMENT coordinates against the laid-out display list and
// return the TOPMOST element they fall on. Items are in back-to-front
// paint order, so the LAST item whose rect contains (doc_x, doc_y) and
// carries a non-null source `node` is the one on top. Sets *out_href to
// that item's raw (un-resolved) href (may be null) so the caller can
// follow a link after dispatching the click. Returns nullptr when nothing
// is hit or no page is rendered.
const duetos::web::Node* BrowserHitTestNode(i32 doc_x, i32 doc_y, const char** out_href)
{
    if (out_href != nullptr)
        *out_href = nullptr;
    if (g_state.render_dl == nullptr)
        return nullptr;
    const duetos::web::DisplayList& dl = *g_state.render_dl;
    const duetos::web::Node* hit = nullptr;
    const char* hit_href = nullptr;
    for (u32 i = 0; i < dl.count; ++i)
    {
        const auto& it = dl.items[i];
        if (it.node == nullptr)
            continue;
        if (it.rect.w <= 0 || it.rect.h <= 0)
            continue;
        // Fixed / sticky items sit at rect.y + their scroll offset.
        const i32 top = it.rect.y + duetos::web::ScrollAnchorDy(it.scroll, g_state.scroll_y);
        if (doc_x >= it.rect.x && doc_x < it.rect.x + it.rect.w && doc_y >= top && doc_y < top + it.rect.h)
        {
            // Keep the last (top-most) match.
            hit = it.node;
            hit_href = it.href;
        }
    }
    if (hit != nullptr && out_href != nullptr)
        *out_href = hit_href;
    return hit;
}

// Move the keyboard link focus forward (`forward`=true) or backward across
// the page's links, wrapping at the ends, and scroll the new target into
// view. No-op when the page has no links.
void FocusCycleLink(bool forward)
{
    if (g_state.link_count == 0)
    {
        g_state.focus_link = kNoLink;
        return;
    }
    if (g_state.focus_link == kNoLink)
    {
        g_state.focus_link = forward ? 0 : (g_state.link_count - 1);
    }
    else if (forward)
    {
        g_state.focus_link = (g_state.focus_link + 1) % g_state.link_count;
    }
    else
    {
        g_state.focus_link = (g_state.focus_link == 0) ? (g_state.link_count - 1) : (g_state.focus_link - 1);
    }
    ScrollLinkIntoView(g_state.focus_link);
}

void Reload()
{
    if (g_state.fetch_in_flight)
        return;
    // A load that failed or was stopped never reached the history. Its address
    // is the tab's own, so R / F5 / the reload button retry that one instead
    // of the page before it; it joins the history when it lands.
    const char* address = ActiveTabAddress();
    const bool in_history = g_state.history_idx != 0 && StrEqI(g_state.history[g_state.history_idx - 1], address);
    if (g_state.last_fetch_failed && address[0] != '\0' && !in_history)
    {
        char retry[kUrlCap];
        StrCopyCap(retry, kUrlCap, address);
        StartFetch(retry);
        return;
    }
    if (g_state.history_idx == 0)
        return;
    char tmp[kUrlCap];
    StrCopyCap(tmp, kUrlCap, g_state.history[g_state.history_idx - 1]);
    g_state.history_replay = true;
    StartFetch(tmp);
}

void NavigateBackForward(bool forward)
{
    if (g_state.fetch_in_flight)
        return;
    if (forward)
    {
        if (g_state.history_idx >= g_state.history_count)
        {
            NoticeSet("at end of history");
            return;
        }
        const char* u = g_state.history[g_state.history_idx];
        char tmp[kUrlCap];
        StrCopyCap(tmp, kUrlCap, u);
        ++g_state.history_idx;
        StrCopyCap(g_state.url, kUrlCap, tmp);
        g_state.url_len = StrLen(g_state.url);
        g_state.history_replay = true;
        StartFetch(tmp);
    }
    else
    {
        if (g_state.history_idx < 2)
        {
            NoticeSet("at start of history");
            return;
        }
        const char* u = g_state.history[g_state.history_idx - 2];
        char tmp[kUrlCap];
        StrCopyCap(tmp, kUrlCap, u);
        --g_state.history_idx;
        StrCopyCap(g_state.url, kUrlCap, tmp);
        g_state.url_len = StrLen(g_state.url);
        g_state.history_replay = true;
        StartFetch(tmp);
    }
}

void BookmarkCurrent()
{
    // The in-RAM list is empty after a handover (BrowserResetForLogout): load
    // this user's saved list before appending, or the save would overwrite
    // it with the single new entry. The handover drops the page as well, so
    // the address is read after it.
    (void)core::LoginDesktopFollowSession();
    const char* address = ActiveTabAddress();
    if (address[0] == '\0')
    {
        NoticeSet("no URL to bookmark");
        return;
    }
    RescanBookmarks();
    if (g_state.bookmark_count >= kBookmarkCap)
    {
        NoticeSet("bookmarks full (32)");
        return;
    }
    if (BookmarkContains(address))
    {
        NoticeSet("already bookmarked");
        return;
    }
    StrCopyCap(g_state.bookmarks[g_state.bookmark_count], kUrlCap, address);
    ++g_state.bookmark_count;
    if (SaveBookmarks())
        NoticeSet("bookmarked");
}

void BookmarkRemoveSelected()
{
    if (g_state.list_selection >= g_state.bookmark_count)
        return;
    for (u32 i = g_state.list_selection + 1; i < g_state.bookmark_count; ++i)
    {
        for (u32 j = 0; j < kUrlCap; ++j)
            g_state.bookmarks[i - 1][j] = g_state.bookmarks[i][j];
    }
    --g_state.bookmark_count;
    if (g_state.list_selection >= g_state.bookmark_count && g_state.list_selection > 0)
        --g_state.list_selection;
    if (SaveBookmarks())
        NoticeSet("bookmark removed");
}

// Focus the address bar (a click on it, Ctrl+L, Tab / U, a new tab). The whole
// address is selected, so typing replaces it instead of adding to its end.
void EnterUrlEdit()
{
    SetMode(Mode::UrlEdit);
    duetos::apps::LineEdit& bar = UrlBar();
    bar.first = 0;
    bar.SelectAll();
}

// ----- Pass D click trampolines --------------------------------
// AppButton::on_click is a plain `void (*)()` so the constinit
// g_browser above captures each one by function-pointer value.
// Each one mirrors the corresponding BrowserFeedChar branch
// end-state so the chrome migration adds discoverability (a
// fresh user can click BACK / FWD / etc. instead of memorising
// the footer hint) without changing any side effects.

void ClickBack()
{
    NavigateBackForward(false);
}

void ClickForward()
{
    NavigateBackForward(true);
}

void ClickReload()
{
    // While a navigation is in flight the button is the stop X: a click ends
    // the worker's network wait and asks it to discard the response instead of
    // committing it (it checks under CompositorLock, which this handler holds).
    if (g_state.fetch_in_flight)
    {
        RequestStopLocked();
        ForgetQueuedNavigation();
        return;
    }
    Reload();
}

void ClickHistory()
{
    if (g_state.fetch_in_flight)
        return;
    SetMode(Mode::History);
    g_state.list_selection = (g_state.history_count > 0) ? g_state.history_count - 1 : 0;
}

void ClickBookmarks()
{
    if (g_state.fetch_in_flight)
        return;
    SetMode(Mode::Bookmarks);
    RescanBookmarks();
    g_state.list_selection = 0;
}

void ClickMark()
{
    if (g_state.fetch_in_flight)
        return;
    BookmarkCurrent();
}

void ClickSave()
{
    if (g_state.fetch_in_flight)
        return;
    SaveDownload();
}

void SummonAssistantPanel(const Rect& body)
{
    g_assist_session.EnsureWelcome();
    if (g_assistant.mode == DockMode::Hidden)
    {
        g_assistant.SummonWithSize(body, kAssistantFloatWidthPct, kAssistantFloatHeightPct, kAssistantFloatMinW,
                                   kAssistantFloatMinH);
    }
    SetMode(Mode::AssistantEdit);
}

// Go to an address the user chose: the built-in welcome page or a fetch.
void NavigateTo(const char* url)
{
    if (StrEqI(url, "duet://welcome"))
        RenderWelcomePage();
    else
        StartFetch(url);
}

// An address picked while another page is still loading (GoToAddress): stop
// that load and go to `target` once its worker has let go of the fetch token
// (StartQueuedNavigationLocked, from BrowserTick). One navigation at a time
// stays the rule; the bar names where the tab is going.
void QueueNavigation(const char* target)
{
    StrCopyCap(g_queued_nav, kUrlCap, target);
    RequestStopLocked();
    StrCopyCap(g_state.url, kUrlCap, target);
    g_state.url_len = StrLen(g_state.url);
    StatusSet("Stopping the page that was loading...");
}

// Give the address bar back an edit that a navigation or a new tab ended on
// its way: the text, caret and selection the user had there, and the keyboard.
void ResumeUrlEdit(const char* typed, const duetos::apps::LineEdit& was)
{
    SetMode(Mode::UrlEdit);
    StrCopyCap(g_state.url, kUrlCap, typed);
    duetos::apps::LineEdit& bar = UrlBar();
    bar.caret = was.caret;
    bar.anchor = was.anchor;
    bar.first = was.first;
    bar.Clamp();
    UrlBarCommit();
}

// Caller holds CompositorLock and no navigation owns the fetch token. Starts
// the address QueueNavigation left, if any; true when it did. Enter left the
// bar, so a bar that has the keyboard now was focused again since and what is
// in it is the user's next address: the tab goes to the queued one, the bar
// keeps its text and the keyboard (the landing leaves typed text alone too).
bool StartQueuedNavigationLocked()
{
    if (g_queued_nav[0] == '\0')
        return false;
    char target[kUrlCap];
    StrCopyCap(target, kUrlCap, g_queued_nav);
    g_queued_nav[0] = '\0';
    const bool editing = g_state.mode == Mode::UrlEdit;
    char typed[kUrlCap];
    StrCopyCap(typed, kUrlCap, g_state.url);
    const duetos::apps::LineEdit edit = UrlBar();
    NavigateTo(target);
    if (editing)
        ResumeUrlEdit(typed, edit);
    return true;
}

// Caller holds CompositorLock and no navigation owns the fetch token. Opens
// the tab BrowserNewTab was asked for during a load; true when it did. The
// bar has been that tab's since the request: text being typed there moves
// into the new tab with its caret, and an address already entered there (it
// is queued now) or a question put to the Assistant leaves the bar unfocused.
bool OpenPendingNewTabLocked()
{
    if (!g_new_tab_pending)
        return false;
    const Mode mode = g_state.mode;
    char typed[kUrlCap];
    StrCopyCap(typed, kUrlCap, g_state.url);
    const duetos::apps::LineEdit edit = UrlBar();
    // An address queued since the request was entered in the new tab's bar: it
    // goes along, where BrowserNewTab drops one that belongs to the old tab.
    char queued[kUrlCap];
    StrCopyCap(queued, kUrlCap, g_queued_nav);
    BrowserNewTab(); // clears g_new_tab_pending; the new tab's bar is empty and focused
    StrCopyCap(g_queued_nav, kUrlCap, queued);
    if (mode == Mode::UrlEdit)
        ResumeUrlEdit(typed, edit);
    else if (mode == Mode::AssistantEdit || queued[0] != '\0')
        SetMode(mode);
    return true;
}

// Go to an address the user picked, in the bar or in a list: now, or, while a
// page is loading, as soon as that load has been stopped.
void GoToAddress(const char* target)
{
    if (g_state.fetch_in_flight)
    {
        QueueNavigation(target);
        return;
    }
    // A tab asked for during a load that has ended since, before BrowserTick
    // could open it: this address was typed for that tab.
    (void)OpenPendingNewTabLocked();
    NavigateTo(target);
}

// Enter in the address bar: navigate, search, or ask the Assistant.
void SubmitUrlBar()
{
    char typed[kUrlCap];
    StrCopyCap(typed, kUrlCap, g_state.url);
    if (typed[0] == '\0')
    {
        SetMode(Mode::View); // nothing to go to: the page's address comes back
        return;
    }
    if (!StrEqI(typed, "duet://welcome") && OmniboxShouldRouteToAssistant(typed))
    {
        char askQuery[kAssistantInputMax] = {};
        StrCopyCap(askQuery, sizeof(askQuery), typed);
        SetMode(Mode::View); // the bar shows the tab's address again
        u32 bcx = 0, bcy = 0, bcw = 0, bch = 0;
        Rect body{0U, 0U, 800U, 500U};
        if (BrowserClientRect(&bcx, &bcy, &bcw, &bch))
        {
            const u32 top_band = kTabStripH + kToolbarH + kUrlBarH + kStatusRowH + PrivRibbonH();
            body = Rect{bcx, bcy + top_band, bcw, (bch > top_band) ? (bch - top_band) : 0U};
        }
        SummonAssistantPanel(body);
        SubmitAssistantAction(askQuery);
        return;
    }
    // Omnibox routing: a URL/host (explicit scheme, dotted host,
    // localhost, IP) navigates as typed; anything else (a bare word
    // or a multi-word phrase) becomes a search query instead of
    // being mis-fetched as a hostname -> DNS-fail -> blank page.
    char target[kUrlCap];
    if (StrEqI(typed, "duet://welcome"))
    {
        StrCopyCap(target, kUrlCap, typed);
    }
    else if (OmniboxLooksLikeUrl(typed))
    {
        // A typed bare host defaults to HTTPS (no cleartext first hop).
        // ParseUrl's own http default is left for internal callers
        // (redirect / relative resolution).
        if (!OmniboxNormalizeUrl(typed, target, kUrlCap))
        {
            NoticeSet("URL too long"); // the text stays in the bar to be shortened
            return;
        }
    }
    else if (!OmniboxBuildSearchUrl(typed, target, kUrlCap))
    {
        NoticeSet("Search text too long");
        return;
    }
    SetMode(Mode::View);
    GoToAddress(target);
}

// Esc in the address bar: leave it, which puts the tab's address back
// (SetMode). A page that is still loading is stopped too (same as the
// toolbar's X), and an address waiting for that load is forgotten. So is a
// new tab that was waiting for it: until it opens, this bar is all of it.
void CancelUrlBar()
{
    SetMode(Mode::View);
    if (g_state.fetch_in_flight)
        RequestStopLocked();
    ForgetQueuedNavigation();
}

// Ctrl+C / Ctrl+X in the address bar. With nothing selected the clipboard is
// left as it was.
void UrlBarCopy(bool cut)
{
    duetos::apps::LineEdit& bar = UrlBar();
    char clip[kUrlCap];
    if (bar.CopySelection(clip, sizeof(clip)) == 0)
        return;
    // Not Local (OD-25): the address can come from a link, a redirect, a
    // remote session's typing or a pasted remote clipboard.
    duetos::drivers::video::WindowClipboardSetTextUntrusted(clip);
    if (cut)
    {
        bar.DeleteSelection();
        UrlBarCommit();
    }
}

// Ctrl+V in the address bar: the clipboard's printable ASCII, cut to the room
// left in the bar (LineEdit::InsertText), replaces the selection.
void UrlBarPaste()
{
    char clip[kUrlCap];
    const u32 n = duetos::drivers::video::WindowClipboardGetText(clip, sizeof(clip));
    duetos::apps::LineEdit& bar = UrlBar();
    bar.InsertText(clip, n);
    UrlBarCommit();
}

// Off-compositor worker thread for RemoteLlm queries so DNS/TLS never blocks
// the compositor lock. Remote replies are strictly passive text — they NEVER
// trigger browser navigation ("navigate:<url>" is local-heuristic-only).
constexpr u32 kAssistRemotePromptCap = 1024U; // question first, then the opted-in page block

struct AssistantJob
{
    char remotePrompt[kAssistRemotePromptCap];
    u32 epoch;
};

void AssistantWorker(void* arg_v)
{
    AssistantJob* job = static_cast<AssistantJob*>(arg_v);
    char reply[kAssistantMsgTextCap] = {};
    const bool usedRemote = AssistantRemoteQuery(job->remotePrompt, reply, sizeof(reply));
    duetos::drivers::video::CompositorLock();
    if (FetchEpochCurrentLocked(job->epoch))
    {
        // nullptr: the session shows the on-device answer it prepared at submit.
        g_assist_session.CommitRemoteReply(usedRemote ? reply : nullptr, usedRemote);
        g_state.assistant_in_flight = false;
    }
    else
    {
        duetos::crypto::VolatileZero(reply, sizeof(reply));
    }
    duetos::drivers::video::CompositorUnlock();
    duetos::crypto::VolatileZero(job, sizeof(*job));
    mm::KFree(job);
    sched::SchedExit();
}

void SubmitAssistantAction(const char* promptOrNull)
{
    if (g_state.assistant_in_flight || g_assist_session.inFlight)
        return;

    AssistantLinkItem links[kAssistantMaxPageLinks];
    const AssistantPageContext ctx = BuildAssistantPageContext(links, kAssistantMaxPageLinks);

    char navUrl[kUrlCap] = {};
    char remotePrompt[kAssistRemotePromptCap] = {};
    const AssistantSubmitKind kind =
        (promptOrNull != nullptr)
            ? g_assist_session.SubmitPrompt(promptOrNull, ctx, navUrl, sizeof(navUrl), remotePrompt,
                                            sizeof(remotePrompt))
            : g_assist_session.SubmitCurrentInput(ctx, navUrl, sizeof(navUrl), remotePrompt, sizeof(remotePrompt));

    if (kind == AssistantSubmitKind::Navigate)
    {
        if (g_state.fetch_in_flight)
        {
            g_assist_session.AppendMessage(AssistantMsgRole::AssistantLocal,
                                           "A page load is already in progress. Wait or click Stop first.");
            return;
        }
        if (StrEqI(navUrl, "duet://welcome"))
        {
            if (g_assistant.mode == DockMode::Floating)
                g_assistant.Dismiss();
            RenderWelcomePage();
            return;
        }
        char norm[kUrlCap] = {};
        if (!OmniboxNormalizeUrl(navUrl, norm, sizeof(norm)))
        {
            g_assist_session.AppendMessage(AssistantMsgRole::AssistantLocal, "Error: target URL is too long.");
            return;
        }
        StrCopyCap(g_state.url, kUrlCap, norm);
        g_state.url_len = StrLen(g_state.url);
        SetMode(Mode::View);
        if (g_assistant.mode == DockMode::Floating)
            g_assistant.Dismiss();
        StartFetch(norm);
        return;
    }

    if (kind == AssistantSubmitKind::DispatchRemote)
    {
        AssistantJob* job = static_cast<AssistantJob*>(mm::KMalloc(sizeof(AssistantJob)));
        if (job == nullptr)
        {
            g_assist_session.CommitRemoteReply("Error: out of memory starting assistant task.", false);
            return;
        }
        StrCopyCap(job->remotePrompt, sizeof(job->remotePrompt), remotePrompt);
        job->epoch = g_reset_epoch;
        g_state.assistant_in_flight = true;
        if (sched::SchedCreate(AssistantWorker, job, "browser-assist") == nullptr)
        {
            g_state.assistant_in_flight = false;
            duetos::crypto::VolatileZero(job, sizeof(*job));
            mm::KFree(job);
            g_assist_session.CommitRemoteReply("Error: failed to start assistant task.", false);
        }
    }
}

// Per-char input for the Assistant dock query line (Phase 2b interactive input).
// Enter runs either the asynchronous RemoteLlm worker (passive reply only) or
// the local heuristic backend (where a "navigate:<url>" intent drives the
// browser to that URL).
void HandleAssistantEditChar(char c)
{
    const u8 uc = static_cast<u8>(c);
    if (uc == 0x1B) // Esc — unfocus (and close if floating)
    {
        SetMode(Mode::View);
        if (g_assistant.mode == DockMode::Floating)
            g_assistant.Dismiss();
        return;
    }
    if (uc == 0x0A) // Enter — submit current input
    {
        SubmitAssistantAction(nullptr);
        return;
    }
    (void)g_assist_session.FeedChar(c);
}

// Set while BrowserFeedKey hands a key on that the page has been offered:
// Esc, Enter and characters go through BrowserFeedChar, which routes again.
constinit bool g_page_had_key = false;

// Whether the active page has the keyboard and a listener for it. Not while a
// worker replaces the page, a logout waits to drop it, or the privileged-page
// dialog asks about it.
bool PageHearsKeys()
{
    return !g_page_had_key && g_state.mode == Mode::View && !g_state.fetch_in_flight && !g_logout_teardown_pending &&
           !g_priv_confirm && g_state.page_ctx != nullptr && g_state.page_doc != nullptr &&
           duetos::web::JsDomContextHasListener(g_state.page_ctx, "keydown");
}

// Run the page's keydown listeners for one key press. True when nothing else
// may act on the key: a listener called preventDefault(), or the page went
// away. Same rules as the click path in BrowserMouseInput: CompositorLock is
// held and no fetch worker runs (PageHearsKeys).
// GAP: keydown only (no keyup or keypress: applications are handed presses),
// and always at <body>, not at a focused link -- revisit with page focus.
bool DispatchKeyToPage(u16 keycode, u8 modifiers)
{
    using namespace duetos::drivers::input;
    const PageKey key = PageKeyOf(keycode);
    if (key.key[0] == '\0')
        return false;
    duetos::web::JsDomKeyInfo info;
    info.code = key.code;
    info.ctrl = (modifiers & kKeyModCtrl) != 0;
    // A character arrives without modifiers (BrowserFeedChar).
    info.shift = (modifiers & kKeyModShift) != 0 || key.shifted;
    info.alt = (modifiers & kKeyModAlt) != 0;
    info.meta = (modifiers & kKeyModMeta) != 0;
    const bool prevented =
        duetos::web::JsDomContextDispatchKey(g_state.page_ctx, nullptr, "keydown", key.key, key.keyCode, info);
    if (g_logout_teardown_pending)
    {
        CompleteDeferredLogoutTeardownLocked();
        return true;
    }
    if (g_state.page_ctx == nullptr)
        return true;
    if (duetos::web::JsDomContextConsumeDirty(g_state.page_ctx))
    {
        (void)RelayoutFromDoc(g_state.page_doc, g_state.render_viewport_w);
        SaveActiveTabRuntime(ActiveTabHandleId());
    }
    return prevented;
}

// What the key router (apps/browser/key_route.h) needs to know about the
// browser right now.
BrowserKeyState CurrentKeyState()
{
    BrowserKeyState s;
    s.barFocused = g_state.mode == Mode::UrlEdit;
    s.assistantFocused = g_state.mode == Mode::AssistantEdit;
    s.listMode = g_state.mode == Mode::History || g_state.mode == Mode::Bookmarks;
    s.startPage = g_state.mode == Mode::View && ShowStartPage();
    s.loading = g_state.fetch_in_flight;
    s.pageListens = PageHearsKeys();
    return s;
}

// Carry out a routed key. False for BrowserKeyRoute::Legacy, and for a key the
// page heard and left alone: the caller's older per-mode code handles it.
bool RunKeyRoute(BrowserKeyRoute route, u16 keycode, u8 modifiers)
{
    using namespace duetos::drivers::input;
    const bool shift = (modifiers & kKeyModShift) != 0;
    switch (route)
    {
    case BrowserKeyRoute::Legacy:
        return false;
    case BrowserKeyRoute::BarFocusType:
        EnterUrlEdit();
        [[fallthrough]];
    case BrowserKeyRoute::BarEdit:
    {
        duetos::apps::LineEdit& bar = UrlBar();
        if (keycode == kKeyArrowLeft)
            bar.MoveLeft(shift);
        else if (keycode == kKeyArrowRight)
            bar.MoveRight(shift);
        else if (keycode == kKeyHome)
            bar.MoveHome(shift);
        else if (keycode == kKeyEnd)
            bar.MoveEnd(shift);
        else if (keycode == kKeyDelete)
            bar.DeleteForward();
        else if (keycode == kKeyBackspace)
            bar.Backspace();
        else
            bar.Insert(static_cast<char>(keycode));
        UrlBarCommit();
        return true;
    }
    case BrowserKeyRoute::BarSubmit:
        SubmitUrlBar();
        return true;
    case BrowserKeyRoute::BarCancel:
        CancelUrlBar();
        return true;
    case BrowserKeyRoute::BarSelectAll:
        UrlBar().SelectAll();
        return true;
    case BrowserKeyRoute::BarCopy:
        UrlBarCopy(/*cut=*/false);
        return true;
    case BrowserKeyRoute::BarCut:
        UrlBarCopy(/*cut=*/true);
        return true;
    case BrowserKeyRoute::BarPaste:
        UrlBarPaste();
        return true;
    case BrowserKeyRoute::CopyPageUrl:
        // The tab's address, marked like every copy the browser makes (UrlBarCopy).
        if (ActiveTabAddress()[0] != '\0')
            duetos::drivers::video::WindowClipboardSetTextUntrusted(ActiveTabAddress());
        return true;
    case BrowserKeyRoute::AssistantPaste:
    {
        // GAP: the Assistant's question line has no caret or selection, so a
        // paste appends and Ctrl+A / C / X do nothing there - revisit when it
        // moves onto apps/text_edit_core.h.
        char clip[kAssistantInputMax];
        const u32 n = duetos::drivers::video::WindowClipboardGetText(clip, sizeof(clip));
        for (u32 i = 0; i < n; ++i)
        {
            if (duetos::apps::LineEdit::IsPrintable(clip[i]))
                (void)g_assist_session.FeedChar(clip[i]);
        }
        return true;
    }
    case BrowserKeyRoute::StopLoad:
        // Same request as the toolbar's stop X (ClickReload).
        RequestStopLocked();
        ForgetQueuedNavigation();
        return true;
    case BrowserKeyRoute::Page:
        return DispatchKeyToPage(keycode, modifiers);
    case BrowserKeyRoute::Swallow:
        return true;
    }
    return false;
}

// ---------------------------------------------------------------
// Self-test loopback transport.
//
// Hands the HTTP engine a canned byte stream and swallows the
// request it writes. A queue of responses lets a redirect chain
// run without a socket — the FIRST response is the injected
// transport, each subsequent hop is served by SelfTestRedirect.
// ---------------------------------------------------------------

struct CannedResp
{
    const char* data;
    u32 len;
    u32 pos;
};

i64 CannedRespRead(void* ctx, u8* buf, u32 len)
{
    auto* c = static_cast<CannedResp*>(ctx);
    if (c->pos >= c->len)
        return 0; // EOF
    const u32 avail = c->len - c->pos;
    const u32 take = (len < avail) ? len : avail;
    for (u32 i = 0; i < take; ++i)
        buf[i] = static_cast<u8>(c->data[c->pos + i]);
    c->pos += take;
    return static_cast<i64>(take);
}

// Swallow the request bytes. The default transports point write at
// the CannedResp itself, so this MUST NOT dereference ctx — it just
// acknowledges the bytes. (Test B captures the request through a
// separate combined-ctx lambda that writes into a real char buffer.)
i64 CannedRespWrite(void* /*ctx*/, const u8* /*buf*/, u32 len)
{
    return static_cast<i64>(len);
}

// Capture variant: append the request bytes into a char buffer ctx.
// Used by test B (request bytes -> req_capture) to assert the Cookie
// header was emitted on the second fetch.
i64 CannedRespCaptureWrite(char* cap, const u8* buf, u32 len)
{
    if (cap != nullptr)
    {
        u32 n = StrLen(cap);
        for (u32 i = 0; i < len && n + 1 < 2048; ++i)
            cap[n++] = static_cast<char>(buf[i]);
        cap[n] = '\0';
    }
    return static_cast<i64>(len);
}

// Self-test helper: FetchUrl `url` with SameSite context `site` over the
// canned response `resp`, capturing the request bytes into `req` (2048 B,
// NUL-terminated). True iff the fetch returned 200.
bool SelfTestCaptureFetch(const char* url, const FetchSite& site, const char* resp, char* req)
{
    struct Combined
    {
        CannedResp* resp;
        char* cap;
    };
    CannedResp canned{resp, StrLen(resp), 0};
    req[0] = '\0';
    Combined combined{&canned, req};
    net::http::HttpTransport t{};
    t.read = [](void* ctx, u8* buf, u32 len) -> i64
    { return CannedRespRead(static_cast<Combined*>(ctx)->resp, buf, len); };
    t.write = [](void* ctx, const u8* buf, u32 len) -> i64
    { return CannedRespCaptureWrite(static_cast<Combined*>(ctx)->cap, buf, len); };
    t.ctx = &combined;
    u8 raw[64];
    u32 got = 0;
    u16 code = 0;
    bool trunc = false;
    return FetchUrl(url, site, raw, sizeof(raw), &got, &code, &trunc, &t) == FetchStatus::Ok && code == 200;
}

struct SelfTestRedirectHarness
{
    const char* responses[4];
    CannedResp canned[4];
    u32 next;
    // When non-null (2048 B, NUL-terminated by the caller), every redirect
    // hop's request bytes are appended here.
    char* capture;
};

bool SelfTestRedirect(bool /*https*/, const char* /*host*/, u16 /*port*/, net::http::HttpTransport* out, void* ctx)
{
    auto* h = static_cast<SelfTestRedirectHarness*>(ctx);
    if (h->next >= 4 || h->responses[h->next] == nullptr)
        return false;
    const u32 i = h->next++;
    h->canned[i].data = h->responses[i];
    h->canned[i].len = StrLen(h->responses[i]);
    h->canned[i].pos = 0;
    if (h->capture != nullptr)
    {
        // Hops run one after another, so the newest canned slot is live.
        out->read = [](void* c, u8* buf, u32 len) -> i64
        {
            auto* hh = static_cast<SelfTestRedirectHarness*>(c);
            return CannedRespRead(&hh->canned[hh->next - 1], buf, len);
        };
        out->write = [](void* c, const u8* buf, u32 len) -> i64
        { return CannedRespCaptureWrite(static_cast<SelfTestRedirectHarness*>(c)->capture, buf, len); };
        out->ctx = h;
        return true;
    }
    out->read = CannedRespRead;
    out->write = CannedRespWrite;
    out->ctx = &h->canned[i];
    return true;
}

// Reject loopback, RFC1918 private, link-local (cloud metadata), CGNAT,
// unspecified, and multicast/reserved IPv4 destinations before dialing
// RemoteLlm with a sealed bearer API key (SSRF defense).
bool IsDisallowedRemoteLlmIp(const net::Ipv4Address& ip)
{
    const u8 a = ip.octets[0];
    const u8 b = ip.octets[1];
    if (a == 0u || a == 10u || a == 127u || a >= 224u)
        return true;
    if (a == 100u && b >= 64u && b <= 127u) // 100.64.0.0/10 CGNAT
        return true;
    if (a == 169u && b == 254u) // 169.254.0.0/16 link-local / IMDS
        return true;
    if (a == 172u && b >= 16u && b <= 31u) // 172.16.0.0/12 RFC1918
        return true;
    if (a == 192u && b == 168u) // 192.168.0.0/16 RFC1918
        return true;
    return false;
}

bool BrowserRemoteLlmTransport(const RemoteLlmRequest& req, char* respBuf, u32 respCap, u32* respLen, u32* httpStatus,
                               void* /*ctx*/)
{
    if (respBuf == nullptr || respCap == 0u || respLen == nullptr || httpStatus == nullptr || req.url == nullptr ||
        req.apiKey == nullptr || req.bodyJson == nullptr)
    {
        return false;
    }
    *respLen = 0u;
    *httpStatus = 0u;

    bool https = false;
    char host[256] = {};
    u16 port = 0u;
    char path[1024] = {};
    if (!net::http::ParseUrl(req.url, &https, host, sizeof(host), &port, path, sizeof(path)) || !https ||
        port != 443u || host[0] == '\0')
    {
        return false; // RemoteLlm strictly requires HTTPS on port 443
    }
    // Deadline for the whole request; Stop and logout end it too.
    FetchGuardScope fetch_guard(kAssistantBudgetTicks, FetchCancelSeq());
    if (!fetch_guard.Armed())
        return false;

    // Resolve once and verify the destination IP is publicly routable before
    // transmitting the sealed API key; pin the resolved IP into OpenTransport
    // to eliminate DNS-rebinding TOCTOU.
    net::Ipv4Address resolved_ip{};
    if (!ResolveHost(host, &resolved_ip) || IsDisallowedRemoteLlmIp(resolved_ip))
        return false;

    char wireReq[kAssistantHttpsReqCap] = {};
    duetos::crypto::ScopeWipe wipeWire(wireReq, sizeof(wireReq));
    u32 wireLen = 0u;
    if (!AssistantBuildHttpsPostRequest(host, path, req.apiKey, req.bodyJson, req.bodyLen, wireReq, sizeof(wireReq),
                                        &wireLen))
    {
        return false;
    }

    net::http::HttpTransport transport{};
    i32 sock = -1;
    TlsState* tls = nullptr;
    if (OpenTransport(/*https=*/true, host, port, &transport, &sock, &tls, nullptr, nullptr, &resolved_ip) !=
        FetchStatus::Ok)
    {
        return false;
    }

    bool ok = true;
    u32 sent = 0u;
    while (sent < wireLen)
    {
        const i64 w = transport.write(transport.ctx, reinterpret_cast<const u8*>(wireReq + sent), wireLen - sent);
        if (w <= 0)
        {
            ok = false;
            break;
        }
        sent += static_cast<u32>(w);
    }

    // The server says nothing while the model thinks. Only from here on: a
    // handshake keeps the usual 30 s limit.
    fetch_guard.AllowSilence(kAssistantBudgetTicks);

    u32 rawGot = 0u;
    char* rawBuf = static_cast<char*>(mm::KMalloc(respCap + 1024u));
    if (ok && rawBuf != nullptr)
    {
        // Half a reply is not a reply. A whole one is taken at once: a server
        // may keep the connection open, or drop it without close_notify.
        bool whole = false;
        while (!whole && rawGot < respCap + 1024u)
        {
            const i64 r =
                transport.read(transport.ctx, reinterpret_cast<u8*>(rawBuf + rawGot), (respCap + 1024u) - rawGot);
            if (r <= 0)
            {
                whole = r == 0 && AssistantHttpReplyEnd(rawBuf, rawGot) == AssistantReplyEnd::AtClose;
                break;
            }
            rawGot += static_cast<u32>(r);
            whole = AssistantHttpReplyEnd(rawBuf, rawGot) == AssistantReplyEnd::Complete;
        }
        ok = whole && !BrowserFetchInterrupted();
    }
    else
    {
        ok = false;
    }

    CloseTransport(sock, tls);

    bool parsed = false;
    if (ok && rawGot > 0u)
    {
        const char* bodyPtr = nullptr;
        u32 bodyLen = 0u;
        if (AssistantParseHttpsResponse(rawBuf, rawGot, httpStatus, &bodyPtr, &bodyLen) && bodyPtr != nullptr)
        {
            const u32 copy = (bodyLen < respCap - 1u) ? bodyLen : (respCap - 1u);
            for (u32 i = 0u; i < copy; ++i)
                respBuf[i] = bodyPtr[i];
            respBuf[copy] = '\0';
            *respLen = copy;
            parsed = true;
        }
    }
    if (rawBuf != nullptr)
    {
        duetos::crypto::VolatileZero(rawBuf, respCap + 1024u);
        mm::KFree(rawBuf);
    }
    return parsed;
}

} // namespace

// Helpers for the privileged net.fetch executor below. The anonymous-namespace
// helpers above remain visible here for the rest of the TU, so the
// external-linkage PrivFetchExec can call them unqualified.
namespace
{

// What PrivFetchExec must find unchanged when it re-takes CompositorLock.
struct PrivFetchPark
{
    bool took_token;                       // fetch_in_flight was free and is ours to release
    u32 epoch;                             // g_priv_epoch at park time
    u32 tab_id;                            // active tab at park time
    duetos::web::JsDomContext* page_ctx;   // g_state.page_ctx at park time
    duetos::web::JsDomContext* active_ctx; // JsDomContextActive() at park time
};

// Caller holds CompositorLock. Freeze the page for the unlocked network window:
// take the fetch_in_flight token unless a navigation already owns it (a page-load
// script runs inside that navigation's RenderPage). Every page-touching path --
// clicks, keys, JS timers, navigation, tab new/close/switch, arming -- is gated
// on that token, so no other JS runs and nothing destroys the context, DOM or
// arenas the suspended script is executing in until PrivFetchUnpark.
PrivFetchPark PrivFetchParkLocked()
{
    PrivFetchPark p{};
    p.took_token = !g_state.fetch_in_flight;
    g_state.fetch_in_flight = true;
    p.epoch = g_priv_epoch;
    p.tab_id = ActiveTabHandleId();
    p.page_ctx = g_state.page_ctx;
    p.active_ctx = duetos::web::JsDomContextActive();
    return p;
}

// Caller holds CompositorLock again. Release the token if it was ours, then
// re-validate everything the suspended script depends on. False => the arm
// state, tab or JS context changed while unlocked; the response must not reach
// the page.
bool PrivFetchUnparkLocked(const PrivFetchPark& p)
{
    if (p.took_token)
        g_state.fetch_in_flight = false;
    return p.epoch == g_priv_epoch && g_priv.IsArmed() && p.tab_id == ActiveTabHandleId() &&
           p.page_ctx == g_state.page_ctx && p.active_ctx == duetos::web::JsDomContextActive();
}

// Network half of PrivFetchExec: no lock held, touches no browser page state.
bool PrivFetchTransport(const duetos::web::priv::FetchReq& req, bool https, const char* host, u16 port,
                        const char* path, duetos::web::priv::FetchRes* out)
{
    // The caller parks the page on fetch_in_flight for this whole call, so a
    // slow server must not be able to stretch it.
    const FetchGuardScope fetch_guard(kNavBudgetTicks, FetchCancelSeq());
    auto* result = static_cast<net::http::HttpResult*>(mm::KMalloc(sizeof(net::http::HttpResult)));
    if (result == nullptr)
        return false;
    net::http::HttpResultReset(result);
    struct FreeResult
    {
        net::http::HttpResult* p;
        ~FreeResult() { mm::KFree(p); }
    } free_result{result};

    net::http::HttpTransport transport{};
    i32 sock = -1;
    TlsState* tls = nullptr;
    if (!fetch_guard.Armed() || OpenTransport(https, host, port, &transport, &sock, &tls) != FetchStatus::Ok)
        return false;

    RedirectTracker redirects{};
    net::http::HttpRequestSpec spec{};
    const bool is_post = req.method != nullptr && (req.method[0] == 'P' || req.method[0] == 'p');
    spec.method = is_post ? net::http::HttpMethod::Post : net::http::HttpMethod::Get;
    spec.scheme_https = https;
    StrCopyCap(spec.host, sizeof(spec.host), host);
    spec.port = port;
    StrCopyCap(spec.path, sizeof(spec.path), path);
    spec.user_agent = "DuetOS-Browser/0.2";
    spec.accept = "*/*";
    if (is_post)
    {
        spec.content_type = req.contentType;
        spec.body = reinterpret_cast<const u8*>(req.body);
        spec.body_len = req.bodyLen;
    }
    spec.on_connect = RedirectConnect;
    spec.connect_ctx = &redirects;
    spec.body_buf = reinterpret_cast<u8*>(out->body);
    spec.body_cap = out->bodyCap;

    const bool ok = net::http::HttpRequest(spec, &transport, result);

    CloseTransport(sock, tls);
    for (u32 i = 0; i < redirects.count; ++i)
        CloseTransport(redirects.socks[i], redirects.tlss[i]);

    out->status = result->status_code;
    out->bodyLen = result->body_len;
    out->ok = ok && result->error == net::http::HttpError::None;
    return out->ok;
}

} // namespace

// Privileged net.fetch executor (Phase 2b). DEFINED here, not in priv_exec.cpp,
// because it reuses this TU's file-static OpenTransport / CloseTransport /
// RedirectConnect TLS machinery — the SAME page-fetch transport a normal page
// load uses (spec §13.6: "the same net stack + policy as a page fetch").
// Declared in apps/browser/priv_exec.h; registered on g_priv_bind at arm time.
//
// LOCKING: the net.fetch native runs inside page JS, and every JS entry (a
// page-load script in RenderPage, a click / key handler, a JS timer) runs under
// CompositorLock. The JS engine has no Promise, so the call stays synchronous,
// but the network I/O never runs under the lock: the page is parked on the
// fetch_in_flight token (PrivFetchParkLocked), CompositorLock is dropped for
// the transport and re-taken, and the arm epoch / tab / JS context are
// re-validated (PrivFetchUnparkLocked) before the response may reach the page.
// `req` strings and `out->body` belong to the suspended native's frame / heap,
// not to page state, so they stay valid while unlocked.
bool PrivFetchExec(const duetos::web::priv::FetchReq& req, duetos::web::priv::FetchRes* out, void* /*ctx*/)
{
    if (out == nullptr || req.url == nullptr)
        return false;
    out->status = 0;
    out->bodyLen = 0;
    out->ok = false;

    bool https = false;
    char host[256];
    u16 port = 0;
    char path[1024];
    if (!net::http::ParseUrl(req.url, &https, host, sizeof(host), &port, path, sizeof(path)) || host[0] == '\0')
        return false;

    const PrivFetchPark park = PrivFetchParkLocked();
    duetos::drivers::video::CompositorUnlock();
    const bool ok = PrivFetchTransport(req, https, host, port, path, out);
    duetos::drivers::video::CompositorLock();
    if (!PrivFetchUnparkLocked(park))
    {
        // Disarmed (kill switch), or the page changed: drop the response.
        if (out->body != nullptr && out->bodyLen != 0u)
            duetos::crypto::VolatileZero(out->body, out->bodyLen);
        out->status = 0;
        out->bodyLen = 0;
        out->ok = false;
        KLOG_WARN("apps/browser", "brokered fetch: arm state or page changed while unlocked; response dropped");
        return false;
    }
    return ok;
}

void BrowserInit(WindowHandle handle)
{
    g_state.handle = handle;
    g_state.mode = Mode::View;
    g_state.url[0] = '\0';
    g_state.url_len = 0;
    g_state.status[0] = '\0';
    g_state.status_code = 0;
    g_state.scroll_row = 0;
    g_state.scroll_y = 0;
    g_state.render_ready = false;
    g_state.render_dl = nullptr;
    g_state.render_total_h = 0;
    g_state.render_viewport_w = 0;
    g_state.render_viewport_h = 0;
    g_state.render_layout_w = 0;
    g_state.render_layout_h = 0;
    g_state.render_canvas_rgb = 0x00FFFFFFu;
    g_state.link_count = 0;
    g_state.focus_link = kNoLink;
    g_state.history_count = 0;
    g_state.history_idx = 0;
    g_state.bookmark_count = 0;
    g_state.list_selection = 0;
    g_state.fetch_in_flight = false;
    StatusSet("Press U for URL bar.  HTTP + HTTPS supported.");
    // Load any persisted cookie jar from the FAT32 root. The login gate's
    // admission clears it (its owner is unknown after boot, E-S7), so with
    // the gate cookies last one session; the verifier is installed lazily
    // on the first HTTPS fetch (InstallTlsVerifierOnce).
    net::CookieJarLoad();
    BindBrowserOnce();
    WindowSetContentDraw(handle, DrawFn, nullptr);
    // Seed the tab strip with one home tab (the live page). Real per-tab
    // render contexts are Phase 3; here the active tab tracks the page.
    if (g_tabs.count == 0)
        g_tabs.AddTab("", "DuetOS - Home", TabAccent::Native);
    g_startpage.InitDefault();
    duetos::drivers::video::WindowSetWheelHandler(handle, BrowserOnWheel);
    duetos::drivers::video::WindowSetScrollHandler(handle,
                                                   [](duetos::u32 first)
                                                   {
                                                       // Body view scroll is in pixel units (display-list
                                                       // total/first), clamped on the next DrawBody.
                                                       if (g_state.mode == Mode::View)
                                                           g_state.scroll_y = static_cast<duetos::i32>(first);
                                                   });
}

void BrowserOpenDemo()
{
    if (g_state.handle == kWindowInvalid)
        return;

    RenderWelcomePage();
    duetos::drivers::video::WindowSetVisible(g_state.handle, true);
    duetos::drivers::video::WindowRaise(g_state.handle);
}

void BrowserOnWheel(duetos::i32 dz, duetos::u8 modifiers)
{
    if (dz == 0)
        return;
    // Clamp per-event delta so an anomalous synthetic packet cannot overflow.
    i32 clamped = dz;
    if (clamped > 10)
        clamped = 10;
    else if (clamped < -10)
        clamped = -10;

    // Horizontal tab-strip wheel scroll when hovering an overflowing strip.
    if (g_cursor_in_tab_strip)
    {
        u32 cx = 0, cy = 0, cw = 0, ch = 0;
        if (BrowserClientRect(&cx, &cy, &cw, &ch))
        {
            const Rect strip{cx, cy, cw, kTabStripH};
            if (g_tabs.HasOverflow(strip))
            {
                if (clamped > 0)
                    (void)g_tabs.ScrollLeft(strip);
                else
                    (void)g_tabs.ScrollRight(strip);
                return;
            }
        }
    }

    // Vertical wheel scroll inside the Library dock surface when hovered.
    if (g_cursor_in_library && g_library.mode != DockMode::Hidden)
    {
        u32 cx = 0, cy = 0, cw = 0, ch = 0;
        if (BrowserClientRect(&cx, &cy, &cw, &ch))
        {
            const u32 top_band = kTabStripH + kToolbarH + kUrlBarH + kStatusRowH + PrivRibbonH();
            const Rect body{cx, cy + top_band, cw, (ch > top_band) ? (ch - top_band) : 0U};
            const Rect surf = g_library.SurfaceRect(body);
            const u32 vis = LibraryVisibleRows(surf);
            const u32 total = LibraryCurrentItemCount();
            if (clamped > 0)
            {
                const u32 step = static_cast<u32>(clamped);
                g_library_scroll = (g_library_scroll > step) ? (g_library_scroll - step) : 0U;
            }
            else
            {
                const u32 step = static_cast<u32>(-clamped);
                g_library_scroll = LibraryClampScroll(g_library_scroll + step, total, vis);
            }
            return;
        }
    }

    // Vertical wheel scroll inside the Assistant dock surface when hovered.
    if (g_hover_assistant.kind != AssistantHitKind::None && g_assistant.mode != DockMode::Hidden)
    {
        g_assist_session.ScrollByLines(-clamped * 3);
        return;
    }

    if (g_state.mode == Mode::View)
    {
        // Smooth pixel scroll: 48 px (3 lines) per wheel notch, 144 px with Shift.
        const bool shift = (modifiers & duetos::drivers::input::kKeyModShift) != 0;
        const i32 step = shift ? 144 : 48;
        g_state.scroll_y -= clamped * step;
        if (g_state.scroll_y < 0)
            g_state.scroll_y = 0;
        const u32 view_h = ContentViewHeight();
        if (view_h > 0)
        {
            i32 max_scroll = g_state.render_total_h - static_cast<i32>(view_h);
            if (max_scroll < 0)
                max_scroll = 0;
            if (g_state.scroll_y > max_scroll)
                g_state.scroll_y = max_scroll;
        }
        if (g_tabs.count > 0 && g_tabs.active < g_tabs.count)
            g_tabs.tabs[g_tabs.active].scrollY = g_state.scroll_y;
        return;
    }

    if (g_state.mode == Mode::History || g_state.mode == Mode::Bookmarks)
    {
        const u16 key = (clamped > 0) ? kKeyArrowUp : kKeyArrowDown;
        const i32 steps = (clamped > 0) ? clamped : -clamped;
        for (i32 i = 0; i < steps; ++i)
            BrowserFeedArrow(key);
    }
}

void BrowserFocusUrl()
{
    EnterUrlEdit();
}

void BrowserNavBack()
{
    NavigateBackForward(false);
}

void BrowserNavForward()
{
    NavigateBackForward(true);
}

void BrowserNewTab()
{
    if (g_state.fetch_in_flight)
    {
        // One navigation owns the page state at a time, so no tab can open
        // under a running load. Like Enter in the address bar, stop that load
        // and let BrowserTick open the tab when its worker has let go
        // (OpenPendingNewTabLocked). The bar is the new tab's at once, so
        // nothing typed meanwhile is lost or run as a page shortcut. An
        // address that was waiting in this tab is dropped, as Stop drops it.
        if (g_tabs.count >= kMaxTabs)
        {
            NoticeSet("tab limit reached (16)");
            return;
        }
        const bool typing_for_it = g_new_tab_pending && g_state.mode == Mode::UrlEdit;
        g_new_tab_pending = true;
        RequestStopLocked();
        g_queued_nav[0] = '\0';
        if (!typing_for_it)
        {
            g_state.url[0] = '\0';
            g_state.url_len = 0;
            EnterUrlEdit();
        }
        StatusSet("Stopping the page that was loading to open a new tab...");
        return;
    }
    g_new_tab_pending = false;
    if (g_logout_teardown_pending)
        CompleteDeferredLogoutTeardownLocked();
    if (g_tabs.count > 0 && g_tabs.active < g_tabs.count)
    {
        g_tabs.tabs[g_tabs.active].scrollY = g_state.scroll_y;
        SaveActiveTabRuntime(g_tabs.tabs[g_tabs.active].id);
    }
    const u32 prev_count = g_tabs.count;
    const u32 idx = g_tabs.AddTab("", "New Tab", TabAccent::Native);
    if (idx >= g_tabs.count || g_tabs.count == prev_count)
    {
        NoticeSet("tab limit reached (16)");
        return;
    }
    g_state.history_count = 0;
    g_state.history_idx = 0;
    EnsureActiveTabVisible();
    ShowBlankTab();
    // A new tab is for going somewhere: the address bar has the keyboard.
    EnterUrlEdit();
}

void BrowserCloseTab()
{
    // GAP: closing or switching tabs (here, BrowserCycleTab, a tab click) is
    // refused without a message while a page loads - revisit when each tab
    // has its own fetch worker.
    if (g_state.fetch_in_flight || g_tabs.count == 0)
        return;
    if (g_logout_teardown_pending)
        CompleteDeferredLogoutTeardownLocked();
    if (g_tabs.count <= 1)
    {
        // Never drop below one tab; reset the sole tab to Home if it has a page.
        if (g_state.url[0] != '\0' || g_state.render_ready || g_state.last_fetch_failed)
        {
            const u32 tid = g_tabs.tabs[0].id;
            DestroyTabRuntime(tid);
            g_tabs.SetTabMeta(0, "", "DuetOS - Home", TabAccent::Native);
            g_tabs.ClearTabFavicon(0);
            g_tabs.tabs[0].scrollY = 0;
            g_state.history_count = 0;
            g_state.history_idx = 0;
            ShowBlankTab();
        }
        return;
    }
    const u32 closing_id = g_tabs.tabs[g_tabs.active].id;
    DestroyTabRuntime(closing_id);
    g_tabs.CloseTab(g_tabs.active);
    ActivateTab(g_tabs.active, /*save_outgoing_scroll=*/false);
}

void BrowserCycleTab(bool reverse)
{
    if (g_state.fetch_in_flight || g_tabs.count <= 1)
        return;
    if (g_logout_teardown_pending)
        CompleteDeferredLogoutTeardownLocked();
    if (g_tabs.active < g_tabs.count)
    {
        g_tabs.tabs[g_tabs.active].scrollY = g_state.scroll_y;
        SaveActiveTabRuntime(g_tabs.tabs[g_tabs.active].id);
    }
    const u32 next = g_tabs.CycleActive(reverse);
    ActivateTab(next, /*save_outgoing_scroll=*/false);
}

namespace
{
Rect CurrentBrowserBodyRect()
{
    u32 cx = 0, cy = 0, cw = 0, ch = 0;
    if (!BrowserClientRect(&cx, &cy, &cw, &ch))
        return Rect{0U, 0U, 800U, 500U};
    const u32 top_band = kTabStripH + kToolbarH + kUrlBarH + kStatusRowH + PrivRibbonH();
    return Rect{cx, cy + top_band, cw, (ch > top_band) ? (ch - top_band) : 0U};
}

void ToggleLibrarySection(LibrarySection section)
{
    if (g_library.mode != DockMode::Hidden && g_library_section == section)
    {
        g_library.Dismiss();
        MaybeReflowForDockChange();
        return;
    }
    g_library_section = section;
    g_library_scroll = 0U;
    if (section == LibrarySection::Bookmarks)
        RescanBookmarks();
    if (g_library.mode == DockMode::Hidden)
    {
        const Rect body = CurrentBrowserBodyRect();
        g_library.SummonWithSize(body, 42U, 62U, 220U, 170U);
    }
}
} // namespace

void BrowserOpenLibraryBookmarks()
{
    ToggleLibrarySection(LibrarySection::Bookmarks);
}

void BrowserOpenLibraryHistory()
{
    ToggleLibrarySection(LibrarySection::History);
}

void BrowserOpenLibraryDownloads()
{
    ToggleLibrarySection(LibrarySection::Downloads);
}

bool BrowserFeedKey(duetos::u16 keycode, duetos::u8 modifiers)
{
    using namespace duetos::drivers::input;
    const bool ctrl = (modifiers & kKeyModCtrl) != 0;
    const bool alt = (modifiers & kKeyModAlt) != 0;
    const bool shift = (modifiers & kKeyModShift) != 0;

    // The Assistant dock may have been closed while its question line still
    // had the keyboard (BrowserFeedChar heals the same way).
    if (g_state.mode == Mode::AssistantEdit && g_assistant.mode == DockMode::Hidden)
        SetMode(Mode::View);

    // Text fields, the start page and Esc-while-loading are decided first.
    if (RunKeyRoute(RouteBrowserKey(CurrentKeyState(), keycode, modifiers), keycode, modifiers))
        return true;
    struct PageHadKey
    {
        PageHadKey() { g_page_had_key = true; }
        ~PageHadKey() { g_page_had_key = false; }
    } pageHadKey;

    if (ctrl && !alt)
    {
        if (!shift && (keycode == 't' || keycode == 'T'))
        {
            BrowserNewTab();
            return true;
        }
        if (!shift && (keycode == 'w' || keycode == 'W'))
        {
            BrowserCloseTab();
            return true;
        }
        if (keycode == kKeyTab)
        {
            BrowserCycleTab(shift);
            return true;
        }
        if (!shift && (keycode == 'l' || keycode == 'L'))
        {
            BrowserFocusUrl();
            return true;
        }
        if (!shift && (keycode == 'r' || keycode == 'R'))
        {
            Reload();
            return true;
        }
        if (!shift && (keycode == 'b' || keycode == 'B'))
        {
            BrowserOpenLibraryBookmarks();
            return true;
        }
        if (!shift && (keycode == 'h' || keycode == 'H'))
        {
            BrowserOpenLibraryHistory();
            return true;
        }
        if (!shift && (keycode == 'j' || keycode == 'J'))
        {
            BrowserOpenLibraryDownloads();
            return true;
        }
    }
    if (alt && !ctrl && !shift)
    {
        if (keycode == kKeyArrowLeft)
        {
            BrowserNavBack();
            return true;
        }
        if (keycode == kKeyArrowRight)
        {
            BrowserNavForward();
            return true;
        }
    }
    if (!ctrl && !alt && keycode == kKeyF5)
    {
        Reload();
        return true;
    }
    if (!ctrl && !alt && g_state.mode == Mode::AssistantEdit && g_assist_session.FeedKey(keycode))
    {
        return true;
    }
    if (keycode == kKeyArrowUp || keycode == kKeyArrowDown || keycode == kKeyPageUp || keycode == kKeyPageDown ||
        keycode == kKeyHome || keycode == kKeyEnd)
    {
        return BrowserFeedArrow(keycode);
    }
    if (keycode == kKeyEsc)
        return BrowserFeedChar(static_cast<char>(0x1B));
    if (keycode == kKeyEnter)
        return BrowserFeedChar('\n');
    if (keycode == kKeyBackspace)
        return BrowserFeedChar(static_cast<char>(0x08));
    if (keycode == kKeyTab)
        return BrowserFeedChar('\t');
    if (keycode >= 0x20 && keycode <= 0x7E)
    {
        // A chord that matched nothing above is dropped, never typed.
        return ctrl ? true : BrowserFeedChar(static_cast<char>(keycode));
    }
    return false;
}

// Privileged-Origin kill switch (spec §13.5). Routed at HIGHEST priority by
// the global key reader (Ctrl+Shift+Esc) BEFORE any per-app / per-page key
// dispatch, so a malicious page can never swallow the chord. Revokes ALL
// armed privilege the browser owns and re-renders sandboxed. Safe to call
// unconditionally — a no-op when nothing is armed.
//
// GAP: "all clients" = the browser's tabs only (Phase 1 has ONE live tab,
// g_priv). The architecture intends an extensible revoke-all surface; when a
// second privileged client lands (e.g. the headless self-dev agent), it must
// register with this same kill switch and be revoked here too. Today there is
// no client registry, so this disarms the single browser tab.
void BrowserPrivKillSwitch()
{
    g_priv_confirm = false; // also cancel any pending reconfirm dialog
    PrivDisarm();
}

// Chrome predicate bridge (spec §13.5) — true iff the armed crimson chrome
// should render. Public so the boot self-test can assert the predicate; the
// chrome paint path reads the anon-namespace PrivShouldRenderArmed() directly.
bool BrowserPrivShouldRenderArmed()
{
    return PrivShouldRenderArmed();
}

// ---- Privileged-Origin chrome self-test bridges (boot self-test only) ----
// These let the separate priv_chrome_selftest TU drive + inspect the
// file-static arm state + config-gated affordance predicate WITHOUT exposing
// the internals. Each one is a thin, side-effect-bounded shim; the self-test
// arms via the SAME PrivArm() the real reconfirm-confirm path uses, and
// restores g_priv on exit so runtime state is untouched.
namespace priv_chrome_test
{
void Arm()
{
    PrivArm();
}
void Disarm()
{
    g_priv.Disarm(); // direct (no reload) — the test owns no history/page.
}
bool IsArmed()
{
    return g_priv.IsArmed();
}
void KillSwitchNoReload()
{
    // Mirror BrowserPrivKillSwitch's revoke WITHOUT the sandboxed Reload()
    // (the test has no rendered page / history to reload). Asserts the
    // chord's Armed->Disarmed transition in isolation.
    g_priv_confirm = false;
    if (g_priv.IsArmed())
    {
        g_priv.Disarm();
        PrivBindingTeardownCurrent();
    }
}
// Run OnNavigation against the LIVE g_priv exactly as StartFetch does.
void OnNavigation(bool stillPriv)
{
    g_priv.OnNavigation(stillPriv);
}
// The pure affordance truth table (available && !armed && originPriv).
bool AffordanceVisibleFor(bool available, bool armed, bool originPriv)
{
    return PrivAffordanceVisibleFor(available, armed, originPriv);
}
// The lexical privileged-origin check (scheme/host/path leg of section 13)
// against an explicit, already-verified policy (the self-test parses the
// dev-signed fixture; there is no unsigned install path).
bool UrlIsPrivileged(const duetos::web::priv::PrivOriginPolicy& policy, const char* url)
{
    return UrlPolicyIndexLexical(policy, url) >= 0;
}
} // namespace priv_chrome_test

// The desktop calls this for the second press at the same pixel, before that
// press reaches BrowserMouseInput. The first one has been there: only when it
// was on the same bookmark row does the double-click open it.
bool BrowserOnDoubleClick(duetos::u32 sx, duetos::u32 sy)
{
    // Only meaningful in Bookmarks mode: a double-click follows the hit row.
    // History mode could mirror this but isn't on the v1 critical
    // path (less common navigation pattern).
    if (g_state.mode != Mode::Bookmarks)
        return false;
    const PressSpot spot = PressSpotAt(sx, sy);
    if (spot.target != PressTarget::List || spot.item >= g_state.bookmark_count ||
        !g_press_guard.Repeats(spot, sx, sy, duetos::arch::TimerTicks(),
                               duetos::drivers::video::WindowDoubleClickTicks()))
        return false;
    const duetos::u32 idx = spot.item;
    char tmp[kUrlCap];
    StrCopyCap(tmp, kUrlCap, g_state.bookmarks[idx]);
    SetMode(Mode::View);
    GoToAddress(tmp);
    duetos::arch::SerialWrite("[browser] double-click bookmark idx=");
    duetos::arch::SerialWriteHex(idx);
    duetos::arch::SerialWrite("\n");
    return true;
}

WindowHandle BrowserWindow()
{
    return g_state.handle;
}

bool BrowserFeedArrow(u16 keycode)
{
    if (g_state.mode == Mode::AssistantEdit)
        return g_assist_session.FeedKey(keycode);
    if (g_state.mode == Mode::View)
    {
        // Scroll the rendered page (pixel units): arrows step one line,
        // page keys step most of a viewport.
        constexpr i32 kLineStep = 16;
        constexpr i32 kPageStep = 16 * 20;
        if (keycode == kKeyArrowUp)
        {
            g_state.scroll_y -= kLineStep;
        }
        else if (keycode == kKeyArrowDown)
        {
            g_state.scroll_y += kLineStep;
        }
        else if (keycode == duetos::drivers::input::kKeyPageUp)
        {
            g_state.scroll_y -= kPageStep;
        }
        else if (keycode == duetos::drivers::input::kKeyPageDown)
        {
            g_state.scroll_y += kPageStep;
        }
        else if (keycode == duetos::drivers::input::kKeyHome)
        {
            g_state.scroll_y = 0;
        }
        else if (keycode == duetos::drivers::input::kKeyEnd)
        {
            g_state.scroll_y = g_state.render_total_h;
        }
        if (g_state.scroll_y < 0)
            g_state.scroll_y = 0;
        const u32 view_h = ContentViewHeight();
        if (view_h > 0)
        {
            i32 max_scroll = g_state.render_total_h - static_cast<i32>(view_h);
            if (max_scroll < 0)
                max_scroll = 0;
            if (g_state.scroll_y > max_scroll)
                g_state.scroll_y = max_scroll;
        }
        if (g_tabs.count > 0 && g_tabs.active < g_tabs.count)
            g_tabs.tabs[g_tabs.active].scrollY = g_state.scroll_y;
        return true;
    }
    if (g_state.mode == Mode::History || g_state.mode == Mode::Bookmarks)
    {
        const u32 cap = (g_state.mode == Mode::History) ? g_state.history_count : g_state.bookmark_count;
        if (cap == 0)
            return true;
        if (keycode == kKeyArrowUp)
        {
            if (g_state.list_selection > 0)
                --g_state.list_selection;
        }
        else if (keycode == kKeyArrowDown)
        {
            if (g_state.list_selection + 1 < cap)
                ++g_state.list_selection;
        }
        return true;
    }
    return false;
}

bool BrowserFeedChar(char c)
{
    const u8 uc = static_cast<u8>(c);

    // Self-heal: if the Assistant dock was closed (e.g. via its 'x' glyph) while
    // we were still in its edit mode, fall back to View so keys route normally.
    if (g_state.mode == Mode::AssistantEdit && g_assistant.mode == DockMode::Hidden)
        SetMode(Mode::View);

    if (g_state.mode == Mode::AssistantEdit)
    {
        HandleAssistantEditChar(c);
        return true;
    }

    // Control-byte shortcuts (Ctrl+B = 0x02, Ctrl+T = 0x14, Ctrl+W = 0x17)
    // work from both View and UrlEdit modes.
    if (uc == 0x02)
    {
        BrowserOpenLibraryBookmarks();
        return true;
    }
    if (uc == 0x14)
    {
        BrowserNewTab();
        return true;
    }
    if (uc == 0x17)
    {
        BrowserCloseTab();
        return true;
    }

    // Enter, Backspace, Tab and Esc arrive here as the bytes that are also
    // their key codes; a plain character has no modifiers.
    if (RunKeyRoute(RouteBrowserKey(CurrentKeyState(), uc, 0), uc, 0))
        return true;
    if (g_state.mode == Mode::UrlEdit)
        return true; // nothing else may act on a key while the bar has focus

    if (g_state.mode == Mode::History || g_state.mode == Mode::Bookmarks)
    {
        if (uc == 0x1B || (g_state.mode == Mode::History && (c == 'h' || c == 'H')) ||
            (g_state.mode == Mode::Bookmarks && (c == 'l' || c == 'L')))
        {
            SetMode(Mode::View);
            return true;
        }
        if (uc == 0x0A) // Enter
        {
            const u32 cap = (g_state.mode == Mode::History) ? g_state.history_count : g_state.bookmark_count;
            if (g_state.list_selection >= cap)
                return true;
            const char* u = (g_state.mode == Mode::History) ? g_state.history[g_state.list_selection]
                                                            : g_state.bookmarks[g_state.list_selection];
            char tmp[kUrlCap];
            StrCopyCap(tmp, kUrlCap, u);
            SetMode(Mode::View);
            GoToAddress(tmp); // a page may be loading under the list (F5)
            return true;
        }
        if (g_state.mode == Mode::Bookmarks && (c == 'x' || c == 'X'))
        {
            BookmarkRemoveSelected();
            return true;
        }
        if (c == 'j' || c == 'J')
            return BrowserFeedArrow(kKeyArrowDown);
        if (c == 'k' || c == 'K')
            return BrowserFeedArrow(kKeyArrowUp);
        return true;
    }

    // View mode.
    if (g_state.fetch_in_flight)
        return true; // swallow keys while a fetch is running

    if (uc == 0x09 || c == 'u' || c == 'U') // Tab or U -> URL edit
    {
        EnterUrlEdit();
        return true;
    }
    if (c == 'b' || c == 'B' || uc == 0x08)
    {
        NavigateBackForward(false);
        return true;
    }
    if (c == 'f' || c == 'F')
    {
        NavigateBackForward(true);
        return true;
    }
    if (c == 'r' || c == 'R')
    {
        Reload();
        return true;
    }
    if (c == 'h' || c == 'H')
    {
        SetMode(Mode::History);
        g_state.list_selection = (g_state.history_count > 0) ? g_state.history_count - 1 : 0;
        return true;
    }
    if (c == 'l' || c == 'L')
    {
        SetMode(Mode::Bookmarks);
        RescanBookmarks();
        g_state.list_selection = 0;
        return true;
    }
    if (c == 'm' || c == 'M')
    {
        BookmarkCurrent();
        return true;
    }
    if (c == 's' || c == 'S')
    {
        SaveDownload();
        return true;
    }
    if (c == 't' || c == 'T')
    {
        BrowserNewTab();
        return true;
    }
    if (c == 'w' || c == 'W')
    {
        BrowserCloseTab();
        return true;
    }
    if (c == '[')
    {
        BrowserCycleTab(/*reverse=*/true);
        return true;
    }
    if (c == ']')
    {
        BrowserCycleTab(/*reverse=*/false);
        return true;
    }
    if (c == 'j' || c == 'J')
        return BrowserFeedArrow(kKeyArrowDown);
    if (c == 'k' || c == 'K')
        return BrowserFeedArrow(kKeyArrowUp);
    // Link focus: 'n' cycles forward through the page's links, 'N'
    // (Shift-n) cycles backward — Tab is already bound to URL-edit, so the
    // link tab-order lives on n/N. Enter follows the focused link.
    if (c == 'n')
    {
        FocusCycleLink(true);
        return true;
    }
    if (c == 'N')
    {
        FocusCycleLink(false);
        return true;
    }
    if (uc == 0x0A) // Enter — follow the focused link, if any.
    {
        if (g_state.focus_link != kNoLink)
            FollowLink(g_state.focus_link);
        return true;
    }
    if (uc == 0x1B)
    {
        // Esc dismisses open dock surfaces first, then clears status & link focus.
        if (g_library.mode != DockMode::Hidden)
            g_library.Dismiss();
        if (g_assistant.mode != DockMode::Hidden)
            g_assistant.Dismiss();
        StatusSet("");
        g_state.focus_link = kNoLink;
        return true;
    }
    return false;
}

void BrowserSelfTest()
{
    using arch::SerialWrite;
    bool pass = true;

    // URL parsing.
    {
        const auto p = ParseUrl("http://example.com/foo");
        if (!p.ok || p.scheme_https || p.port != 80 || !StrEqI(p.host, "example.com") || !StrEqI(p.path, "/foo"))
            pass = false;
    }
    {
        const auto p = ParseUrl("https://example.com:8443/x");
        if (!p.ok || !p.scheme_https || p.port != 8443 || !StrEqI(p.host, "example.com") || !StrEqI(p.path, "/x"))
            pass = false;
    }
    {
        // https with no explicit port must default to 443 (the v0
        // code rejected https outright; this pins the new accept).
        const auto p = ParseUrl("https://secure.example.com/");
        if (!p.ok || !p.scheme_https || p.port != 443 || !StrEqI(p.host, "secure.example.com"))
            pass = false;
    }
    {
        const auto p = ParseUrl("example.com");
        if (!p.ok || p.scheme_https || p.port != 80 || !StrEqI(p.host, "example.com") || !StrEqI(p.path, "/"))
            pass = false;
    }
    {
        // Omnibox composition: typed bare host -> https:443; explicit http stays :80.
        char nb[kUrlCap];
        const bool okN = OmniboxNormalizeUrl("example.com/x", nb, kUrlCap);
        const auto pn = ParseUrl(nb);
        if (!okN || !pn.ok || !pn.scheme_https || pn.port != 443 || !StrEqI(pn.path, "/x"))
            pass = false;
        const bool okH = OmniboxNormalizeUrl("http://h", nb, kUrlCap);
        const auto ph = ParseUrl(nb);
        if (!okH || !ph.ok || ph.scheme_https || ph.port != 80)
            pass = false;
    }
    {
        const auto p = ParseUrl("");
        if (p.ok)
            pass = false;
    }

    // ResolveUrl dot-segment collapsing, query/fragment handling, port
    // preservation, and non-HTTP scheme rejection.
    {
        char resolved[kUrlCap];
        ResolveUrl("http://example.com:8080/a/b/c.html?x=1", "../d/./e.html#sec", resolved, sizeof(resolved));
        if (!StrEqI(resolved, "http://example.com:8080/a/d/e.html"))
            pass = false;
        ResolveUrl("https://example.com/dir/page.html?old=1", "?new=2", resolved, sizeof(resolved));
        if (!StrEqI(resolved, "https://example.com/dir/page.html?new=2"))
            pass = false;
        ResolveUrl("http://example.com/dir/page.html", "javascript:void(0)", resolved, sizeof(resolved));
        if (resolved[0] != '\0')
            pass = false;
        ResolveUrl("http://example.com/dir/page.html", "mailto:user@example.com", resolved, sizeof(resolved));
        if (resolved[0] != '\0')
            pass = false;
    }

    // Dotted-quad parser.
    {
        net::Ipv4Address ip;
        if (!TryParseDottedQuad("8.8.8.8", &ip) || ip.octets[0] != 8 || ip.octets[3] != 8)
            pass = false;
        if (TryParseDottedQuad("hello", &ip))
            pass = false;
        if (TryParseDottedQuad("1.2.3", &ip))
            pass = false;
        if (TryParseDottedQuad("256.0.0.0", &ip))
            pass = false;
    }

    // HTML strip — basic case + entity decode + tag block break.
    {
        const char html[] = "<html><body><p>Hello, &amp; world!</p><p>Second.</p></body></html>";
        char out[128];
        u32 ol = 0;
        StripHtml(reinterpret_cast<const u8*>(html), sizeof(html) - 1, out, sizeof(out), &ol);
        // Should contain "Hello, & world!" and "Second."
        bool found_amp = false;
        bool found_second = false;
        bool found_break = false;
        for (u32 i = 0; i + 1 < ol; ++i)
        {
            if (out[i] == '&' && out[i + 1] == ' ')
                found_amp = true;
            if (out[i] == 'S' && out[i + 1] == 'e')
                found_second = true;
            if (out[i] == '\n')
                found_break = true;
        }
        if (!found_amp || !found_second || !found_break)
            pass = false;
    }

    // HTML strip — script tag content is dropped.
    {
        const char html[] = "<p>before</p><script>var x = 1; alert('hi');</script><p>after</p>";
        char out[128];
        u32 ol = 0;
        StripHtml(reinterpret_cast<const u8*>(html), sizeof(html) - 1, out, sizeof(out), &ol);
        out[ol] = '\0';
        // Result should not contain "alert" or "var x".
        bool leaked = false;
        for (u32 i = 0; i + 4 < ol; ++i)
        {
            if (out[i] == 'a' && out[i + 1] == 'l' && out[i + 2] == 'e' && out[i + 3] == 'r' && out[i + 4] == 't')
                leaked = true;
        }
        if (leaked)
            pass = false;
    }

    // FetchUrl end-to-end over an in-memory loopback HttpTransport.
    // No socket, no network — this proves the HTTP/1.1 + cookie +
    // redirect wiring without the boot's (absent) outbound link.
    //
    // Test A: a 301 -> 200 redirect whose first hop sets a cookie.
    // Assert the final body resolves to hop-2's body, the status is
    // 200, and the Set-Cookie landed in the jar.
    {
        // Use a unique host so the assertions don't collide with the
        // cookie self-test's jar entries.
        static const char kHost[] = "selftest.duetos.local";
        const i64 now = NowUnix();

        // Hop 1: 301 with a Set-Cookie + a relative Location.
        static const char kResp301[] = "HTTP/1.1 301 Moved Permanently\r\n"
                                       "Location: /final\r\n"
                                       "Set-Cookie: sid=abc; Path=/\r\n"
                                       "Content-Length: 0\r\n"
                                       "\r\n";
        // Hop 2: 200 with the real body.
        static const char kResp200[] = "HTTP/1.1 200 OK\r\n"
                                       "Content-Type: text/html\r\n"
                                       "Content-Length: 18\r\n"
                                       "\r\n"
                                       "<p>final body</p>!";

        CannedResp hop1{kResp301, StrLen(kResp301), 0};
        net::http::HttpTransport t1{};
        t1.read = CannedRespRead;
        t1.write = CannedRespWrite;
        t1.ctx = &hop1;

        SelfTestRedirectHarness harness{};
        harness.responses[0] = kResp200;
        char hop2_req[2048];
        hop2_req[0] = '\0';
        harness.capture = hop2_req;

        char urlbuf[64];
        StrCopyCap(urlbuf, sizeof(urlbuf), "http://");
        StrAppend(urlbuf, sizeof(urlbuf), kHost);
        StrAppend(urlbuf, sizeof(urlbuf), "/start");

        u8 raw[256];
        u32 got = 0;
        u16 code = 0;
        bool trunc = false;
        const FetchStatus st =
            FetchUrl(urlbuf, kBrowserNav, raw, sizeof(raw), &got, &code, &trunc, &t1, SelfTestRedirect, &harness);
        if (st != FetchStatus::Ok || code != 200)
            pass = false;
        // Final body must be hop-2's payload.
        bool found_final = false;
        for (u32 i = 0; i + 5 < got; ++i)
        {
            if (raw[i] == 'f' && raw[i + 1] == 'i' && raw[i + 2] == 'n' && raw[i + 3] == 'a' && raw[i + 4] == 'l')
                found_final = true;
        }
        if (!found_final)
            pass = false;

        // BS32: the redirect hop's request is built after hop 1's
        // Set-Cookie landed, so it carries "Cookie: sid=abc" (the header
        // used to be frozen at the pre-redirect jar state, i.e. empty).
        if (!StrContainsI(hop2_req, "get /final ") || !StrContainsI(hop2_req, "\r\ncookie: sid=abc"))
        {
            SerialWrite("[browser] redirect hop did not carry the cookie hop 1 set (BS32)\n");
            pass = false;
        }

        // The Set-Cookie must now be retrievable from the jar.
        char ckout[256];
        const u32 ckn = net::CookieBuildHeader(kHost, "/page", false, now, ckout, sizeof(ckout));
        bool jar_has_sid = false;
        if (ckn > 0)
        {
            for (u32 i = 0; i + 6 < ckn; ++i)
            {
                if (ckout[i] == 's' && ckout[i + 1] == 'i' && ckout[i + 2] == 'd' && ckout[i + 3] == '=' &&
                    ckout[i + 4] == 'a' && ckout[i + 5] == 'b' && ckout[i + 6] == 'c')
                    jar_has_sid = true;
            }
        }
        if (!jar_has_sid)
            pass = false;

        // Test B: a subsequent fetch to the same host must EMIT the
        // Cookie header (built from the jar) in its request bytes.
        static const char kRespPlain[] = "HTTP/1.1 200 OK\r\n"
                                         "Content-Length: 2\r\n"
                                         "\r\n"
                                         "ok";
        CannedResp hop2{kRespPlain, StrLen(kRespPlain), 0};
        char req_capture[2048];
        req_capture[0] = '\0';
        net::http::HttpTransport t2{};
        t2.read = CannedRespRead;
        t2.write = CannedRespWrite;
        // Two ctxs needed (read vs write) — the engine writes the
        // request through `write`, then reads through `read`. Use a
        // small shim: point write at the capture buffer, read at the
        // canned response, by handing the engine separate transports
        // isn't possible, so capture via a combined ctx.
        struct Combined
        {
            CannedResp* resp;
            char* cap;
        } combined{&hop2, req_capture};
        // Re-bind read/write through a combined-ctx lambda pair.
        t2.read = [](void* ctx, u8* buf, u32 len) -> i64
        { return CannedRespRead(static_cast<Combined*>(ctx)->resp, buf, len); };
        t2.write = [](void* ctx, const u8* buf, u32 len) -> i64
        { return CannedRespCaptureWrite(static_cast<Combined*>(ctx)->cap, buf, len); };
        t2.ctx = &combined;

        u8 raw2[64];
        u32 got2 = 0;
        u16 code2 = 0;
        bool trunc2 = false;
        const FetchStatus st2 = FetchUrl(urlbuf, kBrowserNav, raw2, sizeof(raw2), &got2, &code2, &trunc2, &t2);
        if (st2 != FetchStatus::Ok || code2 != 200)
            pass = false;
        // The captured request must carry "Cookie: sid=abc".
        bool emitted_cookie = false;
        for (u32 i = 0; req_capture[i] != '\0'; ++i)
        {
            if (req_capture[i] == 'C' && StrLen(req_capture + i) >= 13 && req_capture[i + 1] == 'o' &&
                req_capture[i + 2] == 'o' && req_capture[i + 3] == 'k' && req_capture[i + 4] == 'i' &&
                req_capture[i + 5] == 'e' && req_capture[i + 6] == ':')
            {
                // Scan the rest of the line for "sid=abc".
                for (u32 j = i; req_capture[j] != '\0' && req_capture[j] != '\r'; ++j)
                {
                    if (req_capture[j] == 's' && req_capture[j + 1] == 'i' && req_capture[j + 2] == 'd' &&
                        req_capture[j + 3] == '=' && req_capture[j + 4] == 'a' && req_capture[j + 5] == 'b' &&
                        req_capture[j + 6] == 'c')
                        emitted_cookie = true;
                }
            }
        }
        if (!emitted_cookie)
            pass = false;

        // Clean up the jar entry so the live desktop / other tests
        // don't see the synthetic cookie, and re-persist so the
        // delete reaches disk (FetchUrl already saved it with sid
        // present).
        net::CookieSetFromHeader(kHost, "/", "sid=; Max-Age=0; Path=/", now, /*is_secure=*/false);
        net::CookieJarSave();
    }

    // Test C (D-S4 / D-S8): the cookie context FetchUrl hands the jar.
    // C1: a plain-http response may neither overwrite a Secure cookie nor
    // create one, and the Secure cookie never rides an http request.
    // C2: SameSite. Strict/Lax cookies stay off cross-site subresource
    // requests (Lax still rides a cross-site top-level navigation), a
    // cross-site subresource response cannot set a Lax cookie, and
    // same-site is schemeful.
    {
        static const char kHost[] = "selftest.duetos.local";
        static const char kUrl[] = "http://selftest.duetos.local/c";
        static const char kRespC1[] = "HTTP/1.1 200 OK\r\n"
                                      "Set-Cookie: w2fsec=evil; Path=/\r\n"
                                      "Set-Cookie: w2fnewsec=1; Secure; Path=/\r\n"
                                      "Content-Length: 2\r\n"
                                      "\r\n"
                                      "ok";
        static const char kRespC2[] = "HTTP/1.1 200 OK\r\n"
                                      "Set-Cookie: w2fxs=1; Path=/\r\n"
                                      "Content-Length: 2\r\n"
                                      "\r\n"
                                      "ok";
        static const char kRespPlainC[] = "HTTP/1.1 200 OK\r\n"
                                          "Content-Length: 2\r\n"
                                          "\r\n"
                                          "ok";
        const i64 now = NowUnix();
        char req[2048];
        char jar[512];
        bool c1_ok = true;
        bool c2_ok = true;

        net::CookieSetFromHeader(kHost, "/", "w2fsec=good; Secure; Path=/", now, /*is_secure=*/true);
        if (!SelfTestCaptureFetch(kUrl, kBrowserNav, kRespC1, req) || StrContainsI(req, "w2fsec="))
            c1_ok = false;
        net::CookieBuildHeader(kHost, "/", /*secure=*/true, now, jar, sizeof(jar));
        if (!StrContainsI(jar, "w2fsec=good") || StrContainsI(jar, "w2fsec=evil") || StrContainsI(jar, "w2fnewsec="))
            c1_ok = false;

        net::CookieSetFromHeader(kHost, "/", "w2fstrict=1; SameSite=Strict; Path=/", now, /*is_secure=*/false);
        net::CookieSetFromHeader(kHost, "/", "w2flax=1; Path=/", now, /*is_secure=*/false);
        // Cross-site subresource (an icon a page on other.test embeds).
        if (!SelfTestCaptureFetch(kUrl, FetchSite{"http://other.test/page", false}, kRespC2, req) ||
            StrContainsI(req, "w2fstrict=") || StrContainsI(req, "w2flax="))
            c2_ok = false;
        // Cross-site top-level navigation (a link on other.test).
        if (!SelfTestCaptureFetch(kUrl, FetchSite{"http://other.test/page", true}, kRespPlainC, req) ||
            StrContainsI(req, "w2fstrict=") || !StrContainsI(req, "w2flax=1"))
            c2_ok = false;
        // Same-site subresource (a page on a.duetos.local): both ride, and
        // the cross-site response's w2fxs was never stored.
        if (!SelfTestCaptureFetch(kUrl, FetchSite{"http://a.duetos.local/page", false}, kRespPlainC, req) ||
            !StrContainsI(req, "w2fstrict=1") || !StrContainsI(req, "w2flax=1") || StrContainsI(req, "w2fxs="))
            c2_ok = false;
        // Schemeful: an https page is cross-site to this http URL.
        if (!SelfTestCaptureFetch(kUrl, FetchSite{"https://selftest.duetos.local/", false}, kRespPlainC, req) ||
            StrContainsI(req, "w2flax="))
            c2_ok = false;

        // Drop every synthetic cookie (including any a failed check let in)
        // and re-persist, as Test A does.
        static const char* const kDrop[] = {"w2fsec=; Max-Age=0; Path=/", "w2fnewsec=; Max-Age=0; Path=/",
                                            "w2fstrict=; Max-Age=0; Path=/", "w2flax=; Max-Age=0; Path=/",
                                            "w2fxs=; Max-Age=0; Path=/"};
        for (const char* drop : kDrop)
            net::CookieSetFromHeader(kHost, "/", drop, now, /*is_secure=*/true);
        net::CookieJarSave();
        // Probe value: 0xC1 / 0xC2 names the failed sub-check.
        if (!c1_ok)
        {
            SerialWrite("[browser] cookie check C1 (D-S4 secure-over-http) did not hold\n");
            KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xC1u);
        }
        if (!c2_ok)
        {
            SerialWrite("[browser] cookie check C2 (D-S8 samesite) did not hold\n");
            KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xC2u);
        }
        if (!c1_ok || !c2_ok)
            pass = false;
    }

    // Test E: file downloads.
    //
    // E1 — pure-compute table tests for the render-vs-download
    // predicate and the 8.3 filename derivation (the exact logic
    // DoFetch routes through). E2 — drive the FULL download path
    // (FetchUrl over an injected attachment response -> ShouldDownload
    // -> DeriveDownloadFilename -> SaveDownloadAs) and assert the file
    // landed on the FAT32 root.
    {
        // E1: decision predicate.
        if (!IsRenderableType(nullptr) || !IsRenderableType(""))
            pass = false; // missing type renders (legacy HTML).
        if (!IsRenderableType("text/html; charset=utf-8") || !IsRenderableType("text/plain"))
            pass = false;
        if (IsRenderableType("application/pdf") || IsRenderableType("image/png"))
            pass = false;
        if (ShouldDownload("text/html", nullptr)) // renderable, no disposition
            pass = false;
        if (!ShouldDownload("application/octet-stream", nullptr)) // non-text type
            pass = false;
        if (!ShouldDownload("text/html", "attachment; filename=\"x.txt\"")) // attachment wins
            pass = false;

        // E1: filename derivation. Content-Disposition filename wins,
        // sanitised + truncated to 8.3.
        char fn[16];
        DeriveDownloadFilename("http://h/p", "application/octet-stream", "attachment; filename=\"report.pdf\"", 7, fn,
                               sizeof(fn));
        if (!StrEqI(fn, "REPORT.PDF"))
            pass = false;
        // URL basename when no disposition.
        DeriveDownloadFilename("http://h/dir/photo.png", "image/png", nullptr, 7, fn, sizeof(fn));
        if (!StrEqI(fn, "PHOTO.PNG"))
            pass = false;
        // DLxxxx fallback (no usable name) with Content-Type extension.
        DeriveDownloadFilename("http://h/", "application/zip", nullptr, 42, fn, sizeof(fn));
        if (!StrEqI(fn, "DL0042.ZIP"))
            pass = false;

        // E2: full download path over an injected attachment response.
        static const char kDlBody[] = "BINARYPAYLOAD";
        static const char kDlResp[] = "HTTP/1.1 200 OK\r\n"
                                      "Content-Type: application/octet-stream\r\n"
                                      "Content-Disposition: attachment; filename=\"hi.bin\"\r\n"
                                      "Content-Length: 13\r\n"
                                      "\r\n"
                                      "BINARYPAYLOAD";
        CannedResp dlhop{kDlResp, StrLen(kDlResp), 0};
        net::http::HttpTransport tdl{};
        tdl.read = CannedRespRead;
        tdl.write = CannedRespWrite;
        tdl.ctx = &dlhop;

        u8 dlraw[256];
        u32 dlgot = 0;
        u16 dlcode = 0;
        bool dltrunc = false;
        char ct[128] = {};
        char cd[256] = {};
        const FetchStatus dlst =
            FetchUrl("http://selftest.duetos.local/file", kBrowserNav, dlraw, sizeof(dlraw), &dlgot, &dlcode, &dltrunc,
                     &tdl, nullptr, nullptr, ct, sizeof(ct), cd, sizeof(cd));
        if (dlst != FetchStatus::Ok || dlcode != 200 || dlgot != StrLen(kDlBody))
            pass = false;
        // The headers must have been captured and classified as a
        // download with the disposition-supplied filename.
        if (!ShouldDownload(ct, cd))
            pass = false;
        char dlfn[16];
        DeriveDownloadFilename("http://selftest.duetos.local/file", ct, cd, 1, dlfn, sizeof(dlfn));
        if (!StrEqI(dlfn, "HI.BIN"))
            pass = false;

        // Drive the real save + probe FAT32 for the result. Skip the
        // disk assertion when no volume is mounted (the predicate /
        // filename checks above already validate the logic).
        namespace fat = fs::fat32;
        const fat::Volume* dv = fat::Fat32Volume(0);
        if (dv != nullptr)
        {
            // Reserved names and unauthenticated root saves must fail closed.
            if (SaveDownloadAs(dlraw, dlgot, "COOKIES.TXT") || SaveDownloadAs(dlraw, dlgot, "SESSION.CFG") ||
                SaveDownloadAs(dlraw, dlgot, "GUARD.DAT"))
                pass = false;
            fat::DirEntry pre_dl{};
            const bool pre_dir = fat::Fat32LookupPath(dv, kDownloadDir, &pre_dl);
            char p1[64] = {};
            char p2[64] = {};
            (void)JoinDirAndLeaf(kDownloadDir, dlfn, p1, sizeof(p1));
            (void)JoinDirAndLeaf(kDownloadDir, "HI-1.BIN", p2, sizeof(p2));
            if (!fat::Fat32LookupPath(dv, p1, &pre_dl) && !fat::Fat32LookupPath(dv, p2, &pre_dl))
            {
                char leaf1[68] = {};
                char leaf2[68] = {};
                const bool s1 = SaveDownloadToDir(dv, kDownloadDir, dlraw, dlgot, dlfn, leaf1, sizeof(leaf1));
                const bool s2 = SaveDownloadToDir(dv, kDownloadDir, dlraw, dlgot, dlfn, leaf2, sizeof(leaf2));
                fat::DirEntry probe1{};
                fat::DirEntry probe2{};
                if (!s1 || !s2 || !StrEqI(leaf1, "HI.BIN") || !StrEqI(leaf2, "HI-1.BIN") ||
                    !fat::Fat32LookupPath(dv, p1, &probe1) || !fat::Fat32LookupPath(dv, p2, &probe2))
                    pass = false;
                if (s2)
                    fat::Fat32DeleteAtPath(dv, p2);
                if (s1)
                    fat::Fat32DeleteAtPath(dv, p1);
                if (!pre_dir)
                    fat::Fat32RmdirAtPath(dv, kDownloadDir);
            }
        }
    }

    // Pass D: drive a synthetic click on the HIST nav button
    // via the WidgetGroup dispatch chain. ClickHistory flips
    // g_state.mode to Mode::History (when not fetch-in-flight),
    // so the test verifies the dispatch path is wired end-to-end
    // AND that the click mutates the browser state. Restore the
    // mode + selection so the live desktop is unchanged when
    // the test returns.
    const Mode saved_mode = g_state.mode;
    const u32 saved_selection = g_state.list_selection;
    const bool saved_in_flight = g_state.fetch_in_flight;
    BindBrowserOnce();
    // Anchor the toolbar at (0, 22, 640, 438) — same shape
    // boot_bringup.cpp registers the live Browser window with
    // (640x460 minus 22 px title bar). HIST is nav index 3.
    RebindBrowserBounds(0U, 22U, 640U, 438U);
    g_state.mode = Mode::View;
    g_state.fetch_in_flight = false;
    constexpr u32 kHistIdx = 3U;
    const u32 hx = kToolbarPadX + kHistIdx * (kToolbarBtnW + kToolbarBtnGap) + kToolbarBtnW / 2U;
    const u32 hy = 22U + kToolbarPadY + kToolbarBtnH / 2U;
    const Event h_move{EventKind::MouseMove, hx, hy, 0U, 0U};
    const Event h_down{EventKind::MouseDown, hx, hy, 0U, 0U};
    const Event h_up{EventKind::MouseUp, hx, hy, 0U, 0U};
    if (g_browser.DispatchEvent(h_move) != EventResult::Consumed)
        pass = false;
    if (g_browser.DispatchEvent(h_down) != EventResult::Consumed)
        pass = false;
    if (g_browser.DispatchEvent(h_up) != EventResult::Consumed)
        pass = false;
    if (g_state.mode != Mode::History)
        pass = false;

    // URL-bar composer + footer composer must produce non-empty
    // text after a refresh.
    g_state.mode = Mode::UrlEdit;
    StrCopyCap(g_state.url, kUrlCap, "example.com");
    g_state.url_len = StrLen(g_state.url);
    RefreshUrlBarText();
    // Expect '>' prefix + ' ' + URL + '_' caret.
    if (g_urlbar_text[0] != '>' || g_urlbar_text[1] != ' ' || g_urlbar_text[2] != 'e')
        pass = false;
    RefreshFooterText();
    if (g_footer_text[0] == '\0')
        pass = false;

    // Restore pre-test state so the live UI is unchanged when
    // the umbrella selftest returns.
    g_state.mode = saved_mode;
    g_state.list_selection = saved_selection;
    g_state.fetch_in_flight = saved_in_flight;
    g_state.url[0] = '\0';
    g_state.url_len = 0;

    g_self_test_passed = pass;
    if (pass)
    {
        SerialWrite("[browser] self-test OK (URL parse incl https:443 + dotted-quad + HTML strip + "
                    "widget-click + FetchUrl loopback: 301->200 redirect + Set-Cookie jar + Cookie emit + "
                    "download decision/filename + attachment save)\n");
        SerialWrite("[browser-selftest] PASS (https-route + cookies + redirect + downloads)\n");
    }
    else
    {
        SerialWrite("[browser] self-test FAILED\n");
        SerialWrite("[browser-selftest] FAIL\n");
    }
}

bool BrowserSelfTestPassed()
{
    return g_self_test_passed;
}

void BrowserRenderSelfTest()
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;

    auto cleanup = []()
    {
        DestroyTabRuntime(duetos::web::kJsDomDefaultTabId);
        g_state.render_ready = false;
        g_state.render_dl = nullptr;
        g_state.render_total_h = 0;
        g_state.page_ctx = nullptr;
        g_state.page_doc = nullptr;
        g_state.link_count = 0;
        g_state.focus_link = kNoLink;
        g_images.count = 0;
    };

    auto fail = [&](u32 check)
    {
        SerialWrite("[browser-render-selftest] FAIL check=");
        SerialWriteHex(check);
        SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, check);
        cleanup();
    };

    // A canned page exercising the full pipeline: an author stylesheet
    // (a styled box + a red h1), a heading, the box, and a script that
    // mutates the h1's text. If the script runs before layout, the
    // display list will carry a "Changed" TextRun, not "Hi".
    const char* html =
        "<html><head><style>.box{background:#3366cc;width:200px;height:40px} h1{color:#ff0000}</style></head>"
        "<body><h1 id=t>Hi</h1><div class=box></div>"
        "<script>document.getElementById('t').textContent='Changed'</script></body></html>";

    const u32 vw = 320;
    RenderPage(html, StrLen(html), "http://example.com/", vw);

    if (!g_state.render_ready || g_state.render_dl == nullptr)
    {
        fail(1);
        return;
    }
    const duetos::web::DisplayList& dl = *g_state.render_dl;

    // --- Check 1: a FillRect of #3366CC (the .box background) exists,
    // sized to the styled 200x40 box. ---
    const duetos::web::DisplayItem* box = nullptr;
    for (u32 i = 0; i < dl.count; ++i)
    {
        const auto& it = dl.items[i];
        if (it.cmd == duetos::web::DisplayCmd::FillRect && it.color.r == 0x33 && it.color.g == 0x66 &&
            it.color.b == 0xCC)
        {
            box = &it;
            break;
        }
    }
    if (box == nullptr)
    {
        fail(2);
        return;
    }
    if (box->rect.w != 200 || box->rect.h != 40)
    {
        fail(3);
        return;
    }

    // --- Check 2: the heading run is RED and reflects the script
    // mutation ('Changed', not 'Hi') — proving parse->style->script->
    // layout end-to-end. ---
    const duetos::web::DisplayItem* heading = nullptr;
    for (u32 i = 0; i < dl.count; ++i)
    {
        const auto& it = dl.items[i];
        if (it.cmd == duetos::web::DisplayCmd::TextRun && it.color.r == 0xFF && it.color.g == 0x00 &&
            it.color.b == 0x00)
        {
            heading = &it;
            break;
        }
    }
    if (heading == nullptr)
    {
        fail(4);
        return;
    }
    if (heading->textLen != 7 || heading->text[0] != 'C' || heading->text[1] != 'h')
    {
        SerialWrite("[browser-render-selftest] DIAG heading='");
        for (u32 i = 0; i < heading->textLen && i < 32; ++i)
        {
            char ch[2] = {heading->text[i], '\0'};
            SerialWrite(ch);
        }
        SerialWrite("' len=");
        SerialWriteHex(heading->textLen);
        SerialWrite("\n");
        // Script did not run (still "Hi") or text wrong.
        fail(5);
        return;
    }

    // --- Check 3: PAINT the display list into a canvas and assert the
    // pixels: the .box background colour lands at the box rect, and the
    // heading draws red glyph pixels. ---
    duetos::web::PaintMetrics pm;
    pm.glyphW = 8;
    pm.glyphH = 16;
    pm.baseFontPx = 16;

    const u32 cw = vw;
    const u32 chh = 256;
    // Clear the canvas to opaque white background.
    for (u32 i = 0; i < cw * chh; ++i)
    {
        g_canvas[i * 4 + 0] = 0xFF;
        g_canvas[i * 4 + 1] = 0xFF;
        g_canvas[i * 4 + 2] = 0xFF;
        g_canvas[i * 4 + 3] = 0xFF;
    }
    duetos::web::PaintToCanvas(dl, g_canvas, cw, chh, /*scrollY=*/0, pm, ImageProviderFn, nullptr);

    // The box FillRect's interior must be #3366CC.
    {
        const i32 px = box->rect.x + box->rect.w / 2;
        const i32 py = box->rect.y + box->rect.h / 2;
        if (px >= 0 && py >= 0 && static_cast<u32>(px) < cw && static_cast<u32>(py) < chh)
        {
            const u8* p = g_canvas + (static_cast<u32>(py) * cw + static_cast<u32>(px)) * 4u;
            if (p[0] != 0x33 || p[1] != 0x66 || p[2] != 0xCC)
            {
                fail(6);
                return;
            }
        }
        else
        {
            fail(6);
            return;
        }
    }

    // The heading region must contain red glyph pixels.
    {
        bool foundRed = false;
        const i32 y0 = heading->rect.y;
        const i32 y1 = y0 + 16;
        const i32 x0 = heading->rect.x;
        const i32 x1 = x0 + static_cast<i32>(heading->textLen) * 8;
        for (i32 yy = y0; yy < y1 && yy >= 0 && static_cast<u32>(yy) < chh && !foundRed; ++yy)
        {
            for (i32 xx = x0; xx < x1 && xx >= 0 && static_cast<u32>(xx) < cw; ++xx)
            {
                const u8* p = g_canvas + (static_cast<u32>(yy) * cw + static_cast<u32>(xx)) * 4u;
                if (p[0] == 0xFF && p[1] == 0x00 && p[2] == 0x00)
                {
                    foundRed = true;
                    break;
                }
            }
        }
        if (!foundRed)
        {
            fail(7);
            return;
        }
    }

    // Leave g_state and Slot 0 clean — this ran against canned HTML, not a real
    // navigation, so release the default TabRuntime/JsDomContext slot too.
    cleanup();

    SerialWrite("[browser-render-selftest] PASS (parse->style->script->layout->paint: box bg pixels, "
                "red heading glyphs, script mutation 'Changed')\n");
}

void BrowserLinksSelfTest()
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;

    auto fail = [](u32 check)
    {
        SerialWrite("[browser-links-selftest] FAIL check=");
        SerialWriteHex(check);
        SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, check);
    };

    // Snapshot live state we touch so the desktop is unchanged after.
    const Mode saved_mode = g_state.mode;
    const bool saved_in_flight = g_state.fetch_in_flight;
    char saved_url[kUrlCap];
    StrCopyCap(saved_url, kUrlCap, g_state.url);
    const u32 saved_url_len = g_state.url_len;
    char saved_fetch_url[kUrlCap];
    StrCopyCap(saved_fetch_url, kUrlCap, g_state.fetch_url);

    // A canned page: a heading (text), a root-relative link, and an
    // absolute link. The page URL is http://example.com/dir/page so the
    // root-relative href resolves to http://example.com/next.
    const char* html = "<html><body><h1>Welcome</h1>"
                       "<p>Some intro text. <a href=\"/next\">next page</a> tail.</p>"
                       "<p><a href=\"http://other.example/abs\">absolute</a></p>"
                       "</body></html>";
    const char* page_url = "http://example.com/dir/page";

    // Guard StartFetch so FollowLink mutates the pending-nav fields but
    // never spawns a real fetch worker during the boot self-test.
    g_state.fetch_in_flight = true;
    RenderPage(html, StrLen(html), page_url, 320);
    g_state.fetch_in_flight = false; // RenderPage cleared render_ready path; reset for FollowLink

    if (!g_state.render_ready || g_state.render_dl == nullptr)
    {
        fail(1);
        goto restore;
    }

    // --- Check 1: two link rects were produced. ---
    if (g_state.link_count < 2)
    {
        SerialWrite("[browser-links-selftest] DIAG link_count=");
        SerialWriteHex(g_state.link_count);
        SerialWrite("\n");
        fail(2);
        goto restore;
    }

    // --- Check 2: one rect resolves the root-relative href to the
    // expected absolute URL, with a plausible (non-empty) rect. ---
    {
        u32 next_idx = kNoLink;
        u32 abs_idx = kNoLink;
        for (u32 i = 0; i < g_state.link_count; ++i)
        {
            if (StrEqI(g_state.link_rects[i].href, "http://example.com/next"))
                next_idx = i;
            if (StrEqI(g_state.link_rects[i].href, "http://other.example/abs"))
                abs_idx = i;
        }
        if (next_idx == kNoLink || abs_idx == kNoLink)
        {
            fail(3);
            goto restore;
        }
        const duetos::web::Rect& r = g_state.link_rects[next_idx].rect;
        if (r.w <= 0 || r.h <= 0 || r.y < 0)
        {
            fail(4);
            goto restore;
        }

        // --- Check 3: hit-testing inside the rect (document coords) maps
        // to this link. We test the document-coord predicate the same way
        // HitTestLink does, independent of live window bounds. ---
        const i32 cx_doc = r.x + r.w / 2;
        const i32 cy_doc = r.y + r.h / 2;
        bool hit = false;
        for (u32 i = 0; i < g_state.link_count; ++i)
        {
            const duetos::web::Rect& rr = g_state.link_rects[i].rect;
            if (cx_doc >= rr.x && cx_doc < rr.x + rr.w && cy_doc >= rr.y && cy_doc < rr.y + rr.h)
            {
                if (i == next_idx)
                    hit = true;
            }
        }
        if (!hit)
        {
            fail(5);
            goto restore;
        }

        // --- Check 4: the navigation target a click/Enter would follow is
        // the resolved absolute URL. FollowLink hands link_rects[idx].href
        // straight to StartFetch, so that href IS the target — assert it
        // without spawning a fetch worker (kept fetch_in_flight=true so
        // StartFetch / FollowLink no-op, exercising the navigate-path
        // guard at the same time). ---
        g_state.fetch_in_flight = true; // suppress the worker spawn
        const u32 url_len_before = g_state.url_len;
        FollowLink(next_idx); // must no-op while a fetch is "in flight"
        if (g_state.url_len != url_len_before)
        {
            fail(6); // FollowLink ignored the in-flight guard
            goto restore;
        }
        if (!StrEqI(g_state.link_rects[next_idx].href, "http://example.com/next"))
        {
            SerialWrite("[browser-links-selftest] DIAG target='");
            SerialWrite(g_state.link_rects[next_idx].href);
            SerialWrite("'\n");
            fail(7);
            goto restore;
        }

        // --- Check 5: keyboard focus cycling lands on a real link, so
        // 'n' then Enter would follow link_rects[focus_link]. ---
        g_state.focus_link = kNoLink;
        FocusCycleLink(true);
        if (g_state.focus_link >= g_state.link_count)
        {
            fail(8);
            goto restore;
        }
    }

    SerialWrite("[browser-links-selftest] PASS (anchor->link rect, root-relative + absolute href resolution, "
                "doc hit-test, FollowLink pending-nav target, focus-cycle)\n");

restore:
    // Restore the live desktop state and release Slot 0's TabRuntime /
    // JsDomContext so boot selftests leave zero occupied tab slots behind.
    DestroyTabRuntime(duetos::web::kJsDomDefaultTabId);
    g_state.render_ready = false;
    g_state.render_dl = nullptr;
    g_state.render_total_h = 0;
    g_state.link_count = 0;
    g_state.focus_link = kNoLink;
    g_state.page_ctx = nullptr;
    g_state.page_doc = nullptr;
    g_images.count = 0;
    g_state.mode = saved_mode;
    g_state.fetch_in_flight = saved_in_flight;
    StrCopyCap(g_state.url, kUrlCap, saved_url);
    g_state.url_len = saved_url_len;
    StrCopyCap(g_state.fetch_url, kUrlCap, saved_fetch_url);
}

// Recursively find the first element in `node`'s subtree whose `id`
// attribute matches `id`. Returns nullptr if none. Used by the click
// self-test to locate the button DOM node and read its textContent back
// without a JS round-trip. File-local (test-only helper).
static duetos::web::Node* FindById(duetos::web::Node* node, const char* id)
{
    using duetos::web::NodeKind;
    for (duetos::web::Node* c = node->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Element)
        {
            const char* cid = c->GetAttr("id");
            if (cid != nullptr && StrEqI(cid, id))
                return c;
        }
        if (duetos::web::Node* hit = FindById(c, id))
            return hit;
    }
    return nullptr;
}

// Boot self-test for the INTERACTIVE click plumbing (retain -> hit-test
// -> dispatch). Renders a small page through the SAME RenderPage path the
// live browser uses, so the JS context is created + retained and the
// <script>'s addEventListener registration persists. Then it dispatches a
// click through that retained context onto the button's DOM node and
// asserts the handler fired (by re-reading the button's textContent, which
// the handler set to "hit"), and that BrowserHitTestNode maps the button's
// rect centre back to the button node + the anchor's rect back to the
// anchor node with its href. This proves retain->hit-test->dispatch
// end-to-end WITHOUT a GUI.
void BrowserClickSelfTest()
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;

    auto fail = [](u32 check)
    {
        SerialWrite("[browser-click-selftest] FAIL check=");
        SerialWriteHex(check);
        SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, check);
    };

    // Snapshot live state we touch so the desktop is unchanged after.
    const Mode saved_mode = g_state.mode;
    const bool saved_in_flight = g_state.fetch_in_flight;
    char saved_url[kUrlCap];
    StrCopyCap(saved_url, kUrlCap, g_state.url);
    const u32 saved_url_len = g_state.url_len;
    char saved_fetch_url[kUrlCap];
    StrCopyCap(saved_fetch_url, kUrlCap, g_state.fetch_url);

    // A page with a button + a script that registers a click listener
    // (which bumps a counter and rewrites the button's textContent), plus
    // an anchor to exercise the link hit-test back-reference.
    const char* html = "<html><body>"
                       "<button id=\"b\">Go</button>"
                       "<span id=\"out\">idle</span>"
                       "<p><a id=\"lnk\" href=\"/next\">next</a></p>"
                       "<script>"
                       "document.getElementById('b').addEventListener('click',"
                       "function(){ document.getElementById('out').textContent='hit'; });"
                       "document.body.addEventListener('keydown', function(e){"
                       "document.getElementById('out').textContent+=e.key+e.code+(e.ctrlKey?'^':'');"
                       "if (e.key==='h') e.preventDefault(); });"
                       "</script>"
                       "</body></html>";
    const char* page_url = "http://example.com/dir/page";

    // Guard the fetch worker so any accidental navigation no-ops.
    g_state.fetch_in_flight = true;
    RenderPage(html, StrLen(html), page_url, 320);
    g_state.fetch_in_flight = false;

    if (!g_state.render_ready || g_state.render_dl == nullptr)
    {
        fail(1);
        goto restore;
    }

    // --- Check 1: the retained context was created + stored. ---
    if (g_state.page_ctx == nullptr || g_state.page_doc == nullptr)
    {
        fail(2);
        goto restore;
    }

    {
        // --- Check 2: locate the button node in the live DOM. ---
        duetos::web::Node* button = FindById(g_state.page_doc, "b");
        if (button == nullptr)
        {
            fail(3);
            goto restore;
        }

        // The button's textContent starts as "Go" (its first Text child).
        if (button->firstChild == nullptr || button->firstChild->text == nullptr ||
            !StrEqI(button->firstChild->text, "Go"))
        {
            fail(4);
            goto restore;
        }

        // --- Check 3: dispatch a click through the retained context. The
        // listener the <script> registered during render must still be
        // alive and fire, rewriting textContent to "hit". ---
        duetos::web::JsDomContextDispatchClick(g_state.page_ctx, button);
        // The listener rewrites a SEPARATE #out element's textContent to
        // "hit" (mutating a node other than the dispatch target, mirroring
        // the js-dom self-test's persistence case).
        duetos::web::Node* outEl = FindById(g_state.page_doc, "out");
        if (outEl == nullptr || outEl->firstChild == nullptr || outEl->firstChild->text == nullptr ||
            !StrEqI(outEl->firstChild->text, "hit"))
        {
            SerialWrite("[browser-click-selftest] DIAG out='");
            if (outEl != nullptr && outEl->firstChild != nullptr && outEl->firstChild->text != nullptr)
                SerialWrite(outEl->firstChild->text);
            SerialWrite("'\n");
            fail(5);
            goto restore;
        }

        // --- Check 6: LIVE RE-RENDER. The handler's textContent='hit'
        // marked the DOM dirty; consume the flag and re-lay-out the
        // retained doc (exactly what BrowserMouseInput does after a real
        // click). The FRESH display list must now carry a TextRun reading
        // "hit" tagged with #out's node — proving a handler's DOM change
        // reaches the SCREEN (the display list), not just the DOM tree. ---
        if (!duetos::web::JsDomContextConsumeDirty(g_state.page_ctx))
        {
            fail(10); // mutation didn't set the dirty flag
            goto restore;
        }
        if (!RelayoutFromDoc(g_state.page_doc, g_state.render_viewport_w) || g_state.render_dl == nullptr)
        {
            fail(11);
            goto restore;
        }
        {
            const duetos::web::DisplayList& rdl = *g_state.render_dl;
            bool found_hit = false;
            for (u32 i = 0; i < rdl.count; ++i)
            {
                const duetos::web::DisplayItem& it = rdl.items[i];
                if (it.cmd == duetos::web::DisplayCmd::TextRun && it.node == outEl && it.text != nullptr &&
                    it.textLen >= 3 && it.text[0] == 'h' && it.text[1] == 'i' && it.text[2] == 't')
                {
                    found_hit = true;
                    break;
                }
            }
            if (!found_hit)
            {
                fail(12); // re-render did not surface the mutated text
                goto restore;
            }
        }

        // --- Check 4: BrowserHitTestNode at the button's rect centre maps
        // back to the button node. Find the button's display item by node
        // identity to get its document rect. ---
        const duetos::web::DisplayList& dl = *g_state.render_dl;
        const duetos::web::Rect* brect = nullptr;
        for (u32 i = 0; i < dl.count; ++i)
        {
            if (dl.items[i].node == button && dl.items[i].rect.w > 0 && dl.items[i].rect.h > 0)
            {
                brect = &dl.items[i].rect;
                break;
            }
        }
        if (brect == nullptr)
        {
            fail(6);
            goto restore;
        }
        {
            const i32 bx = brect->x + brect->w / 2;
            const i32 by = brect->y + brect->h / 2;
            const char* href = nullptr;
            const duetos::web::Node* hit = BrowserHitTestNode(bx, by, &href);
            if (hit != button)
            {
                fail(7);
                goto restore;
            }
        }

        // --- Check 5: the anchor's rect centre hit-tests to a node
        // carrying the anchor's href (the link surface). ---
        const duetos::web::Rect* lrect = nullptr;
        for (u32 i = 0; i < dl.count; ++i)
        {
            if (dl.items[i].node != nullptr && dl.items[i].href != nullptr && dl.items[i].href[0] != '\0' &&
                dl.items[i].rect.w > 0 && dl.items[i].rect.h > 0)
            {
                lrect = &dl.items[i].rect;
                break;
            }
        }
        if (lrect == nullptr)
        {
            fail(8);
            goto restore;
        }
        {
            const i32 lx = lrect->x + lrect->w / 2;
            const i32 ly = lrect->y + lrect->h / 2;
            const char* href = nullptr;
            const duetos::web::Node* hit = BrowserHitTestNode(lx, ly, &href);
            if (hit == nullptr || href == nullptr || href[0] == '\0')
            {
                fail(9);
                goto restore;
            }
        }
    }

    // --- Check 7: keys. A key press runs the page's keydown listener once, by
    // either way in, and preventDefault() keeps 'h' from opening History. What
    // is typed in the address bar stays there. ---
    {
        g_state.mode = Mode::View;
        (void)BrowserFeedChar('h');
        const bool stayed = g_state.mode == Mode::View;
        (void)BrowserFeedKey('k', duetos::drivers::input::kKeyModCtrl);
        (void)BrowserFeedKey(duetos::drivers::input::kKeyArrowDown, 0);
        g_state.mode = Mode::UrlEdit;
        (void)BrowserFeedKey(duetos::drivers::input::kKeyArrowLeft, 0);
        g_state.mode = Mode::View;
        const duetos::web::Node* outEl = FindById(g_state.page_doc, "out");
        const char* got = outEl != nullptr && outEl->firstChild != nullptr ? outEl->firstChild->text : nullptr;
        if (!stayed || got == nullptr || !StrEqI(got, "hithKeyHkKeyK^ArrowDownArrowDown"))
        {
            SerialWrite("[browser-click-selftest] DIAG keys='");
            SerialWrite(got != nullptr ? got : "");
            SerialWrite("'\n");
            fail(13);
            goto restore;
        }
    }

    SerialWrite("[browser-click-selftest] PASS (retained ctx, addEventListener persists, dispatch fires handler "
                "via textContent readback, live re-render surfaces mutated text, hit-test node + href, keydown)\n");

restore:
    DestroyTabRuntime(duetos::web::kJsDomDefaultTabId);
    g_state.render_ready = false;
    g_state.render_dl = nullptr;
    g_state.render_total_h = 0;
    g_state.link_count = 0;
    g_state.focus_link = kNoLink;
    g_state.page_ctx = nullptr;
    g_state.page_doc = nullptr;
    g_images.count = 0;
    g_state.mode = saved_mode;
    g_state.fetch_in_flight = saved_in_flight;
    StrCopyCap(g_state.url, kUrlCap, saved_url);
    g_state.url_len = saved_url_len;
    StrCopyCap(g_state.fetch_url, kUrlCap, saved_fetch_url);
}

void BrowserMouseInput(duetos::u32 cx, duetos::u32 cy, duetos::u8 button_mask)
{
    using duetos::drivers::input::kMouseButtonLeft;
    if (!g_state.fetch_in_flight && g_logout_teardown_pending)
        CompleteDeferredLogoutTeardownLocked();
    duetos::u32 client_x = 0, client_y = 0, client_w = 0, client_h = 0;
    if (!BrowserClientRect(&client_x, &client_y, &client_w, &client_h))
        return;
    BindBrowserOnce();
    RebindBrowserBounds(client_x, client_y + kTabStripH, client_w,
                        (client_h > kTabStripH) ? (client_h - kTabStripH) : 0U);

    const bool left_down = (button_mask & kMouseButtonLeft) != 0;
    const bool press_edge = left_down && !g_prev_left_down;
    const bool release_edge = !left_down && g_prev_left_down;
    g_prev_left_down = left_down;

    const u32 client_right = client_x + client_w;
    const u32 client_bottom = client_y + client_h;
    const u32 body_top_all = client_y + kTabStripH + kToolbarH + kUrlBarH + kStatusRowH + PrivRibbonH();
    const Rect body_all{client_x, body_top_all, client_w,
                        (client_bottom > body_top_all) ? (client_bottom - body_top_all) : 0U};
    // The desktop hands every app every packet: a press or a hover over a
    // window that lies in front of this one is not for the browser.
    const bool inside_window = (cx >= client_x && cx < client_right && cy >= client_y && cy < client_bottom) &&
                               duetos::drivers::video::WindowTopmostAt(cx, cy) == g_state.handle;

    // Track in-flight header drag for either dock surface across mouse motion.
    if (left_down && !press_edge)
    {
        if (g_library.dragging)
            g_library.DragUpdate(body_all, cx, cy);
        if (g_assistant.dragging)
            g_assistant.DragUpdate(body_all, cx, cy);
    }

    if (inside_window)
    {
        const Event m{EventKind::MouseMove, cx, cy, 0U, 0U};
        g_browser.DispatchEvent(m);

        // Update tab strip, toolbar & dock-surface hover state for Aurora feedback.
        const Rect strip{client_x, client_y, client_w, kTabStripH};
        const u32 tb_top = client_y + kTabStripH;
        const u32 tb_h = kToolbarH + kUrlBarH + kStatusRowH;
        const Rect tb{client_x, tb_top, client_w, tb_h};
        g_cursor_in_tab_strip = strip.Contains(cx, cy);
        g_hover_tab = g_cursor_in_tab_strip ? g_tabs.HitTest(strip, cx, cy) : TabHit{};
        if (tb.Contains(cx, cy))
        {
            const Rect home = HomeBtnRect(tb);
            g_hover_home = (home.w > 0 && home.Contains(cx, cy));
            g_hover_omni = g_hover_home ? OmniHit{} : g_omni.HitTest(tb, cx, cy);
        }
        else
        {
            g_hover_home = false;
            g_hover_omni = OmniHit{};
        }

        if (g_library.mode != DockMode::Hidden)
        {
            g_hover_library = LibraryHitTest(g_library, body_all, cx, cy, LibraryCurrentItemCount(), g_library_scroll);
            g_cursor_in_library = (g_hover_library.kind != LibraryHitKind::None);
        }
        else
        {
            g_hover_library = LibraryHit{};
            g_cursor_in_library = false;
        }
        if (g_assistant.mode != DockMode::Hidden && !g_cursor_in_library)
        {
            const bool hasScroll = (g_assist_session.cachedTotalLines > g_assist_session.cachedVisibleLines);
            g_hover_assistant = AssistantHitTest(g_assistant, body_all, cx, cy, hasScroll);
        }
        else
        {
            g_hover_assistant = AssistantHit{};
        }
        if (ShowStartPage() && !g_cursor_in_library && g_hover_assistant.kind == AssistantHitKind::None)
        {
            const Rect startContent = DockSurface::ReflowContentRect(body_all, g_assistant, g_library);
            g_hover_start = g_startpage.HitTest(startContent, cx, cy);
        }
        else
        {
            g_hover_start = StartHit{};
        }
    }
    else
    {
        g_cursor_in_tab_strip = false;
        g_hover_tab = TabHit{};
        g_hover_omni = OmniHit{};
        g_hover_home = false;
        g_hover_library = LibraryHit{};
        g_cursor_in_library = false;
        g_hover_assistant = AssistantHit{};
        g_hover_start = StartHit{};
    }

    if (press_edge && inside_window)
    {
        if (!PressAdmitted(cx, cy))
            return;
        // Reconfirm dialog is MODAL + chrome-owned: it steals every press
        // while up. Yes => arm; anything else (Cancel or outside) => dismiss.
        // The page never sees these clicks.
        if (g_priv_confirm)
        {
            const u32 mb_top = client_y + kTabStripH + kToolbarH + kUrlBarH + kStatusRowH + PrivRibbonH();
            const Rect content{client_x, mb_top, client_w, (client_bottom > mb_top) ? client_bottom - mb_top : 0U};
            const Rect d = PrivConfirmDialogRect(content);
            const Rect yes = PrivConfirmYesRect(d);
            if (yes.Contains(cx, cy))
            {
                g_priv_confirm = false;
                // Re-check at confirm time. Never arm while fetch_in_flight:
                // a parked brokered fetch (PrivFetchExec) has a script
                // suspended on the live context, which must not be rebound.
                // Arm only for the entry the dialog named: if the live page
                // now matches another (or none), the user never saw it.
                // The dialog's own predicate decides whether "Arm access" is
                // enabled; a disabled button arms nothing.
                char origin[kPrivConfirmOriginCap];
                char words[kPrivConfirmWordsCap];
                if (PrivConfirmDescribe(origin, sizeof(origin), words, sizeof(words)) && PrivArmAffordanceVisible() &&
                    !g_state.fetch_in_flight &&
                    PageMatchPrivilegedOrigin(ActiveTabAddress(), g_state.page_redirected, g_state.page_has_spki,
                                              g_state.page_leaf_spki, nullptr) == g_priv_confirm_idx)
                    PrivArm();
            }
            else
            {
                g_priv_confirm = false; // Cancel or click-away dismisses.
            }
            return;
        }
        // Tab strip band (top): route to the tab model before the page/chrome.
        if (cy < client_y + kTabStripH)
        {
            const Rect strip{client_x, client_y, client_w, kTabStripH};
            const TabHit th = g_tabs.HitTest(strip, cx, cy);
            if (th.kind == TabHitKind::ScrollLeft)
            {
                (void)g_tabs.ScrollLeft(strip);
            }
            else if (th.kind == TabHitKind::ScrollRight)
            {
                (void)g_tabs.ScrollRight(strip);
            }
            else if (th.kind == TabHitKind::NewTab)
            {
                BrowserNewTab();
            }
            else if (th.kind == TabHitKind::Close)
            {
                if (!g_state.fetch_in_flight && g_tabs.count > 1 && th.index < g_tabs.count)
                {
                    const bool closing_active = (th.index == g_tabs.active);
                    const u32 closing_id = g_tabs.tabs[th.index].id;
                    if (!closing_active && g_tabs.active < g_tabs.count)
                    {
                        g_tabs.tabs[g_tabs.active].scrollY = g_state.scroll_y;
                        SaveActiveTabRuntime(g_tabs.tabs[g_tabs.active].id);
                    }
                    DestroyTabRuntime(closing_id);
                    g_tabs.CloseTab(th.index);
                    if (closing_active)
                        ActivateTab(g_tabs.active, /*save_outgoing_scroll=*/false);
                    else
                        g_tabs.EnsureVisible(g_tabs.active, strip);
                }
            }
            else if (th.kind == TabHitKind::Tab)
            {
                if (th.index != g_tabs.active)
                    ActivateTab(th.index);
                else
                    g_tabs.EnsureVisible(th.index, strip);
            }
            return; // the strip consumed this press; next compose repaints it.
        }
        // Toolbar band: route to the unified omnibox controls (same actions
        // as the retired AppButtons), then to the page below.
        const u32 tb_top = client_y + kTabStripH;
        const u32 tb_h = kToolbarH + kUrlBarH + kStatusRowH;
        if (cy < tb_top + tb_h)
        {
            const Rect tb{client_x, tb_top, client_w, tb_h};
            const u32 body_top = tb_top + tb_h + PrivRibbonH();
            const Rect body{client_x, body_top, client_w, (client_bottom > body_top) ? client_bottom - body_top : 0U};

            // A press on any control but the address bar itself ends an edit
            // first, so Back / Forward / Reload / the Assistant act on the
            // tab's address and not on text typed into the bar.
            if (g_state.mode == Mode::UrlEdit && g_omni.HitTest(tb, cx, cy).kind != OmniHitKind::Pill)
                SetMode(Mode::View);

            // Home button carved from the left of PillRect.
            const Rect home = HomeBtnRect(tb);
            if (home.w > 0 && home.Contains(cx, cy))
            {
                if (!g_state.fetch_in_flight)
                {
                    if (g_tabs.count > 0 && g_tabs.active < g_tabs.count)
                    {
                        g_tabs.SetTabMeta(g_tabs.active, "", "DuetOS - Home", TabAccent::Native);
                        g_tabs.tabs[g_tabs.active].scrollY = 0;
                    }
                    ShowBlankTab();
                }
                return;
            }

            // Arm affordance: the "[Arm]" chip overlays the pill's right end.
            // Check it before the omnibox hit-test (it sits inside the Pill
            // region) — a press opens the reconfirm dialog, never arms directly.
            if (PrivArmAffordanceVisible())
            {
                const u32 pillH = 26U;
                const u32 pillY = tb_top + (tb_h - pillH) / 2U;
                const Rect chip = PrivArmChipRect(EffectivePillRect(tb), pillY, pillH);
                if (chip.Contains(cx, cy))
                {
                    PrivConfirmOpen(); // open the reconfirm dialog for this origin.
                    return;
                }
            }
            const OmniHit oh = g_omni.HitTest(tb, cx, cy);
            switch (oh.kind)
            {
            case OmniHitKind::Nav:
                if (oh.navIndex == 0)
                    ClickBack();
                else if (oh.navIndex == 1)
                    ClickForward();
                else
                    ClickReload();
                break;
            case OmniHitKind::Pill:
                if (g_state.mode != Mode::UrlEdit)
                {
                    EnterUrlEdit(); // first click: focus and select the whole address
                }
                else
                {
                    // Already editing: the click places the caret at the
                    // nearest character boundary.
                    const u32 textX = EffectivePillRect(tb).x + kPillTextInset;
                    duetos::apps::LineEdit& bar = UrlBar();
                    bar.MoveTo(bar.IndexAtCell((cx + 4U > textX) ? (cx + 4U - textX) / 8U : 0U), /*extend=*/false);
                }
                break;
            case OmniHitKind::Ask:
                // ✦ toggles the Assistant dock surface + focuses its query line.
                if (g_assistant.mode == DockMode::Hidden)
                {
                    SummonAssistantPanel(body);
                }
                else
                {
                    g_assistant.Dismiss();
                    if (g_state.mode == Mode::AssistantEdit)
                        SetMode(Mode::View);
                    MaybeReflowForDockChange();
                }
                break;
            case OmniHitKind::Library:
                // ▤ toggles the interactive Library dock surface.
                if (g_library.mode == DockMode::Hidden)
                {
                    if (g_library_section == LibrarySection::Bookmarks)
                        RescanBookmarks();
                    g_library_scroll = 0U;
                    g_library.SummonWithSize(body, 42U, 62U, 220U, 170U);
                }
                else
                {
                    g_library.Dismiss();
                    MaybeReflowForDockChange();
                }
                break;
            case OmniHitKind::Menu:
                ClickBookmarks();
                break;
            default:
                break;
            }
            return; // toolbar consumed this press.
        }
        // Clicking outside the omnibox exits UrlEdit cleanly.
        if (g_state.mode == Mode::UrlEdit)
            SetMode(Mode::View);
        // Armed warning ribbon band: the only interactive element is the
        // "[Disarm]" button at its right end. Chrome-owned — the page never
        // sees a press in this band.
        if (PrivShouldRenderArmed())
        {
            const u32 rib_top = client_y + kTabStripH + kToolbarH + kUrlBarH + kStatusRowH;
            if (cy >= rib_top && cy < rib_top + kPrivRibbonH)
            {
                const Rect db = PrivDisarmBtnRect(client_x, rib_top, client_w);
                if (db.Contains(cx, cy))
                    PrivDisarm();
                return; // the ribbon absorbs the press either way.
            }
        }
        // Dockable surfaces overlay the content — handle their clicks in
        // front-to-back paint order (Library paints over Assistant) before
        // routing to the start page or rendered web page.
        {
            const u32 body_top = client_y + kTabStripH + kToolbarH + kUrlBarH + kStatusRowH + PrivRibbonH();
            const Rect body{client_x, body_top, client_w, (client_bottom > body_top) ? client_bottom - body_top : 0U};
            if (HandleLibraryClick(body, cx, cy) || HandleAssistantClick(body, cx, cy))
                return;
            // Start page (blank tab): route tile / quick-ask / prompt clicks inside the reflowed rect.
            if (ShowStartPage())
            {
                const Rect contentRect = DockSurface::ReflowContentRect(body, g_assistant, g_library);
                const StartHit sh = g_startpage.HitTest(contentRect, cx, cy);
                if (sh.kind == StartHitKind::Tile && g_startpage.tiles[sh.index].url[0] != '\0')
                {
                    if (StrEqI(g_startpage.tiles[sh.index].url, "duet://welcome"))
                        RenderWelcomePage();
                    else
                        StartFetch(g_startpage.tiles[sh.index].url);
                }
                else if (sh.kind == StartHitKind::QuickAsk)
                {
                    SummonAssistantPanel(body);
                    SubmitAssistantAction(StartPage::QuickChipQuery(sh.index));
                }
                else if (sh.kind == StartHitKind::Prompt)
                {
                    EnterUrlEdit();
                }
                return; // the start page consumes body presses.
            }
        }
        const Event d{EventKind::MouseDown, cx, cy, 0U, 0U};
        const EventResult er = g_browser.DispatchEvent(d);
        // The toolbar / chrome didn't claim this press — route it into the
        // page. Unified interactive path: map screen->doc coords, hit-test
        // the display list back to the topmost DOM node, dispatch a
        // bubbling JS `click` so page handlers fire (on buttons / divs /
        // anything, not just anchors), then — unless a handler called
        // preventDefault() — follow the element's href if it has one. This
        // also tracks keyboard focus on a clicked link so the focus ring
        // follows. When there is no interactive context (download / parse
        // failure / OOM), fall back to the link-only hit-test.
        //
        // CONCURRENCY: the whole page-interaction block is gated on
        // !fetch_in_flight. RenderPage runs on the browser-fetch worker
        // thread and bump-allocates g_render_arena (DOM + display list +
        // link_rects) for the WHOLE duration fetch_in_flight is true. If the
        // compositor thread dispatched a click in that window, a JS handler's
        // DOM mutation (innerHTML/textContent) would bump-allocate the SAME
        // arena concurrently — a two-thread arena race — and BrowserHitTestNode
        // would read a half-rebuilt render_dl / link_rects. Skipping page
        // interaction while a fetch is loading closes both. (FollowLink /
        // FollowHref already self-guard on this same flag.)
        if (er != EventResult::Consumed && !g_state.fetch_in_flight)
        {
            i32 doc_x = 0;
            i32 doc_y = 0;
            const bool in_body = ScreenToDoc(cx, cy, &doc_x, &doc_y);
            if (in_body && g_state.page_ctx != nullptr)
            {
                const char* href = nullptr;
                const duetos::web::Node* n = BrowserHitTestNode(doc_x, doc_y, &href);
                // Keep the focus ring on a clicked link.
                const u32 link_hit = HitTestLink(cx, cy);
                if (link_hit != kNoLink)
                    g_state.focus_link = link_hit;
                bool prevented = false;
                if (n != nullptr)
                {
                    duetos::web::Node* mutNode = const_cast<duetos::web::Node*>(n);
                    duetos::web::JsDomContextDispatchEvent(g_state.page_ctx, mutNode, "mousedown");
                    if (g_logout_teardown_pending)
                    {
                        CompleteDeferredLogoutTeardownLocked();
                        return;
                    }
                    if (g_state.page_ctx == nullptr)
                        return;
                    // DispatchClick takes a mutable Node*; the back-ref is
                    // const only to keep layout from mutating it.
                    prevented = duetos::web::JsDomContextDispatchClick(g_state.page_ctx, mutNode);
                    if (g_logout_teardown_pending)
                    {
                        CompleteDeferredLogoutTeardownLocked();
                        return;
                    }
                    if (g_state.page_ctx == nullptr)
                        return;
                    // If a listener mutated the DOM (textContent/innerHTML/
                    // setAttribute/classList), re-lay-out the retained doc so
                    // the change reaches the screen on the next compose. Safe
                    // here: we hold the compositor context and !fetch_in_flight
                    // (the enclosing guard), so the fetch worker is not racing
                    // the same arenas.
                    if (duetos::web::JsDomContextConsumeDirty(g_state.page_ctx))
                    {
                        (void)RelayoutFromDoc(g_state.page_doc, g_state.render_viewport_w);
                        SaveActiveTabRuntime(ActiveTabHandleId());
                    }
                }
                if (!prevented && href != nullptr && href[0] != '\0')
                    FollowHref(href);
            }
            else
            {
                // No interactive context — link-only navigation.
                const u32 hit = HitTestLink(cx, cy);
                if (hit != kNoLink)
                {
                    g_state.focus_link = hit;
                    FollowLink(hit);
                }
            }
        }
    }
    if (release_edge)
    {
        bool dock_changed = false;
        if (g_library.dragging)
        {
            g_library.DragEnd(body_all);
            dock_changed = true;
        }
        if (g_assistant.dragging)
        {
            g_assistant.DragEnd(body_all);
            dock_changed = true;
        }
        if (dock_changed)
            MaybeReflowForDockChange();
        // Always dispatch MouseUp so a button pressed inside
        // the toolbar and dragged off clears its Pressed flag.
        const Event u{EventKind::MouseUp, cx, cy, 0U, 0U};
        g_browser.DispatchEvent(u);
        if (inside_window && !g_state.fetch_in_flight && g_state.page_ctx != nullptr)
        {
            i32 doc_x = 0;
            i32 doc_y = 0;
            if (ScreenToDoc(cx, cy, &doc_x, &doc_y))
            {
                const duetos::web::Node* n = BrowserHitTestNode(doc_x, doc_y, nullptr);
                if (n != nullptr)
                {
                    duetos::web::JsDomContextDispatchEvent(g_state.page_ctx, const_cast<duetos::web::Node*>(n),
                                                           "mouseup");
                    if (g_logout_teardown_pending)
                    {
                        CompleteDeferredLogoutTeardownLocked();
                        return;
                    }
                    if (g_state.page_ctx != nullptr && duetos::web::JsDomContextConsumeDirty(g_state.page_ctx))
                    {
                        (void)RelayoutFromDoc(g_state.page_doc, g_state.render_viewport_w);
                        SaveActiveTabRuntime(ActiveTabHandleId());
                    }
                }
            }
        }
    }
}

bool BrowserConfigureRemoteAssistantFromSealed(const duetos::u8* envelope, duetos::u32 envLen, const char* passphrase,
                                               duetos::u32 passLen)
{
    return AssistantRemoteConfigureFromSealed(envelope, envLen, passphrase, passLen, &BrowserRemoteLlmTransport,
                                              nullptr);
}

bool BrowserTick(duetos::u64 now_ms)
{
    // Caller holds CompositorLock. Same gate as the click path: while a
    // navigation worker runs it owns the page being replaced, so a timer
    // callback's DOM mutation must wait. (An image batch does not block this:
    // it only touches the image cache, under this lock.)
    if (g_state.fetch_in_flight)
        return false;
    if (g_logout_teardown_pending)
    {
        CompleteDeferredLogoutTeardownLocked();
        return true;
    }
    // A kill switch landed while fetch_in_flight was owned: re-render sandboxed now.
    if (g_priv_reload_pending)
    {
        g_priv_reload_pending = false;
        Reload();
        return true;
    }
    // An address entered while the previous page was loading: go there now.
    // A tab asked for meanwhile opens first; an address entered since then
    // was typed in its bar and loads in it. All of that belongs to the session
    // it was typed in: after a shell `su` / `login` the reset drops it here,
    // before any of it has been copied into the new session.
    if ((g_new_tab_pending || g_queued_nav[0] != '\0') && core::LoginDesktopFollowSession())
        return true;
    const bool opened_tab = OpenPendingNewTabLocked();
    if (StartQueuedNavigationLocked() || opened_tab)
        return true;
    // Images the browser-img worker published since the last tick: repaint.
    bool repaint = g_img_arrived;
    g_img_arrived = false;
    // The window was resized since the last layout: re-lay out to the new
    // body band so fixed / sticky boxes and wrapping track the real size.
    if (MaybeReflowForDockChange())
        repaint = true;
    if (g_state.page_ctx != nullptr && g_state.page_doc != nullptr &&
        duetos::web::JsDomContextRunTimers(g_state.page_ctx, now_ms) != 0)
    {
        if (g_logout_teardown_pending)
        {
            CompleteDeferredLogoutTeardownLocked();
            return true;
        }
        if (duetos::web::JsDomContextConsumeDirty(g_state.page_ctx))
        {
            // Deferred images: never network I/O under the compositor lock.
            (void)RelayoutFromDoc(g_state.page_doc, g_state.render_viewport_w, ImagePrewarm::Defer);
            SaveActiveTabRuntime(ActiveTabHandleId());
            repaint = true;
        }
    }
    if (g_logout_teardown_pending)
    {
        CompleteDeferredLogoutTeardownLocked();
        return true;
    }
    // Misses queued by the last paint (ImageLookupFn) go to the worker.
    KickImageFetch();
    return repaint;
}

void BrowserTeardownRemoteAssistant()
{
    AssistantRemoteTeardown();
}

void BrowserPurgeHttpState(duetos::u64 session_generation)
{
    if (!__atomic_load_n(&g_browser_http_close_cb_set, __ATOMIC_ACQUIRE))
    {
        g_browser_http_pool.SetCloseCallback(BrowserHttpClose, nullptr);
        __atomic_store_n(&g_browser_http_close_cb_set, true, __ATOMIC_RELEASE);
    }
    {
        const auto irq = sync::SpinLockAcquire(g_browser_http_gen_lock);
        g_browser_http_pool_inited = true;
        g_browser_http_generation = session_generation;
        sync::SpinLockRelease(g_browser_http_gen_lock, irq);
    }
    g_browser_http_pool.PurgeForSessionChange(session_generation);
    g_browser_http_cache.PurgeForSessionChange(session_generation);
}

namespace
{

// Volatile byte stores so the compiler cannot drop a scrub as a dead store.
void ScrubBytes(void* p, u32 n)
{
    volatile u8* b = static_cast<volatile u8*>(p);
    for (u32 i = 0; i < n; ++i)
        b[i] = 0;
}

void CompleteDeferredLogoutTeardownLocked()
{
    g_logout_teardown_pending = false;
    g_priv_reload_pending = false;
    // All tabs down to one start-page tab. Every per-tab runtime is wiped
    // (URL, status and history strings, link table), not only released.
    for (u32 i = 0; i < kMaxTabs; ++i)
    {
        if (g_tab_runtimes[i].in_use)
            DestroyTabRuntime(g_tab_runtimes[i].tab_id);
        ScrubBytes(g_tab_runtimes[i].url, sizeof(g_tab_runtimes[i].url));
        ScrubBytes(g_tab_runtimes[i].page_url, sizeof(g_tab_runtimes[i].page_url));
        ScrubBytes(g_tab_runtimes[i].status, sizeof(g_tab_runtimes[i].status));
        ScrubBytes(g_tab_runtimes[i].history, sizeof(g_tab_runtimes[i].history));
        ScrubBytes(g_tab_runtimes[i].link_rects, sizeof(g_tab_runtimes[i].link_rects));
    }
    DestroyTabRuntime(duetos::web::kJsDomDefaultTabId);
    while (g_tabs.count > 1)
        g_tabs.CloseTab(g_tabs.count - 1);
    if (g_tabs.count == 0)
    {
        (void)g_tabs.AddTab("", "DuetOS - Home", TabAccent::Native);
    }
    else
    {
        g_tabs.SetTabMeta(0, "", "DuetOS - Home", TabAccent::Native);
        g_tabs.ClearTabFavicon(0);
        g_tabs.tabs[0].scrollY = 0;
    }
    ScrubBytes(g_state.history, sizeof(g_state.history));
    g_state.history_count = 0;
    g_state.history_idx = 0;
    ScrubBytes(g_images.page_url, sizeof(g_images.page_url));
    ShowBlankTab();
    g_pages.Clear();
    ScrubBytes(g_state.url, sizeof(g_state.url));
    g_state.url_len = 0;
    // The address that was waiting, a tab that was, and the bar's caret are
    // the previous user's too.
    ScrubBytes(g_queued_nav, sizeof(g_queued_nav));
    g_new_tab_pending = false;
    g_url_edit = duetos::apps::LineEdit{};
    ScrubBytes(g_state.status, sizeof(g_state.status));
    ScrubBytes(g_notice, sizeof(g_notice)); // can name a downloaded file
    g_state.status_code = 0;
    ScrubBytes(g_state.link_rects, sizeof(g_state.link_rects));
    g_state.link_count = 0;
    g_state.focus_link = kNoLink;
    g_assist_session.Scrub();
    g_assistant.Dismiss();
    g_library.Dismiss();
}

} // namespace

void BrowserResetForLogout()
{
    // Revoke privileged authority immediately regardless of fetch_in_flight.
    g_priv.Disarm();
    ++g_priv_epoch;
    g_priv_confirm = false;
    g_priv_reload_pending = false;
    PrivBindingTeardownCurrent();

    // An in-flight navigation or parked brokered fetch belongs to the previous
    // session: ask the worker to drop its response and fence every later write.
    if (g_state.fetch_in_flight)
        g_state.stop_requested = true;
    ++g_reset_epoch;
    FetchCancelAllLocked();
    ImageFetchCancelLocked();
    CancelPendingDownloadLocked();

    // Drop every tab's page source and address immediately.
    g_pages.Clear();

    // Scrub download history immediately (dual:s02:4+2).
    ScrubBytes(&g_downloads, sizeof(g_downloads));
    g_downloads.Clear();

    // Scrub non-DOM session state immediately so the next user cannot see it
    // even while a parked fetch unwinds.
    for (u32 i = 0; i < kMaxTabs; ++i)
    {
        ScrubBytes(g_tab_runtimes[i].url, sizeof(g_tab_runtimes[i].url));
        ScrubBytes(g_tab_runtimes[i].page_url, sizeof(g_tab_runtimes[i].page_url));
        ScrubBytes(g_tab_runtimes[i].status, sizeof(g_tab_runtimes[i].status));
        ScrubBytes(g_tab_runtimes[i].history, sizeof(g_tab_runtimes[i].history));
        ScrubBytes(g_tab_runtimes[i].link_rects, sizeof(g_tab_runtimes[i].link_rects));
    }
    ScrubBytes(g_state.history, sizeof(g_state.history));
    g_state.history_count = 0;
    g_state.history_idx = 0;
    ScrubBytes(g_state.url, sizeof(g_state.url));
    g_state.url_len = 0;
    // The address that was waiting, a tab that was, and the bar's caret are
    // the previous user's too.
    ScrubBytes(g_queued_nav, sizeof(g_queued_nav));
    g_new_tab_pending = false;
    g_url_edit = duetos::apps::LineEdit{};
    ScrubBytes(g_state.status, sizeof(g_state.status));
    ScrubBytes(g_notice, sizeof(g_notice)); // can name a downloaded file
    g_state.status_code = 0;
    ScrubBytes(g_state.bookmarks, sizeof(g_state.bookmarks));
    g_state.bookmark_count = 0;
    ScrubBytes(g_state.link_rects, sizeof(g_state.link_rects));
    g_state.link_count = 0;
    g_state.focus_link = kNoLink;
    ScrubBytes(g_state.assistant_input, sizeof(g_state.assistant_input));
    g_state.assistant_input_len = 0;
    ScrubBytes(g_state.assistant_reply, sizeof(g_state.assistant_reply));
    ScrubBytes(g_state.assistant_query_buf, sizeof(g_state.assistant_query_buf));
    g_state.assistant_in_flight = false;
    g_assist_session.Scrub();
    g_assistant.Dismiss();
    g_library.Dismiss();
    ScrubBytes(g_state.fetch_url, sizeof(g_state.fetch_url));
    ScrubBytes(g_state.fetch_initiator, sizeof(g_state.fetch_initiator));
    g_state.list_selection = 0;
    g_state.scroll_row = 0;
    g_state.scroll_y = 0;
    g_state.render_ready = false;
    g_state.render_dl = nullptr;
    g_state.render_total_h = 0;
    g_state.mode = Mode::View;
    for (u32 i = 0; i < kImageCacheCap; ++i)
    {
        ScrubBytes(&g_images.entries[i], sizeof(g_images.entries[i]));
        g_images.entries[i].used = false;
        ScrubBytes(g_img_queue.urls[i], sizeof(g_img_queue.urls[i]));
    }
    g_images.count = 0;
    g_img_queue.count = 0;
    {
        const u32 used = (g_images.arena.used <= kImageArenaBytes) ? g_images.arena.used : kImageArenaBytes;
        ScrubBytes(g_image_arena_buf, used);
        g_images.arena = duetos::web::PngArena(g_image_arena_buf, kImageArenaBytes);
    }
    ScrubBytes(g_images.page_url, sizeof(g_images.page_url));

    // Do NOT destroy JS contexts or free per-tab DOM/layout arenas while a
    // navigation or parked privileged net.fetch still holds fetch_in_flight:
    // defer teardown until the suspended call unwinds (db:s02:00).
    if (g_state.fetch_in_flight)
    {
        g_logout_teardown_pending = true;
        return;
    }
    CompleteDeferredLogoutTeardownLocked();
}

void BrowserLogoutSelfTest()
{
    // Boot context: no worker or compositor user exists yet, so the Locked
    // cores run directly (their only requirement is exclusion, which holds).
    using arch::SerialWrite;
    u32 fail = 0;
    constexpr const char kVictimUrl[] = "http://victim.example/secret";

    // Leg A: a navigation that began before a logout must publish nothing
    // after it. The worker's epoch is captured at fetch start; the logout
    // lands "between the unlock and the history push" (here: before the
    // worker's final publish, favicon store and failure-status publish).
    const u32 worker_epoch = g_reset_epoch;
    StrCopyCap(g_state.url, kUrlCap, kVictimUrl);
    g_state.url_len = StrLen(g_state.url);
    g_pages.SetUrl(ActiveTabHandleId(), kVictimUrl);
    HistoryPush(kVictimUrl);
    g_downloads.Record("SECRET.PDF", kVictimUrl, 123u, true);
    const u32 tab_id = ActiveTabHandleId();
    SaveActiveTabRuntime(tab_id);
    BrowserResetForLogout();
    if (g_downloads.count != 0u || g_downloads.entries[0].filename[0] != '\0' || g_downloads.entries[0].url[0] != '\0')
        fail |= 32768u;

    if (FetchPublishLandedLocked(worker_epoch, tab_id, kVictimUrl, "HTTP 200", false))
        fail |= 1u;
    if (FetchPublishStatusLocked(worker_epoch, tab_id, "DNS resolve failed: ", "victim.example"))
        fail |= 2u;
    {
        u32 icon_idx = 0u;
        char icon_url[kUrlCap] = {};
        if (FetchFaviconPrepareLocked(worker_epoch, kVictimUrl, &icon_idx, icon_url, sizeof(icon_url)))
            fail |= 8192u;
        TabFavicon icon{};
        icon.valid = true;
        if (FetchFaviconStoreLocked(worker_epoch, 0u, icon))
            fail |= 16384u;
    }

    if (g_state.history_count != 0 || g_state.history[0][0] != '\0')
        fail |= 4u;
    if (g_state.status[0] != '\0' || g_state.url[0] != '\0')
        fail |= 8u;
    const TabRuntime* tr = FindTabRuntime(tab_id);
    // The tab runtime may legitimately hold the blank start page's own state;
    // what must not be there is anything the pre-logout navigation carried.
    auto leaks_victim = [](const char* s)
    {
        for (u32 i = 0; s[i] != '\0'; ++i)
        {
            const char* v = "victim";
            u32 k = 0;
            while (v[k] != '\0' && s[i + k] == v[k])
                ++k;
            if (v[k] == '\0')
                return true;
        }
        return false;
    };
    if (tr != nullptr)
    {
        bool leaked =
            tr->history_count != 0 || leaks_victim(tr->url) || leaks_victim(tr->status) || leaks_victim(tr->page_url);
        for (u32 h = 0; h < kHistoryCap; ++h)
            leaked = leaked || leaks_victim(tr->history[h]);
        if (leaked)
            fail |= 16u;
    }
    if (g_tabs.count == 0u || g_tabs.tabs[0].favicon.valid)
        fail |= 32u;
    // A worker that begins after the logout is current and does publish.
    const u32 fresh_epoch = g_reset_epoch;
    if (!FetchPublishStatusLocked(fresh_epoch, tab_id, "ok", nullptr))
        fail |= 64u;
    StatusSet("");
    SaveActiveTabRuntime(tab_id);

    // Leg B: the image cache. Plant a decoded image in the arena, a cache
    // entry and a queued miss, log out, and require nothing of it to remain.
    g_images.arena = duetos::web::PngArena(g_image_arena_buf, kImageArenaBytes);
    u8* px = g_images.arena.Alloc(64u);
    if (px == nullptr)
    {
        fail |= 128u;
    }
    else
    {
        for (u32 i = 0; i < 64u; ++i)
            px[i] = 0xABu;
        StrCopyCap(g_images.entries[0].url, kUrlCap, "http://victim.example/a.png");
        g_images.entries[0].img.rgba = px;
        g_images.entries[0].img.w = 4u;
        g_images.entries[0].img.h = 4u;
        g_images.entries[0].used = true;
        g_images.count = 1u;
        StrCopyCap(g_images.page_url, sizeof(g_images.page_url), kVictimUrl);
        ImageQueueMiss("http://victim.example/b.png");
        const u32 gen_before = g_img_gen;
        if (g_img_queue.count != 1u)
            fail |= 256u;
        BrowserResetForLogout();
        if (g_images.count != 0u || g_img_queue.count != 0u || g_img_gen == gen_before)
            fail |= 512u;
        for (u32 i = 0; i < kImageCacheCap; ++i)
        {
            if (g_images.entries[i].used || g_images.entries[i].url[0] != '\0' ||
                g_images.entries[i].img.rgba != nullptr || g_img_queue.urls[i][0] != '\0')
                fail |= 1024u;
        }
        if (g_images.arena.used != 0u || g_images.page_url[0] != '\0')
            fail |= 2048u;
        for (u32 i = 0; i < 64u; ++i)
        {
            if (px[i] != 0u)
                fail |= 4096u;
        }
    }

    if (fail == 0)
    {
        SerialWrite("[browser-logout-selftest] PASS (fetch epoch fence + image cache scrub)\n");
        return;
    }
    SerialWrite("[browser-logout-selftest] FAIL\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xB10C0000u | fail);
}

namespace
{
volatile u8 g_tls_revocation = static_cast<u8>(TlsRevocationStatus::NotChecked);
} // namespace

void BrowserSetTlsRevocationStatus(TlsRevocationStatus status)
{
    g_tls_revocation = static_cast<u8>(status);
    if (status == TlsRevocationStatus::Revoked)
        StatusSet("TLS: server certificate is REVOKED");
    else if (status == TlsRevocationStatus::Unknown)
        StatusSet("TLS: certificate revocation status unknown");
}

TlsRevocationStatus BrowserTlsRevocation()
{
    return static_cast<TlsRevocationStatus>(g_tls_revocation);
}

} // namespace duetos::apps::browser
