#pragma once

#include "drivers/video/widget.h"
#include "util/types.h"

namespace duetos::web::priv
{
struct PrivOriginPolicy;
} // namespace duetos::web::priv

/*
 * DuetOS Browser — v0.
 *
 * Minimal HTTP/HTTPS browser. Primary purpose: get the user onto
 * the web so they can download a fuller browser. The fetch path is
 * built on the reusable net modules (net::http, net::tls,
 * net::cookies, net::x509) — the browser is the UI + renderer over
 * an `HttpTransport`. Hard limits keep the implementation tractable:
 *
 *   - HTTP/1.1 GET over a plain socket (http://) OR a TLS 1.2
 *     session (https://) via TlsSocketConnect. Redirects (3xx),
 *     chunked Transfer-Encoding, and Content-Length bodies all work
 *     (net::http::HttpRequest drives them).
 *   - Cookies: the request Cookie header is built from the jar
 *     (net::CookieBuildHeader) and every Set-Cookie response header
 *     is fed back into the jar (net::CookieSetFromHeader), persisted
 *     to FAT32 via CookieJarSave.
 *   - HTTPS trust: the x509 chain verifier (net::x509::Verify) is
 *     installed into the TLS socket layer and receives the server's
 *     FULL certificate chain (leaf + intermediates) from the handshake,
 *     validating it against x509's embedded REAL roots (incl. ISRG Root
 *     X1). A real-internet leaf that chains (leaf + up to 3
 *     intermediates) to a trusted root is accepted; nameConstraints,
 *     keyUsage and EKU are enforced by the verifier. The root set is the
 *     generated Mozilla NSS server-auth store. Leaf revocation is checked
 *     by net/tls_revocation (stapled OCSP, online OCSP, CRL fallback,
 *     must-staple); a revoked leaf fails the handshake. GAP: intermediate
 *     certificates are not revocation-checked, and a PSK-resumed
 *     handshake reports NotChecked (no certificate in that handshake).
 *   - Body cap is `kHttpResponseCap` (64 KiB). Pages larger than
 *     this show a `(truncated)` banner — streamed downloads to disk
 *     are a follow-up.
 *   - File downloads: a fetched response is SAVED to the FAT32 root
 *     instead of rendered when it is marked
 *     `Content-Disposition: attachment` OR carries a non-renderable
 *     `Content-Type` (anything other than text/html, text/plain,
 *     application/xhtml+xml; a missing type renders as HTML). The
 *     filename comes from the disposition's `filename=`, else the
 *     URL path basename, else `DLNNNN.<ext>` with the extension
 *     mapped from the Content-Type; all squeezed into FAT32 8.3.
 *     The status line reads `Downloaded: <name>`. GAP: no resume,
 *     no progress UI, no body-byte MIME sniffing, 8.3 truncation.
 *   - Real rendering: pages flow through the kernel/web engine —
 *     ParseHtml -> author CSS (from <style> + inline style="") ->
 *     ComputeStyles -> <script> execution against the live DOM (so
 *     scripts mutate the page before layout, bounded by the JS step
 *     budget) -> LayoutDocument -> a paint-order DisplayList ->
 *     PaintToCanvas/PaintToWindow (kernel/web/paint). Text uses the
 *     8x8 console font; <img> resolves + fetches + decodes (PNG/JPEG)
 *     against the page URL and blits, with a placeholder box on
 *     failure. The body scrolls in pixel units over the laid-out
 *     display list. Links are hit-tested from the display list and
 *     followed on click. Floats, flexbox, grid, tables and
 *     positioning are laid out by kernel/web/layout; what the engine
 *     still lacks is listed under GAP in web/layout.h and web/css.h
 *     (monospace font only, no bidi, no :hover / @media / calc()).
 *
 * UI shape (one window, four modes):
 *
 *   View      — content viewport. Keys:
 *                 U / Tab          enter URL-edit mode
 *                 B / Backspace    back in history
 *                 F                forward in history
 *                 R                reload
 *                 H                history list mode
 *                 L                bookmark list mode
 *                 M                bookmark this page
 *                 S                save body to disk (DLNNNN.HTM)
 *                 J / K / Up / Dn  scroll
 *                 Esc              clear status
 *
 *   UrlEdit   — typing into the URL bar. Keys:
 *                 printable        insert
 *                 Backspace        erase
 *                 Enter            fetch
 *                 Esc              cancel
 *
 *   History   — modal list of visited URLs. Keys:
 *                 Up / Dn          select
 *                 Enter            load
 *                 Esc / H          back to view
 *
 *   Bookmarks — modal list of saved URLs. Keys:
 *                 Up / Dn          select
 *                 Enter            load
 *                 X                remove from bookmarks
 *                 Esc / L          back to view
 *
 * Persistence:
 *   - Bookmarks live per desktop user in `BOOKMARK/<8 hex>.TXT`, one URL
 *     per line. Loaded on first window-show, saved after every
 *     mutation. Plain ASCII `\n`-terminated so users can hand-edit.
 *   - The manual `S` save lands at the next free `DLNNNN.HTM` slot
 *     on the FAT32 root (raw body, no HTML stripping). Automatic
 *     downloads (see above) name the file from the response headers
 *     / URL and write the raw response body.
 *   - History is in-memory only — by design, intuitive for a "type
 *     a URL, see if it works" tool.
 *
 * Threading: each fetch spawns a one-shot kernel task via
 * `SchedCreate`. The input thread sets `fetch_in_flight=true` +
 * the URL, the task does DNS + TCP synchronously (with bounded
 * timeouts), writes results into the browser state, clears the
 * flag, and SchedExits. The DrawFn samples the same state under
 * the compositor lock — single-writer single-reader so a torn
 * read just means one frame paints stale text and the next is
 * correct.
 */

namespace duetos::apps::browser
{

/// Install Browser state on `handle`. Loads bookmarks from FAT32,
/// registers the content-draw callback, leaves the URL bar empty.
void BrowserInit(duetos::drivers::video::WindowHandle handle);

/// Handle of the Browser window, or `kWindowInvalid` until Init.
duetos::drivers::video::WindowHandle BrowserWindow();

/// Render a built-in welcome page through the full pipeline (parse ->
/// style -> script -> layout -> display list) and show + raise the
/// Browser window. Network-free; used by the `demo-browser=1` boot
/// cmdline so a headless screenshot can capture the rendered browser
/// without injecting a Start-menu click.
void BrowserOpenDemo();

/// Keyboard handler. Routes by current mode (see header comment).
/// Returns true iff the key was consumed.
bool BrowserFeedChar(char c);

/// Arrow-key handler. Up/Down scroll in View, navigate in
/// History/Bookmarks; Left/Right are unused in v0.
bool BrowserFeedArrow(u16 keycode);

/// Mouse-wheel handler. In View mode, scrolls the body up/down
/// by `dz` rows; in History/Bookmarks mode, steps the list
/// selection. Registered as the Browser window's WindowWheelFn
/// at BrowserInit time.
void BrowserOnWheel(duetos::i32 dz, duetos::u8 modifiers);

/// Mouse double-click handler. In Bookmarks mode, follows the
/// hit row's URL via `StartFetch`. Other modes — no-op (returns
/// false). Hit-test geometry mirrors `DrawFn`.
bool BrowserOnDoubleClick(duetos::u32 cx, duetos::u32 cy);

/// Switch to URL-edit mode and place the caret at end-of-URL —
/// the v0 backing for the conventional "Ctrl+L" focus-URL
/// shortcut. Bound by main.cpp's keyboard reader when Browser
/// is the active window. Same effect as the existing `U` /
/// `Tab` keys but accessible without losing modifier muscle
/// memory.
void BrowserFocusUrl();

/// Back / forward navigation through the in-memory history
/// stack. Bound by main.cpp's keyboard reader to Alt+Left /
/// Alt+Right when Browser is the active window. No-op at the
/// ends of the history.
void BrowserNavBack();
void BrowserNavForward();

/// Multi-tab keyboard controls: open a new blank tab (`Ctrl+T`),
/// close the active tab (`Ctrl+W`, never dropping below one tab),
/// and cycle across tabs (`Ctrl+Tab` / `Ctrl+Shift+Tab`).
void BrowserNewTab();
void BrowserCloseTab();
void BrowserCycleTab(bool reverse = false);

/// Library dock shortcuts: open or toggle the interactive Library dock
/// surface on Bookmarks (`Ctrl+B`), History (`Ctrl+H`), or Downloads (`Ctrl+J`).
void BrowserOpenLibraryBookmarks();
void BrowserOpenLibraryHistory();
void BrowserOpenLibraryDownloads();

/// Configure the Assistant's RemoteLlm backend from a sealed `DuetSecretsFile`
/// envelope (using the browser's live HTTPS/TLS transport) and tear it down
/// cleanly (scrubbing the in-memory API key via `crypto::VolatileZero`).
bool BrowserConfigureRemoteAssistantFromSealed(const duetos::u8* envelope, duetos::u32 envLen, const char* passphrase,
                                               duetos::u32 passLen);
void BrowserTeardownRemoteAssistant();

/// Modifier-aware keyboard entry point handling `Ctrl+T` (new tab),
/// `Ctrl+W` (close tab), `Ctrl+Tab` / `Ctrl+Shift+Tab` (cycle tabs),
/// `Ctrl+L` (focus omnibox), `Ctrl+R` / `F5` (reload), `Ctrl+B` / `Ctrl+H` /
/// `Ctrl+J` (Library Bookmarks / History / Downloads), `Alt+Left` /
/// `Alt+Right` (back/forward), navigation keys, and regular characters.
bool BrowserFeedKey(duetos::u16 keycode, duetos::u8 modifiers);

/// Privileged-Origin Mode kill switch (spec §13.5). Bound by the
/// global key reader to Ctrl+Shift+Esc at HIGHEST priority — BEFORE
/// any per-app / per-page key dispatch — so a malicious page can
/// never swallow the chord. Revokes ALL armed privilege the browser
/// owns and re-renders the page sandboxed. Safe to call
/// unconditionally; a no-op when nothing is armed. NOT
/// active-window-gated (the chord must work regardless of focus while
/// a privileged tab is armed).
void BrowserPrivKillSwitch();

/// Privileged-Origin Mode chrome predicate — true iff the active tab
/// is armed (drives the crimson armed chrome). Exposed for the boot
/// self-test; the chrome itself reads the internal state directly.
bool BrowserPrivShouldRenderArmed();

/// Boot self-test for the Privileged-Origin chrome + arm/disarm flow +
/// kill switch + per-navigation lifetime (logic only — pixels need
/// VBox and are out of scope). Emits `[priv-chrome-selftest] PASS`;
/// on the first failed sub-check fires KBP_PROBE_V(kBootSelftestFail,
/// <#>).
void BrowserPrivChromeSelfTest();

// Privileged-Origin chrome self-test bridges — boot self-test ONLY. They
// drive + inspect the browser's file-static arm state in isolation (no
// rendered page / history needed). Not for production callers.
namespace priv_chrome_test
{
void Arm();
void Disarm();
bool IsArmed();
void KillSwitchNoReload();
void OnNavigation(bool stillPrivilegedOrigin);
bool AffordanceVisibleFor(bool available, bool armed, bool originPriv);
bool UrlIsPrivileged(const duetos::web::priv::PrivOriginPolicy& policy, const char* url);
} // namespace priv_chrome_test

/// Boot self-test — pure compute. Validates URL parsing
/// (scheme/host/port/path extraction), HTML tag stripper +
/// entity decoder, AND (Pass D) the toolbar widget dispatch
/// path. No network I/O so it runs unconditionally.
void BrowserSelfTest();

/// Pass D umbrella accessor — true iff the most recent
/// BrowserSelfTest() invocation ran every check (including
/// the synthetic toolbar button click) without error.
bool BrowserSelfTestPassed();

/// Boot self-test for the END-TO-END render pipeline. Calls
/// RenderPage on a canned HTML page (style + heading + box + a
/// script that mutates the DOM), paints the resulting display list
/// into an in-memory canvas, and asserts: the styled box background
/// colour appears at the expected pixels; the heading renders red
/// glyph pixels; AND the script ran (the laid-out text reflects the
/// mutation), proving parse->style->script->layout->paint end-to-end.
/// Emits `[browser-render-selftest] PASS (...)`; on the first failed
/// sub-check fires KBP_PROBE_V(kBootSelftestFail, <#>). No outbound
/// network — real-internet rendering is correct-by-inspection only.
void BrowserRenderSelfTest();

/// Boot self-test for LINK navigation. RenderPage a canned page with a
/// root-relative <a href="/next"> and an absolute anchor against a known
/// page URL, then asserts: a link rect was produced per anchor with the
/// correctly RESOLVED absolute href + a plausible rect; a document-coord
/// hit-test inside the rect maps to that link; FollowLink's pending-nav
/// target is the resolved URL (asserted network-free); and the keyboard
/// focus-cycle lands on a real link. Emits `[browser-links-selftest]
/// PASS (...)`; on the first failed sub-check fires
/// KBP_PROBE_V(kBootSelftestFail, <#>). No outbound network.
void BrowserLinksSelfTest();

/// Boot self-test for INTERACTIVE click plumbing (interactivity step 3/3).
/// RenderPage a small page with a <button> + a <script> that registers a
/// click listener (via the SAME render path that retains the JS context),
/// then dispatches a click through the retained context onto the button's
/// DOM node and asserts the handler fired (the button's textContent is
/// rewritten to "hit"); also asserts BrowserHitTestNode maps the button's
/// and anchor's rect centres back to their DOM nodes (anchor with its
/// href). Proves retain->hit-test->dispatch end-to-end without a GUI.
/// Emits `[browser-click-selftest] PASS (...)`; on the first failed
/// sub-check fires KBP_PROBE_V(kBootSelftestFail, <#>). No outbound
/// network. GAP: a real on-screen window-manager click is verified only
/// via the GUI harness.
void BrowserClickSelfTest();

/// Mouse-event entry point for the Pass D toolbar + labels.
/// Called from the boot-time mouse-reader thread on every
/// motion packet. Edge-detects left-button press / release
/// internally and dispatches MouseMove / MouseDown / MouseUp
/// into the WidgetGroup so AppButton hover state tracks the
/// cursor on tactility themes. No-op before BrowserInit has
/// wired a window.
void BrowserMouseInput(duetos::u32 cursor_x, duetos::u32 cursor_y, duetos::u8 button_mask);

/// Pump the active tab's JS timers (setTimeout / setInterval) with the
/// caller's monotonic millisecond clock, re-laying-out the page when a timer
/// callback mutated the DOM. `now_ms` must be time::MonotonicNs() / 1000000 (the
/// clock page scripts are armed against at load). Thread: the compositor / UI thread (same as
/// BrowserMouseInput); a no-op while a page fetch is rendering. The desktop
/// compositor loop (core/boot_tasks.cpp) calls it every frame (see
/// JsDomContextRunTimers in web/js_dom.h for the semantics). Caller holds
/// CompositorLock; it never does network I/O: images a relayout or paint found
/// uncached are handed to a "browser-img" worker from here. Returns true when
/// a timer callback changed the DOM and the page was re-laid-out, or that
/// worker delivered images since the last tick (the caller should recompose).
bool BrowserTick(duetos::u64 now_ms);

/// Revocation outcome of the current page's TLS leaf certificate.
enum class TlsRevocationStatus : duetos::u8
{
    NotChecked = 0, // no revocation information (the default today)
    Good = 1,       // a verified OCSP/CRL answer says "good"
    Revoked = 2,    // a verified OCSP/CRL answer says "revoked"
    Unknown = 3,    // a check ran but produced no usable answer
};

/// TLS status display hook. The browser's HTTPS transport calls this once
/// per handshake (success or failure) with the leaf's revocation outcome
/// from net/tls_revocation; the browser records it and shows Revoked /
/// Unknown on the status line. Thread: the fetch worker (same affinity as
/// every other status-line writer); the value is one byte.
void BrowserSetTlsRevocationStatus(TlsRevocationStatus status);

/// The last value passed to BrowserSetTlsRevocationStatus (NotChecked
/// until the TLS layer reports one).
TlsRevocationStatus BrowserTlsRevocation();

/// Purge the browser's HTTP keep-alive connection pool and response cache on
/// auth-session transition (su / login / logout), binding subsequent cache
/// entries to `session_generation`. Safe to call from any task context;
/// never holds pool/cache locks while closing transports.
void BrowserPurgeHttpState(duetos::u64 session_generation);

/// Desktop handover scrub: close every tab but one start-page tab, drop the
/// per-tab runtimes and the in-flight navigation, and wipe the live page,
/// URL bar, history, in-RAM bookmarks, link table, image-cache URLs and
/// assistant text (every byte). Bookmarks live per user on disk
/// (BOOKMARK/<8 hex>.TXT). Caller holds the compositor lock.
void BrowserResetForLogout();

/// Boot self-test of the logout scrub: a navigation worker whose epoch was
/// captured before BrowserResetForLogout publishes nothing afterwards (status,
/// history, tab runtime, favicon), and the image cache, its arena and the
/// queued image misses are empty after the reset. Emits
/// `[browser-logout-selftest] PASS|FAIL`. Boot context, before any worker.
void BrowserLogoutSelfTest();

} // namespace duetos::apps::browser
