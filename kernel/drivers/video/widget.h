#pragma once

#include "drivers/video/gui_message_queue.h"
#include "drivers/video/win_gdi_raster.h"
#include "util/types.h"

/*
 * Minimal widget layer — v0.
 *
 * The simplest thing that introduces UI events to the tree: a
 * "button" is a rectangle with two colours (normal + pressed)
 * and an owner id. An event router takes {cursor_x, cursor_y,
 * button_mask} from the mouse reader, tests each registered
 * button's bounds, and transitions visual state on edges.
 *
 * Design choices that will be revisited:
 *   - Fixed-size widget table, no dynamic allocation. Boot-time
 *     widgets only. Every GUI grows this into a proper scene
 *     graph, but a flat array is correct at the point where
 *     "there are two buttons on screen at boot."
 *   - No event callbacks yet — the router returns the id of the
 *     widget that transitioned so the caller can switch on it.
 *     Wiring a function-pointer-per-widget when exactly one
 *     caller exists is premature abstraction.
 *   - Re-rendering a widget is done behind a CursorHide/Show
 *     bracket so the cursor's backing-pixel cache doesn't hold
 *     stale colours from before the repaint.
 *   - Buttons are drawn as filled rectangles with a 2-pixel
 *     outline. No rounded corners, no gradient, no text label
 *     (labels wait on the bitmap font slice).
 *
 * Context: kernel. Register widgets during boot, drive events
 * from the mouse reader thread.
 */

namespace duetos::drivers::gpu
{
enum class DisplaySetModeResult : u8; // drivers/gpu/modeset.h
}

namespace duetos::drivers::video
{

constexpr u32 kWidgetInvalid = 0xFFFFFFFFu;

struct ButtonWidget
{
    u32 id;         // caller-assigned, returned by the router on events
    u32 x, y, w, h; // bounds in framebuffer pixels when owner=kWindowInvalid
    u32 colour_normal;
    u32 colour_pressed;
    u32 colour_border;
    u32 colour_label;  // ink colour for the label text
    const char* label; // caller-owned, nullable (skips text draw)

    // When `owner` is a valid WindowHandle, `x` / `y` are
    // interpreted as OFFSETS from the owning window's origin —
    // the button moves with its window on every drag. When
    // `owner == kWindowInvalid` (callers must set it explicitly),
    // `x` / `y` are absolute framebuffer coordinates and the
    // button stays put regardless of which window is on top.
    // WindowClose purges this raw internal slot before ring-3 reuse, so a
    // surviving widget cannot attach to an unrelated window generation.
    u32 owner;

    bool pressed; // current visual state
    u8 _pad[3];
};

/// Register a button. Copies the descriptor into the widget table.
/// Returns true on success, false if the table is full. The `id`
/// field is echoed back by `WidgetRouteMouse` to identify which
/// button transitioned — callers own id allocation.
bool WidgetRegisterButton(const ButtonWidget& button);

/// Paint every registered widget in registration order. Intended
/// to be called once after the desktop background fill and before
/// the cursor is rendered. Idempotent.
void WidgetDrawAll();

/// Re-colour all registered window-owned button widgets after a runtime
/// theme change so legacy ButtonWidgets (e.g. Settings action column)
/// never stay stuck in boot-time palette colours.
void WidgetRethemeAll(u32 normal, u32 pressed, u32 border, u32 label);

/// Feed a mouse state sample to the router. If any widget changes
/// visual state (press or release edge), the router returns that
/// widget's id; otherwise returns `kWidgetInvalid`. Only one
/// transition per call — callers that want to see multiple should
/// loop until the router returns kWidgetInvalid (for v0 a single
/// packet can trigger at most one transition since we only track
/// a single button bit).
u32 WidgetRouteMouse(u32 cursor_x, u32 cursor_y, u8 button_mask);

/// Cursor-shape hit-test. True iff (cx, cy) lands inside any
/// alive button widget's bounds AND the button's owner window
/// (if any) is alive + visible. Used by the mouse loop to flip
/// the cursor sprite to `Hand` when hovering a clickable.
bool WidgetCursorOverButton(u32 cx, u32 cy);

/// Track cursor hover for tooltips. Called from the mouse loop
/// every packet; the implementation timestamps the first
/// hover-on-a-widget so a 1-second linger triggers a tooltip
/// in the next compose. Only what is topmost under the cursor has
/// one (overlay_order.h). True when a tooltip on the screen is not
/// valid any more: the caller composes. Compositor lock held.
bool WidgetTooltipTrack(u32 cx, u32 cy, u64 now_tick);

/// Render a tooltip if one is currently armed. Called from
/// `DesktopCompose` after every other surface paints (just
/// before the dialog overlay) so the tooltip lands above
/// chrome but below modal dialogs.
void WidgetTooltipRender();

// ---------------------------------------------------------------
// Window chrome + registry.
//
// A window is a rectangle with "Windows 98-ish" chrome: outer
// dark border, coloured title bar, light client area, a close-
// button square in the top-right. Registered windows carry a
// title string (rendered via the 8x8 font) and participate in a
// z-ordered draw stack — later registrations paint on top of
// earlier ones, and `WindowRaise` moves a window to the top.
// ---------------------------------------------------------------

constexpr u32 kWindowInvalid = 0xFFFFFFFFu;
// Window-registry cap: 21 boot-time system windows (CALCULATOR,
// NOTEPAD, …, TERMINAL, CHARACTER MAP, NETWORK STATUS, DEVICE
// MANAGER, FIREWALL — registered by boot_bringup.cpp), 1 debugger
// window (apps/dbg.cpp), and headroom for ring-3 PE windows
// registered via SYS_WIN_CREATE from user32.dll's CreateWindowExA/W
// bridge. The kMaxWindows-sized static arrays still fit comfortably
// in .bss at this size; a future slice replaces them with a dynamic
// table when a real workload exceeds the headroom.
//
// History: bumped from 16 → 40 on 2026-05-23. The original 16 was
// half the system-window count alone — TERMINAL, CHARACTER MAP,
// NETWORK STATUS, DEVICE MANAGER and FIREWALL silently failed to
// register at the old cap, and any PE that called CreateWindow
// afterward got "registry full" from window_syscall.cpp.
constexpr u32 kMaxWindows = 40;

using WindowHandle = u32;

// Public HWND encoding (positive and lossless in PE32):
//   bits  0..5  slot + 1 (0 remains NULL)
//   bits  6..23 non-zero, non-wrapping generation
//   bits 24..31 zero (keeps the GDI object tag range disjoint)
inline constexpr u32 kWindowHandleSlotBits = 6;
inline constexpr u32 kWindowHandleSlotMask = (1u << kWindowHandleSlotBits) - 1u;
inline constexpr u32 kWindowHandleGenerationShift = kWindowHandleSlotBits;
inline constexpr u32 kWindowHandleGenerationMask = (1u << 18) - 1u;
inline constexpr u32 kWindowHandleAllowedMask = 0x00FFFFFFu;

/// Encode a live compositor slot as its public opaque HWND. Returns 0 for an
/// invalid/dead slot.
u32 WindowPublicHandle(WindowHandle h);

/// Resolve and generation-check an untrusted public HWND. Values with high
/// bits set, generation zero, a dead/retired slot, or a stale generation are
/// rejected.
WindowHandle WindowResolvePublicHandle(u64 hwnd);

/// Maximum ASCII bytes stored in a window's mutable title buffer
/// (NUL included). Matches the syscall-side `kWinTitleMax` but
/// kept independent so this header has no dependency on
/// `syscall/syscall.h`.
constexpr u32 kWindowTitleStorage = 64;

/// Maximum ASCII bytes stored in a window's optional subtitle
/// buffer (NUL included). The subtitle is a Duet-era metadata
/// field — apps that opt in (Inspect: "PE32+ · x86_64", Kernel
/// Log: "/sys/klog · live") publish a one-line context string
/// next to the title. The kernel chrome path reads it lazily;
/// themes that don't render it (Classic / Slate10 / Amber)
/// simply ignore the field.
constexpr u32 kWindowSubtitleStorage = 48;

struct WindowChrome
{
    u32 x, y, w, h;
    u32 colour_border;
    u32 colour_title;     // title bar fill
    u32 colour_client;    // body fill
    u32 colour_close_btn; // close-button square fill
    u32 title_height;     // pixels from top devoted to title bar
};

/// Paint one window's chrome directly (legacy one-shot path).
/// Idempotent. No-op on zero dimensions or unavailable framebuffer.
void WindowDraw(const WindowChrome& w);

/// Paint a focus-glow ring around the rect `(x, y, w, h)`. The ring
/// is a 4-px soft shadow + a 1-px accent stroke; colour comes from
/// the active theme's `focus_glow_colour`, unless `is_pe_window` is
/// true (Win32-role windows force the accent to amber so the
/// dual-accent identity reads consistently across themes). No-op
/// when tactility is disabled at runtime (ThemeTactilityEffective
/// returns false) OR when the active theme advertises
/// `focus_glow_colour == 0` (DuetClassic opts out of glow even
/// though it enables tactility for shadows / hover).
///
/// Available for focused-input + button paint paths; not yet wired
/// into any caller — the call site lands with whichever focus-aware
/// widget needs it first (most likely the Settings app textbox).
void WindowPaintFocusGlow(u32 x, u32 y, u32 w, u32 h, bool is_pe_window);

/// Register a window + its title string. Returns a handle, or
/// `kWindowInvalid` if the table is full. The title pointer is
/// stored by reference — caller owns the memory and must keep it
/// alive for the window's lifetime. Newly-registered windows go
/// to the TOP of the z-order.
WindowHandle WindowRegister(const WindowChrome& chrome, const char* title);

/// Move `h` to the top of the z-order so the next draw pass
/// paints it last (i.e. on top of every other window). Also
/// sets `h` as the active window — the "raised == active"
/// coupling matches every desktop OS that doesn't have
/// focus-follows-mouse turned on. No-op if the handle is
/// invalid; safe to call when already topmost (refreshes
/// active state without re-ordering).
void WindowRaise(WindowHandle h);

/// Undo WindowRegister's unconditional activation for a window whose creator
/// was refused the foreground: make `h` the active window again (or none when
/// `h` is not a valid window). Caller holds CompositorLock.
void WindowRestoreActive(WindowHandle h);

/// Bury a window whose creator/shower was refused the foreground: move it to
/// the very bottom of z-order and exclude it from every kernel focus fallback
/// (close/minimize/hide/workspace switch) until WindowRaise explicitly
/// activates it. It cannot cover the user's window and cannot inherit the
/// keyboard when the active window goes away. No-op for the active window.
/// Caller holds CompositorLock.
void WindowDemoteBelowActive(WindowHandle h);

/// Make `h` visible without activating it; it is buried as by
/// WindowDemoteBelowActive. Caller holds CompositorLock.
void WindowShowNoActivateLocked(WindowHandle h);

/// Currently active window handle, or `kWindowInvalid` if
/// none. Active == focused for keyboard routing purposes and
/// highlighted in title-bar chrome.
WindowHandle WindowActive();

/// Cycle activation to the next alive window in z-order (wraps).
/// Also raises that window so it becomes topmost. No-op if zero
/// or one alive windows exist. Wired to Alt+Tab in the keyboard
/// reader.
void WindowCycleActive();

/// Set absolute position. Width / height / colours are unchanged.
/// Clamps so the window stays entirely within the framebuffer.
void WindowMoveTo(WindowHandle h, u32 x, u32 y);

/// Read back the current bounds. `x_out` / `y_out` / `w_out` /
/// `h_out` are populated on success; all four are nullable.
/// Returns false if the handle is invalid.
bool WindowGetBounds(WindowHandle h, u32* x_out, u32* y_out, u32* w_out, u32* h_out);

/// Read back the CLIENT rectangle — the exact rect the window's
/// content-draw callback is handed (inside the 2-px border, under
/// the title bar). All four out-params are nullable; returns false
/// if the handle is invalid.
///
/// Apps that hit-test their own client area must use this rather
/// than re-deriving `y + 22 + 2`: the title bar height is per-theme
/// (22 on the flat palettes, 30 across the Duet family), so a
/// hardcoded constant silently puts every click 8 px out of phase
/// with what was painted.
bool WindowGetClientRect(WindowHandle h, u32* x_out, u32* y_out, u32* w_out, u32* h_out);

/// Update the chrome colours of an existing window in place.
/// Used by the theme module when the user cycles themes — the
/// window's bounds, title pointer, and z-order position all
/// stay; only the four chrome colours change. Caller owns the
/// follow-up DesktopCompose that paints the new palette.
/// No-op if the handle is invalid.
void WindowSetColours(WindowHandle h, u32 border_rgb, u32 title_rgb, u32 client_rgb, u32 close_rgb);

/// Return the topmost window whose bounds contain (x, y), or
/// `kWindowInvalid` if none do. Walks the z-order from top to
/// bottom — matches the visual stacking order a user expects
/// when clicking on overlapping windows.
WindowHandle WindowTopmostAt(u32 x, u32 y);

/// True iff (x, y) is inside `h`'s title bar (the strip from the
/// window's top down to `title_height` pixels).
bool WindowPointInTitle(WindowHandle h, u32 x, u32 y);

/// Resize-edge hit zones. `None` = not on a border; the others
/// pick which edge to drag. The hit zone is `kWindowResizeBorderPx`
/// pixels wide; corner overlaps are resolved with a vertical
/// preference (top/bottom win over left/right) — adequate for a
/// 4-edge resize without true diagonal cursors.
enum class WindowResizeEdge : u8
{
    None = 0,
    Left = 1,
    Right = 2,
    Top = 3,
    Bottom = 4,
    TopLeft = 5,
    TopRight = 6,
    BottomLeft = 7,
    BottomRight = 8,
};

/// Pixel width of the resize-detection band along each edge.
constexpr u32 kWindowResizeBorderPx = 4;

/// Hit-test (cx, cy) against `h`'s outer-border resize zones.
/// Returns the matching edge or `None`. The title bar takes
/// priority over the top edge — clicks in the title still
/// drag-to-move, not drag-to-resize.
WindowResizeEdge WindowPointInResizeEdge(WindowHandle h, u32 cx, u32 cy);

/// Read the bounds + apply a resize delta on `h`. `edge` picks
/// which side moves; `cur_x` / `cur_y` is the live cursor; the
/// caller passes the window's bounds at drag-start so the
/// resize is anchored. Clamps to a minimum 80×60 size and to
/// the framebuffer. No-op for `None`.
void WindowResizeFromEdge(WindowHandle h, WindowResizeEdge edge, u32 anchor_x, u32 anchor_y, u32 anchor_w, u32 anchor_h,
                          i32 dx, i32 dy);

/// True iff (x, y) is inside the close-button square in the
/// top-right corner of `h`'s title bar — same geometry the
/// WindowDraw chrome paints.
bool WindowPointInCloseBox(WindowHandle h, u32 x, u32 y);

/// True iff (x, y) is inside the maximize/restore button —
/// the second-from-the-right title-bar control box. Same
/// per-side padding + side as the close box.
bool WindowPointInMaxBox(WindowHandle h, u32 x, u32 y);

/// True iff (x, y) is inside the minimize button — the
/// third-from-the-right title-bar control box.
bool WindowPointInMinBox(WindowHandle h, u32 x, u32 y);

/// Hide the window (SW_HIDE-style minimize). Does NOT reap the
/// slot — the taskbar tab stays so the user can re-show via the
/// tab click. No-op if the window is already hidden or invalid.
void WindowMinimize(WindowHandle h);

/// Maximize: snapshot current bounds + expand to the full
/// framebuffer minus the taskbar strip. Idempotent — calling on
/// an already-maximized window is a no-op (the snapshot is NOT
/// overwritten). The window stays maximized until `WindowRestore`
/// or until it's resized through other means (which clears the
/// maximized flag without restoring the snapshot).
void WindowMaximize(WindowHandle h);

/// The screen area a maximized window fills: the framebuffer minus the
/// taskbar and the top strip. Caller holds the compositor lock.
void WindowWorkArea(u32* left, u32* top, u32* right, u32* bottom);

/// Restore the window to its pre-maximize bounds. No-op if the
/// window isn't currently maximized.
void WindowRestore(WindowHandle h);

/// True iff `h` is currently in the maximized state. False for
/// invalid handles or windows that have never been maximized.
bool WindowIsMaximized(WindowHandle h);

/// Snap `h` to the left half of the framebuffer minus the
/// taskbar reserve at the bottom. Clears the maximized flag.
/// No-op for invalid handles. Mirrors Win10's Win+Left tile.
void WindowSnapLeft(WindowHandle h);

// ---------------------------------------------------------------
// Window transition animations.
//
// `WindowMaximize` / `WindowMinimize` / `WindowRestore` / the
// `WindowSnap*` family route their rect change through
// `WindowAnimate` so the user sees the window slide / scale to
// its new position over ~100 ms instead of jumping in one frame.
// `WindowAnimateAdvance` is driven by the `WinTimerTicker` task; each
// elapsed tick advances every armed window one step toward its
// target and snaps to the exact target rect on completion.
//
// Drag-move (`WindowMoveTo` per motion packet) does NOT route
// through this primitive — animating live input would lag the
// cursor. The animator is for one-shot rect commits only.
// ---------------------------------------------------------------

enum class WindowAnimEase : u8
{
    Linear = 0,
    EaseOut = 1, // recommended default — quadratic ease-out
};

/// Arm an animation from `h`'s current bounds to (target_x,
/// target_y, target_w, target_h) spread across `ticks` scheduler
/// ticks (10 ms). `ease` picks the interpolation curve. Skipped (no-op)
/// when the source and target rects are already identical, when
/// the handle is invalid, OR when an animation is already in
/// flight for `h` (the in-flight one is allowed to complete; the
/// new request is dropped). Caps `ticks` at 255.
void WindowAnimate(WindowHandle h, u32 target_x, u32 target_y, u32 target_w, u32 target_h, u32 ticks,
                   WindowAnimEase ease = WindowAnimEase::EaseOut);

/// True iff `h` currently has an animation in flight.
bool WindowAnimateActive(WindowHandle h);

/// Advance every armed window's animation by one step, whatever the
/// time. For callers that drain a tween at once (Alt+Tab commit, drag
/// restore). Returns true iff at least one window was stepped.
bool WindowAnimateStepAll();

/// Advance the animations by the ticks elapsed since the last call, one
/// step on the first call after idle. Returns true iff a tween moved.
/// [win-timer thread, compositor lock held]
bool WindowAnimateAdvance(u64 now_ticks);

/// Snap `h` to the right half. Mirrors Win10's Win+Right.
void WindowSnapRight(WindowHandle h);

/// Snap `h` to the top / bottom half. Mirrors Win10's Win+Up /
/// Win+Down tile chords. Together with SnapLeft / SnapRight
/// gives a complete four-direction tile keyboard surface.
void WindowSnapTop(WindowHandle h);
void WindowSnapBottom(WindowHandle h);

/// Quarter-screen snap to the four corners of the work area
/// (framebuffer minus the taskbar strip). Mirrors Win11's
/// Snap-Layouts corner tiles — what the cursor-distance
/// snap-zone preview commits when the cursor parks in one of
/// the four corner hit bands during a drag. Clears the
/// maximized flag; no-op on invalid handles.
void WindowSnapTopLeft(WindowHandle h);
void WindowSnapTopRight(WindowHandle h);
void WindowSnapBottomLeft(WindowHandle h);
void WindowSnapBottomRight(WindowHandle h);

// ---------------------------------------------------------------
// Snap-zone hover preview (Aero Snap-style).
//
// While the mouse loop is mid-drag, if the cursor enters one of
// the screen-edge / corner hit bands the loop arms a translucent
// preview rectangle painted at the snap target's geometry. The
// preview lands AFTER all windows but BEFORE tooltips / dialogs
// so it reads as "what would happen on release" without
// occluding interaction surfaces. On drag-release with an armed
// preview, the loop commits the matching `WindowSnap*` op
// instead of leaving the window at the cursor-released position.
// Escape during the drag clears the preview.
//
// The mouse loop owns transitions; the compositor owns the
// paint. Both share state through the three accessors below.
// ---------------------------------------------------------------

enum class SnapZone : u8
{
    None = 0,
    Maximize,    // top edge → full work area
    Left,        // left edge → left half
    Right,       // right edge → right half
    TopLeft,     // top-left corner → top-left quarter
    TopRight,    // top-right corner → top-right quarter
    BottomLeft,  // bottom-left corner → bottom-left quarter
    BottomRight, // bottom-right corner → bottom-right quarter
};

/// Arm the snap-zone preview for `zone`. `zone == SnapZone::None`
/// clears the preview. The compositor reads the armed state in
/// `DesktopCompose` after windows and paints a translucent
/// `taskbar_accent` rect at the corresponding target geometry.
/// Idempotent — re-arming the same zone does not flicker (the
/// rect is recomputed each compose from `WorkArea`).
void SnapPreviewArm(SnapZone zone);

/// Read the currently-armed snap zone. `SnapZone::None` if
/// nothing is armed. Used by the mouse-loop release branch to
/// pick which `WindowSnap*` op (if any) to commit.
SnapZone SnapPreviewArmed();

/// Hit-test the cursor position against the screen-edge /
/// corner hit bands and return the corresponding snap zone.
/// Corners take precedence over edges (a cursor 8 px from the
/// top-left corner resolves to `TopLeft`, not `Maximize`).
/// `SnapZone::None` when the cursor is outside every hit band.
SnapZone SnapPreviewHitTest(u32 cursor_x, u32 cursor_y);

/// Compute the screen-space rect a snap zone would commit. Used
/// by the mouse loop to suppress an arm when the dragged window
/// is already exactly at that rect (no visual point — and no
/// useful commit). Writes zeros for `SnapZone::None` or unknown
/// values. Any of the out pointers may be null.
void SnapZoneGetRect(SnapZone zone, u32* x_out, u32* y_out, u32* w_out, u32* h_out);

/// Per-window opacity, 0..255. 0xFF = fully opaque (default).
/// Lower values fade the window via a post-paint black-alpha
/// overlay — fake-transparency cue without a real compositor
/// backbuffer. No-op for invalid handles.
void WindowSetOpacity(WindowHandle h, u8 opacity);

/// Read the per-window opacity. Returns 0xFF for invalid
/// handles so callers don't accidentally treat unknown
/// windows as fully transparent.
u8 WindowGetOpacity(WindowHandle h);

/// Mark `h` closed: the window stops drawing and hit-testing, raw side-table
/// bindings are purged, and ring-3 slots become generation-safe reuse
/// candidates. Queued messages for the exact public HWND are purged and
/// GetMessage waiters are signalled after the compositor unlocks.
void WindowClose(WindowHandle h);

/// Total windows ever registered — dead + alive. Handles are
/// `0 .. WindowRegistryCount() - 1`; iterate and filter by
/// `WindowIsAlive` for the live set.
u32 WindowRegistryCount();

/// Record a PE-requested cursor shape for `h`. `shape` is the
/// `CursorShape` enum value (cast to u8 so the header has no
/// cursor.h dependency). Called by the SYS_GDI_SET_CURSOR
/// handler after it has located the window under the cursor
/// that the calling PE owns. Sets the per-window flag so the
/// mouse-loop hit-test consults the slot on the next motion
/// packet. No-op on invalid handle.
void WindowSetRequestedCursorShape(WindowHandle h, u8 shape);

/// Drop the per-window cursor-shape request, reverting `h` to
/// the kernel-owned hit-test defaults (Arrow / Hand over
/// buttons / etc.). Idempotent; no-op on invalid handle.
void WindowClearRequestedCursorShape(WindowHandle h);

/// Read back the PE-requested cursor shape for `h`. Returns
/// false (and leaves `*shape_out` untouched) if the handle is
/// invalid OR the PE never called SetCursor for this window,
/// so callers can distinguish "PE wants Arrow" from "PE never
/// asked." On success writes the stored `CursorShape` value to
/// `*shape_out` (when non-null) and returns true.
bool WindowGetRequestedCursorShape(WindowHandle h, u8* shape_out);

/// True iff `h` is a valid registered slot AND the window has not
/// been closed.
bool WindowIsAlive(WindowHandle h);

/// Return the title pointer stored at registration (not copied).
/// `nullptr` if the handle is invalid or the window is dead.
const char* WindowTitle(WindowHandle h);

/// Optional content-paint callback. Invoked from
/// WindowDrawAllOrdered after the window's chrome + owned
/// widgets, receiving the client-area rectangle (everything
/// inside the border + title bar, in framebuffer coordinates).
/// Callback is responsible for NOT drawing outside the rect.
/// `nullptr` clears any previously-registered drawer. The
/// cookie is passed back unchanged.
using WindowContentFn = void (*)(u32 x, u32 y, u32 w, u32 h, void* cookie);
void WindowSetContentDraw(WindowHandle handle, WindowContentFn fn, void* cookie);

/// Ask for a repaint every `period_ms` while the window is visible, for
/// content that changes with time and not with input (a clock, an uptime, a
/// countdown, live statistics). 0 = none, the default. The 1 Hz ui-ticker
/// serves it, so a shorter period means once a second.
/// [compositor lock held or boot]
void WindowSetRepaintPeriod(WindowHandle handle, u32 period_ms);

/// True when a visible window's repaint period has elapsed; marks it served,
/// so the caller must compose. [ui-ticker, compositor lock held]
bool WindowRepaintDue(u64 now_ticks);

/// Per-window mouse-wheel callback. `dz` is the signed wheel-tick
/// delta (positive = scroll up / away from user) clamped to ±8 by
/// the dispatcher. `modifiers` is a bitmask of `kKeyMod*` values
/// captured at dispatch time so handlers can branch on Ctrl+wheel
/// (typically zoom) vs. plain wheel (scroll). Native windows
/// register a handler to consume wheel motion when the cursor is
/// over their client area; PE-owned windows ignore this and
/// receive `WM_MOUSEWHEEL` via the message queue instead.
using WindowWheelFn = void (*)(i32 dz, u8 modifiers);
void WindowSetWheelHandler(WindowHandle h, WindowWheelFn fn);

/// Per-window scrollbar geometry + state, populated by the app's
/// DrawFn each compose. The kernel's mouse loop hit-tests against
/// this to enable click-on-track + drag-the-thumb without each
/// app re-implementing the geometry. `present == false` disables
/// scrollbar input routing for the window (the visual bar is
/// also skipped).
struct WindowScrollbarSurface
{
    bool present;
    u8 _pad[3];
    // Bar bounds in framebuffer coords. App computes from its
    // DrawFn's (cx, cy, cw, ch) — just before painting the bar.
    u32 x, y, w, h;
    u32 total;   // total rows of content
    u32 visible; // visible rows in the viewport
    u32 first;   // current top-row offset
};

/// Apps invoke this every compose with their current scrollbar
/// geometry. Setting present=false stashes nothing.
void WindowSetScrollbar(WindowHandle h, const WindowScrollbarSurface& s);

/// Read back the most recent scrollbar surface for `h`. Returns
/// false if none has been registered or `present == false`.
bool WindowGetScrollbar(WindowHandle h, WindowScrollbarSurface* out);

/// Notify the owning app that the user just changed the
/// scrollbar's `first` (via track click or thumb drag). Apps
/// register a callback to apply the new value to their state.
using WindowScrollSetFn = void (*)(u32 first);
void WindowSetScrollHandler(WindowHandle h, WindowScrollSetFn fn);

/// Fire the registered scroll handler. Called by the mouse-loop
/// after a hit-test resolves a new `first`.
void WindowDispatchScroll(WindowHandle h, u32 first);

/// Deliver a wheel event to `h`. Native owner → calls the
/// registered `WindowWheelFn` (no-op if none). PE owner
/// (`owner_pid > 0`) → posts `WM_MOUSEWHEEL` (0x020A) with
/// `wparam = (i16(dz * 120) << 16) | mk_buttons`,
/// `lparam = (screen_y << 16) | screen_x` per Win32 contract.
/// `client_x` / `client_y` are unused today but reserved so a
/// future scroll-zone-aware widget layer can hit-test inside the
/// client area without recomputing screen coords.
void WindowDispatchWheel(WindowHandle h, i32 client_x, i32 client_y, i32 dz, u32 screen_x, u32 screen_y, u64 mk_buttons,
                         u8 modifiers);

// ---------------------------------------------------------------
// Per-window ownership + per-Task message queue + GDI display list.
//
// Ring-3 windows registered via SYS_WIN_CREATE carry immutable
// {owner_pid, owner_tid}. Kernel-owned boot windows use zero for
// both ids, so task/process reapers never touch them.
//
// Every window created by one task delivers into that task's fixed
// transactional queue in gui_message_queue.{h,cpp}. A full queue
// rejects the post truthfully; it never discards an older message.
//
// Each window also owns a small display list of GDI primitives —
// FillRect / TextOut / Rectangle recordings — that the compositor
// replays after chrome paint on every DesktopCompose. Display-list
// overflow drops oldest. The list is reset at SYS_WIN_BEGIN_PAINT
// (Win32 BeginPaint) so each paint cycle starts from a clean slate —
// this bounds the depth to a single frame's worth of primitives
// rather than an unbounded accumulation across frames. Callers
// outside the paint lifecycle that want a clean slate call
// WindowClearDisplayList directly (also backing SYS_GDI_CLEAR).
// ---------------------------------------------------------------

/// Maximum recorded GDI primitives per window, per paint cycle.
/// Oldest-dropped on overflow. Sized to cover a full client area of
/// 8 px text rows (a ~500 px-tall client is ~60 TextOut lines) plus
/// the fills, shapes and strokes a WM_PAINT layers underneath, so a
/// single-pass repaint of a busy window doesn't silently lose its
/// earliest primitives. BeginPaint resets the count each frame.
constexpr u32 kWinDisplayListDepth = 256;

/// Maximum ASCII text length stored inline per TextOut primitive.
/// Longer runs (up to kWinTextLongMax) are stored in the window's
/// payload pool as a TextEx primitive.
constexpr u32 kWinTextOutMax = 47; // + NUL = 48
constexpr u32 kWinTextLongMax = 1024;

/// Per-window clip region capacity (YX-banded rects) and the vertex
/// cap of one polygon / polyline primitive.
constexpr u32 kWinClipMaxRects = 1024;
constexpr u32 kWinGdiMaxPoints = 4096;
constexpr u32 kWinGdiMaxContours = 256;
/// Largest pattern-brush tile, in pixels per side.
constexpr u32 kWinGdiMaxPatternSide = 64;

enum class WinGdiPrimKind : u8
{
    None = 0,
    FillRect,      // x,y,w,h,colour -> solid fill relative to client origin
    TextOut,       // x,y,colour,text -> 8x8 ASCII glyphs
    Rectangle,     // x,y,w,h,colour -> 1-px outline
    Line,          // x,y,w,h,colour -- (x,y) -> (x+w, y+h) Bresenham line
    Ellipse,       // x,y,w,h,colour -- 1-px outline, midpoint algorithm
    FilledEllipse, // x,y,w,h,colour -- solid fill, integer test, no sqrt
    Pixel,         // x,y,colour -- single client-local pixel
    Blit,          // x,y,w,h,pool_off -> BGRA8888 rect from the window's payload pool
    Shape,         // brush fill of a rect / ellipse / polygon; record at ext_off
    Stroke,        // pen stroke of a polyline / ellipse; record at ext_off
    BlitRop,       // Blit combined through a ternary raster op; record at ext_off
    TextEx,        // long / scaled / rotated / opaque text; record at ext_off
};

inline constexpr u32 kWinGdiNoOffset = 0xFFFFFFFFu;

struct WinGdiPrim
{
    WinGdiPrimKind kind;
    u8 rop2; // Win32 R2_* applied per pixel; 0 or 13 = copy
    u8 _pad[2];
    i32 x, y;
    i32 w, h; // Rectangle / FillRect / Blit: width/height; Line: dx/dy
    u32 colour_rgb;
    u32 pool_off;                  // Blit / BlitRop: byte offset of the pixels in the payload pool
    u32 ext_off;                   // Shape / Stroke / BlitRop / TextEx: byte offset of the record
    u32 clip_off;                  // byte offset of the clip rect list; valid when clip_count != 0
    u32 clip_count;                // 0 = unclipped; kWinGdiNoOffset = everything clipped
    char text[kWinTextOutMax + 1]; // NUL-terminated ASCII (TextOut only)
};

// Per-window staging pool for BitBlt-style pixel data. Each Blit
// primitive references a byte range inside this pool. 256 KiB
// holds 64 Ki px at 32 bpp — up to a 256×256 blit, four 128×128
// blits, or sixteen 64×64 blits. Sized to fit the dx_demo_window
// PE's 256x256 D3D back buffer in one shot. The pool resets every
// time `prim_count` resets (i.e. on every fresh frame the window
// records); see `PrimListAppend`.
inline constexpr u32 kWinBlitPoolBytes = 256 * 1024;

/// Bind a ring-3 window to its creating task and ensure that task's GUI queue.
bool WindowSetOwner(WindowHandle h, u64 pid, u64 tid);

/// Enqueue on the owning task queue. Full queues reject without eviction. A
/// successful post requests a GetMessage broadcast; calls made under the
/// compositor are consolidated and delivered after CompositorUnlock.
bool WindowPostMessage(WindowHandle h, u32 message, u64 wparam, u64 lparam);

/// Post an HWND-less message to one exact task queue and signal its waiters.
bool WindowPostThreadMessage(u64 pid, u64 tid, u32 message, u64 wparam, u64 lparam);

/// Close windows and drain queued messages owned by one exact task identity.
/// Acquires the compositor lock internally; call from ordinary task context.
u32 WindowReapByTask(u64 pid, u64 tid);

/// Close every alive window whose owner_pid matches `pid`. Called
/// from `ProcessRelease` when the last task holding a Process
/// drops its reference — guarantees that a ring-3 PE that exited
/// without DestroyWindow never leaks a compositor slot. No-op for
/// pid == 0 (would close every kernel-owned boot window).
u32 WindowReapByOwner(u64 pid);

/// Ask the program `pid` to close: WM_CLOSE to each of its top-level windows,
/// hidden ones too (a minimised window is one), as the title bar's button does.
/// Returns how many took it; 0 for pid 0. Takes the compositor lock.
u32 WindowPostCloseByOwner(u64 pid);

void WindowMessageIdentitySelfTest();
bool WindowMessageIdentitySelfTestPassed();

/// Foreground-lock boot self-test: a window refused activation sits at the
/// bottom of z-order and does not inherit the keyboard when the active window
/// is closed or hidden; an explicit WindowRaise lifts the exclusion.
void WindowForegroundLockSelfTest();
bool WindowForegroundLockSelfTestPassed();

enum class WindowMsgWaitResult : u8
{
    Woken,
    Cancelled,
    SequenceChanged,
};

/// Acquire-load the global message-event sequence. Message pumps snapshot it
/// before probing their task queue, then pass the exact value to the atomic
/// compare-and-block wrapper below.
u64 WindowMsgSequenceSnapshot();

/// Atomically compare the global event sequence and enqueue the current task
/// on the message wait queue only if it remains unchanged. The scheduler owns
/// interrupt state and the compare-to-enqueue transaction. Woken and
/// SequenceChanged are both spurious-safe re-probe outcomes; Cancelled tells
/// the syscall to unwind so its outer cancellation boundary can finalize.
/// A saturated sequence never blocks, preventing wraparound ABA.
WindowMsgWaitResult WindowMsgWaitIfSequenceUnchangedCancellable(u64 observed_sequence);

/// Bounded-timeout twin of WindowMsgWaitIfSequenceUnchangedCancellable.
/// Returns SequenceChanged on timeout so callers re-probe deadlines cleanly.
WindowMsgWaitResult WindowMsgWaitIfSequenceUnchangedTimeoutCancellable(u64 observed_sequence, u64 timeout_ticks);

/// Publish a message event and wake every blocked message pump. Preserves the
/// caller's IF state. If the current task owns the compositor mutex, records a
/// single pending broadcast that CompositorUnlock delivers after dropping the
/// mutex, avoiding compositor -> scheduler lock-order edges. Safe from IRQ.
void WindowMsgWakeAll();

/// Append a solid fill primitive to `h`'s display list. Coords
/// are in window-client-local pixels (origin = top-left of the
/// client area, just below the title bar). Overflow evicts the
/// oldest primitive so long-running redrawers don't leak.
void WindowClientFillRect(WindowHandle h, i32 x, i32 y, i32 w, i32 hgt, u32 rgb);

/// Append a 1-pixel rectangle outline primitive.
void WindowClientRectangle(WindowHandle h, i32 x, i32 y, i32 w, i32 hgt, u32 rgb);

/// Append a TextOut primitive. `text` is copied by value (truncated
/// to `kWinTextOutMax` ASCII bytes, non-ASCII bytes stored as '?').
void WindowClientTextOut(WindowHandle h, i32 x, i32 y, const char* text, u32 rgb);

/// Append a Bresenham line primitive from (x, y) to (x2, y2).
void WindowClientLine(WindowHandle h, i32 x, i32 y, i32 x2, i32 y2, u32 rgb);

/// Append a 1-pixel ellipse outline primitive inside the
/// bounding box (x, y, w, hgt).
void WindowClientEllipse(WindowHandle h, i32 x, i32 y, i32 w, i32 hgt, u32 rgb);

/// Append a solid-filled ellipse primitive bounded by (x, y, w, h).
/// `fill_rgb` paints the interior; outline is left to a follow-up
/// `WindowClientEllipse` call by the caller (matches the GDI
/// `Ellipse(hdc)` convention of "fill then outline").
void WindowClientFilledEllipse(WindowHandle h, i32 x, i32 y, i32 w, i32 hgt, u32 fill_rgb);

/// Append a single-pixel primitive.
void WindowClientPixel(WindowHandle h, i32 x, i32 y, u32 rgb);

/// Append a BitBlt primitive. `src_pixels` is a kernel-side pointer
/// to `src_w * src_h` BGRA8888 u32 pixels in row-major order with
/// no padding. `dst_x`/`dst_y` is the destination relative to the
/// client origin. Pixels are copied into the window's blit pool;
/// the caller's buffer can be freed immediately after the call.
/// Silently no-ops on invalid handle, zero dimensions, or a blit
/// that would exceed the remaining pool capacity for this frame.
void WindowClientBitBlt(WindowHandle h, i32 dst_x, i32 dst_y, const u32* src_pixels, u32 src_w, u32 src_h);

// ---------------------------------------------------------------
// Extended GDI primitives (SYS_GDI_EXT). Every pointer in the
// descriptors below is a kernel-side buffer borrowed for the call;
// the payload is copied into the window's pool. Each returns false,
// recording nothing, on an invalid handle, an out-of-range count or a
// pool that cannot hold the payload this paint cycle. Callers hold
// CompositorLock().
// ---------------------------------------------------------------

/// Install (`enabled`) or remove the window's clip region. `rects`
/// are client-local, YX-banded (gdiraster::ClipListIsBanded) and at
/// most kWinClipMaxRects; `enabled` with count 0 clips everything.
/// The region persists across paint cycles and applies to every
/// primitive recorded while it is installed.
bool WindowClientSetClip(WindowHandle h, const gdiraster::GdiClipRect* rects, u32 count, bool enabled);

inline constexpr u8 kWinGdiShapeRect = 0;
inline constexpr u8 kWinGdiShapeEllipse = 1;
inline constexpr u8 kWinGdiShapePolygon = 2;

struct WinGdiFillDesc
{
    u8 shape;                       // kWinGdiShape*
    u8 rop2;                        // R2_*; 13 = copy
    bool winding;                   // polygon fill rule: WINDING, else ALTERNATE
    i32 x, y, w, h;                 // rect / ellipse bounding box
    gdiraster::GdiBrush brush;      // pat borrowed, at most kWinGdiMaxPatternSide per side
    const gdiraster::GdiPoint* pts; // polygon: contours back to back
    const u32* counts;              // polygon: vertices per contour
    u32 ncontours;
    u32 npts;
};
bool WindowClientFillShape(WindowHandle h, const WinGdiFillDesc& d);

inline constexpr u8 kWinGdiStrokePolyline = 0;
inline constexpr u8 kWinGdiStrokeClosed = 1;
inline constexpr u8 kWinGdiStrokeEllipse = 2;

struct WinGdiStrokeDesc
{
    u8 shape; // kWinGdiStroke*
    u8 rop2;
    bool inside;    // ellipse: keep a wide pen inside the box (PS_INSIDEFRAME)
    i32 x, y, w, h; // ellipse bounding box
    gdiraster::GdiPen pen;
    const gdiraster::GdiPoint* pts;
    u32 npts;
};
bool WindowClientStroke(WindowHandle h, const WinGdiStrokeDesc& d);

/// BitBlt through a ternary raster op. `src_pixels` may be nullptr
/// when the op has no source term; the brush supplies the pattern.
bool WindowClientBitBltRop(WindowHandle h, i32 dst_x, i32 dst_y, const u32* src_pixels, u32 w, u32 hgt, u32 rop3,
                           const gdiraster::GdiBrush& brush);

struct WinGdiTextDesc
{
    i32 x, y;
    const char* text; // len bytes, not NUL-terminated
    u32 len;          // <= kWinTextLongMax
    gdiraster::GlyphLookupFn glyph;
    u32 glyph_h;
    u32 cell_w;
    u32 cell_h;
    i32 escapement;
    u32 fg;
    u32 bg;
    u8 rop2;
    bool opaque;
    bool underline;
    bool strikeout;
};
bool WindowClientTextEx(WindowHandle h, const WinGdiTextDesc& d);

/// Colour of client pixel (x, y) as the display list composes it: the
/// presented surface or the client fill, then every recorded
/// primitive in order. False when (x, y) is outside the client area.
bool WindowClientReadPixel(WindowHandle h, i32 x, i32 y, u32* out_rgb);

/// Max single-blit rect the pool can hold (in pixels). Callers that
/// accept unbounded-size BitBlt requests from user mode should clip
/// to these before issuing — anything larger is rejected by the
/// compositor and never shows.
inline constexpr u32 kWinBlitMaxPx = kWinBlitPoolBytes / 4;

/// Maximum per-window presented client pixel buffer (16 MiB = up to 2048x2048x4).
inline constexpr u64 kWinMaxPresentBytes = 16ULL * 1024ULL * 1024ULL;

/// Maximum single-axis dimension for presented client pixel surfaces and
/// GDI BitBlt rects. Bounding both axes prevents `u64(w) * u64(h) * 4`
/// wraparound and keeps row strides within safe framebuffer bounds.
inline constexpr u32 kWinMaxPresentDim = 16384u;

/// Overflow-safe byte-size check for a 32-bit BGRA pixel surface of `(w, h)`.
/// Rejects zero dimensions, dimensions above `kWinMaxPresentDim`, and any
/// `w * h * 4` that exceeds `max_bytes`.
inline constexpr bool CheckedPixelSurfaceBytes(u32 w, u32 h, u64 max_bytes, u64* out_bytes = nullptr)
{
    if (w == 0u || h == 0u || w > kWinMaxPresentDim || h > kWinMaxPresentDim)
        return false;
    const u64 max_pixels = max_bytes / 4ULL;
    if (static_cast<u64>(w) > max_pixels / static_cast<u64>(h))
        return false;
    const u64 bytes = static_cast<u64>(w) * static_cast<u64>(h) * 4ULL;
    if (bytes == 0u || bytes > max_bytes)
        return false;
    if (out_bytes != nullptr)
        *out_bytes = bytes;
    return true;
}

/// Install a dynamically-allocated BGRA8888 client pixel surface (`src_w * src_h`)
/// onto window `h` for compositor presentation (Vulkan swapchain / OpenGL / large BitBlt).
/// Must be called under CompositorLock(). Returns the previous buffer pointer (or
/// `new_pixels` unchanged if `h` is invalid) so the caller can KFree or recycle it
/// AFTER dropping CompositorLock(). When non-null, `old_w_out` and `old_h_out` receive
/// the previous buffer's pixel dimensions (0 when there was no previous buffer or `h`
/// was invalid).
u32* WindowSwapPresentBuffer(WindowHandle h, u32* new_pixels, u32 src_w, u32 src_h, u32* old_w_out = nullptr,
                             u32* old_h_out = nullptr);

/// Drop every recorded GDI primitive for `h` (and reset the blit
/// pool). Issued by SYS_WIN_BEGIN_PAINT each paint cycle and by
/// SYS_GDI_CLEAR.
void WindowClearDisplayList(WindowHandle h);

/// Boot self-test for the GDI display-list invariants BeginPaint
/// relies on (fresh-empty, cap + evict-oldest, clear). Emits
/// `[displaylist-selftest] PASS` / `FAIL ...` on the serial console;
/// the aggregator reads WindowDisplayListSelfTestPassed().
void WindowDisplayListSelfTest();
bool WindowDisplayListSelfTestPassed();

/// Read the owning pid — used by the keyboard router to decide
/// whether to post to the window's queue (PE-owned, pid > 0) or
/// fall through to the native shell (pid == 0).
u64 WindowOwnerPid(WindowHandle h);

/// Read the immutable creating TID. Returns 0 for invalid/kernel windows.
u64 WindowOwnerTid(WindowHandle h);

/// True only when `h` is a live ring-3 window owned by non-zero `pid`.
/// Syscall policy uses this predicate to fail closed on cross-process HWNDs.
bool WindowOwnedByProcess(WindowHandle h, u64 pid);

// ---------------------------------------------------------------
// Visibility (SW_HIDE re-showable) + mutable title (SetWindowText)
// + sizing (MoveWindow).
//
// Newly-registered windows start visible. SW_HIDE clears the bit
// (the compositor stops drawing + hit-testing the window, but
// the slot stays alive and the HWND keeps its identity). SW_SHOW
// sets it again. Distinct from WindowClose which actually reaps
// the slot.
// ---------------------------------------------------------------

/// True iff `h` is alive AND currently visible.
bool WindowIsVisible(WindowHandle h);

/// Mark `h` as a "pinned" window. Pinning is a UI hint — the
/// kernel taskbar uses it to draw a smaller (8-px) focus dot
/// when an active pinned tab is selected, vs the 14-px dot for
/// running-but-not-pinned tabs. Native boot apps (Calculator,
/// Notes, Files, …) are typically pinned at registration; PE-
/// owned ring-3 windows default to unpinned.
void WindowSetPinned(WindowHandle h, bool pinned);

/// True iff `h` is alive AND currently marked pinned.
bool WindowIsPinned(WindowHandle h);

/// Set the visible bit. No redraw — callers trigger the next
/// DesktopCompose themselves.
void WindowSetVisible(WindowHandle h, bool visible);

/// Bounded-copy a new ASCII title into the window's arena slot.
/// Non-ASCII bytes become '?'. Returns false for invalid handle
/// or a window the kernel didn't arena-allocate for (boot
/// windows whose title lives in .rodata — refuse to mutate).
/// A successful call updates the stored title pointer's CONTENT
/// in place; the pointer itself doesn't change.
bool WindowSetTitle(WindowHandle h, const char* ascii_src);

/// Bounded-copy a new ASCII subtitle into the window's arena
/// slot. Non-ASCII bytes become '?'. The subtitle is a small
/// "context string" that future Duet-era chrome paths render
/// next to the title in a dimmer monospace ink (e.g. Inspect
/// shows "PE32+ · x86_64", Kernel Log shows "/sys/klog · live").
/// Existing themes (Classic / Slate10 / Amber) ignore the field
/// — a window without a subtitle stores an empty string and
/// renders identically to before. Pass nullptr or "" to clear.
/// Returns false for an invalid handle.
bool WindowSetSubtitle(WindowHandle h, const char* ascii_src);

/// Borrowed pointer to the window's subtitle string. Always
/// non-null while the window is alive; returns "" when no
/// subtitle has been set. Returns nullptr if the handle is
/// invalid.
const char* WindowGetSubtitle(WindowHandle h);

/// Resize in-place. Width/height are clamped against the
/// framebuffer. (0 = "don't change" for each dimension.)
void WindowResizeTo(WindowHandle h, u32 w, u32 hgt);

// ---------------------------------------------------------------
// Async input-state cache + mouse capture + text clipboard.
//
// Async keyboard state: maintained by the kbd reader via
// `WindowInputTrackKey` on every press/release edge. Backs Win32
// `GetKeyState` / `GetAsyncKeyState` — returns true iff the
// key code is currently held.
//
// Mouse capture: one HWND per system ("ownership"). When non-
// invalid, subsequent mouse-message routing targets THIS window
// regardless of the cursor position. Backs Win32 SetCapture /
// ReleaseCapture / GetCapture.
//
// Clipboard: a single bounded ASCII text buffer. Backs Win32
// SetClipboardData(CF_TEXT) / GetClipboardData(CF_TEXT) via
// the user32 wrappers.
// ---------------------------------------------------------------

constexpr u32 kWindowVkStateSize = 256;

/// Record a key press/release edge. `code` can be a raw VK /
/// char code (<256) or an extended key (arrows, F-keys). Only
/// the low 8 bits are retained; extended codes wrap but collide
/// only with keys we don't otherwise expose.
void WindowInputTrackKey(u16 code, bool down);

/// Forget every held key. The kbd reader calls this when something other than
/// its own loop took the keys (login gate, secure screen, elevation prompt):
/// the releases never reached WindowInputTrackKey, and a key must not read as
/// held afterwards. A key still held counts again on its next press or repeat.
/// The WM_KEYUP a window is owed is WindowHeldKeys' business. Kbd-reader task
/// only, like WindowInputTrackKey.
void WindowInputReleaseAllKeys();

/// True iff `code` is currently down. Always false for codes
/// outside the tracked range.
bool WindowKeyIsDown(u16 code);

/// True iff `code` is down and was pressed while an overlay had the keyboard
/// (OverlayKeyboardOwner). When the overlay closes over the held key, the
/// program that is then in front must not read it.
bool WindowKeyIsOverlays(u16 code);

/// Cache of the last KeyEvent modifier bitmask. The kbd reader
/// publishes after every event so peripheral consumers (mouse-
/// wheel handlers, drag handlers, etc.) can branch on Ctrl /
/// Shift / Alt without scanning a key-state map.
void WindowSetModifierState(u8 modifiers);
u8 WindowModifierState();

/// Double-click threshold in scheduler ticks (10 ms each).
/// Default 50 ticks (~500 ms). The kernel mouse loop's DC
/// detector reads this on every press_edge so a runtime
/// change (Settings Mouse panel) takes effect immediately.
void WindowSetDoubleClickTicks(u32 ticks);
u32 WindowDoubleClickTicks();

/// Mouse sensitivity scale, 0..255. 128 = identity (no scale).
/// The mouse reader multiplies dx / dy by `scale / 128` before
/// feeding the cursor + apps. Below 128 dampens motion; above
/// boosts. Bypassed entirely while a modal-input or DnD
/// session is live (the user wants 1:1 cursor tracking during
/// gestures).
void WindowSetMouseSensitivity(u8 scale);
u8 WindowMouseSensitivity();

/// Primary/secondary button-swap flag. When true the driver's
/// Left and Right button bits are exchanged before any click
/// routing — pressing the physical right button fires the
/// primary (left) action and vice versa. Persisted in SESSION.CFG
/// under the key `mouse.btnswap`. Takes effect immediately on the
/// next packet read.
void WindowSetMouseButtonSwap(bool swap);
bool WindowMouseButtonSwap();

/// Current cursor position in framebuffer coordinates. Pointers
/// may be null to skip writing that axis.
void WindowGetCursor(u32* x_out, u32* y_out);

/// Move the cursor. Backing call is `CursorHide` / move /
/// `CursorShow`, all under the compositor lock owned by the
/// caller.
void WindowSetCursor(u32 x, u32 y);

/// Set the captured window. Returns the previously captured
/// handle (kWindowInvalid if none). Passing kWindowInvalid
/// releases capture (same as `WindowReleaseCapture`).
WindowHandle WindowSetCapture(WindowHandle h);

/// Release capture. No-op if no window is captured.
void WindowReleaseCapture();

/// Current captured window or kWindowInvalid.
WindowHandle WindowGetCapture();

constexpr u32 kWindowClipboardMax = 1024;
constexpr u32 kWindowClipboardHistoryDepth = 8;

/// Replace the clipboard text. `text` is copied in bounded to
/// `kWindowClipboardMax` ASCII bytes (non-ASCII stored as '?').
/// A null pointer clears the clipboard. The previous value is
/// pushed onto the history ring (deduped — setting the same text
/// twice in a row leaves the ring unchanged). Any earlier UTF-8 copy
/// (clipboard_utf8.h) is dropped.
/// The clipboard remembers which line wrote it: Local only when the caller
/// is dispatching the local console's input (CurrentDesktopInputSource).
/// Caller holds the compositor lock.
void WindowClipboardSetText(const char* text);

/// As WindowClipboardSetText for a writer that is not desktop input at all
/// (the Win32 clipboard syscall: any ring-3 process). The text is recorded
/// as not Local whatever line the calling task is on.
void WindowClipboardSetTextUntrusted(const char* text);

/// True when the active clipboard text was written, or chosen from the
/// history ring (WindowClipboardHistoryRotate), by anything other than the
/// local console. Such text must never reach the kernel shell with Local
/// authority. Caller holds the compositor lock.
bool WindowClipboardIsRemoteOrigin();

/// Wipe the active clipboard and the whole history ring (every byte, not
/// only the lengths). Desktop handover scrub; unlike SetText("") it pushes
/// nothing onto the history. Caller holds the compositor lock.
void WindowClipboardClear();

/// Copy current clipboard text into `dst` (cap = buffer size
/// including NUL). Returns the stored length (bytes without
/// NUL), always ≤ cap - 1 once the call returns.
u32 WindowClipboardGetText(char* dst, u32 cap);

/// Length of the current clipboard text, without the NUL.
u32 WindowClipboardLength();

/// History-ring depth, in entries. The ring stores up to
/// `kWindowClipboardHistoryDepth` previous clipboard payloads
/// (deduped). Index 0 is the most recently displaced, increasing
/// indices reach further back in time.
u32 WindowClipboardHistoryCount();

/// Copy entry `idx` of the history ring into `dst`. Returns the
/// stored length (bytes without NUL); 0 if `idx` is out of range
/// or the slot is empty. Does not touch the active clipboard.
u32 WindowClipboardHistoryGet(u32 idx, char* dst, u32 cap);

/// Rotate the history ring by one step: the active clipboard is
/// pushed onto the history ring (front), and entry 0 of the ring
/// is promoted to the active slot. With nothing in the ring this
/// is a no-op. Bound to Ctrl+Shift+V so the user can step backwards
/// through recent clips. Returns true iff the rotation happened.
bool WindowClipboardHistoryRotate();

// ---------------------------------------------------------------
// Per-window timer table. `SetTimer` registers (hwnd, timer_id,
// interval_ms); the kernel's timer-ticker thread posts WM_TIMER
// to the target HWND every `interval_ms`. Per-process budget is
// bounded by `kWindowTimersMax`.
// ---------------------------------------------------------------

constexpr u32 kWindowTimersMax = 32;

/// Install or update a timer. Returns true on success. `hwnd`
/// must be alive + owned by `pid` (the syscall's caller). If a
/// timer with the same (hwnd, timer_id) already exists its
/// interval is updated; otherwise a free slot is consumed.
/// Returns false if the timer table is full.
bool WindowTimerSet(u64 pid, WindowHandle hwnd, u32 timer_id, u32 interval_ms);

/// Remove a timer. Returns true on success, false if unknown.
bool WindowTimerKill(u64 pid, WindowHandle hwnd, u32 timer_id);

/// Drop all timers for a given (pid, hwnd) — called by the
/// process reaper so dead windows don't keep posting.
void WindowTimerReap(u64 pid, WindowHandle hwnd);

/// Install or re-arm a THREAD timer (Win32 SetTimer(NULL, ...)). The
/// timer posts WM_TIMER with hwnd 0 and wParam = id to the {pid, tid}
/// task queue. When `requested_id` names an existing thread timer of
/// `pid` it is re-armed (and keeps its creating thread); any other id
/// is ignored and a fresh positive id is chosen. Shares the
/// kWindowTimersMax table and the per-process quota with window
/// timers. Returns the timer id, or 0 on a full table / bad input.
/// [compositor lock held]
u32 WindowThreadTimerSet(u64 pid, u64 tid, u32 requested_id, u32 interval_ms);

/// Remove one thread timer of `pid`. Returns false if unknown.
/// [compositor lock held]
bool WindowThreadTimerKill(u64 pid, u32 timer_id);

/// Drop the thread timers owned by {pid, tid}; tid == 0 drops every
/// thread timer of `pid`. Called from the task / process reapers.
/// [compositor lock held]
void WindowThreadTimerReap(u64 pid, u64 tid);

/// Post WM_TIMER for every timer whose due tick is at or before
/// `now_ticks` (sched::SchedNowTicks). The caller may come at any
/// interval: a late pass keeps the timer's phase, a stall gives one
/// message, and a timer whose last WM_TIMER is still queued gets no
/// second one. [win-timer thread, compositor lock held]
void WindowTimerTick(u64 now_ticks);

// --- win-timer schedule ---
//
// The win-timer thread sleeps until the earliest deadline of the things it
// drives: timers, window tweens, the quake-console slide, the tooltip delay,
// the caret blink and a resolution on trial (Settings > Display). Arming an
// earlier one wakes it (CompositorUnlock).

/// Serve everything due at `now_ticks`. True when the caller must compose.
/// `desktop_visible` is DesktopOwnsScreen(); without it only timers and tween
/// geometry advance. [win-timer thread, compositor lock held]
bool WindowCadenceStep(u64 now_ticks, bool desktop_visible);

/// Tick of the earliest deadline, or kUiNoDeadline (ui_cadence.h).
/// [win-timer thread, compositor lock held]
u64 WindowCadenceNextDue(u64 now_ticks, bool desktop_visible);

/// Read under the compositor lock together with WindowCadenceNextDue, then
/// pass to WindowCadenceWait, which returns after `ticks` or as soon as the
/// schedule changed since that read. [task context, no lock held for the wait]
u64 WindowCadenceSequence();
void WindowCadenceWait(u64 observed_sequence, u64 ticks);

/// The caller armed a deadline the win-timer thread serves for it outside
/// this file: run a pass as soon as the lock is dropped, so that the thread
/// plans its sleep again. [compositor lock held]
void WindowCadenceKick();

/// True while DesktopCompose paints the desktop, i.e. no login gate, security
/// prompt, Secure Attention screen or TTY has the framebuffer.
/// [compositor lock held]
bool DesktopOwnsScreen();

// ---------------------------------------------------------------
// Per-window user-data slot + dirty region for WM_PAINT.
//
// Win32 exposes SetWindowLongPtrA(GWLP_USERDATA, ...) /
// SetWindowLongPtrA(GWLP_WNDPROC, ...). v1 gives each window
// four 64-bit slots selectable by index — enough for
// GWLP_USERDATA (index kWinLongUserData), GWLP_WNDPROC
// (index kWinLongWndProc), and two extras.
//
// Dirty region: a single bool per window (whole-client dirty).
// InvalidateRect sets it; UpdateWindow + the mouse/kbd readers
// sample it on every pump to post WM_PAINT; EndPaint clears it.
// A real Win32 invalid-rect tracker is a future upgrade.
// ---------------------------------------------------------------

constexpr u32 kWinLongSlots = 4;
constexpr u32 kWinLongWndProc = 0;  // GWLP_WNDPROC
constexpr u32 kWinLongUserData = 1; // GWLP_USERDATA
constexpr u32 kWinLongExtra0 = 2;
constexpr u32 kWinLongExtra1 = 3;

/// Read a 64-bit per-window long. Returns 0 on bad handle or
/// out-of-range index.
u64 WindowGetLong(WindowHandle h, u32 index);

/// Write a 64-bit per-window long. Returns the previous value.
/// No-op for bad handle / index.
u64 WindowSetLong(WindowHandle h, u32 index, u64 value);

/// Mark a window's client area dirty. Next pump cycle posts
/// WM_PAINT.
void WindowInvalidate(WindowHandle h);

/// Clear the dirty bit (BeginPaint's half) without painting.
void WindowValidate(WindowHandle h);

/// True iff the window's dirty flag is set.
bool WindowIsDirty(WindowHandle h);

/// Walk every alive window; for each dirty one, post WM_PAINT
/// (wParam/lParam = 0, lParam's coords are unused in v1 since
/// we only track whole-client dirty). Then clear the dirty bit
/// per window (the PE's BeginPaint/EndPaint round-trip is the
/// canonical ack but a simple queue-side clear also keeps the
/// message from re-firing every tick). Returns the number of
/// WM_PAINTs posted.
u32 WindowDrainPaints();

/// Toggle "Show Desktop" — Win10's minimize-all + restore.
/// First call snapshots the current visibility of every alive
/// window into a backing mask and hides them all. Second call
/// re-shows only the windows still hidden by that snapshot.
/// Showing, hiding or closing a window explicitly removes it
/// from the snapshot. Returns the new state: true == "showing
/// desktop", false == "windows visible". Safe to call any time;
/// no-op if there are no alive windows.
bool WindowShowDesktopToggle();

/// Read the current Show-Desktop state without toggling. True
/// means a snapshot is pending, even after individual restores.
bool WindowShowDesktopActive();

/// True only for a live window still hidden by Show Desktop.
/// Like the other registry queries, call with the compositor lock held.
bool WindowHiddenByShowDesktop(WindowHandle h);

// ---------------------------------------------------------------
// Parent / child tracking + focus + caret.
//
// Every window has a `parent` field. Top-level windows use
// `kWindowInvalid` (no parent). The accessor preserves Win32
// semantics: newly-registered windows have no parent unless
// explicitly set.
//
// Focus: a separate HWND from the "active" window. Active
// tracks the Z-ordered topmost frame; focus tracks which
// window receives keyboard input. Edit controls that steal
// focus without raising to top use the distinction.
//
// Caret: a single global blinking rectangle. Drawn by the
// compositor at the caret's (x, y) when visible; the win-timer
// thread flips it between composes (WindowCaretTick).
// ---------------------------------------------------------------

/// Set a window's parent. Pass `kWindowInvalid` to clear.
void WindowSetParent(WindowHandle h, WindowHandle parent);

/// Read a window's parent. Returns `kWindowInvalid` if none or
/// for an invalid handle.
WindowHandle WindowGetParent(WindowHandle h);

enum class WindowRel : u32
{
    Next = 0,  // GW_HWNDNEXT (next in z-order)
    Prev = 1,  // GW_HWNDPREV
    First = 2, // GW_HWNDFIRST
    Last = 3,  // GW_HWNDLAST
    Child = 4, // GW_CHILD (first child of h)
    Owner = 5, // GW_OWNER — alias for parent in v1
};

/// Walk the relationship specified by `rel` from `h`. Returns
/// `kWindowInvalid` if no such window exists.
WindowHandle WindowGetRelated(WindowHandle h, WindowRel rel);

/// Separate focused-window tracking. Focus is the window that
/// should receive keyboard input; active is the window that's
/// Z-ordered topmost. SetFocus posts WM_KILLFOCUS to the old
/// focus and WM_SETFOCUS to the new one.
void WindowSetFocus(WindowHandle h);

/// Read the current focus, or `kWindowInvalid` if none.
WindowHandle WindowGetFocus();

// --- Caret ---
inline constexpr u32 kCaretBlinkDefaultMs = 500u;
inline constexpr u32 kCaretBlinkInfiniteMs = 0xFFFFFFFFu;
inline constexpr u32 kCaretBlinkMinTimerMs = 50u;
inline constexpr u32 kCaretBlinkMaxTimerMs = 5000u;

/// Win32 SetCaretBlinkTime accepts any non-zero millisecond period (including
/// INFINITE = 0xFFFFFFFF for a non-blinking solid caret) and rejects 0.
constexpr bool CaretBlinkTimeValid(u32 msec)
{
    return msec != 0u;
}

/// Convert a validated blink period (ms) to a compositor blink half-period (ms)
/// clamped safely against divide-by-zero / starvation. Returns 0 for INFINITE
/// (solid caret, never blinks off).
constexpr u32 CaretBlinkCompositorIntervalMs(u32 msec)
{
    if (msec == kCaretBlinkInfiniteMs)
        return 0u;
    if (msec < kCaretBlinkMinTimerMs)
        return kCaretBlinkMinTimerMs;
    if (msec > kCaretBlinkMaxTimerMs)
        return kCaretBlinkMaxTimerMs;
    return msec;
}

/// Compute whether the caret should be rendered on at `now_ms` relative to
/// `phase_start_ms` for configured period `blink_ms`.
constexpr bool CaretBlinkVisibleAt(u64 now_ms, u64 phase_start_ms, u32 blink_ms)
{
    const u32 interval = CaretBlinkCompositorIntervalMs(blink_ms);
    if (interval == 0u)
        return true;
    const u64 elapsed = (now_ms >= phase_start_ms) ? (now_ms - phase_start_ms) : 0u;
    return ((elapsed / interval) & 1u) == 0u;
}

struct Caret
{
    u32 x, y;
    u32 w, h;
    bool visible;
    bool shown; // ShowCaret/HideCaret refcount > 0
    u8 _pad[2];
    WindowHandle owner;
};

/// Set the caret shape. Size defaults to 1x12 if either axis
/// is zero. Position stays at whatever it was.
void WindowCaretCreate(WindowHandle owner, u32 w, u32 h);

/// Tear the caret down. The caret stays destroyed until the
/// next CaretCreate.
void WindowCaretDestroy();

/// Move the caret to (x, y) in screen coords.
void WindowCaretSetPos(u32 x, u32 y);

/// Toggle visibility. Show/Hide in Win32 are refcounted but
/// v1 collapses to a boolean.
void WindowCaretShow(bool shown);

/// Read the global caret blink period in milliseconds (default 500 ms).
u32 WindowCaretGetBlinkTime();

/// Update the global caret blink period in milliseconds. Rejects 0 (returns
/// false); stores the exact requested 1..0xFFFFFFFF value so GetCaretBlinkTime
/// round-trips it cleanly.
bool WindowCaretSetBlinkTime(u32 msec);

/// Read the caret state for the compositor's paint path.
const Caret& WindowCaretGet();

/// Flip the caret if its blink phase changed, writing only the caret's
/// pixels. True when that is not possible (moved or hidden since the last
/// compose, covered, or under the mouse pointer) and a compose is needed.
/// [win-timer thread, compositor lock held]
bool WindowCaretTick(u64 now_ticks);

/// Paint every registered window in z-order (bottom first, top
/// last) + render the stored title string across each title bar
/// in the default ink colour. Intended as part of a full-desktop
/// repaint pass.
void WindowDrawAllOrdered();

/// Full-desktop repaint. Fills the framebuffer with `desktop_rgb`,
/// renders a banner string across the top, draws every window
/// in z-order, then paints every widget. Caller is responsible
/// for CursorHide / CursorShow around this call if the cursor
/// is currently visible — the desktop compose path does NOT
/// manage cursor save-restore itself (the cursor lives "above"
/// the desktop in the logical paint stack and the mouse reader
/// owns when to show / hide it).
void DesktopCompose(u32 desktop_rgb, const char* banner);

/// Serialise access to every GUI-side mutable data structure:
/// cursor backing, window registry, widget table, console
/// buffer, framebuffer writes. Any task touching UI state
/// (mouse reader, keyboard reader, future compositor helpers)
/// MUST bracket its work with CompositorLock / CompositorUnlock.
/// Internally a plain sched::Mutex with FIFO hand-off — safe
/// to block in task context, NEVER call from IRQ.
void CompositorLock();
void CompositorUnlock();
/// Take the lock only if it is free, for a caller that must not block.
/// Release it with CompositorUnlock.
[[nodiscard]] bool CompositorTryLock();
bool CompositorHeldByCurrentTask();
/// CompositorUnlock without the work it does for others after dropping the lock
/// (heap frees, waking message and redraw waiters, sound cues): that stays queued for the
/// next CompositorUnlock. For a caller in the middle of a memory allocation.
void CompositorUnlockOnly();

// ---------------------------------------------------------------
// Display mode — desktop (windows + taskbar + cursor) vs TTY
// (fullscreen console only). Single flag; DesktopCompose branches
// on it. The two modes share one framebuffer console buffer, so
// the scrollback is preserved across mode flips.
// ---------------------------------------------------------------

enum class DisplayMode : u8
{
    Desktop = 0,
    Tty = 1,
};

/// Read the current display mode.
DisplayMode GetDisplayMode();

/// Switch modes. The caller is expected to re-anchor / recolour
/// the console (ConsoleSetOrigin / ConsoleSetColours) to fit the
/// new mode, then trigger a DesktopCompose so the new layout
/// appears on screen. This function is pure state — no paint.
/// Set display mode (Desktop vs full-screen TTY).
void SetDisplayMode(DisplayMode mode);

// ---------------------------------------------------------------
// Wave 17: Duet Aero Studio Compositor / BSP / Workspaces / Tabs
// ---------------------------------------------------------------

/// Classify a window's ABI (`0 = DUET`, `1 = PE64`, `2 = ELF`).
u8 WindowClassifyAbi(WindowHandle h);

/// Effective title bar height for window `h` (honors per-window compact chrome).
u32 WindowEffectiveTitleHeight(WindowHandle h);

/// Desktop work area top reserve (`26px` when Top Utility Strip active, `0` otherwise).
u32 WindowDesktopTopReserve();

/// Switch active virtual workspace (`0..3`), updating TopStrip and applying BSP if active.
void DesktopSetActiveWorkspace(u32 ws);
u32 DesktopActiveWorkspace();

/// Move a window to virtual workspace `0..3` or toggle its sticky/pinned visibility.
bool DesktopMoveWindowToWorkspace(WindowHandle h, u32 ws);
void DesktopSetWindowPinned(WindowHandle h, bool pinned);

/// Toggle (`Win+T`) or apply Dynamic BSP Auto-Tiling on the active workspace.
void DesktopToggleBspTiling();
void DesktopApplyBspTiling();

/// Change the display resolution and lay the desktop out for it. This is
/// the one way to change the resolution at runtime: Settings (apply, the
/// auto-revert, the saved-mode restore) and the shell's `vbe W H` all call
/// it, and nothing else may call the modeset coordinator or re-bind the
/// framebuffer (tools/test/test-modeset-single-path-contract.py).
///   1. `gpu::DisplaySetModeDetailed(width, height)`: program the device,
///      re-bind the framebuffer, drop the old-sized compose buffers;
///   2. when the live geometry is no longer what it was on entry (the new
///      mode, or a recovery that landed elsewhere),
///      `DesktopRelayoutAfterModeChange` with the geometry on entry.
/// Returns the coordinator's result. `*out_frame_lost` (optional) is true
/// when the screen holds no picture any more, so the caller must paint
/// whatever owns it: the geometry changed (the new surface was filled with
/// black here), or the display refused the mode after it was touched and its
/// memory was cleared (`kRecoveredPrior`: back on the old one, same size;
/// `kFailedFrameLost`: the way back failed as well).
/// Caller holds CompositorLock, is the only compositor user (true while it
/// holds the lock) and is outside a compose pass. The compositor's own
/// buffers are allocated by the next compose, at the new size. On
/// virtio-gpu the switch itself allocates the new contiguous scanout
/// backing here, under the lock (`VirtioGpuResetScanout`); Bochs does not
/// allocate.
gpu::DisplaySetModeResult DesktopSetResolution(u32 width, u32 height, bool* out_frame_lost);

/// Lay the desktop out again after the framebuffer geometry changed.
/// `DesktopSetResolution` above calls it; nothing else needs to.
/// `old_fb_w` x `old_fb_h` is the geometry windows were laid out for; pass
/// 0 x 0 when it is unknown (snapped windows are then only clamped).
///   - every window stays reachable: one that no longer lies on screen with
///     its title bar in the work area is moved (and, when larger than the
///     work area, shrunk) inside it;
///   - maximized windows fill the new work area, snapped windows keep their
///     share of it, and their restore bounds are fitted too
///     (`ComputeWindowRefit`, window_refit.h);
///   - the taskbar is re-anchored now; gadgets and desktop icons place
///     themselves from the framebuffer on every paint;
///   - an open menu (a waiting TrackPopupMenu is answered with "cancel",
///     menu.h), the snap popover, both tooltips, the calendar, the network
///     panel, the volume flyout and the tray flyout (with the Control
///     Center) are dismissed, and the pointer is pulled back on screen. The
///     start menus, the quick launcher and the Alt-Tab HUD lay themselves
///     out from the live screen on every paint and stay.
/// Running tweens are landed first. Caller holds CompositorLock and is
/// outside a compose pass. No allocation.
void DesktopRelayoutAfterModeChange(u32 old_fb_w, u32 old_fb_h);

/// True once after each relayout (and clears the note). The mouse reader asks
/// on every packet: a border resize re-applies the rectangle it latched at
/// its press, and after a relayout that rectangle belongs to the old screen,
/// so the resize ends. Caller holds CompositorLock.
bool DesktopRelayoutTakeHappened();

/// A resolution is about to go on trial (Settings > Display: 10 s to confirm,
/// then the old mode comes back). Remembers every window's rectangle and
/// restore bounds for the live geometry. While the hold is active:
///   - a relayout that lands back on that geometry gives each window its old
///     place instead of fitting it a second time (the fit is one way: a
///     window moved onto a smaller screen would stay there), unless the
///     window was moved, resized, maximized or restored since the last
///     relayout, in which case its new place stands; the hold then ends;
///   - a session save writes each window where it was before the trial
///     (`DesktopLayoutHoldBounds`), and everything else as it is now.
/// A second call while a hold is active keeps the first layout. `Drop` ends
/// the hold and restores nothing (Keep, or a return that failed). Caller
/// holds CompositorLock, outside a compose pass (running tweens are landed).
/// No allocation. `DesktopLayoutHoldActive` may be called without the lock.
void DesktopLayoutHoldBegin();
void DesktopLayoutHoldDrop();
bool DesktopLayoutHoldActive();

/// For the session save, which runs without CompositorLock (it does disk
/// I/O and is also called under the lock, from Settings' power buttons).
/// `Bounds`: true, with the rectangle window `h` had when the trial began,
/// while a hold is active and `h` is a window it remembers; false (outputs
/// untouched) otherwise, and the live rectangle is then the one to save.
/// `Epoch` moves before and after a hold begins or ends, and is odd between.
/// A reader takes it before and after its pass over the windows and throws
/// the pass away when it was odd or moved: only then can it have read one
/// window from before a trial and the next from during it, or a table that
/// was being rewritten.
bool DesktopLayoutHoldBounds(WindowHandle h, u32* x_out, u32* y_out, u32* w_out, u32* h_out);
u32 DesktopLayoutHoldEpoch();

/// Boot self-test of the relayout wiring: a normal window with a running
/// tween, a maximized and a snapped scratch window laid out for a screen
/// twice the size, and a menu with a waiter open, then the relayout. Emits
/// `[desktop-relayout-selftest] PASS` / `FAIL ...`. Runs before the UI tasks exist; restores every other
/// window's rectangles and closes its scratch windows.
void DesktopRelayoutSelfTest();

/// Cross-ABI Titlebar Tab-Stacking helpers under `CompositorLock()`.
bool DesktopWindowPointInTabAddBox(WindowHandle h, u32 cx, u32 cy);
bool DesktopWindowTabGroupAttachNext(WindowHandle host);
bool DesktopWindowTabStripClick(WindowHandle h, u32 cx, u32 cy);
bool DesktopWindowTabMergeDragged(WindowHandle dragged, u32 cx, u32 cy);

/// Hover Snap 6-Grid popover helpers under `CompositorLock()`.
void DesktopSnapGridShowForWindow(WindowHandle h, u32 max_btn_x, u32 max_btn_y, u32 max_btn_w, u32 max_btn_h);
void DesktopSnapGridHide();
bool DesktopSnapGridIsOpen();
WindowHandle DesktopSnapGridWindow();
void DesktopSnapGridUpdateHover(u32 cx, u32 cy);
bool DesktopSnapGridHandleClick(u32 cx, u32 cy);
/// True when the open popover's panel holds the point.
bool DesktopSnapGridContains(u32 cx, u32 cy);
void DesktopApplySnapGridCell(WindowHandle h, u8 cell_raw);

} // namespace duetos::drivers::video
