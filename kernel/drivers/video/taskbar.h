#pragma once

#include "util/types.h"
#include "util/utf8.h"

/*
 * Taskbar — v0.
 *
 * A thin horizontal strip painted over the top (or bottom) of
 * the framebuffer as the last step of a desktop compose. Shows:
 *   - A "START" label anchored to the left edge.
 *   - A row of per-window tabs listing every live window's
 *     title, in registration order.
 *   - Tray cells (network, volume, chevron) and a clock / date
 *     widget anchored to the right edge, plus the "Show Desktop"
 *     sliver at the very edge.
 *
 * Not a widget: purely painted chrome. Input is routed by the
 * mouse reader in core/boot_tasks.cpp, which hit-tests against
 * the bounds accessors below (`TaskbarTabAt`, `TaskbarStartBounds`,
 * `TaskbarClockBounds`, `TaskbarShowDesktopBounds`, ...).
 *
 * Scope limits:
 *   - One taskbar per framebuffer, docked to the bottom or top
 *     edge (`TaskbarSetDock`, Ctrl+Alt+B, or a drag when unlocked);
 *     left / right docking is not supported.
 *   - Tabs never wrap: if window count * tab width exceeds
 *     the middle area, the overflow is clipped off the right.
 *   - Tabs are text slots, except in the island style where they
 *     are fixed square icon buttons.
 *
 * Context: kernel. Init after FramebufferInit and the font
 * module. Redraw is called from DesktopCompose — no thread
 * concerns provided the caller holds the compositor mutex.
 */

namespace duetos::drivers::video
{

/// Position + chrome. `tab_inactive_rgb` fills idle window tabs;
/// `border_rgb` draws the 1-px top edge + tab / start outlines.
/// Passing zero for either uses a pragmatic default that matches
/// the pre-theme taskbar (dark blue-black border, slate tab fill).
void TaskbarInit(u32 y, u32 height, u32 bg_rgb, u32 fg_rgb, u32 accent_rgb, u32 tab_inactive_rgb, u32 border_rgb);

/// Update the chrome palette without moving or resizing the strip.
/// Called by the theme module so a runtime theme switch re-hues
/// the taskbar without tearing down the layout. Safe no-op if
/// the taskbar hasn't been Init'd yet.
void TaskbarSetColours(u32 bg_rgb, u32 fg_rgb, u32 accent_rgb, u32 tab_inactive_rgb, u32 border_rgb);

/// Paint the taskbar strip + its dynamic contents. Safe no-op
/// before init. Records the current tab layout so subsequent
/// `TaskbarTabAt` calls can hit-test without re-running the
/// layout.
void TaskbarRedraw();

/// Hit-test a point against the last-painted tab layout. Returns
/// the `WindowHandle` of the tab containing (x, y), or a value
/// equal to `kWindowInvalid` if none does. Caller must have
/// called `TaskbarRedraw` at least once for a valid result.
u32 TaskbarTabAt(u32 x, u32 y);

/// Whole-strip hit-test. Useful for the mouse reader's "is this
/// click on the taskbar at all?" branch.
bool TaskbarContains(u32 x, u32 y);

/// Bounds of the START anchor rectangle. Callers use this both
/// for hit-testing (click on START) and for anchoring a popup
/// (start menu opens from START's upper edge). Writes to any
/// non-null out pointer; all four may be null to skip.
void TaskbarStartBounds(u32* x, u32* y, u32* w, u32* h);

/// Bounds of the island's search pill. Width is 0 when the active
/// layout paints no pill (every non-island theme), which callers must
/// treat as "no hit target" rather than as a zero-width rect at the
/// origin. Renders an active visual cue when QuickLauncherIsOpen() and
/// displays the "Search apps, windows..." prompt.
void TaskbarSearchBounds(u32* x, u32* y, u32* w, u32* h);

/// Live taskbar strip height in pixels — what `TaskbarInit`
/// last consumed. Returns 0 before init. Callers (e.g.
/// `WindowMaximize`) use this as the bottom-edge reserve so
/// they don't paint over the strip; the Duet family's larger
/// 36-px taskbar is automatically respected.
u32 TaskbarHeight();

/// Bounds of the clock / date widget on the right edge. Lets a
/// caller hit-test a click on the clock so it can toggle the
/// calendar popup. Populated after TaskbarRedraw.
void TaskbarClockBounds(u32* x, u32* y, u32* w, u32* h);

/// Bounds of the NETWORK tray cell ("N" badge). Used by the
/// mouse reader to hover-preview / click-toggle the network
/// flyout, similar to Windows' bottom-right Wi-Fi icon. Returns
/// w == 0 if the cell hasn't been laid out yet (TaskbarRedraw
/// must have run at least once). Anchored coordinates are
/// framebuffer-absolute.
void TaskbarNetCellBounds(u32* x, u32* y, u32* w, u32* h);

/// Bounds of the volume (speaker) tray cell, for the mouse reader to
/// click-toggle the volume flyout. Returns w == 0 until the tray has
/// been laid out. Framebuffer-absolute coordinates.
void TaskbarVolumeBounds(u32* x, u32* y, u32* w, u32* h);

/// Bounds of the chevron-up "show hidden tray icons" button —
/// the leftmost cell of the tray on themes that paint it (Duet
/// family today). Used by the mouse reader to hover-expand and
/// click-open the tray flyout panel. Returns `w == 0` when the
/// chevron hasn't been laid out (theme doesn't paint it, or
/// `TaskbarRedraw` hasn't run yet).
void TaskbarChevronBounds(u32* x, u32* y, u32* w, u32* h);

/// Set the hover state on the chevron — the mouse reader calls
/// this every packet from its hover-poll path. The chevron
/// renders larger when hovered, mirroring the Windows tray's
/// "expand a touch on hover, expand more on click" gesture.
void TaskbarChevronSetHover(bool hovered);
bool TaskbarChevronHovered();

/// Bounds of the "Show Desktop" sliver: a thin accent rail at
/// the very right edge of the taskbar (Win10-style hide-all target).
/// A press inside these bounds is handled by the mouse reader in
/// core/boot_tasks.cpp, which calls `WindowShowDesktopToggle()`:
/// the first toggle hides every live window and snapshots their
/// visibility, the next restores the snapshot. The same toggle is
/// also reachable from launcher/menu actions (core/boot_tasks.cpp,
/// core/menu_dispatch.cpp). Returns `w == 0` if the sliver hasn't
/// been laid out yet (`TaskbarRedraw` must have run at least once).
void TaskbarShowDesktopBounds(u32* x, u32* y, u32* w, u32* h);

/// Where the taskbar is anchored on the framebuffer. v0 supports
/// the two horizontal edges; left / right would need a vertical
/// layout (stacked tabs / clock pill rotated) and are deferred.
enum class TaskbarDock : u8
{
    Bottom = 0,
    Top = 1,
};

/// Set the active dock edge + immediately re-anchor the strip
/// against the current framebuffer. Cycles through Bottom -> Top
/// when called from the Ctrl+Alt+B keybind (see main.cpp's mouse
/// reader). Repaint is the caller's responsibility (typically
/// `DesktopCompose` runs again on the next frame).
void TaskbarSetDock(TaskbarDock edge);
TaskbarDock TaskbarGetDock();

/// Lock the strip in place. While locked the user can't drag the
/// taskbar (the mouse reader's "is this a drag?" check consults
/// this flag). Hotkey: Ctrl+Alt+L. Default: locked.
void TaskbarSetLocked(bool locked);
bool TaskbarIsLocked();

/// Recompute the strip's `(y, height)` from the active dock edge
/// + current framebuffer height. Idempotent. Called automatically
/// by `TaskbarRedraw` so a framebuffer rebind (virtio-gpu coming
/// online after a stale FramebufferInit returned no FB tag) does
/// not leave the taskbar pinned at the wrong y. External callers
/// can fire this after a `FramebufferRebind*` if they want the
/// new layout visible before the next compose.
void TaskbarReanchor();

/// Drag-and-snap. The mouse reader calls `BeginDrag` on a
/// mouse-down inside the taskbar strip when the strip is not
/// locked, then `EndDrag(cursor_y)` on mouse-up; the drop snaps
/// to the nearest dock edge based on `cursor_y`'s position
/// relative to the framebuffer's vertical mid-line. While a drag
/// is in progress, `IsDragging` returns true so the compose path
/// can paint a soft outline at the snap target.
void TaskbarBeginDrag();
void TaskbarEndDrag(u32 cursor_y);
bool TaskbarIsDragging();

/// Visual lifecycle state of a taskbar window tab.
enum class TaskbarTabState : u8
{
    PinnedIdle = 0, // Pinned dock launcher not currently open
    Minimized = 1,  // Minimized / hidden via Show Desktop
    Running = 2,    // Open background window
    Active = 3,     // Currently focused foreground window
};

/// Classify a taskbar window tab into its indicator / tooltip state.
[[nodiscard]] constexpr TaskbarTabState ClassifyTaskbarTabState(bool visible, bool active, bool minimized_hint)
{
    if (visible && active)
    {
        return TaskbarTabState::Active;
    }
    if (visible)
    {
        return TaskbarTabState::Running;
    }
    return minimized_hint ? TaskbarTabState::Minimized : TaskbarTabState::PinnedIdle;
}

/// Format a rich tooltip label ("<Title> (<State>)") into `out`.
/// Kernel-free so taskbar.cpp and host unit tests share one helper.
inline void FormatTaskbarTooltipText(const char* title, TaskbarTabState state, char* out, u32 cap)
{
    if (out == nullptr || cap == 0)
    {
        return;
    }
    const char* safe_title = (title != nullptr && title[0] != '\0') ? title : "Window";
    const char* suffix = "";
    switch (state)
    {
    case TaskbarTabState::Active:
        suffix = " (Active)";
        break;
    case TaskbarTabState::Running:
        suffix = " (Running)";
        break;
    case TaskbarTabState::Minimized:
        suffix = " (Minimized)";
        break;
    case TaskbarTabState::PinnedIdle:
        suffix = " (Pinned)";
        break;
    }

    u32 suffix_len = 0;
    while (suffix[suffix_len] != '\0')
    {
        ++suffix_len;
    }
    u32 title_budget = (cap > suffix_len + 1U) ? (cap - suffix_len - 1U) : 0U;
    u32 pos = 0;
    while (safe_title[pos] != '\0' && pos < title_budget)
    {
        out[pos] = safe_title[pos];
        ++pos;
    }
    // Truncated mid-sequence: drop the incomplete UTF-8 code point so its
    // lead byte is not drawn as a stray Latin-1 glyph.
    pos = ::duetos::util::Utf8BackOffToBoundary(safe_title, pos);
    for (u32 i = 0; suffix[i] != '\0' && pos + 1U < cap; ++i)
    {
        out[pos++] = suffix[i];
    }
    out[pos] = '\0';
}

/// Return contextual hover tooltip text for whatever taskbar tab,
/// search pill, START button, clock, or tray cell sits under `(x, y)`,
/// or nullptr when `(x, y)` is outside any interactive taskbar target.
/// For window tabs the returned pointer targets an internal static
/// buffer valid until the next call to `TaskbarHoverTooltipText`.
const char* TaskbarHoverTooltipText(u32 x, u32 y);

// ---------------------------------------------------------------------------
// Wave 17: Duet Aero Studio taskbar helpers & Coordinator hooks.
// ---------------------------------------------------------------------------

/// Classify a window's ABI (`0 = DUET`, `1 = PE64`, `2 = ELF`, matching
/// `ShellAbiKind`) from its title and owning PID. Pure constexpr for host tests.
[[nodiscard]] constexpr u8 TaskbarClassifyTitleAbi(const char* title, u64 owner_pid = 0u) noexcept
{
    auto to_lower = [](char c) constexpr noexcept -> char
    { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c; };
    auto contains_ci = [&](const char* hay, const char* needle) constexpr noexcept -> bool
    {
        if (hay == nullptr || needle == nullptr || needle[0] == '\0')
        {
            return false;
        }
        for (u32 i = 0u; hay[i] != '\0'; ++i)
        {
            u32 j = 0u;
            while (needle[j] != '\0' && hay[i + j] != '\0' && to_lower(hay[i + j]) == to_lower(needle[j]))
            {
                ++j;
            }
            if (needle[j] == '\0')
            {
                return true;
            }
        }
        return false;
    };

    if (title != nullptr)
    {
        if (contains_ci(title, ".exe") || contains_ci(title, "win32") || contains_ci(title, "pe64") ||
            contains_ci(title, "pe32") || contains_ci(title, "d3d11") || contains_ci(title, "studio3d"))
        {
            return 1u; // ShellAbiKind::Pe64
        }
        if (contains_ci(title, "elf") || contains_ci(title, "linux") || contains_ci(title, "bash") ||
            contains_ci(title, "io_uring") || contains_ci(title, "/usr/") || contains_ci(title, "quake"))
        {
            return 2u; // ShellAbiKind::Elf
        }
    }
    if (owner_pid != 0u)
    {
        return 1u; // Default ring-3 PE64 owner unless tagged ELF
    }
    return 0u; // ShellAbiKind::Duet
}

/// Optional Coordinator hook to explicitly tag a window handle with its ABI
/// (`0 = DUET`, `1 = PE64`, `2 = ELF`; pass `0xFF` to clear override).
void TaskbarSetWindowAbi(u32 window_handle, u8 abi_kind);

/// Bounds of the Aero Control Center trigger pill (Guard / Net / Audio).
/// On non-Aero themes falls back to the chevron/tray bounds.
void TaskbarControlCenterBounds(u32* x, u32* y, u32* w, u32* h);

/// WindowHandle currently showing an Aero taskbar hover thumbnail preview,
/// or `kWindowInvalid` (0xFFFFFFFF) when none is active.
u32 TaskbarHoverPreviewWindow();

/// True iff `(x, y)` lies inside the currently visible Aero hover preview card.
bool TaskbarHoverPreviewContains(u32 x, u32 y);

/// True iff `(x, y)` hits the close button (`x`) of the currently visible Aero
/// hover thumbnail preview card; writes the target `WindowHandle` to `*out_window`.
bool TaskbarHoverPreviewCloseHit(u32 x, u32 y, u32* out_window);

/// Paint the Aero live hover thumbnail preview card if a taskbar pill is
/// hovered. Automatically invoked at the end of `TaskbarRedraw` on Aero themes,
/// and also callable directly by the compositor after overlays if needed.
void TaskbarRedrawHoverPreview();

} // namespace duetos::drivers::video
