#pragma once

#include "accessibility/screen_reader.h"
#include "i18n/locale_table.h"
#include "util/types.h"

/*
 * DuetOS - Desktop Focus / Role / Live-Region Accessibility Compositor Bridge
 * (Wave 21 Track 15).
 *
 * Bridges desktop window (`window_id`) and child widget (`widget_id`) lifecycle
 * events onto `duetos::accessibility` nodes and `duetos::i18n` localized string
 * catalogs:
 *   - Fixed-capacity tracking of up to `kMaxCompositorWindows = 40` windows
 *     (one per desktop window-registry slot, `drivers::video::kMaxWindows`;
 *     the relation is static_asserted in `i18n/live_ui_hooks.cpp`, the hook
 *     layer that forwards `WindowRegister` here) and up to
 *     `kMaxWidgetsPerWindow = 16` child widgets per window.
 *   - Closing a window deterministically destroys every owned child a11y node
 *     and the window root node so no accessibility tree slots leak.
 *   - Localized UI label binding (`BindLocalizedLabel`) binds a window or
 *     widget to `(session_id, i18n::MsgId)` so session locale switches refresh
 *     accessible names cleanly via `RefreshLocalizedLabels`.
 *   - Narrator consumer helper (`DrainNextNarration`) and screen-reader toggle
 *     synchronization.
 *
 * Freestanding C++23: no STL, no heap, no floating-point, small stack frames,
 * and zero nested locks or logging inside spinlock guards.
 */

namespace duetos::accessibility
{

// Must equal `drivers::video::kMaxWindows`: every live desktop window needs
// a root node or the screen reader cannot see it (static_assert lives in
// `i18n/live_ui_hooks.cpp` so this header stays free of video includes).
inline constexpr u32 kMaxCompositorWindows = 40u;
inline constexpr u32 kMaxWidgetsPerWindow = 16u;

// Every window binding owns one tree node, so the node pool must be able to
// hold a root for every window slot. Child widgets share the remainder
// (64 - 40 = 24 nodes; the kernel apps that register widgets use 10).
static_assert(kMaxA11yNodes >= kMaxCompositorWindows, "a11y node pool cannot hold one root per window slot");
inline constexpr u32 kInvalidWindowId = 0u;
inline constexpr u32 kInvalidWidgetId = 0u;

struct WidgetA11yBinding
{
    bool active = false;
    u32 widget_id = kInvalidWidgetId;
    u32 node_id = kInvalidNodeId;
    bool has_localized_label = false;
    u32 locale_session_id = 0u;
    i18n::MsgId msg_id = i18n::MsgId::Ok;
};

struct WindowA11yBinding
{
    bool active = false;
    u32 window_id = kInvalidWindowId;
    u32 root_node_id = kInvalidNodeId;
    u32 session_id = 0u;
    bool has_localized_title = false;
    i18n::MsgId title_msg_id = i18n::MsgId::Settings;
    WidgetA11yBinding widgets[kMaxWidgetsPerWindow] = {};
};

class A11yCompositorBridge
{
  public:
    constexpr A11yCompositorBridge() = default;

    /// Clear all window and widget bindings.
    /// If `reset_screen_reader` is true, also resets the underlying accessibility
    /// tree and narrator queue with `screen_reader_enabled`; otherwise destroys
    /// every a11y node currently owned by this bridge cleanly.
    void Reset(bool reset_screen_reader = false, bool screen_reader_enabled = true);

    /// Register a desktop window and create its root `A11yRole::Window` node.
    /// Returns the allocated a11y node id, or `kInvalidNodeId` on failure.
    u32 RegisterWindow(u32 window_id, const char* title, A11yRect bounds = {}, u32 session_id = 0u,
                       u32 states = kA11yStateNone);

    /// Register a desktop window whose accessible title is bound to a localized
    /// message identifier for `session_id`.
    u32 RegisterWindowLocalized(u32 window_id, u32 session_id, i18n::MsgId title_msg_id, A11yRect bounds = {},
                                u32 states = kA11yStateNone);

    /// Close `window_id`, destroying every owned child widget a11y node and the
    /// window root node without leaking any slots in the accessibility tree.
    bool CloseWindow(u32 window_id);

    /// Register a child widget under `window_id` (optionally nested under
    /// `parent_widget_id` within the same window). Returns the a11y node id or
    /// `kInvalidNodeId` on failure.
    u32 RegisterWidget(u32 window_id, u32 widget_id, A11yRole role, const char* name, A11yRect bounds = {},
                       u32 states = kA11yStateNone, u32 parent_widget_id = kInvalidWidgetId);

    /// Destroy a single child widget binding and its underlying a11y node.
    bool DestroyWidget(u32 window_id, u32 widget_id);

    /// Resolve `(window_id, widget_id)` to its underlying a11y node id.
    /// Pass `widget_id == kInvalidWidgetId` to resolve the window root node.
    [[nodiscard]] u32 ResolveNode(u32 window_id, u32 widget_id = kInvalidWidgetId);

    /// Count active window bindings, active child widgets of `window_id`, or
    /// total owned a11y nodes (windows + widgets) tracked by this bridge.
    [[nodiscard]] u32 WindowCount();
    [[nodiscard]] u32 WidgetCount(u32 window_id);
    [[nodiscard]] u32 TotalBoundNodeCount();

    /// Focus routing onto `accessibility::SetFocus`.
    bool FocusWindow(u32 window_id);
    bool FocusWidget(u32 window_id, u32 widget_id);
    bool ClearFocus();
    /// True when the focused node is the window itself or one of its widgets.
    [[nodiscard]] bool FocusIsInWindow(u32 window_id);

    /// Value, state, bounds, and raw-name updates routed to `duetos::accessibility`.
    bool UpdateWidgetValue(u32 window_id, u32 widget_id, const char* value);
    bool SetWidgetStates(u32 window_id, u32 widget_id, u32 states);
    bool SetWidgetBounds(u32 window_id, u32 widget_id, A11yRect bounds);
    bool SetWindowBounds(u32 window_id, A11yRect bounds);
    bool SetWidgetName(u32 window_id, u32 widget_id, const char* name);

    /// Live-region narration forwarding (plain UTF-8 or localized message id).
    bool Announce(const char* text, LivePoliteness politeness);
    bool Announce(const char* text, bool assertive);
    bool AnnounceLocalized(u32 session_id, i18n::MsgId msg_id, LivePoliteness politeness);

    /// Bind a window (`widget_id == kInvalidWidgetId`) or child widget to a
    /// localized UI label `(session_id, msg_id)` and immediately update its
    /// accessible node name to the session's current locale string.
    bool BindLocalizedLabel(u32 window_id, u32 widget_id, u32 session_id, i18n::MsgId msg_id);

    /// Refresh accessible node names for every window and widget bound to
    /// `session_id` after a locale change. Returns the number of nodes updated.
    u32 RefreshLocalizedLabels(u32 session_id);

    /// Refresh all localized labels across every session (useful when the global
    /// fallback locale changes). Returns the number of nodes updated.
    u32 RefreshAllLocalizedLabels();

    /// Pop the next narrator utterance text into `out` (bounded to `cap` bytes,
    /// always NUL-terminated when `cap > 0`). Optionally writes whether the
    /// utterance was assertive to `*out_assertive`.
    bool DrainNextNarration(char* out, u32 cap, bool* out_assertive = nullptr);

    /// Synchronize the screen-reader enable/disable toggle. Disabling also
    /// clears stale queued utterances so old speech is not replayed later.
    void SetScreenReaderEnabled(bool enabled);
    [[nodiscard]] bool IsScreenReaderEnabled();

    /// Synchronize both the global screen-reader toggle and an associated
    /// settings CheckBox widget's `kA11yStateChecked` state bit.
    bool SyncScreenReaderToggle(u32 window_id, u32 checkbox_widget_id, bool enabled);

  private:
    WindowA11yBinding* FindWindowLocked(u32 window_id) noexcept;
    const WindowA11yBinding* FindWindowLocked(u32 window_id) const noexcept;
    WidgetA11yBinding* FindWidgetLocked(WindowA11yBinding& win, u32 widget_id) noexcept;
    const WidgetA11yBinding* FindWidgetLocked(const WindowA11yBinding& win, u32 widget_id) const noexcept;
    u32 RefreshLocalizedLabelsImpl(bool filter_session, u32 session_id);

    WindowA11yBinding m_windows[kMaxCompositorWindows] = {};
    bool m_screen_reader_enabled = true;
};

/// Global kernel desktop accessibility compositor bridge instance.
[[nodiscard]] A11yCompositorBridge& GlobalA11yCompositor() noexcept;

/// Convenience narrator consumer helper operating on the global screen-reader ring.
bool DrainNextNarration(char* out, u32 cap, bool* out_assertive = nullptr);

} // namespace duetos::accessibility
