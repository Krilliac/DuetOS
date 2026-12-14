#pragma once

#include "accessibility/a11y_compositor.h"
#include "drivers/input/ime.h"
#include "i18n/ime_input_bridge.h"
#include "util/types.h"

/*
 * DuetOS - Live Keyboard-to-IME Overlay, Compositor Focus/Window A11y &
 * Screen-Reader Cue Hooks (Wave 22).
 *
 * Provides clean, lock-safe kernel integration hooks for:
 *   - `core/boot_tasks.cpp` (`KbdReaderTask`) : routes live keystrokes through
 *     `GlobalImeInputBridge()`, updates the cached `ImeOverlayState` snapshot,
 *     and posts polite candidate/commit/cancel screen-reader announcements.
 *   - `drivers/video/widget.cpp` (`WindowRegister`, `WindowClose`,
 *     `WindowSetFocus`, `DesktopCompose`) : keeps `GlobalA11yCompositor()`
 *     and `GlobalImeInputBridge()` synchronized with desktop window lifecycle
 *     and focus transitions, drains focus narrations to the speech cue sink,
 *     and renders the IME preedit/candidate overlay panel.
 *   - `drivers/input/hid_keyboard.cpp` : observes USB/BT HID key injections
 *     alongside `KeyboardInjectEvent` (IRQ-safe, host-test-clean).
 *   - `apps/settings_display.cpp` : drains narrator utterances after locale or
 *     screen-reader quick toggles.
 *
 * Freestanding C++23: no STL, no heap, no floating-point, small stack frames,
 * and zero nested locks or logging/probes inside spinlock guards.
 */

namespace duetos::i18n
{

/// Computed framebuffer placement for an active `ImeOverlayState` panel.
struct ImeOverlayRect
{
    bool valid = false;
    u32 x = 0u;
    u32 y = 0u;
    u32 w = 0u;
    u32 h = 0u;
    u32 header_h = 0u;
    u32 row_h = 0u;
    u32 visible_candidates = 0u;
};

/// Monotonic diagnostic counters maintained by the live UI hooks layer.
struct UiLiveHookStats
{
    u64 keys_routed = 0u;
    u64 ime_composing = 0u;
    u64 ime_commits = 0u;
    u64 ime_cancels = 0u;
    u64 windows_opened = 0u;
    u64 windows_focused = 0u;
    u64 windows_closed = 0u;
    u64 windows_untracked = 0u; // WindowRegister notifications the compositor could not bind
    u64 titles_changed = 0u;
    u64 narrations_drained = 0u;
    u64 audio_cues_emitted = 0u;
    u64 audio_cues_suppressed = 0u;
    u64 overlays_rendered = 0u;
    u64 hid_keys_injected = 0u;
    u16 last_hid_keycode = 0u;
    u8 last_hid_modifiers = 0u;
    u8 _pad = 0u;
};

/// Feed one logical key event for `session_id` through `GlobalImeInputBridge()`,
/// update the cached overlay snapshot atomically/lock-safely, and enqueue
/// polite screen-reader announcements on candidate/commit/cancel transitions
/// when the screen reader is enabled.
[[nodiscard]] drivers::input::ime::ImeResult UiProcessKeyThroughIme(u32 session_id, u16 keycode, bool is_release,
                                                                    ImeOverlayState* out_overlay = nullptr);

/// Notify the accessibility compositor that a desktop window opened (or
/// refresh its bounds if `window_id` is already registered).
/// `window_id` must be non-zero (e.g. `WindowPublicHandle(h)`).
/// A registration the compositor cannot bind (table or node pool full) bumps
/// `UiLiveHookStats::windows_untracked` and logs a WARN (kernel builds): the
/// window is then invisible to the screen reader.
void UiNotifyWindowOpened(u32 window_id, const char* title, i32 x, i32 y, i32 w, i32 h, u32 session_id = 0u);

/// Rename the accessibility root node of `window_id` after its title changed
/// (`drivers::video::WindowSetTitle`, e.g. Win32 `SetWindowText`). An explicit
/// title replaces any localized-title binding. No-op for untracked windows.
/// Takes only leaf spinlocks, so it is safe under `CompositorLock()`.
void UiNotifyWindowTitleChanged(u32 window_id, const char* title);

/// Notify both `GlobalA11yCompositor()` and `GlobalImeInputBridge()` that
/// `window_id` gained keyboard focus at caret anchor `(anchor_x, anchor_y)`
/// with caret height `cursor_h`, refresh the cached IME overlay, and drain
/// pending screen-reader narration to the speech cue sink.
/// Passing `window_id == 0u` clears focus cleanly.
/// Callers holding `CompositorLock()` (e.g. `WindowRegister`, `WindowSetFocus`)
/// MUST pass `emit_audio_cue_now = false` so blocking audio cues are deferred
/// until `UiFlushPendingAudioCues()` runs unlocked after `CompositorUnlock()`.
void UiNotifyWindowFocused(u32 window_id, i32 anchor_x = 0, i32 anchor_y = 0, u32 cursor_h = 16u, u32 session_id = 0u,
                           bool emit_audio_cue_now = true);

/// Pure routing helper for `KbdReaderTask` deciding whether an IME key result
/// should claim `app_consumed = true` (stopping fallthrough to usershell /
/// kernel shell). Ensures non-consuming windows do not swallow ordinary
/// DirectAscii / idle printable ASCII keystrokes destined for shell stdin.
[[nodiscard]] constexpr bool UiShouldConsumeAppKeyAfterIme(drivers::input::ime::ImeMode mode_before, bool was_composing,
                                                           u16 raw_keycode,
                                                           const drivers::input::ime::ImeResult& ime_res,
                                                           bool app_fed_any) noexcept
{
    using drivers::input::ime::ImeMode;
    using drivers::input::ime::ImeOutcome;
    if (!ime_res.consumed)
    {
        return false;
    }
    if (ime_res.outcome == ImeOutcome::Composing || ime_res.outcome == ImeOutcome::Cancelled)
    {
        return true;
    }
    if (ime_res.outcome == ImeOutcome::Committed)
    {
        if (app_fed_any || was_composing)
        {
            return true;
        }
        const bool same_single_ascii = (ime_res.committed_len == 1u && raw_keycode >= 0x20u && raw_keycode <= 0x7Eu &&
                                        static_cast<u8>(ime_res.committed[0]) == static_cast<u8>(raw_keycode));
        if (mode_before == ImeMode::DirectAscii || same_single_ascii)
        {
            return false;
        }
        return true;
    }
    return false;
}

/// Notify both `GlobalA11yCompositor()` and `GlobalImeInputBridge()` that
/// `window_id` closed, releasing all owned child accessibility nodes and
/// clearing any session IME focus/overlay attached to `window_id`.
void UiNotifyWindowClosed(u32 window_id);

/// Pure, testable layout helper that computes clamped framebuffer coordinates
/// for an `ImeOverlayState` popup (flipping above the caret when near the
/// bottom edge and reducing visible candidate rows if the viewport is tight).
[[nodiscard]] ImeOverlayRect ComputeImeOverlayRect(u32 fb_w, u32 fb_h, const ImeOverlayState& overlay) noexcept;

/// Render `overlay` onto the live/compose framebuffer within `(fb_w, fb_h)`
/// using `FramebufferFillRect` / `FramebufferDrawString` (in kernel builds;
/// validates layout and records render stats under `DUETOS_HOST_TEST`).
/// Returns true iff `overlay` was visible and had a valid layout.
bool UiRenderImeCandidateOverlay(u32 fb_w, u32 fb_h, const ImeOverlayState& overlay);

/// Copy the most recently cached `ImeOverlayState` snapshot into `*out`.
/// Returns true iff `out != nullptr` and the cached overlay is currently visible.
bool UiGetCachedImeOverlay(ImeOverlayState* out);

/// Convenience wrapper for `widget.cpp::DesktopCompose`: snapshots the cached
/// `ImeOverlayState` and renders it when visible.
bool UiRenderCachedImeOverlay(u32 fb_w, u32 fb_h);

/// Drain all pending utterances from `GlobalA11yCompositor()` into the speech
/// cue diagnostic sink (bounded to `accessibility::kMaxUtterances` per call).
/// When `emit_audio_cue` is true and at least one utterance was drained:
///   - If audio cue deferral is active (e.g. `CompositorLock()` is held),
///     latches a pending cue for `UiFlushPendingAudioCues()` without blocking.
///   - Otherwise emits a single non-overlapping audio cue (`SoundCueChime` for
///     assertive, `SoundCueClick` for polite) when armed and `SoundCueIsEnabled()`.
/// Returns the number of utterances drained.
u32 UiDrainNarrationsToCue(bool emit_audio_cue = true);

/// Non-blocking drain variant for locked contexts (`CompositorLock()`): drains
/// pending utterances into diagnostics and latches a pending audio cue without
/// sleeping or touching the PC speaker.
u32 UiDrainNarrationsDeferred();

/// Arm or disarm hardware PC-speaker audio cues. In default auto mode, cues
/// automatically arm once the kernel timer is live (`TimerTicks() > 0`) so
/// release and `selftests=off` builds play cues without relying on self-tests.
void UiArmHardwareAudioCues(bool armed);
[[nodiscard]] bool UiHardwareAudioCuesArmed();

/// Mark entry/exit of a lock scope (such as `CompositorLock()`) where blocking
/// `SoundCue*` / `PcSpeakerBeep` calls must be deferred until unlock.
void UiEnterAudioCueDefer();
void UiLeaveAudioCueDefer();

/// True iff a deferred audio cue is waiting to be flushed unlocked.
[[nodiscard]] bool UiHasPendingAudioCue();

/// Play at most one coalesced deferred audio cue outside all locks.
/// Returns true iff a cue was actually emitted (incrementing `audio_cues_emitted`);
/// returns false if none was pending, still deferred, disarmed, suppressed, or muted.
bool UiFlushPendingAudioCues();

/// IRQ-safe observer invoked by `hid_keyboard.cpp` alongside
/// `KeyboardInjectEvent` so USB/BT HID key injections are tracked without
/// double-feeding `ImeFeedKey` ahead of `KbdReaderTask`.
void UiNotifyHidKeyInjected(u32 session_id, u16 keycode, u8 modifiers, bool is_release);

/// Copy the most recently drained narration text into `out` (NUL-terminated).
/// Returns true iff a non-empty narration has been drained since reset.
bool UiGetLastDrainedNarration(char* out, u32 cap, bool* out_assertive = nullptr);

/// Read a consistent snapshot of live UI hook diagnostic counters.
[[nodiscard]] UiLiveHookStats UiGetLiveHookStats();

/// Reset cached overlay, last drained narration, and hook stats.
/// When `reset_bridges` is true, also resets `GlobalA11yCompositor()` (with
/// `screen_reader_enabled`), `GlobalImeInputBridge()`, and locale state.
void UiResetLiveHooks(bool reset_bridges = false, bool screen_reader_enabled = false);

/// Wave 22 boot self-test verifying live IME key hooks, window A11y lifecycle,
/// overlay rect layout/clamping, and narration cue draining.
/// Emits `[ime-a11y-hooks-selftest] PASS (...)\n` or FAIL +
/// `KBP_PROBE_V(ProbeId::kBootSelftestFail, 0x2208u)`.
/// The test drives the GLOBAL compositor / IME bridge / locale state and
/// resets it, so it must run before the first `WindowRegister`. If any live
/// window binding or a11y node already exists it refuses to run (FAIL
/// `live-state-present`) instead of wiping the desktop's accessibility tree.
/// On completion it restores the boot defaults (screen reader on, en-US,
/// IME idle) that a selftests-off boot starts with.
void ImeA11yLiveHooksSelfTest();

#if !defined(DUETOS_HOST_TEST)
/// Boot self-test run after the boot desktop windows are registered: every
/// live window in the desktop registry must resolve to an a11y root node (names
/// are not compared: apps may bind localized root names). Emits
/// `[a11y-coverage-selftest] PASS (windows=N)` or FAIL + probe 0x2218.
/// Boot-only: walks the registry without `CompositorLock` (not yet usable
/// before the boot context becomes a scheduler task); never call at runtime.
void UiA11yWindowCoverageSelfTest();
#endif

} // namespace duetos::i18n
