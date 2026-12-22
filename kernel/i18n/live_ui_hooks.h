#pragma once

#include "accessibility/a11y_compositor.h"
#include "drivers/input/ime.h"
#include "i18n/ime_input_bridge.h"
#include "util/types.h"
#include "util/utf8.h"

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
    u64 captions_posted = 0u;   // narrator captions published by a drain
    u64 captions_rendered = 0u; // caption strips painted by UiRenderNarrationCaption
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
/// MUST pass `emit_audio_cue_now = false`: the cue is latched and coalesced
/// until `UiFlushPendingAudioCues()` runs after `CompositorUnlock()`.
void UiNotifyWindowFocused(u32 window_id, i32 anchor_x = 0, i32 anchor_y = 0, u32 cursor_h = 16u, u32 session_id = 0u,
                           bool emit_audio_cue_now = true);

/// Tell the narrator which window is active (0 = none). The compositor calls
/// this once per composed frame, because a window becomes active on many paths
/// (raise, close, minimise, workspace change). Only a change does any work: the
/// window is announced, unless the focus is already on something inside it.
/// Leaves the IME target alone. Takes only leaf spinlocks, so it is safe under
/// `CompositorLock()`.
void UiNoteActiveWindow(u32 window_id);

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

/// Feed an IME commit to an ASCII-only app text buffer by code point: ASCII
/// code points go to `feed(char) -> bool`; a non-ASCII code point is dropped
/// whole and counted in `*dropped_out` (when non-null), so the app never
/// receives the stray bytes of a multi-byte sequence. Never reads past
/// `len`. Returns true iff `feed` returned true at least once.
/// Pure: no global state; safe from any context `feed` is safe from.
template <typename FeedFn>
bool UiFeedImeCommitAscii(const char* bytes, u32 len, FeedFn&& feed, u32* dropped_out) noexcept
{
    bool fed_any = false;
    u32 dropped = 0u;
    for (u32 i = 0u; bytes != nullptr && i < len;)
    {
        u32 used = 1u;
        const u32 cp = ::duetos::util::Utf8DecodeNext(bytes + i, len - i, &used);
        i += used;
        if (cp < 0x80u)
        {
            fed_any = feed(static_cast<char>(cp)) || fed_any;
        }
        else
        {
            // GAP: app text buffers (Notes, Files prompts, Browser URL) are
            // ASCII-only, so non-ASCII commits (kana, dead-key accents) are
            // dropped whole - revisit with a UTF-8 Notes buffer.
            ++dropped;
        }
    }
    if (dropped_out != nullptr)
    {
        *dropped_out = dropped;
    }
    return fed_any;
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

/// True when the candidate box / the caption strip that the last compose
/// painted covers (x, y). Both are opaque, so a press there is not one on what
/// they hide (drivers/video/overlay_surfaces.h). Leaf lock only; safe under
/// `CompositorLock()`.
[[nodiscard]] bool UiImeOverlayContains(u32 x, u32 y);
[[nodiscard]] bool UiNarrationCaptionContains(u32 x, u32 y);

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

/// Mark entry/exit of a lock scope (such as `CompositorLock()`) in which
/// narration cues are only latched, so that one coalesced cue plays after the
/// unlock. `SoundCue*` never blocks and may be called there; `PcSpeakerBeep`
/// sleeps for its whole tone and must not be.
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

// ---- Narrator output: speech and the on-screen caption strip ------------
//
// The screen reader's user-visible output. With narrator output enabled,
// every drain publishes the drained utterances as one caption that
// `DesktopCompose` paints as a high-contrast strip above the taskbar / OSK
// for `kNarrationCaptionHoldTicks`. Off by default, so a default boot is
// visually unchanged; Settings > Display (R) and the `a11y.screen_reader`
// SESSION.CFG key turn it on.
//
// The same drain hands each utterance to the speech queue
// (accessibility/speech_output.h), where a task of its own reads it aloud.
//
// GAP: no braille or serial output - revisit with a USB braille display
// driver.
//
// Thread affinity: all functions take only this TU's leaf spinlock (never
// held across a11y, framebuffer or serial calls), so they are safe under
// `CompositorLock()`. `UiRenderNarrationCaption` draws and so belongs to the
// compose path (caller holds `CompositorLock()`).

/// Ticks a caption stays up after it is posted (5 s at the 100 Hz tick).
inline constexpr u64 kNarrationCaptionHoldTicks = 500u;

struct NarrationCaptionRect
{
    u32 x = 0u;
    u32 y = 0u;
    u32 w = 0u;
    u32 h = 0u;
    u32 cells = 0u; // 8-px text cells that fit (the caption is cut to this)
    bool valid = false;
};

/// Turn narrator output (speech and captions) on or off. Turning it off also
/// stops the speech and drops the current caption.
void UiSetNarratorOutputEnabled(bool enabled);
[[nodiscard]] bool UiNarratorOutputEnabled();

/// Copy the caption that should be on screen now into `out` (NUL-terminated,
/// never cut inside a UTF-8 sequence). Returns true iff narrator output is
/// enabled, a caption was posted, and its hold time has not run out.
/// `out_seq` (optional) receives the caption's sequence number, which
/// changes with every post.
bool UiGetNarrationCaption(char* out, u32 cap, u32* out_seq = nullptr);

/// True iff the last composed frame does not show the caption state of now: a
/// caption was posted or replaced since, or the one in the frame has ended.
/// `DesktopCompose` checks the deadline only when it runs, so the ui-ticker
/// asks this once a second and composes for it.
[[nodiscard]] bool UiNarrationCaptionNeedsCompose();

/// Drop the current caption and stop speaking now (lock screen, logout: the
/// previous user's text must not be shown or read out over the login gate).
void UiClearNarrationCaption();

/// Pure layout of the caption strip for a caption of `text_cells` 8-px cells:
/// horizontally centred, `bottom_reserve` px (taskbar and/or OSK) kept free
/// below it. Invalid when there is no text or the strip does not fit.
[[nodiscard]] NarrationCaptionRect ComputeNarrationCaptionRect(u32 fb_w, u32 fb_h, u32 bottom_reserve,
                                                               u32 text_cells) noexcept;

/// 8-px cells `text` takes in the caption strip: one per code point below
/// U+0800, two for everything above (kana and kanji are drawn full width
/// from the fallback fonts). Null -> 0. Pure.
[[nodiscard]] u32 UiNarrationCaptionCells(const char* text) noexcept;

/// Bytes of `text` that fit in `max_cells` caption cells, never ending
/// inside a UTF-8 sequence and never splitting a two-cell glyph. Pure.
[[nodiscard]] u32 UiNarrationCaptionFitBytes(const char* text, u32 max_cells) noexcept;

/// Paint the current caption (if any) into the compose buffer. Returns true
/// iff a caption was due and had a valid layout (counted in
/// `captions_rendered`); under `DUETOS_HOST_TEST` nothing is drawn.
bool UiRenderNarrationCaption(u32 fb_w, u32 fb_h, u32 bottom_reserve);

/// Whether IME narration (preedit, candidate, commit) may quote the composed
/// text. Off by default and after `UiResetLiveHooks`: the narrator then says
/// only how many characters there are, which is what a password prompt or a
/// masked field must get. The key loop turns it on only while the focused
/// window is a plain text editor (Notes) and off for every other target
/// (the terminal can be at a password argument, the browser in a form).
/// Leaf lock only; safe under `CompositorLock()`.
void UiSetImeTextNarrationAllowed(bool allowed);
[[nodiscard]] bool UiImeTextNarrationAllowed();

/// App hook: keyboard focus moved to `widget_id` of `window_id`. Registers
/// the widget (with `role` / `name`) if the app has not, and never renames
/// an existing one, so localized label bindings survive. Queues the focus
/// utterance and drains it with the non-blocking deferred variant, so it is
/// safe under `CompositorLock()`. No-op returning false while narrator
/// output is off.
bool UiNotifyWidgetFocused(u32 window_id, u32 widget_id, accessibility::A11yRole role, const char* name);

/// App hook: the value shown by `widget_id` changed to `value`. Same
/// registration, locking and no-op rules as `UiNotifyWidgetFocused`.
bool UiNotifyWidgetValueChanged(u32 window_id, u32 widget_id, accessibility::A11yRole role, const char* name,
                                const char* value);

#if defined(DUETOS_HOST_TEST)
/// Host tests only: set the tick value the caption hold timer reads (the
/// kernel reads `arch::TimerTicks()`).
void UiTestSetNarrationClock(u64 ticks);
#endif

/// Copy the most recently drained narration text into `out` (NUL-terminated).
/// Returns true iff a non-empty narration has been drained since reset.
bool UiGetLastDrainedNarration(char* out, u32 cap, bool* out_assertive = nullptr);

/// Read a consistent snapshot of live UI hook diagnostic counters.
[[nodiscard]] UiLiveHookStats UiGetLiveHookStats();

/// Reset cached overlay, last drained narration, narrator output (back to
/// off, caption dropped), IME text narration (back to hidden), and hook stats.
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
