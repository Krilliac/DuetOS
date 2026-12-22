#pragma once

#include "util/types.h"

/*
 * Modal dialog primitive — v0.
 *
 * MessageBox + InputBox without the synchronous-spin trap. The
 * dispatcher that opens a dialog is almost always running in the
 * keyboard- or mouse-reader thread; blocking those threads to
 * wait for input would deadlock the dialog itself. So the API is
 * fire-and-forget: the caller hands in a continuation callback
 * + an opaque user pointer; the kbd / mouse readers route input
 * to the active dialog; on OK / Cancel the callback fires with
 * the result and any typed text. The dialog dismisses itself.
 *
 * Single-instance: only one dialog is active at a time. A second
 * Open call while one is live cancels the new request silently
 * (returns false from the Open API). Callers that need queued
 * dialogs must serialise themselves.
 *
 * Modal painting: the active dialog draws a 50% theme-coloured
 * dim over the desktop and a centred panel on top, both painted
 * by `DialogComposeBox` from inside `DesktopCompose`. Mouse / kbd
 * routing in `kernel/core/main.cpp` skips its usual targets
 * while a dialog is active.
 *
 * Context: kernel. All state mutated under the compositor lock —
 * Open / FeedKey / FeedClick / Compose / Dismiss are invoked
 * with the caller already holding it (matching the Menu /
 * Notify discipline).
 */

namespace duetos::drivers::video
{

enum class DialogResult : u8
{
    Ok = 0,
    Cancel = 1,
};

inline constexpr u32 kDialogPanelW = 400u;
inline constexpr u32 kDialogPanelH = 148u;
inline constexpr u32 kDialogBtnW = 84u;
inline constexpr u32 kDialogBtnH = 24u;
inline constexpr u32 kDialogBtnGap = 16u;
inline constexpr u32 kDialogBtnBottomMargin = 16u;
inline constexpr u32 kDialogTitleH = 24u;
inline constexpr u32 kDialogPad = 14u;
inline constexpr u32 kDialogInputH = 22u;

struct DialogRect
{
    u32 x;
    u32 y;
    u32 w;
    u32 h;

    constexpr bool Contains(u32 px, u32 py) const
    {
        return w > 0u && h > 0u && px >= x && px < x + w && py >= y && py < y + h;
    }
};

struct DialogLayout
{
    DialogRect panel;
    DialogRect title_bar;
    DialogRect input_box;
    DialogRect ok_btn;
    DialogRect cancel_btn;
};

/// Single-source-of-truth dialog geometry used by both `DialogComposeBox()` and
/// `DialogOnPress()` so painted buttons/input wells and hit targets stay exact.
constexpr DialogLayout DialogComputeLayout(u32 fb_w, u32 fb_h)
{
    const u32 pw = (fb_w > 0u && fb_w < kDialogPanelW) ? fb_w : kDialogPanelW;
    const u32 ph = (fb_h > 0u && fb_h < kDialogPanelH) ? fb_h : kDialogPanelH;
    const u32 px = (fb_w > pw) ? (fb_w - pw) / 2u : 0u;
    const u32 py = (fb_h > ph) ? (fb_h - ph) / 2u : 0u;

    const u32 title_w = (pw > 4u) ? (pw - 4u) : pw;
    const u32 title_h = (ph > kDialogTitleH + 4u) ? kDialogTitleH : (ph / 4u);
    const DialogRect title_bar{px + 2u, py + 2u, title_w, title_h};

    const u32 btn_y =
        (ph > kDialogBtnBottomMargin + kDialogBtnH) ? (py + ph - kDialogBtnBottomMargin - kDialogBtnH) : py;
    const u32 half_w = pw / 2u;
    const u32 ok_x =
        (half_w > kDialogBtnW + kDialogBtnGap / 2u) ? (px + half_w - kDialogBtnW - kDialogBtnGap / 2u) : px;
    const u32 cancel_x = px + half_w + kDialogBtnGap / 2u;
    const DialogRect ok_btn{ok_x, btn_y, kDialogBtnW, kDialogBtnH};
    const DialogRect cancel_btn{cancel_x, btn_y, kDialogBtnW, kDialogBtnH};

    const u32 input_y = (btn_y > kDialogPad + kDialogInputH) ? (btn_y - kDialogPad - kDialogInputH) : (py + title_h);
    const u32 input_w = (pw > 2u * kDialogPad) ? (pw - 2u * kDialogPad) : pw;
    const DialogRect input_box{px + kDialogPad, input_y, input_w, kDialogInputH};

    return DialogLayout{
        .panel = DialogRect{px, py, pw, ph},
        .title_bar = title_bar,
        .input_box = input_box,
        .ok_btn = ok_btn,
        .cancel_btn = cancel_btn,
    };
}

/// Hit-test dialog buttons: 0 = neither, 1 = OK, 2 = Cancel.
constexpr u32 DialogHitTestButton(const DialogLayout& lay, u32 cx, u32 cy)
{
    if (lay.ok_btn.Contains(cx, cy))
    {
        return 1u;
    }
    if (lay.cancel_btn.Contains(cx, cy))
    {
        return 2u;
    }
    return 0u;
}

/// Maximum text the user can type into an InputBox prompt
/// (NUL-included). One screen-line is plenty for v0 (rename, URL
/// edit, find-in-text); a fuller editor would need its own
/// state.
constexpr u32 kDialogInputMax = 64;

/// Continuation called when the user resolves the dialog. For
/// MessageBox: only `result` is meaningful, `text` is nullptr.
/// For InputBox: on `Ok`, `text` points at the typed string
/// (NUL-terminated, ≤ kDialogInputMax bytes). On `Cancel`,
/// `text` is nullptr.
///
/// The callback fires from the input-reader thread that
/// resolved the dialog (typically kbd-reader). It MUST NOT call
/// back into MessageBoxOpen / InputBoxOpen — re-entry is
/// detected and rejected. Anything heavier should defer via
/// SchedCreate.
using DialogResultFn = void (*)(DialogResult result, const char* text, void* user);

/// Open a Yes/No-shaped MessageBox. Returns true if the dialog
/// was registered, false if another dialog is already active.
/// The caller's `body` and `title` strings are stored by
/// reference — they MUST stay alive until `cb` fires.
/// `ok_label` / `cancel_label` override the default "OK" /
/// "CANCEL" button text. Null means use the default. The strings
/// must stay alive until `cb` fires (static literals are fine).
bool MessageBoxOpen(const char* title, const char* body, DialogResultFn cb, void* user, const char* ok_label = nullptr,
                    const char* cancel_label = nullptr);

/// Open a single-line InputBox. `default_text` (nullable)
/// pre-populates the edit field; the user can clear / edit /
/// extend it. Returns true on registration success.
bool InputBoxOpen(const char* title, const char* prompt, const char* default_text, DialogResultFn cb, void* user);

/// The shortest pause DialogRequirePause asks for, in timer ticks (10 ms).
inline constexpr u32 kDialogMinPauseTicks = 50;

/// For a dialog that opens at a moment the user did not choose (a server's
/// answer landed): call right after a successful Open, under the same
/// CompositorLock. The dialog then takes an answer only after a pause without a
/// press or a key, as long as a double-click and at least
/// kDialogMinPauseTicks. What comes earlier was meant for something else: it is
/// swallowed and the pause starts again. Esc cancels at any time. Holds for the
/// open dialog only; no-op when none is open.
void DialogRequirePause();

/// True iff a dialog is currently active. Mouse / kbd routers
/// consult this to redirect input.
bool DialogIsActive();

/// Feed a key-event to the active dialog. Returns true if the
/// dialog consumed the key (caller skips its normal app
/// dispatch for this event). False when no dialog is open or
/// the key is unhandled (e.g. Alt+F4 with a dialog up — the
/// caller still ignores Alt+F4 because the active-dialog
/// guard runs before the close path).
///
/// `keycode`: VK / printable ASCII. `is_release`: true on key
/// release. `modifiers`: bitmask of `kKeyMod*`.
bool DialogFeedKey(u16 keycode, bool is_release, u8 modifiers);

/// Feed a printable char (post-shift / post-modifier) to the
/// dialog's edit field. No-op for MessageBox-kind dialogs.
/// Returns true if consumed.
bool DialogFeedChar(char c);

/// Fire the callback for a dialog that a feed/press handler
/// resolved. The feed/press handlers only RECORD the resolution
/// (they run under the caller's CompositorLock); this drains it.
/// MUST be called with no global lock held — the callback may
/// take any lock (e.g. FAT32). Returns true if a callback fired.
/// Call it after CompositorUnlock on every input path that may
/// have fed a dialog.
///
/// Session: a dialog answers for the session that opened it. When another
/// session has the slot by the time the callback would run, it runs with
/// Cancel (and no text) instead.
///
/// Input line: a dialog that a non-Local line (a drsh desktop client)
/// opened or fed (key, character, click) is drained only by a caller on a
/// non-Local line; from the Local line this returns false and the dialog
/// stays pending. The input readers bind the Remote line around the drain
/// when DialogPendingNeedsRemoteLine() says so, so its callback's authority
/// checks see Remote, never the local console.
///
/// A dialog that a session change ended (DialogCancelForSessionChange, or
/// the session differs here) plays no error cue, and the toast its callback
/// raised is replaced: by "<Title> was closed when the screen locked" for the
/// session that opened it or the same account coming back
/// (DialogOpenerCameBack), by none for anyone else. Takes the compositor
/// lock for that, after the callback returned.
bool DialogDrainResolved();

/// True when a resolved dialog is waiting whose callback must run on the
/// Remote line (see DialogDrainResolved). Any context; takes a spinlock.
bool DialogPendingNeedsRemoteLine();

/// Feed a press-edge mouse click. (cx, cy) is in framebuffer
/// coords. Returns true if the click landed inside the dialog
/// (panel or its OK / Cancel buttons) — caller suppresses its
/// normal click routing in that case.
bool DialogOnPress(u32 cx, u32 cy);

/// True when a dialog is open and its panel covers (cx, cy). Outside the
/// panel only the dim layer is drawn (see overlay_order.h for who gets a
/// press there). Any context the framebuffer query runs in.
bool DialogContains(u32 cx, u32 cy);

/// Render the dialog into the framebuffer, in two steps so that
/// `DesktopCompose` can paint the on-screen keyboard between them: the
/// keyboard is the one surface beside the box that takes presses while a
/// dialog is up (overlay_order.h), and what can be pressed is not dimmed.
/// Both are called after the last z-ordered window paints, before the
/// cursor sprite, under the compositor lock, and are no-ops if no dialog
/// is active.
///   DialogComposeScrim  the Move/Size outline and the full-screen dim layer
///   DialogComposeBox    panel, title, body, input field, buttons, caret
void DialogComposeScrim();
void DialogComposeBox();

/// The session that opened the dialog is going away: the sign-in gate came
/// up, or the desktop is handed to another session. The dialog closes as
/// Cancel, an answer that was given but has not run yet becomes Cancel, and
/// the typed text is wiped. The opener's callback still fires with Cancel
/// from the next DialogDrainResolved, so its own state does not stay stuck
/// (DialogDismiss fires nothing). No-op when no dialog is up or pending.
/// Caller holds the compositor lock; never calls a callback itself.
void DialogCancelForSessionChange();

/// The gate admitted the account that owned the desktop when a dialog was
/// cancelled by DialogCancelForSessionChange, in a new session (a lock from
/// the keyboard logs out). The drain then tells that person the box was
/// closed, as it does for an unlock of the same session. No-op when nothing
/// cancelled is waiting. Caller holds the compositor lock; takes a spinlock.
void DialogOpenerCameBack();

/// Dismiss any active dialog without firing the callback.
/// Used by the boot reaper / fault path to clear a stuck
/// dialog. Production callers should let the user resolve
/// the dialog through OK / Cancel.
void DialogDismiss();

} // namespace duetos::drivers::video
