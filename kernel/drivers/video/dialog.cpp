#include "drivers/video/dialog.h"

#include "arch/x86_64/timer.h"
#include "drivers/input/input_source.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/modal_input.h"
#include "drivers/video/notify.h"
#include "drivers/video/overlay_order.h"
#include "drivers/video/shadow.h"
#include "drivers/video/sound_cue.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "sync/spinlock.h"

namespace duetos::drivers::video
{

namespace
{

enum class DialogKind : u8
{
    None = 0,
    Message = 1,
    Input = 2,
};

constexpr u32 kPanelW = kDialogPanelW;
constexpr u32 kPad = kDialogPad;
constexpr u32 kGlyphW = 8;

struct State
{
    u8 kind_raw;
    const char* title;
    const char* body;
    DialogResultFn cb;
    void* user;
    const char* ok_label;     // null -> "OK"
    const char* cancel_label; // null -> "CANCEL"
    char input_buf[kDialogInputMax];
    u32 input_len;
    bool focus_cancel; // false = OK focused (default), true = Cancel focused
    // A non-Local input line (drsh desktop client) opened this dialog or fed
    // it a key, a character or a click. Its callback then never runs on the
    // Local line (DialogDrainResolved): the commit-point checks in the
    // callback (admin, session owner) must see the lower authority.
    bool remote;
    // DialogRequirePause: no answer counts until the user has paused.
    bool needs_pause;
    u64 last_input_tick; // when needs_pause: the last press or key, or the opening
    // The session that opened the dialog (AuthSessionSnapshot::generation).
    // Its answer runs only while that session still has the slot.
    u64 session_generation;
};

struct PendingDialog
{
    bool pending;
    bool firing;
    DialogKind kind;
    DialogResult result;
    DialogResultFn cb;
    void* user;
    char input_buf[kDialogInputMax];
    bool remote;            // State::remote at resolve time
    u64 session_generation; // State::session_generation
    const char* title;      // State::title (a string literal of the opener)
    bool session_cancelled; // closed by DialogCancelForSessionChange, not by the user
    bool opener_returned;   // DialogOpenerCameBack: the next session is the opener's account again
};

constinit State g_state = {};
constinit sync::SpinLock g_pending_lock{};
constinit PendingDialog g_pending = {};

inline DialogKind LoadKind()
{
    return static_cast<DialogKind>(__atomic_load_n(&g_state.kind_raw, __ATOMIC_ACQUIRE));
}

inline void StoreKind(DialogKind k)
{
    __atomic_store_n(&g_state.kind_raw, static_cast<u8>(k), __ATOMIC_RELEASE);
}

void ResetState()
{
    StoreKind(DialogKind::None);
    g_state.title = nullptr;
    g_state.body = nullptr;
    g_state.cb = nullptr;
    g_state.user = nullptr;
    g_state.ok_label = nullptr;
    g_state.cancel_label = nullptr;
    g_state.input_buf[0] = '\0';
    g_state.input_len = 0;
    g_state.focus_cancel = false;
    g_state.remote = false;
    g_state.needs_pause = false;
    g_state.last_input_tick = 0;
    g_state.session_generation = 0;
}

bool CalledFromRemoteLine()
{
    return duetos::drivers::input::CurrentDesktopInputSource() != duetos::drivers::input::InputSource::Local;
}

// Called by every entry that feeds the open dialog.
void NoteInputLine()
{
    if (CalledFromRemoteLine())
        g_state.remote = true;
}

// A press or a key arrives. True when it comes too soon after the dialog opened
// or after the one before it, and so was not meant as an answer.
bool TooSoonForAnswer()
{
    if (!g_state.needs_pause)
        return false;
    const u32 double_click = WindowDoubleClickTicks();
    const u64 pause = (double_click > kDialogMinPauseTicks) ? double_click : kDialogMinPauseTicks;
    const u64 now = arch::TimerTicks();
    const bool too_soon = now - g_state.last_input_tick <= pause;
    g_state.last_input_tick = now;
    g_state.needs_pause = too_soon;
    return too_soon;
}

bool IsPendingOrFiring()
{
    sync::SpinLockGuard guard(g_pending_lock);
    return g_pending.pending || g_pending.firing;
}

DialogLayout CurrentLayout()
{
    const auto fb = FramebufferGet();
    return DialogComputeLayout(fb.width, fb.height);
}

OverlayFrostedThemeInput BuildDialogThemeInput(const Theme& th)
{
    return OverlayFrostedThemeInput{
        .tactility_enabled = ThemeTactilityEffective(),
        .surface_radius = th.surface_radius,
        .glass_alpha = th.glass_alpha,
        .sheen_alpha = th.sheen_alpha,
        .hover_lift_alpha = th.hover_lift_alpha,
        .shadow_intensity_active = th.shadow_intensity_active,
        .surface_bg = th.taskbar_bg,
        .surface_border = th.taskbar_border,
        .surface_fg = th.taskbar_fg,
        .accent = th.taskbar_accent,
        .accent_peer = th.accent_peer,
    };
}

void Resolve(DialogResult r)
{
    const DialogKind kind = LoadKind();
    if (kind == DialogKind::None)
        return;
    {
        sync::SpinLockGuard guard(g_pending_lock);
        if (!g_pending.pending)
        {
            g_pending.pending = true;
            g_pending.kind = kind;
            g_pending.result = r;
            g_pending.cb = g_state.cb;
            g_pending.user = g_state.user;
            g_pending.remote = g_state.remote;
            g_pending.session_generation = g_state.session_generation;
            g_pending.title = g_state.title;
            g_pending.session_cancelled = false;
            g_pending.opener_returned = false;
            for (u32 i = 0; i < kDialogInputMax; ++i)
            {
                g_pending.input_buf[i] = g_state.input_buf[i];
                if (g_state.input_buf[i] == '\0')
                    break;
            }
            g_pending.input_buf[kDialogInputMax - 1] = '\0';
        }
    }
    ResetState();
    FramebufferDropSnapshot();
}

} // namespace

bool MessageBoxOpen(const char* title, const char* body, DialogResultFn cb, void* user, const char* ok_label,
                    const char* cancel_label)
{
    if (DialogIsActive() || IsPendingOrFiring())
        return false;
    g_state.title = title;
    g_state.body = body;
    g_state.cb = cb;
    g_state.user = user;
    g_state.ok_label = ok_label;
    g_state.cancel_label = cancel_label;
    g_state.input_buf[0] = '\0';
    g_state.input_len = 0;
    g_state.focus_cancel = false;
    g_state.remote = CalledFromRemoteLine();
    g_state.session_generation = duetos::core::AuthCurrentSession().generation;
    StoreKind(DialogKind::Message);
    SoundCueChime();
    return true;
}

bool InputBoxOpen(const char* title, const char* prompt, const char* default_text, DialogResultFn cb, void* user)
{
    if (DialogIsActive() || IsPendingOrFiring())
        return false;
    g_state.title = title;
    g_state.body = prompt;
    g_state.cb = cb;
    g_state.user = user;
    g_state.ok_label = nullptr;
    g_state.cancel_label = nullptr;
    g_state.input_len = 0;
    g_state.focus_cancel = false;
    if (default_text != nullptr)
    {
        for (u32 i = 0; default_text[i] != '\0' && g_state.input_len + 1 < kDialogInputMax; ++i)
        {
            g_state.input_buf[g_state.input_len++] = default_text[i];
        }
    }
    g_state.input_buf[g_state.input_len] = '\0';
    g_state.remote = CalledFromRemoteLine();
    g_state.session_generation = duetos::core::AuthCurrentSession().generation;
    StoreKind(DialogKind::Input);
    SoundCueChime();
    return true;
}

void DialogRequirePause()
{
    if (LoadKind() == DialogKind::None)
        return;
    g_state.last_input_tick = arch::TimerTicks();
    g_state.needs_pause = true;
}

bool DialogIsActive()
{
    return LoadKind() != DialogKind::None;
}

bool DialogPendingNeedsRemoteLine()
{
    sync::SpinLockGuard guard(g_pending_lock);
    return g_pending.pending && g_pending.remote;
}

bool DialogDrainResolved()
{
    // Read before the lock: the probe takes the auth lock.
    const bool on_remote_line = CalledFromRemoteLine();
    PendingDialog item{};
    {
        sync::SpinLockGuard guard(g_pending_lock);
        if (!g_pending.pending)
            return false;
        // Fail closed: a dialog a Remote line opened or fed is left pending
        // until a caller bound to the Remote line drains it.
        if (g_pending.remote && !on_remote_line)
            return false;
        item = g_pending;
        g_pending.pending = false;
        g_pending.cb = nullptr;
        g_pending.user = nullptr;
        g_pending.firing = (item.cb != nullptr);
    }
    // Answered for the session that opened it. If another session has the
    // slot now (a change that raised no gate and has not handed the desktop
    // over yet), the opener hears Cancel: callbacks check authority against
    // the session current when they run, which would be the wrong one.
    // The session is read here, right before the callback and outside
    // g_pending_lock (the probe takes the auth lock), so a change between
    // the entry of this function and the callback is seen too.
    const bool other_session = item.session_generation != duetos::core::AuthCurrentSession().generation;
    if (other_session)
        item.result = DialogResult::Cancel;
    // Nobody pressed Cancel when the session ended the dialog: no error cue.
    const bool ended_by_session = other_session || item.session_cancelled;
    if (item.kind == DialogKind::Message && item.result == DialogResult::Cancel && !ended_by_session)
        SoundCueError();
    if (item.cb != nullptr)
    {
        // The opener's own toast ("rename cancelled") would read as if the
        // user had cancelled, and its history row would be listed for the next
        // account: the handover scrub ran before it. The notice below says
        // what happened instead.
        if (ended_by_session)
            NotifyMuteTask(duetos::sched::CurrentTaskId());
        const char* text =
            (item.result == DialogResult::Ok && item.kind == DialogKind::Input) ? item.input_buf : nullptr;
        item.cb(item.result, text, item.user);
        if (ended_by_session)
            NotifyMuteTask(0);
        sync::SpinLockGuard guard(g_pending_lock);
        g_pending.firing = false;
    }
    if (ended_by_session)
    {
        // The user who locked the screen and came back
        // is told once what happened to the box; the next user is told
        // nothing about a box that was never theirs. "Came back" is the
        // same session (idle lock) or the same account in a new one (the
        // keyboard lock logs out; the gate's admission says so).
        // The notice is a sentence (titles are written in capitals), and
        // it stays longer than a default toast: it comes up right behind
        // the sign-in screen. The notification history keeps it as well.
        constexpr u32 kClosedNoticeTtlTicks = 8;
        const bool told = item.session_cancelled && (!other_session || item.opener_returned);
        char notice[kDialogInputMax + 40];
        u32 n = 0;
        if (told && item.title != nullptr)
        {
            for (u32 i = 0; item.title[i] != '\0' && n < kDialogInputMax; ++i)
            {
                const char ch = item.title[i];
                notice[n++] = (i != 0 && ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch - 'A' + 'a') : ch;
            }
            for (const char* tail = " was closed when the screen locked"; *tail != '\0'; ++tail)
                notice[n++] = *tail;
        }
        notice[n] = '\0';
        if (n != 0)
        {
            CompositorLock();
            NotifyShowFor(notice, kClosedNoticeTtlTicks);
            CompositorUnlock();
        }
    }
    return true;
}

bool DialogContains(u32 x, u32 y)
{
    return LoadKind() != DialogKind::None && CurrentLayout().panel.Contains(x, y);
}

bool DialogFeedKey(u16 keycode, bool is_release, u8 /*modifiers*/)
{
    const DialogKind kind = LoadKind();
    if (kind == DialogKind::None || is_release)
        return kind != DialogKind::None;
    NoteInputLine();
    using namespace duetos::drivers::input;
    if (keycode != kKeyEsc && TooSoonForAnswer())
        return true;
    const bool eq_ok = (kind == DialogKind::Message && keycode == '=');
    if (keycode == kKeyEnter || keycode == 0x0A || keycode == 0x0D || eq_ok)
    {
        const DialogResult chosen =
            (kind == DialogKind::Message && !eq_ok && g_state.focus_cancel) ? DialogResult::Cancel : DialogResult::Ok;
        Resolve(chosen);
        return true;
    }
    if (keycode == kKeyEsc || keycode == 0x1B)
    {
        Resolve(DialogResult::Cancel);
        return true;
    }
    if (kind == DialogKind::Message && (keycode == kKeyTab || keycode == kKeyArrowLeft || keycode == kKeyArrowRight))
    {
        g_state.focus_cancel = !g_state.focus_cancel;
        return true;
    }
    if (kind == DialogKind::Input)
    {
        if (keycode == kKeyBackspace || keycode == 0x08 || keycode == 0x7F)
        {
            if (g_state.input_len > 0)
            {
                --g_state.input_len;
                g_state.input_buf[g_state.input_len] = '\0';
            }
            return true;
        }
    }
    return true;
}

bool DialogFeedChar(char c)
{
    const DialogKind kind = LoadKind();
    if (kind == DialogKind::None)
        return false;
    NoteInputLine();
    const u8 uc = static_cast<u8>(c);
    if (uc != 0x1B && TooSoonForAnswer())
        return true;
    if (uc == 0x0A || uc == 0x0D)
    {
        const DialogResult chosen =
            (kind == DialogKind::Message && g_state.focus_cancel) ? DialogResult::Cancel : DialogResult::Ok;
        Resolve(chosen);
        return true;
    }
    if (uc == 0x1B)
    {
        Resolve(DialogResult::Cancel);
        return true;
    }
    if (kind != DialogKind::Input)
        return true;
    if (uc == 0x08 || uc == 0x7F)
    {
        if (g_state.input_len > 0)
        {
            --g_state.input_len;
            g_state.input_buf[g_state.input_len] = '\0';
        }
        return true;
    }
    if (uc >= 0x20 && uc <= 0x7E && g_state.input_len + 1 < kDialogInputMax)
    {
        g_state.input_buf[g_state.input_len++] = c;
        g_state.input_buf[g_state.input_len] = '\0';
        return true;
    }
    return true;
}

bool DialogOnPress(u32 cx, u32 cy)
{
    if (LoadKind() == DialogKind::None)
        return false;
    NoteInputLine();
    if (TooSoonForAnswer())
        return true;
    const DialogLayout lay = CurrentLayout();
    const u32 hit = DialogHitTestButton(lay, cx, cy);
    if (hit == 1u)
    {
        Resolve(DialogResult::Ok);
        return true;
    }
    if (hit == 2u)
    {
        Resolve(DialogResult::Cancel);
        return true;
    }
    return true;
}

namespace
{

// Wrap-aware multi-line draw. Splits `text` at '\n' and Measure-
// drives the soft wrap so the TTF render path doesn't clip into
// the panel padding. The old bitmap col-cap (`max_w / kGlyphW`)
// over-estimated the legal char count by ~45% under TTF themes
// (Liberation Sans averages ~0.55 em per glyph, not the bitmap
// font's full 8 px), so wide ASCII could spill into the right
// kPad margin even though the bitmap-equivalent col-cap held.
//
// Wrap policy: try to break at the previous whitespace if a
// pending word would push the line over `max_w`; if the word
// itself is wider than `max_w` (worst-case "Mwwwwww..." style),
// flush whatever fits and keep going from the next char. Falls
// back to char-at-a-time when no whitespace is in sight.
//
// Each completed line is emitted as a single ChromeTextDraw call
// so per-glyph TTF advances align with the layout this code
// computed. Stops painting when it runs out of vertical room.
void DrawWrappedText(u32 x0, u32 y0, u32 max_w, u32 max_h, const char* text, u32 fg, u32 bg)
{
    if (text == nullptr || max_w == 0)
        return;
    const u32 line_h = ChromeTextRoleHeight(ChromeTextRole::Body);
    if (line_h == 0 || max_h < line_h)
        return;
    const u32 max_row = max_h / line_h;
    // One row of buffered characters (+ NUL). Sized to the bitmap
    // column cap so a worst-case bitmap-font row (the densest of
    // the two paths) still fits the buffer.
    constexpr u32 kLineCap = (kPanelW / kGlyphW) + 1;
    char line[kLineCap];
    u32 line_len = 0;
    u32 row = 0;

    auto flush_line = [&]()
    {
        if (line_len == 0)
            return;
        line[line_len] = '\0';
        ChromeTextDraw(ChromeTextRole::Body, x0, y0 + row * line_h, line, fg, bg);
        line_len = 0;
    };

    // Measure the candidate line: append `c` to `line` and ask
    // ChromeTextMeasure for the resulting pixel width. Uses the
    // same NUL-terminated buffer the eventual ChromeTextDraw call
    // sees, so the measure stays in lock-step with the paint.
    auto candidate_width = [&](char c) -> u32
    {
        if (line_len + 1 >= kLineCap)
            return max_w + 1; // force a flush — buffer is full
        line[line_len] = c;
        line[line_len + 1] = '\0';
        return ChromeTextMeasure(ChromeTextRole::Body, line);
    };

    // Track the last whitespace position so we can rewind on a
    // mid-word overflow. -1 sentinel means "no break point in
    // this line yet" → must hard-break the longest run.
    i32 last_ws = -1;
    for (u32 i = 0; text[i] != '\0' && row < max_row; ++i)
    {
        const char c = text[i];
        if (c == '\n')
        {
            flush_line();
            ++row;
            last_ws = -1;
            continue;
        }
        // Would adding this char overflow the pixel budget?
        const u32 w_after = candidate_width(c);
        if (w_after > max_w && line_len > 0)
        {
            if (last_ws > 0 && static_cast<u32>(last_ws) < line_len)
            {
                // Rewind to the last whitespace: emit the prefix,
                // and replay the suffix on the next line. This is
                // the soft-wrap-at-word-boundary case.
                const u32 suffix_start = static_cast<u32>(last_ws) + 1;
                const u32 suffix_len = line_len - suffix_start;
                char carry[kLineCap];
                for (u32 k = 0; k < suffix_len; ++k)
                {
                    carry[k] = line[suffix_start + k];
                }
                line_len = static_cast<u32>(last_ws); // drop the whitespace itself
                flush_line();
                ++row;
                last_ws = -1;
                if (row >= max_row)
                    return;
                // Re-seed the new line with the carried suffix.
                for (u32 k = 0; k < suffix_len; ++k)
                {
                    line[line_len++] = carry[k];
                }
            }
            else
            {
                // No legal break in this line — the current word
                // is itself wider than max_w (or starts the line).
                // Flush what we have, keep going from this char.
                flush_line();
                ++row;
                last_ws = -1;
                if (row >= max_row)
                    return;
            }
        }
        // Buffer the char. candidate_width already wrote it +
        // NUL, but only on the path where we didn't flush; on a
        // flush path the line was reset and we re-write here.
        if (line_len + 1 < kLineCap)
        {
            line[line_len++] = c;
            if (c == ' ' || c == '\t')
            {
                last_ws = static_cast<i32>(line_len) - 1;
            }
        }
    }
    if (row < max_row)
        flush_line();
}

void PaintButtonFlat(const DialogRect& r, bool ok, bool focused, bool hovered, u32 fill_normal, u32 fill_focus,
                     u32 border)
{
    u32 fill = focused ? fill_focus : fill_normal;
    if (hovered)
    {
        fill = BlendOver(fill, 0x00FFFFFFu, 36u);
    }
    FramebufferFillRect(r.x, r.y, r.w, r.h, fill);
    FramebufferDrawRect(r.x, r.y, r.w, r.h, border, 1);
    const char* label = ok ? (g_state.ok_label != nullptr ? g_state.ok_label : "OK")
                           : (g_state.cancel_label != nullptr ? g_state.cancel_label : "CANCEL");
    const auto weight = focused ? ChromeTextWeight::Bold : ChromeTextWeight::Regular;
    const u32 fg = OverlayContrastInk(fill);
    const u32 label_w = ChromeTextMeasure(ChromeTextRole::Body, label, weight);
    const u32 label_h = ChromeTextRoleHeight(ChromeTextRole::Body);
    const u32 lx = (label_w < r.w) ? r.x + (r.w - label_w) / 2 : r.x + 4;
    const u32 ly = r.y + (r.h > label_h ? (r.h - label_h) / 2 : 2);
    ChromeTextDraw(ChromeTextRole::Body, lx, ly, label, fg, fill, weight);
}

void PaintButtonAurora(const DialogRect& r, bool ok, bool focused, bool hovered, const OverlayFrostedPalette& pal)
{
    u32 fill = ok ? pal.accent_rgb : pal.control_fill_rgb;
    if (hovered)
    {
        fill = ok ? BlendOver(pal.accent_rgb, 0x00FFFFFFu, 34u) : pal.control_hover_rgb;
    }
    const u32 border = (focused || hovered) ? pal.accent_rgb : pal.border_rgb;
    if (focused || hovered)
    {
        WindowPaintFocusGlow(r.x, r.y, r.w, r.h, false);
    }
    FramebufferFillRoundRect(r.x, r.y, r.w, r.h, 6u, fill);
    FramebufferDrawRoundRect(r.x, r.y, r.w, r.h, 6u, border);
    const char* label = ok ? (g_state.ok_label != nullptr ? g_state.ok_label : "OK")
                           : (g_state.cancel_label != nullptr ? g_state.cancel_label : "CANCEL");
    const auto weight = (focused || ok) ? ChromeTextWeight::Bold : ChromeTextWeight::Regular;
    const u32 fg = ok ? OverlayContrastInk(fill) : pal.ink_rgb;
    const u32 label_w = ChromeTextMeasure(ChromeTextRole::Body, label, weight);
    const u32 label_h = ChromeTextRoleHeight(ChromeTextRole::Body);
    const u32 lx = (label_w < r.w) ? r.x + (r.w - label_w) / 2u : r.x + 4u;
    const u32 ly = r.y + (r.h > label_h ? (r.h - label_h) / 2u : 2u);
    ChromeTextDraw(ChromeTextRole::Body, lx, ly, label, fg, fill, weight);
}

// Return tail slice of `g_state.input_buf` that fits cleanly inside `max_px`.
const char* VisibleInputSlice(u32 max_px, bool use_chrome, u32* text_px_out)
{
    const char* s = g_state.input_buf;
    u32 start = 0u;
    if (use_chrome)
    {
        while (start < g_state.input_len && ChromeTextMeasure(ChromeTextRole::Body, s + start) > max_px)
        {
            ++start;
        }
        if (text_px_out != nullptr)
        {
            *text_px_out = ChromeTextMeasure(ChromeTextRole::Body, s + start);
        }
        return s + start;
    }
    const u32 max_chars = (max_px / kGlyphW);
    if (max_chars > 0u && g_state.input_len > max_chars)
    {
        start = g_state.input_len - max_chars;
    }
    if (text_px_out != nullptr)
    {
        *text_px_out = (g_state.input_len - start) * kGlyphW;
    }
    return s + start;
}

} // namespace

void DialogComposeScrim()
{
    ModalInputCompose();
    if (LoadKind() == DialogKind::None)
        return;
    const auto fb = FramebufferGet();
    if (fb.virt == nullptr || fb.width == 0u || fb.height == 0u)
        return;
    // One dim layer for both looks: the glass themes dim less on a light
    // palette, the flat themes keep the F-014 value.
    const OverlayFrostedPalette pal = ComputeOverlayFrostedPalette(BuildDialogThemeInput(ThemeCurrent()));
    const u32 scrim_alpha = (pal.aurora_glass && pal.is_light) ? 0x44U : 0x66U;
    FramebufferBlendFill(0, 0, fb.width, fb.height, (scrim_alpha << 24) | 0x00080810U);
}

void DialogComposeBox()
{
    const DialogKind kind = LoadKind();
    if (kind == DialogKind::None)
        return;
    const auto fb = FramebufferGet();
    if (fb.virt == nullptr || fb.width == 0u || fb.height == 0u)
        return;
    const auto& th = ThemeCurrent();
    const OverlayFrostedPalette pal = ComputeOverlayFrostedPalette(BuildDialogThemeInput(th));
    const DialogLayout lay = CurrentLayout();

    u32 cur_x = 0u;
    u32 cur_y = 0u;
    OverlayCursorFor(OverlaySurface::Dialog, &cur_x, &cur_y);
    const bool hover_ok = lay.ok_btn.Contains(cur_x, cur_y);
    const bool hover_cancel = lay.cancel_btn.Contains(cur_x, cur_y);
    const bool focus_ok = (kind == DialogKind::Input) ? false : !g_state.focus_cancel;
    const bool focus_cancel = (kind == DialogKind::Message) && g_state.focus_cancel;

    if (pal.aurora_glass)
    {
        const u8 base = ThemeIntensityEffective(th.shadow_intensity_active);
        const u8 opacity = static_cast<u8>((static_cast<u32>(base) * 3U) / 4U);
        if (opacity > 0u)
        {
            RenderSoftShadow(static_cast<i32>(lay.panel.x), static_cast<i32>(lay.panel.y), lay.panel.w, lay.panel.h,
                             32U, opacity, 0x00000000U);
        }

        const u32 radius = pal.corner_radius;
        FramebufferApplyBackdropBlur(lay.panel.x, lay.panel.y, lay.panel.w, lay.panel.h, 5u, 2u, pal.glass_argb,
                                     radius);
        FramebufferDrawRoundRect(lay.panel.x, lay.panel.y, lay.panel.w, lay.panel.h, radius, pal.border_rgb);
        if (lay.panel.w > 2u * radius)
        {
            FramebufferBlendFill(lay.panel.x + radius, lay.panel.y + 1u, lay.panel.w - 2u * radius, 1u, pal.sheen_argb);
        }

        // Subtle tinted title strip + bottom hairline divider.
        const u32 hdr_bg = BlendOver(pal.surface_rgb, pal.accent_rgb, pal.is_light ? 30u : 44u);
        if (lay.title_bar.w > 4u && lay.title_bar.h > 0u)
        {
            FramebufferFillRoundRect(lay.title_bar.x + 2u, lay.title_bar.y + 2u, lay.title_bar.w - 4u, lay.title_bar.h,
                                     6u, hdr_bg);
            if (g_state.title != nullptr)
            {
                const u32 th_h = ChromeTextRoleHeight(ChromeTextRole::Title);
                const u32 ty = lay.title_bar.y + 2u + (lay.title_bar.h > th_h ? (lay.title_bar.h - th_h) / 2u : 2u);
                ChromeTextDraw(ChromeTextRole::Title, lay.title_bar.x + 10u, ty, g_state.title, pal.ink_rgb, hdr_bg,
                               ChromeTextWeight::Bold);
            }
        }

        // Body text above either the input box or the button row.
        const u32 body_y = lay.title_bar.y + lay.title_bar.h + 10u;
        const u32 body_bottom = (kind == DialogKind::Input) ? lay.input_box.y - 6u : lay.ok_btn.y - 8u;
        const u32 body_h = (body_bottom > body_y) ? (body_bottom - body_y) : 0u;
        const u32 body_w = (lay.panel.w > 2u * kPad) ? (lay.panel.w - 2u * kPad) : lay.panel.w;
        DrawWrappedText(lay.panel.x + kPad, body_y, body_w, body_h, g_state.body, pal.ink_rgb, pal.surface_rgb);

        if (kind == DialogKind::Input)
        {
            WindowPaintFocusGlow(lay.input_box.x, lay.input_box.y, lay.input_box.w, lay.input_box.h, false);
            FramebufferFillRoundRect(lay.input_box.x, lay.input_box.y, lay.input_box.w, lay.input_box.h, 6u,
                                     pal.input_bg_rgb);
            FramebufferDrawRoundRect(lay.input_box.x, lay.input_box.y, lay.input_box.w, lay.input_box.h, 6u,
                                     pal.accent_rgb);
            const u32 inner_w = (lay.input_box.w > 16u) ? (lay.input_box.w - 16u) : 0u;
            u32 shown_px = 0u;
            const char* slice = VisibleInputSlice(inner_w, true, &shown_px);
            const u32 line_h = ChromeTextRoleHeight(ChromeTextRole::Body);
            const u32 ty = lay.input_box.y + (lay.input_box.h > line_h ? (lay.input_box.h - line_h) / 2u : 2u);
            ChromeTextDraw(ChromeTextRole::Body, lay.input_box.x + 6u, ty, slice, pal.input_ink_rgb, pal.input_bg_rgb);
            const u32 caret_x = lay.input_box.x + 6u + shown_px + 1u;
            if (caret_x + 2u < lay.input_box.x + lay.input_box.w)
            {
                FramebufferFillRect(caret_x, lay.input_box.y + 4u, 2u,
                                    (lay.input_box.h > 8u) ? (lay.input_box.h - 8u) : lay.input_box.h, pal.accent_rgb);
            }
        }

        PaintButtonAurora(lay.ok_btn, true, focus_ok, hover_ok, pal);
        PaintButtonAurora(lay.cancel_btn, false, focus_cancel, hover_cancel, pal);
        return;
    }

    // Flat / Classic theme path — preserves F-014 opaque light panel look.
    constexpr u32 kPanelBg = 0x00F0F0E8U;
    const u32 panel_bg = kPanelBg;
    const u32 title_bg = th.taskbar_accent;
    const u32 ink = 0x00101020U;
    const u32 dim_ink = 0x00404058U;
    const u32 border = th.window_border;

    if (ThemeTactilityEffective())
    {
        const u8 base = ThemeIntensityEffective(th.shadow_intensity_active);
        const u8 opacity = static_cast<u8>((static_cast<u32>(base) * 3U) / 4U);
        if (opacity > 0)
        {
            RenderSoftShadow(static_cast<i32>(lay.panel.x), static_cast<i32>(lay.panel.y), lay.panel.w, lay.panel.h,
                             40U, opacity, 0x00000000U);
        }
    }

    FramebufferFillRect(lay.panel.x, lay.panel.y, lay.panel.w, lay.panel.h, panel_bg);
    FramebufferDrawRect(lay.panel.x, lay.panel.y, lay.panel.w, lay.panel.h, border, 2);

    FramebufferFillRect(lay.title_bar.x, lay.title_bar.y, lay.title_bar.w, lay.title_bar.h, title_bg);
    if (g_state.title != nullptr)
    {
        const u32 title_ink = OverlayContrastInk(title_bg);
        const u32 title_h = ChromeTextRoleHeight(ChromeTextRole::Title);
        const u32 ty = lay.title_bar.y + (lay.title_bar.h > title_h ? (lay.title_bar.h - title_h) / 2u : 2u);
        ChromeTextDraw(ChromeTextRole::Title, lay.title_bar.x + 6u, ty, g_state.title, title_ink, title_bg,
                       ChromeTextWeight::Bold);
    }

    const u32 body_y = lay.title_bar.y + lay.title_bar.h + 8u;
    const u32 body_bottom = (kind == DialogKind::Input) ? lay.input_box.y - 6u : lay.ok_btn.y - 8u;
    const u32 body_h = (body_bottom > body_y) ? (body_bottom - body_y) : 0u;
    const u32 body_w = (lay.panel.w > 2u * kPad) ? (lay.panel.w - 2u * kPad) : lay.panel.w;
    DrawWrappedText(lay.panel.x + kPad, body_y, body_w, body_h, g_state.body, ink, panel_bg);

    if (kind == DialogKind::Input)
    {
        FramebufferFillRect(lay.input_box.x, lay.input_box.y, lay.input_box.w, lay.input_box.h, 0x00FFFFFFU);
        FramebufferDrawRect(lay.input_box.x, lay.input_box.y, lay.input_box.w, lay.input_box.h, border, 1);
        const u32 inner_w = (lay.input_box.w > 16u) ? (lay.input_box.w - 16u) : 0u;
        u32 shown_px = 0u;
        const char* slice = VisibleInputSlice(inner_w, false, &shown_px);
        const u32 ty = lay.input_box.y + (lay.input_box.h > 8u ? (lay.input_box.h - 8u) / 2u : 2u);
        FramebufferDrawString(lay.input_box.x + 4u, ty, slice, ink, 0x00FFFFFFU);
        const u32 cx_caret = lay.input_box.x + 4u + shown_px;
        if (cx_caret + kGlyphW <= lay.input_box.x + lay.input_box.w)
        {
            FramebufferDrawChar(cx_caret, ty, '_', ink, 0x00FFFFFFU);
        }
    }

    PaintButtonFlat(lay.ok_btn, true, !g_state.focus_cancel, hover_ok, title_bg, th.taskbar_accent, border);
    PaintButtonFlat(lay.cancel_btn, false, g_state.focus_cancel, hover_cancel, panel_bg, dim_ink, border);
}

void DialogDismiss()
{
    if (LoadKind() == DialogKind::None)
        return;
    ResetState();
    FramebufferDropSnapshot();
}

void DialogCancelForSessionChange()
{
    // An open dialog resolves as Cancel. Its callback still runs (from the
    // next drain) so the opener clears its own "a dialog of mine is up"
    // state, but nothing is confirmed.
    Resolve(DialogResult::Cancel);
    {
        // An answer that was given but has not run yet becomes Cancel too:
        // the readers do not drain while the gate is up, so an OK pressed
        // just before the lock would otherwise run in the next session.
        sync::SpinLockGuard guard(g_pending_lock);
        if (g_pending.pending)
        {
            g_pending.result = DialogResult::Cancel;
            g_pending.session_cancelled = true;
        }
        for (u32 i = 0; i < kDialogInputMax; ++i)
        {
            g_pending.input_buf[i] = '\0';
        }
    }
    // ResetState only cuts the string; the typed text itself goes as well.
    for (u32 i = 0; i < kDialogInputMax; ++i)
    {
        g_state.input_buf[i] = '\0';
    }
    g_state.input_len = 0;
}

void DialogOpenerCameBack()
{
    sync::SpinLockGuard guard(g_pending_lock);
    if (g_pending.pending && g_pending.session_cancelled)
    {
        g_pending.opener_returned = true;
    }
}

} // namespace duetos::drivers::video
