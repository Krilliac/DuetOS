#include "accessibility/a11y_compositor.h"
#include "i18n/locale_table.h"
#include "util/types.h"

namespace duetos::apps::notes::detail
{

inline constexpr u32 kNotesA11yWidgetOpen = 1u;
inline constexpr u32 kNotesA11yWidgetSave = 2u;
inline constexpr u32 kNotesA11yWidgetFind = 3u;
inline constexpr u32 kNotesA11yWidgetClose = 4u;

inline const char* NotesOpenButtonLabel(u32 locale_session_id = 0u)
{
    const char* s = i18n::LookupString(i18n::GetSessionLocale(locale_session_id), i18n::MsgId::FileOpen);
    return (s != nullptr && s[0] != '\0') ? s : "Open File";
}

inline const char* NotesSaveButtonLabel(u32 locale_session_id = 0u)
{
    const char* s = i18n::LookupString(i18n::GetSessionLocale(locale_session_id), i18n::MsgId::FileSave);
    return (s != nullptr && s[0] != '\0') ? s : "Save File";
}

inline const char* NotesFindPlaceholderLabel(u32 locale_session_id = 0u)
{
    const char* s = i18n::LookupString(i18n::GetSessionLocale(locale_session_id), i18n::MsgId::SearchPlaceholder);
    return (s != nullptr && s[0] != '\0') ? s : "Search...";
}

inline const char* NotesCloseLabel(u32 locale_session_id = 0u)
{
    const char* s = i18n::LookupString(i18n::GetSessionLocale(locale_session_id), i18n::MsgId::Close);
    return (s != nullptr && s[0] != '\0') ? s : "Close";
}

inline const char* NotesWindowTitle(u32 locale_session_id = 0u)
{
    switch (i18n::GetSessionLocale(locale_session_id))
    {
    case i18n::LocaleId::EsEs:
        return "Notas";
    case i18n::LocaleId::DeDe:
        return "Notizen";
    case i18n::LocaleId::JaJp:
        return "\xE3\x83\xA1\xE3\x83\xA2";
    case i18n::LocaleId::EnUs:
    case i18n::LocaleId::FrFr:
    default:
        return "Notes";
    }
}

inline bool RegisterNotesA11y(u32 a11y_win_id, u32 locale_session_id = 0u)
{
    if (a11y_win_id == accessibility::kInvalidWindowId || locale_session_id >= i18n::kMaxLocaleSessions)
        return false;
    auto& a11y = accessibility::GlobalA11yCompositor();
    const char* win_title = NotesWindowTitle(locale_session_id);
    bool win_ready = false;
    if (a11y.ResolveNode(a11y_win_id) != accessibility::kInvalidNodeId)
    {
        win_ready = a11y.SetWidgetName(a11y_win_id, accessibility::kInvalidWidgetId, win_title);
    }
    else
    {
        win_ready = a11y.RegisterWindow(a11y_win_id, win_title, accessibility::A11yRect{}, locale_session_id) !=
                    accessibility::kInvalidNodeId;
    }
    if (!win_ready)
        return false;

    if (a11y.ResolveNode(a11y_win_id, kNotesA11yWidgetOpen) != accessibility::kInvalidNodeId ||
        a11y.RegisterWidget(a11y_win_id, kNotesA11yWidgetOpen, accessibility::A11yRole::Button,
                            NotesOpenButtonLabel(locale_session_id)) != accessibility::kInvalidNodeId)
    {
        (void)a11y.BindLocalizedLabel(a11y_win_id, kNotesA11yWidgetOpen, locale_session_id, i18n::MsgId::FileOpen);
    }
    if (a11y.ResolveNode(a11y_win_id, kNotesA11yWidgetSave) != accessibility::kInvalidNodeId ||
        a11y.RegisterWidget(a11y_win_id, kNotesA11yWidgetSave, accessibility::A11yRole::Button,
                            NotesSaveButtonLabel(locale_session_id)) != accessibility::kInvalidNodeId)
    {
        (void)a11y.BindLocalizedLabel(a11y_win_id, kNotesA11yWidgetSave, locale_session_id, i18n::MsgId::FileSave);
    }
    if (a11y.ResolveNode(a11y_win_id, kNotesA11yWidgetFind) != accessibility::kInvalidNodeId ||
        a11y.RegisterWidget(a11y_win_id, kNotesA11yWidgetFind, accessibility::A11yRole::TextField,
                            NotesFindPlaceholderLabel(locale_session_id)) != accessibility::kInvalidNodeId)
    {
        (void)a11y.BindLocalizedLabel(a11y_win_id, kNotesA11yWidgetFind, locale_session_id,
                                      i18n::MsgId::SearchPlaceholder);
    }
    if (a11y.ResolveNode(a11y_win_id, kNotesA11yWidgetClose) != accessibility::kInvalidNodeId ||
        a11y.RegisterWidget(a11y_win_id, kNotesA11yWidgetClose, accessibility::A11yRole::Button,
                            NotesCloseLabel(locale_session_id)) != accessibility::kInvalidNodeId)
    {
        (void)a11y.BindLocalizedLabel(a11y_win_id, kNotesA11yWidgetClose, locale_session_id, i18n::MsgId::Close);
    }
    return true;
}

} // namespace duetos::apps::notes::detail

#ifndef DUETOS_NOTES_L10N_ONLY

#include "apps/notes.h"

#include "apps/files_filter.h"
#include "apps/notes_internal.h"
#include "apps/settings.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/video/app_widgets/app_button.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/app_widgets/app_toolbar.h"
#include "drivers/video/app_widgets/widget_group.h"
#include "drivers/video/dnd.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/theme.h"
#include "fs/fat32.h"
#include "i18n/live_ui_hooks.h"
#include "security/auth.h"
#include "security/login.h"

namespace duetos::apps::notes
{

// Cross-TU detail surface (shared with notes_persist.cpp). The
// state and the InsertAtCursor primitive live here so persistence
// can drive the same buffer the input path mutates.
namespace detail
{

constinit char g_buf[kBufCap] = {};
constinit duetos::u32 g_len = 0;
// Cursor is an index into g_buf, valid range [0, g_len]. The
// caret is visually drawn to the left of g_buf[g_cursor] (or
// at the final trailing position when g_cursor == g_len).
constinit duetos::u32 g_cursor = 0;
constinit bool g_dirty = false;
// Selection anchor — see notes_internal.h for semantics.
constinit duetos::i32 g_sel_anchor = kNoSelection;

// Live document identity (notes_doc.h) + save / refusal counters.
constinit DocState g_doc{};
constinit duetos::u32 g_save_epoch = 0;
constinit duetos::u32 g_save_refusals = 0;

bool InsertAtCursor(char c)
{
    if (g_len >= kBufCap)
        return false;
    for (duetos::u32 i = g_len; i > g_cursor; --i)
    {
        g_buf[i] = g_buf[i - 1];
    }
    g_buf[g_cursor] = c;
    ++g_len;
    ++g_cursor;
    g_dirty = true;
    // Any insert clears a pending selection — typing anywhere
    // is a non-shifted edit. (A future "type-replaces-selection"
    // semantic would delete the selected range first; v1 keeps
    // the simpler clear-and-insert behaviour.)
    g_sel_anchor = kNoSelection;
    return true;
}

} // namespace detail

namespace
{

using detail::g_buf;
using detail::g_cursor;
using detail::g_dirty;
using detail::g_len;
using detail::g_sel_anchor;
using detail::InsertAtCursor;
using detail::kBufCap;
using detail::kNoSelection;

// Undo ring. Each frame snapshots the live buffer + cursor +
// selection state at the moment a mutation lands. The ring is
// 16 deep; the oldest frame is dropped silently when an insert
// would otherwise overflow. NotesUndo pops the most-recent
// frame off the head.
constexpr u32 kUndoCap = 16;

struct UndoFrame
{
    char buf[kBufCap];
    u32 len;
    u32 cursor;
    i32 sel_anchor;
    u64 tick;             // arch::TimerTicks() at push time - drives 250 ms coalesce
    u32 save_epoch;       // detail::g_save_epoch at push time
    bool dirty;           // g_dirty at push time
    bool barrier;         // forced frame (load / new): typing never coalesces into it
    detail::DocState doc; // which document `buf` was; undo restores it too
};

constinit UndoFrame g_undo[kUndoCap] = {};
constinit u32 g_undo_count = 0;

// Coalesce window — see PushUndo. Wall-clock-equivalent
// 250ms at the kernel's 100Hz scheduler tick rate, so 25
// ticks. Tunable on the first user complaint about either
// too-greedy or too-fine-grained undo steps.
constexpr u64 kUndoCoalesceTicks = 25;

// Capture the live state into the head undo frame. Coalesce
// rule: if the previous push happened within 250 ms AND the
// content delta is "additive within one word" (length differs
// by ±1 and the cursor moved by ±1), overwrite the previous
// frame instead of pushing a new one. Keeps the 16-slot ring
// useful for word-level undo without wasting frames on every
// keystroke. `force` (a load / new document) always takes its own frame
// and marks it a barrier, so later typing never coalesces into it: the
// replaced document stays exactly one Ctrl+Z away.
void PushUndo(bool force = false)
{
    const u64 now = duetos::arch::TimerTicks();
    if (!force && g_undo_count > 0)
    {
        UndoFrame& last = g_undo[g_undo_count - 1];
        const bool fresh = (now - last.tick) <= kUndoCoalesceTicks;
        const i32 dlen = static_cast<i32>(g_len) - static_cast<i32>(last.len);
        const bool small_delta = (dlen >= -1 && dlen <= 1);
        if (!last.barrier && fresh && small_delta)
        {
            // Overwrite head frame — keep its older content as
            // the snapshot we'd undo back to.
            last.tick = now;
            return;
        }
    }
    if (g_undo_count == kUndoCap)
    {
        // Ring full. Drop the oldest by shifting everything down
        // one slot. 16 entries × 4 KiB = 64 KiB total — the shift
        // is rare enough (each gesture, not each keystroke) and
        // small enough that a memmove-equivalent is fine.
        for (u32 i = 1; i < kUndoCap; ++i)
        {
            g_undo[i - 1] = g_undo[i];
        }
        g_undo_count = kUndoCap - 1;
    }
    UndoFrame& f = g_undo[g_undo_count++];
    f.len = g_len;
    f.cursor = g_cursor;
    f.sel_anchor = g_sel_anchor;
    f.tick = now;
    f.save_epoch = detail::g_save_epoch;
    f.dirty = g_dirty;
    f.barrier = force;
    f.doc = detail::g_doc;
    for (u32 i = 0; i < g_len && i < kBufCap; ++i)
    {
        f.buf[i] = g_buf[i];
    }
}

// Backwards-compatible alias for the cap. Kept so the body of
// this TU reads as it did before the persistence split.
constexpr u32 kNotesBufCap = detail::kBufCap;

// 8x8 glyphs with 2 pixels of leading on each row: an 8 px
// glyph stride horizontally, a 10 px row stride vertically.
// Matches the kernel-log viewer's convention in main.cpp so
// two neighbouring windows look consistent.
constexpr u32 kGlyphW = 8;
constexpr u32 kGlyphH = 10;

// Ink + paper colours. Paper matches the window's client
// colour defined in main.cpp (0x00E0E0D8) so the glyph
// background blends into the surrounding chrome.
constexpr u32 kInkColour = 0x00101028;
constexpr u32 kPaperColour = 0x00E0E0D8;

constinit duetos::drivers::video::WindowHandle g_handle = duetos::drivers::video::kWindowInvalid;

// Viewport scroll offset, in visual rows. Wheel adjusts this
// directly; the draw loop skips painting until the row counter
// reaches g_view_top, then paints up to max_row rows. When the
// cursor moves outside the visible band, the input path calls
// AutoScrollIntoView to nudge g_view_top so the caret stays
// visible.
constinit u32 g_view_top = 0;

// Last (max_col, max_row) the draw loop used. Captured each
// frame so the wheel + nav handlers can clamp scroll bounds
// without re-deriving the geometry. Defaults to a sane non-
// zero so a wheel event before the first compose doesn't
// divide by zero.
constinit u32 g_last_max_col = 80;
constinit u32 g_last_max_row = 24;

// ----- Pass D chrome: AppToolbar + 3 buttons (NEW / OPEN /
//                      SAVE) + AppLabel status footer.
//
// The editor area itself stays raw paint — multi-line text
// editing with a caret + selection band + viewport scroll
// doesn't fit the single-line AppInput contract, and the
// status footer's right-aligned "*MOD" tag + find indicator
// have variable positions that the centred AppLabel can't
// reproduce. The plain status text (L:/CHARS:/WORDS:) lives
// in the AppLabel; the floating tags overlay on top after
// PaintAll.
//
// Layout: 28 px toolbar at top, then the editor takes the
// middle band, then a 12 px status label at the bottom.

constexpr u32 kToolbarH = 28U;
constexpr u32 kFindBarH = 22U;
constexpr u32 kToolbarBtnW = 58U;
constexpr u32 kToolbarBtnH = 22U;
constexpr u32 kToolbarBtnGap = 6U;
constexpr u32 kToolbarPadX = 6U;
constexpr u32 kToolbarPadY = 3U;
constexpr u32 kFooterH = 12U;

constinit char g_find_query[64] = {};
constinit u32 g_find_query_len = 0;
constinit bool g_find_bar_open = false;
constinit bool g_find_bar_focused = false;

u32 EditorTopOffset()
{
    return kToolbarH + (g_find_bar_open ? kFindBarH : 0U);
}

struct FindBarGeom
{
    bool visible;
    duetos::u32 bar_x, bar_y, bar_w, bar_h;
    duetos::u32 box_x, box_y, box_w, box_h;
    duetos::u32 next_x, next_w;
    duetos::u32 close_x, close_w;
};

FindBarGeom ComputeFindBarGeom(u32 cx, u32 cy, u32 cw)
{
    FindBarGeom g{};
    if (!g_find_bar_open || cw < 120U)
        return g;
    g.visible = true;
    g.bar_x = cx;
    g.bar_y = cy + kToolbarH;
    g.bar_w = cw;
    g.bar_h = kFindBarH;
    g.close_w = 22U;
    g.close_x = cx + cw - 6U - g.close_w;
    g.next_w = 38U;
    g.next_x = g.close_x - 4U - g.next_w;
    const u32 label_w = 44U;
    g.box_x = cx + 6U + label_w;
    g.box_y = g.bar_y + 2U;
    g.box_h = kFindBarH - 4U;
    const u32 right_limit = (g.next_x > 8U) ? (g.next_x - 8U) : g.box_x;
    g.box_w = (right_limit > g.box_x) ? (right_limit - g.box_x) : 0U;
    return g;
}

// Forward decls for the toolbar callbacks (defined below;
// have to live above the constinit g_notes that captures
// them by function-pointer value).
void ClickNew();
void ClickOpen();
void ClickSave();
void ClickFind();

// Status-footer text buffer. AppLabel stores text by pointer
// so the buffer must outlive every Paint — file-static gives
// it a stable address. DrawFn re-renders it each frame.
constinit char g_status_text[80] = {};

using duetos::drivers::video::ChromeTextRole;
using duetos::drivers::video::ChromeTextWeight;
using duetos::drivers::video::app_widgets::AppButton;
using duetos::drivers::video::app_widgets::AppButtonWidthFor;
using duetos::drivers::video::app_widgets::AppLabel;
using duetos::drivers::video::app_widgets::AppToolbar;
using duetos::drivers::video::app_widgets::Compose;
using duetos::drivers::video::app_widgets::Event;
using duetos::drivers::video::app_widgets::EventKind;
using duetos::drivers::video::app_widgets::EventResult;
using duetos::drivers::video::app_widgets::MakeWidgetGroup;
using duetos::drivers::video::app_widgets::Rect;

// Toolbar first (back), then the 4 buttons (front-of-toolbar),
// then the status label (overlays the status band). Reverse
// declaration order is the dispatch order, so buttons get
// first refusal on the click — exactly what we want.
constinit auto g_notes = MakeWidgetGroup(AppToolbar{}, AppButton{}, AppButton{}, AppButton{}, AppButton{}, AppLabel{});

constinit bool g_notes_bound = false;
constinit bool g_prev_left_down = false;
constinit bool g_self_test_passed = false;
constinit u32 g_notes_a11y_window_id = duetos::accessibility::kInvalidWindowId;

// Tell the screen reader that typing now goes to the find box. A no-op while
// narrator output is off or before the window is bound to the a11y tree.
// The widget is registered by RegisterNotesA11y with its localized label, and
// the hook never renames it. Runs under CompositorLock on the caller's
// thread; leaf spinlocks only, never blocks.
void ReportFindBarFocusToNarrator()
{
    if (g_notes_a11y_window_id == duetos::accessibility::kInvalidWindowId)
        return;
    (void)duetos::i18n::UiNotifyWidgetFocused(g_notes_a11y_window_id, detail::kNotesA11yWidgetFind,
                                              duetos::accessibility::A11yRole::TextField,
                                              detail::NotesFindPlaceholderLabel(0u));
}

void RefreshToolbarLocalizedLabels()
{
    g_notes.chain.tail.tail.head.label = detail::NotesOpenButtonLabel(0u);
    g_notes.chain.tail.tail.tail.head.label = detail::NotesSaveButtonLabel(0u);
}

void BindToolbarOnce()
{
    if (g_notes_bound)
        return;
    g_notes_bound = true;

    auto& toolbar = g_notes.chain.head;
    toolbar.bg_rgb = 0; // theme.taskbar_bg

    AppButton* buttons[4] = {
        &g_notes.chain.tail.head,
        &g_notes.chain.tail.tail.head,
        &g_notes.chain.tail.tail.tail.head,
        &g_notes.chain.tail.tail.tail.tail.head,
    };
    static const char* const kLabels[4] = {"NEW", "OPEN", "SAVE", "FIND"};
    using ClickFn = void (*)();
    static constexpr ClickFn kClicks[4] = {ClickNew, ClickOpen, ClickSave, ClickFind};
    for (u32 i = 0; i < 4; ++i)
    {
        buttons[i]->label = kLabels[i];
        buttons[i]->on_click = kClicks[i];
        buttons[i]->weight = ChromeTextWeight::Regular;
        buttons[i]->bg_rgb = 0; // theme role default
        buttons[i]->fg_rgb = 0x00101828U;
    }
    RefreshToolbarLocalizedLabels();

    auto& label = g_notes.chain.tail.tail.tail.tail.tail.head;
    label.text = g_status_text;
    label.role = ChromeTextRole::Caption;
    label.weight = ChromeTextWeight::Regular;
    label.fg_rgb = 0x00181828U;
    label.bg_rgb = 0x00C8C8B8U; // status band tone
    label.align_left = true;
}

// Re-anchor the toolbar + buttons + status label to the live
// window's client rect. Called from DrawFn before PaintAll and
// from NotesMouseInput before DispatchEvent so hit-tests +
// visuals stay consistent across window moves / resizes.
void RebindToolbarBounds(u32 cx, u32 cy, u32 cw, u32 ch)
{
    auto& toolbar = g_notes.chain.head;
    toolbar.bounds = Rect{cx, cy, cw, kToolbarH};

    AppButton* buttons[4] = {
        &g_notes.chain.tail.head,
        &g_notes.chain.tail.tail.head,
        &g_notes.chain.tail.tail.tail.head,
        &g_notes.chain.tail.tail.tail.tail.head,
    };
    // Each key as wide as its word, as in Files. In a window too narrow for
    // that the keys share one width and AppButton shrinks or cuts the words.
    u32 key_w[4];
    u32 total = 2U * kToolbarPadX + 3U * kToolbarBtnGap;
    for (u32 i = 0; i < 4; ++i)
    {
        key_w[i] = AppButtonWidthFor(buttons[i]->label, buttons[i]->weight, kToolbarBtnW);
        total += key_w[i];
    }
    u32 key_x = cx + kToolbarPadX;
    for (u32 i = 0; i < 4; ++i)
    {
        const u32 w = (total <= cw) ? key_w[i] : kToolbarBtnW;
        buttons[i]->bounds = Rect{key_x, cy + kToolbarPadY, w, kToolbarBtnH};
        key_x += w + kToolbarBtnGap;
    }

    auto& label = g_notes.chain.tail.tail.tail.tail.tail.head;
    // Status band sits at the bottom of the client area. Width
    // shrunk on the right so the dynamic "*MOD" / find tag has
    // room to overlay without colliding with the centred text.
    constexpr u32 kModReserve = 4U * 8U + 8U; // "*MOD" worst-case
    const u32 lw = (cw > kModReserve + 8U) ? cw - kModReserve - 8U : cw;
    label.bounds = Rect{cx + 4U, cy + ch - kFooterH, lw, kFooterH};
}

// Toolbar click trampolines — AppButton's on_click is a plain
// `void (*)()`, so we route through file-scope wrappers that
// call the public NotesNew / NotesLoad / NotesSave / NotesToggleFindBar
// functions defined later in this TU (outside the anonymous namespace).
void ClickNew()
{
    duetos::apps::notes::NotesNew();
}

void ClickOpen()
{
    duetos::apps::notes::NotesLoad();
}

void ClickSave()
{
    (void)duetos::apps::notes::NotesSaveAndAnnounce();
}

void ClickFind()
{
    duetos::apps::notes::NotesToggleFindBar();
}

// Delete the char to the right of the cursor (forward delete).
// Returns true iff anything was deleted.
bool DeleteAtCursor()
{
    if (g_cursor >= g_len)
        return false;
    for (u32 i = g_cursor; i + 1 < g_len; ++i)
    {
        g_buf[i] = g_buf[i + 1];
    }
    --g_len;
    detail::g_dirty = true;
    g_sel_anchor = kNoSelection;
    return true;
}

// Backspace: delete the char to the left of the cursor.
bool BackspaceAtCursor()
{
    if (g_cursor == 0)
        return false;
    --g_cursor;
    return DeleteAtCursor();
}

// Start of the logical line (newline-delimited) containing
// position `pos`. Returns 0 or the index right after the
// preceding '\n'.
u32 LineStart(u32 pos)
{
    u32 i = pos;
    while (i > 0 && g_buf[i - 1] != '\n')
    {
        --i;
    }
    return i;
}

// End of the logical line containing `pos`: points at the
// trailing '\n' or at g_len for the last (unterminated) line.
u32 LineEnd(u32 pos)
{
    u32 i = pos;
    while (i < g_len && g_buf[i] != '\n')
    {
        ++i;
    }
    return i;
}

void MoveLeft()
{
    if (g_cursor > 0)
        --g_cursor;
}

void MoveRight()
{
    if (g_cursor < g_len)
        ++g_cursor;
}

void MoveHome()
{
    g_cursor = LineStart(g_cursor);
}

void MoveEnd()
{
    g_cursor = LineEnd(g_cursor);
}

// Arrow Up: move to the same logical-line column on the
// preceding line, clamped if that line is shorter.
void MoveUp()
{
    const u32 start = LineStart(g_cursor);
    if (start == 0)
    {
        return; // Already on the first line.
    }
    const u32 col = g_cursor - start;
    const u32 prev_end = start - 1; // The '\n' ending the previous line.
    const u32 prev_start = LineStart(prev_end);
    const u32 prev_len = prev_end - prev_start;
    g_cursor = prev_start + (col < prev_len ? col : prev_len);
}

// Arrow Down: mirror of MoveUp against the following line.
void MoveDown()
{
    const u32 end = LineEnd(g_cursor);
    if (end >= g_len)
    {
        return; // No newline after the cursor — no next line.
    }
    const u32 start = LineStart(g_cursor);
    const u32 col = g_cursor - start;
    const u32 next_start = end + 1; // Skip past the '\n'.
    const u32 next_end = LineEnd(next_start);
    const u32 next_len = next_end - next_start;
    g_cursor = next_start + (col < next_len ? col : next_len);
}

// Word-class for Ctrl+arrow word-wise navigation. v0 splits
// on transitions between alphanumeric runs and everything
// else — same heuristic every editor in this category uses.
bool IsWordChar(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

// Walk one word to the left: skip the run of non-word chars
// immediately to the left, then skip the run of word chars.
// Lands on the first char of the leftward word boundary, or 0
// if the cursor was already at the start.
void MoveWordLeft()
{
    if (g_cursor == 0)
        return;
    u32 i = g_cursor;
    while (i > 0 && !IsWordChar(g_buf[i - 1]))
        --i;
    while (i > 0 && IsWordChar(g_buf[i - 1]))
        --i;
    g_cursor = i;
}

// Mirror of MoveWordLeft.
void MoveWordRight()
{
    if (g_cursor >= g_len)
        return;
    u32 i = g_cursor;
    while (i < g_len && IsWordChar(g_buf[i]))
        ++i;
    while (i < g_len && !IsWordChar(g_buf[i]))
        ++i;
    g_cursor = i;
}

// Step the cursor by N visual lines. Reuses MoveUp/Down so
// column-preservation discipline matches single-line motion.
// PageUp / PageDown bind to a fixed step count; the v0 status
// footer doesn't expose visible-row count, so 8 lines is a
// reasonable static page (matches a typical 200-px content
// area at the existing 10-px row stride).
constexpr u32 kPageStep = 8;

void MovePage(bool up)
{
    for (u32 i = 0; i < kPageStep; ++i)
    {
        if (up)
            MoveUp();
        else
            MoveDown();
    }
}

void MoveDocStart()
{
    g_cursor = 0;
}

void MoveDocEnd()
{
    g_cursor = g_len;
}

// Selection-aware delete: if a selection is live, drop the
// selected range and clear the anchor. Returns true iff
// something was deleted. Callers branch on this so a Backspace
// or Delete with a live selection consumes the selection
// rather than the single char before/after the cursor.
bool DeleteSelectionIfAny()
{
    if (g_sel_anchor == kNoSelection || static_cast<u32>(g_sel_anchor) == g_cursor)
    {
        g_sel_anchor = kNoSelection;
        return false;
    }
    u32 lo = static_cast<u32>(g_sel_anchor);
    u32 hi = g_cursor;
    if (lo > hi)
    {
        const u32 t = lo;
        lo = hi;
        hi = t;
    }
    const u32 span = hi - lo;
    for (u32 i = lo; i + span < g_len; ++i)
    {
        g_buf[i] = g_buf[i + span];
    }
    g_len -= span;
    g_cursor = lo;
    g_sel_anchor = kNoSelection;
    detail::g_dirty = true;
    return true;
}

// Walk the buffer to the index `target` using the same wrap
// discipline the draw loop uses, returning the visual (row, col).
// If `target == g_len` and the final char would have wrapped the
// next position, the returned col may equal max_col — the caller
// is expected to treat that as "wrap to (row+1, 0)" before
// painting.
struct VisualPos
{
    u32 row;
    u32 col;
};

VisualPos ComputeVisualPos(u32 target, u32 max_col)
{
    VisualPos p{0, 0};
    for (u32 i = 0; i < target; ++i)
    {
        const char c = g_buf[i];
        if (c == '\n')
        {
            ++p.row;
            p.col = 0;
            continue;
        }
        if (p.col >= max_col)
        {
            ++p.row;
            p.col = 0;
        }
        ++p.col;
    }
    return p;
}

// Total visual-row count assuming `max_col` wrap. Walks the
// buffer once. Used by AutoScrollIntoView + the wheel clamp
// to bound g_view_top against "no scroll past last line".
u32 TotalVisualRows(u32 max_col)
{
    if (max_col == 0)
        return 0;
    u32 row = 0;
    u32 col = 0;
    for (u32 i = 0; i < g_len; ++i)
    {
        const char c = g_buf[i];
        if (c == '\n')
        {
            ++row;
            col = 0;
            continue;
        }
        if (col >= max_col)
        {
            ++row;
            col = 0;
        }
        ++col;
    }
    return row + 1;
}

// Bring the caret into the visible band by adjusting
// g_view_top. Does nothing if the caret is already visible.
void AutoScrollIntoView()
{
    const u32 max_col = (g_last_max_col > 0) ? g_last_max_col : 80;
    const u32 max_row = (g_last_max_row > 0) ? g_last_max_row : 24;
    VisualPos cp = ComputeVisualPos(g_cursor, max_col);
    if (cp.col >= max_col)
    {
        ++cp.row;
        cp.col = 0;
    }
    if (cp.row < g_view_top)
    {
        g_view_top = cp.row;
    }
    else if (cp.row >= g_view_top + max_row)
    {
        g_view_top = cp.row - max_row + 1;
    }
}

// Append `s` (NUL-terminated) onto `dst` at offset `*o`, capped
// at `cap - 1` bytes. Stops early if either runs out. Helper for
// the status-footer formatter.
void AppendStr(char* dst, u32 cap, u32* o, const char* s)
{
    while (*s != '\0' && *o + 1 < cap)
    {
        dst[(*o)++] = *s++;
    }
}

// Append a u32 in decimal. Same cap discipline as AppendStr.
void AppendU32(char* dst, u32 cap, u32* o, u32 v)
{
    char tmp[12];
    u32 n = 0;
    if (v == 0)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (v > 0 && n < sizeof(tmp))
        {
            tmp[n++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
    }
    while (n > 0 && *o + 1 < cap)
    {
        dst[(*o)++] = tmp[--n];
    }
}

// Logical line + column of the cursor — \n-delimited, NOT wrap
// aware. Both 1-indexed for the user-facing footer ("L:1 C:1"
// at the start of the buffer).
struct LogicalPos
{
    u32 line;
    u32 col;
};

LogicalPos LogicalCursor()
{
    LogicalPos p{1, 1};
    for (u32 i = 0; i < g_cursor; ++i)
    {
        if (g_buf[i] == '\n')
        {
            ++p.line;
            p.col = 1;
        }
        else
        {
            ++p.col;
        }
    }
    return p;
}

u32 LogicalLineCount()
{
    u32 n = 1;
    for (u32 i = 0; i < g_len; ++i)
    {
        if (g_buf[i] == '\n')
            ++n;
    }
    return n;
}

u32 WordCount()
{
    u32 n = 0;
    bool in_word = false;
    for (u32 i = 0; i < g_len; ++i)
    {
        const char c = g_buf[i];
        const bool ws = (c == ' ' || c == '\t' || c == '\n');
        if (!ws && !in_word)
        {
            ++n;
            in_word = true;
        }
        else if (ws)
        {
            in_word = false;
        }
    }
    return n;
}

// Rebuild g_status_text from the live cursor / char count:
// "<document>[*]  Ln X, Col Y | N chars". The document is "My notes" (the
// user's own NOTES/<8 hex>.TXT) or the opened file's path; the tags come
// first so a long path cannot push them out of the 48-byte name.
void RefreshStatusText()
{
    const LogicalPos lp = LogicalCursor();
    char name[48];
    u32 o = 0;
    name[0] = '\0';
    if (detail::SaveNeedsAsk(detail::g_doc) == detail::SaveAsk::ReadOnly)
    {
        ux::AppendLiteral(name, sizeof(name), &o, "[read-only] ");
    }
    if (detail::g_doc.lossy)
    {
        ux::AppendLiteral(name, sizeof(name), &o, "[truncated] ");
    }
    ux::AppendLiteral(name, sizeof(name), &o,
                      detail::g_doc.origin == detail::DocOrigin::External ? detail::g_doc.path : "My notes");
    ux::FormatNotesStatus(g_status_text, sizeof(g_status_text), name, g_dirty, lp.line, lp.col, g_len);
}

duetos::apps::settings::AppThemeSurface NotesSurface()
{
    const auto& th = duetos::drivers::video::ThemeCurrent();
    const bool dark_theme = duetos::drivers::video::app_widgets::AppLuma(th.desktop_bg) <= 128U;
    u32 raw_bg = th.role_client[static_cast<u32>(duetos::drivers::video::ThemeRole::Notes)];
    // Key dark vs light editor paper off the active theme's desktop luminance:
    // dark themes (Duet, DuetAero, Slate10, Amber, HighContrast) can carry a
    // light cream `role_client[Notes]` slot, which would force cream paper on
    // a dark desktop. Fall back to the theme's dark client surface while
    // keeping warm paper on light themes.
    if (dark_theme && duetos::drivers::video::app_widgets::AppLuma(raw_bg) > 128U)
    {
        raw_bg = th.role_client[static_cast<u32>(duetos::drivers::video::ThemeRole::Settings)];
        if (duetos::drivers::video::app_widgets::AppLuma(raw_bg) > 128U)
        {
            raw_bg = th.desktop_bg;
        }
    }
    return duetos::apps::settings::ResolveAppThemeSurface(raw_bg, th.desktop_bg, th.console_fg, th.taskbar_accent,
                                                          th.accent_peer, th.taskbar_bg, th.glass_alpha,
                                                          th.aurora_wallpaper);
}

void DrawFindBar(u32 cx, u32 cy, u32 cw)
{
    using duetos::drivers::video::FramebufferDrawString;
    using duetos::drivers::video::FramebufferFillRect;
    const FindBarGeom g = ComputeFindBarGeom(cx, cy, cw);
    if (!g.visible)
        return;

    const auto surf = NotesSurface();
    const u32 kBarBg = surf.is_light ? 0x00D4D4C6U : surf.toolbar_bg;
    const u32 kBarBorder = surf.is_light ? 0x009C9C90U : surf.surface_line;
    const u32 kBoxBg = surf.is_light ? 0x00F6F6EEU : surf.surface_recess;
    const u32 kBoxFocus = surf.is_light ? 0x003070D0U : surf.header_fg;
    const u32 kBtnBg = surf.is_light ? 0x00C2C2B4U : surf.surface_wash;
    const u32 kInk = surf.is_light ? 0x00181828U : surf.fg;
    const u32 kMuted = surf.is_light ? 0x00585868U : surf.fg_muted;

    FramebufferFillRect(g.bar_x, g.bar_y, g.bar_w, g.bar_h, kBarBg);
    FramebufferFillRect(g.bar_x, g.bar_y + g.bar_h - 1U, g.bar_w, 1U, kBarBorder);
    FramebufferDrawString(g.bar_x + 6U, g.bar_y + 7U, "Find:", kInk, kBarBg);

    if (g.box_w > 12U)
    {
        FramebufferFillRect(g.box_x, g.box_y, g.box_w, g.box_h, g_find_bar_focused ? kBoxFocus : kBarBorder);
        FramebufferFillRect(g.box_x + 1U, g.box_y + 1U, g.box_w - 2U, g.box_h - 2U, kBoxBg);

        char shown[40];
        u32 so = 0;
        if (g_find_query_len > 0)
            ux::AppendLiteral(shown, sizeof(shown), &so, g_find_query);
        if (g_find_bar_focused)
            ux::AppendLiteral(shown, sizeof(shown), &so, "_");
        else if (g_find_query_len == 0)
            ux::AppendLiteral(shown, sizeof(shown), &so, detail::NotesFindPlaceholderLabel(0u));
        const u32 max_chars = (g.box_w > 10U) ? (g.box_w - 8U) / kGlyphW : 0U;
        if (max_chars < sizeof(shown))
            shown[max_chars] = '\0';
        FramebufferDrawString(g.box_x + 4U, g.box_y + 5U, shown,
                              (g_find_query_len > 0 || g_find_bar_focused) ? kInk : kMuted, kBoxBg);

        // Match count badge inside right edge of the input box.
        if (g_find_query_len > 0 && g.box_w > 120U)
        {
            u32 total = 0;
            u32 current = 0;
            duetos::apps::notes::NotesFindStats(&total, &current);
            char cnt[20];
            u32 co = 0;
            if (total == 0)
            {
                ux::AppendLiteral(cnt, sizeof(cnt), &co, "0/0");
            }
            else
            {
                ux::AppendU32Dec(cnt, sizeof(cnt), &co, current);
                ux::AppendLiteral(cnt, sizeof(cnt), &co, "/");
                ux::AppendU32Dec(cnt, sizeof(cnt), &co, total);
            }
            const u32 cw_px = co * kGlyphW;
            if (g.box_w > cw_px + 14U)
            {
                FramebufferDrawString(g.box_x + g.box_w - cw_px - 4U, g.box_y + 5U, cnt,
                                      total == 0 ? 0x00B82020U : 0x002850A0U, kBoxBg);
            }
        }
    }

    FramebufferFillRect(g.next_x, g.box_y, g.next_w, g.box_h, kBtnBg);
    FramebufferDrawString(g.next_x + 3U, g.box_y + 5U, "Next", kInk, kBtnBg);
    FramebufferFillRect(g.close_x, g.box_y, g.close_w, g.box_h, kBtnBg);
    FramebufferDrawString(g.close_x + 7U, g.box_y + 5U, "x", kInk, kBtnBg);
}

void DrawFn(u32 cx, u32 cy, u32 cw, u32 ch, void* /*cookie*/)
{
    using duetos::drivers::video::FramebufferDrawChar;
    using duetos::drivers::video::FramebufferDrawString;
    using duetos::drivers::video::FramebufferFillRect;
    // Reserve a small inset so text doesn't touch the window's
    // border — matches the padding the kernel-log viewer uses.
    constexpr u32 kPad = 4;
    // Pass D layout: toolbar (kToolbarH) — editor — status
    // footer (kFooterH). The AppLabel inside g_notes paints
    // the running L:/C:/CHARS:/WORDS: text against a band
    // backdrop; the editor uses the middle region.
    BindToolbarOnce();
    RefreshToolbarLocalizedLabels();
    RebindToolbarBounds(cx, cy, cw, ch);
    RefreshStatusText();
    const auto& th = duetos::drivers::video::ThemeCurrent();
    const auto surf = NotesSurface();
    const u32 paper_bg = surf.is_light ? kPaperColour : surf.bg;
    const u32 ink_fg = surf.is_light ? kInkColour : surf.fg;
    const u32 status_bg = surf.is_light ? 0x00C8C8B8U : surf.footer_bg;
    const u32 status_fg = surf.is_light ? 0x00181828U : surf.footer_fg;
    const u32 status_fg_dirty = surf.is_light ? 0x00B82020U : surf.danger_fg;

    auto& toolbar = g_notes.chain.head;
    toolbar.bg_rgb = surf.toolbar_bg;
    AppButton* buttons[4] = {
        &g_notes.chain.tail.head,
        &g_notes.chain.tail.tail.head,
        &g_notes.chain.tail.tail.tail.head,
        &g_notes.chain.tail.tail.tail.tail.head,
    };
    for (u32 i = 0; i < 4; ++i)
    {
        buttons[i]->bg_rgb = surf.aurora ? surf.surface_recess : 0U;
        buttons[i]->fg_rgb =
            surf.aurora ? surf.fg : duetos::apps::settings::PickContrastingInk(surf.toolbar_bg, surf.fg);
    }
    auto& status_lbl = g_notes.chain.tail.tail.tail.tail.tail.head;
    status_lbl.fg_rgb = status_fg;
    status_lbl.bg_rgb = status_bg;

    FramebufferFillRect(cx, cy + ch - kFooterH, cw, kFooterH, status_bg);
    Compose compose_ctx{};
    g_notes.PaintAll(compose_ctx);
    DrawFindBar(cx, cy, cw);
    const u32 top_off = EditorTopOffset();
    const u32 ey0 = cy + top_off;
    const u32 eh0 = (ch > top_off + kFooterH) ? ch - top_off - kFooterH : 0U;
    if (eh0 > 0U)
    {
        // The editor paper is its own colour (cream on the light themes),
        // not the window's client colour, so it is filled here. The body
        // under it is already solid; only the title bar is glass.
        FramebufferFillRect(cx, ey0, cw, eh0, paper_bg);
    }
    if (cw <= 2 * kPad || eh0 <= 2 * kPad)
        return;
    const u32 x0 = cx + kPad;
    const u32 y0 = ey0 + kPad;
    const u32 max_col = (cw - 2 * kPad) / kGlyphW;
    const u32 max_row = (eh0 - 2 * kPad) / kGlyphH;
    if (max_col == 0 || max_row == 0)
        return;
    // Cache geometry so the wheel + nav handlers can compute
    // scroll bounds without re-deriving from cw / ch.
    g_last_max_col = max_col;
    g_last_max_row = max_row;
    // Clamp g_view_top against the current buffer size — a
    // delete that shrinks past the visible band shouldn't
    // strand the viewport pointing at empty rows.
    const u32 total_rows = TotalVisualRows(max_col);
    if (total_rows > max_row)
    {
        const u32 max_top = total_rows - max_row;
        if (g_view_top > max_top)
            g_view_top = max_top;
    }
    else
    {
        g_view_top = 0;
    }

    // Selection range — half-open [sel_lo, sel_hi). When no
    // selection is live both bounds collapse to g_cursor and
    // the in-range test in the loop is always false, so the
    // historic non-highlighted draw path reduces to the same
    // pixels.
    u32 sel_lo = g_cursor;
    u32 sel_hi = g_cursor;
    if (g_sel_anchor != kNoSelection)
    {
        const u32 a = static_cast<u32>(g_sel_anchor);
        sel_lo = (a < g_cursor) ? a : g_cursor;
        sel_hi = (a > g_cursor) ? a : g_cursor;
    }
    const u32 sel_paper = th.taskbar_accent;
    const u32 sel_ink = duetos::apps::settings::PickContrastingInk(sel_paper, ink_fg);
    const u32 match_paper = surf.is_light ? 0x00F4E29CU : 0x005A4A18U;
    const u32 match_ink = duetos::apps::settings::PickContrastingInk(match_paper, ink_fg);

    // Incremental find-match span tracker [m_lo, m_hi) across g_buf.
    // Every match paints with warm highlight, and the active match
    // (selected via [sel_lo, sel_hi)) overrides with sel_paper.
    u32 m_lo = g_len;
    u32 m_hi = g_len;
    if (g_find_query_len > 0 && g_find_query_len <= g_len)
    {
        m_lo = ux::FindForwardCi(g_buf, g_len, 0U, g_find_query, g_find_query_len);
        m_hi = (m_lo != static_cast<u32>(-1)) ? (m_lo + g_find_query_len) : g_len;
    }

    // Walk the buffer tracking the absolute visual row + col;
    // skip painting while row < g_view_top, paint into the
    // visible band [g_view_top, g_view_top + max_row), stop
    // once we're past the band. This keeps the existing wrap
    // discipline intact while gaining a real viewport.
    u32 col = 0;
    u32 row = 0;
    for (u32 i = 0; i < g_len; ++i)
    {
        if (row >= g_view_top + max_row)
            break;
        if (g_find_query_len > 0 && i >= m_hi && m_lo != static_cast<u32>(-1))
        {
            m_lo = ux::FindForwardCi(g_buf, g_len, i, g_find_query, g_find_query_len);
            m_hi = (m_lo != static_cast<u32>(-1)) ? (m_lo + g_find_query_len) : g_len;
        }
        const char c = g_buf[i];
        const bool in_sel = (i >= sel_lo && i < sel_hi);
        const bool in_match = (g_find_query_len > 0 && m_lo != static_cast<u32>(-1) && i >= m_lo && i < m_hi);
        if (c == '\n')
        {
            ++row;
            col = 0;
            continue;
        }
        if (col >= max_col)
        {
            ++row;
            col = 0;
            if (row >= g_view_top + max_row)
                break;
        }
        if (row >= g_view_top)
        {
            const u32 paper = in_sel ? sel_paper : (in_match ? match_paper : paper_bg);
            const u32 glyph_fg = in_sel ? sel_ink : (in_match ? match_ink : ink_fg);
            const u32 vis_row = row - g_view_top;
            FramebufferDrawChar(x0 + col * kGlyphW, y0 + vis_row * kGlyphH, c, glyph_fg, paper);
        }
        ++col;
    }

    // Paint the caret in the visible band. ComputeVisualPos
    // returns absolute (row, col); subtract g_view_top to land
    // in viewport coords.
    VisualPos cp = ComputeVisualPos(g_cursor, max_col);
    if (cp.col >= max_col)
    {
        ++cp.row;
        cp.col = 0;
    }
    if (cp.row >= g_view_top && cp.row < g_view_top + max_row && cp.col < max_col)
    {
        const u32 vis_row = cp.row - g_view_top;
        FramebufferDrawChar(x0 + cp.col * kGlyphW, y0 + vis_row * kGlyphH, '_', ink_fg, paper_bg);
    }

    // Status footer overlays: the AppLabel already painted the
    // base "L:/C:/CHARS:/WORDS:" text against kStatusBg. We
    // overlay the "*MOD" flag (right-aligned) + find indicator
    // (after the counts) as raw paint — both have variable
    // position that the centred AppLabel can't reproduce.
    const u32 status_y = cy + ch - kFooterH;
    const u32 sx = cx + 4U;
    const u32 sy = status_y + 1U;

    if (g_dirty)
    {
        constexpr const char* kModTag = "*MOD";
        constexpr u32 kModW = 4 * kGlyphW;
        if (cw > kModW + 2 * kPad)
        {
            const u32 mx = cx + cw - kPad - kModW;
            FramebufferDrawString(mx, sy, kModTag, status_fg_dirty, status_bg);
        }
    }

    // Find indicator — visible whenever a query is set, even
    // when it has no matches (so the user knows the search ran).
    const char* fq = NotesFindQuery();
    if (fq != nullptr && fq[0] != '\0')
    {
        u32 total = 0;
        u32 current = 0;
        NotesFindStats(&total, &current);
        char fbuf[80];
        u32 fo = 0;
        AppendStr(fbuf, sizeof(fbuf), &fo, "  FIND:");
        for (u32 i = 0; fq[i] != '\0' && fo + 1 < sizeof(fbuf); ++i)
            fbuf[fo++] = fq[i];
        AppendStr(fbuf, sizeof(fbuf), &fo, "  ");
        if (total == 0)
        {
            AppendStr(fbuf, sizeof(fbuf), &fo, "(NO MATCH)");
        }
        else
        {
            AppendU32(fbuf, sizeof(fbuf), &fo, current);
            AppendStr(fbuf, sizeof(fbuf), &fo, "/");
            AppendU32(fbuf, sizeof(fbuf), &fo, total);
        }
        fbuf[fo] = '\0';
        // Anchor past the rendered base status text (length in
        // bytes ~= glyph cell count for the Caption role bitmap
        // path, which is the v0 default).
        u32 base_len = 0;
        while (base_len < sizeof(g_status_text) - 1 && g_status_text[base_len] != '\0')
            ++base_len;
        const u32 fx = sx + base_len * kGlyphW;
        const u32 max_x = cx + cw - kPad;
        if (fx + fo * kGlyphW < max_x)
            FramebufferDrawString(fx, sy, fbuf, status_fg_dirty, status_bg);
    }
}

} // namespace

void NotesOnWheel(duetos::i32 dz, duetos::u8 modifiers)
{
    // Real viewport scroll: dz > 0 (wheel up) moves the view
    // toward row 0; dz < 0 moves it toward end-of-buffer.
    // Smooth 3-line scroll per notch (1 line when Shift held).
    if (dz == 0)
        return;
    const u32 max_col = (g_last_max_col > 0) ? g_last_max_col : 80;
    const u32 max_row = (g_last_max_row > 0) ? g_last_max_row : 24;
    const u32 total_rows = TotalVisualRows(max_col);
    const u32 step = (modifiers & duetos::drivers::input::kKeyModShift) ? 1U : ux::kSmoothWheelRowsPerNotch;
    g_view_top = ux::WheelStepViewTop(g_view_top, total_rows, max_row, dz, step);
}

// Map screen (sx, sy) coordinates to a buffer index. Mirrors the
// forward (index → visual row/col) walk in `ComputeVisualPos`,
// re-using the content-area geometry cached by the most recent
// `DrawFn` (`g_last_max_col` / `g_last_max_row` / `g_view_top`).
// Lands on the buffer position whose visual cell contains the
// click; if the click is past end-of-line, lands on the line's
// terminator (or g_len at end-of-buffer). Returns g_len if the
// click is below the last visual row.
u32 ClickToBufferIndex(u32 sx, u32 sy)
{
    constexpr u32 kPad = 4;
    duetos::u32 client_x = 0, client_y = 0;
    if (!duetos::drivers::video::WindowGetClientRect(g_handle, &client_x, &client_y, nullptr, nullptr))
        return g_len;
    const u32 content_x = client_x;
    // Pass D: editor area sits BELOW the toolbar (and optional Find bar);
    // offset the content origin so screen clicks land on the right buffer
    // row even after chrome eats the top pixels of the client area.
    const u32 content_y = client_y + EditorTopOffset();
    if (sx < content_x + kPad || sy < content_y + kPad)
        return 0;
    const u32 cx_in_content = sx - content_x - kPad;
    const u32 cy_in_content = sy - content_y - kPad;
    const u32 max_col = (g_last_max_col > 0) ? g_last_max_col : 80;
    const u32 max_row = (g_last_max_row > 0) ? g_last_max_row : 24;
    u32 vrow = cy_in_content / kGlyphH;
    if (vrow >= max_row)
        vrow = max_row - 1;
    u32 vcol = cx_in_content / kGlyphW;
    if (vcol > max_col)
        vcol = max_col;
    const u32 target_row = g_view_top + vrow;

    u32 row = 0;
    u32 col = 0;
    for (u32 i = 0; i < g_len; ++i)
    {
        if (row == target_row && col == vcol)
            return i;
        const char c = g_buf[i];
        if (c == '\n')
        {
            if (row == target_row)
                return i;
            ++row;
            col = 0;
            continue;
        }
        if (col >= max_col)
        {
            if (row == target_row)
                return i;
            ++row;
            col = 0;
        }
        ++col;
    }
    return g_len;
}

// Word-snap at a buffer index: walk outward through the
// surrounding run of `IsWordChar` bytes and anchor the selection
// [lo, hi). Returns true iff a non-empty word was found and the
// selection was placed; non-word indices (whitespace, punctuation,
// past-end-of-buffer) leave selection state untouched.
bool WordSnapAt(u32 idx)
{
    if (idx >= g_len || !IsWordChar(g_buf[idx]))
        return false;
    u32 lo = idx;
    while (lo > 0 && IsWordChar(g_buf[lo - 1]))
        --lo;
    u32 hi = idx;
    while (hi < g_len && IsWordChar(g_buf[hi]))
        ++hi;
    if (lo == hi)
        return false;
    g_sel_anchor = static_cast<duetos::i32>(lo);
    g_cursor = hi;
    return true;
}

bool NotesOnDoubleClick(duetos::u32 sx, duetos::u32 sy)
{
    // Map the click to a buffer index and word-snap. Clicks
    // landing on non-word chars (whitespace, punctuation) still
    // consume the event so the dispatcher's compose-on-DC path
    // doesn't fall through to the desktop background, but they
    // leave the existing selection alone.
    const u32 idx = ClickToBufferIndex(sx, sy);
    if (WordSnapAt(idx))
        AutoScrollIntoView();
    return true;
}

// Drop-target callback. Loads a `.TXT` payload into the live
// buffer; non-`.TXT` files notify and reject. Wired in
// NotesInit via DndRegisterDropTarget.
bool NotesOnDrop(const duetos::drivers::video::DndPayload& payload, u32 /*cx*/, u32 /*cy*/)
{
    if (payload.kind != duetos::drivers::video::DndKind::FileEntry)
        return false;
    const char* name = payload.text;
    u32 nlen = 0;
    while (name[nlen] != '\0')
        ++nlen;
    auto ends_with_ci = [&](const char* ext) -> bool
    {
        u32 elen = 0;
        while (ext[elen] != '\0')
            ++elen;
        if (nlen < elen)
            return false;
        for (u32 i = 0; i < elen; ++i)
        {
            char a = name[nlen - elen + i];
            char b = ext[i];
            if (a >= 'a' && a <= 'z')
                a -= 32;
            if (b >= 'a' && b <= 'z')
                b -= 32;
            if (a != b)
                return false;
        }
        return true;
    };
    if (!ends_with_ci(".TXT"))
    {
        duetos::drivers::video::CompositorLock();
        duetos::drivers::video::NotifyShow("notes: not a .TXT");
        duetos::drivers::video::CompositorUnlock();
        return false;
    }
    // Staged outside the lock (FAT I/O); the dirty check and the commit run
    // under it, so a keystroke between the two cannot be discarded unasked.
    char staged[detail::kBufCap];
    u32 staged_len = 0;
    bool lossy = false;
    u64 slot_pos = 0;
    u64 slot_gen = 0;
    const u64 session = duetos::core::AuthCurrentSession().generation;
    const bool ok = detail::StageLoadFromPath(name, staged, detail::kBufCap, &staged_len, &lossy, &slot_pos, &slot_gen);
    duetos::drivers::video::CompositorLock();
    if (duetos::core::AuthCurrentSession().generation != session)
    {
        // The desktop changed hands during the read and Notes was scrubbed.
        duetos::drivers::video::CompositorUnlock();
        volatile char* text = staged;
        for (u32 i = 0; i < sizeof(staged); ++i)
            text[i] = '\0';
        return false;
    }
    if (ok)
    {
        // A dropped file is an opened file: Save asks, then writes it back
        // to its own path. ReplaceOrAsk toasts.
        detail::DocState doc;
        detail::SetDocFile(&doc, name, lossy, slot_pos, slot_gen);
        (void)detail::ReplaceOrAsk(staged, staged_len, doc, "opened in notes");
    }
    else
    {
        detail::AnnounceLoad(false, false, detail::g_doc, nullptr);
    }
    duetos::drivers::video::CompositorUnlock();
    return ok;
}

void NotesInit(duetos::drivers::video::WindowHandle handle)
{
    g_handle = handle;
    BindToolbarOnce();
    const u32 pub_hwnd = duetos::drivers::video::WindowPublicHandle(handle);
    const u32 a11y_win_id = (pub_hwnd != 0u) ? pub_hwnd
                                             : ((handle != duetos::drivers::video::kWindowInvalid)
                                                    ? (handle + 1u)
                                                    : duetos::accessibility::kInvalidWindowId);
    if (g_notes_a11y_window_id != duetos::accessibility::kInvalidWindowId && g_notes_a11y_window_id != a11y_win_id)
    {
        (void)duetos::accessibility::GlobalA11yCompositor().CloseWindow(g_notes_a11y_window_id);
        g_notes_a11y_window_id = duetos::accessibility::kInvalidWindowId;
    }
    if (a11y_win_id != duetos::accessibility::kInvalidWindowId && detail::RegisterNotesA11y(a11y_win_id, 0u))
    {
        g_notes_a11y_window_id = a11y_win_id;
    }
    duetos::drivers::video::WindowSetContentDraw(handle, DrawFn, nullptr);
    duetos::drivers::video::WindowSetWheelHandler(handle, NotesOnWheel);
    duetos::drivers::video::DndRegisterDropTarget(handle, NotesOnDrop,
                                                  1u << static_cast<u32>(duetos::drivers::video::DndKind::FileEntry));

    // Seed with a short greeting so the window isn't blank at
    // boot — also gives the smoke harness a deterministic
    // string to grep for ("DuetOS Notes"). Cursor lands at the
    // end so the user can start typing immediately.
    const char kInit[] = "DuetOS Notes v1\nArrow keys move, Home/End/Del work.\n";
    for (const char* p = kInit; *p != 0; ++p)
    {
        InsertAtCursor(*p);
    }
    // The boot greeting is a fresh-state seed, not a user edit —
    // clear the dirty flag so the status footer doesn't show
    // "*MOD" the moment the desktop comes up.
    g_dirty = false;
}

duetos::drivers::video::WindowHandle NotesWindow()
{
    return g_handle;
}

void NotesMouseInput(duetos::u32 cx, duetos::u32 cy, duetos::u8 button_mask)
{
    using duetos::drivers::input::kMouseButtonLeft;
    if (g_handle == duetos::drivers::video::kWindowInvalid)
        return;
    duetos::u32 client_x = 0, client_y = 0, client_w = 0, client_h = 0;
    if (!duetos::drivers::video::WindowGetClientRect(g_handle, &client_x, &client_y, &client_w, &client_h))
        return;
    if (client_w == 0 || client_h == 0)
        return;
    RebindToolbarBounds(client_x, client_y, client_w, client_h);

    const bool left_down = (button_mask & kMouseButtonLeft) != 0;
    const bool press_edge = left_down && !g_prev_left_down;
    const bool release_edge = !left_down && g_prev_left_down;
    g_prev_left_down = left_down;

    const bool inside_window =
        (cx >= client_x && cx < client_x + client_w && cy >= client_y && cy < client_y + client_h);
    if (inside_window)
    {
        const Event m{EventKind::MouseMove, cx, cy, 0u, 0u};
        g_notes.DispatchEvent(m);
    }
    if (press_edge && inside_window)
    {
        const FindBarGeom fbg = ComputeFindBarGeom(client_x, client_y, client_w);
        if (fbg.visible && cy >= fbg.bar_y && cy < fbg.bar_y + fbg.bar_h)
        {
            if (cx >= fbg.close_x && cx < fbg.close_x + fbg.close_w)
            {
                NotesCloseFindBar();
            }
            else if (cx >= fbg.next_x && cx < fbg.next_x + fbg.next_w)
            {
                if (!g_find_bar_focused)
                    ReportFindBarFocusToNarrator();
                g_find_bar_focused = true;
                NotesFindNext();
            }
            else if (cx >= fbg.box_x && cx < fbg.box_x + fbg.box_w)
            {
                if (!g_find_bar_focused)
                    ReportFindBarFocusToNarrator();
                g_find_bar_focused = true;
            }
            return;
        }
        if (cy >= client_y + EditorTopOffset())
            g_find_bar_focused = false;
        const Event d{EventKind::MouseDown, cx, cy, 0u, 0u};
        g_notes.DispatchEvent(d);
    }
    if (release_edge)
    {
        // Always dispatch MouseUp so a button pressed inside the
        // toolbar and dragged off clears its Pressed flag.
        const Event u{EventKind::MouseUp, cx, cy, 0u, 0u};
        g_notes.DispatchEvent(u);
    }
}

bool NotesFeedChar(char c)
{
    // A shell `su` / `login` may have replaced the session since the
    // document was bound to it: then the document is dropped, not edited.
    if (duetos::core::LoginDesktopFollowSession())
        return true;
    if (g_find_bar_open && g_find_bar_focused)
    {
        const u8 uc = static_cast<u8>(c);
        if (uc == 0x08)
        {
            if (g_find_query_len > 0)
            {
                g_find_query[--g_find_query_len] = '\0';
                char qcopy[64];
                u32 qi = 0;
                for (; qi < g_find_query_len && qi + 1 < sizeof(qcopy); ++qi)
                    qcopy[qi] = g_find_query[qi];
                qcopy[qi] = '\0';
                NotesFindSet(qcopy);
            }
            return true;
        }
        if (c == '\n' || c == '\r')
        {
            NotesFindNext();
            return true;
        }
        if (uc >= 0x20U && uc <= 0x7EU)
        {
            if (g_find_query_len + 1U < sizeof(g_find_query))
            {
                char qcopy[64];
                u32 qi = 0;
                for (; qi < g_find_query_len && qi + 1 < sizeof(qcopy); ++qi)
                    qcopy[qi] = g_find_query[qi];
                qcopy[qi++] = c;
                qcopy[qi] = '\0';
                NotesFindSet(qcopy);
            }
            return true;
        }
        return false;
    }
    bool consumed = false;
    if (static_cast<u8>(c) == 0x08)
    {
        PushUndo();
        if (!DeleteSelectionIfAny())
            BackspaceAtCursor();
        consumed = true;
    }
    else if (c == 0x0A)
    {
        PushUndo();
        DeleteSelectionIfAny();
        InsertAtCursor('\n');
        consumed = true;
    }
    else
    {
        const u8 uc = static_cast<u8>(c);
        if (uc >= 0x20 && uc <= 0x7E)
        {
            PushUndo();
            DeleteSelectionIfAny();
            InsertAtCursor(c);
            consumed = true;
        }
    }
    if (consumed)
    {
        AutoScrollIntoView();
    }
    return consumed;
}

bool NotesFeedKey(u16 keycode, u8 modifiers)
{
    // Same session check as NotesFeedChar: a key never acts on the
    // previous session's document.
    if (duetos::core::LoginDesktopFollowSession())
        return true;
    using namespace duetos::drivers::input;
    const bool shift = (modifiers & kKeyModShift) != 0;
    const bool ctrl = (modifiers & kKeyModCtrl) != 0;

    auto pre_motion = [&]()
    {
        if (shift)
        {
            if (g_sel_anchor == kNoSelection)
                g_sel_anchor = static_cast<i32>(g_cursor);
        }
        else
        {
            g_sel_anchor = kNoSelection;
        }
    };

    bool consumed = true;
    switch (keycode)
    {
    case kKeyF3:
        if (g_find_query_len > 0)
            NotesFindNext();
        return true;
    case kKeyEsc:
        if (NotesCloseFindBar())
            return true;
        return false;
    case kKeyArrowLeft:
        pre_motion();
        if (ctrl)
            MoveWordLeft();
        else
            MoveLeft();
        break;
    case kKeyArrowRight:
        pre_motion();
        if (ctrl)
            MoveWordRight();
        else
            MoveRight();
        break;
    case kKeyArrowUp:
        pre_motion();
        MoveUp();
        break;
    case kKeyArrowDown:
        pre_motion();
        MoveDown();
        break;
    case kKeyPageUp:
        pre_motion();
        MovePage(true);
        break;
    case kKeyPageDown:
        pre_motion();
        MovePage(false);
        break;
    case kKeyHome:
        pre_motion();
        if (ctrl)
            MoveDocStart();
        else
            MoveHome();
        break;
    case kKeyEnd:
        pre_motion();
        if (ctrl)
            MoveDocEnd();
        else
            MoveEnd();
        break;
    case kKeyDelete:
        PushUndo();
        if (!DeleteSelectionIfAny())
            DeleteAtCursor();
        break;
    default:
        consumed = false;
        break;
    }
    if (consumed)
    {
        AutoScrollIntoView();
    }
    return consumed;
}

bool NotesUndo()
{
    if (g_undo_count == 0)
        return false;
    --g_undo_count;
    const UndoFrame& f = g_undo[g_undo_count];
    g_len = (f.len < kBufCap) ? f.len : kBufCap;
    for (u32 i = 0; i < g_len; ++i)
    {
        g_buf[i] = f.buf[i];
    }
    g_cursor = (f.cursor <= g_len) ? f.cursor : g_len;
    g_sel_anchor = f.sel_anchor;
    detail::g_doc = f.doc;
    // Recovered text is unsaved unless it was clean when the frame was
    // pushed AND nothing was saved since (a save makes older text differ
    // from disk). Undoing a load therefore brings replaced unsaved edits
    // back as *MOD, so the close prompt still protects them.
    g_dirty = f.dirty || f.save_epoch != detail::g_save_epoch;
    AutoScrollIntoView();
    return true;
}

bool NotesNew()
{
    // Start a fresh blank document. Undoable (PushUndo snapshots
    // the current buffer first) so an accidental Ctrl+N is one
    // Ctrl+Z away. A brand-new empty doc is "clean" — there's
    // nothing unsaved until the user types.
    PushUndo(/*force=*/true);
    g_len = 0;
    g_cursor = 0;
    g_sel_anchor = kNoSelection;
    g_dirty = false;
    // A new document is the user's own notes again: Save writes it there.
    detail::SetDocState(&detail::g_doc, detail::DocOrigin::UserNotes, nullptr, false);
    AutoScrollIntoView();
    duetos::drivers::video::NotifyShow("notes: new document");
    return true;
}

void NotesResetForLogout()
{
    // Not NotesNew: that one pushes the document onto the undo ring so
    // Ctrl+Z brings it back. Here the document, every undo frame and the
    // find query are scrubbed (volatile stores, so the compiler cannot drop
    // them as dead), and nothing is left that could restore them.
    volatile char* doc = g_buf;
    for (u32 i = 0; i < kBufCap; ++i)
    {
        doc[i] = '\0';
    }
    for (u32 f = 0; f < kUndoCap; ++f)
    {
        volatile char* frame = g_undo[f].buf;
        for (u32 i = 0; i < kBufCap; ++i)
        {
            frame[i] = '\0';
        }
        g_undo[f].len = 0;
        g_undo[f].cursor = 0;
        g_undo[f].sel_anchor = kNoSelection;
        g_undo[f].tick = 0;
        g_undo[f].save_epoch = 0;
        g_undo[f].dirty = false;
        g_undo[f].barrier = false;
        // An opened file's path must not outlive the session either.
        g_undo[f].doc = detail::DocState{};
    }
    detail::g_doc = detail::DocState{};
    // A load still waiting on its Discard / Cancel dialog holds staged text,
    // a save waiting on its Overwrite / Cancel dialog the opened file's path.
    detail::DropPendingLoad();
    detail::DropPendingSave();
    volatile char* query = g_find_query;
    for (u32 i = 0; i < sizeof(g_find_query); ++i)
    {
        query[i] = '\0';
    }
    g_undo_count = 0;
    g_find_query_len = 0;
    g_find_bar_open = false;
    g_find_bar_focused = false;
    g_len = 0;
    g_cursor = 0;
    g_sel_anchor = kNoSelection;
    g_dirty = false;
    g_view_top = 0;
}

bool NotesIsDirty()
{
    return g_dirty;
}

bool NotesIsReadOnly()
{
    return detail::SaveNeedsAsk(detail::g_doc) == detail::SaveAsk::ReadOnly;
}

u32 NotesCopyDocument(char* out, u32 cap)
{
    if (out == nullptr || cap == 0)
    {
        return 0;
    }
    const u32 n = (g_len < cap) ? g_len : cap;
    for (u32 i = 0; i < n; ++i)
    {
        out[i] = g_buf[i];
    }
    return n;
}

namespace detail
{

void PushUndoSnapshot()
{
    PushUndo(/*force=*/true);
}

void RebindUndoFrames(const DocState& before, const DocState& after)
{
    for (u32 f = 0; f < g_undo_count && f < kUndoCap; ++f)
    {
        if (DocSame(g_undo[f].doc, before))
        {
            g_undo[f].doc = after;
        }
    }
}

} // namespace detail

u32 NotesCopyToClipboard()
{
    using duetos::drivers::video::kWindowClipboardMax;
    char tmp[kWindowClipboardMax + 1];
    // Selection-aware copy: when a selection is live + non-empty,
    // copy [min(anchor, cursor), max(anchor, cursor)) instead of
    // the whole buffer. The empty-selection / no-selection
    // fallback preserves the v0 "Ctrl+C copies everything"
    // behaviour so a fresh user always gets something useful on
    // the clipboard.
    u32 lo = 0;
    u32 hi = g_len;
    if (g_sel_anchor != kNoSelection && static_cast<u32>(g_sel_anchor) != g_cursor)
    {
        lo = static_cast<u32>(g_sel_anchor);
        hi = g_cursor;
        if (lo > hi)
        {
            const u32 t = lo;
            lo = hi;
            hi = t;
        }
    }
    const u32 span = (hi > lo) ? hi - lo : 0;
    const u32 cap = (span < kWindowClipboardMax) ? span : kWindowClipboardMax;
    for (u32 i = 0; i < cap; ++i)
    {
        tmp[i] = g_buf[lo + i];
    }
    tmp[cap] = '\0';
    duetos::drivers::video::WindowClipboardSetText(tmp);
    return cap;
}

u32 NotesPasteFromClipboard()
{
    using duetos::drivers::video::kWindowClipboardMax;
    char tmp[kWindowClipboardMax + 1];
    const u32 got = duetos::drivers::video::WindowClipboardGetText(tmp, kWindowClipboardMax);
    if (got == 0)
    {
        return 0;
    }
    tmp[got] = '\0';
    u32 inserted = 0;
    for (u32 i = 0; i < got; ++i)
    {
        const char c = tmp[i];
        if (c == '\n' || (static_cast<u8>(c) >= 0x20 && static_cast<u8>(c) <= 0x7E))
        {
            InsertAtCursor(c);
            ++inserted;
        }
    }
    return inserted;
}

void NotesSelfTest()
{
    using duetos::arch::SerialWrite;
    using duetos::drivers::input::kKeyArrowDown;
    using duetos::drivers::input::kKeyArrowLeft;
    using duetos::drivers::input::kKeyArrowRight;
    using duetos::drivers::input::kKeyArrowUp;
    using duetos::drivers::input::kKeyDelete;
    using duetos::drivers::input::kKeyEnd;
    using duetos::drivers::input::kKeyHome;

    // Save the live buffer so the post-Init greeting survives
    // the scratch-state the test produces. 4 KiB on the boot
    // stack is well within the kernel thread's frame budget.
    char saved_buf[kNotesBufCap];
    const u32 saved_len = g_len;
    const u32 saved_cursor = g_cursor;
    for (u32 i = 0; i < saved_len; ++i)
    {
        saved_buf[i] = g_buf[i];
    }

    const bool saved_dirty = g_dirty;

    g_len = 0;
    g_cursor = 0;
    g_dirty = false;

    bool pass = true;
    u32 failed_step = 0;
    u32 step = 0;
    auto check = [&](bool ok)
    {
        ++step;
        if (!ok && pass)
        {
            pass = false;
            failed_step = step;
        }
    };

    // Dirty flag starts false on a fresh test buffer.
    check(!g_dirty); // dirty/0

    // Build "abc\ndef": two lines, cursor should end at 7.
    NotesFeedChar('a');
    NotesFeedChar('b');
    NotesFeedChar('c');
    NotesFeedChar('\n');
    NotesFeedChar('d');
    NotesFeedChar('e');
    NotesFeedChar('f');
    check(g_len == 7 && g_cursor == 7); // 1

    // Home on the second line lands on the 'd'.
    MoveHome();
    check(g_cursor == 4); // 2

    // Left across the newline, then Right back.
    MoveLeft();
    check(g_cursor == 3); // 3
    MoveRight();
    check(g_cursor == 4); // 4

    // End of the second logical line.
    MoveEnd();
    check(g_cursor == 7); // 5

    // Up preserves column (col 3 on "def" -> col 3 on "abc").
    MoveUp();
    check(g_cursor == 3); // 6
    // Down symmetric.
    MoveDown();
    check(g_cursor == 7); // 7

    // Insert 'X' at the tail, then Backspace removes it.
    NotesFeedChar('X');
    check(g_len == 8 && g_buf[7] == 'X' && g_cursor == 8); // 8
    NotesFeedChar(0x08);
    check(g_len == 7 && g_cursor == 7); // 9

    // Delete at end is a no-op.
    NotesFeedKey(kKeyDelete);
    check(g_len == 7 && g_cursor == 7); // 10

    // Delete mid-buffer: Home to line 2, Delete removes 'd'.
    MoveHome();
    NotesFeedKey(kKeyDelete);
    check(g_len == 6 && g_buf[4] == 'e' && g_cursor == 4); // 11

    // Up from col 0 of line 2 lands on col 0 of line 1.
    NotesFeedKey(kKeyArrowUp);
    check(g_cursor == 0); // 12

    // Right 3 places, then insert at the '\n' boundary shifts tail.
    NotesFeedKey(kKeyArrowRight);
    NotesFeedKey(kKeyArrowRight);
    NotesFeedKey(kKeyArrowRight);
    check(g_cursor == 3); // 13
    NotesFeedChar('Z');
    check(g_len == 7 && g_buf[3] == 'Z' && g_buf[4] == '\n'); // 14

    // End on line 1 (after insert) lands at index 4 (the '\n').
    MoveEnd();
    check(g_cursor == 4); // 15

    // Dirty flag is true after edits.
    check(g_dirty); // 16

    // LogicalCursor reports L:1 C:5 here (line 1, column 5 of
    // "abZcZ\nef" — wait, the buffer is "abZc\nef" — cursor at
    // index 4 is the '\n', logical col 5 of line 1).
    {
        const auto lp = LogicalCursor();
        check(lp.line == 1 && lp.col == 5); // 17
    }
    // Total logical lines = 2.
    check(LogicalLineCount() == 2); // 18

    // Word count for "abZc\nef" — two whitespace-delimited words.
    check(WordCount() == 2); // 19

    // Inserting whitespace doesn't bump word count.
    NotesFeedChar(' ');
    NotesFeedChar(' ');
    check(WordCount() == 2); // 20

    // ...but a non-ws after a ws starts a new word.
    NotesFeedChar('X');
    check(WordCount() == 3); // 21

    // Word-snap: build a known buffer "hello world foo_bar", then
    // snap-test at indices that land inside / on word boundaries /
    // on whitespace. WordSnapAt should set [lo, hi) on a hit and
    // leave state alone on a miss.
    g_len = 0;
    g_cursor = 0;
    g_sel_anchor = kNoSelection;
    const char kSnap[] = "hello world foo_bar";
    for (u32 i = 0; kSnap[i] != '\0'; ++i)
        InsertAtCursor(kSnap[i]);
    // Click inside "hello" — selection becomes [0, 5).
    check(WordSnapAt(2));                      // 22
    check(g_sel_anchor == 0 && g_cursor == 5); // 23
    // Click on the space at index 5 — non-word, no change.
    g_sel_anchor = kNoSelection;
    g_cursor = 0;
    check(!WordSnapAt(5));                                // 24
    check(g_sel_anchor == kNoSelection && g_cursor == 0); // 25
    // Click inside "foo_bar" — selection [12, 19), underscore is a
    // word char so the whole identifier snaps.
    check(WordSnapAt(15));                       // 26
    check(g_sel_anchor == 12 && g_cursor == 19); // 27
    // Click past end-of-buffer — no-op.
    g_sel_anchor = kNoSelection;
    g_cursor = 0;
    check(!WordSnapAt(g_len));           // 28
    check(g_sel_anchor == kNoSelection); // 29

    // NotesNew clears to a fresh, clean, empty document.
    g_len = 0;
    g_cursor = 0;
    g_sel_anchor = kNoSelection;
    for (const char* s = "scratch"; *s != '\0'; ++s)
        InsertAtCursor(*s);
    check(g_len == 7 && g_dirty); // 30: typed -> dirty
    NotesNew();
    check(g_len == 0);                   // 31
    check(g_cursor == 0);                // 32
    check(g_sel_anchor == kNoSelection); // 33
    check(!g_dirty);                     // 34: fresh doc is clean

    // Pass D: drive a synthetic click through the toolbar's
    // WidgetGroup and confirm the NEW button's callback fires
    // (verified by typing into the buffer first, then clicking
    // — NotesNew clears the buffer to 0 bytes). Anchor the
    // toolbar at (0, 22, 380, 200) — same shape the live
    // boot-time window registration uses.
    BindToolbarOnce();
    RebindToolbarBounds(0U, 22U, 380U, 200U);
    g_len = 0;
    g_cursor = 0;
    g_sel_anchor = kNoSelection;
    g_dirty = false;
    for (const char* s = "click-target"; *s != '\0'; ++s)
        InsertAtCursor(*s);
    check(g_len == 12 && g_dirty); // 35
    // Centre of the NEW button (index 0). Bounds are
    // {0+kToolbarPadX, 22+kToolbarPadY, kToolbarBtnW, kToolbarBtnH}.
    const duetos::u32 nbx = kToolbarPadX + kToolbarBtnW / 2U;
    const duetos::u32 nby = 22U + kToolbarPadY + kToolbarBtnH / 2U;
    const Event move{EventKind::MouseMove, nbx, nby, 0U, 0U};
    const Event down{EventKind::MouseDown, nbx, nby, 0U, 0U};
    const Event up{EventKind::MouseUp, nbx, nby, 0U, 0U};
    check(g_notes.DispatchEvent(move) == EventResult::Consumed); // 36
    check(g_notes.DispatchEvent(down) == EventResult::Consumed); // 37
    check(g_notes.DispatchEvent(up) == EventResult::Consumed);   // 38
    // NEW callback ran -> buffer cleared, dirty bit reset.
    check(g_len == 0 && !g_dirty); // 39

    // Inline Find bar + status line + smooth wheel self-tests.
    {
        g_len = 0;
        g_cursor = 0;
        g_sel_anchor = kNoSelection;
        for (const char* s = "alpha beta\nAlpha gamma\nalpha"; *s != '\0'; ++s)
            InsertAtCursor(*s);
        g_cursor = 0;
        g_sel_anchor = kNoSelection;
        RefreshStatusText();
        check(ux::ContainsCi(g_status_text, "Ln 1, Col 1 | 28 chars"));
        NotesOpenFindBar();
        check(NotesFindBarIsOpen());
        NotesFeedChar('a');
        NotesFeedChar('l');
        u32 total = 0;
        u32 cur = 0;
        check(NotesFindStats(&total, &cur) && total == 3U && cur == 1U);
        NotesFeedChar('\n'); // Enter -> next match
        check(NotesFindStats(&total, &cur) && cur == 2U);
        check(NotesFeedKey(duetos::drivers::input::kKeyF3, 0U));
        check(NotesFindStats(&total, &cur) && cur == 3U);
        check(NotesFeedKey(duetos::drivers::input::kKeyEsc, 0U));
        check(!NotesFindBarIsOpen());
        NotesFindSet(nullptr);
    }

    // Drop by volume path: a Files drag from a subdirectory sends
    // "/SUB/NAME.TXT", and NotesOnDrop hands payload.text unchanged to
    // StageLoadFromPath. Plant a file in a subdirectory and load it by
    // that exact payload. SKIPs without FAT32 -- which is the case at the
    // boot call (the UI self-tests run before storage is probed), so the
    // PASS line says whether it ran.
    namespace fat = duetos::fs::fat32;
    const bool drop_ran = fat::Fat32Volume(0) != nullptr;
    {
        const fat::Volume* fv = fat::Fat32Volume(0);
        if (fv != nullptr)
        {
            constexpr const char kDir[] = "NTDROPSB";
            constexpr const char kFile[] = "NTDROPSB/NTDROP.TXT";
            constexpr const char kBody[] = "notes-drop-subdir";
            fat::Fat32DeleteAtPath(fv, kFile);
            fat::DirEntry dprobe;
            if (!fat::Fat32LookupPath(fv, kDir, &dprobe))
                (void)fat::Fat32MkdirAtPath(fv, kDir);
            const bool planted =
                fat::Fat32CreateAtPath(fv, kFile, kBody, sizeof(kBody) - 1) == static_cast<i64>(sizeof(kBody) - 1);
            check(planted);
            static char staged[detail::kBufCap];
            u32 staged_len = 0;
            const bool loaded =
                planted && detail::StageLoadFromPath("/NTDROPSB/NTDROP.TXT", staged, detail::kBufCap, &staged_len);
            bool same = loaded && staged_len == sizeof(kBody) - 1;
            for (u32 i = 0; same && i < staged_len; ++i)
                same = (staged[i] == kBody[i]);
            check(same);
            fat::Fat32DeleteAtPath(fv, kFile);
            (void)fat::Fat32RmdirAtPath(fv, kDir);
        }
    }

    // Restore pre-test state.
    g_len = saved_len;
    g_cursor = saved_cursor;
    g_dirty = saved_dirty;
    for (u32 i = 0; i < saved_len; ++i)
    {
        g_buf[i] = saved_buf[i];
    }

    g_self_test_passed = pass;
    if (pass)
    {
        SerialWrite("[notes] self-test OK (insert + nav + dirty flag + status counts + new-doc + widget-click + ");
        SerialWrite(drop_ran ? "drop-path)\n" : "drop-path SKIP: no FAT32 volume)\n");
        SerialWrite("[notes-selftest] PASS\n");
    }
    else
    {
        char msg[64] = "[notes] self-test FAILED at step ";
        u32 o = 33;
        if (failed_step == 0)
        {
            msg[o++] = '?';
        }
        else
        {
            char tmp[8];
            u32 n = 0;
            u32 v = failed_step;
            while (v > 0 && n < sizeof(tmp))
            {
                tmp[n++] = static_cast<char>('0' + (v % 10));
                v /= 10;
            }
            for (u32 i = 0; i < n; ++i)
            {
                msg[o++] = tmp[n - 1 - i];
            }
        }
        msg[o++] = '\n';
        msg[o] = '\0';
        SerialWrite(msg);
        SerialWrite("[notes-selftest] FAIL\n");
    }
}

bool NotesSelfTestPassed()
{
    return g_self_test_passed;
}

// ---------------------------------------------------------------
// Find / Find-Next — case-insensitive substring search across the
// live buffer. Stores the query so a follow-up F3 / Ctrl+G can
// step to the next match; selection painter highlights each match
// via the existing g_sel_anchor + g_cursor band.
// ---------------------------------------------------------------

namespace
{

// Highlight the match at [pos, pos + qlen): cursor lands at the
// match's tail, selection anchor at the head. Mirrors the
// pattern Shift+End / Shift+Home use for selections.
void SelectMatchAt(u32 pos)
{
    detail::g_sel_anchor = static_cast<i32>(pos);
    detail::g_cursor = pos + g_find_query_len;
    AutoScrollIntoView();
}

} // namespace

bool NotesFindSet(const char* query)
{
    using detail::g_buf;
    using detail::g_cursor;
    using detail::g_len;
    using detail::g_sel_anchor;
    using detail::kNoSelection;
    g_find_query_len = 0;
    if (query == nullptr)
    {
        g_find_query[0] = '\0';
        g_sel_anchor = kNoSelection;
        return false;
    }
    for (u32 i = 0; i + 1 < sizeof(g_find_query) && query[i] != '\0'; ++i)
    {
        g_find_query[i] = query[i];
        g_find_query_len = i + 1;
    }
    g_find_query[g_find_query_len] = '\0';
    if (g_find_query_len == 0)
    {
        g_sel_anchor = kNoSelection;
        return false;
    }
    // Search forward from the anchor when incrementally typing inside
    // the Find bar (so "a" -> "al" extends the current match in place),
    // otherwise from the cursor; wrap once from byte 0 if needed.
    u32 start = (g_cursor <= g_len) ? g_cursor : 0;
    if (g_find_bar_focused && g_sel_anchor != kNoSelection)
    {
        const u32 anchor = static_cast<u32>(g_sel_anchor);
        if (anchor <= g_len)
            start = anchor;
    }
    u32 pos = ux::FindForwardCi(g_buf, g_len, start, g_find_query, g_find_query_len);
    if (pos == static_cast<u32>(-1) && start > 0)
        pos = ux::FindForwardCi(g_buf, g_len, 0U, g_find_query, g_find_query_len);
    if (pos == static_cast<u32>(-1))
    {
        g_sel_anchor = kNoSelection;
        return false;
    }
    SelectMatchAt(pos);
    return true;
}

bool NotesFindNext()
{
    using detail::g_buf;
    using detail::g_cursor;
    using detail::g_len;
    using detail::g_sel_anchor;
    using detail::kNoSelection;
    if (g_find_query_len == 0)
        return false;
    // Step past the current cursor so an existing selection's
    // tail position doesn't trivially re-match.
    const u32 start = (g_cursor < g_len) ? g_cursor : 0;
    u32 pos = ux::FindForwardCi(g_buf, g_len, start, g_find_query, g_find_query_len);
    if (pos == static_cast<u32>(-1))
        pos = ux::FindForwardCi(g_buf, g_len, 0U, g_find_query, g_find_query_len);
    if (pos == static_cast<u32>(-1))
    {
        g_sel_anchor = kNoSelection;
        return false;
    }
    SelectMatchAt(pos);
    return true;
}

bool NotesFindStats(u32* total_out, u32* current_out)
{
    using detail::g_buf;
    using detail::g_cursor;
    using detail::g_len;
    const u32 head_of_current = (g_cursor >= g_find_query_len) ? g_cursor - g_find_query_len : static_cast<u32>(-1);
    return ux::ComputeFindStats(g_buf, g_len, g_find_query, g_find_query_len, head_of_current, total_out, current_out);
}

const char* NotesFindQuery()
{
    return g_find_query;
}

void NotesOpenFindBar()
{
    g_find_bar_open = true;
    g_find_bar_focused = true;
    ReportFindBarFocusToNarrator();
}

void NotesToggleFindBar()
{
    if (!g_find_bar_open)
    {
        NotesOpenFindBar();
        return;
    }
    if (!g_find_bar_focused)
    {
        g_find_bar_focused = true;
        ReportFindBarFocusToNarrator();
        return;
    }
    NotesCloseFindBar();
}

bool NotesCloseFindBar()
{
    const bool was_open = g_find_bar_open || g_find_bar_focused;
    g_find_bar_open = false;
    g_find_bar_focused = false;
    return was_open;
}

bool NotesFindBarIsOpen()
{
    return g_find_bar_open;
}

void NotesSelectAll()
{
    using detail::g_buf;
    using detail::g_cursor;
    using detail::g_len;
    using detail::g_sel_anchor;
    if (g_len == 0)
        return;
    g_sel_anchor = 0;
    g_cursor = g_len;
    (void)g_buf;
}

void NotesGotoLine(u32 line_1based)
{
    using detail::g_buf;
    using detail::g_cursor;
    using detail::g_len;
    using detail::g_sel_anchor;
    using detail::kNoSelection;
    g_sel_anchor = kNoSelection;
    if (line_1based <= 1)
    {
        g_cursor = 0;
        return;
    }
    // Walk g_buf counting newlines; the start of line N is the
    // byte right after the (N-1)th newline. If the buffer has
    // fewer logical lines than `line_1based`, land on the start
    // of the last line (post the final newline, or the final
    // line head when no trailing newline).
    u32 line = 1;
    u32 i = 0;
    u32 last_line_head = 0;
    while (i < g_len)
    {
        if (g_buf[i] == '\n')
        {
            ++line;
            last_line_head = i + 1;
            if (line == line_1based)
            {
                g_cursor = i + 1;
                return;
            }
        }
        ++i;
    }
    g_cursor = last_line_head;
}

u32 NotesReplaceAll(const char* query, const char* replacement)
{
    using detail::g_buf;
    using detail::g_cursor;
    using detail::g_dirty;
    using detail::g_len;
    using detail::g_sel_anchor;
    using detail::kBufCap;
    using detail::kNoSelection;
    if (query == nullptr || query[0] == '\0' || g_len == 0)
        return 0;
    u32 qlen = 0;
    while (query[qlen] != '\0')
        ++qlen;
    if (qlen > g_len)
        return 0;
    const char* repl = (replacement == nullptr) ? "" : replacement;
    u32 rlen = 0;
    while (repl[rlen] != '\0')
        ++rlen;

    // Build the result into a scratch buffer, then copy back.
    // Bounded by kBufCap so the post-replace buffer can't overflow.
    char scratch[kBufCap];
    u32 sout = 0;
    u32 sin = 0;
    u32 count = 0;
    u32 first_pos = static_cast<u32>(-1);
    while (sin < g_len)
    {
        bool match = false;
        if (sin + qlen <= g_len)
        {
            match = true;
            for (u32 j = 0; j < qlen; ++j)
            {
                char ca = g_buf[sin + j];
                char cb = query[j];
                if (ca >= 'a' && ca <= 'z')
                    ca = static_cast<char>(ca - 32);
                if (cb >= 'a' && cb <= 'z')
                    cb = static_cast<char>(cb - 32);
                if (ca != cb)
                {
                    match = false;
                    break;
                }
            }
        }
        if (match)
        {
            // Bail out cleanly before applying any replacement whose expansion
            // would leave insufficient room for the untouched tail. That keeps
            // sout + (g_len - sin) <= kBufCap across the whole loop, so the
            // trailing copy below preserves 100% of the remaining document.
            const u64 rem_after = static_cast<u64>(g_len - (sin + qlen));
            if (static_cast<u64>(sout) + rlen + rem_after > kBufCap)
                break;
            for (u32 k = 0; k < rlen; ++k)
                scratch[sout++] = repl[k];
            if (first_pos == static_cast<u32>(-1))
                first_pos = sout - rlen;
            sin += qlen;
            ++count;
        }
        else
        {
            if (sout + 1 > kBufCap)
                break;
            scratch[sout++] = g_buf[sin++];
        }
    }
    if (count == 0)
        return 0;
    // Copy the rest of the buffer that wasn't scanned (only
    // happens when we bailed out on overflow above).
    while (sin < g_len && sout < kBufCap)
        scratch[sout++] = g_buf[sin++];

    for (u32 i = 0; i < sout; ++i)
        g_buf[i] = scratch[i];
    g_len = sout;
    g_cursor = (first_pos == static_cast<u32>(-1) || first_pos > g_len) ? g_len : first_pos + rlen;
    g_sel_anchor = kNoSelection;
    g_dirty = true;
    return count;
}

} // namespace duetos::apps::notes

#endif // DUETOS_NOTES_L10N_ONLY
