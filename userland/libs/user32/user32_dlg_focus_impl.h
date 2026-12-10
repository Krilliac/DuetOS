/*
 * userland/libs/user32/user32_dlg_focus_impl.h
 *
 * The child-control keyboard focus model of the PE32+ user32.dll: a
 * private part of user32.c, included once from it (it is not a
 * standalone header -- it uses user32.c's child-control table, dialog
 * state, paint helpers and syscall numbers, and must come after them).
 *
 * WHY THIS EXISTS. Child controls are userland-only handles
 * (USER32_CHILD_HANDLE_BASE..): the compositor only knows the top-level
 * window, so the kernel can neither focus a control nor address input
 * to one. This file gives controls a real focus anyway:
 *
 *   - s_child_focus names the focused control. SetFocus / GetFocus
 *     combine it with the kernel's top-level focus, send WM_KILLFOCUS /
 *     WM_SETFOCUS, and repaint the focus cue.
 *   - user32_route_input re-addresses every dequeued keyboard message
 *     from the top-level window to its focused control, and a left
 *     click to the standard BUTTON / EDIT control under the pointer,
 *     so DispatchMessage reaches the control's window procedure.
 *   - user32_dlg_handle_key is the dialog manager's keyboard half:
 *     Tab / Shift+Tab, arrow keys inside a WS_GROUP group, Enter (the
 *     default push button), Escape, and Alt+mnemonic -- all decided by
 *     the pure model in user32_dlg_focus_core.h.
 *   - The BUTTON and EDIT hooks give the standard controls their
 *     keyboard behaviour: Space clicks, auto check boxes and radio
 *     buttons update their state, EDIT keeps a caret and edits its
 *     text.
 *
 * Text is drawn by SYS_GDI_TEXT_OUT, which always uses the kernel's
 * 8 x 8 glyph cell for a window target; every text metric here is that
 * cell (U32F_CELL_W / U32F_CELL_H).
 *
 * Ownership / threading: the focus state (s_child_focus,
 * s_btn_space_down) is per-process and unsynchronized, like the rest
 * of user32.c's window tables -- it belongs to the thread that runs the
 * message loop. The navigation model is NOT shared: every operation
 * builds its own User32NavModel on its stack (about 2 KB), so two
 * threads navigating different dialogs, or a dialog / control
 * procedure that re-enters GetNextDlgTabItem from inside a click, never
 * see each other's model. Each function that owns a model is noinline
 * so no two models share a frame (every frame stays under the 4 KB
 * stack-probe threshold). Nothing allocates. Hot paths:
 * user32_route_input runs once per dequeued message and is a handful
 * of compares unless the message is a keyboard / left-button message
 * for a window that has child controls.
 */
#pragma once

#include "user32_dlg_focus_core.h"
#include "user32_dlg_font_core.h"

/* Defined later in user32.c. */
__declspec(dllexport) BOOL CheckDlgButton(HANDLE hDlg, int nIDButton, UINT uCheck);
__declspec(dllexport) UINT IsDlgButtonChecked(HANDLE hDlg, int nIDButton);
__declspec(dllexport) LRESULT DefDlgProcA(HANDLE hDlg, UINT msg, WPARAM w, LPARAM l);
static long long user32_caret_op_raw(unsigned op, long long arg1, long long arg2, long long arg3);

#define U32F_CELL_W 8
#define U32F_CELL_H 8

#define U32F_WM_SETFOCUS 0x0007u
#define U32F_WM_KILLFOCUS 0x0008u
#define U32F_WM_ENABLE 0x000Au
#define U32F_WM_SETFONT 0x0030u
#define U32F_WM_GETFONT 0x0031u
#define U32F_WM_GETDLGCODE 0x0087u
#define U32F_WM_KEYDOWN 0x0100u
#define U32F_WM_KEYUP 0x0101u
#define U32F_WM_CHAR 0x0102u
#define U32F_WM_SYSCHAR 0x0106u
#define U32F_WM_KEYLAST 0x0108u
#define U32F_WM_LBUTTONDOWN 0x0201u
#define U32F_WM_LBUTTONUP 0x0202u
#define U32F_WM_LBUTTONDBLCLK 0x0203u

#define U32F_VK_SHIFT 0x10
#define U32F_VK_SPACE 0x20u
#define U32F_VK_LEFT 0x25u
#define U32F_VK_UP 0x26u
#define U32F_VK_RIGHT 0x27u
#define U32F_VK_DOWN 0x28u

#define U32F_BM_GETCHECK 0x00F0u
#define U32F_BM_SETCHECK 0x00F1u
#define U32F_BM_GETSTATE 0x00F2u
#define U32F_BM_SETSTYLE 0x00F4u
#define U32F_BM_CLICK 0x00F5u
#define U32F_BN_CLICKED 0u
#define U32F_BN_SETFOCUS 6u
#define U32F_BN_KILLFOCUS 7u
#define U32F_BS_NOTIFY 0x4000u

#define U32F_EM_GETSEL 0x00B0u
#define U32F_EM_SETSEL 0x00B1u
#define U32F_EM_LIMITTEXT 0x00C5u
#define U32F_EM_SETPASSWORDCHAR 0x00CCu
#define U32F_EM_SETREADONLY 0x00CFu
#define U32F_EM_GETLIMITTEXT 0x00D5u
#define U32F_EN_SETFOCUS 0x0100u
#define U32F_EN_KILLFOCUS 0x0200u
#define U32F_EN_CHANGE 0x0300u

#define U32F_PAINT_FOCUS 0x1u
#define U32F_PAINT_DEFAULT 0x2u
#define U32F_PAINT_CHECKED 0x4u
#define U32F_PAINT_PRESSED 0x8u
#define U32F_PAINT_DISABLED 0x10u

#define U32F_RGB_FACE USER32_RGB(0xF0, 0xF2, 0xF5)
#define U32F_RGB_TEXT USER32_RGB(0x18, 0x1A, 0x20)
#define U32F_RGB_GRAY USER32_RGB(0x8C, 0x92, 0x9C)
#define U32F_RGB_ACCENT USER32_RGB(0x20, 0x56, 0xC8)
#define U32F_RGB_BORDER USER32_RGB(0x68, 0x72, 0x82)

/* The focused child control, or 0 when the focus is on a top-level
 * window (or nowhere). Only meaningful while its top-level owner holds
 * the kernel focus; see user32_get_focus_impl. */
static HANDLE s_child_focus;
/* The push button currently held down with the Space bar. */
static HANDLE s_btn_space_down;

/* One dialog's navigation model (dialog z-order): the child controls
 * of one parent and their s_child_ctrls slots. Caller-owned, built per
 * operation (user32_nav_build); 128 * 16 bytes. */
typedef struct
{
    User32NavItem items[USER32_CHILD_MAX];
    int slots[USER32_CHILD_MAX];
} User32NavModel;

#define USER32_NAV_NOINLINE __attribute__((noinline))

static HANDLE user32_child_handle_of(int slot)
{
    return (HANDLE)(unsigned long long)(USER32_CHILD_HANDLE_BASE + (unsigned long long)slot);
}

static HANDLE user32_kernel_focus(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)SYS_WIN_GET_FOCUS) : "memory");
    return (HANDLE)(unsigned long long)rv;
}

static HANDLE user32_kernel_set_focus(HANDLE h)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_SET_FOCUS), "D"((long long)(unsigned long long)h)
                     : "memory");
    return (HANDLE)(unsigned long long)rv;
}

/* The focused control if it is still alive, else 0 (and the stale
 * handle is dropped). */
static HANDLE user32_child_focus_get(void)
{
    if (s_child_focus != (HANDLE)0 && user32_child_slot(s_child_focus) < 0)
        s_child_focus = (HANDLE)0;
    return s_child_focus;
}

static int user32_child_is_enabled(const struct user32_child_ctrl* c)
{
    return (c->style & USER32_NAV_WS_DISABLED) == 0u;
}

/* Per-dialog base units; the system-font units for anything that is
 * not a dialog created from a DS_SETFONT template. */
static void user32_dlg_base_units_for(HANDLE hDlg, int* bx, int* by)
{
    const struct dlg_state* ds = dlg_state_for_hwnd(hDlg);
    *bx = (ds && ds->base_x > 0) ? ds->base_x : USER32_DLG_BASE_UNIT_X;
    *by = (ds && ds->base_y > 0) ? ds->base_y : USER32_DLG_BASE_UNIT_Y;
}

/* ------------------------------------------------------------------
 * Navigation model
 * ------------------------------------------------------------------ */

/* Fill `nm` with `parent`'s direct child controls in table (creation)
 * order and return the count. */
static int user32_nav_build(User32NavModel* nm, HANDLE parent)
{
    int n = 0;
    for (int i = 0; i < USER32_CHILD_MAX; ++i)
    {
        const struct user32_child_ctrl* c = &s_child_ctrls[i];
        User32NavItem* it;
        if (!c->in_use || c->parent != parent)
            continue;
        it = &nm->items[n];
        it->ctrl_id = c->ctrl_id;
        it->style = (c->style & ~USER32_NAV_WS_VISIBLE) | (c->visible ? USER32_NAV_WS_VISIBLE : 0u);
        it->def_style = 0u;
        it->mnemonic = 0u;
        switch (c->kind)
        {
        case USER32_CHILD_KIND_BUTTON:
            it->kind = (unsigned char)user32_nav_button_kind(c->style);
            it->def_style = ((c->style & 0x0Fu) == 0x1u) ? 1u : 0u;
            it->mnemonic = (unsigned short)user32_dlg_mnemonic_of(c->text);
            break;
        case USER32_CHILD_KIND_STATIC:
            it->kind = USER32_NAV_KIND_STATIC;
            it->mnemonic = (unsigned short)user32_dlg_mnemonic_of(c->text);
            break;
        case USER32_CHILD_KIND_EDIT:
            it->kind = USER32_NAV_KIND_EDIT;
            break;
        case USER32_CHILD_KIND_LISTVIEW:
        case USER32_CHILD_KIND_COMBO:
            it->kind = USER32_NAV_KIND_LIST;
            break;
        default:
            it->kind = USER32_NAV_KIND_OTHER;
            break;
        }
        nm->slots[n] = i;
        ++n;
    }
    return n;
}

/* Index in the built model of child handle `h`, or -1. */
static int user32_nav_index_of(const User32NavModel* nm, int n, HANDLE h)
{
    const int slot = user32_child_slot(h);
    if (slot < 0)
        return -1;
    for (int i = 0; i < n; ++i)
    {
        if (nm->slots[i] == slot)
            return i;
    }
    return -1;
}

/* ------------------------------------------------------------------
 * Painting
 * ------------------------------------------------------------------ */

static void user32_paint_outline(HANDLE top, int x, int y, int w, int h, unsigned color)
{
    if (w < 2 || h < 2)
        return;
    user32_gdi_fill_rect(top, x, y, w, 1, color);
    user32_gdi_fill_rect(top, x, y + h - 1, w, 1, color);
    user32_gdi_fill_rect(top, x, y, 1, h, color);
    user32_gdi_fill_rect(top, x + w - 1, y, 1, h, color);
}

/* U32F_PAINT_* state of a control. */
static unsigned user32_child_paint_flags(const struct user32_child_ctrl* c)
{
    const HANDLE self = user32_child_handle_of((int)(c - s_child_ctrls));
    const HANDLE focus = user32_child_focus_get();
    unsigned flags = 0u;
    if (focus == self)
        flags |= U32F_PAINT_FOCUS;
    if (!user32_child_is_enabled(c))
        flags |= U32F_PAINT_DISABLED;
    if (c->kind == USER32_CHILD_KIND_BUTTON)
    {
        const unsigned kind = user32_nav_button_kind(c->style);
        if (kind == USER32_NAV_KIND_PUSH)
        {
            /* A focused push button is the default while it has the
             * focus; otherwise the dialog's default id decides. */
            const int fslot = user32_child_slot(focus);
            const struct user32_child_ctrl* f = (fslot >= 0) ? &s_child_ctrls[fslot] : (struct user32_child_ctrl*)0;
            const int focus_is_push = f && f->parent == c->parent && f->kind == USER32_CHILD_KIND_BUTTON &&
                                      user32_nav_button_kind(f->style) == USER32_NAV_KIND_PUSH && f->visible &&
                                      user32_child_is_enabled(f);
            if (focus_is_push)
            {
                if (f == c)
                    flags |= U32F_PAINT_DEFAULT;
            }
            else
            {
                const struct dlg_state* ds = dlg_state_for_hwnd(c->parent);
                if (ds && ds->def_id != 0u && (UINT)c->ctrl_id == ds->def_id)
                    flags |= U32F_PAINT_DEFAULT;
            }
            if (s_btn_space_down == self)
                flags |= U32F_PAINT_PRESSED;
        }
        else if (kind == USER32_NAV_KIND_CHECK || kind == USER32_NAV_KIND_RADIO)
        {
            if (IsDlgButtonChecked(c->parent, c->ctrl_id) != 0u)
                flags |= U32F_PAINT_CHECKED;
        }
    }
    return flags;
}

/* BUTTON class: push button, check box, radio button, group box. */
static void user32_paint_button_ctrl(HANDLE top, const struct user32_child_ctrl* c, int x, int y, int w, int h,
                                     const char* label, unsigned llen)
{
    const unsigned flags = user32_child_paint_flags(c);
    const unsigned kind = user32_nav_button_kind(c->style);
    const unsigned fg = (flags & U32F_PAINT_DISABLED) ? U32F_RGB_GRAY : U32F_RGB_TEXT;
    const int text_y = y + (h > U32F_CELL_H + 2 ? (h - U32F_CELL_H) / 2 : 2);

    if (kind == USER32_NAV_KIND_CHECK || kind == USER32_NAV_KIND_RADIO)
    {
        const int box_y = y + (h > 14 ? (h - 12) / 2 : 0);
        user32_gdi_fill_rect(top, x, y, w, h, U32F_RGB_FACE);
        user32_gdi_fill_rect(top, x, box_y, 12, 12, (flags & U32F_PAINT_DISABLED) ? U32F_RGB_GRAY : U32F_RGB_BORDER);
        user32_gdi_fill_rect(top, x + 1, box_y + 1, 10, 10, USER32_RGB(0xFF, 0xFF, 0xFF));
        if (kind == USER32_NAV_KIND_RADIO)
        {
            /* Knock the corners out so a radio button reads as round. */
            user32_gdi_fill_rect(top, x, box_y, 2, 2, U32F_RGB_FACE);
            user32_gdi_fill_rect(top, x + 10, box_y, 2, 2, U32F_RGB_FACE);
            user32_gdi_fill_rect(top, x, box_y + 10, 2, 2, U32F_RGB_FACE);
            user32_gdi_fill_rect(top, x + 10, box_y + 10, 2, 2, U32F_RGB_FACE);
        }
        if (flags & U32F_PAINT_CHECKED)
            user32_gdi_fill_rect(top, x + 3, box_y + 3, 6, 6,
                                 (flags & U32F_PAINT_DISABLED) ? U32F_RGB_GRAY : U32F_RGB_ACCENT);
        if (llen > 0)
            user32_gdi_text_out(top, x + 18, text_y, label, llen, fg);
        if (flags & U32F_PAINT_FOCUS)
        {
            int fw = (int)llen * U32F_CELL_W + 4;
            if (fw > w - 16)
                fw = w - 16;
            user32_paint_outline(top, x + 16, text_y - 2, fw, U32F_CELL_H + 4, U32F_RGB_BORDER);
        }
        return;
    }
    if (kind == USER32_NAV_KIND_GROUPBOX)
    {
        user32_paint_outline(top, x, y + U32F_CELL_H / 2, w, h - U32F_CELL_H / 2, USER32_RGB(0xB8, 0xC0, 0xCC));
        if (llen > 0)
        {
            user32_gdi_fill_rect(top, x + 8, y, (int)llen * U32F_CELL_W + 8, U32F_CELL_H, U32F_RGB_FACE);
            user32_gdi_text_out(top, x + 12, y, label, llen, fg);
        }
        return;
    }
    {
        const int is_def = (flags & U32F_PAINT_DEFAULT) != 0u;
        const int inset = is_def ? 2 : 1;
        unsigned face = is_def ? U32F_RGB_ACCENT : USER32_RGB(0xE2, 0xE6, 0xEC);
        unsigned text = is_def ? USER32_RGB(0xFF, 0xFF, 0xFF) : fg;
        if (flags & U32F_PAINT_PRESSED)
            face = is_def ? USER32_RGB(0x18, 0x40, 0x98) : USER32_RGB(0xC8, 0xCE, 0xD8);
        user32_gdi_fill_rect(top, x, y, w, h, is_def ? USER32_RGB(0x14, 0x36, 0x80) : USER32_RGB(0x88, 0x90, 0x9E));
        if (w > 2 * inset && h > 2 * inset)
            user32_gdi_fill_rect(top, x + inset, y + inset, w - 2 * inset, h - 2 * inset, face);
        if (llen > 0)
        {
            int tx = x + (w - (int)llen * U32F_CELL_W) / 2;
            if (tx < x + 3)
                tx = x + 3;
            user32_gdi_text_out(top, tx, y + (h - U32F_CELL_H) / 2, label, llen, text);
        }
        if ((flags & U32F_PAINT_FOCUS) && w > 10 && h > 10)
            user32_paint_outline(top, x + 3, y + 3, w - 6, h - 6,
                                 is_def ? USER32_RGB(0xC8, 0xD8, 0xF8) : U32F_RGB_BORDER);
    }
}

static int user32_edit_is_multiline(const struct user32_child_ctrl* c)
{
    return (c->style & USER32_EDIT_ES_MULTILINE) != 0u || c->h > 28;
}

static unsigned user32_edit_cols(const struct user32_child_ctrl* c)
{
    const int cols = (c->w - 8) / U32F_CELL_W;
    return (unsigned)(cols < 1 ? 1 : cols);
}

/* EDIT class. Draws the raw text (an '&' in an edit field is content,
 * not a mnemonic), the focus border, and scrolls a single-line field
 * so the caret stays visible. */
static void user32_paint_edit_ctrl(HANDLE top, const struct user32_child_ctrl* c, int x, int y, int w, int h)
{
    static char s_mask[128];
    const unsigned flags = user32_child_paint_flags(c);
    const unsigned len = user32_edit_len(c->text, (unsigned)sizeof(c->text));
    const unsigned cols = user32_edit_cols(c);
    const unsigned fg = (flags & U32F_PAINT_DISABLED) ? U32F_RGB_GRAY : U32F_RGB_TEXT;
    const int inactive = (flags & U32F_PAINT_DISABLED) != 0u || (c->style & USER32_EDIT_ES_READONLY) != 0u;

    user32_gdi_fill_rect(top, x, y, w, h, (flags & U32F_PAINT_FOCUS) ? U32F_RGB_ACCENT : U32F_RGB_BORDER);
    if (w > 2 && h > 2)
        user32_gdi_fill_rect(top, x + 1, y + 1, w - 2, h - 2, inactive ? U32F_RGB_FACE : USER32_RGB(0xFF, 0xFF, 0xFF));
    if (len == 0u)
        return;
    if (user32_edit_is_multiline(c))
    {
        unsigned start = 0u;
        int ry = y + 4;
        while (start < len && ry + U32F_CELL_H + 2 <= y + h)
        {
            unsigned end = start;
            while (end < len && c->text[end] != '\n' && end - start < cols)
                ++end;
            if (end > start)
                user32_gdi_text_out(top, x + 4, ry, c->text + start, end - start, fg);
            ry += 12;
            start = (end < len && c->text[end] == '\n') ? end + 1u : end;
        }
        return;
    }
    {
        const unsigned first = (flags & U32F_PAINT_FOCUS) ? user32_edit_first_visible(c->edit_caret, cols) : 0u;
        unsigned n = (first < len) ? len - first : 0u;
        const char* text = c->text + ((first < len) ? first : len);
        if (n > cols)
            n = cols;
        if ((c->style & USER32_EDIT_ES_PASSWORD) != 0u)
        {
            if (n > (unsigned)sizeof(s_mask))
                n = (unsigned)sizeof(s_mask);
            for (unsigned i = 0u; i < n; ++i)
                s_mask[i] = '*';
            text = s_mask;
        }
        if (n > 0u)
            user32_gdi_text_out(top, x + 4, y + (h > U32F_CELL_H + 2 ? (h - U32F_CELL_H) / 2 : 2), text, n, fg);
    }
}

/* Repaint one control in place (focus cue, check mark, edited text). */
static void user32_child_repaint_slot(int slot)
{
    const struct user32_child_ctrl* c = &s_child_ctrls[slot];
    HANDLE top = (HANDLE)0;
    int ox = 0, oy = 0;
    int rect[4] = {0, 0, 0, 0};
    if (!c->in_use || !c->visible)
        return;
    if (!user32_child_top_offset(slot, &top, &ox, &oy) || top == (HANDLE)0)
        return;
    if (!user32_getrect_core(top, 1, rect))
        return;
    user32_paint_one_child(top, c, ox + c->x, oy + c->y, rect[2] - rect[0], rect[3] - rect[1]);
}

/* Repaint every push button of `parent`: the default-button border
 * moves when the focus enters or leaves a push button. */
static void user32_child_repaint_pushes(HANDLE parent)
{
    for (int i = 0; i < USER32_CHILD_MAX; ++i)
    {
        const struct user32_child_ctrl* c = &s_child_ctrls[i];
        if (c->in_use && c->parent == parent && c->kind == USER32_CHILD_KIND_BUTTON &&
            user32_nav_button_kind(c->style) == USER32_NAV_KIND_PUSH)
            user32_child_repaint_slot(i);
    }
}

/* ------------------------------------------------------------------
 * Focus
 * ------------------------------------------------------------------ */

/* Send WM_COMMAND(id, code) from control `slot` to its parent. A
 * top-level parent gets it posted, so the notification is delivered
 * from the message loop like any other; a child parent has no queue
 * and is called directly. */
static void user32_child_notify_parent(int slot, unsigned code)
{
    const struct user32_child_ctrl* c = &s_child_ctrls[slot];
    const WPARAM wp = (WPARAM)(((unsigned long long)(code & 0xFFFFu) << 16) | (unsigned)(unsigned short)c->ctrl_id);
    const LPARAM lp = (LPARAM)(unsigned long long)user32_child_handle_of(slot);
    const int pslot = user32_child_slot(c->parent);
    if (c->parent == (HANDLE)0)
        return;
    if (pslot >= 0)
    {
        if (s_child_ctrls[pslot].wndproc)
            (void)s_child_ctrls[pslot].wndproc(c->parent, WM_COMMAND, wp, lp);
        return;
    }
    (void)PostMessageA(c->parent, WM_COMMAND, wp, lp);
}

static void user32_child_send(HANDLE child, UINT msg, WPARAM w, LPARAM l)
{
    const int slot = user32_child_slot(child);
    if (slot >= 0 && s_child_ctrls[slot].wndproc)
        (void)s_child_ctrls[slot].wndproc(child, msg, w, l);
}

/* A control is going away (or being disabled): it can no longer hold
 * the focus or a pressed state. No messages are sent. */
static void user32_child_focus_forget(HANDLE h)
{
    if (s_btn_space_down == h)
        s_btn_space_down = (HANDLE)0;
    if (s_child_focus == h)
    {
        const int slot = user32_child_slot(h);
        if (slot >= 0 && s_child_ctrls[slot].kind == USER32_CHILD_KIND_EDIT)
            (void)user32_caret_op_raw(1 /* destroy */, 0, 0, 0);
        s_child_focus = (HANDLE)0;
    }
}

/* GetFocus: the focused control when its top-level owner holds the
 * kernel focus, else whatever the kernel says. */
static HANDLE user32_get_focus_impl(void)
{
    const HANDLE kfocus = user32_kernel_focus();
    const HANDLE child = user32_child_focus_get();
    if (child != (HANDLE)0 && kfocus != (HANDLE)0 && user32_toplevel_owner(child) == kfocus)
        return child;
    return kfocus;
}

/* SetFocus. Returns the previously focused window (0 on failure, as
 * Win32 does for a disabled, hidden or dead target). */
static HANDLE user32_set_focus_impl(HANDLE h)
{
    const HANDLE kprev = user32_kernel_focus();
    const HANDLE cprev = user32_child_focus_get();
    const HANDLE prev =
        (cprev != (HANDLE)0 && kprev != (HANDLE)0 && user32_toplevel_owner(cprev) == kprev) ? cprev : kprev;
    const int slot = user32_child_slot(h);
    if (slot < 0)
    {
        HANDLE rv;
        if (user32_is_child_handle(h))
            return (HANDLE)0; /* stale child handle */
        /* A top-level window (or NULL): the control focus ends. */
        if (cprev != (HANDLE)0)
        {
            const HANDLE cparent = s_child_ctrls[user32_child_slot(cprev)].parent;
            s_child_focus = (HANDLE)0;
            user32_child_send(cprev, U32F_WM_KILLFOCUS, (WPARAM)(unsigned long long)h, 0);
            user32_child_repaint_pushes(cparent);
        }
        rv = user32_kernel_set_focus(h);
        return (prev == cprev && cprev != (HANDLE)0) ? cprev : rv;
    }
    {
        const struct user32_child_ctrl* c = &s_child_ctrls[slot];
        const HANDLE top = user32_toplevel_owner(h);
        if (top == (HANDLE)0 || !c->visible || !user32_child_is_enabled(c))
            return (HANDLE)0;
        if (h == cprev && top == kprev)
            return h; /* already focused */
        if (kprev != top)
            (void)user32_kernel_set_focus(top);
        if (cprev != (HANDLE)0 && cprev != h)
            user32_child_send(cprev, U32F_WM_KILLFOCUS, (WPARAM)(unsigned long long)h, 0);
        s_child_focus = h;
        user32_child_send(h, U32F_WM_SETFOCUS, (WPARAM)(unsigned long long)prev, 0);
        /* The handlers above may have destroyed either control. */
        if (cprev != (HANDLE)0 && user32_child_slot(cprev) >= 0)
        {
            user32_child_repaint_slot(user32_child_slot(cprev));
            if (s_child_ctrls[user32_child_slot(cprev)].parent != c->parent)
                user32_child_repaint_pushes(s_child_ctrls[user32_child_slot(cprev)].parent);
        }
        if (user32_child_slot(h) == slot)
        {
            user32_child_repaint_pushes(c->parent);
            user32_child_repaint_slot(slot);
        }
        return prev;
    }
}

/* ------------------------------------------------------------------
 * BUTTON behaviour
 * ------------------------------------------------------------------ */

/* A click: auto check boxes toggle, an auto radio button selects
 * itself and clears the rest of its WS_GROUP group, and the parent is
 * told with BN_CLICKED. */
/* Auto radio button `slot` selects itself and clears the rest of its
 * WS_GROUP group. */
static USER32_NAV_NOINLINE void user32_radio_select(HANDLE parent, int slot)
{
    User32NavModel nm;
    const int n = user32_nav_build(&nm, parent);
    const int me = user32_nav_index_of(&nm, n, user32_child_handle_of(slot));
    if (me < 0)
        return;
    const int first = user32_nav_group_first(nm.items, n, me);
    const int last = user32_nav_group_last(nm.items, n, me);
    for (int i = first; i <= last; ++i)
    {
        if (nm.items[i].kind != USER32_NAV_KIND_RADIO)
            continue;
        (void)CheckDlgButton(parent, nm.items[i].ctrl_id, (i == me) ? 1u : 0u);
        user32_child_repaint_slot(nm.slots[i]);
    }
}

static void user32_button_click(int slot)
{
    const struct user32_child_ctrl* c = &s_child_ctrls[slot];
    const unsigned kind = user32_nav_button_kind(c->style);
    const HANDLE parent = c->parent;
    if (!c->in_use || !user32_child_is_enabled(c) || kind == USER32_NAV_KIND_GROUPBOX)
        return;
    if (user32_nav_button_is_auto(c->style))
    {
        if (kind == USER32_NAV_KIND_CHECK)
        {
            (void)CheckDlgButton(parent, c->ctrl_id, IsDlgButtonChecked(parent, c->ctrl_id) ? 0u : 1u);
            user32_child_repaint_slot(slot);
        }
        else if (kind == USER32_NAV_KIND_RADIO)
        {
            user32_radio_select(parent, slot);
        }
    }
    user32_child_notify_parent(slot, U32F_BN_CLICKED);
}

/* Messages the BUTTON class handles for the focus model. Returns 1 and
 * sets *out when the message was consumed. */
static int user32_button_hook(HANDLE hwnd, UINT msg, WPARAM w, LPARAM l, LRESULT* out)
{
    const int slot = user32_child_slot(hwnd);
    struct user32_child_ctrl* c;
    (void)l;
    *out = 0;
    if (slot < 0)
        return 0;
    c = &s_child_ctrls[slot];
    switch (msg)
    {
    case U32F_WM_GETDLGCODE:
    {
        User32NavItem it;
        it.ctrl_id = c->ctrl_id;
        it.style = c->style;
        it.kind = (unsigned char)user32_nav_button_kind(c->style);
        it.def_style = ((c->style & 0x0Fu) == 0x1u) ? 1u : 0u;
        it.mnemonic = 0u;
        *out = (LRESULT)user32_nav_dlgcode(&it);
        return 1;
    }
    case U32F_WM_SETFOCUS:
        if (c->style & U32F_BS_NOTIFY)
            user32_child_notify_parent(slot, U32F_BN_SETFOCUS);
        return 1;
    case U32F_WM_KILLFOCUS:
        if (s_btn_space_down == hwnd)
            s_btn_space_down = (HANDLE)0;
        if (c->style & U32F_BS_NOTIFY)
            user32_child_notify_parent(slot, U32F_BN_KILLFOCUS);
        return 1;
    case U32F_WM_ENABLE:
        user32_child_repaint_slot(slot);
        return 1;
    case U32F_WM_KEYDOWN:
        if (w == U32F_VK_SPACE)
        {
            if (s_btn_space_down != hwnd)
            {
                s_btn_space_down = hwnd;
                user32_child_repaint_slot(slot);
            }
            return 1;
        }
        return 0;
    case U32F_WM_KEYUP:
        if (w == U32F_VK_SPACE && s_btn_space_down == hwnd)
        {
            s_btn_space_down = (HANDLE)0;
            user32_child_repaint_slot(slot);
            user32_button_click(slot);
            return 1;
        }
        return 0;
    case U32F_WM_LBUTTONDOWN:
    case U32F_WM_LBUTTONDBLCLK:
        if (!user32_child_is_enabled(c) || user32_nav_button_kind(c->style) == USER32_NAV_KIND_GROUPBOX)
            return 1;
        (void)user32_set_focus_impl(hwnd);
        if (user32_child_slot(hwnd) == slot)
            user32_button_click(slot);
        return 1;
    case U32F_BM_CLICK:
        user32_button_click(slot);
        return 1;
    case U32F_BM_GETCHECK:
        *out = (LRESULT)IsDlgButtonChecked(c->parent, c->ctrl_id);
        return 1;
    case U32F_BM_SETCHECK:
        (void)CheckDlgButton(c->parent, c->ctrl_id, (UINT)w);
        user32_child_repaint_slot(slot);
        return 1;
    case U32F_BM_GETSTATE:
    {
        const unsigned flags = user32_child_paint_flags(c);
        *out = (LRESULT)(((flags & U32F_PAINT_CHECKED) ? 0x1u : 0u) | ((flags & U32F_PAINT_PRESSED) ? 0x4u : 0u) |
                         ((flags & U32F_PAINT_FOCUS) ? 0x8u : 0u));
        return 1;
    }
    case U32F_BM_SETSTYLE:
        c->style = (c->style & ~0xFFFFu) | ((DWORD)w & 0xFFFFu);
        user32_child_repaint_slot(slot);
        return 1;
    case U32F_WM_SETFONT:
        c->hfont = (HANDLE)(unsigned long long)w;
        return 1;
    case U32F_WM_GETFONT:
        *out = (LRESULT)(unsigned long long)c->hfont;
        return 1;
    default:
        return 0;
    }
}

/* ------------------------------------------------------------------
 * EDIT behaviour
 * ------------------------------------------------------------------ */

/* Place the system caret at the control's caret index. */
static void user32_edit_place_caret(int slot)
{
    const struct user32_child_ctrl* c = &s_child_ctrls[slot];
    const unsigned cols = user32_edit_cols(c);
    HANDLE top = (HANDLE)0;
    int ox = 0, oy = 0;
    int cx, cy;
    if (!user32_child_top_offset(slot, &top, &ox, &oy) || top == (HANDLE)0)
        return;
    if (user32_edit_is_multiline(c))
    {
        unsigned col = 0u, row = 0u;
        user32_edit_caret_cell(c->text, c->edit_caret, &col, &row);
        row += col / cols; /* the painter soft-wraps at `cols` */
        col %= cols;
        cx = ox + c->x + 4 + (int)col * U32F_CELL_W;
        cy = oy + c->y + 4 + (int)row * 12;
    }
    else
    {
        const unsigned first = user32_edit_first_visible(c->edit_caret, cols);
        cx = ox + c->x + 4 + (int)(c->edit_caret - first) * U32F_CELL_W;
        cy = oy + c->y + (c->h > U32F_CELL_H + 2 ? (c->h - U32F_CELL_H) / 2 : 2);
    }
    (void)user32_caret_op_raw(2 /* set pos */, (long long)(unsigned)cx, (long long)(unsigned)cy, 0);
}

/* The text or the caret changed: resync the WM_GETTEXT store, repaint
 * and move the caret. */
static void user32_edit_refresh(int slot, int text_changed)
{
    const HANDLE self = user32_child_handle_of(slot);
    if (text_changed)
        ctrl_text_set(self, s_child_ctrls[slot].text);
    user32_child_repaint_slot(slot);
    if (s_child_focus == self)
        user32_edit_place_caret(slot);
    if (text_changed)
        user32_child_notify_parent(slot, U32F_EN_CHANGE);
}

/* Messages the EDIT class handles for the focus model. Returns 1 and
 * sets *out when the message was consumed. */
static int user32_edit_hook(HANDLE hwnd, UINT msg, WPARAM w, LPARAM l, LRESULT* out)
{
    const int slot = user32_child_slot(hwnd);
    struct user32_child_ctrl* c;
    *out = 0;
    if (slot < 0)
        return 0;
    c = &s_child_ctrls[slot];
    switch (msg)
    {
    case U32F_WM_GETDLGCODE:
    {
        User32NavItem it;
        it.ctrl_id = c->ctrl_id;
        it.style = c->style;
        it.kind = USER32_NAV_KIND_EDIT;
        it.def_style = 0u;
        it.mnemonic = 0u;
        *out = (LRESULT)user32_nav_dlgcode(&it);
        return 1;
    }
    case WM_SETTEXT:
        /* Let the class store the text; the caret returns to the start. */
        c->edit_caret = 0u;
        return 0;
    case U32F_WM_SETFOCUS:
    {
        const HANDLE top = user32_toplevel_owner(hwnd);
        const unsigned len = user32_edit_len(c->text, (unsigned)sizeof(c->text));
        if (c->edit_caret > len)
            c->edit_caret = len;
        (void)user32_caret_op_raw(0 /* create */, 1, (long long)(U32F_CELL_H + 2), (long long)(unsigned long long)top);
        user32_edit_place_caret(slot);
        (void)user32_caret_op_raw(3 /* show */, 0, 0, 0);
        user32_child_notify_parent(slot, U32F_EN_SETFOCUS);
        return 1;
    }
    case U32F_WM_KILLFOCUS:
        (void)user32_caret_op_raw(1 /* destroy */, 0, 0, 0);
        user32_child_notify_parent(slot, U32F_EN_KILLFOCUS);
        return 1;
    case U32F_WM_ENABLE:
        user32_child_repaint_slot(slot);
        return 1;
    case U32F_WM_KEYDOWN:
    {
        const int r = user32_edit_key(c->text, (unsigned)sizeof(c->text), &c->edit_caret, (unsigned)w, c->style);
        if (r != 0)
            user32_edit_refresh(slot, r == 2);
        return r != 0;
    }
    case U32F_WM_CHAR:
        if (user32_edit_char(c->text, (unsigned)sizeof(c->text), &c->edit_caret, (unsigned)w, c->style, c->edit_limit))
            user32_edit_refresh(slot, 1);
        return 1;
    case U32F_WM_LBUTTONDOWN:
    case U32F_WM_LBUTTONDBLCLK:
    {
        /* lParam is control-relative (see user32_route_input). */
        const int px = (int)(short)((unsigned long long)l & 0xFFFFu);
        const int py = (int)(short)(((unsigned long long)l >> 16) & 0xFFFFu);
        const unsigned len = user32_edit_len(c->text, (unsigned)sizeof(c->text));
        const unsigned cols = user32_edit_cols(c);
        unsigned col = (px > 4) ? (unsigned)((px - 4 + U32F_CELL_W / 2) / U32F_CELL_W) : 0u;
        unsigned caret;
        if (!user32_child_is_enabled(c))
            return 1;
        if (user32_edit_is_multiline(c))
        {
            /* Walk the same soft-wrapped rows the painter draws. */
            unsigned want_row = (py > 4) ? (unsigned)((py - 4) / 12) : 0u;
            unsigned start = 0u;
            unsigned end = 0u;
            for (;;)
            {
                end = start;
                while (end < len && c->text[end] != '\n' && end - start < cols)
                    ++end;
                if (want_row == 0u || end >= len)
                    break;
                --want_row;
                start = (c->text[end] == '\n') ? end + 1u : end;
            }
            caret = start + col;
            if (caret > end)
                caret = end;
        }
        else
        {
            caret = user32_edit_first_visible(c->edit_caret, cols) + col;
            if (caret > len)
                caret = len;
        }
        c->edit_caret = caret;
        if (s_child_focus != hwnd)
            (void)user32_set_focus_impl(hwnd);
        if (user32_child_slot(hwnd) == slot)
            user32_edit_refresh(slot, 0);
        return 1;
    }
    case U32F_EM_GETSEL:
        /* No selection is modelled: start == end == the caret. */
        if (w)
            *(DWORD*)(unsigned long long)w = (DWORD)c->edit_caret;
        if (l)
            *(DWORD*)(unsigned long long)l = (DWORD)c->edit_caret;
        *out = (LRESULT)(((unsigned long long)(c->edit_caret & 0xFFFFu) << 16) | (c->edit_caret & 0xFFFFu));
        return 1;
    case U32F_EM_SETSEL:
    {
        const unsigned len = user32_edit_len(c->text, (unsigned)sizeof(c->text));
        const long long end = (long long)l;
        c->edit_caret = (end < 0 || (unsigned long long)end > len) ? len : (unsigned)end;
        user32_edit_refresh(slot, 0);
        return 1;
    }
    case U32F_EM_LIMITTEXT:
        c->edit_limit = (unsigned)w;
        return 1;
    case U32F_EM_GETLIMITTEXT:
        *out = (LRESULT)(c->edit_limit ? c->edit_limit : (unsigned)sizeof(c->text) - 1u);
        return 1;
    case U32F_EM_SETREADONLY:
        c->style = w ? (c->style | USER32_EDIT_ES_READONLY) : (c->style & ~USER32_EDIT_ES_READONLY);
        user32_child_repaint_slot(slot);
        *out = 1;
        return 1;
    case U32F_EM_SETPASSWORDCHAR:
        c->style = w ? (c->style | USER32_EDIT_ES_PASSWORD) : (c->style & ~USER32_EDIT_ES_PASSWORD);
        user32_child_repaint_slot(slot);
        return 1;
    case U32F_WM_SETFONT:
        c->hfont = (HANDLE)(unsigned long long)w;
        return 1;
    case U32F_WM_GETFONT:
        *out = (LRESULT)(unsigned long long)c->hfont;
        return 1;
    default:
        return 0;
    }
}

/* ------------------------------------------------------------------
 * Input routing
 * ------------------------------------------------------------------ */

/* 1 when `c` is one of user32's own BUTTON / EDIT controls -- the only
 * controls a routed click is delivered to. An application's custom
 * child classes keep the existing behaviour (the top-level window sees
 * the click). */
static int user32_child_takes_clicks(const struct user32_child_ctrl* c)
{
    if (c->kind == USER32_CHILD_KIND_BUTTON)
        return c->wndproc == ButtonWndProc && user32_nav_button_kind(c->style) != USER32_NAV_KIND_GROUPBOX;
    if (c->kind == USER32_CHILD_KIND_EDIT)
        return c->wndproc == EditWndProc;
    return 0;
}

/* Called on every message taken from (or peeked at in) the queue.
 * Keyboard messages for a top-level window go to its focused control;
 * a left click goes to the standard control under the pointer, with
 * lParam rebased to that control. Idempotent: routing the same kernel
 * message twice (PeekMessage without PM_REMOVE, then GetMessage) gives
 * the same result and has no side effects. */
static void user32_route_input(void* msg_any)
{
    struct user32_msg_wire* m = (struct user32_msg_wire*)msg_any;
    if (!m || m->hwnd == (HANDLE)0 || user32_is_child_handle(m->hwnd))
        return;
    if (m->message >= U32F_WM_KEYDOWN && m->message <= U32F_WM_KEYLAST)
    {
        const HANDLE focus = user32_child_focus_get();
        if (focus != (HANDLE)0 && user32_toplevel_owner(focus) == m->hwnd)
            m->hwnd = focus;
        return;
    }
    if (m->message == U32F_WM_LBUTTONDOWN || m->message == U32F_WM_LBUTTONUP || m->message == U32F_WM_LBUTTONDBLCLK)
    {
        const int px = (int)(short)((unsigned long long)m->lParam & 0xFFFFu);
        const int py = (int)(short)(((unsigned long long)m->lParam >> 16) & 0xFFFFu);
        /* Later slots are painted later, i.e. on top: search backwards. */
        for (int i = USER32_CHILD_MAX - 1; i >= 0; --i)
        {
            const struct user32_child_ctrl* c = &s_child_ctrls[i];
            HANDLE top = (HANDLE)0;
            int ox = 0, oy = 0;
            if (!c->in_use || !c->visible || !user32_child_takes_clicks(c))
                continue;
            if (!user32_child_top_offset(i, &top, &ox, &oy) || top != m->hwnd)
                continue;
            if (px < ox + c->x || py < oy + c->y || px >= ox + c->x + c->w || py >= oy + c->y + c->h)
                continue;
            m->hwnd = user32_child_handle_of(i);
            m->lParam = (LPARAM)((((unsigned long long)(unsigned short)(py - oy - c->y)) << 16) |
                                 (unsigned long long)(unsigned short)(px - ox - c->x));
            return;
        }
    }
}

/* ------------------------------------------------------------------
 * Dialog manager: keyboard
 * ------------------------------------------------------------------ */

/* Move the focus to model index `idx`. An EDIT that gains the focus
 * through navigation starts with the caret at the end of its text. */
static void user32_dlg_focus_index(const User32NavModel* nm, int idx)
{
    const int slot = nm->slots[idx];
    struct user32_child_ctrl* c = &s_child_ctrls[slot];
    if (c->kind == USER32_CHILD_KIND_EDIT)
        c->edit_caret = user32_edit_len(c->text, (unsigned)sizeof(c->text));
    (void)user32_set_focus_impl(user32_child_handle_of(slot));
}

/* Alt+mnemonic for dialog `hDlg`. Returns 1 when a control took the
 * focus (and, for a unique button, was clicked). */
static USER32_NAV_NOINLINE int user32_dlg_mnemonic(HANDLE hDlg, WPARAM ch)
{
    User32NavModel nm;
    const int n = user32_nav_build(&nm, hDlg);
    int click = 0;
    const int idx = user32_nav_mnemonic(nm.items, n, user32_nav_index_of(&nm, n, user32_child_focus_get()),
                                        (unsigned int)ch, &click);
    int slot;
    if (idx < 0)
        return 0;
    slot = nm.slots[idx];
    user32_dlg_focus_index(&nm, idx);
    /* The focus change may have destroyed the control; re-check it. */
    if (click && s_child_ctrls[slot].in_use)
        user32_button_click(slot);
    return 1;
}

/* WM_NEXTDLGCTL / Tab. `previous` walks backwards. */
static USER32_NAV_NOINLINE void user32_dlg_next_tab(HANDLE hDlg, int previous)
{
    User32NavModel nm;
    const int n = user32_nav_build(&nm, hDlg);
    const int idx = user32_nav_next_tab(nm.items, n, user32_nav_index_of(&nm, n, user32_child_focus_get()), previous);
    if (idx >= 0)
        user32_dlg_focus_index(&nm, idx);
}

/* Send WM_COMMAND for control id `id` straight to the dialog procedure
 * (Enter / Escape), with the control's handle when it exists. */
static void user32_dlg_command(HANDLE hDlg, struct dlg_state* ds, UINT id)
{
    const HANDLE ctl = dlg_child_find(hDlg, (int)id);
    if (ds->dlgproc)
        (void)ds->dlgproc(hDlg, WM_COMMAND, (WPARAM)(id & 0xFFFFu), (LPARAM)(unsigned long long)ctl);
}

/* The dialog manager's share of one keyboard message addressed to
 * `hDlg` or one of its controls. Returns 1 when the message was
 * consumed and must not be dispatched. */
static USER32_NAV_NOINLINE int user32_dlg_handle_key(HANDLE hDlg, struct dlg_state* ds, const struct user32_msg_wire* m)
{
    User32NavModel nm;
    int n;
    int fi;
    unsigned code = 0u;
    if (m->message == U32F_WM_SYSCHAR)
        return user32_dlg_mnemonic(hDlg, m->wParam);
    if (m->message != U32F_WM_KEYDOWN && m->message != U32F_WM_CHAR)
        return 0;
    n = user32_nav_build(&nm, hDlg);
    fi = user32_nav_index_of(&nm, n, user32_child_focus_get());
    if (fi >= 0)
        code = user32_nav_dlgcode(&nm.items[fi]);
    if (m->message == U32F_WM_CHAR)
    {
        /* The characters of keys the dialog manager consumed on
         * WM_KEYDOWN must not reach an EDIT as text. */
        if (m->wParam == '\t' || m->wParam == 0x1Bu)
            return 1;
        if (m->wParam == '\r' && (code & USER32_NAV_DLGC_WANTALLKEYS) == 0u)
            return 1;
        return 0;
    }
    switch ((unsigned)m->wParam)
    {
    case VK_TAB:
    {
        const int idx = user32_nav_next_tab(nm.items, n, fi, (GetKeyState(U32F_VK_SHIFT) & 0x8000) != 0);
        if (idx >= 0 && idx != fi)
            user32_dlg_focus_index(&nm, idx);
        return 1;
    }
    case U32F_VK_LEFT:
    case U32F_VK_UP:
    case U32F_VK_RIGHT:
    case U32F_VK_DOWN:
    {
        const int previous = (m->wParam == U32F_VK_LEFT || m->wParam == U32F_VK_UP);
        int idx;
        if ((code & (USER32_NAV_DLGC_WANTARROWS | USER32_NAV_DLGC_WANTALLKEYS)) != 0u)
            return 0; /* the control (EDIT, list) moves its own caret */
        if (fi < 0)
        {
            idx = user32_nav_next_tab(nm.items, n, -1, previous);
            if (idx >= 0)
                user32_dlg_focus_index(&nm, idx);
            return 1;
        }
        idx = user32_nav_next_group(nm.items, n, fi, previous);
        if (idx >= 0 && idx != fi)
        {
            const int slot = nm.slots[idx];
            const int auto_radio =
                nm.items[idx].kind == USER32_NAV_KIND_RADIO && user32_nav_button_is_auto(s_child_ctrls[slot].style);
            user32_dlg_focus_index(&nm, idx);
            /* Arrowing onto an auto radio button selects it. */
            if (auto_radio && s_child_ctrls[slot].in_use)
                user32_button_click(slot);
        }
        return 1;
    }
    case VK_RETURN:
    {
        int idx = -1;
        int action;
        if ((code & USER32_NAV_DLGC_WANTALLKEYS) != 0u)
            return 0; /* multi-line EDIT with ES_WANTRETURN */
        action = user32_nav_enter_action(nm.items, n, fi, (int)ds->def_id, &idx);
        if (action == USER32_NAV_ENTER_CLICK)
            user32_button_click(nm.slots[idx]);
        else if (action == USER32_NAV_ENTER_ID)
            user32_dlg_command(hDlg, ds, ds->def_id ? ds->def_id : (UINT)IDOK);
        return 1;
    }
    case VK_ESCAPE:
        user32_dlg_command(hDlg, ds, (UINT)IDCANCEL);
        return 1;
    default:
        return 0;
    }
}

/* 1 when `h` is dialog `hDlg` itself or one of its direct controls. */
static int user32_dlg_owns(HANDLE hDlg, HANDLE h)
{
    const int slot = user32_child_slot(h);
    return h == hDlg || (slot >= 0 && s_child_ctrls[slot].parent == hDlg);
}

/* ------------------------------------------------------------------
 * Dialog manager: window procedure, font, lifetime
 * ------------------------------------------------------------------ */

/* Give back everything a dialog state owns besides its window. */
static void user32_dlg_release(struct dlg_state* ds)
{
    if (!ds)
        return;
    if (ds->hfont != (HANDLE)0)
    {
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)112 /* SYS_GDI_DELETE_OBJECT */),
                           "D"((long long)(unsigned long long)ds->hfont)
                         : "memory");
        (void)rv;
        ds->hfont = (HANDLE)0;
    }
    ds->base_x = 0;
    ds->base_y = 0;
}

/* The WNDPROC every dialog window gets: the dialog procedure first,
 * DefDlgProc for whatever it declines. A modeless dialog's state is
 * released when its window is destroyed; a modal one is only marked
 * ended, because the modal loop owns (and frees) that state. */
static LRESULT __stdcall user32_dialog_wndproc(HANDLE hwnd, UINT msg, WPARAM w, LPARAM l)
{
    struct dlg_state* ds = dlg_state_for_hwnd(hwnd);
    LRESULT handled = 0;
    if (ds && ds->dlgproc)
        handled = (LRESULT)ds->dlgproc(hwnd, msg, w, l);
    if (msg == WM_NCDESTROY && ds)
    {
        if (ds->modal)
        {
            ds->ended = 1;
        }
        else
        {
            dlg_children_cleanup(hwnd);
            user32_dlg_release(ds);
            dlg_state_free(ds);
        }
        return 0;
    }
    if (handled)
        return 0;
    return DefDlgProcA(hwnd, msg, w, l);
}

/* Base units for a dialog whose template font is `f` (absent: the
 * system-font units). The realized cell handed to the model is the
 * 8 x 8 cell SYS_GDI_TEXT_OUT draws window text with -- that, not the
 * logical font, is what the controls are painted in, so a control
 * sized in dialog units always fits its label. */
static void user32_dlg_font_units(const User32DlgFont* f, int* out_bx, int* out_by)
{
    user32_dlg_font_base_units(f, U32F_CELL_W, U32F_CELL_H, USER32_DLG_BASE_UNIT_X, USER32_DLG_BASE_UNIT_Y, out_bx,
                               out_by);
}

/* Create the logical font a DS_SETFONT template names. Returns the
 * HFONT, or 0 when the template has no font or the kernel refuses it. */
static HANDLE user32_dlg_make_font(const User32DlgFont* f)
{
    /* Static: the syscall argument block must not need a stack probe
     * and is fully rewritten on every call. */
    static struct
    {
        unsigned long long height;
        unsigned long long weight;
        unsigned long long italic;
        unsigned long long charset;
        char face_name[32];
    } s_args;
    long long hfont = 0;
    if (!f->present)
        return (HANDLE)0;
    s_args.height = (unsigned long long)user32_dlg_font_px_height(f->point_size);
    s_args.weight = f->weight ? f->weight : 400u;
    s_args.italic = f->italic ? 1u : 0u;
    s_args.charset = f->charset;
    for (unsigned i = 0u; i < 32u; ++i)
        s_args.face_name[i] = (i < USER32_DLG_FONT_FACE_MAX) ? f->face[i] : '\0';
    s_args.face_name[31] = '\0';
    __asm__ volatile("int $0x80"
                     : "=a"(hfont)
                     : "a"((long long)225 /* SYS_GDI_CREATE_FONT */), "D"((long long)(unsigned long long)&s_args)
                     : "memory");
    return (HANDLE)(unsigned long long)hfont;
}

/* Hand the dialog font to every control (WM_SETFONT), as the Win32
 * dialog manager does; WM_GETFONT on a control then returns it. */
static void user32_dlg_apply_font(HANDLE hDlg, HANDLE hfont)
{
    if (hfont == (HANDLE)0)
        return;
    for (int i = 0; i < USER32_CHILD_MAX; ++i)
    {
        if (s_child_ctrls[i].in_use && s_child_ctrls[i].parent == hDlg)
        {
            s_child_ctrls[i].hfont = hfont;
            user32_child_send(user32_child_handle_of(i), U32F_WM_SETFONT, (WPARAM)(unsigned long long)hfont, 0);
        }
    }
}

/* The control WM_INITDIALOG offers as the default focus (wParam). */
static USER32_NAV_NOINLINE HANDLE user32_dlg_initial_focus(HANDLE hDlg)
{
    User32NavModel nm;
    const int n = user32_nav_build(&nm, hDlg);
    const int idx = user32_nav_initial_focus(nm.items, n);
    return (idx >= 0) ? user32_child_handle_of(nm.slots[idx]) : (HANDLE)0;
}

/* The dialog's initial default id, from the template's
 * BS_DEFPUSHBUTTON (IDOK when it has none). */
static USER32_NAV_NOINLINE UINT user32_dlg_initial_def_id(HANDLE hDlg)
{
    User32NavModel nm;
    const int n = user32_nav_build(&nm, hDlg);
    return (UINT)user32_nav_initial_def_id(nm.items, n);
}

/* ------------------------------------------------------------------
 * Exports
 * ------------------------------------------------------------------ */

__declspec(dllexport) HANDLE GetNextDlgTabItem(HANDLE hDlg, HANDLE hCtl, BOOL bPrevious)
{
    User32NavModel nm;
    const int n = user32_nav_build(&nm, hDlg);
    const int idx = user32_nav_next_tab(nm.items, n, user32_nav_index_of(&nm, n, hCtl), bPrevious ? 1 : 0);
    return (idx >= 0) ? user32_child_handle_of(nm.slots[idx]) : (HANDLE)0;
}

__declspec(dllexport) HANDLE GetNextDlgGroupItem(HANDLE hDlg, HANDLE hCtl, BOOL bPrevious)
{
    User32NavModel nm;
    const int n = user32_nav_build(&nm, hDlg);
    int cur = user32_nav_index_of(&nm, n, hCtl);
    int idx;
    if (n <= 0)
        return (HANDLE)0;
    if (cur < 0)
        cur = bPrevious ? 0 : n - 1; /* NULL hCtl: search from the dialog's edge */
    idx = user32_nav_next_group(nm.items, n, cur, bPrevious ? 1 : 0);
    return (idx >= 0) ? user32_child_handle_of(nm.slots[idx]) : (HANDLE)0;
}

__declspec(dllexport) BOOL IsWindowEnabled(HANDLE hwnd)
{
    const int slot = user32_child_slot(hwnd);
    if (slot >= 0)
        return user32_child_is_enabled(&s_child_ctrls[slot]) ? 1 : 0;
    if (!hwnd || !IsWindow(hwnd))
        return 0;
    return (GetWindowLongPtrA(hwnd, -16 /* GWL_STYLE */) & (long long)USER32_NAV_WS_DISABLED) == 0;
}

/* EnableWindow. Returns non-zero iff the window was previously
 * disabled. A control that is disabled while focused gives the focus
 * up (the dialog keeps the kernel focus); WM_ENABLE is sent only on a
 * real change. A disabled top-level window's style bit is recorded,
 * but the compositor still routes input to it. */
__declspec(dllexport) BOOL EnableWindow(HANDLE hwnd, BOOL enable)
{
    const int slot = user32_child_slot(hwnd);
    if (slot >= 0)
    {
        struct user32_child_ctrl* c = &s_child_ctrls[slot];
        const int was = user32_child_is_enabled(c);
        const int now = enable ? 1 : 0;
        if (was != now)
        {
            if (!now)
            {
                user32_child_focus_forget(hwnd);
                c->style |= USER32_NAV_WS_DISABLED;
            }
            else
            {
                c->style &= ~USER32_NAV_WS_DISABLED;
            }
            if (c->wndproc)
                (void)c->wndproc(hwnd, U32F_WM_ENABLE, (WPARAM)(unsigned)now, 0);
            if (user32_child_slot(hwnd) == slot)
                user32_child_repaint_slot(slot);
        }
        return was ? 0 : 1;
    }
    if (!hwnd || !IsWindow(hwnd))
        return 0;
    {
        const long long style = GetWindowLongPtrA(hwnd, -16 /* GWL_STYLE */);
        const int was = (style & (long long)USER32_NAV_WS_DISABLED) == 0;
        const int now = enable ? 1 : 0;
        if (was != now)
        {
            (void)SetWindowLongPtrA(hwnd, -16,
                                    now ? (style & ~(long long)USER32_NAV_WS_DISABLED)
                                        : (style | (long long)USER32_NAV_WS_DISABLED));
            (void)user32_send_core(hwnd, U32F_WM_ENABLE, (WPARAM)(unsigned)now, 0);
        }
        return was ? 0 : 1;
    }
}
