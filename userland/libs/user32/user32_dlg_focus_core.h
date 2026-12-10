/*
 * userland/libs/user32/user32_dlg_focus_core.h
 *
 * Pure dialog-manager keyboard model for user32: which control the
 * focus moves to on Tab / Shift+Tab (WS_TABSTOP), on an arrow key
 * (WS_GROUP), on Alt+mnemonic (including a mnemonic on a STATIC label
 * or a group box, which hands the focus to the control that follows
 * it), what Enter activates (the default push button), and the
 * single-line / multi-line EDIT text + caret arithmetic.
 *
 * Everything here works on a flat array of User32NavItem in dialog
 * z-order (template order), so it has no window, syscall or global
 * state and is pinned by tests/host/test_user32_dlg_focus.cpp. The
 * DLLs build the array from their own control records and act on the
 * returned index.
 *
 * Ownership / threading: every function is reentrant and touches only
 * its arguments. Nothing allocates. All loops are bounded by `n` (the
 * item count) or by the caller's buffer capacity.
 */
#pragma once

#define USER32_NAV_WS_TABSTOP 0x00010000u
#define USER32_NAV_WS_GROUP 0x00020000u
#define USER32_NAV_WS_DISABLED 0x08000000u
#define USER32_NAV_WS_VISIBLE 0x10000000u

/* What a control is to the dialog manager. PUSH covers BS_PUSHBUTTON
 * and BS_DEFPUSHBUTTON; CHECK the (auto) check box and 3-state forms;
 * RADIO the (auto) radio button. STATIC and GROUPBOX never take the
 * focus themselves. LIST is any other control that wants the arrow
 * keys (list box, combo box, list view). */
#define USER32_NAV_KIND_OTHER 0u
#define USER32_NAV_KIND_PUSH 1u
#define USER32_NAV_KIND_CHECK 2u
#define USER32_NAV_KIND_RADIO 3u
#define USER32_NAV_KIND_GROUPBOX 4u
#define USER32_NAV_KIND_EDIT 5u
#define USER32_NAV_KIND_STATIC 6u
#define USER32_NAV_KIND_LIST 7u

/* DM_GETDEFID high word when the dialog has a default push button. */
#define USER32_NAV_DC_HASDEFID 0x534Bu

/* WM_GETDLGCODE bits (winuser.h). */
#define USER32_NAV_DLGC_WANTARROWS 0x0001u
#define USER32_NAV_DLGC_WANTTAB 0x0002u
#define USER32_NAV_DLGC_WANTALLKEYS 0x0004u
#define USER32_NAV_DLGC_HASSETSEL 0x0008u
#define USER32_NAV_DLGC_DEFPUSHBUTTON 0x0010u
#define USER32_NAV_DLGC_UNDEFPUSHBUTTON 0x0020u
#define USER32_NAV_DLGC_RADIOBUTTON 0x0040u
#define USER32_NAV_DLGC_WANTCHARS 0x0080u
#define USER32_NAV_DLGC_STATIC 0x0100u
#define USER32_NAV_DLGC_BUTTON 0x2000u

/* EDIT styles the text model honours. */
#define USER32_EDIT_ES_MULTILINE 0x0004u
#define USER32_EDIT_ES_UPPERCASE 0x0008u
#define USER32_EDIT_ES_LOWERCASE 0x0010u
#define USER32_EDIT_ES_PASSWORD 0x0020u
#define USER32_EDIT_ES_READONLY 0x0800u
#define USER32_EDIT_ES_WANTRETURN 0x1000u
#define USER32_EDIT_ES_NUMBER 0x2000u

/* Virtual keys the EDIT model understands. */
#define USER32_EDIT_VK_END 0x23u
#define USER32_EDIT_VK_HOME 0x24u
#define USER32_EDIT_VK_LEFT 0x25u
#define USER32_EDIT_VK_RIGHT 0x27u
#define USER32_EDIT_VK_DELETE 0x2Eu

typedef struct
{
    int ctrl_id;
    unsigned int style;      /* WS_* bits; the low word is the control style */
    unsigned char kind;      /* USER32_NAV_KIND_* */
    unsigned char def_style; /* 1 for BS_DEFPUSHBUTTON */
    unsigned short mnemonic; /* upper-cased ASCII, 0 when the label has none */
} User32NavItem;

/* Classify a BUTTON-class control by its BS_* type (style low nibble). */
static inline unsigned int user32_nav_button_kind(unsigned int style)
{
    switch (style & 0x0Fu)
    {
    case 0x2u: /* BS_CHECKBOX */
    case 0x3u: /* BS_AUTOCHECKBOX */
    case 0x5u: /* BS_3STATE */
    case 0x6u: /* BS_AUTO3STATE */
        return USER32_NAV_KIND_CHECK;
    case 0x4u: /* BS_RADIOBUTTON */
    case 0x9u: /* BS_AUTORADIOBUTTON */
        return USER32_NAV_KIND_RADIO;
    case 0x7u: /* BS_GROUPBOX */
        return USER32_NAV_KIND_GROUPBOX;
    default: /* push, defpush, user, pushbox, owner-draw, split, command link */
        return USER32_NAV_KIND_PUSH;
    }
}

/* 1 when the button type toggles / selects itself on a click. */
static inline int user32_nav_button_is_auto(unsigned int style)
{
    const unsigned int t = style & 0x0Fu;
    return t == 0x3u || t == 0x6u || t == 0x9u;
}

static inline int user32_nav_usable(const User32NavItem* it)
{
    return (it->style & USER32_NAV_WS_VISIBLE) != 0u && (it->style & USER32_NAV_WS_DISABLED) == 0u;
}

/* 1 when the control can hold the keyboard focus at all. */
static inline int user32_nav_takes_focus(const User32NavItem* it)
{
    return user32_nav_usable(it) && it->kind != USER32_NAV_KIND_STATIC && it->kind != USER32_NAV_KIND_GROUPBOX;
}

/* WM_GETDLGCODE answer for a standard control. */
static inline unsigned int user32_nav_dlgcode(const User32NavItem* it)
{
    switch (it->kind)
    {
    case USER32_NAV_KIND_PUSH:
        return USER32_NAV_DLGC_BUTTON |
               (it->def_style ? USER32_NAV_DLGC_DEFPUSHBUTTON : USER32_NAV_DLGC_UNDEFPUSHBUTTON);
    case USER32_NAV_KIND_CHECK:
        return USER32_NAV_DLGC_BUTTON;
    case USER32_NAV_KIND_RADIO:
        return USER32_NAV_DLGC_BUTTON | USER32_NAV_DLGC_RADIOBUTTON;
    case USER32_NAV_KIND_GROUPBOX:
    case USER32_NAV_KIND_STATIC:
        return USER32_NAV_DLGC_STATIC;
    case USER32_NAV_KIND_EDIT:
    {
        unsigned int code = USER32_NAV_DLGC_WANTCHARS | USER32_NAV_DLGC_HASSETSEL | USER32_NAV_DLGC_WANTARROWS;
        if ((it->style & USER32_EDIT_ES_MULTILINE) != 0u && (it->style & USER32_EDIT_ES_WANTRETURN) != 0u)
            code |= USER32_NAV_DLGC_WANTALLKEYS;
        return code;
    }
    case USER32_NAV_KIND_LIST:
        return USER32_NAV_DLGC_WANTARROWS | USER32_NAV_DLGC_WANTCHARS;
    default:
        return 0u;
    }
}

/* GetNextDlgTabItem: the next (or previous) visible, enabled control
 * carrying WS_TABSTOP, wrapping around the dialog. `cur` is the index
 * to start from, or -1 for "from the beginning" (forward) / "from the
 * end" (previous). Returns -1 when the dialog has no tab stop; `cur`
 * itself comes back when it is the only one. */
static inline int user32_nav_next_tab(const User32NavItem* items, int n, int cur, int previous)
{
    if (!items || n <= 0)
        return -1;
    if (cur >= n)
        cur = -1;
    for (int step = 1; step <= n; ++step)
    {
        int idx;
        if (cur < 0)
            idx = previous ? (n - step) : (step - 1);
        else
            idx = previous ? ((cur - step) % n + n) % n : (cur + step) % n;
        if (user32_nav_takes_focus(&items[idx]) && (items[idx].style & USER32_NAV_WS_TABSTOP) != 0u)
            return idx;
    }
    return -1;
}

/* First index of the WS_GROUP group containing `i`: the nearest item
 * at or before `i` that carries WS_GROUP, or 0. */
static inline int user32_nav_group_first(const User32NavItem* items, int n, int i)
{
    (void)n;
    while (i > 0 && (items[i].style & USER32_NAV_WS_GROUP) == 0u)
        --i;
    return i;
}

/* Last index of the group containing `i`: the item before the next
 * WS_GROUP item, or the last item of the dialog. */
static inline int user32_nav_group_last(const User32NavItem* items, int n, int i)
{
    while (i + 1 < n && (items[i + 1].style & USER32_NAV_WS_GROUP) == 0u)
        ++i;
    return i;
}

/* GetNextDlgGroupItem: the next (or previous) control inside `cur`'s
 * WS_GROUP group that can take the focus, wrapping within the group.
 * Returns `cur` when it is alone, -1 for a bad `cur`. */
static inline int user32_nav_next_group(const User32NavItem* items, int n, int cur, int previous)
{
    if (!items || n <= 0 || cur < 0 || cur >= n)
        return -1;
    {
        const int first = user32_nav_group_first(items, n, cur);
        const int last = user32_nav_group_last(items, n, cur);
        const int len = last - first + 1;
        for (int step = 1; step < len; ++step)
        {
            const int rel = cur - first;
            const int idx = first + (previous ? ((rel - step) % len + len) % len : (rel + step) % len);
            if (user32_nav_takes_focus(&items[idx]))
                return idx;
        }
    }
    return cur;
}

/* The control a mnemonic on label `label` hands the focus to: the
 * first control after it (wrapping) that can take the focus. -1 when
 * there is none. */
static inline int user32_nav_label_target(const User32NavItem* items, int n, int label)
{
    for (int step = 1; step < n; ++step)
    {
        const int idx = (label + step) % n;
        if (user32_nav_takes_focus(&items[idx]))
            return idx;
    }
    return -1;
}

/* Alt+mnemonic. `ch` is the WM_SYSCHAR character, `focus` the index
 * of the focused control or -1. The search starts after the focused
 * control so repeated presses cycle through duplicates.
 *
 *   - a push button / check box / radio button with the mnemonic
 *     takes the focus, and is clicked (*out_click = 1) when it is the
 *     only control carrying that mnemonic;
 *   - a STATIC label or a group box with the mnemonic moves the focus
 *     to the next control that can take it (*out_click = 0);
 *   - EDIT, list and unclassified controls are never matched: their
 *     text is content, not a label.
 *
 * Returns the index to focus, or -1 when nothing matches. */
static inline int user32_nav_mnemonic(const User32NavItem* items, int n, int focus, unsigned int ch, int* out_click)
{
    unsigned int want = ch & 0xFFFFu;
    int matches = 0;
    if (out_click)
        *out_click = 0;
    if (!items || n <= 0)
        return -1;
    if (want >= 'a' && want <= 'z')
        want = want - 'a' + 'A';
    if (want == 0u)
        return -1;
    for (int i = 0; i < n; ++i)
    {
        const User32NavItem* it = &items[i];
        if (it->mnemonic != want || !user32_nav_usable(it))
            continue;
        if (it->kind == USER32_NAV_KIND_PUSH || it->kind == USER32_NAV_KIND_CHECK ||
            it->kind == USER32_NAV_KIND_RADIO || it->kind == USER32_NAV_KIND_STATIC ||
            it->kind == USER32_NAV_KIND_GROUPBOX)
            ++matches;
    }
    if (matches == 0)
        return -1;
    if (focus < 0 || focus >= n)
        focus = n - 1;
    for (int step = 1; step <= n; ++step)
    {
        const int idx = (focus + step) % n;
        const User32NavItem* it = &items[idx];
        if (it->mnemonic != want || !user32_nav_usable(it))
            continue;
        if (it->kind == USER32_NAV_KIND_STATIC || it->kind == USER32_NAV_KIND_GROUPBOX)
        {
            const int target = user32_nav_label_target(items, n, idx);
            if (target >= 0)
                return target;
            continue;
        }
        if (it->kind == USER32_NAV_KIND_PUSH || it->kind == USER32_NAV_KIND_CHECK || it->kind == USER32_NAV_KIND_RADIO)
        {
            if (out_click)
                *out_click = (matches == 1) ? 1 : 0;
            return idx;
        }
    }
    return -1;
}

/* The dialog's initial default id: the first BS_DEFPUSHBUTTON of the
 * template, else IDOK (1), which is what Enter sends in a dialog that
 * declares no default button. */
static inline int user32_nav_initial_def_id(const User32NavItem* items, int n)
{
    for (int i = 0; items && i < n; ++i)
    {
        if (items[i].kind == USER32_NAV_KIND_PUSH && items[i].def_style)
            return items[i].ctrl_id;
    }
    return 1;
}

/* Index of the push button with control id `id`, or -1. */
static inline int user32_nav_find_push(const User32NavItem* items, int n, int id)
{
    for (int i = 0; items && i < n; ++i)
    {
        if (items[i].kind == USER32_NAV_KIND_PUSH && items[i].ctrl_id == id)
            return i;
    }
    return -1;
}

/* The push button that currently LOOKS default (heavy border): the
 * focused control when that is a push button -- focus on a push button
 * makes it the default for as long as it stays there -- else the
 * button named by the dialog's default id. -1 when neither exists. */
static inline int user32_nav_default_index(const User32NavItem* items, int n, int focus, int def_id)
{
    if (items && focus >= 0 && focus < n && items[focus].kind == USER32_NAV_KIND_PUSH &&
        user32_nav_usable(&items[focus]))
        return focus;
    return user32_nav_find_push(items, n, def_id);
}

/* What the Enter key does.
 *   USER32_NAV_ENTER_CLICK: click the push button at *out_index (its
 *       id and handle go in the WM_COMMAND);
 *   USER32_NAV_ENTER_ID:    no such button exists -- send WM_COMMAND
 *       with the bare default id and a NULL control handle;
 *   USER32_NAV_ENTER_NONE:  the default button exists but is disabled
 *       or hidden; Enter does nothing. */
#define USER32_NAV_ENTER_NONE 0
#define USER32_NAV_ENTER_CLICK 1
#define USER32_NAV_ENTER_ID 2

static inline int user32_nav_enter_action(const User32NavItem* items, int n, int focus, int def_id, int* out_index)
{
    const int idx = user32_nav_default_index(items, n, focus, def_id);
    if (out_index)
        *out_index = idx;
    if (idx < 0)
        return USER32_NAV_ENTER_ID;
    return user32_nav_usable(&items[idx]) ? USER32_NAV_ENTER_CLICK : USER32_NAV_ENTER_NONE;
}

/* The control that receives the focus when the dialog opens and
 * WM_INITDIALOG returned TRUE: the first tab stop, else the first
 * control that can take the focus at all, else -1. */
static inline int user32_nav_initial_focus(const User32NavItem* items, int n)
{
    const int tab = user32_nav_next_tab(items, n, -1, 0);
    if (tab >= 0)
        return tab;
    for (int i = 0; items && i < n; ++i)
    {
        if (user32_nav_takes_focus(&items[i]))
            return i;
    }
    return -1;
}

/* ------------------------------------------------------------------
 * EDIT text + caret model
 *
 * `text` is a NUL-terminated ASCII buffer of capacity `cap` (including
 * the terminator); `*caret` is a character index in [0, strlen(text)].
 * ------------------------------------------------------------------ */

static inline unsigned int user32_edit_len(const char* text, unsigned int cap)
{
    unsigned int n = 0u;
    while (n + 1u < cap && text[n] != '\0')
        ++n;
    return n;
}

/* WM_CHAR. Returns 1 when the text changed. `limit` is the
 * EM_LIMITTEXT character limit (0 = bounded only by `cap`). Backspace
 * (0x08) deletes the character before the caret; '\r' inserts a line
 * break in a multi-line control and is ignored in a single-line one;
 * other control characters are ignored. */
static inline int user32_edit_char(char* text, unsigned int cap, unsigned int* caret, unsigned int ch,
                                   unsigned int style, unsigned int limit)
{
    unsigned int len;
    if (!text || !caret || cap < 2u)
        return 0;
    len = user32_edit_len(text, cap);
    if (*caret > len)
        *caret = len;
    if ((style & USER32_EDIT_ES_READONLY) != 0u)
        return 0;
    if (ch == 0x08u)
    {
        if (*caret == 0u)
            return 0;
        for (unsigned int i = *caret - 1u; i < len; ++i)
            text[i] = text[i + 1u];
        --*caret;
        return 1;
    }
    if (ch == '\r' || ch == '\n')
    {
        if ((style & USER32_EDIT_ES_MULTILINE) == 0u)
            return 0;
        ch = '\n';
    }
    else if (ch < 0x20u || ch > 0x7Eu)
    {
        return 0;
    }
    if ((style & USER32_EDIT_ES_NUMBER) != 0u && (ch < '0' || ch > '9'))
        return 0;
    if ((style & USER32_EDIT_ES_UPPERCASE) != 0u && ch >= 'a' && ch <= 'z')
        ch = ch - 'a' + 'A';
    if ((style & USER32_EDIT_ES_LOWERCASE) != 0u && ch >= 'A' && ch <= 'Z')
        ch = ch - 'A' + 'a';
    if (len + 2u > cap || (limit != 0u && len >= limit))
        return 0;
    for (unsigned int i = len + 1u; i > *caret; --i)
        text[i] = text[i - 1u];
    text[*caret] = (char)ch;
    ++*caret;
    return 1;
}

/* WM_KEYDOWN. Returns 0 when the key is not an editing key or changed
 * nothing, 1 when only the caret moved, 2 when the text changed. */
static inline int user32_edit_key(char* text, unsigned int cap, unsigned int* caret, unsigned int vk,
                                  unsigned int style)
{
    unsigned int len;
    if (!text || !caret || cap < 2u)
        return 0;
    len = user32_edit_len(text, cap);
    if (*caret > len)
        *caret = len;
    switch (vk)
    {
    case USER32_EDIT_VK_LEFT:
        if (*caret == 0u)
            return 0;
        --*caret;
        return 1;
    case USER32_EDIT_VK_RIGHT:
        if (*caret >= len)
            return 0;
        ++*caret;
        return 1;
    case USER32_EDIT_VK_HOME:
    {
        unsigned int c = *caret;
        while (c > 0u && text[c - 1u] != '\n')
            --c;
        if (c == *caret)
            return 0;
        *caret = c;
        return 1;
    }
    case USER32_EDIT_VK_END:
    {
        unsigned int c = *caret;
        while (c < len && text[c] != '\n')
            ++c;
        if (c == *caret)
            return 0;
        *caret = c;
        return 1;
    }
    case USER32_EDIT_VK_DELETE:
        if ((style & USER32_EDIT_ES_READONLY) != 0u || *caret >= len)
            return 0;
        for (unsigned int i = *caret; i < len; ++i)
            text[i] = text[i + 1u];
        return 2;
    default:
        return 0;
    }
}

/* Single-line horizontal scroll: the index of the first character
 * drawn so the caret stays inside a field `cols` characters wide. */
static inline unsigned int user32_edit_first_visible(unsigned int caret, unsigned int cols)
{
    if (cols == 0u || caret < cols)
        return 0u;
    return caret - cols + 1u;
}

/* Caret cell of a character index: its column on its line and the
 * line number (lines split on '\n'). */
static inline void user32_edit_caret_cell(const char* text, unsigned int caret, unsigned int* out_col,
                                          unsigned int* out_row)
{
    unsigned int col = 0u;
    unsigned int row = 0u;
    for (unsigned int i = 0u; text && i < caret && text[i] != '\0'; ++i)
    {
        if (text[i] == '\n')
        {
            ++row;
            col = 0u;
        }
        else
        {
            ++col;
        }
    }
    if (out_col)
        *out_col = col;
    if (out_row)
        *out_row = row;
}
