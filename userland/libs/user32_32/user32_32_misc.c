/*
 * userland/libs/user32_32/user32_32_misc.c
 *
 * The WM-adjacent half of the i386 (PE32) user32 companion DLL:
 * geometry, metrics, paint, focus/activation, input state, caret,
 * clipboard, timers and the resource-loader shims. The window
 * lifecycle, class table and message pump live in user32_32.c.
 *
 * Everything here that a SYS_WIN_* handler backs is a real call.
 * The handful of exports with no kernel surface behind them
 * (icons, cursors, coordinate mapping for child windows) carry a
 * STUB or GAP marker naming what is missing.
 */

#ifndef DUETOS_WAVE25_HOST_TEST
#include "user32_32_internal.h"
#else
typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef int INT;
typedef int BOOL;
struct user32_rect
{
    INT left;
    INT top;
    INT right;
    INT bottom;
};
#endif

/* ------------------------------------------------------------------
 * Wave 25 pure helpers (shared with host unit tests)
 * ------------------------------------------------------------------ */

#define USER32_32_DESKTOP_HWND 0x10001u
#define USER32_32_MAX_DIRTY 32

#define USER32_32_DT_TOP 0x00000000u
#define USER32_32_DT_LEFT 0x00000000u
#define USER32_32_DT_CENTER 0x00000001u
#define USER32_32_DT_RIGHT 0x00000002u
#define USER32_32_DT_VCENTER 0x00000004u
#define USER32_32_DT_BOTTOM 0x00000008u
#define USER32_32_DT_WORDBREAK 0x00000010u
#define USER32_32_DT_SINGLELINE 0x00000020u
#define USER32_32_DT_CALCRECT 0x00000400u
#define USER32_32_DT_MAX_LINES 64

#define USER32_32_IDC_ARROW 32512u
#define USER32_32_IDC_IBEAM 32513u
#define USER32_32_IDC_WAIT 32514u
#define USER32_32_IDC_SIZENWSE 32642u
#define USER32_32_IDC_SIZENESW 32643u
#define USER32_32_IDC_SIZEWE 32644u
#define USER32_32_IDC_SIZENS 32645u
#define USER32_32_IDC_HAND 32649u

#define SYS_GDI_SET_CURSOR 174

typedef struct
{
    unsigned hwnd; /* 0 == free slot */
    int dirty;
    int erase;
    int full_client;
    struct user32_rect rc;
} User32DirtySlot;

typedef struct
{
    User32DirtySlot slots[USER32_32_MAX_DIRTY];
} User32DirtyTable;

typedef struct
{
    unsigned start;
    unsigned len;
    int x;
    int y;
    int width;
} User32DrawTextLine;

typedef struct
{
    User32DrawTextLine lines[USER32_32_DT_MAX_LINES];
    unsigned line_count;
    int total_width;
    int total_height;
} User32DrawTextLayout;

typedef struct
{
    unsigned current;
} User32CursorState;

/* Populate desktop bounds from system screen metrics with safe fallback. */
static inline int user32_32_desktop_rect(int cx, int cy, struct user32_rect* out)
{
    if (!out)
        return 0;
    out->left = 0;
    out->top = 0;
    out->right = (cx > 0) ? cx : 1024;
    out->bottom = (cy > 0) ? cy : 768;
    return 1;
}

static inline int user32_32_dirty_find(const User32DirtyTable* tbl, unsigned hwnd)
{
    if (!tbl || hwnd == 0u)
        return -1;
    for (int i = 0; i < USER32_32_MAX_DIRTY; ++i)
    {
        if (tbl->slots[i].hwnd == hwnd)
            return i;
    }
    return -1;
}

static inline int user32_32_dirty_invalidate(User32DirtyTable* tbl, unsigned hwnd, const struct user32_rect* rect,
                                             int erase)
{
    if (!tbl || hwnd == 0u)
        return 0;
    if (rect && (rect->right <= rect->left || rect->bottom <= rect->top))
        return 1;
    int idx = user32_32_dirty_find(tbl, hwnd);
    if (idx < 0)
    {
        for (int i = 0; i < USER32_32_MAX_DIRTY; ++i)
        {
            if (tbl->slots[i].hwnd == 0u)
            {
                idx = i;
                break;
            }
        }
        if (idx < 0)
            idx = 0; /* evict oldest slot if saturated */
        tbl->slots[idx].hwnd = hwnd;
        tbl->slots[idx].dirty = 0;
        tbl->slots[idx].erase = 0;
        tbl->slots[idx].full_client = 0;
        tbl->slots[idx].rc.left = 0;
        tbl->slots[idx].rc.top = 0;
        tbl->slots[idx].rc.right = 0;
        tbl->slots[idx].rc.bottom = 0;
    }
    User32DirtySlot* s = &tbl->slots[idx];
    if (!rect)
    {
        s->dirty = 1;
        s->full_client = 1;
    }
    else if (!s->dirty)
    {
        s->dirty = 1;
        s->full_client = 0;
        s->rc = *rect;
    }
    else if (!s->full_client)
    {
        if (rect->left < s->rc.left)
            s->rc.left = rect->left;
        if (rect->top < s->rc.top)
            s->rc.top = rect->top;
        if (rect->right > s->rc.right)
            s->rc.right = rect->right;
        if (rect->bottom > s->rc.bottom)
            s->rc.bottom = rect->bottom;
    }
    if (erase)
        s->erase = 1;
    return 1;
}

static inline int user32_32_dirty_validate(User32DirtyTable* tbl, unsigned hwnd, const struct user32_rect* rect)
{
    if (!tbl || hwnd == 0u)
        return 0;
    const int idx = user32_32_dirty_find(tbl, hwnd);
    if (idx < 0)
        return 1;
    User32DirtySlot* s = &tbl->slots[idx];
    if (!rect)
    {
        s->hwnd = 0u;
        s->dirty = 0;
        s->erase = 0;
        s->full_client = 0;
        return 1;
    }
    if (!s->dirty || s->full_client)
        return 1;
    if (rect->right <= rect->left || rect->bottom <= rect->top)
        return 1;
    /* Full coverage clears the dirty rect completely. */
    if (rect->left <= s->rc.left && rect->top <= s->rc.top && rect->right >= s->rc.right &&
        rect->bottom >= s->rc.bottom)
    {
        s->hwnd = 0u;
        s->dirty = 0;
        s->erase = 0;
        return 1;
    }
    /* Strip subtraction when validation covers full width or full height. */
    if (rect->left <= s->rc.left && rect->right >= s->rc.right)
    {
        if (rect->top <= s->rc.top && rect->bottom > s->rc.top && rect->bottom < s->rc.bottom)
            s->rc.top = rect->bottom;
        else if (rect->bottom >= s->rc.bottom && rect->top < s->rc.bottom && rect->top > s->rc.top)
            s->rc.bottom = rect->top;
    }
    else if (rect->top <= s->rc.top && rect->bottom >= s->rc.bottom)
    {
        if (rect->left <= s->rc.left && rect->right > s->rc.left && rect->right < s->rc.right)
            s->rc.left = rect->right;
        else if (rect->right >= s->rc.right && rect->left < s->rc.right && rect->left > s->rc.left)
            s->rc.right = rect->left;
    }
    if (s->rc.right <= s->rc.left || s->rc.bottom <= s->rc.top)
    {
        s->hwnd = 0u;
        s->dirty = 0;
        s->erase = 0;
    }
    return 1;
}

static inline int user32_32_dirty_get_update_rect(const User32DirtyTable* tbl, unsigned hwnd,
                                                  const struct user32_rect* client_rc, struct user32_rect* out_rc,
                                                  int* out_erase)
{
    if (out_rc)
    {
        out_rc->left = 0;
        out_rc->top = 0;
        out_rc->right = 0;
        out_rc->bottom = 0;
    }
    if (out_erase)
        *out_erase = 0;
    const int idx = user32_32_dirty_find(tbl, hwnd);
    if (idx < 0 || !tbl->slots[idx].dirty)
        return 0;
    const User32DirtySlot* s = &tbl->slots[idx];
    struct user32_rect res;
    if (s->full_client)
    {
        if (client_rc)
            res = *client_rc;
        else
            res = s->rc;
    }
    else
    {
        res = s->rc;
        if (client_rc)
        {
            if (res.left < client_rc->left)
                res.left = client_rc->left;
            if (res.top < client_rc->top)
                res.top = client_rc->top;
            if (res.right > client_rc->right)
                res.right = client_rc->right;
            if (res.bottom > client_rc->bottom)
                res.bottom = client_rc->bottom;
            if (res.right <= res.left || res.bottom <= res.top)
                return 0;
        }
    }
    if (out_rc)
        *out_rc = res;
    if (out_erase)
        *out_erase = s->erase;
    return 1;
}

/* Multi-line DrawText layout engine: word wrapping (DT_WORDBREAK),
 * horizontal alignment (DT_LEFT/DT_CENTER/DT_RIGHT), vertical alignment
 * (DT_TOP/DT_VCENTER/DT_BOTTOM), DT_SINGLELINE, and DT_CALCRECT. */
static inline int user32_32_layout_text(const char* text, unsigned len, const struct user32_rect* rc, UINT format,
                                        int char_w, int line_h, User32DrawTextLayout* out,
                                        struct user32_rect* out_calc_rc)
{
    if (!text || !rc || !out || char_w <= 0 || line_h <= 0)
        return 0;
    out->line_count = 0u;
    out->total_width = 0;
    out->total_height = 0;

    const int rc_w = rc->right - rc->left;
    const int rc_h = rc->bottom - rc->top;
    const int single_line = ((format & USER32_32_DT_SINGLELINE) != 0u) ? 1 : 0;
    const int word_break = (!single_line && (format & USER32_32_DT_WORDBREAK) != 0u && rc_w > 0) ? 1 : 0;
    const unsigned max_chars = word_break ? ((rc_w >= char_w) ? (unsigned)(rc_w / char_w) : 1u) : 0xFFFFFFFFu;

    if (len == 0u)
    {
        out->lines[0].start = 0u;
        out->lines[0].len = 0u;
        out->line_count = 1u;
    }
    else if (single_line)
    {
        out->lines[0].start = 0u;
        out->lines[0].len = len;
        out->line_count = 1u;
    }
    else
    {
        unsigned pos = 0u;
        while (pos < len && out->line_count < USER32_32_DT_MAX_LINES)
        {
            const unsigned line_start = pos;
            unsigned hard_end = pos;
            while (hard_end < len && text[hard_end] != '\n' && text[hard_end] != '\r')
                ++hard_end;
            const unsigned seg_len = hard_end - line_start;
            if (word_break && seg_len > max_chars)
            {
                unsigned last_sp = 0u;
                int found_sp = 0;
                for (unsigned k = 0u; k <= max_chars && k < seg_len; ++k)
                {
                    if (text[line_start + k] == ' ' || text[line_start + k] == '\t')
                    {
                        last_sp = k;
                        found_sp = 1;
                    }
                }
                const unsigned break_at = (found_sp && last_sp > 0u) ? last_sp : max_chars;
                unsigned emit_len = break_at;
                while (emit_len > 0u &&
                       (text[line_start + emit_len - 1u] == ' ' || text[line_start + emit_len - 1u] == '\t'))
                    --emit_len;
                out->lines[out->line_count].start = line_start;
                out->lines[out->line_count].len = emit_len;
                ++out->line_count;

                pos = line_start + break_at;
                while (pos < hard_end && (text[pos] == ' ' || text[pos] == '\t'))
                    ++pos;
                if (pos == hard_end)
                {
                    if (pos < len && text[pos] == '\r')
                        ++pos;
                    if (pos < len && text[pos] == '\n')
                        ++pos;
                }
            }
            else
            {
                out->lines[out->line_count].start = line_start;
                out->lines[out->line_count].len = seg_len;
                ++out->line_count;
                pos = hard_end;
                if (pos < len && text[pos] == '\r')
                    ++pos;
                if (pos < len && text[pos] == '\n')
                    ++pos;
            }
        }
        if (out->line_count == 0u)
        {
            out->lines[0].start = 0u;
            out->lines[0].len = 0u;
            out->line_count = 1u;
        }
    }

    int max_w = 0;
    for (unsigned i = 0u; i < out->line_count; ++i)
    {
        const int lw = (int)out->lines[i].len * char_w;
        out->lines[i].width = lw;
        if (lw > max_w)
            max_w = lw;
    }
    const int total_h = (int)out->line_count * line_h;
    out->total_width = max_w;
    out->total_height = total_h;

    int base_y = rc->top;
    if ((format & USER32_32_DT_BOTTOM) != 0u)
        base_y = rc->bottom - total_h;
    else if ((format & USER32_32_DT_VCENTER) != 0u)
        base_y = rc->top + (rc_h - total_h) / 2;

    for (unsigned i = 0u; i < out->line_count; ++i)
    {
        const int lw = out->lines[i].width;
        int x = rc->left;
        if ((format & USER32_32_DT_RIGHT) != 0u)
            x = rc->right - lw;
        else if ((format & USER32_32_DT_CENTER) != 0u)
            x = rc->left + (rc_w - lw) / 2;
        out->lines[i].x = x;
        out->lines[i].y = base_y + (int)i * line_h;
    }

    if ((format & USER32_32_DT_CALCRECT) != 0u && out_calc_rc)
    {
        out_calc_rc->left = rc->left;
        out_calc_rc->top = rc->top;
        out_calc_rc->right = rc->left + max_w;
        out_calc_rc->bottom = rc->top + total_h;
    }
    return total_h;
}

static inline unsigned user32_32_cursor_to_gdi_shape(unsigned cursor_id)
{
    switch (cursor_id)
    {
    case USER32_32_IDC_IBEAM:
        return 1u;
    case USER32_32_IDC_HAND:
        return 2u;
    case USER32_32_IDC_WAIT:
        return 3u;
    case USER32_32_IDC_SIZENS:
        return 4u;
    case USER32_32_IDC_SIZEWE:
        return 5u;
    case USER32_32_IDC_SIZENESW:
        return 6u;
    case USER32_32_IDC_SIZENWSE:
        return 7u;
    case USER32_32_IDC_ARROW:
    case 0u:
        return 0u;
    default:
        /* Custom RGBA cursor slots from SYS_GDI_CREATE_CURSOR_RGBA live at >= 256
         * and below Win32 IDC_* ordinals (32512). Forward them directly. */
        if (cursor_id >= 256u && cursor_id < 32512u)
            return cursor_id;
        return 0u;
    }
}

static inline unsigned user32_32_cursor_set_state(User32CursorState* st, unsigned next_cursor)
{
    if (!st)
        return 0u;
    const unsigned prev = st->current;
    st->current = next_cursor;
    return prev;
}

static inline unsigned user32_32_cursor_get_state(const User32CursorState* st)
{
    return st ? st->current : 0u;
}

#ifndef DUETOS_WAVE25_HOST_TEST

static User32DirtyTable s_dirty_table;
static User32CursorState s_cursor_state = {USER32_32_IDC_ARROW};

/* ------------------------------------------------------------------
 * Geometry + metrics
 * ------------------------------------------------------------------ */

/* struct user32_rect lives in user32_32_internal.h — both this TU and
 * user32_32_util.c decode the kernel's rect writes. */

static BOOL user32_get_rect(HWND h, unsigned selector, void* rect)
{
    if (!rect)
        return 0;
    if ((unsigned)(unsigned long)h == USER32_32_DESKTOP_HWND)
    {
        const int cx = duet_syscall1(SYS_WIN_GET_METRIC, 0u /* SM_CXSCREEN */);
        const int cy = duet_syscall1(SYS_WIN_GET_METRIC, 1u /* SM_CYSCREEN */);
        return user32_32_desktop_rect(cx, cy, (struct user32_rect*)rect) ? 1 : 0;
    }
    return duet_syscall3(SYS_WIN_GET_RECT, (unsigned)(unsigned long)h, selector, (unsigned)(unsigned long)rect) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall GetClientRect(HWND h, void* rect)
{
    return user32_get_rect(h, 1 /* client */, rect);
}

__declspec(dllexport) BOOL __stdcall GetWindowRect(HWND h, void* rect)
{
    return user32_get_rect(h, 0 /* window */, rect);
}

__declspec(dllexport) INT __stdcall GetSystemMetrics(int index)
{
    return duet_syscall1(SYS_WIN_GET_METRIC, (unsigned)index);
}

/* SYS_WIN_MOVE flags — bit 0 = SWP_NOMOVE, bit 1 = SWP_NOSIZE. */
#define WIN_MOVE_NOMOVE 0x1
#define WIN_MOVE_NOSIZE 0x2

__declspec(dllexport) BOOL __stdcall MoveWindow(HWND h, int x, int y, int w, int ht, BOOL repaint)
{
    const int rv =
        duet_syscall6(SYS_WIN_MOVE, (unsigned)(unsigned long)h, (unsigned)x, (unsigned)y, (unsigned)w, (unsigned)ht, 0);
    if (rv && repaint)
    {
        (void)duet_syscall2(SYS_WIN_INVALIDATE, (unsigned)(unsigned long)h, 0);
    }
    return rv ? 1 : 0;
}

/* Win32 SWP_* bits, in the caller's flag word. */
#define SWP_NOSIZE 0x0001
#define SWP_NOMOVE 0x0002

__declspec(dllexport) BOOL __stdcall SetWindowPos(HWND h, HWND after, int x, int y, int w, int ht, UINT flags)
{
    /* Z-order (`after`) is the compositor's to decide; the only
     * ordering control ring 3 has is SetActiveWindow, which
     * SetForegroundWindow already exposes. */
    (void)after;
    unsigned kflags = 0;
    if (flags & SWP_NOMOVE)
        kflags |= WIN_MOVE_NOMOVE;
    if (flags & SWP_NOSIZE)
        kflags |= WIN_MOVE_NOSIZE;
    return duet_syscall6(SYS_WIN_MOVE, (unsigned)(unsigned long)h, (unsigned)x, (unsigned)y, (unsigned)w, (unsigned)ht,
                         kflags)
               ? 1
               : 0;
}

__declspec(dllexport) BOOL __stdcall SetWindowTextA(HWND h, const char* text)
{
    user32_record_set_title(h, text);
    return duet_syscall2(SYS_WIN_SET_TEXT, (unsigned)(unsigned long)h, (unsigned)(unsigned long)text) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall SetWindowTextW(HWND h, const wchar_t16* text)
{
    char flat[WIN_TITLE_MAX];
    user32_w_to_ascii(text, flat, WIN_TITLE_MAX);
    return SetWindowTextA(h, flat);
}

__declspec(dllexport) HWND __stdcall GetParent(HWND h)
{
    return (HWND)(unsigned long)(unsigned)duet_syscall1(SYS_WIN_GET_PARENT, (unsigned)(unsigned long)h);
}

/* The compositor's client area is the window rect inset by the
 * chrome, and SYS_WIN_GET_RECT reports both, so the two coordinate
 * spaces differ by the window origin plus the title bar. */
static BOOL user32_map_point(HWND h, void* pt, int to_client)
{
    if (!pt)
        return 0;
    struct user32_rect wr = {0, 0, 0, 0};
    struct user32_rect cr = {0, 0, 0, 0};
    if (!user32_get_rect(h, 0, &wr) || !user32_get_rect(h, 1, &cr))
        return 0;
    /* Client height is smaller than window height by exactly the
     * chrome; the horizontal border is the residual width. */
    const INT border = ((wr.right - wr.left) - (cr.right - cr.left)) / 2;
    const INT origin_x = wr.left + border;
    const INT origin_y = wr.bottom - (cr.bottom - cr.top);
    INT* p = (INT*)pt;
    if (to_client)
    {
        p[0] -= origin_x;
        p[1] -= origin_y;
    }
    else
    {
        p[0] += origin_x;
        p[1] += origin_y;
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall ScreenToClient(HWND h, void* pt)
{
    return user32_map_point(h, pt, 1);
}

__declspec(dllexport) BOOL __stdcall ClientToScreen(HWND h, void* pt)
{
    return user32_map_point(h, pt, 0);
}

/* GetDesktopWindow — returns the canonical desktop-window handle;
 * GetWindowRect / GetClientRect / ScreenToClient / ClientToScreen
 * recognise it and report the real display bounds (SM_CXSCREEN x
 * SM_CYSCREEN). */
__declspec(dllexport) HWND __stdcall GetDesktopWindow(void)
{
    return (HWND)(unsigned long)USER32_32_DESKTOP_HWND;
}

/* ------------------------------------------------------------------
 * Paint
 * ------------------------------------------------------------------ */

__declspec(dllexport) BOOL __stdcall InvalidateRect(HWND h, const void* rect, BOOL erase)
{
    const unsigned raw = (unsigned)(unsigned long)h;
    (void)user32_32_dirty_invalidate(&s_dirty_table, raw, (const struct user32_rect*)rect, erase ? 1 : 0);
    return duet_syscall2(SYS_WIN_INVALIDATE, raw, (unsigned)erase) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall ValidateRect(HWND h, const void* rect)
{
    const unsigned raw = (unsigned)(unsigned long)h;
    (void)user32_32_dirty_validate(&s_dirty_table, raw, (const struct user32_rect*)rect);
    struct user32_rect rem = {0, 0, 0, 0};
    int rem_erase = 0;
    if (!user32_32_dirty_get_update_rect(&s_dirty_table, raw, (const struct user32_rect*)0, &rem, &rem_erase))
        return duet_syscall1(SYS_WIN_VALIDATE, raw) ? 1 : 0;
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetUpdateRect(HWND h, void* rect, BOOL erase)
{
    (void)erase;
    const unsigned raw = (unsigned)(unsigned long)h;
    struct user32_rect client = {0, 0, 0, 0};
    const int have_client = user32_get_rect(h, 1 /* client */, &client) ? 1 : 0;
    int dirty_erase = 0;
    return user32_32_dirty_get_update_rect(&s_dirty_table, raw, have_client ? &client : (const struct user32_rect*)0,
                                           (struct user32_rect*)rect, &dirty_erase)
               ? 1
               : 0;
}

/* PAINTSTRUCT on i386: { HDC hdc; BOOL fErase; RECT rcPaint;
 * BOOL fRestore; BOOL fIncUpdate; BYTE rgbReserved[32]; } — 64
 * bytes, versus 72 on x86_64. Only the first three fields carry
 * meaning; rgbReserved is left untouched. */
struct user32_paintstruct32
{
    HDC hdc;
    BOOL fErase;
    struct user32_rect rcPaint;
    BOOL fRestore;
    BOOL fIncUpdate;
    unsigned char rgbReserved[32];
};

__declspec(dllexport) HDC __stdcall GetDC(HWND h)
{
    /* The HDC is the HWND with the GDI tag folded in, so a later
     * draw call can recover the target window from the DC alone.
     * Mirrors the 64-bit pair's encoding, narrowed to fit a 32-bit
     * handle. */
    return (HDC)(unsigned long)((unsigned)(unsigned long)h | DUET32_GDI_HDC_TAG);
}

__declspec(dllexport) HDC __stdcall GetWindowDC(HWND h)
{
    return GetDC(h);
}

__declspec(dllexport) INT __stdcall ReleaseDC(HWND h, HDC dc)
{
    /* Window DCs are pure handle arithmetic — nothing to release. */
    (void)h;
    (void)dc;
    return 1;
}

__declspec(dllexport) HDC __stdcall BeginPaint(HWND h, void* ps)
{
    HDC hdc = GetDC(h);
    if (ps)
    {
        struct user32_paintstruct32* p = (struct user32_paintstruct32*)ps;
        struct user32_rect client = {0, 0, 0, 0};
        const int have_client = user32_get_rect(h, 1 /* client */, &client) ? 1 : 0;
        struct user32_rect dirty_rc = {0, 0, 0, 0};
        int dirty_erase = 1;
        p->hdc = hdc;
        if (user32_32_dirty_get_update_rect(&s_dirty_table, (unsigned)(unsigned long)h,
                                            have_client ? &client : (const struct user32_rect*)0, &dirty_rc,
                                            &dirty_erase))
        {
            p->fErase = dirty_erase ? 1 : 0;
            p->rcPaint = dirty_rc;
        }
        else
        {
            p->fErase = 1;
            p->rcPaint = client;
        }
        p->fRestore = 0;
        p->fIncUpdate = 0;
    }
    /* Clear tracked dirty rect and kernel dirty bit now that painting starts. */
    (void)user32_32_dirty_validate(&s_dirty_table, (unsigned)(unsigned long)h, (const struct user32_rect*)0);
    (void)duet_syscall1(SYS_WIN_VALIDATE, (unsigned)(unsigned long)h);
    return hdc;
}

__declspec(dllexport) BOOL __stdcall EndPaint(HWND h, const void* ps)
{
    /* BeginPaint already validated; the display list the paint
     * recorded is replayed by the compositor on its own schedule. */
    (void)h;
    (void)ps;
    return 1;
}

/* ------------------------------------------------------------------
 * The drawing calls Windows homes in USER32
 *
 * FillRect / FrameRect / DrawText are USER32 exports, so an importer
 * resolves them here and never reaches gdi32. They record the same
 * display-list primitives gdi32_32 does, decoding the shared brush
 * and HDC encodings from duet32_gdi_abi.h.
 * ------------------------------------------------------------------ */

static BOOL user32_rect_primitive(int nr, HDC dc, const struct user32_rect* rc, unsigned colour)
{
    const unsigned hwnd = Duet32HwndFromHdc(dc);
    if (!hwnd || !rc)
        return 0;
    const INT w = rc->right - rc->left;
    const INT h = rc->bottom - rc->top;
    if (w <= 0 || h <= 0)
        return 1;
    return duet_syscall6(nr, hwnd, (unsigned)rc->left, (unsigned)rc->top, (unsigned)w, (unsigned)h, colour) ? 1 : 0;
}

__declspec(dllexport) INT __stdcall FillRect(HDC dc, const void* rect, HANDLE brush)
{
    return user32_rect_primitive(SYS_GDI_FILL_RECT, dc, (const struct user32_rect*)rect,
                                 Duet32GdiObjectColour(brush, DUET32_GDI_BRUSH_TAG));
}

__declspec(dllexport) INT __stdcall FrameRect(HDC dc, const void* rect, HANDLE brush)
{
    return user32_rect_primitive(SYS_GDI_RECTANGLE, dc, (const struct user32_rect*)rect,
                                 Duet32GdiObjectColour(brush, DUET32_GDI_BRUSH_TAG));
}

/* DrawText — multi-line word wrapping (DT_WORDBREAK), horizontal and
 * vertical alignment (DT_CENTER, DT_RIGHT, DT_VCENTER, DT_BOTTOM),
 * DT_SINGLELINE, and DT_CALCRECT measurement. */
static __attribute__((noinline)) BOOL user32_draw_text_line(unsigned hwnd, int x, int y, const char* text, unsigned len)
{
    return duet_syscall6(SYS_GDI_TEXT_OUT, hwnd, (unsigned)x, (unsigned)y, (unsigned)(unsigned long)text, len,
                         0x00FFFFFFu)
               ? 1
               : 0;
}

static INT user32_draw_text_formatted(HDC dc, const char* text, unsigned len, struct user32_rect* rc, UINT format)
{
    if (!text || !rc)
        return 0;
    const unsigned hwnd = Duet32HwndFromHdc(dc);
    if (!hwnd && (format & USER32_32_DT_CALCRECT) == 0u)
        return 0;
    User32DrawTextLayout layout;
    struct user32_rect calc = *rc;
    const int total_h = user32_32_layout_text(text, len, rc, format, 8, 16, &layout, &calc);
    if ((format & USER32_32_DT_CALCRECT) != 0u)
    {
        *rc = calc;
        return total_h;
    }
    for (unsigned i = 0u; i < layout.line_count; ++i)
    {
        if (layout.lines[i].len == 0u)
            continue;
        (void)user32_draw_text_line(hwnd, layout.lines[i].x, layout.lines[i].y, text + layout.lines[i].start,
                                    layout.lines[i].len);
    }
    return total_h;
}

__declspec(dllexport) INT __stdcall DrawTextA(HDC dc, const char* text, int len, void* rect, UINT format)
{
    if (!text || !rect)
        return 0;
    unsigned n = 0u;
    if (len >= 0)
    {
        n = (unsigned)len;
    }
    else
    {
        while (text[n])
            ++n;
    }
    return user32_draw_text_formatted(dc, text, n, (struct user32_rect*)rect, format);
}

__declspec(dllexport) INT __stdcall DrawTextW(HDC dc, const wchar_t16* text, int len, void* rect, UINT format)
{
    if (!text || !rect)
        return 0;
    char flat[512];
    const unsigned cap = (unsigned)sizeof(flat) - 1u;
    const unsigned limit = (len < 0) ? cap : ((unsigned)len < cap ? (unsigned)len : cap);
    unsigned n = 0u;
    for (; n < limit && text[n] != 0; ++n)
    {
        wchar_t16 c = text[n];
        flat[n] = (c > 0 && c < 0x7F) ? (char)c : '?';
    }
    flat[n] = '\0';
    return user32_draw_text_formatted(dc, flat, n, (struct user32_rect*)rect, format);
}

/* ------------------------------------------------------------------
 * Focus / activation
 * ------------------------------------------------------------------ */

__declspec(dllexport) HWND __stdcall GetFocus(void)
{
    return (HWND)(unsigned long)(unsigned)duet_syscall0(SYS_WIN_GET_FOCUS);
}

__declspec(dllexport) HWND __stdcall SetFocus(HWND h)
{
    return (HWND)(unsigned long)(unsigned)duet_syscall1(SYS_WIN_SET_FOCUS, (unsigned)(unsigned long)h);
}

__declspec(dllexport) HWND __stdcall GetActiveWindow(void)
{
    return (HWND)(unsigned long)(unsigned)duet_syscall0(SYS_WIN_GET_ACTIVE);
}

__declspec(dllexport) HWND __stdcall SetActiveWindow(HWND h)
{
    return (HWND)(unsigned long)(unsigned)duet_syscall1(SYS_WIN_SET_ACTIVE, (unsigned)(unsigned long)h);
}

__declspec(dllexport) HWND __stdcall GetForegroundWindow(void)
{
    return GetActiveWindow();
}

__declspec(dllexport) BOOL __stdcall SetForegroundWindow(HWND h)
{
    (void)SetActiveWindow(h);
    return 1;
}

/* ------------------------------------------------------------------
 * Input state
 * ------------------------------------------------------------------ */

__declspec(dllexport) SHORT __stdcall GetKeyState(int vk)
{
    return (SHORT)duet_syscall1(SYS_WIN_GET_KEYSTATE, (unsigned)vk);
}

__declspec(dllexport) SHORT __stdcall GetAsyncKeyState(int vk)
{
    return GetKeyState(vk);
}

__declspec(dllexport) BOOL __stdcall GetCursorPos(void* pt)
{
    if (!pt)
        return 0;
    return duet_syscall1(SYS_WIN_GET_CURSOR, (unsigned)(unsigned long)pt) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall SetCursorPos(int x, int y)
{
    return duet_syscall2(SYS_WIN_SET_CURSOR, (unsigned)x, (unsigned)y) ? 1 : 0;
}

__declspec(dllexport) HWND __stdcall SetCapture(HWND h)
{
    return (HWND)(unsigned long)(unsigned)duet_syscall1(SYS_WIN_SET_CAPTURE, (unsigned)(unsigned long)h);
}

__declspec(dllexport) BOOL __stdcall ReleaseCapture(void)
{
    return duet_syscall0(SYS_WIN_RELEASE_CAPTURE) ? 1 : 0;
}

__declspec(dllexport) HWND __stdcall GetCapture(void)
{
    return (HWND)(unsigned long)(unsigned)duet_syscall0(SYS_WIN_GET_CAPTURE);
}

/* SetCursor / GetCursor — tracks the active HCURSOR handle and forwards
 * standard IDC_* / custom cursor shapes to the compositor via
 * SYS_GDI_SET_CURSOR (174), returning the previous HCURSOR. */
__declspec(dllexport) HCURSOR __stdcall SetCursor(HCURSOR cursor)
{
    const unsigned next_id = (unsigned)(unsigned long)cursor;
    const unsigned prev_id = user32_32_cursor_set_state(&s_cursor_state, next_id);
    const unsigned shape = user32_32_cursor_to_gdi_shape(next_id);
    (void)duet_syscall1(SYS_GDI_SET_CURSOR, shape);
    return (HCURSOR)(unsigned long)prev_id;
}

__declspec(dllexport) HCURSOR __stdcall GetCursor(void)
{
    return (HCURSOR)(unsigned long)user32_32_cursor_get_state(&s_cursor_state);
}

/* ------------------------------------------------------------------
 * Timers
 * ------------------------------------------------------------------ */

__declspec(dllexport) UINT __stdcall SetTimer(HWND h, UINT id, UINT interval_ms, void* proc)
{
    /* GAP: a non-null TIMERPROC is ignored — WM_TIMER is posted to
     * the window queue and the pump dispatches it through the
     * WNDPROC instead. Revisit if a PE is seen relying on the
     * callback form. */
    (void)proc;
    return (UINT)duet_syscall3(SYS_WIN_TIMER_SET, (unsigned)(unsigned long)h, id, interval_ms);
}

__declspec(dllexport) BOOL __stdcall KillTimer(HWND h, UINT id)
{
    return duet_syscall2(SYS_WIN_TIMER_KILL, (unsigned)(unsigned long)h, id) ? 1 : 0;
}

/* ------------------------------------------------------------------
 * Caret
 * ------------------------------------------------------------------ */

static BOOL user32_caret_op(unsigned op, unsigned a1, unsigned a2, unsigned a3)
{
    return duet_syscall4(SYS_WIN_CARET, op, a1, a2, a3) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall CreateCaret(HWND h, HANDLE bitmap, int w, int ht)
{
    /* A bitmap caret would need a GDI object the compositor can
     * blit; the kernel draws a solid block instead. */
    (void)bitmap;
    return user32_caret_op(0, (unsigned)w, (unsigned)ht, (unsigned)(unsigned long)h);
}

__declspec(dllexport) BOOL __stdcall DestroyCaret(void)
{
    return user32_caret_op(1, 0, 0, 0);
}

__declspec(dllexport) BOOL __stdcall SetCaretPos(int x, int y)
{
    return user32_caret_op(2, (unsigned)x, (unsigned)y, 0);
}

__declspec(dllexport) BOOL __stdcall ShowCaret(HWND h)
{
    (void)h;
    return user32_caret_op(3, 0, 0, 0);
}

__declspec(dllexport) BOOL __stdcall HideCaret(HWND h)
{
    (void)h;
    return user32_caret_op(4, 0, 0, 0);
}

__declspec(dllexport) UINT __stdcall GetCaretBlinkTime(void)
{
    return (UINT)duet_syscall4(SYS_WIN_CARET, 5u, 0u, 0u, 0u);
}

__declspec(dllexport) BOOL __stdcall SetCaretBlinkTime(UINT msec)
{
    return user32_caret_op(6u, msec, 0u, 0u);
}

/* ------------------------------------------------------------------
 * Clipboard
 *
 * The kernel owns one system-wide text clipboard. Open/Close/Empty
 * exist only to satisfy the Win32 protocol — there is no ownership
 * to arbitrate with a single clipboard and no other claimant.
 * ------------------------------------------------------------------ */

#define CF_TEXT 1

__declspec(dllexport) BOOL __stdcall OpenClipboard(HWND owner)
{
    (void)owner;
    return 1;
}

__declspec(dllexport) BOOL __stdcall CloseClipboard(void)
{
    return 1;
}

__declspec(dllexport) BOOL __stdcall EmptyClipboard(void)
{
    static const char empty[1] = {'\0'};
    return duet_syscall1(SYS_WIN_CLIP_SET_TEXT, (unsigned)(unsigned long)empty) ? 1 : 0;
}

/* GetClipboardData hands back an HGLOBAL the caller may read. The
 * shadow buffer is refilled on every call, matching Win32's
 * "copy it out before the next call, do not free it" convention. */
static char s_clipboard_shadow[1024];

__declspec(dllexport) HANDLE __stdcall GetClipboardData(UINT fmt)
{
    if (fmt != CF_TEXT)
        return (HANDLE)0;
    s_clipboard_shadow[0] = '\0';
    (void)duet_syscall2(SYS_WIN_CLIP_GET_TEXT, (unsigned)(unsigned long)s_clipboard_shadow,
                        (unsigned)sizeof(s_clipboard_shadow));
    /* An empty clipboard reads back as an empty C string, which is
     * what a strlen-style caller expects. */
    return (HANDLE)s_clipboard_shadow;
}

__declspec(dllexport) HANDLE __stdcall SetClipboardData(UINT fmt, HANDLE data)
{
    if (fmt != CF_TEXT || !data)
        return (HANDLE)0;
    (void)duet_syscall1(SYS_WIN_CLIP_SET_TEXT, (unsigned)(unsigned long)data);
    return data;
}

/* ------------------------------------------------------------------
 * Message box + resources
 * ------------------------------------------------------------------ */

__declspec(dllexport) INT __stdcall MessageBoxA(HWND owner, const char* text, const char* caption, UINT type)
{
    (void)owner;
    (void)type;
    /* No modal dialog is drawn: the kernel records the text as a
     * [msgbox] serial line and reports IDOK so the caller continues
     * down its "user clicked OK" path. */
    (void)duet_syscall2(SYS_WIN_MSGBOX, (unsigned)(unsigned long)text, (unsigned)(unsigned long)caption);
    return 1; /* IDOK */
}

__declspec(dllexport) INT __stdcall MessageBoxW(HWND owner, const wchar_t16* text, const wchar_t16* caption, UINT type)
{
    char flat_text[256];
    char flat_caption[WIN_TITLE_MAX];
    user32_w_to_ascii(text, flat_text, sizeof(flat_text));
    user32_w_to_ascii(caption, flat_caption, sizeof(flat_caption));
    return MessageBoxA(owner, flat_text, flat_caption, type);
}

/* LoadIcon/LoadCursor — REAL for system resources (NULL hInstance
 * returns sentinel); REAL for PE resources (decode .rsrc, register
 * icon as GDI bitmap or cursor via SYS_GDI_CREATE_CURSOR_RGBA).
 * Both a MAKEINTRESOURCE ordinal and a name-STRING resource are
 * accepted; a string is folded ASCII-case-insensitively against the
 * IMAGE_RESOURCE_DIR_STRING_U entries, which is what the resource
 * compiler and the Win32 loader both do.
 * See userland/libs/user32/user32.c for the matching 64-bit impl. */

#define IDC_ARROW_32 32512

/* Forward-declare — pe_resources.h is included below for LoadString. */
#include "../common/pe_resources.h"

int user32_32_mui_view(DUET_RES_VIEW* out_view);

#define SYS_GDI_CREATE_COMPAT_BITMAP 107
#define SYS_GDI_SET_DIBITS 214
#define SYS_GDI_CREATE_CURSOR_RGBA 224

/* --- MAKEINTRESOURCE / named-resource key construction ---
 *
 * Same contract as the x86_64 sibling in userland/libs/user32/user32.c,
 * duplicated for the reason kernel32_32_resource.c states: on i386 a
 * pointer is 32 bits, so IS_INTRESOURCE's high-half test is a different
 * expression and sharing the translation layer would leak a 64-bit
 * shape into a `_32` DLL. Both halves accept a name-STRING resource as
 * well as a MAKEINTRESOURCE ordinal. */
#define USER32_32_RES_NAME_MAX 255u

static int user32_32_res_is_int(const void* p)
{
    return ((unsigned long)p >> 16) == 0ul;
}

static DUET_RES_KEY user32_32_res_key_from_wide(const wchar_t16* p)
{
    unsigned int len = 0;
    if (p == (const wchar_t16*)0 || user32_32_res_is_int((const void*)p))
        return duet_res_key_id((unsigned int)(unsigned long)(const void*)p);
    while (len < USER32_32_RES_NAME_MAX && p[len] != 0)
        ++len;
    if (p[len] != 0)
        return duet_res_key_name((const unsigned short*)0, 0u);
    return duet_res_key_name((const unsigned short*)p, len);
}

/* `buf` must stay live for as long as the returned key is used. Names that
 * do not terminate within the caller-independent cap fail closed instead of
 * being truncated into a different resource name. */
static DUET_RES_KEY user32_32_res_key_from_ansi(const char* s, wchar_t16* buf, unsigned int cap)
{
    unsigned int i = 0;
    if (s == (const char*)0 || user32_32_res_is_int((const void*)s))
        return duet_res_key_id((unsigned int)(unsigned long)(const void*)s);
    if (!buf || cap < 2u)
        return duet_res_key_name((const unsigned short*)0, 0u);
    while (s[i] != 0 && i + 1u < cap)
    {
        buf[i] = (wchar_t16)(unsigned char)s[i];
        ++i;
    }
    if (s[i] != 0)
        return duet_res_key_name((const unsigned short*)0, 0u);
    buf[i] = 0;
    return duet_res_key_name((const unsigned short*)buf, i);
}

static int user32_32_res_key_usable(const DUET_RES_KEY* key)
{
    if (key->by_name)
        return key->name_len != 0u;
    return key->id != 0u && key->id <= 0xFFFFu;
}

static HICON __stdcall user32_32_load_icon_impl(HINSTANCE inst, const DUET_RES_KEY* name)
{
    if (inst == (HINSTANCE)0)
        return (HICON)1; /* system icon sentinel */
    if (!user32_32_res_key_usable(name))
        return (HICON)1;
    {
        DUET_RES_VIEW view;
        unsigned int icon_id = 0;
        unsigned int iw = 0, ih = 0;
        const void* base = (const void*)inst;
        int found = 0;
        if (duet_res_init(base, &view) &&
            duet_res_pick_icon_key(&view, DUET_RES_TYPE_GROUP_ICON, name, 32, 32, &icon_id, &iw, &ih))
            found = 1;
        else if (user32_32_is_exe_module(inst) && user32_32_mui_view(&view) &&
                 duet_res_pick_icon_key(&view, DUET_RES_TYPE_GROUP_ICON, name, 32, 32, &icon_id, &iw, &ih))
            found = 1;
        if (!found)
            return (HICON)1;
        if (iw == 0 || ih == 0 || iw > 64 || ih > 64)
            return (HICON)1;
        {
            unsigned char* bgra =
                (unsigned char*)(unsigned long)(unsigned)duet_syscall1(11 /* SYS_HEAP_ALLOC */, 64u * 64u * 4u);
            if (!bgra)
                return (HICON)1;
            if (!duet_res_decode_icon(&view, DUET_RES_TYPE_ICON, icon_id, iw, ih, bgra, 64 * 64, (unsigned int*)0,
                                      (unsigned int*)0))
            {
                (void)duet_syscall1(12 /* SYS_HEAP_FREE */, (unsigned)(unsigned long)bgra);
                return (HICON)1;
            }
            {
                int bmp_h = duet_syscall3(SYS_GDI_CREATE_COMPAT_BITMAP, 0, iw, ih);
                if (bmp_h == 0)
                {
                    (void)duet_syscall1(12 /* SYS_HEAP_FREE */, (unsigned)(unsigned long)bgra);
                    return (HICON)1;
                }
                duet_syscall6(SYS_GDI_SET_DIBITS, (unsigned)bmp_h, (unsigned)(unsigned long)bgra, iw, ih, 32, iw * 4);
                (void)duet_syscall1(12 /* SYS_HEAP_FREE */, (unsigned)(unsigned long)bgra);
                return (HICON)(unsigned long)bmp_h;
            }
        }
    }
}

__declspec(dllexport) HICON __stdcall LoadIconA(HINSTANCE inst, const char* name)
{
    wchar_t16 wide[USER32_32_RES_NAME_MAX + 1u];
    const DUET_RES_KEY key = user32_32_res_key_from_ansi(name, wide, USER32_32_RES_NAME_MAX + 1u);
    return user32_32_load_icon_impl(inst, &key);
}

__declspec(dllexport) HICON __stdcall LoadIconW(HINSTANCE inst, const wchar_t16* name)
{
    const DUET_RES_KEY key = user32_32_res_key_from_wide(name);
    return user32_32_load_icon_impl(inst, &key);
}

static HCURSOR __stdcall user32_32_load_cursor_impl(HINSTANCE inst, const DUET_RES_KEY* name)
{
    /* A string name has no system shape, so it falls back to IDC_ARROW. */
    if (inst == (HINSTANCE)0)
    {
        if (name->by_name || !user32_32_res_key_usable(name))
            return (HCURSOR)IDC_ARROW_32;
        return (HCURSOR)name->id;
    }
    if (!user32_32_res_key_usable(name))
        return (HCURSOR)IDC_ARROW_32;
    {
        DUET_RES_VIEW view;
        unsigned int cursor_id = 0;
        unsigned int cw = 0, ch = 0;
        const void* base = (const void*)inst;
        int found = 0;
        if (duet_res_init(base, &view) &&
            duet_res_pick_icon_key(&view, DUET_RES_TYPE_GROUP_CURSOR, name, 32, 32, &cursor_id, &cw, &ch))
            found = 1;
        else if (user32_32_is_exe_module(inst) && user32_32_mui_view(&view) &&
                 duet_res_pick_icon_key(&view, DUET_RES_TYPE_GROUP_CURSOR, name, 32, 32, &cursor_id, &cw, &ch))
            found = 1;
        if (!found)
            return (HCURSOR)IDC_ARROW_32;
        if (cw == 0 || ch == 0 || cw > 64 || ch > 64)
            return (HCURSOR)IDC_ARROW_32;
        {
            unsigned char* bgra =
                (unsigned char*)(unsigned long)(unsigned)duet_syscall1(11 /* SYS_HEAP_ALLOC */, 64u * 64u * 4u);
            unsigned int x_hot = 0, y_hot = 0;
            if (!bgra)
                return (HCURSOR)IDC_ARROW_32;
            if (!duet_res_decode_icon(&view, DUET_RES_TYPE_CURSOR, cursor_id, cw, ch, bgra, 64 * 64, &x_hot, &y_hot))
            {
                (void)duet_syscall1(12 /* SYS_HEAP_FREE */, (unsigned)(unsigned long)bgra);
                return (HCURSOR)IDC_ARROW_32;
            }
            {
                unsigned packed_dim = cw | (ch << 16);
                unsigned packed_hot = (x_hot & 0xFF) | ((y_hot & 0xFF) << 8);
                int result =
                    duet_syscall3(SYS_GDI_CREATE_CURSOR_RGBA, (unsigned)(unsigned long)bgra, packed_dim, packed_hot);
                (void)duet_syscall1(12 /* SYS_HEAP_FREE */, (unsigned)(unsigned long)bgra);
                if (result > 0)
                    return (HCURSOR)(unsigned long)result;
            }
        }
    }
    return (HCURSOR)IDC_ARROW_32;
}

__declspec(dllexport) HCURSOR __stdcall LoadCursorA(HINSTANCE inst, const char* name)
{
    wchar_t16 wide[USER32_32_RES_NAME_MAX + 1u];
    const DUET_RES_KEY key = user32_32_res_key_from_ansi(name, wide, USER32_32_RES_NAME_MAX + 1u);
    return user32_32_load_cursor_impl(inst, &key);
}

__declspec(dllexport) HCURSOR __stdcall LoadCursorW(HINSTANCE inst, const wchar_t16* name)
{
    const DUET_RES_KEY key = user32_32_res_key_from_wide(name);
    return user32_32_load_cursor_impl(inst, &key);
}

/* LoadImage — unified loader for IMAGE_ICON, IMAGE_CURSOR, IMAGE_BITMAP. */
#define IMAGE_BITMAP_32 0
#define IMAGE_ICON_32 1
#define IMAGE_CURSOR_32 2

/* LoadBitmap — decode RT_BITMAP (a packed DIB with no BITMAPFILEHEADER)
 * from the module's .rsrc into BGRA and create a GDI bitmap via the same
 * SYS_GDI_CREATE_COMPAT_BITMAP + SET_DIBITS pair user32_32_load_icon_impl
 * uses. NULL on any failure: Win32 has no system-bitmap fallback the way
 * LoadIcon/LoadCursor have system shapes, so failing closed with NULL is
 * the documented contract. See userland/libs/user32/user32.c for the
 * matching 64-bit impl. */
static HANDLE __stdcall user32_32_load_bitmap_impl(HINSTANCE inst, const DUET_RES_KEY* name)
{
    if (inst == (HINSTANCE)0)
        return (HANDLE)0; /* no module -> no .rsrc to decode */
    if (!user32_32_res_key_usable(name))
        return (HANDLE)0;
    {
        DUET_RES_VIEW view;
        unsigned int bw = 0, bh = 0, bpp = 0;
        const void* base = (const void*)inst;
        int found = 0;
        if (duet_res_init(base, &view) && duet_res_bitmap_info_key(&view, name, &bw, &bh, &bpp))
            found = 1;
        else if (user32_32_is_exe_module(inst) && user32_32_mui_view(&view) &&
                 duet_res_bitmap_info_key(&view, name, &bw, &bh, &bpp))
            found = 1;
        if (!found)
            return (HANDLE)0;
        /* GAP: bitmaps larger than 128x128 rejected (bounded 64 KiB
         * heap decode buffer) — revisit when a caller ships bigger art. */
        if (bw == 0 || bh == 0 || bw > 128 || bh > 128)
            return (HANDLE)0;
        {
            unsigned char* bgra =
                (unsigned char*)(unsigned long)(unsigned)duet_syscall1(11 /* SYS_HEAP_ALLOC */, 128u * 128u * 4u);
            if (!bgra)
                return (HANDLE)0;
            if (!duet_res_decode_bitmap_key(&view, name, bgra, 128 * 128, (unsigned int*)0, (unsigned int*)0))
            {
                (void)duet_syscall1(12 /* SYS_HEAP_FREE */, (unsigned)(unsigned long)bgra);
                return (HANDLE)0;
            }
            /* Create a GDI bitmap and upload the decoded pixels — the
             * same two syscalls user32_32_load_icon_impl uses. */
            {
                int bmp_h = duet_syscall3(SYS_GDI_CREATE_COMPAT_BITMAP, 0, bw, bh);
                if (bmp_h == 0)
                {
                    (void)duet_syscall1(12 /* SYS_HEAP_FREE */, (unsigned)(unsigned long)bgra);
                    return (HANDLE)0;
                }
                duet_syscall6(SYS_GDI_SET_DIBITS, (unsigned)bmp_h, (unsigned)(unsigned long)bgra, bw, bh, 32, bw * 4);
                (void)duet_syscall1(12 /* SYS_HEAP_FREE */, (unsigned)(unsigned long)bgra);
                return (HANDLE)(unsigned long)bmp_h;
            }
        }
    }
}

__declspec(dllexport) HANDLE __stdcall LoadBitmapA(HINSTANCE inst, const char* name)
{
    wchar_t16 wide[USER32_32_RES_NAME_MAX + 1u];
    const DUET_RES_KEY key = user32_32_res_key_from_ansi(name, wide, USER32_32_RES_NAME_MAX + 1u);
    return user32_32_load_bitmap_impl(inst, &key);
}
__declspec(dllexport) HANDLE __stdcall LoadBitmapW(HINSTANCE inst, const wchar_t16* name)
{
    const DUET_RES_KEY key = user32_32_res_key_from_wide(name);
    return user32_32_load_bitmap_impl(inst, &key);
}
/* Accelerator tables are copied into process-owned slots rather than retaining
 * a raw pointer into the module's .rsrc mapping.  That both makes handles
 * independently verifiable and prevents a later FreeLibrary from leaving a
 * dangling table behind.  The deliberately finite allocation is reclaimed by
 * DestroyAcceleratorTable, just like a normal Win32 HACCEL. */
#define USER32_ACCEL_TABLES 4u
#define USER32_ACCEL_ENTRIES 64u
#define USER32_ACCEL_ENTRY_SIZE 8u
#define USER32_WM_KEYDOWN 0x0100u
#define USER32_WM_SYSKEYDOWN 0x0104u
#define USER32_WM_COMMAND 0x0111u
#define USER32_FVIRTKEY 0x01u
#define USER32_FSHIFT 0x04u
#define USER32_FCONTROL 0x08u
#define USER32_FALT 0x10u

struct user32_accel_table
{
    unsigned int in_use;
    unsigned int count;
    unsigned char entries[USER32_ACCEL_ENTRIES][USER32_ACCEL_ENTRY_SIZE];
};

static struct user32_accel_table g_accel_tables[USER32_ACCEL_TABLES];
static volatile unsigned int g_accel_lock;

/* Defined in the string-resource section below. */
static int user32_string_view(HINSTANCE inst, DUET_RES_VIEW* view);

static unsigned int user32_le16(const unsigned char* p)
{
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8);
}

static void user32_accel_lock(void)
{
    while (__sync_lock_test_and_set(&g_accel_lock, 1u) != 0u)
    {
    }
}

static void user32_accel_unlock(void)
{
    __sync_lock_release(&g_accel_lock);
}

static struct user32_accel_table* user32_accel_from_handle(HANDLE accel)
{
    unsigned int i;
    for (i = 0; i < USER32_ACCEL_TABLES; ++i)
    {
        if ((HANDLE)(unsigned long)&g_accel_tables[i] == accel && g_accel_tables[i].in_use)
            return &g_accel_tables[i];
    }
    return (struct user32_accel_table*)0;
}

static HANDLE user32_load_accelerators(HINSTANCE inst, const DUET_RES_KEY* name)
{
    DUET_RES_VIEW view;
    DUET_RES_KEY type;
    unsigned int rva;
    unsigned int size;
    unsigned int count;
    unsigned int i;
    const unsigned char* data;

    if (!user32_32_res_key_usable(name))
        return (HANDLE)0;
    type = duet_res_key_id(DUET_RES_TYPE_ACCELERATOR);
    {
        int found = 0;
        if (user32_string_view(inst, &view) && duet_res_find(&view, &type, name, 0u, 0, &rva, &size))
            found = 1;
        else if (user32_32_is_exe_module(inst) && user32_32_mui_view(&view) &&
                 duet_res_find(&view, &type, name, 0u, 0, &rva, &size))
            found = 1;
        if (!found || size == 0u || (size % USER32_ACCEL_ENTRY_SIZE) != 0u)
            return (HANDLE)0;
    }
    count = size / USER32_ACCEL_ENTRY_SIZE;
    if (count > USER32_ACCEL_ENTRIES)
        return (HANDLE)0;
    data = duet_res_at(&view, rva, size);
    if (!data)
        return (HANDLE)0;
    user32_accel_lock();
    for (i = 0; i < USER32_ACCEL_TABLES; ++i)
    {
        unsigned int j;
        if (g_accel_tables[i].in_use)
            continue;
        for (j = 0; j < count; ++j)
        {
            unsigned int b;
            for (b = 0; b < USER32_ACCEL_ENTRY_SIZE; ++b)
                g_accel_tables[i].entries[j][b] = data[j * USER32_ACCEL_ENTRY_SIZE + b];
        }
        g_accel_tables[i].count = count;
        g_accel_tables[i].in_use = 1u;
        user32_accel_unlock();
        return (HANDLE)(unsigned long)&g_accel_tables[i];
    }
    user32_accel_unlock();
    return (HANDLE)0;
}

__declspec(dllexport) HANDLE __stdcall LoadAcceleratorsA(HINSTANCE inst, const char* name)
{
    wchar_t16 wide[USER32_32_RES_NAME_MAX + 1u];
    const DUET_RES_KEY key = user32_32_res_key_from_ansi(name, wide, USER32_32_RES_NAME_MAX + 1u);
    return user32_load_accelerators(inst, &key);
}

__declspec(dllexport) HANDLE __stdcall LoadAcceleratorsW(HINSTANCE inst, const wchar_t16* name)
{
    const DUET_RES_KEY key = user32_32_res_key_from_wide(name);
    return user32_load_accelerators(inst, &key);
}

__declspec(dllexport) BOOL __stdcall DestroyAcceleratorTable(HANDLE accel)
{
    struct user32_accel_table* table;
    user32_accel_lock();
    table = user32_accel_from_handle(accel);
    if (!table)
    {
        user32_accel_unlock();
        return 0;
    }
    table->count = 0u;
    table->in_use = 0u;
    user32_accel_unlock();
    return 1;
}

static INT user32_translate_accelerator(HWND hwnd, HANDLE accel, const struct user32_msg32* msg)
{
    struct user32_accel_table* table;
    unsigned int i;
    unsigned int command = 0u;
    BOOL matched = 0;
    const unsigned int key = msg ? msg->wParam & 0xffffu : 0u;
    const BOOL shift = (GetKeyState(0x10) & 0x8000) != 0;
    const BOOL ctrl = (GetKeyState(0x11) & 0x8000) != 0;
    const BOOL alt = (GetKeyState(0x12) & 0x8000) != 0;
    if (!msg || (msg->message != USER32_WM_KEYDOWN && msg->message != USER32_WM_SYSKEYDOWN))
        return 0;
    user32_accel_lock();
    table = user32_accel_from_handle(accel);
    if (!table)
    {
        user32_accel_unlock();
        return 0;
    }
    for (i = 0; i < table->count; ++i)
    {
        const unsigned char* e = table->entries[i];
        const unsigned int virt = e[0];
        if (user32_le16(e + 2) != key)
            continue;
        if ((virt & USER32_FVIRTKEY) != 0u &&
            (((virt & USER32_FSHIFT) != 0u) != shift || ((virt & USER32_FCONTROL) != 0u) != ctrl ||
             ((virt & USER32_FALT) != 0u) != alt))
            continue;
        command = user32_le16(e + 4);
        matched = 1;
        break;
    }
    user32_accel_unlock();
    if (!matched)
        return 0;
    (void)duet_syscall4(SYS_WIN_POST_MSG, (unsigned)(unsigned long)hwnd, USER32_WM_COMMAND,
                        (unsigned)((1u << 16) | command), 0u);
    return 1;
}

__declspec(dllexport) INT __stdcall TranslateAcceleratorA(HWND hwnd, HANDLE accel, void* msg)
{
    return user32_translate_accelerator(hwnd, accel, (const struct user32_msg32*)msg);
}

__declspec(dllexport) INT __stdcall TranslateAcceleratorW(HWND hwnd, HANDLE accel, void* msg)
{
    return user32_translate_accelerator(hwnd, accel, (const struct user32_msg32*)msg);
}

__declspec(dllexport) HANDLE __stdcall LoadImageA(HINSTANCE inst, const char* name, unsigned type, int w, int h,
                                                  unsigned flags)
{
    (void)w;
    (void)h;
    (void)flags;
    /* GAP: LR_DEFAULTSIZE, LR_SHARED, LR_LOADFROMFILE not implemented — revisit when file-load is needed. */
    if (type == IMAGE_ICON_32)
        return (HANDLE)LoadIconA(inst, name);
    if (type == IMAGE_CURSOR_32)
        return (HANDLE)LoadCursorA(inst, name);
    return (HANDLE)LoadBitmapA(inst, name);
}

__declspec(dllexport) HANDLE __stdcall LoadImageW(HINSTANCE inst, const wchar_t16* name, unsigned type, int w, int h,
                                                  unsigned flags)
{
    (void)w;
    (void)h;
    (void)flags;
    /* GAP: LR_DEFAULTSIZE, LR_SHARED, LR_LOADFROMFILE not implemented — revisit when file-load is needed. */
    if (type == IMAGE_ICON_32)
        return (HANDLE)LoadIconW(inst, name);
    if (type == IMAGE_CURSOR_32)
        return (HANDLE)LoadCursorW(inst, name);
    return (HANDLE)LoadBitmapW(inst, name);
}

/* ------------------------------------------------------------------
 * String resources
 *
 * The i386 half of LoadString, over the shared `.rsrc` walker. See
 * userland/libs/user32/user32.c for why user32 resolves the module
 * base itself rather than importing kernel32!GetModuleHandleW: these
 * DLLs link with /nodefaultlib and import nothing.
 * ------------------------------------------------------------------ */

/* pe_resources.h already included above for LoadIcon/LoadCursor. */

static int user32_string_view(HINSTANCE inst, DUET_RES_VIEW* view)
{
    const void* base = (const void*)inst;
    if (base == (const void*)0)
        base = user32_32_exe_base();
    if (base == (const void*)0)
        return 0;
    return duet_res_init(base, view);
}

static int user32_32_find_string_with_mui(HINSTANCE inst, UINT id, const unsigned short** chars,
                                          unsigned int* chars_len)
{
    DUET_RES_VIEW view;
    if (user32_string_view(inst, &view) && duet_res_find_string(&view, id, 0, 0, chars, chars_len))
        return 1;
    if (user32_32_is_exe_module(inst) && user32_32_mui_view(&view) &&
        duet_res_find_string(&view, id, 0, 0, chars, chars_len))
        return 1;
    return 0;
}

/* LoadStringW. cchBufferMax == 0 is the documented pointer-return
 * form: lpBuffer is treated as an LPWSTR* and receives the address of
 * the (unterminated) resource string. */
__declspec(dllexport) INT __stdcall LoadStringW(HINSTANCE inst, UINT id, wchar_t16* buf, INT len)
{
    const unsigned short* chars;
    unsigned int chars_len;
    INT i;

    if (!buf || len < 0)
        return 0;
    if (!user32_32_find_string_with_mui(inst, id, &chars, &chars_len))
        return 0;

    if (len == 0)
    {
        *(const wchar_t16**)(void*)buf = (const wchar_t16*)chars;
        return (INT)chars_len;
    }
    for (i = 0; i < len - 1 && (unsigned int)i < chars_len; ++i)
        buf[i] = (wchar_t16)chars[i];
    buf[i] = 0;
    return i;
}

/* GAP: narrowing is Latin-1 truncation, not a codepage conversion — a
 * code unit above 0xFF becomes '?'. Revisit when the NLS layer grows a
 * shared WideCharToMultiByte. */
__declspec(dllexport) INT __stdcall LoadStringA(HINSTANCE inst, UINT id, char* buf, INT len)
{
    const unsigned short* chars;
    unsigned int chars_len;
    INT i;

    if (!buf || len <= 0)
        return 0;
    if (!user32_32_find_string_with_mui(inst, id, &chars, &chars_len))
        return 0;

    for (i = 0; i < len - 1 && (unsigned int)i < chars_len; ++i)
        buf[i] = (chars[i] < 0x100u) ? (char)(unsigned char)chars[i] : '?';
    buf[i] = 0;
    return i;
}
#endif /* !DUETOS_WAVE25_HOST_TEST */
