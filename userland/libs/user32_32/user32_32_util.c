/*
 * userland/libs/user32_32/user32_32_util.c
 *
 * The computational half of the i386 (PE32) user32 companion: the
 * character classifiers, the RECT algebra, the system palette, the
 * window-relationship queries, and the per-window record table that
 * GetWindowText / GetClassName read back from.
 *
 * Everything here is either pure computation on caller memory or a
 * thin translation of one SYS_WIN_* / SYS_GDI_* call. Nothing in this
 * file invents a value: an export with no honest answer available
 * carries its STUB marker and returns the documented failure.
 *
 * Two i386 hazards worth naming, both of which shape code below:
 *
 *  - POINT and RECT are passed differently. A RECT always crosses as
 *    a pointer to four int32s, which is layout-identical on every
 *    Win32 ABI. A POINT is passed BY VALUE to PtInRect, which on
 *    i386 __stdcall means two dwords pushed on the stack — not the
 *    single 64-bit register slot the x86_64 sibling sees. The struct
 *    is therefore declared and taken by value, never faked as a
 *    pointer.
 *
 *  - GetSysColorBrush must NOT call SYS_GDI_GET_SYS_COLOR_BRUSH
 *    (128). That op hands back a handle from the kernel's GDI object
 *    table, which is what the PE32+ gdi32 consumes; the i386 pair
 *    uses the self-describing encoding in duet32_gdi_abi.h, where a
 *    brush IS its colour. Handing an i386 caller a kernel handle
 *    would make FillRect decode a garbage colour. The brush is minted
 *    locally from the palette colour instead.
 */

#include "user32_32_internal.h"
#include "user32_32_msg_pure.h"
#include "user32_32_nls.h"
#include "user32_32_wndextra.h"
#include "../user32/user32_casemap.h"
#include "../user32/user32_wsprintf_core.h"

/* ------------------------------------------------------------------
 * Per-window record table
 *
 * See the contract + GAP note in user32_32_internal.h. Sized to match
 * the class table; a window past the cap simply has no record, and
 * GetWindowText / GetClassName report empty for it rather than
 * reporting someone else's.
 * ------------------------------------------------------------------ */

#define USER32_WINDOW_CAP 32

struct user32_window_record
{
    HWND hwnd;
    HWND parent;
    int ctrl_id;
    void* background; /* the class brush, for WM_ERASEBKGND */
    char cls[USER32_CLASS_NAME_MAX];
    char title[WIN_TITLE_MAX];
    struct user32_wnd_extra_buf extra;
    int in_use;
};
static struct user32_window_record s_windows[USER32_WINDOW_CAP];

static struct user32_window_record* user32_record_find(HWND hwnd)
{
    if (!hwnd)
        return 0;
    for (unsigned i = 0; i < USER32_WINDOW_CAP; ++i)
    {
        if (s_windows[i].in_use && s_windows[i].hwnd == hwnd)
            return &s_windows[i];
    }
    return 0;
}

void user32_record_create(HWND hwnd, const char* cls, const char* title, HWND parent, int ctrl_id, int cb_wnd_extra)
{
    if (!hwnd)
        return;
    struct user32_window_record* r = user32_record_find(hwnd);
    if (!r)
    {
        for (unsigned i = 0; i < USER32_WINDOW_CAP; ++i)
        {
            if (!s_windows[i].in_use)
            {
                r = &s_windows[i];
                r->hwnd = hwnd;
                r->in_use = 1;
                break;
            }
        }
    }
    if (!r)
        return;
    r->parent = parent;
    r->ctrl_id = ctrl_id;
    r->background = 0;
    user32_strcpy_ascii(r->cls, USER32_CLASS_NAME_MAX, cls);
    user32_strcpy_ascii(r->title, WIN_TITLE_MAX, title);
    user32_wnd_extra_init(&r->extra, cb_wnd_extra);
}

void user32_record_set_background(HWND hwnd, void* brush)
{
    struct user32_window_record* r = user32_record_find(hwnd);
    if (r)
        r->background = brush;
}

void* user32_record_background(HWND hwnd)
{
    const struct user32_window_record* r = user32_record_find(hwnd);
    return r ? r->background : 0;
}

int user32_record_get_extra_long(HWND hwnd, int index, unsigned* out_val)
{
    const struct user32_window_record* r = user32_record_find(hwnd);
    if (!r)
        return 0;
    return user32_wnd_extra_get_long(&r->extra, index, out_val);
}

int user32_record_set_extra_long(HWND hwnd, int index, unsigned value, unsigned* out_prev)
{
    struct user32_window_record* r = user32_record_find(hwnd);
    if (!r)
        return 0;
    return user32_wnd_extra_set_long(&r->extra, index, value, out_prev);
}

HWND user32_record_child_by_id(HWND parent, int ctrl_id)
{
    for (unsigned i = 0; i < USER32_WINDOW_CAP; ++i)
    {
        if (s_windows[i].in_use && s_windows[i].parent == parent && s_windows[i].ctrl_id == ctrl_id)
            return s_windows[i].hwnd;
    }
    return (HWND)0;
}

int user32_record_ctrl_id(HWND hwnd)
{
    const struct user32_window_record* r = user32_record_find(hwnd);
    return r ? r->ctrl_id : 0;
}

/* Enabled state IS the WS_DISABLED style bit, as on Windows. It lives
 * in the kernel's per-window style slot rather than in the bounded
 * record table above, so it holds for every window this process owns
 * (including one past USER32_WINDOW_CAP), a window created with
 * WS_DISABLED starts disabled, and SetWindowLong(GWL_STYLE) and
 * EnableWindow / IsWindowEnabled always agree. */
#define USER32_WS_DISABLED 0x08000000u

int user32_record_enabled(HWND hwnd)
{
    /* The slot read yields 0 for a handle this process cannot resolve,
     * which reads as "enabled": the same answer an unknown window got
     * before, and it keeps the input filter from touching messages
     * that are not addressed to one of our windows. */
    if (!hwnd)
        return 1;
    return (user32_get_long(hwnd, USER32_LONG_STYLE) & USER32_WS_DISABLED) ? 0 : 1;
}

void user32_record_set_enabled(HWND hwnd, int enabled)
{
    unsigned style;
    if (!hwnd)
        return;
    style = user32_get_long(hwnd, USER32_LONG_STYLE);
    style = enabled ? (style & ~USER32_WS_DISABLED) : (style | USER32_WS_DISABLED);
    (void)user32_set_long(hwnd, USER32_LONG_STYLE, style);
}

void user32_record_destroy(HWND hwnd)
{
    struct user32_window_record* r = user32_record_find(hwnd);
    if (!r)
        return;
    r->in_use = 0;
    r->hwnd = 0;
    r->cls[0] = '\0';
    r->title[0] = '\0';
    user32_wnd_extra_init(&r->extra, 0);
}

void user32_record_set_title(HWND hwnd, const char* title)
{
    struct user32_window_record* r = user32_record_find(hwnd);
    if (r)
        user32_strcpy_ascii(r->title, WIN_TITLE_MAX, title);
}

static unsigned user32_copy_out(const char* src, char* out, unsigned cap)
{
    unsigned n = 0;
    if (!out || cap == 0)
        return 0;
    for (; n + 1 < cap && src[n]; ++n)
        out[n] = src[n];
    out[n] = '\0';
    return n;
}

unsigned user32_record_title(HWND hwnd, char* out, unsigned cap)
{
    const struct user32_window_record* r = user32_record_find(hwnd);
    if (!r)
    {
        if (out && cap)
            out[0] = '\0';
        return 0;
    }
    return user32_copy_out(r->title, out, cap);
}

unsigned user32_record_class(HWND hwnd, char* out, unsigned cap)
{
    const struct user32_window_record* r = user32_record_find(hwnd);
    if (!r)
    {
        if (out && cap)
            out[0] = '\0';
        return 0;
    }
    return user32_copy_out(r->cls, out, cap);
}

/* ------------------------------------------------------------------
 * Character helpers
 *
 * Win32 overloads Char*A / Char*W: a pointer below 0x10000 is not a
 * string, it is a single character in the low word (the same
 * reserved-low-64K convention MAKEINTATOM uses). Both forms are
 * handled — the single-character form is what most callers of
 * CharUpperW actually use.
 *
 * Bytes are interpreted in the ANSI code page (Windows-1252, see
 * user32_32_nls.h): the A forms case-map and classify the 1252 letters
 * above 0x7F, and step over DBCS lead/trail pairs when asked about a
 * double-byte code page through CharNextExA / CharPrevExA. The W forms
 * treat a surrogate pair as one character.
 *
 * The W forms case-map and classify with the generated Unicode table
 * shared with the PE32+ DLL (../user32/user32_casemap.h, built by
 * tools/build/gen-user32-casemap.py): every simple mapping of the BMP
 * and, through surrogate pairs, of the supplementary planes. One-to-
 * many mappings (sharp s -> "SS") are not expanded, as on Windows.
 * ------------------------------------------------------------------ */

static int user32_is_char_ptr(const void* p)
{
    return (unsigned)(unsigned long)p >= 0x10000u;
}

__declspec(dllexport) char* __stdcall CharNextExA(USHORT code_page, const char* s, DWORD flags)
{
    (void)flags; /* reserved, must be zero */
    if (!s)
        return (char*)0;
    return (char*)user32_32_char_next_a(code_page, s);
}

__declspec(dllexport) char* __stdcall CharPrevExA(USHORT code_page, const char* start, const char* cur, DWORD flags)
{
    (void)flags; /* reserved, must be zero */
    if (!start || !cur || cur <= start)
        return (char*)start;
    return (char*)user32_32_char_prev_a(code_page, start, cur);
}

/* CharNextA / CharPrevA step in the ANSI code page. That is 1252 --
 * single-byte, no lead bytes -- so each step is one byte; the DBCS
 * walk is the same code, reached through the Ex forms above. */
__declspec(dllexport) char* __stdcall CharNextA(const char* s)
{
    return CharNextExA((USHORT)USER32_32_CP_ACP, s, 0);
}

__declspec(dllexport) char* __stdcall CharPrevA(const char* start, const char* cur)
{
    return CharPrevExA((USHORT)USER32_32_CP_ACP, start, cur, 0);
}

__declspec(dllexport) wchar_t16* __stdcall CharNextW(const wchar_t16* s)
{
    if (!s)
        return (wchar_t16*)0;
    return (wchar_t16*)user32_32_char_next_w(s);
}

__declspec(dllexport) wchar_t16* __stdcall CharPrevW(const wchar_t16* start, const wchar_t16* cur)
{
    if (!start || !cur || cur <= start)
        return (wchar_t16*)start;
    return (wchar_t16*)user32_32_char_prev_w(start, cur);
}

__declspec(dllexport) char* __stdcall CharUpperA(char* s)
{
    if (!user32_is_char_ptr(s))
        return (char*)(unsigned long)(unsigned char)user32_32_acp_upper((char)(unsigned long)s);
    for (char* p = s; *p; ++p)
        *p = user32_32_acp_upper(*p);
    return s;
}

__declspec(dllexport) char* __stdcall CharLowerA(char* s)
{
    if (!user32_is_char_ptr(s))
        return (char*)(unsigned long)(unsigned char)user32_32_acp_lower((char)(unsigned long)s);
    for (char* p = s; *p; ++p)
        *p = user32_32_acp_lower(*p);
    return s;
}

__declspec(dllexport) wchar_t16* __stdcall CharUpperW(wchar_t16* s)
{
    if (!user32_is_char_ptr(s))
        return (wchar_t16*)(unsigned long)(unsigned)user32_case_upper_unit((wchar_t16)(unsigned long)s);
    user32_case_map_string(s, 1);
    return s;
}

__declspec(dllexport) wchar_t16* __stdcall CharLowerW(wchar_t16* s)
{
    if (!user32_is_char_ptr(s))
        return (wchar_t16*)(unsigned long)(unsigned)user32_case_lower_unit((wchar_t16)(unsigned long)s);
    user32_case_map_string(s, 0);
    return s;
}

__declspec(dllexport) DWORD __stdcall CharUpperBuffW(wchar_t16* s, DWORD len)
{
    if (!s)
        return 0;
    user32_case_map_buffer(s, len, 1);
    return len;
}

__declspec(dllexport) DWORD __stdcall CharLowerBuffW(wchar_t16* s, DWORD len)
{
    if (!s)
        return 0;
    user32_case_map_buffer(s, len, 0);
    return len;
}

__declspec(dllexport) DWORD __stdcall CharUpperBuffA(char* s, DWORD len)
{
    if (!s)
        return 0;
    for (DWORD i = 0; i < len; ++i)
        s[i] = user32_32_acp_upper(s[i]);
    return len;
}

__declspec(dllexport) DWORD __stdcall CharLowerBuffA(char* s, DWORD len)
{
    if (!s)
        return 0;
    for (DWORD i = 0; i < len; ++i)
        s[i] = user32_32_acp_lower(s[i]);
    return len;
}

__declspec(dllexport) BOOL __stdcall IsCharUpperW(wchar_t16 c)
{
    return user32_case_is_upper_unit(c) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall IsCharLowerW(wchar_t16 c)
{
    return user32_case_is_lower_unit(c) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall IsCharUpperA(char c)
{
    return user32_case_is_upper_unit(user32_32_cp1252_to_wide((unsigned char)c)) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall IsCharLowerA(char c)
{
    return user32_case_is_lower_unit(user32_32_cp1252_to_wide((unsigned char)c)) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall IsCharAlphaA(char c)
{
    return user32_32_wide_is_alpha(user32_32_cp1252_to_wide((unsigned char)c)) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall IsCharAlphaW(wchar_t16 c)
{
    return user32_case_is_alpha_unit(c) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall IsCharAlphaNumericA(char c)
{
    return IsCharAlphaA(c) || (c >= '0' && c <= '9');
}

__declspec(dllexport) BOOL __stdcall IsCharAlphaNumericW(wchar_t16 c)
{
    return IsCharAlphaW(c) || (c >= '0' && c <= '9');
}

/* ------------------------------------------------------------------
 * RECT algebra — pure computation on caller memory, exact Win32
 * semantics (right/bottom exclusive, empty rects normalise to all
 * zeroes in IntersectRect).
 * ------------------------------------------------------------------ */

__declspec(dllexport) BOOL __stdcall PtInRect(const struct user32_rect* r, struct user32_point pt)
{
    if (!r)
        return 0;
    return (pt.x >= r->left && pt.x < r->right && pt.y >= r->top && pt.y < r->bottom) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall SetRect(struct user32_rect* r, INT l, INT t, INT rt, INT b)
{
    if (!r)
        return 0;
    r->left = l;
    r->top = t;
    r->right = rt;
    r->bottom = b;
    return 1;
}

__declspec(dllexport) BOOL __stdcall SetRectEmpty(struct user32_rect* r)
{
    return SetRect(r, 0, 0, 0, 0);
}

__declspec(dllexport) BOOL __stdcall CopyRect(struct user32_rect* dst, const struct user32_rect* src)
{
    if (!dst || !src)
        return 0;
    *dst = *src;
    return 1;
}

__declspec(dllexport) BOOL __stdcall IsRectEmpty(const struct user32_rect* r)
{
    if (!r)
        return 1;
    return (r->left >= r->right || r->top >= r->bottom) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall EqualRect(const struct user32_rect* a, const struct user32_rect* b)
{
    if (!a || !b)
        return 0;
    return (a->left == b->left && a->top == b->top && a->right == b->right && a->bottom == b->bottom) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall InflateRect(struct user32_rect* r, INT dx, INT dy)
{
    if (!r)
        return 0;
    r->left -= dx;
    r->right += dx;
    r->top -= dy;
    r->bottom += dy;
    return 1;
}

__declspec(dllexport) BOOL __stdcall OffsetRect(struct user32_rect* r, INT dx, INT dy)
{
    if (!r)
        return 0;
    r->left += dx;
    r->right += dx;
    r->top += dy;
    r->bottom += dy;
    return 1;
}

__declspec(dllexport) BOOL __stdcall IntersectRect(struct user32_rect* out, const struct user32_rect* a,
                                                   const struct user32_rect* b)
{
    if (!out || !a || !b)
        return 0;
    const INT l = (a->left > b->left) ? a->left : b->left;
    const INT t = (a->top > b->top) ? a->top : b->top;
    const INT r = (a->right < b->right) ? a->right : b->right;
    const INT bo = (a->bottom < b->bottom) ? a->bottom : b->bottom;
    if (l >= r || t >= bo)
    {
        (void)SetRectEmpty(out);
        return 0;
    }
    return SetRect(out, l, t, r, bo);
}

__declspec(dllexport) BOOL __stdcall UnionRect(struct user32_rect* out, const struct user32_rect* a,
                                               const struct user32_rect* b)
{
    if (!out || !a || !b)
        return 0;
    /* Win32 treats an empty operand as absent rather than as a rect
     * anchored at its coordinates. */
    if (IsRectEmpty(a))
    {
        if (IsRectEmpty(b))
        {
            (void)SetRectEmpty(out);
            return 0;
        }
        return CopyRect(out, b);
    }
    if (IsRectEmpty(b))
        return CopyRect(out, a);
    return SetRect(out, (a->left < b->left) ? a->left : b->left, (a->top < b->top) ? a->top : b->top,
                   (a->right > b->right) ? a->right : b->right, (a->bottom > b->bottom) ? a->bottom : b->bottom);
}

/* ------------------------------------------------------------------
 * System palette
 * ------------------------------------------------------------------ */

__declspec(dllexport) DWORD __stdcall GetSysColor(int index)
{
    return (DWORD)duet_syscall1(SYS_GDI_GET_SYS_COLOR, (unsigned)index);
}

/* See the file header for why this mints the handle rather than
 * calling SYS_GDI_GET_SYS_COLOR_BRUSH: the i386 pair's brushes are
 * self-describing (colour IS the handle), so a kernel-table handle
 * would decode as a garbage colour in FillRect. */
__declspec(dllexport) HBRUSH __stdcall GetSysColorBrush(int index)
{
    const unsigned colour = (unsigned)duet_syscall1(SYS_GDI_GET_SYS_COLOR, (unsigned)index);
    return (HBRUSH)(unsigned long)(DUET32_GDI_BRUSH_TAG | (colour & DUET32_GDI_COLOUR_MASK));
}

/* ------------------------------------------------------------------
 * Window queries
 * ------------------------------------------------------------------ */

/* A biased compositor index whose owner matches the caller's pid is a
 * valid window, and SYS_WIN_GET_RECT succeeds iff both hold — which
 * is exactly the Win32 IsWindow contract. Same trick the PE32+
 * sibling uses. */
__declspec(dllexport) BOOL __stdcall IsWindow(HWND h)
{
    struct user32_rect r = {0, 0, 0, 0};
    return duet_syscall3(SYS_WIN_GET_RECT, (unsigned)(unsigned long)h, 0, (unsigned)(unsigned long)&r) ? 1 : 0;
}

/* GetWindow relationship selectors (winuser.h) mapped onto
 * SYS_WIN_GET_RELATED's kind argument. */
#define GW_HWNDFIRST 0
#define GW_HWNDLAST 1
#define GW_HWNDNEXT 2
#define GW_HWNDPREV 3
#define GW_OWNER 4
#define GW_CHILD 5

__declspec(dllexport) HWND __stdcall GetWindow(HWND h, UINT cmd)
{
    unsigned kind;
    switch (cmd)
    {
    case GW_HWNDNEXT:
        kind = 0;
        break;
    case GW_HWNDPREV:
        kind = 1;
        break;
    case GW_HWNDFIRST:
        kind = 2;
        break;
    case GW_HWNDLAST:
        kind = 3;
        break;
    case GW_CHILD:
        kind = 4;
        break;
    case GW_OWNER:
        kind = 5;
        break;
    default:
        return (HWND)0;
    }
    return (HWND)(unsigned long)(unsigned)duet_syscall2(SYS_WIN_GET_RELATED, (unsigned)(unsigned long)h, kind);
}

__declspec(dllexport) HWND __stdcall FindWindowA(const char* cls, const char* title)
{
    /* SYS_WIN_FIND matches on the window title only — the compositor
     * has no class concept. Passing the class as the needle when no
     * title was given is what a caller searching by class expects to
     * work at least as often as it can. */
    const char* needle = title ? title : cls;
    if (!needle)
        return (HWND)0;
    return (HWND)(unsigned long)(unsigned)duet_syscall1(SYS_WIN_FIND, (unsigned)(unsigned long)needle);
}

__declspec(dllexport) HWND __stdcall FindWindowW(const wchar_t16* cls, const wchar_t16* title)
{
    char flat[WIN_TITLE_MAX];
    user32_w_to_ascii(title ? title : cls, flat, WIN_TITLE_MAX);
    if (!flat[0])
        return (HWND)0;
    return (HWND)(unsigned long)(unsigned)duet_syscall1(SYS_WIN_FIND, (unsigned)(unsigned long)flat);
}

__declspec(dllexport) HWND __stdcall SetParent(HWND child, HWND parent)
{
    return (HWND)(unsigned long)(unsigned)duet_syscall2(SYS_WIN_SET_PARENT, (unsigned)(unsigned long)child,
                                                        (unsigned)(unsigned long)parent);
}

/* GetWindowThreadProcessId -- SYS_WIN32_EXT_OP op 4 (WinOwner) reads
 * the window's immutable {owner pid, owner tid} from the compositor.
 * The kernel answers for the caller's own windows, and for a foreign
 * window when the caller holds kCapDebug or shares the owner's
 * ResourceDomain; any other HWND reads as invalid (ERROR_INVALID_
 * WINDOW_HANDLE), which is also what a dead HWND reports. The pid is
 * the process id GetCurrentProcessId returns and the tid the task id
 * GetCurrentThreadId returns. */
#define SYS_SETLASTERROR 10

__declspec(dllexport) DWORD __stdcall GetWindowThreadProcessId(HWND h, DWORD* pid)
{
    unsigned long long owner[2] = {0, 0};
    if (!h || duet_syscall3(SYS_WIN32_EXT_OP, USER32_EXT_WIN_OWNER, (unsigned)(unsigned long)h,
                            (unsigned)(unsigned long)owner) != 0)
    {
        (void)duet_syscall1(SYS_SETLASTERROR, 1400u /* ERROR_INVALID_WINDOW_HANDLE */);
        return 0;
    }
    if (pid)
        *pid = (DWORD)owner[0];
    return (DWORD)owner[1];
}

/* Window title: the compositor's copy (SYS_WIN32_EXT_OP op 5,
 * WinGetText) is authoritative -- it reflects a title set by another
 * process or by the kernel's default-label path, and it is readable for
 * any window GetWindowThreadProcessId may attribute. The kernel stores
 * kWindowTitleStorage - 1 = 63 bytes, the same cap as WIN_TITLE_MAX. A
 * window the kernel will not answer for falls back to this process's
 * own record (empty for anything it did not create). */
static unsigned user32_window_title(HWND h, char* out, unsigned cap)
{
    char flat[WIN_TITLE_MAX];
    if (!out || cap == 0)
        return 0;
    const int n = h ? duet_syscall4(SYS_WIN32_EXT_OP, USER32_EXT_WIN_GET_TEXT, (unsigned)(unsigned long)h,
                                    (unsigned)(unsigned long)flat, WIN_TITLE_MAX)
                    : -1;
    if (n < 0)
        return user32_record_title(h, out, cap);
    unsigned i = 0;
    for (; i + 1 < cap && flat[i]; ++i)
        out[i] = flat[i];
    out[i] = '\0';
    return i;
}

__declspec(dllexport) int __stdcall GetWindowTextA(HWND h, char* buf, int len)
{
    if (!buf || len <= 0)
        return 0;
    return (int)user32_window_title(h, buf, (unsigned)len);
}

__declspec(dllexport) int __stdcall GetWindowTextW(HWND h, wchar_t16* buf, int len)
{
    if (!buf || len <= 0)
        return 0;
    char flat[WIN_TITLE_MAX];
    const unsigned n = user32_window_title(h, flat, WIN_TITLE_MAX);
    unsigned i = 0;
    for (; i < n && (int)i + 1 < len; ++i)
        buf[i] = (wchar_t16)(unsigned char)flat[i];
    buf[i] = 0;
    return (int)i;
}

__declspec(dllexport) int __stdcall GetWindowTextLengthA(HWND h)
{
    char flat[WIN_TITLE_MAX];
    return (int)user32_window_title(h, flat, WIN_TITLE_MAX);
}

__declspec(dllexport) int __stdcall GetWindowTextLengthW(HWND h)
{
    return GetWindowTextLengthA(h);
}

__declspec(dllexport) int __stdcall GetClassNameA(HWND h, char* buf, int len)
{
    if (!buf || len <= 0)
        return 0;
    return (int)user32_record_class(h, buf, (unsigned)len);
}

__declspec(dllexport) int __stdcall GetClassNameW(HWND h, wchar_t16* buf, int len)
{
    if (!buf || len <= 0)
        return 0;
    char flat[USER32_CLASS_NAME_MAX];
    const unsigned n = user32_record_class(h, flat, USER32_CLASS_NAME_MAX);
    unsigned i = 0;
    for (; i < n && (int)i + 1 < len; ++i)
        buf[i] = (wchar_t16)(unsigned char)flat[i];
    buf[i] = 0;
    return (int)i;
}

/* MapWindowPoints — translate an array of POINTs between two windows'
 * client spaces. Both endpoints resolve through the same window-rect
 * pair ScreenToClient / ClientToScreen use, so a NULL (screen)
 * endpoint and a window endpoint compose correctly.
 *
 * Win32 returns the (y << 16 | x) delta that was applied. */
static void user32_client_origin(HWND h, INT* ox, INT* oy)
{
    *ox = 0;
    *oy = 0;
    if (!h)
        return;
    struct user32_rect wr = {0, 0, 0, 0};
    struct user32_rect cr = {0, 0, 0, 0};
    if (!duet_syscall3(SYS_WIN_GET_RECT, (unsigned)(unsigned long)h, 0, (unsigned)(unsigned long)&wr))
        return;
    if (!duet_syscall3(SYS_WIN_GET_RECT, (unsigned)(unsigned long)h, 1, (unsigned)(unsigned long)&cr))
        return;
    const INT border = ((wr.right - wr.left) - (cr.right - cr.left)) / 2;
    *ox = wr.left + border;
    *oy = wr.bottom - (cr.bottom - cr.top);
}

__declspec(dllexport) int __stdcall MapWindowPoints(HWND from, HWND to, struct user32_point* pts, UINT count)
{
    INT fx = 0, fy = 0, tx = 0, ty = 0;
    user32_client_origin(from, &fx, &fy);
    user32_client_origin(to, &tx, &ty);
    const INT dx = fx - tx;
    const INT dy = fy - ty;
    if (pts)
    {
        for (UINT i = 0; i < count; ++i)
        {
            pts[i].x += dx;
            pts[i].y += dy;
        }
    }
    return (int)(((unsigned)(dy & 0xFFFF) << 16) | ((unsigned)dx & 0xFFFF));
}

/* ------------------------------------------------------------------
 * Disabled-window input filter
 *
 * Win32 never delivers mouse or keyboard input to a disabled window:
 * hit-testing looks through it to the first enabled ancestor, and it
 * cannot hold the keyboard. The compositor routes input by geometry
 * and focus alone, so the pump applies the rule as each message is
 * dequeued (GetMessage / PeekMessage call this before returning one).
 *
 * Returns 1 to deliver `msg` -- possibly re-addressed to an enabled
 * ancestor, with a client-relative point translated into that
 * window's client space -- and 0 to discard it.
 *
 * Cost: one SYS_WIN_GET_LONG per mouse / keyboard message, plus the
 * parent walk and two rect reads only on the disabled path. Every
 * other message returns after two integer compares.
 * ------------------------------------------------------------------ */

#define USER32_INPUT_PARENT_DEPTH 16
#define USER32_THREAD_MESSAGE_TAG 0x80000000u

int user32_input_route(struct user32_msg32* msg)
{
    HWND target;
    int depth;

    if (!msg || !msg->hwnd)
        return 1;
    if (!user32_32_is_mouse_msg(msg->message) && !user32_32_is_keyboard_msg(msg->message))
        return 1;
    /* A thread-queue transport tag is not a window. */
    if (((unsigned)(unsigned long)msg->hwnd & USER32_THREAD_MESSAGE_TAG) != 0u)
        return 1;
    if (user32_record_enabled(msg->hwnd))
        return 1;
    if (user32_32_is_keyboard_msg(msg->message))
        return 0;

    target = msg->hwnd;
    for (depth = 0; depth < USER32_INPUT_PARENT_DEPTH; ++depth)
    {
        target = (HWND)(unsigned long)(unsigned)duet_syscall1(SYS_WIN_GET_PARENT, (unsigned)(unsigned long)target);
        if (!target)
            return 0; /* a disabled top-level window swallows the click */
        if (user32_record_enabled(target))
            break;
    }
    if (depth == USER32_INPUT_PARENT_DEPTH)
        return 0;

    if (user32_32_mouse_msg_has_client_point(msg->message))
    {
        INT fx = 0, fy = 0, tx = 0, ty = 0;
        user32_client_origin(msg->hwnd, &fx, &fy);
        user32_client_origin(target, &tx, &ty);
        msg->lParam = (LPARAM)user32_32_lparam_offset_point((unsigned)msg->lParam, fx - tx, fy - ty);
    }
    msg->hwnd = target;
    return 1;
}

__declspec(dllexport) int __cdecl wsprintfA(char* out, const char* fmt, ...)
{
    duetos_valist ap;
    __builtin_va_start(ap, fmt);
    int n = duetos_wvsnprintf_a(out, 1025, fmt, ap);
    __builtin_va_end(ap);
    return n < 0 ? 0 : n;
}
