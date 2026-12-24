/*
 * userland/libs/user32_32/user32_32_dlg.c
 *
 * The dialog-item surface, the enabled-state pair, and the odds and
 * ends of the i386 (PE32) user32 companion that did not belong with
 * the window lifecycle (user32_32.c), the WM shims
 * (user32_32_misc.c), or the computational helpers
 * (user32_32_util.c).
 *
 * WHAT IS AND IS NOT REAL HERE — read before extending.
 *
 * A Windows dialog has two halves. The first is a resource-driven
 * one: DialogBoxParam / CreateDialogParam take a normal template out
 * of the PE's `.rsrc` section, instantiate every control the template
 * describes, and run a modal loop against them. `pe_resources.h`
 * walks IMAGE_DIRECTORY_ENTRY_RESOURCE for both MAKEINTRESOURCE IDs
 * and bounded A/W names; malformed or DIALOGEX templates fail closed.
 *
 * The second half is the item accessors: GetDlgItem, SetDlgItemText,
 * SendDlgItemMessage, CheckDlgButton and friends. Those are defined
 * purely in terms of "find the child window with this control id,
 * then do a normal window operation on it" — no resource data
 * involved. That works today, because CreateWindowEx records a
 * child's parent and its control id (the `hMenu` argument, per the
 * WS_CHILD convention) in the per-window record table. So an
 * application that builds its dialog by calling CreateWindowEx for
 * each control — which is exactly what code written without a
 * resource compiler does — gets a REAL item surface.
 *
 * The dividing line, stated once so a future reader does not have to
 * re-derive it: bounded resource templates and control-ID operations
 * are real; an unbounded direct caller template is not parsed here.
 */

#include "user32_32_internal.h"

/* Defined in the sibling TUs; declared here rather than exported
 * through the internal header because these are the public Win32
 * entry points, not internal plumbing. */
LRESULT __stdcall SendMessageA(HWND h, UINT msg, WPARAM w, LPARAM l);
BOOL __stdcall SetWindowTextA(HWND h, const char* text);
BOOL __stdcall PostMessageA(HWND h, UINT msg, WPARAM w, LPARAM l);
int __stdcall GetWindowTextA(HWND h, char* buf, int len);
int __stdcall GetWindowTextW(HWND h, wchar_t16* buf, int len);
INT __stdcall GetSystemMetrics(int index);
HWND __stdcall GetCapture(void);
BOOL __stdcall ReleaseCapture(void);
HWND __stdcall GetFocus(void);
HWND __stdcall SetFocus(HWND h);

/* Button control messages / states (winuser.h). */
#define BM_GETCHECK 0x00F0
#define BM_SETCHECK 0x00F1

/* ------------------------------------------------------------------
 * Dialog items — real, keyed on control id
 * ------------------------------------------------------------------ */

__declspec(dllexport) HWND __stdcall GetDlgItem(HWND dlg, int id)
{
    return user32_record_child_by_id(dlg, id);
}

__declspec(dllexport) int __stdcall GetDlgCtrlID(HWND h)
{
    return user32_record_ctrl_id(h);
}

__declspec(dllexport) BOOL __stdcall SetDlgItemTextA(HWND dlg, int id, const char* text)
{
    HWND item = GetDlgItem(dlg, id);
    if (!item)
        return 0;
    return SetWindowTextA(item, text);
}

__declspec(dllexport) BOOL __stdcall SetDlgItemTextW(HWND dlg, int id, const wchar_t16* text)
{
    char flat[WIN_TITLE_MAX];
    user32_w_to_ascii(text, flat, WIN_TITLE_MAX);
    return SetDlgItemTextA(dlg, id, flat);
}

__declspec(dllexport) UINT __stdcall GetDlgItemTextA(HWND dlg, int id, char* buf, int cap)
{
    HWND item = GetDlgItem(dlg, id);
    if (!item)
    {
        if (buf && cap > 0)
            buf[0] = '\0';
        return 0;
    }
    return (UINT)GetWindowTextA(item, buf, cap);
}

__declspec(dllexport) UINT __stdcall GetDlgItemTextW(HWND dlg, int id, wchar_t16* buf, int cap)
{
    HWND item = GetDlgItem(dlg, id);
    if (!item)
    {
        if (buf && cap > 0)
            buf[0] = 0;
        return 0;
    }
    return (UINT)GetWindowTextW(item, buf, cap);
}

__declspec(dllexport) LRESULT __stdcall SendDlgItemMessageA(HWND dlg, int id, UINT msg, WPARAM w, LPARAM l)
{
    HWND item = GetDlgItem(dlg, id);
    return item ? SendMessageA(item, msg, w, l) : 0;
}

__declspec(dllexport) LRESULT __stdcall SendDlgItemMessageW(HWND dlg, int id, UINT msg, WPARAM w, LPARAM l)
{
    return SendDlgItemMessageA(dlg, id, msg, w, l);
}

__declspec(dllexport) BOOL __stdcall CheckDlgButton(HWND dlg, int id, UINT check)
{
    HWND item = GetDlgItem(dlg, id);
    if (!item)
        return 0;
    (void)SendMessageA(item, BM_SETCHECK, (WPARAM)check, 0);
    return 1;
}

__declspec(dllexport) UINT __stdcall IsDlgButtonChecked(HWND dlg, int id)
{
    HWND item = GetDlgItem(dlg, id);
    if (!item)
        return 0;
    return (UINT)SendMessageA(item, BM_GETCHECK, 0, 0);
}

__declspec(dllexport) BOOL __stdcall CheckRadioButton(HWND dlg, int first, int last, int check)
{
    if (first > last)
        return 0;
    for (int id = first; id <= last; ++id)
        (void)CheckDlgButton(dlg, id, (UINT)((id == check) ? 1 : 0));
    return 1;
}

__declspec(dllexport) BOOL __stdcall SetDlgItemInt(HWND dlg, int id, UINT value, BOOL is_signed)
{
    /* Format in place — no CRT dependency, and the buffer is sized
     * for the widest 32-bit decimal plus sign and terminator. */
    char buf[12];
    unsigned n = value;
    int neg = 0;
    if (is_signed && (int)value < 0)
    {
        neg = 1;
        n = (unsigned)(-(int)value);
    }
    unsigned i = sizeof(buf);
    buf[--i] = '\0';
    do
    {
        buf[--i] = (char)('0' + (n % 10u));
        n /= 10u;
    } while (n && i > 1);
    if (neg && i > 0)
        buf[--i] = '-';
    return SetDlgItemTextA(dlg, id, &buf[i]);
}

__declspec(dllexport) UINT __stdcall GetDlgItemInt(HWND dlg, int id, BOOL* translated, BOOL is_signed)
{
    char buf[16];
    const UINT len = GetDlgItemTextA(dlg, id, buf, (int)sizeof(buf));
    if (translated)
        *translated = 0;
    if (len == 0)
        return 0;
    unsigned i = 0;
    int neg = 0;
    if (is_signed && buf[0] == '-')
    {
        neg = 1;
        i = 1;
    }
    unsigned value = 0;
    unsigned digits = 0;
    for (; buf[i]; ++i)
    {
        if (buf[i] < '0' || buf[i] > '9')
            return 0;
        value = value * 10u + (unsigned)(buf[i] - '0');
        ++digits;
    }
    if (digits == 0)
        return 0;
    if (translated)
        *translated = 1;
    return neg ? (UINT)(-(int)value) : value;
}

/* ------------------------------------------------------------------
 * Dialog templates — blocked on an RT_DIALOG template decoder
 * ------------------------------------------------------------------ */

/* Indirect APIs have no byte length, so treating a caller pointer as a
 * bounded template would not meet the malformed-input contract. Resource
 * IDs and bounded named RT_DIALOG entries use the PE resource walker. */
#include "../common/pe_resources.h"
LRESULT __stdcall DefWindowProcA(HWND, UINT, WPARAM, LPARAM);
HWND __stdcall CreateWindowExA(DWORD, const char*, const char*, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE,
                               void*);
BOOL __stdcall DestroyWindow(HWND);
BOOL __stdcall ShowWindow(HWND, INT);
INT __stdcall GetMessageA(struct user32_msg32*, HWND, UINT, UINT);
LRESULT __stdcall DispatchMessageA(const struct user32_msg32*);
typedef INT(__stdcall* DLGPROC32)(HWND, UINT, WPARAM, LPARAM);
#define DLG32_MAX_ITEMS 64u
#define DLG32_RES_NAME_MAX 255u
#define DLG32_WS_CHILD 0x40000000u
#define DLG32_WS_VISIBLE 0x10000000u
#define DLG32_WS_POPUP 0x80000000u
#define DLG32_DS_SETFONT 0x40u
#define DLG32_DS_CENTER 0x0800u
#define DLG32_WM_INITDIALOG 0x0110u
#define DLG32_WM_CLOSE 0x0010u
#define DLG32_WM_TIMER 0x0113u
typedef struct
{
    const unsigned char* p;
    unsigned size, off;
    int ok;
} DLG32_CURSOR;

static int dlg32_res_is_int(const void* p)
{
    return ((unsigned long)p >> 16) == 0ul;
}

static DUET_RES_KEY dlg32_res_key_from_wide(const wchar_t16* p)
{
    unsigned int len = 0;
    if (!p || dlg32_res_is_int(p))
        return duet_res_key_id((unsigned int)(unsigned long)p);
    while (len < DLG32_RES_NAME_MAX && p[len] != 0)
        ++len;
    if (p[len] != 0)
        return duet_res_key_name((const unsigned short*)0, 0u);
    return duet_res_key_name((const unsigned short*)p, len);
}

static DUET_RES_KEY dlg32_res_key_from_ansi(const char* p, wchar_t16* wide, unsigned int cap)
{
    unsigned int len = 0;
    if (!p || dlg32_res_is_int(p))
        return duet_res_key_id((unsigned int)(unsigned long)p);
    if (!wide || cap < 2u)
        return duet_res_key_name((const unsigned short*)0, 0u);
    while (len + 1u < cap && p[len] != 0)
    {
        wide[len] = (wchar_t16)(unsigned char)p[len];
        ++len;
    }
    if (p[len] != 0)
        return duet_res_key_name((const unsigned short*)0, 0u);
    wide[len] = 0;
    return duet_res_key_name((const unsigned short*)wide, len);
}

static int dlg32_res_key_usable(const DUET_RES_KEY* key)
{
    return key && (key->by_name ? key->name_len != 0u : key->id != 0u && key->id <= 0xFFFFu);
}
typedef struct
{
    HWND hwnd;
    INT result;
    int modal, ended, used;
} DLG32_STATE;
static DLG32_STATE s_dlg32_states[4];
static int dlg32_need(DLG32_CURSOR* c, unsigned n)
{
    if (!c->ok || c->off > c->size || n > c->size - c->off)
    {
        c->ok = 0;
        return 0;
    }
    return 1;
}
static unsigned short dlg32_u16(DLG32_CURSOR* c)
{
    unsigned short x;
    if (!dlg32_need(c, 2))
        return 0;
    x = (unsigned short)(c->p[c->off] | ((unsigned short)c->p[c->off + 1] << 8));
    c->off += 2;
    return x;
}
static unsigned dlg32_u32(DLG32_CURSOR* c)
{
    unsigned x;
    if (!dlg32_need(c, 4))
        return 0;
    x = (unsigned)c->p[c->off] | ((unsigned)c->p[c->off + 1] << 8) | ((unsigned)c->p[c->off + 2] << 16) |
        ((unsigned)c->p[c->off + 3] << 24);
    c->off += 4;
    return x;
}
static void dlg32_align(DLG32_CURSOR* c)
{
    unsigned x = (c->off + 3u) & ~3u;
    if (!c->ok || x < c->off || x > c->size)
        c->ok = 0;
    else
        c->off = x;
}
static void dlg32_skip(DLG32_CURSOR* c)
{
    unsigned short x = dlg32_u16(c);
    if (!c->ok || !x)
        return;
    if (x == 0xffffu)
    {
        (void)dlg32_u16(c);
        return;
    }
    while (c->ok && x)
        x = dlg32_u16(c);
}
static void dlg32_text(DLG32_CURSOR* c, char* s, unsigned cap)
{
    unsigned short x;
    unsigned n = 0;
    if (cap)
        s[0] = 0;
    x = dlg32_u16(c);
    if (!c->ok || !x)
        return;
    if (x == 0xffffu)
    {
        (void)dlg32_u16(c);
        return;
    }
    while (c->ok && x)
    {
        if (cap && n + 1 < cap)
            s[n++] = (x < 128) ? (char)x : '?';
        x = dlg32_u16(c);
    }
    if (cap)
        s[n] = 0;
}
/* Normal DLGITEMTEMPLATE has a 16-bit id. DIALOGEX promotes the id to
 * DWORD, but that wire format is rejected at the header discriminator. */
static int dlg32_known_class_ordinal(unsigned short ordinal)
{
    return ordinal >= 0x0080u && ordinal <= 0x0085u;
}
static void dlg32_class_field(DLG32_CURSOR* c)
{
    unsigned short first = dlg32_u16(c);
    if (!c->ok)
        return;
    if (first == 0xffffu)
    {
        if (!dlg32_known_class_ordinal(dlg32_u16(c)))
            c->ok = 0;
        return;
    }
    while (c->ok && first)
        first = dlg32_u16(c);
}
static int dlg32_validate(const void* raw, unsigned size, unsigned short* out)
{
    DLG32_CURSOR c;
    unsigned style, i;
    unsigned short count, extra;
    if (!raw || size < 18)
        return 0;
    if (((const unsigned char*)raw)[0] == 1 && ((const unsigned char*)raw)[1] == 0 &&
        ((const unsigned char*)raw)[2] == 0xff && ((const unsigned char*)raw)[3] == 0xff)
        return 0;
    c.p = raw;
    c.size = size;
    c.off = 0;
    c.ok = 1;
    style = dlg32_u32(&c);
    (void)dlg32_u32(&c);
    count = dlg32_u16(&c);
    if (count > DLG32_MAX_ITEMS)
        return 0;
    (void)dlg32_u16(&c);
    (void)dlg32_u16(&c);
    (void)dlg32_u16(&c);
    (void)dlg32_u16(&c);
    dlg32_skip(&c);
    dlg32_skip(&c);
    dlg32_skip(&c);
    if (style & DLG32_DS_SETFONT)
    {
        (void)dlg32_u16(&c);
        dlg32_skip(&c);
    }
    for (i = 0; c.ok && i < count; i++)
    {
        dlg32_align(&c);
        (void)dlg32_u32(&c);
        (void)dlg32_u32(&c);
        (void)dlg32_u16(&c);
        (void)dlg32_u16(&c);
        (void)dlg32_u16(&c);
        (void)dlg32_u16(&c);
        (void)dlg32_u16(&c);
        dlg32_class_field(&c);
        dlg32_skip(&c);
        extra = dlg32_u16(&c);
        if (dlg32_need(&c, extra))
            c.off += extra;
    }
    if (!c.ok)
        return 0;
    *out = count;
    return 1;
}
static DLG32_STATE* dlg32_state(HWND h)
{
    unsigned i;
    for (i = 0; i < 4; i++)
        if (s_dlg32_states[i].used && s_dlg32_states[i].hwnd == h)
            return &s_dlg32_states[i];
    return 0;
}
void user32_dialog_on_destroy(HWND h)
{
    DLG32_STATE* s = dlg32_state(h);
    if (s)
        s->used = 0;
}
static DLG32_STATE* dlg32_alloc(int modal)
{
    unsigned i;
    for (i = 0; i < 4; i++)
        if (!s_dlg32_states[i].used)
        {
            s_dlg32_states[i].used = 1;
            s_dlg32_states[i].modal = modal;
            s_dlg32_states[i].ended = 0;
            s_dlg32_states[i].result = 0;
            return &s_dlg32_states[i];
        }
    return 0;
}
static const char* dlg32_class(unsigned short x, const char* s)
{
    if (x == 0x80)
        return "BUTTON";
    if (x == 0x81)
        return "EDIT";
    if (x == 0x82)
        return "STATIC";
    if (x == 0x83)
        return "LISTBOX";
    if (x == 0x84)
        return "SCROLLBAR";
    if (x == 0x85)
        return "COMBOBOX";
    return s[0] ? s : (const char*)0;
}
static HWND dlg32_create(const void* raw, unsigned size, HWND parent, DLGPROC32 proc, LPARAM param, int modal,
                         INT* result)
{
    DLG32_CURSOR c;
    unsigned style, ex;
    unsigned short count, i;
    short x, y, w, h;
    char title[WIN_TITLE_MAX];
    HWND hwnd;
    DLG32_STATE* state;
    if (!dlg32_validate(raw, size, &count))
        return 0;
    c.p = raw;
    c.size = size;
    c.off = 0;
    c.ok = 1;
    style = dlg32_u32(&c);
    ex = dlg32_u32(&c);
    (void)dlg32_u16(&c);
    x = (short)dlg32_u16(&c);
    y = (short)dlg32_u16(&c);
    w = (short)dlg32_u16(&c);
    h = (short)dlg32_u16(&c);
    dlg32_skip(&c);
    dlg32_skip(&c);
    dlg32_text(&c, title, sizeof(title));
    if (style & DLG32_DS_SETFONT)
    {
        (void)dlg32_u16(&c);
        dlg32_skip(&c);
    }
    if (style & DLG32_DS_CENTER)
    {
        x = (short)((GetSystemMetrics(0) - w * 2) / 2);
        y = (short)((GetSystemMetrics(1) - h * 2) / 2);
    }
    hwnd = CreateWindowExA(ex, "", title, style | DLG32_WS_POPUP, x * 2, y * 2, w * 2, h * 2, parent, 0, 0, 0);
    if (!hwnd)
        return 0;
    state = dlg32_alloc(modal);
    if (!state)
    {
        (void)DestroyWindow(hwnd);
        return 0;
    }
    state->hwnd = hwnd;
    for (i = 0; i < count; i++)
    {
        unsigned is, ie;
        unsigned short id, ord = 0, extra, first;
        char cls[64], text[WIN_TITLE_MAX];

        cls[0] = '\0';
        dlg32_align(&c);
        is = dlg32_u32(&c);
        ie = dlg32_u32(&c);
        x = (short)dlg32_u16(&c);
        y = (short)dlg32_u16(&c);
        w = (short)dlg32_u16(&c);
        h = (short)dlg32_u16(&c);
        id = dlg32_u16(&c);
        first = dlg32_u16(&c);
        if (first == 0xffffu)
        {
            ord = dlg32_u16(&c);
            if (!dlg32_known_class_ordinal(ord))
            {
                (void)DestroyWindow(hwnd);
                return 0;
            }
        }
        else
        {
            c.off -= 2;
            dlg32_text(&c, cls, sizeof(cls));
        }
        dlg32_text(&c, text, sizeof(text));
        extra = dlg32_u16(&c);
        if (!dlg32_need(&c, extra))
        {
            (void)DestroyWindow(hwnd);
            return 0;
        }
        c.off += extra;
        if (!dlg32_class(ord, cls) ||
            !CreateWindowExA(ie, dlg32_class(ord, cls), text, is | DLG32_WS_CHILD | DLG32_WS_VISIBLE, x * 2, y * 2,
                             w * 2, h * 2, hwnd, (HMENU)(unsigned long)id, 0, 0))
        {
            (void)DestroyWindow(hwnd);
            return 0;
        }
    }
    (void)ShowWindow(hwnd, 1);
    if (proc)
        (void)proc(hwnd, DLG32_WM_INITDIALOG, (WPARAM)(unsigned long)GetDlgItem(hwnd, 1), param);
    if (!modal)
        return hwnd;
    while (!state->ended)
    {
        struct user32_msg32 m;
        const INT get_result = GetMessageA(&m, 0, 0, 0);
        if (get_result <= 0)
        {
            (void)DestroyWindow(hwnd);
            return 0;
        }
        if (m.message == DLG32_WM_TIMER && m.lParam != 0)
        {
            /* A timer armed with a TIMERPROC: the pump put the callback
             * in lParam, and DispatchMessage calls it in place of the
             * dialog procedure, as it does in any other message loop. */
            (void)DispatchMessageA(&m);
        }
        else if (m.hwnd == hwnd && proc)
        {
            if (!proc(hwnd, m.message, m.wParam, m.lParam))
                (void)DefWindowProcA(hwnd, m.message, m.wParam, m.lParam);
        }
        else
            (void)DispatchMessageA(&m);
    }
    if (!state->ended)
    {
        (void)DestroyWindow(hwnd);
        return 0;
    }
    if (result)
        *result = state->result;
    (void)DestroyWindow(hwnd);
    return hwnd;
}
int user32_32_mui_view(DUET_RES_VIEW* out_view);

static const void* dlg32_resource(HINSTANCE inst, const DUET_RES_KEY* name, unsigned* size)
{
    DUET_RES_VIEW v;
    DUET_RES_KEY t;
    unsigned rva;
    if (!dlg32_res_key_usable(name))
        return 0;
    t = duet_res_key_id(DUET_RES_TYPE_DIALOG);
    const void* base = (const void*)inst;
    if (base == (const void*)0)
        base = user32_32_exe_base();
    if (base != (const void*)0 && duet_res_init(base, &v) && duet_res_find(&v, &t, name, 0, 0, &rva, size))
        return duet_res_at(&v, rva, *size);
    if (user32_32_is_exe_module(inst) && user32_32_mui_view(&v) && duet_res_find(&v, &t, name, 0, 0, &rva, size))
        return duet_res_at(&v, rva, *size);
    return 0;
}
__declspec(dllexport) INT __stdcall DialogBoxParamA(HINSTANCE i, const char* t, HWND p, void* f, LPARAM a)
{
    const void* r;
    unsigned s;
    INT o = -1;
    wchar_t16 wide[DLG32_RES_NAME_MAX + 1u];
    const DUET_RES_KEY key = dlg32_res_key_from_ansi(t, wide, DLG32_RES_NAME_MAX + 1u);
    r = dlg32_resource(i, &key, &s);
    return r && dlg32_create(r, s, p, (DLGPROC32)f, a, 1, &o) ? o : -1;
}
__declspec(dllexport) INT __stdcall DialogBoxParamW(HINSTANCE i, const wchar_t16* t, HWND p, void* f, LPARAM a)
{
    const void* r;
    unsigned s;
    INT o = -1;
    const DUET_RES_KEY key = dlg32_res_key_from_wide(t);
    r = dlg32_resource(i, &key, &s);
    return r && dlg32_create(r, s, p, (DLGPROC32)f, a, 1, &o) ? o : -1;
}
__declspec(dllexport) HWND __stdcall CreateDialogParamA(HINSTANCE i, const char* t, HWND p, void* f, LPARAM a)
{
    const void* r;
    unsigned s;
    wchar_t16 wide[DLG32_RES_NAME_MAX + 1u];
    const DUET_RES_KEY key = dlg32_res_key_from_ansi(t, wide, DLG32_RES_NAME_MAX + 1u);
    r = dlg32_resource(i, &key, &s);
    return r ? dlg32_create(r, s, p, (DLGPROC32)f, a, 0, 0) : 0;
}
__declspec(dllexport) HWND __stdcall CreateDialogParamW(HINSTANCE i, const wchar_t16* t, HWND p, void* f, LPARAM a)
{
    const void* r;
    unsigned s;
    const DUET_RES_KEY key = dlg32_res_key_from_wide(t);
    r = dlg32_resource(i, &key, &s);
    return r ? dlg32_create(r, s, p, (DLGPROC32)f, a, 0, 0) : 0;
}
__declspec(dllexport) BOOL __stdcall EndDialog(HWND h, INT r)
{
    DLG32_STATE* s = dlg32_state(h);
    if (!s)
        return 0;
    s->result = r;
    if (s->modal)
    {
        s->ended = 1;
        (void)PostMessageA(h, DLG32_WM_CLOSE, 0, 0);
        return 1;
    }
    return DestroyWindow(h);
}
/* ------------------------------------------------------------------
 * Enabled state
 * ------------------------------------------------------------------ */

/* The enabled state is the window's WS_DISABLED style bit
 * (user32_record_enabled / _set_enabled), and it is enforced: the pump
 * never hands mouse or keyboard input to a disabled window (see
 * user32_input_route in user32_32_util.c -- mouse input goes to the
 * first enabled ancestor instead, keyboard input is dropped). That
 * covers every message loop in the process, including the modal
 * dialog loop above, because both sit on GetMessage / PeekMessage.
 *
 * Disabling follows the Win32 sequence: WM_CANCELMODE first so the
 * window can abandon a drag or menu, then the state change, then
 * WM_ENABLE. A window being disabled gives up the mouse capture and
 * the keyboard focus, since it can no longer receive either. A call
 * that does not change the state sends nothing. */
#define DLG32_WM_ENABLE 0x000A
#define DLG32_WM_CANCELMODE 0x001F

__declspec(dllexport) BOOL __stdcall EnableWindow(HWND h, BOOL enable)
{
    const int was = user32_record_enabled(h);
    const int now = enable ? 1 : 0;
    if (was != now)
    {
        if (!now)
        {
            (void)SendMessageA(h, DLG32_WM_CANCELMODE, 0, 0);
            if (GetCapture() == h)
                (void)ReleaseCapture();
        }
        user32_record_set_enabled(h, now);
        if (!now && GetFocus() == h)
            (void)SetFocus((HWND)0);
        (void)SendMessageA(h, DLG32_WM_ENABLE, (WPARAM)(unsigned)now, 0);
    }
    /* Win32 returns non-zero iff the window was PREVIOUSLY disabled. */
    return was ? 0 : 1;
}

__declspec(dllexport) BOOL __stdcall IsWindowEnabled(HWND h)
{
    return user32_record_enabled(h) ? 1 : 0;
}

/* ------------------------------------------------------------------
 * Thread-targeted messages
 * ------------------------------------------------------------------ */

#define DUETOS_THREAD_MESSAGE_TAG 0x80000000u

/* The high-bit target is an internal SYS_WIN_POST_MSG transport tag. Public
 * PE32 HWND values reserve the high byte as zero, so it cannot alias a window. */
__declspec(dllexport) BOOL __stdcall PostThreadMessageA(DWORD tid, UINT msg, WPARAM w, LPARAM l)
{
    if (tid == 0 || (tid & DUETOS_THREAD_MESSAGE_TAG) != 0)
        return 0;
    return PostMessageA((HWND)(unsigned long)(DUETOS_THREAD_MESSAGE_TAG | tid), msg, w, l);
}

__declspec(dllexport) BOOL __stdcall PostThreadMessageW(DWORD tid, UINT msg, WPARAM w, LPARAM l)
{
    return PostThreadMessageA(tid, msg, w, l);
}

/* ------------------------------------------------------------------
 * System parameters
 * ------------------------------------------------------------------ */

#define SM_CXSCREEN 0
#define SM_CYSCREEN 1

/* The action set, the structure layouts (NONCLIENTMETRICS, ICONMETRICS,
 * LOGFONT, ...) and the preference model are shared with the PE32+
 * DLL: ../user32/user32_spi_core.h. The per-process store and its
 * registry persistence (HKCU\Control Panel\Desktop) are in
 * ../user32/user32_spi_store.h. Fonts are described, not realized: the
 * LOGFONTs name the UI face and size the desktop is configured for.
 *
 * The work area is the whole screen: the compositor does not report a
 * reserved strip to user mode. */
#include "../user32/user32_spi_store.h"

/* The six-argument syscall itself lives in user32_32_misc.c
 * (user32_32_registry_call): it needs EBP, which this file's hosted
 * unit test -- built without frame-pointer omission -- cannot spare. */
static int user32_spi_reg(unsigned op, user32_spi_word a1, user32_spi_word a2, user32_spi_word a3, user32_spi_word a4,
                          user32_spi_word a5)
{
    return user32_32_registry_call(op, (unsigned)a1, (unsigned)a2, (unsigned)a3, (unsigned)a4, (unsigned)a5);
}

static void user32_spi_env(User32SpiEnv* env)
{
    int w = GetSystemMetrics(SM_CXSCREEN);
    int h = GetSystemMetrics(SM_CYSCREEN);
    if (w <= 0)
        w = 1024;
    if (h <= 0)
        h = 768;
    env->screen_w = w;
    env->screen_h = h;
    user32_spi_set_work_area(env, (unsigned int)GetSystemMetrics(USER32_METRIC_WORK_LT),
                             (unsigned int)GetSystemMetrics(USER32_METRIC_WORK_RB));
    env->ptr_size = (unsigned)sizeof(void*);
}

__declspec(dllexport) BOOL __stdcall SystemParametersInfoA(UINT action, UINT param, void* data, UINT winini)
{
    User32SpiEnv env;
    user32_spi_env(&env);
    return user32_spi_store_action(&env, action, param, data, 0, winini) ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall SystemParametersInfoW(UINT action, UINT param, void* data, UINT winini)
{
    User32SpiEnv env;
    user32_spi_env(&env);
    return user32_spi_store_action(&env, action, param, data, 1, winini) ? 1 : 0;
}

__declspec(dllexport) UINT __stdcall GetDoubleClickTime(void)
{
    return (UINT)user32_spi_store_double_click_time();
}

__declspec(dllexport) BOOL __stdcall SetDoubleClickTime(UINT ms)
{
    User32SpiEnv env;
    user32_spi_env(&env);
    return user32_spi_store_action(&env, 0x0020u /* SPI_SETDOUBLECLICKTIME */, ms, (void*)0, 0, 0u) ? 1 : 0;
}

/* ------------------------------------------------------------------
 * Monitors
 *
 * (DestroyIcon / DestroyCursor live in user32_32_misc.c, next to the
 * loaders and the LR_SHARED cache they have to consult.)
 * ------------------------------------------------------------------ */

/* Virtual-screen / multi-monitor descriptor table.
 * Primary monitor handle 0x9001 matches the PE32+ sibling; additional displays
 * take 0x9002..0x9008 when virtual-screen metrics advertise > 1 monitor.
 * When only 1 display is active (DuetOS single-framebuffer compositor), the
 * table honestly populates a single primary descriptor from SM_CXSCREEN /
 * SM_CYSCREEN while still enforcing MONITOR_DEFAULTTONULL / PRIMARY / NEAREST
 * and exact point/rect hit-testing. */
#define USER32_MAX_MONITORS 8u
#define USER32_MONITOR_HANDLE_BASE 0x9001u
#define USER32_MONITOR_DEFAULTTONULL 0u
#define USER32_MONITOR_DEFAULTTOPRIMARY 1u
#define USER32_MONITOR_DEFAULTTONEAREST 2u
#define USER32_MONITORINFOF_PRIMARY 1u
#define USER32_SM_XVIRTUALSCREEN 76
#define USER32_SM_YVIRTUALSCREEN 77
#define USER32_SM_CXVIRTUALSCREEN 78
#define USER32_SM_CYVIRTUALSCREEN 79
#define USER32_SM_CMONITORS 80

struct user32_monitor_desc
{
    unsigned handle_id;
    struct user32_rect rc_monitor;
    struct user32_rect rc_work;
    unsigned flags;
    int active;
};

static unsigned user32_monitors_build_from_metrics(INT cx_screen, INT cy_screen, INT x_virt, INT y_virt, INT cx_virt,
                                                   INT cy_virt, INT c_monitors, struct user32_monitor_desc* out,
                                                   unsigned cap)
{
    if (!out || cap == 0u)
    {
        return 0u;
    }
    const INT pri_w = (cx_screen > 0) ? cx_screen : 1024;
    const INT pri_h = (cy_screen > 0) ? cy_screen : 768;

    out[0].handle_id = USER32_MONITOR_HANDLE_BASE;
    out[0].rc_monitor.left = 0;
    out[0].rc_monitor.top = 0;
    out[0].rc_monitor.right = pri_w;
    out[0].rc_monitor.bottom = pri_h;
    out[0].rc_work = out[0].rc_monitor;
    out[0].flags = USER32_MONITORINFOF_PRIMARY;
    out[0].active = 1;

    if (c_monitors <= 1 || cap == 1u)
    {
        return 1u;
    }

    unsigned target = (unsigned)c_monitors;
    if (target > cap)
    {
        target = cap;
    }
    if (target > USER32_MAX_MONITORS)
    {
        target = USER32_MAX_MONITORS;
    }

    const INT eff_xv = (cx_virt > 0) ? x_virt : 0;
    const INT eff_yv = (cy_virt > 0) ? y_virt : 0;
    const INT eff_cw = (cx_virt > pri_w) ? cx_virt : pri_w;
    const INT eff_ch = (cy_virt > pri_h) ? cy_virt : pri_h;
    unsigned count = 1u;

    /* Secondary monitor to the left of primary when virtual origin is negative. */
    if (eff_xv < 0 && count < target)
    {
        out[count].handle_id = USER32_MONITOR_HANDLE_BASE + count;
        out[count].rc_monitor.left = eff_xv;
        out[count].rc_monitor.top = eff_yv;
        out[count].rc_monitor.right = 0;
        out[count].rc_monitor.bottom = eff_yv + pri_h;
        out[count].rc_work = out[count].rc_monitor;
        out[count].flags = 0u;
        out[count].active = 1;
        ++count;
    }

    /* Remaining horizontal monitors extending to the right of primary. */
    const INT right_span = (eff_xv + eff_cw) - pri_w;
    if (right_span > 0 && count < target)
    {
        const unsigned rem = target - count;
        const INT slice_w = right_span / (INT)rem;
        if (slice_w > 0)
        {
            INT cur_x = pri_w;
            for (unsigned i = 0u; i < rem; ++i)
            {
                const INT next_x = (i + 1u == rem) ? (eff_xv + eff_cw) : (cur_x + slice_w);
                out[count].handle_id = USER32_MONITOR_HANDLE_BASE + count;
                out[count].rc_monitor.left = cur_x;
                out[count].rc_monitor.top = eff_yv;
                out[count].rc_monitor.right = next_x;
                out[count].rc_monitor.bottom = eff_yv + pri_h;
                out[count].rc_work = out[count].rc_monitor;
                out[count].flags = 0u;
                out[count].active = 1;
                cur_x = next_x;
                ++count;
            }
        }
    }

    /* Vertical stacking when virtual desktop grows vertically instead of horizontally. */
    const INT bottom_span = (eff_yv + eff_ch) - pri_h;
    if (bottom_span > 0 && count < target)
    {
        const unsigned rem = target - count;
        const INT slice_h = bottom_span / (INT)rem;
        if (slice_h > 0)
        {
            INT cur_y = pri_h;
            for (unsigned i = 0u; i < rem; ++i)
            {
                const INT next_y = (i + 1u == rem) ? (eff_yv + eff_ch) : (cur_y + slice_h);
                out[count].handle_id = USER32_MONITOR_HANDLE_BASE + count;
                out[count].rc_monitor.left = 0;
                out[count].rc_monitor.top = cur_y;
                out[count].rc_monitor.right = pri_w;
                out[count].rc_monitor.bottom = next_y;
                out[count].rc_work = out[count].rc_monitor;
                out[count].flags = 0u;
                out[count].active = 1;
                cur_y = next_y;
                ++count;
            }
        }
    }

    return count;
}

static long long user32_point_rect_dist_sq(INT x, INT y, const struct user32_rect* r)
{
    long long dx = 0;
    long long dy = 0;
    if (x < r->left)
    {
        dx = (long long)r->left - (long long)x;
    }
    else if (x >= r->right)
    {
        dx = (long long)x - (long long)(r->right - 1);
    }
    if (y < r->top)
    {
        dy = (long long)r->top - (long long)y;
    }
    else if (y >= r->bottom)
    {
        dy = (long long)y - (long long)(r->bottom - 1);
    }
    return dx * dx + dy * dy;
}

static HANDLE user32_monitor_fallback(const struct user32_monitor_desc* table, unsigned count, DWORD flags)
{
    if (!table || count == 0u)
    {
        return (HANDLE)0;
    }
    if (flags == USER32_MONITOR_DEFAULTTOPRIMARY || flags == USER32_MONITOR_DEFAULTTONEAREST)
    {
        return (HANDLE)(unsigned long)table[0].handle_id;
    }
    return (HANDLE)0;
}

static HANDLE user32_monitor_from_point_table(const struct user32_monitor_desc* table, unsigned count,
                                              struct user32_point pt, DWORD flags)
{
    if (!table || count == 0u)
    {
        return (HANDLE)0;
    }
    for (unsigned i = 0u; i < count; ++i)
    {
        if (!table[i].active)
        {
            continue;
        }
        const struct user32_rect* m = &table[i].rc_monitor;
        if (pt.x >= m->left && pt.x < m->right && pt.y >= m->top && pt.y < m->bottom)
        {
            return (HANDLE)(unsigned long)table[i].handle_id;
        }
    }
    if (flags == USER32_MONITOR_DEFAULTTONEAREST)
    {
        unsigned best = 0u;
        long long best_d = -1;
        for (unsigned i = 0u; i < count; ++i)
        {
            if (!table[i].active)
            {
                continue;
            }
            const long long d = user32_point_rect_dist_sq(pt.x, pt.y, &table[i].rc_monitor);
            if (best_d < 0 || d < best_d)
            {
                best_d = d;
                best = i;
            }
        }
        return (HANDLE)(unsigned long)table[best].handle_id;
    }
    return user32_monitor_fallback(table, count, flags);
}

static HANDLE user32_monitor_from_rect_table(const struct user32_monitor_desc* table, unsigned count,
                                             const struct user32_rect* r, DWORD flags)
{
    if (!table || count == 0u)
    {
        return (HANDLE)0;
    }
    if (!r)
    {
        return user32_monitor_fallback(table, count, flags);
    }

    unsigned best_hit = 0u;
    long long best_area = 0;
    for (unsigned i = 0u; i < count; ++i)
    {
        if (!table[i].active)
        {
            continue;
        }
        const struct user32_rect* m = &table[i].rc_monitor;
        const INT il = (r->left > m->left) ? r->left : m->left;
        const INT it = (r->top > m->top) ? r->top : m->top;
        const INT ir = (r->right < m->right) ? r->right : m->right;
        const INT ib = (r->bottom < m->bottom) ? r->bottom : m->bottom;
        if (ir > il && ib > it)
        {
            const long long area = (long long)(ir - il) * (long long)(ib - it);
            if (area > best_area)
            {
                best_area = area;
                best_hit = i;
            }
        }
    }
    if (best_area > 0)
    {
        return (HANDLE)(unsigned long)table[best_hit].handle_id;
    }
    if (flags == USER32_MONITOR_DEFAULTTONEAREST)
    {
        const INT cx = (INT)(((long long)r->left + (long long)r->right) / 2);
        const INT cy = (INT)(((long long)r->top + (long long)r->bottom) / 2);
        struct user32_point mid;
        mid.x = cx;
        mid.y = cy;
        return user32_monitor_from_point_table(table, count, mid, USER32_MONITOR_DEFAULTTONEAREST);
    }
    return user32_monitor_fallback(table, count, flags);
}

static unsigned user32_monitors_refresh(struct user32_monitor_desc* out, unsigned cap)
{
    const INT cx_screen = GetSystemMetrics(SM_CXSCREEN);
    const INT cy_screen = GetSystemMetrics(SM_CYSCREEN);
    const INT x_virt = GetSystemMetrics(USER32_SM_XVIRTUALSCREEN);
    const INT y_virt = GetSystemMetrics(USER32_SM_YVIRTUALSCREEN);
    const INT cx_virt = GetSystemMetrics(USER32_SM_CXVIRTUALSCREEN);
    const INT cy_virt = GetSystemMetrics(USER32_SM_CYVIRTUALSCREEN);
    const INT c_monitors = GetSystemMetrics(USER32_SM_CMONITORS);
    return user32_monitors_build_from_metrics(cx_screen, cy_screen, x_virt, y_virt, cx_virt, cy_virt, c_monitors, out,
                                              cap);
}

__declspec(dllexport) HANDLE __stdcall MonitorFromWindow(HWND h, DWORD flags)
{
    struct user32_monitor_desc table[USER32_MAX_MONITORS];
    const unsigned count = user32_monitors_refresh(table, USER32_MAX_MONITORS);
    if (h != (HWND)0)
    {
        struct user32_rect wr = {0, 0, 0, 0};
        if (duet_syscall3(SYS_WIN_GET_RECT, (unsigned)(unsigned long)h, 0u, (unsigned)(unsigned long)&wr))
        {
            return user32_monitor_from_rect_table(table, count, &wr, flags);
        }
    }
    return user32_monitor_fallback(table, count, flags);
}

__declspec(dllexport) HANDLE __stdcall MonitorFromPoint(struct user32_point pt, DWORD flags)
{
    struct user32_monitor_desc table[USER32_MAX_MONITORS];
    const unsigned count = user32_monitors_refresh(table, USER32_MAX_MONITORS);
    return user32_monitor_from_point_table(table, count, pt, flags);
}

__declspec(dllexport) HANDLE __stdcall MonitorFromRect(const struct user32_rect* r, DWORD flags)
{
    struct user32_monitor_desc table[USER32_MAX_MONITORS];
    const unsigned count = user32_monitors_refresh(table, USER32_MAX_MONITORS);
    return user32_monitor_from_rect_table(table, count, r, flags);
}
