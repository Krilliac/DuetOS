/*
 * userland/libs/user32/user32.c — window-manager surface, with
 * create/destroy/show/message-box + the full message pump (GetMessage
 * / PeekMessage / PostMessage / DispatchMessage / PostQuitMessage)
 * bridged to the kernel compositor via SYS_WIN_* (58..64) as of the
 * windowing v1 slice. Modal-dialog family (DialogBoxParam / EndDialog
 * + GetDlgItem*) ships as STUB facades — EATs exist so PEs link, but
 * no modal pump runs in v0 (see comment block before DialogBoxParamA).
 *
 * Critical quirks:
 *   - GetMessage BLOCKS in the kernel until a message arrives; the
 *     kernel polls every scheduler tick (10 ms). Returns 0 when it
 *     dequeues WM_QUIT — the caller's canonical `while (GetMessage)`
 *     loop exits cleanly.
 *   - PeekMessage is non-blocking.
 *   - DefWindowProcA/W performs the standard WM_CLOSE default by
 *     destroying the target window; other messages return 0.
 *   - PostQuitMessage posts HWND-less WM_QUIT (0x0012) to the exact
 *     calling task queue.
 *   - CreateWindowExA/W returns a PE32-safe slot+generation HWND; a
 *     destroyed generation never resolves after its slot is reused.
 */

#ifndef DUETOS_USER32_BMP_DECODE_ONLY
typedef int BOOL;
typedef unsigned int UINT;
typedef unsigned int DWORD;
typedef unsigned long long LRESULT;
typedef unsigned long long WPARAM;
typedef unsigned long long LPARAM;
typedef unsigned short wchar_t16;
typedef void* HANDLE;

/* Syscall numbers duplicated from kernel/syscall/syscall.h — keeping
 * the two in sync is a manual discipline shared with every other
 * DLL here. Compile-time drift is caught by the stubs' runtime
 * behaviour diverging from spec. */
#define SYS_HEAP_ALLOC 11
#define SYS_HEAP_FREE 12
#define SYS_GETPID 1 /* Duet task id / Win32 thread id */
#define SYS_WIN_CREATE 58
#define SYS_WIN_DESTROY 59
#define SYS_WIN_SHOW 60
#define SYS_WIN_MSGBOX 61
#define SYS_WIN_PEEK_MSG 62
#define SYS_WIN_GET_MSG 63
#define SYS_WIN_POST_MSG 64
#define DUETOS_THREAD_MESSAGE_TAG 0x80000000u
#define DUETOS_THREAD_MESSAGE_TID_MASK 0x7FFFFFFFu
#define SYS_WIN_MOVE 69
#define SYS_WIN_GET_RECT 70
#define SYS_WIN_SET_TEXT 71
#define SYS_WIN_TIMER_SET 72
#define SYS_WIN_TIMER_KILL 73
#define SYS_WIN_GET_KEYSTATE 77
#define SYS_WIN_GET_CURSOR 78
#define SYS_WIN_SET_CURSOR 79
#define SYS_GDI_CREATE_COMPAT_BITMAP 107
#define SYS_GDI_DELETE_OBJECT 112
#define SYS_GDI_SET_CURSOR 174
#define SYS_GDI_CREATE_CURSOR 175
#define SYS_GDI_SET_DIBITS 214
#define SYS_GDI_CREATE_CURSOR_RGBA 224
#define SYS_WIN_SEND_MSG 247

#include "../common/duet_gui_send.h"

/* GdiCursorShape — keep in sync with kernel/syscall/syscall.h. */
#define DUETOS_CURSOR_ARROW 0
#define DUETOS_CURSOR_IBEAM 1
#define DUETOS_CURSOR_HAND 2
#define DUETOS_CURSOR_WAIT 3
#define DUETOS_CURSOR_RESIZE_NS 4
#define DUETOS_CURSOR_RESIZE_EW 5
#define DUETOS_CURSOR_RESIZE_NESW 6
#define DUETOS_CURSOR_RESIZE_NWSE 7

/* Standard Win32 IDC_* constants. LoadCursor returns these
 * sentinel values; SetCursor maps them to the kernel's
 * GdiCursorShape via SYS_GDI_SET_CURSOR. */
#define IDC_ARROW 32512
#define IDC_IBEAM 32513
#define IDC_WAIT 32514
#define IDC_HAND 32649
#define IDC_SIZENS 32645
#define IDC_SIZEWE 32644
#define IDC_SIZENESW 32643
#define IDC_SIZENWSE 32642
#define SYS_WIN_SET_CAPTURE 80
#define SYS_WIN_RELEASE_CAPTURE 81
#define SYS_WIN_GET_CAPTURE 82
#define SYS_WIN_CLIP_SET_TEXT 83
#define SYS_WIN_CLIP_GET_TEXT 84
#define SYS_WIN_GET_LONG 85
#define SYS_WIN_SET_LONG 86
#define SYS_WIN_INVALIDATE 87
#define SYS_WIN_VALIDATE 88
#define SYS_WIN_BEGIN_PAINT 103
#define SYS_WIN_GET_ACTIVE 89
#define SYS_WIN_SET_ACTIVE 90
#define SYS_WIN_GET_METRIC 91
#define SYS_WIN_ENUM 92
#define SYS_WIN_FIND 93
#define SYS_WIN_SET_PARENT 94
#define SYS_WIN_GET_PARENT 95
#define SYS_WIN_GET_RELATED 96
#define SYS_WIN_SET_FOCUS 97
#define SYS_WIN_GET_FOCUS 98
#define SYS_WIN_CARET 99
#define SYS_WIN_BEEP 100
#define SYS_WIN_TRACK_POPUP 173
#define SYS_WIN_CONTROLS_DISPATCH 236

/* WinControlsOp opcodes for SYS_WIN_CONTROLS_DISPATCH (236) — must match
 * kernel/subsystems/win32/controls_syscall.h. */
#define WIN_CTRL_OP_CREATE_MENU 1u
#define WIN_CTRL_OP_CREATE_POPUP_MENU 2u
#define WIN_CTRL_OP_APPEND_MENU_ITEM 3u
#define WIN_CTRL_OP_SET_MENU 4u
#define WIN_CTRL_OP_DRAW_MENU_BAR 5u
#define WIN_CTRL_OP_ENABLE_MENU_ITEM 6u
#define WIN_CTRL_OP_CHECK_MENU_ITEM 7u
#define WIN_CTRL_OP_TRACK_POPUP_MENU 8u
#define WIN_CTRL_OP_QUERY_MENU_ITEM 9u
#define WIN_CTRL_OP_BEGIN_MODAL_DIALOG 10u
#define WIN_CTRL_OP_DIALOG_SEND_MSG 11u
#define WIN_CTRL_OP_DIALOG_INPUT 12u
#define WIN_CTRL_OP_END_DIALOG 13u
#define WIN_CTRL_OP_QUERY_DIALOG 14u
#define WIN_CTRL_OP_SET_SCROLL_INFO 15u
#define WIN_CTRL_OP_GET_SCROLL_INFO 16u
#define WIN_CTRL_OP_SCROLL_ACTION 17u
#define WIN_CTRL_OP_REGISTER_GUI_THREAD 18u
#define WIN_CTRL_OP_POST_THREAD_MSG 19u
#define WIN_CTRL_OP_PEEK_THREAD_MSG 20u
#define WIN_CTRL_OP_ATTACH_THREAD_INPUT 21u
#define WIN_CTRL_OP_QUERY_STATS 22u
#define WIN_CTRL_OP_DESTROY_MENU 23u

#define WIN_CTRL_ABI_VERSION 1u
#define WIN_CTRL_POPUP_MODE_CANCEL 0u
#define WIN_CTRL_POPUP_MODE_CMD_ID 3u
#define WIN_CTRL_BM_SETCHECK 0x00F1u
#define WIN_CTRL_DLG_KIND_BUTTON 0u
#define WIN_CTRL_DLG_KIND_CHECKBOX 1u
#define WIN_CTRL_DLG_KIND_RADIO 2u
#define WIN_CTRL_DLG_KIND_EDIT 3u
#define WIN_CTRL_DLG_KIND_LABEL 4u
#define WIN_CTRL_DLG_KIND_LISTBOX 5u
#define WIN_CTRL_DLG_FLAG_VISIBLE 0x0001u
#define WIN_CTRL_DLG_FLAG_ENABLED 0x0002u
#define WIN_CTRL_DLG_FLAG_TABSTOP 0x0004u
#define WIN_CTRL_DLG_FLAG_GROUP 0x0008u
#define WIN_CTRL_DLG_FLAG_DEFAULT 0x0010u

struct user32_win_controls_dlg_ctrl
{
    unsigned int ctrl_id;
    unsigned char kind;
    unsigned char _pad0[3];
    int x;
    int y;
    int w;
    int h;
    unsigned int flags;
    unsigned int list_item_count;
    int list_selected;
    unsigned int _pad1;
    char text[24];
};

struct user32_win_controls_req
{
    unsigned int abi_version;
    unsigned int flags;
    unsigned long long handle;
    unsigned long long hwnd;
    unsigned long long aux_handle;
    unsigned long long lparam;
    unsigned int tid;
    unsigned int tid2;
    unsigned int item_id;
    unsigned int msg;
    unsigned int msg_max;
    unsigned int sub_op;
    unsigned char mouse_button;
    unsigned char modifiers;
    unsigned short vkey;
    int x;
    int y;
    int w;
    int h;
    int param_a;
    int param_b;
    int param_c;
    int param_d;
    unsigned int _pad0;
    char label[48];
    unsigned short popup_keys[8];
    unsigned char popup_mods[8];

    unsigned long long out_handle;
    unsigned long long out_wparam;
    unsigned long long out_lparam;
    unsigned int out_u32_0;
    unsigned int out_u32_1;
    unsigned int out_u32_2;
    unsigned int out_u32_3;
    int out_rect_x;
    int out_rect_y;
    int out_rect_w;
    int out_rect_h;
    int out_i32_0;
    int out_i32_1;
    int out_i32_2;
    int out_i32_3;
    unsigned long long _reserved_out;
};

typedef char user32_win_controls_dlg_ctrl_sz[(sizeof(struct user32_win_controls_dlg_ctrl) == 64) ? 1 : -1];
typedef char user32_win_controls_req_sz[(sizeof(struct user32_win_controls_req) == 256) ? 1 : -1];

static void user32_zero_mem(void* dst, unsigned int len)
{
    volatile unsigned char* p = (volatile unsigned char*)dst;
    for (unsigned int i = 0; i < len; ++i)
        p[i] = 0;
}

static long long user32_controls_syscall(unsigned int op, struct user32_win_controls_req* req)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_CONTROLS_DISPATCH), /* SYS_WIN_CONTROLS_DISPATCH */
                       "D"((long long)(unsigned long long)op), "S"((long long)(unsigned long long)req),
                       "d"((long long)sizeof(*req))
                     : "rcx", "r11", "memory");
    return rv;
}

/* WNDCLASS storage indices for SYS_WIN_SET/GET_LONG. */
#define GWLP_WNDPROC 0
#define GWLP_USERDATA 1
/* Slot 2 = style (GWL_STYLE -16), slot 3 = exstyle (GWL_EXSTYLE -20). */
#define USER32_LONG_STYLE 2
#define USER32_LONG_EXSTYLE 3

/* Selected message IDs the pump + DispatchMessage care about. The
 * kernel doesn't interpret these numbers — it passes them through
 * the queue — but pasting the common ones here lets the pump
 * implement WM_QUIT termination without a shared header. */
#define WM_QUIT 0x0012
#define WM_DESTROY 0x0002
#define WM_CLOSE 0x0010
#define WM_NCDESTROY 0x0082

#define WIN_TITLE_MAX 64

/* Translate a UTF-16 title into a fixed ASCII buffer. Non-ASCII
 * code units become '?'. Buffer is always NUL-terminated. Caller
 * owns the buffer; length cap matches kernel-side kWinTitleMax. */
static void win32_w_to_ascii(const wchar_t16* src, char* dst, unsigned cap)
{
    unsigned i = 0;
    if (cap == 0)
    {
        return;
    }
    if (src)
    {
        for (; i < cap - 1 && src[i] != 0; ++i)
        {
            wchar_t16 c = src[i];
            dst[i] = (c > 0 && c < 0x7F) ? (char)c : '?';
        }
    }
    dst[i] = '\0';
}

/* --- Message pump --- */

__declspec(dllexport) LRESULT CallWindowProcA(void* proc, HANDLE h, UINT msg, WPARAM w, LPARAM l)
{
    if (!proc)
        return 0;
    typedef LRESULT(__stdcall * user32_callproc_t)(HANDLE, UINT, WPARAM, LPARAM);
    return ((user32_callproc_t)proc)(h, msg, w, l);
}
__declspec(dllexport) LRESULT CallWindowProcW(void* proc, HANDLE h, UINT msg, WPARAM w, LPARAM l)
{
    return CallWindowProcA(proc, h, msg, w, l);
}
__declspec(dllexport) BOOL DestroyWindow(HANDLE h);
__declspec(dllexport) BOOL IsWindow(HANDLE h);
__declspec(dllexport) BOOL ValidateRect(HANDLE h, const void* r);
static int user32_child_slot(HANDLE h);
static int user32_has_visible_children(HANDLE top_hwnd);
static void user32_paint_window_chrome(HANDLE top_hwnd, int fill_bg);
/* Child-control focus model (user32_dlg_focus_impl.h). */
static void user32_route_input(void* msg_any);
static void user32_child_focus_forget(HANDLE h);
__declspec(dllexport) LRESULT DefWindowProcA(HANDLE h, UINT msg, WPARAM w, LPARAM l)
{
    (void)w;
    (void)l;
    if (msg == WM_CLOSE && h)
        (void)DestroyWindow(h);
    if (msg == 0x0081u /* WM_NCCREATE */)
        return 1;
    if (msg == 0x0014u /* WM_ERASEBKGND */)
    {
        if (h && user32_child_slot(h) < 0 && user32_has_visible_children(h))
            user32_paint_window_chrome(h, 1);
        return 1;
    }
    if (msg == 0x000Fu /* WM_PAINT */)
    {
        if (h && user32_child_slot(h) < 0)
        {
            (void)ValidateRect(h, 0);
            if (user32_has_visible_children(h))
                user32_paint_window_chrome(h, 1);
        }
        return 0;
    }
    return 0;
}
__declspec(dllexport) LRESULT DefWindowProcW(HANDLE h, UINT msg, WPARAM w, LPARAM l)
{
    return DefWindowProcA(h, msg, w, l);
}

/* Kernel-wire MSG slice. Matches the first 32 bytes the
 * SYS_WIN_*_MSG syscalls write: { HWND; UINT message; u32 _pad;
 * WPARAM; LPARAM; }. The full Win32 MSG struct is 48 bytes on x64
 * (trailing time/pt/lPrivate fields); we zero those after the
 * kernel copy so the caller's struct is fully defined. */
struct user32_msg_wire
{
    HANDLE hwnd;
    UINT message;
    UINT _pad;
    WPARAM wParam;
    LPARAM lParam;
};

/* Zero the tail of the caller's MSG struct (time/pt/lPrivate) so
 * programs that scan the whole thing see deterministic data. */
static void user32_zero_msg_tail(void* msg)
{
    unsigned char* b = (unsigned char*)msg;
    if (!b)
        return;
    for (unsigned i = sizeof(struct user32_msg_wire); i < 48; ++i)
    {
        b[i] = 0;
    }
}

static void user32_dispatch_inbound_sends(void);

__declspec(dllexport) BOOL GetMessageA(void* msg, HANDLE h, UINT min, UINT max)
{
    (void)min;
    (void)max;
    if (!msg)
        return 0;
    for (;;)
    {
        user32_dispatch_inbound_sends();
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)SYS_WIN_GET_MSG), "D"((long long)(unsigned long long)msg),
                           "S"((long long)(unsigned long long)h)
                         : "memory");
        if (rv == DUET_WIN_GET_MSG_INBOUND_SEND)
        {
            user32_dispatch_inbound_sends();
            continue;
        }
        /* rv = 1 for a normal message, 0 for WM_QUIT, -1 on bad args.
         * Win32 GetMessage returns -1 on outright failure which
         * callers usually treat as "break the loop", same as 0. */
        if (rv >= 0)
        {
            user32_zero_msg_tail(msg);
            user32_route_input(msg);
            return (BOOL)rv;
        }
        return (BOOL)rv;
    }
}
__declspec(dllexport) BOOL GetMessageW(void* msg, HANDLE h, UINT min, UINT max)
{
    return GetMessageA(msg, h, min, max);
}

#define PM_REMOVE 0x0001

__declspec(dllexport) BOOL PeekMessageA(void* msg, HANDLE h, UINT min, UINT max, UINT flags)
{
    (void)min;
    (void)max;
    if (!msg)
        return 0;
    user32_dispatch_inbound_sends();
    /* HWND and thread messages share the kernel's exact task-owned queue. */
    long long rv;
    const long long remove = (flags & PM_REMOVE) ? 1 : 0;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_PEEK_MSG), "D"((long long)(unsigned long long)msg),
                       "S"((long long)(unsigned long long)h), "d"(remove)
                     : "memory");
    if (rv == 1)
    {
        user32_zero_msg_tail(msg);
        user32_route_input(msg);
        return 1;
    }
    return 0;
}
__declspec(dllexport) BOOL PeekMessageW(void* msg, HANDLE h, UINT min, UINT max, UINT flags)
{
    return PeekMessageA(msg, h, min, max, flags);
}

/* WndProc dispatch — the class table that RegisterClass* fills
 * in lives here in user32; the kernel stores the per-window
 * WNDPROC pointer in GWLP_WNDPROC (SYS_WIN_GET_LONG index 0)
 * so every CreateWindow call copies its class's WNDPROC into
 * the window's long slot. DispatchMessage pulls the WNDPROC
 * back out and invokes it with the x64 __stdcall ABI. */

typedef LRESULT(__stdcall* WNDPROC)(HANDLE hwnd, UINT msg, WPARAM w, LPARAM l);

#define USER32_CLASS_CAP 64

struct user32_wndclass
{
    char name[64];
    WNDPROC wndproc;
    int in_use;
};
static struct user32_wndclass s_classes[USER32_CLASS_CAP];

static void user32_strcpy_ascii(char* dst, unsigned cap, const char* src)
{
    unsigned i = 0;
    if (src)
    {
        for (; i + 1 < cap && src[i]; ++i)
            dst[i] = src[i];
    }
    dst[i] = '\0';
}
static int user32_strieq(const char* a, const char* b, unsigned cap)
{
    for (unsigned i = 0; i < cap; ++i)
    {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb + ('a' - 'A'));
        if (ca != cb)
            return 0;
        if (ca == 0)
            return 1;
    }
    return 1;
}

static void dlg_ensure_ctrl_classes(void);

#define USER32_CLASS_ATOM_BASE 0xC000u

static int user32_is_intatom(const void* p)
{
    unsigned long long v = (unsigned long long)p;
    return v != 0ULL && v <= 0xFFFFULL;
}

static const char* user32_resolve_atom_name(unsigned long long atom)
{
    dlg_ensure_ctrl_classes();
    if (atom >= (unsigned long long)USER32_CLASS_ATOM_BASE &&
        atom < (unsigned long long)(USER32_CLASS_ATOM_BASE + USER32_CLASS_CAP))
    {
        unsigned idx = (unsigned)(atom - (unsigned long long)USER32_CLASS_ATOM_BASE);
        if (s_classes[idx].in_use)
            return s_classes[idx].name;
    }
    return (const char*)0;
}

static const char* user32_resolve_class_a(const char* cls)
{
    if (!cls)
        return (const char*)0;
    if (user32_is_intatom(cls))
        return user32_resolve_atom_name((unsigned long long)cls);
    return cls;
}

static void user32_resolve_class_w(const wchar_t16* cls, char* dst, unsigned cap)
{
    if (cap == 0)
        return;
    if (!cls)
    {
        dst[0] = '\0';
        return;
    }
    if (user32_is_intatom(cls))
    {
        const char* resolved = user32_resolve_atom_name((unsigned long long)cls);
        user32_strcpy_ascii(dst, cap, resolved ? resolved : "");
        return;
    }
    win32_w_to_ascii(cls, dst, cap);
}

/* Register (or update) a class record. Returns unique per-slot Win32
 * string atom (0xC000 + slot) on success, or 0 on failure. */
static unsigned short user32_class_register(const char* name, WNDPROC proc)
{
    if (!name || user32_is_intatom(name))
        return 0;
    for (unsigned i = 0; i < USER32_CLASS_CAP; ++i)
    {
        if (s_classes[i].in_use && user32_strieq(s_classes[i].name, name, 64))
        {
            s_classes[i].wndproc = proc;
            return (unsigned short)(USER32_CLASS_ATOM_BASE + i);
        }
    }
    for (unsigned i = 0; i < USER32_CLASS_CAP; ++i)
    {
        if (!s_classes[i].in_use)
        {
            user32_strcpy_ascii(s_classes[i].name, 64, name);
            s_classes[i].wndproc = proc;
            s_classes[i].in_use = 1;
            return (unsigned short)(USER32_CLASS_ATOM_BASE + i);
        }
    }
    return 0; /* table full */
}

static WNDPROC user32_class_lookup(const char* name)
{
    if (!name)
        return 0;
    dlg_ensure_ctrl_classes();
    if (user32_is_intatom(name))
    {
        name = user32_resolve_atom_name((unsigned long long)name);
        if (!name)
            return 0;
    }
    for (unsigned i = 0; i < USER32_CLASS_CAP; ++i)
    {
        if (s_classes[i].in_use && user32_strieq(s_classes[i].name, name, 64))
        {
            return s_classes[i].wndproc;
        }
    }
    return 0;
}

/* DispatchMessage pulls the WNDPROC from the window's
 * GWLP_WNDPROC long slot and invokes it. If no WNDPROC is
 * registered, fall through to DefWindowProcA (returns 0). */
static WNDPROC user32_wndproc_for_window(HANDLE h);
static void* user32_timerproc_get(HANDLE h, unsigned long long id);
static DWORD user32_tick_ms(void);
static LRESULT user32_dispatch_core(const void* msg_any)
{
    if (!msg_any)
        return 0;
    const struct user32_msg_wire* m = (const struct user32_msg_wire*)msg_any;
    if (m->message == 0x0113u /* WM_TIMER */)
    {
        /* A timer armed with a TIMERPROC calls it INSTEAD of the window
         * procedure; this is also the only way a thread timer
         * (hwnd NULL) is delivered. */
        typedef void(__stdcall * user32_timerproc_t)(HANDLE, UINT, unsigned long long, DWORD);
        user32_timerproc_t cb = (user32_timerproc_t)user32_timerproc_get(m->hwnd, (unsigned long long)m->wParam);
        if (cb)
        {
            cb(m->hwnd, 0x0113u, (unsigned long long)m->wParam, user32_tick_ms());
            return 0;
        }
    }
    /* Child controls keep their WNDPROC in the userland table. */
    WNDPROC proc = user32_wndproc_for_window(m->hwnd);
    if (!proc)
        return 0;
    return proc(m->hwnd, m->message, m->wParam, m->lParam);
}

__declspec(dllexport) LRESULT DispatchMessageA(const void* msg)
{
    return user32_dispatch_core(msg);
}
__declspec(dllexport) LRESULT DispatchMessageW(const void* msg)
{
    return user32_dispatch_core(msg);
}
__declspec(dllexport) BOOL TranslateMessage(const void* msg)
{
    (void)msg;
    return 0;
}
/* TranslateAccelerator — implemented below (after user32_post_msg_core
 * and GetKeyState are defined). These thin wrappers forward to
 * user32_translate_accel. */
#define FVIRTKEY 1
#define FSHIFT 4
#define FCONTROL 8
#define FALT 16
#define WM_KEYDOWN 0x0100
#define WM_SYSKEYDOWN 0x0104
#define WM_COMMAND 0x0111

/* In-memory accelerator table: count + pointer to raw entries. */
typedef struct
{
    unsigned int count;
    const unsigned char* entries; /* array of 8-byte ACCEL entries */
} ACCEL_TABLE;

/* Forward declarations — bodies appear later in this TU. */
static BOOL user32_post_msg_core(HANDLE h, UINT msg, WPARAM w, LPARAM l);
__declspec(dllexport) short GetKeyState(int vk);

static BOOL user32_translate_accel(HANDLE hwnd, HANDLE accel, void* pmsg)
{
    const ACCEL_TABLE* tbl;
    struct user32_msg_wire* m;
    unsigned int i;
    unsigned int vk_code;
    unsigned int fVirt;
    unsigned int key;
    unsigned int cmd;
    BOOL shift;
    BOOL ctrl;
    BOOL alt;

    if (!accel || !pmsg)
        return 0;

    m = (struct user32_msg_wire*)pmsg;
    /* Only WM_KEYDOWN / WM_SYSKEYDOWN are accelerator candidates. */
    if (m->message != WM_KEYDOWN && m->message != WM_SYSKEYDOWN)
        return 0;

    tbl = (const ACCEL_TABLE*)(unsigned long long)accel;
    if (!tbl->entries || tbl->count == 0)
        return 0;

    vk_code = (unsigned int)(m->wParam & 0xFFFF);
    /* Query modifier state via GetKeyState. VK_SHIFT=0x10,
     * VK_CONTROL=0x11, VK_MENU=0x12. High bit set = down. */
    shift = (GetKeyState(0x10) & 0x8000) ? 1 : 0;
    ctrl = (GetKeyState(0x11) & 0x8000) ? 1 : 0;
    alt = (GetKeyState(0x12) & 0x8000) ? 1 : 0;

    for (i = 0; i < tbl->count; ++i)
    {
        const unsigned char* e = tbl->entries + (unsigned long long)i * 8;
        fVirt = (unsigned int)e[0] | ((unsigned int)e[1] << 8);
        key = (unsigned int)e[2] | ((unsigned int)e[3] << 8);
        cmd = (unsigned int)e[4] | ((unsigned int)e[5] << 8);

        if (fVirt & FVIRTKEY)
        {
            /* VK match -- compare virtual-key code. */
            if (key != vk_code)
                continue;
            /* Check modifier requirements. */
            if (((fVirt & FSHIFT) != 0) != shift)
                continue;
            if (((fVirt & FCONTROL) != 0) != ctrl)
                continue;
            if (((fVirt & FALT) != 0) != alt)
                continue;
        }
        else
        {
            /* ASCII character match (rare but spec'd). */
            if (key != vk_code)
                continue;
        }
        /* Match found -- post WM_COMMAND. wParam high word = 1
         * (accelerator source), low word = cmd id. */
        user32_post_msg_core(hwnd, WM_COMMAND, (WPARAM)(((unsigned long long)1 << 16) | (unsigned long long)cmd), 0);
        return 1;
    }
    return 0;
}

__declspec(dllexport) BOOL TranslateAcceleratorA(HANDLE h, HANDLE accel, void* msg)
{
    return user32_translate_accel(h, accel, msg);
}
__declspec(dllexport) BOOL TranslateAcceleratorW(HANDLE h, HANDLE accel, void* msg)
{
    return user32_translate_accel(h, accel, msg);
}

static BOOL user32_post_msg_core(HANDLE h, UINT msg, WPARAM w, LPARAM l)
{
    register long long r10_l asm("r10") = (long long)l;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_POST_MSG), "D"((long long)(unsigned long long)h), "S"((long long)msg),
                       "d"((long long)w), "r"(r10_l)
                     : "memory");
    return rv ? 1 : 0;
}

__declspec(dllexport) BOOL PostMessageA(HANDLE h, UINT msg, WPARAM w, LPARAM l)
{
    return user32_post_msg_core(h, msg, w, l);
}
__declspec(dllexport) BOOL PostMessageW(HANDLE h, UINT msg, WPARAM w, LPARAM l)
{
    return user32_post_msg_core(h, msg, w, l);
}
static DWORD user32_current_tid(void)
{
    long long tid;
    __asm__ volatile("int $0x80" : "=a"(tid) : "a"((long long)SYS_GETPID) : "memory");
    if (tid <= 0 || (unsigned long long)tid > DUETOS_THREAD_MESSAGE_TID_MASK)
        return 0;
    return (DWORD)tid;
}

static HANDLE user32_thread_target(DWORD tid)
{
    if (tid == 0 || (tid & DUETOS_THREAD_MESSAGE_TAG) != 0)
        return (HANDLE)0;
    return (HANDLE)(unsigned long long)(DUETOS_THREAD_MESSAGE_TAG | tid);
}

__declspec(dllexport) void PostQuitMessage(int code)
{
    HANDLE target = user32_thread_target(user32_current_tid());
    if (target)
        (void)user32_post_msg_core(target, WM_QUIT, (WPARAM)(unsigned)code, 0);
}

__declspec(dllexport) BOOL PostThreadMessageA(DWORD tid, UINT msg, WPARAM w, LPARAM l)
{
    HANDLE target = user32_thread_target(tid);
    return target ? user32_post_msg_core(target, msg, w, l) : 0;
}

__declspec(dllexport) BOOL PostThreadMessageW(DWORD tid, UINT msg, WPARAM w, LPARAM l)
{
    return PostThreadMessageA(tid, msg, w, l);
}
/* Lightweight user-mode child-control table: WS_CHILD controls live inside
 * their parent window rather than consuming top-level compositor desktop slots
 * (kMaxWindowsPerProcess = 8). This lets real multi-control Win32 dialogs
 * (e.g. 7-Zip progress & password dialogs) create 20+ controls cleanly and
 * paint them directly into their parent dialog's client area. */
#define USER32_CHILD_HANDLE_BASE 0x7F000001ULL
#define USER32_CHILD_MAX 128
#define USER32_CHILD_KIND_OTHER 0
#define USER32_CHILD_KIND_BUTTON 1
#define USER32_CHILD_KIND_EDIT 2
#define USER32_CHILD_KIND_STATIC 3
#define USER32_CHILD_KIND_PROGRESS 4
#define USER32_CHILD_KIND_LISTVIEW 5
#define USER32_CHILD_KIND_TOOLBAR 6
#define USER32_CHILD_KIND_STATUSBAR 7
#define USER32_CHILD_KIND_COMBO 8
#define USER32_CHILD_KIND_HEADER 9

struct user32_createstruct
{
    void* lpCreateParams;
    HANDLE hInstance;
    HANDLE hMenu;
    HANDLE hwndParent;
    int cy;
    int cx;
    int y;
    int x;
    int style;
    int _pad0;
    const void* lpszName;
    const void* lpszClass;
    DWORD dwExStyle;
    DWORD _pad1;
};

struct user32_child_ctrl
{
    int in_use;
    int visible;
    int kind;
    int ctrl_id;
    int x, y, w, h;
    DWORD style;
    DWORD exstyle;
    long long userdata;
    HANDLE parent;
    WNDPROC wndproc;
    char text[512];
    char cls_name[32];
    unsigned edit_caret; /* EDIT: caret index into text */
    unsigned edit_limit; /* EDIT: EM_LIMITTEXT (0 = the buffer size) */
    HANDLE hfont;        /* WM_SETFONT / WM_GETFONT */
};

static struct user32_child_ctrl s_child_ctrls[USER32_CHILD_MAX];

static int user32_child_ascii_ieq(const char* a, const char* b)
{
    if (!a || !b)
        return 0;
    while (*a && *b)
    {
        char ca = (*a >= 'A' && *a <= 'Z') ? (char)(*a + 32) : *a;
        char cb = (*b >= 'A' && *b <= 'Z') ? (char)(*b + 32) : *b;
        if (ca != cb)
            return 0;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static int user32_child_classify(const char* cls)
{
    if (!cls)
        return USER32_CHILD_KIND_OTHER;
    if (user32_child_ascii_ieq(cls, "BUTTON"))
        return USER32_CHILD_KIND_BUTTON;
    if (user32_child_ascii_ieq(cls, "EDIT") || user32_child_ascii_ieq(cls, "RICHEDIT") ||
        user32_child_ascii_ieq(cls, "RichEdit20A") || user32_child_ascii_ieq(cls, "RichEdit20W") ||
        user32_child_ascii_ieq(cls, "RICHEDIT50W"))
        return USER32_CHILD_KIND_EDIT;
    if (user32_child_ascii_ieq(cls, "STATIC"))
        return USER32_CHILD_KIND_STATIC;
    if (user32_child_ascii_ieq(cls, "msctls_progress32"))
        return USER32_CHILD_KIND_PROGRESS;
    if (user32_child_ascii_ieq(cls, "SysListView32") || user32_child_ascii_ieq(cls, "LISTBOX") ||
        user32_child_ascii_ieq(cls, "SysTreeView32"))
        return USER32_CHILD_KIND_LISTVIEW;
    if (user32_child_ascii_ieq(cls, "ToolbarWindow32") || user32_child_ascii_ieq(cls, "ReBarWindow32"))
        return USER32_CHILD_KIND_TOOLBAR;
    if (user32_child_ascii_ieq(cls, "msctls_statusbar32"))
        return USER32_CHILD_KIND_STATUSBAR;
    if (user32_child_ascii_ieq(cls, "ComboBoxEx32") || user32_child_ascii_ieq(cls, "ComboBox"))
        return USER32_CHILD_KIND_COMBO;
    if (user32_child_ascii_ieq(cls, "SysHeader32"))
        return USER32_CHILD_KIND_HEADER;
    return USER32_CHILD_KIND_OTHER;
}

static int user32_child_slot(HANDLE h)
{
    unsigned long long raw = (unsigned long long)h;
    if (raw < USER32_CHILD_HANDLE_BASE || raw >= USER32_CHILD_HANDLE_BASE + USER32_CHILD_MAX)
        return -1;
    int slot = (int)(raw - USER32_CHILD_HANDLE_BASE);
    return s_child_ctrls[slot].in_use ? slot : -1;
}

/* Child HWNDs are userland-only values outside the compositor handle
 * namespace, so the kernel controls dispatcher (which fails closed on
 * any HWND that does not resolve to a compositor window) denies them.
 * Callers use this to keep child state local instead of asking the
 * kernel. True for the whole child range, live slot or not: a stale
 * child handle can never resolve in the kernel either. */
static int user32_is_child_handle(HANDLE h)
{
    unsigned long long raw = (unsigned long long)h;
    return raw >= USER32_CHILD_HANDLE_BASE && raw < USER32_CHILD_HANDLE_BASE + USER32_CHILD_MAX;
}

/* Walk a child handle up to the top-level (compositor) window that owns
 * it. A non-child handle is returned unchanged; a stale child handle,
 * or a chain that never leaves the child table, yields 0. */
static HANDLE user32_toplevel_owner(HANDLE h)
{
    for (int hop = 0; hop < USER32_CHILD_MAX && user32_is_child_handle(h); ++hop)
    {
        int slot = user32_child_slot(h);
        if (slot < 0)
            return (HANDLE)0;
        h = s_child_ctrls[slot].parent;
    }
    return user32_is_child_handle(h) ? (HANDLE)0 : h;
}

static HANDLE user32_child_create(DWORD ex, const char* cls, const char* name, DWORD style, int x, int y, int w, int h,
                                  HANDLE parent, HANDLE menu, HANDLE hInst, const void* name_raw, const void* cls_raw,
                                  void* param)
{
    int slot = -1;
    for (int i = 0; i < USER32_CHILD_MAX; ++i)
    {
        if (!s_child_ctrls[i].in_use)
        {
            slot = i;
            break;
        }
    }
    if (slot < 0)
        return (HANDLE)0;
    struct user32_child_ctrl* c = &s_child_ctrls[slot];
    c->in_use = 1;
    c->visible = ((style & 0x10000000u /* WS_VISIBLE */) != 0) ? 1 : 0;
    c->kind = user32_child_classify(cls);
    c->ctrl_id = (int)(unsigned long long)menu;
    c->x = x;
    c->y = y;
    c->w = w;
    c->h = h;
    c->style = style;
    c->exstyle = ex;
    c->userdata = 0;
    c->edit_caret = 0u;
    c->edit_limit = 0u;
    c->hfont = (HANDLE)0;
    c->parent = parent;
    c->wndproc = cls ? user32_class_lookup(cls) : (WNDPROC)0;
    user32_strcpy_ascii(c->cls_name, (unsigned)sizeof(c->cls_name), cls ? cls : "");
    unsigned ti = 0;
    if (name)
    {
        while (name[ti] != '\0' && ti + 1 < sizeof(c->text))
        {
            c->text[ti] = name[ti];
            ++ti;
        }
    }
    c->text[ti] = '\0';
    HANDLE hwnd = (HANDLE)(unsigned long long)(USER32_CHILD_HANDLE_BASE + (unsigned long long)slot);
    if (c->wndproc)
    {
        struct user32_createstruct cs;
        cs.lpCreateParams = param;
        cs.hInstance = hInst;
        cs.hMenu = menu;
        cs.hwndParent = parent;
        cs.cy = h;
        cs.cx = w;
        cs.y = y;
        cs.x = x;
        cs.style = (int)style;
        cs._pad0 = 0;
        cs.lpszName = name_raw;
        cs.lpszClass = cls_raw;
        cs.dwExStyle = ex;
        cs._pad1 = 0;
        (void)c->wndproc(hwnd, 0x0081u /* WM_NCCREATE */, 0, (LPARAM)(unsigned long long)&cs);
        LRESULT r = c->wndproc(hwnd, 0x0001u /* WM_CREATE */, 0, (LPARAM)(unsigned long long)&cs);
        if ((long long)r == -1LL)
        {
            c->in_use = 0;
            return (HANDLE)0;
        }
    }
    return hwnd;
}

static void user32_children_destroy_for_parent(HANDLE parent)
{
    if (!parent)
        return;
    for (int i = 0; i < USER32_CHILD_MAX; ++i)
    {
        if (s_child_ctrls[i].in_use && s_child_ctrls[i].parent == parent)
        {
            user32_child_focus_forget((HANDLE)(unsigned long long)(USER32_CHILD_HANDLE_BASE + (unsigned long long)i));
            s_child_ctrls[i].in_use = 0;
        }
    }
}

/* SendMessage is synchronous — same-thread windows invoke WndProc
 * directly after SYS_WIN_SEND_MSG(BEGIN) confirms same-task ownership,
 * while same-process cross-thread sends are brokered through kernel
 * GuiSendService / GuiSendBroker so the target thread runs its own
 * WndProc on its own stack. Cross-process and invalid HWNDs fail closed. */
static WNDPROC user32_wndproc_for_window(HANDLE h)
{
    int cslot = user32_child_slot(h);
    if (cslot >= 0)
        return s_child_ctrls[cslot].wndproc;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_GET_LONG), "D"((long long)(unsigned long long)h),
                       "S"((long long)GWLP_WNDPROC)
                     : "memory");
    return (WNDPROC)(unsigned long long)rv;
}
static void user32_gui_send_zero_pkt(struct DuetGuiSendPacket* p)
{
    p->hwnd = 0;
    p->wparam = 0;
    p->lparam = 0;
    p->cookie = 0;
    p->reply_value = 0;
    p->message = 0;
    p->timeout_ms = 0;
    p->status = 0;
    p->reserved = 0;
    p->reserved2 = 0;
}
static long long user32_gui_send_syscall(unsigned int op, struct DuetGuiSendPacket* pkt)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_SEND_MSG), "D"((long long)(unsigned long long)op),
                       "S"((long long)(unsigned long long)pkt), "d"((long long)(unsigned long long)sizeof(*pkt))
                     : "memory");
    return rv;
}
static void user32_dispatch_one_inbound_send(const struct DuetGuiSendPacket* disp)
{
    HANDLE target = (HANDLE)disp->hwnd;
    WNDPROC proc = user32_wndproc_for_window(target);
    LRESULT res = proc ? proc(target, disp->message, (WPARAM)disp->wparam, (LPARAM)disp->lparam) : 0;
    struct DuetGuiSendPacket rep;
    user32_gui_send_zero_pkt(&rep);
    rep.cookie = disp->cookie;
    rep.reply_value = (unsigned long long)res;
    (void)user32_gui_send_syscall(DUET_GUI_SEND_OP_REPLY, &rep);
}
static void user32_dispatch_inbound_sends(void)
{
    for (unsigned int i = 0; i < 16u; ++i)
    {
        struct DuetGuiSendPacket pkt;
        user32_gui_send_zero_pkt(&pkt);
        long long rv = user32_gui_send_syscall(DUET_GUI_SEND_OP_PUMP_INBOUND, &pkt);
        if (rv != DUET_GUI_SEND_STATUS_DISPATCH || pkt.status != DUET_GUI_SEND_STATUS_DISPATCH)
            break;
        user32_dispatch_one_inbound_send(&pkt);
    }
}
static int user32_send_core_timeout(HANDLE h, UINT msg, WPARAM w, LPARAM l, UINT timeout_ms, LRESULT* out_result)
{
    if (out_result)
        *out_result = 0;
    if (!h)
        return 0;
    /* In-process synthetic child controls live in user32's local table
     * rather than the kernel compositor and stay direct on the caller. */
    if (user32_child_slot(h) >= 0)
    {
        WNDPROC proc = user32_wndproc_for_window(h);
        if (!proc)
            return 0;
        LRESULT res = proc(h, msg, w, l);
        if (out_result)
            *out_result = res;
        return 1;
    }

    struct DuetGuiSendPacket pkt;
    user32_gui_send_zero_pkt(&pkt);
    pkt.hwnd = (unsigned long long)h;
    pkt.wparam = (unsigned long long)w;
    pkt.lparam = (unsigned long long)l;
    pkt.message = msg;
    pkt.timeout_ms = timeout_ms;

    long long rv = user32_gui_send_syscall(DUET_GUI_SEND_OP_BEGIN, &pkt);
    if (rv == DUET_GUI_SEND_STATUS_SAME_TASK_DIRECT)
    {
        WNDPROC proc = user32_wndproc_for_window(h);
        if (!proc)
            return 0;
        LRESULT res = proc(h, msg, w, l);
        if (out_result)
            *out_result = res;
        return 1;
    }
    if (rv != DUET_GUI_SEND_STATUS_QUEUED || pkt.cookie == 0)
        return 0;

    unsigned long long call_cookie = pkt.cookie;
    for (;;)
    {
        struct DuetGuiSendPacket wait_pkt;
        user32_gui_send_zero_pkt(&wait_pkt);
        wait_pkt.cookie = call_cookie;
        long long wrv = user32_gui_send_syscall(DUET_GUI_SEND_OP_WAIT_OR_PUMP, &wait_pkt);
        if (wrv == DUET_GUI_SEND_STATUS_DISPATCH && wait_pkt.status == DUET_GUI_SEND_STATUS_DISPATCH)
        {
            user32_dispatch_one_inbound_send(&wait_pkt);
            continue;
        }
        if (wrv == DUET_GUI_SEND_STATUS_COMPLETED && wait_pkt.status == DUET_GUI_SEND_STATUS_COMPLETED)
        {
            if (out_result)
                *out_result = (LRESULT)wait_pkt.reply_value;
            return 1;
        }
        return 0;
    }
}
static LRESULT user32_send_core(HANDLE h, UINT msg, WPARAM w, LPARAM l)
{
    LRESULT res = 0;
    (void)user32_send_core_timeout(h, msg, w, l, 0u, &res);
    return res;
}
__declspec(dllexport) LRESULT SendMessageA(HANDLE h, UINT msg, WPARAM w, LPARAM l)
{
    if (msg == 0x0401u /* SB_SETTEXTA */ && l != 0)
    {
        int cslot = user32_child_slot(h);
        if (cslot >= 0 && s_child_ctrls[cslot].kind == USER32_CHILD_KIND_STATUSBAR)
        {
            user32_strcpy_ascii(s_child_ctrls[cslot].text, (unsigned)sizeof(s_child_ctrls[cslot].text),
                                (const char*)(unsigned long long)l);
            return 1;
        }
    }
    return user32_send_core(h, msg, w, l);
}
__declspec(dllexport) BOOL SetWindowTextW(HANDLE h, const wchar_t16* text);
__declspec(dllexport) DWORD GetWindowThreadProcessId(HANDLE hwnd, DWORD* pid);

__declspec(dllexport) LRESULT SendMessageW(HANDLE h, UINT msg, WPARAM w, LPARAM l)
{
    if (msg == 0x040Bu /* SB_SETTEXTW */ && l != 0)
    {
        int cslot = user32_child_slot(h);
        if (cslot >= 0 && s_child_ctrls[cslot].kind == USER32_CHILD_KIND_STATUSBAR)
        {
            win32_w_to_ascii((const wchar_t16*)(unsigned long long)l, s_child_ctrls[cslot].text,
                             (unsigned)sizeof(s_child_ctrls[cslot].text));
            return 1;
        }
    }
    if (msg == 0x000Cu /* WM_SETTEXT */ && l != 0)
    {
        const wchar_t16* ws = (const wchar_t16*)(unsigned long long)l;
        int cslot = user32_child_slot(h);
        if (cslot >= 0)
        {
            char ascii[512];
            int i = 0;
            for (; i < 511 && ws[i] != 0; ++i)
                ascii[i] = (ws[i] <= 0x7Fu) ? (char)ws[i] : '?';
            ascii[i] = '\0';
            user32_strcpy_ascii(s_child_ctrls[cslot].text, (unsigned)sizeof(s_child_ctrls[cslot].text), ascii);
            return user32_send_core(h, msg, w, (LPARAM)(unsigned long long)ascii);
        }
        /* Top-level window: never pass a caller-stack ASCII buffer through
         * cross-thread SYS_WIN_SEND_MSG (timeout UAR). Confirm same-thread
         * ownership for direct stack dispatch; cross-thread WM_SETTEXT routes
         * through SetWindowTextW (SYS_WIN_SET_TEXT) which copies into kernel
         * storage synchronously. */
        const DWORD owner_tid = GetWindowThreadProcessId(h, (DWORD*)0);
        const DWORD cur_tid = user32_current_tid();
        if (owner_tid == 0u || cur_tid == 0u)
            return 0;
        if (owner_tid == cur_tid)
        {
            char ascii[512];
            int i = 0;
            for (; i < 511 && ws[i] != 0; ++i)
                ascii[i] = (ws[i] <= 0x7Fu) ? (char)ws[i] : '?';
            ascii[i] = '\0';
            WNDPROC proc = user32_wndproc_for_window(h);
            return proc ? proc(h, msg, w, (LPARAM)(unsigned long long)ascii) : 0;
        }
        return SetWindowTextW(h, ws) ? 1 : 0;
    }
    return user32_send_core(h, msg, w, l);
}
/* SendNotifyMessage is Win32's "async to other threads but sync
 * to self" API. v1 collapses to synchronous send. */
__declspec(dllexport) BOOL SendNotifyMessageA(HANDLE h, UINT msg, WPARAM w, LPARAM l)
{
    (void)user32_send_core(h, msg, w, l);
    return 1;
}
__declspec(dllexport) BOOL SendNotifyMessageW(HANDLE h, UINT msg, WPARAM w, LPARAM l)
{
    (void)user32_send_core(h, msg, w, l);
    return 1;
}

/* --- Window creation / destruction --- */

__declspec(dllexport) int GetSystemMetrics(int index);

/* Shared core for A and W variants. `title` is an ASCII pointer
 * (caller-owned, NUL-terminated); width/height are clamped against
 * the active screen dimensions so landscape requests > fb_w (e.g.
 * 1280x720 on a 1024x768 framebuffer) fit cleanly instead of falling
 * back to the kernel's fb_w/3 default. Returns a generation-tagged
 * compositor handle (or 0). */
static HANDLE win32_create_window_core(int x, int y, int w, int h, const char* title)
{
    int scr_w = GetSystemMetrics(0 /* SM_CXSCREEN */);
    int scr_h = GetSystemMetrics(1 /* SM_CYSCREEN */);
    if (scr_w <= 0)
        scr_w = 1024;
    if (scr_h <= 0)
        scr_h = 768;
    const int cw_default = (int)0x80000000u;
    if (w == cw_default || (w > scr_w && w <= 8192))
        w = (scr_w > 64) ? (scr_w - 64) : scr_w;
    if (h == cw_default || (h > scr_h && h <= 8192))
        h = (scr_h > 64) ? (scr_h - 64) : scr_h;
    if (x == cw_default)
        x = (w > 0 && w < scr_w) ? ((scr_w - w) / 2) : 32;
    if (y == cw_default)
        y = 24;
    if (w > 0 && w <= scr_w && x >= 0 && x + w > scr_w)
        x = (scr_w - w) / 2;
    if (h > 0 && h <= scr_h && y >= 0 && y + h > scr_h)
        y = (scr_h > h + 24) ? 24 : 0;

    long long lx = (unsigned int)x;
    long long ly = (unsigned int)y;
    long long lw = (unsigned int)w;
    long long lh = (unsigned int)h;
    long long lt = (long long)(unsigned long long)title;

    register long long r10_h asm("r10") = lh;
    register long long r8_t asm("r8") = lt;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_CREATE), "D"(lx), "S"(ly), "d"(lw), "r"(r10_h), "r"(r8_t)
                     : "memory");
    return (HANDLE)(unsigned long long)rv;
}

#define USER32_WIN_CLASS_CAP 64

struct user32_win_class_rec
{
    HANDLE hwnd;
    char name[32];
};
static struct user32_win_class_rec s_win_classes[USER32_WIN_CLASS_CAP];

static void user32_win_class_record(HANDLE hwnd, const char* name)
{
    if (!hwnd || !name || !name[0])
        return;
    int empty = -1;
    for (int i = 0; i < USER32_WIN_CLASS_CAP; ++i)
    {
        if (s_win_classes[i].hwnd == hwnd)
        {
            user32_strcpy_ascii(s_win_classes[i].name, (unsigned)sizeof(s_win_classes[i].name), name);
            return;
        }
        if (empty < 0 && !s_win_classes[i].hwnd)
            empty = i;
    }
    if (empty >= 0)
    {
        s_win_classes[empty].hwnd = hwnd;
        user32_strcpy_ascii(s_win_classes[empty].name, (unsigned)sizeof(s_win_classes[empty].name), name);
    }
}

/* Install the registered class's WNDPROC into the freshly-
 * created window's GWLP_WNDPROC slot so DispatchMessage can
 * recover it. No-op if the class has no registered proc. */
static void user32_install_wndproc(HANDLE hwnd, const char* class_name)
{
    if (!hwnd || !class_name)
        return;
    user32_win_class_record(hwnd, class_name);
    WNDPROC proc = user32_class_lookup(class_name);
    if (!proc)
        return;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_SET_LONG), "D"((long long)(unsigned long long)hwnd),
                       "S"((long long)GWLP_WNDPROC), "d"((long long)(unsigned long long)proc)
                     : "memory");
    (void)rv;
}

/* Forward decls so user32_install_create_state and ShowWindow can use them
 * before the full definitions appear below. */
__declspec(dllexport) long long GetWindowLongPtrA(HANDLE h, int index);
__declspec(dllexport) long long SetWindowLongPtrA(HANDLE h, int index, long long value);
__declspec(dllexport) HANDLE SetParent(HANDLE child, HANDLE parent);

/* Capture the style + ex-style + parent into the kernel's
 * per-window long slots right after create. */
static void user32_install_create_state(HANDLE hwnd, DWORD style, DWORD ex, HANDLE parent)
{
    if (!hwnd)
        return;
    /* SetWindowLongPtr with the Win32 -16 / -20 indices remaps
     * to our slot 2/3. */
    SetWindowLongPtrA(hwnd, -16 /* GWL_STYLE */, (long long)(unsigned)style);
    SetWindowLongPtrA(hwnd, -20 /* GWL_EXSTYLE */, (long long)(unsigned)ex);
    if (parent)
    {
        (void)SetParent(hwnd, parent);
    }
    /* Kernel DoWinCreate starts compositor windows visible by default;
     * hide immediately when WS_VISIBLE was omitted so helper windows
     * (e.g. SDLHelperWindowInputMsgWindow) never cover main viewports. */
    if ((style & 0x10000000u /* WS_VISIBLE */) == 0)
    {
        long long discard;
        __asm__ volatile("int $0x80"
                         : "=a"(discard)
                         : "a"((long long)SYS_WIN_SHOW), "D"((long long)(unsigned long long)hwnd), "S"(0LL)
                         : "memory");
        (void)discard;
    }
}

static BOOL user32_dispatch_create(HANDLE hwnd, const char* class_a, DWORD ex, const void* name_ptr,
                                   const void* class_ptr, DWORD style, int x, int y, int w, int h, HANDLE parent,
                                   HANDLE menu, HANDLE hInst, void* param)
{
    WNDPROC proc = class_a ? user32_class_lookup(class_a) : (WNDPROC)0;
    if (!proc)
        return 1;
    struct user32_createstruct cs;
    cs.lpCreateParams = param;
    cs.hInstance = hInst;
    cs.hMenu = menu;
    cs.hwndParent = parent;
    cs.cy = h;
    cs.cx = w;
    cs.y = y;
    cs.x = x;
    cs.style = (int)style;
    cs._pad0 = 0;
    cs.lpszName = name_ptr;
    cs.lpszClass = class_ptr;
    cs.dwExStyle = ex;
    cs._pad1 = 0;
    (void)proc(hwnd, 0x0081u /* WM_NCCREATE */, 0, (LPARAM)(unsigned long long)&cs);
    LRESULT r = proc(hwnd, 0x0001u /* WM_CREATE */, 0, (LPARAM)(unsigned long long)&cs);
    if ((long long)r == -1LL)
        return 0;
    return 1;
}

__declspec(dllexport) HANDLE CreateWindowExA(DWORD ex, const char* cls, const char* name, DWORD style, int x, int y,
                                             int w, int h, HANDLE parent, HANDLE menu, HANDLE hInst, void* param)
{
    const char* cls_name = user32_resolve_class_a(cls);
    if ((style & 0x40000000u /* WS_CHILD */) != 0 && parent != (HANDLE)0)
        return user32_child_create(ex, cls_name, name, style, x, y, w, h, parent, menu, hInst, name, cls, param);
    HANDLE hwnd = win32_create_window_core(x, y, w, h, name);
    if (!hwnd)
        return (HANDLE)0;
    user32_install_wndproc(hwnd, cls_name);
    user32_install_create_state(hwnd, style, ex, parent);
    if (!user32_dispatch_create(hwnd, cls_name, ex, name, cls, style, x, y, w, h, parent, menu, hInst, param))
    {
        DestroyWindow(hwnd);
        return (HANDLE)0;
    }
    return hwnd;
}

__declspec(dllexport) HANDLE CreateWindowExW(DWORD ex, const wchar_t16* cls, const wchar_t16* name, DWORD style, int x,
                                             int y, int w, int h, HANDLE parent, HANDLE menu, HANDLE hInst, void* param)
{
    char title[WIN_TITLE_MAX];
    char class_a[WIN_TITLE_MAX];
    win32_w_to_ascii(name, title, WIN_TITLE_MAX);
    user32_resolve_class_w(cls, class_a, WIN_TITLE_MAX);
    if ((style & 0x40000000u /* WS_CHILD */) != 0 && parent != (HANDLE)0)
        return user32_child_create(ex, class_a, title, style, x, y, w, h, parent, menu, hInst, name, cls, param);
    HANDLE hwnd = win32_create_window_core(x, y, w, h, title);
    if (!hwnd)
        return (HANDLE)0;
    user32_install_wndproc(hwnd, class_a);
    user32_install_create_state(hwnd, style, ex, parent);
    if (!user32_dispatch_create(hwnd, class_a, ex, name, cls, style, x, y, w, h, parent, menu, hInst, param))
    {
        DestroyWindow(hwnd);
        return (HANDLE)0;
    }
    return hwnd;
}

static HANDLE s_destroying_window;
static BOOL user32_destroy_child_ctrl(HANDLE h, int cslot);

__declspec(dllexport) BOOL DestroyWindow(HANDLE h)
{
    if (!h || s_destroying_window == h)
        return 0;

    int cslot = user32_child_slot(h);
    if (cslot >= 0)
        return user32_destroy_child_ctrl(h, cslot);

    if (!IsWindow(h))
        return 0;

    HANDLE previous_destroy = s_destroying_window;
    s_destroying_window = h;
    user32_children_destroy_for_parent(h);
    WNDPROC proc = user32_wndproc_for_window(h);
    if (proc)
        (void)proc(h, WM_DESTROY, 0, 0);

    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_DESTROY), "D"((long long)(unsigned long long)h)
                     : "memory");
    if (rv && proc)
        (void)proc(h, WM_NCDESTROY, 0, 0);
    s_destroying_window = previous_destroy;
    return rv ? 1 : 0;
}

__declspec(dllexport) BOOL ShowWindow(HANDLE h, int cmd)
{
    int cslot = user32_child_slot(h);
    if (cslot >= 0)
    {
        int prev = s_child_ctrls[cslot].visible;
        if (cmd == 0)
            user32_child_focus_forget(h);
        s_child_ctrls[cslot].visible = (cmd != 0) ? 1 : 0;
        if (cmd != 0)
            s_child_ctrls[cslot].style |= 0x10000000u /* WS_VISIBLE */;
        else
            s_child_ctrls[cslot].style &= ~0x10000000u /* WS_VISIBLE */;
        return prev;
    }
    if (!h || !IsWindow(h))
        return 0;
    long long style = GetWindowLongPtrA(h, -16 /* GWL_STYLE */);
    int prev = ((style & 0x10000000LL /* WS_VISIBLE */) != 0) ? 1 : 0;
    long long next_style = (cmd != 0) ? (style | 0x10000000LL) : (style & ~0x10000000LL);
    if (next_style != style)
        (void)SetWindowLongPtrA(h, -16 /* GWL_STYLE */, next_style);
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)SYS_WIN_SHOW), "D"((long long)(unsigned long long)h), "S"((long long)cmd)
                     : "memory");
    (void)discard;
    if (cmd != 0 && user32_has_visible_children(h))
        user32_paint_window_chrome(h, 1);
    return prev;
}

static BOOL user32_destroy_child_ctrl(HANDLE h, int cslot)
{
    HANDLE previous_destroy = s_destroying_window;
    s_destroying_window = h;
    WNDPROC proc = s_child_ctrls[cslot].wndproc;
    if (proc)
        (void)proc(h, WM_DESTROY, 0, 0);
    user32_child_focus_forget(h);
    s_child_ctrls[cslot].in_use = 0;
    if (proc)
        (void)proc(h, WM_NCDESTROY, 0, 0);
    s_destroying_window = previous_destroy;
    return 1;
}

__declspec(dllexport) BOOL UpdateWindow(HANDLE h)
{
    /* No-op beyond InvalidateRect: the kernel's paint drain
     * runs right after Invalidate, so by the time the pump
     * returns, WM_PAINT is already queued. */
    (void)h;
    return 1;
}
__declspec(dllexport) BOOL InvalidateRect(HANDLE h, const void* r, BOOL erase)
{
    (void)r; /* whole-client dirty only in v1 */
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_INVALIDATE), "D"((long long)(unsigned long long)h), "S"((long long)erase)
                     : "memory");
    return rv ? 1 : 0;
}
__declspec(dllexport) BOOL ValidateRect(HANDLE h, const void* r)
{
    (void)r;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_VALIDATE), "D"((long long)(unsigned long long)h)
                     : "memory");
    return rv ? 1 : 0;
}

/* BeginPaint / EndPaint — PAINTSTRUCT = { HDC hdc; BOOL fErase;
 * RECT rcPaint; BOOL fRestore; BOOL fIncUpdate; BYTE rgbReserved[32]; }
 * sizeof ~= 72 on x64. We only write the first three fields; the
 * rest is left untouched (typical callers don't inspect them). */
typedef struct
{
    HANDLE hdc;
    BOOL fErase;
    int left, top, right, bottom;
    BOOL fRestore;
    BOOL fIncUpdate;
    unsigned char rgbReserved[32];
} PAINTSTRUCT;

__declspec(dllexport) HANDLE BeginPaint(HANDLE hwnd, void* ps)
{
    /* GetDC gives an HDC tagged with the HWND, so a subsequent
     * FillRect/TextOut dispatches correctly. BeginPaint is
     * expected to return the HDC; cache in the PAINTSTRUCT so
     * EndPaint can release. */
    /* Encode HDC_TAG same way gdi32 does; user32 doesn't have
     * gdi32 symbols, but the encoding is stable ABI. */
    const unsigned long long GDI_TAG = 0xDC00000000ULL;
    HANDLE hdc = (HANDLE)((unsigned long long)hwnd | GDI_TAG);
    if (ps)
    {
        PAINTSTRUCT* p = (PAINTSTRUCT*)ps;
        p->hdc = hdc;
        p->fErase = 1;
        /* Invalid rect = whole client in v1. Fill with a best-
         * effort client rect from SYS_WIN_GET_RECT. */
        int rect[4] = {0, 0, 0, 0};
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)SYS_WIN_GET_RECT), "D"((long long)(unsigned long long)hwnd),
                           "S"((long long)1 /* client */), "d"((long long)(unsigned long long)rect)
                         : "memory");
        (void)rv;
        p->left = rect[0];
        p->top = rect[1];
        p->right = rect[2];
        p->bottom = rect[3];
        p->fRestore = 0;
        p->fIncUpdate = 0;
    }
    /* The kernel drops the last frame's drawing and the dirty bit: the whole
     * client is repainted now. Without the drop every paint piles up until
     * the window's blit pool is full and further blits vanish. It fills a
     * PAINTSTRUCT of its own (72 bytes), which only estimates the client
     * rect, so ours above stays. Child controls are not kernel windows. */
    unsigned long long kernel_ps[9];
    long long begun;
    __asm__ volatile("int $0x80"
                     : "=a"(begun)
                     : "a"((long long)SYS_WIN_BEGIN_PAINT), "D"((long long)(unsigned long long)hwnd),
                       "S"((long long)(unsigned long long)kernel_ps)
                     : "memory");
    if (!begun)
        ValidateRect(hwnd, 0);
    return hdc;
}
__declspec(dllexport) BOOL EndPaint(HANDLE hwnd, const void* ps)
{
    (void)ps;
    if (hwnd && user32_child_slot(hwnd) < 0 && user32_has_visible_children(hwnd))
        user32_paint_window_chrome(hwnd, 0);
    return 1;
}
/* SYS_WIN_MOVE flags. Match the kernel-side enum used by
 * DoWinMove. Bit 0 = nomove, bit 1 = nosize. */
#define WIN_MOVE_NOMOVE 0x1
#define WIN_MOVE_NOSIZE 0x2

static BOOL user32_move_core(HANDLE h, int x, int y, int w, int ht, unsigned flags)
{
    int cslot = user32_child_slot(h);
    if (cslot >= 0)
    {
        if ((flags & WIN_MOVE_NOMOVE) == 0)
        {
            s_child_ctrls[cslot].x = x;
            s_child_ctrls[cslot].y = y;
        }
        if ((flags & WIN_MOVE_NOSIZE) == 0)
        {
            s_child_ctrls[cslot].w = w;
            s_child_ctrls[cslot].h = ht;
        }
        return 1;
    }
    register long long r10_w asm("r10") = (long long)(unsigned)w;
    register long long r8_h asm("r8") = (long long)(unsigned)ht;
    register long long r9_f asm("r9") = (long long)flags;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_MOVE), "D"((long long)(unsigned long long)h), "S"((long long)(unsigned)x),
                       "d"((long long)(unsigned)y), "r"(r10_w), "r"(r8_h), "r"(r9_f)
                     : "memory");
    return rv ? 1 : 0;
}

__declspec(dllexport) BOOL MoveWindow(HANDLE h, int x, int y, int w, int ht, BOOL repaint)
{
    (void)repaint; /* kernel always composes on success */
    return user32_move_core(h, x, y, w, ht, 0);
}

/* Common SetWindowPos flags (subset). */
#define SWP_NOSIZE 0x0001
#define SWP_NOMOVE 0x0002
#define SWP_NOACTIVATE 0x0010
#define SWP_SHOWWINDOW 0x0040
#define SWP_HIDEWINDOW 0x0080

__declspec(dllexport) BOOL SetWindowPos(HANDLE h, HANDLE after, int x, int y, int w, int ht, UINT flags)
{
    (void)after; /* z-order management beyond raise-on-show is v2 */
    unsigned k_flags = 0;
    if (flags & SWP_NOMOVE)
        k_flags |= WIN_MOVE_NOMOVE;
    if (flags & SWP_NOSIZE)
        k_flags |= WIN_MOVE_NOSIZE;
    if (!user32_move_core(h, x, y, w, ht, k_flags))
        return 0;
    if (flags & SWP_SHOWWINDOW)
        (void)ShowWindow(h, (flags & SWP_NOACTIVATE) ? 4 /* SW_SHOWNOACTIVATE */ : 5 /* SW_SHOW */);
    else if (flags & SWP_HIDEWINDOW)
        (void)ShowWindow(h, 0 /* SW_HIDE */);
    return 1;
}
static BOOL user32_getrect_core(HANDLE h, unsigned selector, void* r);

__declspec(dllexport) BOOL IsWindow(HANDLE h)
{
    /* A live generation-tagged HWND whose owner matches the caller's pid is a
     * valid window; SYS_WIN_GET_RECT succeeds iff both hold. */
    int local_rect[4];
    return user32_getrect_core(h, 0, local_rect);
}
__declspec(dllexport) HANDLE GetActiveWindow(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)SYS_WIN_GET_ACTIVE) : "memory");
    return (HANDLE)(unsigned long long)rv;
}
__declspec(dllexport) HANDLE GetForegroundWindow(void)
{
    return GetActiveWindow();
}
__declspec(dllexport) HANDLE SetActiveWindow(HANDLE h)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_SET_ACTIVE), "D"((long long)(unsigned long long)h)
                     : "memory");
    return (HANDLE)(unsigned long long)rv;
}
__declspec(dllexport) BOOL SetForegroundWindow(HANDLE h)
{
    return SetActiveWindow(h) ? 1 : 0;
}
__declspec(dllexport) HANDLE GetDesktopWindow(void)
{
    /* v1: no true desktop HWND. NULL remains the sentinel callers can pass
     * into GetClientRect to fetch the screen dimensions. */
    return (HANDLE)0;
}
static BOOL user32_getrect_core(HANDLE h, unsigned selector, void* r)
{
    if (!r)
        return 0;
    int cslot = user32_child_slot(h);
    if (cslot >= 0)
    {
        int* rect = (int*)r;
        if (selector == 1)
        {
            rect[0] = 0;
            rect[1] = 0;
            rect[2] = s_child_ctrls[cslot].w;
            rect[3] = s_child_ctrls[cslot].h;
        }
        else
        {
            rect[0] = s_child_ctrls[cslot].x;
            rect[1] = s_child_ctrls[cslot].y;
            rect[2] = s_child_ctrls[cslot].x + s_child_ctrls[cslot].w;
            rect[3] = s_child_ctrls[cslot].y + s_child_ctrls[cslot].h;
        }
        return 1;
    }
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_GET_RECT), "D"((long long)(unsigned long long)h),
                       "S"((long long)selector), "d"((long long)(unsigned long long)r)
                     : "memory");
    return rv ? 1 : 0;
}

__declspec(dllexport) BOOL GetClientRect(HANDLE h, void* r)
{
    return user32_getrect_core(h, 1, r);
}
__declspec(dllexport) BOOL GetWindowRect(HANDLE h, void* r)
{
    return user32_getrect_core(h, 0, r);
}

/* AdjustWindowRect / AdjustWindowRectEx — given a desired CLIENT
 * rect and a style mask, expand the rect so it becomes the WINDOW
 * rect (the bounds CreateWindow expects). Pure userland math
 * sourced from GetSystemMetrics so frame / caption insets stay
 * in sync with whatever the kernel composes (see DoWinGetMetric
 * in `kernel/subsystems/win32/window_syscall.cpp`). */
__declspec(dllexport) int GetSystemMetrics(int index);
#define WS_BORDER 0x00800000u
#define WS_DLGFRAME 0x00400000u
#define WS_THICKFRAME 0x00040000u
#define WS_CAPTION (WS_BORDER | WS_DLGFRAME)
#define WS_VSCROLL 0x00200000u
#define WS_HSCROLL 0x00100000u
#define WS_EX_CLIENTEDGE 0x00000200u
#define WS_EX_STATICEDGE 0x00020000u
#define WS_EX_DLGMODALFRAME 0x00000001u

/* GetSystemMetrics indices we read for frame math. */
#define SM_CXBORDER 5
#define SM_CYBORDER 6
#define SM_CYCAPTION 4
#define SM_CXFRAME 32
#define SM_CYFRAME 33
#define SM_CXVSCROLL 2
#define SM_CYHSCROLL 3
#define SM_CYMENU 15
#define SM_CXEDGE 45
#define SM_CYEDGE 46

__declspec(dllexport) BOOL AdjustWindowRectEx(void* lpRect, DWORD dwStyle, BOOL bMenu, DWORD dwExStyle)
{
    if (!lpRect)
        return 0;
    int* r = (int*)lpRect;
    int border_x = GetSystemMetrics(SM_CXBORDER);
    int border_y = GetSystemMetrics(SM_CYBORDER);
    if (border_x <= 0)
        border_x = 1;
    if (border_y <= 0)
        border_y = 1;
    int left_in = border_x;
    int top_in = border_y;
    int right_in = border_x;
    int bot_in = border_y;
    if ((dwStyle & WS_THICKFRAME) != 0)
    {
        int fx = GetSystemMetrics(SM_CXFRAME);
        int fy = GetSystemMetrics(SM_CYFRAME);
        if (fx <= 0)
            fx = 2;
        if (fy <= 0)
            fy = 2;
        left_in += fx;
        right_in += fx;
        top_in += fy;
        bot_in += fy;
    }
    else if ((dwStyle & WS_DLGFRAME) != 0)
    {
        left_in += border_x;
        right_in += border_x;
        top_in += border_y;
        bot_in += border_y;
    }
    if ((dwStyle & WS_CAPTION) == WS_CAPTION)
    {
        int cap = GetSystemMetrics(SM_CYCAPTION);
        if (cap <= 0)
            cap = 22;
        top_in += cap;
    }
    if (bMenu)
    {
        int menu = GetSystemMetrics(SM_CYMENU);
        if (menu <= 0)
            menu = 19;
        top_in += menu;
    }
    if ((dwStyle & WS_VSCROLL) != 0)
    {
        int sb = GetSystemMetrics(SM_CXVSCROLL);
        if (sb <= 0)
            sb = 16;
        right_in += sb;
    }
    if ((dwStyle & WS_HSCROLL) != 0)
    {
        int sb = GetSystemMetrics(SM_CYHSCROLL);
        if (sb <= 0)
            sb = 16;
        bot_in += sb;
    }
    if ((dwExStyle & WS_EX_CLIENTEDGE) != 0 || (dwExStyle & WS_EX_STATICEDGE) != 0)
    {
        int ex = GetSystemMetrics(SM_CXEDGE);
        int ey = GetSystemMetrics(SM_CYEDGE);
        if (ex <= 0)
            ex = 2;
        if (ey <= 0)
            ey = 2;
        left_in += ex;
        right_in += ex;
        top_in += ey;
        bot_in += ey;
    }
    if ((dwExStyle & WS_EX_DLGMODALFRAME) != 0)
    {
        left_in += border_x + 2;
        right_in += border_x + 2;
        top_in += border_y + 2;
        bot_in += border_y + 2;
    }
    r[0] -= left_in;
    r[1] -= top_in;
    r[2] += right_in;
    r[3] += bot_in;
    return 1;
}

__declspec(dllexport) BOOL AdjustWindowRect(void* lpRect, DWORD dwStyle, BOOL bMenu)
{
    return AdjustWindowRectEx(lpRect, dwStyle, bMenu, 0);
}

/* Win10+ DPI-aware variant; we don't track per-window DPI yet so
 * dpi is ignored and behaviour matches the non-DPI form. */
__declspec(dllexport) BOOL AdjustWindowRectExForDpi(void* lpRect, DWORD dwStyle, BOOL bMenu, DWORD dwExStyle, UINT dpi)
{
    (void)dpi;
    return AdjustWindowRectEx(lpRect, dwStyle, bMenu, dwExStyle);
}

__declspec(dllexport) BOOL SetWindowTextA(HANDLE h, const char* text)
{
    int cslot = user32_child_slot(h);
    if (cslot >= 0)
    {
        unsigned i = 0;
        if (text)
        {
            while (text[i] != '\0' && i + 1 < sizeof(s_child_ctrls[cslot].text))
            {
                s_child_ctrls[cslot].text[i] = text[i];
                ++i;
            }
        }
        s_child_ctrls[cslot].text[i] = '\0';
        return 1;
    }
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_SET_TEXT), "D"((long long)(unsigned long long)h),
                       "S"((long long)(unsigned long long)text)
                     : "memory");
    return rv ? 1 : 0;
}
__declspec(dllexport) BOOL SetWindowTextW(HANDLE h, const wchar_t16* text)
{
    char ascii[WIN_TITLE_MAX];
    win32_w_to_ascii(text, ascii, WIN_TITLE_MAX);
    return SetWindowTextA(h, ascii);
}

/* Title of a top-level window: the compositor's copy, read with
 * SYS_WIN32_EXT_OP op 5 (rsi = HWND, rdx = buffer, r10 = capacity;
 * rax = length or -1). `out` holds WIN_TITLE_MAX bytes and is always
 * NUL-terminated; returns the length (0 for a window the kernel will
 * not answer for). */
static int user32_window_title(HANDLE h, char* out)
{
    long long rv = -1;
    out[0] = '\0';
    if (h)
    {
        register long long r10 __asm__("r10") = (long long)WIN_TITLE_MAX;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)240 /* SYS_WIN32_EXT_OP */), "D"((long long)5 /* WinGetText */),
                           "S"((long long)(unsigned long long)h), "d"((long long)(unsigned long long)out), "r"(r10)
                         : "memory");
    }
    if (rv < 0)
    {
        out[0] = '\0';
        return 0;
    }
    if (rv >= WIN_TITLE_MAX)
        rv = WIN_TITLE_MAX - 1;
    out[rv] = '\0';
    return (int)rv;
}

__declspec(dllexport) int GetWindowTextA(HANDLE h, char* buf, int len)
{
    int cslot = user32_child_slot(h);
    if (cslot >= 0)
    {
        if (!buf || len <= 0)
            return 0;
        int i = 0;
        while (s_child_ctrls[cslot].text[i] != '\0' && i < len - 1)
        {
            buf[i] = s_child_ctrls[cslot].text[i];
            ++i;
        }
        buf[i] = '\0';
        return i;
    }
    if (!buf || len <= 0)
        return 0;
    {
        /* Top-level window: the compositor's title. */
        char flat[WIN_TITLE_MAX];
        const int n = user32_window_title(h, flat);
        int i = 0;
        for (; i < n && i < len - 1; ++i)
            buf[i] = flat[i];
        buf[i] = '\0';
        return i;
    }
}
__declspec(dllexport) int GetWindowTextW(HANDLE h, wchar_t16* buf, int len)
{
    int cslot = user32_child_slot(h);
    if (cslot >= 0)
    {
        if (!buf || len <= 0)
            return 0;
        int i = 0;
        while (s_child_ctrls[cslot].text[i] != '\0' && i < len - 1)
        {
            buf[i] = (wchar_t16)(unsigned char)s_child_ctrls[cslot].text[i];
            ++i;
        }
        buf[i] = 0;
        return i;
    }
    if (!buf || len <= 0)
        return 0;
    {
        char flat[WIN_TITLE_MAX];
        const int n = user32_window_title(h, flat);
        int i = 0;
        for (; i < n && i < len - 1; ++i)
            buf[i] = (wchar_t16)(unsigned char)flat[i];
        buf[i] = 0;
        return i;
    }
}
__declspec(dllexport) HANDLE GetProcessWindowStation(void)
{
    return (HANDLE)0;
}

/* --- Class registration --- */
typedef unsigned short ATOM;

/* WNDCLASSA layout: {
 *   UINT style; WNDPROC lpfnWndProc; int cbClsExtra; int cbWndExtra;
 *   HINSTANCE hInstance; HICON hIcon; HCURSOR hCursor;
 *   HBRUSH hbrBackground; LPCSTR lpszMenuName; LPCSTR lpszClassName; }
 * Total sizeof = 40 on MSVC x64 (4 + 8 + 4 + 4 + 8 + 8 + 8 + 8 + 8 + 8 = 68, rounded).
 * WNDCLASSEXA has cbSize prepended + hIconSm appended. */
struct user32_wndclass_a
{
    UINT style;
    WNDPROC lpfnWndProc;
    int cbClsExtra;
    int cbWndExtra;
    HANDLE hInstance;
    HANDLE hIcon;
    HANDLE hCursor;
    HANDLE hbrBackground;
    const char* lpszMenuName;
    const char* lpszClassName;
};
struct user32_wndclassex_a
{
    UINT cbSize;
    UINT style;
    WNDPROC lpfnWndProc;
    int cbClsExtra;
    int cbWndExtra;
    HANDLE hInstance;
    HANDLE hIcon;
    HANDLE hCursor;
    HANDLE hbrBackground;
    const char* lpszMenuName;
    const char* lpszClassName;
    HANDLE hIconSm;
};

__declspec(dllexport) ATOM RegisterClassA(const void* wc)
{
    if (!wc)
        return 0;
    const struct user32_wndclass_a* c = (const struct user32_wndclass_a*)wc;
    if (!c->lpszClassName || user32_is_intatom(c->lpszClassName))
        return 0;
    return (ATOM)user32_class_register(c->lpszClassName, c->lpfnWndProc);
}
__declspec(dllexport) ATOM RegisterClassW(const void* wc)
{
    /* WNDCLASSW shares lpfnWndProc / lpszClassName slots with
     * WNDCLASSA in the v0 bridge struct — only the W variant
     * stores lpszClassName as a wchar_t16*. Flatten the wide
     * name with a low-byte strip so the registration's stored
     * name matches what GetClassInfoW(L"...") + UnregisterClassW
     * will look for later. Falls back to a synthetic procName-
     * derived label only if the caller passed a NULL or empty
     * wide name (matches Win32 behaviour: registering with no
     * name is technically allowed, the class becomes anonymous-
     * by-atom). */
    if (!wc)
        return 0;
    const struct user32_wndclass_a* c = (const struct user32_wndclass_a*)wc;
    if (user32_is_intatom(c->lpszClassName))
        return 0;
    char flat[64];
    int fi = 0;
    if (c->lpszClassName != 0)
    {
        const wchar_t16* w = (const wchar_t16*)c->lpszClassName;
        while (fi < (int)sizeof(flat) - 1 && w[fi] != 0)
        {
            flat[fi] = (char)(w[fi] & 0xFF);
            ++fi;
        }
    }
    flat[fi] = '\0';
    if (fi == 0)
    {
        /* No name — fall back to a procName-derived synthetic so
         * different anonymous classes stay distinct. */
        flat[0] = 'W';
        flat[1] = '-';
        unsigned long long v = (unsigned long long)c->lpfnWndProc;
        for (int i = 0; i < 13; ++i)
        {
            flat[2 + i] = (char)('a' + ((v >> (i * 4)) & 0xF));
        }
        flat[15] = '\0';
    }
    return (ATOM)user32_class_register(flat, c->lpfnWndProc);
}
__declspec(dllexport) ATOM RegisterClassExA(const void* wcex)
{
    if (!wcex)
        return 0;
    const struct user32_wndclassex_a* c = (const struct user32_wndclassex_a*)wcex;
    if (!c->lpszClassName || user32_is_intatom(c->lpszClassName))
        return 0;
    return (ATOM)user32_class_register(c->lpszClassName, c->lpfnWndProc);
}
__declspec(dllexport) ATOM RegisterClassExW(const void* wcex)
{
    return RegisterClassW(wcex); /* shape identical in the v1 bridge */
}
__declspec(dllexport) BOOL UnregisterClassA(const char* name, HANDLE hInst)
{
    (void)hInst;
    if (!name)
        return 0;
    if (user32_is_intatom(name))
    {
        unsigned long long atom = (unsigned long long)name;
        if (atom >= (unsigned long long)USER32_CLASS_ATOM_BASE &&
            atom < (unsigned long long)(USER32_CLASS_ATOM_BASE + USER32_CLASS_CAP))
        {
            unsigned idx = (unsigned)(atom - (unsigned long long)USER32_CLASS_ATOM_BASE);
            if (s_classes[idx].in_use)
            {
                s_classes[idx].in_use = 0;
                s_classes[idx].wndproc = 0;
                return 1;
            }
        }
        return 0;
    }
    for (unsigned i = 0; i < USER32_CLASS_CAP; ++i)
    {
        if (s_classes[i].in_use && user32_strieq(s_classes[i].name, name, 64))
        {
            s_classes[i].in_use = 0;
            s_classes[i].wndproc = 0;
            return 1;
        }
    }
    return 0;
}
__declspec(dllexport) BOOL UnregisterClassW(const wchar_t16* name, HANDLE hInst)
{
    if (!name)
        return 0;
    if (user32_is_intatom(name))
        return UnregisterClassA((const char*)name, hInst);
    char flat[64];
    win32_w_to_ascii(name, flat, (unsigned)sizeof(flat));
    return UnregisterClassA(flat, hInst);
}

/* --- MessageBox --- */
/* Win32 MessageBox button IDs. */
#define IDOK 1
#define IDCANCEL 2
#define IDABORT 3
#define IDRETRY 4
#define IDIGNORE 5
#define IDYES 6
#define IDNO 7
/* MessageBox uType low 4 bits select the button set. */
#define MB_OK 0x0
#define MB_OKCANCEL 0x1
#define MB_ABORTRETRYIGNORE 0x2
#define MB_YESNOCANCEL 0x3
#define MB_YESNO 0x4
#define MB_RETRYCANCEL 0x5

#define WIN_MSGBOX_TEXT_MAX 256

static int win32_msgbox_core(const char* text, const char* caption)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_MSGBOX), "D"((long long)(unsigned long long)text),
                       "S"((long long)(unsigned long long)caption)
                     : "memory");
    return (int)rv;
}

#define USER32_SYS_SLEEP_MS 19
#define USER32_SYS_GDI_FILL_RECT 65
#define USER32_SYS_GDI_TEXT_OUT 66
#define USER32_RGB(r, g, b) (((unsigned)(b) << 16) | ((unsigned)(g) << 8) | (unsigned)(r))

static void user32_gdi_fill_rect(HANDLE hwnd, int x, int y, int w, int h, unsigned color)
{
    register long long r10_w __asm__("r10") = (long long)w;
    register long long r8_h __asm__("r8") = (long long)h;
    register long long r9_c __asm__("r9") = (long long)(unsigned long long)color;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)USER32_SYS_GDI_FILL_RECT), "D"((long long)(unsigned long long)hwnd),
                       "S"((long long)x), "d"((long long)y), "r"(r10_w), "r"(r8_h), "r"(r9_c)
                     : "memory");
    (void)rv;
}

static void user32_gdi_text_out(HANDLE hwnd, int x, int y, const char* text, unsigned len, unsigned color)
{
    register long long r10_t __asm__("r10") = (long long)(unsigned long long)text;
    register long long r8_l __asm__("r8") = (long long)len;
    register long long r9_c __asm__("r9") = (long long)(unsigned long long)color;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)USER32_SYS_GDI_TEXT_OUT), "D"((long long)(unsigned long long)hwnd),
                       "S"((long long)x), "d"((long long)y), "r"(r10_t), "r"(r8_l), "r"(r9_c)
                     : "memory");
    (void)rv;
}

static void user32_sleep_ms(unsigned ms)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)USER32_SYS_SLEEP_MS), "D"((long long)ms) : "memory");
    (void)rv;
}

static int user32_child_top_offset(int slot, HANDLE* out_top, int* out_ox, int* out_oy)
{
    int ox = 0;
    int oy = 0;
    HANDLE p = s_child_ctrls[slot].parent;
    for (int depth = 0; depth < 8 && p != (HANDLE)0; ++depth)
    {
        int pslot = user32_child_slot(p);
        if (pslot < 0)
        {
            *out_top = p;
            *out_ox = ox;
            *out_oy = oy;
            return 1;
        }
        if (!s_child_ctrls[pslot].visible)
            return 0;
        ox += s_child_ctrls[pslot].x;
        oy += s_child_ctrls[pslot].y;
        p = s_child_ctrls[pslot].parent;
    }
    return 0;
}

static int user32_has_visible_children(HANDLE top_hwnd)
{
    if (!top_hwnd)
        return 0;
    for (int i = 0; i < USER32_CHILD_MAX; ++i)
    {
        if (!s_child_ctrls[i].in_use || !s_child_ctrls[i].visible)
            continue;
        HANDLE top = (HANDLE)0;
        int ox = 0, oy = 0;
        if (user32_child_top_offset(i, &top, &ox, &oy) && top == top_hwnd)
            return 1;
    }
    return 0;
}

static unsigned user32_strip_mnemonic(const char* src, char* dst, unsigned cap)
{
    unsigned n = 0;
    if (!src || cap == 0)
        return 0;
    for (unsigned i = 0; src[i] != '\0' && n + 1 < cap; ++i)
    {
        if (src[i] == '&' && src[i + 1] != '\0')
        {
            if (src[i + 1] == '&')
            {
                dst[n++] = '&';
                ++i;
            }
            continue;
        }
        dst[n++] = src[i];
    }
    dst[n] = '\0';
    return n;
}

static void user32_paint_button_ctrl(HANDLE top, const struct user32_child_ctrl* c, int x, int y, int w, int h,
                                     const char* label, unsigned llen);
static void user32_paint_edit_ctrl(HANDLE top, const struct user32_child_ctrl* c, int x, int y, int w, int h);

static void user32_paint_one_child(HANDLE top_hwnd, const struct user32_child_ctrl* c, int x, int y, int cw, int ch)
{
    int w = c->w;
    int h = c->h;
    if (c->kind == USER32_CHILD_KIND_TOOLBAR)
    {
        if (w <= 0)
            w = cw;
        if (h <= 0)
            h = 28;
    }
    else if (c->kind == USER32_CHILD_KIND_STATUSBAR)
    {
        if (w <= 0)
            w = cw;
        if (h <= 0)
            h = 22;
        if (y == 0 && ch > h)
            y = ch - h;
    }
    if (w <= 0 || h <= 0)
        return;

    char clean[128];
    unsigned llen = user32_strip_mnemonic(c->text, clean, (unsigned)sizeof(clean));

    if (c->kind == USER32_CHILD_KIND_TOOLBAR)
    {
        user32_gdi_fill_rect(top_hwnd, x, y, w, h, USER32_RGB(0xE8, 0xEC, 0xF2));
        user32_gdi_fill_rect(top_hwnd, x, y + h - 1, w, 1, USER32_RGB(0xB8, 0xC0, 0xCC));
        if (llen > 0)
            user32_gdi_text_out(top_hwnd, x + 8, y + (h > 10 ? (h - 8) / 2 : 2), clean, llen,
                                USER32_RGB(0x20, 0x24, 0x2C));
    }
    else if (c->kind == USER32_CHILD_KIND_STATUSBAR)
    {
        user32_gdi_fill_rect(top_hwnd, x, y, w, h, USER32_RGB(0xE6, 0xEA, 0xF0));
        user32_gdi_fill_rect(top_hwnd, x, y, w, 1, USER32_RGB(0xB8, 0xC0, 0xCC));
        const char* st = (llen > 0) ? clean : "Ready";
        unsigned slen = (llen > 0) ? llen : 5u;
        user32_gdi_text_out(top_hwnd, x + 8, y + (h > 10 ? (h - 8) / 2 : 2), st, slen, USER32_RGB(0x24, 0x28, 0x32));
    }
    else if (c->kind == USER32_CHILD_KIND_LISTVIEW)
    {
        user32_gdi_fill_rect(top_hwnd, x, y, w, h, USER32_RGB(0x90, 0x98, 0xA8));
        if (w > 2 && h > 2)
            user32_gdi_fill_rect(top_hwnd, x + 1, y + 1, w - 2, h - 2, USER32_RGB(0xFF, 0xFF, 0xFF));
        if (w > 40 && h > 28)
        {
            user32_gdi_fill_rect(top_hwnd, x + 1, y + 1, w - 2, 20, USER32_RGB(0xEE, 0xF1, 0xF6));
            user32_gdi_fill_rect(top_hwnd, x + 1, y + 21, w - 2, 1, USER32_RGB(0xCC, 0xD2, 0xDC));
            user32_gdi_text_out(top_hwnd, x + 8, y + 7, "Name", 4, USER32_RGB(0x28, 0x2E, 0x3A));
            if (w > 220)
                user32_gdi_text_out(top_hwnd, x + (w / 2), y + 7, "Size", 4, USER32_RGB(0x28, 0x2E, 0x3A));
        }
        if (llen > 0 && h > 36)
            user32_gdi_text_out(top_hwnd, x + 8, y + 28, clean, llen, USER32_RGB(0x18, 0x1A, 0x20));
    }
    else if (c->kind == USER32_CHILD_KIND_COMBO)
    {
        user32_gdi_fill_rect(top_hwnd, x, y, w, h, USER32_RGB(0x88, 0x90, 0x9E));
        if (w > 2 && h > 2)
            user32_gdi_fill_rect(top_hwnd, x + 1, y + 1, w - 2, h - 2, USER32_RGB(0xFF, 0xFF, 0xFF));
        if (w > 20 && h > 4)
            user32_gdi_fill_rect(top_hwnd, x + w - 18, y + 1, 17, h - 2, USER32_RGB(0xE2, 0xE6, 0xEC));
        if (llen > 0)
            user32_gdi_text_out(top_hwnd, x + 6, y + (h > 10 ? (h - 8) / 2 : 2), clean, llen,
                                USER32_RGB(0x18, 0x1A, 0x20));
    }
    else if (c->kind == USER32_CHILD_KIND_HEADER)
    {
        user32_gdi_fill_rect(top_hwnd, x, y, w, h, USER32_RGB(0xEE, 0xF1, 0xF6));
        user32_gdi_fill_rect(top_hwnd, x, y + h - 1, w, 1, USER32_RGB(0xCC, 0xD2, 0xDC));
    }
    else if (c->kind == USER32_CHILD_KIND_BUTTON)
    {
        /* Push button / check box / radio button / group box, with the
         * focus cue, default-button border and check state. */
        user32_paint_button_ctrl(top_hwnd, c, x, y, w, h, clean, llen);
    }
    else if (c->kind == USER32_CHILD_KIND_EDIT)
    {
        user32_paint_edit_ctrl(top_hwnd, c, x, y, w, h);
    }
    else if (c->kind == USER32_CHILD_KIND_PROGRESS)
    {
        user32_gdi_fill_rect(top_hwnd, x, y, w, h, USER32_RGB(0xD8, 0xDC, 0xE2));
        if (w > 8 && h > 4)
            user32_gdi_fill_rect(top_hwnd, x + 2, y + 2, w / 3, h - 4, USER32_RGB(0x20, 0x56, 0xC8));
    }
    else if (c->kind == USER32_CHILD_KIND_STATIC)
    {
        if (llen > 0)
            user32_gdi_text_out(top_hwnd, x, y + 2, clean, llen, USER32_RGB(0x18, 0x1A, 0x20));
    }
    else
    {
        if (w > 4 && h > 4 &&
            ((c->style & 0x00800000u /* WS_BORDER */) != 0 || (c->exstyle & 0x00000200u /* WS_EX_CLIENTEDGE */) != 0))
        {
            user32_gdi_fill_rect(top_hwnd, x, y, w, h, USER32_RGB(0xC0, 0xC8, 0xD4));
            user32_gdi_fill_rect(top_hwnd, x + 1, y + 1, w - 2, h - 2, USER32_RGB(0xF4, 0xF6, 0xF9));
        }
        if (llen > 0)
            user32_gdi_text_out(top_hwnd, x + 4, y + 4, clean, llen, USER32_RGB(0x18, 0x1A, 0x20));
    }
}

static void user32_paint_window_chrome(HANDLE top_hwnd, int fill_bg)
{
    int rect[4] = {0, 0, 0, 0};
    if (!user32_getrect_core(top_hwnd, 1, rect))
        return;
    int cw = rect[2] - rect[0];
    int ch = rect[3] - rect[1];
    if (cw <= 0 || ch <= 0)
        return;
    if (fill_bg)
        user32_gdi_fill_rect(top_hwnd, 0, 0, cw, ch, USER32_RGB(0xF0, 0xF2, 0xF5));
    /* Pass 0: container panels; Pass 1: leaf controls on top. */
    for (int pass = 0; pass < 2; ++pass)
    {
        for (int i = 0; i < USER32_CHILD_MAX; ++i)
        {
            const struct user32_child_ctrl* c = &s_child_ctrls[i];
            if (!c->in_use || !c->visible)
                continue;
            int is_container = (c->kind == USER32_CHILD_KIND_OTHER) ? 1 : 0;
            if ((pass == 0 && !is_container) || (pass == 1 && is_container))
                continue;
            HANDLE top = (HANDLE)0;
            int ox = 0, oy = 0;
            if (!user32_child_top_offset(i, &top, &ox, &oy) || top != top_hwnd)
                continue;
            user32_paint_one_child(top_hwnd, c, ox + c->x, oy + c->y, cw, ch);
        }
    }
}

struct msgbox_btn
{
    int id;
    int x;
    int y;
    int w;
    int h;
    const char* label;
};

/* One centred row near the bottom of the client area. */
static void user32_msgbox_place_buttons(struct msgbox_btn* btns, int count, int win_w, int win_h)
{
    const int bw = 84;
    const int gap = 14;
    int bx = (win_w - (count * bw + (count - 1) * gap)) / 2;
    for (int i = 0; i < count; ++i)
    {
        btns[i].x = bx;
        /* Account for the compositor's 22px title bar + border so buttons sit
         * comfortably inside the client area with bottom padding. */
        btns[i].y = win_h - 68;
        btns[i].w = bw;
        btns[i].h = 28;
        bx += bw + gap;
    }
}

static int user32_msgbox_build_buttons(UINT type, int win_w, int win_h, struct msgbox_btn btns[3])
{
    int count = 1;
    switch (type & 0xFu)
    {
    case MB_OKCANCEL:
        count = 2;
        btns[0].id = IDOK;
        btns[0].label = "OK";
        btns[1].id = IDCANCEL;
        btns[1].label = "Cancel";
        break;
    case MB_YESNO:
        count = 2;
        btns[0].id = IDYES;
        btns[0].label = "Yes";
        btns[1].id = IDNO;
        btns[1].label = "No";
        break;
    case MB_YESNOCANCEL:
        count = 3;
        btns[0].id = IDYES;
        btns[0].label = "Yes";
        btns[1].id = IDNO;
        btns[1].label = "No";
        btns[2].id = IDCANCEL;
        btns[2].label = "Cancel";
        break;
    case MB_RETRYCANCEL:
        count = 2;
        btns[0].id = IDRETRY;
        btns[0].label = "Retry";
        btns[1].id = IDCANCEL;
        btns[1].label = "Cancel";
        break;
    case MB_ABORTRETRYIGNORE:
        count = 3;
        btns[0].id = IDABORT;
        btns[0].label = "Abort";
        btns[1].id = IDRETRY;
        btns[1].label = "Retry";
        btns[2].id = IDIGNORE;
        btns[2].label = "Ignore";
        break;
    case MB_OK:
    default:
        count = 1;
        btns[0].id = IDOK;
        btns[0].label = "OK";
        break;
    }
    user32_msgbox_place_buttons(btns, count, win_w, win_h);
    return count;
}

/* A modal prompt: message box or task dialog. */
struct user32_prompt
{
    const char* title;
    const char* text;
    int accent_len; /* leading characters drawn as the main instruction */
    struct msgbox_btn* btns;
    int count;
    int def;       /* index of the default button */
    int cancel_id; /* answer for Esc / close; 0 = those are ignored */
    int max_polls; /* 50 ms polls before the default is taken; 0 = wait for the user */
    int w;
    int h;
};

#define USER32_PROMPT_LINE_H 18
#define USER32_PROMPT_BASE_LINES 4 /* what a 200 px prompt holds */

/* The next line of `s` from *pos, wrapped at a space. Returns its length
 * and start, and steps over the break; -1 at the end of the text. */
static int user32_prompt_line(const char* s, int cols, int* pos, int* start)
{
    int at = *pos;
    int len = 0;
    if (s[at] == '\0')
        return -1;
    *start = at;
    while (len < cols && s[at + len] != '\0' && s[at + len] != '\n' && s[at + len] != '\r')
        ++len;
    if (len == cols && s[at + len] != '\0' && s[at + len] != '\n' && s[at + len] != '\r')
    {
        int cut = len;
        while (cut > 0 && s[at + cut] != ' ')
            --cut;
        if (cut > 0)
            len = cut;
    }
    at += len;
    if (s[at] == ' ')
        ++at;
    if (s[at] == '\r')
        ++at;
    if (s[at] == '\n')
        ++at;
    *pos = at;
    return len;
}

/* Grow the prompt for a long text, within the screen, and place the buttons. */
static void user32_prompt_size(struct user32_prompt* p, int scr_h)
{
    const int row = p->count * 98 + 26;
    int lines = 0;
    int pos = 0;
    int start = 0;
    p->w = (row > 420) ? row : 420;
    while (user32_prompt_line(p->text, (p->w - 32) / 8, &pos, &start) >= 0)
        ++lines;
    p->h = 200;
    if (lines > USER32_PROMPT_BASE_LINES)
        p->h += (lines - USER32_PROMPT_BASE_LINES) * USER32_PROMPT_LINE_H;
    if (scr_h > 260 && p->h > scr_h - 60)
        p->h = scr_h - 60;
    user32_msgbox_place_buttons(p->btns, p->count, p->w, p->h);
}

static void user32_prompt_paint(HANDLE hwnd, const struct user32_prompt* p, int focus)
{
    const int cols = (p->w - 32) / 8;
    user32_gdi_fill_rect(hwnd, 0, 0, p->w, p->h, USER32_RGB(0xF0, 0xF2, 0xF5));
    user32_gdi_fill_rect(hwnd, 0, 0, p->w, 28, USER32_RGB(0x20, 0x56, 0xC8));
    unsigned tlen = 0;
    while (p->title[tlen] && tlen < 48)
        ++tlen;
    user32_gdi_text_out(hwnd, 12, 8, p->title, tlen, USER32_RGB(0xFF, 0xFF, 0xFF));

    int pos = 0;
    int start = 0;
    int len;
    /* The last line ends above the buttons (h - 68). */
    for (int y = 44;
         y + USER32_PROMPT_LINE_H <= p->h - 68 && (len = user32_prompt_line(p->text, cols, &pos, &start)) >= 0;
         y += USER32_PROMPT_LINE_H)
    {
        if (len > 0)
            user32_gdi_text_out(hwnd, 16, y, p->text + start, (unsigned)len,
                                (start < p->accent_len) ? USER32_RGB(0x00, 0x33, 0x99) : USER32_RGB(0x18, 0x1A, 0x20));
    }

    for (int i = 0; i < p->count; ++i)
    {
        const struct msgbox_btn* b = &p->btns[i];
        unsigned fill = (i == focus) ? USER32_RGB(0x20, 0x56, 0xC8) : USER32_RGB(0xE2, 0xE6, 0xEC);
        unsigned fg = (i == focus) ? USER32_RGB(0xFF, 0xFF, 0xFF) : USER32_RGB(0x18, 0x1A, 0x20);
        if (i != focus)
            user32_gdi_fill_rect(hwnd, b->x - 1, b->y - 1, b->w + 2, b->h + 2, USER32_RGB(0x88, 0x90, 0x9E));
        user32_gdi_fill_rect(hwnd, b->x, b->y, b->w, b->h, fill);
        unsigned llen = 0;
        while (b->label[llen])
            ++llen;
        int tx = b->x + (b->w - (int)llen * 8) / 2;
        int ty = b->y + (b->h - 8) / 2;
        if (tx < b->x + 4)
            tx = b->x + 4;
        user32_gdi_text_out(hwnd, tx, ty, b->label, llen, fg);
    }
}

static int user32_prompt_has(const struct user32_prompt* p, int id)
{
    for (int i = 0; i < p->count; ++i)
        if (p->btns[i].id == id)
            return 1;
    return 0;
}

/* Show the prompt and wait for its answer. Returns the button id, or 0 when
 * the prompt could not be shown or went away without an answer. Only input
 * to the prompt's own window counts: the thread's other windows keep being
 * served, but their mouse, keyboard and close messages are dropped, as for
 * an owner disabled by a modal dialog. */
static int user32_prompt_run(struct user32_prompt* p)
{
    int scr_w = GetSystemMetrics(0 /* SM_CXSCREEN */);
    int scr_h = GetSystemMetrics(1 /* SM_CYSCREEN */);
    user32_prompt_size(p, scr_h);
    int wx = (scr_w > p->w) ? (scr_w - p->w) / 2 : 120;
    int wy = (scr_h > p->h) ? (scr_h - p->h) / 2 : 120;

    register long long r10_h __asm__("r10") = (long long)(unsigned)p->h;
    register long long r8_t __asm__("r8") = (long long)(unsigned long long)p->title;
    long long hrv;
    __asm__ volatile("int $0x80"
                     : "=a"(hrv)
                     : "a"((long long)SYS_WIN_CREATE), "D"((long long)(unsigned)wx), "S"((long long)(unsigned)wy),
                       "d"((long long)(unsigned)p->w), "r"(r10_h), "r"(r8_t)
                     : "memory");
    if (hrv <= 0)
        return 0;
    HANDLE hwnd = (HANDLE)(unsigned long long)hrv;

    int focus = p->def;
    ShowWindow(hwnd, 5 /* SW_SHOW */);
    user32_prompt_paint(hwnd, p, focus);

    int result = p->btns[p->def].id;
    int done = 0;
    int quit = 0;
    int quit_code = 0;
    struct user32_msg_wire m;
    for (int t = 0; (p->max_polls == 0 || t < p->max_polls) && !done; t = p->max_polls ? t + 1 : 0)
    {
        user32_dispatch_inbound_sends();
        int repaint = 0;
        while (!done)
        {
            long long prv;
            __asm__ volatile("int $0x80"
                             : "=a"(prv)
                             : "a"((long long)SYS_WIN_PEEK_MSG), "D"((long long)(unsigned long long)&m),
                               "S"((long long)0), "d"((long long)1 /* PM_REMOVE */)
                             : "memory");
            if (prv <= 0)
                break;
            if (m.message == WM_QUIT)
            {
                quit = 1;
                quit_code = (int)m.wParam;
                result = p->cancel_id;
                done = 1;
            }
            else if (m.hwnd != hwnd)
            {
                const int input = (m.message >= 0x0100u && m.message <= 0x0109u) /* keyboard */ ||
                                  (m.message >= 0x0200u && m.message <= 0x020Eu) /* mouse */ || m.message == WM_CLOSE;
                if (!input)
                    (void)user32_dispatch_core(&m);
            }
            else if (m.message == WM_CLOSE)
            {
                if (p->cancel_id != 0)
                {
                    result = p->cancel_id;
                    done = 1;
                }
            }
            else if (m.message == WM_DESTROY)
            {
                result = p->cancel_id;
                done = 1;
            }
            else if (m.message == 0x0201 /* WM_LBUTTONDOWN */)
            {
                int cx = (int)(short)(m.lParam & 0xFFFFu);
                int cy = (int)(short)((m.lParam >> 16) & 0xFFFFu);
                for (int i = 0; i < p->count && !done; ++i)
                {
                    const struct msgbox_btn* b = &p->btns[i];
                    if (cx >= b->x && cx < b->x + b->w && cy >= b->y && cy < b->y + b->h)
                    {
                        result = b->id;
                        done = 1;
                    }
                }
            }
            else if (m.message == 0x0100 /* WM_KEYDOWN */ || m.message == 0x0102 /* WM_CHAR */)
            {
                unsigned vk = (unsigned)(m.wParam & 0xFFu);
                const int down = m.message == 0x0100;
                if (vk == 0x0Du /* VK_RETURN */)
                {
                    result = p->btns[focus].id;
                    done = 1;
                }
                else if (vk == 0x1Bu /* VK_ESCAPE */)
                {
                    if (p->cancel_id != 0)
                    {
                        result = p->cancel_id;
                        done = 1;
                    }
                }
                else if (down && (vk == 0x09u /* VK_TAB */ || vk == 0x27u /* VK_RIGHT */))
                {
                    focus = (focus + 1) % p->count;
                    repaint = 1;
                }
                else if (down && vk == 0x25u /* VK_LEFT */)
                {
                    focus = (focus + p->count - 1) % p->count;
                    repaint = 1;
                }
                else if ((vk == 'Y' || vk == 'y') && user32_prompt_has(p, IDYES))
                {
                    result = IDYES;
                    done = 1;
                }
                else if ((vk == 'N' || vk == 'n') && user32_prompt_has(p, IDNO))
                {
                    result = IDNO;
                    done = 1;
                }
            }
            else
            {
                repaint = 1;
            }
        }
        if (!done)
        {
            if (repaint)
                user32_prompt_paint(hwnd, p, focus);
            user32_sleep_ms(50);
        }
    }
    DestroyWindow(hwnd);
    /* The program's own message loop must still see WM_QUIT. */
    if (quit)
        PostQuitMessage(quit_code);
    return result;
}

static int user32_msgbox_modal(const char* text, const char* caption, UINT type)
{
    (void)win32_msgbox_core(text, caption);
    struct msgbox_btn btns[3];
    struct user32_prompt p;
    const UINT kind = type & 0xFu;
    p.title = (caption && caption[0]) ? caption : "Message";
    p.text = text ? text : "";
    p.accent_len = 0;
    p.btns = btns;
    p.count = user32_msgbox_build_buttons(type, 420, 200, btns);
    p.def = (int)((type >> 8) & 3u); /* MB_DEFBUTTON1..4 */
    if (p.def >= p.count)
        p.def = 0;
    if (p.def == 0 && kind == MB_ABORTRETRYIGNORE)
        p.def = 1; /* Retry */
    p.cancel_id = (kind == MB_YESNO) ? IDNO : ((kind == MB_OK) ? IDOK : IDCANCEL);
    /* Bounded wait: a short timeout for MB_OK (keeps headless smokes fast)
     * and a wider one for multi-button prompts (git-askyesno QMP check). */
    p.max_polls = (kind == MB_OK) ? 24 : 160; /* 1.2 s vs 8.0 s @ 50 ms */
    const int answer = user32_prompt_run(&p);
    return answer != 0 ? answer : btns[p.def].id;
}

/* Common-button task dialog for comctl32!TaskDialog, which finds this export
 * by name. Never answers for the user: it waits, and returns E_FAIL when the
 * dialog could not be shown or was torn down without an answer.
 *   buttons     TDCBF_* mask (0 = OK)
 *   default_id  button id Enter picks; 0 or absent = the first button
 *   cancellable Esc / close answer IDCANCEL even without a Cancel button */
__declspec(dllexport) int DuetOsTaskDialog(HANDLE owner, const wchar_t16* title, const wchar_t16* instruction,
                                           const wchar_t16* content, unsigned buttons, int default_id, int cancellable,
                                           int* pressed)
{
    static const struct
    {
        unsigned flag;
        int id;
        const char* label;
    } kCommon[] = {{0x01u, IDOK, "OK"},       {0x02u, IDYES, "Yes"},       {0x04u, IDNO, "No"},
                   {0x10u, IDRETRY, "Retry"}, {0x08u, IDCANCEL, "Cancel"}, {0x20u, 8 /* IDCLOSE */, "Close"}};
    struct msgbox_btn btns[6];
    struct user32_prompt p;
    char title_a[WIN_TITLE_MAX];
    char text[1024];
    unsigned at = 0;
    (void)owner; /* GAP: not centred over the owner - revisit with owned windows. */

    win32_w_to_ascii(title, title_a, WIN_TITLE_MAX);
    win32_w_to_ascii(instruction, text, 256);
    while (text[at])
        ++at;
    p.accent_len = (int)at;
    if (at != 0 && content && content[0])
    {
        text[at++] = '\n';
        text[at++] = '\n';
    }
    win32_w_to_ascii(content, text + at, (unsigned)sizeof(text) - at);

    if ((buttons & 0x3Fu) == 0u)
        buttons = 0x01u;
    p.count = 0;
    p.def = 0;
    for (unsigned i = 0; i < sizeof(kCommon) / sizeof(kCommon[0]); ++i)
    {
        if ((buttons & kCommon[i].flag) == 0u)
            continue;
        if (kCommon[i].id == default_id)
            p.def = p.count;
        btns[p.count].id = kCommon[i].id;
        btns[p.count].label = kCommon[i].label;
        ++p.count;
    }
    p.title = title_a[0] ? title_a : "Message";
    p.text = text;
    p.btns = btns;
    p.cancel_id = (cancellable || (buttons & 0x08u) != 0u) ? IDCANCEL : 0;
    p.max_polls = 0;
    (void)win32_msgbox_core(text, p.title);
    const int answer = user32_prompt_run(&p);
    if (answer == 0)
        return (int)0x80004005u; /* E_FAIL */
    if (pressed)
        *pressed = answer;
    return 0; /* S_OK */
}

__declspec(dllexport) int MessageBoxA(HANDLE h, const char* text, const char* caption, UINT type)
{
    (void)h;
    return user32_msgbox_modal(text, caption, type);
}
__declspec(dllexport) int MessageBoxW(HANDLE h, const wchar_t16* text, const wchar_t16* caption, UINT type)
{
    (void)h;
    char t_ascii[WIN_MSGBOX_TEXT_MAX];
    char c_ascii[WIN_TITLE_MAX];
    win32_w_to_ascii(text, t_ascii, WIN_MSGBOX_TEXT_MAX);
    win32_w_to_ascii(caption, c_ascii, WIN_TITLE_MAX);
    return user32_msgbox_modal(t_ascii, c_ascii, type);
}
__declspec(dllexport) int MessageBoxExA(HANDLE h, const char* text, const char* caption, UINT type, unsigned short lang)
{
    (void)lang;
    return MessageBoxA(h, text, caption, type);
}
__declspec(dllexport) int MessageBoxExW(HANDLE h, const wchar_t16* text, const wchar_t16* caption, UINT type,
                                        unsigned short lang)
{
    (void)lang;
    return MessageBoxW(h, text, caption, type);
}

/* --- Win32 dialog manager ---
 *
 * REAL implementation of the dialog template parser, modal and
 * modeless dialog creation, the modal message loop, EndDialog,
 * dialog item accessors, IsDialogMessage, and DefDlgProc.
 *
 * Templates are parsed from in-memory DLGTEMPLATE / DLGITEMTEMPLATE
 * structures (the "Indirect" family). The non-Indirect variants
 * (DialogBoxParamA, CreateDialogParamA) look up the template from
 * PE resources via the same .rsrc walker LoadString uses.
 *
 * Control class ordinals:
 *   0x0080 = BUTTON   0x0081 = EDIT     0x0082 = STATIC
 *   0x0083 = LISTBOX  0x0084 = SCROLLBAR 0x0085 = COMBOBOX
 *
 * Standard control WndProcs (BUTTON + STATIC) are registered once
 * on first use. EDIT gets a minimal text-echo proc. The rest are
 * stubs that create a window but don't paint.
 *
 * Dialog units convert through the system-font base units (8 x 16,
 * what GetDialogBaseUnits reports): px_x = du_x * 8 / 4 and
 * px_y = du_y * 16 / 8. MapDialogRect uses the same conversion.
 * Alt+mnemonic ('&' in a label) activates the matching BUTTON-class
 * control, both in IsDialogMessage and in the modal loop.
 *
 * DS_SETFONT: the template's font block (point size, face, and for
 * DIALOGEX weight / italic / charset) is decoded, a logical font is
 * created for it and handed to every control with WM_SETFONT, and the
 * dialog gets its own base units (user32_dlg_font_core.h), which the
 * layout and MapDialogRect(hDlg) use instead of the system-font ones.
 * Text is still rasterized in the kernel's 8 x 8 window-text cell; the
 * base units are floored to that cell so labels fit their controls.
 * GAP: glyphs are not drawn in the requested face / size. Missing: a
 * kernel text-out that honours the font selected into a window DC
 * (sized glyph realization in the GDI font registry).
 *
 * Focus: child controls are userland-only handles, so user32 keeps the
 * control focus itself (user32_dlg_focus_impl.h): SetFocus / GetFocus,
 * WM_SETFOCUS / WM_KILLFOCUS, Tab / Shift+Tab over WS_TABSTOP, arrow
 * keys inside a WS_GROUP group, the default push button (Enter,
 * DM_GETDEFID / DM_SETDEFID), and mnemonics on buttons, STATIC labels
 * and group boxes. */

typedef long long INT_PTR;
typedef INT_PTR(__stdcall* DLGPROC)(HANDLE, UINT, WPARAM, LPARAM);

/* Win32 message IDs and style bits used by the dialog manager. */
#define WM_INITDIALOG 0x0110
#define WM_COMMAND 0x0111
#define WM_PAINT 0x000F
#define WM_SETTEXT 0x000C
#define WM_GETTEXT 0x000D
#define WM_GETTEXTLENGTH 0x000E
#define WM_NEXTDLGCTL 0x0028
#define WM_KEYDOWN 0x0100
#define WM_LBUTTONDOWN 0x0201
#define DM_GETDEFID 0x0400
#define DM_SETDEFID 0x0401
#define DS_MODALFRAME 0x80
#define DS_SETFONT 0x40
#define DS_CENTER 0x0800
#define WS_CHILD 0x40000000u
#define WS_VISIBLE 0x10000000u
#define WS_POPUP 0x80000000u
#define WS_SYSMENU 0x00080000u
#define WS_TABSTOP 0x00010000u
#define WS_GROUP 0x00020000u
#define WS_DISABLED 0x08000000u
#define VK_TAB 0x09
#define VK_RETURN 0x0D
#define VK_ESCAPE 0x1B

#define DLG_CHILD_MAX 16
#define DLG_TEXT_MAX 512

/* Per-dialog state for modal loop + EndDialog. Stored in
 * GWLP_USERDATA on the dialog's main window. Max 4 concurrent
 * dialogs per process (plenty for nested modal prompts). */
struct dlg_state
{
    HANDLE hwnd;
    DLGPROC dlgproc;
    INT_PTR result;
    int ended;   /* set by EndDialog */
    UINT def_id; /* DM_SETDEFID / DM_GETDEFID */
    int in_use;
    unsigned long long k_dlg_handle; /* kernel controls_dispatch modal dialog handle */
    HANDLE hfont;                    /* DS_SETFONT font, owned by the dialog (0 = none) */
    int base_x;                      /* per-dialog base units (0 = system font) */
    int base_y;
    int modal; /* the modal loop owns (and frees) this state */
};
static struct dlg_state s_dlg_states[4];

static struct dlg_state* dlg_state_alloc(void)
{
    for (int i = 0; i < 4; ++i)
    {
        if (!s_dlg_states[i].in_use)
        {
            s_dlg_states[i].in_use = 1;
            s_dlg_states[i].ended = 0;
            s_dlg_states[i].result = 0;
            s_dlg_states[i].def_id = 0;
            s_dlg_states[i].k_dlg_handle = 0ULL;
            s_dlg_states[i].hfont = (HANDLE)0;
            s_dlg_states[i].base_x = 0;
            s_dlg_states[i].base_y = 0;
            s_dlg_states[i].modal = 0;
            return &s_dlg_states[i];
        }
    }
    return 0;
}

static void dlg_state_free(struct dlg_state* s)
{
    if (s)
    {
        s->in_use = 0;
        s->hwnd = (HANDLE)0;
        s->dlgproc = 0;
        s->k_dlg_handle = 0ULL;
    }
}

static struct dlg_state* dlg_state_for_hwnd(HANDLE hwnd)
{
    for (int i = 0; i < 4; ++i)
    {
        if (s_dlg_states[i].in_use && s_dlg_states[i].hwnd == hwnd)
            return &s_dlg_states[i];
    }
    return 0;
}

/* --- Per-child text storage for controls ---
 * Controls like STATIC and BUTTON need to remember their label
 * text for WM_GETTEXT / WM_SETTEXT / painting. This is a small
 * per-process table keyed by HWND. */
struct ctrl_text
{
    HANDLE hwnd;
    char text[DLG_TEXT_MAX];
    int in_use;
};
#define CTRL_TEXT_CAP 64
static struct ctrl_text s_ctrl_texts[CTRL_TEXT_CAP];

static struct ctrl_text* ctrl_text_for(HANDLE hwnd, int create)
{
    for (int i = 0; i < CTRL_TEXT_CAP; ++i)
    {
        if (s_ctrl_texts[i].in_use && s_ctrl_texts[i].hwnd == hwnd)
            return &s_ctrl_texts[i];
    }
    if (!create)
        return 0;
    for (int i = 0; i < CTRL_TEXT_CAP; ++i)
    {
        if (!s_ctrl_texts[i].in_use)
        {
            s_ctrl_texts[i].in_use = 1;
            s_ctrl_texts[i].hwnd = hwnd;
            s_ctrl_texts[i].text[0] = '\0';
            return &s_ctrl_texts[i];
        }
    }
    return 0;
}

static void ctrl_text_set(HANDLE hwnd, const char* text)
{
    struct ctrl_text* ct = ctrl_text_for(hwnd, 1);
    if (ct)
        user32_strcpy_ascii(ct->text, DLG_TEXT_MAX, text);
}

static int ctrl_text_get(HANDLE hwnd, char* buf, int cap)
{
    struct ctrl_text* ct = ctrl_text_for(hwnd, 0);
    if (!ct || cap <= 0)
    {
        if (buf && cap > 0)
            buf[0] = '\0';
        return 0;
    }
    int i = 0;
    for (; i < cap - 1 && ct->text[i]; ++i)
        buf[i] = ct->text[i];
    buf[i] = '\0';
    return i;
}

/* --- Standard control WndProcs ---
 * BUTTON and STATIC need at least a minimal paint response. EDIT
 * gets a text-echo handler. */

/* Forward decl — defined later or above in this file. */
__declspec(dllexport) HANDLE BeginPaint(HANDLE hwnd, void* ps);
__declspec(dllexport) BOOL EndPaint(HANDLE hwnd, const void* ps);
__declspec(dllexport) HANDLE GetParent(HANDLE h);
static int dlg_child_id_of(HANDLE hwnd);
static int user32_button_hook(HANDLE hwnd, UINT msg, WPARAM w, LPARAM l, LRESULT* out);
static int user32_edit_hook(HANDLE hwnd, UINT msg, WPARAM w, LPARAM l, LRESULT* out);

/* SYS_GDI_TEXT_OUT = 66 — for painting control labels directly.
 * Same syscall TextOutA uses. */
#define SYS_GDI_TEXT_OUT 66

static LRESULT __stdcall ButtonWndProc(HANDLE hwnd, UINT msg, WPARAM w, LPARAM l)
{
    LRESULT hooked = 0;
    if (user32_button_hook(hwnd, msg, w, l, &hooked))
        return hooked;
    switch (msg)
    {
    case WM_SETTEXT:
    {
        const char* t = (const char*)(unsigned long long)l;
        ctrl_text_set(hwnd, t ? t : "");
        SetWindowTextA(hwnd, t ? t : "");
        return 1;
    }
    case WM_GETTEXT:
    {
        return ctrl_text_get(hwnd, (char*)(unsigned long long)l, (int)w);
    }
    case WM_GETTEXTLENGTH:
    {
        char tmp[DLG_TEXT_MAX];
        return ctrl_text_get(hwnd, tmp, DLG_TEXT_MAX);
    }
    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        HANDLE hdc = BeginPaint(hwnd, &ps);
        /* Draw button label centred in the client area. */
        char text[DLG_TEXT_MAX];
        int tlen = ctrl_text_get(hwnd, text, DLG_TEXT_MAX);
        if (tlen > 0)
        {
            /* Simple centred text using GDI TextOut. The button's
             * client rect from PAINTSTRUCT gives the bounds; we
             * centre horizontally with 8px per glyph. */
            int cw = ps.right - ps.left;
            int ch = ps.bottom - ps.top;
            int tw = tlen * 8;
            int tx = (cw - tw) / 2;
            int ty = (ch - 8) / 2;
            if (tx < 0)
                tx = 0;
            if (ty < 0)
                ty = 0;
            /* Use the existing SYS_GDI_TEXT_OUT via the HDC:
             * rdi=hdc, rsi=x, rdx=y, r10=text, r8=len, r9=rgb. */
            long long rv;
            __asm__ volatile("mov %[text], %%r10\n\t"
                             "mov %[len], %%r8\n\t"
                             "mov %[col], %%r9\n\t"
                             "int $0x80"
                             : "=a"(rv)
                             : "a"((long long)SYS_GDI_TEXT_OUT), "D"((long long)(unsigned long long)hdc),
                               "S"((long long)tx), "d"((long long)ty), [text] "r"((long long)(unsigned long long)text),
                               [len] "r"((long long)tlen), [col] "r"((long long)0x00FFFFFF) /* white text */
                             : "r10", "r8", "r9", "rcx", "r11", "memory");
            (void)rv;
        }
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_LBUTTONDOWN:
    {
        /* Notify the parent with WM_COMMAND + BN_CLICKED. */
        HANDLE parent = GetParent(hwnd);
        if (parent)
        {
            /* Control id from the HMENU slot set at CreateWindowEx
             * time. The kernel has no GWL_ID slot, so we look
             * up the ctrl_id from our per-process child table. */
            int ctrl_id = dlg_child_id_of(hwnd);
            WPARAM wp = (WPARAM)((unsigned)(unsigned short)ctrl_id);
            PostMessageA(parent, WM_COMMAND, wp, (LPARAM)(unsigned long long)hwnd);
        }
        return 0;
    }
    default:
        return DefWindowProcA(hwnd, msg, w, l);
    }
}

static LRESULT __stdcall StaticWndProc(HANDLE hwnd, UINT msg, WPARAM w, LPARAM l)
{
    switch (msg)
    {
    case WM_SETTEXT:
    {
        const char* t = (const char*)(unsigned long long)l;
        ctrl_text_set(hwnd, t ? t : "");
        SetWindowTextA(hwnd, t ? t : "");
        return 1;
    }
    case WM_GETTEXT:
        return ctrl_text_get(hwnd, (char*)(unsigned long long)l, (int)w);
    case WM_GETTEXTLENGTH:
    {
        char tmp[DLG_TEXT_MAX];
        return ctrl_text_get(hwnd, tmp, DLG_TEXT_MAX);
    }
    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        HANDLE hdc = BeginPaint(hwnd, &ps);
        char text[DLG_TEXT_MAX];
        int tlen = ctrl_text_get(hwnd, text, DLG_TEXT_MAX);
        if (tlen > 0)
        {
            long long rv;
            __asm__ volatile("mov %[text], %%r10\n\t"
                             "mov %[len], %%r8\n\t"
                             "mov %[col], %%r9\n\t"
                             "int $0x80"
                             : "=a"(rv)
                             : "a"((long long)SYS_GDI_TEXT_OUT), "D"((long long)(unsigned long long)hdc),
                               "S"((long long)2), "d"((long long)2), [text] "r"((long long)(unsigned long long)text),
                               [len] "r"((long long)tlen), [col] "r"((long long)0x00FFFFFF)
                             : "r10", "r8", "r9", "rcx", "r11", "memory");
            (void)rv;
        }
        EndPaint(hwnd, &ps);
        return 0;
    }
    default:
        return DefWindowProcA(hwnd, msg, w, l);
    }
}

static int rtf_hex_val(char ch)
{
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}

static void edit_extract_plain(const char* src, int src_len, char* dst, int dst_cap)
{
    if (!dst || dst_cap <= 0)
        return;
    if (!src || src_len <= 0)
    {
        dst[0] = '\0';
        return;
    }
    int is_rtf = (src_len >= 5 && src[0] == '{' && src[1] == '\\' && src[2] == 'r' && src[3] == 't' && src[4] == 'f');
    if (!is_rtf)
    {
        int out = 0;
        for (int i = 0; i < src_len && src[i] != '\0' && out + 1 < dst_cap; ++i)
            dst[out++] = src[i];
        dst[out] = '\0';
        return;
    }
    int out = 0;
    int depth = 0;
    int skip_depth = -1;
    for (int i = 0; i < src_len && src[i] != '\0' && out + 1 < dst_cap; ++i)
    {
        char ch = src[i];
        if (ch == '{')
        {
            ++depth;
            if (skip_depth < 0 && i + 1 < src_len && src[i + 1] == '\\')
            {
                if ((i + 2 < src_len && src[i + 2] == '*') ||
                    (i + 8 < src_len && src[i + 2] == 'f' && src[i + 3] == 'o' && src[i + 4] == 'n' &&
                     src[i + 5] == 't' && src[i + 6] == 't' && src[i + 7] == 'b' && src[i + 8] == 'l') ||
                    (i + 9 < src_len && src[i + 2] == 'c' && src[i + 3] == 'o' && src[i + 4] == 'l' &&
                     src[i + 5] == 'o' && src[i + 6] == 'r' && src[i + 7] == 't' && src[i + 8] == 'b') ||
                    (i + 11 < src_len && src[i + 2] == 's' && src[i + 3] == 't' && src[i + 4] == 'y' &&
                     src[i + 5] == 'l' && src[i + 6] == 'e' && src[i + 7] == 's' && src[i + 8] == 'h'))
                {
                    skip_depth = depth;
                }
            }
            continue;
        }
        if (ch == '}')
        {
            if (skip_depth == depth)
                skip_depth = -1;
            if (depth > 0)
                --depth;
            continue;
        }
        if (skip_depth >= 0)
            continue;
        if (ch == '\r' || ch == '\n')
            continue;
        if (ch == '\\' && i + 1 < src_len)
        {
            char nx = src[i + 1];
            if (nx == '\\' || nx == '{' || nx == '}')
            {
                dst[out++] = nx;
                ++i;
                continue;
            }
            if (nx == '~')
            {
                dst[out++] = ' ';
                ++i;
                continue;
            }
            if (nx == '\'' && i + 3 < src_len)
            {
                int hi = rtf_hex_val(src[i + 2]);
                int lo = rtf_hex_val(src[i + 3]);
                if (hi >= 0 && lo >= 0)
                {
                    int bval = (hi << 4) | lo;
                    if (bval == 0xB7 || bval == 0x95)
                    {
                        dst[out++] = '-';
                        if (out + 1 < dst_cap)
                            dst[out++] = ' ';
                    }
                    else if (bval >= 0x20 && bval <= 0x7E)
                    {
                        dst[out++] = (char)bval;
                    }
                    i += 3;
                    continue;
                }
            }
            int k = i + 1;
            while (k < src_len && ((src[k] >= 'a' && src[k] <= 'z') || (src[k] >= 'A' && src[k] <= 'Z')))
                ++k;
            int wlen = k - (i + 1);
            int is_par =
                (wlen == 3 && src[i + 1] == 'p' && src[i + 2] == 'a' && src[i + 3] == 'r') ||
                (wlen == 4 && src[i + 1] == 'l' && src[i + 2] == 'i' && src[i + 3] == 'n' && src[i + 4] == 'e');
            if (k < src_len && src[k] == '-')
                ++k;
            while (k < src_len && src[k] >= '0' && src[k] <= '9')
                ++k;
            if (k < src_len && src[k] == ' ')
                ++k;
            if (is_par && out + 1 < dst_cap)
                dst[out++] = '\n';
            i = k - 1;
            continue;
        }
        dst[out++] = ch;
    }
    dst[out] = '\0';
}

static void edit_sync_store(HANDLE hwnd, const char* plain)
{
    ctrl_text_set(hwnd, plain ? plain : "");
    int cslot = user32_child_slot(hwnd);
    if (cslot >= 0)
        user32_strcpy_ascii(s_child_ctrls[cslot].text, (unsigned)sizeof(s_child_ctrls[cslot].text), plain ? plain : "");
}

static LRESULT __stdcall EditWndProc(HANDLE hwnd, UINT msg, WPARAM w, LPARAM l)
{
    LRESULT hooked = 0;
    if (user32_edit_hook(hwnd, msg, w, l, &hooked))
        return hooked;
    switch (msg)
    {
    case WM_SETTEXT:
    {
        const char* t = (const char*)(unsigned long long)l;
        char plain[DLG_TEXT_MAX];
        int len = 0;
        if (t)
        {
            while (t[len] != '\0' && len < 4096)
                ++len;
        }
        edit_extract_plain(t, len, plain, DLG_TEXT_MAX);
        edit_sync_store(hwnd, plain);
        return 1;
    }
    case 0x0449u /* EM_STREAMIN */:
    {
        if (!l)
            return 0;
        const unsigned char* es = (const unsigned char*)(unsigned long long)l;
        unsigned long long cookie = 0;
        unsigned long long cb_addr = 0;
        for (int k = 0; k < 8; ++k)
        {
            cookie |= ((unsigned long long)es[k]) << (k * 8);
            cb_addr |= ((unsigned long long)es[12 + k]) << (k * 8);
        }
        typedef DWORD (*edit_stream_cb_t)(unsigned long long, unsigned char*, long, long*);
        edit_stream_cb_t cb = (edit_stream_cb_t)cb_addr;
        if (!cb)
            return 0;
        char raw[2048];
        int total = 0;
        for (int iter = 0; iter < 8 && total + 1 < (int)sizeof(raw); ++iter)
        {
            long got = 0;
            DWORD err = cb(cookie, (unsigned char*)(raw + total), (long)(sizeof(raw) - 1 - (unsigned)total), &got);
            if (got <= 0)
                break;
            total += (int)got;
            if (err != 0)
                break;
        }
        raw[total] = '\0';
        char plain[DLG_TEXT_MAX];
        edit_extract_plain(raw, total, plain, DLG_TEXT_MAX);
        edit_sync_store(hwnd, plain);
        return (LRESULT)total;
    }
    case 0x0461u /* EM_SETTEXTEX */:
    {
        if (!l)
            return 0;
        unsigned int cp = 0;
        if (w)
        {
            const unsigned int* stex = (const unsigned int*)(unsigned long long)w;
            cp = stex[1];
        }
        char raw[DLG_TEXT_MAX];
        int rlen = 0;
        if (cp == 1200u)
        {
            const wchar_t16* wt = (const wchar_t16*)(unsigned long long)l;
            for (; rlen + 1 < DLG_TEXT_MAX && wt[rlen] != 0; ++rlen)
                raw[rlen] = (wt[rlen] <= 0x7Fu) ? (char)wt[rlen] : '?';
            raw[rlen] = '\0';
        }
        else
        {
            const char* t = (const char*)(unsigned long long)l;
            for (; rlen + 1 < DLG_TEXT_MAX && t[rlen] != '\0'; ++rlen)
                raw[rlen] = t[rlen];
            raw[rlen] = '\0';
        }
        char plain[DLG_TEXT_MAX];
        edit_extract_plain(raw, rlen, plain, DLG_TEXT_MAX);
        edit_sync_store(hwnd, plain);
        return 1;
    }
    case WM_GETTEXT:
        return ctrl_text_get(hwnd, (char*)(unsigned long long)l, (int)w);
    case WM_GETTEXTLENGTH:
    {
        char tmp[DLG_TEXT_MAX];
        return ctrl_text_get(hwnd, tmp, DLG_TEXT_MAX);
    }
    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        HANDLE hdc = BeginPaint(hwnd, &ps);
        char text[DLG_TEXT_MAX];
        int tlen = ctrl_text_get(hwnd, text, DLG_TEXT_MAX);
        if (tlen > 0)
        {
            int row = 0;
            int start = 0;
            for (int idx = 0; idx <= tlen && row < 16; ++idx)
            {
                if (idx == tlen || text[idx] == '\n')
                {
                    int seg = idx - start;
                    if (seg > 0)
                    {
                        long long rv;
                        __asm__ volatile(
                            "mov %[text], %%r10\n\t"
                            "mov %[len], %%r8\n\t"
                            "mov %[col], %%r9\n\t"
                            "int $0x80"
                            : "=a"(rv)
                            : "a"((long long)SYS_GDI_TEXT_OUT), "D"((long long)(unsigned long long)hdc),
                              "S"((long long)4),
                              "d"((long long)(4 + row * 12)), [text] "r"((long long)(unsigned long long)(text + start)),
                              [len] "r"((long long)seg), [col] "r"((long long)0x00FFFFFF)
                            : "r10", "r8", "r9", "rcx", "r11", "memory");
                        (void)rv;
                    }
                    ++row;
                    start = idx + 1;
                }
            }
        }
        EndPaint(hwnd, &ps);
        return 0;
    }
    default:
        return DefWindowProcA(hwnd, msg, w, l);
    }
}

static int s_ctrl_classes_registered = 0;

static void dlg_ensure_ctrl_classes(void)
{
    if (s_ctrl_classes_registered)
        return;
    s_ctrl_classes_registered = 1;
    user32_class_register("BUTTON", ButtonWndProc);
    user32_class_register("STATIC", StaticWndProc);
    user32_class_register("EDIT", EditWndProc);
    user32_class_register("RICHEDIT", EditWndProc);
    user32_class_register("RichEdit", EditWndProc);
    user32_class_register("RichEdit20A", EditWndProc);
    user32_class_register("RichEdit20W", EditWndProc);
    user32_class_register("RICHEDIT50W", EditWndProc);
    /* Common/legacy controls — register with DefWindowProc
     * so CreateWindowEx and Child lookups succeed. */
    user32_class_register("LISTBOX", (WNDPROC)DefWindowProcA);
    user32_class_register("SCROLLBAR", (WNDPROC)DefWindowProcA);
    user32_class_register("COMBOBOX", (WNDPROC)DefWindowProcA);
    user32_class_register("SysListView32", (WNDPROC)DefWindowProcA);
    user32_class_register("ToolbarWindow32", (WNDPROC)DefWindowProcA);
    user32_class_register("ReBarWindow32", (WNDPROC)DefWindowProcA);
    user32_class_register("ComboBoxEx32", (WNDPROC)DefWindowProcA);
    user32_class_register("SysTabControl32", (WNDPROC)DefWindowProcA);
    user32_class_register("SysTreeView32", (WNDPROC)DefWindowProcA);
    user32_class_register("SysHeader32", (WNDPROC)DefWindowProcA);
    user32_class_register("msctls_progress32", (WNDPROC)DefWindowProcA);
    user32_class_register("msctls_statusbar32", (WNDPROC)DefWindowProcA);
}

/* --- Dialog child tracking ---
 * We need GetDlgItem to find a child by control ID. The kernel's
 * GW_CHILD walk returns opaque generation-tagged HWNDs but has no concept of
 * ctrl_id. We keep a small per-process side table mapping
 * (dialog_hwnd, ctrl_id) -> child_hwnd. */
struct dlg_child_entry
{
    HANDLE dialog;
    HANDLE child;
    int ctrl_id;
    int in_use;
};
#define DLG_CHILD_TABLE_CAP 64
static struct dlg_child_entry s_dlg_children[DLG_CHILD_TABLE_CAP];

static void dlg_child_register(HANDLE dialog, HANDLE child, int ctrl_id)
{
    for (int i = 0; i < DLG_CHILD_TABLE_CAP; ++i)
    {
        if (!s_dlg_children[i].in_use)
        {
            s_dlg_children[i].dialog = dialog;
            s_dlg_children[i].child = child;
            s_dlg_children[i].ctrl_id = ctrl_id;
            s_dlg_children[i].in_use = 1;
            return;
        }
    }
}

static HANDLE dlg_child_find(HANDLE dialog, int ctrl_id)
{
    for (int i = 0; i < DLG_CHILD_TABLE_CAP; ++i)
    {
        if (s_dlg_children[i].in_use && s_dlg_children[i].dialog == dialog && s_dlg_children[i].ctrl_id == ctrl_id)
        {
            return s_dlg_children[i].child;
        }
    }
    return (HANDLE)0;
}

static int dlg_child_id_of(HANDLE hwnd)
{
    for (int i = 0; i < DLG_CHILD_TABLE_CAP; ++i)
    {
        if (s_dlg_children[i].in_use && s_dlg_children[i].child == hwnd)
            return s_dlg_children[i].ctrl_id;
    }
    return 0;
}

static void dlg_children_cleanup(HANDLE dialog)
{
    for (int i = 0; i < DLG_CHILD_TABLE_CAP; ++i)
    {
        if (s_dlg_children[i].in_use && s_dlg_children[i].dialog == dialog)
            s_dlg_children[i].in_use = 0;
    }
}

/* --- Template parser helpers --- */

/* Align a byte offset up to a DWORD boundary. */
static unsigned dlg_align_dword(unsigned off)
{
    return (off + 3) & ~3u;
}

/* Read a WORD from the template at byte offset `off`. */
static unsigned short dlg_read_word(const unsigned char* tmpl, unsigned off)
{
    return (unsigned short)(tmpl[off] | ((unsigned short)tmpl[off + 1] << 8));
}

/* Read a DWORD from the template at byte offset `off`. */
static unsigned int dlg_read_dword(const unsigned char* tmpl, unsigned off)
{
    return (unsigned int)tmpl[off] | ((unsigned int)tmpl[off + 1] << 8) | ((unsigned int)tmpl[off + 2] << 16) |
           ((unsigned int)tmpl[off + 3] << 24);
}

/* Read a NUL-terminated UTF-16LE string from offset, flatten to
 * ASCII into `dst`, return the number of bytes consumed (including
 * the NUL terminator, in source byte count). */
static unsigned dlg_read_wstr(const unsigned char* tmpl, unsigned off, char* dst, unsigned cap)
{
    unsigned i = 0;
    for (;;)
    {
        unsigned short wc = dlg_read_word(tmpl, off);
        off += 2;
        if (wc == 0)
            break;
        if (i + 1 < cap)
            dst[i++] = (wc < 0x80) ? (char)wc : '?';
    }
    if (cap > 0)
        dst[(i < cap) ? i : cap - 1] = '\0';
    return off;
}

/* Skip a variable-length sz_Or_Ord field (menu, class, or title):
 *   0x0000         = no value (empty)
 *   0xFFFF, <ord>  = ordinal (2 more bytes)
 *   else           = NUL-terminated UTF-16 string */
static unsigned dlg_skip_sz_or_ord(const unsigned char* tmpl, unsigned off)
{
    unsigned short first = dlg_read_word(tmpl, off);
    if (first == 0x0000)
        return off + 2;
    if (first == 0xFFFF)
        return off + 4;
    /* NUL-terminated wchar string. */
    while (dlg_read_word(tmpl, off) != 0)
        off += 2;
    return off + 2; /* skip the NUL terminator */
}

/* Read a sz_Or_Ord into an ASCII buffer. If it is an ordinal,
 * writes "" and returns the ordinal in *out_ord. */
static unsigned dlg_read_sz_or_ord(const unsigned char* tmpl, unsigned off, char* dst, unsigned cap,
                                   unsigned short* out_ord)
{
    unsigned short first = dlg_read_word(tmpl, off);
    if (out_ord)
        *out_ord = 0;
    if (first == 0x0000)
    {
        if (cap > 0)
            dst[0] = '\0';
        return off + 2;
    }
    if (first == 0xFFFF)
    {
        if (out_ord)
            *out_ord = dlg_read_word(tmpl, off + 2);
        if (cap > 0)
            dst[0] = '\0';
        return off + 4;
    }
    return dlg_read_wstr(tmpl, off, dst, cap);
}

/* Map a control class ordinal to a class name string. */
static const char* dlg_ordinal_to_class(unsigned short ord)
{
    switch (ord)
    {
    case 0x0080:
        return "BUTTON";
    case 0x0081:
        return "EDIT";
    case 0x0082:
        return "STATIC";
    case 0x0083:
        return "LISTBOX";
    case 0x0084:
        return "SCROLLBAR";
    case 0x0085:
        return "COMBOBOX";
    default:
        return 0;
    }
}

#include "user32_dlg_core.h"

/* The child-control focus model, the dialog manager's keyboard half
 * and the DS_SETFONT helpers. Needs everything above (control table,
 * dialog state, control window procedures). */
#include "user32_dlg_focus_impl.h"

/* Convert dialog units to pixels with the Win32 formula over the
 * dialog's base units (the system-font ones unless the template has
 * DS_SETFONT; see user32_dlg_core.h / user32_dlg_font_core.h). */
static int dlg_du_to_px_x(int du, int base_x)
{
    return user32_dlg_font_du_x(du, base_x);
}
static int dlg_du_to_px_y(int du, int base_y)
{
    return user32_dlg_font_du_y(du, base_y);
}

/* --- Core: create dialog from in-memory template ---
 *
 * Parses DLGTEMPLATE + N DLGITEMTEMPLATE entries, creates the
 * dialog window and all child controls, and optionally enters a
 * modal message loop. Returns the dialog HWND (modeless) or the
 * EndDialog result (modal). */
static HANDLE dlg_create_from_template(const void* tmpl_raw, HANDLE hParent, DLGPROC proc, LPARAM initParam, int modal,
                                       INT_PTR* out_result)
{
    if (!tmpl_raw)
        return (HANDLE)0;

    dlg_ensure_ctrl_classes();

    const unsigned char* tmpl = (const unsigned char*)tmpl_raw;
    unsigned off = 0;

    /* Detect DLGTEMPLATEEX (dlgVer==1, signature==0xFFFF) vs classic DLGTEMPLATE. */
    const int is_ex = (dlg_read_word(tmpl, 0) == 1u && dlg_read_word(tmpl, 2) == 0xFFFFu);
    DWORD style = 0;
    DWORD exstyle = 0;
    unsigned short cdit = 0;
    short dlg_x = 0;
    short dlg_y = 0;
    short dlg_cx = 0;
    short dlg_cy = 0;
    if (is_ex)
    {
        /* DLGTEMPLATEEX: dlgVer(2) sig(2) helpID(4) exStyle(4) style(4) cDlgItems(2)
         * x(2) y(2) cx(2) cy(2) = 26 bytes */
        off = 8;
        exstyle = dlg_read_dword(tmpl, off);
        off += 4;
        style = dlg_read_dword(tmpl, off);
        off += 4;
        cdit = dlg_read_word(tmpl, off);
        off += 2;
        dlg_x = (short)dlg_read_word(tmpl, off);
        off += 2;
        dlg_y = (short)dlg_read_word(tmpl, off);
        off += 2;
        dlg_cx = (short)dlg_read_word(tmpl, off);
        off += 2;
        dlg_cy = (short)dlg_read_word(tmpl, off);
        off += 2;
    }
    else
    {
        /* DLGTEMPLATE header: style(4) exstyle(4) cdit(2) x(2) y(2) cx(2) cy(2) = 18 bytes */
        style = dlg_read_dword(tmpl, off);
        off += 4;
        exstyle = dlg_read_dword(tmpl, off);
        off += 4;
        cdit = dlg_read_word(tmpl, off);
        off += 2;
        dlg_x = (short)dlg_read_word(tmpl, off);
        off += 2;
        dlg_y = (short)dlg_read_word(tmpl, off);
        off += 2;
        dlg_cx = (short)dlg_read_word(tmpl, off);
        off += 2;
        dlg_cy = (short)dlg_read_word(tmpl, off);
        off += 2;
    }

    /* Menu (sz_Or_Ord) — skip it. */
    off = dlg_skip_sz_or_ord(tmpl, off);

    /* Window class (sz_Or_Ord) — skip it (use default). */
    off = dlg_skip_sz_or_ord(tmpl, off);

    /* Title (NUL-terminated UTF-16 string). */
    char title[WIN_TITLE_MAX];
    off = dlg_read_wstr(tmpl, off, title, WIN_TITLE_MAX);

    /* DS_SETFONT (0x40) / DS_SHELLFONT (0x48): decode the font block.
     * The template arrives without a length, so the walk is bounded by
     * its own terminator like every other field here. */
    User32DlgFont dlg_font;
    int base_x = USER32_DLG_BASE_UNIT_X;
    int base_y = USER32_DLG_BASE_UNIT_Y;
    dlg_font.present = 0;
    if (style & DS_SETFONT)
        (void)user32_dlg_font_parse(tmpl, 0u, &off, is_ex, &dlg_font);
    user32_dlg_font_units(&dlg_font, &base_x, &base_y);

    /* Convert dialog-unit geometry to pixels. */
    int px_x = dlg_du_to_px_x(dlg_x, base_x);
    int px_y = dlg_du_to_px_y(dlg_y, base_y);
    int px_w = dlg_du_to_px_x(dlg_cx, base_x);
    int px_h = dlg_du_to_px_y(dlg_cy, base_y);

    /* Reserve titlebar + border height so client controls fit inside the
     * compositor window without clipping at the bottom edge. */
    int win_h = px_h + 32;

    /* Centre on screen if DS_CENTER. */
    if (style & DS_CENTER)
    {
        int scr_w = GetSystemMetrics(0 /* SM_CXSCREEN */);
        int scr_h = GetSystemMetrics(1 /* SM_CYSCREEN */);
        if (scr_w > 0 && scr_h > 0)
        {
            px_x = (scr_w - px_w) / 2;
            px_y = (scr_h - win_h) / 2;
        }
    }

    /* Create the dialog window. We use WS_POPUP | WS_CAPTION as
     * the base style; the template's style is merged in. */
    DWORD win_style = style | WS_POPUP;
    HANDLE dlg_hwnd =
        CreateWindowExA(exstyle, "", title, win_style, px_x, px_y, px_w, win_h, hParent, (HANDLE)0, (HANDLE)0, 0);
    if (!dlg_hwnd)
        return (HANDLE)0;

    /* Allocate dialog state. */
    struct dlg_state* ds = dlg_state_alloc();
    if (!ds)
    {
        DestroyWindow(dlg_hwnd);
        return (HANDLE)0;
    }
    ds->hwnd = dlg_hwnd;
    ds->dlgproc = proc;
    ds->def_id = IDOK;
    ds->modal = modal;
    ds->base_x = base_x;
    ds->base_y = base_y;
    ds->hfont = user32_dlg_make_font(&dlg_font);

    /* The dialog window's WNDPROC calls the DLGPROC and falls back to
     * DefDlgProc, so DispatchMessage / SendMessage on a dialog (a
     * modeless one in the application's own pump, DM_GETDEFID, ...)
     * reach it. The modal loop below still calls the DLGPROC directly
     * for messages addressed to the dialog. */
    {
        long long wrv;
        __asm__ volatile("int $0x80"
                         : "=a"(wrv)
                         : "a"((long long)SYS_WIN_SET_LONG), "D"((long long)(unsigned long long)dlg_hwnd),
                           "S"((long long)GWLP_WNDPROC), "d"((long long)(unsigned long long)user32_dialog_wndproc)
                         : "memory");
        (void)wrv;
    }

    /* Parse and create child controls. */
    unsigned item_count = (cdit > DLG_CHILD_MAX) ? DLG_CHILD_MAX : cdit;
    for (unsigned i = 0; i < item_count; ++i)
    {
        /* DLGITEMTEMPLATE must be DWORD-aligned. */
        off = dlg_align_dword(off);

        DWORD item_style = 0;
        DWORD item_exstyle = 0;
        short item_x = 0;
        short item_y = 0;
        short item_cx = 0;
        short item_cy = 0;
        unsigned short item_id = 0;
        if (is_ex)
        {
            /* DLGITEMTEMPLATEEX: helpID(4) exStyle(4) style(4) x(2) y(2) cx(2) cy(2) id(4) = 24 bytes */
            off += 4;
            item_exstyle = dlg_read_dword(tmpl, off);
            off += 4;
            item_style = dlg_read_dword(tmpl, off);
            off += 4;
            item_x = (short)dlg_read_word(tmpl, off);
            off += 2;
            item_y = (short)dlg_read_word(tmpl, off);
            off += 2;
            item_cx = (short)dlg_read_word(tmpl, off);
            off += 2;
            item_cy = (short)dlg_read_word(tmpl, off);
            off += 2;
            item_id = (unsigned short)dlg_read_dword(tmpl, off);
            off += 4;
        }
        else
        {
            /* DLGITEMTEMPLATE: style(4) exstyle(4) x(2) y(2) cx(2) cy(2) id(2) = 18 bytes */
            item_style = dlg_read_dword(tmpl, off);
            off += 4;
            item_exstyle = dlg_read_dword(tmpl, off);
            off += 4;
            item_x = (short)dlg_read_word(tmpl, off);
            off += 2;
            item_y = (short)dlg_read_word(tmpl, off);
            off += 2;
            item_cx = (short)dlg_read_word(tmpl, off);
            off += 2;
            item_cy = (short)dlg_read_word(tmpl, off);
            off += 2;
            item_id = dlg_read_word(tmpl, off);
            off += 2;
        }

        /* Class (sz_Or_Ord). */
        char cls_name[64];
        unsigned short cls_ord = 0;
        off = dlg_read_sz_or_ord(tmpl, off, cls_name, 64, &cls_ord);

        const char* cls = cls_name;
        if (cls_ord != 0)
        {
            const char* mapped = dlg_ordinal_to_class(cls_ord);
            if (mapped)
                cls = mapped;
        }
        if (cls[0] == '\0' && cls_ord == 0)
            cls = "STATIC"; /* fallback */

        /* Title / text (sz_Or_Ord). */
        char item_text[DLG_TEXT_MAX];
        unsigned short text_ord = 0;
        off = dlg_read_sz_or_ord(tmpl, off, item_text, DLG_TEXT_MAX, &text_ord);

        /* Extra data count (WORD). */
        unsigned short extra = dlg_read_word(tmpl, off);
        off += 2;
        off += extra; /* skip extra data */

        /* Convert to pixels. */
        int ipx = dlg_du_to_px_x(item_x, base_x);
        int ipy = dlg_du_to_px_y(item_y, base_y);
        int ipw = dlg_du_to_px_x(item_cx, base_x);
        int iph = dlg_du_to_px_y(item_cy, base_y);

        /* Create the child control. */
        DWORD child_style = item_style | WS_CHILD | WS_VISIBLE;
        (void)item_exstyle;
        HANDLE child = CreateWindowExA(0, cls, item_text, child_style, ipx, ipy, ipw, iph, dlg_hwnd,
                                       (HANDLE)(unsigned long long)item_id, (HANDLE)0, 0);
        if (child)
        {
            /* Store text for the control's WM_GETTEXT. */
            ctrl_text_set(child, item_text);
            /* Register in the child table for GetDlgItem. */
            dlg_child_register(dlg_hwnd, child, (int)item_id);
            /* Send WM_SETTEXT so the control's wndproc stores it. */
            user32_send_core(child, WM_SETTEXT, 0, (LPARAM)(unsigned long long)item_text);
        }
    }

    /* The template's BS_DEFPUSHBUTTON is the initial default button
     * (IDOK when it has none); every control gets the dialog font. */
    ds->def_id = user32_dlg_initial_def_id(dlg_hwnd);
    user32_dlg_apply_font(dlg_hwnd, ds->hfont);

    /* Sync modal dialog control model into kernel controls_dispatch (best-effort). */
    if (modal)
    {
        struct user32_win_controls_dlg_ctrl wctrls[DLG_CHILD_MAX];
        unsigned int wcount = 0u;
        for (int ci = 0; ci < USER32_CHILD_MAX && wcount < DLG_CHILD_MAX; ++ci)
        {
            const struct user32_child_ctrl* c = &s_child_ctrls[ci];
            if (!c->in_use || c->parent != dlg_hwnd)
                continue;
            struct user32_win_controls_dlg_ctrl* wc = &wctrls[wcount];
            user32_zero_mem(wc, (unsigned int)sizeof(*wc));
            wc->ctrl_id = (unsigned int)c->ctrl_id;
            wc->x = c->x;
            wc->y = c->y;
            wc->w = c->w;
            wc->h = c->h;
            wc->list_selected = -1;
            wc->flags = WIN_CTRL_DLG_FLAG_VISIBLE | WIN_CTRL_DLG_FLAG_ENABLED;
            if (c->style & 0x00010000u /* WS_TABSTOP */)
                wc->flags |= WIN_CTRL_DLG_FLAG_TABSTOP;
            if (c->style & 0x00020000u /* WS_GROUP */)
                wc->flags |= WIN_CTRL_DLG_FLAG_GROUP;
            if (c->kind == USER32_CHILD_KIND_BUTTON)
            {
                DWORD btype = c->style & 0x0Fu;
                if (btype == 2u || btype == 3u)
                {
                    wc->kind = WIN_CTRL_DLG_KIND_CHECKBOX;
                    wc->flags |= WIN_CTRL_DLG_FLAG_TABSTOP;
                }
                else if (btype == 4u || btype == 9u)
                {
                    wc->kind = WIN_CTRL_DLG_KIND_RADIO;
                    wc->flags |= WIN_CTRL_DLG_FLAG_TABSTOP;
                }
                else
                {
                    wc->kind = WIN_CTRL_DLG_KIND_BUTTON;
                    wc->flags |= WIN_CTRL_DLG_FLAG_TABSTOP;
                    if (btype == 1u /* BS_DEFPUSHBUTTON */ || c->ctrl_id == IDOK)
                        wc->flags |= WIN_CTRL_DLG_FLAG_DEFAULT;
                }
            }
            else if (c->kind == USER32_CHILD_KIND_EDIT)
            {
                wc->kind = WIN_CTRL_DLG_KIND_EDIT;
                wc->flags |= WIN_CTRL_DLG_FLAG_TABSTOP;
            }
            else if (c->kind == USER32_CHILD_KIND_LISTVIEW || c->kind == USER32_CHILD_KIND_COMBO)
            {
                wc->kind = WIN_CTRL_DLG_KIND_LISTBOX;
                wc->flags |= WIN_CTRL_DLG_FLAG_TABSTOP;
            }
            else
            {
                wc->kind = WIN_CTRL_DLG_KIND_LABEL;
            }
            unsigned int ti = 0u;
            for (; ti + 1u < 24u && c->text[ti] != '\0'; ++ti)
                wc->text[ti] = c->text[ti];
            wc->text[ti] = '\0';
            ++wcount;
        }
        struct user32_win_controls_req creq;
        user32_zero_mem(&creq, (unsigned int)sizeof(creq));
        creq.abi_version = WIN_CTRL_ABI_VERSION;
        /* The kernel only accepts compositor windows: a child-control
         * parent is replaced by the top-level window that owns it. */
        HANDLE k_parent = user32_toplevel_owner(hParent);
        creq.hwnd = (unsigned long long)(k_parent ? k_parent : dlg_hwnd);
        creq.handle = (unsigned long long)dlg_hwnd;
        creq.aux_handle = (wcount > 0u) ? (unsigned long long)&wctrls[0] : 0ULL;
        creq.msg_max = wcount;
        creq.item_id = ds->def_id;
        creq.lparam = (unsigned long long)initParam;
        if (user32_controls_syscall(WIN_CTRL_OP_BEGIN_MODAL_DIALOG, &creq) == 0LL)
            ds->k_dlg_handle = creq.out_handle;
    }

    /* Show the dialog. */
    ShowWindow(dlg_hwnd, 1 /* SW_SHOW */);

    /* Send WM_INITDIALOG to the DLGPROC. wParam is the control that
     * will get the default focus: the first visible, enabled
     * WS_TABSTOP control. The DLGPROC returns TRUE to accept that, or
     * FALSE after setting the focus itself. */
    {
        HANDLE first_child = user32_dlg_initial_focus(dlg_hwnd);
        INT_PTR want_default_focus = 1;
        if (proc)
            want_default_focus = proc(dlg_hwnd, WM_INITDIALOG, (WPARAM)(unsigned long long)first_child, initParam);

        /* Paint the dialog surface and its controls (the DLGPROC may
         * have changed texts, check states and visibility). */
        user32_paint_window_chrome(dlg_hwnd, 1);

        if (want_default_focus && first_child != (HANDLE)0 && !ds->ended)
        {
            const int fslot = user32_child_slot(first_child);
            if (fslot >= 0 && s_child_ctrls[fslot].kind == USER32_CHILD_KIND_EDIT)
                s_child_ctrls[fslot].edit_caret =
                    user32_edit_len(s_child_ctrls[fslot].text, (unsigned)sizeof(s_child_ctrls[fslot].text));
            (void)user32_set_focus_impl(first_child);
        }
    }

    if (!modal)
    {
        /* Modeless: return the dialog HWND immediately. The caller
         * drives the message pump and calls IsDialogMessage. */
        return dlg_hwnd;
    }

    /* --- Modal message loop --- */
    struct user32_msg_wire msg;
    while (!ds->ended)
    {
        user32_dispatch_inbound_sends();
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)SYS_WIN_GET_MSG), "D"((long long)(unsigned long long)&msg), "S"((long long)0)
                         : "memory");
        if (rv == DUET_WIN_GET_MSG_INBOUND_SEND)
        {
            user32_dispatch_inbound_sends();
            continue;
        }
        if (rv == 0)
            break; /* WM_QUIT */
        if (rv < 0)
            break;

        /* Route the message. If it targets the dialog, call the
         * DLGPROC. Otherwise dispatch normally. */
        user32_route_input(&msg);
        HANDLE target = msg.hwnd;
        /* Dialog keyboard interface: Tab / Shift+Tab, arrows within a
         * group, Enter (default button), Escape, Alt+mnemonic. */
        if (user32_dlg_owns(dlg_hwnd, target) && user32_dlg_handle_key(dlg_hwnd, ds, &msg))
            continue;
        if (target == dlg_hwnd && proc)
        {
            INT_PTR handled = proc(dlg_hwnd, msg.message, msg.wParam, msg.lParam);
            if (!handled)
                DefWindowProcA(dlg_hwnd, msg.message, msg.wParam, msg.lParam);
        }
        else
        {
            /* Child or unrelated window — check if the target is
             * one of our children and the message is WM_COMMAND;
             * if so, relay to the dlgproc. Otherwise dispatch
             * normally. */
            HANDLE child_parent = GetParent(target);
            if (child_parent == dlg_hwnd && proc && msg.message == WM_COMMAND)
            {
                proc(dlg_hwnd, WM_COMMAND, msg.wParam, msg.lParam);
            }
            else
            {
                user32_dispatch_core(&msg);
            }
        }
    }

    INT_PTR result = ds->result;
    /* Clean up kernel dialog slot if loop exited without EndDialog. */
    if (ds->k_dlg_handle != 0ULL)
    {
        struct user32_win_controls_req creq;
        user32_zero_mem(&creq, (unsigned int)sizeof(creq));
        creq.abi_version = WIN_CTRL_ABI_VERSION;
        creq.handle = ds->k_dlg_handle;
        creq.x = (int)result;
        (void)user32_controls_syscall(WIN_CTRL_OP_END_DIALOG, &creq);
        ds->k_dlg_handle = 0ULL;
    }
    /* Clean up. */
    dlg_children_cleanup(dlg_hwnd);
    user32_dlg_release(ds);
    dlg_state_free(ds);
    DestroyWindow(dlg_hwnd);

    if (out_result)
        *out_result = result;
    return dlg_hwnd;
}

/* --- Exported dialog APIs --- */

__declspec(dllexport) INT_PTR DialogBoxIndirectParamA(HANDLE hInst, const void* lpTemplate, HANDLE hWndParent,
                                                      void* lpDialogFunc, LPARAM dwInitParam)
{
    (void)hInst;
    INT_PTR result = -1;
    dlg_create_from_template(lpTemplate, hWndParent, (DLGPROC)lpDialogFunc, dwInitParam, 1, &result);
    return result;
}

__declspec(dllexport) INT_PTR DialogBoxIndirectParamW(HANDLE hInst, const void* lpTemplate, HANDLE hWndParent,
                                                      void* lpDialogFunc, LPARAM dwInitParam)
{
    /* Templates are binary — A and W share the same parser. */
    return DialogBoxIndirectParamA(hInst, lpTemplate, hWndParent, lpDialogFunc, dwInitParam);
}

static const void* user32_find_dialog_template(HANDLE hInst, const void* tmpl_id_or_name, int is_wide);

__declspec(dllexport) INT_PTR DialogBoxParamA(HANDLE hInst, const char* lpTemplate, HANDLE hWndParent,
                                              void* lpDialogFunc, LPARAM dwInitParam)
{
    const void* res = user32_find_dialog_template(hInst, lpTemplate, 0);
    if (!res)
        return -1;
    return DialogBoxIndirectParamA(hInst, res, hWndParent, lpDialogFunc, dwInitParam);
}

__declspec(dllexport) INT_PTR DialogBoxParamW(HANDLE hInst, const wchar_t16* lpTemplate, HANDLE hWndParent,
                                              void* lpDialogFunc, LPARAM dwInitParam)
{
    const void* res = user32_find_dialog_template(hInst, lpTemplate, 1);
    if (!res)
        return -1;
    return DialogBoxIndirectParamW(hInst, res, hWndParent, lpDialogFunc, dwInitParam);
}

__declspec(dllexport) INT_PTR DialogBoxA(HANDLE hInst, const char* lpTemplate, HANDLE hWndParent, void* lpDialogFunc)
{
    return DialogBoxParamA(hInst, lpTemplate, hWndParent, lpDialogFunc, 0);
}
__declspec(dllexport) INT_PTR DialogBoxW(HANDLE hInst, const wchar_t16* lpTemplate, HANDLE hWndParent,
                                         void* lpDialogFunc)
{
    return DialogBoxParamW(hInst, lpTemplate, hWndParent, lpDialogFunc, 0);
}

__declspec(dllexport) BOOL EndDialog(HANDLE hDlg, INT_PTR nResult)
{
    struct dlg_state* ds = dlg_state_for_hwnd(hDlg);
    if (!ds)
        return 0;
    ds->result = nResult;
    ds->ended = 1;
    if (ds->k_dlg_handle != 0ULL)
    {
        struct user32_win_controls_req creq;
        user32_zero_mem(&creq, (unsigned int)sizeof(creq));
        creq.abi_version = WIN_CTRL_ABI_VERSION;
        creq.handle = ds->k_dlg_handle;
        creq.x = (int)nResult;
        (void)user32_controls_syscall(WIN_CTRL_OP_END_DIALOG, &creq);
        ds->k_dlg_handle = 0ULL;
    }
    /* Post WM_CLOSE to break the modal pump the next iteration. */
    PostMessageA(hDlg, WM_CLOSE, 0, 0);
    return 1;
}

/* --- Modeless dialogs --- */

__declspec(dllexport) HANDLE CreateDialogIndirectParamA(HANDLE hInst, const void* lpTemplate, HANDLE hWndParent,
                                                        void* lpDialogFunc, LPARAM dwInitParam)
{
    (void)hInst;
    return dlg_create_from_template(lpTemplate, hWndParent, (DLGPROC)lpDialogFunc, dwInitParam, 0, 0);
}

__declspec(dllexport) HANDLE CreateDialogIndirectParamW(HANDLE hInst, const void* lpTemplate, HANDLE hWndParent,
                                                        void* lpDialogFunc, LPARAM dwInitParam)
{
    return CreateDialogIndirectParamA(hInst, lpTemplate, hWndParent, lpDialogFunc, dwInitParam);
}

__declspec(dllexport) HANDLE CreateDialogParamA(HANDLE hInst, const char* lpTemplate, HANDLE hWndParent,
                                                void* lpDialogFunc, LPARAM dwInitParam)
{
    const void* res = user32_find_dialog_template(hInst, lpTemplate, 0);
    if (!res)
        return (HANDLE)0;
    return CreateDialogIndirectParamA(hInst, res, hWndParent, lpDialogFunc, dwInitParam);
}

__declspec(dllexport) HANDLE CreateDialogParamW(HANDLE hInst, const wchar_t16* lpTemplate, HANDLE hWndParent,
                                                void* lpDialogFunc, LPARAM dwInitParam)
{
    const void* res = user32_find_dialog_template(hInst, lpTemplate, 1);
    if (!res)
        return (HANDLE)0;
    return CreateDialogIndirectParamW(hInst, res, hWndParent, lpDialogFunc, dwInitParam);
}

__declspec(dllexport) HANDLE CreateDialogA(HANDLE hInst, const char* lpTemplate, HANDLE hWndParent, void* lpDialogFunc)
{
    return CreateDialogParamA(hInst, lpTemplate, hWndParent, lpDialogFunc, 0);
}
__declspec(dllexport) HANDLE CreateDialogW(HANDLE hInst, const wchar_t16* lpTemplate, HANDLE hWndParent,
                                           void* lpDialogFunc)
{
    return CreateDialogParamW(hInst, lpTemplate, hWndParent, lpDialogFunc, 0);
}

/* --- IsDialogMessage ---
 * For modeless dialogs in the caller's message pump: the dialog
 * keyboard interface (Tab / Shift+Tab, arrow keys within a group,
 * Enter = default push button, Escape = IDCANCEL, Alt+mnemonic) for a
 * message addressed to hDlg or one of its controls. Returns TRUE if
 * the message was consumed (the caller must NOT dispatch it). */
__declspec(dllexport) BOOL IsDialogMessageA(HANDLE hDlg, void* lpMsg)
{
    if (!hDlg || !lpMsg)
        return 0;
    const struct user32_msg_wire* m = (const struct user32_msg_wire*)lpMsg;
    struct dlg_state* ds = dlg_state_for_hwnd(hDlg);
    if (!ds || !ds->dlgproc)
        return 0;
    if (!user32_dlg_owns(hDlg, m->hwnd))
        return 0;
    return user32_dlg_handle_key(hDlg, ds, m) ? 1 : 0;
}
__declspec(dllexport) BOOL IsDialogMessageW(HANDLE hDlg, void* lpMsg)
{
    return IsDialogMessageA(hDlg, lpMsg);
}

/* --- Dialog item accessors --- */

__declspec(dllexport) HANDLE GetDlgItem(HANDLE hDlg, int nIDDlgItem)
{
    return dlg_child_find(hDlg, nIDDlgItem);
}

__declspec(dllexport) int GetDlgCtrlID(HANDLE hwnd)
{
    return dlg_child_id_of(hwnd);
}

__declspec(dllexport) BOOL SetDlgItemTextA(HANDLE hDlg, int nIDDlgItem, const char* text)
{
    HANDLE item = GetDlgItem(hDlg, nIDDlgItem);
    if (!item)
        return 0;
    ctrl_text_set(item, text ? text : "");
    return SetWindowTextA(item, text);
}

__declspec(dllexport) BOOL SetDlgItemTextW(HANDLE hDlg, int nIDDlgItem, const wchar_t16* text)
{
    char ascii[DLG_TEXT_MAX];
    win32_w_to_ascii(text, ascii, DLG_TEXT_MAX);
    return SetDlgItemTextA(hDlg, nIDDlgItem, ascii);
}

__declspec(dllexport) UINT GetDlgItemTextA(HANDLE hDlg, int nIDDlgItem, char* buf, int cap)
{
    HANDLE item = GetDlgItem(hDlg, nIDDlgItem);
    if (!item)
    {
        if (buf && cap > 0)
            buf[0] = '\0';
        return 0;
    }
    return (UINT)ctrl_text_get(item, buf, cap);
}

__declspec(dllexport) UINT GetDlgItemTextW(HANDLE hDlg, int nIDDlgItem, wchar_t16* buf, int cap)
{
    char ascii[DLG_TEXT_MAX];
    UINT n = GetDlgItemTextA(hDlg, nIDDlgItem, ascii, DLG_TEXT_MAX);
    if (buf && cap > 0)
    {
        unsigned i = 0;
        for (; i < n && (int)i < cap - 1; ++i)
            buf[i] = (wchar_t16)(unsigned char)ascii[i];
        buf[i] = 0;
        return i;
    }
    return 0;
}

__declspec(dllexport) BOOL SetDlgItemInt(HANDLE hDlg, int nIDDlgItem, UINT value, BOOL signed_)
{
    char buf[12];
    unsigned n = value;
    int neg = 0;
    if (signed_ && (int)value < 0)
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
    return SetDlgItemTextA(hDlg, nIDDlgItem, &buf[i]);
}

__declspec(dllexport) UINT GetDlgItemInt(HANDLE hDlg, int nIDDlgItem, BOOL* translated, BOOL signed_)
{
    char buf[16];
    UINT len = GetDlgItemTextA(hDlg, nIDDlgItem, buf, (int)sizeof(buf));
    if (translated)
        *translated = 0;
    if (len == 0)
        return 0;
    unsigned idx = 0;
    int neg = 0;
    if (signed_ && buf[0] == '-')
    {
        neg = 1;
        idx = 1;
    }
    unsigned val = 0;
    unsigned digits = 0;
    for (; buf[idx]; ++idx)
    {
        if (buf[idx] < '0' || buf[idx] > '9')
            return 0;
        val = val * 10u + (unsigned)(buf[idx] - '0');
        ++digits;
    }
    if (digits == 0)
        return 0;
    if (translated)
        *translated = 1;
    return neg ? (UINT)(-(int)val) : val;
}

__declspec(dllexport) LRESULT SendDlgItemMessageA(HANDLE hDlg, int nIDDlgItem, UINT msg, WPARAM w, LPARAM l)
{
    HANDLE item = GetDlgItem(hDlg, nIDDlgItem);
    if (!item)
        return 0;
    return user32_send_core(item, msg, w, l);
}

__declspec(dllexport) LRESULT SendDlgItemMessageW(HANDLE hDlg, int nIDDlgItem, UINT msg, WPARAM w, LPARAM l)
{
    return SendDlgItemMessageA(hDlg, nIDDlgItem, msg, w, l);
}

/* --- DefDlgProc ---
 * Default dialog procedure. Handles DM_GETDEFID, DM_SETDEFID,
 * WM_CLOSE, and delegates to DefWindowProc for unhandled messages. */
__declspec(dllexport) LRESULT DefDlgProcA(HANDLE hDlg, UINT msg, WPARAM w, LPARAM l)
{
    struct dlg_state* ds = dlg_state_for_hwnd(hDlg);
    switch (msg)
    {
    case DM_SETDEFID:
        if (ds)
        {
            ds->def_id = (UINT)w;
            user32_child_repaint_pushes(hDlg); /* the default border moves */
        }
        return 1;
    case DM_GETDEFID:
        if (ds && ds->def_id != 0u)
            return (LRESULT)((USER32_NAV_DC_HASDEFID << 16) | (ds->def_id & 0xFFFFu));
        return 0;
    case WM_NEXTDLGCTL:
        /* lParam low word set: wParam is the control to focus;
         * otherwise wParam != 0 means "previous tab stop". */
        if (((unsigned long long)l & 0xFFFFu) != 0u)
            (void)user32_set_focus_impl((HANDLE)(unsigned long long)w);
        else
            user32_dlg_next_tab(hDlg, w != 0);
        return 0;
    case WM_CLOSE:
        EndDialog(hDlg, 0);
        return 0;
    default:
        return DefWindowProcA(hDlg, msg, w, l);
    }
}
__declspec(dllexport) LRESULT DefDlgProcW(HANDLE hDlg, UINT msg, WPARAM w, LPARAM l)
{
    return DefDlgProcA(hDlg, msg, w, l);
}

/* pe_resources.h is needed by LoadIcon/LoadCursor below (the canonical
 * include is near LoadString but these decoders come first). */
#include "../common/pe_resources.h"

static const void* user32_exe_base(void);
static int user32_string_view(HANDLE h, DUET_RES_VIEW* view);

/* --- MAKEINTRESOURCE / named-resource key construction ---
 *
 * Win32's discriminator for a resource type/name argument is the pointer
 * itself: a MAKEINTRESOURCE value is an integer below 0x10000 cast to a
 * pointer, so anything with a non-zero high half is a real string. This
 * mirrors kernel32_resource.c's res_is_int / res_widen; the two cannot
 * share a definition because these DLLs link with /nodefaultlib and
 * import nothing from each other, and the high-half test is 64-bit here
 * and 32-bit in the `_32` sibling.
 *
 * Longest named resource honoured. A `.rc` name longer than this cannot
 * be matched, which fails the lookup closed rather than truncating into
 * a false positive on a shorter name. */
#define USER32_RES_NAME_MAX 255u

static int user32_res_is_int(const void* p)
{
    return ((unsigned long long)p >> 16) == 0ull;
}

/* Build a level-2 lookup key from a Win32 LPCWSTR name argument. */
static DUET_RES_KEY user32_res_key_from_wide(const wchar_t16* p)
{
    if (p == (const wchar_t16*)0 || user32_res_is_int((const void*)p))
        return duet_res_key_id((unsigned int)(unsigned long long)(const void*)p);
    return duet_res_key_name((const unsigned short*)p, duet_res_name_len((const unsigned short*)p));
}

/* Build a level-2 lookup key from a Win32 LPCSTR name argument, widening
 * the ANSI characters into `buf`. A name that does not fit is truncated
 * to `cap - 1` characters, which cannot alias a longer resource name
 * because the length is part of the comparison. `buf` must stay live for
 * as long as the returned key is used. */
static DUET_RES_KEY user32_res_key_from_ansi(const char* s, wchar_t16* buf, unsigned int cap)
{
    unsigned int i = 0;
    if (s == (const char*)0 || user32_res_is_int((const void*)s))
        return duet_res_key_id((unsigned int)(unsigned long long)(const void*)s);
    while (s[i] != 0 && i + 1u < cap)
    {
        buf[i] = (wchar_t16)(unsigned char)s[i];
        ++i;
    }
    buf[i] = 0;
    return duet_res_key_name((const unsigned short*)buf, i);
}

/* A key names a real resource when it is a string, or a non-zero
 * ordinal that fits the u16 range .rsrc directories can express. */
static int user32_res_key_usable(const DUET_RES_KEY* key)
{
    if (key->by_name)
        return key->name_len != 0u;
    return key->id != 0u && key->id <= 0xFFFFu;
}

/* --- Load* family ---
 *
 * LoadStringA/W are REAL as of the `.rsrc` parser slice.
 * LoadIconA/W are REAL: decode RT_GROUP_ICON -> RT_ICON from .rsrc,
 * create a GDI bitmap via SYS_GDI_CREATE_COMPAT_BITMAP + SET_DIBITS.
 * LoadCursorA/W are REAL for system cursors (IDC_*); for PE cursors
 * they decode RT_GROUP_CURSOR -> RT_CURSOR and register via
 * SYS_GDI_CREATE_CURSOR_RGBA.
 * LoadBitmapA/W are REAL: decode RT_BITMAP (a packed DIB with no
 * BITMAPFILEHEADER) from .rsrc via duet_res_decode_bitmap and upload
 * through the same SYS_GDI_CREATE_COMPAT_BITMAP + SET_DIBITS path, so
 * the returned HBITMAP behaves exactly like one from
 * CreateCompatibleBitmap + SetDIBits.
 * LoadImageA/W dispatch by type to LoadIcon/LoadCursor/LoadBitmap.
 * All four families accept BOTH a MAKEINTRESOURCE ordinal and a
 * name-STRING resource: the discriminator is Win32's own (a pointer
 * whose high half is zero is an ordinal), and a string is matched
 * against the IMAGE_RESOURCE_DIR_STRING_U entries with the ASCII
 * case-insensitive fold the resource compiler uses.
 * LoadAcceleratorsA/W are REAL as of the VK-translation slice
 * (2026-07-29) -- defined below after pe_resources.h include. */

/* LoadAcceleratorsA/W -- implemented after the pe_resources.h
 * include (see user32_load_accel below). Forward-declared here
 * so the export list in the EAT stays ordered. */
static HANDLE user32_load_accel(HANDLE h, const DUET_RES_KEY* name);
__declspec(dllexport) HANDLE LoadAcceleratorsA(HANDLE h, const char* name);
__declspec(dllexport) HANDLE LoadAcceleratorsW(HANDLE h, const wchar_t16* name);

/* Every native call in this DLL goes through the DPL3 `int $0x80` gate.
 * The `syscall` instruction is the Linux-ABI gate: LinuxSyscallDispatch
 * answers -ENOSYS to a Win32 process (arch::SyscallInstrAbiPermitted).
 * tools/test/test-win32-dll-no-syscall-instr-contract.py pins this. */
static HANDLE user32_upload_bgra_bitmap(unsigned int bw, unsigned int bh, const unsigned char* bgra)
{
    long long bmp_handle;
    asm volatile("int $0x80"
                 : "=a"(bmp_handle)
                 : "a"((long long)SYS_GDI_CREATE_COMPAT_BITMAP), "D"((long long)0), /* hdc — 0 for screen-compat */
                   "S"((long long)bw), "d"((long long)bh)
                 : "memory", "rcx", "r11");
    if (bmp_handle == 0)
        return (HANDLE)0;
    {
        /* SYS_GDI_SET_DIBITS: r10 = height, NEGATIVE for the top-down
         * rows every caller here decodes; r9 = byte count covering the
         * whole image (a short claim makes the kernel read nothing).
         * A refused upload releases the bitmap rather than handing
         * back a blank one. Mirrors user32_32_upload_bgra. */
        long long set_r;
        register long long r10 asm("r10") = -(long long)bh;
        register long long r8 asm("r8") = (long long)32;
        register long long r9 asm("r9") = (long long)((unsigned long long)bw * (unsigned long long)bh * 4ull);
        asm volatile("int $0x80"
                     : "=a"(set_r)
                     : "a"((long long)SYS_GDI_SET_DIBITS), "D"((long long)(unsigned long long)bmp_handle),
                       "S"((long long)(unsigned long long)bgra), "d"((long long)bw), "r"(r10), "r"(r8), "r"(r9)
                     : "memory", "rcx", "r11");
        if (set_r == 0)
        {
            long long del_r;
            asm volatile("int $0x80"
                         : "=a"(del_r)
                         : "a"((long long)SYS_GDI_DELETE_OBJECT), "D"((long long)(unsigned long long)bmp_handle)
                         : "memory", "rcx", "r11");
            (void)del_r;
            return (HANDLE)0;
        }
    }
    return (HANDLE)(unsigned long long)bmp_handle;
}

/* Shared static BGRA scratch buffer for RT_BITMAP and .bmp file decodes
 * (bounded to 256x256 = 256 KiB BSS). */
static unsigned char g_user32_bmp_bgra[256 * 256 * 4];

/* LoadBitmap — decode RT_BITMAP from the module's .rsrc into BGRA and
 * create a GDI bitmap. NULL on any failure: Win32 has no system-bitmap
 * fallback the way LoadIcon/LoadCursor have system shapes, so failing
 * closed with NULL is the documented contract. */
static HANDLE user32_load_bitmap_impl(HANDLE h, const DUET_RES_KEY* name)
{
    if (h == (HANDLE)0)
        return (HANDLE)0; /* no module -> no .rsrc to decode */
    if (!user32_res_key_usable(name))
        return (HANDLE)0;
    {
        DUET_RES_VIEW view;
        unsigned int bw = 0, bh = 0, bpp = 0;
        if (!user32_string_view(h, &view))
            return (HANDLE)0;
        if (!duet_res_bitmap_info_key(&view, name, &bw, &bh, &bpp))
            return (HANDLE)0;
        if (bw == 0 || bh == 0 || bw > 256u || bh > 256u)
            return (HANDLE)0;
        if (!duet_res_decode_bitmap_key(&view, name, g_user32_bmp_bgra, 256u * 256u, (unsigned int*)0,
                                        (unsigned int*)0))
            return (HANDLE)0;
        return user32_upload_bgra_bitmap(bw, bh, g_user32_bmp_bgra);
    }
}

__declspec(dllexport) HANDLE LoadBitmapA(HANDLE h, const char* name)
{
    wchar_t16 wide[USER32_RES_NAME_MAX + 1u];
    const DUET_RES_KEY key = user32_res_key_from_ansi(name, wide, USER32_RES_NAME_MAX + 1u);
    return user32_load_bitmap_impl(h, &key);
}
__declspec(dllexport) HANDLE LoadBitmapW(HANDLE h, const wchar_t16* name)
{
    const DUET_RES_KEY key = user32_res_key_from_wide(name);
    return user32_load_bitmap_impl(h, &key);
}
/* LoadCursor — for NULL hInstance, return the IDC_* sentinel as the
 * HCURSOR so a subsequent SetCursor can decode which shape was requested.
 * For a PE hInstance, decode RT_GROUP_CURSOR from .rsrc and register via
 * SYS_GDI_CREATE_CURSOR_RGBA. */
static HANDLE user32_load_cursor_impl_sized(HANDLE h, const DUET_RES_KEY* name, unsigned int want_w,
                                            unsigned int want_h)
{
    /* System cursor (hInstance == NULL) — return the IDC_* sentinel. A
     * string name has no system shape, so it falls back to IDC_ARROW. */
    if (h == (HANDLE)0)
    {
        if (name->by_name || !user32_res_key_usable(name))
            return (HANDLE)(unsigned long long)IDC_ARROW;
        return (HANDLE)(unsigned long long)name->id;
    }
    /* PE cursor — decode from .rsrc. */
    if (!user32_res_key_usable(name))
        return (HANDLE)(unsigned long long)IDC_ARROW;
    {
        DUET_RES_VIEW view;
        unsigned int cursor_id = 0;
        unsigned int cw = 0, ch = 0;
        if (!user32_string_view(h, &view))
            return (HANDLE)(unsigned long long)IDC_ARROW;
        if (!duet_res_pick_icon_key(&view, DUET_RES_TYPE_GROUP_CURSOR, name, want_w, want_h, &cursor_id, &cw, &ch))
            return (HANDLE)(unsigned long long)IDC_ARROW;
        if (cw == 0 || ch == 0 || cw > 256 || ch > 256)
            return (HANDLE)(unsigned long long)IDC_ARROW;
        {
            /* Decode the RT_CURSOR body to BGRA pixels. Cap at 64x64 to keep
             * cursor upload bounded. */
            unsigned int use_w = cw > 64 ? 64 : cw;
            unsigned int use_h = ch > 64 ? 64 : ch;
            static unsigned char bgra[64 * 64 * 4];
            unsigned int x_hot = 0, y_hot = 0;
            if (!duet_res_decode_icon(&view, DUET_RES_TYPE_CURSOR, cursor_id, use_w, use_h, bgra, 64 * 64, &x_hot,
                                      &y_hot))
                return (HANDLE)(unsigned long long)IDC_ARROW;
            /* Register via SYS_GDI_CREATE_CURSOR_RGBA. */
            {
                long long result;
                unsigned long long packed_dim = (unsigned long long)use_w | ((unsigned long long)use_h << 16);
                unsigned long long packed_hot =
                    (unsigned long long)(x_hot & 0xFF) | ((unsigned long long)(y_hot & 0xFF) << 8);
                asm volatile("int $0x80"
                             : "=a"(result)
                             : "a"((long long)SYS_GDI_CREATE_CURSOR_RGBA), "D"((long long)(unsigned long long)bgra),
                               "S"((long long)packed_dim), "d"((long long)packed_hot)
                             : "memory", "rcx", "r11");
                if (result > 0)
                    return (HANDLE)(unsigned long long)result;
            }
        }
    }
    return (HANDLE)(unsigned long long)IDC_ARROW;
}

__declspec(dllexport) HANDLE LoadCursorA(HANDLE h, const char* name)
{
    wchar_t16 wide[USER32_RES_NAME_MAX + 1u];
    const DUET_RES_KEY key = user32_res_key_from_ansi(name, wide, USER32_RES_NAME_MAX + 1u);
    return user32_load_cursor_impl_sized(h, &key, 32u, 32u);
}
__declspec(dllexport) HANDLE LoadCursorW(HANDLE h, const wchar_t16* name)
{
    const DUET_RES_KEY key = user32_res_key_from_wide(name);
    return user32_load_cursor_impl_sized(h, &key, 32u, 32u);
}

/* LoadIcon — for NULL hInstance, return a non-NULL sentinel (system icon).
 * For a PE hInstance, decode RT_GROUP_ICON from .rsrc into a GDI bitmap
 * (SYS_GDI_CREATE_COMPAT_BITMAP + SYS_GDI_SET_DIBITS) and return that
 * as the HICON. */
static HANDLE user32_load_icon_impl_sized(HANDLE h, const DUET_RES_KEY* name, unsigned int want_w, unsigned int want_h)
{
    /* System icon (hInstance == NULL) — return sentinel. */
    if (h == (HANDLE)0)
        return (HANDLE)1; /* non-NULL sentinel for RegisterClassEx */
    /* PE icon — decode from .rsrc. */
    if (!user32_res_key_usable(name))
        return (HANDLE)1;
    {
        DUET_RES_VIEW view;
        unsigned int icon_id = 0;
        unsigned int iw = 0, ih = 0;
        if (!user32_string_view(h, &view))
            return (HANDLE)1;
        if (!duet_res_pick_icon_key(&view, DUET_RES_TYPE_GROUP_ICON, name, want_w, want_h, &icon_id, &iw, &ih))
            return (HANDLE)1;
        if (iw == 0 || ih == 0 || iw > 64 || ih > 64)
            return (HANDLE)1;
        {
            static unsigned char bgra[64 * 64 * 4];
            if (!duet_res_decode_icon(&view, DUET_RES_TYPE_ICON, icon_id, iw, ih, bgra, 64 * 64, (unsigned int*)0,
                                      (unsigned int*)0))
                return (HANDLE)1;
            HANDLE bmp_h = user32_upload_bgra_bitmap(iw, ih, bgra);
            return bmp_h != (HANDLE)0 ? bmp_h : (HANDLE)1;
        }
    }
}

__declspec(dllexport) HANDLE LoadIconA(HANDLE h, const char* name)
{
    wchar_t16 wide[USER32_RES_NAME_MAX + 1u];
    const DUET_RES_KEY key = user32_res_key_from_ansi(name, wide, USER32_RES_NAME_MAX + 1u);
    return user32_load_icon_impl_sized(h, &key, 32u, 32u);
}
__declspec(dllexport) HANDLE LoadIconW(HANDLE h, const wchar_t16* name)
{
    const DUET_RES_KEY key = user32_res_key_from_wide(name);
    return user32_load_icon_impl_sized(h, &key, 32u, 32u);
}

/* LoadImage — unified loader supporting LR_DEFAULTSIZE, LR_SHARED cache,
 * and bounded LR_LOADFROMFILE .bmp loading. */
#define IMAGE_BITMAP 0
#define IMAGE_ICON 1
#define IMAGE_CURSOR 2
#define LR_LOADFROMFILE 0x0010u
#define LR_DEFAULTSIZE 0x0040u
#define LR_SHARED 0x8000u

static long long user32_file_open(const char* path, long long len);
static long long user32_file_read(long long h, void* buf, long long len);
static void user32_file_close(long long h);
#endif /* !DUETOS_USER32_BMP_DECODE_ONLY */

static unsigned short user32_rd_u16(const unsigned char* p)
{
    return (unsigned short)((unsigned short)p[0] | ((unsigned short)p[1] << 8));
}

static unsigned int user32_rd_u32(const unsigned char* p)
{
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8) | ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}

/* Pure bounded 24-bpp / 32-bpp BI_RGB .bmp buffer decoder (max 256x256).
 * Guards bi_h against INT_MIN before negation and widens 14ULL + bi_size
 * so crafted headers cannot trigger signed-overflow UB or u32 wraparound. */
static int user32_decode_bmp_buffer(const unsigned char* bmp, unsigned long long total, unsigned char* out_bgra,
                                    unsigned int* out_w, unsigned int* out_h)
{
    if (bmp == (const unsigned char*)0 || out_bgra == (unsigned char*)0 || out_w == (unsigned int*)0 ||
        out_h == (unsigned int*)0)
        return 0;
    if (total < 54ULL || bmp[0] != 'B' || bmp[1] != 'M')
        return 0;
    const unsigned int off_bits = user32_rd_u32(bmp + 10);
    const unsigned int bi_size = user32_rd_u32(bmp + 14);
    const int bi_w = (int)user32_rd_u32(bmp + 18);
    const int bi_h = (int)user32_rd_u32(bmp + 22);
    const unsigned short bi_bpp = user32_rd_u16(bmp + 28);
    const unsigned int bi_comp = user32_rd_u32(bmp + 30);

    if (bi_size < 40u || bi_comp != 0u || (bi_bpp != 24u && bi_bpp != 32u))
        return 0;
    if (bi_w <= 0 || bi_w > 256 || bi_h == 0 || bi_h < -256 || bi_h > 256)
        return 0;
    const int top_down = (bi_h < 0) ? 1 : 0;
    const unsigned int bw = (unsigned int)bi_w;
    const unsigned int bh = (unsigned int)(top_down ? -bi_h : bi_h);

    const unsigned int src_stride = ((bw * (unsigned int)bi_bpp + 31u) / 32u) * 4u;
    const unsigned long long min_off = 14ULL + (unsigned long long)bi_size;
    const unsigned long long need =
        (unsigned long long)off_bits + (unsigned long long)src_stride * (unsigned long long)bh;
    if ((unsigned long long)off_bits < min_off || need > total)
        return 0;

    for (unsigned int y = 0; y < bh; ++y)
    {
        const unsigned int src_y = top_down ? y : (bh - 1u - y);
        const unsigned char* src_row = bmp + off_bits + (unsigned long long)src_y * src_stride;
        unsigned char* dst_row = out_bgra + (unsigned long long)y * bw * 4u;
        if (bi_bpp == 24u)
        {
            for (unsigned int x = 0; x < bw; ++x)
            {
                dst_row[x * 4u + 0u] = src_row[x * 3u + 0u];
                dst_row[x * 4u + 1u] = src_row[x * 3u + 1u];
                dst_row[x * 4u + 2u] = src_row[x * 3u + 2u];
                dst_row[x * 4u + 3u] = 0xFFu;
            }
        }
        else
        {
            for (unsigned int x = 0; x < bw * 4u; ++x)
                dst_row[x] = src_row[x];
        }
    }
    *out_w = bw;
    *out_h = bh;
    return 1;
}

#ifndef DUETOS_USER32_BMP_DECODE_ONLY
/* Decode a bounded 24-bpp or 32-bpp BI_RGB Windows .bmp file into a GDI
 * bitmap handle. Caps at 256 KiB file size and 256x256 dimensions. */
static HANDLE user32_load_bitmap_file_a(const char* path)
{
    if (path == (const char*)0 || (unsigned long long)path <= 0xFFFFu)
        return (HANDLE)0;
    long long plen = 0;
    while (plen < 260 && path[plen] != 0)
        ++plen;
    if (plen <= 0)
        return (HANDLE)0;
    long long fd = user32_file_open(path, plen);
    if (fd < 0)
        return (HANDLE)0;

    static unsigned char s_bmp_file[262144];
    long long total = 0;
    while (total < (long long)sizeof(s_bmp_file))
    {
        long long got = user32_file_read(fd, s_bmp_file + total, (long long)sizeof(s_bmp_file) - total);
        if (got <= 0)
            break;
        total += got;
    }
    user32_file_close(fd);

    unsigned int bw = 0;
    unsigned int bh = 0;
    if (total <= 0 || !user32_decode_bmp_buffer(s_bmp_file, (unsigned long long)total, g_user32_bmp_bgra, &bw, &bh))
        return (HANDLE)0;
    return user32_upload_bgra_bitmap(bw, bh, g_user32_bmp_bgra);
}

#define USER32_LR_SHARED_CAP 16
typedef struct
{
    int used;
    HANDLE hinst;
    UINT type;
    unsigned int want_w;
    unsigned int want_h;
    int by_name;
    unsigned int id;
    wchar_t16 name[USER32_RES_NAME_MAX + 1u];
    HANDLE handle;
} USER32_LR_SHARED_ENTRY;

static USER32_LR_SHARED_ENTRY g_lr_shared_cache[USER32_LR_SHARED_CAP];
static unsigned int g_lr_shared_next = 0;

static int user32_lr_key_eq(const USER32_LR_SHARED_ENTRY* e, HANDLE h, UINT t, unsigned int want_w, unsigned int want_h,
                            const DUET_RES_KEY* key)
{
    if (!e->used || e->hinst != h || e->type != t || e->want_w != want_w || e->want_h != want_h ||
        e->by_name != key->by_name)
        return 0;
    if (!key->by_name)
        return e->id == key->id;
    for (unsigned int i = 0; i <= USER32_RES_NAME_MAX; ++i)
    {
        wchar_t16 a = e->name[i];
        wchar_t16 b = key->name[i];
        if (a >= 'a' && a <= 'z')
            a = (wchar_t16)(a - ('a' - 'A'));
        if (b >= 'a' && b <= 'z')
            b = (wchar_t16)(b - ('a' - 'A'));
        if (a != b)
            return 0;
        if (a == 0)
            return 1;
    }
    return 1;
}

static HANDLE user32_load_image_key(HANDLE h, const DUET_RES_KEY* key, UINT t, int w, int ht, UINT flags)
{
    /* When LR_DEFAULTSIZE is set or caller passes 0, default to SM_CXICON (32x32). */
    const unsigned int want_w = (w > 0) ? (unsigned int)w : ((flags & LR_DEFAULTSIZE) ? 32u : 0u);
    const unsigned int want_h = (ht > 0) ? (unsigned int)ht : ((flags & LR_DEFAULTSIZE) ? 32u : 0u);
    const unsigned int pick_w = (want_w > 0u) ? want_w : 32u;
    const unsigned int pick_h = (want_h > 0u) ? want_h : 32u;
    if ((flags & LR_SHARED) != 0u)
    {
        for (unsigned int i = 0; i < USER32_LR_SHARED_CAP; ++i)
        {
            if (user32_lr_key_eq(&g_lr_shared_cache[i], h, t, pick_w, pick_h, key))
                return g_lr_shared_cache[i].handle;
        }
    }

    HANDLE res = (HANDLE)0;
    if (t == IMAGE_ICON)
        res = user32_load_icon_impl_sized(h, key, pick_w, pick_h);
    else if (t == IMAGE_CURSOR)
        res = user32_load_cursor_impl_sized(h, key, pick_w, pick_h);
    else
        res = user32_load_bitmap_impl(h, key);

    if ((flags & LR_SHARED) != 0u && res != (HANDLE)0)
    {
        USER32_LR_SHARED_ENTRY* slot = &g_lr_shared_cache[g_lr_shared_next % USER32_LR_SHARED_CAP];
        ++g_lr_shared_next;
        slot->used = 1;
        slot->hinst = h;
        slot->type = t;
        slot->want_w = pick_w;
        slot->want_h = pick_h;
        slot->by_name = key->by_name;
        slot->id = key->id;
        slot->handle = res;
        if (key->by_name && key->name != (const wchar_t16*)0)
        {
            unsigned int i = 0;
            for (; i < USER32_RES_NAME_MAX && key->name[i] != 0; ++i)
                slot->name[i] = key->name[i];
            slot->name[i] = 0;
        }
        else
        {
            slot->name[0] = 0;
        }
    }
    return res;
}

__declspec(dllexport) HANDLE LoadImageA(HANDLE h, const char* name, UINT t, int w, int ht, UINT flags)
{
    if ((flags & LR_LOADFROMFILE) != 0u)
    {
        if (t == IMAGE_BITMAP)
            return user32_load_bitmap_file_a(name);
        return (HANDLE)0;
    }
    wchar_t16 wide[USER32_RES_NAME_MAX + 1u];
    const DUET_RES_KEY key = user32_res_key_from_ansi(name, wide, USER32_RES_NAME_MAX + 1u);
    return user32_load_image_key(h, &key, t, w, ht, flags);
}

__declspec(dllexport) HANDLE LoadImageW(HANDLE h, const wchar_t16* name, UINT t, int w, int ht, UINT flags)
{
    if ((flags & LR_LOADFROMFILE) != 0u)
    {
        if (t == IMAGE_BITMAP && name != (const wchar_t16*)0 && (unsigned long long)name > 0xFFFFu)
        {
            char narrow[260];
            int i = 0;
            while (i < 259 && name[i] != 0)
            {
                narrow[i] = (char)(name[i] & 0xFFu);
                ++i;
            }
            narrow[i] = 0;
            return user32_load_bitmap_file_a(narrow);
        }
        return (HANDLE)0;
    }
    const DUET_RES_KEY key = user32_res_key_from_wide(name);
    return user32_load_image_key(h, &key, t, w, ht, flags);
}
static HANDLE user32_load_menu_a_impl(HANDLE h, const char* name);
static HANDLE user32_load_menu_w_impl(HANDLE h, const wchar_t16* name);

__declspec(dllexport) HANDLE LoadMenuA(HANDLE h, const char* name)
{
    return user32_load_menu_a_impl(h, name);
}
__declspec(dllexport) HANDLE LoadMenuW(HANDLE h, const wchar_t16* name)
{
    return user32_load_menu_w_impl(h, name);
}
/* LoadStringA/W — real RT_STRING lookup through the shared `.rsrc`
 * walker.
 *
 * This used to return a fixed "DuetOS" placeholder because there was no
 * resource parser. That was a present-but-lying export: every caller got
 * the same six characters whatever id it asked for, so a menu, a caption
 * and an error message all rendered identically. The walker in
 * ../common/pe_resources.h makes the real string reachable — the whole
 * image is already mapped by the kernel loader, so no syscall is needed
 * beyond resolving the module base.
 *
 * user32.dll links with /nodefaultlib and imports nothing, so it cannot
 * call kernel32!GetModuleHandleW; it issues SYS_DLL_BASE_BY_NAME itself,
 * exactly as kernel32 does. */
#include "../common/pe_resources.h"
#include "../common/duet_dpi.h"

#define SYS_DLL_BASE_BY_NAME 172

/* Base VA of the calling process's EXE image. An empty name is the
 * kernel's documented request for Process::pe_image_base. */
static const void* user32_exe_base(void)
{
    static const char kEmpty[1] = {0};
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_DLL_BASE_BY_NAME), "D"((long long)(unsigned long long)kEmpty),
                       "S"((long long)0)
                     : "memory");
    return (const void*)(unsigned long long)rv;
}

static int user32_string_view(HANDLE h, DUET_RES_VIEW* view)
{
    const void* base = (const void*)h;
    if (base == (const void*)0)
        base = user32_exe_base();
    if (base == (const void*)0)
        return 0;
    return duet_res_init(base, view);
}

static unsigned char g_mui_raw[65536];
static unsigned char g_mui_img[65536];
static DUET_RES_VIEW g_mui_view;
static int g_mui_state = 0; /* 0=untried, 1=loaded, -1=absent */

static long long user32_file_open(const char* path, long long len)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)20) /* SYS_FILE_OPEN */, "D"((long long)(unsigned long long)path), "S"(len)
                     : "memory");
    return rv;
}

static long long user32_file_read(long long h, void* buf, long long len)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)21) /* SYS_FILE_READ */, "D"(h), "S"((long long)(unsigned long long)buf), "d"(len)
                     : "memory");
    return rv;
}

static void user32_file_close(long long h)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)22) /* SYS_FILE_CLOSE */, "D"(h) : "memory");
    (void)rv;
}

static int user32_try_open_mui_path(const char* path)
{
    long long len = 0;
    while (path[len])
        ++len;
    if (len <= 0)
        return 0;
    long long h = user32_file_open(path, len);
    if (h < 0)
        return 0;
    long long total = 0;
    while (total < (long long)sizeof(g_mui_raw))
    {
        long long got = user32_file_read(h, g_mui_raw + total, (long long)sizeof(g_mui_raw) - total);
        if (got <= 0)
            break;
        total += got;
    }
    user32_file_close(h);
    if (total < 0x80)
        return 0;
    if (g_mui_raw[0] != 'M' || g_mui_raw[1] != 'Z')
        return 0;
    unsigned int lfanew = duet_res_u32(g_mui_raw + 0x3Cu);
    if (lfanew + 24u + 96u > (unsigned int)total)
        return 0;
    if (duet_res_u32(g_mui_raw + lfanew) != 0x00004550u)
        return 0;
    unsigned int nsec = duet_res_u16(g_mui_raw + lfanew + 6u);
    unsigned int opt_sz = duet_res_u16(g_mui_raw + lfanew + 20u);
    unsigned int opt_off = lfanew + 24u;
    if (opt_sz < 96u || opt_off + opt_sz + nsec * 40u > (unsigned int)total)
        return 0;
    unsigned int magic = duet_res_u16(g_mui_raw + opt_off);
    if (magic != 0x010Bu && magic != 0x020Bu)
        return 0;
    unsigned int size_of_image = duet_res_u32(g_mui_raw + opt_off + 56u);
    unsigned int size_of_headers = duet_res_u32(g_mui_raw + opt_off + 60u);
    if (size_of_image == 0u || size_of_image > (unsigned int)sizeof(g_mui_img) ||
        size_of_headers > (unsigned int)total || size_of_headers > size_of_image)
        return 0;
    for (unsigned int i = 0; i < size_of_image; ++i)
        g_mui_img[i] = 0;
    for (unsigned int i = 0; i < size_of_headers; ++i)
        g_mui_img[i] = g_mui_raw[i];
    unsigned int sec_off = opt_off + opt_sz;
    for (unsigned int s = 0; s < nsec; ++s)
    {
        const unsigned char* sh = g_mui_raw + sec_off + s * 40u;
        unsigned int va = duet_res_u32(sh + 12u);
        unsigned int raw_sz = duet_res_u32(sh + 16u);
        unsigned int raw_ptr = duet_res_u32(sh + 20u);
        if (raw_sz == 0u)
            continue;
        if (raw_ptr + raw_sz > (unsigned int)total || va + raw_sz > size_of_image)
            return 0;
        for (unsigned int k = 0; k < raw_sz; ++k)
            g_mui_img[va + k] = g_mui_raw[raw_ptr + k];
    }
    return duet_res_init(g_mui_img, &g_mui_view);
}

static int user32_mui_view(DUET_RES_VIEW* out_view)
{
    if (g_mui_state == 1)
    {
        *out_view = g_mui_view;
        return 1;
    }
    if (g_mui_state < 0)
        return 0;
    g_mui_state = -1;

    /* Extract running EXE basename from proc-env argv[0] at 0x65000040. */
    const char* argv0 = (const char*)(0x65000000ULL + 0x40ULL);
    const char* base = argv0;
    for (int i = 0; i < 256 && argv0[i] != '\0'; ++i)
    {
        if (argv0[i] == '/' || argv0[i] == '\\' || argv0[i] == ':')
            base = argv0 + i + 1;
    }
    char leaf[64];
    int n = 0;
    while (base[n] != '\0' && n < 56)
    {
        if (base[n] == '.' && base[n + 1] == '.')
            return 0;
        leaf[n] = base[n];
        ++n;
    }
    leaf[n] = '\0';
    if (n == 0)
        return 0;

    static const char* const kPrefixes[2] = {"/disk/0/", "/disk/0/en-US/"};
    for (int p = 0; p < 2; ++p)
    {
        char cand[128];
        int k = 0;
        for (int i = 0; kPrefixes[p][i] && k < 100; ++i)
            cand[k++] = kPrefixes[p][i];
        for (int i = 0; i < n && k < 120; ++i)
            cand[k++] = leaf[i];
        cand[k++] = '.';
        cand[k++] = 'm';
        cand[k++] = 'u';
        cand[k++] = 'i';
        cand[k] = '\0';
        if (user32_try_open_mui_path(cand))
        {
            g_mui_state = 1;
            *out_view = g_mui_view;
            return 1;
        }
    }
    /* Also try 8.3 stem + .MUI (e.g. WINVER.EXE -> /disk/0/WINVER.MUI). */
    {
        char cand[128];
        static const char kRoot[] = "/disk/0/";
        int k = 0;
        for (int i = 0; kRoot[i]; ++i)
            cand[k++] = kRoot[i];
        for (int i = 0; i < n && leaf[i] != '.' && k < 118; ++i)
            cand[k++] = leaf[i];
        cand[k++] = '.';
        cand[k++] = 'M';
        cand[k++] = 'U';
        cand[k++] = 'I';
        cand[k] = '\0';
        if (user32_try_open_mui_path(cand))
        {
            g_mui_state = 1;
            *out_view = g_mui_view;
            return 1;
        }
    }
    return 0;
}

static const void* user32_find_dialog_template(HANDLE hInst, const void* tmpl_id_or_name, int is_wide)
{
    if (tmpl_id_or_name == (const void*)0)
        return (const void*)0;
    DUET_RES_KEY type;
    type.by_name = 0;
    type.id = DUET_RES_TYPE_DIALOG;
    type.name = (const unsigned short*)0;
    type.name_len = 0u;

    DUET_RES_KEY name;
    wchar_t16 wbuf[128];
    const unsigned long long raw = (unsigned long long)tmpl_id_or_name;
    if ((raw & ~0xFFFFULL) == 0ULL)
    {
        name.by_name = 0;
        name.id = (unsigned int)(raw & 0xFFFFu);
        name.name = (const unsigned short*)0;
        name.name_len = 0u;
    }
    else if (is_wide)
    {
        const wchar_t16* ws = (const wchar_t16*)tmpl_id_or_name;
        unsigned int wlen = 0;
        while (ws[wlen] != 0 && wlen < 127u)
            ++wlen;
        if (wlen == 0u)
            return (const void*)0;
        name.by_name = 1;
        name.id = 0u;
        name.name = ws;
        name.name_len = wlen;
    }
    else
    {
        const char* as = (const char*)tmpl_id_or_name;
        unsigned int alen = 0;
        while (as[alen] != '\0' && alen < 127u)
        {
            wbuf[alen] = (wchar_t16)(unsigned char)as[alen];
            ++alen;
        }
        if (alen == 0u)
            return (const void*)0;
        wbuf[alen] = 0;
        name.by_name = 1;
        name.id = 0u;
        name.name = wbuf;
        name.name_len = alen;
    }

    DUET_RES_VIEW view;
    unsigned int rva = 0;
    unsigned int sz = 0;
    if (user32_string_view(hInst, &view) && duet_res_find(&view, &type, &name, 0u, 0, &rva, &sz))
        return (const void*)((const unsigned char*)view.base + rva);
    if ((hInst == (HANDLE)0 || (const void*)hInst == user32_exe_base()) && user32_mui_view(&view) &&
        duet_res_find(&view, &type, &name, 0u, 0, &rva, &sz))
        return (const void*)((const unsigned char*)view.base + rva);
    return (const void*)0;
}

/* LoadStringW. Honours the documented cchBufferMax == 0 contract: the
 * caller gets a read-only pointer to the (unterminated) resource string
 * written through lpBuffer, and the return value is its length. */
__declspec(dllexport) int LoadStringW(HANDLE h, UINT id, wchar_t16* buf, int len)
{
    DUET_RES_VIEW view;
    const unsigned short* chars = (const unsigned short*)0;
    unsigned int chars_len = 0u;
    int i;

    if (!buf || len < 0)
        return 0;
    int found = user32_string_view(h, &view) && duet_res_find_string(&view, id, 0, 0, &chars, &chars_len);
    if (!found && (h == (HANDLE)0 || (const void*)h == user32_exe_base()))
        found = user32_mui_view(&view) && duet_res_find_string(&view, id, 0, 0, &chars, &chars_len);
    if (!found)
        return 0;

    if (len == 0)
    {
        /* Documented pointer-return form: lpBuffer is treated as a
         * LPWSTR* and receives the address of the resource itself. */
        *(const wchar_t16**)(void*)buf = (const wchar_t16*)chars;
        return (int)chars_len;
    }

    for (i = 0; i < len - 1 && (unsigned int)i < chars_len; ++i)
        buf[i] = (wchar_t16)chars[i];
    buf[i] = 0;
    return i;
}

/* LoadStringA — same lookup, narrowed. The cchBufferMax == 0 pointer
 * form is W-only on Win32 (there is no ANSI copy to point at), so a
 * zero-length buffer returns 0 here.
 *
 * Narrowing goes through the process ANSI code page (Windows-1252,
 * what GetACP reports): a code unit with a 1252 encoding becomes that
 * byte (U+20AC -> 0x80, ...), anything else becomes the Win32 default
 * character '?'. The table is the one user32_32 uses. */
#include "../user32_32/user32_32_nls.h"

__declspec(dllexport) int LoadStringA(HANDLE h, UINT id, char* buf, int len)
{
    DUET_RES_VIEW view;
    const unsigned short* chars = (const unsigned short*)0;
    unsigned int chars_len = 0u;
    int i;

    if (!buf || len <= 0)
        return 0;
    int found = user32_string_view(h, &view) && duet_res_find_string(&view, id, 0, 0, &chars, &chars_len);
    if (!found && (h == (HANDLE)0 || (const void*)h == user32_exe_base()))
        found = user32_mui_view(&view) && duet_res_find_string(&view, id, 0, 0, &chars, &chars_len);
    if (!found)
        return 0;

    for (i = 0; i < len - 1 && (unsigned int)i < chars_len; ++i)
        buf[i] = user32_32_wide_to_acp_char(chars[i]);
    buf[i] = 0;
    return i;
}

/* --- Accelerator table implementation (after pe_resources.h) --- */

/* Per-process accelerator table pool. We store up to 4 tables
 * (most apps use one or two) statically to avoid heap allocation
 * in user32's freestanding environment. */
#define USER32_MAX_ACCEL_TABLES 4
static ACCEL_TABLE g_accel_pool[USER32_MAX_ACCEL_TABLES];
static unsigned int g_accel_pool_used = 0;

static HANDLE user32_load_accel(HANDLE h, const DUET_RES_KEY* name)
{
    DUET_RES_VIEW view;
    DUET_RES_KEY type;
    unsigned int rva;
    unsigned int size;
    const unsigned char* data;
    ACCEL_TABLE* tbl;

    if (!user32_res_key_usable(name) || !user32_string_view(h, &view))
        return (HANDLE)0;

    type = duet_res_key_id(DUET_RES_TYPE_ACCELERATOR);

    if (!duet_res_find(&view, &type, name, 0, 0, &rva, &size))
        return (HANDLE)0;

    data = duet_res_at(&view, rva, size);
    if (!data || size < 8)
        return (HANDLE)0;

    if (g_accel_pool_used >= USER32_MAX_ACCEL_TABLES)
        return (HANDLE)0;

    tbl = &g_accel_pool[g_accel_pool_used++];
    tbl->count = size / 8;
    tbl->entries = data;
    return (HANDLE)(unsigned long long)tbl;
}

/* Both forms accept a MAKEINTRESOURCE ordinal and a name-STRING table,
 * over the same key path LoadIcon / LoadCursor / LoadBitmap use. */
__declspec(dllexport) HANDLE LoadAcceleratorsA(HANDLE h, const char* name)
{
    wchar_t16 wide[USER32_RES_NAME_MAX + 1u];
    const DUET_RES_KEY key = user32_res_key_from_ansi(name, wide, USER32_RES_NAME_MAX + 1u);
    return user32_load_accel(h, &key);
}
__declspec(dllexport) HANDLE LoadAcceleratorsW(HANDLE h, const wchar_t16* name)
{
    const DUET_RES_KEY key = user32_res_key_from_wide(name);
    return user32_load_accel(h, &key);
}

/* --- Cursor / clipboard --- */
__declspec(dllexport) BOOL ClipCursor(const void* r)
{
    (void)r;
    return 1;
}
__declspec(dllexport) BOOL GetCursorPos(void* p)
{
    if (!p)
        return 0;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_GET_CURSOR), "D"((long long)(unsigned long long)p)
                     : "memory");
    return rv > 0; /* a refusal is negative */
}
__declspec(dllexport) BOOL SetCursorPos(int x, int y)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_SET_CURSOR), "D"((long long)(unsigned)x), "S"((long long)(unsigned)y)
                     : "memory");
    return rv > 0;
}
/* SetCursor — translate the HCURSOR (IDC_* sentinel) into a
 * GdiCursorShape and issue SYS_GDI_SET_CURSOR. Return value is
 * the previous shape mapped back to its IDC_* sentinel so
 * callers can restore on WM_SETCURSOR. */
__declspec(dllexport) HANDLE SetCursor(HANDLE h)
{
    unsigned long id = (unsigned long)(unsigned long long)h;
    unsigned long shape = DUETOS_CURSOR_ARROW;
    switch (id)
    {
    case IDC_IBEAM:
        shape = DUETOS_CURSOR_IBEAM;
        break;
    case IDC_HAND:
        shape = DUETOS_CURSOR_HAND;
        break;
    case IDC_WAIT:
        shape = DUETOS_CURSOR_WAIT;
        break;
    case IDC_SIZENS:
        shape = DUETOS_CURSOR_RESIZE_NS;
        break;
    case IDC_SIZEWE:
        shape = DUETOS_CURSOR_RESIZE_EW;
        break;
    case IDC_SIZENESW:
        shape = DUETOS_CURSOR_RESIZE_NESW;
        break;
    case IDC_SIZENWSE:
        shape = DUETOS_CURSOR_RESIZE_NWSE;
        break;
    case IDC_ARROW:
    default:
        shape = DUETOS_CURSOR_ARROW;
        break;
    }
    long long prev = 0;
    asm volatile("int $0x80"
                 : "=a"(prev)
                 : "a"((long long)SYS_GDI_SET_CURSOR), "D"((long long)shape)
                 : "memory", "rcx", "r11");
    /* Map the kernel's previous shape back to an IDC_* HCURSOR
     * the caller can hand to a future SetCursor. */
    unsigned long prev_id = IDC_ARROW;
    switch (prev)
    {
    case DUETOS_CURSOR_IBEAM:
        prev_id = IDC_IBEAM;
        break;
    case DUETOS_CURSOR_HAND:
        prev_id = IDC_HAND;
        break;
    case DUETOS_CURSOR_WAIT:
        prev_id = IDC_WAIT;
        break;
    case DUETOS_CURSOR_RESIZE_NS:
        prev_id = IDC_SIZENS;
        break;
    case DUETOS_CURSOR_RESIZE_EW:
        prev_id = IDC_SIZEWE;
        break;
    case DUETOS_CURSOR_RESIZE_NESW:
        prev_id = IDC_SIZENESW;
        break;
    case DUETOS_CURSOR_RESIZE_NWSE:
        prev_id = IDC_SIZENWSE;
        break;
    default:
        prev_id = IDC_ARROW;
        break;
    }
    return (HANDLE)(unsigned long long)prev_id;
}
__declspec(dllexport) int ShowCursor(BOOL show)
{
    (void)show;
    return 0;
}

/* CreateCursor — register a custom 12x20 sprite. Win32's
 * signature takes hInstance + xHotSpot + yHotSpot + ANDmask +
 * XORmask; v1 simplifies to a single 240-byte mask buffer in
 * the kernel's tri-state encoding (0=transparent, 1=outline,
 * 2=fill). Callers that hand a Win32-shaped AND/XOR pair can
 * convert by walking each (and_bit, xor_bit) pair:
 *   AND=0 XOR=0  -> 1 (outline / black)
 *   AND=0 XOR=1  -> 2 (fill / white)
 *   AND=1 XOR=0  -> 0 (transparent)
 *   AND=1 XOR=1  -> 0 (inverter — degraded to transparent)
 *
 * Hotspot coordinates aren't honoured today; the kernel's
 * cursor anchors at (0, 0) of the sprite. Real Win32 hotspot
 * support waits on a follow-up. */
__declspec(dllexport) HANDLE DuetOsCreateCursor(const unsigned char* mask_240, unsigned char x_hot, unsigned char y_hot)
{
    long long h = 0;
    /* rdx packs (y_hot << 8) | x_hot — both fit in a byte. */
    const unsigned long long hotspot = ((unsigned long long)y_hot << 8) | (unsigned long long)x_hot;
    asm volatile("int $0x80"
                 : "=a"(h)
                 : "a"((long long)SYS_GDI_CREATE_CURSOR), "D"((long long)(unsigned long long)mask_240),
                   "S"((long long)(12 * 20)), "d"(hotspot)
                 : "memory", "rcx", "r11");
    return (HANDLE)(unsigned long long)h;
}

/* Win32-shaped CreateCursor. Sprites bigger than 12x20 are
 * downsampled to fit; smaller sprites are letterboxed. The
 * AND/XOR mask pair is walked into the kernel's tri-state
 * encoding per the helper above. Hot-spot coords are noted
 * but not honoured by the kernel. */
__declspec(dllexport) HANDLE CreateCursor(HANDLE hInstance, int xHot, int yHot, int width, int height,
                                          const void* and_mask, const void* xor_mask)
{
    (void)hInstance;
    (void)xHot;
    (void)yHot;
    /* v1: only the 12x20 case is supported — anything else
     * returns IDC_ARROW so the caller still has a usable
     * cursor. AND / XOR are 1 bit per pixel, packed MSB-first
     * into rows aligned up to a multiple of 16 bits per
     * Win32. */
    if (width != 12 || height != 20 || and_mask == 0 || xor_mask == 0)
        return (HANDLE)(unsigned long long)IDC_ARROW;
    const unsigned char* a = (const unsigned char*)and_mask;
    const unsigned char* x = (const unsigned char*)xor_mask;
    unsigned char m[12 * 20];
    /* Stride for a 12-px row, MSB-first, padded to 16 bits = 2 bytes. */
    const int stride = 2;
    for (int row = 0; row < 20; ++row)
    {
        for (int col = 0; col < 12; ++col)
        {
            const int byte = row * stride + (col / 8);
            const int bit = 7 - (col % 8);
            const unsigned char ab = (a[byte] >> bit) & 1;
            const unsigned char xb = (x[byte] >> bit) & 1;
            unsigned char v = 0;
            if (ab == 0 && xb == 0)
                v = 1; /* outline */
            else if (ab == 0 && xb == 1)
                v = 2; /* fill */
            /* AND=1 XOR={0,1} → transparent (XOR=1 is the
             * Win32 inverter colour we degrade to clear). */
            m[row * 12 + col] = v;
        }
    }
    /* Clamp the Win32 hotspot into the kernel's 12×20 grid. */
    unsigned char hx = (unsigned char)((xHot < 0) ? 0 : (xHot > 11 ? 11 : xHot));
    unsigned char hy = (unsigned char)((yHot < 0) ? 0 : (yHot > 19 ? 19 : yHot));
    return DuetOsCreateCursor(m, hx, hy);
}

/* --- Clipboard --- */
/* The kernel owns one system-wide text clipboard and serves it to the
 * foreground program (or a kCapInput holder); everyone else reads "empty".
 * Open / Close only satisfy the Win32 protocol: owners are not tracked.
 * GAP: text formats only (CF_TEXT, CF_UNICODETEXT) - revisit when the kernel
 * clipboard can carry typed blobs. */
static int user32_clip_sys_set(const char* utf8)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_CLIP_SET_TEXT), "D"((long long)(unsigned long long)utf8)
                     : "memory");
    return (int)rv;
}
static int user32_clip_sys_get(char* dst, unsigned cap)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_CLIP_GET_TEXT), "D"((long long)(unsigned long long)dst),
                       "S"((long long)cap)
                     : "memory");
    return (int)rv;
}
static void* user32_heap_alloc(unsigned bytes)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)SYS_HEAP_ALLOC), "D"((long long)bytes) : "memory");
    return (rv > 0) ? (void*)rv : (void*)0;
}
static void user32_heap_free(void* p)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_HEAP_FREE), "D"((long long)(unsigned long long)p)
                     : "memory");
    (void)rv;
}
#define user32_clip_heap_alloc user32_heap_alloc
#define user32_clip_heap_free user32_heap_free
#include "user32_clip_impl.h"

__declspec(dllexport) BOOL OpenClipboard(HANDLE owner)
{
    (void)owner;
    user32_clip_new_session();
    return 1;
}
__declspec(dllexport) BOOL CloseClipboard(void)
{
    return 1;
}
__declspec(dllexport) BOOL EmptyClipboard(void)
{
    user32_clip_new_session();
    return user32_clip_sys_set("") > 0;
}
/* The returned HGLOBAL is a process-heap block owned by user32: the caller
 * copies it out and does not free it, as on Windows. */
__declspec(dllexport) HANDLE GetClipboardData(UINT fmt)
{
    return (HANDLE)user32_clip_get(fmt);
}
__declspec(dllexport) HANDLE SetClipboardData(UINT fmt, HANDLE h)
{
    return user32_clip_set(fmt, (const void*)h) ? h : (HANDLE)0;
}
__declspec(dllexport) BOOL IsClipboardFormatAvailable(UINT format)
{
    return user32_clip_available(format);
}
/* Text is always offered in both formats, the richer one first. */
__declspec(dllexport) int CountClipboardFormats(void)
{
    return user32_clip_available(USER32_CF_UNICODETEXT) ? 2 : 0;
}
__declspec(dllexport) UINT EnumClipboardFormats(UINT format)
{
    if (format == 0u && user32_clip_available(USER32_CF_UNICODETEXT))
        return USER32_CF_UNICODETEXT;
    return (format == USER32_CF_UNICODETEXT) ? USER32_CF_TEXT : 0u;
}

/* --- Keyboard state --- */
__declspec(dllexport) short GetKeyState(int vk)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_GET_KEYSTATE), "D"((long long)(unsigned)vk)
                     : "memory");
    return user32_keystate_from_syscall(rv);
}
__declspec(dllexport) short GetAsyncKeyState(int vk)
{
    return GetKeyState(vk);
}

/* --- Mouse capture --- */
__declspec(dllexport) HANDLE SetCapture(HANDLE h)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_SET_CAPTURE), "D"((long long)(unsigned long long)h)
                     : "memory");
    return (HANDLE)(unsigned long long)rv;
}
__declspec(dllexport) BOOL ReleaseCapture(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)SYS_WIN_RELEASE_CAPTURE) : "memory");
    return rv ? 1 : 0;
}
__declspec(dllexport) HANDLE GetCapture(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)SYS_WIN_GET_CAPTURE) : "memory");
    return (HANDLE)(unsigned long long)rv;
}

/* --- Timers --- */
/* UINT_PTR on x64 is 64-bit; v1 collapses to u32 in the kernel
 * table which is enough for any reasonable SetTimer caller. */
/* TIMERPROC association. The kernel timer tables know nothing about
 * callbacks, so (hwnd, id) -> TIMERPROC lives here and DispatchMessage
 * consults it for every WM_TIMER. Timers armed without a callback take
 * no slot. Per-process, owned by the message-loop thread. */
#define USER32_TIMERPROC_CAP 16
struct user32_timerproc
{
    HANDLE hwnd; /* 0 = thread timer */
    unsigned id; /* the kernel keeps 32 bits of the id */
    void* cb;    /* never 0 in a used slot */
};
static struct user32_timerproc s_timerprocs[USER32_TIMERPROC_CAP];

static void* user32_timerproc_get(HANDLE h, unsigned long long id)
{
    for (int i = 0; i < USER32_TIMERPROC_CAP; ++i)
    {
        if (s_timerprocs[i].cb && s_timerprocs[i].hwnd == h && s_timerprocs[i].id == (unsigned)id)
            return s_timerprocs[i].cb;
    }
    return (void*)0;
}

/* Record (cb != 0) or drop (cb == 0) the callback of timer (h, id).
 * Returns 0 only when a callback could not be recorded (table full). */
static int user32_timerproc_set(HANDLE h, unsigned long long id, void* cb)
{
    int empty = -1;
    for (int i = 0; i < USER32_TIMERPROC_CAP; ++i)
    {
        if (s_timerprocs[i].cb && s_timerprocs[i].hwnd == h && s_timerprocs[i].id == (unsigned)id)
        {
            s_timerprocs[i].cb = cb;
            return 1;
        }
        if (empty < 0 && !s_timerprocs[i].cb)
            empty = i;
    }
    if (!cb)
        return 1;
    if (empty < 0)
        return 0;
    s_timerprocs[empty].hwnd = h;
    s_timerprocs[empty].id = (unsigned)id;
    s_timerprocs[empty].cb = cb;
    return 1;
}

/* Milliseconds since boot, as GetTickCount reports them: the kernel
 * tick counter (SYS_PERF_COUNTER, 100 Hz) times 10. */
static DWORD user32_tick_ms(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)13 /* SYS_PERF_COUNTER */) : "memory");
    return (DWORD)((unsigned long long)rv * 10ULL);
}

/* SYS_WIN32_EXT_OP (240): rdi = op, then up to three arguments. */
static long long user32_ext_op(unsigned op, long long a1, long long a2, long long a3)
{
    register long long r10 __asm__("r10") = a3;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)240), "D"((long long)op), "S"(a1), "d"(a2), "r"(r10)
                     : "memory");
    return rv;
}
#define USER32_EXT_WIN_OWNER 4u
#define USER32_EXT_WIN_GET_TEXT 5u
#define USER32_EXT_THREAD_TIMER_SET 6u
#define USER32_EXT_THREAD_TIMER_KILL 7u

__declspec(dllexport) unsigned long long SetTimer(HANDLE h, unsigned long long id, UINT elapse, void* cb)
{
    long long rv;
    if (h == (HANDLE)0)
    {
        /* Thread timer: the kernel posts WM_TIMER (hwnd NULL, wParam =
         * id) to the calling thread's queue. id 0 allocates a fresh
         * id; an existing id is re-armed. */
        rv = user32_ext_op(USER32_EXT_THREAD_TIMER_SET, (long long)(unsigned)id, (long long)elapse, 0);
        if (rv == 0)
            return 0;
        if (!user32_timerproc_set((HANDLE)0, (unsigned long long)rv, cb))
        {
            /* No room for the callback: do not leave a timer whose
             * ticks nothing would run. */
            (void)user32_ext_op(USER32_EXT_THREAD_TIMER_KILL, rv, 0, 0);
            return 0;
        }
        return (unsigned long long)rv;
    }
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_TIMER_SET), "D"((long long)(unsigned long long)h), "S"((long long)id),
                       "d"((long long)elapse)
                     : "memory");
    if (rv != 0 && !user32_timerproc_set(h, id, cb))
    {
        long long krv;
        __asm__ volatile("int $0x80"
                         : "=a"(krv)
                         : "a"((long long)SYS_WIN_TIMER_KILL), "D"((long long)(unsigned long long)h), "S"((long long)id)
                         : "memory");
        (void)krv;
        return 0;
    }
    return (unsigned long long)rv;
}
__declspec(dllexport) BOOL KillTimer(HANDLE h, unsigned long long id)
{
    long long rv;
    (void)user32_timerproc_set(h, id, (void*)0);
    if (h == (HANDLE)0)
        return user32_ext_op(USER32_EXT_THREAD_TIMER_KILL, (long long)(unsigned)id, 0, 0) ? 1 : 0;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_TIMER_KILL), "D"((long long)(unsigned long long)h), "S"((long long)id)
                     : "memory");
    return rv ? 1 : 0;
}

/* --- Char helpers ---
 * Unicode simple case mapping and letter classes from the generated
 * table (user32_casemap.h, tools/build/gen-user32-casemap.py). The W
 * entry points map UTF-16, pairing surrogates so supplementary-plane
 * letters (Deseret, Osage, Adlam, ...) convert; the A entry points
 * work on Windows-1252 bytes. Full (length-changing) mappings such as
 * sharp s -> "SS" are not applied, as on Windows. */
#include "user32_casemap.h"

__declspec(dllexport) wchar_t16* CharLowerW(wchar_t16* s)
{
    const unsigned long long raw = (unsigned long long)s;
    if ((raw & ~0xFFFFULL) == 0ULL) /* a single character in the low word */
        return (wchar_t16*)(unsigned long long)user32_case_lower_unit((unsigned short)raw);
    user32_case_map_string(s, 0);
    return s;
}
__declspec(dllexport) wchar_t16* CharUpperW(wchar_t16* s)
{
    const unsigned long long raw = (unsigned long long)s;
    if ((raw & ~0xFFFFULL) == 0ULL)
        return (wchar_t16*)(unsigned long long)user32_case_upper_unit((unsigned short)raw);
    user32_case_map_string(s, 1);
    return s;
}
__declspec(dllexport) char* CharLowerA(char* s)
{
    const unsigned long long raw = (unsigned long long)s;
    if ((raw & ~0xFFFFULL) == 0ULL)
        return (char*)(unsigned long long)user32_case_ansi_lower((unsigned char)raw);
    for (char* p = s; *p; ++p)
        *p = (char)user32_case_ansi_lower((unsigned char)*p);
    return s;
}
__declspec(dllexport) char* CharUpperA(char* s)
{
    const unsigned long long raw = (unsigned long long)s;
    if ((raw & ~0xFFFFULL) == 0ULL)
        return (char*)(unsigned long long)user32_case_ansi_upper((unsigned char)raw);
    for (char* p = s; *p; ++p)
        *p = (char)user32_case_ansi_upper((unsigned char)*p);
    return s;
}
__declspec(dllexport) DWORD CharUpperBuffW(wchar_t16* lpsz, DWORD cchLength)
{
    if (!lpsz)
        return 0;
    user32_case_map_buffer(lpsz, cchLength, 1);
    return cchLength;
}
__declspec(dllexport) DWORD CharLowerBuffW(wchar_t16* lpsz, DWORD cchLength)
{
    if (!lpsz)
        return 0;
    user32_case_map_buffer(lpsz, cchLength, 0);
    return cchLength;
}
__declspec(dllexport) DWORD CharUpperBuffA(char* lpsz, DWORD cchLength)
{
    if (!lpsz)
        return 0;
    for (DWORD i = 0; i < cchLength; ++i)
        lpsz[i] = (char)user32_case_ansi_upper((unsigned char)lpsz[i]);
    return cchLength;
}
__declspec(dllexport) DWORD CharLowerBuffA(char* lpsz, DWORD cchLength)
{
    if (!lpsz)
        return 0;
    for (DWORD i = 0; i < cchLength; ++i)
        lpsz[i] = (char)user32_case_ansi_lower((unsigned char)lpsz[i]);
    return cchLength;
}
__declspec(dllexport) BOOL IsCharAlphaA(char c)
{
    return user32_case_ansi_is_alpha((unsigned char)c) ? 1 : 0;
}
__declspec(dllexport) BOOL IsCharAlphaW(wchar_t16 c)
{
    return user32_case_is_alpha_unit(c) ? 1 : 0;
}
__declspec(dllexport) BOOL IsCharAlphaNumericA(char c)
{
    return ((c >= '0' && c <= '9') || user32_case_ansi_is_alpha((unsigned char)c)) ? 1 : 0;
}
__declspec(dllexport) BOOL IsCharAlphaNumericW(wchar_t16 c)
{
    return ((c >= '0' && c <= '9') || user32_case_is_alpha_unit(c)) ? 1 : 0;
}
__declspec(dllexport) BOOL IsCharUpperA(char c)
{
    return user32_case_ansi_is_upper((unsigned char)c) ? 1 : 0;
}
__declspec(dllexport) BOOL IsCharUpperW(wchar_t16 c)
{
    return user32_case_is_upper_unit(c) ? 1 : 0;
}
__declspec(dllexport) BOOL IsCharLowerA(char c)
{
    return user32_case_ansi_is_lower((unsigned char)c) ? 1 : 0;
}
__declspec(dllexport) BOOL IsCharLowerW(wchar_t16 c)
{
    return user32_case_is_lower_unit(c) ? 1 : 0;
}

/* --- System metrics --- */
__declspec(dllexport) int GetSystemMetrics(int index)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)SYS_WIN_GET_METRIC), "D"((long long)index) : "memory");
    return (int)rv;
}
/* GetSysColor — return a stable per-index colour. The kernel
 * publishes the canonical palette via SYS_GDI_GET_SYS_COLOR
 * (=127); use that so apps that paint with COLOR_WINDOWTEXT /
 * COLOR_BTNFACE / COLOR_HIGHLIGHT see distinct colours instead
 * of always-white. Falls back to white on out-of-range. */
__declspec(dllexport) DWORD GetSysColor(int index)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)127), "D"((long long)index) : "memory");
    if (rv == 0 && index != 0 && index != 8)
    {
        /* SYS_GDI_GET_SYS_COLOR returned 0 for an unknown index;
         * Win32 returns 0 too — match it. */
        return (DWORD)rv;
    }
    return (DWORD)rv;
}

/* --- Window longs ---
 * Win32 exposes GWL_STYLE=-16, GWL_EXSTYLE=-20, GWLP_WNDPROC=-4,
 * GWLP_USERDATA=-21; our kernel uses positive slot indices 0..3.
 * Both naming conventions work: the raw slot index (0..3) is
 * passed through, a recognised negative constant is remapped to
 * the matching slot, anything else falls through to 0.
 */
static int user32_slot_from_index(int index)
{
    if (index >= 0 && index < 4)
        return index;
    switch (index)
    {
    case -4:
        return 0; /* GWLP_WNDPROC */
    case -21:
        return 1; /* GWLP_USERDATA */
    case -16:
        return USER32_LONG_STYLE;
    case -20:
        return USER32_LONG_EXSTYLE;
    default:
        return 4; /* out-of-range → syscall returns 0 */
    }
}

__declspec(dllexport) long long GetWindowLongPtrA(HANDLE h, int index)
{
    int cslot = user32_child_slot(h);
    if (cslot >= 0)
    {
        switch (index)
        {
        case -4:
            return (long long)(unsigned long long)s_child_ctrls[cslot].wndproc;
        case -12:
            return (long long)s_child_ctrls[cslot].ctrl_id;
        case -16:
            return (long long)(unsigned long long)s_child_ctrls[cslot].style;
        case -20:
            return (long long)(unsigned long long)s_child_ctrls[cslot].exstyle;
        case -21:
            return s_child_ctrls[cslot].userdata;
        default:
            return 0;
        }
    }
    const int slot = user32_slot_from_index(index);
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_GET_LONG), "D"((long long)(unsigned long long)h), "S"((long long)slot)
                     : "memory");
    return rv;
}
__declspec(dllexport) long long GetWindowLongPtrW(HANDLE h, int index)
{
    return GetWindowLongPtrA(h, index);
}
__declspec(dllexport) long long SetWindowLongPtrA(HANDLE h, int index, long long value)
{
    int cslot = user32_child_slot(h);
    if (cslot >= 0)
    {
        long long prev = GetWindowLongPtrA(h, index);
        switch (index)
        {
        case -4:
            s_child_ctrls[cslot].wndproc = (WNDPROC)(unsigned long long)value;
            break;
        case -12:
            s_child_ctrls[cslot].ctrl_id = (int)value;
            break;
        case -16:
            s_child_ctrls[cslot].style = (DWORD)(unsigned long long)value;
            s_child_ctrls[cslot].visible = ((s_child_ctrls[cslot].style & 0x10000000u) != 0) ? 1 : 0;
            break;
        case -20:
            s_child_ctrls[cslot].exstyle = (DWORD)(unsigned long long)value;
            break;
        case -21:
            s_child_ctrls[cslot].userdata = value;
            break;
        default:
            break;
        }
        return prev;
    }
    const int slot = user32_slot_from_index(index);
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_SET_LONG), "D"((long long)(unsigned long long)h), "S"((long long)slot),
                       "d"(value)
                     : "memory");
    return rv;
}
__declspec(dllexport) long long SetWindowLongPtrW(HANDLE h, int index, long long value)
{
    return SetWindowLongPtrA(h, index, value);
}
/* GetWindowLongA / SetWindowLongA: same syscall, truncated to 32
 * bits on the way in and out. */
__declspec(dllexport) long GetWindowLongA(HANDLE h, int index)
{
    return (long)GetWindowLongPtrA(h, index);
}
__declspec(dllexport) long GetWindowLongW(HANDLE h, int index)
{
    return (long)GetWindowLongPtrA(h, index);
}
__declspec(dllexport) long SetWindowLongA(HANDLE h, int index, long value)
{
    return (long)SetWindowLongPtrA(h, index, (long long)value);
}
__declspec(dllexport) long SetWindowLongW(HANDLE h, int index, long value)
{
    return (long)SetWindowLongPtrA(h, index, (long long)value);
}

/* --- Enumeration + find --- */
typedef BOOL(__stdcall* WNDENUMPROC)(HANDLE hwnd, LPARAM lparam);

__declspec(dllexport) BOOL EnumWindows(WNDENUMPROC proc, LPARAM lparam)
{
    if (!proc)
        return 0;
    unsigned long long buf[32];
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_ENUM), "D"((long long)(unsigned long long)buf),
                       "S"((long long)(sizeof(buf) / sizeof(buf[0])))
                     : "memory");
    const unsigned n = (unsigned)rv;
    for (unsigned i = 0; i < n; ++i)
    {
        if (!proc((HANDLE)buf[i], lparam))
            break; /* Win32 EnumWindows stops on FALSE */
    }
    return 1;
}

__declspec(dllexport) HANDLE FindWindowA(const char* cls, const char* name)
{
    (void)cls; /* v1: match by title only */
    if (!name)
        return (HANDLE)0;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_FIND), "D"((long long)(unsigned long long)name)
                     : "memory");
    return (HANDLE)(unsigned long long)rv;
}
__declspec(dllexport) HANDLE FindWindowW(const wchar_t16* cls, const wchar_t16* name)
{
    (void)cls;
    if (!name)
        return (HANDLE)0;
    char ascii[WIN_TITLE_MAX];
    win32_w_to_ascii(name, ascii, WIN_TITLE_MAX);
    return FindWindowA(0, ascii);
}
__declspec(dllexport) HANDLE FindWindowExA(HANDLE parent, HANDLE after, const char* cls, const char* name)
{
    (void)parent;
    (void)after;
    return FindWindowA(cls, name);
}
__declspec(dllexport) HANDLE FindWindowExW(HANDLE parent, HANDLE after, const wchar_t16* cls, const wchar_t16* name)
{
    (void)parent;
    (void)after;
    return FindWindowW(cls, name);
}

/* --- Screen <-> client coord conversion --- */
/* Both compute the window's top-left in screen coords from
 * SYS_WIN_GET_RECT with selector 0, then add the 2-px border +
 * 22-px title offset. Client-side translation; no new syscall. */
typedef struct
{
    int x;
    int y;
} user32_POINT;

static BOOL user32_convert(HANDLE hwnd, void* pt, int to_client)
{
    if (!pt)
        return 0;
    int rect[4] = {0, 0, 0, 0};
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_GET_RECT), "D"((long long)(unsigned long long)hwnd),
                       "S"((long long)0 /* window rect */), "d"((long long)(unsigned long long)rect)
                     : "memory");
    if (!rv)
        return 0;
    user32_POINT* p = (user32_POINT*)pt;
    const int origin_x = rect[0] + 2;
    const int origin_y = rect[1] + 2 + 22;
    if (to_client)
    {
        p->x -= origin_x;
        p->y -= origin_y;
    }
    else
    {
        p->x += origin_x;
        p->y += origin_y;
    }
    return 1;
}

__declspec(dllexport) BOOL ScreenToClient(HANDLE hwnd, void* pt)
{
    return user32_convert(hwnd, pt, 1);
}
__declspec(dllexport) BOOL ClientToScreen(HANDLE hwnd, void* pt)
{
    return user32_convert(hwnd, pt, 0);
}

/* --- Parent / child --- */
__declspec(dllexport) HANDLE SetParent(HANDLE child, HANDLE parent)
{
    int cslot = user32_child_slot(child);
    if (cslot >= 0)
    {
        HANDLE prev = s_child_ctrls[cslot].parent;
        s_child_ctrls[cslot].parent = parent;
        return prev;
    }
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_SET_PARENT), "D"((long long)(unsigned long long)child),
                       "S"((long long)(unsigned long long)parent)
                     : "memory");
    return (HANDLE)(unsigned long long)rv;
}
__declspec(dllexport) HANDLE GetParent(HANDLE h)
{
    int cslot = user32_child_slot(h);
    if (cslot >= 0)
        return s_child_ctrls[cslot].parent;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_GET_PARENT), "D"((long long)(unsigned long long)h)
                     : "memory");
    return (HANDLE)(unsigned long long)rv;
}
__declspec(dllexport) HANDLE GetWindow(HANDLE h, UINT cmd)
{
    /* Win32 GW_HWNDNEXT=2, GW_HWNDPREV=3, GW_HWNDFIRST=0,
     * GW_HWNDLAST=1, GW_CHILD=5, GW_OWNER=4. Kernel enum uses
     * 0=Next, 1=Prev, 2=First, 3=Last, 4=Child, 5=Owner. Remap: */
    unsigned rel;
    switch (cmd)
    {
    case 2:
        rel = 0;
        break; /* NEXT */
    case 3:
        rel = 1;
        break; /* PREV */
    case 0:
        rel = 2;
        break; /* FIRST */
    case 1:
        rel = 3;
        break; /* LAST */
    case 5:
        rel = 4;
        break; /* CHILD */
    case 4:
        rel = 5;
        break; /* OWNER */
    default:
        return (HANDLE)0;
    }
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_GET_RELATED), "D"((long long)(unsigned long long)h), "S"((long long)rel)
                     : "memory");
    return (HANDLE)(unsigned long long)rv;
}

/* --- Focus --- */
__declspec(dllexport) HANDLE SetFocus(HANDLE h)
{
    /* Top-level windows are focused by the kernel; child controls by
     * the userland focus model (user32_dlg_focus_impl.h). */
    return user32_set_focus_impl(h);
}
__declspec(dllexport) HANDLE GetFocus(void)
{
    return user32_get_focus_impl();
}

/* --- Caret --- */
static long long user32_caret_op_raw(unsigned op, long long arg1, long long arg2, long long arg3)
{
    register long long r10_a3 asm("r10") = arg3;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_CARET), "D"((long long)op), "S"(arg1), "d"(arg2), "r"(r10_a3)
                     : "memory");
    return rv;
}
static BOOL user32_caret_op(unsigned op, long long arg1, long long arg2, long long arg3)
{
    return user32_caret_op_raw(op, arg1, arg2, arg3) ? 1 : 0;
}
__declspec(dllexport) BOOL CreateCaret(HANDLE hwnd, HANDLE bitmap, int width, int height)
{
    (void)bitmap;
    return user32_caret_op(0, (long long)(unsigned)width, (long long)(unsigned)height,
                           (long long)(unsigned long long)hwnd);
}
__declspec(dllexport) BOOL DestroyCaret(void)
{
    return user32_caret_op(1, 0, 0, 0);
}
__declspec(dllexport) BOOL SetCaretPos(int x, int y)
{
    return user32_caret_op(2, (long long)(unsigned)x, (long long)(unsigned)y, 0);
}
__declspec(dllexport) BOOL ShowCaret(HANDLE hwnd)
{
    (void)hwnd;
    return user32_caret_op(3, 0, 0, 0);
}
__declspec(dllexport) BOOL HideCaret(HANDLE hwnd)
{
    (void)hwnd;
    return user32_caret_op(4, 0, 0, 0);
}
__declspec(dllexport) UINT GetCaretBlinkTime(void)
{
    return (UINT)user32_caret_op_raw(5, 0, 0, 0);
}
__declspec(dllexport) BOOL SetCaretBlinkTime(UINT period)
{
    return user32_caret_op(6, (long long)(unsigned long long)period, 0, 0);
}

/* --- MessageBeep / Beep --- */
__declspec(dllexport) BOOL MessageBeep(UINT type)
{
    /* Win32 MessageBeep(type) plays the system sound associated
     * with type; in v1 we always beep at 800Hz for 100ms. */
    (void)type;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_BEEP), "D"((long long)0 /* default freq */),
                       "S"((long long)0 /* default dur */)
                     : "memory");
    return rv ? 1 : 0;
}
__declspec(dllexport) BOOL Beep(DWORD freq, DWORD dur)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_BEEP), "D"((long long)freq), "S"((long long)dur)
                     : "memory");
    return rv ? 1 : 0;
}

/* GWL_STYLE / GWL_EXSTYLE remap is handled inside
 * user32_slot_from_index (shared with GetWindowLongPtrA); no
 * separate wrappers needed here. */

/* --- Menu API ---
 * HMENU is a userland-allocated struct held in the per-process
 * bump pool below. Submenu marshaling across the SYS_WIN_TRACK_POPUP
 * syscall flattens the HMENU tree (depth-first) into the kernel's
 * fixed-size flat array, with parent rows carrying child_index /
 * child_count back-references into the same array. Depth is capped
 * at the kernel's kMenuMaxStack (4 panels).
 *
 * SetMenu/GetMenu/GetSystemMenu keep the HWND->HMENU association in
 * a small userland-side table (s_window_menus below); the kernel
 * compositor owns the window chrome, so the HMENU here is purely the
 * client-side data model that a PE can round-trip. DrawMenuBar
 * notifies the kernel controls dispatcher (WIN_CTRL_OP_DRAW_MENU_BAR)
 * and invalidates the window so the chrome repaints.
 * LoadMenu remains a stub because resource-loaded menus are out of
 * scope. */

#define USER32_MENU_CAP 64
#define USER32_MENU_ITEM_CAP 32
#define USER32_MENU_LABEL_CAP 32
#define USER32_MENU_MAGIC 0x756E4D48u /* 'HMnu' */

#define USER32_MF_GRAYED 0x0001u
#define USER32_MF_DISABLED 0x0002u
#define USER32_MF_CHECKED 0x0008u
#define USER32_MF_POPUP 0x0010u
#define USER32_MF_SEPARATOR 0x0800u

/* TPM_* flag bits — mirror kTpFlag* in
 * kernel/subsystems/win32/window_syscall.cpp. The kernel honours
 * RETURNCMD / NONOTIFY / *ALIGN; other bits are accepted but
 * inert in v0 (e.g. TPM_LEFTBUTTON / TPM_RIGHTBUTTON only matter
 * once the mouse-reader filters menu activation by which button
 * fired the click, which still defaults to left). */
#define USER32_TPM_LEFTBUTTON 0x0000u
#define USER32_TPM_RIGHTBUTTON 0x0002u
#define USER32_TPM_LEFTALIGN 0x0000u
#define USER32_TPM_CENTERALIGN 0x0004u
#define USER32_TPM_RIGHTALIGN 0x0008u
#define USER32_TPM_TOPALIGN 0x0000u
#define USER32_TPM_VCENTERALIGN 0x0010u
#define USER32_TPM_BOTTOMALIGN 0x0020u
#define USER32_TPM_NONOTIFY 0x0080u
#define USER32_TPM_RETURNCMD 0x0100u

/* Kernel mirror — must agree with kMenuItemFlag* in
 * kernel/drivers/video/menu.h. */
#define USER32_KMENU_FLAG_DISABLED 0x1u
#define USER32_KMENU_FLAG_CHECKED 0x2u
#define USER32_KMENU_FLAG_SUBMENU 0x4u
#define USER32_KMENU_FLAG_SEPARATOR 0x8u

struct user32_menu_item
{
    unsigned action_id;
    unsigned flags;                    /* kernel kMenuItemFlag* form */
    char label[USER32_MENU_LABEL_CAP]; /* NUL-terminated */
    HANDLE submenu;                    /* nullable */
};

struct user32_menu
{
    unsigned magic;    /* USER32_MENU_MAGIC when in use */
    unsigned is_popup; /* 1 if CreatePopupMenu, 0 if CreateMenu */
    unsigned count;
    unsigned long long k_handle; /* kernel controls_dispatch menu handle */
    struct user32_menu_item items[USER32_MENU_ITEM_CAP];
};

static struct user32_menu s_menus[USER32_MENU_CAP];

static struct user32_menu* user32_menu_resolve(HANDLE h)
{
    if (!h)
        return 0;
    long long idx_signed = (long long)(unsigned long long)h - 1; /* match HWND-style +1 bias */
    if (idx_signed < 0 || idx_signed >= USER32_MENU_CAP)
        return 0;
    struct user32_menu* m = &s_menus[(unsigned)idx_signed];
    if (m->magic != USER32_MENU_MAGIC)
        return 0;
    return m;
}

static void user32_menu_sync_append_kernel(struct user32_menu* m, UINT flags, unsigned long long item_id,
                                           const char* text)
{
    if (!m || m->k_handle == 0ULL)
        return;
    struct user32_win_controls_req creq;
    user32_zero_mem(&creq, (unsigned int)sizeof(creq));
    creq.abi_version = WIN_CTRL_ABI_VERSION;
    creq.handle = m->k_handle;
    creq.flags =
        flags & (USER32_MF_GRAYED | USER32_MF_DISABLED | USER32_MF_CHECKED | USER32_MF_POPUP | USER32_MF_SEPARATOR);
    if ((flags & USER32_MF_POPUP) != 0u)
    {
        struct user32_menu* sub = user32_menu_resolve((HANDLE)item_id);
        if (!sub || sub->k_handle == 0ULL)
            return;
        creq.aux_handle = sub->k_handle;
        if (text)
            user32_strcpy_ascii(creq.label, 48u, text);
        if (user32_controls_syscall(WIN_CTRL_OP_APPEND_MENU_ITEM, &creq) == 0LL && creq.out_handle != 0ULL)
        {
            /* Track the newly migrated kernel submenu handle so subsequent
             * AppendMenu*(sub, ...) and TrackPopupMenu(sub, ...) target the submenu. */
            sub->k_handle = creq.out_handle;
        }
        return;
    }
    creq.aux_handle = (unsigned long long)(item_id & 0xFFFFFFFFULL);
    if (text && (flags & USER32_MF_SEPARATOR) == 0u)
        user32_strcpy_ascii(creq.label, 48u, text);
    (void)user32_controls_syscall(WIN_CTRL_OP_APPEND_MENU_ITEM, &creq);
}

static HANDLE user32_menu_alloc(unsigned is_popup)
{
    for (unsigned i = 0; i < USER32_MENU_CAP; ++i)
    {
        if (s_menus[i].magic == 0)
        {
            s_menus[i].magic = USER32_MENU_MAGIC;
            s_menus[i].is_popup = is_popup;
            s_menus[i].count = 0;
            s_menus[i].k_handle = 0ULL;
            for (unsigned j = 0; j < USER32_MENU_ITEM_CAP; ++j)
            {
                s_menus[i].items[j].action_id = 0;
                s_menus[i].items[j].flags = 0;
                s_menus[i].items[j].label[0] = '\0';
                s_menus[i].items[j].submenu = (HANDLE)0;
            }
            struct user32_win_controls_req creq;
            user32_zero_mem(&creq, (unsigned int)sizeof(creq));
            creq.abi_version = WIN_CTRL_ABI_VERSION;
            const unsigned int op = is_popup ? WIN_CTRL_OP_CREATE_POPUP_MENU : WIN_CTRL_OP_CREATE_MENU;
            if (user32_controls_syscall(op, &creq) == 0LL)
                s_menus[i].k_handle = creq.out_handle;
            return (HANDLE)(unsigned long long)(i + 1);
        }
    }
    return (HANDLE)0;
}

/* Parse standard (version 0) or MENUEX (version 1) RT_MENU resource bytes
 * into a user32 HMENU tree. Bounds-checked against `size` at every read. */
static unsigned user32_menu_parse_std(HANDLE hmenu, const unsigned char* data, unsigned size, unsigned pos, int depth)
{
    struct user32_menu* m = user32_menu_resolve(hmenu);
    if (!m || depth > 4)
        return size;
    while (pos + 2u <= size)
    {
        unsigned flags = (unsigned)duet_res_u16(data + pos);
        pos += 2u;
        unsigned id = 0u;
        int is_popup = ((flags & 0x0010u /* MF_POPUP */) != 0u) ? 1 : 0;
        if (!is_popup)
        {
            if (pos + 2u > size)
                break;
            id = (unsigned)duet_res_u16(data + pos);
            pos += 2u;
        }
        char label[USER32_MENU_LABEL_CAP];
        unsigned li = 0u;
        while (pos + 2u <= size)
        {
            unsigned short ch = duet_res_u16(data + pos);
            pos += 2u;
            if (ch == 0u)
                break;
            if (li + 1u < USER32_MENU_LABEL_CAP)
                label[li++] = (ch < 0x80u) ? (char)ch : '?';
        }
        label[li] = '\0';
        HANDLE sub = (HANDLE)0;
        if (is_popup)
        {
            sub = user32_menu_alloc(1);
            if (sub)
                pos = user32_menu_parse_std(sub, data, size, pos, depth + 1);
            else
                break;
        }
        if (m->count < USER32_MENU_ITEM_CAP)
        {
            struct user32_menu_item* it = &m->items[m->count++];
            it->action_id = is_popup ? 0u : id;
            it->flags = 0u;
            if ((flags & (USER32_MF_GRAYED | USER32_MF_DISABLED)) != 0u)
                it->flags |= USER32_KMENU_FLAG_DISABLED;
            if ((flags & USER32_MF_CHECKED) != 0u)
                it->flags |= USER32_KMENU_FLAG_CHECKED;
            if (is_popup)
                it->flags |= USER32_KMENU_FLAG_SUBMENU;
            if (!is_popup && id == 0u && li == 0u)
                it->flags |= USER32_KMENU_FLAG_SEPARATOR;
            user32_strcpy_ascii(it->label, USER32_MENU_LABEL_CAP, label);
            it->submenu = sub;
        }
        if ((flags & 0x0080u /* MF_END */) != 0u)
            break;
    }
    return pos;
}

static unsigned user32_menu_parse_ex(HANDLE hmenu, const unsigned char* data, unsigned size, unsigned pos, int depth)
{
    struct user32_menu* m = user32_menu_resolve(hmenu);
    if (!m || depth > 4)
        return size;
    while (pos + 14u <= size)
    {
        unsigned dtype = duet_res_u32(data + pos);
        unsigned dstate = duet_res_u32(data + pos + 4u);
        unsigned id = duet_res_u32(data + pos + 8u);
        unsigned res_info = (unsigned)duet_res_u16(data + pos + 12u);
        pos += 14u;
        char label[USER32_MENU_LABEL_CAP];
        unsigned li = 0u;
        while (pos + 2u <= size)
        {
            unsigned short ch = duet_res_u16(data + pos);
            pos += 2u;
            if (ch == 0u)
                break;
            if (li + 1u < USER32_MENU_LABEL_CAP)
                label[li++] = (ch < 0x80u) ? (char)ch : '?';
        }
        label[li] = '\0';
        pos = (pos + 3u) & ~3u;
        int is_popup = ((res_info & 0x0001u) != 0u) ? 1 : 0;
        HANDLE sub = (HANDLE)0;
        if (is_popup)
        {
            if (pos + 4u > size)
                break;
            pos += 4u; /* dwHelpId */
            sub = user32_menu_alloc(1);
            if (sub)
                pos = user32_menu_parse_ex(sub, data, size, pos, depth + 1);
            else
                break;
        }
        if (m->count < USER32_MENU_ITEM_CAP)
        {
            struct user32_menu_item* it = &m->items[m->count++];
            it->action_id = is_popup ? 0u : id;
            it->flags = 0u;
            if ((dstate & 0x0003u) != 0u)
                it->flags |= USER32_KMENU_FLAG_DISABLED;
            if ((dstate & 0x0008u) != 0u)
                it->flags |= USER32_KMENU_FLAG_CHECKED;
            if (is_popup)
                it->flags |= USER32_KMENU_FLAG_SUBMENU;
            if ((dtype & 0x0800u) != 0u)
                it->flags |= USER32_KMENU_FLAG_SEPARATOR;
            user32_strcpy_ascii(it->label, USER32_MENU_LABEL_CAP, label);
            it->submenu = sub;
        }
        if ((res_info & 0x0080u) != 0u)
            break;
    }
    return pos;
}

static HANDLE user32_load_menu_key(HANDLE h, const DUET_RES_KEY* key)
{
    DUET_RES_VIEW view;
    if (!user32_string_view(h, &view))
        return (HANDLE)0;
    DUET_RES_KEY type = duet_res_key_id(DUET_RES_TYPE_MENU);
    unsigned int rva = 0u, size = 0u;
    if (!duet_res_find(&view, &type, key, 0u, 0, &rva, &size))
        return (HANDLE)0;
    const unsigned char* data = duet_res_at(&view, rva, size);
    if (!data || size < 4u)
        return (HANDLE)0;
    HANDLE hmenu = user32_menu_alloc(0);
    if (!hmenu)
        return (HANDLE)0;
    unsigned ver = (unsigned)duet_res_u16(data);
    unsigned hdr = (unsigned)duet_res_u16(data + 2u);
    unsigned pos = 4u + hdr;
    if (ver == 0u && pos <= size)
    {
        (void)user32_menu_parse_std(hmenu, data, size, pos, 0);
    }
    else if (ver == 1u && pos + 4u <= size)
    {
        (void)user32_menu_parse_ex(hmenu, data, size, pos + 4u, 0);
    }
    return hmenu;
}

static HANDLE user32_load_menu_a_impl(HANDLE h, const char* name)
{
    if (!name)
        return (HANDLE)0;
    unsigned long long raw = (unsigned long long)name;
    if ((raw >> 16) == 0ULL)
    {
        DUET_RES_KEY key = duet_res_key_id((unsigned int)raw);
        return user32_load_menu_key(h, &key);
    }
    unsigned short wbuf[64];
    unsigned n = 0u;
    while (name[n] != '\0' && n < 64u)
    {
        wbuf[n] = (unsigned short)(unsigned char)name[n];
        ++n;
    }
    DUET_RES_KEY key = duet_res_key_name(wbuf, n);
    return user32_load_menu_key(h, &key);
}

static HANDLE user32_load_menu_w_impl(HANDLE h, const wchar_t16* name)
{
    if (!name)
        return (HANDLE)0;
    unsigned long long raw = (unsigned long long)name;
    if ((raw >> 16) == 0ULL)
    {
        DUET_RES_KEY key = duet_res_key_id((unsigned int)raw);
        return user32_load_menu_key(h, &key);
    }
    DUET_RES_KEY key = duet_res_key_name((const unsigned short*)name, duet_res_name_len((const unsigned short*)name));
    return user32_load_menu_key(h, &key);
}

/* Per-HWND menu association. The kernel owns the window object; this
 * table is the userland-side data model only, mapping an HWND to its
 * attached menubar HMENU (SetMenu/GetMenu) and to a lazily-synthesized
 * cached system menu (GetSystemMenu). Linear scan, matching the
 * s_classes idiom — windows with menus are few. */
#define USER32_WINDOW_MENU_CAP 32

struct user32_window_menu
{
    HANDLE hwnd;     /* 0 when the slot is free */
    HANDLE menu;     /* attached menubar HMENU, or 0 */
    HANDLE sys_menu; /* cached GetSystemMenu HMENU, or 0 */
};

static struct user32_window_menu s_window_menus[USER32_WINDOW_MENU_CAP];

/* Find the slot for `hwnd`, optionally allocating one. Returns 0 when
 * the table is full and `create` was requested, or when no slot exists
 * and `create` is 0. */
static struct user32_window_menu* user32_window_menu_slot(HANDLE hwnd, int create)
{
    if (!hwnd)
        return 0;
    for (unsigned i = 0; i < USER32_WINDOW_MENU_CAP; ++i)
    {
        if (s_window_menus[i].hwnd == hwnd)
            return &s_window_menus[i];
    }
    if (!create)
        return 0;
    for (unsigned i = 0; i < USER32_WINDOW_MENU_CAP; ++i)
    {
        if (s_window_menus[i].hwnd == (HANDLE)0)
        {
            s_window_menus[i].hwnd = hwnd;
            s_window_menus[i].menu = (HANDLE)0;
            s_window_menus[i].sys_menu = (HANDLE)0;
            return &s_window_menus[i];
        }
    }
    return 0; /* table full */
}

static unsigned user32_menu_translate_flags(UINT mf)
{
    unsigned k = 0;
    if (mf & (USER32_MF_GRAYED | USER32_MF_DISABLED))
        k |= USER32_KMENU_FLAG_DISABLED;
    if (mf & USER32_MF_CHECKED)
        k |= USER32_KMENU_FLAG_CHECKED;
    if (mf & USER32_MF_SEPARATOR)
        k |= USER32_KMENU_FLAG_SEPARATOR;
    if (mf & USER32_MF_POPUP)
        k |= USER32_KMENU_FLAG_SUBMENU;
    return k;
}

__declspec(dllexport) HANDLE CreateMenu(void)
{
    return user32_menu_alloc(0);
}
__declspec(dllexport) HANDLE CreatePopupMenu(void)
{
    return user32_menu_alloc(1);
}
__declspec(dllexport) BOOL DestroyMenu(HANDLE menu)
{
    struct user32_menu* m = user32_menu_resolve(menu);
    if (!m)
        return 0;
    /* Recursively destroy submenus referenced via MF_POPUP. */
    for (unsigned i = 0; i < m->count; ++i)
    {
        if (m->items[i].submenu)
            DestroyMenu(m->items[i].submenu);
    }
    if (m->k_handle != 0ULL)
    {
        struct user32_win_controls_req creq;
        user32_zero_mem(&creq, (unsigned int)sizeof(creq));
        creq.abi_version = WIN_CTRL_ABI_VERSION;
        creq.handle = m->k_handle;
        (void)user32_controls_syscall(WIN_CTRL_OP_DESTROY_MENU, &creq);
    }
    m->magic = 0;
    m->count = 0;
    m->k_handle = 0ULL;
    return 1;
}
/* Menubar association — userland data-model + kernel controls_dispatch sync. */
__declspec(dllexport) HANDLE GetMenu(HANDLE hwnd)
{
    struct user32_window_menu* slot = user32_window_menu_slot(hwnd, 0);
    return slot ? slot->menu : (HANDLE)0;
}
__declspec(dllexport) BOOL SetMenu(HANDLE hwnd, HANDLE menu)
{
    if (!hwnd)
        return 0;
    /* Win32: child windows cannot own a menu bar (SetMenu fails with
     * ERROR_CHILD_WINDOW_MENU). Our child handles are userland-only and
     * never resolve kernel-side either, so refuse before touching state. */
    if (user32_is_child_handle(hwnd))
        return 0;
    /* SetMenu(hwnd, NULL) clears the association. Only allocate a slot
     * when there is actually a menu to store. */
    struct user32_window_menu* slot = user32_window_menu_slot(hwnd, menu ? 1 : 0);
    if (!slot)
        return menu ? 0 : 1; /* table full only matters when storing */
    slot->menu = menu;
    {
        struct user32_menu* m = menu ? user32_menu_resolve(menu) : 0;
        if (!menu || (m && m->k_handle != 0ULL))
        {
            struct user32_win_controls_req creq;
            user32_zero_mem(&creq, (unsigned int)sizeof(creq));
            creq.abi_version = WIN_CTRL_ABI_VERSION;
            creq.hwnd = (unsigned long long)hwnd;
            creq.handle = m ? m->k_handle : 0ULL;
            (void)user32_controls_syscall(WIN_CTRL_OP_SET_MENU, &creq);
        }
    }
    return 1;
}
__declspec(dllexport) HANDLE GetSubMenu(HANDLE menu, int pos)
{
    struct user32_menu* m = user32_menu_resolve(menu);
    if (!m || pos < 0 || (unsigned)pos >= m->count)
        return (HANDLE)0;
    return m->items[(unsigned)pos].submenu;
}
__declspec(dllexport) int GetMenuItemCount(HANDLE menu)
{
    struct user32_menu* m = user32_menu_resolve(menu);
    return m ? (int)m->count : -1;
}
__declspec(dllexport) UINT GetMenuItemID(HANDLE menu, int pos)
{
    struct user32_menu* m = user32_menu_resolve(menu);
    if (!m || pos < 0 || (unsigned)pos >= m->count)
        return 0xFFFFFFFFu;
    return m->items[(unsigned)pos].action_id;
}
__declspec(dllexport) UINT GetMenuState(HANDLE menu, UINT id, UINT flags)
{
    struct user32_menu* m = user32_menu_resolve(menu);
    if (!m)
        return 0xFFFFFFFFu;
    /* MF_BYPOSITION (0x400) flips lookup mode. */
    const unsigned by_pos = (flags & 0x400) != 0;
    for (unsigned i = 0; i < m->count; ++i)
    {
        const unsigned key = by_pos ? i : m->items[i].action_id;
        if (key == id)
        {
            unsigned r = 0;
            if (m->items[i].flags & USER32_KMENU_FLAG_DISABLED)
                r |= USER32_MF_DISABLED;
            if (m->items[i].flags & USER32_KMENU_FLAG_CHECKED)
                r |= USER32_MF_CHECKED;
            if (m->items[i].flags & USER32_KMENU_FLAG_SEPARATOR)
                r |= USER32_MF_SEPARATOR;
            if (m->items[i].submenu)
                r |= USER32_MF_POPUP;
            return r;
        }
    }
    return 0xFFFFFFFFu;
}
__declspec(dllexport) BOOL AppendMenuA(HANDLE menu, UINT flags, unsigned long long item_id, const char* text)
{
    struct user32_menu* m = user32_menu_resolve(menu);
    if (!m || m->count >= USER32_MENU_ITEM_CAP)
        return 0;
    struct user32_menu_item* it = &m->items[m->count];
    it->action_id = (unsigned)(item_id & 0xFFFFFFFFu);
    it->flags = user32_menu_translate_flags(flags);
    if (flags & USER32_MF_POPUP)
    {
        /* When MF_POPUP is set, `text` is actually an HMENU. */
        it->submenu = (HANDLE)(unsigned long long)item_id; /* MSDN quirk */
        /* Action_id of a popup row is the submenu HMENU's value;
         * the kernel side treats it as an opaque pass-through. */
        it->label[0] = '\0';
        if (text)
            user32_strcpy_ascii(it->label, USER32_MENU_LABEL_CAP, text);
    }
    else
    {
        it->submenu = (HANDLE)0;
        it->label[0] = '\0';
        if (text && (flags & USER32_MF_SEPARATOR) == 0)
            user32_strcpy_ascii(it->label, USER32_MENU_LABEL_CAP, text);
    }
    ++m->count;
    user32_menu_sync_append_kernel(m, flags, item_id, text);
    return 1;
}
__declspec(dllexport) BOOL AppendMenuW(HANDLE menu, UINT flags, unsigned long long item_id, const wchar_t16* text)
{
    char buf[USER32_MENU_LABEL_CAP];
    buf[0] = '\0';
    if (text && (flags & USER32_MF_SEPARATOR) == 0)
    {
        unsigned i = 0;
        for (; i + 1 < USER32_MENU_LABEL_CAP && text[i]; ++i)
        {
            wchar_t16 wc = text[i];
            buf[i] = (wc < 0x80) ? (char)wc : '?';
        }
        buf[i] = '\0';
    }
    return AppendMenuA(menu, flags, item_id, buf);
}
/* GetSystemMenu — synthesize (and cache per HWND) a minimal system
 * menu using the same CreatePopupMenu/AppendMenu machinery a PE would
 * use. bRevert==TRUE destroys the cached copy and returns NULL, per
 * MSDN. The SC_* command ids match the Win32 ABI so a PE that handles
 * WM_SYSCOMMAND sees the expected values. */
#define USER32_SC_SIZE 0xF000u
#define USER32_SC_MOVE 0xF010u
#define USER32_SC_MINIMIZE 0xF020u
#define USER32_SC_MAXIMIZE 0xF030u
#define USER32_SC_CLOSE 0xF060u
#define USER32_SC_RESTORE 0xF120u

__declspec(dllexport) HANDLE GetSystemMenu(HANDLE hwnd, BOOL bRevert)
{
    if (!hwnd)
        return (HANDLE)0;
    struct user32_window_menu* slot = user32_window_menu_slot(hwnd, bRevert ? 0 : 1);
    if (bRevert)
    {
        /* Destroy the cached copy; the next non-revert call rebuilds
         * the default system menu. */
        if (slot && slot->sys_menu)
        {
            DestroyMenu(slot->sys_menu);
            slot->sys_menu = (HANDLE)0;
        }
        return (HANDLE)0;
    }
    if (!slot)
        return (HANDLE)0; /* table full */
    if (slot->sys_menu)
        return slot->sys_menu;

    HANDLE menu = CreatePopupMenu();
    if (!menu)
        return (HANDLE)0;
    AppendMenuA(menu, 0, USER32_SC_RESTORE, "&Restore");
    AppendMenuA(menu, 0, USER32_SC_MOVE, "&Move");
    AppendMenuA(menu, 0, USER32_SC_SIZE, "&Size");
    AppendMenuA(menu, 0, USER32_SC_MINIMIZE, "Mi&nimize");
    AppendMenuA(menu, 0, USER32_SC_MAXIMIZE, "Ma&ximize");
    AppendMenuA(menu, USER32_MF_SEPARATOR, 0, (const char*)0);
    AppendMenuA(menu, 0, USER32_SC_CLOSE, "&Close");
    slot->sys_menu = menu;
    return menu;
}
__declspec(dllexport) BOOL InsertMenuA(HANDLE menu, UINT pos, UINT flags, unsigned long long item_id, const char* text)
{
    struct user32_menu* m = user32_menu_resolve(menu);
    if (!m || m->count >= USER32_MENU_ITEM_CAP)
        return 0;
    /* MF_BYPOSITION (0x400): `pos` is an index, past the end appends.
     * Otherwise it names the item to insert before; unknown ids append. */
    unsigned at = 0;
    if ((flags & 0x400) != 0)
        at = (pos < m->count) ? pos : m->count;
    else
        while (at < m->count && m->items[at].action_id != pos)
            ++at;
    BOOL ok = AppendMenuA(menu, flags, item_id, text); /* appends at old end */
    if (!ok)
        return 0;
    /* Move the just-appended item to `at` if needed. */
    if (at != m->count - 1)
    {
        struct user32_menu_item tmp = m->items[m->count - 1];
        for (unsigned i = m->count - 1; i > at; --i)
            m->items[i] = m->items[i - 1];
        m->items[at] = tmp;
    }
    return 1;
}
__declspec(dllexport) BOOL InsertMenuW(HANDLE menu, UINT pos, UINT flags, unsigned long long item_id,
                                       const wchar_t16* text)
{
    char buf[USER32_MENU_LABEL_CAP];
    buf[0] = '\0';
    if (text && (flags & USER32_MF_SEPARATOR) == 0)
    {
        unsigned i = 0;
        for (; i + 1 < USER32_MENU_LABEL_CAP && text[i]; ++i)
        {
            wchar_t16 wc = text[i];
            buf[i] = (wc < 0x80) ? (char)wc : '?';
        }
        buf[i] = '\0';
    }
    return InsertMenuA(menu, pos, flags, item_id, buf);
}
__declspec(dllexport) BOOL RemoveMenu(HANDLE menu, UINT pos, UINT flags)
{
    struct user32_menu* m = user32_menu_resolve(menu);
    if (!m)
        return 0;
    const unsigned by_pos = (flags & 0x400) != 0;
    unsigned at = USER32_MENU_ITEM_CAP;
    for (unsigned i = 0; i < m->count; ++i)
    {
        const unsigned key = by_pos ? i : m->items[i].action_id;
        if (key == pos)
        {
            at = i;
            break;
        }
    }
    if (at == USER32_MENU_ITEM_CAP)
        return 0;
    for (unsigned i = at; i + 1 < m->count; ++i)
        m->items[i] = m->items[i + 1];
    --m->count;
    return 1;
}
__declspec(dllexport) BOOL DeleteMenu(HANDLE menu, UINT pos, UINT flags)
{
    /* DeleteMenu also frees the submenu it points at. */
    struct user32_menu* m = user32_menu_resolve(menu);
    if (!m)
        return 0;
    const unsigned by_pos = (flags & 0x400) != 0;
    for (unsigned i = 0; i < m->count; ++i)
    {
        const unsigned key = by_pos ? i : m->items[i].action_id;
        if (key == pos && m->items[i].submenu)
        {
            DestroyMenu(m->items[i].submenu);
            m->items[i].submenu = (HANDLE)0;
            break;
        }
    }
    return RemoveMenu(menu, pos, flags);
}
__declspec(dllexport) BOOL EnableMenuItem(HANDLE menu, UINT id, UINT flags)
{
    struct user32_menu* m = user32_menu_resolve(menu);
    if (!m)
        return 0xFFFFFFFFu;
    const unsigned by_pos = (flags & 0x400) != 0;
    const unsigned want_disabled = (flags & (USER32_MF_GRAYED | USER32_MF_DISABLED)) != 0;
    for (unsigned i = 0; i < m->count; ++i)
    {
        const unsigned key = by_pos ? i : m->items[i].action_id;
        if (key == id)
        {
            const unsigned prev = (m->items[i].flags & USER32_KMENU_FLAG_DISABLED) ? 1u : 0u;
            if (want_disabled)
                m->items[i].flags |= USER32_KMENU_FLAG_DISABLED;
            else
                m->items[i].flags &= ~USER32_KMENU_FLAG_DISABLED;
            if (m->k_handle != 0ULL && m->items[i].action_id != 0u)
            {
                struct user32_win_controls_req creq;
                user32_zero_mem(&creq, (unsigned int)sizeof(creq));
                creq.abi_version = WIN_CTRL_ABI_VERSION;
                creq.handle = m->k_handle;
                creq.item_id = m->items[i].action_id;
                creq.flags = want_disabled ? USER32_MF_GRAYED : 0u;
                (void)user32_controls_syscall(WIN_CTRL_OP_ENABLE_MENU_ITEM, &creq);
            }
            return prev;
        }
    }
    return 0xFFFFFFFFu;
}
__declspec(dllexport) DWORD CheckMenuItem(HANDLE menu, UINT id, UINT flags)
{
    struct user32_menu* m = user32_menu_resolve(menu);
    if (!m)
        return 0xFFFFFFFFu;
    const unsigned by_pos = (flags & 0x400) != 0;
    const unsigned want_checked = (flags & USER32_MF_CHECKED) != 0;
    for (unsigned i = 0; i < m->count; ++i)
    {
        const unsigned key = by_pos ? i : m->items[i].action_id;
        if (key == id)
        {
            const unsigned prev = (m->items[i].flags & USER32_KMENU_FLAG_CHECKED) ? USER32_MF_CHECKED : 0u;
            if (want_checked)
                m->items[i].flags |= USER32_KMENU_FLAG_CHECKED;
            else
                m->items[i].flags &= ~USER32_KMENU_FLAG_CHECKED;
            if (m->k_handle != 0ULL && m->items[i].action_id != 0u)
            {
                struct user32_win_controls_req creq;
                user32_zero_mem(&creq, (unsigned int)sizeof(creq));
                creq.abi_version = WIN_CTRL_ABI_VERSION;
                creq.handle = m->k_handle;
                creq.item_id = m->items[i].action_id;
                creq.flags = want_checked ? USER32_MF_CHECKED : 0u;
                (void)user32_controls_syscall(WIN_CTRL_OP_CHECK_MENU_ITEM, &creq);
            }
            return prev;
        }
    }
    return 0xFFFFFFFFu;
}
__declspec(dllexport) BOOL ModifyMenuA(HANDLE menu, UINT pos, UINT flags, unsigned long long item_id, const char* text)
{
    /* Replace the item at `pos`/id with new text/flags. */
    struct user32_menu* m = user32_menu_resolve(menu);
    if (!m)
        return 0;
    const unsigned by_pos = (flags & 0x400) != 0;
    for (unsigned i = 0; i < m->count; ++i)
    {
        const unsigned key = by_pos ? i : m->items[i].action_id;
        if (key == pos)
        {
            m->items[i].flags = user32_menu_translate_flags(flags);
            m->items[i].action_id = (unsigned)(item_id & 0xFFFFFFFFu);
            m->items[i].label[0] = '\0';
            if (text && (flags & USER32_MF_SEPARATOR) == 0)
                user32_strcpy_ascii(m->items[i].label, USER32_MENU_LABEL_CAP, text);
            return 1;
        }
    }
    return 0;
}
__declspec(dllexport) BOOL ModifyMenuW(HANDLE menu, UINT pos, UINT flags, unsigned long long item_id,
                                       const wchar_t16* text)
{
    char buf[USER32_MENU_LABEL_CAP];
    buf[0] = '\0';
    if (text && (flags & USER32_MF_SEPARATOR) == 0)
    {
        unsigned i = 0;
        for (; i + 1 < USER32_MENU_LABEL_CAP && text[i]; ++i)
        {
            wchar_t16 wc = text[i];
            buf[i] = (wc < 0x80) ? (char)wc : '?';
        }
        buf[i] = '\0';
    }
    return ModifyMenuA(menu, pos, flags, item_id, buf);
}

/* Wire format the kernel expects (mirror of TpReqWire / TpItemWire
 * in kernel/subsystems/win32/window_syscall.cpp). MUST match.
 *
 * Flat-array submenu marshaling: items are laid out as one flat
 * array. The first `root_count` items are the root menu; subsequent
 * items are the depth-first-flattened children of submenu rows.
 * Each submenu-flagged item carries `child_index` (start of its
 * children in the same flat array; -1 means none) and `child_count`.
 *
 * Depth cap mirrors the kernel's kMenuMaxStack = 4 panels (root +
 * 3 submenus); any HMENU nested deeper is rejected by the thunk
 * before issuing the syscall. */
#define USER32_TP_LABEL_CAP 32
#define USER32_TP_MAX_ITEMS 32
#define USER32_TP_MAX_DEPTH 4

struct user32_tp_item
{
    unsigned action_id;
    unsigned flags;
    int child_index; /* -1 = no children */
    unsigned child_count;
    char label[USER32_TP_LABEL_CAP];
};

struct user32_tp_req
{
    unsigned count;      /* total items in the flat array */
    unsigned root_count; /* first `root_count` items form the root menu */
    unsigned flags;
    int screen_x, screen_y;
    unsigned long long hwnd_biased;
    struct user32_tp_item items[USER32_TP_MAX_ITEMS];
};

/* Depth-first flatten of a userland menu tree into the wire array.
 *
 * Lays the input HMENU's items at `out_start` first, then for every
 * row with a submenu, recursively appends its children to the tail
 * and patches the parent's child_index back to that tail offset.
 * Forward-only layout matches the kernel's "child_index > parent"
 * validation.
 *
 * Returns 1 on success, 0 if the layout would exceed the flat-array
 * cap or the depth cap. `*out_used` is the total items emitted so
 * far; the caller seeds it with the root count and the function
 * grows it as submenus get appended.
 */
static int user32_tp_flatten(struct user32_menu* m, struct user32_tp_req* req, unsigned out_start, unsigned* out_used,
                             unsigned depth)
{
    if (depth > USER32_TP_MAX_DEPTH)
        return 0;
    /* Copy this panel's items into the slots reserved by the caller. */
    for (unsigned i = 0; i < m->count; ++i)
    {
        const unsigned slot = out_start + i;
        if (slot >= USER32_TP_MAX_ITEMS)
            return 0;
        req->items[slot].action_id = m->items[i].action_id;
        req->items[slot].flags = m->items[i].flags;
        req->items[slot].child_index = -1;
        req->items[slot].child_count = 0;
        unsigned j = 0;
        for (; j + 1 < USER32_TP_LABEL_CAP && m->items[i].label[j]; ++j)
            req->items[slot].label[j] = m->items[i].label[j];
        req->items[slot].label[j] = '\0';
    }
    /* Now walk again to emit children depth-first. We do this in a
     * second pass so all of THIS panel's slots are stable before any
     * recursion bumps `*out_used`. */
    for (unsigned i = 0; i < m->count; ++i)
    {
        struct user32_menu* child = m->items[i].submenu ? user32_menu_resolve(m->items[i].submenu) : 0;
        if (!child || child->count == 0)
        {
            /* MF_POPUP set without a real submenu (null pointer,
             * dangling HMENU, or zero-row child) — strip the flag
             * so the kernel doesn't see a submenu row that points
             * nowhere. */
            req->items[out_start + i].flags &= ~USER32_KMENU_FLAG_SUBMENU;
            continue;
        }
        const unsigned child_at = *out_used;
        if (child_at + child->count > USER32_TP_MAX_ITEMS)
            return 0;
        req->items[out_start + i].child_index = (int)child_at;
        req->items[out_start + i].child_count = child->count;
        *out_used += child->count;
        if (!user32_tp_flatten(child, req, child_at, out_used, depth + 1))
            return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL TrackPopupMenu(HANDLE menu, UINT flags, int x, int y, int reserved, HANDLE hwnd, void* rect)
{
    (void)reserved;
    (void)rect;
    struct user32_menu* m = user32_menu_resolve(menu);
    if (!m || !m->is_popup || m->count == 0)
        return 0;
    if (m->count > USER32_TP_MAX_ITEMS)
        return 0;
    struct user32_tp_req req;
    /* Zero the whole request so kernel-side validation sees
     * child_index = 0 / child_count = 0 for any slot we don't
     * touch (the kernel rejects 0 < self, so unwritten slots can't
     * masquerade as valid back-pointers). */
    for (unsigned i = 0; i < sizeof(req); ++i)
        ((unsigned char*)&req)[i] = 0;
    req.root_count = m->count;
    req.flags = flags;
    req.screen_x = x;
    req.screen_y = y;
    req.hwnd_biased = (unsigned long long)hwnd;
    /* Seed `count` with the root population, then let the
     * depth-first walker grow it as it emits each submenu. */
    unsigned used = m->count;
    if (!user32_tp_flatten(m, &req, 0, &used, 1))
        return 0;
    req.count = used;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_TRACK_POPUP), "D"((long long)(unsigned long long)&req),
                       "S"((long long)USER32_TP_MAX_ITEMS)
                     : "memory");
    if (m->k_handle != 0ULL)
    {
        struct user32_win_controls_req creq;
        user32_zero_mem(&creq, (unsigned int)sizeof(creq));
        creq.abi_version = WIN_CTRL_ABI_VERSION;
        creq.handle = m->k_handle;
        /* Kernel-side bookkeeping validates the HWND against the
         * compositor (fail closed); a userland child handle never
         * resolves, so report the owning top-level window instead. */
        creq.hwnd = (unsigned long long)user32_toplevel_owner(hwnd);
        creq.flags = (flags & 0x01FFu) | USER32_TPM_NONOTIFY;
        creq.x = x;
        creq.y = y;
        creq.sub_op = (rv != 0LL) ? WIN_CTRL_POPUP_MODE_CMD_ID : WIN_CTRL_POPUP_MODE_CANCEL;
        creq.item_id = (unsigned int)(unsigned long long)rv;
        (void)user32_controls_syscall(WIN_CTRL_OP_TRACK_POPUP_MENU, &creq);
    }
    return (BOOL)(unsigned long)rv;
}
__declspec(dllexport) BOOL TrackPopupMenuEx(HANDLE menu, UINT flags, int x, int y, HANDLE hwnd, void* params)
{
    /* TPMPARAMS exclude-rect is ignored in v0. */
    (void)params;
    return TrackPopupMenu(menu, flags, x, y, 0, hwnd, (void*)0);
}
__declspec(dllexport) BOOL DrawMenuBar(HANDLE hwnd)
{
    if (hwnd)
    {
        struct user32_win_controls_req creq;
        user32_zero_mem(&creq, (unsigned int)sizeof(creq));
        creq.abi_version = WIN_CTRL_ABI_VERSION;
        creq.hwnd = (unsigned long long)hwnd;
        (void)user32_controls_syscall(WIN_CTRL_OP_DRAW_MENU_BAR, &creq);

        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)SYS_WIN_INVALIDATE), "D"((long long)(unsigned long long)hwnd),
                           "S"((long long)1)
                         : "memory");
        (void)rv;
    }
    return 1;
}

/* --- Charset / virtual-key conversion ---
 *
 * MapVirtualKey converts between virtual-key codes (VK_*), PS/2
 * set-1 scan codes, and character codes. The mapping is keyboard-
 * layout-dependent on real Windows; MapVirtualKey commits to the US
 * layout (see the marker below) and MapVirtualKeyEx adds only the
 * letter swaps of the German and French layouts.
 *
 * Supported `type` selectors:
 *   MAPVK_VK_TO_VSC  (0): VK_* -> PS/2 set-1 scan code (or 0 if no
 *                          unambiguous mapping).
 *   MAPVK_VSC_TO_VK  (1): PS/2 scan code -> VK_*.
 *   MAPVK_VK_TO_CHAR (2): VK_* -> UPPERCASE printable char on US
 *                          layout (low 16 bits). Non-printable
 *                          VK_* (modifiers, function keys) returns
 *                          0.
 *   MAPVK_VSC_TO_VK_EX (3): scan -> VK with extended info, same
 *                            mapping as MAPVK_VSC_TO_VK in v0
 *                            (we don't carry extended-key state).
 *
 * Layout awareness: the kernel owns the keyboard layouts (PS/2 and HID
 * translators share one active layout). MapVirtualKey asks it for the
 * active layout's scancode -> ASCII tables through SYS_WIN32_EXT_OP op
 * 8 (KbdLayout) and resolves letters, top-row digits and OEM
 * punctuation through them (user32_kbd_layout.h); MapVirtualKeyEx does
 * the same for the layout an explicit HKL names (US, UK, US-Dvorak,
 * German, French, Spanish, Colemak). Position-only keys keep the fixed
 * tables below, as on every Windows layout. The kernel's layouts have
 * ASCII characters only and no dead keys, and op 8 returns their plain
 * and Shift tables, so MapVirtualKey reports the base character of a key
 * and knows nothing of its AltGr character. */

#ifndef MAPVK_VK_TO_VSC
#define MAPVK_VK_TO_VSC 0u
#define MAPVK_VSC_TO_VK 1u
#define MAPVK_VK_TO_CHAR 2u
#define MAPVK_VSC_TO_VK_EX 3u
#endif

/* PS/2 set-1 scan codes for VK_A..VK_Z (index = VK - 'A'). */
static const unsigned char k_vk_alpha_to_vsc[26] = {
    0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23, /* A B C D E F G H */
    0x17, 0x24, 0x25, 0x26, 0x32, 0x31, 0x18, 0x19, /* I J K L M N O P */
    0x10, 0x13, 0x1F, 0x14, 0x16, 0x2F, 0x11, 0x2D, /* Q R S T U V W X */
    0x15, 0x2C                                      /* Y Z */
};
/* PS/2 set-1 scan codes for VK_0..VK_9 (top row, index = VK - '0'). */
static const unsigned char k_vk_digit_to_vsc[10] = {0x0B, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A};

static UINT vk_to_vsc(UINT vk)
{
    if (vk >= 'A' && vk <= 'Z')
        return k_vk_alpha_to_vsc[vk - 'A'];
    if (vk >= '0' && vk <= '9')
        return k_vk_digit_to_vsc[vk - '0'];
    /* Numpad VK_NUMPAD0..9 (0x60..0x69). */
    if (vk >= 0x60 && vk <= 0x69)
    {
        static const unsigned char k_numpad[10] = {0x52, 0x4F, 0x50, 0x51, 0x4B, 0x4C, 0x4D, 0x47, 0x48, 0x49};
        return k_numpad[vk - 0x60];
    }
    switch (vk)
    {
    case 0x08:
        return 0x0E; /* VK_BACK     */
    case 0x09:
        return 0x0F; /* VK_TAB      */
    case 0x0D:
        return 0x1C; /* VK_RETURN   */
    case 0x10:
        return 0x2A; /* VK_SHIFT    -> left shift */
    case 0x11:
        return 0x1D; /* VK_CONTROL  -> left ctrl  */
    case 0x12:
        return 0x38; /* VK_MENU     -> left alt   */
    case 0x14:
        return 0x3A; /* VK_CAPITAL  */
    case 0x1B:
        return 0x01; /* VK_ESCAPE   */
    case 0x20:
        return 0x39; /* VK_SPACE    */
    case 0x21:
        return 0x49; /* VK_PRIOR    (pgup, numpad) */
    case 0x22:
        return 0x51; /* VK_NEXT     (pgdn, numpad) */
    case 0x23:
        return 0x4F; /* VK_END      */
    case 0x24:
        return 0x47; /* VK_HOME     */
    case 0x25:
        return 0x4B; /* VK_LEFT     */
    case 0x26:
        return 0x48; /* VK_UP       */
    case 0x27:
        return 0x4D; /* VK_RIGHT    */
    case 0x28:
        return 0x50; /* VK_DOWN     */
    case 0x2D:
        return 0x52; /* VK_INSERT   */
    case 0x2E:
        return 0x53; /* VK_DELETE   */
    case 0x6A:
        return 0x37; /* VK_MULTIPLY */
    case 0x6B:
        return 0x4E; /* VK_ADD      */
    case 0x6D:
        return 0x4A; /* VK_SUBTRACT */
    case 0x6E:
        return 0x53; /* VK_DECIMAL  */
    case 0x6F:
        return 0x35; /* VK_DIVIDE   */
    case 0x70:
        return 0x3B; /* VK_F1       */
    case 0x71:
        return 0x3C; /* VK_F2       */
    case 0x72:
        return 0x3D; /* VK_F3       */
    case 0x73:
        return 0x3E; /* VK_F4       */
    case 0x74:
        return 0x3F; /* VK_F5       */
    case 0x75:
        return 0x40; /* VK_F6       */
    case 0x76:
        return 0x41; /* VK_F7       */
    case 0x77:
        return 0x42; /* VK_F8       */
    case 0x78:
        return 0x43; /* VK_F9       */
    case 0x79:
        return 0x44; /* VK_F10      */
    case 0x7A:
        return 0x57; /* VK_F11      */
    case 0x7B:
        return 0x58; /* VK_F12      */
    case 0xBA:
        return 0x27; /* VK_OEM_1     ';' */
    case 0xBB:
        return 0x0D; /* VK_OEM_PLUS  '=' */
    case 0xBC:
        return 0x33; /* VK_OEM_COMMA ',' */
    case 0xBD:
        return 0x0C; /* VK_OEM_MINUS '-' */
    case 0xBE:
        return 0x34; /* VK_OEM_PERIOD '.' */
    case 0xBF:
        return 0x35; /* VK_OEM_2     '/' */
    case 0xC0:
        return 0x29; /* VK_OEM_3     '`' */
    case 0xDB:
        return 0x1A; /* VK_OEM_4     '[' */
    case 0xDC:
        return 0x2B; /* VK_OEM_5     '\\' */
    case 0xDD:
        return 0x1B; /* VK_OEM_6     ']' */
    case 0xDE:
        return 0x28; /* VK_OEM_7     '\'' */
    default:
        return 0;
    }
}

static UINT vk_to_char(UINT vk)
{
    if (vk >= 'A' && vk <= 'Z')
        return vk; /* uppercase per docs */
    if (vk >= '0' && vk <= '9')
        return vk;
    if (vk >= 0x60 && vk <= 0x69)
        return (UINT)('0' + (vk - 0x60));
    switch (vk)
    {
    case 0x20:
        return ' ';
    case 0x6A:
        return '*';
    case 0x6B:
        return '+';
    case 0x6D:
        return '-';
    case 0x6E:
        return '.';
    case 0x6F:
        return '/';
    case 0xBA:
        return ';';
    case 0xBB:
        return '=';
    case 0xBC:
        return ',';
    case 0xBD:
        return '-';
    case 0xBE:
        return '.';
    case 0xBF:
        return '/';
    case 0xC0:
        return '`';
    case 0xDB:
        return '[';
    case 0xDC:
        return '\\';
    case 0xDD:
        return ']';
    case 0xDE:
        return '\'';
    default:
        return 0; /* modifiers, function keys: no char */
    }
}

static UINT vsc_to_vk(UINT vsc)
{
    /* Reverse the VK_A..VK_Z table. Small enough to scan linearly. */
    for (UINT i = 0; i < 26; ++i)
        if (k_vk_alpha_to_vsc[i] == (unsigned char)vsc)
            return 'A' + i;
    for (UINT i = 0; i < 10; ++i)
        if (k_vk_digit_to_vsc[i] == (unsigned char)vsc)
            return '0' + i;
    switch (vsc)
    {
    case 0x0E:
        return 0x08; /* VK_BACK   */
    case 0x0F:
        return 0x09; /* VK_TAB    */
    case 0x1C:
        return 0x0D; /* VK_RETURN */
    case 0x2A:
        return 0x10; /* VK_SHIFT  */
    case 0x36:
        return 0x10; /* right shift -> VK_SHIFT */
    case 0x1D:
        return 0x11; /* VK_CONTROL */
    case 0x38:
        return 0x12; /* VK_MENU   */
    case 0x3A:
        return 0x14; /* VK_CAPITAL */
    case 0x01:
        return 0x1B; /* VK_ESCAPE */
    case 0x39:
        return 0x20; /* VK_SPACE  */
    case 0x49:
        return 0x21; /* VK_PRIOR  */
    case 0x51:
        return 0x22; /* VK_NEXT   */
    case 0x4F:
        return 0x23; /* VK_END    */
    case 0x47:
        return 0x24; /* VK_HOME   */
    case 0x4B:
        return 0x25; /* VK_LEFT   */
    case 0x48:
        return 0x26; /* VK_UP     */
    case 0x4D:
        return 0x27; /* VK_RIGHT  */
    case 0x50:
        return 0x28; /* VK_DOWN   */
    case 0x52:
        return 0x2D; /* VK_INSERT */
    case 0x53:
        return 0x2E; /* VK_DELETE */
    case 0x37:
        return 0x6A; /* VK_MULTIPLY */
    case 0x4E:
        return 0x6B; /* VK_ADD    */
    case 0x4A:
        return 0x6D; /* VK_SUBTRACT */
    case 0x35:
        return 0x6F; /* VK_DIVIDE / VK_OEM_2 — '/' wins */
    case 0x3B:
        return 0x70; /* VK_F1     */
    case 0x3C:
        return 0x71;
    case 0x3D:
        return 0x72;
    case 0x3E:
        return 0x73;
    case 0x3F:
        return 0x74;
    case 0x40:
        return 0x75;
    case 0x41:
        return 0x76;
    case 0x42:
        return 0x77;
    case 0x43:
        return 0x78;
    case 0x44:
        return 0x79;
    case 0x57:
        return 0x7A; /* VK_F11    */
    case 0x58:
        return 0x7B; /* VK_F12    */
    case 0x27:
        return 0xBA; /* VK_OEM_1 ';' */
    case 0x0D:
        return 0xBB; /* VK_OEM_PLUS '=' */
    case 0x33:
        return 0xBC; /* VK_OEM_COMMA */
    case 0x0C:
        return 0xBD; /* VK_OEM_MINUS */
    case 0x34:
        return 0xBE; /* VK_OEM_PERIOD */
    case 0x29:
        return 0xC0; /* VK_OEM_3 '`' */
    case 0x1A:
        return 0xDB; /* VK_OEM_4 '[' */
    case 0x2B:
        return 0xDC; /* VK_OEM_5 '\\' */
    case 0x1B:
        return 0xDD; /* VK_OEM_6 ']' */
    case 0x28:
        return 0xDE; /* VK_OEM_7 '\'' */
    default:
        return 0;
    }
}

#include "user32_kbd_layout.h"

/* SYS_WIN32_EXT_OP (240) op 8: copy the kernel's scancode tables for
 * `selector` (USER32_KL_ACTIVE or a layout id) into *out. Returns 1 on
 * success, 0 when the kernel does not know the layout. */
static int user32_kbd_layout_fetch(unsigned selector, User32KbdLayout* out)
{
    register long long r10 __asm__("r10") = (long long)sizeof(User32KbdLayout);
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)240), /* SYS_WIN32_EXT_OP */
                       "D"((long long)8), "S"((long long)selector), "d"((long long)out), "r"(r10)
                     : "memory");
    return rv >= 0;
}

/* One mapping through a layout's tables, falling back to the fixed US
 * position tables for every key the layout does not relocate. */
static UINT user32_map_vk_layout(const User32KbdLayout* kl, UINT code, UINT type)
{
    UINT r;
    switch (type)
    {
    case MAPVK_VK_TO_VSC:
        r = kl ? user32_kl_vk_to_scan(kl, code) : 0u;
        return r ? r : vk_to_vsc(code);
    case MAPVK_VSC_TO_VK:
    case MAPVK_VSC_TO_VK_EX:
        r = kl ? user32_kl_scan_to_vk(kl, code) : 0u;
        return r ? r : vsc_to_vk(code);
    case MAPVK_VK_TO_CHAR:
        r = kl ? user32_kl_vk_to_char(kl, code) : 0u;
        return r ? r : vk_to_char(code);
    default:
        return 0;
    }
}

__declspec(dllexport) UINT MapVirtualKeyA(UINT code, UINT type)
{
    User32KbdLayout kl;
    const int have = user32_kbd_layout_fetch(USER32_KL_ACTIVE, &kl);
    return user32_map_vk_layout(have ? &kl : (const User32KbdLayout*)0, code, type);
}
__declspec(dllexport) UINT MapVirtualKeyW(UINT code, UINT type)
{
    return MapVirtualKeyA(code, type);
}
/* Lightweight per-thread active HKL registry (defaults to en-US 0x04090409). */
#define USER32_HKL_DEFAULT 0x04090409u
#define USER32_HKL_SLOTS 16
typedef struct
{
    DWORD tid;
    UINT hkl;
} USER32_THREAD_HKL;

static USER32_THREAD_HKL g_thread_hkl[USER32_HKL_SLOTS];

static UINT user32_get_thread_hkl(DWORD thread)
{
    const DWORD tid = (thread == 0u) ? user32_current_tid() : thread;
    for (int i = 0; i < USER32_HKL_SLOTS; ++i)
    {
        if (g_thread_hkl[i].tid == tid && g_thread_hkl[i].hkl != 0u)
            return g_thread_hkl[i].hkl;
    }
    return USER32_HKL_DEFAULT;
}

static UINT user32_set_thread_hkl(DWORD thread, UINT new_hkl)
{
    const DWORD tid = (thread == 0u) ? user32_current_tid() : thread;
    int free_idx = -1;
    for (int i = 0; i < USER32_HKL_SLOTS; ++i)
    {
        if (g_thread_hkl[i].tid == tid)
        {
            const UINT prev = g_thread_hkl[i].hkl ? g_thread_hkl[i].hkl : USER32_HKL_DEFAULT;
            g_thread_hkl[i].hkl = new_hkl;
            return prev;
        }
        if (free_idx < 0 && g_thread_hkl[i].tid == 0u)
            free_idx = i;
    }
    const int idx = (free_idx >= 0) ? free_idx : (int)(tid % USER32_HKL_SLOTS);
    g_thread_hkl[idx].tid = tid;
    g_thread_hkl[idx].hkl = new_hkl;
    return USER32_HKL_DEFAULT;
}

/* The HKL a thread explicitly activated, or 0 when it never called
 * ActivateKeyboardLayout (so callers can defer to the kernel layout). */
static UINT user32_thread_hkl_explicit(DWORD thread)
{
    const DWORD tid = (thread == 0u) ? user32_current_tid() : thread;
    for (int i = 0; i < USER32_HKL_SLOTS; ++i)
    {
        if (g_thread_hkl[i].tid == tid)
            return g_thread_hkl[i].hkl;
    }
    return 0u;
}

__declspec(dllexport) UINT GetKeyboardLayout(DWORD thread)
{
    return user32_get_thread_hkl(thread);
}

__declspec(dllexport) HANDLE ActivateKeyboardLayout(HANDLE hkl, UINT flags)
{
    (void)flags;
    const UINT raw = (UINT)(unsigned long long)hkl;
    if (raw <= 1u) /* HKL_PREV (0) / HKL_NEXT (1): stay on active layout */
        return (HANDLE)(unsigned long long)user32_get_thread_hkl(0u);
    const UINT prev = user32_set_thread_hkl(0u, raw);
    return (HANDLE)(unsigned long long)prev;
}

__declspec(dllexport) UINT MapVirtualKeyExA(UINT code, UINT type, HANDLE layout)
{
    /* Explicit HKL -> that layout; NULL -> the thread's HKL when one was
     * activated, else the kernel's active layout (what MapVirtualKey
     * uses). An HKL naming a layout the kernel does not implement maps
     * through the active layout rather than pretending to be US. */
    UINT sel = USER32_KL_ACTIVE;
    if (layout != (HANDLE)0)
        sel = user32_kl_layout_for_hkl((UINT)(unsigned long long)layout);
    else if (user32_thread_hkl_explicit(0u) != 0u)
        sel = user32_kl_layout_for_hkl(user32_thread_hkl_explicit(0u));
    User32KbdLayout kl;
    int have = user32_kbd_layout_fetch(sel, &kl);
    if (!have && sel != USER32_KL_ACTIVE)
        have = user32_kbd_layout_fetch(USER32_KL_ACTIVE, &kl);
    return user32_map_vk_layout(have ? &kl : (const User32KbdLayout*)0, code, type);
}
__declspec(dllexport) UINT MapVirtualKeyExW(UINT code, UINT type, HANDLE layout)
{
    return MapVirtualKeyExA(code, type, layout);
}

/* --- Window state queries (only ones not already in user32) --- */
__declspec(dllexport) BOOL IsZoomed(HANDLE hwnd)
{
    (void)hwnd;
    return 0;
}
__declspec(dllexport) BOOL IsIconic(HANDLE hwnd)
{
    (void)hwnd;
    return 0;
}
__declspec(dllexport) BOOL IsChild(HANDLE parent, HANDLE child)
{
    (void)parent;
    (void)child;
    return 0;
}
/* Owner of a window: SYS_WIN32_EXT_OP op 4 writes { pid, tid } for a
 * window the caller may see. A child control belongs to whoever owns
 * its top-level window. 0 (and *pid untouched) for an invalid HWND. */
__declspec(dllexport) DWORD GetWindowThreadProcessId(HANDLE hwnd, DWORD* pid)
{
    unsigned long long owner[2] = {0ULL, 0ULL};
    const HANDLE top = user32_toplevel_owner(hwnd);
    if (!top || user32_ext_op(USER32_EXT_WIN_OWNER, (long long)(unsigned long long)top,
                              (long long)(unsigned long long)owner, 0) != 0)
        return 0;
    if (pid)
        *pid = (DWORD)owner[0];
    return (DWORD)owner[1];
}

/* Multi-monitor enumeration: one monitor (handle 0x9001), the size of the
 * current mode. */
#include "user32_spi_core.h"

static void user32_spi_env(User32SpiEnv* env); /* defined with the SPI calls */

/* MONITORINFO: rcMonitor, rcWork, dwFlags. LONG is 32-bit. */
static void user32_monitor_fill(DWORD* p)
{
    User32SpiEnv env;
    int* l = (int*)(p + 1);
    user32_spi_env(&env);
    l[0] = 0;
    l[1] = 0;
    l[2] = env.screen_w;
    l[3] = env.screen_h;
    l[4] = env.work_left;
    l[5] = env.work_top;
    l[6] = env.work_right;
    l[7] = env.work_bottom;
    p[9] = 1; /* MONITORINFOF_PRIMARY */
}

__declspec(dllexport) BOOL EnumDisplayMonitors(void* dc, const void* clip, void* fn, long long lparam)
{
    (void)clip;
    typedef BOOL(__stdcall * cb_t)(void*, void*, void*, long long);
    cb_t cb = (cb_t)fn;
    if (cb == (cb_t)0)
        return 1;
    User32SpiEnv env;
    user32_spi_env(&env);
    int rect[4] = {0, 0, env.screen_w, env.screen_h};
    cb((void*)(unsigned long long)0x9001, dc, rect, lparam);
    return 1;
}

typedef struct
{
    long x, y;
} DUETOS_POINT;

__declspec(dllexport) void* MonitorFromPoint(DUETOS_POINT pt, DWORD flags)
{
    (void)pt;
    (void)flags;
    return (void*)(unsigned long long)0x9001;
}

__declspec(dllexport) void* MonitorFromWindow(void* w, DWORD flags)
{
    (void)w;
    (void)flags;
    return (void*)(unsigned long long)0x9001;
}

__declspec(dllexport) BOOL GetMonitorInfoW(void* m, void* info)
{
    (void)m;
    if (info == (void*)0)
        return 0;
    DWORD* p = (DWORD*)info;
    if (p[0] < 40)
        return 0;
    user32_monitor_fill(p);
    if (p[0] >= 104u)
    {
        wchar_t16* dev = (wchar_t16*)((unsigned char*)info + 40);
        static const wchar_t16 kName[] = {'\\', '\\', '.', '\\', 'D', 'I', 'S', 'P', 'L', 'A', 'Y', '1', 0};
        for (int j = 0; kName[j] != 0; ++j)
            dev[j] = kName[j];
        dev[12] = 0;
    }
    return 1;
}

__declspec(dllexport) BOOL EnumDisplayDevicesW(const wchar_t16* dev, DWORD idx, void* info, DWORD flags)
{
    (void)flags;
    if (info == (void*)0 || idx > 0u)
        return 0;
    DWORD* p = (DWORD*)info;
    DWORD cb = p[0];
    if (cb < 4u)
        return 0;
    unsigned char* raw = (unsigned char*)info;
    /* DISPLAY_DEVICEW: cb(0), DeviceName[32](4), DeviceString[128](68),
     * StateFlags(324), DeviceID[128](328), DeviceKey[128](584) [total 840]. */
    DWORD clear_end = cb < 840u ? cb : 840u;
    for (DWORD k = 4u; k < clear_end; ++k)
        raw[k] = 0;
    if (cb >= 68u)
    {
        wchar_t16* name = (wchar_t16*)(raw + 4);
        static const wchar_t16 kAdapter[] = {'\\', '\\', '.', '\\', 'D', 'I', 'S', 'P', 'L', 'A', 'Y', '1', 0};
        static const wchar_t16 kMonitor[] = {'\\', '\\', '.', '\\', 'D', 'I', 'S', 'P', 'L', 'A', 'Y',
                                             '1',  '\\', 'M', 'o',  'n', 'i', 't', 'o', 'r', '0', 0};
        const wchar_t16* src = dev ? kMonitor : kAdapter;
        int j = 0;
        while (src[j] != 0 && j < 31)
        {
            name[j] = src[j];
            ++j;
        }
        name[j] = 0;
    }
    if (cb >= 324u)
    {
        wchar_t16* desc = (wchar_t16*)(raw + 68);
        static const wchar_t16 kAdapterDesc[] = {'D', 'u', 'e', 't', 'O', 'S', ' ', 'D',
                                                 'i', 's', 'p', 'l', 'a', 'y', 0};
        static const wchar_t16 kMonitorDesc[] = {'D', 'u', 'e', 't', 'O', 'S', ' ', 'M',
                                                 'o', 'n', 'i', 't', 'o', 'r', 0};
        const wchar_t16* dsrc = dev ? kMonitorDesc : kAdapterDesc;
        int j = 0;
        while (dsrc[j] != 0 && j < 127)
        {
            desc[j] = dsrc[j];
            ++j;
        }
        desc[j] = 0;
    }
    if (cb >= 328u)
    {
        /* Adapter: ATTACHED_TO_DESKTOP (0x1) | PRIMARY_DEVICE (0x4) = 0x5.
         * Monitor: DISPLAY_DEVICE_ACTIVE (0x1). */
        *(DWORD*)(raw + 324) = dev ? 1u : 5u;
    }
    return 1;
}

__declspec(dllexport) BOOL EnumDisplaySettingsW(const wchar_t16* dev, DWORD mode, void* dm)
{
    (void)dev;
    if (dm == (void*)0)
        return 0;
    /* Support ENUM_CURRENT_SETTINGS (-1), ENUM_REGISTRY_SETTINGS (-2), and mode 0 only
     * so mode-enumeration loops (mode = 0, 1, 2, ...) terminate cleanly. */
    if (mode > 0u && mode < 0xFFFFFFFEu)
        return 0;
    /* DEVMODEW offsets: dmSize @68, dmFields @72, dmPosition @76,
     * dmBitsPerPel @168, dmPelsWidth @172, dmPelsHeight @176,
     * dmDisplayFlags @180, dmDisplayFrequency @184 (total sizeof == 220). */
    unsigned char* b = (unsigned char*)dm;
    *(DWORD*)(b + 72) = 0x005C0020u; /* DM_POSITION|DM_BITSPERPEL|DM_PELSWIDTH|DM_PELSHEIGHT|DM_DISPLAYFREQUENCY */
    *(long*)(b + 76) = 0;
    *(long*)(b + 80) = 0;
    *(DWORD*)(b + 168) = 32u;
    *(DWORD*)(b + 172) = 1024u;
    *(DWORD*)(b + 176) = 768u;
    *(DWORD*)(b + 180) = 0u;
    *(DWORD*)(b + 184) = 60u;
    return 1;
}

/* DDEML — DdeInitialize + string-handle plumbing. */
__declspec(dllexport) UINT DdeInitializeA(DWORD* inst, void* cb, DWORD flags, DWORD rsv)
{
    (void)cb;
    (void)flags;
    (void)rsv;
    if (inst == (DWORD*)0)
        return 1; /* DMLERR_INVALIDPARAMETER */
    *inst = 0xDDE10001;
    return 0; /* DMLERR_NO_ERROR */
}

__declspec(dllexport) UINT DdeInitializeW(DWORD* inst, void* cb, DWORD flags, DWORD rsv)
{
    return DdeInitializeA(inst, cb, flags, rsv);
}

__declspec(dllexport) BOOL DdeUninitialize(DWORD inst)
{
    (void)inst;
    return 1;
}

/* String handles: just pack a 32-bit counter into the handle. */
static DWORD g_dde_next = 0xD5000001;
__declspec(dllexport) void* DdeCreateStringHandleA(DWORD inst, const char* name, int cp)
{
    (void)inst;
    (void)name;
    (void)cp;
    return (void*)(unsigned long long)(g_dde_next++);
}
__declspec(dllexport) void* DdeCreateStringHandleW(DWORD inst, const wchar_t16* name, int cp)
{
    (void)inst;
    (void)name;
    (void)cp;
    return (void*)(unsigned long long)(g_dde_next++);
}
__declspec(dllexport) BOOL DdeFreeStringHandle(DWORD inst, void* h)
{
    (void)inst;
    (void)h;
    return 1;
}

/* GetDC / GetWindowDC / ReleaseDC — re-exported from user32 in
 * addition to gdi32. Real Windows ships GetDC/ReleaseDC in
 * user32.dll (the WM-side surface) and CreateCompatibleDC etc.
 * in gdi32.dll (the rendering surface); mingw-w64's headers
 * import GetDC from user32.dll, so a smoke-test PE built against
 * standard headers imports user32.dll!GetDC and falls through to
 * the kernel flat-thunk catch-all when the userland user32 doesn't
 * export it. The forwarders below mirror gdi32.c's HDC encoding
 * (HWND | GDI_TAG, 0xDC00000000ULL) so the HDC handed back can
 * round-trip through gdi32's downstream calls.
 *
 * Caveat: GetDC(NULL) returns the bare GDI_TAG sentinel which is
 * non-zero — that's enough to satisfy "did GetDC succeed?" probes;
 * actual screen-DC rendering against the desktop framebuffer needs
 * a real desktop-window registration that doesn't exist in v0. */
__declspec(dllexport) HANDLE GetDC(HANDLE hwnd)
{
    return (HANDLE)((unsigned long long)hwnd | 0xDC00000000ULL);
}

__declspec(dllexport) HANDLE GetWindowDC(HANDLE hwnd)
{
    return GetDC(hwnd);
}

__declspec(dllexport) int ReleaseDC(HANDLE hwnd, HANDLE dc)
{
    (void)hwnd;
    (void)dc;
    return 1;
}

__declspec(dllexport) HANDLE WindowFromDC(HANDLE hdc)
{
    unsigned long long v = (unsigned long long)hdc;
    if ((v & 0xDC00000000ULL) != 0xDC00000000ULL)
        return (HANDLE)0;
    HANDLE hwnd = (HANDLE)(v & ~0xDC00000000ULL);
    return (hwnd && IsWindow(hwnd)) ? hwnd : (HANDLE)0;
}

/* GetClassInfoW — succeed iff `class_name` matches a class
 * previously registered via RegisterClass* (looked up against the
 * shared `s_classes[]` table that RegisterClassA / RegisterClassW
 * populate). On hit, zero-fill the caller's WNDCLASSW and copy in
 * the registered WNDPROC + class name so the caller can hand the
 * struct back into a CreateWindowEx pair. On miss, return FALSE
 * cleanly — that's the contract every Win32 GUI app's "is class
 * registered" probe expects. */
__declspec(dllexport) BOOL GetClassInfoW(void* hInst, const wchar_t16* class_name, void* wcw)
{
    (void)hInst;
    if (class_name == (const wchar_t16*)0 || wcw == (void*)0)
        return 0;
    char flat[64];
    user32_resolve_class_w(class_name, flat, (unsigned)sizeof(flat));
    if (flat[0] == '\0')
        return 0;
    WNDPROC proc = user32_class_lookup(flat);
    if (proc == 0)
        return 0;
    /* WNDCLASSW is 72 bytes on x64; lpfnWndProc sits at offset 8. */
    unsigned char* b = (unsigned char*)wcw;
    for (int j = 0; j < 72; ++j)
        b[j] = 0;
    *(WNDPROC*)(b + 8) = proc;
    return 1;
}

__declspec(dllexport) BOOL GetClassInfoExW(void* hInst, const wchar_t16* class_name, void* wcx)
{
    if (!wcx)
        return 0;
    unsigned int saved_cb = *(unsigned int*)wcx;
    if (!GetClassInfoW(hInst, class_name, wcx))
        return 0;
    unsigned char* b = (unsigned char*)wcx;
    for (int j = 72; j < 80; ++j)
        b[j] = 0;
    *(unsigned int*)wcx = saved_cb ? saved_cb : 80u;
    return 1;
}

/* Accelerator tables built at run time. The handle is a heap block: an
 * ACCEL_TABLE header followed by its rows in the 8-byte resource layout
 * (fVirt, key, cmd, padding) TranslateAccelerator walks. The caller's ACCEL
 * array is 6 bytes per row: BYTE fVirt, padding, WORD key, WORD cmd. */
#define USER32_ACCEL_MAX_ROWS 4096

__declspec(dllexport) void* CreateAcceleratorTableW(void* accels, int n)
{
    const unsigned char* src = (const unsigned char*)accels;
    if (!src || n <= 0 || n > USER32_ACCEL_MAX_ROWS)
        return (void*)0;
    ACCEL_TABLE* tbl = (ACCEL_TABLE*)user32_heap_alloc((unsigned)sizeof(ACCEL_TABLE) + (unsigned)n * 8u);
    if (!tbl)
        return (void*)0;
    unsigned char* rows = (unsigned char*)(tbl + 1);
    for (int i = 0; i < n; ++i)
    {
        unsigned char* row = rows + i * 8;
        row[0] = src[i * 6];
        row[1] = 0;
        for (int b = 2; b < 6; ++b)
            row[b] = src[i * 6 + b];
        row[6] = 0;
        row[7] = 0;
    }
    tbl->count = (unsigned)n;
    tbl->entries = rows;
    return tbl;
}

__declspec(dllexport) void* CreateAcceleratorTableA(void* accels, int n)
{
    return CreateAcceleratorTableW(accels, n);
}

/* Without a buffer: the number of rows. Otherwise copies up to `n` rows. */
__declspec(dllexport) int CopyAcceleratorTableW(void* h, void* dst, int n)
{
    const ACCEL_TABLE* tbl = (const ACCEL_TABLE*)h;
    unsigned char* out = (unsigned char*)dst;
    if (!tbl)
        return 0;
    if (!out)
        return (int)tbl->count;
    int i = 0;
    for (; i < n && (unsigned)i < tbl->count; ++i)
        for (int b = 0; b < 6; ++b)
            out[i * 6 + b] = (b == 1) ? 0 : tbl->entries[i * 8 + b];
    return i;
}

__declspec(dllexport) BOOL DestroyAcceleratorTable(void* h)
{
    ACCEL_TABLE* tbl = (ACCEL_TABLE*)h;
    if (!tbl)
        return 0;
    /* A table loaded from resources lives in the static pool. */
    if (tbl >= g_accel_pool && tbl < g_accel_pool + USER32_MAX_ACCEL_TABLES)
        return 1;
    user32_heap_free(tbl);
    return 1;
}

/* GetDpiForSystem / GetDpiForWindow — user32 (Win10+ moved here). */
__declspec(dllexport) UINT GetDpiForSystem(void)
{
    return 96;
}
__declspec(dllexport) UINT GetDpiForWindow(void* hwnd)
{
    (void)hwnd;
    return 96;
}

/* ------------------------------------------------------------------
 * wsprintf family — user32's restricted printf.
 *
 * Win32 GUI apps build titles / status text with wsprintf instead of
 * the CRT sprintf (it avoids linking the CRT). The format engine lives
 * in user32_wsprintf_core.h (shared with shlwapi's bounded wnsprintf
 * and pinned by tests/host/test_kernel32_nls.cpp); these exports keep
 * the unbounded legacy contract — wsprintf's documented 1024-char
 * output convention is the caller's responsibility, so they pass an
 * effectively-infinite cap. Returns the count written, excluding the
 * NUL.
 * ------------------------------------------------------------------ */
#include "user32_wsprintf_core.h"

__declspec(dllexport) int wvsprintfA(char* out, const char* fmt, duetos_valist ap)
{
    return duetos_wvsnprintf_a(out, 0x7FFFFFFF, fmt, ap);
}

__declspec(dllexport) int wsprintfA(char* out, const char* fmt, ...)
{
    duetos_valist ap;
    __builtin_va_start(ap, fmt);
    int r = wvsprintfA(out, fmt, ap);
    __builtin_va_end(ap);
    return r;
}

__declspec(dllexport) int wvsprintfW(wchar_t16* out, const wchar_t16* fmt, duetos_valist ap)
{
    return duetos_wvsnprintf_w(out, 0x7FFFFFFF, fmt, ap);
}

__declspec(dllexport) int wsprintfW(wchar_t16* out, const wchar_t16* fmt, ...)
{
    duetos_valist ap;
    __builtin_va_start(ap, fmt);
    int r = wvsprintfW(out, fmt, ap);
    __builtin_va_end(ap);
    return r;
}

__declspec(dllexport) int GetWindowTextLengthA(HANDLE h)
{
    char flat[WIN_TITLE_MAX];
    const int cslot = user32_child_slot(h);
    if (cslot >= 0)
    {
        int n = 0;
        while (s_child_ctrls[cslot].text[n] != '\0')
            ++n;
        return n;
    }
    return user32_window_title(h, flat);
}

__declspec(dllexport) int GetWindowTextLengthW(HANDLE h)
{
    return GetWindowTextLengthA(h);
}

__declspec(dllexport) BOOL MapDialogRect(HANDLE hDlg, long* lpRect)
{
    int base_x = 0;
    int base_y = 0;
    if (!lpRect)
        return 0;
    /* Same base units the dialog manager laid hDlg's controls out
     * with: per-dialog for a DS_SETFONT template, else the system
     * font's. */
    user32_dlg_base_units_for(hDlg, &base_x, &base_y);
    lpRect[0] = (long)user32_dlg_font_du_x((int)lpRect[0], base_x);
    lpRect[2] = (long)user32_dlg_font_du_x((int)lpRect[2], base_x);
    lpRect[1] = (long)user32_dlg_font_du_y((int)lpRect[1], base_y);
    lpRect[3] = (long)user32_dlg_font_du_y((int)lpRect[3], base_y);
    return 1;
}

/* --- SystemParametersInfo ---
 * The action set, structure layouts and the preference model are in
 * user32_spi_core.h; the per-process store and its registry
 * persistence in user32_spi_store.h. */
#include "user32_spi_store.h"

/* SYS_REGISTRY (130): rdi = op, then five arguments. */
static int user32_spi_reg(unsigned op, user32_spi_word a1, user32_spi_word a2, user32_spi_word a3, user32_spi_word a4,
                          user32_spi_word a5)
{
    register long long r10 __asm__("r10") = (long long)a3;
    register long long r8 __asm__("r8") = (long long)a4;
    register long long r9 __asm__("r9") = (long long)a5;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)130), "D"((long long)op), "S"((long long)a1), "d"((long long)a2), "r"(r10),
                       "r"(r8), "r"(r9)
                     : "memory");
    return (int)rv;
}

/* Screen and work-area geometry, for the SPI model and the monitor calls. */
static void user32_spi_env(User32SpiEnv* env)
{
    int w = GetSystemMetrics(0 /* SM_CXSCREEN */);
    int h = GetSystemMetrics(1 /* SM_CYSCREEN */);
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

__declspec(dllexport) BOOL SystemParametersInfoA(UINT uiAction, UINT uiParam, void* pvParam, UINT fWinIni)
{
    User32SpiEnv env;
    user32_spi_env(&env);
    return user32_spi_store_action(&env, uiAction, uiParam, pvParam, 0, fWinIni) ? 1 : 0;
}

__declspec(dllexport) BOOL SystemParametersInfoW(UINT uiAction, UINT uiParam, void* pvParam, UINT fWinIni)
{
    User32SpiEnv env;
    user32_spi_env(&env);
    return user32_spi_store_action(&env, uiAction, uiParam, pvParam, 1, fWinIni) ? 1 : 0;
}

__declspec(dllexport) BOOL GetMonitorInfoA(void* m, void* info)
{
    (void)m;
    if (info == (void*)0)
        return 0;
    DWORD* p = (DWORD*)info;
    if (p[0] < 40)
        return 0;
    user32_monitor_fill(p);
    if (p[0] >= 72)
    {
        char* dev = (char*)((unsigned char*)info + 40);
        const char* name = "\\\\.\\DISPLAY1";
        int j = 0;
        while (name[j])
        {
            dev[j] = name[j];
            ++j;
        }
        dev[j] = 0;
    }
    return 1;
}

#define USER32_DLG_BTN_CHECK_CAP 64
struct user32_dlg_btn_check
{
    HANDLE hdlg;
    int ctrl_id;
    UINT state;
    int in_use;
};
static struct user32_dlg_btn_check s_dlg_btn_checks[USER32_DLG_BTN_CHECK_CAP];

static struct user32_dlg_btn_check* user32_dlg_btn_slot(HANDLE hdlg, int ctrl_id, int create)
{
    int empty = -1;
    for (int i = 0; i < USER32_DLG_BTN_CHECK_CAP; ++i)
    {
        if (s_dlg_btn_checks[i].in_use && s_dlg_btn_checks[i].hdlg == hdlg && s_dlg_btn_checks[i].ctrl_id == ctrl_id)
            return &s_dlg_btn_checks[i];
        if (empty < 0 && !s_dlg_btn_checks[i].in_use)
            empty = i;
    }
    if (!create || empty < 0)
        return (struct user32_dlg_btn_check*)0;
    s_dlg_btn_checks[empty].in_use = 1;
    s_dlg_btn_checks[empty].hdlg = hdlg;
    s_dlg_btn_checks[empty].ctrl_id = ctrl_id;
    s_dlg_btn_checks[empty].state = 0u;
    return &s_dlg_btn_checks[empty];
}

__declspec(dllexport) BOOL CheckDlgButton(HANDLE hDlg, int nIDButton, UINT uCheck)
{
    if (!hDlg)
        return 0;
    struct user32_dlg_btn_check* slot = user32_dlg_btn_slot(hDlg, nIDButton, 1);
    if (slot)
        slot->state = uCheck ? 1u : 0u;
    struct dlg_state* ds = dlg_state_for_hwnd(hDlg);
    if (ds && ds->k_dlg_handle != 0ULL)
    {
        struct user32_win_controls_req creq;
        user32_zero_mem(&creq, (unsigned int)sizeof(creq));
        creq.abi_version = WIN_CTRL_ABI_VERSION;
        creq.handle = ds->k_dlg_handle;
        creq.msg = WIN_CTRL_BM_SETCHECK;
        creq.item_id = (unsigned int)nIDButton;
        creq.aux_handle = uCheck ? 1ULL : 0ULL;
        (void)user32_controls_syscall(WIN_CTRL_OP_DIALOG_SEND_MSG, &creq);
    }
    return 1;
}

__declspec(dllexport) UINT IsDlgButtonChecked(HANDLE hDlg, int nIDButton)
{
    if (!hDlg)
        return 0;
    struct dlg_state* ds = dlg_state_for_hwnd(hDlg);
    /* Only query kernel per-control state for positive IDs; item_id == 0
     * queries dialog-level state (def_id_word) and must not alias button 0. */
    if (ds && ds->k_dlg_handle != 0ULL && nIDButton > 0)
    {
        struct user32_win_controls_req creq;
        user32_zero_mem(&creq, (unsigned int)sizeof(creq));
        creq.abi_version = WIN_CTRL_ABI_VERSION;
        creq.handle = ds->k_dlg_handle;
        creq.item_id = (unsigned int)nIDButton;
        if (user32_controls_syscall(WIN_CTRL_OP_QUERY_DIALOG, &creq) == 0LL && (creq.out_u32_2 & 0x200u) != 0u)
            return (creq.out_u32_2 & 0x100u) ? 1u : 0u;
    }
    struct user32_dlg_btn_check* slot = user32_dlg_btn_slot(hDlg, nIDButton, 0);
    return slot ? slot->state : 0u;
}

__declspec(dllexport) BOOL CheckRadioButton(HANDLE hDlg, int nIDFirstButton, int nIDLastButton, int nIDCheckButton)
{
    if (!hDlg)
        return 0;
    for (int i = 0; i < USER32_DLG_BTN_CHECK_CAP; ++i)
    {
        if (s_dlg_btn_checks[i].in_use && s_dlg_btn_checks[i].hdlg == hDlg &&
            s_dlg_btn_checks[i].ctrl_id >= nIDFirstButton && s_dlg_btn_checks[i].ctrl_id <= nIDLastButton)
        {
            s_dlg_btn_checks[i].state = (s_dlg_btn_checks[i].ctrl_id == nIDCheckButton) ? 1u : 0u;
        }
    }
    struct user32_dlg_btn_check* sel = user32_dlg_btn_slot(hDlg, nIDCheckButton, 1);
    if (sel)
        sel->state = 1u;
    struct dlg_state* ds = dlg_state_for_hwnd(hDlg);
    if (ds && ds->k_dlg_handle != 0ULL)
    {
        struct user32_win_controls_req creq;
        user32_zero_mem(&creq, (unsigned int)sizeof(creq));
        creq.abi_version = WIN_CTRL_ABI_VERSION;
        creq.handle = ds->k_dlg_handle;
        creq.msg = WIN_CTRL_BM_SETCHECK;
        creq.item_id = (unsigned int)nIDCheckButton;
        creq.aux_handle = 1ULL;
        (void)user32_controls_syscall(WIN_CTRL_OP_DIALOG_SEND_MSG, &creq);
    }
    return 1;
}

__declspec(dllexport) BOOL DestroyIcon(HANDLE hIcon)
{
    (void)hIcon;
    return 1;
}

/* ------------------------------------------------------------------
 * Batch-1 Win32 additions: redraw/wait, MENUITEMINFOW, geometry/rects,
 * GDI-in-User32 edges, scrollbars, properties, window tree/class query,
 * DeferWindowPos, clipboard/window-message atoms, and OEM conversion.
 * ------------------------------------------------------------------ */

static int user32_is_window_visible_local(HANDLE hwnd)
{
    return (GetWindowLongPtrA(hwnd, -16 /* GWL_STYLE */) & 0x10000000LL /* WS_VISIBLE */) != 0;
}

__declspec(dllexport) BOOL RedrawWindow(HANDLE hwnd, const void* lprcUpdate, HANDLE hrgnUpdate, UINT flags)
{
    (void)hrgnUpdate;
    if (flags & 0x0008u /* RDW_VALIDATE */)
        return ValidateRect(hwnd, lprcUpdate);
    if ((flags & (0x0001u /* RDW_INVALIDATE */ | 0x0002u /* RDW_INTERNALPAINT */)) || flags == 0u)
        return InvalidateRect(hwnd, lprcUpdate, (flags & 0x0004u /* RDW_ERASE */) ? 1 : 0);
    return 1;
}

__declspec(dllexport) BOOL WaitMessage(void)
{
    struct user32_msg_wire msg;
    long long rv = 0;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_PEEK_MSG), "D"((long long)(unsigned long long)&msg), "S"(0LL), "d"(0LL)
                     : "memory");
    if (rv != 1)
    {
        user32_sleep_ms(10);
    }
    return 1;
}

/* --- Extended menu item API (MENUITEMINFOW, x64 = 80 bytes) --- */
struct user32_menuiteminfo_w
{
    UINT cbSize;
    UINT fMask;
    UINT fType;
    UINT fState;
    UINT wID;
    UINT _pad0;
    HANDLE hSubMenu;
    HANDLE hbmpChecked;
    HANDLE hbmpUnchecked;
    unsigned long long dwItemData;
    wchar_t16* dwTypeData;
    UINT cch;
    UINT _pad1;
    HANDLE hbmpItem;
};

#define USER32_MIIM_STATE 0x00000001u
#define USER32_MIIM_ID 0x00000002u
#define USER32_MIIM_SUBMENU 0x00000004u
#define USER32_MIIM_CHECKMARKS 0x00000008u
#define USER32_MIIM_TYPE 0x00000010u
#define USER32_MIIM_DATA 0x00000020u
#define USER32_MIIM_STRING 0x00000040u
#define USER32_MIIM_BITMAP 0x00000080u
#define USER32_MIIM_FTYPE 0x00000100u

#define USER32_MFS_GRAYED 0x00000003u
#define USER32_MFS_CHECKED 0x00000008u
#define USER32_MFT_SEPARATOR 0x00000800u

#define USER32_MENU_EXTRA_CAP 128
struct user32_menu_extra
{
    HANDLE menu;
    UINT id;
    unsigned long long item_data;
    HANDLE hbmp_checked;
    HANDLE hbmp_unchecked;
    HANDLE hbmp_item;
    int in_use;
};
static struct user32_menu_extra s_menu_extras[USER32_MENU_EXTRA_CAP];

static struct user32_menu_extra* user32_menu_extra_slot(HANDLE menu, UINT id, int create)
{
    int empty = -1;
    for (int i = 0; i < USER32_MENU_EXTRA_CAP; ++i)
    {
        if (s_menu_extras[i].in_use && s_menu_extras[i].menu == menu && s_menu_extras[i].id == id)
            return &s_menu_extras[i];
        if (empty < 0 && !s_menu_extras[i].in_use)
            empty = i;
    }
    if (!create || empty < 0)
        return (struct user32_menu_extra*)0;
    s_menu_extras[empty].in_use = 1;
    s_menu_extras[empty].menu = menu;
    s_menu_extras[empty].id = id;
    s_menu_extras[empty].item_data = 0;
    s_menu_extras[empty].hbmp_checked = 0;
    s_menu_extras[empty].hbmp_unchecked = 0;
    s_menu_extras[empty].hbmp_item = 0;
    return &s_menu_extras[empty];
}

static int user32_menu_find_idx(const struct user32_menu* m, UINT item, BOOL by_pos)
{
    if (!m)
        return -1;
    if (by_pos)
        return (item < m->count) ? (int)item : -1;
    for (unsigned i = 0; i < m->count; ++i)
    {
        if (m->items[i].action_id == item)
            return (int)i;
    }
    return -1;
}

static void user32_menu_apply_mii(HANDLE hmenu, struct user32_menu_item* it, const struct user32_menuiteminfo_w* mii,
                                  int is_insert)
{
    if (is_insert)
    {
        it->action_id = 0;
        it->flags = 0;
        it->submenu = 0;
        it->label[0] = '\0';
    }
    if (mii->fMask & USER32_MIIM_ID)
        it->action_id = mii->wID;
    if (mii->fMask & USER32_MIIM_SUBMENU)
    {
        it->submenu = mii->hSubMenu;
        if (mii->hSubMenu)
            it->flags |= USER32_KMENU_FLAG_SUBMENU;
        else
            it->flags &= ~USER32_KMENU_FLAG_SUBMENU;
    }
    if (mii->fMask & (USER32_MIIM_TYPE | USER32_MIIM_FTYPE))
    {
        if (mii->fType & USER32_MFT_SEPARATOR)
            it->flags |= USER32_KMENU_FLAG_SEPARATOR;
        else
            it->flags &= ~USER32_KMENU_FLAG_SEPARATOR;
    }
    if (mii->fMask & USER32_MIIM_STATE)
    {
        if (mii->fState & USER32_MFS_GRAYED)
            it->flags |= USER32_KMENU_FLAG_DISABLED;
        else
            it->flags &= ~USER32_KMENU_FLAG_DISABLED;
        if (mii->fState & USER32_MFS_CHECKED)
            it->flags |= USER32_KMENU_FLAG_CHECKED;
        else
            it->flags &= ~USER32_KMENU_FLAG_CHECKED;
    }
    if ((mii->fMask & (USER32_MIIM_STRING | USER32_MIIM_TYPE)) && !(mii->fType & USER32_MFT_SEPARATOR))
    {
        if (mii->dwTypeData)
            win32_w_to_ascii(mii->dwTypeData, it->label, USER32_MENU_LABEL_CAP);
        else
            it->label[0] = '\0';
    }
    if (mii->fMask & (USER32_MIIM_DATA | USER32_MIIM_CHECKMARKS | USER32_MIIM_BITMAP))
    {
        struct user32_menu_extra* ex = user32_menu_extra_slot(hmenu, it->action_id, 1);
        if (ex)
        {
            if (mii->fMask & USER32_MIIM_DATA)
                ex->item_data = mii->dwItemData;
            if (mii->fMask & USER32_MIIM_CHECKMARKS)
            {
                ex->hbmp_checked = mii->hbmpChecked;
                ex->hbmp_unchecked = mii->hbmpUnchecked;
            }
            if (mii->fMask & USER32_MIIM_BITMAP)
                ex->hbmp_item = mii->hbmpItem;
        }
    }
}

__declspec(dllexport) BOOL InsertMenuItemW(HANDLE hmenu, UINT item, BOOL fByPosition, const void* lpmii)
{
    struct user32_menu* m = user32_menu_resolve(hmenu);
    const struct user32_menuiteminfo_w* mii = (const struct user32_menuiteminfo_w*)lpmii;
    if (!m || !mii || mii->cbSize < 48 || m->count >= USER32_MENU_ITEM_CAP)
        return 0;
    unsigned pos = m->count;
    if (fByPosition)
    {
        pos = (item <= m->count) ? item : m->count;
    }
    else
    {
        int found = user32_menu_find_idx(m, item, 0);
        if (found >= 0)
            pos = (unsigned)found;
    }
    for (unsigned j = m->count; j > pos; --j)
        m->items[j] = m->items[j - 1];
    ++m->count;
    user32_menu_apply_mii(hmenu, &m->items[pos], mii, 1);
    {
        const struct user32_menu_item* it = &m->items[pos];
        UINT mf = 0u;
        if (it->flags & USER32_KMENU_FLAG_SEPARATOR)
            mf |= USER32_MF_SEPARATOR;
        if (it->flags & USER32_KMENU_FLAG_DISABLED)
            mf |= USER32_MF_GRAYED;
        if (it->flags & USER32_KMENU_FLAG_CHECKED)
            mf |= USER32_MF_CHECKED;
        if (it->submenu)
            mf |= USER32_MF_POPUP;
        const unsigned long long id_or_sub =
            it->submenu ? (unsigned long long)it->submenu : (unsigned long long)it->action_id;
        user32_menu_sync_append_kernel(m, mf, id_or_sub, it->label);
    }
    return 1;
}

__declspec(dllexport) BOOL GetMenuItemInfoW(HANDLE hmenu, UINT item, BOOL fByPosition, void* lpmii)
{
    struct user32_menu* m = user32_menu_resolve(hmenu);
    struct user32_menuiteminfo_w* mii = (struct user32_menuiteminfo_w*)lpmii;
    if (!m || !mii || mii->cbSize < 48)
        return 0;
    int idx = user32_menu_find_idx(m, item, fByPosition);
    if (idx < 0)
        return 0;
    const struct user32_menu_item* it = &m->items[idx];
    const struct user32_menu_extra* ex = user32_menu_extra_slot(hmenu, it->action_id, 0);
    if (mii->fMask & (USER32_MIIM_TYPE | USER32_MIIM_FTYPE))
        mii->fType = (it->flags & USER32_KMENU_FLAG_SEPARATOR) ? USER32_MFT_SEPARATOR : 0u;
    if (mii->fMask & USER32_MIIM_STATE)
    {
        mii->fState = 0u;
        if (it->flags & USER32_KMENU_FLAG_DISABLED)
            mii->fState |= USER32_MFS_GRAYED;
        if (it->flags & USER32_KMENU_FLAG_CHECKED)
            mii->fState |= USER32_MFS_CHECKED;
    }
    if (mii->fMask & USER32_MIIM_ID)
        mii->wID = it->action_id;
    if (mii->fMask & USER32_MIIM_SUBMENU)
        mii->hSubMenu = it->submenu;
    if (mii->fMask & USER32_MIIM_CHECKMARKS)
    {
        mii->hbmpChecked = ex ? ex->hbmp_checked : 0;
        mii->hbmpUnchecked = ex ? ex->hbmp_unchecked : 0;
    }
    if (mii->fMask & USER32_MIIM_DATA)
        mii->dwItemData = ex ? ex->item_data : 0;
    if ((mii->fMask & USER32_MIIM_BITMAP) && mii->cbSize >= 80)
        mii->hbmpItem = ex ? ex->hbmp_item : 0;
    if (mii->fMask & (USER32_MIIM_STRING | USER32_MIIM_TYPE))
    {
        UINT slen = 0;
        while (it->label[slen] && slen < USER32_MENU_LABEL_CAP)
            ++slen;
        if (!mii->dwTypeData)
        {
            mii->cch = slen;
        }
        else if (mii->cch > 0)
        {
            UINT n = (slen < mii->cch - 1) ? slen : (mii->cch - 1);
            for (UINT k = 0; k < n; ++k)
                mii->dwTypeData[k] = (wchar_t16)(unsigned char)it->label[k];
            mii->dwTypeData[n] = 0;
            mii->cch = n;
        }
    }
    return 1;
}

__declspec(dllexport) BOOL SetMenuItemInfoW(HANDLE hmenu, UINT item, BOOL fByPosition, const void* lpmii)
{
    struct user32_menu* m = user32_menu_resolve(hmenu);
    const struct user32_menuiteminfo_w* mii = (const struct user32_menuiteminfo_w*)lpmii;
    if (!m || !mii || mii->cbSize < 48)
        return 0;
    int idx = user32_menu_find_idx(m, item, fByPosition);
    if (idx < 0)
        return 0;
    user32_menu_apply_mii(hmenu, &m->items[idx], mii, 0);
    return 1;
}

__declspec(dllexport) BOOL CheckMenuRadioItem(HANDLE hmenu, UINT first, UINT last, UINT check, UINT flags)
{
    struct user32_menu* m = user32_menu_resolve(hmenu);
    if (!m)
        return 0;
    const unsigned by_pos = (flags & 0x400u) != 0;
    for (unsigned i = 0; i < m->count; ++i)
    {
        const unsigned key = by_pos ? i : m->items[i].action_id;
        if (key >= first && key <= last)
        {
            if (key == check)
                m->items[i].flags |= USER32_KMENU_FLAG_CHECKED;
            else
                m->items[i].flags &= ~USER32_KMENU_FLAG_CHECKED;
        }
    }
    return 1;
}

/* --- Point / Child / Ancestor / Enumeration / Class / Prop --- */

static int user32_client_origin_screen(HANDLE hwnd, int* ox, int* oy)
{
    int acc_x = 0;
    int acc_y = 0;
    HANDLE cur = hwnd;
    for (int hop = 0; hop < 32 && cur; ++hop)
    {
        int cslot = user32_child_slot(cur);
        if (cslot >= 0)
        {
            acc_x += s_child_ctrls[cslot].x;
            acc_y += s_child_ctrls[cslot].y;
            cur = s_child_ctrls[cslot].parent;
            continue;
        }
        int rect[4] = {0, 0, 0, 0};
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)SYS_WIN_GET_RECT), "D"((long long)(unsigned long long)cur), "S"(0LL),
                           "d"((long long)(unsigned long long)rect)
                         : "memory");
        if (!rv)
            return 0;
        *ox = rect[0] + 2 + acc_x;
        *oy = rect[1] + 24 + acc_y;
        return 1;
    }
    return 0;
}

__declspec(dllexport) HANDLE ChildWindowFromPointEx(HANDLE hwndParent, user32_POINT pt, UINT flags)
{
    if (!hwndParent || !IsWindow(hwndParent))
        return 0;
    for (int i = 0; i < USER32_CHILD_MAX; ++i)
    {
        if (!s_child_ctrls[i].in_use || s_child_ctrls[i].parent != hwndParent)
            continue;
        if ((flags & 0x0001u /* CWP_SKIPINVISIBLE */) && !s_child_ctrls[i].visible)
            continue;
        if ((flags & 0x0002u /* CWP_SKIPDISABLED */) && (s_child_ctrls[i].style & 0x08000000u))
            continue;
        if (pt.x >= s_child_ctrls[i].x && pt.x < s_child_ctrls[i].x + s_child_ctrls[i].w &&
            pt.y >= s_child_ctrls[i].y && pt.y < s_child_ctrls[i].y + s_child_ctrls[i].h)
        {
            return (HANDLE)(unsigned long long)(USER32_CHILD_HANDLE_BASE + (unsigned long long)i);
        }
    }
    return hwndParent;
}

__declspec(dllexport) HANDLE ChildWindowFromPoint(HANDLE hwndParent, user32_POINT pt)
{
    return ChildWindowFromPointEx(hwndParent, pt, 0);
}

__declspec(dllexport) HANDLE WindowFromPoint(user32_POINT pt)
{
    unsigned long long buf[32];
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_ENUM), "D"((long long)(unsigned long long)buf),
                       "S"((long long)(sizeof(buf) / sizeof(buf[0])))
                     : "memory");
    const unsigned n = (unsigned)rv;
    HANDLE match = 0;
    for (unsigned i = 0; i < n; ++i)
    {
        HANDLE h = (HANDLE)buf[i];
        int rect[4] = {0, 0, 0, 0};
        if (!GetWindowRect(h, rect))
            continue;
        if (!user32_is_window_visible_local(h))
            continue;
        if (pt.x >= rect[0] && pt.x < rect[2] && pt.y >= rect[1] && pt.y < rect[3])
        {
            match = h;
            break;
        }
    }
    if (!match)
        return 0;
    int ox = 0, oy = 0;
    if (user32_client_origin_screen(match, &ox, &oy))
    {
        user32_POINT cpt;
        cpt.x = pt.x - ox;
        cpt.y = pt.y - oy;
        return ChildWindowFromPointEx(match, cpt, 0x0001u);
    }
    return match;
}

/* WINDOWPLACEMENT (44B on x64): length@0, flags@4, showCmd@8,
 * ptMinPosition@12, ptMaxPosition@20, rcNormalPosition@28. */
struct user32_windowplacement
{
    UINT length;
    UINT flags;
    UINT showCmd;
    int ptMinX;
    int ptMinY;
    int ptMaxX;
    int ptMaxY;
    int rcLeft;
    int rcTop;
    int rcRight;
    int rcBottom;
};

__declspec(dllexport) BOOL GetWindowPlacement(HANDLE hwnd, void* lpwndpl)
{
    struct user32_windowplacement* wp = (struct user32_windowplacement*)lpwndpl;
    int rect[4] = {0, 0, 0, 0};
    if (!hwnd || !wp || !GetWindowRect(hwnd, rect))
        return 0;
    wp->length = (UINT)sizeof(*wp);
    wp->flags = 0;
    wp->showCmd = user32_is_window_visible_local(hwnd) ? 1u : 0u;
    wp->ptMinX = 0;
    wp->ptMinY = 0;
    wp->ptMaxX = 0;
    wp->ptMaxY = 0;
    wp->rcLeft = rect[0];
    wp->rcTop = rect[1];
    wp->rcRight = rect[2];
    wp->rcBottom = rect[3];
    return 1;
}

__declspec(dllexport) BOOL SetWindowPlacement(HANDLE hwnd, const void* lpwndpl)
{
    const struct user32_windowplacement* wp = (const struct user32_windowplacement*)lpwndpl;
    if (!hwnd || !wp || wp->length < sizeof(*wp) || !IsWindow(hwnd))
        return 0;
    int w = wp->rcRight - wp->rcLeft;
    int h = wp->rcBottom - wp->rcTop;
    if (w > 0 && h > 0)
        (void)SetWindowPos(hwnd, 0, wp->rcLeft, wp->rcTop, w, h, 0x0004u /* SWP_NOZORDER */ | 0x0010u);
    (void)ShowWindow(hwnd, (int)wp->showCmd);
    return 1;
}

__declspec(dllexport) long GetDialogBaseUnits(void)
{
    return (long)((USER32_DLG_BASE_UNIT_Y << 16) | USER32_DLG_BASE_UNIT_X);
}

#define USER32_ATOM_STR_CAP 64
struct user32_atom_str
{
    UINT atom;
    char text[64];
    int in_use;
};
static struct user32_atom_str s_clip_msgs[USER32_ATOM_STR_CAP];
static UINT s_next_clip_msg_atom = 0xC000u;

static UINT user32_register_string_atom(const wchar_t16* str)
{
    if (!str || !str[0])
        return 0;
    char ascii[64];
    win32_w_to_ascii(str, ascii, sizeof(ascii));
    if (!ascii[0])
        return 0;
    for (int i = 0; i < USER32_ATOM_STR_CAP; ++i)
    {
        if (s_clip_msgs[i].in_use && user32_strieq(s_clip_msgs[i].text, ascii, 64))
            return s_clip_msgs[i].atom;
    }
    for (int i = 0; i < USER32_ATOM_STR_CAP; ++i)
    {
        if (!s_clip_msgs[i].in_use)
        {
            if (s_next_clip_msg_atom > 0xFFFFu)
                return 0;
            s_clip_msgs[i].in_use = 1;
            s_clip_msgs[i].atom = s_next_clip_msg_atom++;
            user32_strcpy_ascii(s_clip_msgs[i].text, 64, ascii);
            return s_clip_msgs[i].atom;
        }
    }
    return 0;
}

__declspec(dllexport) UINT RegisterClipboardFormatW(const wchar_t16* lpszFormat)
{
    return user32_register_string_atom(lpszFormat);
}

__declspec(dllexport) UINT RegisterWindowMessageW(const wchar_t16* lpString)
{
    return user32_register_string_atom(lpString);
}

/* --- Rect math & User32 frame drawing --- */

__declspec(dllexport) BOOL InflateRect(int* lprc, int dx, int dy)
{
    if (!lprc)
        return 0;
    lprc[0] -= dx;
    lprc[1] -= dy;
    lprc[2] += dx;
    lprc[3] += dy;
    return 1;
}

__declspec(dllexport) BOOL OffsetRect(int* lprc, int dx, int dy)
{
    if (!lprc)
        return 0;
    lprc[0] += dx;
    lprc[1] += dy;
    lprc[2] += dx;
    lprc[3] += dy;
    return 1;
}

__declspec(dllexport) BOOL IntersectRect(int* lprcDst, const int* lprcSrc1, const int* lprcSrc2)
{
    if (!lprcDst || !lprcSrc1 || !lprcSrc2)
        return 0;
    int l = (lprcSrc1[0] > lprcSrc2[0]) ? lprcSrc1[0] : lprcSrc2[0];
    int t = (lprcSrc1[1] > lprcSrc2[1]) ? lprcSrc1[1] : lprcSrc2[1];
    int r = (lprcSrc1[2] < lprcSrc2[2]) ? lprcSrc1[2] : lprcSrc2[2];
    int b = (lprcSrc1[3] < lprcSrc2[3]) ? lprcSrc1[3] : lprcSrc2[3];
    if (l >= r || t >= b)
    {
        lprcDst[0] = 0;
        lprcDst[1] = 0;
        lprcDst[2] = 0;
        lprcDst[3] = 0;
        return 0;
    }
    lprcDst[0] = l;
    lprcDst[1] = t;
    lprcDst[2] = r;
    lprcDst[3] = b;
    return 1;
}

__declspec(dllexport) BOOL UnionRect(int* lprcDst, const int* lprcSrc1, const int* lprcSrc2)
{
    if (!lprcDst || !lprcSrc1 || !lprcSrc2)
        return 0;
    int e1 = (lprcSrc1[0] >= lprcSrc1[2] || lprcSrc1[1] >= lprcSrc1[3]);
    int e2 = (lprcSrc2[0] >= lprcSrc2[2] || lprcSrc2[1] >= lprcSrc2[3]);
    if (e1 && e2)
    {
        lprcDst[0] = 0;
        lprcDst[1] = 0;
        lprcDst[2] = 0;
        lprcDst[3] = 0;
        return 0;
    }
    if (e1)
    {
        for (int i = 0; i < 4; ++i)
            lprcDst[i] = lprcSrc2[i];
        return 1;
    }
    if (e2)
    {
        for (int i = 0; i < 4; ++i)
            lprcDst[i] = lprcSrc1[i];
        return 1;
    }
    lprcDst[0] = (lprcSrc1[0] < lprcSrc2[0]) ? lprcSrc1[0] : lprcSrc2[0];
    lprcDst[1] = (lprcSrc1[1] < lprcSrc2[1]) ? lprcSrc1[1] : lprcSrc2[1];
    lprcDst[2] = (lprcSrc1[2] > lprcSrc2[2]) ? lprcSrc1[2] : lprcSrc2[2];
    lprcDst[3] = (lprcSrc1[3] > lprcSrc2[3]) ? lprcSrc1[3] : lprcSrc2[3];
    return 1;
}

__declspec(dllexport) BOOL PtInRect(const int* lprc, user32_POINT pt)
{
    if (!lprc)
        return 0;
    return (pt.x >= lprc[0] && pt.x < lprc[2] && pt.y >= lprc[1] && pt.y < lprc[3]) ? 1 : 0;
}

static void user32_draw_rect_border(HANDLE hdc, int l, int t, int r, int b, unsigned tl_color, unsigned br_color)
{
    if (r <= l || b <= t)
        return;
    user32_gdi_fill_rect(hdc, l, t, r - l, 1, tl_color);
    user32_gdi_fill_rect(hdc, l, t, 1, b - t, tl_color);
    user32_gdi_fill_rect(hdc, l, b - 1, r - l, 1, br_color);
    user32_gdi_fill_rect(hdc, r - 1, t, 1, b - t, br_color);
}

__declspec(dllexport) BOOL DrawEdge(HANDLE hdc, int* qrc, UINT edge, UINT grfFlags)
{
    (void)grfFlags;
    if (!hdc || !qrc)
        return 0;
    const unsigned sunken = (edge & 0x0002u /* BDR_SUNKENOUTER */) != 0;
    const unsigned hi = (unsigned)GetSysColor(20);
    const unsigned sh = (unsigned)GetSysColor(16);
    user32_draw_rect_border(hdc, qrc[0], qrc[1], qrc[2], qrc[3], sunken ? sh : hi, sunken ? hi : sh);
    return 1;
}

__declspec(dllexport) BOOL DrawFrameControl(HANDLE hdc, int* lprc, UINT uType, UINT uState)
{
    (void)uType;
    if (!hdc || !lprc || lprc[2] <= lprc[0] || lprc[3] <= lprc[1])
        return 0;
    const unsigned face = (unsigned)GetSysColor(15);
    user32_gdi_fill_rect(hdc, lprc[0], lprc[1], lprc[2] - lprc[0], lprc[3] - lprc[1], face);
    return DrawEdge(hdc, lprc, (uState & 0x0200u /* DFCS_PUSHED */) ? 0x0002u : 0x0001u, 0x000Fu);
}

__declspec(dllexport) BOOL DrawFocusRect(HANDLE hdc, const int* lprc)
{
    if (!hdc || !lprc)
        return 0;
    const unsigned col = (unsigned)GetSysColor(16);
    user32_draw_rect_border(hdc, lprc[0], lprc[1], lprc[2], lprc[3], col, col);
    return 1;
}

/* --- Scrollbar info ---
 * Top-level (compositor) windows keep their scroll state in the kernel
 * controls dispatcher, mirrored in s_scrolls. Child windows are
 * userland-only handles the kernel denies, so their state lives in
 * s_scrolls alone and thumb geometry comes from user32_scroll_core.h. */
#include "user32_scroll_core.h"

/* Default track / thumb metrics; the same values are sent to the
 * kernel for top-level windows. SB_HORZ is 200 x 16, SB_VERT and
 * SB_CTL are 16 x 200. */
#define USER32_SCROLL_TRACK_LONG 200
#define USER32_SCROLL_TRACK_THICK 16
#define USER32_SCROLL_MIN_THUMB 16

struct user32_scrollinfo
{
    UINT cbSize;
    UINT fMask;
    int nMin;
    int nMax;
    UINT nPage;
    int nPos;
    int nTrackPos;
};

#define USER32_SCROLL_CAP 64
struct user32_scroll_rec
{
    HANDLE hwnd;
    int nBar;
    struct user32_scrollinfo si;
    int in_use;
};
static struct user32_scroll_rec s_scrolls[USER32_SCROLL_CAP];

static struct user32_scroll_rec* user32_scroll_slot(HANDLE hwnd, int nBar, int create)
{
    int empty = -1;
    for (int i = 0; i < USER32_SCROLL_CAP; ++i)
    {
        if (s_scrolls[i].in_use && s_scrolls[i].hwnd == hwnd && s_scrolls[i].nBar == nBar)
            return &s_scrolls[i];
        if (empty < 0 && !s_scrolls[i].in_use)
            empty = i;
    }
    if (!create || empty < 0)
        return (struct user32_scroll_rec*)0;
    s_scrolls[empty].in_use = 1;
    s_scrolls[empty].hwnd = hwnd;
    s_scrolls[empty].nBar = nBar;
    s_scrolls[empty].si.cbSize = (UINT)sizeof(struct user32_scrollinfo);
    s_scrolls[empty].si.fMask = 0;
    s_scrolls[empty].si.nMin = 0;
    s_scrolls[empty].si.nMax = 100;
    s_scrolls[empty].si.nPage = 0;
    s_scrolls[empty].si.nPos = 0;
    s_scrolls[empty].si.nTrackPos = 0;
    return &s_scrolls[empty];
}

__declspec(dllexport) BOOL GetScrollInfo(HANDLE hwnd, int nBar, void* lpsi)
{
    struct user32_scrollinfo* dst = (struct user32_scrollinfo*)lpsi;
    if (!hwnd || !dst || dst->cbSize < sizeof(*dst))
        return 0;
    if (nBar >= 0 && nBar <= 2 && !user32_is_child_handle(hwnd))
    {
        struct user32_win_controls_req creq;
        user32_zero_mem(&creq, (unsigned int)sizeof(creq));
        creq.abi_version = WIN_CTRL_ABI_VERSION;
        creq.hwnd = (unsigned long long)hwnd;
        creq.item_id = (unsigned int)nBar;
        if (user32_controls_syscall(WIN_CTRL_OP_GET_SCROLL_INFO, &creq) == 0LL)
        {
            if (dst->fMask & 0x01u /* SIF_RANGE */)
            {
                dst->nMin = (int)creq.out_u32_2;
                dst->nMax = (int)creq.out_u32_3;
            }
            if (dst->fMask & 0x02u /* SIF_PAGE */)
                dst->nPage = creq.out_u32_1;
            if (dst->fMask & 0x04u /* SIF_POS */)
                dst->nPos = (int)creq.out_u32_0;
            if (dst->fMask & 0x10u /* SIF_TRACKPOS */)
                dst->nTrackPos = (int)creq.out_u32_0;
            return 1;
        }
    }
    const struct user32_scroll_rec* rec = user32_scroll_slot(hwnd, nBar, 0);
    struct user32_scrollinfo fallback = {(UINT)sizeof(fallback), 0, 0, 100, 0, 0, 0};
    const struct user32_scrollinfo* src = rec ? &rec->si : &fallback;
    if (dst->fMask & 0x01u /* SIF_RANGE */)
    {
        dst->nMin = src->nMin;
        dst->nMax = src->nMax;
    }
    if (dst->fMask & 0x02u /* SIF_PAGE */)
        dst->nPage = src->nPage;
    if (dst->fMask & 0x04u /* SIF_POS */)
        dst->nPos = src->nPos;
    if (dst->fMask & 0x10u /* SIF_TRACKPOS */)
        dst->nTrackPos = src->nTrackPos;
    return 1;
}

__declspec(dllexport) int SetScrollInfo(HANDLE hwnd, int nBar, const void* lpsi, BOOL redraw)
{
    const struct user32_scrollinfo* src = (const struct user32_scrollinfo*)lpsi;
    if (!hwnd || !src || src->cbSize < sizeof(*src))
        return 0;
    struct user32_scroll_rec* rec = user32_scroll_slot(hwnd, nBar, 1);
    if (!rec)
        return 0;
    if (src->fMask & 0x01u)
    {
        rec->si.nMin = src->nMin;
        rec->si.nMax = src->nMax;
    }
    if (src->fMask & 0x02u)
        rec->si.nPage = src->nPage;
    if (src->fMask & 0x04u)
        rec->si.nPos = src->nPos;
    if (rec->si.nPos < rec->si.nMin)
        rec->si.nPos = rec->si.nMin;
    if (rec->si.nPos > rec->si.nMax)
        rec->si.nPos = rec->si.nMax;
    rec->si.nTrackPos = rec->si.nPos;
    if (user32_is_child_handle(hwnd))
    {
        /* Child window: no kernel record. Apply the clamp the kernel
         * applies for top-level windows, nPos in [nMin, nMax - max(nPage - 1, 0)]. */
        struct user32_scroll_geom geom;
        user32_scroll_thumb_compute(rec->si.nMin, rec->si.nMax, rec->si.nPage, rec->si.nPos, USER32_SCROLL_TRACK_LONG,
                                    USER32_SCROLL_MIN_THUMB, &geom);
        rec->si.nPos = geom.clamped_pos;
        rec->si.nTrackPos = rec->si.nPos;
    }
    else if (nBar >= 0 && nBar <= 2)
    {
        struct user32_win_controls_req creq;
        user32_zero_mem(&creq, (unsigned int)sizeof(creq));
        creq.abi_version = WIN_CTRL_ABI_VERSION;
        creq.hwnd = (unsigned long long)hwnd;
        creq.item_id = (unsigned int)nBar;
        creq.x = rec->si.nMin;
        creq.y = rec->si.nMax;
        creq.w = (int)rec->si.nPage;
        creq.h = rec->si.nPos;
        creq.param_a = 1;
        creq.param_b = USER32_SCROLL_MIN_THUMB;
        creq.param_c = (nBar == 0) ? USER32_SCROLL_TRACK_LONG : USER32_SCROLL_TRACK_THICK;
        creq.param_d = (nBar == 0) ? USER32_SCROLL_TRACK_THICK : USER32_SCROLL_TRACK_LONG;
        if (user32_controls_syscall(WIN_CTRL_OP_SET_SCROLL_INFO, &creq) == 0LL)
        {
            rec->si.nPos = (int)creq.out_u32_0;
            rec->si.nTrackPos = rec->si.nPos;
        }
    }
    if (redraw)
        (void)InvalidateRect(hwnd, 0, 0);
    return rec->si.nPos;
}

__declspec(dllexport) int ScrollWindowEx(HANDLE hwnd, int dx, int dy, const void* prcScroll, const void* prcClip,
                                         HANDLE hrgnUpdate, void* prcUpdate, UINT flags)
{
    (void)dx;
    (void)dy;
    (void)prcScroll;
    (void)prcClip;
    (void)hrgnUpdate;
    if (prcUpdate)
        (void)GetClientRect(hwnd, prcUpdate);
    if (flags & 0x0002u /* SW_INVALIDATE */)
        (void)InvalidateRect(hwnd, 0, (flags & 0x0004u /* SW_ERASE */) ? 1 : 0);
    return 2; /* SIMPLEREGION */
}

__declspec(dllexport) int GetUpdateRgn(HANDLE hwnd, HANDLE hrgn, BOOL bErase)
{
    (void)hrgn;
    (void)bErase;
    if (!hwnd || !IsWindow(hwnd))
        return 0; /* ERROR */
    return 1;     /* NULLREGION */
}

__declspec(dllexport) BOOL InvalidateRgn(HANDLE hwnd, HANDLE hrgn, BOOL bErase)
{
    (void)hrgn;
    return InvalidateRect(hwnd, 0, bErase);
}

/* --- Window class / ancestor / child / coordinate / defer / prop queries --- */

__declspec(dllexport) unsigned long long GetClassLongPtrW(HANDLE hwnd, int index)
{
    if (!hwnd || !IsWindow(hwnd))
        return 0;
    if (index == -24 /* GCLP_WNDPROC */)
        return (unsigned long long)user32_wndproc_for_window(hwnd);
    if (index == -26 /* GCL_STYLE */)
        return 0x0003u; /* CS_VREDRAW | CS_HREDRAW */
    return 0;
}

__declspec(dllexport) DWORD GetClassLongW(HANDLE hwnd, int index)
{
    return (DWORD)GetClassLongPtrW(hwnd, index);
}

__declspec(dllexport) HANDLE GetAncestor(HANDLE hwnd, UINT gaFlags)
{
    if (!hwnd || !IsWindow(hwnd))
        return 0;
    if (gaFlags == 1u /* GA_PARENT */)
        return GetParent(hwnd);
    if (gaFlags == 2u /* GA_ROOT */ || gaFlags == 3u /* GA_ROOTOWNER */)
    {
        HANDLE cur = hwnd;
        for (int hop = 0; hop < 32; ++hop)
        {
            HANDLE p = GetParent(cur);
            if (!p)
                break;
            cur = p;
        }
        return cur;
    }
    return 0;
}

__declspec(dllexport) int GetClassNameW(HANDLE hwnd, wchar_t16* lpClassName, int nMaxCount)
{
    if (!hwnd || !lpClassName || nMaxCount <= 0)
        return 0;
    const char* name = (const char*)0;
    int cslot = user32_child_slot(hwnd);
    if (cslot >= 0)
    {
        name = s_child_ctrls[cslot].cls_name[0] ? s_child_ctrls[cslot].cls_name : "Control";
    }
    else
    {
        if (!IsWindow(hwnd))
            return 0;
        for (int i = 0; i < USER32_WIN_CLASS_CAP; ++i)
        {
            if (s_win_classes[i].hwnd == hwnd && s_win_classes[i].name[0])
            {
                name = s_win_classes[i].name;
                break;
            }
        }
        if (!name)
            name = "Window";
    }
    int n = 0;
    while (name[n] && n + 1 < nMaxCount)
    {
        lpClassName[n] = (wchar_t16)(unsigned char)name[n];
        ++n;
    }
    lpClassName[n] = 0;
    return n;
}

__declspec(dllexport) BOOL EnumChildWindows(HANDLE hWndParent, WNDENUMPROC lpEnumFunc, LPARAM lParam)
{
    if (!lpEnumFunc)
        return 0;
    for (int i = 0; i < USER32_CHILD_MAX; ++i)
    {
        if (!s_child_ctrls[i].in_use)
            continue;
        if (hWndParent != 0 && s_child_ctrls[i].parent != hWndParent)
            continue;
        HANDLE ch = (HANDLE)(unsigned long long)(USER32_CHILD_HANDLE_BASE + (unsigned long long)i);
        if (!lpEnumFunc(ch, lParam))
            return 1;
    }
    if (hWndParent != 0)
    {
        unsigned long long buf[32];
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)SYS_WIN_ENUM), "D"((long long)(unsigned long long)buf),
                           "S"((long long)(sizeof(buf) / sizeof(buf[0])))
                         : "memory");
        const unsigned n = (unsigned)rv;
        for (unsigned i = 0; i < n; ++i)
        {
            HANDLE h = (HANDLE)buf[i];
            if (GetParent(h) == hWndParent)
            {
                if (!lpEnumFunc(h, lParam))
                    break;
            }
        }
    }
    return 1;
}

__declspec(dllexport) int MapWindowPoints(HANDLE hWndFrom, HANDLE hWndTo, void* lpPoints, UINT cPoints)
{
    if (!lpPoints)
        return 0;
    int from_x = 0, from_y = 0, to_x = 0, to_y = 0;
    if (hWndFrom && !user32_client_origin_screen(hWndFrom, &from_x, &from_y))
        return 0;
    if (hWndTo && !user32_client_origin_screen(hWndTo, &to_x, &to_y))
        return 0;
    const int dx = from_x - to_x;
    const int dy = from_y - to_y;
    user32_POINT* pts = (user32_POINT*)lpPoints;
    for (UINT i = 0; i < cPoints; ++i)
    {
        pts[i].x += dx;
        pts[i].y += dy;
    }
    return (int)((((unsigned int)dy & 0xFFFFu) << 16) | ((unsigned int)dx & 0xFFFFu));
}

__declspec(dllexport) HANDLE BeginDeferWindowPos(int nNumWindows)
{
    (void)nNumWindows;
    return (HANDLE)(unsigned long long)0xDEF00001ULL;
}

__declspec(dllexport) HANDLE DeferWindowPos(HANDLE hWinPosInfo, HANDLE hWnd, HANDLE hWndInsertAfter, int x, int y,
                                            int cx, int cy, UINT uFlags)
{
    if (!hWinPosInfo)
        return 0;
    (void)SetWindowPos(hWnd, hWndInsertAfter, x, y, cx, cy, uFlags);
    return hWinPosInfo;
}

__declspec(dllexport) BOOL EndDeferWindowPos(HANDLE hWinPosInfo)
{
    return hWinPosInfo ? 1 : 0;
}

#define USER32_PROP_CAP 64
struct user32_prop_entry
{
    HANDLE hwnd;
    unsigned long long atom;
    char key[48];
    HANDLE data;
    int in_use;
};
static struct user32_prop_entry s_props[USER32_PROP_CAP];

static int user32_prop_match(const struct user32_prop_entry* e, HANDLE hwnd, const wchar_t16* lpString)
{
    if (!e->in_use || e->hwnd != hwnd)
        return 0;
    unsigned long long raw = (unsigned long long)lpString;
    if ((raw >> 16) == 0)
        return e->atom == raw;
    char ascii[48];
    win32_w_to_ascii(lpString, ascii, sizeof(ascii));
    return e->atom == 0 && user32_strieq(e->key, ascii, sizeof(e->key));
}

__declspec(dllexport) HANDLE GetPropW(HANDLE hwnd, const wchar_t16* lpString)
{
    if (!hwnd || !lpString)
        return 0;
    for (int i = 0; i < USER32_PROP_CAP; ++i)
    {
        if (user32_prop_match(&s_props[i], hwnd, lpString))
            return s_props[i].data;
    }
    return 0;
}

__declspec(dllexport) BOOL SetPropW(HANDLE hwnd, const wchar_t16* lpString, HANDLE hData)
{
    if (!hwnd || !lpString)
        return 0;
    int empty = -1;
    for (int i = 0; i < USER32_PROP_CAP; ++i)
    {
        if (user32_prop_match(&s_props[i], hwnd, lpString))
        {
            s_props[i].data = hData;
            return 1;
        }
        if (empty < 0 && !s_props[i].in_use)
            empty = i;
    }
    if (empty < 0)
        return 0;
    unsigned long long raw = (unsigned long long)lpString;
    s_props[empty].in_use = 1;
    s_props[empty].hwnd = hwnd;
    s_props[empty].data = hData;
    if ((raw >> 16) == 0)
    {
        s_props[empty].atom = raw;
        s_props[empty].key[0] = '\0';
    }
    else
    {
        s_props[empty].atom = 0;
        win32_w_to_ascii(lpString, s_props[empty].key, sizeof(s_props[empty].key));
    }
    return 1;
}

/* --- OEM / ANSI string helpers + ExitWindowsEx --- */

__declspec(dllexport) BOOL OemToCharBuffA(const char* lpszSrc, char* lpszDst, DWORD cchDstLength)
{
    if (!lpszSrc || !lpszDst)
        return 0;
    if (lpszDst != lpszSrc)
    {
        for (DWORD i = 0; i < cchDstLength; ++i)
            lpszDst[i] = lpszSrc[i];
    }
    return 1;
}

__declspec(dllexport) BOOL OemToCharA(const char* pSrc, char* pDst)
{
    if (!pSrc || !pDst)
        return 0;
    DWORD i = 0;
    while (pSrc[i])
    {
        pDst[i] = pSrc[i];
        ++i;
    }
    pDst[i] = '\0';
    return 1;
}

__declspec(dllexport) BOOL OemToCharBuffW(const char* lpszSrc, wchar_t16* lpszDst, DWORD cchDstLength)
{
    if (!lpszSrc || !lpszDst)
        return 0;
    for (DWORD i = 0; i < cchDstLength; ++i)
        lpszDst[i] = (wchar_t16)(unsigned char)lpszSrc[i];
    return 1;
}

__declspec(dllexport) BOOL CharToOemBuffA(const char* lpszSrc, char* lpszDst, DWORD cchDstLength)
{
    return OemToCharBuffA(lpszSrc, lpszDst, cchDstLength);
}

__declspec(dllexport) BOOL CharToOemA(const char* pSrc, char* pDst)
{
    return OemToCharA(pSrc, pDst);
}

__declspec(dllexport) BOOL CharToOemBuffW(const wchar_t16* lpszSrc, char* lpszDst, DWORD cchDstLength)
{
    if (!lpszSrc || !lpszDst)
        return 0;
    for (DWORD i = 0; i < cchDstLength; ++i)
    {
        wchar_t16 wc = lpszSrc[i];
        lpszDst[i] = (wc < 0x100u) ? (char)(unsigned char)wc : '?';
    }
    return 1;
}

__declspec(dllexport) BOOL ExitWindowsEx(UINT uFlags, DWORD dwReason)
{
    (void)uFlags;
    (void)dwReason;
    return 1;
}

__declspec(dllexport) char* CharPrevExA(unsigned short CodePage, const char* lpStart, const char* lpCurrentChar,
                                        DWORD dwFlags)
{
    (void)CodePage;
    (void)dwFlags;
    if (!lpCurrentChar || !lpStart || lpCurrentChar <= lpStart)
        return (char*)(unsigned long long)lpStart;
    return (char*)(unsigned long long)(lpCurrentChar - 1);
}

/* --- Display, RawInput, Input/Hook, and Window helpers (Unity / UE3 / WinRAR) --- */

__declspec(dllexport) BOOL AllowSetForegroundWindow(DWORD dwProcessId)
{
    (void)dwProcessId;
    return 1;
}

__declspec(dllexport) BOOL BringWindowToTop(HANDLE hwnd)
{
    (void)hwnd;
    return 1;
}

__declspec(dllexport) BOOL CopyRect(int* lprcDst, const int* lprcSrc)
{
    if (!lprcDst || !lprcSrc)
        return 0;
    lprcDst[0] = lprcSrc[0];
    lprcDst[1] = lprcSrc[1];
    lprcDst[2] = lprcSrc[2];
    lprcDst[3] = lprcSrc[3];
    return 1;
}

__declspec(dllexport) BOOL DestroyCursor(HANDLE hCursor)
{
    const unsigned long long raw = (unsigned long long)hCursor;
    if (raw == 0ULL || raw > 0xFFFFFFFFULL)
        return 0;
    const unsigned int v = (unsigned int)raw;
    if ((v & 0xF0000000u) == 0u && (v & 0x0F000000u) == 0x02000000u)
    {
        long long rv = 0;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)SYS_GDI_DELETE_OBJECT) /* SYS_GDI_DELETE_OBJECT */, "D"((long long)v)
                         : "memory");
        return rv ? 1 : 0;
    }
    if (v >= 32512u && v <= 0xFFFFu)
        return 1;
    if (v >= 256u && v < 32512u)
    {
        long long rv = 0;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)SYS_GDI_CREATE_CURSOR_RGBA) /* SYS_GDI_CREATE_CURSOR_RGBA */, "D"(0LL),
                           "S"(0LL), "d"((long long)v)
                         : "memory");
        return rv ? 1 : 0;
    }
    return 0;
}

__declspec(dllexport) UINT GetDoubleClickTime(void)
{
    return (UINT)user32_spi_store_double_click_time();
}

__declspec(dllexport) BOOL SetDoubleClickTime(UINT ms)
{
    User32SpiEnv env;
    user32_spi_env(&env);
    return user32_spi_store_action(&env, 0x0020u /* SPI_SETDOUBLECLICKTIME */, ms, (void*)0, 0, 0u) ? 1 : 0;
}

__declspec(dllexport) LPARAM GetMessageExtraInfo(void)
{
    return 0;
}

__declspec(dllexport) BOOL DragDetect(HANDLE hwnd, long long pt)
{
    (void)hwnd;
    (void)pt;
    return 0;
}

__declspec(dllexport) BOOL TrackMouseEvent(void* lpEventTrack)
{
    (void)lpEventTrack;
    return 1;
}

__declspec(dllexport) HANDLE GetThreadDesktop(DWORD dwThreadId)
{
    (void)dwThreadId;
    return (HANDLE)0xDE500001ULL;
}

__declspec(dllexport) BOOL GetUserObjectInformationA(HANDLE hObj, int nIndex, void* pvInfo, DWORD nLength,
                                                     DWORD* lpnLengthNeeded)
{
    (void)hObj;
    if (nIndex == 2 /* UOI_NAME */)
    {
        static const char kName[] = "Default";
        const DWORD need = (DWORD)sizeof(kName);
        if (lpnLengthNeeded)
            *lpnLengthNeeded = need;
        if (!pvInfo || nLength < need)
            return 0;
        char* dst = (char*)pvInfo;
        for (DWORD i = 0; i < need; ++i)
            dst[i] = kName[i];
        return 1;
    }
    if (lpnLengthNeeded)
        *lpnLengthNeeded = 0;
    return 1;
}

__declspec(dllexport) BOOL GetUserObjectInformationW(HANDLE hObj, int nIndex, void* pvInfo, DWORD nLength,
                                                     DWORD* lpnLengthNeeded)
{
    (void)hObj;
    if (nIndex == 2 /* UOI_NAME */)
    {
        static const wchar_t16 kName[] = {'D', 'e', 'f', 'a', 'u', 'l', 't', 0};
        const DWORD need = (DWORD)sizeof(kName);
        if (lpnLengthNeeded)
            *lpnLengthNeeded = need;
        if (!pvInfo || nLength < need)
            return 0;
        wchar_t16* dst = (wchar_t16*)pvInfo;
        for (DWORD i = 0; i < 8u; ++i)
            dst[i] = kName[i];
        return 1;
    }
    if (lpnLengthNeeded)
        *lpnLengthNeeded = 0;
    return 1;
}

__declspec(dllexport) HANDLE MonitorFromRect(const int* lprc, DWORD dwFlags)
{
    (void)lprc;
    (void)dwFlags;
    return (HANDLE)0x4D4F4E01ULL;
}

__declspec(dllexport) DWORD MsgWaitForMultipleObjects(DWORD nCount, const HANDLE* pHandles, BOOL fWaitAll,
                                                      DWORD dwMilliseconds, DWORD dwWakeMask)
{
    (void)pHandles;
    (void)fWaitAll;
    (void)dwWakeMask;
    if (dwMilliseconds > 0 && dwMilliseconds < 50u)
    {
        long long discard;
        __asm__ volatile("int $0x80"
                         : "=a"(discard)
                         : "a"((long long)19) /* SYS_SLEEP_MS */, "D"((long long)dwMilliseconds)
                         : "memory");
    }
    return nCount; /* WAIT_OBJECT_0 + nCount: message queue ready */
}

__declspec(dllexport) UINT RegisterWindowMessageA(const char* lpString)
{
    if (!lpString)
        return 0u;
    wchar_t16 wbuf[128];
    int i = 0;
    while (i < 127 && lpString[i])
    {
        wbuf[i] = (wchar_t16)(unsigned char)lpString[i];
        ++i;
    }
    wbuf[i] = 0;
    return RegisterWindowMessageW(wbuf);
}

__declspec(dllexport) LRESULT SendMessageTimeoutA(HANDLE hWnd, UINT Msg, WPARAM wParam, LPARAM lParam, UINT fuFlags,
                                                  UINT uTimeout, unsigned long long* lpdwResult)
{
    (void)fuFlags;
    LRESULT r = 0;
    UINT clamped_timeout = (uTimeout == 0u) ? 1u : uTimeout;
    int ok = user32_send_core_timeout(hWnd, Msg, wParam, lParam, clamped_timeout, &r);
    if (lpdwResult)
        *lpdwResult = ok ? (unsigned long long)r : 0ULL;
    return ok ? 1 : 0;
}

__declspec(dllexport) HANDLE RegisterDeviceNotificationW(HANDLE hRecipient, void* NotificationFilter, DWORD Flags)
{
    (void)hRecipient;
    (void)NotificationFilter;
    (void)Flags;
    return (HANDLE)0xDE010001ULL;
}

__declspec(dllexport) BOOL UnregisterDeviceNotification(HANDLE Handle)
{
    (void)Handle;
    return 1;
}

__declspec(dllexport) int GetKeyNameTextW(long lParam, wchar_t16* lpString, int cchSize)
{
    (void)lParam;
    if (!lpString || cchSize <= 0)
        return 0;
    lpString[0] = 0;
    return 0;
}

static void user32_format_klid_hex(UINT klid, char out[9])
{
    static const char kHex[16] = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F'};
    for (int i = 0; i < 8; ++i)
        out[i] = kHex[(klid >> ((7 - i) * 4)) & 0xFu];
    out[8] = 0;
}

__declspec(dllexport) BOOL GetKeyboardLayoutNameA(char* pwszKLID)
{
    if (!pwszKLID)
        return 0;
    const UINT klid = user32_get_thread_hkl(0u) & 0xFFFFu;
    user32_format_klid_hex(klid, pwszKLID);
    return 1;
}

__declspec(dllexport) BOOL GetKeyboardLayoutNameW(wchar_t16* pwszKLID)
{
    if (!pwszKLID)
        return 0;
    char buf[9];
    const UINT klid = user32_get_thread_hkl(0u) & 0xFFFFu;
    user32_format_klid_hex(klid, buf);
    for (int i = 0; i < 9; ++i)
        pwszKLID[i] = (wchar_t16)(unsigned char)buf[i];
    return 1;
}

__declspec(dllexport) int ToUnicode(UINT wVirtKey, UINT wScanCode, const unsigned char* lpKeyState, wchar_t16* pwszBuff,
                                    int cchBuff, UINT wFlags)
{
    (void)wScanCode;
    (void)lpKeyState;
    (void)wFlags;
    if (!pwszBuff || cchBuff <= 0)
        return 0;
    if (wVirtKey >= 'A' && wVirtKey <= 'Z')
    {
        pwszBuff[0] = (wchar_t16)(wVirtKey - 'A' + 'a');
        return 1;
    }
    if ((wVirtKey >= '0' && wVirtKey <= '9') || wVirtKey == ' ')
    {
        pwszBuff[0] = (wchar_t16)wVirtKey;
        return 1;
    }
    return 0;
}

__declspec(dllexport) BOOL EnumDisplayDevicesA(const char* lpDevice, DWORD iDevNum, void* lpDisplayDevice,
                                               DWORD dwFlags)
{
    (void)lpDevice;
    (void)dwFlags;
    if (!lpDisplayDevice || iDevNum > 0u)
        return 0;
    DWORD* p = (DWORD*)lpDisplayDevice;
    if (p[0] < 4u)
        return 0;
    /* DISPLAY_DEVICEA: cb(0), DeviceName[32](4), DeviceString[128](36), StateFlags(164). */
    char* dev_name = (char*)((unsigned char*)lpDisplayDevice + 4);
    static const char kName[] = "\\\\.\\DISPLAY1";
    for (int i = 0; kName[i]; ++i)
        dev_name[i] = kName[i];
    dev_name[12] = 0;
    if (p[0] >= 168u)
    {
        char* dev_str = (char*)((unsigned char*)lpDisplayDevice + 36);
        static const char kDesc[] = "DuetOS Display";
        for (int i = 0; kDesc[i]; ++i)
            dev_str[i] = kDesc[i];
        dev_str[14] = 0;
        *(DWORD*)((unsigned char*)lpDisplayDevice + 164) = 5u; /* ATTACHED_TO_DESKTOP | PRIMARY_DEVICE */
    }
    return 1;
}

__declspec(dllexport) BOOL EnumDisplaySettingsA(const char* lpszDeviceName, DWORD iModeNum, void* lpDevMode)
{
    (void)lpszDeviceName;
    if (!lpDevMode)
        return 0;
    if (iModeNum > 0u && iModeNum < 0xFFFFFFFEu)
        return 0;
    /* DEVMODEA offsets: dmFields @40, dmBitsPerPel @104, dmPelsWidth @108,
     * dmPelsHeight @112, dmDisplayFlags @116, dmDisplayFrequency @120. */
    unsigned char* b = (unsigned char*)lpDevMode;
    *(DWORD*)(b + 40) = 0x005C0000u; /* DM_BITSPERPEL|DM_PELSWIDTH|DM_PELSHEIGHT|DM_DISPLAYFREQUENCY */
    *(DWORD*)(b + 104) = 32u;
    *(DWORD*)(b + 108) = 1280u;
    *(DWORD*)(b + 112) = 720u;
    *(DWORD*)(b + 116) = 0u;
    *(DWORD*)(b + 120) = 60u;
    return 1;
}

__declspec(dllexport) long GetDisplayConfigBufferSizes(DWORD flags, DWORD* numPathArrayElements,
                                                       DWORD* numModeInfoArrayElements)
{
    (void)flags;
    if (numPathArrayElements)
        *numPathArrayElements = 0u;
    if (numModeInfoArrayElements)
        *numModeInfoArrayElements = 0u;
    return 50L; /* ERROR_NOT_SUPPORTED */
}

__declspec(dllexport) long QueryDisplayConfig(DWORD flags, DWORD* numPathArrayElements, void* pathArray,
                                              DWORD* numModeInfoArrayElements, void* modeInfoArray,
                                              void* currentTopologyId)
{
    (void)flags;
    (void)pathArray;
    (void)modeInfoArray;
    (void)currentTopologyId;
    if (numPathArrayElements)
        *numPathArrayElements = 0u;
    if (numModeInfoArrayElements)
        *numModeInfoArrayElements = 0u;
    return 50L; /* ERROR_NOT_SUPPORTED */
}

__declspec(dllexport) long DisplayConfigGetDeviceInfo(void* requestPacket)
{
    (void)requestPacket;
    return 50L; /* ERROR_NOT_SUPPORTED */
}

__declspec(dllexport) UINT GetRawInputDeviceList(void* pRawInputDeviceList, UINT* puiNumDevices, UINT cbSize)
{
    (void)pRawInputDeviceList;
    (void)cbSize;
    if (puiNumDevices)
        *puiNumDevices = 0u;
    return 0u;
}

__declspec(dllexport) UINT GetRawInputDeviceInfoW(HANDLE hDevice, UINT uiCommand, void* pData, UINT* pcbSize)
{
    (void)hDevice;
    (void)uiCommand;
    (void)pData;
    if (pcbSize)
        *pcbSize = 0u;
    return (UINT)-1;
}

__declspec(dllexport) BOOL RegisterRawInputDevices(const void* pRawInputDevices, UINT uiNumDevices, UINT cbSize)
{
    (void)pRawInputDevices;
    (void)uiNumDevices;
    (void)cbSize;
    return 1;
}

__declspec(dllexport) UINT GetRawInputData(HANDLE hRawInput, UINT uiCommand, void* pData, UINT* pcbSize,
                                           UINT cbSizeHeader)
{
    (void)hRawInput;
    (void)uiCommand;
    (void)pData;
    (void)cbSizeHeader;
    if (pcbSize)
        *pcbSize = 0u;
    return 0u;
}

__declspec(dllexport) HANDLE SetWindowsHookExW(int idHook, void* lpfn, HANDLE hmod, DWORD dwThreadId)
{
    (void)idHook;
    (void)lpfn;
    (void)hmod;
    (void)dwThreadId;
    return (HANDLE)0x484F4B01ULL;
}

__declspec(dllexport) HANDLE SetWindowsHookExA(int idHook, void* lpfn, HANDLE hmod, DWORD dwThreadId)
{
    return SetWindowsHookExW(idHook, lpfn, hmod, dwThreadId);
}

__declspec(dllexport) BOOL UnhookWindowsHookEx(HANDLE hhk)
{
    (void)hhk;
    return 1;
}

__declspec(dllexport) LRESULT CallNextHookEx(HANDLE hhk, int nCode, WPARAM wParam, LPARAM lParam)
{
    (void)hhk;
    (void)nCode;
    (void)wParam;
    (void)lParam;
    return 0;
}

__declspec(dllexport) BOOL GetClipCursor(int* lpRect)
{
    if (!lpRect)
        return 0;
    lpRect[0] = 0;
    lpRect[1] = 0;
    lpRect[2] = 1280;
    lpRect[3] = 720;
    return 1;
}

__declspec(dllexport) BOOL GetCursorInfo(void* pci)
{
    if (!pci)
        return 0;
    unsigned char* b = (unsigned char*)pci;
    DWORD cb = *(DWORD*)b;
    if (cb >= 24u)
    {
        *(DWORD*)(b + 4) = 1u; /* CURSOR_SHOWING */
        *(unsigned long long*)(b + 8) = 0x43555201ULL;
        int pt[2] = {0, 0};
        (void)GetCursorPos(pt);
        *(int*)(b + 16) = pt[0];
        *(int*)(b + 20) = pt[1];
    }
    return 1;
}

__declspec(dllexport) HANDLE GetTopWindow(HANDLE hWnd)
{
    (void)hWnd;
    return 0;
}

__declspec(dllexport) BOOL RegisterHotKey(HANDLE hWnd, int id, UINT fsModifiers, UINT vk)
{
    (void)hWnd;
    (void)id;
    (void)fsModifiers;
    (void)vk;
    return 1;
}

__declspec(dllexport) BOOL UnregisterHotKey(HANDLE hWnd, int id)
{
    (void)hWnd;
    (void)id;
    return 1;
}

__declspec(dllexport) UINT SendInput(UINT cInputs, void* pInputs, int cbSize)
{
    (void)pInputs;
    (void)cbSize;
    return cInputs;
}

__declspec(dllexport) BOOL DrawStateW(HANDLE hdc, HANDLE hbrFore, void* qfnCallBack, LPARAM lData, WPARAM wData, int x,
                                      int y, int cx, int cy, UINT uFlags)
{
    (void)hdc;
    (void)hbrFore;
    (void)qfnCallBack;
    (void)lData;
    (void)wData;
    (void)x;
    (void)y;
    (void)cx;
    (void)cy;
    (void)uFlags;
    return 1;
}

__declspec(dllexport) DWORD WaitForInputIdle(HANDLE hProcess, DWORD dwMilliseconds)
{
    (void)hProcess;
    (void)dwMilliseconds;
    return 0u;
}

__declspec(dllexport) HANDLE RemovePropW(HANDLE hwnd, const wchar_t16* lpString)
{
    if (!hwnd || !lpString)
        return 0;
    for (int i = 0; i < USER32_PROP_CAP; ++i)
    {
        if (user32_prop_match(&s_props[i], hwnd, lpString))
        {
            HANDLE old = s_props[i].data;
            s_props[i].in_use = 0;
            s_props[i].data = 0;
            return old;
        }
    }
    return 0;
}

struct user32_scrollbarinfo
{
    DWORD cbSize;
    int rcLeft;
    int rcTop;
    int rcRight;
    int rcBottom;
    int dxyLineButton;
    int xyThumbTop;
    int xyThumbBottom;
    int reserved;
    DWORD rgstate[6];
};

__declspec(dllexport) int SetScrollPos(HANDLE hWnd, int nBar, int nPos, BOOL bRedraw)
{
    if (!hWnd)
        return 0;
    struct user32_scrollinfo cur;
    user32_zero_mem(&cur, (unsigned int)sizeof(cur));
    cur.cbSize = (UINT)sizeof(cur);
    cur.fMask = 0x04u; /* SIF_POS */
    int prev = 0;
    if (GetScrollInfo(hWnd, nBar, &cur))
        prev = cur.nPos;
    cur.fMask = 0x04u; /* SIF_POS */
    cur.nPos = nPos;
    (void)SetScrollInfo(hWnd, nBar, &cur, bRedraw);
    return prev;
}

__declspec(dllexport) BOOL SetScrollRange(HANDLE hWnd, int nBar, int nMinPos, int nMaxPos, BOOL bRedraw)
{
    if (!hWnd)
        return 0;
    struct user32_scrollinfo si;
    user32_zero_mem(&si, (unsigned int)sizeof(si));
    si.cbSize = (UINT)sizeof(si);
    si.fMask = 0x01u; /* SIF_RANGE */
    si.nMin = nMinPos;
    si.nMax = nMaxPos;
    (void)SetScrollInfo(hWnd, nBar, &si, bRedraw);
    return 1;
}

__declspec(dllexport) BOOL GetScrollBarInfo(HANDLE hwnd, long idObject, void* psbi)
{
    if (!hwnd || !psbi)
        return 0;
    struct user32_scrollbarinfo* sbi = (struct user32_scrollbarinfo*)psbi;
    if (sbi->cbSize != 0u && sbi->cbSize < (DWORD)sizeof(*sbi))
        return 0;
    unsigned int bar = 1u; /* SB_VERT default */
    if (idObject == -6L /* OBJID_HSCROLL */)
        bar = 0u;
    else if (idObject == -4L /* OBJID_CLIENT */)
        bar = 2u;
    struct user32_win_controls_req creq;
    user32_zero_mem(&creq, (unsigned int)sizeof(creq));
    creq.abi_version = WIN_CTRL_ABI_VERSION;
    creq.hwnd = (unsigned long long)hwnd;
    creq.item_id = bar;
    sbi->dxyLineButton = 16;
    sbi->reserved = 0;
    for (int i = 0; i < 6; ++i)
        sbi->rgstate[i] = 0u;
    if (!user32_is_child_handle(hwnd) && user32_controls_syscall(WIN_CTRL_OP_GET_SCROLL_INFO, &creq) == 0LL)
    {
        /* out_rect_* holds the full scrollbar track bounds; out_i32_0..1 hold thumb offset & size. */
        sbi->rcLeft = creq.out_rect_x;
        sbi->rcTop = creq.out_rect_y;
        sbi->rcRight = creq.out_rect_x + creq.out_rect_w;
        sbi->rcBottom = creq.out_rect_y + creq.out_rect_h;
        sbi->xyThumbTop = creq.out_i32_0;
        sbi->xyThumbBottom = creq.out_i32_0 + creq.out_i32_1;
        if (creq.out_i32_3 == 0)
            sbi->rgstate[0] = 0x00000001u; /* STATE_SYSTEM_UNAVAILABLE */
    }
    else
    {
        /* Child window (userland-only handle) or no kernel record:
         * derive the same geometry from the local scroll record. */
        const struct user32_scroll_rec* rec = user32_scroll_slot(hwnd, (int)bar, 0);
        struct user32_scroll_geom geom;
        user32_scroll_thumb_compute(rec ? rec->si.nMin : 0, rec ? rec->si.nMax : 100, rec ? rec->si.nPage : 0u,
                                    rec ? rec->si.nPos : 0, USER32_SCROLL_TRACK_LONG, USER32_SCROLL_MIN_THUMB, &geom);
        sbi->rcLeft = 0;
        sbi->rcTop = 0;
        sbi->rcRight = (bar == 0u) ? USER32_SCROLL_TRACK_LONG : USER32_SCROLL_TRACK_THICK;
        sbi->rcBottom = (bar == 0u) ? USER32_SCROLL_TRACK_THICK : USER32_SCROLL_TRACK_LONG;
        sbi->xyThumbTop = geom.thumb_offset;
        sbi->xyThumbBottom = geom.thumb_offset + geom.thumb_size;
        if (!geom.enabled)
            sbi->rgstate[0] = 0x00000001u; /* STATE_SYSTEM_UNAVAILABLE */
    }
    return 1;
}

/* --- Wave 5 engine/GLFW/Spark/Unity/WorldForge exports --- */

/* DPI awareness is kernel-held per process and shared with shcore
 * (SYS_WIN32_DPI_AWARENESS, userland/libs/common/duet_dpi.h): seeded from the
 * manifest at spawn and set at most once. GetDpiForSystem / GetDpiForWindow
 * stay at 96, the real DPI of a compositor with no scale factor. */
__declspec(dllexport) BOOL SetProcessDpiAwarenessContext(HANDLE value)
{
    const int v = duet_dpi_value_from_context((long long)value);
    if (v < 0)
    {
        duet_dpi_set_last_error(87u); /* ERROR_INVALID_PARAMETER */
        return 0;
    }
    const long long r = duet_dpi_syscall(DUET_DPI_OP_SET, (unsigned long long)v);
    if (r < 0)
    {
        duet_dpi_set_last_error(r == DUET_DPI_ERR_ALREADY_SET ? 5u /* ERROR_ACCESS_DENIED */ : 87u);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL SetProcessDPIAware(void)
{
    const long long r = duet_dpi_syscall(DUET_DPI_OP_SET, 1ull /* system aware */);
    if (r >= 0)
        return 1;
    /* Already fixed (manifest or an earlier call): the legacy API reports
     * success iff the process is in fact DPI aware. */
    return duet_dpi_is_aware(duet_dpi_syscall(DUET_DPI_OP_GET, 0ull));
}

__declspec(dllexport) BOOL IsProcessDPIAware(void)
{
    return duet_dpi_is_aware(duet_dpi_syscall(DUET_DPI_OP_GET, 0ull));
}

__declspec(dllexport) BOOL ChangeWindowMessageFilterEx(HANDLE hwnd, UINT message, DWORD action,
                                                       void* pChangeFilterStruct)
{
    (void)hwnd;
    (void)message;
    (void)action;
    (void)pChangeFilterStruct;
    return 1;
}

__declspec(dllexport) BOOL EnableNonClientDpiScaling(HANDLE hwnd)
{
    (void)hwnd;
    return 1;
}

__declspec(dllexport) int GetSystemMetricsForDpi(int nIndex, UINT dpi)
{
    (void)dpi;
    return GetSystemMetrics(nIndex);
}

__declspec(dllexport) BOOL EnumDisplaySettingsExW(const wchar_t16* dev, DWORD mode, void* dm, DWORD flags)
{
    (void)flags;
    return EnumDisplaySettingsW(dev, mode, dm);
}

__declspec(dllexport) long ChangeDisplaySettingsExW(const wchar_t16* dev, void* dm, HANDLE hwnd, DWORD flags,
                                                    void* lParam)
{
    (void)dev;
    (void)dm;
    (void)hwnd;
    (void)flags;
    (void)lParam;
    return 0; /* DISP_CHANGE_SUCCESSFUL */
}

__declspec(dllexport) HANDLE CreateIconIndirect(const void* piconinfo)
{
    if (!piconinfo)
        return 0;
    return (HANDLE)0x49434E01ULL;
}

__declspec(dllexport) BOOL FlashWindow(HANDLE hwnd, BOOL bInvert)
{
    (void)hwnd;
    (void)bInvert;
    return 0;
}

__declspec(dllexport) BOOL FlashWindowEx(const void* pfwi)
{
    (void)pfwi;
    return 0;
}

__declspec(dllexport) BOOL GetLayeredWindowAttributes(HANDLE hwnd, DWORD* pcrKey, unsigned char* pbAlpha,
                                                      DWORD* pdwFlags)
{
    (void)hwnd;
    if (pcrKey)
        *pcrKey = 0;
    if (pbAlpha)
        *pbAlpha = 255;
    if (pdwFlags)
        *pdwFlags = 2u; /* LWA_ALPHA */
    return 1;
}

__declspec(dllexport) BOOL SetLayeredWindowAttributes(HANDLE hwnd, DWORD crKey, unsigned char bAlpha, DWORD dwFlags)
{
    (void)hwnd;
    (void)crKey;
    (void)bAlpha;
    (void)dwFlags;
    return 1;
}

__declspec(dllexport) long GetMessageTime(void)
{
    long long ns = 0;
    __asm__ volatile("int $0x80" : "=a"(ns) : "a"((long long)18) /* SYS_NOW_NS */ : "memory");
    return (long)(unsigned long)((unsigned long long)ns / 1000000ULL);
}

__declspec(dllexport) UINT GetRawInputDeviceInfoA(HANDLE hDevice, UINT uiCommand, void* pData, UINT* pcbSize)
{
    return GetRawInputDeviceInfoW(hDevice, uiCommand, pData, pcbSize);
}

__declspec(dllexport) UINT GetRawInputBuffer(void* pData, UINT* pcbSize, UINT cbSizeHeader)
{
    (void)pData;
    (void)cbSizeHeader;
    if (pcbSize)
        *pcbSize = 0u;
    return 0u;
}

__declspec(dllexport) BOOL IsWindowVisible(HANDLE hwnd)
{
    if (!hwnd)
        return 0;
    for (int depth = 0; depth < 16; ++depth)
    {
        int cslot = user32_child_slot(hwnd);
        if (cslot < 0)
            return (IsWindow(hwnd) && user32_is_window_visible_local(hwnd)) ? 1 : 0;
        if (!s_child_ctrls[cslot].visible)
            return 0;
        HANDLE parent = s_child_ctrls[cslot].parent;
        if (!parent || parent == hwnd)
            return 1;
        hwnd = parent;
    }
    return 0;
}

__declspec(dllexport) BOOL IsWindowUnicode(HANDLE hwnd)
{
    return IsWindow(hwnd);
}

__declspec(dllexport) BOOL SetRect(int* lprc, int xLeft, int yTop, int xRight, int yBottom)
{
    if (!lprc)
        return 0;
    lprc[0] = xLeft;
    lprc[1] = yTop;
    lprc[2] = xRight;
    lprc[3] = yBottom;
    return 1;
}

__declspec(dllexport) HANDLE GetPropA(HANDLE hwnd, const char* lpString)
{
    if (!hwnd || !lpString)
        return 0;
    if (((unsigned long long)lpString & ~0xFFFFULL) == 0ULL)
        return GetPropW(hwnd, (const wchar_t16*)lpString);
    wchar_t16 w[64];
    int i = 0;
    while (lpString[i] && i < 63)
    {
        w[i] = (wchar_t16)(unsigned char)lpString[i];
        ++i;
    }
    w[i] = 0;
    return GetPropW(hwnd, w);
}

__declspec(dllexport) BOOL SetPropA(HANDLE hwnd, const char* lpString, HANDLE hData)
{
    if (!hwnd || !lpString)
        return 0;
    if (((unsigned long long)lpString & ~0xFFFFULL) == 0ULL)
        return SetPropW(hwnd, (const wchar_t16*)lpString, hData);
    wchar_t16 w[64];
    int i = 0;
    while (lpString[i] && i < 63)
    {
        w[i] = (wchar_t16)(unsigned char)lpString[i];
        ++i;
    }
    w[i] = 0;
    return SetPropW(hwnd, w, hData);
}

__declspec(dllexport) HANDLE RemovePropA(HANDLE hwnd, const char* lpString)
{
    if (!hwnd || !lpString)
        return 0;
    if (((unsigned long long)lpString & ~0xFFFFULL) == 0ULL)
        return RemovePropW(hwnd, (const wchar_t16*)lpString);
    wchar_t16 w[64];
    int i = 0;
    while (lpString[i] && i < 63)
    {
        w[i] = (wchar_t16)(unsigned char)lpString[i];
        ++i;
    }
    w[i] = 0;
    return RemovePropW(hwnd, w);
}

/* Window DCs are HWND | this tag (GetDC / BeginPaint here and in gdi32);
 * memory DCs are bare kernel handles (kGdiTagMemDC). */
#define USER32_WINDOW_DC_TAG 0xDC00000000ULL
#define USER32_KGDI_TAG_MASK 0x0F000000ULL
#define USER32_KGDI_TAG_MEMDC 0x01000000ULL

/* gdi32's export, or NULL when the process has no gdi32. Brushes are gdi32
 * objects, so a program holding a real one always has it loaded. */
static void* user32_gdi32_export(const char* name)
{
    static const char kGdi32[] = "gdi32.dll";
    long long base;
    long long fn;
    __asm__ volatile("int $0x80"
                     : "=a"(base)
                     : "a"((long long)SYS_DLL_BASE_BY_NAME), "D"((long long)(unsigned long long)kGdi32),
                       "S"((long long)(sizeof(kGdi32) - 1))
                     : "memory");
    if (base <= 0)
        return (void*)0;
    __asm__ volatile("int $0x80"
                     : "=a"(fn)
                     : "a"(57LL /* SYS_DLL_PROC_ADDRESS */), "D"(base), "S"((long long)(unsigned long long)name)
                     : "memory");
    return (fn > 0) ? (void*)fn : (void*)0;
}

__declspec(dllexport) int FillRect(HANDLE hdc, const int* lprc, HANDLE hbr)
{
    typedef int (*fill_fn)(HANDLE, const void*, HANDLE);
    typedef int (*get_object_fn)(HANDLE, int, void*);
    static fill_fn s_gdi_fill;
    static get_object_fn s_gdi_get_object;
    const unsigned long long dc = (unsigned long long)hdc;
    const unsigned long long br = (unsigned long long)hbr;
    const int window_dc = (dc & USER32_WINDOW_DC_TAG) == USER32_WINDOW_DC_TAG;
    DWORD colour = 0x00FFFFFFu;
    long long rv = 0;
    if (!hdc || !lprc)
        return 0;
    if (lprc[2] <= lprc[0] || lprc[3] <= lprc[1])
        return 1;
    if (br > 0 && br <= 32)
    {
        colour = GetSysColor((int)(br - 1)); /* the COLOR_x + 1 form */
    }
    else if (window_dc)
    {
        /* gdi32 knows the brush's colour and the DC's clip region. */
        if (!s_gdi_fill)
            s_gdi_fill = (fill_fn)user32_gdi32_export("FillRect");
        if (s_gdi_fill)
            return s_gdi_fill(hdc, lprc, hbr);
    }
    else
    {
        unsigned logbrush[4] = {0, 0, 0, 0}; /* LOGBRUSH: lbStyle, lbColor, lbHatch */
        if (!s_gdi_get_object)
            s_gdi_get_object = (get_object_fn)user32_gdi32_export("GetObjectA");
        if (s_gdi_get_object && s_gdi_get_object(hbr, (int)sizeof(logbrush), logbrush) > 0)
        {
            if (logbrush[0] == 1u) /* BS_NULL */
                return 1;
            colour = logbrush[1];
        }
    }
    if (window_dc)
    {
        register long long r10 __asm__("r10") = (long long)lprc[2] - lprc[0];
        register long long r8 __asm__("r8") = (long long)lprc[3] - lprc[1];
        register long long r9 __asm__("r9") = (long long)(unsigned long long)colour;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)USER32_SYS_GDI_FILL_RECT), "D"((long long)(dc & ~USER32_WINDOW_DC_TAG)),
                           "S"((long long)lprc[0]), "d"((long long)lprc[1]), "r"(r10), "r"(r8), "r"(r9)
                         : "memory");
    }
    else if ((dc & USER32_KGDI_TAG_MASK) == USER32_KGDI_TAG_MEMDC)
    {
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"(105LL /* SYS_GDI_FILL_RECT_USER */), "D"((long long)dc),
                           "S"((long long)(unsigned long long)lprc), "d"((long long)(unsigned long long)colour)
                         : "memory");
    }
    return rv > 0;
}

/* Pointer input stubs for modern UnityPlayer / Godot4 (no touch/pen hardware). */
__declspec(dllexport) BOOL EnableMouseInPointer(BOOL fEnable)
{
    (void)fEnable;
    return 0;
}
__declspec(dllexport) BOOL IsMouseInPointerEnabled(void)
{
    return 0;
}
__declspec(dllexport) BOOL GetPointerDevices(UINT* deviceCount, void* pointerDevices)
{
    (void)pointerDevices;
    if (deviceCount)
        *deviceCount = 0u;
    return 1;
}
__declspec(dllexport) BOOL GetPointerType(UINT pointerId, UINT* pointerType)
{
    (void)pointerId;
    if (pointerType)
        *pointerType = 0u;
    return 0;
}
__declspec(dllexport) BOOL GetPointerInfo(UINT pointerId, void* pointerInfo)
{
    (void)pointerId;
    (void)pointerInfo;
    return 0;
}
__declspec(dllexport) BOOL GetPointerTouchInfo(UINT pointerId, void* touchInfo)
{
    (void)pointerId;
    (void)touchInfo;
    return 0;
}
__declspec(dllexport) BOOL GetPointerTouchInfoHistory(UINT pointerId, UINT* entriesCount, void* touchInfo)
{
    (void)pointerId;
    (void)touchInfo;
    if (entriesCount)
        *entriesCount = 0u;
    return 0;
}
__declspec(dllexport) BOOL GetPointerPenInfo(UINT pointerId, void* penInfo)
{
    (void)pointerId;
    (void)penInfo;
    return 0;
}
__declspec(dllexport) BOOL GetPointerPenInfoHistory(UINT pointerId, UINT* entriesCount, void* penInfo)
{
    (void)pointerId;
    (void)penInfo;
    if (entriesCount)
        *entriesCount = 0u;
    return 0;
}
#endif /* !DUETOS_USER32_BMP_DECODE_ONLY */
