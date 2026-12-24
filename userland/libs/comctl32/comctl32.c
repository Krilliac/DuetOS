/* comctl32.dll — common controls. Creates real user32 child windows for
 * statusbars and toolbars, tracks image-list metadata, and exports canonical
 * WinSxS v6 ordinals (@17, @380, @381, @410, @412, @413). */
typedef int BOOL;
typedef unsigned int DWORD;
typedef unsigned long HRESULT;
typedef void* HANDLE;
typedef unsigned short wchar_t16;

#define SYS_DLL_BASE_BY_NAME 172
#define SYS_WIN_CONTROLS_DISPATCH 236
#define COMCTL_WS_CHILD 0x40000000u
#define COMCTL_WS_VISIBLE 0x10000000u

#define CC_WIN_CTRL_ABI_VERSION 1u
#define CC_WIN_CTRL_OP_SET_SCROLL_INFO 15u
#define CC_WIN_CTRL_OP_GET_SCROLL_INFO 16u

struct comctl_win_controls_req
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

typedef char comctl_win_controls_req_sz[(sizeof(struct comctl_win_controls_req) == 256) ? 1 : -1];

struct comctl_scrollinfo
{
    unsigned int cbSize;
    unsigned int fMask;
    int nMin;
    int nMax;
    unsigned int nPage;
    int nPos;
    int nTrackPos;
};

static void cc_zero_mem(void* dst, unsigned int len)
{
    volatile unsigned char* p = (volatile unsigned char*)dst;
    for (unsigned int i = 0; i < len; ++i)
        p[i] = 0;
}

static long long cc_controls_syscall(unsigned int op, struct comctl_win_controls_req* req)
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

typedef HANDLE (*cc_create_win_a_fn)(DWORD, const char*, const char*, DWORD, int, int, int, int, HANDLE, HANDLE, HANDLE,
                                     void*);
typedef HANDLE (*cc_create_win_w_fn)(DWORD, const wchar_t16*, const wchar_t16*, DWORD, int, int, int, int, HANDLE,
                                     HANDLE, HANDLE, void*);
typedef HANDLE (*cc_load_icon_w_fn)(HANDLE, const wchar_t16*);
typedef BOOL (*cc_get_scroll_info_fn)(HANDLE, int, void*);
typedef int (*cc_set_scroll_info_fn)(HANDLE, int, const void*, BOOL);

static cc_create_win_a_fn g_cc_create_win_a = (cc_create_win_a_fn)0;
static cc_create_win_w_fn g_cc_create_win_w = (cc_create_win_w_fn)0;
static cc_load_icon_w_fn g_cc_load_icon_w = (cc_load_icon_w_fn)0;
static cc_get_scroll_info_fn g_cc_get_scroll_info = (cc_get_scroll_info_fn)0;
static cc_set_scroll_info_fn g_cc_set_scroll_info = (cc_set_scroll_info_fn)0;

static unsigned cc_rd16(const unsigned char* p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8);
}

static unsigned cc_rd32(const unsigned char* p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8) | ((unsigned)p[2] << 16) | ((unsigned)p[3] << 24);
}

static int cc_streq(const char* a, const char* b)
{
    if (!a || !b)
        return 0;
    while (*a && *b)
    {
        if (*a != *b)
            return 0;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static void* cc_user32_export(const char* want)
{
    static const char kUser32[] = "user32.dll";
    long long base_v;
    __asm__ volatile("int $0x80"
                     : "=a"(base_v)
                     : "a"((long long)SYS_DLL_BASE_BY_NAME), "D"((long long)(unsigned long long)kUser32),
                       "S"((long long)10)
                     : "memory");
    if (!base_v)
        return (void*)0;
    const unsigned char* base = (const unsigned char*)(unsigned long long)base_v;
    if (base[0] != 'M' || base[1] != 'Z')
        return (void*)0;
    unsigned e_lfanew = cc_rd32(base + 0x3Cu);
    if (e_lfanew < 0x40u || e_lfanew > 0x1000u)
        return (void*)0;
    const unsigned char* nt = base + e_lfanew;
    if (nt[0] != 'P' || nt[1] != 'E' || nt[2] != 0 || nt[3] != 0)
        return (void*)0;
    const unsigned char* opt = nt + 24u;
    unsigned magic = cc_rd16(opt);
    unsigned dd_off = (magic == 0x20Bu) ? 112u : ((magic == 0x10Bu) ? 96u : 0u);
    if (dd_off == 0u)
        return (void*)0;
    unsigned exp_rva = cc_rd32(opt + dd_off);
    unsigned exp_sz = cc_rd32(opt + dd_off + 4u);
    if (exp_rva == 0u || exp_sz < 40u)
        return (void*)0;
    const unsigned char* exp = base + exp_rva;
    unsigned num_names = cc_rd32(exp + 24u);
    unsigned addr_fns = cc_rd32(exp + 28u);
    unsigned addr_names = cc_rd32(exp + 32u);
    unsigned addr_ords = cc_rd32(exp + 36u);
    if (num_names > 4096u || addr_fns == 0u || addr_names == 0u || addr_ords == 0u)
        return (void*)0;
    for (unsigned i = 0; i < num_names; ++i)
    {
        unsigned nr = cc_rd32(base + addr_names + i * 4u);
        if (nr != 0u && cc_streq((const char*)(base + nr), want))
        {
            unsigned oi = cc_rd16(base + addr_ords + i * 2u);
            unsigned fr = cc_rd32(base + addr_fns + oi * 4u);
            if (fr != 0u)
                return (void*)(base + fr);
        }
    }
    return (void*)0;
}

static void cc_resolve_user32(void)
{
    if (!g_cc_create_win_a)
        g_cc_create_win_a = (cc_create_win_a_fn)cc_user32_export("CreateWindowExA");
    if (!g_cc_create_win_w)
        g_cc_create_win_w = (cc_create_win_w_fn)cc_user32_export("CreateWindowExW");
    if (!g_cc_load_icon_w)
        g_cc_load_icon_w = (cc_load_icon_w_fn)cc_user32_export("LoadIconW");
    if (!g_cc_get_scroll_info)
        g_cc_get_scroll_info = (cc_get_scroll_info_fn)cc_user32_export("GetScrollInfo");
    if (!g_cc_set_scroll_info)
        g_cc_set_scroll_info = (cc_set_scroll_info_fn)cc_user32_export("SetScrollInfo");
}

#define COMCTL_IMAGELIST_BASE 0x494D4C00ULL
#define COMCTL_IMAGELIST_CAP 32

typedef struct
{
    int in_use;
    int cx;
    int cy;
    int count;
    DWORD bk_color;
} ComctlImageList;

static ComctlImageList g_imagelists[COMCTL_IMAGELIST_CAP];

static ComctlImageList* cc_iml_resolve(HANDLE h)
{
    unsigned long long raw = (unsigned long long)h;
    if (raw <= COMCTL_IMAGELIST_BASE || raw > COMCTL_IMAGELIST_BASE + COMCTL_IMAGELIST_CAP)
        return (ComctlImageList*)0;
    ComctlImageList* iml = &g_imagelists[raw - COMCTL_IMAGELIST_BASE - 1ULL];
    return iml->in_use ? iml : (ComctlImageList*)0;
}

__declspec(dllexport) BOOL InitCommonControls(void)
{
    return 1;
}
__declspec(dllexport) BOOL InitCommonControlsEx(const void* picce)
{
    (void)picce;
    return 1;
}
__declspec(dllexport) HANDLE CreateStatusWindowA(long style, const char* text, HANDLE parent, unsigned int id)
{
    cc_resolve_user32();
    if (g_cc_create_win_a && parent)
    {
        return g_cc_create_win_a(0u, "msctls_statusbar32", text ? text : "",
                                 (DWORD)style | COMCTL_WS_CHILD | COMCTL_WS_VISIBLE, 0, 0, 640, 22, parent,
                                 (HANDLE)(unsigned long long)id, (HANDLE)0, (void*)0);
    }
    return (HANDLE)0;
}
__declspec(dllexport) HANDLE CreateStatusWindowW(long style, const wchar_t16* text, HANDLE parent, unsigned int id)
{
    static const wchar_t16 kCls[] = {'m', 's', 'c', 't', 'l', 's', '_', 's', 't', 'a',
                                     't', 'u', 's', 'b', 'a', 'r', '3', '2', 0};
    static const wchar_t16 kEmpty[] = {0};
    cc_resolve_user32();
    if (g_cc_create_win_w && parent)
    {
        return g_cc_create_win_w(0u, kCls, text ? text : kEmpty, (DWORD)style | COMCTL_WS_CHILD | COMCTL_WS_VISIBLE, 0,
                                 0, 640, 22, parent, (HANDLE)(unsigned long long)id, (HANDLE)0, (void*)0);
    }
    return (HANDLE)0;
}
__declspec(dllexport) BOOL PropertySheetA(const void* hdr)
{
    (void)hdr;
    return 0;
}
__declspec(dllexport) BOOL PropertySheetW(const void* hdr)
{
    (void)hdr;
    return 0;
}
__declspec(dllexport) HANDLE ImageList_Create(int cx, int cy, unsigned int flags, int initial, int grow)
{
    (void)flags;
    (void)initial;
    (void)grow;
    for (int i = 0; i < COMCTL_IMAGELIST_CAP; ++i)
    {
        if (!g_imagelists[i].in_use)
        {
            g_imagelists[i].in_use = 1;
            g_imagelists[i].cx = cx > 0 ? cx : 16;
            g_imagelists[i].cy = cy > 0 ? cy : 16;
            g_imagelists[i].count = 0;
            g_imagelists[i].bk_color = 0xFFFFFFFFu;
            return (HANDLE)(COMCTL_IMAGELIST_BASE + (unsigned long long)i + 1ULL);
        }
    }
    return (HANDLE)0;
}
__declspec(dllexport) BOOL ImageList_Destroy(HANDLE h)
{
    ComctlImageList* iml = cc_iml_resolve(h);
    if (iml)
        iml->in_use = 0;
    return 1;
}

__declspec(dllexport) int ImageList_AddIcon(HANDLE list, HANDLE icon)
{
    (void)icon;
    ComctlImageList* iml = cc_iml_resolve(list);
    if (!iml)
        return -1;
    return iml->count++;
}

__declspec(dllexport) int ImageList_ReplaceIcon(HANDLE list, int index, HANDLE icon)
{
    (void)icon;
    ComctlImageList* iml = cc_iml_resolve(list);
    if (!iml)
        return -1;
    if (index < 0 || index >= iml->count)
        return iml->count++;
    return index;
}

__declspec(dllexport) BOOL ImageList_Draw(HANDLE list, int index, HANDLE dc, int x, int y, unsigned int style)
{
    (void)list;
    (void)index;
    (void)dc;
    (void)x;
    (void)y;
    (void)style;
    return 1;
}

__declspec(dllexport) int ImageList_GetImageCount(HANDLE list)
{
    ComctlImageList* iml = cc_iml_resolve(list);
    return iml ? iml->count : 0;
}

/* DefSubclassProc — passthrough. */
__declspec(dllexport) long long DefSubclassProc(HANDLE hwnd, unsigned int msg, unsigned long long wp,
                                                unsigned long long lp)
{
    (void)hwnd;
    (void)msg;
    (void)wp;
    (void)lp;
    return 0;
}

__declspec(dllexport) BOOL SetWindowSubclass(HANDLE hwnd, void* subclass, unsigned long long id, unsigned long long ref)
{
    (void)hwnd;
    (void)subclass;
    (void)id;
    (void)ref;
    return 1;
}

__declspec(dllexport) BOOL RemoveWindowSubclass(HANDLE hwnd, void* subclass, unsigned long long id)
{
    (void)hwnd;
    (void)subclass;
    (void)id;
    return 1;
}

__declspec(dllexport) BOOL GetWindowSubclass(HANDLE hwnd, void* subclass, unsigned long long id,
                                             unsigned long long* ref)
{
    (void)hwnd;
    (void)subclass;
    (void)id;
    if (ref)
        *ref = 0;
    return 0;
}

/* TaskDialog - user32 owns the modal prompt (DuetOsTaskDialog); this side
 * resolves string resources and reads the config. */
typedef int (*cc_task_dialog_fn)(HANDLE owner, const wchar_t16* title, const wchar_t16* instruction,
                                 const wchar_t16* content, unsigned int buttons, int default_id, int cancellable,
                                 int* pressed);
typedef int (*cc_load_string_w_fn)(HANDLE inst, unsigned int id, wchar_t16* buf, int cap);

#define CC_E_FAIL ((long)(int)0x80004005u)
#define CC_E_NOTIMPL ((long)(int)0x80004001u)
#define CC_E_INVALIDARG ((long)(int)0x80070057u)

/* A string argument may be MAKEINTRESOURCE(id): load it into `buf`. */
static const wchar_t16* cc_dialog_string(HANDLE inst, const wchar_t16* s, wchar_t16* buf, int cap)
{
    const unsigned long long v = (unsigned long long)s;
    if (v == 0ULL || v > 0xFFFFULL)
        return s;
    buf[0] = 0;
    cc_load_string_w_fn load = (cc_load_string_w_fn)cc_user32_export("LoadStringW");
    if (load)
        (void)load(inst, (unsigned int)v, buf, cap);
    return buf;
}

static long cc_task_dialog(HANDLE owner, HANDLE inst, const wchar_t16* title, const wchar_t16* main_inst,
                           const wchar_t16* content, unsigned int buttons, int default_id, int cancellable, int* button)
{
    wchar_t16 title_buf[64];
    wchar_t16 main_buf[256];
    wchar_t16 content_buf[512];
    int pressed = 0;
    cc_task_dialog_fn show = (cc_task_dialog_fn)cc_user32_export("DuetOsTaskDialog");
    if (button)
        *button = 0;
    if (!show)
        return CC_E_FAIL;
    const long hr =
        show(owner, cc_dialog_string(inst, title, title_buf, 64), cc_dialog_string(inst, main_inst, main_buf, 256),
             cc_dialog_string(inst, content, content_buf, 512), buttons, default_id, cancellable, &pressed);
    if (hr == 0 && button)
        *button = pressed;
    return hr;
}

__declspec(dllexport) long TaskDialog(HANDLE owner, HANDLE inst, const wchar_t16* title, const wchar_t16* main_inst,
                                      const wchar_t16* content, int common_btns, const wchar_t16* icon, int* button)
{
    (void)icon; /* GAP: the icon is not drawn - revisit with system icons in user32. */
    return cc_task_dialog(owner, inst, title, main_inst, content, (unsigned int)common_btns, 0, 0, button);
}

/* TASKDIALOGCONFIG, byte-packed as in commctrl.h. */
#pragma pack(push, 1)
struct cc_taskdialogconfig
{
    unsigned int cbSize;
    HANDLE hwndParent;
    HANDLE hInstance;
    unsigned int dwFlags;
    unsigned int dwCommonButtons;
    const wchar_t16* pszWindowTitle;
    HANDLE hMainIcon;
    const wchar_t16* pszMainInstruction;
    const wchar_t16* pszContent;
    unsigned int cButtons;
    const void* pButtons;
    int nDefaultButton;
    unsigned int cRadioButtons;
    const void* pRadioButtons;
    int nDefaultRadioButton;
    const wchar_t16* pszVerificationText;
    const wchar_t16* pszExpandedInformation;
    const wchar_t16* pszExpandedControlText;
    const wchar_t16* pszCollapsedControlText;
    HANDLE hFooterIcon;
    const wchar_t16* pszFooter;
    void* pfCallback;
    long long lpCallbackData;
    unsigned int cxWidth;
};
#pragma pack(pop)
typedef char cc_taskdialogconfig_sz[(sizeof(struct cc_taskdialogconfig) == 160) ? 1 : -1];

#define CC_TDF_ALLOW_DIALOG_CANCELLATION 0x0008u
#define CC_TDF_VERIFICATION_FLAG_CHECKED 0x0100u
#define CC_TDF_CALLBACK_TIMER 0x0800u

/* GAP: custom buttons, radio buttons and any callback are refused, so the
 * program falls back instead of getting an answer nobody gave (a callback may
 * veto a button; ignoring it would overrule the program without a word); the
 * footer, expander and verification text are not drawn - revisit when user32's
 * prompt can lay those out and report its buttons. */
__declspec(dllexport) long TaskDialogIndirect(const void* config, int* button, int* radio_button, int* verification)
{
    const struct cc_taskdialogconfig* c = (const struct cc_taskdialogconfig*)config;
    if (button)
        *button = 0;
    if (radio_button)
        *radio_button = 0;
    if (verification)
        *verification = 0;
    if (!c || c->cbSize != sizeof(*c))
        return CC_E_INVALIDARG;
    if (c->cButtons != 0u || c->cRadioButtons != 0u || c->pfCallback != 0 || (c->dwFlags & CC_TDF_CALLBACK_TIMER) != 0u)
        return CC_E_NOTIMPL;
    const long hr = cc_task_dialog(c->hwndParent, c->hInstance, c->pszWindowTitle, c->pszMainInstruction, c->pszContent,
                                   c->dwCommonButtons, c->nDefaultButton,
                                   (c->dwFlags & CC_TDF_ALLOW_DIALOG_CANCELLATION) != 0u, button);
    if (hr == 0 && verification)
        *verification = (c->dwFlags & CC_TDF_VERIFICATION_FLAG_CHECKED) != 0u;
    return hr;
}

/* _TrackMouseEvent — mouse-leave tracking. v0 reports success;
 * the WM_MOUSELEAVE never fires because no real tracker. */
__declspec(dllexport) BOOL _TrackMouseEvent(void* track_info)
{
    (void)track_info;
    return 1;
}

/* DrawStatusTextA / DrawStatusTextW — status-bar text. */
__declspec(dllexport) void DrawStatusTextA(HANDLE dc, const void* rect, const char* text, unsigned int flags)
{
    (void)dc;
    (void)rect;
    (void)text;
    (void)flags;
}

__declspec(dllexport) void DrawStatusTextW(HANDLE dc, const void* rect, const wchar_t16* text, unsigned int flags)
{
    (void)dc;
    (void)rect;
    (void)text;
    (void)flags;
}

/* CreateToolbarEx / CreateUpDownControl / CreateMappedBitmap —
 * legacy control constructors. NULL is the failure signal that
 * older code already handles. */
__declspec(dllexport) HANDLE CreateToolbarEx(HANDLE parent, DWORD style, unsigned int id, int bmp_count, HANDLE inst,
                                             unsigned long long bmp_id, const void* buttons, int btn_count, int dxbmp,
                                             int dybmp, int dxnbmp, int dynbmp, unsigned int struct_size)
{
    (void)bmp_count;
    (void)bmp_id;
    (void)buttons;
    (void)btn_count;
    (void)dxbmp;
    (void)dybmp;
    (void)dxnbmp;
    (void)dynbmp;
    (void)struct_size;
    cc_resolve_user32();
    if (g_cc_create_win_a && parent)
    {
        return g_cc_create_win_a(0u, "ToolbarWindow32", "", style | COMCTL_WS_CHILD | COMCTL_WS_VISIBLE, 0, 0, 640, 28,
                                 parent, (HANDLE)(unsigned long long)id, inst, (void*)0);
    }
    return (HANDLE)0;
}

__declspec(dllexport) HANDLE CreateUpDownControl(DWORD style, int x, int y, int cx, int cy, HANDLE parent, int id,
                                                 HANDLE inst, HANDLE buddy, int max, int min, int pos)
{
    (void)style;
    (void)x;
    (void)y;
    (void)cx;
    (void)cy;
    (void)parent;
    (void)id;
    (void)inst;
    (void)buddy;
    (void)max;
    (void)min;
    (void)pos;
    return (HANDLE)0;
}

__declspec(dllexport) HANDLE CreateMappedBitmap(HANDLE inst, unsigned long long id, unsigned int flags, void* info,
                                                int map_size)
{
    (void)inst;
    (void)id;
    (void)flags;
    (void)info;
    (void)map_size;
    return (HANDLE)0;
}

/* DPA_* helpers — dynamic pointer arrays. v0 returns NULL handle
 * for create + 0 / FALSE for everything else. */
__declspec(dllexport) HANDLE DPA_Create(int grow)
{
    (void)grow;
    return (HANDLE)0;
}

__declspec(dllexport) BOOL DPA_Destroy(HANDLE dpa)
{
    (void)dpa;
    return 1;
}

__declspec(dllexport) int DPA_GetPtrCount(HANDLE dpa)
{
    (void)dpa;
    return 0;
}

__declspec(dllexport) void* DPA_GetPtr(HANDLE dpa, int idx)
{
    (void)dpa;
    (void)idx;
    return (void*)0;
}

/* DSA_* — dynamic structure arrays. */
__declspec(dllexport) HANDLE DSA_Create(int item_size, int grow)
{
    (void)item_size;
    (void)grow;
    return (HANDLE)0;
}

__declspec(dllexport) BOOL DSA_Destroy(HANDLE dsa)
{
    (void)dsa;
    return 1;
}

__declspec(dllexport) int DSA_GetItemCount(HANDLE dsa)
{
    (void)dsa;
    return 0;
}

/* GetMUILanguage / SetMUILanguage / InitMUILanguage — multilingual
 * UI helpers. v0 reports en-US (LANG_NEUTRAL_SUBLANG_NEUTRAL = 0)
 * so callers settle on default-language strings. */
__declspec(dllexport) unsigned short GetMUILanguage(void)
{
    return 0; /* MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL) */
}

__declspec(dllexport) void SetMUILanguage(unsigned short lang)
{
    (void)lang;
}

__declspec(dllexport) void InitMUILanguage(unsigned short lang)
{
    (void)lang;
}

/* HIMAGELIST helpers (extra) — ImageList_GetIconSize, _ReadEx,
 * _SetImageCount. */
__declspec(dllexport) BOOL ImageList_GetIconSize(HANDLE list, int* cx, int* cy)
{
    ComctlImageList* iml = cc_iml_resolve(list);
    if (cx)
        *cx = iml ? iml->cx : 16;
    if (cy)
        *cy = iml ? iml->cy : 16;
    return 1;
}

__declspec(dllexport) BOOL ImageList_SetImageCount(HANDLE list, unsigned int count)
{
    ComctlImageList* iml = cc_iml_resolve(list);
    if (iml)
        iml->count = (int)count;
    return 1;
}

__declspec(dllexport) HANDLE ImageList_LoadImageA(HANDLE inst, const char* file, int cx, int grow,
                                                  unsigned int mask_color, unsigned int type, unsigned int flags)
{
    (void)inst;
    (void)file;
    (void)cx;
    (void)grow;
    (void)mask_color;
    (void)type;
    (void)flags;
    return (HANDLE)0;
}

__declspec(dllexport) HANDLE ImageList_LoadImageW(HANDLE inst, const wchar_t16* file, int cx, int grow,
                                                  unsigned int mask_color, unsigned int type, unsigned int flags)
{
    (void)inst;
    (void)file;
    (void)cx;
    (void)grow;
    (void)mask_color;
    (void)type;
    (void)flags;
    return (HANDLE)0;
}

__declspec(dllexport) BOOL ImageList_BeginDrag(HANDLE list, int track_idx, int dx_hotspot, int dy_hotspot)
{
    (void)list;
    (void)track_idx;
    (void)dx_hotspot;
    (void)dy_hotspot;
    return 1;
}

__declspec(dllexport) void ImageList_EndDrag(void) {}

__declspec(dllexport) BOOL ImageList_DragEnter(HANDLE wnd_lock, int x, int y)
{
    (void)wnd_lock;
    (void)x;
    (void)y;
    return 1;
}

__declspec(dllexport) BOOL ImageList_DragLeave(HANDLE wnd_lock)
{
    (void)wnd_lock;
    return 1;
}

__declspec(dllexport) BOOL ImageList_DragMove(int x, int y)
{
    (void)x;
    (void)y;
    return 1;
}

/* Flat scroll bars are not drawn by this comctl32 (as in comctl32 v6),
 * so the FlatSB_* entry points behave like the standard user32 scroll
 * APIs and forward to them. user32 owns the routing: kernel-backed
 * state for top-level windows, its local record for child windows
 * (userland-only handles the kernel controls dispatcher denies). The
 * direct kernel call below is only the fallback for a process where
 * user32.dll cannot be resolved; no child window can exist there. */
__declspec(dllexport) BOOL FlatSB_GetScrollInfo(HANDLE wnd, int bar, void* si)
{
    struct comctl_scrollinfo* dst = (struct comctl_scrollinfo*)si;
    if (!wnd || !dst || dst->cbSize < (unsigned int)sizeof(*dst) || bar < 0 || bar > 2)
        return 0;
    cc_resolve_user32();
    if (g_cc_get_scroll_info)
        return g_cc_get_scroll_info(wnd, bar, si);
    struct comctl_win_controls_req req;
    cc_zero_mem(&req, (unsigned int)sizeof(req));
    req.abi_version = CC_WIN_CTRL_ABI_VERSION;
    req.hwnd = (unsigned long long)wnd;
    req.item_id = (unsigned int)bar;
    if (cc_controls_syscall(CC_WIN_CTRL_OP_GET_SCROLL_INFO, &req) != 0LL)
        return 0;
    if (dst->fMask & 0x01u /* SIF_RANGE */)
    {
        dst->nMin = (int)req.out_u32_2;
        dst->nMax = (int)req.out_u32_3;
    }
    if (dst->fMask & 0x02u /* SIF_PAGE */)
        dst->nPage = req.out_u32_1;
    if (dst->fMask & 0x04u /* SIF_POS */)
        dst->nPos = (int)req.out_u32_0;
    if (dst->fMask & 0x10u /* SIF_TRACKPOS */)
        dst->nTrackPos = (int)req.out_u32_0;
    return 1;
}

__declspec(dllexport) int FlatSB_SetScrollInfo(HANDLE wnd, int bar, void* si, BOOL redraw)
{
    const struct comctl_scrollinfo* src = (const struct comctl_scrollinfo*)si;
    if (!wnd || !src || src->cbSize < (unsigned int)sizeof(*src) || bar < 0 || bar > 2)
        return 0;
    cc_resolve_user32();
    if (g_cc_set_scroll_info)
        return g_cc_set_scroll_info(wnd, bar, si, redraw);
    struct comctl_scrollinfo cur;
    cur.cbSize = (unsigned int)sizeof(cur);
    cur.fMask = 0x17u; /* SIF_ALL */
    cur.nMin = 0;
    cur.nMax = 100;
    cur.nPage = 0u;
    cur.nPos = 0;
    cur.nTrackPos = 0;
    (void)FlatSB_GetScrollInfo(wnd, bar, &cur);
    if (src->fMask & 0x01u /* SIF_RANGE */)
    {
        cur.nMin = src->nMin;
        cur.nMax = src->nMax;
    }
    if (src->fMask & 0x02u /* SIF_PAGE */)
        cur.nPage = src->nPage;
    if (src->fMask & 0x04u /* SIF_POS */)
        cur.nPos = src->nPos;

    struct comctl_win_controls_req req;
    cc_zero_mem(&req, (unsigned int)sizeof(req));
    req.abi_version = CC_WIN_CTRL_ABI_VERSION;
    req.hwnd = (unsigned long long)wnd;
    req.item_id = (unsigned int)bar;
    req.x = cur.nMin;
    req.y = cur.nMax;
    req.w = (int)cur.nPage;
    req.h = cur.nPos;
    req.param_a = 1;
    req.param_b = 16;
    req.param_c = (bar == 0) ? 200 : 16;
    req.param_d = (bar == 0) ? 16 : 200;
    if (cc_controls_syscall(CC_WIN_CTRL_OP_SET_SCROLL_INFO, &req) != 0LL)
        return 0;
    return (int)req.out_u32_0;
}

__declspec(dllexport) int FlatSB_SetScrollPos(HANDLE wnd, int bar, int pos, BOOL redraw)
{
    if (!wnd || bar < 0 || bar > 2)
        return 0;
    struct comctl_scrollinfo cur;
    cc_zero_mem(&cur, (unsigned int)sizeof(cur));
    cur.cbSize = (unsigned int)sizeof(cur);
    cur.fMask = 0x04u; /* SIF_POS */
    int prev = 0;
    if (FlatSB_GetScrollInfo(wnd, bar, &cur))
        prev = cur.nPos;
    cur.fMask = 0x04u;
    cur.nPos = pos;
    (void)FlatSB_SetScrollInfo(wnd, bar, &cur, redraw);
    return prev;
}

__declspec(dllexport) BOOL FlatSB_SetScrollRange(HANDLE wnd, int bar, int min_pos, int max_pos, BOOL redraw)
{
    if (!wnd || bar < 0 || bar > 2)
        return 0;
    struct comctl_scrollinfo si;
    cc_zero_mem(&si, (unsigned int)sizeof(si));
    si.cbSize = (unsigned int)sizeof(si);
    si.fMask = 0x01u; /* SIF_RANGE */
    si.nMin = min_pos;
    si.nMax = max_pos;
    (void)FlatSB_SetScrollInfo(wnd, bar, &si, redraw);
    return 1;
}

__declspec(dllexport) BOOL InitializeFlatSB(HANDLE wnd)
{
    return wnd ? 1 : 0;
}

__declspec(dllexport) HRESULT UninitializeFlatSB(HANDLE wnd)
{
    (void)wnd;
    return 0;
}

/* MakeDragList / DrawInsert — list-box drag UI. */
__declspec(dllexport) BOOL MakeDragList(HANDLE wnd_lb)
{
    (void)wnd_lb;
    return 0;
}

__declspec(dllexport) void DrawInsert(HANDLE wnd_parent, HANDLE wnd_lb, int item)
{
    (void)wnd_parent;
    (void)wnd_lb;
    (void)item;
}

__declspec(dllexport) int LBItemFromPt(HANDLE wnd_lb, long ppt_packed, BOOL auto_scroll)
{
    (void)wnd_lb;
    (void)ppt_packed;
    (void)auto_scroll;
    return -1; /* LB_ERR */
}

__declspec(dllexport) int ImageList_Add(HANDLE list, HANDLE bm_image, HANDLE bm_mask)
{
    (void)bm_image;
    (void)bm_mask;
    ComctlImageList* iml = cc_iml_resolve(list);
    return iml ? iml->count++ : 0;
}

__declspec(dllexport) int ImageList_AddMasked(HANDLE list, HANDLE bm_image, DWORD cr_mask)
{
    (void)bm_image;
    (void)cr_mask;
    ComctlImageList* iml = cc_iml_resolve(list);
    return iml ? iml->count++ : 0;
}

__declspec(dllexport) BOOL ImageList_DrawEx(HANDLE list, int i, HANDLE hdc_dst, int x, int y, int dx, int dy,
                                            DWORD rgb_bk, DWORD rgb_fg, unsigned int fStyle)
{
    (void)list;
    (void)i;
    (void)hdc_dst;
    (void)x;
    (void)y;
    (void)dx;
    (void)dy;
    (void)rgb_bk;
    (void)rgb_fg;
    (void)fStyle;
    return 1;
}

__declspec(dllexport) DWORD ImageList_SetBkColor(HANDLE list, DWORD clr_bk)
{
    ComctlImageList* iml = cc_iml_resolve(list);
    if (!iml)
        return 0xFFFFFFFFu;
    DWORD prev = iml->bk_color;
    iml->bk_color = clr_bk;
    return prev;
}

__declspec(dllexport) HRESULT LoadIconWithScaleDown(HANDLE hinst, const wchar_t16* name, int cx, int cy, HANDLE* out)
{
    (void)cx;
    (void)cy;
    if (!out)
        return 0x80070057UL; /* E_INVALIDARG */
    *out = (HANDLE)0;
    cc_resolve_user32();
    if (g_cc_load_icon_w)
    {
        HANDLE icon = g_cc_load_icon_w(hinst, name);
        if (icon)
        {
            *out = icon;
            return 0UL; /* S_OK */
        }
    }
    return 0x80004005UL; /* E_FAIL */
}

__declspec(dllexport) HRESULT LoadIconMetric(HANDLE hinst, const wchar_t16* name, int lims, HANDLE* out)
{
    int sz = (lims == 0) ? 16 : 32;
    return LoadIconWithScaleDown(hinst, name, sz, sz, out);
}
