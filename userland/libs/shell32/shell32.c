/*
 * userland/libs/shell32/shell32.c — 13 stubs: CommandLineToArgvW,
 * Extract/File/Folder/ShellExecute. All return NULL / -1 / FAIL.
 */

typedef int BOOL;
typedef unsigned int UINT;
typedef unsigned int DWORD;
typedef unsigned long HRESULT;
typedef void* HANDLE;
typedef unsigned short wchar_t16;
typedef unsigned long long SIZE_T;
typedef unsigned long long UINT_PTR;

#define S_OK 0UL
#define E_FAIL 0x80004005UL

/* CommandLineToArgvW — minimal whitespace-split parser.
 * Allocates a single LocalAlloc block holding the argv pointer
 * array followed by a parallel buffer of the parsed tokens. */
__declspec(dllexport) wchar_t16** CommandLineToArgvW(const wchar_t16* cmd, int* argc)
{
    if (argc == (int*)0)
        return (wchar_t16**)0;
    *argc = 0;
    if (cmd == (const wchar_t16*)0)
        return (wchar_t16**)0;
    /* First pass: count tokens, total chars. */
    int n = 0, total = 0;
    int i = 0;
    while (cmd[i] != 0)
    {
        while (cmd[i] == ' ' || cmd[i] == '\t')
            ++i;
        if (cmd[i] == 0)
            break;
        ++n;
        while (cmd[i] != 0 && cmd[i] != ' ' && cmd[i] != '\t')
        {
            ++i;
            ++total;
        }
        ++total; /* NUL */
    }
    /* Empty / whitespace-only commands count zero tokens. The syscall
     * gladly returns success on a zero-byte allocation (some allocators
     * hand out a non-null pointer to an empty block), at which point
     * the second pass's `argv[k++] = ...` writes one wchar_t16* past
     * the allocation. Short-circuit before we ask for nothing. */
    if (n == 0)
        return (wchar_t16**)0;
    /* Allocate via SYS_HEAP_ALLOC — argv pointers + parallel chars. */
    unsigned long bytes = (unsigned long)n * sizeof(wchar_t16*) + (unsigned long)total * sizeof(wchar_t16);
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)bytes)
                     : "memory");
    if (rv == 0)
        return (wchar_t16**)0;
    wchar_t16** argv = (wchar_t16**)rv;
    wchar_t16* str_buf = (wchar_t16*)((unsigned char*)rv + n * sizeof(wchar_t16*));
    /* Second pass: copy. */
    int k = 0, w = 0;
    i = 0;
    while (cmd[i] != 0)
    {
        while (cmd[i] == ' ' || cmd[i] == '\t')
            ++i;
        if (cmd[i] == 0)
            break;
        argv[k++] = &str_buf[w];
        while (cmd[i] != 0 && cmd[i] != ' ' && cmd[i] != '\t')
        {
            str_buf[w++] = cmd[i++];
        }
        str_buf[w++] = 0;
    }
    *argc = n;
    return argv;
}

__declspec(dllexport) UINT ExtractIconW(HANDLE h, const wchar_t16* file, UINT idx)
{
    (void)h;
    (void)file;
    (void)idx;
    return 0; /* NULL HICON */
}

__declspec(dllexport) UINT ExtractIconExW(const wchar_t16* file, int idx, HANDLE* large, HANDLE* small, UINT n)
{
    (void)file;
    (void)idx;
    (void)large;
    (void)small;
    (void)n;
    return 0;
}

__declspec(dllexport) int SHCreateDirectoryW(HANDLE parent, const wchar_t16* path)
{
    (void)parent;
    (void)path;
    return 5; /* ERROR_ACCESS_DENIED — close enough for v0 */
}

__declspec(dllexport) int SHCreateDirectoryExW(HANDLE parent, const wchar_t16* path, void* sec)
{
    (void)parent;
    (void)path;
    (void)sec;
    return 5;
}

__declspec(dllexport) int SHFileOperationW(void* lpFileOp)
{
    (void)lpFileOp;
    return 5;
}

/* SHGetFolderPathA/W / SHGetSpecialFolderPathA/W: pre-Vista folder
 * lookup. CSIDL is masked of its CSIDL_FLAG_* bits (0xFF00) and
 * dispatched against a per-CSIDL canonical path table. The user-
 * profile root mirrors userenv.c's USERPROFILE convention
 * (X:\Users\duetos); paths under it follow Windows Vista+ naming
 * (e.g. CSIDL_APPDATA → AppData\Roaming) so PE binaries get
 * the layout they expect. Unrecognised CSIDLs fall through to the
 * profile root — the same "give me ANY path" behaviour the v0
 * thunk had, just labelled. */
#define CSIDL_FLAG_MASK 0xFF00
#define CSIDL_DESKTOP 0x0000
#define CSIDL_PROGRAMS 0x0002
#define CSIDL_PERSONAL 0x0005 /* aka MYDOCUMENTS */
#define CSIDL_FAVORITES 0x0006
#define CSIDL_STARTUP 0x0007
#define CSIDL_RECENT 0x0008
#define CSIDL_SENDTO 0x0009
#define CSIDL_STARTMENU 0x000B
#define CSIDL_MYDOCUMENTS 0x000C
#define CSIDL_MYMUSIC 0x000D
#define CSIDL_MYVIDEO 0x000E
#define CSIDL_DESKTOPDIRECTORY 0x0010
#define CSIDL_FONTS 0x0014
#define CSIDL_TEMPLATES 0x0015
#define CSIDL_COMMON_STARTMENU 0x0016
#define CSIDL_COMMON_PROGRAMS 0x0017
#define CSIDL_COMMON_STARTUP 0x0018
#define CSIDL_COMMON_DESKTOPDIRECTORY 0x0019
#define CSIDL_APPDATA 0x001A
#define CSIDL_PRINTHOOD 0x001B
#define CSIDL_LOCAL_APPDATA 0x001C
#define CSIDL_INTERNET_CACHE 0x0020
#define CSIDL_COOKIES 0x0021
#define CSIDL_HISTORY 0x0022
#define CSIDL_COMMON_APPDATA 0x0023
#define CSIDL_WINDOWS 0x0024
#define CSIDL_SYSTEM 0x0025
#define CSIDL_PROGRAM_FILES 0x0026
#define CSIDL_MYPICTURES 0x0027
#define CSIDL_PROFILE 0x0028
#define CSIDL_PROGRAM_FILES_COMMON 0x002B
#define CSIDL_COMMON_DOCUMENTS 0x002E
#define CSIDL_COMMON_ADMINTOOLS 0x002F
#define CSIDL_ADMINTOOLS 0x0030

static const char kProfileRoot[] = "X:\\Users\\duetos";

static const char* csidl_to_path(int csidl)
{
    const int c = csidl & ~CSIDL_FLAG_MASK;
    switch (c)
    {
    case CSIDL_DESKTOP:
    case CSIDL_DESKTOPDIRECTORY:
        return "X:\\Users\\duetos\\Desktop";
    case CSIDL_PROGRAMS:
        return "X:\\Users\\duetos\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs";
    case CSIDL_PERSONAL:
    case CSIDL_MYDOCUMENTS:
        return "X:\\Users\\duetos\\Documents";
    case CSIDL_FAVORITES:
        return "X:\\Users\\duetos\\Favorites";
    case CSIDL_STARTUP:
        return "X:\\Users\\duetos\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup";
    case CSIDL_RECENT:
        return "X:\\Users\\duetos\\AppData\\Roaming\\Microsoft\\Windows\\Recent";
    case CSIDL_SENDTO:
        return "X:\\Users\\duetos\\AppData\\Roaming\\Microsoft\\Windows\\SendTo";
    case CSIDL_STARTMENU:
        return "X:\\Users\\duetos\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu";
    case CSIDL_MYMUSIC:
        return "X:\\Users\\duetos\\Music";
    case CSIDL_MYVIDEO:
        return "X:\\Users\\duetos\\Videos";
    case CSIDL_FONTS:
        return "X:\\Windows\\Fonts";
    case CSIDL_TEMPLATES:
        return "X:\\Users\\duetos\\AppData\\Roaming\\Microsoft\\Windows\\Templates";
    case CSIDL_COMMON_STARTMENU:
        return "X:\\ProgramData\\Microsoft\\Windows\\Start Menu";
    case CSIDL_COMMON_PROGRAMS:
        return "X:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs";
    case CSIDL_COMMON_STARTUP:
        return "X:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup";
    case CSIDL_COMMON_DESKTOPDIRECTORY:
        return "X:\\Users\\Public\\Desktop";
    case CSIDL_APPDATA:
        return "X:\\Users\\duetos\\AppData\\Roaming";
    case CSIDL_PRINTHOOD:
        return "X:\\Users\\duetos\\AppData\\Roaming\\Microsoft\\Windows\\Printer Shortcuts";
    case CSIDL_LOCAL_APPDATA:
        return "X:\\Users\\duetos\\AppData\\Local";
    case CSIDL_INTERNET_CACHE:
        return "X:\\Users\\duetos\\AppData\\Local\\Microsoft\\Windows\\INetCache";
    case CSIDL_COOKIES:
        return "X:\\Users\\duetos\\AppData\\Local\\Microsoft\\Windows\\INetCookies";
    case CSIDL_HISTORY:
        return "X:\\Users\\duetos\\AppData\\Local\\Microsoft\\Windows\\History";
    case CSIDL_COMMON_APPDATA:
        return "X:\\ProgramData";
    case CSIDL_WINDOWS:
        return "X:\\Windows";
    case CSIDL_SYSTEM:
        return "X:\\Windows\\System32";
    case CSIDL_PROGRAM_FILES:
        return "X:\\Program Files";
    case CSIDL_MYPICTURES:
        return "X:\\Users\\duetos\\Pictures";
    case CSIDL_PROFILE:
        return kProfileRoot;
    case CSIDL_PROGRAM_FILES_COMMON:
        return "X:\\Program Files\\Common Files";
    case CSIDL_COMMON_DOCUMENTS:
        return "X:\\Users\\Public\\Documents";
    case CSIDL_COMMON_ADMINTOOLS:
        return "X:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools";
    case CSIDL_ADMINTOOLS:
        return "X:\\Users\\duetos\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools";
    default:
        return kProfileRoot;
    }
}

static int copy_str_a(const char* src, char* dst, int max)
{
    int i = 0;
    for (; src[i] && i < max - 1; ++i)
        dst[i] = src[i];
    dst[i] = 0;
    return i;
}

static int copy_str_w(const char* src, wchar_t16* dst, int max)
{
    int i = 0;
    for (; src[i] && i < max - 1; ++i)
        dst[i] = (wchar_t16)(unsigned char)src[i];
    dst[i] = 0;
    return i;
}

__declspec(dllexport) HRESULT SHGetFolderPathA(HANDLE hWnd, int folder, HANDLE hToken, DWORD flags, char* path)
{
    (void)hWnd;
    (void)hToken;
    (void)flags;
    if (!path)
        return E_FAIL;
    copy_str_a(csidl_to_path(folder), path, 260);
    return S_OK;
}

__declspec(dllexport) HRESULT SHGetFolderPathW(HANDLE hWnd, int folder, HANDLE hToken, DWORD flags, wchar_t16* path)
{
    (void)hWnd;
    (void)hToken;
    (void)flags;
    if (!path)
        return E_FAIL;
    copy_str_w(csidl_to_path(folder), path, 260);
    return S_OK;
}

/* SHGetKnownFolderPath: allocate UTF-16 path via SYS_HEAP_ALLOC (11)
 * matching ole32!CoTaskMemFree -> SYS_HEAP_FREE (12). Returns L"X:\\"
 * so apps (e.g. Godot user://) resolve onto the live FAT32 volume
 * without needing deep missing parent directories. */
__declspec(dllexport) HRESULT SHGetKnownFolderPath(const void* rfid, DWORD flags, HANDLE hToken, wchar_t16** out)
{
    (void)rfid;
    (void)flags;
    (void)hToken;
    if (!out)
        return E_FAIL;
    static const wchar_t16 kRoot[] = {'X', ':', '\\', 0};
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)sizeof(kRoot))
                     : "memory");
    if (rv == 0)
    {
        *out = (wchar_t16*)0;
        return E_FAIL;
    }
    wchar_t16* buf = (wchar_t16*)rv;
    for (unsigned long i = 0; i < 4; ++i)
        buf[i] = kRoot[i];
    *out = buf;
    return S_OK;
}

__declspec(dllexport) BOOL SHGetPathFromIDListW(const void* pidl, wchar_t16* path)
{
    (void)pidl;
    if (path)
        path[0] = 0;
    return 0;
}

__declspec(dllexport) BOOL SHGetSpecialFolderPathW(HANDLE hWnd, wchar_t16* path, int csidl, BOOL create)
{
    (void)hWnd;
    (void)create;
    if (!path)
        return 0;
    copy_str_w(csidl_to_path(csidl), path, 260);
    return 1;
}

__declspec(dllexport) BOOL SHGetSpecialFolderPathA(HANDLE hWnd, char* path, int csidl, BOOL create)
{
    (void)hWnd;
    (void)create;
    if (!path)
        return 0;
    copy_str_a(csidl_to_path(csidl), path, 260);
    return 1;
}

/* SHGetDesktopFolder — return a minimal IShellFolder COM object.
 *
 * The "desktop folder" in Win32 is the root of the shell namespace
 * (everything reachable through the shell starts here). Real Windows
 * returns an IShellFolder whose ParseDisplayName / EnumObjects /
 * BindToObject methods walk the namespace.
 *
 * v0 returns a singleton object whose vtable methods all succeed
 * with empty / sentinel results: enumeration yields zero items,
 * parse fails cleanly, GetDisplayNameOf yields "Desktop". This is
 * enough for callers that probe for the desktop folder and then
 * graceful-fallback when the namespace is empty (most file-pickers,
 * Win32 PE shell utilities). The class isn't `class-not-registered`
 * any more — that's the v0 win this slice books.
 */
typedef struct IShellFolderVtbl IShellFolderVtbl;
typedef struct IShellFolderObj
{
    const IShellFolderVtbl* lpVtbl;
    unsigned long refs;
} IShellFolderObj;

struct IShellFolderVtbl
{
    /* IUnknown */
    HRESULT(__stdcall* QueryInterface)(IShellFolderObj*, const void*, void**);
    unsigned long(__stdcall* AddRef)(IShellFolderObj*);
    unsigned long(__stdcall* Release)(IShellFolderObj*);
    /* IShellFolder */
    HRESULT(__stdcall* ParseDisplayName)
    (IShellFolderObj*, HANDLE, void*, wchar_t16*, unsigned long*, void**, unsigned long*);
    HRESULT(__stdcall* EnumObjects)(IShellFolderObj*, HANDLE, unsigned long, void**);
    HRESULT(__stdcall* BindToObject)(IShellFolderObj*, const void*, void*, const void*, void**);
    HRESULT(__stdcall* BindToStorage)(IShellFolderObj*, const void*, void*, const void*, void**);
    HRESULT(__stdcall* CompareIDs)(IShellFolderObj*, long long, const void*, const void*);
    HRESULT(__stdcall* CreateViewObject)(IShellFolderObj*, HANDLE, const void*, void**);
    HRESULT(__stdcall* GetAttributesOf)(IShellFolderObj*, unsigned int, const void**, unsigned long*);
    HRESULT(__stdcall* GetUIObjectOf)
    (IShellFolderObj*, HANDLE, unsigned int, const void**, const void*, unsigned int*, void**);
    HRESULT(__stdcall* GetDisplayNameOf)(IShellFolderObj*, const void*, unsigned long, void*);
    HRESULT(__stdcall* SetNameOf)(IShellFolderObj*, HANDLE, const void*, const wchar_t16*, unsigned long, void**);
};

static HRESULT __stdcall sh_desktop_qi(IShellFolderObj* self, const void* riid, void** ppv)
{
    (void)riid;
    if (!ppv)
        return E_FAIL;
    /* Return self for any requested interface — shell32 v0 is one
     * shape. Real Windows would inspect riid and return E_NOINTERFACE
     * for unrelated interfaces; we accept everything because callers
     * that QI for IUnknown / IShellFolder / IPersist / IPersistFolder
     * all walk the same vtable here. */
    *ppv = self;
    if (self)
        ++self->refs;
    return S_OK;
}

static unsigned long __stdcall sh_desktop_addref(IShellFolderObj* self)
{
    if (!self)
        return 0;
    return ++self->refs;
}

static unsigned long __stdcall sh_desktop_release(IShellFolderObj* self)
{
    if (!self)
        return 0;
    /* Singleton — never falls below 1, never freed. */
    if (self->refs > 1)
        --self->refs;
    return self->refs;
}

static HRESULT __stdcall sh_desktop_parse_display_name(IShellFolderObj* self, HANDLE hwnd, void* bind, wchar_t16* name,
                                                       unsigned long* eaten, void** pidl, unsigned long* attrs)
{
    (void)self;
    (void)hwnd;
    (void)bind;
    (void)name;
    if (eaten)
        *eaten = 0;
    if (pidl)
        *pidl = (void*)0;
    if (attrs)
        *attrs = 0;
    return E_FAIL; /* no namespace → can't parse */
}

static HRESULT __stdcall sh_desktop_enum_objects(IShellFolderObj* self, HANDLE hwnd, unsigned long flags, void** ppenum)
{
    (void)self;
    (void)hwnd;
    (void)flags;
    if (ppenum)
        *ppenum = (void*)0;
    return S_OK; /* zero-item enumeration → caller's loop ends immediately */
}

static HRESULT __stdcall sh_desktop_bind_to_object(IShellFolderObj* self, const void* pidl, void* bind,
                                                   const void* riid, void** out)
{
    (void)self;
    (void)pidl;
    (void)bind;
    (void)riid;
    if (out)
        *out = (void*)0;
    return E_FAIL;
}

static HRESULT __stdcall sh_desktop_bind_to_storage(IShellFolderObj* self, const void* pidl, void* bind,
                                                    const void* riid, void** out)
{
    (void)self;
    (void)pidl;
    (void)bind;
    (void)riid;
    if (out)
        *out = (void*)0;
    return E_FAIL;
}

static HRESULT __stdcall sh_desktop_compare_ids(IShellFolderObj* self, long long lparam, const void* a, const void* b)
{
    (void)self;
    (void)lparam;
    (void)a;
    (void)b;
    return 0; /* "equal" — nothing distinguishes empty PIDLs */
}

static HRESULT __stdcall sh_desktop_create_view_object(IShellFolderObj* self, HANDLE owner, const void* riid,
                                                       void** out)
{
    (void)self;
    (void)owner;
    (void)riid;
    if (out)
        *out = (void*)0;
    return E_FAIL;
}

static HRESULT __stdcall sh_desktop_get_attributes_of(IShellFolderObj* self, unsigned int n, const void** pidls,
                                                      unsigned long* attrs)
{
    (void)self;
    (void)n;
    (void)pidls;
    if (attrs)
        *attrs = 0;
    return S_OK;
}

static HRESULT __stdcall sh_desktop_get_ui_object_of(IShellFolderObj* self, HANDLE hwnd, unsigned int n,
                                                     const void** pidls, const void* riid, unsigned int* reserved,
                                                     void** out)
{
    (void)self;
    (void)hwnd;
    (void)n;
    (void)pidls;
    (void)riid;
    (void)reserved;
    if (out)
        *out = (void*)0;
    return E_FAIL;
}

static HRESULT __stdcall sh_desktop_get_display_name_of(IShellFolderObj* self, const void* pidl, unsigned long flags,
                                                        void* str)
{
    (void)self;
    (void)pidl;
    (void)flags;
    /* Win32 STRRET uses a 264-byte struct — we don't depend on
     * which form (cStr / pOleStr / uOffset) the caller probed; clear
     * the discriminator and the buffer so a downstream scan stops at
     * NUL whichever form it picks. */
    if (str)
    {
        unsigned char* p = (unsigned char*)str;
        for (int i = 0; i < 264; ++i)
            p[i] = 0;
    }
    return S_OK;
}

static HRESULT __stdcall sh_desktop_set_name_of(IShellFolderObj* self, HANDLE hwnd, const void* pidl,
                                                const wchar_t16* name, unsigned long flags, void** out)
{
    (void)self;
    (void)hwnd;
    (void)pidl;
    (void)name;
    (void)flags;
    if (out)
        *out = (void*)0;
    return E_FAIL;
}

static const IShellFolderVtbl g_desktop_folder_vtbl = {
    sh_desktop_qi,
    sh_desktop_addref,
    sh_desktop_release,
    sh_desktop_parse_display_name,
    sh_desktop_enum_objects,
    sh_desktop_bind_to_object,
    sh_desktop_bind_to_storage,
    sh_desktop_compare_ids,
    sh_desktop_create_view_object,
    sh_desktop_get_attributes_of,
    sh_desktop_get_ui_object_of,
    sh_desktop_get_display_name_of,
    sh_desktop_set_name_of,
};

static IShellFolderObj g_desktop_folder = {&g_desktop_folder_vtbl, 1};

__declspec(dllexport) HRESULT SHGetDesktopFolder(void** ppshf)
{
    if (!ppshf)
        return E_FAIL;
    ++g_desktop_folder.refs;
    *ppshf = &g_desktop_folder;
    return S_OK;
}

__declspec(dllexport) HANDLE ShellExecuteW(HANDLE hWnd, const wchar_t16* verb, const wchar_t16* file,
                                           const wchar_t16* params, const wchar_t16* dir, int nShow)
{
    (void)hWnd;
    (void)verb;
    (void)file;
    (void)params;
    (void)dir;
    (void)nShow;
    return (HANDLE)(long long)31; /* SE_ERR_NOASSOC — "no association" */
}

__declspec(dllexport) BOOL ShellExecuteExW(void* info)
{
    (void)info;
    return 0;
}

__declspec(dllexport) HANDLE ShellExecuteA(HANDLE hWnd, const char* verb, const char* file, const char* params,
                                           const char* dir, int nShow)
{
    (void)hWnd;
    (void)verb;
    (void)file;
    (void)params;
    (void)dir;
    (void)nShow;
    return (HANDLE)(long long)31;
}

__declspec(dllexport) BOOL ShellExecuteExA(void* info)
{
    (void)info;
    return 0;
}

__declspec(dllexport) DWORD SHGetFileInfoA(const char* path, DWORD attrs, void* psfi, UINT cbSize, UINT flags)
{
    (void)path;
    (void)attrs;
    (void)psfi;
    (void)cbSize;
    (void)flags;
    return 0;
}

__declspec(dllexport) DWORD SHGetFileInfoW(const wchar_t16* path, DWORD attrs, void* psfi, UINT cbSize, UINT flags)
{
    (void)path;
    (void)attrs;
    (void)psfi;
    (void)cbSize;
    (void)flags;
    return 0;
}

__declspec(dllexport) BOOL Shell_NotifyIconA(DWORD msg, void* data)
{
    (void)msg;
    (void)data;
    return 0;
}

__declspec(dllexport) BOOL Shell_NotifyIconW(DWORD msg, void* data)
{
    (void)msg;
    (void)data;
    return 0;
}

__declspec(dllexport) UINT DragQueryFileA(HANDLE hDrop, UINT idx, char* path, UINT path_len)
{
    (void)hDrop;
    (void)idx;
    (void)path_len;
    if (path && path_len > 0)
        path[0] = 0;
    return 0;
}

__declspec(dllexport) UINT DragQueryFileW(HANDLE hDrop, UINT idx, wchar_t16* path, UINT path_len)
{
    (void)hDrop;
    (void)idx;
    (void)path_len;
    if (path && path_len > 0)
        path[0] = 0;
    return 0;
}

__declspec(dllexport) void DragAcceptFiles(HANDLE hWnd, BOOL accept)
{
    (void)hWnd;
    (void)accept;
}

__declspec(dllexport) void DragFinish(HANDLE hDrop)
{
    (void)hDrop;
}

__declspec(dllexport) BOOL DragQueryPoint(HANDLE hDrop, void* ppt)
{
    (void)hDrop;
    if (ppt)
    {
        int* p = (int*)ppt;
        p[0] = 0;
        p[1] = 0;
    }
    return 0;
}

/* --- ShellAboutW / ShellAboutA — the classic "About Windows" box ---
 *
 * winver.exe is the canonical caller: its WinMain does nothing but
 * ShellAboutW(NULL, L"Windows", extraText, hIcon). Real Windows pops a
 * modal dialog showing the OS version + the szApp / szOtherStuff text.
 *
 * shell32 is freestanding (it does NOT link user32/gdi32), so we drive
 * the window manager directly through the same SYS_WIN_* / SYS_GDI_*
 * syscalls user32/gdi32 issue. The sequence mirrors the dx_demo_window
 * fixture that the screenshot harness already verifies:
 *   1. SYS_WIN_CREATE  — real compositor-backed window (gets a frame +
 *                        title bar from the WM).
 *   2. SYS_WIN_SHOW    — make it visible.
 *   3. SYS_GDI_FILL_RECT + SYS_GDI_TEXT_OUT — paint the client.
 *   4. A bounded message pump (SYS_WIN_GET_MSG) so the window stays up
 *      and the process doesn't exit (which would destroy the window)
 *      before a screendump can capture it. The pump exits on WM_QUIT /
 *      WM_CLOSE / WM_DESTROY, or after a fixed number of ticks so a
 *      headless smoke can never wedge forever.
 *
 * Dismissal: the OK button is hit-tested (WM_LBUTTONDOWN inside arms it,
 * WM_LBUTTONUP inside fires it), Enter / Esc / Space dismiss from the
 * keyboard, and WM_CLOSE / WM_DESTROY / WM_QUIT end it. ShellAbout has
 * no caller-supplied DLGPROC, so this pump is the whole dialog. The
 * ~30 s tick ceiling below is a deliberate watchdog so a headless
 * smoke run with no input can never wedge forever. */

#define SYS_SLEEP_MS 19
#define SYS_WIN_CREATE 58
#define SYS_WIN_SHOW 60
#define SYS_WIN_MSGBOX 61
#define SYS_WIN_PEEK_MSG 62
#define SYS_GDI_FILL_RECT 65
#define SYS_GDI_TEXT_OUT 66

#define WM_DESTROY 0x0002
#define WM_CLOSE 0x0010
#define WM_QUIT 0x0012
#define WM_KEYDOWN 0x0100
#define WM_LBUTTONDOWN 0x0201
#define WM_LBUTTONUP 0x0202
#define VK_RETURN 0x0D
#define VK_ESCAPE 0x1B
#define VK_SPACE 0x20
#define SW_SHOW 5

/* PM_REMOVE — dequeue the peeked message. */
#define PM_REMOVE 0x0001

#define ABOUT_W 360
#define ABOUT_H 200

/* OK button rectangle, client coordinates. */
#define ABOUT_BTN_W 80
#define ABOUT_BTN_H 26
#define ABOUT_BTN_X (ABOUT_W - ABOUT_BTN_W - 16)
#define ABOUT_BTN_Y (ABOUT_H - ABOUT_BTN_H - 12)

/* Build a Win32 COLORREF (0x00BBGGRR) from R/G/B. The GDI syscalls
 * convert this back to framebuffer RGB kernel-side via ColorRefToRgb. */
#define SA_RGB(r, g, b) (((unsigned)(b) << 16) | ((unsigned)(g) << 8) | (unsigned)(r))

/* SYS_WIN_CREATE(x, y, w, h, title) — title is an ASCII pointer.
 * 5 args: rdi=x rsi=y rdx=w r10=h r8=title. Returns a biased HWND. */
static HANDLE sa_win_create(int x, int y, int w, int h, const char* title)
{
    register long long r10_h __asm__("r10") = (long long)(unsigned)h;
    register long long r8_t __asm__("r8") = (long long)(unsigned long long)title;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_CREATE), "D"((long long)(unsigned)x), "S"((long long)(unsigned)y),
                       "d"((long long)(unsigned)w), "r"(r10_h), "r"(r8_t)
                     : "memory");
    return (HANDLE)(unsigned long long)rv;
}

static void sa_win_show(HANDLE h, int cmd)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_SHOW), "D"((long long)(unsigned long long)h), "S"((long long)cmd)
                     : "memory");
    (void)rv;
}

/* SYS_GDI_FILL_RECT(hwnd, x, y, w, h, colour). The kernel handler runs
 * colour through ColorRefToRgb, so `colour` is a Win32 COLORREF
 * (0x00BBGGRR) — not framebuffer RGB. Use the SA_RGB() helper below to
 * build one from R/G/B components. */
static void sa_fill_rect(HANDLE hwnd, int x, int y, int w, int h, unsigned colour)
{
    register long long r10_w __asm__("r10") = (long long)w;
    register long long r8_h __asm__("r8") = (long long)h;
    register long long r9_c __asm__("r9") = (long long)(unsigned long long)colour;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_GDI_FILL_RECT), "D"((long long)(unsigned long long)hwnd), "S"((long long)x),
                       "d"((long long)y), "r"(r10_w), "r"(r8_h), "r"(r9_c)
                     : "memory");
    (void)rv;
}

/* SYS_GDI_TEXT_OUT(hwnd, x, y, text, len, colour). text is ASCII. */
static void sa_text_out(HANDLE hwnd, int x, int y, const char* text, unsigned len, unsigned colour)
{
    register long long r10_t __asm__("r10") = (long long)(unsigned long long)text;
    register long long r8_l __asm__("r8") = (long long)len;
    register long long r9_c __asm__("r9") = (long long)(unsigned long long)colour;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_GDI_TEXT_OUT), "D"((long long)(unsigned long long)hwnd), "S"((long long)x),
                       "d"((long long)y), "r"(r10_t), "r"(r8_l), "r"(r9_c)
                     : "memory");
    (void)rv;
}

/* Message layout matches the kernel's CopyMsgToUser: { u64 hwnd; u32
 * message; u32 pad; u64 wparam; u64 lparam; }. */
struct SaMsg
{
    unsigned long long hwnd;
    unsigned int message;
    unsigned int _pad;
    unsigned long long wparam;
    unsigned long long lparam;
};

/* Non-blocking peek+remove. Returns nonzero if a message was dequeued
 * into *m. SYS_WIN_PEEK_MSG: rdi=msg, rsi=hwnd-filter(0=any),
 * rdx=remove. */
static int sa_peek_msg(struct SaMsg* m)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_PEEK_MSG), "D"((long long)(unsigned long long)m), "S"((long long)0),
                       "d"((long long)PM_REMOVE)
                     : "memory");
    return rv > 0;
}

/* Block the calling thread for `ms` milliseconds. */
static void sa_sleep_ms(unsigned ms)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)SYS_SLEEP_MS), "D"((long long)ms) : "memory");
    (void)rv;
}

/* Render the about box client area. Title bar + frame come from the WM;
 * we paint a light client + the version/app text lines. */
static void sa_paint(HANDLE hwnd, const char* app, const char* extra, int ok_pressed)
{
    /* Light grey client, matching the classic dialog face colour. */
    sa_fill_rect(hwnd, 0, 0, ABOUT_W, ABOUT_H, SA_RGB(0xEC, 0xEC, 0xEC));
    /* A thin blue accent bar across the top of the client area. */
    sa_fill_rect(hwnd, 0, 0, ABOUT_W, 28, SA_RGB(0x24, 0x5E, 0xDC));

    int y = 44;
    sa_text_out(hwnd, 16, 8, "About", 5, SA_RGB(0xFF, 0xFF, 0xFF));

    /* Line 1: the OS identity. */
    const char* osline = "DuetOS - Win32 subsystem";
    unsigned n = 0;
    while (osline[n])
        ++n;
    sa_text_out(hwnd, 16, y, osline, n, SA_RGB(0x20, 0x20, 0x20));
    y += 22;

    /* Line 2: caller's app name (winver passes L"Windows"). */
    if (app && app[0])
    {
        n = 0;
        while (app[n])
            ++n;
        sa_text_out(hwnd, 16, y, app, n, SA_RGB(0x20, 0x20, 0x20));
        y += 22;
    }

    /* Line 3+: caller's extra text (version string). One line is enough
     * for winver's payload. */
    if (extra && extra[0])
    {
        n = 0;
        while (extra[n])
            ++n;
        sa_text_out(hwnd, 16, y, extra, n, SA_RGB(0x40, 0x40, 0x40));
        y += 22;
    }

    /* OK button: 1 px dark border, face darkens while pressed. */
    sa_fill_rect(hwnd, ABOUT_BTN_X, ABOUT_BTN_Y, ABOUT_BTN_W, ABOUT_BTN_H, SA_RGB(0x24, 0x5E, 0xDC));
    sa_fill_rect(hwnd, ABOUT_BTN_X + 1, ABOUT_BTN_Y + 1, ABOUT_BTN_W - 2, ABOUT_BTN_H - 2,
                 ok_pressed ? SA_RGB(0xB8, 0xC8, 0xF0) : SA_RGB(0xF8, 0xF8, 0xF8));
    sa_text_out(hwnd, ABOUT_BTN_X + (ABOUT_BTN_W - 16) / 2, ABOUT_BTN_Y + 6, "OK", 2, SA_RGB(0x20, 0x20, 0x20));
}

/* Is the WM_LBUTTON* lparam (client-local x in the low word, y in the
 * high word, both signed 16-bit) inside the OK button? */
static int sa_hit_ok(unsigned long long lparam)
{
    const int x = (short)(lparam & 0xFFFFu);
    const int y = (short)((lparam >> 16) & 0xFFFFu);
    return x >= ABOUT_BTN_X && x < ABOUT_BTN_X + ABOUT_BTN_W && y >= ABOUT_BTN_Y && y < ABOUT_BTN_Y + ABOUT_BTN_H;
}

/* Down-convert a UTF-16 string into a fixed ASCII buffer (non-ASCII
 * units -> '?'). Always NUL-terminated. */
static void sa_w_to_ascii(const wchar_t16* src, char* dst, int cap)
{
    int i = 0;
    if (!dst || cap <= 0)
        return;
    if (src)
    {
        for (; src[i] && i < cap - 1; ++i)
            dst[i] = (src[i] < 0x80) ? (char)src[i] : '?';
    }
    dst[i] = 0;
}

/* Diagnostic breadcrumb: SYS_WIN_MSGBOX serial-logs caption+text, so
 * an operator can confirm ShellAboutW was entered + see the HWND
 * outcome in the boot log without a debugger. Greppable as [msgbox]. */
static void sa_trace(const char* caption, const char* text)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_WIN_MSGBOX), "D"((long long)(unsigned long long)text),
                       "S"((long long)(unsigned long long)caption)
                     : "memory");
    (void)rv;
}

static void shell_about_core(const char* app, const char* extra)
{
    sa_trace("ShellAboutW", "entered — creating about window");
    /* Centre-ish on a 1024x768 framebuffer. */
    HANDLE hwnd = sa_win_create((1024 - ABOUT_W) / 2, (768 - ABOUT_H) / 2, ABOUT_W, ABOUT_H, "About DuetOS");
    if (!hwnd)
    {
        sa_trace("ShellAboutW", "sa_win_create returned NULL");
        return;
    }
    sa_win_show(hwnd, SW_SHOW);
    sa_paint(hwnd, app, extra, 0);

    /* Bounded modal-ish lifetime: keep the window (and the process)
     * alive for ~30s so a headless screendump (captured ~20-25s after
     * bringup) can see the about box, then return cleanly. This mirrors
     * the dx_demo_window screenshot-fixture pattern (Sleep + settle)
     * rather than blocking forever in GetMessage. We non-blockingly
     * drain the queue each tick so an explicit WM_CLOSE / WM_DESTROY /
     * WM_QUIT dismisses early, and repaint on any delivered message so
     * a compositor expose keeps the content fresh. The OK button and
     * Enter / Esc / Space dismiss it immediately; the tick ceiling is
     * only the no-input watchdog. */
    struct SaMsg m;
    const int kTicks = 300; /* 300 * 100ms = ~30s */
    int ok_pressed = 0;
    for (int t = 0; t < kTicks; ++t)
    {
        int repaint = 0;
        while (sa_peek_msg(&m))
        {
            if (m.message == WM_QUIT || m.message == WM_CLOSE || m.message == WM_DESTROY)
                return;
            if (m.message == WM_KEYDOWN && (m.wparam == VK_RETURN || m.wparam == VK_ESCAPE || m.wparam == VK_SPACE))
                return;
            if (m.message == WM_LBUTTONDOWN)
                ok_pressed = sa_hit_ok(m.lparam);
            else if (m.message == WM_LBUTTONUP)
            {
                if (ok_pressed && sa_hit_ok(m.lparam))
                    return;
                ok_pressed = 0;
            }
            repaint = 1;
        }
        if (repaint)
            sa_paint(hwnd, app, extra, ok_pressed);
        sa_sleep_ms(100);
    }
}

__declspec(dllexport) int ShellAboutW(HANDLE hWnd, const wchar_t16* szApp, const wchar_t16* szOtherStuff, HANDLE hIcon)
{
    (void)hWnd;
    (void)hIcon;
    char app[128];
    char extra[256];
    sa_w_to_ascii(szApp, app, (int)sizeof(app));
    sa_w_to_ascii(szOtherStuff, extra, (int)sizeof(extra));
    shell_about_core(app, extra);
    return 1; /* TRUE — Windows returns nonzero on success */
}

__declspec(dllexport) int ShellAboutA(HANDLE hWnd, const char* szApp, const char* szOtherStuff, HANDLE hIcon)
{
    (void)hWnd;
    (void)hIcon;
    shell_about_core(szApp ? szApp : "", szOtherStuff ? szOtherStuff : "");
    return 1;
}

__declspec(dllexport) HANDLE SHBrowseForFolderW(void* lpbi)
{
    (void)lpbi;
    return (HANDLE)0;
}

typedef struct
{
    HRESULT(__stdcall* QueryInterface)(void* self, const void* riid, void** ppv);
    unsigned int(__stdcall* AddRef)(void* self);
    unsigned int(__stdcall* Release)(void* self);
    void*(__stdcall* Alloc)(void* self, SIZE_T cb);
    void*(__stdcall* Realloc)(void* self, void* pv, SIZE_T cb);
    void(__stdcall* Free)(void* self, void* pv);
    SIZE_T(__stdcall* GetSize)(void* self, void* pv);
    int(__stdcall* DidAlloc)(void* self, void* pv);
    void(__stdcall* HeapMinimize)(void* self);
} ShellMallocVtbl;

static HRESULT __stdcall shm_qi(void* s, const void* r, void** ppv)
{
    (void)r;
    if (ppv)
        *ppv = s;
    return S_OK;
}
static unsigned int __stdcall shm_ref(void* s)
{
    (void)s;
    return 1;
}
static void* shell32_heap_alloc(SIZE_T cb)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)11), "D"((long long)(cb ? cb : 1)) : "memory");
    return (void*)(UINT_PTR)rv;
}
static void shell32_heap_free(void* pv)
{
    if (!pv)
        return;
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)12), "D"((long long)(UINT_PTR)pv) : "memory");
    (void)rv;
}
static void* __stdcall shm_alloc(void* s, SIZE_T cb)
{
    (void)s;
    return shell32_heap_alloc(cb);
}
static void* __stdcall shm_realloc(void* s, void* pv, SIZE_T cb)
{
    (void)s;
    (void)pv;
    return shell32_heap_alloc(cb);
}
static void __stdcall shm_free(void* s, void* pv)
{
    (void)s;
    shell32_heap_free(pv);
}
static SIZE_T __stdcall shm_get_size(void* s, void* pv)
{
    (void)s;
    (void)pv;
    return (SIZE_T)-1;
}
static int __stdcall shm_did_alloc(void* s, void* pv)
{
    (void)s;
    return pv ? 1 : 0;
}
static void __stdcall shm_min(void* s)
{
    (void)s;
}

static const ShellMallocVtbl g_shell_malloc_vtbl = {shm_qi,   shm_ref,      shm_ref,       shm_alloc, shm_realloc,
                                                    shm_free, shm_get_size, shm_did_alloc, shm_min};
static struct
{
    const ShellMallocVtbl* lpVtbl;
} g_shell_malloc_obj = {&g_shell_malloc_vtbl};

__declspec(dllexport) HRESULT SHGetMalloc(void** ppMalloc)
{
    if (!ppMalloc)
        return E_FAIL;
    *ppMalloc = &g_shell_malloc_obj;
    return S_OK;
}

__declspec(dllexport) HRESULT SHGetSpecialFolderLocation(HANDLE hwndOwner, int nFolder, void** ppidl)
{
    if (!ppidl)
        return E_FAIL;
    wchar_t16 path[260];
    if (!SHGetSpecialFolderPathW(hwndOwner, path, nFolder, 0))
    {
        *ppidl = (void*)0;
        return E_FAIL;
    }
    SIZE_T len = 0;
    while (path[len])
        ++len;
    SIZE_T body = (len + 1) * 2;
    SIZE_T cb = 2 + body + 2;
    unsigned char* p = (unsigned char*)shm_alloc((void*)0, cb);
    if (!p)
    {
        *ppidl = (void*)0;
        return E_FAIL;
    }
    unsigned short item_cb = (unsigned short)(2 + body);
    p[0] = (unsigned char)(item_cb & 0xFF);
    p[1] = (unsigned char)((item_cb >> 8) & 0xFF);
    for (SIZE_T i = 0; i <= len; ++i)
    {
        p[2 + i * 2] = (unsigned char)(path[i] & 0xFF);
        p[2 + i * 2 + 1] = (unsigned char)((path[i] >> 8) & 0xFF);
    }
    p[2 + body] = 0;
    p[2 + body + 1] = 0;
    *ppidl = p;
    return S_OK;
}

__declspec(dllexport) void SHChangeNotify(long wEventId, UINT uFlags, const void* dwItem1, const void* dwItem2)
{
    (void)wEventId;
    (void)uFlags;
    (void)dwItem1;
    (void)dwItem2;
}

static wchar_t16 g_shell32_app_user_model_id[129];

__declspec(dllexport) HRESULT SetCurrentProcessExplicitAppUserModelID(const wchar_t16* app_id)
{
    if (!app_id)
        return 0x80070057UL; /* E_INVALIDARG */
    unsigned i = 0;
    while (app_id[i] != 0 && i < 128u)
    {
        g_shell32_app_user_model_id[i] = app_id[i];
        ++i;
    }
    g_shell32_app_user_model_id[i] = 0;
    return S_OK;
}
