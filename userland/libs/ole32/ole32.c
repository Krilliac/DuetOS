/*
 * userland/libs/ole32/ole32.c — minimal COM runtime for PE probes.
 *
 * This is still intentionally small, but it now models the contracts
 * apps commonly test before using COM-heavy surfaces:
 *   - per-thread CoInitializeEx / CoUninitialize state and mode checks;
 *   - static + runtime class-factory lookup;
 *   - IUnknown / IClassFactory objects for registered classes;
 *   - CoTaskMem and GUID string helpers.
 */

#include <stddef.h>
#include <stdint.h>

#include "../common/duet_win32_path.h"
#include "../kernel32/kernel32_wpath.h"

#if defined(__clang__)
#pragma clang attribute push(__attribute__((minsize)), apply_to = function)
#endif

typedef int BOOL;
typedef unsigned int DWORD;
typedef unsigned long long SIZE_T;
typedef unsigned int HRESULT;
typedef unsigned int ULONG;
typedef unsigned short wchar_t16;

#define S_OK 0u
#define S_FALSE 1u
#define E_NOTIMPL 0x80004001u
#define E_NOINTERFACE 0x80004002u
#define E_POINTER 0x80004003u
#define E_INVALIDARG 0x80070057u
#define E_OUTOFMEMORY 0x8007000Eu
#define E_FAIL 0x80004005u
#define CLASS_E_NOAGGREGATION 0x80040110u
#define REGDB_E_CLASSNOTREG 0x80040154u
#define RPC_E_CHANGED_MODE 0x80010106u
#define STG_E_FILENOTFOUND 0x80030002u
#define STG_E_PATHNOTFOUND 0x80030003u
#define STG_E_ACCESSDENIED 0x80030005u
#define STG_E_INSUFFICIENTMEMORY 0x80030008u
#define STG_E_INVALIDPOINTER 0x80030009u
#define STG_E_SEEKERROR 0x80030019u
#define STG_E_WRITEFAULT 0x8003001Du
#define STG_E_FILEALREADYEXISTS 0x80030050u
#define STG_E_INVALIDPARAMETER 0x80030057u
#define STG_E_INVALIDHEADER 0x800300FBu
#define STG_E_INVALIDNAME 0x800300FCu
#define STG_E_INVALIDFLAG 0x800300FFu
#define STG_E_REVERTED 0x80030102u   /* the element was destroyed or reverted */
#define STGM_ACCESS_MASK 0x00000003u /* 0 = STGM_READ */
#define STGM_CREATE 0x00001000u
#define STGM_TRANSACTED 0x00010000u
#define STGM_CONVERT 0x00020000u
#define MK_E_SYNTAX 0x800401E4u
#define MK_E_NOOBJECT 0x800401E5u
#define MK_E_NOTBINDABLE 0x800401E8u

#define COINIT_APARTMENTTHREADED 0x2u
#define COINIT_MULTITHREADED 0x0u
#define CLSCTX_INPROC_SERVER 0x1u
#define REGCLS_MULTIPLEUSE 0x1u

struct Guid
{
    unsigned int data1;
    unsigned short data2;
    unsigned short data3;
    unsigned char data4[8];
};

typedef struct IUnknownVtbl IUnknownVtbl;
typedef struct IClassFactoryVtbl IClassFactoryVtbl;

typedef struct IUnknownLike
{
    const IUnknownVtbl* lpVtbl;
    ULONG refs;
    const struct Guid* clsid;
} IUnknownLike;

typedef struct IClassFactoryLike
{
    const IClassFactoryVtbl* lpVtbl;
    ULONG refs;
    const struct Guid* clsid;
} IClassFactoryLike;

struct IUnknownVtbl
{
    HRESULT (*QueryInterface)(IUnknownLike* self, const struct Guid* riid, void** ppv);
    ULONG (*AddRef)(IUnknownLike* self);
    ULONG (*Release)(IUnknownLike* self);
};

struct IClassFactoryVtbl
{
    HRESULT (*QueryInterface)(IClassFactoryLike* self, const struct Guid* riid, void** ppv);
    ULONG (*AddRef)(IClassFactoryLike* self);
    ULONG (*Release)(IClassFactoryLike* self);
    HRESULT (*CreateInstance)(IClassFactoryLike* self, void* outer, const struct Guid* riid, void** ppv);
    HRESULT (*LockServer)(IClassFactoryLike* self, BOOL lock);
};

/* Forward decl — CoTaskMemAlloc is defined later in this TU. */
__declspec(dllexport) void* CoTaskMemAlloc(SIZE_T cb);
__declspec(dllexport) void CoTaskMemFree(void* pv);

static const struct Guid kIID_IUnknown = {
    0x00000000u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const struct Guid kIID_IClassFactory = {
    0x00000001u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const struct Guid kCLSID_FileOpenDialog = {
    0xDC1C5A9Cu, 0xE88Au, 0x4DDEu, {0xA5u, 0xA1u, 0x60u, 0xF8u, 0x2Au, 0x20u, 0xAEu, 0xF7u}};
static const struct Guid kCLSID_FileSaveDialog = {
    0xC0B4E2F3u, 0xBA21u, 0x4773u, {0x8Du, 0xBAu, 0x33u, 0x5Eu, 0xC9u, 0x46u, 0xEBu, 0x8Bu}};
static const struct Guid kCLSID_StdComponentCategoriesMgr = {
    0x0002E005u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};

/* IID_IModalWindow / IID_IFileDialog / IID_IFileOpenDialog /
 * IID_IFileSaveDialog. Used by the per-CLSID factory dispatch
 * to route IFileOpenDialog vs IFileSaveDialog QI to the correct
 * vtable. */
static const struct Guid kIID_IModalWindow = {
    0xB4DB1657u, 0x70D7u, 0x485Eu, {0x8Eu, 0x3Eu, 0x6Fu, 0xCBu, 0x5Au, 0x5Cu, 0x18u, 0x02u}};
static const struct Guid kIID_IFileDialog = {
    0x42F85136u, 0xDB7Eu, 0x439Cu, {0x85u, 0xF1u, 0xE4u, 0x07u, 0x5Du, 0x13u, 0x5Fu, 0xC8u}};
static const struct Guid kIID_IFileOpenDialog = {
    0xD57C7288u, 0xD4ADu, 0x4768u, {0xBEu, 0x02u, 0x9Du, 0x96u, 0x95u, 0x32u, 0xD9u, 0x60u}};
static const struct Guid kIID_IFileSaveDialog = {
    0x84BCCD23u, 0x5FDEu, 0x4CDBu, {0xAEu, 0xA4u, 0xAFu, 0x64u, 0xB8u, 0x3Du, 0x78u, 0xABu}};

static int guid_equal(const void* a, const void* b)
{
    const unsigned char* aa = (const unsigned char*)a;
    const unsigned char* bb = (const unsigned char*)b;
    if (!aa || !bb)
        return 0;
    for (int i = 0; i < 16; ++i)
    {
        if (aa[i] != bb[i])
            return 0;
    }
    return 1;
}

#ifndef DUETOS_OLE32_HOST_TEST

static DWORD current_tid(void)
{
    long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long)1) /* SYS_GETPID */ : "memory");
    return (DWORD)rv;
}

static void* ole_sys_heap_alloc(SIZE_T cb)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)cb) : "memory");
    return (void*)rv;
}

static void ole_sys_heap_free(void* pv)
{
    if (!pv)
        return;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)12) /* SYS_HEAP_FREE */, "D"((long long)pv)
                     : "memory");
    (void)discard;
}

static void* ole_sys_heap_realloc(void* pv, SIZE_T cb)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)15) /* SYS_HEAP_REALLOC */, "D"((long long)pv), "S"((long long)cb)
                     : "memory");
    return (void*)rv;
}

static SIZE_T ole_sys_heap_size(void* pv)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)14) /* SYS_HEAP_SIZE */, "D"((long long)pv) : "memory");
    return (SIZE_T)rv;
}

static long long ole_sys_file_create(const char* path)
{
    size_t len = 0;
    while (path[len])
        ++len;
    long long rv;
    /* rdx / r10 are the initial contents and must be zero, or the kernel reads leftovers. */
    register long long r10_init __asm__("r10") = 0;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)44) /* SYS_FILE_CREATE */, "D"((long long)path), "S"((long long)len),
                       "d"((long long)0), "r"(r10_init)
                     : "memory");
    return rv;
}

static long long ole_sys_file_open(const char* path)
{
    size_t len = 0;
    while (path[len])
        ++len;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)20) /* SYS_FILE_OPEN */, "D"((long long)path), "S"((long long)len)
                     : "memory");
    return rv;
}

static long long ole_sys_file_read(long long fd, void* buf, size_t n)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)21) /* SYS_FILE_READ */, "D"(fd), "S"((long long)buf), "d"((long long)n)
                     : "memory");
    return rv;
}

static long long ole_sys_file_write(long long fd, const void* buf, size_t n)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)43) /* SYS_FILE_WRITE */, "D"(fd), "S"((long long)buf), "d"((long long)n)
                     : "memory");
    return rv;
}

static void ole_sys_file_close(long long fd)
{
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)22) /* SYS_FILE_CLOSE */, "D"(fd) : "memory");
    (void)discard;
}

static long long ole_sys_file_truncate(long long fd, long long size)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)232) /* SYS_FILE_TRUNCATE */, "D"(fd), "S"(size)
                     : "memory");
    return rv;
}

static long long ole_sys_file_unlink(const char* path)
{
    size_t len = 0;
    while (path[len])
        ++len;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)143) /* SYS_FILE_UNLINK */, "D"((long long)path), "S"((long long)len)
                     : "memory");
    return rv;
}

static long long ole_sys_file_rename(const char* src, const char* dst)
{
    size_t slen = 0;
    while (src[slen])
        ++slen;
    size_t dlen = 0;
    while (dst[dlen])
        ++dlen;
    long long rv;
    register long long r10_dlen __asm__("r10") = (long long)dlen;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)144) /* SYS_FILE_RENAME */, "D"((long long)src), "S"((long long)slen),
                       "d"((long long)dst), "r"(r10_dlen)
                     : "memory");
    return rv;
}

#endif /* DUETOS_OLE32_HOST_TEST */

#define COM_THREAD_SLOTS 32
#define COM_FACTORY_SLOTS 16

typedef struct ComThreadState
{
    DWORD used;
    DWORD tid;
    DWORD init_count;
    DWORD coinit;
} ComThreadState;

typedef struct RegisteredFactory
{
    DWORD cookie;
    struct Guid clsid;
    void* factory;
    DWORD context;
    DWORD flags;
    DWORD users; /* activations calling into the factory right now */
    int revoked; /* revoked while in use: the last user releases it */
} RegisteredFactory;

static ComThreadState g_com_threads[COM_THREAD_SLOTS];
static RegisteredFactory g_factories[COM_FACTORY_SLOTS];
static DWORD g_next_cookie = 0xC0DE0001u;

/* Guards g_factories and g_next_cookie only. Never held across a call into a
 * factory, which may register or revoke from there. */
#ifndef DUETOS_OLE32_HOST_TEST
static int g_factories_lock;

static void factories_lock(void)
{
    while (__atomic_exchange_n(&g_factories_lock, 1, __ATOMIC_ACQUIRE) != 0)
    {
        long long discard;
        __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)3) /* SYS_YIELD */ : "memory");
    }
}

static void factories_unlock(void)
{
    __atomic_store_n(&g_factories_lock, 0, __ATOMIC_RELEASE);
}
#else
static void factories_lock(void) {}
static void factories_unlock(void) {}
#endif

static ComThreadState* current_com_state(int create)
{
    DWORD tid = current_tid();
    ComThreadState* empty = (ComThreadState*)0;
    for (int i = 0; i < COM_THREAD_SLOTS; ++i)
    {
        if (g_com_threads[i].used && g_com_threads[i].tid == tid)
            return &g_com_threads[i];
        if (!empty && !g_com_threads[i].used)
            empty = &g_com_threads[i];
    }
    if (!create || !empty)
        return (ComThreadState*)0;
    empty->used = 1;
    empty->tid = tid;
    empty->init_count = 0;
    empty->coinit = COINIT_MULTITHREADED;
    return empty;
}

static HRESULT com_initialize(DWORD coinit)
{
    /* Windows only allows one apartment model per thread. Ignore
     * unsupported flag bits here; the low apartment bits are what
     * compatibility probes check. */
    DWORD mode = coinit & COINIT_APARTMENTTHREADED;
    ComThreadState* st = current_com_state(1);
    if (!st)
        return E_OUTOFMEMORY;
    if (st->init_count != 0)
    {
        if ((st->coinit & COINIT_APARTMENTTHREADED) != mode)
            return RPC_E_CHANGED_MODE;
        ++st->init_count;
        return S_FALSE;
    }
    st->coinit = mode;
    st->init_count = 1;
    return S_OK;
}

__declspec(dllexport) HRESULT CoInitialize(void* reserved)
{
    (void)reserved;
    return com_initialize(COINIT_APARTMENTTHREADED);
}

__declspec(dllexport) HRESULT CoInitializeEx(void* reserved, DWORD dwCoInit)
{
    (void)reserved;
    return com_initialize(dwCoInit);
}

__declspec(dllexport) void CoUninitialize(void)
{
    ComThreadState* st = current_com_state(0);
    if (!st || st->init_count == 0)
        return;
    --st->init_count;
    if (st->init_count == 0)
    {
        st->used = 0;
        st->tid = 0;
        st->coinit = COINIT_MULTITHREADED;
    }
}

__declspec(dllexport) HRESULT OleInitialize(void* reserved)
{
    (void)reserved;
    return com_initialize(COINIT_APARTMENTTHREADED);
}

__declspec(dllexport) void OleUninitialize(void)
{
    CoUninitialize();
}

static HRESULT simple_unknown_qi(IUnknownLike* self, const struct Guid* riid, void** ppv)
{
    if (!ppv)
        return E_POINTER;
    *ppv = (void*)0;
    if (!self || !riid)
        return E_INVALIDARG;
    if (guid_equal(riid, &kIID_IUnknown))
    {
        ++self->refs;
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG simple_unknown_addref(IUnknownLike* self)
{
    if (!self)
        return 0;
    return ++self->refs;
}

static ULONG simple_unknown_release(IUnknownLike* self)
{
    if (!self)
        return 0;
    if (self->refs > 0)
        --self->refs;
    ULONG refs = self->refs;
    if (refs == 0)
        CoTaskMemFree(self);
    return refs;
}

static const IUnknownVtbl g_simple_unknown_vtbl = {simple_unknown_qi, simple_unknown_addref, simple_unknown_release};

/*
 * IFileDialog / IFileOpenDialog / IFileSaveDialog v0 stubs.
 *
 * Both Open and Save dialogs share one object struct: the lpVtbl
 * field selects which interface flavour the COM caller sees.
 * Methods accept opaque void* arguments — the only consumer of
 * COMDLG_FILTERSPEC / IShellItem / IPropertyStore here is the
 * vtable slot index, not the body. Setters succeed silently
 * (S_OK), getters fail cleanly (E_FAIL with NULL out), Show()
 * returns S_FALSE meaning "user cancelled" so a caller's
 * `if (FAILED(hr))` branch never fires and the standard
 * "no result" branch runs. Real picker UI is gated on the
 * compositor having a modal-input mode (see `Compositor.md`
 * §"Popup Menus" follow-ups).
 */

typedef struct FileDialogObj
{
    const void* lpVtbl;
    ULONG refs;
    int role; /* 0 = open, 1 = save — selects the vtable */
} FileDialogObj;

static HRESULT __stdcall fd_qi(FileDialogObj* self, const struct Guid* riid, void** ppv)
{
    if (!ppv)
        return E_POINTER;
    *ppv = (void*)0;
    if (!self || !riid)
        return E_INVALIDARG;
    /* Always-supported base interfaces. */
    if (guid_equal(riid, &kIID_IUnknown) || guid_equal(riid, &kIID_IModalWindow) || guid_equal(riid, &kIID_IFileDialog))
    {
        ++self->refs;
        *ppv = self;
        return S_OK;
    }
    /* Role-specific interfaces. */
    if (self->role == 0 && guid_equal(riid, &kIID_IFileOpenDialog))
    {
        ++self->refs;
        *ppv = self;
        return S_OK;
    }
    if (self->role == 1 && guid_equal(riid, &kIID_IFileSaveDialog))
    {
        ++self->refs;
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG __stdcall fd_addref(FileDialogObj* self)
{
    if (!self)
        return 0;
    return ++self->refs;
}

static ULONG __stdcall fd_release(FileDialogObj* self)
{
    if (!self)
        return 0;
    if (self->refs > 0)
        --self->refs;
    ULONG refs = self->refs;
    if (refs == 0)
        CoTaskMemFree(self);
    return refs;
}

/* IModalWindow::Show — return S_FALSE so the caller's
 * "user cancelled" path runs without a real picker UI. */
static HRESULT __stdcall fd_show(FileDialogObj* self, void* hwnd_owner)
{
    (void)self;
    (void)hwnd_owner;
    return S_FALSE;
}

/* IFileDialog setters all succeed silently. */
static HRESULT __stdcall fd_set_one_ptr(FileDialogObj* self, const void* ignored1)
{
    (void)self;
    (void)ignored1;
    return S_OK;
}

static HRESULT __stdcall fd_set_uint(FileDialogObj* self, unsigned int ignored)
{
    (void)self;
    (void)ignored;
    return S_OK;
}

static HRESULT __stdcall fd_set_dword(FileDialogObj* self, DWORD ignored)
{
    (void)self;
    (void)ignored;
    return S_OK;
}

static HRESULT __stdcall fd_clear(FileDialogObj* self)
{
    (void)self;
    return S_OK;
}

static HRESULT __stdcall fd_advise(FileDialogObj* self, void* events, DWORD* cookie)
{
    (void)self;
    (void)events;
    if (cookie)
        *cookie = 0;
    return S_OK;
}

/* Getters — clear the out parameter and return E_FAIL so the
 * caller's "no result" branch runs. */
static HRESULT __stdcall fd_get_uint(FileDialogObj* self, unsigned int* out)
{
    (void)self;
    if (out)
        *out = 0;
    return E_FAIL;
}

static HRESULT __stdcall fd_get_dword(FileDialogObj* self, DWORD* out)
{
    (void)self;
    if (out)
        *out = 0;
    return E_FAIL;
}

static HRESULT __stdcall fd_get_pointer(FileDialogObj* self, void** out)
{
    (void)self;
    if (out)
        *out = (void*)0;
    return E_FAIL;
}

static HRESULT __stdcall fd_get_pwstr(FileDialogObj* self, wchar_t16** out)
{
    (void)self;
    if (out)
        *out = (wchar_t16*)0;
    return E_FAIL;
}

/* IFileDialog::SetFileTypes — count + array. Succeed silently. */
static HRESULT __stdcall fd_set_file_types(FileDialogObj* self, unsigned int n, const void* arr)
{
    (void)self;
    (void)n;
    (void)arr;
    return S_OK;
}

static HRESULT __stdcall fd_add_place(FileDialogObj* self, void* psi, int fdap)
{
    (void)self;
    (void)psi;
    (void)fdap;
    return S_OK;
}

static HRESULT __stdcall fd_set_collected_props(FileDialogObj* self, void* desc_list, BOOL append_default)
{
    (void)self;
    (void)desc_list;
    (void)append_default;
    return S_OK;
}

static HRESULT __stdcall fd_apply_props(FileDialogObj* self, void* psi, void* props, void* hwnd, void* sink)
{
    (void)self;
    (void)psi;
    (void)props;
    (void)hwnd;
    (void)sink;
    return S_OK;
}

/* IFileDialog vtable layout (29 slots for IFileOpenDialog,
 * 32 for IFileSaveDialog). Order is the canonical Win SDK order
 * — slot index ABI must match real Windows so PE callers'
 * dispatch through the C++ vtable lands in the right method.
 *
 * IUnknown (3): QI / AddRef / Release
 * IModalWindow (1): Show
 * IFileDialog (23): SetFileTypes, SetFileTypeIndex,
 *   GetFileTypeIndex, Advise, Unadvise, SetOptions, GetOptions,
 *   SetDefaultFolder, SetFolder, GetFolder, GetCurrentSelection,
 *   SetFileName, GetFileName, SetTitle, SetOkButtonLabel,
 *   SetFileNameLabel, GetResult, AddPlace, SetDefaultExtension,
 *   Close, SetClientGuid, ClearClientData, SetFilter
 * IFileOpenDialog (2): GetResults, GetSelectedItems
 * IFileSaveDialog (5): SetSaveAsItem, SetProperties,
 *   SetCollectedProperties, GetProperties, ApplyProperties
 */

typedef struct FileDialogVtbl
{
    /* IUnknown */
    HRESULT(__stdcall* QueryInterface)(FileDialogObj*, const struct Guid*, void**);
    ULONG(__stdcall* AddRef)(FileDialogObj*);
    ULONG(__stdcall* Release)(FileDialogObj*);
    /* IModalWindow */
    HRESULT(__stdcall* Show)(FileDialogObj*, void*);
    /* IFileDialog */
    HRESULT(__stdcall* SetFileTypes)(FileDialogObj*, unsigned int, const void*);
    HRESULT(__stdcall* SetFileTypeIndex)(FileDialogObj*, unsigned int);
    HRESULT(__stdcall* GetFileTypeIndex)(FileDialogObj*, unsigned int*);
    HRESULT(__stdcall* Advise)(FileDialogObj*, void*, DWORD*);
    HRESULT(__stdcall* Unadvise)(FileDialogObj*, DWORD);
    HRESULT(__stdcall* SetOptions)(FileDialogObj*, DWORD);
    HRESULT(__stdcall* GetOptions)(FileDialogObj*, DWORD*);
    HRESULT(__stdcall* SetDefaultFolder)(FileDialogObj*, const void*);
    HRESULT(__stdcall* SetFolder)(FileDialogObj*, const void*);
    HRESULT(__stdcall* GetFolder)(FileDialogObj*, void**);
    HRESULT(__stdcall* GetCurrentSelection)(FileDialogObj*, void**);
    HRESULT(__stdcall* SetFileName)(FileDialogObj*, const void*);
    HRESULT(__stdcall* GetFileName)(FileDialogObj*, wchar_t16**);
    HRESULT(__stdcall* SetTitle)(FileDialogObj*, const void*);
    HRESULT(__stdcall* SetOkButtonLabel)(FileDialogObj*, const void*);
    HRESULT(__stdcall* SetFileNameLabel)(FileDialogObj*, const void*);
    HRESULT(__stdcall* GetResult)(FileDialogObj*, void**);
    HRESULT(__stdcall* AddPlace)(FileDialogObj*, void*, int);
    HRESULT(__stdcall* SetDefaultExtension)(FileDialogObj*, const void*);
    HRESULT(__stdcall* Close)(FileDialogObj*, DWORD);
    HRESULT(__stdcall* SetClientGuid)(FileDialogObj*, const void*);
    HRESULT(__stdcall* ClearClientData)(FileDialogObj*);
    HRESULT(__stdcall* SetFilter)(FileDialogObj*, const void*);
    /* Open-only / Save-only tail — populated only on the matching
     * vtable. Save tail is at the same offsets as Open's tail
     * because they're independent vtables. */
    HRESULT(__stdcall* RoleTail0)(FileDialogObj*, void**);
    HRESULT(__stdcall* RoleTail1)(FileDialogObj*, void**);
    HRESULT(__stdcall* RoleTail2)(FileDialogObj*, void*, BOOL);
    HRESULT(__stdcall* RoleTail3)(FileDialogObj*, void**);
    HRESULT(__stdcall* RoleTail4)(FileDialogObj*, void*, void*, void*, void*);
} FileDialogVtbl;

static const FileDialogVtbl g_file_open_dialog_vtbl = {
    fd_qi,
    fd_addref,
    fd_release,
    fd_show,
    fd_set_file_types,
    fd_set_uint,
    fd_get_uint,
    fd_advise,
    fd_set_dword,
    fd_set_dword,
    fd_get_dword,
    fd_set_one_ptr,
    fd_set_one_ptr,
    fd_get_pointer,
    fd_get_pointer,
    fd_set_one_ptr,
    fd_get_pwstr,
    fd_set_one_ptr,
    fd_set_one_ptr,
    fd_set_one_ptr,
    fd_get_pointer,
    fd_add_place,
    fd_set_one_ptr,
    fd_set_dword,
    fd_set_one_ptr,
    fd_clear,
    fd_set_one_ptr,
    /* IFileOpenDialog::GetResults / GetSelectedItems */
    fd_get_pointer,
    fd_get_pointer,
    /* Save tail unused — leave as no-ops so a stray slot dispatch
     * can't crash. */
    /* Via void(*)(void): the slot deliberately takes a different signature
     * (unused tail); both GCC and clang exempt this generic-pointer hop
     * from -Wcast-function-type. */
    (HRESULT(__stdcall*)(FileDialogObj*, void*, BOOL))(void (*)(void))fd_set_one_ptr,
    fd_get_pointer,
    (HRESULT(__stdcall*)(FileDialogObj*, void*, void*, void*, void*))fd_apply_props,
};

static const FileDialogVtbl g_file_save_dialog_vtbl = {
    fd_qi,
    fd_addref,
    fd_release,
    fd_show,
    fd_set_file_types,
    fd_set_uint,
    fd_get_uint,
    fd_advise,
    fd_set_dword,
    fd_set_dword,
    fd_get_dword,
    fd_set_one_ptr,
    fd_set_one_ptr,
    fd_get_pointer,
    fd_get_pointer,
    fd_set_one_ptr,
    fd_get_pwstr,
    fd_set_one_ptr,
    fd_set_one_ptr,
    fd_set_one_ptr,
    fd_get_pointer,
    fd_add_place,
    fd_set_one_ptr,
    fd_set_dword,
    fd_set_one_ptr,
    fd_clear,
    fd_set_one_ptr,
    /* IFileSaveDialog tail: SetSaveAsItem, SetProperties,
     * SetCollectedProperties, GetProperties, ApplyProperties.
     * The first two reuse Open-tail slots since Open's
     * GetResults/GetSelectedItems slot signatures happen to
     * match (single in/out pointer). */
    fd_get_pointer, /* SetSaveAsItem accepts in-pointer; tolerated */
    fd_get_pointer, /* SetProperties */
    fd_set_collected_props,
    fd_get_pointer,
    fd_apply_props,
};

static HRESULT make_file_dialog(int role, const struct Guid* riid, void** ppv)
{
    FileDialogObj* obj = (FileDialogObj*)CoTaskMemAlloc(sizeof(FileDialogObj));
    if (!obj)
        return E_OUTOFMEMORY;
    obj->lpVtbl = (role == 0) ? (const void*)&g_file_open_dialog_vtbl : (const void*)&g_file_save_dialog_vtbl;
    obj->refs = 1;
    obj->role = role;
    HRESULT hr = fd_qi(obj, riid, ppv);
    /* fd_qi bumped the refcount on success; release the
     * make-time reference so refcount nets to 1. */
    fd_release(obj);
    return hr;
}

static HRESULT builtin_factory_qi(IClassFactoryLike* self, const struct Guid* riid, void** ppv)
{
    if (!ppv)
        return E_POINTER;
    *ppv = (void*)0;
    if (!self || !riid)
        return E_INVALIDARG;
    if (guid_equal(riid, &kIID_IUnknown) || guid_equal(riid, &kIID_IClassFactory))
    {
        ++self->refs;
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG builtin_factory_addref(IClassFactoryLike* self)
{
    if (!self)
        return 0;
    return ++self->refs;
}

static ULONG builtin_factory_release(IClassFactoryLike* self)
{
    if (!self)
        return 0;
    if (self->refs > 1)
        --self->refs;
    return self->refs;
}

static HRESULT builtin_factory_create(IClassFactoryLike* self, void* outer, const struct Guid* riid, void** ppv)
{
    if (!ppv)
        return E_POINTER;
    *ppv = (void*)0;
    if (outer)
        return CLASS_E_NOAGGREGATION;
    if (!self || !riid)
        return E_INVALIDARG;
    /* Per-CLSID dispatch: FileOpenDialog → IFileOpenDialog object,
     * FileSaveDialog → IFileSaveDialog object, everything else
     * (including StdComponentCategoriesMgr) → simple IUnknown. */
    if (guid_equal(self->clsid, &kCLSID_FileOpenDialog))
        return make_file_dialog(0, riid, ppv);
    if (guid_equal(self->clsid, &kCLSID_FileSaveDialog))
        return make_file_dialog(1, riid, ppv);
    IUnknownLike* obj = (IUnknownLike*)CoTaskMemAlloc(sizeof(IUnknownLike));
    if (!obj)
        return E_OUTOFMEMORY;
    obj->lpVtbl = &g_simple_unknown_vtbl;
    obj->refs = 1;
    obj->clsid = self->clsid;
    HRESULT hr = obj->lpVtbl->QueryInterface(obj, riid, ppv);
    obj->lpVtbl->Release(obj);
    return hr;
}

static HRESULT builtin_factory_lock(IClassFactoryLike* self, BOOL lock)
{
    (void)self;
    (void)lock;
    return S_OK;
}

static const IClassFactoryVtbl g_builtin_factory_vtbl = {
    builtin_factory_qi, builtin_factory_addref, builtin_factory_release, builtin_factory_create, builtin_factory_lock};
static IClassFactoryLike g_file_open_factory = {&g_builtin_factory_vtbl, 1, &kCLSID_FileOpenDialog};
static IClassFactoryLike g_file_save_factory = {&g_builtin_factory_vtbl, 1, &kCLSID_FileSaveDialog};
static IClassFactoryLike g_categories_factory = {&g_builtin_factory_vtbl, 1, &kCLSID_StdComponentCategoriesMgr};

static void* find_builtin_factory(const struct Guid* clsid)
{
    if (!clsid)
        return (void*)0;
    if (guid_equal(clsid, &kCLSID_FileOpenDialog))
        return &g_file_open_factory;
    if (guid_equal(clsid, &kCLSID_FileSaveDialog))
        return &g_file_save_factory;
    if (guid_equal(clsid, &kCLSID_StdComponentCategoriesMgr))
        return &g_categories_factory;
    return (void*)0;
}

static void factory_addref(void* factory)
{
    IClassFactoryLike* cf = (IClassFactoryLike*)factory;
    (void)cf->lpVtbl->AddRef(cf);
}

static void factory_release(void* factory)
{
    IClassFactoryLike* cf = (IClassFactoryLike*)factory;
    (void)cf->lpVtbl->Release(cf);
}

/* Find a live registration and pin it: the table's reference on the returned factory
 * stays until unpin_factory, even if it is revoked meanwhile. */
static void* pin_registered_factory(const struct Guid* clsid, DWORD context, int* slot)
{
    void* factory = (void*)0;
    if (!clsid)
        return factory;
    factories_lock();
    for (int i = 0; i < COM_FACTORY_SLOTS; ++i)
    {
        if (g_factories[i].cookie != 0 && !g_factories[i].revoked && guid_equal(&g_factories[i].clsid, clsid) &&
            (context == 0 || (g_factories[i].context & context) != 0))
        {
            ++g_factories[i].users;
            factory = g_factories[i].factory;
            *slot = i;
            break;
        }
    }
    factories_unlock();
    return factory;
}

/* Empty a slot (lock held) and hand back the factory whose reference must go. */
static void* factory_slot_take(RegisteredFactory* f)
{
    void* factory = f->factory;
    f->factory = (void*)0;
    f->cookie = 0;
    f->revoked = 0;
    return factory;
}

static void unpin_factory(int slot)
{
    void* gone = (void*)0;
    factories_lock();
    if (--g_factories[slot].users == 0 && g_factories[slot].revoked)
        gone = factory_slot_take(&g_factories[slot]);
    factories_unlock();
    if (gone)
        factory_release(gone);
}

/*
 * ---- CLSID-to-DLL resolution: static table + LoadLibrary path ----
 *
 * When a CLSID isn't found in builtin or registered factories,
 * look it up in the static CLSID-to-DLL table below. If found,
 * LoadLibrary the DLL via SYS_DLL_LOAD_FROM_PATH (205), resolve
 * its DllGetClassObject export via SYS_DLL_PROC_ADDRESS (57),
 * and call it. This is the real COM in-proc server activation
 * path that Windows uses for HKCR\CLSID\{...}\InProcServer32.
 */

#ifndef DUETOS_OLE32_HOST_TEST
static unsigned long long sys_load_library(const char* name)
{
    unsigned long long len = 0;
    while (name[len] != '\0')
        ++len;
    unsigned long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)205) /* SYS_DLL_LOAD_FROM_PATH */, "D"((long long)name), "S"((long long)len)
                     : "memory");
    return rv;
}

static unsigned long long sys_get_proc_address(unsigned long long base, const char* name)
{
    unsigned long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)57) /* SYS_DLL_PROC_ADDRESS */, "D"((long long)base), "S"((long long)name)
                     : "memory");
    return rv;
}
#endif

typedef struct ClsidDllEntry
{
    struct Guid clsid;
    const char* dll_name;
} ClsidDllEntry;

static const ClsidDllEntry g_clsid_dll_table[] = {
    {/* CLSID_ComTest — end-to-end COM smoke coclass. */
     {0x1234ABCDu, 0x0001u, 0x0001u, {0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u}},
     "comtest.dll"},
    {/* CLSID_MMDeviceEnumerator — audio device enumeration. */
     {0xBCDE0395u, 0xE52Fu, 0x467Cu, {0x8Eu, 0x3Du, 0xC4u, 0x57u, 0x92u, 0x91u, 0x69u, 0x2Eu}},
     "mmdevapi.dll"},
    {/* CLSID_ShellLink — shell link objects. */
     {0x00021401u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}},
     "shell32.dll"},
    {/* CLSID_TaskbarList — taskbar integration. */
     {0x56FDF344u, 0xFD6Du, 0x11D0u, {0x95u, 0x8Au, 0x00u, 0x60u, 0x97u, 0xC9u, 0xA0u, 0x90u}},
     "shell32.dll"},
};

#define CLSID_DLL_TABLE_COUNT (int)(sizeof(g_clsid_dll_table) / sizeof(g_clsid_dll_table[0]))

typedef HRESULT (*DllGetClassObjectFn)(const struct Guid*, const struct Guid*, void**);

/* Try loading a DLL's DllGetClassObject export for a CLSID. Returns
 * S_OK on success (ppv filled), or a failure HRESULT. */
static HRESULT find_dll_factory(const struct Guid* clsid, const struct Guid* riid, void** ppv)
{
    const char* dll_name = (const char*)0;
    for (int i = 0; i < CLSID_DLL_TABLE_COUNT; ++i)
    {
        if (guid_equal(clsid, &g_clsid_dll_table[i].clsid))
        {
            dll_name = g_clsid_dll_table[i].dll_name;
            break;
        }
    }
    if (!dll_name)
        return REGDB_E_CLASSNOTREG;
    unsigned long long base = sys_load_library(dll_name);
    if (base == 0)
        return REGDB_E_CLASSNOTREG;
    unsigned long long proc = sys_get_proc_address(base, "DllGetClassObject");
    if (proc == 0)
        return REGDB_E_CLASSNOTREG;
    DllGetClassObjectFn fn = (DllGetClassObjectFn)proc;
    return fn(clsid, riid, ppv);
}

__declspec(dllexport) HRESULT CoGetClassObject(const void* rclsid, DWORD dwClsCtx, void* pvReserved, const void* riid,
                                               void** ppv)
{
    (void)pvReserved;
    if (!ppv)
        return E_POINTER;
    *ppv = (void*)0;
    if (!rclsid || !riid)
        return E_INVALIDARG;
    /* 1. Process-local registered factories (CoRegisterClassObject). */
    int slot = -1;
    void* factory =
        pin_registered_factory((const struct Guid*)rclsid, dwClsCtx ? dwClsCtx : CLSCTX_INPROC_SERVER, &slot);
    if (factory)
    {
        IClassFactoryLike* cf = (IClassFactoryLike*)factory;
        const HRESULT hr = cf->lpVtbl->QueryInterface(cf, (const struct Guid*)riid, ppv);
        unpin_factory(slot);
        return hr;
    }
    /* 2. Built-in static factories (FileOpenDialog, etc). */
    factory = find_builtin_factory((const struct Guid*)rclsid);
    if (factory)
    {
        IClassFactoryLike* cf = (IClassFactoryLike*)factory;
        return cf->lpVtbl->QueryInterface(cf, (const struct Guid*)riid, ppv);
    }
    /* 3. CLSID-to-DLL table: LoadLibrary + DllGetClassObject. */
    return find_dll_factory((const struct Guid*)rclsid, (const struct Guid*)riid, ppv);
}

__declspec(dllexport) HRESULT CoCreateInstance(const void* rclsid, void* pUnkOuter, DWORD dwClsCtx, const void* riid,
                                               void** ppv)
{
    if (!ppv)
        return E_POINTER;
    *ppv = (void*)0;
    IClassFactoryLike* cf = (IClassFactoryLike*)0;
    HRESULT hr = CoGetClassObject(rclsid, dwClsCtx, (void*)0, &kIID_IClassFactory, (void**)&cf);
    if (hr != S_OK)
        return hr;
    hr = cf->lpVtbl->CreateInstance(cf, pUnkOuter, (const struct Guid*)riid, ppv);
    cf->lpVtbl->Release(cf);
    return hr;
}

__declspec(dllexport) HRESULT CoCreateInstanceEx(const void* rclsid, void* pUnkOuter, DWORD dwClsCtx, void* pServerInfo,
                                                 DWORD cmq, void* pResults)
{
    (void)pServerInfo;
    if (cmq == 0 || !pResults)
        return E_INVALIDARG;
    /* MULTI_QI layout: const IID* pIID; IUnknown* pItf; HRESULT hr. */
    struct MultiQi
    {
        const void* iid;
        void* itf;
        HRESULT hr;
    };
    struct MultiQi* qi = (struct MultiQi*)pResults;
    HRESULT first_failure = S_OK;
    for (DWORD i = 0; i < cmq; ++i)
    {
        qi[i].itf = (void*)0;
        qi[i].hr = CoCreateInstance(rclsid, pUnkOuter, dwClsCtx, qi[i].iid, &qi[i].itf);
        if (qi[i].hr != S_OK && first_failure == S_OK)
            first_failure = qi[i].hr;
    }
    return first_failure;
}

/* Parse a single hex nibble. Returns 0..15 on success, -1 on miss. */
static int clsid_hex_nibble(wchar_t16 c)
{
    if (c >= '0' && c <= '9')
        return (int)(c - '0');
    if (c >= 'a' && c <= 'f')
        return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F')
        return (int)(c - 'A') + 10;
    return -1;
}

/* Reads `count` hex chars from sz starting at *idx, packs them as
 * a big-endian unsigned. Returns 1 on success, 0 on parse error.
 * Advances *idx past the consumed chars. */
static int clsid_read_hex(const wchar_t16* sz, int* idx, int count, unsigned long long* out)
{
    unsigned long long v = 0;
    for (int i = 0; i < count; ++i)
    {
        int n = clsid_hex_nibble(sz[*idx + i]);
        if (n < 0)
            return 0;
        v = (v << 4) | (unsigned long long)n;
    }
    *idx += count;
    *out = v;
    return 1;
}

__declspec(dllexport) HRESULT CLSIDFromString(const wchar_t16* sz, void* out)
{
    if (!out)
        return E_INVALIDARG;
    unsigned char* b = (unsigned char*)out;
    for (int i = 0; i < 16; ++i)
        b[i] = 0;
    if (!sz)
        return E_INVALIDARG;
    /* Accept either "{XXXX...XXXX}" (38 chars) or unbraced "XXXX...XXXX" (36). */
    int i = 0;
    int has_brace = 0;
    if (sz[i] == '{')
    {
        has_brace = 1;
        ++i;
    }
    unsigned long long d1, d2, d3;
    if (!clsid_read_hex(sz, &i, 8, &d1))
        return 0x800401F9UL; /* CO_E_CLASSSTRING */
    if (sz[i++] != '-')
        return 0x800401F9UL;
    if (!clsid_read_hex(sz, &i, 4, &d2))
        return 0x800401F9UL;
    if (sz[i++] != '-')
        return 0x800401F9UL;
    if (!clsid_read_hex(sz, &i, 4, &d3))
        return 0x800401F9UL;
    if (sz[i++] != '-')
        return 0x800401F9UL;
    unsigned long long d4hi;
    if (!clsid_read_hex(sz, &i, 4, &d4hi))
        return 0x800401F9UL;
    if (sz[i++] != '-')
        return 0x800401F9UL;
    /* data4 last 6 bytes = 12 hex chars. */
    unsigned long long d4lo_a, d4lo_b, d4lo_c;
    if (!clsid_read_hex(sz, &i, 4, &d4lo_a))
        return 0x800401F9UL;
    if (!clsid_read_hex(sz, &i, 4, &d4lo_b))
        return 0x800401F9UL;
    if (!clsid_read_hex(sz, &i, 4, &d4lo_c))
        return 0x800401F9UL;
    if (has_brace && sz[i++] != '}')
        return 0x800401F9UL;
    /* GUID memory layout: data1 (LE u32), data2 (LE u16), data3 (LE u16), data4 (8 bytes BE). */
    b[0] = (unsigned char)(d1 & 0xFF);
    b[1] = (unsigned char)((d1 >> 8) & 0xFF);
    b[2] = (unsigned char)((d1 >> 16) & 0xFF);
    b[3] = (unsigned char)((d1 >> 24) & 0xFF);
    b[4] = (unsigned char)(d2 & 0xFF);
    b[5] = (unsigned char)((d2 >> 8) & 0xFF);
    b[6] = (unsigned char)(d3 & 0xFF);
    b[7] = (unsigned char)((d3 >> 8) & 0xFF);
    b[8] = (unsigned char)((d4hi >> 8) & 0xFF);
    b[9] = (unsigned char)(d4hi & 0xFF);
    b[10] = (unsigned char)((d4lo_a >> 8) & 0xFF);
    b[11] = (unsigned char)(d4lo_a & 0xFF);
    b[12] = (unsigned char)((d4lo_b >> 8) & 0xFF);
    b[13] = (unsigned char)(d4lo_b & 0xFF);
    b[14] = (unsigned char)((d4lo_c >> 8) & 0xFF);
    b[15] = (unsigned char)(d4lo_c & 0xFF);
    return S_OK;
}

__declspec(dllexport) HRESULT CLSIDFromProgID(const wchar_t16* id, void* clsid)
{
    /* No registry-backed ProgID -> CLSID lookup yet. Real Windows reads
     * HKCR\<id>\CLSID; we'd need a registry implementation. Return the
     * "ProgID not registered" status so callers can fall through. */
    (void)id;
    if (clsid)
    {
        unsigned char* b = (unsigned char*)clsid;
        for (int i = 0; i < 16; ++i)
            b[i] = 0;
    }
    return 0x800401F3UL; /* CO_E_CLASSSTRING */
}

__declspec(dllexport) HRESULT IIDFromString(const wchar_t16* sz, void* iid)
{
    return CLSIDFromString(sz, iid);
}

__declspec(dllexport) HRESULT StringFromCLSID(const void* clsid, wchar_t16** psz)
{
    if (psz == (wchar_t16**)0)
        return E_INVALIDARG;
    if (clsid == (const void*)0)
    {
        *psz = (wchar_t16*)0;
        return E_INVALIDARG;
    }
    /* Format: {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX} = 38 chars + NUL */
    wchar_t16* buf = (wchar_t16*)CoTaskMemAlloc(39 * sizeof(wchar_t16));
    if (buf == (wchar_t16*)0)
    {
        *psz = (wchar_t16*)0;
        return E_OUTOFMEMORY;
    }
    static const wchar_t16 hex[] = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
    const unsigned char* p = (const unsigned char*)clsid;
    /* GUID: 4-byte data1 (LE), 2-byte data2 (LE), 2-byte data3 (LE),
     *       8-byte data4. Display: data1 (8 hex), data2 (4), data3
     *       (4), then first 2 bytes of data4, dash, last 6 bytes. */
    int i = 0;
    buf[i++] = '{';
    /* data1 — read as little-endian uint32, print high nybble first. */
    unsigned int d1 =
        (unsigned int)p[0] | ((unsigned int)p[1] << 8) | ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
    for (int j = 7; j >= 0; --j)
        buf[i++] = hex[(d1 >> (j * 4)) & 0xF];
    buf[i++] = '-';
    unsigned short d2 = (unsigned short)((unsigned int)p[4] | ((unsigned int)p[5] << 8));
    for (int j = 3; j >= 0; --j)
        buf[i++] = hex[(d2 >> (j * 4)) & 0xF];
    buf[i++] = '-';
    unsigned short d3 = (unsigned short)((unsigned int)p[6] | ((unsigned int)p[7] << 8));
    for (int j = 3; j >= 0; --j)
        buf[i++] = hex[(d3 >> (j * 4)) & 0xF];
    buf[i++] = '-';
    /* data4[0..1] then dash then data4[2..7] */
    for (int k = 8; k < 10; ++k)
    {
        buf[i++] = hex[(p[k] >> 4) & 0xF];
        buf[i++] = hex[p[k] & 0xF];
    }
    buf[i++] = '-';
    for (int k = 10; k < 16; ++k)
    {
        buf[i++] = hex[(p[k] >> 4) & 0xF];
        buf[i++] = hex[p[k] & 0xF];
    }
    buf[i++] = '}';
    buf[i] = 0;
    *psz = buf;
    return S_OK;
}

/* ------------------------------------------------------------------
 * Size-tracking CoTaskMem* & IMalloc (16-byte aligned header)
 * ------------------------------------------------------------------ */

#define OLE_ALLOC_MAGIC 0x4F4C454D414C4C4FULL

typedef struct OleAllocHdr
{
    uint64_t magic;
    SIZE_T size;
} OleAllocHdr;

__declspec(dllexport) void* CoTaskMemAlloc(SIZE_T cb)
{
    const SIZE_T req = (cb > 0u) ? cb : 1u;
    if (req > (SIZE_T)-1 - sizeof(OleAllocHdr))
        return (void*)0;
    OleAllocHdr* hdr = (OleAllocHdr*)ole_sys_heap_alloc(sizeof(OleAllocHdr) + req);
    if (!hdr)
        return (void*)0;
    hdr->magic = OLE_ALLOC_MAGIC;
    hdr->size = cb;
    return (void*)(hdr + 1);
}

__declspec(dllexport) void CoTaskMemFree(void* pv)
{
    if (!pv)
        return;
    OleAllocHdr* hdr = ((OleAllocHdr*)pv) - 1;
    if (hdr->magic == OLE_ALLOC_MAGIC)
    {
        hdr->magic = 0ULL;
        ole_sys_heap_free(hdr);
        return;
    }
    ole_sys_heap_free(pv);
}

__declspec(dllexport) void* CoTaskMemRealloc(void* pv, SIZE_T cb)
{
    if (!pv)
        return CoTaskMemAlloc(cb);
    if (cb == 0u)
    {
        CoTaskMemFree(pv);
        return (void*)0;
    }
    OleAllocHdr* hdr = ((OleAllocHdr*)pv) - 1;
    if (hdr->magic == OLE_ALLOC_MAGIC)
    {
        if (cb > (SIZE_T)-1 - sizeof(OleAllocHdr))
            return (void*)0;
        OleAllocHdr* n = (OleAllocHdr*)ole_sys_heap_realloc(hdr, sizeof(OleAllocHdr) + cb);
        if (!n)
            return (void*)0;
        n->magic = OLE_ALLOC_MAGIC;
        n->size = cb;
        return (void*)(n + 1);
    }
    return ole_sys_heap_realloc(pv, cb);
}

/*
 * CoGetMalloc — real size-tracking IMalloc COM object backed by CoTaskMem*.
 */

typedef struct IMallocObj
{
    const void* lpVtbl;
    ULONG refs;
} IMallocObj;

static const struct Guid kIID_IMalloc = {
    0x00000002u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};

static HRESULT __stdcall imalloc_qi(IMallocObj* self, const struct Guid* riid, void** ppv)
{
    if (!ppv)
        return E_POINTER;
    *ppv = (void*)0;
    if (guid_equal(riid, &kIID_IUnknown) || guid_equal(riid, &kIID_IMalloc))
    {
        ++self->refs;
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG __stdcall imalloc_addref(IMallocObj* self)
{
    return ++self->refs;
}

static ULONG __stdcall imalloc_release(IMallocObj* self)
{
    if (self->refs > 1)
        --self->refs;
    return self->refs;
}

static void* __stdcall imalloc_alloc(IMallocObj* self, SIZE_T cb)
{
    (void)self;
    return CoTaskMemAlloc(cb);
}

static void* __stdcall imalloc_realloc(IMallocObj* self, void* pv, SIZE_T cb)
{
    (void)self;
    return CoTaskMemRealloc(pv, cb);
}

static void __stdcall imalloc_free(IMallocObj* self, void* pv)
{
    (void)self;
    CoTaskMemFree(pv);
}

static SIZE_T __stdcall imalloc_get_size(IMallocObj* self, void* pv)
{
    (void)self;
    if (!pv)
        return (SIZE_T)-1;
    const OleAllocHdr* hdr = ((const OleAllocHdr*)pv) - 1;
    if (hdr->magic == OLE_ALLOC_MAGIC)
        return hdr->size;
    const SIZE_T sys_sz = ole_sys_heap_size(pv);
    return (sys_sz > 0u) ? sys_sz : (SIZE_T)-1;
}

static int __stdcall imalloc_did_alloc(IMallocObj* self, void* pv)
{
    (void)self;
    if (!pv)
        return -1;
    const OleAllocHdr* hdr = ((const OleAllocHdr*)pv) - 1;
    return (hdr->magic == OLE_ALLOC_MAGIC) ? 1 : 0;
}

static void __stdcall imalloc_heap_minimize(IMallocObj* self)
{
    (void)self;
}

typedef struct
{
    HRESULT(__stdcall* QueryInterface)(IMallocObj*, const struct Guid*, void**);
    ULONG(__stdcall* AddRef)(IMallocObj*);
    ULONG(__stdcall* Release)(IMallocObj*);
    void*(__stdcall* Alloc)(IMallocObj*, SIZE_T);
    void*(__stdcall* Realloc)(IMallocObj*, void*, SIZE_T);
    void(__stdcall* Free)(IMallocObj*, void*);
    SIZE_T(__stdcall* GetSize)(IMallocObj*, void*);
    int(__stdcall* DidAlloc)(IMallocObj*, void*);
    void(__stdcall* HeapMinimize)(IMallocObj*);
} IMallocVtbl;

static const IMallocVtbl g_imalloc_vtbl = {imalloc_qi,       imalloc_addref,    imalloc_release,
                                           imalloc_alloc,    imalloc_realloc,   imalloc_free,
                                           imalloc_get_size, imalloc_did_alloc, imalloc_heap_minimize};
static IMallocObj g_imalloc = {&g_imalloc_vtbl, 1};

__declspec(dllexport) HRESULT CoGetMalloc(DWORD context, void** ppMalloc)
{
    (void)context;
    if (!ppMalloc)
        return E_INVALIDARG;
    ++g_imalloc.refs;
    *ppMalloc = &g_imalloc;
    return S_OK;
}

/* CoRegisterClassObject / CoRevokeClassObject — process-local class-factory table.
 * The two form an AddRef / Release pair, so the registrant may release its own
 * reference right after registering. */
__declspec(dllexport) HRESULT CoRegisterClassObject(const void* rclsid, void* unk, DWORD context, DWORD flags,
                                                    DWORD* cookie)
{
    if (!rclsid || !unk || !cookie)
        return E_INVALIDARG;
    /* Before publishing, so a racing revoke cannot release an unheld reference. */
    factory_addref(unk);
    HRESULT hr = E_OUTOFMEMORY;
    factories_lock();
    for (int i = 0; i < COM_FACTORY_SLOTS; ++i)
    {
        if (g_factories[i].cookie == 0)
        {
            const unsigned char* src = (const unsigned char*)rclsid;
            unsigned char* dst = (unsigned char*)&g_factories[i].clsid;
            for (int b = 0; b < 16; ++b)
                dst[b] = src[b];
            g_factories[i].factory = unk;
            g_factories[i].context = context ? context : CLSCTX_INPROC_SERVER;
            g_factories[i].flags = flags ? flags : REGCLS_MULTIPLEUSE;
            g_factories[i].cookie = g_next_cookie++;
            *cookie = g_factories[i].cookie;
            hr = S_OK;
            break;
        }
    }
    factories_unlock();
    if (hr != S_OK)
        factory_release(unk);
    return hr;
}

__declspec(dllexport) HRESULT CoRevokeClassObject(DWORD cookie)
{
    if (cookie == 0)
        return E_INVALIDARG;
    HRESULT hr = REGDB_E_CLASSNOTREG;
    void* gone = (void*)0;
    factories_lock();
    for (int i = 0; i < COM_FACTORY_SLOTS; ++i)
    {
        if (g_factories[i].cookie == cookie && !g_factories[i].revoked)
        {
            if (g_factories[i].users != 0)
                g_factories[i].revoked = 1;
            else
                gone = factory_slot_take(&g_factories[i]);
            hr = S_OK;
            break;
        }
    }
    factories_unlock();
    if (gone)
        factory_release(gone);
    return hr;
}

__declspec(dllexport) HRESULT CoResumeClassObjects(void)
{
    return S_OK;
}

__declspec(dllexport) HRESULT CoSuspendClassObjects(void)
{
    return S_OK;
}

__declspec(dllexport) DWORD CoAddRefServerProcess(void)
{
    return 1;
}

__declspec(dllexport) DWORD CoReleaseServerProcess(void)
{
    return 0;
}

__declspec(dllexport) HRESULT CoSetProxyBlanket(void* proxy, DWORD authn, DWORD authz, wchar_t16* svr_principal,
                                                DWORD authn_lvl, DWORD imp_lvl, void* auth_info, DWORD capabilities)
{
    (void)proxy;
    (void)authn;
    (void)authz;
    (void)svr_principal;
    (void)authn_lvl;
    (void)imp_lvl;
    (void)auth_info;
    (void)capabilities;
    return S_OK;
}

__declspec(dllexport) HRESULT CoInitializeSecurity(void* sec_desc, long auth_svc, void* auth_svc_arr, void* reserved1,
                                                   DWORD authn_lvl, DWORD imp_lvl, void* auth_info, DWORD capabilities,
                                                   void* reserved3)
{
    (void)sec_desc;
    (void)auth_svc;
    (void)auth_svc_arr;
    (void)reserved1;
    (void)authn_lvl;
    (void)imp_lvl;
    (void)auth_info;
    (void)capabilities;
    (void)reserved3;
    return S_OK;
}

/* ------------------------------------------------------------------
 * Freestanding utilities + MS-CFB v3 Structured Storage + IStream +
 * ILockBytes + COM Monikers
 * ------------------------------------------------------------------ */

static void ole_zero(void* dst, size_t n)
{
    uint8_t* p = (uint8_t*)dst;
    for (size_t i = 0; i < n; ++i)
        p[i] = 0;
}

static void ole_copy(void* dst, const void* src, size_t n)
{
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    for (size_t i = 0; i < n; ++i)
        d[i] = s[i];
}

static size_t ole_wlen(const wchar_t16* s)
{
    size_t n = 0;
    if (!s)
        return 0;
    while (s[n] != 0)
        ++n;
    return n;
}

static wchar_t16 ole_wupper(wchar_t16 c)
{
    return (c >= 'a' && c <= 'z') ? (wchar_t16)(c - ('a' - 'A')) : c;
}

static int ole_wicmp(const wchar_t16* a, const wchar_t16* b)
{
    size_t i = 0;
    while (a[i] && b[i])
    {
        const wchar_t16 ca = ole_wupper(a[i]);
        const wchar_t16 cb = ole_wupper(b[i]);
        if (ca != cb)
            return ca < cb ? -1 : 1;
        ++i;
    }
    if (a[i] == b[i])
        return 0;
    return a[i] < b[i] ? -1 : 1;
}

/* MS-CFB §2.6.4 directory entry comparison: shorter name first, then case-insensitive UTF-16. */
static int cfb_name_cmp(const wchar_t16* a, const wchar_t16* b)
{
    const size_t la = ole_wlen(a);
    const size_t lb = ole_wlen(b);
    if (la != lb)
        return la < lb ? -1 : 1;
    return ole_wicmp(a, b);
}

static wchar_t16* ole_wdup(const wchar_t16* s)
{
    const size_t len = ole_wlen(s);
    wchar_t16* out = (wchar_t16*)CoTaskMemAlloc((len + 1u) * sizeof(wchar_t16));
    if (!out)
        return (wchar_t16*)0;
    for (size_t i = 0; i < len; ++i)
        out[i] = s[i];
    out[len] = 0;
    return out;
}

static uint16_t ole_rd16(const uint8_t* p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t ole_rd32(const uint8_t* p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void ole_wr16(uint8_t* p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void ole_wr32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static const struct Guid kIID_ISequentialStream = {
    0x0C733A30u, 0x2A1Cu, 0x11CEu, {0xADu, 0xE5u, 0x00u, 0xAAu, 0x00u, 0x44u, 0x77u, 0x3Du}};
static const struct Guid kIID_IStream = {
    0x0000000Cu, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const struct Guid kIID_ILockBytes = {
    0x0000000Au, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const struct Guid kIID_IStorage = {
    0x0000000Bu, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const struct Guid kIID_IEnumSTATSTG = {
    0x0000000Du, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const struct Guid kIID_IPersist = {
    0x0000010Cu, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const struct Guid kIID_IPersistStream = {
    0x00000109u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const struct Guid kIID_IMoniker = {
    0x0000000Fu, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const struct Guid kIID_IBindCtx = {
    0x0000000Eu, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};

static const struct Guid kCLSID_FileMoniker = {
    0x00000303u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const struct Guid kCLSID_ItemMoniker = {
    0x00000304u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const struct Guid kCLSID_CompositeMoniker = {
    0x00000309u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};

/* Canonical Win32 STATSTG (80 bytes on x64). */
typedef struct DuetStatStg
{
    wchar_t16* pwcsName;
    DWORD type;
    uint64_t cbSize;
    uint64_t mtime;
    uint64_t ctime;
    uint64_t atime;
    DWORD grfMode;
    DWORD grfLocksSupported;
    struct Guid clsid;
    DWORD grfStateBits;
    DWORD reserved;
} DuetStatStg;

#define STGTY_STORAGE 1u
#define STGTY_STREAM 2u
#define STGTY_LOCKBYTES 3u
#define STATFLAG_NONAME 1u

/* Shared growable byte buffer (backing HGlobal streams, ILockBytes and compound-file
 * streams). The header is private to ole32 and is only reached through our own objects:
 * an HGLOBAL a program hands in is its content, never a header. */
typedef struct OleMemBuf
{
    ULONG refs;
    uint8_t* data;
    size_t size;
    size_t cap;
    BOOL delete_on_release;
    int is_hglobal; /* data is a raw SYS_HEAP_ALLOC block: the HGLOBAL itself */
} OleMemBuf;

static int ole_membuf_ensure(OleMemBuf* mb, size_t need)
{
    if (need <= mb->cap)
        return 1;
    const size_t max_cap = ((size_t)-1) / 2u;
    if (need > max_cap)
        return 0;
    uint8_t* n = (uint8_t*)0;
    size_t ncap = need;
    if (mb->is_hglobal)
    {
        /* Exact, not doubled: GlobalSize of the handle is how a program learns the length. */
        // GAP: HGLOBALs are fixed pointers, so growth can move the block; a holder of the old
        // handle (or a second wrapper over it) goes stale - revisit with movable handles.
        n = (uint8_t*)ole_sys_heap_realloc(mb->data, need);
        if (!n)
            return 0;
        const size_t got = (size_t)ole_sys_heap_size(n);
        if (got > ncap)
            ncap = got;
    }
    else
    {
        ncap = (mb->cap > 0u && mb->cap <= max_cap / 2u) ? mb->cap * 2u : 512u;
        if (ncap < mb->cap)
            ncap = max_cap;
        while (ncap < need)
            ncap = (ncap <= max_cap / 2u) ? (ncap * 2u) : max_cap;
        n = (uint8_t*)CoTaskMemRealloc(mb->data, ncap);
        if (!n)
            return 0;
    }
    ole_zero(n + mb->cap, ncap - mb->cap);
    mb->data = n;
    mb->cap = ncap;
    return 1;
}

static void ole_membuf_release(OleMemBuf* mb)
{
    if (!mb)
        return;
    if (mb->refs > 0)
        --mb->refs;
    if (mb->refs == 0)
    {
        if (mb->delete_on_release)
        {
            if (mb->is_hglobal)
                ole_sys_heap_free(mb->data);
            else
                CoTaskMemFree(mb->data);
        }
        CoTaskMemFree(mb);
    }
}

/* Wrap a caller's HGLOBAL (its current GlobalSize bytes are the content), or a fresh
 * empty block when hglobal is NULL. */
static HRESULT ole_membuf_for_hglobal(void* hglobal, BOOL delete_on_release, OleMemBuf** out)
{
    size_t len = 0;
    if (hglobal)
    {
        len = (size_t)ole_sys_heap_size(hglobal);
        if (len == 0u)
            return E_INVALIDARG; /* not a heap block: never resize or free it */
    }
    OleMemBuf* mb = (OleMemBuf*)CoTaskMemAlloc(sizeof(OleMemBuf));
    if (!mb)
        return E_OUTOFMEMORY;
    ole_zero(mb, sizeof(*mb));
    mb->refs = 1;
    mb->delete_on_release = delete_on_release;
    mb->is_hglobal = 1;
    if (hglobal)
    {
        mb->data = (uint8_t*)hglobal;
        mb->size = len;
        mb->cap = len;
    }
    else
    {
        mb->data = (uint8_t*)ole_sys_heap_alloc(1u);
        if (!mb->data)
        {
            CoTaskMemFree(mb);
            return E_OUTOFMEMORY;
        }
        mb->cap = (size_t)ole_sys_heap_size(mb->data);
        ole_zero(mb->data, mb->cap);
    }
    *out = mb;
    return S_OK;
}

/* ---- ILockBytes on HGlobal ---- */

typedef struct OleLockBytesObj OleLockBytesObj;

typedef struct OleLockBytesVtbl
{
    HRESULT(__stdcall* QueryInterface)(OleLockBytesObj*, const struct Guid*, void**);
    ULONG(__stdcall* AddRef)(OleLockBytesObj*);
    ULONG(__stdcall* Release)(OleLockBytesObj*);
    HRESULT(__stdcall* ReadAt)(OleLockBytesObj*, uint64_t ulOffset, void* pv, ULONG cb, ULONG* pcbRead);
    HRESULT(__stdcall* WriteAt)(OleLockBytesObj*, uint64_t ulOffset, const void* pv, ULONG cb, ULONG* pcbWritten);
    HRESULT(__stdcall* Flush)(OleLockBytesObj*);
    HRESULT(__stdcall* SetSize)(OleLockBytesObj*, uint64_t cb);
    HRESULT(__stdcall* LockRegion)(OleLockBytesObj*, uint64_t libOffset, uint64_t cb, DWORD dwLockType);
    HRESULT(__stdcall* UnlockRegion)(OleLockBytesObj*, uint64_t libOffset, uint64_t cb, DWORD dwLockType);
    HRESULT(__stdcall* Stat)(OleLockBytesObj*, DuetStatStg* pstatstg, DWORD grfStatFlag);
} OleLockBytesVtbl;

struct OleLockBytesObj
{
    const OleLockBytesVtbl* lpVtbl;
    ULONG refs;
    OleMemBuf* mb;
};

static HRESULT __stdcall lkb_qi(OleLockBytesObj* self, const struct Guid* riid, void** ppv)
{
    if (!ppv)
        return E_POINTER;
    *ppv = (void*)0;
    if (!self || !riid)
        return E_INVALIDARG;
    if (guid_equal(riid, &kIID_IUnknown) || guid_equal(riid, &kIID_ILockBytes))
    {
        ++self->refs;
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG __stdcall lkb_addref(OleLockBytesObj* self)
{
    return ++self->refs;
}

static ULONG __stdcall lkb_release(OleLockBytesObj* self)
{
    if (self->refs > 0)
        --self->refs;
    ULONG r = self->refs;
    if (r == 0)
    {
        ole_membuf_release(self->mb);
        CoTaskMemFree(self);
    }
    return r;
}

static HRESULT __stdcall lkb_read_at(OleLockBytesObj* self, uint64_t off, void* pv, ULONG cb, ULONG* pcbRead)
{
    if (pcbRead)
        *pcbRead = 0;
    if (!pv && cb > 0)
        return STG_E_INVALIDPOINTER;
    if (off >= self->mb->size)
        return S_OK;
    size_t avail = self->mb->size - (size_t)off;
    size_t take = (cb < avail) ? (size_t)cb : avail;
    if (take > 0)
        ole_copy(pv, self->mb->data + (size_t)off, take);
    if (pcbRead)
        *pcbRead = (ULONG)take;
    return S_OK;
}

static HRESULT __stdcall lkb_write_at(OleLockBytesObj* self, uint64_t off, const void* pv, ULONG cb, ULONG* pcbWritten)
{
    if (pcbWritten)
        *pcbWritten = 0;
    if (!pv && cb > 0)
        return STG_E_INVALIDPOINTER;
    if (off > (uint64_t)((size_t)-1) || (size_t)off > ((size_t)-1) - (size_t)cb)
        return STG_E_INSUFFICIENTMEMORY;
    const size_t end = (size_t)off + (size_t)cb;
    if (!ole_membuf_ensure(self->mb, end))
        return STG_E_INSUFFICIENTMEMORY;
    if (cb > 0 && (size_t)off > self->mb->size)
        ole_zero(self->mb->data + self->mb->size, (size_t)off - self->mb->size);
    if (cb > 0)
        ole_copy(self->mb->data + (size_t)off, pv, cb);
    if (end > self->mb->size)
        self->mb->size = end;
    if (pcbWritten)
        *pcbWritten = cb;
    return S_OK;
}

static HRESULT __stdcall lkb_flush(OleLockBytesObj* self)
{
    (void)self;
    return S_OK;
}

static HRESULT __stdcall lkb_set_size(OleLockBytesObj* self, uint64_t cb)
{
    if (cb > (uint64_t)(((size_t)-1) / 2u))
        return STG_E_INSUFFICIENTMEMORY;
    if (cb > self->mb->cap && !ole_membuf_ensure(self->mb, (size_t)cb))
        return STG_E_INSUFFICIENTMEMORY;
    if (cb > self->mb->size)
        ole_zero(self->mb->data + self->mb->size, (size_t)cb - self->mb->size);
    self->mb->size = (size_t)cb;
    return S_OK;
}

static HRESULT __stdcall lkb_lock(OleLockBytesObj* self, uint64_t off, uint64_t cb, DWORD t)
{
    (void)self;
    (void)off;
    (void)cb;
    (void)t;
    return S_OK;
}

static HRESULT __stdcall lkb_stat(OleLockBytesObj* self, DuetStatStg* st, DWORD flags)
{
    (void)flags;
    if (!st)
        return STG_E_INVALIDPOINTER;
    ole_zero(st, sizeof(*st));
    st->type = STGTY_LOCKBYTES;
    st->cbSize = (uint64_t)self->mb->size;
    return S_OK;
}

static const OleLockBytesVtbl g_lockbytes_vtbl = {lkb_qi,    lkb_addref,   lkb_release, lkb_read_at, lkb_write_at,
                                                  lkb_flush, lkb_set_size, lkb_lock,    lkb_lock,    lkb_stat};

/* Takes over one reference on mb, also on failure. */
static HRESULT ole_lockbytes_wrap(OleMemBuf* mb, void** pplkbyt)
{
    OleLockBytesObj* obj = (OleLockBytesObj*)CoTaskMemAlloc(sizeof(OleLockBytesObj));
    if (!obj)
    {
        ole_membuf_release(mb);
        return E_OUTOFMEMORY;
    }
    obj->lpVtbl = &g_lockbytes_vtbl;
    obj->refs = 1;
    obj->mb = mb;
    *pplkbyt = (void*)obj;
    return S_OK;
}

/* Scratch image for a file-backed compound document: no program ever sees its handle,
 * so it can grow geometrically. */
static HRESULT ole_lockbytes_private(void** pplkbyt)
{
    *pplkbyt = (void*)0;
    OleMemBuf* mb = (OleMemBuf*)CoTaskMemAlloc(sizeof(OleMemBuf));
    if (!mb)
        return E_OUTOFMEMORY;
    ole_zero(mb, sizeof(*mb));
    mb->refs = 1;
    mb->delete_on_release = 1;
    return ole_lockbytes_wrap(mb, pplkbyt);
}

__declspec(dllexport) HRESULT CreateILockBytesOnHGlobal(void* hglobal, BOOL delete_on_release, void** pplkbyt)
{
    if (!pplkbyt)
        return E_INVALIDARG;
    *pplkbyt = (void*)0;
    OleMemBuf* mb = (OleMemBuf*)0;
    const HRESULT hr = ole_membuf_for_hglobal(hglobal, delete_on_release, &mb);
    if (hr != S_OK)
        return hr;
    return ole_lockbytes_wrap(mb, pplkbyt);
}

__declspec(dllexport) HRESULT GetHGlobalFromILockBytes(void* plkbyt, void** phglobal)
{
    if (!plkbyt || !phglobal)
        return E_INVALIDARG;
    OleLockBytesObj* obj = (OleLockBytesObj*)plkbyt;
    if (obj->lpVtbl != &g_lockbytes_vtbl || !obj->mb->is_hglobal)
        return E_INVALIDARG;
    *phglobal = (void*)obj->mb->data;
    return S_OK;
}

/* ---- Generic IStream (backs both CreateStreamOnHGlobal and CFB streams) ---- */

typedef struct OleStreamObj OleStreamObj;
typedef struct CfbNode CfbNode;
typedef struct CfbDoc CfbDoc;

typedef struct OleStreamVtbl
{
    HRESULT(__stdcall* QueryInterface)(OleStreamObj*, const struct Guid*, void**);
    ULONG(__stdcall* AddRef)(OleStreamObj*);
    ULONG(__stdcall* Release)(OleStreamObj*);
    HRESULT(__stdcall* Read)(OleStreamObj*, void* pv, ULONG cb, ULONG* pcbRead);
    HRESULT(__stdcall* Write)(OleStreamObj*, const void* pv, ULONG cb, ULONG* pcbWritten);
    HRESULT(__stdcall* Seek)(OleStreamObj*, int64_t dlibMove, DWORD dwOrigin, uint64_t* plibNewPosition);
    HRESULT(__stdcall* SetSize)(OleStreamObj*, uint64_t libNewSize);
    HRESULT(__stdcall* CopyTo)(OleStreamObj*, void* pstm, uint64_t cb, uint64_t* pcbRead, uint64_t* pcbWritten);
    HRESULT(__stdcall* Commit)(OleStreamObj*, DWORD grfCommitFlags);
    HRESULT(__stdcall* Revert)(OleStreamObj*);
    HRESULT(__stdcall* LockRegion)(OleStreamObj*, uint64_t libOffset, uint64_t cb, DWORD dwLockType);
    HRESULT(__stdcall* UnlockRegion)(OleStreamObj*, uint64_t libOffset, uint64_t cb, DWORD dwLockType);
    HRESULT(__stdcall* Stat)(OleStreamObj*, DuetStatStg* pstatstg, DWORD grfStatFlag);
    HRESULT(__stdcall* Clone)(OleStreamObj*, void** ppstm);
} OleStreamVtbl;

struct OleStreamObj
{
    const OleStreamVtbl* lpVtbl;
    ULONG refs;
    OleMemBuf* mb;
    CfbDoc* doc; /* non-NULL when backed by a CFB stream node */
    CfbNode* node;
    size_t pos;
};

static const OleStreamVtbl* ole_get_stream_vtbl(void);
static void cfb_doc_addref(CfbDoc* doc);
static void cfb_doc_release(CfbDoc* doc);
static void cfb_doc_mark_dirty(CfbDoc* doc);
static int cfb_doc_is_read_only(const CfbDoc* doc);
static void cfb_node_addref(CfbNode* node);
static void cfb_node_unref(CfbNode* node);
static int cfb_node_is_destroyed(const CfbNode* node);
static const wchar_t16* cfb_node_name(const CfbNode* node);

static HRESULT __stdcall stm_qi(OleStreamObj* self, const struct Guid* riid, void** ppv)
{
    if (!ppv)
        return E_POINTER;
    *ppv = (void*)0;
    if (!self || !riid)
        return E_INVALIDARG;
    if (guid_equal(riid, &kIID_IUnknown) || guid_equal(riid, &kIID_ISequentialStream) ||
        guid_equal(riid, &kIID_IStream))
    {
        ++self->refs;
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG __stdcall stm_addref(OleStreamObj* self)
{
    return ++self->refs;
}

static ULONG __stdcall stm_release(OleStreamObj* self)
{
    if (self->refs > 0)
        --self->refs;
    ULONG r = self->refs;
    if (r == 0)
    {
        cfb_node_unref(self->node);
        if (self->doc)
            cfb_doc_release(self->doc);
        ole_membuf_release(self->mb);
        CoTaskMemFree(self);
    }
    return r;
}

static HRESULT __stdcall stm_read(OleStreamObj* self, void* pv, ULONG cb, ULONG* pcbRead)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    if (pcbRead)
        *pcbRead = 0;
    if (!pv && cb > 0)
        return STG_E_INVALIDPOINTER;
    if (self->pos >= self->mb->size)
        return (cb == 0) ? S_OK : S_FALSE;
    size_t avail = self->mb->size - self->pos;
    size_t take = (cb < avail) ? (size_t)cb : avail;
    if (take > 0)
    {
        ole_copy(pv, self->mb->data + self->pos, take);
        self->pos += take;
    }
    if (pcbRead)
        *pcbRead = (ULONG)take;
    return (take == cb) ? S_OK : S_FALSE;
}

static HRESULT __stdcall stm_write(OleStreamObj* self, const void* pv, ULONG cb, ULONG* pcbWritten)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    if (pcbWritten)
        *pcbWritten = 0;
    if (!pv && cb > 0)
        return STG_E_INVALIDPOINTER;
    if (cfb_doc_is_read_only(self->doc))
        return STG_E_ACCESSDENIED;
    if (self->pos > ((size_t)-1) - (size_t)cb)
        return STG_E_INSUFFICIENTMEMORY;
    const size_t end = self->pos + (size_t)cb;
    if (!ole_membuf_ensure(self->mb, end))
        return STG_E_INSUFFICIENTMEMORY;
    if (cb > 0)
    {
        if (self->pos > self->mb->size)
            ole_zero(self->mb->data + self->mb->size, self->pos - self->mb->size);
        ole_copy(self->mb->data + self->pos, pv, cb);
        self->pos = end;
        if (end > self->mb->size)
            self->mb->size = end;
        if (self->doc)
            cfb_doc_mark_dirty(self->doc);
    }
    if (pcbWritten)
        *pcbWritten = cb;
    return S_OK;
}

static HRESULT __stdcall stm_seek(OleStreamObj* self, int64_t move, DWORD origin, uint64_t* new_pos)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    const int64_t i64_max = (int64_t)((~(uint64_t)0) >> 1);
    int64_t base = 0;
    if (origin == 0u /* STREAM_SEEK_SET */)
        base = 0;
    else if (origin == 1u /* STREAM_SEEK_CUR */)
    {
        if ((uint64_t)self->pos > (uint64_t)i64_max)
            return STG_E_SEEKERROR;
        base = (int64_t)self->pos;
    }
    else if (origin == 2u /* STREAM_SEEK_END */)
    {
        if ((uint64_t)self->mb->size > (uint64_t)i64_max)
            return STG_E_SEEKERROR;
        base = (int64_t)self->mb->size;
    }
    else
        return STG_E_INVALIDPARAMETER;
    if ((move > 0 && base > i64_max - move) || (move < 0 && move < -base))
        return STG_E_SEEKERROR;
    const int64_t target = base + move;
    if (target < 0 || (uint64_t)target > (uint64_t)((size_t)-1))
        return STG_E_SEEKERROR;
    self->pos = (size_t)target;
    if (new_pos)
        *new_pos = (uint64_t)self->pos;
    return S_OK;
}

static HRESULT __stdcall stm_set_size(OleStreamObj* self, uint64_t new_size)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    if (cfb_doc_is_read_only(self->doc))
        return STG_E_ACCESSDENIED;
    if (new_size > (uint64_t)(((size_t)-1) / 2u))
        return STG_E_INSUFFICIENTMEMORY;
    if (new_size > self->mb->cap && !ole_membuf_ensure(self->mb, (size_t)new_size))
        return STG_E_INSUFFICIENTMEMORY;
    if (new_size > self->mb->size)
        ole_zero(self->mb->data + self->mb->size, (size_t)new_size - self->mb->size);
    self->mb->size = (size_t)new_size;
    if (self->doc)
        cfb_doc_mark_dirty(self->doc);
    return S_OK;
}

static HRESULT __stdcall stm_copy_to(OleStreamObj* self, void* pstm, uint64_t cb, uint64_t* pcbRead,
                                     uint64_t* pcbWritten)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    if (pcbRead)
        *pcbRead = 0;
    if (pcbWritten)
        *pcbWritten = 0;
    if (!pstm)
        return STG_E_INVALIDPOINTER;
    OleStreamObj* dst = (OleStreamObj*)pstm;
    uint8_t chunk[512];
    uint64_t tot_r = 0, tot_w = 0;
    while (tot_r < cb)
    {
        ULONG want = (cb - tot_r > sizeof(chunk)) ? (ULONG)sizeof(chunk) : (ULONG)(cb - tot_r);
        ULONG got = 0;
        HRESULT hr = stm_read(self, chunk, want, &got);
        if (got == 0)
            break;
        tot_r += got;
        ULONG put = 0;
        HRESULT whr = dst->lpVtbl->Write(dst, chunk, got, &put);
        tot_w += put;
        if (whr != S_OK)
        {
            if (pcbRead)
                *pcbRead = tot_r;
            if (pcbWritten)
                *pcbWritten = tot_w;
            return whr;
        }
        if (hr != S_OK)
            break;
    }
    if (pcbRead)
        *pcbRead = tot_r;
    if (pcbWritten)
        *pcbWritten = tot_w;
    return S_OK;
}

static HRESULT __stdcall stm_commit(OleStreamObj* self, DWORD flags)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    (void)self;
    (void)flags;
    return S_OK;
}

static HRESULT __stdcall stm_revert(OleStreamObj* self)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    (void)self;
    return S_OK;
}

static HRESULT __stdcall stm_lock(OleStreamObj* self, uint64_t off, uint64_t cb, DWORD t)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    (void)self;
    (void)off;
    (void)cb;
    (void)t;
    return S_OK;
}

static HRESULT __stdcall stm_stat(OleStreamObj* self, DuetStatStg* st, DWORD flags)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    if (!st)
        return STG_E_INVALIDPOINTER;
    ole_zero(st, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize = (uint64_t)self->mb->size;
    if ((flags & STATFLAG_NONAME) == 0u && self->node)
        st->pwcsName = ole_wdup(cfb_node_name(self->node));
    return S_OK;
}

static HRESULT __stdcall stm_clone(OleStreamObj* self, void** ppstm)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    if (!ppstm)
        return STG_E_INVALIDPOINTER;
    *ppstm = (void*)0;
    OleStreamObj* c = (OleStreamObj*)CoTaskMemAlloc(sizeof(OleStreamObj));
    if (!c)
        return E_OUTOFMEMORY;
    c->lpVtbl = ole_get_stream_vtbl();
    c->refs = 1;
    c->mb = self->mb;
    ++c->mb->refs;
    c->doc = self->doc;
    if (c->doc)
        cfb_doc_addref(c->doc);
    c->node = self->node;
    cfb_node_addref(c->node);
    c->pos = self->pos;
    *ppstm = (void*)c;
    return S_OK;
}

static const OleStreamVtbl g_stream_vtbl = {stm_qi,   stm_addref,   stm_release, stm_read,   stm_write,
                                            stm_seek, stm_set_size, stm_copy_to, stm_commit, stm_revert,
                                            stm_lock, stm_lock,     stm_stat,    stm_clone};

static const OleStreamVtbl* ole_get_stream_vtbl(void)
{
    return &g_stream_vtbl;
}

__declspec(dllexport) HRESULT CreateStreamOnHGlobal(void* hglobal, BOOL delete_on_release, void** stream)
{
    if (!stream)
        return E_INVALIDARG;
    *stream = (void*)0;
    OleMemBuf* mb = (OleMemBuf*)0;
    const HRESULT hr = ole_membuf_for_hglobal(hglobal, delete_on_release, &mb);
    if (hr != S_OK)
        return hr;
    OleStreamObj* obj = (OleStreamObj*)CoTaskMemAlloc(sizeof(OleStreamObj));
    if (!obj)
    {
        ole_membuf_release(mb);
        return E_OUTOFMEMORY;
    }
    obj->lpVtbl = &g_stream_vtbl;
    obj->refs = 1;
    obj->mb = mb;
    obj->doc = (CfbDoc*)0;
    obj->node = (CfbNode*)0;
    obj->pos = 0;
    *stream = (void*)obj;
    return S_OK;
}

__declspec(dllexport) HRESULT GetHGlobalFromStream(void* stream, void** hglobal)
{
    if (!stream || !hglobal)
        return E_INVALIDARG;
    OleStreamObj* obj = (OleStreamObj*)stream;
    if (obj->lpVtbl != &g_stream_vtbl || !obj->mb->is_hglobal)
        return E_INVALIDARG;
    *hglobal = (void*)obj->mb->data;
    return S_OK;
}

/* ------------------------------------------------------------------
 * MS-CFB v3 Compound Document Structured Storage
 * ------------------------------------------------------------------ */

#define CFB_SECTOR_SIZE 512u
#define CFB_MINI_SECTOR_SIZE 64u
#define CFB_MINI_CUTOFF 4096u
#define CFB_DIR_ENTRY_SIZE 128u
#define CFB_ENDOFCHAIN 0xFFFFFFFEu
#define CFB_FREESECT 0xFFFFFFFFu
#define CFB_FATSECT 0xFFFFFFFDu
#define CFB_NOSTREAM 0xFFFFFFFFu

static const uint8_t k_cfb_sig[8] = {0xD0u, 0xCFu, 0x11u, 0xE0u, 0xA1u, 0xB1u, 0x1Au, 0xE1u};

struct CfbNode
{
    wchar_t16 name[32];
    uint8_t obj_type; /* 5=root, 1=storage, 2=stream */
    struct Guid clsid;
    DWORD state_bits;
    CfbNode* parent;
    CfbNode* first_child;
    CfbNode* next_sibling;
    OleMemBuf* stream_buf; /* non-NULL for streams */
    uint32_t dir_id;
    uint32_t start_sect;
    ULONG refs;    /* the tree plus every open storage / stream / enumerator */
    int destroyed; /* unlinked from the tree: open objects answer STG_E_REVERTED */
};

struct CfbDoc
{
    ULONG refs;
    CfbNode* root;
    OleLockBytesObj* lock_bytes;
    char file_path[256];
    int has_file_path;
    int dirty;
    int read_only;  /* opened STGM_READ: nothing changes, nothing is written */
    int transacted; /* STGM_TRANSACTED: only Commit writes */
    /* A transacted create over an existing image: lock_bytes still holds the old one. */
    int replace_pending;
};

static const wchar_t16* cfb_node_name(const CfbNode* node)
{
    return node ? node->name : (const wchar_t16*)0;
}

static void cfb_node_addref(CfbNode* node)
{
    if (node)
        ++node->refs;
}

static void cfb_node_unref(CfbNode* node)
{
    if (!node || --node->refs != 0u)
        return;
    if (node->stream_buf)
        ole_membuf_release(node->stream_buf);
    CoTaskMemFree(node);
}

static int cfb_node_is_destroyed(const CfbNode* node)
{
    return node && node->destroyed;
}

/* Take a subtree out of the document and drop the tree's references. The memory of
 * a node goes with its last open object. */
static void cfb_node_destroy_tree(CfbNode* n)
{
    if (!n)
        return;
    CfbNode* ch = n->first_child;
    while (ch)
    {
        CfbNode* next = ch->next_sibling;
        cfb_node_destroy_tree(ch);
        ch = next;
    }
    n->first_child = (CfbNode*)0;
    n->next_sibling = (CfbNode*)0;
    n->parent = (CfbNode*)0;
    n->destroyed = 1;
    cfb_node_unref(n);
}

static CfbNode* cfb_node_create(const wchar_t16* name, uint8_t obj_type, CfbNode* parent)
{
    CfbNode* n = (CfbNode*)CoTaskMemAlloc(sizeof(CfbNode));
    if (!n)
        return (CfbNode*)0;
    ole_zero(n, sizeof(*n));
    n->obj_type = obj_type;
    n->refs = 1;
    n->parent = parent;
    n->start_sect = CFB_ENDOFCHAIN;
    size_t len = ole_wlen(name);
    if (len > 31u)
        len = 31u;
    for (size_t i = 0; i < len; ++i)
        n->name[i] = name[i];
    n->name[len] = 0;
    if (obj_type == 2u)
    {
        n->stream_buf = (OleMemBuf*)CoTaskMemAlloc(sizeof(OleMemBuf));
        if (!n->stream_buf)
        {
            CoTaskMemFree(n);
            return (CfbNode*)0;
        }
        ole_zero(n->stream_buf, sizeof(OleMemBuf));
        n->stream_buf->refs = 1;
        n->stream_buf->delete_on_release = 1;
    }
    if (parent)
    {
        n->next_sibling = parent->first_child;
        parent->first_child = n;
    }
    return n;
}

static CfbNode* cfb_find_child(CfbNode* parent, const wchar_t16* name)
{
    if (!parent || !name)
        return (CfbNode*)0;
    for (CfbNode* ch = parent->first_child; ch; ch = ch->next_sibling)
    {
        if (ole_wicmp(ch->name, name) == 0)
            return ch;
    }
    return (CfbNode*)0;
}

static void cfb_doc_addref(CfbDoc* doc)
{
    if (doc)
        ++doc->refs;
}

static void cfb_doc_mark_dirty(CfbDoc* doc)
{
    if (doc)
        doc->dirty = 1;
}

static int cfb_doc_is_read_only(const CfbDoc* doc)
{
    return doc && doc->read_only;
}

static void cfb_doc_set_mode(CfbDoc* doc, DWORD mode)
{
    doc->read_only = (mode & STGM_ACCESS_MASK) == 0u;
    doc->transacted = (mode & STGM_TRANSACTED) != 0u;
}

static HRESULT cfb_serialize_doc(CfbDoc* doc);

static void cfb_doc_release(CfbDoc* doc)
{
    if (!doc)
        return;
    if (doc->refs > 0)
        --doc->refs;
    if (doc->refs == 0)
    {
        /* Transacted changes that were never committed are dropped here. */
        if (doc->dirty && !doc->read_only && !doc->transacted && (doc->lock_bytes || doc->has_file_path))
            (void)cfb_serialize_doc(doc);
        if (doc->lock_bytes)
            doc->lock_bytes->lpVtbl->Release(doc->lock_bytes);
        cfb_node_destroy_tree(doc->root);
        CoTaskMemFree(doc);
    }
}

static uint32_t g_ole_tmp_seq = 1u;

static int cfb_count_nodes(CfbNode* n, uint32_t* count)
{
    if (!n)
        return 1;
    if (*count >= 65536u)
        return 0;
    n->dir_id = CFB_NOSTREAM;
    ++(*count);
    for (CfbNode* ch = n->first_child; ch; ch = ch->next_sibling)
    {
        if (!cfb_count_nodes(ch, count))
            return 0;
    }
    return 1;
}

static void cfb_collect_nodes(CfbNode* n, CfbNode** list, uint32_t* count, uint32_t cap)
{
    if (!n || *count >= cap)
        return;
    n->dir_id = *count;
    list[(*count)++] = n;
    for (CfbNode* ch = n->first_child; ch; ch = ch->next_sibling)
        cfb_collect_nodes(ch, list, count, cap);
}

static int ole_file_write_all(long long fd, const uint8_t* img, size_t total_bytes)
{
    size_t off = 0;
    while (off < total_bytes)
    {
        const size_t chunk = (total_bytes - off > 4096u) ? 4096u : (total_bytes - off);
        long long w = ole_sys_file_write(fd, img + off, chunk);
        if (w <= 0)
            return 0;
        off += (size_t)w;
    }
    return 1;
}

static HRESULT ole_persist_file_atomic(const char* file_path, const uint8_t* img, size_t total_bytes)
{
    size_t plen = 0;
    while (file_path[plen] != '\0')
        ++plen;
    if (plen == 0u)
        return STG_E_INVALIDNAME;

    /* Stage to a sibling temporary file, then SYS_FILE_RENAME over the target (the rename
     * replaces an existing file), so the old file survives a failed create or write. Callers
     * decide whether replacing is allowed. */
    if (plen + 16u < 256u)
    {
        static const char kHex[] = "0123456789abcdef";
        char tmp_path[256];
        for (size_t i = 0; i < plen; ++i)
            tmp_path[i] = file_path[i];
        const uint32_t seq = g_ole_tmp_seq++;
        tmp_path[plen + 0u] = '.';
        tmp_path[plen + 1u] = 't';
        tmp_path[plen + 2u] = 'm';
        tmp_path[plen + 3u] = 'p';
        tmp_path[plen + 4u] = '.';
        for (int b = 0; b < 8; ++b)
            tmp_path[plen + 5u + (size_t)b] = kHex[(seq >> ((7 - b) * 4)) & 0xFu];
        tmp_path[plen + 13u] = '\0';

        (void)ole_sys_file_unlink(tmp_path);
        long long fd = ole_sys_file_create(tmp_path);
        if (fd < 0)
            return STG_E_WRITEFAULT;
        const int wrote_ok = ole_file_write_all(fd, img, total_bytes);
        ole_sys_file_close(fd);
        if (!wrote_ok)
        {
            (void)ole_sys_file_unlink(tmp_path);
            return STG_E_WRITEFAULT;
        }
        if (ole_sys_file_rename(tmp_path, file_path) != 0)
        {
            (void)ole_sys_file_unlink(tmp_path);
            return STG_E_WRITEFAULT;
        }
        return S_OK;
    }

    /* Fallback when file_path is too close to the 255-byte kernel cap for a
     * sibling temp suffix: create new or open+truncate in place, checking every step. */
    long long fd = ole_sys_file_create(file_path);
    if (fd < 0)
    {
        fd = ole_sys_file_open(file_path);
        if (fd < 0)
            return STG_E_WRITEFAULT;
        if (ole_sys_file_truncate(fd, 0) != 0)
        {
            ole_sys_file_close(fd);
            return STG_E_WRITEFAULT;
        }
    }
    const int wrote_ok = ole_file_write_all(fd, img, total_bytes);
    ole_sys_file_close(fd);
    return wrote_ok ? S_OK : STG_E_WRITEFAULT;
}

/* Build a balanced binary search tree over sorted sibling nodes and emit left/right links. */
static uint32_t cfb_build_bst(CfbNode** arr, int lo, int hi, uint8_t* dir_bytes)
{
    if (lo > hi)
        return CFB_NOSTREAM;
    const int mid = lo + (hi - lo) / 2;
    const uint32_t id = arr[mid]->dir_id;
    const uint32_t left = cfb_build_bst(arr, lo, mid - 1, dir_bytes);
    const uint32_t right = cfb_build_bst(arr, mid + 1, hi, dir_bytes);
    uint8_t* ent = dir_bytes + (size_t)id * CFB_DIR_ENTRY_SIZE;
    ole_wr32(ent + 68u, left);
    ole_wr32(ent + 72u, right);
    return id;
}

static HRESULT cfb_serialize_doc(CfbDoc* doc)
{
    if (!doc || !doc->root)
        return E_INVALIDARG;

    /* Count exact tree size dynamically (heap-allocated so stack stays < 4 KiB
     * without __chkstk and storages > 256 nodes are never silently truncated). */
    uint32_t node_cap = 0;
    if (!cfb_count_nodes(doc->root, &node_cap) || node_cap == 0u)
        return STG_E_INSUFFICIENTMEMORY;

    CfbNode** nodes = (CfbNode**)CoTaskMemAlloc((size_t)node_cap * sizeof(CfbNode*));
    CfbNode** kids = (CfbNode**)CoTaskMemAlloc((size_t)node_cap * sizeof(CfbNode*));
    if (!nodes || !kids)
    {
        CoTaskMemFree(nodes);
        CoTaskMemFree(kids);
        return E_OUTOFMEMORY;
    }
    uint32_t node_count = 0;
    cfb_collect_nodes(doc->root, nodes, &node_count, node_cap);
    if (node_count != node_cap)
    {
        CoTaskMemFree(nodes);
        CoTaskMemFree(kids);
        return E_FAIL;
    }

    /* 1. Build mini-stream & mini-FAT for streams < CFB_MINI_CUTOFF (4096 B). */
    uint32_t total_mini_sectors = 0;
    for (uint32_t i = 1; i < node_count; ++i)
    {
        if (nodes[i]->obj_type == 2u && nodes[i]->stream_buf && nodes[i]->stream_buf->size > 0 &&
            nodes[i]->stream_buf->size < CFB_MINI_CUTOFF)
        {
            total_mini_sectors +=
                (uint32_t)((nodes[i]->stream_buf->size + CFB_MINI_SECTOR_SIZE - 1u) / CFB_MINI_SECTOR_SIZE);
        }
    }

    const size_t mini_stream_bytes = (size_t)total_mini_sectors * CFB_MINI_SECTOR_SIZE;
    uint8_t* mini_stream = mini_stream_bytes ? (uint8_t*)CoTaskMemAlloc(mini_stream_bytes) : (uint8_t*)0;
    const uint32_t minifat_sectors = total_mini_sectors ? ((total_mini_sectors + 127u) / 128u) : 0u;
    uint32_t* minifat =
        minifat_sectors ? (uint32_t*)CoTaskMemAlloc((size_t)minifat_sectors * CFB_SECTOR_SIZE) : (uint32_t*)0;
    if ((mini_stream_bytes && !mini_stream) || (minifat_sectors && !minifat))
    {
        CoTaskMemFree(nodes);
        CoTaskMemFree(kids);
        CoTaskMemFree(mini_stream);
        CoTaskMemFree(minifat);
        return E_OUTOFMEMORY;
    }
    if (mini_stream)
        ole_zero(mini_stream, mini_stream_bytes);
    if (minifat)
    {
        for (uint32_t k = 0; k < minifat_sectors * 128u; ++k)
            minifat[k] = CFB_FREESECT;
    }

    uint32_t cur_mini = 0;
    for (uint32_t i = 1; i < node_count; ++i)
    {
        if (nodes[i]->obj_type == 2u && nodes[i]->stream_buf && nodes[i]->stream_buf->size > 0 &&
            nodes[i]->stream_buf->size < CFB_MINI_CUTOFF)
        {
            const uint32_t nsec =
                (uint32_t)((nodes[i]->stream_buf->size + CFB_MINI_SECTOR_SIZE - 1u) / CFB_MINI_SECTOR_SIZE);
            nodes[i]->start_sect = cur_mini;
            ole_copy(mini_stream + (size_t)cur_mini * CFB_MINI_SECTOR_SIZE, nodes[i]->stream_buf->data,
                     nodes[i]->stream_buf->size);
            for (uint32_t s = 0; s < nsec; ++s)
                minifat[cur_mini + s] = (s + 1u < nsec) ? (cur_mini + s + 1u) : CFB_ENDOFCHAIN;
            cur_mini += nsec;
        }
        else if (nodes[i]->obj_type == 2u)
        {
            nodes[i]->start_sect = CFB_ENDOFCHAIN;
        }
    }

    /* 2. Compute total regular 512-byte sectors needed:
     *    mini-stream sectors + mini-FAT sectors + large stream sectors + dir sectors + FAT sectors. */
    const uint32_t mini_reg_sectors = (uint32_t)((mini_stream_bytes + CFB_SECTOR_SIZE - 1u) / CFB_SECTOR_SIZE);
    uint32_t large_reg_sectors = 0;
    for (uint32_t i = 1; i < node_count; ++i)
    {
        if (nodes[i]->obj_type == 2u && nodes[i]->stream_buf && nodes[i]->stream_buf->size >= CFB_MINI_CUTOFF)
            large_reg_sectors += (uint32_t)((nodes[i]->stream_buf->size + CFB_SECTOR_SIZE - 1u) / CFB_SECTOR_SIZE);
    }
    const uint32_t dir_sectors = (node_count + 3u) / 4u;
    const uint32_t non_fat_sectors = mini_reg_sectors + minifat_sectors + large_reg_sectors + dir_sectors;
    uint32_t fat_sectors = 1u;
    while (non_fat_sectors + fat_sectors > fat_sectors * 128u)
        ++fat_sectors;
    if (fat_sectors > 109u)
    {
        CoTaskMemFree(nodes);
        CoTaskMemFree(kids);
        CoTaskMemFree(mini_stream);
        CoTaskMemFree(minifat);
        return STG_E_INSUFFICIENTMEMORY;
    }

    const uint32_t total_sectors = non_fat_sectors + fat_sectors;
    const size_t total_bytes = (size_t)(1u + total_sectors) * CFB_SECTOR_SIZE;
    uint8_t* img = (uint8_t*)CoTaskMemAlloc(total_bytes);
    if (!img)
    {
        CoTaskMemFree(nodes);
        CoTaskMemFree(kids);
        CoTaskMemFree(mini_stream);
        CoTaskMemFree(minifat);
        return E_OUTOFMEMORY;
    }
    ole_zero(img, total_bytes);

    const uint32_t fat_cap = fat_sectors * 128u;
    uint32_t* fat_table = (uint32_t*)CoTaskMemAlloc((size_t)fat_cap * sizeof(uint32_t));
    if (!fat_table)
    {
        CoTaskMemFree(nodes);
        CoTaskMemFree(kids);
        CoTaskMemFree(mini_stream);
        CoTaskMemFree(minifat);
        CoTaskMemFree(img);
        return E_OUTOFMEMORY;
    }
    for (uint32_t i = 0; i < fat_cap; ++i)
        fat_table[i] = CFB_FREESECT;

    uint32_t cur_sec = 0;
    /* Place mini-stream (Root Entry's stream). */
    const uint32_t root_start = mini_reg_sectors ? cur_sec : CFB_ENDOFCHAIN;
    if (mini_reg_sectors > 0)
    {
        ole_copy(img + (size_t)(1u + cur_sec) * CFB_SECTOR_SIZE, mini_stream, mini_stream_bytes);
        for (uint32_t s = 0; s < mini_reg_sectors; ++s)
            fat_table[cur_sec + s] = (s + 1u < mini_reg_sectors) ? (cur_sec + s + 1u) : CFB_ENDOFCHAIN;
        cur_sec += mini_reg_sectors;
    }
    doc->root->start_sect = root_start;

    /* Place mini-FAT. */
    const uint32_t minifat_start = minifat_sectors ? cur_sec : CFB_ENDOFCHAIN;
    if (minifat_sectors > 0)
    {
        for (uint32_t k = 0; k < minifat_sectors * 128u; ++k)
            ole_wr32(img + (size_t)(1u + cur_sec) * CFB_SECTOR_SIZE + (size_t)k * 4u, minifat[k]);
        for (uint32_t s = 0; s < minifat_sectors; ++s)
            fat_table[cur_sec + s] = (s + 1u < minifat_sectors) ? (cur_sec + s + 1u) : CFB_ENDOFCHAIN;
        cur_sec += minifat_sectors;
    }

    /* Place large streams (>= 4096 B). */
    for (uint32_t i = 1; i < node_count; ++i)
    {
        if (nodes[i]->obj_type == 2u && nodes[i]->stream_buf && nodes[i]->stream_buf->size >= CFB_MINI_CUTOFF)
        {
            const uint32_t nsec = (uint32_t)((nodes[i]->stream_buf->size + CFB_SECTOR_SIZE - 1u) / CFB_SECTOR_SIZE);
            nodes[i]->start_sect = cur_sec;
            ole_copy(img + (size_t)(1u + cur_sec) * CFB_SECTOR_SIZE, nodes[i]->stream_buf->data,
                     nodes[i]->stream_buf->size);
            for (uint32_t s = 0; s < nsec; ++s)
                fat_table[cur_sec + s] = (s + 1u < nsec) ? (cur_sec + s + 1u) : CFB_ENDOFCHAIN;
            cur_sec += nsec;
        }
    }

    /* Place directory sectors. */
    const uint32_t dir_start = cur_sec;
    uint8_t* dir_bytes = img + (size_t)(1u + dir_start) * CFB_SECTOR_SIZE;
    for (uint32_t s = 0; s < dir_sectors; ++s)
        fat_table[cur_sec + s] = (s + 1u < dir_sectors) ? (cur_sec + s + 1u) : CFB_ENDOFCHAIN;
    cur_sec += dir_sectors;

    /* Initialize all directory entry slots with NOSTREAM sibling/child IDs. */
    for (uint32_t i = 0; i < dir_sectors * 4u; ++i)
    {
        uint8_t* ent = dir_bytes + (size_t)i * CFB_DIR_ENTRY_SIZE;
        ole_wr32(ent + 68u, CFB_NOSTREAM);
        ole_wr32(ent + 72u, CFB_NOSTREAM);
        ole_wr32(ent + 76u, CFB_NOSTREAM);
    }

    /* Populate directory entries & balanced child BSTs. */
    for (uint32_t i = 0; i < node_count; ++i)
    {
        CfbNode* n = nodes[i];
        uint8_t* ent = dir_bytes + (size_t)i * CFB_DIR_ENTRY_SIZE;
        const size_t nlen = ole_wlen(n->name);
        for (size_t k = 0; k < nlen && k < 31u; ++k)
            ole_wr16(ent + k * 2u, n->name[k]);
        ole_wr16(ent + 64u, (uint16_t)((nlen + 1u) * 2u));
        ent[66u] = n->obj_type;
        ent[67u] = 1u; /* Black */
        ole_copy(ent + 80u, &n->clsid, 16u);
        ole_wr32(ent + 96u, n->state_bits);
        ole_wr32(ent + 116u, n->start_sect);
        const uint32_t sz = (n->obj_type == 5u)
                                ? (uint32_t)mini_stream_bytes
                                : ((n->obj_type == 2u && n->stream_buf) ? (uint32_t)n->stream_buf->size : 0u);
        ole_wr32(ent + 120u, sz);

        if (n->obj_type == 5u || n->obj_type == 1u)
        {
            uint32_t kc = 0;
            for (CfbNode* ch = n->first_child; ch && kc < node_cap; ch = ch->next_sibling)
                kids[kc++] = ch;
            /* Insertion sort by MS-CFB name order. */
            for (uint32_t a = 1; a < kc; ++a)
            {
                CfbNode* key = kids[a];
                uint32_t b = a;
                while (b > 0 && cfb_name_cmp(kids[b - 1u]->name, key->name) > 0)
                {
                    kids[b] = kids[b - 1u];
                    --b;
                }
                kids[b] = key;
            }
            const uint32_t child_root = kc ? cfb_build_bst(kids, 0, (int)kc - 1, dir_bytes) : CFB_NOSTREAM;
            ole_wr32(ent + 76u, child_root);
        }
    }

    /* Place FAT sectors & mark FATSECT. */
    const uint32_t fat_start = cur_sec;
    for (uint32_t s = 0; s < fat_sectors; ++s)
        fat_table[fat_start + s] = CFB_FATSECT;
    for (uint32_t k = 0; k < fat_cap; ++k)
        ole_wr32(img + (size_t)(1u + fat_start) * CFB_SECTOR_SIZE + (size_t)k * 4u, fat_table[k]);

    /* Emit 512-byte MS-CFB v3 Header. */
    ole_copy(img, k_cfb_sig, 8u);
    ole_wr16(img + 24u, 0x003Eu); /* MinorVersion */
    ole_wr16(img + 26u, 0x0003u); /* MajorVersion = 3 */
    ole_wr16(img + 28u, 0xFFFEu); /* ByteOrder = LE */
    ole_wr16(img + 30u, 9u);      /* SectorShift = 512 */
    ole_wr16(img + 32u, 6u);      /* MiniSectorShift = 64 */
    ole_wr32(img + 44u, fat_sectors);
    ole_wr32(img + 48u, dir_start);
    ole_wr32(img + 56u, CFB_MINI_CUTOFF);
    ole_wr32(img + 60u, minifat_start);
    ole_wr32(img + 64u, minifat_sectors);
    ole_wr32(img + 68u, CFB_ENDOFCHAIN); /* FirstDifatSector */
    ole_wr32(img + 72u, 0u);             /* NumDifatSectors */
    for (uint32_t i = 0; i < 109u; ++i)
        ole_wr32(img + 76u + (size_t)i * 4u, (i < fat_sectors) ? (fat_start + i) : CFB_FREESECT);

    HRESULT hr = S_OK;
    if (doc->has_file_path)
    {
        /* lock_bytes is then our private copy of the committed file, which Revert reloads:
         * it changes only once the file did. Growing it first means the copy cannot fail. */
        if (doc->lock_bytes && !ole_membuf_ensure(doc->lock_bytes->mb, total_bytes))
            hr = STG_E_INSUFFICIENTMEMORY;
        if (hr == S_OK)
            hr = ole_persist_file_atomic(doc->file_path, img, total_bytes);
    }
    if (hr == S_OK && doc->lock_bytes)
    {
        ULONG written = 0;
        hr = doc->lock_bytes->lpVtbl->SetSize(doc->lock_bytes, (uint64_t)total_bytes);
        if (hr == S_OK)
            hr = doc->lock_bytes->lpVtbl->WriteAt(doc->lock_bytes, 0u, img, (ULONG)total_bytes, &written);
        if (hr == S_OK)
            hr = doc->lock_bytes->lpVtbl->Flush(doc->lock_bytes);
    }

    CoTaskMemFree(nodes);
    CoTaskMemFree(kids);
    CoTaskMemFree(fat_table);
    CoTaskMemFree(mini_stream);
    CoTaskMemFree(minifat);
    CoTaskMemFree(img);
    if (hr == S_OK)
    {
        doc->dirty = 0;
        doc->replace_pending = 0;
    }
    return hr;
}

typedef struct CfbLoadCtx
{
    const uint8_t* img;
    size_t img_size;
    const uint32_t* fat;
    uint32_t fat_len;
    const uint8_t* dir_bytes;
    uint32_t dir_count;
    const uint8_t* mini_stream;
    size_t mini_stream_size;
    const uint32_t* minifat;
    uint32_t minifat_len;
    uint8_t* visited;
} CfbLoadCtx;

static int cfb_load_chain(const CfbLoadCtx* ctx, uint32_t start, size_t want_bytes, int is_mini, uint8_t* dst)
{
    const size_t sec_sz = is_mini ? CFB_MINI_SECTOR_SIZE : CFB_SECTOR_SIZE;
    const uint32_t* tbl = is_mini ? ctx->minifat : ctx->fat;
    const uint32_t tbl_len = is_mini ? ctx->minifat_len : ctx->fat_len;
    if (want_bytes > 0u && (!tbl || tbl_len == 0u))
        return 0;
    uint32_t cur = start;
    uint32_t slow = start;
    size_t done = 0;
    uint32_t guard = 0;
    while (done < want_bytes && cur != CFB_ENDOFCHAIN && cur != CFB_FREESECT && guard < tbl_len)
    {
        if (cur >= tbl_len || cur >= 0xFFFFFFFAu)
            return 0;
        const uint8_t* src = (const uint8_t*)0;
        if (is_mini)
        {
            const size_t off = (size_t)cur * CFB_MINI_SECTOR_SIZE;
            if (off > ctx->mini_stream_size || ctx->mini_stream_size - off < CFB_MINI_SECTOR_SIZE)
                return 0;
            src = ctx->mini_stream + off;
        }
        else
        {
            const size_t off = ((size_t)cur + 1u) * CFB_SECTOR_SIZE;
            if (off > ctx->img_size || ctx->img_size - off < CFB_SECTOR_SIZE)
                return 0;
            src = ctx->img + off;
        }
        const size_t take = (want_bytes - done < sec_sz) ? (want_bytes - done) : sec_sz;
        ole_copy(dst + done, src, take);
        done += take;
        cur = tbl[cur];
        ++guard;
        if ((guard & 1u) == 0u)
            slow = tbl[slow];
        if (cur == slow)
            return 0;
    }
    if (done != want_bytes)
        return 0;
    if (want_bytes > 0u && cur != CFB_ENDOFCHAIN)
        return 0;
    return 1;
}

static HRESULT cfb_load_tree_rec(const CfbLoadCtx* ctx, uint32_t id, CfbNode* parent, int depth)
{
    if (id == CFB_NOSTREAM)
        return S_OK;
    if (id >= ctx->dir_count || depth > 64)
        return STG_E_INVALIDHEADER;
    if (ctx->visited)
    {
        if (ctx->visited[id])
            return STG_E_INVALIDHEADER;
        ctx->visited[id] = 1u;
    }
    const uint8_t* ent = ctx->dir_bytes + (size_t)id * CFB_DIR_ENTRY_SIZE;
    const uint8_t otype = ent[66u];
    const uint32_t left = ole_rd32(ent + 68u);
    const uint32_t right = ole_rd32(ent + 72u);
    const uint32_t child = ole_rd32(ent + 76u);

    HRESULT hr = cfb_load_tree_rec(ctx, left, parent, depth + 1);
    if (hr != S_OK)
        return hr;

    if (otype == 1u || otype == 2u)
    {
        wchar_t16 wname[32];
        const uint16_t cb = ole_rd16(ent + 64u);
        size_t chars = (cb >= 2u) ? (size_t)(cb / 2u - 1u) : 0u;
        if (chars > 31u)
            chars = 31u;
        for (size_t i = 0; i < chars; ++i)
            wname[i] = ole_rd16(ent + i * 2u);
        wname[chars] = 0;

        CfbNode* n = cfb_node_create(wname, otype, parent);
        if (!n)
            return E_OUTOFMEMORY;
        ole_copy(&n->clsid, ent + 80u, 16u);
        n->state_bits = ole_rd32(ent + 96u);
        if (otype == 2u && n->stream_buf)
        {
            const uint32_t start = ole_rd32(ent + 116u);
            const uint32_t sz = ole_rd32(ent + 120u);
            if (sz > 0u)
            {
                const int use_mini = (sz < CFB_MINI_CUTOFF);
                if (use_mini && ctx->mini_stream == (const uint8_t*)0)
                    return STG_E_INVALIDHEADER;
                const size_t max_sz = use_mini ? ctx->mini_stream_size : ctx->img_size;
                if ((size_t)sz > max_sz)
                    return STG_E_INVALIDHEADER;
                if (!ole_membuf_ensure(n->stream_buf, sz))
                    return E_OUTOFMEMORY;
                if (!cfb_load_chain(ctx, start, sz, use_mini, n->stream_buf->data))
                    return STG_E_INVALIDHEADER;
                n->stream_buf->size = sz;
            }
        }
        else if (otype == 1u)
        {
            hr = cfb_load_tree_rec(ctx, child, n, depth + 1);
            if (hr != S_OK)
                return hr;
        }
    }

    return cfb_load_tree_rec(ctx, right, parent, depth + 1);
}

static HRESULT cfb_deserialize_bytes(const uint8_t* img, size_t img_size, CfbDoc* doc)
{
    if (!img || img_size < CFB_SECTOR_SIZE)
        return STG_E_INVALIDHEADER;
    for (int i = 0; i < 8; ++i)
    {
        if (img[i] != k_cfb_sig[i])
            return STG_E_INVALIDHEADER;
    }
    if (ole_rd16(img + 26u) != 3u || ole_rd16(img + 30u) != 9u)
        return STG_E_INVALIDHEADER;

    const uint32_t fat_sectors = ole_rd32(img + 44u);
    const uint32_t dir_start = ole_rd32(img + 48u);
    const uint32_t minifat_start = ole_rd32(img + 60u);
    const uint32_t minifat_sectors = ole_rd32(img + 64u);
    if (fat_sectors == 0u || fat_sectors > 109u)
        return STG_E_INVALIDHEADER;

    const uint32_t fat_len = fat_sectors * 128u;
    uint32_t* fat = (uint32_t*)CoTaskMemAlloc((size_t)fat_len * sizeof(uint32_t));
    if (!fat)
        return E_OUTOFMEMORY;
    for (uint32_t s = 0; s < fat_sectors; ++s)
    {
        const uint32_t fsec = ole_rd32(img + 76u + (size_t)s * 4u);
        if (fsec >= 0xFFFFFFFAu)
        {
            CoTaskMemFree(fat);
            return STG_E_INVALIDHEADER;
        }
        const size_t off = ((size_t)fsec + 1u) * CFB_SECTOR_SIZE;
        if (off > img_size || img_size - off < CFB_SECTOR_SIZE)
        {
            CoTaskMemFree(fat);
            return STG_E_INVALIDHEADER;
        }
        for (uint32_t k = 0; k < 128u; ++k)
            fat[s * 128u + k] = ole_rd32(img + off + (size_t)k * 4u);
    }

    /* Count directory sectors (bounded by FAT capacity, never truncating a
     * valid directory chain or accepting a cyclic one). */
    uint32_t dcnt = 0;
    uint32_t cur = dir_start;
    while (cur != CFB_ENDOFCHAIN && cur != CFB_FREESECT && dcnt < fat_len)
    {
        if (cur >= fat_len)
        {
            CoTaskMemFree(fat);
            return STG_E_INVALIDHEADER;
        }
        ++dcnt;
        cur = fat[cur];
    }
    if (dcnt == 0u || cur != CFB_ENDOFCHAIN)
    {
        CoTaskMemFree(fat);
        return STG_E_INVALIDHEADER;
    }

    uint8_t* dir_bytes = (uint8_t*)CoTaskMemAlloc((size_t)dcnt * CFB_SECTOR_SIZE);
    if (!dir_bytes)
    {
        CoTaskMemFree(fat);
        return E_OUTOFMEMORY;
    }

    CfbLoadCtx ctx;
    ole_zero(&ctx, sizeof(ctx));
    ctx.img = img;
    ctx.img_size = img_size;
    ctx.fat = fat;
    ctx.fat_len = fat_len;
    ctx.dir_bytes = dir_bytes;
    ctx.dir_count = dcnt * 4u;

    if (!cfb_load_chain(&ctx, dir_start, (size_t)dcnt * CFB_SECTOR_SIZE, 0, dir_bytes))
    {
        CoTaskMemFree(dir_bytes);
        CoTaskMemFree(fat);
        return STG_E_INVALIDHEADER;
    }

    /* Root entry (index 0). */
    const uint32_t root_mini_start = ole_rd32(dir_bytes + 116u);
    const uint32_t root_mini_size = ole_rd32(dir_bytes + 120u);
    const uint32_t root_child = ole_rd32(dir_bytes + 76u);

    uint32_t* minifat = (uint32_t*)0;
    uint8_t* mini_stream = (uint8_t*)0;
    if (minifat_sectors > 0u && minifat_start != CFB_ENDOFCHAIN && root_mini_size > 0u &&
        root_mini_start != CFB_ENDOFCHAIN)
    {
        if (minifat_sectors > fat_len || (size_t)minifat_sectors * CFB_SECTOR_SIZE > img_size ||
            (size_t)root_mini_size > img_size)
        {
            CoTaskMemFree(dir_bytes);
            CoTaskMemFree(fat);
            return STG_E_INVALIDHEADER;
        }
        const uint32_t mf_len = minifat_sectors * 128u;
        minifat = (uint32_t*)CoTaskMemAlloc((size_t)mf_len * sizeof(uint32_t));
        mini_stream = (uint8_t*)CoTaskMemAlloc(root_mini_size);
        uint8_t* mf_raw = (uint8_t*)CoTaskMemAlloc((size_t)minifat_sectors * CFB_SECTOR_SIZE);
        if (!minifat || !mini_stream || !mf_raw)
        {
            CoTaskMemFree(mf_raw);
            CoTaskMemFree(mini_stream);
            CoTaskMemFree(minifat);
            CoTaskMemFree(dir_bytes);
            CoTaskMemFree(fat);
            return E_OUTOFMEMORY;
        }
        if (!cfb_load_chain(&ctx, minifat_start, (size_t)minifat_sectors * CFB_SECTOR_SIZE, 0, mf_raw) ||
            !cfb_load_chain(&ctx, root_mini_start, root_mini_size, 0, mini_stream))
        {
            CoTaskMemFree(mf_raw);
            CoTaskMemFree(mini_stream);
            CoTaskMemFree(minifat);
            CoTaskMemFree(dir_bytes);
            CoTaskMemFree(fat);
            return STG_E_INVALIDHEADER;
        }
        for (uint32_t k = 0; k < mf_len; ++k)
            minifat[k] = ole_rd32(mf_raw + (size_t)k * 4u);
        ctx.minifat = minifat;
        ctx.minifat_len = mf_len;
        ctx.mini_stream = mini_stream;
        ctx.mini_stream_size = root_mini_size;
        CoTaskMemFree(mf_raw);
    }

    uint8_t* visited = (uint8_t*)CoTaskMemAlloc(ctx.dir_count);
    if (!visited)
    {
        CoTaskMemFree(mini_stream);
        CoTaskMemFree(minifat);
        CoTaskMemFree(dir_bytes);
        CoTaskMemFree(fat);
        return E_OUTOFMEMORY;
    }
    ole_zero(visited, ctx.dir_count);
    ctx.visited = visited;

    ole_copy(&doc->root->clsid, dir_bytes + 80u, 16u);
    doc->root->state_bits = ole_rd32(dir_bytes + 96u);
    const HRESULT tree_hr = cfb_load_tree_rec(&ctx, root_child, doc->root, 0);

    CoTaskMemFree(visited);
    CoTaskMemFree(mini_stream);
    CoTaskMemFree(minifat);
    CoTaskMemFree(dir_bytes);
    CoTaskMemFree(fat);
    return tree_hr;
}

/* ---- IEnumSTATSTG ---- */

typedef struct OleEnumStatStgObj OleEnumStatStgObj;

typedef struct OleEnumStatStgVtbl
{
    HRESULT(__stdcall* QueryInterface)(OleEnumStatStgObj*, const struct Guid*, void**);
    ULONG(__stdcall* AddRef)(OleEnumStatStgObj*);
    ULONG(__stdcall* Release)(OleEnumStatStgObj*);
    HRESULT(__stdcall* Next)(OleEnumStatStgObj*, ULONG celt, DuetStatStg* rgelt, ULONG* pceltFetched);
    HRESULT(__stdcall* Skip)(OleEnumStatStgObj*, ULONG celt);
    HRESULT(__stdcall* Reset)(OleEnumStatStgObj*);
    HRESULT(__stdcall* Clone)(OleEnumStatStgObj*, void** ppenum);
} OleEnumStatStgVtbl;

struct OleEnumStatStgObj
{
    const OleEnumStatStgVtbl* lpVtbl;
    ULONG refs;
    CfbDoc* doc;
    CfbNode* parent;
    ULONG index;
};

static const OleEnumStatStgVtbl* ole_get_enum_vtbl(void);

static HRESULT __stdcall enum_qi(OleEnumStatStgObj* self, const struct Guid* riid, void** ppv)
{
    if (!ppv)
        return E_POINTER;
    *ppv = (void*)0;
    if (guid_equal(riid, &kIID_IUnknown) || guid_equal(riid, &kIID_IEnumSTATSTG))
    {
        ++self->refs;
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG __stdcall enum_addref(OleEnumStatStgObj* self)
{
    return ++self->refs;
}

static ULONG __stdcall enum_release(OleEnumStatStgObj* self)
{
    if (self->refs > 0)
        --self->refs;
    ULONG r = self->refs;
    if (r == 0)
    {
        cfb_node_unref(self->parent);
        cfb_doc_release(self->doc);
        CoTaskMemFree(self);
    }
    return r;
}

static HRESULT __stdcall enum_next(OleEnumStatStgObj* self, ULONG celt, DuetStatStg* rgelt, ULONG* fetched)
{
    if (cfb_node_is_destroyed(self->parent))
        return STG_E_REVERTED;
    if (fetched)
        *fetched = 0;
    if (!rgelt && celt > 0)
        return E_POINTER;
    CfbNode* ch = self->parent->first_child;
    for (ULONG s = 0; s < self->index && ch; ++s)
        ch = ch->next_sibling;
    ULONG got = 0;
    while (got < celt && ch)
    {
        ole_zero(&rgelt[got], sizeof(DuetStatStg));
        rgelt[got].pwcsName = ole_wdup(ch->name);
        rgelt[got].type = (ch->obj_type == 2u) ? STGTY_STREAM : STGTY_STORAGE;
        rgelt[got].cbSize = (ch->obj_type == 2u && ch->stream_buf) ? (uint64_t)ch->stream_buf->size : 0u;
        rgelt[got].clsid = ch->clsid;
        rgelt[got].grfStateBits = ch->state_bits;
        ch = ch->next_sibling;
        ++self->index;
        ++got;
    }
    if (fetched)
        *fetched = got;
    return (got == celt) ? S_OK : S_FALSE;
}

static HRESULT __stdcall enum_skip(OleEnumStatStgObj* self, ULONG celt)
{
    if (cfb_node_is_destroyed(self->parent))
        return STG_E_REVERTED;
    self->index += celt;
    return S_OK;
}

static HRESULT __stdcall enum_reset(OleEnumStatStgObj* self)
{
    if (cfb_node_is_destroyed(self->parent))
        return STG_E_REVERTED;
    self->index = 0;
    return S_OK;
}

static HRESULT __stdcall enum_clone(OleEnumStatStgObj* self, void** ppenum)
{
    if (cfb_node_is_destroyed(self->parent))
        return STG_E_REVERTED;
    if (!ppenum)
        return E_POINTER;
    OleEnumStatStgObj* c = (OleEnumStatStgObj*)CoTaskMemAlloc(sizeof(OleEnumStatStgObj));
    if (!c)
        return E_OUTOFMEMORY;
    c->lpVtbl = ole_get_enum_vtbl();
    c->refs = 1;
    c->doc = self->doc;
    cfb_doc_addref(c->doc);
    c->parent = self->parent;
    cfb_node_addref(c->parent);
    c->index = self->index;
    *ppenum = c;
    return S_OK;
}

static const OleEnumStatStgVtbl g_enum_statstg_vtbl = {enum_qi,   enum_addref, enum_release, enum_next,
                                                       enum_skip, enum_reset,  enum_clone};

static const OleEnumStatStgVtbl* ole_get_enum_vtbl(void)
{
    return &g_enum_statstg_vtbl;
}

/* ---- IStorage ---- */

typedef struct OleStorageObj OleStorageObj;

typedef struct OleStorageVtbl
{
    HRESULT(__stdcall* QueryInterface)(OleStorageObj*, const struct Guid*, void**);
    ULONG(__stdcall* AddRef)(OleStorageObj*);
    ULONG(__stdcall* Release)(OleStorageObj*);
    HRESULT(__stdcall* CreateStream)
    (OleStorageObj*, const wchar_t16* pwcsName, DWORD grfMode, DWORD r1, DWORD r2, void** ppstm);
    HRESULT(__stdcall* OpenStream)
    (OleStorageObj*, const wchar_t16* pwcsName, void* r1, DWORD grfMode, DWORD r2, void** ppstm);
    HRESULT(__stdcall* CreateStorage)
    (OleStorageObj*, const wchar_t16* pwcsName, DWORD grfMode, DWORD r1, DWORD r2, void** ppstg);
    HRESULT(__stdcall* OpenStorage)
    (OleStorageObj*, const wchar_t16* pwcsName, void* pri, DWORD grfMode, void* snb, DWORD r2, void** ppstg);
    HRESULT(__stdcall* CopyTo)
    (OleStorageObj*, DWORD ciidExclude, const void* rgiidExclude, void* snbExclude, void* pstgDest);
    HRESULT(__stdcall* MoveElementTo)
    (OleStorageObj*, const wchar_t16* name, void* pstgDest, const wchar_t16* newName, DWORD flags);
    HRESULT(__stdcall* Commit)(OleStorageObj*, DWORD grfCommitFlags);
    HRESULT(__stdcall* Revert)(OleStorageObj*);
    HRESULT(__stdcall* EnumElements)(OleStorageObj*, DWORD r1, void* r2, DWORD r3, void** ppenum);
    HRESULT(__stdcall* DestroyElement)(OleStorageObj*, const wchar_t16* pwcsName);
    HRESULT(__stdcall* RenameElement)(OleStorageObj*, const wchar_t16* oldName, const wchar_t16* newName);
    HRESULT(__stdcall* SetElementTimes)
    (OleStorageObj*, const wchar_t16* name, const void* ct, const void* at, const void* mt);
    HRESULT(__stdcall* SetClass)(OleStorageObj*, const struct Guid* clsid);
    HRESULT(__stdcall* SetStateBits)(OleStorageObj*, DWORD bits, DWORD mask);
    HRESULT(__stdcall* Stat)(OleStorageObj*, DuetStatStg* pstatstg, DWORD grfStatFlag);
} OleStorageVtbl;

struct OleStorageObj
{
    const OleStorageVtbl* lpVtbl;
    ULONG refs;
    CfbDoc* doc;
    CfbNode* node;
};

static const OleStorageVtbl* ole_get_storage_vtbl(void);

static HRESULT stg_wrap_node(CfbDoc* doc, CfbNode* node, void** ppstg)
{
    OleStorageObj* obj = (OleStorageObj*)CoTaskMemAlloc(sizeof(OleStorageObj));
    if (!obj)
        return E_OUTOFMEMORY;
    obj->lpVtbl = ole_get_storage_vtbl();
    obj->refs = 1;
    obj->doc = doc;
    cfb_doc_addref(doc);
    obj->node = node;
    cfb_node_addref(node);
    *ppstg = (void*)obj;
    return S_OK;
}

static HRESULT stg_wrap_stream(CfbDoc* doc, CfbNode* node, void** ppstm)
{
    OleStreamObj* obj = (OleStreamObj*)CoTaskMemAlloc(sizeof(OleStreamObj));
    if (!obj)
        return E_OUTOFMEMORY;
    obj->lpVtbl = &g_stream_vtbl;
    obj->refs = 1;
    obj->mb = node->stream_buf;
    ++obj->mb->refs;
    obj->doc = doc;
    cfb_doc_addref(doc);
    obj->node = node;
    cfb_node_addref(node);
    obj->pos = 0;
    *ppstm = (void*)obj;
    return S_OK;
}

static HRESULT __stdcall stg_qi(OleStorageObj* self, const struct Guid* riid, void** ppv)
{
    if (!ppv)
        return E_POINTER;
    *ppv = (void*)0;
    if (guid_equal(riid, &kIID_IUnknown) || guid_equal(riid, &kIID_IStorage))
    {
        ++self->refs;
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG __stdcall stg_addref(OleStorageObj* self)
{
    return ++self->refs;
}

static ULONG __stdcall stg_release(OleStorageObj* self)
{
    if (self->refs > 0)
        --self->refs;
    ULONG r = self->refs;
    if (r == 0)
    {
        cfb_node_unref(self->node);
        cfb_doc_release(self->doc);
        CoTaskMemFree(self);
    }
    return r;
}

static HRESULT __stdcall stg_create_stream(OleStorageObj* self, const wchar_t16* name, DWORD mode, DWORD r1, DWORD r2,
                                           void** ppstm)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    (void)r1;
    (void)r2;
    if (!ppstm)
        return STG_E_INVALIDPOINTER;
    *ppstm = (void*)0;
    if (cfb_doc_is_read_only(self->doc))
        return STG_E_ACCESSDENIED;
    if (!name || name[0] == 0 || ole_wlen(name) > 31u)
        return STG_E_INVALIDNAME;
    CfbNode* existing = cfb_find_child(self->node, name);
    if (existing)
    {
        if ((mode & 0x00001000u /* STGM_CREATE */) == 0u)
            return STG_E_FILEALREADYEXISTS;
        if (existing->obj_type != 2u)
            return STG_E_FILEALREADYEXISTS;
        existing->stream_buf->size = 0;
        cfb_doc_mark_dirty(self->doc);
        return stg_wrap_stream(self->doc, existing, ppstm);
    }
    CfbNode* n = cfb_node_create(name, 2u, self->node);
    if (!n)
        return STG_E_INSUFFICIENTMEMORY;
    cfb_doc_mark_dirty(self->doc);
    return stg_wrap_stream(self->doc, n, ppstm);
}

static HRESULT __stdcall stg_open_stream(OleStorageObj* self, const wchar_t16* name, void* r1, DWORD mode, DWORD r2,
                                         void** ppstm)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    (void)r1;
    (void)mode;
    (void)r2;
    if (!ppstm)
        return STG_E_INVALIDPOINTER;
    *ppstm = (void*)0;
    CfbNode* n = cfb_find_child(self->node, name);
    if (!n || n->obj_type != 2u)
        return STG_E_FILENOTFOUND;
    return stg_wrap_stream(self->doc, n, ppstm);
}

static HRESULT __stdcall stg_create_storage(OleStorageObj* self, const wchar_t16* name, DWORD mode, DWORD r1, DWORD r2,
                                            void** ppstg)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    (void)r1;
    (void)r2;
    if (!ppstg)
        return STG_E_INVALIDPOINTER;
    *ppstg = (void*)0;
    if (cfb_doc_is_read_only(self->doc))
        return STG_E_ACCESSDENIED;
    if (!name || name[0] == 0 || ole_wlen(name) > 31u)
        return STG_E_INVALIDNAME;
    CfbNode* existing = cfb_find_child(self->node, name);
    if (existing)
    {
        /* A stream of that name is not a storage: children added to it are never saved. */
        if ((mode & 0x00001000u /* STGM_CREATE */) == 0u || existing->obj_type != 1u)
            return STG_E_FILEALREADYEXISTS;
        return stg_wrap_node(self->doc, existing, ppstg);
    }
    CfbNode* n = cfb_node_create(name, 1u, self->node);
    if (!n)
        return STG_E_INSUFFICIENTMEMORY;
    cfb_doc_mark_dirty(self->doc);
    return stg_wrap_node(self->doc, n, ppstg);
}

static HRESULT __stdcall stg_open_storage(OleStorageObj* self, const wchar_t16* name, void* pri, DWORD mode, void* snb,
                                          DWORD r2, void** ppstg)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    (void)pri;
    (void)mode;
    (void)snb;
    (void)r2;
    if (!ppstg)
        return STG_E_INVALIDPOINTER;
    *ppstg = (void*)0;
    CfbNode* n = cfb_find_child(self->node, name);
    if (!n || n->obj_type != 1u)
        return STG_E_FILENOTFOUND;
    return stg_wrap_node(self->doc, n, ppstg);
}

static HRESULT __stdcall stg_copy_to(OleStorageObj* self, DWORD ciid, const void* rgiid, void* snb, void* pstgDest)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    (void)ciid;
    (void)rgiid;
    (void)snb;
    if (!pstgDest)
        return STG_E_INVALIDPOINTER;
    OleStorageObj* dst = (OleStorageObj*)pstgDest;
    /* Our own storages say up front that they take nothing, which also covers an empty
     * source. A program's IStorage answers through the calls below. */
    if (dst->lpVtbl == ole_get_storage_vtbl())
    {
        if (cfb_node_is_destroyed(dst->node))
            return STG_E_REVERTED;
        if (cfb_doc_is_read_only(dst->doc))
            return STG_E_ACCESSDENIED;
    }
    HRESULT hr = S_OK;
    for (CfbNode* ch = self->node->first_child; ch && hr == S_OK; ch = ch->next_sibling)
    {
        if (ch->obj_type == 2u && ch->stream_buf)
        {
            void* d = (void*)0;
            hr = dst->lpVtbl->CreateStream(dst, ch->name, 0x1012u, 0, 0, &d);
            if (hr == S_OK && d)
            {
                OleStreamObj* ds = (OleStreamObj*)d;
                ULONG wr = 0;
                if (ch->stream_buf->size > 0)
                    hr = ds->lpVtbl->Write(ds, ch->stream_buf->data, (ULONG)ch->stream_buf->size, &wr);
                ds->lpVtbl->Release(ds);
            }
        }
        else if (ch->obj_type == 1u)
        {
            void* sub_d = (void*)0;
            hr = dst->lpVtbl->CreateStorage(dst, ch->name, 0x1012u, 0, 0, &sub_d);
            if (hr == S_OK && sub_d)
            {
                void* sub_s = (void*)0;
                hr = stg_wrap_node(self->doc, ch, &sub_s);
                if (hr == S_OK)
                {
                    hr = stg_copy_to((OleStorageObj*)sub_s, 0, (const void*)0, (void*)0, sub_d);
                    ((OleStorageObj*)sub_s)->lpVtbl->Release((OleStorageObj*)sub_s);
                }
                ((OleStorageObj*)sub_d)->lpVtbl->Release((OleStorageObj*)sub_d);
            }
        }
    }
    return hr;
}

static HRESULT __stdcall stg_move_element(OleStorageObj* self, const wchar_t16* name, void* dest,
                                          const wchar_t16* new_name, DWORD flags)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    (void)self;
    (void)name;
    (void)dest;
    (void)new_name;
    (void)flags;
    return E_NOTIMPL;
}

static HRESULT cfb_reload_doc(CfbDoc* doc);

static HRESULT __stdcall stg_commit(OleStorageObj* self, DWORD flags)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    (void)flags;
    if (cfb_doc_is_read_only(self->doc))
        return STG_E_ACCESSDENIED;
    /* A substorage of a transacted root publishes into its parent, which the shared
     * tree already does; only the root Commit writes. */
    if (self->doc->transacted && self->node != self->doc->root)
        return S_OK;
    return cfb_serialize_doc(self->doc);
}

static HRESULT __stdcall stg_revert(OleStorageObj* self)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    if (!self->doc->transacted)
        return S_OK; /* direct mode: there is nothing uncommitted to discard */
    // GAP: Revert on a substorage is refused - revisit with per-storage transactions.
    if (self->node != self->doc->root)
        return E_NOTIMPL;
    return cfb_reload_doc(self->doc);
}

static HRESULT __stdcall stg_enum_elements(OleStorageObj* self, DWORD r1, void* r2, DWORD r3, void** ppenum)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    (void)r1;
    (void)r2;
    (void)r3;
    if (!ppenum)
        return STG_E_INVALIDPOINTER;
    OleEnumStatStgObj* e = (OleEnumStatStgObj*)CoTaskMemAlloc(sizeof(OleEnumStatStgObj));
    if (!e)
        return E_OUTOFMEMORY;
    e->lpVtbl = &g_enum_statstg_vtbl;
    e->refs = 1;
    e->doc = self->doc;
    cfb_doc_addref(e->doc);
    e->parent = self->node;
    cfb_node_addref(e->parent);
    e->index = 0;
    *ppenum = (void*)e;
    return S_OK;
}

static HRESULT __stdcall stg_destroy_element(OleStorageObj* self, const wchar_t16* name)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    if (cfb_doc_is_read_only(self->doc))
        return STG_E_ACCESSDENIED;
    if (!name)
        return STG_E_INVALIDNAME;
    CfbNode** pp = &self->node->first_child;
    while (*pp)
    {
        if (ole_wicmp((*pp)->name, name) == 0)
        {
            CfbNode* victim = *pp;
            *pp = victim->next_sibling;
            victim->next_sibling = (CfbNode*)0;
            cfb_node_destroy_tree(victim);
            cfb_doc_mark_dirty(self->doc);
            return S_OK;
        }
        pp = &(*pp)->next_sibling;
    }
    return STG_E_FILENOTFOUND;
}

static HRESULT __stdcall stg_rename_element(OleStorageObj* self, const wchar_t16* old_n, const wchar_t16* new_n)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    if (cfb_doc_is_read_only(self->doc))
        return STG_E_ACCESSDENIED;
    if (!old_n || !new_n || ole_wlen(new_n) > 31u)
        return STG_E_INVALIDNAME;
    CfbNode* n = cfb_find_child(self->node, old_n);
    if (!n)
        return STG_E_FILENOTFOUND;
    if (cfb_find_child(self->node, new_n))
        return STG_E_FILEALREADYEXISTS;
    size_t len = ole_wlen(new_n);
    for (size_t i = 0; i < len; ++i)
        n->name[i] = new_n[i];
    n->name[len] = 0;
    cfb_doc_mark_dirty(self->doc);
    return S_OK;
}

static HRESULT __stdcall stg_set_times(OleStorageObj* self, const wchar_t16* name, const void* ct, const void* at,
                                       const void* mt)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    (void)self;
    (void)name;
    (void)ct;
    (void)at;
    (void)mt;
    return S_OK;
}

static HRESULT __stdcall stg_set_class(OleStorageObj* self, const struct Guid* clsid)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    if (cfb_doc_is_read_only(self->doc))
        return STG_E_ACCESSDENIED;
    if (!clsid)
        return STG_E_INVALIDPOINTER;
    self->node->clsid = *clsid;
    cfb_doc_mark_dirty(self->doc);
    return S_OK;
}

static HRESULT __stdcall stg_set_state_bits(OleStorageObj* self, DWORD bits, DWORD mask)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    if (cfb_doc_is_read_only(self->doc))
        return STG_E_ACCESSDENIED;
    self->node->state_bits = (self->node->state_bits & ~mask) | (bits & mask);
    cfb_doc_mark_dirty(self->doc);
    return S_OK;
}

static HRESULT __stdcall stg_stat(OleStorageObj* self, DuetStatStg* st, DWORD flags)
{
    if (cfb_node_is_destroyed(self->node))
        return STG_E_REVERTED;
    if (!st)
        return STG_E_INVALIDPOINTER;
    ole_zero(st, sizeof(*st));
    st->type = STGTY_STORAGE;
    st->clsid = self->node->clsid;
    st->grfStateBits = self->node->state_bits;
    if ((flags & STATFLAG_NONAME) == 0u)
        st->pwcsName = ole_wdup(self->node->name);
    return S_OK;
}

static const OleStorageVtbl g_storage_vtbl = {stg_qi,
                                              stg_addref,
                                              stg_release,
                                              stg_create_stream,
                                              stg_open_stream,
                                              stg_create_storage,
                                              stg_open_storage,
                                              stg_copy_to,
                                              stg_move_element,
                                              stg_commit,
                                              stg_revert,
                                              stg_enum_elements,
                                              stg_destroy_element,
                                              stg_rename_element,
                                              stg_set_times,
                                              stg_set_class,
                                              stg_set_state_bits,
                                              stg_stat};

static const OleStorageVtbl* ole_get_storage_vtbl(void)
{
    return &g_storage_vtbl;
}

__declspec(dllexport) HRESULT StgIsStorageILockBytes(void* plkbyt);

static CfbDoc* cfb_doc_new(OleLockBytesObj* lkb)
{
    static const wchar_t16 kRootName[] = {'R', 'o', 'o', 't', ' ', 'E', 'n', 't', 'r', 'y', 0};
    CfbDoc* doc = (CfbDoc*)CoTaskMemAlloc(sizeof(CfbDoc));
    if (!doc)
        return (CfbDoc*)0;
    ole_zero(doc, sizeof(*doc));
    doc->refs = 1;
    doc->root = cfb_node_create(kRootName, 5u, (CfbNode*)0);
    if (!doc->root)
    {
        CoTaskMemFree(doc);
        return (CfbDoc*)0;
    }
    doc->lock_bytes = lkb;
    if (lkb)
        lkb->lpVtbl->AddRef(lkb);
    return doc;
}

/* Parse the compound image held by lkb into doc's (empty) tree. */
static HRESULT cfb_load_image(OleLockBytesObj* lkb, CfbDoc* doc)
{
    DuetStatStg st;
    HRESULT hr = lkb->lpVtbl->Stat(lkb, &st, STATFLAG_NONAME);
    if (hr != S_OK || st.cbSize < CFB_SECTOR_SIZE)
        return STG_E_INVALIDHEADER;
    uint8_t* raw = (uint8_t*)CoTaskMemAlloc((SIZE_T)st.cbSize);
    if (!raw)
        return E_OUTOFMEMORY;
    ULONG got = 0;
    hr = lkb->lpVtbl->ReadAt(lkb, 0u, raw, (ULONG)st.cbSize, &got);
    if (hr != S_OK || got < CFB_SECTOR_SIZE)
    {
        CoTaskMemFree(raw);
        return STG_E_INVALIDHEADER;
    }
    hr = cfb_deserialize_bytes(raw, got, doc);
    CoTaskMemFree(raw);
    return hr;
}

/* Replace the tree with the last committed image; open elements become reverted. */
static HRESULT cfb_reload_doc(CfbDoc* doc)
{
    if (!doc->lock_bytes)
        return E_NOTIMPL;
    CfbDoc* fresh = cfb_doc_new((OleLockBytesObj*)0);
    if (!fresh)
        return E_OUTOFMEMORY;
    /* Before the first Commit of a replacement, the committed state is the empty storage. */
    const HRESULT hr = doc->replace_pending ? S_OK : cfb_load_image(doc->lock_bytes, fresh);
    if (hr == S_OK)
    {
        CfbNode* old = doc->root->first_child;
        while (old)
        {
            CfbNode* next = old->next_sibling;
            cfb_node_destroy_tree(old);
            old = next;
        }
        doc->root->first_child = fresh->root->first_child;
        fresh->root->first_child = (CfbNode*)0;
        for (CfbNode* ch = doc->root->first_child; ch; ch = ch->next_sibling)
            ch->parent = doc->root;
        doc->root->clsid = fresh->root->clsid;
        doc->root->state_bits = fresh->root->state_bits;
        doc->dirty = 0;
    }
    cfb_doc_release(fresh);
    return hr;
}

__declspec(dllexport) HRESULT StgCreateDocfileOnILockBytes(void* plkbyt, DWORD grfMode, DWORD reserved, void** ppstg)
{
    (void)reserved;
    if (!plkbyt || !ppstg)
        return STG_E_INVALIDPOINTER;
    *ppstg = (void*)0;
    if ((grfMode & STGM_CREATE) == 0u && StgIsStorageILockBytes(plkbyt) == S_OK)
        return STG_E_FILEALREADYEXISTS;
    CfbDoc* doc = cfb_doc_new((OleLockBytesObj*)plkbyt);
    if (!doc)
        return E_OUTOFMEMORY;
    cfb_doc_set_mode(doc, grfMode);
    doc->dirty = 1;
    DuetStatStg st;
    st.cbSize = 0;
    if (doc->transacted && doc->lock_bytes->lpVtbl->Stat(doc->lock_bytes, &st, STATFLAG_NONAME) != S_OK)
        st.cbSize = 1; /* cannot tell: do not overwrite before Commit */
    doc->replace_pending = doc->transacted && st.cbSize != 0u;
    HRESULT hr = doc->replace_pending ? S_OK : cfb_serialize_doc(doc);
    if (hr == S_OK)
        hr = stg_wrap_node(doc, doc->root, ppstg);
    cfb_doc_release(doc);
    return hr;
}

__declspec(dllexport) HRESULT StgOpenStorageOnILockBytes(void* plkbyt, void* pstgPriority, DWORD grfMode,
                                                         void* snbExclude, DWORD reserved, void** ppstg)
{
    (void)pstgPriority;
    (void)snbExclude;
    (void)reserved;
    if (!plkbyt || !ppstg)
        return STG_E_INVALIDPOINTER;
    *ppstg = (void*)0;
    OleLockBytesObj* lkb = (OleLockBytesObj*)plkbyt;
    CfbDoc* doc = cfb_doc_new(lkb);
    if (!doc)
        return E_OUTOFMEMORY;
    cfb_doc_set_mode(doc, grfMode);
    HRESULT hr = cfb_load_image(lkb, doc);
    if (hr == S_OK)
        hr = stg_wrap_node(doc, doc->root, ppstg);
    cfb_doc_release(doc);
    return hr;
}

/* The kernel path of the file CreateFile would take for `name`. A commit renames
 * a new file over it, so a masked or cut name would replace another file. */
static HRESULT ole_storage_path(const wchar_t16* name, char path[DUET_KERNEL_PATH_CAP])
{
    char narrow[DUET_LONG_DIRECTORY_CAP];
    int ends_in_sep = 0;
    if (Win32WidePathToNarrow(name, narrow, (int)sizeof(narrow)) < 0)
        return STG_E_INVALIDNAME;
    switch (duet_resolve_process_path(narrow, path, &ends_in_sep))
    {
    case 0u:
        return ends_in_sep ? STG_E_INVALIDNAME : S_OK;
    case DUET_PATH_NOT_THERE:
        return STG_E_FILENOTFOUND;
    case DUET_PATH_NO_DRIVE:
    case DUET_PATH_NO_NETWORK:
        return STG_E_PATHNOTFOUND;
    default:
        return STG_E_INVALIDNAME;
    }
}

static void ole_doc_set_path(CfbDoc* doc, const char* path)
{
    size_t n = 0;
    while (path[n] != '\0')
        ++n;
    ole_copy(doc->file_path, path, n + 1u);
}

/* STGM_FAILIFTHERE (the default mode): claim the name with a create-new. */
static HRESULT ole_reserve_new_file(const char* path, DWORD grfMode)
{
    long long fd = ole_sys_file_create(path);
    if (fd >= 0)
    {
        ole_sys_file_close(fd);
        return S_OK;
    }
    fd = ole_sys_file_open(path);
    if (fd < 0)
        return STG_E_WRITEFAULT;
    ole_sys_file_close(fd);
    // GAP: STGM_CONVERT (wrap the old bytes in a "CONTENTS" stream) is refused rather than
    // destroying the file - revisit when a caller needs it.
    return (grfMode & STGM_CONVERT) ? STG_E_INVALIDFLAG : STG_E_FILEALREADYEXISTS;
}

__declspec(dllexport) HRESULT StgCreateDocfile(const wchar_t16* pwcsName, DWORD grfMode, DWORD reserved, void** ppstg)
{
    (void)reserved;
    if (!ppstg)
        return STG_E_INVALIDPOINTER;
    *ppstg = (void*)0;
    if ((grfMode & STGM_CREATE) && (grfMode & STGM_CONVERT))
        return STG_E_INVALIDFLAG;
    char path[DUET_KERNEL_PATH_CAP];
    path[0] = 0; /* no "= {0}": that calls memset, which this DLL lacks */
    const int has_path = pwcsName && pwcsName[0] != 0;
    const HRESULT named = has_path ? ole_storage_path(pwcsName, path) : S_OK;
    if (named != S_OK)
        return named;
    /* A transacted overwrite takes place at root Commit, so learn whether there is a file
     * to overwrite. One that does not exist yet is created at once, in either mode. */
    int created = 0;   /* this call created the file */
    int keep_file = 0; /* leave the existing file alone until Commit */
    if (has_path && ((grfMode & STGM_CREATE) == 0u || (grfMode & STGM_TRANSACTED) != 0u))
    {
        const HRESULT claim = ole_reserve_new_file(path, grfMode);
        if (claim == S_OK)
            created = 1;
        else if ((grfMode & STGM_CREATE) != 0u && claim == STG_E_FILEALREADYEXISTS)
            keep_file = 1;
        else
            return claim;
    }
    void* lkb = (void*)0;
    CfbDoc* doc = (CfbDoc*)0;
    HRESULT hr = ole_lockbytes_private(&lkb);
    if (hr == S_OK)
    {
        doc = cfb_doc_new((OleLockBytesObj*)lkb);
        ((OleLockBytesObj*)lkb)->lpVtbl->Release((OleLockBytesObj*)lkb);
        hr = doc ? S_OK : E_OUTOFMEMORY;
    }
    if (hr == S_OK)
    {
        if (has_path)
            ole_doc_set_path(doc, path);
        cfb_doc_set_mode(doc, grfMode);
        doc->dirty = 1;
        /* With keep_file the empty image goes to the private lock bytes only, for Revert. */
        doc->has_file_path = has_path && !keep_file;
        hr = cfb_serialize_doc(doc);
        doc->has_file_path = has_path;
        if (hr == S_OK)
            hr = stg_wrap_node(doc, doc->root, ppstg);
        if (hr != S_OK)
            doc->has_file_path = 0; /* the release below must not write it back */
        cfb_doc_release(doc);
    }
    if (hr != S_OK && created)
        (void)ole_sys_file_unlink(path);
    return hr;
}

__declspec(dllexport) HRESULT StgOpenStorage(const wchar_t16* pwcsName, void* pstgPriority, DWORD grfMode,
                                             void* snbExclude, DWORD reserved, void** ppstg)
{
    (void)pstgPriority;
    (void)snbExclude;
    (void)reserved;
    if (!pwcsName || !ppstg)
        return STG_E_INVALIDPOINTER;
    *ppstg = (void*)0;
    char path[DUET_KERNEL_PATH_CAP];
    const HRESULT named = ole_storage_path(pwcsName, path);
    if (named != S_OK)
        return named;
    long long fd = ole_sys_file_open(path);
    if (fd < 0)
        return STG_E_FILENOTFOUND;
    void* lkb = (void*)0;
    HRESULT hr = ole_lockbytes_private(&lkb);
    if (hr != S_OK)
    {
        ole_sys_file_close(fd);
        return hr;
    }
    uint8_t chunk[512];
    uint64_t off = 0;
    for (;;)
    {
        long long got = ole_sys_file_read(fd, chunk, sizeof(chunk));
        if (got <= 0)
            break;
        ULONG wr = 0;
        hr = ((OleLockBytesObj*)lkb)->lpVtbl->WriteAt((OleLockBytesObj*)lkb, off, chunk, (ULONG)got, &wr);
        if (hr != S_OK)
            break; /* a cut image must not be opened and later written back */
        off += (uint64_t)got;
    }
    ole_sys_file_close(fd);
    if (hr == S_OK)
        hr = StgOpenStorageOnILockBytes(lkb, (void*)0, grfMode, (void*)0, 0, ppstg);
    ((OleLockBytesObj*)lkb)->lpVtbl->Release((OleLockBytesObj*)lkb);
    if (hr == S_OK && *ppstg)
    {
        OleStorageObj* stg = (OleStorageObj*)(*ppstg);
        ole_doc_set_path(stg->doc, path);
        stg->doc->has_file_path = 1;
    }
    return hr;
}

__declspec(dllexport) HRESULT StgCreateStorageEx(const wchar_t16* pwcsName, DWORD grfMode, DWORD stgfmt, DWORD grfAttrs,
                                                 void* pStgOptions, void* pSecurityDescriptor, const struct Guid* riid,
                                                 void** ppObjectOpen)
{
    (void)stgfmt;
    (void)grfAttrs;
    (void)pStgOptions;
    (void)pSecurityDescriptor;
    if (!ppObjectOpen)
        return STG_E_INVALIDPOINTER;
    if (riid && !guid_equal(riid, &kIID_IStorage) && !guid_equal(riid, &kIID_IUnknown))
        return E_NOINTERFACE;
    return StgCreateDocfile(pwcsName, grfMode, 0, ppObjectOpen);
}

__declspec(dllexport) HRESULT StgIsStorageILockBytes(void* plkbyt)
{
    if (!plkbyt)
        return STG_E_INVALIDPOINTER;
    OleLockBytesObj* lkb = (OleLockBytesObj*)plkbyt;
    uint8_t sig[8];
    ULONG got = 0;
    if (lkb->lpVtbl->ReadAt(lkb, 0, sig, 8, &got) != S_OK || got < 8)
        return S_FALSE;
    for (int i = 0; i < 8; ++i)
    {
        if (sig[i] != k_cfb_sig[i])
            return S_FALSE;
    }
    return S_OK;
}

/* ------------------------------------------------------------------
 * COM Monikers: FileMoniker, ItemMoniker, GenericComposite, BindCtx
 * ------------------------------------------------------------------ */

#define MKSYS_GENERICCOMPOSITE 1u
#define MKSYS_FILEMONIKER 2u
#define MKSYS_ITEMMONIKER 4u

typedef struct OleBindCtxObj
{
    const IUnknownVtbl* lpVtbl;
    ULONG refs;
} OleBindCtxObj;

static HRESULT __stdcall bctx_qi(IUnknownLike* self, const struct Guid* riid, void** ppv)
{
    if (!ppv)
        return E_POINTER;
    *ppv = (void*)0;
    if (guid_equal(riid, &kIID_IUnknown) || guid_equal(riid, &kIID_IBindCtx))
    {
        ++self->refs;
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static const IUnknownVtbl g_bindctx_vtbl = {bctx_qi, simple_unknown_addref, simple_unknown_release};

__declspec(dllexport) HRESULT CreateBindCtx(DWORD reserved, void** ppbc)
{
    if (reserved != 0u || !ppbc)
        return E_INVALIDARG;
    OleBindCtxObj* b = (OleBindCtxObj*)CoTaskMemAlloc(sizeof(OleBindCtxObj));
    if (!b)
        return E_OUTOFMEMORY;
    b->lpVtbl = &g_bindctx_vtbl;
    b->refs = 1;
    *ppbc = (void*)b;
    return S_OK;
}

typedef struct OleMonikerObj OleMonikerObj;

typedef struct OleMonikerVtbl
{
    /* IUnknown (3) */
    HRESULT(__stdcall* QueryInterface)(OleMonikerObj*, const struct Guid*, void**);
    ULONG(__stdcall* AddRef)(OleMonikerObj*);
    ULONG(__stdcall* Release)(OleMonikerObj*);
    /* IPersist (1) */
    HRESULT(__stdcall* GetClassID)(OleMonikerObj*, struct Guid*);
    /* IPersistStream (4) */
    HRESULT(__stdcall* IsDirty)(OleMonikerObj*);
    HRESULT(__stdcall* Load)(OleMonikerObj*, void* pStm);
    HRESULT(__stdcall* Save)(OleMonikerObj*, void* pStm, BOOL fClearDirty);
    HRESULT(__stdcall* GetSizeMax)(OleMonikerObj*, uint64_t* pcbSize);
    /* IMoniker (15) */
    HRESULT(__stdcall* BindToObject)(OleMonikerObj*, void* pbc, void* pmkLeft, const struct Guid* riid, void** ppv);
    HRESULT(__stdcall* BindToStorage)(OleMonikerObj*, void* pbc, void* pmkLeft, const struct Guid* riid, void** ppv);
    HRESULT(__stdcall* Reduce)(OleMonikerObj*, void* pbc, DWORD howFar, void** ppmkLeft, void** ppmkReduced);
    HRESULT(__stdcall* ComposeWith)(OleMonikerObj*, void* pmkRight, BOOL onlyIfNotGeneric, void** ppmkComposite);
    HRESULT(__stdcall* Enum)(OleMonikerObj*, BOOL fForward, void** ppenumMoniker);
    HRESULT(__stdcall* IsEqual)(OleMonikerObj*, void* pmkOther);
    HRESULT(__stdcall* Hash)(OleMonikerObj*, DWORD* pdwHash);
    HRESULT(__stdcall* IsRunning)(OleMonikerObj*, void* pbc, void* pmkLeft, void* pmkNew);
    HRESULT(__stdcall* GetTimeOfLastChange)(OleMonikerObj*, void* pbc, void* pmkLeft, uint64_t* pFileTime);
    HRESULT(__stdcall* Inverse)(OleMonikerObj*, void** ppmk);
    HRESULT(__stdcall* CommonPrefixWith)(OleMonikerObj*, void* pmkOther, void** ppmkPrefix);
    HRESULT(__stdcall* RelativePathTo)(OleMonikerObj*, void* pmkOther, void** ppmkRelPath);
    HRESULT(__stdcall* GetDisplayName)(OleMonikerObj*, void* pbc, void* pmkLeft, wchar_t16** ppszDisplayName);
    HRESULT(__stdcall* ParseDisplayName)
    (OleMonikerObj*, void* pbc, void* pmkLeft, wchar_t16* name, ULONG* eaten, void** ppmkOut);
    HRESULT(__stdcall* IsSystemMoniker)(OleMonikerObj*, DWORD* pdwMksys);
} OleMonikerVtbl;

struct OleMonikerObj
{
    const OleMonikerVtbl* lpVtbl;
    ULONG refs;
    DWORD kind;    /* MKSYS_FILEMONIKER / MKSYS_ITEMMONIKER / MKSYS_GENERICCOMPOSITE */
    wchar_t16* s1; /* path (file) or delim (item) */
    wchar_t16* s2; /* item (item) */
    OleMonikerObj* left;
    OleMonikerObj* right;
};

__declspec(dllexport) HRESULT CreateGenericComposite(void* pmkFirst, void* pmkRest, void** ppmkComposite);

static HRESULT __stdcall mk_qi(OleMonikerObj* self, const struct Guid* riid, void** ppv)
{
    if (!ppv)
        return E_POINTER;
    *ppv = (void*)0;
    if (guid_equal(riid, &kIID_IUnknown) || guid_equal(riid, &kIID_IPersist) ||
        guid_equal(riid, &kIID_IPersistStream) || guid_equal(riid, &kIID_IMoniker))
    {
        ++self->refs;
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG __stdcall mk_addref(OleMonikerObj* self)
{
    return ++self->refs;
}

static ULONG __stdcall mk_release(OleMonikerObj* self)
{
    if (self->refs > 0)
        --self->refs;
    ULONG r = self->refs;
    if (r == 0)
    {
        CoTaskMemFree(self->s1);
        CoTaskMemFree(self->s2);
        if (self->left)
            self->left->lpVtbl->Release(self->left);
        if (self->right)
            self->right->lpVtbl->Release(self->right);
        CoTaskMemFree(self);
    }
    return r;
}

static HRESULT __stdcall mk_get_clsid(OleMonikerObj* self, struct Guid* out)
{
    if (!out)
        return E_POINTER;
    if (self->kind == MKSYS_FILEMONIKER)
        *out = kCLSID_FileMoniker;
    else if (self->kind == MKSYS_ITEMMONIKER)
        *out = kCLSID_ItemMoniker;
    else
        *out = kCLSID_CompositeMoniker;
    return S_OK;
}

static HRESULT __stdcall mk_is_dirty(OleMonikerObj* self)
{
    (void)self;
    return S_FALSE;
}

static HRESULT __stdcall mk_load(OleMonikerObj* self, void* pstm)
{
    (void)self;
    (void)pstm;
    return E_NOTIMPL;
}

static HRESULT __stdcall mk_save(OleMonikerObj* self, void* pstm, BOOL clear)
{
    (void)self;
    (void)pstm;
    (void)clear;
    return S_OK;
}

static HRESULT __stdcall mk_size_max(OleMonikerObj* self, uint64_t* sz)
{
    if (!sz)
        return E_POINTER;
    *sz = (uint64_t)((ole_wlen(self->s1) + ole_wlen(self->s2) + 4u) * 2u);
    return S_OK;
}

static HRESULT __stdcall mk_bind_not_impl(OleMonikerObj* self, void* pbc, void* left, const struct Guid* riid,
                                          void** ppv)
{
    (void)self;
    (void)pbc;
    (void)left;
    (void)riid;
    if (ppv)
        *ppv = (void*)0;
    return MK_E_NOOBJECT;
}

static HRESULT __stdcall mk_reduce(OleMonikerObj* self, void* pbc, DWORD how, void** left, void** out)
{
    (void)pbc;
    (void)how;
    (void)left;
    if (!out)
        return E_POINTER;
    ++self->refs;
    *out = self;
    return 0x000401E2u /* MK_S_REDUCED_TO_SELF */;
}

static HRESULT __stdcall mk_compose_with(OleMonikerObj* self, void* pmkRight, BOOL onlyIfNotGeneric,
                                         void** ppmkComposite)
{
    if (!ppmkComposite)
        return E_POINTER;
    *ppmkComposite = (void*)0;
    if (!pmkRight)
        return E_INVALIDARG;
    if (onlyIfNotGeneric)
        return 0x800401E4u /* MK_E_NEEDGENERIC */;
    return CreateGenericComposite((void*)self, pmkRight, ppmkComposite);
}

static HRESULT __stdcall mk_enum(OleMonikerObj* self, BOOL fwd, void** ppenum)
{
    (void)self;
    (void)fwd;
    if (ppenum)
        *ppenum = (void*)0;
    return S_OK;
}

static HRESULT __stdcall mk_get_display_name(OleMonikerObj* self, void* pbc, void* pmkLeft, wchar_t16** ppszName)
{
    if (!ppszName)
        return E_POINTER;
    *ppszName = (wchar_t16*)0;

    wchar_t16* prefix = (wchar_t16*)0;
    if (pmkLeft)
    {
        OleMonikerObj* l = (OleMonikerObj*)pmkLeft;
        (void)l->lpVtbl->GetDisplayName(l, pbc, (void*)0, &prefix);
    }

    wchar_t16* own = (wchar_t16*)0;
    if (self->kind == MKSYS_FILEMONIKER)
    {
        static const wchar_t16 kEmpty[1] = {0};
        own = ole_wdup(self->s1 ? self->s1 : kEmpty);
    }
    else if (self->kind == MKSYS_ITEMMONIKER)
    {
        const size_t l1 = ole_wlen(self->s1);
        const size_t l2 = ole_wlen(self->s2);
        own = (wchar_t16*)CoTaskMemAlloc((l1 + l2 + 1u) * sizeof(wchar_t16));
        if (own)
        {
            for (size_t i = 0; i < l1; ++i)
                own[i] = self->s1[i];
            for (size_t i = 0; i < l2; ++i)
                own[l1 + i] = self->s2[i];
            own[l1 + l2] = 0;
        }
    }
    else if (self->kind == MKSYS_GENERICCOMPOSITE)
    {
        wchar_t16* ln = (wchar_t16*)0;
        wchar_t16* rn = (wchar_t16*)0;
        if (self->left)
            self->left->lpVtbl->GetDisplayName(self->left, pbc, (void*)0, &ln);
        if (self->right)
            self->right->lpVtbl->GetDisplayName(self->right, pbc, (void*)0, &rn);
        const size_t ll = ole_wlen(ln);
        const size_t rl = ole_wlen(rn);
        own = (wchar_t16*)CoTaskMemAlloc((ll + rl + 1u) * sizeof(wchar_t16));
        if (own)
        {
            for (size_t i = 0; i < ll; ++i)
                own[i] = ln[i];
            for (size_t i = 0; i < rl; ++i)
                own[ll + i] = rn[i];
            own[ll + rl] = 0;
        }
        CoTaskMemFree(ln);
        CoTaskMemFree(rn);
    }
    if (!own)
    {
        CoTaskMemFree(prefix);
        return E_OUTOFMEMORY;
    }
    if (!prefix)
    {
        *ppszName = own;
        return S_OK;
    }
    const size_t pl = ole_wlen(prefix);
    const size_t ol = ole_wlen(own);
    wchar_t16* joined = (wchar_t16*)CoTaskMemAlloc((pl + ol + 1u) * sizeof(wchar_t16));
    if (!joined)
    {
        CoTaskMemFree(prefix);
        CoTaskMemFree(own);
        return E_OUTOFMEMORY;
    }
    for (size_t i = 0; i < pl; ++i)
        joined[i] = prefix[i];
    for (size_t i = 0; i < ol; ++i)
        joined[pl + i] = own[i];
    joined[pl + ol] = 0;
    CoTaskMemFree(prefix);
    CoTaskMemFree(own);
    *ppszName = joined;
    return S_OK;
}

static HRESULT __stdcall mk_is_equal(OleMonikerObj* self, void* pmkOther)
{
    if (!pmkOther)
        return S_FALSE;
    OleMonikerObj* other = (OleMonikerObj*)pmkOther;
    if (other->lpVtbl != self->lpVtbl || other->kind != self->kind)
        return S_FALSE;
    if (self->kind == MKSYS_FILEMONIKER)
        return (ole_wicmp(self->s1, other->s1) == 0) ? S_OK : S_FALSE;
    if (self->kind == MKSYS_ITEMMONIKER)
        return (ole_wicmp(self->s1, other->s1) == 0 && ole_wicmp(self->s2, other->s2) == 0) ? S_OK : S_FALSE;
    if (self->kind == MKSYS_GENERICCOMPOSITE)
    {
        const HRESULT hl = self->left->lpVtbl->IsEqual(self->left, other->left);
        const HRESULT hr = self->right->lpVtbl->IsEqual(self->right, other->right);
        return (hl == S_OK && hr == S_OK) ? S_OK : S_FALSE;
    }
    return S_FALSE;
}

static HRESULT __stdcall mk_hash(OleMonikerObj* self, DWORD* pdwHash)
{
    if (!pdwHash)
        return E_POINTER;
    wchar_t16* disp = (wchar_t16*)0;
    HRESULT hr = mk_get_display_name(self, (void*)0, (void*)0, &disp);
    if (hr != S_OK)
        return hr;
    uint32_t h = 2166136261u ^ self->kind;
    for (size_t i = 0; disp[i]; ++i)
    {
        h ^= (uint32_t)ole_wupper(disp[i]);
        h *= 16777619u;
    }
    CoTaskMemFree(disp);
    *pdwHash = h;
    return S_OK;
}

static HRESULT __stdcall mk_is_running(OleMonikerObj* self, void* pbc, void* left, void* n)
{
    (void)self;
    (void)pbc;
    (void)left;
    (void)n;
    return S_FALSE;
}

static HRESULT __stdcall mk_time(OleMonikerObj* self, void* pbc, void* left, uint64_t* ft)
{
    (void)self;
    (void)pbc;
    (void)left;
    if (ft)
        *ft = 0;
    return MK_E_NOOBJECT;
}

static HRESULT __stdcall mk_inverse(OleMonikerObj* self, void** ppmk)
{
    (void)self;
    if (ppmk)
        *ppmk = (void*)0;
    return E_NOTIMPL;
}

static HRESULT __stdcall mk_common_prefix(OleMonikerObj* self, void* other, void** ppmk)
{
    (void)self;
    (void)other;
    if (ppmk)
        *ppmk = (void*)0;
    return E_NOTIMPL;
}

static HRESULT __stdcall mk_rel_path(OleMonikerObj* self, void* other, void** ppmk)
{
    (void)self;
    (void)other;
    if (ppmk)
        *ppmk = (void*)0;
    return E_NOTIMPL;
}

static HRESULT __stdcall mk_parse_disp(OleMonikerObj* self, void* pbc, void* left, wchar_t16* name, ULONG* eaten,
                                       void** out)
{
    (void)self;
    (void)pbc;
    (void)left;
    (void)name;
    if (eaten)
        *eaten = 0;
    if (out)
        *out = (void*)0;
    return MK_E_SYNTAX;
}

static HRESULT __stdcall mk_is_sys(OleMonikerObj* self, DWORD* pdwMksys)
{
    if (!pdwMksys)
        return E_POINTER;
    *pdwMksys = self->kind;
    return S_OK;
}

static const OleMonikerVtbl g_moniker_vtbl = {
    mk_qi,         mk_addref,        mk_release,       mk_get_clsid, mk_is_dirty,      mk_load,     mk_save,
    mk_size_max,   mk_bind_not_impl, mk_bind_not_impl, mk_reduce,    mk_compose_with,  mk_enum,     mk_is_equal,
    mk_hash,       mk_is_running,    mk_time,          mk_inverse,   mk_common_prefix, mk_rel_path, mk_get_display_name,
    mk_parse_disp, mk_is_sys};

__declspec(dllexport) HRESULT CreateFileMoniker(const wchar_t16* lpszPathName, void** ppmk)
{
    if (!ppmk)
        return E_POINTER;
    *ppmk = (void*)0;
    if (!lpszPathName)
        return MK_E_SYNTAX;
    OleMonikerObj* m = (OleMonikerObj*)CoTaskMemAlloc(sizeof(OleMonikerObj));
    if (!m)
        return E_OUTOFMEMORY;
    ole_zero(m, sizeof(*m));
    m->lpVtbl = &g_moniker_vtbl;
    m->refs = 1;
    m->kind = MKSYS_FILEMONIKER;
    m->s1 = ole_wdup(lpszPathName);
    if (!m->s1)
    {
        CoTaskMemFree(m);
        return E_OUTOFMEMORY;
    }
    *ppmk = (void*)m;
    return S_OK;
}

__declspec(dllexport) HRESULT CreateItemMoniker(const wchar_t16* lpszDelim, const wchar_t16* lpszItem, void** ppmk)
{
    if (!ppmk)
        return E_POINTER;
    *ppmk = (void*)0;
    if (!lpszItem)
        return E_INVALIDARG;
    OleMonikerObj* m = (OleMonikerObj*)CoTaskMemAlloc(sizeof(OleMonikerObj));
    if (!m)
        return E_OUTOFMEMORY;
    ole_zero(m, sizeof(*m));
    m->lpVtbl = &g_moniker_vtbl;
    m->refs = 1;
    m->kind = MKSYS_ITEMMONIKER;
    static const wchar_t16 kBang[] = {'!', 0};
    m->s1 = ole_wdup((lpszDelim && lpszDelim[0]) ? lpszDelim : kBang);
    m->s2 = ole_wdup(lpszItem);
    if (!m->s1 || !m->s2)
    {
        CoTaskMemFree(m->s1);
        CoTaskMemFree(m->s2);
        CoTaskMemFree(m);
        return E_OUTOFMEMORY;
    }
    *ppmk = (void*)m;
    return S_OK;
}

__declspec(dllexport) HRESULT CreateGenericComposite(void* pmkFirst, void* pmkRest, void** ppmkComposite)
{
    if (!ppmkComposite)
        return E_POINTER;
    *ppmkComposite = (void*)0;
    if (!pmkFirst && !pmkRest)
        return S_OK;
    if (!pmkFirst)
    {
        ((OleMonikerObj*)pmkRest)->lpVtbl->AddRef((OleMonikerObj*)pmkRest);
        *ppmkComposite = pmkRest;
        return S_OK;
    }
    if (!pmkRest)
    {
        ((OleMonikerObj*)pmkFirst)->lpVtbl->AddRef((OleMonikerObj*)pmkFirst);
        *ppmkComposite = pmkFirst;
        return S_OK;
    }
    OleMonikerObj* m = (OleMonikerObj*)CoTaskMemAlloc(sizeof(OleMonikerObj));
    if (!m)
        return E_OUTOFMEMORY;
    ole_zero(m, sizeof(*m));
    m->lpVtbl = &g_moniker_vtbl;
    m->refs = 1;
    m->kind = MKSYS_GENERICCOMPOSITE;
    m->left = (OleMonikerObj*)pmkFirst;
    m->right = (OleMonikerObj*)pmkRest;
    m->left->lpVtbl->AddRef(m->left);
    m->right->lpVtbl->AddRef(m->right);
    *ppmkComposite = (void*)m;
    return S_OK;
}

__declspec(dllexport) HRESULT GetRunningObjectTable(DWORD reserved, void** prot)
{
    (void)reserved;
    if (prot)
        *prot = (void*)0;
    return E_NOTIMPL;
}

/* OLE drag/drop: register the window as a drop target. v0 has
 * no DnD wired, but accept silently so PE programs that register
 * + unregister around their window lifetime don't trip. */
__declspec(dllexport) HRESULT RegisterDragDrop(void* hwnd, void* drop_target)
{
    (void)hwnd;
    (void)drop_target;
    return S_OK;
}

__declspec(dllexport) HRESULT RevokeDragDrop(void* hwnd)
{
    (void)hwnd;
    return S_OK;
}

/* StringFromGUID2 — like StringFromCLSID but writes into caller buffer. */
__declspec(dllexport) int StringFromGUID2(const void* guid, wchar_t16* buf, int cch)
{
    if (guid == 0 || buf == 0 || cch < 39)
        return 0;
    static const wchar_t16 hex[] = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
    const unsigned char* p = (const unsigned char*)guid;
    int i = 0;
    buf[i++] = '{';
    unsigned int d1 =
        (unsigned int)p[0] | ((unsigned int)p[1] << 8) | ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
    for (int j = 7; j >= 0; --j)
        buf[i++] = hex[(d1 >> (j * 4)) & 0xF];
    buf[i++] = '-';
    unsigned short d2 = (unsigned short)((unsigned int)p[4] | ((unsigned int)p[5] << 8));
    for (int j = 3; j >= 0; --j)
        buf[i++] = hex[(d2 >> (j * 4)) & 0xF];
    buf[i++] = '-';
    unsigned short d3 = (unsigned short)((unsigned int)p[6] | ((unsigned int)p[7] << 8));
    for (int j = 3; j >= 0; --j)
        buf[i++] = hex[(d3 >> (j * 4)) & 0xF];
    buf[i++] = '-';
    for (int k = 8; k < 10; ++k)
    {
        buf[i++] = hex[(p[k] >> 4) & 0xF];
        buf[i++] = hex[p[k] & 0xF];
    }
    buf[i++] = '-';
    for (int k = 10; k < 16; ++k)
    {
        buf[i++] = hex[(p[k] >> 4) & 0xF];
        buf[i++] = hex[p[k] & 0xF];
    }
    buf[i++] = '}';
    buf[i] = 0;
    return 39;
}

__declspec(dllexport) void ReleaseStgMedium(void* pmedium)
{
    (void)pmedium;
}

__declspec(dllexport) HRESULT DoDragDrop(void* pDataObj, void* pDropSource, DWORD dwOKEffects, DWORD* pdwEffect)
{
    (void)pDataObj;
    (void)pDropSource;
    (void)dwOKEffects;
    if (pdwEffect)
        *pdwEffect = 0;
    return 0x00040101UL; /* DRAGDROP_S_CANCEL */
}

/* HRESULT_FROM_WIN32(RPC_S_UUID_NO_ADDRESS): what CoCreateGuid reports
 * when UuidCreate cannot produce a UUID. */
#define OLE_E_UUID_NO_ADDRESS 0x800706CBu

#ifndef DUETOS_OLE32_RANDOM_HOST_TEST
/* SYS_RANDOM_BYTES (212): returns the byte count written from the kernel
 * CSPRNG. Host tests (DUETOS_OLE32_RANDOM_HOST_TEST) supply their own. */
static long long ole_sys_random_bytes(void* buf, unsigned long long len)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)212), "D"((long long)(unsigned long long)buf), "S"((long long)len)
                     : "memory");
    return rv;
}
#endif

/* CoCreateGuid: RFC 4122 v4 GUID from the kernel CSPRNG. There is
 * deliberately no fallback generator; if the kernel cannot supply 16
 * bytes the call fails and *pguid is left untouched. */
__declspec(dllexport) HRESULT CoCreateGuid(struct Guid* pguid)
{
    if (!pguid)
        return E_POINTER;
    unsigned char b[16];
    if (ole_sys_random_bytes(b, 16) != 16)
        return OLE_E_UUID_NO_ADDRESS;
    pguid->data1 =
        (unsigned int)b[0] | ((unsigned int)b[1] << 8) | ((unsigned int)b[2] << 16) | ((unsigned int)b[3] << 24);
    pguid->data2 = (unsigned short)((unsigned int)b[4] | ((unsigned int)b[5] << 8));
    pguid->data3 = (unsigned short)((((unsigned int)b[6] | ((unsigned int)b[7] << 8)) & 0x0FFFu) | 0x4000u); /* v4 */
    for (int i = 0; i < 8; ++i)
        pguid->data4[i] = b[8 + i];
    pguid->data4[0] = (unsigned char)((pguid->data4[0] & 0x3Fu) | 0x80u); /* RFC 4122 variant */
    return S_OK;
}

__declspec(dllexport) HRESULT CoCreateFreeThreadedMarshaler(void* punkOuter, void** ppunkMarshal)
{
    (void)punkOuter;
    if (ppunkMarshal)
        *ppunkMarshal = (void*)0;
    return E_NOTIMPL;
}

__declspec(dllexport) HRESULT PropVariantClear(void* pvar)
{
    if (!pvar)
        return S_OK;
    unsigned char* b = (unsigned char*)pvar;
    for (int i = 0; i < 24; ++i)
        b[i] = 0;
    return S_OK;
}

__declspec(dllexport) HRESULT PropVariantCopy(void* pvarDest, const void* pvarSrc)
{
    if (!pvarDest || !pvarSrc)
        return E_INVALIDARG;
    unsigned char* d = (unsigned char*)pvarDest;
    const unsigned char* s = (const unsigned char*)pvarSrc;
    for (int i = 0; i < 24; ++i)
        d[i] = s[i];
    return S_OK;
}

__declspec(dllexport) HRESULT OleSetClipboard(void* pDataObj)
{
    (void)pDataObj;
    return S_OK;
}

#if defined(__clang__)
#pragma clang attribute pop
#endif
