/*
 * userland/libs/ole32_32/ole32_32.c
 *
 * Freestanding DuetOS ole32.dll (i386 / PE32 companion) — COM
 * initialization, CoTaskMem allocator, GUID parsing/formatting,
 * PropVariant cleanup, and the COM class registry / activation path
 * (CoRegisterClassObject, CoGetClassObject, CoCreateInstance[Ex]).
 */

#include "../common/duet32_syscall.h"
#include "ole32_32_clsreg.h"

typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned short WCHAR;
typedef unsigned int DWORD;
typedef unsigned int ULONG;
typedef unsigned int SIZE_T;
typedef int HRESULT;

#define S_OK ((HRESULT)0x00000000L)
#define E_INVALIDARG ((HRESULT)0x80070057L)
#define E_OUTOFMEMORY ((HRESULT)0x8007000EL)
#define E_NOINTERFACE ((HRESULT)0x80004002L)
#define E_UNEXPECTED ((HRESULT)0x8000FFFFL)
#define E_POINTER OLE32_E_POINTER
#define REGDB_E_CLASSNOTREG OLE32_REGDB_E_CLASSNOTREG
#define CO_S_NOTALLINTERFACES OLE32_CO_S_NOTALLINTERFACES
#define CLSCTX_INPROC_SERVER OLE32_CLSCTX_INPROC_SERVER
#define CLSCTX_INPROC_HANDLER OLE32_CLSCTX_INPROC_HANDLER
#define CO_E_STRINGTOOLONG ((HRESULT)0x800401F3L)

#define DUET32_HEAP_VA 0x50000000u

/* GUID layout + the COM class registry's pure logic (HRESULT values, CLSID
 * key spelling, the class-object table) live in ole32_32_clsreg.h so the
 * hosted unit test can pin them without a PE32 process. */
typedef Ole32Guid GUID32;

__declspec(dllexport) HRESULT __stdcall CoInitialize(void* pvReserved)
{
    (void)pvReserved;
    return S_OK;
}

__declspec(dllexport) HRESULT __stdcall CoInitializeEx(void* pvReserved, DWORD dwCoInit)
{
    (void)pvReserved;
    (void)dwCoInit;
    return S_OK;
}

__declspec(dllexport) void __stdcall CoUninitialize(void) {}

__declspec(dllexport) HRESULT __stdcall OleInitialize(void* pvReserved)
{
    (void)pvReserved;
    return S_OK;
}

__declspec(dllexport) void __stdcall OleUninitialize(void) {}

__declspec(dllexport) HRESULT __stdcall CoInitializeSecurity(void* pSecDesc, int cAuthSvc, void* asAuthSvc,
                                                             void* pReserved1, DWORD dwAuthnLevel, DWORD dwImpLevel,
                                                             void* pAuthList, DWORD dwCapabilities, void* pReserved3)
{
    (void)pSecDesc;
    (void)cAuthSvc;
    (void)asAuthSvc;
    (void)pReserved1;
    (void)dwAuthnLevel;
    (void)dwImpLevel;
    (void)pAuthList;
    (void)dwCapabilities;
    (void)pReserved3;
    return S_OK;
}

__declspec(dllexport) void* __stdcall CoTaskMemAlloc(SIZE_T cb)
{
    if (cb == 0)
        cb = 1;
    return (void*)(ULONG)duet_syscall2(194 /* SYS_HEAPEX_ALLOC */, DUET32_HEAP_VA, cb);
}

__declspec(dllexport) void __stdcall CoTaskMemFree(void* pv)
{
    if (pv != (void*)0)
        duet_syscall2(195 /* SYS_HEAPEX_FREE */, DUET32_HEAP_VA, (ULONG)pv);
}

__declspec(dllexport) void* __stdcall CoTaskMemRealloc(void* pv, SIZE_T cb)
{
    return (void*)(ULONG)duet_syscall3(197 /* SYS_HEAPEX_REALLOC */, DUET32_HEAP_VA, (ULONG)pv, cb);
}

static int hex_val(WCHAR c)
{
    if (c >= '0' && c <= '9')
        return (int)(c - '0');
    if (c >= 'a' && c <= 'f')
        return 10 + (int)(c - 'a');
    if (c >= 'A' && c <= 'F')
        return 10 + (int)(c - 'A');
    return -1;
}

static int parse_hex_u32(const WCHAR* s, int digits, DWORD* out)
{
    DWORD v = 0;
    for (int i = 0; i < digits; ++i)
    {
        int h = hex_val(s[i]);
        if (h < 0)
            return 0;
        v = (v << 4) | (DWORD)h;
    }
    *out = v;
    return 1;
}

/* Parse "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" or bare GUID. */
__declspec(dllexport) HRESULT __stdcall IIDFromString(const WCHAR* lpsz, GUID32* lpiid)
{
    if (lpsz == (const WCHAR*)0 || lpiid == (GUID32*)0)
        return E_INVALIDARG;
    const WCHAR* p = lpsz;
    if (*p == '{')
        ++p;
    DWORD d1 = 0, d2 = 0, d3 = 0;
    if (!parse_hex_u32(p, 8, &d1) || p[8] != '-')
        return CO_E_STRINGTOOLONG;
    p += 9;
    if (!parse_hex_u32(p, 4, &d2) || p[4] != '-')
        return CO_E_STRINGTOOLONG;
    p += 5;
    if (!parse_hex_u32(p, 4, &d3) || p[4] != '-')
        return CO_E_STRINGTOOLONG;
    p += 5;
    BYTE d4[8];
    for (int i = 0; i < 2; ++i)
    {
        DWORD b = 0;
        if (!parse_hex_u32(p, 2, &b))
            return CO_E_STRINGTOOLONG;
        d4[i] = (BYTE)b;
        p += 2;
    }
    if (*p != '-')
        return CO_E_STRINGTOOLONG;
    ++p;
    for (int i = 2; i < 8; ++i)
    {
        DWORD b = 0;
        if (!parse_hex_u32(p, 2, &b))
            return CO_E_STRINGTOOLONG;
        d4[i] = (BYTE)b;
        p += 2;
    }
    lpiid->Data1 = d1;
    lpiid->Data2 = (WORD)d2;
    lpiid->Data3 = (WORD)d3;
    for (int i = 0; i < 8; ++i)
        lpiid->Data4[i] = d4[i];
    return S_OK;
}

__declspec(dllexport) HRESULT __stdcall CLSIDFromString(const WCHAR* lpsz, GUID32* pclsid)
{
    return IIDFromString(lpsz, pclsid);
}

static void put_hex_w(WCHAR* dst, DWORD val, int digits)
{
    static const char kHex[] = "0123456789ABCDEF";
    for (int i = digits - 1; i >= 0; --i)
    {
        dst[i] = (WCHAR)(unsigned char)kHex[val & 0xFu];
        val >>= 4;
    }
}

__declspec(dllexport) int __stdcall StringFromGUID2(const GUID32* rguid, WCHAR* lpsz, int cchMax)
{
    if (rguid == (const GUID32*)0 || lpsz == (WCHAR*)0 || cchMax < 39)
        return 0;
    WCHAR* p = lpsz;
    *p++ = '{';
    put_hex_w(p, rguid->Data1, 8);
    p += 8;
    *p++ = '-';
    put_hex_w(p, rguid->Data2, 4);
    p += 4;
    *p++ = '-';
    put_hex_w(p, rguid->Data3, 4);
    p += 4;
    *p++ = '-';
    put_hex_w(p, rguid->Data4[0], 2);
    p += 2;
    put_hex_w(p, rguid->Data4[1], 2);
    p += 2;
    *p++ = '-';
    for (int i = 2; i < 8; ++i)
    {
        put_hex_w(p, rguid->Data4[i], 2);
        p += 2;
    }
    *p++ = '}';
    *p = 0;
    return 39;
}

__declspec(dllexport) HRESULT __stdcall StringFromIID(const GUID32* rclsid, WCHAR** lplpsz)
{
    if (rclsid == (const GUID32*)0 || lplpsz == (WCHAR**)0)
        return E_INVALIDARG;
    WCHAR* buf = (WCHAR*)CoTaskMemAlloc(39u * sizeof(WCHAR));
    if (buf == (WCHAR*)0)
        return E_OUTOFMEMORY;
    StringFromGUID2(rclsid, buf, 39);
    *lplpsz = buf;
    return S_OK;
}

__declspec(dllexport) HRESULT __stdcall StringFromCLSID(const GUID32* rclsid, WCHAR** lplpsz)
{
    return StringFromIID(rclsid, lplpsz);
}

static DWORD g_guid_seq = 0x13572468u;

__declspec(dllexport) HRESULT __stdcall CoCreateGuid(GUID32* pguid)
{
    if (pguid == (GUID32*)0)
        return E_INVALIDARG;
    BYTE buf[16];
    int got = duet_syscall2(212 /* SYS_RANDOM_BYTES */, (ULONG)buf, 16u);
    if (got != 16)
    {
        DWORD s = ++g_guid_seq ^ (DWORD)duet_syscall0(13 /* SYS_PERF_COUNTER */);
        for (int i = 0; i < 16; ++i)
        {
            s = s * 1664525u + 1013904223u;
            buf[i] = (BYTE)(s >> 24);
        }
    }
    buf[6] = (BYTE)((buf[6] & 0x0Fu) | 0x40u); /* RFC 4122 v4 */
    buf[8] = (BYTE)((buf[8] & 0x3Fu) | 0x80u);
    pguid->Data1 = (DWORD)buf[0] | ((DWORD)buf[1] << 8) | ((DWORD)buf[2] << 16) | ((DWORD)buf[3] << 24);
    pguid->Data2 = (WORD)((WORD)buf[4] | ((WORD)buf[5] << 8));
    pguid->Data3 = (WORD)((WORD)buf[6] | ((WORD)buf[7] << 8));
    for (int i = 0; i < 8; ++i)
        pguid->Data4[i] = buf[8 + i];
    return S_OK;
}

__declspec(dllexport) HRESULT __stdcall PropVariantClear(void* pvar)
{
    if (pvar == (void*)0)
        return E_INVALIDARG;
    WORD vt = *(WORD*)pvar;
    if (vt == 30u /* VT_LPSTR */ || vt == 31u /* VT_LPWSTR */)
    {
        void* p = *(void**)((BYTE*)pvar + 8);
        if (p != (void*)0)
            CoTaskMemFree(p);
    }
    BYTE* b = (BYTE*)pvar;
    for (int i = 0; i < 16; ++i)
        b[i] = 0;
    return S_OK;
}

__declspec(dllexport) HRESULT __stdcall PropVariantCopy(void* pvarDest, const void* pvarSrc)
{
    if (pvarDest == (void*)0 || pvarSrc == (const void*)0)
        return E_INVALIDARG;
    BYTE* d = (BYTE*)pvarDest;
    const BYTE* s = (const BYTE*)pvarSrc;
    for (int i = 0; i < 16; ++i)
        d[i] = s[i];
    return S_OK;
}

/* ------------------------------------------------------------------
 * COM class registry and activation
 *
 * Three layers, searched in this order by CoGetClassObject:
 *   1. The process-local class-object table filled by
 *      CoRegisterClassObject (ole32_32_clsreg.h owns the table logic).
 *   2. The registry: HKCR\CLSID\{...}\InprocServer32's default value
 *      names a DLL, which is loaded and asked for its
 *      DllGetClassObject export.
 *   3. Nothing -> REGDB_E_CLASSNOTREG.
 *
 * Every COM interface method on i386 is __stdcall with `this` as the
 * first stack argument (callee pops), so the vtables below are spelled
 * with __stdcall function pointers. Calling one with the default
 * (cdecl) convention would leave the stack unbalanced after every
 * activation.
 *
 * The registry is read straight through SYS_REGISTRY (130), the same
 * kernel registry advapi32_32 writes to — ole32 must not import
 * advapi32 (the freestanding PE32 DLLs link without imports), and the
 * syscall is the single source of truth for the key tree anyway.
 * ------------------------------------------------------------------ */

typedef struct IUnknown32Vtbl IUnknown32Vtbl;
typedef struct IUnknown32
{
    const IUnknown32Vtbl* lpVtbl;
} IUnknown32;
struct IUnknown32Vtbl
{
    HRESULT(__stdcall* QueryInterface)(void* This, const GUID32* riid, void** ppv);
    ULONG(__stdcall* AddRef)(void* This);
    ULONG(__stdcall* Release)(void* This);
};

typedef struct IClassFactory32Vtbl IClassFactory32Vtbl;
typedef struct IClassFactory32
{
    const IClassFactory32Vtbl* lpVtbl;
} IClassFactory32;
struct IClassFactory32Vtbl
{
    HRESULT(__stdcall* QueryInterface)(void* This, const GUID32* riid, void** ppv);
    ULONG(__stdcall* AddRef)(void* This);
    ULONG(__stdcall* Release)(void* This);
    HRESULT(__stdcall* CreateInstance)(void* This, void* pUnkOuter, const GUID32* riid, void** ppv);
    HRESULT(__stdcall* LockServer)(void* This, int fLock);
};

typedef HRESULT(__stdcall* DllGetClassObjectFn)(const GUID32* rclsid, const GUID32* riid, void** ppv);

static const GUID32 kIID_IUnknown = {
    0x00000000u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const GUID32 kIID_IClassFactory = {
    0x00000001u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};

static Ole32ClassTable g_classes;
static volatile int g_classes_lock;

static void classes_lock(void)
{
    while (__atomic_exchange_n(&g_classes_lock, 1, __ATOMIC_ACQUIRE) != 0)
        (void)duet_syscall0(3 /* SYS_YIELD */);
}

static void classes_unlock(void)
{
    __atomic_store_n(&g_classes_lock, 0, __ATOMIC_RELEASE);
}

/* Read HKCR\<subpath>'s default value as an ASCII string. The kernel
 * stores REG_SZ payloads as narrow bytes (see advapi32_32_reg.c), so no
 * transcode is needed here. Returns the string length, 0 on any miss. */
#define OLE32_HKEY_CLASSES_ROOT 0x80000000u
static unsigned ole32_reg_default_value(const char* subpath, char* out, unsigned cap)
{
    /* The kernel writes the key handle as a u64 and the query result
     * as a packed {type, size} u64 — stage both as u32 pairs so no
     * 64-bit local forces an EBP frame into a TU that issues the
     * six-argument duet_syscall6 below. */
    unsigned slot[2] = {0, 0};
    const int orv = duet_syscall4(130 /* SYS_REGISTRY */, 1u /* kOpOpenKey */, OLE32_HKEY_CLASSES_ROOT,
                                  (unsigned)(unsigned long)subpath, (unsigned)(unsigned long)slot);
    if (orv != 0)
        return 0;
    unsigned packed[2] = {0, 0};
    const int qrv = duet_syscall6(130 /* SYS_REGISTRY */, 3u /* kOpQueryValue */, slot[0], (unsigned)(unsigned long)"",
                                  (unsigned)(unsigned long)out, cap - 1u, (unsigned)(unsigned long)packed);
    (void)duet_syscall2(130 /* SYS_REGISTRY */, 2u /* kOpClose */, slot[0]);
    if (qrv != 0)
        return 0;
    if (packed[0] != 1u /* REG_SZ */ && packed[0] != 2u /* REG_EXPAND_SZ */)
        return 0;
    unsigned n = packed[1];
    if (n > cap - 1u)
        n = cap - 1u;
    out[n] = '\0';
    unsigned len = 0;
    while (out[len] != '\0')
        ++len;
    return len;
}

/* InprocServer32 resolution: registry -> DLL -> DllGetClassObject.
 *
 * GAP: the DLL is found by BASE NAME through the loader's
 * SYS_DLL_BASE_BY_NAME (already-preloaded) and then
 * SYS_DLL_LOAD_FROM_PATH (runtime load from /lib). The runtime-load
 * half is wired but has no PE32 in-proc server fixture to exercise it
 * yet; an already-loaded server (or a registry miss) is the covered
 * path. No ThreadingModel handling, no class-object caching: every
 * miss re-reads the registry. */
static HRESULT ole32_inproc_class_object(const GUID32* clsid, const GUID32* riid, void** ppv)
{
    char key[64];
    if (Ole32FormatInprocKey(clsid, key, (unsigned)sizeof(key)) == 0)
        return REGDB_E_CLASSNOTREG;
    char value[260];
    if (ole32_reg_default_value(key, value, (unsigned)sizeof(value)) == 0)
        return REGDB_E_CLASSNOTREG;
    char dll[128];
    const unsigned dlen = Ole32InprocBaseName(value, dll, (unsigned)sizeof(dll));
    if (dlen == 0)
        return REGDB_E_CLASSNOTREG;
    unsigned base = (unsigned)duet_syscall3(172 /* SYS_DLL_BASE_BY_NAME */, (unsigned)(unsigned long)dll, dlen, 0);
    if (base == 0)
        base = (unsigned)duet_syscall2(205 /* SYS_DLL_LOAD_FROM_PATH */, (unsigned)(unsigned long)dll, dlen);
    if (base == 0)
        return REGDB_E_CLASSNOTREG;
    const unsigned proc =
        (unsigned)duet_syscall2(57 /* SYS_DLL_PROC_ADDRESS */, base, (unsigned)(unsigned long)"DllGetClassObject");
    if (proc == 0)
        return REGDB_E_CLASSNOTREG;
    return ((DllGetClassObjectFn)(unsigned long)proc)(clsid, riid, ppv);
}

__declspec(dllexport) HRESULT __stdcall CoGetClassObject(const GUID32* rclsid, DWORD dwClsContext, void* pvReserved,
                                                         const GUID32* riid, void** ppv)
{
    (void)pvReserved; /* GAP: COSERVERINFO — no remote activation */
    if (ppv == (void**)0)
        return E_POINTER;
    *ppv = (void*)0;
    if (rclsid == (const GUID32*)0 || riid == (const GUID32*)0)
        return E_INVALIDARG;

    /* Registered class objects win. The AddRef is taken under the lock
     * so a racing CoRevokeClassObject cannot Release the table's
     * reference out from under it; the QueryInterface and the matching
     * Release happen outside it. A class object's AddRef must therefore
     * not re-enter CoRegisterClassObject / CoRevokeClassObject. */
    classes_lock();
    void* factory = Ole32ClassLookup(&g_classes, rclsid, dwClsContext);
    if (factory != (void*)0)
        (void)((IUnknown32*)factory)->lpVtbl->AddRef(factory);
    classes_unlock();
    if (factory != (void*)0)
    {
        const HRESULT hr = ((IUnknown32*)factory)->lpVtbl->QueryInterface(factory, riid, ppv);
        (void)((IUnknown32*)factory)->lpVtbl->Release(factory);
        if (hr < 0)
            *ppv = (void*)0;
        return hr;
    }

    if (dwClsContext == 0 || (dwClsContext & (CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER)) != 0)
    {
        const HRESULT hr = ole32_inproc_class_object(rclsid, riid, ppv);
        if (hr < 0)
            *ppv = (void*)0;
        return hr;
    }
    return REGDB_E_CLASSNOTREG;
}

__declspec(dllexport) HRESULT __stdcall CoCreateInstance(const GUID32* rclsid, void* pUnkOuter, DWORD dwClsContext,
                                                         const GUID32* riid, void** ppv)
{
    if (ppv == (void**)0)
        return E_POINTER;
    *ppv = (void*)0;
    if (rclsid == (const GUID32*)0 || riid == (const GUID32*)0)
        return E_INVALIDARG;
    void* cf = (void*)0;
    HRESULT hr = CoGetClassObject(rclsid, dwClsContext, (void*)0, &kIID_IClassFactory, &cf);
    if (hr < 0)
        return hr;
    if (cf == (void*)0)
        return REGDB_E_CLASSNOTREG;
    hr = ((IClassFactory32*)cf)->lpVtbl->CreateInstance(cf, pUnkOuter, riid, ppv);
    (void)((IClassFactory32*)cf)->lpVtbl->Release(cf);
    if (hr < 0)
        *ppv = (void*)0;
    return hr;
}

/* MULTI_QI as laid out by the 32-bit SDK: { const IID* pIID;
 * IUnknown* pItf; HRESULT hr; } — 12 bytes. */
typedef struct MULTI_QI32
{
    const GUID32* pIID;
    void* pItf;
    HRESULT hr;
} MULTI_QI32;

/* GAP: `pServerInfo` (COSERVERINFO / remote machine) is ignored —
 * activation is always local, in-process. */
__declspec(dllexport) HRESULT __stdcall CoCreateInstanceEx(const GUID32* rclsid, void* pUnkOuter, DWORD dwClsCtx,
                                                           void* pServerInfo, DWORD dwCount, void* pResults)
{
    (void)pServerInfo;
    MULTI_QI32* qi = (MULTI_QI32*)pResults;
    if (dwCount == 0 || qi == (MULTI_QI32*)0)
        return E_INVALIDARG;
    for (DWORD i = 0; i < dwCount; ++i)
    {
        qi[i].pItf = (void*)0;
        qi[i].hr = E_NOINTERFACE;
    }
    void* unk = (void*)0;
    const HRESULT hr = CoCreateInstance(rclsid, pUnkOuter, dwClsCtx, &kIID_IUnknown, &unk);
    if (hr < 0 || unk == (void*)0)
    {
        const HRESULT fail_hr = (hr < 0) ? hr : E_UNEXPECTED;
        for (DWORD i = 0; i < dwCount; ++i)
            qi[i].hr = fail_hr;
        return fail_hr;
    }
    DWORD ok = 0;
    for (DWORD i = 0; i < dwCount; ++i)
    {
        if (qi[i].pIID == (const GUID32*)0)
        {
            qi[i].hr = E_INVALIDARG;
            continue;
        }
        qi[i].hr = ((IUnknown32*)unk)->lpVtbl->QueryInterface(unk, qi[i].pIID, &qi[i].pItf);
        if (qi[i].hr < 0)
            qi[i].pItf = (void*)0;
        else
            ++ok;
    }
    (void)((IUnknown32*)unk)->lpVtbl->Release(unk);
    if (ok == dwCount)
        return S_OK;
    return ok == 0 ? E_NOINTERFACE : CO_S_NOTALLINTERFACES;
}

/* The table takes its own reference on the class object (as real COM
 * does) and drops it in CoRevokeClassObject, so the registrant may
 * Release its own reference straight after registering. */
__declspec(dllexport) HRESULT __stdcall CoRegisterClassObject(const GUID32* rclsid, void* pUnk, DWORD dwClsContext,
                                                              DWORD flags, DWORD* lpdwRegister)
{
    if (lpdwRegister != (DWORD*)0)
        *lpdwRegister = 0;
    if (rclsid == (const GUID32*)0 || pUnk == (void*)0 || lpdwRegister == (DWORD*)0)
        return E_INVALIDARG;
    /* Retain the table's reference BEFORE publishing into g_classes so a
     * concurrent CoRevokeClassObject cannot observe the entry and call
     * Release on an un-incremented refcount. Keep AddRef/Release outside
     * classes_lock so re-entrant COM objects cannot self-deadlock. */
    (void)((IUnknown32*)pUnk)->lpVtbl->AddRef(pUnk);
    unsigned cookie = 0;
    classes_lock();
    const HRESULT hr = Ole32ClassRegister(&g_classes, rclsid, pUnk, dwClsContext, flags, &cookie);
    classes_unlock();
    if (hr < 0)
    {
        (void)((IUnknown32*)pUnk)->lpVtbl->Release(pUnk);
        return hr;
    }
    *lpdwRegister = cookie;
    return hr;
}

__declspec(dllexport) HRESULT __stdcall CoRevokeClassObject(DWORD dwRegister)
{
    void* factory = (void*)0;
    classes_lock();
    const HRESULT hr = Ole32ClassRevoke(&g_classes, dwRegister, &factory);
    classes_unlock();
    if (hr < 0)
        return hr;
    if (factory != (void*)0)
        (void)((IUnknown32*)factory)->lpVtbl->Release(factory);
    return hr;
}

__declspec(dllexport) void __stdcall CoFreeUnusedLibraries(void) {}

__declspec(dllexport) HRESULT __stdcall CoWaitForMultipleHandles(DWORD dwFlags, DWORD dwTimeout, ULONG cHandles,
                                                                 void** pHandles, DWORD* lpdwIndex)
{
    (void)dwFlags;
    (void)dwTimeout;
    (void)cHandles;
    (void)pHandles;
    if (lpdwIndex != (DWORD*)0)
        *lpdwIndex = 0u;
    return S_OK;
}
