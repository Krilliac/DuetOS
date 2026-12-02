/*
 * userland/libs/ole32_32/ole32_32.c
 *
 * Freestanding DuetOS ole32.dll (i386 / PE32 companion) — COM
 * initialization, CoTaskMem allocator, GUID parsing/formatting,
 * PropVariant cleanup, and COM class-activation stubs.
 */

#include "../common/duet32_syscall.h"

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
#define REGDB_E_CLASSNOTREG ((HRESULT)0x80040154L)
#define CO_E_STRINGTOOLONG ((HRESULT)0x800401F3L)

#define DUET32_HEAP_VA 0x50000000u

typedef struct _GUID32
{
    DWORD Data1;
    WORD Data2;
    WORD Data3;
    BYTE Data4[8];
} GUID32;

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

// STUB: no 32-bit COM class registry yet; return REGDB_E_CLASSNOTREG cleanly.
__declspec(dllexport) HRESULT __stdcall CoCreateInstance(const GUID32* rclsid, void* pUnkOuter, DWORD dwClsContext,
                                                         const GUID32* riid, void** ppv)
{
    (void)rclsid;
    (void)pUnkOuter;
    (void)dwClsContext;
    (void)riid;
    if (ppv != (void**)0)
        *ppv = (void*)0;
    return REGDB_E_CLASSNOTREG;
}

__declspec(dllexport) HRESULT __stdcall CoCreateInstanceEx(const GUID32* rclsid, void* pUnkOuter, DWORD dwClsCtx,
                                                           void* pServerInfo, DWORD dwCount, void* pResults)
{
    (void)rclsid;
    (void)pUnkOuter;
    (void)dwClsCtx;
    (void)pServerInfo;
    (void)dwCount;
    (void)pResults;
    return REGDB_E_CLASSNOTREG;
}

__declspec(dllexport) HRESULT __stdcall CoGetClassObject(const GUID32* rclsid, DWORD dwClsContext, void* pvReserved,
                                                         const GUID32* riid, void** ppv)
{
    (void)rclsid;
    (void)dwClsContext;
    (void)pvReserved;
    (void)riid;
    if (ppv != (void**)0)
        *ppv = (void*)0;
    return REGDB_E_CLASSNOTREG;
}

__declspec(dllexport) HRESULT __stdcall CoRegisterClassObject(const GUID32* rclsid, void* pUnk, DWORD dwClsContext,
                                                              DWORD flags, DWORD* lpdwRegister)
{
    (void)rclsid;
    (void)pUnk;
    (void)dwClsContext;
    (void)flags;
    if (lpdwRegister != (DWORD*)0)
        *lpdwRegister = 1u;
    return S_OK;
}

__declspec(dllexport) HRESULT __stdcall CoRevokeClassObject(DWORD dwRegister)
{
    (void)dwRegister;
    return S_OK;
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
