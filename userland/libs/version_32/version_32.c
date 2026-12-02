/*
 * userland/libs/version_32/version_32.c
 *
 * Freestanding DuetOS version.dll (i386 / PE32 companion) —
 * GetFileVersionInfoSize / GetFileVersionInfo / VerQueryValue.
 */

#include "../common/duet32_syscall.h"

typedef unsigned short WCHAR;
typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef int BOOL;

typedef struct _VS_FIXEDFILEINFO32
{
    DWORD dwSignature;
    DWORD dwStrucVersion;
    DWORD dwFileVersionMS;
    DWORD dwFileVersionLS;
    DWORD dwProductVersionMS;
    DWORD dwProductVersionLS;
    DWORD dwFileFlagsMask;
    DWORD dwFileFlags;
    DWORD dwFileOS;
    DWORD dwFileType;
    DWORD dwFileSubtype;
    DWORD dwFileDateMS;
    DWORD dwFileDateLS;
} VS_FIXEDFILEINFO32;

__declspec(dllexport) DWORD __stdcall GetFileVersionInfoSizeA(const char* lptstrFilename, DWORD* lpdwHandle)
{
    (void)lptstrFilename;
    if (lpdwHandle != (DWORD*)0)
        *lpdwHandle = 0u;
    return (DWORD)sizeof(VS_FIXEDFILEINFO32);
}

__declspec(dllexport) DWORD __stdcall GetFileVersionInfoSizeW(const WCHAR* lptstrFilename, DWORD* lpdwHandle)
{
    (void)lptstrFilename;
    if (lpdwHandle != (DWORD*)0)
        *lpdwHandle = 0u;
    return (DWORD)sizeof(VS_FIXEDFILEINFO32);
}

__declspec(dllexport) DWORD __stdcall GetFileVersionInfoSizeExA(DWORD dwFlags, const char* lpwstrFilename,
                                                                DWORD* lpdwHandle)
{
    (void)dwFlags;
    return GetFileVersionInfoSizeA(lpwstrFilename, lpdwHandle);
}

__declspec(dllexport) DWORD __stdcall GetFileVersionInfoSizeExW(DWORD dwFlags, const WCHAR* lpwstrFilename,
                                                                DWORD* lpdwHandle)
{
    (void)dwFlags;
    return GetFileVersionInfoSizeW(lpwstrFilename, lpdwHandle);
}

static void fill_fixed_info(VS_FIXEDFILEINFO32* fi)
{
    fi->dwSignature = 0xFEEF04BDu;
    fi->dwStrucVersion = 0x00010000u;
    fi->dwFileVersionMS = 0x000A0000u; /* 10.0 */
    fi->dwFileVersionLS = 0x4A650000u; /* 19045.0 */
    fi->dwProductVersionMS = 0x000A0000u;
    fi->dwProductVersionLS = 0x4A650000u;
    fi->dwFileFlagsMask = 0x3Fu;
    fi->dwFileFlags = 0u;
    fi->dwFileOS = 0x00040004u; /* VOS_NT_WINDOWS32 */
    fi->dwFileType = 1u;        /* VFT_APP */
    fi->dwFileSubtype = 0u;
    fi->dwFileDateMS = 0u;
    fi->dwFileDateLS = 0u;
}

__declspec(dllexport) BOOL __stdcall GetFileVersionInfoA(const char* lptstrFilename, DWORD dwHandle, DWORD dwLen,
                                                         void* lpData)
{
    (void)lptstrFilename;
    (void)dwHandle;
    if (lpData == (void*)0 || dwLen < sizeof(VS_FIXEDFILEINFO32))
        return 0;
    fill_fixed_info((VS_FIXEDFILEINFO32*)lpData);
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetFileVersionInfoW(const WCHAR* lptstrFilename, DWORD dwHandle, DWORD dwLen,
                                                         void* lpData)
{
    (void)lptstrFilename;
    (void)dwHandle;
    if (lpData == (void*)0 || dwLen < sizeof(VS_FIXEDFILEINFO32))
        return 0;
    fill_fixed_info((VS_FIXEDFILEINFO32*)lpData);
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetFileVersionInfoExA(DWORD dwFlags, const char* lpwstrFilename, DWORD dwHandle,
                                                           DWORD dwLen, void* lpData)
{
    (void)dwFlags;
    return GetFileVersionInfoA(lpwstrFilename, dwHandle, dwLen, lpData);
}

__declspec(dllexport) BOOL __stdcall GetFileVersionInfoExW(DWORD dwFlags, const WCHAR* lpwstrFilename, DWORD dwHandle,
                                                           DWORD dwLen, void* lpData)
{
    (void)dwFlags;
    return GetFileVersionInfoW(lpwstrFilename, dwHandle, dwLen, lpData);
}

__declspec(dllexport) BOOL __stdcall VerQueryValueA(const void* pBlock, const char* lpSubBlock, void** lplpBuffer,
                                                    UINT* puLen)
{
    if (pBlock == (const void*)0 || lpSubBlock == (const char*)0 || lplpBuffer == (void**)0)
        return 0;
    if (lpSubBlock[0] == '\\' && lpSubBlock[1] == '\0')
    {
        *lplpBuffer = (void*)pBlock;
        if (puLen != (UINT*)0)
            *puLen = (UINT)sizeof(VS_FIXEDFILEINFO32);
        return 1;
    }
    static DWORD kTranslation = 0x04B00409u; /* US English, Unicode */
    static const char kDuetStr[] = "DuetOS";
    if (lpSubBlock[0] == '\\' && (lpSubBlock[1] == 'V' || lpSubBlock[1] == 'v'))
    {
        *lplpBuffer = (void*)&kTranslation;
        if (puLen != (UINT*)0)
            *puLen = sizeof(kTranslation);
        return 1;
    }
    *lplpBuffer = (void*)kDuetStr;
    if (puLen != (UINT*)0)
        *puLen = sizeof(kDuetStr);
    return 1;
}

__declspec(dllexport) BOOL __stdcall VerQueryValueW(const void* pBlock, const WCHAR* lpSubBlock, void** lplpBuffer,
                                                    UINT* puLen)
{
    if (pBlock == (const void*)0 || lpSubBlock == (const WCHAR*)0 || lplpBuffer == (void**)0)
        return 0;
    if (lpSubBlock[0] == '\\' && lpSubBlock[1] == 0)
    {
        *lplpBuffer = (void*)pBlock;
        if (puLen != (UINT*)0)
            *puLen = (UINT)sizeof(VS_FIXEDFILEINFO32);
        return 1;
    }
    static DWORD kTranslation = 0x04B00409u;
    static const WCHAR kDuetStrW[] = {'D', 'u', 'e', 't', 'O', 'S', 0};
    if (lpSubBlock[0] == '\\' && (lpSubBlock[1] == 'V' || lpSubBlock[1] == 'v'))
    {
        *lplpBuffer = (void*)&kTranslation;
        if (puLen != (UINT*)0)
            *puLen = sizeof(kTranslation);
        return 1;
    }
    *lplpBuffer = (void*)kDuetStrW;
    if (puLen != (UINT*)0)
        *puLen = (UINT)(sizeof(kDuetStrW) / sizeof(WCHAR));
    return 1;
}
