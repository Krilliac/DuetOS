/*
 * userland/libs/imm32_32/imm32_32.c — DuetOS imm32.dll (PE32 i386 companion).
 *
 * Input Method Editor stubs for 32-bit Win32 games (Classic WoW 1.12.1).
 *
 * Build: tools/build/build-stub-32-dll.sh (base 0x102C0000).
 */

typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef int BOOL;
typedef int LONG;
typedef void* HWND;
typedef void* HIMC;

__declspec(dllexport) HIMC __stdcall ImmGetContext(HWND hwnd)
{
    (void)hwnd;
    return (HIMC)0;
}

__declspec(dllexport) BOOL __stdcall ImmReleaseContext(HWND hwnd, HIMC himc)
{
    (void)hwnd;
    (void)himc;
    return 1;
}

__declspec(dllexport) HIMC __stdcall ImmAssociateContext(HWND hwnd, HIMC himc)
{
    (void)hwnd;
    (void)himc;
    return (HIMC)0;
}

__declspec(dllexport) BOOL __stdcall ImmAssociateContextEx(HWND hwnd, HIMC himc, DWORD flags)
{
    (void)hwnd;
    (void)himc;
    (void)flags;
    return 1;
}

__declspec(dllexport) LONG __stdcall ImmGetCompositionStringA(HIMC himc, DWORD index, void* buf, DWORD len)
{
    (void)himc;
    (void)index;
    (void)buf;
    (void)len;
    return 0;
}

__declspec(dllexport) LONG __stdcall ImmGetCompositionStringW(HIMC himc, DWORD index, void* buf, DWORD len)
{
    (void)himc;
    (void)index;
    (void)buf;
    (void)len;
    return 0;
}

__declspec(dllexport) DWORD __stdcall ImmGetCandidateListA(HIMC himc, DWORD deIndex, void* lpCandList, DWORD dwBufLen)
{
    (void)himc;
    (void)deIndex;
    (void)lpCandList;
    (void)dwBufLen;
    return 0u;
}

__declspec(dllexport) DWORD __stdcall ImmGetCandidateListW(HIMC himc, DWORD deIndex, void* lpCandList, DWORD dwBufLen)
{
    (void)himc;
    (void)deIndex;
    (void)lpCandList;
    (void)dwBufLen;
    return 0u;
}

__declspec(dllexport) BOOL __stdcall ImmGetConversionStatus(HIMC himc, DWORD* lpfdwConversion, DWORD* lpfdwSentence)
{
    (void)himc;
    if (lpfdwConversion)
        *lpfdwConversion = 0u;
    if (lpfdwSentence)
        *lpfdwSentence = 0u;
    return 0;
}

__declspec(dllexport) BOOL __stdcall ImmSetConversionStatus(HIMC himc, DWORD fdwConversion, DWORD fdwSentence)
{
    (void)himc;
    (void)fdwConversion;
    (void)fdwSentence;
    return 0;
}

__declspec(dllexport) BOOL __stdcall ImmNotifyIME(HIMC himc, DWORD dwAction, DWORD dwIndex, DWORD dwValue)
{
    (void)himc;
    (void)dwAction;
    (void)dwIndex;
    (void)dwValue;
    return 0;
}

__declspec(dllexport) BOOL __stdcall ImmSetCompositionWindow(HIMC himc, const void* lpCompForm)
{
    (void)himc;
    (void)lpCompForm;
    return 1;
}

__declspec(dllexport) BOOL __stdcall ImmSetCandidateWindow(HIMC himc, const void* lpCandidate)
{
    (void)himc;
    (void)lpCandidate;
    return 1;
}

__declspec(dllexport) BOOL __stdcall ImmGetOpenStatus(HIMC himc)
{
    (void)himc;
    return 0;
}

__declspec(dllexport) BOOL __stdcall ImmSetOpenStatus(HIMC himc, BOOL open)
{
    (void)himc;
    (void)open;
    return 0;
}

__declspec(dllexport) HWND __stdcall ImmGetDefaultIMEWnd(HWND hwnd)
{
    return hwnd;
}

__declspec(dllexport) BOOL __stdcall ImmIsIME(void* hkl)
{
    (void)hkl;
    return 0;
}

__declspec(dllexport) DWORD __stdcall ImmGetProperty(void* hkl, DWORD fdwIndex)
{
    (void)hkl;
    (void)fdwIndex;
    return 0u;
}

__declspec(dllexport) UINT __stdcall ImmGetDescriptionA(void* hkl, char* lpszDescription, UINT uBufLen)
{
    (void)hkl;
    if (lpszDescription && uBufLen > 0u)
        lpszDescription[0] = '\0';
    return 0u;
}

__declspec(dllexport) UINT __stdcall ImmGetDescriptionW(void* hkl, unsigned short* lpszDescription, UINT uBufLen)
{
    (void)hkl;
    if (lpszDescription && uBufLen > 0u)
        lpszDescription[0] = 0u;
    return 0u;
}
