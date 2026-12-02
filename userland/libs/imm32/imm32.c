/*
 * userland/libs/imm32/imm32.c — DuetOS Input Method Manager DLL (imm32.dll).
 *
 * Provides clean per-window HIMC association and closed-IME state for
 * UnityPlayer.dll, SDL2.dll, VNGame.exe, and Win32 GUI apps.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10370000).
 */

typedef unsigned char BYTE;
typedef unsigned short wchar_t16;
typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef int BOOL;
typedef long LONG;
typedef void* HANDLE;
typedef void* HWND;
typedef void* HIMC;
typedef void* HKL;

#ifndef NULL
#define NULL ((void*)0)
#endif

#define IMM_DEFAULT_HIMC ((HIMC)0x494D4301ULL)
#define IMM_ASSOC_CAP 16

typedef struct
{
    HWND hwnd;
    HIMC himc;
    int set;
} ImmAssoc;

static ImmAssoc g_imm_assoc[IMM_ASSOC_CAP];

static void imm_zero(void* dst, unsigned int n)
{
    volatile BYTE* p = (volatile BYTE*)dst;
    for (unsigned int i = 0; i < n; ++i)
        p[i] = 0;
}

__declspec(dllexport) HIMC ImmCreateContext(void)
{
    return IMM_DEFAULT_HIMC;
}

__declspec(dllexport) BOOL ImmDestroyContext(HIMC himc)
{
    (void)himc;
    return 1;
}

__declspec(dllexport) HIMC ImmGetContext(HWND hwnd)
{
    if (!hwnd)
        return NULL;
    for (int i = 0; i < IMM_ASSOC_CAP; ++i)
    {
        if (g_imm_assoc[i].set && g_imm_assoc[i].hwnd == hwnd)
            return g_imm_assoc[i].himc;
    }
    return IMM_DEFAULT_HIMC;
}

__declspec(dllexport) BOOL ImmReleaseContext(HWND hwnd, HIMC himc)
{
    (void)hwnd;
    (void)himc;
    return 1;
}

__declspec(dllexport) HIMC ImmAssociateContext(HWND hwnd, HIMC himc)
{
    if (!hwnd)
        return NULL;
    int empty = -1;
    for (int i = 0; i < IMM_ASSOC_CAP; ++i)
    {
        if (g_imm_assoc[i].set && g_imm_assoc[i].hwnd == hwnd)
        {
            HIMC prev = g_imm_assoc[i].himc;
            g_imm_assoc[i].himc = himc;
            return prev;
        }
        if (empty < 0 && !g_imm_assoc[i].set)
            empty = i;
    }
    if (empty >= 0)
    {
        g_imm_assoc[empty].hwnd = hwnd;
        g_imm_assoc[empty].himc = himc;
        g_imm_assoc[empty].set = 1;
    }
    return IMM_DEFAULT_HIMC;
}

__declspec(dllexport) BOOL ImmAssociateContextEx(HWND hwnd, HIMC himc, DWORD flags)
{
    if (!hwnd)
        return 0;
    if ((flags & 0x0010u /* IACE_DEFAULT */) != 0u)
        himc = IMM_DEFAULT_HIMC;
    (void)ImmAssociateContext(hwnd, himc);
    return 1;
}

__declspec(dllexport) LONG ImmGetCompositionStringA(HIMC himc, DWORD idx, void* buf, DWORD buf_len)
{
    (void)himc;
    (void)idx;
    if (buf && buf_len > 0)
        ((char*)buf)[0] = '\0';
    return 0;
}

__declspec(dllexport) LONG ImmGetCompositionStringW(HIMC himc, DWORD idx, void* buf, DWORD buf_len)
{
    (void)himc;
    (void)idx;
    if (buf && buf_len >= 2)
        ((wchar_t16*)buf)[0] = 0;
    return 0;
}

__declspec(dllexport) BOOL ImmSetCompositionStringA(HIMC himc, DWORD idx, const void* comp, DWORD comp_len,
                                                    const void* read, DWORD read_len)
{
    (void)himc;
    (void)idx;
    (void)comp;
    (void)comp_len;
    (void)read;
    (void)read_len;
    return 1;
}

__declspec(dllexport) BOOL ImmSetCompositionStringW(HIMC himc, DWORD idx, const void* comp, DWORD comp_len,
                                                    const void* read, DWORD read_len)
{
    (void)himc;
    (void)idx;
    (void)comp;
    (void)comp_len;
    (void)read;
    (void)read_len;
    return 1;
}

__declspec(dllexport) BOOL ImmSetCompositionWindow(HIMC himc, const void* comp_form)
{
    (void)himc;
    (void)comp_form;
    return 1;
}

__declspec(dllexport) BOOL ImmGetCompositionWindow(HIMC himc, void* comp_form)
{
    (void)himc;
    if (comp_form)
        imm_zero(comp_form, 28);
    return 1;
}

__declspec(dllexport) BOOL ImmSetCandidateWindow(HIMC himc, const void* cand_form)
{
    (void)himc;
    (void)cand_form;
    return 1;
}

__declspec(dllexport) BOOL ImmGetCandidateWindow(HIMC himc, DWORD idx, void* cand_form)
{
    (void)himc;
    (void)idx;
    if (cand_form)
        imm_zero(cand_form, 32);
    return 1;
}

__declspec(dllexport) DWORD ImmGetCandidateListA(HIMC himc, DWORD idx, void* cand_list, DWORD buf_len)
{
    (void)himc;
    (void)idx;
    (void)cand_list;
    (void)buf_len;
    return 0;
}

__declspec(dllexport) DWORD ImmGetCandidateListW(HIMC himc, DWORD idx, void* cand_list, DWORD buf_len)
{
    (void)himc;
    (void)idx;
    (void)cand_list;
    (void)buf_len;
    return 0;
}

__declspec(dllexport) BOOL ImmGetOpenStatus(HIMC himc)
{
    (void)himc;
    return 0;
}

__declspec(dllexport) BOOL ImmSetOpenStatus(HIMC himc, BOOL open)
{
    (void)himc;
    (void)open;
    return 1;
}

__declspec(dllexport) BOOL ImmGetConversionStatus(HIMC himc, DWORD* conversion, DWORD* sentence)
{
    (void)himc;
    if (conversion)
        *conversion = 0;
    if (sentence)
        *sentence = 0;
    return 1;
}

__declspec(dllexport) BOOL ImmSetConversionStatus(HIMC himc, DWORD conversion, DWORD sentence)
{
    (void)himc;
    (void)conversion;
    (void)sentence;
    return 1;
}

__declspec(dllexport) BOOL ImmNotifyIME(HIMC himc, DWORD action, DWORD index, DWORD value)
{
    (void)himc;
    (void)action;
    (void)index;
    (void)value;
    return 1;
}

__declspec(dllexport) HWND ImmGetDefaultIMEWnd(HWND hwnd)
{
    (void)hwnd;
    return NULL;
}

__declspec(dllexport) BOOL ImmIsIME(HKL hkl)
{
    (void)hkl;
    return 0;
}

__declspec(dllexport) UINT ImmGetIMEFileNameA(HKL hkl, char* buf, UINT len)
{
    (void)hkl;
    if (buf && len > 0)
        buf[0] = '\0';
    return 0;
}

__declspec(dllexport) UINT ImmGetIMEFileNameW(HKL hkl, wchar_t16* buf, UINT len)
{
    (void)hkl;
    if (buf && len > 0)
        buf[0] = 0;
    return 0;
}

__declspec(dllexport) UINT ImmGetDescriptionA(HKL hkl, char* buf, UINT len)
{
    (void)hkl;
    if (buf && len > 0)
        buf[0] = '\0';
    return 0;
}

__declspec(dllexport) UINT ImmGetDescriptionW(HKL hkl, wchar_t16* buf, UINT len)
{
    (void)hkl;
    if (buf && len > 0)
        buf[0] = 0;
    return 0;
}

__declspec(dllexport) BOOL ImmSetCompositionFontA(HIMC himc, const void* lf)
{
    (void)himc;
    (void)lf;
    return 1;
}

__declspec(dllexport) BOOL ImmSetCompositionFontW(HIMC himc, const void* lf)
{
    (void)himc;
    (void)lf;
    return 1;
}

__declspec(dllexport) DWORD ImmGetProperty(HKL hkl, DWORD index)
{
    (void)hkl;
    (void)index;
    return 0;
}

__declspec(dllexport) BOOL ImmDisableIME(DWORD thread_id)
{
    (void)thread_id;
    return 1;
}
