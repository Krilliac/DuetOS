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

/* State of the one input context (every HIMC this DLL hands out is
 * IMM_DEFAULT_HIMC). No IME is ever installed, so nothing consumes it, but
 * an app's setters and getters must agree: the getters return what was set,
 * and the window-form getters fail until a form was set (as the IMC's
 * INIT_COMPFORM / per-index candidate validity does on Windows).
 * Like the association table, single-threaded per process. */
#define IMM_COMPFORM_BYTES 28u /* COMPOSITIONFORM: dwStyle, POINT, RECT */
#define IMM_CANDFORM_BYTES 32u /* CANDIDATEFORM: dwIndex, dwStyle, POINT, RECT */
#define IMM_CANDFORM_COUNT 4u
typedef struct
{
    BOOL open;
    DWORD conversion;
    DWORD sentence;
    int comp_form_set;
    BYTE comp_form[IMM_COMPFORM_BYTES];
    int cand_form_set[IMM_CANDFORM_COUNT];
    BYTE cand_form[IMM_CANDFORM_COUNT][IMM_CANDFORM_BYTES];
} ImmContextState;

static ImmContextState g_imm_ctx;

static void imm_copy(void* dst, const void* src, unsigned int n)
{
    volatile BYTE* d = (volatile BYTE*)dst;
    const BYTE* s = (const BYTE*)src;
    for (unsigned int i = 0; i < n; ++i)
        d[i] = s[i];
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

/* ImmSetCompositionString is a request to the active IME; with no IME
 * there is nothing to carry it out, so it fails (FALSE) rather than
 * reporting a composition that ImmGetCompositionString would never show. */
__declspec(dllexport) BOOL ImmSetCompositionStringA(HIMC himc, DWORD idx, const void* comp, DWORD comp_len,
                                                    const void* read, DWORD read_len)
{
    (void)himc;
    (void)idx;
    (void)comp;
    (void)comp_len;
    (void)read;
    (void)read_len;
    return 0;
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
    return 0;
}

__declspec(dllexport) BOOL ImmSetCompositionWindow(HIMC himc, const void* comp_form)
{
    if (!himc || !comp_form)
        return 0;
    imm_copy(g_imm_ctx.comp_form, comp_form, IMM_COMPFORM_BYTES);
    g_imm_ctx.comp_form_set = 1;
    return 1;
}

__declspec(dllexport) BOOL ImmGetCompositionWindow(HIMC himc, void* comp_form)
{
    if (!himc || !comp_form || !g_imm_ctx.comp_form_set)
        return 0;
    imm_copy(comp_form, g_imm_ctx.comp_form, IMM_COMPFORM_BYTES);
    return 1;
}

/* CANDIDATEFORM.dwIndex (its first DWORD) picks one of the four slots. */
__declspec(dllexport) BOOL ImmSetCandidateWindow(HIMC himc, const void* cand_form)
{
    if (!himc || !cand_form)
        return 0;
    const DWORD idx = *(const DWORD*)cand_form;
    if (idx >= IMM_CANDFORM_COUNT)
        return 0;
    imm_copy(g_imm_ctx.cand_form[idx], cand_form, IMM_CANDFORM_BYTES);
    g_imm_ctx.cand_form_set[idx] = 1;
    return 1;
}

__declspec(dllexport) BOOL ImmGetCandidateWindow(HIMC himc, DWORD idx, void* cand_form)
{
    if (!himc || !cand_form || idx >= IMM_CANDFORM_COUNT || !g_imm_ctx.cand_form_set[idx])
        return 0;
    imm_copy(cand_form, g_imm_ctx.cand_form[idx], IMM_CANDFORM_BYTES);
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
    return himc ? g_imm_ctx.open : 0;
}

__declspec(dllexport) BOOL ImmSetOpenStatus(HIMC himc, BOOL open)
{
    if (!himc)
        return 0;
    g_imm_ctx.open = open ? 1 : 0;
    return 1;
}

__declspec(dllexport) BOOL ImmGetConversionStatus(HIMC himc, DWORD* conversion, DWORD* sentence)
{
    if (!himc)
        return 0;
    if (conversion)
        *conversion = g_imm_ctx.conversion;
    if (sentence)
        *sentence = g_imm_ctx.sentence;
    return 1;
}

__declspec(dllexport) BOOL ImmSetConversionStatus(HIMC himc, DWORD conversion, DWORD sentence)
{
    if (!himc)
        return 0;
    g_imm_ctx.conversion = conversion;
    g_imm_ctx.sentence = sentence;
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
