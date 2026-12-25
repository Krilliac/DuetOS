/*
 * userland/libs/kernel32_32/kernel32_32_startup.c
 *
 * The kernel32 names a Visual C++ runtime needs before or around main, and the
 * W spellings of the file calls that already exist in kernel32_32_misc.c:
 * interlocked singly-linked lists, Encode/DecodePointer, fiber-local storage
 * (over the TLS slots; there are no fibers here), GetTickCount64, console code
 * pages, the lstr* string calls, FindFirstFile* / FindNextFileW, DeleteFileW,
 * CreateDirectoryW and GetFullPathNameW.
 *
 * A PE32 import this DLL does not export ends the process before main
 * (kernel/loader/pe_loader.cpp), which is why tools/test/test-pe32-kernel32-exports.py
 * pins the list.
 */
#ifndef DUETOS_K32_32_HOST_TEST
#include "kernel32_32_internal.h"
#include "kernel32_32_paths.h"
#endif

typedef unsigned long long k32_32_u64;

__declspec(dllexport) DWORD __stdcall TlsAlloc(void);
__declspec(dllexport) BOOL __stdcall TlsFree(DWORD slot);
__declspec(dllexport) void* __stdcall TlsGetValue(DWORD slot);
__declspec(dllexport) BOOL __stdcall TlsSetValue(DWORD slot, void* value);
__declspec(dllexport) HANDLE __stdcall FindFirstFileA(const char* lpFileName, void* lpFindFileData);
__declspec(dllexport) BOOL __stdcall FindNextFileA(HANDLE hFindFile, void* lpFindFileData);
__declspec(dllexport) BOOL __stdcall DeleteFileA(const char* lpFileName);
__declspec(dllexport) BOOL __stdcall CreateDirectoryA(const char* lpPathName, void* lpSecurityAttributes);
__declspec(dllexport) DWORD __stdcall GetFullPathNameA(const char* lpFileName, DWORD nBufferLength, char* lpBuffer,
                                                       char** lpFilePart);

/* ------------------------------------------------------------------
 * Interlocked singly-linked list (i386 SLIST_HEADER, 8 bytes):
 *   bits 0..31 first entry, 32..47 depth, 48..63 sequence.
 * Every change bumps the sequence and replaces the whole word with cmpxchg8b,
 * so a pop cannot succeed against a head that was popped and pushed again.
 * Entries are caller-owned. Pop reads the first entry's Next before the
 * exchange: as on Windows, the memory of a popped entry must stay mapped while
 * other threads use the list.
 * ------------------------------------------------------------------ */

#ifndef DUET32_SLIST_ENCODE
#define DUET32_SLIST_ENCODE(p) ((unsigned)(unsigned long)(p))
#define DUET32_SLIST_DECODE(v) ((void*)(unsigned long)(v))
#endif

typedef k32_32_u64 __attribute__((aligned(8))) k32_32_slist_t;

static k32_32_u64 k32_32_slist_word(unsigned first, unsigned depth, unsigned sequence)
{
    return (k32_32_u64)first | ((k32_32_u64)(depth & 0xFFFFu) << 32) | ((k32_32_u64)(sequence & 0xFFFFu) << 48);
}

static int k32_32_slist_swap(k32_32_slist_t* head, k32_32_u64* expected, k32_32_u64 desired)
{
    return __atomic_compare_exchange_n(head, expected, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

__declspec(dllexport) void __stdcall InitializeSListHead(void* list)
{
    *(k32_32_slist_t*)list = 0;
}

__declspec(dllexport) void* __stdcall InterlockedPushEntrySList(void* list, void* entry)
{
    k32_32_slist_t* head = (k32_32_slist_t*)list;
    k32_32_u64 old = __atomic_load_n(head, __ATOMIC_SEQ_CST);
    k32_32_u64 next;
    do
    {
        *(unsigned*)entry = (unsigned)old;
        next = k32_32_slist_word(DUET32_SLIST_ENCODE(entry), (unsigned)(old >> 32) + 1u, (unsigned)(old >> 48) + 1u);
    } while (!k32_32_slist_swap(head, &old, next));
    return DUET32_SLIST_DECODE((unsigned)old);
}

__declspec(dllexport) void* __stdcall InterlockedPopEntrySList(void* list)
{
    k32_32_slist_t* head = (k32_32_slist_t*)list;
    k32_32_u64 old = __atomic_load_n(head, __ATOMIC_SEQ_CST);
    k32_32_u64 next;
    do
    {
        if ((unsigned)old == 0u)
            return (void*)0;
        next = k32_32_slist_word(*(const unsigned*)DUET32_SLIST_DECODE((unsigned)old), (unsigned)(old >> 32) - 1u,
                                 (unsigned)(old >> 48) + 1u);
    } while (!k32_32_slist_swap(head, &old, next));
    return DUET32_SLIST_DECODE((unsigned)old);
}

__declspec(dllexport) void* __stdcall InterlockedFlushSList(void* list)
{
    k32_32_slist_t* head = (k32_32_slist_t*)list;
    k32_32_u64 old = __atomic_load_n(head, __ATOMIC_SEQ_CST);
    while (!k32_32_slist_swap(head, &old, k32_32_slist_word(0u, 0u, (unsigned)(old >> 48) + 1u)))
    {
    }
    return DUET32_SLIST_DECODE((unsigned)old);
}

__declspec(dllexport) unsigned short __stdcall QueryDepthSList(void* list)
{
    return (unsigned short)(__atomic_load_n((k32_32_slist_t*)list, __ATOMIC_SEQ_CST) >> 32);
}

/* Identity, like kernel32 PE32+: there is no per-process pointer cookie. */
__declspec(dllexport) void* __stdcall EncodePointer(void* ptr)
{
    return ptr;
}

__declspec(dllexport) void* __stdcall DecodePointer(void* ptr)
{
    return ptr;
}

/* ------------------------------------------------------------------
 * Fiber-local storage: a TLS slot plus an optional callback.
 * s_fls_callbacks is written by FlsAlloc / FlsFree only.
 * ------------------------------------------------------------------ */

#define DUET32_FLS_MAX 64u
#define DUET32_FLS_OUT_OF_INDEXES 0xFFFFFFFFu

typedef void(__stdcall* DUET32_FLS_CALLBACK)(void*);

static DUET32_FLS_CALLBACK s_fls_callbacks[DUET32_FLS_MAX];
static unsigned char s_fls_used[DUET32_FLS_MAX];

__declspec(dllexport) DWORD __stdcall FlsAlloc(DUET32_FLS_CALLBACK callback)
{
    const DWORD slot = TlsAlloc();
    if (slot >= DUET32_FLS_MAX)
    {
        if (slot != DUET32_FLS_OUT_OF_INDEXES)
            (void)TlsFree(slot);
        SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
        return DUET32_FLS_OUT_OF_INDEXES;
    }
    s_fls_callbacks[slot] = callback;
    s_fls_used[slot] = 1;
    return slot;
}

/* Run the callback for this thread's value of `slot`, once. */
static void k32_32_fls_run(DWORD slot)
{
    void* value = TlsGetValue(slot);
    if (value != (void*)0 && s_fls_callbacks[slot] != (DUET32_FLS_CALLBACK)0)
    {
        (void)TlsSetValue(slot, (void*)0);
        s_fls_callbacks[slot](value);
    }
}

/* GAP: FlsFree and thread exit run callbacks for the calling thread's values
 * only, and only ExitThread is a thread exit: a thread that returns from its
 * start routine runs none - revisit with a ring-3 thread-exit trampoline. */
void k32_32_fls_thread_exit(void)
{
    for (DWORD slot = 0; slot < DUET32_FLS_MAX; ++slot)
    {
        if (s_fls_used[slot])
            k32_32_fls_run(slot);
    }
}

__declspec(dllexport) BOOL __stdcall FlsFree(DWORD slot)
{
    if (slot >= DUET32_FLS_MAX || !s_fls_used[slot])
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    k32_32_fls_run(slot);
    s_fls_used[slot] = 0;
    s_fls_callbacks[slot] = (DUET32_FLS_CALLBACK)0;
    return TlsFree(slot);
}

__declspec(dllexport) void* __stdcall FlsGetValue(DWORD slot)
{
    return TlsGetValue(slot);
}

__declspec(dllexport) BOOL __stdcall FlsSetValue(DWORD slot, void* value)
{
    return TlsSetValue(slot, value);
}

/* ------------------------------------------------------------------
 * Time and console
 * ------------------------------------------------------------------ */

/* SYS_PERF_COUNTER returns 100 Hz ticks; the 32-bit register holds them for
 * 497 days, and the multiplication is done in 64 bits. */
__declspec(dllexport) unsigned long long __stdcall GetTickCount64(void)
{
    return (unsigned long long)(unsigned)duet_syscall0(13 /* SYS_PERF_COUNTER */) * 10ULL;
}

__declspec(dllexport) UINT __stdcall GetConsoleCP(void)
{
    return 65001u; /* CP_UTF8, as kernel32 PE32+ */
}

__declspec(dllexport) UINT __stdcall GetConsoleOutputCP(void)
{
    return 65001u;
}

/* ------------------------------------------------------------------
 * lstr*: ordinal, NULL-tolerant, as kernel32 PE32+ (kernel32_strmem.c).
 * ------------------------------------------------------------------ */

__declspec(dllexport) int __stdcall lstrlenA(const char* s)
{
    int n = 0;
    while (s != (const char*)0 && s[n] != 0)
        ++n;
    return n;
}

__declspec(dllexport) int __stdcall lstrlenW(const wchar_t16* s)
{
    int n = 0;
    while (s != (const wchar_t16*)0 && s[n] != 0)
        ++n;
    return n;
}

__declspec(dllexport) char* __stdcall lstrcpyA(char* dst, const char* src)
{
    if (dst == (char*)0 || src == (const char*)0)
        return dst;
    int i = 0;
    do
    {
        dst[i] = src[i];
    } while (src[i++] != 0);
    return dst;
}

__declspec(dllexport) wchar_t16* __stdcall lstrcpyW(wchar_t16* dst, const wchar_t16* src)
{
    if (dst == (wchar_t16*)0 || src == (const wchar_t16*)0)
        return dst;
    int i = 0;
    do
    {
        dst[i] = src[i];
    } while (src[i++] != 0);
    return dst;
}

__declspec(dllexport) char* __stdcall lstrcatA(char* dst, const char* src)
{
    if (dst != (char*)0)
        (void)lstrcpyA(dst + lstrlenA(dst), src);
    return dst;
}

__declspec(dllexport) wchar_t16* __stdcall lstrcatW(wchar_t16* dst, const wchar_t16* src)
{
    if (dst != (wchar_t16*)0)
        (void)lstrcpyW(dst + lstrlenW(dst), src);
    return dst;
}

__declspec(dllexport) int __stdcall lstrcmpA(const char* a, const char* b)
{
    if (a == (const char*)0 || b == (const char*)0)
        return (a == b) ? 0 : (a == (const char*)0 ? -1 : 1);
    while (*a != 0 && *a == *b)
    {
        ++a;
        ++b;
    }
    return (unsigned char)*a < (unsigned char)*b ? -1 : ((unsigned char)*a > (unsigned char)*b ? 1 : 0);
}

__declspec(dllexport) int __stdcall lstrcmpW(const wchar_t16* a, const wchar_t16* b)
{
    if (a == (const wchar_t16*)0 || b == (const wchar_t16*)0)
        return (a == b) ? 0 : (a == (const wchar_t16*)0 ? -1 : 1);
    while (*a != 0 && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a < *b ? -1 : (*a > *b ? 1 : 0);
}

/* ------------------------------------------------------------------
 * Wide file calls over the narrow ones. A character above U+00FF fails the
 * call with ERROR_INVALID_NAME: masking it would name another file.
 * ------------------------------------------------------------------ */

static int k32_32_narrow_path(const wchar_t16* wide, char* out, int out_cap)
{
    if (Duet32WideToAscii(wide, out, out_cap))
        return 1;
    SetLastError(123u /* ERROR_INVALID_NAME */);
    return 0;
}

__declspec(dllexport) BOOL __stdcall DeleteFileW(const wchar_t16* lpFileName)
{
    char path[260];
    return k32_32_narrow_path(lpFileName, path, (int)sizeof(path)) && DeleteFileA(path);
}

__declspec(dllexport) BOOL __stdcall CreateDirectoryW(const wchar_t16* lpPathName, void* lpSecurityAttributes)
{
    char path[260];
    return k32_32_narrow_path(lpPathName, path, (int)sizeof(path)) && CreateDirectoryA(path, lpSecurityAttributes);
}

/* WIN32_FIND_DATAA (320 bytes) to WIN32_FIND_DATAW (592): the 44-byte head is
 * shared, then cFileName[260] and cAlternateFileName[14] widen. */
#define DUET32_FIND_A_BYTES 320u
#define DUET32_FIND_W_BYTES 592u

static void k32_32_widen_find_data(const unsigned char* a, void* out)
{
    unsigned char* w = (unsigned char*)out;
    for (unsigned i = 0; i < DUET32_FIND_W_BYTES; ++i)
        w[i] = 0;
    for (unsigned i = 0; i < 44u; ++i)
        w[i] = a[i];
    wchar_t16* name = (wchar_t16*)(w + 44);
    for (unsigned i = 0; i < 259u && a[44u + i] != 0; ++i)
        name[i] = (wchar_t16)a[44u + i];
}

__declspec(dllexport) HANDLE __stdcall FindFirstFileW(const wchar_t16* lpFileName, void* lpFindFileData)
{
    char path[260];
    unsigned char narrow[DUET32_FIND_A_BYTES];
    if (lpFindFileData == (void*)0 || !k32_32_narrow_path(lpFileName, path, (int)sizeof(path)))
        return (HANDLE)-1;
    const HANDLE h = FindFirstFileA(path, narrow);
    if (h != (HANDLE)-1)
        k32_32_widen_find_data(narrow, lpFindFileData);
    return h;
}

__declspec(dllexport) BOOL __stdcall FindNextFileW(HANDLE hFindFile, void* lpFindFileData)
{
    unsigned char narrow[DUET32_FIND_A_BYTES];
    if (lpFindFileData == (void*)0 || !FindNextFileA(hFindFile, narrow))
        return 0;
    k32_32_widen_find_data(narrow, lpFindFileData);
    return 1;
}

/* The extra info level, search operation and flags are ignored, as in the
 * PE32+ DLL. */
__declspec(dllexport) HANDLE __stdcall FindFirstFileExA(const char* lpFileName, int fInfoLevelId, void* lpFindFileData,
                                                        int fSearchOp, void* lpSearchFilter, DWORD dwAdditionalFlags)
{
    (void)fInfoLevelId;
    (void)fSearchOp;
    (void)lpSearchFilter;
    (void)dwAdditionalFlags;
    return FindFirstFileA(lpFileName, lpFindFileData);
}

__declspec(dllexport) HANDLE __stdcall FindFirstFileExW(const wchar_t16* lpFileName, int fInfoLevelId,
                                                        void* lpFindFileData, int fSearchOp, void* lpSearchFilter,
                                                        DWORD dwAdditionalFlags)
{
    (void)fInfoLevelId;
    (void)fSearchOp;
    (void)lpSearchFilter;
    (void)dwAdditionalFlags;
    return FindFirstFileW(lpFileName, lpFindFileData);
}

__declspec(dllexport) DWORD __stdcall GetFullPathNameW(const wchar_t16* lpFileName, DWORD nBufferLength,
                                                       wchar_t16* lpBuffer, wchar_t16** lpFilePart)
{
    char path[260];
    char full[260];
    char* part = (char*)0;
    if (!k32_32_narrow_path(lpFileName, path, (int)sizeof(path)))
        return 0;
    const DWORD n = GetFullPathNameA(path, (DWORD)sizeof(full), full, &part);
    if (n == 0u || n >= (DWORD)sizeof(full))
    {
        SetLastError(206u /* ERROR_FILENAME_EXCED_RANGE */);
        return 0;
    }
    if (lpBuffer == (wchar_t16*)0 || nBufferLength <= n)
        return n + 1u;
    for (DWORD i = 0; i <= n; ++i)
        lpBuffer[i] = (wchar_t16)(unsigned char)full[i];
    if (lpFilePart != (wchar_t16**)0)
        *lpFilePart = part != (char*)0 ? lpBuffer + (part - full) : (wchar_t16*)0;
    return n;
}
