/*
 * userland/libs/kernel32_32/kernel32_32_misc.c
 *
 * The remaining high-demand i386 (PE32) kernel32 exports that do not
 * belong to the file, time or synchronisation TUs: the Local* heap
 * aliases, debug output, module-name queries, and the small set of
 * "accept and report failure honestly" calls a period PE32 reaches
 * for during startup.
 *
 * Why an honest failing export beats no export: an import the loader
 * cannot resolve is bound to a stub that ends the process on
 * first call. A guest that calls LoadResource and gets NULL takes its
 * own documented error path; a guest that calls an unresolved
 * LoadResource dies. Every STUB below is therefore deliberate — it
 * buys the caller its error branch.
 *
 * Contracts mirror userland/libs/kernel32/ (the x86_64 sibling)
 * except where a divergence is called out inline.
 */

#if !defined(DUETOS_WAVE25_HOST_TEST) && !defined(DUETOS_K32_32_HOST_TEST)
#include "kernel32_32_internal.h"
#include "kernel32_32_fmtmsg.h"
#include "kernel32_32_paths.h"
#include "../common/duet_seh32.h"
#elif defined(DUETOS_K32_32_HOST_TEST)
/* Host test supplies duet_syscall*, SetLastError, VirtualAlloc/Free/Protect,
 * Duet32IsFileHandle, and Duet32FileIoLock/Unlock before including this TU. */
#include "../common/duet32_process_exit.h"
#include "kernel32_32_fmtmsg.h"
#include "kernel32_32_paths.h"
#else
typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef int BOOL;
typedef void* HANDLE;
#endif

#ifdef DUETOS_K32_32_HOST_TEST
typedef unsigned long long k32_32_uarg_t;
#else
typedef unsigned k32_32_uarg_t;
#endif

/* ------------------------------------------------------------------
 * Per-heap policy tracking (HeapSetInformation / HeapQueryInformation)
 * Shared with Wave 25 host unit tests.
 * ------------------------------------------------------------------ */

#define K32_32_HEAP_POLICY_CAP 16
#define K32_32_HEAP_COMPAT_INFO 0
#define K32_32_HEAP_ENABLE_TERM_ON_CORRUPT 1
#define K32_32_HEAP_OPTIMIZE_RESOURCES 3

typedef struct
{
    unsigned heap_handle; /* 0 == free slot */
    unsigned compat_mode; /* 0=standard, 1=lookaside, 2=LFH */
    int terminate_on_corruption;
} K32_32_HeapPolicySlot;

typedef struct
{
    K32_32_HeapPolicySlot slots[K32_32_HEAP_POLICY_CAP];
    int process_terminate_on_corruption;
} K32_32_HeapPolicyTable;

static inline int k32_32_heap_policy_find(const K32_32_HeapPolicyTable* tbl, unsigned heap_handle)
{
    if (!tbl || heap_handle == 0u)
        return -1;
    for (int i = 0; i < K32_32_HEAP_POLICY_CAP; ++i)
    {
        if (tbl->slots[i].heap_handle == heap_handle)
            return i;
    }
    return -1;
}

static inline int k32_32_heap_policy_alloc(K32_32_HeapPolicyTable* tbl, unsigned heap_handle)
{
    if (!tbl || heap_handle == 0u)
        return -1;
    const int existing = k32_32_heap_policy_find(tbl, heap_handle);
    if (existing >= 0)
        return existing;
    for (int i = 0; i < K32_32_HEAP_POLICY_CAP; ++i)
    {
        if (tbl->slots[i].heap_handle == 0u)
        {
            tbl->slots[i].heap_handle = heap_handle;
            tbl->slots[i].compat_mode = 0u;
            tbl->slots[i].terminate_on_corruption = 0;
            return i;
        }
    }
    return -1;
}

static inline BOOL k32_32_heap_policy_set(K32_32_HeapPolicyTable* tbl, unsigned heap_handle, int info_class,
                                          const void* info, unsigned info_len, DWORD* out_err)
{
    if (out_err)
        *out_err = 0u;
    if (!tbl)
    {
        if (out_err)
            *out_err = 87u;
        return 0;
    }
    if (info_class == K32_32_HEAP_COMPAT_INFO)
    {
        if (heap_handle == 0u || !info || info_len < 4u)
        {
            if (out_err)
                *out_err = 87u; /* ERROR_INVALID_PARAMETER */
            return 0;
        }
        const unsigned char* p = (const unsigned char*)info;
        const unsigned mode = (unsigned)p[0] | ((unsigned)p[1] << 8) | ((unsigned)p[2] << 16) | ((unsigned)p[3] << 24);
        if (mode > 2u)
        {
            if (out_err)
                *out_err = 87u; /* ERROR_INVALID_PARAMETER */
            return 0;
        }
        const int idx = k32_32_heap_policy_alloc(tbl, heap_handle);
        if (idx < 0)
        {
            if (out_err)
                *out_err = 8u; /* ERROR_NOT_ENOUGH_MEMORY */
            return 0;
        }
        tbl->slots[idx].compat_mode = mode;
        return 1;
    }
    if (info_class == K32_32_HEAP_ENABLE_TERM_ON_CORRUPT)
    {
        /* Win32 contract: HeapInformation must be NULL and length 0. */
        if (info != (const void*)0 || info_len != 0u)
        {
            if (out_err)
                *out_err = 87u; /* ERROR_INVALID_PARAMETER */
            return 0;
        }
        if (heap_handle == 0u)
        {
            tbl->process_terminate_on_corruption = 1;
            return 1;
        }
        const int idx = k32_32_heap_policy_alloc(tbl, heap_handle);
        if (idx < 0)
        {
            tbl->process_terminate_on_corruption = 1;
            return 1;
        }
        tbl->slots[idx].terminate_on_corruption = 1;
        return 1;
    }
    if (info_class == K32_32_HEAP_OPTIMIZE_RESOURCES)
    {
        if (!info || info_len < 8u)
        {
            if (out_err)
                *out_err = 87u;
            return 0;
        }
        const unsigned char* p = (const unsigned char*)info;
        const unsigned ver = (unsigned)p[0] | ((unsigned)p[1] << 8) | ((unsigned)p[2] << 16) | ((unsigned)p[3] << 24);
        if (ver != 1u)
        {
            if (out_err)
                *out_err = 87u;
            return 0;
        }
        return 1;
    }
    if (out_err)
        *out_err = 87u; /* ERROR_INVALID_PARAMETER */
    return 0;
}

static inline BOOL k32_32_heap_policy_query(const K32_32_HeapPolicyTable* tbl, unsigned heap_handle, int info_class,
                                            void* info, unsigned info_len, unsigned* ret_len, DWORD* out_err)
{
    if (out_err)
        *out_err = 0u;
    if (!tbl || heap_handle == 0u || info_class != K32_32_HEAP_COMPAT_INFO)
    {
        if (out_err)
            *out_err = 87u; /* ERROR_INVALID_PARAMETER */
        return 0;
    }
    if (ret_len)
        *ret_len = 4u;
    if (!info || info_len < 4u)
    {
        if (out_err)
            *out_err = 122u; /* ERROR_INSUFFICIENT_BUFFER */
        return 0;
    }
    const int idx = k32_32_heap_policy_find(tbl, heap_handle);
    const unsigned mode = (idx >= 0) ? tbl->slots[idx].compat_mode : 0u;
    unsigned char* dst = (unsigned char*)info;
    dst[0] = (unsigned char)(mode & 0xFFu);
    dst[1] = (unsigned char)((mode >> 8) & 0xFFu);
    dst[2] = (unsigned char)((mode >> 16) & 0xFFu);
    dst[3] = (unsigned char)((mode >> 24) & 0xFFu);
    return 1;
}

#ifdef DUETOS_WAVE25_HOST_TEST
static inline int k32_32_heap_terminate_enabled(const K32_32_HeapPolicyTable* tbl, unsigned heap_handle)
{
    if (!tbl)
        return 0;
    if (tbl->process_terminate_on_corruption)
        return 1;
    const int idx = k32_32_heap_policy_find(tbl, heap_handle);
    return (idx >= 0 && tbl->slots[idx].terminate_on_corruption) ? 1 : 0;
}
#endif

#ifndef DUETOS_WAVE25_HOST_TEST

static K32_32_HeapPolicyTable s_heap_policies;

void __stdcall SetLastError(DWORD err);
BOOL __stdcall IsDebuggerPresent(void);
DWORD __stdcall WaitForSingleObjectEx(HANDLE h, DWORD timeout_ms, BOOL bAlertable);
DWORD __stdcall SleepEx(DWORD dwMilliseconds, BOOL bAlertable);
__declspec(dllexport) void __stdcall RaiseException(DWORD dwExceptionCode, DWORD dwExceptionFlags,
                                                    DWORD nNumberOfArguments, const void* lpArguments);

/* ------------------------------------------------------------------
 * Local* heap aliases — SYS_HEAP_ALLOC 11 / SYS_HEAP_FREE 12
 *
 * These are the deprecated Win32 heap APIs. The x86_64 sibling routes
 * Local* through Global*, which route through SYS_HEAP_ALLOC /
 * SYS_HEAP_FREE; the same pair is used directly here. Every block
 * behaves like LMEM_FIXED, so the handle IS the pointer and
 * LocalLock/LocalUnlock would be pass-throughs (not exported — no
 * demand).
 * ------------------------------------------------------------------ */

#define LMEM_ZEROINIT 0x0040u

__declspec(dllexport) HANDLE __stdcall LocalAlloc(UINT uFlags, unsigned uBytes)
{
    const unsigned rv = (unsigned)duet_syscall1(11 /* SYS_HEAP_ALLOC */, uBytes);
    if (rv != 0 && (uFlags & LMEM_ZEROINIT) != 0)
    {
        unsigned char* p = (unsigned char*)(unsigned long)rv;
        for (unsigned i = 0; i < uBytes; ++i)
            p[i] = 0;
    }
    return (HANDLE)(unsigned long)rv;
}

__declspec(dllexport) HANDLE __stdcall LocalFree(HANDLE hMem)
{
    /* LocalFree returns NULL on success and the original handle on
     * failure. The kernel treats an unknown pointer as a no-op, so
     * success is the only outcome we can report. */
    if (hMem == (HANDLE)0)
        return (HANDLE)0;
    duet_syscall1(12 /* SYS_HEAP_FREE */, (unsigned)(unsigned long)hMem);
    return (HANDLE)0;
}

/* ------------------------------------------------------------------
 * Debug output
 * ------------------------------------------------------------------ */

/* OutputDebugStringW narrows to ASCII and reuses OutputDebugStringA
 * so both spellings travel one channel under one capability. The
 * kernel does have SYS_DEBUG_PRINTW (50), but it is gated on
 * kCapSerialConsole while the A path this DLL already ships uses
 * SYS_WRITE(fd=1); routing W differently would give the same API two
 * different failure modes depending on the letter suffix. */
__declspec(dllexport) void __stdcall OutputDebugStringW(const wchar_t16* lpOutputString)
{
    if (lpOutputString == (const wchar_t16*)0)
        return;
    char ascii[256];
    unsigned i = 0;
    for (; i + 1 < sizeof(ascii) && lpOutputString[i] != 0; ++i)
        ascii[i] = (char)(lpOutputString[i] & 0xFF);
    ascii[i] = 0;
    OutputDebugStringA(ascii);
}

/* Shared proc-env page & top-level UnhandledExceptionFilter slot (matches
 * kernel32_32.c::SetUnhandledExceptionFilter and msvcrt_32_crt.c::_XcptFilter). */
#define DUET32_MISC_PROCENV_VA 0x65000000u
#define DUET32_MISC_UEF_SLOT_OFF 0x600u

#ifndef DUETOS_K32_32_HOST_TEST
/* DebugBreak — raise STATUS_BREAKPOINT (0x80000003) through the i386
 * SEH / UnhandledExceptionFilter chain whenever a debugger, an active
 * fs:[0] SEH frame, or a top-level unhandled-exception filter is installed.
 * Ring-3 bare `int3` without an attached GDB stub triggers IsolateTask in
 * kernel/arch/x86_64/traps.cpp, so delivering via RaiseException ensures
 * __try/__except(STATUS_BREAKPOINT) and SetUnhandledExceptionFilter catch
 * cleanly; when none is installed, emit a debug line and return cleanly. */
__declspec(dllexport) void __stdcall DebugBreak(void)
{
    const DUET32_SEH_REGISTRATION* seh_head = duet_seh32_get_chain_head();
    const int has_seh = (seh_head != (const DUET32_SEH_REGISTRATION*)0 && !duet_seh32_is_end_frame(seh_head));
    const unsigned* filter_slot = (const unsigned*)(DUET32_MISC_PROCENV_VA + DUET32_MISC_UEF_SLOT_OFF);
    const int has_filter = (__atomic_load_n(filter_slot, __ATOMIC_ACQUIRE) != 0u);
    if (IsDebuggerPresent() || has_seh || has_filter)
    {
        RaiseException(0x80000003u /* EXCEPTION_BREAKPOINT */, 0u, 0u, (const void*)0);
        return;
    }
    OutputDebugStringA("[debugbreak]\n");
}

long __stdcall UnhandledExceptionFilter(void* info);

void __cdecl k32_seed_context(DUET32_CONTEXT* ctx);
void __cdecl k32_raise_exception_helper(DWORD dwExceptionCode, DWORD dwExceptionFlags, DWORD nNumberOfArguments,
                                        const void* lpArguments, DUET32_CONTEXT* ctx);
void __cdecl k32_rtl_unwind_helper(void* targetFrame, void* targetIp, void* excRecord, void* returnValue,
                                   DUET32_CONTEXT* ctx);

__attribute__((used)) void __cdecl k32_seed_context(DUET32_CONTEXT* ctx)
{
    if (!ctx)
        return;
    duet_seh32_zero(ctx, sizeof(*ctx));
    ctx->ContextFlags = DUET32_CONTEXT_I386_DEFAULT;
    duet_seh32_seed_fp_control(ctx);
}

__attribute__((used)) void __cdecl k32_raise_exception_helper(DWORD dwExceptionCode, DWORD dwExceptionFlags,
                                                              DWORD nNumberOfArguments, const void* lpArguments,
                                                              DUET32_CONTEXT* ctx)
{
    DUET32_EXCEPTION_RECORD rec;
    duet_seh32_zero(&rec, sizeof(rec));
    rec.ExceptionCode = dwExceptionCode;
    rec.ExceptionFlags = dwExceptionFlags;
    rec.ExceptionAddress = ctx ? ctx->Eip : 0u;
    if (nNumberOfArguments > DUET32_EXCEPTION_MAXIMUM_PARAMETERS)
        nNumberOfArguments = DUET32_EXCEPTION_MAXIMUM_PARAMETERS;
    rec.NumberParameters = nNumberOfArguments;
    if (lpArguments != (const void*)0)
    {
        const DWORD* args = (const DWORD*)lpArguments;
        for (DWORD i = 0; i < nNumberOfArguments; ++i)
            rec.ExceptionInformation[i] = args[i];
    }

    if (ctx && duet_seh32_dispatch(&rec, ctx) == DUET32_DISPATCH_CONTINUE_EXECUTION)
        duet_seh32_restore_context(ctx);

    DUET32_EXCEPTION_POINTERS ptrs;
    ptrs.ExceptionRecord = &rec;
    ptrs.ContextRecord = ctx;
    if (UnhandledExceptionFilter(&ptrs) == -1L /* EXCEPTION_CONTINUE_EXECUTION */ && ctx)
        duet_seh32_restore_context(ctx);

    duet_seh32_terminate(dwExceptionCode);
}

__attribute__((used)) void __cdecl k32_rtl_unwind_helper(void* targetFrame, void* targetIp, void* excRecord,
                                                         void* returnValue, DUET32_CONTEXT* ctx)
{
    duet_seh32_unwind(targetFrame, targetIp, (DUET32_EXCEPTION_RECORD*)excRecord,
                      (duet32_u32)(duet32_uintptr)returnValue, ctx);
}

/* RaiseException — captures caller CONTEXT32, sets ExceptionAddress, and
 * walks the 32-bit fs:[0] SEH chain before falling back to
 * UnhandledExceptionFilter and terminating. */
__attribute__((naked))
__declspec(dllexport) void __stdcall RaiseException(DWORD dwExceptionCode, DWORD dwExceptionFlags,
                                                    DWORD nNumberOfArguments, const void* lpArguments)
{
    __asm__ volatile(DUET32_NAKED_CAPTURE_TO_STACK_ASM("_k32_seed_context", 752) "pushl %eax\n\t"
                                                                                 "pushl 748(%eax)\n\t"
                                                                                 "pushl 744(%eax)\n\t"
                                                                                 "pushl 740(%eax)\n\t"
                                                                                 "pushl 736(%eax)\n\t"
                                                                                 "call _k32_raise_exception_helper\n\t"
                                                                                 "addl $20, %esp\n\t"
                                                                                 "addl $0x2CC, %esp\n\t"
                                                                                 "popl %edx\n\t"
                                                                                 "popl %ecx\n\t"
                                                                                 "popl %eax\n\t"
                                                                                 "popfl\n\t"
                                                                                 "ret $16");
}
#endif /* !DUETOS_K32_32_HOST_TEST */

/* ------------------------------------------------------------------
 * Heap policy
 * ------------------------------------------------------------------ */

/* HeapSetInformation / HeapQueryInformation — validates and persists
 * per-heap compatibility mode (0=standard, 1=lookaside, 2=LFH) and
 * per-heap/process-wide HeapEnableTerminationOnCorruption latches in
 * `s_heap_policies`, failing closed with ERROR_INVALID_PARAMETER on
 * unknown classes or malformed inputs. */
__declspec(dllexport) BOOL __stdcall HeapSetInformation(HANDLE HeapHandle, int HeapInformationClass,
                                                        void* HeapInformation, unsigned HeapInformationLength)
{
    DWORD err = 0u;
    const BOOL ok = k32_32_heap_policy_set(&s_heap_policies, (unsigned)(unsigned long)HeapHandle, HeapInformationClass,
                                           HeapInformation, HeapInformationLength, &err);
    if (!ok && err != 0u)
        SetLastError(err);
    return ok;
}

__declspec(dllexport) BOOL __stdcall HeapQueryInformation(HANDLE HeapHandle, int HeapInformationClass,
                                                          void* HeapInformation, unsigned HeapInformationLength,
                                                          unsigned* ReturnLength)
{
    DWORD err = 0u;
    const BOOL ok =
        k32_32_heap_policy_query(&s_heap_policies, (unsigned)(unsigned long)HeapHandle, HeapInformationClass,
                                 HeapInformation, HeapInformationLength, ReturnLength, &err);
    if (!ok && err != 0u)
        SetLastError(err);
    return ok;
}

/* ------------------------------------------------------------------
 * Module queries
 * ------------------------------------------------------------------ */

__declspec(dllexport) BOOL __stdcall GetModuleHandleExW(DWORD dwFlags, const wchar_t16* lpModuleName, void** phModule)
{
    /* The flags select a pin / unchanged-refcount tier. Every module
     * this loader knows about is preloaded and lives for the process
     * lifetime, so all three tiers behave identically. */
    (void)dwFlags;
    if (phModule == (void**)0)
        return 0;
    void* h = (void*)GetModuleHandleW(lpModuleName);
    *phModule = h;
    return h != (void*)0 ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall GetModuleHandleExA(DWORD dwFlags, const char* lpModuleName, void** phModule)
{
    (void)dwFlags;
    if (phModule == (void**)0)
        return 0;
    void* h = (void*)GetModuleHandleA(lpModuleName);
    *phModule = h;
    return h != (void*)0 ? 1 : 0;
}

/* GetModuleFileNameW — widen whatever GetModuleFileNameA produces so
 * the sentinel path stays in one place (kernel32_32.c) rather than
 * being spelled twice and drifting. */
__declspec(dllexport) DWORD __stdcall GetModuleFileNameW(HANDLE hModule, wchar_t16* lpFilename, DWORD nSize)
{
    char ascii[260];
    if (lpFilename == (wchar_t16*)0 || nSize == 0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    const DWORD cap = nSize < (DWORD)sizeof(ascii) ? nSize : (DWORD)sizeof(ascii);
    const DWORD n = GetModuleFileNameA(hModule, ascii, cap);
    if (n == 0)
        return 0;
    /* On truncation n == cap and ascii holds cap - 1 characters. */
    DWORD i = 0;
    for (; i + 1 < cap && ascii[i] != 0; ++i)
        lpFilename[i] = (wchar_t16)(unsigned char)ascii[i];
    lpFilename[i] = 0;
    return n;
}

__declspec(dllexport) HANDLE __stdcall LoadLibraryExW(const wchar_t16* lpLibFileName, HANDLE hFile, DWORD dwFlags)
{
    /* LOAD_LIBRARY_AS_DATAFILE and friends select a mapping mode that
     * only matters once resources are readable; the preload set is
     * mapped as an image either way. */
    (void)hFile;
    (void)dwFlags;
    return LoadLibraryW(lpLibFileName);
}

__declspec(dllexport) HANDLE __stdcall LoadLibraryExA(const char* lpLibFileName, HANDLE hFile, DWORD dwFlags)
{
    (void)hFile;
    (void)dwFlags;
    return LoadLibraryA(lpLibFileName);
}

/* ------------------------------------------------------------------
 * Directory enumeration teardown
 * ------------------------------------------------------------------ */

/* FindClose releases a FindFirstFile* snapshot. SYS_FILE_CLOSE (22)
 * routes the directory-handle range to the snapshot teardown and
 * treats an unknown handle as a documented no-op, so this is safe for
 * any handle a confused caller passes.
 *
 * NOTE for whoever audits the x86_64 sibling: kernel32_fs.c's
 * FindClose issues syscall 9, which is SYS_GETLASTERROR, not
 * SYS_FILE_CLOSE — its comment says "SYS_FILE_CLOSE (= 9)" but the
 * enum has been 22 for as long as the range has existed. That path
 * leaks the snapshot. Fixed here; the 64-bit file is owned by
 * another lane. */
static int k32_32_find_close_slot(unsigned raw);

__declspec(dllexport) BOOL __stdcall FindClose(HANDLE hFindFile)
{
    unsigned raw = (unsigned)(unsigned long)hFindFile;
    if (k32_32_find_close_slot(raw))
        return 1;
    duet_syscall1(22 /* SYS_FILE_CLOSE */, raw);
    return 1;
}

/* Resources moved to kernel32_32_resource.c when the shared `.rsrc`
 * walker landed. LoadResource used to be a return-NULL STUB here. */

/* ------------------------------------------------------------------
 * Error-message formatting
 * ------------------------------------------------------------------ */

/* FormatMessageW — supports FORMAT_MESSAGE_FROM_STRING,
 * FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS,
 * FORMAT_MESSAGE_ARGUMENT_ARRAY, FORMAT_MESSAGE_ALLOCATE_BUFFER, and
 * `%1..%9` positional insert expansion (with optional `!spec!`). */
static const duet_fm_uptr* k32_32_fm_args(DWORD dwFlags, void* Arguments, unsigned int* out_count)
{
    if (Arguments == (void*)0 || (dwFlags & DUET_FM_IGNORE_INSERTS) != 0u)
    {
        *out_count = 0u;
        return (const duet_fm_uptr*)0;
    }
    *out_count = 9u;
    if ((dwFlags & DUET_FM_ARGUMENT_ARRAY) != 0u)
        return (const duet_fm_uptr*)Arguments;
    /* va_list* on i386: *(va_list*)Arguments is a char* to consecutive 4-byte slots. */
    const duet_fm_uptr* va_slots = *(const duet_fm_uptr* const*)Arguments;
    if (va_slots == (const duet_fm_uptr*)0)
        *out_count = 0u;
    return va_slots;
}

#define DUET32_FM_MAX_ALLOC_CHARS 65536u

__declspec(dllexport) DWORD __stdcall FormatMessageW(DWORD dwFlags, const void* lpSource, DWORD dwMessageId,
                                                     DWORD dwLanguageId, wchar_t16* lpBuffer, DWORD nSize,
                                                     void* Arguments)
{
    (void)dwLanguageId;
    if (lpBuffer == (wchar_t16*)0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }

    wchar_t16 sys_wide[128];
    const wchar_t16* tmpl = (const wchar_t16*)0;
    if ((dwFlags & DUET_FM_FROM_STRING) != 0u)
    {
        tmpl = (const wchar_t16*)lpSource;
        if (tmpl == (const wchar_t16*)0)
        {
            SetLastError(87u /* ERROR_INVALID_PARAMETER */);
            return 0;
        }
    }
    else
    {
        const char* sys_a = duet_fm_system_message_a(dwMessageId);
        unsigned i = 0;
        for (; sys_a[i] != '\0' && i + 1u < 128u; ++i)
            sys_wide[i] = (wchar_t16)(unsigned char)sys_a[i];
        sys_wide[i] = 0u;
        tmpl = sys_wide;
    }

    unsigned int arg_count = 0u;
    const duet_fm_uptr* args = k32_32_fm_args(dwFlags, Arguments, &arg_count);

    if ((dwFlags & DUET_FM_ALLOCATE_BUFFER) != 0u)
    {
        const unsigned int need = duet_fm_format_w(tmpl, dwFlags, args, arg_count, 1, (unsigned short*)0, 0u);
        if (need >= DUET32_FM_MAX_ALLOC_CHARS)
        {
            SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
            return 0;
        }
        unsigned int alloc_chars = need + 1u;
        if (nSize > alloc_chars)
            alloc_chars = (nSize > DUET32_FM_MAX_ALLOC_CHARS) ? DUET32_FM_MAX_ALLOC_CHARS : nSize;
        wchar_t16* heap_buf = (wchar_t16*)LocalAlloc(LMEM_ZEROINIT, alloc_chars * (unsigned int)sizeof(wchar_t16));
        if (heap_buf == (wchar_t16*)0)
        {
            SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
            return 0;
        }
        (void)duet_fm_format_w(tmpl, dwFlags, args, arg_count, 1, heap_buf, alloc_chars);
        *(wchar_t16**)lpBuffer = heap_buf;
        return need;
    }

    if (nSize == 0u)
    {
        SetLastError(122u /* ERROR_INSUFFICIENT_BUFFER */);
        return 0;
    }
    const unsigned int need = duet_fm_format_w(tmpl, dwFlags, args, arg_count, 1, lpBuffer, nSize);
    if (need + 1u > nSize)
    {
        SetLastError(122u /* ERROR_INSUFFICIENT_BUFFER */);
        return nSize - 1u;
    }
    return need;
}

/* FormatMessageA — handles narrow lpSource / narrow %1..%9 string inserts
 * directly via duet_fm_format_w(default_wide_str=0) so narrow pointers are
 * never misread as UTF-16. Stack buffers stay below 4 KiB to avoid __chkstk;
 * oversized ALLOCATE_BUFFER outputs spill cleanly to a temporary LocalAlloc. */
__declspec(dllexport) DWORD __stdcall FormatMessageA(DWORD dwFlags, const void* lpSource, DWORD dwMessageId,
                                                     DWORD dwLanguageId, char* lpBuffer, DWORD nSize, void* Arguments)
{
    (void)dwLanguageId;
    if (lpBuffer == (char*)0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }

    wchar_t16 tmpl_w[512];
    const char* src_a = (const char*)0;
    if ((dwFlags & DUET_FM_FROM_STRING) != 0u)
    {
        src_a = (const char*)lpSource;
        if (src_a == (const char*)0)
        {
            SetLastError(87u /* ERROR_INVALID_PARAMETER */);
            return 0;
        }
    }
    else
    {
        src_a = duet_fm_system_message_a(dwMessageId);
    }
    unsigned ti = 0;
    for (; src_a[ti] != '\0' && ti + 1u < 512u; ++ti)
        tmpl_w[ti] = (wchar_t16)(unsigned char)src_a[ti];
    tmpl_w[ti] = 0u;

    unsigned int arg_count = 0u;
    const duet_fm_uptr* args = k32_32_fm_args(dwFlags, Arguments, &arg_count);

    const unsigned int need = duet_fm_format_w(tmpl_w, dwFlags, args, arg_count, 0, (unsigned short*)0, 0u);

    wchar_t16 stack_out_w[768];
    wchar_t16* out_w = stack_out_w;
    unsigned int out_cap = 768u;
    int heap_tmp = 0;

    if ((dwFlags & DUET_FM_ALLOCATE_BUFFER) != 0u)
    {
        if (need >= DUET32_FM_MAX_ALLOC_CHARS)
        {
            SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
            return 0;
        }
        if (need + 1u > out_cap)
        {
            out_w = (wchar_t16*)LocalAlloc(LMEM_ZEROINIT, (need + 1u) * (unsigned int)sizeof(wchar_t16));
            if (out_w == (wchar_t16*)0)
            {
                SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
                return 0;
            }
            out_cap = need + 1u;
            heap_tmp = 1;
        }
        (void)duet_fm_format_w(tmpl_w, dwFlags, args, arg_count, 0, out_w, out_cap);
        const unsigned int produced = (need < out_cap - 1u) ? need : (out_cap - 1u);
        unsigned int alloc_chars = produced + 1u;
        if (nSize > alloc_chars)
            alloc_chars = (nSize > DUET32_FM_MAX_ALLOC_CHARS) ? DUET32_FM_MAX_ALLOC_CHARS : nSize;
        char* heap_buf = (char*)LocalAlloc(LMEM_ZEROINIT, alloc_chars);
        if (heap_buf == (char*)0)
        {
            if (heap_tmp)
                (void)LocalFree((HANDLE)out_w);
            SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
            return 0;
        }
        for (unsigned int i = 0; i < produced; ++i)
            heap_buf[i] = (char)(out_w[i] & 0xFFu);
        heap_buf[produced] = '\0';
        if (heap_tmp)
            (void)LocalFree((HANDLE)out_w);
        *(char**)lpBuffer = heap_buf;
        return produced;
    }

    if (nSize == 0u)
    {
        SetLastError(122u /* ERROR_INSUFFICIENT_BUFFER */);
        return 0;
    }
    /* Compute the wide bounce capacity needed (up to min(need + 1, nSize),
     * bounded by DUET32_FM_MAX_ALLOC_CHARS). When the caller provides a buffer
     * larger than stack_out_w[768] and output exceeds 767 chars, spill to a
     * temporary LocalAlloc freed before return so nSize > 768 never silently
     * truncates at 767 characters. */
    const unsigned int want_chars = (need + 1u < nSize) ? (need + 1u) : nSize;
    const unsigned int bounce_cap = (want_chars > DUET32_FM_MAX_ALLOC_CHARS) ? DUET32_FM_MAX_ALLOC_CHARS : want_chars;
    if (bounce_cap > out_cap)
    {
        wchar_t16* heap_w = (wchar_t16*)LocalAlloc(LMEM_ZEROINIT, bounce_cap * (unsigned int)sizeof(wchar_t16));
        if (heap_w == (wchar_t16*)0)
        {
            SetLastError(122u /* ERROR_INSUFFICIENT_BUFFER */);
            lpBuffer[0] = '\0';
            return 0;
        }
        out_w = heap_w;
        out_cap = bounce_cap;
        heap_tmp = 1;
    }
    (void)duet_fm_format_w(tmpl_w, dwFlags, args, arg_count, 0, out_w, out_cap);
    const unsigned int produced = (need < out_cap - 1u) ? need : (out_cap - 1u);
    unsigned int i = 0;
    for (; i < produced && i + 1u < nSize; ++i)
        lpBuffer[i] = (char)(out_w[i] & 0xFFu);
    lpBuffer[i] = '\0';
    if (heap_tmp)
        (void)LocalFree((HANDLE)out_w);
    if (need + 1u > nSize || i < need)
        SetLastError(122u /* ERROR_INSUFFICIENT_BUFFER */);
    return i;
}

/* ------------------------------------------------------------------
 * Virtual memory, file metadata, disk/volume, console, temp & sysinfo
 * (needed by WoW64 PE32 zipalign, sort, winver, curl).
 * ------------------------------------------------------------------ */

#ifndef DUETOS_K32_32_HOST_TEST
__declspec(dllexport) void* __stdcall VirtualAlloc(void* lpAddress, DWORD dwSize, DWORD flAllocationType,
                                                   DWORD flProtect)
{
    if ((flAllocationType & 0x00200000u) != 0)
        return (void*)0;
    DWORD alloc_type = flAllocationType;
    if ((alloc_type & 0x3000u) == 0)
        alloc_type |= 0x3000u;                  /* MEM_COMMIT | MEM_RESERVE */
    DWORD prot = flProtect ? flProtect : 0x04u; /* PAGE_READWRITE */
    int rv = duet_syscall4(199 /* SYS_VIRTUAL_ALLOC */, dwSize, alloc_type, prot, (unsigned)(unsigned long)lpAddress);
    return (void*)(unsigned long)(unsigned int)rv;
}

__declspec(dllexport) BOOL __stdcall VirtualFree(void* lpAddress, DWORD dwSize, DWORD dwFreeType)
{
    DWORD ft = dwFreeType;
    if ((ft & 0xC000u) == 0)
        ft |= 0x8000u; /* MEM_RELEASE */
    int rv = duet_syscall3(200 /* SYS_VIRTUAL_FREE */, (unsigned)(unsigned long)lpAddress, dwSize, ft);
    return rv != 0 ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall VirtualProtect(void* lpAddress, DWORD dwSize, DWORD flNewProtect,
                                                    DWORD* lpflOldProtect)
{
    if (lpflOldProtect == (DWORD*)0)
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    /* The kernel handles both VirtualAlloc regions and other committed pages
     * (the PE image, preloaded DLLs, the stack) and reports each one's real
     * previous protection, so its verdict is returned as-is, matching the
     * x64 kernel32. */
    DWORD old_prot = 0;
    int rv = duet_syscall4(201 /* SYS_VIRTUAL_PROTECT */, (unsigned)(unsigned long)lpAddress, dwSize, flNewProtect,
                           (unsigned)(unsigned long)&old_prot);
    if (rv == 0)
    {
        SetLastError(487 /* ERROR_INVALID_ADDRESS */);
        return 0;
    }
    *lpflOldProtect = old_prot;
    return 1;
}
#endif /* !DUETOS_K32_32_HOST_TEST */

/* Per-handle transfer locks, kernel32_32_fs.c / kernel32_32_fileio.h. */
extern void Duet32FileIoLock(unsigned h);
extern void Duet32FileIoUnlock(unsigned h);

__declspec(dllexport) BOOL __stdcall SetEndOfFile(HANDLE hFile)
{
    const unsigned h_raw = (unsigned)(unsigned long)hFile;
    /* Resolve the file position here: SYS_FILE_TRUNCATE's "-1 = the cursor"
     * would arrive zero-extended as 0xFFFFFFFF. FileSeek64 returns it through
     * memory, because 2 GiB and more is negative in eax. Under the handle's
     * lock, so that no cursor transfer on another thread moves it between the
     * two calls. */
    long long cur = 0; /* in: move by 0; out: the position */
    Duet32FileIoLock(h_raw);
    if (duet_syscall4(240 /* SYS_WIN32_EXT_OP */, 1u /* FileSeek64 */, h_raw, (k32_32_uarg_t)(unsigned long)&cur,
                      1u /* FILE_CURRENT */) != 0)
    {
        Duet32FileIoUnlock(h_raw);
        SetLastError(6 /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    /* GAP: no cut at 4 GiB and more, the new size is one 32-bit register here -
     * revisit with a split-size SYS_FILE_TRUNCATE. */
    if (cur > 0xFFFFFFFFLL)
    {
        Duet32FileIoUnlock(h_raw);
        SetLastError(50 /* ERROR_NOT_SUPPORTED */);
        return 0;
    }
    int rc = duet_syscall2(232 /* SYS_FILE_TRUNCATE */, h_raw, (unsigned)cur);
    Duet32FileIoUnlock(h_raw);
    if (rc != 0)
    {
        SetLastError(5 /* ERROR_ACCESS_DENIED */);
        return 0;
    }
    return 1;
}

typedef struct
{
    DWORD dwFileAttributes;
    DWORD ftCreationTimeLo;
    DWORD ftCreationTimeHi;
    DWORD ftLastAccessTimeLo;
    DWORD ftLastAccessTimeHi;
    DWORD ftLastWriteTimeLo;
    DWORD ftLastWriteTimeHi;
    DWORD dwVolumeSerialNumber;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
    DWORD nNumberOfLinks;
    DWORD nFileIndexHigh;
    DWORD nFileIndexLow;
} DUET32_BY_HANDLE_FILE_INFO;

__declspec(dllexport) BOOL __stdcall GetFileInformationByHandle(HANDLE hFile, DUET32_BY_HANDLE_FILE_INFO* lpInfo)
{
    if (!lpInfo)
        return 0;
    unsigned char* z = (unsigned char*)lpInfo;
    for (unsigned i = 0; i < sizeof(*lpInfo); ++i)
        z[i] = 0;
    unsigned long long fsize = 0;
    int rc = duet_syscall2(24 /* SYS_FILE_FSTAT */, (unsigned)(unsigned long)hFile, (unsigned)(unsigned long)&fsize);
    if (rc != 0)
    {
        SetLastError(6 /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    lpInfo->dwFileAttributes = 0x80u; /* FILE_ATTRIBUTE_NORMAL */
    lpInfo->dwVolumeSerialNumber = 0xD0E70532u;
    lpInfo->nFileSizeLow = (DWORD)(fsize & 0xFFFFFFFFu);
    lpInfo->nFileSizeHigh = (DWORD)(fsize >> 32);
    lpInfo->nNumberOfLinks = 1u;
    lpInfo->nFileIndexLow = (DWORD)(unsigned long)hFile;
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetDiskFreeSpaceExW(const wchar_t16* lpDirectoryName,
                                                         unsigned long long* lpFreeBytesAvailableToCaller,
                                                         unsigned long long* lpTotalNumberOfBytes,
                                                         unsigned long long* lpTotalNumberOfFreeBytes)
{
    (void)lpDirectoryName;
    if (lpFreeBytesAvailableToCaller)
        *lpFreeBytesAvailableToCaller = 256ULL * 1024ULL * 1024ULL;
    if (lpTotalNumberOfBytes)
        *lpTotalNumberOfBytes = 512ULL * 1024ULL * 1024ULL;
    if (lpTotalNumberOfFreeBytes)
        *lpTotalNumberOfFreeBytes = 256ULL * 1024ULL * 1024ULL;
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetDiskFreeSpaceA(const char* lpRootPathName, DWORD* lpSectorsPerCluster,
                                                       DWORD* lpBytesPerSector, DWORD* lpNumberOfFreeClusters,
                                                       DWORD* lpTotalNumberOfClusters)
{
    (void)lpRootPathName;
    if (lpSectorsPerCluster)
        *lpSectorsPerCluster = 8u;
    if (lpBytesPerSector)
        *lpBytesPerSector = 512u;
    if (lpNumberOfFreeClusters)
        *lpNumberOfFreeClusters = 65536u;
    if (lpTotalNumberOfClusters)
        *lpTotalNumberOfClusters = 131072u;
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetVolumeInformationW(const wchar_t16* lpRootPathName, wchar_t16* lpVolumeNameBuf,
                                                           DWORD nVolumeNameSize, DWORD* lpVolumeSerialNumber,
                                                           DWORD* lpMaximumComponentLength, DWORD* lpFileSystemFlags,
                                                           wchar_t16* lpFileSystemNameBuf, DWORD nFileSystemNameSize)
{
    (void)lpRootPathName;
    static const wchar_t16 kVol[] = {'D', 'U', 'E', 'T', 'O', 'S', 0};
    static const wchar_t16 kFs[] = {'F', 'A', 'T', '3', '2', 0};
    if (lpVolumeNameBuf && nVolumeNameSize > 0)
    {
        DWORD i = 0;
        for (; kVol[i] && i + 1 < nVolumeNameSize; ++i)
            lpVolumeNameBuf[i] = kVol[i];
        lpVolumeNameBuf[i] = 0;
    }
    if (lpVolumeSerialNumber)
        *lpVolumeSerialNumber = 0xD0E70532u;
    if (lpMaximumComponentLength)
        *lpMaximumComponentLength = 255u;
    if (lpFileSystemFlags)
        *lpFileSystemFlags = 0x00000003u; /* CASE_PRESERVED_NAMES | UNICODE_ON_DISK */
    if (lpFileSystemNameBuf && nFileSystemNameSize > 0)
    {
        DWORD i = 0;
        for (; kFs[i] && i + 1 < nFileSystemNameSize; ++i)
            lpFileSystemNameBuf[i] = kFs[i];
        lpFileSystemNameBuf[i] = 0;
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall IsDBCSLeadByteEx(DWORD CodePage, unsigned char TestChar)
{
    (void)CodePage;
    (void)TestChar;
    return 0;
}

__declspec(dllexport) HANDLE __stdcall FindFirstVolumeW(wchar_t16* lpszVolumeName, DWORD cchBufferLength)
{
    if (lpszVolumeName && cchBufferLength > 0)
        lpszVolumeName[0] = 0;
    SetLastError(18 /* ERROR_NO_MORE_FILES */);
    return (HANDLE)(unsigned long)0xFFFFFFFFu;
}

__declspec(dllexport) BOOL __stdcall FindNextVolumeW(HANDLE hFindVolume, wchar_t16* lpszVolumeName,
                                                     DWORD cchBufferLength)
{
    (void)hFindVolume;
    if (lpszVolumeName && cchBufferLength > 0)
        lpszVolumeName[0] = 0;
    SetLastError(18 /* ERROR_NO_MORE_FILES */);
    return 0;
}

__declspec(dllexport) BOOL __stdcall FindVolumeClose(HANDLE hFindVolume)
{
    (void)hFindVolume;
    return 1;
}

typedef struct
{
    unsigned short wProcessorArchitecture;
    unsigned short wReserved;
    DWORD dwPageSize;
    void* lpMinimumApplicationAddress;
    void* lpMaximumApplicationAddress;
    DWORD dwActiveProcessorMask;
    DWORD dwNumberOfProcessors;
    DWORD dwProcessorType;
    DWORD dwAllocationGranularity;
    unsigned short wProcessorLevel;
    unsigned short wProcessorRevision;
} DUET32_SYSTEM_INFO;

__declspec(dllexport) void __stdcall GetSystemInfo(DUET32_SYSTEM_INFO* lpSystemInfo)
{
    if (!lpSystemInfo)
        return;
    lpSystemInfo->wProcessorArchitecture = 0; /* PROCESSOR_ARCHITECTURE_INTEL */
    lpSystemInfo->wReserved = 0;
    lpSystemInfo->dwPageSize = 4096u;
    lpSystemInfo->lpMinimumApplicationAddress = (void*)0x00010000u;
    lpSystemInfo->lpMaximumApplicationAddress = (void*)0x7FFEFFFFu;
    lpSystemInfo->dwActiveProcessorMask = 0xFu;
    lpSystemInfo->dwNumberOfProcessors = 4u;
    lpSystemInfo->dwProcessorType = 586u;
    lpSystemInfo->dwAllocationGranularity = 65536u;
    lpSystemInfo->wProcessorLevel = 6u;
    lpSystemInfo->wProcessorRevision = 0x0101u;
}

typedef struct
{
    DWORD dwLength;
    DWORD dwMemoryLoad;
    unsigned long long ullTotalPhys;
    unsigned long long ullAvailPhys;
    unsigned long long ullTotalPageFile;
    unsigned long long ullAvailPageFile;
    unsigned long long ullTotalVirtual;
    unsigned long long ullAvailVirtual;
    unsigned long long ullAvailExtendedVirtual;
} DUET32_MEMORYSTATUSEX;

static int k32_32_sys_mem_status(DUET32_MEMORYSTATUSEX* status)
{
    return duet_syscall1(47 /* SYS_MEM_STATUS */, (unsigned)(unsigned long)status);
}

/* The kernel fills the whole struct from its frame counters, or leaves it
 * alone and fails. Only the address-space figures need fixing up: the kernel
 * reports the 64-bit user range, a 32-bit program has 2 GiB. */
__declspec(dllexport) BOOL __stdcall GlobalMemoryStatusEx(DUET32_MEMORYSTATUSEX* lpBuffer)
{
    const unsigned long long user_bytes = 0x7FFE0000ULL; /* 0x00010000..0x7FFEFFFF, as GetSystemInfo reports */
    unsigned long long mapped;
    if (!lpBuffer || lpBuffer->dwLength != sizeof(*lpBuffer) || k32_32_sys_mem_status(lpBuffer) != 0)
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    mapped = lpBuffer->ullTotalVirtual - lpBuffer->ullAvailVirtual;
    lpBuffer->ullTotalVirtual = user_bytes;
    lpBuffer->ullAvailVirtual = (mapped < user_bytes) ? user_bytes - mapped : 0ULL;
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetConsoleMode(HANDLE hConsoleHandle, DWORD* lpMode)
{
    if (!lpMode)
        return 0;
    const unsigned raw = (unsigned)(unsigned long)hConsoleHandle;
    if (raw == 0xFFFFFFF6u)
    {
        *lpMode = 0x07u;
        return 1;
    }
    if (raw == 0xFFFFFFF5u || raw == 0xFFFFFFF4u)
    {
        *lpMode = 0x03u;
        return 1;
    }
    SetLastError(6 /* ERROR_INVALID_HANDLE */);
    return 0;
}

__declspec(dllexport) DWORD __stdcall GetTempPath2A(DWORD BufferLength, char* Buffer)
{
    if (!Buffer || BufferLength < 4u)
        return 4u;
    Buffer[0] = 'X';
    Buffer[1] = ':';
    Buffer[2] = '\\';
    Buffer[3] = '\0';
    return 3u;
}

static DWORD g_k32_temp_seq = 1u;

__declspec(dllexport) DWORD __stdcall GetTempFileNameA(const char* lpPathName, const char* lpPrefixString,
                                                       DWORD uUnique, char* lpTempFileName)
{
    char directory[DUET_FULL_PATH_CAP];
    if (!lpPathName || !lpTempFileName)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    DWORD id = uUnique ? (uUnique & 0xFFFFu) : (g_k32_temp_seq++ & 0xFFFFu);
    if (id == 0)
        id = 1u;
    duet_process_directory(directory);
    const DWORD error = duet_temp_name(directory, lpPathName, lpPrefixString, id, lpTempFileName);
    if (error != 0u)
        SetLastError(error);
    return error == 0u ? id : 0u;
}

__declspec(dllexport) unsigned short __stdcall SetThreadUILanguage(unsigned short LangId)
{
    return LangId != 0 ? LangId : 0x0409u;
}

/* ------------------------------------------------------------------
 * Wave 5 Classic WoW 1.12.1 / PE32 kernel32_32 completeness (63 exports)
 * ------------------------------------------------------------------ */

extern __declspec(dllexport) void __stdcall GetSystemTime(void* lpSystemTime);
extern __declspec(dllexport) void __stdcall GetSystemTimeAsFileTime(void* lpFileTime);
extern __declspec(dllexport) DWORD __stdcall WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds);
extern __declspec(dllexport) HANDLE __stdcall OpenMutexW(DWORD desired, BOOL inherit, const wchar_t16* name);

#include "../common/duet_dos_glob.h"

static int k32_32_tolower(int c)
{
    return (c >= 'A' && c <= 'Z') ? (c + 32) : c;
}

__declspec(dllexport) UINT __stdcall SetHandleCount(UINT uNumber)
{
    return uNumber;
}

__declspec(dllexport) BOOL __stdcall Beep(DWORD dwFreq, DWORD dwDuration)
{
    (void)dwFreq;
    (void)dwDuration;
    return 1;
}

__declspec(dllexport) void __stdcall FatalAppExitA(UINT uAction, const char* lpMessageText)
{
    (void)uAction;
    if (lpMessageText)
        OutputDebugStringA(lpMessageText);
    duet32_process_exit(1u);
}

__declspec(dllexport) int __stdcall CompareFileTime(const DWORD* ft1, const DWORD* ft2)
{
    if (!ft1 || !ft2)
        return 0;
    if (ft1[1] != ft2[1])
        return (ft1[1] < ft2[1]) ? -1 : 1;
    if (ft1[0] != ft2[0])
        return (ft1[0] < ft2[0]) ? -1 : 1;
    return 0;
}

__declspec(dllexport) int __stdcall CompareStringA(DWORD locale, DWORD flags, const char* s1, int c1, const char* s2,
                                                   int c2)
{
    (void)locale;
    if (!s1 || !s2)
        return 0;
    int ci = (flags & 1u) != 0;
    int i = 0;
    for (;;)
    {
        int e1 = (c1 >= 0) ? (i >= c1) : (s1[i] == '\0');
        int e2 = (c2 >= 0) ? (i >= c2) : (s2[i] == '\0');
        if (e1 && e2)
            return 2; /* CSTR_EQUAL */
        if (e1)
            return 1; /* CSTR_LESS_THAN */
        if (e2)
            return 3; /* CSTR_GREATER_THAN */
        int a = (unsigned char)s1[i];
        int b = (unsigned char)s2[i];
        if (ci)
        {
            a = k32_32_tolower(a);
            b = k32_32_tolower(b);
        }
        if (a != b)
            return (a < b) ? 1 : 3;
        ++i;
    }
}

__declspec(dllexport) BOOL __stdcall CreateDirectoryA(const char* lpPathName, void* lpSecurityAttributes)
{
    (void)lpSecurityAttributes;
    if (!lpPathName)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    char norm[DUET_KERNEL_PATH_CAP];
    int ends_in_sep = 0;
    unsigned len = 0;
    const DWORD name_error = duet_resolve_process_path(lpPathName, norm, &ends_in_sep);
    if (name_error != 0u)
    {
        SetLastError(name_error);
        return 0;
    }
    while (norm[len] != '\0')
        ++len;
    int rc = duet_syscall2(180 /* SYS_FILE_MKDIR */, (k32_32_uarg_t)(unsigned long)norm, (unsigned)len);
    return rc >= 0 ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall DeleteFileA(const char* lpFileName)
{
    if (!lpFileName)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    char norm[DUET_KERNEL_PATH_CAP];
    unsigned len = 0;
    const DWORD name_error = duet_resolve_process_path(lpFileName, norm, (int*)0);
    if (name_error != 0u)
    {
        SetLastError(name_error);
        return 0;
    }
    while (norm[len] != '\0')
        ++len;
    int rc = duet_syscall2(143 /* SYS_FILE_UNLINK */, (k32_32_uarg_t)(unsigned long)norm, (unsigned)len);
    if (rc >= 0)
        return 1;
    /* NTSTATUS -> Win32: a handle holds the file without FILE_SHARE_DELETE,
     * access denied, otherwise not found. */
    if ((unsigned)rc == 0xC0000043u)
        SetLastError(32u /* ERROR_SHARING_VIOLATION */);
    else if ((unsigned)rc == 0xC0000022u)
        SetLastError(5u /* ERROR_ACCESS_DENIED */);
    else
        SetLastError(2u /* ERROR_FILE_NOT_FOUND */);
    return 0;
}

typedef struct
{
    char name[64];
    unsigned attributes;
    unsigned pad;
    unsigned size_lo;
    unsigned size_hi;
    unsigned char reserved[16];
} K32DirReport32;

typedef struct
{
    int in_use;
    int dir_h;
    char pattern[64];
} K32FindSlot32;

static K32FindSlot32 s_find_slots[8];

static int k32_32_find_close_slot(unsigned raw)
{
    if (raw < 0xF1000001u || raw >= 0xF1000009u)
        return 0;
    K32FindSlot32* sl = &s_find_slots[raw - 0xF1000001u];
    if (sl->in_use)
    {
        (void)duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)sl->dir_h);
        sl->in_use = 0;
    }
    return 1;
}

static void k32_32_fill_find_data(void* lpFindFileData, const K32DirReport32* rep)
{
    unsigned char* d = (unsigned char*)lpFindFileData;
    for (unsigned i = 0; i < 320u; ++i)
        d[i] = 0;
    *(DWORD*)(d + 0) = rep->attributes ? rep->attributes : 0x80u; /* FILE_ATTRIBUTE_NORMAL */
    *(DWORD*)(d + 28) = rep->size_hi;
    *(DWORD*)(d + 32) = rep->size_lo;
    unsigned i = 0;
    for (; i < 63u && rep->name[i]; ++i)
        d[44u + i] = (unsigned char)rep->name[i];
    d[44u + i] = 0;
}

__declspec(dllexport) BOOL __stdcall FindNextFileA(HANDLE hFindFile, void* lpFindFileData)
{
    if (!lpFindFileData)
        return 0;
    unsigned raw = (unsigned)(unsigned long)hFindFile;
    if (raw < 0xF1000001u || raw >= 0xF1000009u)
    {
        SetLastError(18u /* ERROR_NO_MORE_FILES */);
        return 0;
    }
    K32FindSlot32* sl = &s_find_slots[raw - 0xF1000001u];
    if (!sl->in_use)
    {
        SetLastError(18u);
        return 0;
    }
    K32DirReport32 rep;
    for (;;)
    {
        int rc = duet_syscall2(155 /* SYS_DIR_NEXT */, (unsigned)sl->dir_h, (k32_32_uarg_t)(unsigned long)&rep);
        if (rc <= 0)
        {
            SetLastError(18u /* ERROR_NO_MORE_FILES */);
            return 0;
        }
        if (duet_win32_dos_glob_match(sl->pattern, rep.name))
        {
            k32_32_fill_find_data(lpFindFileData, &rep);
            return 1;
        }
    }
}

__declspec(dllexport) HANDLE __stdcall FindFirstFileA(const char* lpFileName, void* lpFindFileData)
{
    if (!lpFileName || !lpFindFileData)
    {
        SetLastError(2u /* ERROR_FILE_NOT_FOUND */);
        return (HANDLE)-1;
    }
    char directory[DUET_FULL_PATH_CAP];
    char dir[DUET_KERNEL_PATH_CAP];
    char pattern[DUET_FIND_PATTERN_CAP];
    duet_process_directory(directory);
    const DWORD name_error = duet_find_target(directory, lpFileName, dir, pattern);
    if (name_error != 0u)
    {
        SetLastError(name_error);
        return (HANDLE)-1;
    }
    int dh = duet_syscall1(154 /* SYS_DIR_OPEN */, (k32_32_uarg_t)(unsigned long)dir);
    if (dh < 0)
    {
        SetLastError(2u);
        return (HANDLE)-1;
    }
    int slot = -1;
    for (int i = 0; i < 8; ++i)
    {
        if (!s_find_slots[i].in_use)
        {
            slot = i;
            break;
        }
    }
    if (slot < 0)
    {
        (void)duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)dh);
        SetLastError(8u);
        return (HANDLE)-1;
    }
    s_find_slots[slot].in_use = 1;
    s_find_slots[slot].dir_h = dh;
    for (unsigned i = 0; i < sizeof(pattern); ++i)
        s_find_slots[slot].pattern[i] = pattern[i];
    HANDLE h = (HANDLE)(unsigned long)(0xF1000001u + (unsigned)slot);
    if (!FindNextFileA(h, lpFindFileData))
    {
        (void)duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)dh);
        s_find_slots[slot].in_use = 0;
        SetLastError(2u);
        return (HANDLE)-1;
    }
    return h;
}

/* `hfile` is a kernel handle of the mapping's own (or the program's value when
 * that names no file). Its views use the same one, and the last of mapping
 * handle and views closes it, so the program may close its handle in any way. */
typedef struct
{
    int in_use;
    HANDLE hfile;
    DWORD protect;
    unsigned size;
} K32MapSlot32;

typedef struct
{
    int in_use; /* taken before the slow work on the view; `base` stays NULL until the view is complete */
    void* base;
    HANDLE hfile;
    unsigned file_offset;
    unsigned size;
    int writable;
    unsigned char* baseline; /* writable file view: what the file last matched */
} K32MapView32;

static K32MapSlot32 s_map_slots[16];
static K32MapView32 s_map_views[32];

/* Take a free entry; of two threads only one gets it. */
static int k32_32_take_slot(int* in_use)
{
    int expected = 0;
    return __atomic_compare_exchange_n(in_use, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
}
static void k32_32_free_slot(int* in_use)
{
    __atomic_store_n(in_use, 0, __ATOMIC_RELEASE);
}

/* A mapping handle or a view just went: close the file if it was the last. An
 * entry counts from the moment it is taken, so a view that is being made keeps
 * the file. Two threads that drop the last two users at once may both close
 * it; the second close names a dead handle (the value carries a generation). */
static void k32_32_release_mapped_file(HANDLE hfile)
{
    if (!Duet32IsFileHandle(hfile))
        return;
    for (int i = 0; i < 16; ++i)
    {
        if (s_map_slots[i].in_use && s_map_slots[i].hfile == hfile)
            return;
    }
    for (int i = 0; i < 32; ++i)
    {
        if (s_map_views[i].in_use && s_map_views[i].hfile == hfile)
            return;
    }
    duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)(unsigned long)hfile);
}

void k32_32_close_mapping(unsigned raw)
{
    if (raw < 0xD04A0001u || raw >= 0xD04A0011u)
        return;
    K32MapSlot32* sl = &s_map_slots[raw - 0xD04A0001u];
    if (!sl->in_use)
        return;
    const HANDLE hfile = sl->hfile;
    sl->hfile = (HANDLE)-1;
    k32_32_free_slot(&sl->in_use); /* last: another thread may take it at once */
    k32_32_release_mapped_file(hfile);
}

/* Give a view's entry back and close its file if this was the last user. */
static void k32_32_drop_view(K32MapView32* view)
{
    const HANDLE hfile = view->hfile;
    view->base = (void*)0;
    view->baseline = (unsigned char*)0;
    view->hfile = (HANDLE)-1;
    k32_32_free_slot(&view->in_use); /* last, as above */
    k32_32_release_mapped_file(hfile);
}

/* Move up to `n` bytes between `buf` and file `hf` at `off` in one syscall, for
 * the mapping code. Positional, so the program's cursor is neither used nor
 * moved, and no file position comes back through eax, where 2 GiB and more is
 * negative. Returns the bytes moved (at most one 4 KiB kernel stage, 0 = end of
 * file) or a negative value. `buf` is borrowed for the call. */
static int k32_32_file_at(int is_write, unsigned hf, const void* buf, unsigned n, unsigned long long off)
{
    return duet_syscall5(is_write ? 243 /* SYS_FILE_WRITE_AT */ : 242 /* SYS_FILE_READ_AT */, hf,
                         (k32_32_uarg_t)(unsigned long)buf, n, (unsigned)off, (unsigned)(off >> 32));
}

/* Append zeros until the file holds `size` bytes. Returns 0, or the Win32
 * error: the kernel gives no reason, so a write refused before anything was
 * appended counts as missing access and one that stops part way as a full
 * disk. The caller holds the handle's transfer lock, so that a WriteFile that
 * appends on another thread does not get its bytes zeroed. */
static DWORD k32_32_grow_file(unsigned hf, unsigned long long size)
{
    static const unsigned char zeros[4096] = {0}; /* one kernel stage */
    unsigned long long have = 0ULL;
    DWORD error = 0u;
    if (duet_syscall2(24 /* SYS_FILE_FSTAT */, hf, (k32_32_uarg_t)(unsigned long)&have) != 0)
        error = 6u /* ERROR_INVALID_HANDLE */;
    for (unsigned long long at = have; error == 0u && at < size;)
    {
        const unsigned chunk = size - at < sizeof(zeros) ? (unsigned)(size - at) : (unsigned)sizeof(zeros);
        const int n = k32_32_file_at(1, hf, zeros, chunk, at);
        if (n < 0 && at == have)
            error = 5u /* ERROR_ACCESS_DENIED */;
        else if (n <= 0)
            error = 112u /* ERROR_DISK_FULL */;
        else
            at += (unsigned)n;
    }
    return error;
}

__declspec(dllexport) HANDLE __stdcall CreateFileMappingA(HANDLE hFile, void* sec, DWORD protect, DWORD sizeHigh,
                                                          DWORD sizeLow, const char* lpName)
{
    (void)sec;
    (void)lpName;
    if (sizeHigh != 0u)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (HANDLE)0;
    }
    DWORD base_prot = protect & 0xFFu;
    if (base_prot == 0u)
        base_prot = 0x04u; /* PAGE_READWRITE */
    if (base_prot != 0x02u /* PAGE_READONLY */ && base_prot != 0x04u /* PAGE_READWRITE */ &&
        base_prot != 0x08u /* PAGE_WRITECOPY */ && base_prot != 0x20u /* PAGE_EXECUTE_READ */ &&
        base_prot != 0x40u /* PAGE_EXECUTE_READWRITE */ && base_prot != 0x80u /* PAGE_EXECUTE_WRITECOPY */)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (HANDLE)0;
    }
    unsigned sz = sizeLow;
    if (sz == 0u && hFile != (HANDLE)-1 && Duet32IsFileHandle(hFile))
    {
        /* SYS_FILE_FSTAT writes an 8-byte u64; passing a 4-byte slot would
         * overwrite adjacent stack bytes on i386. */
        unsigned long long fsz = 0ULL;
        if (duet_syscall2(24 /* SYS_FILE_FSTAT */, (k32_32_uarg_t)(unsigned long)hFile,
                          (k32_32_uarg_t)(unsigned long)&fsz) == 0)
            sz = (fsz > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (unsigned)(fsz & 0xFFFFFFFFu);
    }
    if (sz == 0u)
        sz = 4096u;
    for (int i = 0; i < 16; ++i)
    {
        if (k32_32_take_slot(&s_map_slots[i].in_use))
        {
            if (Duet32IsFileHandle(hFile))
            {
                /* GAP: this takes one of the 16 file handles of the process -
                 * revisit when that table grows. */
                const unsigned hf = (unsigned)(unsigned long)hFile;
                const int own = duet_syscall2(240 /* SYS_WIN32_EXT_OP */, 21u /* kWin32ExtFileDuplicate */, hf);
                if (own <= 0)
                {
                    unsigned long long fsz = 0ULL;
                    const int live =
                        duet_syscall2(24 /* SYS_FILE_FSTAT */, hf, (k32_32_uarg_t)(unsigned long)&fsz) == 0;
                    k32_32_free_slot(&s_map_slots[i].in_use);
                    SetLastError(live ? 8u /* ERROR_NOT_ENOUGH_MEMORY */ : 6u /* ERROR_INVALID_HANDLE */);
                    return (HANDLE)0;
                }
                /* As on Windows, a mapping longer than the file grows it now: a
                 * later write-back sends changed bytes only. Under the lock of
                 * the program's handle, which its own appends take. */
                if (sizeLow != 0u && (base_prot == 0x04u || base_prot == 0x40u))
                {
                    Duet32FileIoLock(hf);
                    const DWORD grow_error = k32_32_grow_file(hf, sizeLow);
                    Duet32FileIoUnlock(hf);
                    if (grow_error != 0u)
                    {
                        duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)own);
                        k32_32_free_slot(&s_map_slots[i].in_use);
                        SetLastError(grow_error);
                        return (HANDLE)0;
                    }
                }
                hFile = (HANDLE)(unsigned long)(unsigned)own;
            }
            s_map_slots[i].hfile = hFile;
            s_map_slots[i].protect = base_prot;
            s_map_slots[i].size = sz;
            return (HANDLE)(unsigned long)(0xD04A0001u + (unsigned)i);
        }
    }
    SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
    return (HANDLE)0;
}

__declspec(dllexport) void* __stdcall MapViewOfFile(HANDLE hFileMappingObject, DWORD dwDesiredAccess,
                                                    DWORD dwFileOffsetHigh, DWORD dwFileOffsetLow,
                                                    unsigned dwNumberOfBytesToMap)
{
    unsigned raw = (unsigned)(unsigned long)hFileMappingObject;
    if (raw < 0xD04A0001u || raw >= 0xD04A0011u)
    {
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
        return (void*)0;
    }
    K32MapSlot32* sl = &s_map_slots[raw - 0xD04A0001u];
    if (!sl->in_use)
    {
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
        return (void*)0;
    }
    if (dwFileOffsetHigh != 0u)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (void*)0;
    }
    const int prot_writeback =
        (sl->protect == 0x04u /* PAGE_READWRITE */ || sl->protect == 0x40u /* PAGE_EXECUTE_READWRITE */);
    /* As Windows: FILE_MAP_WRITE decides. FILE_MAP_COPY (bit 0) counts only
     * without it; FILE_MAP_ALL_ACCESS contains both and is a writable view. */
    const int req_write = (dwDesiredAccess & 0x0002u /* FILE_MAP_WRITE */) != 0u;
    if (req_write && !prot_writeback)
    {
        SetLastError(5u /* ERROR_ACCESS_DENIED */);
        return (void*)0;
    }
    if (dwFileOffsetLow >= sl->size)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (void*)0;
    }
    const unsigned avail = sl->size - dwFileOffsetLow;
    if (dwNumberOfBytesToMap > avail)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (void*)0;
    }
    unsigned sz = dwNumberOfBytesToMap ? dwNumberOfBytesToMap : avail;
    if (sz > 64u * 1024u * 1024u)
    {
        SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
        return (void*)0;
    }
    int vslot = -1;
    for (int i = 0; i < 32; ++i)
    {
        if (k32_32_take_slot(&s_map_views[i].in_use))
        {
            vslot = i;
            break;
        }
    }
    if (vslot < 0)
    {
        SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
        return (void*)0;
    }
    /* The entry holds the mapping's file from here on, also if the program
     * closes the mapping handle while the view is being made. */
    K32MapView32* const view = &s_map_views[vslot];
    view->hfile = sl->hfile;
    void* mem = VirtualAlloc((void*)0, sz, 0x3000u, 0x04u);
    if (!mem)
    {
        k32_32_drop_view(view);
        SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
        return (void*)0;
    }
    if (sl->hfile != (HANDLE)-1 && Duet32IsFileHandle(sl->hfile))
    {
        const unsigned hf = (unsigned)(unsigned long)sl->hfile;
        /* A view that is not the file's content must not exist: a writable
         * one would later overwrite the file with the zero fill. */
        DWORD read_error = 0u;
        for (unsigned total = 0; total < sz;)
        {
            const int n = k32_32_file_at(0, hf, (unsigned char*)mem + total, sz - total,
                                         (unsigned long long)dwFileOffsetLow + total);
            if (n < 0)
                read_error = 5u /* ERROR_ACCESS_DENIED */;
            if (n <= 0)
                break; /* 0 = end of file: the rest of the view stays zero */
            total += (unsigned)n;
        }
        if (read_error != 0u)
        {
            (void)VirtualFree(mem, 0u, 0x8000u);
            k32_32_drop_view(view);
            SetLastError(read_error);
            return (void*)0;
        }
    }
    const int want_writeback = req_write && prot_writeback;
    unsigned char* baseline = (unsigned char*)0;
    if (want_writeback && sl->hfile != (HANDLE)-1 && Duet32IsFileHandle(sl->hfile))
    {
        baseline = (unsigned char*)VirtualAlloc((void*)0, sz, 0x3000u, 0x04u);
        if (!baseline)
        {
            (void)VirtualFree(mem, 0u, 0x8000u);
            k32_32_drop_view(view);
            SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
            return (void*)0;
        }
        for (unsigned i = 0; i < sz; ++i)
            baseline[i] = ((const unsigned char*)mem)[i];
    }
    view->baseline = baseline;
    view->file_offset = dwFileOffsetLow;
    view->size = sz;
    view->writable = want_writeback;
    __atomic_store_n(&view->base, mem, __ATOMIC_RELEASE); /* last: the view is complete */
    return mem;
}

#include "../common/duet_view_sync.h"

static long long k32_32_view_io(void* file, int write, void* buf, unsigned len, unsigned long long off)
{
    return len == 0u ? 0 : k32_32_file_at(write, (unsigned)(unsigned long)file, buf, len, off);
}

/* Write what the program changed in a view to its file at the view's offset.
 * Returns 0 when the file refuses. The lock is for the read-patch-write of a
 * run of changes: two views of one mapping must not undo each other's bytes. */
static int k32_32_write_view(K32MapView32* view)
{
    if (!view->writable || view->baseline == (unsigned char*)0)
        return 1;
    const unsigned hf = (unsigned)(unsigned long)view->hfile;
    /* The size tells the write-back where to fill up a file that got cut. A
     * file that cannot be asked fails at its first transfer, if there is one. */
    unsigned long long fsz = 0ULL;
    Duet32FileIoLock(hf);
    if (duet_syscall2(24 /* SYS_FILE_FSTAT */, hf, (k32_32_uarg_t)(unsigned long)&fsz) != 0)
        fsz = ~0ULL;
    const int ok = duet_view_write_back((const unsigned char*)view->base, view->baseline, view->size, view->file_offset,
                                        fsz, k32_32_view_io, view->hfile);
    Duet32FileIoUnlock(hf);
    return ok;
}

/* ExitProcess: views the program never unmapped still reach their files.
 * GAP: a process that ends without ExitProcess loses them, and views are not
 * coherent with ReadFile/WriteFile or with each other - revisit with kernel
 * section objects. */
void k32_32_flush_views(void)
{
    for (int i = 0; i < 32; ++i)
    {
        /* `base` is the last thing MapViewOfFile sets: without it another thread
         * is still making the view, and the program has changed nothing in it. */
        if (s_map_views[i].in_use && __atomic_load_n(&s_map_views[i].base, __ATOMIC_ACQUIRE) != (void*)0)
            (void)k32_32_write_view(&s_map_views[i]);
    }
}

__declspec(dllexport) BOOL __stdcall FlushViewOfFile(const void* lpBaseAddress, unsigned dwNumberOfBytesToFlush)
{
    (void)dwNumberOfBytesToFlush; /* every change in the view is written back */
    const unsigned char* addr = (const unsigned char*)lpBaseAddress;
    for (int i = 0; i < 32; ++i)
    {
        const unsigned char* base = (const unsigned char*)s_map_views[i].base;
        if (!s_map_views[i].in_use || base == (const unsigned char*)0 || addr < base ||
            addr >= base + s_map_views[i].size)
            continue;
        if (!k32_32_write_view(&s_map_views[i]))
        {
            SetLastError(29u /* ERROR_WRITE_FAULT */);
            return 0;
        }
        return 1;
    }
    SetLastError(487u /* ERROR_INVALID_ADDRESS */);
    return 0;
}

__declspec(dllexport) BOOL __stdcall UnmapViewOfFile(const void* lpBaseAddress)
{
    if (!lpBaseAddress)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    int write_ok = 1;
    for (int i = 0; i < 32; ++i)
    {
        if (s_map_views[i].in_use && s_map_views[i].base == lpBaseAddress)
        {
            unsigned char* const baseline = s_map_views[i].baseline;
            write_ok = k32_32_write_view(&s_map_views[i]);
            k32_32_drop_view(&s_map_views[i]);
            if (baseline != (unsigned char*)0)
                (void)VirtualFree(baseline, 0u, 0x8000u);
            break;
        }
    }
    const BOOL freed = VirtualFree((void*)lpBaseAddress, 0u, 0x8000u);
    if (!write_ok)
    {
        SetLastError(29u /* ERROR_WRITE_FAULT */);
        return 0;
    }
    return freed;
}

__declspec(dllexport) BOOL __stdcall DuplicateHandle(HANDLE hSrcProc, HANDLE hSrc, HANDLE hDstProc, HANDLE* lpDst,
                                                     DWORD access, BOOL inherit, DWORD opts)
{
    (void)hSrcProc;
    (void)hDstProc;
    (void)access;
    (void)inherit;
    (void)opts;
    if (!lpDst)
        return 0;
    *lpDst = hSrc;
    return 1;
}

/* ------------------------------------------------------------------
 * 32-bit (PE32) IOCP & Overlapped Result parity (Wave 23 Track 14)
 *
 * Backed by the kernel `ipc::IocpPort` via SYS_IOCP_CREATE (159) /
 * SYS_IOCP_POST (213) / SYS_IOCP_REMOVE (161), with a small in-process
 * fallback ring ONLY if SYS_IOCP_CREATE is denied in a cap-restricted
 * sandbox. Kernel CopyToUser outputs for SYS_IOCP_REMOVE are 64-bit
 * (`u64 key`, `u64 ov`, `u64 iosb[2]`), so every stack sink below is
 * explicitly `unsigned long long` to avoid overflowing the i386 stack.
 * ------------------------------------------------------------------ */

#define DUET32_IOCP_FALLBACK_MAX 4
#define DUET32_IOCP_FALLBACK_RING 32
#define DUET32_IOCP_FALLBACK_BASE 0x10C00001u

typedef struct
{
    DWORD bytes;
    unsigned key;
    void* ov;
} DUET32_IOCP_FALLBACK_ENTRY;

typedef struct
{
    DUET32_IOCP_FALLBACK_ENTRY ring[DUET32_IOCP_FALLBACK_RING];
    int head;
    int tail;
    int in_use;
} DUET32_IOCP_FALLBACK_PORT;

static DUET32_IOCP_FALLBACK_PORT s_iocp32[DUET32_IOCP_FALLBACK_MAX];

typedef struct
{
    unsigned lpCompletionKey;
    void* lpOverlapped;
    unsigned Internal;
    DWORD dwNumberOfBytesTransferred;
} DUET32_OVERLAPPED_ENTRY;

typedef struct
{
    unsigned Internal;
    unsigned InternalHigh;
    DWORD Offset;
    DWORD OffsetHigh;
    HANDLE hEvent;
} DUET32_OVERLAPPED;

static int duet32_is_kernel_iocp_handle(unsigned raw)
{
    const unsigned tag = raw & 0xFFFu;
    const unsigned gen = raw >> 12u;
    return raw <= 0x7FFFFFFFu && gen != 0u && tag >= 0xB00u && tag < 0xB40u;
}

static int duet32_iocp_fallback_slot(HANDLE h)
{
    const unsigned raw = (unsigned)(unsigned long)h;
    if (raw < DUET32_IOCP_FALLBACK_BASE || raw >= DUET32_IOCP_FALLBACK_BASE + DUET32_IOCP_FALLBACK_MAX)
        return -1;
    const int slot = (int)(raw - DUET32_IOCP_FALLBACK_BASE);
    if (!s_iocp32[slot].in_use)
        return -1;
    return slot;
}

static DWORD duet32_ntstatus_to_dos_error(unsigned status)
{
    switch (status)
    {
    case 0x00000000u: /* STATUS_SUCCESS */
        return 0u;
    case 0x00000103u: /* STATUS_PENDING */
        return 997u;  /* ERROR_IO_PENDING */
    case 0xC0000011u: /* STATUS_END_OF_FILE */
        return 38u;   /* ERROR_HANDLE_EOF */
    case 0xC0000120u: /* STATUS_CANCELLED */
        return 995u;  /* ERROR_OPERATION_ABORTED */
    case 0xC0000022u: /* STATUS_ACCESS_DENIED */
        return 5u;    /* ERROR_ACCESS_DENIED */
    case 0xC0000008u: /* STATUS_INVALID_HANDLE */
        return 6u;    /* ERROR_INVALID_HANDLE */
    case 0xC000000Du: /* STATUS_INVALID_PARAMETER */
        return 87u;   /* ERROR_INVALID_PARAMETER */
    case 0xC0000017u: /* STATUS_NO_MEMORY */
        return 8u;    /* ERROR_NOT_ENOUGH_MEMORY */
    default:
        return 31u; /* ERROR_GEN_FAILURE */
    }
}

/* Check pending user APCs (via SleepEx(0, TRUE), which drains both kernel and
 * local overflow queues without sleeping) plus kernel thread alert state.
 * Returns 1 if an APC or thread alert fired, else 0. */
static int duet32_check_alertable_interrupt(void)
{
    if (SleepEx(0u, 1) == 0x000000C0u /* WAIT_IO_COMPLETION */)
        return 1;
    const unsigned alert_rv = (unsigned)duet_syscall1(56 /* SYS_NT_INVOKE */, 0x01D3u /* NtTestAlert */);
    if (alert_rv == 0x000000C0u /* STATUS_USER_APC */)
    {
        (void)SleepEx(0u, 1);
        return 1;
    }
    if (alert_rv == 0x00000101u /* STATUS_ALERTED */)
        return 1;
    return 0;
}

static int duet32_iocp_remove_kernel(HANDLE iocp, unsigned long long* out_key, unsigned long long* out_ov,
                                     unsigned long long out_iosb[2], DWORD timeout_ms)
{
    return duet_syscall5(161 /* SYS_IOCP_REMOVE */, (unsigned)(unsigned long)iocp, (unsigned)(unsigned long)out_key,
                         (unsigned)(unsigned long)out_ov, (unsigned)(unsigned long)out_iosb, timeout_ms);
}

static void duet32_iocp_store_entry(DUET32_OVERLAPPED_ENTRY* dst, unsigned long long key, unsigned long long ov,
                                    unsigned long long status, unsigned long long bytes)
{
    dst->lpCompletionKey = (unsigned)key;
    dst->lpOverlapped = (void*)(unsigned long)(unsigned)ov;
    dst->Internal = (unsigned)status;
    dst->dwNumberOfBytesTransferred = (DWORD)bytes;
}

__declspec(dllexport) HANDLE __stdcall CreateIoCompletionPort(HANDLE FileHandle, HANDLE ExistingCompletionPort,
                                                              unsigned CompletionKey, DWORD NumberOfConcurrentThreads)
{
    (void)NumberOfConcurrentThreads;
    HANDLE iocp = ExistingCompletionPort;
    int created_here = 0;
    if (iocp == (HANDLE)0)
    {
        /* Windows completion queues are effectively unbounded; ask for a
         * 256-packet ring (SYS_WIN32_EXT_OP op 11, IocpCreateEx) and fall
         * back to the default 32-packet SYS_IOCP_CREATE on older kernels. */
        int kh = duet_syscall2(240 /* SYS_WIN32_EXT_OP */, 11u /* kWin32ExtIocpCreateEx */, 256u);
        if (kh <= 0)
            kh = duet_syscall0(159 /* SYS_IOCP_CREATE */);
        if (kh > 0)
        {
            iocp = (HANDLE)(unsigned long)(unsigned)kh;
            created_here = 1;
        }
        else
        {
            for (int i = 0; i < DUET32_IOCP_FALLBACK_MAX; ++i)
            {
                if (!s_iocp32[i].in_use)
                {
                    s_iocp32[i].head = 0;
                    s_iocp32[i].tail = 0;
                    s_iocp32[i].in_use = 1;
                    iocp = (HANDLE)(unsigned long)(DUET32_IOCP_FALLBACK_BASE + (unsigned)i);
                    created_here = 1;
                    break;
                }
            }
            if (iocp == (HANDLE)0)
            {
                SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
                return (HANDLE)0;
            }
        }
    }

    const unsigned fh_raw = (unsigned)(unsigned long)FileHandle;
    const unsigned iocp_raw = (unsigned)(unsigned long)iocp;
    if (Duet32IsFileHandle(FileHandle) && duet32_is_kernel_iocp_handle(iocp_raw))
    {
        /* File handle: SYS_WIN32_EXT_OP op 13, FileIocpAssociate. Later
         * overlapped ReadFile / WriteFile successes queue packets here. */
        const int bind_rv = duet_syscall4(240 /* SYS_WIN32_EXT_OP */, 13u /* kWin32ExtFileIocpAssociate */, fh_raw,
                                          iocp_raw, CompletionKey);
        if (bind_rv != 0)
        {
            if (created_here)
                (void)duet_syscall1(162 /* SYS_IOCP_CLOSE */, iocp_raw);
            SetLastError(bind_rv == (int)0xC000009Au   ? 1450u /* ERROR_NO_SYSTEM_RESOURCES */
                         : bind_rv == (int)0xC000000Du ? 87u   /* ERROR_INVALID_PARAMETER (already associated) */
                                                       : 6u /* ERROR_INVALID_HANDLE */);
            return (HANDLE)0;
        }
        return iocp;
    }
    if (fh_raw != 0xFFFFFFFFu && fh_raw < 256u && (ExistingCompletionPort != (HANDLE)0 || fh_raw != 0u) &&
        duet32_is_kernel_iocp_handle(iocp_raw))
    {
        const int bind_rv =
            duet_syscall4(153 /* SYS_SOCKET_OP */, 17u /* kSockOpBindIocp */, fh_raw, iocp_raw, CompletionKey);
        if (bind_rv < 0)
        {
            if (created_here)
                (void)duet_syscall1(162 /* SYS_IOCP_CLOSE */, iocp_raw);
            SetLastError(6u /* ERROR_INVALID_HANDLE */);
            return (HANDLE)0;
        }
    }
    return iocp;
}

__declspec(dllexport) BOOL __stdcall PostQueuedCompletionStatus(HANDLE CompletionPort, DWORD dwNumberOfBytesTransferred,
                                                                unsigned dwCompletionKey, void* lpOverlapped)
{
    const unsigned raw = (unsigned)(unsigned long)CompletionPort;
    if (duet32_is_kernel_iocp_handle(raw))
    {
        /* SYS_WIN32_EXT_OP op 12, IocpPostEx: distinguishes a full ring
         * (STATUS_INSUFFICIENT_RESOURCES) from a bad handle. */
        const int rv =
            duet_syscall5(240 /* SYS_WIN32_EXT_OP */, 12u /* kWin32ExtIocpPostEx */, raw, dwNumberOfBytesTransferred,
                          dwCompletionKey, (unsigned)(unsigned long)lpOverlapped);
        if (rv == 0)
            return 1;
        SetLastError(rv == (int)0xC000009Au ? 1450u /* ERROR_NO_SYSTEM_RESOURCES */ : 6u /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    const int slot = duet32_iocp_fallback_slot(CompletionPort);
    if (slot < 0)
    {
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    const int next = (s_iocp32[slot].tail + 1) % DUET32_IOCP_FALLBACK_RING;
    if (next == s_iocp32[slot].head)
    {
        SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
        return 0;
    }
    s_iocp32[slot].ring[s_iocp32[slot].tail].bytes = dwNumberOfBytesTransferred;
    s_iocp32[slot].ring[s_iocp32[slot].tail].key = dwCompletionKey;
    s_iocp32[slot].ring[s_iocp32[slot].tail].ov = lpOverlapped;
    s_iocp32[slot].tail = next;
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetQueuedCompletionStatus(HANDLE CompletionPort, DWORD* lpNumberOfBytesTransferred,
                                                               unsigned* lpCompletionKey, void** lpOverlapped,
                                                               DWORD dwMilliseconds)
{
    const unsigned raw = (unsigned)(unsigned long)CompletionPort;
    if (duet32_is_kernel_iocp_handle(raw))
    {
        unsigned long long out_key = 0;
        unsigned long long out_ov = 0;
        unsigned long long iosb[2] = {0, 0};
        const int rv = duet32_iocp_remove_kernel(CompletionPort, &out_key, &out_ov, iosb, dwMilliseconds);
        if (rv == 1)
        {
            if (lpNumberOfBytesTransferred != (DWORD*)0)
                *lpNumberOfBytesTransferred = (DWORD)iosb[1];
            if (lpCompletionKey != (unsigned*)0)
                *lpCompletionKey = (unsigned)out_key;
            if (lpOverlapped != (void**)0)
                *lpOverlapped = (void*)(unsigned long)(unsigned)out_ov;
            if (iosb[0] != 0ULL)
            {
                SetLastError(duet32_ntstatus_to_dos_error((unsigned)iosb[0]));
                return 0;
            }
            return 1;
        }
        if (lpOverlapped != (void**)0)
            *lpOverlapped = (void*)0;
        if (rv == 0)
            SetLastError(258u /* WAIT_TIMEOUT */);
        else if (rv == -2)
            SetLastError(735u /* ERROR_ABANDONED_WAIT_0 */);
        else
            SetLastError(6u /* ERROR_INVALID_HANDLE */);
        return 0;
    }

    const int slot = duet32_iocp_fallback_slot(CompletionPort);
    if (slot < 0)
    {
        if (lpOverlapped != (void**)0)
            *lpOverlapped = (void*)0;
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    if (s_iocp32[slot].head == s_iocp32[slot].tail)
    {
        if (lpOverlapped != (void**)0)
            *lpOverlapped = (void*)0;
        SetLastError(258u /* WAIT_TIMEOUT */);
        return 0;
    }
    if (lpNumberOfBytesTransferred != (DWORD*)0)
        *lpNumberOfBytesTransferred = s_iocp32[slot].ring[s_iocp32[slot].head].bytes;
    if (lpCompletionKey != (unsigned*)0)
        *lpCompletionKey = s_iocp32[slot].ring[s_iocp32[slot].head].key;
    if (lpOverlapped != (void**)0)
        *lpOverlapped = s_iocp32[slot].ring[s_iocp32[slot].head].ov;
    s_iocp32[slot].head = (s_iocp32[slot].head + 1) % DUET32_IOCP_FALLBACK_RING;
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetQueuedCompletionStatusEx(HANDLE CompletionPort,
                                                                 DUET32_OVERLAPPED_ENTRY* lpCompletionPortEntries,
                                                                 unsigned long ulCount,
                                                                 unsigned long* ulNumEntriesRemoved,
                                                                 DWORD dwMilliseconds, BOOL fAlertable)
{
    if (ulNumEntriesRemoved != (unsigned long*)0)
        *ulNumEntriesRemoved = 0UL;
    if (lpCompletionPortEntries == (DUET32_OVERLAPPED_ENTRY*)0 || ulNumEntriesRemoved == (unsigned long*)0 ||
        ulCount == 0UL)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    const unsigned raw = (unsigned)(unsigned long)CompletionPort;
    if (raw == 0u || raw == 0xFFFFFFFFu)
    {
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
        return 0;
    }

    if (duet32_is_kernel_iocp_handle(raw))
    {
        unsigned long long out_key = 0;
        unsigned long long out_ov = 0;
        unsigned long long iosb[2] = {0, 0};
        int rv = 0;

        if (!fAlertable)
        {
            rv = duet32_iocp_remove_kernel(CompletionPort, &out_key, &out_ov, iosb, dwMilliseconds);
        }
        else
        {
            /* Non-blocking probe first validates the handle before firing APCs
             * and returns immediately if a completion is already queued. */
            rv = duet32_iocp_remove_kernel(CompletionPort, &out_key, &out_ov, iosb, 0u);
            if (rv == 0)
            {
                if (duet32_check_alertable_interrupt())
                {
                    SetLastError(0x000000C0u /* WAIT_IO_COMPLETION */);
                    return 0;
                }
                if (dwMilliseconds != 0u)
                {
                    DWORD remaining = dwMilliseconds;
                    const DWORD kSliceMs = 10u;
                    for (;;)
                    {
                        DWORD chunk = kSliceMs;
                        if (dwMilliseconds != 0xFFFFFFFFu)
                        {
                            if (remaining == 0u)
                                break;
                            if (remaining < kSliceMs)
                                chunk = remaining;
                        }
                        rv = duet32_iocp_remove_kernel(CompletionPort, &out_key, &out_ov, iosb, chunk);
                        if (rv != 0)
                            break;
                        if (duet32_check_alertable_interrupt())
                        {
                            SetLastError(0x000000C0u /* WAIT_IO_COMPLETION */);
                            return 0;
                        }
                        if (dwMilliseconds != 0xFFFFFFFFu)
                            remaining = (remaining <= chunk) ? 0u : (remaining - chunk);
                    }
                }
            }
        }

        if (rv == 1)
        {
            unsigned long filled = 1UL;
            duet32_iocp_store_entry(&lpCompletionPortEntries[0], out_key, out_ov, iosb[0], iosb[1]);
            while (filled < ulCount)
            {
                out_key = 0;
                out_ov = 0;
                iosb[0] = 0;
                iosb[1] = 0;
                if (duet32_iocp_remove_kernel(CompletionPort, &out_key, &out_ov, iosb, 0u) != 1)
                    break;
                duet32_iocp_store_entry(&lpCompletionPortEntries[filled], out_key, out_ov, iosb[0], iosb[1]);
                ++filled;
            }
            *ulNumEntriesRemoved = filled;
            return 1;
        }
        if (rv == 0)
            SetLastError(258u /* WAIT_TIMEOUT */);
        else if (rv == -2)
            SetLastError(735u /* ERROR_ABANDONED_WAIT_0 */);
        else
            SetLastError(6u /* ERROR_INVALID_HANDLE */);
        return 0;
    }

    const int slot = duet32_iocp_fallback_slot(CompletionPort);
    if (slot < 0)
    {
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    unsigned long filled = 0UL;
    while (filled < ulCount && s_iocp32[slot].head != s_iocp32[slot].tail)
    {
        const DUET32_IOCP_FALLBACK_ENTRY* e = &s_iocp32[slot].ring[s_iocp32[slot].head];
        duet32_iocp_store_entry(&lpCompletionPortEntries[filled], (unsigned long long)e->key,
                                (unsigned long long)(unsigned)(unsigned long)e->ov, 0ULL, (unsigned long long)e->bytes);
        s_iocp32[slot].head = (s_iocp32[slot].head + 1) % DUET32_IOCP_FALLBACK_RING;
        ++filled;
    }
    if (filled > 0UL)
    {
        *ulNumEntriesRemoved = filled;
        return 1;
    }
    if (fAlertable && duet32_check_alertable_interrupt())
    {
        SetLastError(0x000000C0u /* WAIT_IO_COMPLETION */);
        return 0;
    }
    SetLastError(258u /* WAIT_TIMEOUT */);
    return 0;
}

static unsigned duet32_overlapped_read_u32(const void* ov, unsigned off)
{
    const volatile unsigned char* p = (const volatile unsigned char*)ov + off;
    unsigned val = 0;
    unsigned char* dst = (unsigned char*)&val;
    for (unsigned i = 0; i < sizeof(val); ++i)
        dst[i] = p[i];
    return val;
}

static int duet32_is_live_file_handle(HANDLE hFile)
{
    if (!Duet32IsFileHandle(hFile))
        return 0;
    unsigned long long fsize = 0;
    return duet_syscall2(24 /* SYS_FILE_FSTAT */, (unsigned)(unsigned long)hFile, (unsigned)(unsigned long)&fsize) == 0;
}

__declspec(dllexport) BOOL __stdcall GetOverlappedResultEx(HANDLE hFile, void* lpOverlapped,
                                                           DWORD* lpNumberOfBytesTransferred, DWORD dwMilliseconds,
                                                           BOOL bAlertable)
{
    if (lpOverlapped == (void*)0 || lpNumberOfBytesTransferred == (DWORD*)0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    if (!duet32_is_live_file_handle(hFile))
    {
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
        return 0;
    }

    unsigned status = duet32_overlapped_read_u32(lpOverlapped, 0u /* Internal */);
    if (status == 0x00000103u /* STATUS_PENDING */)
    {
        const unsigned raw_ev = duet32_overlapped_read_u32(lpOverlapped, 16u /* hEvent */);
        const HANDLE ev = (HANDLE)(unsigned long)(raw_ev & ~1u);

        if (dwMilliseconds == 0u)
        {
            if (bAlertable && duet32_check_alertable_interrupt())
            {
                SetLastError(0x000000C0u /* WAIT_IO_COMPLETION */);
                return 0;
            }
            SetLastError(996u /* ERROR_IO_INCOMPLETE */);
            return 0;
        }

        if (ev != (HANDLE)0)
        {
            const DWORD w = WaitForSingleObjectEx(ev, dwMilliseconds, bAlertable);
            if (w == 0x000000C0u /* WAIT_IO_COMPLETION */)
            {
                SetLastError(0x000000C0u);
                return 0;
            }
            if (w == 258u /* WAIT_TIMEOUT */)
            {
                SetLastError(258u);
                return 0;
            }
            if (w != 0u /* WAIT_OBJECT_0 */)
            {
                SetLastError(6u /* ERROR_INVALID_HANDLE */);
                return 0;
            }
            status = duet32_overlapped_read_u32(lpOverlapped, 0u /* Internal */);
            if (status == 0x00000103u /* STATUS_PENDING */)
            {
                SetLastError(996u /* ERROR_IO_INCOMPLETE */);
                return 0;
            }
        }
        else
        {
            if (bAlertable && duet32_check_alertable_interrupt())
            {
                SetLastError(0x000000C0u /* WAIT_IO_COMPLETION */);
                return 0;
            }
            SetLastError(996u /* ERROR_IO_INCOMPLETE */);
            return 0;
        }
    }

    const unsigned bytes = duet32_overlapped_read_u32(lpOverlapped, 4u /* InternalHigh */);
    *lpNumberOfBytesTransferred = (DWORD)bytes;
    if (status == 0x00000000u /* STATUS_SUCCESS */)
        return 1;

    SetLastError(duet32_ntstatus_to_dos_error(status));
    return 0;
}

__declspec(dllexport) BOOL __stdcall GetOverlappedResult(HANDLE hFile, void* lpOverlapped,
                                                         DWORD* lpNumberOfBytesTransferred, BOOL bWait)
{
    return GetOverlappedResultEx(hFile, lpOverlapped, lpNumberOfBytesTransferred, bWait ? 0xFFFFFFFFu : 0u, 0);
}

__declspec(dllexport) DWORD __stdcall GetCurrentDirectoryA(DWORD nBufferLength, char* lpBuffer)
{
    char directory[DUET_FULL_PATH_CAP];
    unsigned len = 0;
    duet_process_directory(directory);
    while (directory[len])
        ++len;
    if (!lpBuffer || nBufferLength <= len)
        return len + 1u;
    for (unsigned i = 0; i <= len; ++i)
        lpBuffer[i] = directory[i];
    return len;
}

__declspec(dllexport) DWORD __stdcall GetFileAttributesA(const char* lpFileName);

// GAP: a directory of more than 127 characters is refused, the PE32+ DLL takes 259 - revisit with a longer slot in the proc-env page.
__declspec(dllexport) BOOL __stdcall SetCurrentDirectoryA(const char* lpPathName)
{
    char directory[DUET_FULL_PATH_CAP];
    char full[DUET_FULL_PATH_CAP];
    char kpath[DUET_KERNEL_PATH_CAP];
    if (!lpPathName)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    duet_process_directory(directory);
    DWORD error = duet_directory_names(directory, lpPathName, full, kpath);
    if (error == 0u)
    {
        const DWORD attributes = GetFileAttributesA(full);
        /* The root of the system disk is there even when nothing is mounted. */
        const int system_root = kpath[0] == '/' && kpath[1] == 'd' && kpath[6] == '0' && kpath[7] == '\0';
        if (attributes == 0xFFFFFFFFu && !system_root)
            error = 3u /* ERROR_PATH_NOT_FOUND */;
        else if (attributes != 0xFFFFFFFFu && (attributes & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) == 0u)
            error = 267u /* ERROR_DIRECTORY */;
        else if (!duet_set_process_directory(full))
            error = DUET_PATH_TOO_LONG;
    }
    SetLastError(error);
    return error == 0u;
}

__declspec(dllexport) UINT __stdcall GetDriveTypeA(const char* lpRootPathName)
{
    (void)lpRootPathName;
    return 3u; /* DRIVE_FIXED */
}

__declspec(dllexport) BOOL __stdcall GetComputerNameA(char* lpBuffer, DWORD* nSize)
{
    static const char kHost[] = "DUETOS";
    if (!nSize)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    if (!lpBuffer || *nSize < 7u)
    {
        *nSize = 7u;
        SetLastError(111u /* ERROR_BUFFER_OVERFLOW */);
        return 0;
    }
    for (unsigned i = 0; i < 7u; ++i)
        lpBuffer[i] = kHost[i];
    *nSize = 6u;
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetExitCodeProcess(HANDLE hProcess, DWORD* lpExitCode)
{
    (void)hProcess;
    if (lpExitCode)
        *lpExitCode = 0u;
    return 1;
}

/* GetFileTime / SetFileTime live in kernel32_32_fs.c (kernel timestamp
 * overlay via SYS_WIN32_EXT_OP). */

__declspec(dllexport) DWORD __stdcall GetFullPathNameA(const char* lpFileName, DWORD nBufferLength, char* lpBuffer,
                                                       char** lpFilePart)
{
    char directory[DUET_FULL_PATH_CAP];
    char full[1024];
    if (!lpFileName || !lpFileName[0])
    {
        SetLastError(DUET_PATH_BAD_NAME);
        return 0;
    }
    duet_process_directory(directory);
    const int n = duet_full_path(directory, lpFileName, full, (int)sizeof(full));
    if (n == 0)
    {
        SetLastError(duet_full_path_error(lpFileName));
        return 0;
    }
    if (!lpBuffer || nBufferLength <= (DWORD)n)
        return (DWORD)n + 1u;
    char* part = lpBuffer;
    for (int i = 0; i <= n; ++i)
    {
        lpBuffer[i] = full[i];
        if (full[i] == '\\')
            part = lpBuffer + i + 1;
    }
    if (lpFilePart)
        *lpFilePart = *part ? part : (char*)0;
    return (DWORD)n;
}

__declspec(dllexport) void __stdcall GetLocalTime(void* lpSystemTime)
{
    GetSystemTime(lpSystemTime);
}

__declspec(dllexport) DWORD __stdcall GetTimeZoneInformation(void* lpTimeZoneInformation)
{
    if (!lpTimeZoneInformation)
        return 0xFFFFFFFFu;
    unsigned char* p = (unsigned char*)lpTimeZoneInformation;
    for (unsigned i = 0; i < 172u; ++i)
        p[i] = 0;
    return 0u; /* TIME_ZONE_ID_UNKNOWN */
}

__declspec(dllexport) BOOL __stdcall SystemTimeToFileTime(const unsigned short* st, DWORD* ft)
{
    if (!st || !ft)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    if (duet_syscall2(41 /* SYS_ST_TO_FT */, (unsigned)(unsigned long)st, (unsigned)(unsigned long)ft) != 0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    return 1;
}

__declspec(dllexport) DWORD __stdcall GetUserDefaultLCID(void)
{
    return 0x0409u;
}

__declspec(dllexport) BOOL __stdcall IsValidLocale(DWORD locale, DWORD dwFlags)
{
    (void)locale;
    (void)dwFlags;
    return 1;
}

__declspec(dllexport) BOOL __stdcall EnumSystemLocalesA(void* proc, DWORD flags)
{
    (void)proc;
    (void)flags;
    return 1;
}

__declspec(dllexport) int __stdcall GetLocaleInfoA(DWORD locale, DWORD lctype, char* lpLCData, int cchData)
{
    (void)locale;
    const char* val = "en-US";
    if ((lctype & 0xFFFFu) == 0x000Eu) /* LOCALE_SDECIMAL */
        val = ".";
    else if ((lctype & 0xFFFFu) == 0x000Fu) /* LOCALE_STHOUSAND */
        val = ",";
    else if ((lctype & 0xFFFFu) == 0x1004u) /* LOCALE_IDEFAULTANSICODEPAGE */
        val = "1252";
    int n = 0;
    while (val[n])
        ++n;
    if (!lpLCData || cchData == 0)
        return n + 1;
    if (cchData < n + 1)
        return 0;
    for (int i = 0; i <= n; ++i)
        lpLCData[i] = val[i];
    return n + 1;
}

__declspec(dllexport) BOOL __stdcall GetStringTypeA(DWORD locale, DWORD dwInfoType, const char* lpSrcStr, int cchSrc,
                                                    unsigned short* lpCharType)
{
    (void)locale;
    (void)dwInfoType;
    if (!lpSrcStr || !lpCharType)
        return 0;
    int len = cchSrc;
    if (len < 0)
    {
        len = 0;
        while (lpSrcStr[len])
            ++len;
        ++len;
    }
    for (int i = 0; i < len; ++i)
    {
        unsigned char c = (unsigned char)lpSrcStr[i];
        unsigned short f = 0;
        if (c >= 'A' && c <= 'Z')
            f |= 0x01u | 0x100u;
        if (c >= 'a' && c <= 'z')
            f |= 0x02u | 0x100u;
        if (c >= '0' && c <= '9')
            f |= 0x04u | 0x80u;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            f |= 0x08u;
        lpCharType[i] = f;
    }
    return 1;
}

__declspec(dllexport) int __stdcall LCMapStringA(DWORD locale, DWORD dwMapFlags, const char* lpSrcStr, int cchSrc,
                                                 char* lpDestStr, int cchDest)
{
    (void)locale;
    if (!lpSrcStr)
        return 0;
    int len = cchSrc;
    if (len < 0)
    {
        len = 0;
        while (lpSrcStr[len])
            ++len;
        ++len;
    }
    if (!lpDestStr || cchDest == 0)
        return len;
    if (cchDest < len)
        return 0;
    for (int i = 0; i < len; ++i)
    {
        char c = lpSrcStr[i];
        if ((dwMapFlags & 0x100u) && c >= 'A' && c <= 'Z')
            c = (char)(c + 32);
        else if ((dwMapFlags & 0x200u) && c >= 'a' && c <= 'z')
            c = (char)(c - 32);
        lpDestStr[i] = c;
    }
    return len;
}

__declspec(dllexport) UINT __stdcall GetSystemDirectoryA(char* lpBuffer, UINT uSize)
{
    static const char kSys[] = "C:\\Windows\\System32";
    unsigned len = 19u;
    if (!lpBuffer || uSize <= len)
        return len + 1u;
    for (unsigned i = 0; i <= len; ++i)
        lpBuffer[i] = kSys[i];
    return len;
}

__declspec(dllexport) UINT __stdcall GetWindowsDirectoryA(char* lpBuffer, UINT uSize)
{
    static const char kWin[] = "C:\\Windows";
    unsigned len = 10u;
    if (!lpBuffer || uSize <= len)
        return len + 1u;
    for (unsigned i = 0; i <= len; ++i)
        lpBuffer[i] = kWin[i];
    return len;
}

__declspec(dllexport) DWORD __stdcall GetTempPathA(DWORD nBufferLength, char* lpBuffer)
{
    return GetTempPath2A(nBufferLength, lpBuffer);
}

__declspec(dllexport) BOOL __stdcall GetVolumeInformationA(const char* root, char* volName, DWORD volSize,
                                                           DWORD* serial, DWORD* maxComp, DWORD* fsFlags, char* fsName,
                                                           DWORD fsSize)
{
    (void)root;
    if (volName && volSize > 6u)
    {
        static const char kVol[] = "DUETOS";
        for (unsigned i = 0; i < 7u; ++i)
            volName[i] = kVol[i];
    }
    if (serial)
        *serial = 0xD0E50001u;
    if (maxComp)
        *maxComp = 255u;
    if (fsFlags)
        *fsFlags = 0x00000003u;
    if (fsName && fsSize > 4u)
    {
        static const char kFs[] = "NTFS";
        for (unsigned i = 0; i < 5u; ++i)
            fsName[i] = kFs[i];
    }
    return 1;
}

__declspec(dllexport) HANDLE __stdcall GlobalAlloc(UINT uFlags, unsigned dwBytes)
{
    return LocalAlloc(uFlags, dwBytes);
}

__declspec(dllexport) HANDLE __stdcall GlobalFree(HANDLE hMem)
{
    return LocalFree(hMem);
}

__declspec(dllexport) void* __stdcall GlobalLock(HANDLE hMem)
{
    return hMem;
}

__declspec(dllexport) BOOL __stdcall GlobalUnlock(HANDLE hMem)
{
    /* Lock counts are not tracked (handle == pointer), so the count is
     * always 0 after an unlock: FALSE with GetLastError() == NO_ERROR,
     * matching the 64-bit kernel32 (TRUE would mean "still locked"). */
    (void)hMem;
    SetLastError(0u /* NO_ERROR */);
    return 0;
}

__declspec(dllexport) void __stdcall GlobalMemoryStatus(DWORD* lpBuffer)
{
    DUET32_MEMORYSTATUSEX ex;
    unsigned long long sizes[6];
    int i;
    if (!lpBuffer)
        return;
    ex.dwLength = sizeof(ex);
    if (!GlobalMemoryStatusEx(&ex))
        return;
    sizes[0] = ex.ullTotalPhys;
    sizes[1] = ex.ullAvailPhys;
    sizes[2] = ex.ullTotalPageFile;
    sizes[3] = ex.ullAvailPageFile;
    sizes[4] = ex.ullTotalVirtual;
    sizes[5] = ex.ullAvailVirtual;
    lpBuffer[0] = 32u; /* dwLength */
    lpBuffer[1] = ex.dwMemoryLoad;
    /* The fields hold 32 bits. Windows caps them at 2 GiB - 1 so programs
     * that treat them as signed keep working; do the same. */
    for (i = 0; i < 6; ++i)
        lpBuffer[2 + i] = (sizes[i] > 0x7FFFFFFFULL) ? 0x7FFFFFFFu : (DWORD)sizes[i];
}

__declspec(dllexport) BOOL __stdcall IsBadCodePtr(const void* lpfn)
{
    return lpfn == (const void*)0 ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall IsBadReadPtr(const void* lp, unsigned ucb)
{
    (void)ucb;
    return lp == (const void*)0 ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall IsBadWritePtr(void* lp, unsigned ucb)
{
    (void)ucb;
    return lp == (void*)0 ? 1 : 0;
}

/* 32-bit safe MulDiv without 64-bit __aulldiv libcall. */
__declspec(dllexport) int __stdcall MulDiv(int nNumber, int nNumerator, int nDenominator)
{
    if (nDenominator == 0)
        return -1;
    int neg = 0;
    unsigned long long a =
        (nNumber < 0) ? (neg ^= 1, (unsigned long long)(-(long long)nNumber)) : (unsigned long long)nNumber;
    unsigned long long b =
        (nNumerator < 0) ? (neg ^= 1, (unsigned long long)(-(long long)nNumerator)) : (unsigned long long)nNumerator;
    unsigned long long d = (nDenominator < 0) ? (neg ^= 1, (unsigned long long)(-(long long)nDenominator))
                                              : (unsigned long long)nDenominator;
    unsigned long long num = a * b + (d >> 1);
    unsigned long long q = 0;
    unsigned long long rem = 0;
    for (int bit = 63; bit >= 0; --bit)
    {
        rem = (rem << 1) | ((num >> bit) & 1ULL);
        if (rem >= d)
        {
            rem -= d;
            q |= (1ULL << bit);
        }
    }
    return neg ? -(int)q : (int)q;
}

__declspec(dllexport) HANDLE __stdcall OpenMutexA(DWORD desired, BOOL inherit, const char* name)
{
    if (!name)
        return OpenMutexW(desired, inherit, (const wchar_t16*)0);
    wchar_t16 w[128];
    unsigned i = 0;
    while (name[i] && i < 127u)
    {
        w[i] = (wchar_t16)(unsigned char)name[i];
        ++i;
    }
    w[i] = 0;
    return OpenMutexW(desired, inherit, w);
}

__declspec(dllexport) int __stdcall GetThreadPriority(HANDLE hThread)
{
    (void)hThread;
    return 0;
}

__declspec(dllexport) BOOL __stdcall SetThreadPriority(HANDLE hThread, int nPriority)
{
    (void)hThread;
    (void)nPriority;
    return 1;
}

__declspec(dllexport) unsigned __stdcall SetThreadAffinityMask(HANDLE hThread, unsigned mask)
{
    (void)hThread;
    return mask ? mask : 1u;
}

__declspec(dllexport) DWORD __stdcall ResumeThread(HANDLE hThread)
{
    (void)hThread;
    return 0u;
}

__declspec(dllexport) DWORD __stdcall SuspendThread(HANDLE hThread)
{
    (void)hThread;
    return 0u;
}

__declspec(dllexport) BOOL __stdcall TerminateThread(HANDLE hThread, DWORD dwExitCode)
{
    (void)hThread;
    (void)dwExitCode;
    return 1;
}

__declspec(dllexport) BOOL __stdcall SetConsoleCtrlHandler(void* HandlerRoutine, BOOL Add)
{
    (void)HandlerRoutine;
    (void)Add;
    return 1;
}

__declspec(dllexport) BOOL __stdcall SetStdHandle(DWORD nStdHandle, HANDLE hHandle)
{
    (void)nStdHandle;
    (void)hHandle;
    return 1;
}

#ifndef DUETOS_K32_32_HOST_TEST
__attribute__((naked))
__declspec(dllexport) void __stdcall RtlUnwind(void* targetFrame, void* targetIp, void* excRecord, void* returnValue)
{
    __asm__ volatile(DUET32_NAKED_CAPTURE_TO_STACK_ASM("_k32_seed_context", 752) "pushl %eax\n\t"
                                                                                 "pushl 748(%eax)\n\t"
                                                                                 "pushl 744(%eax)\n\t"
                                                                                 "pushl 740(%eax)\n\t"
                                                                                 "pushl 736(%eax)\n\t"
                                                                                 "call _k32_rtl_unwind_helper\n\t"
                                                                                 "addl $20, %esp\n\t"
                                                                                 "addl $0x2CC, %esp\n\t"
                                                                                 "popl %edx\n\t"
                                                                                 "popl %ecx\n\t"
                                                                                 "popl %eax\n\t"
                                                                                 "popfl\n\t"
                                                                                 "ret $16");
}
#endif /* !DUETOS_K32_32_HOST_TEST */

__declspec(dllexport) BOOL __stdcall GetStringTypeW(DWORD dwInfoType, const wchar_t16* lpSrcStr, int cchSrc,
                                                    unsigned short* lpCharType)
{
    (void)dwInfoType;
    if (!lpSrcStr || !lpCharType)
        return 0;
    int len = cchSrc;
    if (len < 0)
    {
        len = 0;
        while (lpSrcStr[len])
            ++len;
        ++len;
    }
    for (int i = 0; i < len; ++i)
    {
        wchar_t16 c = lpSrcStr[i];
        unsigned short f = 0;
        if (c >= 'A' && c <= 'Z')
            f |= 0x01u | 0x100u;
        if (c >= 'a' && c <= 'z')
            f |= 0x02u | 0x100u;
        if (c >= '0' && c <= '9')
            f |= 0x04u | 0x80u;
        if ((c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'))
            f |= 0x80u;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f')
            f |= 0x08u;
        if (c == ' ' || c == '\t')
            f |= 0x40u;
        if (c < 0x20u || c == 0x7Fu)
            f |= 0x20u;
        if ((c >= 0x21u && c <= 0x2Fu) || (c >= 0x3Au && c <= 0x40u) || (c >= 0x5Bu && c <= 0x60u) ||
            (c >= 0x7Bu && c <= 0x7Eu))
            f |= 0x10u;
        lpCharType[i] = f;
    }
    return 1;
}

__declspec(dllexport) int __stdcall LCMapStringW(DWORD locale, DWORD dwMapFlags, const wchar_t16* lpSrcStr, int cchSrc,
                                                 wchar_t16* lpDestStr, int cchDest)
{
    (void)locale;
    if (!lpSrcStr)
        return 0;
    int len = cchSrc;
    if (len < 0)
    {
        len = 0;
        while (lpSrcStr[len])
            ++len;
        ++len;
    }
    if (!lpDestStr || cchDest == 0)
        return len;
    if (cchDest < len)
        return 0;
    for (int i = 0; i < len; ++i)
    {
        wchar_t16 c = lpSrcStr[i];
        if ((dwMapFlags & 0x100u) && c >= 'A' && c <= 'Z')
            c = (wchar_t16)(c + 32u);
        else if ((dwMapFlags & 0x200u) && c >= 'a' && c <= 'z')
            c = (wchar_t16)(c - 32u);
        lpDestStr[i] = c;
    }
    return len;
}

__declspec(dllexport) char* __stdcall lstrcpynA(char* dst, const char* src, int iMaxLength)
{
    if (!dst || iMaxLength <= 0)
        return dst;
    int i = 0;
    if (src)
    {
        for (; i + 1 < iMaxLength && src[i]; ++i)
            dst[i] = src[i];
    }
    dst[i] = '\0';
    return dst;
}
#endif /* !DUETOS_WAVE25_HOST_TEST */
