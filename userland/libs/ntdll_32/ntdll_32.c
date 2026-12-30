/*
 * userland/libs/ntdll_32/ntdll_32.c
 *
 * Freestanding DuetOS ntdll.dll (i386 / PE32 companion) — native NT
 * syscalls and Rtl* string/heap/NLS/sync/version helpers (SEH dispatch
 * and unwinding live in ntdll_32_seh.c).
 */

#include "../common/duet_nt_object_name.h"
#include "../common/duet_reg_text.h"

#ifndef DUETOS_NTDLL32_HOST_TEST
#include "../common/duet32_syscall.h"
#endif
#include "../common/duet_handle_bands.h"

typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned short WCHAR;
typedef unsigned int UINT;
typedef unsigned int DWORD;
typedef unsigned int ULONG;
typedef int LONG;
typedef int NTSTATUS;
typedef unsigned int SIZE_T;
typedef void* HANDLE;
typedef unsigned char BOOLEAN;

#ifdef DUETOS_NTDLL32_HOST_TEST
typedef unsigned long long ntdll32_uarg_t;
#else
typedef ULONG ntdll32_uarg_t;
#endif

#define STATUS_SUCCESS ((NTSTATUS)0x00000000)
#define STATUS_TIMEOUT ((NTSTATUS)0x00000102)
#define STATUS_NOT_IMPLEMENTED ((NTSTATUS)0xC0000002)
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004)
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#define STATUS_NO_MEMORY ((NTSTATUS)0xC0000017)
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023)
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034)
#define STATUS_BUFFER_OVERFLOW ((NTSTATUS)0x80000005)
#define STATUS_NO_MORE_ENTRIES ((NTSTATUS)0x8000001A)

#define DUET32_HEAP_VA 0x50000000u

typedef struct _UNICODE_STRING32
{
    WORD Length;
    WORD MaximumLength;
    WCHAR* Buffer;
} UNICODE_STRING32;

typedef struct _ANSI_STRING32
{
    WORD Length;
    WORD MaximumLength;
    char* Buffer;
} ANSI_STRING32;

typedef struct _OBJECT_ATTRIBUTES32
{
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING32* ObjectName;
    ULONG Attributes;
    void* SecurityDescriptor;
    void* SecurityQualityOfService;
} OBJECT_ATTRIBUTES32;

typedef struct _RTL_CRITICAL_SECTION32
{
    void* DebugInfo;
    LONG LockCount;
    LONG RecursionCount;
    HANDLE OwningThread;
    HANDLE LockSemaphore;
    ULONG SpinCount;
} RTL_CRITICAL_SECTION32;

typedef struct _OSVERSIONINFOW32
{
    ULONG dwOSVersionInfoSize;
    ULONG dwMajorVersion;
    ULONG dwMinorVersion;
    ULONG dwBuildNumber;
    ULONG dwPlatformId;
    WCHAR szCSDVersion[128];
} OSVERSIONINFOW32;

/* ------------------------------------------------------------------
 * Memory & error helpers
 * ------------------------------------------------------------------ */

__declspec(dllexport) void __stdcall RtlZeroMemory(void* dst, SIZE_T len)
{
    BYTE* p = (BYTE*)dst;
    for (SIZE_T i = 0; i < len; ++i)
        p[i] = 0;
}

__declspec(dllexport) void __stdcall RtlFillMemory(void* dst, SIZE_T len, BYTE fill)
{
    BYTE* p = (BYTE*)dst;
    for (SIZE_T i = 0; i < len; ++i)
        p[i] = fill;
}

__declspec(dllexport) void __stdcall RtlMoveMemory(void* dst, const void* src, SIZE_T len)
{
    BYTE* d = (BYTE*)dst;
    const BYTE* s = (const BYTE*)src;
    if (d < s)
    {
        for (SIZE_T i = 0; i < len; ++i)
            d[i] = s[i];
    }
    else
    {
        for (SIZE_T i = len; i > 0; --i)
            d[i - 1] = s[i - 1];
    }
}

__declspec(dllexport) void __stdcall RtlCopyMemory(void* dst, const void* src, SIZE_T len)
{
    RtlMoveMemory(dst, src, len);
}

__declspec(dllexport) SIZE_T __stdcall RtlCompareMemory(const void* a, const void* b, SIZE_T len)
{
    const BYTE* x = (const BYTE*)a;
    const BYTE* y = (const BYTE*)b;
    SIZE_T i = 0;
    while (i < len && x[i] == y[i])
        ++i;
    return i;
}

__declspec(dllexport) DWORD __stdcall RtlGetLastWin32Error(void)
{
    return (DWORD)duet_syscall0(9 /* SYS_GETLASTERROR */);
}

__declspec(dllexport) void __stdcall RtlSetLastWin32Error(DWORD err)
{
    duet_syscall1(10 /* SYS_SETLASTERROR */, err);
}

__declspec(dllexport) ULONG __stdcall RtlNtStatusToDosError(NTSTATUS status)
{
    switch ((ULONG)status)
    {
    case 0x00000000u:
        return 0u;
    case 0xC0000002u:
        return 120u; /* ERROR_CALL_NOT_IMPLEMENTED */
    case 0xC0000004u:
        return 24u; /* ERROR_BAD_LENGTH */
    case 0xC0000008u:
        return 6u; /* ERROR_INVALID_HANDLE */
    case 0xC000000Du:
        return 87u; /* ERROR_INVALID_PARAMETER */
    case 0xC000000Fu:
    case 0xC0000034u:
        return 2u; /* ERROR_FILE_NOT_FOUND */
    case 0xC0000017u:
        return 8u; /* ERROR_NOT_ENOUGH_MEMORY */
    case 0xC0000022u:
        return 5u; /* ERROR_ACCESS_DENIED */
    case 0xC0000023u:
        return 122u; /* ERROR_INSUFFICIENT_BUFFER */
    case 0xC000003Au:
        return 3u; /* ERROR_PATH_NOT_FOUND */
    case 0x8000001Au:
        return 259u; /* ERROR_NO_MORE_ITEMS */
    default:
        return 317u; /* ERROR_MR_MID_NOT_FOUND */
    }
}

__declspec(dllexport) void* __stdcall RtlEncodePointer(void* ptr)
{
    return (void*)((ULONG)ptr ^ 0x5A3C96A5u);
}

__declspec(dllexport) void* __stdcall RtlDecodePointer(void* ptr)
{
    return (void*)((ULONG)ptr ^ 0x5A3C96A5u);
}

/* ------------------------------------------------------------------
 * Heap (wired to SYS_HEAPEX_* 194..197)
 * ------------------------------------------------------------------ */

__declspec(dllexport) void* __stdcall RtlAllocateHeap(HANDLE hHeap, ULONG flags, SIZE_T size)
{
    ULONG heap = hHeap ? (ULONG)hHeap : DUET32_HEAP_VA;
    ULONG ptr = (ULONG)duet_syscall2(194 /* SYS_HEAPEX_ALLOC */, heap, size);
    if (ptr != 0 && (flags & 0x00000008u) != 0)
        RtlZeroMemory((void*)ptr, size);
    return (void*)ptr;
}

__declspec(dllexport) BOOLEAN __stdcall RtlFreeHeap(HANDLE hHeap, ULONG flags, void* ptr)
{
    (void)flags;
    if (ptr == (void*)0)
        return 1;
    ULONG heap = hHeap ? (ULONG)hHeap : DUET32_HEAP_VA;
    duet_syscall2(195 /* SYS_HEAPEX_FREE */, heap, (ULONG)ptr);
    return 1;
}

__declspec(dllexport) void* __stdcall RtlReAllocateHeap(HANDLE hHeap, ULONG flags, void* ptr, SIZE_T size)
{
    ULONG heap = hHeap ? (ULONG)hHeap : DUET32_HEAP_VA;
    ULONG rv = (ULONG)duet_syscall3(197 /* SYS_HEAPEX_REALLOC */, heap, (ULONG)ptr, size);
    if (rv != 0 && (flags & 0x00000008u) != 0 && ptr == (void*)0)
        RtlZeroMemory((void*)rv, size);
    return (void*)rv;
}

__declspec(dllexport) SIZE_T __stdcall RtlSizeHeap(HANDLE hHeap, ULONG flags, const void* ptr)
{
    (void)flags;
    if (ptr == (const void*)0)
        return 0;
    ULONG heap = hHeap ? (ULONG)hHeap : DUET32_HEAP_VA;
    return (SIZE_T)duet_syscall2(196 /* SYS_HEAPEX_SIZE */, heap, (ULONG)ptr);
}

/* ------------------------------------------------------------------
 * NLS & String conversions (used directly by SysWOW64/sort.exe etc.)
 * ------------------------------------------------------------------ */

__declspec(dllexport) NTSTATUS __stdcall RtlMultiByteToUnicodeN(WCHAR* UnicodeString, ULONG MaxBytesInUnicodeString,
                                                                ULONG* BytesInUnicodeString,
                                                                const char* MultiByteString,
                                                                ULONG BytesInMultiByteString)
{
    if (MultiByteString == (const char*)0 && BytesInMultiByteString > 0)
        return STATUS_INVALID_PARAMETER;
    ULONG max_chars = MaxBytesInUnicodeString / 2u;
    ULONG n = BytesInMultiByteString < max_chars ? BytesInMultiByteString : max_chars;
    if (UnicodeString != (WCHAR*)0)
    {
        for (ULONG i = 0; i < n; ++i)
            UnicodeString[i] = (WCHAR)(unsigned char)MultiByteString[i];
    }
    if (BytesInUnicodeString != (ULONG*)0)
        *BytesInUnicodeString = n * 2u;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall RtlOemToUnicodeN(WCHAR* UnicodeString, ULONG MaxBytesInUnicodeString,
                                                          ULONG* BytesInUnicodeString, const char* OemString,
                                                          ULONG BytesInOemString)
{
    return RtlMultiByteToUnicodeN(UnicodeString, MaxBytesInUnicodeString, BytesInUnicodeString, OemString,
                                  BytesInOemString);
}

__declspec(dllexport) NTSTATUS __stdcall RtlUnicodeToMultiByteN(char* MultiByteString, ULONG MaxBytesInMultiByteString,
                                                                ULONG* BytesInMultiByteString,
                                                                const WCHAR* UnicodeString, ULONG BytesInUnicodeString)
{
    if (UnicodeString == (const WCHAR*)0 && BytesInUnicodeString > 0)
        return STATUS_INVALID_PARAMETER;
    ULONG src_chars = BytesInUnicodeString / 2u;
    ULONG n = src_chars < MaxBytesInMultiByteString ? src_chars : MaxBytesInMultiByteString;
    if (MultiByteString != (char*)0)
    {
        for (ULONG i = 0; i < n; ++i)
        {
            WCHAR c = UnicodeString[i];
            MultiByteString[i] = (c <= 0xFFu) ? (char)(unsigned char)c : '?';
        }
    }
    if (BytesInMultiByteString != (ULONG*)0)
        *BytesInMultiByteString = n;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall RtlUnicodeToOemN(char* OemString, ULONG MaxBytesInOemString,
                                                          ULONG* BytesInOemString, const WCHAR* UnicodeString,
                                                          ULONG BytesInUnicodeString)
{
    return RtlUnicodeToMultiByteN(OemString, MaxBytesInOemString, BytesInOemString, UnicodeString,
                                  BytesInUnicodeString);
}

__declspec(dllexport) NTSTATUS __stdcall RtlMultiByteToUnicodeSize(ULONG* BytesInUnicodeString,
                                                                   const char* MultiByteString,
                                                                   ULONG BytesInMultiByteString)
{
    (void)MultiByteString;
    if (BytesInUnicodeString == (ULONG*)0)
        return STATUS_INVALID_PARAMETER;
    *BytesInUnicodeString = BytesInMultiByteString * 2u;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall RtlUnicodeToMultiByteSize(ULONG* BytesInMultiByteString,
                                                                   const WCHAR* UnicodeString,
                                                                   ULONG BytesInUnicodeString)
{
    (void)UnicodeString;
    if (BytesInMultiByteString == (ULONG*)0)
        return STATUS_INVALID_PARAMETER;
    *BytesInMultiByteString = BytesInUnicodeString / 2u;
    return STATUS_SUCCESS;
}

__declspec(dllexport) void __stdcall RtlInitUnicodeString(UNICODE_STRING32* dest, const WCHAR* src)
{
    if (dest == (UNICODE_STRING32*)0)
        return;
    if (src == (const WCHAR*)0)
    {
        dest->Length = 0;
        dest->MaximumLength = 0;
        dest->Buffer = (WCHAR*)0;
        return;
    }
    ULONG n = 0;
    while (n < 32766u && src[n] != 0)
        ++n;
    dest->Length = (WORD)(n * 2u);
    dest->MaximumLength = (WORD)((n + 1u) * 2u);
    dest->Buffer = (WCHAR*)src;
}

__declspec(dllexport) void __stdcall RtlInitAnsiString(ANSI_STRING32* dest, const char* src)
{
    if (dest == (ANSI_STRING32*)0)
        return;
    if (src == (const char*)0)
    {
        dest->Length = 0;
        dest->MaximumLength = 0;
        dest->Buffer = (char*)0;
        return;
    }
    ULONG n = 0;
    while (n < 65534u && src[n] != 0)
        ++n;
    dest->Length = (WORD)n;
    dest->MaximumLength = (WORD)(n + 1u);
    dest->Buffer = (char*)src;
}

__declspec(dllexport) void __stdcall RtlFreeUnicodeString(UNICODE_STRING32* s)
{
    if (s == (UNICODE_STRING32*)0)
        return;
    if (s->Buffer != (WCHAR*)0)
        RtlFreeHeap((HANDLE)DUET32_HEAP_VA, 0, s->Buffer);
    s->Length = 0;
    s->MaximumLength = 0;
    s->Buffer = (WCHAR*)0;
}

__declspec(dllexport) void __stdcall RtlFreeAnsiString(ANSI_STRING32* s)
{
    if (s == (ANSI_STRING32*)0)
        return;
    if (s->Buffer != (char*)0)
        RtlFreeHeap((HANDLE)DUET32_HEAP_VA, 0, s->Buffer);
    s->Length = 0;
    s->MaximumLength = 0;
    s->Buffer = (char*)0;
}

__declspec(dllexport) NTSTATUS __stdcall RtlAnsiStringToUnicodeString(UNICODE_STRING32* dest, const ANSI_STRING32* src,
                                                                      BOOLEAN alloc_dest)
{
    if (dest == (UNICODE_STRING32*)0 || src == (const ANSI_STRING32*)0)
        return STATUS_INVALID_PARAMETER;
    ULONG need = ((ULONG)src->Length + 1u) * 2u;
    if (alloc_dest)
    {
        WCHAR* buf = (WCHAR*)RtlAllocateHeap((HANDLE)DUET32_HEAP_VA, 0, need);
        if (buf == (WCHAR*)0)
            return STATUS_NO_MEMORY;
        dest->Buffer = buf;
        dest->MaximumLength = (WORD)need;
    }
    else if (dest->Buffer == (WCHAR*)0 || dest->MaximumLength < need)
    {
        return STATUS_BUFFER_TOO_SMALL;
    }
    for (ULONG i = 0; i < src->Length; ++i)
        dest->Buffer[i] = (WCHAR)(unsigned char)src->Buffer[i];
    dest->Buffer[src->Length] = 0;
    dest->Length = (WORD)(src->Length * 2u);
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall RtlUnicodeStringToAnsiString(ANSI_STRING32* dest, const UNICODE_STRING32* src,
                                                                      BOOLEAN alloc_dest)
{
    if (dest == (ANSI_STRING32*)0 || src == (const UNICODE_STRING32*)0)
        return STATUS_INVALID_PARAMETER;
    ULONG chars = (ULONG)src->Length / 2u;
    ULONG need = chars + 1u;
    if (alloc_dest)
    {
        char* buf = (char*)RtlAllocateHeap((HANDLE)DUET32_HEAP_VA, 0, need);
        if (buf == (char*)0)
            return STATUS_NO_MEMORY;
        dest->Buffer = buf;
        dest->MaximumLength = (WORD)need;
    }
    else if (dest->Buffer == (char*)0 || dest->MaximumLength < need)
    {
        return STATUS_BUFFER_TOO_SMALL;
    }
    for (ULONG i = 0; i < chars; ++i)
    {
        WCHAR c = src->Buffer[i];
        dest->Buffer[i] = (c <= 0xFFu) ? (char)(unsigned char)c : '?';
    }
    dest->Buffer[chars] = '\0';
    dest->Length = (WORD)chars;
    return STATUS_SUCCESS;
}

/* 32-bit fs:[0] SEH dispatch, RtlUnwind, RtlCaptureContext, KiUserExceptionDispatcher,
 * NtContinue, and Nt/RtlRaiseException are implemented in ntdll_32_seh.c. */

/* ------------------------------------------------------------------
 * Synchronization (Critical Sections, SRW locks, WaitOnAddress)
 * ------------------------------------------------------------------ */

__declspec(dllexport) NTSTATUS __stdcall RtlInitializeCriticalSectionAndSpinCount(RTL_CRITICAL_SECTION32* cs,
                                                                                  ULONG spin_count)
{
    if (cs == (RTL_CRITICAL_SECTION32*)0)
        return STATUS_INVALID_PARAMETER;
    cs->DebugInfo = (void*)0;
    cs->LockCount = 0;
    cs->RecursionCount = 0;
    cs->OwningThread = (HANDLE)0;
    cs->LockSemaphore = (HANDLE)0;
    cs->SpinCount = spin_count;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall RtlInitializeCriticalSection(RTL_CRITICAL_SECTION32* cs)
{
    return RtlInitializeCriticalSectionAndSpinCount(cs, 0);
}

__declspec(dllexport) NTSTATUS __stdcall RtlDeleteCriticalSection(RTL_CRITICAL_SECTION32* cs)
{
    if (cs != (RTL_CRITICAL_SECTION32*)0)
        RtlZeroMemory(cs, sizeof(*cs));
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall RtlEnterCriticalSection(RTL_CRITICAL_SECTION32* cs)
{
    if (cs == (RTL_CRITICAL_SECTION32*)0)
        return STATUS_INVALID_PARAMETER;
    ULONG tid = (ULONG)duet_syscall0(1 /* SYS_GETPID */);
    for (;;)
    {
        ULONG expected = 0;
        if (__atomic_compare_exchange_n((ULONG volatile*)&cs->OwningThread, &expected, tid, 0, __ATOMIC_SEQ_CST,
                                        __ATOMIC_SEQ_CST))
        {
            cs->RecursionCount = 1;
            cs->LockCount = 1;
            return STATUS_SUCCESS;
        }
        if (expected == tid)
        {
            cs->RecursionCount += 1;
            cs->LockCount += 1;
            return STATUS_SUCCESS;
        }
        duet_syscall0(3 /* SYS_YIELD */);
    }
}

__declspec(dllexport) NTSTATUS __stdcall RtlLeaveCriticalSection(RTL_CRITICAL_SECTION32* cs)
{
    if (cs == (RTL_CRITICAL_SECTION32*)0)
        return STATUS_INVALID_PARAMETER;
    cs->RecursionCount -= 1;
    cs->LockCount -= 1;
    if (cs->RecursionCount <= 0)
    {
        cs->RecursionCount = 0;
        __atomic_store_n((ULONG volatile*)&cs->OwningThread, 0u, __ATOMIC_RELEASE);
    }
    return STATUS_SUCCESS;
}

__declspec(dllexport) BOOLEAN __stdcall RtlTryEnterCriticalSection(RTL_CRITICAL_SECTION32* cs)
{
    if (cs == (RTL_CRITICAL_SECTION32*)0)
        return 0;
    ULONG tid = (ULONG)duet_syscall0(1 /* SYS_GETPID */);
    ULONG expected = 0;
    if (__atomic_compare_exchange_n((ULONG volatile*)&cs->OwningThread, &expected, tid, 0, __ATOMIC_SEQ_CST,
                                    __ATOMIC_SEQ_CST))
    {
        cs->RecursionCount = 1;
        cs->LockCount = 1;
        return 1;
    }
    if (expected == tid)
    {
        cs->RecursionCount += 1;
        cs->LockCount += 1;
        return 1;
    }
    return 0;
}

__declspec(dllexport) void __stdcall RtlInitializeSRWLock(void* srw)
{
    if (srw != (void*)0)
        *(ULONG*)srw = 0u;
}

__declspec(dllexport) void __stdcall RtlAcquireSRWLockExclusive(void* srw)
{
    if (srw == (void*)0)
        return;
    ULONG volatile* slot = (ULONG volatile*)srw;
    for (;;)
    {
        ULONG expected = 0;
        if (__atomic_compare_exchange_n(slot, &expected, 1u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return;
        duet_syscall0(3 /* SYS_YIELD */);
    }
}

__declspec(dllexport) void __stdcall RtlReleaseSRWLockExclusive(void* srw)
{
    if (srw != (void*)0)
        __atomic_store_n((ULONG volatile*)srw, 0u, __ATOMIC_RELEASE);
}

__declspec(dllexport) void __stdcall RtlAcquireSRWLockShared(void* srw)
{
    RtlAcquireSRWLockExclusive(srw);
}

__declspec(dllexport) void __stdcall RtlReleaseSRWLockShared(void* srw)
{
    RtlReleaseSRWLockExclusive(srw);
}

__declspec(dllexport) NTSTATUS __stdcall RtlWaitOnAddress(volatile void* addr, void* cmp, SIZE_T size,
                                                          const long long* timeout)
{
    if (addr == (volatile void*)0 || cmp == (void*)0 || (size != 1 && size != 2 && size != 4 && size != 8))
        return STATUS_INVALID_PARAMETER;
    ULONG ms = 0xFFFFFFFFu;
    if (timeout != (const long long*)0)
        ms = (*timeout == 0) ? 0u : 10u;
    int rv = duet_syscall4(208 /* SYS_WAIT_ON_ADDRESS */, (ULONG)addr, (ULONG)cmp, size, ms);
    return (rv == 258) ? STATUS_TIMEOUT : STATUS_SUCCESS;
}

__declspec(dllexport) void __stdcall RtlWakeAddressSingle(void* addr)
{
    duet_syscall2(209 /* SYS_WAKE_BY_ADDRESS */, (ULONG)addr, 0u);
}

__declspec(dllexport) void __stdcall RtlWakeAddressAll(void* addr)
{
    duet_syscall2(209 /* SYS_WAKE_BY_ADDRESS */, (ULONG)addr, 1u);
}

/* ------------------------------------------------------------------
 * Version & OS info
 * ------------------------------------------------------------------ */

__declspec(dllexport) NTSTATUS __stdcall RtlGetVersion(OSVERSIONINFOW32* info)
{
    if (info == (OSVERSIONINFOW32*)0)
        return STATUS_INVALID_PARAMETER;
    info->dwMajorVersion = 10u;
    info->dwMinorVersion = 0u;
    info->dwBuildNumber = 19045u;
    info->dwPlatformId = 2u;
    info->szCSDVersion[0] = 0;
    return STATUS_SUCCESS;
}

__declspec(dllexport) unsigned long long __stdcall VerSetConditionMask(unsigned long long mask, ULONG type_mask,
                                                                       BYTE cond)
{
    ULONG bit = 0;
    ULONG t = type_mask;
    while (t > 1u)
    {
        t >>= 1;
        ++bit;
    }
    return mask | (((unsigned long long)(cond & 7u)) << (bit * 3u));
}

__declspec(dllexport) NTSTATUS __stdcall RtlVerifyVersionInfo(void* info, ULONG type_mask, unsigned long long cond_mask)
{
    (void)info;
    (void)type_mask;
    (void)cond_mask;
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------
 * Core Nt* syscalls
 * ------------------------------------------------------------------ */

__declspec(dllexport) NTSTATUS __stdcall NtClose(HANDLE h)
{
    int rv = duet_syscall1(22 /* SYS_FILE_CLOSE */, (ULONG)h);
    return rv < 0 ? STATUS_INVALID_HANDLE : STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall ZwClose(HANDLE h)
{
    return NtClose(h);
}

/* Does not return for the caller's own process. For another one the kernel
 * returns the number of threads it signalled, or an NTSTATUS error.
 * GAP: NULL (every thread but the caller) is STATUS_INVALID_HANDLE - revisit
 * for a program that does not end itself right after that call. */
__declspec(dllexport) NTSTATUS __stdcall NtTerminateProcess(HANDLE hProcess, NTSTATUS ExitStatus)
{
    const int rv = duet_syscall2(145 /* SYS_PROCESS_TERMINATE */, (ULONG)(unsigned long)hProcess, (ULONG)ExitStatus);
    return ((ULONG)rv & 0xC0000000u) == 0xC0000000u ? (NTSTATUS)rv : STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall ZwTerminateProcess(HANDLE hProcess, NTSTATUS ExitStatus)
{
    return NtTerminateProcess(hProcess, ExitStatus);
}

__declspec(dllexport) NTSTATUS __stdcall NtYieldExecution(void)
{
    duet_syscall0(3 /* SYS_YIELD */);
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtDelayExecution(BOOLEAN Alertable, const long long* DelayInterval)
{
    (void)Alertable;
    ULONG ms = 0;
    if (DelayInterval != (const long long*)0 && *DelayInterval < 0)
    {
        /* Approximate (-interval) / 10000 using 32-bit arithmetic (avoids _aulldiv). */
        unsigned long long neg = (unsigned long long)(-(*DelayInterval));
        ULONG lo = (ULONG)(neg & 0xFFFFFFFFULL);
        ULONG hi = (ULONG)(neg >> 32);
        ms = (hi != 0) ? 1000u : (lo / 10000u);
    }
    duet_syscall1(19 /* SYS_SLEEP_MS */, ms);
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtQueryPerformanceCounter(long long* counter, long long* freq)
{
    if (counter != (long long*)0)
        *counter = (long long)(unsigned)duet_syscall0(13 /* SYS_PERF_COUNTER */);
    if (freq != (long long*)0)
        *freq = 100LL;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtQuerySystemTime(long long* sys_time)
{
    if (sys_time == (long long*)0)
        return STATUS_INVALID_PARAMETER;
    *sys_time = 0x01DA43B5DC9E0000LL + ((long long)(unsigned)duet_syscall0(13 /* SYS_PERF_COUNTER */) * 100000LL);
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtQuerySystemInformation(ULONG cls, void* buf, ULONG len, ULONG* ret_len)
{
    if (buf == (void*)0 && len != 0)
        return STATUS_INVALID_PARAMETER;
    if (cls == 0u /* SystemBasicInformation */)
    {
        const ULONG total = 44u; /* x86 SYSTEM_BASIC_INFORMATION */
        if (ret_len)
            *ret_len = total;
        if (len < total || buf == (void*)0)
            return STATUS_INFO_LENGTH_MISMATCH;
        RtlZeroMemory(buf, total);
        BYTE* out = (BYTE*)buf;
        *(ULONG*)(out + 4) = 10000u;  /* TimerResolution */
        *(ULONG*)(out + 8) = 4096u;   /* PageSize */
        *(ULONG*)(out + 24) = 65536u; /* AllocationGranularity */
        out[40] = 1;                  /* NumberOfProcessors */
        return STATUS_SUCCESS;
    }
    if (cls == 1u /* SystemProcessorInformation */)
    {
        const ULONG total = 12u;
        if (ret_len)
            *ret_len = total;
        if (len < total || buf == (void*)0)
            return STATUS_INFO_LENGTH_MISMATCH;
        RtlZeroMemory(buf, total);
        BYTE* out = (BYTE*)buf;
        *(WORD*)(out + 0) = 0u; /* PROCESSOR_ARCHITECTURE_INTEL */
        *(WORD*)(out + 2) = 6u;
        *(WORD*)(out + 6) = 1u;
        return STATUS_SUCCESS;
    }
    if (cls == 3u /* SystemTimeOfDayInformation */)
    {
        const ULONG total = 32u;
        if (ret_len)
            *ret_len = total;
        if (len < total || buf == (void*)0)
            return STATUS_INFO_LENGTH_MISMATCH;
        RtlZeroMemory(buf, total);
        long long now = 0;
        NtQuerySystemTime(&now);
        *(long long*)buf = now;
        *(long long*)((BYTE*)buf + 8) = now;
        return STATUS_SUCCESS;
    }
    return STATUS_NOT_IMPLEMENTED;
}

__declspec(dllexport) NTSTATUS __stdcall ZwQuerySystemInformation(ULONG cls, void* buf, ULONG len, ULONG* ret_len)
{
    return NtQuerySystemInformation(cls, buf, len, ret_len);
}

__declspec(dllexport) NTSTATUS __stdcall NtQueryInformationProcess(HANDLE hProcess, ULONG cls, void* info, ULONG len,
                                                                   ULONG* ret_len)
{
    (void)hProcess;
    if (info == (void*)0 && len != 0)
        return STATUS_INVALID_PARAMETER;
    if (cls == 0u /* ProcessBasicInformation (x86 = 24B) */)
    {
        if (ret_len)
            *ret_len = 24u;
        if (len < 24u || info == (void*)0)
            return STATUS_INFO_LENGTH_MISMATCH;
        RtlZeroMemory(info, 24u);
        ULONG* u = (ULONG*)info;
        ULONG peb = 0;
#ifndef DUETOS_NTDLL32_HOST_TEST
        __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
#endif
        u[1] = peb;
        u[4] = (ULONG)duet_syscall0(8 /* SYS_GETPROCID */);
        return STATUS_SUCCESS;
    }
    if (cls == 26u /* ProcessWow64Information */)
    {
        if (ret_len)
            *ret_len = 4u;
        if (len < 4u || info == (void*)0)
            return STATUS_INFO_LENGTH_MISMATCH;
        *(ULONG*)info = 1u; /* Running under WoW64 */
        return STATUS_SUCCESS;
    }
    if (cls == 7u /* ProcessDebugPort */)
    {
        if (ret_len)
            *ret_len = 4u;
        if (len < 4u || info == (void*)0)
            return STATUS_INFO_LENGTH_MISMATCH;
        *(ULONG*)info = 0u;
        return STATUS_SUCCESS;
    }
    return STATUS_NOT_IMPLEMENTED;
}

__declspec(dllexport) NTSTATUS __stdcall ZwQueryInformationProcess(HANDLE hProcess, ULONG cls, void* info, ULONG len,
                                                                   ULONG* ret_len)
{
    return NtQueryInformationProcess(hProcess, cls, info, len, ret_len);
}

/* The NT virtual-memory family routes through the same Win32 region
 * tracker as kernel32_32!VirtualAlloc / VirtualFree / VirtualProtect
 * (SYS_VIRTUAL_ALLOC 199 / SYS_VIRTUAL_FREE 200 / SYS_VIRTUAL_PROTECT 201),
 * so reserve/commit, MEM_RELEASE with size 0, MEM_DECOMMIT and the real
 * previous protection all behave as they do through kernel32_32. */
__declspec(dllexport) NTSTATUS __stdcall NtAllocateVirtualMemory(HANDLE hProcess, void** BaseAddress, ULONG ZeroBits,
                                                                 SIZE_T* RegionSize, ULONG AllocType, ULONG Protect)
{
    /* GAP: PE32 has no foreign-process VM path; every handle acts on the
     * calling process — revisit when a PE32 debugger workload needs it. */
    (void)hProcess;
    (void)ZeroBits;
    if (BaseAddress == (void**)0 || RegionSize == (SIZE_T*)0 || *RegionSize == 0)
        return STATUS_INVALID_PARAMETER;
    /* NT rounds the range [*BaseAddress, *BaseAddress + *RegionSize) out to
     * whole pages, so an unaligned hint's in-page offset adds to the size. */
    const ULONG offset = (ULONG)*BaseAddress & 4095u;
    if (*RegionSize > ~(SIZE_T)0 - offset - 4095u)
        return STATUS_INVALID_PARAMETER; /* size rounded past 4 GiB */
    const SIZE_T sz = (*RegionSize + offset + 4095u) & ~(SIZE_T)4095u;
    int rv = duet_syscall4(199 /* SYS_VIRTUAL_ALLOC */, sz, AllocType, Protect, (ULONG)*BaseAddress - offset);
    if (rv == 0)
        return STATUS_NO_MEMORY;
    *BaseAddress = (void*)(ULONG)rv;
    *RegionSize = sz;
    return STATUS_SUCCESS;
}

/* On success NT writes the page-rounded range back to the caller. A size
 * of 0 stays 0: the tracker syscalls do not report a region's extent.
 * Returns 0 when the rounded size would pass 4 GiB. */
static int NtVmRoundRange(void** BaseAddress, SIZE_T* RegionSize)
{
    const ULONG offset = (ULONG)*BaseAddress & 4095u;
    if (*RegionSize != 0)
    {
        if (*RegionSize > ~(SIZE_T)0 - offset - 4095u)
            return 0;
        *RegionSize = (*RegionSize + offset + 4095u) & ~(SIZE_T)4095u;
    }
    *BaseAddress = (void*)((ULONG)*BaseAddress - offset);
    return 1;
}

__declspec(dllexport) NTSTATUS __stdcall NtFreeVirtualMemory(HANDLE hProcess, void** BaseAddress, SIZE_T* RegionSize,
                                                             ULONG FreeType)
{
    (void)hProcess; /* GAP: see NtAllocateVirtualMemory */
    if (BaseAddress == (void**)0 || RegionSize == (SIZE_T*)0)
        return STATUS_INVALID_PARAMETER;
    int rv = duet_syscall3(200 /* SYS_VIRTUAL_FREE */, (ULONG)*BaseAddress, *RegionSize, FreeType);
    if (rv == 0)
        return STATUS_INVALID_PARAMETER;
    /* GAP: MEM_RELEASE with size 0 leaves *RegionSize at 0 instead of the
     * released region's size — revisit when SYS_VIRTUAL_FREE reports it. */
    (void)NtVmRoundRange(BaseAddress, RegionSize);
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtProtectVirtualMemory(HANDLE hProcess, void** BaseAddress, SIZE_T* RegionSize,
                                                                ULONG NewProtect, ULONG* OldProtect)
{
    (void)hProcess; /* GAP: see NtAllocateVirtualMemory */
    if (BaseAddress == (void**)0 || RegionSize == (SIZE_T*)0)
        return STATUS_INVALID_PARAMETER;
    ULONG old = 0;
    int rv = duet_syscall4(201 /* SYS_VIRTUAL_PROTECT */, (ULONG)*BaseAddress, *RegionSize, NewProtect, (ULONG)&old);
    if (rv == 0)
        return STATUS_INVALID_PARAMETER;
    if (OldProtect != (ULONG*)0)
        *OldProtect = old;
    (void)NtVmRoundRange(BaseAddress, RegionSize);
    return STATUS_SUCCESS;
}

/* Relative NT timeout (negative, 100 ns units) to milliseconds, rounded up so
 * that a wait is never cut short. NULL is INFINITE; an absolute time counts as
 * already due, as in the 64-bit ntdll. The division is done by the CPU's
 * 64/32 DIV because this DLL links no compiler runtime for 64-bit division;
 * a high word below the divisor is what keeps the quotient within 32 bits. */
static ULONG NtTimeoutToMs(const long long* timeout)
{
    if (timeout == (const long long*)0)
        return 0xFFFFFFFFu;
    if (*timeout >= 0)
        return 0u;
    const unsigned long long units = 0ull - (unsigned long long)*timeout + 9999ull;
    const ULONG high = (ULONG)(units >> 32);
    if (high >= 10000u)
        return 0xFFFFFFFEu; /* more than 49 days */
    ULONG quotient;
    ULONG remainder;
    __asm__("divl %4" : "=a"(quotient), "=d"(remainder) : "a"((ULONG)units), "d"(high), "r"(10000u) : "cc");
    (void)remainder;
    return quotient == 0xFFFFFFFFu ? 0xFFFFFFFEu : quotient;
}

__declspec(dllexport) NTSTATUS __stdcall NtWaitForSingleObject(HANDLE h, BOOLEAN alertable, const long long* timeout)
{
    (void)alertable; /* GAP: an alertable native wait is not ended by an APC - revisit when ntdll_32 can run APCs */
    const ULONG ms = NtTimeoutToMs(timeout);
    ULONG raw = (ULONG)h;
    ULONG low = raw & 0xFFFu;
    int nr = 33; /* SYS_EVENT_WAIT */
    if (low > 0x200u && low < 0x240u)
        nr = 26; /* SYS_MUTEX_WAIT */
    else if (raw >= 0x400u && raw < 0x440u)
        nr = 54; /* SYS_THREAD_WAIT */
    else if (low > 0x500u && low < 0x540u)
        nr = 53; /* SYS_SEM_WAIT */
    else if (duet_is_process_handle(raw) || duet_is_foreign_thread_handle(raw) || raw >= 0xFFFFFFFEu)
        nr = 48; /* process, thread of another process, current process / thread: SYS_WAIT_MULTI */
    int rv = nr == 48 ? duet_syscall4(48, 1u, (ULONG)&h, 0u, ms) : duet_syscall2(nr, (ULONG)h, ms);
    if (rv < 0)
        return STATUS_INVALID_HANDLE;
    return (rv == 258) ? STATUS_TIMEOUT : STATUS_SUCCESS;
}

static int ntdll32_wstr_to_ascii_strict(const UNICODE_STRING32* us, char* dst, ULONG cap, ULONG* out_len)
{
    if (us == (const UNICODE_STRING32*)0 || dst == (char*)0 || cap == 0u)
        return 0;
    if ((us->Length & 1u) != 0u)
        return 0;
    const ULONG chars = (ULONG)us->Length / 2u;
    if (chars == 0u)
    {
        dst[0] = '\0';
        if (out_len)
            *out_len = 0u;
        return 1;
    }
    if (us->Buffer == (const WCHAR*)0 || chars >= cap)
        return 0;
    for (ULONG i = 0; i < chars; ++i)
    {
        const WCHAR c = us->Buffer[i];
        if (c == 0u || c >= 0x7Fu)
            return 0;
        dst[i] = (char)c;
    }
    dst[chars] = '\0';
    if (out_len)
        *out_len = chars;
    return 1;
}

/* Named create for the three NtCreate* calls below, in the table that kernel32
 * uses. Returns 0 when there is no name, else 1 with the result in *status.
 * kind: 0 mutex, 1 event, 3 semaphore with separate counts. */
static int ntdll32_create_named(ULONG kind, const OBJECT_ATTRIBUTES32* oa, ULONG init, ULONG maximum, HANDLE* out,
                                NTSTATUS* status)
{
    if (oa == (const OBJECT_ATTRIBUTES32*)0 || oa->ObjectName == (UNICODE_STRING32*)0 || oa->ObjectName->Length == 0u)
        return 0;
    char name[DUET_NT_OBJECT_NAME_CAP];
    const UNICODE_STRING32* text = oa->ObjectName;
    if (text->Buffer == (const WCHAR*)0 || (text->Length & 1u) != 0u)
    {
        *status = (NTSTATUS)0xC0000033; /* STATUS_OBJECT_NAME_INVALID */
        return 1;
    }
    const ULONG refused = duet_nt_object_name(text->Buffer, text->Length / 2u, name);
    if (refused != 0u)
    {
        *status = (NTSTATUS)refused;
        return 1;
    }
    /* 0x100: bit 31 of the handle reports an object that was already there. No
     * handle is 0x7FFFFFFF, so -1 stays the failure value. */
    const int rv = duet_syscall6(185 /* SYS_NAMED_KOBJ_OPEN_OR_CREATE */, kind | 0x100u,
                                 (ntdll32_uarg_t)(unsigned long)name, sizeof(name), init, 0u, maximum);
    if (rv == -1 || rv == 0)
    {
        *status = (NTSTATUS)0xC0000022; /* STATUS_ACCESS_DENIED */
        return 1;
    }
    const HANDLE handle = (HANDLE)((ULONG)rv & 0x7FFFFFFFu);
    const int existed = ((ULONG)rv & 0x80000000u) != 0u;
    if (existed && (oa->Attributes & 0x80u /* OBJ_OPENIF */) == 0u)
    {
        (void)NtClose(handle);
        *status = (NTSTATUS)0xC0000035; /* STATUS_OBJECT_NAME_COLLISION */
        return 1;
    }
    *out = handle;
    *status = existed ? (NTSTATUS)0x40000000 /* STATUS_OBJECT_NAME_EXISTS */ : STATUS_SUCCESS;
    return 1;
}

__declspec(dllexport) NTSTATUS __stdcall NtCreateEvent(HANDLE* out, ULONG access, OBJECT_ATTRIBUTES32* oa, ULONG type,
                                                       BOOLEAN initial)
{
    (void)access;
    if (out == (HANDLE*)0)
        return STATUS_INVALID_PARAMETER;
    NTSTATUS status;
    if (ntdll32_create_named(1u, oa, (type == 0 ? 1u : 0u) | (initial ? 2u : 0u), 0u, out, &status))
        return status;
    int rv = duet_syscall2(30 /* SYS_EVENT_CREATE */, type == 0 ? 1u : 0u, initial ? 1u : 0u);
    if (rv < 0)
        return STATUS_NO_MEMORY;
    *out = (HANDLE)(ULONG)rv;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtSetEvent(HANDLE h, LONG* prev)
{
    int rv = duet_syscall1(31 /* SYS_EVENT_SET */, (ULONG)h);
    if (rv < 0)
        return STATUS_INVALID_HANDLE;
    if (prev)
        *prev = 0;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtResetEvent(HANDLE h, LONG* prev)
{
    int rv = duet_syscall1(32 /* SYS_EVENT_RESET */, (ULONG)h);
    if (rv < 0)
        return STATUS_INVALID_HANDLE;
    if (prev)
        *prev = 0;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtCreateMutant(HANDLE* out, ULONG access, OBJECT_ATTRIBUTES32* oa,
                                                        BOOLEAN initial_owner)
{
    (void)access;
    if (out == (HANDLE*)0)
        return STATUS_INVALID_PARAMETER;
    NTSTATUS status;
    if (ntdll32_create_named(0u, oa, initial_owner ? 1u : 0u, 0u, out, &status))
        return status;
    int rv = duet_syscall1(25 /* SYS_MUTEX_CREATE */, initial_owner ? 1u : 0u);
    if (rv < 0)
        return STATUS_NO_MEMORY;
    *out = (HANDLE)(ULONG)rv;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtReleaseMutant(HANDLE h, LONG* prev)
{
    int rv = duet_syscall1(27 /* SYS_MUTEX_RELEASE */, (ULONG)h);
    if (rv < 0)
        return STATUS_INVALID_HANDLE;
    if (prev)
        *prev = 0;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtCreateSemaphore(HANDLE* out, ULONG access, OBJECT_ATTRIBUTES32* oa,
                                                           LONG initial, LONG max_cnt)
{
    (void)access;
    if (out == (HANDLE*)0 || max_cnt <= 0 || initial < 0 || initial > max_cnt)
        return STATUS_INVALID_PARAMETER;
    NTSTATUS status;
    if (ntdll32_create_named(3u, oa, (ULONG)initial, (ULONG)max_cnt, out, &status))
        return status;
    int rv = duet_syscall2(51 /* SYS_SEM_CREATE */, (ULONG)initial, (ULONG)max_cnt);
    if (rv < 0)
        return STATUS_NO_MEMORY;
    *out = (HANDLE)(ULONG)rv;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtReleaseSemaphore(HANDLE h, LONG count, LONG* prev)
{
    if (count <= 0)
        return STATUS_INVALID_PARAMETER;
    int rv = duet_syscall2(52 /* SYS_SEM_RELEASE */, (ULONG)h, (ULONG)count);
    if (rv < 0)
        return STATUS_INVALID_HANDLE;
    if (prev)
        *prev = rv;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtDuplicateObject(HANDLE src_proc, HANDLE src_h, HANDLE dst_proc,
                                                           HANDLE* dst_h, ULONG access, ULONG attrs, ULONG opts)
{
    (void)access;
    (void)attrs;
    (void)opts;
    if (dst_h == (HANDLE*)0)
        return STATUS_INVALID_PARAMETER;
    if (((ULONG)src_proc == 0xFFFFFFFFu || src_proc == (HANDLE)0) &&
        ((ULONG)dst_proc == 0xFFFFFFFFu || dst_proc == (HANDLE)0))
    {
        *dst_h = src_h;
        return STATUS_SUCCESS;
    }
    return STATUS_NOT_IMPLEMENTED;
}

static int ntdll32_prefix_eq_ci(const char* s, const char* prefix, ULONG plen)
{
    for (ULONG i = 0; i < plen; ++i)
    {
        char a = s[i];
        char b = prefix[i];
        if (a == '\0')
            return 0;
        if (a >= 'A' && a <= 'Z')
            a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z')
            b = (char)(b - 'A' + 'a');
        if (a != b)
            return 0;
    }
    return 1;
}

static const char* ntdll32_resolve_reg_root(HANDLE root_dir, const char* path, ULONG* out_parent)
{
    ULONG parent = (ULONG)(unsigned long)root_dir;
    const char* sub = path;
    if (parent == 0u)
    {
        if (ntdll32_prefix_eq_ci(path, "\\Registry\\Machine\\", 18u))
        {
            parent = 0x80000002u; /* HKEY_LOCAL_MACHINE */
            sub = path + 18u;
        }
        else if (ntdll32_prefix_eq_ci(path, "\\Registry\\Machine", 17u) && path[17] == '\0')
        {
            parent = 0x80000002u;
            sub = path + 17u;
        }
        else if (ntdll32_prefix_eq_ci(path, "\\Registry\\User\\", 15u))
        {
            parent = 0x80000001u; /* HKEY_CURRENT_USER */
            sub = path + 15u;
        }
        else if (ntdll32_prefix_eq_ci(path, "\\Registry\\User", 14u) && path[14] == '\0')
        {
            parent = 0x80000001u;
            sub = path + 14u;
        }
    }
    *out_parent = parent;
    return sub;
}

/* i386 EBP-safety helpers: keep 6-arg duet_syscall6 calls in noinline wrappers
 * with zero 8-byte-aligned locals so clang never pins EBP for stack realignment. */
static __attribute__((noinline)) NTSTATUS ntdll32_sys_reg_query_value(ULONG key, const char* vname, void* buf,
                                                                      ULONG cap, ULONG packed[2])
{
    int rv = duet_syscall6(130 /* SYS_REGISTRY */, 3u /* kOpQueryValue */, (ntdll32_uarg_t)key,
                           (ntdll32_uarg_t)(unsigned long)vname, (ntdll32_uarg_t)(unsigned long)buf,
                           (ntdll32_uarg_t)cap, (ntdll32_uarg_t)(unsigned long)packed);
    return (NTSTATUS)(ULONG)rv;
}

static __attribute__((noinline)) NTSTATUS ntdll32_sys_reg_set_value(ULONG key, const char* vname, const void* data,
                                                                    ULONG size, ULONG type)
{
    int rv = duet_syscall6(130 /* SYS_REGISTRY */, 4u /* kOpSetValue */, (ntdll32_uarg_t)key,
                           (ntdll32_uarg_t)(unsigned long)vname, (ntdll32_uarg_t)(unsigned long)data,
                           (ntdll32_uarg_t)size, (ntdll32_uarg_t)type);
    return (NTSTATUS)(ULONG)rv;
}

__declspec(dllexport) NTSTATUS __stdcall NtOpenKey(HANDLE* KeyHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES32* oa)
{
    (void)DesiredAccess;
    if (KeyHandle == (HANDLE*)0 || oa == (OBJECT_ATTRIBUTES32*)0 || oa->ObjectName == (UNICODE_STRING32*)0)
        return STATUS_INVALID_PARAMETER;
    char path[256];
    ULONG plen = 0u;
    if (!ntdll32_wstr_to_ascii_strict(oa->ObjectName, path, sizeof(path), &plen))
        return STATUS_INVALID_PARAMETER;
    ULONG parent = 0u;
    const char* sub = ntdll32_resolve_reg_root(oa->RootDirectory, path, &parent);
    /* 4-byte-aligned pair receives kernel u64 out-handle safely on i386. */
    ULONG out_handle[2] = {0u, 0u};
    NTSTATUS st =
        (NTSTATUS)(ULONG)duet_syscall4(130 /* SYS_REGISTRY */, 1u /* kOpOpenKey */, (ntdll32_uarg_t)parent,
                                       (ntdll32_uarg_t)(unsigned long)sub, (ntdll32_uarg_t)(unsigned long)out_handle);
    if (st != STATUS_SUCCESS)
        return st;
    *KeyHandle = (HANDLE)(unsigned long)out_handle[0];
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtCreateKey(HANDLE* KeyHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES32* oa,
                                                     ULONG TitleIndex, UNICODE_STRING32* Class, ULONG CreateOptions,
                                                     ULONG* Disposition)
{
    (void)DesiredAccess;
    (void)TitleIndex;
    (void)Class;
    (void)CreateOptions;
    if (KeyHandle == (HANDLE*)0 || oa == (OBJECT_ATTRIBUTES32*)0 || oa->ObjectName == (UNICODE_STRING32*)0)
        return STATUS_INVALID_PARAMETER;
    char path[256];
    ULONG plen = 0u;
    if (!ntdll32_wstr_to_ascii_strict(oa->ObjectName, path, sizeof(path), &plen))
        return STATUS_INVALID_PARAMETER;
    ULONG parent = 0u;
    const char* sub = ntdll32_resolve_reg_root(oa->RootDirectory, path, &parent);
    ULONG out_handle[2] = {0u, 0u};
    ULONG disp = 0u;
    NTSTATUS st = (NTSTATUS)(ULONG)duet_syscall5(
        130 /* SYS_REGISTRY */, 10u /* kOpCreateKey */, (ntdll32_uarg_t)parent, (ntdll32_uarg_t)(unsigned long)sub,
        (ntdll32_uarg_t)(unsigned long)out_handle, (ntdll32_uarg_t)(unsigned long)&disp);
    if (st != STATUS_SUCCESS)
        return st;
    *KeyHandle = (HANDLE)(unsigned long)out_handle[0];
    if (Disposition != (ULONG*)0)
        *Disposition = disp;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtDeleteKey(HANDLE KeyHandle)
{
    int rv =
        duet_syscall3(130 /* SYS_REGISTRY */, 11u /* kOpDeleteKey */, (ntdll32_uarg_t)(unsigned long)KeyHandle, 0u);
    return (NTSTATUS)(ULONG)rv;
}

__declspec(dllexport) NTSTATUS __stdcall NtQueryValueKey(HANDLE KeyHandle, const UNICODE_STRING32* ValueName,
                                                         ULONG InfoClass, void* Info, ULONG Len, ULONG* ResultLen)
{
    if (ValueName == (const UNICODE_STRING32*)0 || ResultLen == (ULONG*)0)
        return STATUS_INVALID_PARAMETER;
    char vname[128];
    ULONG vlen = 0u;
    if (!ntdll32_wstr_to_ascii_strict(ValueName, vname, sizeof(vname), &vlen))
        return STATUS_INVALID_PARAMETER;
    BYTE payload[DUET_REG_STORE_MAX]; /* text is UTF-8 here, UTF-16 for the caller */
    ULONG packed[2] = {0u, 0u};       /* packed[0] = type, packed[1] = size_needed */
    NTSTATUS st =
        ntdll32_sys_reg_query_value((ULONG)(unsigned long)KeyHandle, vname, payload, (ULONG)sizeof(payload), packed);
    if (st != STATUS_SUCCESS && st != STATUS_BUFFER_TOO_SMALL &&
        st != (NTSTATUS)0x80000005u /* STATUS_BUFFER_OVERFLOW */)
        return st;
    const ULONG vtype = packed[0];
    const ULONG dsize =
        st == STATUS_SUCCESS ? duet_reg_from_store(vtype, payload, packed[1], 1, (void*)0, 0u) : packed[1];
    if (InfoClass == 0u /* KeyValueBasicInformation */)
    {
        const ULONG nbytes = vlen * 2u;
        const ULONG need = 12u + nbytes;
        *ResultLen = need;
        if (Info == (void*)0 || Len < need)
            return STATUS_BUFFER_TOO_SMALL;
        ULONG* hdr = (ULONG*)Info;
        hdr[0] = 0u;
        hdr[1] = vtype;
        hdr[2] = nbytes;
        WCHAR* dst = (WCHAR*)((BYTE*)Info + 12);
        for (ULONG i = 0; i < vlen; ++i)
            dst[i] = (WCHAR)(unsigned char)vname[i];
        return STATUS_SUCCESS;
    }
    if (InfoClass == 1u /* KeyValueFullInformation */)
    {
        const ULONG nbytes = vlen * 2u;
        const ULONG data_off = (20u + nbytes + 3u) & ~3u;
        if (dsize > 0xFFFFFFFFu - data_off)
            return STATUS_BUFFER_OVERFLOW;
        const ULONG need = data_off + dsize;
        *ResultLen = need;
        if (Info == (void*)0 || Len < need)
            return STATUS_BUFFER_TOO_SMALL;
        if (st != STATUS_SUCCESS)
            return STATUS_BUFFER_OVERFLOW;
        RtlZeroMemory(Info, need);
        ULONG* hdr = (ULONG*)Info;
        hdr[0] = 0u;
        hdr[1] = vtype;
        hdr[2] = data_off;
        hdr[3] = dsize;
        hdr[4] = nbytes;
        WCHAR* dst = (WCHAR*)((BYTE*)Info + 20);
        for (ULONG i = 0; i < vlen; ++i)
            dst[i] = (WCHAR)(unsigned char)vname[i];
        (void)duet_reg_from_store(vtype, payload, packed[1], 1, (BYTE*)Info + data_off, dsize);
        return STATUS_SUCCESS;
    }
    /* Default: KeyValuePartialInformation (class 2) */
    if (dsize > 0xFFFFFFFFu - 12u)
        return STATUS_BUFFER_OVERFLOW;
    const ULONG need = 12u + dsize;
    *ResultLen = need;
    if (Info == (void*)0 || Len < need)
        return STATUS_BUFFER_TOO_SMALL;
    if (st != STATUS_SUCCESS)
        return STATUS_BUFFER_OVERFLOW;
    ULONG* hdr = (ULONG*)Info;
    hdr[0] = 0u;
    hdr[1] = vtype;
    hdr[2] = dsize;
    (void)duet_reg_from_store(vtype, payload, packed[1], 1, (BYTE*)Info + 12, dsize);
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtSetValueKey(HANDLE KeyHandle, const UNICODE_STRING32* ValueName,
                                                       ULONG TitleIndex, ULONG Type, const void* Data, ULONG DataSize)
{
    (void)TitleIndex;
    if (ValueName == (const UNICODE_STRING32*)0)
        return STATUS_INVALID_PARAMETER;
    if (DataSize > 0u && Data == (const void*)0)
        return STATUS_INVALID_PARAMETER;
    char vname[128];
    ULONG vlen = 0u;
    if (!ntdll32_wstr_to_ascii_strict(ValueName, vname, sizeof(vname), &vlen))
        return STATUS_INVALID_PARAMETER;
    BYTE stored[DUET_REG_STORE_MAX];
    if (Data != (const void*)0 && duet_reg_is_text(Type))
    {
        DataSize = duet_reg_to_store(Type, Data, DataSize, 1, stored, (ULONG)sizeof(stored));
        Data = stored;
    }
    /* More than the kernel keeps is refused there, before it reads the data. */
    return ntdll32_sys_reg_set_value((ULONG)(unsigned long)KeyHandle, vname, Data, DataSize, Type);
}

__declspec(dllexport) NTSTATUS __stdcall NtEnumerateKey(HANDLE KeyHandle, ULONG Index, ULONG InfoClass, void* Info,
                                                        ULONG Len, ULONG* ResultLen)
{
    /* Kernel kOpEnumerateKey stage layout (>= 32 bytes):
     *   [0..4)=index, [8..16)=last_write, [16..20)=name_chars,
     *   [20..24)=class_chars, [32..)=ASCII name (NUL-terminated). */
    ULONG stage[80];
    RtlZeroMemory(stage, sizeof(stage));
    NTSTATUS st = (NTSTATUS)(ULONG)duet_syscall5(130 /* SYS_REGISTRY */, 9u /* kOpEnumerateKey */,
                                                 (ntdll32_uarg_t)(unsigned long)KeyHandle, (ntdll32_uarg_t)Index,
                                                 (ntdll32_uarg_t)(unsigned long)stage, (ntdll32_uarg_t)sizeof(stage));
    if (st != STATUS_SUCCESS)
        return st;
    ULONG name_chars = stage[4];
    const ULONG max_chars = (ULONG)sizeof(stage) - 32u;
    if (name_chars > max_chars)
        name_chars = max_chars;
    const char* aname = (const char*)stage + 32;
    const ULONG name_bytes = name_chars * 2u;
    if (InfoClass == 3u /* KeyNameInformation */)
    {
        const ULONG need = 4u + name_bytes;
        if (ResultLen)
            *ResultLen = need;
        if (Info == (void*)0 || Len < need)
            return STATUS_BUFFER_TOO_SMALL;
        *(ULONG*)Info = name_bytes;
        WCHAR* dst = (WCHAR*)((BYTE*)Info + 4);
        for (ULONG i = 0; i < name_chars; ++i)
            dst[i] = (WCHAR)(unsigned char)aname[i];
        return STATUS_SUCCESS;
    }
    /* KeyBasicInformation (class 0): LastWriteTime(8), TitleIndex(4), NameLength(4), Name[] */
    const ULONG need = 16u + name_bytes;
    if (ResultLen)
        *ResultLen = need;
    if (Info == (void*)0 || Len < need)
        return STATUS_BUFFER_TOO_SMALL;
    RtlZeroMemory(Info, need);
    ULONG* hdr = (ULONG*)Info;
    hdr[0] = stage[2];
    hdr[1] = stage[3];
    hdr[2] = 0u;
    hdr[3] = name_bytes;
    WCHAR* dst = (WCHAR*)((BYTE*)Info + 16);
    for (ULONG i = 0; i < name_chars; ++i)
        dst[i] = (WCHAR)(unsigned char)aname[i];
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtEnumerateValueKey(HANDLE KeyHandle, ULONG Index, ULONG InfoClass, void* Info,
                                                             ULONG Len, ULONG* ResultLen)
{
    /* Kernel kOpEnumerateValue stage layout (>= 32 bytes):
     *   [0..4)=index, [4..8)=type, [8..12)=data_size, [12..16)=name_chars,
     *   [32..)=ASCII value name (NUL-terminated). */
    ULONG stage[80];
    RtlZeroMemory(stage, sizeof(stage));
    NTSTATUS st = (NTSTATUS)(ULONG)duet_syscall5(130 /* SYS_REGISTRY */, 7u /* kOpEnumerateValue */,
                                                 (ntdll32_uarg_t)(unsigned long)KeyHandle, (ntdll32_uarg_t)Index,
                                                 (ntdll32_uarg_t)(unsigned long)stage, (ntdll32_uarg_t)sizeof(stage));
    if (st != STATUS_SUCCESS)
        return st;
    const ULONG vtype = stage[1];
    ULONG name_chars = stage[3];
    const ULONG max_chars = (ULONG)sizeof(stage) - 33u;
    if (name_chars > max_chars)
        name_chars = max_chars;
    char aname[288];
    const char* sname = (const char*)stage + 32;
    for (ULONG i = 0; i < name_chars; ++i)
        aname[i] = sname[i];
    aname[name_chars] = '\0';
    const ULONG name_bytes = name_chars * 2u;

    if (InfoClass == 1u /* KeyValueFullInformation */)
    {
        const ULONG data_off = (20u + name_bytes + 3u) & ~3u;
        BYTE payload[DUET_REG_STORE_MAX]; /* text is UTF-8 here, UTF-16 for the caller */
        ULONG packed[2] = {0u, 0u};
        NTSTATUS qst = ntdll32_sys_reg_query_value((ULONG)(unsigned long)KeyHandle, aname, payload,
                                                   (ULONG)sizeof(payload), packed);
        if (qst != STATUS_SUCCESS && qst != STATUS_BUFFER_TOO_SMALL &&
            qst != (NTSTATUS)0x80000005u /* STATUS_BUFFER_OVERFLOW */)
            return qst;
        /* Measured on the value read here: the size in the enumeration may be older. */
        const ULONG actual_dsize =
            qst == STATUS_SUCCESS ? duet_reg_from_store(packed[0], payload, packed[1], 1, (void*)0, 0u) : packed[1];
        if (actual_dsize > 0xFFFFFFFFu - data_off)
            return STATUS_BUFFER_OVERFLOW;
        const ULONG actual_need = data_off + actual_dsize;
        if (ResultLen)
            *ResultLen = actual_need;
        if (Info == (void*)0 || Len < actual_need)
            return STATUS_BUFFER_TOO_SMALL;
        if (qst != STATUS_SUCCESS)
            return STATUS_BUFFER_OVERFLOW;
        RtlZeroMemory(Info, actual_need);
        ULONG* hdr = (ULONG*)Info;
        hdr[0] = 0u;
        hdr[1] = packed[0];
        hdr[2] = data_off;
        hdr[3] = actual_dsize;
        hdr[4] = name_bytes;
        WCHAR* dst = (WCHAR*)((BYTE*)Info + 20);
        for (ULONG i = 0; i < name_chars; ++i)
            dst[i] = (WCHAR)(unsigned char)aname[i];
        (void)duet_reg_from_store(packed[0], payload, packed[1], 1, (BYTE*)Info + data_off, actual_dsize);
        return STATUS_SUCCESS;
    }

    /* KeyValueBasicInformation (class 0): TitleIndex(4), Type(4), NameLength(4), Name[] */
    const ULONG need = 12u + name_bytes;
    if (ResultLen)
        *ResultLen = need;
    if (Info == (void*)0 || Len < need)
        return STATUS_BUFFER_TOO_SMALL;
    ULONG* hdr = (ULONG*)Info;
    hdr[0] = 0u;
    hdr[1] = vtype;
    hdr[2] = name_bytes;
    WCHAR* dst = (WCHAR*)((BYTE*)Info + 12);
    for (ULONG i = 0; i < name_chars; ++i)
        dst[i] = (WCHAR)(unsigned char)aname[i];
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtQueryKey(HANDLE KeyHandle, ULONG InfoClass, void* Info, ULONG Len,
                                                    ULONG* ResultLen)
{
    (void)InfoClass;
    /* Kernel kOpQueryKey writes 5 x u64 (40 bytes) in exact order:
     *   [0]=subkey_count, [1]=value_count, [2]=max_subkey_name_chars,
     *   [3]=max_value_name_chars, [4]=max_value_data_bytes.
     * Stage in 10 x u32 (4-byte aligned) for i386 stack safety. */
    ULONG q[10];
    RtlZeroMemory(q, sizeof(q));
    NTSTATUS st = (NTSTATUS)(ULONG)duet_syscall4(130 /* SYS_REGISTRY */, 8u /* kOpQueryKey */,
                                                 (ntdll32_uarg_t)(unsigned long)KeyHandle,
                                                 (ntdll32_uarg_t)(unsigned long)q, (ntdll32_uarg_t)sizeof(q));
    if (st != STATUS_SUCCESS)
        return st;
    const ULONG need = 44u;
    if (ResultLen)
        *ResultLen = need;
    if (Info == (void*)0 || Len < need)
        return STATUS_BUFFER_TOO_SMALL;
    RtlZeroMemory(Info, need);
    ULONG* u = (ULONG*)Info;
    u[5] = q[0];       /* SubKeys */
    u[6] = q[4] * 2u;  /* MaxNameLen (bytes) */
    u[8] = q[2];       /* Values */
    u[9] = q[6] * 2u;  /* MaxValueNameLen (bytes) */
    u[10] = q[8] * 2u; /* MaxValueDataLen (bytes): stored text doubles at most in UTF-16 */
    return STATUS_SUCCESS;
}
